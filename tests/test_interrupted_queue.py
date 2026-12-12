"""An interrupted run must replace a previous queue using only its own callbacks."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from appsec_triage import provenance, scope
from appsec_triage.cli import common
from appsec_triage.cli.parser import build_parser
from appsec_triage.config import LSPConfig, PipelineConfig, ProviderConfig
from appsec_triage.llm.base import LLMAuthError
from appsec_triage.models import Finding, TriageRecord
from appsec_triage.pipeline import TriageRun
from appsec_triage.report.audit import Journal, read_reports


def _finding(phase, suffix):
    dependency = phase == "main" and suffix == "pending"
    return Finding(
        finding_id=f"{phase}.{suffix}", scanner="fixture",
        cwe={"main": "CWE-20", "idor": "CWE-639", "logic": "CWE-862"}[phase],
        kind="dependency" if dependency else "weakness",
        dependency={"package": "example", "ecosystem": "npm", "installed_version": "1"} if dependency else None,
        rule_id="exclude" if suffix == "excluded" else "keep",
        code_context={"file_path": "example"},
    )


def _completed(finding):
    return TriageRecord(
        finding_id=finding.finding_id, cwe=finding.cwe, kind=finding.kind, file_path="example",
        verdict={"verdict": "false_positive", "evidence_class": "IDENTIFIER_ONLY", "confidence": 0.99,
                 "requires_human_review": False},
    )


@pytest.mark.parametrize("fatal_phase", ["main", "idor", "logic", "after_callbacks"])
def test_fatal_provider_writes_current_queue_and_accounts_for_unstarted_stages(tmp_path, monkeypatch, fatal_phase):
    phases = ["main"] if fatal_phase == "after_callbacks" else ["main", "idor", "logic"]
    prefixes = {"main": "", "idor": "idor-", "logic": "business-logic-"}
    findings = [_finding(phase, suffix) for phase in phases for suffix in ("done", "pending", "excluded")]
    out = tmp_path / "out"
    out.mkdir()
    source = tmp_path / "input.jsonl"
    source.write_bytes(b"")
    queue_path = out / "queue-llm.json"
    queue_path.write_text('{"summary":{"run_id":"previous","incomplete":false}}', encoding="utf-8")
    identity = {"run_id": "current", "resume_key": "key", "source_commit": "commit"}
    verdicts = {phase: out / f"{prefixes[phase]}verdicts-llm.jsonl" for phase in phases}
    journals = {phase: path.with_suffix(".jsonl.partial") for phase, path in verdicts.items()}
    for phase in phases:
        verdicts[phase].write_text('{"run_id":"previous"}\n', encoding="utf-8")
        with Journal(journals[phase], "default", identity) as journal:
            journal.append(_completed(_finding(phase, "pending")))
    original = {phase: path.read_bytes() for phase, path in journals.items()}

    args = build_parser().parse_args(["triage", str(source), "--no-preflight", "--no-lsp", "--allow-partial"])
    cfg = PipelineConfig(resolve_vulnerable_symbols=False)
    cfg.scope.exclude_rules = ["exclude"]
    cfg.scope.only_ecosystems = ["npm"]
    cfg.queue.review_budget_pct = 100
    cfg.queue.cluster = False
    cfg.queue.min_score = 0
    client = SimpleNamespace(close=Mock(), calls=0, http_requests=0, spend_usd=0.0)
    provider = ProviderConfig(model="demo", base_url="http://unused", external=False)
    reports = Mock(return_value=out / "report.html")
    monkeypatch.setenv("APPSEC_CACHE_DIR", str(out / "cache"))
    monkeypatch.setattr(common.ingest, "load", lambda _: findings)
    monkeypatch.setattr(common, "load_pipeline_config", lambda _: cfg)
    monkeypatch.setattr(common, "load_lsp_config", lambda _: LSPConfig())
    monkeypatch.setattr(common, "load_provider_config", lambda: provider)
    monkeypatch.setattr(common, "build_client", lambda _: client)
    monkeypatch.setattr(common, "attach_file_log", lambda _: None)
    monkeypatch.setattr(common, "_write_reports", reports)
    monkeypatch.setattr(provenance, "create", lambda **kwargs: dict(identity))
    called, done = [], set()

    def run(items, *, on_record, **kwargs):
        phase = items[0].finding_id.split(".")[0]
        called.append(phase)
        scoped = scope.apply(items, cfg.scope)
        completed = []
        for finding in scoped.kept:
            client.http_requests += 1
            if phase == fatal_phase and finding.finding_id.endswith(".pending"):
                raise LLMAuthError("provider stopped")
            client.calls += 1
            client.spend_usd += 0.5
            completed.append(_completed(finding))
            on_record(completed[-1])
            done.add(finding.finding_id)
        if fatal_phase == "after_callbacks":
            raise LLMAuthError("provider stopped")
        return TriageRun(records=completed + scoped.excluded, provider="llm", model="demo", prompt_pack="default",
                         scope_excluded=scoped.counts, spend_usd=client.spend_usd, model_calls=client.calls,
                         preparation_metrics={"completed_stage": {"count": 1}})

    pipeline = SimpleNamespace(run=run, deployment=SimpleNamespace(config_path=None, config_sha256=None))
    monkeypatch.setattr(common, "TriagePipeline", Mock(return_value=pipeline))
    assert common.run_triage(args, source, out, []) == 2
    assert called == (phases if fatal_phase == "after_callbacks" else phases[:phases.index(fatal_phase) + 1])
    client.close.assert_called_once()
    payload = json.loads(queue_path.read_text(encoding="utf-8"))
    summary = payload["summary"]
    assert summary["run_id"] == "current" and summary["incomplete"] is True
    assert summary["total_findings"] == 2 * len(phases)
    assert summary["excluded"] == len(phases)
    assert summary["auto_closed"] == len(done)
    pending = {f.finding_id for f in findings if f.rule_id != "exclude"} - done
    assert {task["finding_id"] for task in payload["queue"]} == pending
    for task in payload["queue"]:
        assert task["decision_status"] == "errors" and task["action"] == "review"
        assert task["verdict"] == "unknown" and not task["recommendation"]
        question, = task["review"]["questions"]
        assert "Повторить" in question["if_yes"] and "открытой" in question["if_no"]
    records, run_id = read_reports(list(verdicts.values()))
    assert run_id == "current" and len(records) == len(findings)
    for row in records:
        if row.finding_id in pending:
            assert row.decided_by == "error" and row.error and row.attempts == 0
            assert row.verdict.requires_human_review and not row.reused
    for phase in phases:
        stage = json.loads((out / f"{prefixes[phase]}summary-llm.json").read_text(encoding="utf-8"))
        assert stage["scope_excluded"] == {"rule:exclude": 1}
        assert stage["errors"] == sum(fid.startswith(phase) for fid in pending)
        assert stage["triaged_by_model"] == sum(fid.startswith(phase) for fid in done)
        if phase in called:
            assert journals[phase].read_bytes().startswith(original[phase])
        else:
            assert journals[phase].read_bytes() == original[phase]
            assert stage["preparation_metrics"] == {}
            assert stage["model_calls"] == stage["http_requests"] == stage["total_cost_usd"] == 0
    if "idor" in phases:
        assert reports.call_args.args[2].scope_excluded == {"rule:exclude": 2}
