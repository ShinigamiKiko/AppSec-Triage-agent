"""Resume candidates must retain the full input set and require fresh validation."""

import json
from dataclasses import dataclass
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from appsec_triage import reuse
from appsec_triage.cli.common import _run_phase
from appsec_triage.config import PipelineConfig, ProviderConfig
from appsec_triage.models import DependencyInfo, Finding, SCASummary, TriageRecord
from appsec_triage.pipeline import TriagePipeline, TriageRun
from appsec_triage.report.audit import Journal, write_jsonl

PROVENANCE = {"source_commit": "commit", "resume_key": "key"}


def _record(fid: str, *, error: str | None = None) -> TriageRecord:
    return TriageRecord(
        finding_id=fid,
        cwe="CWE-639",
        kind="business_logic",
        file_path="example",
        error=error,
        verdict={
            "verdict": "unknown" if error else "false_positive",
            "evidence_class": "IDENTIFIER_ONLY",
            "confidence": 0.9,
            "requires_human_review": error is not None,
        },
    )


def _finding(fid: str) -> Finding:
    return Finding(finding_id=fid, scanner="fixture", kind="business_logic", cwe="CWE-639",
                   code_context={"file_path": "example"})


def test_last_matching_attempt_supersedes_success_before_eligibility_filtering(tmp_path):
    path = tmp_path / "decisions.partial"
    with Journal(path, "default", PROVENANCE) as journal:
        journal.append(_record("a"))
        journal.append(_record("b"))
        journal.append(_record("b"))
        journal.append(_record("a", error="failed"))
    for changed in ({"source_commit": "other"}, {"resume_key": "other"}):
        with Journal(path, "default", {**PROVENANCE, **changed}) as journal:
            journal.append(_record("a"))
            journal.append(_record("unrelated"))
    recovered = Journal.recover(path, "key", source_commit="commit")
    assert len(recovered) == 2
    assert {r.finding_id: r.error for r in recovered} == {"a": "failed", "b": None}


def test_invalid_matching_record_cancels_older_entry_and_corrupt_tail_is_isolated(tmp_path):
    path = tmp_path / "decisions.partial"
    with Journal(path, "default", PROVENANCE) as journal:
        journal.append(_record("a"))
        journal.append(_record("b"))
    with path.open("ab") as stream:
        stream.write(json.dumps({**PROVENANCE, "finding_id": "a", "verdict": None}).encode())
        stream.write(b'\nnull\n[]\n{"truncated":"\xd0')
    assert [r.finding_id for r in Journal.recover(path, "key", source_commit="commit")] == ["b"]
    with Journal(path, "default", PROVENANCE) as journal:
        journal.append(_record("c"))
    assert [r.finding_id for r in Journal.recover(path, "key", source_commit="commit")] == ["b", "c"]


@pytest.mark.parametrize("changed", [
    {"resume_key": ""}, {"source_commit": "  "}, {"source_commit": None}, {"resume_key": None},
    {"source_commit": "different"}, {"resume_key": "different"},
])
def test_phase_requires_a_matching_nonempty_commit_and_resume_key(tmp_path, changed):
    path = tmp_path / "decisions.partial"
    pipeline = Mock()
    findings = [_finding("a")]
    with Journal(path, "default", PROVENANCE) as journal:
        journal.append(_record("a"))
        _run_phase(pipeline, findings, journal, {**PROVENANCE, **changed}, {})
    assert pipeline.run.call_args.args[0] == findings
    assert not pipeline.run.call_args.kwargs.get("resume_records")


def test_phase_passes_all_findings_and_accepts_only_results_from_current_callback(tmp_path):
    path = tmp_path / "idor.partial"
    findings = [_finding(fid) for fid in ("a", "new", "ambiguous", "ambiguous")]
    current = {}

    def run(items, *, resume_records, on_record, progress):
        assert items == findings
        assert [r.finding_id for r in resume_records] == ["a"]
        assert current == {}
        on_record(_record("new"))
        raise RuntimeError("interrupted before validation")

    with Journal(path, "default", PROVENANCE) as journal:
        for fid in ("a", "ambiguous", "other-phase"):
            journal.append(_record(fid))
        with pytest.raises(RuntimeError, match="interrupted"):
            _run_phase(Mock(run=run), findings, journal, PROVENANCE, current)
    assert set(current) == {"new"}
    assert {r.finding_id for r in Journal.recover(path, "key", source_commit="commit")} == {
        "a", "ambiguous", "other-phase", "new"
    }


@pytest.mark.parametrize(("scenario", "exit_code"), [
    ("success", 0), ("failed", 2), ("refused", 2), ("allowed_partial", 0), ("spent", 0), ("review_gate", 1),
])
def test_cleanup_after_complete_success_only(tmp_path, monkeypatch, scenario, exit_code):
    from appsec_triage import provenance
    from appsec_triage.cli import common
    from appsec_triage.cli.parser import build_parser

    out = tmp_path / "out"
    out.mkdir()
    unused = out / "business-logic-verdicts-llm.jsonl.partial"
    unused.write_bytes(b"untouched")
    source = tmp_path / "input.jsonl"
    source.write_bytes(b"")
    args = build_parser().parse_args(["triage", str(source), "--no-preflight", "--no-lsp", "--no-resolve-symbols"])
    args.business_logic_audit = False
    args.allow_partial = scenario == "allowed_partial"
    args.fail_on = "review" if scenario == "review_gate" else "none"
    rows = [_finding("main").model_copy(update={"kind": "weakness", "cwe": "CWE-20"}), _finding("idor")]
    provider = ProviderConfig(model="demo", base_url="http://unused", external=False)
    client = SimpleNamespace(close=lambda: None, budget_left_usd=0 if scenario == "spent" else None)
    monkeypatch.setenv("APPSEC_CACHE_DIR", str(out / "cache"))
    monkeypatch.setattr(common.ingest, "load", lambda _: rows)
    monkeypatch.setattr(common, "load_provider_config", lambda: provider)
    monkeypatch.setattr(common, "build_client", lambda _: client)
    monkeypatch.setattr(common, "attach_file_log", lambda _: None)
    monkeypatch.setattr(common, "_write_reports", lambda *args: out / "report.html")
    monkeypatch.setattr(provenance, "create", lambda **kwargs: dict(PROVENANCE))

    def run(items, *, on_record, progress):
        item, = items
        record = _record(item.finding_id).model_copy(update={"kind": item.kind, "cwe": item.cwe})
        if item.finding_id == "idor":
            if scenario in {"failed", "allowed_partial"}:
                record.error = "incomplete"
            if scenario == "refused":
                record.token_budget = {"refused": True}
            if scenario == "review_gate":
                record.verdict.requires_human_review = True
        on_record(record)
        return TriageRun(records=[record], provider="llm", model="demo", prompt_pack="default")

    monkeypatch.setattr(common, "TriagePipeline", Mock(return_value=Mock(run=run)))
    assert common.run_triage(args, source, out, []) == exit_code
    assert unused.read_bytes() == b"untouched"
    for phase in ("verdicts-llm", "idor-verdicts-llm"):
        assert (out / f"{phase}.jsonl").is_file()
        assert (out / f"{phase}.jsonl.partial").exists() == (scenario != "success")


def _pipeline(baseline=None):
    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False, baseline_report=baseline)
    cfg.scope.exclude_rules = ["excluded"]
    cfg.verification.enabled = True
    cfg.verification.challenge_verdicts = ["false_positive"]
    cfg.verification.challenge_kinds = ["dependency", "business_logic"]
    pipeline = TriagePipeline(
        SimpleNamespace(fatal_error=None),
        ProviderConfig(model="demo", base_url="http://unused", external=False),
        cfg,
        analysis_manifest={**PROVENANCE, "analysis_reuse_key": "environment", "analysis_environment_id": "fixture",
                           "source_snapshot": {"complete": True}},
    )

    def fresh(finding, timings):
        record = _record(finding.finding_id).model_copy(update={"kind": finding.kind, "cwe": finding.cwe})
        record.verdict.requires_human_review = True
        return record

    pipeline._triage_one = Mock(side_effect=fresh)
    return pipeline


def _approved(pipeline, finding):
    record = _record(finding.finding_id)
    record.kind, record.cwe = finding.kind, finding.cwe
    record.fingerprint = reuse.fingerprint(finding)
    record.evidence_manifest = pipeline._decision_manifest(finding)
    record.challenge = {"survives": True}
    record.cost_usd = 1.0
    record.prompt_tokens = 20
    record.attempts = 2
    if finding.dependency:
        record.sca = SCASummary(package=finding.dependency.package, installed_version="1", outcome="version_unaffected")
    return record


@pytest.mark.parametrize("reason", ["changed_coordinate", "failed", "no_verification"])
def test_real_phase_filters_scope_before_reuse_and_journals_every_completed_idor(tmp_path, monkeypatch, reason):
    pipeline = _pipeline()
    retry = _finding("retry")
    omitted = _finding("omit").model_copy(update={"rule_id": "excluded"})
    ready = _finding("ready")
    candidate = _approved(pipeline, retry)
    if reason == "changed_coordinate":
        retry.code_context.start_line = 7
        assert candidate.fingerprint == reuse.fingerprint(retry)
    elif reason == "failed":
        candidate.error = "interrupted"
    else:
        candidate.challenge = {}

    # Force completion in reverse order. Callbacks follow completion, reports keep input order.
    monkeypatch.setattr("appsec_triage.pipeline.as_completed", lambda futures: reversed(list(futures)))
    current, progress = {}, []
    monkeypatch.setattr("appsec_triage.cli.common.progress", lambda n, total: progress.append((n, total, list(current))))
    path = tmp_path / "idor.partial"
    with Journal(path, "default", PROVENANCE) as journal:
        for row in (candidate, _approved(pipeline, omitted), _approved(pipeline, ready)):
            journal.append(row)
        run = _run_phase(pipeline, [retry, omitted, ready], journal, PROVENANCE, current)

    assert progress == [(1, 2, ["ready"]), (2, 2, ["ready", "retry"])]
    assert [r.finding_id for r in run.records] == ["retry", "ready", "omit"]
    assert [r.reused for r in run.records] == [False, True, False]
    assert run.scope_excluded == {"rule:excluded": 1}
    assert run.records[-1].decided_by == "scope"
    assert run.reuse == {"journal": 1, "baseline": 0}
    assert run.triaged_count == run.auto_closed == 1
    assert current["ready"].cost_usd == current["ready"].prompt_tokens == current["ready"].attempts == 0
    assert [call.args[0] for call in pipeline._triage_one.call_args_list] == [retry]
    assert [json.loads(line)["finding_id"] for line in path.read_bytes().splitlines()[3:]] == ["ready", "retry"]


def test_newer_journal_failure_shadows_matching_baseline_without_disabling_other_reuse(tmp_path):
    first = _pipeline()
    rows = [_finding("retry"), _finding("prior")]
    previous = [_approved(first, finding) for finding in rows]
    baseline = TriageRun(records=previous, provider="llm", model="demo", prompt_pack="default")
    pipeline = _pipeline(str(write_jsonl(baseline, tmp_path / "saved.jsonl")))
    with Journal(tmp_path / "idor.partial", "default", PROVENANCE) as journal:
        journal.append(previous[0])
        journal.append(previous[0].model_copy(update={"error": "failed"}))
        run = _run_phase(pipeline, rows, journal, PROVENANCE, {})
    assert [r.reused for r in run.records] == [False, True]
    assert run.reuse == {"journal": 0, "baseline": 1}
    assert [call.args[0] for call in pipeline._triage_one.call_args_list] == [rows[0]]


@pytest.mark.parametrize("truncated", [False, True])
def test_invalid_latest_entry_blocks_only_its_baseline_until_valid_replacement(tmp_path, truncated):
    rows = [_finding("retry"), _finding("other")]
    first = _pipeline()
    previous = [_approved(first, finding) for finding in rows]
    baseline = TriageRun(records=previous, provider="llm", model="demo", prompt_pack="default")
    pipeline = _pipeline(str(write_jsonl(baseline, tmp_path / "saved.jsonl")))
    path = tmp_path / "idor.partial"
    with Journal(path, "default", PROVENANCE) as journal:
        journal.append(previous[0])
    written = path.read_bytes()
    with path.open("ab") as stream:
        for mismatch in ({"source_commit": "other"}, {"resume_key": "old"}):
            stream.write(json.dumps({**PROVENANCE, **mismatch, "finding_id": "other"}).encode() + b"\n")
        if truncated:
            # Even a complete-looking verdict in a cut-off JSON object is unusable.
            stream.write(written[:written.index(b'"decided_at"')])
        else:
            stream.write(json.dumps({**PROVENANCE, "finding_id": "retry", "verdict": None}).encode())

    assert Journal.recover(path, "key", source_commit="commit") == []
    with Journal(path, "default", PROVENANCE) as journal:
        run = _run_phase(pipeline, rows, journal, PROVENANCE, {})
        assert [r.reused for r in run.records] == [False, True]
        assert run.reuse == {"journal": 0, "baseline": 1}
        journal.append(previous[0])
        restored = _run_phase(pipeline, [rows[0]], journal, PROVENANCE, {})
    assert restored.reuse == {"journal": 1, "baseline": 0}
    assert restored.records[0].reused
    assert [call.args[0] for call in pipeline._triage_one.call_args_list] == [rows[0]]


def test_restored_rows_reach_the_report_even_if_preparation_fails(tmp_path):
    from appsec_triage.llm.base import LLMAuthError

    pipeline = _pipeline()
    pipeline.dep_chain = Mock()
    pipeline.dep_chain.prepare.side_effect = LLMAuthError("offline")
    ready = _finding("ready")
    pending = Finding(finding_id="other", scanner="fixture", kind="dependency",
                      code_context={"file_path": "example"},
                      dependency=DependencyInfo(package="sample", ecosystem="npm", installed_version="1"))
    current = {}
    with Journal(tmp_path / "main.partial", "default", PROVENANCE) as journal:
        journal.append(_approved(pipeline, ready))
        with pytest.raises(LLMAuthError):
            _run_phase(pipeline, [pending, ready], journal, PROVENANCE, current)
    assert list(current) == ["ready"] and current["ready"].reused
    pipeline._triage_one.assert_not_called()


@pytest.mark.parametrize("failure", [OSError("interrupted"), KeyboardInterrupt()])
def test_interrupted_jsonl_preserves_previous_report_and_cleans_temporary_output(tmp_path, failure):
    previous = TriageRun(records=[_record("previous")], provider="llm", model="demo", prompt_pack="default")
    path = write_jsonl(previous, tmp_path / "report.jsonl")
    original = path.read_bytes()
    broken = Mock()
    broken.model_dump.side_effect = failure
    update = TriageRun(records=[_record("new"), broken], provider="llm", model="demo", prompt_pack="default")
    with pytest.raises(type(failure)):
        write_jsonl(update, path)
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]
    update.records.pop()
    write_jsonl(update, path)
    assert json.loads(path.read_text(encoding="utf-8"))["finding_id"] == "new"
    assert list(tmp_path.iterdir()) == [path]


def test_failed_report_flush_preserves_last_good_file(tmp_path, monkeypatch):
    from appsec_triage.report import files

    path = files.write_report(tmp_path / "nested" / "report.json", "original")
    monkeypatch.setattr(files.os, "fsync", Mock(side_effect=OSError("flush failed")))
    with pytest.raises(OSError, match="flush failed"):
        files.write_report(path, "replacement")
    assert path.read_text(encoding="utf-8") == "original"
    assert list(path.parent.iterdir()) == [path]


@dataclass
class _Advisory:
    revision: int = 1
    usable: bool = True


@pytest.mark.parametrize("changed", ["none", "installed_source", "advisory", "missing_advisory"])
def test_sca_refreshes_dependencies_before_excluding_exact_matches_from_prepare(tmp_path, changed):
    pipeline = _pipeline()
    packages = ("stable", "candidate")
    rows = [
        Finding(finding_id=pkg, scanner="fixture", kind="dependency", cwe="CWE-20",
                code_context={"file_path": "example"},
                dependency=DependencyInfo(package=pkg, ecosystem="npm", installed_version="1"))
        for pkg in packages
    ]
    advisories = {pkg: _Advisory() for pkg in packages}
    installed = {pkg: {"revision": "one"} for pkg in packages}
    chain = Mock()
    chain._advisory_for.side_effect = lambda finding, dependency: advisories[dependency.package]
    chain._resolver._source_for.side_effect = lambda ecosystem, pkg, version: installed[pkg]
    pipeline.dep_chain = chain
    with Journal(tmp_path / "main.partial", "default", PROVENANCE) as journal:
        for finding in rows:
            journal.append(_approved(pipeline, finding))
        if changed == "advisory":
            advisories["candidate"].revision += 1
        elif changed == "installed_source":
            installed["candidate"]["revision"] = "two"
        elif changed == "missing_advisory":
            advisories["candidate"].usable = False
        run = _run_phase(pipeline, rows, journal, PROVENANCE, {})
    assert [r.reused for r in run.records] == [True, changed == "none"]
    if changed == "none":
        chain.prepare.assert_not_called()
        pipeline._triage_one.assert_not_called()
    else:
        chain.prepare.assert_called_once()
        assert chain.prepare.call_args.args[0] == [rows[1]]
        assert [call.args[0] for call in pipeline._triage_one.call_args_list] == [rows[1]]
