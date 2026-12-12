"""Offline scheduling across partial runs. Every synthetic job remains open."""

import json
from unittest.mock import Mock, patch

import httpx
import pytest

from appsec_triage import reuse, timing
from appsec_triage.automation import decision_status
from appsec_triage.cli.common import _run_phase
from appsec_triage.cli.resume import plan_phases
from appsec_triage.config import PipelineConfig, ProviderConfig
from appsec_triage.llm.openai_compatible import OpenAICompatibleClient
from appsec_triage.models import Finding, TriageRecord
from appsec_triage.pipeline import TriagePipeline
from appsec_triage.report import audit

_IDENTITY = {
    "source_commit": "commit", "resume_key": "key", "analysis_reuse_key": "analysis",
    "source_snapshot": {"complete": True}, "analysis_environment_id": "fixture",
}
_IDS = ["failed", "review", "undecided", "last"]


def _pending(fid, **fields):
    return TriageRecord(
        finding_id=fid, cwe="CWE-20", file_path="fixture",
        verdict={"verdict": "unknown" if fid == "undecided" else "false_positive",
                 "evidence_class": "IDENTIFIER_ONLY", "confidence": 0.9, "requires_human_review": True},
        **fields,
    )


def _session(path, *, cap=1, usd=None):
    sent = []

    def respond(url, *, json, **options):
        fid = json["messages"][-1]["content"]
        sent.append(fid)
        if fid == "failed":
            return httpx.Response(400)
        return httpx.Response(200, json={
            "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        })

    provider = ProviderConfig(model="offline", base_url="http://unused", external=False, max_retries=0,
                              max_http_requests=cap, budget_usd=usd, pricing={"input_usd_per_mtok": 1_000_000})
    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False)
    findings = [Finding(finding_id=fid, cwe="CWE-20", scanner="saved", code_context={"file_path": "fixture"})
                for fid in _IDS]
    with patch("appsec_triage.llm.base.httpx.Client", return_value=Mock(post=respond)), \
            OpenAICompatibleClient(provider) as client, audit.Journal(path, "default", _IDENTITY) as journal:
        pipeline = TriagePipeline(client, provider, cfg, analysis_manifest=_IDENTITY)

        def fixed_work(finding, timings):
            with timing.phase("verdict"):
                client.complete("json", finding.finding_id)
            return _pending(finding.finding_id, fingerprint=reuse.fingerprint(finding))

        pipeline._triage_one = fixed_work
        run = _run_phase(pipeline, findings, journal, _IDENTITY, {})
    assert run.http_requests == len(sent)
    assert run.auto_closed == run.auto_decided_eligible == 0
    assert all(r.verdict.requires_human_review and not r.reused for r in run.records)
    assert [r.finding_id for r in run.records] == _IDS
    saved = audit.write_jsonl(run, path.with_suffix(".jsonl"))
    assert [r.finding_id for r in audit.read_jsonl(saved)] == _IDS
    return sent, run.records


def test_repeated_small_allowance_reaches_every_job_before_retrying_oldest(tmp_path):
    path = tmp_path / "run.partial"
    expected_status = {"failed": "errors", "review": "manual", "undecided": "unknown", "last": "manual"}
    for expected in _IDS + _IDS:
        sent, records = _session(path)
        assert sent == [expected]
        for row in records:
            if row.finding_id == expected:
                assert row.token_budget["requests"] == 1
                assert decision_status(row) == expected_status[expected]
            else:
                assert row.token_budget["requests"] == 0 and row.token_budget["refused"]
                assert decision_status(row) == "errors"


@pytest.mark.parametrize(("prior", "cap", "usd", "expected"), [
    ({"source_commit": "older"}, 1, None, ["failed"]),
    ({"resume_key": "other"}, 1, None, ["failed"]),
    ({}, None, None, _IDS),
    ({}, None, 1.0, ["review"]),
])
def test_prior_attempt_changes_order_only_under_a_matching_limited_run(tmp_path, prior, cap, usd, expected):
    path = tmp_path / "run.partial"
    with audit.Journal(path, "default", {**_IDENTITY, **prior}) as journal:
        journal.append(_pending("failed", token_budget={"requests": 1}))
    sent, _ = _session(path, cap=cap, usd=usd)
    assert sent == expected


def test_last_http_requires_a_real_matching_receipt_and_survives_local_refusal(tmp_path):
    path = tmp_path / "run.partial"
    with audit.Journal(path, "default", _IDENTITY) as journal:
        journal.append(_pending("older", token_budget={"requests": 1}, error="failed"))
        journal.append(_pending("recent", token_budget={"requests": 2}))
        journal.append(_pending("older", token_budget={"requests": 0, "refused": True}))
        journal.append(_pending("local", token_budget={"requests": 0, "refused": True}))
        journal.append(_pending("default"))
        journal.append(_pending("reused", token_budget={"requests": 1}, reused=True))
        journal.append(_pending("scope", token_budget={"requests": 1}, decided_by="scope"))
        journal.append(_pending("boolean", token_budget={"requests": True}))
        journal.append(_pending("negative", token_budget={"requests": -1}))
    for changed in ({"source_commit": "old"}, {"resume_key": "other"}):
        with audit.Journal(path, "default", {**_IDENTITY, **changed}) as journal:
            journal.append(_pending("stale", token_budget={"requests": 1}))
    with path.open("ab") as stream:
        for fake in ("1", "1.0", 1.0, True):
            payload = {**_pending("fake").model_dump(mode="json"), "source_commit": "commit",
                       "resume_key": "key", "token_budget": {"requests": fake}}
            stream.write(json.dumps(payload).encode() + b"\n")
        invalid = {"source_commit": "commit", "resume_key": "key", "finding_id": "bad",
                   "verdict": None, "token_budget": {"requests": 1}}
        stream.write(json.dumps(invalid).encode() + b'\n{"truncated":"\xd0')
    last_http = {}
    audit.Journal.recover(path, "key", source_commit="commit", last_http=last_http)
    assert last_http == {"older": 1, "recent": 2}


@pytest.mark.parametrize("with_review", [False, True])
def test_tiny_run_budget_rotates_between_phases_and_preserves_whole_turns(tmp_path, with_review):
    phases = {}
    for phase in ("main", "idor", "logic"):
        phases[tmp_path / f"{phase}.partial"] = [
            Finding(finding_id=f"{phase}-{i}", scanner="saved", code_context={"file_path": "fixture"},
                    kind="weakness" if phase == "main" else "business_logic",
                    cwe={"main": "CWE-20", "idor": "CWE-639", "logic": "CWE-862"}[phase])
            for i in range(2)
        ]
    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False)
    cfg.verification.enabled = with_review
    cfg.verification.challenge_kinds = ["weakness", "business_logic"]
    cap = 2 if with_review else 1
    provider = ProviderConfig(model="offline", base_url="http://unused", max_http_requests=cap, external=False)
    called = []

    def respond(url, *, json, **options):
        called.append(json["messages"][-1]["content"])
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    for run_number in range(6):
        manifest = {**_IDENTITY, "run_id": f"iteration-{run_number}"}
        history = plan_phases(phases, manifest, cap, cfg.verification)
        with patch("appsec_triage.llm.base.httpx.Client", return_value=Mock(post=respond)), \
                OpenAICompatibleClient(provider) as client:
            pipeline = TriagePipeline(client, provider, cfg, analysis_manifest=manifest)

            def work(finding, timings):
                with timing.phase("verdict"):
                    client.complete("json", finding.finding_id)
                if with_review:
                    with timing.phase("challenge"):
                        client.complete("json", finding.finding_id)
                return _pending(finding.finding_id, kind=finding.kind)

            pipeline._triage_one = work
            for path, findings in phases.items():
                with audit.Journal(path, "default", manifest) as journal:
                    result = _run_phase(pipeline, findings, journal, manifest, {}, history[path])
                assert [r.finding_id for r in result.records] == [f.finding_id for f in findings]
                assert all(r.verdict.requires_human_review for r in result.records)
            assert client.http_requests == cap
    assert called == [f"{phase}-{i}" for i in range(2)
                      for phase in ("main", "idor", "logic") for _ in range(cap)]


def test_phase_reserve_is_only_for_a_matching_http_denial(tmp_path):
    cfg = PipelineConfig(resolve_vulnerable_symbols=False)
    items = [Finding(finding_id="item", scanner="saved", code_context={"file_path": "fixture"})]
    first, last = tmp_path / "main.partial", tmp_path / "logic.partial"
    inputs = {first: items, last: items}
    denied = _pending("item", token_budget={"requests": 0, "refused": True},
                      stage_metrics={"verdict": {"http_limit_reached": 1}})
    with audit.Journal(last, "default", _IDENTITY) as journal:
        journal.append(denied)
    assert plan_phases(inputs, _IDENTITY, 4, cfg.verification)[first].hold_for_later == 1
    assert not plan_phases(inputs, _IDENTITY, None, cfg.verification)
    changed = {**_IDENTITY, "resume_key": "other"}
    assert not plan_phases(inputs, changed, 4, cfg.verification)[first].hold_for_later
    with audit.Journal(last, "default", _IDENTITY) as journal:
        journal.append(denied.model_copy(update={"stage_metrics": {"verdict": {"refused_requests": 1}}}))
    assert not plan_phases(inputs, _IDENTITY, 4, cfg.verification)[first].hold_for_later
