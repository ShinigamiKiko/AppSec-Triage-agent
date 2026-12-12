"""Offline control-plane tests. No source tree or live model is needed."""

import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from threading import Barrier

import httpx
import pytest

from appsec_triage import timing
from appsec_triage.automation import decision_status, disposition_counts
from appsec_triage.cli import common
from appsec_triage.config import PipelineConfig, ProviderConfig
from appsec_triage.llm.base import FindingBudget, LLMAuthError, LLMError, RequestPlan
from appsec_triage.llm.openai_compatible import OpenAICompatibleClient
from appsec_triage.models import DependencyInfo, Finding, TriageRecord
from appsec_triage.pipeline import TriagePipeline
from appsec_triage.report import audit


def _provider(cap, workers=1):
    return ProviderConfig(model="offline", base_url="https://offline.invalid", max_tokens=50,
                          max_http_requests=cap, concurrency=workers, backoff_base_s=0, max_retries=3)


def _client(cfg, respond):
    client = OpenAICompatibleClient(cfg)
    client.close()
    client._client = httpx.Client(transport=httpx.MockTransport(respond), base_url=cfg.base_url)
    return client


def _ok():
    return httpx.Response(200, json={
        "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 4},
    })


def _finding(fid):
    return Finding(finding_id=str(fid), scanner="saved", code_context={"file_path": "fixture.txt"})


def _done(finding):
    return TriageRecord(finding_id=finding.finding_id, cwe=None, file_path="fixture.txt",
                        verdict={"verdict": "false_positive", "evidence_class": "IDENTIFIER_ONLY",
                                 "confidence": 0.99, "requires_human_review": False},
                        challenge={"survives": True})


@pytest.mark.parametrize("workers", [1, 4])
@pytest.mark.parametrize("cap", [60, 70, None])
def test_first_reviews_get_slots_before_additional_calls(tmp_path, workers, cap):
    seen = []

    def respond(request):
        seen.append((timing.current_phase(), json.loads(request.content)["messages"][-1]["content"]))
        return _ok()

    cfg = PipelineConfig(max_workers=workers, resolve_vulnerable_symbols=False)
    cfg.verification.enabled = True
    with _client(_provider(cap, workers), respond) as client:
        pipeline = TriagePipeline(client, client.cfg, cfg)

        def fixed_workload(finding, timings):
            fid = finding.finding_id
            with timing.phase("verdict"):
                client.complete("json", fid)
            with timing.phase("challenge"):
                client.complete("json", fid)
                if int(fid) < 10:
                    client.complete("json", f"extra-{fid}")
            return _done(finding)

        pipeline._triage_one = fixed_workload
        run = pipeline.run([_finding(i) for i in range(30)])
    assert len(seen) == run.http_requests == (cap or 70)
    assert all((stage, str(i)) in seen for stage in ("verdict", "challenge") for i in range(30))
    summary = json.loads(audit.write_summary(run, tmp_path / "summary.json").read_text(encoding="utf-8"))
    totals = summary["stage_metrics"]["challenge"]
    assert totals["requests"] == len(seen) - 30
    assert summary["http_requests"] == len(seen)
    expected_refusals = 10 if cap == 60 else 0
    assert totals.get("refused_requests", 0) == expected_refusals
    assert totals.get("reserved_for_other_reviews", 0) + totals.get("http_limit_reached", 0) == expected_refusals
    if workers == 1:
        assert totals.get("reserved_for_other_reviews", 0) == expected_refusals
    assert sum(decision_status(r) == "errors" for r in run.records) == expected_refusals
    assert all(r.verdict.requires_human_review and r.attempts == 2 for r in run.records if r.error)


def test_permanent_timeout_cannot_consume_the_next_jobs_request():
    attempts = Counter()

    def respond(request):
        fid = json.loads(request.content)["messages"][-1]["content"]
        attempts[fid] += 1
        if fid == "slow":
            raise httpx.ReadTimeout("offline")
        return _ok()

    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False)
    with _client(_provider(3), respond) as client:
        pipeline = TriagePipeline(client, client.cfg, cfg)

        def ask(finding, timings):
            with timing.phase("verdict"):
                client.complete("json", finding.finding_id)
            return _done(finding)

        pipeline._triage_one = ask
        slow, fast = pipeline.run([_finding("slow"), _finding("fast")]).records
    assert attempts == {"slow": 2, "fast": 1}
    assert slow.attempts == slow.token_budget["requests"] == slow.stage_metrics["verdict"]["errors"] == 2
    assert slow.latency_ms is not None and slow.token_budget["refused"]
    assert decision_status(slow) == "errors" and decision_status(fast) == "automatic"


@pytest.mark.parametrize(("temporary", "finished"), [(True, 5), (False, 3)])
def test_review_retry_under_pressure_allows_two_distinct_jobs(temporary, finished):
    seen = Counter()

    def respond(request):
        stage = timing.current_phase()
        fid = json.loads(request.content)["messages"][-1]["content"]
        seen[stage, fid] += 1
        if stage == "challenge" and int(fid) < 2 and (not temporary or seen[stage, fid] == 1):
            raise httpx.ReadTimeout("offline")
        return _ok()

    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False)
    cfg.verification.enabled = True
    with _client(_provider(12), respond) as client:
        pipeline = TriagePipeline(client, client.cfg, cfg)

        def ask(finding, timings):
            for stage in ("verdict", "challenge"):
                with timing.phase(stage):
                    client.complete("json", finding.finding_id)
            return _done(finding)

        pipeline._triage_one = ask
        run = pipeline.run([_finding(i) for i in range(6)])
    assert run.http_requests == 12
    assert sum(not bool(r.error) for r in run.records) == finished
    assert sum(r.stage_metrics.get("challenge", {}).get("review_retry_probes", 0) for r in run.records) == 2
    assert all(r.verdict.requires_human_review for r in run.records if r.error)


def test_transient_review_recovers_after_a_failed_probe_and_after_a_streak():
    seen = Counter()

    def respond(request):
        fid = int(json.loads(request.content)["messages"][-1]["content"])
        if timing.current_phase() == "challenge":
            seen[fid] += 1
            if fid in {0, 2, 3} or (fid in {1, 4, 6} and seen[fid] == 1):
                raise httpx.ReadTimeout("offline")
        return _ok()

    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False)
    cfg.verification.enabled = True
    with _client(_provider(24), respond) as client:
        pipeline = TriagePipeline(client, client.cfg, cfg)

        def ask(finding, timings):
            for stage in ("verdict", "challenge"):
                with timing.phase(stage):
                    client.complete("json", finding.finding_id)
            return _done(finding)

        pipeline._triage_one = ask
        run = pipeline.run([_finding(i) for i in range(12)])
    # Job 1 recovers after one failed probe. Two failures suppress job 4's retry.
    # Job 5's ordinary successful review opens the next retry on job 6.
    assert [seen[i] for i in range(7)] == [2, 2, 2, 2, 1, 1, 2]
    assert [not r.error for r in run.records[:7]] == [False, True, False, False, False, True, True]
    assert run.http_requests <= 24


def test_reserved_review_retry_can_be_held_by_only_one_worker():
    plan = RequestPlan()
    budgets = [FindingBudget(None) for _ in range(4)]
    for budget in budgets:
        plan.register(budget, review=True)
    barrier = Barrier(len(budgets))

    def request(budget):
        with timing.phase("challenge"):
            initial = plan.claim(budget, 8, retry=False, payload={}, output_limit=10)
            budget.settle(initial, {})
            barrier.wait(timeout=5)
            try:
                retry = plan.claim(budget, 1, retry=True, payload={}, output_limit=10)
            except LLMError:
                return False
            budget.settle(retry, {})
            return True

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(request, budgets)) == 1
    assert sum(b.calls for b in budgets) == 5


def test_hard_ceiling_does_not_wait_for_an_impossible_retry(monkeypatch):
    cfg = _provider(1)
    cfg.backoff_base_s = 10
    with _client(cfg, lambda _: httpx.Response(503)) as client:
        monkeypatch.setattr("appsec_triage.llm.base.time.sleep", lambda _: pytest.fail("unnecessary delay"))
        with pytest.raises(LLMError, match="HTTP request budget exhausted"):
            client.ping()
        assert client.http_requests == 1


def test_fatal_response_does_not_discard_successes_still_waiting_for_callbacks(monkeypatch):
    seen = []

    def respond(request):
        seen.append(json.loads(request.content)["messages"][-1]["content"])
        return _ok() if len(seen) == 1 else httpx.Response(403)

    def delayed_callbacks(futures):
        assert not wait(futures, timeout=5).not_done
        return reversed(list(futures))

    monkeypatch.setattr("appsec_triage.pipeline.as_completed", delayed_callbacks)
    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False)
    written = []
    with _client(_provider(10), respond) as client:
        pipeline = TriagePipeline(client, client.cfg, cfg)

        def ask(finding, timings):
            with timing.phase("verdict"):
                client.complete("json", finding.finding_id)
            return _done(finding)

        pipeline._triage_one = ask
        with pytest.raises(LLMAuthError):
            pipeline.run([_finding(i) for i in range(5)], on_record=written.append)
    assert seen == ["0", "1"]
    assert [row.finding_id for row in written] == ["0"]


def test_early_return_releases_unused_reservation():
    replies = iter([httpx.Response(503), _ok()])
    cfg = PipelineConfig(max_workers=1, resolve_vulnerable_symbols=False)
    cfg.verification.enabled = True
    with _client(_provider(2), lambda _: next(replies)) as client:
        pipeline = TriagePipeline(client, client.cfg, cfg)

        def ask(finding, timings):
            if finding.finding_id == "second":
                with timing.phase("verdict"):
                    client.complete("json", "only job requiring HTTP")
            return _done(finding)

        pipeline._triage_one = ask
        run = pipeline.run([_finding("first"), _finding("second")])
    assert run.http_requests == 2 and not any(r.error for r in run.records)


def test_preflight_retries_and_triage_have_one_ceiling(monkeypatch):
    sent = []

    def respond(request):
        sent.append(request)
        return httpx.Response(503) if len(sent) == 1 else _ok()

    cfg = _provider(3)
    cfg.pricing = {"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 2.0}
    cfg.budget_usd = 1.0
    usage = {}
    monkeypatch.setattr(common, "build_client", lambda profile: _client(profile, respond))
    assert common.preflight_provider(cfg, usage=usage) is None
    remaining = common._after_preflight(cfg, usage)
    assert cfg.max_http_requests == 3 and remaining.max_http_requests == 1
    assert remaining.budget_usd == pytest.approx(1.0 - 20 / 1_000_000)
    metrics = {}
    with common.build_client(remaining) as client, timing.collecting({}, metrics):
        client.complete("json", "first")
        with pytest.raises(LLMError, match="HTTP request budget exhausted"):
            client.complete("json", "second")
    assert len(sent) == 3
    assert metrics["other"]["requests"] == metrics["other"]["refused_requests"] == 1
    assert metrics["other"]["http_limit_reached"] == 1


def test_provider_usage_over_limit_requires_review():
    budget = FindingBudget(3000)
    reservation = budget.reserve({}, 10)
    budget.settle(reservation, {"usage": {"prompt_tokens": 3000, "completion_tokens": 1}})
    with pytest.raises(LLMError, match="budget exhausted"):
        budget.check()


def test_finding_time_limit_preserves_short_connection_timeout():
    timeouts = []

    def respond(request):
        timeouts.append(request.extensions["timeout"])
        return _ok()

    cfg = _provider(2)
    cfg.connect_timeout_s = 2
    with _client(cfg, respond) as client:
        for seconds in (30, 1):
            with FindingBudget(None, timeout_s=seconds).active():
                client.ping()
    assert timeouts[0]["connect"] == 2 < timeouts[0]["read"] <= 30
    assert 0 < timeouts[1]["connect"] == timeouts[1]["read"] <= 1


def test_excluded_dependency_stays_in_its_original_group():
    cfg = PipelineConfig(resolve_vulnerable_symbols=False)
    cfg.scope.only_ecosystems = ["npm"]
    dependency = DependencyInfo(package="sample", ecosystem="pypi", installed_version="1.0")
    item = _finding("excluded").model_copy(update={"kind": "dependency", "dependency": dependency})
    with _client(_provider(0), lambda _: pytest.fail("unexpected request")) as client:
        run = TriagePipeline(client, client.cfg, cfg).run([item])
    assert disposition_counts(run.records)["sca"]["excluded"] == 1 and not run.in_scope
