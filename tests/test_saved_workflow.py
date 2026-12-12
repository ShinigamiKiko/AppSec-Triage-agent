"""Regression checks for the hand-off from validated decisions to the saved workflow."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from appsec_triage import reuse, review, verify
from appsec_triage.automation import decision_status, enforce_completion
from appsec_triage.cli.common import quality_problems
from appsec_triage.cli.parser import build_parser
from appsec_triage.config import PipelineConfig, ProviderConfig, VerificationConfig
from appsec_triage.evals import runner
from appsec_triage.evals.plan import BenchSetupError
from appsec_triage.evals.saved import score_saved
from appsec_triage.ingest import _dedupe
from appsec_triage.llm.base import LLMResponse
from appsec_triage.models import CodeContext, DependencyInfo, Finding, SCASummary, TriageRecord, Verdict
from appsec_triage.pipeline import TriagePipeline, TriageRun
from appsec_triage.prompts import registry
from appsec_triage.report import audit, html, upgrades


def row(fid="a", label="false_positive", *, cwe="CWE-20", manual=False, question=None, **extra):
    return TriageRecord(finding_id=fid, cwe=cwe, file_path="test.txt", verdict=Verdict(
        verdict=label, evidence_class="IDENTIFIER_ONLY", confidence=.93,
        requires_human_review=manual, blocking_question=question), **extra)


def run(*rows):
    return TriageRun(list(rows), "offline", "test", "default", provenance={"run_id": "test"})


def corpus_for(path, rows):
    path.write_text("".join(json.dumps({
        "uuid": r.finding_id, "cwe": r.cwe, "kind": r.kind, "file_path": r.file_path,
        "label": r.verdict.verdict.value, "label_note": "private",
    }) + "\n" for r in rows), encoding="utf-8-sig")
    return path


def test_saved_cli_cannot_hide_a_small_group_behind_a_passing_average(tmp_path, capsys):
    rows = [row(str(i)) for i in range(8)] + [row("sca", kind="dependency")]
    idor = row("idor", "confirmed", kind="business_logic", cwe="CWE-639", manual=True)
    corpus = corpus_for(tmp_path / "labels.jsonl", [*rows, idor])
    main = audit.write_jsonl(run(*rows), tmp_path / "main.jsonl")
    other = audit.write_jsonl(run(idor), tmp_path / "idor.jsonl")
    args = build_parser().parse_args(["score", str(corpus), str(main), str(other), "-o", str(tmp_path / "score.json")])
    assert args.func(args) == 1
    result = json.loads(capsys.readouterr().out)
    assert result == json.loads(args.out.read_text(encoding="utf-8"))
    assert result["automation"]["overall"]["correct_automatic_share_pct"] == 90
    assert result["automation"]["idor"]["manual"] == 1
    assert result["automation"]["sca"]["target_met"] and result["automation"]["sast"]["target_met"]
    assert not result["target_met"]
    assert result["default_policy_upper_bound_pct"] == 90
    args.out = corpus
    assert args.func(args) == 2
    assert len(corpus.read_text(encoding="utf-8-sig").splitlines()) == 10


def test_legacy_sast_map_and_metadata_bearing_report(tmp_path):
    labels = tmp_path / "labels.json"
    labels.write_text('{"a":"false_positive"}', encoding="utf-8-sig")
    report = audit.write_jsonl(run(row()), tmp_path / "audit.jsonl")
    assert score_saved(labels, [report])["target_met"]
    labels.write_text('{"a":"false_positive","a":"confirmed"}', encoding="utf-8")
    with pytest.raises(BenchSetupError, match="duplicate"):
        score_saved(labels, [report])
    labels.write_text('{"a":"false_positive"}', encoding="utf-8")
    audit.write_jsonl(run(row(cwe="CWE-639")), report)
    with pytest.raises(BenchSetupError, match="group"):
        score_saved(labels, [report])


def test_limited_bench_matches_native_ids_and_hides_labels(tmp_path, monkeypatch):
    corpus = corpus_for(tmp_path / "corpus.jsonl", [row(), row("b", kind="dependency")])
    fake = Mock()
    monkeypatch.setattr(runner, "TriagePipeline", fake)
    monkeypatch.setattr(runner, "build_client", lambda _: Mock())
    monkeypatch.setattr(runner, "load_provider_config", lambda: ProviderConfig(model="demo", base_url="http://unused"))
    fake.return_value.run.return_value = run(row())
    result = runner.run_bench(corpus, PipelineConfig(resolve_vulnerable_symbols=False), tmp_path,
                              limit=1, no_lsp=True, source_roots=[tmp_path])
    assert result["labelled_findings"] == 1
    assert result["detail"]["llm"]["automation"]["overall"]["target_met"]
    finding, = fake.return_value.run.call_args.args[0]
    assert not {"label", "label_note", "expected_question_file"} & finding.raw.keys()
    corpus_for(corpus, [row(), row()])
    with pytest.raises(BenchSetupError, match="duplicate"):
        runner.run_bench(corpus, PipelineConfig(), tmp_path)
    assert fake.return_value.run.call_count == 1


@pytest.mark.parametrize("reason", [
    {"challenge": {"error": "failed"}}, {"challenge": {"survives": False}},
    {"token_budget": {"refused": True}}, {"overrides": ["manual_review_required:CWE-20"]},
    {"question": "still pending?"}, {"sca": SCASummary(problems=["incomplete"])},
])
def test_summary_gate_html_and_review_flags_agree_for_incomplete_fp(tmp_path, reason):
    pending = row(**reason)
    batch = run(pending, row("b"), row("c", "confirmed"))
    summary = json.loads(audit.write_summary(batch, tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["auto_closed"] == summary["false_positive_pending_review"] == 1
    assert summary["decided_without_person"] == 2
    assert summary["automation_by_group"]["sast"]["requires_review"] == 1
    assert enforce_completion(pending).verdict.requires_human_review
    assert "FP · на проверке" in html.render(batch)
    if decision_status(pending) == "errors":
        assert quality_problems(batch) and quality_problems(run(), batch)


def test_review_prioritizes_one_original_question_and_never_promises_a_fix():
    sca = SCASummary(package="example", installed_version="1.0", fixed_in="1.2")
    pending = row(label="unknown", kind="dependency", sca=sca, question="Можно получить rules.txt?", manual=True)
    brief = review.build(pending)
    assert [q.text for q in brief.questions] == ["Можно получить rules.txt?"]
    assert "1.2" in " ".join(brief.established)
    assert html.render(run(pending)).count("Можно получить rules.txt?") == 1
    assert not review.build(row()).actionable
    assert not review.build(row(label="confirmed")).actionable
    idor = row(label="confirmed", cwe="CWE-639", kind="business_logic")
    assert "правило доступа" in review.build(idor).questions[0].text
    unassessed = row(kind="dependency", sca=sca, applicability_assessed=False)
    assert "Применимость не оценивалась." in review.build(unassessed).established
    failed = row(error="response body should stay private")
    assert "private" not in str(review.build(failed).as_dict())


def test_sca_plan_keeps_a_disputed_duplicate_open_in_either_order():
    sca = SCASummary(package="sample", installed_version="1", fixed_in="2")
    first = row("a", kind="dependency", rule_id="ADV", sca=sca)
    pending = row("b", kind="dependency", rule_id="ADV", sca=sca, manual=True)
    for records in ([first, pending], [pending, first]):
        step, = upgrades.plan(records)
        assert step.open == step.advisories == ["ADV"]


def test_separate_business_decisions_and_installed_versions_survive_deduplication():
    base = Finding(finding_id="a", scanner="saved", code_context=CodeContext(file_path="same"))
    versions = [base.model_copy(update={"kind": "dependency", "finding_id": v,
                "dependency": DependencyInfo(package="sample", installed_version=v)}) for v in ("1", "2")]
    business = [base.model_copy(update={"kind": "business_logic", "finding_id": fid, "cwe": "CWE-639"})
                for fid in ("view", "edit")]
    assert len(_dedupe([*versions, versions[0], *business, business[0]])) == 4


def test_baseline_separates_same_snippet_by_coordinates_and_rejects_unfinished_review(tmp_path):
    provider = ProviderConfig(model="demo", base_url="http://unused")
    manifest = {"analysis_reuse_key": "run", "source_snapshot": {"complete": True}, "analysis_environment_id": "ci"}
    client = SimpleNamespace(fatal_error=None)
    cfg = PipelineConfig(resolve_vulnerable_symbols=False)
    first = TriagePipeline(client, provider, cfg, analysis_manifest=manifest)
    findings = [Finding(finding_id=str(i), cwe="CWE-20", scanner="demo",
                        code_context=CodeContext(file_path="test.txt", start_line=i, snippet="same")) for i in (1, 2)]
    rows = [row(f.finding_id, fingerprint=reuse.fingerprint(f), evidence_manifest=first._decision_manifest(f))
            for f in findings]
    assert rows[0].fingerprint == rows[1].fingerprint and rows[0].evidence_manifest != rows[1].evidence_manifest
    rows[1].challenge = {"survives": False}
    cfg.baseline_report = [str(audit.write_jsonl(run(r), tmp_path / f"{i}.jsonl")) for i, r in enumerate(rows)]
    pipeline = TriagePipeline(client, provider, cfg, analysis_manifest=manifest)
    pipeline._triage_one = Mock(return_value=row("2", label="unknown", manual=True))
    assert pipeline.triage_one(findings[0]).reused
    assert not pipeline.triage_one(findings[1]).reused
    assert pipeline._triage_one.call_count == 1


@pytest.mark.parametrize(("kind", "cwe"), [("weakness", "CWE-117"), ("dependency", "CWE-20"),
                                         ("business_logic", "CWE-639")])
def test_second_pass_has_only_its_own_output_contract(kind, cwe):
    primary, _ = registry.render_system(cwe, kind=kind)
    assert primary.count("## Return one JSON object") == 1
    mock = SimpleNamespace(cwe=cwe, dependency=kind == "dependency")
    system, _ = verify._render_prompt(mock, row().verdict, "saved")
    assert "## Return one JSON object" not in system and "verdict_survives" in system


@pytest.mark.parametrize("reply", ['{"verdict_survives":true}',
                                    '{"verdict_survives":false,"verdict_survives":true,"claims":[],"counter_evidence":[]}',
                                    '{"verdict_survives":true,"claims":["open"],"counter_evidence":[]}'])
def test_bad_challenge_cannot_authorize_closure(reply):
    client = Mock()
    client.complete.return_value = LLMResponse(reply, "test")
    result = verify.challenge(client, Mock(), row().verdict, "saved", VerificationConfig(), 1, prompt=("test", "x"))
    assert result.error and not result.survives
    assert result.response is client.complete.return_value


def test_automatic_combined_queue_uses_current_phases_and_preserves_package_task(tmp_path):
    from appsec_triage.cli.common import _write_queue
    from appsec_triage.config import TriageQueueConfig

    cfg = TriageQueueConfig(min_score=0, review_budget_pct=100)
    sca = SCASummary(package="public-example", installed_version="1.0", fixed_in="1.2")
    main = run(row(), row("lib", "confirmed", kind="dependency", sca=sca))
    separate = run(row("idor", "confirmed", cwe="CWE-639", kind="business_logic"))
    path = _write_queue(tmp_path, main, separate, cfg, incomplete=False)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["summary"]["run_id"] == "test" and not payload["summary"]["incomplete"]
    assert set(payload["summary"]["automation_by_group"]) == {"sast", "sca", "idor"}
    actions = {r["finding_id"]: r for r in payload["queue"]}
    assert actions["lib"]["action"] == "remediate" and actions["lib"]["fixed_in"] == "1.2"
    assert actions["idor"]["action"] == "review" and "a" not in actions
    _write_queue(tmp_path, main, None, cfg, incomplete=True)
    updated = json.loads(path.read_text(encoding="utf-8"))
    assert updated["summary"]["incomplete"]
    assert set(updated["summary"]["automation_by_group"]) == {"sast", "sca"}
    with pytest.raises(ValueError, match="duplicate"):
        _write_queue(tmp_path, main, run(row()), cfg, incomplete=False)
