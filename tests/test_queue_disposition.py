"""Administrative queue behavior for previously saved decisions."""

import json

import pytest

from appsec_triage.config import TriageQueueConfig
from appsec_triage.models import EvidenceClass, SCASummary, TriageRecord, Verdict
from appsec_triage.prioritize import build


def _record(fid: str, verdict: str, *, review=False, cwe="CWE-20", **kwargs) -> TriageRecord:
    return TriageRecord(
        finding_id=fid,
        cwe=cwe,
        file_path="example",
        rule_id="rule",
        verdict=Verdict(
            verdict=verdict,
            evidence_class=EvidenceClass.identifier_only,
            confidence=0.9,
            requires_human_review=review,
        ),
        **kwargs,
    )


def test_closed_fp_does_not_consume_a_review_or_hide_pending_decisions():
    rows = [
        _record("closed", "false_positive"),
        _record("pending", "false_positive", review=True),
        _record("action", "confirmed"),
        _record("manual", "confirmed", review=True),
        _record("out", "false_positive", decided_by="scope"),
    ]
    queue = build(rows, TriageQueueConfig(min_score=0, review_budget_pct=100))
    assert {i.record.finding_id for i in queue.to_decide} == {"pending", "manual"}
    assert [i.record.finding_id for i in queue.to_do] == ["action"]
    assert queue.to_do[0].as_dict()["action"] == "remediate"
    summary = queue.summary()
    assert summary["total_findings"] == 4
    assert summary["excluded"] == summary["auto_closed"] == 1
    assert summary["findings_behind_review_items"] == 3
    assert summary["findings_needing_a_decision"] == 2
    assert summary["findings_needing_an_action"] == 1
    assert summary["manual_share_pct"] == 50


def test_blocked_unassessed_and_failed_rows_never_count_as_automatic():
    rows = [
        _record("blocked", "false_positive", challenge={"unresolved": True}),
        _record("unassessed", "false_positive", applicability_assessed=False, kind="dependency"),
        _record("error", "confirmed", error="failed"),
        _record("unknown", "unknown"),
    ]
    queue = build(rows, TriageQueueConfig(min_score=0, review_budget_pct=100))
    assert not queue.to_do
    assert queue.auto_closed == 0
    assert {i.as_dict()["decision_status"] for i in queue.to_decide} == {
        "blocked", "unassessed", "errors", "unknown"
    }


def test_mandatory_reviews_survive_zero_budget_and_stay_individual():
    rows = [
        _record("a", "confirmed", kind="business_logic", cwe="CWE-639"),
        _record("b", "confirmed", kind="business_logic", cwe="CWE-639"),
        _record("c", "unknown", review=True, overrides=["manual_review_required:CWE-20"]),
        _record("d", "confirmed"),
        _record("e", "unknown", review=True),
    ]
    queue = build(rows, TriageQueueConfig(min_score=100, review_budget_pct=0))
    assert queue.overflowed
    assert {i.record.finding_id for i in queue.to_decide} == {"a", "b", "c"}
    assert all(i.exempt and i.cluster_size == 1 for i in queue.to_decide)
    assert [i.record.finding_id for i in queue.to_do] == ["d"]
    assert [i.record.finding_id for i in queue.deferred] == ["e"]
    assert queue.summary()["deferred_findings"] == 1


def test_reserve_mandatory_review_before_higher_scoring_optional_work():
    rows = [
        _record("optional", "confirmed", review=True),
        _record("required", "unknown", review=True, cwe="CWE-639"),
    ]
    queue = build(rows, TriageQueueConfig(min_score=0, review_budget_pct=50))
    assert not queue.overflowed
    assert [i.record.finding_id for i in queue.to_decide] == ["required"]
    assert [i.record.finding_id for i in queue.deferred] == ["optional"]


def test_saved_dependencies_preserve_package_version_and_all_cluster_ids():
    rows = [
        _record(fid, "confirmed", kind="dependency", sca=SCASummary(package=pkg, installed_version=version))
        for fid, pkg, version in (("a", "p", "1"), ("b", "p", "1"), ("c", "p", "2"), ("d", "q", "1"))
    ]
    queue = build(rows, TriageQueueConfig(review_budget_pct=0))
    assert not queue.overflowed
    assert [i.as_dict()["finding_ids"] for i in queue.to_do] == [["a", "b"], ["c"], ["d"]]
    assert queue.summary()["clusters_collapsed"] == 1
    assert queue.summary()["findings_needing_an_action"] == 4
    assert queue.manual_pct == 0


def _report(path, *records, **metadata):
    rows = [{**record.model_dump(mode="json"), **metadata} for record in records]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8-sig")
    return str(path)


def _queue_cli(*argv):
    from appsec_triage.cli.parser import build_parser

    args = build_parser().parse_args(["queue", *argv])
    return args.func(args)


def test_queue_cli_combines_same_run_phases_and_separates_actions(tmp_path, capsys):
    main = _report(tmp_path / "main.jsonl", _record("a", "false_positive"), run_id="run")
    sca = _report(tmp_path / "sca.jsonl", _record("b", "confirmed", kind="dependency"), run_id="run")
    idor = _report(tmp_path / "idor.jsonl", _record("c", "unknown", kind="business_logic", cwe="CWE-639"),
                   run_id="run")
    out = tmp_path / "queue.json"
    assert _queue_cli(main, "--also", sca, "--also", idor, "-o", str(out)) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["run_id"] == "run"
    assert data["summary"]["report_count"] == 3
    assert data["summary"]["incomplete"] is None
    assert set(data["summary"]["automation_by_group"]) == {"sast", "sca", "idor"}
    assert data["summary"]["auto_closed"] == 1
    assert data["summary"]["manual_share_pct"] == 33.3
    tasks = {item["finding_id"]: item for item in data["queue"]}
    assert set(tasks) == {"b", "c"}
    assert tasks["b"]["action"] == "remediate" and tasks["b"]["review"] is None
    assert tasks["c"]["action"] == "review" and isinstance(tasks["c"]["review"], dict)
    stdout = capsys.readouterr().out
    assert "1 auto-closed" in stdout and "1 ready for remediation" in stdout and "1 need review" in stdout


def test_saved_queue_retains_budget_failure_and_marks_incomplete(tmp_path):
    row = _record("failed", "false_positive")
    row.token_budget = {"refused": True, "requests": 0}
    path = _report(tmp_path / "saved.jsonl", row, run_id="run")
    out = tmp_path / "queue.json"
    assert _queue_cli(path, "-o", str(out)) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["summary"]["incomplete"] is True
    assert result["summary"]["automation_by_group"]["sast"]["review_reasons"]["errors"] == 1
    assert result["summary"]["auto_closed"] == 0
    assert result["queue"][0]["action"] == "review"


@pytest.mark.parametrize(("other_id", "metadata", "error"), [
    ("a", {"run_id": "run", "input_sha256": "first"}, "duplicate finding ID"),
    ("b", {"run_id": "different", "input_sha256": "first"}, "run_id"),
    ("b", {}, "run_id"),
    ("b", {"run_id": "run", "input_sha256": "second"}, "input_sha256"),
])
def test_queue_cli_rejects_duplicate_or_mixed_runs(tmp_path, capsys, other_id, metadata, error):
    main = _report(tmp_path / "main.jsonl", _record("a", "confirmed"), run_id="run", input_sha256="first")
    other = _report(tmp_path / "other.jsonl", _record(other_id, "false_positive"), **metadata)
    out = tmp_path / "queue.json"
    assert _queue_cli(main, "--also", other, "-o", str(out)) == 2
    assert error in capsys.readouterr().err
    assert not out.exists()


def test_queue_cli_warns_on_explicitly_combined_legacy_reports(tmp_path, capsys):
    main = _report(tmp_path / "main.jsonl", _record("a", "confirmed"))
    other = _report(tmp_path / "other.jsonl", _record("b", "false_positive"))
    assert _queue_cli(main, "--also", other) == 0
    assert "legacy reports" in capsys.readouterr().err


def test_queue_cli_rejects_invalid_record_without_echoing_content(tmp_path, capsys):
    path = tmp_path / "invalid.jsonl"
    path.write_text('{"private":"not for the console"}\n', encoding="utf-8")
    assert _queue_cli(str(path)) == 2
    error = capsys.readouterr().err
    assert "invalid.jsonl:1" in error
    assert "not for the console" not in error


def test_queue_cli_cannot_overwrite_an_input_report(tmp_path):
    main = _report(tmp_path / "main.jsonl", _record("a", "confirmed"))
    path = tmp_path / "other.jsonl"
    other = _report(path, _record("b", "false_positive"))
    before = path.read_bytes()
    assert _queue_cli(main, "--also", other, "-o", other) == 2
    assert path.read_bytes() == before
