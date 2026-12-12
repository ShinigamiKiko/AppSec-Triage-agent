"""Offline accounting tests. Inputs are saved decisions, independent of any model."""

import pytest

from appsec_triage.evals.metrics import compare, score
from appsec_triage.models import SCASummary, TriageRecord, Verdict


def row(fid, prediction="false_positive", *, kind="weakness", cwe=None, review=False, question=None, **extra):
    return TriageRecord(
        finding_id=fid, kind=kind, cwe=cwe, file_path="example",
        verdict=Verdict(
            verdict=prediction, confidence=0.8, evidence_class="IDENTIFIER_ONLY",
            requires_human_review=review, blocking_question=question,
        ),
        **extra,
    )


def test_automatic_decision_and_closing_a_false_positive_are_distinct():
    rows = [row("a"), row("b"), row("c", "confirmed"), row("d", "confirmed"),
            row("e", "confirmed", review=True), row("f", "unknown", review=True)]
    labels = {r.finding_id: r.verdict.verdict.value for r in rows}
    card = score(rows, labels, "offline", "example")
    result = compare([card])
    stats = result["detail"]["offline"]["automation"]
    assert stats == result["ranking"][0]["automation"]
    assert stats["sast"] == stats["overall"]
    assert stats["sast"]["expected"] == 5
    assert stats["sast"]["expected_unknown"] == 1
    assert stats["sast"]["manual"] == 1
    assert stats["sast"]["correct_automatic"] == 4
    assert stats["sast"]["correct_automatic_false_positive"] == 2
    assert stats["sast"]["correct_automatic_confirmed"] == 2
    assert stats["sast"]["accuracy_among_decided_pct"] == 100
    assert stats["sast"]["automatic_accuracy_pct"] == 100
    assert stats["sast"]["correct_automatic_share_pct"] == 80
    assert stats["sast"]["target_met"] is True
    assert stats["sca"]["target_met"] is False
    assert stats["sca"]["correct_automatic_share_pct"] is None
    assert card.correct_without_review == 4
    assert card.correct_decisions == card.evaluated_decisions == 5
    assert card.agree_all == 6


@pytest.mark.parametrize(("prediction", "truth", "false_closures"), [
    ("false_positive", "confirmed", 1), ("confirmed", "false_positive", 0),
])
def test_one_wrong_automatic_decision_fails_at_80_percent(prediction, truth, false_closures):
    rows = [row(str(i)) for i in range(4)]
    labels = {r.finding_id: "false_positive" for r in rows}
    rows.append(row("wrong", prediction))
    labels["wrong"] = truth
    stats = score(rows, labels, "offline", "example").as_dict()["automation"]["sast"]
    assert stats["automation_coverage_pct"] == 100
    assert stats["correct_automatic_share_pct"] == 80
    assert stats["wrong_automatic"] == 1
    assert stats["automatic_false_closures"] == false_closures
    assert stats["target_met"] is False


@pytest.mark.parametrize(("bad_row", "status"), [
    (row("b", error="timeout"), "errors"),
    (row("b", decided_by="error"), "errors"),
    (row("b", token_budget={"refused": True}), "errors"),
    (row("b", challenge={"error": "timeout"}), "errors"),
    (row("b", challenge={"unresolved": ["pending"]}), "blocked"),
    (row("b", challenge={"survives": False}), "blocked"),
    (row("b", question="pending?"), "blocked"),
    (row("b", kind="dependency", sca=SCASummary(problems=["pending"])), "blocked"),
    (row("b", applicability_assessed=False), "unassessed"),
    (row("b", decided_by="scope"), "excluded"),
    (row("b", "unknown"), "unknown"),
])
def test_unfinished_results_stay_in_the_denominator(bad_row, status):
    card = score([row("a"), bad_row], {"a": "false_positive", "b": "false_positive"}, "offline", "example")
    stats = card.as_dict()["automation"]["overall"]
    assert stats["expected"] == 2
    assert stats[status] == 1
    assert stats["correct_automatic_share_pct"] == 50
    assert card.correct_without_review == card.correct_decisions == card.agree_all == 1


def test_planned_groups_count_all_missing_rows_and_respect_idor_review_policy():
    rows = [
        row("a"), row("b", kind="dependency", cwe="CWE-639"),
        row("c", kind="business_logic", cwe="CWE-639"), row("d", "confirmed", cwe="639"),
        row("e", kind="business_logic", cwe="CWE-200"),
    ]
    labels = {r.finding_id: r.verdict.verdict.value for r in rows}
    labels.update(ab="confirmed", cd="false_positive", ef="false_positive")
    card = score(rows, labels, "offline", "example", expected_groups={"ab": "sast", "cd": "sca", "ef": "idor"})
    stats = card.as_dict()["automation"]
    assert stats["overall"]["expected"] == 8
    assert stats["overall"]["missing_results"] == 3
    assert stats["sast"]["expected"] == stats["sca"]["expected"] == 2
    assert stats["idor"]["expected"] == 3
    assert stats["idor"]["manual"] == 1
    assert stats["idor"]["correct_decisions"] == 2
    assert stats["other"]["expected"] == 1
    for group in ("sast", "sca", "idor"):
        assert stats[group]["missing_results"] == 1
        assert stats[group]["correct_automatic"] == 1
        assert stats[group]["target_met"] is False


@pytest.mark.parametrize(("label", "extra", "reason"), [
    ("confirmed", [], "missing_results"),
    ("unknown", [], "missing_unknown"),
    ("confirmed", [row("extra", error="timeout")], "errors"),
    ("confirmed", [row("extra", decided_by="scope")], "excluded"),
    ("unknown", [row("extra")], "unexpected_automatic"),
])
def test_lost_excluded_or_unexpected_automatic_cases_cannot_pass_even_above_target(label, extra, reason):
    rows = [row(str(i)) for i in range(5)]
    labels = {r.finding_id: "false_positive" for r in rows}
    labels["extra"] = label
    card = score(rows + extra, labels, "offline", "example", expected_sast_ids=set(labels))
    stats = card.as_dict()["automation"]["sast"]
    assert stats[reason] == 1
    assert stats["correct_automatic_share_pct"] > 80
    assert stats["target_met"] is False


def test_missing_group_ambiguity_prevents_an_unjustified_group_pass():
    card = score([row("a")], {"a": "false_positive", "b": "confirmed"}, "offline", "example")
    stats = card.as_dict()["automation"]
    assert stats["overall"]["expected"] == 2
    assert stats["unattributed"]["missing_results"] == 1
    assert stats["sast"]["target_met"] is False


@pytest.mark.parametrize(("answer", "passed"), [
    (row("b", "unknown", review=True, question="Please provide rules.txt."), True),
    (row("b", "unknown", review=True, question="Please provide another.txt."), False),
    (row("b", "unknown", review=True), False),
    (row("b", "unknown", review=True, question="rules.txt", error="timeout"), False),
    (row("b", "unknown", review=True, question="rules.txt", challenge={"unresolved": ["pending"]}), False),
    (row("b", "unknown", question="rules.txt"), False),
    (row("b", "confirmed", review=True), False),
])
def test_required_abstention_must_satisfy_the_same_checks_as_agreement(answer, passed):
    card = score([row("a"), answer], {"a": "false_positive", "b": "unknown"}, "offline", "example",
                 expected_question_files={"b": "rules.txt"})
    stats = card.as_dict()["automation"]["overall"]
    assert stats["correct_automatic_share_pct"] == 100
    assert card.missing_evidence_cases["b"]["passed"] is passed
    assert stats["failed_abstentions"] == int(not passed)
    assert stats["target_met"] is passed
    assert card.agree_all == 1 + int(passed)


def test_by_kind_only_credits_completed_dependency_closures():
    def dependency(fid, **extra):
        return row(fid, kind="dependency", sca=SCASummary(outcome="version_unaffected"), **extra)

    rows = [dependency("a", decided_by="heuristics"), dependency("b", decided_by="policy", review=True),
            dependency("c", decided_by="llm", model="example"), dependency("d", decided_by="policy", error="timeout")]
    labels = {r.finding_id: "false_positive" for r in rows}
    card = score(rows, labels, "offline", "example")
    assert card.as_dict()["by_kind"]["dependency"]["closed_without_model"] == 1


def test_ranking_protects_against_mistakes_before_rewarding_coverage():
    labels = {str(i): "false_positive" for i in range(5)}
    good = [row(str(i)) for i in range(4)]
    unsafe = score(good + [row("4", "confirmed")], labels, "unsafe", "example")
    selective = score([good[0]] + [row(str(i), "unknown", review=True) for i in range(1, 5)],
                      labels, "selective", "example")
    covered = score(good + [row("4", "confirmed", review=True)], labels, "covered", "example")
    ranking = compare([unsafe, selective, covered])["ranking"]
    assert [entry["provider"] for entry in ranking] == ["covered", "selective", "unsafe"]


def test_target_uses_unrounded_counts_and_validated_inputs():
    rows = [row("a"), row("b"), row("c", review=True)]
    labels = {r.finding_id: "false_positive" for r in rows}
    stats = score(rows, labels, "offline", "example", target_pct=66.7).as_dict()["automation"]["sast"]
    assert stats["correct_automatic_share_pct"] == 66.7
    assert stats["target_met"] is False
    with pytest.raises(ValueError, match="target_pct"):
        score(rows, labels, "offline", "example", target_pct=101)
    with pytest.raises(ValueError, match="invalid label"):
        score(rows, {"a": "typo"}, "offline", "example")
    with pytest.raises(ValueError, match="invalid automation group"):
        score(rows, labels, "offline", "example", expected_groups={"a": "overall"})
    with pytest.raises(ValueError, match="duplicate scored"):
        score(rows + rows, labels, "offline", "example")


@pytest.mark.parametrize(("total", "automatic", "required_80", "required_90"), [
    (6, 4, 5, 6), (10, 8, 8, 9), (10, 9, 8, 9), (10, 10, 8, 9), (11, 10, 9, 10),
])
def test_milestones_round_requirements_up_and_preserve_custom_target(total, automatic, required_80, required_90):
    rows = [row(str(i), review=i >= automatic) for i in range(total)]
    labels = {r.finding_id: "false_positive" for r in rows}
    result = score(rows, labels, "offline", "example", target_pct=85).as_dict()
    group = result["automation"]["sast"]
    assert group["target_pct"] == 85
    assert group["target_met"] is result["target_met"] is (automatic * 100 >= 85 * total)
    for level, required in (("80", required_80), ("90", required_90)):
        milestone = group["milestones"][level]
        assert milestone["required"] == required
        assert milestone["remaining"] == max(0, required - automatic)
        assert milestone["met"] is result["milestones"][level]["met"] is (automatic >= required)
        assert milestone["possible_under_policy"] is True
        assert result["automation"]["sca"]["milestones"][level]["possible_under_policy"] is None


@pytest.mark.parametrize("truth", ["confirmed", "unknown"])
def test_invalid_automatic_closure_blocks_both_milestones_even_above_90(truth):
    rows = [row(str(i)) for i in range(10)] + [row("wrong")]
    labels = {r.finding_id: "false_positive" for r in rows}
    labels["wrong"] = truth
    result = score(rows, labels, "offline", "example").as_dict()
    group = result["automation"]["sast"]
    assert group["correct_automatic_share_pct"] > 90
    for level in ("80", "90"):
        assert group["milestones"][level]["remaining"] == 0
        assert group["milestones"][level]["met"] is False
        assert result["milestones"][level]["met"] is False


def test_milestones_require_each_represented_group_to_meet_its_own_threshold():
    rows = [row(f"sast-{i}") for i in range(10)]
    rows += [row(f"sca-{i}", kind="dependency", review=i == 4) for i in range(5)]
    rows.append(row("idor", kind="business_logic", cwe="CWE-639"))
    labels = {r.finding_id: "false_positive" for r in rows}
    result = score(rows, labels, "offline", "example", target_pct=90).as_dict()
    groups = result["automation"]
    assert groups["overall"]["milestones"]["90"]["met"] is True
    assert groups["sast"]["milestones"]["90"]["met"] is True
    assert groups["idor"]["milestones"]["90"]["met"] is True
    assert groups["sca"]["milestones"]["90"]["met"] is False
    assert result["milestones"]["80"]["met"] is True
    assert result["milestones"]["90"]["met"] is result["target_met"] is False


def test_correct_mandatory_idor_review_makes_both_milestones_unattainable():
    rows = [row(str(i), kind="business_logic", cwe="CWE-639") for i in range(3)]
    rows.append(row("manual", "confirmed", kind="business_logic", cwe="CWE-639"))
    labels = {r.finding_id: r.verdict.verdict.value for r in rows}
    result = score(rows, labels, "offline", "example").as_dict()
    group = result["automation"]["idor"]
    assert group["correct_decisions"] == 4
    assert group["correct_automatic"] == 3
    assert group["manual"] == 1
    for level in ("80", "90"):
        milestone = group["milestones"][level]
        assert milestone["required"] == 4
        assert milestone["remaining"] == 1
        assert milestone["possible_under_policy"] is False
        assert milestone["met"] is result["milestones"][level]["met"] is False


def test_planned_reviews_limit_coverage_even_if_records_are_missing():
    labels = {"missing": "confirmed", "custom": "confirmed", "present": "false_positive"}
    rows = [row("custom", "confirmed", cwe="CWE-20"), row("present")]
    stats = score(rows, labels, "offline", "example", expected_groups={"missing": "sast"},
                  expected_cwes={"missing": "CWE-78"}, manual_review_cwes=["20"]).as_dict()["automation"]["sast"]
    assert stats["mandatory_reviews_on_expected_confirmations"] == 2
    assert stats["policy_upper_bound_pct"] == 33.3
    assert stats["correct_automatic"] == 1
    assert stats["milestones"]["80"]["possible_under_policy"] is False


def test_mixed_groups_round_up_separately_and_cannot_offset_each_others_shortfall():
    rows = [row(str(i)) for i in range(10)] + [row("x", kind="dependency", review=True)]
    labels = {r.finding_id: "false_positive" for r in rows}
    result = score(rows, labels, "offline", "example").as_dict()
    assert result["automation"]["overall"]["milestones"]["90"]["remaining"] == 0
    assert result["milestones"]["90"]["remaining"] == 1
    assert not result["milestones"]["90"]["met"]
    assert result["milestones"]["80"]["remaining"] == 1
