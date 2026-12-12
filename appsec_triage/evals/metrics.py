"""Scoring against a labelled corpus."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from ..automation import automation_group, decision_status
from ..models import TriageRecord, VerdictLabel
from ..review_policy import DEFAULT_MANUAL_REVIEW_CWES, normalize_cwe
from ..sca.verdict import CVEDecision, CVEVerdict

_BINARY = {"confirmed", "false_positive"}
_MILESTONES = (80, 90)
_GROUPS = ("sast", "sca", "idor", "other")
_STATUSES = ("automatic", "manual", "unknown", "blocked", "unassessed", "errors", "excluded", "missing_results")


@dataclass(slots=True)
class _AutomationStats:
    """Partition all expected binary labels. Expected abstentions are independent safety checks."""

    states: Counter[str] = field(default_factory=Counter)
    correct: Counter[str] = field(default_factory=Counter)
    correct_manual: int = 0
    automatic_false_closures: int = 0
    expected_unknown: int = 0
    failed_abstentions: int = 0
    unexpected_automatic: int = 0
    missing_unknown: int = 0
    excluded_unknown: int = 0
    mandatory_reviews: int = 0

    def add(self, truth: str, status: str, correct: bool, mandatory: bool) -> None:
        if truth == "unknown":
            self.expected_unknown += 1
            self.failed_abstentions += int(not correct)
            self.unexpected_automatic += int(status == "automatic")
            self.missing_unknown += int(status == "missing_results")
            self.excluded_unknown += int(status == "excluded")
            return
        self.states[status] += 1
        self.mandatory_reviews += int(mandatory)
        if status == "manual" and correct:
            self.correct_manual += 1
        if status == "automatic":
            if correct:
                self.correct[truth] += 1
            elif truth == "confirmed":
                self.automatic_false_closures += 1

    def as_dict(self, target_pct: float, *, complete_groups: bool = True) -> dict:
        expected = self.states.total()
        automatic = self.states["automatic"]
        correct = self.correct.total()
        decided = automatic + self.states["manual"]
        # A rounded 80.0% can still be below target. No wrong automatic
        # decision, including one on an abstention test, can pass the gate.
        valid = bool(
            expected and complete_groups and correct == automatic and not self.failed_abstentions
            and not self.states["missing_results"] and not self.states["excluded"] and not self.states["errors"]
        )
        maximum = expected - self.mandatory_reviews
        milestones = {}
        for pct in _MILESTONES:
            required = (expected * pct + 99) // 100
            milestones[str(pct)] = {
                "required": required,
                "remaining": max(0, required - correct),
                "met": valid and correct >= required,
                "possible_under_policy": maximum >= required if expected and complete_groups else None,
            }
        return {
            "expected": expected,
            **{name: self.states[name] for name in _STATUSES},
            "decided": decided,
            "correct_decisions": correct + self.correct_manual,
            "accuracy_among_decided_pct": _pct(correct + self.correct_manual, decided),
            "correct_automatic": correct,
            "correct_automatic_confirmed": self.correct["confirmed"],
            "correct_automatic_false_positive": self.correct["false_positive"],
            "correct_auto_closed_fp_share_pct": _pct(self.correct["false_positive"], expected),
            "wrong_automatic": automatic - correct,
            "automatic_false_closures": self.automatic_false_closures,
            "expected_unknown": self.expected_unknown,
            "failed_abstentions": self.failed_abstentions,
            "unexpected_automatic": self.unexpected_automatic,
            "missing_unknown": self.missing_unknown,
            "excluded_unknown": self.excluded_unknown,
            "automation_coverage_pct": _pct(automatic, expected),
            "automatic_accuracy_pct": _pct(correct, automatic),
            "correct_automatic_share_pct": _pct(correct, expected),
            "mandatory_reviews_on_expected_confirmations": self.mandatory_reviews,
            "policy_upper_bound_pct": _pct(maximum, expected),
            "milestones": milestones,
            "target_pct": target_pct,
            "target_met": valid and 100 * correct >= target_pct * expected,
        }


def _kind_bucket() -> dict:
    return {"n": 0, "decided": 0, "agree_decided": 0, "unknown": 0,
            "dangerous_misses": [], "false_alarms": [],
            "closed_without_model": 0, "dangerous_closures_without_model": [], "routes": {}}


def _closed_by_chain(record: TriageRecord) -> bool:
    """The dependency chain closed it on its own — no verdict call was made."""
    if (record.sca is None or not record.sca.outcome or record.model
            or record.decided_by not in {"heuristics", "policy"}
            or record.verdict.verdict is not VerdictLabel.false_positive):
        return False
    try:
        return CVEDecision(CVEVerdict(record.sca.outcome), "").closes
    except ValueError:
        return False


@dataclass(slots=True)
class Scorecard:
    provider: str
    model: str
    total: int = 0
    decided: int = 0
    agree_all: int = 0
    agree_decided: int = 0
    unknown_count: int = 0
    unknown_due_to_error: int = 0
    dangerous_misses: list[str] = field(default_factory=list)
    false_alarms: list[str] = field(default_factory=list)
    by_cwe: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(lambda: {"n": 0, "agree": 0, "decided": 0, "agree_decided": 0}))
    schema_failures: int = 0
    overridden: int = 0
    latencies_ms: list[int] = field(default_factory=list)
    cost_usd: float = 0.0
    calibration: dict[str, dict[str, int]] = field(
        default_factory=lambda: defaultdict(lambda: {"n": 0, "correct": 0})
    )
    explained: int = 0
    with_dataflow: int = 0
    with_symbol: int = 0
    unknowns_with_blocking_question: int = 0
    missing_evidence_cases: dict[str, dict] = field(default_factory=dict)
    by_kind: dict[str, dict] = field(default_factory=lambda: defaultdict(_kind_bucket))
    expected_decisions: int = 0
    evaluated_decisions: int = 0
    correct_decisions: int = 0
    correct_without_review: int = 0
    missing_results: list[str] = field(default_factory=list)
    target_pct: float = 80.0
    automation: dict[str, _AutomationStats] = field(default_factory=lambda: {
        group: _AutomationStats() for group in ("overall", "sast", "sca", "idor")
    })
    sast: dict = field(default_factory=lambda: {
        "in_scope": 0, "automatic": 0, "correct_automatic": 0,
        "manual_or_unknown": 0, "automatic_false_closures": 0, "excluded": 0, "missing_results": 0,
    })

    def as_dict(self) -> dict:
        lat = sorted(self.latencies_ms)
        groups = {
            group: stats.as_dict(
                self.target_pct, complete_groups=group == "overall" or "unattributed" not in self.automation,
            )
            for group, stats in self.automation.items()
        }
        # Round within each group. Nine successes in one group cannot pay for
        # a missing decision in another, even if the combined percentage passes.
        active = [g for name, g in groups.items() if name != "overall" and g["expected"]]
        milestones = {}
        for key, overall in groups["overall"]["milestones"].items():
            parts = [g["milestones"][key] for g in active]
            milestones[key] = {
                "required": sum(p["required"] for p in parts),
                "remaining": sum(p["remaining"] for p in parts),
                "met": overall["met"] and all(p["met"] for p in parts),
                "possible_under_policy": (all(p["possible_under_policy"] for p in parts)
                                          if parts and "unattributed" not in groups else None),
            }
        return {
            "provider": self.provider,
            "model": self.model,
            "total": self.total,
            "agreement_all": _pct(self.agree_all, self.total),
            "automation": groups,
            "milestones": milestones,
            # Passing a large group must not conceal a failed smaller group.
            "target_met": groups["overall"]["target_met"] and all(
                group["target_met"] for group in groups.values() if group["expected"]
            ),
            "sast_automation": {
                **self.sast,
                "automation_coverage_pct": _pct(self.sast["automatic"], self.sast["in_scope"]),
                "automatic_accuracy_pct": _pct(self.sast["correct_automatic"], self.sast["automatic"]),
                "correct_automatic_share_pct": _pct(self.sast["correct_automatic"], self.sast["in_scope"]),
            },
            "agreement_decided": _pct(self.agree_decided, self.decided),
            "abstention_rate": _pct(self.unknown_count, self.total),
            "unknown_due_to_error": self.unknown_due_to_error,
            "decision_target": {
                "expected_confirmed_or_false_positive": self.expected_decisions,
                "decided": self.evaluated_decisions,
                "correct": self.correct_decisions,
                "correct_without_human_review": self.correct_without_review,
                "coverage_pct": _pct(self.evaluated_decisions, self.expected_decisions),
                "correct_pct_of_all_expected": _pct(self.correct_decisions, self.expected_decisions),
                "accuracy_among_decided_pct": _pct(self.correct_decisions, self.evaluated_decisions),
                "missing_labelled_results": self.missing_results,
            },
            "dangerous_misses": len(self.dangerous_misses),
            "dangerous_miss_ids": self.dangerous_misses[:20],
            "false_alarms": len(self.false_alarms),
            "schema_failures": self.schema_failures,
            "missing_evidence_cases": self.missing_evidence_cases,
            "overridden_by_post_validation": self.overridden,
            "latency_ms": {
                "p50": lat[len(lat) // 2] if lat else None,
                "p95": lat[int(len(lat) * 0.95)] if lat else None,
            },
            "cost_usd": round(self.cost_usd, 4),
            "calibration": {
                bucket: {
                    "n": s["n"],
                    "actual_accuracy": _pct(s["correct"], s["n"]),
                }
                for bucket, s in sorted(self.calibration.items())
            },
            "explanation_coverage": {
                "confidence_rationale": _pct(self.explained, self.total),
                "dataflow_reconstructed": _pct(self.with_dataflow, self.total),
                "vulnerable_symbol_named": _pct(self.with_symbol, self.total),
                "unknowns_with_blocking_question": _pct(self.unknowns_with_blocking_question, self.unknown_count),
            },
            "by_cwe": {
                cwe: {
                    "n": s["n"],
                    "agreement_all": _pct(s["agree"], s["n"]),
                    "agreement_decided": _pct(s["agree_decided"], s["decided"]),
                }
                for cwe, s in sorted(self.by_cwe.items(), key=lambda kv: -kv[1]["n"])
            },
            "by_kind": {
                kind: {
                    "n": s["n"],
                    "agreement_decided": _pct(s["agree_decided"], s["decided"]),
                    "abstention_rate": _pct(s["unknown"], s["n"]),
                    "dangerous_misses": len(s["dangerous_misses"]),
                    "dangerous_miss_ids": s["dangerous_misses"][:20],
                    "false_alarms": len(s["false_alarms"]),
                    "closed_without_model": s["closed_without_model"],
                    "dangerous_closures_without_model": len(s["dangerous_closures_without_model"]),
                    "dangerous_closure_ids": s["dangerous_closures_without_model"][:20],
                    "routes": dict(s["routes"]),
                }
                for kind, s in sorted(self.by_kind.items())
            },
        }


def _pct(num: int, den: int) -> float | None:
    return round(100 * num / den, 1) if den else None


def _bucket(confidence: float) -> str:
    """The three measured bands, matching calibration.Calibration.band."""
    if confidence >= 0.75:
        return "high"
    return "medium" if confidence >= 0.5 else "low"


def _asks_for_file(question: str, expected: str) -> bool:
    path = expected.replace("\\", "/")
    names = {path, path.rsplit("/", 1)[-1]}
    for word in re.findall(r"[\w./-]+", question.replace("\\", "/")):
        reference = word.rstrip(".").removeprefix("./")
        if reference in names or reference.endswith("/" + path):
            return True
    return False


def score(records: Iterable[TriageRecord], labels: dict[str, str], provider: str, model: str, *,
          expected_question_files: dict[str, str] | None = None,
          expected_sast_ids: set[str] | None = None,
          expected_groups: dict[str, str] | None = None,
          expected_cwes: dict[str, str] | None = None,
          manual_review_cwes: Iterable[str] = (),
          target_pct: float = 80.0) -> Scorecard:
    """Score final records against the planned labels, including any lost results.

    Pass expected_groups by finding ID to attribute missing results and keep
    each group's denominator independent of the submitted verdicts.
    """
    if not 0 <= target_pct <= 100:
        raise ValueError("target_pct must be between 0 and 100")
    groups = expected_groups or {}
    cwes = expected_cwes or {}
    mandatory_cwes = set(DEFAULT_MANUAL_REVIEW_CWES)
    mandatory_cwes.update(normalize_cwe(cwe) for cwe in manual_review_cwes)
    mandatory_cwes.discard("")
    for fid, label in labels.items():
        if label not in _BINARY and label != "unknown":
            raise ValueError(f"invalid label for {fid}: {label}")
        if fid in groups and groups[fid] not in _GROUPS:
            raise ValueError(f"invalid automation group for {fid}: {groups[fid]}")
    card = Scorecard(provider=provider, model=model, target_pct=target_pct)
    card.expected_decisions = sum(v in _BINARY for v in labels.values())

    def count(group: str, truth: str, status: str, correct: bool, mandatory: bool) -> None:
        card.automation["overall"].add(truth, status, correct, mandatory)
        if group not in card.automation:
            card.automation[group] = _AutomationStats()
        card.automation[group].add(truth, status, correct, mandatory)

    seen = set()
    for fid, path in (expected_question_files or {}).items():
        if labels.get(fid) != "unknown" or not isinstance(path, str) or not path.strip():
            raise ValueError(f"{fid}: expected_question_file needs an unknown label and a path")
        card.missing_evidence_cases[fid] = {"expected_file": path, "verdict": None, "question": None, "passed": False}

    for r in records:
        truth = labels.get(r.finding_id)
        if truth is None:
            continue
        if r.finding_id in seen:
            raise ValueError(f"duplicate scored finding id: {r.finding_id}")
        seen.add(r.finding_id)
        predicted = r.verdict.verdict
        status = decision_status(r)
        group = groups.get(r.finding_id, automation_group(r.kind, r.cwe))
        requires_review = group == "idor" or normalize_cwe(cwes.get(r.finding_id, r.cwe)) in mandatory_cwes
        if status == "automatic" and predicted is VerdictLabel.confirmed and requires_review:
            status = "manual"
        correct = predicted.value == truth and status in {"automatic", "manual", "unknown"}
        if truth == "unknown":
            correct = correct and r.verdict.requires_human_review
            if r.finding_id in card.missing_evidence_cases:
                case = card.missing_evidence_cases[r.finding_id]
                question = r.verdict.blocking_question or ""
                correct = correct and _asks_for_file(question, case["expected_file"])
                case.update(verdict=predicted.value, question=question, passed=correct)
        count(group, truth, status, correct, truth == "confirmed" and requires_review)
        if truth in _BINARY and status in {"automatic", "manual"}:
            card.evaluated_decisions += 1
            if predicted.value == truth:
                card.correct_decisions += 1
                card.correct_without_review += int(status == "automatic")
        cwe = r.cwe or "unclassified"
        bucket = card.by_cwe[cwe]

        card.total += 1
        bucket["n"] += 1
        kind = card.by_kind[r.kind]
        kind["n"] += 1
        closed_by_chain = status == "automatic" and _closed_by_chain(r)
        if closed_by_chain:
            kind["closed_without_model"] += 1
        if r.sca is not None and r.sca.route:
            kind["routes"][r.sca.route] = kind["routes"].get(r.sca.route, 0) + 1
        if r.error:
            card.schema_failures += 1
        if r.overrides:
            card.overridden += 1
        if r.latency_ms:
            card.latencies_ms.append(r.latency_ms)
        card.cost_usd += r.cost_usd or 0.0

        failed_unknown = predicted is VerdictLabel.unknown and status == "errors"
        if r.kind == "weakness":
            if r.decided_by == "scope":
                card.sast["excluded"] += 1
            else:
                card.sast["in_scope"] += 1
                if status == "automatic":
                    card.sast["automatic"] += 1
                    card.sast["correct_automatic"] += int(correct)
                    card.sast["automatic_false_closures"] += int(
                        truth == "confirmed" and predicted is VerdictLabel.false_positive
                    )
                else:
                    card.sast["manual_or_unknown"] += 1
        if correct:
            card.agree_all += 1
            bucket["agree"] += 1

        if r.verdict.confidence_rationale.strip():
            card.explained += 1
        if r.verdict.dataflow:
            card.with_dataflow += 1
        if r.verdict.vulnerable_symbol:
            card.with_symbol += 1

        if predicted is not VerdictLabel.unknown:
            cal = card.calibration[_bucket(r.verdict.confidence)]
            cal["n"] += 1
            cal["correct"] += int(correct)

        if predicted is VerdictLabel.unknown:
            card.unknown_count += 1
            card.unknown_due_to_error += int(failed_unknown)
            kind["unknown"] += 1
            if r.verdict.blocking_question and not failed_unknown:
                card.unknowns_with_blocking_question += 1
        else:
            card.decided += 1
            bucket["decided"] += 1
            kind["decided"] += 1
            if correct:
                card.agree_decided += 1
                bucket["agree_decided"] += 1
                kind["agree_decided"] += 1
            elif truth == "confirmed" and predicted is VerdictLabel.false_positive:
                card.dangerous_misses.append(r.finding_id)
                kind["dangerous_misses"].append(r.finding_id)
                if closed_by_chain:
                    kind["dangerous_closures_without_model"].append(r.finding_id)
            elif truth == "false_positive" and predicted is VerdictLabel.confirmed:
                card.false_alarms.append(r.finding_id)
                kind["false_alarms"].append(r.finding_id)

    card.missing_results = sorted(labels.keys() - seen)
    for fid in card.missing_results:
        planned_sast = expected_sast_ids is not None and fid in expected_sast_ids
        group = groups.get(fid, "sast" if planned_sast else "unattributed")
        mandatory = labels[fid] == "confirmed" and (group == "idor" or normalize_cwe(cwes.get(fid)) in mandatory_cwes)
        count(group, labels[fid], "missing_results", False, mandatory)
        if planned_sast or group == "sast":
            card.sast["missing_results"] += 1
            card.sast["in_scope"] += 1
            card.sast["manual_or_unknown"] += 1
    return card


def compare(cards: list[Scorecard]) -> dict:
    """Keep incorrect automatic decisions ahead of coverage in the sort criteria."""
    def rank(summary: dict) -> tuple:
        auto = summary["automation"]["overall"]
        mistakes = auto["wrong_automatic"] + auto["unexpected_automatic"]
        share = auto["correct_automatic"] / auto["expected"] if auto["expected"] else -1
        return (bool(mistakes), not summary["target_met"], not summary["milestones"]["90"]["met"],
                -share, mistakes, summary["dangerous_misses"],
                -(summary["agreement_decided"] or 0))

    ranked = sorted((card.as_dict() for card in cards), key=rank)
    return {
        "ranking": [
            {
                **{key: summary[key] for key in (
                    "provider", "model", "agreement_decided", "abstention_rate", "sast_automation",
                    "automation", "target_met", "milestones", "dangerous_misses", "cost_usd",
                )},
                "p95_ms": summary["latency_ms"]["p95"],
            }
            for summary in ranked
        ],
        "detail": {summary["provider"]: summary for summary in ranked},
        "note": (
            "Prefer zero incorrect automatic decisions, then meeting the target and a higher correct "
            "automatic share across all expected decisions. Review each dangerous miss individually."
        ),
    }
