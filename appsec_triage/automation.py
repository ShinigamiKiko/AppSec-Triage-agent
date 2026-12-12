"""Disposition of existing decisions, shared by reports, queue, reuse and benchmarks."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from .models import TriageRecord, VerdictLabel
from .review_policy import DEFAULT_MANUAL_REVIEW_CWES, normalize_cwe


def automation_group(kind: str, cwe: str | None) -> str:
    if kind == "dependency":
        return "sca"
    if kind in {"weakness", "business_logic"} and normalize_cwe(cwe) == "CWE-639":
        return "idor"
    return "sast" if kind == "weakness" else "other"


def decision_status(record: TriageRecord) -> str:
    """Return one disposition. Never infer completion from a missing review flag."""
    if record.decided_by == "scope":
        return "excluded"
    challenge = record.challenge
    if (record.decided_by == "error" or record.error or challenge.get("error")
            or (record.token_budget or {}).get("refused")):
        return "errors"
    if not record.applicability_assessed:
        return "unassessed"
    verdict = record.verdict
    if (challenge.get("unresolved") or challenge.get("survives", True) is not True
            or (record.sca and record.sca.problems)
            or (verdict.verdict is not VerdictLabel.unknown and (verdict.blocking_question or "").strip())):
        return "blocked"
    if verdict.verdict is VerdictLabel.unknown:
        return "unknown"
    if any(note.startswith(("manual_review_required:", "contradictory_rationale", "contradictory_trace",
                            "sanity_conflict")) for note in record.overrides):
        return "manual"
    if verdict.requires_human_review or (
        verdict.verdict is VerdictLabel.confirmed and normalize_cwe(record.cwe) in DEFAULT_MANUAL_REVIEW_CWES
    ):
        return "manual"
    return "automatic"


def needs_review(record: TriageRecord) -> bool:
    return decision_status(record) not in {"excluded", "automatic"}


def enforce_completion(record: TriageRecord) -> TriageRecord:
    """Keep the saved flag consistent with unresolved work without changing the verdict."""
    if record.verdict.requires_human_review or not needs_review(record):
        return record
    return record.model_copy(update={
        "verdict": record.verdict.model_copy(update={"requires_human_review": True}),
        "overrides": [*record.overrides, f"completion_review_required: {decision_status(record)}"],
    })


def disposition_counts(records: Iterable[TriageRecord]) -> dict[str, dict]:
    """Unlabelled operational coverage. Only completed FP decisions reduce the backlog."""
    counts: dict[str, Counter] = {}
    for record in records:
        bucket = counts.setdefault(automation_group(record.kind, record.cwe), Counter())
        status = decision_status(record)
        if status == "automatic":
            status = "auto_closed_fp" if record.verdict.verdict is VerdictLabel.false_positive else "auto_confirmed"
        bucket[status] += 1
    result = {}
    for group, bucket in sorted(counts.items()):
        total = bucket.total() - bucket["excluded"]
        automatic = bucket["auto_closed_fp"] + bucket["auto_confirmed"]
        result[group] = {
            "in_scope": total, "excluded": bucket["excluded"],
            "auto_closed_fp": bucket["auto_closed_fp"], "auto_confirmed": bucket["auto_confirmed"],
            "requires_review": total - automatic,
            "review_reasons": {key: bucket[key] for key in ("errors", "blocked", "unassessed", "unknown", "manual")},
            "automatic_share_pct": round(100 * automatic / total, 1) if total else None,
        }
    return result
