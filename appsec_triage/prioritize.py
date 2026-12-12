"""Turning verdicts into a review queue an engineer can actually finish."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import review
from .automation import automation_group, decision_status
from .config import TriageQueueConfig
from .consequence import CWE_WEIGHT as _CWE_WEIGHT
from .consequence import DEFAULT_WEIGHT as _DEFAULT_CWE_WEIGHT
from .models import Finding, TriageRecord, VerdictLabel
from .review_policy import DEFAULT_MANUAL_REVIEW_CWES, selected

_SEVERITY_WEIGHT = {"critical": 12, "high": 9, "medium": 5, "low": 2, "info": 0, "unknown": 4}

_EXPLOITABILITY_WEIGHT = {"trivial": 8, "moderate": 3, "difficult": 0}
_IMPACT_WEIGHT = {"critical": 8, "high": 5, "medium": 2, "low": 0}

_ALWAYS_REVIEW_SIGNALS = {"known_secret_shape", "tls_validation_disabled"}
_ALWAYS_REVIEW_OVERRIDES = ("contradictory_rationale", "contradictory_trace", "sanity_conflict")

_NORMALIZE = [
    (re.compile(r"""(["'])(?:\\.|(?!\1).)*\1"""), "S"),
    (re.compile(r"\b\d+\b"), "N"),
    (re.compile(r"\$\w+"), "V"),
    (re.compile(r"\b[A-Za-z_]\w*\b"), "I"),
    (re.compile(r"\s+"), ""),
]


@dataclass(slots=True)
class QueueItem:
    """One decision for a human, standing for a whole cluster of findings."""

    record: TriageRecord
    score: int
    reasons: list[str] = field(default_factory=list)
    cluster: list[TriageRecord] = field(default_factory=list)
    deferred: bool = False
    exempt: bool = False

    @property
    def cluster_size(self) -> int:
        return 1 + len(self.cluster)

    @property
    def action(self) -> str:
        if self.record.verdict.verdict is VerdictLabel.confirmed and decision_status(self.record) == "automatic":
            return "remediate"
        return "review"

    def as_dict(self) -> dict:
        sca = self.record.sca
        return {
            "finding_id": self.record.finding_id,
            "finding_ids": [self.record.finding_id, *(r.finding_id for r in self.cluster)],
            "group": automation_group(self.record.kind, self.record.cwe),
            "action": self.action,
            "decision_status": decision_status(self.record),
            "review": review.build(self.record).as_dict() if self.action == "review" else None,
            "recommendation": self.record.recommendation,
            "package": sca.package if sca else None,
            "installed_version": sca.installed_version if sca else None,
            "fixed_in": sca.fixed_in if sca else None,
            "start_line": self.record.start_line,
            "score": self.score,
            "deferred": self.deferred,
            "exempt_from_budget": self.exempt,
            "cluster_size": self.cluster_size,
            "cwe": self.record.cwe,
            "rule_id": self.record.rule_id,
            "verdict": self.record.verdict.verdict.value,
            "file_path": self.record.file_path,
            "why_ranked_here": self.reasons,
            "other_locations": [r.file_path for r in self.cluster[:20]],
        }


def _framework_sink(record: TriageRecord) -> str:
    name = (record.verdict.vulnerable_symbol.name if record.verdict.vulnerable_symbol else "").lower()
    for marker, canonical in (
        ("adminurlgenerator", "easyadmin-url-generator"),
        ("ea_url", "easyadmin-url-generator"),
        ("redirecttoroute", "named-route"),
        ("uricomponentsbuilder", "uri-builder"),
        ("reverse(", "named-route"),
        ("route(", "named-route"),
        ("redirect", "redirect"),
    ):
        if marker in name:
            return canonical
    return ""


def cluster_key(record: TriageRecord, finding: Finding | None = None) -> tuple:
    """Keep distinct workflow states and dependency versions in separate tasks."""
    rule_id = record.rule_id or (finding.rule_id if finding else None)
    common = (record.kind, decision_status(record), rule_id, record.cwe, record.verdict.verdict.value,
              (record.verdict.blocking_question or "").strip(), tuple(record.verdict.missing_information))
    if record.kind == "dependency":
        dep = (finding.dependency if finding else None) or record.sca
        if not dep or not dep.package or not dep.installed_version or not rule_id:
            return (*common, record.finding_id)
        return (*common, dep.package, dep.installed_version, record.file_path)

    snippet = (finding.code_context.snippet if finding else None) or ""
    shape = snippet
    for pattern, repl in _NORMALIZE:
        shape = pattern.sub(repl, shape)
    framework = _framework_sink(record)
    if not shape and not framework:
        return (*common, record.finding_id)
    return (*common, framework, shape)


def score(record: TriageRecord, finding: Finding | None = None) -> tuple[int, list[str]]:
    """0-100."""
    reasons: list[str] = []
    verdict = record.verdict

    base = {VerdictLabel.confirmed: 45, VerdictLabel.unknown: 28, VerdictLabel.false_positive: 3}[
        verdict.verdict
    ]
    total = base
    reasons.append(f"verdict `{verdict.verdict.value}` (+{base})")

    cwe_w = _CWE_WEIGHT.get((record.cwe or "").upper(), _DEFAULT_CWE_WEIGHT)
    total += cwe_w
    reasons.append(f"{record.cwe or 'unclassified'} consequence weight (+{cwe_w})")

    if finding is not None:
        sev_w = _SEVERITY_WEIGHT.get(finding.severity.value, 4)
        total += sev_w
        reasons.append(f"scanner severity {finding.severity.value} (+{sev_w})")

        path = finding.code_context.file_path.replace("\\", "/").lower()
        if re.search(r"(^|/)(tests?|spec|docs?|examples?|fixtures?|vendor|node_modules)/", path):
            total -= 12
            reasons.append("non-production path (-12)")

    if (record.exposure or "").startswith("authenticated:"):
        total -= 8
        reasons.append("reachable only after login (-8): " + record.exposure.split(":", 1)[1].strip()[:100])

    for sig_name in _ALWAYS_REVIEW_SIGNALS:
        if any(sig_name in o for o in record.overrides):
            total += 15
            reasons.append(f"deterministic signal {sig_name} (+15)")

    for kind in _ALWAYS_REVIEW_OVERRIDES:
        if any(o.startswith(kind) for o in record.overrides):
            total += 12
            reasons.append(f"post-validation raised {kind} (+12)")

    if any(o.startswith("hallucinated_evidence") for o in record.overrides):
        total += 8
        reasons.append("no verifiable evidence — a human has to read the code (+8)")

    if record.error:
        total += 10
        reasons.append("triage failed, verdict unavailable (+10)")

    if verdict.verdict is not VerdictLabel.unknown and verdict.confidence_band == "medium":
        total += 6
        reasons.append("the evidence behind this verdict is thin (+6)")

    if verdict.verdict is VerdictLabel.confirmed:
        if bonus := _EXPLOITABILITY_WEIGHT.get(verdict.exploitability or ""):
            total += bonus
            reasons.append(f"exploitability {verdict.exploitability} (+{bonus})")
        if bonus := _IMPACT_WEIGHT.get(verdict.impact or ""):
            total += bonus
            reasons.append(f"impact {verdict.impact} (+{bonus})")

    return max(0, min(100, total)), reasons


def is_exempt(record: TriageRecord) -> bool:
    """Never deferred by the budget, however tight it is."""
    if any(o.startswith("manual_review_required:") for o in record.overrides):
        return True
    if selected(record.cwe, DEFAULT_MANUAL_REVIEW_CWES):
        return True
    if any(sig in o for o in record.overrides for sig in _ALWAYS_REVIEW_SIGNALS):
        return True
    return bool(any(o.startswith(kind) for o in record.overrides for kind in _ALWAYS_REVIEW_OVERRIDES))


@dataclass(slots=True)
class Queue:
    items: list[QueueItem]
    total_findings: int
    budget_pct: float
    overflowed: bool = False
    auto_closed: int = 0
    excluded: int = 0

    @property
    def to_review(self) -> list[QueueItem]:
        return [i for i in self.items if not i.deferred]

    @property
    def deferred(self) -> list[QueueItem]:
        return [i for i in self.items if i.deferred]

    @property
    def manual_findings(self) -> int:
        """Active findings that still require a decision."""
        return sum(i.cluster_size for i in self.to_decide)

    @property
    def manual_pct(self) -> float:
        return round(100 * self.manual_findings / self.total_findings, 1) if self.total_findings else 0.0

    @property
    def to_decide(self) -> list[QueueItem]:
        """Items where a human still has to work something out."""
        return [i for i in self.to_review if i.action == "review"]

    @property
    def to_do(self) -> list[QueueItem]:
        """Confirmed findings ready for remediation."""
        return [i for i in self.to_review if i.action == "remediate"]

    def summary(self) -> dict:
        return {
            "total_findings": self.total_findings,
            "excluded": self.excluded,
            "auto_closed": self.auto_closed,
            "review_items": len(self.to_review),
            "items_needing_a_decision": len(self.to_decide),
            "items_needing_an_action": len(self.to_do),
            "findings_behind_review_items": sum(i.cluster_size for i in self.to_review),
            "findings_needing_a_decision": self.manual_findings,
            "findings_needing_an_action": sum(i.cluster_size for i in self.to_do),
            "manual_share_pct": self.manual_pct,
            "budget_pct": self.budget_pct,
            "budget_overflowed": self.overflowed,
            "deferred_items": len(self.deferred),
            "deferred_findings": sum(i.cluster_size for i in self.deferred),
            "clusters_collapsed": sum(i.cluster_size - 1 for i in self.items),
        }

    def as_dict(self, **metadata) -> dict:
        return {"summary": {**self.summary(), **metadata}, "queue": [item.as_dict() for item in self.items]}


def build(
    records: list[TriageRecord],
    cfg: TriageQueueConfig,
    findings: dict[str, Finding] | None = None,
) -> Queue:
    findings = findings or {}

    excluded = auto_closed = 0
    groups: dict[tuple, list[TriageRecord]] = {}
    for index, record in enumerate(records):
        status = decision_status(record)
        if status == "excluded":
            excluded += 1
            continue
        if status == "automatic" and record.verdict.verdict is VerdictLabel.false_positive:
            auto_closed += 1
            continue
        # A representative may never stand in for a mandatory individual review.
        groupable = cfg.cluster and not is_exempt(record)
        key = cluster_key(record, findings.get(record.finding_id)) if groupable else (index,)
        groups.setdefault(key, []).append(record)

    items: list[QueueItem] = []
    for members in groups.values():
        scored = sorted(
            ((score(r, findings.get(r.finding_id)), r) for r in members),
            key=lambda pair: -pair[0][0],
        )
        (best_score, reasons), representative = scored[0]
        rest = [r for (_, r) in scored[1:]]
        if rest:
            reasons = [*reasons, f"stands for {len(rest)} more occurrence(s) of the same pattern"]
        items.append(
            QueueItem(
                record=representative,
                score=best_score,
                reasons=reasons,
                cluster=rest,
                exempt=any(is_exempt(r) for r in members),
            )
        )

    items.sort(key=lambda i: (-i.score, i.record.file_path))

    in_scope = len(records) - excluded
    allowed = max(1, round(in_scope * cfg.review_budget_pct / 100)) if in_scope and cfg.review_budget_pct > 0 else 0
    # Reserve mandatory slots before allocating any budget to optional reviews.
    exempt_spend = sum(i.cluster_size for i in items if i.exempt and i.action == "review")
    spent = exempt_spend

    for item in items:
        if item.exempt or item.action == "remediate":
            continue
        if item.score < cfg.min_score:
            item.deferred = True
            continue
        if spent + item.cluster_size > allowed:
            item.deferred = True
            continue
        spent += item.cluster_size

    return Queue(
        items=items,
        total_findings=in_scope,
        excluded=excluded,
        auto_closed=auto_closed,
        budget_pct=cfg.review_budget_pct,
        overflowed=exempt_spend > allowed,
    )
