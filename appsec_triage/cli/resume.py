"""Use matching journal history to share a new allowance across unfinished stages."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ..config import VerificationConfig
from ..models import Finding, TriageRecord
from ..report.audit import Journal


@dataclass
class PhaseHistory:
    rows: list[TriageRecord] = field(default_factory=list)
    invalid: set[str] = field(default_factory=set)
    last_http: dict[str, int] = field(default_factory=dict)
    requests: int = 0
    hold_for_later: int = 0

    @classmethod
    def read(cls, path: Path, findings: Sequence[Finding], provenance: dict) -> PhaseHistory:
        history = cls()
        commit, key = provenance.get("source_commit"), provenance.get("resume_key")
        if not all(isinstance(value, str) and value.strip() for value in (commit, key)):
            return history
        identities = Counter(f.finding_id for f in findings)
        totals: dict[str, int] = {}
        rows = Journal.recover(path, key, source_commit=commit, invalid_ids=history.invalid,
                               last_http=history.last_http, http_totals=totals)
        history.invalid.intersection_update(identities)
        history.rows = [row for row in rows if identities[row.finding_id] == 1]
        history.last_http = {fid: pos for fid, pos in history.last_http.items()
                             if identities[fid] == 1 and fid not in history.invalid}
        history.requests = sum(totals[fid] for fid in history.last_http)
        return history

    def options(self) -> dict:
        return {key: value for key, value in (
            ("resume_records", self.rows), ("invalid_resume_ids", self.invalid),
            ("last_http", self.last_http), ("hold_for_later", self.hold_for_later),
        ) if value}

    def denied_unit(self, verification: VerificationConfig) -> int:
        """One first attempt plus a potential review, only for a prior HTTP refusal."""
        for row in self.rows:
            if row.decided_by == "scope" or not (row.token_budget or {}).get("refused"):
                continue
            if any(stage.get("http_limit_reached") or stage.get("reserved_for_later_phase")
                   for stage in row.stage_metrics.values()):
                review = verification.enabled and (
                    not verification.challenge_kinds or row.kind in verification.challenge_kinds)
                return 1 + int(review)
        return 0


def plan_phases(inputs: dict[Path, Sequence[Finding]], provenance: dict, cap: int | None,
                verification: VerificationConfig) -> dict[Path, PhaseHistory]:
    """Reserve a turn for previously denied stages. Unspent capacity rolls forward."""
    if not cap or len(inputs) < 2:
        return {}
    phases = {path: PhaseHistory.read(path, items, provenance) for path, items in inputs.items()}
    # If even one turn per stage cannot fit, serve the stages with the least
    # provider work across matching runs first. No additional HTTP allowance.
    remaining = cap
    grants: dict[Path, int] = {}
    for path in sorted(phases, key=lambda p: phases[p].requests):
        grants[path] = min(remaining, phases[path].denied_unit(verification))
        remaining -= grants[path]
    later = 0
    for path in reversed(phases):
        phases[path].hold_for_later = later
        later += grants[path]
    return phases
