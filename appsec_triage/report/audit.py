"""JSONL audit trail — one line per decision, append-only, replayable."""

from __future__ import annotations

import json
import platform
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Self

from ..automation import decision_status, disposition_counts
from .files import report_stream, write_report

if TYPE_CHECKING:
    from ..models import TriageRecord
    from ..pipeline import TriageRun


def write_jsonl(run: TriageRun, path: Path) -> Path:
    path = Path(path)
    stamp = datetime.now(UTC).isoformat()
    provenance = getattr(run, "provenance", {}) or {}
    with report_stream(path) as fh:
        for record in run.records:
            row = record.model_dump(mode="json")
            row["decided_at"] = stamp
            row["prompt_pack"] = run.prompt_pack
            row["run_id"] = provenance.get("run_id", "")
            row["resume_key"] = provenance.get("resume_key", "")
            row["input_sha256"] = provenance.get("input_sha256", "")
            row["source_commit"] = provenance.get("source_commit", "")
            row["host"] = platform.node()
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return path


_PROVENANCE_KEYS = ("decided_at", "prompt_pack", "host", "run_id", "resume_key", "input_sha256", "source_commit")


def _from_row(row: dict) -> TriageRecord:
    """One audit line back into a record, provenance stripped."""
    from ..models import TriageRecord

    for key in _PROVENANCE_KEYS:
        row.pop(key, None)
    return TriageRecord.model_validate(row)


def iter_jsonl(path: Path) -> Iterator[tuple[TriageRecord, dict]]:
    """Read each decision alongside its run metadata, including legacy bare records."""
    with Path(path).open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise TypeError
                metadata = {k: row[k] for k in _PROVENANCE_KEYS if k in row}
                record = _from_row(row)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{path}:{number} invalid audit record") from exc
            yield record, metadata


def read_jsonl(path: Path) -> list[TriageRecord]:
    """Load an audit log back into records."""
    return [record for record, _ in iter_jsonl(path)]


def read_reports(paths: list[Path]) -> tuple[list[TriageRecord], str]:
    """Combine phases of the same run without replacing a previous decision."""
    records: list[TriageRecord] = []
    seen: set[str] = set()
    identity: dict[str, str] = {}
    for path in paths:
        for record, metadata in iter_jsonl(path):
            if not record.finding_id.strip():
                raise ValueError(f"{path} contains an empty finding ID")
            if record.finding_id in seen:
                raise ValueError(f"duplicate finding ID {record.finding_id!r} in {path}")
            seen.add(record.finding_id)
            for key in ("run_id", "resume_key", "source_commit", "input_sha256"):
                value = metadata.get(key)
                if value is not None and not isinstance(value, str):
                    raise ValueError(f"{path} contains an invalid {key}")
                value = (value or "").strip()
                if identity.setdefault(key, value) != value:
                    raise ValueError(f"conflicting or missing {key} in {path}. Supply reports from the same run.")
            records.append(record)
    return records, identity.get("run_id", "")


def write_summary(run: TriageRun, path: Path) -> Path:
    counts = run.counts()
    in_scope = run.in_scope
    decided = run.auto_decided_eligible
    needs_review = len(in_scope) - decided
    by_cwe: dict[str, dict[str, int]] = {}
    for r in in_scope:
        bucket = by_cwe.setdefault(r.cwe or "unclassified", {"confirmed": 0, "false_positive": 0, "unknown": 0})
        bucket[r.verdict.verdict.value] += 1

    latencies = sorted(r.latency_ms for r in run.records if r.latency_ms)
    summary = {
        "generated_at": datetime.now(UTC).isoformat(),
        "run_id": run.provenance.get("run_id"),
        **(run.coverage.as_dict() if run.coverage is not None else {"coverage_complete": None}),
        "provider": run.provider,
        "model": run.model,
        "prompt_pack": run.prompt_pack,
        "deployment_config": run.deployment_config,
        "deployment_config_sha256": run.deployment_config_sha256,
        "total": len(run.records),
        "triaged_by_model": run.triaged_count,
        "scope_excluded": run.scope_excluded,
        "reuse": run.reuse,
        "reused_verdicts": sum(1 for r in run.records if r.reused),
        "verdicts": counts,
        "update_recommended_without_assessment": sum(not r.applicability_assessed for r in in_scope),
        "unknown_due_to_limit": sum(r.verdict.verdict.value == "unknown" and any(
            word in " ".join([r.error or "", *r.overrides, *r.verdict.missing_information]).lower()
            for word in ("limit", "budget", "deadline", "лимит", "бюджет")) for r in in_scope),
        "stage_metrics": _stage_metrics(run.records),
        "preparation_metrics": run.preparation_metrics,
        "successful_analysis_p95": _successful_p95(run.records),
        "by_cwe": by_cwe,
        "overridden_by_post_validation": sum(1 for r in run.records if r.overrides),
        "errors": sum(decision_status(r) == "errors" for r in run.records),
        "requires_human_review": needs_review,
        "auto_closed": run.auto_closed,
        "automation_by_group": disposition_counts(run.records),
        "auto_eligible": run.auto_eligible,
        "auto_decided_eligible": run.auto_decided_eligible,
        "auto_decision_pct": run.auto_decision_pct,
        "outside_auto_eligible": len(in_scope) - run.auto_eligible,
        "false_positive_pending_review": run.false_positive_pending_review,
        "noise_reduction_pct": run.noise_reduction_pct,
        "decided_by": {
            k: sum(1 for r in run.records if r.decided_by == k)
            for k in ("scope", "heuristics", "policy", "llm", "post_validation", "challenged", "error")
        },
        "decided_without_person": decided,
        "decided_without_person_pct": (
            round(100 * decided / len(in_scope), 1) if in_scope else 0.0),
        "dependency_priority": {
            p: sum(1 for r in run.records if r.sca is not None and r.sca.priority == p)
            for p in ("critical", "high", "medium", "low", "none")
        },
        "dependency_shipping": {
            k: sum(1 for r in run.records if r.sca is not None and r.sca.shipped == k)
            for k in ("runtime", "image_only", "build_only", "unknown")
        },
        "stage_seconds": _stage_seconds(run.records),
        "confidence_spread": _confidence_spread(run.records),
        "latency_ms": {
            "p50": latencies[len(latencies) // 2] if latencies else None,
            "p95": latencies[int(len(latencies) * 0.95)] if latencies else None,
            "max": latencies[-1] if latencies else None,
        },
        "total_cost_usd": run.total_cost_usd,
        "verdict_cost_usd": run.verdict_cost_usd,
        "model_calls": run.model_calls,
        "http_requests": run.http_requests,
        "preflight_http_requests": run.preflight_http_requests,
    }
    limited = summary["unknown_due_to_limit"]
    unknown = counts.get("unknown", 0)
    summary["unknown_due_to_limit_fraction"] = limited / unknown if unknown else 0.0
    summary["limited_findings_fraction"] = limited / len(in_scope) if in_scope else 0.0
    return write_report(path, json.dumps(summary, indent=2, ensure_ascii=False))


def _stage_metrics(records) -> dict:
    totals: dict = {}
    for record in records:
        for stage, fields in record.stage_metrics.items():
            bucket = totals.setdefault(stage, {})
            for name, value in fields.items():
                if isinstance(value, (int, float)):
                    bucket[name] = bucket.get(name, 0) + value
    for fields in totals.values():
        turns = fields.get("model_turns", 0)
        if turns:
            fields["calls_per_turn"] = fields.get("requested_tool_calls", 0) / turns
    return totals


def _successful_p95(records) -> dict:
    from math import ceil

    groups: dict = {}
    for r in records:
        if r.reused or decision_status(r) not in {"manual", "automatic"}:
            continue
        key = f"{r.analysis_language or 'unknown'}/{r.kind}/{r.sca.route if r.sca else 'code'}"
        group = groups.setdefault(key, {"tokens": [], "seconds": []})
        if r.token_budget and r.token_budget.get("charged") is not None and not r.token_budget.get("estimated"):
            group["tokens"].append(r.token_budget["charged"])
        if r.timings.get("total") is not None:
            group["seconds"].append(r.timings["total"])
    return {key: {name: {"samples": len(values), "p95": sorted(values)[ceil(len(values) * .95) - 1] if values else None}
                  for name, values in group.items()} for key, group in groups.items()}


def write_manifest(run: TriageRun, path: Path) -> Path:
    """Write the run inputs that determine deployment-sensitive decisions."""
    from ..resources import snapshot
    manifest = {
        "generated_at": datetime.now(UTC).isoformat(),
        **run.provenance,
        "provider": run.provider,
        "model": run.model,
        "prompt_pack": run.prompt_pack,
        "deployment_config": run.deployment_config,
        "deployment_config_sha256": run.deployment_config_sha256,
        "coverage": run.coverage.as_dict() if run.coverage is not None else None,
        "total_findings": len(run.records),
        "errors": sum(decision_status(record) == "errors" for record in run.records),
        "model_calls": run.model_calls,
        "http_requests": run.http_requests,
        "preflight_http_requests": run.preflight_http_requests,
        "resources": snapshot(),
        "total_cost_usd": run.total_cost_usd,
    }
    return write_report(path, json.dumps(manifest, indent=2, ensure_ascii=False))


class Journal:
    """Append-only record of finished verdicts, written as the run proceeds."""

    def __init__(self, path: Path, prompt_pack: str, provenance: dict | None = None) -> None:
        self.path = Path(path)
        self._prompt_pack = prompt_pack
        self._provenance = provenance or {}
        self._fh = None

    def __enter__(self) -> Self:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # A terminated process can leave half of a UTF-8 sequence as the last line.
        # Separate the next record without decoding or overwriting that fragment.
        self._fh = self.path.open("a+b")
        if self._fh.seek(0, 2):
            self._fh.seek(-1, 2)
            if self._fh.read(1) != b"\n":
                self._fh.write(b"\n")
                self._fh.flush()
        return self

    def __exit__(self, *exc) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None

    def append(self, record) -> None:
        if not self._fh:
            return
        # Put identity before the payload so a cut-off write can still invalidate an older result.
        row = {
            "finding_id": record.finding_id,
            "resume_key": self._provenance.get("resume_key", ""),
            "source_commit": self._provenance.get("source_commit", ""),
        }
        row.update(record.model_dump(mode="json"))
        row["decided_at"] = datetime.now(UTC).isoformat()
        row["prompt_pack"] = self._prompt_pack
        row["run_id"] = self._provenance.get("run_id", "")
        row["input_sha256"] = self._provenance.get("input_sha256", "")
        row["host"] = platform.node()
        self._fh.write(json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n")
        self._fh.flush()

    def done(self) -> None:
        """Called once the durable audit log exists; the journal is then noise."""
        self.__exit__()
        self.path.unlink(missing_ok=True)

    @classmethod
    def recover(cls, path: Path, resume_key: str | None = None, *,
                source_commit: str | None = None, invalid_ids: set[str] | None = None,
                last_http: dict[str, int] | None = None,
                http_totals: dict[str, int] | None = None) -> list[TriageRecord]:
        """Recover latest decisions separately from the order of actual provider work."""
        from pydantic_core import from_json

        path = Path(path)
        if not path.is_file():
            return []
        records: dict[str, TriageRecord] = {}
        mismatched = 0
        with path.open("rb") as stream:
            for position, line in enumerate(stream, 1):
                try:
                    row = json.loads(line)
                    complete = True
                except (ValueError, RecursionError):
                    # A cut-off object can identify an invalidated ID, but never supply a decision.
                    try:
                        row = from_json(line, allow_partial=True)
                    except (ValueError, RecursionError):
                        continue
                    complete = False
                if not isinstance(row, dict):
                    continue
                if ((resume_key is not None and row.get("resume_key") != resume_key)
                        or (source_commit is not None and row.get("source_commit") != source_commit)):
                    mismatched += 1
                    continue
                fid = row.get("finding_id")
                if not isinstance(fid, str) or not fid.strip():
                    continue
                records.pop(fid, None)
                if invalid_ids is not None:
                    invalid_ids.add(fid)
                if not complete:
                    continue
                raw_budget = row.get("token_budget")
                requests = raw_budget.get("requests") if isinstance(raw_budget, dict) else None
                try:
                    records[fid] = _from_row(row)
                except ValueError:
                    continue
                # Refusals before transport must not erase the last real attempt.
                # A re-used result, a default attempts=1 or a timestamp is not an HTTP receipt.
                record = records[fid]
                if (not record.reused and record.decided_by != "scope"
                        and type(requests) is int and 0 < requests < 2**63):
                    if last_http is not None:
                        last_http[fid] = position
                    if http_totals is not None:
                        http_totals[fid] = http_totals.get(fid, 0) + requests
                if invalid_ids is not None:
                    invalid_ids.discard(fid)
        if mismatched:
            import logging

            logging.getLogger(__name__).warning(
                "ignored %d journal record(s) from a different input or configuration", mismatched
            )
        return list(records.values())


def _stage_seconds(records) -> dict[str, dict[str, float]]:
    """Median and total seconds per pipeline stage: where the run's time went."""
    stages: dict[str, list[float]] = {}
    for record in records:
        for stage, seconds in (getattr(record, "timings", None) or {}).items():
            stages.setdefault(stage, []).append(float(seconds))
    out = {}
    for stage, values in stages.items():
        values.sort()
        out[stage] = {"median": values[len(values) // 2], "total": round(sum(values), 1), "n": len(values)}
    return out


def _confidence_spread(records) -> dict[str, float | None]:
    """How much the calibrated confidence varies across model verdicts.

    Near zero means the number says nothing: forty verdicts at exactly 0.80 is a
    constant, not a measurement, and the auto-apply threshold then never moves.
    """
    import statistics

    values = [r.verdict.confidence for r in records if r.decided_by in ("llm", "post_validation", "challenged")]
    if len(values) < 5:
        return {"n": len(values), "stdev": None, "distinct": len(set(values))}
    return {"n": len(values), "stdev": round(statistics.pstdev(values), 3), "distinct": len(set(values))}
