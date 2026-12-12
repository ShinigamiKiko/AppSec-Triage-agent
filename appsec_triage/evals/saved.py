"""Offline evaluation of completed reports, with no scanner or model calls."""

from __future__ import annotations

from pathlib import Path

from ..automation import automation_group
from ..ingest import native
from ..report import audit
from ..review_policy import normalize_cwe
from .metrics import score
from .plan import BenchSetupError, LabelPlan


def score_saved(corpus: Path, reports: list[Path], target: float = 80.0, *, sast_map: bool = False) -> dict:
    if sast_map or corpus.suffix.lower() == ".json":
        plan = LabelPlan.sast_map(corpus)
    else:
        plan = LabelPlan.from_findings(list(native.parse(corpus)))
    records, run_id = audit.read_reports(reports)
    cwes = dict(plan.cwes)
    for row in records:
        if row.finding_id not in plan.labels:
            continue
        if plan.groups[row.finding_id] != automation_group(row.kind, row.cwe):
            raise BenchSetupError(f"{row.finding_id}: result group differs from the corpus. "
                                  "Use labelled JSONL for SCA and IDOR.")
        cwe = normalize_cwe(row.cwe)
        if cwes.setdefault(row.finding_id, cwe) != cwe:
            raise BenchSetupError(f"{row.finding_id}: result CWE differs from the corpus")
    card = score(records, plan.labels, "saved", "saved", expected_sast_ids=plan.sast_ids,
                 expected_groups=plan.groups, expected_question_files=plan.question_files, target_pct=target,
                 expected_cwes=cwes)
    result = card.as_dict()
    overall = result["automation"]["overall"]
    result.update(
        run_id=run_id,
        unlabelled_results=len(records) - card.total,
        mandatory_reviews_on_expected_confirmations=overall["mandatory_reviews_on_expected_confirmations"],
        default_policy_upper_bound_pct=overall["policy_upper_bound_pct"],
    )
    return result
