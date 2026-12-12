"""Ground truth and scope for a benchmark, independent of the model's answers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..automation import automation_group
from ..models import Finding, VerdictLabel


class BenchSetupError(RuntimeError):
    """The bench cannot produce valid numbers — same contract as triage exit 2."""


def _unique_pairs(pairs: list[tuple]) -> dict:
    data = {}
    for key, value in pairs:
        if key in data:
            raise BenchSetupError("duplicate key in label map")
        data[key] = value
    return data


@dataclass
class LabelPlan:
    labels: dict[str, str] = field(default_factory=dict)
    groups: dict[str, str] = field(default_factory=dict)
    cwes: dict[str, str] = field(default_factory=dict)
    question_files: dict[str, str] = field(default_factory=dict)
    sast_ids: set[str] = field(default_factory=set)

    def add(self, fid: str, label: object, kind: str, cwe: str | None, question_file: object = None) -> None:
        if not fid.strip() or fid in self.labels:
            raise BenchSetupError(f"empty or duplicate labelled finding id: {fid}")
        try:
            self.labels[fid] = VerdictLabel(str(label).strip().lower()).value
        except ValueError as exc:
            raise BenchSetupError(f"{fid}: expected confirmed, false_positive or unknown label") from exc
        self.groups[fid] = automation_group(kind, cwe)
        if cwe:
            self.cwes[fid] = cwe
        if kind == "weakness":
            self.sast_ids.add(fid)
        if question_file is not None:
            if self.labels[fid] != "unknown" or not isinstance(question_file, str) or not question_file.strip():
                raise BenchSetupError(f"{fid}: expected_question_file needs an unknown label and a path")
            self.question_files[fid] = question_file.strip()

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> LabelPlan:
        """Remove answer keys before materializing the selected inputs or invoking the pipeline."""
        plan = cls()
        seen: set[str] = set()
        for finding in findings:
            fid = finding.finding_id
            if fid in seen:
                raise BenchSetupError(f"duplicate finding id: {fid}")
            seen.add(fid)
            label = finding.raw.pop("label", None)
            finding.raw.pop("label_note", None)
            path = finding.raw.pop("expected_question_file", None)
            if label is not None or path is not None:
                plan.add(fid, label, finding.kind, finding.cwe, path)
        if not plan.labels:
            raise BenchSetupError("selected benchmark inputs have no labels")
        return plan

    @classmethod
    def sast_map(cls, path: Path) -> LabelPlan:
        """Legacy ID -> label mapping. Other groups need a labelled JSONL corpus."""
        labels = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_pairs)
        if not labels or not isinstance(labels, dict):
            raise BenchSetupError("expected a nonempty JSON object of SAST labels")
        plan = cls()
        for fid, label in labels.items():
            plan.add(fid, label, "weakness", None)
        return plan
