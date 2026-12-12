"""Stable grouping identity and exact identity for completed baseline decisions."""

from __future__ import annotations

import hashlib
import json
import re

from .models import Finding

_WS = re.compile(r"\s+")


def decision_key(finding: Finding) -> str:
    """Include the original coordinates and all scanner metadata, even for identical snippets."""
    data = json.dumps(finding.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def fingerprint(finding: Finding) -> str:
    """Stable across line shifts and sensitive to code and dependency-version changes."""
    snippet = _WS.sub(" ", (finding.code_context.snippet or "")).strip()
    material_items = [
        finding.kind,
        finding.rule_id or "",
        finding.cwe or "",
        finding.code_context.file_path.replace("\\", "/"),
        snippet,
    ]
    if dependency := finding.dependency:
        material_items.extend([
            dependency.ecosystem or "",
            dependency.package,
            dependency.installed_version or "",
            *dependency.fixed_versions,
            *dependency.advisory_aliases,
            dependency.reachability or "",
        ])
    material = "␟".join(material_items)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
