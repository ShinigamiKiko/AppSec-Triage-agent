"""Share one review of Nginx header inheritance within a verified preflight block."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence

from ..models import EvidenceClass, Finding, TriageRecord, Verdict, VerdictLabel
from ..reuse import fingerprint
from .source import SourceResolver

_RULE = "generic.nginx.security.header-redefinition.header-redefinition"
# A custom result message may already contain the parent configuration.
_SCANNER_MESSAGE = (
    "The 'add_header' directive is called in a 'location' block after headers have been set at the server block. "
    "Calling 'add_header' in the location block will actually overwrite the headers defined in the server block, "
    "no matter which headers are set. To fix this, explicitly set all headers or set all headers in the server block."
)
_OPTIONS = re.compile(r"""if\s*\(\s*\$request_method\s*=\s*(?:OPTIONS|'OPTIONS'|"OPTIONS")\s*\)\s*\{""")
_HEADER = re.compile(
    r"""add_header\s+(?P<q>['"]?)[A-Za-z0-9-]+(?P=q)\s+"""
    r"""(?:'[^\x00'\\{}$]*'|"[^\x00"\\{}$]*"|[\w.*:/,+-]+)(?:\s+always)?\s*;"""
)

GUIDANCE = (
    "Review add_header inheritance for the complete configuration block. Compare effective parent and child "
    "headers, their values and always flags, and any applicable add_header_inherit setting or included file. "
    "Name the specific protection lost and the response that needs it. Restrict an OPTIONS-only return 204 "
    "to that response. One directive or a CORS header name alone does not establish a loss. If a necessary "
    "parent, inherited setting or header requirement is missing, ask for that fact. Cite the enclosing blocks."
)


def applies(finding: Finding) -> bool:
    rule = finding.rule_id or ""
    return finding.kind == "weakness" and not finding.dependency and (rule == _RULE or rule.endswith("." + _RULE))


def _single_directive(finding: Finding) -> bool:
    ctx = finding.code_context
    line = ctx.start_line
    if (not line or line < 1 or ctx.end_line != line or ctx.truncated or finding.misconfiguration
            or finding.trace or finding.source or finding.sink or finding.sanitizers or finding.corroborated_by):
        return False
    locations = finding.raw.get("locations")
    if (not isinstance(locations, list) or len(locations) != 1 or not isinstance(locations[0], dict)
            or finding.raw.get("relatedLocations") or finding.raw.get("codeFlows")):
        return False
    physical = locations[0].get("physicalLocation")
    if not isinstance(physical, dict):
        return False
    artifact = physical.get("artifactLocation")
    region = physical.get("region")
    if (not isinstance(artifact, dict) or artifact.get("uriBaseId") != "%SRCROOT%"
            or artifact.get("uri") != ctx.file_path or not isinstance(region, dict)
            or region.get("startLine") != line or region.get("endLine") != line):
        return False
    snippet = (ctx.snippet or "").strip()
    return len(snippet.splitlines()) == 1 and _HEADER.fullmatch(snippet) is not None


def report_only(finding: Finding, provider: str) -> TriageRecord | None:
    """A lone scanner directive cannot establish which parent header is lost."""
    if not applies(finding) or not _single_directive(finding):
        return None
    if (" ".join((finding.description or "").split()) not in {"", _SCANNER_MESSAGE}
            or finding.title not in {None, finding.rule_id, f"Opengrep Finding: {finding.rule_id}"}
            or finding.raw.get("properties")):
        return None
    ctx = finding.code_context
    question = (f"Какие add_header и add_header_inherit действуют в родительском и отмеченном блоках "
                f"для {ctx.file_path}:{ctx.start_line}, включая подключённые файлы?")
    return TriageRecord(
        finding_id=finding.finding_id, rule_id=finding.rule_id, cwe=finding.cwe, severity=finding.severity,
        file_path=ctx.file_path, start_line=ctx.start_line, fingerprint=fingerprint(finding),
        decided_by="heuristics", provider=provider, attempts=0,
        verdict=Verdict(verdict=VerdictLabel.unknown, evidence_class=EvidenceClass.insufficient_context,
                        confidence=0.0, cwe=finding.cwe, reason="В отчёте показана одна директива add_header.",
                        missing_information=["Эффективные директивы родительского и вложенного блоков."],
                        blocking_question=question, requires_human_review=True),
    )


def _block(finding: Finding, source: SourceResolver) -> tuple[int, int, str] | None:
    if not _single_directive(finding):
        return None
    ctx = finding.code_context
    line = ctx.start_line
    lines = source.relative_lines(ctx.file_path)
    if not lines or line > len(lines) or lines[line - 1].strip() != (ctx.snippet or "").strip():
        return None
    first = line - 1
    while first > max(0, line - 64) and _HEADER.fullmatch(lines[first - 1].strip()):
        first -= 1
    if first == 0 or not _OPTIONS.fullmatch(lines[first - 1].strip()):
        return None
    before_guard = first - 2
    while before_guard >= 0 and not lines[before_guard].strip():
        before_guard -= 1
    if before_guard < 0 or not re.fullmatch(r"location\s+[^{};'\"#]+\s*\{", lines[before_guard].strip()):
        return None
    end = line
    while end < min(len(lines), first + 64) and _HEADER.fullmatch(lines[end].strip()):
        end += 1
    if end + 1 >= len(lines) or lines[end].strip() != "return 204;" or lines[end + 1].strip() != "}":
        return None
    return first, end + 2, "\n".join(lines[first - 1:end + 2])


def reviews(
    items: Sequence[Finding], source: SourceResolver | None, max_chars: int,
    *, individual: Callable[[Finding], bool] | None = None,
) -> Iterator[tuple[Finding, list[int]]]:
    """Return one review input and all original row indices it can answer."""
    groups: dict[tuple, list[int]] = {}
    planned: list[tuple[Finding, list[int]]] = []
    for index, finding in enumerate(items):
        block = None
        if source and applies(finding) and not (individual and individual(finding)):
            block = _block(finding, source)
        if block is None or len(block[2]) > max_chars:
            planned.append((finding, [index]))
            continue
        start, end, snippet = block
        ctx = finding.code_context
        key = (ctx.file_path, start, end, finding.rule_id, finding.scanner, finding.title,
               finding.description, finding.cwe, finding.severity, ctx.language)
        if key not in groups:
            groups[key] = []
            target = ctx.model_copy(update={"start_line": start, "end_line": end, "snippet": snippet})
            planned.append((finding.model_copy(update={"code_context": target}), groups[key]))
        groups[key].append(index)
    for target, indices in planned:
        yield (target if len(indices) > 1 else items[indices[0]]), indices


def member_record(reviewed: TriageRecord, finding: Finding, *, charge_review: bool) -> TriageRecord:
    """Keep row identity and shared evidence. Attribute usage once per review."""
    record = reviewed.model_copy(deep=True)
    record.shared_review_id = reviewed.finding_id
    record.finding_id = finding.finding_id
    record.start_line = finding.code_context.start_line
    record.fingerprint = fingerprint(finding)
    if not charge_review:
        record.attempts = 0
        record.latency_ms = 0
        record.prompt_tokens = 0
        record.completion_tokens = 0
        record.cost_usd = 0.0
        record.token_budget = None
        record.stage_metrics = {}
        record.timings = {}
    return record
