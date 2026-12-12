"""Core data contracts: Finding -> EvidencePackage -> Verdict."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"
    unknown = "unknown"


class CodeContext(BaseModel):
    """The code the analyzer pointed at, plus a small window around it."""

    model_config = ConfigDict(extra="forbid")

    file_path: str
    start_line: int | None = None
    end_line: int | None = None
    snippet: str | None = None
    language: str | None = None
    truncated: bool = False


class TraceStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    line: int | None = None
    message: str | None = None
    role: Literal["source", "sink", "sanitizer", "step"] = "step"


class DependencyInfo(BaseModel):
    """A vulnerable third-party component — the SCA half of the problem."""

    model_config = ConfigDict(extra="forbid")

    package: str
    ecosystem: str | None = None
    installed_version: str | None = None
    fixed_versions: list[str] = Field(default_factory=list)
    advisory_aliases: list[str] = Field(default_factory=list)
    advisory_url: str | None = None
    dev_only: bool | None = None
    imported: bool | None = None
    shipped: str | None = None
    runtime: str | None = None
    reachability: str | None = None
    call_site: str | None = None
    call_line: str | None = None
    distribution: str | None = None
    distribution_status: str | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10)

    @property
    def upgrade_target(self) -> str | None:
        """The lowest published fix above the installed version."""
        if not self.installed_version:
            return self.fixed_versions[0] if self.fixed_versions else None
        current = _release_parts(self.installed_version)
        if current is None:
            return self.fixed_versions[0] if self.fixed_versions else None
        above = [
            (parts, raw)
            for raw in self.fixed_versions
            if (parts := _release_parts(raw)) is not None and parts > current
        ]
        return min(above)[1] if above else None


def _release_parts(version: str) -> tuple[int, ...] | None:
    """Plain dotted release -> comparable tuple."""
    text = version.strip().lower().lstrip("v")
    if not text or any(ch in text for ch in "-+ "):
        return None
    try:
        return tuple(int(p) for p in text.split("."))
    except ValueError:
        return None


class Finding(BaseModel):
    """A single normalized SAST finding, scanner-agnostic."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    scanner: str
    kind: Literal["weakness", "dependency", "misconfiguration", "license", "business_logic"] = "weakness"
    rule_id: str | None = None
    cwe: str | None = Field(default=None, description="Canonical form: 'CWE-798'")
    title: str | None = None
    description: str | None = None
    severity: Severity = Severity.unknown
    code_context: CodeContext
    trace: list[TraceStep] = Field(default_factory=list)
    source: str | None = None
    sink: str | None = None
    sanitizers: list[str] = Field(default_factory=list)
    corroborated_by: list[str] = Field(default_factory=list)
    dependency: DependencyInfo | None = None
    misconfiguration: bool = False
    raw: dict[str, Any] = Field(default_factory=dict, repr=False)


class HeuristicSignal(BaseModel):
    """One machine-checkable fact about the finding, produced before the LLM."""

    model_config = ConfigDict(extra="forbid")

    name: str
    detail: str
    direction: Literal["toward_fp", "toward_confirmed", "neutral"] = "neutral"
    weight: float = 0.0


class EvidencePackage(BaseModel):
    """What the model actually sees."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    cwe: str | None
    rule_id: str | None
    title: str | None
    description: str | None
    file_path: str
    start_line: int | None = None
    end_line: int | None = None
    in_noisy_zone: bool
    noisy_zone_reason: str | None
    code_context: str | None
    code_source: Literal["snippet", "description_only"]
    code_widened: bool = False
    secrets_redacted: int = 0
    source: str | None
    sink: str | None
    sanitizers: list[str]
    trace: list[str]
    heuristic_signals: list[HeuristicSignal]
    symbol_context: list[str] = Field(default_factory=list)
    reachability: str | None = None
    lsp_required_missing: bool = False
    lsp_resolved_clean: bool = False
    codeql_sink_code: str = ""
    dependency: DependencyInfo | None = None
    history: list[str] = Field(default_factory=list)
    evidence_blocks: list[str] = Field(default_factory=list)
    context_notes: list[str] = Field(default_factory=list)
    dependency_analysis: str | None = None
    repository_code_collected: bool = False
    repository_bytes_read: int = 0
    code_questions: list[str] = Field(default_factory=list)
    code_facts: list[str] = Field(default_factory=list)
    tool_evidence: dict[str, str] = Field(default_factory=dict)

    @property
    def has_resolved_symbol(self) -> bool:
        if self.symbol_context:
            return True
        for fact in self.code_facts:
            call, _, reply = fact.partition(") → ")
            tool = call.partition("(")[0]
            if tool not in {"lsp_find_usages", "lsp_find_symbol", "lsp_references", "lsp_callers", "lsp_definition"}:
                continue
            # Older reports store just the resolved location. Errors may also mention
            # file:line, so a location embedded in prose does not establish a hit.
            if re.fullmatch(r"\S+:\d+", reply):
                return True
            if tool == "lsp_find_usages":
                if reply.startswith("Psalm (") and re.search(r" - \S+:\d+:", reply):
                    return True
                if reply.startswith("- ") and re.search(r" → \S+:\d+ \(", reply):
                    return True
            elif reply.startswith("- ") and re.search(r":\d+\b", reply):
                return True
        return False

    @property
    def resolver_verified(self) -> bool:
        return self.has_resolved_symbol or bool(self.reachability and self.repository_code_collected)

    def blocks(self) -> dict[str, str]:
        blocks = {"context": self.code_context or ""}
        for prefix, values in (("trace", self.trace), ("symbol", self.symbol_context),
                               ("repo", self.evidence_blocks), ("fact", self.code_facts)):
            blocks.update({f"{prefix}-{index}": value for index, value in enumerate(values, 1)})
        return blocks

    def reference(self, block_id: str, first: int, last: int) -> str | None:
        block = self.blocks().get(block_id)
        if block is None or first < 1 or last < first:
            return None
        lines = block.splitlines()
        if last > len(lines):
            return None
        return "\n".join(lines[first - 1:last])

    def quotable_text(self) -> str:
        """The prompt material without presentation-only citation markers."""
        from .context.builder import render_for_prompt

        return render_for_prompt(self, mark_citations=False)


class VerdictLabel(str, Enum):
    confirmed = "confirmed"
    false_positive = "false_positive"
    unknown = "unknown"


class EvidenceClass(str, Enum):
    secret_value = "SECRET_VALUE"
    identifier_only = "IDENTIFIER_ONLY"
    test_placeholder = "TEST_PLACEHOLDER"
    exploitable_dataflow = "EXPLOITABLE_DATAFLOW"
    sanitized_dataflow = "SANITIZED_DATAFLOW"
    insufficient_context = "INSUFFICIENT_CONTEXT"


class DataflowRole(str, Enum):
    source = "source"
    propagation = "propagation"
    sanitizer = "sanitizer"
    sink = "sink"


class DataflowStep(BaseModel):
    """One hop of the reconstructed path, in the model's own words."""

    model_config = ConfigDict(extra="forbid")

    order: int
    role: DataflowRole
    location: str | None = None
    code: str | None = None
    explanation: str = ""
    tainted: bool = True
    grounded: bool = True


class VulnerableSymbol(BaseModel):
    """The specific thing that is wrong — the answer to 'what exactly?'."""

    model_config = ConfigDict(extra="forbid")

    name: str
    kind: Literal["sink", "api_call", "literal", "generator", "algorithm", "config_key"]
    location: str | None = None
    why: str = ""


class EvidenceQuote(BaseModel):
    """A verbatim line plus what it proves."""

    model_config = ConfigDict(extra="forbid")

    quote: str = Field(default="", description="Verbatim text, or empty when a block reference is provided.")
    block_id: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    why: str = Field(default="", description="What this line proves. Free prose belongs here, not in `quote`.")
    grounded: bool = True

    def resolve(self, pkg: EvidencePackage) -> EvidenceQuote:
        if not self.block_id:
            return self
        text = None
        if self.start_line is not None and self.end_line is not None:
            text = pkg.reference(self.block_id, self.start_line, self.end_line)
        return self.model_copy(update={"quote": text or "", "grounded": bool(text and text.strip())})


class Verdict(BaseModel):
    """The strict contract the model must return."""

    model_config = ConfigDict(extra="forbid")

    verdict: VerdictLabel
    evidence_class: EvidenceClass
    confidence: float = Field(ge=0.0, le=1.0)
    self_reported_confidence: float | None = None
    model_confidence: float | None = None
    evidence_confidence: float | None = None
    decision_confidence: float | None = None
    confidence_band: Literal["high", "medium", "low"] | None = None
    confidence_rationale: str = Field(
        default="",
        description="Why this number and not a higher/lower one. Forces the model to justify certainty.",
    )
    exploitability: Literal["trivial", "moderate", "difficult"] | None = None
    impact: Literal["critical", "high", "medium", "low"] | None = None
    cwe: str | None = None
    vulnerable_symbol: VulnerableSymbol | None = None
    dataflow: list[DataflowStep] = Field(default_factory=list)
    evidence: list[EvidenceQuote] = Field(default_factory=list)
    reason: str = ""
    missing_information: list[str] = Field(default_factory=list)
    blocking_question: str | None = Field(
        default=None,
        description="For `unknown` only: the single fact that would settle it. Tells the human where to look.",
    )
    requires_human_review: bool = True


class SCASummary(BaseModel):
    """What the dependency chain found, in the shape a report table needs."""

    model_config = ConfigDict(extra="forbid")

    package: str = ""
    installed_version: str = ""
    placement: str = ""
    upgrade: str = ""
    fixed_in: str = ""
    """The lowest published fix above the installed version, "" when none is known."""
    symbol: str = ""
    what_changed: str = ""
    flaw: str = ""
    flaw_ru: str = ""
    outcome: str = ""
    outcome_note: str = ""
    call_sites: list[str] = Field(default_factory=list)
    trace: str = ""
    external: str = ""
    owner: str = ""
    condition: str = ""
    condition_state: str = ""
    condition_hits: list[str] = Field(default_factory=list)
    exploitability: str = ""
    audit: str = ""
    audit_zones: dict[str, dict[str, str]] = Field(default_factory=dict)
    tool_evidence: dict[str, str] = Field(default_factory=dict)
    closure_kind: str = ""
    audited: bool = False
    route: str = ""
    codeql_calls: list[str] = Field(default_factory=list)
    problems: list[str] = Field(default_factory=list)
    shipped: str = ""
    runtime: str = ""
    loaded_via: list[str] = Field(default_factory=list)
    call_evidence: str = ""
    severity: str = ""
    priority: str = ""
    policy: str = ""
    open_question: str = ""
    dependency_context: str = ""


class TriageRecord(BaseModel):
    """One fully-audited decision: verdict + everything needed to reproduce it."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    cwe: str | None
    file_path: str
    kind: Literal["weakness", "dependency", "misconfiguration", "license", "business_logic"] = "weakness"
    severity: Severity = Severity.unknown
    rule_id: str | None = None
    start_line: int | None = None
    trace: list[TraceStep] = Field(default_factory=list)
    symbol_context: list[str] = Field(default_factory=list)
    reachability: str | None = None
    challenge_note: str | None = None
    challenge: dict = Field(default_factory=dict)
    tool_evidence: dict[str, str] = Field(default_factory=dict)
    evidence_blocks: dict[str, str] = Field(default_factory=dict)
    verdict: Verdict
    original_verdict: Verdict | None = None
    overrides: list[str] = Field(default_factory=list)
    decided_by: Literal["scope", "heuristics", "policy", "llm", "post_validation", "challenged", "error"] = "llm"
    provider: str | None = None
    model: str | None = None
    prompt_id: str | None = None
    prompt_version: str | None = None
    latency_ms: int | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    token_budget: dict[str, int | float | bool | None] | None = None
    analysis_language: str = ""
    cost_usd: float | None = None
    attempts: int = 1
    error: str | None = None
    fingerprint: str | None = None
    reused: bool = False
    shared_review_id: str | None = None
    sca: SCASummary | None = None
    code_questions: list[str] = Field(default_factory=list)
    context_notes: list[str] = Field(default_factory=list)
    timings: dict[str, float] = Field(default_factory=dict)
    stage_metrics: dict[str, dict[str, int | float]] = Field(default_factory=dict)
    applicability_assessed: bool = True
    recommendation: str | None = None
    evidence_manifest: dict[str, str] = Field(default_factory=dict)
    exposure: str = ""
    """Who can reach the code: "" (not read), or "authenticated: …" when the application's
    access control puts the file behind a login. It orders the queue; it closes nothing."""
