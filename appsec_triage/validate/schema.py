"""The JSON contract, and a tolerant parser for models that don't honour it."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from ..llm.base import load_model_json
from ..models import Verdict

VERDICT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "verdict",
        "evidence_class",
        "confidence",
        "confidence_rationale",
        "exploitability",
        "impact",
        "cwe",
        "vulnerable_symbol",
        "dataflow",
        "evidence",
        "reason",
        "missing_information",
        "blocking_question",
        "requires_human_review",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": ["confirmed", "false_positive", "unknown"]},
        "evidence_class": {
            "type": "string",
            "enum": [
                "SECRET_VALUE",
                "IDENTIFIER_ONLY",
                "TEST_PLACEHOLDER",
                "EXPLOITABLE_DATAFLOW",
                "SANITIZED_DATAFLOW",
                "INSUFFICIENT_CONTEXT",
            ],
        },
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "exploitability": {"type": ["string", "null"], "enum": ["trivial", "moderate", "difficult", None]},
        "impact": {"type": ["string", "null"], "enum": ["critical", "high", "medium", "low", None]},
        "confidence_rationale": {
            "type": "string",
            "description": "Why this number: what you are sure of, and what keeps it from being higher.",
        },
        "cwe": {"type": ["string", "null"]},
        "vulnerable_symbol": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "required": ["name", "kind", "location", "why"],
            "properties": {
                "name": {
                    "type": "string",
                    "description": (
                        "The exact call, literal, algorithm or config key this finding is about, "
                        "copied verbatim from the input, e.g. 'stmt.executeQuery' or "
                        "'MessageDigest.getInstance(\"MD5\")' or 'new Random()'."
                    ),
                },
                "kind": {
                    "type": "string",
                    "enum": ["sink", "api_call", "literal", "generator", "algorithm", "config_key"],
                },
                "location": {"type": ["string", "null"], "description": "file:line, copied from the input."},
                "why": {
                    "type": "string",
                    "description": "One sentence: why this symbol is dangerous — or why it is harmless here.",
                },
            },
        },
        "dataflow": {
            "type": "array",
            "description": (
                "The path, one hop per step, ordered. Reconstruct from TRACE, CODE CONTEXT, "
                "RESOLVED SYMBOLS and REPOSITORY EVIDENCE. If no path was provided, return an "
                "empty array — do not invent hops."
            ),
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["order", "role", "location", "code", "explanation", "tainted"],
                "properties": {
                    "order": {"type": "integer"},
                    "role": {"type": "string", "enum": ["source", "propagation", "sanitizer", "sink"]},
                    "location": {"type": ["string", "null"]},
                    "code": {"type": ["string", "null"], "description": "Exact quote from the input, or null."},
                    "explanation": {"type": "string"},
                    "tainted": {"type": "boolean", "description": "Is the value still attacker-controlled here?"},
                },
            },
        },
        "evidence": {
            "type": "array",
            "description": (
                "Cite a marked evidence block by ID and inclusive 1-based offsets within it. "
                "Leave quote empty for references. Otherwise supply exact text from the input. "
                "Explain the fact established by each citation in why."
            ),
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["quote", "why", "block_id", "start_line", "end_line"],
                "properties": {
                    "quote": {
                        "type": "string",
                        "description": "Empty for a block reference, otherwise verbatim source text.",
                    },
                    "block_id": {"type": ["string", "null"], "description": "Use null for a verbatim citation."},
                    "start_line": {"type": ["integer", "null"], "minimum": 1},
                    "end_line": {"type": ["integer", "null"], "minimum": 1},
                    "why": {
                        "type": "string",
                        "description": "What this line establishes. Prose goes here.",
                    },
                },
            },
        },
        "reason": {"type": "string"},
        "missing_information": {"type": "array", "items": {"type": "string"}},
        "blocking_question": {
            "type": ["string", "null"],
            "description": (
                "Required when verdict is `unknown`: the ONE fact about THIS finding that would "
                "settle it, phrased so a human knows exactly which file or function to open. "
                "Must be specific to the code you were shown. Null for any other verdict."
            ),
        },
        "requires_human_review": {"type": "boolean"},
    },
}


class SchemaError(ValueError):
    pass


def parse_verdict(text: str) -> Verdict:
    try:
        data = load_model_json(text)
    except ValueError as exc:
        raise SchemaError(str(exc)) from None
    return _build(data)


def _build(data: object) -> Verdict:
    if not isinstance(data, dict):
        raise SchemaError(f"expected a JSON object, got {type(data).__name__}")

    fields = {}
    for key, value in data.items():
        name = key.strip().lower()
        if name in VERDICT_SCHEMA["properties"]:
            if name in fields:
                raise SchemaError(f"ambiguous verdict field: {name}")
            fields[name] = value
    data = fields
    if isinstance(data.get("confidence"), bool):
        raise SchemaError("confidence must be a number")
    review = data.get("requires_human_review")
    if review is None:
        data["requires_human_review"] = True
    elif isinstance(review, str) and review.strip().lower() in {"true", "false"}:
        data["requires_human_review"] = review.strip().lower() == "true"
    elif not isinstance(review, bool):
        raise SchemaError("requires_human_review must be a boolean")
    for key in ("reason", "confidence_rationale"):
        if data.get(key) is None:
            data[key] = ""
    for key in ("verdict", "impact", "exploitability"):
        if isinstance(data.get(key), str):
            data[key] = data[key].strip().lower() or None
    if isinstance(data.get("evidence_class"), str):
        data["evidence_class"] = data["evidence_class"].strip().upper()
    if isinstance(data.get("evidence"), list):
        data["evidence"] = [
            {"quote": e, "why": ""} if isinstance(e, str) else e
            for e in data["evidence"]
            if isinstance(e, (str, dict))
        ]

    for key in ("evidence", "missing_information", "dataflow"):
        val = data.get(key)
        if isinstance(val, str):
            data[key] = [{"quote": val, "why": ""}] if key == "evidence" else ([val] if key != "dataflow" else [])
        elif val is None:
            data[key] = []
    if isinstance(data.get("dataflow"), list):
        steps = [s for s in data["dataflow"] if isinstance(s, dict)]
        step_keys = set(VERDICT_SCHEMA["properties"]["dataflow"]["items"]["properties"]) | {"grounded"}
        for i, raw_step in enumerate(steps, 1):
            # Some models put the role in "step" or "order". Array order already
            # specifies the sequence, so no evidence or verdict needs to be inferred.
            order = raw_step.get("order", raw_step.get("step"))
            if isinstance(order, str) and order.strip().lower() in ("source", "propagation", "sanitizer", "sink"):
                raw_step.setdefault("role", order.strip().lower())
                raw_step["order"] = i
            elif isinstance(order, str) and not order.strip().isdigit():
                raw_step["order"] = i
            for alias, ours in (("step", "order"), ("type", "role"), ("why", "explanation")):
                if ours not in raw_step and alias in raw_step:
                    raw_step[ours] = raw_step[alias]
            for key in list(raw_step):
                if key not in step_keys:
                    del raw_step[key]
            raw_step.setdefault("order", i)
            if raw_step.get("explanation") is None:
                raw_step["explanation"] = ""
            role = str(raw_step.get("role", "propagation")).strip().lower()
            raw_step["role"] = role if role in ("source", "propagation", "sanitizer", "sink") else "propagation"
        data["dataflow"] = steps
    if isinstance(data.get("vulnerable_symbol"), str):
        data["vulnerable_symbol"] = {"name": data["vulnerable_symbol"], "kind": "api_call"}
    if isinstance(data.get("vulnerable_symbol"), dict):
        sym = data["vulnerable_symbol"]
        sym_keys = set(VERDICT_SCHEMA["properties"]["vulnerable_symbol"]["properties"])
        for key in list(sym):
            if key not in sym_keys:
                del sym[key]
        kind = str(sym.get("kind", "api_call")).strip().lower()
        valid = VERDICT_SCHEMA["properties"]["vulnerable_symbol"]["properties"]["kind"]["enum"]
        sym["kind"] = kind if kind in valid else "api_call"
        if sym.get("why") is None:
            sym["why"] = ""
        if not sym.get("name"):
            data["vulnerable_symbol"] = None
    if isinstance(data.get("evidence"), list):
        data["evidence"] = [
            {
                **{k: e[k] for k in ("block_id", "start_line", "end_line") if k in e},
                "quote": e.get("quote") or "",
                "why": str(e.get("why") or e.get("explanation") or ""),
            }
            for e in data["evidence"]
            if isinstance(e, dict) and (e.get("quote") or e.get("block_id"))
        ]
    if not data.get("evidence") and isinstance(data.get("dataflow"), list):
        seen: set[str] = set()
        data["evidence"] = [
            {"quote": code, "why": str(step.get("explanation") or "")}
            for step in data["dataflow"]
            if isinstance(code := step.get("code"), str) and code.strip() and not (code in seen or seen.add(code))
        ]
    try:
        parsed = Verdict.model_validate(data)
        parsed.dataflow.sort(key=lambda step: step.order)
        return parsed
    except ValidationError as exc:
        # This message is logged and included in the repair request. Never echo
        # the values submitted by the provider or an arbitrary metadata key.
        problems = exc.errors(include_url=False, include_context=False, include_input=False)
        detail = ", ".join(
            f"{problem['loc'][0] if problem['loc'] else 'verdict'}: {problem['type']}"
            for problem in problems[:6]
        )
        raise SchemaError(f"verdict failed schema validation: {detail}") from None
