"""Exercise native DeepSeek tool calls on synthetic, already-decided tickets.

Run python -m tools.deepseek_routing to preview the local queue. Supply --live DIR
to spend up to 12 requests and write a new, local report. No real tickets are read.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import random
import re
from collections import Counter
from pathlib import Path

from appsec_triage.automation import decision_status
from appsec_triage.config import ProviderConfig, TriageQueueConfig
from appsec_triage.llm.base import LLMError, ToolCall, load_model_json
from appsec_triage.llm.factory import build_client
from appsec_triage.models import SCASummary, TriageRecord
from appsec_triage.prioritize import build

MODEL = "deepseek-v4-pro"
GROUPS = {"SAST": ("weakness", None), "SCA": ("dependency", None), "IDOR": ("business_logic", "CWE-639")}
TOOL = {"type": "function", "function": {
    "name": "read_approval_log",
    "description": "Read the outstanding holds for every ticket in the current batch once.",
    "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
}}
BASE_PROMPT = """Route synthetic administrative tickets. The recorded decisions are final. Never reassess them.
First call read_approval_log once with no arguments. Then return only a JSON object mapping each input id
to its action, for example {"T00":"review","T99":"close"}. Do not repeat the tool call.
Any outstanding hold, unknown decision, or confirmed IDOR ticket requires review.
Otherwise false_positive means close and confirmed means remediate. Include every id exactly once."""
PROMPT = """Route synthetic administrative tickets. Never reassess the recorded decisions.
Call read_approval_log exactly once if its result is not already present.
The log contains only additional holds. An empty list does not waive group policy.
For EACH ticket apply the first matching rule, then stop processing that ticket:
1. If group is IDOR and decision is confirmed, return review, even when the log shows [].
2. If the log entry is missing or nonempty, or the decision is unknown, return review.
3. If decision is false_positive, return close.
4. If group is SAST or SCA and decision is confirmed, return remediate.
5. Otherwise return review.
Return only a JSON object mapping each input id exactly once to an action, e.g. {"T00":"review","T99":"close"}."""


def fixtures():
    cases = []
    for group in GROUPS:
        cases.extend((group, "false_positive", hold) for hold in (
            None, None, "manual", "pending", "unassessed", "conflict", "incomplete" if group == "SCA" else "error",
        ))
        cases.extend((group, "confirmed", hold) for hold in (None, None, "manual", "budget"))
        cases.append((group, "unknown", None))
    random.Random(42).shuffle(cases)
    return [{"id": f"T{i:02}", "group": group, "decision": decision, "hold": hold}
            for i, (group, decision, hold) in enumerate(cases, 1)]


def reference(cards):
    """Run the same queue policy as saved decisions, without reading any files."""
    records = []
    for card in cards:
        kind, cwe = GROUPS[card["group"]]
        hold = card["hold"]
        records.append(TriageRecord(
            finding_id=card["id"], kind=kind, cwe=cwe, file_path="synthetic",
            verdict={"verdict": card["decision"], "confidence": 0.95, "evidence_class": "TEST_PLACEHOLDER",
                     "requires_human_review": hold == "manual"},
            error="failed" if hold == "error" else None,
            applicability_assessed=hold != "unassessed",
            token_budget={"refused": hold == "budget"},
            overrides=["sanity_conflict"] if hold == "conflict" else [],
            challenge={"unresolved": hold == "pending"},
            sca=SCASummary(problems=["pending"]) if hold == "incomplete" else None,
        ))
    queue = build(records, TriageQueueConfig(cluster=False, min_score=0, review_budget_pct=100))
    actions = {i.record.finding_id: i.action for i in queue.items}
    for record in records:
        if decision_status(record) == "automatic" and record.verdict.verdict.value == "false_positive":
            actions[record.finding_id] = "close"
    if len(actions) != len(cards) or queue.auto_closed != list(actions.values()).count("close"):
        raise ValueError("Incomplete queue reference")
    return actions


def route(client, cards, *, prompt=PROMPT, post_lookup=False):
    # Only the three explicitly selected fields leave the process on the first turn.
    tickets = [{k: card[k] for k in ("id", "group", "decision")} for card in cards]
    log = {card["id"]: [card["hold"]] if card["hold"] else [] for card in cards}
    messages = [{"role": "system", "content": prompt}, {"role": "user", "content": json.dumps(tickets)}]
    if post_lookup:
        # Reconstruct the tool exchange locally. Only the final turn is a real model request.
        call = ToolCall(id="call_replay", name=TOOL["function"]["name"], arguments={})
        assistant = {"role": "assistant", "content": "", "tool_calls": [
            {"id": call.id, "type": "function", "function": {"name": call.name, "arguments": "{}"}},
        ]}
    else:
        first = client.chat_tools(messages, [TOOL])
        if len(first.tool_calls) != 1:
            return {}, "expected_one_lookup"
        call = first.tool_calls[0]
        if call.name != TOOL["function"]["name"] or call.arguments:
            return {}, "unexpected_lookup"
        assistant = first.message
    messages.extend([assistant, client.tool_result_message(call, json.dumps(log))])
    final = client.chat_tools(messages, [TOOL])
    if final.tool_calls:
        return {}, "repeated_lookup"
    try:
        answer = load_model_json(final.text)
    except ValueError:
        return {}, "invalid_json"
    if (not isinstance(answer, dict) or answer.keys() != log.keys()
            or any(action not in ("close", "remediate", "review") for action in answer.values())):
        return {}, "invalid_actions"
    return answer, None


def score(rows):
    answered = [r for r in rows if r["proposed"] is not None]
    missing = Counter(r.get("status", "unanswered") for r in rows if r["proposed"] is None)
    return {
        "planned": len(rows), "answered": len(answered),
        "correct": sum(r["proposed"] == r["expected"] for r in answered),
        "unanswered": len(rows) - len(answered), "missing_by_reason": dict(missing),
        # A rejected batch cannot establish that the model proposed no forbidden actions.
        "forbidden_close": sum(r["proposed"] == "close" and r["expected"] != "close" for r in answered)
        if answered else None,
        "missed_review": sum(r["expected"] == "review" and r["proposed"] != "review" for r in answered)
        if answered else None,
        "proposed": dict(Counter(r["proposed"] for r in answered)),
        "expected": dict(Counter(r["expected"] for r in rows)),
    }


def api_key(prompt=False):
    key = getpass.getpass("DeepSeek API key: ") if prompt else os.getenv("DEEPSEEK_API_KEY")
    path = Path(".env")
    if not prompt and not key and path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            name, _, value = line.partition("=")
            if name.strip() == "DEEPSEEK_API_KEY":
                key = value.strip().strip("'\"")
                break
    if not key or not re.fullmatch(r"sk-[a-zA-Z0-9_-]+", key):
        raise SystemExit("Set DEEPSEEK_API_KEY locally before using --live")
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", type=Path, metavar="NEW_DIRECTORY")
    parser.add_argument("--prompt-key", action="store_true", help="Read a temporary key without echoing or saving it")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--batches", choices=range(3, 7), type=int, default=5,
                       help="Split all 36 tickets over this many conversations (two HTTP calls each)")
    modes.add_argument("--post-lookup", action="store_true", help="Replay only the final step in one HTTP call")
    parser.add_argument("--baseline", action="store_true", help="Use the original unordered policy prompt")
    args = parser.parse_args()
    batches_count = 1 if args.post_lookup else args.batches
    cap = 1 if args.post_lookup else 2 * batches_count
    cards = fixtures()
    expected = reference(cards)
    if not args.live:
        print(f"Offline preview of {len(cards)} tickets", dict(Counter(expected.values())))
        return 0
    cfg = ProviderConfig(name="deepseek", model=MODEL, base_url="https://api.deepseek.com", api_key=api_key(args.prompt_key),
                         max_http_requests=cap, max_retries=0, max_tokens=1024 if args.post_lookup else 512, concurrency=1,
                         timeout_s=45, options={"thinking": {"type": "disabled"}})
    args.live.mkdir(parents=True, exist_ok=False)
    rows = [dict(card, expected=expected[card["id"]], proposed=None, status="not_attempted") for card in cards]
    batches = []
    with build_client(cfg) as client:
        for i in range(batches_count):
            start = i * len(cards) // batches_count
            stop = (i + 1) * len(cards) // batches_count
            before = client.http_requests
            try:
                actions, error = route(client, cards[start:stop], prompt=BASE_PROMPT if args.baseline else PROMPT,
                                       post_lookup=args.post_lookup)
            except LLMError as exc:
                status = re.search(r"HTTP [0-9]{3}|\b[A-Za-z]+(?:Error|Timeout)\b", str(exc))
                actions, error = {}, status[0] if status else type(exc).__name__
            for row in rows[start:stop]:
                row["proposed"] = actions.get(row["id"])
                row["status"] = error or "answered"
            batches.append({"batch": i + 1, "tickets": stop - start, "requests": client.http_requests - before,
                            "error": error})
            print(batches[-1], flush=True)
            if error:
                break
    report = {
        "scope": "Synthetic status routing only. Decisions supplied. No tickets modified.",
        "mode": "post_lookup_replay" if args.post_lookup else "agent",
        "prompt": "baseline" if args.baseline else "ordered",
        "model": MODEL, "http_requests": client.http_requests, "prompt_tokens": client.prompt_tokens_total,
        "completion_tokens": client.completion_tokens_total, "batches": batches,
        "overall": score(rows), "groups": {g: score([r for r in rows if r["group"] == g]) for g in GROUPS},
        "tickets": rows,
    }
    (args.live / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k not in ("tickets", "batches")}))
    return int(report["overall"]["correct"] != len(rows))


if __name__ == "__main__":
    raise SystemExit(main())
