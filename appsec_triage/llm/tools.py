"""A native tool-calling loop for the steps where the model directs a search."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from .. import timing

log = logging.getLogger(__name__)

TOOL_MODE_NOTE = (
    "\n\n## How to ask in this conversation\n"
    "Do not return JSON here. Ask through the tools, one question per call; the "
    "limits stated above still apply. Batch independent calls in one turn; read "
    "their answers before dependent calls. "
    "When you have what you need — or nothing is worth asking — stop calling "
    "tools and reply with one short sentence. Give no verdict here."
)


def supports_tools(client: Any) -> bool:
    """True only for a client that declares native tool calls."""
    return getattr(client, "supports_tools", False) is True and callable(getattr(client, "chat_tools", None))


def function_tool(name: str, description: str, properties: dict[str, dict], required: list[str]) -> dict[str, Any]:
    """One tool definition in the Chat Completions function-calling shape."""
    return {"type": "function", "function": {
        "name": name,
        "description": description,
        "parameters": {"type": "object", "required": required, "properties": properties},
    }}


@dataclass(slots=True)
class ToolLoop:
    """What one tool conversation cost and how it ended."""

    turns: list = field(default_factory=list)
    calls: int = 0
    error: str = ""
    cache: dict[str, str] = field(default_factory=dict)
    evidence: dict[str, str] = field(default_factory=dict)
    stalled: int = 0


def run_calls(calls, offered, handlers, loop, *, max_calls: int, parallel: int,
              priority_tools=(), stop_when=None) -> list[str]:
    """Answer one turn's tool calls, `parallel` of them at a time, in the order asked.

    The budget is taken before a call starts, not after it returns: two calls
    running side by side must not both see the last free slot. A handler that
    raises spends its slot like any other — a failed question was still asked.
    """
    answers: list[str | None] = [None] * len(calls)
    run_me: list[int] = []
    for index, call in enumerate(calls):
        if loop.calls >= max_calls:
            answers[index] = "Not run: the limit of questions for this step is reached."
        elif call.name not in offered:
            answers[index] = f"Unknown tool {call.name!r}. Available: {', '.join(sorted(offered))}."
        else:
            loop.calls += 1
            run_me.append(index)

    def invoke(index: int) -> str:
        call = calls[index]
        key = json.dumps([call.name, call.arguments or {}], sort_keys=True, ensure_ascii=False)
        repeated = key in loop.cache
        timing.tool(call.name, repeated=repeated)
        if repeated:
            return loop.cache[key]
        log.info("model tool call: %s(%s)", call.name,
                 json.dumps(call.arguments or {}, ensure_ascii=False)[:300])
        try:
            answer = handlers[call.name](call.arguments or {})
            loop.cache[key] = answer
            return answer
        except Exception as exc:  # noqa: BLE001 - one bad call, not the conversation
            log.debug("tool %s failed: %s", call.name, exc)
            return f"Not run: {type(exc).__name__}: {exc}"

    leaders, duplicates = {}, {}
    for index in run_me:
        key = json.dumps([calls[index].name, calls[index].arguments or {}], sort_keys=True, ensure_ascii=False)
        if key in leaders:
            duplicates[index] = leaders[key]
            timing.tool(calls[index].name, repeated=True)
        else:
            leaders[key] = index
    run_me = [i for i in run_me if i not in duplicates]
    priority = [i for i in run_me if calls[i].name in priority_tools]
    for index in priority:
        answers[index] = invoke(index)
    run_me = [i for i in run_me if i not in priority]
    if stop_when is not None and stop_when():
        for index in run_me:
            answers[index] = "Not run: the prerequisite closed this investigation."
        run_me = []
    if len(run_me) > 1 and parallel > 1:
        with ThreadPoolExecutor(max_workers=min(parallel, len(run_me))) as pool:
            for index, answer in zip(run_me, pool.map(timing.carry(invoke), run_me)):
                answers[index] = answer
    else:
        for index in run_me:
            answers[index] = invoke(index)
    for index, leader in duplicates.items():
        answers[index] = answers[leader]
    return [a if a is not None else "" for a in answers]


def run_tool_loop(
    client: Any,
    system: str,
    user: str,
    tools: list[dict[str, Any]],
    handlers: dict[str, Callable[[dict[str, Any]], str]],
    *,
    max_calls: int,
    max_turns: int,
    parallel: int = 1,
    stalled_limit: int = 3,
    history_keep_turns: int = 2,
    priority_tools=(),
    stop_when=None,
) -> ToolLoop:
    """Hold one tool-calling conversation; the handlers do the work."""
    loop = ToolLoop()
    messages: list[dict[str, Any]] = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    tools, handlers = list(tools), dict(handlers)
    if history_keep_turns:
        tools.append(function_tool("read_evidence", "Retrieve an original tool evidence block from this conversation.",
                                   {"block_id": {"type": "string"}}, ["block_id"]))
        handlers["read_evidence"] = lambda args: loop.evidence.get(str(args.get("block_id")), "Unknown block.")
    offered = {tool["function"]["name"] for tool in tools}
    history: list[tuple[int, str]] = []
    seen: set[str] = set()
    for turn_index in range(max(1, max_turns)):
        left = getattr(client, "budget_left_usd", None)
        if isinstance(left, (int, float)) and not isinstance(left, bool) and left <= 0:
            loop.error = "бюджет прогона исчерпан"
            break
        try:
            turn = client.chat_tools(messages, tools)
        except Exception as exc:  # noqa: BLE001 - the step keeps what it gathered
            loop.error = str(exc) or type(exc).__name__
            break
        loop.turns.append(turn)
        timing.event(model_turns=1, requested_tool_calls=len(turn.tool_calls))
        if not turn.tool_calls:
            break
        messages.append(turn.message)
        answers = run_calls(turn.tool_calls, offered, handlers, loop,
                            max_calls=max_calls, parallel=parallel,
                            priority_tools=priority_tools, stop_when=stop_when)
        for call, content in zip(turn.tool_calls, answers):
            block_id = f"tool-{len(loop.evidence)}"
            loop.evidence[block_id] = content
            messages.append(client.tool_result_message(call, content))
            history.append((len(messages) - 1, block_id))
            fact = " ".join(content.split())
            if (call.name == "read_evidence" or fact in seen
                    or content.startswith(("Not run:", "Unknown tool"))):
                loop.stalled += 1
            else:
                loop.stalled = 0
                seen.add(fact)
        if history_keep_turns:
            recent = sum(len(t.tool_calls) for t in loop.turns[-history_keep_turns:])
            for index, block_id in history[:-recent] if recent else history:
                original = loop.evidence[block_id]
                addresses = list(dict.fromkeys(re.findall(r"[\w./\\-]+:\d+(?:[-:]\d+)?", original)))[:6]
                coverage = ("INCOMPLETE; absence is inconclusive" if "incomplete" in original.lower() else
                            "Reread original before relying on an absence/coverage claim")
                messages[index] = {**messages[index], "content": (
                    f"Evidence {block_id} ({len(original.splitlines())} lines). "
                    f"Locations: {', '.join(addresses) or 'see original block'}. "
                    f"Coverage: {coverage}. "
                    f"Established: {' '.join(original.split())[:200]}. "
                    "Original available with read_evidence(block_id).")}
        if stalled_limit and loop.stalled >= stalled_limit:
            loop.error = f"INCOMPLETE: {loop.stalled} consecutive tool calls produced no new evidence"
            break
        if stop_when is not None and stop_when():
            break
        if loop.calls >= max_calls:
            loop.error = "INCOMPLETE: tool call limit reached"
            break
    else:
        loop.error = "INCOMPLETE: tool turn limit reached"
    return loop
