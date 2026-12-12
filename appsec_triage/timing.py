"""Seconds a finding spends per kind of work, added up from wherever that work runs.

A finding's time goes to the model, the language server, Psalm and to waiting for
Psalm, several of them at once when its questions run side by side. The pipeline opens
a collection per finding; the code doing the work only says what kind it is. The sums
of work done in parallel can exceed the finding's total.
"""

from __future__ import annotations

import contextvars
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TypeVar

_CURRENT: contextvars.ContextVar[dict[str, float] | None] = contextvars.ContextVar(
    "appsec_timings", default=None)
_LOCK = threading.Lock()
_METRICS: contextvars.ContextVar[dict | None] = contextvars.ContextVar("appsec_metrics", default=None)
_PHASE = contextvars.ContextVar("appsec_phase", default="other")
T = TypeVar("T")


@contextmanager
def collecting(timings: dict[str, float], metrics: dict | None = None) -> Iterator[dict[str, float]]:
    """Add the time measured inside, in this thread and in the ones it `carry`s to, to `timings`."""
    token = _CURRENT.set(timings)
    metrics_token = _METRICS.set(metrics)
    try:
        yield timings
    finally:
        _CURRENT.reset(token)
        _METRICS.reset(metrics_token)


@contextmanager
def phase(name: str):
    token = _PHASE.set(name)
    try:
        yield
    finally:
        _PHASE.reset(token)


def current_phase() -> str:
    return _PHASE.get()


def request(seconds: float, usage: dict | None, *, error: bool = False, estimated: int = 0) -> None:
    metrics = _METRICS.get()
    if metrics is None:
        return
    usage = usage or {}
    with _LOCK:
        row = metrics.setdefault(_PHASE.get(), {})
        row["requests"] = row.get("requests", 0) + 1
        row["seconds"] = row.get("seconds", 0.0) + seconds
        row["errors"] = row.get("errors", 0) + int(error)
        for field, source in (("input_tokens", "prompt_tokens"), ("output_tokens", "completion_tokens")):
            value = usage.get(source)
            if isinstance(value, int) and value >= 0:
                row[field] = row.get(field, 0) + value
        if not usage:
            row["estimated_tokens"] = row.get("estimated_tokens", 0) + estimated
        cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0)
        if type(cached) is int and 0 <= cached <= usage.get("prompt_tokens", 0):
            row["cached_input_tokens"] = row.get("cached_input_tokens", 0) + cached


def tool(name: str, *, repeated: bool = False) -> None:
    metrics = _METRICS.get()
    if metrics is not None:
        with _LOCK:
            row = metrics.setdefault(_PHASE.get(), {})
            row["tool_calls"] = row.get("tool_calls", 0) + 1
            row["repeated_tool_calls"] = row.get("repeated_tool_calls", 0) + int(repeated)


def event(**values: float) -> None:
    metrics = _METRICS.get()
    if metrics is not None:
        with _LOCK:
            row = metrics.setdefault(_PHASE.get(), {})
            for name, value in values.items():
                row[name] = row.get(name, 0) + value


def add(kind: str, seconds: float) -> None:
    timings = _CURRENT.get()
    if timings is None or seconds <= 0:
        return
    with _LOCK:
        timings[kind] = timings.get(kind, 0.0) + seconds


@contextmanager
def measure(kind: str) -> Iterator[None]:
    started = time.monotonic()
    try:
        yield
    finally:
        add(kind, time.monotonic() - started)


def carry(function: Callable[..., T]) -> Callable[..., T]:
    """`function` for a worker thread, its time added to the finding that handed it over."""
    context = contextvars.copy_context()

    def run(*args, **kwargs):
        return context.copy().run(function, *args, **kwargs)

    return run
