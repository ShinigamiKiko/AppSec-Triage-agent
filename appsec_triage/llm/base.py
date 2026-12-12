"""Provider-agnostic LLM interface."""

from __future__ import annotations

import json
import logging
import math
import re
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar, runtime_checkable

import httpx

from .. import timing


class LLMError(RuntimeError):
    """Non-retryable provider failure."""


class LLMRetryableError(LLMError):
    """Transient failure: timeout, 429, 5xx, connection reset."""


class LLMAuthError(LLMError):
    """The provider refused the credentials (HTTP 401/403).

    Fatal for the whole run: every later call would fail the same way, so the
    client remembers it and refuses further calls without touching the network.
    """


class LLMTruncated(LLMError):
    """The reply hit the output limit: a longer limit helps, the same request again does not."""


log = logging.getLogger(__name__)

_BUDGET = threading.local()
_QUOTA_EXHAUSTED = re.compile(r"usage limit|insufficient_quota|quota exceeded|exceeded your current quota", re.IGNORECASE)
_FINDING: ContextVar[FindingBudget | None] = ContextVar("appsec_finding_budget", default=None)


class RequestPlan:
    """Protect the first verdict and review of other jobs from extra attempts."""

    # One failed retry may be specific to a job. Two on distinct jobs indicate
    # that the next ordinary review should demonstrate recovery first.
    _FAILED_PROBE_LIMIT = 2

    def __init__(self, *, hold_for_later: int = 0) -> None:
        self._lock = threading.Lock()
        self._hold_for_later = max(0, hold_for_later)
        self._pending: set[tuple[int, str]] = set()
        self._review_retry_owner: int | None = None
        self._failed_probes = 0

    def register(self, budget: FindingBudget, *, review: bool) -> None:
        with self._lock:
            self._pending.add((id(budget), "verdict"))
            if review:
                self._pending.add((id(budget), "challenge"))
            budget.plan = self

    def finish(self, budget: FindingBudget) -> None:
        """Release slots if a job stops early or doesn't need another pass."""
        with self._lock:
            if self._review_retry_owner == id(budget):
                self._review_retry_owner = None
                self._failed_probes += 1
            for stage in ("verdict", "challenge"):
                self._pending.discard((id(budget), stage))

    def review_succeeded(self, budget: FindingBudget) -> None:
        """A usable review response clears the streak, even on a first attempt."""
        with self._lock:
            self._failed_probes = 0
            if self._review_retry_owner == id(budget):
                self._review_retry_owner = None

    def claim(self, budget: FindingBudget, remaining: int, *, retry: bool, payload: dict, output_limit: int) -> int:
        """Reserve tokens before committing a slot. Local refusals never consume probes."""
        stage = timing.current_phase()
        key = (id(budget), stage)
        with self._lock:
            remaining -= self._hold_for_later
            if remaining <= 0:
                budget.refused = True
                timing.event(reserved_for_later_phase=1)
                raise LLMError("HTTP request budget reserved for a later phase")
            probe = False
            if key not in self._pending and (retry or stage == "challenge"):
                own = sum((id(budget), name) in self._pending for name in ("verdict", "challenge"))
                if remaining <= len(self._pending) - own:
                    probe = (retry and stage == "challenge" and self._review_retry_owner is None
                             and self._failed_probes < self._FAILED_PROBE_LIMIT)
                    if not probe:
                        budget.refused = True
                        timing.event(reserved_for_other_reviews=1)
                        raise LLMError("HTTP request budget reserved for pending first attempts")
            reserved = budget.reserve(payload, output_limit)
            self._pending.discard(key)
            if probe:
                self._review_retry_owner = id(budget)
                timing.event(review_retry_probes=1)
            return reserved


@dataclass
class FindingBudget:
    limit: int | None
    charged: int = 0
    estimated: int = 0
    calls: int = 0
    refused: bool = False
    timeout_s: float = 0
    started: float = 0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    plan: RequestPlan | None = field(default=None, repr=False)
    _pending: int = field(default=0, init=False, repr=False)

    @contextmanager
    def active(self):
        with self.lock:
            if not self.started:
                self.started = time.monotonic()
        token = _FINDING.set(self)
        try:
            yield
        finally:
            _FINDING.reset(token)

    def _check_locked(self) -> None:
        if self.timeout_s and self.started and time.monotonic() - self.started >= self.timeout_s:
            self.refused = True
            raise LLMError(f"finding time limit {self.timeout_s}s reached")
        if self.refused:
            raise LLMError("finding budget exhausted; the investigation is incomplete")

    def check(self) -> None:
        with self.lock:
            self._check_locked()

    def check_final(self) -> None:
        """Only issue a final result after all parallel requests are accounted for."""
        with self.lock:
            if self._pending or (self.limit is not None and self.charged > self.limit):
                self.refused = True
            self._check_locked()

    def reserve(self, payload: dict, output_limit: int) -> int:
        # UTF-8 bytes bound the visible text for byte-level tokenizers. Allow
        # extra tokens for chat framing; the provider supplies actual usage later.
        size = len(json.dumps(payload, ensure_ascii=False).encode()) + 1024
        reservation = size + output_limit
        with self.lock:
            self._check_locked()
            if self.limit is not None and self.charged + reservation > self.limit:
                self.refused = True
                raise LLMError(f"finding token limit {self.limit} reached: "
                               f"{max(0, self.limit - self.charged)} left, {reservation} needed for the next request")
            self.charged += reservation
            self.estimated += reservation
            self._pending += reservation
            self.calls += 1
        return reservation

    def settle(self, reservation: int, body: dict, *, output_limit: int | None = None) -> None:
        """Finish a request once, including transport failures with no usage."""
        prompt, completion = response_usage(body)
        complete = prompt is not None and completion is not None and prompt + completion > 0
        if complete:
            charge = prompt + completion
        else:
            # An incomplete receipt cannot release a reservation. Honor larger
            # reported totals and retain the allowance for any missing component.
            raw = body.get("usage")
            total = raw.get("total_tokens") if isinstance(raw, dict) else None
            charge = max(reservation, prompt or 0, completion or 0)
            if type(total) is int and 0 <= total < 2**63:
                charge = max(charge, total)
            if output_limit is not None:
                charge = max(charge, (prompt or 0) + output_limit, reservation - output_limit + (completion or 0))
        with self.lock:
            if not 0 < reservation <= self._pending:
                self.refused = True
                return
            self._pending -= reservation
            self.charged += charge - reservation
            self.estimated += (0 if complete else charge) - reservation
            # Finalized estimates count. Only running calls may still release tokens.
            if self.limit is not None and self.charged - self._pending > self.limit:
                self.refused = True


@contextmanager
def output_budget(tokens: int):
    """Allow replies of up to `tokens` for the calls made inside, on this thread."""
    previous = getattr(_BUDGET, "tokens", None)
    _BUDGET.tokens = max(tokens, previous or 0)
    try:
        yield
    finally:
        _BUDGET.tokens = previous


class _UnparsableReply(LLMRetryableError):
    """The reply was delivered but is not the JSON the schema asked for."""


@dataclass(slots=True)
class LLMResponse:
    text: str
    model: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    latency_ms: int = 0
    attempts: int = 1
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(slots=True)
class ToolCall:
    """One tool invocation the model asked for."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(slots=True)
class ToolTurn:
    """One model turn in a native tool-calling conversation."""

    text: str
    tool_calls: list[ToolCall]
    message: dict[str, Any]
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    latency_ms: int = 0
    attempts: int = 1


_Reply = TypeVar("_Reply", LLMResponse, ToolTurn)


def response_usage(body: dict) -> tuple[int | None, int | None]:
    """Keep unknown token counts distinct from explicit zeroes."""
    usage = body.get("usage")
    if not isinstance(usage, dict):
        usage = {}

    def count(value: Any) -> int | None:
        return value if type(value) is int and 0 <= value < 2**63 else None

    return (
        count(body.get("prompt_eval_count", usage.get("prompt_tokens"))),
        count(body.get("eval_count", usage.get("completion_tokens"))),
    )


def loads_relaxed(text: str) -> Any:
    """Parse a model's JSON, tolerating raw control characters inside strings.

    A model quoting source code writes the newline it saw, where the standard
    wants `\n`. Python's parser refuses that by default, so a reply that is
    otherwise perfectly good is thrown away and asked for again. Nothing else
    is relaxed: a genuinely broken reply still raises.
    """
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(text, strict=False)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _require_utf8(value: Any) -> None:
    """Check decoded JSON values and keys before they enter UTF-8 logs or prompts."""
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, item in value.items():
            _require_utf8(key)
            _require_utf8(item)
    elif isinstance(value, list):
        for item in value:
            _require_utf8(item)


# Match an already escaped pair first so that repairing a different, invalid
# backslash in the same response leaves the existing pair intact.
_BACKSLASH = re.compile(r'\\\\|\\(?![/"bfnrtu])')


def load_model_json(text: str) -> Any:
    """Decode one schema reply before reserialization can hide duplicate fields."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("пустой ответ" if text is None or isinstance(text, str) else "нет текстового ответа")
    stripped = text.strip().removeprefix("\ufeff").strip()
    opening, _, remainder = stripped.partition("\n")
    if opening.strip().lower() in ("```json", "```"):
        body, newline, closing = remainder.rpartition("\n")
        if newline and closing.strip() == "```":
            stripped = body.strip().removeprefix("\ufeff")

    def decode(value: str) -> Any:
        # As in loads_relaxed, allow actual newlines in quoted text.
        decoded = json.loads(
            value, strict=False, object_pairs_hook=_unique_fields,
            parse_constant=_finite_number, parse_float=_finite_number,
        )
        # JSON decoding joins valid escaped surrogate pairs but also accepts
        # isolated halves, which would otherwise fail when writing the report.
        _require_utf8(decoded)
        return decoded

    try:
        try:
            return decode(stripped)
        except json.JSONDecodeError as error:
            if not error.msg.startswith("Invalid \\escape"):
                raise
            # Repair at the transport boundary before paying for another call.
            return decode(_BACKSLASH.sub(r"\\\\", stripped))
    except (ValueError, RecursionError) as exc:
        shape = "кодовый блок" if "```" in text else "текст"
        position = f", строка {exc.lineno}, столбец {exc.colno}" if isinstance(exc, json.JSONDecodeError) else ""
        raise ValueError(f"форма ответа — {shape}{position}") from None


def to_strict_json(text: str, *, require_object: bool = False) -> str:
    """Accept a single JSON value, optionally wrapped in one Markdown code block."""
    value = load_model_json(text)
    if require_object and not isinstance(value, dict):
        raise ValueError("ожидался JSON-объект")
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def tool_arguments(raw: Any) -> dict[str, Any]:
    """A tool call's arguments as a dict, however the provider encoded them."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = loads_relaxed(raw)
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


@runtime_checkable
class LLMClient(Protocol):
    """The only surface the pipeline depends on."""

    name: str
    model: str

    def complete(self, system: str, user: str, *, json_schema: dict[str, Any] | None = None) -> LLMResponse: ...

    def estimate_cost(self, prompt_tokens: int | None, completion_tokens: int | None) -> float | None: ...

    def close(self) -> None: ...


def http_request_count(client: LLMClient) -> int:
    """Offline and recorded-response clients don't necessarily use HTTP."""
    count = getattr(client, "http_requests", None)
    return count if type(count) is int and count >= 0 else 0


class BaseHTTPClient(ABC):
    """Shared transport: one httpx client, bounded retries, exponential backoff."""

    def __init__(self, cfg: ProviderConfig) -> None:  # noqa: F821 - forward ref, see config.py
        self.cfg = cfg
        self.name = cfg.name
        self.model = cfg.model
        self._spend_lock = threading.Lock()
        self.calls = 0
        self.http_requests = 0
        self.prompt_tokens_total = 0
        self.completion_tokens_total = 0
        self.spend_usd = 0.0
        self._native_tools_rejected = False
        self._request_slots = threading.BoundedSemaphore(max(1, cfg.concurrency))
        self.fatal_error: LLMAuthError | None = None
        self._client = httpx.Client(
            base_url=cfg.base_url,
            timeout=httpx.Timeout(cfg.timeout_s, connect=cfg.connect_timeout_s),
            headers=self._headers(),
        )


    @abstractmethod
    def _headers(self) -> dict[str, str]: ...

    @abstractmethod
    def _build_payload(self, system: str, user: str, json_schema: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
        """Return (path, json_body)."""

    @abstractmethod
    def _parse(self, body: dict[str, Any]) -> tuple[str, int | None, int | None]:
        """Return (text, prompt_tokens, completion_tokens)."""


    def _refuse_if_fatal(self) -> None:
        if self.fatal_error is not None:
            raise self.fatal_error

    @contextmanager
    def _request_slot(self, budget):
        if budget and budget.timeout_s:
            budget.check()
            remaining = max(0, budget.timeout_s - (time.monotonic() - budget.started))
            acquired = self._request_slots.acquire(timeout=remaining)
        else:
            acquired = self._request_slots.acquire()
        if not acquired:
            budget.refused = True
            raise LLMError("finding time limit reached while waiting for the provider")
        try:
            yield
        finally:
            self._request_slots.release()

    def _backoff(self, attempt: int) -> None:
        # An exhausted hard ceiling cannot recover during a delay. The next
        # admission still records the refusal under the normal accounting lock.
        if ((self.cfg.max_http_requests is not None and self.http_requests >= self.cfg.max_http_requests)
                or self.budget_left_usd == 0):
            return
        seconds = min(self.cfg.backoff_base_s * (2 ** (attempt - 1)), self.cfg.backoff_max_s)
        budget = _FINDING.get()
        if budget and budget.timeout_s:
            budget.check()
            seconds = min(seconds, max(0, budget.timeout_s - (time.monotonic() - budget.started)))
        time.sleep(seconds)

    def _post(self, path: str, payload: dict, *, retry: bool, tools: bool) -> dict:
        budget = _FINDING.get()
        max_output = payload.get(self.cfg.output_token_field, self._max_tokens())
        if not isinstance(max_output, int) or isinstance(max_output, bool) or max_output < 1:
            raise LLMError("a positive output limit is required for a per-finding token budget")
        reserved = 0
        started = time.monotonic()
        usage = None
        failed = True
        sent = False
        try:
            with self._request_slot(budget):
                self._refuse_if_fatal()
                options = {}
                if budget and budget.timeout_s:
                    budget.check()
                    remaining = budget.timeout_s - (time.monotonic() - budget.started)
                    timeout = min(self.cfg.timeout_s, max(0.1, remaining))
                    options["timeout"] = httpx.Timeout(timeout, connect=min(timeout, self.cfg.connect_timeout_s))
                # Reserve a slot atomically before transport. Failed and retried HTTP
                # attempts count too; a provider may have accepted a timed-out request.
                with self._spend_lock:
                    cap = self.cfg.max_http_requests
                    if cap is not None and self.http_requests >= cap:
                        if budget:
                            budget.refused = True
                        timing.event(http_limit_reached=1)
                        raise LLMError(f"{self.name}: provider HTTP request budget exhausted ({cap})")
                    if self.cfg.budget_usd is not None and self.spend_usd >= self.cfg.budget_usd:
                        if budget:
                            budget.refused = True
                        timing.event(usd_limit_reached=1)
                        raise LLMError(f"{self.name}: provider USD budget exhausted")
                    if cap is not None and budget and budget.plan:
                        reserved = budget.plan.claim(budget, cap - self.http_requests, retry=retry,
                                                     payload=payload, output_limit=max_output)
                    elif budget:
                        reserved = budget.reserve(payload, max_output)
                    self.http_requests += 1
                    sent = True
                response = self._client.post(path, json=payload, **options)
                body = self._response_body(response, tools=tools)
                # Account for an answered request before a waiting worker takes
                # this slot. Malformed or truncated completions can be billed too.
                prompt, completion = response_usage(body)
                self._record_spend(prompt, completion)
            if prompt is not None and completion is not None and prompt + completion > 0:
                usage = {"prompt_tokens": prompt, "completion_tokens": completion}
                raw = body.get("usage")
                if isinstance(raw, dict) and isinstance(raw.get("prompt_tokens_details"), dict):
                    usage["prompt_tokens_details"] = raw["prompt_tokens_details"]
            if budget:
                budget.settle(reserved, body, output_limit=max_output)
            failed = False
            return body
        finally:
            if sent:
                if failed and budget:
                    budget.settle(reserved, {})
                timing.request(time.monotonic() - started, usage, error=failed, estimated=reserved)
            else:
                timing.event(refused_requests=1)

    def _auth_failure(self, resp: httpx.Response) -> None:
        """Remember and raise a credentials or quota refusal: nothing after it can succeed."""
        if resp.status_code == 429 and _QUOTA_EXHAUSTED.search(resp.text or ""):
            # A monthly or plan limit does not clear in seconds; retrying every finding only delays the report.
            self.fatal_error = LLMAuthError(
                f"{self.name}: HTTP 429 — исчерпан лимит использования у провайдера")
            raise self.fatal_error
        if resp.status_code in (401, 403):
            self.fatal_error = LLMAuthError(
                f"{self.name}: HTTP {resp.status_code} — ключ API не принят провайдером")
            raise self.fatal_error

    def ping(self) -> None:
        """One tiny call before the run: a bad key or an unreachable endpoint fails in
        seconds instead of after the scanners and the SCA preparation."""
        self.complete('Reply with the json object {"ok": true} and nothing else.', "ping — answer in json")

    def _max_tokens(self) -> int:
        """The profile's limit, expanded when a step requests a larger output budget."""
        return max(self.cfg.max_tokens, getattr(_BUDGET, "tokens", None) or 0)

    def _response_body(self, resp: httpx.Response, *, tools: bool) -> dict:
        self._auth_failure(resp)
        if resp.status_code in (408, 409, 425, 429) or resp.status_code >= 500:
            raise LLMRetryableError(f"{self.name}: HTTP {resp.status_code}")
        if not resp.is_success:
            if tools and resp.status_code == 400 and re.search("tool|function", resp.text[:500], re.IGNORECASE):
                self._native_tools_rejected = True
                raise LLMError(f"{self.name}: HTTP 400 tool rejection")
            raise LLMError(f"{self.name}: HTTP {resp.status_code}")
        try:
            body = resp.json(object_pairs_hook=_unique_fields, parse_constant=_finite_number, parse_float=_finite_number)
        except (ValueError, RecursionError):
            raise LLMRetryableError(f"{self.name}: invalid JSON response envelope") from None
        if not isinstance(body, dict):
            raise LLMRetryableError(f"{self.name}: expected a response object")
        return body

    def _request_reply(
        self,
        build: Callable[[str], tuple[str, dict]],
        parse: Callable[[dict], _Reply],
        *,
        tools: bool = False,
    ) -> _Reply:
        """One retry budget and usage total, including the single truncation retry."""
        started = time.monotonic()
        limit = self._max_tokens()
        expanded = False
        retries = attempts = 0
        prompt_total: int | None = 0
        completion_total: int | None = 0
        correction = ""
        while True:
            self._refuse_if_fatal()
            attempts += 1
            received = False
            try:
                with output_budget(limit):
                    path, payload = build(correction)
                    body = self._post(path, payload, retry=attempts > 1, tools=tools)
                    prompt, completion = response_usage(body)
                    received = True
                    # Preserve known per-response counts in the client. A total
                    # for a component is only exact if every attempt reported it.
                    prompt_total = prompt_total + prompt if prompt_total is not None and prompt is not None else None
                    completion_total = (completion_total + completion
                                        if completion_total is not None and completion is not None else None)
                    reply = parse(body)
                    try:
                        if isinstance(reply, ToolTurn):
                            _require_utf8(reply.message)
                            for call in reply.tool_calls:
                                _require_utf8(call.arguments)
                        else:
                            _require_utf8(reply.text)
                            _require_utf8(reply.raw)
                    except (UnicodeEncodeError, RecursionError):
                        raise LLMRetryableError(f"{self.name}: invalid Unicode in provider reply") from None
                if timing.current_phase() == "challenge":
                    budget = _FINDING.get()
                    if budget and budget.plan:
                        budget.plan.review_succeeded(budget)
                reply.prompt_tokens = prompt_total
                reply.completion_tokens = completion_total
                reply.attempts = attempts
                reply.latency_ms = int((time.monotonic() - started) * 1000)
                return reply
            except LLMTruncated as exc:
                if expanded:
                    raise
                expanded = True
                limit *= 2
                log.info("%s; asking once more with max_tokens=%d", exc, limit)
                continue
            except httpx.TransportError as exc:
                # A transport exception may include request URLs or headers.
                reason = type(exc).__name__
            except LLMRetryableError as exc:
                reason = str(exc)
                if isinstance(exc, _UnparsableReply):
                    log.info("%s: попытка %d, JSON для схемы не распознан (%s)", self.name, attempts, reason)
                    correction = reason
            if not received:
                # The request failed before a usage receipt became available.
                prompt_total = completion_total = None
            if retries >= self.cfg.max_retries:
                raise LLMRetryableError(f"{self.name}: exhausted {retries} retries: {reason}")
            retries += 1
            self._backoff(retries)

    def complete(self, system: str, user: str, *, json_schema: dict[str, Any] | None = None) -> LLMResponse:
        def build(correction: str) -> tuple[str, dict]:
            question = user
            if correction:
                question += (
                    f"\n\n=== CORRECTION ===\nYour previous reply was not valid JSON ({correction}). "
                    "Return one JSON object matching the schema and nothing "
                    "else. Escape every backslash and quote inside string "
                    "values — a namespace like Symfony\\\\Component needs its "
                    "backslashes doubled — and write a line break inside a "
                    "quoted value as \\n, never as a real newline."
                )
            return self._build_payload(system, question, json_schema)

        def parse(body: dict) -> LLMResponse:
            text, _, _ = self._parse(body)
            if json_schema is not None:
                try:
                    text = to_strict_json(text, require_object=json_schema.get("type") == "object")
                except ValueError as exc:
                    raise _UnparsableReply(f"{self.name}: ответ не разбирается как JSON: {exc}") from None
            return LLMResponse(text=text, model=self.model, raw=body if self.cfg.keep_raw_response else {})

        with timing.measure("model"):
            return self._request_reply(build, parse)

    _NATIVE_TOOLS = False

    @property
    def supports_tools(self) -> bool:
        """Whether this client can hold a native tool-calling conversation."""
        return (self._NATIVE_TOOLS and bool(getattr(self.cfg, "tool_calling", True))
                and not self._native_tools_rejected)

    def _tool_payload(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
        raise NotImplementedError

    def _tool_parse(self, body: dict[str, Any]) -> ToolTurn:
        raise NotImplementedError

    def tool_result_message(self, call: ToolCall, content: str) -> dict[str, Any]:
        """The message that hands a tool's output back to the model."""
        raise NotImplementedError

    def chat_tools(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ToolTurn:
        """One turn of a native tool-calling conversation, with the usual retries."""
        if not self.supports_tools:
            raise LLMError(f"{self.name}: tool calling is not enabled for this provider")
        with timing.measure("model"):
            return self._request_reply(lambda _: self._tool_payload(messages, tools), self._tool_parse, tools=True)

    @property
    def budget_left_usd(self) -> float | None:
        """What is left of the run's ceiling, or None when no ceiling is set."""
        ceiling = getattr(self.cfg, "budget_usd", None)
        if ceiling is None:
            return None
        with self._spend_lock:
            return max(0.0, float(ceiling) - self.spend_usd)

    def _record_spend(self, prompt_tokens: int | None, completion_tokens: int | None) -> None:
        """Add one answered call to the run total."""
        cost = self.estimate_cost(prompt_tokens, completion_tokens) or 0.0
        with self._spend_lock:
            self.calls += 1
            self.prompt_tokens_total += prompt_tokens or 0
            self.completion_tokens_total += completion_tokens or 0
            self.spend_usd += cost

    def estimate_cost(self, prompt_tokens: int | None, completion_tokens: int | None) -> float | None:
        pricing = self.cfg.pricing
        if not pricing or prompt_tokens is None or completion_tokens is None:
            return None
        # Rounding individual receipts to microdollars can make small calls
        # disappear entirely. Only round totals for display.
        return (prompt_tokens * pricing.get("input_usd_per_mtok", 0.0)
                + completion_tokens * pricing.get("output_usd_per_mtok", 0.0)) / 1_000_000

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
