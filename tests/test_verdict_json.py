"""Use the same unambiguous schema replies in offline and HTTP triage."""

import json
import logging
import traceback
from unittest.mock import Mock

import httpx
import pytest

from appsec_triage import timing
from appsec_triage.config import ConfigError, ProviderConfig
from appsec_triage.llm.base import FindingBudget, LLMError, LLMRetryableError, to_strict_json
from appsec_triage.llm.openai_compatible import OpenAICompatibleClient
from appsec_triage.validate.schema import VERDICT_SCHEMA, SchemaError, parse_verdict

BASE = {"verdict": "unknown", "evidence_class": "INSUFFICIENT_CONTEXT", "confidence": 0.6}


def test_fenced_reply_preserves_evidence_and_defaults_review_conservatively():
    quote = '  sample "literal" \\text\n  next line  '
    body = json.dumps({
        "Verdict": " UNKNOWN ", "evidence_class": " insufficient_context ", "confidence": 0.6,
        "requires_human_review": None, "confidence_rationale": None, "reason": None,
        "impact": " Medium ", "exploitability": " DIFFICULT ",
        "dataflow": [{"role": "propagation", "explanation": None}],
        "vulnerable_symbol": {"name": "item", "kind": "literal", "why": None},
        "evidence": [{"quote": quote, "why": None}],
        "decision_confidence": 1.0, "metadata": {"provider": "example"},
    })
    reply = f"\ufeff```JSON\r\n{body}\r\n```\n"
    result = parse_verdict(reply)
    assert result == parse_verdict(to_strict_json(reply))
    assert result.verdict.value == "unknown" and result.requires_human_review
    assert result.confidence == 0.6 and result.decision_confidence is None
    assert result.reason == result.confidence_rationale == ""
    assert result.impact == "medium" and result.exploitability == "difficult"
    assert result.dataflow[0].explanation == result.vulnerable_symbol.why == ""
    assert result.evidence[0].quote == quote


def test_review_and_confidence_keep_their_types():
    assert parse_verdict(json.dumps({**BASE, "requires_human_review": " TRUE "})).requires_human_review
    with pytest.raises(SchemaError):
        parse_verdict(json.dumps({**BASE, "confidence": True}))


def test_challenge_wrapper_accepts_only_one_reply():
    reply = '```json\n{"verdict_survives": true}\n```'
    assert json.loads(to_strict_json(reply)) == {"verdict_survives": True}
    with pytest.raises(ValueError):
        to_strict_json(reply + "\n" + reply)


def test_backslash_repair_preserves_existing_escaped_pairs():
    reply = json.dumps(BASE)[:-1] + r', "reason": "first\\piece and second\piece"}'
    assert parse_verdict(reply).reason == r"first\piece and second\piece"


@pytest.mark.parametrize("extra", [
    '"verdict": "confirmed"', '"Verdict ": "confirmed"',
    '"evidence": [{"quote":"first", "quote":"second"}]',
    '"requires_human_review":true, "requires_human_review":false',
    '"requires_human_review":0', '"requires_human_review":"off"',
    '"metadata": NaN', '"metadata": -Infinity', '"metadata": 1e500',
])
def test_malformed_or_ambiguous_decisions_are_rejected(extra):
    with pytest.raises(SchemaError):
        parse_verdict(json.dumps(BASE)[:-1] + ", " + extra + "}")


@pytest.mark.parametrize("reply", [
    "private-example", '{"private-example":', json.dumps({**BASE, "impact": "private-example"}),
    json.dumps({**BASE, "reason": {"private-example": "private-example"}}),
    "private-example\n" + json.dumps(BASE), json.dumps(BASE) + ' {"verdict":"private-example"}',
    f'```json\n{json.dumps(BASE)}\n```\n```json\n{{"verdict":"private-example"}}\n```',
])
def test_validation_errors_and_tracebacks_do_not_echo_the_reply(reply):
    with pytest.raises(SchemaError) as error:
        parse_verdict(reply)
    assert "private-example" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize("extra", ['"confidence": 1', '"other": NaN', '"other": 1e400'])
def test_http_rejects_bad_json_before_reserialization(extra, caplog):
    reply = json.dumps({**BASE, "reason": "private-example"})[:-1] + ", " + extra + "}"
    config = ProviderConfig(model="test", base_url="http://local", max_retries=0)
    with OpenAICompatibleClient(config) as client:
        client._client.close()
        response = httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})
        client._client = httpx.Client(transport=httpx.MockTransport(lambda _: response), base_url=config.base_url)
        with caplog.at_level(logging.INFO), pytest.raises(LLMRetryableError) as error:
            client.complete("system", "review", json_schema=VERDICT_SCHEMA)
    assert "private-example" not in caplog.text
    assert "private-example" not in "".join(traceback.format_exception(error.value))


def test_http_keeps_escaped_pairs_and_repairs_invalid_escape_without_extra_call():
    reply = json.dumps(BASE)[:-1] + r', "reason": "first\\piece and second\piece"}'
    config = ProviderConfig(model="test", base_url="http://local", max_retries=0)
    with OpenAICompatibleClient(config) as client:
        client._client.close()
        response = httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})
        client._client = httpx.Client(transport=httpx.MockTransport(lambda _: response), base_url=config.base_url)
        result = client.complete("system", "review", json_schema=VERDICT_SCHEMA)
        assert parse_verdict(result.text).reason == r"first\piece and second\piece"
        assert client.http_requests == 1


@pytest.mark.parametrize("status", [200, 400, 401, 403, 429, 500])
@pytest.mark.parametrize("tools", [True, False])
def test_provider_error_body_is_not_copied_into_reports(status, tools, monkeypatch):
    config = ProviderConfig(model="test", base_url="http://local", max_retries=0)
    transport = Mock()
    transport.post.return_value = httpx.Response(status, json={"error": "private-example tool"})
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: transport)
    with OpenAICompatibleClient(config) as client, pytest.raises(LLMError) as error:
        if tools:
            client.chat_tools([], [])
        else:
            client.complete("system", "review", json_schema=VERDICT_SCHEMA)
    assert "private-example" not in str(error.value)


def _client(monkeypatch, *replies, **options):
    transport = Mock()
    transport.post.side_effect = replies
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: transport)
    return OpenAICompatibleClient(ProviderConfig(
        model="test", base_url="http://local", max_retries=1, backoff_base_s=0,
        pricing={"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 2.0}, **options,
    ))


def _chat(content="{}", *, finish="stop", **extra):
    return httpx.Response(200, json={
        "choices": [{"message": {"content": content, **extra}, "finish_reason": finish}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 4},
    })


def _request(client, tools):
    return client.chat_tools([], []) if tools else client.complete("a", "b", json_schema={"type": "object"})


@pytest.mark.parametrize("tools", [True, False])
@pytest.mark.parametrize("bad", [
    httpx.Response(200, text="private-example"), httpx.Response(200, json=[]),
    httpx.Response(200, json={"choices": []}), httpx.Response(200, json={"choices": ["private-example"]}),
    httpx.Response(200, json={"choices": [{"message": "private-example"}]}),
    _chat(None), _chat([]), _chat("  "), _chat("", reasoning_content="private-example", finish="private-example"),
])
def test_malformed_envelopes_retry_without_provider_text(monkeypatch, caplog, bad, tools):
    with _client(monkeypatch, bad, _chat()) as client, caplog.at_level(logging.INFO):
        reply = _request(client, tools)
        assert reply.attempts == client.http_requests == 2
        assert reply.text == "{}"
        assert "private-example" not in str(client._client.post.call_args)
    assert "private-example" not in caplog.text


@pytest.mark.parametrize("tools", [True, False])
@pytest.mark.parametrize("failure", [
    _chat(None, finish="content_filter"), _chat("{}", refusal="private-example"),
    httpx.Response(200, json={"error": {"message": "private-example"}}),
    httpx.Response(400, text="private-example"), httpx.Response(403, text="private-example"),
])
def test_permanent_refusal_never_retries(monkeypatch, failure, tools):
    with _client(monkeypatch, failure, _chat()) as client, pytest.raises(LLMError) as error:
        _request(client, tools)
    assert not isinstance(error.value, LLMRetryableError)
    assert client.http_requests == 1
    assert "private-example" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize("tools", [True, False])
def test_usage_includes_malformed_and_truncated_attempts_exactly_once(monkeypatch, tools):
    malformed = _chat(None, tool_calls=[{"function": "private-example"}]) if tools else _chat("[]")
    with _client(monkeypatch, malformed, _chat(finish="length"), _chat()) as client:
        result = _request(client, tools)
        assert result.attempts == client.calls == client.http_requests == 3
        assert result.prompt_tokens == client.prompt_tokens_total == 36
        assert result.completion_tokens == client.completion_tokens_total == 12
        assert client.spend_usd == pytest.approx(60 / 1_000_000)


def test_truncation_does_not_reset_retry_budget(monkeypatch):
    with _client(monkeypatch, _chat("[]"), _chat(finish="length"), _chat("bad"), _chat()) as client:
        with pytest.raises(LLMRetryableError, match="exhausted 1 retries"):
            _request(client, False)
        assert client.http_requests == 3
        assert client.prompt_tokens_total == 36


@pytest.mark.parametrize("usage", [["bad"], {"prompt_tokens": True, "completion_tokens": -2},
                                    {"prompt_tokens": "7", "completion_tokens": [], "prompt_tokens_details": "bad"}])
def test_malformed_usage_preserves_estimate_and_valid_answer(monkeypatch, usage):
    response = httpx.Response(200, json={**_chat().json(), "usage": usage})
    budget = FindingBudget(100_000)
    metrics = {}
    with _client(monkeypatch, response) as client, budget.active(), timing.collecting({}, metrics):
        result = _request(client, False)
        assert result.text == "{}" and result.prompt_tokens is result.completion_tokens is None
        assert not client.prompt_tokens_total and not client.completion_tokens_total
        assert budget.charged == budget.estimated > 0


def test_transport_exception_is_not_replayed_or_logged(monkeypatch):
    failure = httpx.ConnectError("private-example")
    with _client(monkeypatch, failure, failure) as client, pytest.raises(LLMRetryableError) as error:
        _request(client, False)
    assert "ConnectError" in str(error.value)
    assert "private-example" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize("estimate_first", [False, True])
def test_final_estimate_and_larger_receipt_share_one_limit(estimate_first):
    budget = FindingBudget(2500)
    held = budget.reserve({}, 10)
    actual = budget.reserve({}, 20)
    receipts = [(held, {}), (actual, {"usage": {"prompt_tokens": 1590, "completion_tokens": 10}})]
    if not estimate_first:
        receipts.reverse()
    budget.settle(*receipts[0])
    budget.check()
    budget.settle(*receipts[1])
    assert budget.charged == held + 1600 and budget.estimated == held
    with pytest.raises(LLMError, match="budget exhausted"):
        budget.check_final()
    assert budget.refused


def test_simultaneous_reservations_release_only_their_own_estimates():
    budget = FindingBudget(2500)
    first = budget.reserve({}, 10)
    second = budget.reserve({}, 20)
    budget.settle(first, {"usage": {"prompt_tokens": 1590, "completion_tokens": 10}})
    assert budget.charged > budget.limit and budget.estimated == second
    budget.check()
    budget.settle(second, {"usage": {"prompt_tokens": 30, "completion_tokens": 20}})
    budget.check_final()
    assert budget.charged == 1650 and budget.estimated == 0 and not budget.refused


def test_final_check_refuses_an_unfinished_request():
    budget = FindingBudget(2500)
    budget.reserve({}, 10)
    with pytest.raises(LLMError, match="budget exhausted"):
        budget.check_final()


@pytest.mark.parametrize(("usage", "expected"), [
    ({"prompt_tokens": 1060, "completion_tokens": False}, 1160),
    ({"prompt_tokens": "bad", "completion_tokens": 150}, 1176),
    ({"total_tokens": 1200}, 1200),
])
def test_incomplete_receipts_cannot_hide_reported_overruns(usage, expected):
    budget = FindingBudget(1150)
    hold = budget.reserve({}, 100)
    budget.settle(hold, {"usage": usage}, output_limit=100)
    assert budget.charged == budget.estimated == expected
    with pytest.raises(LLMError, match="budget exhausted"):
        budget.check()


@pytest.mark.parametrize("first", [httpx.Response(503), httpx.ConnectError("unavailable"),
                                    httpx.Response(200, json={"choices": []})])
def test_failed_transport_estimate_remains_in_final_limit(monkeypatch, first):
    response = httpx.Response(200, json={
        **_chat().json(), "usage": {"prompt_tokens": 2500, "completion_tokens": 4},
    })
    budget = FindingBudget(3500)
    with _client(monkeypatch, first, response, max_tokens=10) as client, budget.active():
        assert _request(client, False).attempts == 2
        assert budget.estimated > 0 and budget.charged == budget.estimated + 2504
        assert budget.refused
        with pytest.raises(LLMError, match="budget exhausted"):
            budget.check_final()


@pytest.mark.parametrize("codepoint", [0xD800, 0xDFFF])
def test_invalid_unicode_in_decoded_keys_and_values_is_rejected_without_echo(codepoint):
    part = chr(codepoint)
    for fields in ({"reason": part}, {"evidence": [{"quote": part}]}, {part: "metadata"}):
        raw = json.dumps({**BASE, "reason": "private-example", **fields})
        with pytest.raises(SchemaError) as error:
            parse_verdict(raw)
        assert "private-example" not in "".join(traceback.format_exception(error.value))


def test_valid_escaped_surrogate_pair_survives_the_schema_round_trip():
    raw = json.dumps(BASE)[:-1] + r', "reason": "Текст \ud83d\ude00"}'
    assert parse_verdict(to_strict_json(raw)).reason == "Текст 😀"


@pytest.mark.parametrize("tools", [True, False])
def test_unicode_failure_retries_without_repeating_sensitive_text(monkeypatch, caplog, tools):
    malformed = r'{"reason":"private-example \ud800"}'
    bad = _chat(malformed)
    if tools:
        bad = _chat(None, tool_calls=[{"function": {"name": "example", "arguments": malformed}}])
    with _client(monkeypatch, bad, _chat()) as client, caplog.at_level(logging.INFO):
        reply = _request(client, tools)
        assert reply.attempts == 2 and reply.text == "{}"
        assert "private-example" not in str(client._client.post.call_args)
    assert "private-example" not in caplog.text


@pytest.mark.parametrize("tools", [True, False])
def test_plain_message_must_be_utf8_encodable(monkeypatch, tools):
    body = {"choices": [{"message": {"content": "private-example \ud800"}}]}
    bad = httpx.Response(200, content=json.dumps(body).encode())
    with _client(monkeypatch, bad, bad) as client, pytest.raises(LLMRetryableError) as error:
        if tools:
            client.chat_tools([], [])
        else:
            client.complete("a", "b")
    assert "private-example" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize(("first", "second", "expected"), [
    ({"prompt_tokens": 20}, {"completion_tokens": 9}, (None, None)),
    ({"prompt_tokens": 20, "completion_tokens": 6}, {"completion_tokens": 9}, (None, 15)),
    ({"prompt_tokens": 20}, {"prompt_tokens": 5, "completion_tokens": 9}, (25, None)),
    ({}, {"prompt_tokens": 5, "completion_tokens": 9}, (None, None)),
])
def test_retry_totals_require_complete_receipts_per_component(monkeypatch, first, second, expected):
    malformed = httpx.Response(200, json={**_chat("[]").json(), "usage": first})
    valid = httpx.Response(200, json={**_chat().json(), "usage": second})
    with _client(monkeypatch, malformed, valid) as client:
        reply = _request(client, False)
        assert (reply.prompt_tokens, reply.completion_tokens) == expected
        assert client.estimate_cost(reply.prompt_tokens, reply.completion_tokens) is None
        assert client.prompt_tokens_total == sum(row.get("prompt_tokens", 0) for row in (first, second))
        assert client.completion_tokens_total == sum(row.get("completion_tokens", 0) for row in (first, second))


def test_missing_transport_receipt_keeps_retry_totals_unknown(monkeypatch):
    with _client(monkeypatch, httpx.ConnectError("unavailable"), _chat()) as client:
        reply = _request(client, False)
        assert reply.prompt_tokens is reply.completion_tokens is None
        assert (client.prompt_tokens_total, client.completion_tokens_total) == (12, 4)


@pytest.mark.parametrize("invalid", [True, -0.5, "invalid", "nan", float("inf")])
def test_invalid_spending_limit_is_rejected(invalid):
    with pytest.raises(ConfigError, match="budget_usd"):
        ProviderConfig(model="test", base_url="http://unused", budget_usd=invalid)


@pytest.mark.parametrize("tools", [False, True])
def test_zero_usd_limit_never_starts_http(monkeypatch, tools):
    budget = FindingBudget(None)
    counters = {}
    with _client(monkeypatch, _chat(), budget_usd=0) as client, budget.active(), timing.collecting({}, counters):
        with pytest.raises(LLMError, match="USD budget exhausted"):
            _request(client, tools)
        client._client.post.assert_not_called()
        assert client.http_requests == budget.calls == 0 and budget.refused
    assert counters["other"] == {"usd_limit_reached": 1, "refused_requests": 1}


@pytest.mark.parametrize("malformed", [_chat("[]"), _chat(finish="length")])
def test_billed_invalid_reply_can_exhaust_budget_before_retry(monkeypatch, malformed):
    with _client(monkeypatch, malformed, _chat(), budget_usd="0.000020") as client:
        monkeypatch.setattr("appsec_triage.llm.base.time.sleep", lambda _: pytest.fail("unnecessary backoff"))
        with pytest.raises(LLMError, match="USD budget exhausted"):
            _request(client, False)
        assert client.calls == client.http_requests == 1
        assert client.budget_left_usd == 0


def test_sub_microdollar_calls_are_accounted_before_rounding(monkeypatch):
    with _client(monkeypatch, _chat(), _chat(), _chat(), budget_usd=0.00000024) as client:
        client.cfg.pricing = {"input_usd_per_mtok": 0.01}
        client.ping()
        client.ping()
        with pytest.raises(LLMError, match="USD budget exhausted"):
            client.ping()
        assert client.http_requests == 2 and client.spend_usd == pytest.approx(0.00000024)
