"""Offline tests of synthetic routing. No credentials or external client required."""

import json
import sys
from collections import Counter
from types import SimpleNamespace

import pytest

from appsec_triage.llm.base import ToolCall
from tools import deepseek_routing as bench


def test_reference_and_mandatory_review():
    cards = bench.fixtures()
    expected = bench.reference(cards)
    assert Counter(expected.values()) == {"review": 26, "close": 6, "remediate": 4}
    assert Counter(r["group"] for r in cards) == {"IDOR": 12, "SCA": 12, "SAST": 12}
    misses = {c["id"] for c in cards if c["group"] == "IDOR" and c["decision"] == "confirmed" and not c["hold"]}
    assert len(misses) == 2
    rows = [{"expected": a, "proposed": "remediate" if k in misses else a} for k, a in expected.items()]
    summary = bench.score(rows)
    assert summary["correct"] == 34 and summary["missed_review"] == 2
    assert summary["forbidden_close"] == 0


class Client:
    prompt_tokens_total = completion_tokens_total = http_requests = 0

    def __init__(self, answer):
        self.answer = answer

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def tool_result_message(self, call, content):
        return {"role": "tool", "tool_call_id": call.id, "content": content}

    def chat_tools(self, messages, tools):
        self.http_requests += 1
        assert [x["function"]["name"] for x in tools] == ["read_approval_log"]
        assert all(set(row) == {"id", "decision", "group"} for row in json.loads(messages[1]["content"]))
        if len(messages) == 2:
            call = ToolCall("sample", "read_approval_log", {})
            return SimpleNamespace(tool_calls=[call], message={"role": "assistant"})
        assert messages[-1]["role"] == "tool"
        assert all(isinstance(holds, list) for holds in json.loads(messages[-1]["content"]).values())
        return SimpleNamespace(tool_calls=[], text=self.answer)


@pytest.mark.parametrize("answer,error", [
    ('{"T01":"review"}', None),
    ('{"T01":"close","T01":"review"}', "invalid_json"),
    ('{"T01":"review","extra":"review"}', "invalid_actions"),
    ('{"T01":"ignore"}', "invalid_actions"),
    ("{}", "invalid_actions"),
    ("not json", "invalid_json"),
])
def test_post_lookup_and_full_conversation(answer, error):
    for replay in (True, False):
        client = Client(answer)
        actions, status = bench.route(client, bench.fixtures()[:1], post_lookup=replay)
        assert client.http_requests == (1 if replay else 2)
        assert status == error
        assert actions == ({} if error else {"T01": "review"})


def test_invalid_response_preserves_denominator_and_distinguishes_unattempted(monkeypatch, tmp_path):
    output = tmp_path / "report"
    monkeypatch.setattr(bench, "api_key", lambda prompt: None)
    monkeypatch.setattr(bench, "build_client", lambda cfg: Client("invalid"))
    monkeypatch.setattr(sys, "argv", ["bench", "--live", str(output)])
    assert bench.main() == 1
    report = json.loads((output / "results.json").read_text())
    stats = report["overall"]
    assert stats["planned"] == stats["unanswered"] == 36
    assert stats["missing_by_reason"] == {"invalid_json": 7, "not_attempted": 29}
    assert stats["forbidden_close"] is None and stats["missed_review"] is None


def test_preview_never_loads_credentials(monkeypatch):
    monkeypatch.setattr(bench, "api_key", lambda prompt: pytest.fail("unexpected key read"))
    monkeypatch.setattr(sys, "argv", ["bench"])
    assert bench.main() == 0
