"""OpenAI-compatible Chat Completions transport used for every configured model."""

from __future__ import annotations

import json

from .base import (
    BaseHTTPClient,
    LLMError,
    LLMRetryableError,
    LLMTruncated,
    ToolCall,
    ToolTurn,
    _UnparsableReply,
    response_usage,
    tool_arguments,
)


class OpenAICompatibleClient(BaseHTTPClient):
    _NATIVE_TOOLS = True

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.cfg.api_key:
            headers["Authorization"] = f"Bearer {self.cfg.api_key}"
        return headers

    def _base_payload(self, messages: list[dict]) -> dict:
        payload: dict = {"model": self.model, "messages": messages}
        if self.cfg.temperature is not None:
            payload["temperature"] = self.cfg.temperature
        payload[self.cfg.output_token_field] = self._max_tokens()
        payload.update(self.cfg.options)
        if self.cfg.top_p is not None:
            payload["top_p"] = self.cfg.top_p
        if self.cfg.stop:
            payload["stop"] = self.cfg.stop
        return payload

    def _build_payload(self, system: str, user: str, json_schema: dict | None) -> tuple[str, dict]:
        payload = self._base_payload([
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ])
        if self.cfg.json_mode == "json_schema" and json_schema:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "appsec_triage", "strict": True, "schema": json_schema},
            }
        elif self.cfg.json_mode == "json_object":
            payload["response_format"] = {"type": "json_object"}
            if json_schema:
                payload["messages"][0]["content"] += (
                    "\n\n## Output contract\n"
                    "Respond with one JSON object that validates against this JSON Schema. "
                    "Use exactly these field names, include every required field, and add no others:\n"
                    + json.dumps(json_schema, ensure_ascii=False, separators=(",", ":"))
                )
            elif "json" not in (system + user).lower():
                payload["messages"][0]["content"] += "\n\nRespond with one JSON object."
        return "/chat/completions", payload

    def _message(self, body: dict) -> dict:
        """Validate the shared chat envelope without echoing provider-controlled text."""
        if body.get("error"):
            raise LLMError(f"{self.name}: provider returned an error")
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LLMRetryableError(f"{self.name}: response had no usable choices")
        choice = choices[0]
        finish = choice.get("finish_reason")
        message = choice.get("message")
        if finish in ("content_filter", "refusal", "safety", "blocked") or (
            isinstance(message, dict) and message.get("refusal")
        ):
            raise LLMError(f"{self.name}: provider refused the completion")
        if finish == "length":
            raise LLMTruncated(f"{self.name}: response truncated at max_tokens={self._max_tokens()}")
        if not isinstance(message, dict):
            raise LLMRetryableError(f"{self.name}: response had no usable message")
        if message.get("content") is not None and not isinstance(message["content"], str):
            raise LLMRetryableError(f"{self.name}: expected text in the assistant message")
        return message

    def _parse(self, body: dict) -> tuple[str, int | None, int | None]:
        message = self._message(body)
        text = message.get("content") or ""
        reasoning = message.get("reasoning_content")
        if not text.strip() and isinstance(reasoning, str) and reasoning.strip():
            raise _UnparsableReply(
                f"{self.name}: модель вернула только рассуждение ({len(reasoning)} симв.), ответ пуст"
            )
        if not text.strip():
            raise _UnparsableReply(f"{self.name}: пустой ответ")
        return text, *response_usage(body)

    def _tool_payload(self, messages: list[dict], tools: list[dict]) -> tuple[str, dict]:
        payload = self._base_payload(messages)
        payload["tools"] = tools
        return "/chat/completions", payload

    def _tool_parse(self, body: dict) -> ToolTurn:
        message = self._message(body)
        raw_calls = message.get("tool_calls") or []
        if not isinstance(raw_calls, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("function"), dict)
            or not isinstance(item["function"].get("name"), str) or not item["function"]["name"].strip()
            for item in raw_calls
        ):
            raise LLMRetryableError(f"{self.name}: malformed tool call envelope")
        text = message.get("content") or ""
        if not raw_calls and not text.strip():
            raise LLMRetryableError(f"{self.name}: empty assistant turn")
        calls = [
            ToolCall(
                id=str(item.get("id") or f"call_{index}"),
                name=item["function"]["name"],
                arguments=tool_arguments(item["function"].get("arguments")),
            )
            for index, item in enumerate(raw_calls)
        ]
        echo: dict = {"role": "assistant", "content": text}
        if raw_calls:
            echo["tool_calls"] = raw_calls
        if isinstance(message.get("reasoning_content"), str):
            echo["reasoning_content"] = message["reasoning_content"]
        return ToolTurn(text, calls, echo, *response_usage(body))

    def tool_result_message(self, call: ToolCall, content: str) -> dict:
        return {"role": "tool", "tool_call_id": call.id, "content": content}
