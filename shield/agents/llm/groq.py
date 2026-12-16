"""Live LLM provider: Groq's OpenAI-style chat completions API.

Untrusted zone: nothing here may import `shield.tools` or `sqlite3`. `httpx2` is imported
lazily, only when a real client is built (``pip install -e ".[live]"``).

Configuration (read by `make_groq_provider`, from the environment or `.env`, exactly as for
Gemini): ``GROQ_API_KEY``; optional ``SHIELD_GROQ_MODEL`` (default `DEFAULT_MODEL`);
optional ``SHIELD_LLM_TRACE``. ``SHIELD_LLM_MODEL`` is the Gemini model and is not used.

Structured output: models in `STRICT_MODELS` get ``response_format: json_schema`` with
``strict: true``. Groq documents this as always matching the schema; in live runs it still
refused some replies (``json_validate_failed``). The schema is converted as for
Gemini (`live.to_gemini_schema`) and every object is closed with all fields required
(`strict_schema`); the same `restore` maps the reply back. Any other model gets JSON mode
(``json_object``), which returns valid JSON but enforces no schema, so our schema is sent as
text in the system message. Either way the worker loop and the trusted validators decide, as
for Gemini.

A malformed reply is never a provider error. Text that is not a JSON object, an empty or
unreadable HTTP 200 body, and a reply Groq itself refused (HTTP 400: ``json_validate_failed``
for broken JSON, ``tool_use_failed`` for a native tool call we never offered) all come back as raw text in `LLMResult.data`: off-schema for the
worker loop (its one repair), rejected by the supervisor.

Retries, backoff (the ``retry-after`` header is honoured), the wait budget and error
messages are `LiveProvider._call`, shared with Gemini.
"""
from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from shield.agents.llm import live
from shield.agents.llm.provider import LLMResult

BASE_URL = "https://api.groq.com/openai/v1"
MODEL_VAR, KEY_VAR = "SHIELD_GROQ_MODEL", "GROQ_API_KEY"
# llama-3.3-70b-versatile was shut down for free and developer accounts on 2026-08-16;
# this is Groq's recommended replacement (console.groq.com/docs/deprecations).
DEFAULT_MODEL = "openai/gpt-oss-120b"
# Models that support strict schemas (console.groq.com/docs/structured-outputs).
STRICT_MODELS = frozenset({"openai/gpt-oss-120b", "openai/gpt-oss-20b", "qwen/qwen3.8-27b"})
REASONING_EFFORT = "low"  # reasoning tokens count toward the output cap (see THINKING_LEVEL)
_BAD_REPLY = frozenset({"json_validate_failed", "tool_use_failed"})


class GroqHTTPError(Exception):
    """A non-200 reply, with the attributes `live._classify` and `live.retry_hint` read."""

    def __init__(self, response: Any):
        err = _dict(_dict(_body(response)).get("error"))
        kind = err.get("code") or err.get("type")
        self.code = response.status_code
        self.status = kind if isinstance(kind, str) else ""
        msg = err.get("message")
        self.message = msg if isinstance(msg, str) and msg else "no error message"
        failed = err.get("failed_generation")
        self.failed_generation = failed if isinstance(failed, str) else ""
        self.response = response
        super().__init__(self.message)


def _dict(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def _body(response: Any) -> Any:
    try:
        return response.json()
    except ValueError:
        return None


def strict_schema(s: Any) -> Any:
    """A converted schema with every object closed and every field required."""
    if not isinstance(s, dict):
        return s
    out = dict(s)
    if "items" in s:
        out["items"] = strict_schema(s["items"])
    if "properties" in s:
        out["properties"] = {k: strict_schema(v) for k, v in s["properties"].items()}
        out["required"] = list(s["properties"])
        out["additionalProperties"] = False
    return out


def _messages(messages: list[dict], schema: dict | None) -> list[dict]:
    """Our messages with the JSON instruction added to the system message. `schema` is None
    when Groq enforces it (and shows it to the model) itself."""
    rule = ("Reply with one JSON object only: no prose and no code fences. Do not use "
            "native tool or function calling. When you are given tools to use, request one by "
            "writing the JSON object the schema describes as your message text; it is run for "
            "you and the result comes back in the next message.")
    if schema is not None:
        rule += (" The object must match this JSON Schema:\n"
                 + json.dumps(schema, separators=(",", ":")))
    system, rest = [], []
    for m in messages:
        text = m.get("content")
        text = text if isinstance(text, str) else json.dumps(text)
        role = m.get("role")
        if role == "system":
            system.append(text)
        else:
            rest.append({"role": "assistant" if role == "assistant" else "user",
                         "content": text})
    return [{"role": "system", "content": "\n\n".join([*system, rule])}, *rest]


class GroqProvider(live.LiveProvider):
    """`LLMProvider` over Groq. `client` is an `httpx2.Client`-like object; when None a real
    one is built with an HTTP timeout of `timeout_s`."""

    NAME = "Groq"
    MODEL_VAR = MODEL_VAR
    KEY_VAR = KEY_VAR

    @staticmethod
    def _make_client(api_key: str, timeout_s: float) -> Any:
        try:
            import httpx2
        except ImportError:
            raise RuntimeError("live mode with Groq needs the httpx2 package: "
                               "pip install -e \".[live]\"") from None
        return httpx2.Client(headers={"Authorization": f"Bearer {api_key}"}, timeout=timeout_s)

    def _post(self, payload: dict) -> Any:
        r = self._client.post(f"{BASE_URL}/chat/completions", json=payload)
        if r.status_code == 200:
            return r
        e = GroqHTTPError(r)
        if r.status_code == 400 and e.status in _BAD_REPLY:
            return e  # the model's reply was bad, not the request: a malformed turn
        raise e

    def complete_structured(self, messages: list[dict], schema: dict,
                            max_tokens: int) -> LLMResult:
        if self.model in STRICT_MODELS:
            wire, restore = live.to_gemini_schema(schema)
            sent = _messages(messages, None)
            fmt: dict = {"type": "json_schema", "json_schema": {
                "name": schema.get("title", "Reply"), "strict": True,
                "schema": strict_schema(wire)}}
        else:
            restore = live._identity
            sent = _messages(messages, schema)
            fmt = {"type": "json_object"}
        payload: dict = {"model": self.model, "messages": sent, "temperature": 0,
                         "max_completion_tokens": int(max_tokens), "stream": False,
                         "response_format": fmt}
        if self.model.startswith("openai/gpt-oss"):
            payload["reasoning_effort"] = REASONING_EFFORT
        r = self._call(lambda: self._post(payload))

        if isinstance(r, GroqHTTPError):
            # No usage is reported for these, so the full output cap is charged.
            return self._result(sent, schema, max_tokens, text=r.failed_generation,
                                restore=None, inp=None, cand=None, thoughts=0,
                                finish=r.status, estimated_output=int(max_tokens))
        body = _dict(_body(r))
        choices = body.get("choices")
        choice = _dict(choices[0]) if isinstance(choices, list) and choices else {}
        usage = _dict(body.get("usage"))
        out = live._count(usage.get("completion_tokens"))  # includes reasoning tokens
        thoughts = live._count(
            _dict(usage.get("completion_tokens_details")).get("reasoning_tokens")) or 0
        thoughts = 0 if out is None else min(thoughts, out)
        finish = choice.get("finish_reason")
        return self._result(sent, schema, max_tokens,
                            text=_dict(choice.get("message")).get("content"),
                            restore=restore,
                            inp=live._count(usage.get("prompt_tokens")),
                            cand=None if out is None else out - thoughts, thoughts=thoughts,
                            finish=finish if isinstance(finish, str) else None)


def make_groq_provider(environ: Mapping[str, str] | None = None) -> GroqProvider:
    env = live.load_live_env(os.environ if environ is None else environ, live.dotenv_dirs())
    key = env.get(KEY_VAR, "").strip()
    if not key:
        raise RuntimeError(f"set {KEY_VAR} (in the environment or a gitignored .env file) "
                           f"to use Groq in live mode")
    if not re.fullmatch(r"[\x21-\x7e]+", key):
        raise RuntimeError(f"{KEY_VAR} contains a space or an unexpected character; "
                           f"it must be only the key")
    trace = env.get(live.TRACE_VAR, "").strip()
    return GroqProvider(env.get(MODEL_VAR, "").strip() or DEFAULT_MODEL, key,
                        trace_path=Path(trace) if trace else None)
