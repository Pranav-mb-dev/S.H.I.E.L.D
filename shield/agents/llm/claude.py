"""Live LLM provider: Anthropic's Claude on Amazon Bedrock, through the official `anthropic` SDK.

Untrusted zone: nothing here may import `shield.tools` or `sqlite3`. The SDKs are imported
lazily, only when a real client is built or called (``pip install -e ".[live]"``).

Configuration (read by `make_claude_provider`, from the environment or `.env`, as for Gemini):

* credentials: the standard AWS chain, so an AWS CLI login (``aws configure``, ``aws sso
  login``) works and no key is stored here; ``AWS_PROFILE`` picks a profile. A Bedrock API key
  in ``AWS_BEARER_TOKEN_BEDROCK`` is used instead when set;
* ``AWS_REGION`` (or ``AWS_DEFAULT_REGION``, or the profile's own region);
* optional ``SHIELD_CLAUDE_MODEL`` (default `DEFAULT_MODEL`), a Bedrock model ID. Claude 4.7 or
  later: the SDK's API version and the effort setting are refused by older models.

No temperature is sent: current Claude models refuse sampling settings with HTTP 400, so the
"temperature 0" of `LLMProvider` is not available here. Thinking cannot be turned off either;
it is kept small with ``effort: low`` because it counts toward the output cap.

Structured output: ``output_config.format`` with the schema converted as for Gemini
(`live.to_gemini_schema`), closed as for Groq (`strict_schema`), and without the limits Claude
does not accept (`claude_schema`). The same `restore` maps the reply back. A refusal
(``stop_reason: refusal``) may not match the schema, so it is never parsed: it comes back as
text, off-schema for the worker loop and rejected by the supervisor. There is no fallback to
another model.

Retries, backoff, the wait budget and error messages are `LiveProvider._call`, shared with
Gemini; the SDK's own retries are off.
"""
from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from shield.agents.llm import live
from shield.agents.llm.groq import strict_schema
from shield.agents.llm.provider import LLMResult

MODEL_VAR = "SHIELD_CLAUDE_MODEL"
REGION_VARS = ("AWS_REGION", "AWS_DEFAULT_REGION")
PROFILE_VAR, TOKEN_VAR = "AWS_PROFILE", "AWS_BEARER_TOKEN_BEDROCK"
DEFAULT_MODEL = "anthropic.claude-opus-5-5"
EFFORT = "low"  # thinking tokens count toward the output cap (see live.THINKING_LEVEL)
_LIMITS = ("minimum", "maximum", "minItems", "maxItems")


class ClaudeHTTPError(Exception):
    """An SDK status error, with the attributes `live._classify` and `live.retry_hint` read."""

    def __init__(self, e: Any):
        self.code = e.status_code
        self.status = e.type or ""
        self.message = e.api_message or e.message
        self.response = e.response
        super().__init__(self.message)


def claude_schema(s: Any) -> Any:
    """`strict_schema`, with the limits Claude's structured outputs do not accept moved into
    the description. The trusted validators still check them."""
    return _words(strict_schema(s))


def _words(s: Any) -> Any:
    if not isinstance(s, dict):
        return s
    gone = [k for k in _LIMITS if k in s and not (k == "minItems" and s[k] in (0, 1))]
    out = {k: v for k, v in s.items() if k not in gone}
    if gone:
        note = f"({', '.join(f'{k} {s[k]}' for k in gone)})"
        out["description"] = f"{s['description']} {note}" if s.get("description") else note
    if "items" in s:
        out["items"] = _words(s["items"])
    if "properties" in s:
        out["properties"] = {k: _words(v) for k, v in s["properties"].items()}
    return out


def make_client(region: str | None, profile: str | None, token: str | None, timeout_s: float,
                *, http_client: Any = None) -> Any:
    try:
        import anthropic
        import boto3  # noqa: F401 - the SDK needs it to sign requests
    except ImportError:
        raise RuntimeError("live mode with Claude needs the anthropic package with Bedrock "
                           "support: pip install -e \".[live]\"") from None
    try:
        return anthropic.AnthropicBedrockMantle(
            aws_region=region, aws_profile=profile, api_key=token, timeout=timeout_s,
            max_retries=0, http_client=http_client)
    except anthropic.AnthropicError:
        raise RuntimeError("set AWS_REGION (in the environment or a gitignored .env file), or a "
                           "region in your AWS profile, to use Claude in live mode") from None


class ClaudeProvider(live.LiveProvider):
    """`LLMProvider` over Claude. `client` is an SDK client (`make_client`); `api_key` is the
    Bedrock API key to redact, or "" when AWS credentials sign the requests."""

    NAME = "Claude"
    MODEL_VAR = MODEL_VAR
    ACCESS_HINT = ("check your AWS credentials, their Bedrock permissions and the account's "
                   "access to the model in this region")

    def _send(self, request: dict) -> Any:
        import anthropic
        try:
            return self._client.messages.create(**request)
        except anthropic.APIStatusError as e:
            raise ClaudeHTTPError(e) from None
        except anthropic.APIConnectionError as e:
            raise ConnectionError(str(e)) from None

    def complete_structured(self, messages: list[dict], schema: dict,
                            max_tokens: int) -> LLMResult:
        wire, restore = live.to_gemini_schema(schema)
        system, turns = live.split_system(messages)
        request: dict = {"model": self.model, "max_tokens": int(max_tokens), "messages": turns,
                         "output_config": {"effort": EFFORT, "format": {
                             "type": "json_schema", "schema": claude_schema(wire)}}}
        if system is not None:
            request["system"] = system
        r = self._call(lambda: self._send(request))

        text = "".join(b.text for b in r.content if b.type == "text")
        out = live._count(r.usage.output_tokens)  # includes thinking tokens
        details = r.usage.output_tokens_details
        thoughts = live._count(getattr(details, "thinking_tokens", None)) or 0
        thoughts = 0 if out is None else min(thoughts, out)
        return self._result(messages, schema, max_tokens, text=text,
                            restore=None if r.stop_reason == "refusal" else restore,
                            inp=live._count(r.usage.input_tokens),
                            cand=None if out is None else out - thoughts, thoughts=thoughts,
                            finish=r.stop_reason)


def configured(env: Mapping[str, str]) -> bool:
    """Whether AWS looks set up, without reading any credential or using the network."""
    if any(env.get(v) for v in (TOKEN_VAR, PROFILE_VAR, "AWS_ACCESS_KEY_ID")):
        return True
    files = (env.get("AWS_SHARED_CREDENTIALS_FILE") or "~/.aws/credentials",
             env.get("AWS_CONFIG_FILE") or "~/.aws/config")
    return any(Path(f).expanduser().is_file() for f in files)


def _check_credentials(profile: str | None) -> None:
    import boto3
    from botocore.exceptions import BotoCoreError
    try:
        found = boto3.Session(profile_name=profile).get_credentials() is not None
    except BotoCoreError as e:
        raise RuntimeError(f"could not read your AWS credentials: {e}") from None
    if not found:
        raise RuntimeError("no AWS credentials found for Claude: sign in with the AWS CLI "
                           f"(`aws configure` or `aws sso login`), or set {TOKEN_VAR}")


def make_claude_provider(environ: Mapping[str, str] | None = None) -> ClaudeProvider:
    env = live.load_live_env(os.environ if environ is None else environ, live.dotenv_dirs())

    def get(name: str) -> str | None:
        return env.get(name, "").strip() or None

    region = get(REGION_VARS[0]) or get(REGION_VARS[1])
    profile = get(PROFILE_VAR)
    client = make_client(region, profile, get(TOKEN_VAR), 60)
    if client.api_key is None:
        _check_credentials(profile)
    trace = get(live.TRACE_VAR)
    return ClaudeProvider(get(MODEL_VAR) or DEFAULT_MODEL, client.api_key or "", client=client,
                          trace_path=Path(trace) if trace else None)
