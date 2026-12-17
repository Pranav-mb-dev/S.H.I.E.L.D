"""Live LLM provider: Google Gemini through the official `google-genai` SDK (PRD §13).

Untrusted zone: nothing here may import `shield.tools` or `sqlite3`. The SDK is imported
lazily, only when a real client is built, so stub mode and the test suite never need it
(install it with ``pip install -e ".[live]"``).

Configuration (read by `make_live_provider`):

* ``SHIELD_LLM_PROVIDER`` must be ``gemini`` (not checked when Gemini was chosen with
  ``--provider`` or ``SHIELD_PROVIDER``, see `choose_provider`);
* ``SHIELD_LLM_MODEL`` is the Gemini model name;
* ``GEMINI_API_KEY`` is the key. It is passed to the SDK client and never stored on the
  provider, logged, or put in an exception message (provider error text is scrubbed).

Optional debug trace: ``SHIELD_LLM_TRACE`` is a file path. When set, every live reply is
appended to it as one JSON line (model, schema title, finish reason, token counts, latency, the raw
reply text, whether it parsed, the restored data, and the last request message, which
carries any repair reason). Off by default; never part of the audit log; a trace write
failure is logged and ignored. The trace holds case data, so keep it with the home.

Each may come from the real environment or from a gitignored ``.env`` file in the
repository root or the current directory (`read_dotenv`, a tiny parser, no dependency).
A non-empty real environment variable wins over any ``.env`` value.

Structured output: ``response_mime_type="application/json"`` plus
``response_json_schema`` (google-genai 1.x+), temperature 0, ``max_output_tokens``.
`to_gemini_schema` converts our JSON schemas to a conservative subset and returns a
`restore` function that maps the model's JSON back to the original shape:

* dropped: ``additionalProperties``, ``title``, ``$schema``, ``default`` (Gemini may not
  enforce them; the worker loop and the trusted validators still reject extra keys);
* ``const: x`` becomes ``enum: [x]``;
* ``oneOf``/``anyOf`` of ``{"type": "null"}`` and one schema S becomes S with
  ``type: [S.type, "null"]``;
* ``oneOf``/``anyOf`` of objects discriminated by one ``const`` property (WorkerTurn:
  ``action`` = ``call_tool`` | ``finish``) is flattened into ONE object: the discriminator
  becomes a required ``enum``, every other variant property is optional. `restore` keeps
  only the chosen variant's keys (null values dropped), so the turn comes back as
  ``{"action": "call_tool", "tool", "args"}`` or ``{"action": "finish", "pack"}``;
* a free-form object (``type: object`` with no ``properties``, e.g. a tool's ``args``) is
  sent as a JSON-encoded string and decoded by `restore`; text that is not a JSON object is
  left as a string, so the turn stays off-schema;
* any other union raises ValueError (fail closed).

Invalid JSON, an empty reply, or a non-object reply is returned as the raw text in
`LLMResult.data`: the worker loop treats it as an off-schema turn (its one shared repair),
and the supervisor rejects it. It never raises for that.

Retries (`LiveProvider._call`): HTTP 429 / ``RESOURCE_EXHAUSTED`` up to ``max_retries``
retries (default 5); 5xx and network/timeout errors up to `TRANSIENT_RETRIES`; delay
``min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2**n)`` times a jitter factor in [0.5, 1.0]
(``sleep`` and ``rng`` are injectable). When retries run out, or on any other error
(400/401/403/404, unexpected exceptions) a `LLMProviderError` is raised: never a turn.
The SDK's own retry is off by default (google-genai retries only when ``retry_options``
is set), so these are the only retries.
"""
from __future__ import annotations

import json
import logging
import math
import os
import random
import re
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from shield.agents.llm.provider import LLMResult, estimate_input_tokens

log = logging.getLogger(__name__)

PROVIDER_VAR, MODEL_VAR, KEY_VAR = "SHIELD_LLM_PROVIDER", "SHIELD_LLM_MODEL", "GEMINI_API_KEY"
SUPPORTED_PROVIDER = "gemini"
CHOICE_VAR = "SHIELD_PROVIDER"
PROVIDERS = ("gemini", "groq", "claude")

MAX_RETRIES = 5          # rate-limit / quota retries
TRANSIENT_RETRIES = 3    # 5xx and network retries
BACKOFF_BASE_S = 1.0
BACKOFF_CAP_S = 30.0
MAX_WAIT_S = 120.0       # per-call total sleep budget across all retries
MAX_HINT_S = 3600.0      # a server retry hint above this is treated as malformed
_DELAY_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)s\s*$")
# Thinking tokens count toward max_output_tokens on Gemini thinking models, and a worker
# turn is capped at 2048. Gemini 2.5 takes a token budget (2.5 Pro cannot go below 128);
# Gemini 3 and later take a level; 1.x/2.0 and unknown names get none (`thinking_config`).
# Both are kept small so the JSON reply fits the cap.
THINKING_BUDGET = 256
THINKING_LEVEL = "low"
NO_DOTENV_VAR = "SHIELD_NO_DOTENV"
TRACE_VAR = "SHIELD_LLM_TRACE"
TRACE_MSG_CHARS = 4000
_TRANSIENT_CODES = frozenset({500, 502, 503, 504})
_NETWORK_CLASS_NAMES = frozenset({"TransportError", "TimeoutException", "NetworkError"})
_DROP = frozenset({"additionalProperties", "title", "$schema", "default", "const",
                   "oneOf", "anyOf", "properties", "items", "required", "type"})
_KEEP = ("description", "enum", "minimum", "maximum", "minItems", "maxItems", "format")
_FREEFORM_NOTE = "A JSON object, encoded as a JSON string."


class LLMProviderError(RuntimeError):
    """The live provider could not produce a reply (never a malformed turn).

    `retryable` is True when retries ran out on a rate-limit, quota, 5xx or network error.
    The message never contains the API key.
    """

    def __init__(self, message: str, *, retryable: bool, code: int | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.code = code


# --- .env ----------------------------------------------------------------------------------


def read_dotenv(path: Path) -> dict[str, str]:
    """``KEY=VALUE`` lines; ``#`` comments, blank lines and an ``export`` prefix allowed;
    matching single or double quotes stripped. Lines without ``=`` are ignored. A missing
    file gives {}."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return {}
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        if k and " " not in k:
            out[k] = v
    return out


def dotenv_dirs() -> list[Path]:
    """Where `.env` is looked for: the repository root (editable install), then the
    current directory. The first file that defines a variable wins. ``SHIELD_NO_DOTENV=1``
    turns `.env` reading off (the test suite sets it, subprocesses included)."""
    if os.environ.get(NO_DOTENV_VAR) == "1":
        return []
    dirs = [Path(__file__).resolve().parents[3], Path.cwd()]
    seen: list[Path] = []
    for d in dirs:
        if d not in seen:
            seen.append(d)
    return seen


def load_live_env(environ: Mapping[str, str], dirs: Iterable[Path]) -> dict[str, str]:
    """`.env` values (earlier dirs first) overlaid by non-empty real environment values."""
    merged: dict[str, str] = {}
    for d in dirs:
        for k, v in read_dotenv(Path(d) / ".env").items():
            merged.setdefault(k, v)
    merged.update({k: v for k, v in environ.items() if v != ""})
    return merged


def choose_provider(option: str | None = None,
                    environ: Mapping[str, str] | None = None) -> str | None:
    """The live provider asked for: the command-line option, else ``SHIELD_PROVIDER``
    (environment or `.env`), else None (the default, Gemini). Unknown names are refused."""
    source, name = "--provider", (option or "").strip()
    if option is None:
        env = load_live_env(os.environ if environ is None else environ, dotenv_dirs())
        source, name = CHOICE_VAR, env.get(CHOICE_VAR, "").strip()
        if not name:
            return None
    if name.lower() not in PROVIDERS:
        raise RuntimeError(f"{source}={name[:40]!r} is not supported; "
                           f"use {' or '.join(PROVIDERS)}")
    return name.lower()


def make_live_provider(environ: Mapping[str, str] | None = None, *,
                       chosen: bool = False) -> "GeminiProvider":
    """The Gemini provider. `chosen`: Gemini was named explicitly (`choose_provider`), so
    ``SHIELD_LLM_PROVIDER`` is not needed."""
    env = load_live_env(os.environ if environ is None else environ, dotenv_dirs())
    provider = SUPPORTED_PROVIDER if chosen else env.get(PROVIDER_VAR, "").strip()
    if not provider:
        raise RuntimeError(f"set {PROVIDER_VAR} (supported: {SUPPORTED_PROVIDER}) for live mode")
    if provider.lower() != SUPPORTED_PROVIDER:
        raise RuntimeError(f"{PROVIDER_VAR}={provider[:40]!r} is not supported; "
                           f"set {PROVIDER_VAR}={SUPPORTED_PROVIDER} "
                           f"(to use Groq or Claude, set {CHOICE_VAR}=groq or claude, "
                           f"or pass --provider)")
    model = env.get(MODEL_VAR, "").strip()
    if not model:
        raise RuntimeError(f"set {MODEL_VAR} (the Gemini model name) for live mode")
    key = env.get(KEY_VAR, "").strip()
    if not key:
        raise RuntimeError(f"set {KEY_VAR} (in the environment or a gitignored .env file) "
                           f"for live mode")
    trace = env.get(TRACE_VAR, "").strip()
    return GeminiProvider(model, key, trace_path=Path(trace) if trace else None)


# --- schema conversion -----------------------------------------------------------------------

Restore = Callable[[Any], Any]


def _identity(v: Any) -> Any:
    return v


def _decode_object(v: Any) -> Any:
    if not isinstance(v, str):
        return v
    try:
        d = json.loads(v)
    except ValueError:
        return v
    return d if isinstance(d, dict) else v


def _nullable(t: Any) -> Any:
    if isinstance(t, list):
        return t if "null" in t else [*t, "null"]
    return [t, "null"] if t else ["null"]


def _base_type(t: Any) -> Any:
    if isinstance(t, list):
        rest = [x for x in t if x != "null"]
        return rest[0] if len(rest) == 1 else None
    return t


def _const(s: dict) -> Any:
    if "const" in s:
        return s["const"]
    e = s.get("enum")
    if isinstance(e, list) and len(e) == 1:
        return e[0]
    return None


def to_gemini_schema(schema: dict) -> tuple[dict, Restore]:
    """(Gemini-ready schema, restore) for one of our JSON schemas. See the module docstring."""
    return _conv(schema)


def _conv(s: Any) -> tuple[dict, Restore]:
    if not isinstance(s, dict):
        raise ValueError(f"unsupported schema node {s!r}")
    for key in ("oneOf", "anyOf"):
        if key in s:
            return _union(s[key])
    t = s.get("type")
    out: dict = {k: s[k] for k in _KEEP if k in s}
    if "const" in s:
        out["enum"] = [s["const"]]
        if t is None and isinstance(s["const"], str):
            t = "string"
    base = _base_type(t)
    if base == "object" or "properties" in s:
        props = s.get("properties") or {}
        if not props:  # free-form object: sent as a JSON string, decoded on the way back
            g = {"type": "string" if t == base else _nullable("string"),
                 "description": _FREEFORM_NOTE}
            return g, _decode_object
        conv = {k: _conv(v) for k, v in props.items()}
        out["type"] = t if t is not None else "object"
        out["properties"] = {k: c[0] for k, c in conv.items()}
        req = [r for r in s.get("required", []) if r in props]
        if req:
            out["required"] = req
        rest = {k: c[1] for k, c in conv.items()}

        def restore_obj(v: Any) -> Any:
            if not isinstance(v, dict):
                return v
            return {k: (rest[k](x) if k in rest else x) for k, x in v.items()}
        return out, restore_obj
    if base == "array" or "items" in s:
        out["type"] = t if t is not None else "array"
        if "items" in s:
            item_schema, item_restore = _conv(s["items"])
            out["items"] = item_schema

            def restore_arr(v: Any) -> Any:
                return [item_restore(x) for x in v] if isinstance(v, list) else v
            return out, restore_arr
        return out, _identity
    if t is not None:
        out["type"] = t
    return out, _identity


def _union(variants: Any) -> tuple[dict, Restore]:
    if not isinstance(variants, list) or not variants:
        raise ValueError("unsupported union: empty")
    non_null = [v for v in variants if not (isinstance(v, dict) and v.get("type") == "null")]
    has_null = len(non_null) < len(variants)
    if len(non_null) == 1:
        g, r = _conv(non_null[0])
        if has_null:
            g = {**g, "type": _nullable(g.get("type"))}
            return g, (lambda v: None if v is None else r(v))
        return g, r
    if has_null:
        raise ValueError("unsupported union: null plus several variants")
    if not all(isinstance(v, dict) and isinstance(v.get("properties"), dict) for v in non_null):
        raise ValueError("unsupported union: only object variants can be flattened")
    disc = None
    for name in non_null[0]["properties"]:
        consts = [_const(v["properties"].get(name, {})) for v in non_null]
        if all(isinstance(c, str) for c in consts) and len(set(consts)) == len(consts) \
                and all(name in v.get("required", []) for v in non_null):
            disc = name
            break
    if disc is None:
        raise ValueError("unsupported union: no discriminator property")
    merged: dict[str, Any] = {}
    by_const: dict[str, tuple[set[str], dict[str, Restore]]] = {}
    for v in non_null:
        restores: dict[str, Restore] = {}
        for name, sub in v["properties"].items():
            if name == disc:
                continue
            if name in merged and merged[name] != sub:
                raise ValueError(f"unsupported union: property {name!r} differs by variant")
            merged[name] = sub
            restores[name] = _conv(sub)[1]
        by_const[_const(v["properties"][disc])] = (set(v["properties"]), restores)
    props: dict[str, Any] = {disc: {"type": "string", "enum": list(by_const)}}
    # Gemini cannot express "required only for this variant". Every merged property is
    # REQUIRED and nullable, so the model must decide each one on every turn (a bare
    # "omit otherwise" let it drop `tool` from call_tool turns); restore_flat drops the
    # nulls and the other variant's keys. The rule is also stated in text.
    props.update({k: (lambda g_: {**g_, "type": _nullable(g_.get("type"))})(_conv(sub)[0])
                  for k, sub in merged.items()})
    req_by = {c: [k for k in v.get("required", []) if k != disc]
              for c, v in ((_const(v["properties"][disc]), v) for v in non_null)}
    for name in merged:
        users = [c for c, req in req_by.items() if name in req]
        if users:
            note = (f"Required when {disc} is {' or '.join(repr(c) for c in users)}; "
                    f"null otherwise.")
            old = props[name].get("description")
            props[name] = {**props[name], "description": f"{old} {note}" if old else note}
    rule = "; ".join(f"{disc}={c!r} needs: {', '.join(req) or '(nothing else)'}"
                     for c, req in req_by.items())
    g = {"type": "object", "properties": props, "required": [disc, *merged],
         "description": f"Fill the fields for the chosen {disc} and set every other "
                        f"field to null: {rule}."}

    def restore_flat(v: Any) -> Any:
        if not isinstance(v, dict):
            return v
        chosen = by_const.get(v.get(disc)) if isinstance(v.get(disc), str) else None
        if chosen is None:  # unknown action: left as is (off-schema for the caller)
            return {k: x for k, x in v.items() if x is not None}
        keys, restores = chosen
        return {k: (restores[k](x) if k in restores else x) for k, x in v.items()
                if k in keys and x is not None}
    return g, restore_flat


# --- the provider ----------------------------------------------------------------------------


class _Redactor:
    """Holds the key only to scrub it from provider error text; repr never shows it."""

    def __init__(self, secret: str):
        self.__secret = secret

    def __call__(self, text: str) -> str:
        s = self.__secret
        return text.replace(s, "[redacted]") if s else text

    def __repr__(self) -> str:
        return "<redactor>"


def thinking_config(model: str) -> dict | None:
    """Small fixed thinking setting, only for model families known to support it:
    Gemini 2.5 -> ``thinking_budget``; Gemini 3 and later -> ``thinking_level``. Anything
    else (Gemini 1.x and 2.0, which have no thinking, or a name we cannot parse) -> None,
    and no thinking setting is sent."""
    name = model.lower().rsplit("/", 1)[-1]
    m = re.match(r"gemini-(\d+)(?:\.(\d+))?(?:-|$)", name)
    if not m:
        return None
    major, minor = int(m.group(1)), int(m.group(2) or 0)
    if major == 2 and minor == 5:
        return {"thinking_budget": THINKING_BUDGET}
    if major >= 3:
        return {"thinking_level": THINKING_LEVEL}
    return None


def _seconds(v: Any, *, suffix: bool) -> float | None:
    """'37s' (protobuf Duration JSON, suffix=True) or '20' (Retry-After, suffix=False) ->
    seconds; anything else (negative, non-finite, wrong shape, absurdly large) -> None."""
    if not isinstance(v, str):
        return None
    if suffix:
        m = _DELAY_RE.match(v)
        if not m:
            return None
        text = m.group(1)
    else:
        text = v.strip()
        if not re.fullmatch(r"\d+(?:\.\d+)?", text):
            return None
    try:
        x = float(text)
    except ValueError:
        return None
    return x if 0 <= x <= MAX_HINT_S else None


def retry_hint(e: BaseException) -> float | None:
    """The server's requested retry delay on a 429, read defensively from what google-genai
    exposes: `e.details` (the error JSON, whose ``error.details`` list may hold a
    ``google.rpc.RetryInfo`` with ``retryDelay`` like "37s"), else a ``Retry-After``
    header on `e.response`. Never raises; None when absent or malformed."""
    try:
        d = getattr(e, "details", None)
        if isinstance(d, list) and len(d) == 1:
            d = d[0]
        err = d.get("error", d) if isinstance(d, dict) else None
        items = err.get("details") if isinstance(err, dict) else None
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict) and str(it.get("@type", "")).endswith("RetryInfo"):
                    v = _seconds(it.get("retryDelay"), suffix=True)
                    if v is not None:
                        return v
        headers = getattr(getattr(e, "response", None), "headers", None)
        if headers is not None and hasattr(headers, "get"):
            for name in ("retry-after", "Retry-After"):
                v = _seconds(headers.get(name), suffix=False)
                if v is not None:
                    return v
    except Exception:
        return None
    return None


def _classify(e: BaseException) -> tuple[str, int | None, str]:
    """('rate_limit' | 'transient' | 'fatal', http code or None, short description)."""
    code = getattr(e, "code", None)
    code = code if isinstance(code, int) and not isinstance(code, bool) else None
    status = getattr(e, "status", None)
    status = status if isinstance(status, str) else ""
    message = getattr(e, "message", None)
    message = message if isinstance(message, str) and message else str(e)
    desc = " ".join(x for x in (str(code) if code else "", status) if x) or type(e).__name__
    desc = f"{desc}: {message}"
    if code == 429 or status == "RESOURCE_EXHAUSTED":
        return "rate_limit", code or 429, desc
    if code in _TRANSIENT_CODES or (code is not None and 500 <= code < 600):
        return "transient", code, desc
    if isinstance(e, (ConnectionError, TimeoutError)) or any(
            c.__name__ in _NETWORK_CLASS_NAMES and c.__module__.startswith(("httpx", "httpcore"))
            for c in type(e).__mro__):
        return "transient", None, f"network error {type(e).__name__}: {message}"
    return "fatal", code, desc


class LiveProvider:
    """What every live provider shares: settings, key redaction, retries with backoff, reply
    parsing, token fallbacks and the debug trace. A subclass names itself and its variables,
    builds its client (`_make_client`) and implements `complete_structured`."""

    NAME = "LLM"
    MODEL_VAR = ""
    KEY_VAR = ""      # "" when the provider can work without a key of its own
    ACCESS_HINT = ""  # what to check on a 401/403; default: the key

    def __init__(self, model: str, api_key: str, *, client: Any = None,
                 sleep: Callable[[float], None] = time.sleep, max_retries: int = MAX_RETRIES,
                 timeout_s: float = 60, rng: Callable[[], float] = random.random,
                 max_wait_s: float = MAX_WAIT_S, trace_path: Path | None = None):
        if not model:
            raise RuntimeError(f"set {self.MODEL_VAR}")
        if self.KEY_VAR and not api_key:
            raise RuntimeError(f"set {self.KEY_VAR}")
        self.model = model
        self._redact = _Redactor(api_key)
        self._sleep = sleep
        self._rng = rng
        self._max_retries = max(0, int(max_retries))
        self._max_wait_s = max(0.0, float(max_wait_s))
        self.timeout_s = timeout_s
        self.last_usage_estimated = False
        self.last_latency_s: float | None = None
        self.trace_path = Path(trace_path) if trace_path is not None else None
        self._client = client if client is not None else self._make_client(api_key, timeout_s)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(model={self.model!r})"

    @staticmethod
    def _make_client(api_key: str, timeout_s: float) -> Any:
        raise NotImplementedError

    def _delay(self, n: int) -> float:
        step = min(BACKOFF_CAP_S, BACKOFF_BASE_S * (2 ** n))
        return step * (0.5 + 0.5 * self._rng())

    def _call(self, send: Callable[[], Any]) -> Any:
        """`send()` with the retry policy in the module docstring."""
        attempt = 0
        retries = {"rate_limit": 0, "transient": 0}
        waited = 0.0
        failure: LLMProviderError | None = None
        while True:
            attempt += 1
            hint: float | None = None
            try:
                t0 = time.perf_counter()
                reply = send()
                self.last_latency_s = time.perf_counter() - t0
                return reply
            except Exception as e:  # classified below; the original is never re-raised
                kind, code, desc = _classify(e)
                desc = self._redact(desc)[:300]
                if kind == "rate_limit":
                    hint = retry_hint(e)
            limit = {"rate_limit": self._max_retries,
                     "transient": min(TRANSIENT_RETRIES, self._max_retries)}.get(kind, 0)
            if kind in retries and retries[kind] < limit:
                delay = self._delay(retries[kind])
                if hint is not None:
                    delay = max(hint, delay)
                if waited + delay > self._max_wait_s:
                    failure = LLMProviderError(
                        f"{self.NAME} rate limit / quota still exceeded after {attempt} attempts "
                        f"({desc}); the next retry ({delay:.0f} s) would exceed the wait "
                        f"budget of {self._max_wait_s:.0f} s; wait and re-run, or check the "
                        f"quota for {self.model!r}" if kind == "rate_limit" else
                        f"{self.NAME} unavailable after {attempt} attempts ({desc}); wait budget "
                        f"of {self._max_wait_s:.0f} s exhausted",
                        retryable=True, code=code)
                    break
                retries[kind] += 1
                waited += delay
                label = "rate limit / quota" if kind == "rate_limit" else "transient error"
                log.warning("%s %s (%s); retry %d/%d in %.2f s%s", self.NAME, label, desc,
                            retries[kind], limit, delay,
                            " (server retry delay)" if hint is not None else "")
                self._sleep(delay)
                continue
            if kind == "rate_limit":
                failure = LLMProviderError(
                    f"{self.NAME} rate limit / quota still exceeded after {attempt} attempts "
                    f"({desc}); wait and re-run, or check the quota for {self.model!r}",
                    retryable=True, code=code)
            elif kind == "transient":
                failure = LLMProviderError(
                    f"{self.NAME} unavailable after {attempt} attempts ({desc})",
                    retryable=True, code=code)
            else:
                check = self.ACCESS_HINT or f"check {self.KEY_VAR} and its access to the model"
                hint = f" ({check})" if code in (401, 403) else ""
                failure = LLMProviderError(f"{self.NAME} request failed ({desc}){hint}",
                                           retryable=False, code=code)
            break
        raise failure  # outside the except block: no chained original (it may hold the key)

    def _result(self, messages: list[dict], schema: dict, max_tokens: int, *, text: Any,
                restore: Restore | None, inp: int | None, cand: int | None, thoughts: int,
                finish: str | None, estimated_output: int | None = None) -> LLMResult:
        """The reply as an `LLMResult`. Text that is not a JSON object is passed on as text:
        off-schema for the worker loop (its one repair), rejected by the supervisor.
        `restore` None: the provider already called the text malformed; it is not parsed."""
        text = text if isinstance(text, str) else ""
        data: Any = text
        try:
            parsed = json.loads(text) if restore is not None else None
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            data = restore(parsed)

        self.last_usage_estimated = inp is None or cand is None
        if inp is None:
            inp = estimate_input_tokens(messages)
        if estimated_output is None:
            estimated_output = math.ceil(len(text) / 4)
        out = (estimated_output if cand is None else cand) + thoughts
        if self.last_usage_estimated:
            log.info("%s response had no usage metadata; token counts estimated", self.NAME)
        if self.trace_path is not None:
            self._trace(messages, schema, max_tokens, finish, text, isinstance(parsed, dict),
                        data, inp, cand, thoughts)
        return LLMResult(data=data, input_tokens=inp, output_tokens=out,
                         latency_s=self.last_latency_s)

    def _trace(self, messages: list[dict], schema: dict, max_tokens: int,
               finish: str | None, text: str, parsed: bool, data: Any, inp: int, cand: int | None,
               thoughts: int) -> None:
        """Append one JSON line describing this reply (``SHIELD_LLM_TRACE``). Never raises."""
        try:
            last = messages[-1] if messages and isinstance(messages[-1], dict) else {}
            content = last.get("content")
            content = content if isinstance(content, str) else json.dumps(content, default=str)
            rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "model": self.model,
                   "schema": schema.get("title") if isinstance(schema, dict) else None,
                   "max_tokens": int(max_tokens), "n_messages": len(messages),
                   "finish_reason": finish,
                   "tokens": {"input": inp, "output": cand, "thoughts": thoughts},
                   "latency_s": None if self.last_latency_s is None
                   else round(self.last_latency_s, 3),
                   "parsed": parsed, "raw_text": text,
                   "data": data if parsed else None,
                   "last_request": {"role": last.get("role"),
                                    "content": content[:TRACE_MSG_CHARS]}}
            line = self._redact(json.dumps(rec, default=str, ensure_ascii=False))
            self.trace_path.parent.mkdir(parents=True, exist_ok=True)
            with self.trace_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception as e:  # a debug aid must never break a run
            log.warning("could not write the LLM trace: %s", type(e).__name__)


def _count(v: Any) -> int | None:
    if isinstance(v, bool) or not isinstance(v, int):
        return None
    return max(0, v)


def split_system(messages: list[dict]) -> tuple[str | None, list[dict]]:
    """(system text or None, the user and assistant turns as plain text)."""
    system: list[str] = []
    turns: list[dict] = []
    for m in messages:
        text = m.get("content")
        text = text if isinstance(text, str) else json.dumps(text)
        if m.get("role") == "system":
            system.append(text)
        else:
            turns.append({"role": "assistant" if m.get("role") == "assistant" else "user",
                          "content": text})
    return ("\n\n".join(system) if system else None), turns


class GeminiProvider(LiveProvider):
    """`LLMProvider` over Gemini. `client` is a `google.genai.Client`-like object with
    ``models.generate_content(model=, contents=, config=)``; when None a real client is
    built (lazy SDK import) with an HTTP timeout of `timeout_s`."""

    NAME = "Gemini"
    MODEL_VAR = MODEL_VAR
    KEY_VAR = KEY_VAR

    @staticmethod
    def _make_client(api_key: str, timeout_s: float) -> Any:
        try:
            from google import genai
            from google.genai import types
        except ImportError:
            raise RuntimeError("live mode needs the google-genai package: "
                               "pip install -e \".[live]\"") from None
        return genai.Client(api_key=api_key,
                            http_options=types.HttpOptions(timeout=int(timeout_s * 1000)))

    # --- request ----------------------------------------------------------------------

    @staticmethod
    def _contents(messages: list[dict]) -> tuple[str | None, list[dict]]:
        system: list[str] = []
        contents: list[dict] = []
        for m in messages:
            role = m.get("role") if isinstance(m, dict) else None
            text = m.get("content") if isinstance(m, dict) else None
            text = text if isinstance(text, str) else json.dumps(text)
            if role == "system":
                system.append(text)
                continue
            g_role = "model" if role == "assistant" else "user"
            if contents and contents[-1]["role"] == g_role:
                contents[-1]["parts"].append({"text": text})
            else:
                contents.append({"role": g_role, "parts": [{"text": text}]})
        return ("\n\n".join(system) if system else None), contents

    # --- LLMProvider --------------------------------------------------------------------

    def complete_structured(self, messages: list[dict], schema: dict,
                            max_tokens: int) -> LLMResult:
        g_schema, restore = to_gemini_schema(schema)
        system, contents = self._contents(messages)
        config: dict = {"temperature": 0, "max_output_tokens": int(max_tokens),
                        "response_mime_type": "application/json",
                        "response_json_schema": g_schema}
        if system is not None:
            config["system_instruction"] = system
        think = thinking_config(self.model)
        if think is not None:
            config["thinking_config"] = think
        resp = self._call(lambda: self._client.models.generate_content(
            model=self.model, contents=contents, config=config))

        try:
            text = resp.text
        except Exception:
            text = None
        usage = getattr(resp, "usage_metadata", None)
        return self._result(messages, schema, max_tokens, text=text, restore=restore,
                            inp=_count(getattr(usage, "prompt_token_count", None)),
                            cand=_count(getattr(usage, "candidates_token_count", None)),
                            thoughts=_count(getattr(usage, "thoughts_token_count", None)) or 0,
                            finish=self._finish_reason(resp))

    @staticmethod
    def _finish_reason(resp: Any) -> str | None:
        try:
            fr = getattr(resp.candidates[0], "finish_reason", None)
            return None if fr is None else str(getattr(fr, "name", fr))
        except Exception:
            return None
