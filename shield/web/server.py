"""The local web server: static page plus a small JSON API over `RunManager`.

Standard library only. Loopback only (there is no login). Every request must carry a Host
header that names this server (DNS-rebinding guard); POSTs must be JSON and, if an Origin is
sent, it must be this server's own.
"""
from __future__ import annotations

import json
import os
import re
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from shield.harness.demo_pins import DEMO_PINS
from shield.web.presets import CASES, PRESETS
from shield.web.runs import TIME_FACTOR, RunError, RunManager

LOOPBACK = ("127.0.0.1", "localhost", "::1")
MAX_BODY = 4096
MAX_WAIT_S = 25.0
_RUN_PATH = re.compile(r"^/api/runs/([0-9a-f]{16})(?:/(events|approve|verify))?$")
_STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
           "/app.css": ("app.css", "text/css; charset=utf-8"),
           "/flow.js": ("flow.js", "text/javascript; charset=utf-8"),
           "/views.js": ("views.js", "text/javascript; charset=utf-8"),
           "/map.js": ("map.js", "text/javascript; charset=utf-8"),
           "/app.js": ("app.js", "text/javascript; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")


def static_bytes(name: str) -> bytes:
    return files("shield.web").joinpath("static", name).read_bytes()


def policy_meta() -> dict:
    """What the page needs from policy.yaml. Approver PIN hashes are never included."""
    from shield.core.models import Role
    from shield.policy.loader import load_policy
    lp = load_policy(Path(str(files("shield.policy").joinpath("policy.yaml"))))
    pol = lp.policy
    freeze = pol.actions["freeze"]
    return {
        "roles": [r.value for r in Role],
        "tools": {n: {"tier": t.tier.value, "callers": list(t.callers),
                      "source": t.source_system,
                      "fields": {k: v.value for k, v in t.fields.items()}}
                  for n, t in pol.tools.items()},
        "role_budgets": {r.value: rp.budget.model_dump(mode="json") for r, rp in pol.roles.items()},
        "global_budget": pol.global_budget.model_dump(mode="json"),
        "supervisor_budget": pol.supervisor_budget.model_dump(mode="json"),
        "order_ttl_seconds": pol.order_ttl_seconds,
        "lookback_days": list(pol.lookback_days),
        "threshold": freeze.threshold.model_dump(mode="json") if freeze.threshold else None,
        "approval_ttl_seconds": freeze.approval_ttl_seconds,
        "max_writes_per_case": freeze.max_writes_per_case,
        "policy_hash": lp.policy_hash,
    }


def live_ready() -> dict:
    """Which live providers look configured (a key, or an AWS login for Claude). Booleans only;
    never the key."""
    try:
        from shield.agents.llm.claude import configured
        from shield.agents.llm.live import dotenv_dirs, load_live_env
        env = load_live_env(os.environ, dotenv_dirs())
        claude = configured(env)
    except Exception:
        env, claude = {}, False
    return {"gemini": bool(env.get("GEMINI_API_KEY")), "groq": bool(env.get("GROQ_API_KEY")),
            "claude": claude}


class Handler(BaseHTTPRequestHandler):
    server_version = "shield-web"
    sys_version = ""

    # --- plumbing ---------------------------------------------------------------------------

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - quiet by design
        return

    @property
    def manager(self) -> RunManager:
        return self.server.manager  # type: ignore[attr-defined]

    def _headers_ok(self, *, post: bool) -> bool:
        host = (self.headers.get("Host") or "").lower()
        port = self.server.server_address[1]
        allowed = {f"{h}:{port}" for h in ("127.0.0.1", "localhost")} | {f"[::1]:{port}"}
        if host not in allowed:
            self._json(421, {"error": "unexpected Host header"})
            return False
        if post:
            origin = self.headers.get("Origin")
            if origin is not None and origin.lower() not in {f"http://{a}" for a in allowed}:
                self._json(403, {"error": "cross-origin request refused"})
                return False
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                self._json(415, {"error": "send application/json"})
                return False
        return True

    def _send(self, code: int, body: bytes, ctype: str, cache: str = "no-store") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: Any) -> None:
        self._send(code, json.dumps(obj, default=str).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _body(self) -> dict | None:
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            if 0 < n <= 65536:
                self.rfile.read(n)  # drain, so the client sees our answer, not a reset
            self._json(413, {"error": "body too large or missing length"})
            return None
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"error": "body is not valid JSON"})
            return None
        if not isinstance(data, dict):
            self._json(400, {"error": "body must be a JSON object"})
            return None
        return data

    def _fail(self, e: RunError) -> None:
        self._json(e.status, {"error": e.message})

    # --- routes -------------------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        if not self._headers_ok(post=False):
            return
        u = urlsplit(self.path)
        if u.path in _STATIC:
            name, ctype = _STATIC[u.path]
            self._send(200, static_bytes(name), ctype)
            return
        if u.path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        if u.path == "/api/meta":
            self._json(200, {
                "cases": CASES,
                "presets": [{"id": p.id, "title": p.title, "case": p.case, "blurb": p.blurb}
                            for p in PRESETS.values()],
                "policy": policy_meta(), "live": live_ready(), "time_factor": TIME_FACTOR,
                "approvers": sorted(DEMO_PINS)})
            return
        m = _RUN_PATH.match(u.path)
        if m and m.group(2) in (None, "events"):
            run = self.manager.get(m.group(1))
            if run is None:
                self._json(404, {"error": "unknown run"})
                return
            if m.group(2) is None:
                self._json(200, run.snapshot())
                return
            q = parse_qs(u.query)
            try:
                after = max(0, int(q.get("after", ["0"])[0]))
                wait = min(MAX_WAIT_S, max(0.0, float(q.get("wait", ["0"])[0])))
            except ValueError:
                self._json(400, {"error": "after and wait must be numbers"})
                return
            events, nxt, state = run.events_after(after, wait)
            self._json(200, {"events": events, "next": nxt, "state": state})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._headers_ok(post=True):
            return
        u = urlsplit(self.path)
        if u.path == "/api/runs":
            body = self._body()
            if body is None:
                return
            for k in ("mode", "case", "preset", "provider"):
                if k in body and body[k] is not None and not isinstance(body[k], str):
                    self._json(400, {"error": f"{k} must be a string"})
                    return
            try:
                run = self.manager.create(body.get("mode", "stub"), body.get("case"),
                                          body.get("preset"), body.get("provider"),
                                          body.get("relax_time", False))
            except RunError as e:
                self._fail(e)
                return
            self._json(201, run.snapshot())
            return
        m = _RUN_PATH.match(u.path)
        if m and m.group(2) in ("approve", "verify"):
            run = self.manager.get(m.group(1))
            if run is None:
                self._json(404, {"error": "unknown run"})
                return
            body = self._body()
            if body is None:
                return
            try:
                if m.group(2) == "verify":
                    self._json(200, run.verify())
                    return
                approver, pin = body.get("approver"), body.get("pin")
                decision = body.get("decision", "approve")
                if not (isinstance(approver, str) and isinstance(pin, str)
                        and decision in ("approve", "reject")):
                    self._json(400, {"error": "approver, pin and decision (approve|reject) needed"})
                    return
                if len(approver) > 64 or len(pin) > 64:
                    self._json(400, {"error": "approver or pin too long"})
                    return
                out = run.approve(approver, pin, decision)
            except RunError as e:
                self._fail(e)
                return
            self._json(int(out.pop("http", 200)), out)
            return
        self._json(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._headers_ok(post=False):
            return
        m = _RUN_PATH.match(urlsplit(self.path).path)
        if m and m.group(2) is None:
            if self.manager.discard(m.group(1)):
                self._json(200, {"ok": True})
            else:
                self._json(404, {"error": "unknown run"})
            return
        self._json(404, {"error": "not found"})


class WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], manager: RunManager):
        super().__init__(addr, Handler)
        self.manager = manager


def make_server(host: str = "127.0.0.1", port: int = 8765,
                manager: RunManager | None = None) -> WebServer:
    if host not in LOOPBACK:
        raise ValueError("the web page has no login, so it only binds to loopback "
                         "(127.0.0.1, localhost or ::1)")
    return WebServer((host, port), manager or RunManager())


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False) -> None:
    srv = make_server(host, port)
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"S.H.I.E.L.D. web walkthrough on {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
        srv.manager.close_all()



