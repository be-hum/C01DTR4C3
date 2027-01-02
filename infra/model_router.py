"""Route Claude Code's API requests by model name (copied from ~/projects/snitch ADR 0019; SPEC 10.4 D-17).

Claude Code sends every request, main session and workers alike, to one ANTHROPIC_BASE_URL.
This proxy listens there and picks the upstream from the request's `model`:

- a Claude model (`claude-*`), or a request with no model: the Anthropic API, with Claude Code's own
  login passed through (the Claude subscription), or COLDTRACE_ANTHROPIC_KEY when that is set.
- any other model (`deepseek-v4.1-flash`): Anthropic has no such model, so OpenCode Go's Anthropic Messages endpoint
  (it translates for models whose own API is another shape), with the OpenCode key as a Bearer token. Claude Code's
  own auth header never leaves for OpenCode. The client's User-Agent gets ` model-router/1` appended (Go asks for
  an identifying agent) and every request carries `x-opencode-session` (kept if the client sent one, else derived
  from the conversation's metadata.user_id), which Go asks proxies to keep.

- `<model>@<name>`: the server `[endpoints.<name>]` of coldtrace.toml, which must speak the Anthropic Messages API. It
  gets `<model>` and only its own key (`key_env`), never Claude Code's login or the OpenCode key. The file is read per
  request, so a changed url applies without restarting the router.

Bodies stream through as they arrive (SSE). `--ensure` (the SessionStart hook) starts the router in the background
unless it already answers on its port, so a ColdTrace session never finds the endpoint down. Run: `.venv/bin/python infra/model_router.py`. Lives outside `vh/` on purpose: the analysis
package never talks to outside hosts (tests/test_snitch.py); this only carries the LLM traffic.
"""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

CONFIG = Path(__file__).resolve().parents[1] / "coldtrace.toml"
KEY_DIR = Path.home() / ".config" / "snitch"
HEALTH = "/_coldtrace_router"        # answered by the router itself, never forwarded
LOG = Path.home() / ".cache" / "coldtrace" / "router.log"
# while this file exists every request for the non-Claude provider is refused (503) and noted in REFUSED
BLOCK = KEY_DIR / "provider.blocked"
OTHER = "opencode"                  # the provider of every non-Claude model
REFUSED = Path.home() / ".cache" / "coldtrace" / "router_refused.jsonl"
HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade",
       "host", "content-length"}
AUTH = {"authorization", "x-api-key"}


def _key(env: str, file: str) -> str | None:
    if v := os.environ.get(env):
        return v.strip()
    p = KEY_DIR / file
    return p.read_text().strip() if p.is_file() else None


def endpoints() -> dict:
    """`[endpoints.<name>]` of coldtrace.toml as upstreams, named "@<name>" so that none replaces a built-in one."""
    try:
        got = tomllib.loads(CONFIG.read_text(encoding="utf-8")).get("endpoints", {})
        return {f"@{name}": {"base": e["url"], "key": os.environ.get(e.get("key_env") or "", "").strip() or None,
                             "env": e.get("key_env") or ""}
                for name, e in got.items() if e.get("url")}
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return {}


def upstreams() -> dict:
    return {
        **endpoints(),
        "opencode": {"base": os.environ.get("COLDTRACE_OPENCODE_BASE", "https://opencode.ai/inference/go/anthropic"),
                     "key": _key("COLDTRACE_OPENCODE_KEY", "opencode.key"), "env": "COLDTRACE_OPENCODE_KEY",
                     "file": "opencode.key"},
        "anthropic": {"base": os.environ.get("COLDTRACE_ANTHROPIC_BASE", "https://api.anthropic.com"),
                      "key": _key("COLDTRACE_ANTHROPIC_KEY", "anthropic.key"), "env": "COLDTRACE_ANTHROPIC_KEY",
                      "file": "anthropic.key"},
    }


def knobs(body: bytes) -> str:
    """Reasoning settings of a request (thinking / output_config / effort), never its content. For the M2 probe."""
    try:
        doc = json.loads(body) if body else {}
    except ValueError:
        return ""
    if not isinstance(doc, dict):
        return ""
    keep = {k: doc[k] for k in ("thinking", "output_config", "effort", "reasoning_effort") if k in doc}
    return json.dumps(keep, sort_keys=True) if keep else ""


def route(body: bytes) -> tuple[str, bytes, str]:
    """(upstream name, body to send, model as asked). Claude models stay with Anthropic; others go to OTHER."""
    try:
        doc = json.loads(body) if body else None
    except ValueError:
        doc = None
    model = doc.get("model", "") if isinstance(doc, dict) else ""
    if isinstance(model, str) and "@" in model:
        bare, _, name = model.rpartition("@")
        return f"@{name}", json.dumps({**doc, "model": bare}).encode(), model
    if not isinstance(doc, dict) or not isinstance(model, str) or not model or model.startswith("claude"):
        return "anthropic", body, model if isinstance(model, str) else ""
    return OTHER, body, model


def session_id(client: dict, body: bytes) -> str:
    """The client's x-opencode-session, else one stable id per conversation (Claude Code's metadata.user_id carries the
    session), else one per router process. Never the content of the conversation."""
    import hashlib
    if v := next((v for k, v in client.items() if k.lower() == "x-opencode-session"), None):
        return v
    try:
        uid = (json.loads(body).get("metadata") or {}).get("user_id")
    except (ValueError, AttributeError):
        uid = None
    return "session-" + hashlib.sha256(str(uid or os.getpid()).encode()).hexdigest()[:16]


def auth_headers(name: str, key: str | None, client: dict) -> dict:
    """An endpoint of coldtrace.toml gets its own key or none. OTHER always gets its own key (Bearer); Anthropic gets COLDTRACE_ANTHROPIC_KEY if set, else the client's own login."""
    if name.startswith("@"):
        return {"Authorization": f"Bearer {key}", "x-api-key": key} if key else {}
    if name == OTHER:
        return {"Authorization": f"Bearer {key}"}
    if key:
        return {"x-api-key": key}
    return {k: v for k, v in client.items() if k.lower() in AUTH}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    ups: dict | None = None  # None: read per request, so a key saved after the router started is used

    def log_message(self, format, *args):  # noqa: A002 - one line per request in _forward instead
        pass

    def _error(self, status: int, msg: str):
        body = json.dumps({"type": "error", "error": {"type": "api_error", "message": msg}}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _forward(self):
        if self.path == HEALTH:
            body = b'{"router": "coldtrace", "endpoints": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        name, body, model = route(body)
        self._knobs = knobs(body)
        up = (self.ups or upstreams()).get(name)
        if up is None:  # never sent elsewhere: the request holds the target's code
            self._error(503, f"coldtrace router: no [endpoints.{name[1:]}] with a url in {CONFIG}")
            return log(name, model, self.path, 503)
        if name.startswith("@") and up["env"] and not up["key"]:
            self._error(503, f"coldtrace router: no key for {name[1:]} (set {up['env']})")
            return log(name, model, self.path, 503)
        if name == OTHER and BLOCK.exists():
            REFUSED.parent.mkdir(parents=True, exist_ok=True)
            with REFUSED.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": model, "path": self.path,
                                    "bytes": len(body)}) + "\n")
            self._error(503, f"coldtrace router: {OTHER} is blocked ({BLOCK}); request refused and noted in {REFUSED}")
            return log(name, model, self.path, 503)
        if name == OTHER and not up["key"]:
            self._error(503, f"coldtrace router: no {name} key (set {up['env']} or write {KEY_DIR / up['file']})")
            return log(name, model, self.path, 503)
        u = urlsplit(up["base"])
        conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(u.netloc, timeout=600)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP | AUTH}
        headers.update(auth_headers(name, up["key"], dict(self.headers.items())))
        if name == OTHER:
            ua = next((v for k, v in headers.items() if k.lower() == "user-agent"), "")
            headers = {k: v for k, v in headers.items() if k.lower() not in ("user-agent", "x-opencode-session")}
            headers["User-Agent"] = (ua + " model-router/1").strip()
            headers["x-opencode-session"] = session_id(dict(self.headers.items()), body)
        headers["Content-Length"] = str(len(body))
        try:
            conn.request(self.command, u.path.rstrip("/") + self.path, body=body or None, headers=headers)
            resp = conn.getresponse()
        except OSError as e:
            self._error(502, f"coldtrace router: {name} unreachable: {e}")
            return log(name, model, self.path, 502)
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            while chunk := resp.read1(65536):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        finally:
            conn.close()
        log(name, model, self.path, resp.status, getattr(self, "_knobs", ""))

    do_POST = do_GET = _forward


def log(name: str, model: str, path: str, status: int, knobs: str = ""):
    print(f"{time.strftime('%H:%M:%S')} {status} {name:9} {model or '-'} {path} {knobs}".rstrip(), file=sys.stderr,
          flush=True)


DEFAULT_PORT = "8788"


def port() -> int:
    return int(os.environ.get("COLDTRACE_ROUTER_PORT", DEFAULT_PORT))


def serve(port: int | None = None, ups: dict | None = None) -> ThreadingHTTPServer:
    Handler.ups = ups
    p = port if port is not None else int(os.environ.get("COLDTRACE_ROUTER_PORT", DEFAULT_PORT))
    return ThreadingHTTPServer(("127.0.0.1", p), Handler)


def probe(p: int) -> str:
    """'router' if our router answers on 127.0.0.1:p, 'old' if one from before endpoints does, 'other' if something else listens there, 'free' otherwise."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{p}{HEALTH}", timeout=2) as r:
            got = json.loads(r.read())
            if got.get("router") != "coldtrace":
                return "other"
            return "router" if got.get("endpoints") else "old"
    except urllib.error.HTTPError:
        return "other"
    except (OSError, ValueError):
        return "free"


def ensure(p: int | None = None, wait: float = 5.0, spawn=None) -> str:
    """Start the router detached unless it already runs. Returns 'running', 'started', 'old', 'port taken' or 'failed'."""
    p = port() if p is None else p
    state = probe(p)
    if state != "free":
        return {"router": "running", "old": "old"}.get(state, "port taken")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    (spawn or (lambda: subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve())], env={**os.environ, "COLDTRACE_ROUTER_PORT": str(p)},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=LOG.open("a"), start_new_session=True)))()
    end = time.time() + wait
    while time.time() < end:
        if probe(p) == "router":
            return "started"
        time.sleep(0.1)
    return "failed"


def main() -> int:
    if "--ensure" in sys.argv[1:]:
        state = ensure()
        if state == "old":  # it would send a `<model>@<name>` request to OpenCode
            print(f"coldtrace router: an older one still runs on 127.0.0.1:{port()}. Stop it (pkill -f model_router.py) "
                  "and start again", file=sys.stderr)
            return 1
        if state != "running":      # silent when nothing changed; otherwise one line for the session context
            print(f"coldtrace router: {state} on 127.0.0.1:{port()}" +
                  (f" (log {LOG})" if state in ("started", "failed") else
                   " (another program holds the port: set COLDTRACE_ROUTER_PORT to a free one)"), file=sys.stderr)
        return 0 if state in ("running", "started") else 1
    srv = serve()
    for name, up in upstreams().items():
        how = ("BLOCKED" if name == OTHER and BLOCK.exists() else "key" if up["key"]
               else "Claude Code login" if name == "anthropic" else "NO KEY: " + up["env"] if up["env"] else "no key")
        print(f"{name:9} -> {up['base']} ({how})", file=sys.stderr)
    print(f"coldtrace router on http://127.0.0.1:{srv.server_address[1]}", file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
