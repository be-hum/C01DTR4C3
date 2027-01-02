"""Trying another model: an endpoint in coldtrace.toml, reached by a model name `<model>@<name>`."""
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from infra import model_router as router
from vh import config

LAB = '[endpoints.lab]\nurl = "{url}"\nmodel = "m1"\ncontext = 200000\nkey_env = "LAB_KEY"\n'


def root(tmp_path, extra=""):
    (tmp_path / ".claude" / "agents").mkdir(parents=True, exist_ok=True)
    for name in ("reason", "review", "dup-checker"):
        (tmp_path / ".claude" / "agents" / f"{name}.md").write_text("---\nmodel: x\n---\n", encoding="utf-8")
    (tmp_path / "coldtrace.toml").write_text(extra + LAB.format(url="http://h"), encoding="utf-8")
    return tmp_path


def test_use_swaps_every_model_but_the_reviews(tmp_path, monkeypatch):
    r = root(tmp_path, '[agents.dup-checker]\nmodel = "mine"\n')
    assert "reason" not in config.load(r)["agents"]
    monkeypatch.setenv("COLDTRACE_USE", "lab")
    cfg = config.load(r, "fast")
    assert cfg["orchestrator"]["model"] == cfg["agents"]["reason"]["model"] == "m1@lab"
    assert cfg["orchestrator"]["env"]["ANTHROPIC_SMALL_FAST_MODEL"] == "m1@lab"
    assert cfg["orchestrator"]["env"]["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == "200000"
    assert cfg["agents"]["dup-checker"]["model"] == "mine" and "review" not in cfg["agents"]
    monkeypatch.setenv("COLDTRACE_USE", "nowhere")
    with pytest.raises(ValueError):
        config.load(r)


def test_the_endpoint_gets_the_bare_name_and_only_its_own_key(tmp_path, monkeypatch):
    seen = []

    class Fake(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, body["model"], self.headers.get("Authorization"), self.headers.get("x-api-key")))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    fake = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    monkeypatch.setattr(router, "CONFIG", tmp_path / "coldtrace.toml")
    (tmp_path / "coldtrace.toml").write_text(LAB.format(url=f"http://127.0.0.1:{fake.server_address[1]}/api"))
    srv = router.serve(0)
    for s in (fake, srv):
        threading.Thread(target=s.serve_forever, daemon=True).start()

    def ask(model):
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/messages",
                                     data=json.dumps({"model": model}).encode(),
                                     headers={"Authorization": "Bearer claude-login"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    try:
        monkeypatch.delenv("LAB_KEY", raising=False)
        assert ask("m1@lab") == 503 and ask("m1@typo") == 503 and not seen
        monkeypatch.setenv("LAB_KEY", "k")
        assert ask("org/m1:32b@lab") == 200
        assert seen == [("/api/v1/messages", "org/m1:32b", "Bearer k", "k")]
    finally:
        srv.shutdown()
        fake.shutdown()
