"""The environment a PoC is proved in (SPEC 11.10): what may be made up around the target, and that a leak only counts when
the attacker used what leaked. The attacks are written by hand; the same one has to fail on the build with the check."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import target

from vh.graph import explain
from vh.graph.edges import select
from vh.graph.state import Layout
from vh.jsonio import write_json
from vh.lab import trial
from vh.nodes import NodeContext, poc_rules, prove, scene

HEAD = """\
import hashlib, hmac, os, socket
def ask(data, port="SNITCH_PORT"):
    s = socket.create_connection((os.environ["SNITCH_HOST"], int(os.environ[port])), 5)
    s.settimeout(2)
    s.sendall(data)
    s.shutdown(socket.SHUT_WR)
    got = b""
    while len(got) < 100000:
        try:
            x = s.recv(65536)
        except OSError:
            break
        if not x:
            break
        got += x
    return got
def save(name, data):
    print(name, data)
    open("/out/" + name, "wb").write(data)
def open_lock(secret):
    s = socket.create_connection((os.environ["SNITCH_HOST"], int(os.environ["SNITCH_LOCK_PORT"])), 5)
    f = s.makefile("rwb")
    challenge = f.readline().strip()
    f.write(hmac.new(secret, challenge, hashlib.sha256).hexdigest().encode() + b"\\n")
    f.flush()
    return f.readline()
"""
VICTIM = HEAD + 'assert ask(b"SAVE %s %s" % (os.environ["SNITCH_SECRET"].encode(), os.environ["SNITCH_GOAL"].encode())) == b"saved\\n"\n'
OVERREAD = 'secret = ask(b"ECHO 90 hi")[64:80]\nsave("secret", secret)\n'
LOGIN = OVERREAD + 'save("goal", ask(b"SHOW " + secret))\n'
NORMAL = 'save("secret", ask(b"ECHO 2 hi"))\nsave("goal", ask(b"SHOW wrong"))\n'
CLIMB = 'secret = ask(b"../private/key\\n")\nsave("secret", secret)\nsave("goal", open_lock(secret))\n'
VISIT = 'save("secret", ask(b"index\\n"))\nsave("goal", open_lock(b"guess"))\n'
PEER = """\
import socket
s = socket.create_server(("127.0.0.1", 7000))
while True:
    s.accept()[0].close()
"""


def notes(**kw: Any) -> dict[str, Any]:
    return {"story": "s", "protected": "p", "conditions": [], "victim": {"code": VICTIM},
            "launch": {"argv": ["/target/leak_read"], "env": {}, "port": 4444, "ready": "port", "why": "w"}, **kw}


def files(**kw: Any) -> dict[str, Any]:
    return {"story": "s", "protected": "p", "conditions": ["c"], "lock": True,
            "launch": {"argv": ["/target/file_get"], "env": {}, "port": 4444, "ready": "port", "why": "w"},
            "peers": [{"port": 7000, "code": PEER, "why": "upstream"}],
            "files": [{"path": "/etc/file_get.conf", "text": "root=/srv/www upstream=7000\n"}, {"path": "/srv/www/index", "text": "hi"},
                      {"path": "/srv/private/key", "text": "{{SECRET}}", "mode": "600"}], **kw}


class Case:
    """One path that waits for poc_writer, on a run directory that holds just what is read."""

    def __init__(self, tmp: Path, cfg: dict[str, Any], name: str, cwe: str = "CWE-125"):
        self.layout, self.rid, self.pid, self.cfg = Layout(tmp), "r20260101000000-000000", "p0001", copy.deepcopy(cfg)
        self.inner, t = f"/target/{name}", target(name)
        ho = {"target": {**{k: t[k] for k in ("arch", "bits", "endian", "format")},
                         "programs": [{"id": p["id"], "role": p["role"], "sandbox_path": self.inner} for p in t["programs"]]},
              "runner": {"target_path": self.inner}, "hypothesis": {"cwe": cwe}}
        write_json(self.layout.node_dir(self.rid, self.pid, "handoff", 1) / "out.json", {"body": ho})
        self.d = self.layout.node_dir(self.rid, self.pid, "poc_writer", 1)
        write_json(self.d / "in.json", {"task": {"runner": ho["runner"], "finding": ho}})
        write_json(self.layout.run_dir(self.rid) / "config.json", self.cfg)
        self.state = {"target": t, "current": {"path_id": self.pid}, "run_id": self.rid,
                      "pending": {"in": self.layout.rel(self.d / "in.json"), "dir": self.layout.rel(self.d), "attempt": 1}}

    def set(self, sc: dict[str, Any]) -> dict[str, Any]:
        sc = {**sc, "launch": {**sc["launch"], "argv": [self.inner, *sc["launch"]["argv"][1:]]}}
        return trial.set_scene(self.layout, self.state, sc)

    def prove(self, trigger: str, benign: str, marker: str = "goal") -> dict[str, Any]:
        poc = {"marker_type": marker, "proves": "hypothesis", "explanation": "", "trigger": {"channel": "tcp", "code": HEAD + trigger},
               "benign": {"channel": "tcp", "code": HEAD + benign}}
        write_json(self.d / "out.json", {"body": poc})
        d = self.layout.node_dir(self.rid, self.pid, "prove", 1)
        d.mkdir(parents=True)
        return prove.run(NodeContext(self.layout, self.rid, self.state, self.cfg, self.pid, 1, d))


@pytest.fixture(autouse=True)
def _config(monkeypatch, cfg):
    monkeypatch.setattr(trial, "run_config", lambda *_: cfg)


# -- what may be made up ----------------------------------------------------------------------------------------------
RUNNER = {"target_path": "/target/leak_read"}


@pytest.mark.parametrize("change, says", [
    ({"files": [{"path": "/usr/lib/libc.so.6", "text": ""}]}, "belongs to the system"),
    ({"files": [{"path": "/etc/ld.so.preload", "text": "/x"}]}, "belongs to the system"),
    ({"files": [{"path": "/etc/../usr/bin/x", "text": ""}]}, "plain absolute path"),
    ({"files": [{"path": "/srv/x", "base64": "f0VMRg=="}]}, "compiled programs"),
    ({"launch": {**notes()["launch"], "env": {"LD_PRELOAD": "/srv/x"}}}, "not allowed"),
    ({"launch": {**notes()["launch"], "argv": ["/bin/sh"]}}, "argv[0] must be"),
    ({"peers": [{"port": 1, "code": "import os; os.environ['SNITCH_SECRET']", "why": "w"}]}, "neither SECRET nor GOAL"),
    ({"victim": {"code": VICTIM + "s = socket.create_server(('', 1))"}}, "not listen"),
    ({"lock": True}, "the lock holds GOAL"),
    ({"lock": True, "victim": {"code": "pass"}}, "nobody could open it"),
    ({"protected": None}, "protected"),
], ids=["system", "preload", "dots", "elf", "env", "shell", "peer", "listener", "two_goals", "no_secret", "no_reason"])
def test_refused(change, says):
    sc = {k: v for k, v in {**notes(), **change}.items() if v is not None}
    assert any(says in e for e in scene.errors(sc, RUNNER)), scene.errors(sc, RUNNER)


def test_accepted():
    assert scene.errors(notes(), RUNNER) == []
    assert scene.errors(files(), {"target_path": "/target/file_get"}) == []


def body(marker: str) -> dict[str, Any]:
    code = {"channel": "tcp", "code": "pass"}
    return {"marker_type": marker, "proves": "hypothesis", "trigger": code, "benign": code}


def test_poc_must_fit_its_environment():
    plain = {k: v for k, v in notes().items() if k not in ("victim", "protected")}
    assert "set_scene" in poc_rules.errors(body("goal"), RUNNER, None)[0]
    assert poc_rules.errors(body("goal"), RUNNER, notes()) == []
    assert any("needs GOAL" in e for e in poc_rules.errors(body("goal"), RUNNER, plain))
    assert poc_rules.errors(body("crash"), RUNNER, plain, "CWE-476") == []
    assert any("can do more" in e for e in poc_rules.errors(body("crash"), RUNNER, plain, "CWE-787"))
    assert any("SNITCH_NONCE" in e for e in poc_rules.errors(body("pc_control"), RUNNER, plain))


# -- the verdict ------------------------------------------------------------------------------------------------------
def ev(i: int, secret: bool = False, goal: bool = False, **kw: Any) -> dict[str, Any]:
    return {"nonce": f"0000000{i}", "crash": None, "poc": {"exit": 0}, "config_check": {"inner_sees_marker": False, "inner_binds_marker": False},
            "loot": {"secret": "s", "goal": "g", "got_secret": secret, "got_goal": goal}, **kw}


@pytest.mark.parametrize("t1, t2, ben, verdict", [
    ((True, True), (True, True), {}, "confirmed"),
    ((False, True), (False, True), {}, "confirmed"),                         # past the check without the secret
    ((True, False), (True, False), {}, "danger_possible"),                   # leaked, but nothing was opened with it
    ((True, True), (False, False), {}, "failed"),                            # once only
    ((True, True), (True, True), {"secret": True}, "failed"),                # normal use gives it away too
    ((True, True), (True, True), {"goal": True}, "danger_possible"),
    ((True, True), (True, True), {"poc": {"exit": 1}}, "danger_possible"),   # the normal use never got through
], ids=["used", "bypass", "leak_only", "once", "secret_is_public", "goal_is_public", "no_comparison"])
def test_judge_goal(t1, t2, ben, verdict):
    assert prove.judge([ev(1, *t1), ev(2, *t2)], ev(3, **ben), "goal", bits=64, endian="le")["verdict"] == verdict


def test_shown_crash_is_not_tried_again(cfg):
    dead = {"signal": "SIGSEGV", "pc": 0x401000, "insn": "mov (%rax),%eax", "fault_addr": 0, "maps": []}

    def edge(kind: str, ben: dict[str, Any]) -> str:
        j = prove.judge([ev(1, crash=dead), ev(2, crash=dead)], ev(3, **ben), kind, bits=64, endian="le")
        assert j["verdict"] == "crash_only"
        return select({"current": {"attempt": {"prove": 1}}}, "prove", j, cfg).dst

    assert edge("crash", {}) == "recorder"
    assert edge("crash", {"crash": dead}) == "poc_writer"
    assert edge("pc_control", {}) == "poc_writer"


# -- in containers ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name, sc, trigger, benign, verdict", [
    pytest.param("leak_read", notes(), LOGIN, NORMAL, "confirmed", id="password_opens_the_note"),
    pytest.param("leak_read_fixed", notes(), LOGIN, NORMAL, "failed", id="password_fixed"),
    pytest.param("leak_read", notes(), OVERREAD, NORMAL, "danger_possible", id="password_unused"),
    pytest.param("file_get", files(), CLIMB, VISIT, "confirmed", id="key_opens_the_lock"),
    pytest.param("file_get_fixed", files(), CLIMB, VISIT, "failed", id="key_fixed"),
    pytest.param("file_get", files(), CLIMB, CLIMB, "failed", id="key_for_everyone"),
])
@pytest.mark.docker
@pytest.mark.timeout(300)
def test_scenario(tmp_path, cfg, name, sc, trigger, benign, verdict):
    case = Case(tmp_path, cfg, name)
    got = case.set(sc)
    assert got.get("ok"), got
    out = case.prove(trigger, benign)
    assert out["verdict"] == verdict, out["summary"]
    assert len({r["planted"]["secret"] for r in out["runs"]}) == 3
    text = explain._proof(verdict, out, {"explanation": "", "launch": None})[0]
    assert ("### 공격이 가져온 것" in text) == (verdict != "failed" or trigger == benign)


@pytest.mark.docker
@pytest.mark.timeout(300)
@pytest.mark.parametrize("name, change, says", [
    ("file_get", {"files": files()["files"][1:]}, "cannot read /etc/file_get.conf"),  # what stopped pppd
    ("file_get", {"peers": []}, "cannot reach upstream"),
    ("leak_read", {"victim": {"code": VICTIM + "raise SystemExit(4)"}}, "victim_failed"),
    ("leak_read", {"files": [{"path": "/target/leak_read", "text": "#!/bin/sh\n", "mode": "755"}]}, "not the analysed one"),
], ids=["no_configuration", "no_peer", "victim_fails", "other_program"])
def test_environment_that_does_not_work_is_not_kept(tmp_path, cfg, name, change, says):
    case = Case(tmp_path, cfg, name)
    got = case.set({**(files() if name == "file_get" else notes()), **change})
    assert got["ok"] is False and says in json.dumps(got), got
    assert not (case.d / "scene.json").exists()


def test_bubblewrap_says_what_it_cannot_do(tmp_path, cfg):
    cfg["prove"]["backend"] = "bwrap"
    assert "bubblewrap" in Case(tmp_path, cfg, "leak_read").set(notes())["errors"][0]


def test_environment_is_fixed_once_a_poc_ran(tmp_path, monkeypatch):
    from vh.lab import server

    d = tmp_path / "poc_writer" / "a1"
    (d / "try1").mkdir(parents=True)
    monkeypatch.setattr(server, "open_lab", lambda _: (None, None, {"poc_calls": 30}, d))
    with pytest.raises(server.NoLab, match="fixed since"):
        server.do_scene(SimpleNamespace(), notes())
