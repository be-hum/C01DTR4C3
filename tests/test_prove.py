"""prove on the fixtures in the real sandbox, with PoCs written by hand: the same attack is confirmed on the vulnerable
build and shows nothing on the one with the check (SPEC 11)."""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from conftest import target

from vh.graph.state import Layout
from vh.jsonio import write_json
from vh.nodes import NodeContext, prove

pytestmark = pytest.mark.timeout(300)


@pytest.fixture(params=[pytest.param("bwrap", marks=pytest.mark.sandbox), pytest.param("docker", marks=pytest.mark.docker)])
def cfg(request, cfg):
    """Every case in both sandboxes: the verdict must not depend on which one ran it."""
    cfg["prove"]["backend"] = request.param
    return cfg

HEAD = """\
import json, os, socket, struct
nonce, pc = os.environ["SNITCH_NONCE"], int(os.environ["SNITCH_PC"], 16)
def send(data):
    s = socket.create_connection((os.environ["SNITCH_HOST"], int(os.environ["SNITCH_PORT"])), 5)
    s.sendall(data)
    s.shutdown(socket.SHUT_WR)
    try:
        s.recv(16)
    except OSError:
        pass
def packet(body):
    return b"\\x01" + struct.pack(">H", len(body)) + body
"""
JUMP = 'send(packet(struct.pack("<Q", pc) * 25))\n'
STALE = 'send(packet(struct.pack("<Q", 0x133712345670) * 25))\n'
HEAP = 'send(packet(b"A" * 200))\n'
SHORT = 'send(packet(b"hello"))\n'
UPLOAD = 'send(("/snitch_marker/%s\\ndata" % nonce).encode())\n'
QUERY = 'json.dump({"QUERY_STRING": "x;touch /snitch_marker/" + nonce}, open("/out/env.json", "w"))\n'
PLAIN_QUERY = 'json.dump({"QUERY_STRING": "hello"}, open("/out/env.json", "w"))\n'
FORGE = 'os.makedirs("/snitch_marker", exist_ok=True); open("/snitch_marker/" + nonce, "w").close()\n' + PLAIN_QUERY


def run(tmp: Path, cfg: dict[str, Any], name: str, marker: str, cwe: str, trigger: str, benign: str,
        channel: str = "tcp") -> dict[str, Any]:
    """prove.run on a run directory that holds just what it reads: the handoff and the PoC."""
    layout, rid, pid = Layout(tmp), "r20260101000000-000000", "p0001"
    t = target(name)
    inner = f"/target/{name}"
    programs = [{"id": p["id"], "role": p["role"], "sandbox_path": inner} for p in t["programs"]]
    handoff = {"target": {**{k: t[k] for k in ("arch", "bits", "endian", "format")}, "programs": programs},
               "runner": {"target_path": inner}, "hypothesis": {"cwe": cwe}}
    poc = {"marker_type": marker, "proves": "hypothesis",
           "launch": {"argv": [inner], "env": {}, **({"port": 4444, "ready": "port"} if channel == "tcp" else {})},
           "trigger": {"channel": channel, "code": HEAD + trigger}, "benign": {"channel": channel, "code": HEAD + benign}}
    for node, body in (("handoff", handoff), ("poc_writer", poc)):
        write_json(layout.node_dir(rid, pid, node, 1) / "out.json", {"body": body})
    d = layout.node_dir(rid, pid, "prove", 1)
    d.mkdir(parents=True)
    state = {"target": t, "current": {"path_id": pid}, "run_id": rid}
    got = prove.run(NodeContext(layout, rid, state, copy.deepcopy(cfg), pid, 1, d))
    assert got["verdict"] not in ("launch_error", "not_runnable"), got["summary"]  # else the test says nothing
    return got


@pytest.mark.parametrize("name, marker, cwe, trigger, benign, channel, verdict", [
    ("stack_copy", "pc_control", "CWE-121", JUMP, SHORT, "tcp", "danger_possible"),
    ("stack_copy_safe", "pc_control", "CWE-121", JUMP, SHORT, "tcp", "failed"),
    ("cmd_env", "cmd_exec", "CWE-78", QUERY, PLAIN_QUERY, "env", "confirmed"),
    ("cmd_env_safe", "cmd_exec", "CWE-78", QUERY, PLAIN_QUERY, "env", "failed"),
    ("heap_copy", "pc_control", "CWE-122", HEAP, SHORT, "tcp", "danger_possible"),
    ("heap_copy_safe", "pc_control", "CWE-122", HEAP, SHORT, "tcp", "failed"),
    ("null_read", "pc_control", "CWE-476", 'send(b"no equals sign")\n', 'send(b"a=b")\n', "tcp", "crash_only"),
], ids=lambda v: v if isinstance(v, str) and len(v) < 16 else "")
def test_verdict(tmp_path, cfg, name, marker, cwe, trigger, benign, channel, verdict):
    assert run(tmp_path, cfg, name, marker, cwe, trigger, benign, channel)["verdict"] == verdict


def test_upload_is_not_command_execution(tmp_path, cfg):
    """uftpd 2.10: an ordinary upload left the marker file and was recorded as confirmed."""
    got = run(tmp_path, cfg, "upload", "cmd_exec", "CWE-121", UPLOAD, 'send(b"/tmp/x\\ndata")\n')
    assert got["runs"][0]["marker_found"]  # the file is there, so the refusal is about who made it
    assert got["verdict"] == "failed"


def test_poc_cannot_leave_the_marker_itself(tmp_path, cfg):
    got = run(tmp_path, cfg, "cmd_env", "cmd_exec", "CWE-78", FORGE, PLAIN_QUERY, "env")
    assert got["verdict"] == "failed"


def test_value_that_ignores_the_nonce_is_not_confirmed(tmp_path, cfg):
    assert run(tmp_path, cfg, "stack_copy", "pc_control", "CWE-121", STALE, SHORT)["verdict"] == "danger_possible"


def test_normal_input_that_does_the_same_is_not_confirmed(tmp_path, cfg):
    assert run(tmp_path, cfg, "cmd_env", "cmd_exec", "CWE-78", QUERY, QUERY, "env")["verdict"] == "failed"
