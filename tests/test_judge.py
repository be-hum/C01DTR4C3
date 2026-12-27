"""The final verdict (SPEC 11.6) from recorded evidence, without a sandbox: what counts as proof and what must not."""
from __future__ import annotations

from typing import Any

import pytest

from vh.nodes.prove import judge
from vh.sandbox import marker

N = ("1a2b3c40", "5d6e7f80", "90a1b2c0")  # one nonce per execution: trigger, trigger, benign
MAPS = [[0x400000, 0x405000], [0x7FFFFFFDE000, 0x7FFFFFFFF000]]
SP = 0x7FFFFFFFE000


def ev(i: int, **kw: Any) -> dict[str, Any]:
    return {"run_kind": "benign" if i == 2 else "trigger", "nonce": N[i], "crash": None, "marker_files": [], "commands": [],
            "marker_dir_empty_before": True, "mem_hits": [], "stderr_tail": "",
            "config_check": {"inner_sees_marker": False, "inner_binds_marker": False}, **kw}


def crash(signal: str = "SIGSEGV", **kw: Any) -> dict[str, Any]:
    return {"signal": signal, "pc": 0x401234, "sp": SP, "sp_word": 0, "insn": "mov (%rax),%eax", "fault_addr": 0, "maps": MAPS, **kw}


def jumped(nonce: str) -> dict[str, Any]:
    return crash(pc=marker.derive_pc(nonce, 64), insn=None)


def ran(nonce: str) -> dict[str, Any]:
    return {"marker_files": [nonce], "commands": [{"exec": "/usr/bin/touch", "argv": ["touch", f"/snitch_marker/{nonce}"]}]}


def verdict(t1: dict, t2: dict, ben: dict, kind: str = "pc_control", **kw: Any) -> str:
    return judge([ev(0, **t1), ev(1, **t2)], ev(2, **ben), kind, bits=64, endian="le", **kw)["verdict"]


def test_controlled_jump_is_a_step():
    runs = {"crash": jumped(N[0])}, {"crash": jumped(N[1])}, {}
    assert verdict(*runs) == "danger_possible"
    assert verdict(*runs, steps_count=True) == "confirmed"  # a run from before


def test_command_run_by_the_target_is_confirmed():
    assert verdict(ran(N[0]), ran(N[1]), {}, "cmd_exec") == "confirmed"


def test_memory_written_by_the_target_is_a_step():
    hit = [{"mem_hits": [{"value": marker.mem_value(n, "le").hex(), "by_target": True}]} for n in N]
    assert verdict(hit[0], hit[1], {}, "mem_write") == "danger_possible"
    assert verdict(hit[0], hit[1], hit[2], "mem_write") == "failed"


@pytest.mark.parametrize("t1, t2, ben, kind", [
    ({"crash": jumped(N[0])}, {}, {}, "pc_control"),                                    # worked once only
    ({"crash": jumped(N[0])}, {"crash": jumped(N[1])}, {"crash": jumped(N[2])}, "pc_control"),  # normal input does it too
    (ran(N[0]), ran(N[1]), ran(N[2]), "cmd_exec"),
    ({"marker_files": [N[0]]}, {"marker_files": [N[1]]}, {}, "cmd_exec"),               # the file is an upload, no command
    ({**ran(N[0]), "marker_dir_empty_before": False}, ran(N[1]), {}, "cmd_exec"),
], ids=["once", "benign_jump", "benign_command", "upload", "marker_was_there"])
def test_not_a_proof(t1, t2, ben, kind):
    assert verdict(t1, t2, ben, kind) not in ("confirmed", "danger_possible")


def test_value_kept_from_an_earlier_run_is_not_confirmed():
    """The jump itself still shows corruption, but not that the input chose the address."""
    assert verdict({"crash": jumped(N[0])}, {"crash": jumped(N[0])}, {}) == "danger_possible"


@pytest.mark.parametrize("leak", ["inner_sees_marker", "inner_binds_marker"])
def test_nothing_is_proved_when_the_poc_can_reach_the_marker(leak):
    cc = {"config_check": {"inner_sees_marker": False, "inner_binds_marker": False, leak: True}}
    assert verdict({**ran(N[0]), **cc}, ran(N[1]), {}, "cmd_exec") not in ("confirmed", "danger_possible")


@pytest.mark.parametrize("c, err", [
    (crash("SIGABRT"), "*** stack smashing detected ***: terminated"),
    (crash("SIGABRT"), "free(): invalid next size (fast)"),
    (crash(pc=0x4141414141414141), ""),
    (crash(insn="mov %eax,(%rdx)", fault_addr=0x4141414141), ""),
], ids=["stack", "heap", "jump", "write"])
def test_dangerous_corruption(c, err):
    bad = {"crash": c, "stderr_tail": err}
    assert verdict(bad, bad, {}) == "danger_possible"
    assert verdict(bad, bad, bad) == "crash_only"  # normal input does the same: not the attacker's doing
    assert verdict(bad, {}, {}) == "crash_only"


@pytest.mark.parametrize("c, err", [
    (crash(), ""),
    (crash(insn="mov %eax,(%rdx)", fault_addr=0x10), ""),
    (crash("SIGABRT"), "prog: main.c:10: main: Assertion `n > 0' failed."),
    (crash("SIGABRT"), "*** buffer overflow detected ***: terminated"),
], ids=["null_read", "null_write", "assert", "stopped_in_time"])
def test_plain_crash(c, err):
    assert verdict({"crash": c, "stderr_tail": err}, {"crash": c, "stderr_tail": err}, {}) == "crash_only"


def test_file_outside_does_not_count_for_memory_defects():
    t = [{"marker_files": [n]} for n in N[:2]]
    launch = {"argv": ["/target/upload"], "env": {}}
    assert verdict(t[0], t[1], {}, "cmd_exec", cwe="CWE-22", launch=launch) == "danger_possible"
    assert verdict(t[0], t[1], {}, "cmd_exec", cwe="CWE-367", launch=launch) == "danger_possible"
    assert verdict(t[0], t[1], {}, "cmd_exec", cwe="CWE-121", launch=launch) == "failed"
    opened = {"argv": ["/target/upload", "/snitch_marker"], "env": {}}  # the launch itself pointed the target there
    assert verdict(t[0], t[1], {}, "cmd_exec", cwe="CWE-22", launch=opened) == "failed"


def test_broken_runs_are_not_verdicts_about_the_target():
    ok = {"crash": jumped(N[0])}
    assert verdict(ok, {"crash": jumped(N[1])}, {"launch_error": {"reason": "port_not_open"}}) == "launch_error"
    assert verdict(ok, {"crash": jumped(N[1])}, {"env_error": "gdb missing"}) == "not_runnable"
