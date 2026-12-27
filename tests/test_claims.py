"""Claims against a made-up program (SPEC 9.5): what code cannot decide is never reported as refuted or as verified."""
from __future__ import annotations

from typing import Any

import pytest

from vh import schemas
from vh.nodes.check import check_claims
from vh.nodes.safe_sinks import proved_safe

MAIN, F, G = "p!0x1000", "p!0x2000", "p!0x3000"
READ, COPY = "p!0x1010", "p!0x2020"
CALLS = [
    {"caller": MAIN, "callee": "recv@?", "callee_name": "recv", "site": READ, "kind": "external"},
    {"caller": MAIN, "callee": F, "callee_name": "f", "site": "p!0x1020", "kind": "direct"},
    {"caller": F, "callee": "memcpy@?", "callee_name": "memcpy", "site": COPY, "kind": "external"},
    {"caller": F, "callee": G, "callee_name": "g", "site": "p!0x2030", "kind": "indirect"},
]


def verdict(kind: str, args: dict[str, Any], **ops: Any) -> str:
    def op(name: str, **_: Any) -> Any:
        if name not in ops:
            raise RuntimeError(f"op {name} failed")
        return ops[name]
    got = check_claims([{"id": "c1", "type": kind, "args": args}], op, CALLS, 8)
    return got["claims"][0]["result"]


def flow(reaches: list[dict[str, Any]], complete: bool = True, through: str = "COPY") -> str:
    return verdict("arg_from_source", {"site": COPY, "arg_index": 1, "source": f"recv@{READ}"},
                   callsite_args=[{"index": 1, "origin": "stack_local", "offset": -64}],
                   slice_back={"reaches": reaches, "complete": complete, "nodes": [{"fn": F, "def": through}]})


def test_flow_from_the_source():
    assert flow([{"kind": "stack_local", "fn": MAIN, "offset": -64}]) == "verified"
    assert flow([{"kind": "call_ret", "fn": MAIN, "site": READ}]) == "verified"
    assert flow([{"kind": "const", "fn": F, "value": "0x10"}]) == "mismatch"


@pytest.mark.parametrize("end", ["global", "param_top", "unknown"])
def test_flow_that_cannot_be_followed_stays_open(end):
    """uftpd 2.10: a real defect was thrown away because such a claim counted as wrong."""
    assert flow([{"kind": end, "fn": F}]) == "unverifiable"


def test_flow_cut_by_a_limit_stays_open():
    assert flow([{"kind": "const", "fn": F, "value": "0x10"}], complete=False) == "unverifiable"


def test_flow_through_a_variable_another_call_may_have_changed_stays_open():
    """The slice sees the constant the variable started with, not what the call put there through a pointer."""
    assert flow([{"kind": "const", "fn": F, "value": "0x0"}], through="INDIRECT") == "unverifiable"


def test_bound_check():
    a = {"site": COPY, "arg_index": 2}
    assert verdict("no_bound_check", a, bound_checks={"checks": []}) == "verified"
    assert verdict("no_bound_check", a, bound_checks={"checks": [{"at": "p!0x2010"}]}) == "mismatch"
    assert verdict("no_bound_check", a) == "unverifiable"  # the op failed


def test_frame():
    fl = {"locals": [{"name": "buf", "offset": -72, "size": 64}], "ret_addr_offset": 0, "ret_addr_how": ""}
    size, dist = {"fn": F, "buffer": "buf"}, {"fn": F, "buffer": "buf"}
    assert verdict("buffer_size", {**size, "size": 64}, frame_layout=fl) == "verified"
    assert verdict("buffer_size", {**size, "size": 128}, frame_layout=fl) == "mismatch"
    assert verdict("ret_distance", {**dist, "distance": 72}, frame_layout=fl) == "verified"
    assert verdict("ret_distance", {**dist, "distance": 64}, frame_layout=fl) == "mismatch"
    assert verdict("ret_distance", {**dist, "distance": 72}, frame_layout={**fl, "ret_addr_offset": None}) == "unverifiable"


def test_format():
    a = {"site": COPY, "fmt_index": 0}
    assert [verdict("fmt_nonconst", a, callsite_args=[{"origin": o}]) for o in ("param", "const", "global")] == [
        "verified", "mismatch", "unverifiable"]


def test_calls():
    assert verdict("callsite_exists", {"caller": F, "callee": "memcpy", "site": COPY}) == "verified"
    assert verdict("callsite_exists", {"caller": F, "callee": "strcpy", "site": COPY}) == "mismatch"
    assert verdict("path_reachable", {"from": MAIN, "to": F}) == "verified"
    assert verdict("path_reachable", {"from": F, "to": MAIN}) == "mismatch"


def test_claim_without_a_verifier_is_not_accepted():
    body = {"verdict": "hypothesis", "hypothesis": {}, "claims": [{"id": "c1", "type": "looks_vulnerable", "args": {}}]}
    assert any(e.startswith("claims/0") for e in schemas.errors("reason", body))


# ---- sinks dropped before anyone looks at them: a wrong "safe" is a missed bug ------------------------------------
@pytest.mark.parametrize("callee, args", [
    ("system", [{}]), ("system", [{"literal": "ls"}]), ("printf", [{}]), ("printf", [{"literal": "%n"}]),
    ("sscanf", [{}, {"literal": "%s"}]), ("sscanf", [{}, {"literal": "%d %[a-z]"}]), ("system", None), ("system", []),
    ("memcpy", [{}, {}, {"const": 4}]), ("strcpy", [{}, {"literal": "x"}]),
])
def test_sink_is_kept(callee, args):
    assert proved_safe(callee, args) is None


@pytest.mark.parametrize("callee, args", [
    ("system", [{"literal": "/bin/sync"}]), ("printf", [{"literal": "%s %d\n"}]), ("sscanf", [{}, {"literal": "%d"}])])
def test_sink_is_dropped(callee, args):
    assert proved_safe(callee, args)
