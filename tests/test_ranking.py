"""Sinks that input cannot change go to the back of the queue; no other call may lose its place (vh/nodes/flow.py)."""
from __future__ import annotations

import copy
from typing import Any

import pytest

from conftest import Analysed
from vh.nodes.enumerate import enumerate_paths
from vh.nodes.flow import annotate, judge
from vh.nodes.mark import load_rules

RULES = load_rules()


def graph(n: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """One function that calls recv and then `n` times memcpy."""
    site = [f"x!0x90{i:02x}" for i in range(n + 1)]
    calls = [{"caller": "x!0x1", "callee": f"{c}@?", "callee_name": c, "site": s, "kind": "external"}
             for s, c in zip(site, ["recv", *["memcpy"] * n])]
    program = {"functions": [{"id": "x!0x1", "name": "f", "size": 900, "fn_hash": "f", "is_thunk": False}], "pointers": [],
               "callgraph": calls}
    marks = {"sources": [{"fn": "x!0x1", "site": site[0], "rule": "recv", "kind": "network", "via": "import"}], "checks": [],
             "sinks": [{"fn": "x!0x1", "site": s, "rule": "memcpy", "cwe": ["CWE-121"], "risk": 0.8, "via": "import"}
                       for s in site[1:]]}
    return program, marks


def order(program: dict[str, Any], marks: dict[str, Any], cfg: dict[str, Any]) -> list[int]:
    return [int(p["sink"][-2:], 16) for p in enumerate_paths(program, marks, cfg, RULES)]


def test_only_what_input_cannot_change_goes_back(cfg):
    """The promise of the step: every other call keeps its place or moves up, and nothing is dropped."""
    program, marks = graph(5)
    for s, f in zip(marks["sinks"], ["fixed", "unknown", "inside", "unknown", "unknown"]):
        s["flow"] = f
    assert order(program, marks, cfg) == [2, 4, 5, 1, 3]
    old = copy.deepcopy(cfg)
    del old["enumerate"]["weights"]["flow"]  # the config of a run made before the setting
    assert order(program, marks, old) == [1, 2, 3, 4, 5]


def fake(origins: list[str], const: set[int]):
    """Ops for one call: `const` are the arguments whose slices end in constants only."""
    def op(name: str, site: str, arg_index: int = 0) -> Any:
        if name == "callsite_args":
            return [{"index": i, "origin": o} for i, o in enumerate(origins)]
        if name == "moves_left":
            return {"inside": False}
        return {"complete": True, "nodes": [],
                "reaches": [{"kind": "const" if arg_index in const else "load"}]}
    return op


@pytest.mark.parametrize("callee, origins, const, want", [
    ("memcpy", ["stack_local", "load", "const"], {2}, "fixed"),
    ("memcpy", ["expr", "load", "const"], {2}, "unknown"),  # a moving pointer overflows with a constant length too
    ("memcpy", ["stack_local", "const", "load"], {1}, "unknown"),
    ("strcat", ["stack_local", "const"], {1}, "unknown"),  # writes behind what is there
    ("execle", ["const", "const", "const", "param", "const", "global"], {0, 1, 2, 4, 5}, "unknown"),  # sh -c <input>
    ("execvp", ["const", "const"], {0, 1}, "unknown"),  # the strings behind the list are not known
    ("execl", ["const"] * 4, {0, 1, 2, 3}, "fixed"),
    ("sprintf", ["stack_local", "const", "param"], {1}, "unknown"),
    ("mystery", ["const"], {0}, "unknown"),
])
def test_deciding_arguments(callee, origins, const, want):
    sink = {"site": "x!0x1", "via": "import"}
    assert judge(sink, callee, fake(origins, const)) == want


def test_wrapper_needs_every_argument_constant():
    sink = {"site": "x!0x1", "via": "wrapper:x!0x2"}
    assert judge(sink, None, fake(["const", "param"], {0})) == "unknown"


def test_unreadable_calls_stay_unknown():
    program, marks = graph(1)

    def op(name: str, **_: Any) -> Any:
        raise RuntimeError(name)

    annotate(marks, program["callgraph"], op)
    assert marks["sinks"][0]["flow"] == "unknown"


@pytest.mark.ghidra
@pytest.mark.parametrize("analysed", ["copies"], indirect=True)
def test_flow_of_real_copies(analysed: Analysed):
    marks = copy.deepcopy(analysed.marks)
    annotate(marks, analysed.program["callgraph"], analysed.op)
    names = {i: n for n, i in analysed.fns.items()}
    got = {names[s["fn"]]: s["flow"] for s in marks["sinks"] if s["via"] == "import"}
    assert got == {"close_gap": "inside", "open_gap": "unknown", "own_copy": "unknown", "from_input": "unknown",
                   "constant": "unknown", "greet": "fixed",
                   "filled": "unknown"}  # constant() writes to a pointer it was given
