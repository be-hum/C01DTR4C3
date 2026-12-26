"""Where input reaches the deciding argument of a sink, and what that does to the order of the queue."""
from __future__ import annotations

import copy
from typing import Any

import pytest

from conftest import Analysed
from vh.nodes.enumerate import enumerate_paths
from vh.nodes.flow import annotate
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


def test_order_changes_and_nothing_is_dropped(cfg):
    program, marks = graph(5)
    facts = [{"flow": "fixed"}, {"flow": "unknown", "checked": True}, {"flow": "unknown", "checked": False},
             {"flow": "input", "by_kind": "env", "checked": False}, {"flow": "input", "by_kind": "network", "checked": False}]
    for s, f in zip(marks["sinks"], facts):
        s.update(f)
    # `fixed` has no length to check, so it only loses the weight of the flow: level with a checked length
    assert order(program, marks, cfg) == [5, 4, 3, 1, 2]
    old = copy.deepcopy(cfg)
    del old["enumerate"]["weights"]["flow"]  # the config of a run made before the setting
    assert order(program, marks, old) == [1, 2, 3, 4, 5]


def test_unreadable_calls_stay_unknown():
    program, marks = graph(1)

    def op(name: str, **_: Any) -> Any:
        raise RuntimeError(name)

    annotate(marks, program["callgraph"], RULES, op)
    assert marks["sinks"][0]["flow"] == "unknown" and "checked" not in marks["sinks"][0]


@pytest.mark.ghidra
@pytest.mark.parametrize("analysed", ["copies"], indirect=True)
def test_flow_of_real_copies(analysed: Analysed):
    marks = copy.deepcopy(analysed.marks)
    annotate(marks, analysed.program["callgraph"], RULES, analysed.op)
    names = {i: n for n, i in analysed.fns.items()}
    got = {names[s["fn"]]: (s["flow"], s.get("checked")) for s in marks["sinks"] if s["via"] == "import"}
    assert got == {"close_gap": ("inside", None), "open_gap": ("unknown", False), "own_copy": ("unknown", True),
                   "from_input": ("input", False), "constant": ("fixed", None)}  # `n == 0` is not a limit
    assert [s["by_kind"] for s in marks["sinks"] if s["via"] == "import" and "by_kind" in s] == ["network"]


@pytest.mark.ghidra
@pytest.mark.parametrize("analysed", ["stack_copy", "stack_copy_safe"], indirect=True)
def test_length_check_is_seen(analysed: Analysed):
    marks = copy.deepcopy(analysed.marks)
    annotate(marks, analysed.program["callgraph"], RULES, analysed.op)
    site = analysed.site("parse_tlv", "memcpy")
    assert [s["checked"] for s in marks["sinks"] if s["site"] == site] == [analysed.name.endswith("_safe")]
