"""Which paths are queued: call graphs written by hand, no Ghidra."""
from __future__ import annotations

from typing import Any

from vh.nodes.coverage import measure
from vh.nodes.enumerate import MAX_OTHERS, enumerate_paths
from vh.nodes.mark import load_rules, mark

RULES = load_rules()


def fid(name: str) -> str:
    return "x!0x" + name.encode().hex()


def run(cfg: dict[str, Any], *calls: tuple[str, str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """`calls`: (caller, callee); upper case names are functions of the program, the others are imported."""
    names = dict.fromkeys(n for c in calls for n in c if n[0].isupper())
    program = {"functions": [{"id": fid(n), "name": "main" if n == "MAIN" else n, "size": 900, "fn_hash": n, "is_thunk": False}
                             for n in names], "pointers": [],
               "callgraph": [{"caller": fid(a), "callee": fid(b) if b in names else f"{b}@?", "callee_name": b,
                              "site": f"x!0x9{i:04x}", "kind": "direct" if b in names else "external"}
                             for i, (a, b) in enumerate(calls)]}
    marks = mark(program, RULES, 256, None)
    queue = enumerate_paths(program, marks, cfg, RULES)
    results = [{"path_id": p["path_id"], "verdict": "no_issue"} for p in queue]
    return queue, measure(program, marks, queue, results, cfg, RULES, set())


def api(ref: str) -> str:
    return ref.split("@")[0]


def test_caller_copies_what_the_reader_returned(cfg):
    queue, _ = run(cfg, ("MAIN", "H"), ("H", "READER"), ("READER", "recv"), ("H", "strcpy"))
    assert [(api(p["source"]), p["names"]) for p in queue] == [("recv", ["READER", "H"])]


def test_arguments_only_when_nothing_else_reaches(cfg):
    assert [api(p["source"]) for p in run(cfg, ("MAIN", "strcpy"))[0]] == ["argv"]
    assert [api(p["source"]) for p in run(cfg, ("MAIN", "recv"), ("MAIN", "strcpy"))[0]] == ["recv"]


def test_inputs_of_one_sink_are_one_entry(cfg):
    queue, cov = run(cfg, ("F", "recv"), ("F", "recv"), ("F", "getenv"), ("F", "strcpy"), ("F", "G"), ("G", "system"))
    assert sorted(api(p["sink"]) for p in queue) == ["strcpy", "system"]
    for p in queue:
        assert api(p["source"]) == "recv" and p["inputs"] == 3
        assert [api(o["source"]) for o in p["other_inputs"]] == ["getenv"]  # the second recv of F adds nothing new
    assert cov["complete"] and cov["paths"]["inputs"] == 6


def test_no_input_is_lost_silently(cfg):
    readers = [f"R{i}" for i in range(MAX_OTHERS + 5)]
    queue, _ = run(cfg, *[(r, "recv") for r in readers], *[(r, "K") for r in readers], ("K", "strcpy"))
    assert len(queue) == 1 and len(queue[0]["other_inputs"]) == MAX_OTHERS and queue[0]["inputs"] == len(readers)


def test_limit_counts_sinks(cfg):
    calls = [("F", "recv")] * 5 + [("F", "strcpy")] * 3
    cfg["enumerate"]["max_paths"] = 3
    assert run(cfg, *calls)[1]["complete"]
    cfg["enumerate"]["max_paths"] = 2
    queue, cov = run(cfg, *calls)
    assert len({p["sink"] for p in queue}) == 2 and cov["sinks"]["missed"] == {"cut": 1}
