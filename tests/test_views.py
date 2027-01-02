"""Viewpoints besides the dangerous call (vh/nodes/views.py): what they find, and that they take nobody's place."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from conftest import Analysed

from vh.ghidra.loop_writes import loops
from vh.nodes import bundles, views
from vh.nodes.coverage import measure
from vh.nodes.enumerate import enumerate_paths
from vh.nodes.mark import load_rules

RULES = load_rules()


def world(loops_in: int = 0) -> tuple[dict[str, Any], dict[str, Any]]:
    """f0 reads input, copies three times and calls `loops_in` functions that write in a loop."""
    fns = [f"x!0x{i + 1:x}" for i in range(loops_in + 1)]
    ext = [{"caller": fns[0], "callee": f"{c}@?", "callee_name": c, "site": f"x!0x90{i:02x}", "kind": "external"}
           for i, c in enumerate(["recv", *["memcpy"] * 3])]
    program = {"functions": [{"id": f, "name": f, "size": 900, "fn_hash": f, "is_thunk": False} for f in fns], "pointers": [],
               "callgraph": ext + [{"caller": fns[0], "callee": f, "callee_name": f, "site": f"x!0x80{i:02x}", "kind": "direct"}
                                   for i, f in enumerate(fns[1:])]}
    marks = {"sources": [{"fn": fns[0], "site": "x!0x9000", "rule": "recv", "kind": "network", "via": "import"}], "checks": [],
             "sinks": [{"fn": fns[0], "site": e["site"], "rule": "memcpy", "cwe": ["CWE-121"], "risk": 0.8, "via": "import"}
                       for e in ext[1:]]}
    return program, marks


def write(at: str, limit: str = "none", value: str = "data") -> dict[str, Any]:
    return {"at": at, "limit": limit, "value": value, "to": "param"}


def one_write_each(name: str, fns: list[str]) -> dict[str, Any]:
    """Answers for the service: every function after the first writes in a loop."""
    return {f: [write(f + "f")] for f in fns[1:]}


def test_other_viewpoints_do_not_change_the_queue_of_calls(cfg):
    program, marks = world(5)
    cfg["enumerate"].update(max_paths=2, views={"write": 0})
    plain = enumerate_paths(program, marks, cfg, RULES)
    cfg["enumerate"]["views"] = {"write": 3}
    marks["sinks"] += views.find(cfg, program, marks, one_write_each)
    got = enumerate_paths(program, marks, cfg, RULES)
    strip = [{k: v for k, v in p.items() if k != "path_id"} for p in got if "view" not in p]
    assert strip == [{k: v for k, v in p.items() if k != "path_id"} for p in plain] and len(plain) == 2
    assert sum(p.get("view") == "write" for p in got) == 3
    assert len({p["path_id"] for p in got}) == 5
    for off in ({"views": {}}, {"views": {"write": 0}}):
        assert enumerate_paths(program, marks, {**cfg, "enumerate": {**cfg["enumerate"], **off}}, RULES) == plain
    del cfg["enumerate"]["views"]  # the config of a run made before the setting
    assert enumerate_paths(program, marks, cfg, RULES) == plain


def test_one_entry_per_function_led_by_its_most_open_write(cfg):
    program, marks = world(2)
    cfg["enumerate"]["views"]["shapes"] = 0
    marks["open_reads"] = [{"fn": "x!0x2", "site": "x!0x20", "rule": "read", "callee": "read@?"}]
    found = views.find(cfg, program, marks, lambda name, fns: {
        "x!0x2": [write("x!0x21", "const"), write("x!0x22", "value"), write("x!0x23")], "x!0x3": [write("x!0x31", "const")]})
    assert [(s["fn"], s["site"], s["view"], [w["at"] for w in s["spots"]]) for s in found] == [
        ("x!0x2", "x!0x23", "write", ["x!0x23", "x!0x20", "x!0x22"])]
    cfg["enumerate"]["views"]["write"] = 0
    assert views.find(cfg, program, marks, lambda name, fns: pytest.fail("asked although it is off")) == []


def test_only_sink_also_finds_a_place_of_another_viewpoint(cfg):
    program, marks = world(2)
    cfg["enumerate"]["views"]["shapes"] = 0
    marks["sinks"] += views.find(cfg, program, marks, one_write_each)
    cfg["enumerate"]["only_sink"] = "x!0x3f"
    assert [p["sink"] for p in enumerate_paths(program, marks, cfg, RULES)] == ["loop_write@x!0x3f"]
    cfg["enumerate"]["only_sink"] = "x!0x77"
    with pytest.raises(ValueError, match="no path ends"):
        enumerate_paths(program, marks, cfg, RULES)


def test_coverage_counts_a_viewpoint_by_itself(cfg):
    program, marks = world(3)
    cfg["enumerate"]["views"]["shapes"] = 0
    calls = measure(program, marks, enumerate_paths(program, marks, cfg, RULES), [], cfg, RULES, set())
    marks["sinks"] += views.find(cfg, program, marks, one_write_each)
    cfg["enumerate"]["views"]["write"] = 2
    queue = enumerate_paths(program, marks, cfg, RULES)
    done = [{"path_id": p["path_id"], "verdict": "no_issue"} for p in queue]
    cov = measure(program, marks, queue, done, cfg, RULES, set())
    assert "views" not in calls and cov["sinks"]["total"] == calls["sinks"]["total"]
    assert cov["views"] == {"write": {"total": 3, "queued": 2, "examined": 2}}
    assert not cov["missed_sinks"] and not cov["complete"]  # one place got no turn


def test_reason_gets_the_question_of_the_viewpoint(tmp_path, cfg, monkeypatch):
    monkeypatch.setattr(bundles.select, "related", lambda *_: [])
    monkeypatch.setattr(bundles, "found_here", lambda *_: [])
    ask = lambda path: bundles._task(tmp_path, {"current": {"path": path}, "target": {}}, "reason", cfg, Path("o"))  # noqa: E731
    assert ask({"view": "write"})["question"] == views.QUESTION["write"]
    assert "question" not in ask({})


def test_loops_come_innermost_first():
    #      0 -> 1 -> 2 -> 2, 2 -> 3 -> 1, 3 -> 4
    assert loops({0: [1], 1: [2], 2: [2, 3], 3: [1, 4], 4: []}) == [{2}, {1, 2, 3}]
    assert loops({0: [1], 1: []}) == []


@pytest.mark.ghidra
@pytest.mark.parametrize("analysed", ["loop_writes"], indirect=True)
def test_shapes_in_a_real_binary(analysed: Analysed):
    marks = analysed.marks
    found = views.find(analysed.cfg, analysed.program, marks, analysed.op)
    names = {i: n for n, i in analysed.fns.items()}
    got = {names[s["fn"]]: (s["rule"], s["spots"][0]["limit"]) for s in found}
    assert got == {"until_nul": ("loop_write", "none"), "by_length": ("loop_write", "none"),
                   "counted": ("loop_write", "value"), "count_down": ("loop_write", "value"), "body": ("read", "value")}
    queue = enumerate_paths(analysed.program, {**marks, "sinks": marks["sinks"] + found}, analysed.cfg, RULES)
    assert {p["names"][-1] for p in queue if p.get("view") == "write"} == set(got)


def calls(*names: str) -> dict[str, Any]:
    """One function that calls these."""
    return {"functions": [{"id": "x!0x1", "is_thunk": False}],
            "callgraph": [{"caller": "x!0x1", "callee": f"{n}@?", "callee_name": n, "site": f"x!0x10{i}", "kind": "external"}
                          for i, n in enumerate(names)]}


@pytest.mark.parametrize("names, risk", [
    (("lstat", "open"), 0.7), (("__lxstat64", "__open64_2"), 0.7), (("open", "chmod"), 0.5),
    (("open",), None), (("lstat", "stat"), None), (("memcpy", "read"), None)])
def test_names_used_twice(names, risk):
    found = views.find_names(calls(*names), {}, None)
    assert [s["risk"] for s in found] == ([risk] if risk else [])
    if found:  # led by a use, not by the check
        assert found[0]["rule"] in views.USES and len(found[0]["spots"]) == len(names)


def test_rights_and_queries():
    program = calls("setresuid", "sqlite3_prepare_v2", "memcpy", "chmod")
    assert [[w["kind"] for w in s["spots"]] for s in views.FIND["rights"](program, {}, None)] == [["setresuid", "chmod"]]
    assert [s["rule"] for s in views.FIND["queries"](program, {}, None)] == ["sqlite3_prepare_v2"]


def test_every_viewpoint_has_its_parts(cfg):
    from vh.graph.report import VIEWS
    assert set(cfg["enumerate"]["views"]) == set(views.FIND) == set(views.QUESTION) == set(VIEWS)


@pytest.mark.ghidra
@pytest.mark.parametrize("analysed", ["shapes"], indirect=True)
def test_data_flow_of_known_vulnerabilities(analysed: Analysed):
    names = {i: n for n, i in analysed.fns.items()}
    got = {(names[s["fn"]], w["kind"]): w.get("checked") for s in views.find_shapes(analysed.program, analysed.marks, analysed.op)
           for w in s["spots"]}
    # their look-alikes are absent: copy_sized, one_more, echo_string, drop_clear, destroy, greet_fixed
    assert got == {("copy_wanted", "other_length"): False, ("copy_wrong_check", "other_length"): False, ("table", "size_math"): None,
                   ("echo", "send_length"): False, ("drop", "free_kept"): None, ("greet", "built_format"): None}


def test_shapes_add_only_calls_without_a_path(cfg):
    program, marks = world(1)
    cfg["enumerate"].update(max_paths=2, views={"shapes": 0})
    plain = enumerate_paths(program, marks, cfg, RULES)
    sites = [s["site"] for s in marks["sinks"]]  # all three copies have the shape; one has no place among the ranked
    marks["sinks"].append({**views.lead_shape("x!0x1", [{"at": s, "kind": "other_length"} for s in sites]), "view": "shapes"})
    cfg["enumerate"]["views"] = {"shapes": 5}
    got = enumerate_paths(program, marks, cfg, RULES)
    added = [p for p in got if p.get("view") == "shapes"]
    assert [p["sink"] for p in got if "view" not in p] == [p["sink"] for p in plain]
    assert [[w["at"] for w in p["spots"]] for p in added] == [[s for s in sites if not any(p["sink"].endswith(s) for p in plain)]]


@pytest.mark.parametrize("raw, plain, at", [("printf", "printf", 0), ("__printf_chk", "printf", 1), ("__vsnprintf_chk", "vsnprintf", 4),
                                            ("__sprintf_chk", "sprintf", 3), ("syslog", "syslog", 1)])
def test_where_the_format_is(raw, plain, at):
    from vh.ghidra.behaviours import format_at
    assert format_at(raw, plain) == at


def test_names_count_inside_a_statically_linked_program():
    from vh.nodes.mark import library_calls, mark
    fns = [{"id": f"x!0x{i}", "name": n, "size": 900, "fn_hash": n, "is_thunk": False}
           for i, n in enumerate(("handle", "recv", "strcpy", "__libc_start_main"), 1)]
    edges = [{"caller": "x!0x1", "callee": f"x!0x{i}", "callee_name": n, "site": f"x!0x9{i}", "kind": "direct"}
             for i, n in ((2, "recv"), (3, "strcpy"))]
    sinks = lambda fns: mark(library_calls({"functions": fns, "callgraph": edges}, RULES), RULES, 256, None)["sinks"]  # noqa: E731
    assert [s["rule"] for s in sinks(fns)] == ["strcpy"]
    assert sinks(fns[:3]) == []  # no C library inside: the program's own function of that name
