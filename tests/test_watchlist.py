"""kb/watchlist.yaml: what a finished run may add for later runs, and that it never changes what the built-in rules find."""
from __future__ import annotations

import copy
from typing import Any

import pytest

from vh import schemas
from vh.graph import explain, runner
from vh.graph.state import Layout
from vh.jsonio import write_json
from vh.kb import records, store, watch
from vh.nodes.enumerate import enumerate_paths
from vh.nodes.mark import load_rules, mark

RULES = load_rules()
ICONV = {"function": "iconv", "arg": 3, "why": "출력 공간을 잘못 세기 쉽다"}


def program(*callees: str) -> dict[str, Any]:
    """One function that calls each of `callees`."""
    return {"functions": [{"id": "x!0x1", "name": "f", "size": 900, "fn_hash": "f", "is_thunk": False}], "pointers": [],
            "callgraph": [{"caller": "x!0x1", "callee": f"{c}@?", "callee_name": c, "site": f"x!0x9{i:04x}", "kind": "external"}
                          for i, c in enumerate(callees)]}


def queue(layout: Layout, cfg: dict[str, Any], *callees: str, facts: Any = None) -> list[dict[str, Any]]:
    p = program(*callees)
    marks = mark(p, RULES, 256, None)
    watch.mark(marks, p["callgraph"], watch.load(layout)[0], facts)
    return enumerate_paths(p, marks, cfg, RULES)


def sinks(q: list[dict[str, Any]]) -> list[str]:
    return [p["sink"].split("@")[0] for p in q]


def propose(layout: Layout, path_id: str = "p0001") -> None:
    store.write_pending(layout, "r1", path_id, {"vendor": None, "platform": None, "cwe": "CWE-122", "sink": "memcpy",
                                                "outcome": "success", "why": "w", "watch": [ICONV]}, "src")


def test_only_an_accepted_lesson_is_saved_and_the_next_run_uses_it(tmp_path, cfg):
    layout, task = Layout(tmp_path), {"run_id": "r1", "path_id": "p0001"}
    before = queue(layout, cfg, "read", "strcpy", "iconv")
    propose(layout)
    store.execute(layout, {"op": "discard_pending", **task})
    assert not watch.path(layout).exists() and queue(layout, cfg, "read", "strcpy", "iconv") == before
    propose(layout)
    store.execute(layout, {"op": "apply_pending", **task})
    got = queue(layout, cfg, "read", "strcpy", "iconv")
    assert sorted(sinks(got)) == ["iconv", "strcpy"]
    new = next(p for p in got if "learned" in p)
    assert (new["sink_cwe"], new["learned"]) == (["CWE-122"], ICONV["why"])


def test_edits_by_hand_stay_and_nothing_is_listed_twice(tmp_path):
    layout = Layout(tmp_path)
    watch.add(layout, {**ICONV, "cwe": "CWE-122"}, "r1/p0001")
    p = watch.path(layout)
    p.write_text(p.read_text() + "# 내 메모\n- {function: my_exec, cwe: CWE-78}\n")
    watch.add(layout, {**ICONV, "cwe": "CWE-121"}, "r2/p0001")
    watch.add(layout, {"function": "dlsym", "arg": None, "why": "w", "cwe": "CWE-114"}, "r2/p0002")
    assert "# 내 메모" in p.read_text()
    assert [(e["function"], e["cwe"]) for e in watch.load(layout)[0]] == [
        ("iconv", "CWE-122"), ("my_exec", "CWE-78"), ("dlsym", "CWE-114")]


def test_learned_paths_do_not_push_others_out(tmp_path, cfg):
    calls = ["recv", *["memcpy"] * 5, *["iconv"] * 4]
    cfg["enumerate"].update(max_paths=3, learned_paths=2)
    plain = [p["sink"] for p in queue(Layout(tmp_path), cfg, *calls)]
    watch.add(Layout(tmp_path), {**ICONV, "cwe": "CWE-122"}, "r1/p0001")
    got = queue(Layout(tmp_path), cfg, *calls)
    assert [p["sink"] for p in got if "learned" not in p] == plain and len(plain) == 3
    assert sinks(got).count("iconv") == 2
    del cfg["enumerate"]["learned_paths"]  # the config of a run made before the setting
    assert [p["sink"] for p in queue(Layout(tmp_path), cfg, *calls)] == plain


def test_constant_argument_is_dropped(tmp_path, cfg):
    watch.add(Layout(tmp_path), {"function": "dlsym", "arg": 1, "why": "w", "cwe": "CWE-114"}, "r1/p0001")
    calls = ("read", "dlsym")
    assert queue(Layout(tmp_path), cfg, *calls, facts=lambda sites: {s: [{}, {"literal": "init"}] for s in sites}) == []
    assert sinks(queue(Layout(tmp_path), cfg, *calls, facts=lambda sites: {s: [{}, {}] for s in sites})) == ["dlsym"]


@pytest.mark.parametrize("text, used, skipped", [
    ("", 0, 0), ("- {function: iconv, cwe: CWE-122}", 1, 0), ("- {function: 'rm -rf', cwe: CWE-78}", 0, 1),
    ("- {function: iconv, cwe: bad}", 0, 1), ("- {function: iconv, cwe: CWE-122, arg: 99}", 0, 1), ("- iconv", 0, 1),
    ("function: iconv", 0, 1), ("- [", 0, 1)])
def test_a_bad_entry_is_reported_and_stops_nothing(tmp_path, text, used, skipped):
    p = watch.path(Layout(tmp_path))
    p.parent.mkdir()
    p.write_text(text)
    good, bad = watch.load(Layout(tmp_path))
    assert (len(good), len(bad)) == (used, skipped)


@pytest.mark.parametrize("grade, want", [("confirmed", ["iconv", "free"]), ("duplicate", ["iconv", "free"]),
                                         ("gate1_rejected", None), ("failed", None)])
def test_recorder_may_choose_only_unlisted_functions_of_a_real_defect(tmp_path, monkeypatch, grade, want):
    layout = Layout(tmp_path)
    write_json(layout.run_dir("r1") / "program.json", program("read", "memcpy", "free", "iconv"))
    hyp = {"cwe": "CWE-122", "defect_site": "x!0x90003", "summary": "s"}
    monkeypatch.setattr(records, "_body", lambda l, r, p, node: {"hypothesis": hyp} if node == "reason" else {})
    task = records.recorder_task(layout, {"run_id": "r1", "target": {}, "current": {
        "path_id": "p0001", "final_grade": grade, "path": {"nodes": ["x!0x1"], "sink": "memcpy@x!0x90001"}}})
    assert task.get("unlisted") == want  # the function at the defect comes first


def test_commit_refuses_a_function_the_code_did_not_offer(tmp_path):
    body = {"record": {"environment": "", "cause": "", "repro_steps": []},
            "kb_proposal": {"vendor": None, "platform": None, "cwe": "CWE-122", "sink": "memcpy", "outcome": "success",
                            "why": "w", "watch": [ICONV]}}
    assert schemas.errors("recorder", body) == []
    check = lambda task: runner._semantic(Layout(tmp_path), {}, "recorder", body, {"task": task})  # noqa: E731
    assert check({"unlisted": ["iconv"]}) == [] and len(check({"unlisted": ["free"]})) == len(check({})) == 1
    bad = copy.deepcopy(body)
    bad["kb_proposal"]["watch"][0]["function"] = "a b"
    assert schemas.errors("recorder", bad)


def test_gate2_shows_what_would_be_watched():
    cur = {"path": {}, "final_grade": "confirmed"}
    text = explain.text("gate2", cur, {"recorder": {"kb_proposal": {"cwe": "CWE-122", "why": "w", "watch": [ICONV]}}})
    assert "`iconv`의 4번째 인자 (CWE-122): " + ICONV["why"] in text
    assert "watchlist" not in explain.text("gate2", cur, {"recorder": {"kb_proposal": {"cwe": "CWE-122", "why": "w"}}})
