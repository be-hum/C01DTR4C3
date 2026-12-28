"""Claims that wait for a human while the run goes on (SPEC 7.7), and the limit for paths the Orchestrator adds."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from test_steer import (  # noqa: F401
    GO,
    NO_ISSUE,
    OTHER,
    POC,
    RID,
    SAYS,
    SEEN,
    UNKNOWN,
    Run,
    hyp,
    proof,
    replays,
    start,
)

from infra import front
from vh.graph import report, runner
from vh.graph.effects import _take_turns
from vh.graph.gates import Refused, _parse, answer
from vh.jsonio import read_json, write_json, write_text

THIRD = {**OTHER, "path_id": "p0003", "sink": "strcpy@srv!0x3020"}


def at_site(name: str, site: str) -> dict:
    h = hyp(name)
    h["hypothesis"]["defect_site"] = site
    return h


def to_gate1(r: Run, name: str = "first", site: str = "srv!0x2010") -> None:
    r.answer(at_site(name, site))
    r.answer(GO)
    r.answer(UNKNOWN)


def to_gate2(r: Run) -> None:
    """From poc_writer."""
    r.answer(POC)
    r.answer({**GO, "evidence": ["verdict"]})
    r.record()
    r.answer({**GO, "evidence": ["grade"]})


def aside(r: Run) -> list[tuple[str, str]]:
    return [(w["current"]["path_id"], w["gate"]) for w in r.state.get("waiting") or []]


def test_the_run_goes_on_and_takes_an_answer_up_between_two_paths(start):  # noqa: F811
    r = start(SEEN, queue=[OTHER, THIRD], proofs=(proof("confirmed"),))
    to_gate1(r)
    assert r.at["agent"] == "reason" and r.state["current"]["path_id"] == "p0002" and "p0001" in r.at["notice"]
    assert aside(r) == [("p0001", "gate1")] and "notice" not in r.next()  # said once
    assert "gate1 of p0001" in answer(r.layout, "accept")  # typed while another path is looked at
    assert r.next()["agent"] == "reason" and r.state["current"]["path_id"] == "p0002"  # which is finished first
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"]})
    assert r.at["agent"] == "poc-writer" and r.state["current"]["path_id"] == "p0001" and aside(r) == []  # before the next new one
    to_gate2(r)
    assert r.at["agent"] == "reason" and r.state["current"]["path_id"] == "p0003" and aside(r) == [("p0001", "gate2")]
    assert "`confirmed`" in r.at["notice"] and replays(r)


def test_the_run_stops_when_only_waiting_claims_are_left_and_ends_after_all_answers(start, capsys):  # noqa: F811
    r = start(SEEN, queue=[OTHER], proofs=(proof("confirmed"),))
    to_gate1(r)
    r.answer(at_site("second", "srv!0x3010"))
    r.answer({**GO, "attacker": {**SAYS, "gains": "stop"}})
    r.answer(UNKNOWN)
    runner.next_(r.layout, RID, r.nodes, seen=False)  # what a closed window was told does not count
    r.at = r.next()
    assert r.at["action"] == "await_gate" and [w["path_id"] for w in r.at["waiting"]] == ["p0001", "p0002"]
    assert "first" in r.at["explain"] and "second" in r.at["explain"] and r.state["status"] == "awaiting_gate"
    again = r.next()["explain"]
    assert "first" in again and "second" not in again and "p0002" in again  # explained once, then listed
    runner.next_(r.layout, RID, r.nodes, seen=False)  # a new window opens
    assert "second" in r.next()["explain"]
    assert len(read_json(r.layout.state_file(RID))["results"]) == 0 and replays(r)

    assert front.status(r.layout, None) == 0
    assert "p0002 gate1 CWE-121 srv!0x3010" in capsys.readouterr().out
    spec = importlib.util.spec_from_file_location("statusline", Path(front.ROOT) / ".claude" / "statusline.py")
    bar = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bar)
    assert "p0001, p0002: type accept" in bar.run_line(r.layout.root) and "답을 기다리는 후보 2개" in report.text(r.layout, r.state)

    with pytest.raises(Refused, match="name the path"):
        answer(r.layout, "accept")
    with pytest.raises(Refused, match="p0009 is not waiting"):
        answer(r.layout, "accept p0001 p0009")
    assert not list(r.layout.run_dir(RID).glob("*/gate1/*/decision.json"))  # nothing was recorded by either
    done = answer(r.layout, "accept p0001\nreject p0002 too far from real use")
    assert "approve for gate1 of p0001, reject for gate1 of p0002" in done
    assert read_json(next(r.layout.run_dir(RID).glob("p0002/gate1/*/decision.json")))["note"] == "too far from real use"
    r.at = r.next()
    to_gate2(r)
    r.record()  # the rejected one
    r.answer({**GO, "evidence": ["grade"]})
    assert r.at["action"] == "await_gate" and aside(r) == [("p0001", "gate2"), ("p0002", "gate2")]
    answer(r.layout, "accept p0001, p0002")
    assert r.next()["action"] == "end" and replays(r)
    assert [(x["path_id"], x["verdict"]) for x in r.state["results"]] == [("p0001", "confirmed"), ("p0002", "gate1_rejected")]


def test_an_answer_to_a_changed_review_does_not_count(start):  # noqa: F811
    r = start(SEEN)
    to_gate1(r)
    f = r.layout.abs(r.at["review"])
    shown = f.read_text(encoding="utf-8")
    answer(r.layout, "accept")
    write_text(f, shown + "\nchanged")
    at = r.next()
    assert at["action"] == "await_gate" and "decide again" in at["problem"] and "first" in at["explain"]
    assert f.read_text(encoding="utf-8") == shown and aside(r) == [("p0001", "gate1")]
    r.approve()
    assert r.at["agent"] == "poc-writer" and replays(r)


def test_a_defect_that_waits_is_not_handed_in_again(start):  # noqa: F811
    r = start(SEEN, queue=[OTHER])
    to_gate1(r)
    assert r.input["task"]["found_in_this_run"][0]["verdict"] == "waits for a human at gate1"
    r.answer(hyp("the same again"))
    assert r.state["results"][0]["verdict"] == "same_defect" and r.at["action"] == "await_gate"


def test_a_run_made_before_claims_could_wait_stops_at_each_gate(start, cfg):  # noqa: F811
    del cfg["graph"]["defer_gates"]
    r = start(SEEN, queue=[OTHER], proofs=(proof("confirmed"),))
    to_gate1(r)
    assert r.at["action"] == "await_gate" and r.state["node"] == "gate1" and aside(r) == []
    r.approve()
    assert r.at["agent"] == "poc-writer" and replays(r)


@pytest.mark.parametrize("text, want", [
    ("accept", [("approve", [], None)]), ("승인: 좋음", [("approve", [], "좋음")]),
    ("accept p0001 p0002", [("approve", ["p0001", "p0002"], None)]), ("reject P0003, p0004: 이유", [("reject", ["p0003", "p0004"], "이유")]),
    ("accept p0001\n\n거절 p0002 이유", [("approve", ["p0001"], None), ("reject", ["p0002"], "이유")]),
    ("accept p0001입니다", [("approve", ["p0001입니다"], None)]),  # refused later: no such path
    ("accept p0001\nand go on", None), ("please accept p0001", None), ("<task-notification>accept</task-notification>", None), ("", None)])
def test_only_decisions_count(text, want):
    assert _parse(text) == want


def test_added_paths_take_turns_with_the_ranked_ones():
    q = [{"path_id": f"r{i}"} for i in range(4)]
    new = [{"path_id": i, "focus": {"site": i}} for i in ("a", "b")]
    got = _take_turns(new, q)
    assert [p["path_id"] for p in got] == ["a", "r0", "b", "r1", "r2", "r3"]
    assert [p["path_id"] for p in _take_turns([{"path_id": "c", "focus": {"site": "c"}}], got[1:])] == ["b", "r0", "c", "r1", "r2", "r3"]


def test_places_beyond_the_limit_of_the_run_come_back_at_the_end(start, cfg):  # noqa: F811
    cfg["graph"].update(N_FOLLOW_UP=2, EXTRA_SHARE=0.01)
    r = start(SEEN, queue=[OTHER])
    d = r.layout.run_dir(RID)
    write_json(d / "marks.json", {"checks": [], "sources": [], "sinks": []})
    write_json(d / "coverage.json", {"sinks": {"missed": {}}, "functions": {}, "paths": {}, "sources": 1, "indirect_calls": 0, "reasons": {},
                                     "missed_sinks": []})
    basis = {**GO, "evidence": ["basis"]}
    r.answer(NO_ISSUE)
    r.answer({**basis, "follow_up": [{"site": "srv!0x3040", "what": "one"}]})
    r.answer(NO_ISSUE)
    r.answer(basis)
    assert r.state["current"]["path_id"] == "p0002"
    r.answer(NO_ISSUE)
    assert r.input["task"]["left"] == {"follow_up": 2, "follow_up_in_run": 1, "returns": 4}
    r.answer({**basis, "follow_up": [{"site": "srv!0x3050", "what": "two"}, {"site": "srv!0x3060", "what": "three"}]})
    assert [u["site"] for u in r.state["unopened"]] == ["srv!0x3060"] and "srv!0x3060" in report.text(r.layout, r.state)
    r.answer(NO_ISSUE)
    r.answer(basis)
    assert r.at["then"].startswith("vh commit survey") and r.input["task"]["named_earlier"][0]["what"] == "three"
    r.answer({"why": "w", "evidence": ["left_out:named"], "follow_up": [{"site": "srv!0x3060", "what": "three"}]})
    assert r.input["task"]["path"]["focus"]["from_path"] == "p0002" and r.state["unopened"] == []
    r.answer(NO_ISSUE)
    r.answer(basis)
    assert r.state["status"] == "done" and replays(r)
