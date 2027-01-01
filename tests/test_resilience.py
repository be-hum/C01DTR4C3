"""A failure that says nothing about a path must not spend it: agents that never answer, code nodes that raise, `retry`.
Also which past records reach the hypothesis stage."""
from __future__ import annotations

import pytest
from test_steer import GO, OK, OTHER, PATH, RID, Run, hyp, replays, start  # noqa: F401

from vh.graph import runner
from vh.jsonio import write_json
from vh.kb import select


def silent(r: Run) -> dict:
    """The agent is called and writes nothing, until vh gives up on the call."""
    node = r.at["agent"]
    while True:
        got = runner.commit(r.layout, RID, node)
        if "retry" not in got:
            r.at = r.next()
            return got


def test_an_agent_that_never_answers_stops_the_run_and_keeps_the_path(start):
    r = start(OK, queue=[OTHER])
    got = silent(r)
    assert got["stopped"] and r.at["action"] == "error" and "no answer" in r.at["error"]
    assert r.state["current"]["path_id"] == "p0001" and not r.state["results"]
    r.at = r.next()  # the next `vh next` asks the same agent again
    assert r.at["agent"] == "reason" and r.answer(hyp("first"))["ok"] and not r.state["stalls"]


def test_the_second_silence_ends_the_path_and_retry_queues_it_again(start):
    r = start(OK, queue=[OTHER])
    write_json(r.layout.run_dir(RID) / "paths.json", [PATH | {"path_id": "p0001"}, OTHER])
    silent(r)
    r.at = r.next()
    assert not silent(r).get("stopped")
    assert [(x["path_id"], x["verdict"]) for x in r.state["results"]] == [("p0001", "error")]
    got = runner.retry(r.layout, RID)
    assert got["was"] == ["p0001"] and got["queued"] == ["p0003"] and not r.state["results"]
    assert [p["path_id"] for p in r.state["path_queue"]] == ["p0003"] and replays(r)
    assert runner.retry(r.layout, RID)["queued"] == []


def broken(_):
    raise TimeoutError("decompile")


def test_a_code_node_that_raises_stops_once_then_the_run_goes_on(start):
    r = start(OK, queue=[OTHER])
    r.nodes["check"] = broken
    r.answer(hyp("first"))
    assert r.at["action"] == "error" and r.state["node"] == "check" and not r.state["results"]
    r.at = r.next()
    assert [(x["path_id"], x["verdict"]) for x in r.state["results"]] == [("p0001", "error")]
    assert r.state["current"]["path_id"] == "p0002" and replays(r)


def test_a_code_node_that_works_the_next_time_costs_nothing(start):
    r = start(OK)
    good = r.nodes["check"]
    r.nodes["check"] = broken
    r.answer(hyp("first"))
    r.nodes["check"] = good
    r.at = r.next()
    assert r.at["action"] == "decide" and not r.state["stalls"] and r.answer(GO)["ok"]


@pytest.mark.parametrize("rec, found", [
    ({"fn_hashes": ["h1"]}, True), ({"product": "acme"}, True), ({"run_id": "now"}, True),
    ({"product": "other"}, False), ({}, False)])
def test_records_of_other_programs_do_not_reach_a_path(tmp_path, rec, found):
    layout = select.Layout(tmp_path)
    write_json(layout.kb / "records" / "v" / "p" / "x.json",
               {"run_id": "earlier", "path_id": "p0009", "verdict": "rejected", "stage": "check", "sink": "strcpy",
                "fn_hashes": [], "why": "w", **rec})
    state = {"run_id": "now", "target": {"product": "acme"},
             "current": {"path_id": "p0001", "path": {"sink": "strcpy@a!0x1", "fn_hashes": ["h1"], "sink_cwe": []}}}
    assert bool(select.related(layout, state)) is found
