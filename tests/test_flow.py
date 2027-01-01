"""Where a finding goes after each verdict (SPEC 7.2): real ones are not thrown away, refuted ones do not get through."""
from __future__ import annotations

import itertools
from typing import Any

import pytest

from vh.graph.edges import EDGES, select
from vh.graph.effects import step

OLD = {"stages": False}  # runs made before the Orchestrator judged every stage: code counts the tries
V, M, U = "verified", "mismatch", "unverifiable"


def state(node: str, **current: Any) -> dict[str, Any]:
    return {"run_id": "r", "node": node, "status": "running", "target": {}, "path_queue": [], "results": [], "history": [],
            "pending": None, "current": {"path_id": "p0001", "attempt": {"check": 0, "emu": 0, "prove": 0}, "feedback": None,
                                         "grade_hint": None, "final_grade": None, "missing_summaries": [], **current}}


def check(*results: str, reproduced: bool | None = None) -> dict[str, Any]:
    return {"claims": [{"id": f"c{i}", "result": r} for i, r in enumerate(results)],
            "all_verified": bool(results) and set(results) == {V},
            **({} if reproduced is None else {"repro": {"reproduced": reproduced}})}


def until_left(node: str, body: dict[str, Any], cfg: dict[str, Any], **current: Any) -> dict[str, Any]:
    """Finish `node` with the same body until the graph stops sending the work back to an agent."""
    s = state(node, **current)
    for _ in range(20):
        s, edge, _tasks = step(s, node, body, cfg)
        if edge.dst not in ("reason", "poc_writer"):
            return s
        s["node"] = node
    raise AssertionError("retries never end")


@pytest.mark.parametrize("body", [check(V, V), check(V, U)], ids=["all_verified", "one_open"])
def test_claims_that_hold_go_on(body, cfg):
    assert until_left("check", body, cfg)["node"] == "emulate"


@pytest.mark.parametrize("body", [check(V, M), check(U), check(V, M, reproduced=False)], ids=["wrong", "none_verified", "not_reproduced"])
def test_claims_that_do_not_hold_end_as_rejected(body, cfg):
    s = until_left("check", body, cfg)
    assert (s["node"], s["current"]["refuted"]) == ("steer", "check")
    s, _, _ = step(s, "steer", {"choice": "go_on"}, cfg)
    assert (s["node"], s["results"][-1]["verdict"], s["results"][-1]["stage"]) == ("enumerate", "rejected", "check")
    cfg["graph"].update(OLD)
    s = until_left("check", body, cfg)
    assert (s["node"], s["results"][-1]["verdict"]) == ("enumerate", "rejected")


@pytest.mark.parametrize("body", [check(M, reproduced=True), check(reproduced=True)], ids=["wrong_claim", "no_claim"])
def test_reproduced_finding_survives_its_claims(body, cfg):
    s = until_left("check", body, cfg)
    assert (s["node"], s["current"]["grade_hint"]) == ("steer", "lowered")


def test_open_claim_lowers_the_grade(cfg):
    grades = []
    for body in (check(V, V), check(V, U)):
        s = until_left("check", body, cfg)
        s, _, _ = step(s, "emulate", {"result": "local_trigger"}, cfg)
        grades.append((s["node"], s["current"]["grade_hint"]))
    assert grades == [("steer", None), ("steer", "lowered")]


@pytest.mark.parametrize("result, reproduced, node", [
    ("local_trigger", False, "steer"), ("not_emulatable", False, "steer"), ("no_trigger", True, "steer"),
    ("no_trigger", False, "enumerate")])
def test_emulation(result, reproduced, node, cfg):
    cfg["graph"].update(OLD)
    s = until_left("emulate", {"result": result}, cfg, reproduced=reproduced)
    assert s["node"] == node
    assert [r["verdict"] for r in s["results"]] == (["rejected"] if node == "enumerate" else [])


@pytest.mark.parametrize("verdict", ["confirmed", "danger_possible", "crash_only", "failed", "launch_error", "not_runnable"])
def test_proof_keeps_its_verdict(verdict, cfg):
    s = state("prove", attempt={"check": 1, "emu": 1, "prove": 0})
    s["history"] = [{"from": "handoff", "path_id": "p0001", "body_ref": "h"}]
    s, _, _ = step(s, "prove", {"verdict": verdict, "conditions": {}}, cfg, body_ref="v")
    if verdict == "confirmed":
        assert s["node"] == "review"
        s, _, _ = step(s, "review", {"holds": "yes", "why": "w", "relies_on": []}, cfg)
    s, _, _ = step(s, "steer", {"choice": "go_on"}, cfg)
    assert (s["node"], s["current"]["final_grade"]) == ("recorder", verdict)
    cfg["graph"].update(OLD)
    s = until_left("prove", {"verdict": verdict, "conditions": {}}, cfg)
    assert (s["node"], s["current"]["final_grade"]) == ("review" if verdict == "confirmed" else "recorder", verdict)


@pytest.mark.parametrize("steer, stages", [(True, True), (True, False), (False, False)])
@pytest.mark.parametrize("kept", [None, {"reproduced": False}, {"reproduced": True}], ids=["first", "asked", "asked_reproduced"])
def test_exactly_one_edge_for_every_verdict(cfg, steer, stages, kept):
    """A gap or an overlap in the table stops a run half way."""
    cfg["graph"].update(steer=steer, stages=stages)
    claims = [c for n in range(3) for c in itertools.combinations_with_replacement((V, M, U), n)]
    bodies = {"check": [check(*c, reproduced=r) for c in claims for r in (None, False, True)],
              "emulate": [{"result": r} for r in ("local_trigger", "no_trigger", "not_emulatable")],
              "prove": [{"verdict": v, **o} for v in ("confirmed", "danger_possible", "crash_only", "failed", "launch_error",
                                                      "not_runnable") for o in ({}, {"other_defect": {"cwe": "CWE-22"}})]}
    failed = {"commit_failed": True}
    bodies["reason"] = [failed, {"verdict": "no_issue"}, {"verdict": "hypothesis"}, {"verdict": "hypothesis", "_vh": {"same_as": "p1"}}]
    bodies["recorder"] = bodies["poc_writer"] = bodies["summarize"] = [failed]
    bodies["review"] = [failed, {"holds": "no", "why": "w", "relies_on": []}]
    for stage, choices in (("hypothesis", ("ask", "fix_repro", "summary")), ("no_issue", ("ask", "summary")), ("proof", ("ask", "redo")),
                           ("notes", ("redo",))):
        for body, refuted, proof in itertools.product([failed, {"choice": "go_on"}, *({"choice": c} for c in choices)],
                                                      (None, "check") if stage == "hypothesis" else (None,), (None, {"verdict": "failed"})):
            s = state("steer", kept=kept, stage=stage, refuted=refuted, proof=proof)
            e = select(s, "steer", body, cfg)
            assert not (refuted and not kept and e.dst == "handoff")  # a refuted hypothesis never reaches the proof
    for body in ({"sinks": {"missed": {"cut": 3}}}, {"sinks": {"missed": {}}}, {}):
        select(state("coverage"), "coverage", body, cfg)
    for node, bs in bodies.items():
        for body, n, rep, other, back in itertools.product(bs, range(1, 6), (False, True), (None, {"cwe": "CWE-22"}), (False, True)):
            s = state(node, attempt=dict.fromkeys(("check", "emu", "prove"), n), reproduced=rep, other_defect=other, kept=kept,
                      **({"proof": {"verdict": "failed"}, "noted": "n", "resummarize": True} if back else {}))
            assert select(s, node, body, cfg).src == node  # raises unless exactly one guard holds


def test_every_node_can_be_left():
    assert {e.dst for e in EDGES} - {"END"} <= {e.src for e in EDGES}
