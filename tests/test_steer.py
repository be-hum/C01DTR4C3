"""The Orchestrator's judgment (SPEC 7.6): the real runner, with stand-ins for the code nodes and every model's answer written here."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vh.graph import report, runner
from vh.graph.state import Layout, load, new_state, set_active
from vh.hooks_policy import decide
from vh.jsonio import read_json, write_json
from vh.nodes import handoff

RID, F, G, H = "r20261227000000-abcdef", "srv!0x1000", "srv!0x2000", "srv!0x3000"
FN = [{"id": f, "name": n, "size": 0x100, "fn_hash": n * 8, "is_thunk": False} for f, n in ((F, "read_req"), (G, "copy"), (H, "log"))]
PATH = {"path_id": "p0001", "nodes": [F, G], "names": ["read_req", "copy"], "fns": [], "fn_hashes": ["read_req" * 8, "copy" * 8],
        "source": "recv@srv!0x1010", "sink": "memcpy@srv!0x2010", "sink_cwe": ["CWE-121"], "score": 0.5}
OTHER = {**PATH, "path_id": "p0002", "sink": "strcpy@srv!0x3010", "nodes": [F, H], "names": ["read_req", "log"]}
CLAIM = {"id": "c1", "type": "path_reachable", "args": {"from": F, "to": G}}
NO_ISSUE = {"verdict": "no_issue", "no_issue_basis": "length checked at srv!0x2004"}
OK = {"claims": [{"id": "c1", "type": "path_reachable", "result": "verified"}], "all_verified": True}
SEEN = {**OK, "repro": {"reproduced": True, "faked": [], "runs": []}}
WRONG = {"claims": [{"id": "c1", "type": "path_reachable", "result": "mismatch"}], "all_verified": False}
GO, ASK = {"choice": "go_on", "why": "근거 충분", "evidence": ["repro"]}, {"choice": "ask", "why": "연결 미확인", "evidence": ["repro"],
                                                                      "question": "does recv reach srv!0x2010?"}


def hyp(name: str) -> dict[str, Any]:
    return {"verdict": "hypothesis", "claims": [CLAIM], "hypothesis": {
        "cwe": "CWE-121", "defect_site": "srv!0x2010", "entry": G, "summary": name, "reach_condition": [], "expected_symptom": "x",
        "input_format": {"channel": "tcp", "entry": G, "fields": [{"name": "a", "offset": 0, "size": 4, "role": "payload"}], "emu_args": []}}}


class Run:
    """`checks`: what the check node finds, one result per call; the last one repeats."""

    def __init__(self, root: Path, cfg: dict[str, Any], checks: list[dict[str, Any]], queue: list[dict[str, Any]]):
        self.layout, self.checks = Layout(root), list(checks)
        d = self.layout.run_dir(RID)
        target = {"input_path": "/t/srv", "arch": "x86_64", "format": "elf", "programs": [
            {"id": "srv", "role": "main", "sha256": "0" * 64, "path": "/t/srv"}]}
        s = {**new_state(RID, target, "x"), "node": "reason", "path_queue": queue, "current": {
            "path_id": "p0001", "path": PATH, "attempt": {"check": 0, "emu": 0, "prove": 0}, "feedback": None,
            "grade_hint": None, "final_grade": None, "missing_summaries": []}}
        for name, body in (("config", cfg), ("state", s), ("state.initial", s), ("marks", {"checks": []}),
                           ("program", {"functions": FN, "callgraph": [{"caller": H, "callee": F, "site": "srv!0x3020", "callee_name": "read_req",
                                                                       "kind": "direct"}]})):
            write_json(d / f"{name}.json", body)
        set_active(self.layout, RID)
        self.nodes = {"check": lambda _: self.checks.pop(0) if len(self.checks) > 1 else self.checks[0],
                      "emulate": lambda _: {"result": "not_emulatable"}, "handoff": handoff.run,
                      "enumerate": lambda ctx: {"next": (ctx.state["path_queue"] or [None])[0], "missing": []}}
        self.at = self.next()

    def next(self) -> dict[str, Any]:
        return runner.next_(self.layout, RID, self.nodes)

    def answer(self, body: dict[str, Any], note: dict[str, Any] | None = None) -> dict[str, Any]:
        node = "steer" if self.at["action"] == "decide" else self.at["agent"]
        write_json(self.layout.abs(self.at["out"]), {"body": body, **({"note": note} if note else {})})
        got = runner.commit(self.layout, RID, node)
        self.at = self.next()
        return got

    @property
    def input(self) -> dict[str, Any]:
        return read_json(self.layout.abs(self.at["in"]))

    @property
    def state(self) -> dict[str, Any]:
        return load(self.layout, RID)

    def handed_on(self) -> str:
        return read_json(self.layout.run_dir(RID) / "p0001/handoff/a1/out.json")["body"]["hypothesis"]["summary"]


@pytest.fixture
def start(tmp_path, cfg, monkeypatch):
    monkeypatch.setattr(handoff.attach, "libraries", lambda *_: [])
    cfg["dup"]["osv"] = False
    return lambda *checks, queue=(): Run(tmp_path, cfg, list(checks), list(queue))


def replays(r: Run) -> bool:
    return runner.replay(r.layout, RID)["ok"]


def test_a_carried_hypothesis_goes_on(start):
    r = start(SEEN)
    r.answer(hyp("first"))
    assert r.at["action"] == "decide" and {e["id"] for e in r.input["task"]["evidence"]} >= {"claim:c1", "repro", "emulation"}
    r.answer(GO)
    assert r.at["agent"] == "dup-checker" and r.handed_on() == "first" and replays(r)


def test_a_question_reaches_reason_and_the_better_answer_goes_on(start):
    r = start(OK, SEEN)
    r.answer(hyp("first"))
    r.answer(ASK)
    assert r.at["agent"] == "reason" and r.input["feedback"] == {"from": "orchestrator", "items": {k: ASK[k] for k in ("question", "why")}}
    r.answer(hyp("second"))
    assert r.input["task"]["asked_before"][0]["question"] == ASK["question"] and r.input["task"]["left"]["ask"] == 1
    r.answer(GO)
    assert r.handed_on() == "second" and replays(r)


def test_a_worse_second_version_does_not_replace_the_first(start):
    r = start(OK, WRONG)  # refuted twice: attempts exhausted
    r.answer(hyp("first"))
    r.answer(ASK)
    r.answer(hyp("second"))
    r.answer(hyp("third"))
    assert r.at["agent"] == "dup-checker" and r.handed_on() == "first" and r.state["current"]["restored"] == "check" and replays(r)


def test_a_reproduced_version_is_not_given_up_for_one_that_was_not(start):
    r = start(SEEN, OK)
    r.answer(hyp("first"))
    r.answer(ASK)
    r.answer(hyp("second"))
    r.answer(GO)
    assert r.handed_on() == "first" and r.state["current"]["reproduced"] and replays(r)


@pytest.mark.parametrize("check, node, verdicts", [(SEEN, "dup_checker", []), (OK, "END", ["withdrawn"])], ids=["reproduced", "not"])
def test_a_withdrawal(start, check, node, verdicts):
    r = start(check)
    r.nodes["coverage"] = lambda _: {}
    r.answer(hyp("first"))
    r.answer(ASK)
    r.answer(NO_ISSUE)
    assert r.at["action"] == "decide" and r.input["task"]["earlier_version"]["hypothesis"]["summary"] == "first"
    r.answer({**GO, "evidence": ["basis"]})
    s = r.state
    assert (s["node"], [x["verdict"] for x in s["results"]]) == (node, verdicts) and replays(r)
    if verdicts:  # it stays visible, with what was claimed and why it was taken back
        text = report.text(r.layout, s)
        assert "first" in text and NO_ISSUE["no_issue_basis"] in text
        rec = next((r.layout.kb / "records").rglob("*.json"))
        assert read_json(rec)["cwe"] == "CWE-121"


def test_no_issue_is_judged_and_a_named_defect_gets_its_own_path(start):
    r = start(OK, queue=[{**OTHER, "sink": "strcpy@srv!0x9999"}])
    r.answer(NO_ISSUE, {"reasoning": "", "rejected": [], "open_questions": ["log at srv!0x3010 looks unbounded"]})
    ev = {e["id"]: e["says"] for e in r.input["task"]["evidence"]}
    assert ev["basis"] == NO_ISSUE["no_issue_basis"] and "srv!0x3010" in ev["open:1"]
    r.answer({**GO, "evidence": ["open:1"], "follow_up": [{"site": "srv!0x3010", "what": "unbounded copy"}]})
    s = r.state
    assert s["results"][0]["verdict"] == "no_issue" and s["current"]["path_id"] == "p0003" and [p["path_id"] for p in s["path_queue"]] == ["p0002"]
    path = r.input["task"]["path"]
    assert path["focus"] == {"from_path": "p0001", "site": "srv!0x3010", "what": "unbounded copy"} and path["nodes"] == [F, G, H]
    assert any("srv!0x3010" in str(n["note"]) for n in r.input["prior_notes"])
    r.answer(NO_ISSUE)
    assert r.input["task"]["left"]["follow_up"] == 0 and replays(r)  # so that a run always ends


def test_a_follow_up_that_waits_in_the_queue_is_moved_not_doubled(start):
    r = start(OK, queue=[{**OTHER, "path_id": "p0004", "sink": "x@srv!0x1"}, OTHER])
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"], "follow_up": [{"site": "srv!0x3010", "what": "w"}]})
    assert r.state["current"]["path_id"] == "p0002" and [p["path_id"] for p in r.state["path_queue"]] == ["p0004"] and replays(r)


@pytest.mark.parametrize("bad, says", [
    ({**GO, "evidence": ["claim:c9"]}, "claim:c9"), ({**GO, "choice": "drop"}, "drop"), ({**GO, "question": "?"}, ""),
    ({k: v for k, v in ASK.items() if k != "question"}, "question"),
    ({**GO, "follow_up": [{"site": "srv!0x9000", "what": "w"}]}, "no known function"),
    ({**GO, "follow_up": [{"site": "srv!0x2010", "what": "w"}]}, "this path itself"),
    ({**GO, "follow_up": [{"site": f"srv!0x300{i}", "what": "w"} for i in range(4)]}, "3 left")])
def test_an_invalid_answer_is_refused_and_never_costs_the_hypothesis(start, bad, says):
    r = start(OK)
    r.answer(hyp("first"))
    got = r.answer(bad)
    assert not got["ok"] and says in " ".join(got["errors"]) and r.at["action"] == "decide" and r.input["retry_errors"]
    r.answer(bad)
    assert r.answer(bad)["gave_up"] and r.handed_on() == "first" and replays(r)


def test_questions_run_out(start, cfg):
    r = start(OK)
    for i in range(cfg["graph"]["N_ASK"]):
        r.answer(hyp(str(i)))
        assert r.answer(ASK)["ok"]
    r.answer(hyp("last"))
    assert "no question is left" in r.answer(ASK)["errors"][0]


def test_unopened_functions_are_named_when_the_questions_were_logged(start):
    r = start(OK)
    log = r.layout.run_dir(RID) / "p0001/reason/a1/ghidra_log.jsonl"
    log.write_text("\n".join(json.dumps(x) for x in (
        {"tool": "decompile", "args": {"fn": F}, "ok": True}, {"tool": "decompile", "args": {"fn": H}, "ok": False},
        {"tool": "xrefs", "args": {"addr": G}, "ok": True})) + "\n")
    r.answer(hyp("first"))
    assert r.input["task"]["not_opened"] == {"path": [f"{G} copy"], "other_inputs": [], "callers": [f"{H} log"]}


def test_nothing_is_claimed_about_unopened_functions_without_a_log(start):
    r = start(OK)
    r.answer(hyp("first"))
    assert "not_opened" not in r.input["task"] and "not recorded" in str(r.input["task"]["evidence"])


def test_gate1_shows_the_judgment(start):
    r = start(SEEN)
    r.answer(hyp("first"))
    r.answer(ASK)
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"]})
    text = runner._review_text(r.layout, r.state, "gate1")
    assert ASK["question"] in text and "재현된 가설로 진행" in text and NO_ISSUE["no_issue_basis"] in text


def test_the_window_may_write_only_the_answer_that_is_waited_for(start):
    r = start(OK)

    def refused(path: str, **who: str) -> str | None:
        return decide(r.layout, {"tool_name": "Write", "tool_input": {"file_path": str(r.layout.root / path)}, "cwd": str(r.layout.root), **who})

    assert refused(r.at["out"])  # reason's own output is not the window's to write
    r.answer(hyp("first"))
    assert refused(r.at["out"]) is None
    for path in (r.at["in"], f"runs/{RID}/state.json", f"runs/{RID}/p0001/gate1/a1/decision.json", "AGENTS.md"):
        assert refused(path)
    assert refused(r.at["out"], agent_type="reason")


def test_a_run_made_before_the_judgment_existed_goes_on_without_it(start, cfg):
    del cfg["graph"]["steer"]
    r = start(OK)
    r.answer(hyp("first"))
    assert r.at["agent"] == "dup-checker" and replays(r)
