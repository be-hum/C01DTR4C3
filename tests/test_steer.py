"""The Orchestrator's judgment (SPEC 7.6): the real runner, with stand-ins for the code nodes and every model's answer written here."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vh.graph.effects import step
from vh.graph import report, runner
from vh.graph.gates import answer
from vh.graph import gain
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
UNRUN = {**OK, "repro": {"reproduced": False, "why": "the trigger run never started the target", "faked": [], "runs": [
    {"run": "trigger", "exit": 127, "events": [], "target_started": False, "output_tail": "libx.so: cannot open shared object file"}]}}
SAYS = {"gains": "code", "what": "원격 사용자가 서버의 권한으로 명령을 실행", "needs": "usual", "conditions": "기본 설정", "firm": "inferred",
        "reached": "크래시", "stop": {"by": "obstacle", "what": "스택 보호값"}}  # what the attacker ends up with
GO = {"finding": "fulfilled", "choice": "go_on", "why": "근거 충분", "evidence": ["repro"], "attacker": SAYS}
SHORT = {"finding": "incomplete", "cause": "수신 데이터가 이어지는지 모름"}  # a stage that did not do what it is for
ASK = {**SHORT, "choice": "ask", "why": "연결 미확인", "evidence": ["repro"], "question": "does recv reach srv!0x2010?", "attacker": SAYS}
OVER = {"finding": "wrong", "cause": "주장이 바이너리와 다름", "choice": "go_on", "why": "더 볼 것이 없음", "evidence": ["claim:c1"], "attacker": SAYS}
UNKNOWN = {"status": "unverifiable", "evidence": [], "queries": []}  # the web search found nothing
POC = {"marker_type": "pc_control", "proves": "hypothesis", "explanation": "x",
       "trigger": {"channel": "tcp", "lang": "python", "code": "import os\nos.environ['SNITCH_PC']\n"},
       "benign": {"channel": "tcp", "lang": "python", "code": "pass\n"},
       "launch": {"argv": ["/target/srv"], "env": {}, "port": 8080, "ready": "port", "why": "x"}}


def proof(verdict: str, **run: Any) -> dict[str, Any]:
    runs = [{"run": 1, "kind": "trigger", "nonce": "n", "signal": None, **run}]
    return {"verdict": verdict, "conditions": {}, "runs": runs, "summary": {"verdict": verdict, "runs": runs}}


def hyp(name: str) -> dict[str, Any]:
    return {"verdict": "hypothesis", "claims": [CLAIM], "hypothesis": {
        "cwe": "CWE-121", "defect_site": "srv!0x2010", "entry": G, "summary": name, "reach_condition": [], "expected_symptom": "x",
        "input_format": {"channel": "tcp", "entry": G, "fields": [{"name": "a", "offset": 0, "size": 4, "role": "payload"}], "emu_args": []}}}


REVIEW = {"holds": "yes", "why": "w", "relies_on": []}


class Run:
    """`checks`: what the check node finds, one result per call; the last one repeats."""

    reviews = True  # the review of a confirmed proof is answered by itself

    def __init__(self, root: Path, cfg: dict[str, Any], checks: list[dict[str, Any]], queue: list[dict[str, Any]],
                 proofs: tuple[dict[str, Any], ...] = ()):
        self.proofs = list(proofs)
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
                      "emulate": lambda _: {"result": "not_emulatable"}, "handoff": handoff.run, "prove": lambda _: self.proofs.pop(0),
                      "coverage": lambda _: {"sinks": {"missed": {}}},
                      "enumerate": lambda ctx: {"next": (ctx.state["path_queue"] or [None])[0], "missing": []}}
        self.at = self.next()

    def next(self) -> dict[str, Any]:
        return runner.next_(self.layout, RID, self.nodes)

    def answer(self, body: dict[str, Any], note: dict[str, Any] | None = None) -> dict[str, Any]:
        node = self.at["then"].split()[2] if self.at["action"] == "decide" else self.at["agent"]
        write_json(self.layout.abs(self.at["out"]), {"body": body, **({"note": note} if note else {})})
        got = runner.commit(self.layout, RID, node)
        self.at = self.next()
        if self.reviews and self.at.get("agent") == "review":
            self.answer(REVIEW)
        return got

    def approve(self) -> None:
        """What the human types, whether the run has stopped or goes on with another path."""
        assert answer(self.layout, "accept") is not None
        self.at = self.next()

    def to_poc(self) -> None:
        """From the web search over gate 1 to poc_writer."""
        self.answer(UNKNOWN)
        self.approve()

    def record(self) -> None:
        key = self.input["task"]["kb_key"]
        self.answer({"record": {"environment": "e", "cause": "c", "repro_steps": []}, "kb_proposal": {**key, "why": "lesson"}})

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
    monkeypatch.setattr(runner.dup_rules, "errors", lambda *_: [])
    monkeypatch.setattr(runner.poc_rules, "errors", lambda *_: [])  # what a PoC has to look like is not the subject here
    return lambda *checks, queue=(), proofs=(): Run(tmp_path, cfg, list(checks), list(queue), proofs)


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
    assert r.at["agent"] == "reason" and r.input["feedback"] == {
        "from": "orchestrator", "items": {k: ASK[k] for k in ("question", "why", "finding", "cause")}}
    r.answer(hyp("second"))
    assert r.input["task"]["judged_before"][0]["cause"] == ASK["cause"] and r.input["task"]["left"]["returns"] == 3
    r.answer(GO)
    assert r.handed_on() == "second" and replays(r)


def test_a_worse_second_version_does_not_replace_the_first(start):
    r = start(OK, WRONG)
    r.answer(hyp("first"))
    r.answer(ASK)
    r.answer(hyp("second"))
    assert "earlier" not in r.input["task"]["moves"] and "before your question" in r.input["task"]["moves"]["go_on"]
    r.answer(OVER)
    assert r.at["agent"] == "dup-checker" and r.handed_on() == "first" and r.state["current"]["restored"] == "refuted" and replays(r)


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


def test_a_refuted_hypothesis_is_judged_and_ends_with_its_cause(start):
    r = start(WRONG)
    r.answer(hyp("first"))
    assert "rejected" in r.input["task"]["moves"]["go_on"]
    assert "did not confirm" in r.answer({**GO, "evidence": ["claim:c1"]})["errors"][0]
    r.answer(OVER)
    s = r.state
    assert (s["node"], s["results"][0]["verdict"], s["results"][0]["stage"]) == ("END", "rejected", "check")
    assert s["results"][0]["cause"]["cause"] == OVER["cause"] and s["results"][0]["cause"]["evidence"][0]["id"] == "claim:c1"
    assert OVER["cause"] in report.text(r.layout, s) and replays(r)


def test_only_the_reproduction_is_written_again_when_the_test_did_not_take_place(start):
    r = start(UNRUN, SEEN)
    r.answer({**hyp("first"), "repro": {"script": "bad", "faked": []}})
    task = r.input["task"]
    assert "libx.so" in str(task["evidence"]) and task["repro_script"] == "bad" and "fix_repro" in task["moves"]
    r.answer({"finding": "not_tested", "cause": "라이브러리가 없어 대상이 시작되지 않음", "choice": "fix_repro", "why": "w",
              "evidence": ["repro_run:1"], "attacker": SAYS, "question": "put libx.so on the library path"})
    assert r.at["agent"] == "reason" and r.input["task"]["only"] == "repro"
    assert r.answer({"repro": {"script": "good", "faked": []}})["ok"]
    body = read_json(r.layout.run_dir(RID) / "p0001/reason/a2/out.json")["body"]
    assert body["repro"]["script"] == "good" and body["hypothesis"]["summary"] == "first" and body["claims"] == [CLAIM]
    assert "fix_repro" not in r.input["task"]["moves"]
    r.answer(GO)
    assert r.at["agent"] == "dup-checker" and r.state["current"]["reproduced"] and replays(r)


def test_functions_are_summarized_again(start):
    r = start(OK, queue=[{**OTHER, "fns": [{"fn": F, "fn_hash": "read_req" * 8}], "nodes": [F, G]}])
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"]})
    r.answer(NO_ISSUE)
    again = {**ASK, "evidence": ["basis"], "choice": "summary", "functions": [H]}
    assert "not on this path" in r.answer(again)["errors"][0]
    r.answer({**again, "functions": [F]})
    assert r.at["agent"] == "summarize" and [f["fn"] for f in r.input["task"]["functions"]] == [F] and r.input["feedback"]["items"]["question"]
    for _ in range(3):  # it stays invalid: the old summary is used
        r.answer({"summaries": []})
    assert r.at["agent"] == "reason" and replays(r)


def test_a_failed_proof_is_judged_and_the_next_one_is_told_why(start):
    r = start(SEEN, proofs=(proof("launch_error", launch_error={"reason": "exited"}, stderr_tail=["no /etc/srv.conf"]), proof("confirmed")))
    r.answer(hyp("first"))
    r.answer(GO)
    r.to_poc()
    r.answer(POC)
    task = r.input["task"]
    assert task["stage"] == "proof" and "/etc/srv.conf" in str(task["evidence"]) and set(task["moves"]) == {"go_on", "redo", "ask"}
    assert "did not confirm" in r.answer({**GO, "evidence": ["verdict"]})["errors"][0]
    r.answer({"finding": "not_tested", "cause": "설정 파일이 없어 시작하지 못함", "choice": "redo", "why": "w", "evidence": ["run:1"], "attacker": SAYS,
              "question": "start it without the config file"})
    assert r.at["agent"] == "poc-writer" and r.input["feedback"]["items"]["cause"] and r.input["feedback"]["result"]["verdict"] == "launch_error"
    r.answer(POC)
    r.answer({**GO, "evidence": ["verdict"]})
    assert r.at["agent"] == "recorder" and r.state["current"]["final_grade"] == "confirmed" and r.state["current"]["cause"] is None
    r.record()
    assert r.input["task"]["stage"] == "notes" and set(r.input["task"]["moves"]) == {"go_on", "redo"}
    r.answer({**SHORT, "choice": "redo", "why": "w", "evidence": ["grade"], "question": "say what made it possible"})
    assert r.at["agent"] == "recorder" and r.input["feedback"]["items"]["question"]
    r.record()
    assert list(r.input["task"]["moves"]) == ["go_on"]
    r.answer({**GO, "evidence": ["grade"]})
    assert r.at["gate"] == "gate2" and "설정 파일이 없어" in r.at["explain"]
    r.approve()
    assert r.state["results"][0]["verdict"] == "confirmed" and replays(r)


DOUBT = {"holds": "no", "why": "환경이 준 권한", "relies_on": ["setuid 설치"]}


@pytest.mark.parametrize("failed", [False, True], ids=["doubted", "no_review"])
def test_a_confirmed_proof_is_reviewed_without_the_reasoning(start, failed):
    r = start(SEEN, proofs=(proof("confirmed"),))
    r.reviews = False
    first = hyp("first")
    first["hypothesis"]["explanation"] = "ARGUED"
    r.answer(first, {"reasoning": "ARGUED too", "rejected": [], "open_questions": []})
    r.answer(GO)
    r.to_poc()
    assert "ARGUED" not in str(r.input)  # vh reproduced it: the script speaks for the claim
    r.answer(POC)
    assert r.at["agent"] == "review" and r.input["task"]["claim"]["summary"] == "first"
    assert "ARGUED" not in str(r.input) and "nonce" not in str(r.input["task"]["proof"]) and r.input["feedback"] is None and r.input["prior_notes"] == []
    if failed:
        for _ in range(3):
            r.answer({"holds": "?"})
    else:
        r.answer(DOUBT)
    assert r.input["task"]["stage"] == "proof" and ("setuid" in str(r.input["task"]["evidence"])) is not failed
    r.answer({**GO, "evidence": ["verdict"]})
    r.record()
    r.answer({**GO, "evidence": ["grade"]})
    assert r.at["gate"] == "gate2" and ("환경이 준 권한" in r.at["explain"]) is not failed
    assert ("검토를 받지 않았습니다" in r.at["explain"]) is failed
    r.approve()
    got = r.state["results"][0]
    assert got["verdict"] == "confirmed" and got.get("review") == (None if failed else DOUBT) and replays(r)
    assert ("환경이 준 권한" in report.text(r.layout, r.state)) is not failed


def test_a_claim_that_only_stops_the_program_is_not_reviewed(start):
    r = start(SEEN, proofs=(proof("confirmed"),))
    r.reviews = False
    r.answer(hyp("first"))
    r.answer({**GO, "attacker": {**SAYS, "gains": "stop"}})
    r.to_poc()
    r.answer(POC)
    assert r.at["action"] == "decide" and r.input["task"]["stage"] == "proof" and replays(r)


@pytest.mark.parametrize("failed", [False, True], ids=["reviewed", "no_review"])
def test_a_confirmed_proof_is_reviewed_also_without_the_judgment(start, cfg, failed):
    cfg["graph"].update(steer=False, stages=False)
    r = start(SEEN, proofs=(proof("confirmed"),))
    r.reviews = False
    r.answer(hyp("first"))
    r.to_poc()
    r.answer(POC)
    assert r.at["agent"] == "review"
    for body in [{"holds": "?"}] * 3 if failed else [DOUBT]:
        r.answer(body)
    assert r.at["agent"] == "recorder" and r.state["current"]["final_grade"] == "confirmed"
    r.record()
    r.approve()
    assert r.state["results"][0].get("review") == (None if failed else DOUBT) and replays(r)


def test_a_doubted_claim_comes_after_the_others_of_its_result():
    same = gain.rank(SAYS)
    assert same == gain.rank(SAYS, REVIEW) < gain.rank(SAYS, {**REVIEW, "holds": "conditional"}) < gain.rank(SAYS, DOUBT)
    assert gain.rank(SAYS, DOUBT) < gain.rank({**SAYS, "gains": "stop"})


def test_a_weaker_second_proof_does_not_replace_the_first(start):
    r = start(SEEN, proofs=(proof("crash_only"), proof("failed")))
    r.answer(hyp("first"))
    r.answer(GO)
    r.to_poc()
    r.answer(POC)
    r.answer({**ASK, "evidence": ["verdict"], "choice": "redo"})
    r.answer(POC)
    r.answer({**SHORT, "choice": "go_on", "why": "w", "evidence": ["verdict"], "attacker": SAYS})
    cur = r.state["current"]
    assert (cur["final_grade"], cur["restored"]) == ("crash_only", "proof_weaker") and "/a1/" in cur["basis"]["prove"]
    assert not any("/prove/a2/" in x["path"] for x in r.input["envelope"]["inputs"]) and replays(r)


@pytest.mark.parametrize("second", ["better", "withdrawn", "refuted", "invalid"])
def test_back_to_the_hypothesis_after_a_proof(start, second):
    r = start(SEEN, WRONG if second == "refuted" else SEEN, proofs=(proof("crash_only"), proof("confirmed")))
    r.answer(hyp("first"))
    r.answer(GO)
    r.to_poc()
    r.answer(POC)
    r.answer({**ASK, "evidence": ["verdict"]})
    assert r.at["agent"] == "reason" and r.input["feedback"]["result"]["verdict"] == "crash_only"
    if second == "invalid":
        for _ in range(3):
            r.answer({"verdict": "?"})
    else:
        r.answer(NO_ISSUE if second == "withdrawn" else hyp("second"))
        r.answer({**GO, "evidence": ["basis"]} if second == "withdrawn" else OVER if second == "refuted" else GO)
    if second == "better":  # the changed hypothesis is asked about again, at gate 1 too
        r.answer({"status": "unverifiable", "evidence": [], "queries": []})
        assert r.at["gate"] == "gate1" and "다시 왔습니다" in r.at["explain"] and "second" in r.at["explain"]
        r.approve()
        assert "previous" not in r.input["task"]
        r.answer(POC)
        r.answer({**GO, "evidence": ["verdict"]})
    assert r.at["agent"] == "recorder"
    want = ("confirmed", "/handoff/a2/") if second == "better" else ("crash_only", "/handoff/a1/")
    assert r.state["current"]["final_grade"] == want[0] and want[1] in r.state["current"]["basis"]["handoff"]
    r.record()
    r.answer({**GO, "evidence": ["grade"]})
    r.approve()
    assert r.state["results"][0]["verdict"] == want[0] and replays(r)
    assert ("first" if want[0] == "crash_only" else "second") in report.text(r.layout, r.state)


def test_ways_back_run_out(start, cfg):
    cfg["graph"]["N_RETURN"] = 1
    r = start(UNRUN)
    r.answer(hyp("first"))
    r.answer(ASK)
    r.answer(hyp("second"))
    assert list(r.input["task"]["moves"]) == ["go_on"] and "not open now" in r.answer(ASK)["errors"][0]


def test_places_left_out_are_looked_at_once_at_the_end(start):
    r = start(OK)
    write_json(r.layout.run_dir(RID) / "marks.json", {"checks": [], "sources": [], "sinks": []})
    cov = {"sinks": {"missed": {"cut": 1}}, "functions": {}, "paths": {}, "sources": 1, "indirect_calls": 0, "reasons": {"cut": "below the cap"},
           "missed_sinks": [{"sink": "strcpy@srv!0x3010", "fn": H, "name": "log", "risk": 1.0, "why": "cut"}]}
    write_json(r.layout.run_dir(RID) / "coverage.json", cov)
    r.nodes["coverage"] = lambda _: {"sinks": cov["sinks"]}
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"]})
    assert r.at["then"].startswith("vh commit survey") and r.input["task"]["left_out"][0]["site"] == "srv!0x3010"
    r.answer({"why": "로그 함수는 보지 않았음", "evidence": ["left_out:cut"], "follow_up": [{"site": "srv!0x3010", "what": "unbounded"}]})
    path = r.input["task"]["path"]
    assert r.at["agent"] == "reason" and path["focus"]["site"] == "srv!0x3010" and path["path_id"] == "p0002"
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"]})
    assert r.state["status"] == "done" and replays(r)


def test_a_sibling_at_the_same_call_is_not_taken_for_a_repetition(start):
    r = start(SEEN)
    r.answer(hyp("first"))
    r.answer({**GO, "follow_up": [{"site": G, "what": "another cause that ends at the same copy"}]})
    r.answer(UNKNOWN)  # the first waits at gate 1 now
    r.answer(hyp("other cause, same call"))
    assert r.at["action"] == "decide" and r.state["current"]["path_id"] == "p0002" and replays(r)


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
    ({**GO, "evidence": ["claim:c9"]}, "claim:c9"), ({**GO, "choice": "drop"}, "drop"), ({**GO, "question": "?"}, ""), ({**GO, "finding": "wrong"}, "cause"), ({**ASK, "finding": "fulfilled"}, ""),
    ({k: v for k, v in GO.items() if k != "finding"}, "finding"), ({**ASK, "choice": "redo"}, "not open now"),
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
    assert "not open now" in r.answer(ASK)["errors"][0]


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


def test_a_run_made_before_every_stage_was_judged_keeps_its_rules(start, cfg):
    del cfg["graph"]["stages"]
    r = start(WRONG, OK)
    r.answer(hyp("first"))
    assert r.at["agent"] == "reason"  # code counts the tries
    r.answer(hyp("second"))
    assert set(r.input["task"]["moves"]) == {"go_on", "ask"}
    r.answer({k: v for k, v in GO.items() if k != "finding"})
    assert r.at["agent"] == "dup-checker" and replays(r)


def test_a_run_made_before_the_judgment_existed_goes_on_without_it(start, cfg):
    del cfg["graph"]["steer"]
    r = start(OK)
    r.answer(hyp("first"))
    assert r.at["agent"] == "dup-checker" and replays(r)


@pytest.mark.parametrize("answer", ["now", "later", "invalid"])
def test_a_cheap_model_may_put_a_path_off_but_not_drop_it(tmp_path, cfg, answer):
    cfg["graph"]["screen"] = True
    first, second = {**PATH, "path_id": "p0001"}, {**PATH, "path_id": "p0002"}
    s = {"run_id": "r", "node": "enumerate", "status": "running", "target": {}, "path_queue": [first, second], "results": [],
         "history": [], "pending": None, "current": None}
    s, _, _ = step(s, "enumerate", {"next": first, "missing": []}, cfg)
    assert s["node"] == "screen"
    body = {"commit_failed": True} if answer == "invalid" else {"look": answer, "why": "checked at srv!0x3020"}
    s, _, _ = step(s, "screen", body, cfg)
    if answer != "later":
        assert s["node"] == "reason" and [p["path_id"] for p in s["path_queue"]] == ["p0002"]
        return
    assert s["node"] == "enumerate" and [p["path_id"] for p in s["path_queue"]] == ["p0002", "p0001"] and not s["results"]
    back = s["path_queue"][1]
    assert back["screened"] == "checked at srv!0x3020"
    s["path_queue"] = [back]
    s, _, _ = step(s, "enumerate", {"next": back, "missing": []}, cfg)
    assert s["node"] == "reason"  # its turn has come: no second screening
