"""State changes attached to edges (SPEC 7.3), and `step()`, the one pure transition function.

Effects never touch the file system. Anything that must reach kb/ is returned as a task and run by the runner
before the state is saved (tasks are idempotent overwrites, so a crash simply repeats them).
"""
from __future__ import annotations

import copy
from typing import Any

from vh.graph.edges import COUNTER, PROVED, Edge, GraphError, select

State = dict[str, Any]
Body = dict[str, Any]
Task = dict[str, Any]

VERDICT_ORDER = ("not_runnable", "launch_error", "failed", "crash_only", *reversed(PROVED))  # which of two proofs shows more
HYPOTHESIS_NODES, PROOF_NODES = ("reason", "check", "emulate"), ("handoff", "poc_writer", "prove")


def _fresh_current(path: dict[str, Any], missing: list) -> dict[str, Any]:
    return {
        "path_id": path["path_id"],
        "path": path,
        "attempt": {"check": 0, "emu": 0, "prove": 0},
        "feedback": None,
        "grade_hint": None,
        "final_grade": None,
        "missing_summaries": list(missing),
    }


def _take_queue(s: State, b: Body) -> None:
    if b.get("queue") is not None:
        s["path_queue"] = copy.deepcopy(b["queue"])


def _record(s: State, src: str, verdict: str) -> Task:
    cur = _cur(s)
    result = {"path_id": cur["path_id"], "verdict": verdict, "stage": cur.get("refuted") or src if verdict == "rejected" else src}
    if cur.get("grade_hint"):
        result["grade_hint"] = cur["grade_hint"]
    s["results"].append(result)
    cur["final_grade"] = verdict
    if verdict == "withdrawn":  # its latest output is the withdrawal; this is what it had claimed
        result["hypothesis_ref"] = cur["kept"]["refs"]["reason"]
    if cur.get("cause") and verdict not in ("same_defect", "error"):  # why the stage did not do what it is for, as the Orchestrator judged it
        result["cause"] = cur["cause"]
    if verdict not in ("no_issue", "same_defect", "error"):
        result.update(_rated(cur["kept"] if verdict == "withdrawn" else cur))
    if (cur.get("basis") or {}).get("prove"):  # with several proofs on one path: the outputs this verdict is about
        result["basis"] = cur["basis"]
    t = s["target"]
    return {"op": "record", "run_id": s["run_id"], "vendor": t.get("vendor"), "platform": t.get("platform"),
            "product": t.get("product"), "version": t.get("version"), **result}


def _feedback_items(kind: str, b: Body) -> Any:
    if kind == "check":
        r = b.get("repro")
        return [c for c in b.get("claims", []) if c.get("result") != "verified"] + ([{"repro": r}] if r else [])
    if kind == "emulate":
        return {k: b.get(k) for k in ("result", "stop", "observed")}
    if kind == "prove":
        return b.get("summary", {k: b.get(k) for k in ("verdict", "conditions")})
    raise GraphError(f"unknown feedback kind {kind}")


def _last_refs(s: State, nodes: tuple[str, ...]) -> dict[str, str]:
    return {h["from"]: h["body_ref"] for h in s["history"] if h["path_id"] == _cur(s)["path_id"] and h["from"] in nodes}


def _judged(b: Body) -> dict[str, Any] | None:
    """The cause it gave for a stage that did not do what it is for, with the evidence it named."""
    if b.get("finding") in (None, "fulfilled"):
        return None
    return {"finding": b["finding"], "cause": b["cause"], "evidence": (b.get("_vh") or {}).get("evidence") or b["evidence"]}


def _note_proof(s: State, b: Body) -> None:
    """Keep the proof just judged, unless an earlier one of this path showed more."""
    cur, old = _cur(s), _cur(s).get("proof")
    if old and VERDICT_ORDER.index(old["verdict"]) > VERDICT_ORDER.index(cur["verdict"]):
        return
    refs = {**(cur.get("basis") or {}), **_last_refs(s, PROOF_NODES)}
    cur["proof"] = {"refs": refs, "verdict": cur["verdict"], "cause": _judged(b), **_rated(cur),
                    **{k: cur.get(k) for k in ("open_claims", "reproduced", "grade_hint")}}


def _rated(version: dict[str, Any]) -> dict[str, Any]:
    """What the attacker ends up with belongs to one version of the hypothesis or proof and moves with it (SPEC 7.8)."""
    return {k: version[k] for k in ("attacker", "review") if version.get(k)}


def _rate(s: State, b: Body) -> None:
    """Take up the Orchestrator's statement; without one, that of another version does not stay."""
    cur = _cur(s)
    if cur["stage"] in ("hypothesis", "proof") or cur["stage"] == "notes" and cur.get("other_defect"):
        cur.pop("attacker", None)
        cur.update(copy.deepcopy(_rated(b)))
        if cur["stage"] == "proof" and b.get("choice") == "go_on" and cur.get("attacker", {}).get("stop", {}).get("by") == "not_yet":
            cur["attacker"]["cost_stop"] = True  # `deeper` was not open any more: this says nothing about how harmless it is


def _restore_proof(s: State, why: str | None) -> None:
    cur, p = _cur(s), _cur(s)["proof"]
    _go_on_with(cur, p)
    cur.update(final_grade=p["verdict"], cause=p["cause"], refuted=None)
    if why:
        cur["restored"] = f"proof_{why}"


def _passed(s: State) -> dict[str, Any]:
    """The hypothesis that is on the table: the outputs of its own round only, and what code saw."""
    cur, refs = _cur(s), {}
    for h in s["history"]:
        if h["path_id"] == cur["path_id"] and h["from"] in ("reason", "check", "emulate"):
            if h["from"] == "reason":
                refs = {}
            refs[h["from"]] = h["body_ref"]
    return {"refs": refs, **_rated(cur), **{k: cur.get(k) for k in ("open_claims", "reproduced", "grade_hint")}}


def _better(kept: dict[str, Any] | None, now: dict[str, Any]) -> bool:
    """A version vh reproduced is not given up for one it did not."""
    return bool(kept and kept["reproduced"] and not now["reproduced"])


def _go_on_with(cur: dict[str, Any], version: dict[str, Any]) -> None:
    cur["basis"] = dict(version["refs"])
    cur["feedback"] = None  # it was for the stage that was asked again
    cur.update({k: version[k] for k in ("open_claims", "reproduced", "grade_hint")})
    cur.pop("attacker", None)
    cur.pop("review", None)
    cur.update(_rated(version))


def _note_notes(s: State) -> None:
    """The notes just judged; if a new try stays invalid, they are the ones that count."""
    cur = _cur(s)
    cur["noted"] = _last_refs(s, ("recorder",))["recorder"]
    if cur.get("basis") is not None:
        cur["basis"]["recorder"] = cur["noted"]


def _take_turns(new: list[dict[str, Any]], queue: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Paths opened for a named place and ranked ones take turns, so that neither keeps the other from being looked at."""
    ids = {p["path_id"] for p in new}  # one may already wait in the queue: it changes sides
    rest = [p for p in queue if p["path_id"] not in ids]
    named, ranked = [p for p in rest if p.get("focus")] + new, [p for p in rest if not p.get("focus")]
    both = min(len(named), len(ranked))
    return [p for pair in zip(named, ranked, strict=False) for p in pair] + named[both:] + ranked[both:]


def _cur(s: State) -> dict[str, Any]:
    c = s.get("current")
    if c is None:
        raise GraphError("path effect with no current path")
    return c


def apply_effect(s: State, src: str, b: Body, eff: tuple[str, ...]) -> list[Task]:
    name, *args = eff
    if name == "finish":
        s["status"] = "ask_user" if args[0] == "ask_user" else "done"
        s["end_reason"] = args[0]
    elif name == "set_target":
        for k in ("format", "arch", "endian", "bits", "os", "programs", "rootfs"):
            if k in b:
                s["target"][k] = copy.deepcopy(b[k])
    elif name == "take_queue":
        _take_queue(s, b)
    elif name == "pop_path":
        _take_queue(s, b)
        q = s.get("path_queue") or []
        nxt = b["next"]
        if not q or q[0]["path_id"] != nxt["path_id"]:
            raise GraphError(f"enumerate offered {nxt['path_id']} but queue head is {q[0]['path_id'] if q else None}")
        q.pop(0)
        s["current"] = _fresh_current(nxt, b["missing"])
    elif name == "set_coverage":
        s["coverage"] = {k: copy.deepcopy(b[k]) for k in ("functions", "sinks", "views", "paths", "complete") if k in b}
    elif name == "set_missing":
        _cur(s)["missing_summaries"] = list(b["_vh"]["missing"])
    elif name == "record":
        return [_record(s, src, args[0])]
    elif name == "feedback":
        _cur(s)["feedback"] = {"from": args[0], "items": _feedback_items(args[0], b)}
    elif name == "grade_hint":
        # lowered: something code would normally have confirmed by now is open (a claim, the emulation, assumed memory)
        sure = b.get("result") == "local_trigger" and not b.get("assumed_globals") and not _cur(s).get("open_claims")
        _cur(s)["grade_hint"] = None if sure else "lowered"
    elif name == "note_check":
        cur = _cur(s)
        cur["open_claims"] = any(c.get("result") != "verified" for c in b.get("claims", [])) or not b.get("claims")
        cur["reproduced"] = (b.get("repro") or {}).get("reproduced") is True
        cur["refuted"] = None
    elif name == "refuted":
        _cur(s)["refuted"] = args[0]
    elif name == "stage":
        cur = _cur(s)
        cur["stage"] = args[0]
        cur["code_saw"] = (_feedback_items("prove", b) if args[0] == "proof" else
                           _feedback_items(cur["refuted"], b) if cur.get("refuted") and args[0] == "hypothesis" else None)
        if args[0] == "proof":
            cur["verdict"] = b["verdict"]
            cur.pop("review", None)
        if args[0] == "no_issue":
            cur["refuted"] = None
    elif name in ("ask", "redo"):
        cur, choice = _cur(s), b["choice"]
        if cur["stage"] == "proof":
            _note_proof(s, b)
            cur.pop("review", None)  # kept with that proof; the next one gets its own
            if name == "ask":  # a version from before that proof has had its turn
                cur["kept"] = None
        elif cur["stage"] == "hypothesis" and not cur.get("refuted") and not _better(cur.get("kept"), now := _passed(s)):
            cur["kept"] = now
        cur["returned"] = cur.get("returned", 0) + 1
        count = {"fix_repro": "fixed"}.get(choice, "asked") if name == "ask" else "renoted" if cur["stage"] == "notes" else "retried"
        cur[count] = cur.get(count, 0) + 1
        if name == "ask":
            cur["attempt"].update(check=0, emu=0, prove=0)  # a new question, not another try at the old one
            cur["only"] = "repro" if choice == "fix_repro" else None
            if choice == "summary":
                cur["missing_summaries"], cur["resummarize"] = copy.deepcopy(b["_vh"]["resummarize"]), True
        elif cur["stage"] == "notes":
            _note_notes(s)
        cur["feedback"] = {"from": "orchestrator", "items": {k: b[k] for k in ("question", "why", "finding", "cause") if k in b},
                           **({"result": cur["code_saw"]} if cur.get("code_saw") else {})}
    elif name == "settle":
        _note_proof(s, b)
        latest = _cur(s)["proof"]["refs"]["prove"] == _last_refs(s, ("prove",))["prove"]
        said = {k: v for k, v in _rated(_cur(s)).items() if k == "attacker"}  # the last statement is about the whole path, also when an earlier proof showed more
        _restore_proof(s, None if latest else "weaker")
        _cur(s).update(said)
    elif name == "reviewed":
        _cur(s)["review"] = {k: b[k] for k in ("holds", "why", "relies_on")}
    elif name == "restore_proof":
        _restore_proof(s, args[0])
    elif name == "noted":
        _rate(s, b)
        _note_notes(s)
    elif name == "survey":
        s["surveyed"] = True
        s["path_queue"] = copy.deepcopy((b.get("_vh") or {}).get("follow_up") or [])
        if s.get("unopened"):
            taken = {p["focus"]["site"] for p in s["path_queue"]}
            s["unopened"] = [u for u in s["unopened"] if u["site"] not in taken]
    elif name == "order":
        first, queue = b.get("first") or [], s["path_queue"]
        s["path_queue"] = sorted(queue, key=lambda p: first.index(p["path_id"]) if p["path_id"] in first else len(first))
    elif name == "set_aside":
        s["waiting"] = [*(s.get("waiting") or []), {"gate": src, "current": _cur(s), "pending": copy.deepcopy(b["_vh"]["pending"])}]
        s["current"] = None
    elif name == "take_up":
        s["current"] = next(w["current"] for w in s["waiting"] if w["current"]["path_id"] == b["path_id"])
        s["waiting"] = [w for w in s["waiting"] if w["current"]["path_id"] != b["path_id"]]
    elif name == "choose":
        cur, now = _cur(s), _passed(s)
        cur["cause"] = _judged(b)
        if _better(cur.get("kept"), now):
            _go_on_with(cur, cur["kept"])
            cur["restored"] = "not_reproduced"
        else:
            _go_on_with(cur, now)
    elif name == "restore":
        _go_on_with(_cur(s), _cur(s)["kept"])
        _cur(s).update(restored=args[0], refuted=None)
    elif name == "follow_up":
        _rate(s, b)
        facts = b.get("_vh") or {}
        new, queue, unopened = copy.deepcopy(facts.get("follow_up") or []), s.get("path_queue") or [], facts.get("unopened") or []
        if "opened" in facts:
            s["path_queue"] = _take_turns(new, queue)
            s["extra"] = s.get("extra", 0) + facts["opened"]
        else:  # runs made before there was a limit for the whole run: to the front
            ids = {p["path_id"] for p in new}
            s["path_queue"] = new + [p for p in queue if p["path_id"] not in ids]
        if unopened:
            s["unopened"] = [*(s.get("unopened") or []), *copy.deepcopy(unopened)]
        if _cur(s)["stage"] == "no_issue" or _cur(s).get("refuted"):
            _cur(s)["cause"] = _judged(b)
        if new or unopened:
            _cur(s)["followed"] = _cur(s).get("followed", 0) + len(new) + len(unopened)
    elif name == "set_grade":
        if _cur(s).get("proof"):  # the changed hypothesis ends here; what was shown for the first one is still the result
            _restore_proof(s, args[0])
        else:
            _cur(s)["final_grade"] = args[0]
    elif name == "set_grade_from_body":
        _cur(s)["final_grade"] = b["verdict"]
    elif name == "note_other":
        cur = _cur(s)
        cur["other_defect"] = copy.deepcopy(b["other_defect"])
        cur["hypothesis_grade"] = b["hypothesis_grade"]
        cur["grade_hint"] = None  # it was about the hypothesis
        cur.pop("attacker", None)
    elif name == "record_grade":
        if not _cur(s).get("final_grade"):
            raise GraphError("record_grade with no final grade on the current path")
        tasks = [_record(s, src, _cur(s)["final_grade"])]
        if _cur(s).get("other_defect"):  # two defects, two records: each with what was shown for it
            tasks.append({**tasks[0], "verdict": _cur(s)["hypothesis_grade"], "part": "hypothesis"})
        return tasks
    elif name == "kb_apply_pending":
        return [{"op": "apply_pending", "run_id": s["run_id"], "path_id": _cur(s)["path_id"]}]
    elif name == "kb_discard_pending":
        return [{"op": "discard_pending", "run_id": s["run_id"], "path_id": _cur(s)["path_id"]}]
    else:
        raise GraphError(f"unknown effect {name}")
    return []


def requeue(state: State, facts: dict, at: str | None = None) -> State:
    """Queue the paths that ended in `error` once more, each under a new number so that it starts without the old outputs.
    Not a transition of the table: a run that had ended goes on, any other stays where it is."""
    s = copy.deepcopy(state)
    s["path_queue"] = [*(s.get("path_queue") or []), *copy.deepcopy(facts["follow_up"])]
    s["results"] = [r for r in s["results"] if r["path_id"] not in facts["was"]]
    src = s["node"]
    if src == "END":
        s.update(node="enumerate", status="running", end_reason=None, pending=None)
    s["history"].append({"seq": len(s["history"]) + 1, "from": src, "to": s["node"], "edge": "RETRY",
                         "reason": "paths that ended in an error are queued again", "path_id": None, "body_ref": None,
                         "at": at, "facts": copy.deepcopy(facts)})
    return s


def step(state: State, src: str, body: Body, cfg: dict, *, body_ref: str | None = None,
         facts: dict | None = None, at: str | None = None) -> tuple[State, Edge, list[Task]]:
    """Finish node `src` with `body`: bump its attempt counter, pick the single edge, apply its effects.

    Pure: returns a new state. `facts` (vh-computed, e.g. remaining summaries) is visible to guards as body["_vh"]
    and is stored in history so `vh replay` sees exactly what the live run saw.
    """
    if state["node"] != src:
        raise GraphError(f"state is at {state['node']}, not {src}")
    s = copy.deepcopy(state)
    view = dict(body)
    if facts is not None:
        view["_vh"] = facts
    if src in COUNTER and s.get("current"):
        s["current"]["attempt"][COUNTER[src]] += 1
    edge = select(s, src, view, cfg)
    tasks: list[Task] = []
    for eff in edge.effects:
        tasks += apply_effect(s, src, view, eff)
    s["node"] = edge.dst
    s["pending"] = None
    if edge.dst != "END":
        s["status"] = "running"
    entry = {"seq": len(s["history"]) + 1, "from": src, "to": edge.dst, "edge": edge.id, "reason": edge.why,
             "path_id": (s.get("current") or {}).get("path_id"), "body_ref": body_ref, "at": at}
    if facts is not None:
        entry["facts"] = copy.deepcopy(facts)
    s["history"].append(entry)
    return s, edge, tasks
