"""State changes attached to edges (SPEC 7.3), and `step()`, the one pure transition function.

Effects never touch the file system. Anything that must reach kb/ is returned as a task and run by the runner
before the state is saved (tasks are idempotent overwrites, so a crash simply repeats them).
"""
from __future__ import annotations

import copy
from typing import Any

from vh.graph.edges import COUNTER, Edge, GraphError, select

State = dict[str, Any]
Body = dict[str, Any]
Task = dict[str, Any]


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
    result = {"path_id": cur["path_id"], "verdict": verdict, "stage": src}
    if cur.get("grade_hint"):
        result["grade_hint"] = cur["grade_hint"]
    s["results"].append(result)
    cur["final_grade"] = verdict
    if verdict == "withdrawn":  # its latest output is the withdrawal; this is what it had claimed
        result["hypothesis_ref"] = cur["kept"]["refs"]["reason"]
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


def _passed(s: State) -> dict[str, Any]:
    """The hypothesis that is on the table: the outputs of its own round only, and what code saw."""
    cur, refs = _cur(s), {}
    for h in s["history"]:
        if h["path_id"] == cur["path_id"] and h["from"] in ("reason", "check", "emulate"):
            if h["from"] == "reason":
                refs = {}
            refs[h["from"]] = h["body_ref"]
    return {"refs": refs, **{k: cur.get(k) for k in ("open_claims", "reproduced", "grade_hint")}}


def _better(kept: dict[str, Any] | None, now: dict[str, Any]) -> bool:
    """A version vh reproduced is not given up for one it did not."""
    return bool(kept and kept["reproduced"] and not now["reproduced"])


def _go_on_with(cur: dict[str, Any], version: dict[str, Any]) -> None:
    cur["basis"] = version["refs"]
    cur.update({k: version[k] for k in ("open_claims", "reproduced", "grade_hint")})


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
        s["coverage"] = {k: copy.deepcopy(b[k]) for k in ("functions", "sinks", "paths", "complete") if k in b}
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
    elif name == "stage":
        _cur(s)["stage"] = args[0]
    elif name == "ask":
        cur = _cur(s)
        if cur["stage"] == "hypothesis" and not _better(cur.get("kept"), now := _passed(s)):
            cur["kept"] = now
        cur["asked"] = cur.get("asked", 0) + 1
        cur["attempt"].update(check=0, emu=0)  # a new question, not another try at the old one
        cur["feedback"] = {"from": "orchestrator", "items": {k: b[k] for k in ("question", "why")}}
    elif name == "choose":
        cur, now = _cur(s), _passed(s)
        if _better(cur.get("kept"), now):
            _go_on_with(cur, cur["kept"])
            cur["restored"] = "not_reproduced"
        else:
            _go_on_with(cur, now)
    elif name == "restore":
        _go_on_with(_cur(s), _cur(s)["kept"])
        _cur(s)["restored"] = args[0]
    elif name == "follow_up":
        new = copy.deepcopy((b.get("_vh") or {}).get("follow_up") or [])
        ids = {p["path_id"] for p in new}  # one may already wait in the queue: it moves to the front
        s["path_queue"] = new + [p for p in s.get("path_queue") or [] if p["path_id"] not in ids]
        if new:
            _cur(s)["followed"] = _cur(s).get("followed", 0) + len(new)
    elif name == "set_grade":
        _cur(s)["final_grade"] = args[0]
    elif name == "set_grade_from_body":
        _cur(s)["final_grade"] = b["verdict"]
    elif name == "note_other":
        cur = _cur(s)
        cur["other_defect"] = copy.deepcopy(b["other_defect"])
        cur["hypothesis_grade"] = b["hypothesis_grade"]
        cur["grade_hint"] = None  # it was about the hypothesis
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
