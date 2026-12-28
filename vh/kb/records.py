"""Fill a record (SPEC 12.1) with what the path's own outputs say: cwe, sink, function hashes, and why it ended.

`why` is assembled by code from node outputs. The recorder's text is added only after a human approved gate2.
"""
from __future__ import annotations

from typing import Any

from vh.graph.state import Layout
from vh.jsonio import line, read_json
from vh.kb.select import sink_name


def _body(layout: Layout, state: dict[str, Any], node: str) -> dict[str, Any]:
    from vh.nodes.bundles import basis_out  # bundles imports vh.kb

    p = basis_out(layout, state, node)
    if p is None or (p.parent / "commit_failed.json").is_file():
        return {}  # an output vh refused three times is not evidence (and may not even be JSON)
    return read_json(p).get("body") or {}


def _why(verdict: str, stage: str, get: Any, last: dict[str, Any], hyp: dict[str, Any] | None = None) -> str:
    """`hyp`: the defect the verdict is about, when that is not reason's hypothesis."""
    hyp = hyp or get("reason").get("hypothesis") or {}
    if verdict == "same_defect":
        return "the same defect as an earlier path of this run: " + str(hyp.get("summary", ""))
    if verdict == "withdrawn":
        return "withdrawn when asked again: " + str(get("reason").get("no_issue_basis", ""))
    if verdict == "no_issue":
        return str(get("reason").get("no_issue_basis", ""))
    if verdict == "error":
        return f"{stage}: " + "; ".join(last.get("errors", []))
    if verdict == "rejected" and stage == "check":
        bad = [c for c in get("check").get("claims", []) if c.get("result") != "verified"]
        args = {c["id"]: c.get("args") for c in get("reason").get("claims", [])}
        return "; ".join(f"{c['type']} {c['result']}: claimed {line(args.get(c['id']))}, actual {line(c.get('actual'))}"
                         for c in bad)
    if verdict == "rejected":
        return "emulation did not trigger: " + str((get("emulate").get("stop") or {}).get("reason", ""))
    if verdict == "duplicate":
        return "known: " + ", ".join(e["url"] for e in get("dup_checker").get("evidence", [])
                                     if e.get("same_defect", True))  # older outputs do not say
    if verdict == "gate1_rejected":
        return "a human rejected it at gate1"
    pr = get("prove")
    if verdict == "confirmed":
        return f"proved in the sandbox ({pr.get('marker_type')}{_where(pr)}): " + str(hyp.get("summary", ""))
    if verdict == "danger_possible":
        return (f"a dangerous action is possible ({', '.join(pr.get('danger') or [])}), the end of the attack was not shown{_where(pr)}: "
                + str(hyp.get("summary", "")))
    summ = pr.get("summary") or {}
    runs = "; ".join(f"run {r['run']}: signal {r.get('signal')}, pc {r.get('pc')}, launch_error "
                     f"{(r.get('launch_error') or {}).get('reason')}" for r in summ.get("runs", []))
    return f"prove {verdict}: " + str(summ.get("reason") or runs)


def _where(pr: dict[str, Any]) -> str:
    """Conditions of the environment a proof holds in."""
    c = (pr.get("environment") or {}).get("conditions")
    return "; only with " + "; ".join(c) if c else ""


OUTCOME = {"confirmed": "success", "danger_possible": "success", "duplicate": "known"}  # any other grade: failure


def recorder_task(layout: Layout, state: dict[str, Any]) -> dict[str, Any]:
    """What code already knows about the end of the path. The recorder copies `kb_key`; commit compares it."""
    cur, t = state["current"], state["target"]
    grade, path = cur.get("final_grade"), cur.get("path") or {}

    def get(node: str) -> dict[str, Any]:
        return _body(layout, state, node)

    cwes = path.get("sink_cwe") or []
    other = cur.get("other_defect")
    if other:
        return {"final_grade": grade, "ended": _why(str(grade), "gate2", get, {}, other)[:1000], "defect": other,
                "kb_key": {"vendor": t.get("vendor"), "platform": t.get("platform"), "cwe": other["cwe"], "sink": None,
                           "outcome": OUTCOME.get(str(grade), "failure")}}
    return {"final_grade": grade, "ended": _why(str(grade), "gate2", get, {})[:1000],
            **({"cause": cur["cause"]} if cur.get("cause") else {}),  # why the stage before fell short, as the Orchestrator judged
            "kb_key": {"vendor": t.get("vendor"), "platform": t.get("platform"),
                       "cwe": (get("reason").get("hypothesis") or {}).get("cwe") or (cwes[0] if cwes else None),
                       "sink": sink_name(path.get("sink")), "outcome": OUTCOME.get(str(grade), "failure")}}


def enrich(layout: Layout, state: dict[str, Any], task: dict[str, Any], last_body: dict[str, Any]) -> dict[str, Any]:
    """Overwrites nothing `step` decided (verdict, stage); same outputs give the same record."""
    path = (state.get("current") or {}).get("path") or {}

    def get(node: str) -> dict[str, Any]:
        return _body(layout, state, node)

    ref = task.get("hypothesis_ref")
    hyp = (read_json(layout.abs(ref))["body"] if ref else get("reason")).get("hypothesis") or {}
    cwes = path.get("sink_cwe") or []
    extra: dict[str, Any] = {
        "cwe": hyp.get("cwe") or (cwes[0] if cwes else None), "sink": sink_name(path.get("sink")),
        "fn_hashes": path.get("fn_hashes", []), "at": state["history"][-1]["at"],
        "why": _why(task["verdict"], task["stage"], get, last_body)[:1000]}
    other = (state.get("current") or {}).get("other_defect")
    if task.get("part") == "hypothesis":  # not proved: say what was shown for it, and leave the recorder's text to the other
        extra["why"] = ("not proved; the proof went through another defect. In the lab it "
                        + ("made the target die: " if task["verdict"] == "crash_only" else "was not reproduced: ")
                        + str(hyp.get("summary", "")))[:1000]
        return {**extra, **task}
    if other and task["stage"] == "gate2":
        extra.update(cwe=other["cwe"], sink=None, defect_site=other["defect_site"],
                     why=_why(task["verdict"], task["stage"], get, last_body, other)[:1000])
    if task["stage"] == "gate2" and last_body.get("decision") == "approve":
        extra["record"] = get("recorder").get("record")
    return {**extra, **task}
