"""What the Orchestrator judges between hypothesis and proof (SPEC 7.6), and what code makes of its answer.

It reads records only: what reason handed in, what code found, and which functions reason never opened. Code lists that as
`evidence` with ids, the answer has to cite them, and an answer can only pick among the moves the transition table allows.
"""
from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from vh.graph.state import Layout
from vh.ids import path_id
from vh.jsonio import read_json
from vh.nodes import bundles

READS = ("decompile", "disassemble")  # Ghidra tools that show a function's code
MAX_LISTED = 40


def left(state: dict[str, Any], cfg: dict[str, Any]) -> dict[str, int]:
    """Moves this path still has. A follow-up path opens no further ones, so a run always ends."""
    cur, g = state["current"], cfg["graph"]
    return {"ask": max(0, g["N_ASK"] - cur.get("asked", 0)),
            "follow_up": 0 if cur["path"].get("focus") else max(0, g["N_FOLLOW_UP"] - cur.get("followed", 0))}


def _program(layout: Layout, state: dict[str, Any]) -> dict[str, Any]:
    p = layout.run_dir(state["run_id"]) / "program.json"
    return read_json(p) if p.is_file() else {"functions": [], "callgraph": []}


def function_at(program: dict[str, Any], site: str) -> dict[str, Any] | None:
    prog, _, at = site.partition("!")
    for f in program["functions"]:
        name, _, start = f["id"].partition("!")
        if name == prog and 0 <= int(at, 16) - int(start, 16) < max(f.get("size") or 0, 1):
            return f
    return None


def looked_at(layout: Layout, state: dict[str, Any], program: dict[str, Any]) -> dict[str, Any]:
    """Functions around the path whose code reason did not open in any attempt, from the log of its Ghidra questions.
    `recorded` false: this version of the Ghidra service keeps no log, so nothing is known."""
    cur = state["current"]
    logs = sorted((layout.run_dir(state["run_id"]) / cur["path_id"] / "reason").glob("a*/ghidra_log.jsonl"))
    if not logs:
        return {"recorded": False}
    opened, scripts = set(), 0
    for f in logs:
        for text in f.read_text(encoding="utf-8").splitlines():
            q = json.loads(text)
            scripts += q["tool"] == "run_script"
            at = q["args"].get("fn") or q["args"].get("addr")
            if q["tool"] in READS and q["ok"] and at and "!" in at and (fn := function_at(program, at)):
                opened.add(fn["id"])
    path, names = cur["path"], {f["id"]: f["name"] for f in program["functions"]}
    ends = {path["nodes"][0], path["nodes"][-1]}
    callers = sorted({e["caller"] for e in program["callgraph"] if e["callee"] in ends} - set(path["nodes"]))

    def unread(fns: Iterable[str]) -> list[str]:
        return [f"{f} {names.get(f, '?')}" for f in dict.fromkeys(fns) if f not in opened][:MAX_LISTED]

    return {"recorded": True, "scripts": scripts, "path": unread(path["nodes"]),
            "other_inputs": unread(n for o in path.get("other_inputs") or [] for n in o["nodes"] if n not in path["nodes"]),
            "callers": unread(callers)}


def _evidence(result: dict[str, Any], note: dict[str, Any], check: dict[str, Any], emu: dict[str, Any], path: dict[str, Any],
              seen: dict[str, Any]) -> list[dict[str, str]]:
    out: list[tuple[str, str]] = []
    args = {c["id"]: c.get("args") for c in result.get("claims", [])}
    for c in check.get("claims", []):
        out.append((f"claim:{c['id']}", f"{c['result']}: {c['type']} {json.dumps(args.get(c['id']), sort_keys=True)}"
                    + (f" ({c['why']})" if c.get("why") else "")))
    if result["verdict"] == "hypothesis":
        rep = check.get("repro")
        out.append(("repro", "no reproduction was handed in" if not rep else "vh reproduced it on a fresh machine"
                    if rep.get("reproduced") else f"not reproduced: {rep.get('why')}"))
        out += [(f"faked:{i}", x) for i, x in enumerate((rep or {}).get("faked") or [], 1)]
        out.append(("emulation", f"{emu.get('result', 'not run')}" + (f": {emu['why']}" if emu.get("why") else "")))
    else:
        out.append(("basis", result["no_issue_basis"]))
    out += [(f"open:{i}", x) for i, x in enumerate(note.get("open_questions") or [], 1)]
    if path.get("other_inputs"):
        out.append(("other_inputs", f"{len(path['other_inputs'])} further inputs reach the same sink: see path.other_inputs"))
    if path.get("guessed"):
        out.append(("guessed", "calls of this path that were only guessed from a function pointer: see path.guessed"))
    if not seen["recorded"]:
        out.append(("unread", "unknown: which functions the hypothesis stage opened was not recorded"))
    elif any(seen[k] for k in ("path", "other_inputs", "callers")):
        out.append(("unread", "the hypothesis stage did not open the code of the functions in `not_opened`. It may have seen a summary"
                    + (f" or read them in one of its {seen['scripts']} scripts" if seen["scripts"] else "")))
    return [{"id": i, "says": text} for i, text in out]


def _round(layout: Layout, state: dict[str, Any], node: str) -> dict[str, Any]:
    """This node's output in the round of the latest reason output; {} when it did not run in it."""
    ref = None
    for h in state["history"]:
        if h["path_id"] == state["current"]["path_id"]:
            if h["from"] == "reason":
                ref = None
            if h["from"] == node:
                ref = h["body_ref"]
    return read_json(layout.abs(ref)) if ref else {}


def decisions(layout: Layout, run_id: str, pid: str) -> list[dict[str, Any]]:
    """The Orchestrator's valid answers on this path, oldest first."""
    found = [p for p in (layout.run_dir(run_id) / pid / "steer").glob("a*/out.json") if not (p.parent / "commit_failed.json").is_file()]
    return [read_json(p)["body"] for p in sorted(found, key=lambda p: int(p.parent.name[1:]))]


def build(layout: Layout, state: dict[str, Any], k: int, out: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    cur = state["current"]
    path, program = cur["path"], _program(layout, state)
    reason = _round(layout, state, "reason")
    result, note = reason["body"], reason.get("note") or {}
    check, emu = (_round(layout, state, n).get("body") or {} for n in ("check", "emulate"))
    seen = looked_at(layout, state, program)
    kept = cur.get("kept")
    return {
        "schema": bundles.IN_SCHEMA, "out": layout.rel(out),
        "task": {
            "stage": cur["stage"],
            "path": {x: path[x] for x in ("nodes", "names", "source", "sink", "other_inputs", "guessed", "focus") if path.get(x)},
            "result": {x: result[x] for x in ("verdict", "hypothesis", "no_issue_basis") if x in result},
            "note": note,
            "evidence": _evidence(result, note, check, emu, path, seen),
            **({"not_opened": {x: seen[x] for x in ("path", "other_inputs", "callers")}} if seen["recorded"] else {}),
            "asked_before": [{x: d[x] for x in ("question", "why")} for d in decisions(layout, state["run_id"], cur["path_id"])
                             if d["choice"] == "ask"],
            "earlier_version": {"reproduced": kept["reproduced"],
                                "hypothesis": read_json(layout.abs(kept["refs"]["reason"]))["body"]["hypothesis"]} if kept else None,
            "found_in_this_run": bundles.found_here(layout, state),
            "left": left(state, cfg)},
        "retry_errors": [],
        "envelope": {"schema": "snitch/steer/v1", "node": "steer", "run_id": state["run_id"], "path_id": cur["path_id"],
                     "attempt": k, "inputs": []},
    }


def errors(layout: Layout, state: dict[str, Any], body: dict[str, Any], task: dict[str, Any]) -> list[str]:
    errs = []
    have = {e["id"] for e in task["evidence"]}
    if unknown := sorted(set(body["evidence"]) - have):
        errs.append(f"evidence: not in task.evidence: {unknown}; use its ids")
    if body["choice"] == "ask" and not task["left"]["ask"]:
        errs.append("choice: no question is left on this path (task.left.ask); choose go_on, `why` can name the doubt")
    more = body.get("follow_up") or []
    if len(more) > task["left"]["follow_up"]:
        errs.append(f"follow_up: {len(more)} given, {task['left']['follow_up']} left on this path (task.left.follow_up)")
    program = _program(layout, state)
    now = (task["result"].get("hypothesis") or {}).get("defect_site")
    taken = {d["defect_site"]: d["path_id"] for d in task["found_in_this_run"]}
    taken |= {p["focus"]["site"]: p["path_id"] for p in state.get("path_queue") or [] if p.get("focus")}
    sites = [f["site"] for f in more]
    for site in sites:
        if function_at(program, site) is None:
            errs.append(f"follow_up: {site} is in no known function")
        elif site == now:
            errs.append(f"follow_up: {site} is the defect of this path itself")
        elif site in taken:
            errs.append(f"follow_up: {taken[site]} already looks at {site}")
        elif sites.count(site) > 1:
            errs.append(f"follow_up: {site} is given twice")
    return list(dict.fromkeys(errs))


def follow_ups(layout: Layout, state: dict[str, Any], body: dict[str, Any]) -> list[dict[str, Any]]:
    """Queue entries for the places it named. A path that waits in the queue and ends there is taken instead of a new one."""
    cur, program, queue = state["current"], _program(layout, state), state.get("path_queue") or []
    top = max(int(p["path_id"][1:]) for p in [cur, *queue, *state["results"]])
    calls = {e["site"]: e["callee_name"] for e in program["callgraph"]}
    out = []
    for f in body.get("follow_up") or []:
        focus = {"from_path": cur["path_id"], "site": f["site"], "what": f["what"]}
        if waiting := next((p for p in queue if p["sink"].endswith("@" + f["site"])), None):
            out.append({**waiting, "focus": focus})
            continue
        top += 1
        fn, path = function_at(program, f["site"]), cur["path"]
        assert fn is not None  # errors() refused it otherwise
        new = {k: list(path.get(k) or []) for k in ("nodes", "names", "fns", "fn_hashes")}
        if fn["id"] not in new["nodes"]:
            new["nodes"].append(fn["id"])
            new["names"].append(fn["name"])
            new["fns"].append({"fn": fn["id"], "fn_hash": fn["fn_hash"]})
            new["fn_hashes"].append(fn["fn_hash"])
        out.append({**path, **new, "path_id": path_id(top), "sink": f"{calls.get(f['site']) or 'code'}@{f['site']}", "sink_cwe": [],
                    "shape": "follow_up", "other_inputs": [], "inputs": 1, "focus": focus})
    return out
