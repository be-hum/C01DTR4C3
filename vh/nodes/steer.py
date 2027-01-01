"""What the Orchestrator judges after each stage, and what code makes of its answer (SPEC 7.6).

Did the stage do what it is for, and if not: is its result wrong, incomplete, or did the test itself not take place? It reads
records only. Code lists what is known as `evidence` with ids, the answer has to cite them, and it can only pick among `moves`,
the transitions that are open now.
"""
from __future__ import annotations

import json
import math
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from vh.graph import gain
from vh.graph.edges import PROVED
from vh.graph.state import Layout
from vh.ids import path_id
from vh.jsonio import read_json
from vh.kb import records
from vh.nodes import bundles
from vh.nodes.enumerate import enumerate_paths
from vh.nodes.mark import load_rules

READS = ("decompile", "disassemble")  # Ghidra tools that show a function's code
MAX_LISTED = 40
MAX_LEFT_OUT = 80  # places without a look, most risky first
MAX_CODE = 8000    # characters of a script or PoC
PROOF_ELSEWHERE = ("verdict", "conditions", "runs", "summary", "danger", "evidence_dir", "inputs", "nonce_ids", "snapshot_id")
SHOWED = ("crash_only", *PROVED)  # verdicts of a proof in which the attack had an effect
WIDE_DEPTH = 24    # calls, when a named place is searched for beyond the run's own limits


PURPOSE = {
    "hypothesis": "A defect somebody else could test: input an attacker controls reaches it with the size or value it needs, and the "
                  "record shows that, by claims the binary confirms or by a reproduction that ran.",
    "no_issue": "The stated basis rules out a defect on the whole path, for every input that reaches the sink.",
    "proof": "The defect of the hypothesis, and no other cause, makes the target do what the verdict says. A failure speaks against "
             "the defect only when the target ran and the input got to it.",
    "notes": "The lesson agrees with the grade and with what was seen, and would help with other code.",
    "order": "The paths looked at first are those through which an attacker would end up with the most.",
    "survey": "Nothing that deserved a look was left out only because of a limit or the ranking.",
}


def moves(state: dict[str, Any], cfg: dict[str, Any], reproduced: bool = False) -> dict[str, str]:
    """What `choice` may be now, and what each does. Limits only take moves away; `go_on` is always there."""
    cur, g = state["current"], cfg["graph"]
    stage, stages = cur["stage"], g.get("stages") is True
    back = not stages or cur.get("returned", 0) < g["N_RETURN"]
    earlier = ("the version from before your question goes on" if cur.get("kept")
               else "the earlier proof of this path stands as its result" if cur.get("proof") else None)
    if stage == "notes":
        out = {"go_on": "the notes go to the human at gate 2"}
        if back and cur.get("renoted", 0) < g["N_NOTE"]:
            out["redo"] = "the notes are written again; `question` names what is wrong"
        return out
    if stage == "proof":
        out = {"go_on": "no further try: the best proof of this path is recorded with the verdict code gave it"}
        if back and cur["attempt"]["prove"] < g["N_PROVE"]:
            out["redo"] = "another PoC for the same hypothesis; `question` names what has to change (launch, environment, input, marker)"
            if cur.get("verdict") in SHOWED:
                out["deeper"] = "another PoC that starts from the effect just shown; `question` names what to try with it"
    else:
        out = {"go_on": earlier or "no_issue stands" if stage == "no_issue" else
               earlier or "it is recorded as rejected" if cur.get("refuted") else "the hypothesis goes to the web search and gate 1"}
        if stages and back and stage == "hypothesis" and not reproduced and cur.get("fixed", 0) < g["N_FIX"]:
            out["fix_repro"] = ("only the reproduction script is written again, hypothesis and claims stay (cheap); `question` names what "
                                "kept it from testing the defect")
    if back and cur.get("asked", 0) < g["N_ASK"]:
        if stages and stage == "hypothesis" and reproduced and not cur.get("refuted"):
            out["deeper"] = ("the hypothesis stage starts from the effect vh reproduced and finds out what can be done with it (a whole "
                             "round); `question` names what to try")
        out["ask"] = "back to the hypothesis stage with `question` (a whole round" + (", gate 1 included)" if stage == "proof" else ")")
        if stages and stage != "proof":
            out["summary"] = "the functions in `functions` are summarized again first, then a whole hypothesis round"
    return out


def _extra_left(layout: Layout, state: dict[str, Any], cfg: dict[str, Any]) -> int | None:
    """New paths the whole run may still open for named places. None: a run made before there was such a limit."""
    if "EXTRA_SHARE" not in cfg["graph"]:
        return None
    f = layout.run_dir(state["run_id"]) / "paths.json"
    ranked = len(read_json(f)) if f.is_file() else 0
    return max(0, max(cfg["graph"]["N_FOLLOW_UP"], math.ceil(cfg["graph"]["EXTRA_SHARE"] * ranked)) - state.get("extra", 0))


def left(layout: Layout, state: dict[str, Any], cfg: dict[str, Any]) -> dict[str, int]:
    """A follow-up path opens no further ones, so a run always ends."""
    cur, g = state["current"], cfg["graph"]
    n = 0 if cur["path"].get("focus") or cur["stage"] == "notes" else max(0, g["N_FOLLOW_UP"] - cur.get("followed", 0))
    return {"follow_up": n, **({"follow_up_in_run": extra} if (extra := _extra_left(layout, state, cfg)) is not None else {}),
            **({"returns": max(0, g["N_RETURN"] - cur.get("returned", 0))} if g.get("stages") else {})}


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


def _tail(text: Any, limit: int) -> str:
    text = str(text or "").strip()
    return text if len(text) <= limit else "[...] " + text[-limit:]


def _repro_says(rep: dict[str, Any] | None) -> list[tuple[str, str]]:
    """The reproduction with what each run printed: the output can show why a test did not count, also when code's reason is off."""
    if not rep:
        return [("repro", "no reproduction was handed in")]
    out = [("repro", "vh reproduced it on a fresh machine" if rep.get("reproduced") else f"not reproduced: {rep.get('why')}")]
    if not rep.get("reproduced"):
        for i, r in enumerate(rep.get("runs") or [], 1):
            out.append((f"repro_run:{i}", f"{r['run']}: exit {'none, stopped at the time limit' if r.get('exit') is None else r['exit']}, "
                        f"target {'started' if r.get('target_started') else 'not seen to start'}, {len(r.get('events') or [])} events; "
                        f"printed: {_tail(r.get('output_tail'), 1200)}"))
    return out + [(f"faked:{i}", x) for i, x in enumerate(rep.get("faked") or [], 1)]


def _evidence(result: dict[str, Any], note: dict[str, Any], check: dict[str, Any], emu: dict[str, Any], path: dict[str, Any],
              seen: dict[str, Any]) -> list[dict[str, str]]:
    out: list[tuple[str, str]] = []
    args = {c["id"]: c.get("args") for c in result.get("claims", [])}
    for c in check.get("claims", []):
        actual = f", actual {json.dumps(c['actual'], sort_keys=True)}" if c.get("result") == "mismatch" and "actual" in c else ""
        out.append((f"claim:{c['id']}", f"{c['result']}: {c['type']} {json.dumps(args.get(c['id']), sort_keys=True)}{actual}"
                    + (f" ({c['why']})" if c.get("why") else "")))
    if result["verdict"] == "hypothesis":
        out += _repro_says(check.get("repro"))
        stop = f"; stopped: {json.dumps(emu['stop'], sort_keys=True)}" if emu.get("stop") else ""
        out.append(("emulation", f"{emu.get('result', 'not run')}" + (f": {emu['why']}" if emu.get("why") else "") + stop))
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
    return _listed(out)


def _listed(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"id": i, "says": text} for i, text in pairs]


def _proof_evidence(prove: dict[str, Any], poc_note: dict[str, Any], rep: dict[str, Any] | None) -> list[dict[str, str]]:
    summ = prove.get("summary") or {}
    out = [("verdict", f"{prove['verdict']}, given by code" + (f": {summ['reason']}" if summ.get("reason") else ""))]
    for r in prove.get("runs") or []:
        facts = {k: _tail(v, 800) if isinstance(v, str) else v for k, v in r.items() if k not in ("run", "nonce") and v not in (None, [], "")}
        out.append((f"run:{r['run']}", _tail(json.dumps(facts, sort_keys=True, ensure_ascii=False), 3000)))
    out += [(f"warning:{i}", str(w)) for i, w in enumerate(summ.get("warnings") or [], 1)]
    out += [(f"danger:{i}", str(w)) for i, w in enumerate(prove.get("danger") or [], 1)]
    out += [(f"tried:{i}", x) for i, x in enumerate(poc_note.get("rejected") or [], 1)]
    out += [(f"open:{i}", x) for i, x in enumerate(poc_note.get("open_questions") or [], 1)]
    return _listed(out + _repro_says(rep)[:1])


def _review_evidence(cur: dict[str, Any]) -> list[dict[str, str]]:
    r = cur.get("review")
    return _listed([("review", f"another model reviewed the proof: holds={r['holds']}. {r['why']}"),
                    *((f"relies_on:{i}", x) for i, x in enumerate(r["relies_on"], 1))]) if r else []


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
    """The Orchestrator's valid answers on this path, oldest first, each with the `stage` it was about."""
    found = [p for p in (layout.run_dir(run_id) / pid / "steer").glob("a*/out.json") if not (p.parent / "commit_failed.json").is_file()]
    return [{**read_json(p)["body"], "stage": read_json(p.parent / "in.json")["task"]["stage"]}
            for p in sorted(found, key=lambda p: int(p.parent.name[1:]))]


def _latest(layout: Layout, state: dict[str, Any], node: str) -> dict[str, Any]:
    p = bundles.latest_out(layout, state["run_id"], state["current"]["path_id"], node)
    return read_json(p) if p else {}


def _hypothesis_task(layout: Layout, state: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    path = state["current"]["path"]
    reason = _round(layout, state, "reason")
    result, note = reason["body"], reason.get("note") or {}
    check, emu = (_round(layout, state, n).get("body") or {} for n in ("check", "emulate"))
    seen = looked_at(layout, state, _program(layout, state))
    rep = check.get("repro") or {}
    return {"moves": moves(state, cfg, rep.get("reproduced") is True),
            "result": {x: result[x] for x in ("verdict", "hypothesis", "no_issue_basis") if x in result},
            "note": note,
            "evidence": _evidence(result, note, check, emu, path, seen),
            **({"repro_script": result["repro"]["script"][:MAX_CODE]} if result.get("repro") and not rep.get("reproduced") else {}),
            **({"not_opened": {x: seen[x] for x in ("path", "other_inputs", "callers")}} if seen["recorded"] else {})}


def _proof_task(layout: Layout, state: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    ho, poc = _latest(layout, state, "handoff")["body"], _latest(layout, state, "poc_writer")
    prove, best = _latest(layout, state, "prove")["body"], state["current"].get("proof")
    return {"moves": moves(state, cfg),
            "result": {"verdict": prove["verdict"], "hypothesis": {k: v for k, v in ho["hypothesis"].items() if k != "explanation"},
                       "proof": {k: v for k, v in prove.items() if k not in PROOF_ELSEWHERE},
                       "poc": {k: {**v, "code": v["code"][:MAX_CODE]} if k in ("trigger", "benign") else v for k, v in poc["body"].items()}},
            "note": poc.get("note") or {},
            "evidence": _proof_evidence(prove, poc.get("note") or {}, ho.get("repro")) + _review_evidence(state["current"]),
            **({"best_so_far": best["verdict"]} if best else {})}


def _notes_task(layout: Layout, state: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    rec, facts = _latest(layout, state, "recorder"), records.recorder_task(layout, state)
    p = bundles.basis_out(layout, state, "reason")
    hyp = (read_json(p)["body"].get("hypothesis") or {}) if p else {}
    seen = [("grade", str(facts["final_grade"])), ("ended", str(facts["ended"])), ("hypothesis", str(hyp.get("summary", "")))]
    if cause := state["current"].get("cause"):
        seen.append(("cause", f"{cause['finding']}: {cause['cause']}"))
    if other := state["current"].get("other_defect"):
        seen.append(("other_defect", f"the proof went through this one instead: {json.dumps(other, sort_keys=True, ensure_ascii=False)}"))
    if p := bundles.basis_out(layout, state, "prove"):
        seen += [(e["id"], e["says"]) for e in _proof_evidence(read_json(p)["body"], {}, None) if e["id"] != "repro"]
    return {"moves": moves(state, cfg), "result": rec["body"], "note": rec.get("note") or {}, "evidence": _listed(seen)}


def build(layout: Layout, state: dict[str, Any], k: int, out: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    cur = state["current"]
    path, stage, kept = cur["path"], cur["stage"], cur.get("kept")
    of_stage = {"proof": _proof_task, "notes": _notes_task}.get(stage, _hypothesis_task)(layout, state, cfg)
    return _input(state, "steer", cur["path_id"], k, layout.rel(out), {
        "stage": stage, "purpose": PURPOSE[stage],
        "path": {x: path[x] for x in ("nodes", "names", "source", "sink", "other_inputs", "guessed", "focus") if path.get(x)},
        **of_stage,
        "judged_before": [{x: d[x] for x in ("stage", "finding", "cause", "choice", "question", "why", "attacker") if x in d}
                          for d in decisions(layout, state["run_id"], cur["path_id"])],
        **({"earlier_version": {"reproduced": kept["reproduced"],
                                "hypothesis": read_json(layout.abs(kept["refs"]["reason"]))["body"]["hypothesis"]}}
           if kept and stage in ("hypothesis", "no_issue") else {}),
        "found_in_this_run": bundles.found_here(layout, state),
        "left": left(layout, state, cfg)})


def _input(state: dict[str, Any], node: str, scope: str, k: int, out: str, task: dict[str, Any]) -> dict[str, Any]:
    return {"schema": bundles.IN_SCHEMA, "out": out, "task": task, "retry_errors": [],
            "envelope": {"schema": f"snitch/{node}/v1", "node": node, "run_id": state["run_id"], "path_id": scope,
                         "attempt": k, "inputs": []}}


def build_survey(layout: Layout, state: dict[str, Any], k: int, out: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """The end of the run: what was left out and why, next to what was found."""
    cov = read_json(layout.run_dir(state["run_id"]) / "coverage.json")
    missed = cov["missed_sinks"]
    shown = [{"site": m["sink"].split("@", 1)[-1], **m} for m in missed[:MAX_LEFT_OUT]]  # `site`: as `follow_up` wants it
    evidence = [(f"left_out:{why}", f"{n} calls: {cov['reasons'].get(why, why)}") for why, n in cov["sinks"]["missed"].items()]
    named = state.get("unopened") or []
    if named:
        evidence.append(("left_out:named", f"{len(named)} places you named earlier got no path, because the run had opened as many as it may: "
                         "see named_earlier"))
    evidence += [(f"result:{r['path_id']}", r["verdict"] + (f", {r['cause']['finding']}: {r['cause']['cause'][:300]}" if r.get("cause") else ""))
                 for r in state["results"] if r["verdict"] not in ("no_issue", "same_defect")]
    return _input(state, "survey", "_run", k, layout.rel(out), {
        "stage": "survey", "purpose": PURPOSE["survey"],
        "result": {k: cov[k] for k in ("functions", "sinks", "paths", "sources", "indirect_calls")},
        "evidence": _listed(evidence), "left_out": shown, "left_out_not_shown": len(missed) - len(shown),
        **({"named_earlier": named} if named else {}),
        "found_in_this_run": bundles.found_here(layout, state), "left": {"follow_up": cfg["graph"]["N_SURVEY"]}})


def build_order(layout: Layout, state: dict[str, Any], k: int, out: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """The start of the run: the whole queue as code ranked it, before any model has read a function."""
    t = state["target"]
    mode = Path(t["input_path"]).stat().st_mode if Path(t["input_path"]).is_file() else 0
    return _input(state, "order", "_run", k, layout.rel(out), {
        "stage": "order", "purpose": PURPOSE["order"],
        "program": {"file": Path(t["input_path"]).name, **{x: t[x] for x in ("product", "version") if t.get(x)},
                    "runs_with_owner_rights": bool(mode & 0o6000), **bundles._program_hints(layout, state)},
        "queue": [{**{x: p[x] for x in ("path_id", "source", "sink", "sink_cwe", "view") if p.get(x)}, "functions": p["names"],
                   **({"inputs": p["inputs"]} if p.get("inputs", 0) > 1 else {}), **({"guessed": True} if p.get("guessed") else {})}
                  for p in state["path_queue"]],
        "left": {"first": cfg["graph"]["N_FIRST"]}})


def errors(layout: Layout, state: dict[str, Any], body: dict[str, Any], task: dict[str, Any], cfg: dict[str, Any]) -> list[str]:
    if state["node"] == "order":
        return _order_errors(body, task)
    errs = []
    have = {e["id"] for e in task["evidence"]}
    if unknown := sorted(set(body["evidence"]) - have):
        errs.append(f"evidence: not in task.evidence: {unknown}; use its ids")
    if "moves" in task:  # not the survey
        errs += _move_errors(state, body, task, cfg)
    more = body.get("follow_up") or []
    if len(more) > task["left"]["follow_up"]:
        errs.append(f"follow_up: {len(more)} given, {task['left']['follow_up']} left (task.left.follow_up)")
    program = _program(layout, state)
    now = (task["result"].get("hypothesis") or {}).get("defect_site")
    taken = {d["defect_site"]: d["path_id"] for d in task["found_in_this_run"]}
    taken |= {p["focus"]["site"]: p["path_id"] for p in [*(state.get("path_queue") or []), *_set_aside(state)] if p.get("focus")}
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


def _order_errors(body: dict[str, Any], task: dict[str, Any]) -> list[str]:
    errs, room = [], task["left"]["first"]
    if unknown := sorted(set(body["first"]) - {p["path_id"] for p in task["queue"]}):
        errs.append(f"first: not in task.queue: {unknown}")
    if len(body["first"]) > room:
        errs.append(f"first: {len(body['first'])} given, at most {room} (task.left.first); the others keep their place")
    return errs


def _attacker_errors(state: dict[str, Any], body: dict[str, Any], task: dict[str, Any]) -> list[str]:
    """Code cannot tell what an attacker gains, only whether the statement fits what it saw itself."""
    cur, says = state["current"], body.get("attacker")
    stage, verdict = task["stage"], task["result"].get("verdict")
    if not (stage in ("hypothesis", "proof") or stage == "notes" and cur.get("other_defect")):
        return []
    if says is None:
        return ["attacker: is required: what the attacker ends up with"]
    errs = []
    seen = bool(cur.get("reproduced")) or (verdict if stage == "proof" else cur.get("final_grade")) in SHOWED \
        or (cur.get("proof") or {}).get("verdict") in SHOWED
    if says["firm"] == "shown" and not seen:
        errs.append("attacker/firm: vh saw no effect itself, neither in a reproduction nor in a proof: inferred or open")
    if says["stop"]["by"] == "end" and says["firm"] != "shown":
        errs.append("attacker/stop: the end is reached only when the result itself was shown: obstacle, or not_yet")
    if stage == "proof" and body["choice"] == "go_on" and says["stop"]["by"] == "not_yet" and "deeper" in task["moves"]:
        errs.append("attacker/stop: something is left to try and the limits allow it: choose deeper, or name the obstacle")
    return errs


def _move_errors(state: dict[str, Any], body: dict[str, Any], task: dict[str, Any], cfg: dict[str, Any]) -> list[str]:
    errs, choice, finding = [], body["choice"], body.get("finding")
    if choice not in task["moves"]:
        errs.append(f"choice: {choice} is not open now (limits, or another stage); task.moves: {sorted(task['moves'])}. "
                    "With go_on, `cause` and `why` can name the doubt")
    if choice == "summary":
        known = {f["fn"] for f in state["current"]["path"].get("fns") or []}
        if unknown := sorted(set(body["functions"]) - known):
            errs.append(f"functions: not on this path: {unknown}; use ids from task.path.nodes")
        if len(body["functions"]) > cfg["graph"]["summarize_batch"]:
            errs.append(f"functions: at most {cfg['graph']['summarize_batch']}")
    if cfg["graph"].get("stages") is not True:
        return errs
    errs += _attacker_errors(state, body, task)
    if finding is None:
        return [*errs, "finding: is required"]
    failed = (state["current"].get("refuted") if task["stage"] == "hypothesis" else
              task["result"]["verdict"] in ("failed", "launch_error", "not_runnable") if task["stage"] == "proof" else False)
    if finding == "fulfilled" and failed:
        errs.append("finding: code did not confirm this result, so the stage did not do what it is for: wrong, incomplete or not_tested")
    if finding == "fulfilled" and choice not in ("go_on", "deeper"):
        errs.append("finding: a stage that did what it is for is not repeated: choose go_on (or deeper), or say in `finding` and `cause` what is missing")
    return errs


def facts(layout: Layout, state: dict[str, Any], node: str, body: dict[str, Any], task: dict[str, Any],
          cfg: dict[str, Any]) -> dict[str, Any] | None:
    """What code makes of a valid answer; stored with the transition, so that a replay needs no files."""
    if node == "order":
        return None
    out: dict[str, Any] = {}
    new = survey_paths(layout, state, body, cfg) if node == "survey" else follow_ups(layout, state, body)
    if new and node == "steer" and (room := _extra_left(layout, state, cfg)) is not None:
        queued = {p["path_id"] for p in state.get("path_queue") or []}
        opened = [p for p in new if p["path_id"] not in queued]  # the others were to be looked at anyway
        over = {p["path_id"] for p in opened[room:]}
        out["opened"] = len(opened) - len(over)
        if over:
            out["unopened"] = [p["focus"] for p in new if p["path_id"] in over]
        new = [p for p in new if p["path_id"] not in over]
    if new:
        out["follow_up"] = new
    if body.get("finding") not in (None, "fulfilled"):
        says = {e["id"]: e["says"] for e in task["evidence"]}
        out["evidence"] = [{"id": i, "says": says[i][:400]} for i in body["evidence"][:8]]
    if body.get("choice") == "summary":
        out["resummarize"] = [f for f in state["current"]["path"]["fns"] if f["fn"] in body["functions"]]
    return out or None


def follow_ups(layout: Layout, state: dict[str, Any], body: dict[str, Any]) -> list[dict[str, Any]]:
    """Queue entries for the places it named. A path that waits in the queue and ends there is taken instead of a new one."""
    cur, program, queue = state["current"], _program(layout, state), state.get("path_queue") or []
    top = highest_path(state)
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


def _set_aside(state: dict[str, Any]) -> list[dict[str, Any]]:
    return [w["current"]["path"] for w in state.get("waiting") or []]


def highest_path(state: dict[str, Any]) -> int:
    """The highest path number used so far."""
    return max((int(p["path_id"][1:]) for p in [state.get("current") or {}, *(state.get("path_queue") or []), *_set_aside(state), *state["results"]]
                if p.get("path_id")), default=0)


def survey_paths(layout: Layout, state: dict[str, Any], body: dict[str, Any], cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Queue entries for places that were left out: the path code finds without its limits, or else the function alone."""
    if not body.get("follow_up"):
        return []
    program, top, out = _program(layout, state), highest_path(state), []
    wide = {**cfg, "enumerate": {**cfg["enumerate"], "max_paths": 10 ** 9, "max_depth": WIDE_DEPTH, "up_depth": WIDE_DEPTH}}
    marks = read_json(layout.run_dir(state["run_id"]) / "marks.json")
    named = {u["site"]: u["from_path"] for u in state.get("unopened") or []}
    wanted = {f["site"] for f in body["follow_up"]}  # only these ends: the wide search is cheap then
    by_site = {p["sink"].split("@", 1)[-1]: p for p in enumerate_paths(
        program, {**marks, "sinks": [s for s in marks["sinks"] if s["site"] in wanted]}, wide, load_rules())}
    for f in body["follow_up"]:
        top += 1
        fn, found = function_at(program, f["site"]), by_site.get(f["site"])
        assert fn is not None  # errors() refused it otherwise
        path = found or {"nodes": [fn["id"]], "names": [fn["name"]], "fns": [{"fn": fn["id"], "fn_hash": fn["fn_hash"]}],
                         "fn_hashes": [fn["fn_hash"]], "source": "unknown", "source_kind": "unknown", "sink": f"code@{f['site']}",
                         "sink_cwe": [], "pivot": None, "alternates": 0, "score": 0.0, "other_inputs": [], "inputs": 0}
        out.append({**path, "path_id": path_id(top), "shape": "follow_up",
                    "focus": {"from_path": named.get(f["site"], "_run"), "site": f["site"], "what": f["what"]}})
    return out
