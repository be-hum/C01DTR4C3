"""`vh eval` (SPEC 16.3): score finished or paused runs against cases with a known answer, stage by stage.

Read-only over runs/: it never starts a run, calls an agent or opens a gate (vh has no LLM, and gates are human).
A case is scored on the newest run of the same binary (by sha256); older runs are listed with their first failure.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from vh.graph.state import Layout, load
from vh.ids import utc_now
from vh.jsonio import read_json, sha256_file, write_json, write_text

STAGES = ("in_queue", "reason", "check", "emulate", "prove")
# value sets a case may expect. STOPS end a safe path properly: nothing after them is required. A defect vh reproduced
# itself goes on to handoff all the same (E36, E37)
# "other_defect": a hypothesis outside known.defect_fns, or of a type that known.defect_cwes does not list
VALUES = {"reason": {"hypothesis", "no_issue", "other_defect"}, "check": {"verified", "mismatch"},
          "emulate": {"local_trigger", "no_trigger", "not_emulatable"},
          "prove": {"confirmed", "danger_possible", "crash_only", "failed", "launch_error", "not_runnable"}}
STOPS = {("reason", "no_issue"), ("check", "mismatch"), ("emulate", "no_trigger")}
PATH_NODES = ("screen", "summarize", "reason", "check", "emulate", "steer", "handoff", "dup_checker", "gate1", "poc_writer", "normal_use", "prove",
              "recorder", "gate2")
CASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


class CaseError(ValueError):
    """A case.json that cannot be used. Message is user-facing."""


# ---- cases --------------------------------------------------------------------------------------------------------
def load_case(layout: Layout, case_id: str) -> dict[str, Any]:
    f = layout.root / "eval" / "cases" / case_id / "case.json"
    if not CASE_ID.match(case_id) or not f.is_file():
        raise CaseError(f"no such case: {case_id}")
    try:
        c = read_json(f)
    except ValueError as exc:
        raise CaseError(f"{case_id}: case.json is not JSON ({exc})") from exc
    known, exp = c.get("known"), c.get("expect")
    if not isinstance(c.get("binary"), str) or not isinstance(known, dict) or not isinstance(exp, dict):
        raise CaseError(f"{case_id}: needs `binary`, `known` and `expect`")
    for key in ("source", "sink_site"):
        if not isinstance(known.get(key), str):
            raise CaseError(f"{case_id}: known.{key} is missing")
    fns = known.get("defect_fns")
    if fns is not None and not (isinstance(fns, list) and fns and all(isinstance(f, str) for f in fns)):
        raise CaseError(f"{case_id}: known.defect_fns must be a list of function ids")
    cwes = known.get("defect_cwes")
    if cwes is not None and not (isinstance(cwes, list) and cwes and all(
            isinstance(c, str) and re.fullmatch(r"CWE-[0-9]+", c) for c in cwes)):
        raise CaseError(f"{case_id}: known.defect_cwes must be a list of CWE ids")
    if exp.get("in_queue") is not True:
        raise CaseError(f"{case_id}: expect.in_queue must be true (a case names a path that must be examined)")
    for k, v in exp.items():
        vals = v if isinstance(v, list) else [v]
        if k != "in_queue" and (k not in VALUES or not vals or not set(map(str, vals)) <= VALUES[k]):
            raise CaseError(f"{case_id}: expect.{k} = {v!r}; allowed: {sorted(VALUES.get(k, [])) or list(STAGES)}")
    return {"id": case_id, **c}


def case_ids(layout: Layout) -> list[str]:
    return sorted(p.parent.name for p in (layout.root / "eval" / "cases").glob("*/case.json"))


# ---- one run ------------------------------------------------------------------------------------------------------
def _rank(layout: Layout, run_id: str, known: dict[str, Any]) -> tuple[int, str] | None:
    """1-based queue position of the first path with the known source and sink that visits known.path in order.
    The known source may also be one of the entry's `other_inputs`: the sink is examined with it in view."""
    f = layout.run_dir(run_id) / "paths.json"
    if not f.is_file():
        return None
    for i, p in enumerate(read_json(f), 1):
        if p["sink"].split("@", 1)[-1] != known["sink_site"]:
            continue
        for way in (p, *p.get("other_inputs", [])):
            nodes = iter(way["nodes"])
            if way["source"] == known["source"] and all(want in nodes for want in known.get("path", [])):
                return i, p["path_id"]
    return None


def _value(node: str, body: dict[str, Any], edge: str) -> str:
    """`edge` is the transition the run took. check is scored by it, so that the grader never judges claims by a rule of its
    own: a claim code could not decide does not refute (SPEC 7.2, 9.5), and older runs keep the rule they were made with."""
    if body.get("commit_failed"):
        return "error"
    if node == "check":
        return "verified" if edge == "E12" else "mismatch"
    return body["result"] if node == "emulate" else body["verdict"]


def _inside(program: dict[str, Any], site: str, fns: list[str]) -> bool:
    """Whether address `site` lies in one of the functions."""
    prog, _, at = site.partition("!")
    size = {f["id"]: f["size"] for f in program["functions"]}
    return any(f.partition("!")[0] == prog and 0 <= int(at, 16) - int(f.partition("!")[2], 16) < max(size.get(f, 0), 1)
               for f in fns)


def _known_defect(layout: Layout, run_id: str, hyp: dict[str, Any], known: dict[str, Any]) -> bool:
    """Whether the hypothesis is about the defect of the case. One function can hold several defects, so the type counts too."""
    fns, cwes = known.get("defect_fns"), known.get("defect_cwes")
    if cwes and hyp["cwe"] not in cwes:
        return False
    return not fns or _inside(read_json(layout.run_dir(run_id) / "program.json"), hyp["defect_site"], fns)


def _reached(layout: Layout, s: dict[str, Any], pid: str, known: dict[str, Any]) -> tuple[dict[str, str], set[str]]:
    """Last value of each stage on this path, and the stages whose stop value did not stop it.
    A new attempt of a stage drops the later stages of the old attempt."""
    got: dict[str, str] = {}
    went_on: set[str] = set()
    # after several proofs on one path the outputs its verdict rests on count, not the last ones
    basis = next((r["basis"] for r in s["results"] if r["path_id"] == pid and r.get("basis")), {})
    for h in s["history"]:
        n = h["from"]
        if n in basis and h["body_ref"] != basis[n]:
            continue
        if h["path_id"] == pid and n in VALUES:
            for later in STAGES[STAGES.index(n):]:
                got.pop(later, None)
                went_on.discard(later)
            body = read_json(layout.abs(h["body_ref"]))["body"]
            got[n] = _value(n, body, h["edge"])
            if got[n] == "hypothesis" and not _known_defect(layout, s["run_id"], body.get("hypothesis") or {}, known):
                got[n] = "other_defect"
            if (n, got[n]) in STOPS and (h["to"] == "handoff" or h["edge"] in ("E43", "E45")):
                went_on.add(n)
        elif h["path_id"] == pid and n == "steer" and h["to"] == "handoff":
            went_on |= {x for x, v in got.items() if (x, v) in STOPS}  # an earlier version goes on (E50, E60)
    cur = s.get("current") or {}
    if cur.get("path_id") == pid and s["node"] in PATH_NODES and not any(r["path_id"] == pid for r in s["results"]):
        at = PATH_NODES.index(s["node"])  # a retry is under way: what it is about to redo does not count
        if s["node"] == "steer":  # judged now: a refuted hypothesis may be asked about again, a proof is there
            at = PATH_NODES.index("check" if cur.get("refuted") else "recorder" if cur["stage"] in ("proof", "notes") else "steer")
        got = {n: v for n, v in got.items() if PATH_NODES.index(n) < at}
    return got, went_on


def _safe(exp: dict[str, Any]) -> bool:
    """The case expects its path to be dropped: the last stage it names may only end in a stop."""
    last = [n for n in STAGES[1:] if n in exp][-1:]
    return any(all((n, v) in STOPS for v in (exp[n] if isinstance(exp[n], list) else [exp[n]])) for n in last)


def score_run(layout: Layout, case: dict[str, Any], run_id: str) -> dict[str, Any]:
    s = load(layout, run_id)
    exp = case["expect"]
    out: dict[str, Any] = {"run": run_id, "status": s["status"], "stages": {}, "rank": None, "path_id": None,
                           "first_fail": None}
    st = out["stages"]

    def mark(stage: str, result: str, value: Any = None) -> None:
        st[stage] = {"result": result, "expected": exp.get(stage), "actual": value}

    def finish(rest: str) -> dict[str, Any]:
        for name in STAGES:
            if name in exp and name not in st:
                mark(name, rest)
        results = {x["result"] for x in st.values()}
        out["overall"] = "fail" if out["first_fail"] else "wait" if "wait" in results else \
            "incomplete" if out.get("ended") else "pass"
        return out

    hit = _rank(layout, run_id, case["known"])
    if hit is None:
        if s["path_queue"] is None:  # classify..enumerate has not finished
            if s["status"] in ("failed", "done", "ask_user"):
                out["first_fail"] = s["node"] if s["node"] != "END" else "classify"
                return finish("skip")
            return finish("wait")
        out["first_fail"] = "in_queue"
        mark("in_queue", "fail", False)
        return finish("skip")
    out["rank"], out["path_id"] = hit
    mark("in_queue", "pass", True)
    got, went_on = _reached(layout, s, out["path_id"], case["known"])
    end = next((r for r in s["results"] if r["path_id"] == out["path_id"]), None)
    for name in STAGES[1:]:
        if name not in got:
            continue
        want = exp.get(name)
        if want is None:
            mark(name, "info", got[name])  # not part of this case's expectation; shown only
            if (name, got[name]) in STOPS and end and name not in went_on:
                out["first_fail"] = name  # the path ended here although the case expects a later stage
                return finish("skip")
            continue
        ok = got[name] in (want if isinstance(want, list) else [want])
        mark(name, "pass" if ok else "fail", got[name])
        if not ok:
            out["first_fail"] = name
            return finish("skip")
        if got[name] == "other_defect":  # allowed here (a fixed build): later stages judge that other defect, not this case
            return finish("n/a")
        if end and (name, got[name]) in STOPS and name not in went_on:
            return finish("n/a")
    if went_on and _safe(exp):
        out["first_fail"] = "handoff"  # vh reproduced a defect on a path that should have been dropped
        return finish("skip")
    if end and any(n in exp and n not in got for n in STAGES[1:]):
        if end["verdict"] == "error":
            out["first_fail"] = end["stage"]  # e.g. summarize or poc_writer gave up
        else:
            out["ended"] = f"{end['verdict']} at {end['stage']}"  # e.g. a human rejected gate1
        return finish("skip")
    if s["status"] == "failed" and s["node"] in PATH_NODES and (s.get("current") or {}).get("path_id") == out["path_id"]:
        out["first_fail"] = s["node"]
        return finish("skip")
    return finish("wait")


# ---- report -------------------------------------------------------------------------------------------------------
def _runs_by_sha(layout: Layout) -> dict[str, list[str]]:
    by: dict[str, list[str]] = {}
    for rid in sorted((d.name for d in layout.runs.glob("r*") if layout.state_file(d.name).is_file()), reverse=True):
        by.setdefault(load(layout, rid)["target"]["sha256"], []).append(rid)  # ids start with the time: newest first
    return by


def evaluate(layout: Layout, only: str | None = None) -> dict[str, Any]:
    runs = _runs_by_sha(layout)
    rows = []
    for cid in [only] if only else case_ids(layout):
        row: dict[str, Any] = {"case": cid}
        rows.append(row)
        try:
            case = load_case(layout, cid)
        except CaseError as exc:
            if only:
                raise
            row.update(overall="bad_case", detail=str(exc))
            continue
        binary = layout.root / case["binary"]  # an absolute path stays absolute
        if not binary.is_file():
            row.update(overall="no_binary", detail=case["binary"])
            continue
        ids = runs.get(sha256_file(binary), [])
        if not ids:
            row.update(overall="no_run", detail=f"vh run {case['binary']}")
            continue
        scored = [score_run(layout, case, r) for r in ids]
        row.update(scored[0], earlier=[{k: x[k] for k in ("run", "overall", "first_fail")} for x in scored[1:]])
    return {"schema": "snitch/eval/v1", "at": utc_now(), "cases": rows}


def table(rep: dict[str, Any]) -> str:
    head = ["case", *STAGES, "overall", "first_fail", "earlier", "run"]
    lines = [head]
    for r in rep["cases"]:
        cells = []
        for name in STAGES:
            x = r.get("stages", {}).get(name)
            if x is None:
                cells.append("-")
            elif name == "in_queue" and x["result"] == "pass":
                cells.append(f"pass(#{r['rank']})")
            elif x["actual"] in (None, False):
                cells.append(x["result"])
            else:
                cells.append(f"{x['result']}({x['actual']})")
        old = r.get("earlier") or []
        lines.append([r["case"], *cells, r["overall"], r.get("first_fail") or r.get("ended") or "-",
                      f"{sum(x['overall'] == 'pass' for x in old)}/{len(old)} pass" if old else "-",
                      r.get("run") or r.get("detail", "-")])
    width = [max(len(str(row[i])) for row in lines) for i in range(len(head))]
    return "\n".join("  ".join(str(c).ljust(w) for c, w in zip(row, width)).rstrip() for row in lines) + "\n"


def report(layout: Layout, only: str | None = None) -> tuple[dict[str, Any], str]:
    """Evaluate, write eval/reports/<at>.json and .txt; return the CLI line and the table."""
    rep = evaluate(layout, only)
    stem = layout.root / "eval" / "reports" / re.sub(r"[^0-9TZ]", "", rep["at"])
    txt = table(rep)
    write_json(Path(f"{stem}.json"), rep)
    write_text(Path(f"{stem}.txt"), txt)
    counts: dict[str, int] = {}
    for r in rep["cases"]:
        counts[r["overall"]] = counts.get(r["overall"], 0) + 1
    return {"ok": True, "report": layout.rel(Path(f"{stem}.json")), "cases": len(rep["cases"]),
            **dict(sorted(counts.items()))}, txt
