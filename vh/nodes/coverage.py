"""coverage (SPEC 9.8): what this run looked at, and which marked sinks it did not examine and why.

Runs once, when the path queue is empty, so that "nothing found" and "not looked at" can be told apart.
Counts only: it changes no verdict and picks no path.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from typing import Any

from vh.jsonio import read_json, write_json
from vh.kb import store
from vh.nodes.enumerate import _adjacency, enumerate_paths
from vh.nodes.mark import load_rules

REASONS = {
    "error": "a path was queued but the agents gave up on it (invalid output)",
    "stopped": "a path was queued, but the run ended before it got there (graph.stop_on_confirmed)",
    "cut": "a path exists but fell below enumerate.max_paths",
    "limits": "input can reach it, but only on a path longer than enumerate.max_depth",
    "far_input": "shares a caller with an input, but more than enumerate.up_depth calls above that input",
    "uncalled": "no caller found, not even a guessed function pointer: dead code, or a pointer set at run time",
    "no_input": "its callers are known, but none of them has anything to do with a marked input",
}
STARTUP = {"main", "_start", "entry", "_init", "_fini", "init", "fini"}


def _reach(adj: dict[str, Any], starts: Iterable[str], limit: int | None = None) -> set[str]:
    seen = set(starts)
    q = deque((s, 0) for s in sorted(seen))
    while q:
        u, d = q.popleft()
        if limit is not None and d >= limit:
            continue
        for v in adj.get(u, ()):
            if v not in seen:
                seen.add(v)
                q.append((v, d + 1))
    return seen


def _site(ref: str) -> str:
    return ref.split("@", 1)[-1]


def _views(marks: dict[str, Any], queue: list[dict[str, Any]], results: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Per further viewpoint (views.py): places found, queued and examined."""
    found = Counter(s["view"] for s in marks["sinks"] if "view" in s)
    verdict = {r["path_id"]: r["verdict"] for r in results}
    return {v: {"total": n, "queued": sum(p.get("view") == v for p in queue),
                "examined": sum(p.get("view") == v and verdict.get(p["path_id"], "error") != "error" for p in queue)}
            for v, n in sorted(found.items())}


def measure(program: dict[str, Any], marks: dict[str, Any], queue: list[dict[str, Any]],
            results: list[dict[str, Any]], cfg: dict[str, Any], rules: dict[str, Any],
            read_hashes: set[str]) -> dict[str, Any]:
    """`queue` is paths.json (every queued path), `results` the verdicts of the run. Pure."""
    seen_by_view = _views(marks, queue, results)
    marks = {**marks, "sinks": [s for s in marks["sinks"] if "view" not in s]}
    queue = [p for p in queue if "view" not in p]
    fns = [f for f in program["functions"] if not f["is_thunk"]]
    names = {f["id"]: f["name"] for f in program["functions"]}
    verdict = {r["path_id"]: r["verdict"] for r in results}
    done = [p for p in queue if verdict.get(p["path_id"], "error") != "error"]
    examined = {_site(p["sink"]) for p in done}
    queued = {_site(p["sink"]) for p in queue}
    gave_up = {_site(p["sink"]) for p in queue if verdict.get(p["path_id"]) == "error"}

    unlimited = {**cfg, "enumerate": {**cfg["enumerate"], "max_paths": 10 ** 9, "only_sink": "",
                                                 "views": {}}}
    every = enumerate_paths(program, marks, unlimited, rules) if (
        cfg["enumerate"].get("only_sink") or len(queue) >= int(cfg["enumerate"]["max_paths"])) else queue
    has_path = {_site(p["sink"]) for p in every}

    adj = _adjacency(program, guessed=True)
    radj: dict[str, list[str]] = defaultdict(list)
    for u, vs in adj.items():
        for v in vs:
            radj[v].append(u)
    # same two shapes as enumerate: below the input function, or below a caller of it within up_depth
    starts = _reach(radj, {s["fn"] for s in marks["sources"]}, int(cfg["enumerate"]["up_depth"]))
    reachable = _reach(adj, starts)
    shares_caller = _reach(adj, _reach(radj, {s["fn"] for s in marks["sources"]}))

    def why(s: dict[str, Any]) -> str:
        if s["site"] in queued:
            return "error" if s["site"] in gave_up or not cfg["graph"].get("stop_on_confirmed") else "stopped"
        if s["site"] in has_path:
            return "cut"
        if s["fn"] in reachable:
            return "limits"
        if s["fn"] in shares_caller:
            return "far_input"
        roots = [f for f in _reach(radj, [s["fn"]]) if not radj.get(f)]
        return "uncalled" if any(names.get(f) not in STARTUP for f in roots) else "no_input"

    missed = [{"sink": f"{s['rule']}@{s['site']}", "fn": s["fn"], "name": names.get(s["fn"], "?"), "risk": s["risk"],
               "why": why(s)} for s in marks["sinks"] if s["site"] not in examined]
    missed.sort(key=lambda m: (-m["risk"], m["sink"]))
    sites = {s["site"] for s in marks["sinks"]}
    loose = program.get("loose_code", [])  # absent in runs made before the op existed
    unread = [f["id"] for f in fns if f["fn_hash"] not in read_hashes]
    return {
        "functions": {"total": len(fns), "read": len(fns) - len(unread),
                      "on_examined_paths": len({n for p in done for n in p["nodes"]}),
                      "bytes_outside": sum(x["size"] for x in loose)},  # code in no function: its calls were not seen
        "sinks": {"total": len(sites), "examined": len(sites & examined),
                  "proved_safe": len(marks.get("safe", [])),  # by code in mark; not part of total
                  "missed": dict(sorted(Counter(m["why"] for m in missed).items()))},
        "paths": {"found": len(every), "queued": len(queue), "examined": len(done),
                  "inputs": sum(p.get("inputs", 1) for p in every),  # input calls joined into those paths
                  "guessed": sum(bool(p.get("guessed")) for p in queue)},
        **({"views": seen_by_view} if seen_by_view else {}),
        "sources": len({s["site"] for s in marks["sources"]}),
        "indirect_calls": sum(e["kind"] == "indirect" for e in program["callgraph"]),
        "complete": not missed and not loose and all(v["examined"] == v["total"] for v in seen_by_view.values()),
        "missed_sinks": missed,
        "loose_code": loose,
        "unread_functions": sorted(unread),
    }


def run(ctx: Any) -> dict[str, Any]:
    d = ctx.layout.run_dir(ctx.run_id)
    program = read_json(d / "program.json")
    read = {f["fn_hash"] for f in program["functions"] if store.has_summary(ctx.layout, f["fn_hash"])}
    queue = read_json(d / "paths.json")
    first = {p["path_id"] for p in queue}
    added = {p["path_id"]: p for h in ctx.state["history"] for p in (h.get("facts") or {}).get("follow_up") or []}
    queue += [p for i, p in added.items() if i not in first]  # paths the Orchestrator added
    aside = [{"path_id": w["current"]["path_id"], "verdict": "waiting"} for w in ctx.state.get("waiting") or []]  # looked at already
    res = measure(program, read_json(d / "marks.json"), queue, [*ctx.state["results"], *aside], ctx.cfg,
                  load_rules(), read)
    write_json(d / "coverage.json", {**res, "reasons": REASONS})
    lists = ("missed_sinks", "unread_functions", "loose_code")
    return {"coverage_json": ctx.layout.rel(d / "coverage.json"), **{k: v for k, v in res.items() if k not in lists}}
