"""enumerate (SPEC 9.4): source -> sink paths over the call graph, ranked deterministically.

Shapes:
- down:   the function holding the source call reaches the sink function along call edges (or is it).
- updown: a pivot reaches the source function within `up_depth` calls and the sink function too
          (e.g. a handler calls read_packet() and later parse()); nodes = [S .. pivot .. K]. The pivot may hold the
          sink itself (the handler copies what read_packet() returned); then nodes = [S .. pivot].
One path per (source site, sink site): the shortest (BFS over sorted edges), ties broken lexicographically. Paths to
the same sink then become one queue entry: the best one leads and names the others in `other_inputs`, so a sink that
many inputs reach is examined once, with all of them in view.

Sinks that no direct call chain reaches get at most one more path, over calls through function pointers guessed by
ingest (`program["pointers"]`). Such a path lists them in `guessed` and ranks lower; nothing treats them as proven.
Each viewpoint (views.py) is ranked by itself and has its own number of places, so none pushes out another.
main's arguments reach nearly everything by calls alone, so they too only give a path, one, to sinks no other input has.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from vh.ids import path_id
from vh.jsonio import read_json, write_json
from vh.kb import store
from vh.nodes.mark import load_rules

MAX_OTHERS = 8  # listed in one queue entry besides its own path


def _adjacency(program: dict[str, Any], guessed: bool = False) -> dict[str, list[str]]:
    adj: dict[str, set[str]] = defaultdict(set)
    if guessed:
        for e in program.get("pointers", []):
            adj[e["caller"]].add(e["callee"])
    for e in program["callgraph"]:
        if e["kind"] in ("direct", "cross_binary") and e["callee"] and e["callee"] != e["caller"]:
            adj[e["caller"]].add(e["callee"])
    return {k: sorted(v) for k, v in adj.items()}


def _bfs(adj: dict[str, list[str]], start: str, limit: int) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Shortest path (lexicographically first among equals) and number of shortest paths, capped at 100."""
    best: dict[str, list[str]] = {start: [start]}
    count: dict[str, int] = {start: 1}
    q = deque([start])
    while q:
        u = q.popleft()
        if len(best[u]) >= limit:
            continue
        for v in adj.get(u, []):
            if v not in best:
                best[v] = best[u] + [v]
                count[v] = count[u]
                q.append(v)
            elif len(best[v]) == len(best[u]) + 1:
                count[v] = min(100, count[v] + count[u])
    return best, count


def _candidates(program: dict[str, Any], marks: dict[str, Any], ecfg: dict[str, Any], rules: dict[str, Any],
                adj: dict[str, list[str]]) -> list[dict[str, Any]]:
    max_depth, up_depth, w = int(ecfg["max_depth"]), int(ecfg["up_depth"]), ecfg["weights"]
    flow = float(w.get("flow", 0.0))  # absent in runs made before the setting: their order stays as it was
    radj: dict[str, list[str]] = defaultdict(list)
    for u, vs in adj.items():
        for v in vs:
            radj[v].append(u)
    hashes = {f["id"]: f["fn_hash"] for f in program["functions"]}
    names = {f["id"]: f["name"] for f in program["functions"]}
    sinks_by_fn: dict[str, list[dict]] = defaultdict(list)
    for s in marks["sinks"]:
        sinks_by_fn[s["fn"]].append(s)
    check_fns = {c["fn"] for c in marks["checks"]}
    wrapped = {(s["fn"], s["via"].partition(":")[2]) for s in marks["sources"] if s["via"].startswith("wrapper:")}
    once: set[tuple[str, str]] = set()

    cands: dict[tuple[str, str], dict[str, Any]] = {}

    def offer(src: dict, snk: dict, nodes: list[str], shape: str, pivot: str | None, alternates: int) -> None:
        if len(nodes) > max_depth or len(set(nodes)) != len(nodes):
            return
        key = (src["site"], snk["site"])
        rank = (len(nodes), 0 if shape == "down" else 1, nodes)
        cur = cands.get(key)
        if cur is None or rank < cur["_rank"]:
            cands[key] = {"_rank": rank, "src": src, "snk": snk, "nodes": nodes, "shape": shape, "pivot": pivot,
                          "alternates": alternates}

    for src in sorted(marks["sources"], key=lambda s: (s["fn"], s["site"])):
        if rules["index"]["sources"].get(src["rule"], ("", {}))[1].get("once"):
            if (src["fn"], src["rule"]) in once:
                continue
            once.add((src["fn"], src["rule"]))
        best, count = _bfs(adj, src["fn"], max_depth)
        for k, path in best.items():
            for snk in sinks_by_fn.get(k, []):
                offer(src, snk, path, "down", None, count[k] - 1)
        # updown: pivots reaching src["fn"] within up_depth
        up: dict[str, list[str]] = {src["fn"]: [src["fn"]]}
        frontier = [src["fn"]]
        for _ in range(up_depth):
            nxt = []
            for v in frontier:
                for u in sorted(radj.get(v, [])):
                    if u not in up:
                        up[u] = [u] + up[v]
                        nxt.append(u)
            frontier = nxt
        for pivot, chain in sorted(up.items()):
            if pivot == src["fn"]:
                continue
            pb, pc = _bfs(adj, pivot, max_depth)
            for k, path in pb.items():
                # further down the chain is `down` of a nearer pivot; the pivot itself is new, unless its call of the
                # reading function already is a source of its own
                if k in chain and (k != pivot or (pivot, chain[1]) in wrapped):
                    continue
                for snk in sinks_by_fn.get(k, []):
                    offer(src, snk, list(reversed(chain)) + path[1:], "updown", pivot, pc[k] - 1)

    exposure = rules["exposure"]
    out = []
    for c in cands.values():
        n = len(c["nodes"])
        length = 1.0 if max_depth <= 1 else 1 - (n - 1) / (max_depth - 1)
        nocheck = 0.0 if any(f in check_fns for f in c["nodes"]) else 1.0
        score = round(w["risk"] * c["snk"]["risk"] + w["exposure"] * exposure.get(c["src"]["kind"], 0.0)
                      + w["length"] * length + w["nocheck"] * nocheck
                      - (flow if c["snk"].get("flow") in ("fixed", "inside") else 0.0), 4)
        fns = [{"fn": f, "fn_hash": hashes[f]} for f in c["nodes"] if f in hashes]
        out.append({
            "nodes": c["nodes"], "fns": fns, "fn_hashes": [x["fn_hash"] for x in fns],
            "names": [names.get(f, "?") for f in c["nodes"]],
            "source": f"{c['src']['rule']}@{c['src']['site']}", "source_kind": c["src"]["kind"],
            "sink": f"{c['snk']['rule']}@{c['snk']['site']}", "sink_cwe": c["snk"]["cwe"],
            "shape": c["shape"], "pivot": c["pivot"], "alternates": c["alternates"], "score": score,
        })
    return out


def _order(p: dict[str, Any]) -> tuple:
    return (-p["score"], len(p["nodes"]), p["source"], p["sink"], p["nodes"])


def _guessed(program: dict[str, Any], marks: dict[str, Any], ecfg: dict[str, Any], rules: dict[str, Any],
             have: set[str]) -> list[dict[str, Any]]:
    """The best path over guessed pointer calls for each sink without a direct one."""
    left = [s for s in marks["sinks"] if f"{s['rule']}@{s['site']}" not in have]
    if not left or not program.get("pointers"):
        return []
    direct = _adjacency(program)
    ptr = {(e["caller"], e["callee"]): e for e in program["pointers"]}
    best: dict[str, dict[str, Any]] = {}
    for p in _candidates(program, {**marks, "sinks": left}, ecfg, rules, _adjacency(program, guessed=True)):
        k = p["nodes"].index(p["pivot"]) if p["pivot"] else 0
        hops = list(zip(p["nodes"][1:k + 1], p["nodes"][:k])) + list(zip(p["nodes"][k:], p["nodes"][k + 1:]))
        used = [ptr[h] for h in hops if h[1] not in direct.get(h[0], ())]
        p["guessed"] = [{x: e[x] for x in ("caller", "callee", "site", "via")} for e in used]
        p["score"] = round(p["score"] * float(ecfg["guess_factor"]) ** len(used), 4)
        if p["sink"] not in best or _order(p) < _order(best[p["sink"]]):
            best[p["sink"]] = p
    return list(best.values())


def _from_args(program: dict[str, Any], marks: dict[str, Any], ecfg: dict[str, Any], rules: dict[str, Any],
               have: set[str]) -> list[dict[str, Any]]:
    """The best path from main's arguments for each sink without any other path."""
    mine = {**marks, "sources": [s for s in marks["sources"] if s["kind"] == "argv"],
            "sinks": [s for s in marks["sinks"] if f"{s['rule']}@{s['site']}" not in have]}
    if not mine["sources"] or not mine["sinks"]:
        return []
    best: dict[str, dict[str, Any]] = {}
    for p in sorted(_candidates(program, mine, ecfg, rules, _adjacency(program)), key=_order):
        best.setdefault(p["sink"], p)
    return [*best.values(), *_guessed(program, mine, ecfg, rules, set(best))]


def _group(paths: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per sink from ordered paths. `other_inputs` holds the best path of each other reading function and kind
    of input; `inputs` counts every input call that reaches the sink, also those not listed."""
    lead: dict[str, dict[str, Any]] = {}
    seen: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for p in paths:
        q = lead.setdefault(p["sink"], p)
        key = (p["nodes"][0], p["source"].split("@", 1)[0])
        if q is p:
            p["other_inputs"], p["inputs"] = [], 1
        else:
            q["inputs"] += 1
            if key not in seen[p["sink"]] and len(q["other_inputs"]) < MAX_OTHERS:
                q["other_inputs"].append({k: p[k] for k in ("source", "source_kind", "nodes", "names", "guessed") if k in p})
        seen[p["sink"]].add(key)
    return list(lead.values())


def _ranked(program: dict[str, Any], marks: dict[str, Any], ecfg: dict[str, Any],
            rules: dict[str, Any]) -> list[dict[str, Any]]:
    """Every path to the sinks of `marks`, one entry per sink, best first."""
    calls = {**marks, "sources": [s for s in marks["sources"] if s["kind"] != "argv"]}
    out = _candidates(program, calls, ecfg, rules, _adjacency(program))
    out += _guessed(program, calls, ecfg, rules, {p["sink"] for p in out})
    out += _from_args(program, marks, ecfg, rules, {p["sink"] for p in out})
    out.sort(key=_order)
    return _group(out)


def enumerate_paths(program: dict[str, Any], marks: dict[str, Any], cfg: dict[str, Any],
                    rules: dict[str, Any]) -> list[dict[str, Any]]:
    ecfg = cfg["enumerate"]
    only = ecfg.get("only_sink")  # absent in runs made before the setting

    def queue(sinks: list[dict[str, Any]], places: int) -> list[dict[str, Any]]:
        q = _ranked(program, {**marks, "sinks": sinks}, ecfg, rules) if sinks else []
        return [p for p in q if not only or p["sink"].endswith("@" + only)][:places]

    out = queue([s for s in marks["sinks"] if "view" not in s], int(ecfg["max_paths"]))
    for view, places in (ecfg.get("views") or {}).items():  # absent in runs made before the setting
        found = {f"{s['rule']}@{s['site']}": s for s in marks["sinks"] if s.get("view") == view}
        out += [{**p, "view": view, "spots": found[p["sink"]]["spots"]} for p in queue(list(found.values()), int(places))]
    out.sort(key=_order)  # keeps the order within each viewpoint
    if only and not out:
        raise ValueError(f"enumerate.only_sink: no path ends at {only}")
    for i, p in enumerate(out, 1):
        p["path_id"] = path_id(i)
    return [{"path_id": p.pop("path_id"), **p} for p in out]


def stopped(queue: list, results: list, cfg: dict) -> list:
    """The queue as the run goes on with it: empty after a proof, if the run stops at the first one. A proof the review
    answered `no` to (it does not show the claimed result) stops nothing."""
    if cfg["graph"].get("stop_on_confirmed") and any(
            r["verdict"] == "confirmed" and (r.get("review") or {}).get("holds") != "no" for r in results):
        return []
    return queue


def run(ctx: Any) -> dict[str, Any]:
    st = ctx.state
    body: dict[str, Any] = {}
    if st["path_queue"] is None:
        run_dir = ctx.layout.run_dir(ctx.run_id)
        queue = enumerate_paths(read_json(run_dir / "program.json"), read_json(run_dir / "marks.json"), ctx.cfg,
                                load_rules())
        write_json(run_dir / "paths.json", queue)
        body["queue"] = queue
    else:
        queue = st["path_queue"]
    if queue and not stopped(queue, st["results"], ctx.cfg):
        queue = body["queue"] = []
    nxt = queue[0] if queue else None
    body["next"] = nxt
    body["missing"] = [] if nxt is None else [f for f in nxt["fns"] if not store.has_summary(ctx.layout, f["fn_hash"])]
    return body
