"""mark (SPEC 9.3): source / sink / check call sites from program.json and mark_rules.yaml, plus wrappers.

Import-name matching first; then small functions that make exactly one source/sink call with their own parameter
as an argument count as wrappers of that rule (depth 2), so stripped binaries that wrap libc still match.
Sinks whose arguments prove them harmless (safe_sinks.py) go to `safe` with the reason instead of `sinks`; a function
around such a call is no wrapper either.
Reads (sources with `buf_arg` and `len_arg`) are followed through functions of any size that pass both on unchanged,
and a read into a stack buffer is a sink as well unless its length is a constant inside the frame (read_bounds.py).
The arguments of main are a source without a call: its site is main's own address (`argv@<main>`).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from vh.jsonio import read_json, write_json
from vh.nodes import views
from vh.nodes.flow import annotate
from vh.nodes.read_bounds import Spec, forwards, may_overflow, open_length, spec_of
from vh.nodes.safe_sinks import NAMES, PATH, constant_path, proved_safe

RULES_FILE = Path(__file__).with_name("mark_rules.yaml")


def load_rules(path: Path = RULES_FILE) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text())
    idx: dict[str, dict[str, tuple[str, dict]]] = {"sources": {}, "sinks": {}, "checks": {}}
    for kind in idx:
        for rule in raw.get(kind, []):
            for name in [rule["name"], *rule.get("aliases", [])]:
                idx[kind][name] = (rule["name"], rule)
    return {"index": idx, "exposure": raw["exposure"], "read_overflow": raw["read_overflow"], "entry": raw["entry"],
            "raw": raw}


def library_calls(program: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    """A statically linked program has the C library inside, so its strcpy is a function like any other and no call would be
    marked. There, calls of a function with a listed name count as calls of the library. In other programs such a name
    belongs to the program itself and nothing changes. Without symbols there is no name to go by."""
    own = {f["id"].split("!")[0] for f in program["functions"]
           if f["name"] in ("__libc_start_main", "__uClibc_main") and not f["is_thunk"]}
    named = {*rules["index"]["sources"], *rules["index"]["sinks"], *rules["index"]["checks"]}
    if not own:
        return program
    return {**program, "callgraph": [
        {**e, "kind": "external", "callee": f"{e['callee_name']}@?"}
        if e["kind"] == "direct" and e["callee_name"] in named and e["site"].split("!")[0] in own else e
        for e in program["callgraph"]]}


def _site_entry(kind: str, e: dict[str, Any], rule_name: str, rule: dict[str, Any], via: str) -> dict[str, Any]:
    d = {"fn": e["caller"], "site": e["site"], "rule": rule_name, "callee": e["callee"], "via": via}
    if kind == "sources":
        d["kind"] = rule["kind"]
    elif kind == "sinks":
        d.update(cwe=rule["cwe"], risk=rule["risk"])
    return d


def find_mains(program: dict[str, Any], callsite_args: Callable[[str], list[dict[str, Any]]] | None) -> list[str]:
    """main of each program: by name, else what the start code hands to __libc_start_main, else the functions whose
    address the start code takes (may include the init and fini functions of old C libraries)."""
    ids = {f["id"] for f in program["functions"] if not f["is_thunk"]}
    named = {f["id"] for f in program["functions"] if f["name"] == "main" and f["id"] in ids}
    found = set(named)
    have = {i.split("!")[0] for i in named}
    for e in program["callgraph"]:
        pid = e["caller"].split("!")[0]
        if pid in have or e.get("callee_name") not in ("__libc_start_main", "__uClibc_main") or callsite_args is None:
            continue
        try:
            first = callsite_args(e["site"])[0]
        except Exception:  # noqa: BLE001 - unreadable start code: the next rule may still find main
            continue
        ref = first.get("addr") or (f"{pid}!{first['value']}" if first.get("origin") == "const" else None)
        hit = next((i for i in ids if ref and i.split("!")[0] == pid
                    and int(i.split("!")[1], 16) in (int(ref.split("!")[1], 16), int(ref.split("!")[1], 16) & ~1)), None)
        if hit:
            found.add(hit)
            have.add(pid)
    start = {f["id"] for f in program["functions"] if f["name"] in ("_start", "entry")}
    for p in program.get("pointers", []):
        if p["caller"] in start and p["via"] == "code" and p["callee"] in ids and p["caller"].split("!")[0] not in have:
            found.add(p["callee"])
    return sorted(found)


def _reads(cg: list[dict[str, Any]], sources: dict[str, tuple[str, dict]],
           arg_bounds: Callable[[list[str]], dict[str, list[dict[str, Any]]]]
           ) -> tuple[list[dict], set[str], set[str], list[dict]]:
    """Every call that ends in a read with a known (buffer, length): direct ones and, up to two levels, calls of
    functions that pass both on. Returns (calls with their rule, forwarding functions, sites that may overflow,
    calls that read a computed length into memory outside the stack)."""
    level: list[tuple[dict[str, Any], str, dict, Spec, str]] = []
    for e in cg:
        m = sources.get(e.get("callee_name") or "") if e["kind"] in ("external", "cross_binary") else None
        spec = spec_of(m[1]) if m else None
        if m and spec:
            level.append((e, m[0], m[1], spec, "import"))
    found: list[dict] = []
    passing: set[str] = set()
    overflow: set[str] = set()
    open_reads: list[dict] = []
    for depth in range(3):
        facts = arg_bounds(sorted({c[0]["site"] for c in level})) if level else {}
        calls: dict[str, set[Spec]] = {}
        rule_of: dict[str, tuple[str, dict]] = {}
        for e, name, rule, spec, via in level:
            args = facts.get(e["site"])
            found.append({"edge": e, "rule": name, "def": rule, "via": via})
            if may_overflow(spec, args):
                overflow.add(e["site"])
            elif open_length(spec, args) and not forwards(spec, args):  # one that forwards: its callers decide
                open_reads.append({"fn": e["caller"], "site": e["site"], "rule": name, "callee": e["callee"]})
            up = forwards(spec, args)
            if up and e["caller"] not in passing:
                calls.setdefault(e["caller"], set()).add(up)
                rule_of.setdefault(e["caller"], (name, rule))
        if depth == 2:
            break
        # two reads that take different parameters: not a plain wrapper
        new = {fn: next(iter(specs)) for fn, specs in calls.items() if len(specs) == 1}
        passing |= set(new)
        level = [(e, *rule_of[e["callee"]], new[e["callee"]], f"wrapper:{e['callee']}") for e in cg
                 if e["kind"] in ("direct", "cross_binary") and e["callee"] in new and e["caller"] != e["callee"]]
    return found, passing, overflow, open_reads


def mark(program: dict[str, Any], rules: dict[str, Any], wrapper_max_bytes: int,
         callsite_args: Callable[[str], list[dict[str, Any]]] | None,
         sink_facts: Callable[[list[str]], dict[str, list[dict[str, Any]]]] | None = None,
         arg_bounds: Callable[[list[str]], dict[str, list[dict[str, Any]]]] | None = None) -> dict[str, Any]:
    idx = rules["index"]
    cg = program["callgraph"]
    size = {f["id"]: f["size"] for f in program["functions"]}
    out: dict[str, list[dict[str, Any]]] = {"sources": [], "sinks": [], "checks": []}
    hits: dict[str, dict[str, list[dict]]] = {k: {} for k in out}  # kind -> fn -> hits inside fn

    imported = [e for e in cg if e["kind"] in ("external", "cross_binary") and e.get("callee_name")]
    ask = sorted({e["site"] for e in imported if e["callee_name"] in NAMES and e["callee_name"] in idx["sinks"]})
    facts = sink_facts(ask) if sink_facts is not None and ask else {}
    safe: list[dict[str, Any]] = []
    for e in imported:
        for kind in out:
            m = idx[kind].get(e["callee_name"])
            if m:
                entry = _site_entry(kind, e, m[0], m[1], "import")
                reason = proved_safe(e["callee_name"], facts.get(e["site"])) if kind == "sinks" else None
                if reason:
                    safe.append({**entry, "why": reason})
                    continue
                out[kind].append(entry)
                hits[kind].setdefault(e["caller"], []).append(entry)

    # wrappers: small fn, exactly one source/sink call, an argument of that call is one of the fn's own params
    wrappers: dict[str, dict[str, tuple[str, dict]]] = {"sources": {}, "sinks": {}}
    path_param: dict[str, int] = {}  # wrapper of a file sink -> its parameter that is the file name
    if callsite_args is not None:
        for _depth in (1, 2):  # wrappers of wrappers
            for kind in ("sources", "sinks"):
                for fn, inside in sorted(hits[kind].items()):
                    if fn in wrappers[kind] or size.get(fn, 1 << 30) > wrapper_max_bytes or len(inside) != 1:
                        continue
                    others = [e for e in cg if e["caller"] == fn and e["kind"] != "indirect"
                              and e["site"] != inside[0]["site"]]
                    if len(others) > 2:
                        continue
                    try:
                        args = callsite_args(inside[0]["site"])
                    except Exception:  # noqa: BLE001 - a wrapper we cannot inspect is simply not a wrapper
                        continue
                    hit = inside[0]
                    if "path_arg" in idx["sinks"].get(hit["rule"], ("", {}))[1] and kind == "sinks":
                        at = (path_param[hit["callee"]],) if hit["callee"] in path_param else next(
                            (PATH.get(e["callee_name"], ()) for e in imported if e["site"] == hit["site"]), ())
                        named = [a.get("param_index") for a in args if a["index"] in at and a.get("origin") == "param"]
                        if not named:  # its callers do not choose the file name
                            continue
                        if len(at) == 1 and named[0] is not None:
                            path_param[fn] = named[0]
                    if any(a.get("origin") == "param" for a in args):
                        wrappers[kind][fn] = (inside[0]["rule"], next(
                            r for n, r in idx[kind].values() if n == inside[0]["rule"]))
            ask = sorted({e["site"] for e in cg if e["callee"] in path_param and e["kind"] in ("direct", "cross_binary")})
            facts = sink_facts(ask) if sink_facts is not None and ask else {}
            for kind in ("sources", "sinks"):
                for e in cg:
                    w = wrappers[kind].get(e["callee"] or "")
                    if w and e["kind"] in ("direct", "cross_binary"):
                        if any(x["site"] == e["site"] for x in (*out[kind], *(safe if kind == "sinks" else ()))):
                            continue
                        entry = _site_entry(kind, e, w[0], w[1], f"wrapper:{e['callee']}")
                        reason = constant_path((path_param[e["callee"]],), facts.get(e["site"])) \
                            if kind == "sinks" and e["callee"] in path_param else None
                        if reason:
                            safe.append({**entry, "why": reason})
                            continue
                        out[kind].append(entry)
                        hits[kind].setdefault(e["caller"], []).append(entry)
    passing: set[str] = set()
    open_reads: list[dict] = []
    if arg_bounds is not None:
        reads, passing, overflow, open_reads = _reads(cg, idx["sources"], arg_bounds)
        for c in reads:
            for kind, rule in (("sources", c["def"]), ("sinks", rules["read_overflow"])):
                site = c["edge"]["site"]
                if (kind == "sources" or site in overflow) and not any(x["site"] == site for x in out[kind]):
                    out[kind].append(_site_entry(kind, c["edge"], c["rule"], rule, c["via"]))
    out["sources"] += [{"fn": m, "site": m, "rule": rules["entry"]["name"], "callee": "main", "via": "entry",
                        "kind": rules["entry"]["kind"]} for m in find_mains(program, callsite_args)]
    for kind in out:
        out[kind].sort(key=lambda x: (x["fn"], x["site"], x["rule"]))
    safe.sort(key=lambda x: (x["fn"], x["site"], x["rule"]))
    return {**out, "safe": safe, "open_reads": open_reads,
            "wrappers": {"sources": sorted({*wrappers["sources"], *passing}), "sinks": sorted(wrappers["sinks"])}}


def run(ctx: Any) -> dict[str, Any]:
    from vh.ghidra import manage

    run_dir = ctx.layout.run_dir(ctx.run_id)
    rules = load_rules()
    program = library_calls(read_json(run_dir / "program.json"), rules)
    res = mark(program, rules, int(ctx.cfg["mark"]["wrapper_max_bytes"]),
               lambda site: manage.op(ctx.layout, "callsite_args", site=site),
               (lambda sites: manage.op(ctx.layout, "sink_facts", sites=sites))
               if ctx.cfg["mark"].get("drop_safe") else None,
               lambda sites: manage.op(ctx.layout, "arg_bounds", sites=sites))
    if ctx.cfg["enumerate"]["weights"].get("flow"):
        annotate(res, program["callgraph"], lambda name, **args: manage.op(ctx.layout, name, **args))
    res["sinks"] += views.find(ctx.cfg, program, res, lambda name, **args: manage.op(ctx.layout, name, **args))
    write_json(run_dir / "marks.json", res)
    return {"marks_json": ctx.layout.rel(run_dir / "marks.json"),
            "counts": {k: len(res[k]) for k in ("sources", "sinks", "checks", "safe")},
            "views": dict(Counter(s["view"] for s in res["sinks"] if "view" in s)), "wrappers": res["wrappers"]}
