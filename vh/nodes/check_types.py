"""Claim types and their verifiers, one to one (SPEC 9.5).

reason's body schema takes its claim `type` enum and per-type `args` schemas from CLAIM_TYPES, so a claim type
without a verifier is rejected at schema validation. Verifiers use fixed Ghidra ops only (never run_script) and
return {"result": verified | mismatch | unverifiable, "actual": ..., "why": ...}.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from vh.ids import ADDR_PATTERN

ADDR = {"type": "string", "pattern": ADDR_PATTERN}
NAT = {"type": "integer", "minimum": 0}
NAME = {"type": "string", "minLength": 1, "maxLength": 128}

Op = Callable[..., Any]  # op(name, **args) -> result (raises on op errors)


@dataclass(frozen=True)
class Ctx:
    op: Op
    callgraph: list[dict[str, Any]]
    labels: frozenset[tuple[str, str]] = frozenset()  # (rule name, site) of the sources `mark` found
    max_depth: int = 8
    follow_depth: int = 3


def _ok(**kw: Any) -> dict[str, Any]:
    return {"result": "verified", **kw}


def _bad(actual: Any, why: str = "") -> dict[str, Any]:
    return {"result": "mismatch", "actual": actual, "why": why}


def _unk(why: str) -> dict[str, Any]:
    return {"result": "unverifiable", "why": why}


def _fn_of_site(cx: Ctx, site: str) -> list[dict[str, Any]]:
    return [e for e in cx.callgraph if e["site"] == site]


# ---- verifiers ---------------------------------------------------------------------------------------------------------
def v_callsite_exists(a: dict, cx: Ctx) -> dict:
    hits = _fn_of_site(cx, a["site"])
    if not hits:
        calls = sorted({e["callee_name"] or "?" for e in cx.callgraph if e["caller"] == a["caller"]})
        return _bad({"calls_in_caller": calls}, f"no call at {a['site']}")
    e = hits[0]
    if e["caller"] != a["caller"]:
        return _bad({"caller": e["caller"]}, "the call site belongs to another function")
    if a["callee"] not in (e["callee_name"], e["callee"]):
        return _bad({"callee": e["callee_name"] or e["callee"]}, "different callee at that site")
    return _ok()


def _local(cx: Ctx, fn: str, buffer: str) -> tuple[dict | None, dict]:
    fl = cx.op("frame_layout", fn=fn)
    loc = next((x for x in fl["locals"] if x["name"] == buffer), None)
    return loc, fl


def v_buffer_size(a: dict, cx: Ctx) -> dict:
    loc, fl = _local(cx, a["fn"], a["buffer"])
    if loc is None:
        return _bad({"locals": [[x["name"], x["size"]] for x in fl["locals"]]}, f"no local {a['buffer']}")
    return _ok() if loc["size"] == a["size"] else _bad(loc["size"], "decompiler size differs")


def v_ret_distance(a: dict, cx: Ctx) -> dict:
    loc, fl = _local(cx, a["fn"], a["buffer"])
    if loc is None:
        return _bad({"locals": [x["name"] for x in fl["locals"]]}, f"no local {a['buffer']}")
    if fl["ret_addr_offset"] is None:
        return _unk(f"return address slot unknown: {fl['ret_addr_how']}")
    dist = fl["ret_addr_offset"] - loc["offset"]
    return _ok() if dist == a["distance"] else _bad(dist)


def v_fmt_nonconst(a: dict, cx: Ctx) -> dict:
    args = cx.op("callsite_args", site=a["site"])
    if a["fmt_index"] >= len(args):
        return _bad({"args": len(args)}, "no such argument")
    o = args[a["fmt_index"]]["origin"]
    if o == "const":
        return _bad(args[a["fmt_index"]], "format is a constant")
    if o == "global":
        return _unk("format is a global; may be a literal")
    return _ok(actual=args[a["fmt_index"]])


def v_path_reachable(a: dict, cx: Ctx) -> dict:
    adj: dict[str, set[str]] = {}
    for e in cx.callgraph:
        if e["kind"] in ("direct", "cross_binary") and e["callee"]:
            adj.setdefault(e["caller"], set()).add(e["callee"])
    seen, q = {a["from"]: 0}, deque([a["from"]])
    while q:
        u = q.popleft()
        if u == a["to"]:
            return _ok(actual={"hops": seen[u]})
        if seen[u] >= cx.max_depth:
            continue
        for v in sorted(adj.get(u, ())):
            if v not in seen:
                seen[v] = seen[u] + 1
                q.append(v)
    return _bad(None, f"{a['to']} not reachable from {a['from']} within {cx.max_depth} calls")


def v_no_bound_check(a: dict, cx: Ctx) -> dict:
    r = cx.op("bound_checks", site=a["site"], arg_index=a["arg_index"])
    return _ok() if not r["checks"] else _bad(r["checks"], "dominating comparison(s) on this value")


def _source_targets(cx: Ctx, source: str) -> tuple[set[tuple], list[str]]:
    """Calls the source names. Paths name a source after its rule (`read@<site>`), also where the call goes to
    `__read_chk` or to a wrapper, so mark's own labels count as well as the callee's name."""
    name, _, site = source.partition("@")
    mains = [s for n, s in sorted(cx.labels) if n == name == "argv" and (not site or s == site)]
    if mains:  # main's own second parameter: there is no call to look for
        return {("param_top", m, 1) for m in mains}, mains
    entries = [e for e in cx.callgraph if (e["callee_name"] == name or (name, e["site"]) in cx.labels)
               and (not site or e["site"] == site)]
    targets: set[tuple] = set()
    for e in entries:
        targets.add(("call_ret", e["site"]))
        for arg in cx.op("callsite_args", site=e["site"]):
            if arg["origin"] == "stack_local":
                targets.add(("stack_local", e["caller"], arg["offset"]))
    return targets, [e["site"] for e in entries]


# ends of a slice that say nothing about where the data came from: memory any function may write, a parameter without a
# known caller, an unreadable definition
NOT_FOLLOWED = ("global", "param_top", "unknown")


def v_arg_from_source(a: dict, cx: Ctx) -> dict:
    """Backward slice of the argument; where it stops at a stack buffer, follow the other calls in that function
    that receive the buffer's address (they may fill it: snprintf, strcpy, get_param(..., out)) — SPEC 9.5."""
    targets, sites = _source_targets(cx, a["source"])
    if not sites:
        return _bad({"source": a["source"]}, "no such source call")
    work = deque([(a["site"], a["arg_index"], 0)])
    seen: set[tuple[str, int]] = set()
    incomplete, rewritten, reached = False, False, []
    while work:
        site, idx, depth = work.popleft()
        if (site, idx) in seen:
            continue
        seen.add((site, idx))
        sl = cx.op("slice_back", site=site, arg_index=idx)
        incomplete |= not sl["complete"]
        rewritten |= any(n["def"] == "INDIRECT" for n in sl.get("nodes", []))
        for r in sl["reaches"]:
            key = ("call_ret", r.get("site")) if r["kind"] == "call_ret" else \
                  ("stack_local", r["fn"], r.get("offset")) if r["kind"] == "stack_local" else \
                  ("param_top", r["fn"], r.get("index")) if r["kind"] == "param_top" else None
            if key in targets:
                return _ok(actual={"via": sorted({s for s, _ in seen})})
            reached.append({k: r[k] for k in ("kind", "fn", "offset", "callee", "site", "addr", "index") if k in r})
            if r["kind"] == "stack_local" and depth < cx.follow_depth:
                for e in cx.callgraph:
                    if e["caller"] != r["fn"] or e["site"] == site or e["kind"] == "indirect":
                        continue
                    try:
                        cargs = cx.op("callsite_args", site=e["site"])
                    except Exception:  # noqa: BLE001 - a call we cannot read is not followed
                        continue
                    if any(x["origin"] == "stack_local" and x.get("offset") == r["offset"] for x in cargs):
                        for x in cargs:
                            if x["origin"] not in ("const", "global") and \
                                    not (x["origin"] == "stack_local" and x.get("offset") == r["offset"]):
                                work.append((e["site"], x["index"], depth + 1))
    if incomplete:
        return _unk("slice incomplete (depth or size limit) and source not reached")
    lost = sorted({f"{r['kind']} {r.get('addr') or r.get('index', '')} in {r['fn']}".replace("  ", " ")
                   for r in reached if r["kind"] in NOT_FOLLOWED})
    if lost:
        return _unk(f"source not reached, but the slice ends where data cannot be followed further ({'; '.join(lost[:5])}): "
                    "this neither proves nor refutes the flow")
    if rewritten:  # the slice sees the value from before that call, often just the constant the variable started with
        return _unk("source not reached, but a call on the way may have changed the value through a pointer: this neither proves "
                    "nor refutes the flow")
    return _bad({"reached": reached[:20]}, f"{a['source']} does not reach the argument")


@dataclass(frozen=True)
class ClaimType:
    args: dict[str, Any]  # JSON Schema properties, all required
    verify: Callable[[dict, Ctx], dict]


CLAIM_TYPES: dict[str, ClaimType] = {
    "callsite_exists": ClaimType({"caller": ADDR, "callee": NAME, "site": ADDR}, v_callsite_exists),
    "buffer_size": ClaimType({"fn": ADDR, "buffer": NAME, "size": NAT}, v_buffer_size),
    "arg_from_source": ClaimType({"site": ADDR, "arg_index": NAT, "source": NAME}, v_arg_from_source),
    "no_bound_check": ClaimType({"site": ADDR, "arg_index": NAT}, v_no_bound_check),
    "ret_distance": ClaimType({"fn": ADDR, "buffer": NAME, "distance": NAT}, v_ret_distance),
    "fmt_nonconst": ClaimType({"site": ADDR, "fmt_index": NAT}, v_fmt_nonconst),
    "path_reachable": ClaimType({"from": ADDR, "to": ADDR}, v_path_reachable),
}


def verify(claim: dict[str, Any], cx: Ctx) -> dict[str, Any]:
    """One claim -> verdict. Op failures (bad address, decompile error) are unverifiable, never verified."""
    ct = CLAIM_TYPES[claim["type"]]
    try:
        res = ct.verify(claim["args"], cx)
    except Exception as exc:  # noqa: BLE001
        res = _unk(f"{type(exc).__name__}: {str(exc)[:300]}")
    return {"id": claim["id"], "type": claim["type"], **res}


def claim_schema() -> dict[str, Any]:
    """`oneOf` over the registered types: each branch pins `type` and its exact `args`."""
    branches = []
    for name, ct in sorted(CLAIM_TYPES.items()):
        branches.append({
            "type": "object",
            "additionalProperties": False,
            "required": ["id", "type", "args"],
            "properties": {
                "id": {"type": "string", "pattern": "^c[0-9]+$"},
                "type": {"const": name},
                "args": {"type": "object", "additionalProperties": False,
                         "required": sorted(ct.args), "properties": ct.args},
            },
        })
    return {"oneOf": branches}
