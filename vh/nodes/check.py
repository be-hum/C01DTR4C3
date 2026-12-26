"""check (SPEC 7.4, 9.5): verify every claim of the latest reason output with fixed Ghidra ops.

Only a claim the binary contradicts refutes; one that code cannot decide stays open and lowers the grade. When reason handed in a
reproduction, it is run here on a fresh machine (SPEC 11.8). The result feeds E12/E13/E14/E36.
"""
from __future__ import annotations

from typing import Any

from vh.jsonio import read_json
from vh.nodes import bundles
from vh.nodes.check_types import Ctx, verify


def check_claims(claims: list[dict[str, Any]], op: Any, callgraph: list[dict[str, Any]],
                 max_depth: int, sources: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """`sources` are mark's source entries: a claim may name a source the way its path does."""
    cx = Ctx(op=op, callgraph=callgraph, max_depth=max_depth,
             labels=frozenset((s["rule"], s["site"]) for s in sources or []))
    results = [verify(c, cx) for c in claims]
    return {"claims": results, "all_verified": bool(results) and all(r["result"] == "verified" for r in results)}


def run(ctx: Any) -> dict[str, Any]:
    from vh.ghidra import manage

    cur = ctx.state["current"]
    reason_out = bundles.latest_out(ctx.layout, ctx.run_id, cur["path_id"], "reason")
    if reason_out is None:
        raise RuntimeError("check without a reason output on this path")
    body = read_json(reason_out)["body"]
    manage.ensure_for_run(ctx.layout, ctx.state, ctx.cfg)
    run_dir = ctx.layout.run_dir(ctx.run_id)
    program = read_json(run_dir / "program.json")
    res = check_claims(body.get("claims", []), lambda name, **a: manage.op(ctx.layout, name, **a),
                       program["callgraph"], int(ctx.cfg["enumerate"]["max_depth"]),
                       read_json(run_dir / "marks.json")["sources"])
    if body.get("repro"):
        res["repro"] = rerun(ctx, body["repro"])
    return {**res, "reason_out": ctx.layout.rel(reason_out)}


def rerun(ctx: Any, repro: dict[str, Any]) -> dict[str, Any]:
    from vh.lab import repro as lab_repro
    from vh.lab import server

    try:
        return lab_repro.run(server.box_for(ctx.layout, ctx.state), repro, float(server.settings(ctx.cfg)["repro_timeout_s"]))
    except (server.NoLab, OSError) as exc:
        return {"reproduced": False, "why": f"could not be run: {exc}"[:500], "faked": [], "runs": []}
