"""try_poc (SPEC 11.8): run poc_writer's draft the way prove will, and say what the target did.

The same checks as `vh commit`, the same sandbox and the same judge as prove, on the out.json as it lies there. It decides
nothing: prove runs the handed-in PoC again with nonces of its own. What it saves is the detour of rebuilding prove's
conditions by hand in the lab, and handing in a PoC that only worked there.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vh.graph.runner import _validate, run_config
from vh.graph.state import Layout
from vh.nodes import prove

REGS_CHARS = 3000


def run(layout: Layout, s: dict[str, Any], n: int, runner: Any = None) -> dict[str, Any]:
    """`n`: number of this try within the attempt. `runner` is for tests."""
    p = s["pending"]
    errs, _ = _validate(layout, s, "poc_writer", p)
    if errs:
        return {"errors": errs, "hint": "vh commit would refuse this file; fix it and try again (this did not use up a call)"}
    cfg = run_config(layout, s["run_id"])
    d = layout.abs(p["dir"]) / f"try{n}"
    ctx = SimpleNamespace(layout=layout, run_id=s["run_id"], state=s, cfg=cfg, dir=d)
    r = prove.execute(ctx, runner or prove.ElfUserRunner(layout.work, prove.prove_cfg(cfg)), quick=True)
    out = {**r["summary"], "verdict": r["verdict"]}
    regs = _regs(d / "evidence")
    if r["verdict"] != "confirmed" and regs:
        out["regs"] = regs
    return out


def _regs(ev: Path) -> str:
    f = ev / "regs-1-trigger.txt"
    return f.read_text(encoding="utf-8", errors="replace")[:REGS_CHARS] if f.is_file() else ""
