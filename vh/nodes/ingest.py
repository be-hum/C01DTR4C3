"""ingest (SPEC 9.2): one Ghidra project per target set, auto-analysis once, program.json for later nodes."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from vh.ghidra import manage
from vh.jsonio import sha256_file, write_json


def run(ctx: Any) -> dict[str, Any]:
    t = ctx.state["target"]
    programs = t["programs"]
    for p in programs:  # the file must still be the one classify saw
        if sha256_file(Path(p["path"])) != p["sha256"]:
            raise RuntimeError(f"{p['path']} changed since classify")
    proj = manage.project_for(ctx.layout, programs)
    manage.start(ctx.layout, ctx.cfg, proj)
    res = manage.call(ctx.layout, "ingest", {"programs": [{"id": p["id"], "path": p["path"]} for p in programs]},
                      timeout_s=ctx.cfg["ghidra"]["ingest_timeout_s"])
    data = {name: manage.op(ctx.layout, name) for name in ("functions", "callgraph", "pointers", "imports", "strings", "loose_code")}
    out = ctx.layout.run_dir(ctx.run_id) / "program.json"
    write_json(out, {"project": ctx.layout.rel(proj) if proj.is_relative_to(ctx.layout.root) else str(proj),
                     "programs": programs, **data})
    return {"project": str(proj), "cache_hit": res["cache_hit"], "analysis_s": res["analysis_s"], "recovered": res["recovered"],
            "program_json": ctx.layout.rel(out), "sha256": sha256_file(out),
            "counts": {k: len(v) for k, v in data.items()}}
