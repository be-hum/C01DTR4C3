"""handoff (SPEC 9.7): everything poc_writer and prove need about this path, gathered by code in one envelope.

`runner` carries architecture, mode and the target's path inside the sandbox only; arguments and port are left to
poc_writer (11.7). `marker_addrs` lists the addresses a mem_write marker may use (Q-07): only those that appear in
the hypothesis or in its verified claims.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vh.ids import ADDR_PATTERN
from vh.jsonio import read_json
from vh.lab import attach
from vh.nodes import bundles
from vh.nodes.prove import uses_docker
from vh.sandbox import docker
from vh.sandbox.elf_user import mode_for
from vh.sandbox.marker import RULES_TEXT

ADDR_ANY = re.compile(ADDR_PATTERN.strip("^$"))


def sandbox_path(target: dict[str, Any], program: dict[str, Any]) -> str:
    """Where a program sits inside the sandbox: /target/<path relative to the rootfs>, or /target/<file name>
    for a single ELF (its libraries go next to it, so $ORIGIN rpaths keep working)."""
    root = target.get("rootfs")
    p = Path(program["path"])
    if root:
        return "/target/" + p.resolve().relative_to(Path(root).resolve()).as_posix()
    return "/target/" + p.name


def run(ctx: Any) -> dict[str, Any]:
    s = ctx.state
    cur = s["current"]
    pid = cur["path_id"]

    def body(node: str) -> dict[str, Any] | None:
        p = bundles.latest_out(ctx.layout, ctx.run_id, pid, node)
        return read_json(p)["body"] if p else None

    reason = body("reason") or {}
    hyp = reason.get("hypothesis")
    if not hyp:
        raise ValueError("handoff needs a reason hypothesis on this path")
    check = body("check") or {}
    emu = body("emulate") or {}
    t = s["target"]
    programs = [{"id": p["id"], "role": p["role"], "sha256": p["sha256"], "sandbox_path": sandbox_path(t, p)}
                for p in t["programs"]]
    # check reports id/type/result; the values it verified (offsets, sizes, sites) are in reason's claim args.
    args = {c["id"]: c.get("args") for c in reason.get("claims", [])}
    verified = [{**c, "args": args.get(c["id"])} for c in check.get("claims", []) if c.get("result") == "verified"]
    # "recv@prog!0x..." names a call site: keep the address part
    addrs = sorted({a.rsplit("@", 1)[-1] for a in ADDR_ANY.findall(json.dumps([hyp, verified], sort_keys=True))})
    main = next(p for p in programs if p["role"] == "main")
    return {
        "target": {k: t.get(k) for k in ("format", "arch", "endian", "bits", "os", "vendor", "platform",
                                         "product", "version")} | {"programs": programs},
        "path": cur["path"],
        "hypothesis": hyp,
        "claims_verified": verified,
        "claims_open": [{**c, "args": args.get(c["id"])} for c in check.get("claims", []) if c.get("result") != "verified"],
        # reason's script and what vh saw when it ran it again on a fresh machine
        "repro": {**{k: v for k, v in (reason.get("repro") or {}).items() if k != "faked"}, **check["repro"]} if check.get("repro") else None,
        "emulation": {k: emu.get(k) for k in ("result", "why", "observed", "stop", "stubs_hit", "assumed_globals")},
        "grade_hint": cur.get("grade_hint"),
        "runner": {"arch": t["arch"], "mode": mode_for(t["arch"]) if t["format"] == "elf" else None,
                   "channel": (hyp.get("input_format") or {}).get("channel"),
                   "target_path": main["sandbox_path"], "fixed_launch": t.get("launch"),
                   "marker_rules": RULES_TEXT, "marker_addrs": addrs,
                   # fetched for the lab and missing on this system; prove puts them on the library path by itself
                   "attached_libs": [{**x, "path": ctx.layout.rel(Path(x["path"]))}
                                     for x in attach.libraries(ctx.layout.work, t, docker.has_lib if uses_docker(ctx.cfg) else None)]},
    }
