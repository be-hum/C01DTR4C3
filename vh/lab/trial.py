"""try_poc and set_scene (SPEC 11.8, 11.10): run poc_writer's draft the way prove will, and say what the target did.

The same checks as `vh commit`, the same sandbox and the same judge as prove, on the out.json as it lies there. It decides
nothing: prove runs the handed-in PoC again with nonces of its own. What it saves is the detour of rebuilding prove's
conditions by hand in the lab, and handing in a PoC that only worked there.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vh import config
from vh.graph.runner import _validate, run_config
from vh.graph.state import Layout
from vh.jsonio import read_json, write_json
from vh.nodes import bundles, prove, scene
from vh.sandbox import envimage, marker
from vh.sandbox.base import EnvError, PocSpec

REGS_CHARS = 3000


def run(layout: Layout, s: dict[str, Any], n: int, runner: Any = None) -> dict[str, Any]:
    """`n`: number of this try within the attempt. `runner` is for tests."""
    p = s["pending"]
    errs, _ = _validate(layout, s, p["agent"], p)
    if errs:
        return {"errors": errs, "hint": "vh commit would refuse this file; fix it and try again (this did not use up a call)"}
    cfg = run_config(layout, s["run_id"])
    d = layout.abs(p["dir"]) / f"try{n}"
    ctx = SimpleNamespace(layout=layout, run_id=s["run_id"], state=s, cfg=cfg, dir=d)
    if p["agent"] == "normal_use":
        try:
            return prove.try_normal(ctx, runner or prove.make_runner(layout.work, cfg))
        except EnvError as e:
            return {"result": "unchecked", "env_error": str(e)}
    r = prove.execute(ctx, runner or prove.make_runner(layout.work, cfg), quick=True)
    out = {**r["summary"], "verdict": r["verdict"]}
    regs = _regs(d / "evidence")
    if r["verdict"] != "confirmed" and regs:
        out["regs"] = regs
    return out


def set_scene(layout: Layout, s: dict[str, Any], sc: Any, runner: Any = None) -> dict[str, Any]:
    """Check the environment, start it once without a PoC, and keep it when the target runs in it and survives normal use."""
    p = s["pending"]
    inj, d = read_json(layout.abs(p["in"])), layout.abs(p["dir"])
    errs = scene.errors(sc, inj["task"]["runner"], s["target"].get("rootfs"))
    if errs:
        return {"errors": errs, "hint": "nothing was started and no call was used; fix these and call again"}
    cfg = run_config(layout, s["run_id"])
    if scene.needs_docker(sc) and not prove.uses_docker(cfg):
        return {"errors": ["this run proves with bubblewrap, which only knows `launch`: no dockerfile, files, peers, victim, lock, local, guarded, names, tls or attacker_apart"]}
    ctx = SimpleNamespace(layout=layout, run_id=s["run_id"], state=s, cfg=cfg, dir=d)
    ho = read_json(bundles.latest_out(layout, s["run_id"], s["current"]["path_id"], "handoff"))["body"]
    runner = runner or prove.make_runner(layout.work, cfg)
    launch = prove.fixed_launch(layout, s["target"]) or sc["launch"]
    try:
        sc = scene.build(sc, envimage.store(layout.work, s["run_id"]), {**config.DEFAULTS["lab"], **cfg.get("lab", {})}["fetch"])
        sid, launch, _ = prove.snapshot(ctx, ho, launch, runner, sc)
        used, extra = prove.in_scene(sc, launch, prove.program_hashes(ho, s["target"]))
        n = marker.new_nonce()
        poc = PocSpec(marker_type="crash", channel=scene.channel(sc), code="", launch=used, extra=extra)
        r = runner.run(sid, poc, n, "scene")
    except envimage.BuildError as e:
        return {"ok": False, "build_error": e.info, "next": "correct the Dockerfile and call again; the steps before this one are kept"}
    except EnvError as e:
        return {"ok": False, "env_error": str(e)}
    names = (r.get("around", {}).get("victim") or {}).pop("literals", [])
    out = {k: r[k] for k in ("launch_error", "env_error", "exit", "still_running", "around") if r.get(k)}
    out["stderr_tail"] = (r.get("stderr_tail") or "").splitlines()[-prove.STDERR_LINES:]
    if r.get("crash"):
        out["crash"] = {k: r["crash"].get(k) for k in ("signal", "insn")}
    ok = not any(r.get(k) for k in ("launch_error", "env_error", "crash")) and ("port" not in launch or bool(r.get("still_running")))
    if ok:
        write_json(d / "scene.json", sc)
        write_json(d / "victim_sent.json", names)
    return {"ok": ok, **out, "next": "the environment is set; write the PoC for it" if ok else
            "the target does not run normally in this environment; it was not kept"}


def _regs(ev: Path) -> str:
    f = ev / "regs-1-trigger.txt"
    return f.read_text(encoding="utf-8", errors="replace")[:REGS_CHARS] if f.is_file() else ""
