"""prove (SPEC 11): run the PoC in the sandbox twice with the trigger and once with the benign input, a fresh nonce
for every execution, then judge with code (11.6). The sandbox reports; only `judge` decides.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile

from vh.jsonio import read_json, sha256_file, write_json
from vh.lab import attach, calls
from vh.nodes import bundles, scene
from vh.sandbox import docker, marker
from vh.sandbox.base import (
    FORBIDDEN_ENV,
    FORBIDDEN_ENV_PREFIX,
    EnvError,
    Evidence,
    PocSpec,
    TargetSpec,
    env_violations,
)
from vh.sandbox.elf_user import ElfUserRunner

TRIGGER_RUNS = 2
STDERR_LINES = 20


# -- judgement (pure) ------------------------------------------------------------------------------------------------
def judge(trig: list[Evidence], ben: Evidence | None, marker_type: str, *, bits: int, endian: str,
          cwe: str | None = None, launch: dict[str, Any] | None = None, normal: str | None = None,
          absent: Evidence | None = None, steps_count: bool = False, victim_run: bool = False) -> dict[str, Any]:
    """SPEC 11.6. Deterministic over the evidence; no clock, no randomness. `normal`: what became of the attempt to get the same
    by normal use (SPEC 11.12): "held", "reached" or "unchecked"; None when it does not matter or does not decide yet.
    `absent`: the attack in the same system without the target. `steps_count`: runs from before a step alone stopped being a proof."""
    runs = trig + ([ben] if ben else []) + ([absent] if absent else [])
    conds = {"c1": False, "c2": False, "c3": False, "c4": False}
    if any(r.get("launch_error") for r in runs):
        return {"verdict": "launch_error", "conditions": conds}
    if any(r.get("env_error") for r in runs):
        return {"verdict": "not_runnable", "conditions": conds}
    if ben is None or len(trig) < TRIGGER_RUNS:
        raise ValueError("judge needs every run unless one hit a launch or environment error")
    nonces = [r["nonce"] for r in runs]
    c1 = all(marker.marker_ok(r, marker_type, r["nonce"], bits=bits, endian=endian) for r in trig)
    c2 = not marker.marker_any(ben, marker_type, nonces, bits=bits, endian=endian) and not (absent and marker.by_normal_use(absent, marker_type))
    c3 = (c1 and len(set(nonces)) == len(nonces)
          and all(marker.controlled(r, marker_type, r["nonce"], bits=bits) for r in trig)
          and (marker_type != "mem_read" or marker.moved(trig)))
    c4 = all((r.get("config_check") or {}).get("inner_sees_marker") is False
             and (r.get("config_check") or {}).get("inner_binds_marker") is False for r in runs)
    conds = {"c1": c1, "c2": c2, "c3": c3, "c4": c4}
    if c1 and c2 and c3 and c4 and marker_type in marker.STEPS and not steps_count:
        return {"verdict": "danger_possible", "conditions": conds, "danger": [marker.STEPS[marker_type]]}
    if c1 and c2 and c3 and c4 and normal in (None, "held"):
        return {"verdict": "confirmed", "conditions": conds}
    if c1 and c2 and c3 and c4 and normal == "unchecked":
        return {"verdict": "danger_possible", "conditions": conds, "danger": ["not_compared"]}
    # the victim starts the defect by itself, so the normal-use client stood in the same leak: the comparison decides nothing
    if c1 and c2 and c3 and c4 and normal == "reached" and victim_run:
        return {"verdict": "danger_possible", "conditions": conds, "danger": ["victim_triggered"]}
    seen = [marker.danger(r, r["nonce"], cwe=cwe, launch=launch) for r in trig + [ben]]
    if absent and marker.by_normal_use(absent, "goal"):
        seen = [None if x == "secret_leaked" else x for x in seen]
    if normal == "reached":  # what anyone can have is no damage; other damage still counts
        seen = [None if x == "secret_leaked" else x for x in seen]
    if c4 and all(seen[:-1]) and not seen[-1]:
        return {"verdict": "danger_possible", "conditions": conds, "danger": sorted({str(x) for x in seen[:-1]})}
    if marker_type == "crash" and c1 and c2 and c4:  # all this defect can do; the graph does not ask for another attempt
        return {"verdict": "crash_only", "conditions": conds, "effect_shown": True}
    if any(r.get("crash") for r in trig):
        verdict = "crash_only"
    else:
        verdict = "failed"
    return {"verdict": verdict, "conditions": conds}


# -- inputs ----------------------------------------------------------------------------------------------------------
def _elf_type(path: str) -> str:
    with open(path, "rb") as f:
        return ELFFile(f)["e_type"]


def mem_write_addr(addr: str, host_paths: dict[str, str]) -> int:
    """marker.addr -> runtime address. Only position-dependent programs (ET_EXEC) for now: their addresses are the
    load addresses. A shared object or PIE would need its load base (not supported yet -> not_runnable)."""
    prog, _, hexa = addr.partition("!")
    if prog not in host_paths:
        raise EnvError(f"marker.addr program {prog} is not part of the target")
    if _elf_type(host_paths[prog]) != "ET_EXEC":
        raise EnvError(f"mem_write in position-independent {prog} is not supported yet")
    return int(hexa, 16)


def target_spec(handoff: dict[str, Any], state_target: dict[str, Any]) -> TargetSpec:
    t = handoff["target"]
    host = {p["id"]: p["path"] for p in state_target["programs"]}
    main = next(p for p in t["programs"] if p["role"] == "main")
    rootfs = state_target.get("rootfs")
    files = () if rootfs else tuple((host[p["id"]], p["sandbox_path"].removeprefix("/target/"))
                                    for p in t["programs"])
    return TargetSpec(name=main["id"], arch=t["arch"], bits=int(t["bits"]), endian=t["endian"], fmt=t["format"],
                      files=files, rootfs=rootfs, main=main["sandbox_path"])


def with_libs(spec: TargetSpec, launch: dict[str, Any], libs: list[dict[str, str]], root: Path) -> tuple[TargetSpec, dict]:
    """Add the libraries handoff listed (SPEC 11.8) next to the target and to its library path. Same for every run."""
    if not libs:
        return spec, launch
    for x in libs:
        if not (root / x["path"]).is_file() or sha256_file(root / x["path"]) != x["sha256"]:
            raise EnvError(f"attached library {x['name']} is gone or has changed since handoff")
    env = dict(launch.get("env") or {})
    env["LD_LIBRARY_PATH"] = ":".join(x for x in (env.get("LD_LIBRARY_PATH"), f"/target/{attach.INNER}") if x)
    files = tuple((str(root / x["path"]), f"{attach.INNER}/{x['name']}") for x in libs)
    return replace(spec, files=spec.files + files), {**launch, "env": env}


def fixed_launch(layout: Any, state_target: dict[str, Any]) -> dict[str, Any] | None:
    """`vh run --launch <file>` pins the launch for regression runs (11.7); poc_writer's launch is then ignored."""
    ref = state_target.get("launch")
    if not ref:
        return None
    p = Path(ref)
    return read_json(p if p.is_absolute() else layout.root / p)


def uses_docker(cfg: dict[str, Any]) -> bool:
    """A run made before the setting existed goes on with bubblewrap."""
    return cfg["prove"].get("backend", "bwrap") == "docker"


def prove_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    """The driver applies the strict list to env.json written by the PoC (any LD_* is refused there)."""
    return {**cfg["prove"], "forbidden_env": list(FORBIDDEN_ENV),
            "forbidden_env_prefix": list(FORBIDDEN_ENV_PREFIX) + ["LD_", "SNITCH_"]}


# -- evidence --------------------------------------------------------------------------------------------------------
def _last_lines(text: str, n: int = STDERR_LINES) -> list[str]:
    return text.splitlines()[-n:]


def run_summary(i: int, r: Evidence, marker_type: str, bits: int, endian: str) -> dict[str, Any]:
    c = r.get("crash") or {}
    out: dict[str, Any] = {
        "run": i, "kind": r["run_kind"], "nonce": r["nonce"],
        "signal": c.get("signal"), "pc": hex(c["pc"]) if c.get("pc") is not None else None,
        "insn": c.get("insn"),
        # where the input landed: the word a return would take, and the address an access failed at
        "sp_word": hex(c["sp_word"]) if c.get("sp_word") is not None else None,
        "fault_addr": hex(c["fault_addr"]) if c.get("fault_addr") is not None else None, "exit_code": (r.get("exit") or {}).get("code"),
        "marker_found": marker.marker_ok(r, marker_type, r["nonce"], bits=bits, endian=endian),
        "still_running": r.get("still_running"),
        "stderr_tail": _last_lines(r.get("stderr_tail", "")),
        "poc_exit": (r.get("poc") or {}).get("exit"), "poc_stderr_tail": _last_lines((r.get("poc") or {}).get("stderr_tail", "")),
    }
    if marker_type == "pc_control":
        out["expected_pc"] = hex(marker.derive_pc(r["nonce"], bits))
    if marker_type == "cmd_exec":
        out["ran_as_uid"] = sorted({c["uid"] for c in r.get("commands") or [] if c.get("uid") is not None and any(r["nonce"] in a for a in c["argv"])})
    if r.get("attacker"):
        out["attacker"], out["door"] = r["attacker"], r.get("door") or []
    if marker_type == "change":
        out["changed"] = r.get("changed") or []
    if marker_type == "mem_read":
        out["address"] = (r.get("loot") or {}).get("address")
        out["poc_says"] = _last_lines((r.get("poc") or {}).get("stdout_tail", ""))
    elif r.get("loot"):  # both values are made up for this execution and worthless afterwards
        out["planted"] = {k: r["loot"][k] for k in ("secret", "goal")}
        out["got"] = {k: r["loot"][f"got_{k}"] for k in ("secret", "goal")}
        out["poc_says"] = _last_lines((r.get("poc") or {}).get("stdout_tail", ""))
    if r.get("around"):
        out["around"] = r["around"]
    for k in ("launch_error", "env_error"):
        if r.get(k):
            out[k] = r[k]
    if r.get("poc_violations"):
        out["poc_violations"] = r["poc_violations"]
    if r.get("launch_error"):
        out["open_ports"] = (r.get("ready") or {}).get("open_ports")
    return out


def write_evidence(d: Path, i: int, r: Evidence, marker_type: str, bits: int, endian: str) -> None:
    tag = f"{i}-{r['run_kind']}"
    rec = dict(r)
    (d / f"gdb-{tag}.log").write_text(rec.pop("gdb_log", "") or "")
    crash = dict(rec.get("crash") or {})
    (d / f"regs-{tag}.txt").write_text(crash.pop("regs", "") or "")
    if rec.get("crash"):
        rec["crash"] = crash
    write_json(d / f"run-{tag}.json", rec)
    m: dict[str, Any] = {"type": marker_type, "nonce": r["nonce"],
                         "found": marker.marker_ok(r, marker_type, r["nonce"], bits=bits, endian=endian)}
    if marker_type == "pc_control":
        m.update(expected=hex(marker.derive_pc(r["nonce"], bits)),
                 observed_pc=hex(crash["pc"]) if crash.get("pc") is not None else None,
                 mapped=marker.is_mapped(marker.derive_pc(r["nonce"], bits), crash.get("maps")))
    elif marker_type == "cmd_exec":
        m.update(expected=f"/snitch_marker/{r['nonce']}", files=r.get("marker_files"), commands=r.get("commands"),
                 dir_empty_before=r.get("marker_dir_empty_before"))
    elif marker_type in ("goal", "mem_read"):
        m.update(r.get("loot") or {})
    elif marker_type in ("rights", "change"):
        m.update({k: r.get(k) for k in ("attacker", "door", "changed")})
    elif marker_type == "crash":
        m.update(signal=(rec.get("crash") or {}).get("signal"))
    else:
        m.update(expected=marker.mem_value(r["nonce"], endian).hex(), hits=r.get("mem_hits"))
    write_json(d / f"marker-{tag}.json", m)


# -- setting up ------------------------------------------------------------------------------------------------------
def snapshot(ctx: Any, ho: dict[str, Any], launch: dict[str, Any], runner: Any, sc: dict[str, Any] | None = None) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """(snapshot id, launch with the attached libraries on its path, those libraries by name)"""
    if sc and "built" in sc:  # its libraries come from its own distribution; others would not fit its libc
        return runner.prepare(target_spec(ho, ctx.state["target"])), launch, {}
    libs = {x["name"]: x for x in [*({**x, "path": ctx.layout.rel(Path(x["path"]))}
                                     for x in attach.libraries(ctx.layout.work, ctx.state["target"], docker.has_lib if uses_docker(ctx.cfg) else None)),
                                   *(ho["runner"].get("attached_libs") or [])]}  # poc_writer may have fetched more
    spec, launch = with_libs(target_spec(ho, ctx.state["target"]), launch, [libs[k] for k in sorted(libs)], ctx.layout.root)
    return runner.prepare(spec), launch, libs


def victim_runs(sc: dict[str, Any] | None, channel: str, launch: dict[str, Any], trig: list[Evidence]) -> bool:
    """Is it the victim, not the attacker, who runs the target? Its user runs it while the attacker is there, or it gets
    the scene's command with nothing of the attacker's appended."""
    if not sc:
        return False
    if (sc.get("local") or {}).get("start") == "meanwhile":
        return True
    used = [(r.get("launch_used") or {}).get("argv") for r in trig]
    return channel == "argv" and bool(used) and all(a is not None and len(a) == len(launch["argv"]) for a in used)


def program_hashes(ho: dict[str, Any], state_target: dict[str, Any]) -> dict[str, str]:
    """Path in the sandbox -> sha256 of the program that was analysed (the driver compares before every start)."""
    host = {p["id"]: p["path"] for p in state_target["programs"]}
    return {p["sandbox_path"]: sha256_file(Path(host[p["id"]])) for p in ho["target"]["programs"]}


def in_scene(sc: dict[str, Any] | None, launch: dict[str, Any], programs: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    """(launch, PocSpec.extra) of one execution. SECRET and GOAL are new every time."""
    if not sc:
        return launch, {"programs": programs}
    full, launch = scene.filled(sc, launch, marker.new_secret(), "goal-" + marker.new_secret())
    return launch, {"programs": programs, "scene": full}


NORMAL_SAYS = {
    "held": "normal use: an agent that knew the environment but not the finding did not get the same with the ways listed under "
            "normal_use.tried; other ways may exist",
    "reached": "normal use: an agent that did not know the finding got the same with normal functions of the target, so what this PoC "
               "brought back proves nothing in this environment",
    "unchecked": "normal use: there is no usable comparison (none was made, it failed, or it exchanged nothing with the target), so `confirmed` is not possible"}


def reach_says(reach: dict[str, Any], j: dict[str, Any]) -> list[str]:
    """How far the attack got and what stopped it. The verdict part is code's, the rest is what the agent handed in."""
    out = []
    if set(j.get("danger") or []) & set(marker.STEPS.values()):
        out.append("reach: this is control over the target, a step. What an attacker has from it (a command, data, rights) is not shown")
    out.append("reach: the agent says that it showed: " + reach["shown"])
    out += [f"reach: not shown: {f['result']}; stopped by: {f['stopped_by']}" for f in reach["further"]]
    if reach["budget"]["spent"]:
        out.append(f"reach: the attempt ended at its limit of {reach['budget']['of']} lab calls, so more may be possible")
    return out


def normal_run(run: Any, code: str, mt: str) -> tuple[str, dict[str, Any], Evidence]:
    """(held | reached | unchecked, summary, evidence) of the client from normal_use. `run` starts one execution."""
    r = run(code)
    got = marker.by_normal_use(r, mt)
    over = r.get("launch_error") or r.get("env_error") or (r.get("poc") or {}).get("timeout") or (r.get("poc") or {}).get("exit") != 0
    if r.get("crash"):  # that is not normal use, whatever it brought
        what = "unchecked"
    else:
        what = "reached" if got else "unchecked" if over or not (r.get("exchanged") or {}).get("ok") else "held"
    return what, {"exchanged": r.get("exchanged"), "says": _last_lines((r.get("poc") or {}).get("stdout_tail", "")), "exit": (r.get("poc") or {}).get("exit"),
                  "stderr_tail": _last_lines((r.get("poc") or {}).get("stderr_tail", "")),
                  "signal": (r.get("crash") or {}).get("signal"),
                  **{k: r[k] for k in ("launch_error", "env_error") if r.get(k)}}, r


# -- node ------------------------------------------------------------------------------------------------------------
def execute(ctx: Any, runner: Any, quick: bool = False) -> dict[str, Any]:
    """`quick` is for try_poc (vh/lab/trial.py): stop after a first trigger run that shows nothing. prove never sets it."""
    cur = ctx.state["current"]
    pid = cur["path_id"]
    ho_p = bundles.latest_out(ctx.layout, ctx.run_id, pid, "handoff")
    pw_p = bundles.latest_out(ctx.layout, ctx.run_id, pid, "poc_writer")
    if ho_p is None or pw_p is None:
        raise ValueError("prove needs handoff and poc_writer outputs on this path")
    ho, pw = read_json(ho_p)["body"], read_json(pw_p)["body"]
    t = ho["target"]
    bits, endian, mt = int(t["bits"]), t["endian"], pw["marker_type"]
    ev_dir = ctx.dir / "evidence"
    (ev_dir / "poc").mkdir(parents=True, exist_ok=True)
    (ev_dir / "poc" / "trigger.py").write_text(pw["trigger"]["code"])
    (ev_dir / "poc" / "benign.py").write_text(pw["benign"]["code"])
    base = {"evidence_dir": ctx.layout.rel(ev_dir), "marker_type": mt, "inputs": {
        "handoff": ctx.layout.rel(ho_p), "poc_writer": ctx.layout.rel(pw_p)}}

    def not_runnable(why: str) -> dict[str, Any]:
        summary = {"verdict": "not_runnable", "reason": why}
        write_json(ev_dir / "summary.json", summary)
        return {**base, "verdict": "not_runnable", "conditions": {f"c{i}": False for i in range(1, 5)},
                "runs": [], "nonce_ids": [], "summary": summary}

    if t["format"] != "elf":
        return not_runnable(f"no runner for format {t['format']} (PE runner is an interface only)")
    fixed = fixed_launch(ctx.layout, ctx.state["target"])
    attempt = int(pw_p.parent.name[1:])
    sc = scene.find(ctx.layout, ctx.run_id, pid, attempt)
    launch = fixed or (sc or pw)["launch"]  # runs from before scenarios have the launch in the PoC
    if sc:
        write_json(ev_dir / "scene.json", sc)
        base["environment"] = scene.summary(sc, launch, scene.count(ctx.layout, ctx.run_id, pid, attempt))
    # Defence in depth: commit already checks these (11.7); prove refuses to run a launch that breaks them.
    bad = []
    if launch["argv"][0] != ho["runner"]["target_path"]:
        bad.append(f"argv[0] must be {ho['runner']['target_path']}, got {launch['argv'][0]}")
    bad += [f"env {k} is not allowed" for k in env_violations(launch.get("env") or {})]
    if bad:
        summary = {"verdict": "launch_error", "reason": "; ".join(bad)}
        write_json(ev_dir / "summary.json", summary)
        return {**base, "verdict": "launch_error", "conditions": {f"c{i}": False for i in range(1, 5)},
                "runs": [], "nonce_ids": [], "summary": summary}
    if sc and not scene.images_there(sc):
        summary = {"verdict": "launch_error", "reason": "an image of the environment is gone from this computer; set the environment again"}
        write_json(ev_dir / "summary.json", summary)
        return {**base, "verdict": "launch_error", "conditions": {f"c{i}": False for i in range(1, 5)},
                "runs": [], "nonce_ids": [], "summary": summary}
    try:
        host = {p["id"]: p["path"] for p in ctx.state["target"]["programs"]}
        maddr = mem_write_addr(pw["marker"]["addr"], host) if mt == "mem_write" else None
        sid, launch, libs = snapshot(ctx, ho, launch, runner, sc)
        programs = program_hashes(ho, ctx.state["target"])
    except EnvError as e:
        return not_runnable(str(e))
    (ev_dir / "snapshot_id").write_text(sid + "\n")

    nonces: list[dict[str, Any]] = []
    trig: list[Evidence] = []
    ben: Evidence | None = None
    other = pw.get("other_defect")
    cwe = (other or ho.get("hypothesis") or {}).get("cwe")
    missed = False

    def one(kind: str, code: dict[str, Any]) -> Evidence:
        n = marker.new_nonce()
        nonces.append({"run": len(nonces) + 1, "kind": kind, "nonce": n,
                       "issued_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")})
        write_json(ctx.dir / "nonces.json", {"nonces": nonces})  # before the run: an issued nonce is on record
        used, extra = in_scene(sc, launch, programs)
        poc = PocSpec(marker_type=mt, channel=code["channel"], code=code["code"], launch=used, marker_addr=maddr, extra=extra)
        try:
            return runner.run(sid, poc, n, kind)
        except EnvError as e:
            return {"run_kind": kind, "nonce": n, "env_error": str(e), "snapshot_id": sid}

    plan = ["trigger"] * TRIGGER_RUNS + ["benign"] + (["absent"] if sc and "local" in sc else [])
    absent: Evidence | None = None
    steps_count = not ctx.cfg["graph"].get("results_only")
    for i, kind in enumerate(plan, 1):
        r = one(kind, pw["benign" if kind == "benign" else "trigger"])
        n = r["nonce"]
        write_evidence(ev_dir, i, r, mt, bits, endian)
        if kind == "trigger":
            trig.append(r)
        elif kind == "absent":
            absent = r
        else:
            ben = r
        if r.get("launch_error") or r.get("env_error"):
            break  # the verdict is already fixed (11.6); later runs would only cost time
        if quick and i == 1 and not marker.marker_ok(r, mt, n, bits=bits, endian=endian) and not marker.danger(
                r, n, cwe=cwe, launch=launch):
            missed = True
            break
    if missed:
        j = {"verdict": "crash_only" if trig[0].get("crash") else "failed", "conditions": {f"c{i}": False for i in range(1, 5)}}
    else:
        j = judge(trig, ben, mt, bits=bits, endian=endian, cwe=cwe, launch=launch, absent=absent, steps_count=steps_count)
        if sc and scene.want(mt) and ctx.cfg["graph"].get("normal_use") and (j["verdict"] == "confirmed" or j.get("danger") == ["secret_leaked"]):
            ref = scene.compared(ctx.layout, ctx.run_id, pid, sc, scene.want(mt))
            normal, seen = "unchecked", {}
            if ref:
                nu = read_json(ref)["body"]
                (ev_dir / "poc" / "normal_use.py").write_text(nu["code"])
                normal, seen, r = normal_run(lambda c: one("normal_use", {"channel": pw["trigger"]["channel"], "code": c}), nu["code"], mt)
                write_evidence(ev_dir, len(nonces), r, mt, bits, endian)
                seen["tried"] = nu["tried"]
                base["inputs"]["normal_use"] = ctx.layout.rel(ref)
            if ref or not quick:
                theirs = bool(ctx.cfg["graph"].get("victim_unsure")) and victim_runs(sc, pw["trigger"]["channel"], launch, trig)
                j = judge(trig, ben, mt, bits=bits, endian=endian, cwe=cwe, launch=launch, normal=normal, absent=absent, steps_count=steps_count,
                          victim_run=theirs)
            base["normal_use"] = {"result": normal if ref or not quick else "comes after you hand in", **seen}
    if other:  # the verdict is about that one; the hypothesis keeps what the lab showed for it
        base.update(other_defect=other, hypothesis_grade="crash_only" if (ho.get("repro") or {}).get("reproduced") else "failed")
    runs = [run_summary(i, r, mt, bits, endian) for i, r in enumerate(trig + ([ben] if ben else []) + ([absent] if absent else []), 1)]
    if sc:  # what code saw of the victim, not what the agent says about it
        base["environment"]["sent"] = next((r["around"]["victim"]["sent"] for r in trig if "sent" in ((r.get("around") or {}).get("victim") or {})), None)
    warnings = []
    if mt == "mem_read" and all(marker.marker_ok(r, mt, "", bits=bits, endian=endian) for r in trig) and len(trig) > 1 and not marker.moved(trig):
        warnings.append("the address was the same place in both runs, so it could have been known without reading it: this does not count")
    if absent and marker.by_normal_use(absent, mt):
        warnings.append("the attack also worked without the target, so the environment itself gives it away: this does not count")
    if "reach" in pw:
        base["reach"] = {**pw["reach"], "budget": calls.budget(pw_p.parent, ctx.cfg.get("lab") or {})}
        warnings += reach_says(base["reach"], j)
    said = NORMAL_SAYS.get((base.get("normal_use") or {}).get("result", ""))
    if j.get("danger") == ["victim_triggered"]:
        said = ("normal use: the client got the same, but the victim starts the defect in this environment, so the client saw the same "
                "leak; a human has to compare with a victim that does not")
    if said:
        warnings.append(said)
    if ben and ben.get("crash"):
        warnings.append("benign_crashed")
    if mt == "cmd_exec" and any(r["nonce"] in (r.get("marker_files") or []) and not marker.by_command(r, r["nonce"]) for r in trig):
        warnings.append("the marker file was written by the target itself, not by a command it ran: this does not count")
    summary = {"verdict": j["verdict"], "conditions": j["conditions"], "runs": runs, "warnings": warnings, **({"danger": j["danger"]} if "danger" in j else {}),
               "launch_fixed": fixed is not None, "sandbox": runner.describe() if hasattr(runner, "describe") else None,
               "attached_libs": sorted(libs), **({"normal_use": base["normal_use"]} if "normal_use" in base else {})}
    write_json(ev_dir / "summary.json", summary)
    return {**base, **j, "runs": runs, "nonce_ids": [x["nonce"] for x in nonces], "snapshot_id": sid,
            "benign_crashed": bool(ben and ben.get("crash")), "summary": summary}


def try_normal(ctx: Any, runner: Any) -> dict[str, Any]:
    """One execution of the normal-use agent's draft, for its try_poc."""
    pid, p = ctx.state["current"]["path_id"], ctx.state["pending"]
    ho = read_json(bundles.latest_out(ctx.layout, ctx.run_id, pid, "handoff"))["body"]
    task = read_json(ctx.layout.abs(p["in"]))["task"]
    sc = scene.in_force(ctx.layout, ctx.run_id, pid)
    assert sc is not None
    sid, launch, _ = snapshot(ctx, ho, fixed_launch(ctx.layout, ctx.state["target"]) or sc["launch"], runner, sc)
    mt = next(m for m, w in scene.WANTS.items() if w == task["want"])

    def one(code: str) -> Evidence:
        used, extra = in_scene(sc, launch, program_hashes(ho, ctx.state["target"]))
        return runner.run(sid, PocSpec(marker_type=mt, channel=task["channel"], code=code, launch=used, extra=extra), marker.new_nonce(), "normal_use")

    what, seen, r = normal_run(one, read_json(ctx.layout.abs(p["out"]))["body"]["code"], mt)
    loot = r.get("loot") or {}
    return {"result": what, **seen, "got": {k: loot.get(f"got_{k}") for k in ("secret", "goal")} if mt == "goal" else loot.get("address") if mt == "mem_read"
            else r.get("changed") if mt == "change" else marker.gained(r)}


def make_runner(work: Path, cfg: dict[str, Any]) -> ElfUserRunner:
    docker.work_for(work)
    return (docker.DockerRunner if uses_docker(cfg) else ElfUserRunner)(work, prove_cfg(cfg))


def run(ctx: Any) -> dict[str, Any]:
    return execute(ctx, make_runner(ctx.layout.work, ctx.cfg))
