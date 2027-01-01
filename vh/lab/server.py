"""MCP server `lab` (stdio, SPEC 11.8): `sh` and `request` for the agent vh is waiting for, `set_scene` and
`try_poc` for poc_writer.
Started by Claude Code.

What happens here is exploration. No edge, verifier or verdict reads it; the agent writes what it learned into its output,
and code checks that. Every command and request is kept in the attempt's `lab_log.jsonl`.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from vh import config
from vh.graph.runner import run_config
from vh.graph.state import Layout, active_run, find_root, load
from vh.lab import calls
from vh.lab.box import DEB_ARCH, Box, Machine, lib_dirs, shared_dir, tools_dir
from vh.nodes import scene
from vh.nodes.handoff import sandbox_path
from vh.nodes.prove import uses_docker
from vh.sandbox import docker

AGENTS = {"reason", "poc_writer", "normal_use"}
TOOLS = """ Also there, except for poc-writer in Docker: valgrind (x86 targets; reports invalid heap reads and writes, use after free and double free with
        address and allocation, also when nothing crashes; the target runs much slower, and a `repro` must not depend on it) and
        gef (gdb with heap commands; start it like gdb)."""
_machine: Machine | None = None


class NoLab(RuntimeError):
    pass


def open_lab(layout: Layout) -> tuple[Box, dict[str, Any], dict[str, Any], Path]:
    """(box, target, lab settings, attempt folder) of the path that is being worked on right now."""
    rid = active_run(layout)
    s = load(layout, rid) if rid else {}
    p = s.get("pending") or {}
    if s.get("status") != "awaiting_agent" or p.get("agent") not in AGENTS:
        raise NoLab("vh is not waiting for an agent that has a lab")
    cfg = run_config(layout, rid)
    docker.work_for(layout.work)
    in_docker = uses_docker(cfg) and (p["agent"] != "reason" or settings(cfg)["reason_backend"] == "docker")
    box = box_for(layout, s, docker.DockerBox if in_docker else Box)
    if in_docker and p["agent"] == "reason":
        seed_libraries(box, s["target"])
    if isinstance(box, docker.DockerBox):
        path = s["current"]["path_id"]
        sc = scene.find(layout, rid, path, p["attempt"]) if p["agent"] == "poc_writer" else scene.in_force(layout, rid, path)
        if sc:  # with stand-ins: the values of an execution are nobody's business before it
            box = replace(box, scene=scene.filled(sc, sc["launch"], "0123456789abcdef", "goal-0123456789abcdef")[0])
    return box, s["target"], settings(cfg), layout.abs(p["dir"])


def settings(cfg: dict[str, Any]) -> dict[str, Any]:
    return {**config.DEFAULTS["lab"], **cfg.get("lab", {})}  # a run made before the lab existed has no such section


def seed_libraries(box: Box, target: dict[str, Any]) -> None:
    """The image lacks most of what a target links against. Copy those libraries from this computer into the lab's
    packages, so that `LD_LIBRARY_PATH=$LAB_LIBS` starts the target as it starts here."""
    main = next(x for x in target["programs"] if x["role"] == "main")
    if target.get("rootfs") or target["arch"] != "x86_64":
        return
    folder = box.pkgs / "debs" / "usr" / "lib" / "x86_64-linux-gnu"
    for line in subprocess.run(["ldd", str(main["path"])], capture_output=True, text=True).stdout.splitlines():
        name, _, rest = line.strip().partition(" => ")
        if rest.startswith("/") and not docker.has_lib("x86_64", name) and not (folder / name).is_file():
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copy(rest.split(" (")[0], folder / name)


def box_for(layout: Layout, s: dict[str, Any], kind: type[Box] = Box) -> Box:
    """The lab of the current path. reason and poc_writer share its folder /lab; normal_use must not see what they left there."""
    t, rid = s["target"], s["run_id"]
    if t["format"] != "elf":
        raise NoLab(f"no lab for format {t['format']}")
    main = next(x for x in t["programs"] if x["role"] == "main")
    root = t.get("rootfs")
    files = () if root else tuple((str(Path(x["path"]).resolve()), sandbox_path(t, x).removeprefix("/target/"))
                                  for x in t["programs"])
    pkgs = shared_dir(layout.work.resolve(), main)
    return kind(files, str(Path(root).resolve()) if root else None, sandbox_path(t, main),
               pkgs.parent / (f"{rid}-{s['current']['path_id']}" + ("-normal" if (s.get("pending") or {}).get("agent") == "normal_use" else "")), pkgs,
               tools_dir(layout.work.resolve()) if kind is Box else None)  # valgrind fits only the libc it was fetched for


def close() -> None:
    global _machine
    if _machine is not None:
        _machine.close()
    _machine = None


def _log(d: Path, **rec: Any) -> None:
    with open(d / "lab_log.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")


def _calls_left(cfg: dict[str, Any], d: Path) -> int | None:
    """None: no limit (reason explores freely). poc_writer only has to trigger what was found."""
    n = {"poc_writer": cfg["poc_calls"], "normal_use": cfg.get("normal_calls")}.get(d.parent.name)
    return None if n is None else max(0, n - calls.spent(d))


def _need_call(cfg: dict[str, Any], d: Path) -> None:
    if _calls_left(cfg, d) == 0:
        raise NoLab(f"all {calls.spent(d)} lab calls in this attempt's budget are used. What is in the out file is what "
                    "counts now: write your best version there, with what you learned in note, and reply")


def _left(cfg: dict[str, Any], d: Path) -> dict[str, int]:
    n = _calls_left(cfg, d)
    return {} if n is None else {"calls_left": n}


def do_sh(layout: Layout, command: str, timeout_s: int = 60, fresh: bool = False) -> dict[str, Any]:
    global _machine
    box, _, cfg, d = open_lab(layout)
    _need_call(cfg, d)
    t0 = time.monotonic()
    if _machine is None or fresh or _machine.box != box or not _machine.alive():
        close()
        _machine = docker.DockerMachine(box) if isinstance(box, docker.DockerBox) else Machine(box)
    r = _machine.run(command, max(1, min(int(timeout_s), cfg["max_timeout_s"])), cfg["max_out"])
    _log(d, tool="sh", command=command, exit=r["exit"], seconds=round(time.monotonic() - t0, 1), output=r["output"][-2000:])
    return {**r, **_left(cfg, d)}


def do_try(layout: Layout) -> dict[str, Any]:
    from vh.lab import trial

    _, _, cfg, d = open_lab(layout)
    if d.parent.name == "reason":
        raise NoLab("try_poc is for poc_writer and normal_use")
    _need_call(cfg, d)
    t0, n = time.monotonic(), sum(1 for x in d.glob("try*")) + 1
    r = trial.run(layout, load(layout, d.parents[2].name), n)
    _log(d, tool="try_poc", seconds=round(time.monotonic() - t0, 1), **({"errors": r["errors"]} if "errors" in r else
                                                                      {"try": n, "verdict": r.get("verdict") or r["result"]}))
    return {**r, **_left(cfg, d)}


def do_scene(layout: Layout, sc: Any) -> dict[str, Any]:
    from vh.lab import trial

    _, _, cfg, d = open_lab(layout)
    if d.parent.name != "poc_writer":
        raise NoLab("set_scene is for poc_writer")
    _need_call(cfg, d)
    if any(d.glob("try*")):  # a draft only gets that far in an environment that is set
        raise NoLab("the environment is fixed since your first try_poc: change the PoC, not what it runs in. If the environment "
                    "itself is wrong, say why in note.open_questions; the next attempt may set another one")
    t0 = time.monotonic()
    r = trial.set_scene(layout, load(layout, d.parents[2].name), sc)
    _log(d, tool="set_scene", scene=sc, seconds=round(time.monotonic() - t0, 1), **{k: r[k] for k in ("errors", "ok", "build_error") if k in r})
    return {**r, **_left(cfg, d)}


def do_request(layout: Layout, what: str, why: str) -> dict[str, Any]:
    box, t, cfg, d = open_lab(layout)
    if not cfg["fetch"]:
        return {"ok": False, "error": "fetching is switched off for this run (lab.fetch); do without it"}
    box.pkgs.mkdir(parents=True, exist_ok=True)
    if "://" in what:
        args = ["url", what]
    elif what.startswith("pypi:"):
        args = ["pypi", what[5:]]
    else:
        name, _, arch = what.partition(":")
        args = ["package", name, arch or DEB_ARCH.get(t["arch"], t["arch"])]
    fetcher = Path(__file__).resolve().parents[2] / "infra" / "lab_fetch.py"
    try:
        cmd = (docker.fetch_command(fetcher, args, box.pkgs) if isinstance(box, docker.DockerBox)
               else [sys.executable, "-I", str(fetcher), *args, str(box.pkgs)])
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=1200, stdin=subprocess.DEVNULL)
        r = json.loads(p.stdout)
    except (subprocess.TimeoutExpired, ValueError) as exc:
        r = {"ok": False, "error": f"the fetcher failed: {type(exc).__name__}"}
    if r.get("ok"):
        r["LAB_LIBS"] = [f"/pkgs/debs/{x}" for x in lib_dirs(box.pkgs / "debs")]
    _log(d, tool="request", what=what, why=why, result=r)
    return r


def main() -> None:
    from mcp.server.fastmcp import FastMCP

    mcp, layout = FastMCP("lab"), Layout(find_root())

    def answer(f: Any, *a: Any) -> str:
        try:
            return json.dumps(f(layout, *a), ensure_ascii=False)
        except (NoLab, docker.DockerUnavailable) as exc:
            return json.dumps({"error": str(exc)})

    def sh(command: str, timeout_s: int = 60, fresh: bool = False) -> str:
        """Run a bash command in the lab, an isolated machine without network that holds the target.
        $TARGET is the program, /lab your folder, /pkgs what you requested, $LAB_LIBS the library folders in it
        (`LD_LIBRARY_PATH=$LAB_LIBS $TARGET ...`). gdb, gdb-multiarch, qemu-<arch>, strace, ltrace, gcc, python3 and tmux are
        there; you are root (poc-writer: the user of the proof, in its environment once set_scene has set one; the shell is then its /bin/sh). The machine stays up between calls: background servers and tmux sessions (an interactive gdb)
        go on. `fresh` starts a new machine and keeps only /lab. A call may take up to 600 seconds; run longer work in the
        background."""
        return answer(do_sh, command, timeout_s, fresh)

    mcp.tool(description=(sh.__doc__ or "") + (TOOLS if tools_dir(layout.work.resolve()) else ""))(sh)

    @mcp.tool()
    def try_poc() -> str:
        """Run the out file you wrote exactly as the proof step will (same checks, sandbox and judge, a fresh nonce per run)
        and get the verdict, per run signal, pc against expected_pc, sp_word (the word a return takes), fault_addr, stderr,
        and the registers. It stops after the first trigger run if that shows nothing. No arguments: write the file first.
        For normal-use: runs your script once and says what it brought back."""
        return answer(do_try)

    @mcp.tool()
    def set_scene(scene: dict[str, Any]) -> str:
        """Set the environment of the PoC: {story, protected, conditions, launch, dockerfile, files, peers, victim, lock, guarded, local} as described in
        your instructions. vh checks it, builds the images, starts the real target in it once, lets the victim use it, and keeps it when the
        target runs normally. Fixed from the first try_poc on."""
        return answer(do_scene, scene)

    @mcp.tool()
    def request(what: str, why: str) -> str:
        """Ask the outside for something the lab lacks, e.g. a library the target needs. `what` is a package name of this
        machine's Linux distribution (its dependencies come along; for the target's architecture, or `name:amd64` for a tool),
        `pypi:<name>` or `pypi:<name>==<version>` for a Python package (angr, unicorn, pwntools, ...), or an https address of a .deb from Debian's or Ubuntu's
        own archives (older versions) or of a source archive on github.com or ftp.gnu.org. It appears below /pkgs."""
        return answer(do_request, what, why)

    try:
        mcp.run()
    finally:
        close()


if __name__ == "__main__":
    main()
