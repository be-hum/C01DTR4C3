"""First runner (SPEC 11.1-11.3): bubblewrap + native or qemu-user + gdb, for one Linux ELF target (or a firmware
rootfs run in user mode).

Outer sandbox: every namespace unshared (network = loopback only), rootfs read-only with a throwaway overlay, the
marker directory bound only here. The PoC runs in a nested sandbox started by driver.py that shares the network
namespace and nothing of the file system that matters (no /target, no /snitch_marker).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vh.sandbox import marker
from vh.sandbox.base import EnvError, Evidence, PocSpec, TargetSpec

RUNNER_VERSION = "elf_user/2"
HERE = Path(__file__).resolve().parent
HOST_ARCH = "x86_64"
ROOT_LINKS = (("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64"), ("usr/sbin", "/sbin"))

# classify arch name -> (qemu-user binary, candidate cross sysroots for a single ELF)
QEMU: dict[str, tuple[str, tuple[str, ...]]] = {
    "arm32le": ("qemu-arm", ("/usr/arm-linux-gnueabihf", "/usr/arm-linux-gnueabi")),
    "arm32be": ("qemu-armeb", ()),
    "aarch64": ("qemu-aarch64", ("/usr/aarch64-linux-gnu",)),
    "mips32be": ("qemu-mips", ("/usr/mips-linux-gnu",)),
    "mips32le": ("qemu-mipsel", ("/usr/mipsel-linux-gnu",)),
    "mips64be": ("qemu-mips64", ("/usr/mips64-linux-gnuabi64",)),
    "mips64le": ("qemu-mips64el", ("/usr/mips64el-linux-gnuabi64",)),
    "x86": ("qemu-i386", ("/usr/i686-linux-gnu",)),
    "ppc32be": ("qemu-ppc", ("/usr/powerpc-linux-gnu",)),
}


def mode_for(arch: str) -> str:
    return "native" if arch == HOST_ARCH else "qemu-user"


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256(RUNNER_VERSION.encode())
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            h.update(f"L {rel} {os.readlink(p)}\n".encode())
        elif p.is_file():
            h.update(f"F {rel} {hashlib.sha256(p.read_bytes()).hexdigest()}\n".encode())
    return h.hexdigest()


def _make_readonly(root: Path) -> None:
    for p in sorted(root.rglob("*"), reverse=True):
        if not p.is_symlink():
            p.chmod(0o555)
    root.chmod(0o555)


def _rm_tree(root: Path) -> None:
    if root.exists():
        for p in [root, *root.rglob("*")]:
            if p.is_dir() and not p.is_symlink():
                p.chmod(0o755)
        shutil.rmtree(root)


@dataclass
class Outcome:
    """How the outer sandbox ended. `seen`: parts of the result the host observed itself (they win)."""
    returncode: int
    stderr: str
    seen: dict[str, Any] = field(default_factory=dict)


def _read(p: Path, limit: int = 1 << 20) -> bytes:
    """A file code in a sandbox wrote: never through a link it may have planted."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return b""
    with os.fdopen(fd, "rb") as f:
        return f.read(limit) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else b""


def loot(ex: Path, scene: dict[str, Any], channel: str, maps: list[list[Any]] | None = None) -> dict[str, Any]:
    """What came back of the values planted for this execution. A PoC that talks to the target reports it; otherwise it can
    only show in what the target itself prints, since the PoC is over before the target starts."""
    secret, goal = scene["secret"].encode(), scene["goal"].encode()
    if channel == "local":
        seen_s, seen_g = _read(ex / "result" / "out.secret"), _read(ex / "result" / "out.goal")
    elif channel == "tcp":
        seen_s, seen_g = _read(ex / "out" / "secret"), _read(ex / "out" / "goal")
    else:
        seen_s = seen_g = _read(ex / "result" / "target.out")
    return {"secret": scene["secret"], "goal": scene["goal"], "address": marker.address(_read(ex / "out" / "address"), maps), "got_secret": secret in seen_s, "got_goal": goal in seen_g}


def exchanged(ex: Path, channel: str, ev: Evidence, start: str | None = None) -> dict[str, Any]:
    """Did the client that only uses normal functions really deal with the target? `ok` needs something in both directions. With
    the channels that are over before the target starts, that is an input it left and a target that ran with it."""
    if channel == "local":
        did = _read(ex / "result" / "out.talk").decode("ascii", "replace").split()
        n = {k: did.count(k) for k in ("target", "connect", "file")}
        return {"ok": bool(n["target"]) if start == "attacker" else any(n.values()), **n}
    if channel != "tcp":
        gave = [n for n in ("argv.json", "env.json", "input.bin", "stdin.bin") if _read(ex / "out" / n).strip() not in (b"", b"[]", b"{}")]
        return {"ok": bool(gave) and not ev["launch_error"] and not ev["env_error"], "gave": gave}
    conns = [tuple(map(int, x.split())) for x in _read(ex / "out" / "talk").splitlines()
             if len(x.split()) == 2 and all(p.isdigit() for p in x.split())]
    return {"ok": any(s and r for s, r in conns), "connections": len(conns), "sent": sum(s for s, _ in conns),
            "received": sum(r for _, r in conns)}


def own_work(ev: Evidence, scene: dict[str, Any], loaded: list[str]) -> None:
    """Code that the environment brought along itself must not run under the target: it could leave the marker or give the
    secret away. What the distribution delivered may."""
    made = {*(scene.get("built") or {}).get("made", []), *(f["path"] for f in scene.get("files") or [])}
    for c in [*ev["commands"], *(ev.get("door") or [])]:
        if c["exec"] in made or made.intersection(c.get("argv") or []):
            c["made"] = True  # marker.by_command does not count it
    foreign = sorted(made.intersection(loaded))
    if foreign and not ev["env_error"]:
        ev["launch_error"] = {"reason": "own_library_in_the_target", "files": foreign[:10],
                              "hint": "the target may only load its own libraries and those of the distribution's packages. Install them "
                                      "in a RUN that does nothing but call the package manager, before the steps that change the system otherwise"}


class ElfUserRunner:
    scenes = False  # can it set up more than a launch? (vh/sandbox/docker.py can)

    def __init__(self, work: Path, prove_cfg: dict[str, Any]):
        self.work = work
        self.cfg = prove_cfg
        self._snap: dict[str, tuple[TargetSpec, Path]] = {}

    # -- where the tools come from (vh/sandbox/docker.py: from the image) ------------------------------------------
    def which(self, exe: str) -> str | None:
        return shutil.which(exe, path="/usr/bin:/usr/sbin")  # not PATH: a venv may shadow python3

    def sysroot(self, cand: str) -> bool:
        return Path(cand).is_dir()

    def needs(self) -> tuple[str, ...]:
        return ("bwrap", "python3", "setarch")

    def describe(self) -> dict[str, Any]:
        return {"backend": "bwrap"}

    # -- environment ----------------------------------------------------------------------------------------------
    def tools(self, target: TargetSpec) -> dict[str, str]:
        """The executables this target needs. Missing ones are an environment error (-> not_runnable)."""
        need = {x: x for x in self.needs()}
        if mode_for(target.arch) == "native":
            need["gdb"] = "gdb"
        else:
            if target.arch not in QEMU:
                raise EnvError(f"no qemu-user mapping for arch {target.arch}")
            need["qemu"] = QEMU[target.arch][0]
            need["gdb"] = "gdb-multiarch"
        found = {}
        for k, exe in need.items():
            p = self.which(exe)
            if p is None:
                raise EnvError(f"{exe} not found under /usr (the sandbox only sees /usr)")
            found[k] = p
        return found

    def qemu_prefix(self, target: TargetSpec) -> tuple[str, str]:
        """(-L for qemu, sysroot for gdb). Firmware: the rootfs itself. Single ELF: the host cross sysroot."""
        if target.rootfs:
            return "/target", "/target"
        for cand in QEMU[target.arch][1]:
            if self.sysroot(cand):
                return cand, cand
        raise EnvError(f"no cross sysroot for {target.arch} (looked in {', '.join(QEMU[target.arch][1]) or '-'})")

    # -- Runner ---------------------------------------------------------------------------------------------------
    def prepare(self, target: TargetSpec) -> str:
        """Build work/<name>/rootfs (single ELF) or use the extracted rootfs as is; snapshot id = content hash."""
        if target.rootfs:
            root = Path(target.rootfs)
        else:
            root = self.work / target.name / "rootfs"
            stage = self.work / target.name / "rootfs.new"
            _rm_tree(stage)
            stage.mkdir(parents=True)
            for host, inner in target.files:
                dst = stage / inner
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(host, dst)
            new_id = _tree_hash(stage)
            if not root.exists() or _tree_hash(root) != new_id:
                _rm_tree(root)
                stage.rename(root)
                _make_readonly(root)
            else:
                _rm_tree(stage)
        sid = _tree_hash(root)
        self._snap[sid] = (target, root)
        return sid

    def outer_argv(self, root: Path, ex: Path) -> list[str]:
        a = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--ro-bind", "/usr", "/usr"]
        for src, dst in ROOT_LINKS:
            a += ["--symlink", src, dst]
        a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
              "--ro-bind", str(HERE.parent / "lab" / "etc"), "/etc",  # user names, hosts: programs look them up
              "--overlay-src", str(root), "--tmp-overlay", "/target",
              "--bind", str(ex / "marker"), "/snitch_marker",
              "--ro-bind", str(HERE / "driver.py"), "/snitch/driver.py",
              "--ro-bind", str(HERE / "gdbscript.py"), "/snitch/gdbscript.py",
              "--ro-bind", str(ex / "job.json"), "/job/job.json",
              "--ro-bind", str(ex / "poc"), "/job/poc",
              "--bind", str(ex / "out"), "/job/out",
              "--bind", str(ex / "result"), "/job/result",
              "--chdir", "/tmp", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
              "--", "/usr/bin/python3", "-I", "/snitch/driver.py"]
        return a

    def job(self, target: TargetSpec, poc: PocSpec, nonce: str, tools: dict[str, str]) -> dict[str, Any]:
        mode = mode_for(target.arch)
        launch = poc.launch
        pc = marker.derive_pc(nonce, target.bits)
        j: dict[str, Any] = {
            "mode": mode, "gdb": tools["gdb"], "argv": list(launch["argv"]), "env": dict(launch.get("env") or {}),
            "cwd": str(Path(launch["argv"][0]).parent), "channel": poc.channel, "port": launch.get("port"),
            "ready": launch.get("ready", "delay") if poc.channel == "tcp" else "none",
            "ready_delay_s": self.cfg["ready_delay_s"], "boot_timeout_s": self.cfg["boot_timeout_s"],
            "run_timeout_s": self.cfg["run_timeout_s"], "settle_s": self.cfg["settle_s"],
            "bits": target.bits, "endian": target.endian, "watch": poc.marker_addr,
            "programs": poc.extra.get("programs") or {}, "aslr": poc.marker_type == "mem_read",
            "forbidden_env": list(self.cfg["forbidden_env"]), "forbidden_env_prefix": list(self.cfg["forbidden_env_prefix"]),
            "poc_env": {"SNITCH_NONCE": nonce, "SNITCH_PC": hex(pc), "SNITCH_HOST": "127.0.0.1",
                        "SNITCH_PORT": str(launch.get("port") or ""), "SNITCH_CHANNEL": poc.channel,
                        "SNITCH_ARCH": target.arch},
        }
        if mode == "qemu-user":
            j["qemu"] = tools["qemu"]
            j["qemu_L"], j["sysroot"] = self.qemu_prefix(target)
            if poc.marker_type == "cmd_exec":
                j["strace"] = self.which("strace")
                if j["strace"] is None:
                    raise EnvError("strace not found under /usr (needed to see commands under qemu)")
        return j

    def launch(self, root: Path, ex: Path, job: dict[str, Any], limit: float) -> Outcome:
        try:
            p = subprocess.run(self.outer_argv(root, ex), capture_output=True, timeout=limit)
        except subprocess.TimeoutExpired:
            raise EnvError(f"sandbox did not finish within {limit}s")
        return Outcome(p.returncode, p.stderr[-800:].decode("utf-8", "replace"))

    def run(self, snapshot_id: str, poc: PocSpec, nonce: str, run_kind: str) -> Evidence:
        if snapshot_id not in self._snap:
            raise EnvError(f"unknown snapshot {snapshot_id}")
        target, root = self._snap[snapshot_id]
        scene = poc.extra.get("scene")
        if scene and not self.scenes and any(scene.get(k) for k in ("files", "peers", "victim", "lock", "local", "guarded", "names", "tls", "attacker_apart")):
            raise EnvError("this scenario needs containers (prove.backend = \"docker\")")
        tools = self.tools(target)
        base = self.work / target.name / "exec"
        base.mkdir(parents=True, exist_ok=True)
        ex = Path(tempfile.mkdtemp(prefix=f"{run_kind}-", dir=base))
        try:
            for d in ("poc", "out", "result", "marker"):
                (ex / d).mkdir()
            if run_kind == "normal_use" and poc.channel in ("tcp", "local"):
                shutil.copyfile(HERE / "talk.py", ex / "poc" / "poc.py")
                (ex / "poc" / "client.py").write_text(poc.code)
            else:
                (ex / "poc" / "poc.py").write_text(poc.code)
            job = {**self.job(target, poc, nonce, tools), "kind": run_kind}
            if "local" in job:
                job["local"].update(absent=run_kind == "absent", first_look=run_kind == "scene")
            if scene:
                (ex / "scene.json").write_text(json.dumps(scene))  # for the host side only; nothing mounts it
            (ex / "job.json").write_text(json.dumps(job, sort_keys=True))
            limit = self.cfg["boot_timeout_s"] + 2 * self.cfg["run_timeout_s"] + self.cfg["settle_s"] + 60
            if scene:
                limit += self.cfg["boot_timeout_s"] * 6 + self.cfg["run_timeout_s"] + 120  # peers and the victim
            p = self.launch(root, ex, job, limit)
            rp = ex / "result" / "result.json"
            if not rp.is_file():
                raise EnvError(f"sandbox produced no result (exit {p.returncode}): {p.stderr}")
            r = {**json.loads(_read(rp, 1 << 26)), **p.seen}
            gdb_log = _read(ex / "result" / "gdb.log", 1 << 26).decode("utf-8", "replace")
            # The host lists the marker directory itself; the driver's own listing is only a cross-check.
            files = sorted(f.name for f in (ex / "marker").iterdir())
            ev = self._evidence(r, run_kind, nonce, snapshot_id, files, gdb_log)
            if scene:
                ev["maps"] = r.get("maps") if poc.marker_type == "mem_read" else None
                ev["loot"] = loot(ex, scene, poc.channel, ev["maps"])
                ev["around"] = r.get("around", {})
                if run_kind == "normal_use":
                    ev["exchanged"] = exchanged(ex, poc.channel, ev, (scene.get("local") or {}).get("start"))
                own_work(ev, scene, r.get("loaded") or [])
            return ev
        finally:
            shutil.rmtree(ex, ignore_errors=True)

    @staticmethod
    def _evidence(r: dict[str, Any], run_kind: str, nonce: str, sid: str, files: list[str],
                  gdb_log: str) -> Evidence:
        t = r.get("target") or {}
        ev: Evidence = {
            "run_kind": run_kind, "nonce": nonce, "snapshot_id": sid,
            "exit": {"code": t.get("code")} if t.get("event") == "exited" else {},
            "crash": t.get("crash") if t.get("event") == "signal" else None,
            "target_event": t.get("event"), "still_running": r.get("still_running", False),
            "marker_files": files, "marker_dir_empty_before": r.get("marker_dir_empty_before"),
            "mem_hits": r.get("mem_hits", []), "commands": r.get("commands", []), "ready": r.get("ready"),
            **{k: r[k] for k in ("door", "attacker", "changed") if k in r},
            "launch_error": r.get("launch_error"), "env_error": r.get("env_error"),
            "poc": r.get("poc", {}), "poc_violations": r.get("poc_violations", []),
            "launch_used": r.get("launch"), "stdout_tail": r.get("stdout_tail", ""),
            "stderr_tail": r.get("stderr_tail", ""), "duration": r.get("duration"),
            "timeline": r.get("timeline", []), "gdb_log": gdb_log[-20000:],
            "config_check": r.get("config_check", {}),
        }
        if ev["crash"] is None and t.get("event") == "signal":
            ev["crash"] = {}
        if t.get("event") == "error":
            ev["env_error"] = ev["env_error"] or f"gdb: {t.get('error')}"
        if ev["crash"]:
            ev["exit"] = {"signal": ev["crash"].get("signal")}
        return ev
