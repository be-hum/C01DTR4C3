"""The lab: bubblewrap without network, host files or run data. The LLM decides what happens in it.

/target  the target as the proof step sees it                    /pkgs  what was fetched, read-only
/lab     the path's own folder, kept for the whole run           /usr   the host's tools, read-only
/tools   debugging tools made ready once for every target, read-only (absent until `lab_fetch.py tools` ran)
Inside, commands run as root of this small machine; outside that is the ordinary user without any extra right.
"""
from __future__ import annotations

import json
import os
import selectors
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vh.sandbox.elf_user import ROOT_LINKS

HERE = Path(__file__).resolve().parent
DEB_ARCH = {"x86_64": "amd64", "x86": "i386", "arm32le": "armhf", "aarch64": "arm64", "mips32be": "mips",
            "mips32le": "mipsel", "mips64le": "mips64el", "ppc32be": "powerpc"}
# These protect the computer, not the result: one file, one process' memory, number of processes.
LIMITS = ["prlimit", "--fsize=4294967296", "--data=8589934592", "--nproc=8192", "--core=0", "--"]
# What servers started by root expect. Not CAP_SYS_ADMIN: it could undo the read-only mounts.
CAPS = ("CAP_NET_BIND_SERVICE", "CAP_NET_RAW", "CAP_SYS_CHROOT", "CAP_SETUID", "CAP_SETGID", "CAP_CHOWN", "CAP_DAC_OVERRIDE",
        "CAP_FOWNER", "CAP_KILL")


def shared_dir(work: Path, main: dict[str, Any]) -> Path:
    """What was fetched for one binary. The hash keeps two versions with the same file name apart."""
    return work / main["id"] / f"lab-{main['sha256'][:8]}" / "pkgs"


def tools_dir(work: Path) -> Path | None:
    d = work / "_lab_tools"
    return d if (d / "bin").is_dir() else None


def lib_dirs(debs: Path) -> list[str]:
    """Folders with shared libraries, relative to `debs`."""
    if not debs.is_dir():
        return []
    return sorted({p.parent.relative_to(debs).as_posix() for p in debs.rglob("*.so*") if not p.is_dir()})


@dataclass(frozen=True)
class Box:
    files: tuple[tuple[str, str], ...]  # (host path, path below /target) of a single ELF and its libraries
    rootfs: str | None                  # or an extracted firmware root
    main: str                           # /target/...
    home: Path                          # /lab
    pkgs: Path                          # /pkgs
    tools: Path | None = None           # /tools

    def env(self) -> dict[str, str]:
        libs = ":".join(f"/pkgs/debs/{d}" for d in lib_dirs(self.pkgs / "debs"))
        return {"PATH": "/tools/bin:/usr/bin:/bin:/usr/sbin:/pkgs/debs/usr/bin:/pkgs/debs/usr/sbin:/pkgs/py/bin", "HOME": "/lab",
                "LANG": "C.UTF-8", "TARGET": self.main, "LAB_LIBS": libs, "PYTHONPATH": "/pkgs/py"}

    def shell(self) -> str:
        return "/usr/bin/bash"

    def argv(self, home: Path | None = None) -> list[str]:
        """Everything up to the command to run."""
        home = home or self.home
        home.mkdir(parents=True, exist_ok=True)
        self.pkgs.mkdir(parents=True, exist_ok=True)
        a = [*LIMITS, "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--uid", "0", "--gid", "0"]
        for c in CAPS:
            a += ["--cap-add", c]
        a += ["--ro-bind", "/usr", "/usr"]
        for src, dst in ROOT_LINKS:
            a += ["--symlink", src, dst]
        a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/root", "--dir", "/srv", "--dir", "/run",
              "--dir", "/var/log", "--dir", "/var/run", "--dir", "/var/tmp",
              "--overlay-src", str(HERE / "etc"), "--tmp-overlay", "/etc"]
        if self.rootfs:
            a += ["--overlay-src", self.rootfs, "--tmp-overlay", "/target"]
        else:
            a += ["--tmpfs", "/target"]
            for host, inner in self.files:
                a += ["--ro-bind", host, f"/target/{inner}"]
        if self.tools:
            a += ["--ro-bind", str(self.tools), "/tools"]
        return [*a, "--ro-bind", str(self.pkgs), "/pkgs", "--bind", str(home), "/lab", "--chdir", "/lab", "--clearenv", "--"]


class Machine:
    """A box that stays up between commands."""

    def __init__(self, box: Box):
        self.box = box
        self.err = tempfile.TemporaryFile()
        argv = box.argv()
        argv = [*argv[:-1], "--ro-bind", str(HERE / "agent.py"), "/run/agent.py", "--", "/usr/bin/python3", "-I", "/run/agent.py"]
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err, start_new_session=True)

    def alive(self) -> bool:
        return self.p.poll() is None

    def run(self, command: str, timeout_s: float, max_out: int) -> dict[str, Any]:
        assert self.p.stdin and self.p.stdout
        msg = {"command": command, "timeout_s": timeout_s, "max_out": max_out, "env": self.box.env(), "shell": self.box.shell()}
        try:
            self.p.stdin.write(json.dumps(msg).encode() + b"\n")
            self.p.stdin.flush()
        except OSError:
            return self._gone()
        raw, end = b"", time.monotonic() + timeout_s + 30
        with selectors.DefaultSelector() as sel:
            sel.register(self.p.stdout, selectors.EVENT_READ)
            while not raw.endswith(b"\n"):
                chunk = os.read(self.p.stdout.fileno(), 1 << 16) if sel.select(max(0, end - time.monotonic())) else b""
                raw += chunk
                if not chunk or len(raw) > 8 * max_out + 4096:
                    return self._gone()
        try:
            r = json.loads(raw)
            r = {"exit": r["exit"], "output": str(r["output"])}
        except (ValueError, KeyError, TypeError):
            return self._gone()
        return {**r, "timed_out_after_s": timeout_s} if r["exit"] is None else r

    _err_text = ""

    def _gone(self) -> dict[str, Any]:
        self.close()
        return {"exit": None, "output": self._err_text,
                "machine": "stopped; the next command gets a new one (only /lab is kept)"}

    def close(self) -> None:
        if self.alive():
            try:
                os.killpg(self.p.pid, signal.SIGKILL)
            except OSError:
                pass
        self.p.wait()
        if not self.err.closed:
            self.err.seek(0)
            self._err_text = self.err.read(2000).decode("utf-8", "replace")
        for f in (self.p.stdin, self.p.stdout, self.err):
            try:
                f.close()  # type: ignore[union-attr]
            except OSError:
                pass
