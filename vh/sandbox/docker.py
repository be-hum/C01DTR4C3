"""The PoC stage in containers of one fixed image (SPEC 11.9): poc_writer's lab, try_poc and prove.

Only vh talks to Docker. Whoever controls the Docker daemon controls the computer, so no container gets its socket and no
agent gets a tool for it. A proof uses two containers per execution: the target's, with the marker folder, and the PoC's,
which shares nothing with it but the network namespace (loopback only).

    python -m vh.sandbox.docker      build the image now instead of when it is first needed
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from vh.lab.box import Box, Machine
from vh.sandbox.base import EnvError, TargetSpec
from vh.sandbox.elf_user import QEMU, ElfUserRunner, Outcome

HERE = Path(__file__).resolve().parent
ETC = HERE.parent / "lab" / "etc"
CONTEXT = HERE.parents[1] / "infra" / "docker"
SYSTEM_DIRS = ("/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib")
BUILD_TIMEOUT_S = 3600
CLI_TIMEOUT_S = 120


class DockerUnavailable(RuntimeError):
    """Docker itself is missing or broken. Not an EnvError: the run stops and can go on later, no verdict is given."""


def cli(*args: str, timeout: float = CLI_TIMEOUT_S, check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        p = subprocess.run(["docker", *args], capture_output=True, text=True, errors="replace", timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise DockerUnavailable("docker is not installed; the PoC stage needs it (README: 설치)") from None
    except subprocess.TimeoutExpired:
        raise DockerUnavailable(f"docker {args[0]} did not answer within {timeout:.0f}s") from None
    if check and p.returncode:
        raise DockerUnavailable(f"docker {args[0]} failed: {p.stderr.strip()[-800:]}")
    return p


# -- image -----------------------------------------------------------------------------------------------------------
def tag() -> str:
    """The Dockerfile names the image: a changed Dockerfile is another image, never a silently different one."""
    return "coldtrace-poc:" + hashlib.sha256((CONTEXT / "Dockerfile").read_bytes()).hexdigest()[:12]


@lru_cache(maxsize=None)
def image() -> str:
    """Id of the tool image. Builds it when this machine does not have it yet."""
    name = tag()
    p = cli("image", "inspect", "-f", "{{.Id}}", name, check=False)
    if p.returncode:
        if "no such image" not in p.stderr.lower():
            raise DockerUnavailable(f"docker does not answer: {p.stderr.strip()[-500:]}")
        cli("build", "-t", name, str(CONTEXT), timeout=BUILD_TIMEOUT_S)
        p = cli("image", "inspect", "-f", "{{.Id}}", name)
    return p.stdout.strip()


PROBE = """import json,os,sys
dirs,roots=json.loads(sys.argv[1])
print(json.dumps({"libs":{d:[n for n in os.listdir(d) if ".so" in n] for d in dirs if os.path.isdir(d)},
"bin":os.listdir("/usr/bin"),"roots":[r for r in roots if os.path.isdir(r)]}))"""


@lru_cache(maxsize=None)
def contents() -> dict[str, Any]:
    """What the image has: libraries per folder, programs, cross sysroots. The host's own do not count here."""
    roots = [r for _, rs in QEMU.values() for r in rs]
    ask = json.dumps([[*SYSTEM_DIRS, *(f"{r}/lib" for r in roots)], roots])
    return json.loads(cli("run", "--rm", "--network", "none", image(), "/usr/bin/python3", "-I", "-c", PROBE, ask).stdout)


def has_lib(arch: str, name: str) -> bool:
    dirs = SYSTEM_DIRS if arch == "x86_64" else [f"{r}/lib" for r in QEMU.get(arch, ("", ()))[1]]
    return any(name in contents()["libs"].get(d, ()) for d in dirs)


# -- containers ------------------------------------------------------------------------------------------------------
def _bind(src: Path | str, dst: str, ro: bool = True) -> list[str]:
    return ["--mount", f"type=bind,source={src},target={dst}" + (",readonly" if ro else "")]


def common(name: str, network: str) -> list[str]:
    """Options every container of the PoC stage gets: no outside network, no capability, an ordinary user."""
    a = ["--name", name, "--label", "coldtrace=poc", "--init", "--network", network, "--user", f"{os.getuid()}:{os.getgid()}",
         "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", f"seccomp={CONTEXT / 'seccomp.json'}",
         "--pids-limit", "4096", "--ulimit", "core=0", "--ulimit", "fsize=4294967296"]
    for f in ("passwd", "group", "nsswitch.conf", "protocols", "services"):  # programs look names up in them
        a += _bind(ETC / f, f"/etc/{f}")
    return a


def new_name(kind: str) -> str:
    return f"coldtrace-{kind}-{os.getpid()}-{os.urandom(4).hex()}"


def remove(*names: str) -> None:
    try:
        cli("rm", "-f", "-v", *names, check=False)
    except DockerUnavailable:
        pass


def copy_target(root: Path, name: str) -> None:
    """The container's own copy of /target: writes to it end with the container."""
    cli("cp", "-a", f"{root}/.", f"{name}:/target", timeout=600)


# -- lab -------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class DockerBox(Box):
    """poc_writer's lab: the image and the ordinary user of the proof, so what works here works there."""

    def env(self) -> dict[str, str]:
        return {**super().env(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/pkgs/debs/usr/bin:/pkgs/debs/usr/sbin:/pkgs/py/bin"}


class DockerMachine(Machine):
    def __init__(self, box: DockerBox):  # noqa: super().__init__ would start bubblewrap
        self.box, self.name = box, new_name("lab")
        self.err = tempfile.TemporaryFile()
        box.home.mkdir(parents=True, exist_ok=True)
        box.pkgs.mkdir(parents=True, exist_ok=True)
        a = ["create", "-i", *common(self.name, "none"), "--tmpfs", "/tmp:exec,mode=1777", "--workdir", "/lab",
             *_bind(box.home, "/lab", ro=False), *_bind(box.pkgs, "/pkgs"),
             *_bind(HERE.parent / "lab" / "agent.py", "/run/agent.py")]
        if not box.rootfs:
            for host, inner in box.files:
                a += _bind(host, f"/target/{inner}")
        cli(*a, image(), "/usr/bin/python3", "-I", "/run/agent.py")
        try:
            if box.rootfs:
                copy_target(Path(box.rootfs), self.name)
        except DockerUnavailable:
            remove(self.name)
            raise
        self.p = subprocess.Popen(["docker", "start", "-a", "-i", self.name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=self.err, start_new_session=True)

    def close(self) -> None:
        remove(self.name)  # killing the client alone would leave the container running
        super().close()


# -- proof -----------------------------------------------------------------------------------------------------------
class DockerRunner(ElfUserRunner):
    """ElfUserRunner with the image's tools instead of the host's, and the PoC in a container of its own."""

    def which(self, exe: str) -> str | None:
        return f"/usr/bin/{exe}" if exe in contents()["bin"] else None

    def sysroot(self, cand: str) -> bool:
        return cand in contents()["roots"]

    def tools(self, target: TargetSpec) -> dict[str, str]:
        found = super().tools(target)
        return {k: v for k, v in found.items() if k != "bwrap"}

    def needs(self) -> tuple[str, ...]:
        return ("python3", "setarch")

    def describe(self) -> dict[str, Any]:
        return {"backend": "docker", "image": tag(), "image_id": image()}

    def job(self, target: TargetSpec, poc: Any, nonce: str, tools: dict[str, str]) -> dict[str, Any]:
        return {**super().job(target, poc, nonce, tools), "poc_by": "host"}

    def launch(self, root: Path, ex: Path, job: dict[str, Any], limit: float) -> Outcome:
        t, p = new_name("target"), new_name("poc")
        client: subprocess.Popen[bytes] | None = None
        with tempfile.TemporaryFile() as err:
            try:
                cli("create", *common(t, "none"), "--tmpfs", "/tmp:exec,mode=1777", "--workdir", "/tmp", "--env", "HOME=/tmp",
                    *_bind(ex / "marker", "/snitch_marker", ro=False), *_bind(HERE / "driver.py", "/snitch/driver.py"),
                    *_bind(HERE / "gdbscript.py", "/snitch/gdbscript.py"), *_bind(ex / "job.json", "/job/job.json"),
                    *_bind(ex / "out", "/job/out"), *_bind(ex / "result", "/job/result", ro=False),
                    image(), "/usr/bin/python3", "-I", "/snitch/driver.py")
                copy_target(root, t)
                client = subprocess.Popen(["docker", "start", "-a", t], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=err, start_new_session=True)
                return self._drive(client, err, t, p, ex, job, limit)
            finally:
                remove(p, t)
                if client is not None and client.poll() is None:
                    os.killpg(client.pid, signal.SIGKILL)
                    client.wait()

    def _drive(self, client: subprocess.Popen[bytes], err: Any, t: str, p: str, ex: Path, job: dict[str, Any],
               limit: float) -> Outcome:
        """Wait for the driver; when it asks for the PoC, run that in its own container and tell the driver."""
        end, seen, done = time.monotonic() + limit, {}, False
        while client.poll() is None:
            if time.monotonic() > end:
                raise EnvError(f"sandbox did not finish within {limit}s")
            if not done and (ex / "result" / "poc.wanted").exists():
                seen, done = self._poc(t, p, ex, job), True
                tmp = ex / "result" / "poc.done.tmp"
                tmp.write_text("{}")
                tmp.rename(ex / "result" / "poc.done")
            time.sleep(0.03)
        err.seek(0)
        return Outcome(client.returncode, err.read()[-800:].decode("utf-8", "replace"), seen)

    def _poc(self, t: str, p: str, ex: Path, job: dict[str, Any]) -> dict[str, Any]:
        """What the host itself saw of the PoC; it replaces anything the target's container says about it."""
        cli("run", "-d", *common(p, f"container:{t}"), "--read-only", "--tmpfs", "/tmp:exec,mode=1777", "--workdir", "/tmp",
            *_bind(ex / "poc", "/poc"), *_bind(ex / "out", "/out", ro=False), image(), "/usr/bin/sleep", "infinity")
        mounts = json.loads(cli("inspect", "-f", "{{json .Mounts}}", p).stdout)
        look = cli("exec", p, "/usr/bin/python3", "-I", "-c",
                   "import os,sys;sys.stdout.write(repr(any(map(os.path.exists,('/snitch_marker','/target','/job')))))")
        env = {"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1", **job["poc_env"]}
        sets = [x for k in sorted(env) for x in ("--env", f"{k}={env[k]}")]
        res: dict[str, Any] = {"timeout": False}
        try:
            r = subprocess.run(["docker", "exec", *sets, p, "/usr/bin/python3", "-I", "/poc/poc.py"], capture_output=True,
                               stdin=subprocess.DEVNULL, timeout=job["run_timeout_s"])
            res.update(exit=r.returncode, stdout_tail=r.stdout[-2000:].decode("utf-8", "replace"),
                       stderr_tail=r.stderr[-2000:].decode("utf-8", "replace"))
        except subprocess.TimeoutExpired as e:
            res.update(timeout=True, exit=None, stderr_tail=(e.stderr or b"")[-2000:].decode("utf-8", "replace"))
        remove(p)  # nothing of the PoC goes on once its time is over, as when its bubblewrap ends
        return {"poc": res, "config_check": {
            "inner_sees_marker": look.stdout.strip() != "False",
            "inner_binds_marker": any("/snitch_marker" in (m.get("Destination") or "") or m.get("Source") == str(ex / "marker")
                                      for m in mounts), "inner_mounts": [m.get("Destination") for m in mounts]}}


def fetch_command(script: Path, args: list[str], pkgs: Path) -> list[str]:
    """infra/lab_fetch.py inside the image: packages fit the image's distribution, and what it already has is known.
    The one container with a network. It holds the script and the package folder, nothing of the target or the run."""
    return ["docker", "run", "--rm", "--name", new_name("fetch"), "--label", "coldtrace=poc", "--init",
            "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--env", "HOME=/tmp", *_bind(script, "/fetch.py"), *_bind(pkgs, "/out", ro=False), image(),
            "/usr/bin/python3", "-I", "/fetch.py", *args, "/out"]


if __name__ == "__main__":
    try:
        print(tag(), image())
    except DockerUnavailable as exc:
        sys.exit(str(exc))
