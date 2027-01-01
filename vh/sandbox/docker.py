"""The PoC stage in containers of one fixed image (SPEC 11.9): poc_writer's lab, try_poc and prove.

Only vh talks to Docker. Whoever controls the Docker daemon controls the computer, so no container gets its socket and no
agent gets a tool for it. A proof uses two containers per execution: the target's, with the marker folder, and the PoC's,
which shares nothing with it but the network namespace (loopback only).

    python -m vh.sandbox.docker      build the image now instead of when it is first needed
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from vh.lab.box import Box, Machine
from vh.sandbox import lock, route, shown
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


@cache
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


@cache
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


_work: Path | None = None


def work_for(work: Path) -> None:
    """The folder whose runs the containers of this process belong to, for vh/sandbox/leftovers.py."""
    global _work
    _work = work


def folder_id(work: Path) -> str:
    """Not the same for a folder of the same name on another system that shares this Docker (two WSL distributions do)."""
    m = Path("/etc/machine-id")
    work.mkdir(parents=True, exist_ok=True)
    return hashlib.sha256(f"{m.read_text() if m.is_file() else ''} {work.resolve()} {work.stat().st_ino}".encode()).hexdigest()[:32]


def _started(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[19]
    except (OSError, IndexError):
        return None


def alive(process: str) -> bool:
    pid, _, started = process.partition(":")
    return _started(int(pid)) == started  # a number alone can belong to another process by now


def labels() -> list[str]:
    a = ["--label", "coldtrace=poc"]
    if _work is not None:
        a += ["--label", f"coldtrace.work={folder_id(_work)}", "--label", f"coldtrace.process={os.getpid()}:{_started(os.getpid())}"]
    return a


def common(name: str, network: str) -> list[str]:
    """Options every container of the PoC stage gets: no outside network, no capability, an ordinary user."""
    a = ["--name", name, *labels(), "--init", "--network", network, "--user", f"{os.getuid()}:{os.getgid()}",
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


def add_files(files: list[dict[str, Any]], name: str, owner: tuple[int, int] | None = None) -> None:
    """The scenario's files, owned by the user the target runs as. Folders that are missing come along."""
    if not files:
        return
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for f in files:
            i = tarfile.TarInfo(f["path"].strip("/"))
            i.uid, i.gid = owner or (os.getuid(), os.getgid())
            if f["path"].endswith("/"):
                i.type, i.mode = tarfile.DIRTYPE, int(f.get("mode", "755"), 8)
                t.addfile(i)
            else:
                data = base64.b64decode(f["base64"]) if "base64" in f else f.get("text", "").encode()
                i.size, i.mode = len(data), int(f.get("mode", "644"), 8)
                t.addfile(i, io.BytesIO(data))
    try:
        p = subprocess.run(["docker", "cp", "-a", "-", f"{name}:/"], input=buf.getvalue(), capture_output=True, timeout=CLI_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise DockerUnavailable("docker cp did not answer") from None
    if p.returncode:
        raise EnvError("the scenario's files could not be put in place: " + p.stderr.decode("utf-8", "replace").strip()[-500:])


def owner(built: dict[str, Any] | None, sc: dict[str, Any] | None = None) -> tuple[int, int] | None:
    """Whose files the scenario's are: those of the user whose rights the target has."""
    how = ((sc or {}).get("local") or {}).get("install")
    if built and how:
        from vh.sandbox import envimage

        who = envimage.account(built["image"], how["owner"])
        return who["uid"], who["gid"]
    return (built["uid"], built["gid"]) if built else None


def in_env(name: str, network: str, built: dict[str, Any], *more_caps: str, local: bool = False) -> list[str]:
    """Options for a container on an environment image (vh/sandbox/envimage.py). The user is the one its Dockerfile names; root
    gets what a service needs to start and change its user, and nothing that reaches beyond the container. `local`: the attacker has
    an account in here, so vh's part starts as root and setuid programs work. The bounding set stays that of root in any environment."""
    from vh.sandbox import envimage as e

    return [*e.limits(name, network, "0:0" if local else built["user"], local), *e.caps(local or built["uid"] == 0, *more_caps),
            "--security-opt", f"seccomp={CONTEXT / 'seccomp.json'}"]


# -- lab -------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class DockerBox(Box):
    """poc_writer's lab: the image, the user and the scenario's files as in the proof, so what works here works there."""
    scene: dict[str, Any] | None = None  # with stand-ins for SECRET and GOAL

    def env(self) -> dict[str, str]:
        base = {**super().env(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/pkgs/debs/usr/bin:/pkgs/debs/usr/sbin:/pkgs/py/bin"}
        own = (self.built or {}).get("env")
        return base if own is None else {**base, **own, "PATH": f"{own.get('PATH', '/usr/sbin:/usr/bin:/sbin:/bin')}:/snitch/bin"}

    @property
    def built(self) -> dict[str, Any] | None:
        return (self.scene or {}).get("built")

    @property
    def local(self) -> bool:
        return "local" in (self.scene or {})

    def shell(self) -> str:
        return "/bin/sh" if self.built else super().shell()


def install_target(box: DockerBox, name: str) -> None:
    """The target with the owner and mode the scenario gives it, as vh/sandbox/local.py does it in the proof."""
    from vh.sandbox import envimage

    assert box.scene and box.built
    how, main = box.scene["local"].get("install"), box.scene["launch"]["argv"][0]
    files = [(Path(h), f"/target/{inner}") for h, inner in box.files] or [(Path(box.rootfs or "") / main.removeprefix("/target/"), main)]
    for host, inner in files:
        who, mode = {"uid": 0, "gid": 0}, "755"
        if how and inner == main:
            who, mode = envimage.account(box.built["image"], f"{how['owner']}:{how.get('group', 'root')}"), how["mode"]
        add_files([{"path": inner, "base64": base64.b64encode(host.read_bytes()).decode(), "mode": mode}], name, (who["uid"], who["gid"]))


class DockerMachine(Machine):
    def __init__(self, box: DockerBox):  # super().__init__ would start bubblewrap
        self.box, self.name = box, new_name("lab")
        self.err = tempfile.TemporaryFile()
        box.home.mkdir(parents=True, exist_ok=True)
        box.pkgs.mkdir(parents=True, exist_ok=True)
        start = [image(), "/usr/bin/python3", "-I"]
        who = common(self.name, "none")
        if box.built:
            from vh.sandbox import envimage as e

            who = [*in_env(self.name, "none", box.built, "SYS_PTRACE", local=box.local), *e.tool_mount(),
                   *(x for n in ("gdb", "python3", "strace", "xxd", "objdump", "readelf") for x in _bind(HERE / "tool.sh", f"/snitch/bin/{n}"))]
            start = e.start_python(box.built["image"])
            box.home.chmod(0o777)  # the environment's user is not the one this folder belongs to
        # Root with working setuid programs gets a copy of /lab, so that no file of its making lies on the host.
        a = ["create", "-i", *who, *([] if box.local else ["--tmpfs", "/tmp:exec,mode=1777"]), "--workdir", "/lab",
             *([] if box.local else _bind(box.home, "/lab", ro=False)), *_bind(box.pkgs, "/pkgs"),
             *_bind(HERE.parent / "lab" / "agent.py", "/run/agent.py")]
        if not box.rootfs and not box.local:
            for host, inner in box.files:
                a += _bind(host, f"/target/{inner}")
        cli(*a, *start, "/run/agent.py")
        try:
            if box.rootfs:
                add_files([{"path": "/target/"}], self.name)
                copy_target(Path(box.rootfs), self.name)
            if box.local:
                install_target(box, self.name)
                add_files([{"path": "/lab/", "mode": "777"}], self.name)
                cli("cp", "-a", f"{box.home}/.", f"{self.name}:/lab", timeout=600)
            add_files((box.scene or {}).get("files") or [], self.name, owner(box.built, box.scene))
        except (DockerUnavailable, EnvError):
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
    scenes = True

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
        sc = poc.extra.get("scene") or {}
        peers, built = sc.get("peers") or [], sc.get("built")
        j = {**super().job(target, poc, nonce, tools), "poc_by": "host", "victim": bool(sc.get("victim")), "guarded": sc.get("guarded") or []}
        if peers or sc.get("lock"):
            j["peers"] = {"ports": [p["port"] for p in peers if "port" in p] + ([lock.PORT] if sc.get("lock") else []),
                          "settle": any("port" not in p for p in peers)}
        if built:
            from vh.sandbox import envimage

            if j["mode"] != "native":
                raise EnvError(f"an environment of its own needs an x86_64 target, this one is {target.arch}")
            j["gdb"], j["gdb_env"] = envimage.GDB, {"PYTHONHOME": envimage.ROOM}
            j["env"] = {**built["env"], **j["env"]}
            j["cwd"] = sc.get("workdir") or j["cwd"]
        if sc.get("local"):
            from vh.sandbox import envimage

            j["local"] = {**sc["local"], "uid": built["uid"], "gid": built["gid"], "python": [*envimage.PYTHON, "-I"]}
            j["poc_env"]["SNITCH_TARGET"] = j["argv"][0]
        if sc.get("lock"):
            j["poc_env"]["SNITCH_LOCK_PORT"] = str(lock.PORT)
        if sc.get("attacker_apart"):
            j["poc_env"]["SNITCH_APART"] = "1"
        return j

    def launch(self, root: Path, ex: Path, job: dict[str, Any], limit: float) -> Outcome:
        t, p = new_name("target"), new_name("poc")
        sc = json.loads((ex / "scene.json").read_text()) if (ex / "scene.json").is_file() else {}
        around, built = Around(t, ex, sc, job), sc.get("built")
        who, start = common(t, "none"), [image(), "/usr/bin/python3", "-I"]
        if built:
            from vh.sandbox import envimage as e

            local = "local" in sc
            who, start = [*in_env(t, "none", built, "SYS_PTRACE", local=local), *e.tool_mount()], e.start_python(built["image"])
            if local:
                return self._launch_local(root, ex, job, limit, around, sc, [*who, *_bind(HERE / "prove.sh", "/snitch/prove")], start)
            for d in ("marker", "result"):
                (ex / d).chmod(0o777)  # the environment's user writes here, whoever that is
        client: subprocess.Popen[bytes] | None = None
        with tempfile.TemporaryFile() as err:
            try:
                cli("create", *who, "--tmpfs", "/tmp:exec,mode=1777", "--workdir", "/tmp", "--env", "HOME=/tmp",
                    *_bind(ex / "marker", "/snitch_marker", ro=False), *_bind(HERE / "driver.py", "/snitch/driver.py"),
                    *_bind(HERE / "gdbscript.py", "/snitch/gdbscript.py"), *_bind(ex / "job.json", "/job/job.json"),
                    *_bind(ex / "out", "/job/out"), *_bind(ex / "result", "/job/result", ro=False),
                    *route.mounts(ex, sc, "others"), *start, "/snitch/driver.py")
                if built:
                    add_files([{"path": "/target/"}], t)
                copy_target(root, t)
                add_files(sc.get("files") or [], t, owner(built))
                client = subprocess.Popen(["docker", "start", "-a", t], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=err, start_new_session=True)
                return self._drive(client, err, t, p, ex, job, limit, around)
            finally:
                remove(p, *around.names, t)
                if client is not None and client.poll() is None:
                    os.killpg(client.pid, signal.SIGKILL)
                    client.wait()

    def _launch_local(self, root: Path, ex: Path, job: dict[str, Any], limit: float, around: Around, sc: dict[str, Any], who: list[str],
                      start: list[str]) -> Outcome:
        """The attacker is in the target's container (vh/sandbox/local.py). The one folder of the host it could write to if it
        becomes root there is `result`, and nothing on the host follows a link in it."""
        t = around.t
        (ex / "job.json").chmod(0o600)
        (ex / "result").chmod(0o700)
        client: subprocess.Popen[bytes] | None = None
        with tempfile.TemporaryFile() as err:
            try:
                cli("create", *who, "--tmpfs", "/out:mode=1777", "--workdir", "/", "--env", "HOME=/root",
                    *_bind(HERE / "driver.py", "/snitch/driver.py"), *_bind(HERE / "local.py", "/snitch/local.py"),
                    *_bind(ex / "job.json", "/job/job.json"), *_bind(ex / "poc", "/poc"), *_bind(ex / "result", "/job/result", ro=False),
                    *start, "/snitch/local.py")
                add_files([{"path": "/target/"}], t)
                copy_target(root, t)
                add_files(sc.get("files") or [], t, owner(sc["built"], sc))
                client = subprocess.Popen(["docker", "start", "-a", t], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=err, start_new_session=True)
                return self._drive(client, err, t, "", ex, job, limit, around)
            finally:
                remove(*around.names, t)
                if client is not None and client.poll() is None:
                    os.killpg(client.pid, signal.SIGKILL)
                    client.wait()

    def _drive(self, client: subprocess.Popen[bytes], err: Any, t: str, p: str, ex: Path, job: dict[str, Any],
               limit: float, around: Around) -> Outcome:
        """Wait for the driver; when it asks for the PoC (or the peers, or the victim), run that in its own container and
        tell the driver."""
        end, seen, done = time.monotonic() + limit, {}, set()
        steps = {"peers": around.start_peers, "victim": around.run_victim, "poc": lambda: self._poc(t, p, ex, job)}
        while client.poll() is None:
            if time.monotonic() > end:
                raise EnvError(f"sandbox did not finish within {limit}s")
            for what, step in steps.items():
                if what not in done and (ex / "result" / f"{what}.wanted").exists():
                    got = step()
                    done.add(what)
                    if what == "poc":
                        seen, got = got, {}
                    tmp = ex / "result" / f"{what}.done.tmp"
                    with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644), "w") as f:
                        f.write(json.dumps(got))
                    tmp.rename(ex / "result" / f"{what}.done")
            time.sleep(0.03)
        seen["around"] = around.seen()
        err.seek(0)
        return Outcome(client.returncode, err.read()[-800:].decode("utf-8", "replace"), seen)

    def _poc(self, t: str, p: str, ex: Path, job: dict[str, Any]) -> dict[str, Any]:
        """What the host itself saw of the PoC; it replaces anything the target's container says about it."""
        sc = json.loads((ex / "scene.json").read_text()) if (ex / "scene.json").is_file() else {}
        apart: list[str] = []
        if sc.get("attacker_apart"):
            port = lock.PORT if sc.get("lock") else None
            cli("run", "--rm", "--network", f"container:{t}", *labels(), "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                "--user", "0:0", "--entrypoint", "/bin/sh", sc["gate"], "-c", route.gate_script(port))
            apart = ["--user", f"{route.APART_UID}:{route.APART_UID}"]
            (ex / "out").chmod(0o777)
        cli("run", "-d", *common(p, f"container:{t}"), *apart, "--read-only", "--tmpfs", "/tmp:exec,mode=1777", "--workdir", "/tmp",
            *_bind(ex / "poc", "/poc"), *_bind(ex / "out", "/out", ro=False), *route.mounts(ex, sc, "attacker"),
            image(), "/usr/bin/sleep", "infinity")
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


class Around:
    """Peers, lock and victim of a scenario, each in a container that shares only the target's loopback. Only the lock and the
    victim know SECRET and GOAL."""

    def __init__(self, target: str, ex: Path, sc: dict[str, Any], job: dict[str, Any]):
        self.t, self.ex, self.sc, self.job = target, ex, sc, job
        self.names: list[str] = []
        self.who: dict[str, str] = {}
        self.sent = ex / "sent"

    def _start(self, who: str, code: Path, env: dict[str, str], *more: str, side: str = "others") -> str:
        name = new_name(who.rstrip("0123456789"))
        self.names.append(name)
        self.who[who] = name
        sets = [x for k in sorted(env) for x in ("--env", f"{k}={env[k]}")]
        cli("run", "-d", *common(name, f"container:{self.t}"), "--read-only", "--tmpfs", "/tmp:exec,mode=1777", "--workdir", "/tmp",
            "--env", "HOME=/tmp", *sets, *_bind(code, "/code.py"), *more, *route.mounts(self.ex, self.sc, side), image(),
            "/usr/bin/python3", "-I", "-u", "/code.py")
        return name

    def _values(self) -> dict[str, str]:
        return {"SNITCH_SECRET": self.sc["secret"], "SNITCH_GOAL": self.sc["goal"]}

    def start_peers(self) -> dict[str, Any]:
        for i, p in enumerate(self.sc.get("peers") or []):
            if "built" in p:  # a real service on an image of its own
                b, name = p["built"], new_name("peer")
                self.names.append(name)
                self.who[f"peer{i}"] = name
                self._run_built(name, b, p["command"], {}, "others")
                continue
            f = self.ex / f"peer{i}.py"
            f.write_text(p["code"])
            self._start(f"peer{i}", f, {"SNITCH_PORT": str(self.job.get("port") or "")})
        if self.sc.get("lock"):
            self._start("lock", HERE / "lock.py", self._values())
        return {}

    def _run_built(self, name: str, b: dict[str, Any], command: list[str], env: dict[str, str], side: str) -> None:
        """A participant on an image of its own."""
        from vh.sandbox.envimage import PROXY_VARS

        env = {**dict.fromkeys(PROXY_VARS, ""), **env}  # the way out that the build had stays in the image's settings
        cli("run", "-d", *in_env(name, f"container:{self.t}", b), "--tmpfs", "/tmp:exec,mode=1777", "--workdir", b["workdir"] or "/",
            *[x for k, v in sorted({"HOME": "/tmp", **b["env"], **env}.items()) for x in ("--env", f"{k}={v}")],
            *route.mounts(self.ex, self.sc, side), "--entrypoint", command[0], b["image"], *command[1:])

    def run_victim(self) -> dict[str, Any]:
        """Done when it ends, or prints READY and stays (someone who is still connected while the attack runs)."""
        v = self.sc["victim"]
        if "built" in v:  # what it sends is not recorded: its program and the image are what a human sees
            name = self.who["victim"] = new_name("victim")
            self.names.append(name)
            self._run_built(name, v["built"], v["command"], {**self._values(), "SNITCH_HOST": "127.0.0.1",
                                                           "SNITCH_PORT": str(self.job["port"])}, "victim")
            return self._wait_victim(name)
        f = self.ex / "victim.py"
        f.write_text(v["code"])
        self.sent.mkdir()
        try:
            return self._victim(f)
        finally:
            if self.job.get("kind") == "normal_use":  # it knows every name, only not the values
                seen = [x.hex() for x in self.sent_by_victim()]
                (self.ex / "poc" / "victim.json").write_text(json.dumps(seen))

    def sent_by_victim(self) -> list[bytes]:
        log = self.sent / "log"
        return shown.victim(log.read_bytes() if log.is_file() else b"", {"SECRET": self.sc["secret"], "GOAL": self.sc["goal"]})

    def _victim(self, f: Path) -> dict[str, Any]:
        name = self._start("victim", HERE / "watch.py", {**self._values(), "SNITCH_HOST": "127.0.0.1", "SNITCH_PORT": str(self.job["port"])},
                           *_bind(f, "/victim.py"), *_bind(self.sent, "/sent", ro=False), side="victim")
        return self._wait_victim(name)

    def _wait_victim(self, name: str) -> dict[str, Any]:
        end = time.monotonic() + self.job["run_timeout_s"]
        while time.monotonic() < end:
            state = self._state(name)
            if not state["Running"]:
                return {"ok": state["ExitCode"] == 0}
            if "READY" in cli("logs", name, check=False).stdout.split():
                return {"ok": True}
            time.sleep(0.1)
        return {"ok": False}

    @staticmethod
    def _state(name: str) -> dict[str, Any]:
        return json.loads(cli("inspect", "-f", "{{json .State}}", name).stdout)

    def seen(self) -> dict[str, Any]:
        out = {}
        for who, name in self.who.items():
            state, logs = self._state(name), cli("logs", name, check=False)
            out[who] = {"exit": None if state["Running"] else state["ExitCode"], "says": (logs.stdout + logs.stderr)[-1500:]}
            if who == "victim" and "built" not in self.sc["victim"]:
                sent = self.sent_by_victim()
                out[who]["sent"] = {"connections": len(sent), **shown.excerpt(b"".join(sent))}
                if self.job.get("kind") == "scene":
                    out[who]["literals"] = [shown.literals(x) for x in sent[:20]]
        return out


def fetch_command(script: Path, args: list[str], pkgs: Path) -> list[str]:
    """infra/lab_fetch.py inside the image: packages fit the image's distribution, and what it already has is known.
    The one container with a network. It holds the script and the package folder, nothing of the target or the run."""
    return ["docker", "run", "--rm", "--name", new_name("fetch"), *labels(), "--init",
            "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--env", "HOME=/tmp", *_bind(script, "/fetch.py"), *_bind(pkgs, "/out", ro=False), image(),
            "/usr/bin/python3", "-I", "/fetch.py", *args, "/out"]


if __name__ == "__main__":
    try:
        print(tag(), image())
    except DockerUnavailable as exc:
        sys.exit(str(exc))
