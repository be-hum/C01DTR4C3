"""Build the environment an agent described with a Dockerfile (SPEC 11.11). Every RUN is a container that vh starts with its
own options: no host folder, no added right, and only the package archives in reach (vh/sandbox/gateway.py). The result is
kept after every step, so a corrected Dockerfile goes on where the old one failed.

What the build made itself, as against what the distribution delivered, is written down: a library or program of that kind may not
run under the target, or the environment could plant what the PoC is supposed to show.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import time
from contextlib import ExitStack
from functools import cache
from pathlib import Path
from typing import Any

from vh.sandbox import docker, gateway
from vh.sandbox.dockerfile import PLAIN_ENV, Plan, Step, as_dict, parse

ARCHIVES = ("archive.ubuntu.com", "security.ubuntu.com", "old-releases.ubuntu.com", "snapshot.ubuntu.com",
            "deb.debian.org", "security.debian.org", "archive.debian.org", "snapshot.debian.org", "dl-cdn.alpinelinux.org",
            "dl.fedoraproject.org", "dl.rockylinux.org", "repo.almalinux.org", "vault.centos.org")
BUILD_S, MAX_BYTES, OUT_CHARS = 900, 6 << 30, 3000
REPO = "coldtrace-env"
# Changing these cannot steer a package manager. After any other change, what it installs counts as made by the build.
ASIDE = re.compile(r"/(?:srv|opt|data|var/www)(?:/.*)?|/etc/apt/(?:sources\.list(?:\.d(?:/.*)?)?|preferences(?:\.d(?:/.*)?)?)")
VERSION = "2"  # part of every step's name: raise it when a step is carried out differently
NOBODY = "65534:65534"
# What a service needs that starts as root and then changes its user. Neither raw sockets nor anything about the host.
ROOT_CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "SETFCAP", "NET_BIND_SERVICE", "SYS_CHROOT")
PROXY_VARS = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")


class BuildError(Exception):
    """The agent's Dockerfile does not work. `info` goes back to it."""

    def __init__(self, **info: Any):
        super().__init__(info.get("why", "build failed"))
        self.info = info


def caps(root: bool, *more: str) -> list[str]:
    return [x for c in ((*ROOT_CAPS, *more) if root else ()) for x in ("--cap-add", c)]


def limits(name: str, network: str, user: str, more_rights: bool = False) -> list[str]:
    """`more_rights`: programs may give the rights of their owner (setuid), up to the ones root has in the same container."""
    return ["--name", name, *docker.labels(), "--init", "--network", network, "--user", user, "--cap-drop", "ALL",
            *(() if more_rights else ("--security-opt", "no-new-privileges")), "--pids-limit", "4096", "--memory", "4g", "--ulimit", "core=0",
            "--ulimit", "fsize=4294967296"]


def _inspect(ref: str) -> dict[str, Any] | None:
    p = docker.cli("image", "inspect", ref, check=False)
    if p.returncode:
        if "no such image" in p.stderr.lower() or "not found" in p.stderr.lower():
            return None
        raise docker.DockerUnavailable(f"docker does not answer: {p.stderr.strip()[-500:]}")
    return json.loads(p.stdout)[0]


def exists(image: str) -> bool:
    return _inspect(image) is not None


def _base(ref: str, fetch: bool) -> dict[str, Any]:
    got = _inspect(ref)
    if got is None:
        if not fetch:
            raise BuildError(why=f"{ref} is not on this computer, and fetching is switched off for this run (lab.fetch)")
        p = docker.cli("pull", "-q", "--platform", "linux/amd64", ref, check=False, timeout=BUILD_S)
        if p.returncode:
            raise BuildError(step="FROM " + ref, why="the image could not be fetched", output=p.stderr.strip()[-OUT_CHARS:])
        got = _inspect(ref)
    if got is None or got.get("Architecture") != "amd64":
        raise BuildError(step="FROM " + ref, why="an environment needs an x86_64 image")
    return got


class _Way:
    """A network that ends at the gateway, for as long as one build takes. Made only when a RUN really has to run."""

    def __init__(self, stack: ExitStack, fetch: bool):
        self.stack, self.fetch, self._got = stack, fetch, None

    def __call__(self) -> tuple[str, str]:
        """(network, proxy address)"""
        if not self.fetch:
            return "none", ""
        if self._got is None:
            net, gate = docker.new_name("buildnet"), docker.new_name("gateway")
            docker.cli("network", "create", "--internal", *docker.labels(), net)
            self.stack.callback(docker.cli, "network", "rm", net, check=False)
            self.stack.callback(docker.remove, gate)
            docker.cli("create", *limits(gate, "bridge", NOBODY), "--read-only", *docker._bind(Path(gateway.__file__), "/gateway.py"),
                       docker.image(), "/usr/bin/python3", "-I", "/gateway.py", json.dumps(ARCHIVES))
            docker.cli("start", gate)
            docker.cli("network", "connect", net, gate)
            nets = json.loads(docker.cli("inspect", "-f", "{{json .NetworkSettings.Networks}}", gate).stdout)
            self._got = net, f"http://{nets[net]['IPAddress']}:{gateway.PORT}"
        return self._got


def _container(img: str, st: dict[str, Any], user: str, script: str, way: _Way, end: float, stack: ExitStack) -> tuple[str, int | None, str]:
    """Run a script on the image so far. (container, exit code or None at the time limit, output)"""
    net, proxy = way()
    name = docker.new_name("build")
    stack.callback(docker.remove, name)
    env = {**st["env"], **dict.fromkeys(PROXY_VARS, proxy)}
    docker.cli("create", *limits(name, net, user), *caps(user.split(":")[0] in ("root", "0")), "--dns", "127.0.0.1", "--workdir", st["workdir"] or "/",
               *[x for k, v in sorted(env.items()) for x in ("--env", f"{k}={v}")], "--entrypoint", "/bin/sh", img, "-c", script)
    try:
        p = subprocess.run(["docker", "start", "-a", name], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=max(1.0, end - time.monotonic()))
    except subprocess.TimeoutExpired as e:
        return name, None, (e.output or b"")[-OUT_CHARS:].decode("utf-8", "replace")
    return name, p.returncode, p.stdout[-OUT_CHARS:].decode("utf-8", "replace")


def _carry_out(s: Step, img: str, st: dict[str, Any], way: _Way, end: float, stack: ExitStack) -> tuple[str, list[str]]:
    """(container that holds the result, paths the step made itself)"""
    delivered = s.packages_only and all(ASIDE.fullmatch(p) for p in st["made"])
    if s.kind == "COPY":
        name = docker.new_name("build")
        stack.callback(docker.remove, name)
        script = f"chmod {s.mode} {shlex.quote(s.path)}" + (f" && chown {s.owner} {shlex.quote(s.path)}" if s.owner else "")
        docker.cli("create", *limits(name, "none", "0:0"), *caps(True), "--entrypoint", "/bin/sh", img, "-c", script)
        docker.add_files([{"path": s.path, "text": s.data}], name, (0, 0))
        p = docker.cli("start", "-a", name, check=False)
        code, out = p.returncode, p.stdout + p.stderr
    else:
        if delivered:  # nothing the Dockerfile set may reach into the package manager
            st = {**st, "env": {**st["base_env"], **{k: v for k, v in st["env"].items() if k in PLAIN_ENV}}}
        name, code, out = _container(img, st, st["user"] or "0:0", s.script, way, end, stack)
    if code != 0:
        raise BuildError(step=s.text[:500], line=s.line, exit=code, output=out,
                         why="the step failed" if code is not None else f"the build took longer than {BUILD_S} s")
    if delivered:
        return name, []
    paths = [x[2:] for x in docker.cli("diff", name).stdout.splitlines() if x[:1] in "AC"]
    parents = {str(p) for x in paths for p in Path(x).parents}  # a folder is listed because something in it changed
    return name, [x for x in paths if x not in parents]


def store(work: Path, run_id: str) -> Path:
    """Notes on the finished steps of a run, one file per image. vh/sandbox/leftovers.py removes the images by them."""
    return work / "_env" / run_id


def stores(work: Path) -> list[Path]:
    return [d for d in (work / "_env").glob("*") if d.is_dir()]


def build(text: str, store: Path, fetch: bool) -> dict[str, Any]:
    """The finished image with what vh has to know about it. Steps are reused within one `store` only, so every run starts
    from the base image and today's packages."""
    plan: Plan = parse(text)
    end = time.monotonic() + BUILD_S
    base = _base(plan.base, fetch)
    conf = base.get("Config") or {}
    st: dict[str, Any] = {"env": dict(x.split("=", 1) for x in conf.get("Env") or []), "workdir": conf.get("WorkingDir") or "",
                          "user": "", "made": []}
    st["base_env"] = dict(st["env"])
    store.mkdir(parents=True, exist_ok=True)
    img, key = base["Id"], hashlib.sha256(f"{VERSION} {base['Id']} {docker.folder_id(store)}".encode()).hexdigest()
    with ExitStack() as stack:
        way = _Way(stack, fetch)
        for s in plan.steps:
            key = hashlib.sha256(f"{key} {json.dumps(as_dict(s), sort_keys=True)}".encode()).hexdigest()
            st["env"].update(s.env)
            if s.kind == "USER":
                st["user"] = s.user
            elif s.kind == "WORKDIR":
                st["workdir"] = s.path  # docker makes the folder when it is missing
            if s.kind not in ("RUN", "COPY"):
                continue
            tag, note = f"{REPO}:{key[:32]}", store / f"{key[:32]}.json"
            done = _inspect(tag) if note.is_file() else None
            if done is None:
                name, made = _carry_out(s, img, st, way, end, stack)
                note.write_text(json.dumps(made))  # before the image, so that none is ever without a note
                docker.cli("commit", "--change", "LABEL coldtrace=env", "--change", "ENTRYPOINT []", "--change", "CMD []", name, tag, timeout=600)
                docker.remove(name)
                done = _inspect(tag)
                assert done is not None
                if done.get("Size", 0) > MAX_BYTES:
                    docker.cli("rmi", tag, check=False)
                    raise BuildError(step=s.text[:500], line=s.line, why=f"the image is larger than {MAX_BYTES >> 30} GB")
            img, st["made"] = done["Id"], sorted({*st["made"], *json.loads(note.read_text())})
    return {"image": img, "base": plan.base, "base_id": base["Id"], "env": st["env"], "workdir": st["workdir"], "made": st["made"],
            **_who(img, st["user"] or NOBODY)}


ASK = """import json,os
print(json.dumps({"uid":os.getuid(),"gid":os.getgid(),"preload":os.path.exists("/etc/ld.so.preload"),"sh":os.path.exists("/bin/sh")}))"""


def account(img: str, user: str) -> dict[str, Any]:
    try:
        return _who(img, user)
    except BuildError:
        raise BuildError(why=f"local: the image has no account {user}; make it in the dockerfile (for example useradd -m -u 2001 {user})") from None


def _who(img: str, user: str) -> dict[str, Any]:
    name = docker.new_name("ask")
    p = docker.cli("run", "--rm", *limits(name, "none", user), *tool_mount(), *start_python(img), "-c", ASK, check=False)
    if p.returncode:
        raise BuildError(step=f"USER {user}", why="the image cannot be started as this user", output=p.stderr.strip()[-OUT_CHARS:])
    got = json.loads(p.stdout)
    if got["preload"]:
        raise BuildError(why="/etc/ld.so.preload puts code into the target; an environment may not have it")
    if not got["sh"]:
        raise BuildError(why="the image has no /bin/sh, which the debugger starts the target with")
    return {"user": user, "uid": got["uid"], "gid": got["gid"]}


# -- vh's tools in an image that does not have them -------------------------------------------------------------------
ROOM = "/snitch/tools"  # /usr of the tool image. Its programs run with their own libc and leave the environment's alone.
LIBS = f"{ROOM}/lib/x86_64-linux-gnu"
LOADER = [f"{LIBS}/ld-linux-x86-64.so.2", "--library-path", LIBS]
PYTHON = [*LOADER, "--argv0", f"{ROOM}/bin/python3", f"{ROOM}/bin/python3"]
GDB = [*LOADER, "--argv0", f"{ROOM}/bin/gdb", f"{ROOM}/bin/gdb", "-data-directory", f"{ROOM}/share/gdb"]


@cache
def tool_volume() -> str:
    """The tool image's /usr as a volume. Docker fills an empty volume from the image that mounts it there."""
    name = "coldtrace-tools-" + docker.image().split(":")[-1][:16]
    ready = docker.cli("run", "--rm", "--network", "none", "--mount", f"type=volume,source={name},target=/usr", docker.image(),
                       "/usr/bin/test", "-f", "/usr/.coldtrace-ready", check=False, timeout=600)
    if ready.returncode:
        docker.cli("run", "--rm", "--network", "none", "--mount", f"type=volume,source={name},target=/usr", docker.image(),
                   "/usr/bin/touch", "/usr/.coldtrace-ready", timeout=600)
    return name


def tool_mount() -> list[str]:
    return ["--mount", f"type=volume,source={tool_volume()},target={ROOM},readonly"]


def start_python(img: str) -> list[str]:
    """Entry point, image and arguments up to what python3 is to run."""
    return ["--entrypoint", PYTHON[0], img, *PYTHON[1:], "-I"]
