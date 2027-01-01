"""The environment a PoC is proved in (SPEC 11.10): what surrounds the real target in the scenario of the finding.

poc_writer describes it (`set_scene`), code checks it, starts it once without a PoC, and keeps it as `scene.json` in the
attempt folder. From the first try_poc on it is fixed, so that it cannot be bent until a PoC passes. Only the surroundings are
made up: the target's programs stay the real ones, which the driver checks again before every start.

Two values stand for what an attacker is after. vh makes both up for every execution and the PoC is never told either:
- SECRET, what the scenario protects (a key, a password, another user's data),
- GOAL, what only becomes reachable with it. It lies in the target behind the target's own checks, or behind vh's lock
  (vh/sandbox/lock.py), which gives it only to someone who can use SECRET.
"""
from __future__ import annotations

import ast
import base64
import binascii
import hashlib
import json
import os
import posixpath
import re
from pathlib import Path
from typing import Any

from vh import schemas
from vh.graph.state import Layout
from vh.jsonio import read_json
from vh.sandbox import dockerfile, shown
from vh.sandbox.base import env_violations

SECRET, GOAL = "{{SECRET}}", "{{GOAL}}"
# System programs and libraries, what vh itself puts into the container, and what Docker mounts over
CLOSED = ("usr", "bin", "sbin", "lib", "lib64", "proc", "sys", "dev", "tmp", "run", "job", "snitch", "snitch_marker", "snitch_door", "snitch_run", "poc", "out")
CLOSED_FILES = {"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/protocols", "/etc/services", "/etc/hosts",
                "/etc/hostname", "/etc/resolv.conf"}
LISTENS = re.compile(r"\b(?:bind|listen|create_server|start_server|socketserver|http\.server|AF_UNIX|socketpair)\b")


def needs_docker(sc: dict[str, Any] | None) -> bool:
    return bool(sc) and any(sc.get(k) for k in ("files", "peers", "victim", "lock", "dockerfile", "local", "guarded", "names", "tls", "attacker_apart"))


def _content(f: dict[str, Any]) -> bytes:
    return base64.b64decode(f["base64"], validate=True) if "base64" in f else f.get("text", "").encode()


def _planted(sc: dict[str, Any], what: str) -> bool:
    """Does the scenario hold this value anywhere? The victim gets both in its environment (SNITCH_SECRET, SNITCH_GOAL)."""
    launch = sc["launch"]
    return (any(what in f.get("text", "") for f in sc.get("files") or [])
            or any(what in v for v in [*launch["argv"], *launch["env"].values()])
            or any("SNITCH_" + what.strip("{}") in x for x in [(sc.get("victim") or {}).get("code", ""),
                                                               (sc.get("victim") or {}).get("dockerfile", "")]))


def _file_errors(i: int, f: dict[str, Any], rootfs: str | None) -> list[str]:
    path, where = f["path"], f"files/{i}"
    if posixpath.normpath(path) != (path.rstrip("/") or "/") or path == "/":
        return [f"{where}/path: must be a plain absolute path"]
    if path.split("/")[1] in CLOSED or path.rstrip("/") in CLOSED_FILES or path.startswith("/etc/ld.so"):
        return [f"{where}/path: {path} belongs to the system or to vh. Use other folders (/etc, /var, /srv, /home, /opt, /target)"]
    if path.endswith("/"):
        return [f"{where}: a path that ends with / makes an empty folder and has no content"] if "text" in f or "base64" in f else []
    try:
        data = _content(f)
    except (binascii.Error, ValueError):
        return [f"{where}/base64: not valid base64"]
    if data[:4] == b"\x7fELF":
        return [f"{where}: compiled programs and libraries are not surroundings; the target runs with its real ones"]
    if rootfs and path.startswith("/target/"):
        old = Path(rootfs) / path.removeprefix("/target/")
        if old.is_file() and old.open("rb").read(4) == b"\x7fELF":
            return [f"{where}/path: {path} is a program of the target and stays as it is"]
    return []


def _local_errors(sc: dict[str, Any]) -> list[str]:
    here = sc.get("local")
    if here is None:
        return []
    errs = []
    if "dockerfile" not in sc:
        errs.append("local: needs a dockerfile, which makes the system, the attacker's account and the user the target belongs to")
    if (here["start"] == "service") != ("port" in sc["launch"]) and sc["launch"]["ready"] == "port":
        errs.append("launch/port: only a service (local.start) listens on one")
    if here["start"] == "attacker" and "install" not in here:
        errs.append("local/install: a program that the attacker starts has more rights only by its owner and mode (setuid or setgid)")
    if here["start"] != "attacker" and "install" in here:
        errs.append("local/install: only for a program that the attacker starts; otherwise USER in the dockerfile is who runs it")
    if here["start"] != "meanwhile" and "times" in here:
        errs.append("local/times: only for start `meanwhile`")
    return errs


def _route_errors(sc: dict[str, Any]) -> list[str]:
    """Names, certificates and an attacker who is only visited (vh/sandbox/route.py)."""
    errs, names = [], sc.get("names") or {}
    if "local" in sc and any(sc.get(k) for k in ("names", "tls", "attacker_apart")):
        errs.append("local: the attacker is on the target's system; names, tls and attacker_apart describe one who comes over the network")
    if both := set(names.get("attacker") or []) & set(names.get("others") or []):
        errs.append(f"names: {', '.join(sorted(both))} cannot belong to the attacker and to the others")
    if sc.get("tls") and not (names.get("attacker") or names.get("others")):
        errs.append("tls: certificates are made for `names`; give them")
    if sc.get("attacker_apart") and not sc.get("victim"):
        errs.append("attacker_apart: the attacker cannot connect to anything then; a `victim` has to come to them")
    return errs


def errors(sc: Any, runner: dict[str, Any], rootfs: str | None = None) -> list[str]:
    errs = schemas.errors("scene", sc)
    if errs:
        return errs
    launch, want = sc["launch"], runner.get("target_path")
    if want and launch["argv"][0] != want:
        errs.append(f"launch/argv: argv[0] must be {want}, got {launch['argv'][0]}")
    errs += [f"launch/env: {k} is not allowed (it could plant the marker without the target)" for k in env_violations(launch["env"])]
    for i, f in enumerate(sc.get("files") or []):
        errs += _file_errors(i, f, rootfs)
    peers = sc.get("peers") or []
    codes = [(f"peers/{i}", p["code"]) for i, p in enumerate(peers) if "code" in p]
    images = [("dockerfile", sc["dockerfile"])] if "dockerfile" in sc else []
    images += [(f"peers/{i}/dockerfile", p["dockerfile"]) for i, p in enumerate(peers) if "dockerfile" in p]
    victim = sc.get("victim") or {}
    if "dockerfile" in victim:
        images.append(("victim/dockerfile", victim["dockerfile"]))
        if not victim["command"][0].startswith("/"):
            errs.append("victim/command: name the program with its full path")
        if any("{{" + w in x for w in ("SECRET", "GOAL") for x in [victim["dockerfile"], *victim["command"]]):
            errs.append("victim: a victim of its own image reads SECRET and GOAL from SNITCH_SECRET and SNITCH_GOAL in its environment")
    for where, text in images:
        errs += [f"{where}: {e}" for e in dockerfile.errors(text)]
    if images and runner.get("arch") not in (None, "x86_64"):
        errs.append(f"dockerfile: an environment of its own needs an x86_64 target, this one is {runner['arch']}")
    if any("{{" + w in sc.get("dockerfile", "") for w in ("SECRET", "GOAL")):
        errs.append("dockerfile: the image stays the same in every execution, SECRET and GOAL do not. Put them into files, launch or victim")
    for i, p in enumerate(peers):
        if "command" in p and not p["command"][0].startswith("/"):
            errs.append(f"peers/{i}/command: name the program with its full path")
    if any("{{" + w in c or "SNITCH_" + w in c for p in peers for w in ("SECRET", "GOAL")
           for c in [p.get("code", ""), p.get("dockerfile", ""), *p.get("command", [])]):
        errs.append("peers: a peer gets neither SECRET nor GOAL: the PoC could ask it instead of the target. Put them into files, "
                    "launch or victim")
    errs += _local_errors(sc) + _route_errors(sc)
    for p in sc.get("guarded") or []:
        if posixpath.normpath(p) != p or p == "/" or p.split("/")[1] in CLOSED[5:]:
            errs.append(f"guarded: {p} must be a plain absolute path outside of vh's own and temporary folders")
    if sc.get("victim") and "port" not in launch:
        errs.append("victim: needs a target with a port (launch.port)")
    if "code" in victim:
        codes.append(("victim", victim["code"]))
        if LISTENS.search(sc["victim"]["code"]):
            errs.append("victim/code: must only connect to the target, not listen: the PoC could ask it instead of the target")
    for where, code in codes:
        try:
            ast.parse(code)
        except (SyntaxError, ValueError) as exc:
            errs.append(f"{where}/code: not valid Python ({exc})")
    secret, goal = _planted(sc, SECRET), _planted(sc, GOAL)
    if sc.get("lock") and goal:
        errs.append("lock: the lock holds GOAL. Leave GOAL out of files, launch and victim, or do without the lock")
    if sc.get("lock") and not secret:
        errs.append(f"lock: nothing in the scenario holds SECRET, so nobody could open it. Put {SECRET} into a file or let the "
                    "victim hand over SNITCH_SECRET")
    if (secret or goal or sc.get("local") or sc.get("guarded")) and not sc.get("protected"):
        errs.append("protected: say why normal use of the target does not give the attacker SECRET, GOAL, other rights or a change in "
                    "`guarded` (a human reads it)")
    return errs


def reaches_goal(sc: dict[str, Any] | None) -> bool:
    """Is there a GOAL a PoC could show?"""
    return bool(sc) and bool(sc.get("lock") or _planted(sc, GOAL))


def find(layout: Layout, run_id: str, path_id: str, attempt: int) -> dict[str, Any] | None:
    """The environment that holds in this attempt of poc_writer: its own, else that of the attempt before."""
    base = layout.run_dir(run_id) / path_id / "poc_writer"
    for k in range(attempt, 0, -1):
        p = base / f"a{k}" / "scene.json"
        if p.is_file():
            return read_json(p)
    return None


def count(layout: Layout, run_id: str, path_id: str, attempt: int) -> int:
    base = layout.run_dir(run_id) / path_id / "poc_writer"
    return sum((base / f"a{k}" / "scene.json").is_file() for k in range(1, attempt + 1))


WANTS = {"goal": "values", "mem_read": "address", "rights": "rights", "change": "change"}


def want(marker_type: str) -> str | None:
    """What a client that only uses normal functions has to try for, before this marker counts."""
    return WANTS.get(marker_type)


def victim_sent(layout: Layout, run_id: str, path_id: str) -> list[list[str]]:
    """What the victim sent when the environment in force was tried out, as Python literals with the values masked."""
    found = sorted((layout.run_dir(run_id) / path_id / "poc_writer").glob("a*/scene.json"), key=lambda p: int(p.parent.name[1:]))
    p = found[-1].parent / "victim_sent.json" if found else None
    return read_json(p) if p and p.is_file() else []


def in_force(layout: Layout, run_id: str, path_id: str) -> dict[str, Any] | None:
    """The environment of the latest attempt, for the nodes that come after poc_writer."""
    base = layout.run_dir(run_id) / path_id / "poc_writer"
    return find(layout, run_id, path_id, max((int(d.name[1:]) for d in base.glob("a*")), default=0))


def channel(sc: dict[str, Any]) -> str:
    """How a client that is no input for a file or an argument reaches the target."""
    return "local" if "local" in sc else "tcp" if "port" in sc["launch"] else "argv"


def identity(sc: dict[str, Any]) -> str:
    """Two environments with the same identity differ in nothing a client could notice."""
    def bare(x: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in x.items() if k not in ("built", "certs", "gate", "story", "conditions", "why")}
    x = {**bare(sc), **({"peers": [bare(p) for p in sc["peers"]]} if sc.get("peers") else {}),
         **({"victim": bare(sc["victim"])} if sc.get("victim") else {})}
    return hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()


def compared(layout: Layout, run_id: str, path_id: str, sc: dict[str, Any], want: str) -> Path | None:
    """The normal-use client written for this environment, if there is one."""
    for d in sorted((layout.run_dir(run_id) / path_id / "normal_use").glob("a*"), key=lambda d: -int(d.name[1:])):
        if (d / "out.json").is_file():
            task = read_json(d / "in.json")["task"]
            if (task["identity"], task["want"]) == (identity(sc), want):
                return d / "out.json"
    return None


def images_there(sc: dict[str, Any]) -> bool:
    from vh.sandbox import envimage

    return all(envimage.exists(x["built"]["image"]) for x in [sc, *(sc.get("peers") or []), sc.get("victim") or {}] if "built" in x)


def build(sc: dict[str, Any], store: Path, fetch: bool) -> dict[str, Any]:
    """The scene with its images built. From here on it names them by their id, so what was built is what runs."""
    from vh.sandbox import envimage, route

    def one(x: dict[str, Any]) -> dict[str, Any]:
        return {**x, "built": envimage.build(x["dockerfile"], store, fetch)} if "dockerfile" in x else x

    out = one({**sc, **({"peers": [one(p) for p in sc["peers"]]} if sc.get("peers") else {}),
               **({"victim": one(sc["victim"])} if sc.get("victim") else {})})
    if sc.get("tls"):
        out["certs"] = route.certificates(sc.get("names") or {})
    if sc.get("attacker_apart"):
        out["gate"] = envimage.build(route.GATE, store, fetch)["image"]
    if "local" in sc:
        who = envimage.account(out["built"]["image"], sc["local"]["user"])
        if who["uid"] == 0 or who["uid"] == out["built"]["uid"]:
            raise envimage.BuildError(why=f"local.user {sc['local']['user']} is root or the user the target runs as; the attacker needs an ordinary account")
        if how := sc["local"].get("install"):
            envimage.account(out["built"]["image"], f"{how['owner']}:{how.get('group', 'root')}")
        if who["uid"] == os.getuid():
            raise envimage.BuildError(why=f"local.user has the number {who['uid']}, which is that of the person's own account outside. Give it "
                                          "another one, for example useradd -m -u 2001")
    return out


def filled(sc: dict[str, Any], launch: dict[str, Any], secret: str, goal: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """(scene, launch) of one execution, with its values in place."""
    def put(x: str) -> str:
        return x.replace(SECRET, secret).replace(GOAL, goal)

    files = [{**f, "text": put(f["text"])} if "text" in f else f for f in sc.get("files") or []]
    own = dockerfile.parse(sc["dockerfile"]).steps if "dockerfile" in sc else []
    workdir = next((s.path for s in reversed(own) if s.kind == "WORKDIR"), None)  # the base image's own is not meant for the target
    return ({**sc, "files": files, "secret": secret, "goal": goal, "workdir": workdir},
            {**launch, "argv": [put(a) for a in launch["argv"]], "env": {k: put(v) for k, v in (launch.get("env") or {}).items()}})


def summary(sc: dict[str, Any], launch: dict[str, Any], n: int) -> dict[str, Any]:
    """What goes with the verdict: a proof holds in this environment and says nothing about others."""
    return {"story": sc["story"], "protected": sc.get("protected"), "conditions": sc["conditions"],
            "launch": {k: launch.get(k) for k in ("argv", "env", "port")},
            "files": [f["path"] for f in sc.get("files") or []], "contents": shown.files(sc),
            "peers": [{"port": p.get("port"), "why": p["why"], **({k: p[k] for k in ("dockerfile", "command")} if "dockerfile" in p else {})}
                      for p in sc.get("peers") or []],
            **({"dockerfile": sc["dockerfile"], **{k: sc["built"][k] for k in ("image", "base", "base_id", "user", "uid")}} if "built" in sc else {}),
            "victim": bool(sc.get("victim")), "lock": bool(sc.get("lock")), "versions": n, **{k: sc[k] for k in ("local", "guarded", "names", "tls", "attacker_apart") if k in sc},
            **({"victim_image": {k: sc["victim"][k] for k in ("dockerfile", "command")}} if "command" in (sc.get("victim") or {}) else {})}
