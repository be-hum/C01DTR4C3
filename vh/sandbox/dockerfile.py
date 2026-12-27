"""Read the Dockerfile an agent wrote for its environment (SPEC 11.11). Pure text work: nothing is started here.

vh carries the instructions out itself (vh/sandbox/envimage.py) instead of handing the file to `docker build`, because a build
gives every RUN the whole network. So this is the part of the language an environment needs; what is left out is refused with
the way to do it instead.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from vh.sandbox.base import env_violations

MAX_STEPS = 60
# Docker's official images only: they have no user name in front. The tag may be any version, however old.
IMAGE = re.compile(r"(?:docker\.io/)?(?:library/)?([a-z0-9]+(?:[._-][a-z0-9]+)*)(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,60})?(@sha256:[0-9a-f]{64})?")
HEREDOC = re.compile(r"<<(-?)(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
IGNORED = {"LABEL", "EXPOSE", "MAINTAINER", "STOPSIGNAL"}
INSTEAD = {
    "ADD": "use COPY with a heredoc, or RUN with the package manager", "ARG": "use ENV", "SHELL": "RUN uses /bin/sh",
    "CMD": "the start command is launch (or command, for a peer)", "ENTRYPOINT": "the start command is launch (or command, for a peer)",
    "VOLUME": "folders of the container are already its own", "HEALTHCHECK": "launch.ready says when the target is up",
    "ONBUILD": "there is no later build"}
# A step made only of these puts nothing but the distribution's own, signed files where programs and libraries lie.
PACKAGERS = {"apt-get", "apt", "apk", "dnf", "yum", "microdnf", "zypper"}
HARMLESS = PACKAGERS | {"rm", "true", "ldconfig", "set", ":"}
PLAIN_ENV = {"DEBIAN_FRONTEND", "LANG", "LC_ALL", "TZ"}  # what may be set for a package manager without steering it
STEERED = re.compile(r"-[oc]|--(?:option|config|setopt|root|installroot|admindir|instdir)")
UNSIGNED = re.compile(r"trusted\s*[=:]\s*yes|allow-unauthenticated|AllowUnauthenticated|allow-insecure|AllowInsecure|allow-untrusted|"
                      r"nogpgcheck|gpgcheck\s*=\s*(?:0|no|false)|no-gpg-check|file:/|copy:/", re.IGNORECASE)


@dataclass
class Step:
    kind: str                       # RUN, COPY, ENV, WORKDIR, USER
    line: int
    text: str                       # as written, for messages and the human
    script: str = ""                # RUN
    path: str = ""                  # COPY, WORKDIR
    data: str = ""                  # COPY
    owner: str = ""
    mode: str = ""
    env: dict[str, str] = field(default_factory=dict)
    user: str = ""
    packages_only: bool = False


@dataclass
class Plan:
    base: str
    steps: list[Step]


class Bad(ValueError):
    pass


def _instructions(text: str) -> list[tuple[int, str, list[str]]]:
    """(line number, instruction on one line, heredoc bodies)"""
    lines, out, i = text.replace("\r\n", "\n").split("\n"), [], 0
    while i < len(lines):
        start, words = i, ""
        if not lines[i].strip() or lines[i].lstrip().startswith("#"):
            i += 1
            continue
        while True:
            cur = lines[i]
            i += 1
            if words and cur.lstrip().startswith("#"):
                pass
            elif cur.rstrip().endswith("\\"):
                words += cur.rstrip()[:-1]
            else:
                words += cur
                break
            if i >= len(lines):
                break
        bodies = []
        if words.split()[0].upper() in ("RUN", "COPY"):
            for dash, _, end in HEREDOC.findall(words):
                body = []
                while i < len(lines) and (lines[i].lstrip("\t") if dash else lines[i]) != end:
                    body.append(lines[i].lstrip("\t") if dash else lines[i])
                    i += 1
                if i >= len(lines):
                    raise Bad(f"line {start + 1}: the heredoc {end} is never closed")
                i += 1
                bodies.append("\n".join(body) + "\n")
        out.append((start + 1, words.strip(), bodies))
    return out


def packages_only(script: str) -> bool:
    s = re.sub(r"\s*(?:2>&1|[12&]?>\s*/dev/null)", "", script)
    if re.search(r"[`<>|(){}$]", s.replace("||", ";")):
        return False
    for part in re.split(r"&&|\|\||;|\n", s):
        try:
            words = shlex.split(part)
        except ValueError:
            return False
        if words[:1] == ["export"]:
            words = words[1:]
        while words and words[0].partition("=")[0] in PLAIN_ENV and "=" in words[0]:
            words = words[1:]
        if not words:
            continue
        if words[0] not in HARMLESS:
            return False
        if words[0] in PACKAGERS and any(re.match(r"\.{0,2}/|[a-z]+://", w) or re.search(r"\.(?:deb|rpm|apk)$", w) for w in words[1:]):
            return False  # a package from somewhere else than the archives
        if words[0] in PACKAGERS and any(STEERED.match(w) for w in words[1:]):
            return False  # options can name commands to run
    return True


def _expand(v: str, env: dict[str, str]) -> str:
    return VAR.sub(lambda m: env.get(m[1] or m[2], ""), v)


def _step(line: int, words: str, bodies: list[str], env: dict[str, str]) -> Step | None:
    kind, _, rest = words.partition(" ")
    kind, rest = kind.upper(), rest.strip()
    at = f"line {line}: "
    if kind in IGNORED:
        return None
    if kind in INSTEAD:
        raise Bad(f"{at}{kind} is not available; {INSTEAD[kind]}")
    s = Step(kind, line, words if not bodies else words + "\n" + "\n".join(bodies).rstrip("\n"))
    if kind == "FROM":
        raise Bad(f"{at}only one FROM; an environment has one stage")
    if not rest:
        raise Bad(f"{at}{kind} needs something after it")
    if kind == "RUN":
        if rest.startswith("--"):
            raise Bad(f"{at}RUN takes no options here")
        if rest.startswith("["):
            try:
                rest = shlex.join(json.loads(rest))
            except (ValueError, TypeError):
                raise Bad(f"{at}RUN [...] must be a JSON list of strings") from None
        if bodies and HEREDOC.fullmatch(rest):
            s.script = bodies[0]
        else:
            s.script = rest + "".join("\n" + b + m[2] for b, m in zip(bodies, HEREDOC.findall(rest)))
        return s
    if kind == "COPY":
        opts = {}
        while m := re.match(r"--(chown|chmod)=(\S+)\s+", rest):
            opts[m[1]] = m[2]
            rest = rest[m.end():]
        m = re.fullmatch(HEREDOC.pattern + r"\s+(\S+)", rest)
        if not m or len(bodies) != 1:
            raise Bad(f"{at}there is no build folder to copy from. Write the content here: COPY <<EOF /path, then the lines, then EOF")
        s.path, s.data, s.owner, s.mode = m[4], bodies[0], opts.get("chown", ""), opts.get("chmod", "644")
        if not m[2]:
            s.data = _expand(s.data, env)
        if not s.path.startswith("/") or s.path.endswith("/") or ".." in s.path.split("/"):
            raise Bad(f"{at}COPY needs the full path of the file to write")
        if not re.fullmatch(r"0?[0-7]{3,4}", s.mode) or (s.owner and not re.fullmatch(r"[A-Za-z0-9_.-]+(:[A-Za-z0-9_.-]+)?", s.owner)):
            raise Bad(f"{at}--chmod takes octal digits, --chown user[:group]")
        return s
    if kind == "ENV":
        try:
            words_ = shlex.split(rest)
        except ValueError as e:
            raise Bad(f"{at}{e}") from None
        if words_ and "=" not in words_[0]:
            words_ = [words_[0] + "=" + rest.partition(" ")[2].strip()]
        for w in words_:
            k, eq, v = w.partition("=")
            if not eq or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                raise Bad(f"{at}ENV takes NAME=value")
            s.env[k] = _expand(v, env)
        bad = env_violations(s.env)
        if bad:
            raise Bad(f"{at}{', '.join(bad)} is not allowed (it could plant the marker without the target)")
        env.update(s.env)
        return s
    if kind == "WORKDIR":
        if not rest.startswith("/"):
            raise Bad(f"{at}WORKDIR needs a full path")
        s.path = rest
        return s
    if kind == "USER":
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?", rest):
            raise Bad(f"{at}USER takes user[:group]")
        s.user = rest
        return s
    raise Bad(f"{at}unknown instruction {kind}")


def parse(text: str) -> Plan:
    got = _instructions(text)
    if not got or got[0][1].split()[0].upper() != "FROM":
        raise Bad("the first instruction must be FROM")
    line, words, _ = got[0]
    m = IMAGE.fullmatch(words[4:].strip())
    if not m or m[1] == "scratch":
        raise Bad(f"line {line}: FROM takes one of Docker's official images, such as debian:11 or postgres:12, without AS or --platform")
    env: dict[str, str] = {}
    steps = [s for x in got[1:] if (s := _step(*x, env))]
    if len(steps) > MAX_STEPS:
        raise Bad(f"at most {MAX_STEPS} instructions")
    signed = not UNSIGNED.search(text)
    for s in steps:
        s.packages_only = s.kind == "RUN" and signed and packages_only(s.script)
    return Plan(m[1] + (m[2] or ("" if m[3] else ":latest")) + (m[3] or ""), steps)


def errors(text: str) -> list[str]:
    try:
        parse(text)
    except Bad as e:
        return [str(e)]
    return []


def as_dict(s: Step) -> dict[str, Any]:
    return {k: v for k, v in vars(s).items() if k not in ("line", "text")}
