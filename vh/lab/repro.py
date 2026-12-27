"""Run a reproduction script again on a fresh machine and see for ourselves what the target did (SPEC 11.8).

The script is the LLM's and free. What counts is decided here, from a record the script cannot touch: strace runs outside
the box and writes to the host. Seen are (a) the target dying from a signal it caused itself, (b) the target starting
`touch` on a name that is new in every run, and, for defects that break nothing,
(c) `guarded`: something the input has no right to change is different afterwards, and the target did it,
(d) SECRET, made up here for every run and told only to `setup`, is in what the target writes or sends.
Both trigger runs must show it and the benign run must not. `setup` is the same for all runs and does not learn which one it is.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import signal
import stat
import subprocess
import tempfile
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from vh.lab.box import Box

CALLS = "execve,execveat,clone,clone3,fork,vfork,kill,tkill,tgkill,rt_sigqueueinfo,rt_tgsigqueueinfo"
FATAL = "SEGV,BUS,ILL,FPE,ABRT,SYS"
LINE = re.compile(r"(\d+) +(.*)")  # strace pads process numbers below 10000
EXEC = re.compile(r'execve(?:at)?\((?:[^"]*, )?"((?:[^"\\]|\\.)*)", \[(.*?)\](?:, \[(.*))?')
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
CHILD = re.compile(r"\) += (\d+)(?: /\* (\d+) in strace's PID NS \*/)?")
FORKS = ("clone(", "clone3(", "fork(", "vfork(")
LOADER = re.compile(r"(?:qemu-|ld-linux|ld\.so|ld-musl)")
MAX_LOG = 64 << 20
# only traced when a reproduction needs them; `?`: not every processor has all of them
CHANGES = ("open", "openat", "openat2", "creat", "truncate", "ftruncate", "chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "fchown",
           "lchown", "fchownat", "unlink", "unlinkat", "rmdir", "rename", "renameat", "renameat2", "link", "linkat", "symlink",
           "symlinkat", "mkdir", "mkdirat", "mknod", "mknodat")
SENDS = ("write", "pwrite64", "writev", "pwritev", "pwritev2", "sendto", "sendmsg", "sendmmsg")
MOVES = ("sendfile", "sendfile64", "copy_file_range", "splice")  # the data itself is not in the record, the file it comes from is
CHANGE = re.compile(rf"(?:{'|'.join(CHANGES)})\(")
SEND = re.compile(rf"\d+ +(?:{'|'.join(SENDS + MOVES)})\(")
MOVE = re.compile(rf"\d+ +(?:{'|'.join(MOVES)})\(")
READS = re.compile(r"open(?:at2?)?\((?!.*O_(?:WRONLY|RDWR|CREAT|TRUNC))")
FD = re.compile(r"[(\s]\d+<((?:[^<>\\]|\\.)*)>")
MAX_ENTRIES, MAX_FILE = 20000, 64 << 20


# ---- what the input has no right to change ---------------------------------------------------------------------------------
def _entry(at: int, name: str) -> dict[str, Any]:
    """One file as it is. No link is followed: `home` was filled by the script, and this runs on the host."""
    st = os.lstat(name, dir_fd=at)
    kind = stat.S_IFMT(st.st_mode)
    out: dict[str, Any] = {"type": kind, "mode": oct(stat.S_IMODE(st.st_mode))}
    if kind == stat.S_IFLNK:
        out["content"] = os.readlink(name, dir_fd=at)
    elif kind == stat.S_IFREG:
        out["content"] = st.st_size
        if st.st_size <= MAX_FILE:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=at)
            except OSError:
                return out  # not readable: the size has to do
            with open(fd, "rb") as f:
                out["content"] = hashlib.sha256(f.read()).hexdigest()
    return out


def _walk(at: int, name: str, shown: str, out: dict[str, dict[str, Any]]) -> None:
    try:
        out[shown] = _entry(at, name)
    except OSError:
        return
    if out[shown]["type"] != stat.S_IFDIR or len(out) > MAX_ENTRIES:
        return
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=at)
    except OSError:
        return
    try:
        for x in sorted(os.listdir(fd)):
            _walk(fd, x, f"{shown}/{x}", out)
    finally:
        os.close(fd)


def state(home: Path, paths: Iterable[str]) -> dict[str, dict[str, Any]]:
    """Everything at and below `paths` (as named in the box, /lab/...)."""
    out: dict[str, dict[str, Any]] = {}
    for p in paths:
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
        try:
            *way, last = p.removeprefix("/lab/").split("/")
            for x in way:
                nxt = os.open(x, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = nxt
            _walk(fd, last, p, out)
        except OSError:
            pass  # not there
        finally:
            os.close(fd)
    return out


def changes(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> dict[str, str]:
    """path -> what became of it"""
    out = {}
    for p in sorted(before.keys() | after.keys()):
        a, b = before.get(p), after.get(p)
        if a is None or b is None:
            out[p] = "new" if a is None else "gone"
        elif a != b:
            out[p] = "replaced" if a["type"] != b["type"] else f"mode {a['mode']} -> {b['mode']}" if a["mode"] != b["mode"] else "content"
    return out


def errors(repro: dict[str, Any]) -> list[str]:
    bad = [p for p in repro.get("guarded") or [] if os.path.normpath(p) != p or not p.startswith("/lab/")]
    return [f"guarded: {p} must be a plain path below /lab, without a / at the end" for p in bad]


def _touched(call: str) -> str:
    """The names in a call that changes something. What a new link points to is not touched by making the link."""
    return call.rsplit(', "', 1)[-1].join(('"', "")) if call.startswith(("symlink", "link")) else call


def _to(call: str) -> str:
    """Where a call sends data: its first descriptor, for a copy from one to the other the second."""
    fds = FD.findall(call.split('"')[0]) or [""]
    return fds[-1] if call.startswith(("copy_file_range", "splice")) else fds[0]


def _record(log: Path, secret: str | None, holders: Iterable[str]) -> Iterator[str]:
    """strace's record without the writes that carry nothing of interest: they would fill it."""
    held = [f"<{h}>" for h in holders]
    with open(log, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not SEND.match(line) or secret and (secret in line or MOVE.match(line) and any(h in line for h in held)):
                yield line


def observe(log: str, target: str, mark: str, secret: str | None = None, changed: dict[str, str] | None = None,
            holders: Iterable[str] = ()) -> dict[str, Any]:
    """{events, preload} of one run from strace's record. `changed`: what is different in the guarded places afterwards;
    `holders`: the files that hold the secret."""
    execs: dict[int, list[tuple[int, str, list[str], bool]]] = {}  # pid -> (line, program, arguments, ran with a preload)
    parent: dict[int, tuple[int, int]] = {}                        # pid -> (parent, line of the fork)
    pending_fork: dict[int, int] = {}
    pending_exec: dict[int, tuple[int, str, list[str], bool]] = {}
    sig: dict[int, dict[str, Any]] = {}
    died: list[tuple[int, int, str]] = []
    changing: list[tuple[int, int, str]] = []
    sent: list[tuple[int, int, str]] = []

    def self_or_parent(pid: int, at: int) -> tuple[int, str, list[str], bool] | None:
        """The program `pid` was running at line `at`: its own last exec, else its parent's at the fork."""
        for _ in range(10000):
            own = [e for e in execs.get(pid, []) if e[0] <= at]
            if own:
                return own[-1]
            if pid not in parent:
                return None
            pid, at = parent[pid]
        return None

    def is_target(e: tuple[int, str, list[str], bool] | None) -> bool:
        return e is not None and (e[1] == target or (target in e[2][1:] and bool(LOADER.match(os.path.basename(e[1])))))

    def under_target(pid: int, at: int) -> bool:
        for _ in range(10000):
            if any(is_target(e) for e in execs.get(pid, []) if e[0] <= at):
                return True
            if pid not in parent:
                return False
            pid, at = parent[pid]
        return False

    for i, raw in enumerate(log.splitlines()):
        m = LINE.match(raw)
        if not m:
            continue
        pid, s = int(m[1]), m[2]
        if s.startswith("execve"):
            e = EXEC.match(s)
            if e:
                rec = (i, e[1], STRING.findall(e[2]), "LD_PRELOAD=" in (e[3] or ""))
                if s.endswith("<unfinished ...>"):
                    pending_exec[pid] = rec
                elif s.endswith("= 0"):
                    execs.setdefault(pid, []).append(rec)
        elif s.startswith("<... execve"):
            if pid in pending_exec and s.endswith("= 0"):
                execs.setdefault(pid, []).append(pending_exec[pid])
            pending_exec.pop(pid, None)
        elif s.startswith(FORKS) or re.match(r"<\.\.\. (?:clone3?|v?fork) resumed>", s):
            if s.endswith("<unfinished ...>"):
                pending_fork[pid] = i
                continue
            c = CHILD.search(s)
            if c:
                parent[int(c[2] or c[1])] = (pid, pending_fork.pop(pid, i))
        elif s.startswith("--- SIG"):
            code = re.search(r"si_code=(\w+)", s)
            by = re.search(r"si_pid=(\d+)(?: /\* (\d+) in)?", s)
            addr = re.search(r"si_addr=(\w+)", s)
            sig[pid] = {"line": i, "signal": s.split()[1], "code": code[1] if code else "", "addr": addr[1] if addr else None,
                        "from": int(by[2] or by[1]) if by else None}
        elif s.startswith("+++ killed by SIG"):
            died.append((pid, i, s.split()[3]))
        elif changed and CHANGE.match(s) and " = -1 " not in s and not READS.match(s):
            changing.append((pid, i, s))
        elif secret and SEND.match(raw) and " = -1 " not in s:
            if secret in s or MOVE.match(raw) and any(f"<{h}>" in s for h in holders):
                sent.append((pid, i, s))

    events: list[dict[str, Any]] = []
    for pid, at, name in died:
        x = sig.get(pid)
        if x is None or x["signal"] != name or not is_target(self_or_parent(pid, at)):
            continue
        if x["from"] is not None and not is_target(self_or_parent(x["from"], at)):
            continue  # somebody else killed it
        events.append({"event": "crash", "signal": name, "addr": x["addr"], "code": x["code"]})
    for pid, es in execs.items():
        for at, prog, args, _ in es:
            if os.path.basename(prog) == "touch" and any(os.path.basename(a) == mark for a in args[1:]) and under_target(pid, at):
                events.append({"event": "command", "ran": "touch"})
    if changed:
        own = {(pid, at) for pid, at, _ in changing if under_target(pid, at)}
        others = " ".join(_touched(s) for pid, at, s in changing if (pid, at) not in own)
        for p, what in changed.items() if own else ():
            # the script may prepare what it likes in `setup`; a guarded thing that it touches itself later shows nothing
            if not re.search(rf'[/"]{re.escape(os.path.basename(p))}["/>]', others):
                events.append({"event": "changed", "path": p, "what": what})
    for to in sorted({_to(s) for pid, at, s in sent if under_target(pid, at)}):
        events.append({"event": "leaked", "to": to})
    return {"events": events, "target_started": any(is_target(e) for es in execs.values() for e in es),
            "preload": any(e[3] and is_target(e) for es in execs.values() for e in es)}


def _bash(box: Box, home: Path, script: str, env: dict[str, str], out: Any, timeout_s: float, trace: list[str]) -> int | None:
    """Exit code, None when it took too long."""
    argv = box.argv(home)
    sets = [x for k, v in {**box.env(), **env}.items() for x in ("--setenv", k, v)]
    p = subprocess.Popen([*trace, *argv[:-1], *sets, "--", "/usr/bin/bash", "-c", script], stdin=subprocess.DEVNULL, stdout=out,
                         stderr=subprocess.STDOUT, start_new_session=True)
    try:
        return p.wait(timeout_s)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        return None


def _tail(out: Any) -> str:
    size = out.seek(0, 2)
    out.seek(max(0, size - 2000))
    return out.read().decode("utf-8", "replace")


def _holders(home: Path, secret: str) -> list[str]:
    """The files that `setup` put the secret into, as they are called in the box."""
    out = []
    for d, _, names in os.walk(home):
        for n in names:
            p = Path(d) / n
            if p.is_file() and not p.is_symlink() and p.stat().st_size <= 1 << 20 and os.access(p, os.R_OK) and secret.encode() in p.read_bytes():
                out.append("/lab/" + p.relative_to(home).as_posix())
    return out


def _once(box: Box, repro: dict[str, Any], kind: str, timeout_s: float) -> dict[str, Any]:
    mark, setup, guarded = "m" + secrets.token_hex(8), repro.get("setup"), repro.get("guarded") or []
    secret = "s" + secrets.token_hex(8) if setup and "SECRET" in setup else None
    calls = [CALLS, *(f"?{c}" for c in (CHANGES if guarded else ()) + (SENDS + MOVES if secret else ()))]
    with tempfile.TemporaryDirectory() as t, tempfile.TemporaryFile() as out:
        log, home = Path(t) / "log", Path(t) / "lab"
        holders: list[str] = []
        if setup:
            if _bash(box, home, setup, {"MARK": mark, **({"SECRET": secret} if secret else {})}, out, timeout_s, []) != 0:
                return {"run": kind, "exit": None, "setup_failed": True, "events": [], "target_started": False, "preload": False,
                        "output_tail": _tail(out)}
            holders = _holders(home, secret) if secret else []
        before = state(home, guarded)
        code = _bash(box, home, repro["script"], {"RUN": kind, "MARK": mark}, out, timeout_s,
                     ["/usr/bin/strace", "-f", "-q", "-v", "-s", "4096", *(["-y"] if guarded or secret else []), "--decode-pids=pidns",
                      "-o", str(log), "-e", f"trace={','.join(calls)}", "-e", f"signal={FATAL}"])
        text, size = [], 0
        for line in _record(log, secret, holders) if log.is_file() else ():
            size += len(line)
            if size > MAX_LOG:
                break
            text.append(line)
        return {"run": kind, "exit": code, **observe("".join(text), box.main, mark, secret, changes(before, state(home, guarded)), holders),
                "output_tail": _tail(out)}


def run(box: Box, repro: dict[str, Any], timeout_s: float) -> dict[str, Any]:
    if bad := errors(repro):
        return {"reproduced": False, "why": "; ".join(bad), "faked": list(repro.get("faked") or []), "runs": []}
    runs: list[dict[str, Any]] = []
    for kind in ("trigger", "trigger", "benign"):
        runs.append(_once(box, repro, kind, timeout_s))
        if kind == "trigger" and not runs[-1]["events"]:
            break  # already decided
    ok = len(runs) == 3 and not runs[2]["events"] and runs[2]["target_started"]
    if ok:
        why = None
    elif runs[-1].get("setup_failed"):
        why = "setup did not end with exit code 0"
    elif not runs[-1]["target_started"]:
        why = f"the {runs[-1]['run']} run never started the target as {box.main}"
    elif len(runs) < 3:
        why = ("a trigger run showed nothing of what counts: a crash of the target, `touch` on $MARK started by it, a change it made in "
               "`guarded`, SECRET in what it writes or sends")
    else:
        why = "the benign run shows it too"
    faked = list(repro.get("faked") or [])
    if any(r["preload"] for r in runs) and not any("LD_PRELOAD" in f for f in faked):
        faked.append("LD_PRELOAD was set for the target (seen by vh)")
    return {"reproduced": ok, "why": why, "faked": faked, "runs": [{**r, "events": r["events"][:10]} for r in runs]}
