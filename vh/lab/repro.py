"""Run a reproduction script again on a fresh machine and see for ourselves what the target did (SPEC 11.8).

The script is the LLM's and free. What counts is decided here, from a record the script cannot touch: strace runs outside
the box and writes to the host. Seen are (a) the target dying from a signal it caused itself, (b) the target starting
`touch` on a name that is new in every run. Both trigger runs must show it and the benign run must not.
"""
from __future__ import annotations

import os
import re
import secrets
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from vh.lab.box import Box

CALLS = "execve,execveat,clone,clone3,fork,vfork,kill,tkill,tgkill,rt_sigqueueinfo,rt_tgsigqueueinfo"
FATAL = "SEGV,BUS,ILL,FPE,ABRT,SYS"
LINE = re.compile(r"(\d+) +(.*)")  # strace pads process numbers below 10000 with spaces
EXEC = re.compile(r'execve(?:at)?\((?:[^"]*, )?"((?:[^"\\]|\\.)*)", \[(.*?)\](?:, \[(.*))?')
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
CHILD = re.compile(r"\) += (\d+)(?: /\* (\d+) in strace's PID NS \*/)?")
FORKS = ("clone(", "clone3(", "fork(", "vfork(")
LOADER = re.compile(r"(?:qemu-|ld-linux|ld\.so|ld-musl)")
MAX_LOG = 64 << 20


def observe(log: str, target: str, mark: str) -> dict[str, Any]:
    """{events, preload} of one run from strace's record."""
    execs: dict[int, list[tuple[int, str, list[str], bool]]] = {}  # pid -> (line, program, arguments, ran with a preload)
    parent: dict[int, tuple[int, int]] = {}                        # pid -> (parent, line of the fork)
    pending_fork: dict[int, int] = {}
    pending_exec: dict[int, tuple[int, str, list[str], bool]] = {}
    sig: dict[int, dict[str, Any]] = {}
    died: list[tuple[int, int, str]] = []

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
    return {"events": events, "target_started": any(is_target(e) for es in execs.values() for e in es),
            "preload": any(e[3] and is_target(e) for es in execs.values() for e in es)}


def _once(box: Box, script: str, kind: str, timeout_s: float) -> dict[str, Any]:
    mark = "m" + secrets.token_hex(8)
    with tempfile.TemporaryDirectory() as t, tempfile.TemporaryFile() as out:
        log, home = Path(t) / "log", Path(t) / "lab"
        env = {**box.env(), "RUN": kind, "MARK": mark}
        argv = box.argv(home)
        sets = [x for k, v in env.items() for x in ("--setenv", k, v)]
        cmd = ["/usr/bin/strace", "-f", "-q", "-v", "-s", "4096", "--decode-pids=pidns", "-o", str(log), "-e", f"trace={CALLS}",
               "-e", f"signal={FATAL}", *argv[:-1], *sets, "--", "/usr/bin/bash", "-c", script]
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code: int | None = p.wait(timeout_s)
        except subprocess.TimeoutExpired:
            code = None
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        size = out.seek(0, 2)
        out.seek(max(0, size - 2000))
        tail = out.read().decode("utf-8", "replace")
        text = ""
        if log.is_file():
            with open(log, encoding="utf-8", errors="replace") as f:
                text = f.read(MAX_LOG)
    return {"run": kind, "exit": code, **observe(text, box.main, mark), "output_tail": tail}


def run(box: Box, repro: dict[str, Any], timeout_s: float) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for kind in ("trigger", "trigger", "benign"):
        runs.append(_once(box, repro["script"], kind, timeout_s))
        if kind == "trigger" and not runs[-1]["events"]:
            break  # already decided
    ok = len(runs) == 3 and not runs[2]["events"] and runs[2]["target_started"]
    if ok:
        why = None
    elif not runs[-1]["target_started"]:
        why = f"the {runs[-1]['run']} run never started the target as {box.main}"
    elif len(runs) < 3:
        why = "a trigger run showed neither a crash of the target nor `touch` on $MARK started by it"
    else:
        why = "the benign run shows it too"
    faked = list(repro.get("faked") or [])
    if any(r["preload"] for r in runs) and not any("LD_PRELOAD" in f for f in faked):
        faked.append("LD_PRELOAD was set for the target (seen by vh)")
    return {"reproduced": ok, "why": why, "faked": faked, "runs": [{**r, "events": r["events"][:10]} for r in runs]}
