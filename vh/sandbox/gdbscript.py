"""Runs inside gdb inside the outer sandbox (SPEC 11.3, 11.4). Records what the target did; judges nothing.

Job file (env SNITCH_GDB_JOB): {mode, argv, env, cwd, stdin, stdout, stderr, sock, bits, endian, watch, out, events}
Writes `out` once at the end: {event: signal|exited|error, ...}. Watchpoint hits go to `events` as they happen,
so they survive if the driver has to kill gdb.
"""
import json
import os
import shlex
import struct

import gdb  # type: ignore  # provided by gdb's embedded Python

with open(os.environ["SNITCH_GDB_JOB"]) as _f:
    J = json.load(_f)
CRASH = ("SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE", "SIGSYS")
last = {"stop": None, "exits": {}}


def emit(path, obj, mode="w"):
    with open(path + ".tmp" if mode == "w" else path, mode) as f:
        f.write(json.dumps(obj, sort_keys=True) + "\n")
    if mode == "w":
        os.replace(path + ".tmp", path)


def on_stop(ev):
    last["stop"] = ev


def on_exit(ev):
    code = ev.exit_code if hasattr(ev, "exit_code") else None
    last["exits"][ev.inferior.num] = code


def on_loaded(ev):
    name = ev.new_objfile.filename
    if name and name.startswith("/"):
        emit(J["loaded"], name, mode="a")


def u(expr):
    return int(gdb.parse_and_eval(f"(unsigned long)({expr})")) & ((1 << J["bits"]) - 1)


def word_at(addr):
    n = J["bits"] // 8
    raw = bytes(gdb.selected_inferior().read_memory(addr, n))
    fmt = ("<" if J["endian"] == "le" else ">") + ("Q" if n == 8 else "I")
    return struct.unpack(fmt, raw)[0]


def maps():
    try:
        text = gdb.execute("info proc mappings", to_string=True)
    except gdb.error:
        return None
    out = []
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 4 and p[0].startswith("0x") and p[1].startswith("0x"):
            out.append([int(p[0], 16), int(p[1], 16), p[4] if len(p) > 4 else "", p[5] if len(p) > 5 else ""])
    return out


def safe(fn, default=None):
    try:
        return fn()
    except (gdb.error, gdb.MemoryError, ValueError, OverflowError):
        return default


def dump(sig):
    pc = safe(lambda: u("$pc"))
    sp = safe(lambda: u("$sp"))
    insn = safe(lambda: gdb.execute("x/i $pc", to_string=True).split(":", 1)[1].strip())
    fault = None
    if sig in ("SIGSEGV", "SIGBUS"):
        fault = safe(lambda: u("$_siginfo._sifields._sigfault.si_addr"))
    return {"signal": sig, "pc": pc, "sp": sp,
            "sp_word": safe(lambda: word_at(sp)) if sp is not None else None,
            "insn": insn, "fault_addr": fault, "maps": maps(),
            "regs": safe(lambda: gdb.execute("info registers", to_string=True), ""),
            "inferior": gdb.selected_inferior().num}


def ran_command():
    """The target (or a child) has just started another program: which one, with which arguments."""
    p = f"/proc/{gdb.selected_inferior().pid}/"
    try:
        with open(p + "cmdline", "rb") as f:
            argv = f.read().rstrip(b"\0").decode("utf-8", "replace").split("\0")
        with open(p + "status") as f:
            uid = next((int(x.split()[2]) for x in f if x.startswith("Uid:")), None)  # the effective one
        return {"exec": os.path.realpath(p + "exe"), "argv": argv, "uid": uid}
    except OSError:
        return None


def setup():
    for c in ("set pagination off", "set confirm off", "set width 0", "set verbose off",
              "set print thread-events off", "set print inferior-events off",
              "handle all nostop noprint pass",
              "handle " + " ".join(CRASH) + " stop print nopass"):
        gdb.execute(c)
    gdb.events.stop.connect(on_stop)
    gdb.events.exited.connect(on_exit)
    gdb.events.new_objfile.connect(on_loaded)
    if J["mode"] == "native":
        gdb.execute("set disable-randomization " + ("off" if J.get("aslr") else "on"))
        gdb.execute("set startup-with-shell on")
        gdb.execute("set detach-on-fork off")  # crashes in forked children are caught too
        gdb.execute("set schedule-multiple on")
        gdb.execute("set follow-exec-mode new")
        gdb.execute("file " + J["argv"][0])
        si, so, se = (shlex.quote(J[k]) for k in ("stdin", "stdout", "stderr"))
        redir = f" < {si} > {so} 2> {se}"
        gdb.execute("set args " + " ".join(shlex.quote(a) for a in J["argv"][1:]) + redir)
        gdb.execute("set cwd " + J["cwd"])
        gdb.execute("unset environment")
        for k in sorted(J["env"]):
            gdb.execute(f"set environment {k}={J['env'][k]}")
        gdb.execute("starti")
        gdb.execute("catch exec")  # after the target's own start: what is seen is what the target runs
    else:
        gdb.execute("set sysroot " + J.get("sysroot", "/"))
        gdb.execute("file " + J["argv"][0])
        gdb.execute("target remote " + J["sock"])
    if J.get("watch") is not None:
        gdb.execute(f"watch -l *(unsigned int *){J['watch']}")
    emit(J["out"] + ".started", {"pid": gdb.selected_inferior().pid})


def main():
    try:
        setup()
    except gdb.error as e:
        emit(J["out"], {"event": "error", "where": "setup", "error": str(e)[:500]})
        return
    for _ in range(100000):
        last["stop"] = None
        try:
            gdb.execute("continue")
        except gdb.error as e:
            if 1 in last["exits"]:
                break
            if "not being run" in str(e) and len(gdb.inferiors()) > 1:
                gdb.execute("inferior 1")
                continue
            emit(J["out"], {"event": "error", "where": "continue", "error": str(e)[:500]})
            return
        ev = last["stop"]
        if isinstance(ev, gdb.SignalEvent) and ev.stop_signal in CRASH:
            emit(J["out"], {"event": "signal", "crash": dump(ev.stop_signal)})
            safe(lambda: gdb.execute("kill inferiors " + " ".join(str(i.num) for i in gdb.inferiors() if i.pid)))
            return
        if isinstance(ev, gdb.BreakpointEvent) and any(b.type == gdb.BP_CATCHPOINT for b in ev.breakpoints):
            ran = ran_command()
            if ran:
                emit(J["events"], ran, mode="a")
            continue
        if isinstance(ev, gdb.BreakpointEvent) and J.get("watch") is not None:
            val = safe(lambda: bytes(gdb.selected_inferior().read_memory(J["watch"], 4)).hex())
            emit(J["events"], {"value": val, "pc": safe(lambda: u("$pc")), "by_target": True}, mode="a")
            continue
        if 1 in last["exits"]:
            break
        if not gdb.selected_inferior().pid:
            gdb.execute("inferior 1")
    emit(J["out"], {"event": "exited", "code": last["exits"].get(1)})


main()
