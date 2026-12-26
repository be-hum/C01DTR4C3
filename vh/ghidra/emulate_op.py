"""emulate op (SPEC 9.6): P-code emulation of the hypothesis' entry function with stubbed external calls.

init (built by vh/nodes/emulate.py from hypothesis.input_format, never from free text):
    {"input_hex": "...", "args": [{"param": "param_1", "ptr_offset": 0} | {"param": "param_2", "value": 515}],
     "watch_fn": "<fn containing the defect site>", "site": "<defect site>", "cwe": "CWE-121"}
Result: {"result": local_trigger | no_trigger | not_emulatable, "observed": [...], "stop": {...}, "stubs_hit": [...]}

Triggers: (a) a stub's write covers the watched function's saved-return-address slot, (b) the PC becomes a value
made of input bytes, (c) system/popen/exec* receive input bytes, (d) a printf-family format comes from the input,
(e) the slot was changed and holds input bytes when emulation stops.
(f) the call at the defect site is a fortified one and finds its destination too small: a real overflow, caught by abort,
(g) a write leaves its object without reaching the return address: a stub's write runs into the watched function's stack
canary or saved registers, the canary check fails (__stack_chk_fail), or a stub's write passes the end of a malloc block.
Only such exact limits count. Sizes of stack variables are the decompiler's guess and are never used.
The slot is watched only while the watched function runs: once it has returned to its caller, that stack is reused.
A write by the call at the defect site to an address that is no memory of the program or the emulation (a pointer the init
left at 0) decides nothing: without a trigger the result is not_emulatable, not no_trigger. The same holds when calls
without a stub ran before the defect site was reached: their made-up 0 may be why nothing happened.
Globals the program sets at run time are empty here too. When the emulation read such globals and nothing triggered, it is
repeated with values in them (`_FILLS`). Only if the defect site then does more (triggers, is reached more often, writes
more) is the result not_emulatable: the values are made up, so they can raise a doubt but never prove a trigger.
"""
from __future__ import annotations

import re
import time
from typing import Any

from vh.ghidra import stubs as S
from vh.ghidra.ops import (
    OpError,
    Programs,
    _high_symbols,
    _resolve_external,
    _ret_addr_offset,
)

SENTINEL = 0xDEAD0000
STACK_ABOVE = 0x100000  # room above the initial stack pointer that still counts as stack
STACK_RET = ("x86_64", "x86_32")  # the return address is on the stack at entry, elsewhere in LINK_REG
ARG_REGS = {"x86_64": ["RDI", "RSI", "RDX", "RCX", "R8", "R9"], "ARM": ["r0", "r1", "r2", "r3"],
            "AARCH64": [f"x{i}" for i in range(8)], "MIPS": ["a0", "a1", "a2", "a3"]}
RET_REG = {"x86_64": "RAX", "x86_32": "EAX", "ARM": "r0", "AARCH64": "x0", "MIPS": "v0"}
TLS_CANARY = {"x86_64": ("FS_OFFSET", 0x28), "x86_32": ("GS_OFFSET", 0x14)}
CANARY = bytes.fromhex("00c5a7d391e6b8f2")  # like glibc's: a zero byte, then bytes no input is likely to hold
CALLEE_SAVED = {"x86_64": {"RBX", "RBP", "R12", "R13", "R14", "R15"}, "x86_32": {"EBX", "EBP", "ESI", "EDI"}}
# what to put into empty globals: (a string pointer into pointer-sized ones, 1 into smaller ones)
_FILLS = ((True, False), (True, True), (False, True))
FILL_TEXT = b"/" + b"g" * 254
BOUNDED = {"snprintf", "__snprintf_chk", "strlcpy", "strlcat"}  # writing more within their own limit is no doubt
LINK_REG = {"ARM": "lr", "AARCH64": "x30", "MIPS": "ra"}


def _arch(prog: Any) -> tuple[str, int]:
    proc = str(prog.getLanguage().getProcessor()).upper()
    ptr = int(prog.getDefaultPointerSize())
    if proc == "X86":
        return ("x86_64" if ptr == 8 else "x86_32"), ptr
    return proc, ptr


class GMachine:
    """stubs.Machine over a Ghidra EmulatorHelper."""

    def __init__(self, emu: Any, prog: Any, arch: str, ptr: int):
        from java.math import BigInteger

        self.emu, self.arch, self.ptr = emu, arch, ptr
        self.BI = BigInteger
        self.space = prog.getAddressFactory().getDefaultAddressSpace()
        self.little = not prog.getLanguage().isBigEndian()
        self.globals: Globals | None = None

    def A(self, x: int) -> Any:
        return self.space.getAddress(x & ((1 << (8 * self.ptr)) - 1))

    def reg(self, name: str) -> int:
        return int(str(self.emu.readRegister(name)))

    def set_reg(self, name: str, v: int) -> None:
        self.emu.writeRegister(name, self.BI(str(v & ((1 << 64) - 1))))

    def sp(self) -> int:
        return self.reg(self.emu.getStackPointerRegister().getName())

    def set_sp(self, v: int) -> None:
        self.set_reg(self.emu.getStackPointerRegister().getName(), v)

    def pc(self) -> int:
        return int(self.emu.getExecutionAddress().getOffset())

    def set_pc(self, v: int) -> None:
        self.set_reg(self.emu.getPCRegister().getName(), v)

    def read(self, addr: int, n: int) -> bytes:
        if n <= 0:
            return b""
        return bytes(b & 0xFF for b in self.emu.readMemory(self.A(addr), int(n)))

    def write(self, addr: int, data: bytes) -> None:
        if data:
            self.emu.writeMemory(self.A(addr), data)

    def word(self, addr: int) -> int:
        return int.from_bytes(self.read(addr, self.ptr), "little" if self.little else "big")

    def put_word(self, addr: int, v: int) -> None:
        self.write(addr, (v & ((1 << (8 * self.ptr)) - 1)).to_bytes(self.ptr, "little" if self.little else "big"))

    def cstr(self, addr: int, limit: int = 4096) -> bytes:
        if self.globals is not None:
            self.globals.string(addr)
        out = bytearray()
        while len(out) < limit:
            chunk = self.read(addr + len(out), min(256, limit - len(out)))
            i = chunk.find(b"\0")
            if i >= 0:
                return bytes(out + chunk[:i])
            out += chunk
        return bytes(out)

    def arg(self, i: int) -> int:
        if self.arch == "x86_32":
            return self.word(self.sp() + self.ptr * (i + 1))
        regs = ARG_REGS[self.arch]
        if i < len(regs):
            return self.reg(regs[i])
        return self.word(self.sp() + self.ptr * (i - len(regs) + (1 if self.arch == "x86_64" else 0)))

    def ret(self, value: int) -> None:
        """Set the return value and leave the stubbed function like a real return."""
        self.set_reg(RET_REG.get(self.arch, "r0"), value)
        if self.arch in ("x86_64", "x86_32"):
            sp = self.sp()
            self.set_pc(self.word(sp))
            self.set_sp(sp + self.ptr)
        else:
            self.set_pc(self.reg(LINK_REG[self.arch]) & ~1)


class Globals:
    """Globals the emulation reads while they are still empty although the program gives them a value at run time.

    With `fill` they get a made-up value at that moment. Written ones, constants and globals nobody sets are left alone.
    """

    def __init__(self, prog: Any, m: GMachine, env: S.Env, text_addr: int, fill: tuple[bool, bool] | None):
        self.prog, self.m, self.env, self.text, self.fill = prog, m, env, text_addr, fill
        self.mem, self.refs = prog.getMemory(), prog.getReferenceManager()
        self.unset: dict[int, None] = {}
        self.written: set[int] = set()
        self.at: dict[int, tuple[list[tuple[int, int]], list[int]]] = {}  # pc -> (reads with size, writes)
        self.settable: dict[int, bool] = {}

    def _set_at_run_time(self, addr: int) -> bool:
        if addr not in self.settable:
            a = self.m.A(addr)
            b = self.mem.getBlock(a)
            ok = b is not None and b.isWrite() and not b.isExecute()
            if ok:  # someone writes it or takes its address (to have it written)
                kinds = [r.getReferenceType() for r in self.refs.getReferencesTo(a)]
                ok = any(k.isWrite() or (k.isData() and not k.isRead()) for k in kinds)
            self.settable[addr] = bool(ok)
        return self.settable[addr]

    def _empty(self, addr: int, size: int) -> bool:
        return (self._set_at_run_time(addr) and addr not in self.written and not any(self.m.read(addr, size))
                and not any(a <= addr < a + n for a, n, _ in self.env.writes))

    def _found(self, addr: int) -> None:
        self.unset[addr] = None
        self.env.shaky = True

    def step(self, pc: int, ins: Any) -> None:
        """Before the instruction at `pc` runs."""
        if pc not in self.at:
            reads, writes = [], []
            for r in ins.getReferencesFrom() if ins is not None else ():
                k = r.getReferenceType()
                if r.isMemoryReference() and (k.isRead() or k.isWrite()):
                    to = int(r.getToAddress().getOffset())
                    if k.isRead():
                        reads.append((to, self._size(ins, to)))
                    if k.isWrite():
                        writes.append(to)
            self.at[pc] = (reads, writes)
        reads, writes = self.at[pc]
        for addr, size in reads:
            if self._empty(addr, size):
                self._found(addr)
                if self.fill and size == self.m.ptr and self.fill[0]:
                    self.m.put_word(addr, self.text)
                elif self.fill and self.fill[1] and (size < self.m.ptr or self.m.ptr == 4):
                    self.m.write(addr, (1).to_bytes(size, "little" if self.m.little else "big"))
        self.written.update(writes)

    def _size(self, ins: Any, to: int) -> int:
        direct, loads = [], []
        for op in ins.getPcode():
            direct += [int(v.getSize()) for v in op.getInputs() if v.isAddress() and int(v.getOffset()) == to]
            if op.getMnemonic() == "LOAD":
                loads.append(int(op.getOutput().getSize()))
        return min(max(direct or loads or [self.m.ptr]), self.m.ptr)

    def string(self, addr: int) -> None:
        """A stub is about to read a C string at `addr`."""
        if self._empty(addr, 1):
            self._found(addr)
            if self.fill and self.fill[0]:
                after = self.prog.getSymbolTable().getPrimarySymbolIterator(self.m.A(addr + 1), True)
                room = int(after.next().getAddress().getOffset()) - addr if after.hasNext() else 0
                text = FILL_TEXT[: max(0, room - 1)]
                if all(self.mem.contains(self.m.A(addr + i)) for i in (0, len(text))):
                    self.m.write(addr, text)

    def names(self) -> list[str]:
        out = []
        for addr in self.unset:
            s = self.prog.getSymbolTable().getPrimarySymbol(self.m.A(addr))
            out.append(str(s.getName()) if s is not None else f"0x{addr:x}")
        return out


def _saved_regs(prog: Any, arch: str, f: Any, ptr: int) -> int:
    """How many bytes right below the stack pointer at entry hold registers the prologue saved. 0 when not certain."""
    n = 0
    for i, ins in enumerate(prog.getListing().getInstructions(f.getBody(), True)):
        text, name = str(ins), str(ins.getMnemonicString()).upper()
        if arch == "ARM":  # one instruction saves them all, higher registers at higher addresses
            if name.startswith(("PUSH", "STMDB")) and "sp" in text.lower():
                regs = re.findall(r"\b(r\d+|lr|fp|ip)\b", text[text.index("{"):]) if "{" in text else []
                n = ptr * sum(r not in ("r0", "r1", "r2", "r3") for r in regs)
            return n
        if arch not in CALLEE_SAVED or i > 30 or not ins.getFlowType().isFallthrough():
            return n
        if name == "PUSH":
            if text.split()[-1].upper() not in CALLEE_SAVED[arch]:
                return n  # room for a local variable, or an argument
            n += ptr
        elif any(str(r).upper() in ("RSP", "ESP", "SP") for r in ins.getResultObjects()):
            return n
    return n


def _common(a: bytes, b: bytes, k: int) -> bool:
    """Does `a` contain any k-byte run of `b`?"""
    if len(b) < k or len(a) < k:
        return False
    runs = {b[i:i + k] for i in range(len(b) - k + 1)}
    return any(a[i:i + k] in runs for i in range(len(a) - k + 1))


def _pc_from_input(npc: int, raw: bytes, data: bytes) -> bool:
    """Is this PC made of input bytes? The leading zero bytes every small address has are no evidence: 4 bytes in a row
    must come from its significant part, or the whole word must be in the input."""
    if npc == 0:
        return False
    if raw in data:
        return True
    n = (npc.bit_length() + 7) // 8
    sig = raw[:n] if raw == npc.to_bytes(len(raw), "little") else raw[-n:]
    return _common(sig, data, 4)


def _slot_from_input(now: bytes, at_entry: bytes, ret_to: bytes, data: bytes) -> bool:
    """Does the return slot hold input bytes? Not while it holds what it had on entry or the real return address (which
    some processors store there only in the prologue): their zero bytes also occur in most inputs."""
    return now not in (at_entry, ret_to) and _common(now, data, min(4, len(now)))


def _stub_table(P: Programs, prog: Any) -> dict[int, str]:
    out = {}
    for f in prog.getFunctionManager().getFunctions(True):
        if f.isThunk() or f.isExternal():
            _, sym, _ = _resolve_external(P, f)
            out[int(f.getEntryPoint().getOffset())] = str(sym)
    for f in prog.getFunctionManager().getExternalFunctions():
        out[int(f.getEntryPoint().getOffset())] = str(f.getName())
    return out


def _does_more(alt: dict[str, Any], base: dict[str, Any]) -> str | None:
    """What the defect site does in `alt` that it did not do in `base`."""
    if alt["triggered"]:
        return "the hypothesis triggers"
    if alt["hits"] > base["hits"]:
        return "the defect site is reached" if not base["hits"] else "the defect site runs more often"
    if alt["most"] > base["most"]:
        return "the defect site writes more"
    return None


def emulate(P: Programs, fn: str, init: dict[str, Any], max_steps: int = 200000, timeout_s: float = 60,
            max_unstubbed: int = 8) -> dict[str, Any]:
    res = _emulate(P, fn, init, max_steps, timeout_s, max_unstubbed, None)
    base = res.pop("_site", None)
    if res["result"] != "no_trigger" or not res["unset_globals"]:
        return res
    for fill in _FILLS:
        alt = _emulate(P, fn, init, max_steps, timeout_s / 3, max_unstubbed, fill)
        more = _does_more(alt["_site"], base)
        if more:
            names = ", ".join(dict.fromkeys([*res["unset_globals"], *alt["unset_globals"]]))
            return {**res, "result": "not_emulatable",
                    "why": f"no trigger, but the program sets these globals at run time and they are empty here: "
                           f"{names[:300]}. With made-up values in them {more}"}
    return res


def _emulate(P: Programs, fn: str, init: dict[str, Any], max_steps: int, timeout_s: float, max_unstubbed: int,
             fill: tuple[bool, bool] | None) -> dict[str, Any]:
    from ghidra.app.emulator import EmulatorHelper
    from ghidra.util.task import TaskMonitor

    pid, prog, f = P.function(fn)
    arch, ptr = _arch(prog)
    if arch not in RET_REG:
        return {"result": "not_emulatable", "why": f"processor {arch} not supported", "observed": []}
    watch = None
    if init.get("watch_fn"):
        wpid, _, wf = P.function(init["watch_fn"])
        if wpid != pid:
            return {"result": "not_emulatable", "observed": [],
                    "why": f"defect in {wpid} but entry in {pid}: cross-binary emulation is not supported"}
        watch = wf
    data = bytes.fromhex(init["input_hex"])
    _, syms = _high_symbols(P, pid, f)
    params = {s["name"]: s for s in syms if s["is_param"]}

    top = int(prog.getMaxAddress().getOffset())
    base = ((top >> 24) + 1) << 24
    if ptr == 4 and base + 0x2000000 >= 1 << 32:
        raise OpError("no room for the emulation regions in a 32-bit address space")
    input_addr, heap, sp0 = base, base + 0x200000, base + 0x1F00000
    env = S.Env(data, input_addr, heap)

    emu = EmulatorHelper(prog)
    try:
        m = GMachine(emu, prog, arch, ptr)
        m.write(input_addr, data + b"\0")
        text_addr, tls = base + 0x180000, base + 0x190000  # between the input and the heap
        m.write(text_addr, FILL_TEXT + b"\0")
        canary, master = CANARY[:ptr], None
        if arch in TLS_CANARY and prog.getRegister(TLS_CANARY[arch][0]) is not None:
            m.set_reg(TLS_CANARY[arch][0], tls)
            master = tls + TLS_CANARY[arch][1]
            m.write(master, canary)
        m.set_sp(sp0)
        for spec in init.get("args", []):
            p = params.get(spec["param"])
            if p is None:
                return {"result": "not_emulatable", "observed": [],
                        "why": f"{spec['param']} is not a parameter of {fn} (have {sorted(params)})"}
            val = input_addr + int(spec["ptr_offset"]) if "ptr_offset" in spec else int(spec["value"])
            reg = p["storage"].split(":")[0]
            if reg.startswith("Stack["):
                off = int(reg[6:-1], 16)
                m.put_word(sp0 + off, val)
            else:
                m.set_reg(reg, val)
        if arch in ("x86_64", "x86_32"):
            m.put_word(sp0, SENTINEL)
        else:
            m.set_reg(LINK_REG[arch], SENTINEL)
        m.set_pc(int(f.getEntryPoint().getOffset()))

        stubs = _stub_table(P, prog)
        watch_entry = int(watch.getEntryPoint().getOffset()) if watch is not None else None
        ret_off, ret_how = _ret_addr_offset(prog, watch) if watch is not None else (None, "no watch")
        slot: int | None = None  # set while the watched function runs
        last_slot: int | None = None
        slot_entry, ret_to, sp_entry = b"", 0, 0
        site = fall = None
        if init.get("site"):
            _, _, site_a = P.parse(init["site"])
            site = int(site_a.getOffset())
            ins = prog.getListing().getInstructionAt(site_a)
            if ins is not None and ins.getFallThrough() is not None:
                fall = int(ins.getFallThrough().getOffset())
        saved = _saved_regs(prog, arch, watch, ptr) if watch is not None else 0
        calls_in_watch = {int(i.getAddress().getOffset()) for i in prog.getListing().getInstructions(watch.getBody(), True)
                          if i.getFlowType().isCall()} if watch is not None else set()
        guard: int | None = None  # where the watched function keeps its canary
        stale: set[int] | None = None  # canaries of functions that ran before, still lying on the stack
        listing = prog.getListing()
        glob = m.globals = Globals(prog, m, env, text_addr, fill)
        text_at = base + 0x1A0000
        for g in init.get("globals", []):  # values the hypothesis gives to the program's own memory
            _, _, ga = P.parse(g["addr"])
            at = int(ga.getOffset())
            if "text" in g:
                raw = g["text"].encode("utf-8") + b"\0"
                if text_at + len(raw) > base + 0x200000:
                    return {"result": "not_emulatable", "observed": [], "why": "emu_globals: too much text"}
                m.write(text_at, raw)
                m.put_word(at, text_at)
                text_at += len(raw) + 16
            elif "ptr_offset" in g:
                m.put_word(at, input_addr + int(g["ptr_offset"]))
            else:
                n = int(g.get("size") or ptr)
                m.write(at, (int(g["value"]) & ((1 << 8 * n) - 1)).to_bytes(n, "little" if m.little else "big"))
            glob.written.add(at)
        site_hits = most = 0
        doubt: dict[str, Any] | None = None
        in_site = False
        guessed: dict[str, int] | None = None  # unstubbed calls before the site was (last) reached
        wild: dict[str, Any] | None = None
        mem = prog.getMemory()
        observed: list[dict[str, Any]] = []
        hits: list[str] = []
        recent: list[int] = []
        steps = 0
        stop: dict[str, Any] = {"reason": "max_steps"}
        deadline = time.monotonic() + timeout_s
        mon = TaskMonitor.DUMMY

        def canaries() -> set[int]:
            lo = max(m.sp(), slot - 0x10000)
            lo -= (lo - slot) % ptr
            raw = m.read(lo, slot - lo)
            return {lo + i for i in range(0, len(raw), ptr) if raw[i:i + ptr] == canary}

        def left_object(addr: int, n: int, who: str) -> None:
            nonlocal doubt
            if slot is not None and saved and addr < sp_entry - saved < addr + n:
                trig("saved_reg_overwrite", by=who, size=n)
            elif guard is not None and addr < guard < addr + n:
                trig("canary_overwrite", by=who, size=n)
            else:
                for b, size in env.blocks.items():
                    if size and b <= addr < b + size < addr + n:
                        hit = {"by": who, "size": n, "room": b + size - addr}
                        if b in env.unsure:
                            doubt = doubt or hit
                        else:
                            trig("heap_overflow", **hit)
                        break

        def trig(kind: str, **kw: Any) -> None:
            observed.append({"trigger": kind, **kw})

        while steps < max_steps:
            if time.monotonic() > deadline:
                stop = {"reason": "timeout"}
                break
            pc = m.pc()
            if pc == SENTINEL:
                stop = {"reason": "returned"}
                break
            if slot is not None and pc == ret_to & ~1 and m.sp() >= sp_entry + (ptr if arch in STACK_RET else 0):
                slot = guard = stale = None
            if watch_entry is not None and pc == watch_entry and slot is None and ret_off is not None:
                sp_entry = m.sp()
                slot = last_slot = sp_entry + ret_off
                slot_entry = m.read(slot, ptr)
                ret_to = m.word(sp_entry) if arch in STACK_RET else m.reg(LINK_REG[arch])
                if master is not None and slot > sp_entry - ptr:
                    low = m.read(slot - 0x10000, 0x10000)
                    stale = {slot - 0x10000 + i for i in range(0, len(low), ptr) if low[i:i + ptr] == canary}
            if stale is not None and guard is None and (pc in calls_in_watch or pc == site):
                guard = max(canaries() - stale, default=None)  # the prologue stored it before the first call
                stale = None
            if pc == site:
                in_site = True
                site_hits += 1
                guessed = dict(env.unstubbed)
            elif pc == fall:
                in_site = False
            if pc in stubs:
                name = stubs[pc]
                hits.append(name)
                before = len(env.writes)
                if name == "__stack_chk_fail" and master is not None and m.read(master, ptr) == canary:
                    trig("stack_chk_fail", by="code")
                    stop = {"reason": "trigger", "by": name}
                    break
                if S.ends_program(m, name):
                    stop = {"reason": "exit", "by": name}
                    break
                stub = S.STUBS.get(name)
                if stub is not None:
                    rv = stub(m, env)
                elif name in S.BENIGN:
                    rv = 0
                else:
                    env.unstubbed[name] = env.unstubbed.get(name, 0) + 1
                    rv = 0
                if env.abort is not None:
                    if in_site:
                        trig("fortify_abort", **env.abort)
                    stop = {"reason": "trigger" if in_site else "exit", "by": env.abort["by"]}
                    break
                if slot is not None:
                    for addr, n, who in env.writes[before:]:
                        if addr < slot + ptr and slot < addr + n:
                            trig("ret_slot_overwrite", by=who, slot=f"0x{slot:x}", value=m.read(slot, ptr).hex())
                if not any(o["trigger"] != "fmt_from_input" for o in observed):
                    for addr, n, who in env.writes[before:]:
                        left_object(addr, n, who)
                if in_site and name not in BOUNDED:
                    most = max([most, *(n for _, n, _ in env.writes[before:])])
                if in_site and wild is None:
                    wild = next(({"by": who, "addr": f"0x{addr:x}", "size": n} for addr, n, who in env.writes[before:]
                                 if n and not base <= addr < sp0 + STACK_ABOVE and not mem.contains(m.A(addr))), None)
                if name in S.OBSERVERS and env.calls and env.calls[-1]["stub"] == name:
                    arg = env.calls[-1]["arg"].encode("latin1")
                    if _common(arg, data, min(4, len(data))):
                        trig("cmd_input", stub=name, arg=env.calls[-1]["arg"][:200])
                last = env.calls[-1] if env.calls else {}
                if last.get("stub") == name and name in S.FMT_OBSERVERS:
                    fmt_ptr = last.get("fmt_ptr", last.get("arg_ptr", 0))
                    if input_addr <= fmt_ptr < input_addr + len(data):
                        trig("fmt_from_input", stub=name)
                m.ret(rv)
                steps += 1
                if any(o["trigger"] != "fmt_from_input" for o in observed):
                    stop = {"reason": "trigger"}
                    break
                continue
            glob.step(pc, listing.getInstructionAt(m.A(pc)) if pc not in glob.at else None)
            ok = emu.step(mon)
            steps += 1
            recent.append(pc)
            if len(recent) > 64:
                recent.pop(0)
            if not ok:
                npc = m.pc()
                raw = npc.to_bytes(ptr, "little" if m.little else "big")
                if _pc_from_input(npc, raw, data):
                    trig("pc_from_input", pc=f"0x{npc:x}")
                stop = {"reason": "error", "error": str(emu.getLastError())[:200], "pc": f"0x{npc:x}"}
                break
        if slot is not None and not any(o["trigger"] == "ret_slot_overwrite" for o in observed):
            real_ret = ret_to.to_bytes(ptr, "little" if m.little else "big")
            if _slot_from_input(m.read(slot, ptr), slot_entry, real_ret, data):
                trig("ret_slot_overwrite", by="code", slot=f"0x{slot:x}", value=m.read(slot, ptr).hex())
        if guard is not None and not observed and m.read(guard, ptr) != canary:
            trig("canary_overwrite", by="code")
        stop.setdefault("pc", f"0x{m.pc():x}")
        stop["steps"] = steps
        branches = []
        for pc in recent:
            ins = listing.getInstructionAt(m.A(pc))
            if ins is not None and ins.getFlowType().isConditional():
                branches.append(P.fid(pid, m.A(pc)))
        unstubbed = sum(env.unstubbed.values())
        why = None
        if observed:
            result = "local_trigger"
        elif unstubbed > max_unstubbed or (unstubbed and stop["reason"] == "exit"):
            # a program that gave up after a call we answered with a made-up 0 says nothing about the hypothesis
            result = "not_emulatable"
        elif wild is not None:
            result = "not_emulatable"
            why = (f"the defect site wrote {wild['size']} bytes to {wild['addr']}, which is no memory of the program: its "
                   "destination comes from a pointer the initial state does not set")
        elif doubt is not None:
            result = "not_emulatable"
            why = (f"{doubt['by']} wrote {doubt['size']} bytes where the heap block had room for {doubt['room']}, but the "
                   "block's size may come from a value that is missing here")
        elif guessed or (guessed is None and unstubbed):
            result = "not_emulatable"
            names = ", ".join(sorted(guessed or env.unstubbed))
            why = f"no trigger, but {names} ran without a stub before the defect site: their results were made up"
        else:
            result = "no_trigger"
        return {"result": result, "observed": observed, "stop": stop, "stubs_hit": hits[:100],
                "unstubbed": env.unstubbed, "last_branches": branches[-10:],
                **({"why": why} if why else {}),
                "watch": {"fn": init.get("watch_fn"), "ret_off": ret_off, "how": ret_how,
                          "slot": f"0x{last_slot:x}" if last_slot is not None else None},
                "input_len": len(data), "calls": env.calls[:30], "unset_globals": glob.names()[:20],
                "_site": {"triggered": bool(observed), "hits": site_hits, "most": most}}
    finally:
        emu.dispose()
