"""Lookups reason asks for over MCP while it follows a value: assembly, call relations, uses of a structure field.

Each is a fixed read-only script with a fixed answer (SPEC 8.4). They report what is in the program and judge nothing.
Runs inside the Ghidra service (ops.run_op).
"""
from __future__ import annotations

import json
from typing import Any

from vh.ghidra.ops import OpError, Programs, op_pointers

MAX_INSTRUCTIONS = 400


def fit(items: list[Any], offset: int, max_chars: int) -> dict[str, Any]:
    """Whole items from `offset` on, as many as `max_chars` of JSON hold, and where to go on."""
    if offset < 0:
        raise OpError("offset must not be negative")
    size, end = 0, offset
    while end < len(items):
        size += len(json.dumps(items[end], ensure_ascii=False)) + 2
        if size > max_chars and end > offset:
            break
        end += 1
    return {"total": len(items), "items": items[offset:end], "next_offset": end if end < len(items) else None}


def disassemble(P: Programs, addr: str, count: int = 60, before: int = 0, max_chars: int = 1 << 30) -> dict[str, Any]:
    """`count` instructions from `addr` on (and `before` ahead of it), inside the function that contains it."""
    pid, prog, a = P.parse(addr)
    fm, listing = prog.getFunctionManager(), prog.getListing()
    f = fm.getFunctionContaining(a)
    if f is None:
        raise OpError(f"no function contains {addr}")
    body = f.getBody()
    count = max(1, min(int(count), MAX_INSTRUCTIONS))
    ahead = []
    for ins in listing.getInstructions(a, False):
        if len(ahead) >= min(int(before), MAX_INSTRUCTIONS) or not body.contains(ins.getAddress()):
            break
        if ins.getAddress() != a:
            ahead.append(ins)
    lines, after, size = [], None, 0
    for ins in [*reversed(ahead), *_until(listing.getInstructions(body.intersectRange(a, body.getMaxAddress()), True), count + 1)]:
        if len(lines) == len(ahead) + count or size > max_chars - 400:  # 400: more than one line can add
            after = P.fid(pid, ins.getAddress())
            break
        names = []
        for r in ins.getReferencesFrom():
            g = fm.getFunctionAt(r.getToAddress())
            if g is not None:
                names.append(str(g.getName()))
            elif r.getToAddress().isMemoryAddress() and not r.getReferenceType().isFlow():
                d = listing.getDefinedDataAt(r.getToAddress())
                if d is not None and d.hasStringValue():
                    names.append(json.dumps(str(d.getValue())[:80], ensure_ascii=False))
        lines.append(line := f"0x{ins.getAddress().getOffset():x}  {ins}" + (f"  ; {', '.join(dict.fromkeys(names))}" if names else ""))
        size += len(json.dumps(line, ensure_ascii=False))
    return {"fn": P.fid(pid, f.getEntryPoint()), "name": str(f.getName()), "code": "\n".join(lines), "next": after}


def _until(it: Any, n: int) -> list[Any]:
    out: list[Any] = []
    for x in it:
        out.append(x)
        if len(out) >= n:
            break
    return out


def calls(P: Programs, fn: str, direction: str) -> list[dict[str, Any]]:
    """The calls in `fn` (`callees`) or the calls of it (`callers`), one entry per call site, by site.

    `guessed`: the address of the function is taken there or in a table used there; nobody has seen the call itself.
    `indirect` among the callees: a call through a pointer whose target is unknown.
    """
    if direction not in ("callers", "callees"):
        raise OpError("direction must be 'callers' or 'callees'")
    pid, _, f = P.function(fn)
    me = P.fid(pid, f.getEntryPoint())
    mine, other = ("callee", "caller") if direction == "callers" else ("caller", "callee")
    if P.guessed is None:
        P.guessed = op_pointers(P)
    out = [{"site": e["site"], "fn": e[other], "name": _name(P, e[other]), "kind": e["kind"]}
           for e in P.callgraph_cache() if e[mine] == me]
    out += [{"site": e["site"], "fn": e[other], "name": _name(P, e[other]), "kind": "guessed", "via": e["via"]}
            for e in P.guessed if e[mine] == me]
    return sorted(out, key=lambda x: (x["site"], x["kind"], x["fn"] or ""))


def _name(P: Programs, ident: str | None) -> str | None:
    if ident is None or "!0x" not in ident:
        return ident  # an import (`memcpy@?`), or an unknown target
    return str(P.function(ident)[2].getName())


def field_uses(P: Programs, offset: int, access: str = "any", fn: str = "") -> list[dict[str, Any]]:
    """Instructions that read, write or take the address of memory at `register + offset`, by address.

    What the register points to is not known: another structure with a field at the same offset is listed too.
    The stack pointer is left out. `fn` limits the answer to one function."""
    if access not in ("any", "read", "write", "address"):
        raise OpError("access must be any, read, write or address")
    only = None
    if fn:
        pid, _, f = P.function(fn)
        only = P.fid(pid, f.getEntryPoint())
    if P.fields is None:
        P.fields = _index_fields(P)
    return [{"at": at, "fn": f, "name": name, "access": kind, "code": code} for at, f, name, kind, code in P.fields.get(int(offset), [])
            if access in ("any", *kind.split("+")) and only in (None, f)]


def _index_fields(P: Programs) -> dict[int, list[tuple[str, str, str, str, str]]]:
    """Once per project: displacement -> its uses. One pass over the instructions answers every later question."""
    from ghidra.program.model.lang import Register
    from ghidra.program.model.pcode import PcodeOp
    from ghidra.program.model.scalar import Scalar

    out: dict[int, list[tuple[str, str, str, str, str]]] = {}
    for pid, prog in P.progs.items():
        sp = prog.getCompilerSpec().getStackPointer()
        for f in prog.getFunctionManager().getFunctions(True):
            if f.isExternal() or f.isThunk():
                continue
            fid, name = P.fid(pid, f.getEntryPoint()), str(f.getName())
            for ins in prog.getListing().getInstructions(f.getBody(), True):
                for i in range(ins.getNumOperands()):
                    objs = list(ins.getOpObjects(i))
                    if len(objs) < 2:
                        continue
                    regs = [o for o in objs if isinstance(o, Register)]
                    nums = [int(o.getSignedValue()) for o in objs if isinstance(o, Scalar)]
                    if not regs or not nums or any(r.getBaseRegister() == sp.getBaseRegister() for r in regs):
                        continue
                    shown = str(ins.getDefaultOperandRepresentation(i)).lower()
                    if "*" in shown and len(nums) < 2 or any(s in shown for s in ("lsl", "lsr", "asr", "ror", "xtw")):
                        continue  # the number scales an index; there is no offset
                    ref = ins.getOperandRefType(i)
                    kinds = [k for k, yes in (("read", ref is not None and ref.isRead()), ("write", ref is not None and ref.isWrite())) if yes]
                    if not kinds:  # ARM and MIPS: the operand does not tell, the operation does
                        done = {op.getOpcode() for op in ins.getPcode()}
                        kinds = [k for k, code in (("read", PcodeOp.LOAD), ("write", PcodeOp.STORE)) if code in done]
                    out.setdefault(nums[-1], []).append((P.fid(pid, ins.getAddress()), fid, name, "+".join(kinds) or "address", str(ins)))
    return out
