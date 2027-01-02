"""Calls that handle their data the way calls behind published vulnerabilities did (nodes/views.py, `shapes`). Runs inside
the Ghidra service.

The name of a library call only says what is done: copy, allocate, send, free. What makes it a place is where the
deciding value comes from:
- `other_length`: a copy whose length and whose destination's size come from different numbers. A comparison somewhere
  before the call does not count against it: the overflows of pppd (CVE-2020-8597) and curl (CVE-2023-38545) have one,
  a wrong one. `checked` only says whether there is any
- `size_math`: the size of an allocation is a product or a sum of computed values, which can wrap (CVE-2002-0639)
- `send_length`: how many bytes leave is read from somewhere else than from what filled the buffer (CVE-2014-0160)
- `free_kept`: a pointer that outlives the function is freed and stays where it was (the shape of most double frees)
- `built_format`: a text made at run time is the format of a function that only passes it on to printf (CVE-2016-7406)
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

SAME = ("COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE")
MATH = ("INT_ADD", "INT_SUB", "INT_MULT", "INT_LEFT", "PTRADD", "PTRSUB", "INT_AND", "INT_RIGHT", "INT_2COMP", "INT_OR", "PIECE")
MERGE = ("MULTIEQUAL", "INDIRECT")
COPY = {"memcpy": 2, "memmove": 2, "strncpy": 2, "strncat": 2, "mempcpy": 2}  # name -> position of the length
ALLOC = {"malloc": 0, "realloc": 1, "alloca": 0}
SEND = {"send": 2, "sendto": 2, "write": 2, "SSL_write": 2, "BIO_write": 2, "gnutls_record_send": 2}
FREE = {"free": 0}
# names without `_chk`; the position is that of the plain function, FORTIFY shifts it (`format_at`)
FORMAT = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "syslog": 1, "vsyslog": 1, "sprintf": 1, "vsprintf": 1, "dprintf": 1,
          "vdprintf": 1, "snprintf": 2, "vsnprintf": 2, "asprintf": 1, "vasprintf": 1}
NAMES = frozenset({*COPY, *ALLOC, *SEND, *FREE})
LENGTHS = ("strlen", "strnlen")


def format_at(raw: str, plain: str) -> int:
    """Position of the format in the call as it is: __snprintf_chk(dst, n, flag, size, fmt), __sprintf_chk(dst, flag, size, fmt)."""
    shift = 2 if plain in ("sprintf", "vsprintf", "snprintf", "vsnprintf") else 1
    return FORMAT[plain] + (shift if raw.endswith("_chk") else 0)


def _uid(v: Any) -> int:
    return int(v.getUniqueId())


def _def(v: Any, through: Iterable[str] = SAME) -> tuple[Any, Any]:
    """The value behind copies and casts, and the op that makes it."""
    while (d := v.getDef()) is not None and str(d.getMnemonic()) in through:
        v = d.getInput(0)
    return v, d


def _numbers(vn: Any, name_of: Callable[[Any], str], limit: int = 200) -> tuple[set[Any], list[Any]]:
    """What `vn` is calculated from: value ids, memory places it is loaded from and measured strings; and the ends."""
    ids: set[Any] = set()
    ends: list[Any] = []
    work = [vn]
    while work and len(ids) < limit:
        v = work.pop()
        if v.isConstant() or _uid(v) in ids:
            continue
        ids.add(_uid(v))
        d = v.getDef()
        m = str(d.getMnemonic()) if d is not None else ""
        if m in SAME or m in MATH or m in MERGE:
            work += [d.getInput(i) for i in range(1 if m == "INDIRECT" else d.getNumInputs())]
            continue
        ends.append(v)
        if m == "LOAD":
            ids.add(("at", *_address(d.getInput(1))))
        elif m == "CALL" and name_of(d) in LENGTHS and d.getNumInputs() > 1:
            ids.add(("length", _uid(_def(d.getInput(1))[0])))
    return ids, ends


def _address(ptr: Any) -> tuple[int, int]:
    """(base value, offset) of an address."""
    ptr, d = _def(ptr)
    if ptr.isConstant():
        return 0, int(ptr.getOffset())
    if d is not None and str(d.getMnemonic()) in ("PTRSUB", "INT_ADD", "PTRADD") and d.getInput(1).isConstant():
        step = int(d.getInput(2).getOffset()) if str(d.getMnemonic()) == "PTRADD" else 1
        return _uid(_def(d.getInput(0))[0]), int(d.getInput(1).getOffset()) * step
    return _uid(ptr), 0


def _same_number(dst: Any, length: Any, name_of: Callable[[Any], str]) -> bool:
    """Was the destination made in this function by a call that got the number the length comes from?"""
    mine, _ = _numbers(length, name_of)
    work, seen = [dst], set()
    while work and len(seen) < 60:
        v = work.pop()
        if v.isConstant() or _uid(v) in seen:
            continue
        seen.add(_uid(v))
        d = v.getDef()
        m = str(d.getMnemonic()) if d is not None else ""
        if m == "CALL":
            return any(_numbers(d.getInput(i), name_of)[0] & mine for i in range(1, d.getNumInputs()))
        if m in MERGE:
            work += [d.getInput(i) for i in range(1 if m == "INDIRECT" else d.getNumInputs())]
        elif m in (*SAME, "PTRADD", "INT_ADD", "PTRSUB", "INT_SUB"):
            work.append(d.getInput(0))
    return False


def _kept(vn: Any, depth: int = 8) -> tuple[Any, ...] | None:
    """Where a pointer is kept beyond the function: ("global", address) or ("at", base, offset)."""
    v, d = _def(vn)
    if v.isPersistent():
        return "global", str(v.getAddress())
    m = str(d.getMnemonic()) if d is not None else ""
    if m in MERGE and depth:
        return _kept(d.getInput(0), depth - 1)
    return ("at", *_address(d.getInput(1))) if m == "LOAD" else None


def _after(call: Any) -> tuple[set[int], int]:
    """Blocks that can run after the call."""
    out: set[int] = set()
    work = [call.getParent()]
    while work:
        b = work.pop()
        for k in range(b.getOutSize()):
            n = b.getOut(k)
            if int(n.getIndex()) not in out:
                out.add(int(n.getIndex()))
                work.append(n)
    return out, int(call.getParent().getIndex())


def _cleared(high: Any, call: Any, place: tuple[Any, ...], frees: list[Any]) -> bool:
    """Is the place written after the call, or the object that holds the pointer freed as well?"""
    if place[0] == "at" and any(_uid(_def(f.getInput(1))[0]) == place[1] for f in frees if f is not call):
        return True
    after, here = _after(call)
    order = int(call.getSeqnum().getOrder())
    for block in high.getBasicBlocks():
        i = int(block.getIndex())
        if i not in after and i != here:
            continue
        for op in block.getIterator():
            if i == here and i not in after and int(op.getSeqnum().getOrder()) <= order:
                continue
            m, out = str(op.getMnemonic()), op.getOutput()
            if m == "STORE" and place == ("at", *_address(op.getInput(1))):
                return True
            if place[0] == "global" and out is not None and m not in MERGE and out.isPersistent() and str(out.getAddress()) == place[1] \
                    and not (m == "COPY" and op.getInput(0).isPersistent()):  # the decompiler's own copy of the global to itself
                return True
    return False


def _checked(call: Any, length: Any, name_of: Callable[[Any], str], branches: list[tuple], above: set[int]) -> bool:
    ids = {x for x in _numbers(length, name_of)[0] if isinstance(x, int)}
    here = int(call.getParent().getIndex())
    return any(blk != here and blk in above and ids & cids for blk, cids, _, _ in branches)


def find(high: Any, calls: dict[str, str], name_of: Callable[[Any], str], dom: dict[int, set[int]],
         branches: list[tuple]) -> list[dict[str, Any]]:
    """[{at, kind, checked?}] for one decompiled function. `calls`: address -> plain name of the calls to look at."""
    ops = [(str(op.getSeqnum().getTarget()), op) for op in high.getPcodeOps() if str(op.getMnemonic()) == "CALL"]
    ops = [(at, op, calls[at]) for at, op in ops if at in calls and op.getNumInputs() > 1]
    frees = [op for _, op, name in ops if name in FREE]
    out = []
    for at, op, name in ops:
        pos = {**COPY, **ALLOC, **SEND, **FREE}[name] + 1
        if pos >= op.getNumInputs() or op.getInput(pos).isConstant():
            continue
        v = op.getInput(pos)
        if name in FREE:
            place = _kept(v)
            if place and not _cleared(high, op, place, frees):
                out.append({"at": at, "kind": "free_kept"})
            continue
        _, ends = _numbers(v, name_of)
        if not ends:
            continue
        if name in ALLOC:
            d = _def(v)[1]
            m = str(d.getMnemonic()) if d is not None else ""
            both = m == "INT_ADD" and not d.getInput(1).isConstant()
            if m in ("INT_MULT", "INT_LEFT") or both:
                out.append({"at": at, "kind": "size_math"})
            continue
        kind = "other_length" if name in COPY else "send_length"
        if name in SEND:
            made = [e.getDef() for e in ends]
            if all(d is not None and str(d.getMnemonic()) == "CALL" and name_of(d) in LENGTHS for d in made):
                continue  # a string, sent as long as it is
        elif _same_number(op.getInput(1), v, name_of):
            continue
        above = dom.get(int(op.getParent().getIndex()), set())
        out.append({"at": at, "kind": kind, "checked": _checked(op, v, name_of, branches, above)})
    return out


def own_param(high: Any, v: Any, index_of: Callable[[Any, Any], int | None]) -> int | None:
    """Index of the function's own parameter that `v` is, unchanged."""
    v, d = _def(v, (*SAME, "INDIRECT"))
    return index_of(high, v) if d is None and v.isInput() else None


def built(v: Any, literal: Callable[[Any], str | None], depth: int = 8) -> bool:
    """Is this text put together at run time? Not for a literal, a choice between literals, or a caller's own parameter."""
    if literal(v) is not None or v.isConstant():
        return False
    v, d = _def(v)
    m = str(d.getMnemonic()) if d is not None else ""
    if d is None:
        return False
    if m == "INDIRECT":
        return built(d.getInput(0), literal, depth - 1) if depth else False
    if m == "MULTIEQUAL":
        return depth > 0 and any(built(d.getInput(i), literal, depth - 1) for i in range(d.getNumInputs()))
    if m == "CALL":  # gettext and the like hand back the literal they got
        return not any(literal(d.getInput(i)) is not None for i in range(1, d.getNumInputs()))
    return m in ("LOAD", "PTRSUB", "INT_ADD", "PTRADD")
