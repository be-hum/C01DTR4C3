"""Create the functions auto-analysis left out (SPEC 9.2). Part of the one-time ingest write path, never an op.

In stripped programs a function that is only reached through a pointer is often disassembled but not made a function:
in nginx 45% of the code belonged to none, so no later node could see it. Start addresses come from three places the
compiler wrote: the sorted table in .eh_frame_hdr, code pointers in data, and addresses taken by code.

Such a function also misses the switch analysis, which ran before it existed: it ends at the first jump table, and the
cases belong to no function (uftpd 2.10 lost 1802 of the 2309 bytes of its TFTP handler). So that analysis runs again.
"""
from __future__ import annotations

import struct
from typing import Any

import jpype

VERSION = 2  # raise when the rules change: ingest then runs this again on an already analyzed project
ROUNDS = 3   # new functions can reveal more address-taken code


def eh_frame_starts(raw: bytes, base: int, order: str) -> list[int]:
    """Function starts from .eh_frame_hdr (binary search table, the usual 1b 03 3b encoding). Other encodings: []."""
    if len(raw) < 12 or raw[0] != 1 or raw[1:4] != b"\x1b\x03\x3b":
        return []
    e = "<" if order == "little" else ">"
    n = struct.unpack_from(e + "I", raw, 8)[0]
    n = min(n, (len(raw) - 12) // 8)
    return [base + struct.unpack_from(e + "i", raw, 12 + 8 * i)[0] for i in range(n)]


def _bytes(mem: Any, blk: Any) -> bytes:
    buf = jpype.JArray(jpype.JByte)(int(blk.getSize()))
    mem.getBytes(blk.getStart(), buf)
    return bytes(b & 0xFF for b in buf)


def _candidates(prog: Any) -> dict[int, bool]:
    """address -> True when the start is certain (.eh_frame_hdr), False when it is only pointed at."""
    from vh.ghidra.ops import _data_pointers

    mem, rm = prog.getMemory(), prog.getReferenceManager()
    found = {v: False for v in _data_pointers(prog).values()}
    for a in rm.getReferenceDestinationIterator(prog.getMinAddress(), True):
        if not a.isMemoryAddress():
            break
        if any(r.getReferenceType().isData() and r.getFromAddress().isMemoryAddress() for r in rm.getReferencesTo(a)):
            found.setdefault(int(a.getOffset()), False)
    hdr = mem.getBlock(".eh_frame_hdr")
    if hdr is not None and hdr.isInitialized():
        order = "big" if mem.isBigEndian() else "little"
        found.update({a: True for a in eh_frame_starts(_bytes(mem, hdr), int(hdr.getStart().getOffset()), order)})
    return found


def open_switches(prog: Any) -> dict[Any, Any]:
    """Jump address -> function, for computed jumps without a known target: a jump table that was not followed, or a
    tail call through a pointer."""
    out = {}
    for f in prog.getFunctionManager().getFunctions(True):
        if f.isThunk() or f.isExternal():
            continue
        for ins in prog.getListing().getInstructions(f.getBody(), True):
            t = ins.getFlowType()
            if t.isJump() and t.isComputed() and not any(r.getReferenceType().isJump() for r in ins.getReferencesFrom()):
                out[ins.getAddress()] = f
    return out


def _follow_switches(prog: Any, monitor: Any) -> int:
    """Returns how many jump tables Ghidra's switch analysis could follow after all; their functions grow by the cases."""
    from ghidra.app.plugin.core.analysis import (
        AutoAnalysisManager,
        DecompilerSwitchAnalyzer,
    )
    from ghidra.app.util.importer import MessageLog
    from ghidra.program.model.address import AddressSet

    before = open_switches(prog)
    if not before:
        return 0
    todo = AddressSet()
    for f in before.values():
        todo.add(f.getBody())
    tx = prog.startTransaction("vh ingest: jump tables")
    try:
        DecompilerSwitchAnalyzer().added(prog, todo, monitor, MessageLog())
        AutoAnalysisManager.getAnalysisManager(prog).startAnalysis(monitor)
    finally:
        prog.endTransaction(tx, True)
    after = open_switches(prog)
    return sum(a not in after for a in before)


def recover(prog: Any, monitor: Any) -> int:
    """Returns how many functions were added. Never splits or moves an existing function; one that ended at a jump
    table grows by the code behind it."""
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager

    fm, mem, listing = prog.getFunctionManager(), prog.getMemory(), prog.getListing()
    space = prog.getAddressFactory().getDefaultAddressSpace()
    thumb = str(prog.getLanguage().getProcessor()).upper() == "ARM"
    added = 0
    for _ in range(ROUNDS):
        new = 0
        tx = prog.startTransaction("vh ingest: missing functions")
        try:
            for off, certain in sorted(_candidates(prog).items()):
                a = space.getAddress(off & ~1 if thumb else off)
                blk = mem.getBlock(a)
                if blk is None or not blk.isExecute() or not blk.isInitialized() or \
                        str(blk.getName()).startswith((".plt", ".init", ".fini", "EXTERNAL")):
                    continue
                if fm.getFunctionContaining(a) is not None:
                    continue
                if listing.getInstructionAt(a) is None:
                    # a pointer into undisassembled bytes may be a jump table or data; only the compiler's own list is
                    # trusted to start disassembly
                    if not certain or not DisassembleCommand(a, None, True).applyTo(prog, monitor) \
                            or listing.getInstructionAt(a) is None:
                        continue
                elif not certain and any(r.getReferenceType().isJump() for r in
                                         prog.getReferenceManager().getReferencesTo(a)):
                    continue  # a switch case or loop head, not a function
                if CreateFunctionCmd(a).applyTo(prog, monitor):
                    new += 1
        finally:
            prog.endTransaction(tx, True)
        if not new and not _follow_switches(prog, monitor):
            break
        added += new
        tx = prog.startTransaction("vh ingest: analyze new functions")
        try:
            AutoAnalysisManager.getAnalysisManager(prog).startAnalysis(monitor)
        finally:
            prog.endTransaction(tx, True)
        _follow_switches(prog, monitor)
    return added
