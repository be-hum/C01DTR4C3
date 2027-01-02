"""Fixed Ghidra operations (SPEC 8.4). Code nodes (via RPC) and LLM nodes (via MCP) share this implementation.

Runs inside the Ghidra service process only (needs the JVM). Every op takes JSON-able args, returns JSON-able
results, never raises (run_op converts exceptions), and runs inside a rolled-back transaction on every program
with an `isChanged()` check afterwards (SPEC 8.2, docs/spike-m1.md §3).

Addresses are `<program id>!0x<hex>` (SPEC 4.1).
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

import jpype

from vh.ids import ADDR_RE

KEEP_DECOMPILED = 256  # functions


class OpError(Exception):
    """Expected failure with a user-facing message (bad address, unknown function, ...)."""


# ---- program set ---------------------------------------------------------------------------------------------------
class Programs:
    """Read-only programs of one project, keyed by program id (the project file name)."""

    def __init__(self, programs: dict[str, Any], limits: dict[str, Any]):
        self.progs = dict(sorted(programs.items()))
        self.limits = limits
        self._decomp: dict[str, Any] = {}
        self._results: OrderedDict[tuple[str, int], Any] = OrderedDict()  # the programs are read-only: results stay valid
        self._branches: dict[tuple[str, int], tuple[dict[int, set[int]], list[tuple]]] = {}  # of the functions above
        self._exports: dict[str, dict[str, Any]] | None = None
        self._cg: list[dict[str, Any]] | None = None
        self.guessed: list[dict[str, Any]] | None = None  # filled by lookups.py on first use
        self.fields: dict[int, list[tuple]] | None = None

    def callgraph_cache(self) -> list[dict[str, Any]]:
        if self._cg is None:
            self._cg = op_callgraph(self)
        return self._cg

    # identities
    def fid(self, pid: str, addr: Any) -> str:
        return f"{pid}!0x{addr.getOffset():x}"

    def parse(self, ident: str) -> tuple[str, Any, Any]:
        if not isinstance(ident, str) or not ADDR_RE.match(ident):
            raise OpError(f"bad address id {ident!r}; expected <program>!0x<hex>")
        pid, hexpart = ident.split("!", 1)
        prog = self.progs.get(pid)
        if prog is None:
            raise OpError(f"unknown program {pid!r}; have {sorted(self.progs)}")
        space = prog.getAddressFactory().getDefaultAddressSpace()
        return pid, prog, space.getAddress(int(hexpart, 16))

    def function(self, ident: str) -> tuple[str, Any, Any]:
        pid, prog, addr = self.parse(ident)
        f = prog.getFunctionManager().getFunctionContaining(addr)
        if f is None:
            raise OpError(f"no function contains {ident}")
        return pid, prog, f

    def decompiler(self, pid: str) -> Any:
        if pid not in self._decomp:
            from ghidra.app.decompiler import DecompileOptions, DecompInterface

            d = DecompInterface()
            d.setOptions(DecompileOptions())
            d.toggleSyntaxTree(True)
            d.setSimplificationStyle("decompile")
            if not d.openProgram(self.progs[pid]):
                raise OpError(f"decompiler failed to open {pid}: {d.getLastMessage()}")
            self._decomp[pid] = d
        return self._decomp[pid]

    def decompile(self, pid: str, func: Any) -> Any:
        from ghidra.util.task import TaskMonitor

        key = (pid, int(func.getEntryPoint().getOffset()))
        if key in self._results:
            self._results.move_to_end(key)
            return self._results[key]
        res = self.decompiler(pid).decompileFunction(func, int(self.limits["decompile_timeout_s"]), TaskMonitor.DUMMY)
        if not res.decompileCompleted():
            raise OpError(f"decompile failed for {self.fid(pid, func.getEntryPoint())}: {res.getErrorMessage()}")
        self._results[key] = res
        if len(self._results) > KEEP_DECOMPILED:
            self._branches.pop(self._results.popitem(last=False)[0], None)
        return res

    def branches(self, pid: str, high: Any) -> tuple[dict[int, set[int]], list[tuple]]:
        """Dominators of a decompiled function and its conditional branches: (block, values compared, address, kind)."""
        from ghidra.program.model.pcode import PcodeOp

        key = (pid, int(high.getFunction().getEntryPoint().getOffset()))
        if key not in self._branches:
            found = []
            it = high.getPcodeOps()
            while it.hasNext():
                br = it.next()
                if br.getOpcode() == PcodeOp.CBRANCH:
                    cond = br.getInput(1).getDef()
                    found.append((int(br.getParent().getIndex()), _value_slice(high, br.getInput(1))[0],
                                  self.fid(pid, br.getSeqnum().getTarget()),
                                  str(cond.getMnemonic()) if cond is not None else "?"))
            self._branches[key] = (_dominators(high), found)
        return self._branches[key]

    def exports(self) -> dict[str, dict[str, Any]]:
        """program id -> {exported function name -> Function} (for cross-binary resolution)."""
        if self._exports is None:
            self._exports = {}
            for pid, prog in self.progs.items():
                st = prog.getSymbolTable()
                names: dict[str, Any] = {}
                for f in prog.getFunctionManager().getFunctions(True):
                    if f.isThunk() or f.isExternal():
                        continue
                    sym = f.getSymbol()
                    if sym is not None and (sym.isExternalEntryPoint() or st.isExternalEntryPoint(f.getEntryPoint())):
                        names.setdefault(f.getName(), f)
                self._exports[pid] = names
        return self._exports

    def close(self) -> None:
        self._results.clear()
        self._branches.clear()
        for d in self._decomp.values():
            d.dispose()
        self._decomp.clear()


# ---- helpers -------------------------------------------------------------------------------------------------------
def _fn_bytes(prog: Any, func: Any) -> bytes:
    mem = prog.getMemory()
    out = bytearray()
    for rng in func.getBody().getAddressRanges():
        blk = mem.getBlock(rng.getMinAddress())
        if blk is None or not blk.isInitialized():
            continue  # thunks/externals in uninitialized blocks contribute no bytes
        n = int(rng.getLength())
        buf = jpype.JArray(jpype.JByte)(n)  # created lazily: needs the JVM
        mem.getBytes(rng.getMinAddress(), buf)
        out += bytes(b & 0xFF for b in buf)
    return bytes(out)


def fn_hash(prog: Any, func: Any) -> str:
    arch = str(prog.getLanguageID().getIdAsString())
    return hashlib.sha256(arch.encode() + b"\0" + _fn_bytes(prog, func)).hexdigest()


def _resolve_external(P: Programs, func: Any) -> tuple[str | None, str, str | None]:
    """For a thunk/external callee: (resolved id in another program or None, symbol name, library name)."""
    target = func.getThunkedFunction(True) if func.isThunk() else func
    if target is None or not target.isExternal():
        return None, func.getName(), None
    loc = target.getExternalLocation()
    sym = str(loc.getLabel() or target.getName())
    lib = str(loc.getLibraryName())
    lib = "?" if lib in ("<EXTERNAL>", "None", "") else lib  # ELF imports carry no providing library
    exp = P.exports()
    for pid in sorted(exp):  # same library name first, then any program exporting the symbol (sorted, deterministic)
        if pid == lib and sym in exp[pid]:
            return P.fid(pid, exp[pid][sym].getEntryPoint()), sym, lib
    for pid in sorted(exp):
        if pid != lib and sym in exp[pid] and pid != str(target.getProgram().getName()):
            return P.fid(pid, exp[pid][sym].getEntryPoint()), sym, lib
    return None, sym, lib


def _internal_functions(prog: Any):
    for f in prog.getFunctionManager().getFunctions(True):
        if not f.isExternal() and not f.isThunk():
            yield f


def _call_op_at(high: Any, site: Any) -> Any:
    from ghidra.program.model.pcode import PcodeOp

    for op in high.getPcodeOps(site):
        if op.getOpcode() in (PcodeOp.CALL, PcodeOp.CALLIND):
            return op
    return None


# ---- varnode origin classification (callsite_args, slice_back) -------------------------------------------------------
_PASS = ("COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE")


def _param_index(high: Any, vn: Any) -> int | None:
    hv = vn.getHigh()
    if hv is None:
        return None
    sym = hv.getSymbol()
    if sym is not None and sym.isParameter():
        return int(sym.getCategoryIndex())
    return None


def _is_sp(prog: Any, vn: Any) -> bool:
    sp = prog.getCompilerSpec().getStackPointer()
    return bool(vn.isRegister() and vn.getAddress().equals(sp.getAddress()))


def _signed(v: int) -> int:
    return v - (1 << 64) if v >= (1 << 63) else v


def _stack_offset(prog: Any, vn: Any) -> int | None:
    """Offset (relative to SP at entry) of a stack address expression PTRSUB/INT_ADD(SP, const)."""
    d = vn.getDef()
    if d is None or d.getMnemonic() not in ("PTRSUB", "INT_ADD", "PTRADD"):
        return None
    a, b = d.getInput(0), d.getInput(1)
    if _is_sp(prog, a) and b.isConstant():
        return _signed(int(b.getOffset()))
    return None


_EXPR = ("PIECE", "INT_OR", "INT_AND", "INT_XOR", "INT_LEFT", "INT_RIGHT", "INT_SRIGHT", "INT_ADD", "INT_SUB",
         "INT_MULT", "INT_DIV", "INT_NEGATE", "INT_2COMP", "MULTIEQUAL", "PTRADD", "PTRSUB")


def classify_varnode(P: Programs, pid: str, high: Any, vn: Any, depth: int = 6) -> dict[str, Any]:
    """One-step origin of a value: const | param | global | call_ret | stack_local | load | unknown."""
    for _ in range(depth):
        if vn.isConstant():
            return {"origin": "const", "value": f"0x{vn.getOffset():x}"}
        idx = _param_index(high, vn)
        if idx is not None and vn.isInput():
            return {"origin": "param", "param_index": idx}
        hv = vn.getHigh()
        if hv is not None and type(hv).__name__ == "HighGlobal" or vn.getAddress().isMemoryAddress() and vn.isAddress():
            return {"origin": "global", "addr": P.fid(pid, vn.getAddress())}
        if vn.isInput():
            return {"origin": "param", "param_index": idx, "storage": str(vn)}
        d = vn.getDef()
        if d is None:
            return {"origin": "unknown", "detail": str(vn)}
        m = d.getMnemonic()
        if m in _PASS:
            vn = d.getInput(0)
            continue
        if m in ("CALL", "CALLIND"):
            callee = None
            tgt = d.getInput(0)
            if m == "CALL":
                f = P.progs[pid].getFunctionManager().getFunctionAt(tgt.getAddress())
                if f is not None:
                    rid, sym, lib = _resolve_external(P, f)
                    callee = rid or (f"{sym}@{lib}" if lib else P.fid(pid, f.getEntryPoint()))
            return {"origin": "call_ret", "callee": callee, "site": P.fid(pid, d.getSeqnum().getTarget())}
        off = _stack_offset(P.progs[pid], vn)
        if off is not None:
            return {"origin": "stack_local", "offset": off}
        if m in ("PTRSUB", "INT_ADD", "PTRADD") and d.getInput(1).isConstant() and d.getInput(0).isConstant():
            return {"origin": "global", "addr": P.fid(pid, P.progs[pid].getAddressFactory()
                                                   .getDefaultAddressSpace().getAddress(d.getInput(1).getOffset()))}
        if m == "LOAD":
            return {"origin": "load", "ptr": classify_varnode(P, pid, high, d.getInput(1), depth - 1)}
        if m in _EXPR:
            ins = [d.getInput(i) for i in range(d.getNumInputs())]
            # cut before following them, not after: the work grows with every merged value at every level
            return {"origin": "expr", "op": m,
                    "from": [classify_varnode(P, pid, high, x, depth - 1) for x in [x for x in ins if not x.isConstant()][:4]],
                    "consts": [f"0x{x.getOffset():x}" for x in ins if x.isConstant()][:4]}
        return {"origin": "unknown", "detail": m}
    return {"origin": "unknown", "detail": "depth"}


def _lookup(name: str) -> Callable[..., Any]:
    """lookups.py imports this module, so it is loaded on first use."""
    def op(P: Programs, **args: Any) -> Any:
        from vh.ghidra import lookups

        return getattr(lookups, name)(P, **args)
    return op


# ---- ops -----------------------------------------------------------------------------------------------------------
def op_functions(P: Programs, program: str | None = None) -> list[dict[str, Any]]:
    out = []
    for pid, prog in P.progs.items():
        if program and pid != program:
            continue
        for f in prog.getFunctionManager().getFunctions(True):
            if f.isExternal():
                continue
            out.append({"id": P.fid(pid, f.getEntryPoint()), "name": str(f.getName()),
                        "size": int(f.getBody().getNumAddresses()), "fn_hash": fn_hash(prog, f),
                        "is_thunk": bool(f.isThunk())})
    return out


def op_callgraph(P: Programs) -> list[dict[str, Any]]:
    """Call edges from internal functions. kind: direct | cross_binary | external | indirect."""
    out = []
    for pid, prog in P.progs.items():
        rm, fm, listing = prog.getReferenceManager(), prog.getFunctionManager(), prog.getListing()
        for f in _internal_functions(prog):
            caller = P.fid(pid, f.getEntryPoint())
            for ins in listing.getInstructions(f.getBody(), True):
                if not ins.getFlowType().isCall():
                    continue
                site = P.fid(pid, ins.getAddress())
                tos = [r.getToAddress() for r in rm.getReferencesFrom(ins.getAddress()) if r.getReferenceType().isCall()]
                if not tos:
                    out.append({"caller": caller, "callee": None, "callee_name": None, "site": site, "kind": "indirect"})
                    continue
                for to in tos:
                    g = fm.getFunctionAt(to)
                    if g is None:
                        continue
                    if g.isThunk() or g.isExternal():
                        rid, sym, lib = _resolve_external(P, g)
                        if rid:
                            out.append({"caller": caller, "callee": rid, "callee_name": sym, "site": site,
                                        "kind": "cross_binary", "library": None if lib == "?" else lib})
                        elif lib is not None:
                            out.append({"caller": caller, "callee": f"{sym}@{lib}", "callee_name": sym, "site": site,
                                        "kind": "external", "library": None if lib == "?" else lib})
                        else:  # thunk to an internal function
                            tgt = g.getThunkedFunction(True)
                            out.append({"caller": caller, "callee": P.fid(pid, tgt.getEntryPoint()),
                                        "callee_name": str(tgt.getName()), "site": site, "kind": "direct"})
                    else:
                        out.append({"caller": caller, "callee": P.fid(pid, g.getEntryPoint()),
                                    "callee_name": str(g.getName()), "site": site, "kind": "direct"})
    out.sort(key=lambda e: (e["caller"], e["site"], e["callee"] or ""))
    return out


_NOT_TABLES = (".eh_frame", ".gcc_except_table", ".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors",
               ".dyn", ".sym", ".str", ".rel", ".gnu", ".hash", ".note", ".interp", ".comment", ".pdata", ".xdata",
               ".ARM.ex", ".debug", "EXTERNAL", "tdb", "Headers")


def _data_pointers(prog: Any) -> dict[int, int]:
    """Every aligned word in initialized, non-executable data that holds an address inside the program.
    Read from memory: Ghidra does not record a reference for each relocated pointer in a table."""
    mem = prog.getMemory()
    size = int(prog.getDefaultPointerSize())
    order = "big" if mem.isBigEndian() else "little"
    blocks = [b for b in mem.getBlocks() if b.getStart().isMemoryAddress() and not b.isOverlay()]
    spans = sorted((int(b.getStart().getOffset()), int(b.getEnd().getOffset())) for b in blocks
                   if not str(b.getName()).startswith("EXTERNAL"))
    starts = [a for a, _ in spans]
    out: dict[int, int] = {}
    for b in blocks:
        if not b.isInitialized() or b.isExecute() or str(b.getName()).startswith(_NOT_TABLES):
            continue
        base, n = int(b.getStart().getOffset()), int(b.getSize())
        buf = jpype.JArray(jpype.JByte)(n)
        mem.getBytes(b.getStart(), buf)
        raw = bytes(x & 0xFF for x in buf)
        for off in range(-base % size, n - size + 1, size):
            v = int.from_bytes(raw[off:off + size], order)
            k = bisect.bisect_right(starts, v) - 1
            if v and k >= 0 and v <= spans[k][1]:
                out[base + off] = v
    return out


def _pointers_for_program(P: Programs, pid: str, prog: Any, table_span: int, depth: int,
                          best: dict[tuple[str, str], dict[str, Any]]) -> None:
    rm, fm = prog.getReferenceManager(), prog.getFunctionManager()
    space = prog.getAddressFactory().getDefaultAddressSpace()
    thumb = str(prog.getLanguage().getProcessor()).upper() == "ARM"  # bit 0 of a code pointer selects Thumb
    entries: dict[int, str] = {}
    for f in fm.getFunctions(True):
        target = f.getThunkedFunction(True) if f.isThunk() else f
        if target is not None and not target.isExternal() and not f.isExternal():
            entries[int(f.getEntryPoint().getOffset())] = P.fid(pid, target.getEntryPoint())

    words = _data_pointers(prog)
    holders: dict[int, list[int]] = {}  # address -> data words that point at it
    for at, v in words.items():
        holders.setdefault(v, []).append(at)
    code_refs: dict[int, dict[str, str]] = {}  # address -> {function id: first instruction that refers to it}
    for a in rm.getReferenceDestinationIterator(prog.getMinAddress(), True):
        if not a.isMemoryAddress():
            break
        for r in rm.getReferencesTo(a):
            rt, frm = r.getReferenceType(), r.getFromAddress()
            if rt.isCall() or rt.isJump() or not frm.isMemoryAddress():
                continue
            g = fm.getFunctionContaining(frm)
            if g is not None:
                seen = code_refs.setdefault(int(a.getOffset()), {})
                fid, site = P.fid(pid, g.getEntryPoint()), P.fid(pid, frm)
                if fid not in seen or site < seen[fid]:
                    seen[fid] = site
    named = sorted(set(holders) | set(code_refs))  # places something points at: where data objects start
    blocks: dict[int, int] = {}
    cache: dict[tuple[int, int], dict[str, tuple[int, str]]] = {}

    def block_start(a: int) -> int:
        if a not in blocks:
            b = prog.getMemory().getBlock(space.getAddress(a))
            blocks[a] = int(b.getStart().getOffset()) if b is not None else -1
        return blocks[a]

    def users(at: int, left: int) -> dict[str, tuple[int, str]]:
        """function id -> (data pointers followed, instruction) for the data object that contains `at`."""
        k = bisect.bisect_right(named, at) - 1
        if left <= 0 or k < 0 or at - named[k] > table_span or block_start(at) != block_start(named[k]):
            return {}
        base = named[k]
        if (base, left) not in cache:
            out = {fid: (0, site) for fid, site in code_refs.get(base, {}).items()}
            for h in holders.get(base, []):
                for fid, (hops, site) in users(h, left - 1).items():
                    if fid not in out or (hops + 1, site) < out[fid]:
                        out[fid] = (hops + 1, site)
            cache[(base, left)] = out
        return cache[(base, left)]

    def offer(caller: str, callee: str, site: str, via: str, hops: int) -> None:
        cur = best.get((caller, callee))
        if caller != callee and (cur is None or (hops, via, site) < (cur["hops"], cur["via"], cur["site"])):
            best[(caller, callee)] = {"caller": caller, "callee": callee, "site": site, "via": via, "hops": hops}

    for entry, callee in entries.items():
        for caller, site in code_refs.get(entry, {}).items():
            offer(caller, callee, site, "code", 0)
    for at, v in words.items():
        callee = entries.get(v) or (entries.get(v & ~1) if thumb else None)
        if callee:
            for caller, (hops, site) in users(at, depth).items():
                offer(caller, callee, site, "table", hops)


def op_pointers(P: Programs, table_span: int = 8192, depth: int = 4) -> list[dict[str, Any]]:
    """Guessed edges for calls through function pointers: `caller` takes the address of `callee`, or uses a table
    that holds it (`via`: code | table, `hops`: data pointers followed). Over-approximate; never proof of a call."""
    best: dict[tuple[str, str], dict[str, Any]] = {}
    for pid, prog in P.progs.items():
        _pointers_for_program(P, pid, prog, table_span, depth, best)
    return [best[k] for k in sorted(best)]


PADDING = {0x00, 0x90, 0xCC}
_NOP = re.compile(rb"[\x66\x2e]+\x90|[\x66\x2e]*\x0f\x1f(?:\x00|\x40.|\x44..|\x80.{4}|\x84.{5})|\x8d[\x74\xb4]\x26\x00{1,4}", re.DOTALL)
MIN_LOOSE = 32  # bytes; shorter gaps between functions are alignment


def op_loose_code(P: Programs) -> list[dict[str, Any]]:
    """Stretches of executable memory that belong to no function, so no node sees their calls: `at`, `size`, and
    `after`, the function they follow. x86 only: elsewhere constants between functions look the same."""
    from ghidra.program.model.address import AddressSet

    out = []
    for pid, prog in P.progs.items():
        if str(prog.getLanguage().getProcessor()) != "x86":
            continue
        fm, mem = prog.getFunctionManager(), prog.getMemory()
        rest = AddressSet()
        for b in mem.getBlocks():
            if b.isExecute() and b.isInitialized() and not str(b.getName()).startswith((".plt", ".init", ".fini", "EXTERNAL")):
                rest.add(b.getStart(), b.getEnd())
        for f in fm.getFunctions(True):
            if not f.isExternal():
                rest.delete(f.getBody())
        for rng in rest.getAddressRanges():
            buf = jpype.JArray(jpype.JByte)(int(rng.getLength()))
            mem.getBytes(rng.getMinAddress(), buf)
            raw = bytes(x & 0xFF for x in buf).rstrip(bytes(PADDING))
            skip = 0
            while skip < len(raw):  # leading padding: single bytes, or the long nop forms
                if raw[skip] in PADDING:
                    skip += 1
                elif (m := _NOP.match(raw, skip)) is not None:
                    skip = m.end()
                else:
                    break
            if len(raw) - skip < MIN_LOOSE:
                continue
            at = rng.getMinAddress().add(skip)
            prev = next(iter(fm.getFunctions(at, False)), None)
            out.append({"at": P.fid(pid, at), "size": len(raw) - skip,
                        "after": P.fid(pid, prev.getEntryPoint()) if prev is not None else None})
    return out


def op_imports(P: Programs) -> list[dict[str, Any]]:
    by: dict[tuple[str, str, str], set[str]] = {}
    for e in op_callgraph(P):
        if e["kind"] in ("external", "cross_binary"):
            by.setdefault((e["caller"].split("!")[0], e["callee_name"], e.get("library") or ""), set()).add(e["site"])
    return [{"program": p, "name": n, "library": lib or None, "refs": sorted(refs)}
            for (p, n, lib), refs in sorted(by.items())]


def op_strings(P: Programs, min_len: int = 4, limit: int = 5000) -> list[dict[str, Any]]:
    out = []
    for pid, prog in P.progs.items():
        rm = prog.getReferenceManager()
        for d in prog.getListing().getDefinedData(True):
            if not d.hasStringValue():
                continue
            v = str(d.getValue())
            if len(v) < min_len:
                continue
            refs = sorted(P.fid(pid, r.getFromAddress()) for r in rm.getReferencesTo(d.getAddress()))
            out.append({"addr": P.fid(pid, d.getAddress()), "value": v[:500], "refs": refs})
            if len(out) >= limit:
                return out
    return out


def op_decompile(P: Programs, fn: str, offset: int = 0, max_json: int | None = None) -> dict[str, Any]:
    """`max_json`: the page ends at a line and its JSON stays below this, so the reader never loses `next_offset`."""
    pid, _, f = P.function(fn)
    c = str(P.decompile(pid, f).getDecompiledFunction().getC())
    lines = [f"{i + 1:4d}  {ln}" for i, ln in enumerate(c.splitlines())]
    text = "\n".join(lines)
    cap = int(P.limits["decompile_max_chars"])
    chunk = text[offset: offset + cap]
    while max_json and (over := len(json.dumps(chunk, ensure_ascii=False)) - max_json) > 0:
        chunk = chunk[: -over]
    end = offset + len(chunk)
    if max_json and end < len(text) and "\n" in chunk:
        end = offset + chunk.rindex("\n") + 1
        chunk = text[offset:end]
    more = end < len(text)
    return {"fn": P.fid(pid, f.getEntryPoint()), "name": str(f.getName()), "c": chunk,
            "truncated": more, "next_offset": end if more else None,
            "lines": len(lines)}


def op_xrefs(P: Programs, addr: str, direction: str = "to") -> list[dict[str, Any]]:
    pid, prog, a = P.parse(addr)
    rm = prog.getReferenceManager()
    if direction == "to":
        f = prog.getFunctionManager().getFunctionAt(a)
        refs = list(rm.getReferencesTo(a))
        if f is not None:  # include calls through thunks pointing at this function
            for t in prog.getFunctionManager().getFunctions(True):
                if t.isThunk() and t.getThunkedFunction(False) == f:
                    refs += list(rm.getReferencesTo(t.getEntryPoint()))
    elif direction == "from":
        f = prog.getFunctionManager().getFunctionAt(a)
        if f is not None:
            refs = [r for ins in prog.getListing().getInstructions(f.getBody(), True)
                    for r in rm.getReferencesFrom(ins.getAddress())]
        else:
            refs = list(rm.getReferencesFrom(a))
    else:
        raise OpError("direction must be 'to' or 'from'")
    out = []
    for r in refs:
        frm = r.getFromAddress()
        caller = prog.getFunctionManager().getFunctionContaining(frm)
        out.append({"from": P.fid(pid, frm), "to": P.fid(pid, r.getToAddress()) if r.getToAddress().isMemoryAddress()
                    else str(r.getToAddress()), "type": str(r.getReferenceType()),
                    "from_fn": P.fid(pid, caller.getEntryPoint()) if caller else None})
    out.sort(key=lambda x: (x["from"], x["to"]))
    return out


def _high_symbols(P: Programs, pid: str, f: Any) -> tuple[Any, list[dict[str, Any]]]:
    high = P.decompile(pid, f).getHighFunction()
    syms = []
    it = high.getLocalSymbolMap().getSymbols()
    while it.hasNext():
        sym = it.next()
        st = sym.getStorage()
        syms.append({"name": str(sym.getName()), "size": int(sym.getSize()),
                     "type": str(sym.getDataType().getDisplayName()), "is_param": bool(sym.isParameter()),
                     "param_index": int(sym.getCategoryIndex()) if sym.isParameter() else None,
                     "offset": int(st.getStackOffset()) if st.isStackStorage() else None,
                     "storage": str(st), "is_array": "[" in str(sym.getDataType().getDisplayName())})
    syms.sort(key=lambda x: (not x["is_param"], x["param_index"] or 0, x["offset"] if x["offset"] is not None
                             else 1 << 40, x["name"]))
    return high, syms


def op_func_info(P: Programs, fn: str) -> dict[str, Any]:
    pid, _, f = P.function(fn)
    high, syms = _high_symbols(P, pid, f)
    params = [{"name": x["name"], "type": x["type"], "storage": x["storage"]} for x in syms if x["is_param"]]
    ret = str(high.getFunctionPrototype().getReturnType().getDisplayName())
    sig = f"{ret} {f.getName()}({', '.join(p['type'] + ' ' + p['name'] for p in params)})"
    locals_ = [{"name": x["name"], "offset": x["offset"], "size": x["size"], "type": x["type"]}
               for x in syms if not x["is_param"] and x["offset"] is not None]
    return {"fn": P.fid(pid, f.getEntryPoint()), "name": str(f.getName()), "signature": sig, "params": params,
            "frame_size": int(f.getStackFrame().getFrameSize()), "locals": locals_}


_RA_REG = {"ARM": "lr", "AARCH64": "x30", "MIPS": "ra"}


def _ret_addr_offset(prog: Any, f: Any) -> tuple[int | None, str]:
    """Stack offset (relative to SP at entry, as Ghidra's frame) of the saved return address."""
    proc = str(prog.getLanguage().getProcessor())
    if proc == "x86":
        return 0, "x86: return address at [SP] on entry"
    reg = _RA_REG.get(proc.upper())
    if reg is None:
        return None, f"unsupported processor {proc}"
    from ghidra.program.model.pcode import PcodeOp

    listing = prog.getListing()
    sp_delta = 0
    sp = prog.getCompilerSpec().getStackPointer()
    for i, ins in enumerate(listing.getInstructions(f.getBody(), True)):
        if i > 24:
            break
        m = str(ins.getMnemonicString()).lower()
        if proc.upper() == "ARM" and m in ("push", "stmdb", "stmfd"):
            regs = [str(o) for o in ins.getOpObjects(0) if hasattr(o, "getName")]
            names = [str(r.getName()).lower() for r in ins.getOpObjects(0) if hasattr(r, "getName")]
            if reg in names:
                return -4, f"ARM push of lr ({','.join(regs)})"
        for op in ins.getPcode():
            if op.getOpcode() == PcodeOp.STORE:
                val = op.getInput(2)
                if val.isRegister() and str(prog.getRegister(val.getAddress(), val.getSize()) or "").lower() == reg:
                    return None, "store of return register found but offset not resolved"
        if m.startswith("addiu") and str(ins.getDefaultOperandRepresentation(0)).lower() in ("sp",):
            sp_delta += int(ins.getScalar(2).getSignedValue()) if ins.getScalar(2) else 0
        if m == "sw" and str(ins.getDefaultOperandRepresentation(0)).lower() == "ra":
            objs = ins.getOpObjects(1)
            sc = next((o for o in objs if hasattr(o, "getSignedValue")), None)
            if sc is not None:
                return sp_delta + int(sc.getSignedValue()), "MIPS sw ra"
    _ = sp
    return None, "saved return address not found in prologue"


def op_frame_layout(P: Programs, fn: str) -> dict[str, Any]:
    _, prog, f = P.function(fn)
    info = op_func_info(P, fn)
    ret_off, how = _ret_addr_offset(prog, f)
    buffers = [{"name": x["name"], "offset": x["offset"], "size": x["size"],
                "to_ret": (ret_off - x["offset"]) if ret_off is not None else None}
               for x in info["locals"] if x["size"] >= 16 or "[" in x["type"]]
    return {"fn": info["fn"], "name": info["name"], "buffers": buffers, "ret_addr_offset": ret_off,
            "ret_addr_how": how, "frame_size": info["frame_size"], "locals": info["locals"]}


def op_callsite_args(P: Programs, site: str) -> list[dict[str, Any]]:
    pid, prog, a = P.parse(site)
    f = prog.getFunctionManager().getFunctionContaining(a)
    if f is None:
        raise OpError(f"no function contains {site}")
    high = P.decompile(pid, f).getHighFunction()
    op = _call_op_at(high, a)
    if op is None:
        raise OpError(f"no CALL p-code at {site}")
    out = []
    for i in range(1, op.getNumInputs()):
        vn = op.getInput(i)
        out.append({"index": i - 1, **classify_varnode(P, pid, high, vn)})
    return out


def _literal(prog: Any, vn: Any, depth: int = 6) -> str | None:
    """The string a pointer value is known to refer to: NUL-terminated, in memory that is never writable."""
    d = vn.getDef()
    if vn.isConstant():
        off = int(vn.getOffset())
    elif d is None or depth <= 0:
        return None
    elif d.getMnemonic() in ("COPY", "CAST"):
        return _literal(prog, d.getInput(0), depth - 1)
    elif d.getMnemonic() == "PTRSUB" and d.getInput(0).isConstant() and int(d.getInput(0).getOffset()) == 0 \
            and d.getInput(1).isConstant():
        off = int(d.getInput(1).getOffset())
    else:
        return None
    try:
        a = prog.getAddressFactory().getDefaultAddressSpace().getAddress(off)
    except Exception:  # noqa: BLE001 - not an address
        return None
    blk = prog.getMemory().getBlock(a)
    if off == 0 or blk is None or not blk.isInitialized() or blk.isWrite():
        return None
    out = bytearray()
    while len(out) < 4096 and blk.contains(a):
        b = prog.getMemory().getByte(a) & 0xFF
        if b == 0:
            return out.decode("latin-1")
        out.append(b)
        a = a.add(1)
    return None


def _const(vn: Any) -> int:
    """A constant as the unsigned value it is; Ghidra returns 64-bit ones as signed, so a length of -1 looked small."""
    return int(vn.getOffset()) & ((1 << 64) - 1)


def op_sink_facts(P: Programs, sites: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Per call site, what is certain about each argument: `literal` or `const` (nodes/safe_sinks.py judges).
    Sites that cannot be read are left out."""
    by_fn: dict[str, tuple[str, Any, list[tuple[str, Any]]]] = {}
    for site in sorted(sites):
        pid, prog, a = P.parse(site)
        f = prog.getFunctionManager().getFunctionContaining(a)
        if f is not None:
            by_fn.setdefault(P.fid(pid, f.getEntryPoint()), (pid, f, []))[2].append((site, a))
    out: dict[str, list[dict[str, Any]]] = {}
    for pid, f, calls in by_fn.values():  # one decompilation per function, however many calls it has
        try:
            high = P.decompile(pid, f).getHighFunction()
        except OpError:
            continue
        for site, a in calls:
            op = _call_op_at(high, a)
            if op is None:
                continue
            args = []
            for i in range(1, op.getNumInputs()):
                vn, facts = op.getInput(i), {}
                lit = _literal(P.progs[pid], vn)
                if lit is not None:
                    facts["literal"] = lit
                elif vn.isConstant():
                    facts["const"] = _const(vn)
                args.append(facts)
            out[site] = args
    return out


def _stack_target(prog: Any, vn: Any, depth: int = 6) -> tuple[int, bool] | None:
    """(stack offset, exact) of a pointer into the frame; not exact when a variable is added (buf + got)."""
    exact = True
    for _ in range(depth):
        off = _stack_offset(prog, vn)
        if off is not None:
            return off, exact
        d = vn.getDef()
        m = str(d.getMnemonic()) if d is not None else ""
        if m in ("PTRADD", "INT_ADD"):
            exact = False
        elif m not in ("COPY", "CAST"):
            return None
        vn = d.getInput(0)
    return None


def op_arg_bounds(P: Programs, sites: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Per call site and argument: `param` (the caller's own, unchanged), `const`, or `stack` with `room`, the bytes
    from there to the caller's frame (nodes/read_bounds.py judges). Unreadable sites are left out."""
    by_fn: dict[str, tuple[str, Any, list[tuple[str, Any]]]] = {}
    for site in sorted(sites):
        pid, prog, a = P.parse(site)
        f = prog.getFunctionManager().getFunctionContaining(a)
        if f is not None:
            by_fn.setdefault(P.fid(pid, f.getEntryPoint()), (pid, f, []))[2].append((site, a))
    out: dict[str, list[dict[str, Any]]] = {}
    for pid, f, calls in by_fn.values():
        try:
            high = P.decompile(pid, f).getHighFunction()
        except OpError:
            continue
        for site, a in calls:
            op = _call_op_at(high, a)
            if op is None:
                continue
            args = []
            for i in range(1, op.getNumInputs()):
                vn = op.getInput(i)
                t = _stack_target(P.progs[pid], vn)
                if t is not None:
                    args.append({"stack": True, "room": -t[0] if t[1] and t[0] < 0 else None})
                    continue
                c = classify_varnode(P, pid, high, vn)
                if c["origin"] == "param" and c.get("param_index") is not None:
                    args.append({"param": int(c["param_index"])})
                elif c["origin"] == "const":
                    args.append({"const": int(c["value"].replace("0x", ""), 16) & ((1 << 64) - 1)})
                else:
                    args.append({})
            out[site] = args
    return out


def _callers_args(P: Programs, pid: str, func: Any, index: int) -> list[tuple[str, Any, Any, Any]]:
    """(pid, caller high function, varnode, site) for argument `index` at every direct call of `func`."""
    out = []
    target_id = P.fid(pid, func.getEntryPoint())
    for e in P.callgraph_cache():
        if e["callee"] != target_id:
            continue
        cpid, cprog, csite = P.parse(e["site"])
        cf = cprog.getFunctionManager().getFunctionContaining(csite)
        high = P.decompile(cpid, cf).getHighFunction()
        op = _call_op_at(high, csite)
        if op is not None and index + 1 < op.getNumInputs():
            out.append((cpid, high, op.getInput(index + 1), e["site"]))
    return out


def _writable(P: Programs, addr: str) -> bool:
    """False only for memory known to be read-only (string literals): nothing can put input there."""
    _, prog, a = P.parse(addr)
    block = prog.getMemory().getBlock(a)
    return block is None or bool(block.isWrite())


def op_slice_back(P: Programs, site: str, arg_index: int, depth: int | None = None,
                  max_nodes: int = 400) -> dict[str, Any]:
    """Backward data flow of a call argument; crosses into callers when it reaches a parameter.

    reaches[] kinds: const, call_ret (callee, site), global, stack_local (fn, offset), param_top (fn, index: depth
    exhausted), load (the pointer's own slice is followed too), unknown.
    """
    depth = int(P.limits["slice_depth"] if depth is None else depth)
    pid, prog, a = P.parse(site)
    f = prog.getFunctionManager().getFunctionContaining(a)
    if f is None:
        raise OpError(f"no function contains {site}")
    high = P.decompile(pid, f).getHighFunction()
    op = _call_op_at(high, a)
    if op is None or arg_index + 1 >= op.getNumInputs():
        raise OpError(f"no argument {arg_index} at {site}")
    work = [(pid, high, op.getInput(arg_index + 1), 0)]
    seen: set[tuple[str, str, int]] = set()
    nodes, reaches = [], []
    complete = True
    while work:
        cpid, chigh, vn, d = work.pop()
        fid = P.fid(cpid, chigh.getFunction().getEntryPoint())
        key = (fid, str(vn), vn.getUniqueId() if hasattr(vn, "getUniqueId") else 0)
        if key in seen:
            continue
        seen.add(key)
        if len(nodes) >= max_nodes:
            complete = False
            break
        dop = vn.getDef()
        nodes.append({"fn": fid, "varnode": str(vn), "def": str(dop.getMnemonic()) if dop else None})
        if vn.isConstant():
            reaches.append({"kind": "const", "fn": fid, "value": f"0x{vn.getOffset():x}"})
            continue
        if dop is None:
            idx = _param_index(chigh, vn)
            if idx is not None:
                if d >= depth:
                    reaches.append({"kind": "param_top", "fn": fid, "index": idx})
                    complete = False
                    continue
                callers = _callers_args(P, cpid, chigh.getFunction(), idx)
                if not callers:
                    reaches.append({"kind": "param_top", "fn": fid, "index": idx})
                for cp, ch, cvn, _s in callers:
                    work.append((cp, ch, cvn, d + 1))
                continue
            cls = classify_varnode(P, cpid, chigh, vn)
            reaches.append({"kind": cls["origin"] if cls["origin"] != "param" else "unknown", "fn": fid, **{
                k: v for k, v in cls.items() if k != "origin"}})
            continue
        m = str(dop.getMnemonic())
        if m in ("CALL", "CALLIND"):
            cls = classify_varnode(P, cpid, chigh, vn)
            reaches.append({"kind": "call_ret", "fn": fid, "callee": cls.get("callee"), "site": cls.get("site")})
            continue
        off = _stack_offset(P.progs[cpid], vn)
        if off is not None:
            reaches.append({"kind": "stack_local", "fn": fid, "offset": off})
            continue
        if m in ("PTRSUB", "PTRADD", "INT_ADD"):  # the address of a global is built from constants only
            cls = classify_varnode(P, cpid, chigh, vn)
            if cls["origin"] == "global":
                reaches.append({"kind": "global" if _writable(P, cls["addr"]) else "const", "fn": fid, "addr": cls["addr"]})
                continue
        if m == "LOAD":
            reaches.append({"kind": "load", "fn": fid, "at": P.fid(cpid, dop.getSeqnum().getTarget())})
        for i in range(dop.getNumInputs()):
            if m in ("LOAD", "STORE") and i == 0:
                continue  # address-space id
            inp = dop.getInput(i)
            if m == "LOAD" or not inp.isConstant() or m in ("COPY", "MULTIEQUAL"):
                work.append((cpid, chigh, inp, d))
    reaches = [dict(t) for t in sorted({tuple(sorted(r.items())) for r in reaches})]
    return {"site": site, "arg_index": arg_index, "nodes": nodes[:max_nodes], "reaches": reaches,
            "complete": complete, "depth_used": depth}


def _value_slice(high: Any, vn: Any, limit: int = 300) -> tuple[set[int], list[Any]]:
    """Varnode ids feeding `vn` inside one function. Stops at LOAD outputs (does not follow the pointer) and at
    CALL returns, so a check on `buf[0]` is not mistaken for a check on a length read from `buf[1]`."""
    ids: set[int] = set()
    params: list[Any] = []
    work = [vn]
    while work and len(ids) < limit:
        v = work.pop()
        if v is None or v.isConstant() or v.getUniqueId() in ids:
            continue
        ids.add(int(v.getUniqueId()))
        d = v.getDef()
        if d is None:
            if v.isInput():
                params.append(v)
            continue
        m = str(d.getMnemonic())
        if m in ("LOAD", "CALL", "CALLIND"):
            continue
        for i in range(d.getNumInputs()):
            work.append(d.getInput(i))
    return ids, params


def _dominators(high: Any) -> dict[int, set[int]]:
    blocks = list(high.getBasicBlocks())
    idx = {int(b.getIndex()): b for b in blocks}
    allb = set(idx)
    entry = int(blocks[0].getIndex())
    dom = {i: set(allb) for i in allb}
    dom[entry] = {entry}
    changed = True
    while changed:
        changed = False
        for i, b in idx.items():
            if i == entry:
                continue
            preds = [int(b.getIn(k).getIndex()) for k in range(b.getInSize())]
            new = set.intersection(*(dom[p] for p in preds)) if preds else set()
            new = new | {i}
            if new != dom[i]:
                dom[i], changed = new, True
    return dom


def op_bound_checks(P: Programs, site: str, arg_index: int, depth: int = 2) -> dict[str, Any]:
    """Conditional branches that compare (a value derived from) argument `arg_index` of call `site` and dominate the
    call; follows the value into callers when it comes from a parameter (up to `depth`). Used by check's
    `no_bound_check` verifier (SPEC 9.5)."""
    pid, prog, a = P.parse(site)
    f = prog.getFunctionManager().getFunctionContaining(a)
    if f is None:
        raise OpError(f"no function contains {site}")
    high = P.decompile(pid, f).getHighFunction()
    op = _call_op_at(high, a)
    if op is None or arg_index + 1 >= op.getNumInputs():
        raise OpError(f"no argument {arg_index} at {site}")
    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def scan(cpid: str, chigh: Any, vn: Any, call_op: Any, d: int) -> None:
        fid = P.fid(cpid, chigh.getFunction().getEntryPoint())
        key = f"{fid}:{call_op.getSeqnum().getTarget()}"
        if key in seen:
            return
        seen.add(key)
        ids, params = _value_slice(chigh, vn)
        dom, branches = P.branches(cpid, chigh)
        call_blk = int(call_op.getParent().getIndex())
        for blk, cids, at, cond in branches:
            if blk != call_blk and blk in dom.get(call_blk, ()) and ids & cids:
                found.append({"fn": fid, "at": at, "cond": cond})
        if d <= 0:
            return
        for pv in params:
            idx = _param_index(chigh, pv)
            if idx is None:
                continue
            for cp, ch, cvn, csite in _callers_args(P, cpid, chigh.getFunction(), idx):
                _, _, caddr = P.parse(csite)
                cop = _call_op_at(ch, caddr)
                if cop is not None:
                    scan(cp, ch, cvn, cop, d - 1)

    scan(pid, high, op.getInput(arg_index + 1), op, int(depth))
    found = [dict(t) for t in sorted({tuple(sorted(x.items())) for x in found})]
    return {"site": site, "arg_index": arg_index, "checks": found}


def op_moves_left(P: Programs, site: str) -> dict[str, Any]:
    """Is this `memmove(p, p + n, strlen(p))`, which closes a gap in a string? It cannot leave the string.
    `strlen(p + n)` and `strlen(p + n) + 1` copy no more than that either."""
    pid, prog, a = P.parse(site)
    f = prog.getFunctionManager().getFunctionContaining(a)
    op = _call_op_at(P.decompile(pid, f).getHighFunction(), a) if f is not None else None
    if op is None or op.getNumInputs() < 4:
        raise OpError(f"no call with three arguments at {site}")

    def plain(vn: Any) -> Any:
        while (d := vn.getDef()) is not None and str(d.getMnemonic()) in ("COPY", "CAST"):
            vn = d.getInput(0)
        return vn

    def same(x: Any, y: Any) -> bool:
        return plain(x).getUniqueId() == plain(y).getUniqueId()

    dst, src = op.getInput(1), op.getInput(2)
    length = plain(op.getInput(3))
    add, cnt = plain(src).getDef(), length.getDef()
    nul = cnt is not None and str(cnt.getMnemonic()) == "INT_ADD" and cnt.getInput(1).isConstant() \
        and int(cnt.getInput(1).getOffset()) == 1
    if nul:
        length = plain(cnt.getInput(0))
        cnt = length.getDef()
    left = add is not None and str(add.getMnemonic()) in ("PTRADD", "INT_ADD") and same(add.getInput(0), dst) \
        and add.getInput(1).isConstant() and 0 < int(add.getInput(1).getOffset()) < 1 << 31
    if not left or cnt is None or str(cnt.getMnemonic()) != "CALL" or cnt.getNumInputs() < 2:
        return {"site": site, "inside": False}
    callee = classify_varnode(P, pid, P.decompile(pid, f).getHighFunction(), length).get("callee")
    return {"site": site, "inside": str(callee).split("@")[0].split("!")[-1] == "strlen"
            and (same(cnt.getInput(1), src) or not nul and same(cnt.getInput(1), dst))}


def op_search_symbols(P: Programs, query: str, limit: int = 50, functions_only: bool = False) -> list[dict]:
    if not query:
        raise OpError("query is required")
    rx = re.compile(query, re.IGNORECASE) if re.search(r"[.*+?\[\]()|^$\\]", query) else None
    out = []
    for pid, prog in P.progs.items():
        it = (f.getSymbol() for f in prog.getFunctionManager().getFunctions(True)) if functions_only \
            else prog.getSymbolTable().getAllSymbols(True)
        for sym in it:
            name = str(sym.getName())
            if (rx.search(name) if rx else query.lower() in name.lower()):
                addr = sym.getAddress()
                out.append({"name": name, "addr": P.fid(pid, addr) if addr.isMemoryAddress() else str(addr),
                            "type": str(sym.getSymbolType())})
    out.sort(key=lambda s: (len(s["name"]), s["name"], s["addr"]))
    return out[: max(1, min(int(limit), 500))]


def op_search_strings(P: Programs, query: str, limit: int = 50) -> list[dict]:
    q = query.lower()
    return [s for s in op_strings(P) if q in s["value"].lower()][: max(1, min(int(limit), 500))]


def op_emulate(P: Programs, fn: str, init: dict[str, Any], max_steps: int = 200000, timeout_s: float = 60,
               max_unstubbed: int = 8) -> dict[str, Any]:
    from vh.ghidra.emulate_op import emulate

    return emulate(P, fn, init, max_steps, timeout_s, max_unstubbed)


def op_loop_writes(P: Programs, fns: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Per function the writes a loop repeats at a moving address (loop_writes.py). Unreadable functions are left out."""
    from vh.ghidra import loop_writes

    out = {}
    for fn in fns:
        pid, prog, f = P.function(fn)
        try:
            found = loop_writes.find(prog, P.decompile(pid, f).getHighFunction())
        except OpError:
            continue
        if found:
            out[fn] = sorted(({**w, "at": P.fid(pid, w["at"])} for w in found), key=lambda w: w["at"])
    return out


def _name_of(prog: Any) -> Callable[[Any], str]:
    """Plain name of the function a CALL goes to, resolved through thunks."""
    fm = prog.getFunctionManager()

    def name(call: Any) -> str:
        g = fm.getFunctionAt(call.getInput(0).getAddress())
        t = (g.getThunkedFunction(True) or g) if g is not None and g.isThunk() else g
        return str(t.getName()).lstrip("_").removesuffix("_chk") if t is not None else ""
    return name


def op_behaviours(P: Programs, calls: dict[str, dict[str, str]]) -> dict[str, list[dict[str, Any]]]:
    """Per function the calls with the data flow of known vulnerabilities (behaviours.py). `calls`: function -> {site: name}.
    Unreadable functions are left out."""
    from vh.ghidra import behaviours

    out = {}
    for fn, sites in calls.items():
        pid, prog, f = P.function(fn)
        try:
            high = P.decompile(pid, f).getHighFunction()
        except OpError:
            continue
        dom, branches = P.branches(pid, high)
        found = behaviours.find(high, {str(P.parse(s)[2]): n for s, n in sites.items()}, _name_of(prog), dom, branches)
        if found:
            out[fn] = sorted(({**w, "at": f"{pid}!0x{int(w['at'], 16):x}"} for w in found), key=lambda w: w["at"])
    return out


def _caller_index(high: Any, index: int) -> int:
    """Position of a parameter as callers see it. A function with `...` saves the floating-point registers, and the decompiler
    then lists them as parameters before the others."""
    table = high.getLocalSymbolMap()
    regs = [table.getParamSymbol(i).getStorage().getRegister() for i in range(index)]
    return index - sum(r is not None and bool(re.match(r"[XYZ]MM|[dqsv]\d|fa?\d", str(r.getName()))) for r in regs)


def op_formats(P: Programs, calls: dict[str, dict[str, int]]) -> dict[str, dict[str, Any]]:
    """Per function, for calls whose argument at the given position is a format: `built` lists those that pass a text made
    at run time, `passes` is the function's own parameter when it only hands its caller's format on."""
    from vh.ghidra import behaviours

    out = {}
    for fn, sites in calls.items():
        pid, prog, f = P.function(fn)
        try:
            high = P.decompile(pid, f).getHighFunction()
        except OpError:
            continue
        built, passes = [], None
        for site, pos in sorted(sites.items()):
            op = _call_op_at(high, P.parse(site)[2])
            if op is None or pos + 1 >= op.getNumInputs():
                continue
            v = op.getInput(pos + 1)
            own = behaviours.own_param(high, v, _param_index)
            if own is not None:
                passes = _caller_index(high, own) if passes is None else passes
            elif behaviours.built(v, lambda x: _literal(prog, x)):  # noqa: B023 - used in this round only
                built.append(site)
        if built or passes is not None:
            out[fn] = {"built": built, "passes": passes}
    return out


OPS: dict[str, Callable[..., Any]] = {
    "functions": op_functions, "callgraph": op_callgraph, "pointers": op_pointers, "imports": op_imports,
    "strings": op_strings, "loose_code": op_loose_code,
    "decompile": op_decompile, "xrefs": op_xrefs, "func_info": op_func_info, "callsite_args": op_callsite_args, "sink_facts": op_sink_facts,
    "arg_bounds": op_arg_bounds,
    "frame_layout": op_frame_layout, "slice_back": op_slice_back, "bound_checks": op_bound_checks,
    "moves_left": op_moves_left, "loop_writes": op_loop_writes, "behaviours": op_behaviours, "formats": op_formats,
    "emulate": op_emulate,
    "search_symbols": op_search_symbols, "search_strings": op_search_strings,
    "disassemble": _lookup("disassemble"), "calls": _lookup("calls"), "field_uses": _lookup("field_uses"),
}
READ_ONLY_MCP_TOOLS = ("decompile", "xrefs", "func_info", "callsite_args", "frame_layout", "slice_back",
                       "search_symbols", "search_strings", "disassemble", "calls", "field_uses")


def run_op(P: Programs, name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Run one op inside a rolled-back transaction on every program; refuse any result that changed a program."""
    fn = OPS.get(name)
    if fn is None:
        return {"ok": False, "error": "unknown_op", "detail": name}
    txs = {pid: prog.startTransaction(f"vh-op:{name}") for pid, prog in P.progs.items()}
    res: dict[str, Any]
    try:
        res = {"ok": True, "result": fn(P, **(args or {}))}
    except OpError as exc:
        res = {"ok": False, "error": "op_error", "detail": str(exc)}
    except TypeError as exc:
        res = {"ok": False, "error": "bad_args", "detail": str(exc)}
    except Exception as exc:  # Java exceptions included
        res = {"ok": False, "error": type(exc).__name__, "detail": str(exc).splitlines()[0][:500] if str(exc) else ""}
    finally:
        # check BEFORE rolling back: after endTransaction(.., False) isChanged() is False again (spike-m1 §3)
        changed = [pid for pid, prog in P.progs.items() if prog.isChanged()]
        for pid, prog in P.progs.items():
            prog.endTransaction(txs[pid], False)
        still = [pid for pid, prog in P.progs.items() if prog.isChanged()]
        if still:
            raise RuntimeError(f"rollback left {still} changed")  # never expected; stop rather than serve
    if changed:
        return {"ok": False, "error": "mutation_detected", "detail": f"{name} changed {changed}; result discarded"}
    return res
