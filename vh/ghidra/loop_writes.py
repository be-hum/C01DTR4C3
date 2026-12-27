"""Memory writes that a loop repeats while it moves the address (SPEC 9.3.1). Runs inside the Ghidra service.

A copy loop overflows its buffer just as strcpy does, but there is no call that could be matched by name. What tells it
apart is the shape: inside a loop, the address of a STORE depends on a value that each round moves on from the last.
`limit` says what the code compares that value with:
- `none`: with nothing. Only the data decides when the loop ends (`while (*from) *to++ = *from++`)
- `value`: with a value computed at run time, right or wrong
- `const`: with a constant or fixed address, and it also starts at one
A pointer loaded from memory in each round (a linked list) is not moved on from the last one: no buffer position.
"""
from __future__ import annotations

from typing import Any

THROUGH = ("COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "INDIRECT", "MULTIEQUAL", "INT_ADD", "INT_SUB", "PTRADD",
           "PTRSUB", "INT_MULT", "INT_LEFT", "PIECE", "INT_AND")
STEP = ("INT_ADD", "PTRADD", "INT_SUB", "PTRSUB")
SAME = ("COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "INDIRECT", "MULTIEQUAL")
COMPARE = ("INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_LESSEQUAL", "INT_SLESS", "INT_SLESSEQUAL")


def _uid(v: Any) -> int:
    return int(v.getUniqueId())


def loops(succ: dict[int, list[int]]) -> list[set[int]]:
    """Innermost first: for each back edge's target, the blocks that lie on a way back to it."""
    order: dict[int, int] = {}
    back: list[tuple[int, int]] = []
    state: dict[int, int] = {}
    for root in sorted(succ):
        if root in state:
            continue
        stack = [(root, iter(succ[root]))]
        state[root] = 1
        while stack:
            u, it = stack[-1]
            for v in it:
                if state.get(v) == 1:
                    back.append((u, v))
                elif v not in state:
                    state[v] = 1
                    stack.append((v, iter(succ[v])))
                    break
            else:
                state[u] = 2
                order[u] = len(order)
                stack.pop()
    pred: dict[int, list[int]] = {}
    for u, vs in succ.items():
        for v in vs:
            pred.setdefault(v, []).append(u)
    by_head: dict[int, set[int]] = {}
    for tail, head in back:
        body = by_head.setdefault(head, {head})
        work = [tail]
        while work:
            b = work.pop()
            if b not in body:
                body.add(b)
                work += pred.get(b, [])
    return sorted(by_head.values(), key=lambda s: (len(s), min(s)))


def _back(vn: Any, ops: tuple[str, ...], limit: int = 200) -> tuple[dict[int, Any], list[Any]]:
    """Values `vn` is computed from by `ops`, and the values where that ends."""
    seen: dict[int, Any] = {}
    ends = []
    work = [vn]
    while work and len(seen) < limit:
        v = work.pop()
        if v.isConstant() or _uid(v) in seen:
            continue
        seen[_uid(v)] = v
        d = v.getDef()
        if d is None or str(d.getMnemonic()) not in ops:
            ends.append(v)
            continue
        n = 1 if str(d.getMnemonic()) == "INDIRECT" else d.getNumInputs()
        work += [d.getInput(i) for i in range(n)]
    return seen, ends


def _stepped(phi: Any, body: set[int]) -> bool:
    """Does the loop move this value on from where it was, by a constant or by a length it computes?"""
    out = phi.getOutput()
    for i in range(phi.getNumInputs()):
        work, seen = [(phi.getInput(i), False)], set()
        while work and len(seen) < 100:
            v, moved = work.pop()
            if v.isConstant() or (_uid(v), moved) in seen:
                continue
            seen.add((_uid(v), moved))
            if _uid(v) == _uid(out):
                if moved:
                    return True
                continue
            d = v.getDef()
            if d is None or int(d.getParent().getIndex()) not in body:
                continue
            m = str(d.getMnemonic())
            if m in SAME:
                n = 1 if m == "INDIRECT" else d.getNumInputs()
                work += [(d.getInput(k), moved) for k in range(n)]
            elif m in STEP and not (d.getInput(1).isConstant() and int(d.getInput(1).getOffset()) == 0):
                work += [(d.getInput(k), True) for k in ((0, 1) if m == "INT_ADD" else (0,))]
    return False


def _fixed(prog: Any, vn: Any) -> bool:
    """A constant, or an address inside the frame or the program's data."""
    sp = prog.getCompilerSpec().getStackPointer().getAddress()
    _, ends = _back(vn, THROUGH)
    return all(v.isRegister() and v.getAddress().equals(sp) for v in ends)


def _origin(prog: Any, vn: Any) -> str:
    """Where the start address of the written memory comes from."""
    sp = prog.getCompilerSpec().getStackPointer().getAddress()
    _, ends = _back(vn, THROUGH)
    kinds = set()
    for v in ends:
        d = v.getDef()
        if v.isRegister() and v.getAddress().equals(sp):
            kinds.add("stack")
        elif d is None:
            kinds.add("global" if v.getAddress().isMemoryAddress() else "param")
        elif str(d.getMnemonic()) in ("CALL", "CALLIND"):
            kinds.add("call")
        else:
            kinds.add("load")
    return "stack" if "stack" in kinds else "+".join(sorted(kinds)) or "global"


def find(prog: Any, high: Any) -> list[dict[str, Any]]:
    """[{at, limit, value, to}] for one decompiled function."""
    blocks = {int(b.getIndex()): b for b in high.getBasicBlocks()}
    succ = {i: [int(b.getOut(k).getIndex()) for k in range(b.getOutSize())] for i, b in blocks.items()}
    out: dict[str, dict[str, Any]] = {}
    for body in loops(succ):
        phis: dict[int, Any] = {}
        stores, tests = [], []
        for i in body:
            for op in blocks[i].getIterator():
                m = str(op.getMnemonic())
                if m == "MULTIEQUAL":
                    phis[_uid(op.getOutput())] = op
                elif m == "STORE":
                    stores.append(op)
                elif m == "CBRANCH":
                    tests.append(op)
        known: dict[int, bool] = {}

        def moving(vn: Any) -> set[int]:
            """The values behind `vn` that this loop steps."""
            behind = set(_back(vn, THROUGH)[0]) & phis.keys()  # noqa: B023 - used in this round only
            for u in behind - known.keys():  # noqa: B023
                known[u] = _stepped(phis[u], body)  # noqa: B023
            return {u for u in behind if known[u]}  # noqa: B023

        steps = [(s, m) for s in stores if str(s.getSeqnum().getTarget()) not in out and (m := moving(s.getInput(1)))]
        if not steps:
            continue
        compared = []  # what each comparison inside the loop has on its two sides
        for t in tests:
            leaves = any(s not in body for s in succ[int(t.getParent().getIndex())])
            work, seen = [t.getInput(1)], set()
            while work:
                d = work.pop().getDef()
                if d is None or _uid(d.getOutput()) in seen:
                    continue
                seen.add(_uid(d.getOutput()))
                m = str(d.getMnemonic())
                if m in COMPARE:
                    a, b = d.getInput(0), d.getInput(1)
                    compared.append((leaves, moving(a), moving(b), a, b))
                elif m in ("BOOL_AND", "BOOL_OR", "BOOL_NEGATE", "BOOL_XOR", "COPY", "MULTIEQUAL"):
                    work += [d.getInput(k) for k in range(d.getNumInputs())]
        for s, mine in steps:
            limit = "none"
            for leaves, sa, sb, a, b in compared:
                # a test that leaves the loop may count with another variable than the address
                if not (sa | sb if leaves else (sa | sb) & mine):
                    continue
                if _fixed(prog, a) and _fixed(prog, b):  # both: `while (n--)` ends at 0, but n itself may be anything
                    limit = "const"
                    break
                limit = "value"
            val = s.getInput(2)
            at = s.getSeqnum().getTarget()
            out[str(at)] = {"at": at, "limit": limit, "to": _origin(prog, s.getInput(1)),
                            "value": "data" if _back(val, THROUGH)[1] else "const"}
    return list(out.values())
