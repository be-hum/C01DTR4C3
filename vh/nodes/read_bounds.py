"""Reads that can be larger than the stack buffer they fill, and functions that only pass a read on (SPEC 9.3). Pure.

recv(fd, buf, n) overflows by itself when n exceeds the buffer, with no copy call behind it. `buf_arg`/`len_arg` of the
source rules in mark_rules.yaml say where buffer and length are. Facts per argument (ghidra op `arg_bounds`):
`param` (index of the caller's own parameter), `const`, `stack` (True) with `room` (bytes from that address to the
caller's frame, None if unknown, as in buf + got).

This only adds sinks. A length that is not constant is one. A constant length is one only when it leaves the frame:
the decompiler splits a buffer whose elements are used one by one into many small variables, so their sizes say nothing.
A constant overflow that stays inside the frame is therefore missed, and so are heap and global buffers.
"""
from __future__ import annotations

from typing import Any

Spec = tuple[int, tuple[int, ...]]  # buffer argument, length arguments (multiplied: fread's size * count)


def spec_of(rule: dict[str, Any]) -> Spec | None:
    if "buf_arg" not in rule or "len_arg" not in rule:
        return None
    n = rule["len_arg"]
    return rule["buf_arg"], tuple(n) if isinstance(n, list) else (n,)


def _pick(spec: Spec, args: list[dict[str, Any]] | None) -> tuple[dict, list[dict]] | None:
    buf, lens = spec
    if not args or max(buf, *lens) >= len(args):
        return None
    return args[buf], [args[i] for i in lens]


def forwards(spec: Spec, args: list[dict[str, Any]] | None) -> Spec | None:
    """The caller's own (buffer, length) parameters when it hands both to the read unchanged. Such a function reads
    whatever its callers ask for, so size and other calls (poll, retry, error handling) do not matter."""
    got = _pick(spec, args)
    if got is None or "param" not in got[0]:
        return None
    lens = [a["param"] for a in got[1] if "param" in a]
    if not lens or any("param" not in a and a.get("const") != 1 for a in got[1]):
        return None
    return got[0]["param"], tuple(lens)


def open_length(spec: Spec, args: list[dict[str, Any]] | None) -> bool:
    """A computed length into memory that is not on the stack: heap, a global buffer, or a field. Also a call whose
    arguments the decompiler shows incompletely, which happens at functions that pass a read on."""
    got = _pick(spec, args)
    return bool(args) if got is None else not got[0].get("stack") and any("const" not in a for a in got[1])


def may_overflow(spec: Spec, args: list[dict[str, Any]] | None) -> bool:
    got = _pick(spec, args)
    if got is None or not got[0].get("stack"):
        return False
    size = 1
    for a in got[1]:
        if "const" not in a:
            return True
        size *= a["const"]
    room = got[0].get("room")
    return room is None or size > room
