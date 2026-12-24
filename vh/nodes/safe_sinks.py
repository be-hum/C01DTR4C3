"""Sinks that code can prove harmless for the weakness they are marked with (SPEC 9.3). Pure.

A wrong "safe" is a missed bug that nothing later catches, so only literal arguments count: a constant format or a
constant command. Copies are never dropped here: the decompiler's stack variable can be larger than the real buffer
(64 bytes show up as 76 in f6_table), and compilers inline the constant-length copies anyway.
"""
from __future__ import annotations

import re
from typing import Any

# actual callee name -> argument position. The _chk variants shift it, so mark_rules.yaml cannot be used here.
FMT = {"printf": 0, "__printf_chk": 1, "fprintf": 1, "__fprintf_chk": 2, "syslog": 1, "__syslog_chk": 2}
SCAN = {"sscanf": 1, "fscanf": 1, "scanf": 0, "__isoc99_sscanf": 1, "__isoc99_fscanf": 1, "__isoc99_scanf": 0}
COMMAND = {"system": 0, "popen": 0}
SNPRINTF = "__snprintf_chk"  # (dst, n, flag, object size, fmt); plain snprintf does not tell the object size
NAMES = frozenset({*FMT, *SCAN, *COMMAND, SNPRINTF})

_SCAN_FIXED = re.compile(r"%(?:%|\*?\d{0,4}(?:hh|h|ll|l|j|z|t)?[diouxX]|\*?c)")  # no %s, %[ or %10c


def _fmt_ok(lit: str | None) -> bool:
    return lit is not None and not re.search(r"%[^a-zA-Z%]*(?:hh|h|ll|l|j|z|t)?n", lit.replace("%%", ""))


def proved_safe(callee: str, args: list[dict[str, Any]] | None) -> str | None:
    """`args[i]` may hold `literal` (string in read-only memory) and `const`. Returns the reason, or None."""
    def get(i: int, key: str) -> Any:
        return args[i].get(key) if args and i < len(args) else None

    if callee in FMT and _fmt_ok(lit := get(FMT[callee], "literal")):
        return f"constant format {lit[:60]!r}"
    if callee == SNPRINTF and _fmt_ok(lit := get(4, "literal")):
        n, size = get(1, "const"), get(3, "const")
        if n is not None and size is not None and n <= size < 1 << 31:  # -1 means the compiler did not know
            return f"constant format {lit[:60]!r}, {n} bytes into {size}"
    if callee in SCAN and (lit := get(SCAN[callee], "literal")) is not None and "%" not in _SCAN_FIXED.sub("", lit):
        return f"fixed-size conversions only {lit[:60]!r}"
    if callee in COMMAND and (lit := get(COMMAND[callee], "literal")) is not None and lit.startswith("/"):
        return f"constant command {lit[:60]!r}"
    return None
