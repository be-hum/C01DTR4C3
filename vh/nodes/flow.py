"""Sinks whose deciding arguments input cannot change (SPEC 9.3). They go behind the others in the queue; none is dropped.

For each marked sink the arguments that decide (the length of memcpy, the text of strcpy, the command of system, ...) are
sliced backwards. `flow` is
- `fixed`: every end of every slice is a constant, and a copy goes to the start of a stack or global buffer. A constant
  length alone is not enough: `memcpy(p, x, 16)` overflows when p has moved to the end of its buffer;
- `inside`: `memmove(p, p + n, strlen(p))` closes a gap in a string and cannot leave it;
- `unknown`: anything else, also what cannot be read.

Only these two lower a rank. What looks dangerous is not raised, and a length check that exists is not rewarded: slices
break off too often for the first, and for the second the known overflows of pppd (CVE-2020-8597), rsync (CVE-2024-12084)
and formail (CVE-2017-16844) all have a check, a wrong one. So no `unknown` call can end up behind where it was without
this step.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from vh.nodes.safe_sinks import FMT, PATH, SNPRINTF

Op = Callable[..., Any]
ALL = -1  # the arguments after the position before it, however many there are

# callee -> positions of the arguments that decide. execv and its like are absent: a constant pointer to the argument
# list says nothing about the strings in it
KEY: dict[str, tuple[int, ...]] = {
    **{n: (p,) for n, p in FMT.items()}, **PATH, SNPRINTF: (4,), "snprintf": (2,), "vsnprintf": (2,),
    **dict.fromkeys(("sscanf", "__isoc99_sscanf", "__isoc23_sscanf"), (0,)),
    **dict.fromkeys(("system", "popen", "doSystemCmd", "twsystem"), (0,)),
    **dict.fromkeys(("execl", "execlp", "execle"), (0, ALL)),  # execl("/bin/sh", "sh", "-c", command, NULL)
}
# the same for functions that write to argument 0; strcat is absent because it writes to the end of what is there
COPY: dict[str, tuple[int, ...]] = {
    **dict.fromkeys(("memcpy", "memmove", "__memcpy_chk", "__memmove_chk", "strncpy", "__strncpy_chk"), (2,)),
    **dict.fromkeys(("strcpy", "stpcpy", "__strcpy_chk"), (1,)),
    "sprintf": (1, ALL), "__sprintf_chk": (3, ALL),
}
MOVE = ("memmove", "__memmove_chk")


def judge(sink: dict[str, Any], name: str | None, op: Op) -> str:
    site = sink["site"]
    if sink["via"] != "import":
        key: tuple[int, ...] | None = (ALL,)  # a wrapper: which of its parameters decides is not known
    else:
        key = KEY.get(name or "") or COPY.get(name or "")
    if key is None:
        return "unknown"
    args = op("callsite_args", site=site)
    if name in MOVE and sink["via"] == "import" and op("moves_left", site=site)["inside"]:
        return "inside"
    if name in COPY and sink["via"] == "import" and args[0]["origin"] not in ("stack_local", "global"):
        return "unknown"
    first = [i for i in key if i != ALL]
    want = [*first, *range(first[-1] + 1 if first else 0, len(args))] if ALL in key else first
    if not want or want[-1] >= len(args):
        return "unknown"
    for i in want:
        got = op("slice_back", site=site, arg_index=i)
        # INDIRECT: a call in between may have written the value through a pointer; the slice only sees the one before
        if not got["complete"] or not got["reaches"] or any(r["kind"] != "const" for r in got["reaches"]) \
                or any(n["def"] == "INDIRECT" for n in got["nodes"]):
            return "unknown"
    return "fixed"


def annotate(marks: dict[str, Any], callgraph: list[dict[str, Any]], op: Op) -> None:
    """Adds `flow` to every sink of `marks`."""
    name = {e["site"]: e.get("callee_name") for e in callgraph if e["kind"] != "indirect"}
    for s in marks["sinks"]:
        try:
            s["flow"] = judge(s, name.get(s["site"]), op)
        except Exception:  # noqa: BLE001 - a call we cannot read: nothing to say
            s["flow"] = "unknown"
