"""Viewpoints besides "does input reach a dangerous call" (SPEC 9.3.1).

A viewpoint is three things, all in this file or named here:
- how it finds its places in the program (`find_*`): one entry per place, shaped like a sink, plus `view` and `spots`
- how many places it gets in the queue (`enumerate.views`), on top of `max_paths`, so it never pushes a call out
- the question reason works from (`QUESTION`), because the one about a dangerous call does not fit

Paths from input, ranking and all later nodes are the same for every viewpoint.

`write`: memory is written further than its size. Places are functions with a loop that writes at a moving address
(ghidra/loop_writes.py), unless every such loop counts between constants, and reads into memory outside the stack
whose length is not constant (stack buffers are sinks already, read_bounds.py). Names of functions play no part in it
except for the reads.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any

Op = Callable[..., Any]
BATCH = 50  # functions per request to the service: it answers nobody else meanwhile
MAX_SPOTS = 12  # listed per function

QUESTION = {
    "write": "Can input make this function write outside the memory it writes to? `spots` lists writes that a loop "
             "repeats while the address moves, or a read whose length is computed. For each: where was the memory "
             "allocated and what decided its size; what stops the writing (`limit`: `none` = code found no comparison "
             "with the position, so only the data ends it; `value` = compared with a computed value); do size and "
             "stop come from the same number, and do they agree when a byte needs more than one place in the output, "
             "at the terminating zero, when the number is negative or wraps, and on a second round? Size and stop are "
             "often set by different functions: read the callers as well. A loop that input cannot lengthen, or whose "
             "stop holds for every input, is no defect.",
}
# how suspicious a place is: input chooses the bytes and nothing compares the position; the rest is `value`
RISK = {("none", "data"): 0.9, ("none", "const"): 0.6, ("value", "data"): 0.6, ("value", "const"): 0.5}


def find_writes(program: dict[str, Any], marks: dict[str, Any], op: Op) -> list[dict[str, Any]]:
    """One entry per function: whoever examines one of its writes reads the others as well."""
    spots: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ids = [f["id"] for f in program["functions"] if not f["is_thunk"]]
    for i in range(0, len(ids), BATCH):
        for fn, writes in op("loop_writes", fns=ids[i:i + BATCH]).items():
            spots[fn] += [{**w, "kind": "loop_write"} for w in writes if w["limit"] != "const"]
    for r in marks.get("open_reads", []):
        spots[r["fn"]].append({"at": r["site"], "kind": r["rule"], "limit": "value", "value": "data"})
    out = []
    for fn, found in sorted(spots.items()):
        found.sort(key=lambda w: (-RISK[w["limit"], w["value"]], w["at"]))
        if found:
            first = found[0]
            out.append({"fn": fn, "site": first["at"], "rule": first["kind"], "callee": None, "via": "view",
                        "cwe": ["CWE-787"], "risk": RISK[first["limit"], first["value"]], "spots": found[:MAX_SPOTS]})
    return out


FIND = {"write": find_writes}


def find(cfg: dict[str, Any], program: dict[str, Any], marks: dict[str, Any], op: Op) -> list[dict[str, Any]]:
    """The places of every viewpoint that is on."""
    on = [name for name, places in (cfg["enumerate"].get("views") or {}).items() if int(places) > 0]
    return [{**s, "view": name} for name in on for s in FIND[name](program, marks, op)]
