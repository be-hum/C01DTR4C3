"""How many lab calls an attempt has used (SPEC 11.8). Read by the lab, which stops at the limit, and by prove, which puts on
record whether the limit ended the attempt."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def spent(d: Path) -> int:
    """Calls of this attempt that ran something so far. A draft refused before it ran is not one."""
    f = d / "lab_log.jsonl"
    recs = [json.loads(x) for x in f.read_text(encoding="utf-8").splitlines()] if f.is_file() else []
    return sum(r["tool"] == "sh" or (r["tool"] == "try_poc" and "errors" not in r) or (r["tool"] == "set_scene" and "ok" in r) for r in recs)


def budget(d: Path, lab: dict[str, Any]) -> dict[str, Any]:
    n, of = spent(d), lab.get("poc_calls")
    return {"used": n, "of": of, "spent": of is not None and n >= of}
