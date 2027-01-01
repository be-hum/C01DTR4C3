"""Related past records for `reason` (SPEC 12.3): scored by code, at most 5, each one short."""
from __future__ import annotations

from typing import Any

from vh.graph.state import Layout
from vh.jsonio import read_json

LIMIT, WHY_CHARS = 5, 240


def sink_name(sink: str | None) -> str | None:
    """`memcpy@prog!0x...` -> `memcpy`"""
    return sink.split("@", 1)[0] if sink else None


def score(rec: dict[str, Any], key: dict[str, Any]) -> int:
    same = lambda k: bool(key.get(k)) and rec.get(k) == key.get(k)  # noqa: E731 - unknown never equals unknown
    return (3 * bool(set(rec.get("fn_hashes") or []) & set(key["fn_hashes"])) + 2 * same("sink")
            + 2 * (rec.get("cwe") in key["cwes"] and rec.get("cwe") is not None) + same("vendor") + same("platform"))


def related(layout: Layout, state: dict[str, Any]) -> list[dict[str, Any]]:
    cur, t = state["current"], state["target"]
    path = cur["path"]
    key = {"fn_hashes": path.get("fn_hashes", []), "sink": sink_name(path.get("sink")),
           "cwes": path.get("sink_cwe") or [], "vendor": t.get("vendor"), "platform": t.get("platform")}
    found = []
    for p in (layout.kb / "records").glob("*/*/*.json"):
        r = read_json(p)
        if r.get("verdict") == "error" or (r["run_id"], r["path_id"]) == (state["run_id"], cur["path_id"]):
            continue
        # Only what is about this code or this product: the same name of a library function says nothing about another
        # program, and what was found there stays there.
        about = (set(r.get("fn_hashes") or []) & set(key["fn_hashes"]) or r.get("run_id") == state["run_id"]
                 or (t.get("product") and r.get("product") == t.get("product")))
        n = score(r, key) if about else 0
        if n:
            found.append((n, r.get("at") or "", r["run_id"], r["path_id"], r))
    found.sort(key=lambda x: x[:4], reverse=True)
    return [{"run_id": r["run_id"], "path_id": r["path_id"], "verdict": r["verdict"], "stage": r["stage"],
             "cwe": r.get("cwe"), "sink": r.get("sink"), "score": n,
             "same_functions": sorted(set(r.get("fn_hashes") or []) & set(key["fn_hashes"])) != [],
             "why": (r.get("why") or "")[:WHY_CHARS]} for n, _, _, _, r in found[:LIMIT]]
