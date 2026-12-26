"""The only writer of kb/ (SPEC 12). Every operation is an idempotent overwrite keyed by run/path or fn_hash."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from vh.graph.state import Layout
from vh.jsonio import read_json, write_json
from vh.kb import watch

UNKNOWN = "_unknown"


def _seg(v: str | None) -> str:
    v = (v or "").strip()
    if not v or "/" in v or v.startswith("."):
        return UNKNOWN
    return v


# ---- function summaries ------------------------------------------------------------------------------------------
def summary_path(layout: Layout, fn_hash: str) -> Path:
    return layout.kb / "fn_summaries" / f"{fn_hash}.json"


def has_summary(layout: Layout, fn_hash: str) -> bool:
    return summary_path(layout, fn_hash).is_file()


def save_summary(layout: Layout, summary: dict[str, Any], provenance: dict[str, Any],
                 note: dict[str, Any] | None = None) -> None:
    """`note` is the summarize agent's free note for the whole batch. It is stored so that a later run that reuses
    the summary still gets it (bundles.prior_notes); it is never a fact."""
    write_json(summary_path(layout, summary["fn_hash"]), {"summary": summary, "from": provenance, "note": note})


# ---- records / pending / patterns ---------------------------------------------------------------------------------
def record_path(layout: Layout, vendor: str | None, platform: str | None, run_id: str, path_id: str,
                part: str | None = None) -> Path:
    return layout.kb / "records" / _seg(vendor) / _seg(platform) / f"{run_id}-{path_id}{f'-{part}' if part else ''}.json"


def pending_path(layout: Layout, run_id: str, path_id: str) -> Path:
    return layout.kb / "pending" / f"{run_id}-{path_id}.json"


def write_pending(layout: Layout, run_id: str, path_id: str, proposal: dict[str, Any], source: str) -> None:
    write_json(pending_path(layout, run_id, path_id),
               {"run_id": run_id, "path_id": path_id, "proposal": proposal, "source": source})


def _apply_pending(layout: Layout, run_id: str, path_id: str) -> None:
    p = pending_path(layout, run_id, path_id)
    if not p.is_file():
        return  # already applied (idempotent re-run) or recorder wrote none
    pend = read_json(p)
    prop = pend["proposal"]
    target = layout.kb / "patterns" / _seg(prop.get("vendor")) / f"{_seg(prop.get('platform'))}.json"
    data = read_json(target) if target.is_file() else {"patterns": {}}
    key = f"{prop.get('cwe')}|{prop.get('sink')}|{prop['outcome']}"
    entry = data["patterns"].setdefault(key, {"cwe": prop.get("cwe"), "sink": prop.get("sink"),
                                              "outcome": prop["outcome"], "cases": []})
    case = {"run_id": run_id, "path_id": path_id, "why": prop["why"]}
    if all((c["run_id"], c["path_id"]) != (run_id, path_id) for c in entry["cases"]):
        entry["cases"].append(case)
    entry["count"] = len(entry["cases"])
    write_json(target, data)
    for w in prop.get("watch") or []:
        watch.add(layout, {**w, "cwe": prop.get("cwe")}, f"{run_id}/{path_id}")
    p.unlink()


def _discard_pending(layout: Layout, run_id: str, path_id: str) -> None:
    p = pending_path(layout, run_id, path_id)
    if p.is_file():
        dst = layout.kb / "pending" / "rejected" / p.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.replace(p, dst)


def execute(layout: Layout, task: dict[str, Any]) -> None:
    op = task["op"]
    if op == "record":
        rec = {k: v for k, v in task.items() if k != "op"}
        write_json(record_path(layout, task.get("vendor"), task.get("platform"), task["run_id"], task["path_id"],
                               task.get("part")), rec)
    elif op == "apply_pending":
        _apply_pending(layout, task["run_id"], task["path_id"])
    elif op == "discard_pending":
        _discard_pending(layout, task["run_id"], task["path_id"])
    else:
        raise ValueError(f"unknown kb task {op}")
