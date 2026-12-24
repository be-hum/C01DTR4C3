"""vh tools suggest (SPEC 6.3): group run_script logs by code shape and report candidates for new fixed ops.
Reports only; promoting a pattern to ops.py is a human decision."""
from __future__ import annotations

import ast
import hashlib
from collections import defaultdict
from pathlib import Path
from typing import Any

from vh.jsonio import read_json


class _Blank(ast.NodeTransformer):
    def visit_Name(self, node: ast.Name) -> ast.AST:
        return ast.copy_location(ast.Name(id="_", ctx=node.ctx), node)

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        return ast.copy_location(ast.Constant(value="_"), node)


def shape(code: str) -> str | None:
    try:
        tree = _Blank().visit(ast.parse(code))
    except SyntaxError:
        return None
    return hashlib.sha256(ast.dump(tree, annotate_fields=False).encode()).hexdigest()[:12]


def suggest(kb: Path, min_count: int = 3) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in sorted((kb / "scripts_log").rglob("*.json")):
        rec = read_json(p)
        sh = shape(rec.get("code", ""))
        if sh:
            groups[sh].append({**rec, "_file": str(p)})
    out = []
    for sh, recs in groups.items():
        if len(recs) >= min_count:
            out.append({"shape": sh, "count": len(recs), "ok": sum(1 for r in recs if r.get("ok")),
                        "purposes": sorted({r.get("purpose", "") for r in recs})[:5],
                        "example": recs[0]["code"][:800], "files": [r["_file"] for r in recs][:10]})
    return sorted(out, key=lambda g: (-g["count"], g["shape"]))
