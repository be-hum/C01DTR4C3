"""kb/watchlist.yaml: functions that finished runs found worth looking at, next to the built-in rules (SPEC 12.4).

An entry gets in only with a lesson that a human accepted at gate2. The file may be edited by hand, so every entry is
checked again before use; a bad one is skipped and reported, and never stops a run.
"""
from __future__ import annotations

import re
from typing import Any, Callable

import yaml

from vh.graph.state import Layout
from vh.jsonio import read_json, write_text

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")
CWE = re.compile(r"CWE-[0-9]{1,5}")
MAX_ARG = 15
RISK = 0.8  # like memcpy; not the model's to choose
HEAD = """\
# 지난 실행에서 배운 "봐야 할 함수". 관문 2에서 승인한 것만 저장되고, 다음 실행부터 후보로 올라갑니다.
# 직접 고치거나 지워도 됩니다. 파일을 지우면 기본 목록만 씁니다.
#   function: 외부 함수 이름, cwe: 의심할 약점, arg: 위험을 좌우하는 인자의 위치(0부터, 모르면 null), why: 이유, from: 배운 실행
"""


def path(layout: Layout) -> Any:
    return layout.kb / "watchlist.yaml"


def problem(e: Any) -> str | None:
    if not isinstance(e, dict):
        return "not an entry"
    if not isinstance(e.get("function"), str) or not NAME.fullmatch(e["function"]):
        return "function is not a function name"
    if not isinstance(e.get("cwe"), str) or not CWE.fullmatch(e["cwe"]):
        return "cwe is not like CWE-114"
    arg = e.get("arg")
    if arg is not None and (type(arg) is not int or not 0 <= arg <= MAX_ARG):
        return f"arg is not a position from 0 to {MAX_ARG}"
    return None


def load(layout: Layout) -> tuple[list[dict[str, Any]], list[str]]:
    """(usable entries, one per function; what was skipped and why)"""
    p = path(layout)
    if not p.is_file():
        return [], []
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or []
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        return [], [f"{p.name} cannot be read: {str(exc).splitlines()[0]}"]
    if not isinstance(raw, list):
        return [], [f"{p.name} is not a list"]
    good: dict[str, dict[str, Any]] = {}
    bad = []
    for i, e in enumerate(raw, 1):
        if why := problem(e):
            bad.append(f"entry {i}: {why}")
        else:
            good.setdefault(e["function"], {"function": e["function"], "cwe": e["cwe"], "arg": e.get("arg"),
                                            "why": str(e.get("why") or "")[:1000]})
    return list(good.values()), bad


def add(layout: Layout, entry: dict[str, Any], source: str) -> None:
    """Appends text, so that comments and edits made by hand stay. A function that is already listed is left alone."""
    p = path(layout)
    old = p.read_text(encoding="utf-8") if p.is_file() else HEAD
    if problem(entry) or entry["function"] in {e["function"] for e in load(layout)[0]}:
        return
    item = yaml.safe_dump([{**{k: entry.get(k) for k in ("function", "cwe", "arg", "why")}, "from": source}],
                          allow_unicode=True, sort_keys=False, width=120)
    write_text(p, old.rstrip("\n") + "\n" + item)


def listed(rules: dict[str, Any], layout: Layout) -> set[str]:
    return {n for kind in rules["index"].values() for n in kind} | {e["function"] for e in load(layout)[0]}


def candidates(layout: Layout, run_id: str, nodes: list[str], defect_site: str | None, rules: dict[str, Any]) -> list[str]:
    """Imported functions that neither list has, called where the defect is or on its path; the one at the defect first."""
    p = layout.run_dir(run_id) / "program.json"
    calls = [e for e in (read_json(p)["callgraph"] if p.is_file() else [])
             if e["kind"] in ("external", "cross_binary") and NAME.fullmatch(e.get("callee_name") or "")]
    at = [e for e in calls if e["site"] == defect_site]
    near = {*nodes, *(e["caller"] for e in at)}
    known = listed(rules, layout)
    names = [e["callee_name"] for e in at] + sorted({e["callee_name"] for e in calls if e["caller"] in near})
    return list(dict.fromkeys(n for n in names if n not in known))[:100]


def mark(marks: dict[str, Any], callgraph: list[dict[str, Any]], entries: list[dict[str, Any]],
         sink_facts: Callable[[list[str]], dict[str, list[dict[str, Any]]]] | None) -> None:
    """Adds direct calls of the listed functions to `marks`. After the built-in rules and apart from them (no wrappers), so
    that what those find stays exactly as it was."""
    by_name = {e["function"]: e for e in entries}
    have = {s["site"] for s in marks["sinks"]} | {s["site"] for s in marks["safe"]}
    calls = [c for c in callgraph if c["kind"] in ("external", "cross_binary") and c.get("callee_name") in by_name
             and c["site"] not in have]
    facts = sink_facts(sorted({c["site"] for c in calls})) if calls and sink_facts else {}
    for c in calls:
        e = by_name[c["callee_name"]]
        sink = {"fn": c["caller"], "site": c["site"], "rule": e["function"], "callee": c["callee"], "via": "import",
                "cwe": [e["cwe"]], "risk": RISK, "learned": e["why"]}
        args = facts.get(c["site"]) or []
        lit = args[e["arg"]].get("literal") if e["arg"] is not None and e["arg"] < len(args) else None
        if lit is None:
            marks["sinks"].append(sink)
        else:
            marks["safe"].append({**sink, "why": f"constant argument {lit[:60]!r}"})
