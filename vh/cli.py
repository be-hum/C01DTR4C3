"""`vh` command line (SPEC 14.2). Every command prints one JSON line; exit 0 ok, 1 refused/failed, 2 usage."""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path
from typing import Any

from vh import config
from vh.graph import runner
from vh.graph.state import Layout, active_run, find_root
from vh.jsonio import line


def _out(obj: dict[str, Any], code: int = 0) -> int:
    print(line(obj))
    return code


def _run_id(layout: Layout, given: str | None) -> str:
    rid = given or active_run(layout)
    if not rid:
        raise runner.Refused("no --run given and no active run (runs/ACTIVE)")
    if not layout.state_file(rid).is_file():
        raise runner.Refused(f"unknown run {rid}")
    return rid


def cmd_run(layout: Layout, a: argparse.Namespace) -> dict:
    try:
        cfg = config.load(layout.root, a.mode or os.environ.get("COLDTRACE_MODE") or config.DEFAULT_MODE)
    except ValueError as exc:
        raise runner.Refused(str(exc)) from exc
    meta = {"vendor": a.vendor, "platform": a.platform, "product": a.product, "version": a.version,
            "target": a.target, "launch": a.launch}
    return runner.create_run(layout, cfg, Path(a.binary), meta, force_switch=a.force_switch)


def cmd_gate(layout: Layout, a: argparse.Namespace) -> dict:
    """Human only. Needs a real terminal and the typed run/path, besides the hook that blocks agents (SPEC 13)."""
    rid = _run_id(layout, a.run)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise runner.Refused("vh gate needs an interactive terminal: run it yourself in a separate terminal")
    st = runner.status(layout, rid)
    hits = [w for w in st["waiting"] if w["gate"] == a.gate and a.path in (None, w["path_id"])]
    if not hits:
        raise runner.Refused(f"run {rid} is not waiting at {a.gate}" + (f" for {a.path}" if a.path else ""))
    if len(hits) > 1:
        raise runner.Refused(f"several paths wait at {a.gate}: add --path with one of {', '.join(w['path_id'] for w in hits)}")
    pid = hits[0]["path_id"]
    print(f"review: {layout.abs(hits[0]['review'])}", file=sys.stderr)
    want = f"{rid}/{pid}"
    typed = input(f"type '{want}' to {a.decision} {a.gate}: ").strip()
    if typed != want:
        raise runner.Refused("confirmation did not match; nothing recorded")
    return runner.write_decision(layout, rid, a.gate, a.decision, a.note, getpass.getuser(), pid)


def cmd_ghidra(layout: Layout, a: argparse.Namespace) -> dict:
    from vh.ghidra import manage
    from vh.ghidra.rpc import RpcError

    try:
        if a.action == "status":
            return {"ok": True, **manage.status(layout)}
        if a.action == "stop":
            return {"ok": True, **manage.stop(layout)}
        rid = _run_id(layout, a.run)
        st = runner.load(layout, rid)
        if not st["target"].get("programs"):
            raise runner.Refused(f"run {rid} has no classified programs yet; run vh next first")
        return {"ok": True, **manage.start(layout, runner.run_config(layout, rid), manage.project_for(layout, st["target"]["programs"]))}
    except RpcError as exc:
        raise runner.Refused(str(exc)) from exc


def cmd_eval(layout: Layout, a: argparse.Namespace) -> dict:
    """Scores existing runs; the table goes to stderr so stdout stays one JSON line."""
    from vh import evalh

    try:
        res, txt = evalh.report(layout, a.case)
    except evalh.CaseError as exc:
        raise runner.Refused(str(exc)) from exc
    print(txt, file=sys.stderr, end="")
    return res


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vh", description="ColdTrace graph runner")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="create a run for a binary or firmware image")
    r.add_argument("binary")
    for k in ("vendor", "platform", "product", "version"):
        r.add_argument(f"--{k}")
    r.add_argument("--target", help="executable inside a firmware image (resolves ambiguity)")
    r.add_argument("--launch", help="fixed launch.json, overrides poc_writer's launch (fixtures)")
    r.add_argument("--force-switch", action="store_true")
    r.add_argument("--mode", help=f"{' or '.join(config.MODES)} (default: COLDTRACE_MODE, else {config.DEFAULT_MODE})")

    for name in ("next", "status", "replay"):
        sp = sub.add_parser(name)
        sp.add_argument("--run")
        if name == "next":
            sp.add_argument("--before-window", action="store_true", help="nobody sees the answer: what it explains is explained again")

    c = sub.add_parser("commit")
    c.add_argument("node")
    c.add_argument("--run")

    g = sub.add_parser("gate", help="human only: approve or reject a gate")
    g.add_argument("decision", choices=("approve", "reject"))
    g.add_argument("gate", choices=("gate1", "gate2"))
    g.add_argument("--run", required=True)
    g.add_argument("--path", help="which claim, when several wait at this gate")
    g.add_argument("--note")

    gh = sub.add_parser("ghidra")
    gh.add_argument("action", choices=("start", "stop", "status"))
    gh.add_argument("--run")
    e = sub.add_parser("eval", help="score existing runs against eval/cases, stage by stage")
    which = e.add_mutually_exclusive_group()
    which.add_argument("--case")
    which.add_argument("--all", action="store_true", help="every case (the default)")
    t = sub.add_parser("tools")
    t.add_argument("action", choices=("suggest",))
    return p


HANDLERS = {
    "run": cmd_run,
    "next": lambda L, a: runner.next_(L, _run_id(L, a.run), seen=not a.before_window),
    "commit": lambda L, a: runner.commit(L, _run_id(L, a.run), a.node),
    "status": lambda L, a: runner.status(L, _run_id(L, a.run)),
    "replay": lambda L, a: runner.replay(L, _run_id(L, a.run)),
    "gate": cmd_gate,
    "ghidra": cmd_ghidra,
    "eval": cmd_eval,
    "tools": lambda L, a: {"ok": True, "candidates": __import__("vh.tools_suggest", fromlist=["suggest"]).suggest(L.kb)},
}


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    layout = Layout(find_root())
    try:
        res = HANDLERS[a.cmd](layout, a)
    except runner.Refused as exc:
        return _out({"ok": False, "error": str(exc)}, 1)
    except runner.StateLocked as exc:
        return _out({"ok": False, "error": "state_locked", "run": str(exc)}, 1)
    except runner.GraphError as exc:
        return _out({"ok": False, "error": "graph_error", "detail": str(exc)}, 1)
    code = 1 if res.get("ok") is False or res.get("action") == "error" else 0
    return _out(res, code)


if __name__ == "__main__":
    sys.exit(main())
