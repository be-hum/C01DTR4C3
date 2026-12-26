"""Human gate decisions (SPEC 13.3). Two ways in: `vh gate` in a terminal, and the word a human types in the session.

The second one is read by the UserPromptSubmit hook. That event also fires when a background agent reports back or another
session sends a message, and it has no field for the origin. Such text arrives inside a frame (`<task-notification>...`, seen
live 2026-12-23), so only a prompt that is the decision word and nothing around it counts. Standard library only: the hook runs under the system Python.
"""
from __future__ import annotations

import getpass
import re

from vh.graph.state import Layout, active_run, load
from vh.ids import utc_now
from vh.jsonio import sha256_file, write_json


class Refused(RuntimeError):
    """A request the runner declines (wrong node, other run active, ...). Message is user-facing."""


def write_decision(layout: Layout, run_id: str, gate: str, decision: str, note: str | None, user: str) -> dict:
    """Record a human gate decision bound to the exact review the human saw (SPEC 13.3)."""
    if decision not in ("approve", "reject"):
        raise Refused("decision must be approve or reject")
    s = load(layout, run_id)
    p = s.get("pending") or {}
    if p.get("kind") != "gate" or p.get("gate") != gate:
        raise Refused(f"run {run_id} is not waiting at {gate} (node={s['node']}, status={s['status']})")
    review = layout.abs(p["review"])
    sha = sha256_file(review)
    if sha != p["review_sha256"]:
        raise Refused("review.md changed since vh showed it; run vh next to regenerate it")
    rec = {"decision": decision, "note": note or "", "review_sha256": sha, "at": utc_now(), "user": user}
    write_json(layout.abs(p["dir"]) / "decision.json", rec)
    return {"run": run_id, "gate": gate, "decision": decision, "path_id": s["current"]["path_id"]}


# The whole prompt must be the decision; a sentence that merely contains such a word is an ordinary prompt.
ANSWER = re.compile(r"/?(accept|approve|reject|\uc2b9\uc778|\uac70\uc808)(?:[ \t]*(?::|[ \t])[ \t]*(\S[^\n]{0,499}))?", re.IGNORECASE)
DECISION = {"accept": "approve", "approve": "approve", "\uc2b9\uc778": "approve", "reject": "reject", "\uac70\uc808": "reject"}


def answer(layout: Layout, prompt: str) -> str | None:
    """Record the decision a human typed. None: the prompt is no decision. Raises Refused when no gate is waiting."""
    mt = ANSWER.fullmatch(prompt.strip())
    if mt is None:
        return None
    rid = active_run(layout)
    if not rid:
        raise Refused("no active run, so there is no gate to answer")
    s = load(layout, rid)
    p = s.get("pending") or {}
    if s.get("status") != "awaiting_gate" or p.get("kind") != "gate":
        raise Refused(f"run {rid} is not waiting at a gate (node {s['node']}, {s['status']}); nothing was recorded")
    if (layout.abs(p["dir"]) / "decision.json").exists():
        raise Refused(f"{p['gate']} of {s['current']['path_id']} is already decided; nothing was changed")
    r = write_decision(layout, rid, p["gate"], DECISION[mt.group(1).lower()], mt.group(2), getpass.getuser())
    return (f"The human's decision is recorded by code: {r['decision']} for {r['gate']} of {r['path_id']} (run {rid}). "
            "Continue the loop with `vh next`.")
