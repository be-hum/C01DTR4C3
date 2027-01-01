"""Human gate decisions (SPEC 13.3). Two ways in: `vh gate` in a terminal, and the word a human types in the session.

The second one is read by the UserPromptSubmit hook. That event also fires when a background agent reports back or another
session sends a message, and it has no field for the origin. Such text arrives inside a frame (`<task-notification>...`, seen
live 2026-12-23), so only a prompt that is decisions and nothing around them counts. Standard library only: the hook runs under the system Python.
"""
from __future__ import annotations

import getpass
import re
from typing import Any

from vh.graph.gain import rank
from vh.graph.state import Layout, active_run, load
from vh.ids import utc_now
from vh.jsonio import read_json, sha256_file, write_json


class Refused(RuntimeError):
    """A request the runner declines (wrong node, other run active, ...). Message is user-facing."""


def open_gates(s: dict[str, Any]) -> list[dict[str, Any]]:
    """Every claim that waits for a human, the most serious first (SPEC 7.8), then the oldest: set aside while the run goes on, or the
    one the run stopped at."""
    p = s.get("pending") or {}
    here = [{"gate": p["gate"], "path_id": (s.get("current") or {}).get("path_id"), "pending": p}] if p.get("kind") == "gate" else []
    return [{"gate": w["gate"], "path_id": w["current"]["path_id"], "pending": w["pending"]}
            for w in sorted(s.get("waiting") or [], key=lambda w: rank(w["current"].get("attacker"), w["current"].get("review")))] + here


def decided(layout: Layout, g: dict[str, Any]) -> bool:
    return (layout.abs(g["pending"]["dir"]) / "decision.json").exists()


def valid_decision(layout: Layout, p: dict[str, Any]) -> str | None:
    """The human's decision about exactly the review that was shown, or None."""
    f = layout.abs(p["dir"]) / "decision.json"
    if not f.is_file():
        return None
    dec, review = read_json(f), layout.abs(p["review"])
    same = review.is_file() and dec.get("review_sha256") == p["review_sha256"] == sha256_file(review)
    return dec["decision"] if same and dec.get("decision") in ("approve", "reject") else None


def write_decision(layout: Layout, run_id: str, gate: str, decision: str, note: str | None, user: str, path_id: str | None = None) -> dict:
    """Record a human gate decision bound to the exact review the human saw (SPEC 13.3)."""
    if decision not in ("approve", "reject"):
        raise Refused("decision must be approve or reject")
    s = load(layout, run_id)
    hits = [g for g in open_gates(s) if g["gate"] == gate and path_id in (None, g["path_id"])]
    if not hits:
        raise Refused(f"run {run_id} is not waiting at {gate}{f' for {path_id}' if path_id else ''} (node={s['node']}, status={s['status']})")
    if len(hits) > 1:
        raise Refused(f"several paths wait at {gate}: name one of {', '.join(g['path_id'] for g in hits)}")
    p = hits[0]["pending"]
    review = layout.abs(p["review"])
    sha = sha256_file(review)
    if sha != p["review_sha256"]:
        raise Refused("review.md changed since vh showed it; run vh next to regenerate it")
    rec = {"decision": decision, "note": note or "", "review_sha256": sha, "at": utc_now(), "user": user}
    write_json(layout.abs(p["dir"]) / "decision.json", rec)
    return {"run": run_id, "gate": gate, "decision": decision, "path_id": hits[0]["path_id"]}


# The whole prompt must be decisions, one per line; a sentence that merely contains such a word is an ordinary prompt.
ANSWER = re.compile(r"/?(accept|approve|reject|\uc2b9\uc778|\uac70\uc808|[12](?![\d.]))(?:[ \t]*(?::|[ \t])[ \t]*(\S[^\n]{0,499}))?", re.IGNORECASE)
PATHS = re.compile(r"(p\d+(?:[ \t]*[, \t][ \t]*p\d+)*)(?:[ \t]*[:,]?[ \t]+(\S.*))?", re.IGNORECASE)
DECISION = {"accept": "approve", "approve": "approve", "\uc2b9\uc778": "approve", "reject": "reject", "\uac70\uc808": "reject", "1": "approve", "2": "reject"}
# `1` and `2`: one key, the same in either input language. Without a waiting gate they are ordinary prompts
DIGITS = re.compile(r"\s*/?[12](?![\d.])")


def _parse(prompt: str) -> list[tuple[str, list[str], str | None]] | None:
    """(decision, path ids, reason) for each line; None when any line is something else."""
    out = []
    for text in prompt.strip().splitlines():
        if not text.strip():
            continue
        mt = ANSWER.fullmatch(text.strip())
        if mt is None:
            return None
        named = PATHS.fullmatch(mt.group(2) or "")
        ids = [x.lower() for x in re.findall(r"p\d+", named.group(1), re.IGNORECASE)] if named else []
        if not named and re.match(r"p\d", mt.group(2) or "", re.IGNORECASE):  # meant as a path, but not one: never take it as a reason
            ids = [mt.group(2).split()[0]]
        out.append((DECISION[mt.group(1).lower()], ids, named.group(2) if named else None if ids else mt.group(2)))
    return out or None


def answer(layout: Layout, prompt: str) -> str | None:
    """Record the decisions a human typed. None: the prompt is no decision. Raises Refused, with nothing recorded, when one of
    them does not say clearly which waiting claim it is about."""
    asked = _parse(prompt)
    if asked is None:
        return None
    rid = active_run(layout)
    digits = DIGITS.match(prompt) is not None
    if not rid:
        if digits:
            return None
        raise Refused("no active run, so there is no gate to answer")
    s = load(layout, rid)
    gates = {g["path_id"]: g for g in open_gates(s)}
    if not gates:
        if digits:
            return None
        raise Refused(f"run {rid} is not waiting at a gate (node {s['node']}, {s['status']}); nothing was recorded")
    free = [pid for pid, g in gates.items() if not decided(layout, g)]
    todo: dict[str, tuple[str, str | None]] = {}
    for decision, ids, note in asked:
        if not ids:
            if len(asked) > 1 or len(free) > 1:
                raise Refused(f"several claims wait ({', '.join(free)}): name the path, for example `accept {(free or list(gates))[0]}`; "
                              "nothing was recorded")
            ids = free or list(gates)[:1]
        for pid in ids:
            if pid not in gates:
                raise Refused(f"{pid} is not waiting at a gate (waiting: {', '.join(gates)}); nothing was recorded")
            if pid not in free:
                raise Refused(f"{gates[pid]['gate']} of {pid} is already decided; nothing was changed")
            if pid in todo:
                raise Refused(f"{pid} is named twice; nothing was recorded")
            todo[pid] = (decision, note)
    for pid in todo:
        p = gates[pid]["pending"]
        if sha256_file(layout.abs(p["review"])) != p["review_sha256"]:
            raise Refused(f"the review of {pid} changed since vh showed it; run vh next to regenerate it. Nothing was recorded")
    done = [write_decision(layout, rid, gates[pid]["gate"], d, note, getpass.getuser(), pid) for pid, (d, note) in todo.items()]
    return ("The human's decision is recorded by code: "
            + ", ".join(f"{r['decision']} for {r['gate']} of {r['path_id']}" for r in done)
            + f" (run {rid}). Continue the loop where you are, with `vh next` if it had stopped.")
