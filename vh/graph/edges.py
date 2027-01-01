"""The transition table (SPEC 7.2). The only definition of flow.

Guards are pure functions of (state, body, cfg): `body` is the finished node's output body (for LLM nodes with
vh-computed facts under `_vh`, for gates `{"decision": ...}`, for a give-up commit `{"commit_failed": true}`).
Exactly one guard must hold for a finished node; anything else is a GraphError.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

State = dict[str, Any]
Body = dict[str, Any]
Guard = Callable[[State, Body, dict], bool]

# ---- node catalogue ---------------------------------------------------------------------------------------------
NODE_KIND: dict[str, str] = {
    "classify": "code", "ingest": "code", "mark": "code", "enumerate": "code", "coverage": "code", "survey": "main",
    "order": "main",
    "screen": "llm", "summarize": "llm", "reason": "llm",
    "check": "code", "emulate": "code", "steer": "main", "handoff": "code",
    "dup_checker": "llm", "gate1": "gate", "poc_writer": "llm", "normal_use": "llm",
    "prove": "code", "review": "llm", "recorder": "llm", "gate2": "gate",
}
LLM_NODES = tuple(n for n, k in NODE_KIND.items() if k == "llm")
MAIN_NODES = tuple(n for n, k in NODE_KIND.items() if k == "main")  # the Orchestrator itself answers, no subagent
GATES = tuple(n for n, k in NODE_KIND.items() if k == "gate")
RUN_SCOPE_NODES = ("classify", "ingest", "mark", "enumerate", "coverage", "survey", "order")
# node -> current.attempt key, incremented each time the node finishes (SPEC 7.2 "카운터")
COUNTER = {"check": "check", "emulate": "emu", "prove": "prove"}
AGENT_NAME = {n: n.replace("_", "-") for n in LLM_NODES}  # .claude/agents/<name>.md

SUPPORTED_FORMATS = ("elf", "pe")
PROVED = ("confirmed", "danger_possible")  # good enough to stop at: a dangerous action shown, or shown to be possible
PROVE_RETRY = ("failed", "crash_only", "launch_error")


class GraphError(RuntimeError):
    pass


@dataclass(frozen=True)
class Edge:
    id: str
    src: str
    dst: str
    guard: Guard
    effects: tuple[tuple[str, ...], ...]
    why: str


def _att(s: State, key: str) -> int:
    return s["current"]["attempt"][key]


def _cfg(c: dict, key: str) -> int:
    return c["graph"][key]


def _coverage(c: dict) -> bool:
    return c["graph"].get("coverage") is True


def _always(s: State, b: Body, c: dict) -> bool:
    return True


def _fmt(b: Body) -> str | None:
    return b.get("format")


def _refuted(b: Body, c: dict) -> bool:
    """A claim is wrong, or nothing could be verified at all. Runs made before `open_claims` existed count open claims too."""
    if not c.get("graph", {}).get("open_claims"):
        return b.get("all_verified") is False
    got = [x.get("result") for x in b.get("claims", [])]
    return "mismatch" in got or "verified" not in got


def _reproduced(b: Body) -> bool:
    return (b.get("repro") or {}).get("reproduced") is True


def _was_reproduced(s: State) -> bool:
    return bool((s.get("current") or {}).get("reproduced"))


def _other(b: Body) -> bool:
    """The proof worked, but through another defect than the hypothesis: that one has not been looked up yet."""
    return b.get("verdict") in PROVED and bool(b.get("other_defect"))


def _proved_other(s: State) -> bool:
    return bool((s.get("current") or {}).get("other_defect"))


def _reviews(s: State, b: Body, c: dict) -> bool:
    """A proof code confirmed: a model that did not write it says what it rests on, before the Orchestrator judges. Not for a
    claim that is rated as at most stopping the program: the call would cost time and change nothing about what is critical."""
    gains = ((s.get("current") or {}).get("attacker") or {}).get("gains")
    return (c["graph"].get("review") is True and b.get("verdict") == "confirmed" and not _other(b)
            and gains not in ("stop", "none"))


def _at_its_end(b: Body) -> bool:
    """The defect does all it can do (the service is gone) and that was shown: trying again cannot raise the verdict."""
    return b.get("effect_shown") is True


def _compare(b: Body) -> bool:
    """The proof will rest on something the attacker brought back: first someone tries to get it without the defect."""
    return (b.get("_vh") or {}).get("normal_use") == "needed"


def _known_here(b: Body) -> bool:
    return bool((b.get("_vh") or {}).get("same_as"))


def _steer(c: dict) -> bool:
    """The Orchestrator judges between hypothesis and proof. Runs made before the setting existed go on without it."""
    return c["graph"].get("steer") is True


def _kept(s: State) -> dict[str, Any] | None:
    """The version of the hypothesis that had passed when the Orchestrator asked again."""
    return (s.get("current") or {}).get("kept")


def _stages(c: dict) -> bool:
    """The Orchestrator also judges refuted hypotheses, proofs and notes, where code used to count tries (SPEC 7.6)."""
    return _steer(c) and c["graph"].get("stages") is True


def _proof(s: State) -> bool:
    """The Orchestrator went back from a proof: that one stands if nothing better comes."""
    return bool((s.get("current") or {}).get("proof"))


def _asks(b: Body) -> bool:
    return b.get("commit_failed") is not True and b.get("choice") in ("ask", "fix_repro")


def _chose(b: Body, choice: str) -> bool:
    return b.get("commit_failed") is not True and b.get("choice") == choice


def _deeper(s: State, b: Body, stage: str) -> bool:
    """An effect was shown, and the same path goes on to find out what can be done with it."""
    return _chose(b, "deeper") and _at(s, stage)


def _goes(b: Body) -> bool:
    return b.get("commit_failed") is True or b.get("choice") == "go_on"


def _at(s: State, stage: str) -> bool:
    return s["current"].get("stage") == stage


def _withdrawn(s: State) -> bool:
    return _at(s, "no_issue")


def _out(s: State) -> bool:
    """What the hypothesis stage handed in last cannot go to the proof: code refuted it and vh did not reproduce it."""
    return bool(s["current"].get("refuted"))


def _kept_seen(s: State) -> bool:
    return bool((_kept(s) or {}).get("reproduced"))


def _waiting(s: State) -> bool:
    """Claims set aside at a gate: the run cannot end before a human has answered them."""
    return bool(s.get("waiting"))


def _surveys(s: State, b: Body, c: dict) -> bool:
    """Once per run, when places were left out; never in a run that was told to look at one call only."""
    return (_stages(c) and c["graph"].get("N_SURVEY", 0) > 0 and not s.get("surveyed") and not c.get("enumerate", {}).get("only_sink")
            and bool((b.get("sinks") or {}).get("missed") or s.get("unopened")))


def _orders(s: State, b: Body, c: dict) -> bool:
    """Once per run, when the queue has just been made: only that output of enumerate carries `queue`."""
    return (_stages(c) and c["graph"].get("N_FIRST", 0) > 0 and not c.get("enumerate", {}).get("only_sink")
            and len(b.get("queue") or []) > 1)


def _screens(s: State, b: Body, c: dict) -> bool:
    """A cheap model reads the next path first (SPEC 11.15). Not a path a model already asked for, and each path only once."""
    nxt = b.get("next")
    return (c["graph"].get("screen") is True and nxt is not None and not nxt.get("focus") and not nxt.get("screened")
            and not c.get("enumerate", {}).get("only_sink"))


# ---- the table ---------------------------------------------------------------------------------------------------
_ROWS: list[tuple[str, str, str, Guard, tuple[tuple[str, ...], ...], str]] = [
    ("E01", "START", "classify", _always, (), "start"),
    ("E02", "classify", "END", lambda s, b, c: _fmt(b) not in SUPPORTED_FORMATS,
     (("finish", "unsupported"),), "unsupported format"),
    ("E03", "classify", "ingest", lambda s, b, c: _fmt(b) in SUPPORTED_FORMATS and b.get("ambiguous") is False,
     (("set_target",),), "supported format"),
    ("E29", "classify", "END", lambda s, b, c: _fmt(b) in SUPPORTED_FORMATS and b.get("ambiguous") is True,
     (("finish", "ask_user"),), "target executable ambiguous"),
    ("E04", "ingest", "mark", _always, (), "ingested"),
    ("E05", "mark", "enumerate", _always, (), "marked"),
    ("E06", "enumerate", "summarize", lambda s, b, c: b.get("next") is not None and bool(b.get("missing")) and not _orders(s, b, c)
     and not _screens(s, b, c),
     (("pop_path",),), "next path has unsummarized functions"),
    ("E07", "enumerate", "reason", lambda s, b, c: b.get("next") is not None and b.get("missing") == [] and not _orders(s, b, c)
     and not _screens(s, b, c),
     (("pop_path",),), "next path fully summarized"),
    ("E96", "enumerate", "screen", lambda s, b, c: _screens(s, b, c) and not _orders(s, b, c), (("pop_path",),),
     "a cheap model reads the next path first"),
    # "later" puts the path at the end of the queue. It is not dropped: it gets the full hypothesis stage when its turn comes.
    ("E97", "screen", "summarize", lambda s, b, c: b.get("look") == "now" and bool(s["current"]["missing_summaries"]), (),
     "worth the hypothesis stage now"),
    ("E98", "screen", "reason", lambda s, b, c: b.get("look") == "now" and not s["current"]["missing_summaries"], (),
     "worth the hypothesis stage now"),
    ("E99", "screen", "enumerate", lambda s, b, c: b.get("look") == "later", (("postpone",),), "put off to the end of the queue"),
    ("E86", "enumerate", "order", _orders, (("take_queue",),), "queue made, the Orchestrator looks at what comes first"),
    ("E87", "order", "enumerate", _always, (("order",),), "order of the queue settled"),
    # E08 is kept for runs created before `coverage` existed: their frozen config has no graph.coverage (vh replay)
    ("E08", "enumerate", "END", lambda s, b, c: "next" in b and b["next"] is None and not _coverage(c) and not _waiting(s),
     (("take_queue",), ("finish", "done")), "path queue empty"),
    ("E34", "enumerate", "coverage", lambda s, b, c: "next" in b and b["next"] is None and _coverage(c),
     (("take_queue",),), "path queue empty, measure coverage"),
    ("E35", "coverage", "END", lambda s, b, c: not _surveys(s, b, c) and not _waiting(s), (("set_coverage",), ("finish", "done")), "coverage measured"),
    ("E70", "coverage", "survey", _surveys, (("set_coverage",),), "places were left out, the Orchestrator looks at which"),
    ("E71", "survey", "enumerate", lambda s, b, c: bool((b.get("_vh") or {}).get("follow_up")), (("survey",),),
     "the Orchestrator adds places"),
    ("E72", "survey", "END", lambda s, b, c: not (b.get("_vh") or {}).get("follow_up") and not _waiting(s), (("survey",), ("finish", "done")),
     "nothing added"),
    # Claims set aside at a gate. Only the runner says "wait", and it takes a claim up again only with a human's decision.
    ("E80", "gate1", "enumerate", lambda s, b, c: b.get("decision") == "wait", (("set_aside",),), "waits for a human, the run goes on"),
    ("E81", "gate2", "enumerate", lambda s, b, c: b.get("decision") == "wait", (("set_aside",),), "waits for a human, the run goes on"),
    ("E82", "enumerate", "gate1", lambda s, b, c: b.get("answered") == "gate1", (("take_up",),), "a human answered"),
    ("E83", "enumerate", "gate2", lambda s, b, c: b.get("answered") == "gate2", (("take_up",),), "a human answered"),
    ("E84", "coverage", "enumerate", lambda s, b, c: not _surveys(s, b, c) and _waiting(s), (("set_coverage",),),
     "coverage measured, claims still wait for a human"),
    ("E85", "survey", "enumerate", lambda s, b, c: not (b.get("_vh") or {}).get("follow_up") and _waiting(s), (("survey",),),
     "nothing added, claims still wait for a human"),
    ("E09", "summarize", "reason", lambda s, b, c: b["_vh"]["missing"] == [],
     (("set_missing",),), "all summaries present"),
    ("E30", "summarize", "summarize", lambda s, b, c: bool(b["_vh"]["missing"]),
     (("set_missing",),), "summaries still missing"),
    ("E10", "reason", "enumerate", lambda s, b, c: b.get("verdict") == "no_issue" and not _steer(c),
     (("record", "no_issue"),), "no_issue"),
    ("E41", "reason", "steer", lambda s, b, c: b.get("verdict") == "no_issue" and _steer(c),
     (("stage", "no_issue"),), "no_issue, the Orchestrator judges"),
    ("E11", "reason", "check", lambda s, b, c: b.get("verdict") == "hypothesis" and not _known_here(b), (), "hypothesis"),
    ("E40", "reason", "enumerate", lambda s, b, c: b.get("verdict") == "hypothesis" and _known_here(b) and not _kept(s)
     and not _proof(s), (("record", "same_defect"),), "this run already dealt with that defect"),
    ("E57", "reason", "recorder", lambda s, b, c: b.get("verdict") == "hypothesis" and _known_here(b) and not _kept(s) and _proof(s),
     (("restore_proof", "known"),), "after a proof it named a defect already dealt with: the proof stands"),
    ("E42", "reason", "handoff", lambda s, b, c: b.get("verdict") == "hypothesis" and _known_here(b) and bool(_kept(s)),
     (("restore", "known"),), "asked again, it named a defect already dealt with: the earlier version goes on"),
    ("E12", "check", "emulate", lambda s, b, c: not _refuted(b, c), (("note_check",),), "no claim refuted"),
    ("E36", "check", "handoff", lambda s, b, c: _refuted(b, c) and _reproduced(b) and not _steer(c),
     (("note_check",), ("grade_hint",)), "claims do not hold, but vh reproduced it"),
    ("E43", "check", "steer", lambda s, b, c: _refuted(b, c) and _reproduced(b) and _steer(c),
     (("note_check",), ("grade_hint",), ("stage", "hypothesis")), "claims do not hold, but vh reproduced it; the Orchestrator judges"),
    ("E13", "check", "reason",
     lambda s, b, c: _refuted(b, c) and not _reproduced(b) and not _stages(c) and _att(s, "check") < _cfg(c, "N_CHECK"),
     (("feedback", "check"),), "claim mismatch, retry"),
    ("E14", "check", "enumerate",
     lambda s, b, c: _refuted(b, c) and not _reproduced(b) and not _stages(c) and _att(s, "check") >= _cfg(c, "N_CHECK")
     and not _kept(s),
     (("record", "rejected"),), "claim mismatch, attempts exhausted"),
    ("E44", "check", "handoff",
     lambda s, b, c: _refuted(b, c) and not _reproduced(b) and not _stages(c) and _att(s, "check") >= _cfg(c, "N_CHECK")
     and bool(_kept(s)), (("restore", "check"),), "claim mismatch, attempts exhausted: the earlier version goes on"),
    ("E52", "check", "steer", lambda s, b, c: _refuted(b, c) and not _reproduced(b) and _stages(c),
     (("note_check",), ("refuted", "check"), ("stage", "hypothesis")), "claim mismatch, the Orchestrator finds out why"),
    ("E15", "emulate", "handoff", lambda s, b, c: b.get("result") in ("local_trigger", "not_emulatable") and not _steer(c),
     (("grade_hint",),), "local trigger or not emulatable"),
    ("E37", "emulate", "handoff", lambda s, b, c: b.get("result") == "no_trigger" and _was_reproduced(s) and not _steer(c),
     (("grade_hint",),), "no trigger in emulation, but vh reproduced it"),
    ("E45", "emulate", "steer", lambda s, b, c: _steer(c) and (b.get("result") in ("local_trigger", "not_emulatable")
                                                               or b.get("result") == "no_trigger" and _was_reproduced(s)),
     (("grade_hint",), ("stage", "hypothesis")), "nothing refuted it, the Orchestrator judges"),
    ("E16", "emulate", "reason",
     lambda s, b, c: b.get("result") == "no_trigger" and not _was_reproduced(s) and not _stages(c) and _att(s, "emu") < _cfg(c, "N_EMU"),
     (("feedback", "emulate"),), "no trigger, retry"),
    ("E17", "emulate", "enumerate",
     lambda s, b, c: b.get("result") == "no_trigger" and not _was_reproduced(s) and not _stages(c) and _att(s, "emu") >= _cfg(c, "N_EMU")
     and not _kept(s),
     (("record", "rejected"),), "no trigger, attempts exhausted"),
    ("E46", "emulate", "handoff",
     lambda s, b, c: b.get("result") == "no_trigger" and not _was_reproduced(s) and not _stages(c) and _att(s, "emu") >= _cfg(c, "N_EMU")
     and bool(_kept(s)), (("restore", "emulate"),), "no trigger, attempts exhausted: the earlier version goes on"),
    ("E53", "emulate", "steer", lambda s, b, c: b.get("result") == "no_trigger" and not _was_reproduced(s) and _stages(c),
     (("refuted", "emulate"), ("stage", "hypothesis")), "no trigger, the Orchestrator finds out why"),
    # The Orchestrator's judgment. "Go on" means: this stage is over, with what code found. No row lets it drop a hypothesis that
    # was not refuted, send a refuted one to the proof, change a verdict or skip check, emulate or a gate; an answer that stays
    # invalid counts as "go on". A version kept from before a question, or a proof, stands when nothing better came.
    ("E47", "steer", "reason", lambda s, b, c: _asks(b) or _deeper(s, b, "hypothesis"), (("follow_up",), ("ask",)), "the Orchestrator asks the hypothesis stage again"),
    ("E48", "steer", "handoff", lambda s, b, c: _goes(b) and _at(s, "hypothesis") and not _out(s), (("follow_up",), ("choose",)),
     "the Orchestrator lets it go on"),
    ("E49", "steer", "enumerate", lambda s, b, c: _goes(b) and _withdrawn(s) and not _kept(s) and not _proof(s),
     (("follow_up",), ("record", "no_issue")), "no_issue stands"),
    ("E50", "steer", "handoff", lambda s, b, c: _goes(b) and _withdrawn(s) and _kept_seen(s),
     (("follow_up",), ("restore", "withdrawn")), "withdrawn when asked again, but vh had reproduced it"),
    ("E51", "steer", "enumerate",
     lambda s, b, c: _goes(b) and _withdrawn(s) and bool(_kept(s)) and not _kept_seen(s) and not _proof(s),
     (("follow_up",), ("record", "withdrawn")), "withdrawn by the hypothesis stage when asked again"),
    ("E60", "steer", "handoff", lambda s, b, c: _goes(b) and _at(s, "hypothesis") and _out(s) and bool(_kept(s)),
     (("follow_up",), ("restore", "refuted")), "refuted when asked again: the earlier version goes on"),
    ("E61", "steer", "enumerate", lambda s, b, c: _goes(b) and _at(s, "hypothesis") and _out(s) and not _kept(s) and not _proof(s),
     (("follow_up",), ("record", "rejected")), "refuted, and the Orchestrator sees no way to a better one"),
    ("E62", "steer", "recorder", lambda s, b, c: _goes(b) and _proof(s) and (
        _withdrawn(s) and not _kept_seen(s) or _at(s, "hypothesis") and _out(s) and not _kept(s)),
     (("follow_up",), ("restore_proof", "no_better")), "after a proof nothing better was found: the proof stands"),
    ("E63", "steer", "summarize", lambda s, b, c: _chose(b, "summary"), (("follow_up",), ("ask",)),
     "the Orchestrator has functions summarized again, then the hypothesis stage starts over"),
    ("E64", "steer", "recorder", lambda s, b, c: _goes(b) and _at(s, "proof"), (("follow_up",), ("settle",)), "the best proof stands"),
    ("E65", "steer", "poc_writer", lambda s, b, c: _chose(b, "redo") and _at(s, "proof") or _deeper(s, b, "proof"), (("follow_up",), ("redo",)),
     "the Orchestrator names what the next proof has to change"),
    ("E66", "steer", "gate2", lambda s, b, c: _goes(b) and _at(s, "notes"), (("noted",),), "the notes stand"),
    ("E67", "steer", "recorder", lambda s, b, c: _chose(b, "redo") and _at(s, "notes"), (("redo",),),
     "the Orchestrator names what is wrong with the notes"),
    ("E18", "handoff", "dup_checker", _always, (), "handoff ready"),
    ("E19", "dup_checker", "gate1", lambda s, b, c: b.get("status") in ("not_found", "distinct", "unverifiable")
     and not _proved_other(s),
     (), "not a known duplicate"),
    ("E20", "dup_checker", "recorder", lambda s, b, c: b.get("status") == "duplicate" and not _proved_other(s),
     (("set_grade", "duplicate"),), "duplicate"),
    ("E39", "dup_checker", "recorder", lambda s, b, c: _proved_other(s), (), "the defect that was proved is looked up"),
    ("E21", "gate1", "poc_writer", lambda s, b, c: b.get("decision") == "approve", (), "gate1 approved"),
    ("E22", "gate1", "recorder", lambda s, b, c: b.get("decision") == "reject",
     (("set_grade", "gate1_rejected"),), "gate1 rejected"),
    ("E23", "poc_writer", "prove", lambda s, b, c: not _compare(b), (), "poc written"),
    ("E90", "poc_writer", "normal_use", lambda s, b, c: _compare(b), (), "poc written, can normal use get the same?"),
    ("E91", "normal_use", "prove", _always, (), "normal use written, prove runs both"),
    ("E24", "prove", "recorder", lambda s, b, c: b.get("verdict") in PROVED and not _other(b) and not _stages(c) and not _reviews(s, b, c),
     (("set_grade_from_body",),), "confirmed or danger possible"),
    ("E38", "prove", "dup_checker", lambda s, b, c: _other(b), (("set_grade_from_body",), ("note_other",)),
     "proved, but through another defect"),
    ("E25", "prove", "poc_writer",
     lambda s, b, c: b.get("verdict") in PROVE_RETRY and not _stages(c) and not _at_its_end(b) and _att(s, "prove") < _cfg(c, "N_PROVE"),
     (("feedback", "prove"),), "not confirmed, retry"),
    ("E26", "prove", "recorder",
     lambda s, b, c: b.get("verdict") in PROVE_RETRY and not _stages(c) and (_at_its_end(b) or _att(s, "prove") >= _cfg(c, "N_PROVE")),
     (("set_grade_from_body",),), "not confirmed, and another attempt would not change that"),
    ("E31", "prove", "recorder", lambda s, b, c: b.get("verdict") == "not_runnable" and not _stages(c),
     (("set_grade_from_body",),), "not runnable"),
    ("E54", "prove", "steer", lambda s, b, c: not _other(b) and _stages(c) and not _reviews(s, b, c), (("stage", "proof"),),
     "proof judged by code, the Orchestrator finds out what it shows"),
    # The review adds a statement next to the verdict. It changes no verdict and no edge.
    ("E92", "prove", "review", lambda s, b, c: _reviews(s, b, c) and _stages(c), (("stage", "proof"),),
     "confirmed by code, another model reviews it"),
    ("E93", "review", "steer", lambda s, b, c: _stages(c), (("reviewed",),), "review written, the Orchestrator finds out what the proof shows"),
    # without the Orchestrator's judgment of each stage, the proof is reviewed all the same
    ("E94", "prove", "review", lambda s, b, c: _reviews(s, b, c) and not _stages(c), (("set_grade_from_body",),),
     "confirmed by code, another model reviews it"),
    ("E95", "review", "recorder", lambda s, b, c: not _stages(c), (("reviewed",),), "review written"),
    ("E27", "recorder", "gate2", lambda s, b, c: not _stages(c), (), "record written"),
    ("E55", "recorder", "steer", lambda s, b, c: _stages(c), (("stage", "notes"),), "record written, the Orchestrator judges it"),
    ("E28", "gate2", "enumerate", lambda s, b, c: b.get("decision") == "approve",
     (("kb_apply_pending",), ("record_grade",)), "gate2 approved"),
    ("E32", "gate2", "enumerate", lambda s, b, c: b.get("decision") == "reject",
     (("kb_discard_pending",), ("record_grade",)), "gate2 rejected"),
]

# E33a~e: an LLM node whose output failed validation 1 + commit_retries times. When the Orchestrator had sent the path back to it,
# what was there before still stands (E33f~j).
_STANDS: dict[str, Callable[[State], bool]] = {
    "summarize": lambda s: bool(s["current"].get("resummarize")), "reason": lambda s: bool(_kept(s)) or _proof(s),
    "dup_checker": lambda s: False, "poc_writer": _proof, "recorder": lambda s: bool(s["current"].get("noted"))}
for _suffix, _node in zip("abcde", _STANDS):
    _ROWS.append((f"E33{_suffix}", _node, "enumerate",
                  lambda s, b, c, n=_node: b.get("commit_failed") is True and not _STANDS[n](s),
                  (("record", "error"),), "output invalid after retries"))
_ROWS.append(("E33f", "reason", "handoff", lambda s, b, c: b.get("commit_failed") is True and bool(_kept(s)),
              (("restore", "error"),), "asked again, its output stayed invalid: the earlier version goes on"))
_ROWS += [
    ("E33g", "reason", "recorder", lambda s, b, c: b.get("commit_failed") is True and not _kept(s) and _proof(s),
     (("restore_proof", "error"),), "asked again after a proof, its output stayed invalid: the proof stands"),
    ("E33h", "summarize", "reason", lambda s, b, c: b.get("commit_failed") is True and _STANDS["summarize"](s), (),
     "the new summary stayed invalid: the old one is used"),
    ("E33i", "poc_writer", "recorder", lambda s, b, c: b.get("commit_failed") is True and _proof(s),
     (("restore_proof", "error"),), "the next PoC stayed invalid: the earlier proof stands"),
    ("E33j", "recorder", "gate2", lambda s, b, c: b.get("commit_failed") is True and _STANDS["recorder"](s), (),
     "the new notes stayed invalid: the earlier ones stand"),
]


_ROWS.append(("E33w", "screen", "summarize", lambda s, b, c: b.get("commit_failed") is True and bool(s["current"]["missing_summaries"]), (), "no screening"))
_ROWS.append(("E33v", "screen", "reason", lambda s, b, c: b.get("commit_failed") is True and not s["current"]["missing_summaries"], (), "no screening"))


# Without a comparison the proof still runs, but cannot be `confirmed` (prove.judge).
_ROWS.append(("E33z", "normal_use", "prove", lambda s, b, c: b.get("commit_failed") is True, (), "no comparison"))
_ROWS.append(("E33y", "review", "steer", lambda s, b, c: b.get("commit_failed") is True and _stages(c), (), "no review"))
_ROWS.append(("E33x", "review", "recorder", lambda s, b, c: b.get("commit_failed") is True and not _stages(c), (), "no review"))


def _not_failed(g: Guard) -> Guard:
    """Every non-E33 row leaving an LLM node implicitly requires commit_failed to be false (SPEC 7.2)."""
    def guarded(s: State, b: Body, c: dict) -> bool:
        return b.get("commit_failed") is not True and g(s, b, c)
    return guarded


def _build() -> tuple[Edge, ...]:
    edges = []
    for id_, src, dst, guard, effects, why in _ROWS:
        if src in LLM_NODES and not id_.startswith("E33"):
            guard = _not_failed(guard)
        edges.append(Edge(id_, src, dst, guard, effects, why))
    ids = [e.id for e in edges]
    assert len(ids) == len(set(ids)), "duplicate edge id"
    return tuple(edges)


EDGES: tuple[Edge, ...] = _build()
EDGE_IDS = frozenset(e.id for e in EDGES)


def select(state: State, src: str, body: Body, cfg: dict) -> Edge:
    """The single edge whose guard holds. Guards that raise count as a GraphError, not as false."""
    hits = []
    for e in EDGES:
        if e.src != src:
            continue
        try:
            ok = e.guard(state, body, cfg)
        except (KeyError, TypeError) as exc:
            raise GraphError(f"{e.id}: guard could not read state/body: {exc!r}") from exc
        if ok:
            hits.append(e)
    if len(hits) != 1:
        raise GraphError(f"{src}: {len(hits)} edges hold ({[e.id for e in hits]}) for body keys {sorted(body)}")
    return hits[0]
