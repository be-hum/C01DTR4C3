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
    "classify": "code", "ingest": "code", "mark": "code", "enumerate": "code", "coverage": "code",
    "summarize": "llm", "reason": "llm",
    "check": "code", "emulate": "code", "handoff": "code",
    "dup_checker": "llm", "gate1": "gate", "poc_writer": "llm", "normal_use": "llm",
    "prove": "code", "recorder": "llm", "gate2": "gate",
}
LLM_NODES = tuple(n for n, k in NODE_KIND.items() if k == "llm")
GATES = tuple(n for n, k in NODE_KIND.items() if k == "gate")
RUN_SCOPE_NODES = ("classify", "ingest", "mark", "enumerate", "coverage")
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


def _at_its_end(b: Body) -> bool:
    """The defect does all it can do (the service is gone) and that was shown: trying again cannot raise the verdict."""
    return b.get("effect_shown") is True


def _compare(b: Body) -> bool:
    """The proof will rest on something the attacker brought back: first someone tries to get it without the defect."""
    return (b.get("_vh") or {}).get("normal_use") == "needed"


def _known_here(b: Body) -> bool:
    return bool((b.get("_vh") or {}).get("same_as"))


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
    ("E06", "enumerate", "summarize", lambda s, b, c: b.get("next") is not None and bool(b.get("missing")),
     (("pop_path",),), "next path has unsummarized functions"),
    ("E07", "enumerate", "reason", lambda s, b, c: b.get("next") is not None and b.get("missing") == [],
     (("pop_path",),), "next path fully summarized"),
    # E08 is kept for runs created before `coverage` existed: their frozen config has no graph.coverage (vh replay)
    ("E08", "enumerate", "END", lambda s, b, c: "next" in b and b["next"] is None and not _coverage(c),
     (("take_queue",), ("finish", "done")), "path queue empty"),
    ("E34", "enumerate", "coverage", lambda s, b, c: "next" in b and b["next"] is None and _coverage(c),
     (("take_queue",),), "path queue empty, measure coverage"),
    ("E35", "coverage", "END", _always, (("set_coverage",), ("finish", "done")), "coverage measured"),
    ("E09", "summarize", "reason", lambda s, b, c: b["_vh"]["missing"] == [],
     (("set_missing",),), "all summaries present"),
    ("E30", "summarize", "summarize", lambda s, b, c: bool(b["_vh"]["missing"]),
     (("set_missing",),), "summaries still missing"),
    ("E10", "reason", "enumerate", lambda s, b, c: b.get("verdict") == "no_issue",
     (("record", "no_issue"),), "no_issue"),
    ("E11", "reason", "check", lambda s, b, c: b.get("verdict") == "hypothesis" and not _known_here(b), (), "hypothesis"),
    ("E40", "reason", "enumerate", lambda s, b, c: b.get("verdict") == "hypothesis" and _known_here(b),
     (("record", "same_defect"),), "this run already dealt with that defect"),
    ("E12", "check", "emulate", lambda s, b, c: not _refuted(b, c), (("note_check",),), "no claim refuted"),
    ("E36", "check", "handoff", lambda s, b, c: _refuted(b, c) and _reproduced(b), (("note_check",), ("grade_hint",)),
     "claims do not hold, but vh reproduced it"),
    ("E13", "check", "reason",
     lambda s, b, c: _refuted(b, c) and not _reproduced(b) and _att(s, "check") < _cfg(c, "N_CHECK"),
     (("feedback", "check"),), "claim mismatch, retry"),
    ("E14", "check", "enumerate",
     lambda s, b, c: _refuted(b, c) and not _reproduced(b) and _att(s, "check") >= _cfg(c, "N_CHECK"),
     (("record", "rejected"),), "claim mismatch, attempts exhausted"),
    ("E15", "emulate", "handoff", lambda s, b, c: b.get("result") in ("local_trigger", "not_emulatable"),
     (("grade_hint",),), "local trigger or not emulatable"),
    ("E37", "emulate", "handoff", lambda s, b, c: b.get("result") == "no_trigger" and _was_reproduced(s),
     (("grade_hint",),), "no trigger in emulation, but vh reproduced it"),
    ("E16", "emulate", "reason",
     lambda s, b, c: b.get("result") == "no_trigger" and not _was_reproduced(s) and _att(s, "emu") < _cfg(c, "N_EMU"),
     (("feedback", "emulate"),), "no trigger, retry"),
    ("E17", "emulate", "enumerate",
     lambda s, b, c: b.get("result") == "no_trigger" and not _was_reproduced(s) and _att(s, "emu") >= _cfg(c, "N_EMU"),
     (("record", "rejected"),), "no trigger, attempts exhausted"),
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
    ("E24", "prove", "recorder", lambda s, b, c: b.get("verdict") in PROVED and not _other(b),
     (("set_grade_from_body",),), "confirmed or danger possible"),
    ("E38", "prove", "dup_checker", lambda s, b, c: _other(b), (("set_grade_from_body",), ("note_other",)),
     "proved, but through another defect"),
    ("E25", "prove", "poc_writer",
     lambda s, b, c: b.get("verdict") in PROVE_RETRY and not _at_its_end(b) and _att(s, "prove") < _cfg(c, "N_PROVE"),
     (("feedback", "prove"),), "not confirmed, retry"),
    ("E26", "prove", "recorder",
     lambda s, b, c: b.get("verdict") in PROVE_RETRY and (_at_its_end(b) or _att(s, "prove") >= _cfg(c, "N_PROVE")),
     (("set_grade_from_body",),), "not confirmed, and another attempt would not change that"),
    ("E31", "prove", "recorder", lambda s, b, c: b.get("verdict") == "not_runnable",
     (("set_grade_from_body",),), "not runnable"),
    ("E27", "recorder", "gate2", _always, (), "record written"),
    ("E28", "gate2", "enumerate", lambda s, b, c: b.get("decision") == "approve",
     (("kb_apply_pending",), ("record_grade",)), "gate2 approved"),
    ("E32", "gate2", "enumerate", lambda s, b, c: b.get("decision") == "reject",
     (("kb_discard_pending",), ("record_grade",)), "gate2 rejected"),
]

# E33a~e: an LLM node whose output failed validation 1 + commit_retries times.
for _suffix, _node in zip("abcde", ("summarize", "reason", "dup_checker", "poc_writer", "recorder")):
    _ROWS.append((f"E33{_suffix}", _node, "enumerate", lambda s, b, c: b.get("commit_failed") is True,
                  (("record", "error"),), "output invalid after retries"))


# Without a comparison the proof still runs, but cannot be `confirmed` (prove.judge).
_ROWS.append(("E33z", "normal_use", "prove", lambda s, b, c: b.get("commit_failed") is True, (), "no comparison"))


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
