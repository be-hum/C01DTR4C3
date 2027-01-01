"""Graph runner: run / next / commit / replay / status, and gate decisions (SPEC 7.4, 7.5, 6.4, 13.3).

`vh next` runs code nodes until it reaches an LLM node, a gate or END, and prints one instruction.
All transitions go through effects.step(); all state writes go through state.transaction().
"""
from __future__ import annotations

import ast
import copy
import json
import shlex
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from vh import schemas
from vh.graph import explain, report
from vh.graph.edges import AGENT_NAME, LLM_NODES, MAIN_NODES, NODE_KIND, PATH_CODE_NODES, GraphError
from vh.graph.effects import requeue, step
from vh.graph.gain import rank, strong
from vh.graph.gates import Refused, open_gates, valid_decision, write_decision
from vh.graph.state import (
    Layout,
    StateLocked,
    active_run,
    load,
    new_state,
    scope_of,
    set_active,
    transaction,
)
from vh.hooks_policy import agent_prompt
from vh.ids import new_run_id, path_id, utc_now
from vh.jsonio import dumps, read_json, sha256_file, write_json, write_text
from vh.kb import records, store
from vh.nodes import (
    REGISTRY,
    CodeNode,
    NodeContext,
    bundles,
    dup_rules,
    poc_rules,
    prepare_agent,
    scene,
    steer,
)
from vh.nodes.prove import uses_docker
from vh.sandbox import leftovers

FINISHED = ("done", "failed", "ask_user")
NODE_KIND_PENDING = {"llm": "agent", "main": "main"}  # who `vh commit` takes an answer from


# ---- helpers ------------------------------------------------------------------------------------------------------
def run_config(layout: Layout, run_id: str) -> dict[str, Any]:
    """Settings frozen at `vh run`, so replay and later commands see exactly what the run started with."""
    return read_json(layout.run_dir(run_id) / "config.json")


def _alloc(s: dict[str, Any], scope: str, node: str) -> int:
    key = f"{scope}/{node}"
    s["counters"][key] = s["counters"].get(key, 0) + 1
    return s["counters"][key]


def _envelope(s: dict[str, Any], node: str, scope: str, k: int, body: dict[str, Any]) -> dict[str, Any]:
    return {"schema": f"snitch/{node}/v1", "node": node, "run_id": s["run_id"], "path_id": scope, "attempt": k,
            "inputs": [], "body": body, "note": {"reasoning": "", "rejected": [], "open_questions": []}}


def _stall(s: dict[str, Any], node: str, error: str) -> bool:
    """A step of one path produced nothing at all: an agent that never answered, or code that raised. The cause may lie outside
    the path (a usage limit, a service that is down), so the first time the run stops and keeps the path where it is. True then.
    The second time for the same step it is taken to lie with the path."""
    key = f"{scope_of(s, node)}/{node}"
    if key in s.get("stalls", []):
        return False
    s["stalls"] = [*s.get("stalls", []), key]
    s["halt"] = {"node": node, "error": error}
    return True


def _unstall(s: dict[str, Any], node: str) -> None:
    if (key := f"{scope_of(s, node)}/{node}") in s.get("stalls", []):
        s["stalls"].remove(key)


def _run_tasks(layout: Layout, s: dict[str, Any], body: dict[str, Any], tasks: list[dict[str, Any]]) -> None:
    for t in tasks:
        store.execute(layout, records.enrich(layout, s, t, body) if t["op"] == "record" else t)


def _node_name(name: str) -> str:
    node = name.replace("-", "_")
    if node not in NODE_KIND:
        raise Refused(f"unknown node '{name}'")
    return node


def _summary(s: dict[str, Any]) -> dict[str, Any]:
    by = Counter(r["verdict"] for r in s["results"])
    return {"end_reason": s.get("end_reason"), "paths_done": len(s["results"]), **dict(sorted(by.items())),
            **({"coverage": s["coverage"]} if s.get("coverage") else {})}


def _clean_docker(layout: Layout, cfg: dict[str, Any]) -> None:
    def ended(run_id: str) -> bool:
        if not layout.state_file(run_id).is_file():
            return True
        status = load(layout, run_id)["status"]
        return status in FINISHED and not (status == "failed" and run_id == active_run(layout))  # `vh next` goes on with that one

    if uses_docker(cfg):
        leftovers.clean(layout.work, ended)


def agent_models(layout: Layout) -> dict[str, str]:
    """Which model each agent file names now, so that runs made with different models can be told apart."""
    out = {}
    for f in sorted((layout.root / ".claude" / "agents").glob("*.md")):
        head = f.read_text(encoding="utf-8").split("\n---", 1)[0]
        out[f.stem] = next((x.split(":", 1)[1].strip() for x in head.splitlines() if x.startswith("model:")), "")
    return out


# ---- vh run -------------------------------------------------------------------------------------------------------
def create_run(layout: Layout, cfg: dict[str, Any], binary: Path, meta: Mapping[str, Any] | None = None,
               force_switch: bool = False) -> dict[str, Any]:
    binary = Path(binary)
    if not binary.is_file():
        raise Refused(f"not a file: {binary}")
    active = active_run(layout)
    if active and not force_switch and layout.state_file(active).is_file():
        st = load(layout, active)
        if st["status"] not in FINISHED:
            raise Refused(f"run {active} is still {st['status']}; finish it or pass --force-switch")
    sha = sha256_file(binary)
    now = datetime.now(UTC)
    run_id = new_run_id(sha, now)
    for bump in range(1, 61):  # same binary twice within a second (e.g. re-run with --target): next free second
        if not layout.run_dir(run_id).exists():
            break
        run_id = new_run_id(sha, now + timedelta(seconds=bump))
    else:
        raise Refused("could not allocate a run id")
    meta = dict(meta or {})
    target = {"sha256": sha, "input_path": str(binary.resolve()),
              **{k: meta.get(k) for k in ("vendor", "platform", "product", "version")},
              "target_hint": meta.get("target"), "launch": meta.get("launch")}
    init = new_state(run_id, target, cfg["_sha256"])
    layout.run_dir(run_id).mkdir(parents=True)
    write_json(layout.run_dir(run_id) / "config.json", {**cfg, "models": agent_models(layout)})
    write_json(layout.run_dir(run_id) / "state.initial.json", init)
    with transaction(layout, run_id, cfg["state"]["lock_timeout_s"], create=init) as t:
        t.state, _, _ = step(t.state, "START", {}, cfg, at=utc_now())
    set_active(layout, run_id)
    _clean_docker(layout, cfg)
    return {"run": run_id, "action": "created", "node": "classify"}


# ---- gates --------------------------------------------------------------------------------------------------------
def gate_command(layout: Layout, gate: str, run_id: str, path_id: str, decision: str = "approve") -> str:
    """Works when pasted into any terminal: `vh` is on PATH only inside bin/coldtrace sessions."""
    return f"cd {shlex.quote(str(layout.root.resolve()))} && .venv/bin/vh gate {decision} {gate} --run {run_id} --path {path_id}"


REVIEW_DETAILS = "\n---\n\n# 자료 원문\n"  # before it: the explanation for the human; after it: the stored outputs


def _review_text(layout: Layout, s: dict[str, Any], gate: str) -> str:
    cur = s["current"]
    pid = cur["path_id"]
    outs = {n: read_json(p)["body"] if (p := bundles.basis_out(layout, s, n)) else None
            for n in ("handoff", "dup_checker", "poc_writer", "prove", "recorder")}
    if p := bundles.basis_out(layout, s, "poc_writer"):
        outs["poc_note"] = read_json(p).get("note")
    outs["steer"] = {"decisions": steer.decisions(layout, s["run_id"], pid)}
    if cur.get("restored") and (p := bundles.latest_out(layout, s["run_id"], pid, "reason")) \
            and not (p.parent / "commit_failed.json").is_file():
        outs["steer"]["withdrawal"] = read_json(p)["body"].get("no_issue_basis")
    parts = [explain.text(gate, cur, outs), REVIEW_DETAILS, f"# {gate} — run {s['run_id']} / {pid}", "",
             f"- path: {' -> '.join(cur['path'].get('nodes', []))}",
             *[f"- GUESSED call through a function pointer, not proven: {g['caller']} -> {g['callee']} ({g['via']} at "
               f"{g['site']})" for g in cur["path"].get("guessed") or []],
             f"- final grade so far: {cur.get('final_grade')}", f"- grade hint: {cur.get('grade_hint')}", ""]
    show = ("handoff", "steer", "dup_checker") if gate == "gate1" else ("handoff", "poc_writer", "prove", "steer", "recorder")
    for node in show:
        p = bundles.basis_out(layout, s, node)
        if p is not None:
            parts += [f"## {node} ({layout.rel(p)})", "```json", dumps(read_json(p)["body"]).rstrip(), "```", ""]
    parts += ["## decide", "", f"In the ColdTrace session type `accept {pid}` or `reject {pid}` (a reason may follow), "
              "or in your own terminal:", "", *(f"    {gate_command(layout, gate, s['run_id'], pid, d)}"
                                                         for d in ("approve", "reject")), ""]
    return "\n".join(parts)


def _write_review(layout: Layout, s: dict[str, Any], gate: str, d: Path) -> dict[str, Any]:
    write_text(d / "review.md", _review_text(layout, s, gate))
    return {"review": layout.rel(d / "review.md"), "review_sha256": sha256_file(d / "review.md")}


def _answered(layout: Layout, s: dict[str, Any]) -> dict[str, Any] | None:
    """The claim to take up next: one a human has answered, those at gate 2 first since they are nearly done, then the
    most serious. An answer that does not belong to the review as it was shown does not count: the review is written anew and waits again."""
    ready = []
    for w in s["waiting"]:
        p = w["pending"]
        d, review = layout.abs(p["dir"]), layout.abs(p["review"])
        if valid_decision(layout, p):
            ready.append(w)
        elif (d / "decision.json").is_file() or not review.is_file() or sha256_file(review) != p["review_sha256"]:
            if (d / "decision.json").is_file():
                (d / "decision.json").replace(d / "decision.invalid.json")
            p.update(_write_review(layout, {**s, "current": w["current"]}, w["gate"], d), shown=False,
                     problem="the answer did not match the review shown, or the review was changed; decide again")
    return min(ready, key=lambda w: (w["gate"] != "gate2", rank(w["current"].get("attacker"), w["current"].get("review"))), default=None)


MAX_SHOWN = 15000  # characters of explanations in one answer of `vh next`: the window repeats them word for word


def _explained(layout: Layout, g: dict[str, Any]) -> str:
    return layout.abs(g["pending"]["review"]).read_text(encoding="utf-8").split(REVIEW_DETAILS)[0].rstrip()


def _notice(layout: Layout, s: dict[str, Any], new: list[dict[str, Any]]) -> str:
    """Claims just set aside. A serious one is explained in full at once, and then not again when the run stops."""
    texts = []
    for w in new:
        if strong(w["current"].get("attacker")):
            texts.append(_explained(layout, w))
            w["pending"]["shown"] = True
    return "\n\n---\n\n".join([explain.set_aside(report.waiting(layout, s), [w["current"]["path_id"] for w in new], bool(texts)), *texts])


def _hold(layout: Layout, s: dict[str, Any]) -> dict[str, Any]:
    """Nothing is left but claims that wait for a human. Each is explained in full once; later stops only list it."""
    wait = open_gates(s)
    fresh = [g for g in wait if not g["pending"].get("shown")] or wait[:1]
    texts: list[str] = []
    for g in fresh:
        text = _explained(layout, g)
        if texts and sum(map(len, texts)) + len(text) > MAX_SHOWN:
            break
        texts.append(text if len(wait) == 1 else f"---\n\n**{g['path_id']}, {explain.GATE[g['gate']]}**\n\n{text}")
        g["pending"]["shown"] = True
    first, pids = wait[0], [g["path_id"] for g in wait]
    out = {"action": "await_gate", "gate": first["gate"], "path_id": first["path_id"], "review": first["pending"]["review"],
           "waiting": [{"path_id": g["path_id"], "gate": g["gate"], "review": g["pending"]["review"]} for g in wait],
           "answer": "type `accept` or `reject` in this session (a reason may follow)" if len(wait) == 1 else
           f"type `accept {pids[0]}` or `reject {pids[0]}` in this session (a reason may follow); several at once: `accept {' '.join(pids[:2])}`, "
           "or one decision per line",
           "human_cmd": gate_command(layout, first["gate"], s["run_id"], first["path_id"])}
    head = [] if len(wait) == 1 else [explain.waiting_list(report.waiting(layout, s), [g["path_id"] for g in fresh[:len(texts)]])]
    out["explain"] = "\n\n".join(head + texts)
    if problems := [f"{g['path_id']}: {g['pending']['problem']}" for g in wait if g["pending"].get("problem")]:
        out["problem"] = "; ".join(problems)
    return out


# ---- vh next ------------------------------------------------------------------------------------------------------
def next_(layout: Layout, run_id: str, registry: Mapping[str, CodeNode] | None = None,
          prepare: Any = None, seen: bool = True) -> dict[str, Any]:
    """`registry`/`prepare` are for tests; the CLI always uses the real nodes and service preparation. `seen` false: a new window
    opens after this call, so nothing counts as shown to the human yet."""
    if registry is None:
        registry, prepare = REGISTRY, prepare_agent
    cfg = run_config(layout, run_id)
    with transaction(layout, run_id, cfg["state"]["lock_timeout_s"]) as t:
        s = t.state
        if s["status"] == "failed":
            s["status"] = "running"  # re-run the node that failed
        out: dict[str, Any]
        defer = cfg["graph"].get("defer_gates") is True
        halt = s.pop("halt", None)  # said once; the next `vh next` tries the same step again
        if halt:
            s["status"] = "failed"
            out = {"action": "error", **halt}
        while not halt:
            n = s["node"]
            if n == "enumerate" and s.get("waiting"):  # between two paths: answers go first
                if w := _answered(layout, s):
                    k = _alloc(s, scope_of(s, n), n)
                    f = layout.node_dir(run_id, scope_of(s, n), n, k) / "out.json"
                    body = {"answered": w["gate"], "path_id": w["current"]["path_id"]}
                    write_json(f, _envelope(s, n, scope_of(s, n), k, body))
                    s, _, _ = step(s, n, body, cfg, body_ref=layout.rel(f), at=utc_now())
                    s["pending"] = w["pending"]
                    continue
                if s["path_queue"] == [] and (s.get("coverage") or not cfg["graph"].get("coverage")):
                    s["status"] = "awaiting_gate"
                    out = _hold(layout, s)
                    break
            if n == "END":
                out = {"action": "end", "summary": _summary(s), "explain": report.text(layout, s, limit=20)}
                if s["status"] == "ask_user":
                    cls = bundles.latest_out(layout, run_id, "_run", "classify")
                    cand = read_json(cls)["body"].get("candidates", []) if cls else []
                    out = {"action": "ask_user", "question": "Which executable is the target? Start a new run "
                           "with: vh run <path> --target <one of the candidates>", "options": cand}
                break
            kind = NODE_KIND[n]
            scope = scope_of(s, n)
            if kind == "code":
                k = _alloc(s, scope, n)
                d = layout.node_dir(run_id, scope, n, k)
                ctx = NodeContext(layout, run_id, copy.deepcopy(s), cfg, scope, k, d)
                try:
                    body = registry[n](ctx)
                except Exception as exc:  # a node failure stops the run visibly; it never picks an edge
                    error = f"{type(exc).__name__}: {exc}"
                    write_json(d / "error.json", {"node": n, "error": error})
                    if n not in PATH_CODE_NODES or _stall(s, n, error):
                        s.pop("halt", None)
                        s["status"] = "failed"
                        out = {"action": "error", "node": n, "error": error}
                        break
                    body = {"commit_failed": True, "errors": [error[:500]]}
                    write_json(d / "commit_failed.json", _envelope(s, n, scope, k, body))
                    s, _, tasks = step(s, n, body, cfg, body_ref=layout.rel(d / "commit_failed.json"), at=utc_now())
                    _run_tasks(layout, s, body, tasks)
                    continue
                _unstall(s, n)
                write_json(d / "out.json", _envelope(s, n, scope, k, body))
                s, _, tasks = step(s, n, body, cfg, body_ref=layout.rel(d / "out.json"), at=utc_now())
                _run_tasks(layout, s, body, tasks)
                continue
            if kind == "llm":
                p = s.get("pending")
                if not p or p.get("kind") != "agent" or p.get("agent") != n:
                    k = _alloc(s, scope, n)
                    d = layout.node_dir(run_id, scope, n, k)
                    inj = bundles.build(layout, s, n, k, d / "out.json", cfg)
                    write_json(d / "in.json", inj)
                    p = {"kind": "agent", "agent": n, "in": layout.rel(d / "in.json"),
                         "out": layout.rel(d / "out.json"), "dir": layout.rel(d), "attempt": k, "commit_tries": 0}
                    s["pending"] = p
                if prepare is not None:
                    try:
                        prepare(layout, s, cfg, n)
                    except Exception as exc:  # noqa: BLE001 - e.g. the Ghidra service failed to start
                        out = {"action": "error", "node": n, "error": f"prepare {n}: {type(exc).__name__}: {exc}"}
                        break
                s["status"] = "awaiting_agent"
                out = {"action": "call_agent", "agent": AGENT_NAME[n], "in": p["in"], "out": p["out"],
                       "prompt": agent_prompt(p["in"], p["out"]), "retry": p["commit_tries"], "then": f"vh commit {AGENT_NAME[n]} --run {run_id}"}
                break
            if kind == "main":
                p = s.get("pending")
                if not p or p.get("kind") != "main" or p.get("agent") != n:
                    k = _alloc(s, scope, n)
                    d = layout.node_dir(run_id, scope, n, k)
                    build = {"survey": steer.build_survey, "order": steer.build_order}.get(n, steer.build)
                    write_json(d / "in.json", build(layout, s, k, d / "out.json", cfg))
                    p = {"kind": "main", "agent": n, "in": layout.rel(d / "in.json"), "out": layout.rel(d / "out.json"),
                         "dir": layout.rel(d), "attempt": k, "commit_tries": 0}
                    s["pending"] = p
                s["status"] = "awaiting_agent"
                out = {"action": "decide", "in": p["in"], "out": p["out"], "retry": p["commit_tries"],
                       "then": f"vh commit {n} --run {run_id}"}
                break
            # gate
            p = s.get("pending")
            if not p or p.get("kind") != "gate" or p.get("gate") != n:
                k = _alloc(s, scope, n)
                d = layout.node_dir(run_id, scope, n, k)
                p = {"kind": "gate", "gate": n, "dir": layout.rel(d), "attempt": k, **_write_review(layout, s, n, d)}
                s["pending"] = p
            dec_file = layout.abs(p["dir"]) / "decision.json"
            problem = None
            if dec_file.is_file():
                dec = read_json(dec_file)
                if dec.get("review_sha256") == p["review_sha256"] == sha256_file(layout.abs(p["review"])):
                    body = {"decision": dec["decision"]}
                    outp = layout.abs(p["dir"]) / "out.json"
                    write_json(outp, _envelope(s, n, scope, p["attempt"], body))
                    s, _, tasks = step(s, n, body, cfg, body_ref=layout.rel(outp), at=utc_now())
                    _run_tasks(layout, s, body, tasks)
                    continue
                problem = "decision.json does not match the review shown; decide again"
            elif defer:
                body, f = {"decision": "wait"}, layout.abs(p["dir"]) / "wait.json"
                write_json(f, _envelope(s, n, scope, p["attempt"], body))
                s, _, _ = step(s, n, body, cfg, body_ref=layout.rel(f), facts={"pending": {**p, "since": utc_now()}}, at=utc_now())
                continue
            s["status"] = "awaiting_gate"
            out = {"action": "await_gate", "gate": n, "path_id": s["current"]["path_id"], "review": p["review"],
                   "answer": "type `accept` or `reject` in this session (a reason may follow)",
                   "human_cmd": gate_command(layout, n, run_id, s["current"]["path_id"])}
            shown = layout.abs(p["review"]).read_text(encoding="utf-8")
            if REVIEW_DETAILS in shown:  # a gate opened before this existed has none
                out["explain"] = shown.split(REVIEW_DETAILS)[0]
            if problem:
                out["problem"] = problem
            break
        new = [w for w in s.get("waiting") or [] if not w["pending"].get("noticed")]
        if new and out["action"] != "await_gate":
            out["notice"] = _notice(layout, s, new)
        for w in s.get("waiting") or []:
            w["pending"].update({"noticed": True} if seen else {"shown": False})
        t.state = s
    if out["action"] == "end":
        _clean_docker(layout, cfg)
    return {"run": run_id, **out}


# ---- vh commit ----------------------------------------------------------------------------------------------------
def _validate(layout: Layout, s: dict[str, Any], node: str, p: dict[str, Any], cfg: dict[str, Any]) -> tuple[list[str], dict | None]:
    out_path = layout.abs(p["out"])
    if not out_path.is_file():
        return [f"{p['out']}: missing"], None
    try:
        env = json.loads(out_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [f"{p['out']}: not JSON ({exc})"], None
    inj = read_json(layout.abs(p["in"]))
    if not isinstance(env, dict) or not isinstance(env.get("body"), dict):
        return ["<root>: must be an object with `body` (and optionally `note`)"], None
    # The agent answers with body and note; everything around them is known here and nothing it could get wrong.
    note = env.get("note") if isinstance(env.get("note"), dict) else {"reasoning": str(env.get("note") or "")}
    if inj["task"].get("only") == "repro" and set(env["body"]) == {"repro"}:  # the rest of the result stays as it was
        env["body"] = {**read_json(layout.abs(inj["task"]["previous"]))["body"], **env["body"]}
    env = {**inj["envelope"], "body": env["body"], "note": {"reasoning": "", "rejected": [], "open_questions": [], **note}}
    errs = schemas.errors("envelope", env)
    if errs:  # report both at once: tries are few
        return errs + [f"body/{e}" for e in schemas.errors(node, env["body"])], None
    for ref in env["inputs"]:
        f = layout.abs(ref["path"])
        if not f.is_file() or sha256_file(f) != ref["sha256"]:
            errs.append(f"inputs: {ref['path']} changed since in.json was built")
    errs += [f"body/{e}" for e in schemas.errors(node, env["body"])]
    if not errs:
        errs += _semantic(layout, s, node, env["body"], inj, cfg)
    return errs, env


def _semantic(layout: Layout, s: dict[str, Any], node: str, body: dict[str, Any], inj: dict[str, Any],
              cfg: dict[str, Any]) -> list[str]:
    errs = []
    if node == "summarize":
        got = {x["addr"]: x["fn_hash"] for x in body["summaries"]}
        for f in inj["task"]["functions"]:
            if f["fn"] not in got:
                errs.append(f"summaries: requested function {f['fn']} missing")
            elif got[f["fn"]] != f["fn_hash"]:
                errs.append(f"summaries: {f['fn']} fn_hash must be {f['fn_hash']}")
        extra = set(got) - {f["fn"] for f in inj["task"]["functions"]}
        if extra:
            errs.append(f"summaries: not requested: {sorted(extra)}")
    elif node == "poc_writer":
        p = s["pending"]
        errs += poc_rules.errors(body, inj["task"]["runner"], scene.find(layout, s["run_id"], s["current"]["path_id"], p["attempt"]),
                                 ((inj["task"].get("finding") or {}).get("hypothesis") or {}).get("cwe"))
    elif node == "normal_use":
        try:
            ast.parse(body["code"])
        except (SyntaxError, ValueError) as exc:
            errs.append(f"code: not valid Python ({exc})")
    elif node == "recorder":
        for k, want in (inj["task"].get("kb_key") or {}).items():
            if body["kb_proposal"][k] != want:
                errs.append(f"kb_proposal/{k}: must be copied from in.json task.kb_key ({want!r}), "
                            f"got {body['kb_proposal'][k]!r}")
    elif node in MAIN_NODES:
        errs += steer.errors(layout, s, body, inj["task"], cfg)
    elif node == "dup_checker":
        errs += dup_rules.errors(body, layout.abs(s["pending"]["dir"]) / "tool_log.jsonl")
    return errs


def _commit_facts(layout: Layout, s: dict[str, Any], node: str, env: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any] | None:
    cur = s.get("current") or {}
    if node == "summarize":
        prov = {"run_id": s["run_id"], "path_id": cur.get("path_id"), "attempt": env["attempt"]}
        for summ in env["body"]["summaries"]:
            store.save_summary(layout, summ, prov, env["note"])
        return {"missing": [m for m in cur["missing_summaries"] if not store.has_summary(layout, m["fn_hash"])]}
    if node == "reason" and env["body"].get("hypothesis"):
        same = bundles.same_as(layout, s, env["body"]["hypothesis"])
        return {"same_as": same} if same else None
    if node == "poc_writer":
        want = scene.want(env["body"]["marker_type"])
        sc = scene.in_force(layout, s["run_id"], cur["path_id"])
        if want and sc and run_config(layout, s["run_id"])["graph"].get("normal_use") and not scene.compared(
                layout, s["run_id"], cur["path_id"], sc, want):
            return {"normal_use": "needed"}
    if node in MAIN_NODES:
        return steer.facts(layout, s, node, env["body"], read_json(layout.abs(s["pending"]["in"]))["task"], cfg)
    if node == "recorder":
        store.write_pending(layout, s["run_id"], cur["path_id"], env["body"]["kb_proposal"],
                            source=f"{s['run_id']}/{cur['path_id']}/recorder/a{env['attempt']}")
    return None


def commit(layout: Layout, run_id: str, name: str) -> dict[str, Any]:
    node = _node_name(name)
    if node not in LLM_NODES + MAIN_NODES:
        raise Refused(f"'{name}' is not an LLM node; vh next runs it")
    cfg = run_config(layout, run_id)
    with transaction(layout, run_id, cfg["state"]["lock_timeout_s"]) as t:
        s = t.state
        p = s.get("pending") or {}
        if p.get("kind") != NODE_KIND_PENDING[NODE_KIND[node]] or p.get("agent") != node:
            t.abort = True
            raise Refused(f"vh is not waiting for {node} (pending: {p.get('agent') or p.get('gate')})")
        errs, env = _validate(layout, s, node, p, cfg)
        if errs:
            p["commit_tries"] += 1
            if p["commit_tries"] > cfg["graph"]["commit_retries"]:
                # not a wrong answer but none at all: do not spend the path, and with it the queue, on an outage
                if node in LLM_NODES and not layout.abs(p["out"]).is_file() and _stall(
                        s, node, f"{AGENT_NAME[node]} gave no answer in {p['commit_tries']} tries. Check the usage limit and "
                                 "the model provider; the next `vh next` tries again"):
                    p["commit_tries"] = 0
                    return {"run": run_id, "ok": False, "gave_up": True, "stopped": True, "errors": errs}
                body = {"commit_failed": True, "errors": errs[:20]}
                fail = layout.abs(p["dir"]) / "commit_failed.json"
                write_json(fail, _envelope(s, node, scope_of(s, node), p["attempt"], body))
                s, edge, tasks = step(s, node, body, cfg, body_ref=layout.rel(fail), at=utc_now())
                _run_tasks(layout, s, body, tasks)
                t.state = s
                return {"run": run_id, "ok": False, "gave_up": True, "errors": errs, "edge": edge.id, "to": edge.dst}
            inj = read_json(layout.abs(p["in"]))
            # keep earlier errors too: an agent that fixes one thing must not bring the previous mistake back
            inj["retry_errors"] = list(dict.fromkeys(errs + inj["retry_errors"]))[:20]
            # the next call starts without memory: without this it designs its answer anew instead of correcting it
            inj["rejected_out"] = p["out"] if layout.abs(p["out"]).is_file() else None
            write_json(layout.abs(p["in"]), inj)
            return {"run": run_id, "ok": False, "errors": errs, "retry": p["commit_tries"],
                    "then": f"call {AGENT_NAME[node]} again with {p['in']} (retry_errors filled)" if node in LLM_NODES
                    else f"write {p['out']} again with `errors` fixed, then run the same commit"}
        assert env is not None
        _unstall(s, node)
        write_json(layout.abs(p["out"]), env)
        facts = _commit_facts(layout, s, node, env, cfg)
        s, edge, tasks = step(s, node, env["body"], cfg, body_ref=p["out"], facts=facts, at=utc_now())
        _run_tasks(layout, s, env["body"], tasks)
        t.state = s
        return {"run": run_id, "ok": True, "edge": edge.id, "to": edge.dst}


# ---- vh retry -------------------------------------------------------------------------------------------------------
def retry(layout: Layout, run_id: str) -> dict[str, Any]:
    """Queue the paths that ended in `error` again."""
    cfg = run_config(layout, run_id)
    with transaction(layout, run_id, cfg["state"]["lock_timeout_s"]) as t:
        s = t.state
        was = [r["path_id"] for r in s["results"] if r["verdict"] == "error"]
        if not was:
            t.abort = True
            return {"run": run_id, "ok": True, "queued": [], "message": "오류로 끝난 경로가 없습니다."}
        known = {p["path_id"]: p for p in read_json(layout.run_dir(run_id) / "paths.json")}
        known.update({p["path_id"]: p for h in s["history"] for p in (h.get("facts") or {}).get("follow_up") or []})
        top = steer.highest_path(s)
        again = [{**known[pid], "path_id": path_id(top + i)} for i, pid in enumerate(was, 1)]
        t.state = requeue(s, {"was": was, "follow_up": again}, at=utc_now())
    return {"run": run_id, "ok": True, "queued": [p["path_id"] for p in again], "was": was,
            "message": f"오류로 끝난 경로 {len(was)}개를 다시 넣었습니다. coldtrace를 실행하면 이어집니다."}


# ---- vh status / vh replay ----------------------------------------------------------------------------------------
def status(layout: Layout, run_id: str) -> dict[str, Any]:
    s = load(layout, run_id)
    return {"run": run_id, "node": s["node"], "status": s["status"], "pending": s.get("pending"),
            "waiting": [{k: g[k] for k in ("path_id", "gate")} | {"review": g["pending"]["review"]} for g in open_gates(s)],
            "queue_len": len(s["path_queue"] or []), "results": _summary(s),
            "last_transitions": [{k: h[k] for k in ("seq", "from", "to", "edge")} for h in s["history"][-5:]]}


def replay(layout: Layout, run_id: str) -> dict[str, Any]:
    """Re-evaluate the transition table over the stored node outputs; nodes are not re-run (SPEC 7.5)."""
    cfg = run_config(layout, run_id)
    stored = load(layout, run_id)
    s = read_json(layout.run_dir(run_id) / "state.initial.json")
    for h in stored["history"]:
        body = {} if h["body_ref"] is None else read_json(layout.abs(h["body_ref"]))["body"]
        if h["edge"] == "RETRY":
            s = requeue(s, h["facts"], at=h.get("at"))
            continue
        try:
            s, edge, _ = step(s, h["from"], body, cfg, body_ref=h["body_ref"], facts=h.get("facts"))
        except GraphError as exc:
            return {"run": run_id, "ok": False, "seq": h["seq"], "error": str(exc)}
        if (edge.id, edge.dst) != (h["edge"], h["to"]):
            return {"run": run_id, "ok": False, "seq": h["seq"], "expected": [h["edge"], h["to"]],
                    "got": [edge.id, edge.dst]}
    for key in ("node", "results", "path_queue"):
        if s[key] != stored[key]:
            return {"run": run_id, "ok": False, "error": f"replayed {key} differs from stored state"}
    got, want = ([(w["gate"], w["current"]["path_id"]) for w in x.get("waiting") or []] for x in (s, stored))
    if got != want:
        return {"run": run_id, "ok": False, "error": "replayed waiting differs from stored state"}
    return {"run": run_id, "ok": True, "transitions": len(stored["history"])}


__all__ = [
    "GraphError",
    "Refused",
    "StateLocked",
    "commit",
    "create_run",
    "next_",
    "replay",
    "retry",
    "run_config",
    "status",
    "write_decision",
]
