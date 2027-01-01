"""Inputs for LLM nodes: runs/<id>/<path>/<node>/a<k>/in.json (SPEC 10.2).

The agent reads in.json, writes out.json, and copies `envelope` into it unchanged (vh commit checks).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from vh.graph.edges import AGENT_NAME
from vh.graph.state import Layout
from vh.jsonio import read_json, sha256_file
from vh.kb import records, select, store
from vh.nodes import dup_rules, scene
from vh.nodes.poc_rules import channel_rules
from vh.nodes.views import QUESTION

IN_SCHEMA = "snitch/in/v1"


def latest_out(layout: Layout, run_id: str, scope: str, node: str) -> Path | None:
    base = layout.run_dir(run_id) / scope / node
    if not base.is_dir():
        return None
    ks = sorted((int(d.name[1:]) for d in base.iterdir() if d.name.startswith("a") and d.name[1:].isdigit()),
                reverse=True)
    for k in ks:
        p = base / f"a{k}" / "out.json"
        if p.is_file():
            return p
    return None


def basis_out(layout: Layout, state: dict[str, Any], node: str) -> Path | None:
    """The output the current path goes on with. After the Orchestrator asked again that is not always the newest one."""
    cur = state["current"]
    basis = cur.get("basis")
    if basis is not None and (node in basis or node in ("reason", "check", "emulate")):
        ref = basis.get(node)
        return layout.abs(ref) if ref else None
    return latest_out(layout, state["run_id"], cur["path_id"], node)


def _ref(layout: Layout, p: Path) -> dict[str, str]:
    return {"path": layout.rel(p), "sha256": sha256_file(p)}


def _counts(layout: Layout, cur: dict[str, Any], out: Path) -> bool:
    """False for an attempt after the one the path's result rests on: the recorder takes the last attempt it is given."""
    ref = (cur.get("basis") or {}).get(out.parent.parent.name)
    return not ref or int(out.parent.name[1:]) <= int(layout.abs(ref).parent.name[1:])


def _inputs(layout: Layout, state: dict[str, Any], node: str) -> list[Path]:
    rid = state["run_id"]
    cur = state.get("current") or {}
    pid: str = cur.get("path_id") or "_run"
    found: list[Path | None] = []
    if node == "reason":
        found += [store.summary_path(layout, h) for h in cur.get("path", {}).get("fn_hashes", [])
                  if store.has_summary(layout, h)]
        # a retry sees what it said before, and what code found when it checked that
        found += [latest_out(layout, rid, pid, "reason"), latest_out(layout, rid, pid, "check")]
    elif node == "dup_checker":
        found.append(latest_out(layout, rid, pid, "poc_writer" if cur.get("other_defect") else "handoff"))
    elif node == "poc_writer":
        # A retry gets its previous code; prove's evidence arrives as the summary in `feedback` (build prompt 7.7).
        found += [latest_out(layout, rid, pid, "handoff"), latest_out(layout, rid, pid, "poc_writer")]
    elif node == "recorder":
        pdir = layout.run_dir(rid) / pid
        found += sorted(p for p in pdir.glob("*/a*/out.json") if p.parent.parent.name != "recorder" and _counts(layout, cur, p))
        found.append(latest_out(layout, rid, pid, "recorder"))  # only when the notes are written again
    return [p for p in found if p is not None]


def prior_notes(layout: Layout, state: dict[str, Any], node: str) -> list[dict[str, Any]]:
    """Free notes of earlier LLM nodes that may help this one (SPEC 6.5). Which notes go where is decided here.

    Hints only: every item says verified=false, they sit apart from handoff.claims_verified, and no edge, verifier
    or verdict reads them. dup_checker gets none (it searches the web; notes must not leak into queries).
    """
    cur = state.get("current") or {}
    rid, pid = state["run_id"], cur.get("path_id")
    items: list[tuple[str, Any, dict[str, Any] | None]] = []

    def earlier(n: str) -> None:
        d = layout.run_dir(rid) / str(pid) / n
        for p in sorted(d.glob("a*/out.json"), key=lambda q: int(q.parent.name[1:])):
            items.append((n, int(p.parent.name[1:]), read_json(p).get("note")))

    if node == "reason":
        seen = set()
        for h in cur.get("path", {}).get("fn_hashes", []):
            if store.has_summary(layout, h):
                rec = read_json(store.summary_path(layout, h))
                src = tuple((rec.get("from") or {}).get(k) for k in ("run_id", "path_id", "attempt"))
                if src not in seen:  # one note covers a whole summarize batch
                    seen.add(src)
                    items.append(("summarize", src[2], rec.get("note")))
        focus = cur.get("path", {}).get("focus")
        if focus and (p := latest_out(layout, rid, focus["from_path"], "reason")):
            items.append(("reason", int(p.parent.name[1:]), read_json(p).get("note")))
        earlier("reason")
    elif node == "poc_writer":
        # the hypothesis that got here; notes on refuted ones only lead away from it
        p = basis_out(layout, state, "reason")
        note = (read_json(p).get("note") or {}) if p else {}
        if _reproduced(layout, state):
            note = {k: v for k, v in note.items() if k != "reasoning"}
        items = [("reason", int(p.parent.name[1:]), note)] if p else []
        earlier("poc_writer")
    return [{"from": n, "attempt": k, "verified": False, "note": note} for n, k, note in items
            if note and any(note.get(x) for x in ("reasoning", "rejected", "open_questions"))]


def found_here(layout: Layout, state: dict[str, Any]) -> list[dict[str, Any]]:
    """Defects earlier paths of this run already took as far as the web search, one entry each."""
    out = []
    aside = [{"path_id": w["current"]["path_id"], "basis": w["current"].get("basis"), "verdict": f"waits for a human at {w['gate']}"}
             for w in state.get("waiting") or []]
    for r in [*(state.get("results") or []), *aside]:
        pid, basis = r["path_id"], r.get("basis") or {}
        hp = layout.abs(basis["handoff"]) if "handoff" in basis else latest_out(layout, state["run_id"], pid, "handoff")
        if hp is None:
            continue
        pp = latest_out(layout, state["run_id"], pid, "prove")
        hyp = read_json(hp)["body"].get("hypothesis") or {}
        other = read_json(pp)["body"].get("other_defect") if pp else None
        # the Orchestrator can go back from a proof: then the path has handed on more than one hypothesis
        rest = [read_json(p)["body"].get("hypothesis") or {} for p in sorted(hp.parent.parent.glob("a*/out.json")) if p != hp]
        seen = set()
        for d, verdict in ((hyp, None if other else r["verdict"]), (other or {}, r["verdict"]), *((x, None) for x in rest)):
            if d.get("defect_site") and (d["defect_site"], d["cwe"]) not in seen:
                seen.add((d["defect_site"], d["cwe"]))
                out.append({"path_id": pid, "verdict": verdict or "not proved", "cwe": d["cwe"], "defect_site": d["defect_site"],
                            "summary": d["summary"][:600]})
    return out


def same_as(layout: Layout, state: dict[str, Any], hyp: dict[str, Any]) -> str | None:
    """The earlier path of this run with the same place and kind of defect."""
    key = (hyp.get("defect_site"), hyp.get("cwe"))
    # A path opened for another cause that an earlier path named may well end at the same call: that is no repetition.
    sibling = ((state["current"].get("path") or {}).get("focus") or {}).get("from_path")
    return next((d["path_id"] for d in found_here(layout, state) if (d["defect_site"], d["cwe"]) == key and d["path_id"] != sibling), None)


NAME = re.compile(r"[A-Za-z][A-Za-z0-9._+-]{2,39}")
VERSION = re.compile(r"[0-9][A-Za-z0-9._+-]{2,19}")
REPO = re.compile(r"https?://(?:www\.)?((?:github|gitlab)\.com/[A-Za-z0-9_-]+/([A-Za-z0-9._-]+))")


def product_seen(layout: Layout, state: dict[str, Any]) -> dict[str, str]:
    """Product name and version reason read in the program, for the web search. Only what really is in the file: a name
    made up or remembered would send the search astray."""
    files = [Path(p["path"]) for p in state["target"].get("programs", [])]
    data = [f.read_bytes() for f in files if f.is_file()]
    for p in sorted(layout.run_dir(state["run_id"]).glob("p*/reason/a*/out.json"), key=lambda q: q.stat().st_mtime, reverse=True):
        if (p.parent / "commit_failed.json").is_file():
            continue
        got = read_json(p)["body"].get("product") or {}
        name, version = str(got.get("name") or ""), str(got.get("version") or "")
        if NAME.fullmatch(name) and any(name.encode() in d for d in data):
            ok = VERSION.fullmatch(version) and any(version.encode() in d for d in data)
            return {"product": name, **({"version": version} if ok else {})}
    return {}


def _repos(layout: Layout, state: dict[str, Any], product: str) -> list[str]:
    """Public repositories named like the product that the program itself mentions."""
    p = layout.run_dir(state["run_id"]) / "program.json"
    found = [m for s in (read_json(p).get("strings", []) if p.is_file() else []) for m in REPO.finditer(s["value"])]
    return list(dict.fromkeys(f"https://{m[1].removesuffix('.git')}" for m in found
                              if m[2].removesuffix(".git").lower() == product.lower()))[:3]


def upstream_history(layout: Layout, dup: dict[str, Any], target: dict[str, Any], out: Path) -> dict[str, Any] | None:
    """Commits the product made after the analysed release, from a local copy (nothing leaves): a defect fixed there is
    known even when no advisory names it. Their pages count as returned by a search."""
    repo, product = str(dup.get("upstream") or ""), str(target.get("product") or "").lower()
    version = str(target.get("version") or "")
    if not repo or product != str(dup.get("upstream_product") or "").lower() or not VERSION.fullmatch(version):
        return None
    tag = str(dup.get("upstream_tag") or "").format(version=version, under=version.replace(".", "_"))
    r = subprocess.run(["git", "--git-dir", str(layout.root / repo), "log", "--format=%h%x09%cs%x09%s", "-n", "800",
                        f"{tag}..HEAD", "--"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    if r.returncode:
        return None
    base = str(dup.get("upstream_url") or "").rstrip("/")
    rows = [line.split("\t", 2) for line in r.stdout.splitlines()]
    # one line a commit: an object per commit made in.json too long to be read in one go
    commits = [f"{h} {d} {s[:120]}" for h, d, s in rows]
    if commits:
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out.parent / "tool_log.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"tool": "upstream", "live": True, "count": len(commits), "urls": [f"{base}/commit/{h}" for h, _, _ in rows]}) + "\n")
    return {"since": tag, "commit_url": f"{base}/commit/", "commits": commits}


def published(layout: Layout, state: dict[str, Any], target: dict[str, Any], out: Path) -> dict[str, Any]:
    """Published vulnerabilities of the product (SPEC 13.4). Its pages count as returned by a search: they go to the log."""
    from vh.hooks_policy import Deny, _outbound

    name, version = str(target.get("product") or ""), str(target.get("version") or "")
    if not NAME.fullmatch(name):
        return {"ok": False, "error": "no product name known"}
    args = [name, version if VERSION.fullmatch(version) else "", *_repos(layout, state, name)]
    try:
        _outbound(layout, "WebSearch", {"query": " ".join(args)})
        script = Path(__file__).resolve().parents[2] / "infra" / "osv_lookup.py"
        r = json.loads(subprocess.run([sys.executable, "-I", str(script), *args], capture_output=True, text=True, timeout=25,
                                      stdin=subprocess.DEVNULL).stdout)
    except (Deny, subprocess.TimeoutExpired, ValueError) as exc:
        return {"ok": False, "error": f"lookup failed: {type(exc).__name__}"}
    if r["ok"]:
        out.parent.mkdir(parents=True, exist_ok=True)
        urls = [u for k in r["known"] for u in (k["url"], *k["refs"])]
        with open(out.parent / "tool_log.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"tool": "osv", "asked": args, "live": True, "count": len(r["known"]), "urls": urls}) + "\n")
    return r


def _program_hints(layout: Layout, state: dict[str, Any]) -> dict[str, Any]:
    """Strings and imports that hint at arguments and ports (SPEC 10.2). Only strings the code refers to."""
    p = layout.run_dir(state["run_id"]) / "program.json"
    if not p.is_file():
        return {"imports": [], "strings": []}
    prog = read_json(p)
    strings = [s["value"][:200] for s in prog.get("strings", []) if s.get("refs") and len(s["value"]) >= 2]
    return {"imports": sorted({i["name"] for i in prog.get("imports", [])})[:200],
            "strings": list(dict.fromkeys(strings))[:120]}


# what the hypothesis stage argued, as opposed to what it claims and where
REASONING = ("explanation", "expected_symptom")


def _reproduced(layout: Layout, state: dict[str, Any]) -> bool:
    p = basis_out(layout, state, "handoff")
    return bool(p) and (read_json(p)["body"].get("repro") or {}).get("reproduced") is True


def _what_ran(summ: dict[str, Any]) -> dict[str, Any]:
    """For the reviewer: what code saw. Without empty fields, and without the `reach` lines, which are the PoC writer's argument."""
    normal = summ.get("normal_use") or {}
    return {"runs": [{k: v for k, v in r.items() if k != "nonce" and v not in (None, [], "")} for r in summ.get("runs") or []],
            "warnings": [w for w in summ.get("warnings") or [] if not w.startswith("reach:")],
            **({"normal_use": {k: normal[k] for k in ("result", "tried") if k in normal}} if normal else {})}


def _finding(ho: dict[str, Any]) -> dict[str, Any]:
    """What poc_writer has to trigger, from the handoff: all of it in in.json, so nothing has to be looked up first."""
    rep = ho.get("repro")
    runs = (rep or {}).get("runs") or [{}]
    hyp = ho.get("hypothesis") or {}
    if (rep or {}).get("reproduced"):  # the script shows how it is done; the reasoning would only lead the PoC along
        hyp = {k: v for k, v in hyp.items() if k not in REASONING}
    return {"hypothesis": hyp,
            "claims_verified": ho.get("claims_verified") or [], "claims_open": ho.get("claims_open") or [],
            "repro": {**{k: rep.get(k) for k in ("reproduced", "setup", "guarded", "script", "faked") if k in rep}, "events": runs[0].get("events")} if rep else None}


def _task(layout: Layout, state: dict[str, Any], node: str, cfg: dict[str, Any], out: Path) -> dict[str, Any]:
    cur = state.get("current") or {}
    t = state["target"]
    if node == "screen":
        question = QUESTION.get(cur["path"].get("view"))
        return {"path": cur["path"], **({"question": question} if question else {}), "found_in_this_run": found_here(layout, state)}
    if node == "summarize":
        return {"functions": cur["missing_summaries"][: cfg["graph"]["summarize_batch"]]}
    if node == "reason":
        question = QUESTION.get(cur["path"].get("view"))
        prev = latest_out(layout, state["run_id"], cur["path_id"], "reason") if cur.get("only") else None
        # not why it was put off: reason judges the code itself
        return {"path": {k: v for k, v in cur["path"].items() if k != "screened"}, **({"question": question} if question else {}),
                "related_records": select.related(layout, state),
                "found_in_this_run": found_here(layout, state),
                **({"only": cur["only"], "previous": layout.rel(prev)} if prev else {})}
    if node == "dup_checker":
        # Search clues only, never host paths (SPEC 10.2). Clues from inside the binary only when they may be searched.
        path = cur["path"]
        target = {k: t.get(k) for k in ("vendor", "platform", "product", "version")}
        if not target["product"]:
            target.update(product_seen(layout, state))
        programs = [p["id"] for p in t.get("programs", [])]
        mode = cfg.get("dup", {}).get("search", "names")  # a run made before the setting existed gets the strict mode
        task = {"target": target, "programs": programs, "search": dup_rules.search_task(mode, target, programs),
                **({"defect": cur["other_defect"]} if cur.get("other_defect") else {})}
        if mode != "off" and cfg.get("dup", {}).get("osv", True):
            task["published"] = published(layout, state, target, out)
        if mode != "off" and (seen := upstream_history(layout, cfg.get("dup", {}), target, out)):
            task["upstream"] = seen
        if mode != "open":
            return task
        return {**task, "functions": path.get("names", []), "sink": select.sink_name(path.get("sink")),
                "strings": [x for x in _program_hints(layout, state)["strings"] if "/home/" not in x][:60]}
    if node == "poc_writer":
        ho = latest_out(layout, state["run_id"], cur["path_id"], "handoff")
        found = read_json(ho)["body"] if ho else {}
        prev = latest_out(layout, state["run_id"], cur["path_id"], "poc_writer") if cur["attempt"]["prove"] else None
        runner = found.get("runner") or {}
        fixed = runner.get("fixed_launch")
        env = scene.find(layout, state["run_id"], cur["path_id"], int(out.parent.name[1:]))
        return {"finding": _finding(found), **({"previous": read_json(prev)["body"]} if prev else {}),
                **({"environment": env} if env else {}),
                "runner": {**{k: t.get(k) for k in ("arch", "endian", "bits")}, **runner},
                "found_in_this_run": found_here(layout, state),
                "channel_rules": channel_rules(cfg["prove"]), "program_hints": _program_hints(layout, state),
                **({"launch_note": f"launch is pinned by a human ({fixed}); yours is ignored"} if fixed else {})}
    if node == "normal_use":
        # Nothing about the finding, not even the story: it has to look for ways that need no defect.
        sc = scene.in_force(layout, state["run_id"], cur["path_id"])
        poc = read_json(latest_out(layout, state["run_id"], cur["path_id"], "poc_writer"))["body"]
        assert sc is not None
        return {"want": scene.want(poc["marker_type"]), "identity": scene.identity(sc), "channel": poc["trigger"]["channel"],
                "environment": {k: sc[k] for k in ("protected", "launch", "files", "peers", "victim", "lock", "dockerfile", "local", "guarded") if k in sc},
                "victim_sent": scene.victim_sent(layout, state["run_id"], cur["path_id"]),
                "target": {k: t.get(k) for k in ("product", "version", "arch")},
                "channel_rules": channel_rules(cfg["prove"]), "program_hints": _program_hints(layout, state)}
    if node == "review":
        # The claim, the place and what was run. Neither the reasoning of the hypothesis stage nor that of the PoC's writer.
        pid = cur["path_id"]
        hyp = read_json(basis_out(layout, state, "handoff"))["body"]["hypothesis"]
        poc = read_json(latest_out(layout, state["run_id"], pid, "poc_writer"))["body"]
        proof = read_json(latest_out(layout, state["run_id"], pid, "prove"))["body"]
        env = scene.in_force(layout, state["run_id"], pid) or {}
        return {"claim": {k: hyp.get(k) for k in ("cwe", "defect_site", "entry", "summary")},
                "marker_type": poc["marker_type"], "shown": (poc.get("reach") or {}).get("shown"),
                "environment": {k: v for k, v in env.items() if k not in ("built", "story", "why")},
                "victim_sent": scene.victim_sent(layout, state["run_id"], pid),
                "poc": {k: poc[k]["code"] for k in ("trigger", "benign")},
                "proof": _what_ran(proof.get("summary") or {})}
    if node == "recorder":
        return records.recorder_task(layout, state)
    raise ValueError(node)


def build(layout: Layout, state: dict[str, Any], node: str, k: int, out: Path,
          cfg: dict[str, Any]) -> dict[str, Any]:
    cur = state.get("current") or {}
    inputs = [_ref(layout, p) for p in _inputs(layout, state, node)]
    return {
        "schema": IN_SCHEMA,
        "agent": AGENT_NAME[node],
        "out": layout.rel(out),
        "task": _task(layout, state, node, cfg, out),
        "feedback": None if node in ("dup_checker", "normal_use", "review") else cur.get("feedback"),  # written for reason, never for a searcher
        "prior_notes": prior_notes(layout, state, node),
        "retry_errors": [],
        "envelope": {"schema": f"snitch/{node}/v1", "node": node, "run_id": state["run_id"],
                     "path_id": cur.get("path_id") or "_run", "attempt": k, "inputs": inputs},
    }
