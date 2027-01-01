"""Tool-call policy for Orchestrator sessions (SPEC 13). Pure decision logic; .claude/hooks/guard.py feeds it.

Allowlists, not blocklists: a command is allowed because it has a known harmless shape, never because no bad word
was found in it. Whoever is not recognised, and any state that cannot be read, is refused (fail-closed).
Standard library only: the hook runs under the system Python.
"""
from __future__ import annotations

import getpass
import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from vh.graph.edges import AGENT_NAME
from vh.graph.state import Layout, active_run, load
from vh.ids import utc_now
from vh.nodes import dup_rules

MCP = "mcp__ghidra__"
LAB = "mcp__lab__"
SEARCH = "mcp__search__web_search"  # infra/search_mcp.py; held to the same rules as WebSearch
READ_TOOLS = ("decompile", "xrefs", "func_info", "callsite_args", "frame_layout", "slice_back", "search_symbols",
              "search_strings", "disassemble", "calls", "field_uses")
# Build prompt 6.4. Same table as the agents' frontmatter `tools:` (a test compares the two).
AGENT_TOOLS: dict[str, frozenset[str]] = {
    "screen": frozenset({"Read", "Write", *(MCP + t for t in READ_TOOLS)}),
    "summarize": frozenset({"Read", "Write", *(MCP + t for t in ("decompile", "xrefs", "func_info"))}),
    "reason": frozenset({"Read", "Write", *(MCP + t for t in READ_TOOLS), MCP + "run_script",
                         LAB + "sh", LAB + "request"}),
    "dup-checker": frozenset({"WebSearch", SEARCH, "WebFetch", "Read", "Write"}),
    "poc-writer": frozenset({"Read", "Write", LAB + "set_scene", LAB + "try_poc", LAB + "sh", LAB + "request"}),
    "normal-use": frozenset({"Read", "Write", LAB + "try_poc", LAB + "sh"}),
    "review": frozenset({"Read", "Write", *(MCP + t for t in READ_TOOLS)}),
    "recorder": frozenset({"Read", "Write"}),
}
# Claude Code plumbing: ToolSearch only loads tool schemas, SubagentHandback returns the final answer.
HARNESS_SUB = frozenset({"ToolSearch", "SubagentHandback"})
AGENT_TOOL_NAMES = ("Agent", "Task")
AGENT_KEYS = {"description", "prompt", "subagent_type", "run_in_background"}

# One plain `vh <subcommand> args`: no quotes, expansion, redirection, separators or newlines can match.
VH_COMMAND = re.compile(r"vh (?:run|next|commit|status|replay|ghidra|tools|eval)(?: [A-Za-z0-9._/@=:+-]+)*")


class Deny(Exception):
    """The call is refused; the message is shown to the model."""


def agent_prompt(in_path: str, out_path: str) -> str:
    """The only thing the Orchestrator ever says to a subagent. Information travels in files, not in prompts."""
    return f"Read {in_path}, write {out_path}, reply with the out path only."


def _pending(layout: Layout) -> dict[str, Any]:
    rid = active_run(layout)
    if not rid:
        raise Deny("no active run")
    s = load(layout, rid)
    p = s.get("pending") or {}
    if s.get("status") != "awaiting_agent" or p.get("kind") != "agent":
        raise Deny(f"vh is not waiting for an agent (status {s.get('status')}); run vh next")
    return {**p, "run_id": rid}


def _resolve(raw: Any, cwd: str) -> Path:
    if not isinstance(raw, str) or not raw:
        raise Deny("missing file_path")
    p = Path(raw)
    return (p if p.is_absolute() else Path(cwd) / p).resolve()


def _main(layout: Layout, tool: str, ti: dict[str, Any], cwd: str) -> None:
    if tool == "ToolSearch":
        return
    if tool == "Bash":
        cmd = ti.get("command")
        if not isinstance(cmd, str) or not VH_COMMAND.fullmatch(cmd.strip(" ")):
            raise Deny("the Orchestrator may only run one plain `vh next|commit|status|run|replay ...` command. "
                       "Gates are opened by a human in their own terminal"
                       + (". A path with spaces or non-English letters works only from a terminal: the user can close this "
                          "window and run `coldtrace <path>`" if str(cmd).startswith("vh run ") else ""))
        return
    if tool == "Read":
        p = _resolve(ti.get("file_path"), cwd)
        root = layout.root.resolve()
        if p == root / "AGENTS.md" or (p.is_relative_to(root / "runs") and p.suffix in (".json", ".md")):
            return
        raise Deny("the Orchestrator may only read runs/**.json, runs/**.md and AGENTS.md")
    if tool == "Write":
        rid = active_run(layout)
        p = (load(layout, rid).get("pending") or {}) if rid else {}
        want = layout.abs(p["out"]) if p.get("kind") == "main" else None
        if want is None or _resolve(ti.get("file_path"), cwd) != want.resolve() or want.is_symlink() \
                or not want.resolve().is_relative_to(layout.runs.resolve()):
            raise Deny("the Orchestrator may only write the `out` file of a `decide` step that is waiting")
        return
    if tool in AGENT_TOOL_NAMES:
        p = _pending(layout)
        want = AGENT_NAME[p["agent"]]
        if ti.get("subagent_type") != want:
            raise Deny(f"vh next named the agent '{want}', not '{ti.get('subagent_type')}'")
        extra = set(ti) - AGENT_KEYS
        if extra:
            raise Deny(f"do not pass {', '.join(sorted(extra))} when calling an agent (its definition decides)")
        prompt = agent_prompt(p["in"], p["out"])
        if str(ti.get("prompt", "")).strip() != prompt:
            raise Deny(f"the agent prompt must be exactly: {prompt}")
        return
    raise Deny(f"the Orchestrator may not use {tool}; only vh commands, the agent vh next names, and the `out` file of a `decide` step")


EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", re.IGNORECASE)
RUN_OR_HASH = re.compile(r"r\d{14}-[0-9a-f]{6}|\b[0-9a-f]{40,64}\b", re.IGNORECASE)


def _search_mode(layout: Layout, p: dict[str, Any], tool: str, ti: dict[str, Any]) -> None:
    """The run's `dup.search` setting, as vh wrote it into in.json (the agent cannot change that file)."""
    s = json.loads(layout.abs(p["in"]).read_text(encoding="utf-8"))["task"]["search"]
    if s["mode"] == "open":
        return
    if s["mode"] != "names":
        raise Deny("web search is switched off for this run (dup.search); do not retry, write status unverifiable")
    if tool == "WebSearch":
        extra = set(ti) - {"query", "mode"}
        if extra:
            raise Deny(f"search with `query` only, without {', '.join(sorted(extra))}")
        why = dup_rules.query_refusal(ti.get("query"), s["names"])
    else:
        why = dup_rules.fetch_refusal(str(ti.get("url") or ""), layout.abs(p["dir"]) / "tool_log.jsonl")
    if why:
        raise Deny(why)


def _outbound(layout: Layout, tool: str, ti: dict[str, Any]) -> None:
    """What may never leave the machine through a search or fetch, whatever the mode (SPEC 13.4)."""
    text = " ".join(str(ti.get(k) or "") for k in ("query", "url", "prompt"))
    low = f"{text} {unquote_plus(text)}".lower()
    home, root = str(Path.home()).lower(), str(layout.root.resolve()).lower()
    user = getpass.getuser().lower()
    if any(x in low for x in ("/home/", "/users/", "/root/", "/mnt/", "/target/", "file:", home, root)):
        raise Deny("a local path must not appear in a search or fetch")
    if re.search(rf"(?<![a-z0-9]){re.escape(user)}(?![a-z0-9])", low) or RUN_OR_HASH.search(low):
        raise Deny("a user name, run id or file hash must not appear in a search or fetch")
    # Claude Code puts the account's address into every agent's context. A URL path may hold one: list archives do.
    sent = " ".join([str(ti.get("query") or ""), str(ti.get("prompt") or ""),
                     *re.split(r"[?#]", str(ti.get("url") or ""), maxsplit=1)[1:]])
    if EMAIL.search(f"{sent} {unquote_plus(sent)}"):
        raise Deny("an email address must not appear in a search or fetch")
    if tool == "WebFetch":
        u = urlsplit(str(ti.get("url") or ""))
        host = (u.hostname or "").rstrip(".").lower()
        if u.scheme not in ("http", "https") or "." not in host or host.endswith((".local", ".internal", ".localhost")):
            raise Deny("only public http(s) pages may be fetched")
        try:
            public = ipaddress.ip_address(host).is_global
        except ValueError:
            public = not re.fullmatch(r"[0-9.xa-f]+", host)  # 127.1, 0x7f.1 and other numeric spellings
        if not public:
            raise Deny("only public http(s) pages may be fetched")


def _search_results(resp: Any) -> dict[str, Any]:
    """What the MCP search tool returned, in the shape of WebSearch's response. An error or no result: not live."""
    if isinstance(resp, dict):
        resp = resp.get("content", resp)
    if isinstance(resp, list):
        resp = "".join(str(b.get("text") or "") for b in resp if isinstance(b, dict))
    try:
        got = json.loads(resp) if isinstance(resp, str) else resp
        if isinstance(got, dict) and isinstance(got.get("result"), str):  # how the client passes a FastMCP string on
            got = json.loads(got["result"])
        hits = [x for x in got["results"] if isinstance(x, dict) and x.get("url")]
    except (ValueError, KeyError, TypeError):
        return {}
    return {"results": [{"content": hits}]} if hits else {}


def log_web(layout: Layout, event: dict[str, Any]) -> None:
    """PostToolUse: record what dup_checker's search really returned, for vh commit to compare (SPEC 13.4).

    `live` is true only for results of a real search. A model without web search answers from memory and still looks
    successful (M6 probe): its `results` holds plain text and no result list.
    """
    tool = event.get("tool_name")
    if tool == SEARCH:
        tool = "WebSearch"
    if event.get("agent_type") != "dup-checker" or tool not in ("WebSearch", "WebFetch"):
        return
    p = _pending(layout)
    if p["agent"] != "dup_checker":
        return
    ti, resp = event.get("tool_input") or {}, event.get("tool_response")
    if event.get("tool_name") == SEARCH:
        resp = _search_results(resp)
    resp = resp if isinstance(resp, dict) else {}
    if tool == "WebSearch":
        lists = [r["content"] for r in resp.get("results") or [] if isinstance(r, dict) and isinstance(r.get("content"), list)]
        urls = [x["url"] for c in lists for x in c if isinstance(x, dict) and x.get("url")]
        rec = {"tool": tool, "query": ti.get("query"), "live": bool(lists), "count": len(urls), "urls": urls}
    else:
        rec = {"tool": tool, "live": resp.get("code") == 200, "code": resp.get("code"),
               "urls": sorted({u for u in (ti.get("url"), resp.get("url")) if u})}
    with open(layout.abs(p["dir"]) / "tool_log.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({**rec, "at": utc_now()}, sort_keys=True) + "\n")


def _sub(layout: Layout, agent: Any, tool: str, ti: dict[str, Any], cwd: str) -> None:
    if agent not in AGENT_TOOLS:
        raise Deny(f"unknown agent '{agent}'")
    if tool in HARNESS_SUB:
        return
    if tool not in AGENT_TOOLS[agent]:
        raise Deny(f"{agent} may not use {tool}")
    p = _pending(layout)
    if AGENT_NAME[p["agent"]] != agent:
        raise Deny(f"vh is waiting for {AGENT_NAME[p['agent']]}, not {agent}")
    if tool in ("WebSearch", SEARCH, "WebFetch"):
        kind = "WebSearch" if tool == SEARCH else tool
        _outbound(layout, kind, ti)
        _search_mode(layout, p, kind, ti)
    elif tool == LAB + "request":  # `sh` needs no rule: the lab has no network, host files or run data
        _outbound(layout, tool, {"url": ti.get("what")})
    elif tool == LAB + "set_scene":  # its images are built with the package archives in reach
        for url in re.findall(r"https?://[^\s\"'\\]+", json.dumps(ti.get("scene"))):
            if "127.0.0.1" not in url and "localhost" not in url:
                _outbound(layout, tool, {"url": url})
    elif tool == "Write":
        want = layout.abs(p["out"])
        got = _resolve(ti.get("file_path"), cwd)
        # resolve() on both sides, so neither `..` nor a planted link can point the write elsewhere
        if got != want.resolve() or want.is_symlink() or not want.resolve().is_relative_to(layout.runs.resolve()):
            raise Deny(f"{agent} may only write {p['out']}")
    elif tool == "Read":
        got = _resolve(ti.get("file_path"), cwd)
        inj = json.loads(layout.abs(p["in"]).read_text(encoding="utf-8"))
        ok = {layout.abs(x).resolve() for x in (p["in"], p["out"], *(r["path"] for r in inj["envelope"]["inputs"]))}
        if got not in ok:
            raise Deny(f"{agent} may only read its in.json and the files listed in envelope.inputs")


def decide(layout: Layout, event: dict[str, Any]) -> str | None:
    """None = allowed, else the reason for refusing. Never raises: anything unexpected is a refusal."""
    try:
        tool, ti = event["tool_name"], event.get("tool_input") or {}
        cwd = event.get("cwd") or str(layout.root)
        if event.get("agent_id") or event.get("agent_type"):
            _sub(layout, event.get("agent_type"), tool, ti, cwd)
        else:
            _main(layout, tool, ti, cwd)
        return None
    except Deny as exc:
        return str(exc)
    except Exception as exc:  # noqa: BLE001 - fail closed
        return f"policy check failed ({type(exc).__name__}: {exc}); refused"
