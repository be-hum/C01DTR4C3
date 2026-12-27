"""What reason can ask Ghidra over MCP: the lookups follow a value through a structure, no answer loses its rest, and
every question is on record."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT, Analysed

from vh.ghidra import lookups, ops, service
from vh.graph.state import Layout, set_active
from vh.hooks_policy import AGENT_TOOLS, MCP, READ_TOOLS
from vh.jsonio import write_json


def test_a_page_ends_between_entries_and_says_where_to_go_on():
    items = [{"n": i, "text": "가" * 20} for i in range(50)]
    got: list[Any] = []
    at: int | None = 0
    while at is not None:
        page = lookups.fit(items, at, 300)
        assert page["total"] == 50 and 0 < len(json.dumps(page["items"], ensure_ascii=False)) <= 300
        got, at = got + page["items"], page["next_offset"]
    assert got == items
    assert lookups.fit(items, 0, 1)["items"] == items[:1]  # one entry always gets through, so reading never stalls


def test_the_same_tools_are_named_everywhere():
    """A tool missing from one of the lists is silently refused in a run."""
    front = (ROOT / ".claude/agents/reason.md").read_text(encoding="utf-8").split("tools: ")[1].splitlines()[0].split(", ")
    allowed = json.loads((ROOT / ".claude/orchestrator.settings.json").read_text())["permissions"]["allow"]
    assert READ_TOOLS == ops.READ_ONLY_MCP_TOOLS and set(front) == AGENT_TOOLS["reason"]
    assert {MCP + t for t in READ_TOOLS} <= set(allowed)


def waiting(layout: Layout, agent: str = "reason") -> Path:
    """A run that waits for `agent`; returns its attempt folder."""
    d = layout.run_dir("r1") / "p0001" / agent / "a1"
    d.mkdir(parents=True)
    write_json(layout.state_file("r1"), {"pending": {"kind": "agent", "agent": agent, "dir": layout.rel(d)}})
    set_active(layout, "r1")
    return d / "ghidra_log.jsonl"


def test_a_question_is_kept_with_the_attempt_that_asked(tmp_path):
    service.log_query(tmp_path, tool="calls")  # nothing runs: no record, and no error either
    log = waiting(Layout(tmp_path))
    service.log_query(tmp_path, tool="calls", args={"fn": "p!0x1"})
    assert json.loads(log.read_text()) == {"tool": "calls", "args": {"fn": "p!0x1"}}


async def _ask(a: Analysed, requests: list[tuple[str, dict[str, Any]]]) -> list[Any]:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    from vh.ghidra import manage

    head = {"Authorization": f"Bearer {manage.ensure_token(a.layout)}"}
    async with (streamablehttp_client(f"http://127.0.0.1:{a.cfg['ghidra']['mcp_port']}/mcp", headers=head) as (r, w, _),
                ClientSession(r, w) as s):
        await s.initialize()
        return [json.loads((await s.call_tool(n, args)).content[0].text) for n, args in requests]


@pytest.mark.ghidra
@pytest.mark.timeout(600)
@pytest.mark.parametrize("analysed", ["fields"], indirect=True)
class TestFields:
    def test_who_writes_compares_and_uses_a_field(self, analysed: Analysed):
        def where(access: str, **more: Any) -> set[str]:
            return {x["name"] for x in analysed.op("field_uses", offset=0x120, access=access, **more)}

        assert where("write") == {"parse"} and where("read") == {"allowed", "copy"}
        assert where("any", fn=analysed.fns["copy"]) == {"copy"}

    def test_an_index_scale_is_no_offset(self, analysed: Analysed):
        assert not [x for x in analysed.op("field_uses", offset=8) if "*0x8]" in x["code"]]

    def test_a_call_through_a_table_is_shown_as_guessed(self, analysed: Analysed):
        got = {(x["name"], x["kind"]) for x in analysed.op("calls", fn=analysed.fns["copy"], direction="callers")}
        assert got == {("handle", "guessed")}
        got = {(x["name"], x["kind"]) for x in analysed.op("calls", fn=analysed.fns["handle"], direction="callees")}
        assert {("parse", "direct"), ("copy", "guessed"), (None, "indirect")} <= got

    def test_assembly_is_read_on_to_the_end_of_the_function(self, analysed: Analysed):
        at, seen = analysed.fns["handle"], []
        while at:
            r = analysed.op("disassemble", addr=at, count=7)
            seen, at = seen + r["code"].splitlines(), r["next"]
        whole = analysed.op("disassemble", addr=analysed.fns["handle"], count=400)
        assert seen == whole["code"].splitlines() and whole["next"] is None and "RET" in seen[-1]
        site = analysed.site("copy", "memcpy")
        near = analysed.op("disassemble", addr=site, count=1, before=2)["code"].splitlines()
        assert len(near) == 3 and near[2].startswith("0x" + site.split("!0x")[1]) and "memcpy" in near[2]

    def test_paged_decompilation_loses_nothing(self, analysed: Analysed):
        fn = analysed.fns["handle"]
        whole, at, text = analysed.op("decompile", fn=fn)["c"], 0, ""
        while at is not None:
            r = analysed.op("decompile", fn=fn, offset=at, max_json=300)
            assert r["c"] and len(json.dumps(r["c"], ensure_ascii=False)) <= 300
            text, at = text + r["c"], r["next_offset"]
        assert text == whole

    def test_over_mcp_and_on_record(self, analysed: Analysed):
        # the service writes below its --root, which for the fixtures is the layout's
        log, copy = waiting(analysed.layout), analysed.fns["copy"]
        uses, callers, bad, wrong = asyncio.run(_ask(analysed, [
            ("field_uses", {"field_offset": "0x120", "access": "write"}), ("calls", {"fn": copy}),
            ("disassemble", {"addr": "fields!0x1"}), ("field_uses", {"field_offset": "len"})]))
        assert [x["name"] for x in uses["items"]] == ["parse"] and uses["next_offset"] is None
        assert callers["total"] == 1 and "no function" in bad["detail"] and "number" in wrong["error"]
        recs = [json.loads(x) for x in log.read_text().splitlines()]
        assert [(r["tool"], r["ok"], r["complete"]) for r in recs] == [
            ("field_uses", True, True), ("calls", True, True), ("disassemble", False, True)]
        assert recs[1]["args"] == {"fn": copy, "direction": "callers"}
