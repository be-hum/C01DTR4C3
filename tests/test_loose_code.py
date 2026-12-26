"""Code that belongs to no function: found again behind jump tables, and reported when it stays lost."""
from __future__ import annotations

import pytest
from conftest import Analysed

from vh.nodes.coverage import measure
from vh.nodes.mark import load_rules


@pytest.mark.ghidra
@pytest.mark.timeout(600)
@pytest.mark.parametrize("analysed", ["switch_table"], indirect=True)
def test_cases_behind_a_jump_table_are_seen(analysed: Analysed):
    assert "strcpy" in {e["callee_name"] for e in analysed.program["callgraph"]}
    assert [p["sink"].split("@")[0] for p in analysed.queue] == ["strcpy"]
    assert analysed.op("loose_code") == []


def test_lost_code_is_never_complete(cfg):
    program = {"functions": [], "callgraph": [], "pointers": []}
    marks = {"sources": [], "sinks": [], "checks": [], "safe": []}
    lost = [{"at": "x!0x1000", "size": 141, "after": "x!0xf00"}]
    clean = measure(program, marks, [], [], cfg, load_rules(), set())
    cov = measure({**program, "loose_code": lost}, marks, [], [], cfg, load_rules(), set())
    assert clean["complete"] and clean["functions"]["bytes_outside"] == 0
    assert not cov["complete"] and cov["functions"]["bytes_outside"] == 141 and cov["loose_code"] == lost
