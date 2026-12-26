"""eval/cases can be loaded and scored. Whether their addresses are right is checked with Ghidra in test_ghidra.py."""
from __future__ import annotations

import pytest

from conftest import BIN, ROOT
from vh.evalh import case_ids, load_case
from vh.graph.state import Layout

LAYOUT = Layout(ROOT)


@pytest.mark.parametrize("cid", case_ids(LAYOUT))
def test_case_is_usable(cid):
    c = load_case(LAYOUT, cid)
    assert (ROOT / c["binary"]).is_file()


def test_vulnerable_and_safe_build_come_in_pairs():
    ids = set(case_ids(LAYOUT))
    assert {p.name for p in BIN.glob("*_safe")} <= ids
    for cid in sorted(i for i in ids if i.endswith("_safe")):
        vuln, safe = (load_case(LAYOUT, i)["expect"] for i in (cid.removesuffix("_safe"), cid))
        assert vuln["emulate"] == "local_trigger" and "prove" in vuln
        assert safe["emulate"] == "no_trigger" and "prove" not in safe  # a safe path must end before a PoC is written
