"""eval/cases can be loaded and scored. Whether their addresses are right is checked with Ghidra in test_ghidra.py."""
from __future__ import annotations

import pytest
from conftest import BIN, ROOT

from vh.evalh import case_ids, load_case
from vh.graph.state import Layout
from vh.jsonio import read_json

LAYOUT = Layout(ROOT)


@pytest.mark.parametrize("cid", case_ids(LAYOUT))
def test_case_is_usable(cid):
    c = load_case(LAYOUT, cid)
    if c["binary"].startswith("eval/cve/bin/"):  # downloaded on demand, not in the repository
        name = c["binary"].split("/")[3]
        assert name in {e["name"] for e in read_json(ROOT / "eval/cve/packages.json")}
        return
    assert (ROOT / c["binary"]).is_file()


def test_vulnerable_and_safe_build_come_in_pairs():
    ids = set(case_ids(LAYOUT))
    assert {p.name for p in BIN.glob("*_safe")} <= ids
    for cid in sorted(i for i in ids if i.endswith("_safe")):
        vuln, safe = (load_case(LAYOUT, i)["expect"] for i in (cid.removesuffix("_safe"), cid))
        assert vuln["emulate"] == "local_trigger" and "prove" in vuln
        assert safe["emulate"] == "no_trigger" and "prove" not in safe  # a safe path must end before a PoC is written


def test_every_cve_case_has_a_fixed_build():
    cve = {i for i in case_ids(LAYOUT) if i.startswith("cve_")}
    assert cve and {i.removesuffix("_fixed") for i in cve} == {i for i in cve if not i.endswith("_fixed")}
    for i in cve:
        c = load_case(LAYOUT, i)
        assert c["known"]["cve"].startswith("CVE-") and c["known"]["defect_fns"] and c["known"]["defect_cwes"]
        assert ("hypothesis" == c["expect"]["reason"]) != i.endswith("_fixed")
