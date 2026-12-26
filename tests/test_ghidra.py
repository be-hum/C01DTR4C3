"""Real Ghidra on the fixtures: the known path is queued, claims are judged against the binary, and emulation separates
the vulnerable program from the one with the check. The verdicts are the reference; ranks and scores are not looked at."""
from __future__ import annotations

from typing import Any

import pytest
from conftest import ROOT, Analysed

from vh.evalh import load_case
from vh.graph.state import Layout
from vh.nodes.check import check_claims
from vh.nodes.emulate import build_init

pytestmark = [pytest.mark.ghidra, pytest.mark.timeout(600)]
PAIRS = {"stack_copy": ("parse_tlv", "memcpy"), "heap_copy": ("store", "memcpy"), "cmd_env": ("lookup", "system")}
EVERY = [n + s for n in PAIRS for s in ("", "_safe")]


def case(a: Analysed) -> dict[str, Any]:
    return load_case(Layout(ROOT), a.name)


def defect(a: Analysed) -> tuple[str, str]:
    fn, callee = PAIRS[a.name.removesuffix("_safe")]
    return a.fns[fn], a.site(fn, callee)


def verdicts(a: Analysed, *claims: tuple[str, dict[str, Any]]) -> list[str]:
    got = check_claims([{"id": f"c{i}", "type": t, "args": args} for i, (t, args) in enumerate(claims)], a.op,
                       a.program["callgraph"], 8, a.marks["sources"])
    return [c["result"] for c in got["claims"]]


@pytest.mark.parametrize("analysed", EVERY, indirect=True)
class TestEveryFixture:
    def test_known_path_is_queued(self, analysed: Analysed):
        """The addresses in eval/cases still fit the binary, and nothing dropped the path as harmless."""
        known = case(analysed)["known"]
        assert known["sink_site"] == defect(analysed)[1]
        assert [p for p in analysed.queue if p["source"] == known["source"] and p["sink"].endswith("@" + known["sink_site"])
                and [n for n in p["nodes"] if n in known["path"]] == known["path"]]

    def test_true_and_false_claims(self, analysed: Analysed):
        fn, site = defect(analysed)
        callee = PAIRS[analysed.name.removesuffix("_safe")][1]
        assert verdicts(analysed, ("callsite_exists", {"caller": fn, "callee": callee, "site": site}),
                        ("callsite_exists", {"caller": fn, "callee": "strcpy", "site": site}),
                        ("callsite_exists", {"caller": analysed.fns["main"], "callee": callee, "site": site}),
                        ("path_reachable", {"from": analysed.fns["main"], "to": fn}),
                        ("path_reachable", {"from": fn, "to": analysed.fns["main"]})) == [
                            "verified", "mismatch", "mismatch", "verified", "mismatch"]

    def test_emulation(self, analysed: Analysed):
        fn, site = defect(analysed)
        if analysed.name.startswith("cmd_env"):
            fields = [{"name": "q", "offset": 0, "size": 32, "role": "payload", "value": "x;touch /tmp/marker"}]
        else:
            fields = [{"name": "type", "offset": 0, "size": 1, "role": "other"},
                      {"name": "len", "offset": 1, "size": 2, "role": "length", "value": "0xc8"},
                      {"name": "body", "offset": 3, "size": 200, "role": "payload", "fill": "A"}]
        entry, init = build_init({"cwe": "CWE-0", "defect_site": site, "input_format": {
            "entry": fn, "fields": fields, "emu_args": [{"param": "param_1", "points_to": fields[0]["name"]}]}},
            analysed.program["callgraph"])
        got = analysed.op("emulate", fn=entry, init=init, max_steps=200000, timeout_s=60, max_unstubbed=8)
        assert got["result"] == ("no_trigger" if analysed.name.endswith("_safe") else "local_trigger"), got


@pytest.mark.parametrize("analysed", ["stack_copy", "stack_copy_safe", "heap_copy", "heap_copy_safe"], indirect=True)
def test_missing_length_check(analysed: Analysed):
    """The claim that separates the two builds of a program: true without the check, refuted with it."""
    site = defect(analysed)[1]
    want = "mismatch" if analysed.name.endswith("_safe") else "verified"
    assert verdicts(analysed, ("no_bound_check", {"site": site, "arg_index": 2})) == [want]


@pytest.mark.parametrize("analysed", ["stack_copy"], indirect=True)
def test_data_flow_and_frame(analysed: Analysed):
    fn, site = defect(analysed)
    source = case(analysed)["known"]["source"]
    buf = next(x["name"] for x in analysed.op("frame_layout", fn=fn)["locals"] if x["offset"] == -88)  # objdump: rbp-0x50
    assert verdicts(analysed, ("arg_from_source", {"site": site, "arg_index": 1, "source": source}),
                    ("arg_from_source", {"site": site, "arg_index": 1, "source": "getenv"}),
                    ("ret_distance", {"fn": fn, "buffer": buf, "distance": 88}),
                    ("ret_distance", {"fn": fn, "buffer": buf, "distance": 64})) == [
                        "verified", "mismatch", "verified", "mismatch"]


@pytest.mark.parametrize("analysed", ["heap_copy"], indirect=True)
def test_flow_through_a_global_stays_open(analysed: Analysed):
    """The packet goes through a static buffer, which the slice cannot follow: neither proven nor refuted."""
    source = case(analysed)["known"]["source"]
    assert verdicts(analysed, ("arg_from_source", {"site": defect(analysed)[1], "arg_index": 1, "source": source})) == [
        "unverifiable"]
    other = {"site": defect(analysed)[1], "arg_index": 1, "source": "getenv"}
    assert verdicts(analysed, ("arg_from_source", other)) == ["mismatch"]  # the program has no such source


@pytest.mark.parametrize("analysed", ["cmd_env"], indirect=True)
def test_literal_does_not_come_from_input(analysed: Analysed):
    """A string literal has an address too, but nobody can write there: the claim stays refuted."""
    source = case(analysed)["known"]["source"]
    fmt = {"site": analysed.site("lookup", "snprintf"), "arg_index": 2, "source": source}
    assert verdicts(analysed, ("arg_from_source", fmt)) == ["mismatch"]
