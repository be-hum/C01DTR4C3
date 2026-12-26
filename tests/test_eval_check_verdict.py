"""`vh eval` must score check the way the run judged it: an undecided claim is not a refuted one (SPEC 7.2, 9.5, 16.3)."""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from vh.config import DEFAULTS
from vh.evalh import evaluate
from vh.graph.effects import step
from vh.graph.state import Layout, new_state
from vh.jsonio import sha256_file, write_json
from vh.nodes import check

PATH = {"path_id": "p0001", "nodes": ["srv!0x401200"], "source": "recv@srv!0x401230", "sink": "memcpy@srv!0x4012f0"}


def check_body(monkeypatch: pytest.MonkeyPatch, results: list[str]) -> dict:
    """The body the real check node writes when the claims come out as `results`."""
    monkeypatch.setattr(check, "verify", lambda claim, cx: claim)
    return check.check_claims([{"id": f"c{i}", "result": r} for i, r in enumerate(results, 1)], None, [], 8)


def score(root: Path, checked: dict, graph: dict | None = None) -> tuple[dict, dict]:
    """Take one path through reason and check with the real transition table, then score the run."""
    layout, run_id = Layout(root), "r1"
    binary = root / "srv"
    binary.write_bytes(b"binary")
    cfg = {"graph": {**DEFAULTS["graph"], **(graph or {})}}
    s = new_state(run_id, {"sha256": sha256_file(binary)}, "defaults")
    s.update(node="enumerate", path_queue=[copy.deepcopy(PATH)])
    s, _, _ = step(s, "enumerate", {"next": PATH, "missing": []}, cfg)
    for node, body in (("reason", {"verdict": "hypothesis"}), ("check", checked)):
        ref = f"runs/{run_id}/p0001/{node}/a1/out.json"
        write_json(root / ref, {"body": body})
        s, _, _ = step(s, node, body, cfg, body_ref=ref)
    write_json(layout.run_dir(run_id) / "paths.json", [PATH])
    write_json(layout.state_file(run_id), s)
    write_json(root / "eval" / "cases" / "c" / "case.json", {
        "binary": "srv", "known": {"source": PATH["source"], "sink_site": "srv!0x4012f0"},
        "expect": {"in_queue": True, "reason": "hypothesis", "check": "verified", "emulate": "local_trigger"}})
    return s, evaluate(layout)["cases"][0]


def test_open_claim_is_not_a_mismatch(tmp_path, monkeypatch):
    s, row = score(tmp_path, check_body(monkeypatch, ["verified", "unverifiable"]))
    assert s["node"] == "emulate"
    assert row["stages"]["check"] == {"result": "pass", "expected": "verified", "actual": "verified"}
    assert row["overall"] == "wait" and row["first_fail"] is None


def test_all_verified_still_passes(tmp_path, monkeypatch):
    _, row = score(tmp_path, check_body(monkeypatch, ["verified", "verified"]))
    assert row["stages"]["check"]["actual"] == "verified"


@pytest.mark.parametrize("results", [["verified", "mismatch"], ["verified", "unverifiable", "mismatch"], ["unverifiable"], []])
def test_refused_claims_are_a_mismatch(tmp_path, monkeypatch, results):
    s, row = score(tmp_path, check_body(monkeypatch, results), {"N_CHECK": 1})  # one attempt: the path ends here
    assert s["results"][0]["verdict"] == "rejected"
    assert row["stages"]["check"] == {"result": "fail", "expected": "verified", "actual": "mismatch"}
    assert row["first_fail"] == "check"


def test_refuted_claim_stays_a_mismatch_when_the_defect_was_reproduced(tmp_path, monkeypatch):
    body = {**check_body(monkeypatch, ["verified", "mismatch"]), "repro": {"reproduced": True}}
    s, row = score(tmp_path, body)
    assert s["node"] == "handoff"
    assert row["stages"]["check"]["actual"] == "mismatch"


def test_run_made_under_the_old_rule_keeps_it(tmp_path, monkeypatch):
    _, row = score(tmp_path, check_body(monkeypatch, ["verified", "unverifiable"]), {"open_claims": False, "N_CHECK": 1})
    assert row["stages"]["check"]["actual"] == "mismatch"
