"""`vh eval` must score check the way the run judged it: an undecided claim is not a refuted one (SPEC 7.2, 9.5, 16.3)."""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from vh.config import DEFAULTS
from vh.evalh import evaluate, score_run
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
    s, row = score(tmp_path, check_body(monkeypatch, results), {"N_CHECK": 1, "stages": False})  # one attempt: the path ends here
    assert s["results"][0]["verdict"] == "rejected"
    assert row["stages"]["check"] == {"result": "fail", "expected": "verified", "actual": "mismatch"}
    assert row["first_fail"] == "check"


def test_a_refuted_claim_that_is_being_judged_is_not_scored_yet(tmp_path, monkeypatch):
    s, row = score(tmp_path, check_body(monkeypatch, ["verified", "mismatch"]))
    assert s["node"] == "steer" and row["overall"] == "wait" and "check" not in {k for k, v in row["stages"].items() if v["result"] == "fail"}


def test_refuted_claim_stays_a_mismatch_when_the_defect_was_reproduced(tmp_path, monkeypatch):
    body = {**check_body(monkeypatch, ["verified", "mismatch"]), "repro": {"reproduced": True}}
    s, row = score(tmp_path, body)
    assert s["node"] == "steer"
    assert row["stages"]["check"]["actual"] == "mismatch"


def test_run_made_under_the_old_rule_keeps_it(tmp_path, monkeypatch):
    _, row = score(tmp_path, check_body(monkeypatch, ["verified", "unverifiable"]), {"open_claims": False, "N_CHECK": 1, "stages": False})
    assert row["stages"]["check"]["actual"] == "mismatch"


# ---- a stop value that did not stop the path: vh reproduced the defect (E36, E37) ------------------------------------
MISMATCH = ("check", {"claims": [{"id": "c1", "result": "mismatch"}], "all_verified": False, "repro": {"reproduced": True}})
VERIFIED = ("check", {"claims": [{"id": "c1", "result": "verified"}], "all_verified": True, "repro": {"reproduced": True}})
NO_TRIGGER = ("emulate", {"result": "no_trigger"})
TO_CONFIRMED = [("steer", {"choice": "go_on"}), ("handoff", {}), ("dup_checker", {"status": "not_found"}), ("gate1", {"decision": "approve"}),
                ("poc_writer", {}), ("prove", {"verdict": "confirmed"}),
                ("review", {"holds": "yes", "why": "w", "relies_on": []}), ("steer", {"choice": "go_on"}), ("recorder", {}),
                ("steer", {"choice": "go_on"}), ("gate2", {"decision": "approve"})]
REPRODUCED = pytest.mark.parametrize("found", [[MISMATCH], [VERIFIED, NO_TRIGGER]], ids=["check", "emulate"])


def score_path(root: Path, nodes: list[tuple[str, dict]], expect: dict) -> dict:
    layout, cfg = Layout(root), {"graph": DEFAULTS["graph"]}
    s = new_state("r1", {"sha256": "0"}, "defaults")
    s.update(node="enumerate", path_queue=[copy.deepcopy(PATH)])
    s, _, _ = step(s, "enumerate", {"next": PATH, "missing": []}, cfg)
    for i, (node, body) in enumerate([("reason", {"verdict": "hypothesis"}), *nodes]):
        ref = f"runs/r1/p0001/{node}/a{i}/out.json"
        write_json(root / ref, {"body": body})
        s, _, _ = step(s, node, body, cfg, body_ref=ref)
    write_json(layout.run_dir("r1") / "paths.json", [PATH])
    write_json(layout.state_file("r1"), s)
    known = {"source": PATH["source"], "sink_site": "srv!0x4012f0"}
    return score_run(layout, {"known": known, "expect": {"in_queue": True, **expect}}, "r1")


@REPRODUCED
def test_confirmed_path_is_not_scored_as_ended_early(tmp_path, found):
    row = score_path(tmp_path, found + TO_CONFIRMED, {"prove": "confirmed"})
    assert (row["overall"], row["first_fail"]) == ("pass", None)
    assert row["stages"]["prove"]["result"] == "pass"


@REPRODUCED
@pytest.mark.parametrize("after", [TO_CONFIRMED, []], ids=["confirmed", "at_handoff"])
def test_safe_case_fails_when_a_defect_was_reproduced(tmp_path, found, after):
    row = score_path(tmp_path, found + after, {"check": ["mismatch", "verified"], "emulate": "no_trigger"})
    assert (row["overall"], row["first_fail"]) == ("fail", "handoff")


def test_safe_case_that_was_dropped_still_passes(tmp_path):
    refused = ("check", {**MISMATCH[1], "repro": {"reproduced": False}})
    again = ("reason", {"verdict": "hypothesis"})
    ask = ("steer", {"choice": "ask", "question": "?", "why": "w"})
    row = score_path(tmp_path, [refused, ask, again, refused, ("steer", {"choice": "go_on"})], {"check": "mismatch", "emulate": "no_trigger"})
    assert row["overall"] == "pass" and row["stages"]["emulate"]["result"] == "n/a"


def test_the_proof_that_stands_is_scored_not_the_last_one(tmp_path):
    crash, failed, redo = ("prove", {"verdict": "crash_only"}), ("prove", {"verdict": "failed"}), ("steer", {"choice": "redo", "question": "?", "why": "w"})
    row = score_path(tmp_path, [VERIFIED, ("emulate", {"result": "local_trigger"}), *TO_CONFIRMED[:5], crash, redo, TO_CONFIRMED[4], failed,
                                *TO_CONFIRMED[7:]], {"prove": "crash_only"})
    assert row["overall"] == "pass"


# ---- known.defect_fns, known.defect_cwes: a hypothesis about something else is no hit --------------------------------
FIXED = {"reason": ["no_issue", "other_defect", "hypothesis"], "check": ["verified", "mismatch"], "emulate": "no_trigger"}


@pytest.mark.parametrize("site, cwe, expect, overall, actual", [
    ("srv!0x40120f", "CWE-121", {"reason": "hypothesis"}, "wait", "hypothesis"),
    ("srv!0x401240", "CWE-121", {"reason": "hypothesis"}, "fail", "other_defect"),
    ("libc!0x401200", "CWE-121", {"reason": "hypothesis"}, "fail", "other_defect"),
    ("srv!0x401240", "CWE-121", FIXED, "pass", "other_defect"),
    ("srv!0x40120f", "CWE-415", {"reason": "hypothesis"}, "fail", "other_defect"),  # same function, another defect
    ("srv!0x40120f", "CWE-415", FIXED, "pass", "other_defect"),
])
def test_hypothesis_must_be_about_the_known_defect(tmp_path, site, cwe, expect, overall, actual):
    layout, cfg, ref = Layout(tmp_path), {"graph": DEFAULTS["graph"]}, "runs/r1/p0001/reason/a1/out.json"
    s = new_state("r1", {"sha256": "0"}, "defaults")
    s.update(node="enumerate", path_queue=[copy.deepcopy(PATH)])
    s, _, _ = step(s, "enumerate", {"next": PATH, "missing": []}, cfg)
    body = {"verdict": "hypothesis", "hypothesis": {"defect_site": site, "cwe": cwe}}
    write_json(tmp_path / ref, {"body": body})
    s, _, _ = step(s, "reason", body, cfg, body_ref=ref)
    write_json(layout.run_dir("r1") / "program.json", {"functions": [{"id": "srv!0x401200", "size": 64}]})
    write_json(layout.run_dir("r1") / "paths.json", [PATH])
    write_json(layout.state_file("r1"), s)
    known = {"source": PATH["source"], "sink_site": "srv!0x4012f0", "defect_fns": ["srv!0x401200"],
             "defect_cwes": ["CWE-121", "CWE-787"]}
    row = score_run(layout, {"known": known, "expect": {"in_queue": True, "check": "verified", **expect}}, "r1")
    assert (row["overall"], row["stages"]["reason"]["actual"]) == (overall, actual)
