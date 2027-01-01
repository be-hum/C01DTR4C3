"""fast and precise: one code path with two sets of settings (vh/config.py MODES)."""
import pytest

from vh import config
from vh.graph import edges, gates
from vh.nodes import enumerate as enum


def test_no_mode_is_precise_and_fast_changes_settings(tmp_path):
    precise, fast = config.load(tmp_path), config.load(tmp_path, "fast")
    assert precise == config.load(tmp_path, "precise") and precise["agents"] == {}
    assert fast["graph"]["stop_on_confirmed"] and fast["graph"]["screen"] and not precise["graph"]["stop_on_confirmed"]
    assert fast["graph"]["normal_use"] and fast["graph"]["review"]  # checks stay
    with pytest.raises(ValueError):
        config.load(tmp_path, "quick")


def test_the_override_file_wins_over_the_mode(tmp_path):
    (tmp_path / "coldtrace.toml").write_text('[agents.reason]\nmodel = "x"\n[graph]\nscreen = false\n', encoding="utf-8")
    cfg = config.load(tmp_path, "fast")
    assert cfg["agents"]["reason"] == {"model": "x", "effort": "medium"} and cfg["graph"]["screen"] is False


def test_the_mode_of_a_run_from_before_modes():
    assert config.mode_of({"graph": {"stop_on_confirmed": True}}) == "fast"
    assert config.mode_of({"graph": {}}) == "precise"


@pytest.mark.parametrize("review, left", [(None, 0), ({"holds": "conditional"}, 0), ({"holds": "no"}, 1)])
def test_a_proof_the_review_rejected_does_not_stop_the_run(review, left):
    result = {"verdict": "confirmed", **({"review": review} if review else {})}
    assert len(enum.stopped([{"path_id": "p0002"}], [result], {"graph": {"stop_on_confirmed": True}})) == left


def test_fast_reports_what_it_did_not_look_at(tmp_path):
    fast = config.load(tmp_path, "fast")
    assert fast["graph"]["coverage"] and fast["enumerate"]["views"]["write"] == 10
    survey = {"sinks": {"missed": {"cut": 1}}}
    assert not edges._surveys({}, survey, fast) and edges._surveys({}, survey, config.load(tmp_path, "precise"))


def test_one_key_answers_are_decisions():
    assert gates._parse("1") == [("approve", [], None)] and gates._parse("2 p0003") == [("reject", ["p0003"], None)]
    assert gates._parse("12") is None and gates._parse("1.5") is None and gates._parse("3") is None
