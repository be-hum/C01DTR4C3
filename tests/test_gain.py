"""Most serious first (SPEC 7.8): what the attacker ends up with, how far a path goes, and the order of the queue."""
from __future__ import annotations

import pytest
from test_steer import (  # noqa: F401
    GO,
    NO_ISSUE,
    OK,
    OTHER,
    POC,
    SAYS,
    SEEN,
    UNKNOWN,
    hyp,
    proof,
    replays,
    start,
)
from test_waiting import THIRD, at_site

from vh import config
from vh.graph import report
from vh.graph.edges import select
from vh.graph.effects import step
from vh.graph.gain import rank, strong
from vh.graph.gates import answer, open_gates
from vh.nodes import steer
from vh.schemas import errors

NOT_YET = {"by": "not_yet", "what": "덮어쓴 값으로 실행 흐름을 바꿔 보기"}


def says(**kw):
    return {**SAYS, **kw}


def to_wait(r, site, **kw):
    r.answer(at_site(site, site))
    r.answer({**GO, "attacker": says(**kw)})
    r.answer(UNKNOWN)


def test_a_missing_crash_decides_only_between_equal_results():
    order = [says(gains="code", firm="shown"), says(gains="code", firm="open"), says(gains="code", needs="special"),
             says(gains="read", firm="open"), None, says(gains="stop", firm="shown"), says(gains="none")]
    assert sorted(order, key=rank) == order
    assert [strong(x) for x in order] == [True, False, True, False, False, False, False] and strong(says(gains="read", firm="shown"))


def test_the_most_serious_claim_is_shown_at_once_and_comes_first(start):  # noqa: F811
    r = start(SEEN, OK, queue=[OTHER, THIRD])
    to_wait(r, "srv!0x2010", gains="stop", firm="shown", stop={"by": "end", "what": "더 없음"})
    assert "coldtrace report --path p0001" in r.at["notice"] and "관문 1: 이 버그를" not in r.at["notice"]
    to_wait(r, "srv!0x3010", gains="rights")  # vh reproduced nothing here
    assert "관문 1: 이 버그를" in r.at["notice"] and "다른 사용자의 권한 획득" in r.at["notice"] and "vh의 재현 없음" in r.at["notice"]
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"]})
    assert [w["path_id"] for w in r.at["waiting"]] == ["p0002", "p0001"] == [g["path_id"] for g in open_gates(r.state)]
    text = report.text(r.layout, r.state)
    assert text.index("**p0002**") < text.index("**p0001**") and "답을 기다리는 후보 2개" in text
    answer(r.layout, "accept p0001 p0002")
    r.at = r.next()
    assert r.at["agent"] == "poc-writer" and r.state["current"]["path_id"] == "p0002" and replays(r)


def test_a_shown_effect_is_pursued_and_the_cost_stop_is_said(start):  # noqa: F811
    r = start(SEEN, proofs=(proof("danger_possible"), proof("danger_possible"), proof("danger_possible")))
    r.answer(hyp("first"))
    r.answer(GO)
    r.to_poc()
    r.answer(POC)
    assert "deeper" in r.input["task"]["moves"]
    more = {**GO, "evidence": ["verdict"], "attacker": says(stop=NOT_YET)}
    assert "choose deeper" in r.answer(more)["errors"][0]
    for _ in range(2):
        r.answer({**more, "choice": "deeper", "question": "이 쓰기로 함수 포인터를 바꿀 수 있는가"})
        assert r.at["agent"] == "poc-writer" and "함수 포인터" in r.input["feedback"]["items"]["question"]
        r.answer(POC)
    assert "deeper" not in r.input["task"]["moves"] and r.input["task"]["judged_before"][-1]["attacker"]["stop"] == NOT_YET
    r.answer(more)
    r.record()
    r.answer({**GO, "evidence": ["grade"]})
    assert r.at["gate"] == "gate2" and "비용 한도 때문에 여기서 멈췄습니다" in r.at["explain"]
    r.approve()
    assert "비용 한도" in report.text(r.layout, r.state) and r.state["results"][0]["attacker"]["gains"] == "code" and replays(r)


def test_before_the_proof_a_reproduced_effect_can_be_pursued_and_nothing_is_lost(start):  # noqa: F811
    r = start(SEEN)
    r.answer(hyp("first"))
    r.answer({**GO, "choice": "deeper", "question": "무엇까지 되는가", "attacker": says(gains="read")})
    assert r.at["agent"] == "reason"
    r.answer(NO_ISSUE)
    r.answer({**GO, "evidence": ["basis"]})
    assert r.at["agent"] == "dup-checker" and r.handed_on() == "first" and r.state["current"]["attacker"]["gains"] == "read" and replays(r)


@pytest.mark.parametrize("checks, given, want", [
    (OK, says(firm="shown"), "saw no effect"), (SEEN, says(stop={"by": "end", "what": "x"}), "the end is reached"), (OK, None, "is required")])
def test_what_does_not_fit_the_record_is_refused(start, checks, given, want):  # noqa: F811
    r = start(checks)
    r.answer(hyp("first"))
    body = {k: v for k, v in {**GO, "attacker": given}.items() if v is not None}
    assert want in " ".join(r.answer(body)["errors"])


def test_what_the_human_should_look_at_first_leads_the_report(start):  # noqa: F811
    r = start(SEEN)
    s = {**r.state, "results": [
        {"path_id": "p0001", "verdict": "crash_only", "stage": "gate2", "attacker": says(gains="stop")},
        {"path_id": "p0002", "verdict": "failed", "stage": "gate2", "attacker": says(gains="code")},
        {"path_id": "p0003", "verdict": "danger_possible", "stage": "gate2", "attacker": says(gains="rights")},
        {"path_id": "p0004", "verdict": "confirmed", "stage": "gate2"}]}
    text = report.text(r.layout, s)
    at = [text.index(f"### {p}") for p in ("p0004", "p0003", "p0001", "p0002")]
    assert at == sorted(at)


def test_the_queue_is_ordered_once_and_loses_nothing(start):  # noqa: F811
    r, cfg = start(SEEN), config.DEFAULTS
    queue = [{**OTHER, "path_id": f"p{i:04d}", "inputs": 1} for i in range(1, 6)]
    s = {**r.state, "node": "enumerate", "current": None, "path_queue": None, "pending": None}
    body = {"queue": queue, "next": queue[0], "missing": []}
    s, edge, _ = step(s, "enumerate", body, cfg)
    assert edge.id == "E86" and len(s["path_queue"]) == 5
    task = steer.build_order(r.layout, s, 1, r.layout.root / "out.json", cfg)["task"]
    assert [q["path_id"] for q in task["queue"]] == [q["path_id"] for q in queue] and task["program"]["file"] == "srv"
    assert steer.errors(r.layout, s, {"first": ["p0009"], "why": "w"}, task, cfg)
    pick = {"first": ["p0004", "p0002"], "why": "w"}
    assert not errors("order", pick) and not steer.errors(r.layout, s, pick, task, cfg)
    done, edge, _ = step(s, "order", pick, cfg)
    assert edge.id == "E87" and [p["path_id"] for p in done["path_queue"]] == ["p0004", "p0002", "p0001", "p0003", "p0005"]
    kept, _, _ = step(s, "order", {"commit_failed": True}, cfg)
    assert kept["path_queue"] == queue  # an answer that stays invalid changes nothing
    assert select(done, "enumerate", {"next": done["path_queue"][0], "missing": []}, cfg).id == "E07"
    for old in ({**cfg, "graph": {k: v for k, v in cfg["graph"].items() if k != "N_FIRST"}}, {**cfg, "enumerate": {"only_sink": "srv!0x1"}}):
        assert select(s, "enumerate", body, old).id == "E07"
