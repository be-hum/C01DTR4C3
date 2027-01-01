from vh.graph import explain

CUR = {"path": {}, "final_grade": "failed"}


def screen(**rec):
    return explain.text("gate2", CUR, {"recorder": {"kb_proposal": {"why": "w"}, **rec}})


def test_the_recorders_advice_is_shown_with_its_reason():
    out = screen(recommend={"decision": "reject", "reason": "시험하지 못한 내용입니다."})
    assert "**권장: `reject`**" in out and "시험하지 못한 내용입니다." in out


def test_no_advice_no_line():
    assert "권장" not in screen()
