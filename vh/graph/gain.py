"""How serious a claim is: by what the attacker ends up with (SPEC 7.8). The Orchestrator states it, code only sorts by it.

Nothing is dropped or hidden by the order. A missing reproduction is no reason to rank low: how firm the evidence is decides
only between claims with the same result under the same kind of conditions. A claim nobody has rated yet counts as `unclear`, which
stands above those known to do little. Standard library only: the prompt hook reads the order too.
"""
from __future__ import annotations

from typing import Any

# most serious first; the same words as in schemas/steer.v1.json
GAINS = {"code": "공격자의 코드나 명령 실행", "rights": "다른 사용자의 권한 획득", "change": "바꿀 권한이 없는 데이터 변경",
         "read": "볼 권한이 없는 데이터 읽기", "unclear": "아직 알 수 없음", "stop": "프로그램 중단", "none": "공격자가 얻는 것 없음"}
NEEDS = {"usual": "보통의 사용에서 가능", "special": "특별한 조건이 필요"}
FIRM = {"shown": "결과까지 확인됨", "inferred": "결함은 근거가 있고 결과는 추론", "open": "결함부터 아직 확인되지 않음"}
UNRATED = {"gains": "unclear", "needs": "usual", "firm": "open"}


# what the review of a confirmed proof says about it (schemas/review.v1.json), fewest doubts first
HOLDS = {"yes": "주장한 결과를 보였음", "conditional": "조건에 기대어 성립함", "no": "주장한 결과를 보이지 못함"}


def rank(rated: dict[str, Any] | None, review: dict[str, Any] | None = None) -> tuple[int, int, int, int]:
    """Sort key, most serious first. Among claims of the same result, one the review doubts comes after the others."""
    r = rated or UNRATED
    gains, needs, firm = (list(names).index(r[k]) for k, names in (("gains", GAINS), ("needs", NEEDS), ("firm", FIRM)))
    return gains, list(HOLDS).index(review["holds"]) if review else 0, needs, firm


def strong(rated: dict[str, Any] | None) -> bool:
    """Worth a human's look before the run is over: the worst results once the defect itself has evidence, lesser ones once shown."""
    return bool(rated) and (rated["gains"] in ("code", "rights") and rated["firm"] != "open"
                            or rated["gains"] in ("change", "read") and rated["firm"] == "shown")


def label(rated: dict[str, Any] | None) -> str:
    r = rated or UNRATED
    return f"{GAINS[r['gains']]} ({NEEDS[r['needs']]}, {FIRM[r['firm']]})" if rated else "공격자가 얻는 결과는 아직 판단되지 않음"
