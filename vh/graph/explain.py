"""What a human reads at a gate: what was found, how sure it is, what to look out for, what the answer does (SPEC 13.3).

Put together by code from the stored outputs. Sentences an LLM wrote are quoted and marked as such; everything else is
what code saw. Written in Korean, the language of the people who decide.
"""
from __future__ import annotations

from typing import Any

from vh.graph import gain

CHANNEL = {"tcp": "네트워크(TCP)로 보낸 데이터", "file": "파일", "argv": "실행 인자", "env": "환경 변수", "stdin": "표준 입력"}
EMULATION = {"local_trigger": "이 함수만 실행했을 때 실제로 터졌습니다.",
             "no_trigger": "이 함수만 실행했을 때는 터지지 않았습니다.",
             "not_emulatable": "이 함수만 떼어 실행해서는 판단할 수 없었습니다."}
KNOWN = {"not_found": "공개된 기록을 찾지 못했습니다.", "distinct": "비슷한 공개 기록은 있지만 다른 버그로 보입니다.",
         "duplicate": "이미 공개된 버그입니다.", "unverifiable": "검색으로 확인하지 못했습니다. 이미 공개된 버그일 수 있습니다."}
GRADE = {"confirmed": "증명됨: 공격 입력 두 번에서 모두 표식이 나왔고 정상 입력에서는 나오지 않았습니다.",
         "danger_possible": "위험 행동 가능: 단순한 크래시를 넘는 손상을 두 번 모두 확인했지만, 공격자가 실행을 통제하는 것까지는 보이지 못했습니다.",
         "crash_only": "크래시만 확인됨: 프로그램이 죽지만, 공격자가 실행을 통제한다는 증거는 없습니다.",
         "failed": "증명 실패: 공격 입력으로 아무 일도 일어나지 않았습니다.",
         "launch_error": "증명 실패: 샌드박스에서 프로그램이 제대로 시작되지 않았습니다.",
         "not_runnable": "증명 불가: 이 환경에서는 프로그램을 실행할 수 없습니다.",
         "duplicate": "이미 공개된 버그라 증명하지 않았습니다.", "gate1_rejected": "관문 1에서 거절하셔서 증명하지 않았습니다."}
MARKER = {"pc_control": "실행 위치를 매번 바뀌는 주소로 옮기기", "mem_write": "지정한 메모리에 매번 바뀌는 값 쓰기",
          "cmd_exec": "매번 바뀌는 이름의 파일을 만드는 명령 실행시키기"}
DANGER = {"stack_overwritten": "스택의 버퍼 밖을 덮어쓴 것을 스택 보호장치가 발견했습니다. 이 보호장치를 피하지 못하면 피해는 프로그램 중단에 그칩니다.",
          "heap_corrupted": "힙 관리 정보가 망가진 것을 메모리 할당기가 발견했습니다.",
          "jump_to_bad_address": "프로그램이 엉뚱한 주소로 실행을 옮겼습니다.",
          "write_to_bad_address": "프로그램이 엉뚱한 주소에 값을 쓰려고 했습니다.",
          "file_written_outside": "실행 설정에서 열어 주지 않은 폴더에 파일을 썼습니다."}


def _line(text: Any, limit: int = 500) -> str:
    """LLM or program text inside one of our own lines."""
    return " ".join(str(text or "").split())[:limit]


def _quote(text: Any, limit: int = 2500) -> list[str]:
    t = str(text or "").strip()
    t = t if len(t) <= limit else t[:limit].rstrip() + " … (전체는 아래 자료에)"
    return [f"> {x}".rstrip() for x in t.splitlines()]


def _found(hyp: dict[str, Any], cur: dict[str, Any]) -> list[str]:
    path = cur.get("path") or {}
    names = [str(n) for n in path.get("names") or path.get("nodes") or []]
    out = ["## 무엇을 찾았나", "에이전트의 설명:", *_quote(hyp.get("explanation") or hyp.get("summary") or "(설명 없음)"), "",
           f"- **종류:** {hyp.get('cwe', '?')}", f"- **위치:** `{hyp.get('defect_site', '?')}`"]
    if names:
        out.append(f"- **조사를 시작한 경로:** {' → '.join(f'`{n}`' for n in names)}")
    ch = (hyp.get("input_format") or {}).get("channel")
    if ch:
        out.append(f"- **공격이 들어오는 곳:** {CHANNEL.get(ch, ch)}")
    if hyp.get("reach_condition"):
        out.append("- **필요한 조건 (에이전트):** " + _line("; ".join(str(x) for x in hyp["reach_condition"]), 800))
    if hyp.get("expected_symptom"):
        out.append(f"- **예상되는 결과 (에이전트):** {_line(hyp['expected_symptom'])}")
    return [*out, ""]


def _sure(ho: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(what code checked, what to look out for)"""
    ok, open_ = ho.get("claims_verified") or [], ho.get("claims_open") or []
    wrong = [c for c in open_ if c.get("result") == "mismatch"]
    out = ["## 코드가 확인한 것", f"- **주장 대조:** {len(ok) + len(open_)}개 중 {len(ok)}개가 바이너리와 맞습니다."]
    warn = []
    if wrong:
        warn.append(f"주장 {len(wrong)}개는 바이너리와 **맞지 않습니다**: " + ", ".join(str(c.get("type")) for c in wrong))
    if len(open_) > len(wrong):
        warn.append(f"주장 {len(open_) - len(wrong)}개는 코드가 판단하지 못했습니다: "
                    + ", ".join(str(c.get("type")) for c in open_ if c not in wrong))
    emu = ho.get("emulation") or {}
    if emu.get("result"):
        out.append(f"- **함수 단위 실행:** {EMULATION.get(emu['result'], emu['result'])}")
    if emu.get("assumed_globals"):
        warn.append("함수 단위 실행에는 에이전트가 가정한 메모리 값이 들어갔습니다: " + ", ".join(emu["assumed_globals"]))
    rep = ho.get("repro")
    if not rep:
        out.append("- **전체 프로그램 재현:** 에이전트가 재현 스크립트를 내지 않았습니다.")
    elif rep.get("reproduced"):
        seen = sorted({e.get("signal") or "명령 실행" for r in rep.get("runs") or [] for e in r.get("events") or []})
        out.append(f"- **전체 프로그램 재현:** 새 환경에서 다시 실행해 재현했습니다({', '.join(seen) or '기록 없음'}). "
                   "정상 입력에서는 일어나지 않았습니다.")
    else:
        out.append(f"- **전체 프로그램 재현:** 재현되지 않았습니다. 이유: {_line(rep.get('why'), 300)}")
    for f in (rep or {}).get("faked") or []:
        warn.append(f"재현에 실제와 다르게 꾸민 부분이 있습니다: {_line(f)}")
    if rep and rep.get("reproduced"):
        warn.append("에이전트가 적지 않은 조작이 더 있을 수 있습니다. 아래 자료의 재현 스크립트를 확인해 주세요.")
    return [*out, ""], warn


RESTORED = {"withdrawn": "다시 묻자 가설 단계가 거둬들였지만, vh가 재현한 적이 있어 재현된 가설로 진행했습니다.",
            "check": "다시 물은 뒤의 가설은 주장이 맞지 않아, 대조를 통과했던 이전 가설로 진행했습니다.",
            "emulate": "다시 물은 뒤의 가설은 실행에서 터지지 않아, 대조를 통과했던 이전 가설로 진행했습니다.",
            "known": "다시 묻자 이미 다룬 버그를 내서, 이전 가설로 진행했습니다.",
            "error": "다시 물은 뒤의 답이 형식에 맞지 않아, 이전 가설로 진행했습니다.",
            "refuted": "다시 물은 뒤의 가설은 코드 확인에서 탈락해, 통과했던 이전 가설로 진행했습니다.",
            "proof_weaker": "마지막 PoC보다 앞선 PoC가 더 많은 것을 보여서, 앞선 PoC의 결과를 씁니다.",
            "proof_no_better": "증명 뒤 가설 단계로 돌아갔지만 더 나은 가설이 나오지 않아, 처음 증명의 결과를 씁니다.",
            "proof_known": "증명 뒤 가설 단계로 돌아갔더니 이미 다룬 버그가 나와서, 처음 증명의 결과를 씁니다.",
            "proof_error": "증명 뒤 다시 한 단계의 답이 형식에 맞지 않아, 앞선 증명의 결과를 씁니다.",
            "proof_duplicate": "증명 뒤 바뀐 가설은 이미 공개된 버그라서, 처음 증명의 결과를 씁니다.",
            "proof_gate1_rejected": "증명 뒤 바뀐 가설은 관문 1에서 거절하셔서, 처음 증명의 결과를 씁니다.",
            "not_reproduced": "다시 물은 뒤의 가설은 재현되지 않아, 재현됐던 이전 가설로 진행했습니다."}


STAGE = {"hypothesis": "가설", "no_issue": "문제 없음이라는 결론", "proof": "PoC", "notes": "남길 교훈"}
FINDING = {"fulfilled": "목적을 이뤘음", "wrong": "결과가 틀렸음", "incomplete": "결과가 모자람",
           "not_tested": "시험이 성립하지 않아 버그가 있는지 없는지 말해 주지 않음"}
MOVE = {"go_on": "이 단계를 마침", "ask": "가설 단계에 다시 물음", "fix_repro": "재현 스크립트만 다시 만듦",
        "summary": "함수 요약부터 다시 함", "redo": "이 단계를 다시 함",
        "deeper": "보인 효과로 무엇까지 할 수 있는지 더 파고듦"}


def cause_line(cause: dict[str, Any], limit: int = 800) -> str:
    return f"{FINDING.get(cause['finding'], cause['finding'])}. 원인: {_line(cause['cause'], limit)}"


def _judged(steer: dict[str, Any] | None, cur: dict[str, Any], gate: str) -> tuple[list[str], list[str]]:
    ds = (steer or {}).get("decisions") or []
    if gate == "gate2":  # the human has seen the earlier ones at gate 1
        first = next((i for i, d in enumerate(ds) if d["stage"] == "proof"), None)
        ds = ds[first:] if first is not None else [d for d in ds if d["stage"] == "notes"]
    if not ds:
        return [], []
    out = ["## 오케스트레이터의 판단"]
    for d in ds:
        out.append(f"- **{STAGE[d['stage']]} → {MOVE[d['choice']]}:** {_line(d.get('question') or d['why'], 800)}"
                   + (f" (이유: {_line(d['why'], 500)})" if d.get("question") else ""))
        if d.get("cause"):
            out.append(f"  - {cause_line(d)} (근거: {', '.join(d['evidence'][:8])})")
        out += [f"- **새 경로로 추가:** `{f['site']}` {_line(f['what'], 300)}" for f in d.get("follow_up") or []]
    warn = [RESTORED[cur["restored"]]] if cur.get("restored") else []
    if (steer or {}).get("withdrawal"):
        warn.append(f"가설 단계가 거둬들인 이유: {_line((steer or {})['withdrawal'], 800)}")
    return [*out, ""], warn


def _known(dup: dict[str, Any] | None) -> list[str]:
    if not dup:
        return []
    out = ["## 이미 알려진 버그인가", KNOWN.get(str(dup.get("status")), str(dup.get("status")))]
    for e in (dup.get("evidence") or [])[:5]:
        out.append(f"- {_line(e.get('title'), 200)} ({e.get('url')})")
    return [*out, ""]


def _proof(grade: Any, prove: dict[str, Any] | None, poc: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    out, warn = ["## 결과", f"**`{grade}`** {GRADE.get(str(grade), '')}".rstrip()], []
    if not prove:
        return [*out, ""], warn
    mt = prove.get("marker_type")
    for d in prove.get("danger") or []:
        out.append(f"- **확인한 손상:** {DANGER.get(d, d)}")
    if poc:
        out.append(f"- **시도한 증명 방식:** {MARKER.get(str(mt), mt)}")
        out.append("- **실행 명령:** `" + _line(" ".join(str(a) for a in (poc.get("launch") or {}).get("argv") or [])) + "`")
    for r in prove.get("runs") or []:
        what = f"신호 {r['signal']}로 죽음" if r.get("signal") else "죽지 않음"
        mark = "표식 있음" if r.get("marker_found") else "표식 없음"
        out.append(f"- {'공격' if r.get('kind') == 'trigger' else '정상'} 입력: {what}, {mark}")
    if poc and poc.get("explanation"):
        out += ["", "에이전트의 PoC 설명:", *_quote(poc["explanation"], 1500)]
    if any("written by the target itself" in str(w) for w in (prove.get("summary") or {}).get("warnings") or []):
        warn.append("표식 파일이 생겼지만 명령 실행이 아니라 프로그램이 직접 쓴 것이라 명령 실행의 증거로 인정하지 않았습니다.")
    if prove.get("benign_crashed"):
        warn.append("정상 입력에서도 프로그램이 죽었습니다.")
    return [*out, ""], warn


def reach(rated: dict[str, Any] | None, limit: int = 600) -> list[str]:
    """What the attacker ends up with, how far that was shown and what stopped it: the Orchestrator's words, except the cost stop."""
    if not rated:
        return [f"- {gain.label(None)}"]
    stop = rated["stop"]
    end = {"end": "끝까지 확인함", "obstacle": "막는 것", "not_yet": "더 해 볼 것"}[stop["by"]]
    return [f"- **공격자가 얻는 것:** {gain.label(rated)}. {_line(rated['what'], limit)}", f"- **필요한 조건:** {_line(rated['conditions'], limit)}",
            f"- **지금까지 보인 것:** {_line(rated['reached'], limit)}", f"- **{end}:** {_line(stop['what'], limit)}",
            *(["- **비용 한도 때문에 여기서 멈췄습니다.** 여기까지가 피해의 끝이라는 뜻이 아닙니다."] if rated.get("cost_stop") else [])]


GATE = {"gate1": "관문 1 (증명해 볼까요?)", "gate2": "관문 2 (기억에 남길까요?)"}


SEEN = {True: "vh가 재현함", False: "vh의 재현 없음"}


def _waits(w: dict[str, Any]) -> str:
    what = f"{w.get('cwe') or '?'}, `{w.get('defect_site') or '?'}`" + (f", 증명 결과 `{w['grade']}`" if w.get("grade") else "")
    return f"- **{w['path_id']}** {GATE[w['gate']]}: {gain.label(w.get('attacker'))}. {what}, {SEEN[bool(w.get('reproduced'))]}" + (" (답을 받았습니다. 지금 보는 경로가 끝나면 이어 갑니다)" if w.get("decided") else "")


def waiting_list(waits: list[dict[str, Any]], shown: list[str] | None = None) -> str:
    """`shown`: the claims whose explanation follows this list."""
    out = [f"## 답을 기다리는 후보 {len(waits)}개", "공격자가 얻는 결과가 큰 것부터입니다. 결과는 오케스트레이터의 판단이고, 재현이 없다는 이유로 뒤로 밀지 않습니다.", *map(_waits, waits), "",
           f"한 개씩 `accept {waits[0]['path_id']}` 또는 `reject {waits[0]['path_id']} 이유`로, 여러 개는 한 줄에 하나씩 또는 "
           "`accept p0001 p0002`처럼 답하시면 됩니다."]
    rest = [w["path_id"] for w in waits if shown is not None and w["path_id"] not in shown]
    if shown is None or rest:
        out.append("설명은 터미널에서 " + ", ".join(f"`coldtrace report --path {p}`" for p in (rest or [w["path_id"] for w in waits])[:12]) + "로 볼 수 있습니다.")
    return "\n".join(out)


def set_aside(waits: list[dict[str, Any]], new: list[str], explained: bool = False) -> str:
    return "\n".join(["답이 필요한 후보가 생겼습니다. 기다리는 동안 다음 후보를 계속 분석합니다.", *(_waits(w) for w in waits if w["path_id"] in new),
                      f"지금 답하셔도 되고 나중에 모아서 하셔도 됩니다. 답을 기다리는 후보는 모두 {len(waits)}개입니다. "
                      + ("위협이 큰 후보라 설명을 바로 아래에 둡니다. " if explained else f"설명: `coldtrace report --path {new[0]}`, ") + f"답: `accept {new[0]}` 또는 `reject {new[0]}`"])


def text(gate: str, cur: dict[str, Any], outs: dict[str, dict[str, Any] | None]) -> str:
    """`outs`: node -> body of its latest output on this path."""
    ho = outs.get("handoff") or {}
    hyp = ho.get("hypothesis") or {}
    found = _found(hyp, cur)
    sure, warn = _sure(ho)
    judged, doubts = _judged(outs.get("steer"), cur, gate)
    warn = doubts + warn
    if gate == "gate1" and cur.get("proof"):
        warn.insert(0, f"이 경로는 관문 1에 다시 왔습니다. 앞선 증명이 `{cur['proof']['verdict']}`로 끝난 뒤 가설이 바뀌어 다시 여쭙니다.")
    if gate == "gate1":
        head = "# 관문 1: 이 버그를 증명해 볼까요?"
        body = [*sure, *judged, *_known(outs.get("dup_checker"))]
        choice = ["- `accept`: 무해한 표식만 남기는 PoC를 만들어 격리된 샌드박스에서 실행합니다.",
                  "- `reject`: 증명하지 않고 기록만 남깁니다."]
    else:
        head = "# 관문 2: 이 결과를 기억에 남길까요?"
        other = cur.get("other_defect")
        proof, more = _proof(cur.get("final_grade"), outs.get("prove"), outs.get("poc_writer"))
        warn = more + warn
        rec = outs.get("recorder") or {}
        kb = rec.get("kb_proposal") or {}
        saved = ["## 남기려는 내용", "에이전트가 쓴 교훈이며, 이후 비슷한 경로를 볼 때 참고 자료로 쓰입니다.", "",
                 *([*_quote(rec["explanation"]), "", "저장되는 원문:"] if rec.get("explanation") else []),
                 *_quote(kb.get("why") or "(없음)"), ""]
        known = _known(outs.get("dup_checker")) if other or cur.get("final_grade") == "duplicate" else []
        body = [*proof, *judged, *known, *sure, *saved]
        if other:
            sure[0] = "## 처음 가설에 대해 코드가 확인한 것"
            found = ["## 무엇을 찾았나", "**처음 가설과 다른 버그로 증명했습니다.** 아래 판정은 이 버그에 대한 것입니다.", "",
                     *_quote(other["explanation"]), "", f"- **종류:** {other['cwe']}", f"- **위치:** `{other['defect_site']}`", "",
                     "## 처음 가설", f"증명되지 않았고 `{cur.get('hypothesis_grade')}`로 따로 기록합니다.", "",
                     *_quote(hyp.get("explanation") or hyp.get("summary")), ""]
        choice = ["- `accept`: 위 교훈을 저장하고 다음 경로로 갑니다.", "- `reject`: 교훈을 버리고 다음 경로로 갑니다.",
                  "- 어느 쪽이든 판정 자체는 바뀌지 않고 기록됩니다."]
    for g in (cur.get("path") or {}).get("guessed") or []:
        warn.append(f"경로 중 `{g['caller']}` → `{g['callee']}` 호출은 함수 포인터로 추정한 것입니다.")
    caution = ["## 주의해서 볼 점", *(f"- {w}" for w in warn), ""] if warn else []
    result = ["## 공격자가 얻는 결과 (오케스트레이터의 판단)", *reach(cur.get("attacker")), ""]
    return "\n".join([head, "", *result, *found, *caution, *body, "## 선택", *choice, "", "`승인`이나 `거절`이라고 입력해도 되고, 뒤에 이유를 덧붙여도 됩니다."])
