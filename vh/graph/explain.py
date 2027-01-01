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
         "danger_possible": "위험 행동 가능: 단순한 크래시를 넘는 손상을 두 번 모두 확인했지만, 공격자가 그것으로 얻는 결과까지는 보이지 못했습니다.",
         "crash_only": "크래시만 확인됨: 프로그램이 죽지만, 공격자가 실행을 통제한다는 증거는 없습니다.",
         "failed": "증명 실패: 공격 입력으로 아무 일도 일어나지 않았습니다.",
         "launch_error": "증명 실패: 샌드박스에서 프로그램이 제대로 시작되지 않았습니다.",
         "not_runnable": "증명 불가: 이 환경에서는 프로그램을 실행할 수 없습니다.",
         "duplicate": "이미 공개된 버그라 증명하지 않았습니다.", "gate1_rejected": "관문 1에서 거절하셔서 증명하지 않았습니다."}
REACHED = ("증명됨: 공격자가 시나리오에서 노리는 값을 두 번 모두 가져왔고, 시도한 정상 사용으로는 나오지 않았습니다. "
           "이 값은 실행마다 바뀌며 PoC는 미리 알 수 없습니다.")
RIGHTS = ("권한 상승 증명됨: 일반 계정으로 들어온 공격자의 명령이 두 번 모두 다른 사용자의 권한으로 실행됐습니다. 사용자 번호는 커널이 알려 준 것이고, "
          "대상을 빼면 같은 공격이 통하지 않았습니다.")
CHANGED = "데이터 변조 증명됨: 공격자가 쓸 수 없어야 하는 곳에 공격자의 값이 두 번 모두 들어갔습니다. 값은 실행마다 바뀝니다."
ENDS = ("서비스 중단 확인: 공격 입력 두 번에서 모두 프로그램이 죽었고 정상 입력에서는 죽지 않았습니다. "
        "이 결함으로 할 수 있는 일은 여기까지라고 보고 더 시도하지 않았습니다.")
EXPOSED = ("메모리 노출 증명됨: 실행 중인 프로그램의 내부 주소를 두 번 모두 빼냈습니다. 주소는 실행마다 바뀌어 미리 알 수 없습니다. "
           "프로그램이 답해서는 안 되는 메모리를 읽었다는 뜻이고, 다른 사용자의 데이터가 유출된다는 증명은 아닙니다.")
PROVEN = {"goal": REACHED, "mem_read": EXPOSED, "rights": RIGHTS, "change": CHANGED}
MARKER = {"pc_control": "실행 위치를 매번 바뀌는 주소로 옮기기", "mem_write": "지정한 메모리에 매번 바뀌는 값 쓰기",
          "cmd_exec": "매번 바뀌는 이름의 파일을 만드는 명령 실행시키기",
          "goal": "시나리오에서 공격자가 노리는 값까지 가져오기", "mem_read": "실행마다 바뀌는 내부 메모리 주소 빼내기",
          "rights": "공격자의 명령을 다른 사용자의 권한으로 실행시키기", "change": "지켜야 할 곳에 매번 바뀌는 값 써넣기",
          "crash": "서비스가 죽는 것 보이기"}
KIND = {"trigger": "공격", "benign": "정상", "absent": "대상을 뺀"}
DANGER = {"stack_overwritten": "스택의 버퍼 밖을 덮어쓴 것을 스택 보호장치가 발견했습니다. 이 보호장치를 피하지 못하면 피해는 프로그램 중단에 그칩니다.",
          "heap_corrupted": "힙 관리 정보가 망가진 것을 메모리 할당기가 발견했습니다.",
          "jump_to_bad_address": "프로그램이 엉뚱한 주소로 실행을 옮겼습니다.",
          "write_to_bad_address": "프로그램이 엉뚱한 주소에 값을 쓰려고 했습니다.",
          "execution_controlled": "프로그램의 실행 위치를 공격자가 정한 곳으로 옮겼습니다. 중간 단계이며, 이것으로 명령을 실행하거나 값을 빼내는 것까지는 보이지 못했습니다.",
          "memory_written": "공격자가 정한 메모리에 정한 값을 썼습니다. 중간 단계이며, 이것으로 얻는 결과까지는 보이지 못했습니다.",
          "secret_leaked": "프로그램이 지키던 비밀값을 공격자가 빼냈습니다. 그 값으로 얻는 것까지는 보이지 못했습니다.",
          "not_compared": "공격은 두 번 모두 성공했지만, 정상 사용으로도 같은 것을 얻을 수 있는지 비교하지 못했습니다.",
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


def _event(e: dict[str, Any]) -> str:
    if e.get("event") == "changed":
        return f"입력이 바꾸면 안 되는 것을 프로그램이 바꿈: {e.get('path')} ({e.get('what')})"
    if e.get("event") == "leaked":
        return f"vh가 심은 비밀값을 프로그램이 내보냄: {e.get('to') or '?'}"
    return str(e.get("signal") or "명령 실행")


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
        seen = sorted({_event(e) for r in rep.get("runs") or [] for e in r.get("events") or []})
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


def review_lines(review: dict[str, Any], limit: int = 800) -> list[str]:
    """What the model that reviewed a confirmed proof says. It stands next to the verdict and does not change it."""
    return [f"- **다른 모델의 검토:** {gain.HOLDS[review['holds']]}. {_line(review['why'], limit)}",
            *(f"  - 기대는 조건: {_line(x, limit)}" for x in review["relies_on"][:8])]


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


def _scene(env: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    """The environment the verdict holds in. vh's own list of what was made up comes first; the reasons are the agent's."""
    if not env:
        return [], []
    launch = env.get("launch") or {}
    built = env.get("dockerfile")
    out = ["## 증명한 환경", "대상 프로그램은 분석한 그대로이고, 아래는 시나리오에 맞춰 주변에 꾸민 것입니다.", "",
           "공격 시나리오 (에이전트):", *_quote(env.get("story"), 1500), "",
           "- **실행 명령:** `" + _line(" ".join(str(a) for a in launch.get("argv") or [])) + "`"]
    if launch.get("env"):
        out.append("- **환경 변수:** " + _line(", ".join(f"`{k}={v}`" for k, v in launch["env"].items())))
    if built:
        out += [f"- **운영체제:** 에이전트가 쓴 Dockerfile로 만든 이미지 (`{env.get('base')}`, 이미지 `{str(env.get('image'))[7:19]}`). 전문은 아래에 있습니다.",
                f"- **대상을 실행한 사용자:** `{env.get('user')}`" + (" (컨테이너 안의 root)" if env.get("uid") == 0 else "")]
    if here := env.get("local"):
        how, start = here.get("install"), {"attacker": "공격자가 직접 실행", "service": "공격 전부터 실행 중", "meanwhile": "공격자가 있는 동안 대상이 자기 권한으로 실행됨"}
        out.append(f"- **공격자의 위치:** 같은 시스템의 일반 계정 `{here['user']}`. 대상은 {start[here['start']]}")
        if how:
            out.append(f"- **대상의 소유자와 권한 비트:** `{how['owner']}:{how.get('group', 'root')}`, `{how['mode']}`")
    if env.get("guarded"):
        out.append("- **공격자가 바꿀 수 없어야 하는 곳:** " + _line(", ".join(f"`{f}`" for f in env["guarded"]), 1500))
    if env.get("files"):
        out.append("- **넣은 파일:** " + _line(", ".join(f"`{f}`" for f in env["files"]), 1500))
    for p in env.get("peers") or []:
        out.append(f"- **{'함께 띄운 실제 서비스' if p.get('dockerfile') else '꾸민 상대 서버'}:** 포트 {p.get('port') or '없음'}, {_line(p.get('why'))}")
    if env.get("victim"):
        out.append("- **피해자 역할:** 공격 전에 프로그램을 정상적으로 사용했습니다." + (" 아래 Dockerfile의 프로그램입니다: "
                   + _line("`" + " ".join(env["victim_image"]["command"]) + "`", 300) if env.get("victim_image") else ""))
    if names := env.get("names"):
        out.append("- **이름:** " + _line(", ".join(f"{t} `{n}`" for who, t in (("attacker", "공격자의"), ("others", "나머지의"))
                                                for n in names.get(who) or []), 1000) + (". 샌드박스 인증 기관의 인증서를 나눠 줬습니다" if env.get("tls") else ""))
    if env.get("victim"):
        out.append("- **공격자의 접속 범위:** " + ("아무 데도 먼저 접속할 수 없고, 찾아온 상대에게만 응답합니다 (커널이 막음)." if env.get("attacker_apart")
                   else "대상에 직접 접속할 수도 있습니다. 피해자를 거친 효과인지는 코드가 확인하지 않았습니다."))
    if env.get("lock"):
        out.append("- **비밀값이 있어야 열리는 문:** ColdTrace가 띄운 것으로, 비밀값으로 인증해야만 목표 값을 줍니다.")
    if env.get("protected"):
        out.append(f"- **정상 사용으로는 얻을 수 없는 이유 (에이전트):** {_line(env['protected'], 800)}")
    warn = [f"이 환경에서만 확인한 조건입니다: {_line(c)}" for c in env.get("conditions") or []]
    for title, text in [("환경의 Dockerfile", built), *((f"상대 서비스의 Dockerfile ({_line(p.get('why'), 100)})", p.get("dockerfile"))
                                                      for p in env.get("peers") or []),
                        ("피해자의 Dockerfile", (env.get("victim_image") or {}).get("dockerfile"))]:
        if text:
            out += ["", f"{title}:", *_quote(text, 6000)]
    if env.get("uid") == 0:
        warn.append("대상을 root로 실행했습니다. 실제로도 root로 실행되는 프로그램인지 봐 주세요.")
    if (env.get("versions") or 1) > 1:
        warn.append(f"시도하는 동안 환경을 {env['versions']}번 새로 정했습니다. 판정은 마지막 환경에 대한 것입니다.")
    if (env.get("local") or {}).get("install"):
        warn.append("대상의 소유자와 권한 비트는 에이전트가 정한 것입니다. 실제 설치에서도 그런지 봐 주세요.")
    if env.get("protected"):
        warn.append("공격으로 얻은 것을 정상 기능으로도 얻을 수 있는 환경이라면 이 증명은 의미가 없습니다. 위의 이유와 정상 사용으로 시도한 목록을 봐 주세요.")
    contents, sent = env.get("contents") or [], env.get("sent")
    if contents or sent or env.get("victim") and "contents" in env:
        out += ["", "### 코드가 기록한 환경의 내용", "에이전트의 설명이 아니라 실제로 넣고 보낸 내용입니다. `<00>`처럼 적힌 것은 화면에 보이지 않는 글자이고, "
                "`{{SECRET}}`과 `{{GOAL}}`은 비밀값과 목표 값의 자리입니다."]
        if sent and sent["bytes"]:
            out += _seen(f"피해자가 보낸 것, 연결 {sent['connections']}개", sent)
        elif env.get("victim"):
            out += ["", "피해자가 보낸 내용은 기록하지 못했습니다."]
            warn.append("피해자가 보낸 내용을 코드가 기록하지 못했습니다. 자료 원문의 환경에서 피해자 코드를 직접 봐 주세요.")
        for f in contents[:20]:
            out += _seen(f"파일 `{f['path']}`" + (f", 권한 {f['mode']}" if f.get("mode") else ""), f)
        if len(contents) > 20:
            out += ["", f"파일 {len(contents) - 20}개는 자료 원문에만 있습니다."]
        if sent and sent["hidden"] or any(f["hidden"] for f in contents):
            warn.append("환경에 화면에 보이지 않는 글자가 있습니다. 프로토콜이 원래 그런지, 값을 숨기려고 넣은 것인지 아래 '코드가 기록한 환경의 내용'에서 봐 주세요.")
    return [*out, ""], warn


def _normal_use(nu: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    """How far someone got who knows every name in the environment, but not the defect."""
    if not nu:
        return [], []
    said = {"held": "시도한 방법으로는 얻지 못했습니다. 다른 정상적인 방법이 없다는 뜻은 아닙니다.",
            "reached": "**정상 사용만으로 얻었습니다.** 그래서 이 증명은 인정하지 않습니다.",
            "unchecked": "비교하지 못했습니다. 비교가 없었거나, 실패했거나, 대상과 주고받은 것이 없습니다."}.get(nu["result"], nu["result"])
    out = ["", "### 결함 없이도 얻을 수 있나", "결함을 모르는 별도 에이전트가 정상 기능만으로 같은 것을 얻어 봤습니다. 값을 뺀 환경의 모든 내용과 이름을 알고 있었습니다.",
           "", f"- **결과:** {said}", *(f"- **시도 (에이전트):** {_line(t['feature'], 300)}: {_line(t['result'], 300)}" for t in nu.get("tried") or [])]
    ex = nu.get("exchanged") or {}
    if "connections" in ex:
        out.insert(5, f"- **코드가 센 것:** 대상에 연결 {ex['connections']}번, 보냄 {ex['sent']}바이트, 받음 {ex['received']}바이트")
    if nu.get("says"):
        out += ["", "그 에이전트의 스크립트가 출력한 말:", *_quote("\n".join(nu["says"]), 1500)]
    warn = ["정상 사용과 비교하지 못했으므로, 결함이 없어도 같은 결과가 나올 수 있습니다."] if nu["result"] == "unchecked" else []
    return out, warn


def _seen(title: str, x: dict[str, Any]) -> list[str]:
    """Bytes that code recorded. Backticks would end the quotation."""
    hidden = f", 화면에 보이지 않는 글자 {x['hidden']}바이트" if x["hidden"] else ""
    return ["", f"{title} ({x['bytes']}바이트{hidden}):", *(f"> `{p.replace('`', chr(39))}`" for p in x["parts"])]


def _steps(runs: list[dict[str, Any]]) -> list[str]:
    """What the attacker got, next to what vh had planted. The values are made up for one execution and worthless after it."""
    if any((r.get("address") or {}).get("value") for r in runs):
        out = ["", "### 공격이 빼낸 주소", "| 실행 | 빼낸 주소 | 실제 메모리에 있나 |", "|---|---|---|"]
        for r in runs:
            a = r.get("address") or {}
            out.append(f"| {'공격' if r.get('kind') == 'trigger' else '정상'} {r.get('run')} | `{a.get('value')}` | "
                       f"{'예, ' + _line((a.get('region') or [0, 0, ''])[2] or '이름 없는 영역', 100) if a.get('ok') else '아니오'} |")
        return out
    out = []
    if any(r.get("door") for r in runs):
        out = ["", "### 누구의 권한으로 실행됐나", "공격 코드가 실행시킨 명령이 ColdTrace가 연 소켓에 접속했을 때, 커널이 알려 준 사용자 번호입니다. 0은 컨테이너 안의 root입니다.", "",
               "| 실행 | 공격자의 사용자/그룹 | 명령의 사용자/그룹 | 명령 |", "|---|---|---|---|"]
        for r in runs:
            me = r.get("attacker") or {}
            out += [f"| {KIND.get(str(r.get('kind')), '')} {r.get('run')} | {me.get('uid')}/{me.get('gid')} | {d['uid']}/{d['gid']} | "
                    f"`{_line(' '.join(d.get('argv') or []) or d['exec'], 150).replace('|', ' ').replace('`', chr(39))}` |" for d in (r.get("door") or [])[:5]]
    if any(r.get("changed") for r in runs):
        out += ["", "### 공격이 바꾼 곳", *(f"- {KIND.get(str(r.get('kind')), '')} {r.get('run')}: " + _line(", ".join(f"`{p}`" for p in r["changed"]), 600)
                                       for r in runs if r.get("changed"))]
    if any(r.get("ran_as_uid") for r in runs):
        out += ["", "- **명령을 실행한 사용자 번호 (0은 컨테이너 안의 root):** " + ", ".join(str(u) for u in sorted({u for r in runs for u in r.get("ran_as_uid") or []}))]
    if not any((r.get("planted") and (r.get("got") or {}).get("secret")) or (r.get("got") or {}).get("goal") for r in runs):
        return out
    out += ["", "### 공격이 가져온 것", "비밀값과 목표 값은 ColdTrace가 실행마다 새로 만든 가짜 값이고, PoC에는 알려 주지 않습니다.", "",
           "| 실행 | 심어 둔 비밀값 | 빼냈나 | 심어 둔 목표 값 | 가져왔나 |", "|---|---|---|---|---|"]
    for r in runs:
        p, g = r.get("planted") or {}, r.get("got") or {}
        out.append(f"| {KIND.get(str(r.get('kind')), '정상')} {r.get('run')} | `{p.get('secret')}` | "
                   f"{'예' if g.get('secret') else '아니오'} | `{p.get('goal')}` | {'예' if g.get('goal') else '아니오'} |")
    says = next((r["poc_says"] for r in runs if r.get("kind") == "trigger" and r.get("poc_says")), [])
    if says:
        out += ["", "공격 과정 (PoC가 출력한 말):", *_quote("\n".join(says), 2000)]
    return out


def _reach(reach: dict[str, Any] | None) -> list[str]:
    """How far the attack went. A result that nobody showed may still be possible."""
    if not reach:
        return []
    out = ["", "### 어디까지 갔고 무엇이 막았나", f"- **보인 것 (에이전트):** {_line(reach['shown'], 800)}"]
    out += [f"- **보이지 못한 것 (에이전트):** {_line(f['result'], 400)}. 막은 것: {_line(f['stopped_by'], 600)}" for f in reach["further"]]
    if reach["budget"]["spent"]:
        out.append(f"- **비용 한도에서 멈춤 (코드):** 이 시도에 허용된 호출 {reach['budget']['of']}번을 다 썼습니다. 더 큰 결과가 가능한지는 정해지지 않았습니다.")
    return out


def _proof(grade: Any, prove: dict[str, Any] | None, poc: dict[str, Any] | None, note: dict[str, Any] | None = None) -> tuple[list[str], list[str]]:
    out, warn = ["## 결과", f"**`{grade}`** {GRADE.get(str(grade), '')}".rstrip()], []
    if not prove:
        return [*out, ""], warn
    mt = prove.get("marker_type")
    for d in prove.get("danger") or []:
        out.append(f"- **확인한 손상:** {DANGER.get(d, d)}")
    if grade == "confirmed" and mt in PROVEN:
        out[1] = f"**`{grade}`** {PROVEN[mt]}"
    if prove.get("effect_shown"):
        out[1] = f"**`{grade}`** {ENDS}"
    env, more = _scene(prove.get("environment"))
    warn += more
    if poc:
        out.append(f"- **시도한 증명 방식:** {MARKER.get(str(mt), mt)}")
        if not env:
            out.append("- **실행 명령:** `" + _line(" ".join(str(a) for a in (poc.get("launch") or {}).get("argv") or [])) + "`")
    for r in prove.get("runs") or []:
        what = f"신호 {r['signal']}로 죽음" if r.get("signal") else "죽지 않음"
        mark = "표식 있음" if r.get("marker_found") else "표식 없음"
        out.append(f"- {KIND.get(str(r.get('kind')), '정상')} {'실행' if r.get('kind') == 'absent' else '입력'}: {what}, {mark}")
    out += _steps(prove.get("runs") or [])
    out += _reach(prove.get("reach"))
    same, more = _normal_use(prove.get("normal_use"))
    out += same
    warn += more
    dropped = (note or {}).get("rejected") or []
    if dropped:
        out += ["", "에이전트가 시도하고 버린 방법 (환경을 왜 이렇게 꾸몄는지 드러나기도 합니다):", *_quote("\n".join(f"- {_line(x, 600)}" for x in dropped), 3000)]
    if poc and poc.get("explanation"):
        out += ["", "에이전트의 PoC 설명:", *_quote(poc["explanation"], 1500)]
    if any("written by the target itself" in str(w) for w in (prove.get("summary") or {}).get("warnings") or []):
        warn.append("표식 파일이 생겼지만 명령 실행이 아니라 프로그램이 직접 쓴 것이라 명령 실행의 증거로 인정하지 않았습니다.")
    if prove.get("benign_crashed"):
        warn.append("정상 입력에서도 프로그램이 죽었습니다.")
    return [*out, "", *env], warn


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
        proof, more = _proof(cur.get("final_grade"), outs.get("prove"), outs.get("poc_writer"), outs.get("poc_note"))
        warn = more + warn
        proof = [*proof, *(["## 증명 검토", *review_lines(cur["review"]), ""] if cur.get("review") else [])]
        if cur.get("final_grade") == "confirmed" and not cur.get("review"):
            warn.append("이 증명은 다른 모델의 검토를 받지 않았습니다.")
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
