"""What a run found, for a human (SPEC 14.3): `coldtrace report`, and `explain` of `vh next` when a run ends.

Read-only over runs/, and put together by code from the stored outputs. Sentences an LLM wrote are quoted and marked as
such. Standard library only: bin/coldtrace also uses it.
"""
from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Any

from vh.graph.explain import cause_line, reach, review_lines, waiting_list
from vh.graph.gain import rank
from vh.graph.gates import decided, open_gates
from vh.graph.state import Layout, active_run, load
from vh.jsonio import read_json

VIEWS = {"write": "크기를 넘겨 쓸 수 있는 반복문과 읽기", "names": "다른 파일로 바뀔 수 있는 이름", "rights": "권한과 인증을 다루는 곳",
         "queries": "입력이 섞이는 질의문"}  # nodes/views.py

# verdict -> (label, what it means); most important first
VERDICT = {
    "confirmed": ("증명됨", "공격자가 실행을 통제하거나 노리는 값을 얻는 것까지 샌드박스에서 보였습니다"),
    "danger_possible": ("위험 행동 가능", "위험한 손상이나 통제는 확인했지만 공격자가 얻는 결과까지는 보이지 못했습니다"),
    "crash_only": ("크래시만 확인", "죽기는 하지만 그 이상을 했다는 증거가 없습니다"),
    "rejected": ("검증 탈락", "진짜 버그가 섞일 수 있으니 직접 확인하세요"),
    "failed": ("증명 실패", "공격 입력으로 아무 일도 일어나지 않았습니다"),
    "launch_error": ("증명 실패", "샌드박스에서 프로그램이 제대로 시작되지 않았습니다"),
    "not_runnable": ("증명 불가", "이 환경에서는 프로그램을 실행할 수 없습니다"),
    "withdrawn": ("다시 묻자 철회됨", "대조는 통과했지만, 오케스트레이터가 다시 묻자 가설 단계가 거둬들였습니다. 재현된 적은 없으니 직접 확인하세요"),
    "gate1_rejected": ("관문 1에서 거절", "증명을 시도하지 않았습니다"),
    "duplicate": ("이미 공개됨", "공개된 기록이 있는 버그입니다"),
    "same_defect": ("앞 경로와 같은 버그", "이번 분석에서 이미 다뤘습니다"),
    "error": ("오류로 끝남", "이 경로는 검사하지 못했습니다"),
    "no_issue": ("문제 없음", "안전하다는 보장은 아닙니다"),
}
STATUS = {"awaiting_gate": "답을 기다리는 중", "awaiting_agent": "진행 중", "running": "진행 중", "failed": "오류로 멈춤",
          "ask_user": "대상 선택 필요", "done": "끝남"}
BRIEF = ("no_issue", "same_defect")  # only the path ids are listed
AGAINST = ("failed", "rejected", "withdrawn", "gate1_rejected", "duplicate", "same_defect", "error")  # listed after the open ones
ENDED = ("done", "ask_user")  # `vh next` has nothing more to do; a failed run is retried by it


def runs(layout: Layout) -> list[dict[str, Any]]:
    """Every readable run, newest first."""
    out = []
    for f in layout.runs.glob("r*/state.json") if layout.runs.is_dir() else []:
        try:
            s = load(layout, f.parent.name)
            out.append({"run": s["run_id"], "name": name(s), "product": str(s["target"].get("product") or ""),
                        "status": s["status"], "progress": progress(s), "input": s["target"]["input_path"],
                        "resumable": s["status"] not in ENDED})
        except (OSError, ValueError, KeyError, TypeError):
            continue  # a broken run must not hide the others
    return sorted(out, key=lambda r: r["run"], reverse=True)


def name(s: dict[str, Any]) -> str:
    t = s["target"]
    return " ".join(str(x) for x in (t.get("product") or Path(t["input_path"]).name, t.get("version")) if x)


def progress(s: dict[str, Any]) -> str:
    if s.get("path_queue") is None:
        return "준비 단계"
    done, pid = s.get("results") or [], (s.get("current") or {}).get("path_id")
    busy = bool(pid) and not any(r["path_id"] == pid for r in done)
    aside = len(s.get("waiting") or [])
    return f"경로 {len(done)}/{len(done) + len(s['path_queue']) + busy + aside}" + (f", 승인 대기 {aside}" if aside else "")


def waiting(layout: Layout, s: dict[str, Any]) -> list[dict[str, Any]]:
    """The claims that wait for a human's answer, the most serious first, each with what it is about."""
    out = []
    for g in open_gates(s):
        cur = next((w["current"] for w in s.get("waiting") or [] if w["current"]["path_id"] == g["path_id"]), s.get("current") or {})
        ref = (cur.get("basis") or {}).get("handoff")
        hyp = (read_json(layout.abs(ref))["body"] if ref else _body(layout, s["run_id"], g["path_id"], "handoff")).get("hypothesis") or {}
        out.append({"path_id": g["path_id"], "gate": g["gate"], "decided": decided(layout, g), "since": g["pending"].get("since"),
                    "grade": cur.get("final_grade") if g["gate"] == "gate2" else None, **{k: hyp.get(k) for k in ("cwe", "defect_site")},
                    **{k: cur.get(k) for k in ("attacker", "reproduced")}})
    return out


def when(run_id: str) -> str:
    d = run_id[1:]
    return f"{d[:4]}-{d[4:6]}-{d[6:8]} {d[8:10]}:{d[10:12]} UTC"


def _latest(layout: Layout, run_id: str, pid: str, node: str, file: str) -> Path | None:
    got = [p for p in (layout.run_dir(run_id) / pid / node).glob(f"a*/{file}") if p.parent.name[1:].isdigit()]
    return max(got, key=lambda p: int(p.parent.name[1:]), default=None)


def _body(layout: Layout, run_id: str, pid: str, node: str) -> dict[str, Any]:
    p = _latest(layout, run_id, pid, node, "out.json")
    if p is None or (p.parent / "commit_failed.json").is_file():
        return {}  # an output vh refused is not evidence
    try:
        b = read_json(p).get("body")
    except (OSError, ValueError, AttributeError):
        return {}
    return b if isinstance(b, dict) else {}


def _doubts(layout: Layout, run_id: str, pid: str) -> list[str]:
    """What the hypothesis stage found suspicious on this path and could not settle, whatever its verdict."""
    p = _latest(layout, run_id, pid, "reason", "out.json")
    if p is None or (p.parent / "commit_failed.json").is_file():
        return []
    try:
        return [str(x) for x in (read_json(p).get("note") or {}).get("open_questions") or [] if str(x).strip()]
    except (OSError, ValueError, AttributeError):
        return []


def _one_line(text: Any, limit: int = 300) -> str:
    t = " ".join(str(text or "").split())
    return t if len(t) <= limit else t[:limit].rstrip() + " …"


def _finding(layout: Layout, run_id: str, r: dict[str, Any]) -> list[str]:
    pid, verdict = r["path_id"], r["verdict"]
    label, meaning = VERDICT.get(verdict, (verdict, ""))
    ref = (r.get("basis") or {}).get("handoff")
    hyp = (read_json(layout.abs(ref))["body"] if ref else _body(layout, run_id, pid, "handoff") or _body(layout, run_id, pid, "reason")).get("hypothesis") or {}
    if r.get("hypothesis_ref"):
        hyp = read_json(layout.abs(r["hypothesis_ref"]))["body"]["hypothesis"]
    other = _body(layout, run_id, pid, "prove").get("other_defect") if verdict in ("confirmed", "danger_possible", "duplicate") else None
    bug = other or hyp
    out = [f"### {pid}: {label} (`{verdict}`)", f"- 뜻: {meaning}"] if meaning else [f"### {pid}: {label}"]
    if bug.get("cwe") or bug.get("defect_site"):
        out.append(f"- 종류와 위치: {bug.get('cwe') or '?'}, `{bug.get('defect_site') or '?'}`")
    if r.get("attacker"):
        out += reach(r["attacker"], 300)
    if bug.get("explanation") or bug.get("summary"):
        out.append(f"- 에이전트의 설명: \"{_one_line(bug.get('explanation') or bug.get('summary'))}\"")
    if other:
        out.append("- 처음 가설과 다른 버그로 확인됐습니다.")
    if r.get("review"):
        out += review_lines(r["review"], 300)
    if r.get("cause"):
        out.append(f"- 오케스트레이터의 판단: {cause_line(r['cause'], 300)}")
    if verdict == "withdrawn":
        out.append(f"- 철회한 이유: \"{_one_line(_body(layout, run_id, pid, 'reason').get('no_issue_basis'))}\"")
    if f := review_file(layout, run_id, pid):
        out.append(f"- 자세한 자료: `{layout.rel(f)}`")
    else:
        out.append(f"- 자세한 자료: `{layout.rel(layout.run_dir(run_id) / pid)}/`")
    return out


def _weight(r: dict[str, Any]) -> tuple[int, int, int, int]:
    """Seriousness of a result. One that was proved before results were rated is not less serious than the rated ones."""
    if r["verdict"] == "confirmed" and not r.get("attacker"):
        return (0, rank(None, r.get("review"))[1], 0, 0)
    return rank(r.get("attacker"), r.get("review"))


def text(layout: Layout, s: dict[str, Any], limit: int | None = None) -> str:
    """`limit`: at most this many findings in full (the session window repeats the text word for word)."""
    rid, results = s["run_id"], s.get("results") or []
    out = [f"# 분석 결과: {name(s)}", "", f"- 상태: {STATUS.get(s['status'], s['status'])}, {progress(s)}",
           f"- 대상: `{s['target']['input_path']}`", f"- 분석 번호: {rid}"]
    if s.get("waiting"):
        out += ["", waiting_list(waiting(layout, s))]
    if s.get("end_reason") == "unsupported":
        out.append("- 지원하지 않는 형식이라 분석하지 않았습니다.")
    order = {v: i for i, v in enumerate(VERDICT)}
    by = Counter(r["verdict"] for r in results)
    if by:
        out.append("- 판정: " + ", ".join(f"{VERDICT.get(v, (v,))[0]}(`{v}`) {by[v]}개"
                                        for v in sorted(by, key=lambda v: order.get(v, len(order)))))
    found = sorted((r for r in results if r["verdict"] not in BRIEF),
                   key=lambda r: (r["verdict"] in AGAINST, _weight(r), order.get(r["verdict"], len(order)), r["path_id"]))
    shown = found if limit is None else found[:limit]
    if shown:
        out += ["", "## 확인할 경로"]
        for r in shown:
            out += ["", *_finding(layout, rid, r)]
        if len(shown) < len(found):
            out += ["", f"나머지 {len(found) - len(shown)}개는 터미널에서 `coldtrace report`로 볼 수 있습니다."]
    elif results:
        out += ["", "따로 확인할 버그 후보가 없습니다. 안전하다는 보장은 아닙니다."]
    brief = [(v, [r["path_id"] for r in results if r["verdict"] == v]) for v in BRIEF]
    if any(ids for _, ids in brief):
        out += ["", "## 나머지 경로", *(f"- {VERDICT[v][0]}(`{v}`): {', '.join(ids)}" for v, ids in brief if ids)]
    if by.get("error"):
        out += ["", f"오류로 끝나 검사하지 못한 경로가 {by['error']}개 있습니다. 원인을 고친 뒤 `coldtrace retry`로 다시 넣을 수 있습니다."]
    if s.get("unopened"):
        out += ["", "## 이름만 나오고 보지 못한 곳", "오케스트레이터가 의심한 곳이지만, 추가 경로 한도 때문에 분석하지 않았습니다.",
                *(f"- `{u['site']}` ({u['from_path']}에서 언급): \"{_one_line(u['what'])}\"" for u in s["unopened"])]
    doubts = [(r["path_id"], x) for r in results for x in _doubts(layout, rid, r["path_id"])]
    if doubts:
        out += ["", "## 열린 의심", "에이전트가 위험해 보인다고 적었지만 결론을 내지 못한 것입니다. 확인된 버그가 아닙니다."]
        out += [f"- {pid}: {_one_line(x)}" for pid, x in (doubts if limit is None else doubts[:limit])]
        if limit is not None and len(doubts) > limit:
            out.append(f"- 나머지 {len(doubts) - limit}개는 터미널에서 `coldtrace report`로 볼 수 있습니다.")
    cov = s.get("coverage") or {}
    sinks = cov.get("sinks") or {}
    if sinks:
        out += ["", "## 검사 범위", f"- 위험한 호출 {sinks.get('total', '?')}개 중 {sinks.get('examined', '?')}개를 검사했습니다."
                f" 안전하다고 증명되어 미리 뺀 {sinks.get('proved_safe', '?')}개는 여기에 들어 있지 않습니다."]
        out += [f"- {VIEWS.get(name, name)} {v['total']}곳 중 {v['examined']}곳을 검사했습니다."
                for name, v in (cov.get("views") or {}).items()]
        if not cov.get("complete"):
            out.append(f"- 보지 못한 곳과 이유: `{layout.rel(layout.run_dir(rid) / 'coverage.json')}`")
    return "\n".join(out)


class AmbiguousTarget(LookupError):
    """Raised when a query matches runs from more than one analysis target."""

    def __init__(self, query: str, targets: list[str]):
        super().__init__(query)
        self.query = query
        self.targets = targets


def grouped_runs(layout: Layout) -> list[tuple[str, list[dict[str, Any]]]]:
    """Runs grouped by target display name, ordered by each target's newest run first."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in runs(layout):
        groups.setdefault(r["name"], []).append(r)
    return list(groups.items())


def ordered_runs(layout: Layout) -> list[dict[str, Any]]:
    """Flat list of runs in the exact display order of `coldtrace list` (grouped by target)."""
    return [r for _, items in grouped_runs(layout) for r in items]


def _target_keys(r: dict[str, Any]) -> set[str]:
    keys = {r["name"].lower(), Path(r["input"]).name.lower()}
    if r.get("product"):
        keys.add(r["product"].lower())
    return keys


def match_runs(layout: Layout, given: str) -> list[dict[str, Any]]:
    """Runs matching a list number, run id (or unique prefix), file path, or target name."""
    all_ = ordered_runs(layout)
    q = given.strip()
    if not q:
        return []
    if q.isdecimal():  # isdigit() also accepts "²", which int() refuses
        idx = int(q)
        return [all_[idx - 1]] if 1 <= idx <= len(all_) else []
    if exact_id := [r for r in all_ if r["run"] == q]:
        return exact_id
    if q.startswith("r"):
        pref = [r for r in all_ if r["run"].startswith(q)]
        if len(pref) == 1:
            return pref
    ql = q.lower()
    cand = Path(q).expanduser()
    q_path = os.path.realpath(cand) if cand.exists() else None
    exact = [r for r in all_ if ql in _target_keys(r) or (q_path is not None and os.path.realpath(r["input"]) == q_path)]
    if exact:
        return exact
    return [r for r in all_ if ql in r["name"].lower() or ql in Path(r["input"]).name.lower()
            or (r.get("product") and ql in r["product"].lower())]


def pick_matches(layout: Layout, given: str | None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Resolve `given` (target name, path, list number, run id, or None for active) to (state, all_matches)."""
    if given is None:
        all_ = ordered_runs(layout)
        rid = active_run(layout) or (all_[0]["run"] if all_ else None)
        if rid is None or not layout.state_file(rid).is_file():
            raise LookupError("")
        hit = next((r for r in all_ if r["run"] == rid), None)
        return load(layout, rid), [hit] if hit else []
    matches = match_runs(layout, given)
    if not matches:
        raise LookupError(given)
    targets = list(dict.fromkeys(r["name"] for r in matches))
    if len(targets) > 1:
        raise AmbiguousTarget(given, targets)
    rid = matches[0]["run"]
    if not layout.state_file(rid).is_file():
        raise LookupError(given)
    return load(layout, rid), matches


def pick(layout: Layout, given: str | None) -> dict[str, Any]:
    """The state of the run `given` names: target name, path, list number, run id, or none for the current run."""
    return pick_matches(layout, given)[0]


def review_file(layout: Layout, run_id: str, pid: str) -> Path | None:
    """Latest gate review.md for `pid` (gate2 preferred over gate1), or None."""
    for gate in ("gate2", "gate1"):
        f = _latest(layout, run_id, pid, gate, "review.md")
        if f is not None:
            return f
    return None


def path_detail(layout: Layout, s: dict[str, Any], pid: str) -> str:
    """Detailed view of one path: its latest review.md if present, otherwise its finding summary."""
    rid = s["run_id"]
    f = review_file(layout, rid, pid)
    if f is not None:
        return f.read_text(encoding="utf-8", errors="replace").rstrip()
    hit = next((r for r in s.get("results") or [] if r["path_id"] == pid), None)
    if hit is not None:
        return "\n".join(_finding(layout, rid, hit))
    cur = s.get("current") or {}
    if cur.get("path_id") == pid:
        return f"### {pid}: 진행 중 (`{s['node']}`)\n- 자료 위치: `{layout.rel(layout.run_dir(rid) / pid)}/`"
    if (layout.run_dir(rid) / pid).is_dir():
        return f"### {pid}\n- 자료 위치: `{layout.rel(layout.run_dir(rid) / pid)}/`"
    raise LookupError(pid)
