"""What a run found, for a human (SPEC 14.3): `coldtrace report`, and `explain` of `vh next` when a run ends.

Read-only over runs/, and put together by code from the stored outputs. Sentences an LLM wrote are quoted and marked as
such. Standard library only: bin/coldtrace also uses it.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from vh.graph.state import Layout, active_run, load
from vh.jsonio import read_json

# verdict -> (label, what it means); most important first
VERDICT = {
    "confirmed": ("증명됨", "공격자가 실행을 통제할 수 있음을 샌드박스에서 보였습니다"),
    "danger_possible": ("위험 행동 가능", "위험한 손상은 확인했지만 통제까지는 보이지 못했습니다"),
    "crash_only": ("크래시만 확인", "죽기는 하지만 통제했다는 증거가 없습니다"),
    "rejected": ("검증 탈락", "진짜 버그가 섞일 수 있으니 직접 확인하세요"),
    "failed": ("증명 실패", "공격 입력으로 아무 일도 일어나지 않았습니다"),
    "launch_error": ("증명 실패", "샌드박스에서 프로그램이 제대로 시작되지 않았습니다"),
    "not_runnable": ("증명 불가", "이 환경에서는 프로그램을 실행할 수 없습니다"),
    "gate1_rejected": ("관문 1에서 거절", "증명을 시도하지 않았습니다"),
    "duplicate": ("이미 공개됨", "공개된 기록이 있는 버그입니다"),
    "same_defect": ("앞 경로와 같은 버그", "이번 분석에서 이미 다뤘습니다"),
    "error": ("오류로 끝남", "이 경로는 검사하지 못했습니다"),
    "no_issue": ("문제 없음", "안전하다는 보장은 아닙니다"),
}
STATUS = {"awaiting_gate": "답을 기다리는 중", "awaiting_agent": "진행 중", "running": "진행 중", "failed": "오류로 멈춤",
          "ask_user": "대상 선택 필요", "done": "끝남"}
BRIEF = ("no_issue", "same_defect")  # only the path ids are listed
ENDED = ("done", "ask_user")  # `vh next` has nothing more to do; a failed run is retried by it


def runs(layout: Layout) -> list[dict[str, Any]]:
    """Every readable run, newest first."""
    out = []
    for f in layout.runs.glob("r*/state.json") if layout.runs.is_dir() else []:
        try:
            s = load(layout, f.parent.name)
            out.append({"run": s["run_id"], "name": name(s), "status": s["status"], "progress": progress(s),
                        "input": s["target"]["input_path"], "resumable": s["status"] not in ENDED})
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
    return f"경로 {len(done)}/{len(done) + len(s['path_queue']) + busy}"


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


def _one_line(text: Any, limit: int = 300) -> str:
    t = " ".join(str(text or "").split())
    return t if len(t) <= limit else t[:limit].rstrip() + " …"


def _finding(layout: Layout, run_id: str, r: dict[str, Any]) -> list[str]:
    pid, verdict = r["path_id"], r["verdict"]
    label, meaning = VERDICT.get(verdict, (verdict, ""))
    hyp = _body(layout, run_id, pid, "reason").get("hypothesis") or {}
    other = _body(layout, run_id, pid, "prove").get("other_defect") if verdict in ("confirmed", "danger_possible", "duplicate") else None
    bug = other or hyp
    out = [f"### {pid}: {label} (`{verdict}`)", f"- 뜻: {meaning}"] if meaning else [f"### {pid}: {label}"]
    if bug.get("cwe") or bug.get("defect_site"):
        out.append(f"- 종류와 위치: {bug.get('cwe') or '?'}, `{bug.get('defect_site') or '?'}`")
    if bug.get("explanation") or bug.get("summary"):
        out.append(f"- 에이전트의 설명: \"{_one_line(bug.get('explanation') or bug.get('summary'))}\"")
    if other:
        out.append("- 처음 가설과 다른 버그로 확인됐습니다.")
    if f := review_file(layout, run_id, pid):
        out.append(f"- 자세한 자료: `{layout.rel(f)}`")
    else:
        out.append(f"- 자세한 자료: `{layout.rel(layout.run_dir(run_id) / pid)}/`")
    return out


def text(layout: Layout, s: dict[str, Any], limit: int | None = None) -> str:
    """`limit`: at most this many findings in full (the session window repeats the text word for word)."""
    rid, results = s["run_id"], s.get("results") or []
    out = [f"# 분석 결과: {name(s)}", "", f"- 상태: {STATUS.get(s['status'], s['status'])}, {progress(s)}",
           f"- 대상: `{s['target']['input_path']}`", f"- 분석 번호: {rid}"]
    if s.get("end_reason") == "unsupported":
        out.append("- 지원하지 않는 형식이라 분석하지 않았습니다.")
    order = {v: i for i, v in enumerate(VERDICT)}
    by = Counter(r["verdict"] for r in results)
    if by:
        out.append("- 판정: " + ", ".join(f"{VERDICT.get(v, (v,))[0]}(`{v}`) {by[v]}개"
                                        for v in sorted(by, key=lambda v: order.get(v, len(order)))))
    found = sorted((r for r in results if r["verdict"] not in BRIEF),
                   key=lambda r: (order.get(r["verdict"], len(order)), r["path_id"]))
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
    cov = s.get("coverage") or {}
    sinks = cov.get("sinks") or {}
    if sinks:
        out += ["", "## 검사 범위", f"- 위험한 호출 {sinks.get('total', '?')}개 중 {sinks.get('examined', '?')}개를 검사했습니다."
                f" 안전하다고 증명되어 미리 뺀 {sinks.get('proved_safe', '?')}개는 여기에 들어 있지 않습니다."]
        if not cov.get("complete"):
            out.append(f"- 보지 못한 곳과 이유: `{layout.rel(layout.run_dir(rid) / 'coverage.json')}`")
    return "\n".join(out)


def pick(layout: Layout, given: str | None) -> dict[str, Any]:
    """The state of the run `given` names: an id, a number of `coldtrace list`, or none for the current run."""
    all_ = [r["run"] for r in runs(layout)]
    if given is None:
        rid = active_run(layout) or (all_[0] if all_ else None)
    elif given.isdigit():
        rid = all_[int(given) - 1] if 1 <= int(given) <= len(all_) else None
    else:
        rid = given if given in all_ else None
    if rid is None or not layout.state_file(rid).is_file():
        raise LookupError(given or "")
    return load(layout, rid)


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
