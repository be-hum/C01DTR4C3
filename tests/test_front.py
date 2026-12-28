"""Unit tests for the user-facing CLI front-end (infra/front.py and bin/coldtrace)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "infra"))

import front

from vh.graph.state import Layout, set_active
from vh.jsonio import write_json, write_text


def _make_run(layout: Layout, run_id: str, *, product: str = "uftpd", version: str = "2.10",
              status: str = "awaiting_gate", node: str = "gate1", results: list | None = None,
              current_pid: str | None = "p0001", pending: dict | None = None,
              review: str | None = None) -> None:
    d = layout.run_dir(run_id)
    state = {
        "schema": "snitch/state/v1",
        "run_id": run_id,
        "status": status,
        "node": node,
        "target": {"input_path": f"/tmp/{product}", "product": product, "version": version},
        "path_queue": [{"path_id": "p0002"}],
        "results": results or [],
        "current": {"path_id": current_pid} if current_pid else None,
        "pending": pending or ({"kind": "gate", "gate": "gate1"} if status == "awaiting_gate" else None),
    }
    write_json(d / "state.json", state)
    if review is not None and current_pid:
        write_text(d / current_pid / "gate1" / "a1" / "review.md", review)


def _run_parse(layout: Layout, argv: list[str], capsys) -> tuple[int, list[str], str]:
    code = front._parse_launch(layout, argv)
    cap = capsys.readouterr()
    fields = cap.out.rstrip("\0").split("\0") if cap.out else []
    return code, fields, cap.err


def test_parse_binary_before_and_after_options(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    target = tmp_path / "my target"
    target.write_bytes(b"\x7fELF")

    code, fields, err = _run_parse(layout, [str(target), "--product", "uftpd", "--version", "2.10"], capsys)
    assert code == 0 and err == ""
    assert fields == ["run", os.path.realpath(target), "--product", "uftpd", "--version", "2.10"]

    code, fields, err = _run_parse(layout, ["--product=uftpd", "--force-switch", str(target)], capsys)
    assert code == 0 and err == ""
    assert fields == ["run", os.path.realpath(target), "--product", "uftpd", "--force-switch"]


def test_parse_typo_suggests_command_and_missing_file_reports_error(tmp_path: Path, capsys):
    layout = Layout(tmp_path)

    code, fields, err = _run_parse(layout, ["stat"], capsys)
    assert code == 1 and fields == []
    assert "coldtrace status" in err

    code, fields, err = _run_parse(layout, ["./does_not_exist"], capsys)
    assert code == 1 and fields == []
    assert "파일을 찾을 수 없습니다" in err

    code, fields, err = _run_parse(layout, [str(tmp_path)], capsys)
    assert code == 1 and fields == []
    assert "폴더가 아니라" in err


def test_parse_mistyped_path_is_never_a_prompt(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    for argv in (["./does_not_exist", "look again"], ["uftpdd", "extra"], ["./no such file"], ["/no/such/file", "--continue"]):
        code, fields, err = _run_parse(layout, argv, capsys)
        assert code == 1 and fields == [], argv
        assert "파일을 찾을 수 없습니다" in err


def test_parse_claude_passthrough_and_gate_words(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    for argv in ([], ["accept"], ["승인"], ["--continue"], ["지금 상태 알려줘"], ["accept", "이유"],
                 ["--model", "opus", "안녕"], ["지금 상태 알려줘", "--continue"]):
        code, fields, err = _run_parse(layout, argv, capsys)
        assert code == 0 and err == ""
        assert fields == ["open", *argv]


def test_resume_by_target_name_number_and_rejects_done(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    _make_run(layout, "r20261226100000-aaaaaa", product="oldbin", version="", status="done", node="END", current_pid=None, pending=None)
    _make_run(layout, "r20261226120000-bbbbbb", product="curl", version="7.88", status="running", node="reason")

    # Resume by target product name (even without version or session ID)
    code, fields, err = _run_parse(layout, ["resume", "curl"], capsys)
    assert code == 0 and fields == ["resume"] and err == ""
    assert (layout.runs / "ACTIVE").read_text().strip() == "r20261226120000-bbbbbb"

    # Resume by target name with version as separate tokens
    code, fields, err = _run_parse(layout, ["resume", "curl", "7.88"], capsys)
    assert code == 0 and fields == ["resume"] and err == ""

    # Finished target is cleanly rejected with report hint
    code, fields, err = _run_parse(layout, ["resume", "oldbin"], capsys)
    assert code == 1 and fields == []
    assert "이미 끝난 분석입니다" in err and "coldtrace report oldbin" in err


def test_resume_opens_a_run_that_waits_for_a_target_choice(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    _make_run(layout, "r20261226100000-aaaaaa", product="router-fw", version="", status="ask_user", node="classify",
              current_pid=None)
    _make_run(layout, "r20261226120000-bbbbbb", product="curl", version="7.88", status="running", node="reason")
    set_active(layout, "r20261226120000-bbbbbb")

    # `status` names this command, so it has to work
    assert front.status(layout, "router-fw") == 0
    assert "coldtrace resume router-fw" in capsys.readouterr().out
    code, fields, err = _run_parse(layout, ["resume", "router-fw"], capsys)
    assert code == 0 and fields == ["resume"] and err == ""
    assert (layout.runs / "ACTIVE").read_text().strip() == "r20261226100000-aaaaaa"

    # Once the chosen program has been analysed, the old question is not opened again
    _make_run(layout, "r20261226130000-cccccc", product="router-fw", version="", status="done", node="END",
              current_pid=None)
    code, fields, err = _run_parse(layout, ["resume", "router-fw"], capsys)
    assert code == 1 and "이미 끝난 분석입니다" in err


def test_report_number_that_is_not_decimal(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    _make_run(layout, "r20261226100000-aaaaaa")
    assert front.show(layout, "²") == 1
    assert "일치하는 분석이 없습니다" in capsys.readouterr().err


def test_list_grouped_by_target_and_filterable(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    _make_run(layout, "r20261226140000-cccccc", product="uftpd", version="2.10", status="awaiting_gate")
    _make_run(layout, "r20261226130000-bbbbbb", product="curl", version="7.88", status="running", node="reason")
    _make_run(layout, "r20261226110000-aaaaaa", product="uftpd", version="2.10", status="done", node="END", current_pid=None, pending=None)
    set_active(layout, "r20261226140000-cccccc")

    assert front.list_(layout) == 0
    out = capsys.readouterr().out
    # uftpd 2.10 runs are grouped together (indices 1 & 2) before curl 7.88 (index 3)
    assert "uftpd 2.10 (2건)" in out
    assert out.index("uftpd 2.10") < out.index("   1.") < out.index("   2.") < out.index("curl 7.88") < out.index("   3.")
    assert "◀ 현재" in out

    # Filter list by target name keeps real index (3.)
    assert front.list_(layout, "curl") == 0
    filtered = capsys.readouterr().out
    assert "curl 7.88" in filtered and "3." in filtered and "uftpd" not in filtered


def test_report_keeps_what_was_left_open(tmp_path: Path, capsys):
    """A path without a finding may still have met something dangerous that nobody settled."""
    layout = Layout(tmp_path)
    run = "r20261226140000-cccccc"
    paths = [{"path_id": "p0001", "verdict": "no_issue"}, {"path_id": "p0002", "verdict": "no_issue"}]
    _make_run(layout, run, status="done", node="END", results=paths, current_pid=None)
    for pid, doubts in (("p0001", ["x!0x10: the file is opened by name again after the check; not tried"]), ("p0002", [])):
        write_json(layout.run_dir(run) / pid / "reason" / "a1" / "out.json",
                   {"body": {"verdict": "no_issue"}, "note": {"reasoning": "", "rejected": ["x!0x20: bounded"], "open_questions": doubts}})
    assert front.show(layout, "uftpd") == 0
    out = capsys.readouterr().out
    assert "## 열린 의심" in out and "p0001: x!0x10" in out and "x!0x20" not in out


def test_report_and_status_by_target_and_ambiguity(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    _make_run(
        layout,
        "r20261226140000-cccccc",
        product="uftpd",
        version="2.10",
        status="awaiting_gate",
        results=[{"path_id": "p0001", "verdict": "confirmed"}],
        current_pid="p0001",
        review="# Review for p0001\nConfirmed details.",
    )
    _make_run(layout, "r20261226110000-aaaaaa", product="uftpd", version="2.10", status="done", node="END", current_pid=None, pending=None)
    set_active(layout, "r20261226140000-cccccc")

    # Querying by target name picks newest run and notes older runs exist
    assert front.status(layout, "uftpd") == 0
    out = capsys.readouterr().out
    assert "uftpd 2.10" in out and "gate1" in out and "증명됨 1" in out and "2건" in out

    assert front.show(layout, "uftpd", "p0001") == 0
    cap = capsys.readouterr()
    assert "# Review for p0001" in cap.out and "2건" in cap.err

    assert front.show(layout, "uftpd", "p9999") == 1
    assert "p9999" in capsys.readouterr().err

    # Adding a different version of uftpd makes bare 'uftpd' ambiguous for report, while 'uftpd 2.11' resolves cleanly
    _make_run(layout, "r20261226150000-dddddd", product="uftpd", version="2.11", status="running", node="reason")
    assert front.show(layout, "uftpd") == 1
    err = capsys.readouterr().err
    assert "여러 개입니다" in err and "uftpd 2.11" in err and "uftpd 2.10" in err

    assert front.show(layout, "uftpd 2.11") == 0
    assert "uftpd 2.11" in capsys.readouterr().out


def test_bin_coldtrace_cli_commands():
    env = {**os.environ, "NO_COLOR": "1"}
    bin_path = str(ROOT / "bin" / "coldtrace")

    p = subprocess.run([bin_path, "--version"], capture_output=True, text=True, env=env, check=False)
    assert p.returncode == 0 and p.stdout.startswith("coldtrace ")

    for args in (["help"], ["report", "--help"], ["status", "--help"], ["resume", "--help"], ["doctor", "--help"]):
        p = subprocess.run([bin_path, *args], capture_output=True, text=True, env=env, check=False)
        assert p.returncode == 0, f"{args} failed: {p.stderr}"

    p = subprocess.run([bin_path, "stat"], capture_output=True, text=True, env=env, check=False)
    assert p.returncode == 1 and "coldtrace status" in p.stderr

    # Verify JSON state parsing does not crash on empty runs
    p = subprocess.run([bin_path, "status"], capture_output=True, text=True, env=env, check=False)
    assert p.returncode == 0 and json.dumps(p.stdout)
