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


def test_parse_claude_passthrough_and_gate_words(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    for argv in ([], ["accept"], ["승인"], ["--continue"], ["지금 상태 알려줘"]):
        code, fields, err = _run_parse(layout, argv, capsys)
        assert code == 0 and err == ""
        assert fields == ["open", *argv]


def test_resume_selects_active_run_and_rejects_done(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    _make_run(layout, "r20261226100000-aaaaaa", product="old", status="done", node="END", current_pid=None, pending=None)
    _make_run(layout, "r20261226120000-bbbbbb", product="cur", status="running", node="reason")

    code, fields, err = _run_parse(layout, ["resume", "1"], capsys)
    assert code == 0 and fields == ["resume"] and err == ""
    assert (layout.runs / "ACTIVE").read_text().strip() == "r20261226120000-bbbbbb"

    code, fields, err = _run_parse(layout, ["resume", "2"], capsys)
    assert code == 1 and fields == []
    assert "이미 끝난 분석입니다" in err


def test_status_list_and_report_path(tmp_path: Path, capsys):
    layout = Layout(tmp_path)
    _make_run(
        layout,
        "r20261226120000-bbbbbb",
        product="uftpd",
        version="2.10",
        status="awaiting_gate",
        results=[{"path_id": "p0001", "verdict": "confirmed"}],
        current_pid="p0001",
        review="# Review for p0001\nConfirmed details.",
    )
    set_active(layout, "r20261226120000-bbbbbb")

    assert front.list_(layout) == 0
    out = capsys.readouterr().out
    assert "uftpd 2.10" in out and "◀ 현재" in out

    assert front.status(layout, None) == 0
    out = capsys.readouterr().out
    assert "uftpd 2.10" in out and "gate1" in out and "증명됨 1" in out

    assert front.show(layout, None, "p0001") == 0
    out = capsys.readouterr().out
    assert "# Review for p0001" in out

    assert front.show(layout, None, "p9999") == 1
    assert "p9999" in capsys.readouterr().err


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
