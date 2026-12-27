"""Reproductions of defects that break nothing (SPEC 11.8): something guarded changed, or a secret got out."""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from vh.lab import repro
from vh.lab.box import Box
from vh.lab.repro import observe

T, MARK, SECRET = "/target/prog", "m0123", "s0123"
START = f'10 execve("/usr/bin/bash", ["bash"], ["A=1"]) = 0\n10 fork() = 11\n11 execve("{T}", ["{T}"], ["A=1"]) = 0\n'
KEPT = {"/lab/out/kept": "mode 0o600 -> 0o666"}


def events(log: str, **kw: Any) -> list[dict[str, Any]]:
    return observe(START + log, T, MARK, **kw)["events"]


def test_a_guarded_thing_the_target_changed():
    """The name it used may be a link, so the call need not name the guarded file."""
    assert events('11 chmod("dir/link", 0666) = 0\n', changed=KEPT) == [
        {"event": "changed", "path": "/lab/out/kept", "what": "mode 0o600 -> 0o666"}]


@pytest.mark.parametrize("log", [
    '10 chmod("/lab/out/kept", 0666) = 0\n',                                          # the target changed nothing
    '11 mkdir("x", 0777) = 0\n10 chmod("/lab/out/kept", 0666) = 0\n',                 # the script changed it itself
    '11 mkdir("x", 0777) = 0\n10 openat(AT_FDCWD</lab>, "k", O_WRONLY) = 3</lab/out/kept>\n',
    '11 chmod("kept", 0666) = -1 EPERM (Operation not permitted)\n',
    '11 openat(AT_FDCWD</lab>, "out/kept", O_RDONLY) = 3</lab/out/kept>\n'], ids=["script", "both", "link", "failed", "read"])
def test_a_change_that_is_not_the_targets(log):
    assert events(log, changed=KEPT) == []


def test_reading_by_the_script_is_no_change():
    assert len(events('11 unlink("x") = 0\n10 openat(AT_FDCWD</lab>, "out/kept", O_RDONLY) = 3</lab/out/kept>\n', changed=KEPT)) == 1


def test_planting_a_link_to_it_does_not_touch_it():
    assert len(events('10 symlink("../out/kept", "in/x") = 0\n11 chmod("in/x", 0666) = 0\n', changed=KEPT)) == 1
    assert events('10 symlink("y", "out/kept") = 0\n11 chmod("in/x", 0666) = 0\n', changed=KEPT) == []


def test_secret_in_what_the_target_sends():
    assert events(f'11 sendto(4<socket:[7]>, "x{SECRET}y", 9, 0, NULL, 0) = 9\n', secret=SECRET) == [{"event": "leaked", "to": "socket:[7]"}]
    assert events("11 sendfile(4<socket:[7]>, 5</lab/key>, NULL, 64) = 64\n", secret=SECRET, holders=["/lab/key"])
    assert events("11 copy_file_range(5</lab/key>, NULL, 4</lab/got>, NULL, 64, 0) = 64\n", secret=SECRET, holders=["/lab/key"])[0]["to"] == "/lab/got"
    assert events("11 sendfile(4<socket:[7]>, 5</lab/index>, NULL, 64) = 64\n", secret=SECRET, holders=["/lab/key"]) == []
    assert events(f'10 write(1</lab/x>, "{SECRET}", 5) = 5\n', secret=SECRET) == []  # the script


def test_writes_without_the_secret_do_not_fill_the_record(tmp_path):
    (tmp_path / "log").write_text(f'11 write(1<x>, "a", 1) = 1\n11 write(1<x>, "{SECRET}", 5) = 5\n11 unlink("x") = 0\n')
    assert [x.split("(")[0] for x in repro._record(tmp_path / "log", SECRET, [])] == ["11 write", "11 unlink"]


def test_state_follows_no_link(tmp_path):
    """The folder was filled by a script; what vh reads of it on the host must stay inside."""
    (tmp_path / "far").mkdir()
    (tmp_path / "far" / "x").write_text("1")
    home = tmp_path / "home"
    home.mkdir()
    (home / "link").symlink_to(tmp_path / "far")
    assert repro.state(home, ["/lab/link/x"]) == {}
    before = repro.state(home, ["/lab/link"])
    (tmp_path / "far" / "x").write_text("2")
    assert list(before) == ["/lab/link"] and repro.state(home, ["/lab/link"]) == before


def test_changes(tmp_path):
    for n in ("a", "b", "c", "d"):
        (tmp_path / "g" / n).parent.mkdir(exist_ok=True)
        (tmp_path / "g" / n).write_text(n)
        (tmp_path / "g" / n).chmod(0o600)
    before = repro.state(tmp_path, ["/lab/g"])
    (tmp_path / "g" / "a").write_text("x")
    (tmp_path / "g" / "b").chmod(0o4755)
    (tmp_path / "g" / "c").unlink()
    (tmp_path / "g" / "d").unlink()
    (tmp_path / "g" / "d").symlink_to("a")
    (tmp_path / "g" / "e").mkdir(mode=0o700)
    assert repro.changes(before, repro.state(tmp_path, ["/lab/g"])) == {
        "/lab/g/a": "content", "/lab/g/b": "mode 0o600 -> 0o4755", "/lab/g/c": "gone", "/lab/g/d": "replaced", "/lab/g/e": "new"}


@pytest.mark.parametrize("path", ["/etc/passwd", "/lab/../etc", "/lab/x/", "/lab//x"])
def test_only_plain_paths_can_be_guarded(path):
    assert repro.errors({"guarded": [path]})
    assert repro.errors({"guarded": ["/lab/out"]}) == []


# ---- on the real thing: an ordinary system program as the target ------------------------------------------------------------
@pytest.fixture
def run(tmp_path):
    if shutil.which("strace", path="/usr/bin") is None:
        pytest.skip("no strace")

    def go(program: str, **rep: Any) -> dict[str, Any]:
        real = str(Path(shutil.which(program, path="/usr/bin") or pytest.skip(f"no {program}")).resolve())
        return repro.run(Box(((real, program),), None, f"/target/{program}", tmp_path / "lab", tmp_path / "pkgs"), {"faked": [], **rep}, 20)
    return go


LINKED = "mkdir out away; echo old > away/kept; echo new > in"


@pytest.mark.sandbox
def test_write_through_a_link(run):
    rep = {"setup": LINKED, "guarded": ["/lab/away"], "script": 'cd /lab; [ $RUN = trigger ] && ln -s ../away/kept out/in; $TARGET in out/in'}
    got = run("cp", **rep)
    assert got["reproduced"], got
    assert got["runs"][0]["events"] == [{"event": "changed", "path": "/lab/away/kept", "what": "content"}]
    assert not run("cp", **{**rep, "script": "cd /lab; $TARGET in out/in"})["reproduced"]
    assert "benign" in run("cp", **{**rep, "script": "cd /lab; $TARGET in away/kept"})["why"]
    assert not run("cp", **{**rep, "script": "cd /lab; $TARGET in out/in; [ $RUN = trigger ] && echo x > away/kept"})["reproduced"]


@pytest.mark.sandbox
@pytest.mark.parametrize("program, copy", [("cat", "$TARGET $f > got"), ("cp", "$TARGET $f got")])
def test_secret_that_gets_out(run, program, copy):
    rep = {"setup": "echo $SECRET > key; echo hello > page", "script": f"cd /lab; f=page; [ $RUN = trigger ] && f=key; {copy}"}
    got = run(program, **rep)
    assert got["reproduced"], got
    assert got["runs"][0]["events"] == [{"event": "leaked", "to": "/lab/got"}]
    assert not run(program, **{**rep, "script": "cd /lab; $TARGET --version; /usr/bin/cat key"})["reproduced"]


@pytest.mark.sandbox
def test_the_script_is_not_told_the_secret_and_setup_not_the_run(run):
    got = run("cat", setup='[ -z "$RUN" ] && echo $SECRET > key', script='[ -z "$SECRET" ] && [ -n "$RUN" ] && $TARGET key')
    assert "benign" in got["why"] and got["runs"][0]["events"]


@pytest.mark.sandbox
def test_setup_that_fails(run):
    got = run("cat", setup="echo oops; false", script="$TARGET /dev/null")
    assert not got["reproduced"] and "setup" in got["why"] and "oops" in got["runs"][0]["output_tail"]
