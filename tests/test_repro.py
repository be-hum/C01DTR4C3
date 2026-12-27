"""What a reproduction shows, read from strace's record (SPEC 11.8): only what the target did itself counts."""
from __future__ import annotations

from vh.lab.repro import observe

T, MARK = "/target/prog", "m0123"
START = f'10 execve("/usr/bin/bash", ["bash"], ["A=1"]) = 0\n10 fork() = 11\n11 execve("{T}", ["{T}"], ["A=1"]) = 0\n'


def events(log: str) -> list[str]:
    return [e["event"] for e in observe(START + log, T, MARK)["events"]]


def test_target_dies_by_itself():
    assert events("11 --- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=0x41} ---\n11 +++ killed by SIGSEGV +++\n") == ["crash"]


def test_target_killed_by_the_script():
    assert events("11 --- SIGSEGV {si_signo=SIGSEGV, si_code=SI_USER, si_pid=10, si_uid=0} ---\n11 +++ killed by SIGSEGV +++\n") == []


def test_another_program_dies():
    assert events('10 fork() = 12\n12 execve("/usr/bin/other", ["other"], ["A=1"]) = 0\n'
                  "12 --- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=0x41} ---\n12 +++ killed by SIGSEGV +++\n") == []


def test_command_started_by_the_target():
    assert events(f'11 fork() = 12\n12 execve("/usr/bin/touch", ["touch", "/tmp/{MARK}"], ["A=1"]) = 0\n') == ["command"]


def test_command_started_by_the_script():
    assert events(f'10 fork() = 12\n12 execve("/usr/bin/touch", ["touch", "/tmp/{MARK}"], ["A=1"]) = 0\n') == []


def test_target_never_started():
    assert observe('10 execve("/usr/bin/bash", ["bash"], ["A=1"]) = 0\n', T, MARK)["target_started"] is False


def test_preload_is_seen():
    log = f'10 execve("{T}", ["{T}"], ["LD_PRELOAD=/tmp/x.so"]) = 0\n'
    assert observe(log, T, MARK)["preload"] is True


def test_low_process_numbers_are_padded():
    """strace fills process numbers below 10000 up to five columns: soon after a boot nothing was recognised."""
    log = START.replace("10 ", "10    ").replace("11 execve", "11    execve")
    assert "\n11    execve" in log
    log += "11    --- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=0x41} ---\n11    +++ killed by SIGSEGV +++\n"
    seen = observe(log, T, MARK)
    assert seen["target_started"] and [e["event"] for e in seen["events"]] == ["crash"]
