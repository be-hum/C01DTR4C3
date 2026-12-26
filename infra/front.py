"""The part of `coldtrace` a person talks to: setup, list, report, and the questions bin/coldtrace asks (SPEC 14.3).

It never decides anything about an analysis: runs are made and advanced by `vh`, gates are answered in the session.
Standard library only, because `setup` runs before the project's packages exist. Questions and notes go to stderr;
stdout carries only the answer bin/coldtrace reads.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vh.graph import report  # noqa: E402
from vh.graph.state import Layout, active_run, load, set_active  # noqa: E402

GHIDRA_VERSION = "12.2"
DEFAULT_GHIDRA = Path("/opt/tools/ghidra_12.2_PUBLIC")  # pyproject.toml and vh/config.py name this one
DIST = Path("Ghidra/Features/PyGhidra/pypkg/dist")
KEY = Path.home() / ".config" / "snitch" / "opencode.key"
KEY_ENV = "COLDTRACE_OPENCODE_KEY"
COMMAND = Path.home() / ".local" / "bin" / "coldtrace"
# the sandbox only sees /usr, so these must be there and not somewhere else on PATH
SYSTEM = (("bwrap", "bubblewrap"), ("gdb", "gdb"), ("strace", "strace"))
OPTIONAL = (("gdb-multiarch", "gdb-multiarch", "다른 아키텍처 조사"), ("qemu-arm", "qemu-user", "다른 아키텍처 조사"),
            ("binwalk", "binwalk", "펌웨어 이미지 분석"))
USAGE = """사용법
  coldtrace setup                 처음 한 번: 필요한 것을 확인하고 설치 (다시 실행해도 됩니다)
  coldtrace <바이너리> [옵션]      새 분석 시작 (옵션: --product 이름 --version 버전 등)
  coldtrace                       하던 분석 이어가기. 여러 개면 고를 수 있습니다
  coldtrace list                  분석 목록
  coldtrace report [번호]          결과 보기. 번호는 list의 번호이고, 없으면 현재 분석입니다
  coldtrace setup --check         바꾸지 않고 설치 상태만 확인

관문에서는 창에 accept(승인) 또는 reject(거절)를 입력합니다. 뒤에 이유를 붙여도 됩니다."""


def say(text: str = "") -> None:
    print(text, file=sys.stderr, flush=True)


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def ask(text: str) -> str:
    """An empty answer and a closed input are told apart: the second one cancels."""
    print(text, end="", file=sys.stderr, flush=True)
    got = sys.stdin.readline()
    if not got:
        raise KeyboardInterrupt
    return got.strip()


def choose(options: list[str], default: int | None = None) -> int:
    for i, o in enumerate(options, 1):
        say(f"  {i}. {o}")
    hint = f" (Enter: {default})" if default else ""
    while True:
        got = ask(f"번호{hint}: ")
        if not got and default:
            return default
        if got.isdigit() and 1 <= int(got) <= len(options):
            return int(got)
        say(f"1에서 {len(options)} 사이의 번호를 입력하세요.")


# ---- setup --------------------------------------------------------------------------------------------------------
def ghidra_version(d: Path) -> str | None:
    try:
        m = re.search(r"^application\.version=(\S+)", (d / "Ghidra" / "application.properties").read_text(), re.MULTILINE)
    except (OSError, UnicodeDecodeError):
        return None
    return m.group(1) if m else None


def configured_ghidra() -> Path | None:
    import tomllib

    try:
        d = tomllib.loads((ROOT / "coldtrace.toml").read_text(encoding="utf-8")).get("ghidra", {}).get("install_dir")
    except (OSError, ValueError):
        return None
    return Path(d) if d else None


def find_ghidra(given: str | None) -> Path | None:
    if given:
        return Path(given).expanduser().resolve()
    env, home = os.environ.get("GHIDRA_INSTALL_DIR"), Path.home()
    first = [configured_ghidra(), DEFAULT_GHIDRA, Path(env) if env else None]
    near = [p for d in (Path("/opt/tools"), Path("/opt"), home, home / "tools", home / "Downloads")
            for p in _glob(d, "[gG]hidra*")]
    return next((p for p in [*first, *near] if p and ghidra_version(p) == GHIDRA_VERSION), None)


def _glob(d: Path, pattern: str) -> list[Path]:
    try:
        return sorted(d.glob(pattern))
    except OSError:
        return []


def set_ghidra(d: Path) -> bool:
    """Put install_dir into coldtrace.toml. False: the file already has a [ghidra] table a person wrote."""
    f = ROOT / "coldtrace.toml"
    old = f.read_text(encoding="utf-8") if f.is_file() else ""
    value = f"install_dir = {json.dumps(str(d), ensure_ascii=False)}"
    new, n = re.subn(r"(?m)^install_dir[ \t]*=.*$", lambda _: value, old)
    if not n:
        if re.search(r"(?m)^\s*\[?\s*ghidra\b", old):
            return False
        new = old.rstrip("\n") + f"\n\n[ghidra]\n{value}\n"
    f.write_text(new, encoding="utf-8")
    return True


def install_packages(ghidra: Path) -> None:
    """`uv sync` when Ghidra is where pyproject.toml says. Elsewhere the same locked versions, with the packages uv.lock
    takes from Ghidra's own folder taken from the given one, so that no tracked file has to change."""
    if ghidra == DEFAULT_GHIDRA:
        subprocess.run(["uv", "sync"], cwd=ROOT, check=True)
        return
    import tomllib

    local = {p["name"]: Path(p["wheels"][0]["path"]).name
             for p in tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]
             if str(p["source"].get("registry", "")).startswith("/")}
    wheels = [ghidra / DIST / w for w in local.values()]
    if gone := [w.name for w in wheels if not w.is_file()]:
        raise OSError(f"{ghidra / DIST}에 없습니다: {', '.join(gone)}")
    py = str(ROOT / ".venv" / "bin" / "python")
    if not Path(py).exists():
        subprocess.run(["uv", "venv", "--quiet", "--no-config", str(ROOT / ".venv")], cwd=ROOT, check=True)
    skip = [x for n in local for x in ("--no-emit-package", n)]
    lock = subprocess.run(["uv", "export", "--no-config", "--quiet", "--frozen", "--no-emit-project", *skip],
                          cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout
    pip = ["uv", "pip", "install", "--no-config", "--no-deps", "-p", py]
    subprocess.run([*pip, "--require-hashes", "-r", "-"], cwd=ROOT, check=True, input=lock, text=True)
    subprocess.run([*pip, *map(str, wheels), "-e", str(ROOT)], cwd=ROOT, check=True)


def packages_ok() -> bool:
    py = ROOT / ".venv" / "bin" / "python"
    return py.exists() and subprocess.run([str(py), "-c", "import jsonschema, yaml, mcp, elftools, pyghidra, vh.cli"],
                                          cwd=ROOT, capture_output=True).returncode == 0


def java_version() -> int | None:
    exe = shutil.which("java", path=f"{os.environ.get('JAVA_HOME', '')}/bin:{os.environ.get('PATH', '')}")
    if not exe:
        return None
    try:
        got = subprocess.run([exe, "-version"], capture_output=True, text=True, timeout=30).stderr
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r'version "(\d+)', got)
    return int(m.group(1)) if m else None


def docker_ready() -> str:
    """Empty when this user can use Docker without sudo, as the PoC stage does; otherwise what to do about it."""
    if not shutil.which("docker"):
        return "설치 방법: https://docs.docker.com/engine/install/ubuntu/"
    try:
        p = subprocess.run(["docker", "version", "-f", "{{.Server.Version}}"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return "docker가 응답하지 않습니다. Docker가 켜져 있는지 확인하세요"
    if p.returncode == 0:
        return ""
    if "permission denied" in p.stderr.lower():
        return "sudo 없이 쓸 수 있어야 합니다: sudo usermod -aG docker $USER (다시 로그인하면 적용)"
    return "Docker가 켜져 있는지 확인하세요: sudo systemctl start docker"


def setup(a: argparse.Namespace) -> int:
    missing: list[str] = []

    def row(ok: bool, what: str, fix: str = "", needed: bool = True) -> None:
        say(f"  {'[확인]' if ok else '[필요]' if needed else '[선택]'} {what}" + ("" if ok or not fix else f"\n         {fix}"))
        if not ok and needed:
            missing.append(what)

    say("1. 프로그램")
    row(bool(shutil.which("uv")), "uv", "설치 방법: https://docs.astral.sh/uv/")
    row(bool(shutil.which("claude")), "Claude Code", "설치 방법: https://code.claude.com/docs")
    java = java_version()
    row(java is not None and java >= 25, "JDK 25" + (f" (지금 {java})" if java and java < 25 else ""),
        "sudo apt install openjdk-25-jdk")
    for exe, pkg in SYSTEM:
        row(bool(shutil.which(exe, path="/usr/bin:/usr/sbin")), pkg, f"sudo apt install {pkg}")
    docker = docker_ready()
    row(not docker, "Docker (sudo 없이): PoC 작성, 시험, 증명", docker)
    for exe, pkg, use in OPTIONAL:
        row(bool(shutil.which(exe, path="/usr/bin:/usr/sbin")), f"{pkg}: {use}에 사용", f"sudo apt install {pkg}", needed=False)

    say("2. Ghidra")
    ghidra = find_ghidra(a.ghidra)
    if ghidra is None and not a.check and interactive():
        got = ask(f"  Ghidra {GHIDRA_VERSION} 폴더를 찾지 못했습니다. 경로를 입력하세요 (Enter: 건너뛰기): ")
        ghidra = Path(got).expanduser().resolve() if got else None
    have = ghidra_version(ghidra) if ghidra else None
    good = have == GHIDRA_VERSION
    row(good, f"Ghidra {GHIDRA_VERSION}" + (f": {ghidra}" if good else f" (지금 {have}: {ghidra})" if have else ""),
        "받은 뒤 압축을 풀고 다시 실행하세요: coldtrace setup --ghidra <폴더>")
    if good:
        assert ghidra is not None
        if (configured_ghidra() or DEFAULT_GHIDRA) != ghidra:
            if a.check:
                row(False, "coldtrace.toml의 Ghidra 위치", "coldtrace setup")
            elif set_ghidra(ghidra):
                say("         coldtrace.toml에 위치를 적었습니다.")
            else:
                row(False, "coldtrace.toml의 Ghidra 위치", f"[ghidra] 아래에 적어 주세요: install_dir = \"{ghidra}\"")

    say("3. Python 패키지")
    if not a.check and good and shutil.which("uv"):
        assert ghidra is not None
        try:
            install_packages(ghidra)
        except subprocess.CalledProcessError:
            say("  설치하지 못했습니다. 이유는 위의 오류에 있습니다.")
        except (OSError, ValueError, LookupError) as exc:
            say(f"  설치하지 못했습니다: {exc}")
    row(packages_ok(), "패키지", "위의 항목을 먼저 해결하고 다시 실행하세요: coldtrace setup")

    say("4. OpenCode API 키")
    has = bool(os.environ.get(KEY_ENV)) or (KEY.is_file() and bool(KEY.read_text().strip()))
    if not has and not a.check and interactive():
        key = getpass.getpass("  키를 붙여 넣으세요. 화면에는 보이지 않습니다 (Enter: 건너뛰기): ", stream=sys.stderr).strip()
        if key:
            KEY.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(key + "\n")
            has = True
    row(has, "API 키", f"coldtrace setup을 터미널에서 다시 실행하거나 {KEY}에 저장하세요")

    say("5. coldtrace 명령")
    mine = ROOT / "bin" / "coldtrace"
    if not a.check and not os.path.lexists(COMMAND):
        COMMAND.parent.mkdir(parents=True, exist_ok=True)
        COMMAND.symlink_to(mine)
    linked = COMMAND.exists() and COMMAND.resolve() == mine
    row(linked, f"{COMMAND}", "coldtrace setup" if not os.path.lexists(COMMAND) else
        "같은 이름의 다른 파일이 있어 그대로 두었습니다. 그 파일을 옮기고 다시 실행하세요", needed=False)
    if linked and str(COMMAND.parent) not in os.environ.get("PATH", "").split(":"):
        say(f"         {COMMAND.parent}가 PATH에 없습니다. 셸 설정에 추가하세요: export PATH=\"$HOME/.local/bin:$PATH\"")
    start = "coldtrace" if linked and shutil.which("coldtrace") else str(mine)
    say()
    if missing:
        say(f"아직 {len(missing)}개가 필요합니다: {', '.join(missing)}")
        return 1
    say(f"준비가 끝났습니다. 분석 시작: {start} <바이너리>")
    return 0


# ---- runs ---------------------------------------------------------------------------------------------------------
def describe(r: dict) -> str:
    return f"{r['name']}  {r['progress']}, {report.STATUS.get(r['status'], r['status'])}  ({report.when(r['run'])})"


def list_(layout: Layout) -> int:
    all_, active = report.runs(layout), active_run(layout)
    if not all_:
        print("아직 분석이 없습니다. 시작: coldtrace <바이너리>")
    for i, r in enumerate(all_, 1):
        print(f"{i:3}. {describe(r)}{'  <- 현재' if r['run'] == active else ''}")
    return 0


def show(layout: Layout, given: str | None) -> int:
    try:
        s = report.pick(layout, given)
    except LookupError:
        say("그런 분석이 없습니다. 목록 보기: coldtrace list" if given else "아직 분석이 없습니다. 시작: coldtrace <바이너리>")
        return 1
    print(report.text(layout, s))
    print(f"\n자료 위치는 {ROOT} 폴더 기준입니다.")
    return 0


def before_run(layout: Layout, target: str, args: list[str]) -> int:
    """Another run is unfinished: go on with it, or set it aside? Prints `new`, `switch` or `resume`."""
    rid = active_run(layout)
    cur = next((r for r in report.runs(layout) if r["run"] == rid), None)
    # a failed run never kept `vh run` from starting a new one; it stays in the list
    if "--force-switch" in args or cur is None or not cur["resumable"] or cur["status"] == "failed" or not interactive():
        print("new")
        return 0
    same = Path(cur["input"]) == Path(target)
    say(f"끝나지 않은 분석이 있습니다: {describe(cur)}")
    got = choose(["그 분석을 이어가기", f"보관하고 {'처음부터 다시' if same else Path(target).name} 시작하기 (나중에 coldtrace로 돌아올 수 있음)", "취소"])
    if got == 3:
        return 1
    print("resume" if got == 1 else "switch")
    return 0


def before_open(layout: Layout) -> int:
    """No target given: which unfinished run? One, the current one: no question."""
    active = active_run(layout)
    open_ = [r for r in report.runs(layout) if r["resumable"]]
    if not interactive() or not open_ or [r["run"] for r in open_] == [active]:
        return 0
    open_.sort(key=lambda r: r["run"] != active)  # the current one first; otherwise newest first
    say("이어갈 분석을 고르세요.")
    got = choose([*(describe(r) for r in open_), "이어가지 않고 창만 열기"] if open_[0]["run"] != active else
                 [describe(r) for r in open_], default=1)
    if got <= len(open_) and open_[got - 1]["run"] != active:
        set_active(layout, open_[got - 1]["run"])
    return 0


# ---- vh next with a sign of life ----------------------------------------------------------------------------------
PREPARE = ("classify", "ingest", "mark", "enumerate")
DOING = {"classify": "파일 형식 확인", "ingest": "Ghidra 분석", "mark": "입력과 위험한 호출 찾기", "enumerate": "경로 뽑기",
         "check": "가설 확인", "emulate": "함수 단위 실행", "handoff": "자료 정리", "prove": "샌드박스 증명", "coverage": "검사 범위 정리"}


def doing(layout: Layout, rid: str) -> str:
    """The state is saved only when `vh next` ends, but each finished node leaves its output."""
    try:
        s = load(layout, rid)
    except (OSError, ValueError):
        return "준비"
    if s.get("path_queue") is None:
        for i, n in enumerate(PREPARE, 1):
            if not any((layout.run_dir(rid) / "_run" / n).glob("a*/out.json")):
                return f"준비 {i}/{len(PREPARE)}: {DOING[n]}"
        return "준비"
    return DOING.get(s["node"], "이어갈 준비")


def next_(layout: Layout) -> int:
    rid, live, t0, last = active_run(layout) or "", sys.stderr.isatty(), time.monotonic(), ""
    p = subprocess.Popen([str(ROOT / ".venv" / "bin" / "vh"), "next"], cwd=ROOT, stdout=subprocess.PIPE, text=True)
    while True:
        try:
            out, _ = p.communicate(timeout=1)
            break
        except subprocess.TimeoutExpired:
            what = doing(layout, rid)
            if live:
                m, sec = divmod(int(time.monotonic() - t0), 60)
                print(f"\r\033[K{what} ({m}분 {sec:02}초 지남)", end="", file=sys.stderr, flush=True)
            elif what != last:
                say(what)
            last = what
    if live and last:
        print("\r\033[K", end="", file=sys.stderr, flush=True)
    print(out, end="")
    return p.returncode


def failed(layout: Layout, out: str) -> int:
    """Say what `vh next` failed on, and that running it again goes on from there."""
    if not out.strip():
        say("결과를 내기 전에 멈췄습니다. 위에 오류가 있으면 먼저 고치고, coldtrace를 다시 실행하면 이어집니다.")
        return 0
    try:
        r = json.loads(out)
    except ValueError:
        r = {}
    err = str(r.get("error") or out.strip() or "이유를 알 수 없습니다")
    if err == "state_locked":
        say("다른 창에서 이 분석을 진행하고 있습니다. 그 창을 닫거나 기다린 뒤 coldtrace를 다시 실행하세요.")
        return 0
    say(f"분석이 멈췄습니다. 단계: {DOING.get(str(r.get('node')), r.get('node') or '?')}")
    say(f"원인: {err}")
    log = layout.work / "ghidra" / "service.log"
    if "service.log" in err and log.is_file():
        say("Ghidra 기록의 마지막 부분:")
        for x in log.read_text(encoding="utf-8", errors="replace").splitlines()[-5:]:
            say(f"  {x[:300]}")
        say("설치 상태 확인: coldtrace setup --check")
    say("원인을 고친 뒤 coldtrace를 다시 실행하면 멈춘 단계부터 이어집니다.")
    say("새로 시작하려면: coldtrace <바이너리>")
    return 0


def choose_target(layout: Layout, out: str) -> int:
    """A firmware image with several candidates: ask, then make the run `vh` asks for. Exit 3: not answered here."""
    r = json.loads(out)
    options = [c if isinstance(c, str) else str(c.get("path") or c) for c in r.get("options") or []]
    if not interactive() or not options:
        return 3
    say("이미지 안에 실행 파일이 여러 개 있습니다. 분석할 것을 고르세요.")
    pick = options[choose(options) - 1]
    t = load(layout, r["run"])["target"]
    cmd = [str(ROOT / ".venv" / "bin" / "vh"), "run", t["input_path"], "--target", pick]
    for k in ("vendor", "platform", "product", "version", "launch"):
        if t.get(k):
            cmd += [f"--{k}", str(t[k])]
    return subprocess.run(cmd, cwd=ROOT, stdout=sys.stderr).returncode


# ---- command line -------------------------------------------------------------------------------------------------
def main(argv: list[str]) -> int:
    layout, cmd, rest = Layout(ROOT), argv[0] if argv else "help", argv[1:]
    try:
        if cmd == "setup":
            p = argparse.ArgumentParser(prog="coldtrace setup")
            p.add_argument("--check", action="store_true", help="바꾸지 않고 상태만 확인")
            p.add_argument("--ghidra", help="Ghidra 폴더")
            return setup(p.parse_args(rest))
        if cmd == "list":
            return list_(layout)
        if cmd == "report":
            return show(layout, rest[0] if rest else None)
        if cmd == "_before_run":
            return before_run(layout, rest[0], rest[1:])
        if cmd == "_before_open":
            return before_open(layout)
        if cmd == "_next":
            return next_(layout)
        if cmd == "_failed":
            return failed(layout, rest[0])
        if cmd == "_choose_target":
            return choose_target(layout, rest[0])
    except KeyboardInterrupt:
        say("\n취소했습니다.")
        return 130
    print(USAGE)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
