"""The part of `coldtrace` a person talks to: setup, doctor, status, list, report, resume, and session prep (SPEC 14.3).

It never decides anything about an analysis: runs are made and advanced by `vh`, gates are answered in the session.
Standard library only, because `setup` runs before the project's packages exist. Questions and notes go to stderr;
stdout carries only user-facing output or the machine-readable answer `bin/coldtrace` reads.
"""
from __future__ import annotations

import argparse
import difflib
import getpass
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import tomllib
import unicodedata
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vh import config  # noqa: E402
from vh.graph import gain, report  # noqa: E402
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
COMMANDS = ("setup", "doctor", "status", "list", "report", "resume", "help")
VH_VALUE_OPTS = ("--vendor", "--platform", "--product", "--version", "--target", "--launch")
VH_FLAG_OPTS = ("--force-switch",)
GATE_WORDS = ("accept", "approve", "reject", "승인", "거절")
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

USAGE = """사용법
  coldtrace <바이너리> [옵션]               새 분석 시작 (옵션: --product 이름 --version 버전 등)
      --fast      (기본) 한 대상에서 가장 심각한 취약점을 빨리: 경로 30개, 첫 증명에서 멈춤
      --precise   전체를 꼼꼼히: 경로 200개, Claude 모델, 재검토와 재시도 포함
      --use 이름  coldtrace.toml의 [endpoints.이름] 모델로 시험 (모드와 함께 쓸 수 있음)
  coldtrace                                하던 분석 이어가기 (여러 개면 선택)
  coldtrace resume [대상|번호]              대상 이름이나 번호로 분석 바로 이어가기
  coldtrace status [대상|번호]              현재 분석과 서비스 상태 한눈에 보기
  coldtrace list [대상]                    대상별 분석 목록 (대상 이름으로 필터 가능)
  coldtrace report [대상|번호] [--path 경로] 결과 보기 (--path로 특정 경로의 상세 자료 바로 보기)
  coldtrace setup [--docker] [--lab-tools]  설치 및 추가 도구 준비 (다시 실행해도 됩니다)
  coldtrace doctor                         바꾸지 않고 설치·도구 상태 진단
  coldtrace --version                      버전 확인

이어갈 때는 분석을 시작했던 모드를 그대로 씁니다.
관문에서는 창에 1(승인) 또는 2(거절)를 입력합니다. accept, reject도 됩니다. 뒤에 이유를 붙여도 됩니다."""


# ---- terminal formatting ------------------------------------------------------------------------------------------
def _use_color(stream: Any = None) -> bool:
    s = stream if stream is not None else sys.stderr
    return bool(getattr(s, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def _paint(text: str, code: str, stream: Any = None) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color(stream) else text


def _width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _width(text))


def _status_color(status: str) -> str:
    return {"done": "32", "awaiting_gate": "1;33", "ask_user": "33", "failed": "31"}.get(status, "36")


def _fmt_elapsed(seconds: float) -> str:
    if seconds < 10:
        return f"{seconds:.1f}초"
    m, sec = divmod(int(seconds), 60)
    return f"{m}분 {sec:02d}초" if m else f"{sec}초"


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


def version_text() -> str:
    ver = "0.0.0"
    try:
        ver = str(tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])
    except (OSError, ValueError, KeyError):
        pass
    try:
        p = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True, timeout=5)
        rev = p.stdout.strip() if p.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        rev = ""
    return f"coldtrace {ver} ({rev})" if rev else f"coldtrace {ver}"


# ---- setup & doctor -----------------------------------------------------------------------------------------------
def ghidra_version(d: Path) -> str | None:
    try:
        m = re.search(r"^application\.version=(\S+)", (d / "Ghidra" / "application.properties").read_text(), re.MULTILINE)
    except (OSError, UnicodeDecodeError):
        return None
    return m.group(1) if m else None


def configured_ghidra() -> Path | None:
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


def docker_image_tag() -> str:
    df = ROOT / "infra" / "docker" / "Dockerfile"
    return "coldtrace-poc:" + hashlib.sha256(df.read_bytes()).hexdigest()[:12]


def docker_image_ready(tag: str) -> bool:
    try:
        p = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", tag], capture_output=True, text=True, timeout=15)
        return p.returncode == 0 and bool(p.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        return False


def lab_tools_ready() -> bool:
    return (ROOT / "work" / "_lab_tools" / "bin").is_dir()


def setup(a: argparse.Namespace) -> int:
    missing: list[str] = []

    def section(title: str) -> None:
        say(_paint(title, "1"))

    def row(ok: bool, what: str, fix: str = "", needed: bool = True) -> None:
        if ok:
            mark = _paint("✓", "32")
        elif needed:
            mark = _paint("✗", "31")
        else:
            mark = _paint("•", "33")
        tag = "" if ok else (" (선택)" if not needed else "")
        say(f"  {mark} {what}{tag}" + ("" if ok or not fix else f"\n      {_paint(fix, '2')}"))
        if not ok and needed:
            missing.append(what)

    section("1. 프로그램")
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

    section("2. Ghidra")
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
                say("      coldtrace.toml에 위치를 적었습니다.")
            else:
                row(False, "coldtrace.toml의 Ghidra 위치", f"[ghidra] 아래에 적어 주세요: install_dir = \"{ghidra}\"")

    section("3. Python 패키지")
    if not a.check and good and shutil.which("uv"):
        assert ghidra is not None
        try:
            install_packages(ghidra)
        except subprocess.CalledProcessError:
            say("  설치하지 못했습니다. 이유는 위의 오류에 있습니다.")
        except (OSError, ValueError, LookupError) as exc:
            say(f"  설치하지 못했습니다: {exc}")
    pkgs_ok = packages_ok()
    row(pkgs_ok, "패키지", "위의 항목을 먼저 해결하고 다시 실행하세요: coldtrace setup")

    section("4. OpenCode API 키")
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

    section("5. coldtrace 명령")
    mine = ROOT / "bin" / "coldtrace"
    if not a.check and not os.path.lexists(COMMAND):
        COMMAND.parent.mkdir(parents=True, exist_ok=True)
        COMMAND.symlink_to(mine)
    linked = COMMAND.exists() and COMMAND.resolve() == mine
    row(linked, f"{COMMAND}", "coldtrace setup" if not os.path.lexists(COMMAND) else
        "같은 이름의 다른 파일이 있어 그대로 두었습니다. 그 파일을 옮기고 다시 실행하세요", needed=False)
    if linked and str(COMMAND.parent) not in os.environ.get("PATH", "").split(":"):
        say(f"      {COMMAND.parent}가 PATH에 없습니다. 셸 설정에 추가하세요: export PATH=\"$HOME/.local/bin:$PATH\"")

    section("6. 추가 도구")
    py = str(ROOT / ".venv" / "bin" / "python")
    if getattr(a, "docker", False) and not a.check:
        if docker or not pkgs_ok:
            say("  Docker 또는 Python 패키지가 준비되지 않아 PoC 이미지를 만들지 못했습니다.")
        else:
            say("  PoC Docker 이미지를 준비합니다...")
            subprocess.run([py, "-m", "vh.sandbox.docker"], cwd=ROOT)
    img_tag = docker_image_tag()
    img_ok = (not docker) and docker_image_ready(img_tag)
    row(img_ok, f"PoC Docker 이미지 ({img_tag})",
        "coldtrace setup --docker (또는 처음 PoC 단계에서 자동 생성됨)", needed=False)

    if getattr(a, "lab_tools", False) and not a.check:
        if not pkgs_ok:
            say("  Python 패키지가 준비되지 않아 실험실 도구를 받지 못했습니다.")
        else:
            say("  실험실 도구(Valgrind, gef)를 준비합니다...")
            subprocess.run([py, str(ROOT / "infra" / "lab_fetch.py"), "tools", str(ROOT / "work" / "_lab_tools")], cwd=ROOT)
    row(lab_tools_ready(), "실험실 디버깅 도구 (Valgrind, gef)", "coldtrace setup --lab-tools", needed=False)

    start = "coldtrace" if linked and shutil.which("coldtrace") else str(mine)
    say()
    if missing:
        say(_paint(f"아직 {len(missing)}개가 필요합니다: {', '.join(missing)}", "31"))
        return 1
    say(_paint(f"준비가 끝났습니다. 분석 시작: {start} <바이너리>", "32"))
    return 0


# ---- service probes -----------------------------------------------------------------------------------------------
def _router_status() -> str:
    port = os.environ.get("COLDTRACE_ROUTER_PORT", "8788")
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/_coldtrace/health", timeout=0.5) as r:
            if json.loads(r.read()).get("router") == "coldtrace":
                return f"실행 중 (:{port})"
    except (urllib.error.URLError, OSError, ValueError):
        pass
    return "꺼짐"


def _ghidra_status(layout: Layout) -> str:
    d = layout.work / "ghidra"
    info_file, sock = d / "service.json", d / "service.sock"
    if not info_file.is_file():
        return "꺼짐"
    try:
        info = json.loads(info_file.read_text(encoding="utf-8"))
        pid = int(info.get("pid") or 0)
        if pid:
            os.kill(pid, 0)
        if sock.exists():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                s.connect(str(sock))
        return f"실행 중 (pid {pid})" if pid else "실행 중"
    except (OSError, ValueError):
        return "꺼짐"


# ---- runs: list, status, report, resume ---------------------------------------------------------------------------
# ---- modes --------------------------------------------------------------------------------------------------------
def run_mode(layout: Layout, rid: str) -> str | None:
    try:
        return config.mode_of(json.loads((layout.run_dir(rid) / "config.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, AttributeError):
        return None


def run_use(layout: Layout, rid: str) -> str:
    try:
        return str(json.loads((layout.run_dir(rid) / "config.json").read_text(encoding="utf-8")).get("use") or "")
    except (OSError, ValueError, AttributeError):
        return ""


def session_use(layout: Layout) -> str:
    """The endpoint tried in the session about to open: that of the analysis it goes on with, else the one asked for."""
    wanted = os.environ.get("COLDTRACE_USE")
    rid = active_run(layout)
    if any(r["run"] == rid and r["resumable"] for r in report.runs(layout)):
        use = run_use(layout, rid)
        if wanted is not None and wanted != use:
            say(f"이 분석은 {use or '기본 모델'}로 시작해서 그대로 이어갑니다. --use는 새 분석에만 적용됩니다.")
        return use
    return config.load(ROOT)["use"]


def claude_login() -> bool | None:
    """None: cannot tell."""
    if os.environ.get("COLDTRACE_ANTHROPIC_KEY") or (KEY.parent / "anthropic.key").is_file():
        return True
    try:
        p = subprocess.run(["claude", "auth", "status"], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
        got = json.loads(p.stdout).get("loggedIn")
    except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired):
        return None
    return got if isinstance(got, bool) else None


def session_mode(layout: Layout, wanted: str) -> int:
    """Print the mode of the session about to open, and say what it still lacks. Exit 1: it cannot work."""
    rid = active_run(layout)
    cur = next((r for r in report.runs(layout) if r["run"] == rid), None)
    mode = run_mode(layout, rid) if cur and cur["resumable"] else None
    if mode and wanted and wanted != mode:
        say(f"이 분석은 {mode} 모드로 시작해서 그대로 이어갑니다. {wanted} 모드는 새 분석에만 적용됩니다.")
    mode = mode or wanted or config.DEFAULT_MODE
    if mode not in config.MODES:
        say(f"coldtrace: 알 수 없는 모드입니다: {mode} (fast 또는 precise)")
        return 1
    say(f"coldtrace: {mode} 모드")
    # both modes call models of OpenCode and of Anthropic, unless an endpoint's model takes their place
    use = session_use(layout)
    if use:
        os.environ["COLDTRACE_USE"] = use
        say(f"coldtrace: {use}의 모델을 시험합니다 (재검토 단계는 제 모델 그대로)")
    elif not os.environ.get(KEY_ENV) and not (KEY.is_file() and KEY.read_text().strip()):
        say(f"coldtrace: OpenCode API 키가 없어 {mode} 모드를 쓸 수 없습니다. 넣으려면: coldtrace setup")
        return 1
    if claude_login() is False:
        if mode == "precise" and not use:
            say("coldtrace: Claude 로그인이 없어 precise 모드를 쓸 수 없습니다. 로그인: claude auth login")
            return 1
        say(f"coldtrace: Claude 로그인이 없습니다. {mode} 모드의 재검토 단계는 건너뜁니다. 로그인: claude auth login")
    if config.load(ROOT, mode)["agents"].get("dup-checker", {}).get("tools", "").startswith("mcp__search"):
        try:
            up = subprocess.run([str(ROOT / "infra" / "searxng.sh")], stdout=sys.stderr).returncode == 0
        except OSError:
            up = False
        if not up:
            say("coldtrace: 검색 서버를 띄우지 못했습니다(Docker 확인). 중복 확인은 검색 없이 진행합니다.")
    print(mode)
    return 0


def describe(r: dict) -> str:
    mode = run_mode(Layout(ROOT), r["run"])
    return (f"{r['name']}  {r['progress']}, {report.STATUS.get(r['status'], r['status'])}  ({report.when(r['run'])}"
            + (f", {mode}" if mode else "") + ")")


def _join_target(parts: list[str]) -> str | None:
    joined = " ".join(parts).strip()
    return joined or None


def list_(layout: Layout, query: str | None = None) -> int:
    groups = report.grouped_runs(layout)
    if not groups:
        print("아직 분석이 없습니다. 시작: coldtrace <바이너리>")
        return 0
    active = active_run(layout)
    idx_of = {r["run"]: i for i, r in enumerate((r for _, items in groups for r in items), 1)}
    if query:
        matched = {r["run"] for r in report.match_runs(layout, query)}
        groups = [(nm, [r for r in items if r["run"] in matched]) for nm, items in groups]
        groups = [(nm, items) for nm, items in groups if items]
        if not groups:
            say(f"'{query}'와 일치하는 분석이 없습니다. 전체 보기: coldtrace list")
            return 1
    shown = [r for _, items in groups for r in items]
    w_prog = max(_width(r["progress"]) for r in shown)
    w_stat = max(_width(report.STATUS.get(r["status"], r["status"])) for r in shown)
    for g_idx, (nm, items) in enumerate(groups):
        if g_idx:
            print()
        head = _paint(nm, "1", sys.stdout)
        count = _paint(f" ({len(items)}건)", "2", sys.stdout) if len(items) > 1 else ""
        print(f"{head}{count}")
        for r in items:
            num = f"  {idx_of[r['run']]:2}."
            st_txt = report.STATUS.get(r["status"], r["status"])
            st_col = _paint(_pad(st_txt, w_stat), _status_color(r["status"]), sys.stdout)
            when_col = _paint(report.when(r["run"]), "2", sys.stdout)
            badge = _paint("◀ 현재", "1;36", sys.stdout) if r["run"] == active else ""
            line = f"{num} {_pad(r['progress'], w_prog)}  {st_col}  {when_col}"
            print(f"{line}  {badge}".rstrip())
    return 0


def _pick_error(exc: LookupError, given: str | None) -> int:
    if isinstance(exc, report.AmbiguousTarget):
        say(f"'{exc.query}'와 일치하는 대상이 여러 개입니다: {', '.join(exc.targets)}")
        say(f"버전이나 번호를 함께 지정하세요 (목록: coldtrace list {exc.query})")
    elif given:
        say(f"'{given}'와 일치하는 분석이 없습니다. 목록 보기: coldtrace list")
    else:
        say("아직 분석이 없습니다. 시작: coldtrace <바이너리>")
    return 1


def status(layout: Layout, given: str | None) -> int:
    try:
        s, matches = report.pick_matches(layout, given)
    except LookupError as exc:
        if given:
            return _pick_error(exc, given)
        print("아직 분석이 없습니다. 시작: coldtrace <바이너리>")
        print(f"  {_paint('서비스', '2', sys.stdout)}  라우터 {_router_status()} · Ghidra {_ghidra_status(layout)}")
        return 0

    rid, st, target_name = s["run_id"], s["status"], report.name(s)
    is_active = rid == active_run(layout)
    title = _paint(f"ColdTrace  {target_name}", "1", sys.stdout)
    tag = _paint(" [현재]", "36", sys.stdout) if is_active else ""
    print(f"{title}  {_paint(f'({report.when(rid)})', '2', sys.stdout)}{tag}")

    st_txt = report.STATUS.get(st, st)
    pending = s.get("pending") or {}
    cur = s.get("current") or {}
    pid = cur.get("path_id")
    extra = ""
    waits = report.waiting(layout, s) if s.get("waiting") else []
    if st == "awaiting_gate" and s.get("waiting"):
        extra = f" ({len(waits)}개)"
    elif st == "awaiting_gate" and pending.get("gate"):
        extra = f" ({pending['gate']}" + (f", {pid}" if pid else "") + ")"
    elif st not in report.ENDED and s.get("node"):
        extra = f" ({pid + ' ' if pid else ''}{s['node']})"
    print(f"  {_paint('상태', '2', sys.stdout)}    {_paint(st_txt + extra, _status_color(st), sys.stdout)} · {report.progress(s)}")
    print(f"  {_paint('대상', '2', sys.stdout)}    {s['target']['input_path']}")
    if mode := run_mode(layout, rid):
        print(f"  {_paint('모드', '2', sys.stdout)}    {mode}")

    for w in waits:
        print(f"  {_paint('승인', '2', sys.stdout)}    {w['path_id']} {w['gate']} {w.get('cwe') or ''} {w.get('defect_site') or ''} · {gain.label(w.get('attacker'))}"
              + (" (답함)" if w["decided"] else ""))
    results = s.get("results") or []
    if results:
        order = {v: i for i, v in enumerate(report.VERDICT)}
        by = Counter(r["verdict"] for r in results)
        summary = ", ".join(f"{report.VERDICT.get(v, (v,))[0]} {by[v]}"
                            for v in sorted(by, key=lambda v: order.get(v, len(order))))
        print(f"  {_paint('판정', '2', sys.stdout)}    {summary}")

    print(f"  {_paint('서비스', '2', sys.stdout)}  라우터 {_router_status()} · Ghidra {_ghidra_status(layout)}")

    ref = target_name if " " not in target_name else f'"{target_name}"'
    if st == "awaiting_gate":
        hint = "coldtrace 로 열어 1(승인) 또는 2(거절) 입력"
        if pid := pid or (waits[0]["path_id"] if waits else None):
            hint += f"  (상세: coldtrace report --path {pid})"
    elif st == "done":
        hint = "coldtrace report 로 전체 결과 확인" if is_active else f"coldtrace report {ref} 로 전체 결과 확인"
    elif st == "failed":
        hint = "coldtrace 로 멈춘 단계부터 재시도" if is_active else f"coldtrace resume {ref} 로 재시도"
    else:
        hint = "coldtrace 로 이어가기" if is_active else f"coldtrace resume {ref} 로 이어가기"
    print(f"  {_paint('다음', '2', sys.stdout)}    {hint}")
    if given and len(matches) > 1:
        print(_paint(f"  참고: {target_name} 기록이 {len(matches)}건 있어 최신 분석을 표시했습니다 (전체: coldtrace list {given})",
                     "2", sys.stdout))
    return 0


def show(layout: Layout, given: str | None, path_id: str | None = None) -> int:
    try:
        s, matches = report.pick_matches(layout, given)
    except LookupError as exc:
        return _pick_error(exc, given)
    if given and len(matches) > 1:
        say(f"{report.name(s)} 기록이 {len(matches)}건 있어 최신 분석을 표시합니다 (전체: coldtrace list {given})")
    if path_id:
        try:
            print(report.path_detail(layout, s, path_id))
        except LookupError:
            known = sorted({r["path_id"] for r in s.get("results") or []}
                           | ({s["current"]["path_id"]} if (s.get("current") or {}).get("path_id") else set())
                           | {w["current"]["path_id"] for w in s.get("waiting") or []})
            say(f"경로 '{path_id}'를 찾지 못했습니다." + (f" 있는 경로: {', '.join(known)}" if known else ""))
            return 1
        return 0
    print(report.text(layout, s))
    results = s.get("results") or []
    first = next((r["path_id"] for r in results if r["verdict"] not in report.BRIEF), None)
    if first:
        ref = f" {given}" if given else ""
        print(f"\n특정 경로 자세히 보기: coldtrace report{ref} --path {first}")
    print(f"자료 위치는 {ROOT} 폴더 기준입니다.")
    return 0


def _emit_parse(mode: str, *fields: str) -> int:
    sys.stdout.write("\0".join([mode, *fields]) + "\0")
    return 0


def _resume_select(layout: Layout, target: str | None) -> int:
    if target is not None:
        matches = report.match_runs(layout, target)
        if not matches:
            say(f"'{target}'와 일치하는 분석이 없습니다. 목록 보기: coldtrace list")
            return 1
        open_ = [r for r in matches if r["resumable"]]
        if not open_ and matches[0]["status"] == "ask_user":  # opening it asks which program of the image to analyse
            open_ = matches[:1]
        if not open_:
            say(f"이미 끝난 분석입니다: {matches[0]['name']}")
            say(f"결과 보기: coldtrace report {target}")
            return 1
        if len(open_) == 1:
            set_active(layout, open_[0]["run"])
            return _emit_parse("resume")
        targets = list(dict.fromkeys(r["name"] for r in open_))
        if not interactive():
            if len(targets) > 1:
                say(f"'{target}'와 일치하는 진행 중 대상이 여러 개입니다: {', '.join(targets)}")
                say(f"버전이나 번호를 함께 지정하세요 (목록: coldtrace list {target})")
                return 1
            set_active(layout, open_[0]["run"])
            return _emit_parse("resume")
        say(f"'{target}'와 일치하는 분석이 여러 개 있습니다. 이어갈 분석을 고르세요.")
        got = choose([describe(r) for r in open_], default=1)
        set_active(layout, open_[got - 1]["run"])
        return _emit_parse("resume")
    open_ = [r for r in report.ordered_runs(layout) if r["resumable"]]
    if not open_:
        say("이어갈 분석이 없습니다. 새 분석 시작: coldtrace <바이너리>")
        return 1
    if len(open_) == 1:
        set_active(layout, open_[0]["run"])
        return _emit_parse("resume")
    if not interactive():
        say("이어갈 분석이 여러 개입니다. 대상 이름이나 번호를 지정하세요: coldtrace resume <대상|번호>")
        return 1
    active = active_run(layout)
    open_.sort(key=lambda r: r["run"] != active)
    say("이어갈 분석을 고르세요.")
    got = choose([describe(r) for r in open_], default=1)
    set_active(layout, open_[got - 1]["run"])
    return _emit_parse("resume")


def _parse_launch(layout: Layout, argv: list[str]) -> int:
    """Classify session-opening CLI args for bin/coldtrace. Prints NUL-separated fields: mode, ..."""
    if argv and argv[0] == "resume":
        p = argparse.ArgumentParser(prog="coldtrace resume", description="대상 이름이나 번호로 분석을 바로 이어갑니다.")
        p.add_argument("target", nargs="*", help="분석 대상 이름, 경로, 또는 coldtrace list 번호")
        a = p.parse_args(argv[1:])
        return _resume_select(layout, _join_target(a.target))

    vh_opts: list[str] = []
    rest: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in VH_VALUE_OPTS:
            if i + 1 >= len(argv):
                say(f"coldtrace: 옵션에 값이 필요합니다: {tok}")
                return 1
            vh_opts += [tok, argv[i + 1]]
            i += 2
        elif any(tok.startswith(f"{o}=") for o in VH_VALUE_OPTS):
            k, v = tok.split("=", 1)
            vh_opts += [k, v]
            i += 1
        elif tok in VH_FLAG_OPTS:
            vh_opts.append(tok)
            i += 1
        else:
            rest.append(tok)
            i += 1

    if vh_opts:
        if not rest:
            say("coldtrace: 분석할 바이너리 경로를 함께 입력하세요.")
            say("사용법 보기: coldtrace help")
            return 1
        cand = Path(rest[0]).expanduser()
        if cand.is_dir():
            say(f"coldtrace: 폴더가 아니라 실행 파일 경로를 입력하세요: {rest[0]}")
            return 1
        if not cand.is_file():
            say(f"coldtrace: 파일을 찾을 수 없습니다: {rest[0]}")
            say("사용법 보기: coldtrace help")
            return 1
        return _emit_parse("run", os.path.realpath(cand), *vh_opts, *rest[1:])

    if rest:
        first = rest[0]
        cand = Path(first).expanduser()
        if cand.is_file():
            return _emit_parse("run", os.path.realpath(cand), *rest[1:])
        # A mistyped path must not end up as a prompt for the previous run, whatever follows it. A prompt has spaces.
        path_like = first.startswith(("/", "./", "../", "~"))
        if path_like or (first and first not in GATE_WORDS and not first.startswith("-")
                         and not any(c.isspace() for c in first)):
            if cand.is_dir():
                say(f"coldtrace: 폴더가 아니라 실행 파일 경로를 입력하세요: {first}")
                return 1
            if ("/" not in first and not first.startswith((".", "~"))
                    and (guess := difflib.get_close_matches(first, COMMANDS, n=1, cutoff=0.6))):
                say(f"coldtrace: 알 수 없는 명령입니다: {first}")
                say(f"혹시 'coldtrace {guess[0]}'를 입력하려 하셨나요?")
                say("사용법 보기: coldtrace help")
                return 1
            say(f"coldtrace: 파일을 찾을 수 없습니다: {first}")
            say("사용법 보기: coldtrace help")
            return 1

    return _emit_parse("open", *argv)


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
    rid, live, step_t0, last, frame = active_run(layout) or "", sys.stderr.isatty(), time.monotonic(), "", 0
    p = subprocess.Popen([str(ROOT / ".venv" / "bin" / "vh"), "next", "--before-window"], cwd=ROOT, stdout=subprocess.PIPE, text=True)
    while True:
        try:
            out, _ = p.communicate(timeout=0.15 if live else 1.0)
            break
        except subprocess.TimeoutExpired:
            now = time.monotonic()
            what = doing(layout, rid)
            if live:
                if last and what != last:
                    print(f"\r\033[K  {_paint('✓', '32')} {last} {_paint(f'({_fmt_elapsed(now - step_t0)})', '2')}",
                          file=sys.stderr, flush=True)
                    step_t0 = now
                elif not last:
                    step_t0 = now
                spin = _paint(SPINNER[frame % len(SPINNER)], "36")
                frame += 1
                print(f"\r\033[K  {spin} {what} {_paint(f'({_fmt_elapsed(now - step_t0)})', '2')}",
                      end="", file=sys.stderr, flush=True)
            elif what != last:
                say(what)
            last = what
    if live and last:
        if p.returncode == 0:
            print(f"\r\033[K  {_paint('✓', '32')} {last} {_paint(f'({_fmt_elapsed(time.monotonic() - step_t0)})', '2')}",
                  file=sys.stderr, flush=True)
        else:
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
        say("설치 상태 확인: coldtrace doctor")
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
    cmd += ["--mode", run_mode(layout, r["run"]) or config.DEFAULT_MODE]
    return subprocess.run(cmd, cwd=ROOT, stdout=sys.stderr).returncode


# ---- command line -------------------------------------------------------------------------------------------------
def main(argv: list[str]) -> int:
    layout, cmd, rest = Layout(ROOT), argv[0] if argv else "help", argv[1:]
    try:
        if cmd in ("--version", "-V"):
            print(version_text())
            return 0
        if cmd == "setup":
            p = argparse.ArgumentParser(prog="coldtrace setup", description="필요한 프로그램·패키지·추가 도구를 준비합니다.")
            p.add_argument("--check", action="store_true", help="바꾸지 않고 상태만 확인")
            p.add_argument("--ghidra", help="Ghidra 폴더")
            p.add_argument("--docker", action="store_true", help="PoC Docker 이미지 미리 빌드")
            p.add_argument("--lab-tools", action="store_true", help="실험실 디버깅 도구(Valgrind, gef) 받기")
            return setup(p.parse_args(rest))
        if cmd == "doctor":
            p = argparse.ArgumentParser(prog="coldtrace doctor", description="바꾸지 않고 설치·도구 상태를 진단합니다.")
            p.add_argument("--ghidra", help="Ghidra 폴더")
            a = p.parse_args(rest)
            a.check, a.docker, a.lab_tools = True, False, False
            return setup(a)
        if cmd == "status":
            p = argparse.ArgumentParser(prog="coldtrace status", description="분석과 서비스 상태를 한눈에 봅니다.")
            p.add_argument("target", nargs="*", help="분석 대상 이름, 경로, 또는 번호 (없으면 현재 분석)")
            a = p.parse_args(rest)
            return status(layout, _join_target(a.target))
        if cmd == "list":
            p = argparse.ArgumentParser(prog="coldtrace list", description="대상별로 정리된 분석 목록을 봅니다.")
            p.add_argument("target", nargs="*", help="특정 대상만 필터링 (예: uftpd)")
            a = p.parse_args(rest)
            return list_(layout, _join_target(a.target))
        if cmd == "report":
            p = argparse.ArgumentParser(prog="coldtrace report", description="분석 결과를 봅니다.")
            p.add_argument("target", nargs="*", help="분석 대상 이름, 경로, 또는 번호 (없으면 현재 분석)")
            p.add_argument("--path", dest="path_id", help="특정 경로(예: p0001)의 상세 자료(review.md)만 보기")
            a = p.parse_args(rest)
            return show(layout, _join_target(a.target), a.path_id)
        if cmd == "_parse":
            return _parse_launch(layout, rest)
        if cmd == "_before_run":
            config.load(ROOT)  # a wrong --use stops here, with its reason, not inside `vh run`
            return before_run(layout, rest[0], rest[1:])
        if cmd == "_mode":
            return session_mode(layout, rest[0] if rest else "")
        if cmd == "_use":
            print(session_use(layout))
            return 0
        if cmd == "_before_open":
            return before_open(layout)
        if cmd == "_next":
            return next_(layout)
        if cmd == "_failed":
            return failed(layout, rest[0])
        if cmd == "_choose_target":
            return choose_target(layout, rest[0])
    except ValueError as exc:  # settings that cannot work, e.g. --use with no such endpoint
        say(f"coldtrace: {exc}")
        return 1
    except KeyboardInterrupt:
        say("\n취소했습니다.")
        return 130
    print(USAGE)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
