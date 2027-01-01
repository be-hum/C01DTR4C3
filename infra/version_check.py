"""Once, when an analysis of a binary is started: bring the upstream history up to date and say whether the binary is
the latest release. Not on resume, and not again per candidate. Never runs the binary: the version is read from its bytes.

    python3 infra/version_check.py <binary>     exit 1: the human chose not to analyse an old version
"""
from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def number(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def version_in(data: bytes, product: str) -> str | None:
    m = re.search(re.escape(product.encode()) + rb"/(\d+\.\d+\.\d+)", data)
    return m[1].decode() if m else None


def latest(tags: list[str], pattern: str) -> str | None:
    """The newest release among `tags`; `pattern` as in dup.upstream_tag."""
    rx = re.escape(pattern).replace(r"\{under\}", r"(\d+_\d+_\d+)").replace(r"\{version\}", r"(\d+\.\d+\.\d+)")
    found = [m[1].replace("_", ".") for t in tags if (m := re.fullmatch(rx, t))]
    return max(found, key=number, default=None)


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "--git-dir", str(repo), *args], capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL)


def main() -> int:
    dup = tomllib.loads((ROOT / "coldtrace.toml").read_text(encoding="utf-8")).get("dup", {})
    binary, product = Path(sys.argv[1]), str(dup.get("upstream_product") or "")
    repo = ROOT / str(dup.get("upstream") or "")
    if not product or not repo.is_dir() or not binary.is_file():
        return 0
    have = version_in(binary.read_bytes(), product)
    if not have:  # another program
        return 0
    try:
        if git(repo, "fetch", "-q", "--tags", "origin", "+refs/heads/master:refs/heads/master").returncode:
            print("coldtrace: upstream 이력을 갱신하지 못해, 가지고 있는 이력으로 확인합니다.", file=sys.stderr)
        newest = latest(git(repo, "tag").stdout.split(), str(dup.get("upstream_tag") or ""))
    except subprocess.TimeoutExpired:
        print("coldtrace: upstream 확인이 시간을 넘겨 건너뜁니다.", file=sys.stderr)
        return 0
    if not newest or number(have) >= number(newest):
        print(f"coldtrace: 대상 {product} {have}, 최신 릴리스 {newest or '확인 못 함'}", file=sys.stderr)
        return 0
    print(f"coldtrace: 대상 {product} {have}은 최신이 아닙니다 (최신 {newest}).", file=sys.stderr)
    if sys.stdin.isatty() and input("그래도 이 버전을 분석할까요? [y/N] ").strip().lower() != "y":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
