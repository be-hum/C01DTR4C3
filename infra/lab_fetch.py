"""Fetch what a lab asked for (SPEC 11.8). Lives outside vh/, which talks to no outside host; the lab itself has no network.

    python infra/lab_fetch.py package <name> <deb arch> <dest>     distribution package plus what it needs and the host lacks
    python infra/lab_fetch.py pypi <name[==version]> <dest>        Python package with its dependencies, wheels only
    python infra/lab_fetch.py url <https url> <dest>               a .deb of an older release, or a source archive
    python infra/lab_fetch.py tools <dest>                         valgrind and gef for every lab (once per computer)

Packages are unpacked, never installed: no maintainer script runs and nothing on the host changes. Prints one JSON line.
`dest/debs` holds only packages of the distributions themselves; that part may also be attached to `prove`. Everything else
goes to `dest/files` or `dest/py` and is for the lab alone.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import unquote, urlsplit

NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{1,80}")
# host -> path prefix that belongs to the distribution itself ("" = everything there)
DISTRO = {"deb.debian.org": "/debian/", "snapshot.debian.org": "/archive/debian/", "old-releases.ubuntu.com": "/ubuntu/",
          "launchpad.net": "/ubuntu/"}
SOURCES = {"github.com", "codeload.github.com", "ftp.gnu.org", "www.kernel.org"}
HOPS = {*DISTRO, *SOURCES, "launchpadlibrarian.net", "objects.githubusercontent.com",
        "release-assets.githubusercontent.com"}  # where those redirect to; never a starting point
PYPI = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}(==[A-Za-z0-9][A-Za-z0-9.+!_-]{0,40})?")
MAX_BYTES, MAX_PACKAGES = 1 << 30, 200


class Refused(ValueError):
    pass


def check_url(url: str) -> bool:
    """True: a distribution's own archive. Raises when the address is not one that may be asked."""
    u = urlsplit(url)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or u.username or u.port or u.query or u.fragment:
        raise Refused("only plain https addresses without query, user or port")
    if ".." in unquote(u.path):
        raise Refused("no `..` in the address")
    if host in DISTRO and u.path.startswith(DISTRO[host]):
        return True
    if host in SOURCES:
        return False
    raise Refused(f"{host}{u.path[:40]} is not an allowed source (allowed: {', '.join([h + p for h, p in DISTRO.items()])}, "
                  f"{', '.join(sorted(SOURCES))})")


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        u = urlsplit(newurl)
        if u.scheme != "https" or (u.hostname or "").lower() not in HOPS:
            raise Refused(f"redirected to {u.scheme}://{u.hostname}, which is not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 240) -> str:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise Refused(f"{cmd[0]} failed: {(p.stderr or p.stdout).strip()[-500:]}")
    return p.stdout


def _installed() -> set[str]:
    out = _run(["dpkg-query", "-W", "-f", "${Package}:${Architecture} ${db:Status-Status}\n"])
    return {x.split()[0].replace(":all", "") for x in out.splitlines() if x.endswith(" installed")}


def _unpack(deb: Path, dest: Path) -> None:
    (dest / "debs").mkdir(parents=True, exist_ok=True)
    _run(["dpkg-deb", "-x", str(deb), str(dest / "debs")])


def package(name: str, arch: str, dest: Path) -> dict:
    if not NAME.fullmatch(name) or not NAME.fullmatch(arch):
        raise Refused("not a package name")
    known = {_run(["dpkg", "--print-architecture"]).strip(), *_run(["dpkg", "--print-foreign-architectures"]).split()}
    if arch not in known:
        raise Refused(f"this machine's package lists have no {arch} (only {', '.join(sorted(known))}). For a tool ask for "
                      f"{name}:{min(known)}; for a library of the target ask for the .deb by url")
    native = _run(["dpkg", "--print-architecture"]).strip()
    ask = name if arch == native else f"{name}:{arch}"
    deps = _run(["apt-cache", "depends", "--recurse", "--no-recommends", "--no-suggests", "--no-conflicts", "--no-breaks",
                 "--no-replaces", "--no-enhances", ask])
    have, want = _installed(), [ask]
    for x in deps.splitlines():
        full = x if ":" in x else f"{x}:{native}"
        if x[:1].isalnum() and x not in want and full not in have and x not in have:
            want.append(x)
    if len(want) > MAX_PACKAGES:
        raise Refused(f"{name} needs {len(want)} packages; ask for the few you need")
    with tempfile.TemporaryDirectory() as t:
        got = []
        for x in want:
            try:
                _run(["apt-get", "download", x], Path(t))
                got.append(x)
            except Refused:
                if x == ask:  # a virtual or missing dependency is no reason to give up the package itself
                    raise
        debs = sorted(Path(t).glob("*.deb"))
        for d in debs:
            _unpack(d, dest)
        return {"attached": [d.name for d in debs], "not_available": [x for x in want if x not in got]}


def pypi(name: str, dest: Path) -> dict:
    if not PYPI.fullmatch(name):
        raise Refused("not a package name (name or name==version)")
    # wheels only: a source package would run its own setup code out here
    _run(["/usr/bin/python3", "-I", "-m", "pip", "install", "--isolated", "--no-input", "--disable-pip-version-check",
          "--only-binary=:all:", "--upgrade", "--target", str(dest / "py"), name], timeout=1000)
    return {"attached": [name], "PYTHONPATH": "/pkgs/py"}


def url(address: str, dest: Path) -> dict:
    distro = check_url(address)
    name = re.sub(r"[^A-Za-z0-9._+-]", "_", unquote(urlsplit(address).path).rsplit("/", 1)[-1])[:120].lstrip(".") or "file"
    with tempfile.TemporaryDirectory() as t:
        f = Path(t) / name
        req = urllib.request.Request(address, headers={"User-Agent": "lab-fetch"})
        with urllib.request.build_opener(_Redirect).open(req, timeout=60) as r, open(f, "wb") as out:
            while chunk := r.read(1 << 16):
                out.write(chunk)
                if out.tell() > MAX_BYTES:
                    raise Refused(f"larger than {MAX_BYTES >> 20} MiB")
        if name.endswith(".deb") and distro:
            _unpack(f, dest)
            return {"attached": [name], "not_available": []}
        (dest / "files").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(f, dest / "files" / name)
        return {"file": f"/pkgs/files/{name}", "bytes": f.stat().st_size}


GEF = "https://github.com/hugsy/gef/archive/refs/tags/2026.01.tar.gz"
GEF_SHA256 = "04cdfe961f1e9151933d32cf6b548d9e6a76a1aef8b27c020c575b8d4264ed20"
WRAPPERS = {
    "valgrind": "export VALGRIND_LIB=/tools/debs/usr/libexec/valgrind\n"
                "exec /tools/debs/usr/bin/valgrind --extra-debuginfo-path=/tools/debs/usr/lib/debug \"$@\"\n",
    "gef": "exec gdb -q -iex 'source /tools/gef.py' -iex 'gef config gef.disable_color True' \"$@\"\n"}


def tools(dest: Path) -> dict:
    """Everything is made next to `dest` and moved there at the end, so a lab never sees half of it."""
    if dest.exists():
        raise Refused(f"{dest} exists already; remove it first to fetch the tools again")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".lab_tools-") as t:
        new = Path(t) / "new"
        got = [x for name in ("valgrind", "libc6-dbg") for x in package(name, "amd64", new)["attached"]]
        url(GEF, new)
        with tarfile.open(new / "files" / GEF.rsplit("/", 1)[-1]) as tar:
            member = next(m for m in tar if m.isfile() and m.name.count("/") == 1 and m.name.endswith("/gef.py"))
            code = tar.extractfile(member).read()  # type: ignore[union-attr]
        if hashlib.sha256(code).hexdigest() != GEF_SHA256:
            raise Refused("gef.py is not the expected version")
        (new / "gef.py").write_bytes(code)
        shutil.rmtree(new / "files")
        (new / "bin").mkdir()
        for name, text in WRAPPERS.items():
            (new / "bin" / name).write_text("#!/bin/bash\n" + text)
            (new / "bin" / name).chmod(0o755)
        new.rename(dest)
    return {"attached": [*got, "gef 2026.01"]}


def main(a: list[str]) -> int:
    try:
        if len(a) == 4 and a[0] == "package":
            res = package(a[1], a[2], Path(a[3]))
        elif len(a) == 3 and a[0] == "pypi":
            res = pypi(a[1], Path(a[2]))
        elif len(a) == 3 and a[0] == "url":
            res = url(a[1], Path(a[2]))
        elif len(a) == 2 and a[0] == "tools":
            res = tools(Path(a[1]).resolve())
        else:
            raise Refused("usage: package <name> <arch> <dest> | pypi <name> <dest> | url <address> <dest> | tools <dest>")
        print(json.dumps({"ok": True, **res}))
        return 0
    except (Refused, OSError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"ok": False, "error": str(exc)[:600]}))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
