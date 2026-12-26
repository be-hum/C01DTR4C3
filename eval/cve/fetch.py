"""Download the Ubuntu packages of the CVE benchmark and take the programs out of them (eval/cve/README.md).

    python eval/cve/fetch.py [name ...]      e.g. pppd-old pppd-new; without a name: all of packages.json

Each package is checked against its pinned sha256. Programs land in eval/cve/bin/<name>/, which git ignores.
Needs dpkg-deb. Nothing is installed or run.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def fetch(entry: dict) -> None:
    out = HERE / "bin" / entry["name"]
    want = [out / name for p in entry["packages"] for name in p["take"].values()]
    if all(f.is_file() for f in want):
        print(f"{entry['name']}: already there")
        return
    with tempfile.TemporaryDirectory() as tmp:
        for i, p in enumerate(entry["packages"]):
            url = urllib.parse.quote(p["url"], safe=":/+~")
            data = urllib.request.urlopen(url, timeout=120).read()
            got = hashlib.sha256(data).hexdigest()
            if got != p["sha256"]:
                raise SystemExit(f"{p['url']}: sha256 is {got}, expected {p['sha256']}")
            deb, tree = Path(tmp) / f"{i}.deb", Path(tmp) / str(i)
            deb.write_bytes(data)
            subprocess.run(["dpkg-deb", "-x", str(deb), str(tree)], check=True)
            out.mkdir(parents=True, exist_ok=True)
            for member, name in p["take"].items():
                shutil.copy(tree / member, out / name)
    print(f"{entry['name']}: {', '.join(str(f.relative_to(HERE)) for f in want)}")


if __name__ == "__main__":
    known = {e["name"]: e for e in json.loads((HERE / "packages.json").read_text())}
    names = sys.argv[1:] or list(known)
    if bad := [n for n in names if n not in known]:
        raise SystemExit(f"unknown: {', '.join(bad)}; known: {', '.join(known)}")
    for n in names:
        fetch(known[n])
