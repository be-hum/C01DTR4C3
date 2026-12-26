"""Published vulnerabilities of one product from osv.dev, for dup_checker (SPEC 13.4). Outside vh/, which talks to no outside
host. What leaves: product name, version, and the product's public repository address if the program names it.

    python infra/osv_lookup.py <name> <version or ''> [repository url ...]      prints one JSON line
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor

API, PAGE = "https://api.osv.dev/v1/query", "https://osv.dev/vulnerability/"
MAX_KNOWN, MAX_TEXT, MAX_REFS = 60, 600, 5
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


def queries(name: str, version: str, repos: list[str]) -> list[dict]:
    """The upstream repository when it is known, and the distribution's list, which knows the project by name."""
    v = {"version": version} if version else {}
    return [{"package": {"ecosystem": "GIT", "name": r}, **v} for r in repos] + [
        {"package": {"ecosystem": "Debian", "name": name.lower()}, **v}]


def ask(query: dict) -> list[dict]:
    req = urllib.request.Request(API, json.dumps(query).encode(), {"Content-Type": "application/json", "User-Agent": "osv-lookup"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r).get("vulns") or []


def merge(vulns: list[dict]) -> list[dict]:
    """One entry per CVE, newest first."""
    out: dict[str, dict] = {}
    for v in vulns:
        ids = [v["id"], *(v.get("aliases") or []), *(v.get("upstream") or [])]
        cve = next((m.group() for i in ids if (m := CVE.search(i))), v["id"])
        if cve in out or v.get("withdrawn"):
            continue
        text = " ".join(f"{v.get('summary') or ''} {v.get('details') or ''}".split())
        refs = [r["url"] for r in v.get("references") or [] if str(r.get("url")).startswith("https://")]
        out[cve] = {"id": cve, "url": PAGE + v["id"], "text": text[:MAX_TEXT], "refs": list(dict.fromkeys(refs))[:MAX_REFS]}
    return sorted(out.values(), key=lambda x: [int(n) for n in re.findall(r"\d+", x["id"])[:2]], reverse=True)


def main(a: list[str]) -> int:
    try:
        with ThreadPoolExecutor(4) as pool:
            found = merge([v for part in pool.map(ask, queries(a[0], a[1], a[2:])) for v in part])
    except (OSError, ValueError, KeyError, IndexError) as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}))
        return 1
    print(json.dumps({"ok": True, "known": found[:MAX_KNOWN], "left_out": max(0, len(found) - MAX_KNOWN)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
