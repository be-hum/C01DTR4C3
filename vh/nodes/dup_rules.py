"""dup_checker's answer must match the searches that really ran (SPEC 13.4). The log is written by the hook, not the LLM."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

# What a search may say (SPEC 13.4). `names`: which product, and general words for kinds of bugs, but nothing found in the
# binary (function names, strings, offsets, the input that triggers it). `off`: no web at all. `open`: free wording, for
# published software only.
SEARCH_MODES = ("names", "off", "open")
WORDS = frozenset("""
a an and by for from in is of on or s the to via with without before after through up not
advisory advisories affected bug bugs bulletin changelog cve cves cwe database disclosure errata exploit exploits fix fixed
ghsa github issue issues known list mitre nvd oss patch patched poc proof concept public release notes report reported
research search sec security seclists update version versions vendor vulnerabilities vulnerability vulnerable vuln writeup
write analysis details
arbitrary attacker authenticated unauthenticated auth authentication bypass local remote remotely network
buffer overflow overflows overrun underflow heap stack based memory corruption bounds out oob read write use free uaf double
integer signedness sign wraparound truncation length size format string null pointer dereference uninitialized type confusion
command commands injection os shell code execution rce dos denial service crash path directory traversal symlink race
condition information leak disclosure privilege escalation input validation improper unchecked missing check hardcoded
credentials cgi parser parsing request packet message header
binary client daemon device firmware library linux embedded program router server software source tool unix web
""".split())
_ID = re.compile(r"\b(?:cve-(?:19|20)\d\d(?:-\d{4,7})?|cwe-\d{1,4}|ghsa(?:-[23456789cfghjmpqrvwx]{4}){3}|(?:19|20)\d\d)\b")
CVE_RECORD = "https://cveawg.mitre.org/api/cve/"  # official, and plain JSON: NVD's pages come back without their text
_CVE_PAGE = re.compile(re.escape(CVE_RECORD) + r"CVE-\d{4}-\d{4,7}")


def search_task(mode: str, target: dict[str, Any], programs: list[str]) -> dict[str, Any]:
    """in.json `task.search`: made by code, read by the hook."""
    if mode not in SEARCH_MODES:
        raise ValueError(f"dup.search must be one of {', '.join(SEARCH_MODES)}, not {mode!r}")
    return {"mode": mode, "names": [str(x) for x in (*target.values(), *programs) if x]}


def query_refusal(query: Any, names: list[str]) -> str | None:
    """Why this query may not leave in `names` mode (None: it may)."""
    q = str(query or "").lower()
    if not q.isascii():
        return "a search may only contain plain ASCII words"
    own = {w for n in names for w in re.findall(r"[a-z0-9]+", n.lower())}
    bad = [w for w in re.findall(r"[a-z0-9]+", _ID.sub(" ", q))
           if w not in WORDS and w not in own
           and not (len(w) >= 4 and w.isalpha() and any(o.startswith(w) for o in own))]
    if not bad:
        return None
    return (f"not allowed in a search: {', '.join(dict.fromkeys(bad))}. This finding may be undisclosed: use only "
            f"{', '.join(names) or 'no product name (none is known)'}, CVE/CWE ids and general words for kinds of bugs. "
            "Compare the details with the pages you open, not in the query")


def fetch_refusal(url: str, log_file: Path) -> str | None:
    """In `names` mode a URL must come from an earlier result: one written by the model could carry anything."""
    if _CVE_PAGE.fullmatch(url) or any(url in r["urls"] for r in _log(log_file)):
        return None
    return f"only a URL that an earlier search returned (copied unchanged) or {CVE_RECORD}CVE-... may be fetched"


def _log(log_file: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in log_file.read_text(encoding="utf-8").splitlines()] if log_file.is_file() else []


def _q(s: Any) -> str:
    return " ".join(str(s or "").lower().split())


def _u(s: str) -> str:
    return s.split("#", 1)[0].rstrip("/")


def errors(body: dict[str, Any], log_file: Path) -> list[str]:
    log = _log(log_file)
    searched = {_q(r["query"]): r for r in log if r["tool"] == "WebSearch"}
    seen = {_u(u) for r in log if r["live"] for u in r["urls"]}
    errs = [f"queries: '{q}' was never searched; list only searches you ran, word for word"
            for q in body["queries"] if _q(q) not in searched]
    live = {_q(q) for q in body["queries"] if searched.get(_q(q), {}).get("live")}
    if body["status"] == "not_found" and not live:  # how much to search is the agent's call; "nothing is public" from memory is not
        errs.append("status: not_found needs a search that returned real results; without one the answer is unverifiable")
    errs += [f"evidence: {e['url']} was not returned by any search or fetch" for e in body["evidence"]
             if _u(e["url"]) not in seen]
    same = [e["url"] for e in body["evidence"] if e["same_defect"]]
    if body["status"] == "duplicate" and not same:
        errs.append("evidence: duplicate needs at least one page with same_defect true")
    if body["status"] != "duplicate" and same:
        errs.append(f"evidence: same_defect is true for {', '.join(same)}, so status must be duplicate")
    return errs
