"""Viewpoints besides "does input reach a dangerous call" (SPEC 9.3.1).

A viewpoint is three things, all in this file or named here:
- how it finds its places in the program (`find_*`): one entry per place, shaped like a sink, plus `view` and `spots`
- how many places it gets in the queue (`enumerate.views`), on top of `max_paths`, so it never pushes a call out
- the question reason works from (`QUESTION`), because the one about a dangerous call does not fit

Paths from input, ranking and all later nodes are the same for every viewpoint.

`write`: memory is written further than its size. Places are functions with a loop that writes at a moving address
(ghidra/loop_writes.py), unless every such loop counts between constants, and reads into memory outside the stack
whose length is not constant (stack buffers are sinks already, read_bounds.py). Names of functions play no part in it
except for the reads.

`names`: a name that stands for something else than the program believes. Places are functions that hand names of files to the
system more than once, or check one and use one.
`rights`: who may do what. Places are functions that change or check users, rights, passwords or certificates.
`queries`: input becomes part of a query or pattern that another program or library interprets.
These three are found by the names of library functions (`CALLS`) and break no memory.

`shapes`: a call handles its data the way calls behind published vulnerabilities did (ghidra/behaviours.py): the name says
what is done, the data flow says whether it is a place. A call that already has a path of its own is not examined again.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any

from vh.ghidra import behaviours

Op = Callable[..., Any]
BATCH = 50  # functions per request to the service: it answers nobody else meanwhile
MAX_SPOTS = 12  # listed per function

QUESTION = {
    "write": "Can input make this function write outside the memory it writes to? `spots` lists writes that a loop "
             "repeats while the address moves, or a read whose length is computed. For each: where was the memory "
             "allocated and what decided its size; what stops the writing (`limit`: `none` = code found no comparison "
             "with the position, so only the data ends it; `value` = compared with a computed value); do size and "
             "stop come from the same number, and do they agree when a byte needs more than one place in the output, "
             "at the terminating zero, when the number is negative or wraps, and on a second round? Size and stop are "
             "often set by different functions: read the callers as well. A loop that input cannot lengthen, or whose "
             "stop holds for every input, is no defect.",
    "names": "Can someone make a name on this function's way mean another file than the program believes? `spots` lists the calls that "
             "take names. Who can change what lies there: the input itself (an archive, a request), or another user of the machine? "
             "For each name: may a part of it be a link; does the check speak about the same file as the use, also when something "
             "is exchanged in between; is what was decided earlier (owner, rights, type, size) applied to what is there now; what is "
             "left behind when a call fails? Where only the caller "
             "chooses the name, ask who runs this for whom, and with whose rights.",
    "rights": "Does this function give, keep or check rights wrongly? `spots` lists the calls. For each: who asks and how does the "
              "program know that; does the check happen on every way to what it protects, before it, and about the same thing; is "
              "a failure noticed and what happens then; are rights given up completely and in the right order; does something get "
              "more rights than its source had, or get them too early? What could someone do "
              "with a right that is wrong here?",
    "queries": "Can input change the meaning of what is built here, not only its data? `spots` lists the calls that hand a query, "
               "pattern or command line to something that interprets it. Follow how the text is put together: which characters are "
               "special there, where are they escaped, and by the same rules?",
    "shapes": "A call here handles its data the way calls behind published vulnerabilities did. Is it the same here? `spots` lists "
              "the calls with their shape. `other_length`: the length of the copy and the size of its destination come from "
              "different numbers: what decides each, and can input make the length the larger one, or negative? `checked` only "
              "says that something compares the length before; such a comparison is often the wrong one. `size_math`: the size of "
              "an allocation is a product or a sum: can it wrap, or be smaller than what is written later? `send_length`: the "
              "number of bytes that leave does not come from what filled the buffer: can it be more, so that other data "
              "leaves? `free_kept`: the freed pointer stays where it is kept: which later call, request or error path uses or "
              "frees it again? `built_format`: a text made at run time is used as a format: can input put a % into it?",
}
# library functions (without a leading `__` and a trailing `64` or `_2`) by what they mean for a viewpoint
CHECKS = frozenset(("access", "faccessat", "euidaccess", "eaccess", "stat", "lstat", "fstatat", "newfstatat", "xstat", "lxstat", "fxstatat",
                    "statx", "readlink", "readlinkat", "realpath", "canonicalize_file_name"))
USES = frozenset(("open", "openat", "creat", "fopen", "freopen", "opendir", "unlink", "unlinkat", "remove", "rmdir", "rename", "renameat",
                  "renameat2", "link", "linkat", "symlink", "symlinkat", "mkdir", "mkdirat", "mknod", "mknodat", "xmknod", "mkfifo",
                  "chmod", "fchmodat", "chown", "lchown", "fchownat", "truncate", "utime", "utimes", "utimensat", "setxattr", "lsetxattr",
                  "chdir", "chroot", "mount", "execve", "execv", "execvp", "mktemp", "tmpnam", "tempnam"))
CALLS = {
    "rights": frozenset(("setuid", "seteuid", "setreuid", "setresuid", "setgid", "setegid", "setregid", "setresgid", "setgroups", "initgroups",
                         "setfsuid", "setfsgid", "capset", "cap_set_proc", "chmod", "fchmod", "fchmodat", "chown", "fchown", "lchown",
                         "fchownat", "acl_set_file", "acl_set_fd", "chroot", "crypt", "crypt_r", "pam_authenticate", "pam_acct_mgmt",
                         "pam_setcred", "getspnam", "getpeereid", "SSL_CTX_set_verify", "SSL_set_verify",
                         "SSL_get_verify_result", "X509_verify_cert", "X509_check_host", "gnutls_certificate_verify_peers2",
                         "gnutls_certificate_verify_peers3", "HMAC_Final", "EVP_DigestVerifyFinal", "RSA_verify", "gss_accept_sec_context")),
    "queries": frozenset(("sqlite3_exec", "sqlite3_prepare", "sqlite3_prepare_v2", "sqlite3_prepare_v3", "mysql_query", "mysql_real_query",
                          "mysql_stmt_prepare", "PQexec", "PQsendQuery", "PQprepare", "SQLExecDirect", "SQLPrepare", "ldap_search_ext",
                          "ldap_search_ext_s", "ldap_search_s", "xmlXPathEval", "xmlXPathEvalExpression", "wordexp", "lua_load",
                          "luaL_loadstring", "luaL_loadbufferx", "PyRun_SimpleString", "PyRun_String")),
}
CWE = {"names": ["CWE-59", "CWE-367"], "rights": ["CWE-284", "CWE-273"], "queries": ["CWE-74", "CWE-89"]}
# how suspicious a place is: input chooses the bytes and nothing compares the position; the rest is `value`
# shape -> (how suspicious, weakness)
SHAPES: dict[str, tuple[float, list[str]]] = {
    "built_format": (0.9, ["CWE-134"]), "other_length": (0.8, ["CWE-130", "CWE-787"]), "send_length": (0.8, ["CWE-126", "CWE-200"]),
    "size_math": (0.7, ["CWE-190", "CWE-131"]), "free_kept": (0.5, ["CWE-415", "CWE-416"])}
RISK = {("none", "data"): 0.9, ("none", "const"): 0.6, ("value", "data"): 0.6, ("value", "const"): 0.5}


def find_writes(program: dict[str, Any], marks: dict[str, Any], op: Op) -> list[dict[str, Any]]:
    """One entry per function: whoever examines one of its writes reads the others as well."""
    spots: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ids = [f["id"] for f in program["functions"] if not f["is_thunk"]]
    for i in range(0, len(ids), BATCH):
        for fn, writes in op("loop_writes", fns=ids[i:i + BATCH]).items():
            spots[fn] += [{**w, "kind": "loop_write"} for w in writes if w["limit"] != "const"]
    for r in marks.get("open_reads", []):
        spots[r["fn"]].append({"at": r["site"], "kind": r["rule"], "limit": "value", "value": "data"})
    out = []
    for fn, found in sorted(spots.items()):
        found.sort(key=lambda w: (-RISK[w["limit"], w["value"]], w["at"]))
        if found:
            first = found[0]
            out.append({"fn": fn, "site": first["at"], "rule": first["kind"], "callee": None, "via": "view",
                        "cwe": ["CWE-787"], "risk": RISK[first["limit"], first["value"]], "spots": found[:MAX_SPOTS]})
    return out


def _plain(name: str | None) -> str:
    """`__open64_2`, `open64` and `open` are the same call. `setresuid` and `renameat2` keep their digits."""
    n = (name or "").lstrip("_").removesuffix("_chk")
    n = n.removesuffix("_2") if (name or "").startswith("__") else n
    return n.removesuffix("64")


def _calls(program: dict[str, Any], wanted: frozenset[str]) -> dict[str, dict[str, str]]:
    """function -> {call site: library function}"""
    thunks = {f["id"] for f in program["functions"] if f["is_thunk"]}
    out: dict[str, dict[str, str]] = defaultdict(dict)
    for e in program["callgraph"]:
        if e["kind"] != "indirect" and e["caller"] not in thunks and (n := _plain(e.get("callee_name"))) in wanted:
            out[e["caller"]][e["site"]] = n
    return out


def _place(view: str, fn: str, calls: dict[str, str], first: str, risk: float) -> dict[str, Any]:
    order = sorted(calls, key=lambda s: (s != first, s))
    return {"fn": fn, "site": first, "rule": calls[first], "callee": calls[first], "via": "view", "cwe": CWE[view], "risk": risk,
            "spots": [{"at": s, "kind": calls[s]} for s in order[:MAX_SPOTS]]}


def find_names(program: dict[str, Any], marks: dict[str, Any], op: Op) -> list[dict[str, Any]]:
    out = []
    for fn, calls in sorted(_calls(program, CHECKS | USES).items()):
        uses = sorted(s for s, n in calls.items() if n in USES)
        if uses and len(calls) > 1:  # one use alone is a sink already
            out.append(_place("names", fn, calls, uses[0], 0.7 if len(uses) < len(calls) else 0.5))
    return out


def find_calls(view: str) -> Callable[..., list[dict[str, Any]]]:
    def find_them(program: dict[str, Any], marks: dict[str, Any], op: Op) -> list[dict[str, Any]]:
        return [_place(view, fn, calls, min(calls), 0.7) for fn, calls in sorted(_calls(program, CALLS[view]).items())]
    return find_them


def _formats(program: dict[str, Any], op: Op) -> dict[str, list[str]]:
    """Calls that pass a built text as format: to printf and the like, and to functions that hand the format on to them."""
    calls: dict[str, dict[str, int]] = defaultdict(dict)
    for e in program["callgraph"]:
        if e["kind"] in ("external", "cross_binary") and (n := _plain(e.get("callee_name"))) in behaviours.FORMAT:
            calls[e["caller"]][e["site"]] = behaviours.format_at(e["callee_name"], n)
    out: dict[str, list[str]] = defaultdict(list)
    done: set[str] = set()
    for _ in range(3):  # printf, what wraps it, what wraps that
        passes: dict[str, int] = {}
        fns = sorted(calls)
        for i in range(0, len(fns), BATCH):
            for fn, got in op("formats", calls={f: calls[f] for f in fns[i:i + BATCH]}).items():
                out[fn] += got["built"]
                if got["passes"] is not None and fn not in done:
                    passes[fn] = got["passes"]
        done |= set(passes)
        calls = defaultdict(dict)
        for e in program["callgraph"]:
            if e["kind"] in ("direct", "cross_binary") and e["callee"] in passes:
                calls[e["caller"]][e["site"]] = passes[e["callee"]]
    return {fn: sites for fn, sites in out.items() if sites}


def lead_shape(fn: str, spots: list[dict[str, Any]]) -> dict[str, Any]:
    """One entry per function, led by its most suspicious call."""
    spots = sorted(spots, key=lambda w: (-SHAPES[w["kind"]][0], w.get("checked", False), w["at"]))
    risk, cwe = SHAPES[spots[0]["kind"]]
    return {"fn": fn, "site": spots[0]["at"], "rule": spots[0]["kind"], "callee": None, "via": "view", "cwe": cwe, "risk": risk,
            "spots": spots[:MAX_SPOTS]}


def find_shapes(program: dict[str, Any], marks: dict[str, Any], op: Op) -> list[dict[str, Any]]:
    spots: dict[str, list[dict[str, Any]]] = defaultdict(list)
    calls = _calls(program, behaviours.NAMES)
    fns = sorted(calls)
    for i in range(0, len(fns), BATCH):
        for fn, found in op("behaviours", calls={f: calls[f] for f in fns[i:i + BATCH]}).items():
            spots[fn] += found
    for fn, sites in _formats(program, op).items():
        spots[fn] += [{"at": s, "kind": "built_format"} for s in sites]
    return [lead_shape(fn, found) for fn, found in sorted(spots.items())]


FIND = {"shapes": find_shapes, "write": find_writes, "names": find_names, "rights": find_calls("rights"), "queries": find_calls("queries")}


def find(cfg: dict[str, Any], program: dict[str, Any], marks: dict[str, Any], op: Op) -> list[dict[str, Any]]:
    """The places of every viewpoint that is on."""
    on = [name for name, places in (cfg["enumerate"].get("views") or {}).items() if int(places) > 0]
    return [{**s, "view": name} for name in on for s in FIND[name](program, marks, op)]
