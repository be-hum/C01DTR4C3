"""run_script: reason's read-only escape hatch (SPEC 6.3, 8.6). Runs inside the Ghidra service worker thread.

The code comes from an LLM that reads attacker-controlled binaries, so it is treated as hostile:
1. AST gate before running: imports only from an allowlist, no attribute starting with "_", no reflective or
   mutating Java methods (getClass, forName, exec, save, set*...), no dangerous builtins by name.
2. Restricted builtins (no open/eval/exec/__import__ beyond the allowlisted importer). Python modules are handed out
   as copies holding only their public functions: the real module leads to codecs.open, sys.modules and os.environ.
3. An audit hook blocks file access (reads only for Python's own library), sockets, subprocesses and other imports while a script runs.
4. The usual rolled-back transaction with a mutation check before rollback (ops.run_op semantics).
5. A line-level deadline; a script stuck inside Java past 2x the limit makes the service exit (vh restarts it).
In-process isolation of Python + JPype cannot be complete; residual risk is documented in docs/SPEC.md 8.6.
Results are for exploration only and never feed check (SPEC 6.3).
"""
from __future__ import annotations

import ast
import builtins
import hashlib
import importlib
import json
import os
import sys
import sysconfig
import threading
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

PY_MODULES = ("re", "math", "json", "collections", "itertools", "functools", "string", "struct", "binascii")
ALLOWED_IMPORT_PREFIXES = (*PY_MODULES, "ghidra.program.model", "ghidra.app.decompiler")
DENY_NAMES = {"open", "exec", "eval", "compile", "__import__", "globals", "locals", "vars", "getattr", "setattr",
              "delattr", "input", "breakpoint", "memoryview", "help", "exit", "quit", "type", "object", "super",
              "classmethod", "staticmethod", "property", "jpype", "java", "javax", "sys", "os"}
DENY_ATTRS = {"getClass", "forName", "getClassLoader", "loadClass", "getRuntime", "exec", "save", "saveAs",
              "saveToPackedFile", "getDomainFile", "getProject", "getProjectData", "getConsumerList",
              "startTransaction", "endTransaction", "openTransaction", "release", "setImmutable", "getFile",
              "getExecutablePath", "getExecutableSHA256", "invoke", "newInstance", "getMethod", "getDeclaredMethod",
              "getField", "getDeclaredField", "setAccessible", "class_",
              # str.format and string.Formatter follow attribute paths written inside a string, unseen by this gate
              "format", "format_map", "vformat", "get_field", "Formatter"}
ALLOW_ATTRS = {"add", "remove", "clear", "setdefault", "move_to_end"}  # Python containers and address sets
DENY_ATTR_PREFIXES = ("set", "create", "remove", "delete", "clear", "add", "move", "apply", "commit", "write", "put")
SAFE_BUILTINS = ("len", "range", "min", "max", "sorted", "enumerate", "zip", "list", "dict", "set", "tuple", "str",
                 "int", "hex", "bool", "abs", "any", "all", "isinstance", "repr", "round", "sum", "map", "filter",
                 "reversed", "float", "bytes", "bytearray", "chr", "ord", "divmod", "frozenset", "iter", "next",
                 "format", "hash", "slice", "Exception", "ValueError", "KeyError", "IndexError", "TypeError",
                 "StopIteration", "True", "False", "None")

_active = threading.local()
_hook_installed = False


class ScriptRejected(Exception):
    pass


def check_source(code: str) -> None:
    """Static gate. Raises ScriptRejected with the first reason found."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        raise ScriptRejected(f"syntax error: {exc}") from exc
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            for m in mods:
                if not any(m == p or m.startswith(p + ".") for p in ALLOWED_IMPORT_PREFIXES):
                    raise ScriptRejected(f"import of {m!r} is not allowed")
            for al in node.names if isinstance(node, ast.ImportFrom) else ():
                if al.name.startswith("_") or al.name in DENY_ATTRS or al.name in DENY_NAMES:
                    raise ScriptRejected(f"import of {al.name!r} is not allowed")
        elif isinstance(node, ast.Attribute):
            a = node.attr
            if a.startswith("_") or a in DENY_ATTRS or (a.startswith(DENY_ATTR_PREFIXES)
                                                         and a not in ALLOW_ATTRS and not a.startswith(("addr", "settings"))):
                hint = "; use an f-string" if a == "format" else ""
                raise ScriptRejected(f"attribute {a!r} is not allowed (read-only script){hint}")
        elif isinstance(node, ast.Name) and node.id in DENY_NAMES:
            raise ScriptRejected(f"name {node.id!r} is not allowed")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            raise ScriptRejected("global/nonlocal are not allowed")


LIBRARY = tuple({str(Path(p).resolve()) for p in (sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib"),
                                                  sysconfig.get_path("purelib"))})


def _library_path(p: Any) -> bool:
    """Lazy imports inside Python and JPype read their own files; nothing else has a reason to."""
    try:
        real = os.path.realpath(os.fsdecode(p))
    except (TypeError, ValueError):
        return False  # a descriptor number, or None for the current directory
    return any(real == d or real.startswith(d + os.sep) for d in LIBRARY)


def _audit(event: str, args: tuple) -> None:
    if not getattr(_active, "on", False):
        return
    if event == "open":
        mode = args[1] if len(args) > 1 else "r"
        flags = args[2] if len(args) > 2 else 0
        if (isinstance(mode, str) and any(c in mode for c in "wax+")) or (isinstance(flags, int) and flags & 0o3):
            raise RuntimeError("run_script: file writes are blocked")
        if not _library_path(args[0]):
            raise RuntimeError("run_script: file reads are blocked")
        return
    if event in ("os.listdir", "os.scandir", "glob.glob", "os.chdir", "os.putenv"):
        if event not in ("os.listdir", "os.scandir") or not _library_path(args[0]):
            raise RuntimeError(f"run_script: {event} is blocked")
        return
    if event == "import":
        mod = str(args[0])
        if not any(mod == p or mod.startswith(p + ".") for p in ALLOWED_IMPORT_PREFIXES):
            raise RuntimeError(f"run_script: import {mod} is blocked")
        return
    if event.startswith(("socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
                         "os.remove", "os.unlink", "os.rename", "os.rmdir", "os.mkdir", "os.chmod", "os.kill",
                         "shutil.", "ctypes.", "urllib.", "http.", "ftplib.", "smtplib.", "webbrowser.")):
        raise RuntimeError(f"run_script: {event} is blocked")


def install_audit_hook() -> None:
    global _hook_installed
    if not _hook_installed:
        sys.addaudithook(_audit)
        _hook_installed = True


def _safe_import(name: str, globals_: Any = None, locals_: Any = None, fromlist: Any = (), level: int = 0) -> Any:
    if level or not any(name == p or name.startswith(p + ".") for p in ALLOWED_IMPORT_PREFIXES):
        raise ImportError(f"import of {name!r} is not allowed")
    if name.split(".")[0] not in PY_MODULES:
        return builtins.__import__(name, globals_, locals_, fromlist, level)
    if name not in PY_CACHE:
        raise ImportError(f"import of {name!r} is not allowed")
    return _public(PY_CACHE[name if fromlist else name.split(".")[0]])


def _public(mod: Any) -> SimpleNamespace:
    """A copy of a module without the modules it imported and without private names."""
    names = getattr(mod, "__all__", None) or dir(mod)
    keep = {n: getattr(mod, n) for n in names if not n.startswith("_") and n not in DENY_ATTRS and n not in DENY_NAMES}
    ns = SimpleNamespace(**{n: v for n, v in keep.items() if not isinstance(v, ModuleType)})
    if mod is PY_CACHE["collections"]:
        ns.abc = _public(PY_CACHE["collections.abc"])
    return ns


# loaded up front, so a running script never triggers the import machinery for them
PY_CACHE = {n: importlib.import_module(n) for n in (*PY_MODULES, "collections.abc")}
importlib.import_module("heapq")  # Counter.most_common imports it on first use


def run(P: Any, code: str, purpose: str, timeout_s: float, max_out: int) -> dict[str, Any]:
    """Execute inside a rolled-back transaction. Returns {ok, output, truncated, error?, elapsed_s}."""
    check_source(code)
    install_audit_hook()
    out: list[str] = []
    size = [0]

    def emit(*a: Any, **_: Any) -> None:
        s = " ".join(str(x) for x in a)
        if size[0] < max_out:
            out.append(s[: max_out - size[0]])
        size[0] += len(s) + 1

    def decompile(fn: str) -> str:
        from vh.ghidra import ops
        return ops.op_decompile(P, fn)["c"]

    g = {**{n: _public(PY_CACHE[n]) for n in PY_MODULES}, "__builtins__": {**{k: getattr(builtins, k) for k in SAFE_BUILTINS if hasattr(builtins, k)},
                          "print": emit, "__import__": _safe_import},
         "programs": dict(P.progs), "out": emit, "decompile": decompile}
    deadline = time.monotonic() + timeout_s

    def tracer(frame: Any, event: str, arg: Any) -> Any:
        if time.monotonic() > deadline:
            raise TimeoutError(f"run_script exceeded {timeout_s}s")
        return tracer

    txs = {pid: prog.startTransaction("vh-run_script") for pid, prog in P.progs.items()}
    t0 = time.monotonic()
    res: dict[str, Any]
    try:
        _active.on = True
        sys.settrace(tracer)
        try:
            exec(compile(code, "<run_script>", "exec"), g)  # noqa: S102 - gated above
        finally:
            sys.settrace(None)
            _active.on = False
        res = {"ok": True}
    except Exception as exc:  # noqa: BLE001 - reported to the caller
        res = {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:500]}"}
    finally:
        changed = [pid for pid, prog in P.progs.items() if prog.isChanged()]
        for pid, prog in P.progs.items():
            prog.endTransaction(txs[pid], False)
    if changed:
        res = {"ok": False, "error": f"mutation_detected in {changed}; output discarded"}
        out = []
    res.update(output="\n".join(out), truncated=size[0] > max_out, elapsed_s=round(time.monotonic() - t0, 3))
    return res


def log(root: Path, code: str, purpose: str, result: dict[str, Any]) -> Path:
    """kb/scripts_log/<yyyymmdd>/<sha8(code)>-<seq>.json, written by the service (vh), never by the LLM."""
    from vh.graph.state import Layout, active_run, load

    layout = Layout(root)
    run_id, path_id = active_run(layout), None
    if run_id and layout.state_file(run_id).is_file():
        path_id = (load(layout, run_id).get("current") or {}).get("path_id")
    d = root / "kb" / "scripts_log" / time.strftime("%Y%m%d", time.gmtime())
    d.mkdir(parents=True, exist_ok=True)
    sha = hashlib.sha256(code.encode()).hexdigest()[:8]
    n = len(list(d.glob(f"{sha}-*.json"))) + 1
    p = d / f"{sha}-{n}.json"
    p.write_text(json.dumps({"run_id": run_id, "path_id": path_id, "purpose": purpose, "code": code,
                             "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **result},
                            ensure_ascii=False, indent=2) + "\n")
    return p
