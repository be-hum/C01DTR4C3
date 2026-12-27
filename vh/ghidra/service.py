"""Resident Ghidra service (SPEC 8.1-8.5). One process, one JVM, one project, two entrances:

- RPC on a Unix socket for code nodes: ping, ingest (the only writer), op, shutdown
- MCP (streamable HTTP, 127.0.0.1) for LLM nodes: read-only tools only, bearer token must match exactly

All Ghidra calls run on a single worker thread (serialized, deterministic). Started by vh.ghidra.manage.start().
"""
from __future__ import annotations

# vh imports come BEFORE pyghidra.start(): it drops the cwd repo root from sys.path (docs/spike-m1.md §6b).
import argparse
import concurrent.futures as cf
import hmac
import json
import os
import queue
import socketserver
import sys
import threading
import time
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vh import config
from vh.ghidra import lookups, ops, recover
from vh.ghidra import run_script as _rs  # noqa: F401 - imported before pyghidra.start
from vh.jsonio import read_json, sha256_file, write_json

PROJECT_NAME = "snitch"


class Worker:
    """Runs callables on one thread; everything that touches the JVM goes through here."""

    def __init__(self) -> None:
        self.q: queue.Queue = queue.Queue()
        self.t = threading.Thread(target=self._loop, name="ghidra-worker", daemon=True)
        self.t.start()

    def _loop(self) -> None:
        while True:
            fut, fn, args = self.q.get()
            if fut is None:
                return
            if not fut.set_running_or_notify_cancel():
                continue
            try:
                fut.set_result(fn(*args))
            except BaseException as exc:  # noqa: BLE001 - delivered to the caller
                fut.set_exception(exc)

    def run(self, fn: Callable, *args: Any, timeout: float | None = None) -> Any:
        fut: cf.Future = cf.Future()
        self.q.put((fut, fn, args))
        return fut.result(timeout=timeout)


class Service:
    def __init__(self, project_dir: Path, limits: dict[str, Any]):
        import pyghidra

        self.pyghidra = pyghidra
        self.project_dir = project_dir
        self.limits = limits
        self.project = pyghidra.open_project(str(project_dir), PROJECT_NAME, create=True)
        self.P: ops.Programs | None = None
        self._consumer = None
        self._open_read_only()

    # -- project ---------------------------------------------------------------------------------------------------
    def _files(self) -> list[Any]:
        return sorted(self.project.getProjectData().getRootFolder().getFiles(), key=lambda f: str(f.getName()))

    def _open_read_only(self) -> None:
        from ghidra.framework.model import DomainFile
        from java.lang import Object

        self._close_programs()
        self._consumer = Object()
        progs = {str(df.getName()): df.getReadOnlyDomainObject(self._consumer, DomainFile.DEFAULT_VERSION,
                                                               self.pyghidra.task_monitor())
                 for df in self._files()}
        self.P = ops.Programs(progs, self.limits) if progs else None

    def _close_programs(self) -> None:
        if self.P is not None:
            self.P.close()
            for prog in self.P.progs.values():
                prog.release(self._consumer)
        self.P = None

    def ping(self) -> dict[str, Any]:
        return {"project": str(self.project_dir), "programs": sorted(self.P.progs) if self.P else [],
                "pid": os.getpid()}

    def ingest(self, programs: list[dict[str, str]]) -> dict[str, Any]:
        """Import + analyze + save once (the only write path), then reopen everything read-only (SPEC 8.2)."""
        want = sorted((p["id"], sha256_file(Path(p["path"]))) for p in programs)
        ts_file = self.project_dir / "target_set.json"
        have = [tuple(x) for x in read_json(ts_file)] if ts_file.is_file() else None
        names = [str(f.getName()) for f in self._files()]
        if have is not None and have == want and sorted(names) == sorted(i for i, _ in want):
            return {"cache_hit": True, "programs": sorted(names), "analysis_s": {}, "recovered": self._recover()}
        if names:
            raise ops.OpError(f"project {self.project_dir} already holds {names} for a different target set")
        self._close_programs()
        pg = self.pyghidra
        timings: dict[str, float] = {}
        recovered: dict[str, int] = {}
        for p in sorted(programs, key=lambda x: x["id"]):
            loader = pg.program_loader().project(self.project).source(p["path"]).projectFolderPath("/").name(p["id"])
            with loader.load() as res:
                res.save(pg.task_monitor())
        for df in self._files():
            t0 = time.monotonic()
            with pg.program_context(self.project, df.getPathname()) as prog:
                pg.analyze(prog)
                recovered[str(df.getName())] = recover.recover(prog, pg.task_monitor())
                prog.save("vh ingest: auto-analysis", pg.task_monitor())
            timings[str(df.getName())] = round(time.monotonic() - t0, 2)
        write_json(self.project_dir / "recovered.json", {"version": recover.VERSION, "added": recovered})
        write_json(ts_file, [list(x) for x in want])
        self._open_read_only()
        return {"cache_hit": False, "programs": sorted(timings), "analysis_s": timings, "recovered": recovered}

    def _recover(self) -> dict[str, int]:
        """A project analyzed before recover.py (or by an older version of it) gets the missing functions once."""
        f = self.project_dir / "recovered.json"
        rec = read_json(f) if f.is_file() else {}
        if rec.get("version") == recover.VERSION:
            return rec["added"]
        self._close_programs()
        added = {}
        for df in self._files():
            with self.pyghidra.program_context(self.project, df.getPathname()) as prog:
                n = recover.recover(prog, self.pyghidra.task_monitor())
                if prog.isChanged():  # also when no function was added but one grew
                    prog.save("vh ingest: missing functions", self.pyghidra.task_monitor())
                added[str(df.getName())] = n
        write_json(f, {"version": recover.VERSION, "added": added})
        self._open_read_only()
        return added

    def op(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if self.P is None:
            return {"ok": False, "error": "no_programs", "detail": "nothing ingested in this project"}
        return ops.run_op(self.P, name, args)

    def close(self) -> None:
        self._close_programs()
        self.project.close()


# ---- RPC -------------------------------------------------------------------------------------------------------------
def make_rpc(sock: Path, worker: Worker, svc: Service, on_shutdown: Callable[[], None]):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            line = self.rfile.readline()
            try:
                req = json.loads(line)
                m, params = req.get("method"), req.get("params") or {}
                if m == "ping":
                    out = {"ok": True, "result": worker.run(svc.ping)}
                elif m == "ingest":
                    out = {"ok": True, "result": worker.run(svc.ingest, params["programs"])}
                elif m == "op":
                    r = worker.run(svc.op, params["name"], params.get("args") or {})
                    out = {"ok": True, "result": r["result"]} if r.get("ok") else r
                elif m == "shutdown":
                    out = {"ok": True, "result": "bye"}
                    threading.Thread(target=on_shutdown, daemon=True).start()
                else:
                    out = {"ok": False, "error": "unknown_method", "detail": str(m)}
            except ops.OpError as exc:
                out = {"ok": False, "error": "op_error", "detail": str(exc)}
            except Exception as exc:  # noqa: BLE001
                out = {"ok": False, "error": type(exc).__name__, "detail": str(exc)[:500]}
                traceback.print_exc()
            self.wfile.write((json.dumps(out) + "\n").encode())

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    sock.unlink(missing_ok=True)
    old = os.umask(0o177)
    try:
        srv = Server(str(sock), Handler)
    finally:
        os.umask(old)
    return srv


def log_query(root: Path, **rec: Any) -> None:
    """One line per question an agent asked, in its attempt's `ghidra_log.jsonl`: what was looked at stays visible later.
    Nothing reads it to decide, and a failure to write it never costs the agent its answer."""
    from vh.graph.state import Layout, active_run, load

    try:
        layout = Layout(root)
        rid = active_run(layout)
        p = (load(layout, rid).get("pending") or {}) if rid else {}
        if p.get("kind") == "agent":
            with open(layout.abs(p["dir"]) / "ghidra_log.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    except Exception as exc:  # noqa: BLE001
        print(f"ghidra_log: {type(exc).__name__}: {exc}", flush=True)


# ---- MCP -------------------------------------------------------------------------------------------------------------
def make_mcp_app(worker: Worker, svc: Service, token: str, max_chars: int, root: Path | None = None,
                 rs_limits: dict[str, Any] | None = None):
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("ghidra", stateless_http=True)
    room = max_chars - 600  # for the fields around a page

    def call(name: str, page: int | None = None, **args: Any) -> str:
        """`page`: the result is a list; answer with the whole entries from there on that fit."""
        t0 = time.monotonic()
        r = worker.run(svc.op, name, args)
        res = r.get("result") if r.get("ok") else {"error": r.get("error"), "detail": r.get("detail")}
        if r.get("ok") and page is not None:
            res = lookups.fit(res, max(0, page), room)
        text = json.dumps(res, ensure_ascii=False)
        cut = len(text) > max_chars
        if cut:
            text = text[:max_chars] + f'... [truncated at {max_chars} chars; narrow the query]'
        more = cut or isinstance(res, dict) and (res.get("next_offset") or res.get("next")) is not None
        if root is not None:
            log_query(root, tool=name, args={**args, **({"from_entry": page} if page else {})}, ok=bool(r.get("ok")), chars=len(text),
                      complete=not more, seconds=round(time.monotonic() - t0, 2), **({} if r.get("ok") else {"error": r.get("detail")}))
        return text

    @mcp.tool()
    def decompile(fn: str, offset: int = 0) -> str:
        """Decompiled C of the function containing `fn` (<program>!0x<hex>), with line numbers.
        Long output is paged: pass the returned next_offset to continue."""
        return call("decompile", fn=fn, offset=offset, max_json=room)

    @mcp.tool()
    def xrefs(addr: str, direction: str = "to", offset: int = 0) -> str:
        """References to (direction='to') or from ('from') an address or function.
        A long list is paged: pass the returned next_offset to continue."""
        return call("xrefs", page=offset, addr=addr, direction=direction)

    @mcp.tool()
    def func_info(fn: str) -> str:
        """Signature, parameters and stack locals (offset, size) of a function, as the decompiler sees them."""
        return call("func_info", fn=fn)

    @mcp.tool()
    def callsite_args(site: str) -> str:
        """Arguments at a call instruction and where each value comes from
        (const / param / global / call_ret / stack_local / load / expr)."""
        return call("callsite_args", site=site)

    @mcp.tool()
    def frame_layout(fn: str) -> str:
        """Stack buffers of a function with offsets, sizes and distance to the saved return address."""
        return call("frame_layout", fn=fn)

    @mcp.tool()
    def slice_back(site: str, arg_index: int) -> str:
        """Backward data flow of argument `arg_index` (0-based) at call `site`, crossing into callers."""
        return call("slice_back", site=site, arg_index=arg_index)

    @mcp.tool()
    def search_symbols(query: str, limit: int = 50, functions_only: bool = False) -> str:
        """Symbols whose name contains `query` (case-insensitive) or matches it as a regex."""
        return call("search_symbols", query=query, limit=limit, functions_only=functions_only)

    @mcp.tool()
    def search_strings(query: str, limit: int = 50) -> str:
        """Defined strings containing `query`, with the addresses that reference them."""
        return call("search_strings", query=query, limit=limit)

    @mcp.tool()
    def disassemble(addr: str, count: int = 60, before: int = 0) -> str:
        """Assembly from `addr` (<program>!0x<hex>; a function or any instruction in it): `count` instructions, and `before` ahead
        of it. Stays inside the function; pass the returned `next` as `addr` to continue."""
        return call("disassemble", addr=addr, count=count, before=before, max_chars=room)

    @mcp.tool()
    def calls(fn: str, direction: str = "callers", offset: int = 0) -> str:
        """Who calls `fn` (direction='callers') or what it calls ('callees'), one entry per call site, across the target's
        libraries. kind: direct, external, cross_binary, indirect (target unknown), or guessed (function pointer: the address is
        taken there or in a table used there, the call itself was not seen). Paged with next_offset."""
        return call("calls", page=offset, fn=fn, direction=direction)

    @mcp.tool()
    def field_uses(field_offset: str, access: str = "any", fn: str = "", offset: int = 0) -> str:
        """Every instruction in the program that uses memory at register + `field_offset` ("0x1d0"), to follow a value through
        a structure: who writes, reads or compares this field. access: any, read, write, address. `fn` limits it to one function.
        Other structures with a field at the same offset are listed too; the stack pointer is not. Paged with next_offset."""
        try:
            n = int(field_offset, 0)
        except ValueError:
            return json.dumps({"error": "field_offset must be a number such as 0x1d0"})
        return call("field_uses", page=offset, offset=n, access=access, fn=fn)

    rs_limits = rs_limits or {"timeout_s": 30, "max_out": 8000}

    @mcp.tool()
    def run_script(code: str, purpose: str) -> str:
        """Read-only Ghidra Python for what the other tools miss (reason only). Globals: `programs` (id -> Program),
        `decompile(fn_id)`, `out(...)`/`print(...)`. Imports: re, math, json, collections, itertools, functools,
        string, struct, binascii, ghidra.program.model.*, ghidra.app.decompiler.*. No writes, no files, no network,
        no reflection. Output is for exploration only; it never counts as evidence."""
        from vh.ghidra import run_script as rs

        if svc.P is None:
            return json.dumps({"ok": False, "error": "nothing ingested"})
        try:
            rs.check_source(code)
        except rs.ScriptRejected as exc:
            res = {"ok": False, "error": f"rejected: {exc}"}
        else:
            t = float(rs_limits["timeout_s"])
            try:
                res = worker.run(rs.run, svc.P, code, purpose, t, int(rs_limits["max_out"]), timeout=2 * t)
            except cf.TimeoutError:
                res = {"ok": False, "error": f"hard timeout {2 * t}s; service restarts"}
                if root is not None:
                    rs.log(root, code, purpose, res)
                print("run_script hard timeout: exiting so vh restarts a clean service", flush=True)
                os._exit(3)
        if root is not None:
            kept = rs.log(root, code, purpose, res)
            log_query(root, tool="run_script", args={"purpose": purpose}, ok=bool(res.get("ok")), script=str(kept.relative_to(root)),
                      complete=not res.get("truncated"), seconds=res.get("elapsed_s"))
        text = json.dumps(res, ensure_ascii=False)
        return text if len(text) <= max_chars else text[:max_chars] + "... [truncated]"

    app = mcp.streamable_http_app()
    expected = f"Bearer {token}".encode()

    async def guarded(scope, receive, send):
        if scope["type"] == "http":
            got = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(got, expected):  # also refuses the literal "${COLDTRACE_MCP_TOKEN}"
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await app(scope, receive, send)

    return guarded, sorted(t.name for t in mcp._tool_manager.list_tools())


# ---- main ------------------------------------------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--sock", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--install-dir", required=True)
    ap.add_argument("--root", required=True)
    a = ap.parse_args(argv)

    import pyghidra
    import uvicorn

    pyghidra.start(install_dir=Path(a.install_dir))
    if a.root not in sys.path:
        sys.path.insert(0, a.root)  # pyghidra.start() dropped it (docs/spike-m1.md §6b)

    cfg = config.load(Path(a.root))
    worker = Worker()
    svc = worker.run(Service, Path(a.project), cfg["ghidra"])
    token = Path(a.token_file).read_text().strip()
    app, tools = make_mcp_app(worker, svc, token, int(cfg["ghidra"]["mcp_max_chars"]), Path(a.root),
                              cfg["run_script"])
    assert set(tools) == set(ops.READ_ONLY_MCP_TOOLS) | {"run_script"}, tools  # never register a writer (SPEC 6.2)

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=a.port, log_level="warning"))

    def shutdown() -> None:
        server.should_exit = True

    rpc_srv = make_rpc(Path(a.sock), worker, svc, shutdown)
    threading.Thread(target=rpc_srv.serve_forever, name="rpc", daemon=True).start()
    print(f"ghidra service up: project={a.project} programs={svc.ping()['programs']} mcp=127.0.0.1:{a.port} "
          f"tools={tools}", flush=True)
    try:
        server.run()
    finally:
        rpc_srv.shutdown()
        rpc_srv.server_close()
        Path(a.sock).unlink(missing_ok=True)
        worker.run(svc.close)
        worker.q.put((None, None, None))
    return 0


if __name__ == "__main__":
    sys.exit(main())
