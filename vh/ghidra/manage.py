"""Start, stop and query the Ghidra service from vh (no JVM in this process). SPEC 8.1, docs/spike-m1.md."""
from __future__ import annotations

import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from vh.ghidra import rpc
from vh.graph.state import Layout
from vh.jsonio import read_json, write_json, write_text


def paths(layout: Layout) -> dict[str, Path]:
    d = layout.work / "ghidra"
    return {"dir": d, "sock": d / "service.sock", "info": d / "service.json", "log": d / "service.log",
            "token": d / "mcp.token"}


def project_dir(layout: Layout, main_program: str) -> Path:
    """work/<binary name>/ghidra (D-06, D-18)."""
    return layout.work / main_program / "ghidra"


def ensure_token(layout: Layout) -> str:
    """The MCP bearer token. Stable across service restarts so a running Claude session keeps working;
    bin/coldtrace exports it as COLDTRACE_MCP_TOKEN (docs/spike-m1.md §6)."""
    p = paths(layout)
    if p["token"].is_file() and p["token"].read_text().strip():
        return p["token"].read_text().strip()
    p["dir"].mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(24)
    write_text(p["token"], token + "\n")
    os.chmod(p["token"], 0o600)
    return token


def project_for(layout: Layout, programs: list[dict[str, Any]]) -> Path:
    """work/<main>/ghidra, or work/<main>@<sha8>/ghidra when that folder already holds another target set (D-06)."""
    main = next(p for p in programs if p["role"] == "main")
    want = sorted([p["id"], p["sha256"]] for p in programs)
    proj = project_dir(layout, main["id"])
    ts = proj / "target_set.json"
    if ts.is_file() and sorted(read_json(ts)) != want:
        proj = project_dir(layout, f"{main['id']}@{main['sha256'][:8]}")
    return proj


def ensure_for_run(layout: Layout, state: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """The service must serve this run's project before an MCP-using agent or a code node calls it (SPEC 8.1)."""
    return start(layout, cfg, project_for(layout, state["target"]["programs"]))


def status(layout: Layout) -> dict[str, Any]:
    p = paths(layout)
    if not p["info"].is_file():
        return {"running": False}
    info = read_json(p["info"])
    try:
        pong = rpc.call(p["sock"], "ping", timeout_s=5)
    except (rpc.RpcError, OSError, ValueError):
        return {"running": False, "stale": info}
    return {"running": True, **info, **pong}


def stop(layout: Layout, wait_s: float = 30) -> dict[str, Any]:
    p = paths(layout)
    st = status(layout)
    info = read_json(p["info"]) if p["info"].is_file() else {}
    pid = info.get("pid")
    if st.get("running"):
        try:
            rpc.call(p["sock"], "shutdown", timeout_s=10)
        except rpc.RpcError:
            pass
    deadline = time.monotonic() + wait_s
    while pid and _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    if pid and _alive(pid):
        os.kill(pid, signal.SIGTERM)
    for k in ("info", "sock"):
        p[k].unlink(missing_ok=True)
    return {"stopped": bool(st.get("running")), "pid": pid}


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:  # a zombie child counts as gone
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split(") ", 1)[1][0] != "Z"
    except OSError:
        return False


def start(layout: Layout, cfg: dict[str, Any], project: Path, wait_s: float = 120) -> dict[str, Any]:
    """Ensure one service is running on `project`; restart it if it serves another project."""
    p = paths(layout)
    project = Path(project).resolve()
    st = status(layout)
    if st.get("running"):
        if st.get("project") == str(project):
            return {"started": False, **st}
        stop(layout)
    p["dir"].mkdir(parents=True, exist_ok=True)
    project.mkdir(parents=True, exist_ok=True)
    ensure_token(layout)
    p["sock"].unlink(missing_ok=True)
    g = cfg["ghidra"]
    cmd = [sys.executable, "-m", "vh.ghidra.service", "--project", str(project), "--sock", str(p["sock"]),
           "--port", str(g["mcp_port"]), "--token-file", str(p["token"]), "--install-dir", g["install_dir"],
           "--root", str(layout.root.resolve())]
    with open(p["log"], "ab") as log:
        proc = subprocess.Popen(cmd, cwd=layout.root, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                start_new_session=True, env={**os.environ, "PYTHONUNBUFFERED": "1"})
    write_json(p["info"], {"pid": proc.pid, "project": str(project), "mcp_port": g["mcp_port"],
                           "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise rpc.RpcError(f"ghidra service exited with {proc.returncode}; see {p['log']}")
        try:
            pong = rpc.call(p["sock"], "ping", timeout_s=5)
            return {"started": True, "pid": proc.pid, **pong}
        except rpc.RpcError:
            time.sleep(0.5)
    proc.terminate()
    raise rpc.RpcError(f"ghidra service did not answer within {wait_s}s; see {p['log']}")


def call(layout: Layout, method: str, params: dict[str, Any] | None = None, timeout_s: float = 3600) -> Any:
    return rpc.call(paths(layout)["sock"], method, params, timeout_s)


def op(layout: Layout, name: str, **args: Any) -> Any:
    return rpc.op(paths(layout)["sock"], name, **args)
