"""Local RPC between vh code nodes and the Ghidra service (SPEC 8.3): one JSON line per request and response
over a Unix socket (mode 0600). This module has no JVM dependency."""
from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any


class RpcError(RuntimeError):
    pass


def call(sock_path: Path, method: str, params: dict[str, Any] | None = None, timeout_s: float = 600.0) -> Any:
    """Send one request; return `result` or raise RpcError with the service's error."""
    req = json.dumps({"method": method, "params": params or {}}) + "\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout_s)
        try:
            s.connect(str(sock_path))
        except OSError as exc:
            raise RpcError(f"ghidra service not reachable at {sock_path}: {exc}") from exc
        s.sendall(req.encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(1 << 16)
            if not chunk:
                break
            buf += chunk
    if not buf:
        raise RpcError(f"empty reply to {method}")
    resp = json.loads(buf)
    if not resp.get("ok"):
        raise RpcError(f"{method}: {resp.get('error')}: {resp.get('detail', '')}")
    return resp.get("result")


def op(sock_path: Path, name: str, timeout_s: float = 600.0, **args: Any) -> Any:
    """Run a fixed op (ops.py) and return its result; op failures raise RpcError."""
    return call(sock_path, "op", {"name": name, "args": args}, timeout_s)
