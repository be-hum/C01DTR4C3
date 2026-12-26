"""Run state: layout, load, locked transaction (SPEC 5).

`transaction()` is the only code path that writes state.json (tests/test_m0_guards.py checks this).
"""
from __future__ import annotations

import copy
import fcntl
import os
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vh.config import CONFIG_FILE
from vh.ids import RUN_SCOPE
from vh.jsonio import read_json, write_json, write_text

STATE_SCHEMA = "snitch/state/v1"


class StateLocked(RuntimeError):
    pass


@dataclass(frozen=True)
class Layout:
    root: Path

    @property
    def runs(self) -> Path:
        return self.root / "runs"

    @property
    def kb(self) -> Path:
        return self.root / "kb"

    @property
    def work(self) -> Path:
        return self.root / "work"

    @property
    def active_file(self) -> Path:
        return self.runs / "ACTIVE"

    def run_dir(self, run_id: str) -> Path:
        return self.runs / run_id

    def state_file(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "state.json"

    def lock_file(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "state.lock"

    def node_dir(self, run_id: str, scope: str, node: str, k: int) -> Path:
        return self.run_dir(run_id) / scope / node / f"a{k}"

    def rel(self, p: Path) -> str:
        return str(Path(p).resolve().relative_to(self.root.resolve()))

    def abs(self, rel: str) -> Path:
        return self.root / rel


def find_root(start: Path | None = None) -> Path:
    """Nearest ancestor holding coldtrace.toml or pyproject.toml with vh; falls back to cwd."""
    cur = Path(start or os.getcwd()).resolve()
    for d in (cur, *cur.parents):
        if (d / CONFIG_FILE).is_file() or ((d / "vh").is_dir() and (d / "pyproject.toml").is_file()):
            return d
    return cur


def new_state(run_id: str, target: dict[str, Any], config_sha: str) -> dict[str, Any]:
    return {
        "schema": STATE_SCHEMA,
        "run_id": run_id,
        "config_sha256": config_sha,
        "target": target,
        "node": "START",
        "status": "running",
        "end_reason": None,
        "pending": None,
        "path_queue": None,  # None until enumerate builds it
        "current": None,
        "results": [],
        "counters": {},
        "history": [],
    }


def scope_of(state: dict[str, Any], node: str) -> str:
    from vh.graph.edges import RUN_SCOPE_NODES

    if node in RUN_SCOPE_NODES or not state.get("current"):
        return RUN_SCOPE
    return state["current"]["path_id"]


def load(layout: Layout, run_id: str) -> dict[str, Any]:
    return read_json(layout.state_file(run_id))


def active_run(layout: Layout) -> str | None:
    f = layout.active_file
    return f.read_text().strip() or None if f.is_file() else None


def set_active(layout: Layout, run_id: str) -> None:
    write_text(layout.active_file, run_id + "\n")


class _Txn:
    def __init__(self, state: dict[str, Any]):
        self.state = state
        self.abort = False


@contextmanager
def transaction(layout: Layout, run_id: str, timeout_s: float = 10.0, create: dict | None = None) -> Generator[_Txn]:
    """Lock, read, yield a mutable holder, write atomically on clean exit.

    `create` writes a brand-new state instead of reading one. Set `txn.abort = True` to skip the write.
    """
    run_dir = layout.run_dir(run_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    fd = os.open(layout.lock_file(run_id), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise StateLocked(run_id) from None
                time.sleep(0.05)
        state = copy.deepcopy(create) if create is not None else load(layout, run_id)
        txn = _Txn(state)
        yield txn
        if not txn.abort:
            write_json(layout.state_file(run_id), txn.state)
    finally:
        os.close(fd)  # closing the descriptor releases the flock
