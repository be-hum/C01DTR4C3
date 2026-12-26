"""Shared fixtures. What needs Ghidra or the sandbox is marked, and skipped with the reason when it is missing."""
from __future__ import annotations

import copy
import os
import shutil
import socket
import subprocess
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any

import pytest

from vh import config
from vh.graph.state import Layout
from vh.nodes import classify

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "tests" / "fixtures" / "bin"


def _no_ghidra() -> str | None:
    d = Path(config.load(ROOT)["ghidra"]["install_dir"])
    return None if (d / "ghidraRun").is_file() else f"no Ghidra at {d}"


def _no_sandbox() -> str | None:
    for exe in ("bwrap", "gdb", "python3"):
        if shutil.which(exe, path="/usr/bin:/usr/sbin") is None:
            return f"{exe} not found under /usr"
    if "--overlay-src" not in subprocess.run(["bwrap", "--help"], capture_output=True, text=True).stdout:
        return "bubblewrap is too old (needs --overlay-src, 0.11)"
    return "the nested sandbox does not work as root" if os.geteuid() == 0 else None


def _no_docker() -> str | None:
    from vh.sandbox import docker

    try:
        p = docker.cli("image", "inspect", docker.tag(), check=False)
    except docker.DockerUnavailable as exc:
        return str(exc)
    if p.returncode == 0:
        return None
    if "no such image" in p.stderr.lower():
        return "the PoC image is not built yet: python -m vh.sandbox.docker"
    return "docker does not answer (is it running, and usable without sudo?)"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for name, probe in (("ghidra", _no_ghidra), ("sandbox", _no_sandbox), ("docker", _no_docker)):
        marked = [i for i in items if i.get_closest_marker(name)]
        why = probe() if marked else None
        if why:
            for i in marked:
                i.add_marker(pytest.mark.skip(reason=why))


@pytest.fixture
def cfg() -> dict[str, Any]:
    return copy.deepcopy(config.DEFAULTS)


def target(name: str) -> dict[str, Any]:
    """The run's `target` for one fixture binary, as classify makes it."""
    return classify.classify_path(BIN / name, None, Path("/nonexistent"))


@dataclass
class Analysed:
    """One fixture after ingest, mark and enumerate, with the Ghidra service still serving it."""
    layout: Layout
    cfg: dict[str, Any]
    name: str
    program: dict[str, Any]

    def op(self, name: str, **args: Any) -> Any:
        from vh.ghidra import manage

        return manage.op(self.layout, name, **args)

    @cached_property
    def fns(self) -> dict[str, str]:
        return {f["name"]: f["id"] for f in self.program["functions"]}

    def site(self, caller: str, callee: str) -> str:
        got = [e["site"] for e in self.program["callgraph"] if e["caller"] == self.fns[caller] and e["callee_name"] == callee]
        assert len(got) == 1, f"{caller} calls {callee} at {got}"
        return got[0]

    @cached_property
    def marks(self) -> dict[str, Any]:
        from vh.nodes.mark import load_rules, mark

        return mark(self.program, load_rules(), int(self.cfg["mark"]["wrapper_max_bytes"]),
                    lambda site: self.op("callsite_args", site=site), lambda sites: self.op("sink_facts", sites=sites),
                    lambda sites: self.op("arg_bounds", sites=sites))

    @cached_property
    def queue(self) -> list[dict[str, Any]]:
        from vh.nodes.enumerate import enumerate_paths
        from vh.nodes.mark import load_rules

        return enumerate_paths(self.program, self.marks, self.cfg, load_rules())


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def analysed(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory):
    """Indirect parameter: the name of a fixture binary. Tests that share it share one Ghidra analysis."""
    from vh.ghidra import manage

    layout = Layout(tmp_path_factory.mktemp("g"))
    cfg = config.load(ROOT)
    cfg["ghidra"]["mcp_port"] = _free_port()
    t = target(request.param)
    try:
        manage.start(layout, cfg, manage.project_for(layout, t["programs"]))
        manage.call(layout, "ingest", {"programs": [{"id": p["id"], "path": p["path"]} for p in t["programs"]]}, timeout_s=600)
        program = {k: manage.op(layout, k) for k in ("functions", "callgraph", "pointers", "imports", "strings")}
        yield Analysed(layout, cfg, request.param, program)
    finally:
        manage.stop(layout)
