"""Code node registry. Each code node is `fn(ctx) -> body` (SPEC 9).

The CLI always uses REGISTRY; there is deliberately no switch to load other node implementations at run time,
so nothing outside the code can swap in a fake prove. Tests pass their own registry to the runner API.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vh.graph.edges import NODE_KIND
from vh.graph.state import Layout


@dataclass(frozen=True)
class NodeContext:
    layout: Layout
    run_id: str
    state: dict[str, Any]  # a copy; nodes never write state
    cfg: dict[str, Any]
    scope: str
    attempt: int
    dir: Path  # runs/<id>/<scope>/<node>/a<k>/, the node's own output directory


CodeNode = Callable[[NodeContext], dict[str, Any]]
CODE_NODES = tuple(n for n, k in NODE_KIND.items() if k == "code")


def _not_implemented(name: str) -> CodeNode:
    milestone = "a later milestone"

    def node(ctx: NodeContext) -> dict[str, Any]:
        raise NotImplementedError(f"code node '{name}' arrives in {milestone}")
    return node


def _lazy(module: str) -> CodeNode:
    """Import the node module on first use (node modules import vh.nodes helpers themselves)."""
    def node(ctx: NodeContext) -> dict[str, Any]:
        import importlib

        return importlib.import_module(f"vh.nodes.{module}").run(ctx)
    return node


IMPLEMENTED = ("classify", "ingest", "mark", "enumerate", "coverage", "check", "emulate", "handoff", "prove")
REGISTRY: dict[str, CodeNode] = {n: _lazy(n) if n in IMPLEMENTED else _not_implemented(n) for n in CODE_NODES}


MCP_AGENTS = ("screen", "summarize", "reason", "review")  # agents that use the Ghidra MCP server (SPEC 6.4)


def prepare_agent(layout: Layout, state: dict[str, Any], cfg: dict[str, Any], node: str) -> None:
    """Before vh next hands work to an MCP-using agent, the service must serve this run's project (SPEC 8.1)."""
    if node in MCP_AGENTS:
        from vh.ghidra import manage

        manage.ensure_for_run(layout, state, cfg)
    if node == "poc_writer":
        from vh.nodes.prove import uses_docker

        if uses_docker(cfg):  # a missing Docker or image shows now, not after the agent's work
            from vh.sandbox import docker

            docker.contents()
