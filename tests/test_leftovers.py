"""Docker after an analysis: nothing that vh made for it is left, and nothing else is touched."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from vh.graph import runner
from vh.graph.state import Layout, set_active
from vh.jsonio import write_json
from vh.sandbox import docker, envimage, leftovers

TEXT = "FROM busybox:1.36\nCOPY <<EOF /srv/note\nhello\nEOF\nRUN echo more >> /srv/note\n"


def run_state(layout: Layout, rid: str, status: str, node: str = "END") -> None:
    write_json(layout.state_file(rid), {"run_id": rid, "status": status, "node": node, "results": [], "current": None})


def test_start_and_end_of_a_run_clean_up(tmp_path, cfg, monkeypatch):
    seen: list[list[str]] = []
    runs = ["done", "failed", "awaiting_agent", "deleted"]
    monkeypatch.setattr(leftovers, "clean", lambda work, ended: seen.append([r for r in runs if ended(r)]))
    monkeypatch.setattr(runner.report, "text", lambda *_, **__: "")
    layout = Layout(tmp_path)
    for r in runs[:-1]:
        run_state(layout, r, r)
    set_active(layout, "failed")
    cfg["_sha256"] = "0"
    write_json(layout.run_dir("done") / "config.json", cfg)
    assert runner.next_(layout, "done", {}, None)["action"] == "end"
    assert seen == [["done", "deleted"]]  # `vh next` still goes on with the active run that failed
    runner.create_run(layout, cfg, Path(sys.executable))
    assert seen[1:] == [["done", "failed", "deleted"]]
    cfg["prove"]["backend"] = "bwrap"
    runner._clean_docker(layout, cfg)
    assert len(seen) == 2


def test_docker_that_is_missing_stops_nothing(tmp_path, monkeypatch):
    def gone(*_: Any, **__: Any) -> None:
        raise docker.DockerUnavailable("no docker")
    monkeypatch.setattr(docker, "cli", gone)
    leftovers.clean(tmp_path, lambda _: True)


def test_a_reused_process_number_is_not_the_same_process():
    me = docker._started(os.getpid())
    assert docker.alive(f"{os.getpid()}:{me}") and not docker.alive(f"{os.getpid()}:1") and not docker.alive("4194999:5")


MAKE = """import sys
from pathlib import Path
from vh.sandbox import docker
docker.work_for(Path(sys.argv[1]))
n = docker.new_name("left")
docker.cli("network", "create", *docker.labels(), n)
docker.cli("run", "-d", *docker.common(n, n), docker.image(), "/usr/bin/sleep", "infinity")
print(n)
"""


def names() -> set[str]:
    return set((docker.cli("ps", "-a", "--format", "{{.Names}}").stdout + docker.cli("network", "ls", "--format", "{{.Name}}").stdout).split())


@pytest.mark.docker
@pytest.mark.network
@pytest.mark.timeout(300)
def test_only_what_vh_made_here_goes(tmp_path):
    here, other = tmp_path / "a", tmp_path / "b"

    def killed(work: Path) -> str:
        return subprocess.run([sys.executable, "-c", MAKE, str(work)], capture_output=True, text=True, check=True).stdout.strip()

    dead, elsewhere = killed(here), killed(other)
    docker.work_for(here)
    mine, own = docker.new_name("live"), f"someone-{os.getpid()}"
    docker.cli("run", "-d", *docker.common(mine, "none"), docker.image(), "/usr/bin/sleep", "infinity")
    old = envimage.build(TEXT, envimage.store(here, "old"), True)["image"]
    now = envimage.build(TEXT, envimage.store(here, "now"), True)["image"]
    far = envimage.build(TEXT, envimage.store(other, "old"), True)["image"]
    base = envimage._inspect("busybox:1.36")
    docker.cli("tag", "busybox:1.36", f"{own}:1")
    docker.cli("run", "-d", "--name", own, f"{own}:1", "sleep", "1000")
    try:
        assert len({old, now, far}) == 3 and {dead, elsewhere, mine, own} <= names()
        leftovers.clean(here, lambda rid: rid == "old")
        assert dead not in names() and {elsewhere, mine, own} <= names()
        assert [envimage.exists(x) for x in (old, now, far, f"{own}:1")] == [False, True, True, True]
        assert envimage._inspect("busybox:1.36")["Id"] == base["Id"]
        assert [d.name for d in envimage.stores(here)] == ["now"]
    finally:
        docker.remove(mine, own, elsewhere)
        docker.cli("network", "rm", elsewhere, check=False)
        docker.cli("rmi", f"{own}:1", check=False)
        for w in (here, other):
            leftovers.clean(w, lambda _: True)
    assert not any(envimage.exists(x) for x in (now, far))
