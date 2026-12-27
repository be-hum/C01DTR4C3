"""Put Docker back to where it was before an analysis (SPEC 11.11). Called when a run ends and when a new one starts.

Only what vh made for this work folder is touched: images are found by the notes vh wrote when it built them, containers and
networks by the label vh gave them. A run that can still go on keeps its images, a process that is alive keeps its containers.
"""
from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

from vh.sandbox import docker, envimage


def clean(work: Path, ended: Callable[[str], bool]) -> None:
    """Never stops a run: what cannot be removed now is still found the next time."""
    try:
        _containers(work)
        _images(work, ended)
    except docker.DockerUnavailable:
        pass


def _containers(work: Path) -> None:
    """Killing vh leaves its containers running: nobody is there to remove them."""
    mine = ("--filter", f"label=coldtrace.work={docker.folder_id(work)}", "--format", '{{.Label "coldtrace.process"}} ')
    for listing, name, remove in ((("ps", "-a"), "{{.Names}}", ("rm", "-f", "-v")), (("network", "ls"), "{{.Name}}", ("network", "rm"))):
        rows = [x.split() for x in docker.cli(*listing, *mine[:-1], mine[-1] + name).stdout.splitlines()]
        dead = [r[1] for r in rows if len(r) == 2 and r[1].startswith("coldtrace-") and not docker.alive(r[0])]
        if dead:
            docker.cli(*remove, *dead, check=False)


def _images(work: Path, ended: Callable[[str], bool]) -> None:
    for d in envimage.stores(work):
        if not ended(d.name):
            continue
        tags = [f"{envimage.REPO}:{n.stem}" for n in d.glob("*.json")]
        if tags:
            docker.cli("image", "rm", *tags, check=False)  # refuses an image that a container still uses
        if not any(envimage.exists(t) for t in tags):
            shutil.rmtree(d, ignore_errors=True)
