"""Which fetched libraries the proof step gets as well (SPEC 11.8): real ones the target cannot start without.

Decided by code from the target's own DT_NEEDED entries. Only `debs/` counts (packages of the distributions themselves);
nothing the LLM wrote or fetched from elsewhere can get in, so condition 4 of the proof keeps its meaning.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from vh.jsonio import sha256_file
from vh.lab.box import shared_dir
from vh.sandbox.elf_user import HOST_ARCH, QEMU

INNER = ".attached"  # folder below /target


def _elf(p: Path) -> tuple[tuple[str, int, bool], list[str]] | None:
    """((machine, bits, little endian), needed library names)"""
    try:
        with open(p, "rb") as f:
            e = ELFFile(f)
            dyn = e.get_section_by_name(".dynamic")
            need = [t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn is not None else []
            return (e["e_machine"], e.elfclass, e.little_endian), need
    except (ELFError, OSError):
        return None


def _system_dirs(arch: str) -> list[Path]:
    if arch == HOST_ARCH:
        return [Path("/usr/lib/x86_64-linux-gnu"), Path("/usr/lib64"), Path("/usr/lib")]
    return [Path(c) / "lib" for c in QEMU.get(arch, ("", ()))[1]]


def _host_has(arch: str, name: str) -> bool:
    return any((d / name).exists() for d in _system_dirs(arch))


def libraries(work: Path, target: dict[str, Any], has: Callable[[str, str], bool] | None = None) -> list[dict[str, str]]:
    """[{name, path, sha256}] of the libraries the target (or one of these) names, the system lacks and `debs/` has.
    `has(arch, name)`: does the system the proof runs on have it (default: this computer)."""
    has = has or _host_has
    main = next((p for p in target.get("programs", []) if p["role"] == "main"), None)
    if target.get("format") != "elf" or target.get("rootfs") or main is None:
        return []  # firmware brings its own libraries
    debs = shared_dir(work, main).resolve() / "debs"
    if not debs.is_dir():
        return []
    have = {Path(p["path"]).name for p in target["programs"]}
    todo = [Path(p["path"]) for p in target["programs"]]
    want = (_elf(Path(main["path"])) or (None, []))[0]
    found: dict[str, dict[str, str]] = {}
    while todo:
        for name in (_elf(todo.pop()) or (None, []))[1]:
            if name in have or name in found or "/" in name or has(target["arch"], name):
                continue
            for c in sorted(debs.rglob("*.so*")):
                real = c.resolve()  # a package's link must stay inside the packages
                if c.name == name and real.is_file() and real.is_relative_to(debs) and (_elf(real) or (None,))[0] == want:
                    found[name] = {"name": name, "path": str(real), "sha256": sha256_file(real)}
                    todo.append(real)
                    break
    return [found[k] for k in sorted(found)]
