"""Runner interface (SPEC 11.2)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

# Variables that let something other than the target's own code run inside the target process (or steer the
# emulator/debugger): with them a PoC could plant the marker without the target, breaking condition 4 (SPEC 11.7).
FORBIDDEN_ENV = ("LD_PRELOAD", "LD_AUDIT")
FORBIDDEN_ENV_PREFIX = ("QEMU_", "GDB")


def env_violations(env: dict[str, str], *, strict: bool = False) -> list[str]:
    """Forbidden keys in a launch env (commit, prove) or, with strict, in a PoC-written env.json (any LD_*)."""
    bad = []
    for k, v in sorted(env.items()):
        if k in FORBIDDEN_ENV or k.startswith(FORBIDDEN_ENV_PREFIX) or k.startswith("SNITCH_"):
            bad.append(k)
        elif k.startswith("LD_") and (strict or k != "LD_LIBRARY_PATH"):
            bad.append(k)
        elif k == "LD_LIBRARY_PATH" and any(not d.startswith("/target/") and d != "/target" for d in v.split(":") if d):
            bad.append(k)
    return bad


Evidence = dict[str, Any]
"""{run_kind, nonce, exit:{code?,signal?}, crash:{pc,sp,sp_word,insn,fault_addr,signal,maps,regs}?, marker_files,
marker_dir_empty_before, mem_hits, commands:[{exec,argv}], ready, launch_error?, env_error?, poc:{...}, stdout_tail, stderr_tail,
duration, snapshot_id, config_check:{inner_sees_marker, inner_binds_marker}}"""


class EnvError(Exception):
    """The sandbox itself could not run (missing qemu/gdb, bwrap failure): not the PoC's fault."""


@dataclass(frozen=True)
class TargetSpec:
    name: str                       # work/<name>/
    arch: str
    bits: int
    endian: str
    fmt: str
    files: tuple[tuple[str, str], ...]  # (host path, path inside rootfs) for a single ELF and its libs
    rootfs: str | None = None       # firmware: extracted root used as is
    main: str = ""                  # path of the main program inside the rootfs


@dataclass(frozen=True)
class PocSpec:
    marker_type: str
    channel: str
    code: str
    launch: dict[str, Any]
    marker_addr: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class Runner(Protocol):
    def prepare(self, target: TargetSpec) -> str: ...
    def run(self, snapshot_id: str, poc: PocSpec, nonce: str, run_kind: str) -> Evidence: ...
