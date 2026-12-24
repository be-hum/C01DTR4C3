"""Windows VM runner for PE targets (SPEC 3, 11.1): interface only. PE targets end in not_runnable (E31)."""
from __future__ import annotations

from vh.sandbox.base import EnvError, Evidence, PocSpec, TargetSpec


class WindowsVmRunner:
    def prepare(self, target: TargetSpec) -> str:
        raise EnvError("the Windows VM runner is not implemented")

    def run(self, snapshot_id: str, poc: PocSpec, nonce: str, run_kind: str) -> Evidence:
        raise EnvError("the Windows VM runner is not implemented")
