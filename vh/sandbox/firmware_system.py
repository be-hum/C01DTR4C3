"""Full-system firmware runner (SPEC 3, 11.1): interface only. Not part of M0-M7."""
from __future__ import annotations

from vh.sandbox.base import EnvError, Evidence, PocSpec, TargetSpec


class FirmwareSystemRunner:
    def prepare(self, target: TargetSpec) -> str:
        raise EnvError("full-system firmware emulation is not implemented")

    def run(self, snapshot_id: str, poc: PocSpec, nonce: str, run_kind: str) -> Evidence:
        raise EnvError("full-system firmware emulation is not implemented")
