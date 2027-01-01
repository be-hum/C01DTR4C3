"""Settings: defaults here, `coldtrace.toml` at the repo root only overrides (SPEC 15)."""
from __future__ import annotations

import copy
import tomllib
from pathlib import Path
from typing import Any

from vh.jsonio import sha256_bytes

CONFIG_FILE = "coldtrace.toml"

DEFAULTS: dict[str, Any] = {
    "ghidra": {
        "install_dir": "/opt/tools/ghidra_12.2_PUBLIC",
        "mcp_port": 18765,
        "ingest_timeout_s": 1800,
        "decompile_max_chars": 20000,
        "decompile_timeout_s": 60,
        "mcp_max_chars": 12000,
        "slice_depth": 4,
    },
    "run_script": {"timeout_s": 30, "max_out": 8000},
    "graph": {"N_CHECK": 2, "N_EMU": 2, "N_PROVE": 3, "commit_retries": 2, "summarize_batch": 8,
              "coverage": True, "open_claims": True,
              # a cheap model reads each path before the hypothesis stage and may put it off to the end of the queue (SPEC
              # 11.15). It saves only when a run ends before the queue does; run to the end, it costs more
              "screen": False,
              # another agent tries to get what a PoC brought back without the defect (SPEC 11.12)
              "normal_use": True,
              # a model that wrote neither the hypothesis nor the PoC says what each confirmed proof rests on (SPEC 11.14)
              "review": True,
              # control over the target alone is a step, not what the attacker has from it: danger_possible (SPEC 11.6)
              "results_only": True,
              # the Orchestrator judges each hypothesis and each no_issue (SPEC 7.6); the two limits, per path, stop costs:
              # how often it may ask the hypothesis stage again, and how many follow-up paths it may open
              "steer": True, "N_ASK": 2, "N_FOLLOW_UP": 3,
              # it also finds out whether each stage did what it is for, and why not, and picks the way back: another go at the
              # reproduction, the proof or the notes, or an earlier stage. N_RETURN: all ways back of one path together
              "stages": True, "N_FIX": 2, "N_NOTE": 1, "N_RETURN": 4,
              # a claim that needs a human waits aside while the run goes on with the next path (SPEC 7.7)
              "defer_gates": True,
              # paths the Orchestrator opens for places it named: at most this share of the ranked queue in the whole run, taking
              # turns with it. Places beyond that are kept and shown to it again at the end
              "EXTRA_SHARE": 0.25,
              "N_SURVEY": 3,  # places it may add once, at the end, from those the run did not look at
              # paths it may move to the front of the queue once, at the start (SPEC 7.8). The bound keeps a wrong guess from
              # pushing the ranked ones back by more than this
              "N_FIRST": 10},
    "enumerate": {
        "max_depth": 8,
        "up_depth": 2,
        "max_paths": 200,
        "views": {"write": 60, "names": 30, "rights": 30, "queries": 10},  # places of each further viewpoint (nodes/views.py), on top of max_paths; 0: off
        "only_sink": "",  # evaluation: examine only paths that end at this call site (`prog!0x401234`)
        "guess_factor": 0.6,  # rank penalty for each call through a guessed function pointer
        "weights": {"risk": 0.35, "exposure": 0.25, "length": 0.25, "nocheck": 0.15, "flow": 0.15},
    },
    "mark": {"wrapper_max_bytes": 256, "drop_safe": True},
    "emulate": {"max_steps": 200000, "timeout_s": 60, "max_unstubbed": 8},
    # what dup_checker may search for: "names" (product names and general bug words), "off", or "open" (free wording:
    # details of the finding leave the machine, so only for software and bugs that are already public)
    "dup": {"search": "names",
            "osv": True},  # code asks osv.dev for the product's published vulnerabilities (never when search is "off")
    # the room without network where reason tries the target; `fetch`: may it ask for packages from outside
    "lab": {"max_timeout_s": 600, "max_out": 20000, "fetch": True, "repro_timeout_s": 180,
            # sh, set_scene and try_poc calls poc_writer has per attempt; its maxTurns leaves room to write the result after that
            "poc_calls": 30, "normal_calls": 15},
    # backend: "docker" (one fixed image for all of the PoC stage, SPEC 11.9) or "bwrap" (the tools of this computer)
    "prove": {"backend": "docker", "boot_timeout_s": 20, "run_timeout_s": 30, "settle_s": 3, "ready_delay_s": 1.0},
    "state": {"lock_timeout_s": 10},
}


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load(root: Path) -> dict[str, Any]:
    """Resolved settings. `_sha256` identifies the override file (part of "same input")."""
    path = Path(root) / CONFIG_FILE
    if path.is_file():
        raw = path.read_bytes()
        cfg = _merge(DEFAULTS, tomllib.loads(raw.decode("utf-8")))
        cfg["_sha256"] = sha256_bytes(raw)
    else:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["_sha256"] = "defaults"
    return cfg
