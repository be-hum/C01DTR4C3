"""Settings: defaults here, `coldtrace.toml` at the repo root only overrides (SPEC 15)."""
from __future__ import annotations

import copy
import os
import tomllib
from pathlib import Path
from typing import Any

from vh.jsonio import sha256_bytes

CONFIG_FILE = "coldtrace.toml"

DEFAULTS: dict[str, Any] = {
    # which of MODES a run was made with. What is written here, without a mode's changes, is `precise`
    "mode": "precise",
    # the Orchestrator session: its model, effort ("": Claude Code's own) and further environment
    "orchestrator": {"model": "claude-opus-5-6", "effort": "", "env": {}},
    # per agent, what differs from its file in .claude/agents: model, effort, maxTurns, tools
    "agents": {},
    # other model servers that speak the Anthropic Messages API: <name> = {url, model, key_env}. A model written
    # "<model>@<name>" goes there (infra/model_router.py)
    "endpoints": {},
    # try an endpoint: its `model` takes the place of the Orchestrator's and of every agent's but OWN_MODEL. "": no
    "use": "",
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
              # a normal-use "reached" does not refute a leak that the victim starts itself: danger_possible, a human compares
              "victim_unsure": True,
              # stop the run at the first confirmed result that the review did not answer `no` to
              "stop_on_confirmed": False,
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
            # local bare clone of the product's source: its commits after the analysed release are shown to dup_checker
            "upstream": "", "upstream_product": "", "upstream_url": "", "upstream_tag": "",
            "osv": True},  # code asks osv.dev for the product's published vulnerabilities (never when search is "off")
    # the room without network where reason tries the target; `fetch`: may it ask for packages from outside
    "lab": {"max_timeout_s": 600, "max_out": 20000, "fetch": True, "repro_timeout_s": 180,
            # where reason tries the target: "bwrap" (tools of this computer) or "docker" (the PoC image)
            "reason_backend": "bwrap",
            # sh, set_scene and try_poc calls poc_writer has per attempt; its maxTurns leaves room to write the result after that
            "poc_calls": 30, "normal_calls": 15},
    # backend: "docker" (one fixed image for all of the PoC stage, SPEC 11.9) or "bwrap" (the tools of this computer)
    "prove": {"backend": "docker", "boot_timeout_s": 20, "run_timeout_s": 30, "settle_s": 3, "ready_delay_s": 1.0},
    "state": {"lock_timeout_s": 10},
}


_FLASH = {"model": "glm-5.3-flash", "effort": "medium"}

# One way of working, two sets of settings. `coldtrace.toml` overrides both. A run keeps the mode it was made with.
DEFAULT_MODE = "fast"
MODES: dict[str, dict[str, Any]] = {
    # the most serious defect of one target, as soon as possible: a short queue, cheaper models, stop at the first proof
    "fast": {
        "orchestrator": {"model": "glm-5.3-flash", "effort": "medium",
                         "env": {"ANTHROPIC_DEFAULT_OPUS_MODEL": "glm-5.3", "ANTHROPIC_DEFAULT_SONNET_MODEL": "glm-5.3",
                                 "ANTHROPIC_DEFAULT_HAIKU_MODEL": "deepseek-v4.1-flash",
                                 "ANTHROPIC_SMALL_FAST_MODEL": "deepseek-v4.1-flash"}},
        # `review` keeps the Claude model of its file: a model family other than the one that wrote the proof
        "agents": {
            "screen": _FLASH, "normal-use": _FLASH, "poc-writer": _FLASH, "recorder": _FLASH,
            "reason": {"model": "glm-5.3", "effort": "medium"},
            "summarize": {"effort": "medium"},
            # no web search of its own: the local one (infra/search_mcp.py)
            "dup-checker": {**_FLASH, "maxTurns": 30, "tools": "mcp__search__web_search, WebFetch, Read, Write"},
        },
        "graph": {"screen": True, "steer": False, "defer_gates": False, "stop_on_confirmed": True,
                  "N_PROVE": 2, "N_FIRST": 0, "N_SURVEY": 0},
        "enumerate": {"max_paths": 30, "views": {"write": 10, "names": 10, "rights": 10, "queries": 5}},
        "lab": {"reason_backend": "docker"},
    },
    "precise": {},
}


def mode_of(cfg: dict[str, Any]) -> str:
    """The mode of a run's frozen settings. Runs from before modes: those that stop at the first proof were `fast`."""
    return cfg.get("mode") or ("fast" if cfg.get("graph", {}).get("stop_on_confirmed") else "precise")


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


# agents `use` leaves alone: the review is worth something only from a model that did not write the proof
OWN_MODEL = ("review",)


def _use(cfg: dict[str, Any], root: Path, named: dict[str, Any]) -> None:
    """Put the model of the endpoint `cfg["use"]` in every place but those the override file names itself (`named`)."""
    name = cfg["use"]
    model = cfg["endpoints"].get(name, {}).get("model")
    if not model:
        raise ValueError(f"cannot use '{name}': {CONFIG_FILE} needs [endpoints.{name}] with url and model")
    model = f"{model}@{name}"
    if "model" not in named.get("orchestrator", {}):
        cfg["orchestrator"]["model"] = model
    for tier in ("ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
                 "ANTHROPIC_SMALL_FAST_MODEL"):
        cfg["orchestrator"]["env"][tier] = model
    if window := cfg["endpoints"][name].get("context"):  # Claude Code assumes 1M for a model it does not know
        cfg["orchestrator"]["env"]["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] = str(window)
    for f in sorted((Path(root) / ".claude" / "agents").glob("*.md")):
        if f.stem in OWN_MODEL or "model" in named.get("agents", {}).get(f.stem, {}):
            continue
        agent = cfg["agents"].setdefault(f.stem, {})
        agent["model"] = model
        if f.stem == "dup-checker":  # such a model has no web search of its own: the local one
            agent["tools"] = "mcp__search__web_search, WebFetch, Read, Write"


def load(root: Path, mode: str | None = None) -> dict[str, Any]:
    """Resolved settings: defaults, then the mode's changes, then the override file. No mode: as in `precise`.
    `_sha256` identifies the override file (part of "same input")."""
    if mode is not None and mode not in MODES:
        raise ValueError(f"unknown mode '{mode}': one of {', '.join(MODES)}")
    path = Path(root) / CONFIG_FILE
    raw = path.read_bytes() if path.is_file() else None
    cfg = _merge(DEFAULTS, MODES[mode] if mode else {})
    named = tomllib.loads(raw.decode("utf-8")) if raw is not None else {}
    cfg = _merge(cfg, named)
    cfg["use"] = os.environ.get("COLDTRACE_USE", cfg["use"])
    if cfg["use"]:
        _use(cfg, root, named)
    cfg["mode"] = mode or cfg["mode"]
    cfg["_sha256"] = "defaults" if raw is None else sha256_bytes(raw)
    return cfg
