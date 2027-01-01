"""Print the settings of an Orchestrator session as one JSON line (bin/coldtrace passes it to `claude --settings`).
`model` prints the session's model, `agents` the subagents as the mode changes them (`claude --agents`). The mode is
COLDTRACE_MODE.

The session does not load the user's own settings (SPEC 13.1: no personal hooks, plugins or permissions). That also took
away how their Claude Code window looks, so the keys that only change the display are copied over, by allowlist.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vh import config  # noqa: E402
USER = Path.home() / ".claude" / "settings.json"
# Display only. Never: hooks, plugins, permissions, env, model, remote control, messages from other sessions.
DISPLAY = ("theme", "editorMode", "tui", "verbose", "viewMode", "syntaxHighlightingDisabled", "prefersReducedMotion",
           "spinnerTipsEnabled", "showTurnDuration", "terminalProgressBarEnabled", "preferredNotifChannel")


def settings_for(root: Path = ROOT) -> dict:
    return config.load(root, os.environ.get("COLDTRACE_MODE") or config.DEFAULT_MODE)


def agents(root: Path = ROOT) -> dict:
    """The agents the mode changes, each in full: a definition given on the command line replaces the file's."""
    import yaml
    out = {}
    for name, changed in settings_for(root)["agents"].items():
        f = root / ".claude" / "agents" / f"{name}.md"
        if not f.is_file():
            continue
        _, head, body = f.read_text(encoding="utf-8").split("---\n", 2)
        front = {**yaml.safe_load(head), **changed}
        front.pop("name", None)
        front["tools"] = [t.strip() for t in front["tools"].split(",")]
        out[name] = {**front, "prompt": body}
    return out


def merged(root: Path = ROOT, user: Path = USER) -> dict:
    cfg = json.loads((root / ".claude" / "orchestrator.settings.json").read_text(encoding="utf-8"))
    if port := os.environ.get("COLDTRACE_ROUTER_PORT"):  # the router bin/coldtrace started, not always the default one
        cfg["env"]["ANTHROPIC_BASE_URL"] = f"http://127.0.0.1:{port}"
    own = settings_for(root)["orchestrator"]
    cfg["env"].update(own["env"])
    if own["effort"]:
        cfg["env"]["CLAUDE_CODE_EFFORT_LEVEL"] = cfg["effortLevel"] = own["effort"]
    if not own["model"].startswith("claude"):
        cfg["permissions"]["deny"] = ["WebSearch"]  # the model has no web search behind it
    try:
        mine = json.loads(user.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return cfg
    return {**{k: mine[k] for k in DISPLAY if k in mine}, **cfg} if isinstance(mine, dict) else cfg


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "settings"
    if what == "model":
        print(os.environ.get("COLDTRACE_ORCHESTRATOR_MODEL") or settings_for()["orchestrator"]["model"])
    else:
        print(json.dumps(agents() if what == "agents" else merged(), ensure_ascii=False))
