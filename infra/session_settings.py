"""Print the settings of an Orchestrator session as one JSON line (bin/coldtrace passes it to `claude --settings`).

The session does not load the user's own settings (SPEC 13.1: no personal hooks, plugins or permissions). That also took
away how their Claude Code window looks, so the keys that only change the display are copied over, by allowlist.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USER = Path.home() / ".claude" / "settings.json"
# Display only. Never: hooks, plugins, permissions, env, model, remote control, messages from other sessions.
DISPLAY = ("theme", "editorMode", "tui", "verbose", "viewMode", "syntaxHighlightingDisabled", "prefersReducedMotion",
           "spinnerTipsEnabled", "showTurnDuration", "terminalProgressBarEnabled", "preferredNotifChannel")


def merged(root: Path = ROOT, user: Path = USER) -> dict:
    cfg = json.loads((root / ".claude" / "orchestrator.settings.json").read_text(encoding="utf-8"))
    try:
        mine = json.loads(user.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return cfg
    return {**{k: mine[k] for k in DISPLAY if k in mine}, **cfg} if isinstance(mine, dict) else cfg


if __name__ == "__main__":
    print(json.dumps(merged()))
