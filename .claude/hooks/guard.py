"""Hook entry point (SPEC 13.1). PreToolUse: stdin event -> vh.hooks_policy.decide; exit 0 allows, exit 2 blocks.
PostToolUse: log what a web search returned (13.4). UserPromptSubmit: `accept` / `reject` typed by the human answers the
waiting gate (13.3); every other prompt passes unchanged.

Every failure must end in exit 2: Claude Code treats other non-zero codes as non-blocking.
"""
import json
import sys
from pathlib import Path

try:
    ROOT = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT))
    sys.dont_write_bytecode = True
    from vh.graph.gates import Refused, answer
    from vh.graph.state import Layout
    from vh.hooks_policy import decide, log_web

    event, reason = json.load(sys.stdin), None
    if event.get("hook_event_name") == "PostToolUse":
        log_web(Layout(ROOT), event)
    elif event.get("hook_event_name") == "UserPromptSubmit":
        try:
            done = answer(Layout(ROOT), str(event.get("prompt") or ""))
        except Refused as exc:
            done, reason = None, str(exc)
        if done:
            print(done)  # stdout of this event becomes context for the model
    else:
        reason = decide(Layout(ROOT), event)
except BaseException as exc:  # noqa: BLE001
    reason = f"guard failed: {type(exc).__name__}: {exc}"
if reason:
    print(f"ColdTrace guard: {reason}", file=sys.stderr)
    sys.exit(2)
