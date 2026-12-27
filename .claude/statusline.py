"""Status line of an Orchestrator session: the user's own status line, then one line about the current run.

Read-only, standard library only, and never fails: a part that cannot be read is left out.
"""
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USER = Path.home() / ".claude" / "settings.json"
R, DIM, BOLD, RED, GREEN, YELLOW, BLUE = ("\033[0m", "\033[2m", "\033[1m", "\033[31m", "\033[32m", "\033[33m", "\033[36m")


def users_line(stdin: str) -> str:
    try:
        cmd = json.loads(USER.read_text(encoding="utf-8"))["statusLine"]["command"]
        return subprocess.run(["sh", "-c", cmd], input=stdin, text=True, capture_output=True, timeout=5).stdout.rstrip("\n")
    except Exception:  # noqa: BLE001 - no status line of their own, or it failed
        return ""


def _since(t: float) -> str:
    m = max(0, int(time.time() - t)) // 60
    return f"{m // 60}h{m % 60:02d}m" if m >= 60 else f"{m}m"


def run_line(root: Path = ROOT) -> str:
    idle = f"{BOLD}ColdTrace{R} {DIM}no run yet: type the path of a binary{R}"
    try:
        rid = (root / "runs" / "ACTIVE").read_text().strip()
        f = root / "runs" / rid / "state.json"
        s = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return idle
    t, results, status = s["target"], s.get("results") or [], s["status"]
    name = " ".join(str(x) for x in (t.get("product") or Path(t["input_path"]).name, t.get("version")) if x)
    parts = [f"{BOLD}ColdTrace{R} {name}"]
    pid = (s.get("current") or {}).get("path_id")
    running = pid and not any(r["path_id"] == pid for r in results)
    where = f"{pid} {s['node']}" if running else s["node"]
    aside = [w["current"]["path_id"] for w in s.get("waiting") or []]
    if status == "awaiting_gate" and aside:
        parts.append(f"{BOLD}{YELLOW}{', '.join(aside[:6])}: type accept <path>(승인) or reject <path>(거절){R}")
    elif status == "awaiting_gate":
        parts.append(f"{BOLD}{YELLOW}{where}: type accept(승인) or reject(거절){R}")
    elif status == "done":
        parts.append(f"{GREEN}finished{R} {DIM}coldtrace report{R}")
    elif status == "ask_user":
        parts.append(f"{YELLOW}needs your answer{R}")
    elif status == "failed":
        parts.append(f"{RED}{where} failed{R}")
    else:
        parts.append(f"{BLUE}{where}{R} {DIM}{_since(f.stat().st_mtime)}{R}")
    if s.get("path_queue") is not None:
        parts.append(f"paths {len(results)}/{len(results) + len(s['path_queue']) + bool(running) + len(aside)}")
    if aside and status != "awaiting_gate":
        parts.append(f"{YELLOW}{len(aside)} waiting for your answer{R}")
    if results:
        parts.append(f"{DIM}{', '.join(f'{k} {n}' for k, n in Counter(r['verdict'] for r in results).most_common())}{R}")
    return f" {DIM}│{R} ".join(parts)


if __name__ == "__main__":
    lines = [users_line(sys.stdin.read())]
    try:
        lines.append(run_line())
    except Exception:  # noqa: BLE001 - a state of an unknown shape must not blank the user's line
        pass
    print("\n".join(x for x in lines if x))
