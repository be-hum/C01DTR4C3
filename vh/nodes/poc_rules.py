"""What a poc_writer output must satisfy beyond its schema (SPEC 6.4, 11.3, 11.7), and the channel text it is given."""
from __future__ import annotations

import ast
from typing import Any

CHANNEL_RULES = """\
vh refuses the output, before running anything, unless all of this holds:
- trigger reads SNITCH_NONCE or SNITCH_PC from the environment by that name, also when no marker can be reached.
- launch.env sets no LD_*, SNITCH_*, QEMU_* or GDB* variable. Only LD_LIBRARY_PATH may name folders under /target; vh adds
  runner.attached_libs itself.
The code is a standalone Python 3 script (standard library only), run alone in a sandbox with no internet.
- tcp: vh starts the target, waits for launch.port, then runs the script; connect to env SNITCH_HOST:SNITCH_PORT.
- stdin: write the bytes to /out/stdin.bin; vh then starts the target with them as stdin.
- env: write a JSON object of strings to /out/env.json; merged into the target's environment.
- argv: write a JSON list of strings to /out/argv.json; appended to launch.argv.
- file: write /out/input.bin; every "@@" in launch.argv becomes its path (appended if there is no "@@").
Launch: argv[0] must be runner.target_path. trigger and benign run with the same launch and the same channel.
The code cannot see the target's files or /snitch_marker; it only delivers input.
"""


def channel_rules(prove_cfg: dict[str, Any]) -> str:
    return CHANNEL_RULES + (f"Time: vh stops the script {prove_cfg['run_timeout_s']} seconds after it starts and judges what "
                            "happened until then; the target is slower there than in the lab (gdb).\n")


def errors(body: dict[str, Any], runner: dict[str, Any]) -> list[str]:
    errs = []
    launch = body["launch"]
    want = runner.get("target_path")
    if want and launch["argv"][0] != want:
        errs.append(f"launch/argv: argv[0] must be {want}, got {launch['argv'][0]}")
    if body["trigger"]["channel"] != body["benign"]["channel"]:
        errs.append("benign/channel: must equal trigger/channel (only the input may differ)")
    if body["trigger"]["channel"] == "tcp" and "port" not in launch:
        errs.append("launch/port: required for channel tcp")
    if body["marker_type"] == "mem_write":
        allowed = runner.get("marker_addrs") or []
        if body["marker"]["addr"] not in allowed:
            errs.append(f"marker/addr: must be one of the handoff addresses {allowed}")
    # The schema still knows "other" / other_defect: runs from before 2026-12-26 hold such outputs.
    if body.get("proves") != "hypothesis" or "other_defect" in body:
        errs.append('proves: must be "hypothesis", without other_defect: trigger has to use the defect in task.finding, not '
                    "another one (mention another one in note.open_questions)")
    for kind in ("trigger", "benign"):
        code = body[kind]["code"]
        try:
            ast.parse(code)
        except (SyntaxError, ValueError) as exc:
            errs.append(f"{kind}/code: not valid Python ({exc})")
    if not any(v in body["trigger"]["code"] for v in ("SNITCH_NONCE", "SNITCH_PC")):
        errs.append("trigger/code: must read SNITCH_NONCE (or SNITCH_PC); the marker changes on every execution")
    return errs
