"""What a poc_writer output must satisfy beyond its schema (SPEC 6.4, 11.3, 11.7), and the channel text it is given."""
from __future__ import annotations

import ast
from typing import Any

from vh.nodes import scene as scenes

CHANNEL_RULES = """\
vh refuses the output, before running anything, unless all of this holds:
- there is an environment (set_scene). Its launch.env sets no LD_*, SNITCH_*, QEMU_* or GDB* variable. Only LD_LIBRARY_PATH
  may name folders under /target; vh adds runner.attached_libs itself.
- marker_type rights and channel local need an environment with `local`; with it the channel is always local, and marker_type is
  rights, goal or change. change needs `guarded` in the environment.
- `reach` says how far it got: `shown`, and in `further` every stronger result you considered with what concretely stopped it.
- with pc_control, mem_write, cmd_exec, rights or change, trigger reads SNITCH_NONCE or SNITCH_PC from the environment by that name.
- marker_type goal needs an environment that holds GOAL; crash is refused for defects that write memory or run commands;
  mem_read needs a tcp target on x86_64.
The code is a standalone Python 3 script (standard library only), run alone in a sandbox with no internet.
- tcp: vh starts the target, waits for launch.port, then runs the script; connect to env SNITCH_HOST:SNITCH_PORT.
- stdin: write the bytes to /out/stdin.bin; vh then starts the target with them as stdin.
- env: write a JSON object of strings to /out/env.json; merged into the target's environment.
- argv: write a JSON list of strings to /out/argv.json; appended to launch.argv.
- local: the script runs on the target's own system as the account `local.user`, with ordinary rights, a home folder and a normal
  Python (that system's own programs too). SNITCH_TARGET is the target. start `attacker`: the script starts the target itself, as
  often as it wants. `service`: the target runs already. `meanwhile`: the script prepares things and creates /out/ready; vh then
  runs the target with its own rights `times` times while the script goes on, and creates /out/done afterwards.
- file: write /out/input.bin; every "@@" in launch.argv becomes its path (appended if there is no "@@").
Launch: argv[0] must be runner.target_path. trigger and benign run with the same launch and the same channel.
Except with local, the code cannot see the target's files or /snitch_marker; it only delivers input.
"""


def channel_rules(prove_cfg: dict[str, Any]) -> str:
    return CHANNEL_RULES + (f"Time: vh stops the script {prove_cfg['run_timeout_s']} seconds after it starts and judges what "
                            "happened until then; the target is slower there than in the lab (gdb).\n")


# These can do more than end the service, so a crash is never all there is to show for them.
MORE_THAN_CRASH = {f"CWE-{n}" for n in (77, 78, 88, 94, 120, 121, 122, 123, 124, 134, 415, 416, 787)}


def errors(body: dict[str, Any], runner: dict[str, Any], scene: dict[str, Any] | None, cwe: str | None = None) -> list[str]:
    if scene is None:
        return ["environment: none yet. Call set_scene first, then write the PoC for it"]
    errs, launch, mt = [], scene["launch"], body["marker_type"]
    if body.get("launch") not in (None, launch):
        errs.append("launch: belongs to the environment (set_scene); leave it out here")
    if mt == "goal" and not scenes.reaches_goal(scene):
        errs.append("marker_type: goal needs GOAL in the environment (set_scene: lock, or {{GOAL}} / SNITCH_GOAL)")
    here = "local" in scene
    if here != (body["trigger"]["channel"] == "local"):
        errs.append("trigger/channel: `local` and an environment with `local` belong together")
    if here and mt not in ("rights", "goal", "change"):
        errs.append("marker_type: with `local` it is rights, goal or change; nothing is traced there")
    if mt == "rights" and not here:
        errs.append("marker_type: rights needs an environment with `local`")
    if mt == "change" and not scene.get("guarded"):
        errs.append("marker_type: change needs `guarded` in the environment")
    if "reach" not in body:
        errs.append("reach: missing. Say what is shown, and in `further` which stronger results you considered and what stopped each")
    if mt == "mem_read":
        if body["trigger"]["channel"] != "tcp":
            errs.append("marker_type: mem_read needs a tcp target; with other channels the PoC is over before the target starts")
        if runner.get("arch") not in (None, "x86_64"):
            errs.append(f"marker_type: mem_read needs an x86_64 target, where addresses change with every start; this one is {runner['arch']}")
    if mt == "crash" and cwe in MORE_THAN_CRASH:
        errs.append(f"marker_type: {cwe} can do more than end the service; crash is for defects that cannot")
    if body["trigger"]["channel"] != body["benign"]["channel"]:
        errs.append("benign/channel: must equal trigger/channel (only the input may differ)")
    if body["trigger"]["channel"] == "tcp" and "port" not in launch:
        errs.append("trigger/channel: tcp needs an environment with launch.port")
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
    if mt in ("pc_control", "mem_write", "cmd_exec", "rights", "change") and not any(v in body["trigger"]["code"] for v in ("SNITCH_NONCE", "SNITCH_PC")):
        errs.append("trigger/code: must read SNITCH_NONCE (or SNITCH_PC); the marker changes on every execution")
    return errs
