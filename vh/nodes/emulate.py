"""emulate (SPEC 7.4, 9.6): build the emulator's initial state from hypothesis.input_format (D-08) and run the
emulate op. vh constructs the input bytes; nothing is parsed from free text.
"""
from __future__ import annotations

import re
from typing import Any

from vh.jsonio import read_json
from vh.nodes import bundles
from vh.sandbox.marker import FILE_CWE


class InitError(ValueError):
    pass


def to_bytes(value: str) -> bytes | None:
    """`0x...` is a number or hex bytes (None: decide by size); anything else is text."""
    return None if re.fullmatch(r"0x[0-9a-fA-F]+", value) else value.encode("utf-8")


def build_init(hyp: dict[str, Any], callgraph: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    """(entry fn, init). Multi-byte `value`s default to big-endian (network order) unless `endian` says otherwise."""
    fmt = hyp["input_format"]
    fields = fmt["fields"]
    size = max(f["offset"] + f["size"] for f in fields)
    if size > 1 << 20:
        raise InitError(f"input of {size} bytes is too large to emulate")
    buf = bytearray(size)
    for f in sorted(fields, key=lambda x: x["offset"]):
        if "value" in f:
            text = to_bytes(f["value"])
            v = int(f["value"], 16) if text is None else int.from_bytes(text.ljust(f["size"], b"\0"), "big")
            if v >= 1 << (8 * f["size"]):
                raise InitError(f"field {f['name']}: value {f['value']} does not fit in {f['size']} bytes")
            chunk = v.to_bytes(f["size"], "little" if f.get("endian") == "le" and text is None else "big")
        elif "fill" in f:
            chunk = ((f["fill"] or "\0").encode("utf-8") * f["size"])[:f["size"]]
        else:
            chunk = b"\0" * f["size"]
        buf[f["offset"]:f["offset"] + f["size"]] = chunk
    names = {f["name"]: f["offset"] for f in fields}
    args = []
    for a in fmt.get("emu_args", []):
        if "points_to" in a:
            if a["points_to"] not in names:
                raise InitError(f"emu_args {a['param']} points to unknown field {a['points_to']!r}")
            args.append({"param": a["param"], "ptr_offset": names[a["points_to"]]})
        elif "value" in a:
            args.append({"param": a["param"], "value": int(a["value"], 16)})
    globs = []
    for g in fmt.get("emu_globals", []):
        if "points_to" in g and g["points_to"] not in names:
            raise InitError(f"emu_globals {g['addr']} points to unknown field {g['points_to']!r}")
        globs.append({"addr": g["addr"], **({"size": g["size"]} if "size" in g else {}),
                      **({"ptr_offset": names[g["points_to"]]} if "points_to" in g else
                         {"text": g["text"]} if "text" in g else {"value": int(g["value"], 16)})})
    site = hyp["defect_site"]
    watch = next((e["caller"] for e in callgraph if e["site"] == site), None)
    return fmt["entry"], {"input_hex": bytes(buf).hex(), "args": args, **({"globals": globs} if globs else {}), "watch_fn": watch or site,
                          "site": site,
                          "cwe": hyp.get("cwe")}


UNSEEN = FILE_CWE | {"CWE-114", "CWE-426", "CWE-427", "CWE-428"}  # it watches memory and commands, not file or library names


def run(ctx: Any) -> dict[str, Any]:
    from vh.ghidra import manage
    from vh.ghidra.rpc import RpcError

    cur = ctx.state["current"]
    reason_out = bundles.latest_out(ctx.layout, ctx.run_id, cur["path_id"], "reason")
    if reason_out is None:
        raise RuntimeError("emulate without a reason output on this path")
    hyp = read_json(reason_out)["body"]["hypothesis"]
    program = read_json(ctx.layout.run_dir(ctx.run_id) / "program.json")
    try:
        entry, init = build_init(hyp, program["callgraph"])
    except (InitError, KeyError, ValueError) as exc:
        return {"result": "not_emulatable", "why": f"init: {exc}", "observed": [], "stop": None}
    manage.ensure_for_run(ctx.layout, ctx.state, ctx.cfg)
    e = ctx.cfg["emulate"]
    try:
        res = manage.op(ctx.layout, "emulate", fn=entry, init=init, max_steps=int(e["max_steps"]),
                        timeout_s=float(e["timeout_s"]), max_unstubbed=int(e["max_unstubbed"]))
    except RpcError as exc:
        return {"result": "not_emulatable", "why": str(exc)[:500], "observed": [], "stop": None}
    if res["result"] == "no_trigger" and hyp.get("cwe") in UNSEEN:
        res = {**res, "result": "not_emulatable", "why": "the emulation cannot show which file or library is opened or changed"}
    if init.get("globals"):  # memory reason assumed: a trigger then holds only under that assumption
        res["assumed_globals"] = [g["addr"] for g in init["globals"]]
    return {**res, "entry": entry, "init": init, "reason_out": ctx.layout.rel(reason_out)}
