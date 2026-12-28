"""What the scenario really holds, put into words by code (SPEC 11.12). What the agent says about its environment may leave
things out; this is read from the files it wrote and from what the victim sent."""
from __future__ import annotations

import base64
from typing import Any

PIECE = 5             # a part of a value this long is still recognised: programs store values in pieces
AROUND, START, WINDOWS = 160, 600, 6


def mask(data: bytes, values: dict[str, str]) -> bytes:
    """The data with every value (name -> value), also a part of it, replaced by its name."""
    out, i = bytearray(), 0
    vals = [(n, v.encode()) for n, v in values.items()]
    while i < len(data):
        hit = 0
        for name, v in vals:
            if data[i:i + PIECE] in v and len(data) - i >= PIECE:
                hit = PIECE
                while i + hit < len(data) and data[i:i + hit + 1] in v:
                    hit += 1
                out += b"{{%s%s}}" % (name.encode(), b"" if hit == len(v) else b" (part)")
                break
        if hit:
            i += hit
        else:
            out.append(data[i])
            i += 1
    return bytes(out)


def text(data: bytes) -> tuple[str, int]:
    """(readable form, number of bytes a screen would not show). Those are written as <00>."""
    out, hidden = [], 0
    for ch in data.decode("utf-8", "surrogateescape"):
        if ch in "\r\n\t":
            out.append({"\r": "\\r", "\n": "\\n", "\t": "\\t"}[ch])
        elif ch.isprintable():
            out.append(ch)
        else:
            raw = ch.encode("utf-8", "surrogateescape")
            hidden += len(raw)
            out += [f"<{b:02x}>" for b in raw]
    return "".join(out), hidden


def excerpt(data: bytes) -> dict[str, Any]:
    """The places around the values first, since those matter most, then how it begins."""
    full, hidden = text(data)
    if len(full) <= START:
        return {"bytes": len(data), "hidden": hidden, "parts": [full]}
    return {"bytes": len(data), "hidden": hidden,
            "parts": [*("..." + text(x)[0] + "..." for x in around(data)), full[:START] + "..."]}


def around(data: bytes) -> list[bytes]:
    parts, at = [], 0
    while len(parts) < WINDOWS and (k := data.find(b"{{", at)) >= 0:
        end = data.find(b"}}", k)
        if data[k:k + 8] != b"{{SECRET" and data[k:k + 6] != b"{{GOAL" or end < 0:
            at = k + 2
            continue
        parts.append(data[max(0, k - AROUND):end + 2 + AROUND // 4])
        at = end + 2 + AROUND // 4
    return parts


def literals(data: bytes) -> list[str]:
    """The same places as Python bytes literals: every byte is visible, and a script can use them as they are."""
    return [repr(data)] if len(data) <= START else [*map(repr, around(data)), repr(data[:START])]


def victim(log: bytes, values: dict[str, str]) -> list[bytes]:
    """The bytes of each connection of the victim, masked."""
    conns: dict[int, bytearray] = {}
    for line in log.split(b"\n"):
        num, _, hexa = line.partition(b" ")
        try:
            conns.setdefault(int(num), bytearray()).extend(bytes.fromhex(hexa.decode()))
        except ValueError:
            continue  # the last line may be cut off
    return [mask(bytes(v), values) for _, v in sorted(conns.items())]


def files(sc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for f in sc.get("files") or []:
        if not f["path"].endswith("/"):
            data = base64.b64decode(f["base64"]) if "base64" in f else f.get("text", "").encode()
            out.append({"path": f["path"], "mode": f.get("mode"), **excerpt(data)})
    return out
