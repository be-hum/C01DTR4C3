"""How the participants of a scenario reach each other (SPEC 11.10): names, certificates, and an attacker who can only be visited.

All of them still share the target's loopback and nothing else, so nothing here opens a way out. The attacker's names point to
127.0.0.2 and every other name to 127.0.0.1. With `attacker_apart` the kernel refuses every connection the PoC's user opens,
except to vh's lock: like a site on the internet, it can only wait for someone who comes, and what that person can reach, it
cannot. This is what makes an attack through a victim's client mean something, for the PoC and for the normal-use client alike.
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Any

ATTACKER_IP, OTHER_IP = "127.0.0.2", "127.0.0.1"
APART_UID = 64123  # the PoC's user when it is kept apart; nothing else in a scenario has this number
GATE = "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y --no-install-recommends iptables\nUSER root\n"


def hosts(names: dict[str, Any]) -> str:
    lines = ["127.0.0.1 localhost", "::1 localhost ip6-localhost"]
    lines += [f"{ip} {n}" for who, ip in (("attacker", ATTACKER_IP), ("others", OTHER_IP)) for n in names.get(who) or []]
    return "\n".join(lines) + "\n"


def _ssl(d: Path, *args: str) -> None:
    subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True, timeout=60)


def certificates(names: dict[str, Any]) -> dict[str, dict[str, str]]:
    """One authority per environment and a certificate for each side's own names. The authority's key is thrown away, so
    neither side can make a certificate for the other's names."""
    out: dict[str, dict[str, str]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        _ssl(d, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=sandbox authority",
             "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign")
        ca = (d / "ca.pem").read_text()
        for who in ("attacker", "others"):
            out[who] = {"ca.pem": ca}
            if not (own := names.get(who)):
                continue
            (d / "ext").write_text("subjectAltName=" + ",".join(f"DNS:{n}" for n in own) + "\nextendedKeyUsage=serverAuth\n")
            _ssl(d, "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={own[0][:60]}", "-keyout", "key.pem", "-out", "req.pem")
            _ssl(d, "x509", "-req", "-in", "req.pem", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "3650",
                 "-extfile", "ext", "-out", "cert.pem")
            out[who].update({n: (d / n).read_text() for n in ("cert.pem", "key.pem")})
        out["victim"] = {"ca.pem": ca}
    return out


def mounts(ex: Path, sc: dict[str, Any], who: str) -> list[str]:
    """--mount options of one participant: `attacker` (the PoC), `victim`, or `others` (the target and the peers)."""
    out: list[str] = []
    if sc.get("names"):
        f = ex / "hosts"
        f.write_text(hosts(sc["names"]))
        out += ["--mount", f"type=bind,source={f},target=/etc/hosts,readonly"]
    if certs := sc.get("certs"):
        d = ex / f"tls-{who}"
        d.mkdir(exist_ok=True)
        d.chmod(0o755)
        for name, text in certs[who].items():
            (d / name).write_text(text)
            (d / name).chmod(0o644)  # the users in these containers are not the one this folder belongs to
        out += ["--mount", f"type=bind,source={d},target=/snitch_tls,readonly"]
    return out


def gate_script(lock_port: int | None) -> str:
    own = f"-m owner --uid-owner {APART_UID}"
    rules = [f"iptables -A OUTPUT {own} -p tcp -d {OTHER_IP} --dport {lock_port} -j ACCEPT"] if lock_port else []
    for t in ("iptables", "ip6tables"):
        rules += [f"{t} -A OUTPUT {own} -p tcp --syn -j REJECT --reject-with tcp-reset", f"{t} -A OUTPUT {own} -p udp -j REJECT"]
    return " && ".join(rules)
