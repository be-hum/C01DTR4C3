"""Nonces and markers (SPEC 11.5). Everything here runs on the host; nothing inside the sandbox judges.

A marker counts only when it matches the nonce issued for *that* execution, so a value carried over from an
earlier attempt (a stale nonce) can never match.
"""
from __future__ import annotations

import re
import secrets
from typing import Any

MARKER_TYPES = ("pc_control", "mem_write", "cmd_exec", "goal", "mem_read", "rights", "change", "crash")
# These show control over the target, not yet what an attacker has from it (SPEC 11.6)
STEPS = {"pc_control": "execution_controlled", "mem_write": "memory_written"}

PC_BASE_64 = 0x0000133700000000
PC_MASK_64 = 0xFFFFFFF0
PC_BASE_32 = 0x5A000000
PC_MASK_32 = 0x00FFFFFC


def new_nonce() -> str:
    """8 hex chars, fresh for every execution (D-13)."""
    return secrets.token_hex(4)


def new_secret() -> str:
    """64 random bits as text: long enough not to be guessed, short enough to fit where a password fits."""
    return secrets.token_hex(8)


def derive_pc(nonce: str, bits: int) -> int:
    """An address no loader maps, chosen by the nonce: control of PC shows as PC == this value."""
    n = int(nonce, 16)
    if bits == 64:
        return PC_BASE_64 | (n & PC_MASK_64)
    return PC_BASE_32 | (n & PC_MASK_32)


def mem_value(nonce: str, endian: str) -> bytes:
    """mem_write marker: the nonce's 4 bytes in the target's byte order."""
    return int(nonce, 16).to_bytes(4, "big" if endian == "be" else "little")


def is_mapped(addr: int, maps: list[list[Any]] | None) -> bool | None:
    """None when the maps could not be read (then the unmapped-check cannot pass)."""
    if maps is None:
        return None
    return any(int(m[0]) <= addr < int(m[1]) for m in maps)


def _crash(ev: dict[str, Any]) -> dict[str, Any] | None:
    return ev.get("crash")


def pc_hit(ev: dict[str, Any], value: int) -> bool:
    """Crash PC == value, or the faulting instruction is a return whose popped word is the value (x86_64 refuses
    to load a bad PC and faults on the ret itself)."""
    c = _crash(ev)
    if not c:
        return False
    if c.get("pc") == value:
        return True
    insn = (c.get("insn") or "").split()
    return bool(insn) and insn[0] in ("ret", "retq") and c.get("sp_word") == value


def marker_ok(ev: dict[str, Any], marker_type: str, nonce: str, *, bits: int, endian: str) -> bool:
    """Did this execution show the marker for its own nonce?"""
    if marker_type == "pc_control":
        return pc_hit(ev, derive_pc(nonce, bits))
    if marker_type == "cmd_exec":
        return nonce in (ev.get("marker_files") or [])
    if marker_type == "mem_write":
        want = mem_value(nonce, endian).hex()
        return any(h.get("value") == want for h in ev.get("mem_hits") or [])
    if marker_type == "goal":
        return (ev.get("loot") or {}).get("got_goal") is True
    if marker_type == "mem_read":
        return ((ev.get("loot") or {}).get("address") or {}).get("ok") is True
    if marker_type == "rights":
        return bool(gained(ev))
    if marker_type == "change":
        return bool(ev.get("changed"))
    if marker_type == "crash":
        return bool(ev.get("crash"))
    raise ValueError(marker_type)


def marker_any(ev: dict[str, Any], marker_type: str, nonces: list[str], *, bits: int, endian: str) -> bool:
    """Benign check: any marker at all (for any nonce of the attempt, or any file in the marker dir)."""
    if marker_type == "cmd_exec" and ev.get("marker_files"):
        return True
    if marker_type == "goal":  # a normal use that breaks off, or already gives the secret away, is no comparison
        return bool((ev.get("loot") or {}).get("got_secret") or ev.get("crash") or (ev.get("poc") or {}).get("exit") != 0
                    or marker_ok(ev, marker_type, "", bits=bits, endian=endian))
    if marker_type in ("mem_read", "rights", "change"):
        return bool(ev.get("crash") or (ev.get("poc") or {}).get("exit") != 0 or marker_ok(ev, marker_type, "", bits=bits, endian=endian))
    return any(marker_ok(ev, marker_type, n, bits=bits, endian=endian) for n in nonces)


def controlled(ev: dict[str, Any], marker_type: str, nonce: str, *, bits: int) -> bool:
    """Per-run part of condition 3: the observed value is not something the loader or the PoC could provide."""
    if marker_type == "pc_control":
        return is_mapped(derive_pc(nonce, bits), (_crash(ev) or {}).get("maps")) is False
    if marker_type == "cmd_exec":
        return ev.get("marker_dir_empty_before") is True and by_command(ev, nonce)
    if marker_type == "mem_write":
        return any(h.get("by_target") for h in ev.get("mem_hits") or [])
    if marker_type == "goal":
        return bool((ev.get("loot") or {}).get("goal"))  # made up by vh for this execution; the PoC is not told it
    if marker_type == "mem_read":
        return True  # that the address is a new one in every execution takes two of them: moved()
    if marker_type in ("rights", "change"):
        return True  # the kernel's word, or this execution's nonce in a place only the target can write
    if marker_type == "crash":
        return False  # a crash shows no control, whatever else holds
    raise ValueError(marker_type)


ASLR_LOW, READABLE_MAX = 1 << 32, 1 << 32


def address(text: bytes, maps: list[list[Any]] | None) -> dict[str, Any]:
    """Is this an address of the running target that nobody outside can know? Below 4 GB lie fixed programs and the heap next to
    them, and with more than 4 GB mapped a guess gets likely: neither counts."""
    try:
        a = int(text.strip()[:40], 16)
    except ValueError:
        return {"value": None, "ok": False}
    hit = next((m for m in maps or [] if int(m[0]) <= a < int(m[1]) and "r" in m[2]), None)
    size = sum(int(m[1]) - int(m[0]) for m in maps or [] if "r" in m[2])
    return {"value": hex(a), "ok": bool(hit) and a >= ASLR_LOW and size <= READABLE_MAX,
            **({"region": [int(hit[0]), int(hit[1]), hit[3]]} if hit else {})}


def moved(runs: list[dict[str, Any]]) -> bool:
    """The region that each address lies in was somewhere else in the other execution."""
    at = [((r.get("loot") or {}).get("address") or {}).get("region") for r in runs]
    return all(at) and all(int(m[0]) != x[0] for i, x in enumerate(at) for k, r in enumerate(runs) if k != i for m in r.get("maps") or [])


def by_normal_use(ev: dict[str, Any], marker_type: str) -> bool:
    """Did the client that only uses normal functions get what the PoC is praised for?"""
    if marker_type in ("rights", "change"):
        return marker_ok(ev, marker_type, "", bits=64, endian="le")
    got = ev.get("loot") or {}
    return bool((got.get("address") or {}).get("ok") if marker_type == "mem_read" else got.get("got_secret") or got.get("got_goal"))


def gained(ev: dict[str, Any]) -> list[dict[str, Any]]:
    """Programs that knocked at vh's door with another user's or group's rights than the attacker's. The target itself does not
    count, it has those rights anyway, and neither does a program that the scenario brought along."""
    me = ev.get("attacker") or {}
    own = {(ev.get("launch_used") or {}).get("argv", [""])[0]}
    return [d for d in ev.get("door") or [] if me and (d["uid"], d["gid"]) != (me["uid"], me["gid"]) and d["exec"] not in own and not d.get("made")]


def by_command(ev: dict[str, Any], nonce: str) -> bool:
    """A program the target started had the nonce on its command line. A file alone may be an ordinary upload."""
    return any(nonce in a for c in ev.get("commands") or [] if not c.get("made") for a in c.get("argv") or [])


# -- short of a marker: did the target do something from which a dangerous action is possible? ---------------------
LOW = 0x10000  # addresses below this come from a NULL pointer plus an offset
STACK_GAP = 1 << 20
SMASHED = re.compile(r"^\*\*\* stack smashing detected \*\*\*", re.MULTILINE)
HEAP = re.compile(r"^(?:free\(\): |malloc\(\): |realloc\(\): |munmap_chunk\(\): |malloc_consolidate\(\): |corrupted |"
                  r"double free or corruption)", re.MULTILINE)
X86_WRITES = re.compile(r"^(?:rep[a-z]* )?(?:mov|vmov|stos|add|sub|and|or|xor|inc|dec|xchg|set|not|neg|xadd|cmpxchg)")
ARM_WRITES = re.compile(r"^(?:st[rmp]|vst|sw\b|sh\b|sb\b|sd\b)")
# defects that end in a write past the memory, a format or a command: what the emulation can see (nodes/emulate.py)
WRITE_CWE = {f"CWE-{n}" for n in (77, 78, 88, 119, 120, 121, 122, 123, 124, 129, 130, 131, 134, 170, 190, 191, 193, 680, 787, 788, 805,
                                  806, 823)}


def _writes(insn: str) -> bool:
    """Does the faulting instruction store to memory? AT&T order for x86: the destination comes last."""
    if ARM_WRITES.match(insn):
        return True
    return bool(X86_WRITES.match(insn)) and insn.split(" <")[0].split("#")[0].rstrip().endswith(")")


def danger(ev: dict[str, Any], nonce: str, *, cwe: str | None = None, launch: dict[str, Any] | None = None) -> str | None:
    """What this run shows beyond a plain crash (SPEC 11.6). A NULL dereference, an assertion, endless recursion and a
    write that a check stopped in time (`buffer overflow detected`) show nothing here."""
    c = _crash(ev) or {}
    maps, pc, sp, fault, err = c.get("maps"), c.get("pc"), c.get("sp"), c.get("fault_addr"), ev.get("stderr_tail") or ""
    insn = c.get("insn") or ""
    if c.get("signal") == "SIGABRT":
        if SMASHED.search(err):
            return "stack_overwritten"
        if HEAP.search(err):
            return "heap_corrupted"
    if c.get("signal") in ("SIGSEGV", "SIGBUS", "SIGILL") and maps:
        if pc is not None and pc >= LOW and not is_mapped(pc, maps):
            return "jump_to_bad_address"
        word = c.get("sp_word")
        if insn.split()[:1] in (["ret"], ["retq"]) and word is not None and word >= LOW and not is_mapped(word, maps):
            return "jump_to_bad_address"
        if fault is not None and fault >= LOW and _writes(insn) and not is_mapped(fault, maps):
            stack = next((m for m in maps if sp is not None and int(m[0]) <= sp < int(m[1])), None)
            if stack and not 0 <= int(stack[0]) - fault < STACK_GAP:  # else the stack simply ran out
                return "write_to_bad_address"
    if cwe and cwe not in WRITE_CWE and nonce in (ev.get("marker_files") or []) and not _opens_marker_dir(launch or {}):
        return "file_written_outside"
    if (ev.get("loot") or {}).get("got_secret"):
        return "secret_leaked"
    return None


def _opens_marker_dir(launch: dict[str, Any]) -> bool:
    """The launch itself hands the target the marker folder (or the whole file system)."""
    words = [w for v in [*(launch.get("argv") or [])[1:], *(launch.get("env") or {}).values()] for w in re.split(r"[=,:;\s]", v)]
    return any(w == "/" or DIR in w for w in words)


DIR = "/snitch_marker"  # where the target leaves a cmd_exec marker
RULES_TEXT = """\
Markers (checked by vh on the host, never by the PoC):
- Read the nonce from env SNITCH_NONCE (8 hex chars). It changes on every execution; never hard-code it.
- pc_control: make the target jump to SNITCH_PC (also given as hex in env). Derivation:
  64-bit 0x0000133700000000 | (nonce & 0xfffffff0); 32-bit 0x5a000000 | (nonce & 0x00fffffc).
- cmd_exec: make the target *run a command* that creates the file /snitch_marker/<nonce>, e.g. `touch /snitch_marker/<nonce>`.
  vh watches which programs the target starts: a file the target writes itself (an upload, a log) does not count.
- mem_write: make the target write the nonce's 4 bytes (target byte order) to marker.addr.
- goal: bring back GOAL, the value the attacker of your scenario is after (set_scene). Write SECRET, as you got it from the
  target, to /out/secret and GOAL to /out/goal. vh compares both with what it planted for this execution.
  Before `confirmed`, another agent that knows every name in your environment but not your finding tries to get both with the
  target's normal functions. What it can get proves nothing.
- mem_read: the target gives away memory that no answer may contain. Write one address of the running target, as you read it from
  its memory, to /out/address as 0x... (tcp, x86_64). It moves in every execution (ASLR is on for this marker, so no other address
  is known either), and vh compares it with where the target's memory really is. Addresses below 4 GB do not count: a program
  linked to a fixed place and its heap lie there, so take one of a library, the stack or a large mapping. For targets where
  anyone may read any value.
- rights: a command of yours runs with another user's rights (channel `local` only). Let it run `/snitch/prove $SNITCH_NONCE`, or
  connect to the unix socket SNITCH_DOOR itself and send the nonce and a newline: vh asks the kernel which user is there. A shell
  may give up rights that are only effective (uid 1000, euid 0); take them on fully first. `goal` fits when you get to read what
  only the other user may read.
- change: SNITCH_NONCE stands in one of the scene's `guarded` places, as content or as a file name, where the attacker may not write.
- crash: the target dies, for defects whose whole effect is that the service is gone. Ends as `crash_only`.
- pc_control and mem_write are steps: they show control, not yet what the attacker has from it, and give `danger_possible`.
- benign must use the same launch and must not produce any marker.
Grades: `confirmed` = a marker that is a result. `danger_possible` = one of the two steps, or no marker, but both trigger runs (and not benign) show that a dangerous
action is possible: the stack protector or the allocator found overwritten memory, the target jumped to or wrote to a bad
address, (path defects) wrote a file outside what its launch opens, or SECRET came back but was not used to reach GOAL. `crash_only` = it dies, nothing more is shown.
"""
