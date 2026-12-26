"""External-call stubs for emulate (SPEC 9.6). Pure Python over a small machine interface (`Machine`), so the
semantics are unit-testable without Ghidra.

- semantic stubs actually move bytes (memcpy, strcpy, sprintf, ...) so an overflow happens in emulated memory
- source stubs (recv, read, getenv, ...) hand the hypothesis' input to the program
- observer stubs (system, popen, exec*, printf family) record their arguments for trigger detection
- functions that never return end the emulation (NORETURN; `error` only with a non-zero status)
- anything else returns 0 and is counted as unstubbed
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any, Protocol


class Machine(Protocol):
    def arg(self, i: int) -> int: ...
    def read(self, addr: int, n: int) -> bytes: ...
    def write(self, addr: int, data: bytes) -> None: ...
    def cstr(self, addr: int, limit: int = 4096) -> bytes: ...
    def put_word(self, addr: int, v: int) -> None: ...


class Env:
    """What stubs share during one emulation: the input, an allocation cursor and the observation log."""

    def __init__(self, input_bytes: bytes, input_addr: int, heap_addr: int):
        self.input = input_bytes
        self.input_addr = input_addr
        self.heap = heap_addr
        self.blocks: dict[int, int] = {}  # allocated address -> size
        self.shaky = False  # a value the emulation had to make up was used before
        self.unsure: set[int] = set()  # blocks whose size may come from such a value
        self.consumed = 0
        self.calls: list[dict[str, Any]] = []
        self.writes: list[tuple[int, int, str]] = []  # (addr, len, stub)
        self.unstubbed: dict[str, int] = {}
        self.abort: dict[str, Any] | None = None  # a fortified call found its destination too small: the program ends

    def alloc(self, n: int) -> int:
        n = min(n, 1 << 24)
        addr = self.heap
        self.heap += (n + 31) & ~15
        self.blocks[addr] = n
        if self.shaky or self.unstubbed:
            self.unsure.add(addr)
        return addr

    def note(self, name: str, **kw: Any) -> None:
        if len(self.calls) < 200:
            self.calls.append({"stub": name, **kw})


def _w(m: Machine, env: Env, name: str, addr: int, data: bytes) -> None:
    m.write(addr, data)
    env.writes.append((addr, len(data), name))


_FMT = re.compile(rb"%([-+ #0]*)(\*|\d*)(?:\.(\*|-?\d*))?(hh|h|ll|l|j|z|t)?([sdiuxXcp%])")


def format_c(m: Machine, fmt: bytes, first_arg: int) -> bytes:
    """Minimal printf: %s %d %i %u %x %X %c %p %% with flags, width and precision (also `*`), so that the output is as
    long as the real one. Widths are cut at 1 MiB."""
    out, i, last = bytearray(), first_arg, 0
    word = 8 * getattr(m, "ptr", 8)

    def take(bits: int, signed: bool = False) -> int:
        nonlocal i
        v = m.arg(i) & ((1 << bits) - 1)
        i += 1
        return v - (1 << bits) if signed and v >> (bits - 1) else v

    for mt in _FMT.finditer(fmt):
        out += fmt[last:mt.start()]
        last = mt.end()
        flags, width, prec, size, conv = mt.groups()
        if conv == b"%":
            out += b"%"
            continue
        w = take(32, True) if width == b"*" else int(width or 0)
        left = b"-" in flags or w < 0
        w = min(abs(w), 1 << 20)
        p = None if prec is None else take(32, True) if prec == b"*" else int(prec or 0)
        if p is not None:
            p = None if p < 0 else min(p, 1 << 20)  # a negative precision counts as none
        bits = {b"hh": 8, b"h": 16, None: 32}.get(size, word)
        sign = b""
        if conv == b"s":
            v = take(word)
            s = m.cstr(v) if p is None else m.cstr(v, p)[:p]
        elif conv == b"c":
            s = bytes([take(8)])
        else:
            if conv in b"di":
                n = take(bits, True)
                sign = b"-" if n < 0 else b"+" if b"+" in flags else b" " if b" " in flags else b""
                s = str(abs(n)).encode()
            else:
                n = take(word if conv == b"p" else bits)
                s = (str(n) if conv == b"u" else f"{n:X}" if conv == b"X" else f"{n:x}").encode()
                if conv == b"p" or (b"#" in flags and conv in b"xX" and n):
                    sign = b"0X" if conv == b"X" else b"0x"
            if p is not None:
                s = s.rjust(p, b"0")
            elif b"0" in flags and not left:
                s = s.rjust(w - len(sign), b"0")
        s = sign + s
        out += s.ljust(w) if left else s.rjust(w)
    out += fmt[last:]
    return bytes(out)


_SCAN = re.compile(rb"%(\*?)(\d*)(hh|h|ll|l|j|z|t)?(?:([diuxXosc%])|\[(\^?\]?[^\]]*)\])")


def scan_c(m: Machine, env: Env, name: str, text: bytes, fmt: bytes, first_arg: int) -> int:
    """Minimal sscanf: integers, %s, %c, %[...] with width, `*` and size. Returns the number of stored items."""
    pos, i, stored, at = 0, first_arg, 0, 0
    order = "little" if getattr(m, "little", True) else "big"

    def blank(p: int) -> int:
        while p < len(text) and text[p:p + 1].isspace():
            p += 1
        return p

    while at < len(fmt):
        mt = _SCAN.match(fmt, at)
        if mt is None:
            c = fmt[at:at + 1]
            at += 1
            if c.isspace():
                pos = blank(pos)
            elif text[pos:pos + 1] == c:
                pos += 1
            else:
                break
            continue
        at = mt.end()
        skip, width, size, conv, chars = mt.groups()
        if conv not in (b"c", None):
            pos = blank(pos)
        if pos >= len(text):
            return stored if stored or conv == b"%" else (1 << 32) - 1  # EOF before the first item
        w = int(width or 0)
        if conv == b"%":
            if text[pos:pos + 1] != b"%":
                break
            pos += 1
            continue
        if conv == b"c":
            val, end = text[pos:pos + (w or 1)], pos + (w or 1)
        elif conv in (b"s", None):
            if conv == b"s":
                pat = rb"\S"
            else:
                neg = chars.startswith(b"^")
                body = re.sub(rb"([\\\]\[^])", rb"\\\1", chars[1:] if neg else chars)
                pat = b"[" + (b"^" if neg else b"") + body + b"]"
            got = re.compile(pat + (b"{1,%d}" % w if w else b"+"), re.DOTALL).match(text, pos)
            if got is None:
                break
            val, end = got.group() + b"\0", got.end()
        else:
            base = {b"x": 16, b"X": 16, b"o": 8, b"i": 0}.get(conv, 10)
            digits = {16: rb"(?:0[xX])?[0-9a-fA-F]+", 8: rb"[0-7]+",
                      0: rb"0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*"}.get(base, rb"\d+")
            got = re.compile(rb"([+-]?)(" + digits + rb")").match(text[: pos + w] if w else text, pos)
            if got is None:
                break
            num = got.group(2)
            n = int(num, 8 if base == 0 and num[:1] == b"0" and num[1:2] not in (b"x", b"X") else base)
            n = -n if got.group(1) == b"-" else n
            nbytes = {b"hh": 1, b"h": 2, None: 4, b"ll": 8, b"j": 8}.get(size, getattr(m, "ptr", 8))
            val, end = (n & ((1 << (8 * nbytes)) - 1)).to_bytes(nbytes, order), got.end()
        pos = end
        if not skip:
            _w(m, env, name, m.arg(i), val)
            i += 1
            stored += 1
    return stored


# ---- stubs: (machine, env) -> return value ----------------------------------------------------------------------------
def s_memcpy(m: Machine, env: Env) -> int:
    dst, src, n = m.arg(0), m.arg(1), m.arg(2)
    n = min(n, 1 << 20)
    _w(m, env, "memcpy", dst, m.read(src, n))
    env.note("memcpy", dst=dst, n=n)
    return dst


def s_strcpy(m: Machine, env: Env) -> int:
    dst, src = m.arg(0), m.arg(1)
    data = m.cstr(src) + b"\0"
    _w(m, env, "strcpy", dst, data)
    env.note("strcpy", dst=dst, n=len(data))
    return dst


def s_strncpy(m: Machine, env: Env) -> int:
    dst, src, n = m.arg(0), m.arg(1), min(m.arg(2), 1 << 20)
    data = m.cstr(src, n)[:n]
    _w(m, env, "strncpy", dst, data + b"\0" * (n - len(data)))
    return dst


def s_strcat(m: Machine, env: Env) -> int:
    dst, src = m.arg(0), m.arg(1)
    base = m.cstr(dst)
    data = m.cstr(src) + b"\0"
    _w(m, env, "strcat", dst + len(base), data)
    env.note("strcat", dst=dst, n=len(base) + len(data))
    return dst


def s_strncat(m: Machine, env: Env) -> int:
    dst, src, n = m.arg(0), m.arg(1), m.arg(2)
    base = m.cstr(dst)
    _w(m, env, "strncat", dst + len(base), m.cstr(src, n)[:n] + b"\0")
    return dst


def _strl(name: str) -> Callable[[Machine, Env], int]:
    def stub(m: Machine, env: Env) -> int:
        dst, src, n = m.arg(0), m.cstr(m.arg(1)), m.arg(2)
        had = min(len(m.cstr(dst)), n) if name == "strlcat" else 0
        if had < n:
            _w(m, env, name, dst + had, src[: n - had - 1] + b"\0")
        env.note(name, dst=dst, n=min(had + len(src) + 1, n))
        return had + len(src)
    return stub


def s_sscanf(m: Machine, env: Env) -> int:
    got = scan_c(m, env, "sscanf", m.cstr(m.arg(0)), m.cstr(m.arg(1)), 2)
    env.note("sscanf", n=got)
    return got


def _fortified(name: str, stub: Callable[[Machine, Env], int], size_arg: int,
               need: Callable[[Machine], int]) -> Callable[[Machine, Env], int]:
    """glibc's `_chk` variant: when more is written than the destination holds, the program aborts instead."""
    def checked(m: Machine, env: Env) -> int:
        want, size = need(m), m.arg(size_arg)
        if want > size:
            env.abort = {"by": name, "need": want, "size": size}
            env.note(name, dst=m.arg(0), n=want, size=size)
            return 0
        return stub(m, env)
    return checked


def _sprintf(name: str, fmt_arg: int) -> Callable[[Machine, Env], int]:
    def stub(m: Machine, env: Env) -> int:
        dst, fmt_ptr = m.arg(0), m.arg(fmt_arg)
        out = format_c(m, m.cstr(fmt_ptr), fmt_arg + 1)
        _w(m, env, name, dst, out + b"\0")
        env.note(name, dst=dst, n=len(out) + 1, fmt_ptr=fmt_ptr)
        return len(out)
    return stub


def _snprintf(name: str, fmt_arg: int) -> Callable[[Machine, Env], int]:
    def stub(m: Machine, env: Env) -> int:
        dst, n, fmt_ptr = m.arg(0), m.arg(1), m.arg(fmt_arg)
        out = format_c(m, m.cstr(fmt_ptr), fmt_arg + 1)
        if n:
            _w(m, env, name, dst, out[: max(0, n - 1)] + b"\0")
        env.note(name, dst=dst, n=min(len(out) + 1, n), fmt_ptr=fmt_ptr)
        return len(out)
    return stub


# the fortified variants carry a flag and the object size before the format
s_sprintf, s_sprintf_chk = _sprintf("sprintf", 1), _sprintf("__sprintf_chk", 3)  # (dst, flag, size, fmt, ...)
s_snprintf, s_snprintf_chk = _snprintf("snprintf", 2), _snprintf("__snprintf_chk", 4)  # (dst, n, flag, size, fmt, ...)


def s_memset(m: Machine, env: Env) -> int:
    dst, c, n = m.arg(0), m.arg(1), min(m.arg(2), 1 << 20)
    _w(m, env, "memset", dst, bytes([c & 0xFF]) * n)
    return dst


def s_strlen(m: Machine, env: Env) -> int:
    return len(m.cstr(m.arg(0)))


def s_strcmp(m: Machine, env: Env) -> int:
    a, b = m.cstr(m.arg(0)), m.cstr(m.arg(1))
    return 0 if a == b else (1 if a > b else (1 << 32) - 1)


def s_strncmp(m: Machine, env: Env) -> int:
    n = m.arg(2)
    a, b = m.cstr(m.arg(0), n)[:n], m.cstr(m.arg(1), n)[:n]
    return 0 if a == b else (1 if a > b else (1 << 32) - 1)


def s_strstr(m: Machine, env: Env) -> int:
    hay_ptr = m.arg(0)
    hay, needle = m.cstr(hay_ptr), m.cstr(m.arg(1))
    i = hay.find(needle)
    return 0 if i < 0 else hay_ptr + i


def s_atoi(m: Machine, env: Env) -> int:
    mt = re.match(rb"\s*(-?\d+)", m.cstr(m.arg(0)))
    return int(mt.group(1)) & 0xFFFFFFFF if mt else 0


def _feed(m: Machine, env: Env, name: str, buf: int, n: int) -> int:
    chunk = env.input[env.consumed: env.consumed + n]
    env.consumed += len(chunk)
    if chunk:
        _w(m, env, name, buf, chunk)
    env.note(name, buf=buf, n=len(chunk))
    return len(chunk)


def s_recv(m: Machine, env: Env) -> int:
    return _recv(m, env, m.arg(3))


def s_recv_chk(m: Machine, env: Env) -> int:
    return _recv(m, env, m.arg(4))  # (fd, buf, n, buflen, flags)


def _recv(m: Machine, env: Env, flags: int) -> int:
    at = env.consumed
    got = _feed(m, env, "recv", m.arg(1), m.arg(2))
    if flags & 2:  # MSG_PEEK: the same bytes come again
        env.consumed = at
    return got


def s_read(m: Machine, env: Env) -> int:
    return _feed(m, env, "read", m.arg(1), m.arg(2))


def s_fread(m: Machine, env: Env) -> int:
    return _feed(m, env, "fread", m.arg(0), m.arg(1) * m.arg(2))


def s_fgets(m: Machine, env: Env) -> int:
    buf, n = m.arg(0), m.arg(1)
    got = _feed(m, env, "fgets", buf, max(0, n - 1))
    if got:
        m.write(buf + got, b"\0")
    return buf if got else 0


def s_getenv(m: Machine, env: Env) -> int:
    env.note("getenv", var=m.cstr(m.arg(0)).decode("latin1"))
    return env.input_addr  # the input sits there, NUL-terminated


def _observe(name: str, idx: int) -> Callable[[Machine, Env], int]:
    def stub(m: Machine, env: Env) -> int:
        ptr = m.arg(idx)
        env.note(name, arg_ptr=ptr, arg=m.cstr(ptr, 1024).decode("latin1"))
        return 0
    return stub


def s_malloc(m: Machine, env: Env) -> int:
    return env.alloc(m.arg(0))


def s_calloc(m: Machine, env: Env) -> int:
    n = min(m.arg(0) * m.arg(1), 1 << 24)
    addr = env.alloc(n)
    m.write(addr, b"\0" * n)
    return addr


def s_realloc(m: Machine, env: Env) -> int:
    old, n = m.arg(0), m.arg(1)
    new = env.alloc(n)
    if old:
        m.write(new, m.read(old, min(env.blocks.get(old, 0), n, 1 << 24)))
    return new


def _dup(m: Machine, env: Env, data: bytes) -> int:
    addr = env.alloc(len(data) + 1)
    m.write(addr, data + b"\0")
    return addr


def s_strdup(m: Machine, env: Env) -> int:
    return _dup(m, env, m.cstr(m.arg(0)))


def s_strndup(m: Machine, env: Env) -> int:
    n = m.arg(1)
    return _dup(m, env, m.cstr(m.arg(0), min(n, 4096))[:n])


def s_memchr(m: Machine, env: Env) -> int:
    ptr, c, n = m.arg(0), m.arg(1), min(m.arg(2), 1 << 20)
    i = m.read(ptr, n).find(bytes([c & 0xFF]))
    return 0 if i < 0 else ptr + i


def s_strchr(m: Machine, env: Env) -> int:
    ptr, c = m.arg(0), m.arg(1)
    i = (m.cstr(ptr) + b"\0").find(bytes([c & 0xFF]))
    return 0 if i < 0 else ptr + i


def _strto(bits: int | None, signed: bool) -> Callable[[Machine, Env], int]:
    """strtol family. `bits` None is the target's long, which is as wide as a pointer on the ELF targets here."""
    def stub(m: Machine, env: Env) -> int:
        ptr, end, base = m.arg(0), m.arg(1), m.arg(2) & 0xFFFFFFFF
        width = bits or 8 * getattr(m, "ptr", 8)
        s = m.cstr(ptr)
        mt = re.match(rb"[ \t\n\v\f\r]*([+-]?)", s)
        pos, neg = mt.end(), mt.group(1) == b"-"
        if base in (0, 16) and re.match(rb"0[xX][0-9a-fA-F]", s[pos:]):
            pos, base = pos + 2, 16
        elif base == 0:
            base = 8 if s[pos:pos + 1] == b"0" else 10
        v, start = 0, pos
        while pos < len(s) and s[pos:pos + 1].isalnum() and int(s[pos:pos + 1], 36) < base:
            v = v * base + int(s[pos:pos + 1], 36)
            pos += 1
        if end:
            m.put_word(end, ptr + (pos if pos > start else 0))
        if signed:
            v = max(-(1 << (width - 1)), min(-v if neg else v, (1 << (width - 1)) - 1))
        else:
            v = (1 << width) - 1 if v >> width else (-v if neg else v)
        return v & ((1 << width) - 1)
    return stub


def s_accept(m: Machine, env: Env) -> int:
    return 4


def s_socket(m: Machine, env: Env) -> int:
    return 3


STUBS: dict[str, Callable[[Machine, Env], int]] = {
    "memcpy": s_memcpy, "memmove": s_memcpy,
    **{n: _fortified(n, s_memcpy, 3, lambda m: m.arg(2)) for n in ("__memcpy_chk", "__memmove_chk")},
    "strcpy": s_strcpy, "stpcpy": s_strcpy, "strncpy": s_strncpy, "strlcpy": _strl("strlcpy"), "strlcat": _strl("strlcat"),
    "__strcpy_chk": _fortified("__strcpy_chk", s_strcpy, 2, lambda m: len(m.cstr(m.arg(1))) + 1),
    "strcat": s_strcat, "strncat": s_strncat,
    "__strcat_chk": _fortified("__strcat_chk", s_strcat, 2, lambda m: len(m.cstr(m.arg(0))) + len(m.cstr(m.arg(1))) + 1),
    "sprintf": s_sprintf, "snprintf": s_snprintf,
    "__sprintf_chk": _fortified("__sprintf_chk", s_sprintf_chk, 2, lambda m: len(format_c(m, m.cstr(m.arg(3)), 4)) + 1),
    "__snprintf_chk": _fortified("__snprintf_chk", s_snprintf_chk, 3, lambda m: m.arg(1)),
    **{n: s_sscanf for n in ("sscanf", "__isoc99_sscanf", "__isoc23_sscanf")},
    "memset": s_memset, "strlen": s_strlen, "strcmp": s_strcmp, "strncmp": s_strncmp, "strstr": s_strstr,
    "atoi": s_atoi,
    "recv": s_recv, "recvfrom": s_recv, "read": s_read,
    "__recv_chk": _fortified("__recv_chk", s_recv_chk, 3, lambda m: m.arg(2)),
    "__read_chk": _fortified("__read_chk", s_read, 3, lambda m: m.arg(2)),
    "fread": s_fread, "fgets": s_fgets,
    "getenv": s_getenv, "secure_getenv": s_getenv, "nvram_get": s_getenv, "nvram_safe_get": s_getenv,
    "accept": s_accept, "socket": s_socket, "malloc": s_malloc, "calloc": s_calloc,
    "realloc": s_realloc, "strdup": s_strdup, "strndup": s_strndup, "memchr": s_memchr, "strchr": s_strchr,
    **{p + n: _strto(b, sg) for p in ("", "__isoc23_")
       for n, b, sg in (("strtol", None, True), ("strtoul", None, False), ("strtoll", 64, True), ("strtoull", 64, False))},
    "system": _observe("system", 0), "popen": _observe("popen", 0), "execl": _observe("execl", 0),
    "execlp": _observe("execlp", 0), "execv": _observe("execv", 0), "execvp": _observe("execvp", 0),
    "execve": _observe("execve", 0),
    "printf": _observe("printf", 0), "fprintf": _observe("fprintf", 1), "syslog": _observe("syslog", 1),
    "__printf_chk": _observe("__printf_chk", 1), "__fprintf_chk": _observe("__fprintf_chk", 2),
    "__syslog_chk": _observe("__syslog_chk", 2),
    "puts": lambda m, env: 0, "send": lambda m, env: m.arg(2), "close": lambda m, env: 0,
}
# calls that are harmless to skip (return 0) and do not count against max_unstubbed
BENIGN = {"bind", "listen", "setsockopt", "htons", "htonl", "perror", "free",
          "__libc_start_main", "__gmon_start__", "__cxa_finalize", "_ITM_registerTMCloneTable",
          "_ITM_deregisterTMCloneTable", "fflush", "signal", "sleep", "usleep",
          "vsyslog", "__vsyslog_chk", "openlog", "closelog"}
# calls that end the program: going on would run code the real program never reaches
NORETURN = {"exit", "_exit", "_Exit", "abort", "__stack_chk_fail", "__chk_fail", "__fortify_fail", "__assert_fail",
            "err", "errx", "verr", "verrx", "longjmp", "siglongjmp", "__longjmp_chk"}


def ends_program(m: Machine, name: str) -> bool:
    return name in NORETURN or (name in ("error", "error_at_line") and m.arg(0) & 0xFFFFFFFF != 0)


OBSERVERS = {"system", "popen", "execl", "execlp", "execv", "execvp", "execve"}
FMT_OBSERVERS = {"printf", "fprintf", "syslog", "__printf_chk", "__fprintf_chk", "__syslog_chk",
                 "sprintf", "snprintf", "__sprintf_chk", "__snprintf_chk"}
