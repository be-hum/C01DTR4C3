"""Does input reach what makes a sink dangerous (SPEC 9.3)? A hint for the order of the queue, never a reason to drop.

For each marked sink the backward slice of its deciding argument (the length of memcpy, the text of strcpy, the format of
printf, ...) is followed to where the value comes from:
- `input`: it reaches a marked source: its return value, a buffer or global it fills, or main's arguments;
- `fixed`: every end of the slice is a constant;
- `inside`: `memmove(p, p + n, strlen(p))` closes a gap in a string and cannot leave it;
- `unknown`: anything else. Slices often break off (memory, function pointers), so this says nothing about the program.
`by` lists the sources that were reached, `by_kind` the most exposed kind among them: a length from the network weighs
more than one from an environment variable.

Where the deciding argument is a length, `checked` says whether it is compared with a limit on every way to the call, or
whether the destination was allocated from the same length (`malloc(n + 1)`, then `memcpy(.., n)`). `__memcpy_chk` and
its like compare it themselves. It does not say that the limit or the allocation is right.
"""
from __future__ import annotations

from collections import deque
from typing import Any, Callable

from vh.nodes.safe_sinks import FMT, PATH, SNPRINTF

Op = Callable[..., Any]
ALL = -1  # every argument from the position before it on

# callee -> positions of the arguments that decide; a trailing ALL means "and all after"
KEY: dict[str, tuple[int, ...]] = {
    **{n: (p,) for n, p in FMT.items()}, **PATH, SNPRINTF: (4,), "snprintf": (2,), "vsnprintf": (2,), "__vsnprintf_chk": (4,),
    **dict.fromkeys(("memcpy", "memmove", "__memcpy_chk", "__memmove_chk", "strncpy", "strncat", "__strncpy_chk",
                     "__strncat_chk"), (2,)),
    **dict.fromkeys(("strcpy", "stpcpy", "strcat", "__strcpy_chk", "__strcat_chk"), (1,)),
    "sprintf": (1, ALL), "vsprintf": (1, 2), "__sprintf_chk": (3, ALL), "__vsprintf_chk": (3, 4),
    **dict.fromkeys(("sscanf", "__isoc99_sscanf", "__isoc23_sscanf"), (0,)),
    **dict.fromkeys(("system", "popen", "doSystemCmd", "twsystem"), (0,)),
    **dict.fromkeys(("execve", "execv", "execvp", "execl", "execlp", "execle"), (0, 1)),
}
# library functions whose result is computed from these arguments: the slice goes on there
THROUGH: dict[str, tuple[int, ...]] = {
    **dict.fromkeys(("strlen", "atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull", "ntohs", "ntohl", "htons",
                     "htonl", "strdup", "__strdup", "strndup", "strchr", "strrchr", "strstr", "strpbrk", "memchr", "strtok",
                     "basename", "dirname", "toupper", "tolower", "abs", "strchrnul", "rawmemchr", "strspn", "strcspn"), (0,)),
    "strnlen": (0, 1),
}
LENGTH: dict[str, int] = {n: 2 for n in ("memcpy", "memmove", "__memcpy_chk", "__memmove_chk", "strncpy", "strncat",
                                       "__strncpy_chk", "__strncat_chk")}
LIMITS = ("INT_LESS", "INT_SLESS", "INT_LESSEQUAL", "INT_SLESSEQUAL")  # `== 0` limits nothing
ALLOC = {"malloc": (0,), "calloc": (0, 1), "realloc": (1,), "reallocarray": (1, 2)}
ALLOC_WRAPPER_CALLS = 3  # a function that calls an allocator and makes no more calls than this may be xmalloc
MAX_CALLS = 24  # calls looked at for one sink
FILL_DEPTH = 3  # how many calls that fill a buffer are followed one after the other


class Flow:
    def __init__(self, op: Op, callgraph: list[dict[str, Any]], sources: list[dict[str, Any]]):
        self.op = op
        self.by_caller: dict[str, list[dict[str, Any]]] = {}
        self.by_site: dict[str, dict[str, Any]] = {}
        for e in callgraph:
            if e["kind"] != "indirect":
                self.by_caller.setdefault(e["caller"], []).append(e)
                self.by_site.setdefault(e["site"], e)
        self._args: dict[str, list[dict[str, Any]]] = {}
        self._slices: dict[tuple[str, int], dict[str, Any] | None] = {}
        self.targets: dict[tuple, str] = {}
        self.kind: dict[str, str] = {}
        for s in sources:
            name = f"{s['rule']}@{s['site']}"
            self.kind[name] = s["kind"]
            if s["kind"] == "argv":
                self.targets.setdefault(("param_top", s["fn"], 1), name)
                continue
            self.targets.setdefault(("call_ret", s["site"]), name)
            for a in self.args(s["site"]):
                key = _place(a, s["fn"])
                if key:
                    self.targets.setdefault(key, name)

    def args(self, site: str) -> list[dict[str, Any]]:
        if site not in self._args:
            try:
                self._args[site] = self.op("callsite_args", site=site)
            except Exception:  # noqa: BLE001 - a call we cannot read is not followed
                self._args[site] = []
        return self._args[site]

    def slice(self, site: str, index: int) -> dict[str, Any] | None:
        if (site, index) not in self._slices:
            try:
                self._slices[(site, index)] = self.op("slice_back", site=site, arg_index=index)
            except Exception:  # noqa: BLE001 - unreadable: unknown
                self._slices[(site, index)] = None
        return self._slices[(site, index)]

    def judge(self, site: str, positions: list[int]) -> dict[str, Any]:
        work = deque((site, i, 0) for i in positions)
        seen: set[tuple[str, int]] = set()
        by: set[str] = set()
        fixed = bool(work)
        while work and len(seen) < MAX_CALLS:
            at, i, depth = work.popleft()
            if (at, i) in seen:
                continue
            seen.add((at, i))
            sl = self.slice(at, i)
            if sl is None:
                fixed = False
                continue
            fixed = fixed and sl["complete"] and all(r["kind"] == "const" for r in sl["reaches"])
            for r in sl["reaches"]:
                key = ("call_ret", r.get("site")) if r["kind"] == "call_ret" else \
                    ("param_top", r["fn"], r.get("index")) if r["kind"] == "param_top" else \
                    ("stack_local", r["fn"], r.get("offset")) if r["kind"] == "stack_local" else \
                    ("global", r.get("addr")) if r["kind"] == "global" else None
                if key in self.targets:
                    by.add(self.targets[key])
                elif r["kind"] == "call_ret":
                    name = (self.by_site.get(r.get("site") or "") or {}).get("callee_name")
                    work.extend((r["site"], j, depth) for j in THROUGH.get(name or "", ()))
                elif r["kind"] == "stack_local" and depth < FILL_DEPTH:
                    work.extend((s, j, depth + 1) for s, j in self._fills(key, r["fn"], at))
        return {"flow": "input" if by else "fixed" if fixed and not work else "unknown", **({"by": sorted(by)} if by else {})}

    def sized(self, site: str, length: int) -> bool:
        """Was the destination allocated from what the length is made of?"""
        def parts(at: str, i: int) -> set[tuple]:
            return {(r["kind"], r.get("site") or r.get("at")) for r in (self.slice(at, i) or {"reaches": []})["reaches"]
                    if r["kind"] in ("call_ret", "load")}

        want = parts(site, length)
        for kind, at in parts(site, 0) if want else ():
            e = self.by_site.get(at) if kind == "call_ret" else None
            if e is None:
                continue
            args = ALLOC.get(e.get("callee_name") or "", ())
            inner = self.by_caller.get(e.get("callee") or "", [])
            if not args and len(inner) <= ALLOC_WRAPPER_CALLS and any(x.get("callee_name") in ALLOC for x in inner):
                args = tuple(a["index"] for a in self.args(at))
            if any(want & parts(at, i) for i in args):
                return True
        return False

    def _fills(self, key: tuple | None, fn: str, but: str) -> list[tuple[str, int]]:
        """Other arguments of the calls in `fn` that also get the address of this buffer: they may be what fills it."""
        out = []
        for e in self.by_caller.get(fn, []):
            args = self.args(e["site"]) if e["site"] != but else []
            if any(_place(a, fn) == key for a in args):
                out += [(e["site"], a["index"]) for a in args if a["origin"] != "const" and _place(a, fn) != key]
        return out


def _place(arg: dict[str, Any], fn: str) -> tuple | None:
    if arg["origin"] == "stack_local":
        return ("stack_local", fn, arg.get("offset"))
    return ("global", arg.get("addr")) if arg["origin"] == "global" else None


def positions(sink: dict[str, Any], name: str | None, args: list[dict[str, Any]], lengths: dict[str, Any]) -> list[int]:
    """The deciding arguments of a sink call. A wrapper's parameters are not known by role, so all of them count."""
    n = len(args)
    if sink["via"] == "import" and name in lengths and name not in KEY:  # a read whose length may exceed its buffer
        want = lengths[name]
        return [i for i in (want if isinstance(want, list) else [want]) if i < n]
    if sink["via"] == "import" and name in KEY:
        key = KEY[name]
        got = [i for i in key if i != ALL]
        return [i for i in ([*got, *range(got[-1] + 1, n)] if ALL in key else got) if i < n]
    return [a["index"] for a in args]


def _reached(by: list[str], kind: dict[str, str], exposure: dict[str, float]) -> dict[str, Any]:
    return {"flow": "input", "by": by, "by_kind": max(sorted({kind[b] for b in by}), key=lambda k: exposure.get(k, 0.0))}


def annotate(marks: dict[str, Any], callgraph: list[dict[str, Any]], rules: dict[str, Any], op: Op) -> None:
    """Adds `flow` (with `by` and `by_kind`) and `checked` to every sink of `marks`."""
    f = Flow(op, callgraph, marks["sources"])
    lengths = {n: r["len_arg"] for n, (_, r) in rules["index"]["sources"].items() if "len_arg" in r}
    own = {s["site"]: f"{s['rule']}@{s['site']}" for s in marks["sources"]}
    for s in marks["sinks"]:
        name = (f.by_site.get(s["site"]) or {}).get("callee_name")
        if s["site"] in own and name not in lengths and s["via"] == "import":  # gets, scanf: they read the input themselves
            s.update(_reached([own[s["site"]]], f.kind, rules["exposure"]))
            continue
        got = f.judge(s["site"], positions(s, name, f.args(s["site"]), lengths))
        s.update(_reached(got["by"], f.kind, rules["exposure"]) if got["flow"] == "input" else got)
        if s["via"] == "import" and name in ("memmove", "__memmove_chk"):
            try:
                if op("moves_left", site=s["site"])["inside"]:
                    s["flow"] = "inside"
                    s.pop("by", None), s.pop("by_kind", None)
            except Exception:  # noqa: BLE001 - unreadable: stays as it is
                pass
        if s["via"] == "import" and name in LENGTH and s["flow"] not in ("fixed", "inside"):
            if name.endswith("_chk"):
                s["checked"] = True
                continue
            try:
                found = op("bound_checks", site=s["site"], arg_index=LENGTH[name])["checks"]
            except Exception:  # noqa: BLE001 - unreadable: nothing to say
                continue
            s["checked"] = any(c["cond"] in LIMITS for c in found) or f.sized(s["site"], LENGTH[name])
