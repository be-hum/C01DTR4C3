"""classify (SPEC 9.1): format, architecture, endianness; target executable and its libraries.

Pure Python (no Ghidra). A single ELF brings the libraries it needs that sit next to it (or under its
$ORIGIN rpath); a directory (rootfs) or a firmware image (extracted with binwalk) yields executable candidates.
More than one candidate without --target ends the run asking the user (E29).
"""
from __future__ import annotations

import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from vh.jsonio import sha256_file

LIB_DIRS = ("lib", "lib64", "usr/lib", "usr/lib64", "lib32", "usr/local/lib")
PE_MACHINE = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm32le", 0x1C4: "arm32le", 0xAA64: "aarch64"}


# ---- format sniffing --------------------------------------------------------------------------------------------------
def sniff(path: Path) -> str:
    with open(path, "rb") as f:
        head = f.read(4096)
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] == b"dex\n":
        return "dex"
    if head[:2] == b"MZ":
        return "dotnet" if _pe_is_dotnet(path) else "pe"
    if head[:2] == b"PK":
        try:
            with zipfile.ZipFile(path) as z:
                names = set(z.namelist())
            if "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
                return "apk"
        except zipfile.BadZipFile:
            pass
        return "zip"
    return "unknown"


def _pe_header(path: Path) -> tuple[int, int, bytes] | None:
    data = path.read_bytes()[:1 << 20]
    if len(data) < 0x40:
        return None
    off = int.from_bytes(data[0x3C:0x40], "little")
    if data[off:off + 4] != b"PE\0\0":
        return None
    machine = int.from_bytes(data[off + 4:off + 6], "little")
    opt = off + 24
    magic = int.from_bytes(data[opt:opt + 2], "little")
    return machine, magic, data[opt:]


def _pe_is_dotnet(path: Path) -> bool:
    h = _pe_header(path)
    if h is None:
        return False
    _, magic, opt = h
    dd = 96 if magic == 0x10B else 112  # data directories start
    clr = dd + 14 * 8  # entry 14: CLR runtime header
    return len(opt) >= clr + 8 and int.from_bytes(opt[clr:clr + 4], "little") != 0


# ---- ELF -------------------------------------------------------------------------------------------------------------
def elf_info(path: Path) -> dict[str, Any] | None:
    try:
        with open(path, "rb") as f:
            e = ELFFile(f)
            mach = e["e_machine"]
            le = e.little_endian
            bits = e.elfclass
            interp = any(seg["p_type"] == "PT_INTERP" for seg in e.iter_segments())
            needed, rpath = [], []
            for sec in e.iter_sections():
                if isinstance(sec, DynamicSection):
                    for tag in sec.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            needed.append(tag.needed)
                        elif tag.entry.d_tag in ("DT_RPATH", "DT_RUNPATH"):
                            rpath += str(getattr(tag, "rpath", getattr(tag, "runpath", ""))).split(":")
            etype = e["e_type"]
    except (ELFError, OSError, ValueError):
        return None
    arch = {"EM_X86_64": "x86_64", "EM_386": "x86", "EM_AARCH64": "aarch64",
            "EM_ARM": "arm32" + ("le" if le else "be"),
            "EM_MIPS": ("mips64" if bits == 64 else "mips32") + ("le" if le else "be"),
            "EM_PPC": "ppc32be", "EM_PPC64": "ppc64" + ("le" if le else "be")}.get(mach, str(mach).lower())
    return {"arch": arch, "endian": "le" if le else "be", "bits": bits, "interp": interp, "needed": needed,
            "rpath": [r for r in rpath if r], "etype": etype}


def _is_executable(info: dict[str, Any], path: Path) -> bool:
    return info["interp"] and (info["etype"] == "ET_EXEC" or (info["etype"] == "ET_DYN" and ".so" not in path.name))


def _resolve_libs(main: Path, info: dict[str, Any], root: Path | None) -> list[Path]:
    """DT_NEEDED found next to the binary, under its $ORIGIN rpath, or in the rootfs lib dirs (recursive)."""
    found: list[Path] = []
    todo = [(main, info)]
    seen = {main.resolve()}
    while todo:
        cur, ci = todo.pop(0)
        dirs = [cur.parent] + [Path(r.replace("$ORIGIN", str(cur.parent))) for r in ci["rpath"] if "$ORIGIN" in r]
        if root is not None:
            dirs += [root / d for d in LIB_DIRS] + [root / r.lstrip("/") for r in ci["rpath"] if r.startswith("/")]
        for name in ci["needed"]:
            for d in dirs:
                cand = (d / name)
                if cand.is_file() and cand.resolve() not in seen:
                    li = elf_info(cand)
                    if li is not None:
                        seen.add(cand.resolve())
                        found.append(cand)
                        todo.append((cand, li))
                    break
    return found


def _programs(main: Path, libs: list[Path]) -> list[dict[str, Any]]:
    out, used = [], set()
    for path, role in [(main, "main")] + [(lib, "lib") for lib in libs]:
        sha = sha256_file(path)
        pid = path.name if path.name not in used else f"{path.name}@{sha[:8]}"
        used.add(pid)
        out.append({"id": pid, "path": str(path.resolve()), "sha256": sha, "role": role})
    return out


def _candidates(root: Path) -> list[str]:
    out = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            try:
                with open(p, "rb") as f:
                    if f.read(4) != b"\x7fELF":
                        continue
            except OSError:
                continue
            info = elf_info(p)
            if info and _is_executable(info, p):
                out.append(str(p.relative_to(root)))
    return out


def _extract(image: Path, dest: Path, timeout_s: int = 600) -> Path | None:
    exe = shutil.which("binwalk")
    if exe is None:
        return None
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run([exe, "-e", "-C", str(dest), str(image)], capture_output=True, timeout=timeout_s, check=False)
    roots = sorted({p.parent.parent for p in dest.rglob("bin/*") if p.parent.name == "bin"}, key=lambda p: len(str(p)))
    return roots[0] if roots else (dest if any(dest.iterdir()) else None)


# ---- node ------------------------------------------------------------------------------------------------------------
def classify_path(path: Path, target_hint: str | None, work_dir: Path) -> dict[str, Any]:
    path = Path(path)
    root: Path | None = None
    if path.is_file():
        fmt = sniff(path)
        if fmt == "elf":
            info = elf_info(path)
            if info is None:
                return {"format": "unknown", "ambiguous": False, "unsupported_reason": "unreadable ELF"}
            libs = _resolve_libs(path, info, None)
            return {"format": "elf", "arch": info["arch"], "endian": info["endian"], "bits": info["bits"],
                    "os": "linux", "programs": _programs(path, libs), "ambiguous": False}
        if fmt == "pe":
            machine, _, _ = _pe_header(path) or (0, 0, b"")
            arch = PE_MACHINE.get(machine, f"pe-0x{machine:x}")
            return {"format": "pe", "arch": arch, "endian": "le", "bits": 64 if "64" in arch else 32,
                    "os": "windows", "programs": _programs(path, []), "ambiguous": False}
        if fmt in ("apk", "dex", "dotnet"):
            return {"format": fmt, "ambiguous": False, "unsupported_reason": f"{fmt} is out of scope"}
        root = _extract(path, work_dir / "extract")
        if root is None:
            return {"format": "unknown", "ambiguous": False, "unsupported_reason": "no ELF/PE and nothing extracted"}
    elif path.is_dir():
        root = path
    else:
        return {"format": "unknown", "ambiguous": False, "unsupported_reason": f"not found: {path}"}

    cands = _candidates(root)
    if target_hint:
        if target_hint not in cands:
            return {"format": "unknown", "ambiguous": False,
                    "unsupported_reason": f"--target {target_hint} is not an executable under {root}"}
        cands = [target_hint]
    if not cands:
        return {"format": "unknown", "ambiguous": False, "unsupported_reason": f"no executable ELF under {root}"}
    main = root / cands[0]
    info = elf_info(main)
    assert info is not None
    base = {"format": "elf", "arch": info["arch"], "endian": info["endian"], "bits": info["bits"], "os": "linux",
            "rootfs": str(root.resolve())}
    if len(cands) > 1:
        return {**base, "ambiguous": True, "candidates": cands, "programs": []}
    return {**base, "ambiguous": False, "programs": _programs(main, _resolve_libs(main, info, root))}


def run(ctx: Any) -> dict[str, Any]:
    t = ctx.state["target"]
    return classify_path(Path(t["input_path"]), t.get("target_hint"), ctx.layout.run_dir(ctx.run_id))
