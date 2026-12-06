"""Decompile a function to readable pseudo-C for medium rev tasks.

Picks the best decompiler available:
  * radare2  -- `pdg` (r2ghidra, Ghidra-quality) or `pdc` (built-in pseudo-C)
  * objdump  -- Intel disassembly fallback (always there with binutils)

Also flags common packers (UPX, …) up front, since a packed binary decompiles
to a tiny stub until you unpack it. For heavy work, Ghidra's GUI is still king;
this is the fast "show me the logic" first pass.
"""
import os
import re

from .shell import have, run
from .ui import C, bad, good, hdr, info, warn

_PACKERS = [
    (b"UPX!", "UPX"), (b"UPX0", "UPX"), (b"UPX1", "UPX"),
    (b"ASPack", "ASPack"), (b".petite", "Petite"), (b"MPRESS", "MPRESS"),
    (b"PECompact", "PECompact"), (b"FSG!", "FSG"),
]


def detect_packer(data):
    head = data[:8192]
    for sig, name in _PACKERS:
        if sig in head or sig in data[-8192:]:
            return name
    return None


def choose_backend():
    if have("r2") or have("radare2"):
        return "radare2"
    if have("objdump"):
        return "objdump"
    return None


# function names worth decompiling first on a rev task
_INTERESTING = re.compile(
    r"(check|verif|valid|auth|login|\bwin\b|flag|correct|pass|secret|decrypt|"
    r"encrypt|compare|\bcmp\b|unlock|solv|backdoor|admin|\bkey\b|hidden|target)",
    re.IGNORECASE)
_GENERIC = ("sym.imp.", "loc.", "fcn.", "sub.", "sym._", "entry")


def _parse_afl(text):
    """Parse radare2 `afl` output -> [(addr, name)]."""
    fns = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("0x"):
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            fns.append((addr, parts[-1]))
    return fns


def _parse_objdump_syms(text):
    """Parse `objdump -t` -> [(addr, name)] for function symbols."""
    fns = []
    for line in text.splitlines():
        if " F " not in line:
            continue
        parts = line.split()
        try:
            addr = int(parts[0], 16)
        except (ValueError, IndexError):
            continue
        if parts[-1]:
            fns.append((addr, parts[-1]))
    return fns


def list_functions(binary):
    """List (addr, name) functions via radare2 if present, else objdump -t."""
    if have("r2") or have("radare2"):
        exe = "r2" if have("r2") else "radare2"
        return _parse_afl(run([exe, "-q", "-e", "scr.color=0",
                               "-c", "aaa; afl", binary]))
    if have("objdump"):
        return _parse_objdump_syms(run(["objdump", "-t", binary]))
    return []


def rank_functions(fns):
    """Named functions whose name looks interesting, then main (deduped)."""
    def named(n):
        return not any(n.startswith(p) for p in _GENERIC)
    interesting = [f for f in fns if named(f[1]) and _INTERESTING.search(f[1])]
    mains = [f for f in fns if f[1] in ("main", "sym.main", "dbg.main")]
    out, seen = [], set()
    for f in interesting + mains:
        if f[1] not in seen:
            seen.add(f[1])
            out.append(f)
    return out


def pick_function(fns):
    """Best single function to decompile automatically."""
    ranked = rank_functions(fns)
    if ranked:
        return ranked[0][1]
    for f in fns:
        if f[1] in ("main", "sym.main"):
            return f[1]
    named = [f for f in fns if not any(f[1].startswith(p) for p in _GENERIC)]
    if named:
        return named[0][1]
    return fns[0][1] if fns else "main"


def build_r2_args(exe, binary, func, pdg=True):
    """The r2 command line for decompiling `func` (pure, for testing)."""
    cmd = f"aaa; {'pdg' if pdg else 'pdc'} @ {func}"
    return [exe, "-q", "-e", "scr.color=0", "-c", cmd, binary]


def decompile_r2(binary, func):
    exe = "r2" if have("r2") else "radare2"
    out = run(build_r2_args(exe, binary, func, pdg=True))      # r2ghidra
    if not out.strip() or "Cannot" in out or "command not found" in out:
        out = run(build_r2_args(exe, binary, func, pdg=False))  # built-in pdc
    return out


def decompile_objdump(binary, func):
    out = run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", binary])
    m = re.search(rf"<{re.escape(func)}>:\n(.*?)(?:\n\n|\Z)", out, re.DOTALL)
    if not m:
        return ""
    return "\n".join(line.strip() for line in m.group(1).splitlines())


def cmd_funcs(binary):
    hdr("functions")
    fns = list_functions(binary)
    if not fns:
        bad("no functions (need radare2 or objdump, or binary is stripped)")
        return
    interesting = {name for _, name in rank_functions(fns)}
    good(f"{len(fns)} functions ({len(interesting)} look interesting):")
    for addr, name in sorted(fns, key=lambda x: x[0]):
        mark = f"{C.Y}<--{C.RST}" if name in interesting else ""
        tag = C.CY if name in interesting else C.DIM
        print(f"  {C.GR}0x{addr:08x}{C.RST}  {tag}{name}{C.RST} {mark}")
    info("decompile one:  ctfkit decompile " + binary + " --func <name>")


def cmd_decompile(binary, func="main", out=None, auto=False):
    hdr("decompile")
    try:
        with open(binary, "rb") as f:
            data = f.read()
    except OSError as e:
        bad(str(e))
        return
    packer = detect_packer(data)
    if packer:
        warn(f"looks {packer}-packed — the real code appears only after unpacking")
        if packer == "UPX":
            info(f"unpack first:  upx -d {binary}")

    if auto:
        fns = list_functions(binary)
        if fns:
            func = pick_function(fns)
            good(f"auto-picked {C.BOLD}{func}{C.RST} "
                 f"(of {len(fns)} functions)")
        else:
            warn("could not list functions; falling back to 'main'")

    backend = choose_backend()
    if backend is None:
        bad("no decompiler found")
        info("install one:  apt install radare2   (best)   |   or binutils objdump")
        info("for deep work use Ghidra's GUI")
        return

    info(f"decompiling {C.BOLD}{func}{C.RST} via {backend} ...")
    text = decompile_r2(binary, func) if backend == "radare2" \
        else decompile_objdump(binary, func)
    if not text.strip():
        bad(f"no output for '{func}' — wrong name? try --func <name>")
        info("list functions:  r2 -q -c 'aaa; afl' " + binary)
        return

    if out:
        try:
            with open(out, "w", encoding="utf-8") as f:
                f.write(text)
            good(f"written to {out}  ({text.count(chr(10)) + 1} lines)")
        except OSError as e:
            warn(f"could not write {out}: {e}")
        return
    lines = text.splitlines()
    for line in lines[:200]:
        print(f"  {line}")
    if len(lines) > 200:
        info(f"... {len(lines) - 200} more lines — use -o out.c to save it all")
