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


def cmd_decompile(binary, func="main", out=None):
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
