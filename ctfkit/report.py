"""Draft a Markdown writeup from what ctfkit found about a binary.

Fills in the boring scaffold — binary info, mitigations, dangerous imports,
win functions, the chosen strategy — so you only write the interesting part.
Matches a typical CTF portfolio layout.
"""
import os

from .autopwn import choose_strategy
from .checksec import silent_sec
from .elf import BACKDOOR_HINTS, DANGEROUS, get_symbols, load_binary
from .ui import bad, good, hdr, info

_STRATEGY_NOTES = {
    "ret2win": "Overflow the buffer and return into the win/backdoor function.",
    "ret2system": 'Overflow, set RDI="/bin/sh" via `pop rdi; ret`, call system.',
    "ret2libc": "Leak a libc address (e.g. puts@got), resolve the libc version, "
                'then return into system("/bin/sh").',
    "rop-execve": 'Build a ROP chain that calls execve("/bin/sh", 0, 0).',
    "unknown": "Open it in a decompiler and identify the primitive first.",
}


def build_report(path, sec, hits, wins, strat, flag=None):
    name = os.path.basename(path)
    imp = ", ".join(f"`{h}`" for h in sorted(set(hits))) or "—"
    wn = ", ".join(f"`{n}`" for n, _ in wins[:8]) or "—"
    return "\n".join([
        f"# {name} — writeup", "",
        "## Challenge", "",
        f"- Binary: `{name}`",
        f"- Arch: {sec['arch']}-{sec['bits']}", "",
        "## Mitigations", "",
        f"| RELRO | Canary | NX | PIE |",
        f"|---|---|---|---|",
        f"| {sec['relro']} | {'yes' if sec['canary'] else 'no'} | "
        f"{'yes' if sec['nx'] else 'no'} | {'yes' if sec['pie'] else 'no'} |", "",
        "## Analysis", "",
        f"- Dangerous imports: {imp}",
        f"- Win / backdoor functions: {wn}",
        "- _TODO: describe the vulnerable code path._", "",
        "## Exploitation", "",
        f"- Strategy: **{strat}**",
        f"- {_STRATEGY_NOTES.get(strat, '')}",
        "",
        "```python",
        f"# ctfkit pwn {name}        # generate the exploit skeleton",
        f"# ctfkit auto {name}       # or try the one-shot autopwn",
        "```", "",
        "## Flag", "",
        "```",
        flag or "FLAG{...}",
        "```", "",
    ])


def cmd_report(path, out="writeup.md"):
    hdr("writeup draft")
    try:
        pelf, mini = load_binary(path)
    except ValueError as e:
        bad(str(e))
        return
    sec = silent_sec(pelf, mini)
    local, imported = get_symbols(pelf, mini)
    hits = [fn.split("@")[0] for fn in imported if fn.split("@")[0] in DANGEROUS]
    wins = [(n, a) for n, a in sorted(local.items(), key=lambda x: x[1])
            if BACKDOOR_HINTS.search(n) and not n.startswith("_")]
    strat = choose_strategy(sec, wins, hits)
    md = build_report(path, sec, hits, wins, strat)
    try:
        with open(out, "w", encoding="utf-8") as f:
            f.write(md)
    except OSError as e:
        bad(str(e))
        return
    good(f"writeup draft written to {out}  (strategy: {strat})")
    info("fill in Analysis + Exploitation and paste the real flag")
