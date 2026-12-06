"""String xrefs: which function uses a string, surfacing compared constants.

On a rev check like `if (strcmp(input, "s3cr3t") == 0)`, the literal "s3cr3t"
is a string referenced by the check function. `ctfkit xref <bin>` lists strings
that are either flag-shaped or referenced by an interesting function
(check/verify/win/...), so the answer often falls right out. Needs radare2
(izzj + axtj); without it, falls back to listing flag-shaped strings.
"""
import json

from .decompile import _INTERESTING
from .misc import FLAG_RE
from .shell import have, run
from .ui import C, bad, good, hdr, info, warn

_MARK = "CTFKITXREF"


def _r2_exe():
    return "r2" if have("r2") else ("radare2" if have("radare2") else None)


def parse_izzj(text):
    """radare2 `izzj` JSON -> [(vaddr, string)]."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    rows = data.get("strings", data) if isinstance(data, dict) else data
    out = []
    if isinstance(rows, list):
        for e in rows:
            if isinstance(e, dict) and "vaddr" in e and "string" in e:
                out.append((e["vaddr"], e["string"]))
    return out


def build_xref_cmd(addrs):
    """One r2 command that marks and axtj's each address (pure, for testing)."""
    parts = ["aaa"]
    for a in addrs:
        parts.append(f"?e {_MARK} {hex(a)}")
        parts.append(f"axtj @ {hex(a)}")
    return "; ".join(parts)


def parse_xref_blocks(text):
    """Parse the marked axtj output -> {addr: [referencing function names]}."""
    out = {}
    cur = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(_MARK):
            try:
                cur = int(s.split()[1], 0)
            except (ValueError, IndexError):
                cur = None
            if cur is not None:
                out.setdefault(cur, [])
        elif cur is not None and s.startswith("["):
            try:
                refs = json.loads(s)
            except ValueError:
                refs = []
            names = []
            for r in refs:
                if isinstance(r, dict):
                    n = r.get("fcn_name") or r.get("refname") or r.get("flag")
                    if n:
                        names.append(n)
            out[cur] = names
            cur = None
    return out


def _notable(string, refs):
    return bool(FLAG_RE.search(string)) or any(_INTERESTING.search(r) for r in refs)


def cmd_xref(binary, query=None):
    hdr("string xrefs")
    exe = _r2_exe()
    if exe is None:
        warn("xrefs need radare2 (apt install radare2)")
        try:
            with open(binary, "rb") as f:
                text = f.read().decode("latin-1")
        except OSError as e:
            bad(str(e))
            return
        flags = FLAG_RE.findall(text)
        if flags:
            info("flag-shaped strings (no xref without radare2):")
            for fl in dict.fromkeys(flags):
                good(fl)
        else:
            info("no flag-shaped strings; install radare2 for real xrefs")
        return

    strings = parse_izzj(run([exe, "-q", "-e", "scr.color=0",
                              "-c", "aaa; izzj", binary]))
    if not strings:
        bad("no strings found (analysis failed or binary stripped of data)")
        return

    sel = ([(a, s) for a, s in strings if query.lower() in s.lower()]
           if query else strings[:400])
    if not sel:
        info(f"no string contains {query!r}")
        return
    xmap = parse_xref_blocks(run([exe, "-q", "-e", "scr.color=0",
                                  "-c", build_xref_cmd([a for a, _ in sel]),
                                  binary]))

    shown = 0
    for a, s in sel:
        refs = xmap.get(a, [])
        if not (query or _notable(s, refs)):
            continue
        hot = _notable(s, refs)
        reftxt = ", ".join(dict.fromkeys(refs))[:70] if refs else "(no direct xref)"
        disp = s if len(s) <= 60 else s[:57] + "..."
        print(f"  {C.GR}{hex(a)}{C.RST}  {(C.Y if hot else C.W)}{disp!r}{C.RST}")
        print(f"      {C.DIM}used by:{C.RST} {C.CY}{reftxt}{C.RST}")
        shown += 1
    if not shown:
        info("nothing notable; try a specific string: ctfkit xref <bin> <text>")
    else:
        info("decompile a referencing function:  ctfkit decompile <bin> --func <name>")
