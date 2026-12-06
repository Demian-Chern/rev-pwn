"""One-shot reverse-engineering recon: run the whole rev chain in order.

`ctfkit autorev <bin>` = triage -> funcs -> decompile --auto -> xref, so a
medium rev task goes from "a binary" to "here's the check function and the
compared constants" in a single command. Each step degrades gracefully if its
backend (radare2/objdump) is missing.
"""
from .ui import C, hdr, info


def cmd_autorev(path):
    from .decompile import cmd_decompile, cmd_funcs
    from .triage import cmd_triage
    from .xref import cmd_xref

    print(f"\n{C.BOLD}{C.M}########## auto-rev recon: {path} ##########{C.RST}")
    cmd_triage(path)
    cmd_funcs(path)
    cmd_decompile(path, auto=True)
    cmd_xref(path)
    hdr("next steps")
    info("solve a crackme input:  ctfkit solve " + path + " --find Correct")
    info("decompile a specific function:  ctfkit decompile " + path + " --func <name>")
    info("draft a writeup:  ctfkit report " + path)
