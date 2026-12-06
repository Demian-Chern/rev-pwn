"""Tests for the decompile backends selection and packer detection."""
import ctfkit.decompile as D


def test_detect_packer_upx():
    assert D.detect_packer(b"....UPX!....stub") == "UPX"
    assert D.detect_packer(b"\x7fELF" + b"UPX0" + b"\x00" * 100) == "UPX"


def test_detect_packer_none():
    assert D.detect_packer(b"\x7fELF ordinary binary bytes") is None


def test_choose_backend_prefers_radare2(monkeypatch):
    monkeypatch.setattr(D, "have", lambda t: t in ("r2", "objdump"))
    assert D.choose_backend() == "radare2"


def test_choose_backend_objdump(monkeypatch):
    monkeypatch.setattr(D, "have", lambda t: t == "objdump")
    assert D.choose_backend() == "objdump"


def test_choose_backend_none(monkeypatch):
    monkeypatch.setattr(D, "have", lambda t: False)
    assert D.choose_backend() is None


def test_build_r2_args_pdg():
    args = D.build_r2_args("r2", "chall", "main", pdg=True)
    assert args[0] == "r2" and args[-1] == "chall"
    assert "aaa; pdg @ main" in args


def test_build_r2_args_pdc():
    args = D.build_r2_args("r2", "chall", "sym.vuln", pdg=False)
    assert "aaa; pdc @ sym.vuln" in args


def test_decompile_objdump_extracts_function(monkeypatch):
    fake = ("0000 <_start>:\n  nop\n\n"
            "0000 <main>:\n  push rbp\n  mov rbp, rsp\n  ret\n\n")
    monkeypatch.setattr(D, "run", lambda cmd, data=None: fake)
    out = D.decompile_objdump("chall", "main")
    assert "push rbp" in out and "ret" in out
    assert "_start" not in out                 # only the requested function


def test_cmd_decompile_no_backend(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(D, "have", lambda t: False)
    p = tmp_path / "b"
    p.write_bytes(b"\x7fELF plain")
    D.cmd_decompile(str(p))
    assert "no decompiler" in capsys.readouterr().out


AFL = """0x004010a0    1 11   sym.imp.printf
0x00401176   5 120  sym.main
0x00401200   8 240  sym.check_password
0x00401310   3 60   fcn.00401310
"""

OBJDUMP_T = """SYMBOL TABLE:
0000000000401176 g     F .text  000000000000005a main
0000000000401200 g     F .text  00000000000000f0 verify_key
0000000000601040 g     O .data  0000000000000004 some_global
"""


def test_parse_afl():
    fns = D._parse_afl(AFL)
    names = [n for _, n in fns]
    assert "sym.main" in names and "sym.check_password" in names
    assert 0x401176 in [a for a, _ in fns]


def test_parse_objdump_syms():
    fns = D._parse_objdump_syms(OBJDUMP_T)
    names = [n for _, n in fns]
    assert "main" in names and "verify_key" in names
    assert "some_global" not in names          # not a function symbol


def test_rank_functions_puts_interesting_first():
    ranked = [n for _, n in D.rank_functions(D._parse_afl(AFL))]
    assert ranked and ranked[0] == "sym.check_password"
    assert "sym.main" in ranked


def test_pick_function_prefers_interesting():
    assert D.pick_function(D._parse_afl(AFL)) == "sym.check_password"


def test_pick_function_falls_back_to_main():
    fns = [(1, "sym.imp.printf"), (2, "sym.main"), (3, "fcn.0003")]
    assert D.pick_function(fns) == "sym.main"


def test_list_functions_via_objdump(monkeypatch):
    monkeypatch.setattr(D, "have", lambda t: t == "objdump")
    monkeypatch.setattr(D, "run", lambda cmd, data=None: OBJDUMP_T)
    names = [n for _, n in D.list_functions("chall")]
    assert "verify_key" in names


def test_cmd_funcs(monkeypatch, capsys):
    monkeypatch.setattr(D, "list_functions", lambda b: D._parse_afl(AFL))
    D.cmd_funcs("chall")
    out = capsys.readouterr().out
    assert "check_password" in out


def test_cmd_decompile_warns_upx(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(D, "have", lambda t: False)   # also -> no backend after warn
    p = tmp_path / "packed"
    p.write_bytes(b"\x7fELF" + b"UPX!" + b"\x00" * 50)
    D.cmd_decompile(str(p))
    assert "UPX" in capsys.readouterr().out
