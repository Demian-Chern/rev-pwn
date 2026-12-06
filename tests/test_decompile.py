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


def test_cmd_decompile_warns_upx(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(D, "have", lambda t: False)   # also -> no backend after warn
    p = tmp_path / "packed"
    p.write_bytes(b"\x7fELF" + b"UPX!" + b"\x00" * 50)
    D.cmd_decompile(str(p))
    assert "UPX" in capsys.readouterr().out
