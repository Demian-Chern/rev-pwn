"""Tests for the dependency-free PE parser and PE triage."""
import pytest

from ctfkit.pe import MiniPE, cmd_triage_pe
from ctfkit.triage import cmd_triage


def test_minipe_amd64(make_pe):
    pe = MiniPE(make_pe())                       # defaults: amd64, PE32+
    assert pe.arch == "amd64"
    assert pe.bits == 64
    assert pe.is_dll is False
    assert pe.subsystem_name == "console"


def test_minipe_i386(make_pe):
    pe = MiniPE(make_pe(machine=0x14C, pe32plus=False))
    assert pe.arch == "i386"
    assert pe.bits == 32


def test_minipe_dll(make_pe):
    pe = MiniPE(make_pe(characteristics=0x2002))  # EXECUTABLE | DLL
    assert pe.is_dll is True


def test_minipe_mitigations(make_pe):
    # 0x4140 = GUARD_CF | NX_COMPAT | DYNAMIC_BASE
    pe = MiniPE(make_pe(dll_characteristics=0x4140))
    assert pe.aslr and pe.dep and pe.cfg
    assert not pe.high_entropy and not pe.no_seh


def test_minipe_no_mitigations(make_pe):
    pe = MiniPE(make_pe(dll_characteristics=0x0000))
    assert not pe.aslr and not pe.dep and not pe.cfg


def test_minipe_rejects_non_pe(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"\x7fELF not a pe")
    with pytest.raises(ValueError):
        MiniPE(str(p))


def test_pe_triage_output(make_pe, capsys):
    path = make_pe(dll_characteristics=0x0100, extra=b"\x00WinExec\x00system\x00flag{x}\x00")
    cmd_triage_pe(path)
    out = capsys.readouterr().out
    assert "PE (Windows)" in out
    assert "DEP (NX)" in out
    assert "WinExec" in out                     # suspicious API by name


def test_cmd_triage_dispatches_pe(make_pe, capsys):
    # cmd_triage must detect the MZ magic and route to PE triage
    cmd_triage(make_pe(extra=b"\x00VirtualAlloc\x00"))
    assert "PE (Windows)" in capsys.readouterr().out


def test_elf_commands_reject_pe_with_hint(make_pe):
    from ctfkit.elf import load_binary
    with pytest.raises(ValueError) as exc:
        load_binary(make_pe())
    assert "PE" in str(exc.value)
