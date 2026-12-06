"""Tests for the flag extractor and file-type detection."""
import ctfkit.misc as M


def test_file_type_elf(make_elf):
    with open(make_elf(), "rb") as f:
        assert M.file_type(f.read()) == "ELF executable"


def test_file_type_pe(make_pe):
    with open(make_pe(), "rb") as f:
        assert M.file_type(f.read()).startswith("PE")


def test_file_type_png():
    assert M.file_type(b"\x89PNG\r\n\x1a\n....") == "PNG image"


def test_file_type_zip():
    assert M.file_type(b"PK\x03\x04....") == "ZIP / Office / JAR"


def test_file_type_unknown():
    assert "unknown" in M.file_type(b"just some bytes")


def test_find_flags_basic():
    data = b"noise flag{hello_world} more CTF{second} flag{hello_world} end"
    flags = M.find_flags(data)
    assert "flag{hello_world}" in flags
    assert "CTF{second}" in flags
    assert flags.count("flag{hello_world}") == 1          # de-duplicated


def test_find_flags_format_priority():
    flags = M.find_flags(b"picoCTF{abc123}", fmt="picoCTF")
    assert "picoCTF{abc123}" in flags


def test_find_flags_none():
    assert M.find_flags(b"no braces here at all") == []


def test_cmd_flag_reports(tmp_path, capsys):
    p = tmp_path / "dump.bin"
    p.write_bytes(b"\x00\x01 garbage flag{found_it} trailing \xff")
    M.cmd_flag(str(p))
    out = capsys.readouterr().out
    assert "flag{found_it}" in out
