"""Tests for the format-string helper (pure parsers; pwntools mocked out)."""
import pytest

import ctfkit.fmtstr as F


def test_parse_probe_64bit():
    assert F.parse_probe("x 0x7fffdead|0x4141414141414141|0x0") == 2


def test_parse_probe_32bit():
    assert F.parse_probe("0x1 0x2 0x41414141 0x3") == 3


def test_parse_probe_none():
    assert F.parse_probe("0x1 0x2 0x3") is None


def test_parse_write_spec():
    assert F.parse_write_spec("0x404018=0xdeadbeef") == (0x404018, 0xDEADBEEF)


def test_parse_write_spec_bad():
    with pytest.raises(ValueError):
        F.parse_write_spec("0x404018")


def test_cmd_fmt_without_pwntools(make_elf, monkeypatch, capsys):
    monkeypatch.setattr(F, "_load_pwn", lambda: None)
    F.cmd_fmt(make_elf())
    assert "pwntools" in capsys.readouterr().out
