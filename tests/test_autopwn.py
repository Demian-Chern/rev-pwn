"""Tests for autopwn strategy selection and the no-pwntools scaffold path."""
import pytest

import ctfkit.autopwn as A


def _sec(**over):
    base = {"canary": False, "nx": True, "pie": False, "relro": "Partial",
            "arch": "amd64", "bits": 64}
    base.update(over)
    return base


def test_strategy_ret2win():
    assert A.choose_strategy(_sec(), [("win", 0x401234)], ["gets"]) == "ret2win"


def test_strategy_ret2system():
    assert A.choose_strategy(_sec(), [], ["read", "system"]) == "ret2system"


def test_strategy_ret2libc():
    # has a leak primitive but no win/system -> ret2libc
    assert A.choose_strategy(_sec(), [], ["gets", "puts"]) == "ret2libc"


def test_strategy_rop_execve():
    assert A.choose_strategy(_sec(), [], ["read"]) == "rop-execve"


def test_strategy_unknown_when_canary_and_no_overflow():
    assert A.choose_strategy(_sec(canary=True), [("win", 1)], []) == "unknown"


def test_strategy_pie_without_leak_is_unknown():
    assert A.choose_strategy(_sec(pie=True), [("win", 1)], ["gets"]) == "unknown"


def test_strategy_pie_with_leak_is_ret2libc():
    assert A.choose_strategy(_sec(pie=True), [], ["gets", "printf"]) == "ret2libc"


def test_runnable_order_win_first():
    assert A.runnable_strategies(_sec(), [("win", 1)], ["gets"]) == \
        ["ret2win", "rop-execve"]


def test_runnable_includes_system():
    assert A.runnable_strategies(_sec(), [("win", 1)], ["read", "system"]) == \
        ["ret2win", "ret2system", "rop-execve"]


def test_runnable_plain_overflow():
    assert A.runnable_strategies(_sec(), [], ["gets"]) == ["rop-execve"]


def test_runnable_empty_on_pie_or_no_overflow():
    assert A.runnable_strategies(_sec(pie=True), [("win", 1)], ["gets"]) == []
    assert A.runnable_strategies(_sec(canary=True), [], []) == []


def test_parse_remote():
    assert A.parse_remote("ctf.io:1337") == ("ctf.io", 1337)
    assert A.parse_remote("10.0.0.1:9001") == ("10.0.0.1", 9001)


def test_parse_remote_bad():
    with pytest.raises(ValueError):
        A.parse_remote("noport")


def test_auto_unknown_prints_hint(make_elf, monkeypatch, capsys):
    # canary on + no overflow primitive -> unknown -> hint, no scaffold
    monkeypatch.setattr(A, "silent_sec", lambda p, m: _sec(canary=True))
    monkeypatch.setattr(A, "get_symbols", lambda p, m: ({}, set()))
    A.cmd_auto(make_elf())
    assert "no simple auto strategy" in capsys.readouterr().out


def test_auto_without_pwntools_scaffolds(make_elf, monkeypatch, capsys):
    monkeypatch.setattr(A, "HAVE_PWNTOOLS", False)
    monkeypatch.setattr(A, "silent_sec", lambda p, m: _sec())
    monkeypatch.setattr(A, "get_symbols", lambda p, m: ({}, {"read"}))
    calls = []
    import ctfkit.pwngen as pg
    monkeypatch.setattr(pg, "generate_exploit",
                        lambda *a, **k: calls.append((a, k)))
    A.cmd_auto(make_elf())
    assert calls, "expected a skeleton to be generated when pwntools is absent"
