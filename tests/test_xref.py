"""Tests for string xref parsing and selection (radare2 output mocked)."""
import json

import ctfkit.xref as X


def test_parse_izzj_list():
    txt = json.dumps([{"vaddr": 0x4020, "string": "s3cr3t"},
                      {"vaddr": 0x4030, "string": "flag{x}"}])
    assert X.parse_izzj(txt) == [(0x4020, "s3cr3t"), (0x4030, "flag{x}")]


def test_parse_izzj_dict_wrapper():
    txt = json.dumps({"strings": [{"vaddr": 1, "string": "a"}]})
    assert X.parse_izzj(txt) == [(1, "a")]


def test_parse_izzj_garbage():
    assert X.parse_izzj("not json") == []


def test_build_xref_cmd():
    cmd = X.build_xref_cmd([0x4020, 0x4030])
    assert cmd.startswith("aaa")
    assert "axtj @ 0x4020" in cmd and "axtj @ 0x4030" in cmd
    assert X._MARK in cmd


def test_parse_xref_blocks():
    text = (
        f"{X._MARK} 0x4020\n"
        '[{"fcn_name":"sym.check_password","from":4096}]\n'
        f"{X._MARK} 0x4030\n"
        "[]\n"
    )
    out = X.parse_xref_blocks(text)
    assert out[0x4020] == ["sym.check_password"]
    assert out[0x4030] == []


def test_notable_flag():
    assert X._notable("flag{abc}", [])


def test_notable_interesting_ref():
    assert X._notable("s3cr3t", ["sym.check_password"])


def test_not_notable():
    assert not X._notable("just a label", ["sym.printf"])


def test_cmd_xref_fallback_without_r2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(X, "_r2_exe", lambda: None)
    p = tmp_path / "b"
    p.write_bytes(b"junk flag{fallback_ok} junk")
    X.cmd_xref(str(p))
    out = capsys.readouterr().out
    assert "flag{fallback_ok}" in out
