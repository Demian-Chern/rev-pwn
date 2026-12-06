"""Tests for the writeup draft generator."""
import ctfkit.report as R

SEC = {"canary": False, "nx": True, "pie": False, "relro": "Partial",
       "arch": "amd64", "bits": 64}


def test_build_report_has_sections():
    md = R.build_report("chall", SEC, ["gets"], [("win", 0x401234)], "ret2win")
    assert "# chall — writeup" in md
    for header in ("## Challenge", "## Mitigations", "## Analysis",
                   "## Exploitation", "## Flag"):
        assert header in md
    assert "ret2win" in md and "`gets`" in md and "`win`" in md
    assert "FLAG{...}" in md


def test_build_report_flag_override():
    md = R.build_report("c", SEC, [], [], "unknown", flag="flag{real}")
    assert "flag{real}" in md


def test_cmd_report_writes_file(tmp_path, fake_elf):
    out = tmp_path / "w.md"
    R.cmd_report(fake_elf, out=str(out))
    assert out.exists()
    assert "writeup" in out.read_text()
