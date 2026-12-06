"""Grab-the-flag helper: pull flag-shaped strings out of any file.

Format-agnostic (works on ELF, PE, images, dumps, anything): identifies the
file type by magic bytes, extracts printable strings, and reports anything that
looks like a flag. The fastest first move on a "the flag is just in there" task.
"""
import re

from .heap import extract_strings
from .ui import C, good, hdr, info, kv, warn

# e.g. flag{...}, CTF{...}, picoCTF{...}; content kept short-ish to avoid runaways
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,24}\{[^}\n]{1,256}\}")

_MAGICS = [
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/DOS executable"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"PK\x03\x04", "ZIP / Office / JAR"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"%PDF", "PDF"),
    (b"OggS", "Ogg"),
    (b"ID3", "MP3 (ID3)"),
    (b"RIFF", "RIFF (WAV/AVI/WEBP)"),
    (b"\x25\x21PS", "PostScript"),
]


def file_type(data):
    for magic, name in _MAGICS:
        if data.startswith(magic):
            return name
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar archive"
    return "unknown / raw data"


def find_flags(data, fmt=None):
    """Return de-duplicated flag-shaped strings in `data` (bytes or str)."""
    text = data.decode("latin-1") if isinstance(data, (bytes, bytearray)) else data
    found = []
    if fmt:
        found += re.findall(re.escape(fmt) + r"\{[^}\n]{0,256}\}", text)
    found += FLAG_RE.findall(text)
    seen, out = set(), []
    for f in found:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def cmd_flag(path, fmt=None):
    hdr("flag hunt")
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        from .ui import bad
        bad(str(e))
        return
    kv("File", path)
    kv("Size", f"{len(data)} bytes")
    kv("Type", file_type(data))

    flags = find_flags(data, fmt)
    if flags:
        hdr(f"Flags found ({len(flags)})")
        for fl in flags[:50]:
            good(fl)
        if len(flags) > 50:
            info(f"... and {len(flags) - 50} more")
        return
    info("no flag-shaped `name{...}` strings found")
    if fmt:
        info(f"(searched specifically for {fmt}{{...}} too)")
    # a couple of hints for where to look next
    nstr = len(extract_strings(data, minlen=4))
    info(f"{nstr} printable strings in the file")
    info("next: try a known --format, `strings -n 6`, binwalk, or decode layers")
