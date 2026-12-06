"""Shared pytest fixtures: craft minimal ELF files without external tools."""
import struct

import pytest


def _write_elf(path, e_type=2, machine=0x3E, bits64=True, extra=b""):
    """Write a structurally valid ELF header (+ optional trailing bytes)."""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2 if bits64 else 1          # EI_CLASS
    hdr[5] = 1                           # EI_DATA = little-endian
    hdr[6] = 1                           # EI_VERSION
    struct.pack_into("<H", hdr, 16, e_type)     # e_type (2=EXEC, 3=DYN)
    struct.pack_into("<H", hdr, 18, machine)    # e_machine (0x3E=amd64)
    path.write_bytes(bytes(hdr) + extra)
    return str(path)


@pytest.fixture
def make_elf(tmp_path):
    """Factory: make_elf(name=..., e_type=..., machine=..., extra=b'...')."""
    def _make(name="chall", e_type=2, machine=0x3E, bits64=True, extra=b""):
        return _write_elf(tmp_path / name, e_type=e_type, machine=machine,
                          bits64=bits64, extra=extra)
    return _make


@pytest.fixture
def fake_elf(make_elf):
    """A 64-bit EXEC with a few juicy strings/symbols baked in."""
    return make_elf(extra=b"\x00gets\x00puts\x00/bin/sh\x00give_shell\x00%s%n\x00")


def _write_pe(path, machine=0x8664, pe32plus=True, dll_characteristics=0x4140,
              characteristics=0x0022, subsystem=3, extra=b""):
    """Write a structurally valid minimal PE header."""
    e_lfanew = 0x80
    size_oh = 0xF0 if pe32plus else 0xE0
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    # COFF: Machine,NumSec,TimeDate,PtrSym,NumSym,SizeOptHdr,Characteristics
    coff = struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, size_oh, characteristics)
    oh = bytearray(size_oh)
    struct.pack_into("<H", oh, 0, 0x20B if pe32plus else 0x10B)   # Magic
    struct.pack_into("<H", oh, 68 if pe32plus else 64, subsystem)
    struct.pack_into("<H", oh, 70 if pe32plus else 66, dll_characteristics)
    path.write_bytes(bytes(dos) + b"PE\x00\x00" + coff + bytes(oh) + extra)
    return str(path)


@pytest.fixture
def make_pe(tmp_path):
    """Factory for minimal PE files (defaults: amd64, DynamicBase+NX+CFG, console)."""
    def _make(name="chall.exe", **kw):
        return _write_pe(tmp_path / name, **kw)
    return _make
