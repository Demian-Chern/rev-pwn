"""Windows PE (.exe/.dll) triage: a dependency-free parser + a checksec view.

ctfkit is Linux-ELF-first, but `triage` also understands PE files so you can at
least inspect a Windows binary: arch, subsystem, the DllCharacteristics-based
mitigations (ASLR / DEP / CFG / high-entropy ASLR), suspicious WinAPI usage,
and interesting strings. The pwn/exploit commands remain ELF-only.
"""
import struct

from .ui import C, good, hdr, info, kv, warn

_MACHINE = {0x14C: "i386", 0x8664: "amd64", 0xAA64: "arm64",
            0x1C0: "arm", 0x1C4: "armnt", 0x200: "ia64"}
_SUBSYS = {0: "unknown", 1: "native", 2: "GUI", 3: "console", 5: "OS/2",
           7: "POSIX", 9: "WinCE GUI", 10: "EFI application",
           11: "EFI boot driver", 12: "EFI runtime driver", 14: "XBOX"}

# DllCharacteristics bits
_DYNAMIC_BASE = 0x0040   # ASLR
_HIGH_ENTROPY = 0x0020   # 64-bit ASLR
_FORCE_INTEGRITY = 0x0080
_NX_COMPAT = 0x0100      # DEP
_NO_SEH = 0x0400
_GUARD_CF = 0x4000       # Control Flow Guard

_PE_DANGER = {
    "system": "command exec",
    "WinExec": "command exec",
    "ShellExecuteA": "process exec", "ShellExecuteW": "process exec",
    "CreateProcessA": "process exec", "CreateProcessW": "process exec",
    "VirtualAlloc": "alloc RWX -> shellcode", "VirtualProtect": "flip page to RWX",
    "VirtualAllocEx": "remote alloc (injection)",
    "WriteProcessMemory": "process injection",
    "LoadLibraryA": "dynamic load", "GetProcAddress": "dynamic resolve",
    "strcpy": "no bounds -> BOF", "strcat": "no bounds -> BOF",
    "sprintf": "no bounds -> BOF", "gets": "unbounded read",
    "scanf": "%s is unbounded", "memcpy": "size controlled? -> BOF",
}


class MiniPE:
    """Just enough PE parsing for triage, no dependencies."""

    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:2] != b"MZ":
            raise ValueError("Not a PE file (no MZ header)")
        if len(d) < 0x40:
            raise ValueError("file too small to be a PE")
        e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        if e_lfanew + 24 > len(d) or d[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("Not a PE file (no PE signature)")
        coff = e_lfanew + 4
        self.machine = struct.unpack_from("<H", d, coff)[0]
        self.characteristics = struct.unpack_from("<H", d, coff + 18)[0]
        oh = coff + 20
        magic = struct.unpack_from("<H", d, oh)[0]
        self.pe32plus = magic == 0x20B
        self.bits = 64 if self.pe32plus else 32
        sub_off = oh + (68 if self.pe32plus else 64)
        dll_off = oh + (70 if self.pe32plus else 66)
        self.subsystem = (struct.unpack_from("<H", d, sub_off)[0]
                          if sub_off + 2 <= len(d) else 0)
        self.dll_characteristics = (struct.unpack_from("<H", d, dll_off)[0]
                                    if dll_off + 2 <= len(d) else 0)

    @property
    def arch(self):
        return _MACHINE.get(self.machine, f"0x{self.machine:x}")

    @property
    def is_dll(self):
        return bool(self.characteristics & 0x2000)

    @property
    def subsystem_name(self):
        return _SUBSYS.get(self.subsystem, str(self.subsystem))

    @property
    def aslr(self):
        return bool(self.dll_characteristics & _DYNAMIC_BASE)

    @property
    def high_entropy(self):
        return bool(self.dll_characteristics & _HIGH_ENTROPY)

    @property
    def dep(self):
        return bool(self.dll_characteristics & _NX_COMPAT)

    @property
    def cfg(self):
        return bool(self.dll_characteristics & _GUARD_CF)

    @property
    def force_integrity(self):
        return bool(self.dll_characteristics & _FORCE_INTEGRITY)

    @property
    def no_seh(self):
        return bool(self.dll_characteristics & _NO_SEH)


def pe_checksec(pe):
    hdr("Mitigations (PE / DllCharacteristics)")
    kv("Arch", f"{pe.arch}-{pe.bits}")
    kv("Type", "DLL" if pe.is_dll else "EXE")
    kv("Subsystem", pe.subsystem_name)
    kv("ASLR", "Yes" if pe.aslr else "No", C.G if pe.aslr else C.Y)
    kv("High-entropy VA", "Yes" if pe.high_entropy else "No",
       C.G if pe.high_entropy else C.GR)
    kv("DEP (NX)", "Yes" if pe.dep else "No", C.G if pe.dep else C.Y)
    kv("Control Flow Guard", "Yes" if pe.cfg else "No", C.G if pe.cfg else C.Y)
    kv("Force Integrity", "Yes" if pe.force_integrity else "No")
    kv("NO_SEH flag", "Yes" if pe.no_seh else "No")


def pe_apis(pe):
    hdr("Suspicious Windows APIs (by name in the image)")
    hits = []
    for name, why in _PE_DANGER.items():
        if name.encode() in pe.data:
            hits.append(name)
            warn(f"{C.BOLD}{name:<20}{C.RST} {C.DIM}{why}{C.RST}")
    if not hits:
        info("none of the usual suspects found by name")
    return hits


def cmd_triage_pe(path):
    pe = MiniPE(path)
    hdr("Target")
    kv("File", path)
    kv("Format", "PE (Windows)")
    pe_checksec(pe)
    pe_apis(pe)
    # strings analysis is format-agnostic -> reuse the ELF triage scanner
    from .triage import interesting_strings
    interesting_strings(pe)
    print()
    info("ctfkit focuses on Linux ELF for exploitation; this is PE triage only.")
    good("for deep PE work use Ghidra / x64dbg / pe-bear.")
