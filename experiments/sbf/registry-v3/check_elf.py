"""Check that registry-v3 binaries are sBPF v3 ELF files without dynamic linking.

For each file: ELF64 little-endian, e_machine EM_BPF (247), e_flags == 3 (sBPF v3), no
PT_DYNAMIC program header, no dynamic-linking sections (.dynamic, .dynsym, .dynstr,
.rel.dyn), a read-only (non-executable) segment for .rodata at virtual address 0 and an
executable segment for .text at 0x1_0000_0000 (the sBPF v3 memory layout). Prints one JSON
object per file with sizes and SHA-256.

Usage: python check_elf.py FILE.so [FILE.so ...]
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

PT_LOAD, PT_DYNAMIC = 1, 2
PF_X, PF_W, PF_R = 1, 2, 4
EM_BPF = 247
FORBIDDEN = {".dynamic", ".dynsym", ".dynstr", ".rel.dyn", ".rela.dyn"}


def check(path: Path):
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF", "not an ELF file"
    assert data[4] == 2 and data[5] == 1, "not ELF64 little-endian"
    (e_type, e_machine, _version, e_entry, e_phoff, e_shoff, e_flags, _ehsize, e_phentsize, e_phnum,
     e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    assert e_machine == EM_BPF, f"e_machine {e_machine}"
    assert e_flags == 3, f"e_flags {e_flags} (sBPF v3 requires 3)"
    segments = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        assert p_type != PT_DYNAMIC, "PT_DYNAMIC present"
        if p_type == PT_LOAD:
            segments.append({"vaddr": p_vaddr, "flags": p_flags, "size": p_memsz})
    sections = []
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    for i in range(e_shnum):
        name_off, sh_type, _flags, sh_addr, _off, sh_size = struct.unpack_from("<IIQQQQ", data, e_shoff + i * e_shentsize)
        end = data.index(b"\0", shstr_off + name_off)
        name = data[shstr_off + name_off:end].decode()
        sections.append({"name": name, "addr": sh_addr, "size": sh_size})
    names = {s["name"] for s in sections}
    assert not names & FORBIDDEN, f"dynamic sections present: {names & FORBIDDEN}"
    rodata = [s for s in segments if s["vaddr"] == 0]
    text = [s for s in segments if s["vaddr"] == 0x1_0000_0000]
    assert len(rodata) == 1 and rodata[0]["flags"] & PF_X == 0 and rodata[0]["flags"] & PF_W == 0, "rodata segment"
    assert len(text) == 1 and text[0]["flags"] & PF_X and text[0]["flags"] & PF_W == 0, "text segment"
    return {"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
            "e_flags": e_flags, "sbpfVersion": "v3", "entry": hex(e_entry),
            "textBytes": text[0]["size"], "rodataBytes": rodata[0]["size"],
            "sections": [s["name"] for s in sections if s["name"]]}


def main():
    for arg in sys.argv[1:]:
        print(json.dumps(check(Path(arg))))


if __name__ == "__main__":
    main()
