#!/usr/bin/env python3
"""Static hardening verifier for protected x64 PE outputs."""

import re
import struct
import sys
from pathlib import Path


def parse_pe(data: bytes) -> dict:
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 0x108 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE header")
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20B), got {hex(magic)}")
    ep = struct.unpack_from("<I", data, opt + 16)[0]
    num_rva = struct.unpack_from("<I", data, opt + 108)[0]
    dbg_rva, dbg_sz = (0, 0)
    if num_rva > 6:
        dbg_rva, dbg_sz = struct.unpack_from("<II", data, opt + 112 + 6 * 8)
    secs = []
    for i in range(nsec):
        so = opt + opt_sz + i * 40
        name = data[so : so + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, so + 8)
        chars = struct.unpack_from("<I", data, so + 36)[0]
        secs.append((name, va, vsz, rptr, rsz, chars))
    return {"ep": ep, "dbg": (dbg_rva, dbg_sz), "sections": secs}


def rva_to_file_offset(pe: dict, rva: int) -> int | None:
    for _, va, vsz, rptr, rsz, _ in pe["sections"]:
        span = max(vsz, rsz)
        if va <= rva < va + span:
            off = rptr + (rva - va)
            if off < rptr + rsz:
                return off
    return None


def check_debug_stripped(data: bytes, pe: dict, label: str) -> list[str]:
    errs = []
    dbg_rva, dbg_sz = pe["dbg"]
    if (dbg_rva, dbg_sz) != (0, 0):
        # Allow only IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS (type 20) CET metadata entries.
        foff = rva_to_file_offset(pe, dbg_rva)
        if foff is None or dbg_sz < 28 or (dbg_sz % 28) != 0 or foff + dbg_sz > len(data):
            errs.append(f"{label}: IMAGE_DIRECTORY_ENTRY_DEBUG malformed or non-empty: {pe['dbg']}")
        else:
            for i in range(0, dbg_sz, 28):
                dbg_type = struct.unpack_from("<I", data, foff + i + 12)[0]
                if dbg_type != 20:
                    errs.append(f"{label}: disallowed IMAGE_DEBUG_DIRECTORY entry type={dbg_type}")
    for m in re.finditer(rb"RSDS.{20}[^\x00]{1,260}\.pdb", data, re.DOTALL):
        errs.append(f"{label}: leaked CodeView RSDS PDB path at file offset {hex(m.start())}")
    for m in re.finditer(rb"NB10.{8}[^\x00]{1,260}\.pdb", data, re.DOTALL):
        errs.append(f"{label}: leaked CodeView NB10 PDB path at file offset {hex(m.start())}")
    return errs


def check_no_default_sections(pe: dict, label: str) -> list[str]:
    banned = {".ndata", ".rsdata", ".textx"}
    found = [name for name, *_ in pe["sections"] if name in banned]
    if found:
        return [f"{label}: default static section name(s) present: {found}"]
    return []


def self_test() -> int:
    # Build minimal synthetic PE32+ image containing RSDS leak, non-zero debug dir, and .ndata section
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x80 + 6, 1)  # 1 section
    struct.pack_into("<H", buf, 0x80 + 20, 0xF0)  # sizeof optional header
    opt = 0x80 + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<II", buf, opt + 112 + 6 * 8, 0x200, 28)  # non-zero debug dir
    so = opt + 0xF0
    buf[so : so + 8] = b".ndata\x00\x00"
    struct.pack_into("<IIII", buf, so + 8, 0x200, 0x200, 0x200, 0x200)
    struct.pack_into("<I", buf, 0x200 + 12, 2)  # IMAGE_DEBUG_TYPE_CODEVIEW
    buf[0x240:0x244] = b"RSDS"
    buf[0x258:0x262] = b"C:\\a\\b.pdb"
    pe = parse_pe(bytes(buf))
    dbg_errs = check_debug_stripped(bytes(buf), pe, "synthetic")
    sec_errs = check_no_default_sections(pe, "synthetic")
    if len(dbg_errs) < 2 or len(sec_errs) != 1:
        print(f"FAIL self-test: dbg_errs={dbg_errs} sec_errs={sec_errs}", file=sys.stderr)
        return 1
    # Verify type 20 (EX_DLLCHARACTERISTICS / CET metadata) is accepted without PDB paths.
    cet_buf = bytearray(buf)
    struct.pack_into("<I", cet_buf, 0x200 + 12, 20)
    cet_buf[0x240:0x262] = b"\x00" * (0x262 - 0x240)
    cet_pe = parse_pe(bytes(cet_buf))
    if check_debug_stripped(bytes(cet_buf), cet_pe, "synthetic_cet"):
        print("FAIL self-test: type 20 CET debug entry rejected", file=sys.stderr)
        return 1
    print("PASS: verify_hardening.py self-test")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: verify_hardening.py [--self-test] [--forbid-default-sections] <protected.exe> [...]", file=sys.stderr)
        return 2
    forbid_default = False
    paths = []
    for arg in argv[1:]:
        if arg == "--self-test":
            return self_test()
        if arg == "--forbid-default-sections":
            forbid_default = True
        else:
            paths.append(arg)
    if not paths:
        print("usage: verify_hardening.py [--forbid-default-sections] <protected.exe> [...]", file=sys.stderr)
        return 2
    all_errs: list[str] = []
    for raw_path in paths:
        p = Path(raw_path)
        data = p.read_bytes()
        pe = parse_pe(data)
        errs = check_debug_stripped(data, pe, p.name)
        if forbid_default:
            errs.extend(check_no_default_sections(pe, p.name))
        if errs:
            all_errs.extend(errs)
            for e in errs:
                print(f"FAIL: {e}")
        else:
            extra = ", no default section names" if forbid_default else ""
            print(f"PASS: {p.name} (debug dir zeroed, 0 RSDS/NB10 PDB leaks{extra})")
    return 1 if all_errs else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
