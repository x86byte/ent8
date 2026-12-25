#!/usr/bin/env python3
"""Static hardening verifier for protected x64 and x86 PE outputs."""

import re
import struct
import sys
from pathlib import Path

ENT8_EXT_SEAL_MAX_WINS = 12


def parse_pe(data: bytes) -> dict:
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 0x108 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE header")
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    ts = struct.unpack_from("<I", data, e_lfanew + 8)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"Expected PE32 (0x10B) or PE32+ (0x20B), got {hex(magic)}")
    is64 = magic == 0x20B
    ep = struct.unpack_from("<I", data, opt + 16)[0]
    num_rva_off = opt + (108 if is64 else 92)
    dd_off = opt + (112 if is64 else 96)
    num_rva = struct.unpack_from("<I", data, num_rva_off)[0]
    dbg_rva, dbg_sz = (0, 0)
    if num_rva > 6 and dd_off + 7 * 8 <= len(data):
        dbg_rva, dbg_sz = struct.unpack_from("<II", data, dd_off + 6 * 8)
    secs = []
    for i in range(nsec):
        so = opt + opt_sz + i * 40
        if so + 40 > len(data):
            raise ValueError("Truncated section header")
        name = data[so : so + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, so + 8)
        chars = struct.unpack_from("<I", data, so + 36)[0]
        secs.append((name, va, vsz, rptr, rsz, chars))
    return {
        "is64": is64,
        "ep": ep,
        "timestamp": ts,
        "dbg": (dbg_rva, dbg_sz),
        "sections": secs,
    }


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


def check_seal_header(data: bytes, pe: dict, label: str) -> list[str]:
    errs = []
    secs = pe["sections"]
    if len(secs) < 4:
        return [f"{label}: expected at least 4 sections for seal check, got {len(secs)}"]
    keys_sec = secs[-3]
    _, _, _, k_rptr, k_rsz, _ = keys_sec
    if k_rsz < 0x180 or k_rptr + 0x180 > len(data):
        return [f"{label}: key-store section '{keys_sec[0]}' too small for seal header"]
    nd = k_rptr + 256
    salt = struct.unpack_from("<I", data, nd + 0)[0]
    stub_len_enc = struct.unpack_from("<I", data, nd + 8)[0]
    cookie_enc = struct.unpack_from("<I", data, nd + 16)[0]
    win_cnt = struct.unpack_from("<I", data, nd + 20)[0]
    init_flag = struct.unpack_from("<I", data, k_rptr + 352)[0]
    strike = struct.unpack_from("<I", data, k_rptr + 356)[0]
    ext_win_cnt = struct.unpack_from("<I", data, k_rptr + 368)[0]
    if salt == 0:
        errs.append(f"{label}: seal session_salt is zero")
    if stub_len_enc == 0:
        errs.append(f"{label}: seal stub_len is zero")
    if cookie_enc == 0:
        errs.append(f"{label}: seal tamper_cookie is zero")
    if win_cnt == 0 or win_cnt > 16:
        errs.append(f"{label}: invalid seal win_count={win_cnt}")
    if ext_win_cnt > ENT8_EXT_SEAL_MAX_WINS:
        errs.append(f"{label}: invalid ext_seal win_count={ext_win_cnt}")
    if init_flag != 0:
        errs.append(f"{label}: init_flag must be 0 on disk, got {init_flag}")
    if strike != 0:
        errs.append(f"{label}: strike must be 0 on disk, got {strike}")
    return errs


def check_oep_hidden(data: bytes, pe: dict, orig_oep: int, label: str) -> list[str]:
    errs = []
    if len(pe["sections"]) < 3 or orig_oep == 0:
        return errs
    _, _, _, k_rptr, k_rsz, _ = pe["sections"][-3]
    oep_bytes = struct.pack("<I", orig_oep)
    if k_rptr + k_rsz <= len(data):
        kdata = data[k_rptr : k_rptr + k_rsz]
        pos = kdata.find(oep_bytes)
        if pos != -1:
            errs.append(f"{label}: raw original OEP {hex(orig_oep)} found in key-store at +{hex(pos)}")
    if pe["is64"] and len(data) >= 0x100:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        opt = e_lfanew + 24
        num_rva = struct.unpack_from("<I", data, opt + 108)[0]
        if num_rva > 3 and opt + 112 + 4 * 8 <= len(data):
            ex_rva, ex_sz = struct.unpack_from("<II", data, opt + 112 + 3 * 8)
            foff = rva_to_file_offset(pe, ex_rva)
            if foff is not None and ex_sz >= 12 and foff + ex_sz <= len(data):
                for ei in range(0, ex_sz - (ex_sz % 12), 12):
                    beg, end, _ = struct.unpack_from("<III", data, foff + ei)
                    if beg == orig_oep or end == orig_oep:
                        errs.append(
                            f"{label}: original OEP {hex(orig_oep)} exposed in .pdata entry #{ei // 12} "
                            f"({hex(beg)}..{hex(end)})"
                        )
                        break
    if pe["ep"] == orig_oep:
        errs.append(f"{label}: protected EP equals original OEP {hex(orig_oep)}")
    return errs


def check_forbidden_secrets(data: bytes, secrets: list[str], label: str) -> list[str]:
    errs = []
    for s in secrets:
        if s.encode("ascii") in data:
            errs.append(f"{label}: plaintext ASCII secret leaked: {s!r}")
        if s.encode("utf-16le") in data:
            errs.append(f"{label}: plaintext UTF-16LE secret leaked: {s!r}")
    return errs


def self_test() -> int:
    # Build minimal synthetic PE32+ image containing RSDS leak, non-zero debug dir, and .ndata section
    buf = bytearray(0x800)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x80 + 6, 4)  # 4 sections
    struct.pack_into("<H", buf, 0x80 + 20, 0xF0)  # sizeof optional header
    opt = 0x80 + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 16, 0x600)  # EP
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<II", buf, opt + 112 + 6 * 8, 0x280, 28)  # non-zero debug dir
    so = opt + 0xF0
    for i, (nm, va, rptr) in enumerate(
        [(b".text\x00\x00\x00", 0x200, 0x200), (b".ndata\x00\x00", 0x400, 0x400), (b".ent81\x00\x00", 0x600, 0x600), (b".ent82\x00\x00", 0x700, 0x700)]
    ):
        o = so + i * 40
        buf[o : o + 8] = nm
        struct.pack_into("<IIII", buf, o + 8, 0x200 if i < 2 else 0x100, va, 0x200 if i < 2 else 0x100, rptr)
    struct.pack_into("<I", buf, 0x280 + 12, 2)  # IMAGE_DEBUG_TYPE_CODEVIEW
    buf[0x2C0:0x2C4] = b"RSDS"
    buf[0x2D8:0x2E2] = b"C:\\a\\b.pdb"
    buf[0x300:0x30D] = b"TOP_SECRET_42"
    pe = parse_pe(bytes(buf))
    dbg_errs = check_debug_stripped(bytes(buf), pe, "synthetic")
    sec_errs = check_no_default_sections(pe, "synthetic")
    seal_errs = check_seal_header(bytes(buf), pe, "synthetic")
    secret_errs = check_forbidden_secrets(bytes(buf), ["TOP_SECRET_42"], "synthetic")
    if len(dbg_errs) < 2 or len(sec_errs) != 1 or not seal_errs or len(secret_errs) != 1:
        print(
            f"FAIL self-test: dbg={dbg_errs} sec={sec_errs} seal={seal_errs} secret={secret_errs}",
            file=sys.stderr,
        )
        return 1
    # Verify type 20 (EX_DLLCHARACTERISTICS / CET metadata) + valid seal header pass.
    cet_buf = bytearray(buf)
    struct.pack_into("<I", cet_buf, 0x280 + 12, 20)
    cet_buf[0x2C0:0x2E2] = b"\x00" * (0x2E2 - 0x2C0)
    cet_buf[0x300:0x30D] = b"\x00" * 13
    struct.pack_into("<I", cet_buf, 0x400 + 256 + 0, 0xAABBCCDD)  # salt
    struct.pack_into("<I", cet_buf, 0x400 + 256 + 8, 0x12345678)  # stub_len (masked)
    struct.pack_into("<I", cet_buf, 0x400 + 256 + 16, 0x87654321)  # cookie (masked)
    struct.pack_into("<I", cet_buf, 0x400 + 256 + 20, 4)  # win_count
    struct.pack_into("<I", cet_buf, 0x400 + 352, 0)  # init_flag
    struct.pack_into("<I", cet_buf, 0x400 + 356, 0)  # strike
    struct.pack_into("<I", cet_buf, 0x400 + 368, 8)  # ext win_count
    cet_pe = parse_pe(bytes(cet_buf))
    if (
        check_debug_stripped(bytes(cet_buf), cet_pe, "synthetic_cet")
        or check_seal_header(bytes(cet_buf), cet_pe, "synthetic_seal")
        or check_oep_hidden(bytes(cet_buf), cet_pe, 0x116D, "synthetic_oep")
        or check_forbidden_secrets(bytes(cet_buf), ["TOP_SECRET_42"], "synthetic_sec")
    ):
        print("FAIL self-test: valid CET/seal/OEP/secret check failed", file=sys.stderr)
        return 1
    # Verify raw OEP detection catches leaks in key-store and .pdata exception directory.
    struct.pack_into("<I", cet_buf, 0x400 + 0x20, 0x116D)
    if not check_oep_hidden(bytes(cet_buf), cet_pe, 0x116D, "synthetic_oep_leak"):
        print("FAIL self-test: failed to catch raw OEP leak", file=sys.stderr)
        return 1
    pdata_buf = bytearray(cet_buf)
    struct.pack_into("<I", pdata_buf, 0x400 + 0x20, 0)
    struct.pack_into("<II", pdata_buf, opt + 112 + 3 * 8, 0x700, 12)  # exception dir -> .ent82
    struct.pack_into("<III", pdata_buf, 0x700, 0x1000, 0x116D, 0x710)
    pdata_pe = parse_pe(bytes(pdata_buf))
    if not check_oep_hidden(bytes(pdata_buf), pdata_pe, 0x116D, "synthetic_pdata_oep_leak"):
        print("FAIL self-test: failed to catch .pdata OEP leak", file=sys.stderr)
        return 1
    print("PASS: verify_hardening.py self-test")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(
            "usage: verify_hardening.py [--self-test] [--forbid-default-sections] [--check-seal] "
            "[--orig <orig.exe>] [--forbid-secret <str>] <protected.exe> [...]",
            file=sys.stderr,
        )
        return 2
    forbid_default = False
    check_seal = False
    orig_path: str | None = None
    secrets: list[str] = []
    paths: list[str] = []
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--self-test":
            return self_test()
        if arg == "--forbid-default-sections":
            forbid_default = True
        elif arg == "--check-seal":
            check_seal = True
        elif arg == "--orig" and i + 1 < len(argv):
            i += 1
            orig_path = argv[i]
        elif arg == "--forbid-secret" and i + 1 < len(argv):
            i += 1
            secrets.append(argv[i])
        else:
            paths.append(arg)
        i += 1
    if not paths:
        print("usage: verify_hardening.py [--forbid-default-sections] [--check-seal] <protected.exe> [...]", file=sys.stderr)
        return 2
    orig_pe = parse_pe(Path(orig_path).read_bytes()) if orig_path else None
    all_errs: list[str] = []
    for raw_path in paths:
        p = Path(raw_path)
        data = p.read_bytes()
        pe = parse_pe(data)
        errs = check_debug_stripped(data, pe, p.name)
        if forbid_default:
            errs.extend(check_no_default_sections(pe, p.name))
        if check_seal:
            errs.extend(check_seal_header(data, pe, p.name))
        if orig_pe is not None:
            if pe["timestamp"] == orig_pe["timestamp"]:
                errs.append(f"{p.name}: TimeDateStamp preserved verbatim ({hex(pe['timestamp'])})")
            errs.extend(check_oep_hidden(data, pe, orig_pe["ep"], p.name))
        if secrets:
            errs.extend(check_forbidden_secrets(data, secrets, p.name))
        if errs:
            all_errs.extend(errs)
            for e in errs:
                print(f"FAIL: {e}")
        else:
            notes = ["debug dir zeroed", "0 RSDS/NB10 PDB leaks"]
            if forbid_default:
                notes.append("no default section names")
            if check_seal:
                notes.append("seal header valid")
            if orig_pe is not None:
                notes.append("timestamp randomized & OEP hidden")
            if secrets:
                notes.append(f"{len(secrets)} secret(s) absent")
            print(f"PASS: {p.name} ({', '.join(notes)})")
    return 1 if all_errs else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
