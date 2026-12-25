#!/usr/bin/env python3
"""Local regression suite: parity, hardening, OEP leak scan, tamper blocking, double-protect."""

import argparse
import os
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OLD_XFER_64 = bytes.fromhex("4c01d88038cc0f85020000000f0bffe0")
OLD_UNMASK_64 = bytes.fromhex("4489e069c0")
OLD_UNMASK_32 = bytes.fromhex("89f869c0")
OLD_SIG_64 = bytes.fromhex("4881ec40030000")
OLD_SIG_32 = bytes.fromhex("81ec40030000")


def parse_pe(data: bytes) -> tuple[bool, int, list[tuple[str, int, int, int, int]]]:
    lf = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, lf + 24)[0]
    is64 = magic == 0x20B
    ep = struct.unpack_from("<I", data, lf + 40)[0]
    nsec = struct.unpack_from("<H", data, lf + 6)[0]
    opt_sz = struct.unpack_from("<H", data, lf + 20)[0]
    secs = []
    off = lf + 24 + opt_sz
    for _ in range(nsec):
        nm = data[off : off + 8].split(b"\x00")[0].decode("latin1")
        vs, va, rsz, rp = struct.unpack_from("<IIII", data, off + 8)
        secs.append((nm, va, vs, rp, rsz))
        off += 40
    return is64, ep, secs


def norm_out(raw: bytes) -> str:
    txt = raw.decode("latin1", "replace").replace("\r\n", "\n").strip()
    return re.sub(r"thread 'main' \(\d+\)", "thread 'main' (PID)", txt)


def run_timed(cmd: list[str], cwd: Path, iters: int = 3) -> tuple[int, str, str, float]:
    subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, cwd=cwd)
    ts = []
    rc, so, se = 0, "", ""
    for _ in range(iters):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, cwd=cwd)
        ts.append((time.perf_counter() - t0) * 1000.0)
        rc = p.returncode
        so = norm_out(p.stdout)
        se = norm_out(p.stderr)
    return rc, so, se, statistics.median(ts)


def check_oep_leaks(path: Path) -> list[str]:
    data = path.read_bytes()
    is64, _, secs = parse_pe(data)
    stub = next((s for s in secs if s[0] == ".ent81"), secs[-2] if len(secs) >= 3 else None)
    textx = next((s for s in secs if s[0] == ".ent82"), secs[-1] if len(secs) >= 3 else None)
    if not stub or not textx:
        return ["missing stub/textx sections"]
    lim = 8192
    sb = data[stub[3] : stub[3] + lim]
    tb = data[textx[3] : textx[3] + textx[4]]
    leaks = []
    if is64:
        if OLD_XFER_64 in sb:
            leaks.append("old_xfer64")
        if OLD_UNMASK_64 in sb:
            leaks.append("old_unmask64")
        if OLD_SIG_64 in tb:
            leaks.append("old_sig64")
    else:
        if OLD_UNMASK_32 in sb:
            leaks.append("old_unmask32")
        if OLD_SIG_32 in tb:
            leaks.append("old_sig32")
    return leaks


def run_tamper(orig_path: Path, prot_path: Path, tmp_dir: Path) -> tuple[int, int]:
    orig_b = orig_path.read_bytes()
    _, orig_ep, _ = parse_pe(orig_b)
    prot_b = prot_path.read_bytes()
    _, _, secs = parse_pe(prot_b)
    stub = next((s for s in secs if s[0] == ".ent81"), secs[-2])
    textx = next((s for s in secs if s[0] == ".ent82"), secs[-1])
    sb = prot_b[stub[3] : stub[3] + 12288]
    tb_end = textx[3] + len(prot_b[textx[3] : textx[3] + textx[4]].rstrip(b"\x00"))
    oep_off = next((rp + (orig_ep - va) for _, va, _, rp, rsz in secs if va <= orig_ep < va + rsz), None)
    cc_pat = next((p for p in [b"\x80\x38\xcc", b"\x41\x80\x3a\xcc", b"\x41\x80\x3b\xcc"] if p in sb), None)
    cc_pos = sb.rfind(cc_pat) if cc_pat else -1
    probes = []
    if cc_pos != -1:
        probes.append(("stub_cc", stub[3] + cc_pos + len(cc_pat) - 1))
    if oep_off is not None:
        probes.append(("orig_ep", oep_off + 1))
    probes.extend(
        [
            ("vm_bc", tb_end - 16),
            ("vm_sbox", tb_end - 600),
            ("vm_htab", tb_end - 1600),
            ("vm_code", tb_end - 3200),
        ]
    )
    blocked = 0
    for lbl, foff in probes:
        mut = bytearray(prot_b)
        mut[foff] ^= 0x01
        mp = tmp_dir / f"mut_{prot_path.stem}_{lbl}.exe"
        mp.write_bytes(mut)
        try:
            r = subprocess.run([str(mp)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, cwd=tmp_dir)
            if r.returncode != 0:
                blocked += 1
            else:
                print(f"  [TAMPER LEAK] {prot_path.name} {lbl}")
        finally:
            mp.unlink(missing_ok=True)
    return blocked, len(probes)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ent8", required=True)
    ap.add_argument("--targets", required=True)
    ap.add_argument("--iters", type=int, default=3)
    ap.add_argument("--include-system", action="store_true")
    args = ap.parse_args()

    ent8 = Path(args.ent8).resolve()
    tdir = Path(args.targets).resolve()
    vh = Path(__file__).resolve().parent / "verify_hardening.py"
    fails = 0

    with tempfile.TemporaryDirectory(prefix="ent8_suite_") as tmp:
        tmp_p = Path(tmp)
        for name, run_args in [
            ("hello", []),
            ("test_hide", []),
            ("taskmgr_cpp", []),
            ("taskmgr_rs", []),
            ("hello_rs", []),
            ("realworld_cpp", []),
            ("realworld_rs", []),
            ("vm_torture", []),
            ("x86_probe", []),
            ("x86_pdbless", []),
        ]:
            src = tdir / f"{name}.exe"
            if not src.exists():
                continue
            dst = tmp_p / src.name
            shutil.copy2(src, dst)
            pdb = src.with_suffix(".pdb")
            if pdb.exists():
                shutil.copy2(pdb, dst.with_suffix(".pdb"))
            t0 = time.perf_counter()
            pr = subprocess.run([str(ent8), str(dst)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp_p)
            pms = (time.perf_counter() - t0) * 1000.0
            ent_out = tmp_p / f"{name}.ent8.exe"
            if pr.returncode != 0 or not ent_out.exists():
                print(f"[FAIL-PROT] {name}.exe rc={pr.returncode}")
                fails += 1
                continue
            b_rc, b_so, b_se, b_ms = run_timed([str(dst)] + run_args, tmp_p, args.iters)
            o_rc, o_so, o_se, o_ms = run_timed([str(ent_out)] + run_args, tmp_p, args.iters)
            leaks = check_oep_leaks(ent_out)
            ok = (b_rc == o_rc) and (b_so == o_so) and (b_se == o_se) and not leaks
            is64, _, _ = parse_pe(ent_out.read_bytes())
            if is64:
                vp = subprocess.run([sys.executable, str(vh), str(ent_out)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                if vp.returncode != 0:
                    ok = False
                    print(f"  [FAIL-VH] {name}: {vp.stdout.decode('latin1', 'replace').strip()}")
            dp = subprocess.run([str(ent8), str(ent_out)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp_p)
            if dp.returncode == 0:
                ok = False
                print(f"  [FAIL-DOUBLE] {name} allowed double-protect")
            print(f"[{'PASS' if ok else 'FAIL'}] {name+'.exe':16s} prot={pms:6.0f}ms run={b_ms:6.1f}->{o_ms:6.1f}ms leaks={leaks}")
            if not ok:
                fails += 1
            if name in ("test_hide", "hello_rs", "x86_probe"):
                blk, tot = run_tamper(dst, ent_out, tmp_p)
                print(f"  tamper {name}: {blk}/{tot} blocked")
                if blk != tot:
                    fails += 1

        if args.include_system:
            for label, src, rargs in [
                ("cmd", Path(r"C:\Windows\System32\cmd.exe"), ["/c", "echo OK"]),
                ("curl", Path(r"C:\Windows\System32\curl.exe"), ["--version"]),
            ]:
                if not src.exists():
                    continue
                dst = tmp_p / src.name
                shutil.copy2(src, dst)
                pr = subprocess.run([str(ent8), str(dst)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp_p)
                ent_out = tmp_p / f"{label}.ent8.exe"
                if pr.returncode != 0 or not ent_out.exists():
                    print(f"[FAIL-PROT] {label}.exe")
                    fails += 1
                    continue
                b_rc, b_so, b_se, b_ms = run_timed([str(dst)] + rargs, tmp_p, args.iters)
                o_rc, o_so, o_se, o_ms = run_timed([str(ent_out)] + rargs, tmp_p, args.iters)
                vp = subprocess.run([sys.executable, str(vh), str(ent_out)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                leaks = check_oep_leaks(ent_out)
                ok = (b_rc == o_rc) and (b_so == o_so) and (b_se == o_se) and (vp.returncode == 0) and not leaks
                print(f"[{'PASS' if ok else 'FAIL'}] {label+'.exe':16s} run={b_ms:6.1f}->{o_ms:6.1f}ms leaks={leaks}")
                if not ok:
                    fails += 1

    print(f"SUITE RESULT: {'PASS' if fails == 0 else f'FAIL ({fails})'}")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
