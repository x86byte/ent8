#!/usr/bin/env python3
"""Verify all crackmes before and after ent8 protection."""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

CASES = [
    (
        "01_gatekeeper_x64.exe",
        ["E8-K3Y-91C4-GATE"],
        0,
        "ACCESS GRANTED",
        ["WRONG-KEY-000000"],
        1,
        "ACCESS DENIED",
    ),
    (
        "02_keygen_x86.exe",
        ["ent8_player", "C597-03F4-6B56-0B0B"],
        0,
        "REGISTERED",
        ["ent8_player", "0000-0000-0000-0000"],
        1,
        "INVALID REGISTRATION",
    ),
    (
        "03_state_machine_x64.exe",
        ["SM-84A2-F09C-3B7E-D156"],
        0,
        "STATE MACHINE UNLOCKED",
        ["SM-0000-0000-0000-0000"],
        1,
        "WRONG TOKEN",
    ),
    (
        "04_feistel_vault_x64.exe",
        ["B298E65CAD4C536F7C7DF9674F3A5856"],
        0,
        "VAULT OPEN",
        ["00112233445566778899AABBCCDDEEFF"],
        1,
        "VAULT LOCKED",
    ),
    (
        "05_rust_sigil_x64.exe",
        ["SIGIL-4F9A-7C21-B83D"],
        0,
        "SIGIL ACCEPTED",
        ["SIGIL-0000-0000-0000"],
        1,
        "SIGIL REJECTED",
    ),
]


def run_case(exe: Path, good_args, good_rc, good_out, bad_args, bad_rc, bad_out):
    r_ok = subprocess.run([str(exe), *good_args], capture_output=True, text=True, timeout=15)
    if r_ok.returncode != good_rc or good_out not in r_ok.stdout:
        raise RuntimeError(
            f"{exe.name} good case failed: rc={r_ok.returncode} (want {good_rc}) out={r_ok.stdout!r}"
        )
    r_bad = subprocess.run([str(exe), *bad_args], capture_output=True, text=True, timeout=15)
    if r_bad.returncode != bad_rc or bad_out not in r_bad.stdout:
        raise RuntimeError(
            f"{exe.name} bad case failed: rc={r_bad.returncode} (want {bad_rc}) out={r_bad.stdout!r}"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ent8", default=None, help="Path to ent8 executable to test protected outputs")
    ap.add_argument("--profile", default="balanced", choices=["light", "balanced", "max"])
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    failed = 0

    with tempfile.TemporaryDirectory(prefix="ent8_crackmes_") as tmp:
        tmp_dir = Path(tmp)
        for name, ga, grc, gout, ba, brc, bout in CASES:
            exe = here / name
            if not exe.exists():
                print(f"[SKIP] {name} (not built)")
                continue
            try:
                run_case(exe, ga, grc, gout, ba, brc, bout)
                if args.ent8:
                    prot = tmp_dir / name.replace(".exe", f".{args.profile}.ent8.exe")
                    cp = subprocess.run(
                        [args.ent8, str(exe), "-o", str(prot), "--profile", args.profile],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    if cp.returncode != 0 or not prot.exists():
                        raise RuntimeError(f"ent8 failed (rc={cp.returncode}): {cp.stdout}\n{cp.stderr}")
                    run_case(prot, ga, grc, gout, ba, brc, bout)
                    print(f"[PASS] {name} (orig + {args.profile})")
                else:
                    print(f"[PASS] {name} (orig)")
            except Exception as exc:
                print(f"[FAIL] {name}: {exc}")
                failed += 1

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
