#!/usr/bin/env python3
"""Verify the obfuscated crackmes in ../challenges/."""

import subprocess
import sys
from pathlib import Path

CASES = [
    (
        "01_gatekeeper_x64.ent8.exe",
        ["E8-K3Y-91C4-GATE"],
        0,
        "ACCESS GRANTED",
        ["WRONG-KEY-000000"],
        1,
        "ACCESS DENIED",
    ),
    (
        "02_keygen_x86.ent8.exe",
        ["ent8_player", "C597-03F4-6B56-0B0B"],
        0,
        "REGISTERED",
        ["ent8_player", "0000-0000-0000-0000"],
        1,
        "INVALID REGISTRATION",
    ),
    (
        "03_rust_sigil_x64.ent8.exe",
        ["SIGIL-4F9A-7C21-B83D"],
        0,
        "SIGIL ACCEPTED",
        ["SIGIL-0000-0000-0000"],
        1,
        "SIGIL REJECTED",
    ),
]


def main() -> int:
    chal_dir = Path(__file__).resolve().parent.parent / "challenges"
    failed = 0
    for name, ga, grc, gout, ba, brc, bout in CASES:
        exe = chal_dir / name
        if not exe.exists():
            print(f"[FAIL] missing {exe}")
            failed += 1
            continue
        r_ok = subprocess.run([str(exe), *ga], capture_output=True, text=True, timeout=15)
        r_bad = subprocess.run([str(exe), *ba], capture_output=True, text=True, timeout=15)
        if r_ok.returncode != grc or gout not in r_ok.stdout:
            print(f"[FAIL] {name} good: rc={r_ok.returncode} out={r_ok.stdout!r}")
            failed += 1
        elif r_bad.returncode != brc or bout not in r_bad.stdout:
            print(f"[FAIL] {name} bad: rc={r_bad.returncode} out={r_bad.stdout!r}")
            failed += 1
        else:
            print(f"[PASS] {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
