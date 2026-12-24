#!/usr/bin/env python3
import argparse
import glob
import os
import re
import subprocess
import sys
from pathlib import Path


def parse_ver(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in s.split("."))


def fmt_ver(v: tuple[int, ...]) -> str:
    return ".".join(str(x) for x in v)


def check_bundle(
    root: Path,
    binary_rel: str,
    max_glibc: tuple[int, ...],
    max_glibcxx: tuple[int, ...],
    max_cxxabi: tuple[int, ...],
    run_plugin_smoke: bool,
) -> int:
    errors: list[str] = []
    binary = root / binary_rel
    if not binary.is_file():
        print(f"[FAIL] Binary not found: {binary}")
        return 1

    lib_dir = root / "lib"
    plugin_dir = root / "plugins"
    targets: list[Path] = [binary]
    if lib_dir.is_dir():
        targets.extend(sorted(Path(p) for p in glob.glob(str(lib_dir / "*.so*")) if os.path.isfile(p)))
    if plugin_dir.is_dir():
        targets.extend(sorted(Path(p) for p in glob.glob(str(plugin_dir / "*" / "*.so")) if os.path.isfile(p)))

    print(f"[*] Checking {len(targets)} ELF files under {root}")

    for path in targets:
        rel = path.relative_to(root)
        dyn = subprocess.check_output(["readelf", "-d", str(path)], text=True, errors="ignore")
        if "(RPATH)" in dyn:
            errors.append(f"{rel}: uses deprecated DT_RPATH (use DT_RUNPATH instead)")
        runpath_m = re.search(r"\(RUNPATH\).*\[([^\]]*)\]", dyn)
        runpath = runpath_m.group(1) if runpath_m else ""
        if path == binary and "$ORIGIN" not in runpath:
            errors.append(f"{rel}: missing $ORIGIN in DT_RUNPATH (got '{runpath}')")
        if plugin_dir in path.parents and "$ORIGIN" not in runpath:
            errors.append(f"{rel}: plugin missing $ORIGIN in DT_RUNPATH (got '{runpath}')")

        ldd_env = os.environ.copy()
        if lib_dir.is_dir():
            prev = ldd_env.get("LD_LIBRARY_PATH", "")
            ldd_env["LD_LIBRARY_PATH"] = f"{lib_dir}:{prev}" if prev else str(lib_dir)
        ldd_out = subprocess.check_output(["ldd", str(path)], text=True, errors="ignore", env=ldd_env)
        for line in ldd_out.splitlines():
            if "not found" in line:
                errors.append(f"{rel}: unresolved library: {line.strip()}")

        vers = subprocess.check_output(["readelf", "-V", str(path)], text=True, errors="ignore")
        gl = [parse_ver(m) for m in re.findall(r"GLIBC_(\d+\.\d+(?:\.\d+)?)", vers)]
        cx = [parse_ver(m) for m in re.findall(r"GLIBCXX_(\d+\.\d+(?:\.\d+)?)", vers)]
        ab = [parse_ver(m) for m in re.findall(r"CXXABI_(\d+\.\d+(?:\.\d+)?)", vers)]
        if gl and max(gl) > max_glibc:
            errors.append(f"{rel}: requires GLIBC_{fmt_ver(max(gl))} > target {fmt_ver(max_glibc)}")
        if cx and max(cx) > max_glibcxx:
            errors.append(f"{rel}: requires GLIBCXX_{fmt_ver(max(cx))} > target {fmt_ver(max_glibcxx)}")
        if ab and max(ab) > max_cxxabi:
            errors.append(f"{rel}: requires CXXABI_{fmt_ver(max(ab))} > target {fmt_ver(max_cxxabi)}")

    if run_plugin_smoke:
        env = os.environ.copy()
        env["QT_QPA_PLATFORM"] = "offscreen"
        env["QT_DEBUG_PLUGINS"] = "1"
        env["QT_PLUGIN_PATH"] = str(plugin_dir)
        if lib_dir.is_dir():
            prev = env.get("LD_LIBRARY_PATH", "")
            env["LD_LIBRARY_PATH"] = f"{lib_dir}:{prev}" if prev else str(lib_dir)
        try:
            proc = subprocess.run(
                [str(binary)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=2,
            )
            combined = proc.stdout + "\n" + proc.stderr
            if proc.returncode != 0:
                errors.append(f"plugin smoke exited unexpectedly with rc={proc.returncode}")
        except subprocess.TimeoutExpired as exc:
            out_s = (exc.stdout or b"").decode("utf-8", errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = (exc.stderr or b"").decode("utf-8", errors="ignore") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            combined = out_s + "\n" + err_s
        for line in combined.splitlines():
            if "Cannot load library" in line or "not found" in line.lower():
                errors.append(f"plugin smoke: {line.strip()}")

    if errors:
        print(f"[FAIL] {len(errors)} issue(s) found:")
        for e in errors:
            print(f"  - {e}")
        return 1

    print(
        f"[PASS] All {len(targets)} ELF files satisfy "
        f"GLIBC<={fmt_ver(max_glibc)}, GLIBCXX<={fmt_ver(max_glibcxx)}, "
        f"CXXABI<={fmt_ver(max_cxxabi)}, DT_RUNPATH, and ldd resolution."
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify ent8 Linux bundle linkage, RUNPATH, and glibc floor.")
    ap.add_argument("bundle_root", type=Path, help="Extracted bundle root (e.g. /opt/ent8 or AppDir)")
    ap.add_argument("--binary", default="bin/ent8", help="Relative path to ELF binary inside bundle_root")
    ap.add_argument("--max-glibc", default="2.35", help="Maximum allowed GLIBC symbol version")
    ap.add_argument("--max-glibcxx", default="3.4.30", help="Maximum allowed GLIBCXX symbol version")
    ap.add_argument("--max-cxxabi", default="1.3.13", help="Maximum allowed CXXABI symbol version")
    ap.add_argument("--plugin-smoke", action="store_true", help="Run offscreen Qt6 plugin load smoke check")
    args = ap.parse_args()
    return check_bundle(
        args.bundle_root,
        args.binary,
        parse_ver(args.max_glibc),
        parse_ver(args.max_glibcxx),
        parse_ver(args.max_cxxabi),
        args.plugin_smoke,
    )


if __name__ == "__main__":
    sys.exit(main())
