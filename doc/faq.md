# FAQ

## What does ent8 do?

ent8 is a Bin2Bin obfuscator for Windows PE binaries (`.exe`, `.dll`, `.sys`). It transforms compiled x64 and x86 machine code directly without requiring source code changes and writes `<name>.ent8.exe` (or `.ent8.dll` / `.ent8.sys`) alongside the input file (or to `-o <path>`).

## What architectures and formats are supported?

64-bit (PE32+ / x64) and 32-bit (PE32 / x86) Windows executables (`.exe`), dynamic-link libraries (`.dll`), and kernel-mode drivers (`.sys`). Managed .NET assemblies, ELF, Mach-O, and ARM64 binaries are not supported.

## Do I need a PDB file?

A matching `.pdb` file is recommended because it provides complete function names (including Rust crate vs. stdlib classification) and leaf-function boundaries. If no `.pdb` file is present, x64 targets automatically fall back to enumerating non-leaf functions from `.pdata` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`) plus call-discovered leaf functions, and x86 targets fall back to prologue/call-target discovery.

## Does ent8 support Rust binaries?

Yes. Compile with the `x86_64-pc-windows-msvc` (or `i686-pc-windows-msvc`) target and debug info enabled (`rustc -g -O` or `debug = true` in `Cargo.toml`). ent8 handles LLVM indirect jump tables, preserves `.pdata` / `UNWIND_INFO` for `panic::catch_unwind`, routes active TLS callbacks through the pre-OEP verification gate, and focuses full protection on your crate's functions rather than bloating statically-linked stdlib internals.

## Does C++ exception handling still work?

Yes. Functions owning exception handlers (`UNW_FLAG_EHANDLER` / `UNW_FLAG_UHANDLER`) are kept intact in `.text`, and relocated code functions preserve their original `UNWIND_INFO` RVAs in the merged `.pdata` table so Windows `RtlVirtualUnwind` can unwind cleanly across obfuscated frames.

## Are Authenticode signatures, CFG, and CET preserved?

Input Authenticode signatures are stripped because rewriting invalidates the signature; ent8 prints a warning and you must re-sign the output. Control Flow Guard (`/guard:cf`) and Shadow Stack Compatibility (`/CETCOMPAT`) are preserved when compatible (`GuardCFFunctionTable` entries are remapped to relocated code addresses and type-20 CET debug metadata is retained).

## What protection profiles are available?

Select `--profile light`, `--profile balanced` (default), or `--profile max`. `light` skips heavy flattening, loop passes, and `need_fn_guard` for minimal overhead; `balanced` balances protection and runtime speed with sampling gates; `max` enables aggressive loop transforms, multi-block VM lifting, and denser integrity checks.

## How long does protection take?

On a typical x64 desktop, small executables (< 100 KB) complete in under 1 second. Larger multi-MB binaries (such as Rust samples or `aftermathlabs/bintests`) complete in 1 to 20 seconds (see `tests/benchmarks_dynamic.md`).

## Is every run polymorphic?

Yes. Section watermark digits (`.ent8<0..9>`), stub and resolver offsets, entry register save ordering, PEB check order, block shuffling, CFF state tokens, MBA identities, string cipher keys, decoy slack bytes, and randomized `TimeDateStamp` values vary per run.

## What license does ent8 use?

ent8 is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See `LICENSE` in the repository root for full terms.
