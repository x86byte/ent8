# FAQ

## What does ent8 do?

ent8 is a Bin2Bin obfuscator for Windows PE binaries (`.exe`, `.dll`, `.sys`). It transforms compiled x64 and x86 machine code directly without requiring source code changes and writes `<name>.ent8.exe` (or `.ent8.dll` / `.ent8.sys`) alongside the input file (or to `-o <path>`).

## What architectures and formats are supported?

64-bit (PE32+ / x64) and 32-bit (PE32 / x86) Windows executables (`.exe`), dynamic-link libraries (`.dll`), and kernel-mode drivers (`.sys`). Managed .NET assemblies are not supported.

## Do I need a PDB file?

A matching `.pdb` file is recommended because it provides complete function names (including Rust crate vs. stdlib classification) and leaf-function boundaries. If no `.pdb` file is present, x64 targets automatically fall back to enumerating non-leaf functions from `.pdata` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`) plus call-discovered leaf functions, and x86 targets fall back to prologue/call-target discovery.

## Does ent8 support Rust binaries?

Yes. Compile with the `x86_64-pc-windows-msvc` target and debug info enabled (`rustc -g -O` or `debug = true` in `Cargo.toml`). ent8 handles LLVM indirect jump tables, preserves `.pdata` / `UNWIND_INFO` for `panic::catch_unwind`, and focuses full protection on your crate's functions rather than bloating statically-linked stdlib internals.

## Does C++ exception handling still work?

Yes. Functions owning exception handlers (`UNW_FLAG_EHANDLER` / `UNW_FLAG_UHANDLER`) are kept intact in `.text`, and relocated `.textx` functions preserve their original `UNWIND_INFO` RVAs in the merged `.pdata` table so Windows `RtlVirtualUnwind` can unwind cleanly across obfuscated frames.

## How long does protection take?

On a typical x64 desktop, small executables (< 100 KB) complete in under 1 to 3 seconds. Larger binaries with hundreds of functions complete in a few seconds.

## Is every run polymorphic?

Yes. Block shuffling, 32-bit CFF state tokens and XOR masks, MBA identity selection, constant encoding bijections, and probability gates are randomized per run, so protecting the same input twice yields distinct output binaries.

## What license does ent8 use?

ent8 is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See `LICENSE` in the repository root for full terms.
