# Language Support

ent8 is a Bin2Bin x64 and x86 Windows PE protection engine and works on native 64-bit and 32-bit Windows PE binaries regardless of source language. A matching `.pdb` file provides complete function names and boundaries; when no `.pdb` is present, ent8 automatically falls back to `.pdata` (`RUNTIME_FUNCTION`) discovery on x64 and prologue/call-target discovery on x86.

## C and C++ (MSVC, x64 and x86)

Status: Supported (primary target).

Compile with debug info for full PDB symbol coverage, or pass a stripped PE directly:

```sh
cl /std:c++20 /EHsc /Zi /O2 /Gy /MD app.cpp /Fe:app.exe /link /DEBUG:FULL /OPT:REF /OPT:ICF
ent8.exe app.exe
```

32-bit x86 binaries built from `vcvars32.bat` (`cl`) use the same command. Verified on C and C++20 workloads including STL containers, floating-point math, multi-module DLLs, Windows SEH tests, `/guard:cf` + `/CETCOMPAT` builds, CoreMark (x86 and x64), and C++ `try`/`catch` exception unwinding.

## Rust (MSVC Target)

Status: Supported (MSVC target).

Compile with `x86_64-pc-windows-msvc` (or `i686-pc-windows-msvc`) and debug info enabled:

```sh
rustc -g -O --edition 2021 --target x86_64-pc-windows-msvc app.rs -o app.exe
ent8.exe app.exe
```

For Cargo projects, enable PDB generation in `Cargo.toml`:

```toml
[profile.release]
debug = true
```

```sh
cargo build --release
ent8.exe target\release\app.exe
```

The GNU target (`x86_64-pc-windows-gnu`) emits DWARF debug info instead of PDB and is not recommended; use the MSVC target on Windows for full function-name classification.

Because Rust statically links its standard library into the executable, ent8 automatically detects Rust binaries and separates runtime/stdlib internals (`core::`, `alloc::`, `std::`, `panic_unwind::`, `gimli::`, `addr2line::`, `hashbrown::`, `rustc_demangle::`, `object::`, `miniz_oxide::`) from user crate functions. User crate code receives full MBA, XOR-masked CFF, loop obfuscation, opaque predicates, and instruction mutation while keeping output size compact. LLVM indirect jump tables (`jmp reg`) and `UNWIND_INFO` are handled automatically, and active TLS callbacks are routed through the pre-OEP verification gate.

## Other Native Windows Languages

- D (LDC with MSVC backend): supported via `ldc2 -g`.
- Nim (MSVC backend): supported via `nim c -d:release --debugger:native`.
- Zig (Windows x64/x86): supported; emits PDB natively on Windows.
- Go: emits DWARF by default; works via `.pdata` fallback on x64 or external DWARF-to-PDB conversion.
- C# / .NET: not supported (MSIL bytecode rather than native x86/x64 machine code).
- ELF / Mach-O / ARM64: not supported (Windows PE x86/x64 only).
