# Multi-Language Support

ent8 works on any 64-bit Windows PE binary — regardless of the source language. The only requirement is a matching PDB file for function analysis and control-flow reconstruction.

## Tested Languages

### C / C++ (MSVC)

**Status: Fully supported**

This is the primary target. Compile with debug info and obfuscate:

```bash
cl /EHsc /Zi /O2 /DEBUG my_program.cpp
ent8.exe my_program.exe
```

Output: `my_program.obf.exe`

### Rust

**Status: Partially supported — known stability issues**

Compile with the MSVC target and debug info:

```bash
rustc -g my_program.rs -o my_program.exe --edition 2021 --target x86_64-pc-windows-msvc
```

Or with Cargo (in `Cargo.toml`):

```toml
[profile.release]
debug = true
```

```bash
cargo build --release
ent8.exe target\release\my_program.exe
```

Rust with the MSVC target produces PDB files natively via `rustc -g`. The GNU target (`x86_64-pc-windows-gnu`) uses DWARF debug info which is not supported by ent8.

**Known issues — Rust crash after obfuscation:**

Rust binaries crash after obfuscation while identical logic compiled with C/C++ works perfectly. The crash is NOT caused by unwinding or panic behavior — it persists even with `-C panic=abort`. Testing with `-C panic=abort` proves this is unrelated to SEH or exception handling.

**Root cause:** Rust statically links its entire standard library into the binary. A simple `writeln!` of a float value pulls in `core::fmt::float::*` and `core::num::flt2dec::strategy::dragon::*` — functions with 20-240+ basic blocks, deep loop nests, and intricate control flow. ent8 applies ALL transforms (CFF, opaque predicates, MBA mutations, dead code injection, block shuffling) to ALL ~400+ functions in the binary, including these critical library internals.

This is the fundamental difference between Rust and C++ for bin2bin obfuscation:

| Aspect | C/C++ (MSVC) | Rust |
|--------|-------------|------|
| CRT/stdlib | Dynamic link (`msvcrt.dll`, `vcruntime140.dll`) | **Static link** into the binary |
| Functions in binary | User code only (~5-50 typical) | User code + full stdlib (~400+ typical) |
| Float formatting | `printf` / `iostream` in external DLL — **never obfuscated** | `core::fmt` in binary — **obfuscated** |
| Obfuscation scope | Only user functions | ALL functions including stdlib internals |

**What breaks specifically:** Float formatting via the `Display` trait for `f32`/`f64` (e.g., `println!("{}", float_val)`). Integer formatting, string operations, and all other tested functionality works correctly after obfuscation. The crash occurs because ent8's opaque predicates (especially `insert_division_opaque` which uses `idiv` without saving RAX/RDX) and CFF dispatcher injection can corrupt register state in complex library functions where the liveness analysis (built for MSVC-generated code) may not fully account for LLVM's code generation patterns.

**Verified behavior:**
- Integer formatting (`{}`, `{i32}`, `{u64}`) — works after obfuscation
- Float formatting (`Display` for `f32`/`f64`) — crashes after obfuscation
- Same float logic as C++ — C++ works, Rust crashes (because C++ float formatting lives in `msvcrt.dll`, not in the binary)

**Workaround:** If you need to protect Rust code:
1. Avoid `Display` / `Debug` formatting for floats in obfuscated binaries — cast to integers and format as integers instead
2. Compile the performance-critical / formatting-heavy parts in C/C++ and link
3. Use `println!("{:.0}", float_val)` carefully — any float Display formatting may trigger the crash
4. Testing thoroughly after obfuscation is mandatory

### C# / .NET

**Status: Not supported**

.NET assemblies are not standard PE executables in the same sense. They contain IL (Intermediate Language) bytecode that is JIT-compiled at runtime. ent8 operates on native x86-64 machine code and cannot process .NET assemblies.

For .NET protection, use dedicated .NET obfuscators (e.g., Dotfuscator, ConfuserEx, Obfuscar).

### Go

**Status: Partially supported (requires external PDB generation)**

Go does not produce PDB files natively. It uses DWARF debug information embedded in the PE binary. To use ent8 with Go binaries:

1. Build with debug info:
   ```bash
   go build -gcflags="-N -l" -o my_program.exe
   ```

2. Generate a PDB file using an external tool such as:
   - [llvm-pdbutil](https://llvm.org/docs/CommandGuide/llvm-pdbutil.html) (convert DWARF to PDB)
   - [Delve debugger](https://github.com/go-delve/delve) (can export PDB)

3. Place the `.pdb` file alongside the `.exe` and run ent8:
   ```bash
   ent8.exe my_program.exe
   ```

Without a PDB file, ent8 cannot analyze Go binaries.

### D

**Status: Supported (with MSVC backend)**

D can compile to native PE with PDB using the LDC compiler:

```bash
ldc2 -g -of=my_program.exe my_program.d
ent8.exe my_program.exe
```

### Nim

**Status: Supported (with MSVC backend)**

Nim can produce PDB files when using the MSVC backend:

```bash
nim c -d:release --debugger:native my_program.nim
ent8.exe my_program.exe
```

### Zig

**Status: Supported**

Zig produces PDB files on Windows by default:

```bash
zig build-exe my_program.zig
ent8.exe my_program.exe
```

## Language Compatibility Summary

| Language | PDB Support | ent8 Status | Notes |
|----------|-------------|-------------|-------|
| C / C++ (MSVC) | Native | Fully supported | Primary target — tested and verified |
| Rust (MSVC) | Native | Partial | Float formatting crashes — stdlib is static-linked and obfuscated |
| Rust (GNU) | DWARF | Not supported | Use MSVC target instead |
| C# / .NET | N/A | Not supported | IL bytecode, not native x64 |
| Go | DWARF only | Partial | Needs external PDB generation |
| D (LDC) | Native | Supported | Use MSVC backend |
| Nim (MSVC) | Native | Supported | Use `--debugger:native` |
| Zig | Native | Supported | Default on Windows |
| Fortran (ifort) | Native | Supported | Use MSVC-compatible output |
| Pascal (Delphi) | Native | Supported | Produces standard PE+PDB |

## Key Requirement

**ent8 requires PDB (Program Database) files for analysis.** Languages that produce DWARF debug info instead of PDB need an external conversion step. The PDB file must:

- Be in the same directory as the target binary
- Have a matching filename (e.g., `program.exe` + `program.pdb`)
- Contain function symbols and type information
