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

**Status: Supported (MSVC target)**

Compile with the MSVC target and debug info:

```bash
rustc -g -O my_program.rs -o my_program.exe --edition 2021 --target x86_64-pc-windows-msvc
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

Because Rust statically links `core`/`alloc`/`std` into the executable, a Rust binary contains many more functions than a dynamically-linked C++ binary, including LLVM PC-relative jump tables (`lea + movsxd + add + jmp reg`) and unwinding metadata. `ent8` automatically detects LLVM indirect jump tables, preserves exception-handler functions and original `UNWIND_INFO` for relocated `.textx` frames, and enables safe transform gating for large/complex Rust functions.

Verified on Rust MSVC (`rustc 1.100.1`): integer math/hashing, `Vec`/`BTreeMap`/`HashMap`/`String`, multi-arm `match` jump tables, `f64` math and `Display` float formatting (`println!("{:.6}")`), `-C panic=abort`, and `std::panic::catch_unwind`.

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
| Rust (MSVC) | Native | Supported | LLVM jump tables, float formatting, and `catch_unwind` verified |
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
