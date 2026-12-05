# ent8

ent8 is a Bin2Bin x64 Windows PE binary protection engine for C++ and Rust software.

It transforms compiled 64-bit Windows executables, libraries, and drivers (`.exe`, `.dll`, `.sys`) directly at the binary level without requiring source code modifications or custom compiler toolchains. ent8 reconstructs per-function control flow and dataflow semantics, applies layered binary protections, and emits a standalone protected PE while preserving Windows x64 exception unwinding and runtime behavior.

## Protections

- Control flow: CFG-aware control flow flattening with randomized 32-bit XOR-masked state tokens, basic block shuffling, and branch widening (`rel8` to `rel32`).
- Algebraic and data obfuscation: 11-variant flag-safe Mixed Boolean-Arithmetic (MBA) rewrites (`ADD`, `SUB`, `XOR`, `AND`, `OR`), 3-variant invertible constant encoding (affine XOR-add, modular-inverse multiplicative bijection mod 2^32, rotate-XOR-add), RIP-relative LEA mangling, and flag-preserving stack expansion.
- Opaque predicates: runtime input-dependent number-theoretic invariants seeded from live registers (`x*(x+1) mod 2 == 0`, `(2k+1)^2 - 1 mod 8 == 0`, Collberg-Thomborson quadratic non-residue mod 8), plus division, XOR-chain, and rotate predicates.
- Anti-disassembly and PE layer: `0xFF` jump-over-trap mangling, multi-byte NOP and trap splicing, register confusion, fake call graphs, memory fences, and layered entry-point encryption.
- PE and unwind compatibility: full PDB symbol support with automatic PDB-less `.pdata` fallback, MSVC and LLVM (`jmp reg`) indirect jump-table detection, `.pdata` / `UNWIND_INFO` preservation for C++ `try`/`catch` and Rust `panic::catch_unwind`, and Rust runtime/stdlib separation from user crate code.

## Building

Requirements: Windows 10/11 x64, Visual Studio 2022 or newer (MSVC C++20), CMake 3.20 or newer.

```sh
git clone https://github.com/x86byte/ent8.git
cd ent8
cmake -S . -B build -A x64
cmake --build build --config Release --parallel
```

All dependencies (`Zydis`, `Zycore`, `AsmJit`, `raw_pdb`) are fetched automatically via CMake FetchContent. The compiled binary is written to `build\bin\Release\ent8.exe`.

## Usage

### C and C++ Developers (MSVC)

Compile with PDB debug symbols for full function coverage, or pass a stripped x64 PE directly to use the `.pdata` fallback:

```sh
cl /std:c++20 /EHsc /Zi /O2 /Gy /MD app.cpp /Fe:app.exe /link /DEBUG:FULL /OPT:REF /OPT:ICF
ent8.exe app.exe
```

Output is written alongside the input as `app.obf.exe`.

### Rust Developers (MSVC Target)

Compile using the `x86_64-pc-windows-msvc` target with debug info enabled (`rustc -g -O` or `debug = true` under `[profile.release]` in `Cargo.toml`):

```sh
rustc -g -O --edition 2021 --target x86_64-pc-windows-msvc app.rs -o app.exe
ent8.exe app.exe
```

ent8 automatically detects Rust binaries, keeps statically-linked runtime and stdlib internals (`core::`, `alloc::`, `std::`, `gimli::`, `addr2line::`, and related crates) compact while applying full protection to user crate functions, detects LLVM indirect jump tables, and preserves unwinding metadata.

## Documentation

- [Features](doc/features.md)
- [Architecture](doc/architecture.md)
- [Language Support](doc/languages.md)
- [FAQ](doc/faq.md)
- [Security Policy](SECURITY.md)
- [Maintainers](MAINTAINERS.md)

## Testing and Acknowledgments

ent8 is tested against C++20 and Rust benchmark applications (`tests/bench_taskmgr_cpp.cpp`, `tests/bench_taskmgr_rs.rs`, DLL harness) and real-world Windows PE, SEH, and CoreMark binaries from [aftermathlabs/bintests](https://github.com/aftermathlabs/bintests). Thanks to AftermathLabs for maintaining an open Windows PE binary rewriting test suite.

## License

GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
