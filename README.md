# ent8

**ent8** is a static x64 Windows PE binary protection framework developed to protect native **C++** and **Rust** software against reverse engineering and tampering.

It operates directly at the binary-to-binary level (`.exe`, `.dll`, `.sys`), reconstructing control flow and dataflow semantics before applying layered algebraic, structural, and anti-disassembly transformations while preserving Windows x64 unwinding and execution behavior.

## Capabilities

| Layer | Techniques |
| --- | --- |
| Control Flow | CFG-aware Control Flow Flattening with randomized 32-bit XOR-masked state tokens, basic block shuffling, branch widening (`rel8` to `rel32`) |
| Algebraic & Data | 11-variant flag-safe Mixed Boolean-Arithmetic (MBA) rewrites (`ADD`, `SUB`, `XOR`, `AND`, `OR`), 3-variant invertible constant encoding (affine XOR-add, modular-inverse multiplicative bijection mod 2^32, rotate-XOR-add), RIP-relative LEA mangling, flag-preserving stack expansion |
| Opaque Predicates | Runtime input-dependent number-theoretic invariants (`x(x+1) mod 2 == 0`, `(2k+1)^2 - 1 mod 8 == 0`, Collberg-Thomborson quadratic non-residue mod 8), division, XOR-chain, and rotate predicates |
| Anti-Disassembly | `0xFF` jump-over-trap mangling, multi-byte NOP/jump-trap splicing, register confusion, fake call graphs, memory fences, layered PE entry-point encryption |
| PE & Unwind Safety | Full PDB symbol analysis with automatic PDB-less `.pdata` fallback, MSVC + LLVM (`jmp reg`) jump-table detection, `.pdata` / `UNWIND_INFO` preservation for C++ `try`/`catch` and Rust `panic::catch_unwind`, Rust stdlib vs. user-crate separation |

## Building

Requirements: Windows 10/11 x64, Visual Studio 2022+ (MSVC C++20), CMake 3.20+.

```sh
git clone https://github.com/x86byte/ent8.git
cd ent8
cmake -S . -B build -A x64
cmake --build build --config Release --parallel
```

All dependencies (`Zydis`, `Zycore`, `AsmJit`, `raw_pdb`) are fetched automatically via CMake `FetchContent`. Output binary: `build\bin\Release\ent8.exe`.

## Usage

### C / C++ Developers (MSVC)

Compile with PDB debug symbols for full symbol coverage (or run directly on a stripped PE using the `.pdata` fallback):

```sh
cl /std:c++20 /EHsc /Zi /O2 /Gy /MD app.cpp /Fe:app.exe /link /DEBUG:FULL /OPT:REF /OPT:ICF
ent8.exe app.exe
# Output: app.obf.exe
```

### Rust Developers (MSVC Target)

Compile with the `x86_64-pc-windows-msvc` target and debug info enabled (`rustc -g -O` or `debug = true` in `Cargo.toml`):

```sh
rustc -g -O --edition 2021 --target x86_64-pc-windows-msvc app.rs -o app.exe
ent8.exe app.exe
# Output: app.obf.exe
```

`ent8` automatically detects Rust binaries, separates statically-linked runtime/stdlib internals (`core::`, `alloc::`, `std::`, `gimli::`, `addr2line::`, etc.) from user crate code, handles LLVM indirect jump tables, and preserves unwinding metadata.

## Documentation

- [Features](doc/features.md) — transform catalog and implementation details
- [Architecture](doc/architecture.md) — analysis and binary rewriting pipeline
- [Languages](doc/languages.md) — C/C++, Rust, and multi-language compatibility
- [FAQ](doc/faq.md) — common questions and troubleshooting
- [Security Policy](SECURITY.md) & [Maintainers](MAINTAINERS.md)

## Testing and Acknowledgments

Verified against C++20 and Rust benchmark applications (`tests/bench_taskmgr_cpp.cpp`, `tests/bench_taskmgr_rs.rs`, DLL harness) as well as real-world Windows PE, SEH, and CoreMark binaries from **[aftermathlabs/bintests](https://github.com/aftermathlabs/bintests)**. Thanks to AftermathLabs for maintaining an open Windows PE binary rewriting test suite for the community.

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE) for the full terms.
