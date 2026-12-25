# ent8

ent8 is a Bin2Bin obfuscator for Windows PE software protection (`.exe`, `.dll`, `.sys`, x64 and x86), targeting C++, Rust, and Windows kernel/system binaries including `ntoskrnl` and kernel-mode drivers.

<img width="2720" height="1530" alt="png" src="https://github.com/user-attachments/assets/b260fdef-db20-4861-89ae-a1dc05662d23" />

It operates directly on compiled x64 and x86 PE binaries without source code modifications, intermediate representations, or compiler plugins. ent8 reconstructs per-function control flow and dataflow semantics, applies layered binary protections, and writes a standalone protected binary (`<name>.ent8.exe`, `.ent8.dll`, or `.ent8.sys`) while preserving Windows exception unwinding, DLL base relocations, and runtime behavior. A Qt6 desktop GUI is provided on Windows (`ent8_gui.exe`) and integrated directly into the unified Linux executable (`ent8`).

## Protections

- Control flow flattening with randomized ARX-multiplicative state encoding, decoy dispatcher states, and basic block shuffling.
- Register-based bytecode virtualization across 143 virtual opcodes with multi-block intra-VM CFG lifting, 2-level nested VM execution, randomized per-site opcodes, register slot permutation, independent affine-rotate immediate blinding, and encrypted bytecode streams.
- Dedicated 29-opcode entry-point OEP VM (x64 and x86) with encrypted bytecode, S-box/inverse-S-box tables, shuffled handler tables, randomized stub/resolver offsets, shuffled entry register saves, and `rdtsc` baseline tracking.
- Loop obfuscation pass with preheader hoisting, fake induction variables, and flag-safe `MOV`/`LEA`/`BSWAP` loop-body transforms.
- Mixed Boolean-Arithmetic (MBA) rewrites, invertible constant encoding, LEA mangling, and flag-preserving stack expansion.
- Runtime input-dependent number-theoretic opaque predicates and recursive-descent anti-disassembly.
- Eager and on-demand lazy `.rdata` string encryption (5 per-string cipher modes, ASCII and UTF-16LE wide strings, `DIR64` pointer-table targets in `.rdata` and `.data`, plus narrow ephemeral call-scoped wiping) and PEB-based import hiding for `KERNEL32.dll`, `NTDLL.dll`, and `WS2_32.dll` (on Linux hosts, x64 IAT hiding is skipped conservatively while x86 import hiding remains active).
- LZ4 block packing and ARX stream encryption for relocated x64 user-mode code sections, in-place ARX encryption for eligible `.text` sections on disk (decrypted in place via `PAGE_READWRITE -> PAGE_EXECUTE_READ`, zero RWX), dedicated `4 KB` `PackMeta` stub page wiped and locked post-init, `NtSetInformationThread(ThreadHideFromDebugger)`, `PEB->Ldr` `EntryPoint` zeroing and `SizeOfImage` inflation, and selective PE header/section-name scrubbing while preserving `MZ`, `e_lfanew`, `EXCEPTION`, `RESOURCE`, `TLS`, `LOAD_CONFIG`, and `DELAY_IMPORT`.
- Key-chained multi-window anti-tamper and runtime integrity verification: encrypted window metadata (`kSealDomWinMeta`), `ExtSealTable` with up to 12 extra windows (including post-decrypt live `.rdata` self-sealing under `flags = 7`), ASLR-normalized `DIR64` relocation sealing, full code/immutable `.rdata` manifests, decoy slack filling across key/stub/tail regions, unarmed on-disk seal cookie with atomic `0->2->1` init guard, pre-OEP TLS callback gate for Rust/TLS binaries, indirect `FF 25` trampoline slots, post-init string/IAT table zeroing, and `PEB`/`ProcessDebugPort`/`ProcessDebugObjectHandle`/`ProcessDebugFlags`/`Dr0..Dr3` anti-debug checks.
- Metadata hardening: randomized `TimeDateStamp`, Rich header and debug directory stripping (retaining only CET type-20 entries), randomized `.ent8<0..9>` section names, CFG (`GUARD_CF`) and CET (`CET_COMPAT`) preservation when compatible, and Authenticode stripping warning (outputs must be re-signed).
- Full PDB symbol support with automatic PDB-less `.pdata` (x64) and prologue/call-target (x86) fallback, multi-core streaming compaction for large kernel and system binaries (`ntoskrnl.exe`, `cmd.exe`, `.sys` drivers), `.pdata`/`UNWIND_INFO` rebuilding, and DLL `.reloc` preservation.
- Full Unicode (UTF-8 / UTF-16) file path handling, pre-flight output writability checks, double-protection refusal, PE checksum recomputation, and non-zero exit codes on all failures.

For full technical details, see [doc/features.md](doc/features.md).

## Installation

Download prebuilt Windows and Linux packages from [GitHub Releases](https://github.com/x86byte/ent8/releases/tag/v1.0.0), or follow the step-by-step instructions (installers, portable archives, AppImage/DEB/Flatpak, checksum verification, and building from source) in [doc/installation.md](doc/installation.md).

## Usage

### C and C++ Developers (MSVC)

Protect executables, DLLs, or kernel drivers with PDB symbols or stripped `.pdata`-only binaries:

```sh
cl /std:c++20 /EHsc /Zi /O2 /Gy /MD service.cpp /Fe:service.exe /link /DEBUG:FULL /OPT:REF /OPT:ICF
ent8.exe service.exe

cl /LD /Zi /O2 /Gy /MD module.cpp /Fe:module.dll /link /DEBUG:FULL /OPT:REF /OPT:ICF
ent8.exe module.dll
```

Output is written alongside the input as `service.ent8.exe`, `module.ent8.dll`, or `driver.ent8.sys`, or to a custom path via `-o <path>` (`--output <path>`). Select intensity with `--profile light|balanced|max` (default: `balanced`), filter functions with repeatable `--include-fn <substr>` / `--exclude-fn <substr>`, or use `-v` / `--version` and `-h` / `--help`.

32-bit x86 binaries (`cl` from `vcvars32.bat` or `i686-pc-windows-msvc`) use the same command:

```sh
ent8.exe app32.exe
```

### Rust Developers (MSVC Target)

Compile with the `x86_64-pc-windows-msvc` target for executables, `cdylib` DLLs, or `no_std` Windows `.sys` drivers:

```sh
rustc -g -O --edition 2021 --target x86_64-pc-windows-msvc service.rs -o service.exe
ent8.exe service.exe

rustc --crate-type=cdylib -g -O --edition 2021 --target x86_64-pc-windows-msvc module.rs -o module.dll
ent8.exe module.dll
```

ent8 automatically detects Rust binaries, separates statically-linked runtime and stdlib internals (`core::`, `alloc::`, `std::`, `gimli::`, `addr2line::`) from user crate code, handles LLVM indirect jump tables, and preserves unwinding and DLL relocation metadata.

Note: protecting signed binaries strips the input Authenticode signature; re-sign protected outputs after running ent8. Each CLI invocation also writes a rotating log under `./LOGS/` (retaining the latest 20 logs).

## Documentation

- [Installation](doc/installation.md)
- [Desktop GUI](gui/README.md)
- [Architecture Diagram (MP4)](https://github.com/user-attachments/assets/e4cdabd9-3464-4b1a-bb50-ba91d8b67093)
- [Features](doc/features.md)
- [Architecture](doc/architecture.md)
- [Language Support](doc/languages.md)
- [FAQ](doc/faq.md)
- [Security Policy](SECURITY.md)
- [Maintainers](MAINTAINERS.md)

## Testing and Acknowledgments

ent8 is verified across C++ and Rust x64 and x86 executables and DLLs (with PDB symbols and stripped PDB-less binaries), native `.sys` and CLI samples in `tests/SysBins/`, Windows system and kernel binaries (`cmd.exe` dynamic parity and `ntoskrnl.exe` full protection and PE integrity validation), and 19 Windows PE, benchmark, and SEH test binaries from [aftermathlabs/bintests](https://github.com/aftermathlabs/bintests). Thanks to AftermathLabs for maintaining an open Windows PE binary rewriting test suite.

Note: CI workflows in `.github/workflows/` cover formatting (`clang-format`), Windows x64/x86 builds and tamper checks, and Linux CLI/test builds; local verification scripts supplement CI when GitHub Actions minutes are exhausted.

Thanks also to the maintainers of the open-source libraries powering ent8:
- [zyantific/zydis](https://github.com/zyantific/zydis) for x86/x64 disassembly and instruction decoding.
- [asmjit/asmjit](https://github.com/asmjit/asmjit) for x86/x64 machine code generation.
- [MolecularMatters/raw_pdb](https://github.com/MolecularMatters/raw_pdb) for PDB symbol parsing.

Special thanks to **Badreddine Zari** ([GitHub](https://github.com/ZariBadr) | [LinkedIn](https://www.linkedin.com/in/badreddine-zari/)) for designing, building, and deploying the [ent8.site](https://ent8.site) website — see more of his work at [badreddinezari.work](https://badreddinezari.work).

## License

<img width="2048" height="2048" alt="e8_logo" src="https://github.com/user-attachments/assets/a1c68bf8-8ba7-4b87-a9f3-d207e5879e76" />

GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
