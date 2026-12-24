# ent8

ent8 is a Bin2Bin obfuscator for Windows PE software protection (`.exe`, `.dll`, `.sys`, x64 and x86), targeting C++, Rust, and Windows kernel/system binaries including `ntoskrnl` and kernel-mode drivers.

<img width="2720" height="1530" alt="png" src="https://github.com/user-attachments/assets/b260fdef-db20-4861-89ae-a1dc05662d23" />


It operates directly on compiled x64 and x86 PE binaries without source code modifications, intermediate representations, or compiler plugins. ent8 reconstructs per-function control flow and dataflow semantics, applies layered binary protections, and writes a standalone protected binary (`<name>.ent8.exe`, `.ent8.dll`, or `.ent8.sys`) while preserving Windows exception unwinding, DLL base relocations, and runtime behavior.

## Protections

- Control flow flattening with randomized ARX-multiplicative state encoding, decoy dispatcher states, and basic block shuffling.
- Register-based bytecode virtualization with multi-block intra-VM CFG lifting, randomized per-site opcodes, per-instruction register slot encryption/re-keying, and encrypted bytecode streams.
- Mixed Boolean-Arithmetic (MBA) rewrites, invertible constant encoding, LEA mangling, and flag-preserving stack expansion.
- Runtime input-dependent number-theoretic opaque predicates.
- Recursive-descent anti-disassembly, layered entry-point encryption, eager and on-demand lazy `.rdata` string encryption (including ephemeral call-scoped wiping), and PEB-based import hiding for usermode binaries.
- Key-chained multi-window anti-tamper and runtime integrity verification (unarmed on-disk seal cookie, atomic `0->2->1` init guard, pre-OEP TLS callback gate for Rust/TLS binaries, immutable window metadata digest, guaranteed per-function user-mode guards, and `PEB`/`ProcessDebugPort`/`Dr0..Dr3` anti-debug checks).
- Full PDB symbol support with automatic PDB-less `.pdata` (x64) and prologue/call-target (x86) fallback, multi-core streaming compaction for large kernel and system binaries (`ntoskrnl.exe`, `cmd.exe`, `.sys` drivers), `.pdata` / `UNWIND_INFO` preservation, and DLL `.reloc` preservation.
- Full Unicode (UTF-8 / UTF-16) file path handling, pre-flight output writability checks, double-protection refusal, and non-zero exit codes on all failures.

For full technical details, see [doc/features.md](doc/features.md).

## Building

### Windows

Requirements: Windows 10/11 x64, Visual Studio 2022 or newer (MSVC C++20), CMake 3.20 or newer.

```sh
git clone https://github.com/x86byte/ent8.git
cd ent8
cmake -S . -B build -A x64
cmake --build build --config Release --parallel
```

All dependencies (`Zydis`, `Zycore`, `AsmJit`, `raw_pdb`) are fetched automatically via CMake FetchContent. The compiled binary is written to `build\bin\Release\ent8.exe`.

### Linux

Requirements: Linux x86-64, GCC 12+ or Clang 15+ (C++20), CMake 3.20 or newer, Ninja (or Make), and Git. Install `qt6-base-dev` (or pass `-DENT8_BUILD_GUI=OFF` for CLI-only) to include the Qt6 GUI in the single `ent8` binary.

```sh
git clone https://github.com/x86byte/ent8.git
cd ent8
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

When built with Qt6 Widgets, `build/bin/ent8` is a unified GUI and CLI executable matching the Windows GUI. Prebuilt Linux x86-64 releases include:

- `ent8-1.0.0-linux-x86_64.deb`: Debian/Ubuntu one-click installer (double-click in your package manager or run `sudo apt install ./ent8-1.0.0-linux-x86_64.deb`); installs to `/opt/ent8`, links `/usr/bin/ent8`, and adds the application menu launcher and icon.
- `ent8-1.0.0-linux-x86_64.tar.gz`: portable archive with no installation required.

Both packages bundle the required Qt6 shared libraries and platform plugins (dynamically linked against glibc 2.43; build from source on older distributions).

On Linux, launch the GUI with no arguments (or `--gui [file]`), or run CLI mode by passing options or a target PE file (`x64` or `x86`, producing `.ent8.exe`, `.ent8.dll`, or `.ent8.sys` outputs):

```sh
./build/bin/ent8
./build/bin/ent8 --gui target.exe
./build/bin/ent8 target.exe
./build/bin/ent8 --profile balanced -o out.ent8.exe target.exe
```

Note: Linux host builds skip live `GetModuleHandleA` export verification for x64 IAT hiding and conservatively leave x64 IAT entries visible (x86 import hiding works normally).

Optional CLI flags:

- `--gui [path]`: launch the graphical interface (optionally loading `<path>`)
- `-o, --output <path>`: write protected PE to `<path>`
- `--profile <mode>`: `light`, `balanced` (default), or `max`
- `--include-fn <substr>` / `--exclude-fn <substr>`: filter functions by substring (repeatable)
- `--watermark`: use `.ent80`/`.ent81`/`.ent82` section names instead of randomized per-build names
- `-v, --version` / `-h, --help`: version and usage info

## Usage

### C and C++ Developers (MSVC)

Protect executables, DLLs, or kernel drivers with PDB symbols or stripped `.pdata`-only binaries:

```sh
cl /std:c++20 /EHsc /Zi /O2 /Gy /MD service.cpp /Fe:service.exe /link /DEBUG:FULL /OPT:REF /OPT:ICF
ent8.exe service.exe

cl /LD /Zi /O2 /Gy /MD module.cpp /Fe:module.dll /link /DEBUG:FULL /OPT:REF /OPT:ICF
ent8.exe module.dll
```

Output is written alongside the input as `service.ent8.exe`, `module.ent8.dll`, or `driver.ent8.sys`, or to a custom path via `-o <path>` (`--output <path>`). Use `-v` / `--version` or `-h` / `--help` for version and usage info.

32-bit x86 binaries (`cl` from `vcvars32.bat` or `i686-pc-windows-msvc`) are supported with the same command:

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

## Documentation

- [Architecture Diagram (MP4)](https://github.com/user-attachments/assets/19ba902c-07cb-4b6e-a31c-3c2d9025b3e8)
- [Features](doc/features.md)
- [Architecture](doc/architecture.md)
- [Language Support](doc/languages.md)
- [FAQ](doc/faq.md)
- [Security Policy](SECURITY.md)
- [Maintainers](MAINTAINERS.md)

## Testing and Acknowledgments

ent8 is continuously verified in CI across C++ and Rust x64 executables and DLLs (with PDB symbols and stripped PDB-less binaries), open-source PDB-less native `.sys` and CLI samples in `tests/SysBins/`, Windows system and kernel binaries (`C:\Windows\System32\cmd.exe` dynamic baseline parity and `C:\Windows\System32\ntoskrnl.exe` full protection and PE integrity validation across 13,562 protected `.text` functions), and real-world Windows PE and SEH test binaries from [aftermathlabs/bintests](https://github.com/aftermathlabs/bintests). Thanks to AftermathLabs for maintaining an open Windows PE binary rewriting test suite.

Thanks also to the maintainers of the open-source libraries powering ent8:
- [zyantific/zydis](https://github.com/zyantific/zydis) for x86-64 disassembly and instruction decoding.
- [asmjit/asmjit](https://github.com/asmjit/asmjit) for x86-64 machine code generation.
- [MolecularMatters/raw_pdb](https://github.com/MolecularMatters/raw_pdb) for PDB symbol parsing.

## License

<img width="2048" height="2048" alt="e8_logo" src="https://github.com/user-attachments/assets/a1c68bf8-8ba7-4b87-a9f3-d207e5879e76" />


GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
