# ent8 - Bin2Bin Windows Software Protection

ent8 is a 64-bit PE binary-to-binary obfuscator. It reads a compiled Windows executable (EXE, DLL, SYS), parses PDB debug symbols, and produces a heavily obfuscated output binary — no source code required.

## Features at a Glance

- **Control Flow Flattening** — breaks structured control flow into a state-machine dispatcher
- **Opaque Predicates** — 7+ variants of always-true/false branch conditions
- **Data Obfuscation** — immediate encoding, MBA rewrites, LEA mangling, logic splitting
- **Anti-Disassembly** — trap bytes, junk NOPs, jump-over-junk sequences
- **Anti-Analysis** — fake call graphs, code integrity checks, timing probes, stack canaries
- **Junk Code** — dead-code injection, polymorphic filler, register confusion, instruction interleaving
- **Branch Widening** — all rel8 branches expanded to rel32 for layout randomization
- **Basic Block Shuffling** — physical reordering of basic blocks for output polymorphism
- **Entry Point Encryption** — EP encrypted with time-derived key in a new section
- **PE Hardening Strip** — clears ASLR, CFG, NX, and other hardening flags

## Requirements

- Windows 10/11 x64
- Visual Studio 2022+ (MSVC with C++20)
- CMake 3.20+
- Internet connection (first build only — FetchContent downloads dependencies)

## Build

```bash
git clone --recursive https://github.com/x86byte/ent8.git
cd ent8
cmake -B build
cmake --build build --config Release
```

All dependencies (Zydis, Zycore, AsmJit, raw_pdb) are fetched automatically via CMake FetchContent. No manual setup needed.

## Usage

```bash
ent8.exe <target.exe|target.dll|target.sys>
```

A matching `.pdb` file must exist alongside the target binary. ent8 requires PDB symbols to identify functions, analyze control flow, and preserve exception handling.

## Output

- `<name>.obf.<ext>` is written to the same directory as the input
- `.textx` section (64 MB) contains the obfuscated code body
- `.ndata` stores the encrypted entry-point key
- `.rsdata` contains stub code and `.pdata` unwind entries
- Original `.pdata`, `.reloc`, and hardening flags are sanitized

## Documentation

- [Obfuscation Features](features.md) — complete list of all transforms
- [Architecture](architecture.md) — pipeline overview and internal design
- [Multi-Language Support](languages.md) — supported languages and PDB generation
- [FAQ](faq.md) — common questions

## License

MIT
