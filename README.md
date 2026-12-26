`ent8` is a Bin2Bin obfuscator for compiled Windows PE binaries (`.exe`, `.dll`, `.sys`, x64 and x86) built with C, C++, or Rust. It operates directly on binaries with no source code, SDK, or compiler plugins required, preserving Windows unwinding, relocations, and runtime behavior. A CLI and Qt6 desktop GUI ship for Windows (`ent8_gui.exe`) and Linux (unified `ent8` binary).

## Protections

| Layer | Summary |
| --- | --- |
| Control Flow | Flattening, block shuffling, loop obfuscation, opaque predicates, anti-disassembly |
| Virtualization | 143-opcode function VM (multi-block CFG, 2-level nesting) and 29-opcode OEP VM |
| Code Mutation | MBA rewrites, constant encoding, LEA mangling |
| Data & Imports | Eager, lazy, and ephemeral `.rdata` string encryption; PEB-based import hiding |
| Packing & Runtime | LZ4 + ARX packing, in-place `.text` encryption (zero RWX), anti-dump, anti-tamper, anti-debug |

See [doc/features.md](doc/features.md) for the full list and technical details.

## Documentation

- [Installation & Downloads](doc/installation.md) ([v1.0.0 Releases](https://github.com/x86byte/ent8/releases/tag/v1.0.0))
- [Desktop GUI](gui/README.md)
- [Features](doc/features.md)
- [Architecture](doc/architecture.md)
- [Architecture Diagram (MP4)](https://github.com/user-attachments/assets/e4cdabd9-3464-4b1a-bb50-ba91d8b67093)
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

Copyright (c) 2026 x86byte. Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
