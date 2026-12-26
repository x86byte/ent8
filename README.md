<p align="center">
  <img width="180" alt="ent8 logo" src="https://github.com/user-attachments/assets/a1c68bf8-8ba7-4b87-a9f3-d207e5879e76" />
</p>

# ent8

Bin2Bin obfuscator for Windows PE binaries (`.exe`, `.dll`, `.sys`, x64 and x86) built with C, C++, or Rust.

Operates directly on compiled binaries with no source code, SDK, or compiler plugins required. Preserves Windows unwinding, relocations, and runtime behavior. Ships with a CLI and a Qt6 desktop GUI on Windows (`ent8_gui.exe`) and Linux (unified `ent8` binary).

## Protections

- Control-flow flattening, basic block shuffling, and loop obfuscation.
- Dual virtualization: 143-opcode function VM (with multi-block CFG lifting and 2-level nesting) and 29-opcode OEP VM.
- MBA mutations, constant encoding, LEA mangling, opaque predicates, and anti-disassembly traps.
- Eager, lazy, and ephemeral `.rdata` string encryption and PEB-resolved import hiding (`KERNEL32`, `NTDLL`, `WS2_32`).
- LZ4 + ARX packing for relocated x64 code and in-place `.text` encryption on disk (zero RWX at runtime).
- Anti-dump and anti-tamper: post-init `PackMeta` wipe, `ThreadHideFromDebugger`, `PEB->Ldr` and header scrubbing, key-chained window sealing, anti-debug checks, and randomized `.ent8<0..9>` sections.
- PDB and PDB-less support (`.pdata`, DWARF `.eh_frame`, and prologue/call-target fallback) with double-protection refusal.

Full technical breakdown: [doc/features.md](doc/features.md).

## Usage

```sh
ent8.exe app.exe
ent8.exe app.dll
ent8.exe driver.sys
ent8.exe --profile max -o out.exe app.exe
```

Outputs default to `<name>.ent8.<ext>`. Profiles: `light`, `balanced` (default), `max`. Filter targets with `--include-fn <substr>` / `--exclude-fn <substr>`. Protecting signed binaries strips Authenticode signatures; re-sign outputs afterward.

## Documentation

- [Installation & Downloads](doc/installation.md) ([Releases](https://github.com/x86byte/ent8/releases/tag/v1.0.0))
- [Desktop GUI](gui/README.md)
- [Features](doc/features.md)
- [Architecture](doc/architecture.md)
- [Architecture Diagram (MP4)](https://github.com/user-attachments/assets/e4cdabd9-3464-4b1a-bb50-ba91d8b67093)
- [Language Support](doc/languages.md)
- [FAQ](doc/faq.md)
- [Security Policy](SECURITY.md)
- [Maintainers](MAINTAINERS.md)

## Acknowledgments

- [aftermathlabs/bintests](https://github.com/aftermathlabs/bintests) for Windows PE binary rewriting test binaries.
- [zyantific/zydis](https://github.com/zyantific/zydis), [asmjit/asmjit](https://github.com/asmjit/asmjit), and [MolecularMatters/raw_pdb](https://github.com/MolecularMatters/raw_pdb).
- **Badreddine Zari** ([GitHub](https://github.com/ZariBadr) | [LinkedIn](https://www.linkedin.com/in/badreddine-zari/)) for designing, building, and deploying [ent8.site](https://ent8.site) — more of his work at [badreddinezari.work](https://badreddinezari.work).

## License

GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
