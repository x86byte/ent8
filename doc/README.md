# ent8 Documentation

ent8 is a Bin2Bin x64 Windows PE binary obfuscator. It accepts compiled 64-bit Windows executables, DLLs, and kernel drivers (`.exe`, `.dll`, `.sys`), analyzes function boundaries from PDB symbols or PE `.pdata` metadata, and writes a protected output binary (`<name>.ent8.exe`, `<name>.ent8.dll`, or `<name>.ent8.sys`).

## Contents

- [Installation](installation.md): release packages, Windows/Linux setup, checksum verification, building from source, and CLI flags.
- [Architecture](architecture.md): binary rewriting pipeline, PE section layout, analysis profiles, and dependencies.
- [Features](features.md): catalog of control-flow, algebraic, opaque-predicate, and anti-disassembly transforms.
- [Language Support](languages.md): C/C++, Rust, and other native x64 PE targets.
- [FAQ](faq.md): common questions about PDBs, runtime behavior, and licensing.

## License

GNU Affero General Public License v3.0 (AGPL-3.0). See `LICENSE` in the repository root.
