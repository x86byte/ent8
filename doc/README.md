# ent8 Documentation

ent8 is a Bin2Bin x64 and x86 Windows PE binary obfuscator. It accepts compiled 64-bit and 32-bit Windows executables, DLLs, and kernel drivers (`.exe`, `.dll`, `.sys`), analyzes function boundaries from PDB symbols or PE metadata (`.pdata` on x64, prologue/call-target discovery on x86), and writes a protected output binary (`<name>.ent8.exe`, `<name>.ent8.dll`, or `<name>.ent8.sys`).

## Contents

- [Installation](installation.md): release packages, Windows/Linux setup, AppImage/DEB/Flatpak, checksum verification, building from source, and CLI flags.
- [Desktop GUI](../gui/README.md): Qt6 desktop frontend features, `.ent8proj` projects, build, and Inno Setup packaging.
- [Architecture](architecture.md): binary rewriting pipeline, randomized `.ent8<0..9>` section layout, analysis profiles, and dependencies.
- [Features](features.md): catalog of control-flow, loop, OEP VM, bytecode VM, string encryption, anti-tamper, algebraic, and anti-disassembly transforms.
- [Language Support](languages.md): C/C++ (x64 and x86), Rust, and other native Windows PE targets.
- [FAQ](faq.md): common questions about PDBs, x86 support, runtime behavior, signatures, and licensing.

## License

GNU Affero General Public License v3.0 (AGPL-3.0). See `LICENSE` in the repository root.
