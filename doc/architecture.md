# Architecture

ent8 operates as a multi-stage Bin2Bin Windows PE (x64 and x86) rewriting pipeline. Each stage preserves calling-convention invariants, stack alignment, base relocations, and exception unwinding metadata.

## Pipeline Stages

https://github.com/user-attachments/assets/19ba902c-07cb-4b6e-a31c-3c2d9025b3e8

1. PE parsing (`src/BinaryFormat/PEParser.cpp`): maps headers, sections, imports, load config, TLS, and `.pdata` directories into an image buffer, validates bounds, rejects non-x86/x64 targets, and refuses double-protection.
2. Function discovery (`src/Support/PDBParser.cpp`): resolves `.text` functions from a matching `.pdb` file when present. Without a `.pdb`, falls back to `.pdata` (`RUNTIME_FUNCTION` plus call-discovered leaves) on x64, or prologue/call-target discovery on x86.
3. Safety and dispatch classification (`src/Core/Ent8Engine.cpp`, `src/Target/X86/X86Backend.cpp`): detects Rust binaries, separates statically-linked Rust runtime/stdlib internals from user crate functions, marks functions with indirect jump tables or exception handlers (`UNW_FLAG_EHANDLER`/`UNW_FLAG_UHANDLER`), and applies `--include-fn`/`--exclude-fn` filters.
4. Semantic analysis (`src/Analysis/`, `include/ent8/Analysis/`): reconstructs per-function CFG, SSA form, loop headers, merge points, crypto constants, and dead-register sets to produce an `ObfProfile` per function.
5. Control-flow and loop pre-passes (`src/Target/X86/ControlFlow/`, `src/Target/Common/ControlFlow/`): runs multi-block VM lifting (`VMVirtualize.cpp`), XOR-masked control-flow flattening (`CtrlFlatten.cpp`), lazy/ephemeral string reference rewriting (`Ent8LazyStr.cpp`), opaque-predicate pre-pass (`InjectOpaque.cpp`), and loop preheader hoisting (`InjectLoop.cpp`).
6. Instruction mutation and virtualization (`src/Target/X86/`, `src/Target/X86/VMEngine/`, `src/Core/Ent8Transforms.cpp`): applies MBA rewrites, constant encoding, LEA/logic/arithmetic/stack mutations, tiered loop-body transforms, inline anti-tamper guards (`JunkFragments.cpp`), anti-disassembly traps, dead-code injection, and bytecode virtualization.
7. Branch widening and block shuffling (`src/Core/Ent8Engine.cpp`, `src/Target/Common/ControlFlow/BlockShuffle.cpp`): expands `rel8` jumps to `rel32`, resolves displacements, and shuffles basic block layout.
8. Relocation and trampoline emission (`src/Core/Ent8Trampolines.cpp`): streams transformed bodies into the relocated code section, patches RIP-relative or `HIGHLOW` references, emits indirect `FF 25` and `E9` trampolines in `.text`, updates `/guard:cf` `GuardCFFunctionTable` entries, and wipes relocated original bodies.
9. Stub, string, IAT, seal, packing, and OEP VM emission (`src/Core/Ent8StubPrep.cpp`, `src/Core/Ent8Stub.cpp`, `src/Core/Ent8Pack.cpp`, `include/ent8/Core/OEPVM.hpp`, `OEPVMEmitX64.hpp`, `OEPVMEmitX86.hpp`): encrypts `.rdata` strings (5 cipher modes, ASCII and UTF-16LE, `DIR64`/`HIGHLOW` pointer targets), hides sensitive imports, randomizes `TimeDateStamp` and metadata, fills decoy slack across key/stub/tail regions, seals base and extended windows (`kSealDomWinMeta`, `flags = 6/7`, `DIR64` relocs), emits the 29-opcode OEP VM and entry stub, rebuilds `.pdata` on x64, LZ4-compresses and ARX-encrypts the relocated code section plus in-place ARX-encrypts `.text` on disk (user-mode x64 when reloc- and data-directory-free), and recomputes the PE CheckSum (`src/Driver/Ent8Main.cpp`).

## PE Section Layout

ent8 assigns unique randomized `.ent8<0..9>` watermark names (falling back to `.ent810`..`.ent8999` if taken) on every run instead of fixed section names, and renames `.00cfg` to an `.ent8<0..9>` section as well:

- `.text`: original code section (ARX-encrypted on disk on eligible user-mode x64 images, decrypted in place via `PAGE_READWRITE -> PAGE_EXECUTE_READ` at startup). Unrelocated functions remain here; relocated functions hold `FF 25` / `E9` trampolines to the relocated code section.
- Key-store `.ent8<N>` (RW): `Ent8SealHeader` (offset `256`), `init_flag` (`352`), `strike` (`356`), check counter (`360`), `pack_flag` (`364`), `ExtSealTable` (`368`, up to 12 windows), `post_hdr_hash` (`568`), `antidump_flag` (`572`), encrypted descriptor/IAT tables (`576`), scattered OEP VM key shares, decoy slack bytes, lazy string runtime pool, and encrypted indirect trampoline slot table.
- Stub `.ent8<M>` (RX, EP): randomized entry stub (`stub_entry_off_` in `[64..688]`), decoy gap, PEB export resolver (`kResolverOff` in `[11520..11904]`), dedicated 4 KB `PackMeta` page (`12288..16384`, decoy-filled on disk and zeroed + restored to `PAGE_READONLY` post-init), fallback `UNWIND_INFO` (`16384`), merged sorted `.pdata` table (`16392`, x64), and decoy-filled trailing slack sealed inside `pdata_seal_fnv`.
- Code `.ent8<K>` (RX): transformed function bodies, full integrity manifests, `DIR64` reloc list, and (on x64) 24 cross-calling decoy functions with `.pdata` entries (LZ4-compressed and ARX-encrypted on disk on eligible user-mode x64 images, unpacked via temporary `PAGE_READWRITE` staging and flipped to `PAGE_EXECUTE_READ` with zero RWX).

## Source Layout

- `src/Driver/Ent8Main.cpp`: CLI argument parsing, pre-flight checks, rotating `LOGS/` output, PE checksum patch, and summary output.
- `src/Core/`: `Ent8Engine.cpp`, `Ent8Pack.cpp`, `Ent8Stub.cpp`, `Ent8StubPrep.cpp`, `Ent8Trampolines.cpp`, `Ent8Transforms.cpp`, `Ent8LazyStr.cpp`.
- `include/ent8/Core/`: `Ent8Engine.hpp`, `OEPVM.hpp`, `OEPVMEmitX64.hpp`, `OEPVMEmitX86.hpp`.
- `src/Target/X86/`: `X86Backend.cpp`, `X86VM.cpp`, `AntiAnalysis/`, `ControlFlow/`, `Mutation/`, `VMEngine/`.
- `src/Target/Common/ControlFlow/`: `BlockShuffle.cpp`, `CtrlFlatten.cpp`.
- `src/BinaryFormat/PEParser.cpp` and `src/Support/PDBParser.cpp`: PE and PDB parsing.
- `gui/`: Qt6 desktop GUI (`ent8_gui.exe` on Windows, compiled into `ent8` on Linux when `ENT8_BUILD_GUI=ON`).
- `installer/`: Inno Setup script (`ent8.iss`), Linux wrapper/desktop/AppImage/DEB scripts, `check_linux_bundle.py`, and Flatpak manifest.

## Analysis Limits

Safety limits defined in `include/ent8/Support/Ent8Macros.hpp`:

- `FN_SIZE_SKIP_THRESHOLD`: `32768` bytes.
- `BB_COUNT_SKIP_THRESHOLD`: `2000` basic blocks.
- `WIDEN_MAX_PASSES`: `8192` branch-widening iterations.
- `ENT8_EXT_SEAL_MAX_WINS`: `12` extended seal windows (in addition to up to `4` base windows in `Ent8SealHeader`).

## Dependencies

All third-party libraries are pinned in `CMakeLists.txt` and fetched automatically via CMake FetchContent:

- Zydis `v4.1.1` and Zycore `v1.5.2` for x86/x64 disassembly.
- AsmJit (`9eb6edb`) for x86/x64 machine-code generation.
- raw_pdb (`43cc59b`) for Microsoft PDB parsing without DIA SDK dependencies.
- Qt6 Widgets (optional on Linux via `-DENT8_BUILD_GUI=ON`, separate build in `gui/` on Windows).
