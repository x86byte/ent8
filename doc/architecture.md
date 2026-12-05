# Architecture

ent8 operates as a multi-stage Bin2Bin x64 PE rewriting pipeline. Each stage preserves x64 ABI invariants, stack alignment, and exception unwinding metadata.


## Pipeline Stages

https://github.com/user-attachments/assets/19ba902c-07cb-4b6e-a31c-3c2d9025b3e8


1. PE parsing (`PE/pe_parser.cpp`, `PE/ent8_pe.cpp`): maps headers, sections, imports, and existing `.pdata` exception directories into an image buffer.
2. Function discovery (`Utils/pdb_parser.cpp`): resolves functions in `.text` from a matching `.pdb` file when present. If no `.pdb` is found, falls back to `IMAGE_DIRECTORY_ENTRY_EXCEPTION` (`.pdata` `RUNTIME_FUNCTION` entries).
3. Safety and dispatch classification (`Core/ent8_engine.cpp`): detects Rust binaries, separates statically-linked Rust runtime/stdlib symbols from user crate functions, marks functions containing MSVC (`__ImageBase`-relative) or LLVM (`jmp reg` / non-RIP memory `jmp`) indirect jump tables, and marks functions owning exception handlers (`UNW_FLAG_EHANDLER` / `UNW_FLAG_UHANDLER`) so their EH tables remain intact in `.text`.
4. Semantic analysis (`Materialization/`): reconstructs per-function CFG, SSA form, loop headers, merge points, crypto constants, and dead-register sets to produce an `ObfProfile` per function.
5. Opaque predicate pre-pass (`Instrumentation/inject_opaque.cpp`): injects runtime input-dependent number-theoretic opaque predicates at merge points before flattening.
6. Control flow flattening (`Instrumentation/ctrl_flatten.cpp`): splits functions into basic blocks, shuffles physical order with a `random_device`-seeded `mt19937`, and rewires control flow through a dispatcher using unique random 32-bit state tokens masked by a per-function XOR key.
7. Instruction mutation loop (`Instrumentation/`): applies flag-safe MBA rewrites, 3-variant invertible constant encoding, RIP-relative LEA mangling, logic splitting, flag-preserving stack expansion, anti-disassembly traps, and dead-code injection.
8. Branch widening and block shuffling (`Core/ent8_engine.cpp`, `Instrumentation/block_shuffle.cpp`): expands `rel8` jumps to `rel32`, resolves all internal and cross-function displacements, and shuffles physical block layout.
9. Relocation and trampoline emission (`Core/ent8_engine.cpp`): writes transformed functions into `.textx`, patches RIP-relative data references, emits entry trampolines in `.text`, and wipes relocated original bodies.
10. Unwind and entry-point emission (`Core/ent8_engine.cpp`): writes a merged sorted `.pdata` table into `.rsdata` past the entry stub region (preserving original `UNWIND_INFO` RVAs for relocated `.textx` frames), encrypts the original entry point into `.ndata`, installs the decryptor stub at `.rsdata+0`, recomputes the PE checksum, and writes `<name>.ent8.<ext>`.

## PE Section Layout

- `.text`: original code section. Unrelocated functions (jump tables, EH handlers, Rust stdlib) remain intact here; relocated functions carry jump trampolines to `.textx`.
- `.textx`: new executable code section holding the transformed function bodies.
- `.ndata`: compact data section storing the encrypted entry-point value and decoy slot.
- `.rsdata`: entry-point decryptor stub (offset `0`), fallback `UNWIND_INFO` (offset `256`), and merged `.pdata` `RUNTIME_FUNCTION` table (offset `264`).

## Per-Function Profiles and Limits

The semantic analyzer assigns each function an `ObfProfile` with an intensity score (1 to 10) based on block count, merge points, loops, and detected crypto constants.

Safety limits prevent runaway expansion on pathological functions:

- `CFG_MAX_FUNC_BYTES`: 32 KB maximum function size for flattening.
- `CFG_MAX_INSTRUCTIONS`: 30,000 instruction cap for full obfuscation.
- `BB_COUNT_SKIP_THRESHOLD`: 2,000 basic blocks cap for flattening.
- `SSA_MAX_BLOCKS`: 2,000 basic blocks cap for SSA construction.
- `WIDEN_MAX_PASSES`: 8,192 maximum branch-widening iterations.

## Dependencies

All third-party libraries are pinned in `CMakeLists.txt` and fetched automatically via CMake FetchContent:

- Zydis `v4.1.1` and Zycore `v1.5.2` for x86-64 disassembly.
- AsmJit (`9eb6edb`) for machine-code assembly of transform sequences.
- raw_pdb (`43cc59b`) for reading Microsoft PDB streams without DIA SDK dependencies.
