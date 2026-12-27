`ent8` is a `Bin2Bin` `Obfuscator` for compiled Windows `PE64` / `PE32` binaries (`.exe`, `.dll`, `.sys`, x64 and x86) built with C, C++, or Rust — engineered with full documentation of its `Obfuscation`, `Deobfuscation`, `Devirtualization`, `LLVM IR` `Lifting`, `Recovering`, `Z3` SMT equivalence, `OEP VM`, `ControlFlowFlattening`, `MBA`, and `LLVM` optimization (`mem2reg`, `InstCombine`, `SCCP`, `DeadStoreElimination`, `opt -O3`) pipelines. It operates directly on compiled binaries with no source code, SDK, or compiler plugins required, preserving Windows `.pdata` unwinding, relocations, and runtime behavior. A CLI and Qt6 desktop GUI ship for Windows (`ent8_gui.exe`) and Linux (unified `ent8` binary).

Full technical writeup (source excerpts, disassembly diffs, Rust internals, `Translucid` lifting, `Z3` proofs, and complete manual devirtualization): **[https://x86byte.github.io/articles/ent8-deobfuscation/](https://x86byte.github.io/articles/ent8-deobfuscation/)**

## Protections

| Layer | Summary |
| --- | --- |
| Control Flow | `CtrlFlatten` (4-op bijective `ARX` state cipher + desync gates), block shuffling, loop obfuscation, `RSP`-seeded opaque predicates, anti-disassembly |
| Virtualization | 144-opcode Function VM (`VM_MOV_RR`..`VM_HALT`, 6 bytecode stream cipher modes, 2-level nesting) and 28-opcode `OEP VM` (`OP_XOR_IMM`..`OP_HALT`) |
| Code Mutation | `MBA` rewrites (`ADD`/`SUB`/`XOR`/`AND`/`OR`), affine/multiplicative immediate blinding, `LEA` mangling, `RFLAGS`-safe stack/ALU expansion |
| Data & Imports | 5-mode `.rdata` string encryption (eager, lazy, and call-scoped ephemeral), `PEB`-based import hiding, decoy export substitution |
| Packing & Runtime | Headerless `LZ4` + `ARX` packing, in-place `.text` encryption (zero `RWX`), `PackMeta` sealing, anti-dump, anti-tamper, anti-debug |

See [doc/features.md](doc/features.md) for the complete reference.

## Architecture and Live Protection Output

Every transformation runs directly on decoded PE instructions via `Zydis` and re-emits relocated x86/x64 code via `AsmJit`, patching `.pdata` unwind entries, `CFG` tables, and `TLS` callback pointers before `LZ4` + `ARX` packing.

![ent8 rewriting pipeline](doc/assets/article/fig1_pipeline.png)

On user-mode binaries (`c01_feistel_x64.exe` -> `c01_article.ent8.exe`), original `.pdata` bytes are zeroed, active unwind data moves into the stub section, `.text` encrypts to `7.9904` bits/byte, and a packed payload section holds the compressed body.

![Protected PE layout in IDA](doc/assets/article/c01_segments_after.png)

### Control-Flow Flattening, Desync Gates, and Mutation

`CtrlFlatten.cpp` guards dispatchers with 6-byte always-converging overlapping desync headers (`jo/jno`, `je/jne`, `jb/jae`, `js/jns` jumping `+2` bytes into `48 B8`), breaking linear-sweep disassembly and IDA's stack analysis while remaining architecturally sound at runtime.

![Desync gate inside live DriverEntry](doc/assets/article/sys_driverentry_after.png)

Code mutation chains `MBA` identities, nonlinear `SPN` wrappers, and immediate blinding — and can drop straight into a VM slice mid-function (`k_xtea_enc` at `0x14002ab62`).

![Mutated k_xtea_enc dropping into VM slice](doc/assets/article/sys_xtea_after.png)

### 144-Opcode Function VM and 28-Opcode OEP VM

Each `VmSite` randomizes opcode permutation, shuffled 16-GPR `VmCtx` slots, `vreg_mask` stride, immediate blinding constants, `VM_SKIP_FWD` dead bytes, `VM_KEY_RATCHET` mutations, and one of 6 bytecode stream cipher modes (byte-keyed 0–3, 32-bit state 4–5).

![144-opcode VM architecture and 6 stream modes](doc/assets/article/fig5_vm_arch.png)

### Rust Binary Handling

Rust binaries expose packed `format_args` v2 bytecode templates, standalone 1-byte `ret` shims (`__rust_no_alloc_shim_is_unstable_v2`), out-of-line `LEA` references inside skipped EH functions, transitive `UNW_FLAG_CHAININFO` unwind chains, and pre-EP `TLS` callbacks (`Callback[0]` redirected and excluded from the sealed hash). Under bulk encryption, IDA drops `c06_rust_matrix_x64.exe` from 2,369 recognized functions down to 11.

![Encrypted Rust check_matrix function](doc/assets/article/rust_check_matrix_after_enc.png)

## Lifting, Deobfuscation, and LLVM Optimizations

Running the static x86/x64-to-LLVM-IR lifter [Translucid](https://github.com/x86byte/Translucid) untouched against clean and protected binaries illustrates what breaks naive lifting and what happens once the front end is repaired:

![Translucid lifting and four-step deobfuscation pipeline](doc/assets/article/fig8_translucid_attack.png)

| Binary | Functions | Blocks | Instructions | Status | Observation |
| --- | ---: | ---: | ---: | --- | --- |
| `driver_native.sys` | 4 | 14 | 534 | IR verified | Clean SSA emitted (`driver_native.ll`, 7,336 lines) |
| `driver_native.ent8.sys` | 81 | 2,858 | 30,513 | Incomplete | 24 bad targets; desync bytes decode into `fst`, `outsb`, `hlt`, `in` |
| `c01_feistel_x64.exe` | 42 | 205 | 1,185 | IR verified | Clean SSA emitted (`c01_orig.ll`) |
| `c01_article.ent8.exe` | 377 | 2,479 | 14,829 | Incomplete | 47 bad targets; encrypted `.text` decodes into x87 and I/O garbage |

Core `Deobfuscation` and `Optimization` techniques covered in the full article:

- **Static Unpacking**: deriving `real_hdr_hash`, `session_salt`, and `pm_mask_*` from page 0 / `Ent8SealHeader` / stub `pm_dec_lp`, unmasking 128-byte `PackMeta`, raw `LZ4` block decompression, and decrypting `.text` and `.rdata` complement spans without execution.
- **CFF State-Cipher Inversion**: locating the 6-byte gate, reading the 4 inverse ops (`xor; imul; xor; ror` or `ror; sub; xor; imul`), computing `pow(mul_inv, -1, 1 << 32)`, mapping dispatcher arms, and repatching direct jumps.
- **Z3 SMT Proofs & Algebraic Simplification**: proving equivalence of all 5 `MBA` families, bit-sliced `RSP`-seeded opaque predicates, immediate blinding bijections, and string ciphers.
- **LLVM Optimization Passes**: after lifting `MBA`, `SPN` wrappers (`f` / `f^-1`), or virtualized handler semantics to SSA IR, standard LLVM passes (`mem2reg`, `InstCombine`, `SCCP`, `DeadStoreElimination`, `opt -O3`) eliminate virtual stack traffic, dead flag writes, `VM_NOP_JUNK`, and `VM_OPAQUE_GUARD`.

## Manual Devirtualization Walkthrough (`vm_mix`)

A minimal 16-line kernel target (`vm_demo.sys`, compiled MSVC `/O2 --profile max --include-fn vm_mix`) demonstrates full end-to-end static `Devirtualization` using Binary Ninja Free, a standalone Python lifter/emitter, and IDA Free.

Unprotected `vm_mix` in Binary Ninja Free `Pseudo C`:

![Clean vm_mix in Binary Ninja Free](doc/assets/article/bn_vm_mix_before_hlil.png)

Protected `sub_1400415c1` in Binary Ninja Free `Pseudo C` (broken flag lifts, dead `_bswap`, 17-argument dispatcher call, inline encrypted bytecode at `0x140041645`):

![Protected vm_mix in Binary Ninja Free](doc/assets/article/bn_vm_mix_after_entry.png)

Graph view of `sub_14004169f` exposing the rolling `vreg_mask` loop, binary-search dispatch root (`cmp al, 0x9f`), and duplicated Mode-3 fetch prologues:

![VM dispatch tree in Binary Ninja Free](doc/assets/article/bn_vm_dispatch_tree.png)

Mode-3 plaintext-feedback decoding (`r13` init `0xF5`), `VM_SKIP_FWD` keystream sync (handler `0x140041d4e` executes `FETCH` on all `n` skipped bytes, advancing `r13`), `VM_KEY_RATCHET`, and `unblind_imm32` recover all 91 bytes cleanly into 14 semantic IR ops verified across 10,000/10,000 random 64-bit inputs:

![Standalone Python devirtualizer output](doc/assets/article/devirt_cli_output.png)

Annotating `vm_demo.ent8.sys` in IDA Free via a native `.idc` script NOPs the 6-byte `js/jns` gate at `0x1400416c9` inside the IDB and renames 16/16 BST handlers (`VM_ADD_RR_9F`, `VM_IMUL_RR_63`, `VM_SKIP_FWD_24`, `VM_HALT_2F`, ...):

![IDA Free IDC annotation output](doc/assets/article/scriptrunnedandsucceced.png)

Opening the patched `vm_demo.devirt.sys` (61 bytes re-emitted directly from the 14 IR ops — matching MSVC `/O2` byte-for-byte) initially hits `positive sp value has been found` on the `.ent82` loader stub (`0x140026120`) due to 3 dead desync bytes (`85 c6 a3`) hiding `pop r11; sub r11, 0x26125`:

![positive sp value warning on loader stub](doc/assets/article/decomp_fail_sp_value.png)

After undefining `0x140026125` (`U`), decoding `0x140026128` (`C`), and jumping to the devirtualized `vm_mix` thunk (`0x140001020` -> `0x1400415c1`), Hex-Rays Cloud Decompiler recovers exact original C (`324508639 == 0x13579BDF`, `2654435761 == 0x9E3779B1`, `0x5A3C96E1`, `__ROR8__(..., 57)`, `>> 13`, `0xCAFEBABE`):

![Recovered C in Hex-Rays Cloud Decompiler](doc/assets/article/devirt_recovered_c.png)

## Documentation

- [Full Technical Article (Obfuscation, Deobfuscation, and Devirtualizing)](https://x86byte.github.io/articles/ent8-deobfuscation/)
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

## Note for Reverse Engineers and Malware Analysts

If you encounter malware or an unauthorized sample obfuscated with `ent8`, read the full technical breakdown at **[https://x86byte.github.io/articles/ent8-deobfuscation/](https://x86byte.github.io/articles/ent8-deobfuscation/)** for the complete PE layout, `PackMeta` and `LZ4`+`ARX` static unpacking steps, `CFF` state-cipher inversion, `Z3` simplification proofs, and `144`-opcode VM devirtualization workflow.

## Resources

- [Mergen](https://github.com/NaC-L/Mergen) — whole-function symbolic x86/x64 to LLVM IR deobfuscator and devirtualizer.
- [Triton](https://github.com/JonathanSalwan/Triton) — dynamic binary analysis framework (DSE, taint analysis, AST synthesis, Z3/Bitwuzla).
- [Z3](https://github.com/Z3Prover/z3) — SMT solver for MBA equivalence proofs, predicate solving, and constant inversion.
- [Miasm](https://github.com/cea-sec/miasm) — Python reverse engineering framework with IR lifting, symbolic execution, and JIT emulation.
- [VTIL-Core](https://github.com/vtil-project/VTIL-Core) — Virtual-machine Translation Intermediate Language for devirtualization and optimization passes.
- [Remill](https://github.com/lifting-bits/remill) — machine code to LLVM bitcode static lifter for x86, x86-64, and AArch64.
- [SiMBA](https://github.com/DenuvoSoftwareSolutions/SiMBA) — algebraic linear MBA expression simplifier.
- [MSiMBA](https://github.com/mazeworks-security/MSiMBA) — semi-linear MBA simplifier extending SiMBA.
- [msynth](https://github.com/mrphrazer/msynth) — synthesis-based MBA and expression deobfuscator.
- [angr](https://github.com/angr/angr) — binary analysis and symbolic execution platform.
- [Unicorn](https://github.com/unicorn-engine/unicorn) — lightweight CPU emulator for handler tracing and unpacking.
- [Translucid](https://github.com/x86byte/Translucid) — x86/x64 to LLVM IR static lifter.

## License

<img width="2048" height="2048" alt="e8_logo" src="https://github.com/user-attachments/assets/a1c68bf8-8ba7-4b87-a9f3-d207e5879e76" />

Copyright (c) 2026 x86byte. Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
