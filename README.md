# ent8: Windows PE Obfuscation, Deobfuscation, and Devirtualizing

![ent8: Before vs. After (hello.exe)](doc/assets/article/hello_before_after.webp)

**ent8** is a **Bin2Bin** **Obfuscator** for compiled Windows PE64 / PE32 binaries (`.exe`, `.dll`, `.sys`, x64 and x86) built with C, C++, or Rust. It covers layered **Obfuscation**, **Deobfuscation**, **Devirtualization**, LLVM IR **Lifting**, **Recovering**, Z3 SMT equivalence, OEP VM execution, Control-Flow Flattening, Mixed Boolean-Arithmetic (MBA), and LLVM optimization passes (`mem2reg`, `InstCombine`, `SCCP`, `DeadStoreElimination`, `opt -O3`). It operates directly on compiled binaries with no source code, SDK, or compiler plugins required, preserving Windows `.pdata` unwinding, relocations, and runtime behavior. A CLI and Qt6 desktop GUI ship for Windows (`ent8_gui.exe`) and Linux (unified `ent8` binary).

## Protections and Source-Truth Reference

| Layer | Summary |
| --- | --- |
| Control Flow | `CtrlFlatten` (4-op bijective ARX state cipher + 6-byte desync gates), block shuffling, loop obfuscation, RSP-seeded opaque predicates, anti-disassembly |
| Virtualization | 144-opcode Function VM (`VM_MOV_RR`..`VM_HALT`, 6 bytecode stream cipher modes, 2-level nesting) and 28-opcode OEP VM (`OP_XOR_IMM`..`OP_HALT`) |
| Code Mutation | 5 MBA families (`ADD`/`SUB`/`XOR`/`AND`/`OR`), affine/multiplicative/rotate immediate blinding, LEA mangling, `RFLAGS`-safe stack/ALU expansion |
| Data & Imports | 5-mode `.rdata` string encryption (eager, lazy, and call-scoped ephemeral), PEB-based import hiding, 235-export decoy import pool |
| Packing & Runtime | Headerless LZ4 + ARX packing, in-place `.text` encryption (zero RWX), `PackMeta` sealing, anti-dump, anti-tamper, anti-debug |

Source-verified counts compared against older documentation:

| Component | Older Doc | Actual Source Truth | Location |
| --- | --- | --- | --- |
| Function VM opcodes | 143 | **144 opcodes** (`VM_MOV_RR = 0` .. `VM_HALT = 143`) | `src/Target/X86/VMEngine/VMVirtualizeInternal.hpp:32-178` |
| OEP VM opcodes | 29 | **28 opcodes** (`OP_XOR_IMM = 0` .. `OP_HALT = 27`) | `include/ent8/Core/OEPVM.hpp:38-68` |
| VM bytecode stream ciphers | 4 | **6 stream modes** (`rng() % 6u`: byte-keyed 0–3, 32-bit state 4–5) | `src/Target/X86/VMEngine/VMVirtualizeEncode.cpp:1296, 1416-1468` |
| Kernel driver packing | Packed | **Unpacked on disk** (`IMAGE_SUBSYSTEM_NATIVE` leaves `.text` unencrypted) | `src/Core/Ent8Stub.cpp` |

See [doc/features.md](doc/features.md) for the complete reference.

## Architecture, PE Layout, and Section Entropy

Every transformation runs directly on decoded PE instructions via Zydis and re-emits relocated x86/x64 code via AsmJit, rewriting `.pdata` unwind entries, Control Flow Guard (CFG) tables, and TLS callback pointers before headerless LZ4 + ARX packing.

![ent8 rewriting pipeline](doc/assets/article/fig1_pipeline.png)

![Protected PE layout and packing structure](doc/assets/article/fig2_pe_layout.png)

![Unwind and trampoline rewriting](doc/assets/article/fig3_unwind_trampoline.png)

| Binary | Disk Bytes | Entry Point | Subsystem | `.text` H | `.rdata` H | Last Sec H | `EXCEPTION` Dir |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| `driver_native.sys` | 4,608 | `0x001630` | NATIVE (1) | 5.6230 | 2.7576 | 0.4093 | `0x004000` (48 B) |
| `driver_native.ent8.sys` | 307,200 | `0x01B170` | NATIVE (1) | 3.9168 | 1.3750 | 6.3266 | `0x004000` (48 B) |
| `c01_feistel_x64.exe` | 36,352 | `0x001122` | CONSOLE (3) | 2.6904 | 0.9739 | 0.6687 | `0x00A000` (636 B) |
| `c01_article.ent8.exe` | 419,328 | `0x02D160` | CONSOLE (3) | 7.9904 | 6.8808 | 7.9984 | `0x031008` (1,788 B) |
| `c06_rust_matrix_x64.exe` | 1,192,944 | `0x0013F0` | CONSOLE (3) | 6.3913 | 6.0837 | 5.1783 | `0x0C0000` (20,172 B) |
| `c06_rust_stats.ent8.exe` | 3,448,832 | `0x0ED100` | CONSOLE (3) | 7.9997 | 7.7532 | 7.9999 | `0x0F1008` (22,704 B) |

On user-mode binaries (`c01_feistel_x64.exe` -> `c01_article.ent8.exe`), original `.pdata` bytes are zeroed, active unwind metadata relocates into the stub section, `.text` encrypts to `7.9904` bits/byte, and decoy exports swap sensitive IAT entries with benign system exports drawn from a 235-export pool.

![Original PE segments in IDA](doc/assets/article/c01_segments_before.png)

![Protected PE segments in IDA](doc/assets/article/c01_segments_after.png)

![Decoy imports replacing sensitive IAT entries](doc/assets/article/c01_imports_after.png)

## Control-Flow Flattening, Opaque Predicates, and Mutation

### Four-Op Bijective ARX State Cipher and Desync Gates

`CtrlFlatten.cpp` guards dispatchers with 6-byte always-converging overlapping desync headers (`74 04 75 02 48 B8`, `72 04 73 02 48 B8`, `70 04 71 02 48 B8`, or `78 04 79 02 48 B8`) jumping `+2` bytes past `48 B8`. Basic-block transitions encode 32-bit state tokens through one of two bijective 4-op ARX + odd-multiply cipher families.

![Control-flow flattening and 4-op ARX cipher](doc/assets/article/fig4_cff_arx.png)

![Desync gate inside live DriverEntry](doc/assets/article/sys_driverentry_after.png)

Live recovery on `driver_native.ent8.sys @ 0x14002900e`:

```text
gate bytes   : 70 04 71 02 48 b8
cipher ops   : xor 0x62EA6AB1; imul 0x3375D66B; xor 0x4C3CABD0; ror 0x16
inv(mul_inv) : 0x523F2643  (0x523F2643 * 0x3375D66B mod 2^32 == 1)
init_state   : 0x73C1D9B0 -> decoded_token = 0x9C32EFED
match arm    : ['0x14002905f', '0x9c32efed']
```

### RSP-Seeded Opaque Predicates, MBA, and Immediate Blinding

`InjectOpaque.cpp` seeds six number-theoretic invariants from live `RSP`: consecutive product parity `(x*(x+1)) & 1 == 0`, odd square mod 8 `(((x|1)^2 - 1) & 7) == 0`, quadratic non-residue mod 8 `((7*x^2 - 1) - y^2) & 7 != 0`, quadratic residue mod 4 `(x^2 & 2) == 0`, sum of two squares mod 4 `((x^2 + y^2) & 3) != 3`, and `((x|y) - (x^y) - (x&y)) == 0`.

`MBAObfuscate.cpp` rewrites `ADD`, `SUB`, `XOR`, `AND`, and `OR` using randomized exact identities (plus affine-masked `ADD` and nonlinear SPN wrappers), while `MutateMov.cpp` hides immediates with `pushfq`-safe affine, odd-multiplicative mod 2^32, and rotate-XOR-add bijections. Protected routines such as `k_xtea_enc` (`0x14002ab62`) combine prologue mutation with inline VM slices:

![Mutated k_xtea_enc dropping into VM slice](doc/assets/article/sys_xtea_after.png)

## 144-Opcode Function VM and 28-Opcode OEP VM

Each `VmSite` randomizes opcode permutation, shuffled 16-GPR `VmCtx` slots, rolling `vreg_mask` stride, immediate blinding constants, `VM_SKIP_FWD` dead bytes (2–5 junk bytes), `VM_KEY_RATCHET` mutations, and one of **6** bytecode stream ciphers (`VMVirtualizeEncode.cpp:1424-1467`):

| Mode | State Width | Feedback | Byte Step |
| ---: | --- | --- | --- |
| 0 | 8-bit `key` | Key schedule | `((p + salt) ^ key) * mul`; `key = rol8(key, rot_r) ^ step_xor` |
| 1 | 8-bit `key` | Key schedule | `((p ^ key) * mul) + salt`; `key = rol8(key, rot_r) ^ step_xor` |
| 2 | 8-bit `key` | Ciphertext (`c`) | `rol8((p * mul) + key, rot_r) ^ salt`; `key = ((key + c) * mul) ^ step_xor` |
| 3 | 8-bit `key` | Plaintext (`p`) | `rol8(((p + salt) ^ key) * mul, rot_r)`; `key = ((key + p) * mul) ^ step_xor` |
| 4 | 32-bit `state32` | Linear ARX | `ks = (state32 >> 16) ^ state32`; `((p + salt) ^ ks) * mul` |
| 5 | 32-bit `state32` | Ciphertext (`c`) | `ks = (state32 >> 8) ^ (state32 >> 24)`; `rol8((p ^ ks) + salt, rot_r)` |

![144-opcode VM architecture and 6 stream modes](doc/assets/article/fig5_vm_arch.png)

## Packing, Zero-RWX Startup, OEP VM, and Five-Mode String Encryption

User-mode builds seal the relocated image with headerless LZ4 block compression and `stream_xor_arx`, zero original `.pdata`, encrypt `.text` in place and `.rdata` across complement spans (excluding loader directories), and transition through branchless PEB anti-debug checks (`BeingDebugged`, `NtGlobalFlag` folded via `lock add`) into the 28-opcode OEP VM (`frame::kSize = 0x360` + random pad, per-build S-box/inverse S-box, `rdtsc` baseline). String literals cycle across 5 keyed cipher modes (ARX + odd-multiply, 3-round XTEA Feistel, modular-inverse affine mod 256, and two additional variants), with call-scoped ephemeral strings excluded from bulk `.rdata` spans.

![Headerless LZ4 + ARX packing and anti-dump](doc/assets/article/fig7_pack_antidump.png)

![Branchless PEB checks at protected entry point](doc/assets/article/c01_ep_after.png)

![OEP VM dispatcher in driver_native.ent8.sys](doc/assets/article/sys_oep_vm.png)

## Rust Binary Handling

Compiling Rust targets exposed several binary-rewriting edge cases handled directly in the engine:

- **`format_args` v2 packed bytecode templates** matched via `match_rust_fmt_template` (`src/Core/Ent8LazyStr.cpp:111-157`).
- **Standalone 1-byte `ret` shims** (`__rust_no_alloc_shim_is_unstable_v2`) and out-of-line `LEA` lazy-string patching in skipped EH functions (`max_eh_thunks = 512`), paired with `rollback_lazy_strings_for_func`.
- **Transitive `UNW_FLAG_CHAININFO` merging** across split Rust unwind chunks.
- **Pre-EP TLS callback redirection**: on `c06_rust_matrix_x64.exe` -> `c06_rust_stats.ent8.exe`, `TLS Callback[0]` redirects from `0x14009d260` to `0x1400ed127` and is excluded from the sealed image hash (`src/Core/Ent8Stub.cpp:748-754`).
- **PDB-less GNU-target DWARF builds** (`.eh_frame` / `.gcc_except_table`) handled via fallback discovery.

![Rust binary internals handled by ent8](doc/assets/article/fig6_rust_internals.png)

![Encrypted Rust check_matrix function](doc/assets/article/rust_check_matrix_after_enc.png)

![Redirected Rust TLS callback](doc/assets/article/rust_tls_after.png)

When loading packed Rust binaries in IDA, leftover COFF `PointerToSymbolTable` metadata can point into high-entropy stub bytes and trigger a bogus string-table-size popup; clicking through loads the image normally (with the active unwind table inside the stub section).

![IDA COFF string table popup on packed Rust binary](doc/assets/article/stringtablesizeissue.png)

## Lifting with Translucid and LLVM Optimizations

To test real static lifting resistance, we ran **Translucid** (a private x86/x64-to-LLVM-IR static lifter, releasing soon) untouched against clean and protected binaries:

![Translucid lifting and four-step deobfuscation pipeline](doc/assets/article/fig8_translucid_attack.png)

| Binary | Functions | Blocks | Instructions | Status | Observation |
| --- | ---: | ---: | ---: | --- | --- |
| `driver_native.sys` | 4 | 14 | 534 | IR verified | Clean SSA emitted (`driver_native.ll`, 7,336 lines) |
| `driver_native.ent8.sys` | 81 | 2,858 | 30,513 | Incomplete | 24 bad targets; desync bytes decode into `fst`, `outsb`, `hlt`, `in` |
| `c01_feistel_x64.exe` | 42 | 205 | 1,185 | IR verified | Clean SSA emitted (`c01_orig.ll`) |
| `c01_article.ent8.exe` | 377 | 2,479 | 14,829 | Incomplete | 47 bad targets; encrypted `.text` decodes into x87 and I/O garbage |

### Static Unpacking, Z3 Proofs, and LLVM Optimization Passes

1. **Static Unpacking (no execution)**: recover `real_hdr_hash` from page 0 (excluding `ImageBase`, `SizeOfImage`, `CheckSum`), `session_salt` from `Ent8SealHeader`, and `pm_mask_*` from `pm_dec_lp`, unmask the 128-byte `PackMeta`, run raw LZ4 block decompression, and decrypt `.text` + `.rdata` complement spans via `stream_xor_arx`:

```python
def rotl32(x, r): return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF

def stream_xor_arx(buf, seed, mul, add, rot):
    out, st = bytearray(buf), seed & 0xFFFFFFFF
    for off in range(0, len(out) & ~3, 4):
        st = rotl32((st * mul + add) & 0xFFFFFFFF, rot)
        w = int.from_bytes(out[off:off+4], "little") ^ st
        out[off:off+4] = w.to_bytes(4, "little")
    return bytes(out)
```

2. **CFF State-Cipher Inversion**: scan for the 6-byte gate, skip `+6` bytes past `48 B8`, read the 4 inverse ops, compute `mul = pow(mul_inv, -1, 1 << 32)`, map dispatcher `cmp` arms, and repatch direct jumps.
3. **Z3 SMT Proofs**: automated 64-bit BitVec proofs confirm UNSAT negation across all 5 MBA families (11 identities), all 6 bit-sliced RSP-seeded opaque predicates, CFF ARX Family A inversion (`m_inv = 0xA5CB9243`), all 3 `mov-imm` encodings (`0x222004`), and Mode-0 / Mode-2 string cipher round-trips (`SIGIL_VALID_FEISTEL`).
4. **LLVM Optimization Passes**: after lifting MBA expressions, back-to-back SPN wrappers (`f` / `f^-1`), or virtualized handler semantics into SSA IR (modeling GPRs and `zf/sf/cf/of/pf/af` as allocas), standard LLVM passes (`mem2reg`, `InstCombine`, `SCCP`, `DeadStoreElimination`, `opt -O3`) collapse virtual context traffic, dead flag writes, `VM_NOP_JUNK`, and `VM_OPAQUE_GUARD`.

## Manual Devirtualization Walkthrough (`vm_mix`)

A minimal 16-line kernel target (`vm_demo.sys`, MSVC `/O2 /GS- /SUBSYSTEM:NATIVE --profile max --include-fn vm_mix`) demonstrates end-to-end static Devirtualization using Binary Ninja Free, standalone Python, and IDA Free:

```c
__declspec(noinline)
uint64_t vm_mix(uint64_t a, uint64_t b) {
    uint64_t x = a ^ 0x5A3C96E1u;
    uint64_t y = b + 0x13579BDFu;
    x += (y << 7) | (y >> 57);     // ROR64(y, 57)
    y ^= (x * 0x9E3779B1u);
    x ^= (y >> 13);
    x += y;
    return x ^ 0xCAFEBABEu;
}
```

Clean `vm_mix` in Binary Ninja Free `Pseudo C` vs. protected `sub_1400415c1` (unimplemented flag lift, dead `_bswap`, 17-argument call to `sub_14004169f`, purple inline bytecode at `0x140041645`):

![Clean vm_mix in Binary Ninja Free](doc/assets/article/bn_vm_mix_before_hlil.png)

![Protected vm_mix in Binary Ninja Free](doc/assets/article/bn_vm_mix_after_entry.png)

![Protected vm_mix entry disassembly](doc/assets/article/bn_vm_mix_after_entry_disasm.png)

![VM dispatch tree in Binary Ninja Free](doc/assets/article/bn_vm_dispatch_tree.png)

Reading the entry prologue and BST yields the shuffled `VmCtx` slots, Mode-3 plaintext-feedback fetch (`r13` init `0xF5`), dispatch hash `((p ^ 0x61) * 0x77) & 0xFF`, and `unblind_imm32`. Crucially, `VM_SKIP_FWD` (`0x140041d4e`) invokes `FETCH` on all `n` skipped bytes—so skipping via `ip += n` immediately desynchronizes `r13` at offset `[32]`:

```python
def unblind_imm32(enc):
    x = (enc - 0xFBC1096F) & 0xFFFFFFFF
    x = (x * 0xA065E369) & 0xFFFFFFFF
    x ^= 0xE43F6A32
    return ror32(x, 0x19)

def fetch():
    nonlocal ip, key
    c = bc[ip]; ip += 1
    p = ((((ror8(c, 3) * 0x27) & 0xFF) ^ key) - 0x3F) & 0xFF
    key = (((key + p) & 0xFF) * 0x97 ^ 0x2D) & 0xFF
    return p

if name == "VM_SKIP_FWD":
    n = fetch()
    skipped = [fetch() for _ in range(n)]  # advances r13!
elif name == "VM_KEY_RATCHET":
    d = fetch()
    key = (rol8((key + d) & 0xFF, 3) ^ 0xFD) & 0xFF
```

Dropping junk/guards/skips/ratchets reduces all 91 bytes to 14 semantic IR ops verified across 10,000/10,000 random 64-bit `(a, b)` pairs:

![Standalone Python devirtualizer output](doc/assets/article/devirt_cli_output.png)

In IDA Free (no IDAPython), a native `.idc` script NOPs the 6-byte `js/jns` gate at `0x1400416c9` inside the IDB, renames 16/16 BST handlers (`VM_ADD_RR_9F`, `VM_IMUL_RR_63`, `VM_SKIP_FWD_24`, `VM_HALT_2F`, ...), and attaches the 31-line decrypted listing at `0x140041644`:

![IDA Free IDC annotation output](doc/assets/article/scriptrunnedandsucceced.png)

![Commented 91-byte VM bytecode in IDA Free](doc/assets/article/ida_vm_bytecode_commented.png)

Re-emitting x86-64 directly from the 14 recovered IR ops produces **61/61 bytes identical** to MSVC `/O2`. Opening the patched copy `vm_demo.devirt.sys` in IDA Free hits `positive sp value has been found` on the `.ent82` loader stub (`0x140026120`) because 3 dead desync bytes (`85 c6 a3`) swallow `pop r11; sub r11, 0x26125`:

![positive sp value warning on loader stub](doc/assets/article/decomp_fail_sp_value.png)

Pressing `U` on `0x140026125` and `C` on `0x140026128` exposes `pop r11; sub r11, 26125h`, anti-tamper checks (`0xC0DE90D0`, `0xD5E7F537`), and the `ud2` trap:

![Fixed stub disassembly in IDA Free](doc/assets/article/decomp_stub_fixed_disasm.png)

Jumping to the devirtualized `vm_mix` thunk (`0x140001020` -> `0x1400415c1`) and pressing `F5` recovers exact original C (`324508639 == 0x13579BDF`, `2654435761 == 0x9E3779B1`, `0x5A3C96E1`, `__ROR8__(..., 57)`, `>> 13`, `0xCAFEBABE`):

![Recovered C in Hex-Rays Cloud Decompiler](doc/assets/article/devirt_recovered_c.png)

### Takeaways for Static Analysis and Hardening

1. Never leave a clean shortest path around the VM between input and comparison.
2. Static file-resident keys allow one deterministic unpack pass to expose everything at once.
3. Randomizing constants inside one shared VM template stops hardcoded scripts, not parameterized lifters.
4. Clean 16-GPR VM entry/exit frames leak intermediate values.
5. Anti-debug checks do not raise file-only static recovery cost.

## Documentation

- [Technical Article: Obfuscation, Deobfuscation, and Devirtualizing](https://x86byte.github.io/articles/ent8-deobfuscation/)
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

Thanks to [weak1337/Alcatraz](https://github.com/weak1337/Alcatraz) for inspiration on project structure, PDB handling, and obfuscation passes.

Special thanks to **Badreddine Zari** ([GitHub](https://github.com/ZariBadr) | [LinkedIn](https://www.linkedin.com/in/badreddine-zari/)) for designing, building, and deploying the [ent8.site](https://ent8.site) website — see more of his work at [badreddinezari.work](https://badreddinezari.work).

## Note for Reverse Engineers and Malware Analysts

If you encounter malware or an unauthorized binary obfuscated with **ent8**, read the full technical breakdown at [x86byte.github.io/articles/ent8-deobfuscation](https://x86byte.github.io/articles/ent8-deobfuscation/) for the complete PE layout, `PackMeta` and LZ4+ARX static unpacking steps, CFF state-cipher inversion, Z3 simplification proofs, and 144-opcode VM devirtualization workflow.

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
- **Translucid** — private x86/x64 to LLVM IR static lifter (releasing soon).

## License

<img width="2048" height="2048" alt="e8_logo" src="https://github.com/user-attachments/assets/a1c68bf8-8ba7-4b87-a9f3-d207e5879e76" />

Copyright (c) 2026 x86byte. Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
