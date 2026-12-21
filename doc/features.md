# Protection Features

ent8 applies layered binary-to-binary transforms across control flow, algebraic data representation, opaque predicates, anti-disassembly, and PE layout. Transforms are gated per instruction by `OBF_GATE(n)` and per-function semantic profiles.

## Control Flow

### Control Flow Flattening (`src/Transforms/ControlFlow/ctrl_flatten.cpp`)

Splits each function into CFG-aware basic blocks, shuffles their order, and routes transitions through a central dispatcher protected by an overlapping anti-disassembly desync header. Each block receives a unique random 32-bit state token encoded with one of two per-function 4-stage bijective ARX and odd-multiply cipher families (`((rotl32(t, r) ^ k1) * m) ^ k2` or `rotl32(((t * m) ^ k1) + k2, r)`), mixed with shuffled decoy dispatcher cases that route into randomized synthetic fake basic blocks looping back to the dispatcher, and terminated by a `ud2` sentinel.

### Basic Block Shuffling (`src/Transforms/ControlFlow/block_shuffle.cpp`)

Reorders independent basic-block chains in physical memory on every run after branch widening, and inserts unreachable valid x64 instruction barriers after unconditional `JMP`/`RET`/`UD2` chain terminators to break linear-sweep and function-boundary heuristics.

### Branch Widening (`src/Core/ent8_engine.cpp`)

Expands short `rel8` jumps to near `rel32` encodings so shuffled blocks can be placed arbitrarily far apart within `.textx`.

## Opaque Predicates

### Runtime Number-Theoretic Predicates (`src/Transforms/ControlFlow/inject_opaque.cpp`)

Seeded from live runtime `RSP` rather than foldable constants so static constant propagation in decompilers cannot eliminate the branch. Each variant emits a real conditional branch over a `ud2` trap with exact internal target resolution:

- Consecutive product parity: `(x * (x + 1)) & 1 == 0`.
- Odd square modulo 8: `(((x | 1)^2 - 1) & 7) == 0`.
- Quadratic non-residue modulo 8: `((7*x^2 - 1) - y^2) & 7 != 0`.
- Quadratic residue modulo 4: `(x^2 & 2) == 0`.
- Sum of two squares modulo 4: `((x^2 + y^2) & 3) != 3`.
- 64-bit bitwise-arithmetic identity: `((x | y) - (x ^ y) - (x & y)) == 0`.

### Division, XOR-Chain, Rotate, and Modular-Inverse Predicates (`src/Transforms/ControlFlow/inject_opaque.cpp`)

Additional flag-preserving and register-preserving predicate sequences seeded from runtime `RSP`, including guarded `idiv`, canceling XOR/ADD chains, mirrored `ror`/`rol` bijections, and 32-bit odd modular-inverse round-trip checks (`x * m * m_inv == x mod 2^32`), each branching over a `ud2` trap.

## Algebraic and Data Obfuscation

### Mixed Boolean-Arithmetic Rewrites (`src/Transforms/Mutation/mba_obfuscate.cpp`)

Replaces 32-bit and 64-bit register ALU instructions with randomized, algebraically exact MBA identities using stack-saved 64-bit scratch registers and a conservative `RFLAGS` liveness check (mutating only when a subsequent straight-line instruction overwrites flags before any branch or flag read):

- `ADD`: `(x ^ y) + 2*(x & y)`, `(x | y) + (x & y)`, or affine-masked `((x ^ y) + 2*(x & y) + K) - K`.
- `SUB`: `(x ^ y) - 2*(~x & y)` or `(x & ~y) - (~x & y)`.
- `XOR`: `(x | y) - (x & y)` or `(x + y) - 2*(x & y)`.
- `AND`: `(x + y) - (x | y)` or `~(~x | ~y)`.
- `OR`: `(x + y) - (x & y)` or `~(~x & ~y)`.

### Invertible Constant Encoding (`src/Transforms/Mutation/mutate_mov.cpp`)

Encodes immediate operands of `mov reg, imm` using randomized invertible bijections wrapped in `pushfq`/`popfq` when flags are live:

- Affine XOR-add: `enc = (orig + c) ^ m`, decoded via `xor m; sub c`.
- Modular-inverse multiplicative bijection mod 2^32: `enc = orig * a + b` (odd `a`), decoded via `sub b; imul a_inv`.
- Rotate-XOR-add: `enc = rotr32(orig ^ m, s) + c`, decoded via `sub c; rol s; xor m`.

### LEA, Logic, Arithmetic, and Stack Mutations

- `src/Transforms/Mutation/mutate_lea.cpp`: rewrites 32-bit RIP-relative LEA targets across 4 randomized flag-free multi-step recovery chains.
- `src/Transforms/Mutation/mutate_logic.cpp`: splits `xor`/`and`/`or` immediate operands into chained operations under conservative flag liveness checks.
- `src/Transforms/Mutation/mutate_sub.cpp` and `src/Transforms/Mutation/mutate_add.cpp`: rewrites `sub`, `add`, `neg`, `not`, `inc`, and `dec` while preserving `RFLAGS` semantics.
- `src/Transforms/Mutation/mutate_stack.cpp`: expands `push reg` and `pop reg` using Windows-ABI-safe multi-variant `lea`/`mov` sequences without clobbering `RFLAGS`.

## Static Surface Hiding and Virtualization

### String Encryption at Rest (`src/Core/ent8_engine.cpp`)

Scans `.rdata` for `LEA [rip + disp32]`-referenced ASCII strings, encrypts them in-place on disk with per-string keys using one of four cipher modes (dual-key ARX stream, 3-round XTEA Feistel keystream, non-XOR affine modular-inverse, or stateful ciphertext-feedback ARX ratchet), and stores the string metadata table in `.ndata` encrypted with a per-build rolling key. The layered entry stub decodes the metadata and decrypts `.rdata` strings in-place at load time before transferring control to the original entry point (or pre-OEP TLS callback).

Verified static ASCII scan results on protected outputs:
- `hello.ent8.exe`: `"obfuscated ?"` = `0` hits.
- `taskmgr_cpp.ent8.exe`: `"cpp_taskmgr ok"` = `0`, `"digest="` = `0`.
- `taskmgr_rs.ent8.exe`: `"rust_taskmgr ok"` = `0`, `"digest="` = `0`; `"verified unwind test"` = `1` (known gap: un-NUL-terminated merged literal emitted by Rust).
- `realworld_cpp.ent8.exe`: `"realworld_cpp ok=1"` = `0`, `"combined="` = `0`.
- `realworld_rs.ent8.exe`: `"realworld_rs ok=1"` = `0`, `"combined="` = `0`.
- `bench_dll_cpp.ent8.dll` / `bench_dll_rs.ent8.dll`: export directory symbol names (`dll_compute_digest`, `dll_transform_buffer`) remain plaintext as required for `GetProcAddress`.

### Import Obfuscation and PEB API Resolution (`src/Core/ent8_engine.cpp`)

Hides sensitive `KERNEL32.dll` imports in `.idata` by zeroing their `IMAGE_IMPORT_BY_NAME` strings on disk, redirecting their `OriginalFirstThunk` entries to a harmless `KERNEL32.dll` import, and storing the `(iat_rva, api_hash)` table in `.ndata` encrypted with the per-build ARX and odd-multiply rolling key. At load time, the entry stub invokes a position-independent `PEB -> Ldr -> InMemoryOrderModuleList -> kernel32.dll -> IMAGE_EXPORT_DIRECTORY` keyed hash walker to populate the hidden IAT slots dynamically.

### Code Virtualization (`src/VMEngine/vm_virtualize.cpp`, `src/Core/ent8_engine.cpp`)

Translates native x64 instruction sequences across **136 virtual opcodes** (including 8/16/32/64-bit loads/stores, sign-extended loads, SIB-indexed loads, immediate memory stores, variable-CL shifts and rotates, `CMOVcc`, `SETcc`, `BT`/`BTS`/`BTR`/`BTC`, `BSF`/`BSR`, 15 fused multi-instruction super-operators such as `CMP+SETcc`, `MOV+ADD/SUB/XOR/SHL`, `ADD/XOR+SHL/ROL`, `INC+CMP`, `LOAD64+ADD`, and `LOAD32+CMP`, runtime-seeded `VM_OPAQUE_GUARD`, and `VM_NESTED_EXEC` for 2-level sandwich nested VM execution `outer -> inner -> outer` with independent inner opcode maps, register permutations, ciphers, dispatch trees, and blinding keys) into randomized per-site 256-slot bytecode with per-site virtual register slot permutation (`reg_perm[16]`), independent per-site 32-bit affine-rotate immediate and displacement blinding layered on top of the stream cipher, 4 dispatch modes (shuffled linear, XOR-masked linear, XOR-masked balanced BST, and affine-hashed balanced BST), 4 bijective stream ciphers (including ciphertext- and plaintext-feedback modes) with mid-stream `VM_KEY_RATCHET` mutation, inline overlapping dispatcher-header and post-trap SP-desync anti-disassembly spans, polymorphic MBA handlers, and accurate `vflags` preservation. On user-mode PE images, `key0` is cryptographically and branchlessly bound to both the live `Ent8SealHeader` state (`tamper_cookie ^ session_salt`, `init_flag`, and `strike`) and `PEB.BeingDebugged` (`gs:[0x60]+2`) so tampering, bypassing initialization, or attaching a debugger yields corrupted bytecode decryption. Targeted critical functions (`main`, `wmain`, `WinMain`, `wWinMain`, `DllMain`, and `ent8_vm_*`-prefixed functions) are virtualized across all eligible sequences without random gating.

## Anti-Tamper and Runtime Integrity

- **Key-chained `.ndata` seal header (`Ent8SealHeader`)**: Stores `session_salt`, `.rsdata` stub bounds/keyed hashes, `sealed_hdr_hash` (PE header and section layout), and up to 4 sealed reloc-free code windows (`.textx` + `.text` trampolines) whose combined digest (`win_mix`) and metadata digest (`win_meta_digest`) are XORed into the entry-point ciphertext and descriptor table key.
- **Unarmed on-disk cookie & atomic init guard**: `tamper_cookie` starts poisoned on disk (`ENT8_TAMPER_COOKIE_OK ^ 0x5A3C96C3u ^ session_salt`, i.e., `0x1F04D988` unmasked) with `PE_NDATA_INIT_FLAG_OFF == 0` and `PE_NDATA_STRIKE_OFF == 0`. Only after `.rsdata` verifies anti-debug checks, `hdr_hash`, window metadata (`win_meta_digest`), and window hashes does the atomic `0 -> 2 -> 1` guard decrypt tables, arm `tamper_cookie`, and set `init_flag = 1`.
- **Pre-OEP TLS callback gate (`src/Core/ent8_engine.cpp`)**: For user-mode PE images with active `IMAGE_DIRECTORY_ENTRY_TLS` callbacks (e.g., Rust EXEs/DLLs), `AddressOfCallBacks[0]` is routed through a position-independent `.rsdata` thunk sharing the same verification and arming path before invoking the original callback.
- **Inline runtime guards (`src/Transforms/AntiAnalysis/junk_fragments.cpp`)**: `emit_seal_cookie_check` requires `init_flag == 1 && strike == 0 && (tamper_cookie ^ session_salt) == ENT8_TAMPER_COOKIE_OK` across `inject_code_integrity_check`, `insert_stack_canary`, `insert_control_flow_guard`, `insert_anti_patch_trap`, and `insert_data_corruption_trap`. Protected user-mode functions are guaranteed at least one non-loop inline guard (`need_fn_guard`). Violations zero `tamper_cookie`, increment `strike`, and terminate via `__fastfail` (`int 0x29`), `ud2`, or null dereference.
- **Verified resistance**: 66/66 live tamper tests blocked across C++, Rust, `cmd.exe`, and DLL targets (stub/window byte flips, PE section/import-dir header edits, window-count downgrade, shrink-and-resign metadata spoofing, salt flips, OEP/TLS bypass, `init_flag` spoofing, and hidden OEP slot corruption), plus live `DEBUG_ONLY_THIS_PROCESS` and `Dr0` hardware-breakpoint traps.

## Anti-Disassembly and Anti-Analysis

- `src/Transforms/AntiAnalysis/anti_disasm.cpp`: emits atomic, flag-neutral and stack-neutral recursive-descent anti-disassembly gadgets, including complementary conditional-branch overlapping-instruction desyncs (`jcc`/`jncc` over rogue `0xE8`, `0xE9`, `0x68`, `0x48 0xB8`, `0x0F 0x84`, `0xFF 0x25`, `0x81 0xEC`, and `0xC2 0x10` prefixes), dual-stage nested desync pyramids, mid-instruction overlapping jumps, fake stack-frame corruption traps to break decompiler stack-pointer analysis, fake call/IAT desyncs, and multi-byte segment-prefixed NOPs.
- `src/Transforms/AntiAnalysis/anti_analysis.cpp`: injects diversified register-confusion chains, polymorphic filler, and fake call-graph stubs using dead registers.
- `src/Transforms/Mutation/instr_interleave.cpp`: interleaves 5 randomized flag- and value-preserving bijective round-trips before `mov` instructions using `PolyFrameState` (excluding `RSP`).
- `src/Transforms/AntiAnalysis/junk_fragments.cpp` and `src/Transforms/Mutation/inject_dead.cpp`: injects multi-variant dead-register computations, integrity-check decoys, and serializing fences (`SFENCE`, `LFENCE`, `MFENCE`).
- `src/Core/ent8_engine.cpp` (`inject_entry_trampoline` and `emit_textx_pdata`): encodes the original entry point with a multi-round key schedule derived from PE header fields into a scrambled offset in `.ndata`, installs a runtime decryptor stub at `.rsdata+0`, and emits 24 standalone cross-calling decoy x64 functions at the tail of `.textx` with valid `.pdata` `RUNTIME_FUNCTION` entries.

## System and Kernel Binary Protection

ent8 scales to large PDB-less Windows system binaries (`cmd.exe`) and `IMAGE_SUBSYSTEM_NATIVE` kernel images (`ntoskrnl.exe`, `.sys` drivers) using `.pdata` exception directory fallback discovery and zero-backlog multi-core streaming compaction directly into a dynamically sized `.textx` section.

- Native subsystem safety (`src/Core/ent8_engine.cpp`): automatically bypasses usermode PEB anti-debug probes, PEB export-table resolvers, and usermode `.idata`/`.rdata` rewriting on `IMAGE_SUBSYSTEM_NATIVE` images while preserving native `.pdata` unwind directories and `SecurityCookie` slots.
- CFG and relocation hygiene (`src/Core/ent8_engine.cpp`): neutralizes `.reloc` fixups targeting rewritten `.text` bodies or zeroed LoadConfig CFG/XFG/DVRT slots so relocated images preserve ASLR (`DYNAMIC_BASE` and `HIGH_ENTROPY_VA`) without loader corruption.
- Compact streaming pipeline (`src/Core/ent8_engine.cpp`, `src/BinaryFormat/pe_parser.cpp`): uses slab-allocated out-of-line decoded instruction storage, zero-alloc polymorphic frame tracking, longest-first parallel scheduling, immediate `.textx` streaming without commit-queue backlogs, and post-patch relocation cleanup to process 13,562+ functions of Windows `ntoskrnl.exe` in ~4.5–5.0 seconds under ~164–178 MB peak working set.
