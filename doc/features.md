# Protection Features

ent8 applies layered binary-to-binary transforms across control flow, loops, entry-point virtualization, bytecode virtualization, string/import hiding, anti-tamper integrity sealing, algebraic data representation, opaque predicates, anti-disassembly, and PE layout. Transforms are gated by `OBF_GATE(n)`, per-function semantic profiles, and the CLI/GUI protection profile (`--profile light|balanced|max`).

## Control Flow and Loops

### Control Flow Flattening (`src/Target/Common/ControlFlow/CtrlFlatten.cpp`)

Splits each function into CFG-aware basic blocks, shuffles their order, and routes transitions through a central dispatcher protected by an overlapping anti-disassembly desync header. Each block receives a unique random 32-bit state token encoded with one of two per-function 4-stage bijective ARX and odd-multiply cipher families (`((rotl32(t, r) ^ k1) * m) ^ k2` or `rotl32(((t * m) ^ k1) + k2, r)`), mixed with shuffled decoy dispatcher cases that route into randomized synthetic fake basic blocks looping back to the dispatcher, and terminated by a `ud2` sentinel.

### Basic Block Shuffling (`src/Target/Common/ControlFlow/BlockShuffle.cpp`)

Reorders independent basic-block chains in physical memory on every run after branch widening, and inserts unreachable valid x86/x64 instruction barriers after unconditional `JMP`/`RET`/`UD2` chain terminators to break linear-sweep and function-boundary heuristics.

### Loop Obfuscation (`src/Target/X86/ControlFlow/InjectLoop.cpp`)

Runs a dedicated tiered loop pass when `budget_light` is inactive:

- Preheader hoisting (`obfuscate_loop_preheaders`): places opaque predicates and anti-tamper/integrity guards outside the loop at O(1) cost per loop invocation.
- Fake induction variables (`insert_fake_induction`): introduces harmless loop-carried dummy state on non-nested loops.
- Flag-safe loop-body noise (`obfuscate_loop_instr`): emits `MOV`/`LEA`/`BSWAP` transforms on dead registers without touching `RFLAGS` (avoiding `pushfq`/`popfq` stalls in hot loops), with heavier mixing enabled under `--profile max`.

### Branch Widening (`src/Core/Ent8Engine.cpp`)

Expands short `rel8` jumps to near `rel32` encodings so shuffled blocks can be placed arbitrarily far apart within the relocated code section (`.ent8<0..9>`).

## Opaque Predicates

### Runtime Number-Theoretic Predicates (`src/Target/X86/ControlFlow/InjectOpaque.cpp`)

Seeded from live runtime `RSP` rather than foldable constants so static constant propagation in decompilers cannot eliminate the branch. Each variant emits a real conditional branch over a `ud2` trap with exact internal target resolution:

- Consecutive product parity: `(x * (x + 1)) & 1 == 0`.
- Odd square modulo 8: `(((x | 1)^2 - 1) & 7) == 0`.
- Quadratic non-residue modulo 8: `((7*x^2 - 1) - y^2) & 7 != 0`.
- Quadratic residue modulo 4: `(x^2 & 2) == 0`.
- Sum of two squares modulo 4: `((x^2 + y^2) & 3) != 3`.
- 64-bit bitwise-arithmetic identity: `((x | y) - (x ^ y) - (x & y)) == 0`.

Additional flag-preserving and register-preserving variants include guarded `idiv`, canceling XOR/ADD chains, mirrored `ror`/`rol` bijections, and 32-bit odd modular-inverse round-trip checks (`x * m * m_inv == x mod 2^32`).

## Algebraic and Data Obfuscation

### Mixed Boolean-Arithmetic Rewrites (`src/Target/X86/Mutation/MBAObfuscate.cpp`)

Replaces 32-bit and 64-bit register ALU instructions with randomized, algebraically exact MBA identities using stack-saved scratch registers and conservative `RFLAGS` liveness checks:

- `ADD`: `(x ^ y) + 2*(x & y)`, `(x | y) + (x & y)`, or affine-masked `((x ^ y) + 2*(x & y) + K) - K`.
- `SUB`: `(x ^ y) - 2*(~x & y)` or `(x & ~y) - (~x & y)`.
- `XOR`: `(x | y) - (x & y)` or `(x + y) - 2*(x & y)`.
- `AND`: `(x + y) - (x | y)` or `~(~x | ~y)`.
- `OR`: `(x + y) - (x & y)` or `~(~x & ~y)`.

### Invertible Constant Encoding (`src/Target/X86/Mutation/MutateMov.cpp`)

Encodes immediate operands of `mov reg, imm` using randomized invertible bijections wrapped in `pushfq`/`popfq` when flags are live:

- Affine XOR-add: `enc = (orig + c) ^ m`, decoded via `xor m; sub c`.
- Modular-inverse multiplicative bijection mod 2^32: `enc = orig * a + b` (odd `a`), decoded via `sub b; imul a_inv`.
- Rotate-XOR-add: `enc = rotr32(orig ^ m, s) + c`, decoded via `sub c; rol s; xor m`.

### LEA, Logic, Arithmetic, and Stack Mutations

- `src/Target/X86/Mutation/MutateLea.cpp`: rewrites 32-bit RIP-relative LEA targets across 4 randomized flag-free multi-step recovery chains.
- `src/Target/X86/Mutation/MutateLogic.cpp`: splits `xor`/`and`/`or` immediate operands into chained operations under conservative flag liveness checks.
- `src/Target/X86/Mutation/MutateSub.cpp` and `src/Target/X86/Mutation/MutateAdd.cpp`: rewrites `sub`, `add`, `neg`, `not`, `inc`, and `dec` while preserving `RFLAGS` semantics.
- `src/Target/X86/Mutation/MutateStack.cpp`: expands `push reg` and `pop reg` using Windows-ABI-safe multi-variant `lea`/`mov` sequences without clobbering `RFLAGS`.
- `src/Target/X86/Mutation/RegRandomize.cpp`: randomizes temporary register choices across mutation gadgets.

## Static Surface Hiding

### String Encryption at Rest (`src/Core/Ent8StubPrep.cpp`, `src/Core/Ent8LazyStr.cpp`, `src/Target/X86/X86Backend.cpp`)

On x64 user-mode images, ent8 discovers strings in `.rdata` from `LEA [rip + disp32]` references and sorted `DIR64` relocation pointer targets across `.rdata` and `.data` (both NUL-terminated ASCII and UTF-16LE wide strings, skipping loader/import/LoadConfig directories). On x86 user-mode images, ent8 discovers ASCII and UTF-16LE strings from `HIGHLOW` relocation pointer targets sorted longest-first so interior pointers (such as inlined `memcpy` tails) never shadow the start of a longer string.

Every encrypted string gets independent non-zero per-string keys `(skey0, skey1)` and cycles across **5 cipher modes** (`idx % 5`), parameterized by per-build random `str_rot`, `str_mul`, and odd `aff_mul` (with modular inverse `aff_inv` mod 256):

- **Mode 0 — Dual-key ARX + odd-multiply stream cipher**: `st = rotl32((k0 + j * 0x9E3779B1) ^ k1, str_rot) * str_mul; st ^= st >> 16; st ^= st >> 8; c[j] = p[j] ^ uint8(st)`.
- **Mode 1 — 3-round XTEA Feistel block-keystream cipher**: initializes `(v0, v1) = (k0 ^ j * 0x85EBCA6B, k1 + j * 0xC2B2AE35)` with `sum = 0x9E3779B9`, runs 3 XTEA Feistel rounds, folds `v0 ^ v1 ^ (v0 >> 16)`, and XORs the low byte.
- **Mode 2 — Non-XOR modular-inverse multiplicative affine byte cipher**: computes `k_add` and `k_xor` from mixed `(k0, k1, j)` and encrypts `c[j] = ((p[j] ^ k_xor) + k_add) * aff_mul (mod 256)`; decrypted via `aff_inv`, subtract `k_add`, XOR `k_xor`.
- **Mode 3 — Stateful ciphertext-feedback ARX ratchet cipher**: evolves `state` using the previous ciphertext byte `c[j]` (`mix = rotl32(state + 0x85EBCA6B + j, 7) * 0xC2B2AE35`, `c[j] = ((p[j] + ks) ^ (state >> 8))`, `state = rotl32(state ^ c[j], 5) + k1`).
- **Mode 4 — 4-round ARX Feistel sponge with ciphertext feedback and affine layer**: derives per-byte keystream byte `ks` through a 4-round Feistel network on `(s0, s1)`, computes `c[j] = (p[j] ^ ks) * aff_mul (mod 256)`, and ratchets `(s0, s1)` with `c[j]`.

The string descriptor table stored in the key-store section is encrypted with a per-build rolling key (`tbl_mode` selected across 3 variants, key XORed with `real_win_mix`). At runtime, eager strings are decrypted in-place before restoring `.rdata` to `PAGE_READONLY`, and both the string descriptor table and hidden-IAT hash table are zeroed post-init so runtime dumps cannot recover per-string keys, RVAs, or API hashes.

On x64, `Ent8LazyStr.cpp` additionally supports on-demand lazy `.rdata` decryption into a writable runtime pool and narrow ephemeral call-scoped wiping for references passed directly to a small allowlist of safe APIs (`is_ephemeral_safe_api`). In typical binaries most lazy strings stay pooled rather than ephemeral unless they match that allowlist.

### Import Obfuscation and PEB API Resolution (`src/Core/Ent8StubPrep.cpp`, `src/Core/Ent8Stub.cpp`, `src/Target/X86/X86Backend.cpp`)

Hides sensitive `KERNEL32.dll`, `NTDLL.dll`, and `WS2_32.dll` imports in `.idata` by zeroing their `IMAGE_IMPORT_BY_NAME` strings on disk, redirecting `OriginalFirstThunk` entries to a benign import, and storing `(iat_rva, api_hash)` pairs encrypted under the per-build rolling key. At load time, the stub calls a position-independent `PEB -> Ldr -> InMemoryOrderModuleList -> export directory` keyed hash resolver placed at randomized offset `kResolverOff` (`[11520..11904]` on x64). On Linux host builds, x64 IAT hiding is conservatively skipped because live `GetModuleHandleA` export verification is Windows-only; x86 import hiding remains active.

## Virtualization

### Entry-Point OEP VM (`include/ent8/Core/OEPVM.hpp`, `OEPVMEmitX64.hpp`, `OEPVMEmitX86.hpp`)

Protects the Original Entry Point (OEP) using a dedicated **29-opcode** virtual machine on both x64 and x86. The OEP value is never stored in plaintext or as a simple XOR pair: key shares are scattered across randomized slots in the key-store section, bytecode/S-boxes/inverse-S-boxes/256-entry handler table offsets are encrypted and split, and the interpreter tracks an `rdtsc` baseline and checks `win_mix`, `tail_fnv`, and `vm_fnv`. On user-mode x64 builds, the OEP VM engine itself is also encrypted on disk, decrypted into a temporary `PAGE_READWRITE` allocation, switched to `PAGE_EXECUTE_READ`, executed, zeroed, and released at runtime (kernel-mode drivers execute it in place).

### Function Bytecode VM (`src/Target/X86/VMEngine/`, `src/Target/X86/X86VM.cpp`)

Translates native x64/x86 instruction sequences across **143 `VmOp` opcodes** (excluding `VM_OP_COUNT`), including 8/16/32/64-bit loads/stores, sign-extended and SIB-indexed loads, immediate memory stores, variable-CL shifts/rotates, `CMOVcc`, `SETcc`, `BT`/`BTS`/`BTR`/`BTC`, `BSF`/`BSR`, fused multi-instruction super-operators, runtime-seeded `VM_OPAQUE_GUARD`, and 2-level nested execution (`VM_NESTED_EXEC`) with independent inner opcode maps, register permutations, ciphers, dispatch trees, and blinding keys. Features include per-site 256-slot opcode randomization, `reg_perm[16]` permutation, affine-rotate immediate/displacement blinding, 4 dispatch modes (shuffled linear, XOR-masked linear, XOR-masked balanced BST, affine-hashed balanced BST), 4 bijective stream ciphers with mid-stream `VM_KEY_RATCHET` mutation, inline anti-disassembly spans, polymorphic MBA handlers, and `vflags` preservation. On user-mode images, `key0` is bound to `Ent8SealHeader` state and `PEB.BeingDebugged`. Targeted functions (`main`, `wmain`, `WinMain`, `wWinMain`, `DllMain`, `ent8_vm_*`) are virtualized without random gating.

## Anti-Tamper, Integrity Sealing, and Anti-Debug

- **Encrypted seal header and extended seal table (`Ent8SealHeader`, `ExtSealTable`)**: Stores `session_salt`, stub bounds/keyed hashes, `sealed_hdr_hash`, up to 4 base windows, and up to `12` extended windows (`ENT8_EXT_SEAL_MAX_WINS`). Window metadata fields (`rva`, `len`, `flags`) in both tables are XOR-masked under `kSealDomWinMeta` and authenticated by `win_meta_digest`/`ext_meta_digest`.
- **Post-decrypt live `.rdata` self-sealing (`flags = 7`)**: Unused `ExtSealTable` slots are filled with the largest reloc-free `.rdata` spans (`>= 64 B`, capped at `4096 B` each). `init_go` computes and writes live post-decrypt `masked_fnv` values before restoring `.rdata` to `PAGE_READONLY` and arming `init_flag = 1`. Variant C deterministically checks both `flags == 6` (`.pdata`/`.xdata`/stub) and `flags == 7` (live `.rdata`).
- **Full manifests and relocation sealing**: Builds reloc-free manifests covering `.text` trampolines and relocated code (`full_spans`) and immutable `.rdata` (`rd_spans`), plus ASLR-normalized `DIR64` relocation slot verification in `init_go` (skipping loader/ent8-mutated slots such as IAT, Delay-Import, TLS, Bound-Import, and LoadConfig pointers).
- **Decoy slack filling**: Fills unused key-store slack, key-store trailing slack, resolver tail, stub dead gap, and unused `.pdata` tail in the stub section with PRNG decoy bytes prior to hashing so table boundaries and zero-padded gaps are hidden.
- **Unarmed cookie, atomic init guard, and TLS gate**: `tamper_cookie` starts poisoned on disk with `init_flag = 0` and `strike = 0`. Only after anti-debug, header, window-metadata, and window-hash checks succeed does the atomic `0 -> 2 -> 1` guard decrypt tables, arm `tamper_cookie`, and set `init_flag = 1`. For active TLS binaries (such as Rust EXEs/DLLs), `AddressOfCallBacks[0]` is routed through a stub thunk sharing the same verification path.
- **Code packing, `.text` encryption, and post-init anti-dump (x64 user-mode)**: Relocated code (`sec_code`) is LZ4-compressed and ARX-encrypted on disk, and eligible `.text` sections (reloc- and data-directory-free) are ARX-encrypted in place on disk. At startup, the stub verifies `PackMeta` (on a dedicated `4 KB` stub page `[12288..16384)`), `sec_code` ciphertext, and encrypted `.text` before unpacking/decrypting via `PAGE_READWRITE -> PAGE_EXECUTE_READ` (zero RWX). Post-init, the stub wipes the full `4 KB` `PackMeta` page and restores `PAGE_READONLY` (EXEs and DLLs), and on EXE real OEP entry hides the main thread (`NtSetInformationThread(ThreadHideFromDebugger=0x11)`), zeroes `PEB->Ldr` `EntryPoint` and inflates `SizeOfImage` by `32–112 MB`, and selectively scrubs non-essential PE header fields (DOS stub, `TimeDateStamp`, `PointerToSymbolTable`, `NumberOfSymbols`, `SizeOfCode`, `SizeOfInitializedData`, `SizeOfUninitializedData`, `AddressOfEntryPoint`, `BaseOfCode`, `CheckSum`, `LoaderFlags`, `IMPORT`/`BASERELOC`/`DEBUG`/`IAT` directories, and section `Name[8]`) while keeping `MZ`, `e_lfanew`, `EXCEPTION`, `RESOURCE`, `TLS`, `LOAD_CONFIG`, and `DELAY_IMPORT` intact for SEH/FH4/Rust panics. Runtime header traps and re-entrant TLS callbacks validate against `PE_NDATA_POST_HDR_HASH_OFF` once `antidump_flag == 1`.
- **Entry layout randomization and anti-debug**: `stub_entry_off_` is randomized into `[64..688]`, `kResolverOff` into `[11520..11904]`, entry caller register saves are Fisher-Yates shuffled (mirrored at `tls_slow`, reversed on exit), and `PEB.BeingDebugged`/`NtGlobalFlag` check order and scratch register are randomized. Entry anti-debug calls resolve `NtQueryInformationProcess` (classes `7`, `0x1E`, `0x1F`) and `NtGetContextThread(-2)` (`Dr0..Dr3`) by keyed hash alongside `pushfq` TF and `rdtsc` checks. Note that entry anti-debug checks remain concentrated near entry, and a hypervisor/debugger that actively spoofs `pushfq` can mask TF bits.
- **Inline guards (`src/Target/X86/AntiAnalysis/JunkFragments.cpp`)**: `emit_seal_cookie_check` runs across `inject_code_integrity_check` (50% Variant C, 25% Variant A, 25% Variant B), `insert_stack_canary`, `insert_control_flow_guard`, `insert_anti_patch_trap`, and `insert_data_corruption_trap`. Protected user-mode functions receive at least one non-loop inline guard (`need_fn_guard`) unless `--profile light` is selected. Violations zero `tamper_cookie`, increment `strike`, and terminate cleanly via `__fastfail` (`int 0x29`), `ud2`, or null dereference.

## Anti-Disassembly and Metadata Hardening

- `src/Target/X86/AntiAnalysis/AntiDisasm.cpp`: emits flag- and stack-neutral recursive-descent desyncs (`jcc`/`jncc` over rogue prefixes), nested desync pyramids, mid-instruction overlapping jumps, fake stack-frame traps, fake call/IAT desyncs, and segment-prefixed NOPs.
- `src/Target/X86/AntiAnalysis/AntiAnalysis.cpp`: injects register-confusion chains, polymorphic filler, and fake call-graph stubs.
- `src/Target/X86/Mutation/InstrInterleave.cpp` and `InjectDead.cpp`: interleaves bijective round-trips before `mov` instructions and injects dead-register code and `SFENCE`/`LFENCE`/`MFENCE` fences.
- **Indirect trampolines (`src/Core/Ent8Trampolines.cpp`)**: uses encrypted slot tables (`FF 25` indirect jumps alongside short `E9` stubs for tiny functions) to obscure direct `.text ->` relocated-body mappings and fixes `GuardCFFunctionTable` entries using host-buffer-relative addresses so `/guard:cf` (`CFG`) and `/CETCOMPAT` (`CET`) remain intact when compatible.
- **PE metadata hygiene (`src/Core/Ent8Stub.cpp`)**: randomizes `TimeDateStamp`, zeroes the Rich header and debug directory (preserving only type-20 CET metadata), assigns randomized `.ent8<0..9>` section names, strips input Authenticode signatures (warning emitted), and emits 24 cross-calling decoy functions with valid `.pdata` entries in the relocated code section on x64.

## System and Kernel Binary Protection

ent8 scales to large PDB-less Windows system binaries (`cmd.exe`) and `IMAGE_SUBSYSTEM_NATIVE` kernel images (`ntoskrnl.exe`, `.sys` drivers) using `.pdata` exception directory fallback discovery and zero-backlog multi-core streaming compaction. Native subsystem builds automatically bypass user-mode PEB anti-debug probes, PEB export-table resolvers, and user-mode `.idata`/`.rdata` rewriting while preserving `.pdata` unwind directories and `SecurityCookie` slots.
