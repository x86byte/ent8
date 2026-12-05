# Obfuscation Features

ent8 applies 40+ transforms across 7 categories. Each transform fires probabilistically per instruction, controlled by `OBF_GATE(n)` (fires with 1/n probability) and the per-function obfuscation profile (intensity, feature flags).

---

## 1. Control Flow

### Control Flow Flattening (CFF)

Splits each function into basic blocks (CFG-aware), shuffles their physical order using a `random_device`-seeded `mt19937`, and rewires execution through a dispatcher using unique random 32-bit opaque state tokens masked by a per-function XOR key (`enc_xor32` at dispatcher entry) so sequential `0, 1, 2...` constants never appear in the binary.

- **File:** `Instrumentation/ctrl_flatten.cpp`
- **Counter:** CFF applied

### Basic Block Shuffling

Randomly reorders independent basic-block chains in the physical layout of each function. The semantic order is preserved through the CFF dispatcher and branch widening, but the byte-level layout differs on every run — producing output polymorphism.

- **File:** `Instrumentation/block_shuffle.cpp`
- **Skips:** functions with jump tables or 5000+ instructions

---

## 2. Opaque Predicates

Opaque predicates are branch conditions that always evaluate to a known value, but appear complex to static analysis. ent8 uses 7+ variants:

### Base Opaque Predicate

Inserts at merge points (control-flow joins). Uses the identity `magic1 + magic2 - magic2 == magic1` on a dead register — always true, but requires solving the register value to disprove.

- **File:** `Instrumentation/inject_opaque.cpp`

### Polynomial & Number-Theoretic Opaque Predicates

Uses runtime input-dependent invariants seeded from live `RSP` (preventing static constant folding by decompilers) with real conditional branches over `ud2` trap bytes:
- `(x * (x + 1)) & 1 == 0` (consecutive product parity)
- `(((x | 1)^2 - 1) & 7) == 0` (odd square mod 8)
- `((7*x^2 - 1) - y^2) & 7 != 0` (Collberg-Thomborson quadratic non-residue mod 8)

### XOR Chain Opaque

`(k1 ^ k2 ^ k3) ^ k1 ^ k2 ^ k3 == 0` — verified with `test/cmp`. The XOR operations cancel out to zero.

### Division Opaque

Loads `k1` and `k1^2`, guards with `jz`, performs `idiv k1^2/k1` then doubles the quotient. A provably safe division that resists symbolic simplification.

### Rotate Opaque

Mirrored `ror/rol` sequences on two magic constants produce always-equal values compared with `cmp`.

### Advanced Opaque

Randomly selects among the polynomial, XOR chain, and rotate variants above.

- **Counter:** Opaque predicates, Advanced opaque, Division opaque

---

## 3. Data Obfuscation

### MOV Immediate Encoding

Rewrites `mov reg, imm` using 3 randomized invertible algebraic bijections wrapped in `pushfq/popfq`:
- Affine XOR-Add (`enc = (orig + c) ^ m`, decoded via `xor m; sub c`)
- Modular-inverse multiplicative bijection mod 2^32 (`enc = orig * a + b` for random odd `a`, decoded via `sub b; imul a_inv`)
- Rotate-XOR-Add bijection (`enc = rotr32(orig ^ m, s) + c`, decoded via `sub c; rol s; xor m`)

- **File:** `Instrumentation/mutate_mov.cpp`
- **Counter:** XOR manglings

### LEA Mangling

For 32-bit RIP-relative LEAs: shifts the relocation target by a random large constant and emits a compensating `lea reg,[reg - rand]`. Obfuscates address calculations.

- **File:** `Instrumentation/mutate_lea.cpp`

### Logic Instruction Splitting

- **XOR:** `xor reg,imm` replaced with two chained XORs: `xor K` then `xor (K^imm)`
- **AND:** `and reg,imm` split into `and (imm | extra)` + `and imm`
- **OR:** `or reg,imm` split into `or A` + `or B` where `A|B == imm`

Each variant skips flag-sensitive contexts (when a conditional jump follows).

- **File:** `Instrumentation/mutate_logic.cpp`

### MBA (Mixed Boolean-Arithmetic) Rewrites

Replaces standard ALU operations with algebraically equivalent but structurally complex expressions:

| Original | MBA Equivalent |
|----------|---------------|
| `a + b` | `2(a & b) + (a ^ b)` |
| `a - b` | `(a ^ b) - 2((~a) & b)` |
| `a ^ b` | `(a \| b) - (a & b)` |
| `a & b` | `(a + b) - (a \| b)` |
| `a \| b` | `(a ^ b) + (a & b)` |

Uses a scratch register, preserves flags via `pushfq/popfq`.

- **File:** `Instrumentation/mba_obfuscate.cpp`
- **Counter:** MBA operations (safe algebraic wrappers)

### Stack Operation Expansion

- `push reg` expanded to `sub rsp,8; mov [rsp],reg`
- `pop reg` expanded to `mov reg,[rsp]; add rsp,8`

- **File:** `Instrumentation/mutate_stack.cpp`

---

## 4. Anti-Disassembly

### FF Mangling (Jump-Over-After-0xFF)

After any non-branch instruction whose opcode starts with `0xFF`, injects a `EB xx` (short JMP) skip blob followed by trap bytes: `CC` (int3), `F1` (ice breakpoint), `UD2`, fake RETs, infinite loops (`EB FE`), fake CALLs, and chained jumps. Linear-sweep disassemblers fall into the trap bytes and lose sync.

- **File:** `Instrumentation/anti_disasm.cpp`
- **Counter:** FF manglings

### Splice Junk (Anti-Disasm)

Injects random NOP forms or jump-trap blobs at random points:

- Multi-byte NOPs (`0F 1F xx`)
- Segment-prefixed NOPs (`2E/3E/36`)
- REX self-movs (`48 89 xx`)
- Stacked REX-NOPs (`48 90`)
- Jump-trap blobs (same as FF mangling)

- **File:** `Instrumentation/anti_disasm.cpp`
- **Counter:** Junk splices (NEW)

### Control-Flow Noise Padding

Injects a jump-over-junk sequence plus (1-in-3 chance) a random NOP form as control-flow noise. Creates dead code regions between real instructions.

- **File:** `Instrumentation/anti_disasm.cpp`
- **Counter:** Anti-disasm insertions

### Register Confusion

JIT-generates a register-to-register confusion chain (`mov/xor/not` between two volatile registers wrapped in `pushfq/push/pop`) that mimics real state manipulation, confusing dataflow-based disassembly heuristics.

- **File:** `Instrumentation/anti_analysis.cpp`

### Branch Widening

All `rel8` branches (short jumps) are unconditionally expanded to `rel32` (near jumps via `0F 8x` two-byte opcodes). This allows block shuffling to work (blocks can be placed farther apart) and lengthens/pollutes branch encodings.

- **File:** `Core/ent8_engine.cpp` (`widen_short_branches`)

---

## 5. Anti-Analysis

### Fake Call Graph

Appends a self-contained `call label / pop-push-ret` stub using function-dead registers, with CALL displacements patched to fake targets (`0x41414141`..`0x7FFF0000`). Poisons call-graph recovery tools by creating phantom call edges.

- **File:** `Instrumentation/anti_analysis.cpp`
- **Counter:** Fake call graph inj

### Code Integrity Check

Magic-XOR verification chain (`xor magic` / `xor magic^0x12345678`) on dead+live registers mimicking runtime code-integrity / tamper-detection checks.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Code integrity checks

### Timing Check

Same magic-chain pattern styled as timing / anti-debug verification. Appears as a timestamp comparison to analysis tools.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Timing checks

### Stack Canary

Fake canary ritual: `mov canary(rand ^ 0xDEADBEEF) / xor / add` on a dead register. Resembles stack-cookie setup/check patterns.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Stack canaries

### Control Flow Guard (Fake)

Two dead registers derive from a live value via `add k1` / `sub k2` then `xor` — mimics Microsoft CFG check sequences. Makes automated CFG analysis unreliable.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Control flow guards

### Anti-Patch Trap

Loads a forced-high-bit random value and does `test reg,reg` — a flag-setting probe resembling patch-detection logic.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Anti-patch traps

### Data Corruption Trap

`mov rand64 / not / inc` corruption-style arithmetic on a dead register, resembling tamper-response payload priming.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Data corruption traps

### Branch Predictor Poison

Add/sub/XOR cross-poisoning between dead registers seeded from a live value — microarchitectural (BTB/predictor) noise.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Branch poison

### Memory Fence Insertion

Inserts 2-3 random serializing instructions from `{SFENCE, LFENCE, MFENCE}` — disrupts emulation and tracing tools, bloats dynamic analysis.

- **File:** `Core/ent8_engine.cpp`
- **Counter:** Memory fences

### Entry Point Encryption

The original EP is encrypted as `_rotl(ep, TimeDateStamp) ^ SizeOfStackCommit`, stored in `.ndata`. The new EP is a 38-byte hand-encoded stub that decrypts and jumps to the original entry point at runtime.

- **File:** `Core/ent8_engine.cpp` (`inject_entry_trampoline`)

### PE Hardening Strip

Clears `HIGH_ENTROPY_VA`, `DYNAMIC_BASE` (ASLR), `FORCE_INTEGRITY`, and `NX_COMPAT` DllCharacteristics bits. Also zeroes `.reloc` directory and `LoadConfig` CFG guard tables — strips binary hardening metadata that analysts rely on.

---

## 6. Junk Code

### Polymorphic Instruction

JIT-generates 1-2 random garbage sequences per hit on random volatile registers: `pushfq/push/mov magic/xor/not/add/sub/pop/popfq` — register-and-flag preserving random filler that looks different on every run.

- **File:** `Instrumentation/anti_analysis.cpp`
- **Counter:** Polymorphic instr

### Garbage Junk

JIT'd dead arithmetic (`mov val; add 1; not; sub 1`) in safe volatile registers, flag/register preserved via pushfq/push-pop.

- **File:** `Instrumentation/anti_analysis.cpp`
- **Counter:** Junk splices

### Dead Code Injection

Injects dead-code on registers that are dead-at-entry: `mov rd,live; add k1; ror rot; xor k2; add live` plus optional second-dead-register `xor` chain — pure no-effect filler tied to real dataflow analysis.

- **File:** `Instrumentation/inject_dead.cpp`
- **Counter:** Dead injections

### Loop Obfuscation Junk

Loop-body-only junk: fake induction math seeded from the loop's live register. Either stride variant (`mov/add stride/ror mix`) or XOR variant (`mov/xor k1/add/add`). Depth-aware — generates more complex junk for deeper loops.

- **File:** `Instrumentation/inject_loop.cpp`
- **Counter:** Loop obfuscations

### Fake Induction Variable

Second loop pass: `xor rd,rd; mov rs,rd; inc rs; xor k1 twice; cmp rs,fake_bound` — mimics induction-variable loop bookkeeping against a phantom bound.

- **File:** `Core/ent8_engine.cpp`
- **Counter:** Fake dependency inj

### Fake Data Dependency

Fabricates data dependency on a live value: `mov rd,rs; add k1; xor k2; sub k1; or k2` — chains def-use edges that don't matter, inflating dependency graphs for analysis tools.

- **File:** `Core/ent8_engine.cpp`
- **Counter:** Fake dependency inj

### Register Pressure Manipulation

Copies a live value into two dead registers with opposing `add k` / `sub k` then XOR — artificially inflates live-range / register pressure for allocator-confusing analysis.

- **File:** `Core/ent8_engine.cpp`
- **Counter:** Register pressure

### Dead Code Anti-Analysis

Dual-register decoy pipelines (`add/ror/xor` and `add/rol/xor` from same seed) — dead code specifically shaped like real transformed state to bait taint analysis.

- **File:** `Instrumentation/junk_fragments.cpp`
- **Counter:** Dead-code anti-analysis

### Instruction Interleaving

Before MOV reg/reg-imm instructions, interleaves harmless padding: `push/pop`, `mov dst,dst`, `add 0`, `sub 0`.

- **File:** `Instrumentation/instr_interleave.cpp`
- **Counter:** Interleave (NEW)

---

## 7. Analysis Infrastructure

These are not transforms but internal analysis passes that enable smarter obfuscation targeting:

| Module | Purpose |
|--------|---------|
| CFG Builder | Recursive-descent control-flow graph reconstruction with def/use tracking |
| SSA Construction | Full SSA with dominator tree, dominance frontiers, phi placement |
| Loop Analysis | Natural-loop discovery, induction-variable recognition |
| Crypto Detection | Identifies crypto constants (AES, SHA, MD5, CRC, ChaCha) — crypto functions get higher intensity |
| Call Graph | Whole-program call graph with SCC detection and topological ordering |
| Call-Site Analysis | Tracks ABI argument liveness (RCX/RDX/R8/R9) to avoid corrupting call conventions |
| Memory Map | Global RIP-relative access profiling for collision-free data placement |
| Semantic Bridge | Bridges raw bytes to per-instruction metadata (dead registers, merge points, loop depth) |
