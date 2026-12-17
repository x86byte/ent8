# Protection Features

ent8 applies layered binary-to-binary transforms across control flow, algebraic data representation, opaque predicates, anti-disassembly, and PE layout. Transforms are gated per instruction by `OBF_GATE(n)` and per-function semantic profiles.

## Control Flow

### Control Flow Flattening (`Instrumentation/ctrl_flatten.cpp`)

Splits each function into CFG-aware basic blocks, shuffles their order with a `random_device`-seeded `mt19937`, and routes transitions through a central dispatcher protected by an overlapping anti-disassembly desync header. Each block receives a unique random 32-bit state token encoded with a per-function 4-stage bijective ARX and odd-multiply cipher (`encode(t) = ((rotl32(t, r) ^ k1) * m) ^ k2`, decoded at the dispatcher via `xor k2; imul m_inv; xor k1; ror r`), mixed with shuffled decoy dispatcher cases that route into synthetic fake basic blocks looping back to the dispatcher, and terminated by a `ud2` sentinel.

### Basic Block Shuffling (`Instrumentation/block_shuffle.cpp`)

Reorders independent basic-block chains in physical memory on every run using a `random_device`-seeded `mt19937` after branch widening, and inserts unreachable overlapping-opcode dead barriers after unconditional `JMP`/`RET`/`UD2` chain terminators to break linear-sweep and function-boundary heuristics.

### Branch Widening (`Core/ent8_engine.cpp`)

Expands short `rel8` jumps to near `rel32` encodings so shuffled blocks can be placed arbitrarily far apart within `.textx`.

## Opaque Predicates

### Runtime Number-Theoretic Predicates (`Instrumentation/inject_opaque.cpp`)

Seeded from live runtime `RSP` rather than foldable constants so static constant propagation in decompilers cannot eliminate the branch. Each variant emits a real conditional branch over a `ud2` trap with exact internal target resolution:

- Consecutive product parity: `(x * (x + 1)) & 1 == 0`.
- Odd square modulo 8: `(((x | 1)^2 - 1) & 7) == 0`.
- Collberg-Thomborson quadratic non-residue modulo 8: `((7*x^2 - 1) - y^2) & 7 != 0`.
- Quadratic residue modulo 4: `(x^2 & 2) == 0`.
- Sum of two squares modulo 4: `((x^2 + y^2) & 3) != 3`.
- 64-bit bitwise-arithmetic identity: `((x | y) - (x ^ y) - (x & y)) == 0`.

### Division, XOR-Chain, Rotate, and Modular-Inverse Predicates (`Instrumentation/inject_opaque.cpp`)

Additional flag-preserving and register-preserving predicate sequences seeded from runtime `RSP`, including guarded `idiv`, canceling XOR/ADD chains, mirrored `ror`/`rol` bijections, and 32-bit odd modular-inverse round-trip checks (`x * m * m_inv == x mod 2^32`), each branching over a `ud2` trap.

## Algebraic and Data Obfuscation

### Mixed Boolean-Arithmetic Rewrites (`Instrumentation/mba_obfuscate.cpp`)

Replaces 32-bit and 64-bit register ALU instructions with randomized, algebraically exact MBA identities using stack-saved 64-bit scratch registers and a conservative `RFLAGS` liveness check (mutating only when a subsequent straight-line instruction overwrites flags before any branch or flag read):

- `ADD`: `(x ^ y) + 2*(x & y)`, `(x | y) + (x & y)`, or affine-masked `((x ^ y) + 2*(x & y) + K) - K`.
- `SUB`: `(x ^ y) - 2*(~x & y)` or `(x & ~y) - (~x & y)`.
- `XOR`: `(x | y) - (x & y)` or `(x + y) - 2*(x & y)`.
- `AND`: `(x + y) - (x | y)` or `~(~x | ~y)`.
- `OR`: `(x + y) - (x & y)` or `~(~x & ~y)`.

### Invertible Constant Encoding (`Instrumentation/mutate_mov.cpp`)

Encodes immediate operands of `mov reg, imm` using randomized invertible bijections wrapped in `pushfq`/`popfq`:

- Affine XOR-add: `enc = (orig + c) ^ m`, decoded via `xor m; sub c`.
- Modular-inverse multiplicative bijection mod 2^32: `enc = orig * a + b` (odd `a`), decoded via `sub b; imul a_inv`.
- Rotate-XOR-add: `enc = rotr32(orig ^ m, s) + c`, decoded via `sub c; rol s; xor m`.

### LEA, Logic, Arithmetic, and Stack Mutations

- `Instrumentation/mutate_lea.cpp`: shifts 32-bit RIP-relative LEA targets by a bounded random offset (`[0x10000, 0x0FFFFFFF]`) and emits a compensating `lea reg, [reg - offset]`.
- `Instrumentation/mutate_logic.cpp`: splits `xor`/`and`/`or` immediate operands into chained operations under conservative flag liveness checks.
- `Instrumentation/mutate_sub.cpp` and `Instrumentation/mutate_add.cpp`: rewrites `sub`, `add`, `neg`, `not`, `inc`, and `dec` while preserving `RFLAGS` semantics (`pushfq`/`popfq` around `not` rewrites).

## Static Surface Hiding and Virtualization

### String Encryption at Rest (`Core/ent8_engine.cpp`)

Scans `.rdata` for `LEA [rip + disp32]`-referenced ASCII strings, encrypts them in-place on disk with per-string keys using a 32-bit ARX and odd-multiply stream cipher (`rol32(key ^ (i * 0x9E3779B1), 7) * 0x85EBCA6B`), and stores the string metadata table in `.ndata` encrypted with a per-build rolling key (`rol32(tbl_key ^ (idx * 0x9E3779B1), 11) * 0xC2B2AE35`). The layered entry stub decodes the metadata and decrypts `.rdata` strings in-place at load time before transferring control to the original entry point.

### Import Obfuscation and PEB API Resolution (`Core/ent8_engine.cpp`)

Hides sensitive `KERNEL32.dll` imports in `.idata` by zeroing their `IMAGE_IMPORT_BY_NAME` strings on disk, redirecting their `OriginalFirstThunk` entries to a harmless `KERNEL32.dll` import, and storing the `(iat_rva, fnv_hash)` table in `.ndata` encrypted with the per-build ARX and odd-multiply rolling key. At load time, the entry stub invokes a position-independent `PEB -> Ldr -> InMemoryOrderModuleList -> kernel32.dll -> IMAGE_EXPORT_DIRECTORY` FNV-1a walker to populate the hidden IAT slots dynamically.

### Code Virtualization (`Instrumentation/vm_virtualize.cpp`, `Core/ent8_engine.cpp`)

Translates native x64 instruction sequences into randomized per-site 256-slot bytecode encrypted with an 8-bit ARX and odd-multiply stream cipher, executed by a register-based VM with MBA-obfuscated handlers and accurate `vflags` preservation. Targeted critical functions (`main`, `wmain`, `WinMain`, `wWinMain`, `DllMain`, and `ent8_vm_*`-prefixed functions) are virtualized across all eligible sequences without random gating.
- `Instrumentation/mutate_stack.cpp`: expands `push reg` to `lea rsp, [rsp - 8]; mov [rsp], reg` and `pop reg` to `mov reg, [rsp]; lea rsp, [rsp + 8]` without clobbering `RFLAGS`.

## Anti-Disassembly and Anti-Analysis

- `Instrumentation/anti_disasm.cpp`: emits atomic, flag-neutral and stack-neutral recursive-descent anti-disassembly gadgets, including complementary conditional-branch overlapping-instruction desyncs (`jcc`/`jncc` over rogue `0xE8`, `0xE9`, `0x68`, `0x48 0xB8`, `0x0F 0x84`, `0xFF 0x25`, `0x81 0xEC`, and `0xC2 0x10` prefixes), dual-stage nested desync pyramids, mid-instruction overlapping jumps, fake stack-frame corruption traps to break decompiler stack-pointer analysis, fake call/IAT desyncs, and multi-byte segment-prefixed NOPs.
- `Instrumentation/anti_analysis.cpp`: injects register-confusion chains, polymorphic filler, and fake call-graph stubs using dead registers.
- `Instrumentation/instr_interleave.cpp`: interleaves flag-preserving register operations before `mov` instructions (wrapped in `pushfq`/`popfq`, excluding `RSP`).
- `Instrumentation/junk_fragments.cpp` and `Instrumentation/inject_dead.cpp`: injects dead-register computations, integrity-check decoys, and serializing fences (`SFENCE`, `LFENCE`, `MFENCE`).
- `Core/ent8_engine.cpp` (`inject_entry_trampoline` and `emit_textx_pdata`): encodes the original entry point with a multi-round key schedule derived from PE header fields into a scrambled offset in `.ndata`, installs a runtime decryptor stub at `.rsdata+0`, and emits 24 standalone cross-calling decoy x64 functions at the tail of `.textx` with valid `.pdata` `RUNTIME_FUNCTION` entries.

## System and Kernel Binary Protection

ent8 scales to large PDB-less Windows system binaries (`cmd.exe`) and `IMAGE_SUBSYSTEM_NATIVE` kernel images (`ntoskrnl.exe`, `.sys` drivers) using `.pdata` exception directory fallback discovery and zero-backlog multi-core streaming compaction directly into a dynamically sized `.textx` section.

- Native subsystem safety (`Core/ent8_engine.cpp`): automatically bypasses usermode PEB anti-debug probes, PEB export-table resolvers, and usermode `.idata`/`.rdata` rewriting on `IMAGE_SUBSYSTEM_NATIVE` images while preserving native `.pdata` unwind directories and `SecurityCookie` slots.
- CFG and relocation hygiene (`Core/ent8_engine.cpp`): neutralizes `.reloc` fixups targeting rewritten `.text` bodies or zeroed LoadConfig CFG/XFG/DVRT slots so relocated images preserve ASLR (`DYNAMIC_BASE` and `HIGH_ENTROPY_VA`) without loader corruption.
- Compact streaming pipeline (`Core/ent8_engine.cpp`, `PE/pe_parser.cpp`): uses inline small-buffer instruction storage, longest-first parallel scheduling, immediate `.textx` streaming without commit-queue backlogs, and post-patch relocation cleanup to process 13,562 functions (`31.6 MB` protected code) of Windows `ntoskrnl.exe` in ~16.7 seconds under 240 MB peak commit.
