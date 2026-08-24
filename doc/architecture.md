# Architecture

## Pipeline Overview

```
Target PE + PDB
       │
       ▼
  ┌─────────┐
  │ PE Parse │  Load sections, headers, imports
  └────┬────┘
       │
       ▼
  ┌─────────┐
  │ PDB Load │  Resolve symbols, function boundaries, types
  └────┬────┘
       │
       ▼
  ┌───────────┐
  │ Semantic   │  Per-function: CFG, SSA, liveness, crypto detection,
  │ Analysis   │  loop analysis, dead-register mapping
  └────┬──────┘
       │
       ▼
  ┌───────────┐
  │ Opaque     │  Pre-pass: insert opaque predicates at merge points
  │ Predicate  │  and loop headers before flattening
  │ Pre-pass   │
  └────┬──────┘
       │
       ▼
  ┌──────────────┐
  │ Control Flow  │  Flatten function body, shuffle blocks,
  │ Flattening    │  rewrite through state-machine dispatcher
  └────┬─────────┘
       │
       ▼
  ┌───────────────┐
  │ Per-Instruction│  Each instruction is visited and probabilistically
  │ Mutation Loop  │  transformed: MOV/LEA/XOR/AND/OR encoding, MBA,
  │               │  push/pop expand, junk injection, anti-disasm,
  │               │  opaque predicates, CMOV insertion, dead code
  └────┬──────────┘
       │
       ▼
  ┌────────────────┐
  │ Fake Call Graph │  Append phantom call stubs to poison analysis
  │ & Induction     │  and insert fake induction variables
  └────┬───────────┘
       │
       ▼
  ┌───────────────────┐
  │ Branch Fixup &     │  Expand all rel8 → rel32, fix all intra-function
  │ Widening           │  and inter-section branch displacements
  └────┬──────────────┘
       │
       ▼
  ┌────────────────────┐
  │ Basic Block Shuffle │  Randomize physical layout of blocks
  └────┬───────────────┘
       │
       ▼
  ┌────────────────┐
  │ VM Code Patch  │  Patch relocated references in .textx
  │ & Trampolines  │  Emit out-of-range branch trampolines
  └────┬───────────┘
       │
       ▼
  ┌─────────────┐
  │ .pdata Emit  │  Preserve unwind/exception entries for new section
  └────┬────────┘
       │
       ▼
  ┌──────────────────┐
  │ Entry Point       │  Encrypt original EP, emit decryptor stub
  │ Trampoline        │  as new entry point
  └────┬─────────────┘
       │
       ▼
  ┌─────────┐
  │ PE Write │  Output .obf.exe / .obf.dll / .obf.sys
  └─────────┘
```

## Code Sections

| Section | Purpose |
|---------|---------|
| `.text` | Original code (preserved for data/reference material) |
| `.textx` | Obfuscated code body (64 MB virtual) |
| `.ndata` | Key store — encrypted entry-point and obfuscation constants |
| `.rsdata` | Stub code, `.pdata` unwind data for the new section |

## Per-Function Obfuscation Profile

Each function gets an `ObfProfile` computed by the semantic analysis layer:

- **intensity** (1–10): how aggressively to obfuscate. Higher for functions with merge points, loops, crypto constants, or large bodies
- **is_crypto_func**: set when 3+ known crypto constants detected — enables extra mutation rounds
- **do_opaque_pred**: enabled when function has merge points and intensity >= 4
- **do_loop_bogus**: enabled when function has loops and intensity >= 6
- **do_dead_inject**: enabled when dead registers are available

## Probability Gates

All transforms are gated by `OBF_GATE(n)` which returns true with probability 1/n. Typical values:

| Category | Gate | Meaning |
|----------|------|---------|
| MOV/LEA/XOR/AND/OR mutation | `OBF_GATE(2)` | 50% of eligible instructions |
| MBA rewrite | `OBF_GATE(2)` | 50% |
| Push/Pop expand | `OBF_GATE(3)` | 33% |
| CFF | `OBF_GATE(2)` | 50% |
| Block shuffle | `OBF_GATE(2)` | 50% |
| Opaque predicates | `OBF_GATE(2)` | 50% |
| Dead code | `OBF_GATE(20)` | 5% |
| Integrity check | `OBF_GATE(30)` | 3.3% |
| Timing check | `OBF_GATE(30)` | 3.3% |
| Stack canary | `OBF_GATE(35)` | 2.9% |
| CFI guard | `OBF_GATE(70)` | 1.4% |
| Anti-patch trap | `OBF_GATE(80)` | 1.25% |
| Data corruption trap | `OBF_GATE(90)` | 1.1% |
| Splice junk (anti-disasm) | `OBF_GATE(8)` | 12.5% |
| Noise widen | `OBF_GATE(4)` | 25% |
| FF mangling | `OBF_GATE(4)` | 25% |

## Skip Thresholds

Some functions are skipped entirely if they exceed size limits:

| Constant | Value | Purpose |
|----------|-------|---------|
| `CFG_MAX_FUNC_BYTES` | 32 KB | Maximum function size for CFF |
| `CFG_MAX_INSTRUCTIONS` | 30,000 | Maximum instruction count for full obfuscation |
| `BB_COUNT_SKIP_THRESHOLD` | 2,000 | Skip CFF if basic block count is too high |
| `SSA_MAX_BLOCKS` | 2,000 | Maximum blocks for SSA construction |
| `WIDEN_MAX_PASSES` | 8,192 | Maximum widening iterations |

Kernel-mode images with 2000+ instructions skip CFF entirely.

## Dependencies

All fetched automatically via CMake FetchContent:

| Library | Purpose | Version |
|---------|---------|---------|
| [Zydis](https://github.com/zyantific/zydis) | x86-64 disassembler | v4.1.1 |
| [Zycore](https://github.com/zyantific/zycore-c) | Zydis support library | v1.5.2 |
| [AsmJit](https://github.com/asmjit/asmjit) | JIT assembler for transform payloads | commit `9eb6edb` |
| [raw_pdb](https://github.com/MolecularMatters/raw_pdb) | PDB file parser | commit `43cc59b` |
