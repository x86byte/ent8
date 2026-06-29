# ent8 — x64 PE Obfuscator

Ent8 is a static x64 PE binary obfuscator that applies multiple layers of code transformation to hinder reverse engineering.

## Features

- **Control flow flattening** — reorders basic blocks with a dispatcher
- **MBA expression substitution** — replaces arithmetic ops with polynomial equivalents
- **Instruction mutation** — substitutes `mov`, `add`, `sub`, `xor`, `and`, `or`, `lea` with functionally equivalent but obfuscated forms
- **Opaque predicates** — inserts always-taken/never-taken branches with division, polynomial, xor-chain, and rotate variants
- **Anti-analysis** — junk code injection, register confusion, fake control flow/ call graphs, garbage splice, instruction interleaving
- **Anti-disassembly** — call/branch noise, code integrity snippets, timing checks, stack canary fragments, control-flow guard fragments, anti-patch traps, data corruption traps, dead-code anti-analysis, branch predictor poison
- **IAT obfuscation** — hides imported function names
- **Basic block shuffling** & **register randomization**
- **Loop obfuscation** — injects opaque loop structures
- **Fake induction variables** & **register pressure manipulation**

## Requirements

- Visual Studio 2022 (MSVC v143)
- CMake ≥ 3.20
- Git (for fetching dependencies: Zydis, asmjit)

## Build

Run the one-click build script:

```
compiling.cmd
```

Or manually:

```
cmake --preset default
cmake --build --preset default
```

Output: `build\bin\Release\ent8.exe`

## Usage

```
ent8.exe <target.exe>
```

The obfuscated output is written to `<target>_obf.exe` in the same directory.

## How it works

1. Parse the input PE and map its code section
2. Disassemble every function using Zydis
3. Run semantic analysis (SSA form, CFG reconstruction, loop/call detection)
4. Apply instrumentation passes in a randomized per-instruction pipeline
5. Reassemble with asmjit and emit the transformed binary
6. Fix up relocations, IAT, and PE headers

## Project structure

| Directory | Contents |
|-----------|----------|
| `_MAIN/` | Entry point `ent8_main.cpp` |
| `Core/` | `ent8_engine` — orchestration and obfuscator class |
| `Instrumentation/` | All pass implementations (anti-analysis, flattening, mutation, opaque, etc.) |
| `Materialization/` | CFG builder, SSA form, loop/call/crypto detection, semantic bridge |
| `PE/` | PE parser, writer, and type definitions |
| `Utils/` | PDB symbol parser (dia SDK) |
