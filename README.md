# ent8 - x64 PE Obfuscator

ent8 is a static x64 PE binary obfuscator that applies multiple layers of code transformation to hinder reverse engineering.

## Features

- **Control flow flattening** — reorders basic blocks with a dispatcher
- **MBA expression substitution** — replaces arithmetic ops with polynomial equivalents
- **Instruction mutation** — substitutes `mov`, `add`, `sub`, `xor`, `and`, `or`, `lea` with functionally equivalent but obfuscated forms
- **Opaque predicates** — inserts always-taken/never-taken branches with division, polynomial, xor-chain, and rotate variants
- **Anti-analysis** — junk code injection, register confusion, fake control flow / call graphs, garbage splice, instruction interleaving
- **Anti-disassembly** — call/branch noise, code integrity snippets, timing checks, stack canary fragments, control-flow guard fragments, anti-patch traps, data corruption traps, dead-code anti-analysis, branch predictor poison
- **Basic block shuffling** & **branch widening**
- **Loop obfuscation** — injects opaque loop structures
- **Fake induction variables** & **register pressure manipulation**
- **Entry point encryption** — original EP encrypted with time-derived key

## Requirements

- Windows 10/11 x64
- Visual Studio 2022+ (MSVC with C++20)
- CMake 3.20+
- Internet connection (first build only - FetchContent downloads dependencies)

## Build

```bash
git clone --recursive https://github.com/x86byte/ent8.git
cd ent8
cmake -B build
cmake --build build --config Release
```

All dependencies (Zydis, Zycore, AsmJit, raw_pdb) are fetched automatically via CMake FetchContent.

Output: `build\bin\Release\ent8.exe`

## Usage

```bash
ent8.exe <target.exe|target.dll|target.sys>
```

A matching `.pdb` file must exist alongside the target binary.

## Documentation

- [Obfuscation Features](doc/features.md) - complete list of all transforms
- [Architecture](doc/architecture.md) - pipeline overview and internal design
- [FAQ](doc/faq.md) - common questions

## Project Structure

| Directory | Contents |
|-----------|----------|
| `_MAIN/` | Entry point `ent8_main.cpp` |
| `Core/` | `ent8_engine` - orchestration and obfuscator class |
| `Instrumentation/` | All transform implementations (anti-analysis, flattening, mutation, opaque, etc.) |
| `Materialization/` | CFG builder, SSA form, loop/call/crypto detection, semantic bridge |
| `PE/` | PE parser, writer, and type definitions |
| `Utils/` | PDB symbol parser, macros, utilities |
| `doc/` | Documentation |

## How It Works

1. Parse the input PE and map its code section
2. Load PDB debug symbols for function boundaries and register analysis
3. Run semantic analysis (SSA form, CFG reconstruction, loop/call/crypto detection)
4. Insert opaque predicates at merge points
5. Flatten control flow through state-machine dispatcher
6. Per-instruction mutation loop: data obfuscation, junk injection, anti-disasm
7. Fake call graph / induction variable pass
8. Branch widening and basic block shuffle
9. VM code patching, trampolines, .pdata emission
10. Entry point encryption and PE output
