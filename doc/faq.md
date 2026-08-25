# FAQ

## What does ent8 do?

ent8 is a Bin2Bin obfuscator for 64-bit Windows PE files. It reads a compiled EXE, DLL, or SYS along with its PDB debug symbols and produces an obfuscated version of the same binary — no source code required.

## What file types are supported?

- `.exe` (executables)
- `.dll` (dynamic-link libraries)
- `.sys` (kernel-mode drivers)

32-bit binaries are not supported.

## Do I need a PDB file?

Yes. ent8 requires PDB debug symbols to identify function boundaries, analyze control flow, map registers, and preserve exception handling. Place the `.pdb` file in the same directory as the target binary with a matching name.

## What happens to my code?

ent8 creates a new `.textx` code section containing heavily transformed versions of your functions. The transforms include control flow flattening, data obfuscation, junk code injection, and anti-analysis techniques. The original `.text` section is preserved for reference but execution is redirected to the new section.

## Will the obfuscated binary still work?

Yes. ent8 is designed to preserve runtime behavior. All transforms are semantics-preserving — the output binary should produce identical results. However, some anti-analysis features (timing checks, memory fences) may add slight overhead.

## What does the output look like?

```
input.exe  →  input.obf.exe
input.dll  →  input.obf.dll
input.sys  →  input.obf.sys
```

The output is in the same directory as the input.

## Can I obfuscate system DLLs?

Only if you have matching PDB files. System DLLs without debug symbols cannot be obfuscated by ent8.

## How long does obfuscation take?

Depends on binary size and complexity. Typical times:
- Small EXE (< 100 KB): ~10-20 seconds
- Large DLL (1-5 MB): ~30-60 seconds
- Very large binaries (10+ MB): several minutes

## How do I build from source?

```bash
git clone --recursive https://github.com/x86byte/ent8.git
cd ent8
cmake -B build
cmake --build build --config Release
```

Requirements: Windows, Visual Studio 2022+ (MSVC), CMake 3.20+, internet connection (for FetchContent).

All dependencies are downloaded automatically on first build.

## What are the obfuscation categories?

| Category | What it does |
|----------|-------------|
| Control Flow | Breaks structured CFG into state-machine dispatcher |
| Opaque Predicates | Always-true/false branch conditions |
| Data Obfuscation | Hides constants, rewrites ALU operations |
| Anti-Disassembly | Trap bytes that confuse linear disassemblers |
| Anti-Analysis | Fake call graphs, integrity checks, timing probes |
| Junk Code | Dead code injection, polymorphic filler |
| Branch Widening | Expands all short jumps to near jumps |

## How is obfuscation randomized?

Every run uses `srand(time(nullptr))` — no seed argument. The same binary produces different output on every run due to:
- `OBF_GATE(n)` probability gates (random per instruction)
- `unordered_map` iteration order (non-deterministic)
- Random constant generation for MBA and encoding

## Can I use ent8 with Rust / Go / other languages?

Yes. ent8 works on any 64-bit Windows PE binary. The only requirement is a matching PDB file:

- **C/C++ (MSVC)**: Fully supported — primary target, tested and verified
- **Rust (MSVC target)**: Partially supported — float formatting (`Display`/`Debug` for `f32`/`f64`) crashes after obfuscation because Rust statically links its standard library (including `core::fmt` formatting internals) into the binary, and ent8 obfuscates ALL of them. C++ does not have this problem because float formatting lives in `msvcrt.dll` (imported, never obfuscated). Integer and string formatting work correctly. See [Multi-Language Support](languages.md) for details and workarounds
- **Go**: Partially supported — Go doesn't produce PDB natively, needs external conversion from DWARF
- **D (LDC)**, **Nim**, **Zig**: Supported with MSVC backend

See [Multi-Language Support](languages.md) for details.

## Can I use ent8 for commercial protection?

ent8 is MIT licensed. You can use it in any project, commercial or otherwise.
