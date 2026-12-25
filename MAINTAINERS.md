# Maintainers

This file lists the maintainers responsible for reviewing pull requests, managing releases, and handling security reports for `x86byte/ent8`.

## Lead Maintainer

- **@x86byte** — Repository owner and lead maintainer

## Component Ownership

| Area | Path | Owner |
| ---- | ---- | ----- |
| Entry point & CLI | `src/Driver/` | `@x86byte` |
| Core orchestration, stub & OEP VM | `src/Core/`, `include/ent8/Core/` | `@x86byte` |
| PE parsing & emission | `src/BinaryFormat/`, `include/ent8/BinaryFormat/` | `@x86byte` |
| CFG / SSA / semantic analysis | `src/Analysis/`, `include/ent8/Analysis/` | `@x86byte` |
| Shared target-independent passes | `src/Target/Common/` (`ControlFlow/`) | `@x86byte` |
| X86 / x64 backend & passes | `src/Target/X86/` (`X86Backend.cpp`, `X86VM.cpp`, `AntiAnalysis/`, `ControlFlow/`, `Mutation/`, `VMEngine/`) | `@x86byte` |
| PDB parsing & support utilities | `src/Support/`, `include/ent8/Support/` | `@x86byte` |
| Qt6 desktop GUI | `gui/` | `@x86byte` |
| Windows & Linux installers / packaging | `installer/` | `@x86byte` |
| Build, CI, and governance | `CMakeLists.txt`, `CMakePresets.json`, `.github/` | `@x86byte` |

## Review Expectations

- All changes to `main` must go through a pull request with passing formatting and test verification.
- Changes affecting PE emission, PDB parsing, or instrumentation passes must be verified against `tests/` and `tests/unit_tests.cpp` before merge.
- Security-sensitive reports follow the process documented in `SECURITY.md`.
