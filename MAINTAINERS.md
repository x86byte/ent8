# Maintainers

This file lists the maintainers responsible for reviewing pull requests, managing releases, and handling security reports for `x86byte/ent8`.

## Lead Maintainer

- **@x86byte** — Repository owner and lead maintainer

## Component Ownership

| Area | Path | Owner |
| ---- | ---- | ----- |
| Entry point & CLI | `_MAIN/` | `@x86byte` |
| Core orchestration | `Core/` | `@x86byte` |
| PE parsing & emission | `PE/` | `@x86byte` |
| CFG / SSA / semantic analysis | `Materialization/` | `@x86byte` |
| Instrumentation passes | `Instrumentation/` | `@x86byte` |
| PDB parsing & utilities | `Utils/` | `@x86byte` |
| Build, CI, and governance | `CMakeLists.txt`, `CMakePresets.json`, `.github/` | `@x86byte` |

## Review Expectations

- All changes to `main` must go through a pull request with passing CI checks.
- Changes affecting PE emission, PDB parsing, or instrumentation passes must be verified against the test targets in `tests/` before merge.
- Security-sensitive reports follow the process documented in `SECURITY.md`.
