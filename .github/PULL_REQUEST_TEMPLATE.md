## Summary

Describe the change and why it is needed.

## Scope

- [ ] `_MAIN/` (CLI / entry point)
- [ ] `Core/` (engine / orchestration)
- [ ] `PE/` (PE parser / writer)
- [ ] `Materialization/` (CFG / SSA / semantic analysis)
- [ ] `Instrumentation/` (transform passes)
- [ ] `Utils/` (PDB parser / helpers)
- [ ] `tests/` (test cases)
- [ ] Build / CI / documentation

## Verification

Describe how this change was built and tested:

- Build configuration(s): (e.g. MSVC 2022 x64 Release / Debug)
- Test target(s) verified: (e.g. `tests/hello.cpp`, `tests/stress200.cpp`, DLL harness)
- Observed result:

## Checklist

- [ ] Builds cleanly with CMake (`Release` and `Debug`) without new warnings
- [ ] Transformed test binary executes with matching output and exit code
- [ ] No hardcoded secrets, local paths, or unintended binary/log artifacts (`LOGS/`, `.pdb`, `.ent8.exe`, `.ent8.dll`, `.ent8.sys`)
- [ ] Documentation updated if behavior or CLI flags changed
