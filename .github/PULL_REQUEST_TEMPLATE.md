## Summary

Describe the change and why it is needed.

## Scope

- [ ] `src/Driver/` (CLI / entry point)
- [ ] `src/Core/` / `include/ent8/Core/` (engine / orchestration)
- [ ] `src/BinaryFormat/` / `include/ent8/BinaryFormat/` (PE parser / writer)
- [ ] `src/Analysis/` / `include/ent8/Analysis/` (CFG / SSA / semantic analysis)
- [ ] `src/Target/Common/` (target-independent control-flow passes)
- [ ] `src/Target/X86/` (x86/x64 backend, passes, and bytecode VM engine)
- [ ] `src/Support/` / `include/ent8/Support/` (PDB parser / helpers)
- [ ] `gui/` (GUI)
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
