# Security Policy

## Supported Versions

Security fixes are applied to the latest commit on `main`.

| Branch / Version | Supported |
| ---------------- | --------- |
| `main`           | Yes       |
| Older commits    | No        |

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities.

Report vulnerabilities privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting**: use the repository's **Security -> Advisories -> Report a vulnerability** flow if enabled.
2. **Direct maintainer contact**: contact `@x86byte` directly with the details below.

Please include:

- A clear description of the issue and affected component (for example `src/BinaryFormat/`, `src/Support/PDBParser.cpp`, `src/Analysis/`, `src/Target/X86/`, or `src/Target/X86/VMEngine/`).
- Steps to reproduce or a minimal input binary/test case.
- Expected vs. actual behavior (crash, memory corruption, malformed PE output, or unintended behavior).
- Build configuration (MSVC version, Debug/Release, target architecture).

## Response Timeline

- Initial acknowledgment: within 72 hours.
- Triage and severity assessment: within 7 days.
- Fix target: coordinated with the reporter based on severity.

## Scope

In scope:

- Memory safety issues (out-of-bounds read/write, integer overflow, use-after-free) in PE/PDB parsing or binary rewriting.
- Untrusted input handling crashes in `src/BinaryFormat/PEParser.cpp`, `src/Support/PDBParser.cpp`, and `src/Analysis/`.
- Supply-chain issues in build configuration or fetched dependencies (`CMakeLists.txt`).

Out of scope:

- Issues in third-party dependencies (`Zydis`, `Zycore`, `AsmJit`, `raw_pdb`) without a concrete impact path in `ent8`; report those upstream as well.
