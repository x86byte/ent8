# Crackmes

Standalone crackme and keygenme targets for testing `ent8` protection across x64/x86, C++/Rust, VM-targeted routines, loops, exception handling, and runtime anti-dump.

## Challenges

| File | Difficulty | Arch | Language | Goal |
| --- | --- | --- | --- | --- |
| `01_gatekeeper_x64.cpp` | Easy | x64 | C++ | Recover the 16-byte serial that prints `ACCESS GRANTED`. |
| `02_keygen_x86.cpp` | Easy-Medium | x86 | C++ | Reverse the name/serial derivation and generate a valid key for any name (`>= 3` chars). |
| `03_state_machine_x64.cpp` | Medium | x64 | C++ | Solve the 8-state finite automaton inside `ent8_vm_verify_license` (includes C++ `try/catch`). |
| `04_feistel_vault_x64.cpp` | Hard | x64 | C++ | Invert the 16-round 64-bit Feistel cipher inside `ent8_vm_check_block` to produce a valid 32-hex-char block. |
| `05_rust_sigil_x64.rs` | Hard | x64 | Rust | Satisfy all three coupled algebraic stages for `SIGIL-XXXX-YYYY-ZZZZ` (exercises Rust TLS + panic unwind). |

Valid test inputs are kept separately in [SOLUTIONS.md](SOLUTIONS.md) to avoid spoiling the challenges.

## Build and Test

Build all targets on Windows (requires MSVC 2022; Rust optional for `05_rust_sigil_x64.rs`):

```bat
build.bat
```

Verify unprotected baselines:

```bash
python verify.py
```

Protect every crackme with `ent8` and verify runtime parity (`--profile light|balanced|max`):

```bash
python verify.py --ent8 ..\..\build\bin\Release\ent8.exe --profile balanced
python verify.py --ent8 ..\..\build\bin\Release\ent8.exe --profile max
```

Protect an individual crackme manually:

```bash
ent8 03_state_machine_x64.exe -o 03_state_machine_x64.ent8.exe --profile max
```
