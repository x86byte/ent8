# Crackmes

Three `ent8`-protected crackmes (`--profile max`) organized into two folders:

- `challenges/`: the obfuscated `.ent8.exe` challenge binaries ready to reverse.
- `source/`: the original C++/Rust sources, `build.bat`, `verify.py`, and `SOLUTIONS.md` (spoilers).

## Challenges

| Challenge | Difficulty | Arch | Language | Goal |
| --- | --- | --- | --- | --- |
| `challenges/01_gatekeeper_x64.ent8.exe` | Easy | x64 | C++ | Find the 16-byte serial that prints `ACCESS GRANTED`. |
| `challenges/02_keygen_x86.ent8.exe` | Medium | x86 | C++ | Reverse the name/serial algorithm and generate a valid key for any name (`>= 3` chars). |
| `challenges/03_rust_sigil_x64.ent8.exe` | Hard | x64 | Rust | Satisfy all three coupled algebraic checks for `SIGIL-XXXX-YYYY-ZZZZ`. |

## Rebuild and Verify

```bat
cd source
build.bat
python verify.py
```

Pass a custom `ent8` path as the first argument to `build.bat` if needed:

```bat
build.bat C:\path\to\ent8.exe
```
