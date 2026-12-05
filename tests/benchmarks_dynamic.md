# Dynamic protection benchmark

This folder holds source + built binaries used for dynamic behavior checks (original vs ent8-protected).

## Layout
- `CppBins/` - C++ (MSVC) sample sources and binaries
- `RustBins/` - Rust sample sources and binaries (GNU-hosted rustc used to build; binaries are Windows x64 PE)

## Cases
- `cpp_realworld` - xorshift/sort/FNV/hash, virtual dispatch, exception catch, threads (prints a deterministic digest line)
- `cpp_dll` + `cpp_dll_host` - exported digest/transform functions called via LoadLibrary/GetProcAddress
- `rs_realworld` - xorshift/sort/FNV/hash, trait dispatch, panic/catch_unwind, threads
- `rs_dll` + `rs_dll_host` - exported digest/transform functions called via LoadLibrary/GetProcAddress

## Build (reproduce)
Run from repo root in a VS x64 dev environment (or via `vcvars64.bat`):

```bat
cl /nologo /std:c++20 /EHsc /O2 /MD tests\CppBins\cpp_realworld.cpp /Fe:tests\CppBins\cpp_realworld.exe
cl /nologo /LD /std:c++20 /EHsc /O2 /MD tests\CppBins\dll_cpp.cpp /Fe:tests\CppBins\cpp_dll.dll
cl /nologo /std:c++20 /EHsc /O2 /MD tests\CppBins\dll_host_cpp.cpp /Fe:tests\CppBins\cpp_dll_host.exe

rustc -O --edition 2021 tests\RustBins\rs_realworld.rs -o tests\RustBins\rs_realworld.exe
rustc -O --edition 2021 --crate-type=cdylib tests\RustBins\dll_rs.rs -o tests\RustBins\rs_dll.dll
cl /nologo /std:c++20 /EHsc /O2 /MD tests\RustBins\dll_host_rs.cpp /Fe:tests\RustBins\rs_dll_host.exe
```

## Protect

```bat
build\bin\Release\ent8.exe tests\CppBins\cpp_realworld.exe
build\bin\Release\ent8.exe tests\CppBins\cpp_dll.dll
build\bin\Release\ent8.exe tests\RustBins\rs_realworld.exe
build\bin\Release\ent8.exe tests\RustBins\rs_dll.dll
```

## Dynamic verification (expected identical output)

```bat
tests\CppBins\cpp_realworld.exe
tests\CppBins\cpp_realworld.ent8.exe

tests\RustBins\rs_realworld.exe
tests\RustBins\rs_realworld.ent8.exe

copy /y tests\CppBins\cpp_dll.dll .\_t.dll && tests\CppBins\cpp_dll_host.exe _t.dll
copy /y tests\CppBins\cpp_dll.ent8.dll .\_t.dll && tests\CppBins\cpp_dll_host.exe _t.dll

copy /y tests\RustBins\rs_dll.dll .\_t.dll && tests\RustBins\rs_dll_host.exe _t.dll
copy /y tests\RustBins\rs_dll.ent8.dll .\_t.dll && tests\RustBins\rs_dll_host.exe _t.dll
```

Verified (2026-12-06, Windows x64, MSVC 19.44, rustc 1.98.0): all four protected binaries ran and produced byte-identical stdout to their originals (same exit code 0).
