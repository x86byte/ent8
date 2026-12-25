# Dynamic protection benchmark

This folder holds source and clean input binaries used for dynamic parity checks (original vs ent8-protected). Generated `.ent8.*` outputs are ignored by git and produced on demand.

## Layout

- `CppBins/` - C++ (MSVC) sample sources and input binaries
- `RustBins/` - Rust sample sources and input binaries (Windows x64 PE)
- `SysBins/` - open-source PDB-less binaries (`driver_native.sys` `IMAGE_SUBSYSTEM_NATIVE` sample and `pdbless_tool.exe` stripped CLI tool)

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

rustc -O --edition 2021 --target x86_64-pc-windows-msvc tests\RustBins\rs_realworld.rs -o tests\RustBins\rs_realworld.exe
rustc -O --edition 2021 --target x86_64-pc-windows-msvc --crate-type=cdylib tests\RustBins\dll_rs.rs -o tests\RustBins\rs_dll.dll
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

## Verified Results (`b40b033`, Windows x64, `--profile balanced`)

`tests/` suite (`8/8` pass, byte-identical runtime output on all runnable targets; `driver_native.sys` structural check):

- `CppBins/cpp_realworld.exe`: `19,456` -> `274,432` B (`0.27s`), `136.3` -> `163.3 ms`, `rc=0`, `.text` diff `23.7%`
- `RustBins/rs_realworld.exe`: `4,988,624` -> `4,448,256` B (`1.99s`), `456.4` -> `1099.9 ms`, `rc=0`, `.text` diff `35.6%`
- `SysBins/pdbless_tool.exe`: `19,968` -> `372,736` B (`0.24s`), `98.9` -> `141.4 ms`, `rc=0`, `.text` diff `38.2%`
- `CppBins/cpp_dll.dll`: `9,728` -> `233,472` B (`0.19s`), `21.6` -> `29.6 ms`, `rc=0`, `.text` diff `34.5%`
- `RustBins/rs_dll.dll`: `4,958,112` -> `4,333,568` B (`1.94s`), `26.3` -> `102.9 ms`, `rc=0`, `.text` diff `36.0%`
- `SysBins/driver_native.sys`: `4,608` -> `217,088` B (`0.15s`), structural check pass, `.text` diff `84.3%`

Selected `aftermathlabs/bintests` results (`19/19` pass, `0` skipped, `0` fails):

- `32bit/cmactest.exe` (x86): `2,173,952` -> `6,225,920` B (`2.28s`), `165.6` -> `185.0 ms`, `rc=0`
- `32bit/Fibonacci.exe` (x86): `28,782,592` -> `68,583,424` B (`34.45s`), `220.5` -> `288.4 ms`, `rc=0`
- `64bit/Fibonacci.exe` (x64): `36,631,040` -> `156,893,184` B (`19.34s`), `201.9` -> `710.9 ms`, `rc=0`
- `bench/coremark32.exe` (x86): `23,552` -> `393,216` B (`0.18s`), `10,009.0` -> `29,283.0 ms`, `rc=0`
- `bench/coremark64.exe` (x64): `28,672` -> `360,448` B (`0.24s`), `8,649.5` -> `59,888.9 ms`, `rc=0`
- `seh/seh0001..0005.exe` (x64): `5/5` pass, `rc=0`
