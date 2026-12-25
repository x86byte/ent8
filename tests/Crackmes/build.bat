@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
set "VCVARS32=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"
if not exist "%VCVARS64%" set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS32%" set "VCVARS32=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat"

echo [*] Building x64 C++ crackmes...
call "%VCVARS64%" >nul || exit /b 1
cl /nologo /std:c++20 /O2 /MD /EHsc /W4 01_gatekeeper_x64.cpp /Fe:01_gatekeeper_x64.exe /Fo:01_gatekeeper_x64.obj || exit /b 1
cl /nologo /std:c++20 /O2 /MD /EHsc /W4 03_state_machine_x64.cpp /Fe:03_state_machine_x64.exe /Fo:03_state_machine_x64.obj || exit /b 1
cl /nologo /std:c++20 /O2 /MD /EHsc /W4 04_feistel_vault_x64.cpp /Fe:04_feistel_vault_x64.exe /Fo:04_feistel_vault_x64.obj || exit /b 1

echo [*] Building x86 C++ crackme...
setlocal
call "%VCVARS32%" >nul || exit /b 1
cl /nologo /std:c++20 /O2 /MD /EHsc /W4 02_keygen_x86.cpp /Fe:02_keygen_x86.exe /Fo:02_keygen_x86.obj || exit /b 1
endlocal

echo [*] Building Rust x64 crackme...
where rustc >nul 2>&1
if errorlevel 1 (
    if exist "%USERPROFILE%\.cargo\bin\rustc.exe" (
        set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
    )
)
where rustc >nul 2>&1
if not errorlevel 1 (
    rustc --edition 2021 -C opt-level=2 -C strip=debuginfo --remap-path-prefix "%CD%=." --remap-path-prefix "%USERPROFILE%=~" 05_rust_sigil_x64.rs -o 05_rust_sigil_x64.exe || exit /b 1
) else (
    echo [!] rustc not found, skipping 05_rust_sigil_x64.rs
)

del /q *.obj *.pdb *.lib *.exp 2>nul
echo [+] Crackmes built.
