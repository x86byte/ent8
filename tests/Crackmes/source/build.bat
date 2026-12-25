@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "ENT8=%~1"
if "%ENT8%"=="" set "ENT8=..\..\..\build\bin\Release\ent8.exe"
if not exist "%ENT8%" (
    echo [!] ent8 executable not found: %ENT8%
    exit /b 1
)

set "OUT=..\challenges"
if not exist "%OUT%" mkdir "%OUT%"

set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
set "VCVARS32=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"
if not exist "%VCVARS64%" set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS32%" set "VCVARS32=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat"

echo [*] Compiling crackmes...
setlocal
call "%VCVARS64%" >nul || exit /b 1
cl /nologo /std:c++20 /O2 /MD /EHsc /W4 01_gatekeeper_x64.cpp /Fe:tmp_01_gatekeeper_x64.exe /Fo:tmp_01.obj || exit /b 1
endlocal

setlocal
call "%VCVARS32%" >nul || exit /b 1
cl /nologo /std:c++20 /O2 /MD /EHsc /W4 02_keygen_x86.cpp /Fe:tmp_02_keygen_x86.exe /Fo:tmp_02.obj || exit /b 1
endlocal

where rustc >nul 2>&1
if errorlevel 1 (
    if exist "%USERPROFILE%\.cargo\bin\rustc.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
)
rustc --edition 2021 -C opt-level=2 -C strip=debuginfo --remap-path-prefix "%CD%=." --remap-path-prefix "%USERPROFILE%=~" 03_rust_sigil_x64.rs -o tmp_03_rust_sigil_x64.exe || exit /b 1

echo [*] Protecting crackmes with ent8 (--profile max)...
"%ENT8%" tmp_01_gatekeeper_x64.exe -o "%OUT%\01_gatekeeper_x64.ent8.exe" --profile max || exit /b 1
"%ENT8%" tmp_02_keygen_x86.exe -o "%OUT%\02_keygen_x86.ent8.exe" --profile max || exit /b 1
"%ENT8%" tmp_03_rust_sigil_x64.exe -o "%OUT%\03_rust_sigil_x64.ent8.exe" --profile max || exit /b 1

del /q tmp_*.exe tmp_*.obj *.pdb *.lib *.exp 2>nul
if exist LOGS rmdir /s /q LOGS 2>nul
echo [+] Obfuscated challenges written to ..\challenges\
