@echo off
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (
    echo [ERROR] Could not locate Visual Studio installation via vswhere
    exit /b 1
)
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" amd64
if errorlevel 1 exit /b 1
cl /nologo /Zi /O2 /Gy /MT hello.cpp /Fe:hello.exe /Fo:hello.obj /Fd:hello.pdb /link /DEBUG:FULL /OPT:REF /OPT:ICF /PDB:hello.pdb
