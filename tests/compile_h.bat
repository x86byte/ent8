@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" amd64
cl /Zi /O2 /Gy /MT h.cpp /Fe:obfuscated_out.exe /link /DEBUG:FULL /OPT:REF /OPT:ICF
