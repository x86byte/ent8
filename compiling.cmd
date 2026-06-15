@echo off
setlocal

title ent8 - compiling

echo ============================================
echo   ent8 - One-Click Build
echo ============================================
echo.

rem === 1. Find cmake ===
where cmake >nul 2>&1 || goto :find_cmake_vs
set "CMAKE=cmake"
goto :found_cmake

:find_cmake_vs
if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" (
    set "CMAKE=C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
    goto :found_cmake
)
echo [ERROR] cmake not found.
echo        Install Visual Studio 2022 or CMake, then retry.
pause
exit /b 1

:found_cmake
where git >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] git not found. Install Git for Windows.
    pause
    exit /b 1
)

echo [*] cmake: %CMAKE%
echo [*] git:   found
echo.
echo [*] Dependencies (zydis, asmjit) will be fetched automatically by CMake.
echo.

rem === 2. Configure ===
echo [*] Configuring...
if exist "build" rmdir /s /q "build" >nul 2>&1
"%CMAKE%" --preset default
if %errorlevel% neq 0 (
    echo [ERROR] CMake configure failed.
    pause
    exit /b 1
)

rem === 3. Build ===
echo [*] Building...
"%CMAKE%" --build --preset default
if %errorlevel% neq 0 (
    echo [ERROR] Build failed.
    pause
    exit /b 1
)

echo.
echo ============================================
echo   SUCCESS
echo ============================================
echo   Output: build\bin\Release\ent8.exe
echo.
echo   Usage:
echo     ent8.exe ^<target.exe^>
echo     ent8.exe --legacy ^<target.exe^>
echo.
pause
endlocal
