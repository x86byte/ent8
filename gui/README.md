# ent8 GUI (Qt6 / C++20)

Desktop frontend for ent8 providing PE inspection, automatic language and toolchain detection, `.pdata` function browsing, protection profiles, `.ent8proj` project save/load, async execution logging, and static post-protection verification.

On Windows, the GUI builds as `ent8_gui.exe` alongside `ent8.exe`. On Linux, the GUI is compiled directly into the unified `ent8` binary when `-DENT8_BUILD_GUI=ON` (default) and Qt6 Widgets is installed.

## Features

- Welcome view with drag-and-drop PE/project loading and persistent recent files.
- Automatic detection of Rust, C/C++ (MSVC), C/C++ (MinGW / GCC), Go, kernel drivers (`.sys`), and managed `.NET` assemblies.
- PE overview: architecture, subsystem, entry point RVA, file and image size, imports, PDB symbol status, CFG/CET/TLS/Authenticode flags, section table with permissions and Shannon entropy.
- Searchable `.pdata` function table with include/exclude filter actions.
- Profile selection (`balanced`, `light`, `max`), `.ent8proj` JSON projects, self-overwrite guard, and automatic post-protection verification.
- Embedded application icon (`gui/resources/ent8.ico` and `gui/resources/ent8.png`) and animated splash screen (`SplashScreen.cpp`).

## Build (Windows / MSVC)

Pass your Qt6 MSVC installation path via `-DCMAKE_PREFIX_PATH`:

```powershell
cmake -S gui -B gui/build -DCMAKE_PREFIX_PATH="<path-to-qt6-msvc2022_64>" -A x64
cmake --build gui/build --config Release --parallel
```

## Stage and Deploy Runtime (Windows)

Place `ent8.exe` beside `ent8_gui.exe` (or browse to it in Options) and run `windeployqt`:

```powershell
& "<path-to-qt6-msvc2022_64>\bin\windeployqt.exe" --release --no-translations --no-opengl-sw --no-system-d3d-compiler "<stage-dir>\ent8_gui.exe"
```

## Build Installer (Inno Setup 6 / 7)

```powershell
ISCC.exe /DStageDir="<stage-dir>" /O"<out-dir>" installer\ent8.iss
```

## Build (Linux Unified GUI + CLI)

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DENT8_BUILD_GUI=ON
cmake --build build --parallel
```

Launch with `./build/bin/ent8` or `./build/bin/ent8 --gui [path]`. See [doc/installation.md](../doc/installation.md) for AppImage, `.deb`, and Flatpak packaging.

Copyright (c) 2026 x86byte. Licensed under GNU Affero General Public License v3.0 (AGPL-3.0).
