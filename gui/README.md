# ent8 GUI (Qt6 / C++20)

Desktop frontend for `ent8.exe` providing PE inspection, automatic language and toolchain detection, `.pdata` function browsing, protection profiles, `.ent8proj` project save/load, async execution logging, and static post-protection verification.

## Features

- Welcome view with drag-and-drop PE/project loading and persistent recent files.
- Automatic detection of Rust, C/C++ (MSVC), C/C++ (MinGW / GCC), Go, kernel drivers (`.sys`), and managed `.NET` assemblies.
- PE overview: architecture, subsystem, entry point RVA, file and image size, imports, PDB symbol status, CFG/CET/TLS/Authenticode flags, section table with permissions and Shannon entropy.
- Searchable `.pdata` function table with include/exclude filter actions.
- Profile selection (`balanced`, `light`, `max`), `.ent8proj` JSON projects, self-overwrite guard, and automatic post-protection verification.
- Embedded application icon (`gui/resources/ent8.ico` and `gui/resources/ent8.png`).

## Build (Windows / MSVC)

```powershell
cmake -S gui -B gui/build -DCMAKE_PREFIX_PATH="C:/Qt/6.10.3/msvc2022_64" -A x64
cmake --build gui/build --config Release --parallel
```

## Stage and Deploy Runtime

Place `ent8.exe` beside `ent8_gui.exe` (or browse to it in Options) and run `windeployqt`:

```powershell
& "C:\Qt\6.10.3\msvc2022_64\bin\windeployqt.exe" --release --no-translations --no-opengl-sw --no-system-d3d-compiler "<stage-dir>\ent8_gui.exe"
```

## Build Installer (Inno Setup 6)

```powershell
ISCC.exe /DStageDir="<stage-dir>" /O"<out-dir>" installer\ent8.iss
```

Copyright (c) 2026 x86byte. Licensed under GNU Affero General Public License v3.0 (AGPL-3.0).
