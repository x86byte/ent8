# ent8 GUI (Qt6 / C++20)

Minimal Qt6 Widgets frontend invoking `ent8.exe` with profile and function-filter flags.

## Build (Windows / MSVC)

```powershell
cmake -S gui -B gui/build -DCMAKE_PREFIX_PATH="C:/Qt/6.x.x/msvc2022_64"
cmake --build gui/build --config Release
```

Place `ent8.exe` next to `ent8_gui.exe` (or browse to it in the UI).
