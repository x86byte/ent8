# Installation

Prebuilt binaries for Windows and Linux are published on the [GitHub Releases](https://github.com/x86byte/ent8/releases/tag/v1.0.0) page, along with `SHA256SUMS.txt` for verifying downloads.

## Windows (x86_64)

- `ent8-1.0.0-windows-x86_64-setup.exe`: one-click installer. Installs `ent8_gui.exe`, `ent8.exe`, and the Qt6/VC++ runtime DLLs, creates a Start Menu shortcut (optional desktop shortcut), associates `.ent8proj` project files, and includes an uninstaller.
- `ent8-1.0.0-windows-x86_64-portable.zip`: same Windows build without an installer, shortcuts, or registry entries. Unzip anywhere and run `ent8_gui.exe` (GUI) or `ent8.exe` (CLI).

## Linux (x86_64)

On Linux, `ent8` is a single unified executable containing both the Qt6 desktop GUI and the CLI. Both Linux release packages bundle the required Qt6 shared libraries and platform plugins (no separate Qt6 package installation required), and target host glibc 2.43 and standard desktop base libraries (X11, GL/EGL, dbus, glib, fontconfig, freetype). Build from source on older distributions.

- `ent8-1.0.0-linux-x86_64.deb`: Debian/Ubuntu one-click installer. Double-click it in your package manager or run `sudo apt install ./ent8-1.0.0-linux-x86_64.deb`. Installs to `/opt/ent8`, links `/usr/bin/ent8`, and adds the application menu launcher and icon.
- `ent8-1.0.0-linux-x86_64.tar.gz`: portable archive with no installation required. Extract and run `./ent8` directly:

```sh
tar -xzf ent8-1.0.0-linux-x86_64.tar.gz
cd ent8-1.0.0-linux-x86_64
./ent8
```

Launch the GUI with no arguments (or `--gui [path]`), or pass options or a target PE file (`x64` or `x86`) to run in CLI mode:

```sh
ent8
ent8 --gui target.exe
ent8 target.exe
ent8 --profile balanced -o out.ent8.exe target.exe
```

Note: Linux host builds skip live `GetModuleHandleA` export verification for x64 IAT hiding and conservatively leave x64 IAT entries visible (x86 import hiding works normally).

## Verifying Downloads

On Linux:

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```

On Windows (PowerShell):

```powershell
Get-FileHash -Algorithm SHA256 .\ent8-1.0.0-windows-x86_64-setup.exe
```

Compare the digest against `SHA256SUMS.txt`.

## Building from Source

### Windows

Requirements: Windows 10/11 x64, Visual Studio 2022 or newer (MSVC C++20), CMake 3.20 or newer.

```sh
git clone https://github.com/x86byte/ent8.git
cd ent8
cmake -S . -B build -A x64
cmake --build build --config Release --parallel
```

All dependencies (`Zydis`, `Zycore`, `AsmJit`, `raw_pdb`) are fetched automatically via CMake FetchContent. The CLI binary is written to `build\bin\Release\ent8.exe`.

### Linux

Requirements: Linux x86-64, GCC 12+ or Clang 15+ (C++20), CMake 3.20 or newer, Ninja (or Make), and Git. Install `qt6-base-dev` to include the Qt6 GUI in `build/bin/ent8`, or pass `-DENT8_BUILD_GUI=OFF` for a CLI-only build.

```sh
git clone https://github.com/x86byte/ent8.git
cd ent8
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

To package a Debian/Ubuntu `.deb` from an extracted portable directory or tarball, run `installer/linux/package_deb.sh <tarball-or-dir> <output.deb>`.

## CLI Options

- `--gui [path]`: launch the graphical interface on unified Linux builds (optionally loading `<path>`)
- `-o, --output <path>`: write protected PE to `<path>`
- `--profile <mode>`: `light`, `balanced` (default), or `max`
- `--include-fn <substr>` / `--exclude-fn <substr>`: filter functions by substring (repeatable)
- `--watermark`: use `.ent80`/`.ent81`/`.ent82` section names instead of randomized per-build names
- `-v, --version` / `-h, --help`: version and usage info
