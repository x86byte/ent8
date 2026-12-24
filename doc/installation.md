# Installation

Prebuilt binaries for Windows and Linux are published on the [GitHub Releases](https://github.com/x86byte/ent8/releases/tag/v1.0.0) page, along with `SHA256SUMS.txt` for verifying downloads.

## Windows (x86_64)

- `ent8-1.0.0-windows-x86_64-setup.exe`: one-click installer. Installs `ent8_gui.exe`, `ent8.exe`, and the Qt6/VC++ runtime DLLs, creates a Start Menu shortcut (optional desktop shortcut), associates `.ent8proj` project files, and includes an uninstaller.
- `ent8-1.0.0-windows-x86_64-portable.zip`: same Windows build without an installer, shortcuts, or registry entries. Unzip anywhere and run `ent8_gui.exe` (GUI) or `ent8.exe` (CLI).

## Linux (x86_64)

On Linux, `ent8` is a single unified executable containing both the Qt6 desktop GUI and the CLI. Release binaries are built in an Ubuntu 22.04 (`jammy`) environment against **glibc 2.35**, **GLIBCXX 3.4.29**, **CXXABI 1.3.13**, and **Qt 6.2.4** (verified across all bundled ELF files: `ent8` itself requires `GLIBC 2.34` and the bundled Qt6 libraries require up to `GLIBC 2.35`). This targets Ubuntu 22.04+, Debian 12+, Fedora 36+, Arch, and newer distributions.

All three prebuilt Linux packages bundle the Qt6, ICU, and non-host runtime shared libraries plus X11 (`xcb`) and Wayland platform plugins, using `DT_RUNPATH` (`$ORIGIN`) and a launcher wrapper (`ent8-wrapper.sh`) that sets `LD_LIBRARY_PATH`, `QT_PLUGIN_PATH`, and `QT_QPA_PLATFORM`.

### AppImage (Recommended)

- `ent8-1.0.0-linux-x86_64.AppImage`: self-contained executable (uses the static `type2-runtime` with zstd compression; no `libfuse2` required, no root needed):

```sh
chmod +x ent8-1.0.0-linux-x86_64.AppImage
./ent8-1.0.0-linux-x86_64.AppImage
```

On environments without FUSE (such as minimal containers), run with `--appimage-extract-and-run`.

### Debian / Ubuntu (.deb)

- `ent8-1.0.0-linux-x86_64.deb`: one-click installer declaring all required system library dependencies (`libc6 (>= 2.35)`, `libstdc++6`, `libgcc-s1`, `libgomp1`, `libglib2.0-0t64 | libglib2.0-0`, `libfontconfig1`, `libfreetype6`, `libdbus-1-3`, `libx11-6`, `libx11-xcb1`, `libxcb1`, `libsm6`, `libice6`, `libegl1`, `libgl1`, `libglx0`, `libopengl0`, `libwayland-client0`, `libwayland-cursor0`, `libwayland-egl1`, `zlib1g`). Installs to `/opt/ent8`, symlinks `/usr/bin/ent8 -> /opt/ent8/ent8`, registers the desktop entry and `512x512` icon, and includes `postinst`/`prerm`/`postrm` scripts:

```sh
sudo apt install ./ent8-1.0.0-linux-x86_64.deb
```

### Portable Archive (.tar.gz)

- `ent8-1.0.0-linux-x86_64.tar.gz`: no installation required. Extract and run the `./ent8` wrapper script (not `bin/ent8` directly, though `bin/ent8` also carries `DT_RUNPATH=$ORIGIN/../lib` and `bin/qt.conf`):

```sh
tar -xzf ent8-1.0.0-linux-x86_64.tar.gz
cd ent8-1.0.0-linux-x86_64
./ent8
```

### Flatpak (Build from Manifest)

A Flatpak manifest is provided at `installer/linux/flatpak/io.github.x86byte.ent8.yml` (uses `org.kde.Platform//6.8` and `org.kde.Sdk//6.8`):

```sh
flatpak-builder --user --install --force-clean build-flatpak installer/linux/flatpak/io.github.x86byte.ent8.yml
flatpak run io.github.x86byte.ent8
```

### Running GUI vs CLI on Linux

Launch the GUI with no arguments (or `--gui [path]`), or pass options or a target PE file (`x64` or `x86`) to run in CLI mode:

```sh
ent8
ent8 --gui target.exe
ent8 target.exe
ent8 --profile balanced -o out.ent8.exe target.exe
```

Note: Linux host builds skip live `GetModuleHandleA` export verification for x64 IAT hiding and conservatively leave x64 IAT entries visible (x86 import hiding works normally).

### Troubleshooting (Linux)

- Missing system libraries: run `python3 installer/linux/check_linux_bundle.py <bundle-dir> --binary bin/ent8 --plugin-smoke` (or `ldd` on `bin/ent8` and `plugins/platforms/libqxcb.so`). On Ubuntu/Debian, install `libsm6 libice6 libx11-xcb1 libxcb1 libgomp1 libegl1 libgl1 libglx0 libopengl0 libfontconfig1 libfreetype6 libdbus-1-3 libwayland-client0 libwayland-cursor0 libwayland-egl1`. On Fedora, install `libSM libICE libX11-xcb libxcb libgomp mesa-libEGL mesa-libGL fontconfig freetype dbus-libs wayland-client wayland-cursor wayland-egl`.
- Wayland vs X11: the wrapper automatically selects `QT_QPA_PLATFORM="wayland;xcb"` when `WAYLAND_DISPLAY` is set, and `xcb` when only `DISPLAY` is set. Override manually if needed (e.g., `QT_QPA_PLATFORM=xcb ./ent8` or `QT_QPA_PLATFORM=wayland ./ent8`).
- Plugin diagnostics: run `QT_DEBUG_PLUGINS=1 ./ent8` to inspect Qt platform plugin loading.
- GPU/driver issues: if Mesa/NVIDIA EGL initialization fails on older hardware or VMs, try `QT_QPA_PLATFORM=xcb LIBGL_ALWAYS_SOFTWARE=1 ./ent8`.
- AppImage without FUSE: run `./ent8-1.0.0-linux-x86_64.AppImage --appimage-extract-and-run` (or `--appimage-extract` and run `squashfs-root/AppRun`).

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

Requirements: Linux x86-64, GCC 12+ or Clang 15+ (C++20), CMake 3.20 or newer, Ninja (or Make), and Git. Install `qt6-base-dev` (and `qt6-wayland-dev` for Wayland support) to include the Qt6 GUI in `build/bin/ent8`, or pass `-DENT8_BUILD_GUI=OFF` for a CLI-only build.

```sh
git clone https://github.com/x86byte/ent8.git
cd ent8
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

To verify a packaged Linux bundle (fails on deprecated `DT_RPATH`, missing `$ORIGIN` in `DT_RUNPATH`, unresolved `ldd` entries, symbols above the glibc/GLIBCXX/CXXABI target floor, or Qt plugin load errors):

```sh
python3 installer/linux/check_linux_bundle.py <bundle-dir> --binary bin/ent8 --max-glibc 2.35 --max-glibcxx 3.4.30 --max-cxxabi 1.3.13 --plugin-smoke
```

To build packages from a staged bundle directory:

- `.deb`: `installer/linux/package_deb.sh <bundle-dir> <output.deb>`
- `.AppImage`: `installer/linux/package_appimage.sh <bundle-dir> <runtime-x86_64> <output.AppImage>`

## CLI Options

- `--gui [path]`: launch the graphical interface on unified Linux builds (optionally loading `<path>`)
- `-o, --output <path>`: write protected PE to `<path>`
- `--profile <mode>`: `light`, `balanced` (default), or `max`
- `--include-fn <substr>` / `--exclude-fn <substr>`: filter functions by substring (repeatable)
- `--watermark`: use `.ent80`/`.ent81`/`.ent82` section names instead of randomized per-build names
- `-v, --version` / `-h, --help`: version and usage info
