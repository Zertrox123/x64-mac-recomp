# Architecture, Builds, and Verification

Technical reference moved out of the main [README.md](../README.md) to keep the landing page short.

## Steam Depot Recipes

This repository contains **no game files or binaries**. Supply your own legal Steam copy and run these commands in the Steam console (`open steam://open/console`).

### Team Fortress 2 (AppID `440`)

```text
download_depot 440 441
download_depot 440 232251
```

Wait until Steam prints `Depot download complete` for both depots, then build and install.

```sh
./scripts/build_tf2.sh
# Or pass --game-dir "/path/to/Team Fortress 2"
cp -Rc "build/release/Team Fortress 2.app" "/Applications/Team Fortress 2.app"
open -a "Team Fortress 2"
```

### Portal Revolution (AppID `601360`)

```text
download_depot 601360 601361
download_depot 601360 601363
```

Wait until Steam prints `Depot download complete` for both depots, then build and launch.

```sh
./scripts/build_portal_revolution.sh
# Or pass --game-dir "/path/to/Portal Revolution"
open "build/release/Portal Revolution.app"
```

For custom targets, invoke `tools/build64.py` and `tools/package_macos_app.py` directly.

## Interactive CLI Menu

`make` (or `make scan`) opens the launcher menu where you can scan a folder for buildable `.exe` targets, pick a specific `.exe` or folder (drag-and-drop supported), run an existing build from `build/`, or run `make check`.

## Architecture

1. **Frontends and Orchestration** (`tools/peprep64.py`, `tools/elfprep64.py`, `tools/machoprep64.py`, `tools/recomp_exe.py`, `tools/recomp_vst2.py`, `tools/build_release_dmg.py`, `tools/cli.py`, `tools/audit_pe64.py`)
   - Maps 64-bit modules into a unified VA space above macOS ARM64's GPU carveout (`0x7000000000+`, 16 KiB aligned, 16 MiB stride) so guest pointers equal native pointers, and maps 32-bit PE32 / Mach-O `i386` modules into a contiguous 4 GiB arena.
   - `peprep64.py` handles PE32+ and PE32 `.exe`/`.dll`, `.reloc` (`DIR64`/`HIGHLOW`), cross-DLL imports/exports (ordinals, forwarders, delay-load IATs), `.pdata` `RUNTIME_FUNCTION` roots, TLS callbacks and implicit TLS (`gs`/`fs`), and topological `DllMain` init order.
   - `elfprep64.py` and `machoprep64.py` handle Linux `ET_DYN`/`ET_EXEC` (`DT_RELA`/`DT_JMPREL`, Variant II TLS, `COPY`, `IRELATIVE`, `init_array`) and macOS Intel Mach-O `x86_64` (thin and Universal Fat slices, `LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS`, `LC_DATA_IN_CODE`, `__mod_init_func`, `LC_MAIN`).
   - `recomp_exe.py`, `recomp_vst2.py`, `audit_pe64.py`, `package_macos_app.py`, and `build_release_dmg.py` run the full pipeline from `.exe`, folders, `.zip`, `.dmg`, Inno Setup / NSIS installers, Intel `.app`, and VST2 `.vst`/`.dll` plugins with static DRM/anti-cheat pre-flight scanning, Godot `.pck` / `.NET` prep, Audio Unit `.component` bundling, dylib relocation, icon generation, and ad-hoc code signing.

2. **Static x86 and x86-64 to C Lifter** (`tools/x86dec.c`, `tools/x86dec.py`, `tools/lift64.py`, `tools/build64.py`)
   - Decodes raw binary bytes via Capstone (`libx86dec.dylib`, with `objdump -d -M intel` fallback), discovers `call` and RIP-relative `lea` callbacks, `.pdata`/symbol/`data_ptrs` roots, interval-safe resync, and cross-chunk jump closure, and shards across parallel C translation units with SHA-256 object caching.
   - Lifts 8/16/32/64-bit GPRs (with 32-to-64 zero-extension), `[rip + disp]`, `fs`/`gs` TLS/canary/TEB, PIC switch tables, `lock` atomics (`cmpxchg8b`/`16b`, `xadd`, `bt*`), `rep` string ops, 128-bit `imul`/`idiv`, x87 FPU, MMX, SSE through SSE4.2 (`pcmp*`), AVX/AVX2 (gathers, masked load/store, variable shifts, permutes), FMA3, F16C, AES-NI, SHA-NI, PCLMULQDQ, BMI1/BMI2, ADX, and FSGSBASE.

3. **Runtime and Graphics Bridges** (`runtime/`)
   - Core (`cpu64.h`, `runtime64.c`, `main64.c`, `dyn_x86_64.c`) handles exact-VA `mmap`, O(1) dispatch, SysV/Win64/x86-32 calling conventions, TLS/TEB/PEB, crash backtraces, and the dynamic x86-64 fallback interpreter for runtime/JIT code.
   - Windows 64-bit / Engine bridges (`win64_abi.h`, `win32_64.c`, `win32_seh.c`, `win32_crt_extra.c`, `win32_ucrt.c`, `win32_compat.c`, `win32_gdi.c`, `win32_audio.c`, `win32_net.c`, `win32_curl.c`, `win32_schannel.c`, `win32_steam.c`, `win32_eos.c`, `win32_godot.c`, `hostfxr_dotnet64.c`, `mono_bridge64.c`, `vst2_au.c`, `cairo_pango64.c`, `v8_jsc64.c`).
   - Windows 32-bit and legacy macOS 32-bit (`runtime32_shims.c`, `win32_ui32.c`, `ddraw32.c`, `d3d9_32.m`, `mac_legacy32.m`).
   - Graphics (`dxbc_msl.c`, `dxil_msl.c`, `d3dcompiler_reflect.c`, `d3d11_metal.m`, `d3d12_metal.m`, `d3d9_32.m`, `vulkan64.c`, `tools/gen_vulkan64.py`, `opengl64.c`, `tools/gen_opengl64.py`, `sdl2_64.c`, `libc64.c`).

## Verification

```sh
make check
# Or with UndefinedBehaviorSanitizer
CFLAGS="-fsanitize=undefined -fno-sanitize-recover=all" LDFLAGS="-fsanitize=undefined" make check
```

`make check` runs the Python unit test suite (**32 tests**) and twelve end-to-end suites.

- `test-unit` covers lifter semantics (Capstone 32/64-bit, AES-128, PCLMULQDQ, BMI2, SSE4.2, AVX/AVX2/FMA3, leaf GPR promotion, `shld`/`shrd`, `lock bt*`, `pop [rsp+disp]`, MSVC `_setjmp`), PE64/ELF64 prep, Godot/Unity detection, pre-flight scanning, symlink/quoting guards, drop-input resolution, CLI discovery, packaging, and shim generators.
- `test-smoke` Linux ELF64 PIE and `libcalc.so` (128-bit math, switch tables, SSE2, stack canary, callbacks, `stat`, 4 pthreads with `lock inc`).
- `test-vulkan` Linux ELF64 through SDL2 and MoltenVK on Apple Silicon GPU.
- `test-win64` Windows PE32+ `.exe` and `.dll` (`DllMain`, Win64 shadow space, TEB, heap/virtual memory, `QPC`, `GetProcAddress`, Win32 threads, `CRITICAL_SECTION`, TLS, and `.pdata` SEH).
- `test-win32` Windows 32-bit PE32 (`i686`) `.exe` (`stdcall`/`cdecl`, 32-bit arena heap, TEB, TLS, D3D9 SM3/RTT, SEH).
- `test-macho32` Legacy 32-bit macOS Mach-O (`i386`) executable compiled to native ARM64.
- `test-macho64` Intel 64-bit macOS Mach-O (`x86_64`) executable (`__mod_init_func`, CoreFoundation, math, pthreads).
- `test-vst2` Intel `x86_64` VST2 `.vst` plugin recompiled into a native ARM64 Audio Unit (`.component`) and verified through `AudioComponentPlugInInterface`.
- `test-mono` Windows PE64 calling real C# managed code via `runtime/mono_bridge64.c` with bidirectional `InternalCall` callbacks.
- `test-d3d11` Windows PE32+ Direct3D 11 and DXGI on Apple Metal (DXBC SM4.0 to MSL, clear, triangle draw, staging readback).
- `test-d3d12` Windows PE32+ Direct3D 12 and DXGI SwapChain3 on Apple Metal (Graphics/Compute PSO, DXR `TIER_1_1` BLAS, Mesh Shaders `TIER_1`, Fence sync).
- `test-opengl` Windows PE32+ OpenGL, XInput, and math runtime checks.
- `test-v8` V8 via JavaScriptCore, DXBC and SM6 DXIL, DirectInput8 COM, WASAPI/`IAudioClock`, XAudio2.9, `msvcp140.dll`, SEH, DNS, EOS mock, and Win32 compat tests.
