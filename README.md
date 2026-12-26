# x64-mac-recomp

[![CI](https://github.com/Zertrox123/x64-mac-recomp/actions/workflows/ci.yml/badge.svg)](https://github.com/Zertrox123/x64-mac-recomp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Compatibility Matrix](https://img.shields.io/badge/compatibility-matrix-green.svg)](docs/COMPATIBILITY.md)

Ahead-of-time static **x86 and x86-64 to C to ARM64 macOS** recompiler for Apple Silicon. Turns Windows (PE32+ x64 and PE32 x86 `.exe`/`.dll`), Linux (ELF64/PIE/`.so`), macOS Intel (`x86_64` and legacy `i386`), and VST2 audio plugins into native ARM64 `.app`, `.dmg`, and `.component` bundles with **no Rosetta, no Wine, no JIT, and no virtualization**.

## How to install

Requires macOS on Apple Silicon (M1–M4). Choose one method:

1. **Homebrew (CLI)**

   ```sh
   brew install Zertrox123/tap/x64-mac-recomp
   ```

2. **Standalone app (no Homebrew needed)**

   Download `x64-mac-recomp-v1.0.3-arm64.dmg` (or `.pkg`/`.zip`) from the [latest release](https://github.com/Zertrox123/x64-mac-recomp/releases/latest) and drag `x64-mac-recomp.app` into `/Applications`.

   Because the app is ad-hoc signed, if Gatekeeper blocks the first launch, run `xattr -cr /Applications/x64-mac-recomp.app` or right-click and choose **Open**.

3. **From source**

   Install Xcode Command Line Tools (`xcode-select --install`) and dependencies, then clone and build:

   ```sh
   brew install capstone sdl2 cairo pango molten-vk vulkan-headers lld mono innoextract p7zip
   git clone https://github.com/Zertrox123/x64-mac-recomp.git
   cd x64-mac-recomp
   make
   ```

## Tested Games & Compatibility

See **[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)** for the full list of tested games, engines, CI-verified binary formats, screenshots/GIF demos, and known limitations.

### New in v1.0.0

Three Unity games now go from the main menu to a real match, including private online rooms.

| Lethal Company | Phasmophobia | R.E.P.O. |
| --- | --- | --- |
| ![Lethal Company exterior with volumetric fog](docs/unity_lc_exterior.jpg) | ![Phasmophobia house with flashlight and spirit box](docs/unity_phasmo_house.jpg) | ![R.E.P.O. gameplay](docs/unity_repo_gameplay.jpg) |
| Menus, hosting, landing, volumetric fog, LAN co-op with voice both ways | Menus, options, full contracts, private rooms, voice connection | Menus, tutorial, solo, private online lobby and match |

**Not tested yet.** A second player joining over Steam and a real microphone (tests used recorded audio). These three games still need a manual build with extra modules, so the one-click path is not guaranteed to produce them.

## Quick Start

```sh
make              # Interactive terminal launcher
make gui          # Cocoa GUI at build/x64-mac-recomp.app
make release-dmg  # Standalone zero-Homebrew app + DMG
make dmg EXE="/path/to/Game.exe"
./scripts/build_tf2.sh
./scripts/build_portal_revolution.sh
make check        # 36 unit tests + 12 E2E suites
```

See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for the public game/API matrix, [docs/GUIDES.md](docs/GUIDES.md) for per-format recipes (Windows x64/x86, Linux ELF64, macOS Intel/`i386`, VST2, MacPorts), [docs/DEEP_DIVE.md](docs/DEEP_DIVE.md) for architecture tradeoffs and the benchmark protocol, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for Steam `download_depot` recipes, CLI menu details, module layout, and test suite breakdown.

## In production

Planned games currently being integrated or queued for testing (not yet verified playable):

- **Unity (D3D11):** Content Warning, ULTRAKILL, Mouthwashing, MiSide, Iron Lung, Supermarket Simulator, Schedule I, Outer Wilds, Risk of Rain 2, The Forest, Sons of the Forest
- **Unreal Engine 4/5 (D3D11):** Deep Rock Galactic, Escape the Backrooms, Poppy Playtime Chapter 1, Chained Together
- **Source 1 (D3D9):** Left 4 Dead 2, Black Mesa

## Legal

MIT-licensed clean-room interoperability tool containing **no copyrighted game files, binaries, or proprietary SDKs**. Supply your own legally obtained copies (Steamworks delegates auth to your local native Steam client and never bypasses DRM). Third-party libraries packaged inside `.app`/`.dmg` remain dynamically linked under their own licenses (zlib, LGPL-2.1, FTL/GPL-2.0, MIT/BSD, Apache-2.0). All game, engine, and platform names are trademarks of their respective owners and this project is unofficial.
