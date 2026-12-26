#!/usr/bin/env python3
"""Build standalone drag-and-drop x64-mac-recomp.app and x64-mac-recomp.dmg.

Bundles the native ARM64 Cocoa GUI, Python pipeline tools, C/ObjC runtime
sources (including pre-generated Vulkan/OpenGL dispatch tables), Capstone
binary decoder, SDL2/SDL3/MoltenVK runtime frameworks + headers, and
innoextract/7z archive extractors with every non-system dylib relocated inside
Contents/Frameworks so the resulting .app runs with zero Homebrew dependencies.
"""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Set

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
RUNTIME_DIR = os.path.join(REPO_ROOT, "runtime")

ICON_GEN_M = r"""#import <Cocoa/Cocoa.h>

static void writeIconPNG(int px, NSString *outPath) {
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:px
                      pixelsHigh:px
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                     bytesPerRow:0
                    bitsPerPixel:0];
    NSGraphicsContext *ctx = [NSGraphicsContext graphicsContextWithBitmapImageRep:rep];
    [NSGraphicsContext saveGraphicsState];
    [NSGraphicsContext setCurrentContext:ctx];

    CGFloat s = (CGFloat)px;
    CGFloat pad = s * 0.08;
    NSRect card = NSMakeRect(pad, pad, s - 2 * pad, s - 2 * pad);
    NSBezierPath *bg = [NSBezierPath bezierPathWithRoundedRect:card xRadius:s * 0.22 yRadius:s * 0.22];
    [[NSColor whiteColor] setFill];
    [bg fill];

    [[NSColor colorWithSRGBRed:0.86 green:0.86 blue:0.88 alpha:1.0] setStroke];
    [bg setLineWidth:MAX(1.0, s * 0.012)];
    [bg stroke];

    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:s * 0.38 weight:NSFontWeightBold],
        NSForegroundColorAttributeName: [NSColor blackColor],
    };
    NSString *label = @"x64";
    NSSize sz = [label sizeWithAttributes:attrs];
    NSPoint pt = NSMakePoint((s - sz.width) * 0.5, (s - sz.height) * 0.5);
    [label drawAtPoint:pt withAttributes:attrs];

    [NSGraphicsContext restoreGraphicsState];
    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    [png writeToFile:outPath atomically:YES];
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) return 1;
        NSString *dir = [NSString stringWithUTF8String:argv[1]];
        int sizes[][2] = {
            {16, 1}, {16, 2}, {32, 1}, {32, 2},
            {128, 1}, {128, 2}, {256, 1}, {256, 2}, {512, 1}, {512, 2}
        };
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            int pt = sizes[i][0], sc = sizes[i][1];
            NSString *fn = (sc == 1)
                ? [NSString stringWithFormat:@"icon_%dx%d.png", pt, pt]
                : [NSString stringWithFormat:@"icon_%dx%d@2x.png", pt, pt];
            writeIconPNG(pt * sc, [dir stringByAppendingPathComponent:fn]);
        }
    }
    return 0;
}
"""

INFO_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDisplayName</key>
  <string>x64-mac-recomp</string>
  <key>CFBundleExecutable</key>
  <string>x64-mac-recomp</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.x64macrecomp.app</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>x64-mac-recomp</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.1</string>
  <key>CFBundleVersion</key>
  <string>1.0.1</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key>
      <string>Recompilable Binary or Archive</string>
      <key>CFBundleTypeRole</key>
      <string>Viewer</string>
      <key>LSHandlerRank</key>
      <string>Alternate</string>
      <key>CFBundleTypeExtensions</key>
      <array>
        <string>exe</string>
        <string>dll</string>
        <string>vst</string>
        <string>zip</string>
        <string>dmg</string>
      </array>
      <key>LSItemContentTypes</key>
      <array>
        <string>public.folder</string>
        <string>com.apple.application-bundle</string>
        <string>public.unix-executable</string>
        <string>public.zip-archive</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
"""


def run(cmd: List[str]) -> None:
    subprocess.check_call(cmd)


def otool_non_system_deps(path: str) -> List[str]:
    out = subprocess.check_output(["otool", "-L", path], text=True)
    deps: List[str] = []
    for line in out.splitlines()[1:]:
        p = line.strip().split(" (", 1)[0]
        if not p or p.startswith("/usr/lib/") or p.startswith("/System/Library/"):
            continue
        deps.append(p)
    return deps


def otool_rpaths(path: str) -> List[str]:
    out = subprocess.check_output(["otool", "-l", path], text=True)
    rpaths: List[str] = []
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if "cmd LC_RPATH" in line:
            for j in range(i + 1, min(i + 6, len(lines))):
                s = lines[j].strip()
                if s.startswith("path "):
                    rpaths.append(s[5:].split(" (offset", 1)[0])
                    break
    return rpaths


def strip_external_rpaths(path: str) -> None:
    for rp in otool_rpaths(path):
        if rp.startswith(("/opt/homebrew", "/usr/local")):
            subprocess.run(["install_name_tool", "-delete_rpath", rp, path], capture_output=True)


def ensure_generated_inputs() -> None:
    vk_inc = os.path.join(RUNTIME_DIR, "vulkan64_gen.inc")
    if not os.path.isfile(vk_inc):
        run([sys.executable, os.path.join(TOOLS_DIR, "gen_vulkan64.py"), "-o", vk_inc])
    gl_inc = os.path.join(RUNTIME_DIR, "opengl64_gen.inc")
    if not os.path.isfile(gl_inc):
        run([sys.executable, os.path.join(TOOLS_DIR, "gen_opengl64.py"), "-o", gl_inc])

    x86dec_lib = os.path.join(REPO_ROOT, "build", "libx86dec.dylib")
    x86dec_c = os.path.join(TOOLS_DIR, "x86dec.c")
    cap_inc = "/opt/homebrew/opt/capstone/include"
    cap_lib = "/opt/homebrew/opt/capstone/lib"
    if os.path.isdir(cap_inc) and (
        not os.path.isfile(x86dec_lib) or os.path.getmtime(x86dec_c) > os.path.getmtime(x86dec_lib)
    ):
        os.makedirs(os.path.dirname(x86dec_lib), exist_ok=True)
        run([
            "clang", "-O2", "-shared", "-fPIC",
            f"-I{cap_inc}", x86dec_c,
            f"-L{cap_lib}", "-lcapstone",
            f"-Wl,-rpath,{cap_lib}",
            "-o", x86dec_lib,
        ])


def generate_icns(dst_icns: str) -> None:
    with tempfile.TemporaryDirectory(prefix="recomp_icon_") as td:
        src = os.path.join(td, "gen_icon.m")
        exe = os.path.join(td, "gen_icon")
        iconset = os.path.join(td, "AppIcon.iconset")
        os.makedirs(iconset, exist_ok=True)
        with open(src, "w") as f:
            f.write(ICON_GEN_M)
        run(["clang", "-O2", "-fobjc-arc", "-framework", "Cocoa", src, "-o", exe])
        run([exe, iconset])
        run(["iconutil", "-c", "icns", iconset, "-o", dst_icns])


def resolve_dep_path(dep: str, parent: str) -> str:
    if os.path.isfile(dep):
        return os.path.realpath(dep)
    base = os.path.basename(dep)
    search_dirs = [
        os.path.dirname(parent),
        "/opt/homebrew/lib",
        "/opt/homebrew/opt/capstone/lib",
        "/opt/homebrew/opt/boost/lib",
        "/opt/homebrew/opt/xz/lib",
        "/opt/homebrew/opt/sdl2-compat/lib",
        "/opt/homebrew/opt/sdl3/lib",
        "/opt/homebrew/opt/molten-vk/lib",
    ]
    for d in search_dirs:
        cand = os.path.join(d, base)
        if os.path.isfile(cand):
            return os.path.realpath(cand)
    return ""


def bundle_frameworks_and_bins(fw_dir: str, bin_dir: str) -> None:
    os.makedirs(fw_dir, exist_ok=True)
    os.makedirs(bin_dir, exist_ok=True)

    # Seed shared libraries needed by the lifter and compiled target apps.
    seed_dylibs = [
        os.path.join(REPO_ROOT, "build", "libx86dec.dylib"),
        "/opt/homebrew/opt/sdl2-compat/lib/libSDL2-2.0.0.dylib",
        "/opt/homebrew/opt/sdl3/lib/libSDL3.0.dylib",
        "/opt/homebrew/opt/molten-vk/lib/libMoltenVK.dylib",
    ]

    # Bundle archive/installer extractors into Contents/Resources/bin.
    bundled_bins: List[str] = []
    inno_src = shutil.which("innoextract") or "/opt/homebrew/bin/innoextract"
    if os.path.isfile(inno_src):
        inno_dst = os.path.join(bin_dir, "innoextract")
        shutil.copy2(os.path.realpath(inno_src), inno_dst)
        os.chmod(inno_dst, 0o755)
        bundled_bins.append(inno_dst)

    p7z_matches = sorted(glob.glob("/opt/homebrew/Cellar/p7zip/*/lib/p7zip/7z"))
    if p7z_matches:
        p7z_dir = os.path.dirname(p7z_matches[-1])
        for fn in ("7z", "7z.so"):
            sp = os.path.join(p7z_dir, fn)
            if os.path.isfile(sp):
                dp = os.path.join(bin_dir, fn)
                shutil.copy2(sp, dp)
                os.chmod(dp, 0o755)
                bundled_bins.append(dp)

    # Recursively collect all non-system dylib dependencies.
    real_to_base: Dict[str, str] = {}
    alias_links: Dict[str, str] = {}
    queue: List[str] = []

    def enqueue(path: str, parent: str = "") -> None:
        if not path:
            return
        req_base = os.path.basename(path)
        rp = resolve_dep_path(path, parent)
        if not rp:
            return
        real_base = os.path.basename(rp)
        if req_base != real_base:
            alias_links[req_base] = real_base
        if rp not in real_to_base:
            real_to_base[rp] = real_base
            queue.append(rp)

    for s in seed_dylibs:
        if os.path.isfile(s):
            enqueue(s)
    for b in bundled_bins:
        for dep in otool_non_system_deps(b):
            enqueue(dep, b)

    while queue:
        cur = queue.pop(0)
        for dep in otool_non_system_deps(cur):
            enqueue(dep, cur)

    # Symlinks expected by clang (-lSDL2) and sdl2-compat (dlopen libSDL3.dylib).
    if "libSDL2-2.0.0.dylib" in real_to_base.values():
        alias_links["libSDL2-2.0.dylib"] = "libSDL2-2.0.0.dylib"
        alias_links["libSDL2.dylib"] = "libSDL2-2.0.0.dylib"
    if "libSDL3.0.dylib" in real_to_base.values():
        alias_links["libSDL3.dylib"] = "libSDL3.0.dylib"

    # Copy and relocate all dylibs inside Contents/Frameworks.
    for rp, base in sorted(real_to_base.items(), key=lambda kv: kv[1]):
        dst = os.path.join(fw_dir, base)
        shutil.copy2(rp, dst)
        os.chmod(dst, 0o755)
        strip_external_rpaths(dst)
        # libSDL2 uses @rpath so linked binaries work both directly (-Wl,-rpath)
        # and after package_macos_app.py rewrites them into the target .app.
        id_prefix = "@rpath" if base.startswith("libSDL2") else "@loader_path"
        run(["install_name_tool", "-id", f"{id_prefix}/{base}", dst])
        for dep in otool_non_system_deps(dst):
            db = os.path.basename(dep)
            if db == base:
                continue
            target = alias_links.get(db, db)
            if target in real_to_base.values():
                run(["install_name_tool", "-change", dep, f"@loader_path/{target}", dst])
            elif db in real_to_base.values():
                run(["install_name_tool", "-change", dep, f"@loader_path/{db}", dst])

    for alias, target in alias_links.items():
        lp = os.path.join(fw_dir, alias)
        if not os.path.exists(lp) and os.path.exists(os.path.join(fw_dir, target)):
            os.symlink(target, lp)

    # Relocate bundled CLI binaries to look in ../../Frameworks.
    for b in bundled_bins:
        strip_external_rpaths(b)
        for dep in otool_non_system_deps(b):
            db = os.path.basename(dep)
            target = alias_links.get(db, db)
            if target in real_to_base.values():
                run(["install_name_tool", "-change", dep, f"@executable_path/../../Frameworks/{target}", b])
            elif db in real_to_base.values():
                run(["install_name_tool", "-change", dep, f"@executable_path/../../Frameworks/{db}", b])

    # Verify zero Homebrew/usr/local references remain anywhere in the bundle.
    leaked: List[str] = []
    for path in bundled_bins + [os.path.join(fw_dir, b) for b in real_to_base.values()]:
        for dep in otool_non_system_deps(path):
            if dep.startswith(("/opt/homebrew", "/usr/local")):
                leaked.append(f"{os.path.basename(path)} -> {dep}")
        for rp in otool_rpaths(path):
            if rp.startswith(("/opt/homebrew", "/usr/local")):
                leaked.append(f"{os.path.basename(path)} rpath -> {rp}")
    if leaked:
        raise RuntimeError("External dylib references leaked into bundle:\n  " + "\n  ".join(leaked))


def copy_headers(inc_dir: str) -> None:
    os.makedirs(inc_dir, exist_ok=True)
    header_dirs = [
        ("/opt/homebrew/include/SDL2", "SDL2"),
        ("/opt/homebrew/include/vulkan", "vulkan"),
        ("/opt/homebrew/include/vk_video", "vk_video"),
    ]
    for src, name in header_dirs:
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(inc_dir, name), symlinks=False, dirs_exist_ok=True)


def copy_recomp_payload(recomp_dir: str) -> None:
    tools_dst = os.path.join(recomp_dir, "tools")
    rt_dst = os.path.join(recomp_dir, "runtime")
    os.makedirs(tools_dst, exist_ok=True)
    os.makedirs(rt_dst, exist_ok=True)

    for fn in sorted(os.listdir(TOOLS_DIR)):
        if fn.endswith((".py", ".c", ".h")) and fn != "build_release_dmg.py":
            shutil.copy2(os.path.join(TOOLS_DIR, fn), os.path.join(tools_dst, fn))

    for fn in sorted(os.listdir(RUNTIME_DIR)):
        sp = os.path.join(RUNTIME_DIR, fn)
        if os.path.isfile(sp) and not fn.startswith("."):
            shutil.copy2(sp, os.path.join(rt_dst, fn))


def sign_bundle(app_path: str) -> None:
    fw_dir = os.path.join(app_path, "Contents", "Frameworks")
    bin_dir = os.path.join(app_path, "Contents", "Resources", "bin")
    exe = os.path.join(app_path, "Contents", "MacOS", "x64-mac-recomp")

    for d in (fw_dir, bin_dir):
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            p = os.path.join(d, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            run(["codesign", "--force", "--sign", "-", p])
    run(["codesign", "--force", "--sign", "-", exe])
    run(["codesign", "--force", "--deep", "--sign", "-", app_path])
    run(["codesign", "--verify", "--deep", "--strict", app_path])


def build_release(out_dir: str, make_dmg: bool = True) -> None:
    ensure_generated_inputs()
    os.makedirs(out_dir, exist_ok=True)
    app_path = os.path.join(out_dir, "x64-mac-recomp.app")
    if os.path.exists(app_path):
        shutil.rmtree(app_path)

    contents = os.path.join(app_path, "Contents")
    macos_dir = os.path.join(contents, "MacOS")
    res_dir = os.path.join(contents, "Resources")
    fw_dir = os.path.join(contents, "Frameworks")
    bin_dir = os.path.join(res_dir, "bin")
    inc_dir = os.path.join(res_dir, "include")
    recomp_dir = os.path.join(res_dir, "recomp")
    os.makedirs(macos_dir, exist_ok=True)
    os.makedirs(res_dir, exist_ok=True)

    # 1. Compile native ARM64 Cocoa GUI.
    exe = os.path.join(macos_dir, "x64-mac-recomp")
    run([
        "clang", "-O2", "-fobjc-arc", "-Wall", "-Wextra",
        "-framework", "Cocoa",
        os.path.join(TOOLS_DIR, "mac_gui.m"),
        "-o", exe,
    ])

    # 2. Bundle Info.plist + generated Retina AppIcon.icns.
    with open(os.path.join(contents, "Info.plist"), "w") as f:
        f.write(INFO_PLIST)
    generate_icns(os.path.join(res_dir, "AppIcon.icns"))

    # 3. Copy tools, runtime, SDK headers, and relocated Frameworks + extractors.
    copy_recomp_payload(recomp_dir)
    copy_headers(inc_dir)
    bundle_frameworks_and_bins(fw_dir, bin_dir)

    # 4. Ad-hoc sign and strictly verify the standalone .app bundle.
    sign_bundle(app_path)
    print(f"[release] built standalone app -> {app_path}")

    if make_dmg:
        dmg_path = os.path.join(out_dir, "x64-mac-recomp.dmg")
        if os.path.exists(dmg_path):
            os.remove(dmg_path)
        with tempfile.TemporaryDirectory(prefix="recomp_release_dmg_") as stage:
            shutil.copytree(app_path, os.path.join(stage, "x64-mac-recomp.app"), symlinks=True)
            os.symlink("/Applications", os.path.join(stage, "Applications"))
            run([
                "hdiutil", "create",
                "-volname", "x64-mac-recomp",
                "-srcfolder", stage,
                "-ov", "-format", "UDZO",
                dmg_path,
            ])
        sz_mb = os.path.getsize(dmg_path) / (1024 * 1024)
        print(f"[release] built drag-and-drop DMG -> {dmg_path} ({sz_mb:.1f} MB)")


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description="Build standalone x64-mac-recomp.app and .dmg")
    ap.add_argument(
        "--out-dir",
        default=os.path.join(REPO_ROOT, "build", "release"),
        help="Output directory (default: build/release)",
    )
    ap.add_argument("--no-dmg", action="store_true", help="Build .app only without .dmg")
    args = ap.parse_args(argv)
    build_release(os.path.abspath(args.out_dir), make_dmg=not args.no_dmg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
