#!/usr/bin/env python3
"""Static recompiler: x86_64 VST2 (.dll / .vst) -> native ARM64 Audio Unit (.component).

Accepts a Windows PE64 VST2 .dll or a macOS Intel x86_64 .vst bundle/Mach-O,
statically lifts it into ARM64 C shards, links it with runtime/vst2_au.c into a
native Apple Silicon Audio Unit v2 bundle (.component) with AudioComponents
Info.plist metadata, and ad-hoc signs the resulting bundle.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME_DIR = os.path.join(REPO_ROOT, "runtime")
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")

sys.path.insert(0, TOOLS_DIR)
import build64  # noqa: E402
import gen_opengl64  # noqa: E402
import gen_vulkan64  # noqa: E402
import lift64  # noqa: E402
import machoprep64  # noqa: E402
import peprep64  # noqa: E402
import prep32  # noqa: E402


def resolve_vst2_binary(path: str) -> str:
    """Resolve a .vst macOS bundle directory to its Mach-O executable, or return file path."""
    path = os.path.abspath(path)
    if os.path.isdir(path):
        macos_dir = os.path.join(path, "Contents", "MacOS")
        if os.path.isdir(macos_dir):
            for fn in sorted(os.listdir(macos_dir)):
                fp = os.path.join(macos_dir, fn)
                if os.path.isfile(fp) and os.access(fp, os.X_OK):
                    return fp
        raise FileNotFoundError(f"No executable found inside VST bundle: {path}")
    return path


def _fourcc(s: str, fallback: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9]", "", s)
    if len(clean) < 4:
        clean = (clean + fallback)[:4]
    return clean[:4]


def build_vst2_au(
    input_path: str,
    work_dir: str,
    out_component: str,
    name: str | None = None,
    au_type: str = "aufx",
    subtype: str | None = None,
    manufacturer: str = "Rcmp",
    shards: int = 4,
    jobs: int = 0,
    opt: str = "-O2",
    strict: bool = False,
) -> str:
    bin_path = resolve_vst2_binary(input_path)
    plug_name = name or re.sub(r"\.(dll|vst|dylib|bundle)$", "", os.path.basename(input_path), flags=re.I)
    plug_name = re.sub(r"[^A-Za-z0-9_ -]", "_", plug_name).strip() or "RecompPlugin"
    exec_name = re.sub(r"\s+", "_", plug_name)

    os.makedirs(work_dir, exist_ok=True)
    prep_dir = os.path.join(work_dir, "prep")
    lift_dir = os.path.join(work_dir, "lifted")
    obj_dir = os.path.join(work_dir, "obj")
    os.makedirs(obj_dir, exist_ok=True)

    vk_inc = os.path.join(RUNTIME_DIR, "vulkan64_gen.inc")
    if not os.path.exists(vk_inc):
        gen_vulkan64.generate(gen_vulkan64.DEFAULT_VK_XML, vk_inc)
    gl_inc = os.path.join(RUNTIME_DIR, "opengl64_gen.inc")
    if not os.path.exists(gl_inc):
        gen_opengl64.generate(gl_inc)

    kind = prep32.detect_binary_kind(bin_path)
    if kind == "macho64":
        machoprep64.prepare_macho64_modules([bin_path], prep_dir)
    elif kind == "pe64" or build64.is_pe_file(bin_path):
        peprep64.prepare_pe_modules([bin_path], prep_dir)
    else:
        raise RuntimeError(f"Unsupported VST2 binary kind '{kind}' for {bin_path} (expected PE64 .dll or Mach-O x86_64 .vst)")

    layout_path = os.path.join(prep_dir, "layout.json")
    lifted = lift64.lift_layout(layout_path, lift_dir, shards=shards, strict=strict)

    bundle_inc = os.path.join(os.path.dirname(REPO_ROOT), "include")
    bundle_fw = os.path.join(os.path.dirname(os.path.dirname(REPO_ROOT)), "Frameworks")
    if os.path.isdir(os.path.join(bundle_inc, "SDL2")) and os.path.isdir(bundle_fw):
        sdl_cflags = [f"-I{bundle_inc}", f"-I{os.path.join(bundle_inc, 'SDL2')}"]
        sdl_libs = [f"-L{bundle_fw}", f"-Wl,-rpath,{bundle_fw}", "-lSDL2", "-Wl,-framework,Cocoa"]
    else:
        sdl_cflags = build64.pkg_config_flags("sdl2", "--cflags") or ["-I/opt/homebrew/include", "-I/opt/homebrew/include/SDL2"]
        sdl_libs = build64.pkg_config_flags("sdl2", "--libs") or ["-L/opt/homebrew/lib", "-lSDL2", "-Wl,-framework,Cocoa"]
    extra_cflags = shlex.split(os.environ.get("CFLAGS", ""))
    extra_ldflags = shlex.split(os.environ.get("LDFLAGS", ""))

    inc_flags = [f"-I{RUNTIME_DIR}"]
    if os.path.isdir(bundle_inc):
        inc_flags.append(f"-I{bundle_inc}")
    if os.path.isdir("/opt/homebrew/include"):
        inc_flags.append("-I/opt/homebrew/include")
    base_flags = [
        "-std=gnu11", "-fPIC", "-Wall", "-Wextra",
        "-Wno-unused-label", "-Wno-unused-parameter", "-Wno-unused-variable", "-Wno-parentheses-equality",
    ] + inc_flags + sdl_cflags + extra_cflags
    cflags = [opt] + base_flags
    rt_cflags = ["-O2"] + base_flags

    rt_sources = [
        os.path.join(RUNTIME_DIR, fn)
        for fn in (
            "runtime64.c", "dyn_x86_64.c", "libc64.c", "sdl2_64.c", "vulkan64.c", "opengl64.c",
            "win32_64.c", "win32_seh.c", "win32_crt_extra.c", "win32_steam.c", "win32_eos.c", "win32_net.c", "win32_curl.c",
            "win32_gdi.c", "win32_audio.c", "win32_godot.c", "win32_ucrt.c", "win32_compat.c", "win32_schannel.c", "hostfxr_dotnet64.c",
            "cairo_pango64.c", "v8_jsc64.c", "mono_bridge64.c",
            "dxbc_msl.c", "dxil_msl.c", "d3dcompiler_reflect.c", "d3d11_metal.m", "d3d12_metal.m", "win32_native_mac64.m",
            "vst2_au.c",
        )
    ]
    lifted_sources = [lifted["manifest"]] + lifted["shards"]

    workers = jobs or max(1, os.cpu_count() or 4)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(build64.compile_one, src, obj_dir, rt_cflags, None, True) for src in rt_sources]
        futs += [pool.submit(build64.compile_one, src, obj_dir, cflags, None, False) for src in lifted_sources]
        objs = [f.result() for f in futs]

    comp_dir = os.path.abspath(out_component)
    if not comp_dir.endswith(".component"):
        comp_dir += ".component"
    macos_dir = os.path.join(comp_dir, "Contents", "MacOS")
    res_dir = os.path.join(comp_dir, "Contents", "Resources")
    os.makedirs(macos_dir, exist_ok=True)
    os.makedirs(res_dir, exist_ok=True)

    # Copy prepared .img files alongside the bundle Resources so runtime64 finds them if moved
    with open(layout_path, encoding="utf-8") as f:
        for mod in json.load(f).get("modules", []):
            img_p = mod.get("image_path")
            if img_p and os.path.isfile(img_p):
                shutil.copy2(img_p, os.path.join(res_dir, os.path.basename(img_p)))
    out_bin = os.path.join(macos_dir, exec_name)
    link_cmd = (
        ["clang", "-bundle", "-o", out_bin] + objs + sdl_libs + [
            "-framework", "AudioToolbox", "-framework", "CoreAudio", "-framework", "CoreFoundation",
            "-framework", "Metal", "-framework", "QuartzCore", "-framework", "Foundation",
            "-framework", "CoreGraphics", "-framework", "CoreText", "-framework", "JavaScriptCore", "-framework", "Security",
            "-lcurl", "-lm", "-lpthread", "-ldl",
        ] + extra_ldflags
    )
    subprocess.check_call(link_cmd)

    sub4 = _fourcc(subtype or exec_name, "vst2")
    mfg4 = _fourcc(manufacturer, "Rcmp")
    info = {
        "CFBundleDevelopmentRegion": "English",
        "CFBundleExecutable": exec_name,
        "CFBundleIdentifier": f"com.x64macrecomp.au.{exec_name.lower()}",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": plug_name,
        "CFBundlePackageType": "BNDL",
        "CFBundleSignature": "????",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleVersion": "1",
        "AudioComponents": [{
            "name": f"Recomp: {plug_name}",
            "description": f"Statically recompiled ARM64 Audio Unit from {os.path.basename(input_path)}",
            "factoryFunction": "RecompVST2AUFactory",
            "manufacturer": mfg4,
            "subtype": sub4,
            "type": _fourcc(au_type, "aufx"),
            "version": 65536,
            "sandboxSafe": True,
        }],
    }
    with open(os.path.join(comp_dir, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump(info, f)

    subprocess.check_call(["codesign", "--force", "--sign", "-", "--deep", comp_dir])
    return comp_dir


def main() -> int:
    ap = argparse.ArgumentParser(description="Static recompiler: x86_64 VST2 -> native ARM64 Audio Unit (.component).")
    ap.add_argument("input", help="Path to x86_64 VST2 .dll or macOS .vst bundle")
    ap.add_argument("-w", "--work-dir", required=True, help="Working build directory")
    ap.add_argument("-o", "--output", required=True, help="Output .component bundle path")
    ap.add_argument("--name", help="Display name for the Audio Unit")
    ap.add_argument("--type", default="aufx", help="Audio Unit 4CC type (default: aufx; aumu for synths)")
    ap.add_argument("--subtype", help="Audio Unit 4CC subtype")
    ap.add_argument("--manufacturer", default="Rcmp", help="Audio Unit 4CC manufacturer")
    ap.add_argument("--strict", action="store_true", help="Fail on any unimplemented x86_64 instruction")
    args = ap.parse_args()
    out = build_vst2_au(
        args.input, args.work_dir, args.output,
        name=args.name, au_type=args.type, subtype=args.subtype,
        manufacturer=args.manufacturer, strict=args.strict,
    )
    print(f"recomp_vst2: built native ARM64 Audio Unit -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
