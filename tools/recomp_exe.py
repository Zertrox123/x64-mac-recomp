#!/usr/bin/env python3
"""Universal Windows x86_64 .exe -> native Apple Silicon macOS .app / .dmg builder.

Given a Windows PE32+ (.exe) path — especially any Godot 3.x / 4.x game
(GDScript or C#/.NET, Vulkan Forward+/Mobile or OpenGL Compatibility,
external or embedded .pck) as well as general Windows x86_64 binaries — this
script automatically:
  1. Inspects the PE32+ executable, detects Godot (embedded/external .pck,
     C#/.NET data_*_windows_x86_64/, GDExtensions) and side-by-side native DLLs.
  2. For any Godot 4.x C#/.NET game, reflects its exact GodotSharp.dll ABI to
     generate per-game interop trampolines, patches x64 pure-IL DLLs to ARM64
     (0x8664 -> 0xAA64), enables .NET rollForward, and stages libsteam_api64.dylib
     when Steamworks.NET is present.
  3. Extracts the Windows .exe icon (RT_ICON) into a macOS AppIcon.icns.
  4. Statically recompiles the .exe (+ native guest DLLs) into a native ARM64
     Mach-O binary via tools/build64.py.
  5. Packages a standalone macOS .app bundle and compressed .dmg installer
     (with /Applications drag-and-drop symlink) via tools/package_macos_app.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
RUNTIME_DIR = os.path.join(REPO_ROOT, "runtime")

sys.path.insert(0, TOOLS_DIR)
import audit_pe64  # noqa: E402
import build64  # noqa: E402
import gen_godot_dotnet64  # noqa: E402
import package_macos_app  # noqa: E402
import prep32  # noqa: E402
import recomp_vst2  # noqa: E402

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B

# Windows / runtime DLLs handled by host shims — never lift as guest code.
HOST_SHIMMED_DLLS: Set[str] = {
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "gdi32.dll",
    "advapi32.dll", "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll",
    "version.dll", "winmm.dll", "winmmbase.dll", "bcrypt.dll", "ws2_32.dll", "wsock32.dll",
    "dbghelp.dll", "dbgcore.dll", "winhttp.dll", "wininet.dll", "d3d11.dll", "dxgi.dll",
    "d3d12.dll", "d3d12core.dll", "d3d9.dll", "d2d1.dll", "dxcore.dll", "directml.dll",
    "dstorage.dll", "dstoragecore.dll", "opengl32.dll", "glu32.dll", "vulkan-1.dll", "imm32.dll",
    "dsound.dll", "rpcrt4.dll", "iphlpapi.dll", "hostfxr.dll", "dwmapi.dll", "combase.dll",
    "shcore.dll", "avrt.dll", "crypt32.dll", "ncrypt.dll", "wintrust.dll", "schannel.dll",
    "hid.dll", "dwrite.dll", "wincodec.dll", "uiautomationcore.dll", "uxtheme.dll",
    "psapi.dll", "setupapi.dll", "cfgmgr32.dll", "comdlg32.dll", "comctl32.dll",
    "dinput8.dll", "d3dcompiler_47.dll", "d3dcompiler_43.dll", "d3dcompiler_46.dll",
    "xinput1_4.dll", "xinput1_3.dll", "xinput9_1_0.dll",
    "xaudio2_9.dll", "xaudio2_9redist.dll", "xaudio2_8.dll", "xaudio2_7.dll",
    "x3daudio1_7.dll", "xapofx1_5.dll", "openal32.dll",
    "mfplat.dll", "mfreadwrite.dll", "mf.dll", "mfuuid.dll", "propsys.dll",
    "powrprof.dll", "userenv.dll", "secur32.dll", "netapi32.dll", "mpr.dll",
    "oleacc.dll", "wtsapi32.dll", "dnsapi.dll", "pdh.dll", "wevtapi.dll",
    "normaliz.dll", "msi.dll", "sensapi.dll", "wldap32.dll",
    "nvapi64.dll", "amd_ags_x64.dll", "atiadlxx.dll", "sl.interposer.dll",
    "gfsdk_aftermath_lib.x64.dll", "gfnruntimesdk.dll", "openxr_loader.dll",
    "openimagedenoise.dll", "eossdk-win64-shipping.dll",
    "steam_api64.dll", "steam_api.dll", "mono-2.0-bdwgc.dll", "mono-2.0-sgen.dll", "mono.dll",
    "ucrtbase.dll", "msvcrt.dll", "vcruntime140.dll", "vcruntime140_1.dll",
    "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
    "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll",
    "concrt140.dll", "vcomp140.dll", "coreclr.dll", "clrjit.dll",
    "hostpolicy.dll", "nethost.dll", "mscordaccore.dll", "mscordbi.dll",
    "system.private.corelib.dll",
}

GODOT_REFLECT_CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net{tfm}</TargetFramework>
    <Nullable>disable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
</Project>
"""

GODOT_REFLECT_CS = r"""using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;

static object DescribeType(Type t) {
    if (t == typeof(void)) return new { kind = "void", size = 0, signed = false, hfa = "" };
    if (t.IsPointer || t.IsByRef) return new { kind = "ptr", size = 8, signed = false, hfa = "" };
    if (t.IsFunctionPointer) return new { kind = "fnptr", size = 8, signed = false, hfa = "" };
    if (t == typeof(float)) return new { kind = "float", size = 4, signed = true, hfa = "" };
    if (t == typeof(double)) return new { kind = "double", size = 8, signed = true, hfa = "" };
    if (t == typeof(IntPtr) || t == typeof(UIntPtr)) return new { kind = "ptr", size = 8, signed = false, hfa = "" };
    if (t.IsEnum) t = Enum.GetUnderlyingType(t);
    if (t == typeof(bool) || t == typeof(byte)) return new { kind = "int", size = 1, signed = false, hfa = "" };
    if (t == typeof(sbyte)) return new { kind = "int", size = 1, signed = true, hfa = "" };
    if (t == typeof(ushort) || t == typeof(char)) return new { kind = "int", size = 2, signed = false, hfa = "" };
    if (t == typeof(short)) return new { kind = "int", size = 2, signed = true, hfa = "" };
    if (t == typeof(uint)) return new { kind = "int", size = 4, signed = false, hfa = "" };
    if (t == typeof(int)) return new { kind = "int", size = 4, signed = true, hfa = "" };
    if (t == typeof(ulong)) return new { kind = "int", size = 8, signed = false, hfa = "" };
    if (t == typeof(long)) return new { kind = "int", size = 8, signed = true, hfa = "" };
    if (t.IsValueType) {
        int sz = 0;
        try { sz = Marshal.SizeOf(t); } catch { sz = 8; }
        var flds = t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        string hfa = "";
        if (flds.Length >= 2 && flds.Length <= 4) {
            bool allFloat = true;
            foreach (var f in flds) if (f.FieldType != typeof(float)) { allFloat = false; break; }
            if (allFloat && sz == flds.Length * 4) hfa = "f" + flds.Length;
        }
        return new { kind = "struct", size = sz, signed = false, hfa = hfa };
    }
    return new { kind = "ptr", size = 8, signed = false, hfa = "" };
}

static object DescribeFnPtr(Type t) {
    if (t.IsFunctionPointer) {
        var ret = DescribeType(t.GetFunctionPointerReturnType());
        var parms = new List<object>();
        foreach (var p in t.GetFunctionPointerParameterTypes()) parms.Add(DescribeType(p));
        return new { ret, parms };
    }
    return new { ret = new { kind = "void", size = 0, signed = false, hfa = "" }, parms = new List<object>() };
}

static List<object> DumpStruct(Type st) {
    var list = new List<object>();
    foreach (var f in st.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)) {
        list.Add(new { name = f.Name, type = DescribeFnPtr(f.FieldType) });
    }
    return list;
}

static Type FindTypeByName(Assembly asm, string shortName) {
    foreach (var t in asm.GetTypes()) {
        if (t.Name == shortName) return t;
        foreach (var nt in t.GetNestedTypes(BindingFlags.Public | BindingFlags.NonPublic)) {
            if (nt.Name == shortName) return nt;
        }
    }
    throw new Exception(shortName + " type not found in " + asm.Location);
}

string dllPath = args[0];
string outPath = args[1];
var asm = Assembly.LoadFrom(dllPath);
Type mcType = FindTypeByName(asm, "ManagedCallbacks");
Type ucType = FindTypeByName(asm, "UnmanagedCallbacks");

var payload = new {
    managed_callbacks = new { fields = DumpStruct(mcType) },
    unmanaged_callbacks = new { fields = DumpStruct(ucType) },
};
File.WriteAllText(outPath, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
"""

STEAM_STUB_C = r"""#include <stdint.h>
#include <stdbool.h>
bool SteamAPI_Init(void) { return false; }
bool SteamAPI_InitFlat(char *err) { if (err) err[0] = '\0'; return false; }
bool SteamAPI_RestartAppIfNecessary(uint32_t app_id) { (void)app_id; return false; }
void SteamAPI_Shutdown(void) {}
void SteamAPI_RunCallbacks(void) {}
bool SteamAPI_IsSteamRunning(void) { return false; }
int32_t SteamAPI_GetHSteamPipe(void) { return 0; }
int32_t SteamAPI_GetHSteamUser(void) { return 0; }
int32_t GetHSteamPipe(void) { return 0; }
int32_t GetHSteamUser(void) { return 0; }
"""


@dataclass
class PeInfo:
    path: str
    is_pe64: bool = False
    is_pe32: bool = False
    is_dll: bool = False
    is_managed_il: bool = False
    machine: int = 0
    size_of_image: int = 0
    file_size: int = 0


@dataclass
class ExePlan:
    exe_path: str
    game_root: str
    display_name: str
    slug: str
    is_elf64: bool = False
    is_pe32: bool = False
    is_macho64: bool = False
    is_macho32: bool = False
    is_godot: bool = False
    godot_version: str = ""
    is_unity: bool = False
    unity_backend: str = ""  # "IL2CPP" or "Mono"
    unity_data_dir: Optional[str] = None
    is_unreal: bool = False
    engine_tag: str = ""
    launch_subdir: str = ""
    embedded_pck_offset: Optional[int] = None
    embedded_pck_size: int = 0
    external_pck: Optional[str] = None
    dotnet_src_dir: Optional[str] = None
    guest_dlls: List[str] = field(default_factory=list)
    needs_steam_dylib: bool = False


def is_elf64_x86_64(path: str) -> bool:
    with open(path, "rb") as f:
        hdr = f.read(20)
    return len(hdr) >= 20 and hdr[:4] == b"\x7fELF" and hdr[4] == 2 and struct.unpack_from("<H", hdr, 18)[0] == 62


def inspect_pe(path: str) -> PeInfo:
    info = PeInfo(path=path, file_size=os.path.getsize(path))
    with open(path, "rb") as f:
        head = f.read(4096)
        if len(head) < 0x100 or head[:2] != b"MZ":
            return info
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        if pe_off + 264 > len(head):
            f.seek(pe_off)
            pe_hdr = f.read(264)
        else:
            pe_hdr = head[pe_off : pe_off + 264]
        if len(pe_hdr) < 160 or pe_hdr[:4] != b"PE\x00\x00":
            return info
        machine, _nsec, _ts, _sym, _nsym, _optsz, chars = struct.unpack_from("<HHIIIHH", pe_hdr, 4)
        magic = struct.unpack_from("<H", pe_hdr, 24)[0]
        info.machine = machine
        info.is_dll = bool(chars & 0x2000)
        if machine == IMAGE_FILE_MACHINE_AMD64 and magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC:
            info.is_pe64 = True
            info.size_of_image = struct.unpack_from("<I", pe_hdr, 24 + 56)[0]
            num_rva = struct.unpack_from("<I", pe_hdr, 24 + 108)[0]
            if num_rva > 14 and len(pe_hdr) >= 24 + 112 + 15 * 8:
                clr_rva, clr_sz = struct.unpack_from("<II", pe_hdr, 24 + 112 + 14 * 8)
                info.is_managed_il = clr_rva != 0 and clr_sz != 0
        elif magic == 0x10B:  # PE32 (native i386 or AnyCPU managed DLL)
            info.is_pe32 = (machine == 0x014C)
            info.size_of_image = struct.unpack_from("<I", pe_hdr, 24 + 56)[0]
            num_rva = struct.unpack_from("<I", pe_hdr, 24 + 92)[0]
            if num_rva > 14 and len(pe_hdr) >= 24 + 96 + 15 * 8:
                clr_rva, clr_sz = struct.unpack_from("<II", pe_hdr, 24 + 96 + 14 * 8)
                info.is_managed_il = clr_rva != 0 and clr_sz != 0
    return info


def detect_embedded_pck(exe_path: str) -> Tuple[Optional[int], int]:
    """Detect a Godot embedded PCK appended to the end of an .exe.

    Godot appends: <PCK starting with 'GDPC'> <uint64 pck_size> 'GDPC'.
    Returns (pck_offset, pck_size) or (None, 0).
    """
    sz = os.path.getsize(exe_path)
    if sz < 16:
        return None, 0
    with open(exe_path, "rb") as f:
        f.seek(sz - 12)
        tail = f.read(12)
        if tail[8:12] != b"GDPC":
            return None, 0
        pck_size = struct.unpack_from("<Q", tail, 0)[0]
        if pck_size < 16 or pck_size > sz - 12:
            return None, 0
        off = sz - 12 - pck_size
        f.seek(off)
        if f.read(4) == b"GDPC":
            return off, pck_size
    return None, 0


def clean_display_name(exe_path: str) -> Tuple[str, str]:
    stem = os.path.splitext(os.path.basename(exe_path))[0]
    for suf in (".x86_64", "_x86_64", ".win64", "_win64", ".windows", "-windows", "_x64", ".x64"):
        if stem.lower().endswith(suf):
            stem = stem[: -len(suf)]
            break
    display = stem.replace("_", " ").strip() or "RecompiledApp"
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", display).strip("_").lower() or "app"
    return display, slug


def is_host_shimmed_dll(filename: str) -> bool:
    low = filename.lower()
    if low in HOST_SHIMMED_DLLS:
        return True
    if low.startswith("api-ms-win-") or low.startswith("ext-ms-win-"):
        return True
    return False


def _resolve_unreal_layout(exe_path: str) -> Tuple[str, str, str, bool]:
    """Detect Unreal Engine 4/5 layout from either top-level bootstrapper or Binaries/Win64 exe.

    Returns (real_exe_path, ue_root_dir, launch_subdir, is_unreal).
    """
    exe_abs = os.path.abspath(exe_path)
    parent = os.path.dirname(exe_abs)
    # Case 1: exe is already <Root>/<Proj>/Binaries/Win64/*-Win64-Shipping.exe
    if os.path.basename(parent).lower() == "win64" and os.path.basename(os.path.dirname(parent)).lower() == "binaries":
        proj_dir = os.path.dirname(os.path.dirname(parent))
        ue_root = os.path.dirname(proj_dir)
        if os.path.isdir(os.path.join(ue_root, "Engine")) or os.path.isdir(os.path.join(proj_dir, "Content", "Paks")):
            rel = os.path.relpath(parent, ue_root)
            return exe_abs, ue_root, rel, True
    # Case 2: exe is top-level <Root>/<Proj>.exe bootstrapper alongside Engine/ and <Proj>/Binaries/Win64/
    if os.path.isdir(os.path.join(parent, "Engine")):
        best: Optional[Tuple[int, str, str]] = None
        for entry in sorted(os.listdir(parent)):
            if entry == "Engine":
                continue
            win64 = os.path.join(parent, entry, "Binaries", "Win64")
            if not os.path.isdir(win64):
                continue
            for fn in sorted(os.listdir(win64)):
                low = fn.lower()
                if not low.endswith(".exe") or "crashreport" in low or "unrealcef" in low:
                    continue
                fp = os.path.join(win64, fn)
                if not os.path.isfile(fp):
                    continue
                score = 200 if "shipping" in low else 100
                if best is None or score > best[0]:
                    best = (score, fp, os.path.relpath(win64, parent))
        if best is not None:
            return best[1], parent, best[2], True
    return exe_abs, parent, "", False


def analyze_exe(exe_path: str) -> ExePlan:
    exe_path = os.path.abspath(exe_path)
    if not os.path.isfile(exe_path):
        raise FileNotFoundError(f"Executable not found: {exe_path}")
    exe_path, resolved_root, launch_subdir, is_unreal = _resolve_unreal_layout(exe_path)
    pe = inspect_pe(exe_path)
    bin_kind = prep32.detect_binary_kind(exe_path)
    elf64_ok = (not pe.is_pe64 and not pe.is_pe32) and is_elf64_x86_64(exe_path)
    pe32_ok = pe.is_pe32 and not pe.is_managed_il
    macho64_ok = (bin_kind == "macho64")
    macho32_ok = (bin_kind == "macho32")
    if not pe.is_pe64 and not pe32_ok and not elf64_ok and not macho64_ok and not macho32_ok:
        if pe.is_managed_il:
            raise ValueError(f"{exe_path}: pure-IL .NET executable (run directly with 'dotnet' instead of x86_64 recompilation)")
        raise ValueError(
            f"{exe_path}: expected Windows PE64/PE32, Linux ELF64, or macOS Intel Mach-O executable (got machine=0x{pe.machine:x})"
        )

    game_root = resolved_root
    display, slug = clean_display_name(re.sub(r"[-_]?Win64[-_]?(Shipping|Test|DebugGame)$", "", os.path.splitext(os.path.basename(exe_path))[0], flags=re.I) + ".exe") if is_unreal else clean_display_name(exe_path)
    plan = ExePlan(
        exe_path=exe_path,
        game_root=game_root,
        display_name=display,
        slug=slug,
        is_elf64=elf64_ok,
        is_pe32=pe32_ok,
        is_macho64=macho64_ok,
        is_macho32=macho32_ok,
        is_unreal=is_unreal,
        launch_subdir=launch_subdir,
    )

    # 1. Embedded PCK check
    pck_off, pck_sz = detect_embedded_pck(exe_path)
    if pck_off is not None:
        plan.is_godot = True
        plan.embedded_pck_offset = pck_off
        plan.embedded_pck_size = pck_sz

    # 2. External .pck check (require GDPC magic so non-Godot audio/data .pck files don't trigger Godot mode)
    def _is_godot_pck(path: str) -> bool:
        try:
            with open(path, "rb") as pf:
                return pf.read(4) == b"GDPC"
        except OSError:
            return False

    stem = os.path.splitext(os.path.basename(exe_path))[0]
    cand_pck = os.path.join(game_root, f"{stem}.pck")
    if os.path.isfile(cand_pck) and _is_godot_pck(cand_pck):
        plan.is_godot = True
        plan.external_pck = cand_pck
    else:
        for fn in sorted(os.listdir(game_root)):
            fp = os.path.join(game_root, fn)
            if fn.lower().endswith(".pck") and os.path.isfile(fp) and _is_godot_pck(fp):
                plan.is_godot = True
                plan.external_pck = fp
                break

    # 3. Godot C#/.NET directory check (data_*_windows_x86_64/GodotSharp.dll or sibling GodotSharp.dll)
    for entry in sorted(os.listdir(game_root)):
        full = os.path.join(game_root, entry)
        if os.path.isdir(full) and os.path.isfile(os.path.join(full, "GodotSharp.dll")):
            plan.is_godot = True
            plan.dotnet_src_dir = full
            break
    if not plan.dotnet_src_dir and os.path.isfile(os.path.join(game_root, "GodotSharp.dll")):
        plan.is_godot = True
        plan.dotnet_src_dir = game_root

    # 4. Godot signature probe inside PE (handles console/headless or custom-named PCK)
    if not plan.is_godot:
        with open(exe_path, "rb") as f:
            chunk = f.read(min(pe.file_size, 32 * 1024 * 1024))
        if b"Godot Engine" in chunk or b"godot_main" in chunk or b"GodotSharp" in chunk:
            plan.is_godot = True
        m = re.search(rb"Godot Engine v([0-9]+\.[0-9]+(?:\.[0-9]+)?)", chunk)
        if m:
            plan.godot_version = m.group(1).decode("ascii", errors="ignore")
    else:
        with open(exe_path, "rb") as f:
            chunk = f.read(min(pe.file_size, 32 * 1024 * 1024))
        m = re.search(rb"Godot Engine v([0-9]+\.[0-9]+(?:\.[0-9]+)?)", chunk)
        if m:
            plan.godot_version = m.group(1).decode("ascii", errors="ignore")

    # 4b. Unity (IL2CPP / Mono) detection: UnityPlayer.dll, GameAssembly.dll, MonoBleedingEdge/, *_Data/
    unity_player = os.path.join(game_root, "UnityPlayer.dll")
    game_asm = os.path.join(game_root, "GameAssembly.dll")
    mono_dir = os.path.join(game_root, "MonoBleedingEdge")
    cand_data = os.path.join(game_root, f"{stem}_Data")
    if not os.path.isdir(cand_data):
        cand_data = ""
        for entry in sorted(os.listdir(game_root)):
            full = os.path.join(game_root, entry)
            if entry.lower().endswith("_data") and os.path.isdir(full):
                if (
                    os.path.isfile(os.path.join(full, "globalgamemanagers"))
                    or os.path.isfile(os.path.join(full, "data.unity3d"))
                    or os.path.isdir(os.path.join(full, "il2cpp_data"))
                    or os.path.isdir(os.path.join(full, "Managed"))
                ):
                    cand_data = full
                    break
    if os.path.isfile(unity_player) or os.path.isfile(game_asm) or cand_data:
        plan.is_unity = True
        if cand_data:
            plan.unity_data_dir = cand_data
        if os.path.isfile(game_asm) or (cand_data and os.path.isdir(os.path.join(cand_data, "il2cpp_data"))):
            plan.unity_backend = "IL2CPP"
        elif os.path.isdir(mono_dir) or (cand_data and os.path.isdir(os.path.join(cand_data, "Managed"))):
            plan.unity_backend = "Mono"
        else:
            plan.unity_backend = "Native"

    # 4c. Additional engine detection (GameMaker, RPG Maker / NW.js, Love2D, Ren'Py)
    if not plan.is_godot and not plan.is_unity and not plan.is_unreal:
        if os.path.isfile(os.path.join(game_root, "data.win")) or os.path.isfile(os.path.join(game_root, "game.unx")):
            plan.engine_tag = "GameMaker"
        elif os.path.isfile(os.path.join(game_root, "www", "js", "rpg_core.js")) or os.path.isfile(os.path.join(game_root, "js", "rmmz_core.js")):
            plan.engine_tag = "RPG Maker / NW.js"
        elif os.path.isfile(os.path.join(game_root, "love.dll")):
            plan.engine_tag = "Love2D"
        elif os.path.isdir(os.path.join(game_root, "renpy")):
            plan.engine_tag = "Ren'Py"

    # 5. Discover native x86_64 side-by-side guest DLLs (GDExtensions, UnityPlayer/GameAssembly, UE Binaries/Win64, game logic DLLs)
    exe_dir = os.path.dirname(exe_path)
    scan_dirs = [exe_dir]
    if game_root != exe_dir:
        scan_dirs.append(game_root)
    for sub in ("bin", os.path.join("bin", "win64"), os.path.join("bin", "x64")):
        sd = os.path.join(game_root, sub)
        if os.path.isdir(sd):
            scan_dirs.append(sd)
    # Source mod DLLs live under <mod>/bin/{win64,x64} (or <mod>/bin{,/x86,/win32} for PE32)
    for entry in sorted(os.listdir(game_root)):
        subs = (
            (os.path.join(entry, "bin"), os.path.join(entry, "bin", "x86"), os.path.join(entry, "bin", "win32"))
            if plan.is_pe32
            else (os.path.join(entry, "bin", "win64"), os.path.join(entry, "bin", "x64"))
        )
        for sub in subs:
            sd = os.path.join(game_root, sub)
            if os.path.isdir(sd):
                scan_dirs.append(sd)
    if plan.is_unreal:
        for dp, _, fns in os.walk(game_root):
            rel_low = os.path.relpath(dp, game_root).replace("\\", "/").lower()
            if "win32" in rel_low or ("x86" in rel_low and "x86_64" not in rel_low) or "cef3" in rel_low.split("/"):
                continue
            if (
                rel_low.startswith("engine/binaries/thirdparty/")
                or rel_low.endswith("/binaries/win64")
                or rel_low == "engine/binaries/win64"
            ) and any(fn.lower().endswith(".dll") for fn in fns):
                scan_dirs.append(dp)
    if plan.is_unity:
        mono_emb = os.path.join(game_root, "MonoBleedingEdge", "EmbedRuntime")
        if os.path.isdir(mono_emb):
            scan_dirs.append(mono_emb)
        if plan.unity_data_dir:
            plug_root = os.path.join(plan.unity_data_dir, "Plugins")
            if os.path.isdir(plug_root):
                for dp, _, fns in os.walk(plug_root):
                    rel_low = os.path.relpath(dp, plug_root).replace("\\", "/").lower()
                    if "x86" in rel_low and "x86_64" not in rel_low:
                        continue
                    if any(fn.lower().endswith(".dll") for fn in fns):
                        scan_dirs.append(dp)

    seen_dlls: Set[str] = set()
    for d in scan_dirs:
        for fn in sorted(os.listdir(d)):
            if not fn.lower().endswith(".dll"):
                continue
            low = fn.lower()
            if low == "steam_api64.dll":
                plan.needs_steam_dylib = True
            if is_host_shimmed_dll(fn) or low in seen_dlls or low in ("libcef.dll", "chrome_elf.dll"):
                continue
            full = os.path.join(d, fn)
            if not os.path.isfile(full):
                continue
            dinfo = inspect_pe(full)
            arch_ok = dinfo.is_pe32 if plan.is_pe32 else dinfo.is_pe64
            if arch_ok and not dinfo.is_managed_il:
                plan.guest_dlls.append(full)
                seen_dlls.add(low)

    if plan.dotnet_src_dir:
        for fn in os.listdir(plan.dotnet_src_dir):
            if "steamworks" in fn.lower() or fn.lower() == "steam_api64.dll":
                plan.needs_steam_dylib = True

    return plan


def find_dotnet_root() -> Optional[str]:
    candidates = [
        os.environ.get("DOTNET_ROOT", ""),
        "/opt/homebrew/opt/dotnet@9/libexec",
        "/opt/homebrew/opt/dotnet/libexec",
        "/usr/local/share/dotnet",
        os.path.expanduser("~/.dotnet"),
    ]
    for root in candidates:
        if not root or not os.path.isdir(root):
            continue
        fxr = os.path.join(root, "host", "fxr")
        shared = os.path.join(root, "shared", "Microsoft.NETCore.App")
        if os.path.isdir(fxr) and os.path.isdir(shared):
            return root
    return None


def find_dotnet_sdk_major(dotnet_root: str) -> str:
    sdk_dir = os.path.join(dotnet_root, "sdk")
    if os.path.isdir(sdk_dir):
        vers = sorted(d for d in os.listdir(sdk_dir) if d and d[0].isdigit())
        if vers:
            return vers[-1].split(".")[0] + ".0"
    return "9.0"


def patch_il_machine_to_arm64(dll_path: str) -> bool:
    """Patch a pure-IL managed assembly tagged AMD64 (0x8664) -> ARM64 (0xAA64)."""
    info = inspect_pe(dll_path)
    if not (info.is_managed_il and info.machine == IMAGE_FILE_MACHINE_AMD64):
        return False
    with open(dll_path, "r+b") as f:
        f.seek(0x3C)
        pe_off = struct.unpack("<I", f.read(4))[0]
        f.seek(pe_off + 4)
        cur = struct.unpack("<H", f.read(2))[0]
        if cur != IMAGE_FILE_MACHINE_AMD64:
            return False
        f.seek(pe_off + 4)
        f.write(struct.pack("<H", IMAGE_FILE_MACHINE_ARM64))
    return True


def stage_steam_dylib(dst_dir: str) -> None:
    steam_candidates = [
        os.path.expanduser(
            "~/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/"
            "Frameworks/Steam Helper.app/Contents/MacOS/libsteam_api.dylib"
        ),
    ]
    dst_a = os.path.join(dst_dir, "libsteam_api64.dylib")
    dst_b = os.path.join(dst_dir, "steam_api64.dylib")
    for cand in steam_candidates:
        if os.path.isfile(cand):
            shutil.copy2(cand, dst_a)
            shutil.copy2(cand, dst_b)
            return
    # Fallback: compile a clean offline ARM64 Steam stub dylib on the fly.
    with tempfile.TemporaryDirectory(prefix="steam_stub_") as tmp:
        src = os.path.join(tmp, "steam_stub.c")
        with open(src, "w", encoding="utf-8") as f:
            f.write(STEAM_STUB_C)
        subprocess.check_call(
            ["clang", "-O2", "-shared", "-install_name", "@loader_path/libsteam_api64.dylib", src, "-o", dst_a]
        )
        shutil.copy2(dst_a, dst_b)


def reflect_godot_dotnet_abi(godot_sharp_dll: str, work_dir: str, dotnet_root: str) -> Optional[str]:
    """Reflect GodotSharp.dll to emit a game-specific hostfxr_dotnet_gen.inc."""
    dotnet_bin = os.path.join(dotnet_root, "dotnet")
    if not os.path.isfile(dotnet_bin):
        dotnet_bin = shutil.which("dotnet") or ""
    if not dotnet_bin or not os.path.isdir(os.path.join(dotnet_root, "sdk")):
        return None

    h = hashlib.sha256(open(godot_sharp_dll, "rb").read()).hexdigest()[:16]
    inc_dir = os.path.join(work_dir, "inc")
    os.makedirs(inc_dir, exist_ok=True)
    inc_out = os.path.join(inc_dir, "hostfxr_dotnet_gen.inc")
    stamp = os.path.join(inc_dir, f"abi_{h}.json")
    if os.path.isfile(inc_out) and os.path.isfile(stamp):
        return inc_dir

    proj_dir = os.path.join(work_dir, "reflect_godot")
    os.makedirs(proj_dir, exist_ok=True)
    tfm = find_dotnet_sdk_major(dotnet_root)
    with open(os.path.join(proj_dir, "ReflectGodot.csproj"), "w", encoding="utf-8") as f:
        f.write(GODOT_REFLECT_CSPROJ.format(tfm=tfm))
    with open(os.path.join(proj_dir, "Program.cs"), "w", encoding="utf-8") as f:
        f.write(GODOT_REFLECT_CS)

    env = dict(os.environ)
    env["DOTNET_ROOT"] = dotnet_root
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    r = subprocess.run(
        [dotnet_bin, "run", "--project", proj_dir, "-c", "Release", "--", godot_sharp_dll, stamp],
        env=env,
        capture_output=True,
        text=True,
    )
    if r.returncode != 0 or not os.path.isfile(stamp):
        print(
            f"recomp_exe: warning: GodotSharp.dll reflection failed (falling back to built-in ABI): "
            f"{(r.stderr or r.stdout).strip()[:200]}",
            file=sys.stderr,
        )
        return None
    gen_godot_dotnet64.generate(stamp, inc_out)
    print(f"recomp_exe: generated per-game Godot .NET ABI -> {inc_out}")
    return inc_dir


def find_dotnet_runtime_version(dotnet_root: str) -> Tuple[str, Set[str]]:
    shared = os.path.join(dotnet_root, "shared", "Microsoft.NETCore.App")
    vers = sorted(
        (d for d in os.listdir(shared) if d and d[0].isdigit() and os.path.isdir(os.path.join(shared, d))),
        key=lambda v: [int(x) for x in re.findall(r"\d+", v)],
    )
    if not vers:
        return "9.0.0", set()
    ver = vers[-1]
    vdir = os.path.join(shared, ver)
    bcl = {fn.lower() for fn in os.listdir(vdir) if fn.lower().endswith(".dll")}
    return ver, bcl


def prepare_godot_dotnet(plan: ExePlan, work_dir: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Stage ARM64 managed assemblies + runtimeconfig and generate per-game ABI inc.

    Returns (dotnet_stage_dir, dotnet_root, extra_inc_dir).
    """
    if not plan.dotnet_src_dir:
        return None, None, None
    dotnet_root = find_dotnet_root()
    if not dotnet_root:
        raise RuntimeError(
            "Godot C#/.NET game detected, but ARM64 .NET runtime was not found. "
            "Install it via: brew install dotnet@9"
        )

    rt_ver, bcl_dlls = find_dotnet_runtime_version(dotnet_root)
    dst = os.path.join(work_dir, "dotnet_arm64")
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst, exist_ok=True)
    patched = []
    for fn in sorted(os.listdir(plan.dotnet_src_dir)):
        src = os.path.join(plan.dotnet_src_dir, fn)
        if not os.path.isfile(src):
            continue
        low = fn.lower()
        if low.endswith(".dll"):
            # Skip Windows self-contained BCL DLLs so native macOS ARM64 Microsoft.NETCore.App provides them.
            if low in bcl_dlls or (low.startswith("system.") and low not in ("system.io.hashing.dll",)):
                continue
            info = inspect_pe(src)
            if not info.is_managed_il:
                continue  # skip Windows x64 native hostfxr.dll / coreclr.dll / etc.
            out_f = os.path.join(dst, fn)
            shutil.copy2(src, out_f)
            if patch_il_machine_to_arm64(out_f):
                patched.append(fn)
        elif low.endswith(".runtimeconfig.json") or low.endswith(".deps.json"):
            stem = fn[: -len(".runtimeconfig.json")] if low.endswith(".runtimeconfig.json") else fn[: -len(".deps.json")]
            out_f = os.path.join(dst, f"{stem}.runtimeconfig.json")
            tfm = "net" + ".".join(rt_ver.split(".")[:2])
            cfg = {
                "runtimeOptions": {
                    "tfm": tfm,
                    "rollForward": "LatestMajor",
                    "framework": {"name": "Microsoft.NETCore.App", "version": rt_ver},
                }
            }
            with open(out_f, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
        elif low.endswith(".pdb"):
            shutil.copy2(src, os.path.join(dst, fn))

    if patched:
        print(f"recomp_exe: patched x64 pure-IL assemblies to ARM64: {', '.join(patched)}")
    if plan.needs_steam_dylib:
        stage_steam_dylib(dst)

    gs_dll = os.path.join(dst, "GodotSharp.dll")
    extra_inc = reflect_godot_dotnet_abi(gs_dll, work_dir, dotnet_root) if os.path.isfile(gs_dll) else None
    return dst, dotnet_root, extra_inc


def extract_exe_icon(exe_path: str, work_dir: str) -> Optional[str]:
    """Extract the highest-resolution RT_ICON from a PE32+ executable into AppIcon.icns."""
    try:
        with open(exe_path, "rb") as f:
            raw = f.read()
        if len(raw) < 0x100 or raw[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        if raw[pe_off : pe_off + 4] != b"PE\x00\x00":
            return None
        _mach, nsec, _ts, _sym, _nsym, opt_sz, _ch = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", raw, opt_off)[0]
        dd_off = opt_off + (112 if magic == 0x20B else 96)
        rsrc_rva, rsrc_sz = struct.unpack_from("<II", raw, dd_off + 2 * 8)
        if not rsrc_rva or not rsrc_sz:
            return None

        sections = []
        sec_off = opt_off + opt_sz
        for i in range(nsec):
            _, vsize, vaddr, raw_sz, raw_ptr, _, _, _, _, _ = struct.unpack_from(
                "<8sIIIIIIHHI", raw, sec_off + i * 40
            )
            sections.append((vaddr, max(vsize, raw_sz), raw_ptr, raw_sz))

        def rva_to_off(rva: int) -> Optional[int]:
            for vaddr, span, raw_ptr, raw_sz in sections:
                if vaddr <= rva < vaddr + span:
                    d = rva - vaddr
                    return (raw_ptr + d) if d < raw_sz else None
            return None

        rsrc_base = rva_to_off(rsrc_rva)
        if rsrc_base is None:
            return None

        def read_dir(off: int) -> List[Tuple[int, int]]:
            if off + 16 > len(raw):
                return []
            _, _, _, _, n_named, n_id = struct.unpack_from("<IIHHHH", raw, off)
            entries = []
            for i in range(n_named + n_id):
                eoff = off + 16 + i * 8
                if eoff + 8 > len(raw):
                    break
                name_id, data_off = struct.unpack_from("<II", raw, eoff)
                entries.append((name_id, data_off))
            return entries

        icons: List[bytes] = []
        for tid, toff in read_dir(rsrc_base):
            if tid != 3 or not (toff & 0x80000000):  # RT_ICON = 3
                continue
            for _iid, ioff in read_dir(rsrc_base + (toff & 0x7FFFFFFF)):
                if not (ioff & 0x80000000):
                    continue
                for _lid, loff in read_dir(rsrc_base + (ioff & 0x7FFFFFFF)):
                    if loff & 0x80000000:
                        continue
                    de = rsrc_base + loff
                    if de + 16 > len(raw):
                        continue
                    drva, dsz, _, _ = struct.unpack_from("<IIII", raw, de)
                    doff = rva_to_off(drva)
                    if doff is not None and doff + dsz <= len(raw) and dsz >= 40:
                        icons.append(raw[doff : doff + dsz])

        if not icons:
            return None

        # Prefer PNG-encoded 256x256 icon, otherwise wrap largest DIB icon in a 1-entry .ico.
        png_icons = [b for b in icons if b[:8] == b"\x89PNG\r\n\x1a\n"]
        icon_src = os.path.join(work_dir, "icon_src.png")
        if png_icons:
            best = max(png_icons, key=len)
            with open(icon_src, "wb") as f:
                f.write(best)
        else:
            best = max(icons, key=len)
            w = struct.unpack_from("<i", best, 4)[0]
            h = abs(struct.unpack_from("<i", best, 8)[0]) // 2
            bpp = struct.unpack_from("<H", best, 14)[0]
            ico_path = os.path.join(work_dir, "icon_src.ico")
            hdr = struct.pack("<HHH", 0, 1, 1)
            entry = struct.pack("<BBBBHHII", w & 0xFF, h & 0xFF, 0, 0, 1, bpp, len(best), 22)
            with open(ico_path, "wb") as f:
                f.write(hdr + entry + best)
            subprocess.check_call(["sips", "-s", "format", "png", ico_path, "--out", icon_src],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        iconset = os.path.join(work_dir, "AppIcon.iconset")
        if os.path.exists(iconset):
            shutil.rmtree(iconset)
        os.makedirs(iconset, exist_ok=True)
        for sz in (16, 32, 64, 128, 256, 512):
            for scale in (1, 2):
                px = sz * scale
                if px > 1024:
                    continue
                suf = f"@{scale}x" if scale > 1 else ""
                out_png = os.path.join(iconset, f"icon_{sz}x{sz}{suf}.png")
                subprocess.check_call(
                    ["sips", "-z", str(px), str(px), icon_src, "--out", out_png],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        icns = os.path.join(work_dir, "AppIcon.icns")
        subprocess.check_call(["iconutil", "-c", "icns", iconset, "-o", icns],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return icns if os.path.isfile(icns) else None
    except Exception:
        return None


def stage_game_dir(plan: ExePlan, work_dir: str) -> str:
    """Create a lean staging directory for .app/.dmg bundling (avoids shipping unused 100MB+ Windows EXEs)."""
    stage = os.path.join(work_dir, "game_stage")
    if os.path.exists(stage):
        shutil.rmtree(stage)
    os.makedirs(stage, exist_ok=True)

    exe_name = os.path.basename(plan.exe_path)
    exe_stem = os.path.splitext(exe_name)[0]

    skip: Set[str] = set()
    # Guard against infinite recursion if work_dir lives inside game_root.
    real_root = os.path.realpath(plan.game_root)
    real_work = os.path.realpath(work_dir)
    if real_work.startswith(real_root + os.sep):
        skip.add(os.path.normpath(os.path.relpath(real_work, real_root)))

    if plan.is_godot:
        skip.add(exe_name)
        if plan.dotnet_src_dir and os.path.dirname(plan.dotnet_src_dir) == plan.game_root:
            skip.add(os.path.basename(plan.dotnet_src_dir))
        for gdll in plan.guest_dlls:
            try:
                skip.add(os.path.relpath(gdll, plan.game_root))
            except ValueError:
                pass
        package_macos_app.clone_tree_deref(plan.game_root, stage, skip, allow_external=False)

        # Create 0-byte .exe placeholder so GetModuleFileNameW / FileAccess::exists probes succeed.
        open(os.path.join(stage, exe_name), "wb").close()

        # If PCK was embedded inside the Windows .exe, extract it as <exe_stem>.pck.
        if plan.embedded_pck_offset is not None and plan.embedded_pck_size > 0:
            pck_dst = os.path.join(stage, f"{exe_stem}.pck")
            if not os.path.exists(pck_dst):
                with open(plan.exe_path, "rb") as src_f, open(pck_dst, "wb") as dst_f:
                    src_f.seek(plan.embedded_pck_offset)
                    rem = plan.embedded_pck_size
                    while rem > 0:
                        buf = src_f.read(min(rem, 4 * 1024 * 1024))
                        if not buf:
                            break
                        dst_f.write(buf)
                        rem -= len(buf)
                print(
                    f"recomp_exe: extracted embedded Godot PCK ({plan.embedded_pck_size // (1024 * 1024)} MiB) -> {pck_dst}"
                )

        # Keep tiny placeholders in data_*_windows_x86_64/ for Godot .NET presence checks.
        if plan.dotnet_src_dir and os.path.dirname(plan.dotnet_src_dir) == plan.game_root:
            drel = os.path.basename(plan.dotnet_src_dir)
            dstage = os.path.join(stage, drel)
            os.makedirs(dstage, exist_ok=True)
            open(os.path.join(dstage, "hostfxr.dll"), "wb").close()
            for fn in os.listdir(plan.dotnet_src_dir):
                for suf in (".runtimeconfig.json", ".deps.json"):
                    if fn.endswith(suf):
                        base_dll = fn[: -len(suf)] + ".dll"
                        open(os.path.join(dstage, base_dll), "wb").close()
        return stage

    # General Windows .exe: clone the whole game directory so embedded resources / sibling files stay accessible.
    package_macos_app.clone_tree_deref(plan.game_root, stage, skip, allow_external=False)
    return stage


def choose_build_params(pe_paths: List[str], shards: int, opt: str) -> Tuple[int, str]:
    total_mb = sum(os.path.getsize(p) for p in pe_paths) / (1024 * 1024)
    if shards <= 0:
        if total_mb >= 40:
            shards = 64
        elif total_mb >= 10:
            shards = 24
        else:
            shards = 8
    if not opt:
        opt = "-O1" if total_mb >= 15 else "-O2"
    return shards, opt


def write_run_script(
    work_dir: str,
    out_bin: str,
    game_dir: str,
    dotnet_dir: Optional[str],
    dotnet_root: Optional[str],
    launch_subdir: str = "",
) -> str:
    sh_path = os.path.join(work_dir, "run.sh")
    cwd = os.path.join(game_dir, launch_subdir) if launch_subdir else game_dir
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"export ELF64_WIN_ROOT={shlex.quote(game_dir)}",
        f"export ELF64_IMG_DIR={shlex.quote(os.path.join(work_dir, 'prep'))}",
    ]
    if dotnet_dir:
        lines.append(f"export ELF64_DOTNET_DIR={shlex.quote(dotnet_dir)}")
        lines.append(f"export DYLD_FALLBACK_LIBRARY_PATH={shlex.quote(f'{dotnet_dir}:/opt/homebrew/lib')}")
    if dotnet_root:
        lines.append(f"export DOTNET_ROOT={shlex.quote(dotnet_root)}")
    lines.append(f"cd {shlex.quote(cwd)}")
    lines.append(f'exec {shlex.quote(out_bin)} "$@"')
    with open(sh_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(sh_path, 0o755)
    return sh_path


def _default_work_base() -> str:
    # Avoid writing build caches inside a read-only .app bundle (e.g. /Applications/x64-mac-recomp.app)
    if ".app/Contents/" in REPO_ROOT or not os.access(REPO_ROOT, os.W_OK):
        return os.path.join(tempfile.gettempdir(), "x64_mac_recomp_work")
    return os.path.join(REPO_ROOT, "build")


def _find_helper_tool(name: str) -> Optional[str]:
    bundle_bin = os.path.join(os.path.dirname(REPO_ROOT), "bin", name)
    if os.path.isfile(bundle_bin) and os.access(bundle_bin, os.X_OK):
        return bundle_bin
    for cand in (shutil.which(name), f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _is_installer_exe(path: str) -> Optional[str]:
    """Detect Inno Setup or NSIS installer .exe by signature without running it."""
    try:
        with open(path, "rb") as f:
            head = f.read(2 * 1024 * 1024)
    except OSError:
        return None
    if b"Inno Setup Setup Data" in head or b"Inno Setup Messages" in head:
        return "inno"
    if b"NullsoftInst" in head or b"Nullsoft.NSIS" in head:
        return "nsis"
    return None


def _pick_primary_binary(root_dir: str) -> str:
    """Pick the primary executable inside an extracted archive/installer or dropped folder."""
    skip_words = (
        "unins", "setup", "redist", "vcredist", "dxsetup",
        "crashhandler", "unitycrashhandler", "crashreport", "unrealcef",
        "helper", "updater",
    )
    cands: List[Tuple[int, str]] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        rel = os.path.relpath(dirpath, root_dir)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        if depth > 3:
            dirnames[:] = []
            continue
        keep_dirs: List[str] = []
        for dn in sorted(dirnames):
            dlow = dn.lower()
            if dn == "__MACOSX" or dn.startswith("."):
                continue
            dp = os.path.join(dirpath, dn)
            if dlow.endswith(".app"):
                cands.append((95 - depth * 10, dp))
                continue
            if dlow.endswith(".vst"):
                cands.append((90 - depth * 10, dp))
                continue
            keep_dirs.append(dn)
        dirnames[:] = keep_dirs
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            low = fn.lower()
            if any(w in low for w in skip_words):
                continue
            if low.endswith(".exe"):
                try:
                    sz = os.path.getsize(fp)
                except OSError:
                    continue
                score = 100 - depth * 15 + (20 if sz > 256 * 1024 else 0)
                cands.append((score, fp))
    if not cands:
        for dirpath, dirnames, filenames in os.walk(root_dir):
            rel = os.path.relpath(dirpath, root_dir)
            depth = 0 if rel == "." else rel.count(os.sep) + 1
            if depth > 2:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in sorted(dirnames) if d != "__MACOSX" and not d.startswith(".")]
            for fn in sorted(filenames):
                fp = os.path.join(dirpath, fn)
                if os.path.isfile(fp) and prep32.detect_binary_kind(fp) in ("macho64", "macho32", "elf64"):
                    return fp
        raise FileNotFoundError(f"No supported executable found inside {root_dir}")
    cands.sort(key=lambda x: (-x[0], x[1]))
    return cands[0][1]


def resolve_dropped_input(raw_path: str, work_base: str) -> Tuple[str, str]:
    """Unpack/resolve any dropped file or folder into (mode, target_path).

    mode is 'vst2' for VST2 plugins or 'app' for executables/bundles.
    """
    p = os.path.abspath(raw_path)
    low = p.lower()

    if low.endswith(".vst"):
        return "vst2", p
    if os.path.isfile(p) and low.endswith(".dll"):
        with open(p, "rb") as f:
            if b"VSTPluginMain" in f.read():
                return "vst2", p

    if os.path.isdir(p) and low.endswith(".app"):
        macos_dir = os.path.join(p, "Contents", "MacOS")
        if os.path.isdir(macos_dir):
            for fn in sorted(os.listdir(macos_dir)):
                fp = os.path.join(macos_dir, fn)
                if os.path.isfile(fp) and prep32.detect_binary_kind(fp) in ("macho64", "macho32"):
                    return "app", fp
        raise FileNotFoundError(f"No Intel x86/x86_64 Mach-O binary found inside {p}")

    if os.path.isfile(p) and low.endswith(".zip"):
        slug = re.sub(r"[^a-zA-Z0-9]+", "_", os.path.splitext(os.path.basename(p))[0]).strip("_").lower() or "zip"
        ext_dir = os.path.join(work_base, f"{slug}_zip_extracted")
        shutil.rmtree(ext_dir, ignore_errors=True)
        os.makedirs(ext_dir, exist_ok=True)
        print(f"recomp_exe: extracting ZIP archive -> {ext_dir}")
        subprocess.check_call(["ditto", "-xk", p, ext_dir])
        return resolve_dropped_input(ext_dir, work_base)

    if os.path.isfile(p) and low.endswith(".dmg"):
        slug = re.sub(r"[^a-zA-Z0-9]+", "_", os.path.splitext(os.path.basename(p))[0]).strip("_").lower() or "dmg"
        ext_dir = os.path.join(work_base, f"{slug}_dmg_extracted")
        shutil.rmtree(ext_dir, ignore_errors=True)
        os.makedirs(ext_dir, exist_ok=True)
        mnt = tempfile.mkdtemp(prefix="recomp_dmg_mnt_")
        print(f"recomp_exe: mounting DMG {os.path.basename(p)} -> {ext_dir}")
        try:
            subprocess.check_call(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", mnt, p],
                                  stdout=subprocess.DEVNULL)
            for item in os.listdir(mnt):
                if item.startswith(".") or item == "Applications":
                    continue
                src = os.path.join(mnt, item)
                dst = os.path.join(ext_dir, item)
                if os.path.islink(src):
                    continue
                if os.path.isdir(src):
                    shutil.copytree(src, dst, symlinks=True)
                elif os.path.isfile(src):
                    shutil.copy2(src, dst)
        finally:
            subprocess.run(["hdiutil", "detach", mnt, "-force"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.rmtree(mnt, ignore_errors=True)
        return resolve_dropped_input(ext_dir, work_base)

    if os.path.isfile(p) and low.endswith(".exe"):
        inst = _is_installer_exe(p)
        if inst in ("inno", "nsis"):
            slug = re.sub(r"[^a-zA-Z0-9]+", "_", os.path.splitext(os.path.basename(p))[0]).strip("_").lower() or "setup"
            ext_dir = os.path.join(work_base, f"{slug}_inst_extracted")
            shutil.rmtree(ext_dir, ignore_errors=True)
            os.makedirs(ext_dir, exist_ok=True)
            if inst == "inno":
                tool = _find_helper_tool("innoextract")
                if not tool:
                    raise RuntimeError("Inno Setup installer detected, but 'innoextract' is not installed.")
                print(f"recomp_exe: extracting Inno Setup installer -> {ext_dir}")
                subprocess.check_call([tool, "-s", "-d", ext_dir, p])
            else:
                tool = _find_helper_tool("7z")
                if not tool:
                    raise RuntimeError("NSIS installer detected, but '7z' (p7zip) is not installed.")
                print(f"recomp_exe: extracting NSIS installer -> {ext_dir}")
                subprocess.check_call([tool, "x", "-y", f"-o{ext_dir}", p], stdout=subprocess.DEVNULL)
            return resolve_dropped_input(ext_dir, work_base)

    if os.path.isdir(p):
        picked = _pick_primary_binary(p)
        if os.path.isdir(picked) and picked.lower().endswith((".app", ".vst")):
            return resolve_dropped_input(picked, work_base)
        return "app", picked

    return "app", p


def run_pipeline(args: argparse.Namespace) -> int:
    work_base = os.path.abspath(args.work_dir) if args.work_dir else _default_work_base()
    mode, resolved_path = resolve_dropped_input(args.exe, work_base)

    if mode == "vst2":
        stem = args.name or re.sub(r"\.(dll|vst)$", "", os.path.basename(resolved_path), flags=re.I)
        slug = re.sub(r"[^a-zA-Z0-9]+", "_", stem).strip("_").lower() or "vst2_plugin"
        wdir = os.path.abspath(args.work_dir or os.path.join(work_base, slug))
        out_comp = args.app or (
            os.path.splitext(os.path.abspath(args.dmg))[0] + ".component"
            if args.dmg else os.path.join(wdir, f"{stem}.component")
        )
        comp = recomp_vst2.build_vst2_au(resolved_path, wdir, out_comp, name=stem, strict=args.strict)
        print(f"recomp_exe: native ARM64 Audio Unit -> {comp}")
        return 0

    pf = audit_pe64.preflight_scan(resolved_path)
    if pf["blockers"]:
        print(f"recomp_exe: pre-flight BLOCKED for {resolved_path}")
        for b in pf["blockers"]:
            print(f"  BLOCKER [{b['code']}]: {b['title']} ({b['detail']})")
        return 2
    for w in pf["warnings"]:
        print(f"recomp_exe: WARNING [{w['code']}]: {w['title']} ({w['detail']})")

    plan = analyze_exe(resolved_path)
    if args.name:
        plan.display_name = args.name
        plan.slug = re.sub(r"[^a-zA-Z0-9]+", "_", args.name).strip("_").lower() or plan.slug

    if plan.is_godot:
        kind = "Godot"
    elif plan.is_unreal:
        kind = "Unreal Engine (Win64)"
    elif plan.is_unity:
        kind = f"Unity ({plan.unity_backend or 'Native'})"
    elif plan.engine_tag:
        kind = plan.engine_tag
    elif plan.is_macho64:
        kind = "macOS Intel Mach-O (x86_64)"
    elif plan.is_macho32:
        kind = "macOS Intel Mach-O (i386)"
    elif plan.is_pe32:
        kind = "Windows PE32 (x86)"
    elif plan.is_elf64:
        kind = "Linux ELF64"
    else:
        kind = "Windows PE64"
    if plan.godot_version:
        kind += f" v{plan.godot_version}"
    if plan.dotnet_src_dir:
        kind += " (C#/.NET)"
    elif plan.is_godot:
        kind += " (GDScript)"
    if plan.embedded_pck_offset is not None:
        kind += f" [embedded PCK: {plan.embedded_pck_size // (1024 * 1024)} MiB]"
    elif plan.external_pck:
        kind += f" [external PCK: {os.path.basename(plan.external_pck)}]"

    print(f"recomp_exe: {plan.display_name} ({kind})")
    print(f"recomp_exe: main={plan.exe_path} (+{len(plan.guest_dlls)} native guest DLL(s))")

    pe_paths = [plan.exe_path] + plan.guest_dlls

    if args.audit:
        if prep32.detect_binary_kind(plan.exe_path) not in ("pe64", "pe32"):
            print(f"recomp_exe audit: skipped (only PE32/PE64 supported, got {prep32.detect_binary_kind(plan.exe_path)})")
            return 0
        rep = audit_pe64.audit_target(plan.exe_path, lift_audit=args.lift_audit)
        covered = rep["total_imports"] - rep["missing_imports"]
        print(
            f"recomp_exe audit: {rep['total_imports']} host import(s) "
            f"({covered} covered, {rep['missing_imports']} missing)"
        )
        for dll, syms in sorted(rep["missing_by_dll"].items(), key=lambda kv: -len(kv[1])):
            preview = ", ".join(syms[:10]) + (f", ... (+{len(syms) - 10})" if len(syms) > 10 else "")
            print(f"  {dll:30s} ({len(syms):3d}): {preview}")
        if args.lift_audit:
            print(f"Lifted functions: {rep['total_funcs']}")
            for mnem, cnt in rep["unimpl_mnemonics"]:
                print(f"  {mnem:16s} {cnt}")
        return 0

    work_dir = os.path.abspath(args.work_dir or os.path.join(work_base, plan.slug))
    os.makedirs(work_dir, exist_ok=True)
    shards, opt = choose_build_params(pe_paths, args.shards, args.opt)

    # 1. Prepare Godot .NET (if C# game)
    dotnet_dir, dotnet_root, extra_inc_dir = prepare_godot_dotnet(plan, work_dir)

    # 2. Static recompile (.exe/ELF64 + native guest DLLs -> native ARM64 Mach-O)
    out_bin = os.path.join(work_dir, f"{plan.slug}_recomp")
    print(f"recomp_exe: compiling with shards={shards} opt={opt} work_dir={work_dir}")
    build64.build_elf64(
        pe_paths,
        work_dir,
        out_bin,
        shards=shards,
        jobs=args.jobs,
        opt=opt,
        strict=args.strict,
        relink=args.relink,
        extra_inc_dir=extra_inc_dir,
    )

    # 3. Stage game files & extract .exe icon
    staged_game = stage_game_dir(plan, work_dir)
    icon_icns = args.icon or extract_exe_icon(plan.exe_path, work_dir)
    run_sh = write_run_script(work_dir, out_bin, staged_game, dotnet_dir, dotnet_root, plan.launch_subdir)
    print(f"recomp_exe: native binary -> {out_bin}")
    print(f"recomp_exe: run script    -> {run_sh}")

    # 4. Package standalone .app + .dmg (default unless --no-dmg and no --app)
    want_dmg = not args.no_dmg
    want_app = bool(args.app) or want_dmg
    if want_app:
        safe_app_name = re.sub(r"[:/\\]+", "", plan.display_name).strip() or plan.slug
        app_path = os.path.abspath(args.app) if args.app else os.path.join(work_dir, f"{safe_app_name}.app")
        dmg_path = (
            os.path.abspath(args.dmg)
            if args.dmg
            else (os.path.abspath(f"{safe_app_name}.dmg") if want_dmg else None)
        )
        bundle_id = args.bundle_id or f"com.x64macrecomp.{re.sub(r'[^a-z0-9]', '', plan.slug) or 'app'}"
        default_launch_args = list(args.arg or [])
        if plan.is_unreal and not default_launch_args:
            default_launch_args = ["-windowed", "-ResX=1280", "-ResY=720"]
        extra_seeds: List[str] = []
        if plan.is_unity and plan.unity_backend == "Mono":
            for mp in (
                os.environ.get("ELF64_MONO_DYLIB", ""),
                "/opt/homebrew/opt/mono/lib/libmonosgen-2.0.dylib",
                "/opt/homebrew/lib/libmonosgen-2.0.dylib",
                "/usr/local/opt/mono/lib/libmonosgen-2.0.dylib",
            ):
                if mp and os.path.isfile(mp):
                    extra_seeds.append(mp)
                    break
        package_macos_app.package_app(
            app_path=app_path,
            binary=out_bin,
            prep_dir=os.path.join(work_dir, "prep"),
            game_root=staged_game,
            name=plan.display_name,
            bundle_id=bundle_id,
            icon=icon_icns,
            default_args=default_launch_args,
            dotnet_dir=dotnet_dir,
            dotnet_runtime=dotnet_root if dotnet_dir else None,
            dmg_path=dmg_path,
            launch_subdir=plan.launch_subdir,
            extra_seed_libs=extra_seeds,
        )

    if args.run:
        print(f"recomp_exe: launching {run_sh}")
        return subprocess.call([run_sh])
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Recompile any Windows x86_64 .exe (Godot 3/4 GDScript/C# or general Win64) into a native Apple Silicon .app + .dmg."
    )
    ap.add_argument("exe", help="Path to the Windows x86_64 .exe file")
    ap.add_argument("--name", help="Display name for the macOS .app / .dmg (default: derived from .exe)")
    ap.add_argument("--bundle-id", help="macOS CFBundleIdentifier")
    ap.add_argument("--work-dir", "-w", help="Build cache/working directory (default: build/<slug>)")
    ap.add_argument("--app", help="Output .app bundle path (e.g. '/Applications/My Game.app')")
    ap.add_argument("--dmg", help="Output .dmg path (default: ./<Name>.dmg)")
    ap.add_argument("--no-dmg", action="store_true", help="Skip creating .dmg (build binary / .app only)")
    ap.add_argument("--icon", help="Optional custom .icns icon (default: auto-extracted from .exe)")
    ap.add_argument("--arg", action="append", help="Default launch argument baked into .app (repeatable)")
    ap.add_argument("--shards", type=int, default=0, help="Lifted C shard count (0 = auto)")
    ap.add_argument("--opt", default="", help="Clang opt level for lifted code (default: auto -O1/-O2)")
    ap.add_argument("-j", "--jobs", type=int, default=0, help="Parallel clang jobs")
    ap.add_argument("--relink", action="store_true", help="Reuse cached lifted C shards and relink runtime only")
    ap.add_argument("--strict", action="store_true", help="Fail on any unimplemented x86_64 instruction")
    ap.add_argument("--audit", action="store_true", help="Inspect .exe, Godot/DLL detection, and missing imports without building")
    ap.add_argument("--lift-audit", action="store_true", help="With --audit, also check unimplemented x86_64 instructions")
    ap.add_argument("--run", action="store_true", help="Launch the recompiled app after building")
    return run_pipeline(ap.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
