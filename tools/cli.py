#!/usr/bin/env python3
"""Interactive terminal CLI for x64-mac-recomp.

Discovers Windows x86_64 .exe targets (automatically across common Mac folders
or in a user-chosen path/folder), scores compatibility (Godot 3/4 GDScript/C#
and general PE32+ binaries), and builds standalone macOS .app / .dmg bundles.
"""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
RUNTIME_DIR = os.path.join(REPO_ROOT, "runtime")

sys.path.insert(0, TOOLS_DIR)
import audit_pe64  # noqa: E402
import gen_opengl64  # noqa: E402
import gen_vulkan64  # noqa: E402
import recomp_exe  # noqa: E402

SKIP_EXE_TOKENS = (
    "unins", "uninstall", "setup", "redist", "vcredist", "dxsetup",
    "crashhandler", "crashreporter", "unitycrashhandler", "ueprereq",
    "easyanticheat", "battleye", "cefprocess", "webhelper", "updater",
    "bootstrapper", "console.exe", "dotnet-", "steamsetup", "createdump",
)

SKIP_DIR_NAMES = {
    ".git", ".svn", "node_modules", "__pycache__", ".Trash", "Library",
    "Applications", "build", ".venv", "venv", ".cache", "Contents",
}


class C:
    BOLD = "\033[1m"
    DIM = "\033[2m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    RED = "\033[31m"
    RESET = "\033[0m"


def use_color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def fmt(color: str, text: str) -> str:
    return f"{color}{text}{C.RESET}" if use_color() else text


@dataclass
class ScanCandidate:
    plan: recomp_exe.ExePlan
    covered: int
    total: int
    score: float  # 0..100

    @property
    def engine_label(self) -> str:
        if self.plan.is_godot:
            v = f" {self.plan.godot_version}" if self.plan.godot_version else ""
            lang = "C#/.NET" if self.plan.dotnet_src_dir else "GDScript"
            pck = "embedded" if self.plan.embedded_pck_offset is not None else "pck"
            return f"Godot{v} ({lang}, {pck})"
        if self.plan.is_unity:
            return f"Unity ({self.plan.unity_backend or 'Native'})"
        if self.plan.is_pe32:
            return "Windows PE32 (x86)"
        return "Windows PE64"


def default_scan_roots() -> List[str]:
    home = os.path.expanduser("~")
    cands = [
        os.path.join(home, "Downloads"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Games"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Library", "Application Support", "Steam", "steamapps", "common"),
        os.path.join(home, ".local", "share", "Steam", "steamapps", "common"),
        r"C:\Program Files (x86)\Steam\steamapps\common",
    ]
    return [p for p in cands if os.path.isdir(p)]


def is_candidate_exe_name(fn: str) -> bool:
    low = fn.lower()
    if not low.endswith(".exe"):
        return False
    return not any(tok in low for tok in SKIP_EXE_TOKENS)


def discover_exes(roots: List[str], max_depth: int = 3) -> List[str]:
    found: List[str] = []
    seen = set()
    for root in roots:
        if os.path.isfile(root) and root.lower().endswith(".exe"):
            rp = os.path.realpath(root)
            if rp not in seen:
                seen.add(rp)
                found.append(os.path.abspath(root))
            continue
        if not os.path.isdir(root):
            continue
        root = os.path.abspath(root)
        base_depth = root.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root):
            depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
            if depth >= max_depth:
                dirnames[:] = []
            else:
                dirnames[:] = [
                    d for d in sorted(dirnames)
                    if not d.startswith(".") and d not in SKIP_DIR_NAMES and not d.endswith(".app")
                ]
            for fn in sorted(filenames):
                if not is_candidate_exe_name(fn):
                    continue
                full = os.path.join(dirpath, fn)
                rp = os.path.realpath(full)
                if rp in seen:
                    continue
                seen.add(rp)
                found.append(full)
    return found


def scan_candidates(roots: List[str], max_depth: int = 3) -> List[ScanCandidate]:
    exes = discover_exes(roots, max_depth=max_depth)
    results: List[ScanCandidate] = []
    for exe in exes:
        try:
            plan = recomp_exe.analyze_exe(exe)
            rep = audit_pe64.audit_target(exe, lift_audit=False)
            total = rep["total_imports"]
            covered = total - rep["missing_imports"]
            score = (100.0 * covered / total) if total > 0 else 100.0
            results.append(ScanCandidate(plan=plan, covered=covered, total=total, score=score))
        except Exception:
            continue
    # Rank Godot & Unity games + highest import coverage first.
    results.sort(key=lambda c: (not (c.plan.is_godot or c.plan.is_unity), -c.score, c.plan.display_name.lower()))
    return results


def parse_user_path(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    if os.path.exists(os.path.expanduser(raw)):
        return os.path.expanduser(raw)
    try:
        parts = shlex.split(raw)
        if len(parts) == 1:
            raw = parts[0]
    except ValueError:
        raw = raw.strip("\"'")
    return os.path.expanduser(raw)


def ensure_prereqs() -> List[Tuple[str, bool, str]]:
    checks: List[Tuple[str, bool, str]] = []
    vk_inc = os.path.join(RUNTIME_DIR, "vulkan64_gen.inc")
    if not os.path.isfile(vk_inc):
        try:
            gen_vulkan64.generate(gen_vulkan64.DEFAULT_VK_XML, vk_inc)
        except OSError:
            pass
    gl_inc = os.path.join(RUNTIME_DIR, "opengl64_gen.inc")
    if not os.path.isfile(gl_inc):
        try:
            gen_opengl64.generate(gl_inc)
        except OSError:
            pass

    checks.append(("clang", bool(shutil.which("clang")), shutil.which("clang") or "install Xcode CLT"))
    sdl_ok = any(os.path.isfile(p) for p in (
        "/opt/homebrew/lib/libSDL2.dylib", "/opt/homebrew/opt/sdl2-compat/lib/libSDL2-2.0.0.dylib",
        "/usr/local/lib/libSDL2.dylib",
    ))
    checks.append(("SDL2", sdl_ok, "OK" if sdl_ok else "brew install sdl2"))
    mvk_ok = any(os.path.isfile(p) for p in ("/opt/homebrew/lib/libMoltenVK.dylib", "/usr/local/lib/libMoltenVK.dylib"))
    checks.append(("MoltenVK", mvk_ok, "OK" if mvk_ok else "brew install molten-vk"))
    dn = recomp_exe.find_dotnet_root()
    checks.append((".NET ARM64 (Godot C#)", bool(dn), dn or "optional: brew install dotnet@9"))
    return checks


def print_banner() -> None:
    print()
    print(fmt(C.BOLD + C.CYAN, "============================================================"))
    print(fmt(C.BOLD + C.CYAN, "                       x64-mac-recomp                       "))
    print(fmt(C.BOLD + C.CYAN, "============================================================"))
    print()


def print_candidates(cands: List[ScanCandidate]) -> None:
    if not cands:
        print(fmt(C.YELLOW, "No compatible Windows x86_64 (.exe) executables found."))
        return
    print(fmt(C.BOLD, f"  #  {'Name':28s} {'Engine':28s} {'Imports':16s} Path"))
    print("  " + "-" * 98)
    for idx, c in enumerate(cands, 1):
        pct = f"{c.covered}/{c.total} ({c.score:.0f}%)"
        col = C.GREEN if c.score >= 95.0 else (C.YELLOW if c.score >= 75.0 else C.RED)
        home = os.path.expanduser("~")
        disp_path = "~" + c.plan.exe_path[len(home):] if c.plan.exe_path.startswith(home + os.sep) else c.plan.exe_path
        print(f"  {fmt(C.BOLD, str(idx).rjust(2))}  {c.plan.display_name[:28]:28s} {c.engine_label[:28]:28s} {fmt(col, f'{pct:16s}')} {fmt(C.DIM, disp_path)}")
    print()


def ask(prompt: str, default: str = "") -> str:
    suf = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suf}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""
    return val if val else default


def build_action_for(cand: ScanCandidate) -> None:
    plan = cand.plan
    print()
    print(fmt(C.BOLD, f"Selected: {plan.display_name} ({cand.engine_label})"))
    print(f"  File    : {plan.exe_path}")
    print(f"  Imports : {cand.covered}/{cand.total} ({cand.score:.0f}%)")
    print()
    print("  1) Build .dmg + install to /Applications (Recommended)")
    print("  2) Build .dmg only (to ~/Downloads)")
    print("  3) Build & run directly")
    print("  4) Detailed audit (missing imports)")
    print("  0) Back")
    choice = ask("Choice", "1")
    if choice == "0" or not choice:
        return

    safe_name = plan.display_name.replace(":", "").replace("/", "").strip() or plan.slug
    default_dmg = os.path.join(os.path.expanduser("~"), "Downloads", f"{safe_name}.dmg")
    default_app = os.path.join("/Applications", f"{safe_name}.app")

    cmd = [sys.executable, os.path.join(TOOLS_DIR, "recomp_exe.py"), plan.exe_path]
    if choice == "1":
        dmg = parse_user_path(ask("Output .dmg path", default_dmg))
        app = parse_user_path(ask("Output .app path", default_app))
        if not dmg or not app:
            return
        cmd += ["--app", app, "--dmg", dmg]
    elif choice == "2":
        dmg = parse_user_path(ask("Output .dmg path", default_dmg))
        if not dmg:
            return
        cmd += ["--dmg", dmg]
    elif choice == "3":
        cmd += ["--no-dmg", "--run"]
    elif choice == "4":
        cmd += ["--audit"]
    else:
        return

    print()
    print(fmt(C.CYAN, "-> " + " ".join(shlex.quote(a) for a in cmd)))
    print()
    rc = subprocess.call(cmd)
    if rc == 0:
        print(fmt(C.GREEN + C.BOLD, "\nDone!"))
    else:
        print(fmt(C.RED + C.BOLD, f"\nFailed (exit code {rc})."))
    print()


def menu_existing_builds() -> None:
    bdir = os.path.join(REPO_ROOT, "build")
    if not os.path.isdir(bdir):
        print(fmt(C.YELLOW, "No existing builds found in build/."))
        return
    entries = []
    for name in sorted(os.listdir(bdir)):
        run_sh = os.path.join(bdir, name, "run.sh")
        if os.path.isfile(run_sh):
            entries.append((name, run_sh))
    if not entries:
        print(fmt(C.YELLOW, "No runnable builds found in build/*/run.sh."))
        return
    print()
    for i, (name, run_sh) in enumerate(entries, 1):
        print(f"  {i}) {name} ({run_sh})")
    print("  0) Back")
    sel = ask("Run which build?", "0")
    if sel.isdigit() and 1 <= int(sel) <= len(entries):
        subprocess.call([entries[int(sel) - 1][1]])


def menu_auto_scan() -> None:
    home = os.path.expanduser("~")
    cwd = os.getcwd()
    print()
    print(fmt(C.BOLD, "Auto-scan starting point:"))
    print(f"  1) Current directory ({cwd})")
    print(f"  2) Home directory ({home}) (Recommended)")
    print("  3) Custom folder")
    print("  0) Back")
    sub = ask("Choice", "2")
    if sub == "0" or not sub:
        return
    if sub == "1":
        roots, depth = [cwd], 4
    elif sub == "2":
        roots, depth = [home], 4
    elif sub == "3":
        p = parse_user_path(ask("Folder path to scan"))
        if not p or not os.path.exists(p):
            print(fmt(C.RED, f"Path not found: {p}\n"))
            return
        roots, depth = [p], 4
    else:
        return

    print(fmt(C.CYAN, f"\nScanning {', '.join(roots)}..."))
    cands = scan_candidates(roots, max_depth=depth)
    print_candidates(cands)
    if len(cands) == 1:
        build_action_for(cands[0])
    elif len(cands) > 1:
        sel = ask("Target number to build/audit (0 = back)", "1")
        if sel.isdigit() and 1 <= int(sel) <= len(cands):
            build_action_for(cands[int(sel) - 1])


def interactive_loop() -> int:
    print_banner()
    checks = ensure_prereqs()
    for name, ok, note in checks:
        icon = fmt(C.GREEN, "OK") if ok else fmt(C.YELLOW, "MISSING")
        print(f"  [{icon}] {name:22s} {fmt(C.DIM, note)}")
    print()

    while True:
        print(fmt(C.BOLD, "Select an action:"))
        print(f"  1) {fmt(C.GREEN + C.BOLD, 'Auto-scan (Recommended)')} — find executables buildable into .dmg")
        print("  2) Select a specific .exe / binary or folder (drag-and-drop supported)")
        print("  3) Run an existing build (build/)")
        print("  4) Run test suite (make check)")
        print("  0) Quit")
        choice = ask("Choice", "1")

        if choice == "0" or choice.lower() in ("q", "quit", "exit"):
            return 0
        elif choice == "1":
            menu_auto_scan()
        elif choice == "2":
            raw = ask("Path to an .exe / binary or folder")
            p = parse_user_path(raw)
            if not p or not os.path.exists(p):
                print(fmt(C.RED, f"Path not found: {p}\n"))
                continue
            print(fmt(C.CYAN, f"\nScanning {p}..."))
            cands = scan_candidates([p], max_depth=4)
            print_candidates(cands)
            if len(cands) == 1:
                build_action_for(cands[0])
            elif len(cands) > 1:
                sel = ask("Target number to build/audit (0 = back)", "1")
                if sel.isdigit() and 1 <= int(sel) <= len(cands):
                    build_action_for(cands[int(sel) - 1])
        elif choice == "3":
            menu_existing_builds()
        elif choice == "4":
            subprocess.call(["make", "-C", REPO_ROOT, "check"])
            print()
        else:
            print(fmt(C.YELLOW, "Invalid choice.\n"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Interactive CLI for x64-mac-recomp (.exe -> macOS .app/.dmg).")
    ap.add_argument("--scan", nargs="?", const="__AUTO__", help="Non-interactive scan (default: common Mac folders, or pass a path)")
    ap.add_argument("--depth", type=int, default=3, help="Max directory scan depth (default: 3)")
    args = ap.parse_args()

    if args.scan is not None:
        roots = default_scan_roots() if args.scan == "__AUTO__" else [parse_user_path(args.scan)]
        cands = scan_candidates(roots, max_depth=args.depth)
        print_candidates(cands)
        return 0

    return interactive_loop()


if __name__ == "__main__":
    raise SystemExit(main())
