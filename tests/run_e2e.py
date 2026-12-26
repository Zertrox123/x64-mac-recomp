#!/usr/bin/env python3
"""End-to-end verification: compile real x86_64-linux-gnu ELF64 binaries,
recompile them statically to native ARM64 macOS via build64.py, and run them.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX_DIR = os.path.join(REPO_ROOT, "tests", "fixtures")
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")

sys.path.insert(0, TOOLS_DIR)
import build64  # noqa: E402
import recomp_vst2  # noqa: E402


def find_lld() -> str:
    for cand in ("/opt/homebrew/bin/ld.lld", "ld.lld"):
        if os.path.exists(cand):
            return cand
    return "ld.lld"


def find_lld_link() -> str:
    for cand in ("/opt/homebrew/bin/lld-link", "lld-link"):
        if os.path.exists(cand):
            return cand
    return "lld-link"


def find_dlltool() -> str:
    for cand in ("/opt/homebrew/opt/llvm/bin/llvm-dlltool", "llvm-dlltool"):
        if os.path.exists(cand):
            return cand
    return "llvm-dlltool"


def make_import_lib(tmp: str, dll_name: str, syms: list[str]) -> str:
    def_path = os.path.join(tmp, f"{dll_name}.def")
    lib_path = os.path.join(tmp, f"{dll_name}.lib")
    with open(def_path, "w") as f:
        f.write(f"LIBRARY {dll_name}\nEXPORTS\n")
        for s in syms:
            f.write(f"  {s}\n")
    subprocess.check_call([find_dlltool(), "-m", "i386:x86-64", "-d", def_path, "-l", lib_path])
    return lib_path


def compile_win64_obj(src: str, obj: str) -> None:
    cmd = [
        "clang", "-target", "x86_64-pc-windows-msvc",
        "-O2", "-mno-avx", "-mno-avx2",
        f"-I{FIX_DIR}",
        "-c", src, "-o", obj,
    ]
    subprocess.check_call(cmd)


def compile_x86_64_obj(src: str, obj: str, extra_flags=None) -> None:
    cmd = [
        "clang", "-target", "x86_64-linux-gnu",
        "-O2", "-fPIC", "-fstack-protector-strong",
        "-fno-asynchronous-unwind-tables",
        "-mno-avx", "-mno-avx2",
        f"-I{FIX_DIR}",
        "-c", src, "-o", obj,
    ] + (extra_flags or [])
    subprocess.check_call(cmd)


def test_smoke64(tmp: str) -> None:
    lld = find_lld()
    lib_o = os.path.join(tmp, "libcalc.o")
    lib_so = os.path.join(tmp, "libcalc.so")
    main_o = os.path.join(tmp, "smoke64.o")
    main_elf = os.path.join(tmp, "smoke64")

    compile_x86_64_obj(os.path.join(FIX_DIR, "libcalc.c"), lib_o)
    subprocess.check_call([lld, "-shared", "--allow-shlib-undefined", lib_o, "-o", lib_so])

    compile_x86_64_obj(os.path.join(FIX_DIR, "smoke64.c"), main_o)
    subprocess.check_call([
        lld, "-pie", "--export-dynamic", "--unresolved-symbols=ignore-all",
        "-e", "main", main_o, lib_so, "-o", main_elf,
    ])

    work = os.path.join(tmp, "build_smoke64")
    out_bin = os.path.join(tmp, "smoke64_arm64")
    build64.build_elf64([main_elf, lib_so], work, out_bin, shards=4, strict=True)

    res = subprocess.run([out_bin], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"smoke64 exited with {res.returncode}"
    assert "SMOKE64 PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"
    assert "dot=6.00 hyp=5.00" in res.stdout, f"FP printf mismatch: {res.stdout!r}"
    assert "threads=6000/2000" in res.stdout, f"thread mismatch: {res.stdout!r}"


def test_vk_smoke64(tmp: str) -> None:
    lld = find_lld()
    vk_o = os.path.join(tmp, "vk_smoke64.o")
    vk_elf = os.path.join(tmp, "vk_smoke64")

    compile_x86_64_obj(
        os.path.join(FIX_DIR, "vk_smoke64.c"),
        vk_o,
        extra_flags=["-I/opt/homebrew/include"],
    )
    subprocess.check_call([
        lld, "-shared", "--allow-shlib-undefined",
        "-e", "main", vk_o, "-o", vk_elf,
    ])

    work = os.path.join(tmp, "build_vk_smoke64")
    out_bin = os.path.join(tmp, "vk_smoke64_arm64")
    build64.build_elf64([vk_elf], work, out_bin, shards=4, strict=True)

    res = subprocess.run([out_bin], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"vk_smoke64 exited with {res.returncode}"
    assert "VK_SMOKE64 PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def test_win_smoke64(tmp: str) -> None:
    lld_link = find_lld_link()
    k32_lib = make_import_lib(tmp, "kernel32.dll", [
        "GetProcessHeap", "HeapAlloc", "HeapFree", "VirtualAlloc", "VirtualFree",
        "QueryPerformanceFrequency", "QueryPerformanceCounter",
        "TlsAlloc", "TlsSetValue", "TlsGetValue", "TlsFree",
        "InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
        "CreateThread", "OpenThread", "GetThreadId", "Sleep", "WaitForSingleObject", "CloseHandle",
        "GetModuleHandleA", "GetProcAddress", "ExitProcess",
        "ConvertThreadToFiber", "ConvertFiberToThread", "CreateFiber", "SwitchToFiber", "DeleteFiber",
    ])
    ucrt_lib = make_import_lib(tmp, "ucrtbase.dll", ["printf", "puts", "qsort", "memset"])

    dll_o = os.path.join(tmp, "win_calc.obj")
    dll_p = os.path.join(tmp, "win_calc.dll")
    dll_lib = os.path.join(tmp, "win_calc.lib")
    exe_o = os.path.join(tmp, "win_smoke64.obj")
    exe_p = os.path.join(tmp, "win_smoke64.exe")

    compile_win64_obj(os.path.join(FIX_DIR, "win_calc.c"), dll_o)
    subprocess.check_call([
        lld_link, "/dll", "/entry:DllMain", f"/implib:{dll_lib}", dll_o, f"/out:{dll_p}",
    ])

    compile_win64_obj(os.path.join(FIX_DIR, "win_smoke64.c"), exe_o)
    subprocess.check_call([
        lld_link, "/entry:main", "/subsystem:console",
        exe_o, dll_lib, k32_lib, ucrt_lib, f"/out:{exe_p}",
    ])

    work = os.path.join(tmp, "build_win_smoke64")
    out_bin = os.path.join(tmp, "win_smoke64_arm64")
    build64.build_elf64([exe_p, dll_p], work, out_bin, shards=4, strict=True)

    res = subprocess.run([out_bin], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"win_smoke64 exited with {res.returncode}"
    assert "WIN_SMOKE64 PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"
    assert "dll=9001 sum6=910 lerp=12.50" in res.stdout, f"mismatch: {res.stdout!r}"
    assert "threads=8000/1600" in res.stdout, f"thread mismatch: {res.stdout!r}"
    assert "fibers=5" in res.stdout, f"fiber mismatch: {res.stdout!r}"

    # Real Windows x64 .pdata SEH (__try / __finally / __except) multi-frame unwinding via host __C_specific_handler!
    seh_k32 = make_import_lib(tmp, "seh_k32.dll", [
        "ExitProcess", "GetStdHandle", "WriteFile", "RaiseException", "RtlUnwindEx",
        "CreateThread", "WaitForSingleObject", "CloseHandle", "FlsAlloc", "FlsSetValue", "VirtualQuery",
    ])
    seh_crt = make_import_lib(tmp, "seh_crt.dll", ["__C_specific_handler"])
    seh_src = os.path.join(tmp, "win64_seh_e2e.c")
    with open(seh_src, "w") as f:
        f.write(r'''
#include <stdint.h>
__declspec(dllimport) void *GetStdHandle(uint32_t n);
__declspec(dllimport) int WriteFile(void *h, const void *buf, uint32_t len, uint32_t *wr, void *ov);
__declspec(dllimport) void ExitProcess(uint32_t code);
__declspec(dllimport) void RaiseException(uint32_t code, uint32_t flags, uint32_t nargs, const uint64_t *args);
static volatile int g_fin = 0;
static volatile uint64_t g_val = 0;
__attribute__((noinline)) static void thrower(uint64_t x) { RaiseException(0x20474343U, 0, 1, &x); }
__attribute__((noinline)) static void mid(uint64_t x) { __try { thrower(x); } __finally { g_fin = 1; } }
__attribute__((noinline)) static uint64_t outer(uint64_t s) {
    volatile uint64_t k = s + 100;
    __try { mid(0xBEEFULL); return 0; } __except (1) { g_val = k; return k + 7; }
}
/* A real memory fault several frames below the handler; the values live across it must survive. */
extern unsigned long _exception_code(void);
__attribute__((noinline)) static uint64_t sum(const volatile uint64_t *p, uint64_t n) {
    uint64_t t = 0;
    for (uint64_t i = 0; i < n; i++) t = t * 3 + p[i];
    return t;
}
__attribute__((noinline)) static uint64_t sum_twice(const volatile uint64_t *p, uint64_t n) {
    uint64_t a = sum(p, n), b = sum(p, n / 2);
    return a ^ (b << 1) ^ n;
}
__attribute__((noinline)) static uint64_t guarded(const volatile uint64_t *p, uint64_t n) {
    __try { return sum_twice(p, n); } __except (_exception_code() == 0xC0000005UL) { return 77; }
}
__attribute__((noinline)) static int faults(uint64_t a, uint64_t b, uint64_t d) {
    static const uint64_t good[4] = { 1, 2, 3, 4 };
    uint64_t ok = guarded(good, 4), n = 0;
    for (int i = 0; i < 3; i++) n += guarded((const volatile uint64_t *)(uintptr_t)(0x1000 + i * 8), 4);
    return ok == ((((1*3+2)*3+3)*3+4) ^ ((1*3+2) << 1) ^ 4) && n == 231 && a * 100 + b * 10 + d == 123;
}
/* FLS callbacks run on the ending thread. */
__declspec(dllimport) void *CreateThread(void *sa, uint64_t stk, void *fn, void *arg, uint32_t fl, uint32_t *tid);
__declspec(dllimport) uint32_t WaitForSingleObject(void *h, uint32_t ms);
__declspec(dllimport) int CloseHandle(void *h);
__declspec(dllimport) uint32_t FlsAlloc(void *cb);
__declspec(dllimport) int FlsSetValue(uint32_t i, void *v);
static volatile uint64_t g_fls_seen = 0;
static void fls_done(void *v) { g_fls_seen += (uint64_t)v; }
static uint32_t worker(void *arg) { FlsSetValue((uint32_t)(uintptr_t)arg, (void *)42); return 0; }
static int fls(void) {
    void *h = CreateThread(0, 0, (void *)worker, (void *)(uintptr_t)FlsAlloc((void *)fls_done), 0, 0);
    WaitForSingleObject(h, 0xFFFFFFFFU);
    CloseHandle(h);
    return g_fls_seen == 42;
}
/* The top of the stack, the way Boehm GC finds it. */
__declspec(dllimport) uint64_t VirtualQuery(const void *p, void *mbi, uint64_t len);
static int stack_top(void) {
    uint64_t mbi[6], page = (uint64_t)&mbi & ~4095ULL, top;
    __asm__ volatile("movq %%gs:8, %0" : "=r"(top));
    return VirtualQuery(mbi, mbi, sizeof(mbi)) == 48 && mbi[0] == page && page + mbi[3] == top;
}
void mainCRTStartup(void) {
    uint64_t r = outer(315);
    int ok = r == 422 && g_fin == 1 && g_val == 415;
    int ok_fault = faults(1, 2, 3), ok_fls = fls(), ok_top = stack_top();
    const char *msg = !ok ? "WIN64_SEH FAIL\n" : !ok_fault ? "SEH FAULT FAIL\n" : !ok_fls ? "FLS CB    FAIL\n" : !ok_top ? "STACK TOP FAIL\n" : "WIN64_SEH PASS\n";
    uint32_t wr = 0;
    WriteFile(GetStdHandle((uint32_t)-11), msg, 15, &wr, 0);
    ExitProcess(ok && ok_fault && ok_fls && ok_top ? 0 : 1);
}
''')
    seh_o = os.path.join(tmp, "win64_seh_e2e.obj")
    seh_p = os.path.join(tmp, "win64_seh_e2e.exe")
    subprocess.check_call([
        "clang", "-target", "x86_64-pc-windows-msvc", "-O1", "-fasync-exceptions",
        "-fno-stack-protector", "-c", seh_src, "-o", seh_o,
    ])
    subprocess.check_call([
        lld_link, "/entry:mainCRTStartup", "/subsystem:console",
        seh_o, seh_k32, seh_crt, f"/out:{seh_p}",
    ])
    seh_work = os.path.join(tmp, "build_win64_seh")
    seh_bin = os.path.join(tmp, "win64_seh_arm64")
    build64.build_elf64([seh_p], seh_work, seh_bin, shards=2, strict=True)
    sres = subprocess.run([seh_bin], capture_output=True, text=True, check=False)
    print(sres.stdout, end="")
    if sres.stderr:
        print(sres.stderr, end="", file=sys.stderr)
    assert sres.returncode == 0 and "WIN64_SEH PASS" in sres.stdout, f"win64 SEH failed: {sres.stdout!r} {sres.stderr!r}"


def test_d3d11_smoke64(tmp: str) -> None:
    lld_link = find_lld_link()
    k32_lib = make_import_lib(tmp, "kernel32.dll", ["ExitProcess"])
    ucrt_lib = make_import_lib(tmp, "ucrtbase.dll", ["printf", "puts", "memset"])
    dxgi_lib = make_import_lib(tmp, "dxgi.dll", ["CreateDXGIFactory"])
    d3d11_lib = make_import_lib(tmp, "d3d11.dll", ["D3D11CreateDeviceAndSwapChain"])

    exe_o = os.path.join(tmp, "d3d11_smoke64.obj")
    exe_p = os.path.join(tmp, "d3d11_smoke64.exe")

    compile_win64_obj(os.path.join(FIX_DIR, "d3d11_smoke64.c"), exe_o)
    subprocess.check_call([
        lld_link, "/entry:main", "/subsystem:console",
        exe_o, k32_lib, ucrt_lib, dxgi_lib, d3d11_lib, f"/out:{exe_p}",
    ])

    work = os.path.join(tmp, "build_d3d11_smoke64")
    out_bin = os.path.join(tmp, "d3d11_smoke64_arm64")
    build64.build_elf64([exe_p], work, out_bin, shards=4, strict=True)

    res = subprocess.run([out_bin], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"d3d11_smoke64 exited with {res.returncode}"
    assert "D3D11_SMOKE64 PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def test_d3d12_smoke64(tmp: str) -> None:
    lld_link = find_lld_link()
    k32_lib = make_import_lib(tmp, "kernel32.dll", ["ExitProcess"])
    ucrt_lib = make_import_lib(tmp, "ucrtbase.dll", ["printf", "puts", "memset", "memcpy"])
    dxgi_lib = make_import_lib(tmp, "dxgi.dll", ["CreateDXGIFactory2"])
    d3d12_lib = make_import_lib(tmp, "d3d12.dll", ["D3D12CreateDevice", "D3D12SerializeRootSignature"])

    exe_o = os.path.join(tmp, "d3d12_smoke64.obj")
    exe_p = os.path.join(tmp, "d3d12_smoke64.exe")

    compile_win64_obj(os.path.join(FIX_DIR, "d3d12_smoke64.c"), exe_o)
    subprocess.check_call([
        lld_link, "/entry:main", "/subsystem:console",
        exe_o, k32_lib, ucrt_lib, dxgi_lib, d3d12_lib, f"/out:{exe_p}",
    ])

    work = os.path.join(tmp, "build_d3d12_smoke64")
    out_bin = os.path.join(tmp, "d3d12_smoke64_arm64")
    build64.build_elf64([exe_p], work, out_bin, shards=4, strict=True)

    env = dict(os.environ, ELF64_HEADLESS="1")
    res = subprocess.run([out_bin], env=env, capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"d3d12_smoke64 exited with {res.returncode}"
    assert "D3D12_SMOKE64 PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def test_opengl_smoke64(tmp: str) -> None:
    lld_link = find_lld_link()
    k32_lib = make_import_lib(tmp, "kernel32.dll", ["ExitProcess"])
    u32_lib = make_import_lib(tmp, "user32.dll", [
        "CreateWindowExA", "GetDC", "OpenClipboard", "EmptyClipboard",
        "SetClipboardData", "GetClipboardData", "CloseClipboard",
    ])
    gdi_lib = make_import_lib(tmp, "gdi32.dll", ["ChoosePixelFormat", "SetPixelFormat", "SwapBuffers"])
    gl_lib = make_import_lib(tmp, "opengl32.dll", [
        "wglCreateContext", "wglMakeCurrent", "wglDeleteContext", "wglGetProcAddress",
        "glClearColor", "glClear", "glFinish", "glReadPixels", "glGetString",
    ])
    xi_lib = make_import_lib(tmp, "xinput1_4.dll", ["XInputGetState"])
    d12_lib = make_import_lib(tmp, "d3d12.dll", ["D3D12CreateDevice"])
    ucrt_lib = make_import_lib(tmp, "ucrtbase.dll", ["pow", "sqrtf", "fmaxf", "printf", "puts"])

    exe_o = os.path.join(tmp, "opengl_smoke64.obj")
    exe_p = os.path.join(tmp, "opengl_smoke64.exe")

    compile_win64_obj(os.path.join(FIX_DIR, "opengl_smoke64.c"), exe_o)
    subprocess.check_call([
        lld_link, "/entry:main", "/subsystem:console",
        exe_o, k32_lib, u32_lib, gdi_lib, gl_lib, xi_lib, d12_lib, ucrt_lib, f"/out:{exe_p}",
    ])

    work = os.path.join(tmp, "build_opengl_smoke64")
    out_bin = os.path.join(tmp, "opengl_smoke64_arm64")
    build64.build_elf64([exe_p], work, out_bin, shards=4, strict=True)

    env = dict(os.environ, ELF64_HEADLESS="1")
    res = subprocess.run([out_bin], env=env, capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"opengl_smoke64 exited with {res.returncode}"
    assert "OPENGL_SMOKE64 PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def make_import_lib32(tmp: str, dll_name: str, exports: list[str]) -> str:
    lld_link = find_lld_link()
    def_path = os.path.join(tmp, f"{dll_name}.x86.def")
    lib_path = os.path.join(tmp, f"{dll_name}.x86.lib")
    with open(def_path, "w") as f:
        f.write(f"LIBRARY {dll_name}\nEXPORTS\n")
        for sym in exports:
            f.write(f"  {sym}\n")
    subprocess.check_call([lld_link, "/machine:x86", f"/def:{def_path}", f"/out:{lib_path}"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return lib_path


def _make_stdcall_lib32(lld_link: str, tmp: str, dll_name: str, syms: list[str]) -> str:
    stem = os.path.splitext(dll_name)[0]
    def_p = os.path.join(tmp, f"{stem}_32.def")
    lib_p = os.path.join(tmp, f"{stem}_32.lib")
    with open(def_p, "w") as f:
        f.write(f"LIBRARY {dll_name}\nEXPORTS\n")
        for sym in syms:
            f.write(f"  {sym}\n")
    subprocess.check_call([lld_link, "/machine:x86", f"/def:{def_p}", f"/out:{lib_p}"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return lib_p


def test_win32_smoke(tmp: str) -> None:
    lld_link = find_lld_link()
    k32_lib = _make_stdcall_lib32(lld_link, tmp, "kernel32.dll", [
        "_ExitProcess@4", "_GetProcessHeap@0", "_HeapAlloc@12", "_HeapFree@12",
        "_TlsAlloc@0", "_TlsSetValue@8", "_TlsGetValue@4", "_GetTickCount@0",
        "_RaiseException@16", "_CreateFileA@28", "_WriteFile@20", "_ReadFile@20",
        "_SetFilePointer@16", "_CloseHandle@4", "_DeleteFileA@4",
    ])
    adv_lib = _make_stdcall_lib32(lld_link, tmp, "advapi32.dll", [
        "_RegCreateKeyExA@36", "_RegSetValueExA@24", "_RegQueryValueExA@24", "_RegCloseKey@4",
    ])
    rpc_lib = _make_stdcall_lib32(lld_link, tmp, "rpcrt4.dll", [
        "_UuidCreate@4", "_UuidToStringA@8", "_RpcStringFreeA@4",
    ])
    ws_lib = _make_stdcall_lib32(lld_link, tmp, "wsock32.dll", ["_htonl@4", "_ntohl@4"])
    st_lib = make_import_lib32(tmp, "steam_api.dll", ["SteamInternal_CreateInterface"])
    u32_lib = _make_stdcall_lib32(lld_link, tmp, "user32.dll", [
        "_RegisterClassA@4", "_CreateWindowExA@48", "_ShowWindow@8", "_DestroyWindow@4",
        "_DefWindowProcA@16", "_SendMessageA@16", "_CreateMenu@0", "_CreatePopupMenu@0",
        "_AppendMenuA@16", "_SetMenu@8", "_GetSubMenu@8", "_GetMenuItemCount@4",
        "_DialogBoxParamA@20", "_EndDialog@8", "_SetDlgItemInt@16", "_GetDlgItemInt@16",
        "_CheckDlgButton@12", "_IsDlgButtonChecked@8", "_GetDC@4", "_ReleaseDC@8", "_FillRect@12",
    ])
    gdi_lib = _make_stdcall_lib32(lld_link, tmp, "gdi32.dll", [
        "_CreateSolidBrush@4", "_GetPixel@12", "_DeleteObject@4",
        "_SetTextColor@8", "_TextOutA@20",
    ])
    dd_lib = _make_stdcall_lib32(lld_link, tmp, "ddraw.dll", ["_DirectDrawCreateEx@16"])
    d9_lib = _make_stdcall_lib32(lld_link, tmp, "d3d9.dll", ["_Direct3DCreate9@4"])
    ucrt_lib = make_import_lib32(tmp, "ucrtbase.dll", ["printf"])

    exe_o = os.path.join(tmp, "win32_smoke.obj")
    exe_p = os.path.join(tmp, "win32_smoke.exe")
    subprocess.check_call([
        "clang", "-target", "i686-pc-windows-msvc", "-O2", "-mno-sse",
        "-c", os.path.join(FIX_DIR, "win32_smoke.c"), "-o", exe_o,
    ])
    subprocess.check_call([
        lld_link, "/machine:x86", "/entry:main", "/subsystem:console",
        exe_o, k32_lib, adv_lib, rpc_lib, ws_lib, st_lib, u32_lib, gdi_lib, dd_lib, d9_lib, ucrt_lib, f"/out:{exe_p}",
    ])

    work = os.path.join(tmp, "build_win32_smoke")
    out_bin = os.path.join(tmp, "win32_smoke_arm64")
    build64.build_elf64([exe_p], work, out_bin, shards=2, strict=True)

    env = dict(os.environ)
    env["ELF64_HEADLESS"] = "1"
    res = subprocess.run([out_bin], capture_output=True, text=True, check=False, env=env)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"win32_smoke exited with {res.returncode}"
    assert "WIN32_SMOKE PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def _pack_i386_macho_exec(obj_path: str, out_path: str) -> None:
    """Link a compiled i386 Mach-O .o into a real MH_EXECUTE Mach-O 32-bit i386 binary."""
    import struct
    with open(obj_path, "rb") as f:
        raw = f.read()
    magic, cputype, cpusub, _ft, ncmds, _szc, _fl = struct.unpack_from("<IIIIIII", raw, 0)
    assert magic == 0xFEEDFACE and cputype == 7
    sects = []
    symoff = nsyms = stroff = strsize = 0
    pos = 28
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw, pos)
        if cmd == 0x1:  # LC_SEGMENT
            nsects = struct.unpack_from("<I", raw, pos + 48)[0]
            spos = pos + 56
            for _s in range(nsects):
                sn, gn, addr, sz, off, al, reloff, nreloc, fl, r1, r2 = struct.unpack_from("<16s16sIIIIIIIII", raw, spos)
                sects.append({
                    "name": sn.split(b"\x00", 1)[0].decode(),
                    "seg": gn.split(b"\x00", 1)[0].decode(),
                    "addr": addr, "size": sz, "off": off,
                    "reloff": reloff, "nreloc": nreloc,
                    "data": bytearray(raw[off : off + sz]),
                })
                spos += 68
        elif cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", raw, pos + 8)
        pos += csz

    def rstr(idx: int) -> str:
        end = raw.find(b"\x00", stroff + idx)
        return raw[stroff + idx : end].decode("utf-8", errors="replace")

    obj_syms = []
    for i in range(nsyms):
        sx, ntype, nsect, ndesc, nval = struct.unpack_from("<IBBHI", raw, symoff + i * 12)
        obj_syms.append((rstr(sx), ntype, nsect, nval))

    # Layout in __TEXT @ 0x00004000: [hdr 0x1000][text][stubs][cstring]
    # Collect external undefined symbols needed for stubs
    ext_syms: list[str] = []
    for name, ntype, nsect, _nv in obj_syms:
        if (ntype & 0x0E) == 0 and (ntype & 0x01) and name not in ext_syms:
            ext_syms.append(name)

    base_va = 0x00004000
    text_va = base_va + 0x1000
    sec_vas = []
    cur_va = text_va
    for s in sects:
        cur_va = (cur_va + 15) & ~15
        sec_vas.append(cur_va)
        cur_va += s["size"]
    stubs_va = (cur_va + 15) & ~15
    stub_va_map = {name: stubs_va + i * 5 for i, name in enumerate(ext_syms)}
    stubs_sz = len(ext_syms) * 5
    text_end = (stubs_va + stubs_sz + 0xFFF) & ~0xFFF

    # Apply i386 relocations inside each section
    for si, s in enumerate(sects):
        for ri in range(s["nreloc"]):
            r_addr, r_val = struct.unpack_from("<iI", raw, s["reloff"] + ri * 8)
            if r_addr < 0:  # scattered reloc
                continue
            r_symnum = r_val & 0x00FFFFFF
            r_pcrel = (r_val >> 24) & 1
            r_ext = (r_val >> 27) & 1
            if r_ext:
                sname, ntype, nsect, nval = obj_syms[r_symnum]
                if sname in stub_va_map:
                    target = stub_va_map[sname]
                else:
                    target = sec_vas[nsect - 1] + (nval - sects[nsect - 1]["addr"])
            else:
                tsec = r_symnum - 1
                addend = struct.unpack_from("<i", s["data"], r_addr)[0]
                orig_target = (s["addr"] + r_addr + 4 + addend) if r_pcrel else addend
                target = sec_vas[tsec] + (orig_target - sects[tsec]["addr"])
            place_va = sec_vas[si] + r_addr
            if r_pcrel:
                val = (target - (place_va + 4)) & 0xFFFFFFFF
            else:
                val = target & 0xFFFFFFFF
            struct.pack_into("<I", s["data"], r_addr, val)

    # Build __TEXT file image (header + sections + 5-byte stub placeholders)
    text_img = bytearray(text_end - base_va)
    for si, s in enumerate(sects):
        off = sec_vas[si] - base_va
        text_img[off : off + s["size"]] = s["data"]
    for i in range(len(ext_syms)):
        off = (stubs_va + i * 5) - base_va
        text_img[off : off + 5] = b"\xF4\x90\x90\x90\x90"  # stub slot (intercepted by prep32)

    # Find _main VA
    main_va = 0
    out_syms = []
    strtab = bytearray(b"\x00")
    for name, ntype, nsect, nval in obj_syms:
        if (ntype & 0x0E) == 0x0E and nsect >= 1:
            va = sec_vas[nsect - 1] + (nval - sects[nsect - 1]["addr"])
            if name == "_main":
                main_va = va
            sx = len(strtab)
            strtab += name.encode() + b"\x00"
            out_syms.append((sx, 0x0F, 1, 0, va))
    ext_sym_indices = []
    for name in ext_syms:
        ext_sym_indices.append(len(out_syms))
        sx = len(strtab)
        strtab += name.encode() + b"\x00"
        out_syms.append((sx, 0x01, 0, 0, 0))

    # Build Mach-O load commands: LC_SEGMENT(__TEXT w/ 2 sections: __text + __symbol_stub), LC_SYMTAB, LC_DYSYMTAB, LC_MAIN
    symoff_out = len(text_img)
    indoff_out = symoff_out + len(out_syms) * 12
    stroff_out = indoff_out + len(ext_sym_indices) * 4

    lc_seg_sz = 56 + 2 * 68
    lc_sym_sz = 24
    lc_dysym_sz = 80
    lc_main_sz = 24
    sizeofcmds = lc_seg_sz + lc_sym_sz + lc_dysym_sz + lc_main_sz

    hdr = bytearray()
    hdr += struct.pack("<IIIIIII", 0xFEEDFACE, 7, 3, 2, 4, sizeofcmds, 0)
    # LC_SEGMENT __TEXT
    hdr += struct.pack("<II16sIIIIIIII", 0x1, lc_seg_sz, b"__TEXT", base_va, len(text_img), 0, len(text_img), 7, 5, 2, 0)
    # Section 1: __text
    hdr += struct.pack("<16s16sIIIIIIIII", b"__text", b"__TEXT", text_va, sects[0]["size"], text_va - base_va, 4, 0, 0, 0x80000400, 0, 0)
    # Section 2: __symbol_stub (S_SYMBOL_STUBS=8, res1=0, res2=5)
    hdr += struct.pack("<16s16sIIIIIIIII", b"__symbol_stub", b"__TEXT", stubs_va, stubs_sz, stubs_va - base_va, 0, 0, 0, 0x80000408, 0, 5)
    # LC_SYMTAB
    hdr += struct.pack("<IIIIII", 0x2, lc_sym_sz, symoff_out, len(out_syms), stroff_out, len(strtab))
    # LC_DYSYMTAB
    dysym = bytearray(lc_dysym_sz)
    struct.pack_into("<II", dysym, 0, 0xB, lc_dysym_sz)
    struct.pack_into("<II", dysym, 56, indoff_out, len(ext_sym_indices))
    hdr += dysym
    # LC_MAIN
    hdr += struct.pack("<IIQQ", 0x80000028, lc_main_sz, main_va - base_va, 0)

    text_img[: len(hdr)] = hdr
    with open(out_path, "wb") as f:
        f.write(text_img)
        for sx, nt, ns, nd, nv in out_syms:
            f.write(struct.pack("<IBBHI", sx, nt, ns, nd, nv))
        for idx in ext_sym_indices:
            f.write(struct.pack("<I", idx))
        f.write(strtab)


def test_macho32_smoke(tmp: str) -> None:
    obj_p = os.path.join(tmp, "macho32_smoke.o")
    exe_p = os.path.join(tmp, "macho32_smoke")
    subprocess.check_call([
        "clang", "-target", "i386-apple-darwin", "-O2", "-fno-pic", "-mno-sse",
        "-c", os.path.join(FIX_DIR, "macho32_smoke.c"), "-o", obj_p,
    ])
    _pack_i386_macho_exec(obj_p, exe_p)

    work = os.path.join(tmp, "build_macho32_smoke")
    out_bin = os.path.join(tmp, "macho32_smoke_arm64")
    build64.build_elf64([exe_p], work, out_bin, shards=2, strict=True)

    res = subprocess.run([out_bin], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"macho32_smoke exited with {res.returncode}"
    assert "MACHO32_SMOKE PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def test_macho64_smoke(tmp: str) -> None:
    x64_p = os.path.join(tmp, "macho64_smoke_x64")
    subprocess.check_call([
        "clang", "-arch", "x86_64", "-O2", "-framework", "CoreFoundation",
        os.path.join(FIX_DIR, "macho64_smoke.c"), "-o", x64_p,
    ])
    work = os.path.join(tmp, "build_macho64_smoke")
    out_bin = os.path.join(tmp, "macho64_smoke_arm64")
    build64.build_elf64([x64_p], work, out_bin, shards=2, strict=True)
    res = subprocess.run([out_bin], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"macho64_smoke exited with {res.returncode}"
    assert "MACHO64_SMOKE PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def test_vst2_au_smoke(tmp: str) -> None:
    vst_dir = os.path.join(tmp, "GainSmoke.vst")
    vst_bin = os.path.join(vst_dir, "Contents", "MacOS", "GainSmoke")
    os.makedirs(os.path.dirname(vst_bin), exist_ok=True)
    subprocess.check_call([
        "clang", "-arch", "x86_64", "-bundle", "-O2",
        os.path.join(FIX_DIR, "vst2_smoke.c"), "-o", vst_bin,
    ])
    comp = recomp_vst2.build_vst2_au(
        vst_dir, os.path.join(tmp, "build_vst2_au"),
        os.path.join(tmp, "GainSmoke.component"), name="GainSmoke", strict=True,
    )
    comp_bin = os.path.join(comp, "Contents", "MacOS", "GainSmoke")
    host = os.path.join(tmp, "au_host_check")
    subprocess.check_call([
        "clang", "-O2", "-framework", "AudioToolbox",
        os.path.join(FIX_DIR, "au_host_check.c"), "-o", host,
    ])
    res = subprocess.run([host, comp_bin], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"vst2_au_smoke exited with {res.returncode}"
    assert "VST2_AU_SMOKE PASS" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def test_mono_bridge64(tmp: str) -> None:
    mcs = shutil.which("mcs") or ("/opt/homebrew/bin/mcs" if os.path.exists("/opt/homebrew/bin/mcs") else None)
    if not mcs:
        print("MONO_BRIDGE64 SKIP (mcs not installed)")
        return
    cs_dll = os.path.join(tmp, "mono_game.dll")
    subprocess.check_call([mcs, "-target:library", f"-out:{cs_dll}", os.path.join(FIX_DIR, "mono_game.cs")])
    def_p = os.path.join(tmp, "mono.def")
    lib_p = os.path.join(tmp, "mono.lib")
    with open(def_p, "w") as f:
        f.write("LIBRARY mono-2.0-bdwgc.dll\nEXPORTS\n" + "\n".join([
            "mono_jit_init", "mono_jit_cleanup", "mono_add_internal_call",
            "mono_domain_assembly_open", "mono_assembly_get_image",
            "mono_class_from_name", "mono_class_get_method_from_name",
            "mono_runtime_invoke", "mono_object_unbox",
        ]) + "\n")
    crt_def = os.path.join(tmp, "ucrt.def")
    crt_lib = os.path.join(tmp, "ucrt.lib")
    with open(crt_def, "w") as f:
        f.write("LIBRARY ucrtbase.dll\nEXPORTS\nprintf\n")
    lld = find_lld_link()
    subprocess.check_call([lld, "/lib", "/machine:x64", f"/def:{def_p}", f"/out:{lib_p}"])
    subprocess.check_call([lld, "/lib", "/machine:x64", f"/def:{crt_def}", f"/out:{crt_lib}"])
    obj_p = os.path.join(tmp, "mono_host.obj")
    exe_p = os.path.join(tmp, "mono_host_smoke.exe")
    subprocess.check_call([
        "clang", "-target", "x86_64-pc-windows-msvc", "-O2", "-fno-builtin",
        "-c", os.path.join(FIX_DIR, "mono_host_smoke.c"), "-o", obj_p,
    ])
    subprocess.check_call([lld, "/entry:main", "/subsystem:console", "/nodefaultlib",
                           obj_p, lib_p, crt_lib, f"/out:{exe_p}"])
    out_bin = os.path.join(tmp, "mono_host_arm64")
    build64.build_elf64([exe_p], os.path.join(tmp, "build_mono"), out_bin, shards=2, strict=True)
    res = subprocess.run([out_bin, cs_dll], capture_output=True, text=True, check=False)
    print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    assert res.returncode == 0, f"mono_host_smoke exited with {res.returncode}"
    assert "MONO_BRIDGE64 PASS val=42" in res.stdout, f"unexpected stdout: {res.stdout!r}"


def main() -> int:
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    valid = ("all", "smoke64", "vulkan", "win64", "d3d11", "d3d12", "opengl", "win32", "macho32", "macho64", "vst2", "mono")
    if which not in valid:
        print(f"Unknown E2E target: {which!r} (expected one of: {', '.join(valid)})", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="x64_mac_recomp_e2e_") as tmp:
        if which in ("all", "smoke64"):
            test_smoke64(tmp)
        if which in ("all", "vulkan"):
            test_vk_smoke64(tmp)
        if which in ("all", "win64"):
            test_win_smoke64(tmp)
        if which in ("all", "d3d11"):
            test_d3d11_smoke64(tmp)
        if which in ("all", "d3d12"):
            test_d3d12_smoke64(tmp)
        if which in ("all", "opengl"):
            test_opengl_smoke64(tmp)
        if which in ("all", "win32"):
            test_win32_smoke(tmp)
        if which in ("all", "macho32"):
            test_macho32_smoke(tmp)
        if which in ("all", "macho64"):
            test_macho64_smoke(tmp)
        if which in ("all", "vst2"):
            test_vst2_au_smoke(tmp)
        if which in ("all", "mono"):
            test_mono_bridge64(tmp)
    print("E2E OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
