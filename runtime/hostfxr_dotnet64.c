#include "runtime64.h"
#include "win64_abi.h"

#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern _Thread_local CPU64 *g_tls_cpu;

static _Thread_local CPU64 g_gd_bg_cpu;
static _Thread_local int   g_gd_bg_cpu_init = 0;

static CPU64 *gd_thread_cpu(void) {
    if (g_tls_cpu) return g_tls_cpu;
    if (!g_gd_bg_cpu_init) {
        rt_init_thread_cpu(&g_gd_bg_cpu, 1024 * 1024);
        g_gd_bg_cpu_init = 1;
    }
    g_tls_cpu = &g_gd_bg_cpu;
    return &g_gd_bg_cpu;
}

/* Full Win64 x86_64 invocation helper supporting up to 8 args (int/ptr/float/double). */
static uint64_t gd_invoke_win64(CPU64 *c, uint64_t target,
                                const uint64_t *iargs, const double *dargs,
                                uint32_t fp_mask, int nargs, double *out_xmm0) {
    if (!target) {
        if (out_xmm0) *out_xmm0 = 0.0;
        return 0;
    }
    uint64_t saved_rcx = c->rcx, saved_rdx = c->rdx, saved_r8  = c->r8,  saved_r9  = c->r9;
    uint64_t saved_r10 = c->r10, saved_r11 = c->r11, saved_rax = c->rax;
    uint64_t saved_rip = c->rip, saved_rsp = c->rsp;
    Xmm128   saved_xmm[6];
    memcpy(saved_xmm, c->xmm, sizeof(saved_xmm));

    /* 32B shadow space + up to 4 stack args = 64B, 16-byte aligned before push retaddr. */
    c->rsp = (c->rsp - 80ULL) & ~15ULL;
    for (int i = 4; i < nargs && i < 8; i++) {
        W64(c->rsp + (uint64_t)i * 8ULL, iargs[i]);
    }
    push64(c, 0xDEADBEEFCAFEBABEULL);

    if (nargs > 0) { c->rcx = iargs[0]; if (dargs && (fp_mask & 1U)) c->xmm[0].df[0] = dargs[0]; }
    if (nargs > 1) { c->rdx = iargs[1]; if (dargs && (fp_mask & 2U)) c->xmm[1].df[0] = dargs[1]; }
    if (nargs > 2) { c->r8  = iargs[2]; if (dargs && (fp_mask & 4U)) c->xmm[2].df[0] = dargs[2]; }
    if (nargs > 3) { c->r9  = iargs[3]; if (dargs && (fp_mask & 8U)) c->xmm[3].df[0] = dargs[3]; }

    rt_call(c, target);
    uint64_t ret = c->rax;
    double fret = c->xmm[0].df[0];

    c->rcx = saved_rcx; c->rdx = saved_rdx; c->r8  = saved_r8;  c->r9  = saved_r9;
    c->r10 = saved_r10; c->r11 = saved_r11; c->rax = saved_rax;
    c->rip = saved_rip; c->rsp = saved_rsp;
    memcpy(c->xmm, saved_xmm, sizeof(saved_xmm));
    if (out_xmm0) *out_xmm0 = fret;
    return ret;
}

#include "hostfxr_dotnet_gen.inc"

/* ---- Native macOS ARM64 libhostfxr.dylib bridge ---- */
typedef struct {
    size_t      size;
    const char *host_path;
    const char *dotnet_root;
} NativeHostfxrInitParams;

typedef int32_t (*PFN_hostfxr_init_rc)(const char *rc_path, const NativeHostfxrInitParams *params, void **out_handle);
typedef int32_t (*PFN_hostfxr_init_cli)(int argc, const char **argv, const NativeHostfxrInitParams *params, void **out_handle);
typedef int32_t (*PFN_hostfxr_get_del)(void *handle, int32_t type, void **out_del);
typedef int32_t (*PFN_hostfxr_close)(void *handle);
typedef int32_t (*PFN_load_asm_and_get_fp)(const char *asm_path, const char *type_name, const char *method_name,
                                           const char *del_type, void *reserved, void **out_fn);
typedef int32_t (*PFN_get_fp)(const char *type_name, const char *method_name,
                              const char *del_type, void *load_ctx, void *reserved, void **out_fn);
typedef int32_t (*PFN_load_asm)(const char *asm_path, void *load_ctx, void *reserved);
typedef uint8_t (*PFN_godot_init_game)(void *godot_dll, void *out_mc, void *uc, int32_t uc_size);

static void *g_hfxr_dl = NULL;
static char  g_dotnet_root[512] = {0};
static PFN_hostfxr_init_rc      g_hfxr_init_rc  = NULL;
static PFN_hostfxr_init_cli     g_hfxr_init_cli = NULL;
static PFN_hostfxr_get_del      g_hfxr_get_del  = NULL;
static PFN_hostfxr_close        g_hfxr_close    = NULL;
static PFN_load_asm_and_get_fp  g_native_load_asm_fp = NULL;
static PFN_get_fp               g_native_get_fp      = NULL;
static PFN_load_asm             g_native_load_asm    = NULL;
static PFN_godot_init_game      g_native_godot_init  = NULL;

static int ensure_hostfxr_loaded(void) {
    if (g_hfxr_dl) return 1;
    const char *roots[] = {
        getenv("DOTNET_ROOT"),
        "/opt/homebrew/opt/dotnet@9/libexec",
        "/opt/homebrew/opt/dotnet/libexec",
        "/usr/local/share/dotnet",
        NULL
    };
    for (int i = 0; roots[i]; i++) {
        if (!roots[i][0]) continue;
        char fxr_dir[768];
        snprintf(fxr_dir, sizeof(fxr_dir), "%s/host/fxr", roots[i]);
        DIR *d = opendir(fxr_dir);
        if (!d) continue;
        struct dirent *de;
        char best[1024] = {0};
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char cand[1024];
            snprintf(cand, sizeof(cand), "%s/%s/libhostfxr.dylib", fxr_dir, de->d_name);
            if (access(cand, R_OK) == 0) {
                snprintf(best, sizeof(best), "%s", cand);
            }
        }
        closedir(d);
        if (best[0]) {
            g_hfxr_dl = dlopen(best, RTLD_LAZY | RTLD_GLOBAL);
            if (g_hfxr_dl) {
                snprintf(g_dotnet_root, sizeof(g_dotnet_root), "%s", roots[i]);
                g_hfxr_init_rc  = (PFN_hostfxr_init_rc)dlsym(g_hfxr_dl, "hostfxr_initialize_for_runtime_config");
                g_hfxr_init_cli = (PFN_hostfxr_init_cli)dlsym(g_hfxr_dl, "hostfxr_initialize_for_dotnet_command_line");
                g_hfxr_get_del  = (PFN_hostfxr_get_del)dlsym(g_hfxr_dl, "hostfxr_get_runtime_delegate");
                g_hfxr_close    = (PFN_hostfxr_close)dlsym(g_hfxr_dl, "hostfxr_close");
                fprintf(stderr, "[hostfxr] loaded native ARM64 %s (DOTNET_ROOT=%s)\n", best, g_dotnet_root);
                return 1;
            }
        }
    }
    fprintf(stderr, "[hostfxr] ERROR: native ARM64 libhostfxr.dylib not found (install dotnet@9)\n");
    return 0;
}

static void remap_dotnet_path(const char *win_u8, char *out, size_t cap) {
    char px[1024];
    win32_path_to_posix(win_u8, px, sizeof(px));
    const char *override_dir = getenv("ELF64_DOTNET_DIR");
    if (override_dir && *override_dir) {
        const char *base = strrchr(px, '/');
        base = base ? base + 1 : px;
        char cand[1024];
        snprintf(cand, sizeof(cand), "%s/%s", override_dir, base);
        if (access(cand, R_OK) == 0) {
            snprintf(out, cap, "%s", cand);
            return;
        }
    }
    snprintf(out, cap, "%s", px);
}

static void w_godot_dotnet_init(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_native_godot_init) { c->rax = 0; return; }
    void    *godot_dll = (void *)(uintptr_t)c->rcx;
    uint64_t out_mc_va = c->rdx;
    uint64_t in_uc_va  = c->r8;
    int32_t  uc_size   = (int32_t)c->r9;

    int n_uc = (in_uc_va && uc_size > 0) ? (uc_size / 8) : 0;
    if (n_uc > GD_UC_COUNT) n_uc = GD_UC_COUNT;
    memset(g_gd_ucb_guest, 0, sizeof(g_gd_ucb_guest));
    for (int i = 0; i < n_uc; i++) {
        g_gd_ucb_guest[i] = R64(in_uc_va + (uint64_t)i * 8ULL);
    }
    fprintf(stderr, "[hostfxr] InitializeFromGameProject(uc=%d/%d, uc_size=%d)\n",
            n_uc, GD_UC_COUNT, uc_size);

    memset(g_gd_mcb_native, 0, sizeof(g_gd_mcb_native));
    uint8_t ok = g_native_godot_init(godot_dll, g_gd_mcb_native, (void *)g_gd_ucb_arm64,
                                     (int32_t)(GD_UC_COUNT * sizeof(void *)));
    fprintf(stderr, "[hostfxr] InitializeFromGameProject -> %u\n", (unsigned)ok);

    if (ok && out_mc_va) {
        for (int i = 0; i < GD_MC_COUNT; i++) {
            uint64_t thunk = g_gd_mcb_native[i]
                ? rt_alloc_dynamic_thunk(g_gd_mcb_names[i], g_gd_mcb_shims[i], NULL)
                : 0;
            W64(out_mc_va + (uint64_t)i * 8ULL, thunk);
        }
    }
    c->rax = ok;
}

static void w_load_assembly_and_get_fp(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_native_load_asm_fp) { c->rax = (uint64_t)(int64_t)-1; return; }
    char asm_raw[1024], asm_path[1024], type_u8[512], method_u8[256], del_buf[512];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, asm_raw, sizeof(asm_raw));
    remap_dotnet_path(asm_raw, asm_path, sizeof(asm_path));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, type_u8, sizeof(type_u8));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r8, method_u8, sizeof(method_u8));

    const char *del_ptr = NULL;
    if (c->r9 == ~0ULL) {
        del_ptr = (const char *)(intptr_t)-1; /* UNMANAGEDCALLERSONLY_METHOD */
    } else if (c->r9 != 0) {
        win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r9, del_buf, sizeof(del_buf));
        del_ptr = del_buf;
    }
    void *reserved = (void *)(uintptr_t)win64_arg_i(c, 4);
    uint64_t out_va = win64_arg_i(c, 5);

    void *native_fn = NULL;
    int32_t rc = g_native_load_asm_fp(asm_path, type_u8, method_u8, del_ptr, reserved, &native_fn);
    fprintf(stderr, "[hostfxr] load_assembly_and_get_fp(%s, %s, %s) -> rc=0x%x fn=%p\n",
            asm_path, type_u8, method_u8, (unsigned)rc, native_fn);
    if (rc == 0 && native_fn && out_va) {
        g_native_godot_init = (PFN_godot_init_game)native_fn;
        uint64_t thunk = rt_alloc_dynamic_thunk("GodotPlugins::InitializeFromGameProject", w_godot_dotnet_init, NULL);
        W64(out_va, thunk);
    } else if (out_va) {
        W64(out_va, 0);
    }
    c->rax = (uint64_t)(int64_t)rc;
}

static void w_get_fp(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_native_get_fp) { c->rax = (uint64_t)(int64_t)-1; return; }
    char type_u8[512], method_u8[256], del_buf[512];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, type_u8, sizeof(type_u8));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, method_u8, sizeof(method_u8));
    const char *del_ptr = NULL;
    if (c->r8 == ~0ULL) del_ptr = (const char *)(intptr_t)-1;
    else if (c->r8 != 0) { win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r8, del_buf, sizeof(del_buf)); del_ptr = del_buf; }
    void *load_ctx = (void *)(uintptr_t)c->r9;
    void *reserved = (void *)(uintptr_t)win64_arg_i(c, 4);
    uint64_t out_va = win64_arg_i(c, 5);
    void *native_fn = NULL;
    int32_t rc = g_native_get_fp(type_u8, method_u8, del_ptr, load_ctx, reserved, &native_fn);
    if (rc == 0 && native_fn && out_va) {
        g_native_godot_init = (PFN_godot_init_game)native_fn;
        W64(out_va, rt_alloc_dynamic_thunk("GodotPlugins::Init", w_godot_dotnet_init, NULL));
    }
    c->rax = (uint64_t)(int64_t)rc;
}

static void w_load_asm(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_native_load_asm) { c->rax = (uint64_t)(int64_t)-1; return; }
    char raw[1024], mapped[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, raw, sizeof(raw));
    remap_dotnet_path(raw, mapped, sizeof(mapped));
    int32_t rc = g_native_load_asm(mapped, (void *)(uintptr_t)c->rdx, (void *)(uintptr_t)c->r8);
    fprintf(stderr, "[hostfxr] load_assembly(%s) -> rc=0x%x\n", mapped, (unsigned)rc);
    c->rax = (uint64_t)(int64_t)rc;
}

static void w_hostfxr_init_rc(CPU64 *c, void *ud) {
    (void)ud;
    if (!ensure_hostfxr_loaded() || !g_hfxr_init_rc) { c->rax = (uint64_t)(int64_t)-1; return; }
    char raw[1024], rc_path[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, raw, sizeof(raw));
    remap_dotnet_path(raw, rc_path, sizeof(rc_path));
    NativeHostfxrInitParams np = { sizeof(NativeHostfxrInitParams), NULL, g_dotnet_root };
    void *handle = NULL;
    int32_t rc = g_hfxr_init_rc(rc_path, &np, &handle);
    fprintf(stderr, "[hostfxr] initialize_for_runtime_config(%s) -> rc=0x%x handle=%p\n",
            rc_path, (unsigned)rc, handle);
    if (c->r8) W64(c->r8, (uint64_t)(uintptr_t)handle);
    c->rax = (uint64_t)(int64_t)rc;
}

static void w_hostfxr_init_cli(CPU64 *c, void *ud) {
    (void)ud;
    if (!ensure_hostfxr_loaded() || !g_hfxr_init_cli) { c->rax = (uint64_t)(int64_t)-1; return; }
    int argc = (int)c->rcx;
    if (argc < 0) argc = 0;
    if (argc > 32) argc = 32;
    char *argv_u8[32] = {0};
    for (int i = 0; i < argc; i++) {
        uint64_t wp = R64(c->rdx + (uint64_t)i * 8ULL);
        char raw[1024], mapped[1024];
        win32_w16_to_u8((const uint16_t *)(uintptr_t)wp, raw, sizeof(raw));
        remap_dotnet_path(raw, mapped, sizeof(mapped));
        argv_u8[i] = strdup(mapped);
    }
    NativeHostfxrInitParams np = { sizeof(NativeHostfxrInitParams), NULL, g_dotnet_root };
    void *handle = NULL;
    int32_t rc = g_hfxr_init_cli(argc, (const char **)argv_u8, &np, &handle);
    fprintf(stderr, "[hostfxr] initialize_for_dotnet_command_line(argc=%d, argv0=%s) -> rc=0x%x handle=%p\n",
            argc, argc > 0 ? argv_u8[0] : "", (unsigned)rc, handle);
    for (int i = 0; i < argc; i++) free(argv_u8[i]);
    if (c->r9) W64(c->r9, (uint64_t)(uintptr_t)handle);
    c->rax = (uint64_t)(int64_t)rc;
}

static void w_hostfxr_get_delegate(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_hfxr_get_del) { c->rax = (uint64_t)(int64_t)-1; return; }
    void *handle = (void *)(uintptr_t)c->rcx;
    int32_t dtype = (int32_t)c->rdx;
    uint64_t out_va = c->r8;
    void *native_del = NULL;
    int32_t rc = g_hfxr_get_del(handle, dtype, &native_del);
    fprintf(stderr, "[hostfxr] get_runtime_delegate(type=%d) -> rc=0x%x del=%p\n", dtype, (unsigned)rc, native_del);
    if (rc == 0 && native_del && out_va) {
        if (dtype == 5 /* hdt_load_assembly_and_get_function_pointer */) {
            g_native_load_asm_fp = (PFN_load_asm_and_get_fp)native_del;
            W64(out_va, rt_alloc_dynamic_thunk("hostfxr::load_assembly_and_get_fp", w_load_assembly_and_get_fp, NULL));
        } else if (dtype == 6 /* hdt_get_function_pointer */) {
            g_native_get_fp = (PFN_get_fp)native_del;
            W64(out_va, rt_alloc_dynamic_thunk("hostfxr::get_fp", w_get_fp, NULL));
        } else if (dtype == 7 /* hdt_load_assembly */) {
            g_native_load_asm = (PFN_load_asm)native_del;
            W64(out_va, rt_alloc_dynamic_thunk("hostfxr::load_assembly", w_load_asm, NULL));
        } else {
            W64(out_va, 0);
        }
    }
    c->rax = (uint64_t)(int64_t)rc;
}

static void w_hostfxr_close(CPU64 *c, void *ud) {
    (void)ud;
    int32_t rc = g_hfxr_close ? g_hfxr_close((void *)(uintptr_t)c->rcx) : 0;
    c->rax = (uint64_t)(int64_t)rc;
}

void rt_register_hostfxr_dotnet(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    REG("hostfxr_initialize_for_runtime_config", w_hostfxr_init_rc);
    REG("hostfxr_initialize_for_dotnet_command_line", w_hostfxr_init_cli);
    REG("hostfxr_get_runtime_delegate", w_hostfxr_get_delegate);
    REG("hostfxr_close", w_hostfxr_close);
    #undef REG
}
