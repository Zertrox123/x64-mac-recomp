#include "runtime64.h"
#include "win64_abi.h"

#include <SDL2/SDL.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Native Win32 WGL + OpenGL (opengl32.dll / gdi32.dll) -> macOS OpenGL.framework + SDL2 GL bridge.
 * Enables Godot 3.x (GLES3), Godot 4.x Compatibility renderer (OpenGL 3.3 Core),
 * GLFW, Raylib, SFML, SDL2+GL, and general OpenGL Windows x86_64 binaries.
 */

extern SDL_Window *win32_ensure_gl_window(uint64_t hwnd, int major, int minor, int core_profile);
extern uint64_t    win32_primary_hwnd(void);

static void *g_gl_dl = NULL;

static void *gl64_resolve(const char *name) {
    if (!name || !*name) return NULL;
    void *p = SDL_GL_GetProcAddress(name);
    if (p) return p;
    if (!g_gl_dl) {
        g_gl_dl = dlopen("/System/Library/Frameworks/OpenGL.framework/OpenGL", RTLD_LAZY | RTLD_GLOBAL);
    }
    return g_gl_dl ? dlsym(g_gl_dl, name) : NULL;
}

#include "opengl64_gen.inc"

typedef struct {
    SDL_GLContext ctx;
    SDL_Window   *win;
    uint64_t      hwnd;
} WglCtxObj;

#define MAX_WGL_CTXS 64
static WglCtxObj g_wgl_ctxs[MAX_WGL_CTXS];
static uint64_t  g_cur_hglrc = 0;
static uint64_t  g_cur_hdc   = 0;
static int       g_cur_pf    = 1;

static uint64_t hdc_to_hwnd(uint64_t hdc) {
    if (hdc >= 0x1000 && hdc < 0x1040) return hdc;
    return win32_primary_hwnd();
}

static uint64_t alloc_wgl_ctx(SDL_Window *win, SDL_GLContext ctx, uint64_t hwnd) {
    for (int i = 0; i < MAX_WGL_CTXS; i++) {
        if (!g_wgl_ctxs[i].ctx) {
            g_wgl_ctxs[i].ctx  = ctx;
            g_wgl_ctxs[i].win  = win;
            g_wgl_ctxs[i].hwnd = hwnd;
            return 0x6A0000ULL + (uint64_t)i;
        }
    }
    return 0;
}

static WglCtxObj *get_wgl_ctx(uint64_t h) {
    if (h < 0x6A0000ULL || h >= 0x6A0000ULL + MAX_WGL_CTXS) return NULL;
    WglCtxObj *o = &g_wgl_ctxs[h - 0x6A0000ULL];
    return o->ctx ? o : NULL;
}

static uint64_t create_gl_ctx_for_hdc(uint64_t hdc, int major, int minor, int core) {
    uint64_t hwnd = hdc_to_hwnd(hdc);
    SDL_Window *win = win32_ensure_gl_window(hwnd, major, minor, core);
    if (!win) return 0;
    SDL_GLContext ctx = SDL_GL_CreateContext(win);
    if (!ctx && core) {
        /* Retry with macOS 3.2 Core fallback if 4.1 failed */
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 2);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
        ctx = SDL_GL_CreateContext(win);
    }
    if (!ctx) {
        fprintf(stderr, "[opengl64] SDL_GL_CreateContext failed: %s\n", SDL_GetError());
        return 0;
    }
    return alloc_wgl_ctx(win, ctx, hwnd);
}

static void w_wglCreateContext(CPU64 *c, void *ud) {
    (void)ud;
    /* Default WGL context: use 4.1 Core when ELF64_GL_CORE=1, else 2.1 Compatibility for legacy GL. */
    int want_core = getenv("ELF64_GL_CORE") ? 1 : 0;
    c->rax = create_gl_ctx_for_hdc(c->rcx, want_core ? 4 : 2, want_core ? 1 : 1, want_core);
}

static void w_wglCreateContextAttribsARB(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hdc = c->rcx;
    uint64_t share_ctx = c->rdx;
    uint64_t attrib_va = c->r8;
    int major = 3, minor = 3, core = 1;
    if (attrib_va) {
        for (int i = 0; i < 64; i++) {
            uint32_t k = R32(attrib_va + (uint64_t)i * 8ULL);
            if (k == 0) break;
            uint32_t v = R32(attrib_va + (uint64_t)i * 8ULL + 4ULL);
            if (k == 0x2091 /* WGL_CONTEXT_MAJOR_VERSION_ARB */) major = (int)v;
            else if (k == 0x2092 /* WGL_CONTEXT_MINOR_VERSION_ARB */) minor = (int)v;
            else if (k == 0x9126 /* WGL_CONTEXT_PROFILE_MASK_ARB */) {
                core = (v & 1U) ? 1 : ((v & 2U) ? 0 : (major >= 3));
            }
        }
    }
    if (major >= 3) {
        /* macOS OpenGL only supports 3.2..4.1 in Core Profile. */
        core = 1;
        if (major > 4 || (major == 4 && minor > 1)) { major = 4; minor = 1; }
    }
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, share_ctx ? 1 : 0);
    c->rax = create_gl_ctx_for_hdc(hdc, major, minor, core);
}

static void w_wglDeleteContext(CPU64 *c, void *ud) {
    (void)ud;
    WglCtxObj *o = get_wgl_ctx(c->rcx);
    if (o) {
        if (g_cur_hglrc == c->rcx) { g_cur_hglrc = 0; g_cur_hdc = 0; }
        SDL_GL_DeleteContext(o->ctx);
        memset(o, 0, sizeof(*o));
    }
    c->rax = 1;
}

static void w_wglMakeCurrent(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hdc = c->rcx, hglrc = c->rdx;
    if (!hglrc) {
        g_cur_hglrc = 0;
        g_cur_hdc = 0;
        SDL_GL_MakeCurrent(NULL, NULL);
        c->rax = 1;
        return;
    }
    WglCtxObj *o = get_wgl_ctx(hglrc);
    if (!o) { c->rax = 0; return; }
    SDL_Window *win = o->win;
    if (hdc >= 0x1000 && hdc < 0x1040) {
        SDL_Window *hw = win32_hwnd_to_sdl(hdc);
        if (hw && (SDL_GetWindowFlags(hw) & SDL_WINDOW_OPENGL)) win = hw;
    }
    if (SDL_GL_MakeCurrent(win, o->ctx) == 0) {
        g_cur_hglrc = hglrc;
        g_cur_hdc   = hdc ? hdc : o->hwnd;
        c->rax = 1;
    } else {
        fprintf(stderr, "[opengl64] SDL_GL_MakeCurrent failed: %s\n", SDL_GetError());
        c->rax = 0;
    }
}

static void w_wglGetCurrentContext(CPU64 *c, void *ud) { (void)ud; c->rax = g_cur_hglrc; }
static void w_wglGetCurrentDC(CPU64 *c, void *ud)      { (void)ud; c->rax = g_cur_hdc; }
static void w_wglShareLists(CPU64 *c, void *ud)        { (void)ud; c->rax = 1; }

static void w_wglSwapIntervalEXT(CPU64 *c, void *ud) {
    (void)ud;
    int interval = (int)(int32_t)c->rcx;
    c->rax = (SDL_GL_SetSwapInterval(interval) == 0) ? 1 : 0;
}
static void w_wglGetSwapIntervalEXT(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(int64_t)SDL_GL_GetSwapInterval();
}

static const char g_wgl_exts[] =
    "WGL_ARB_create_context WGL_ARB_create_context_profile WGL_ARB_pixel_format "
    "WGL_ARB_multisample WGL_ARB_framebuffer_sRGB WGL_EXT_swap_control "
    "WGL_EXT_swap_control_tear WGL_ARB_extensions_string WGL_EXT_extensions_string";

static void w_wglGetExtensionsString(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)g_wgl_exts;
}

static void w_wglChoosePixelFormatARB(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t max_fmts = (uint32_t)win64_arg_i(c, 3);
    uint64_t fmts_va  = win64_arg_i(c, 4);
    uint64_t nfmt_va  = win64_arg_i(c, 5);
    if (fmts_va && max_fmts > 0) W32(fmts_va, 1);
    if (nfmt_va) W32(nfmt_va, 1);
    c->rax = 1;
}

static void w_wglGetPixelFormatAttribivARB(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t n = (uint32_t)win64_arg_i(c, 3);
    uint64_t attrs_va = win64_arg_i(c, 4);
    uint64_t vals_va  = win64_arg_i(c, 5);
    if (attrs_va && vals_va) {
        for (uint32_t i = 0; i < n && i < 64; i++) {
            uint32_t a = R32(attrs_va + (uint64_t)i * 4ULL);
            uint32_t v = 0;
            switch (a) {
                case 0x2001: v = 1; break;      /* WGL_DRAW_TO_WINDOW_ARB */
                case 0x2003: v = 0x2027; break; /* WGL_ACCELERATION_ARB -> FULL */
                case 0x2010: v = 1; break;      /* WGL_SUPPORT_OPENGL_ARB */
                case 0x2011: v = 1; break;      /* WGL_DOUBLE_BUFFER_ARB */
                case 0x2013: v = 0x202B; break; /* WGL_PIXEL_TYPE_ARB -> RGBA */
                case 0x2014: v = 32; break;     /* WGL_COLOR_BITS_ARB */
                case 0x2015: case 0x2017: case 0x2019: case 0x201B: v = 8; break;
                case 0x2022: v = 24; break;     /* WGL_DEPTH_BITS_ARB */
                case 0x2023: v = 8; break;      /* WGL_STENCIL_BITS_ARB */
                default: v = 0; break;
            }
            W32(vals_va + (uint64_t)i * 4ULL, v);
        }
    }
    c->rax = 1;
}

/* GDI32 pixel format & buffer swap wired to SDL2 GL */
static void w_ChoosePixelFormat(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void w_GetPixelFormat(CPU64 *c, void *ud)    { (void)ud; c->rax = (uint64_t)g_cur_pf; }
static void w_SetPixelFormat(CPU64 *c, void *ud) {
    (void)ud;
    g_cur_pf = (int)c->rdx ? (int)c->rdx : 1;
    c->rax = 1;
}
static void w_DescribePixelFormat(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t nbytes = (uint32_t)c->r8;
    uint64_t pfd_va = c->r9;
    if (pfd_va && nbytes >= 40) {
        memset((void *)(uintptr_t)pfd_va, 0, 40);
        W16(pfd_va + 0, 40);          /* nSize */
        W16(pfd_va + 2, 1);           /* nVersion */
        W32(pfd_va + 4, 0x25);        /* PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER */
        W8(pfd_va + 8, 0);            /* PFD_TYPE_RGBA */
        W8(pfd_va + 9, 32);           /* cColorBits */
        W8(pfd_va + 10, 8); W8(pfd_va + 12, 8); W8(pfd_va + 14, 8); W8(pfd_va + 16, 8);
        W8(pfd_va + 23, 24);          /* cDepthBits */
        W8(pfd_va + 24, 8);           /* cStencilBits */
    }
    c->rax = 1;
}
static void w_SwapBuffers(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hwnd = hdc_to_hwnd(c->rcx);
    SDL_Window *win = win32_hwnd_to_sdl(hwnd);
    if (!win && g_cur_hglrc) {
        WglCtxObj *o = get_wgl_ctx(g_cur_hglrc);
        if (o) win = o->win;
    }
    if (win && (SDL_GetWindowFlags(win) & SDL_WINDOW_OPENGL)) {
        SDL_GL_SwapWindow(win);
    }
    c->rax = 1;
}

static void sh_glDebugMessageCallback_noop(CPU64 *c, void *ud) { (void)c; (void)ud; }

static RTShimFn find_gl_gen_shim(const char *name) {
    size_t lo = 0, hi = sizeof(g_gl_gen_shims) / sizeof(g_gl_gen_shims[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int cmp = strcmp(g_gl_gen_shims[mid].name, name);
        if (cmp == 0) return g_gl_gen_shims[mid].fn;
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static void w_wglGetProcAddress(CPU64 *c, void *ud) {
    (void)ud;
    const char *name = (const char *)(uintptr_t)c->rcx;
    if (!name || !*name) { c->rax = 0; return; }
    /* Check WGL extensions + manual overrides first via shim registry */
    void *sud = NULL;
    RTShimFn fn = rt_find_shim(name, &sud);
    if (fn) {
        /* Reject core/extension GL symbols missing on macOS OpenGL 4.1 instead of returning a no-op thunk. */
        if (strncmp(name, "gl", 2) == 0 && fn == find_gl_gen_shim(name) && !gl64_resolve(name)) {
            c->rax = 0;
            return;
        }
        c->rax = rt_alloc_dynamic_thunk(strdup(name), fn, sud);
        return;
    }
    /* Strip ARB/EXT suffix fallback when core entry point exists on macOS GL 4.1 */
    size_t nlen = strlen(name);
    if (nlen > 3 && (strcmp(name + nlen - 3, "ARB") == 0 || strcmp(name + nlen - 3, "EXT") == 0)) {
        char base[128];
        if (nlen - 3 < sizeof(base)) {
            memcpy(base, name, nlen - 3);
            base[nlen - 3] = '\0';
            fn = find_gl_gen_shim(base);
            if (fn && gl64_resolve(base)) {
                c->rax = rt_alloc_dynamic_thunk(strdup(name), fn, NULL);
                return;
            }
        }
    }
    c->rax = 0;
}

void rt_register_opengl(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    REG("wglCreateContext", w_wglCreateContext);
    REG("wglCreateContextAttribsARB", w_wglCreateContextAttribsARB);
    REG("wglDeleteContext", w_wglDeleteContext);
    REG("wglMakeCurrent", w_wglMakeCurrent);
    REG("wglGetCurrentContext", w_wglGetCurrentContext);
    REG("wglGetCurrentDC", w_wglGetCurrentDC);
    REG("wglGetProcAddress", w_wglGetProcAddress);
    REG("wglShareLists", w_wglShareLists);
    REG("wglSwapIntervalEXT", w_wglSwapIntervalEXT);
    REG("wglGetSwapIntervalEXT", w_wglGetSwapIntervalEXT);
    REG("wglGetExtensionsStringARB", w_wglGetExtensionsString);
    REG("wglGetExtensionsStringEXT", w_wglGetExtensionsString);
    REG("wglChoosePixelFormatARB", w_wglChoosePixelFormatARB);
    REG("wglGetPixelFormatAttribivARB", w_wglGetPixelFormatAttribivARB);
    REG("ChoosePixelFormat", w_ChoosePixelFormat);
    REG("DescribePixelFormat", w_DescribePixelFormat);
    REG("SetPixelFormat", w_SetPixelFormat);
    REG("GetPixelFormat", w_GetPixelFormat);
    REG("SwapBuffers", w_SwapBuffers);
    REG("glDebugMessageCallback", sh_glDebugMessageCallback_noop);
    REG("glDebugMessageCallbackARB", sh_glDebugMessageCallback_noop);
    REG("glDebugMessageCallbackKHR", sh_glDebugMessageCallback_noop);
    #undef REG

    size_t n = sizeof(g_gl_gen_shims) / sizeof(g_gl_gen_shims[0]);
    for (size_t i = 0; i < n; i++) {
        rt_register_shim(g_gl_gen_shims[i].name, g_gl_gen_shims[i].fn, NULL);
    }
}
