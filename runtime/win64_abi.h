#ifndef ELF64_RECOMP_WIN64_ABI_H
#define ELF64_RECOMP_WIN64_ABI_H

#include "cpu64.h"
#include <stdio.h>

/* Win64 x86_64 calling convention:
 *   args 0..3: rcx, rdx, r8, r9 (or xmm0..xmm3 for float/double)
 *   args 4+:   [rsp + 8 + idx*8] (skipping 8B retaddr + 32B shadow space)
 */
static inline uint64_t win64_arg_i(const CPU64 *c, int idx) {
    switch (idx) {
        case 0: return c->rcx;
        case 1: return c->rdx;
        case 2: return c->r8;
        case 3: return c->r9;
        default: return R64(c->rsp + 8ULL + (uint64_t)idx * 8ULL);
    }
}

static inline float win64_arg_f(const CPU64 *c, int idx) {
    if (idx < 4) return c->xmm[idx].f[0];
    uint32_t u = R32(c->rsp + 8ULL + (uint64_t)idx * 8ULL);
    float f;
    memcpy(&f, &u, 4);
    return f;
}

static inline double win64_arg_d(const CPU64 *c, int idx) {
    if (idx < 4) return c->xmm[idx].df[0];
    uint64_t u = R64(c->rsp + 8ULL + (uint64_t)idx * 8ULL);
    double d;
    memcpy(&d, &u, 8);
    return d;
}

struct SDL_Window;
struct SDL_Window *win32_hwnd_to_sdl(uint64_t hwnd);
uint64_t win32_primary_hwnd(void);
uint64_t win32_host_hmodule(void);
uint64_t win32_get_wndproc(uint64_t hwnd);
uint64_t win32_set_wndproc(uint64_t hwnd, uint64_t fn);
int      win32_vk_is_down(int vk);
void     win32_get_mouse_xy(int *x, int *y);

size_t   win32_w16_to_u8(const uint16_t *src, char *dst, size_t cap);
size_t   win32_u8_to_w16(const char *src, uint16_t *dst, size_t cap);
void     win32_path_to_posix(const char *in, char *out, size_t cap);

void     rt_register_win32_steam(void);
void     rt_register_win32_eos(void);
RTShimFn win32_eos_find_shim(const char *name, void **out_userdata);
void     rt_register_win32_net(void);
void     rt_register_win32_curl(void); /* libcurl.dll -> system libcurl */
void     rt_register_win32_gdi(void);
void     rt_register_win32_audio(void);
void     rt_register_win32_godot(void);
void     rt_register_win32_ucrt(void);
void     rt_register_win32_compat(void);
void     rt_register_win32_schannel(void);
void     rt_register_hostfxr_dotnet(void);
void     rt_register_opengl(void);
void     rt_register_d3d12_64(void);
void     w_D3DReflect(CPU64 *c, void *ud); /* d3dcompiler_reflect.c */
int      d3d12_try_create_swapchain(uint64_t p_dev, uint64_t hwnd, uint32_t w, uint32_t h,
                                    uint32_t fmt, uint32_t buf_cnt, uint64_t pp_sc);
FILE    *win32_file_ptr(uint64_t va);
void     win32_notify_thread_exit(void);
void     win32_desktop_size(int *w, int *h);

#endif /* ELF64_RECOMP_WIN64_ABI_H */
