#include "runtime64.h"
#include "win64_abi.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <locale.h>
#ifdef __APPLE__
#include <malloc/malloc.h>
#endif
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>

extern int    g_rt_argc;
extern char **g_rt_argv;
extern char **g_rt_envp;
extern int    win32_vfmt(char *dst, size_t cap, const char *fmt, uint64_t va_ptr);
extern int    win32_wvfmt(char *dst, size_t cap, const char *fmt, uint64_t va_ptr);
extern uint64_t win32_iob_ptr(uint32_t idx);

static void w_u_ret0(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w_u_ret1(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void w_u_ret_neg1(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)-1LL; }
static uint64_t g_fake_locale[4]; /* valid zeroed _locale_t storage */
static void w_create_locale(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)g_fake_locale; }

/* ---- UCRT Math (double & float) ---- */
#define DEF_MATH_D1(nm, fn) static void w_m_##nm(CPU64 *c, void *ud) { (void)ud; c->xmm[0].df[0] = fn(c->xmm[0].df[0]); }
#define DEF_MATH_D2(nm, fn) static void w_m_##nm(CPU64 *c, void *ud) { (void)ud; c->xmm[0].df[0] = fn(c->xmm[0].df[0], c->xmm[1].df[0]); }
#define DEF_MATH_F1(nm, fn) static void w_m_##nm(CPU64 *c, void *ud) { (void)ud; c->xmm[0].f[0] = fn(c->xmm[0].f[0]); }
#define DEF_MATH_F2(nm, fn) static void w_m_##nm(CPU64 *c, void *ud) { (void)ud; c->xmm[0].f[0] = fn(c->xmm[0].f[0], c->xmm[1].f[0]); }

DEF_MATH_D1(sin, sin)       DEF_MATH_F1(sinf, sinf)
DEF_MATH_D1(cos, cos)       DEF_MATH_F1(cosf, cosf)
DEF_MATH_F1(tanf, tanf)     DEF_MATH_F1(asinf, asinf)
DEF_MATH_F1(acosf, acosf)   DEF_MATH_F1(atanf, atanf)
DEF_MATH_D2(atan2, atan2)   DEF_MATH_F2(atan2f, atan2f)
DEF_MATH_F1(sinhf, sinhf)   DEF_MATH_F1(coshf, coshf)   DEF_MATH_F1(tanhf, tanhf)
DEF_MATH_D1(exp, exp)       DEF_MATH_F1(expf, expf)
DEF_MATH_D1(exp2, exp2)     DEF_MATH_F1(exp2f, exp2f)
DEF_MATH_D1(log, log)       DEF_MATH_F1(logf, logf)
DEF_MATH_D1(log2, log2)     DEF_MATH_F1(log2f, log2f)   DEF_MATH_F1(log10f, log10f)
DEF_MATH_D2(pow, pow)       DEF_MATH_F2(powf, powf)
DEF_MATH_D1(sqrt, sqrt)     DEF_MATH_F1(sqrtf, sqrtf)
DEF_MATH_D1(cbrt, cbrt)     DEF_MATH_F1(cbrtf, cbrtf)
DEF_MATH_D1(floor, floor)   DEF_MATH_F1(floorf, floorf) DEF_MATH_F1(ceilf, ceilf)
DEF_MATH_D1(trunc, trunc)   DEF_MATH_F1(truncf, truncf)
DEF_MATH_D1(round, round)   DEF_MATH_F1(roundf, roundf)
DEF_MATH_D2(fmod, fmod)     DEF_MATH_F2(fmodf, fmodf)
DEF_MATH_D2(hypot, hypot)   DEF_MATH_F2(hypotf, hypotf)
DEF_MATH_D2(copysign, copysign)     DEF_MATH_F2(copysignf, copysignf)
DEF_MATH_D2(remainder, remainder)   DEF_MATH_F2(remainderf, remainderf)
DEF_MATH_D2(fmax, fmax)             DEF_MATH_F2(fmaxf, fmaxf)
DEF_MATH_D2(fmin, fmin)             DEF_MATH_F2(fminf, fminf)

static void w_m_frexp(CPU64 *c, void *ud) {
    (void)ud;
    int exp_v = 0;
    c->xmm[0].df[0] = frexp(c->xmm[0].df[0], &exp_v);
    if (c->rdx) W32(c->rdx, (uint32_t)exp_v);
}

static void w_m_fma(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = fma(c->xmm[0].df[0], c->xmm[1].df[0], c->xmm[2].df[0]); }
static void w_m_fmaf(CPU64 *c, void *ud) { (void)ud; c->xmm[0].f[0] = fmaf(c->xmm[0].f[0], c->xmm[1].f[0], c->xmm[2].f[0]); }
static void w_m_ldexp(CPU64 *c, void *ud) { (void)ud; c->xmm[0].df[0] = ldexp(c->xmm[0].df[0], (int)c->rdx); }
static void w_m_modf(CPU64 *c, void *ud) {
    (void)ud;
    double ip = 0.0;
    c->xmm[0].df[0] = modf(c->xmm[0].df[0], &ip);
    if (c->rdx) { uint64_t u; memcpy(&u, &ip, 8); W64(c->rdx, u); }
}
static void w_m_modff(CPU64 *c, void *ud) {
    (void)ud;
    float ip = 0.0f;
    c->xmm[0].f[0] = modff(c->xmm[0].f[0], &ip);
    if (c->rdx) { uint32_t u; memcpy(&u, &ip, 4); W32(c->rdx, u); }
}
static int msvc_fpclass(int k) {
    switch (k) {
        case FP_INFINITE:  return 1;
        case FP_NAN:       return 2;
        case FP_NORMAL:    return -1;
        case FP_SUBNORMAL: return -2;
        default:           return 0;
    }
}
static void w_m_dclass(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(int64_t)msvc_fpclass(fpclassify(c->xmm[0].df[0])); }
static void w_m_fdclass(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(int64_t)msvc_fpclass(fpclassify(c->xmm[0].f[0])); }
static void w_m_dsign(CPU64 *c, void *ud)   { (void)ud; c->rax = signbit(c->xmm[0].df[0]) ? 1 : 0; }
static void w_m_fdsign(CPU64 *c, void *ud)  { (void)ud; c->rax = signbit(c->xmm[0].f[0]) ? 1 : 0; }
static void w_m_lrint(CPU64 *c, void *ud)   { (void)ud; c->rax = (uint64_t)lrint(c->xmm[0].df[0]); }
static void w_m_lrintf(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)lrintf(c->xmm[0].f[0]); }
static void w_m_llrint(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)llrint(c->xmm[0].df[0]); }
static void w_m_llrintf(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)llrintf(c->xmm[0].f[0]); }

/* ---- UCRT Stdio ---- */
static void w_acrt_iob_func(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = win32_iob_ptr((uint32_t)c->rcx);
}
static void w_stdio_common_vfprintf(CPU64 *c, void *ud) {
    (void)ud;
    /* (opts, FILE*, fmt, locale, va_list) */
    FILE *f = win32_file_ptr(c->rdx);
    const char *fmt = (const char *)(uintptr_t)c->r8;
    uint64_t va = win64_arg_i(c, 4);
    char buf[4096];
    int n = win32_vfmt(buf, sizeof(buf), fmt, va);
    if (f && n > 0) fwrite(buf, 1, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1), f);
    c->rax = (uint64_t)(int64_t)n;
}
static void w_stdio_common_vsprintf(CPU64 *c, void *ud) {
    (void)ud;
    /* (opts, dst, cap, fmt, locale, va_list) */
    uint64_t opts = c->rcx;
    char *dst = (char *)(uintptr_t)c->rdx;
    size_t cap = (size_t)c->r8;
    const char *fmt = (const char *)(uintptr_t)c->r9;
    uint64_t va = win64_arg_i(c, 5);
    int n = win32_vfmt(dst, cap, fmt, va);
    if ((opts & 0x02ULL) && (!dst || cap == 0)) { c->rax = (uint64_t)(int64_t)n; return; }
    c->rax = (uint64_t)(int64_t)n;
}
static void w_stdio_common_vsnprintf_s(CPU64 *c, void *ud) {
    (void)ud;
    /* (opts, dst, cap, maxcount, fmt, locale, va_list) */
    char *dst = (char *)(uintptr_t)c->rdx;
    size_t cap = (size_t)c->r8;
    size_t maxc = (size_t)c->r9;
    const char *fmt = (const char *)(uintptr_t)win64_arg_i(c, 4);
    uint64_t va = win64_arg_i(c, 6);
    if (maxc != (size_t)-1 && maxc + 1 < cap) cap = maxc + 1;
    c->rax = (uint64_t)(int64_t)win32_vfmt(dst, cap, fmt, va);
}
static void w_stdio_common_vswprintf(CPU64 *c, void *ud) {
    (void)ud;
    /* (opts, wdst, cap, wfmt, locale, va_list) */
    uint16_t *wdst = (uint16_t *)(uintptr_t)c->rdx;
    size_t cap = (size_t)c->r8;
    const uint16_t *wfmt = (const uint16_t *)(uintptr_t)c->r9;
    uint64_t va = win64_arg_i(c, 5);
    char fmt8[2048], out8[8192];
    win32_w16_to_u8(wfmt, fmt8, sizeof(fmt8));
    int n = win32_wvfmt(out8, sizeof(out8), fmt8, va);
    if (wdst && cap > 0) win32_u8_to_w16(out8, wdst, cap);
    c->rax = (uint64_t)(int64_t)n;
}
static void w_stdio_common_vsnwprintf_s(CPU64 *c, void *ud) {
    (void)ud;
    /* (opts, wdst, cap, maxcount, wfmt, locale, va_list) */
    uint16_t *wdst = (uint16_t *)(uintptr_t)c->rdx;
    size_t cap = (size_t)c->r8;
    size_t maxc = (size_t)c->r9;
    const uint16_t *wfmt = (const uint16_t *)(uintptr_t)win64_arg_i(c, 4);
    uint64_t va = win64_arg_i(c, 6);
    if (maxc != (size_t)-1 && maxc + 1 < cap) cap = maxc + 1;
    char fmt8[2048], out8[8192];
    win32_w16_to_u8(wfmt, fmt8, sizeof(fmt8));
    int n = win32_wvfmt(out8, sizeof(out8), fmt8, va);
    if (wdst && cap > 0) win32_u8_to_w16(out8, wdst, cap);
    c->rax = (uint64_t)(int64_t)n;
}
static void w_stdio_common_vfwprintf(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rdx);
    char fmt8[2048], out8[8192];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r8, fmt8, sizeof(fmt8));
    int n = win32_wvfmt(out8, sizeof(out8), fmt8, win64_arg_i(c, 4));
    if (f && n > 0) fwrite(out8, 1, (size_t)(n < (int)sizeof(out8) ? n : (int)sizeof(out8) - 1), f);
    c->rax = (uint64_t)(int64_t)n;
}
static void w_stdio_common_vsscanf(CPU64 *c, void *ud) {
    (void)ud;
    /* (opts, buf, len, fmt, locale, va_list) — handles common %d/%u/%lld/%f/%lf/%x/%s */
    const char *s = (const char *)(uintptr_t)c->rdx;
    const char *s_end = (c->r8 == ~0ULL) ? NULL : (s + (size_t)c->r8);
    const char *fmt = (const char *)(uintptr_t)c->r9;
    uint64_t va = win64_arg_i(c, 5);
    if (!s || !fmt) { c->rax = (uint64_t)-1LL; return; }
    int matched = 0;
    uint64_t slot = 0;
    while (*fmt && (!s_end || s < s_end) && *s) {
        if (isspace((unsigned char)*fmt)) { while ((!s_end || s < s_end) && isspace((unsigned char)*s)) s++; fmt++; continue; }
        if (*fmt != '%') { if (*s != *fmt) break; s++; fmt++; continue; }
        fmt++;
        if (*fmt == '%') { if (*s != '%') break; s++; fmt++; continue; }
        int suppress = 0;
        if (*fmt == '*') { suppress = 1; fmt++; }
        size_t width = 0;
        while (*fmt >= '0' && *fmt <= '9') { width = width * 10 + (size_t)(*fmt - '0'); fmt++; }
        int is_l = 0, is_ll = 0;
        if (*fmt == 'l') { is_l = 1; fmt++; if (*fmt == 'l') { is_ll = 1; fmt++; } }
        char conv = *fmt ? *fmt++ : 0;
        if (!conv) break;
        uint64_t ptr = (!suppress && va) ? R64(va + (slot++) * 8ULL) : 0;
        char *end = NULL;
        if (conv == 'd' || conv == 'i') {
            long long v = strtoll(s, &end, conv == 'i' ? 0 : 10);
            if (end == s) break;
            if (ptr) { if (is_ll) W64(ptr, (uint64_t)v); else W32(ptr, (uint32_t)v); }
            s = end; if (!suppress) matched++;
        } else if (conv == 'u' || conv == 'x' || conv == 'X') {
            unsigned long long v = strtoull(s, &end, conv == 'u' ? 10 : 16);
            if (end == s) break;
            if (ptr) { if (is_ll) W64(ptr, v); else W32(ptr, (uint32_t)v); }
            s = end; if (!suppress) matched++;
        } else if (conv == 'f' || conv == 'g' || conv == 'e') {
            double v = strtod(s, &end);
            if (end == s) break;
            if (ptr) {
                if (is_l) { uint64_t u; memcpy(&u, &v, 8); W64(ptr, u); }
                else { float fv = (float)v; uint32_t u; memcpy(&u, &fv, 4); W32(ptr, u); }
            }
            s = end; if (!suppress) matched++;
        } else if (conv == 's') {
            while ((!s_end || s < s_end) && isspace((unsigned char)*s)) s++;
            char *dst = (char *)(uintptr_t)ptr;
            size_t k = 0;
            while ((!s_end || s < s_end) && *s && !isspace((unsigned char)*s) && (!width || k < width)) { if (dst) dst[k++] = *s; else k++; s++; }
            if (dst) dst[k] = '\0';
            if (k == 0) break;
            if (!suppress) matched++;
        } else break;
    }
    c->rax = (uint64_t)(int64_t)matched;
}

static void w_fseeki64(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rcx);
    c->rax = (uint64_t)(int64_t)(f ? fseeko(f, (off_t)(int64_t)c->rdx, (int)c->r8) : -1);
}
static void w_ftelli64(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rcx);
    c->rax = (uint64_t)(int64_t)(f ? ftello(f) : -1);
}
static void w_crt_close(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(int64_t)close((int)c->rcx); }
static int win_open_mode(int wf, uint32_t pmode) {
    if (!(wf & 0x0100)) return 0;
    if (!pmode) return 0644;
    int m = 0;
    if (pmode & 0x0100) m |= 0444;
    if (pmode & 0x0080) m |= 0200;
    return m ? m : 0644;
}
static void w_crt_open(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    int wf = (int)c->rdx, pf = (wf & 3);
    if (wf & 0x0100) pf |= O_CREAT;
    if (wf & 0x0200) pf |= O_TRUNC;
    if (wf & 0x0400) pf |= O_EXCL;
    if (wf & 0x0008) pf |= O_APPEND;
    c->rax = (uint64_t)(int64_t)open(px, pf, win_open_mode(wf, (uint32_t)c->r8));
}
static void w_crt_wopen(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    int wf = (int)c->rdx, pf = (wf & 3);
    if (wf & 0x0100) pf |= O_CREAT;
    if (wf & 0x0200) pf |= O_TRUNC;
    if (wf & 0x0400) pf |= O_EXCL;
    if (wf & 0x0008) pf |= O_APPEND;
    c->rax = (uint64_t)(int64_t)open(px, pf, win_open_mode(wf, (uint32_t)c->r8));
}
static void w_crt_lseek(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(int64_t)lseek((int)c->rcx, (off_t)(int32_t)c->rdx, (int)c->r8); }
static void w_crt_fileno(CPU64 *c, void *ud) { (void)ud; FILE *f = win32_file_ptr(c->rcx); c->rax = (uint64_t)(int64_t)(f ? fileno(f) : -1); }
static void w_crt_isatty(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)isatty((int)c->rcx); }
static void w_crt_ungetc(CPU64 *c, void *ud) { (void)ud; FILE *f = win32_file_ptr(c->rdx); c->rax = (uint64_t)(int64_t)(f ? ungetc((int)c->rcx, f) : EOF); }
static void w_crt_fgetc(CPU64 *c, void *ud)  { (void)ud; FILE *f = win32_file_ptr(c->rcx); c->rax = (uint64_t)(int64_t)(f ? fgetc(f) : EOF); }
static void w_crt_fopen_s(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx || !c->r8) { c->rax = 22; return; }
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rdx, px, sizeof(px));
    FILE *f = fopen(px, (const char *)(uintptr_t)c->r8);
    W64(c->rcx, (uint64_t)(uintptr_t)f);
    c->rax = f ? 0 : (uint64_t)errno;
}
static void w_crt_freopen(CPU64 *c, void *ud) {
    (void)ud;
    FILE *old = win32_file_ptr(c->r8);
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    FILE *f = (old && c->rdx) ? freopen(px, (const char *)(uintptr_t)c->rdx, old) : NULL;
    c->rax = (uint64_t)(uintptr_t)f;
}
static void w_crt_tmpfile(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)tmpfile(); }
static void w_crt_tmpnam(CPU64 *c, void *ud) {
    (void)ud;
    static char buf[64];
    char *dst = c->rcx ? (char *)(uintptr_t)c->rcx : buf;
    snprintf(dst, 64, "/tmp/elf64_tmp_%d_%u", (int)getpid(), (unsigned)rand());
    c->rax = (uint64_t)(uintptr_t)dst;
}
static void w_crt_popen(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(uintptr_t)(c->rcx && c->rdx ? popen((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx) : NULL); }
static void w_crt_pclose(CPU64 *c, void *ud) { (void)ud; FILE *f = win32_file_ptr(c->rcx); c->rax = (uint64_t)(int64_t)(f ? pclose(f) : -1); }
static void w_crt_strerror_s(CPU64 *c, void *ud) {
    (void)ud;
    char *dst = (char *)(uintptr_t)c->rcx;
    size_t sz = (size_t)c->rdx;
    if (!dst || sz == 0) { c->rax = 22; return; }
    snprintf(dst, sz, "%s", strerror((int)c->r8));
    c->rax = 0;
}
static void w_crt_wcsstr(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *h = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *n = (const uint16_t *)(uintptr_t)c->rdx;
    if (!h || !n) { c->rax = 0; return; }
    if (!n[0]) { c->rax = c->rcx; return; }
    for (size_t i = 0; h[i]; i++) {
        size_t j = 0;
        while (n[j] && h[i + j] == n[j]) j++;
        if (!n[j]) { c->rax = c->rcx + i * 2ULL; return; }
    }
    c->rax = 0;
}
static void w_crt_clearerr(CPU64 *c, void *ud) { (void)ud; FILE *f = win32_file_ptr(c->rcx); if (f) clearerr(f); }
static void w_crt_ferror(CPU64 *c, void *ud)   { (void)ud; FILE *f = win32_file_ptr(c->rcx); c->rax = f ? (uint64_t)ferror(f) : 0; }
static void w_crt_fgetpos(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rcx);
    off_t p = f ? ftello(f) : -1;
    if (p < 0) { c->rax = (uint64_t)-1LL; return; }
    if (c->rdx) W64(c->rdx, (uint64_t)p);
    c->rax = 0;
}
static void w_crt_fsetpos(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rcx);
    if (!f || !c->rdx) { c->rax = (uint64_t)-1LL; return; }
    c->rax = (uint64_t)(int64_t)fseeko(f, (off_t)(int64_t)R64(c->rdx), SEEK_SET);
}
static void w_crt_rename(CPU64 *c, void *ud) {
    (void)ud;
    char a[1024], b[1024];
    win32_path_to_posix((const char *)(uintptr_t)c->rcx, a, sizeof(a));
    win32_path_to_posix((const char *)(uintptr_t)c->rdx, b, sizeof(b));
    c->rax = (uint64_t)(int64_t)rename(a, b);
}
static void w_crt_wrename(CPU64 *c, void *ud) {
    (void)ud;
    char au[1024], bu[1024], a[1024], b[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, au, sizeof(au));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, bu, sizeof(bu));
    win32_path_to_posix(au, a, sizeof(a)); win32_path_to_posix(bu, b, sizeof(b));
    c->rax = (uint64_t)(int64_t)rename(a, b);
}
static void w_crt_unlink(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)unlink(px);
}
static void w_crt_wunlink(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)unlink(px);
}
static void w_crt_mkdir(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)mkdir(px, 0755);
}
static void w_crt_wmkdir(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)mkdir(px, 0755);
}
static void w_crt_rmdir(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)rmdir(px);
}
static void w_crt_wrmdir(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)rmdir(px);
}
static void w_crt_access(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    int mode = F_OK;
    if (c->rdx & 2) mode |= W_OK;
    if (c->rdx & 4) mode |= R_OK;
    c->rax = (uint64_t)(int64_t)access(px, mode);
}
static void w_crt_waccess(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    int mode = F_OK;
    if (c->rdx & 2) mode |= W_OK;
    if (c->rdx & 4) mode |= R_OK;
    c->rax = (uint64_t)(int64_t)access(px, mode);
}
static void write_win_stat64i32(uint64_t out, const struct stat *st, int is_64sz) {
    memset((void *)(uintptr_t)out, 0, is_64sz ? 56 : 48);
    W32(out + 0, (uint32_t)st->st_dev);
    W16(out + 4, (uint16_t)st->st_ino);
    W16(out + 6, (uint16_t)st->st_mode);
    W16(out + 8, (uint16_t)st->st_nlink);
    if (is_64sz) {
        W64(out + 24, (uint64_t)st->st_size);
        W64(out + 32, (uint64_t)st->st_atime);
        W64(out + 40, (uint64_t)st->st_mtime);
        W64(out + 48, (uint64_t)st->st_ctime);
    } else {
        W32(out + 20, (uint32_t)st->st_size);
        W64(out + 24, (uint64_t)st->st_atime);
        W64(out + 32, (uint64_t)st->st_mtime);
        W64(out + 40, (uint64_t)st->st_ctime);
    }
}
static void w_stat64i32(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    struct stat st;
    if (stat(px, &st) != 0) { c->rax = (uint64_t)-1LL; return; }
    if (c->rdx) write_win_stat64i32(c->rdx, &st, 0);
    c->rax = 0;
}
static void w_stat64(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    struct stat st;
    if (stat(px, &st) != 0) { c->rax = (uint64_t)-1LL; return; }
    if (c->rdx) write_win_stat64i32(c->rdx, &st, 1);
    c->rax = 0;
}
static void w_wstat32i64(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    struct stat st;
    if (stat(px, &st) != 0) { c->rax = (uint64_t)-1LL; return; }
    if (c->rdx) {
        uint64_t out = c->rdx;
        memset((void *)(uintptr_t)out, 0, 48);
        W32(out + 0, (uint32_t)st.st_dev);
        W16(out + 4, (uint16_t)st.st_ino);
        W16(out + 6, (uint16_t)st.st_mode);
        W16(out + 8, (uint16_t)st.st_nlink);
        W64(out + 24, (uint64_t)st.st_size);
        W32(out + 32, (uint32_t)st.st_atime);
        W32(out + 36, (uint32_t)st.st_mtime);
        W32(out + 40, (uint32_t)st.st_ctime);
    }
    c->rax = 0;
}
static void w_wstat64(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    struct stat st;
    if (stat(px, &st) != 0) { c->rax = (uint64_t)-1LL; return; }
    if (c->rdx) write_win_stat64i32(c->rdx, &st, 1);
    c->rax = 0;
}
static void w_wstat64i32(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    struct stat st;
    if (stat(px, &st) != 0) { c->rax = (uint64_t)-1LL; return; }
    if (c->rdx) write_win_stat64i32(c->rdx, &st, 0);
    c->rax = 0;
}

/* ---- UCRT Runtime / Startup ---- */
static void w_initterm_e(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p = c->rcx, end = c->rdx;
    while (p && p < end) {
        uint64_t fn = R64(p);
        if (fn) {
            uint64_t r = rt_invoke_win64(c, fn, 0, 0, 0, 0, 0, 0);
            if ((int32_t)r != 0) { c->rax = r; return; }
        }
        p += 8;
    }
    c->rax = 0;
}
static char g_narrow_cmdline[2048];
static uint16_t g_wide_cmdline[2048];
static void build_cmdlines(void) {
    if (g_narrow_cmdline[0]) return;
    size_t pos = 0;
    for (int i = 0; i < g_rt_argc; i++) {
        if (i > 0 && pos + 1 < sizeof(g_narrow_cmdline)) g_narrow_cmdline[pos++] = ' ';
        const char *a = g_rt_argv[i] ? g_rt_argv[i] : "";
        size_t n = strlen(a);
        if (pos + n >= sizeof(g_narrow_cmdline)) n = sizeof(g_narrow_cmdline) - pos - 1;
        memcpy(g_narrow_cmdline + pos, a, n);
        pos += n;
    }
    g_narrow_cmdline[pos] = '\0';
    win32_u8_to_w16(g_narrow_cmdline, g_wide_cmdline, 2048);
}
static void w_get_narrow_winmain_cmdline(CPU64 *c, void *ud) {
    (void)ud; build_cmdlines();
    const char *p = g_narrow_cmdline;
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    c->rax = (uint64_t)(uintptr_t)p;
}
static void w_get_wide_winmain_cmdline(CPU64 *c, void *ud) {
    (void)ud; build_cmdlines();
    const uint16_t *p = g_wide_cmdline;
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    c->rax = (uint64_t)(uintptr_t)p;
}
static int32_t g_ucrt_commode = 0, g_ucrt_fmode = 0, g_ucrt_daylight = 0;
static int32_t g_ucrt_timezone = 0;
static void w_p_commode(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_ucrt_commode; }
static void w_p_fmode(CPU64 *c, void *ud)    { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_ucrt_fmode; }
static void w_daylight(CPU64 *c, void *ud)   { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_ucrt_daylight; }
static void w_timezone_p(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_ucrt_timezone; }
static void w_get_stream_buf_ptrs(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }

/* ---- UCRT Strings / Char classes / Convert ---- */
static void w_strnicmp(CPU64 *c, void *ud) {
    (void)ud;
    const char *a = (const char *)(uintptr_t)c->rcx, *b = (const char *)(uintptr_t)c->rdx;
    c->rax = (uint64_t)(int64_t)((a && b) ? strncasecmp(a, b, (size_t)c->r8) : 0);
}
static void w_strncpy_s(CPU64 *c, void *ud) {
    (void)ud;
    char *dst = (char *)(uintptr_t)c->rcx;
    size_t dsz = (size_t)c->rdx, cnt = (size_t)c->r9;
    const char *src = (const char *)(uintptr_t)c->r8;
    if (!dst || dsz == 0) { c->rax = 22; return; }
    if (!src) { dst[0] = '\0'; c->rax = 22; return; }
    size_t n = (cnt == (size_t)-1) ? strlen(src) : strnlen(src, cnt);
    if (n >= dsz) n = dsz - 1;
    memcpy(dst, src, n); dst[n] = '\0';
    c->rax = 0;
}
static void w_strnlen(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx ? strnlen((const char *)(uintptr_t)c->rcx, (size_t)c->rdx) : 0; }
static void w_strspn(CPU64 *c, void *ud)  { (void)ud; c->rax = (c->rcx && c->rdx) ? strspn((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx) : 0; }
static void w_strtok(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(uintptr_t)strtok((char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx); }
static void w_strtok_s(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)strtok_r((char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx, (char **)(uintptr_t)c->r8);
}
static void w_memcpy_s(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->r8 || c->r9 > c->rdx) { c->rax = 22; return; }
    memcpy((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->r8, (size_t)c->r9);
    c->rax = 0;
}
static void w_memmove_s(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->r8 || c->r9 > c->rdx) { c->rax = 22; return; }
    memmove((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->r8, (size_t)c->r9);
    c->rax = 0;
}
#define DEF_CTYPE(nm, fn) static void w_ct_##nm(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)fn((int)(unsigned char)c->rcx); }
DEF_CTYPE(iscntrl, iscntrl) DEF_CTYPE(isgraph, isgraph) DEF_CTYPE(islower, islower)
DEF_CTYPE(isprint, isprint) DEF_CTYPE(ispunct, ispunct) DEF_CTYPE(isupper, isupper)
DEF_CTYPE(isblank, isblank)
static void w_atoll(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx ? (uint64_t)atoll((const char *)(uintptr_t)c->rcx) : 0; }
static void w_atol(CPU64 *c, void *ud)  { (void)ud; c->rax = c->rcx ? (uint64_t)(int64_t)atol((const char *)(uintptr_t)c->rcx) : 0; }
static void w_atof(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = c->rcx ? atof((const char *)(uintptr_t)c->rcx) : 0.0; }
static void w_strtod(CPU64 *c, void *ud) {
    (void)ud; char *end = NULL;
    c->xmm[0].df[0] = c->rcx ? strtod((const char *)(uintptr_t)c->rcx, &end) : 0.0;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)end);
}
static void w_strtof(CPU64 *c, void *ud) {
    (void)ud; char *end = NULL;
    c->xmm[0].f[0] = c->rcx ? strtof((const char *)(uintptr_t)c->rcx, &end) : 0.0f;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)end);
}
static void w_strtol(CPU64 *c, void *ud) {
    (void)ud; char *end = NULL;
    c->rax = c->rcx ? (uint64_t)(int64_t)(int32_t)strtol((const char *)(uintptr_t)c->rcx, &end, (int)c->r8) : 0;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)end);
}
static void w_strtoul(CPU64 *c, void *ud) {
    (void)ud; char *end = NULL;
    c->rax = c->rcx ? (uint64_t)(uint32_t)strtoul((const char *)(uintptr_t)c->rcx, &end, (int)c->r8) : 0;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)end);
}
static void w_strtoll(CPU64 *c, void *ud) {
    (void)ud; char *end = NULL;
    c->rax = c->rcx ? (uint64_t)strtoll((const char *)(uintptr_t)c->rcx, &end, (int)c->r8) : 0;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)end);
}
static void w_strtoull(CPU64 *c, void *ud) {
    (void)ud; char *end = NULL;
    c->rax = c->rcx ? (uint64_t)strtoull((const char *)(uintptr_t)c->rcx, &end, (int)c->r8) : 0;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)end);
}

/* ---- UCRT Time ---- */
static void tm_to_win(const struct tm *src, uint64_t dst) {
    W32(dst + 0, (uint32_t)src->tm_sec);   W32(dst + 4, (uint32_t)src->tm_min);
    W32(dst + 8, (uint32_t)src->tm_hour);  W32(dst + 12, (uint32_t)src->tm_mday);
    W32(dst + 16, (uint32_t)src->tm_mon);  W32(dst + 20, (uint32_t)src->tm_year);
    W32(dst + 24, (uint32_t)src->tm_wday); W32(dst + 28, (uint32_t)src->tm_yday);
    W32(dst + 32, (uint32_t)src->tm_isdst);
}
static void win_to_tm(uint64_t src, struct tm *dst) {
    memset(dst, 0, sizeof(*dst));
    dst->tm_sec  = (int)R32(src + 0);  dst->tm_min  = (int)R32(src + 4);
    dst->tm_hour = (int)R32(src + 8);  dst->tm_mday = (int)R32(src + 12);
    dst->tm_mon  = (int)R32(src + 16); dst->tm_year = (int)R32(src + 20);
    dst->tm_wday = (int)R32(src + 24); dst->tm_yday = (int)R32(src + 28);
    dst->tm_isdst = (int)R32(src + 32);
}
static void w_difftime64(CPU64 *c, void *ud) {
    (void)ud; c->xmm[0].df[0] = difftime((time_t)(int64_t)c->rcx, (time_t)(int64_t)c->rdx);
}
static void w_localtime64(CPU64 *c, void *ud) {
    (void)ud;
    static _Thread_local uint32_t wtm[9];
    time_t t = c->rcx ? (time_t)(int64_t)R64(c->rcx) : time(NULL);
    struct tm out;
    if (!localtime_r(&t, &out)) { c->rax = 0; return; }
    tm_to_win(&out, (uint64_t)(uintptr_t)wtm);
    c->rax = (uint64_t)(uintptr_t)wtm;
}
static void w_localtime64_s(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 22; return; }
    time_t t = (time_t)(int64_t)R64(c->rdx);
    struct tm out;
    if (!localtime_r(&t, &out)) { c->rax = 22; return; }
    tm_to_win(&out, c->rcx);
    c->rax = 0;
}
static void w_gmtime64_s(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 22; return; }
    time_t t = (time_t)(int64_t)R64(c->rdx);
    struct tm out;
    if (!gmtime_r(&t, &out)) { c->rax = 22; return; }
    tm_to_win(&out, c->rcx);
    c->rax = 0;
}
static void w_mktime64(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = (uint64_t)-1LL; return; }
    struct tm t; win_to_tm(c->rcx, &t);
    c->rax = (uint64_t)(int64_t)mktime(&t);
}
static void w_mkgmtime64(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = (uint64_t)-1LL; return; }
    struct tm t; win_to_tm(c->rcx, &t);
    c->rax = (uint64_t)(int64_t)timegm(&t);
}

/* ---- UCRT Heap / Locale / VCRuntime ---- */
static void w_aligned_realloc(CPU64 *c, void *ud) {
    (void)ud;
    void *old = (void *)(uintptr_t)c->rcx;
    size_t sz = (size_t)c->rdx, align = (size_t)c->r8;
    if (align < sizeof(void *)) align = sizeof(void *);
    if (sz == 0) { free(old); c->rax = 0; return; }
    void *np = NULL;
    if (posix_memalign(&np, align, sz) != 0) { c->rax = 0; return; }
    if (old) {
#ifdef __APPLE__
        size_t old_sz = malloc_size(old);
        memcpy(np, old, old_sz < sz ? old_sz : sz);
#else
        memcpy(np, old, sz);
#endif
        free(old);
    }
    c->rax = (uint64_t)(uintptr_t)np;
}
static void w_std_exception_copy(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) {
        uint64_t what = R64(c->rcx);
        uint8_t dofree = R8(c->rcx + 8);
        if (dofree && what) {
            char *dup = strdup((const char *)(uintptr_t)what);
            W64(c->rdx, (uint64_t)(uintptr_t)dup);
            W8(c->rdx + 8, 1);
        } else {
            W64(c->rdx, what);
            W8(c->rdx + 8, 0);
        }
    }
}
static void w_std_exception_destroy(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        if (R8(c->rcx + 8)) free((void *)(uintptr_t)R64(c->rcx));
        W64(c->rcx, 0); W8(c->rcx + 8, 0);
    }
}
static void w_CxxThrowException(CPU64 *c, void *ud) {
    (void)ud;
    fprintf(stderr, "[vcrt] unhandled _CxxThrowException(obj=0x%llx, info=0x%llx)\n",
            (unsigned long long)c->rcx, (unsigned long long)c->rdx);
    c->halted = 1; c->exit_code = 1;
}

/* ---- General Win32 GUI / Process / Rect / Crypto helpers ---- */
static void w_PtInRect(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    int32_t l = (int32_t)R32(c->rcx), t = (int32_t)R32(c->rcx + 4);
    int32_t r = (int32_t)R32(c->rcx + 8), b = (int32_t)R32(c->rcx + 12);
    int32_t x = (int32_t)(c->rdx & 0xFFFFFFFFULL);
    int32_t y = (int32_t)(c->rdx >> 32);
    c->rax = (x >= l && x < r && y >= t && y < b) ? 1 : 0;
}
extern void win32_get_hwnd_size(uint64_t hwnd, int *w, int *h);
extern void win32_get_hwnd_pos(uint64_t hwnd, int *x, int *y);
static void w_GetWindowPlacement(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        int ox = 0, oy = 0, w = 1280, h = 720;
        win32_get_hwnd_pos(c->rcx, &ox, &oy);
        win32_get_hwnd_size(c->rcx, &w, &h);
        memset((void *)(uintptr_t)c->rdx, 0, 44);
        W32(c->rdx + 0, 44);
        W32(c->rdx + 8, 1 /* SW_SHOWNORMAL */);
        W32(c->rdx + 28, (uint32_t)ox); W32(c->rdx + 32, (uint32_t)oy);
        W32(c->rdx + 36, (uint32_t)(ox + w)); W32(c->rdx + 40, (uint32_t)(oy + h));
    }
    c->rax = 1;
}
static void w_EnumDisplayDevicesW(CPU64 *c, void *ud) {
    (void)ud;
    if ((uint32_t)c->rdx > 0) { c->rax = 0; return; }
    if (c->r8) {
        win32_u8_to_w16("\\\\.\\DISPLAY1", (uint16_t *)(uintptr_t)(c->r8 + 4), 32);
        win32_u8_to_w16("Apple Silicon Display", (uint16_t *)(uintptr_t)(c->r8 + 68), 128);
        W32(c->r8 + 324, 5 /* DISPLAY_DEVICE_ACTIVE | PRIMARY */);
    }
    c->rax = 1;
}
static void w_EnumDisplaySettingsExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t mode = (uint32_t)c->rdx;
    uint64_t dm = c->r8;
    if (mode != (uint32_t)-1 && mode != (uint32_t)-2 && mode > 0) { c->rax = 0; return; }
    if (dm) {
        int dw = 1920, dh = 1080;
        win32_desktop_size(&dw, &dh);
        W16(dm + 68, 220); /* dmSize for DEVMODEW */
        W32(dm + 72, 0x005C0000U); /* DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY */
        W32(dm + 168, 32);
        W32(dm + 172, (uint32_t)dw);
        W32(dm + 176, (uint32_t)dh);
        W32(dm + 184, 60);
    }
    c->rax = 1;
}
static void w_GetProcessMemoryInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx && c->r8 >= 72) {
        memset((void *)(uintptr_t)c->rdx, 0, (size_t)c->r8);
        W32(c->rdx, (uint32_t)c->r8);
    }
    c->rax = 1;
}
static void w_RemoveDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (rmdir(px) == 0) ? 1 : 0;
}

/* ---- Additional UCRT / Win32 shims (Powder Toy, Chocolate Doom, Unity, .NET) ---- */
static char *g_acmdln_ptr = NULL;
static char *g_sys_errlist_buf[2] = { "No error", "Error" };
static int   g_sys_nerr_val = 2;

static void w_p_argc(CPU64 *c, void *ud)    { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_rt_argc; }
static void w_p_argv(CPU64 *c, void *ud)    { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_rt_argv; }
static void w_p_environ(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_rt_envp; }
static void w_p_acmdln(CPU64 *c, void *ud)  {
    (void)ud;
    if (!g_acmdln_ptr) {
        w_get_narrow_winmain_cmdline(c, NULL);
        g_acmdln_ptr = (char *)(uintptr_t)c->rax;
    }
    c->rax = (uint64_t)(uintptr_t)&g_acmdln_ptr;
}
static void w_sys_errlist(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)g_sys_errlist_buf; }
static void w_sys_nerr(CPU64 *c, void *ud)    { (void)ud; c->rax = (uint64_t)(uintptr_t)&g_sys_nerr_val; }
static void w_set_errno(CPU64 *c, void *ud)   { (void)ud; errno = (int)c->rcx; c->rax = 0; }
static void w_get_errno(CPU64 *c, void *ud)   { (void)ud; if (c->rcx) W32(c->rcx, (uint32_t)errno); c->rax = 0; }
static void w_rand_s(CPU64 *c, void *ud)      { (void)ud; if (c->rcx) W32(c->rcx, arc4random()); c->rax = 0; }
static void w_lround(CPU64 *c, void *ud)      { (void)ud; c->rax = (uint64_t)(int32_t)lround(c->xmm[0].df[0]); }
static void w_lroundf(CPU64 *c, void *ud)     { (void)ud; c->rax = (uint64_t)(int32_t)lroundf(c->xmm[0].f[0]); }
static void w_crt_system(CPU64 *c, void *ud)  { (void)ud; c->rax = c->rcx ? (uint64_t)-1 : 1ULL; }

static void w_strlwr(CPU64 *c, void *ud) {
    (void)ud;
    char *s = (char *)(uintptr_t)c->rcx;
    if (s) for (char *p = s; *p; p++) *p = (char)tolower((unsigned char)*p);
    c->rax = c->rcx;
}
static void w_strupr(CPU64 *c, void *ud) {
    (void)ud;
    char *s = (char *)(uintptr_t)c->rcx;
    if (s) for (char *p = s; *p; p++) *p = (char)toupper((unsigned char)*p);
    c->rax = c->rcx;
}
static void w_strrev(CPU64 *c, void *ud) {
    (void)ud;
    char *s = (char *)(uintptr_t)c->rcx;
    if (s) {
        size_t n = strlen(s);
        for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
    }
    c->rax = c->rcx;
}
static void w_wcsncmp(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *b = (const uint16_t *)(uintptr_t)c->rdx;
    size_t n = (size_t)c->r8;
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) { c->rax = (uint64_t)(int64_t)((int)a[i] - (int)b[i]); return; }
        if (!a[i]) break;
    }
    c->rax = 0;
}
static void w_wcsnicmp(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *b = (const uint16_t *)(uintptr_t)c->rdx;
    size_t n = (size_t)c->r8;
    for (size_t i = 0; i < n; i++) {
        int ca = (a[i] < 128) ? tolower(a[i]) : (int)a[i];
        int cb = (b[i] < 128) ? tolower(b[i]) : (int)b[i];
        if (ca != cb) { c->rax = (uint64_t)(int64_t)(ca - cb); return; }
        if (!a[i]) break;
    }
    c->rax = 0;
}
static void w_wcsnlen(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    size_t n = (size_t)c->rdx, i = 0;
    if (s) while (i < n && s[i]) i++;
    c->rax = i;
}
static void w_wctype(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = (const char *)(uintptr_t)c->rcx;
    c->rax = s ? (uint64_t)wctype(s) : 0ULL;
}
static void w_mbrlen(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = (const char *)(uintptr_t)c->rcx;
    size_t n = (size_t)c->rdx;
    if (!s || n == 0) { c->rax = 0; return; }
    unsigned char ch = (unsigned char)s[0];
    if (ch == 0) c->rax = 0;
    else if (ch < 0x80) c->rax = 1;
    else if ((ch & 0xE0) == 0xC0) c->rax = (n >= 2) ? 2 : (uint64_t)-2;
    else if ((ch & 0xF0) == 0xE0) c->rax = (n >= 3) ? 3 : (uint64_t)-2;
    else if ((ch & 0xF8) == 0xF0) c->rax = (n >= 4) ? 4 : (uint64_t)-2;
    else c->rax = (uint64_t)-1;
}
static void w_mbrtowc(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *pwc = (uint16_t *)(uintptr_t)c->rcx;
    const char *s = (const char *)(uintptr_t)c->rdx;
    size_t n = (size_t)c->r8;
    if (!s) { c->rax = 0; return; }
    if (n == 0) { c->rax = (uint64_t)-2; return; }
    unsigned char ch = (unsigned char)s[0];
    if (ch == 0) { if (pwc) *pwc = 0; c->rax = 0; return; }
    if (ch < 0x80) { if (pwc) *pwc = ch; c->rax = 1; return; }
    if ((ch & 0xE0) == 0xC0 && n >= 2) {
        if (pwc) *pwc = (uint16_t)(((ch & 0x1F) << 6) | (s[1] & 0x3F));
        c->rax = 2; return;
    }
    if ((ch & 0xF0) == 0xE0 && n >= 3) {
        if (pwc) *pwc = (uint16_t)(((ch & 0x0F) << 12) | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F));
        c->rax = 3; return;
    }
    if (pwc) *pwc = ch;
    c->rax = 1;
}
static void w_mbsrtowcs(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rcx;
    const char **psrc = (const char **)(uintptr_t)c->rdx;
    size_t len = (size_t)c->r8;
    if (!psrc || !*psrc) { c->rax = 0; return; }
    const char *s = *psrc;
    size_t out = 0;
    while (*s && (!dst || out < len)) {
        unsigned char ch = (unsigned char)*s++;
        uint16_t wc = ch;
        if ((ch & 0xE0) == 0xC0 && *s) { wc = (uint16_t)(((ch & 0x1F) << 6) | (*s++ & 0x3F)); }
        else if ((ch & 0xF0) == 0xE0 && s[0] && s[1]) { wc = (uint16_t)(((ch & 0x0F) << 12) | ((s[0] & 0x3F) << 6) | (s[1] & 0x3F)); s += 2; }
        if (dst) dst[out] = wc;
        out++;
    }
    if (dst && out < len) dst[out] = 0;
    if (dst) *psrc = *s ? s : NULL;
    c->rax = out;
}
static void w_wcrtomb(CPU64 *c, void *ud) {
    (void)ud;
    char *s = (char *)(uintptr_t)c->rcx;
    uint16_t wc = (uint16_t)c->rdx;
    if (!s) { c->rax = 1; return; }
    if (wc < 0x80) { s[0] = (char)wc; c->rax = 1; }
    else if (wc < 0x800) { s[0] = (char)(0xC0 | (wc >> 6)); s[1] = (char)(0x80 | (wc & 0x3F)); c->rax = 2; }
    else { s[0] = (char)(0xE0 | (wc >> 12)); s[1] = (char)(0x80 | ((wc >> 6) & 0x3F)); s[2] = (char)(0x80 | (wc & 0x3F)); c->rax = 3; }
}
static char *u_fmt_int_radix(uint64_t uv, int neg, char *buf, int radix) {
    static const char dig[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    if (radix < 2 || radix > 36) radix = 10;
    char tmp[72]; int n = 0;
    if (uv == 0) tmp[n++] = '0';
    while (uv > 0) { tmp[n++] = dig[uv % (unsigned)radix]; uv /= (unsigned)radix; }
    int k = 0;
    if (neg) buf[k++] = '-';
    while (n > 0) buf[k++] = tmp[--n];
    buf[k] = '\0';
    return buf;
}
static void w_itoa(CPU64 *c, void *ud) {
    (void)ud;
    int32_t v = (int32_t)c->rcx; char *buf = (char *)(uintptr_t)c->rdx; int r = (int)c->r8;
    int neg = (r == 10 && v < 0);
    uint64_t uv = neg ? (uint64_t)(-(int64_t)v) : (uint64_t)(uint32_t)v;
    if (buf) u_fmt_int_radix(uv, neg, buf, r);
    c->rax = c->rdx;
}
static void w_i64toa(CPU64 *c, void *ud) {
    (void)ud;
    int64_t v = (int64_t)c->rcx; char *buf = (char *)(uintptr_t)c->rdx; int r = (int)c->r8;
    int neg = (r == 10 && v < 0);
    uint64_t uv = neg ? (uint64_t)(-v) : (uint64_t)v;
    if (buf) u_fmt_int_radix(uv, neg, buf, r);
    c->rax = c->rdx;
}
static void w_ui64toa(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t uv = c->rcx; char *buf = (char *)(uintptr_t)c->rdx; int r = (int)c->r8;
    if (buf) u_fmt_int_radix(uv, 0, buf, r);
    c->rax = c->rdx;
}
typedef struct {
    DIR *dir;
    char dir_path[1024];
    char pat[256];
} UcrtFindHandle;
static int ucrt_fill_wfind(UcrtFindHandle *fh, uint64_t fd_va, int is_64, int is_wide) {
    struct dirent *de;
    while ((de = readdir(fh->dir)) != NULL) {
        if (fnmatch(fh->pat, de->d_name, 0) != 0) continue;
        char full[1400];
        snprintf(full, sizeof(full), "%s/%s", fh->dir_path, de->d_name);
        struct stat st;
        memset(&st, 0, sizeof(st));
        stat(full, &st);
        /* _finddata64i32_t: 296B (name[260]@36); _finddata64_t: 300B (@40); wide: 556B / 560B */
        size_t sz = is_wide ? (is_64 ? 560 : 556) : (is_64 ? 300 : 296);
        memset((void *)(uintptr_t)fd_va, 0, sz);
        W32(fd_va + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x20U);
        W64(fd_va + 8,  (uint64_t)st.st_ctime);
        W64(fd_va + 16, (uint64_t)st.st_atime);
        W64(fd_va + 24, (uint64_t)st.st_mtime);
        uint64_t noff = is_64 ? 40 : 36;
        if (is_64) W64(fd_va + 32, (uint64_t)st.st_size);
        else       W32(fd_va + 32, (uint32_t)st.st_size);
        if (is_wide) win32_u8_to_w16(de->d_name, (uint16_t *)(uintptr_t)(fd_va + noff), 260);
        else         snprintf((char *)(uintptr_t)(fd_va + noff), 260, "%s", de->d_name);
        return 0;
    }
    return -1;
}
static void w_wfindfirst_impl(CPU64 *c, int is_64, int is_wide) {
    if (!c->rcx || !c->rdx) { c->rax = (uint64_t)-1; return; }
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    UcrtFindHandle *fh = (UcrtFindHandle *)calloc(1, sizeof(UcrtFindHandle));
    char *sl = strrchr(px, '/');
    if (sl) {
        size_t dl = (size_t)(sl - px);
        if (dl == 0) strcpy(fh->dir_path, "/");
        else { if (dl >= sizeof(fh->dir_path)) dl = sizeof(fh->dir_path) - 1; memcpy(fh->dir_path, px, dl); fh->dir_path[dl] = '\0'; }
        snprintf(fh->pat, sizeof(fh->pat), "%s", sl + 1);
    } else {
        strcpy(fh->dir_path, ".");
        snprintf(fh->pat, sizeof(fh->pat), "%s", px);
    }
    if (strcmp(fh->pat, "*.*") == 0) strcpy(fh->pat, "*");
    fh->dir = opendir(fh->dir_path);
    if (!fh->dir || ucrt_fill_wfind(fh, c->rdx, is_64, is_wide) != 0) {
        if (fh->dir) closedir(fh->dir);
        free(fh);
        errno = ENOENT;
        c->rax = (uint64_t)-1;
        return;
    }
    c->rax = (uint64_t)(uintptr_t)fh;
}
static void w_wfindfirst64i32(CPU64 *c, void *ud) { (void)ud; w_wfindfirst_impl(c, 0, 1); }
static void w_wfindfirst64(CPU64 *c, void *ud)    { (void)ud; w_wfindfirst_impl(c, 1, 1); }
static void w_wfindnext_impl(CPU64 *c, int is_64, int is_wide) {
    UcrtFindHandle *fh = (UcrtFindHandle *)(uintptr_t)c->rcx;
    if (!fh || !fh->dir || !c->rdx) { c->rax = (uint64_t)-1; return; }
    c->rax = (ucrt_fill_wfind(fh, c->rdx, is_64, is_wide) == 0) ? 0ULL : (uint64_t)-1;
}
static void w_wfindnext64i32(CPU64 *c, void *ud) { (void)ud; w_wfindnext_impl(c, 0, 1); }
static void w_wfindnext64(CPU64 *c, void *ud)    { (void)ud; w_wfindnext_impl(c, 1, 1); }
static void w_findclose(CPU64 *c, void *ud) {
    (void)ud;
    UcrtFindHandle *fh = (UcrtFindHandle *)(uintptr_t)c->rcx;
    if (fh && fh != (UcrtFindHandle *)(uintptr_t)-1) {
        if (fh->dir) closedir(fh->dir);
        free(fh);
    }
    c->rax = 0;
}
static void w_GetStartupInfoA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) { memset((void *)(uintptr_t)c->rcx, 0, 104); W32(c->rcx, 104); }
}
static void w_MulDiv(CPU64 *c, void *ud) {
    (void)ud;
    int64_t a = (int32_t)c->rcx, b = (int32_t)c->rdx, d = (int32_t)c->r8;
    if (d == 0) { c->rax = (uint64_t)-1; return; }
    int64_t prod = a * b;
    int64_t half = (prod >= 0) ? (d / 2) : -(d / 2);
    c->rax = (uint64_t)(int32_t)((prod + half) / d);
}
static void w_CompareStringA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = (uint32_t)c->rdx;
    const char *s1 = (const char *)(uintptr_t)c->r8;
    int n1 = (int)c->r9;
    const char *s2 = (const char *)(uintptr_t)win64_arg_i(c, 4);
    int n2 = (int)win64_arg_i(c, 5);
    if (!s1 || !s2) { c->rax = 0; return; }
    size_t l1 = (n1 < 0) ? strlen(s1) : (size_t)n1;
    size_t l2 = (n2 < 0) ? strlen(s2) : (size_t)n2;
    size_t mn = l1 < l2 ? l1 : l2;
    int cmp = (flags & 1U) ? strncasecmp(s1, s2, mn) : strncmp(s1, s2, mn);
    if (cmp == 0) cmp = (l1 < l2) ? -1 : (l1 > l2 ? 1 : 0);
    c->rax = (cmp < 0) ? 1ULL : (cmp > 0 ? 3ULL : 2ULL); /* CSTR_LESS_THAN/EQUAL/GREATER_THAN */
}
static void w_GetClipCursor(CPU64 *c, void *ud) {
    (void)ud;
    extern void win32_get_clip_rect(int out[4]);
    int r[4];
    win32_get_clip_rect(r);
    for (int i = 0; c->rcx && i < 4; i++) W32(c->rcx + (uint64_t)i * 4, (uint32_t)r[i]);
    c->rax = 1;
}
static void w_GetDeviceGammaRamp(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        uint16_t *ramp = (uint16_t *)(uintptr_t)c->rdx;
        for (int ch = 0; ch < 3; ch++)
            for (int i = 0; i < 256; i++) ramp[ch * 256 + i] = (uint16_t)(i * 257);
    }
    c->rax = 1;
}

/* ---- Heavy-game UCRT math/wide/locale/env/fs/stdio/time shims ---- */
DEF_MATH_D1(acosh, acosh)       DEF_MATH_F1(acoshf, acoshf)
DEF_MATH_D1(asinh, asinh)       DEF_MATH_F1(asinhf, asinhf)
DEF_MATH_D1(atanh, atanh)       DEF_MATH_F1(atanhf, atanhf)
DEF_MATH_D1(erfc, erfc)         DEF_MATH_D1(logb, logb)         DEF_MATH_F1(logbf, logbf)
DEF_MATH_D2(nextafter, nextafter) DEF_MATH_F2(nextafterf, nextafterf)
static void w_m_isnan(CPU64 *c, void *ud)  { (void)ud; c->rax = isnan(c->xmm[0].df[0]) ? 1ULL : 0ULL; }
static void w_m_isnanf(CPU64 *c, void *ud) { (void)ud; c->rax = isnan(c->xmm[0].f[0]) ? 1ULL : 0ULL; }
static void w_m_finite(CPU64 *c, void *ud) { (void)ud; c->rax = isfinite(c->xmm[0].df[0]) ? 1ULL : 0ULL; }
static void w_m_ilogb(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(int32_t)ilogb(c->xmm[0].df[0]); }
static void w_u_abs(CPU64 *c, void *ud)    { (void)ud; int32_t v = (int32_t)c->rcx; c->rax = (uint64_t)(uint32_t)(v < 0 ? -v : v); }

#define DEF_WCTYPE(nm, expr) static void w_wct_##nm(CPU64 *c, void *ud) { (void)ud; uint32_t ch = (uint32_t)(uint16_t)c->rcx; c->rax = (expr) ? 1ULL : 0ULL; }
DEF_WCTYPE(alnum,  ch < 128 && isalnum((int)ch))
DEF_WCTYPE(alpha,  ch < 128 && isalpha((int)ch))
DEF_WCTYPE(cntrl,  ch < 128 && iscntrl((int)ch))
DEF_WCTYPE(digit,  ch < 128 && isdigit((int)ch))
DEF_WCTYPE(lower,  ch < 128 && islower((int)ch))
DEF_WCTYPE(print,  ch < 128 && isprint((int)ch))
DEF_WCTYPE(punct,  ch < 128 && ispunct((int)ch))
DEF_WCTYPE(space,  ch < 128 && isspace((int)ch))
DEF_WCTYPE(upper,  ch < 128 && isupper((int)ch))
DEF_WCTYPE(xdigit, ch < 128 && isxdigit((int)ch))
DEF_WCTYPE(ascii,  ch < 128)
static void w_wct_tolower(CPU64 *c, void *ud) { (void)ud; uint32_t ch = (uint32_t)(uint16_t)c->rcx; c->rax = (ch < 128) ? (uint64_t)tolower((int)ch) : ch; }
static void w_wct_toupper(CPU64 *c, void *ud) { (void)ud; uint32_t ch = (uint32_t)(uint16_t)c->rcx; c->rax = (ch < 128) ? (uint64_t)toupper((int)ch) : ch; }

static uint16_t g_pctype_tbl[256];
static void w_pctype_func(CPU64 *c, void *ud) {
    (void)ud;
    static int init = 0;
    if (!init) {
        for (int i = 0; i < 256; i++) {
            uint16_t f = 0;
            if (isupper(i)) f |= 0x01; if (islower(i)) f |= 0x02;
            if (isdigit(i)) f |= 0x04; if (isspace(i)) f |= 0x08;
            if (ispunct(i)) f |= 0x10; if (iscntrl(i)) f |= 0x20;
            if (isxdigit(i)) f |= 0x80; if (isalpha(i)) f |= 0x100;
            g_pctype_tbl[i] = f;
        }
        init = 1;
    }
    c->rax = (uint64_t)(uintptr_t)g_pctype_tbl;
}

static char *g_tzname_arr[2] = { "UTC", "UTC" };
static void w_tzname(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)g_tzname_arr; }
static uint16_t **g_wargv_ptr = NULL;
static uint16_t **g_wenv_ptr = NULL;
static void w_p_wargv(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_wargv_ptr) {
        int n = g_rt_argc > 0 ? g_rt_argc : 1;
        g_wargv_ptr = (uint16_t **)calloc((size_t)n + 1, sizeof(uint16_t *));
        for (int i = 0; i < n; i++) {
            const char *a = (i < g_rt_argc && g_rt_argv && g_rt_argv[i]) ? g_rt_argv[i] : "app.exe";
            size_t len = strlen(a) + 1;
            g_wargv_ptr[i] = (uint16_t *)calloc(len, 2);
            win32_u8_to_w16(a, g_wargv_ptr[i], len);
        }
    }
    c->rax = (uint64_t)(uintptr_t)&g_wargv_ptr;
}
static void w_p_wenviron(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_wenv_ptr) g_wenv_ptr = (uint16_t **)calloc(1, sizeof(uint16_t *));
    c->rax = (uint64_t)(uintptr_t)&g_wenv_ptr;
}
static void w_get_initial_wide_env(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_wenv_ptr) g_wenv_ptr = (uint16_t **)calloc(1, sizeof(uint16_t *));
    c->rax = (uint64_t)(uintptr_t)g_wenv_ptr;
}
static void w_wgetenv(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    char k[256]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, k, sizeof(k));
    const char *v = getenv(k);
    if (!v) { c->rax = 0; return; }
    static _Thread_local uint16_t wv[2048];
    win32_u8_to_w16(v, wv, 2048);
    c->rax = (uint64_t)(uintptr_t)wv;
}
static void w_putenv_a(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = (const char *)(uintptr_t)c->rcx;
    c->rax = (s && putenv(strdup(s)) == 0) ? 0ULL : (uint64_t)-1;
}
static void w_putenv_s(CPU64 *c, void *ud) {
    (void)ud;
    const char *k = (const char *)(uintptr_t)c->rcx;
    const char *v = (const char *)(uintptr_t)c->rdx;
    c->rax = (k && setenv(k, v ? v : "", 1) == 0) ? 0ULL : (uint64_t)EINVAL;
}
static void w_wputenv(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = (uint64_t)-1; return; }
    char u8[1024]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    c->rax = (putenv(strdup(u8)) == 0) ? 0ULL : (uint64_t)-1;
}

static void w_wcsdup(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    if (!s) { c->rax = 0; return; }
    size_t n = 0; while (s[n]) n++;
    uint16_t *d = (uint16_t *)malloc((n + 1) * 2);
    if (d) memcpy(d, s, (n + 1) * 2);
    c->rax = (uint64_t)(uintptr_t)d;
}
static void w_wcschr(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    uint16_t ch = (uint16_t)c->rdx;
    if (!s) { c->rax = 0; return; }
    for (; ; s++) {
        if (*s == ch) { c->rax = (uint64_t)(uintptr_t)s; return; }
        if (!*s) break;
    }
    c->rax = 0;
}
static void w_wcscat(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rdx;
    if (d && s) {
        size_t i = 0; while (d[i]) i++;
        size_t j = 0; while ((d[i + j] = s[j]) != 0) j++;
    }
    c->rax = c->rcx;
}
static void w_wcsncpy(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rdx;
    size_t n = (size_t)c->r8, i = 0;
    if (d && s) {
        for (; i < n && s[i]; i++) d[i] = s[i];
        for (; i < n; i++) d[i] = 0;
    }
    c->rax = c->rcx;
}
static void w_wcsncpy_s(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx;
    size_t dsz = (size_t)c->rdx;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->r8;
    size_t cnt = (size_t)c->r9;
    if (!d || dsz == 0) { c->rax = EINVAL; return; }
    size_t lim = dsz - 1;
    if (cnt != (size_t)-1 && cnt < lim) lim = cnt;
    size_t i = 0;
    if (s) while (i < lim && s[i]) { d[i] = s[i]; i++; }
    d[i] = 0;
    c->rax = 0;
}
static void w_wcsspn(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *acc = (const uint16_t *)(uintptr_t)c->rdx;
    size_t n = 0;
    if (s && acc) {
        while (s[n]) {
            int ok = 0;
            for (size_t j = 0; acc[j]; j++) if (acc[j] == s[n]) { ok = 1; break; }
            if (!ok) break;
            n++;
        }
    }
    c->rax = n;
}
static void w_memccpy(CPU64 *c, void *ud) {
    (void)ud;
    void *r = memccpy((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, (int)c->r8, (size_t)c->r9);
    c->rax = (uint64_t)(uintptr_t)r;
}
static void w_strcoll_l(CPU64 *c, void *ud) {
    (void)ud;
    const char *a = (const char *)(uintptr_t)c->rcx, *b = (const char *)(uintptr_t)c->rdx;
    c->rax = (uint64_t)(int64_t)((a && b) ? strcmp(a, b) : 0);
}
static void w_strxfrm_l(CPU64 *c, void *ud) {
    (void)ud;
    char *d = (char *)(uintptr_t)c->rcx; const char *s = (const char *)(uintptr_t)c->rdx; size_t n = (size_t)c->r8;
    size_t len = s ? strlen(s) : 0;
    if (d && s && n > 0) { size_t cp = len < n - 1 ? len : n - 1; memcpy(d, s, cp); d[cp] = '\0'; }
    c->rax = len;
}
static void w_wcscoll_l(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx, *b = (const uint16_t *)(uintptr_t)c->rdx;
    if (!a || !b) { c->rax = 0; return; }
    while (*a && *a == *b) { a++; b++; }
    c->rax = (uint64_t)(int64_t)((int)*a - (int)*b);
}
static void w_wcsxfrm_l(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx; const uint16_t *s = (const uint16_t *)(uintptr_t)c->rdx; size_t n = (size_t)c->r8;
    size_t len = 0; if (s) while (s[len]) len++;
    if (d && s && n > 0) { size_t cp = len < n - 1 ? len : n - 1; memcpy(d, s, cp * 2); d[cp] = 0; }
    c->rax = len;
}

static void w_wcstoul_common(CPU64 *c, int mode) {
    /* mode: 0=ul, 1=ll, 2=ull, 3=double, 4=float */
    const uint16_t *ws = (const uint16_t *)(uintptr_t)c->rcx;
    uint64_t endp_va = c->rdx;
    int base = (int)c->r8;
    if (!ws) { c->rax = 0; return; }
    char u8[256]; win32_w16_to_u8(ws, u8, sizeof(u8));
    char *end = NULL;
    if (mode == 0)      c->rax = (uint32_t)strtoul(u8, &end, base);
    else if (mode == 1) c->rax = (uint64_t)strtoll(u8, &end, base);
    else if (mode == 2) c->rax = (uint64_t)strtoull(u8, &end, base);
    else if (mode == 3) c->xmm[0].df[0] = strtod(u8, &end);
    else                c->xmm[0].f[0]  = strtof(u8, &end);
    if (endp_va && end) {
        size_t woff = 0, blen = (size_t)(end - u8);
        for (size_t bi = 0; bi < blen; ) {
            unsigned char b = (unsigned char)u8[bi];
            if (b < 0x80) { bi += 1; woff += 1; }
            else if ((b & 0xE0) == 0xC0) { bi += 2; woff += 1; }
            else if ((b & 0xF0) == 0xE0) { bi += 3; woff += 1; }
            else { bi += 4; woff += 2; }
        }
        W64(endp_va, c->rcx + (uint64_t)woff * 2ULL);
    }
}
static void w_wcstoul(CPU64 *c, void *ud)  { (void)ud; w_wcstoul_common(c, 0); }
static void w_wcstoll(CPU64 *c, void *ud)  { (void)ud; w_wcstoul_common(c, 1); }
static void w_wcstoull(CPU64 *c, void *ud) { (void)ud; w_wcstoul_common(c, 2); }
static void w_wcstod(CPU64 *c, void *ud)   { (void)ud; w_wcstoul_common(c, 3); }
static void w_wcstof(CPU64 *c, void *ud)   { (void)ud; w_wcstoul_common(c, 4); }
static void w_wtoi(CPU64 *c, void *ud)     { (void)ud; char u8[128]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8)); c->rax = (uint64_t)(int32_t)atoi(u8); }
static void w_ui64toa_s(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t uv = c->rcx; char *buf = (char *)(uintptr_t)c->rdx; size_t sz = (size_t)c->r8; int r = (int)c->r9;
    if (!buf || sz == 0) { c->rax = EINVAL; return; }
    char tmp[72]; u_fmt_int_radix(uv, 0, tmp, r);
    snprintf(buf, sz, "%s", tmp);
    c->rax = 0;
}
static void w_mbstowcs_s(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pconv = c->rcx; uint16_t *dst = (uint16_t *)(uintptr_t)c->rdx;
    size_t dsz = (size_t)c->r8; const char *src = (const char *)(uintptr_t)c->r9;
    size_t n = 0;
    if (src) {
        if (dst && dsz > 0) n = win32_u8_to_w16(src, dst, dsz) + 1;
        else n = strlen(src) + 1;
    }
    if (pconv) W64(pconv, n);
    c->rax = 0;
}
static void w_wcstombs_s(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pconv = c->rcx; char *dst = (char *)(uintptr_t)c->rdx;
    size_t dsz = (size_t)c->r8; const uint16_t *src = (const uint16_t *)(uintptr_t)c->r9;
    size_t n = 0;
    if (src) {
        if (dst && dsz > 0) { win32_w16_to_u8(src, dst, dsz); n = strlen(dst) + 1; }
        else { char tmp[2048]; win32_w16_to_u8(src, tmp, sizeof(tmp)); n = strlen(tmp) + 1; }
    }
    if (pconv) W64(pconv, n);
    c->rax = 0;
}
static void w_wcrtomb_s(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pconv = c->rcx; char *dst = (char *)(uintptr_t)c->rdx;
    size_t dsz = (size_t)c->r8; uint16_t wc = (uint16_t)c->r9;
    size_t n = 1;
    if (dst && dsz > 0) dst[0] = (wc < 128) ? (char)wc : '?';
    if (pconv) W64(pconv, n);
    c->rax = 0;
}
static void w_crt_getcwd(CPU64 *c, void *ud) {
    (void)ud;
    char *buf = (char *)(uintptr_t)c->rcx; int maxlen = (int)c->rdx;
    if (!buf) { buf = (char *)malloc(1024); maxlen = 1024; }
    c->rax = (uint64_t)(uintptr_t)getcwd(buf, (size_t)(maxlen > 0 ? maxlen : 1024));
}
static void w_crt_chdir(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)chdir(px);
}
static void w_crt_fullpath(CPU64 *c, void *ud) {
    (void)ud;
    char *dst = (char *)(uintptr_t)c->rcx; const char *rel = (const char *)(uintptr_t)c->rdx; size_t sz = (size_t)c->r8;
    char px[1024], res[PATH_MAX];
    win32_path_to_posix(rel ? rel : ".", px, sizeof(px));
    const char *out = realpath(px, res) ? res : px;
    if (!dst) { dst = strdup(out); }
    else if (sz > 0) snprintf(dst, sz, "%s", out);
    c->rax = (uint64_t)(uintptr_t)dst;
}
static void w_crt_wfullpath(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rcx; const uint16_t *rel = (const uint16_t *)(uintptr_t)c->rdx; size_t sz = (size_t)c->r8;
    char u8[1024], px[1024], res[PATH_MAX];
    if (rel) win32_w16_to_u8(rel, u8, sizeof(u8)); else strcpy(u8, ".");
    win32_path_to_posix(u8, px, sizeof(px));
    const char *out = realpath(px, res) ? res : px;
    if (!dst) { sz = strlen(out) + 1; dst = (uint16_t *)calloc(sz, 2); }
    if (sz > 0) win32_u8_to_w16(out, dst, sz);
    c->rax = (uint64_t)(uintptr_t)dst;
}
static void w_crt_dup(CPU64 *c, void *ud)   { (void)ud; c->rax = (uint64_t)(int64_t)dup((int)c->rcx); }
static void w_crt_dup2(CPU64 *c, void *ud)  { (void)ud; c->rax = (dup2((int)c->rcx, (int)c->rdx) >= 0) ? 0ULL : (uint64_t)-1; }
static void w_crt_pipe(CPU64 *c, void *ud)  {
    (void)ud;
    int fds[2];
    if (c->rcx && pipe(fds) == 0) { W32(c->rcx, (uint32_t)fds[0]); W32(c->rcx + 4, (uint32_t)fds[1]); c->rax = 0; }
    else c->rax = (uint64_t)-1;
}
static void w_crt_commit(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(int64_t)fsync((int)c->rcx); }
static void w_crt_flushall(CPU64 *c, void *ud) { (void)ud; fflush(NULL); c->rax = 0; }
static void w_crt_chsize_s(CPU64 *c, void *ud) { (void)ud; c->rax = (ftruncate((int)c->rcx, (off_t)c->rdx) == 0) ? 0ULL : (uint64_t)errno; }
static void w_crt_telli64(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)lseek((int)c->rcx, 0, SEEK_CUR); }
static void w_crt_fstat64i32(CPU64 *c, void *ud) {
    (void)ud;
    struct stat st;
    if (!c->rdx || fstat((int)c->rcx, &st) != 0) { c->rax = (uint64_t)-1; return; }
    memset((void *)(uintptr_t)c->rdx, 0, 48);
    W16(c->rdx + 6, (uint16_t)st.st_mode);
    W32(c->rdx + 20, (uint32_t)st.st_size);
    W64(c->rdx + 24, (uint64_t)st.st_atime);
    W64(c->rdx + 32, (uint64_t)st.st_mtime);
    W64(c->rdx + 40, (uint64_t)st.st_ctime);
    c->rax = 0;
}
static void w_crt_ftime64(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
        W64(c->rcx + 0, (uint64_t)ts.tv_sec);
        W16(c->rcx + 8, (uint16_t)(ts.tv_nsec / 1000000L));
        W16(c->rcx + 10, 0); W16(c->rcx + 12, 0);
    }
}
static void w_crt_fsopen(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    const char *m = (const char *)(uintptr_t)c->rdx;
    c->rax = (uint64_t)(uintptr_t)fopen(px, m ? m : "rb");
}
static void w_crt_fputws(CPU64 *c, void *ud) {
    (void)ud;
    FILE *fp = win32_file_ptr(c->rdx);
    if (!c->rcx || !fp) { c->rax = (uint64_t)-1; return; }
    char u8[2048]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    c->rax = (fputs(u8, fp) >= 0) ? 0ULL : (uint64_t)-1;
}
static void w_crt_findfirst_a_impl(CPU64 *c, int is_64) {
    if (!c->rcx || !c->rdx) { c->rax = (uint64_t)-1; return; }
    uint16_t wpat[1024];
    win32_u8_to_w16((const char *)(uintptr_t)c->rcx, wpat, 1024);
    uint64_t saved = c->rcx;
    c->rcx = (uint64_t)(uintptr_t)wpat;
    w_wfindfirst_impl(c, is_64, 0);
    c->rcx = saved;
}
static void w_crt_findfirst_a(CPU64 *c, void *ud)   { (void)ud; w_crt_findfirst_a_impl(c, 0); }
static void w_crt_findfirst64_a(CPU64 *c, void *ud) { (void)ud; w_crt_findfirst_a_impl(c, 1); }
static void w_crt_findnext_a_impl(CPU64 *c, int is_64) {
    w_wfindnext_impl(c, is_64, 0);
}
static void w_crt_findnext_a(CPU64 *c, void *ud)   { (void)ud; w_crt_findnext_a_impl(c, 0); }
static void w_crt_findnext64_a(CPU64 *c, void *ud) { (void)ud; w_crt_findnext_a_impl(c, 1); }

void rt_register_win32_ucrt(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    /* UCRT Math */
    REG("sin", w_m_sin); REG("sinf", w_m_sinf);
    REG("cos", w_m_cos); REG("cosf", w_m_cosf);
    REG("tanf", w_m_tanf); REG("asinf", w_m_asinf); REG("acosf", w_m_acosf); REG("atanf", w_m_atanf);
    REG("atan2", w_m_atan2); REG("atan2f", w_m_atan2f);
    REG("sinhf", w_m_sinhf); REG("coshf", w_m_coshf); REG("tanhf", w_m_tanhf);
    REG("exp", w_m_exp); REG("expf", w_m_expf); REG("exp2", w_m_exp2); REG("exp2f", w_m_exp2f);
    REG("log", w_m_log); REG("logf", w_m_logf); REG("log2", w_m_log2); REG("log2f", w_m_log2f);
    REG("log10f", w_m_log10f);
    REG("pow", w_m_pow); REG("powf", w_m_powf);
    REG("sqrt", w_m_sqrt); REG("sqrtf", w_m_sqrtf); REG("cbrt", w_m_cbrt); REG("cbrtf", w_m_cbrtf);
    REG("floor", w_m_floor); REG("floorf", w_m_floorf); REG("ceilf", w_m_ceilf);
    REG("trunc", w_m_trunc); REG("truncf", w_m_truncf); REG("round", w_m_round); REG("roundf", w_m_roundf);
    REG("fmod", w_m_fmod); REG("fmodf", w_m_fmodf); REG("hypot", w_m_hypot); REG("hypotf", w_m_hypotf);
    REG("copysign", w_m_copysign); REG("copysignf", w_m_copysignf);
    REG("remainder", w_m_remainder); REG("remainderf", w_m_remainderf);
    REG("fmax", w_m_fmax); REG("fmaxf", w_m_fmaxf);
    REG("fmin", w_m_fmin); REG("fminf", w_m_fminf);
    REG("frexp", w_m_frexp);
    REG("fma", w_m_fma); REG("fmaf", w_m_fmaf); REG("ldexp", w_m_ldexp);
    REG("modf", w_m_modf); REG("modff", w_m_modff);
    REG("_dclass", w_m_dclass); REG("_fdclass", w_m_fdclass);
    REG("_dsign", w_m_dsign); REG("_fdsign", w_m_fdsign);
    REG("lrint", w_m_lrint); REG("lrintf", w_m_lrintf); REG("llrint", w_m_llrint); REG("llrintf", w_m_llrintf);

    /* UCRT Stdio */
    REG("__acrt_iob_func", w_acrt_iob_func);
    REG("__stdio_common_vfprintf", w_stdio_common_vfprintf);
    REG("__stdio_common_vsprintf", w_stdio_common_vsprintf);
    REG("__stdio_common_vsprintf_s", w_stdio_common_vsprintf);
    REG("__stdio_common_vsnprintf_s", w_stdio_common_vsnprintf_s);
    REG("__stdio_common_vswprintf", w_stdio_common_vswprintf);
    REG("__stdio_common_vswprintf_s", w_stdio_common_vswprintf);
    REG("__stdio_common_vsnwprintf_s", w_stdio_common_vsnwprintf_s);
    REG("__stdio_common_vfwprintf", w_stdio_common_vfwprintf);
    REG("__stdio_common_vsscanf", w_stdio_common_vsscanf);
    REG("_fseeki64", w_fseeki64); REG("_ftelli64", w_ftelli64);
    REG("_close", w_crt_close); REG("_open", w_crt_open); REG("_wopen", w_crt_wopen);
    REG("_lseek", w_crt_lseek); REG("_fileno", w_crt_fileno); REG("_isatty", w_crt_isatty);
    REG("_setmode", w_u_ret0); REG("_lock_file", w_u_ret0); REG("_unlock_file", w_u_ret0);
    REG("_get_stream_buffer_pointers", w_get_stream_buf_ptrs);
    REG("ungetc", w_crt_ungetc); REG("fgetc", w_crt_fgetc);
    REG("fopen_s", w_crt_fopen_s); REG("freopen", w_crt_freopen);
    REG("tmpfile", w_crt_tmpfile); REG("tmpnam", w_crt_tmpnam);
    REG("_popen", w_crt_popen); REG("_pclose", w_crt_pclose);
    REG("_set_fmode", w_u_ret0); REG("strerror_s", w_crt_strerror_s);
    REG("_wassert", w_u_ret0); REG("raise", w_u_ret0); REG("terminate", w_CxxThrowException);
    REG("wcsstr", w_crt_wcsstr);
    REG("SetWindowPlacement", w_u_ret1); REG("SystemParametersInfoW", w_u_ret0); REG("ToUnicode", w_u_ret0);
    REG("clearerr", w_crt_clearerr); REG("ferror", w_crt_ferror);
    REG("fgetpos", w_crt_fgetpos); REG("fsetpos", w_crt_fsetpos);
    REG("rename", w_crt_rename); REG("_wrename", w_crt_wrename);
    REG("remove", w_crt_unlink); REG("_unlink", w_crt_unlink); REG("_wunlink", w_crt_wunlink);
    REG("_mkdir", w_crt_mkdir); REG("_wmkdir", w_crt_wmkdir);
    REG("_rmdir", w_crt_rmdir); REG("_wrmdir", w_crt_wrmdir);
    REG("_access", w_crt_access); REG("_waccess", w_crt_waccess);
    REG("_stat64", w_stat64); REG("_stat64i32", w_stat64i32);
    REG("_wstat64", w_wstat64); REG("_wstat64i32", w_wstat64i32); REG("_wstat32i64", w_wstat32i64);

    /* UCRT Runtime / Startup */
    REG("_initterm_e", w_initterm_e);
    REG("_c_exit", w_u_ret0); REG("_set_app_type", w_u_ret0);
    REG("_crt_atexit", w_u_ret0); REG("_crt_at_quick_exit", w_u_ret0);
    REG("_configure_narrow_argv", w_u_ret0); REG("_configure_wide_argv", w_u_ret0);
    REG("_initialize_narrow_environment", w_u_ret0); REG("_initialize_wide_environment", w_u_ret0);
    REG("_initialize_onexit_table", w_u_ret0); REG("_register_onexit_function", w_u_ret0);
    REG("_execute_onexit_table", w_u_ret0); REG("_register_thread_local_exe_atexit_callback", w_u_ret0);
    REG("_seh_filter_exe", w_u_ret0); REG("_seh_filter_dll", w_u_ret0);
    REG("_invalid_parameter_noinfo", w_u_ret0); REG("_invalid_parameter_noinfo_noreturn", w_u_ret0);
    REG("_get_narrow_winmain_command_line", w_get_narrow_winmain_cmdline);
    REG("_get_wide_winmain_command_line", w_get_wide_winmain_cmdline);
    REG("__p__commode", w_p_commode); REG("__p__fmode", w_p_fmode);
    REG("__daylight", w_daylight); REG("__timezone", w_timezone_p);

    /* UCRT String / Convert / Time / Heap / Locale */
    REG("_strnicmp", w_strnicmp); REG("strncpy_s", w_strncpy_s);
    REG("strnlen", w_strnlen); REG("strspn", w_strspn);
    REG("strtok", w_strtok); REG("strtok_s", w_strtok_s);
    REG("memcpy_s", w_memcpy_s); REG("memmove_s", w_memmove_s);
    REG("iscntrl", w_ct_iscntrl); REG("isgraph", w_ct_isgraph); REG("islower", w_ct_islower);
    REG("isprint", w_ct_isprint); REG("ispunct", w_ct_ispunct); REG("isupper", w_ct_isupper);
    REG("isblank", w_ct_isblank);
    REG("atoll", w_atoll); REG("atol", w_atol); REG("atof", w_atof);
    REG("strtod", w_strtod); REG("strtof", w_strtof);
    REG("strtol", w_strtol); REG("strtoul", w_strtoul);
    REG("strtoll", w_strtoll); REG("strtoull", w_strtoull);
    REG("_difftime64", w_difftime64); REG("_localtime64", w_localtime64);
    REG("_localtime64_s", w_localtime64_s); REG("_gmtime64_s", w_gmtime64_s);
    REG("_mktime64", w_mktime64); REG("_mkgmtime64", w_mkgmtime64);
    REG("_aligned_realloc", w_aligned_realloc);
    REG("_callnewh", w_u_ret0); REG("_set_new_mode", w_u_ret0); REG("_query_new_mode", w_u_ret0);
    REG("_configthreadlocale", w_u_ret0);

    /* VCRuntime140 / VCRuntime140_1 */
    REG("__intrinsic_setjmp", w_u_ret0); REG("__intrinsic_setjmpex", w_u_ret0);
    REG("__std_exception_copy", w_std_exception_copy);
    REG("__std_exception_destroy", w_std_exception_destroy);
    REG("__std_terminate", w_CxxThrowException);
    REG("__current_exception", w_u_ret0); REG("__current_exception_context", w_u_ret0);
    REG("_purecall", w_u_ret0); REG("__RTDynamicCast", w_u_ret0);
    REG("__C_specific_handler_noexcept", w_u_ret1);
    REG("__CxxFrameHandler3", w_u_ret1); REG("__CxxFrameHandler4", w_u_ret1);
    REG("_CxxThrowException", w_CxxThrowException);
    REG("__vcrt_GetModuleFileNameW", w_u_ret0); REG("__vcrt_LoadLibraryExW", w_u_ret0);

    /* General Win32 GUI / Process / Shell / Crypto / Fiber */
    REG("BringWindowToTop", w_u_ret1); REG("RedrawWindow", w_u_ret1);
    REG("SetLayeredWindowAttributes", w_u_ret1); REG("GetClassLongPtrW", w_u_ret0);
    REG("GetWindowPlacement", w_GetWindowPlacement);
    REG("LoadCursorW", w_u_ret1); REG("LoadImageW", w_u_ret1);
    REG("PtInRect", w_PtInRect);
    REG("EnumDisplayDevicesW", w_EnumDisplayDevicesW);
    REG("EnumDisplaySettingsExW", w_EnumDisplaySettingsExW);
    REG("GetProcessMemoryInfo", w_GetProcessMemoryInfo);
    REG("SetThreadExecutionState", w_u_ret1);
    REG("RemoveDirectoryA", w_RemoveDirectoryA);
    REG("ReadConsoleA", w_u_ret0);
    REG("K32EnumProcessModules", w_u_ret0); REG("K32GetModuleBaseNameA", w_u_ret0);
    REG("CreateDCW", w_u_ret1); REG("SetDeviceGammaRamp", w_u_ret1);
    REG("DragFinish", w_u_ret0); REG("DragQueryPoint", w_u_ret0);
    REG("VerQueryValueA", w_u_ret0);
    /* Fibers: win32_compat.c */
    REG("CertFindCertificateInStore", w_u_ret0);
    REG("CertGetEnhancedKeyUsage", w_u_ret0);
    REG("CertGetIntendedKeyUsage", w_u_ret0); REG("CertGetNameStringA", w_u_ret0);
    REG("CryptDecrypt", w_u_ret0);
    REG("CryptDestroyKey", w_u_ret1);
    REG("CryptEnumProvidersW", w_u_ret0); REG("CryptExportKey", w_u_ret0);
    REG("CryptGetProvParam", w_u_ret0); REG("CryptGetUserKey", w_u_ret0);
    REG("CryptSetHashParam", w_u_ret0); REG("CryptSignHashW", w_u_ret0);
    REG("RegisterEventSourceW", w_u_ret0); REG("DeregisterEventSource", w_u_ret1);
    REG("ReportEventW", w_u_ret1);

    /* Powder Toy / Chocolate Doom / Unity shared UCRT + Win32 shims */
    REG("__p___argc", w_p_argc); REG("__p___argv", w_p_argv);
    REG("__p__acmdln", w_p_acmdln); REG("__p__environ", w_p_environ);
    REG("__sys_errlist", w_sys_errlist); REG("__sys_nerr", w_sys_nerr);
    REG("_set_errno", w_set_errno); REG("_get_errno", w_get_errno);
    REG("_set_invalid_parameter_handler", w_u_ret0);
    REG("system", w_crt_system); REG("rand_s", w_rand_s);
    REG("lround", w_lround); REG("lroundf", w_lroundf);
    REG("_strlwr", w_strlwr); REG("_strupr", w_strupr); REG("_strrev", w_strrev);
    REG("_wcsnicmp", w_wcsnicmp); REG("wcsncmp", w_wcsncmp); REG("wcsnlen", w_wcsnlen);
    REG("wctype", w_wctype);
    REG("mbrlen", w_mbrlen); REG("mbrtowc", w_mbrtowc);
    REG("mbsrtowcs", w_mbsrtowcs); REG("wcrtomb", w_wcrtomb);
    REG("_itoa", w_itoa); REG("_ltoa", w_itoa);
    REG("_i64toa", w_i64toa); REG("_ui64toa", w_ui64toa);
    REG("_wremove", w_crt_wunlink);
    REG("_wfindfirst64i32", w_wfindfirst64i32); REG("_wfindnext64i32", w_wfindnext64i32);
    REG("_findclose", w_findclose);
    REG("__stdio_common_vfscanf", w_u_ret0);
    REG("__DestructExceptionObject", w_u_ret0);
    REG("GetStartupInfoA", w_GetStartupInfoA);
    REG("MulDiv", w_MulDiv); REG("CompareStringA", w_CompareStringA);
    REG("IsDBCSLeadByte", w_u_ret0); REG("EnumResourceNamesW", w_u_ret0);
    REG("GetSystemTimeAdjustment", w_u_ret0); REG("SetSystemTime", w_u_ret0);
    REG("RtlRestoreContext", w_u_ret0);
    REG("CopyImage", w_u_ret0); REG("CreateIconFromResource", w_u_ret0);
    REG("GetClipCursor", w_GetClipCursor); REG("GetClipboardOwner", w_u_ret0);
    REG("GetDeviceGammaRamp", w_GetDeviceGammaRamp); REG("Rectangle", w_u_ret1);
    REG("GetFileVersionInfoA", w_u_ret0); REG("GetFileVersionInfoSizeA", w_u_ret0);
    REG("SymFromAddrW", w_u_ret0); REG("SymGetModuleInfoW64", w_u_ret0);

    /* Heavy-game UCRT math / wide / locale / env / stdio / fs / time */
    REG("acosh", w_m_acosh); REG("acoshf", w_m_acoshf);
    REG("asinh", w_m_asinh); REG("asinhf", w_m_asinhf);
    REG("atanh", w_m_atanh); REG("atanhf", w_m_atanhf);
    REG("erfc", w_m_erfc); REG("logb", w_m_logb); REG("logbf", w_m_logbf);
    REG("ilogb", w_m_ilogb); REG("nextafter", w_m_nextafter); REG("nextafterf", w_m_nextafterf);
    REG("_copysign", w_m_copysign); REG("_copysignf", w_m_copysignf);
    REG("_isnan", w_m_isnan); REG("_isnanf", w_m_isnanf); REG("_finite", w_m_finite);
    REG("abs", w_u_abs); REG("labs", w_u_abs);
    REG("iswalnum", w_wct_alnum); REG("_iswalnum_l", w_wct_alnum);
    REG("iswalpha", w_wct_alpha); REG("_iswalpha_l", w_wct_alpha);
    REG("iswcntrl", w_wct_cntrl); REG("_iswcntrl_l", w_wct_cntrl);
    REG("iswdigit", w_wct_digit); REG("_iswdigit_l", w_wct_digit);
    REG("iswlower", w_wct_lower); REG("_iswlower_l", w_wct_lower);
    REG("iswprint", w_wct_print); REG("_iswprint_l", w_wct_print);
    REG("iswpunct", w_wct_punct); REG("_iswpunct_l", w_wct_punct);
    REG("iswspace", w_wct_space); REG("_iswspace_l", w_wct_space);
    REG("iswupper", w_wct_upper); REG("_iswupper_l", w_wct_upper);
    REG("iswxdigit", w_wct_xdigit); REG("_iswxdigit_l", w_wct_xdigit);
    REG("iswascii", w_wct_ascii);
    REG("_tolower_l", w_wct_tolower); REG("_toupper_l", w_wct_toupper);
    REG("_towlower_l", w_wct_tolower); REG("_towupper_l", w_wct_toupper);
    REG("__pctype_func", w_pctype_func);
    REG("_create_locale", w_create_locale); REG("_free_locale", w_u_ret0);
    REG("_lock_locales", w_u_ret0); REG("_unlock_locales", w_u_ret0);
    REG("__tzname", w_tzname); REG("_ftime64", w_crt_ftime64); REG("_wutime64", w_u_ret0);
    REG("_strftime_l", w_u_ret0);
    REG("__p___wargv", w_p_wargv); REG("__p__wenviron", w_p_wenviron);
    REG("_get_initial_wide_environment", w_get_initial_wide_env);
    REG("_wgetenv", w_wgetenv); REG("_putenv", w_putenv_a); REG("_putenv_s", w_putenv_s); REG("_wputenv", w_wputenv);
    REG("_wcsdup", w_wcsdup); REG("wcschr", w_wcschr); REG("wcscat", w_wcscat);
    REG("wcsncpy", w_wcsncpy); REG("wcsncpy_s", w_wcsncpy_s); REG("wcsspn", w_wcsspn);
    REG("_memccpy", w_memccpy); REG("__strncnt", w_strnlen);
    REG("_strcoll_l", w_strcoll_l); REG("_strxfrm_l", w_strxfrm_l);
    REG("_wcscoll_l", w_wcscoll_l); REG("_wcsxfrm_l", w_wcsxfrm_l);
    REG("wcstoul", w_wcstoul); REG("wcstoll", w_wcstoll); REG("wcstoull", w_wcstoull);
    REG("_wcstoui64", w_wcstoull); REG("wcstod", w_wcstod); REG("wcstof", w_wcstof);
    REG("_strtod_l", w_strtod); REG("_atoi64", w_atoll); REG("_wtoi", w_wtoi);
    REG("_ui64toa_s", w_ui64toa_s);
    REG("mbstowcs_s", w_mbstowcs_s); REG("wcstombs_s", w_wcstombs_s);
    REG("wcrtomb_s", w_wcrtomb_s); REG("wctomb", w_wcrtomb); REG("_mbtowc_l", w_mbrtowc);
    REG("_ismbblead", w_u_ret0);
    REG("_getcwd", w_crt_getcwd); REG("_chdir", w_crt_chdir);
    REG("_fullpath", w_crt_fullpath); REG("_wfullpath", w_crt_wfullpath);
    REG("_dup", w_crt_dup); REG("_dup2", w_crt_dup2); REG("_pipe", w_crt_pipe);
    REG("_commit", w_crt_commit); REG("_flushall", w_crt_flushall);
    REG("_chsize_s", w_crt_chsize_s); REG("_telli64", w_crt_telli64);
    REG("_fstat64i32", w_crt_fstat64i32); REG("_fsopen", w_crt_fsopen);
    REG("fputws", w_crt_fputws); REG("fgetwc", w_u_ret0); REG("getchar", w_u_ret0);
    REG("_findfirst64", w_crt_findfirst64_a); REG("_findnext64", w_crt_findnext64_a);
    REG("_findfirst64i32", w_crt_findfirst_a); REG("_findnext64i32", w_crt_findnext_a);
    REG("_wfindfirst64", w_wfindfirst64); REG("_wfindnext64", w_wfindnext64);
    REG("_getdrive", w_u_ret1); REG("_umask", w_u_ret0); REG("_wchmod", w_u_ret0);
    REG("_kbhit", w_u_ret0); REG("_open_osfhandle", w_u_ret_neg1); REG("_sopen", w_u_ret_neg1); REG("_sopen_s", w_u_ret0);
    REG("_wfreopen", w_u_ret0); REG("_mktemp_s", w_u_ret0); REG("_splitpath_s", w_u_ret0);
    REG("_fpreset", w_u_ret0); REG("_controlfp_s", w_u_ret0); REG("_set_abort_behavior", w_u_ret0);
    REG("_wspawnv", w_u_ret0); REG("_wspawnve", w_u_ret0); REG("_wspawnvp", w_u_ret0); REG("_wspawnvpe", w_u_ret0);
    REG("__std_type_info_destroy_list", w_u_ret0);
    #undef REG
}
