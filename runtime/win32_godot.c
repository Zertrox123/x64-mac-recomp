#include "runtime64.h"
#include "win64_abi.h"
#include "win32_common.h"


#include <SDL2/SDL.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>

extern int    g_rt_argc;
extern char **g_rt_argv;
extern char **g_rt_envp;

static void w_gd_ret0(CPU64 *c, void *ud)     { (void)ud; c->rax = 0; }
static void w_gd_ret1(CPU64 *c, void *ud)     { (void)ud; c->rax = 1; }
static void w_gd_ret_err2(CPU64 *c, void *ud) { (void)ud; c->rax = 2; }
static void w_gd_ret_enoif(CPU64 *c, void *ud){ (void)ud; c->rax = 0x80004002ULL; /* E_NOINTERFACE */ }
static void w_gd_ret_efail(CPU64 *c, void *ud){ (void)ud; c->rax = 0x80004005ULL; /* E_FAIL */ }

/* ---- Patch MinGW-w64 PE64 IAT data imports (__initenv, _commode, _fmode, _timezone, _tzname) ---- */
static uint64_t g_mingw_initenv = 0;
static int32_t  g_mingw_commode = 0;
static int32_t  g_mingw_fmode   = 0;
static int32_t  g_mingw_tz      = 0;
static char     g_mingw_tz0[]   = "UTC";
static char     g_mingw_tz1[]   = "UTC";
static char    *g_mingw_tzname[2] = { g_mingw_tz0, g_mingw_tz1 };

static void patch_pe_iat_slot(uint64_t thunk_va, uint64_t real_ptr) {
    for (size_t i = 0; i < g_rt_module_count; i++) {
        uint64_t base = g_rt_modules[i].map_addr;
        uint64_t sz   = g_rt_modules[i].mem_size;
        if (sz < 0x100 || R16(base) != 0x5A4DU) continue;
        uint32_t pe = R32(base + 0x3C);
        if ((uint64_t)pe + 0x108 > sz || R32(base + pe) != 0x00004550U) continue;
        /* DataDirectory[12] = IAT */
        uint32_t iat_rva = R32(base + pe + 24 + 112 + 12 * 8);
        uint32_t iat_sz  = R32(base + pe + 24 + 112 + 12 * 8 + 4);
        if (!iat_rva || (uint64_t)iat_rva + iat_sz > sz) continue;
        for (uint32_t off = 0; off + 8 <= iat_sz; off += 8) {
            if (R64(base + iat_rva + off) == thunk_va) {
                W64(base + iat_rva + off, real_ptr);
            }
        }
    }
}

void win32_patch_mingw_data_imports(void) {
    g_mingw_initenv = (uint64_t)(uintptr_t)g_rt_envp;
    for (size_t i = 0; i < g_rt_import_count; i++) {
        const char *nm = g_rt_imports[i].name;
        if (!nm) continue;
        if (strcmp(nm, "__initenv") == 0)      patch_pe_iat_slot(g_rt_imports[i].addr, (uint64_t)(uintptr_t)&g_mingw_initenv);
        else if (strcmp(nm, "_commode") == 0)  patch_pe_iat_slot(g_rt_imports[i].addr, (uint64_t)(uintptr_t)&g_mingw_commode);
        else if (strcmp(nm, "_fmode") == 0)    patch_pe_iat_slot(g_rt_imports[i].addr, (uint64_t)(uintptr_t)&g_mingw_fmode);
        else if (strcmp(nm, "_timezone") == 0) patch_pe_iat_slot(g_rt_imports[i].addr, (uint64_t)(uintptr_t)&g_mingw_tz);
        else if (strcmp(nm, "_tzname") == 0)   patch_pe_iat_slot(g_rt_imports[i].addr, (uint64_t)(uintptr_t)g_mingw_tzname);
    }
}

/* ---- MinGW-w64 MSVCRT startup, math, ctype, stdio, string ---- */
static void w_getmainargs(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W32(c->rcx, (uint32_t)g_rt_argc);
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)g_rt_argv);
    if (c->r8)  W64(c->r8,  (uint64_t)(uintptr_t)g_rt_envp);
    c->rax = 0;
}

static void w_math_acos(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = acos(c->xmm[0].df[0]); }
static void w_math_asin(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = asin(c->xmm[0].df[0]); }
static void w_math_atan(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = atan(c->xmm[0].df[0]); }
static void w_math_ceil(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = ceil(c->xmm[0].df[0]); }
static void w_math_cosh(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = cosh(c->xmm[0].df[0]); }
static void w_math_sinh(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = sinh(c->xmm[0].df[0]); }
static void w_math_tan(CPU64 *c, void *ud)   { (void)ud; c->xmm[0].df[0] = tan(c->xmm[0].df[0]); }
static void w_math_tanh(CPU64 *c, void *ud)  { (void)ud; c->xmm[0].df[0] = tanh(c->xmm[0].df[0]); }
static void w_math_log10(CPU64 *c, void *ud) { (void)ud; c->xmm[0].df[0] = log10(c->xmm[0].df[0]); }
static void w_math_hypot(CPU64 *c, void *ud) { (void)ud; c->xmm[0].df[0] = hypot(c->xmm[0].df[0], c->xmm[1].df[0]); }
static void w_math_nextafter(CPU64 *c, void *ud) { (void)ud; c->xmm[0].df[0] = nextafter(c->xmm[0].df[0], c->xmm[1].df[0]); }

static void w_isalnum(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)isalnum((int)(unsigned char)c->rcx); }
static void w_isalpha(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)isalpha((int)(unsigned char)c->rcx); }
static void w_isdigit(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)isdigit((int)(unsigned char)c->rcx); }
static void w_isspace(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)isspace((int)(unsigned char)c->rcx); }
static void w_isxdigit(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)isxdigit((int)(unsigned char)c->rcx); }
static void w_tolower(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)tolower((int)(unsigned char)c->rcx); }
static void w_toupper(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)toupper((int)(unsigned char)c->rcx); }

static void w_atoi(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx ? (uint64_t)(int64_t)atoi((const char *)(uintptr_t)c->rcx) : 0; }
static void w_strtoi64(CPU64 *c, void *ud) {
    (void)ud;
    char *ep = NULL;
    long long v = c->rcx ? strtoll((const char *)(uintptr_t)c->rcx, &ep, (int)c->r8) : 0;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)ep);
    c->rax = (uint64_t)v;
}
static void w_strtoui64(CPU64 *c, void *ud) {
    (void)ud;
    char *ep = NULL;
    unsigned long long v = c->rcx ? strtoull((const char *)(uintptr_t)c->rcx, &ep, (int)c->r8) : 0;
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)ep);
    c->rax = (uint64_t)v;
}
static void w_wcstol(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *ws = (const uint16_t *)(uintptr_t)c->rcx;
    if (!ws) { c->rax = 0; return; }
    char buf[128];
    win32_w16_to_u8(ws, buf, sizeof(buf));
    char *ep = NULL;
    long v = strtol(buf, &ep, (int)c->r8);
    if (c->rdx) W64(c->rdx, (uint64_t)(uintptr_t)(ws + (ep - buf)));
    c->rax = (uint64_t)(int64_t)(int32_t)v;
}
static void w_wcscpy(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rdx;
    if (d && s) { size_t i = 0; do { d[i] = s[i]; } while (s[i++]); }
    c->rax = c->rcx;
}
static void w_wcscpy_s(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx;
    size_t cap = (size_t)c->rdx;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->r8;
    if (!d || !s || cap == 0) { c->rax = 22; return; }
    size_t i = 0;
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
    c->rax = 0;
}
static void w_strcpy_s(CPU64 *c, void *ud) {
    (void)ud;
    char *d = (char *)(uintptr_t)c->rcx;
    size_t cap = (size_t)c->rdx;
    const char *s = (const char *)(uintptr_t)c->r8;
    if (!d || !s || cap == 0) { c->rax = 22; return; }
    snprintf(d, cap, "%s", s);
    c->rax = 0;
}
static void w_strcat_s(CPU64 *c, void *ud) {
    (void)ud;
    char *d = (char *)(uintptr_t)c->rcx;
    size_t cap = (size_t)c->rdx;
    const char *s = (const char *)(uintptr_t)c->r8;
    if (!d || !s || cap == 0) { c->rax = 22; return; }
    size_t n = strlen(d);
    if (n < cap) snprintf(d + n, cap - n, "%s", s);
    c->rax = 0;
}
static void w_strncat(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) strncat((char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx, (size_t)c->r8);
    c->rax = c->rcx;
}
static void w_strcspn(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (c->rcx && c->rdx) ? strcspn((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx) : 0;
}
static void w_strpbrk(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (c->rcx && c->rdx) ? (uint64_t)(uintptr_t)strpbrk((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx) : 0;
}
static void w_memicmp(CPU64 *c, void *ud) {
    (void)ud;
    const uint8_t *a = (const uint8_t *)(uintptr_t)c->rcx;
    const uint8_t *b = (const uint8_t *)(uintptr_t)c->rdx;
    size_t n = (size_t)c->r8;
    int r = 0;
    for (size_t i = 0; i < n; i++) {
        int d = tolower(a[i]) - tolower(b[i]);
        if (d) { r = d; break; }
    }
    c->rax = (uint64_t)(int64_t)r;
}
static void w_itoa_s(CPU64 *c, void *ud) {
    (void)ud;
    int val = (int)c->rcx;
    char *dst = (char *)(uintptr_t)c->rdx;
    size_t cap = (size_t)c->r8;
    int radix = (int)c->r9;
    if (!dst || cap == 0) { c->rax = 22; return; }
    if (radix == 16) snprintf(dst, cap, "%x", (unsigned)val);
    else             snprintf(dst, cap, "%d", val);
    c->rax = 0;
}
static void w_mbstowcs(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rcx;
    const char *src = (const char *)(uintptr_t)c->rdx;
    size_t n = (size_t)c->r8;
    if (!src) { c->rax = 0; return; }
    if (!dst) { c->rax = strlen(src); return; }
    size_t i = 0;
    while (src[i] && i < n) { dst[i] = (uint8_t)src[i]; i++; }
    if (i < n) dst[i] = 0;
    c->rax = i;
}
static void w_wcstombs(CPU64 *c, void *ud) {
    (void)ud;
    char *dst = (char *)(uintptr_t)c->rcx;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->rdx;
    size_t n = (size_t)c->r8;
    if (!src) { c->rax = 0; return; }
    if (!dst) { size_t l = 0; while (src[l]) l++; c->rax = l; return; }
    c->rax = win32_w16_to_u8(src, dst, n);
}

/* Format helper taking Win64 va_list (array of 8-byte slots on guest stack) */
int win32_vfmt_ex(char *dst, size_t cap, const char *fmt, uint64_t va_ptr, int is_wide_fmt) {
    if (!fmt) { if (dst && cap) dst[0] = '\0'; return 0; }
    size_t pos = 0;
    size_t slot = 0;
    while (*fmt) {
        if (*fmt != '%') {
            if (dst && pos + 1 < cap) dst[pos] = *fmt;
            pos++; fmt++; continue;
        }
        const char *start = fmt++;
        if (*fmt == '%') {
            if (dst && pos + 1 < cap) dst[pos] = '%';
            pos++; fmt++; continue;
        }
        int star_w = 0, star_p = 0;
        while (*fmt == '-' || *fmt == '+' || *fmt == ' ' || *fmt == '#' || *fmt == '0') fmt++;
        if (*fmt == '*') { star_w = 1; fmt++; }
        else while (*fmt >= '0' && *fmt <= '9') fmt++;
        if (*fmt == '.') {
            fmt++;
            if (*fmt == '*') { star_p = 1; fmt++; }
            else while (*fmt >= '0' && *fmt <= '9') fmt++;
        }
        const char *len_start = fmt;
        int is_l = 0, is_ll = 0, is_h = 0;
        if (*fmt == 'l') { is_l = 1; fmt++; if (*fmt == 'l') { is_ll = 1; fmt++; } }
        else if (*fmt == 'I') {
            fmt++;
            if (fmt[0] == '6' && fmt[1] == '4') { is_ll = 1; fmt += 2; }
            else if (fmt[0] == '3' && fmt[1] == '2') { fmt += 2; }
        }
        else if (*fmt == 'z' || *fmt == 't' || *fmt == 'j') { is_ll = 1; fmt++; }
        else if (*fmt == 'h') { is_h = 1; fmt++; if (*fmt == 'h') fmt++; }
        char conv = *fmt ? *fmt++ : 0;
        if (!conv) break;
        int w_arg = (star_w && va_ptr) ? (int)R64(va_ptr + (slot++) * 8ULL) : 0;
        int p_arg = (star_p && va_ptr) ? (int)R64(va_ptr + (slot++) * 8ULL) : 0;
        uint64_t v = va_ptr ? R64(va_ptr + (slot++) * 8ULL) : 0;
        /* Preserve flags/width/precision from [start..len_start) for snprintf */
        char pfx[48], spec[64], tmp[2048];
        size_t plen = (size_t)(len_start - start);
        if (plen >= sizeof(pfx)) plen = sizeof(pfx) - 1;
        memcpy(pfx, start, plen); pfx[plen] = '\0';
        size_t slen = (size_t)(fmt - start);
        if (slen >= sizeof(spec)) slen = sizeof(spec) - 1;
        memcpy(spec, start, slen); spec[slen] = '\0';
        #define VFMT_CALL(fspec, arg) \
            (star_w && star_p ? snprintf(tmp, sizeof(tmp), (fspec), w_arg, p_arg, (arg)) : \
             star_w           ? snprintf(tmp, sizeof(tmp), (fspec), w_arg, (arg)) : \
             star_p           ? snprintf(tmp, sizeof(tmp), (fspec), p_arg, (arg)) : \
                                snprintf(tmp, sizeof(tmp), (fspec), (arg)))
        int n = 0;
        if (conv == 's' || conv == 'S') {
            char sspec[64]; snprintf(sspec, sizeof(sspec), "%ss", pfx);
            int want_wide = is_wide_fmt ? ((conv == 's' && !is_h) || is_l) : (conv == 'S' || is_l);
            if (want_wide) {
                char u8[2048];
                if (v) win32_w16_to_u8((const uint16_t *)(uintptr_t)v, u8, sizeof(u8));
                n = VFMT_CALL(sspec, v ? u8 : "(null)");
            } else {
                const char *s = v ? (const char *)(uintptr_t)v : "(null)";
                n = VFMT_CALL(sspec, s);
            }
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            double dv; memcpy(&dv, &v, 8);
            n = VFMT_CALL(spec, dv);
        } else if (conv == 'p') {
            n = VFMT_CALL(spec, (void *)(uintptr_t)v);
        } else if (conv == 'c') {
            char cspec[64]; snprintf(cspec, sizeof(cspec), "%sc", pfx);
            n = VFMT_CALL(cspec, (int)v);
        } else if (conv == 'x' || conv == 'X' || conv == 'u' || conv == 'o') {
            char uspec[64]; snprintf(uspec, sizeof(uspec), "%sll%c", pfx, conv);
            unsigned long long uv = (unsigned long long)(is_ll ? v : (uint32_t)v);
            n = VFMT_CALL(uspec, uv);
        } else if (conv == 'n') {
            if (v) { if (is_ll) W64(v, pos); else W32(v, (uint32_t)pos); }
            continue;
        } else {
            char dspec[64]; snprintf(dspec, sizeof(dspec), "%slld", pfx);
            long long sv = (long long)(is_ll ? (int64_t)v : (int64_t)(int32_t)v);
            n = VFMT_CALL(dspec, sv);
        }
        #undef VFMT_CALL
        if (n > 0) {
            int avail = n < (int)sizeof(tmp) ? n : (int)sizeof(tmp) - 1;
            for (int i = 0; i < avail; i++) {
                if (dst && pos + 1 < cap) dst[pos] = tmp[i];
                pos++;
            }
            if (n > avail) pos += (size_t)(n - avail);
        }
    }
    if (dst && cap) dst[pos < cap ? pos : cap - 1] = '\0';
    return (int)pos;
}

int win32_vfmt(char *dst, size_t cap, const char *fmt, uint64_t va_ptr) {
    return win32_vfmt_ex(dst, cap, fmt, va_ptr, 0);
}

int win32_wvfmt(char *dst, size_t cap, const char *fmt, uint64_t va_ptr) {
    return win32_vfmt_ex(dst, cap, fmt, va_ptr, 1);
}

static void w_vscprintf(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(int64_t)win32_vfmt(NULL, 0, (const char *)(uintptr_t)c->rcx, c->rdx);
}
static void w_vsnprintf_crt(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(int64_t)win32_vfmt((char *)(uintptr_t)c->rcx, (size_t)c->rdx,
                                           (const char *)(uintptr_t)c->r8, c->r9);
}
static void w_vsnprintf_s(CPU64 *c, void *ud) {
    (void)ud;
    size_t sz = (size_t)c->rdx;
    size_t cnt = (size_t)c->r8;
    if (cnt != (size_t)-1 && cnt + 1 < sz) sz = cnt + 1;
    c->rax = (uint64_t)(int64_t)win32_vfmt((char *)(uintptr_t)c->rcx, sz,
                                           (const char *)(uintptr_t)c->r9, win64_arg_i(c, 4));
}
static void w_fwprintf(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rcx);
    char fmt[512];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, fmt, sizeof(fmt));
    if (f) fputs(fmt, f);
    c->rax = strlen(fmt);
}
static void w_fseek(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rcx);
    c->rax = f ? (uint64_t)(int64_t)fseek(f, (long)(int32_t)c->rdx, (int)c->r8) : (uint64_t)-1LL;
}
static void w_feof(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rcx);
    c->rax = f ? (uint64_t)feof(f) : 1;
}
static void w_fgets(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->r8);
    char *r = (f && c->rcx) ? fgets((char *)(uintptr_t)c->rcx, (int)c->rdx, f) : NULL;
    c->rax = (uint64_t)(uintptr_t)r;
}
static void w_rewind(CPU64 *c, void *ud) { (void)ud; FILE *f = win32_file_ptr(c->rcx); if (f) rewind(f); }
static void w_setbuf(CPU64 *c, void *ud) { (void)ud; (void)c; }
static void w_perror(CPU64 *c, void *ud) { (void)ud; perror((const char *)(uintptr_t)c->rcx); }
static void w_putchar(CPU64 *c, void *ud){ (void)ud; c->rax = (uint64_t)putchar((int)c->rcx); }
static void w_fputwc(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win32_file_ptr(c->rdx);
    if (f) fputc((int)(c->rcx & 0xFF), f);
    c->rax = c->rcx & 0xFFFF;
}
static FILE *open_wide_file(uint64_t wpath, uint64_t wmode) {
    if (!wpath || !wmode) return NULL;
    char path[1024], px[1024], mode[32], cmode[16];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)wpath, path, sizeof(path));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)wmode, mode, sizeof(mode));
    win32_path_to_posix(path, px, sizeof(px));
    size_t j = 0;
    for (size_t i = 0; mode[i] && j + 1 < sizeof(cmode); i++) {
        char ch = mode[i];
        if (ch == 'r' || ch == 'w' || ch == 'a' || ch == '+' || ch == 'b') cmode[j++] = ch;
    }
    if (!j) cmode[j++] = 'r';
    cmode[j] = '\0';
    return fopen(px, cmode);
}
static void w_wfopen_s(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = open_wide_file(c->rdx, c->r8);
    if (c->rcx) W64(c->rcx, (uint64_t)(uintptr_t)f);
    c->rax = f ? 0 : (uint64_t)(errno ? errno : ENOENT);
}
static void w_wfsopen(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)open_wide_file(c->rcx, c->rdx);
}
static void w_freopen_s(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024];
    win32_path_to_posix((const char *)(uintptr_t)c->rdx, px, sizeof(px));
    FILE *orig = win32_file_ptr(c->r9);
    FILE *r = orig ? freopen(px, (const char *)(uintptr_t)c->r8, orig) : NULL;
    if (c->rcx) W64(c->rcx, (uint64_t)(uintptr_t)r);
    c->rax = r ? 0 : (uint64_t)(errno ? errno : EIO);
}
static void w_wchdir(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win32_path_to_posix(u8, px, sizeof(px));
    c->rax = (uint64_t)(int64_t)chdir(px);
}
static void w_wgetcwd(CPU64 *c, void *ud) {
    (void)ud;
    char cwd[1024], win[1024];
    if (!getcwd(cwd, sizeof(cwd))) { c->rax = 0; return; }
    snprintf(win, sizeof(win), "C:%s", cwd);
    for (char *p = win; *p; p++) if (*p == '/') *p = '\\';
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rcx;
    size_t cap = (size_t)(int)c->rdx;
    if (!dst) { cap = strlen(win) + 1; dst = (uint16_t *)malloc(cap * 2); }
    win32_u8_to_w16(win, dst, cap);
    c->rax = (uint64_t)(uintptr_t)dst;
}
static void w_fstat_crt(CPU64 *c, void *ud) {
    (void)ud;
    struct stat st;
    if (fstat((int)c->rcx, &st) != 0) { c->rax = (uint64_t)-1LL; return; }
    if (c->rdx) {
        memset((void *)(uintptr_t)c->rdx, 0, 48);
        W16(c->rdx + 6, (uint16_t)st.st_mode);
        W32(c->rdx + 20, (uint32_t)st.st_size);
        W64(c->rdx + 24, (uint64_t)st.st_atime);
        W64(c->rdx + 32, (uint64_t)st.st_mtime);
        W64(c->rdx + 40, (uint64_t)st.st_ctime);
    }
    c->rax = 0;
}
static void w_chsize(CPU64 *c, void *ud)       { (void)ud; c->rax = (uint64_t)(int64_t)ftruncate((int)c->rcx, (off_t)c->rdx); }
static void w_get_osfhandle(CPU64 *c, void *ud){ (void)ud; c->rax = 0x20000ULL + (uint64_t)(int)c->rcx; }
static void w_getpid(CPU64 *c, void *ud)       { (void)ud; c->rax = (uint64_t)getpid(); }
static void w_getmaxstdio(CPU64 *c, void *ud)  { (void)ud; c->rax = 2048; }
static void w_setmaxstdio(CPU64 *c, void *ud)  { (void)ud; c->rax = c->rcx; }
static void w_rand(CPU64 *c, void *ud)         { (void)ud; c->rax = (uint64_t)(rand() & 0x7FFF); }
static void w_srand(CPU64 *c, void *ud)        { (void)ud; srand((unsigned)c->rcx); }
static void w_clock(CPU64 *c, void *ud)        { (void)ud; c->rax = (uint64_t)(clock() * 1000 / CLOCKS_PER_SEC); }
static void w_time64(CPU64 *c, void *ud) {
    (void)ud;
    int64_t t = (int64_t)time(NULL);
    if (c->rcx) W64(c->rcx, (uint64_t)t);
    c->rax = (uint64_t)t;
}
static void w_tzset(CPU64 *c, void *ud)        { (void)ud; tzset(); }
static void w_bsearch(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t key = c->rcx, base = c->rdx, num = c->r8, sz = c->r9, cmp = win64_arg_i(c, 4);
    size_t lo = 0, hi = (size_t)num;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t elem = base + (uint64_t)mid * sz;
        int32_t d = (int32_t)rt_invoke_win64(c, cmp, key, elem, 0, 0, 0, 0);
        if (d < 0) hi = mid;
        else if (d > 0) lo = mid + 1;
        else { c->rax = elem; return; }
    }
    c->rax = 0;
}

/* ---- Kernel32 / Synch (WaitOnAddress, SRWLockShared, Paths, Time, Locale) ---- */
/* Waiters queue per address, so a wake reaches only the threads parked on that address. Job systems wake
 * workers thousands of times per second: one shared condition would stampede every parked thread each time. */
typedef struct WoaWaiter { struct WoaWaiter *next; uint64_t addr; pthread_cond_t cv; int woken; } WoaWaiter;
#define WOA_BUCKETS 256
static struct { pthread_mutex_t mu; WoaWaiter *head, *tail; } g_woa[WOA_BUCKETS];
static pthread_once_t g_woa_once = PTHREAD_ONCE_INIT;
static void woa_init(void) {
    for (int i = 0; i < WOA_BUCKETS; i++) pthread_mutex_init(&g_woa[i].mu, NULL);
}
static unsigned woa_bucket(uint64_t addr) {
    pthread_once(&g_woa_once, woa_init);
    return (unsigned)(((addr >> 2) * 0x9E3779B97F4A7C15ULL) >> 56);
}

static int mem_eq_sz(uint64_t a, uint64_t b, size_t sz) {
    if (sz == 1) return R8(a) == R8(b);
    if (sz == 2) return R16(a) == R16(b);
    if (sz == 4) return R32(a) == R32(b);
    if (sz == 8) return R64(a) == R64(b);
    return memcmp((const void *)(uintptr_t)a, (const void *)(uintptr_t)b, sz) == 0;
}
static void w_WaitOnAddress(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t addr = c->rcx, cmp = c->rdx;
    size_t sz = (size_t)c->r8;
    uint32_t ms = (uint32_t)c->r9;
    unsigned b = woa_bucket(addr);
    WoaWaiter me = { NULL, addr, PTHREAD_COND_INITIALIZER, 0 };
    c->rax = 1;
    pthread_mutex_lock(&g_woa[b].mu);
    if (!mem_eq_sz(addr, cmp, sz)) { pthread_mutex_unlock(&g_woa[b].mu); return; }
    if (g_woa[b].tail) g_woa[b].tail->next = &me; else g_woa[b].head = &me;
    g_woa[b].tail = &me;
    struct timespec ts;
    if (ms != 0xFFFFFFFFU) {
        struct timeval tv; gettimeofday(&tv, NULL);
        uint64_t ns = (uint64_t)tv.tv_usec * 1000ULL + (uint64_t)ms * 1000000ULL;
        ts.tv_sec = tv.tv_sec + (time_t)(ns / 1000000000ULL);
        ts.tv_nsec = (long)(ns % 1000000000ULL);
    }
    int rc = 0;
    while (!me.woken && rc != ETIMEDOUT)
        rc = ms == 0xFFFFFFFFU ? pthread_cond_wait(&me.cv, &g_woa[b].mu) : pthread_cond_timedwait(&me.cv, &g_woa[b].mu, &ts);
    if (!me.woken) { /* timed out: still queued */
        WoaWaiter *prev = NULL, *w = g_woa[b].head;
        while (w && w != &me) { prev = w; w = w->next; }
        if (prev) prev->next = me.next; else g_woa[b].head = me.next;
        if (g_woa[b].tail == &me) g_woa[b].tail = prev;
        win32_set_last_error(1460); /* ERROR_TIMEOUT */
        c->rax = 0;
    }
    pthread_mutex_unlock(&g_woa[b].mu);
    pthread_cond_destroy(&me.cv);
}
static void woa_wake(uint64_t addr, int all) {
    unsigned b = woa_bucket(addr);
    pthread_mutex_lock(&g_woa[b].mu);
    WoaWaiter *prev = NULL, *w = g_woa[b].head;
    while (w) {
        WoaWaiter *next = w->next;
        if (w->addr != addr) { prev = w; w = next; continue; }
        if (prev) prev->next = next; else g_woa[b].head = next;
        if (g_woa[b].tail == w) g_woa[b].tail = prev;
        w->woken = 1;
        pthread_cond_signal(&w->cv); /* under the lock: the waiter lives on the sleeping thread's stack */
        if (!all) break;
        w = next;
    }
    pthread_mutex_unlock(&g_woa[b].mu);
}
static void w_WakeByAddressSingle(CPU64 *c, void *ud) { (void)ud; woa_wake(c->rcx, 0); }
static void w_WakeByAddressAll(CPU64 *c, void *ud)    { (void)ud; woa_wake(c->rcx, 1); }

static void w_lstrlenW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    size_t n = 0;
    if (s) while (s[n]) n++;
    c->rax = n;
}
static void w_CompareFileTime(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t a = c->rcx ? ((uint64_t)R32(c->rcx + 4) << 32) | R32(c->rcx) : 0;
    uint64_t b = c->rdx ? ((uint64_t)R32(c->rdx + 4) << 32) | R32(c->rdx) : 0;
    c->rax = (a < b) ? (uint64_t)-1LL : ((a > b) ? 1ULL : 0ULL);
}
static void w_CompareStringOrdinal(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx;
    int al = (int)c->rdx;
    const uint16_t *b = (const uint16_t *)(uintptr_t)c->r8;
    int bl = (int)c->r9;
    int ign = (int)win64_arg_i(c, 4);
    if (!a || !b) { c->rax = 2; return; }
    int i = 0;
    for (;;) {
        int ea = (al >= 0) ? (i >= al) : (a[i] == 0);
        int eb = (bl >= 0) ? (i >= bl) : (b[i] == 0);
        if (ea && eb) { c->rax = 2; return; }
        if (ea) { c->rax = 1; return; }
        if (eb) { c->rax = 3; return; }
        uint16_t ca = ign ? (uint16_t)towlower(a[i]) : a[i];
        uint16_t cb = ign ? (uint16_t)towlower(b[i]) : b[i];
        if (ca != cb) { c->rax = (ca < cb) ? 1 : 3; return; }
        i++;
    }
}
static void w_GetLogicalDrives(CPU64 *c, void *ud) { (void)ud; c->rax = 0x4; /* C: */ }
static void w_GetLongPathNameW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->rcx;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rdx;
    uint32_t cap = (uint32_t)c->r8;
    if (!src) { c->rax = 0; return; }
    size_t n = 0; while (src[n]) n++;
    if (dst && cap > n) { memcpy(dst, src, (n + 1) * 2); c->rax = n; }
    else c->rax = n + 1;
}
static void w_GetFinalPathNameByHandleW(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t h = c->rcx;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rdx;
    uint32_t cap = (uint32_t)c->r8;
    int fd = (h >= 0x20000ULL) ? (int)(h - 0x20000ULL) : -1;
    char px[1024] = {0}, win[1024] = {0};
    if (fd >= 0 && fcntl(fd, F_GETPATH, px) == 0) {
        snprintf(win, sizeof(win), "\\\\?\\C:%s", px);
        for (char *p = win + 4; *p; p++) if (*p == '/') *p = '\\';
        size_t n = strlen(win);
        if (dst && cap > n) { win32_u8_to_w16(win, dst, cap); c->rax = n; }
        else c->rax = n + 1;
    } else {
        c->rax = 0;
    }
}
static void w_QueryFullProcessImageNameW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->r8;
    uint64_t p_sz = c->r9;
    const char *root = getenv("ELF64_WIN_ROOT");
    char cwd[512];
    if (!root || !*root) { if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/tmp"); root = cwd; }
    const char *mname = g_rt_module_count > 0 ? g_rt_modules[0].name : "guest.exe";
    char win[1024];
    snprintf(win, sizeof(win), "C:%s\\%s", root, mname);
    for (char *p = win; *p; p++) if (*p == '/') *p = '\\';
    size_t n = strlen(win);
    uint32_t cap = p_sz ? R32(p_sz) : 0;
    if (dst && cap > n) {
        win32_u8_to_w16(win, dst, cap);
        if (p_sz) W32(p_sz, (uint32_t)n);
        c->rax = 1;
    } else {
        c->rax = 0;
    }
}
static void w_GetDiskFreeSpaceExW(CPU64 *c, void *ud) {
    (void)ud;
    struct statvfs sv;
    uint64_t avail = 64ULL << 30, total = 256ULL << 30, freeb = 64ULL << 30;
    if (statvfs(".", &sv) == 0) {
        avail = (uint64_t)sv.f_bavail * sv.f_frsize;
        total = (uint64_t)sv.f_blocks * sv.f_frsize;
        freeb = (uint64_t)sv.f_bfree  * sv.f_frsize;
    }
    if (c->rdx) W64(c->rdx, avail);
    if (c->r8)  W64(c->r8, total);
    if (c->r9)  W64(c->r9, freeb);
    c->rax = 1;
}
static void w_GetDynamicTimeZoneInformation(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 432);
    c->rax = 0;
}
static void w_GetUserDefaultUILanguage(CPU64 *c, void *ud) { (void)ud; c->rax = 0x0409; }
static void w_LCIDToLocaleName(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx && c->r8 >= 6) win32_u8_to_w16("en-US", (uint16_t *)(uintptr_t)c->rdx, (size_t)c->r8);
    c->rax = 6;
}
static void w_LocaleNameToLCID(CPU64 *c, void *ud) { (void)ud; c->rax = 0x0409; }
static void w_HeapCreate(CPU64 *c, void *ud)       { (void)ud; c->rax = 0x10001ULL; }
static void w_K32GetPerformanceInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx >= 104) {
        memset((void *)(uintptr_t)c->rcx, 0, (size_t)c->rdx);
        W32(c->rcx, (uint32_t)c->rdx);
        W64(c->rcx + 32, 4ULL * 1024 * 1024); /* PhysicalTotal pages */
        W64(c->rcx + 40, 2ULL * 1024 * 1024); /* PhysicalAvailable pages */
        W64(c->rcx + 80, 4096);               /* PageSize */
    }
    c->rax = 1;
}
static void w_CommandLineToArgvW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *cmd = (const uint16_t *)(uintptr_t)c->rcx;
    uint64_t p_num = c->rdx;
    char u8[4096] = {0};
    if (cmd) win32_w16_to_u8(cmd, u8, sizeof(u8));
    char *toks[64];
    int ntok = 0;
    const char *p = u8;
    while (*p && ntok < 64) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        char buf[1024];
        size_t j = 0;
        int in_q = 0;
        while (*p && (in_q || (*p != ' ' && *p != '\t'))) {
            if (*p == '"') { in_q = !in_q; p++; continue; }
            if (j + 1 < sizeof(buf)) buf[j++] = *p;
            p++;
        }
        buf[j] = '\0';
        toks[ntok++] = strdup(buf);
    }
    if (ntok == 0) toks[ntok++] = strdup("guest.exe");
    size_t str_bytes = 0;
    for (int i = 0; i < ntok; i++) str_bytes += (strlen(toks[i]) + 1) * 2;
    size_t hdr = (size_t)(ntok + 1) * 8;
    uint8_t *blk = (uint8_t *)calloc(1, hdr + str_bytes);
    uint64_t *ptrs = (uint64_t *)blk;
    uint16_t *wcur = (uint16_t *)(blk + hdr);
    for (int i = 0; i < ntok; i++) {
        ptrs[i] = (uint64_t)(uintptr_t)wcur;
        size_t l = strlen(toks[i]);
        win32_u8_to_w16(toks[i], wcur, l + 1);
        wcur += l + 1;
        free(toks[i]);
    }
    if (p_num) W32(p_num, (uint32_t)ntok);
    c->rax = (uint64_t)(uintptr_t)blk;
}

/* ---- User32 Props, Monitor/DPI, Shell32 KnownFolder ---- */
typedef struct { uint64_t hwnd; char key[64]; uint64_t val; int used; } WinProp;
static WinProp g_win_props[64];
static void prop_key_str(uint64_t kva, char *out, size_t cap) {
    if (kva < 0x10000ULL) snprintf(out, cap, "#%llu", (unsigned long long)kva);
    else win32_w16_to_u8((const uint16_t *)(uintptr_t)kva, out, cap);
}
static void w_SetPropW(CPU64 *c, void *ud) {
    (void)ud;
    char k[64]; prop_key_str(c->rdx, k, sizeof(k));
    int empty = -1;
    for (int i = 0; i < 64; i++) {
        if (g_win_props[i].used && g_win_props[i].hwnd == c->rcx && strcmp(g_win_props[i].key, k) == 0) {
            g_win_props[i].val = c->r8; c->rax = 1; return;
        }
        if (!g_win_props[i].used && empty < 0) empty = i;
    }
    if (empty >= 0) {
        g_win_props[empty].used = 1; g_win_props[empty].hwnd = c->rcx;
        snprintf(g_win_props[empty].key, sizeof(g_win_props[empty].key), "%s", k);
        g_win_props[empty].val = c->r8;
    }
    c->rax = 1;
}
static void w_GetPropW(CPU64 *c, void *ud) {
    (void)ud;
    char k[64]; prop_key_str(c->rdx, k, sizeof(k));
    for (int i = 0; i < 64; i++) {
        if (g_win_props[i].used && g_win_props[i].hwnd == c->rcx && strcmp(g_win_props[i].key, k) == 0) {
            c->rax = g_win_props[i].val; return;
        }
    }
    c->rax = 0;
}
static void w_RemovePropW(CPU64 *c, void *ud) {
    (void)ud;
    char k[64]; prop_key_str(c->rdx, k, sizeof(k));
    for (int i = 0; i < 64; i++) {
        if (g_win_props[i].used && g_win_props[i].hwnd == c->rcx && strcmp(g_win_props[i].key, k) == 0) {
            uint64_t v = g_win_props[i].val;
            g_win_props[i].used = 0;
            c->rax = v; return;
        }
    }
    c->rax = 0;
}
static void w_MonitorFromWindow(CPU64 *c, void *ud) { (void)ud; c->rax = 0x60001ULL; }
static void w_GetMonitorInfoA(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    uint32_t cb = R32(c->rdx);
    W32(c->rdx + 4, 0); W32(c->rdx + 8, 0); W32(c->rdx + 12, (uint32_t)dw); W32(c->rdx + 16, (uint32_t)dh);
    W32(c->rdx + 20, 0); W32(c->rdx + 24, 0); W32(c->rdx + 28, (uint32_t)dw); W32(c->rdx + 32, (uint32_t)dh);
    W32(c->rdx + 36, 1);
    if (cb >= 72) snprintf((char *)(uintptr_t)(c->rdx + 40), 32, "\\\\.\\DISPLAY1");
    c->rax = 1;
}
static void w_GetDpiForMonitor(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8) W32(c->r8, 96);
    if (c->r9) W32(c->r9, 96);
    c->rax = 0; /* S_OK */
}
static void w_GetDoubleClickTime(CPU64 *c, void *ud) { (void)ud; c->rax = 500; }
static void w_GetTextExtentPoint32W(CPU64 *c, void *ud) {
    (void)ud;
    int len = (int)c->r8;
    if (c->r9) { W32(c->r9, (uint32_t)(len * 8)); W32(c->r9 + 4, 16); }
    c->rax = 1;
}
static void w_SHGetKnownFolderPath(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_va = c->r9;
    if (!out_va) { c->rax = 0x80070057ULL; return; }
    const char *home = getenv("HOME");
    char dir[1024], win[1024];
    rt_app_support_dir(home ? home : "/tmp", dir, sizeof(dir));
    for (char *p = dir + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(dir, 0755); *p = '/'; }
    }
    mkdir(dir, 0755);
    snprintf(win, sizeof(win), "C:%s", dir);
    for (char *p = win; *p; p++) if (*p == '/') *p = '\\';
    size_t n = strlen(win);
    uint16_t *wbuf = (uint16_t *)calloc(n + 1, 2);
    win32_u8_to_w16(win, wbuf, n + 1);
    W64(out_va, (uint64_t)(uintptr_t)wbuf);
    c->rax = 0; /* S_OK */
}
static void w_timeGetDevCaps(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) { W32(c->rcx, 1); W32(c->rcx + 4, 1000000); }
    c->rax = 0;
}

extern void win32_clip_cursor(const int *rect, int locked);
static void w_ClipCursor(CPU64 *c, void *ud) {
    (void)ud;
    int locked = 0, rect[4] = {0};
    if (c->rcx) {
        for (int i = 0; i < 4; i++) rect[i] = (int)R32(c->rcx + (uint64_t)i * 4);
        locked = (rect[2] - rect[0] <= 4 && rect[3] - rect[1] <= 4);
    }
    win32_clip_cursor(c->rcx ? rect : NULL, locked);
    if (getenv("ELF64_IO_LOG")) {
        if (c->rcx)
            fprintf(stderr, "[io] ClipCursor(%d,%d,%d,%d) lock=%d\n",
                    (int)R32(c->rcx), (int)R32(c->rcx+4), (int)R32(c->rcx+8), (int)R32(c->rcx+12), locked);
        else
            fprintf(stderr, "[io] ClipCursor(NULL)\n");
    }
    c->rax = 1;
}
extern uint32_t win32_get_raw_input_buffer(uint64_t pdata, uint64_t pcb_va, uint32_t hdr_sz);
static void w_GetRawInputBuffer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t r = win32_get_raw_input_buffer(c->rcx, c->rdx, (uint32_t)c->r8);
    if (getenv("ELF64_IO_LOG") && c->rcx && r > 0 && r != (uint32_t)-1 && R32(c->rcx) == 0) {
        int32_t lx = (int32_t)R32(c->rcx + 36), ly = (int32_t)R32(c->rcx + 40);
        fprintf(stderr, "[io] GetRawInputBuffer -> %u first=(%d,%d) btn=0x%x\n", r, lx, ly, R16(c->rcx + 28));
    }
    c->rax = r;
}

/* ---- XInput (xinput1_4 / xinput1_3 / xinput9_1_0) -> SDL2 GameController ---- */
static SDL_GameController *g_xinput_pads[4] = {0};
static int g_xinput_inited = 0;
static uint32_t g_xinput_pkt[4] = {0};

static SDL_GameController *xinput_get_pad(uint32_t idx) {
    if (idx >= 4) return NULL;
    if (getenv("ELF64_HEADLESS")) return NULL;
    if (!g_xinput_inited) {
        g_xinput_inited = 1;
        if (!SDL_WasInit(SDL_INIT_GAMECONTROLLER)) SDL_InitSubSystem(SDL_INIT_GAMECONTROLLER);
    }
    SDL_GameControllerUpdate();
    if (g_xinput_pads[idx] && !SDL_GameControllerGetAttached(g_xinput_pads[idx])) {
        SDL_GameControllerClose(g_xinput_pads[idx]);
        g_xinput_pads[idx] = NULL;
    }
    if (!g_xinput_pads[idx]) {
        int n = SDL_NumJoysticks(), seen = 0;
        for (int i = 0; i < n; i++) {
            if (!SDL_IsGameController(i)) continue;
            if (seen == (int)idx) {
                g_xinput_pads[idx] = SDL_GameControllerOpen(i);
                break;
            }
            seen++;
        }
    }
    return g_xinput_pads[idx];
}

static void w_XInputGetState(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rcx;
    uint64_t out_va = c->rdx;
    SDL_GameController *gc = xinput_get_pad(idx);
    if (!gc || !out_va) { c->rax = 1167; /* ERROR_DEVICE_NOT_CONNECTED */ return; }
    uint16_t btns = 0;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_UP))       btns |= 0x0001;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_DOWN))     btns |= 0x0002;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_LEFT))     btns |= 0x0004;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_RIGHT))    btns |= 0x0008;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_START))         btns |= 0x0010;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_BACK))          btns |= 0x0020;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_LEFTSTICK))     btns |= 0x0040;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_RIGHTSTICK))    btns |= 0x0080;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_LEFTSHOULDER))  btns |= 0x0100;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_RIGHTSHOULDER)) btns |= 0x0200;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_GUIDE))         btns |= 0x0400;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_A))             btns |= 0x1000;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_B))             btns |= 0x2000;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_X))             btns |= 0x4000;
    if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_Y))             btns |= 0x8000;
    int16_t lt = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_TRIGGERLEFT);
    int16_t rt = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_TRIGGERRIGHT);
    int16_t lx = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_LEFTX);
    int16_t ly = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_LEFTY);
    int16_t rx = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_RIGHTX);
    int16_t ry = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_RIGHTY);
    /* XINPUT_STATE (16 bytes): dwPacketNumber(4), wButtons(2), bLT(1), bRT(1), sLX(2), sLY(2), sRX(2), sRY(2) */
    W32(out_va + 0, ++g_xinput_pkt[idx]);
    W16(out_va + 4, btns);
    W8(out_va + 6, (uint8_t)(lt > 0 ? (lt * 255 / 32767) : 0));
    W8(out_va + 7, (uint8_t)(rt > 0 ? (rt * 255 / 32767) : 0));
    W16(out_va + 8,  (uint16_t)lx);
    W16(out_va + 10, (uint16_t)(ly == -32768 ? 32767 : -ly));
    W16(out_va + 12, (uint16_t)rx);
    W16(out_va + 14, (uint16_t)(ry == -32768 ? 32767 : -ry));
    c->rax = 0; /* ERROR_SUCCESS */
}

static void w_XInputSetState(CPU64 *c, void *ud) {
    (void)ud;
    SDL_GameController *gc = xinput_get_pad((uint32_t)c->rcx);
    if (!gc || !c->rdx) { c->rax = 1167; return; }
    uint16_t lo = R16(c->rdx), hi = R16(c->rdx + 2);
    Uint32 dur = (lo == 0 && hi == 0) ? 0U : 60000U;
    SDL_GameControllerRumble(gc, lo, hi, dur);
    c->rax = 0;
}

static void w_XInputGetCapabilities(CPU64 *c, void *ud) {
    (void)ud;
    SDL_GameController *gc = xinput_get_pad((uint32_t)c->rcx);
    if (!gc || !c->r8) { c->rax = 1167; return; }
    memset((void *)(uintptr_t)c->r8, 0, 20);
    W8(c->r8 + 0, 1); /* XINPUT_DEVTYPE_GAMEPAD */
    W8(c->r8 + 1, 1); /* XINPUT_DEVSUBTYPE_GAMEPAD */
    W16(c->r8 + 2, 0x0004); /* XINPUT_CAPS_FFB_SUPPORTED */
    W16(c->r8 + 4, 0xFFFF);
    W16(c->r8 + 16, 0xFFFF); /* Vibration.wLeftMotorSpeed */
    W16(c->r8 + 18, 0xFFFF); /* Vibration.wRightMotorSpeed */
    c->rax = 0;
}

static void w_XInputGetBatteryInformation(CPU64 *c, void *ud) {
    (void)ud;
    SDL_GameController *gc = xinput_get_pad((uint32_t)c->rcx);
    if (!gc || !c->r8) { c->rax = 1167; return; }
    W8(c->r8 + 0, 1); /* BATTERY_TYPE_WIRED */
    W8(c->r8 + 1, 3); /* BATTERY_LEVEL_FULL */
    c->rax = 0;
}

/* ---- DirectInput 8 (dinput8.dll) COM -> SDL2 Keyboard / Mouse / Gamepad ---- */
typedef struct {
    const uint64_t *lpVtbl;
    int             is_wide;
    int32_t         refcount;
} DI8Obj;

typedef struct {
    const uint64_t *lpVtbl;
    int             kind; /* 0=gamepad, 1=keyboard, 2=mouse */
    int             pad_idx;
    int             acquired;
    int32_t         refcount;
} DI8DevObj;

static uint64_t g_vt_di8[12];
static uint64_t g_vt_di8_dev[34];
static int      g_di8_vt_ready = 0;

static void di8_qi(CPU64 *c, void *ud)  { (void)ud; if (c->r8) W64(c->r8, c->rcx); c->rax = 0; }
static void di8_add(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void di8_rel(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void di8_ok(CPU64 *c, void *ud)  { (void)ud; c->rax = 0; }

static void di8_CreateDevice(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t rguid = c->rdx, pp_dev = c->r8;
    if (!pp_dev) { c->rax = 0x80070057ULL; return; }
    DI8DevObj *d = (DI8DevObj *)calloc(1, sizeof(DI8DevObj));
    d->lpVtbl = g_vt_di8_dev;
    d->refcount = 1;
    uint32_t g0 = rguid ? R32(rguid) : 0;
    if (g0 == 0x6F1D2B61U)      d->kind = 1; /* GUID_SysKeyboard */
    else if (g0 == 0x6F1D2B60U) d->kind = 2; /* GUID_SysMouse */
    else {
        d->kind = 0;
        d->pad_idx = (rguid && g0 >= 0xD1000000U && g0 < 0xD1000004U) ? (int)(g0 - 0xD1000000U) : 0;
    }
    W64(pp_dev, (uint64_t)(uintptr_t)d);
    c->rax = 0;
}

static void di8_EnumDevices(CPU64 *c, void *ud) {
    (void)ud;
    DI8Obj *di = (DI8Obj *)(uintptr_t)c->rcx;
    uint32_t dev_type = (uint32_t)c->rdx;
    uint64_t cb_va = c->r8, ctx_va = c->r9;
    if (!cb_va) { c->rax = 0; return; }
    if (!getenv("ELF64_HEADLESS")) {
        if (!SDL_WasInit(SDL_INIT_GAMECONTROLLER)) SDL_InitSubSystem(SDL_INIT_GAMECONTROLLER);
        SDL_GameControllerUpdate();
    }
    int want_pad = (dev_type == 0 || (dev_type & 0xFF) == 4 /* DI8DEVCLASS_GAMECTRL */ || (dev_type & 0xFF) == 0x15);
    if (!want_pad) { c->rax = 0; return; }
    int n = getenv("ELF64_HEADLESS") ? 0 : SDL_NumJoysticks();
    int pad_i = 0;
    for (int i = 0; i < n && pad_i < 4; i++) {
        if (!SDL_IsGameController(i)) continue;
        /* DIDEVICEINSTANCEA (580B) / DIDEVICEINSTANCEW (1100B) */
        uint8_t inst[1120];
        memset(inst, 0, sizeof(inst));
        uint32_t sz = (di && di->is_wide) ? 1096U : 580U;
        memcpy(inst + 0, &sz, 4);
        uint32_t guid0 = 0xD1000000U + (uint32_t)pad_i;
        memcpy(inst + 4,  &guid0, 4); /* guidInstance */
        memcpy(inst + 20, &guid0, 4); /* guidProduct */
        uint32_t dtype = 0x00010215U; /* DI8DEVTYPE_GAMEPAD */
        memcpy(inst + 36, &dtype, 4);
        const char *nm = SDL_GameControllerNameForIndex(i);
        if (!nm) nm = "Gamepad";
        if (di && di->is_wide) {
            for (int k = 0; nm[k] && k < 259; k++) {
                uint16_t ch = (uint8_t)nm[k];
                memcpy(inst + 40 + k * 2, &ch, 2);
                memcpy(inst + 560 + k * 2, &ch, 2);
            }
        } else {
            strncpy((char *)(inst + 40), nm, 259);
            strncpy((char *)(inst + 300), nm, 259);
        }
        uint64_t cont = rt_invoke_win64(c, cb_va, (uint64_t)(uintptr_t)inst, ctx_va, 0, 0, 0, 0);
        pad_i++;
        if (cont == 0) break; /* DIENUM_STOP */
    }
    c->rax = 0;
}

static void di8dev_GetCapabilities(CPU64 *c, void *ud) {
    (void)ud;
    DI8DevObj *d = (DI8DevObj *)(uintptr_t)c->rcx;
    uint64_t caps = c->rdx;
    if (d && caps) {
        W32(caps + 4, 0x00000001U); /* DIDC_ATTACHED */
        W32(caps + 8, d->kind == 1 ? 0x13U : (d->kind == 2 ? 0x12U : 0x15U));
        W32(caps + 12, d->kind == 0 ? 6U : (d->kind == 2 ? 3U : 0U)); /* dwAxes */
        W32(caps + 16, d->kind == 1 ? 128U : (d->kind == 2 ? 5U : 16U)); /* dwButtons */
        W32(caps + 20, d->kind == 0 ? 1U : 0U); /* dwPOVs */
    }
    c->rax = 0;
}
static void di8dev_Acquire(CPU64 *c, void *ud) {
    (void)ud;
    DI8DevObj *d = (DI8DevObj *)(uintptr_t)c->rcx;
    if (d) d->acquired = 1;
    c->rax = 0;
}
static void di8dev_Unacquire(CPU64 *c, void *ud) {
    (void)ud;
    DI8DevObj *d = (DI8DevObj *)(uintptr_t)c->rcx;
    if (d) d->acquired = 0;
    c->rax = 0;
}
static void di8dev_Poll(CPU64 *c, void *ud) {
    (void)ud;
    if (!getenv("ELF64_HEADLESS") && SDL_WasInit(SDL_INIT_GAMECONTROLLER)) SDL_GameControllerUpdate();
    c->rax = 0;
}
static void di8dev_GetDeviceData(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r9) W32(c->r9, 0); /* 0 buffered events */
    c->rax = 0;
}
static void di8dev_GetDeviceState(CPU64 *c, void *ud) {
    (void)ud;
    DI8DevObj *d = (DI8DevObj *)(uintptr_t)c->rcx;
    uint32_t cb = (uint32_t)c->rdx;
    uint64_t out = c->r8;
    if (!d || !out || cb == 0) { c->rax = 0x80070057ULL; return; }
    memset((void *)(uintptr_t)out, 0, cb);
    if (d->kind == 1 && cb >= 256) {
        /* Keyboard: 256-byte DIK state array */
        int nkeys = 0;
        const Uint8 *ks = getenv("ELF64_HEADLESS") ? NULL : SDL_GetKeyboardState(&nkeys);
        if (ks) {
            static const struct { SDL_Scancode sc; uint8_t dik; } kmap[] = {
                { SDL_SCANCODE_ESCAPE, 0x01 }, { SDL_SCANCODE_RETURN, 0x1C }, { SDL_SCANCODE_SPACE, 0x39 },
                { SDL_SCANCODE_W, 0x11 }, { SDL_SCANCODE_A, 0x1E }, { SDL_SCANCODE_S, 0x1F }, { SDL_SCANCODE_D, 0x20 },
                { SDL_SCANCODE_UP, 0xC8 }, { SDL_SCANCODE_DOWN, 0xD0 }, { SDL_SCANCODE_LEFT, 0xCB }, { SDL_SCANCODE_RIGHT, 0xCD },
                { SDL_SCANCODE_LSHIFT, 0x2A }, { SDL_SCANCODE_LCTRL, 0x1D },
            };
            for (size_t i = 0; i < sizeof(kmap) / sizeof(kmap[0]); i++) {
                if ((int)kmap[i].sc < nkeys && ks[kmap[i].sc]) W8(out + kmap[i].dik, 0x80);
            }
        }
    } else if (d->kind == 2 && cb >= 16) {
        /* DIMOUSESTATE / DIMOUSESTATE2 */
        if (!getenv("ELF64_HEADLESS")) {
            int dx = 0, dy = 0;
            Uint32 mb = SDL_GetRelativeMouseState(&dx, &dy);
            W32(out + 0, (uint32_t)dx);
            W32(out + 4, (uint32_t)dy);
            if (mb & SDL_BUTTON(1)) W8(out + 12, 0x80);
            if (mb & SDL_BUTTON(3)) W8(out + 13, 0x80);
            if (mb & SDL_BUTTON(2)) W8(out + 14, 0x80);
        }
    } else if (d->kind == 0 && cb >= 80) {
        /* DIJOYSTATE (80B) / DIJOYSTATE2 (272B): axes centered at 32768, POV centered at -1 */
        W32(out + 0, 32768); W32(out + 4, 32768); W32(out + 8, 32768);
        W32(out + 12, 32768); W32(out + 16, 32768); W32(out + 20, 32768);
        W32(out + 32, 0xFFFFFFFFU); W32(out + 36, 0xFFFFFFFFU);
        W32(out + 40, 0xFFFFFFFFU); W32(out + 44, 0xFFFFFFFFU);
        SDL_GameController *gc = xinput_get_pad((uint32_t)d->pad_idx);
        if (gc) {
            W32(out + 0,  (uint32_t)(SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_LEFTX) + 32768));
            W32(out + 4,  (uint32_t)(SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_LEFTY) + 32768));
            W32(out + 8,  (uint32_t)(SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_RIGHTX) + 32768));
            W32(out + 20, (uint32_t)(SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_RIGHTY) + 32768));
            uint32_t pov = 0xFFFFFFFFU;
            if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_UP))    pov = 0;
            else if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_RIGHT)) pov = 9000;
            else if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_DOWN))  pov = 18000;
            else if (SDL_GameControllerGetButton(gc, SDL_CONTROLLER_BUTTON_DPAD_LEFT))  pov = 27000;
            W32(out + 32, pov);
            static const SDL_GameControllerButton bmap[12] = {
                SDL_CONTROLLER_BUTTON_A, SDL_CONTROLLER_BUTTON_B, SDL_CONTROLLER_BUTTON_X, SDL_CONTROLLER_BUTTON_Y,
                SDL_CONTROLLER_BUTTON_LEFTSHOULDER, SDL_CONTROLLER_BUTTON_RIGHTSHOULDER,
                SDL_CONTROLLER_BUTTON_BACK, SDL_CONTROLLER_BUTTON_START,
                SDL_CONTROLLER_BUTTON_LEFTSTICK, SDL_CONTROLLER_BUTTON_RIGHTSTICK,
                SDL_CONTROLLER_BUTTON_GUIDE, SDL_CONTROLLER_BUTTON_MISC1
            };
            for (int i = 0; i < 12; i++) {
                if (SDL_GameControllerGetButton(gc, bmap[i])) W8(out + 48 + (uint64_t)i, 0x80);
            }
        }
    }
    c->rax = 0;
}

static void init_di8_vtables(void) {
    if (g_di8_vt_ready) return;
    g_di8_vt_ready = 1;
    uint64_t t_qi = rt_alloc_dynamic_thunk("DI8::QI", di8_qi, NULL);
    uint64_t t_add = rt_alloc_dynamic_thunk("DI8::AddRef", di8_add, NULL);
    uint64_t t_rel = rt_alloc_dynamic_thunk("DI8::Release", di8_rel, NULL);
    uint64_t t_ok = rt_alloc_dynamic_thunk("DI8::OK", di8_ok, NULL);
    for (int i = 0; i < 12; i++) g_vt_di8[i] = t_ok;
    for (int i = 0; i < 34; i++) g_vt_di8_dev[i] = t_ok;
    g_vt_di8[0] = t_qi; g_vt_di8[1] = t_add; g_vt_di8[2] = t_rel;
    g_vt_di8[3] = rt_alloc_dynamic_thunk("IDirectInput8::CreateDevice", di8_CreateDevice, NULL);
    g_vt_di8[4] = rt_alloc_dynamic_thunk("IDirectInput8::EnumDevices", di8_EnumDevices, NULL);
    g_vt_di8_dev[0] = t_qi; g_vt_di8_dev[1] = t_add; g_vt_di8_dev[2] = t_rel;
    g_vt_di8_dev[3] = rt_alloc_dynamic_thunk("IDirectInputDevice8::GetCapabilities", di8dev_GetCapabilities, NULL);
    g_vt_di8_dev[7] = rt_alloc_dynamic_thunk("IDirectInputDevice8::Acquire", di8dev_Acquire, NULL);
    g_vt_di8_dev[8] = rt_alloc_dynamic_thunk("IDirectInputDevice8::Unacquire", di8dev_Unacquire, NULL);
    g_vt_di8_dev[9] = rt_alloc_dynamic_thunk("IDirectInputDevice8::GetDeviceState", di8dev_GetDeviceState, NULL);
    g_vt_di8_dev[10] = rt_alloc_dynamic_thunk("IDirectInputDevice8::GetDeviceData", di8dev_GetDeviceData, NULL);
    g_vt_di8_dev[25] = rt_alloc_dynamic_thunk("IDirectInputDevice8::Poll", di8dev_Poll, NULL);
}

static void w_DirectInput8Create(CPU64 *c, void *ud) {
    (void)ud;
    init_di8_vtables();
    uint64_t riid = c->r8, ppv = c->r9;
    if (!ppv) { c->rax = 0x80070057ULL; return; }
    DI8Obj *di = (DI8Obj *)calloc(1, sizeof(DI8Obj));
    di->lpVtbl = g_vt_di8;
    di->refcount = 1;
    /* IID_IDirectInput8W starts with 0xBF798031 (vs 8A = 0xBF798030) */
    di->is_wide = (riid && R32(riid) == 0xBF798031U) ? 1 : 0;
    W64(ppv, (uint64_t)(uintptr_t)di);
    c->rax = 0;
}

/* ---- Win32 Clipboard -> SDL2 Clipboard (with headless fallback buffer) ---- */
static char *g_clip_text = NULL;
static void *g_clip_ret_buf = NULL;

static const char *clip_get_utf8(void) {
    if (!getenv("ELF64_HEADLESS") && SDL_WasInit(SDL_INIT_VIDEO) && SDL_HasClipboardText()) {
        char *t = SDL_GetClipboardText();
        if (t) {
            free(g_clip_text);
            g_clip_text = strdup(t);
            SDL_free(t);
        }
    }
    return g_clip_text;
}

static void w_OpenClipboard(CPU64 *c, void *ud)  { (void)ud; c->rax = 1; }
static void w_CloseClipboard(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void w_EmptyClipboard(CPU64 *c, void *ud) {
    (void)ud;
    free(g_clip_text);
    g_clip_text = NULL;
    if (!getenv("ELF64_HEADLESS") && SDL_WasInit(SDL_INIT_VIDEO)) SDL_SetClipboardText("");
    c->rax = 1;
}
static void w_IsClipboardFormatAvailable(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t fmt = (uint32_t)c->rcx;
    if (fmt == 1 /* CF_TEXT */ || fmt == 13 /* CF_UNICODETEXT */) {
        const char *s = clip_get_utf8();
        c->rax = (s && *s) ? 1 : 0;
        return;
    }
    c->rax = 0;
}
static void w_GetClipboardData(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t fmt = (uint32_t)c->rcx;
    const char *s = clip_get_utf8();
    if (!s) { c->rax = 0; return; }
    free(g_clip_ret_buf);
    g_clip_ret_buf = NULL;
    if (fmt == 1 /* CF_TEXT */) {
        g_clip_ret_buf = strdup(s);
        c->rax = (uint64_t)(uintptr_t)g_clip_ret_buf;
    } else if (fmt == 13 /* CF_UNICODETEXT */) {
        size_t cap = strlen(s) + 1;
        uint16_t *w = (uint16_t *)calloc(cap, 2);
        win32_u8_to_w16(s, w, cap);
        g_clip_ret_buf = w;
        c->rax = (uint64_t)(uintptr_t)w;
    } else {
        c->rax = 0;
    }
}
static void w_SetClipboardData(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t fmt = (uint32_t)c->rcx;
    uint64_t hmem = c->rdx;
    if (!hmem) { c->rax = 0; return; }
    if (fmt == 1 /* CF_TEXT */) {
        const char *s = (const char *)(uintptr_t)hmem;
        free(g_clip_text);
        g_clip_text = strdup(s);
        if (!getenv("ELF64_HEADLESS") && SDL_WasInit(SDL_INIT_VIDEO)) SDL_SetClipboardText(g_clip_text);
        c->rax = hmem;
    } else if (fmt == 13 /* CF_UNICODETEXT */) {
        const uint16_t *ws = (const uint16_t *)(uintptr_t)hmem;
        size_t wlen = 0;
        while (ws[wlen]) wlen++;
        char *u8 = (char *)calloc(wlen * 3 + 4, 1);
        win32_w16_to_u8(ws, u8, wlen * 3 + 4);
        free(g_clip_text);
        g_clip_text = u8;
        if (!getenv("ELF64_HEADLESS") && SDL_WasInit(SDL_INIT_VIDEO)) SDL_SetClipboardText(g_clip_text);
        c->rax = hmem;
    } else {
        c->rax = 0;
    }
}

void rt_register_win32_godot(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    /* MinGW-w64 MSVCRT */
    REG("__getmainargs", w_getmainargs); REG("__set_app_type", w_gd_ret0);
    REG("__initenv", w_gd_ret0); REG("_commode", w_gd_ret0); REG("_fmode", w_gd_ret0);
    REG("_timezone", w_gd_ret0); REG("_tzname", w_gd_ret0);
    REG("_cexit", w_gd_ret0); REG("atexit", w_gd_ret0); REG("_set_error_mode", w_gd_ret0);
    REG("acos", w_math_acos); REG("asin", w_math_asin); REG("atan", w_math_atan);
    REG("ceil", w_math_ceil); REG("cosh", w_math_cosh); REG("sinh", w_math_sinh);
    REG("tan", w_math_tan); REG("tanh", w_math_tanh); REG("log10", w_math_log10);
    REG("_hypot", w_math_hypot); REG("_nextafter", w_math_nextafter);
    REG("isalnum", w_isalnum); REG("isalpha", w_isalpha); REG("isdigit", w_isdigit);
    REG("isspace", w_isspace); REG("isxdigit", w_isxdigit);
    REG("tolower", w_tolower); REG("toupper", w_toupper);
    REG("atoi", w_atoi); REG("_strtoi64", w_strtoi64); REG("_strtoui64", w_strtoui64);
    REG("wcstol", w_wcstol); REG("wcscpy", w_wcscpy); REG("wcscpy_s", w_wcscpy_s);
    REG("strcpy_s", w_strcpy_s); REG("strcat_s", w_strcat_s); REG("strncat", w_strncat);
    REG("strcspn", w_strcspn); REG("strpbrk", w_strpbrk); REG("_memicmp", w_memicmp);
    REG("_itoa_s", w_itoa_s); REG("mbstowcs", w_mbstowcs); REG("wcstombs", w_wcstombs);
    REG("_vscprintf", w_vscprintf); REG("_vsnprintf", w_vsnprintf_crt); REG("_vsnprintf_s", w_vsnprintf_s);
    REG("fwprintf", w_fwprintf); REG("fseek", w_fseek); REG("feof", w_feof);
    REG("fgets", w_fgets); REG("rewind", w_rewind); REG("setbuf", w_setbuf);
    REG("perror", w_perror); REG("putchar", w_putchar); REG("fputwc", w_fputwc);
    REG("_wfopen_s", w_wfopen_s); REG("_wfsopen", w_wfsopen); REG("freopen_s", w_freopen_s);
    REG("_wchdir", w_wchdir); REG("_wgetcwd", w_wgetcwd);
    REG("_fstat", w_fstat_crt); REG("_chsize", w_chsize); REG("_get_osfhandle", w_get_osfhandle);
    REG("_getpid", w_getpid); REG("_getmaxstdio", w_getmaxstdio); REG("_setmaxstdio", w_setmaxstdio);
    REG("rand", w_rand); REG("srand", w_srand); REG("clock", w_clock);
    REG("_time64", w_time64); REG("_tzset", w_tzset); REG("bsearch", w_bsearch);

    /* Kernel32 / Synch / Ntdll */
    REG("WaitOnAddress", w_WaitOnAddress); REG("WakeByAddressSingle", w_WakeByAddressSingle);
    REG("WakeByAddressAll", w_WakeByAddressAll);
    REG("lstrlenW", w_lstrlenW); REG("CompareFileTime", w_CompareFileTime);
    REG("CompareStringOrdinal", w_CompareStringOrdinal); REG("GetLogicalDrives", w_GetLogicalDrives);
    REG("GetLongPathNameW", w_GetLongPathNameW); REG("GetFinalPathNameByHandleW", w_GetFinalPathNameByHandleW);
    REG("QueryFullProcessImageNameW", w_QueryFullProcessImageNameW); REG("GetDiskFreeSpaceExW", w_GetDiskFreeSpaceExW);
    REG("GetDynamicTimeZoneInformation", w_GetDynamicTimeZoneInformation);
    REG("GetUserDefaultUILanguage", w_GetUserDefaultUILanguage); REG("LCIDToLocaleName", w_LCIDToLocaleName);
    REG("LocaleNameToLCID", w_LocaleNameToLCID); REG("HeapCreate", w_HeapCreate); REG("HeapDestroy", w_gd_ret1);
    REG("K32GetPerformanceInfo", w_K32GetPerformanceInfo);
    REG("AddDllDirectory", w_gd_ret1); REG("RemoveDllDirectory", w_gd_ret1);
    REG("CreateSymbolicLinkW", w_gd_ret0); REG("GetConsoleProcessList", w_gd_ret0);
    REG("GetConsoleWindow", w_gd_ret0); REG("GetGeoInfoW", w_gd_ret0); REG("GetUserGeoID", w_gd_ret0);
    REG("GetThreadTimes", w_gd_ret1); REG("GetVolumeInformationW", w_gd_ret0);
    REG("InitializeProcThreadAttributeList", w_gd_ret1); REG("UpdateProcThreadAttribute", w_gd_ret1);
    REG("DeleteProcThreadAttributeList", w_gd_ret0); REG("OpenMutexW", w_gd_ret0);
    REG("PowerCreateRequest", w_gd_ret1); REG("PowerSetRequest", w_gd_ret1); REG("PowerClearRequest", w_gd_ret1);
    REG("SetConsoleCP", w_gd_ret1); REG("SetConsoleOutputCP", w_gd_ret1); REG("VerifyVersionInfoW", w_gd_ret1);
    REG("RtlNtStatusToDosError", w_gd_ret0); REG("NtQueryInformationFile", w_gd_ret_efail); REG("NtWriteFile", w_gd_ret_efail);

    /* User32 / GDI32 / Shell32 / SHCore / DWM / IMM32 */
    REG("CommandLineToArgvW", w_CommandLineToArgvW);
    REG("SHGetKnownFolderPath", w_SHGetKnownFolderPath);
    REG("DragAcceptFiles", w_gd_ret0); REG("DragQueryFileW", w_gd_ret0);
    REG("SHCreateItemFromParsingName", w_gd_ret_efail); REG("SHFileOperationW", w_gd_ret_err2);
    REG("SHGetPropertyStoreForWindow", w_gd_ret_efail); REG("ShellExecuteW", w_gd_ret0);
    REG("Shell_NotifyIconGetRect", w_gd_ret_efail); REG("Shell_NotifyIconW", w_gd_ret1);
    REG("SetPropW", w_SetPropW); REG("GetPropW", w_GetPropW); REG("RemovePropW", w_RemovePropW);
    REG("MonitorFromWindow", w_MonitorFromWindow); REG("GetMonitorInfoA", w_GetMonitorInfoA);
    REG("GetDpiForMonitor", w_GetDpiForMonitor); REG("SetProcessDpiAwareness", w_gd_ret0);
    REG("GetDoubleClickTime", w_GetDoubleClickTime); REG("GetMessageTime", w_gd_ret0);
    REG("GetMessageExtraInfo", w_gd_ret0); REG("GetMessageW", w_gd_ret0);
    REG("AllowSetForegroundWindow", w_gd_ret1); REG("AttachThreadInput", w_gd_ret1);
    REG("CallNextHookEx", w_gd_ret0); REG("SetWindowsHookExA", w_gd_ret0); REG("UnhookWindowsHookEx", w_gd_ret1);
    REG("ClipCursor", w_ClipCursor); REG("CloseTouchInputHandle", w_gd_ret1);
    REG("CreateCaret", w_gd_ret1); REG("DestroyCaret", w_gd_ret1); REG("SetCaretPos", w_gd_ret1);
    REG("CreateIconFromResourceEx", w_gd_ret1); REG("LoadIconW", w_gd_ret1);
    REG("GetMenuItemInfoW", w_gd_ret0); REG("GetMenuItemRect", w_gd_ret0);
    REG("InsertMenuItemW", w_gd_ret1); REG("RemoveMenu", w_gd_ret1);
    REG("SetMenuInfo", w_gd_ret1); REG("SetMenuItemInfoW", w_gd_ret1); REG("TrackPopupMenuEx", w_gd_ret0);
    REG("DialogBoxIndirectParamW", w_gd_ret0); REG("DisableProcessWindowsGhosting", w_gd_ret0);
    REG("DrawTextW", w_gd_ret0); REG("GetPointerPenInfo", w_gd_ret0); REG("GetPointerType", w_gd_ret0);
    REG("GetRawInputBuffer", w_GetRawInputBuffer); REG("GetRawInputDeviceInfoA", w_gd_ret0); REG("GetRawInputDeviceList", w_gd_ret0);
    REG("GetTouchInputInfo", w_gd_ret0); REG("RegisterTouchWindow", w_gd_ret1);
    REG("GetUpdateRect", w_gd_ret0); REG("GetWindowTextLengthW", w_gd_ret0); REG("GetWindowTextW", w_gd_ret0);
    REG("OpenClipboard", w_OpenClipboard); REG("CloseClipboard", w_CloseClipboard);
    REG("EmptyClipboard", w_EmptyClipboard); REG("IsClipboardFormatAvailable", w_IsClipboardFormatAvailable);
    REG("GetClipboardData", w_GetClipboardData); REG("SetClipboardData", w_SetClipboardData);
    REG("RegisterClipboardFormatA", w_gd_ret1); REG("RegisterClipboardFormatW", w_gd_ret1);
    REG("IsProcessDPIAware", w_gd_ret1); REG("IsZoomed", w_gd_ret0);
    REG("LogicalToPhysicalPointForPerMonitorDPI", w_gd_ret1); REG("PhysicalToLogicalPointForPerMonitorDPI", w_gd_ret1);
    REG("MessageBeep", w_gd_ret1); REG("PostThreadMessageW", w_gd_ret1);
    REG("RegisterDeviceNotificationW", w_gd_ret1); REG("UnregisterDeviceNotification", w_gd_ret1);
    REG("SetWindowDisplayAffinity", w_gd_ret1); REG("SetWindowRgn", w_gd_ret1);
    REG("TrackMouseEvent", w_gd_ret1); REG("WindowFromDC", w_gd_ret0);
    REG("CombineRgn", w_gd_ret1); REG("CreatePolygonRgn", w_gd_ret1);
    REG("GetPixel", w_gd_ret0); REG("GetTextExtentPoint32W", w_GetTextExtentPoint32W); REG("SetDIBitsToDevice", w_gd_ret1);
    REG("DwmEnableBlurBehindWindow", w_gd_ret0); REG("DwmGetWindowAttribute", w_gd_ret_efail); REG("DwmSetWindowAttribute", w_gd_ret0);
    REG("ImmAssociateContext", w_gd_ret0); REG("ImmSetCompositionFontA", w_gd_ret1);

    /* WinMM MIDI / UIAutomation / HID / Crypt32 / Registry / Security / OLE / WinRT / AVRT / DWrite */
    REG("timeGetDevCaps", w_timeGetDevCaps);
    REG("midiInGetNumDevs", w_gd_ret0); REG("midiInGetDevCapsA", w_gd_ret_err2);
    REG("midiInGetErrorTextA", w_gd_ret0); REG("midiInOpen", w_gd_ret_err2);
    REG("midiInStart", w_gd_ret0); REG("midiInStop", w_gd_ret0); REG("midiInClose", w_gd_ret0);
    REG("midiInGetID", w_gd_ret_err2);
    REG("UiaGetReservedMixedAttributeValue", w_gd_ret_enoif); REG("UiaGetReservedNotSupportedValue", w_gd_ret_enoif);
    REG("UiaHostProviderFromHwnd", w_gd_ret_enoif); REG("UiaLookupId", w_gd_ret0);
    REG("UiaRaiseAutomationEvent", w_gd_ret0); REG("UiaRaiseAutomationPropertyChangedEvent", w_gd_ret0);
    REG("UiaReturnRawElementProvider", w_gd_ret0);
    REG("HidD_FreePreparsedData", w_gd_ret1); REG("HidD_GetPreparsedData", w_gd_ret0);
    REG("HidD_GetProductString", w_gd_ret0); REG("HidP_GetCaps", w_gd_ret0);
    REG("CertEnumCertificatesInStore", w_gd_ret0);
    REG("CertGetCertificateContextProperty", w_gd_ret0);
    REG("CryptBinaryToStringA", w_gd_ret0);
    REG("GetCurrentHwProfileA", w_gd_ret0);
    REG("LookupPrivilegeValueW", w_gd_ret0); REG("GetSidSubAuthority", w_gd_ret0);
    REG("GetSidSubAuthorityCount", w_gd_ret0); REG("GetTokenInformation", w_gd_ret0);
    REG("CoCreateFreeThreadedMarshaler", w_gd_ret_enoif); REG("GetErrorInfo", w_gd_ret_efail);
    REG("OleUninitialize", w_gd_ret0); REG("SetErrorInfo", w_gd_ret0);
    REG("SafeArrayCreateVector", w_gd_ret0); REG("SafeArrayPutElement", w_gd_ret_efail);
    REG("QISearch", w_gd_ret_enoif); REG("shlwapi.dll!#219", w_gd_ret_enoif);
    REG("SHLoadIndirectString", w_gd_ret_efail); REG("SHStrDupW", w_gd_ret_efail);
    REG("AvSetMmThreadCharacteristicsW", w_gd_ret1); REG("AvSetMmThreadPriority", w_gd_ret1);
    REG("DWriteCreateFactory", w_gd_ret_enoif);
    REG("RoOriginateLanguageException", w_gd_ret0); REG("RoGetActivationFactory", w_gd_ret_enoif);
    /* XInput & DirectInput8 (SDL2 GameController / Keyboard / Mouse) */
    REG("XInputGetState", w_XInputGetState); REG("XInputGetStateEx", w_XInputGetState);
    REG("xinput1_4.dll!#100", w_XInputGetState); REG("xinput1_3.dll!#100", w_XInputGetState);
    REG("xinput1_3.dll!#2", w_XInputGetState); REG("xinput1_3.dll!#3", w_XInputSetState);
    REG("xinput9_1_0.dll!#100", w_XInputGetState);
    REG("XInputSetState", w_XInputSetState); REG("XInputGetCapabilities", w_XInputGetCapabilities);
    REG("XInputEnable", w_gd_ret0); REG("XInputGetBatteryInformation", w_XInputGetBatteryInformation);
    REG("DirectInput8Create", w_DirectInput8Create);
    REG("dinput8.dll!#1", w_DirectInput8Create);
    #undef REG
}
