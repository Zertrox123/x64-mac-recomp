#ifdef ELF64_ARCH32
#include "runtime32_common.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <mach/mach.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static _Thread_local uint32_t g_last_err32 = 0;
static _Thread_local uint32_t g_tid32 = 0;
static uint32_t g_tid32_next = 1;
static uint32_t w32_cur_tid(void) {
    if (!g_tid32) g_tid32 = __atomic_fetch_add(&g_tid32_next, 1U, __ATOMIC_RELAXED);
    return g_tid32;
}
#define TLS32_MAX 4096U
static _Thread_local uint32_t g_tls32[TLS32_MAX];
static uint32_t g_tls32_next = 1;

/* Minimal format-string engine translating 32-bit guest stack args & guest string pointers */
static int x86_vformat(char *out, size_t cap, const char *fmt, const CPU64 *c, int arg_idx) {
    size_t pos = 0;
    if (!fmt) { if (cap) out[0] = '\0'; return 0; }
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') {
            if (pos + 1 < cap) out[pos++] = *p;
            continue;
        }
        p++;
        if (*p == '%') { if (pos + 1 < cap) out[pos++] = '%'; continue; }
        char spec[64];
        size_t si = 0;
        spec[si++] = '%';
        while (*p && strchr("-+ #0", *p) && si + 16 < sizeof(spec)) spec[si++] = *p++;
        if (*p == '*') {
            int64_t w = (int32_t)x86_arg(c, arg_idx++);
            if (w < 0) { spec[si++] = '-'; w = -w; }
            if (w > 1000) w = 1000;
            int wn = snprintf(spec + si, sizeof(spec) - si - 4, "%lld", (long long)w);
            if (wn > 0 && (size_t)wn < sizeof(spec) - si - 4) si += (size_t)wn;
            p++;
        } else {
            while (*p >= '0' && *p <= '9' && si + 16 < sizeof(spec)) spec[si++] = *p++;
        }
        if (*p == '.') {
            p++;
            if (*p == '*') {
                int64_t pr = (int32_t)x86_arg(c, arg_idx++);
                if (pr >= 0) {
                    if (pr > 1000) pr = 1000;
                    int pn = snprintf(spec + si, sizeof(spec) - si - 4, ".%lld", (long long)pr);
                    if (pn > 0 && (size_t)pn < sizeof(spec) - si - 4) si += (size_t)pn;
                }
                p++;
            } else {
                if (si + 4 < sizeof(spec)) spec[si++] = '.';
                while (*p >= '0' && *p <= '9' && si + 16 < sizeof(spec)) spec[si++] = *p++;
            }
        }
        int is_ll = 0;
        while (*p == 'l' || *p == 'h' || *p == 'z' || *p == 'I') {
            if (*p == 'l') is_ll++;
            else if (*p == 'I') {
                if (p[1] == '6' && p[2] == '4') { is_ll = 2; p += 2; }
                else if (p[1] == '3' && p[2] == '2') { p += 2; }
            }
            p++;
        }
        if (!*p) break;
        char conv = *p;
        if (conv == 's') {
            uint32_t sp = x86_arg(c, arg_idx++);
            const char *s = sp ? (const char *)RT_PTR(sp) : "(null)";
            if (si == 1 && pos + 1 < cap) {
                for (; *s && pos + 1 < cap; s++) out[pos++] = *s;
            } else if (pos + 1 < cap) {
                spec[si++] = 's'; spec[si] = '\0';
                int sn = snprintf(out + pos, cap - pos, spec, s);
                if (sn > 0) {
                    size_t avail = cap - 1 - pos;
                    pos += ((size_t)sn < avail) ? (size_t)sn : avail;
                }
            }
            continue;
        }
        char tmp[128];
        int n = 0;
        if (conv == 'c') {
            uint32_t ch = x86_arg(c, arg_idx++);
            n = snprintf(tmp, sizeof(tmp), "%c", (int)(ch & 0xFF));
        } else if (conv == 'f' || conv == 'g' || conv == 'e' || conv == 'F' || conv == 'G') {
            uint32_t lo = x86_arg(c, arg_idx++);
            uint32_t hi = x86_arg(c, arg_idx++);
            uint64_t bits = (uint64_t)lo | ((uint64_t)hi << 32);
            double dv; memcpy(&dv, &bits, 8);
            spec[si++] = conv; spec[si] = '\0';
            n = snprintf(tmp, sizeof(tmp), spec, dv);
        } else if (conv == 'd' || conv == 'i') {
            if (is_ll >= 2) {
                uint64_t v = (uint64_t)x86_arg(c, arg_idx) | ((uint64_t)x86_arg(c, arg_idx + 1) << 32);
                arg_idx += 2;
                spec[si++] = 'l'; spec[si++] = 'l'; spec[si++] = 'd'; spec[si] = '\0';
                n = snprintf(tmp, sizeof(tmp), spec, (long long)v);
            } else {
                int32_t v = (int32_t)x86_arg(c, arg_idx++);
                spec[si++] = 'd'; spec[si] = '\0';
                n = snprintf(tmp, sizeof(tmp), spec, v);
            }
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'p') {
            if (is_ll >= 2) {
                uint64_t v = (uint64_t)x86_arg(c, arg_idx) | ((uint64_t)x86_arg(c, arg_idx + 1) << 32);
                arg_idx += 2;
                spec[si++] = 'l'; spec[si++] = 'l'; spec[si++] = (conv == 'p') ? 'x' : conv; spec[si] = '\0';
                n = snprintf(tmp, sizeof(tmp), spec, (unsigned long long)v);
            } else {
                uint32_t v = x86_arg(c, arg_idx++);
                if (conv == 'p') n = snprintf(tmp, sizeof(tmp), "0x%x", v);
                else { spec[si++] = conv; spec[si] = '\0'; n = snprintf(tmp, sizeof(tmp), spec, v); }
            }
        }
        if (n > 0) {
            if (n > (int)sizeof(tmp) - 1) n = (int)sizeof(tmp) - 1;
            for (int i = 0; i < n && pos + 1 < cap; i++) out[pos++] = tmp[i];
        }
    }
    if (cap) out[pos] = '\0';
    return (int)pos;
}

/* ---- 32-bit cdecl libc / CRT shims ---- */
static void s32_printf(CPU64 *c, void *ud) {
    (void)ud;
    char buf[4096];
    int n = x86_vformat(buf, sizeof(buf), x86_cstr(x86_arg(c, 0)), c, 1);
    fwrite(buf, 1, (size_t)n, stdout);
    fflush(stdout);
    c->rax = (uint32_t)n;
}
static void s32_sprintf(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 0);
    char buf[4096];
    int n = x86_vformat(buf, sizeof(buf), x86_cstr(x86_arg(c, 1)), c, 2);
    if (n < 0) n = 0;
    if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
    if (dst && (uint64_t)dst + (uint64_t)n + 1ULL <= 0x100000000ULL)
        memcpy(RT_PTR(dst), buf, (size_t)n + 1);
    c->rax = (uint32_t)n;
}
static void s32_snprintf(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 0), cap = x86_arg(c, 1);
    char buf[4096];
    int n = x86_vformat(buf, sizeof(buf), x86_cstr(x86_arg(c, 2)), c, 3);
    if (dst && cap) {
        size_t copy = (size_t)n < cap - 1 ? (size_t)n : (size_t)(cap - 1);
        memcpy(RT_PTR(dst), buf, copy);
        ((char *)RT_PTR(dst))[copy] = '\0';
    }
    c->rax = (uint32_t)n;
}
static void s32_puts(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0));
    int r = puts(s ? s : "");
    fflush(stdout);
    c->rax = (uint32_t)r;
}
static void s32_putchar(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint32_t)putchar((int)(x86_arg(c, 0) & 0xFF));
}
#define HEAP32_MAGIC 0x4832535AU
static uint32_t heap32_alloc(size_t sz) {
    if (sz > 0x3FFFFFFFULL) return 0;
    uint32_t base = rt_alloc32(sz + 16U);
    if (!base) return 0;
    W32(base, HEAP32_MAGIC);
    W32(base + 4U, (uint32_t)sz);
    return base + 16U;
}
static uint32_t heap32_size(uint32_t ptr, int *known) {
    if (ptr >= 0x20000010U && ptr < 0x6F000000U) {
        uint8_t hdr[16];
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)(RT_PTR(ptr - 16U)), 16, (vm_address_t)hdr, &got) == KERN_SUCCESS &&
            got == 16 && R32(ptr - 16U) == HEAP32_MAGIC) {
            if (known) *known = 1;
            return R32(ptr - 12U);
        }
    }
    if (known) *known = 0;
    return 0;
}
static uint32_t heap32_realloc(uint32_t oldp, size_t nsz) {
    uint32_t np = heap32_alloc(nsz);
    if (oldp && np && nsz) {
        int known = 0;
        uint32_t osz = heap32_size(oldp, &known);
        if (known && osz) {
            size_t copy = (osz < nsz) ? (size_t)osz : nsz;
            memcpy(RT_PTR(np), RT_PTR(oldp), copy);
        }
    }
    return np;
}

static void s32_malloc(CPU64 *c, void *ud)  { (void)ud; c->rax = heap32_alloc(x86_arg(c, 0)); }
static void s32_calloc(CPU64 *c, void *ud)  { (void)ud; c->rax = heap32_alloc((size_t)x86_arg(c, 0) * x86_arg(c, 1)); }
static void s32_realloc(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = heap32_realloc(x86_arg(c, 0), x86_arg(c, 1));
}
static void s32_free(CPU64 *c, void *ud)    { (void)ud; c->rax = 0; }
static void s32_memcpy(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t d = x86_arg(c, 0), s = x86_arg(c, 1), n = x86_arg(c, 2);
    if (d && s && n) memmove(RT_PTR(d), RT_PTR(s), n);
    c->rax = d;
}
static void s32_memset(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t d = x86_arg(c, 0), v = x86_arg(c, 1), n = x86_arg(c, 2);
    if (d && n) memset(RT_PTR(d), (int)(v & 0xFF), n);
    c->rax = d;
}
static void s32_strlen(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0));
    c->rax = s ? (uint32_t)strlen(s) : 0;
}
static void s32_strcmp(CPU64 *c, void *ud) {
    (void)ud;
    const char *a = x86_cstr(x86_arg(c, 0)), *b = x86_cstr(x86_arg(c, 1));
    c->rax = (uint32_t)(a && b ? strcmp(a, b) : 0);
}
static void s32_write(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (int)x86_arg(c, 0);
    uint32_t buf = x86_arg(c, 1), cnt = x86_arg(c, 2);
    c->rax = (uint32_t)write(fd, buf ? RT_PTR(buf) : "", cnt);
}
static void s32_exit(CPU64 *c, void *ud) {
    (void)ud;
    c->exit_code = (int)(int32_t)x86_arg(c, 0);
    c->halted = 1;
}
static void s32_atoi(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0));
    c->rax = (uint32_t)(s ? atoi(s) : 0);
}
static void s32_memcmp(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t a = x86_arg(c, 0), b = x86_arg(c, 1), n = x86_arg(c, 2);
    c->rax = (a && b && n) ? (uint32_t)memcmp(RT_PTR(a), RT_PTR(b), n) : 0;
}

/* ---- 32-bit Win32 stdcall shims ---- */
static void w32_ExitProcess(CPU64 *c, void *ud) {
    (void)ud;
    c->exit_code = (int)(int32_t)x86_arg(c, 0);
    c->halted = 1;
}
static void w32_GetStdHandle(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t which = x86_arg(c, 0);
    stdcall_clean(c, 1);
    c->rax = (which == 0xFFFFFFF5U) ? 1U : ((which == 0xFFFFFFF4U) ? 2U : 0U);
}
/* ---- 32-bit Win32 File / Find / Mapping / Thread / Registry handles ---- */
#define F32_HANDLE_BASE  0x3000U
#define F32_MAX_FILES    2048
#define FIND32_BASE      0x2400U
#define FIND32_MAX       64
#define MAP32_BASE       0x2600U
#define MAP32_MAX        64
#define THR32_BASE       0x2800U
#define THR32_MAX        128
#define REG32_BASE       0x2A00U
#define REG32_MAX_KEYS   64
#define REG32_MAX_VALS   128
#define SYNC32_BASE      0x78000000U
#define SYNC32_MAX       1024
#define CS32_TAG         0xC5000000U
#define CS32_PAGE_SHIFT  10U
#define CS32_PAGE_SZ     (1U << CS32_PAGE_SHIFT)
#define CS32_PAGES       64U
#define CS32_MAX         (CS32_PAGES * CS32_PAGE_SZ)
#define THR32_STACK_SIZE (2U * 1024U * 1024U)

typedef struct { int used, fd; } File32Slot;
typedef struct { int used; DIR *dir; char dirpath[512]; char pat[256]; } Find32Slot;
typedef struct { int used, fd; uint32_t size; } Map32Slot;
typedef struct {
    int used, done, closed, suspended;
    pthread_t pt;
    uint32_t entry, param, exit_code, tid;
} Thr32Slot;
enum { SYNC32_NONE = 0, SYNC32_EVENT = 1, SYNC32_SEM = 2, SYNC32_MUTEX = 3 };
typedef struct {
    int used, kind, manual_reset, signaled;
    int32_t count, max_count;
    uint32_t owner_tid, lock_count;
    char name[96];
} Sync32Slot;
typedef struct { int used; char path[256]; } Reg32Key;
typedef struct {
    int used;
    char key[256], name[128];
    uint32_t type, size;
    uint8_t data[512];
} Reg32Val;

static File32Slot g_f32[F32_MAX_FILES];
static Find32Slot g_find32[FIND32_MAX];
static Map32Slot  g_map32[MAP32_MAX];
static Thr32Slot  g_thr32[THR32_MAX];
static Sync32Slot g_sync32[SYNC32_MAX];
static Reg32Key   g_reg32_keys[REG32_MAX_KEYS];
static Reg32Val   g_reg32_vals[REG32_MAX_VALS];
static pthread_mutex_t g_f32_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sync32_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_sync32_cv = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t g_slist32_mu = PTHREAD_MUTEX_INITIALIZER;
typedef struct { pthread_mutex_t mu; uint8_t inited; } Cs32Entry;
static Cs32Entry      *g_cs32_pages[CS32_PAGES];
static uint32_t       *g_cs32_free = NULL;
static uint32_t        g_cs32_free_top = 0;
static uint32_t        g_cs32_free_cap = 0;
static uint32_t        g_cs32_next = 0;
static pthread_mutex_t g_cs32_alloc_mu = PTHREAD_MUTEX_INITIALIZER;

static void w32_norm_path(const char *src, char *out, size_t cap) {
    if (!src || !cap) { if (cap) out[0] = '\0'; return; }
    const char *p = src;
    if (p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\') p += 4;
    if (isalpha((unsigned char)p[0]) && p[1] == ':') p += 2;
    size_t k = 0;
    for (; *p && k + 1 < cap; p++) out[k++] = (*p == '\\') ? '/' : *p;
    out[k] = '\0';
}

static int f32_to_fd(uint32_t h) {
    if (h == 0U) return 0;
    if (h == 1U) return 1;
    if (h == 2U) return 2;
    int fd = -1;
    if (h >= F32_HANDLE_BASE && h < F32_HANDLE_BASE + F32_MAX_FILES) {
        pthread_mutex_lock(&g_f32_mu);
        File32Slot *s = &g_f32[h - F32_HANDLE_BASE];
        if (s->used) fd = s->fd;
        pthread_mutex_unlock(&g_f32_mu);
    }
    return fd;
}

static uint32_t f32_alloc(int fd) {
    pthread_mutex_lock(&g_f32_mu);
    for (int i = 0; i < F32_MAX_FILES; i++) {
        if (!g_f32[i].used) {
            g_f32[i].used = 1;
            g_f32[i].fd = fd;
            pthread_mutex_unlock(&g_f32_mu);
            return F32_HANDLE_BASE + (uint32_t)i;
        }
    }
    pthread_mutex_unlock(&g_f32_mu);
    return 0xFFFFFFFFU;
}

static void w32_CreateFileCommon(CPU64 *c, const char *raw_path) {
    uint32_t ret = R32(c->rsp);
    uint32_t access = x86_arg(c, 1), disp = x86_arg(c, 4);
    stdcall_clean(c, 7);
    if (!raw_path || !raw_path[0]) { g_last_err32 = 3U; c->rax = 0xFFFFFFFFU; return; }
    char path[1024];
    w32_norm_path(raw_path, path, sizeof(path));
    int want_r = (access & (0x80000000U | 0x10000000U | 0x00000001U)) != 0;
    int want_w = (access & (0x40000000U | 0x10000000U | 0x00000002U | 0x00000004U)) != 0;
    int flags = (want_r && want_w) ? O_RDWR : (want_w ? O_WRONLY : O_RDONLY);
    if ((access & 0x00000004U) && !(access & 0x40000002U)) flags |= O_APPEND;
    if (disp == 1U /* CREATE_NEW */) flags |= O_CREAT | O_EXCL;
    else if (disp == 2U /* CREATE_ALWAYS */) flags |= O_CREAT | O_TRUNC;
    else if (disp == 4U /* OPEN_ALWAYS */) flags |= O_CREAT;
    else if (disp == 5U /* TRUNCATE_EXISTING */) flags |= O_TRUNC;
    int fd = open(path, flags, 0644);
    if (getenv("ELF64_TRACE_FS")) {
        fprintf(stderr, "[FS32] CreateFile(%s -> %s) fd=%d ret=0x%x\n", raw_path, path, fd, ret);
    }
    if (fd < 0) {
        g_last_err32 = (errno == ENOENT) ? 2U : 5U;
        c->rax = 0xFFFFFFFFU;
        return;
    }
    uint32_t h = f32_alloc(fd);
    if (h == 0xFFFFFFFFU) { close(fd); g_last_err32 = 4U; }
    c->rax = h;
}
static void w32_CreateFileA(CPU64 *c, void *ud) {
    (void)ud;
    w32_CreateFileCommon(c, x86_cstr(x86_arg(c, 0)));
}
static void w32_CreateFileW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024];
    x86_w16_to_u8(x86_arg(c, 0), u8, sizeof(u8));
    w32_CreateFileCommon(c, u8);
}
static void w32_ReadFile(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), buf = x86_arg(c, 1), n = x86_arg(c, 2), p_rd = x86_arg(c, 3), ov = x86_arg(c, 4);
    stdcall_clean(c, 5);
    int fd = f32_to_fd(h);
    if (fd < 0 || (!buf && n > 0)) { g_last_err32 = 6U; c->rax = 0; return; }
    size_t got = 0;
    if (ov) {
        off_t off = (off_t)(((uint64_t)R32(ov + 12U) << 32) | (uint64_t)R32(ov + 8U));
        while (got < n) {
            ssize_t r = pread(fd, (uint8_t *)RT_PTR(buf) + got, n - got, off + (off_t)got);
            if (r < 0) { if (errno == EINTR) continue; g_last_err32 = 5U; if (p_rd) W32(p_rd, 0); c->rax = 0; return; }
            if (r == 0) break;
            got += (size_t)r;
        }
        W32(ov + 0U, 0U);
        W32(ov + 4U, (uint32_t)got);
        uint32_t hev = R32(ov + 16U);
        if (hev >= SYNC32_BASE && hev < SYNC32_BASE + SYNC32_MAX) {
            pthread_mutex_lock(&g_sync32_mu);
            if (g_sync32[hev - SYNC32_BASE].used && g_sync32[hev - SYNC32_BASE].kind == SYNC32_EVENT) {
                g_sync32[hev - SYNC32_BASE].signaled = 1;
                pthread_cond_broadcast(&g_sync32_cv);
            }
            pthread_mutex_unlock(&g_sync32_mu);
        }
    } else {
        while (got < n) {
            ssize_t r = read(fd, (uint8_t *)RT_PTR(buf) + got, n - got);
            if (r < 0) { if (errno == EINTR) continue; g_last_err32 = 5U; if (p_rd) W32(p_rd, 0); c->rax = 0; return; }
            if (r == 0) break;
            got += (size_t)r;
        }
    }
    if (p_rd) W32(p_rd, (uint32_t)got);
    c->rax = 1;
}
static void w32_GetOverlappedResult(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ov = x86_arg(c, 1), p_tr = x86_arg(c, 2);
    stdcall_clean(c, 4);
    if (p_tr) W32(p_tr, ov ? R32(ov + 4U) : 0U);
    c->rax = 1;
}
static void w32_WriteFile(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), buf = x86_arg(c, 1), n = x86_arg(c, 2), p_wr = x86_arg(c, 3), ov = x86_arg(c, 4);
    stdcall_clean(c, 5);
    int fd = f32_to_fd(h);
    if (fd < 0) {
        g_last_err32 = 6U; /* ERROR_INVALID_HANDLE */
        if (p_wr) W32(p_wr, 0U);
        c->rax = 0U;
        return;
    }
    ssize_t w = 0;
    if (buf && n) {
        if (ov) {
            off_t off = (off_t)(((uint64_t)R32(ov + 12U) << 32) | (uint64_t)R32(ov + 8U));
            w = pwrite(fd, RT_PTR(buf), n, off);
            if (w >= 0) W32(ov + 4U, (uint32_t)w);
        } else {
            w = write(fd, RT_PTR(buf), n);
        }
    }
    if (p_wr) W32(p_wr, (uint32_t)(w > 0 ? w : 0));
    c->rax = (w >= 0) ? 1U : 0U;
}
static void w32_SetFilePointer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), lo = x86_arg(c, 1);
    uint32_t p_hi = x86_arg(c, 2), mm = x86_arg(c, 3);
    stdcall_clean(c, 4);
    int fd = f32_to_fd(h);
    if (fd < 0) { c->rax = 0xFFFFFFFFU; return; }
    int64_t dist = p_hi ? (int64_t)(((uint64_t)R32(p_hi) << 32) | (uint64_t)lo) : (int64_t)(int32_t)lo;
    int whence = (mm == 1U) ? SEEK_CUR : ((mm == 2U) ? SEEK_END : SEEK_SET);
    off_t res = lseek(fd, (off_t)dist, whence);
    if (res < 0) { g_last_err32 = 25U; c->rax = 0xFFFFFFFFU; return; }
    if (p_hi) W32(p_hi, (uint32_t)((uint64_t)res >> 32));
    c->rax = (uint32_t)res;
}
static void w32_SetEndOfFile(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    int fd = f32_to_fd(h);
    if (fd < 0) { c->rax = 0; return; }
    off_t cur = lseek(fd, 0, SEEK_CUR);
    c->rax = (cur >= 0 && ftruncate(fd, cur) == 0) ? 1U : 0U;
}
static void w32_FlushFileBuffers(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    int fd = f32_to_fd(h);
    if (fd >= 3) fsync(fd);
    c->rax = 1;
}
static void w32_CloseHandle(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    pthread_t detach_pt = (pthread_t)0;
    int do_detach = 0;
    pthread_mutex_lock(&g_f32_mu);
    if (h >= F32_HANDLE_BASE && h < F32_HANDLE_BASE + F32_MAX_FILES) {
        File32Slot *s = &g_f32[h - F32_HANDLE_BASE];
        if (s->used) { if (s->fd >= 3) close(s->fd); s->used = 0; s->fd = -1; }
    } else if (h >= MAP32_BASE && h < MAP32_BASE + MAP32_MAX) {
        g_map32[h - MAP32_BASE].used = 0;
    } else if (h >= THR32_BASE && h < THR32_BASE + THR32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        Thr32Slot *t = &g_thr32[h - THR32_BASE];
        if (t->used && !t->closed) {
            t->closed = 1;
            detach_pt = t->pt;
            do_detach = (detach_pt != (pthread_t)0);
            if (t->done) t->used = 0;
            pthread_cond_broadcast(&g_sync32_cv);
        }
        pthread_mutex_unlock(&g_sync32_mu);
    } else if (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        g_sync32[h - SYNC32_BASE].used = 0;
        pthread_cond_broadcast(&g_sync32_cv);
        pthread_mutex_unlock(&g_sync32_mu);
    }
    pthread_mutex_unlock(&g_f32_mu);
    if (do_detach) pthread_detach(detach_pt);
    c->rax = 1;
}
static void w32_GetFileAttributesA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0)); stdcall_clean(c, 1);
    if (!raw || !raw[0]) { g_last_err32 = 2U; c->rax = 0xFFFFFFFFU; return; }
    char p[1024]; w32_norm_path(raw, p, sizeof(p));
    struct stat st;
    int ok = (stat(p, &st) == 0);
    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] GetFileAttr(%s -> %s) ok=%d\n", raw, p, ok);
    if (!ok) { g_last_err32 = 2U; c->rax = 0xFFFFFFFFU; return; }
    c->rax = S_ISDIR(st.st_mode) ? 0x10U : 0x80U;
}
static void w32_write_ft(uint32_t va, time_t t) {
    uint64_t ft = ((uint64_t)(t > 0 ? t : 1700000000LL) + 11644473600ULL) * 10000000ULL;
    W32(va + 0, (uint32_t)ft);
    W32(va + 4, (uint32_t)(ft >> 32));
}
static void w32_GetFileInformationByHandle(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), out = x86_arg(c, 1); stdcall_clean(c, 2);
    int fd = f32_to_fd(h);
    struct stat st;
    if (fd < 0 || !out || fstat(fd, &st) != 0) { c->rax = 0; return; }
    memset(RT_PTR(out), 0, 52);
    W32(out + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
    w32_write_ft(out + 4, st.st_ctime);
    w32_write_ft(out + 12, st.st_atime);
    w32_write_ft(out + 20, st.st_mtime);
    W32(out + 32, (uint32_t)((uint64_t)st.st_size >> 32));
    W32(out + 36, (uint32_t)st.st_size);
    W32(out + 40, 1U);
    W32(out + 44, (uint32_t)((uint64_t)st.st_ino >> 32));
    W32(out + 48, (uint32_t)st.st_ino);
    c->rax = 1;
}
static void w32_to_winpath(const char *posix, char *out, size_t cap) {
    size_t k = 0;
    if (!posix || !cap) { if (cap) out[0] = '\0'; return; }
    if (posix[0] == '/' && k + 2 < cap) { out[k++] = 'C'; out[k++] = ':'; }
    for (const char *p = posix; *p && k + 1 < cap; p++) out[k++] = (*p == '/') ? '\\' : *p;
    out[k] = '\0';
}
static int w32_fnmatch(const char *pat, const char *name) {
    if (!pat || strcmp(pat, "*.*") == 0) pat = "*";
    return fnmatch(pat, name, FNM_CASEFOLD) == 0;
}
static void w32_GetFullPathNameA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0));
    uint32_t cap = x86_arg(c, 1), buf = x86_arg(c, 2), fpart = x86_arg(c, 3);
    stdcall_clean(c, 4);
    char p[1024], full_u[1024], full[1024];
    w32_norm_path(raw ? raw : "", p, sizeof(p));
    if (p[0] == '/') snprintf(full_u, sizeof(full_u), "%s", p);
    else {
        char cwd[512] = "/";
        if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/");
        if (!p[0] || (p[0] == '.' && p[1] == '\0')) snprintf(full_u, sizeof(full_u), "%s", cwd);
        else snprintf(full_u, sizeof(full_u), "%s/%s", cwd, p);
    }
    w32_to_winpath(full_u, full, sizeof(full));
    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] GetFullPathNameA(%s) -> %s\n", raw ? raw : "", full);
    size_t n = strlen(full);
    if (buf && cap > 0) {
        size_t cp = (n < cap - 1) ? n : (size_t)(cap - 1);
        memcpy(RT_PTR(buf), full, cp);
        ((char *)RT_PTR(buf))[cp] = '\0';
        if (fpart) {
            const char *sl = strrchr((const char *)RT_PTR(buf), '\\');
            W32(fpart, sl ? (buf + (uint32_t)(sl - (const char *)RT_PTR(buf) + 1)) : buf);
        }
        c->rax = (uint32_t)cp;
    } else c->rax = (uint32_t)(n + 1);
}
static void w32_GetCurrentDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cap = x86_arg(c, 0), dst = x86_arg(c, 1); stdcall_clean(c, 2);
    char cwd[512] = "/", wcwd[1024];
    if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/");
    w32_to_winpath(cwd, wcwd, sizeof(wcwd));
    size_t n = strlen(wcwd);
    if (!dst || cap == 0) { c->rax = (uint32_t)(n + 1); return; }
    c->rax = (uint32_t)x86_u8_to_w16(wcwd, dst, cap);
}
static void w32_DeleteFileA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0)); stdcall_clean(c, 1);
    char p[1024]; w32_norm_path(raw ? raw : "", p, sizeof(p));
    c->rax = (unlink(p) == 0) ? 1U : 0U;
}
static void w32_CopyFileA(CPU64 *c, void *ud) {
    (void)ud;
    const char *rs = x86_cstr(x86_arg(c, 0)), *rd = x86_cstr(x86_arg(c, 1));
    uint32_t fail_if = x86_arg(c, 2);
    stdcall_clean(c, 3);
    char s[1024], d[1024];
    w32_norm_path(rs ? rs : "", s, sizeof(s));
    w32_norm_path(rd ? rd : "", d, sizeof(d));
    int fdi = open(s, O_RDONLY);
    if (fdi < 0) { c->rax = 0; return; }
    int fdo = open(d, O_WRONLY | O_CREAT | (fail_if ? O_EXCL : O_TRUNC), 0644);
    if (fdo < 0) { close(fdi); c->rax = 0; return; }
    uint8_t tmp[4096];
    ssize_t r;
    int ok = 1;
    while ((r = read(fdi, tmp, sizeof(tmp))) > 0) {
        if (write(fdo, tmp, (size_t)r) != r) { ok = 0; break; }
    }
    close(fdi); close(fdo);
    c->rax = (uint32_t)ok;
}
static void w32_fill_finddata(uint32_t fd_va, const char *dir, const char *name) {
    if (!fd_va) return;
    memset(RT_PTR(fd_va), 0, 320);
    char full[1024];
    snprintf(full, sizeof(full), "%s/%s", dir, name);
    struct stat st;
    if (stat(full, &st) == 0) {
        W32(fd_va + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
        w32_write_ft(fd_va + 4, st.st_ctime);
        w32_write_ft(fd_va + 12, st.st_atime);
        w32_write_ft(fd_va + 20, st.st_mtime);
        W32(fd_va + 28, (uint32_t)((uint64_t)st.st_size >> 32));
        W32(fd_va + 32, (uint32_t)st.st_size);
    }
    snprintf((char *)RT_PTR(fd_va + 44), 260, "%s", name);
}
static void w32_fill_finddata_w(uint32_t fd_va, const char *dir, const char *name) {
    if (!fd_va) return;
    memset(RT_PTR(fd_va), 0, 592);
    char full[1024];
    snprintf(full, sizeof(full), "%s/%s", dir, name);
    struct stat st;
    if (stat(full, &st) == 0) {
        W32(fd_va + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
        w32_write_ft(fd_va + 4, st.st_ctime);
        w32_write_ft(fd_va + 12, st.st_atime);
        w32_write_ft(fd_va + 20, st.st_mtime);
        W32(fd_va + 28, (uint32_t)((uint64_t)st.st_size >> 32));
        W32(fd_va + 32, (uint32_t)st.st_size);
    }
    x86_u8_to_w16(name, fd_va + 44, 260);
}
static void w32_find_first_impl(CPU64 *c, const char *raw, uint32_t out, int wide) {
    if (!raw || !raw[0]) { g_last_err32 = 2U; c->rax = 0xFFFFFFFFU; return; }
    char norm[1024]; w32_norm_path(raw, norm, sizeof(norm));
    char dirp[512] = ".", pat[256] = "*";
    char *sl = strrchr(norm, '/');
    if (sl) {
        size_t dl = (size_t)(sl - norm);
        if (dl == 0) strcpy(dirp, "/");
        else { if (dl >= sizeof(dirp)) dl = sizeof(dirp) - 1; memcpy(dirp, norm, dl); dirp[dl] = '\0'; }
        snprintf(pat, sizeof(pat), "%s", sl + 1);
    } else snprintf(pat, sizeof(pat), "%s", norm);
    DIR *dp = opendir(dirp);
    if (!dp) { g_last_err32 = 3U; c->rax = 0xFFFFFFFFU; return; }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (w32_fnmatch(pat, de->d_name)) {
            for (int i = 0; i < FIND32_MAX; i++) {
                if (!g_find32[i].used) {
                    g_find32[i].used = 1;
                    g_find32[i].dir = dp;
                    snprintf(g_find32[i].dirpath, sizeof(g_find32[i].dirpath), "%s", dirp);
                    snprintf(g_find32[i].pat, sizeof(g_find32[i].pat), "%s", pat);
                    if (wide) w32_fill_finddata_w(out, dirp, de->d_name);
                    else w32_fill_finddata(out, dirp, de->d_name);
                    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] FindFirst%s(%s) -> %s sz=%u\n", wide ? "W" : "A", raw, de->d_name, out ? R32(out + 32) : 0);
                    c->rax = FIND32_BASE + (uint32_t)i;
                    return;
                }
            }
            break;
        }
    }
    closedir(dp);
    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] FindFirst%s(%s) -> FAIL\n", wide ? "W" : "A", raw);
    g_last_err32 = 2U;
    c->rax = 0xFFFFFFFFU;
}
static void w32_FindFirstFileExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0), out = x86_arg(c, 2);
    stdcall_clean(c, 6);
    if (!wp) { g_last_err32 = 2U; c->rax = 0xFFFFFFFFU; return; }
    char raw[1024];
    x86_w16_to_u8(wp, raw, sizeof(raw));
    w32_find_first_impl(c, raw, out, 1);
}
static void w32_FindFirstFileW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0), out = x86_arg(c, 1);
    stdcall_clean(c, 2);
    if (!wp) { g_last_err32 = 2U; c->rax = 0xFFFFFFFFU; return; }
    char raw[1024];
    x86_w16_to_u8(wp, raw, sizeof(raw));
    w32_find_first_impl(c, raw, out, 1);
}
static void w32_FindFirstFileExA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0));
    uint32_t out = x86_arg(c, 2);
    stdcall_clean(c, 6);
    w32_find_first_impl(c, raw, out, 0);
}
static void w32_find_next_impl(CPU64 *c, uint32_t h, uint32_t out, int wide) {
    if (h < FIND32_BASE || h >= FIND32_BASE + FIND32_MAX || !g_find32[h - FIND32_BASE].used) { c->rax = 0; return; }
    Find32Slot *fs = &g_find32[h - FIND32_BASE];
    struct dirent *de;
    while ((de = readdir(fs->dir)) != NULL) {
        if (w32_fnmatch(fs->pat, de->d_name)) {
            if (wide) w32_fill_finddata_w(out, fs->dirpath, de->d_name);
            else w32_fill_finddata(out, fs->dirpath, de->d_name);
            c->rax = 1;
            return;
        }
    }
    g_last_err32 = 18U /* ERROR_NO_MORE_FILES */;
    c->rax = 0;
}
static void w32_FindNextFileA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), out = x86_arg(c, 1); stdcall_clean(c, 2);
    w32_find_next_impl(c, h, out, 0);
}
static void w32_FindNextFileW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), out = x86_arg(c, 1); stdcall_clean(c, 2);
    w32_find_next_impl(c, h, out, 1);
}
static void w32_FindClose(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    if (h >= FIND32_BASE && h < FIND32_BASE + FIND32_MAX && g_find32[h - FIND32_BASE].used) {
        if (g_find32[h - FIND32_BASE].dir) closedir(g_find32[h - FIND32_BASE].dir);
        g_find32[h - FIND32_BASE].used = 0;
    }
    c->rax = 1;
}
static void w32_CreateFileMappingA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hfile = x86_arg(c, 0), sz_lo = x86_arg(c, 4);
    stdcall_clean(c, 6);
    int fd = (hfile == 0xFFFFFFFFU) ? -1 : f32_to_fd(hfile);
    if (fd >= 0 && sz_lo == 0) {
        struct stat st;
        if (fstat(fd, &st) == 0) sz_lo = (uint32_t)st.st_size;
    }
    for (int i = 0; i < MAP32_MAX; i++) {
        if (!g_map32[i].used) {
            g_map32[i].used = 1;
            g_map32[i].fd = fd;
            g_map32[i].size = sz_lo ? sz_lo : 4096U;
            c->rax = MAP32_BASE + (uint32_t)i;
            return;
        }
    }
    c->rax = 0;
}
static void w32_MapViewOfFile(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hm = x86_arg(c, 0), off_lo = x86_arg(c, 3), nbytes = x86_arg(c, 4);
    stdcall_clean(c, 5);
    if (hm < MAP32_BASE || hm >= MAP32_BASE + MAP32_MAX || !g_map32[hm - MAP32_BASE].used) { c->rax = 0; return; }
    Map32Slot *m = &g_map32[hm - MAP32_BASE];
    uint32_t sz = nbytes ? nbytes : m->size;
    uint32_t va = rt_alloc32(sz ? sz : 4096U);
    if (va && m->fd >= 0) (void)pread(m->fd, RT_PTR(va), sz, (off_t)off_lo);
    c->rax = va;
}

/* ---- 32-bit Threading & Sync ---- */
static void *thr32_trampoline(void *arg) {
    Thr32Slot *t = (Thr32Slot *)arg;
    pthread_mutex_lock(&g_sync32_mu);
    while (t->suspended) pthread_cond_wait(&g_sync32_cv, &g_sync32_mu);
    pthread_mutex_unlock(&g_sync32_mu);
    g_tid32 = t->tid;
    CPU64 tc;
    memset(&tc, 0, sizeof(tc));
    tc.mxcsr = 0x1F80U;
    uint32_t stk = rt_alloc32(THR32_STACK_SIZE);
    uint32_t teb = rt_alloc32(4096U);
    if (!stk || !teb) {
        pthread_mutex_lock(&g_sync32_mu);
        t->exit_code = 1U;
        t->done = 1;
        if (t->closed) t->used = 0;
        pthread_cond_broadcast(&g_sync32_cv);
        pthread_mutex_unlock(&g_sync32_mu);
        return NULL;
    }
    W32(teb + 0x00U, 0xFFFFFFFFU);
    W32(teb + 0x04U, stk + THR32_STACK_SIZE);
    W32(teb + 0x08U, stk);
    W32(teb + 0x18U, teb);
    W32(teb + 0x20U, (uint32_t)getpid());
    W32(teb + 0x24U, t->tid);
    W32(teb + 0x30U, 0x7FF04000U); /* TEB.PEB */
    tc.fs_base = teb;
    tc.gs_base = teb;
    tc.rsp = (uint32_t)((stk + THR32_STACK_SIZE - 64U) & ~15U);
    g_tls_cpu = &tc;
    uint32_t a[1] = { t->param };
    uint32_t ec = t->entry ? rt_invoke_x86(&tc, t->entry, 1, a) : 0U;
    if (tc.halted) ec = (uint32_t)tc.exit_code;
    if (g_tls_cpu == &tc) g_tls_cpu = NULL;
    pthread_mutex_lock(&g_sync32_mu);
    t->exit_code = ec;
    t->done = 1;
    if (t->closed) t->used = 0;
    pthread_cond_broadcast(&g_sync32_cv);
    pthread_mutex_unlock(&g_sync32_mu);
    return NULL;
}
static void w32_CreateThread(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 2), param = x86_arg(c, 3), flags = x86_arg(c, 4), ptid = x86_arg(c, 5);
    stdcall_clean(c, 6);
    pthread_mutex_lock(&g_f32_mu);
    pthread_mutex_lock(&g_sync32_mu);
    int slot = -1;
    for (int i = 0; i < THR32_MAX; i++) if (!g_thr32[i].used) { slot = i; break; }
    if (slot < 0) { pthread_mutex_unlock(&g_sync32_mu); pthread_mutex_unlock(&g_f32_mu); c->rax = 0; return; }
    Thr32Slot *t = &g_thr32[slot];
    memset(t, 0, sizeof(*t));
    t->used = 1; t->entry = start; t->param = param;
    t->suspended = (flags & 4U) ? 1 : 0;
    t->tid = __atomic_fetch_add(&g_tid32_next, 1U, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_sync32_mu);
    pthread_mutex_unlock(&g_f32_mu);
    if (pthread_create(&t->pt, NULL, thr32_trampoline, t) != 0) {
        pthread_mutex_lock(&g_f32_mu);
        pthread_mutex_lock(&g_sync32_mu);
        t->used = 0;
        pthread_mutex_unlock(&g_sync32_mu);
        pthread_mutex_unlock(&g_f32_mu);
        c->rax = 0; return;
    }
    uint32_t h = THR32_BASE + (uint32_t)slot;
    if (ptid) W32(ptid, t->tid);
    c->rax = h;
}
static void w32_ResumeThread(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t prev = 0;
    if (h >= THR32_BASE && h < THR32_BASE + THR32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        Thr32Slot *t = &g_thr32[h - THR32_BASE];
        if (t->used && t->suspended > 0) { prev = (uint32_t)t->suspended; t->suspended = 0; pthread_cond_broadcast(&g_sync32_cv); }
        pthread_mutex_unlock(&g_sync32_mu);
    }
    c->rax = prev;
}
static void w32_sync_abs_timeout(uint32_t ms, struct timespec *ts) {
    struct timeval tv; gettimeofday(&tv, NULL);
    uint64_t ns = (uint64_t)tv.tv_usec * 1000ULL + (uint64_t)ms * 1000000ULL;
    ts->tv_sec = tv.tv_sec + (time_t)(ns / 1000000000ULL);
    ts->tv_nsec = (long)(ns % 1000000000ULL);
}
static int w32_handle_ready_locked(uint32_t h, uint32_t tid) {
    if (h >= THR32_BASE && h < THR32_BASE + THR32_MAX) {
        Thr32Slot *t = &g_thr32[h - THR32_BASE];
        return (!t->used || t->done) ? 1 : 0;
    }
    if (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) {
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        if (!s->used) return 1;
        if (s->kind == SYNC32_EVENT) return s->signaled ? 1 : 0;
        if (s->kind == SYNC32_SEM)   return s->count > 0 ? 1 : 0;
        if (s->kind == SYNC32_MUTEX) return (s->lock_count == 0 || s->owner_tid == tid) ? 1 : 0;
    }
    return 1;
}
static void w32_handle_acquire_locked(uint32_t h, uint32_t tid) {
    if (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) {
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        if (!s->used) return;
        if (s->kind == SYNC32_EVENT && !s->manual_reset) s->signaled = 0;
        else if (s->kind == SYNC32_SEM && s->count > 0)  s->count--;
        else if (s->kind == SYNC32_MUTEX) { s->owner_tid = tid; s->lock_count++; }
    }
}
static uint32_t w32_wait_one_impl(uint32_t h, uint32_t ms) {
    uint32_t tid = w32_cur_tid();
    int is_sync = (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) ||
                  (h >= THR32_BASE && h < THR32_BASE + THR32_MAX);
    if (!is_sync) return 0U;
    pthread_mutex_lock(&g_sync32_mu);
    if (w32_handle_ready_locked(h, tid)) {
        w32_handle_acquire_locked(h, tid);
        pthread_mutex_unlock(&g_sync32_mu);
        return 0U; /* WAIT_OBJECT_0 */
    }
    if (ms == 0U) {
        pthread_mutex_unlock(&g_sync32_mu);
        return 0x102U; /* WAIT_TIMEOUT */
    }
    struct timespec dl;
    if (ms != 0xFFFFFFFFU) w32_sync_abs_timeout(ms, &dl);
    while (!w32_handle_ready_locked(h, tid)) {
        int rc = (ms == 0xFFFFFFFFU)
            ? pthread_cond_wait(&g_sync32_cv, &g_sync32_mu)
            : pthread_cond_timedwait(&g_sync32_cv, &g_sync32_mu, &dl);
        if (rc == ETIMEDOUT) {
            if (w32_handle_ready_locked(h, tid)) break;
            pthread_mutex_unlock(&g_sync32_mu);
            return 0x102U;
        }
    }
    w32_handle_acquire_locked(h, tid);
    pthread_mutex_unlock(&g_sync32_mu);
    return 0U;
}
uint32_t w32_wait_multi_impl(uint32_t cnt, uint32_t handles, uint32_t wait_all, uint32_t ms) {
    if (!cnt || !handles) return 0xFFFFFFFFU;
    if (cnt > 64U) cnt = 64U;
    uint32_t hs[64];
    for (uint32_t i = 0; i < cnt; i++) hs[i] = R32(handles + i * 4U);
    uint32_t tid = w32_cur_tid();
    struct timespec dl;
    if (ms != 0U && ms != 0xFFFFFFFFU) w32_sync_abs_timeout(ms, &dl);
    pthread_mutex_lock(&g_sync32_mu);
    int timed_out = 0;
    for (;;) {
        if (wait_all) {
            int all = 1;
            for (uint32_t i = 0; i < cnt; i++) if (!w32_handle_ready_locked(hs[i], tid)) { all = 0; break; }
            if (all) {
                for (uint32_t i = 0; i < cnt; i++) w32_handle_acquire_locked(hs[i], tid);
                pthread_mutex_unlock(&g_sync32_mu);
                return 0U;
            }
        } else {
            for (uint32_t i = 0; i < cnt; i++) {
                if (w32_handle_ready_locked(hs[i], tid)) {
                    w32_handle_acquire_locked(hs[i], tid);
                    pthread_mutex_unlock(&g_sync32_mu);
                    return i;
                }
            }
        }
        if (ms == 0U || timed_out) { pthread_mutex_unlock(&g_sync32_mu); return 0x102U; }
        int rc = (ms == 0xFFFFFFFFU)
            ? pthread_cond_wait(&g_sync32_cv, &g_sync32_mu)
            : pthread_cond_timedwait(&g_sync32_cv, &g_sync32_mu, &dl);
        if (rc == ETIMEDOUT) timed_out = 1;
    }
}
static void w32_WaitForSingleObject(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), ms = x86_arg(c, 1); stdcall_clean(c, 2);
    c->rax = w32_wait_one_impl(h, ms);
}
static void w32_WaitForSingleObjectEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), ms = x86_arg(c, 1); stdcall_clean(c, 3);
    c->rax = w32_wait_one_impl(h, ms);
}
static void w32_WaitForMultipleObjects(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cnt = x86_arg(c, 0), hs = x86_arg(c, 1), all = x86_arg(c, 2), ms = x86_arg(c, 3);
    stdcall_clean(c, 4);
    c->rax = w32_wait_multi_impl(cnt, hs, all, ms);
}
static void w32_WaitForMultipleObjectsEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cnt = x86_arg(c, 0), hs = x86_arg(c, 1), all = x86_arg(c, 2), ms = x86_arg(c, 3);
    stdcall_clean(c, 5);
    c->rax = w32_wait_multi_impl(cnt, hs, all, ms);
}
static uint32_t w32_sync_alloc_locked(int kind, const char *name, int *existed) {
    if (existed) *existed = 0;
    if (name && name[0]) {
        for (int i = 0; i < SYNC32_MAX; i++) {
            if (g_sync32[i].used && g_sync32[i].kind == kind && strcmp(g_sync32[i].name, name) == 0) {
                if (existed) *existed = 1;
                return SYNC32_BASE + (uint32_t)i;
            }
        }
    }
    int slot = -1;
    for (int i = 0; i < SYNC32_MAX; i++) if (!g_sync32[i].used) { slot = i; break; }
    if (slot < 0) return 0;
    memset(&g_sync32[slot], 0, sizeof(g_sync32[slot]));
    g_sync32[slot].used = 1;
    g_sync32[slot].kind = kind;
    if (name && name[0]) snprintf(g_sync32[slot].name, sizeof(g_sync32[slot].name), "%s", name);
    return SYNC32_BASE + (uint32_t)slot;
}
static void w32_CreateEventCommon(CPU64 *c, uint32_t manual, uint32_t init, const char *name) {
    int existed = 0;
    pthread_mutex_lock(&g_sync32_mu);
    uint32_t h = w32_sync_alloc_locked(SYNC32_EVENT, name, &existed);
    if (h && !existed) {
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        s->manual_reset = manual ? 1 : 0;
        s->signaled = init ? 1 : 0;
    }
    pthread_mutex_unlock(&g_sync32_mu);
    g_last_err32 = existed ? 183U : 0U;
    c->rax = h;
}
static void w32_CreateEventA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t manual = x86_arg(c, 1), init = x86_arg(c, 2), nm = x86_arg(c, 3);
    stdcall_clean(c, 4);
    w32_CreateEventCommon(c, manual, init, nm ? x86_cstr(nm) : NULL);
}
static void w32_CreateEventW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t manual = x86_arg(c, 1), init = x86_arg(c, 2), nm = x86_arg(c, 3);
    stdcall_clean(c, 4);
    char buf[96];
    if (nm) { x86_w16_to_u8(nm, buf, sizeof(buf)); w32_CreateEventCommon(c, manual, init, buf); }
    else w32_CreateEventCommon(c, manual, init, NULL);
}
static void w32_OpenEventA(CPU64 *c, void *ud) {
    (void)ud;
    const char *nm = x86_cstr(x86_arg(c, 2)); stdcall_clean(c, 3);
    uint32_t h = 0;
    if (nm && nm[0]) {
        pthread_mutex_lock(&g_sync32_mu);
        for (int i = 0; i < SYNC32_MAX; i++)
            if (g_sync32[i].used && g_sync32[i].kind == SYNC32_EVENT && strcmp(g_sync32[i].name, nm) == 0) {
                h = SYNC32_BASE + (uint32_t)i; break;
            }
        pthread_mutex_unlock(&g_sync32_mu);
    }
    g_last_err32 = h ? 0U : 2U;
    c->rax = h;
}
static void w32_SetEvent(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    if (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        if (s->used && s->kind == SYNC32_EVENT) {
            s->signaled = 1;
            pthread_cond_broadcast(&g_sync32_cv);
        }
        pthread_mutex_unlock(&g_sync32_mu);
    }
    c->rax = 1;
}
static void w32_ResetEvent(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    if (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        if (s->used && s->kind == SYNC32_EVENT) s->signaled = 0;
        pthread_mutex_unlock(&g_sync32_mu);
    }
    c->rax = 1;
}
static void w32_CreateSemaphoreCommon(CPU64 *c, int32_t init, int32_t maxc, const char *name) {
    int existed = 0;
    pthread_mutex_lock(&g_sync32_mu);
    uint32_t h = w32_sync_alloc_locked(SYNC32_SEM, name, &existed);
    if (h && !existed) {
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        s->max_count = maxc > 0 ? maxc : 1;
        s->count = init > 0 ? init : 0;
        if (s->count > s->max_count) s->count = s->max_count;
    }
    pthread_mutex_unlock(&g_sync32_mu);
    g_last_err32 = existed ? 183U : 0U;
    c->rax = h;
}
static void w32_CreateSemaphoreA(CPU64 *c, void *ud) {
    (void)ud;
    int32_t init = (int32_t)x86_arg(c, 1), maxc = (int32_t)x86_arg(c, 2);
    uint32_t nm = x86_arg(c, 3); stdcall_clean(c, 4);
    w32_CreateSemaphoreCommon(c, init, maxc, nm ? x86_cstr(nm) : NULL);
}
static void w32_CreateSemaphoreW(CPU64 *c, void *ud) {
    (void)ud;
    int32_t init = (int32_t)x86_arg(c, 1), maxc = (int32_t)x86_arg(c, 2);
    uint32_t nm = x86_arg(c, 3); stdcall_clean(c, 4);
    char buf[96];
    if (nm) { x86_w16_to_u8(nm, buf, sizeof(buf)); w32_CreateSemaphoreCommon(c, init, maxc, buf); }
    else w32_CreateSemaphoreCommon(c, init, maxc, NULL);
}
static void w32_ReleaseSemaphore(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), pprev = x86_arg(c, 2);
    int32_t rel = (int32_t)x86_arg(c, 1); stdcall_clean(c, 3);
    int ok = 1;
    if (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        if (s->used && s->kind == SYNC32_SEM) {
            if (pprev) W32(pprev, (uint32_t)s->count);
            if (rel > 0 && s->count <= s->max_count && rel <= s->max_count - s->count) {
                s->count += rel;
                pthread_cond_broadcast(&g_sync32_cv);
            } else ok = 0;
        }
        pthread_mutex_unlock(&g_sync32_mu);
    }
    c->rax = (uint32_t)ok;
}
static void w32_CreateMutexCommon(CPU64 *c, uint32_t init_own, const char *name) {
    int existed = 0;
    uint32_t tid = init_own ? w32_cur_tid() : 0;
    pthread_mutex_lock(&g_sync32_mu);
    uint32_t h = w32_sync_alloc_locked(SYNC32_MUTEX, name, &existed);
    if (h && !existed && init_own) {
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        s->owner_tid = tid;
        s->lock_count = 1;
    }
    pthread_mutex_unlock(&g_sync32_mu);
    g_last_err32 = existed ? 183U : 0U;
    c->rax = h;
}
static void w32_CreateMutexA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t own = x86_arg(c, 1), nm = x86_arg(c, 2); stdcall_clean(c, 3);
    w32_CreateMutexCommon(c, own, nm ? x86_cstr(nm) : NULL);
}
static void w32_CreateMutexW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t own = x86_arg(c, 1), nm = x86_arg(c, 2); stdcall_clean(c, 3);
    char buf[96];
    if (nm) { x86_w16_to_u8(nm, buf, sizeof(buf)); w32_CreateMutexCommon(c, own, buf); }
    else w32_CreateMutexCommon(c, own, NULL);
}
static void w32_ReleaseMutex(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    int ok = 1;
    if (h >= SYNC32_BASE && h < SYNC32_BASE + SYNC32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        Sync32Slot *s = &g_sync32[h - SYNC32_BASE];
        if (s->used && s->kind == SYNC32_MUTEX) {
            if (s->lock_count > 0 && s->owner_tid == w32_cur_tid()) {
                if (--s->lock_count == 0) { s->owner_tid = 0; pthread_cond_broadcast(&g_sync32_cv); }
            } else {
                ok = 0;
            }
        }
        pthread_mutex_unlock(&g_sync32_mu);
    }
    c->rax = (uint32_t)ok;
}
static void w32_GetExitCodeThread(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), out = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t ec = 0;
    if (h >= THR32_BASE && h < THR32_BASE + THR32_MAX) {
        pthread_mutex_lock(&g_sync32_mu);
        Thr32Slot *t = &g_thr32[h - THR32_BASE];
        if (t->used) ec = t->done ? t->exit_code : 259U /* STILL_ACTIVE */;
        pthread_mutex_unlock(&g_sync32_mu);
    }
    if (out) W32(out, ec);
    c->rax = 1;
}

/* ---- 32-bit Time, Locale, Misc Kernel32 ---- */
static void w32_tm_to_sys(const struct tm *tm, uint32_t ms, uint32_t out) {
    if (!out) return;
    W16(out + 0, (uint16_t)(tm->tm_year + 1900));
    W16(out + 2, (uint16_t)(tm->tm_mon + 1));
    W16(out + 4, (uint16_t)tm->tm_wday);
    W16(out + 6, (uint16_t)tm->tm_mday);
    W16(out + 8, (uint16_t)tm->tm_hour);
    W16(out + 10, (uint16_t)tm->tm_min);
    W16(out + 12, (uint16_t)tm->tm_sec);
    W16(out + 14, (uint16_t)ms);
}
static void w32_GetLocalTime(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 0); stdcall_clean(c, 1);
    struct timeval tv; gettimeofday(&tv, NULL);
    struct tm tm; localtime_r(&tv.tv_sec, &tm);
    w32_tm_to_sys(&tm, (uint32_t)(tv.tv_usec / 1000), out);
}
static void w32_FileTimeToLocalFileTime(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t src = x86_arg(c, 0), dst = x86_arg(c, 1); stdcall_clean(c, 2);
    if (src && dst) { W32(dst, R32(src)); W32(dst + 4, R32(src + 4)); }
    c->rax = 1;
}
static void w32_FileTimeToSystemTime(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t src = x86_arg(c, 0), dst = x86_arg(c, 1); stdcall_clean(c, 2);
    uint64_t ft = src ? ((uint64_t)R32(src) | ((uint64_t)R32(src + 4) << 32)) : 0;
    time_t secs = (ft > 116444736000000000ULL) ? (time_t)((ft - 116444736000000000ULL) / 10000000ULL) : 0;
    struct tm tm; gmtime_r(&secs, &tm);
    w32_tm_to_sys(&tm, 0, dst);
    c->rax = 1;
}
static void w32_SystemTimeToTzSpecificLocalTime(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t src = x86_arg(c, 1), dst = x86_arg(c, 2); stdcall_clean(c, 3);
    if (src && dst && src != dst) memmove(RT_PTR(dst), RT_PTR(src), 16);
    c->rax = 1;
}
static void w32_GetTimeZoneInformation(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 0); stdcall_clean(c, 1);
    if (out) memset(RT_PTR(out), 0, 172);
    c->rax = 0;
}
static void w32_CompareStringW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t s1 = x86_arg(c, 2); int c1 = (int)(int32_t)x86_arg(c, 3);
    uint32_t s2 = x86_arg(c, 4); int c2 = (int)(int32_t)x86_arg(c, 5);
    stdcall_clean(c, 6);
    if (!s1 || !s2) { c->rax = 2U; return; }
    const uint16_t *a = (const uint16_t *)RT_PTR(s1), *b = (const uint16_t *)RT_PTR(s2);
    int i = 0;
    while ((c1 < 0 ? a[i] : i < c1) && (c2 < 0 ? b[i] : i < c2)) {
        if (a[i] != b[i]) { c->rax = (a[i] < b[i]) ? 1U : 3U; return; }
        i++;
    }
    int ea = (c1 < 0) ? (a[i] == 0) : (i >= c1);
    int eb = (c2 < 0) ? (b[i] == 0) : (i >= c2);
    c->rax = (ea && eb) ? 2U : (ea ? 1U : 3U);
}
static void w32_GetLocaleInfoA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t buf = x86_arg(c, 2), cap = x86_arg(c, 3); stdcall_clean(c, 4);
    const char *v = "en-US";
    if (!buf || cap == 0) { c->rax = (uint32_t)(strlen(v) + 1); return; }
    snprintf((char *)RT_PTR(buf), cap, "%s", v);
    c->rax = (uint32_t)(strlen((char *)RT_PTR(buf)) + 1);
}
static void w32_GetLocaleInfoW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t buf = x86_arg(c, 2), cap = x86_arg(c, 3); stdcall_clean(c, 4);
    const char *v = "en-US";
    if (!buf || cap == 0) { c->rax = (uint32_t)(strlen(v) + 1); return; }
    c->rax = (uint32_t)x86_u8_to_w16(v, buf, cap) + 1U;
}
static void w32_GetUserDefaultLCID(CPU64 *c, void *ud) { (void)ud; c->rax = 0x0409U; }
static void w32_GetDateFormatA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 4), cap = x86_arg(c, 5); stdcall_clean(c, 6);
    const char *v = "01/01/2026";
    if (!dst || cap == 0) { c->rax = (uint32_t)(strlen(v) + 1); return; }
    snprintf((char *)RT_PTR(dst), cap, "%s", v);
    c->rax = (uint32_t)(strlen((char *)RT_PTR(dst)) + 1);
}
static void w32_GetTimeFormatA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 4), cap = x86_arg(c, 5); stdcall_clean(c, 6);
    const char *v = "12:00:00";
    if (!dst || cap == 0) { c->rax = (uint32_t)(strlen(v) + 1); return; }
    snprintf((char *)RT_PTR(dst), cap, "%s", v);
    c->rax = (uint32_t)(strlen((char *)RT_PTR(dst)) + 1);
}
extern char **environ;
static const char *w32_getenv_ci(const char *k) {
    if (!k || !k[0]) return NULL;
    size_t kl = strlen(k);
    if (environ) {
        for (char **ep = environ; *ep; ep++) {
            if (strncasecmp(*ep, k, kl) == 0 && (*ep)[kl] == '=') return *ep + kl + 1;
        }
    }
    return NULL;
}
static void w32_setenv_ci(const char *k, const char *v) {
    if (!k || !k[0]) return;
    size_t kl = strlen(k);
    if (environ) {
        for (char **ep = environ; *ep; ep++) {
            if (strncasecmp(*ep, k, kl) == 0 && (*ep)[kl] == '=' && strncmp(*ep, k, kl) != 0) {
                char oldk[256];
                if (kl < sizeof(oldk)) { memcpy(oldk, *ep, kl); oldk[kl] = '\0'; unsetenv(oldk); break; }
            }
        }
    }
    if (v) setenv(k, v, 1);
    else unsetenv(k);
}
static void w32_SetEnvA(CPU64 *c, void *ud) {
    (void)ud;
    const char *k = x86_cstr(x86_arg(c, 0)), *v = x86_cstr(x86_arg(c, 1));
    stdcall_clean(c, 2);
    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] SetEnvA(%s=%s)\n", k ? k : "", v ? v : "(null)");
    w32_setenv_ci(k, v);
    c->rax = 1;
}
static void w32_SetEnvW(CPU64 *c, void *ud) {
    (void)ud;
    char k[256], v[1024];
    x86_w16_to_u8(x86_arg(c, 0), k, sizeof(k));
    uint32_t vp = x86_arg(c, 1);
    stdcall_clean(c, 2);
    if (k[0]) {
        if (vp) { x86_w16_to_u8(vp, v, sizeof(v)); w32_setenv_ci(k, v); }
        else w32_setenv_ci(k, NULL);
    }
    c->rax = 1;
}
static void w32_GetConsoleMode(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, 3U);
    c->rax = 1;
}
static void w32_WriteConsoleW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 1), n = x86_arg(c, 2), p_wr = x86_arg(c, 3);
    stdcall_clean(c, 5);
    char tmp[1024];
    if (wp && n) {
        size_t lim = (n < sizeof(tmp) - 1) ? n : sizeof(tmp) - 1;
        const uint16_t *w = (const uint16_t *)RT_PTR(wp);
        for (size_t i = 0; i < lim; i++) tmp[i] = (w[i] < 128) ? (char)w[i] : '?';
        (void)write(1, tmp, lim);
    }
    if (p_wr) W32(p_wr, n);
    c->rax = 1;
}
static void w32_FormatMessageA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = x86_arg(c, 0), msg_id = x86_arg(c, 2), buf = x86_arg(c, 4), cap = x86_arg(c, 5);
    stdcall_clean(c, 7);
    char msg[128];
    int n = snprintf(msg, sizeof(msg), "Win32 error %u", msg_id);
    if ((flags & 0x100U /* FORMAT_MESSAGE_ALLOCATE_BUFFER */) && buf) {
        uint32_t p = rt_alloc32((size_t)n + 1);
        memcpy(RT_PTR(p), msg, (size_t)n + 1);
        W32(buf, p);
        c->rax = (uint32_t)n;
        return;
    }
    if (buf && cap > 0) {
        size_t cp = ((size_t)n < cap - 1) ? (size_t)n : (size_t)(cap - 1);
        memcpy(RT_PTR(buf), msg, cp);
        ((char *)RT_PTR(buf))[cp] = '\0';
        c->rax = (uint32_t)cp;
        return;
    }
    c->rax = 0;
}
static void w32_lstrcpyA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 0), src = x86_arg(c, 1); stdcall_clean(c, 2);
    if (dst && src) strcpy((char *)RT_PTR(dst), (const char *)RT_PTR(src));
    c->rax = dst;
}
static void w32_lstrlenA(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = s ? (uint32_t)strlen(s) : 0;
}
static void w32_GetDriveType(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 3U /* DRIVE_FIXED */; }
static void w32_SetHandleCount(CPU64 *c, void *ud) { (void)ud; uint32_t n = x86_arg(c, 0); stdcall_clean(c, 1); c->rax = n; }
static void w32_ret1_2(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 1; }
static void w32_ret1_8(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 8); c->rax = 1; }
static void w32_ret0_4(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 4); c->rax = 0; }
static void w32_ret1_4(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 4); c->rax = 1; }
static void w32_ret0_10(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 10); c->rax = 0; }

/* ---- 32-bit Advapi32 Registry ---- */
static uint32_t reg32_open_key(uint32_t parent_hk, const char *sub) {
    char full[256];
    if (parent_hk >= REG32_BASE && parent_hk < REG32_BASE + REG32_MAX_KEYS &&
        g_reg32_keys[parent_hk - REG32_BASE].used) {
        if (sub && sub[0]) snprintf(full, sizeof(full), "%s\\%s", g_reg32_keys[parent_hk - REG32_BASE].path, sub);
        else snprintf(full, sizeof(full), "%s", g_reg32_keys[parent_hk - REG32_BASE].path);
    } else {
        snprintf(full, sizeof(full), "%08x\\%s", parent_hk, sub ? sub : "");
    }
    for (int i = 0; i < REG32_MAX_KEYS; i++) {
        if (g_reg32_keys[i].used && strcasecmp(g_reg32_keys[i].path, full) == 0) return REG32_BASE + (uint32_t)i;
    }
    for (int i = 0; i < REG32_MAX_KEYS; i++) {
        if (!g_reg32_keys[i].used) {
            g_reg32_keys[i].used = 1;
            snprintf(g_reg32_keys[i].path, sizeof(g_reg32_keys[i].path), "%s", full);
            return REG32_BASE + (uint32_t)i;
        }
    }
    return 0;
}
static void w32_RegOpenKeyExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk_in = x86_arg(c, 0); const char *sub = x86_cstr(x86_arg(c, 1)); uint32_t out = x86_arg(c, 4);
    stdcall_clean(c, 5);
    uint32_t hk = reg32_open_key(hk_in, sub ? sub : "");
    if (out) W32(out, hk);
    c->rax = hk ? 0U : 2U;
}
static void w32_RegOpenKeyExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk_in = x86_arg(c, 0), sub_w = x86_arg(c, 1), out = x86_arg(c, 4);
    stdcall_clean(c, 5);
    char sub[256] = "";
    if (sub_w) x86_w16_to_u8(sub_w, sub, sizeof(sub));
    uint32_t hk = reg32_open_key(hk_in, sub);
    if (out) W32(out, hk);
    c->rax = hk ? 0U : 2U;
}
static void w32_RegCreateKeyExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk_in = x86_arg(c, 0); const char *sub = x86_cstr(x86_arg(c, 1));
    uint32_t out = x86_arg(c, 7), disp = x86_arg(c, 8);
    stdcall_clean(c, 9);
    uint32_t hk = reg32_open_key(hk_in, sub ? sub : "");
    if (out) W32(out, hk);
    if (disp) W32(disp, 1U);
    c->rax = hk ? 0U : 5U;
}
static void w32_RegCreateKeyExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk_in = x86_arg(c, 0), sub_w = x86_arg(c, 1);
    uint32_t out = x86_arg(c, 7), disp = x86_arg(c, 8);
    stdcall_clean(c, 9);
    char sub[256] = "";
    if (sub_w) x86_w16_to_u8(sub_w, sub, sizeof(sub));
    uint32_t hk = reg32_open_key(hk_in, sub);
    if (out) W32(out, hk);
    if (disp) W32(disp, 1U);
    c->rax = hk ? 0U : 5U;
}
static uint32_t reg32_set_val(uint32_t hk, const char *vn, uint32_t type, uint32_t data, uint32_t cb, int wide) {
    if (hk < REG32_BASE || hk >= REG32_BASE + REG32_MAX_KEYS || !g_reg32_keys[hk - REG32_BASE].used) return 6U;
    const char *kp = g_reg32_keys[hk - REG32_BASE].path;
    if (!vn) vn = "";
    int idx = -1;
    for (int i = 0; i < REG32_MAX_VALS; i++) {
        if (g_reg32_vals[i].used && strcasecmp(g_reg32_vals[i].key, kp) == 0 && strcasecmp(g_reg32_vals[i].name, vn) == 0) { idx = i; break; }
        if (!g_reg32_vals[i].used && idx < 0) idx = i;
    }
    if (idx < 0) return 14U;
    g_reg32_vals[idx].used = 1;
    snprintf(g_reg32_vals[idx].key, sizeof(g_reg32_vals[idx].key), "%s", kp);
    snprintf(g_reg32_vals[idx].name, sizeof(g_reg32_vals[idx].name), "%s", vn);
    g_reg32_vals[idx].type = type;
    if (wide && (type == 1U || type == 2U) && data) {
        char u8[512];
        size_t n = x86_w16_to_u8(data, u8, sizeof(u8));
        size_t store = (n + 1 <= sizeof(g_reg32_vals[idx].data)) ? (n + 1) : sizeof(g_reg32_vals[idx].data);
        memcpy(g_reg32_vals[idx].data, u8, store);
        g_reg32_vals[idx].data[store - 1] = 0;
        g_reg32_vals[idx].size = (uint32_t)store;
    } else {
        uint32_t cp = (cb <= sizeof(g_reg32_vals[idx].data)) ? cb : (uint32_t)sizeof(g_reg32_vals[idx].data);
        g_reg32_vals[idx].size = cp;
        if (data && cp) memcpy(g_reg32_vals[idx].data, RT_PTR(data), cp);
    }
    return 0U;
}
static uint32_t reg32_query_val(uint32_t hk, const char *vn, uint32_t ptype, uint32_t pdata, uint32_t pcb, int wide) {
    if (hk < REG32_BASE || hk >= REG32_BASE + REG32_MAX_KEYS || !g_reg32_keys[hk - REG32_BASE].used) return 2U;
    const char *kp = g_reg32_keys[hk - REG32_BASE].path;
    if (!vn) vn = "";
    for (int i = 0; i < REG32_MAX_VALS; i++) {
        if (g_reg32_vals[i].used && strcasecmp(g_reg32_vals[i].key, kp) == 0 && strcasecmp(g_reg32_vals[i].name, vn) == 0) {
            uint32_t type = g_reg32_vals[i].type;
            if (ptype) W32(ptype, type);
            uint32_t cap = pcb ? R32(pcb) : 0;
            if (wide && (type == 1U || type == 2U)) {
                char u8[512];
                size_t csz = g_reg32_vals[i].size < sizeof(u8) ? g_reg32_vals[i].size : sizeof(u8) - 1;
                memcpy(u8, g_reg32_vals[i].data, csz);
                u8[csz] = '\0';
                uint16_t tmpw[512];
                size_t nw = 0;
                const uint8_t *s = (const uint8_t *)u8;
                while (*s && nw + 1 < 512) {
                    uint8_t b0 = *s++;
                    uint32_t cp = b0;
                    if (b0 >= 0x80U) {
                        if ((b0 & 0xE0U) == 0xC0U && (s[0] & 0xC0U) == 0x80U) { cp = ((uint32_t)(b0 & 0x1FU) << 6) | (s[0] & 0x3FU); s += 1; }
                        else if ((b0 & 0xF0U) == 0xE0U && (s[0] & 0xC0U) == 0x80U && (s[1] & 0xC0U) == 0x80U) { cp = ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(s[0] & 0x3FU) << 6) | (s[1] & 0x3FU); s += 2; }
                    }
                    tmpw[nw++] = (uint16_t)(cp <= 0xFFFFU ? cp : '?');
                }
                tmpw[nw++] = 0;
                uint32_t need = (uint32_t)(nw * 2U);
                if (pcb) W32(pcb, need);
                if (pdata) {
                    if (cap < need) return 234U /* ERROR_MORE_DATA */;
                    memcpy(RT_PTR(pdata), tmpw, need);
                }
                return 0U;
            }
            uint32_t need = g_reg32_vals[i].size;
            if (pcb) W32(pcb, need);
            if (pdata) {
                if (cap < need) return 234U /* ERROR_MORE_DATA */;
                if (need) memcpy(RT_PTR(pdata), g_reg32_vals[i].data, need);
            }
            return 0U;
        }
    }
    return 2U;
}
static void w32_RegSetValueExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk = x86_arg(c, 0); const char *name = x86_cstr(x86_arg(c, 1));
    uint32_t type = x86_arg(c, 3), data = x86_arg(c, 4), cb = x86_arg(c, 5);
    stdcall_clean(c, 6);
    c->rax = reg32_set_val(hk, name, type, data, cb, 0);
}
static void w32_RegSetValueExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk = x86_arg(c, 0), nm_w = x86_arg(c, 1);
    uint32_t type = x86_arg(c, 3), data = x86_arg(c, 4), cb = x86_arg(c, 5);
    stdcall_clean(c, 6);
    char name[128] = "";
    if (nm_w) x86_w16_to_u8(nm_w, name, sizeof(name));
    c->rax = reg32_set_val(hk, name, type, data, cb, 1);
}
static void w32_RegQueryValueExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk = x86_arg(c, 0); const char *name = x86_cstr(x86_arg(c, 1));
    uint32_t ptype = x86_arg(c, 3), pdata = x86_arg(c, 4), pcb = x86_arg(c, 5);
    stdcall_clean(c, 6);
    c->rax = reg32_query_val(hk, name, ptype, pdata, pcb, 0);
}
static void w32_RegQueryValueExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hk = x86_arg(c, 0), nm_w = x86_arg(c, 1);
    uint32_t ptype = x86_arg(c, 3), pdata = x86_arg(c, 4), pcb = x86_arg(c, 5);
    stdcall_clean(c, 6);
    char name[128] = "";
    if (nm_w) x86_w16_to_u8(nm_w, name, sizeof(name));
    c->rax = reg32_query_val(hk, name, ptype, pdata, pcb, 1);
}

/* ---- 32-bit RPCRT4 (UUID) / Winsock / Shell32 ---- */
static void w32_UuidCreate(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 0); stdcall_clean(c, 1);
    if (out) {
        uint8_t b[16];
        arc4random_buf(b, 16);
        b[6] = (uint8_t)((b[6] & 0x0FU) | 0x40U);
        b[8] = (uint8_t)((b[8] & 0x3FU) | 0x80U);
        memcpy(RT_PTR(out), b, 16);
    }
    c->rax = 0;
}
static void w32_UuidToStringA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t u = x86_arg(c, 0), out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (u && out) {
        const uint8_t *b = (const uint8_t *)RT_PTR(u);
        uint32_t s = rt_alloc32(40);
        snprintf((char *)RT_PTR(s), 40, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                 b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
        W32(out, s);
    }
    c->rax = 0;
}
static void w32_UuidFromStringA(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0)); uint32_t out = x86_arg(c, 1);
    stdcall_clean(c, 2);
    if (s && out) {
        unsigned int d1 = 0, d2 = 0, d3 = 0, b[8] = {0};
        if (sscanf(s, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
                   &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) == 11) {
            W32(out + 0, d1); W16(out + 4, (uint16_t)d2); W16(out + 6, (uint16_t)d3);
            for (int i = 0; i < 8; i++) W8(out + 8 + (uint32_t)i, (uint8_t)b[i]);
        }
    }
    c->rax = 0;
}
static void w32_htonl(CPU64 *c, void *ud) { (void)ud; uint32_t v = x86_arg(c, 0); stdcall_clean(c, 1); c->rax = htonl(v); }
static void w32_htons(CPU64 *c, void *ud) { (void)ud; uint16_t v = (uint16_t)x86_arg(c, 0); stdcall_clean(c, 1); c->rax = htons(v); }
static void w32_ntohl(CPU64 *c, void *ud) { (void)ud; uint32_t v = x86_arg(c, 0); stdcall_clean(c, 1); c->rax = ntohl(v); }
static void w32_ntohs(CPU64 *c, void *ud) { (void)ud; uint16_t v = (uint16_t)x86_arg(c, 0); stdcall_clean(c, 1); c->rax = ntohs(v); }
static void w32_gethostname(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t buf = x86_arg(c, 0), len = x86_arg(c, 1); stdcall_clean(c, 2);
    c->rax = (buf && len && gethostname((char *)RT_PTR(buf), len) == 0) ? 0U : 0xFFFFFFFFU;
}
static _Thread_local uint32_t g_wsa_err32 = 0;
static uint32_t w32_errno_to_wsa(int e) {
    if (e == EAGAIN || e == EWOULDBLOCK) return 10035U;
    if (e == EINPROGRESS) return 10036U;
    if (e == EADDRINUSE) return 10048U;
    if (e == ECONNREFUSED) return 10061U;
    return 10022U;
}
static int w32_sockaddr_in_from_guest(uint32_t va, struct sockaddr_in *sin) {
    if (!va) return 0;
    memset(sin, 0, sizeof(*sin));
    sin->sin_len = sizeof(*sin);
    sin->sin_family = (sa_family_t)(R16(va + 0) & 0xFFU);
    memcpy(&sin->sin_port, RT_PTR(va + 2), 2);
    memcpy(&sin->sin_addr, RT_PTR(va + 4), 4);
    return 1;
}
static void w32_sockaddr_in_to_guest(const struct sockaddr_in *sin, uint32_t va, uint32_t plen) {
    if (!va) return;
    memset(RT_PTR(va), 0, 16);
    W16(va + 0, (uint16_t)sin->sin_family);
    memcpy(RT_PTR(va + 2), &sin->sin_port, 2);
    memcpy(RT_PTR(va + 4), &sin->sin_addr, 4);
    if (plen) W32(plen, 16U);
}
static void w32_socket(CPU64 *c, void *ud) {
    (void)ud;
    int af = (int)x86_arg(c, 0), ty = (int)x86_arg(c, 1), pr = (int)x86_arg(c, 2);
    stdcall_clean(c, 3);
    int fd = socket(af == 2 ? AF_INET : af, ty == 2 ? SOCK_DGRAM : SOCK_STREAM, pr);
    if (fd < 0) { g_wsa_err32 = w32_errno_to_wsa(errno); c->rax = 0xFFFFFFFFU; return; }
    int on = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    c->rax = (uint32_t)fd;
}
static void w32_closesocket(CPU64 *c, void *ud) {
    (void)ud;
    int s = (int)x86_arg(c, 0); stdcall_clean(c, 1);
    c->rax = (s >= 3 && close(s) == 0) ? 0U : 0xFFFFFFFFU;
}
static void w32_bind(CPU64 *c, void *ud) {
    (void)ud;
    int s = (int)x86_arg(c, 0); uint32_t va = x86_arg(c, 1); stdcall_clean(c, 3);
    struct sockaddr_in sin;
    if (!w32_sockaddr_in_from_guest(va, &sin)) { g_wsa_err32 = 10022U; c->rax = 0xFFFFFFFFU; return; }
    if (bind(s, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        g_wsa_err32 = w32_errno_to_wsa(errno); c->rax = 0xFFFFFFFFU; return;
    }
    c->rax = 0;
}
static void w32_getsockname(CPU64 *c, void *ud) {
    (void)ud;
    int s = (int)x86_arg(c, 0); uint32_t va = x86_arg(c, 1), plen = x86_arg(c, 2); stdcall_clean(c, 3);
    struct sockaddr_in sin; socklen_t sl = sizeof(sin);
    if (getsockname(s, (struct sockaddr *)&sin, &sl) != 0) {
        g_wsa_err32 = w32_errno_to_wsa(errno); c->rax = 0xFFFFFFFFU; return;
    }
    w32_sockaddr_in_to_guest(&sin, va, plen);
    c->rax = 0;
}
static void w32_ioctlsocket(CPU64 *c, void *ud) {
    (void)ud;
    int s = (int)x86_arg(c, 0); uint32_t cmd = x86_arg(c, 1), argp = x86_arg(c, 2); stdcall_clean(c, 3);
    if (cmd == 0x8004667EU /* FIONBIO */ && argp) {
        int fl = fcntl(s, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(s, F_SETFL, R32(argp) ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
    } else if (cmd == 0x4004667FU /* FIONREAD */ && argp) {
        int avail = 0;
        if (ioctl(s, FIONREAD, &avail) != 0) {
            g_wsa_err32 = w32_errno_to_wsa(errno);
            c->rax = 0xFFFFFFFFU;
            return;
        }
        W32(argp, (uint32_t)(avail > 0 ? avail : 0));
    }
    c->rax = 0;
}
static void w32_setsockopt(CPU64 *c, void *ud) {
    (void)ud;
    int s = (int)x86_arg(c, 0), lvl = (int)x86_arg(c, 1), opt = (int)x86_arg(c, 2);
    uint32_t vp = x86_arg(c, 3), vl = x86_arg(c, 4); stdcall_clean(c, 5);
    if (lvl == 0xFFFF && vp && vl >= 4U) {
        int v = (int)R32(vp);
        int mopt = (opt == 0x20) ? SO_BROADCAST : (opt == 0x04) ? SO_REUSEADDR :
                   (opt == 0x1001) ? SO_SNDBUF : (opt == 0x1002) ? SO_RCVBUF : -1;
        if (mopt >= 0) (void)setsockopt(s, SOL_SOCKET, mopt, &v, sizeof(v));
    }
    c->rax = 0;
}
static void w32_sendto(CPU64 *c, void *ud) {
    (void)ud;
    int s = (int)x86_arg(c, 0); uint32_t buf = x86_arg(c, 1), len = x86_arg(c, 2);
    uint32_t to = x86_arg(c, 4); stdcall_clean(c, 6);
    struct sockaddr_in sin;
    if (!buf || !w32_sockaddr_in_from_guest(to, &sin)) { g_wsa_err32 = 10022U; c->rax = 0xFFFFFFFFU; return; }
    ssize_t n = sendto(s, RT_PTR(buf), len, 0, (struct sockaddr *)&sin, sizeof(sin));
    if (n < 0) { g_wsa_err32 = w32_errno_to_wsa(errno); c->rax = 0xFFFFFFFFU; return; }
    c->rax = (uint32_t)n;
}
static void w32_recvfrom(CPU64 *c, void *ud) {
    (void)ud;
    int s = (int)x86_arg(c, 0); uint32_t buf = x86_arg(c, 1), len = x86_arg(c, 2);
    uint32_t from = x86_arg(c, 4), plen = x86_arg(c, 5); stdcall_clean(c, 6);
    if (!buf) { g_wsa_err32 = 10022U; c->rax = 0xFFFFFFFFU; return; }
    struct sockaddr_in sin; socklen_t sl = sizeof(sin);
    ssize_t n = recvfrom(s, RT_PTR(buf), len, 0, from ? (struct sockaddr *)&sin : NULL, from ? &sl : NULL);
    if (n < 0) { g_wsa_err32 = w32_errno_to_wsa(errno); c->rax = 0xFFFFFFFFU; return; }
    if (from) w32_sockaddr_in_to_guest(&sin, from, plen);
    c->rax = (uint32_t)n;
}
static uint32_t g_hostent32 = 0;
static void w32_gethostbyname(CPU64 *c, void *ud) {
    (void)ud;
    stdcall_clean(c, 1);
    if (!g_hostent32) {
        g_hostent32 = rt_alloc32(64);
        uint32_t nm = g_hostent32 + 24U, al = g_hostent32 + 36U, list = g_hostent32 + 40U, ip = g_hostent32 + 48U;
        strcpy((char *)RT_PTR(nm), "localhost");
        W32(al, 0U);
        W32(ip, htonl(0x7F000001U));
        W32(list + 0, ip); W32(list + 4, 0U);
        W32(g_hostent32 + 0, nm);
        W32(g_hostent32 + 4, al);
        W16(g_hostent32 + 8, 2U /* AF_INET */);
        W16(g_hostent32 + 10, 4U);
        W32(g_hostent32 + 12, list);
    }
    c->rax = g_hostent32;
}
static void w32_WSAGetLastError(CPU64 *c, void *ud) { (void)ud; c->rax = g_wsa_err32; }
static void w32_WSAStartup(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ver = x86_arg(c, 0), out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) { memset(RT_PTR(out), 0, 400); W16(out + 0, (uint16_t)ver); W16(out + 2, 0x0202U); }
    c->rax = 0;
}
static void w32_ShellExecuteA(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 6); c->rax = 33U; }

/* ---- Additional 32-bit Kernel32 / Sync / Mem / Advapi / OLE / Net / Media shims ---- */
static void w32_CreateDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0)); stdcall_clean(c, 2);
    char p[1024]; w32_norm_path(raw ? raw : "", p, sizeof(p));
    c->rax = (mkdir(p, 0755) == 0 || errno == EEXIST) ? 1U : 0U;
}
static void w32_GetCurrentDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cap = x86_arg(c, 0), dst = x86_arg(c, 1); stdcall_clean(c, 2);
    char cwd[512] = "/", wcwd[1024];
    if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/");
    size_t k = 0;
    if (cwd[0] == '/') { wcwd[k++] = 'C'; wcwd[k++] = ':'; }
    for (const char *p = cwd; *p && k + 1 < sizeof(wcwd); p++) wcwd[k++] = (*p == '/') ? '\\' : *p;
    wcwd[k] = '\0';
    size_t n = k;
    if (!dst || cap == 0) { c->rax = (uint32_t)(n + 1); return; }
    size_t cp = (n < cap - 1) ? n : (size_t)(cap - 1);
    memcpy(RT_PTR(dst), wcwd, cp); ((char *)RT_PTR(dst))[cp] = '\0';
    c->rax = (uint32_t)cp;
}
static void w32_SetCurrentDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0)); stdcall_clean(c, 1);
    char p[1024]; w32_norm_path(raw ? raw : "", p, sizeof(p));
    c->rax = (chdir(p) == 0) ? 1U : 0U;
}
static void w32_GetEnvironmentVariableA(CPU64 *c, void *ud) {
    (void)ud;
    const char *k = x86_cstr(x86_arg(c, 0)); uint32_t dst = x86_arg(c, 1), cap = x86_arg(c, 2);
    stdcall_clean(c, 3);
    const char *v = w32_getenv_ci(k);
    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] GetEnvA(%s) -> %s\n", k ? k : "", v ? v : "(null)");
    if (!v) { g_last_err32 = 203U; c->rax = 0; return; }
    size_t n = strlen(v);
    if (!dst || cap == 0) { c->rax = (uint32_t)(n + 1); return; }
    size_t cp = (n < cap - 1) ? n : (size_t)(cap - 1);
    memcpy(RT_PTR(dst), v, cp); ((char *)RT_PTR(dst))[cp] = '\0';
    c->rax = (uint32_t)cp;
}
static void w32_GetFileSize(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), phi = x86_arg(c, 1); stdcall_clean(c, 2);
    int fd = f32_to_fd(h); struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { c->rax = 0xFFFFFFFFU; return; }
    if (phi) W32(phi, (uint32_t)((uint64_t)st.st_size >> 32));
    c->rax = (uint32_t)st.st_size;
}
static void w32_GetFileSizeEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), pout = x86_arg(c, 1); stdcall_clean(c, 2);
    int fd = f32_to_fd(h); struct stat st;
    if (fd < 0 || !pout || fstat(fd, &st) != 0) { c->rax = 0; return; }
    W32(pout + 0, (uint32_t)st.st_size);
    W32(pout + 4, (uint32_t)((uint64_t)st.st_size >> 32));
    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] GetFileSizeEx(h=0x%x fd=%d) -> %llu\n", h, fd, (unsigned long long)st.st_size);
    c->rax = 1;
}
static void w32_FindFirstFileA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0)); uint32_t out = x86_arg(c, 1);
    stdcall_clean(c, 2);
    w32_find_first_impl(c, raw, out, 0);
}
static void w32_MoveFileA(CPU64 *c, void *ud) {
    (void)ud;
    const char *rs = x86_cstr(x86_arg(c, 0)), *rd = x86_cstr(x86_arg(c, 1));
    stdcall_clean(c, 2);
    char s[1024], d[1024];
    w32_norm_path(rs ? rs : "", s, sizeof(s)); w32_norm_path(rd ? rd : "", d, sizeof(d));
    c->rax = (rename(s, d) == 0) ? 1U : 0U;
}
static void w32_GlobalAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sz = x86_arg(c, 1); stdcall_clean(c, 2);
    c->rax = rt_alloc32(sz ? sz : 16U);
}
static void w32_GlobalLock(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    c->rax = h;
}
static void w32_GlobalMemoryStatus(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    if (p) {
        memset(RT_PTR(p), 0, 32);
        W32(p + 0, 32U); W32(p + 4, 25U);
        W32(p + 8, 0x7FFFFFFFU); W32(p + 12, 0x7FFFFFFFU);
        W32(p + 16, 0x7FFFFFFFU); W32(p + 20, 0x7FFFFFFFU);
        W32(p + 24, 0x7FFFFFFFU); W32(p + 28, 0x7FFFFFFFU);
    }
}
static void w32_GlobalMemoryStatusEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    if (p) {
        memset(RT_PTR(p), 0, 64);
        W32(p + 0, 64U); W32(p + 4, 25U);
        W64(p + 8, 4ULL * 1024ULL * 1024ULL * 1024ULL);
        W64(p + 16, 3ULL * 1024ULL * 1024ULL * 1024ULL);
        W64(p + 24, 4ULL * 1024ULL * 1024ULL * 1024ULL);
        W64(p + 32, 3ULL * 1024ULL * 1024ULL * 1024ULL);
        W64(p + 40, 2ULL * 1024ULL * 1024ULL * 1024ULL);
        W64(p + 48, 1536ULL * 1024ULL * 1024ULL);
    }
    c->rax = 1;
}
static void w32_InterlockedXchgAdd(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0), v = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t old = 0;
    if (p) {
        if ((p & 3U) == 0) old = __atomic_fetch_add((uint32_t *)RT_PTR(p), v, __ATOMIC_SEQ_CST);
        else { pthread_mutex_lock(&g_slist32_mu); old = R32(p); W32(p, old + v); pthread_mutex_unlock(&g_slist32_mu); }
    }
    c->rax = old;
}
static void w32_GetComputerOrUser(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t buf = x86_arg(c, 0), plen = x86_arg(c, 1); stdcall_clean(c, 2);
    const char *v = "MacOS";
    uint32_t n = (uint32_t)strlen(v);
    if (buf && plen && R32(plen) > n) { strcpy((char *)RT_PTR(buf), v); W32(plen, n); c->rax = 1; }
    else { if (plen) W32(plen, n + 1U); c->rax = 0; }
}
static void w32_GetDiskFreeSpaceExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t a = x86_arg(c, 1), b = x86_arg(c, 2), d = x86_arg(c, 3); stdcall_clean(c, 4);
    uint64_t g = 64ULL * 1024ULL * 1024ULL * 1024ULL;
    if (a) W64(a, g); if (b) W64(b, g); if (d) W64(d, g);
    c->rax = 1;
}
static void w32_GetProcessAffinityMask(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pm = x86_arg(c, 1), sm = x86_arg(c, 2); stdcall_clean(c, 3);
    if (pm) W32(pm, 0xFFU); if (sm) W32(sm, 0xFFU);
    c->rax = 1;
}
static void w32_DuplicateHandle(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sh = x86_arg(c, 1), pout = x86_arg(c, 3); stdcall_clean(c, 7);
    if (pout) W32(pout, sh);
    c->rax = 1;
}
static void w32_GetLogicalDriveStringsA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cap = x86_arg(c, 0), buf = x86_arg(c, 1); stdcall_clean(c, 2);
    if (buf && cap >= 5U) { memcpy(RT_PTR(buf), "C:\\\0\0", 5); c->rax = 4U; }
    else c->rax = 4U;
}
static void w32_SHGetSpecialFolderPathA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 1); stdcall_clean(c, 4);
    if (dst) {
        const char *h = getenv("HOME");
        snprintf((char *)RT_PTR(dst), 260, "%s", (h && h[0]) ? h : "/tmp");
    }
    c->rax = 1;
}
static void w32_SystemTimeToFileTime(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) { W32(out, 0); W32(out + 4, 0x01DB0000U); }
    c->rax = 1;
}
static void w32_ret0_2s(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 0; }
static void w32_ret0_3(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 3); c->rax = 0; }
static void w32_ret1_3(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 3); c->rax = 1; }
static void w32_ret0_5(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 5); c->rax = 0; }
static void w32_ret1_5(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 5); c->rax = 1; }
static void w32_ret0_8(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 8); c->rax = 0; }
static void w32_ret0_11(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 11); c->rax = 0; }
static void w32_SetFilePointerEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), lo = x86_arg(c, 1), hi = x86_arg(c, 2), out = x86_arg(c, 3), meth = x86_arg(c, 4);
    stdcall_clean(c, 5);
    int fd = f32_to_fd(h);
    if (fd < 0) { c->rax = 0; return; }
    int64_t dist = (int64_t)(((uint64_t)hi << 32) | (uint64_t)lo);
    int w = (meth == 1U) ? SEEK_CUR : (meth == 2U ? SEEK_END : SEEK_SET);
    off_t r = lseek(fd, (off_t)dist, w);
    if (r < 0) { c->rax = 0; return; }
    if (out) { W32(out, (uint32_t)r); W32(out + 4, (uint32_t)((uint64_t)r >> 32)); }
    if (getenv("ELF64_TRACE_FS")) fprintf(stderr, "[FS32] SetFilePointerEx(h=0x%x dist=%lld meth=%u) -> %lld\n", h, (long long)dist, meth, (long long)r);
    c->rax = 1;
}
static void w32_GetFileAttributesExA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 0)); uint32_t out = x86_arg(c, 2);
    stdcall_clean(c, 3);
    if (!raw || !raw[0] || !out) { g_last_err32 = 2U; c->rax = 0; return; }
    char p[1024]; w32_norm_path(raw, p, sizeof(p));
    struct stat st;
    if (stat(p, &st) != 0) { g_last_err32 = 2U; c->rax = 0; return; }
    memset(RT_PTR(out), 0, 36);
    W32(out + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
    w32_write_ft(out + 4, st.st_ctime);
    w32_write_ft(out + 12, st.st_atime);
    w32_write_ft(out + 20, st.st_mtime);
    W32(out + 28, (uint32_t)((uint64_t)st.st_size >> 32));
    W32(out + 32, (uint32_t)st.st_size);
    c->rax = 1;
}
static void w32_CompareStringA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = x86_arg(c, 1); const char *s1 = x86_cstr(x86_arg(c, 2));
    int n1 = (int)x86_arg(c, 3); const char *s2 = x86_cstr(x86_arg(c, 4)); int n2 = (int)x86_arg(c, 5);
    stdcall_clean(c, 6);
    if (!s1) s1 = ""; if (!s2) s2 = "";
    size_t l1 = (n1 < 0) ? strlen(s1) : (size_t)n1, l2 = (n2 < 0) ? strlen(s2) : (size_t)n2;
    size_t m = (l1 < l2) ? l1 : l2;
    int cmp = (flags & 1U) ? strncasecmp(s1, s2, m) : strncmp(s1, s2, m);
    if (cmp == 0) cmp = (l1 < l2) ? -1 : (l1 > l2 ? 1 : 0);
    c->rax = (cmp < 0) ? 1U : (cmp > 0 ? 3U : 2U);
}
static void w32_GetStringTypeA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t info = x86_arg(c, 1), src = x86_arg(c, 2); int n = (int)x86_arg(c, 3); uint32_t out = x86_arg(c, 4);
    stdcall_clean(c, 5);
    if (!src || !out) { c->rax = 0; return; }
    const uint8_t *s = (const uint8_t *)RT_PTR(src);
    if (n < 0) n = (int)strlen((const char *)s) + 1;
    for (int i = 0; i < n; i++) {
        uint8_t ch = s[i]; uint16_t ct = 0;
        if (info == 1U) {
            if (ch >= 'A' && ch <= 'Z') ct |= 0x0001 | 0x0100;
            if (ch >= 'a' && ch <= 'z') ct |= 0x0002 | 0x0100;
            if (ch >= '0' && ch <= '9') ct |= 0x0004;
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f') ct |= 0x0008;
            if (ch == ' ' || ch == '\t') ct |= 0x0040;
            if (ch < 0x20 || ch == 0x7F) ct |= 0x0020;
            if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F') || (ch >= 'a' && ch <= 'f')) ct |= 0x0080;
            if (ch > 0x20 && ch < 0x7F && !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))) ct |= 0x0010;
        }
        W16(out + (uint32_t)i * 2U, ct);
    }
    c->rax = 1;
}
static void w32_LCMapStringA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = x86_arg(c, 1), src = x86_arg(c, 2); int nsrc = (int)x86_arg(c, 3);
    uint32_t dst = x86_arg(c, 4); int ndst = (int)x86_arg(c, 5);
    stdcall_clean(c, 6);
    if (!src) { c->rax = 0; return; }
    const char *s = (const char *)RT_PTR(src);
    int len = (nsrc < 0) ? (int)strlen(s) + 1 : nsrc;
    if (!dst || ndst == 0) { c->rax = (uint32_t)len; return; }
    int cp = (len < ndst) ? len : ndst;
    char *d = (char *)RT_PTR(dst);
    for (int i = 0; i < cp; i++) {
        unsigned char ch = (unsigned char)s[i];
        if ((flags & 0x100U) && ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32);
        else if ((flags & 0x200U) && ch >= 'a' && ch <= 'z') ch = (unsigned char)(ch - 32);
        d[i] = (char)ch;
    }
    c->rax = (uint32_t)cp;
}
static void w32_SHGetFolderPathA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 4); stdcall_clean(c, 5);
    if (dst) {
        const char *h = getenv("HOME");
        snprintf((char *)RT_PTR(dst), 260, "%s", (h && h[0]) ? h : "/tmp");
    }
    c->rax = 0; /* S_OK */
}
static void w32_SHCreateDirectoryExA(CPU64 *c, void *ud) {
    (void)ud;
    const char *raw = x86_cstr(x86_arg(c, 1)); stdcall_clean(c, 3);
    if (raw && raw[0]) {
        char p[1024]; w32_norm_path(raw, p, sizeof(p));
        mkdir(p, 0755);
    }
    c->rax = 0;
}
static void w32_ExpandEnvironmentStringsA(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0)); uint32_t dst = x86_arg(c, 1), cap = x86_arg(c, 2);
    stdcall_clean(c, 3);
    if (!s) s = "";
    size_t len = strlen(s) + 1;
    if (dst && cap > 0) snprintf((char *)RT_PTR(dst), cap, "%s", s);
    c->rax = (uint32_t)len;
}
static void w32_FatalAppExitA(CPU64 *c, void *ud) {
    (void)ud;
    const char *msg = x86_cstr(x86_arg(c, 1)); stdcall_clean(c, 2);
    fprintf(stderr, "[FatalAppExitA] %s\n", msg ? msg : "");
    c->halted = 1; c->exit_code = 1;
}
static void w32_GetConsoleOutputCP(CPU64 *c, void *ud) { (void)ud; c->rax = 65001U; }
static void w32_GetUserDefaultLangID(CPU64 *c, void *ud) { (void)ud; c->rax = 0x0409U; }
static void w32_GetUserGeoID(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 244U; }
static void w32_SetThreadExecutionState(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 0x80000000U; }
static void w32_VerSetConditionMask(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lo = x86_arg(c, 0), hi = x86_arg(c, 1); stdcall_clean(c, 4);
    c->rax = lo; c->rdx = hi;
}
static void w32_DirectInput8Create(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 3); stdcall_clean(c, 5);
    if (out) W32(out, 0);
    c->rax = 0x80004002U; /* E_NOINTERFACE -> fall back to Win32 keyboard/mouse */
}
static void w32_CryptGenRandom(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t len = x86_arg(c, 1), buf = x86_arg(c, 2); stdcall_clean(c, 3);
    if (buf && len) arc4random_buf(RT_PTR(buf), len);
    c->rax = 1;
}
static void w32_CreateDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0); stdcall_clean(c, 2);
    if (wp) { char raw[1024], p[1024]; x86_w16_to_u8(wp, raw, sizeof(raw)); w32_norm_path(raw, p, sizeof(p)); mkdir(p, 0755); }
    c->rax = 1;
}
static void w32_DeleteFileW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!wp) { c->rax = 0; return; }
    char raw[1024], p[1024]; x86_w16_to_u8(wp, raw, sizeof(raw)); w32_norm_path(raw, p, sizeof(p));
    c->rax = (unlink(p) == 0) ? 1U : 0U;
}
static void w32_GetFileAttributesW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!wp) { g_last_err32 = 2U; c->rax = 0xFFFFFFFFU; return; }
    char raw[1024], p[1024]; x86_w16_to_u8(wp, raw, sizeof(raw)); w32_norm_path(raw, p, sizeof(p));
    struct stat st;
    if (stat(p, &st) != 0) { g_last_err32 = 2U; c->rax = 0xFFFFFFFFU; return; }
    c->rax = S_ISDIR(st.st_mode) ? 0x10U : 0x80U;
}
static void w32_GetFileAttributesExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0), out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (!wp || !out) { g_last_err32 = 2U; c->rax = 0; return; }
    char raw[1024], p[1024]; x86_w16_to_u8(wp, raw, sizeof(raw)); w32_norm_path(raw, p, sizeof(p));
    struct stat st;
    if (stat(p, &st) != 0) { g_last_err32 = 2U; c->rax = 0; return; }
    memset(RT_PTR(out), 0, 36);
    W32(out + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
    w32_write_ft(out + 4, st.st_ctime); w32_write_ft(out + 12, st.st_atime); w32_write_ft(out + 20, st.st_mtime);
    W32(out + 28, (uint32_t)((uint64_t)st.st_size >> 32)); W32(out + 32, (uint32_t)st.st_size);
    c->rax = 1;
}
static void w32_GetFullPathNameW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0), cap = x86_arg(c, 1), out = x86_arg(c, 2), pp = x86_arg(c, 3);
    stdcall_clean(c, 4);
    char raw[1024], p[1024], winp[1024];
    x86_w16_to_u8(wp, raw, sizeof(raw)); w32_norm_path(raw, p, sizeof(p));
    char cwd[512] = "/";
    if (p[0] != '/') { (void)getcwd(cwd, sizeof(cwd)); char full[1024]; snprintf(full, sizeof(full), "%s/%s", cwd, p); w32_to_winpath(full, winp, sizeof(winp)); }
    else w32_to_winpath(p, winp, sizeof(winp));
    size_t n = strlen(winp);
    if (out && cap > 0) {
        size_t cp = (n < cap - 1) ? n : (size_t)(cap - 1);
        for (size_t i = 0; i < cp; i++) W16(out + (uint32_t)i * 2U, (uint16_t)(unsigned char)winp[i]);
        W16(out + (uint32_t)cp * 2U, 0);
        if (pp) { const char *sl = strrchr(winp, '\\'); W32(pp, sl ? out + (uint32_t)((sl + 1 - winp) * 2) : out); }
    }
    c->rax = (uint32_t)n;
}
static void w32_MoveFileExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t w1 = x86_arg(c, 0), w2 = x86_arg(c, 1); stdcall_clean(c, 3);
    char r1[1024], r2[1024], p1[1024], p2[1024];
    x86_w16_to_u8(w1, r1, sizeof(r1)); x86_w16_to_u8(w2, r2, sizeof(r2));
    w32_norm_path(r1, p1, sizeof(p1)); w32_norm_path(r2, p2, sizeof(p2));
    c->rax = (rename(p1, p2) == 0) ? 1U : 0U;
}
static void w32_GetTempPathA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cap = x86_arg(c, 0), buf = x86_arg(c, 1); stdcall_clean(c, 2);
    const char *tp = "C:\\tmp\\";
    if (buf && cap > strlen(tp)) strcpy((char *)RT_PTR(buf), tp);
    c->rax = (uint32_t)strlen(tp);
}
static void w32_GetSystemDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t buf = x86_arg(c, 0), cap = x86_arg(c, 1); stdcall_clean(c, 2);
    const char *sd = "C:\\Windows\\System32";
    if (buf && cap > strlen(sd)) strcpy((char *)RT_PTR(buf), sd);
    c->rax = (uint32_t)strlen(sd);
}
static void w32_GetShortLongPathA(CPU64 *c, void *ud) {
    (void)ud;
    const char *src = x86_cstr(x86_arg(c, 0)); uint32_t dst = x86_arg(c, 1), cap = x86_arg(c, 2);
    stdcall_clean(c, 3);
    if (!src) src = "";
    size_t n = strlen(src);
    if (dst && cap > 0) snprintf((char *)RT_PTR(dst), cap, "%s", src);
    c->rax = (uint32_t)n;
}
static void w32_lstrcatA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t dst = x86_arg(c, 0), src = x86_arg(c, 1); stdcall_clean(c, 2);
    if (dst && src) strcat((char *)RT_PTR(dst), (const char *)RT_PTR(src));
    c->rax = dst;
}
static void w32_GetSystemTime(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t st = x86_arg(c, 0); stdcall_clean(c, 1);
    if (st) {
        time_t now = time(NULL); struct tm gm; gmtime_r(&now, &gm);
        W16(st + 0, (uint16_t)(gm.tm_year + 1900)); W16(st + 2, (uint16_t)(gm.tm_mon + 1));
        W16(st + 4, (uint16_t)gm.tm_wday); W16(st + 6, (uint16_t)gm.tm_mday);
        W16(st + 8, (uint16_t)gm.tm_hour); W16(st + 10, (uint16_t)gm.tm_min);
        W16(st + 12, (uint16_t)gm.tm_sec); W16(st + 14, 0);
    }
}
static void w32_SwitchToThread(CPU64 *c, void *ud) { (void)ud; sched_yield(); c->rax = 1; }
static void w32_ExitThread(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t code = x86_arg(c, 0); stdcall_clean(c, 1);
    c->exit_code = (int)(int32_t)code;
    c->halted = 1;
}
static void w32_FreeLibraryAndExitThread(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t code = x86_arg(c, 1); stdcall_clean(c, 2);
    c->exit_code = (int)(int32_t)code;
    c->halted = 1;
}
static void w32_InitializeSListHead(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!p) return;
    pthread_mutex_lock(&g_slist32_mu);
    W32(p, 0); W32(p + 4, 0);
    pthread_mutex_unlock(&g_slist32_mu);
}
static void w32_InterlockedPushEntrySList(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), e = x86_arg(c, 1); stdcall_clean(c, 2);
    if (!h || !e) { c->rax = 0; return; }
    pthread_mutex_lock(&g_slist32_mu);
    uint32_t prev = R32(h); W32(e, prev); W32(h, e); W16(h + 4, (uint16_t)(R16(h + 4) + 1U));
    pthread_mutex_unlock(&g_slist32_mu);
    c->rax = prev;
}
static void w32_InterlockedPopEntrySList(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!h) { c->rax = 0; return; }
    pthread_mutex_lock(&g_slist32_mu);
    uint32_t head = R32(h);
    if (head) { W32(h, R32(head)); uint16_t d = R16(h + 4); if (d) W16(h + 4, (uint16_t)(d - 1U)); }
    pthread_mutex_unlock(&g_slist32_mu);
    c->rax = head;
}
static void w32_InterlockedFlushSList(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!h) { c->rax = 0; return; }
    pthread_mutex_lock(&g_slist32_mu);
    uint32_t head = R32(h); W32(h, 0); W16(h + 4, 0);
    pthread_mutex_unlock(&g_slist32_mu);
    c->rax = head;
}
static void w32_QueryDepthSList(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!h) { c->rax = 0U; return; }
    pthread_mutex_lock(&g_slist32_mu);
    uint32_t d = R16(h + 4);
    pthread_mutex_unlock(&g_slist32_mu);
    c->rax = d;
}
static void w32_ret0_7(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 7); c->rax = 0; }
static void w32_cdecl_empty_str(CPU64 *c, void *ud) {
    (void)ud;
    static uint32_t s_empty = 0;
    if (!s_empty) { s_empty = rt_alloc32(4); W8(s_empty, 0); }
    c->rax = s_empty;
}
static void w32_ret_neg1_1_fn(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 0xFFFFFFFFU; }
static void w32_ret_neg1_2_fn(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 0xFFFFFFFFU; }
static void w32_FT_Init_FreeType(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 0);
    if (out) W32(out, rt_alloc32(64));
    c->rax = 0;
}
static void w32_cdecl_ret1(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void w32_DirectSoundCreate8(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 3);
    if (out) W32(out, 0);
    c->rax = 0x88780078U; /* DSERR_NODRIVER */
}
static void w32_xinput_2(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 0x48FU; /* ERROR_DEVICE_NOT_CONNECTED */ }
static void w32_xinput_3(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 3); c->rax = 0x48FU; }
static void w32_ret1_0(CPU64 *c, void *ud)  { (void)ud; c->rax = 1; }
static void w32_ret_neg1_3(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 3); c->rax = 0xFFFFFFFFU; }
static void w32_ret_neg1_4(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 4); c->rax = 0xFFFFFFFFU; }
static void w32_ret_e_fail_5(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 5); c->rax = 0x80004005U; }
static void w32_inet_addr(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = s ? (uint32_t)inet_addr(s) : 0xFFFFFFFFU;
}
static uint32_t g_steam32_inst_va = 0;
static void s32_SteamAPI_GetSteamInstallPath(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_steam32_inst_va) {
        g_steam32_inst_va = rt_alloc32(256);
        const char *h = getenv("HOME");
        snprintf((char *)RT_PTR(g_steam32_inst_va), 256, "%s/Library/Application Support/Steam", h ? h : "/tmp");
    }
    c->rax = g_steam32_inst_va;
}
static void w32_GetProcessHeap(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = 0x11110000U;
}
static void w32_HeapAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sz = x86_arg(c, 2);
    stdcall_clean(c, 3);
    c->rax = heap32_alloc(sz);
}
static void w32_HeapReAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t oldp = x86_arg(c, 2), sz = x86_arg(c, 3);
    stdcall_clean(c, 4);
    c->rax = heap32_realloc(oldp, sz);
}
static void w32_HeapFree(CPU64 *c, void *ud) {
    (void)ud;
    stdcall_clean(c, 3);
    c->rax = 1;
}
static void w32_VirtualAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sz = x86_arg(c, 1);
    stdcall_clean(c, 4);
    c->rax = rt_alloc32(sz ? sz : 4096U);
}
static void w32_VirtualFree(CPU64 *c, void *ud) {
    (void)ud;
    stdcall_clean(c, 3);
    c->rax = 1;
}
static void w32_GetLastError(CPU64 *c, void *ud) { (void)ud; c->rax = g_last_err32; }
static void w32_SetLastError(CPU64 *c, void *ud) {
    (void)ud;
    g_last_err32 = x86_arg(c, 0);
    stdcall_clean(c, 1);
}
static void w32_GetCurrentProcessId(CPU64 *c, void *ud) { (void)ud; c->rax = (uint32_t)getpid(); }
static void w32_GetCurrentThreadId(CPU64 *c, void *ud)  { (void)ud; c->rax = w32_cur_tid(); }
static void w32_GetTickCount(CPU64 *c, void *ud) {
    (void)ud;
    struct timeval tv; gettimeofday(&tv, NULL);
    c->rax = (uint32_t)(tv.tv_sec * 1000ULL + tv.tv_usec / 1000ULL);
}
static void w32_QueryPerformanceCounter(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0);
    stdcall_clean(c, 1);
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    if (p) W64(p, ns);
    c->rax = 1;
}
static void w32_QueryPerformanceFrequency(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0);
    stdcall_clean(c, 1);
    if (p) W64(p, 1000000000ULL);
    c->rax = 1;
}
static void w32_Sleep(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ms = x86_arg(c, 0);
    stdcall_clean(c, 1);
    if (ms) usleep(ms * 1000U);
    else sched_yield();
}
static uint32_t w32_find_mod_or_sys(const char *nm) {
    if (!nm || !nm[0]) return (uint32_t)rt_find_module_base(NULL);
    const char *base = nm;
    for (const char *p = nm; *p; p++) if (*p == '\\' || *p == '/') base = p + 1;
    uint32_t b = (uint32_t)rt_find_module_base(base);
    if (!b && !strchr(base, '.')) {
        char with_dll[256];
        snprintf(with_dll, sizeof(with_dll), "%s.dll", base);
        b = (uint32_t)rt_find_module_base(with_dll);
    }
    if (b) return b;
    static const char *const k_sys[] = {
        "kernel32", "ntdll", "user32", "gdi32", "advapi32", "d3d9", "d3dx",
        "steam_api", "msvc", "ws2_32", "wsock32", "shell32", "ole32", "oleaut32",
        "winmm", "xinput", "dinput", "dsound", "opengl32", "imm32", "shlwapi",
        "comctl32", "version", "dbghelp", "wininet", "crypt32", "rpcrt4",
        "iphlpapi", "setupapi", "psapi", "uxtheme", "dwmapi", "msacm32", "sdl2"
    };
    for (size_t i = 0; i < sizeof(k_sys) / sizeof(k_sys[0]); i++) {
        if (strncasecmp(base, k_sys[i], strlen(k_sys[i])) == 0) return 0x76000000U;
    }
    return 0;
}
static void w32_GetModuleHandleA(CPU64 *c, void *ud) {
    (void)ud;
    const char *nm = x86_cstr(x86_arg(c, 0));
    stdcall_clean(c, 1);
    c->rax = w32_find_mod_or_sys(nm);
}
static void w32_TlsAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = __atomic_fetch_add(&g_tls32_next, 1U, __ATOMIC_RELAXED);
    c->rax = (idx < TLS32_MAX) ? idx : 0xFFFFFFFFU;
}
static void w32_TlsGetValue(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = x86_arg(c, 0);
    stdcall_clean(c, 1);
    c->rax = (idx < TLS32_MAX) ? g_tls32[idx] : 0;
}
static void w32_TlsSetValue(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = x86_arg(c, 0), val = x86_arg(c, 1);
    stdcall_clean(c, 2);
    if (idx < TLS32_MAX) g_tls32[idx] = val;
    c->rax = (idx < TLS32_MAX) ? 1 : 0;
}
static void w32_TlsFree(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 1; }
static Cs32Entry *w32_cs_entry_locked(uint32_t idx, int alloc_page) {
    if (idx >= CS32_MAX) return NULL;
    uint32_t pg = idx >> CS32_PAGE_SHIFT;
    uint32_t off = idx & (CS32_PAGE_SZ - 1U);
    if (!g_cs32_pages[pg]) {
        if (!alloc_page) return NULL;
        g_cs32_pages[pg] = (Cs32Entry *)calloc(CS32_PAGE_SZ, sizeof(Cs32Entry));
        if (!g_cs32_pages[pg]) return NULL;
    }
    return &g_cs32_pages[pg][off];
}
static pthread_mutex_t *w32_cs_get_impl(uint32_t cs_va, int force_init) {
    if (!cs_va) return NULL;
    pthread_mutex_lock(&g_cs32_alloc_mu);
    uint32_t tag = force_init ? 0U : R32(cs_va + 16U);
    if ((tag & 0xFFFF0000U) == CS32_TAG) {
        Cs32Entry *e = w32_cs_entry_locked(tag & 0xFFFFU, 0);
        if (e && e->inited) {
            pthread_mutex_unlock(&g_cs32_alloc_mu);
            return &e->mu;
        }
    }
    uint32_t idx;
    if (g_cs32_free_top > 0) {
        idx = g_cs32_free[--g_cs32_free_top];
    } else {
        idx = g_cs32_next;
        if (idx >= CS32_MAX) { pthread_mutex_unlock(&g_cs32_alloc_mu); return NULL; }
        g_cs32_next++;
    }
    Cs32Entry *e = w32_cs_entry_locked(idx, 1);
    if (!e) { pthread_mutex_unlock(&g_cs32_alloc_mu); return NULL; }
    if (!e->inited) {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&e->mu, &attr);
        pthread_mutexattr_destroy(&attr);
        e->inited = 1;
    }
    W32(cs_va + 16U, CS32_TAG | idx);
    pthread_mutex_unlock(&g_cs32_alloc_mu);
    return &e->mu;
}
static pthread_mutex_t *w32_cs_get(uint32_t cs_va) { return w32_cs_get_impl(cs_va, 0); }
static void w32_InitCs(CPU64 *c, void *ud)  { (void)ud; uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1); (void)w32_cs_get_impl(p, 1); }
static void w32_CsSpin(CPU64 *c, void *ud)  { (void)ud; uint32_t p = x86_arg(c, 0); stdcall_clean(c, 2); (void)w32_cs_get_impl(p, 1); c->rax = 1; }
static void w32_CsEx(CPU64 *c, void *ud)    { (void)ud; uint32_t p = x86_arg(c, 0); stdcall_clean(c, 3); (void)w32_cs_get_impl(p, 1); c->rax = 1; }
static void w32_EnterCs(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    pthread_mutex_t *m = w32_cs_get(p);
    if (m) pthread_mutex_lock(m);
}
static void w32_TryEnterCs(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    pthread_mutex_t *m = w32_cs_get(p);
    c->rax = (m && pthread_mutex_trylock(m) == 0) ? 1U : 0U;
}
static void w32_LeaveCs(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!p) return;
    pthread_mutex_lock(&g_cs32_alloc_mu);
    uint32_t tag = R32(p + 16U);
    Cs32Entry *e = ((tag & 0xFFFF0000U) == CS32_TAG) ? w32_cs_entry_locked(tag & 0xFFFFU, 0) : NULL;
    pthread_mutex_t *m = (e && e->inited) ? &e->mu : NULL;
    pthread_mutex_unlock(&g_cs32_alloc_mu);
    if (m) pthread_mutex_unlock(m);
}
static void w32_DeleteCs(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!p) return;
    pthread_mutex_lock(&g_cs32_alloc_mu);
    uint32_t tag = R32(p + 16U);
    if ((tag & 0xFFFF0000U) == CS32_TAG) {
        uint32_t idx = tag & 0xFFFFU;
        Cs32Entry *e = w32_cs_entry_locked(idx, 0);
        if (e && e->inited) {
            if (g_cs32_free_top == g_cs32_free_cap) {
                uint32_t ncap = g_cs32_free_cap ? g_cs32_free_cap * 2U : 256U;
                uint32_t *nf = (uint32_t *)realloc(g_cs32_free, (size_t)ncap * sizeof(uint32_t));
                if (nf) { g_cs32_free = nf; g_cs32_free_cap = ncap; }
            }
            if (g_cs32_free_top < g_cs32_free_cap) g_cs32_free[g_cs32_free_top++] = idx;
        }
    }
    W32(p + 16U, 0U);
    pthread_mutex_unlock(&g_cs32_alloc_mu);
}

static void w32_GetSystemTimeAsFileTime(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0);
    stdcall_clean(c, 1);
    struct timeval tv; gettimeofday(&tv, NULL);
    uint64_t ft = ((uint64_t)tv.tv_sec + 11644473600ULL) * 10000000ULL + (uint64_t)tv.tv_usec * 10ULL;
    if (p) W64(p, ft);
}
static void w32_IsProcessorFeaturePresent(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t feat = x86_arg(c, 0);
    stdcall_clean(c, 1);
    c->rax = (feat == 6 || feat == 10 || feat == 12 || feat == 17) ? 1U : 0U; /* SSE/SSE2/NX/XSAVE */
}
static void w32_FlsAlloc(CPU64 *c, void *ud) {
    (void)ud;
    stdcall_clean(c, 1);
    uint32_t idx = __atomic_fetch_add(&g_tls32_next, 1U, __ATOMIC_RELAXED);
    c->rax = (idx < TLS32_MAX) ? idx : 0xFFFFFFFFU;
}
static void w32_HeapCreate(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 3); c->rax = 0x11110000U; }
static void w32_HeapDestroy(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 1; }
static void w32_HeapSize(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ptr = x86_arg(c, 2);
    stdcall_clean(c, 3);
    c->rax = heap32_size(ptr, NULL);
}
static void w32_VirtualProtect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p_old = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (p_old) W32(p_old, 0x40U /* PAGE_EXECUTE_READWRITE */);
    c->rax = 1;
}
static void w32_VirtualQuery(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t addr = x86_arg(c, 0), buf = x86_arg(c, 1), len = x86_arg(c, 2);
    stdcall_clean(c, 3);
    if (buf && len >= 28) {
        memset(RT_PTR(buf), 0, 28);
        W32(buf + 0, addr & ~0xFFFU);
        W32(buf + 4, addr & ~0xFFFU);
        W32(buf + 8, 0x04U);
        W32(buf + 12, 0x10000U);
        W32(buf + 16, 0x1000U /* MEM_COMMIT */);
        W32(buf + 20, 0x04U /* PAGE_READWRITE */);
        W32(buf + 24, 0x20000U /* MEM_PRIVATE */);
        c->rax = 28;
    } else c->rax = 0;
}
static size_t w32_w16_to_u8(uint32_t wp, char *out, size_t cap) {
    if (!wp || !cap) { if (cap) out[0] = '\0'; return 0; }
    const uint16_t *s = (const uint16_t *)RT_PTR(wp);
    size_t i = 0;
    while (s[i] && i + 1 < cap) { out[i] = (char)(s[i] & 0x7F); i++; }
    out[i] = '\0';
    return i;
}
static void w32_GetModuleHandleW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0);
    stdcall_clean(c, 1);
    if (!wp) { c->rax = (uint32_t)rt_find_module_base(NULL); return; }
    char name[256]; w32_w16_to_u8(wp, name, sizeof(name));
    c->rax = w32_find_mod_or_sys(name);
}
static uint32_t w32_find_mod_by_addr(uint32_t addr) {
    if (!addr) return 0;
    for (size_t i = 0; i < g_rt_module_count; i++) {
        uint64_t lo = g_rt_modules[i].map_addr;
        uint64_t hi = lo + g_rt_modules[i].mem_size;
        if ((uint64_t)addr >= lo && (uint64_t)addr < hi) return (uint32_t)lo;
    }
    return 0;
}
static void w32_GetModuleHandleExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = x86_arg(c, 0), nm = x86_arg(c, 1), out = x86_arg(c, 2);
    stdcall_clean(c, 3);
    uint32_t base = (flags & 4U /* FROM_ADDRESS */) ? w32_find_mod_by_addr(nm) : w32_find_mod_or_sys(nm ? x86_cstr(nm) : NULL);
    if (out) W32(out, base);
    if (!base) g_last_err32 = 126U;
    c->rax = base ? 1U : 0U;
}
static void w32_GetModuleHandleExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = x86_arg(c, 0), wp = x86_arg(c, 1), out = x86_arg(c, 2);
    stdcall_clean(c, 3);
    uint32_t base = 0;
    if (flags & 4U /* FROM_ADDRESS */) base = w32_find_mod_by_addr(wp);
    else if (!wp) base = (uint32_t)rt_find_module_base(NULL);
    else { char nm[256]; x86_w16_to_u8(wp, nm, sizeof(nm)); base = w32_find_mod_or_sys(nm); }
    if (out) W32(out, base);
    if (!base) g_last_err32 = 126U;
    c->rax = base ? 1U : 0U;
}
static uint32_t w32_load_mod_by_name(const char *nm) {
    return w32_find_mod_or_sys(nm);
}
static void w32_LoadLibraryA(CPU64 *c, void *ud) {
    (void)ud;
    const char *nm = x86_cstr(x86_arg(c, 0));
    stdcall_clean(c, 1);
    c->rax = w32_load_mod_by_name(nm);
}
static void w32_LoadLibraryW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0);
    stdcall_clean(c, 1);
    char nm[256]; w32_w16_to_u8(wp, nm, sizeof(nm));
    c->rax = w32_load_mod_by_name(nm);
}
static void w32_LoadLibraryExA(CPU64 *c, void *ud) {
    (void)ud;
    const char *nm = x86_cstr(x86_arg(c, 0));
    stdcall_clean(c, 3);
    c->rax = w32_load_mod_by_name(nm);
}
static void w32_LoadLibraryExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t wp = x86_arg(c, 0);
    stdcall_clean(c, 3);
    char nm[256]; w32_w16_to_u8(wp, nm, sizeof(nm));
    c->rax = w32_load_mod_by_name(nm);
}
static void w32_GetProcAddress(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t mod = x86_arg(c, 0), np = x86_arg(c, 1);
    stdcall_clean(c, 2);
    char ord_buf[16];
    const char *name = (np < 0x10000U) ? (snprintf(ord_buf, sizeof(ord_buf), "#%u", np), ord_buf) : x86_cstr(np);
    if (!name || !name[0]) { c->rax = 0; return; }
    uint64_t a = mod ? rt_lookup_export_in_module((uint64_t)mod, name) : 0;
    if (!a && mod) {
        for (size_t i = 0; i < g_rt_module_count; i++) {
            if ((uint32_t)g_rt_modules[i].map_addr == mod && g_rt_modules[i].name) {
                char qual[320];
                const char *bn = g_rt_modules[i].name;
                for (const char *q = bn; *q; q++) if (*q == '/' || *q == '\\') bn = q + 1;
                size_t k = 0;
                for (; bn[k] && k < 120; k++) qual[k] = (char)tolower((unsigned char)bn[k]);
                snprintf(qual + k, sizeof(qual) - k, "!%s", name);
                void *sud = NULL;
                RTShimFn fn = rt_find_shim(qual, &sud);
                if (fn) { a = rt_alloc_dynamic_thunk(qual, fn, sud); break; }
                break;
            }
        }
    }
    if (!a && np >= 0x10000U) a = rt_lookup_export(name);
    if (!a) {
        void *sud = NULL;
        RTShimFn fn = rt_find_shim(name, &sud);
        if (fn) a = rt_alloc_dynamic_thunk(name, fn, sud);
    }
    c->rax = (uint32_t)a;
}
static void w32_to_win_path(const char *unix_p, char *out, size_t cap) {
    if (!cap) return;
    size_t k = 0;
    if (unix_p && unix_p[0] == '/' && k + 2 < cap) { out[k++] = 'C'; out[k++] = ':'; }
    for (const char *p = unix_p ? unix_p : ""; *p && k + 1 < cap; p++) {
        out[k++] = (*p == '/') ? '\\' : *p;
    }
    out[k] = '\0';
}
static void w32_build_mod_path(uint32_t hmod, char *out, size_t cap) {
    const char *override = getenv("ELF64_EXE_PATH");
    if (!hmod && override && override[0]) { w32_to_win_path(override, out, cap); return; }
    char cwd[512] = "/";
    if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/");
    const char *mname = (g_rt_module_count > 0 && g_rt_modules[0].name) ? g_rt_modules[0].name : "app.exe";
    if (hmod) {
        for (size_t i = 0; i < g_rt_module_count; i++) {
            if ((uint32_t)g_rt_modules[i].map_addr == hmod && g_rt_modules[i].name) {
                mname = g_rt_modules[i].name;
                break;
            }
        }
    }
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s/%s", cwd, mname);
    w32_to_win_path(tmp, out, cap);
}
static void w32_GetModuleFileNameA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hmod = x86_arg(c, 0), buf = x86_arg(c, 1), sz = x86_arg(c, 2);
    stdcall_clean(c, 3);
    char p[1024];
    w32_build_mod_path(hmod, p, sizeof(p));
    size_t n = strlen(p);
    if (buf && sz) {
        size_t cp = (n < sz - 1) ? n : (sz - 1);
        memcpy(RT_PTR(buf), p, cp);
        ((char *)RT_PTR(buf))[cp] = '\0';
        c->rax = (uint32_t)cp;
    } else c->rax = 0;
}
static void w32_GetModuleFileNameW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hmod = x86_arg(c, 0), buf = x86_arg(c, 1), sz = x86_arg(c, 2);
    stdcall_clean(c, 3);
    char p[1024];
    w32_build_mod_path(hmod, p, sizeof(p));
    size_t n = strlen(p);
    if (buf && sz) {
        size_t cp = (n < sz - 1) ? n : (sz - 1);
        uint16_t *w = (uint16_t *)RT_PTR(buf);
        for (size_t i = 0; i < cp; i++) w[i] = (uint8_t)p[i];
        w[cp] = 0;
        c->rax = (uint32_t)cp;
    } else c->rax = 0;
}
static uint32_t g_cmdline32_a = 0, g_cmdline32_w = 0;
static void w32_build_cmdline(char *out, size_t cap) {
    const char *env_cl = getenv("ELF64_CMDLINE");
    if (env_cl && env_cl[0]) { snprintf(out, cap, "%s", env_cl); return; }
    char exe[512];
    w32_build_mod_path(0, exe, sizeof(exe));
    size_t pos = (size_t)snprintf(out, cap, "\"%s\"", exe);
    for (int i = 1; i < g_rt_argc && g_rt_argv && g_rt_argv[i] && pos + 4 < cap; i++) {
        const char *a = g_rt_argv[i];
        int need_q = (strchr(a, ' ') != NULL || strchr(a, '\t') != NULL);
        pos += (size_t)snprintf(out + pos, cap - pos, need_q ? " \"%s\"" : " %s", a);
    }
}
static void w32_GetCommandLineA(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_cmdline32_a) {
        char cl[2048];
        w32_build_cmdline(cl, sizeof(cl));
        g_cmdline32_a = rt_alloc32(strlen(cl) + 1);
        strcpy((char *)RT_PTR(g_cmdline32_a), cl);
    }
    c->rax = g_cmdline32_a;
}
static void w32_GetCommandLineW(CPU64 *c, void *ud) {
    (void)ud;
    if (!g_cmdline32_w) {
        char cl[2048];
        w32_build_cmdline(cl, sizeof(cl));
        size_t n = strlen(cl);
        g_cmdline32_w = rt_alloc32((n + 1) * 2U);
        uint16_t *w = (uint16_t *)RT_PTR(g_cmdline32_w);
        for (size_t i = 0; i <= n; i++) w[i] = (uint8_t)cl[i];
    }
    c->rax = g_cmdline32_w;
}
static void w32_GetEnvironmentStrings(CPU64 *c, void *ud) {
    (void)ud;
    size_t total = 2;
    if (environ) for (char **ep = environ; *ep; ep++) total += strlen(*ep) + 1;
    uint32_t blk = rt_alloc32(total + 4);
    char *dst = (char *)RT_PTR(blk);
    size_t pos = 0;
    if (environ) {
        for (char **ep = environ; *ep; ep++) {
            size_t n = strlen(*ep);
            memcpy(dst + pos, *ep, n + 1);
            pos += n + 1;
        }
    }
    dst[pos] = '\0'; dst[pos + 1] = '\0';
    c->rax = blk;
}
static void w32_GetEnvironmentStringsW(CPU64 *c, void *ud) {
    (void)ud;
    size_t total = 2;
    if (environ) for (char **ep = environ; *ep; ep++) total += strlen(*ep) + 1;
    uint32_t blk = rt_alloc32((total + 4) * 2U);
    uint16_t *dst = (uint16_t *)RT_PTR(blk);
    size_t pos = 0;
    if (environ) {
        for (char **ep = environ; *ep; ep++) {
            for (const char *p = *ep; *p; p++) dst[pos++] = (uint8_t)*p;
            dst[pos++] = 0;
        }
    }
    dst[pos++] = 0; dst[pos] = 0;
    c->rax = blk;
}
static void w32_GetStartupInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 0);
    stdcall_clean(c, 1);
    if (lp) { memset(RT_PTR(lp), 0, 68); W32(lp, 68U); }
}
static void w32_GetFileType(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0);
    stdcall_clean(c, 1);
    c->rax = (h <= 2U) ? 2U /* FILE_TYPE_CHAR */ : 1U /* FILE_TYPE_DISK */;
}
static void w32_GetACP(CPU64 *c, void *ud) { (void)ud; c->rax = 65001U; }
static void w32_GetCPInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 1);
    stdcall_clean(c, 2);
    if (lp) { memset(RT_PTR(lp), 0, 20); W32(lp, 1U); ((uint8_t *)RT_PTR(lp))[4] = '?'; }
    c->rax = 1;
}
static void w32_MultiByteToWideChar(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cp = x86_arg(c, 0), src_p = x86_arg(c, 2); int cb = (int)(int32_t)x86_arg(c, 3);
    uint32_t dst_p = x86_arg(c, 4); int cch = (int)(int32_t)x86_arg(c, 5);
    stdcall_clean(c, 6);
    if (!src_p) { c->rax = 0; return; }
    const uint8_t *s = (const uint8_t *)RT_PTR(src_p);
    int n = (cb < 0) ? (int)strlen((const char *)s) + 1 : cb;
    if (cp == 65001U || cp == 0U || cp == 3U) {
        uint16_t *d = (dst_p && cch > 0) ? (uint16_t *)RT_PTR(dst_p) : NULL;
        int out = 0, i = 0;
        while (i < n) {
            uint8_t b0 = s[i++];
            uint32_t u = b0;
            if (b0 >= 0x80U) {
                if ((b0 & 0xE0U) == 0xC0U && i < n && (s[i] & 0xC0U) == 0x80U) {
                    u = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(s[i++] & 0x3FU);
                } else if ((b0 & 0xF0U) == 0xE0U && i + 1 < n && (s[i] & 0xC0U) == 0x80U && (s[i + 1] & 0xC0U) == 0x80U) {
                    u = ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(s[i] & 0x3FU) << 6) | (uint32_t)(s[i + 1] & 0x3FU);
                    i += 2;
                } else if ((b0 & 0xF8U) == 0xF0U && i + 2 < n && (s[i] & 0xC0U) == 0x80U &&
                           (s[i + 1] & 0xC0U) == 0x80U && (s[i + 2] & 0xC0U) == 0x80U) {
                    u = ((uint32_t)(b0 & 0x07U) << 18) | ((uint32_t)(s[i] & 0x3FU) << 12) |
                        ((uint32_t)(s[i + 1] & 0x3FU) << 6) | (uint32_t)(s[i + 2] & 0x3FU);
                    i += 3;
                } else {
                    u = 0xFFFDU;
                }
            }
            if (u <= 0xFFFFU) {
                if (d) { if (out >= cch) { g_last_err32 = 122U; c->rax = 0; return; } d[out] = (uint16_t)u; }
                out++;
            } else if (u <= 0x10FFFFU) {
                u -= 0x10000U;
                if (d) {
                    if (out + 1 >= cch) { g_last_err32 = 122U; c->rax = 0; return; }
                    d[out] = (uint16_t)(0xD800U + (u >> 10));
                    d[out + 1] = (uint16_t)(0xDC00U + (u & 0x3FFU));
                }
                out += 2;
            }
        }
        c->rax = (uint32_t)out;
        return;
    }
    if (!dst_p || cch == 0) { c->rax = (uint32_t)n; return; }
    if (cch < n) { g_last_err32 = 122U; c->rax = 0; return; }
    uint16_t *d = (uint16_t *)RT_PTR(dst_p);
    for (int i = 0; i < n; i++) d[i] = s[i];
    c->rax = (uint32_t)n;
}
static void w32_WideCharToMultiByte(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cp = x86_arg(c, 0), src_p = x86_arg(c, 2); int cch = (int)(int32_t)x86_arg(c, 3);
    uint32_t dst_p = x86_arg(c, 4); int cb = (int)(int32_t)x86_arg(c, 5);
    stdcall_clean(c, 8);
    if (!src_p) { c->rax = 0; return; }
    const uint16_t *s = (const uint16_t *)RT_PTR(src_p);
    int n = 0;
    if (cch < 0) { while (s[n]) n++; n++; } else n = cch;
    if (cp == 65001U || cp == 0U || cp == 3U) {
        uint8_t *d = (dst_p && cb > 0) ? (uint8_t *)RT_PTR(dst_p) : NULL;
        int out = 0, i = 0;
        while (i < n) {
            uint32_t u = s[i++];
            if (u >= 0xD800U && u <= 0xDBFFU && i < n && s[i] >= 0xDC00U && s[i] <= 0xDFFFU) {
                u = 0x10000U + (((u - 0xD800U) << 10) | ((uint32_t)s[i++] - 0xDC00U));
            }
            if (u < 0x80U) {
                if (d) { if (out >= cb) { g_last_err32 = 122U; c->rax = 0; return; } d[out] = (uint8_t)u; }
                out += 1;
            } else if (u < 0x800U) {
                if (d) {
                    if (out + 1 >= cb) { g_last_err32 = 122U; c->rax = 0; return; }
                    d[out] = (uint8_t)(0xC0U | (u >> 6));
                    d[out + 1] = (uint8_t)(0x80U | (u & 0x3FU));
                }
                out += 2;
            } else if (u < 0x10000U) {
                if (d) {
                    if (out + 2 >= cb) { g_last_err32 = 122U; c->rax = 0; return; }
                    d[out] = (uint8_t)(0xE0U | (u >> 12));
                    d[out + 1] = (uint8_t)(0x80U | ((u >> 6) & 0x3FU));
                    d[out + 2] = (uint8_t)(0x80U | (u & 0x3FU));
                }
                out += 3;
            } else {
                if (d) {
                    if (out + 3 >= cb) { g_last_err32 = 122U; c->rax = 0; return; }
                    d[out] = (uint8_t)(0xF0U | (u >> 18));
                    d[out + 1] = (uint8_t)(0x80U | ((u >> 12) & 0x3FU));
                    d[out + 2] = (uint8_t)(0x80U | ((u >> 6) & 0x3FU));
                    d[out + 3] = (uint8_t)(0x80U | (u & 0x3FU));
                }
                out += 4;
            }
        }
        c->rax = (uint32_t)out;
        return;
    }
    if (!dst_p || cb == 0) { c->rax = (uint32_t)n; return; }
    if (cb < n) { g_last_err32 = 122U; c->rax = 0; return; }
    uint8_t *d = (uint8_t *)RT_PTR(dst_p);
    for (int i = 0; i < n; i++) d[i] = (uint8_t)(s[i] < 128 ? s[i] : '?');
    c->rax = (uint32_t)n;
}
static void w32_GetStringTypeW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t src_p = x86_arg(c, 1); int cch = (int)(int32_t)x86_arg(c, 2);
    uint32_t out_p = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (!src_p || !out_p) { c->rax = 0; return; }
    const uint16_t *s = (const uint16_t *)RT_PTR(src_p);
    uint16_t *d = (uint16_t *)RT_PTR(out_p);
    int n = (cch < 0) ? 0 : cch;
    if (cch < 0) { while (s[n]) n++; n++; }
    for (int i = 0; i < n; i++) {
        uint16_t ch = s[i], t = 0;
        if (ch < 128) {
            if (isupper(ch)) t |= 0x0001;
            if (islower(ch)) t |= 0x0002;
            if (isdigit(ch)) t |= 0x0004;
            if (isspace(ch)) t |= 0x0008;
            if (ispunct(ch)) t |= 0x0010;
            if (iscntrl(ch)) t |= 0x0020;
            if (ch == ' ' || ch == '\t') t |= 0x0040;
            if (isxdigit(ch)) t |= 0x0080;
            if (isalpha(ch)) t |= 0x0100;
        }
        d[i] = t;
    }
    c->rax = 1;
}
static void w32_EncodePointer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0);
    stdcall_clean(c, 1);
    c->rax = p;
}
static void w32_GetCurrentProcess(CPU64 *c, void *ud) { (void)ud; c->rax = 0xFFFFFFFFU; }
static void w32_GetCurrentThread(CPU64 *c, void *ud)  { (void)ud; c->rax = 0xFFFFFFFEU; }
static void w32_TerminateProcess(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t code = x86_arg(c, 1);
    stdcall_clean(c, 2);
    c->exit_code = (int)(int32_t)code;
    c->halted = 1;
    c->rax = 1;
}
static void w32_GetSystemInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 0);
    stdcall_clean(c, 1);
    if (lp) {
        memset(RT_PTR(lp), 0, 36);
        W32(lp + 4, 4096U);
        W32(lp + 8, 0x10000U);
        W32(lp + 12, 0x7FFEFFFFU);
        W32(lp + 16, 0xFU);
        W32(lp + 20, 4U);
        W32(lp + 24, 586U);
        W32(lp + 28, 65536U);
    }
}
static void w32_GetVersion(CPU64 *c, void *ud) { (void)ud; c->rax = 0x23F00206U; }
static void w32_GetVersionEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 0);
    stdcall_clean(c, 1);
    if (lp) { W32(lp + 4, 10U); W32(lp + 8, 0U); W32(lp + 12, 19045U); W32(lp + 16, 2U); }
    c->rax = 1;
}
static void w32_OutputDebugStringA(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 0));
    stdcall_clean(c, 1);
    if (s && getenv("ELF64_TRACE")) fprintf(stderr, "[dbg32] %s", s);
}
static void w32_RaiseException(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t code = x86_arg(c, 0), flags = x86_arg(c, 1);
    uint32_t nargs = x86_arg(c, 2), args_va = x86_arg(c, 3);
    uint32_t orig_ret = R32((uint32_t)c->rsp);
    uint32_t post_esp = (uint32_t)c->rsp + 4U + 4U * 4U;
    uint32_t orig_eflags = (uint32_t)((c->cf & 1) | 2 | ((c->pf & 1) << 2) | ((c->af & 1) << 4) |
                                      ((c->zf & 1) << 6) | ((c->sf & 1) << 7) | ((c->df & 1) << 10) | ((c->of & 1) << 11));
    stdcall_clean(c, 4);
    if (code == 0x406D1388U) return; /* SetThreadName */
    if (nargs > 15U) nargs = 15U;
    uint32_t er = rt_alloc32(80U);
    uint32_t ctx = rt_alloc32(716U);
    uint32_t disp = rt_alloc32(16U);
    W32(er + 0U, code);
    W32(er + 4U, flags);
    W32(er + 12U, orig_ret);
    W32(er + 16U, nargs);
    for (uint32_t i = 0; i < nargs && args_va; i++) W32(er + 20U + i * 4U, R32(args_va + i * 4U));
    /* Populate i386 CONTEXT register fields (+0x9C..+0xC4). */
    W32(ctx + 0x00U, 0x00010007U);
    W32(ctx + 0x9CU, (uint32_t)c->rdi);
    W32(ctx + 0xA0U, (uint32_t)c->rsi);
    W32(ctx + 0xA4U, (uint32_t)c->rbx);
    W32(ctx + 0xA8U, (uint32_t)c->rdx);
    W32(ctx + 0xACU, (uint32_t)c->rcx);
    W32(ctx + 0xB0U, (uint32_t)c->rax);
    W32(ctx + 0xB4U, (uint32_t)c->rbp);
    W32(ctx + 0xB8U, orig_ret);
    W32(ctx + 0xC0U, orig_eflags);
    W32(ctx + 0xC4U, post_esp);
    /* Walk 32-bit FS:[0] EXCEPTION_REGISTRATION_RECORD chain: [0]=Next, [4]=Handler. */
    uint32_t node = c->fs_base ? R32((uint32_t)c->fs_base) : 0xFFFFFFFFU;
    for (int depth = 0; depth < 64 && node && node != 0xFFFFFFFFU; depth++) {
        uint32_t next = R32(node + 0U);
        uint32_t hdl  = R32(node + 4U);
        if (hdl && rt_is_lifted_code((uint64_t)hdl)) {
            uint32_t hargs[4] = { er, node, ctx, disp };
            uint32_t d = rt_invoke_x86(c, hdl, 4, hargs);
            if (d == 0U /* ExceptionContinueExecution */) {
                c->rdi = R32(ctx + 0x9CU);
                c->rsi = R32(ctx + 0xA0U);
                c->rbx = R32(ctx + 0xA4U);
                c->rdx = R32(ctx + 0xA8U);
                c->rcx = R32(ctx + 0xACU);
                c->rax = R32(ctx + 0xB0U);
                c->rbp = R32(ctx + 0xB4U);
                uint32_t nf = R32(ctx + 0xC0U);
                c->cf = nf & 1; c->pf = (nf >> 2) & 1; c->af = (nf >> 4) & 1;
                c->zf = (nf >> 6) & 1; c->sf = (nf >> 7) & 1; c->df = (nf >> 10) & 1; c->of = (nf >> 11) & 1;
                c->rsp = R32(ctx + 0xC4U);
                c->rip = R32(ctx + 0xB8U);
                c->skip_ret_pop = 1;
                return;
            }
        }
        node = next;
    }
}
static void w32_InterlockedInc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t v = 0;
    if (p) {
        if ((p & 3U) == 0) v = __atomic_add_fetch((uint32_t *)RT_PTR(p), 1U, __ATOMIC_SEQ_CST);
        else { pthread_mutex_lock(&g_slist32_mu); v = R32(p) + 1U; W32(p, v); pthread_mutex_unlock(&g_slist32_mu); }
    }
    c->rax = v;
}
static void w32_InterlockedDec(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t v = 0;
    if (p) {
        if ((p & 3U) == 0) v = __atomic_sub_fetch((uint32_t *)RT_PTR(p), 1U, __ATOMIC_SEQ_CST);
        else { pthread_mutex_lock(&g_slist32_mu); v = R32(p) - 1U; W32(p, v); pthread_mutex_unlock(&g_slist32_mu); }
    }
    c->rax = v;
}
static void w32_InterlockedXchg(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0), nv = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t old = 0;
    if (p) {
        if ((p & 3U) == 0) old = __atomic_exchange_n((uint32_t *)RT_PTR(p), nv, __ATOMIC_SEQ_CST);
        else { pthread_mutex_lock(&g_slist32_mu); old = R32(p); W32(p, nv); pthread_mutex_unlock(&g_slist32_mu); }
    }
    c->rax = old;
}
static void w32_InterlockedCmpXchg(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0), nv = x86_arg(c, 1), cmp = x86_arg(c, 2); stdcall_clean(c, 3);
    uint32_t old = cmp;
    if (p) {
        if ((p & 3U) == 0) __atomic_compare_exchange_n((uint32_t *)RT_PTR(p), &old, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        else { pthread_mutex_lock(&g_slist32_mu); old = R32(p); if (old == cmp) W32(p, nv); pthread_mutex_unlock(&g_slist32_mu); }
    } else {
        old = 0;
    }
    c->rax = old;
}
static void w32_ret0_0(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w32_ret0_1(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 0; }
static void w32_ret1_1(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 1; }
static void w32_ret0_6(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 6); c->rax = 0; }
static void w32_ret0_9(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 9); c->rax = 0; }

/* ---- 32-bit SteamAPI (steam_api.dll cdecl + MSVC thiscall interfaces) ---- */
static uint32_t g_steam32_vt = 0;
static uint32_t g_steam32_objs[16];
static uint32_t g_steam32_persona_va = 0;
static uint32_t g_steam32_lang_va = 0;

static uint32_t steam32_get_obj(uint32_t kind);
static uint32_t steam32_kind_from_name(const char *ver);
static void steam32_thiscall_vcall(CPU64 *c, void *ud) {
    size_t slot = (size_t)(uintptr_t)ud;
    uint32_t obj = (uint32_t)c->rcx; /* MSVC 32-bit thiscall passes 'this' in ECX */
    uint32_t kind = obj ? R32(obj + 4U) : 0;
    if (kind == 0U /* SteamClient */) {
        if (slot == 0 || slot == 19 || slot == 20) { c->rax = (slot == 0) ? 1U : 0U; return; }
        if (slot == 1 || slot == 2 || slot == 21 || slot == 22) { stdcall_clean(c, 1); c->rax = (slot <= 2) ? 1U : 0U; return; }
        if (slot == 3 || slot == 4 || slot == 7 || slot == 9) {
            stdcall_clean(c, 2);
            c->rax = (slot == 9) ? steam32_get_obj(4U) : 1U;
            return;
        }
        uint32_t ver = x86_arg(c, 2);
        stdcall_clean(c, 3);
        if (slot == 5) { c->rax = steam32_get_obj(1U); return; }
        if (slot == 8) { c->rax = steam32_get_obj(2U); return; }
        if (slot == 13) { c->rax = steam32_get_obj(5U); return; }
        if (slot == 15) { c->rax = steam32_get_obj(3U); return; }
        if (slot == 17) { c->rax = steam32_get_obj(6U); return; }
        c->rax = steam32_get_obj(ver ? steam32_kind_from_name(x86_cstr(ver)) : 7U);
        return;
    }
    if (kind == 1U /* User */) {
        if (slot == 0 || slot == 1) { c->rax = 1; return; } /* GetHSteamUser / BLoggedOn */
        if (slot == 2) { /* GetSteamID(hidden sret at [esp+4], cleans 1 arg) */
            uint32_t sret = x86_arg(c, 0);
            stdcall_clean(c, 1);
            if (sret) { W32(sret, 0x00000001U); W32(sret + 4U, 0x01100001U); }
            c->rax = sret;
            return;
        }
    } else if (kind == 2U /* Friends */) {
        if (!g_steam32_persona_va) {
            g_steam32_persona_va = rt_alloc32(64);
            const char *u = getenv("USER");
            snprintf((char *)RT_PTR(g_steam32_persona_va), 64, "%s", (u && u[0]) ? u : "Player");
        }
        static const uint8_t k_fr_args[42] = {
            0,1,0,1,3,2,2,2,3,3, 3,0,2,2,2,2,4,4,3,1,
            3,1,2,2,2,2,2,2,3,2, 2,0,2,2,2,2,0,3,2,3, 2,2
        };
        if (slot < sizeof(k_fr_args) && k_fr_args[slot]) stdcall_clean(c, k_fr_args[slot]);
        if (slot == 0 || slot == 7) { c->rax = g_steam32_persona_va; return; }
        if (slot == 2 || slot == 35) { c->rax = 1; return; }
        c->rax = 0;
        return;
    } else if (kind == 3U /* Apps */) {
        if (slot == 0 || slot == 6 || slot == 7) { if (slot >= 6) stdcall_clean(c, 1); c->rax = 1; return; }
        if (slot == 4) {
            if (!g_steam32_lang_va) { g_steam32_lang_va = rt_alloc32(32); strcpy((char *)RT_PTR(g_steam32_lang_va), "english"); }
            c->rax = g_steam32_lang_va;
            return;
        }
        if (slot == 1 || slot == 2 || slot == 3 || slot == 5 || slot == 10 || slot == 16) stdcall_clean(c, 0);
        else if (slot == 8 || slot == 9 || slot == 12 || slot == 13) stdcall_clean(c, 1);
    } else if (kind == 4U /* Utils */) {
        static const uint8_t k_ut_args[24] = {
            0,0,0,0,0,3,3,2,0,0, 1,3,2,6,0,0,1,0,0,0, 0,0,2,1
        };
        if (slot < sizeof(k_ut_args) && k_ut_args[slot]) stdcall_clean(c, k_ut_args[slot]);
        if (slot == 2) { c->rax = 1U; return; }
        if (slot == 8) { c->rax = 255U; return; }
        if (slot == 9) {
            const char *aid = getenv("SteamAppId");
            c->rax = (aid && aid[0]) ? (uint32_t)strtoul(aid, NULL, 10) : 480U;
            return;
        }
        c->rax = 0;
        return;
    } else if (kind == 5U /* UserStats */) {
        if (slot == 0 || slot == 10) { c->rax = 1; return; }
        static const uint8_t k_us_args[24] = {
            0,2,2,2,2,3,2,1,1,1, 0,1,1,3,1,3,3,2,1,0, 1,2,2,2
        };
        if (slot < sizeof(k_us_args) && k_us_args[slot]) stdcall_clean(c, k_us_args[slot]);
        c->rax = 0;
        return;
    } else if (kind == 6U /* RemoteStorage016 */) {
        static const uint8_t k_rs_args[64] = {
            3,3,3,3,4,1,1,1,2,1, 4,2,2,1,1,1,1,1,0,2, 2,0,0,1,
            2,4,6,5,0,1,10,2,3,3, 3,3,3,3,2,3,2,1,2,1, 2,3,2,3,
            3,2,3,6,2,5,2,5,2,2, 2,2,0,0,0,0
        };
        if (slot < sizeof(k_rs_args) && k_rs_args[slot]) stdcall_clean(c, k_rs_args[slot]);
        c->rax = 0; c->rdx = 0;
        return;
    } else if (kind == 8U /* Controller / Input */) {
        static const uint8_t k_in_args[36] = {
            1,0,1,1,2,0,1,0,1,1, 4,2,4,4,2,3,1,4,6,2,
            1,4,6,3,2,1,1,2,4,2, 4,6,4,3,3,2
        };
        if (slot < sizeof(k_in_args) && k_in_args[slot]) stdcall_clean(c, k_in_args[slot]);
        c->rax = 0; c->rdx = 0;
        return;
    } else if (kind == 9U /* Networking */) {
        static const uint8_t k_net_args[22] = {
            6,2,5,2,2,3,3,1,4,5, 3,2,2,4,2,4,3,5,5,3, 1,1
        };
        if (slot < sizeof(k_net_args) && k_net_args[slot]) stdcall_clean(c, k_net_args[slot]);
        c->rax = (slot == 7) ? 1U : 0U; /* AllowP2PPacketRelay -> true */
        return;
    } else if (kind == 10U /* Matchmaking */) {
        static const uint8_t k_mm_args[18] = {
            0,7,6,5,0,3,3,2,1,1, 1,2,2,2,2,2,4,2
        };
        if (slot < sizeof(k_mm_args) && k_mm_args[slot]) stdcall_clean(c, k_mm_args[slot]);
        c->rax = 0;
        return;
    } else if (kind == 11U /* Timeline */) {
        static const uint8_t k_tl_args[16] = {
            2,1,1,6,7,6,7,3,2,2, 0,0,1,1,4,3
        };
        if (slot < sizeof(k_tl_args) && k_tl_args[slot]) stdcall_clean(c, k_tl_args[slot]);
        c->rax = 0; c->rdx = 0;
        return;
    } else if (kind == 12U /* UGC */) {
        if (slot == 75 || slot == 76) stdcall_clean(c, 2);
        else if (slot == 77) stdcall_clean(c, 5);
        else if (slot == 79) stdcall_clean(c, 3);
        c->rax = 0; c->rdx = 0;
        return;
    } else if (kind == 13U /* MatchmakingServers */) {
        static const uint8_t k_mms_args[17] = {
            4,2,4,4,4,4, 1,2,1,1,1,1,2, 3,3,3,1
        };
        if (slot < sizeof(k_mms_args) && k_mms_args[slot]) stdcall_clean(c, k_mms_args[slot]);
        c->rax = 0;
        return;
    }
    c->rax = 0;
}

static uint32_t steam32_get_obj(uint32_t kind) {
    if (!g_steam32_vt) {
        g_steam32_vt = rt_alloc32(96U * 4U);
        for (size_t i = 0; i < 96; i++) {
            W32(g_steam32_vt + (uint32_t)i * 4U,
                (uint32_t)rt_alloc_dynamic_thunk("ISteam32::vcall", steam32_thiscall_vcall, (void *)(uintptr_t)i));
        }
    }
    if (kind < 16U && !g_steam32_objs[kind]) {
        g_steam32_objs[kind] = com32_alloc_obj(g_steam32_vt, kind, 0x5732U);
    }
    return (kind < 16U) ? g_steam32_objs[kind] : 0;
}
static uint32_t steam32_kind_from_name(const char *ver) {
    if (!ver) return 7U;
    if (strstr(ver, "SteamClient")) return 0U;
    if (strstr(ver, "SteamUserStats")) return 5U;
    if (strstr(ver, "SteamUser")) return 1U;
    if (strstr(ver, "SteamFriends")) return 2U;
    if (strstr(ver, "SteamApps") || strstr(ver, "STEAMAPPS")) return 3U;
    if (strstr(ver, "SteamUtils")) return 4U;
    if (strstr(ver, "STEAMREMOTESTORAGE")) return 6U;
    if (strstr(ver, "SteamController") || strstr(ver, "STEAMCONTROLLER") || strstr(ver, "SteamInput")) return 8U;
    if (strstr(ver, "SteamNetworking")) return 9U;
    if (strstr(ver, "SteamMatchMakingServers")) return 13U;
    if (strstr(ver, "SteamMatchMaking")) return 10U;
    if (strstr(ver, "STEAMTIMELINE") || strstr(ver, "SteamTimeline")) return 11U;
    if (strstr(ver, "STEAMUGC") || strstr(ver, "SteamUGC")) return 12U;
    return 7U;
}
static void s32_SteamInternal_ContextInit(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0); /* cdecl: [0]=pFn, [4]=counter, [8]=ctx */
    if (p) {
        uint32_t pfn = R32(p + 0U);
        uint32_t cnt = R32(p + 4U);
        uint32_t ctx = p + 8U;
        if (cnt != 1U) {
            W32(p + 4U, 1U);
            if (pfn && rt_is_lifted_code((uint64_t)pfn)) {
                uint32_t args[1] = { ctx };
                rt_invoke_x86(c, pfn, 1, args);
            }
        }
        c->rax = ctx;
        return;
    }
    c->rax = 0;
}
static void s32_SteamInternal_CreateInterface(CPU64 *c, void *ud) {
    (void)ud;
    const char *ver = x86_cstr(x86_arg(c, 0));
    c->rax = steam32_get_obj(steam32_kind_from_name(ver));
}
static void s32_SteamInternal_FindOrCreateUserInterface(CPU64 *c, void *ud) {
    (void)ud;
    const char *ver = x86_cstr(x86_arg(c, 1));
    if (ver && (strstr(ver, "STEAMUGC") || strstr(ver, "SteamUGC"))) {
        c->rax = 0;
        return;
    }
    c->rax = steam32_get_obj(steam32_kind_from_name(ver));
}
static void s32_steam_ret1(CPU64 *c, void *ud)     { (void)ud; c->rax = 1; }
static void s32_steam_ret0(CPU64 *c, void *ud)     { (void)ud; c->rax = 0; }
static void s32_SteamUser(CPU64 *c, void *ud)      { (void)ud; c->rax = steam32_get_obj(1U); }
static void s32_SteamFriends(CPU64 *c, void *ud)   { (void)ud; c->rax = steam32_get_obj(2U); }
static void s32_SteamApps(CPU64 *c, void *ud)      { (void)ud; c->rax = steam32_get_obj(3U); }
static void s32_SteamUtils(CPU64 *c, void *ud)     { (void)ud; c->rax = steam32_get_obj(4U); }
static void s32_SteamUserStats(CPU64 *c, void *ud) { (void)ud; c->rax = steam32_get_obj(5U); }
static void s32_SteamRemote(CPU64 *c, void *ud)    { (void)ud; c->rax = steam32_get_obj(6U); }

void rt_register_x86_32(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    /* cdecl libc / CRT (with and without Mach-O leading '_') */
    REG("printf", s32_printf);   REG("_printf", s32_printf);
    REG("sprintf", s32_sprintf); REG("_sprintf", s32_sprintf);
    REG("snprintf", s32_snprintf); REG("_snprintf", s32_snprintf); REG("_snprintf", s32_snprintf);
    REG("puts", s32_puts);       REG("_puts", s32_puts);
    REG("putchar", s32_putchar); REG("_putchar", s32_putchar);
    REG("malloc", s32_malloc);   REG("_malloc", s32_malloc);
    REG("calloc", s32_calloc);   REG("_calloc", s32_calloc);
    REG("realloc", s32_realloc); REG("_realloc", s32_realloc);
    REG("free", s32_free);       REG("_free", s32_free);
    REG("memcpy", s32_memcpy);   REG("_memcpy", s32_memcpy);
    REG("memmove", s32_memcpy);  REG("_memmove", s32_memcpy);
    REG("memset", s32_memset);   REG("_memset", s32_memset);
    REG("strlen", s32_strlen);   REG("_strlen", s32_strlen);
    REG("strcmp", s32_strcmp);   REG("_strcmp", s32_strcmp);
    REG("memcmp", s32_memcmp);   REG("_memcmp", s32_memcmp);
    REG("write", s32_write);     REG("_write", s32_write);
    REG("exit", s32_exit);       REG("_exit", s32_exit);       REG("__exit", s32_exit);
    REG("atoi", s32_atoi);       REG("_atoi", s32_atoi);
    /* Win32 stdcall kernel32 */
    REG("ExitProcess", w32_ExitProcess);
    REG("GetStdHandle", w32_GetStdHandle);
    REG("WriteFile", w32_WriteFile);
    REG("WriteConsoleA", w32_WriteFile);
    REG("GetProcessHeap", w32_GetProcessHeap);
    REG("HeapAlloc", w32_HeapAlloc);
    REG("HeapReAlloc", w32_HeapReAlloc);
    REG("HeapFree", w32_HeapFree);
    REG("VirtualAlloc", w32_VirtualAlloc);
    REG("VirtualFree", w32_VirtualFree);
    REG("GetLastError", w32_GetLastError);
    REG("SetLastError", w32_SetLastError);
    REG("GetCurrentProcessId", w32_GetCurrentProcessId);
    REG("GetCurrentThreadId", w32_GetCurrentThreadId);
    REG("GetTickCount", w32_GetTickCount);
    REG("QueryPerformanceCounter", w32_QueryPerformanceCounter);
    REG("QueryPerformanceFrequency", w32_QueryPerformanceFrequency);
    REG("Sleep", w32_Sleep);
    REG("GetModuleHandleA", w32_GetModuleHandleA);
    REG("TlsAlloc", w32_TlsAlloc);
    REG("TlsGetValue", w32_TlsGetValue);
    REG("TlsSetValue", w32_TlsSetValue);
    REG("TlsFree", w32_TlsFree);
    REG("InitializeCriticalSection", w32_InitCs);
    REG("InitializeCriticalSectionAndSpinCount", w32_CsSpin);
    REG("InitializeCriticalSectionEx", w32_CsEx);
    REG("EnterCriticalSection", w32_EnterCs);
    REG("TryEnterCriticalSection", w32_TryEnterCs);
    REG("LeaveCriticalSection", w32_LeaveCs);
    REG("DeleteCriticalSection", w32_DeleteCs);
    REG("GetSystemTimeAsFileTime", w32_GetSystemTimeAsFileTime);
    REG("GetSystemTimePreciseAsFileTime", w32_GetSystemTimeAsFileTime);
    REG("SetThreadDescription", w32_ret0_2s);
    REG("IsProcessorFeaturePresent", w32_IsProcessorFeaturePresent);
    REG("FlsAlloc", w32_FlsAlloc);
    REG("FlsGetValue", w32_TlsGetValue);
    REG("FlsSetValue", w32_TlsSetValue);
    REG("FlsFree", w32_TlsFree);
    REG("HeapCreate", w32_HeapCreate);
    REG("HeapDestroy", w32_HeapDestroy);
    REG("HeapSize", w32_HeapSize);
    REG("VirtualProtect", w32_VirtualProtect);
    REG("VirtualQuery", w32_VirtualQuery);
    REG("GetModuleHandleW", w32_GetModuleHandleW);
    REG("GetModuleHandleExA", w32_GetModuleHandleExA);
    REG("GetModuleHandleExW", w32_GetModuleHandleExW);
    REG("GetModuleFileNameA", w32_GetModuleFileNameA);
    REG("GetModuleFileNameW", w32_GetModuleFileNameW);
    REG("LoadLibraryA", w32_LoadLibraryA);
    REG("LoadLibraryW", w32_LoadLibraryW);
    REG("LoadLibraryExA", w32_LoadLibraryExA);
    REG("LoadLibraryExW", w32_LoadLibraryExW);
    REG("FreeLibrary", w32_ret1_1);
    REG("GetProcAddress", w32_GetProcAddress);
    REG("GetCommandLineA", w32_GetCommandLineA);
    REG("GetCommandLineW", w32_GetCommandLineW);
    REG("GetEnvironmentStrings", w32_GetEnvironmentStrings);
    REG("GetEnvironmentStringsW", w32_GetEnvironmentStringsW);
    REG("FreeEnvironmentStringsA", w32_ret1_1);
    REG("FreeEnvironmentStringsW", w32_ret1_1);
    REG("GetStartupInfoA", w32_GetStartupInfo);
    REG("GetStartupInfoW", w32_GetStartupInfo);
    REG("GetFileType", w32_GetFileType);
    REG("GetACP", w32_GetACP);
    REG("GetOEMCP", w32_GetACP);
    REG("IsValidCodePage", w32_ret1_1);
    REG("GetCPInfo", w32_GetCPInfo);
    REG("MultiByteToWideChar", w32_MultiByteToWideChar);
    REG("WideCharToMultiByte", w32_WideCharToMultiByte);
    REG("GetStringTypeW", w32_GetStringTypeW);
    REG("LCMapStringW", w32_ret0_6);
    REG("LCMapStringEx", w32_ret0_9);
    REG("EncodePointer", w32_EncodePointer);
    REG("DecodePointer", w32_EncodePointer);
    REG("SetUnhandledExceptionFilter", w32_ret0_1);
    REG("UnhandledExceptionFilter", w32_ret0_1);
    REG("IsDebuggerPresent", w32_ret0_0);
    REG("GetCurrentProcess", w32_GetCurrentProcess);
    REG("GetCurrentThread", w32_GetCurrentThread);
    REG("TerminateProcess", w32_TerminateProcess);
    REG("CloseHandle", w32_CloseHandle);
    REG("GetSystemInfo", w32_GetSystemInfo);
    REG("GetNativeSystemInfo", w32_GetSystemInfo);
    REG("GetVersion", w32_GetVersion);
    REG("GetVersionExA", w32_GetVersionEx);
    REG("GetVersionExW", w32_GetVersionEx);
    REG("OutputDebugStringA", w32_OutputDebugStringA);
    REG("OutputDebugStringW", w32_ret0_1);
    REG("RaiseException", w32_RaiseException);
    REG("RtlUnwind", w32_ret0_4);
    REG("InterlockedIncrement", w32_InterlockedInc);
    REG("InterlockedDecrement", w32_InterlockedDec);
    REG("InterlockedExchange", w32_InterlockedXchg);
    REG("InterlockedCompareExchange", w32_InterlockedCmpXchg);
    /* File I/O, Threading, Time, Locale, Misc Kernel32 */
    REG("CreateFileA", w32_CreateFileA);
    REG("CreateFileW", w32_CreateFileW);
    REG("ReadFile", w32_ReadFile);
    REG("SetFilePointer", w32_SetFilePointer);
    REG("SetEndOfFile", w32_SetEndOfFile);
    REG("FlushFileBuffers", w32_FlushFileBuffers);
    REG("GetFileAttributesA", w32_GetFileAttributesA);
    REG("GetFileInformationByHandle", w32_GetFileInformationByHandle);
    REG("GetFullPathNameA", w32_GetFullPathNameA);
    REG("GetCurrentDirectoryW", w32_GetCurrentDirectoryW);
    REG("CopyFileA", w32_CopyFileA);
    REG("DeleteFileA", w32_DeleteFileA);
    REG("FindFirstFileExA", w32_FindFirstFileExA);
    REG("FindFirstFileW", w32_FindFirstFileW);
    REG("FindNextFileA", w32_FindNextFileA);
    REG("FindNextFileW", w32_FindNextFileW);
    REG("FindClose", w32_FindClose);
    REG("CreateFileMappingA", w32_CreateFileMappingA);
    REG("MapViewOfFile", w32_MapViewOfFile);
    REG("UnmapViewOfFile", w32_ret1_1);
    REG("GetDriveTypeA", w32_GetDriveType);
    REG("GetDriveTypeW", w32_GetDriveType);
    REG("PeekNamedPipe", w32_ret0_6);
    REG("CreateThread", w32_CreateThread);
    REG("WaitForSingleObject", w32_WaitForSingleObject);
    REG("WaitForSingleObjectEx", w32_WaitForSingleObjectEx);
    REG("WaitForMultipleObjects", w32_WaitForMultipleObjects);
    REG("WaitForMultipleObjectsEx", w32_WaitForMultipleObjectsEx);
    REG("GetExitCodeThread", w32_GetExitCodeThread);
    REG("ResumeThread", w32_ResumeThread);
    REG("CreateProcessA", w32_ret0_10);
    REG("GetLocalTime", w32_GetLocalTime);
    REG("FileTimeToLocalFileTime", w32_FileTimeToLocalFileTime);
    REG("FileTimeToSystemTime", w32_FileTimeToSystemTime);
    REG("GetTimeZoneInformation", w32_GetTimeZoneInformation);
    REG("CompareStringW", w32_CompareStringW);
    REG("GetLocaleInfoA", w32_GetLocaleInfoA);
    REG("GetLocaleInfoW", w32_GetLocaleInfoW);
    REG("GetUserDefaultLCID", w32_GetUserDefaultLCID);
    REG("IsValidLocale", w32_ret1_2);
    REG("EnumSystemLocalesA", w32_ret1_2);
    REG("GetDateFormatA", w32_GetDateFormatA);
    REG("GetTimeFormatA", w32_GetTimeFormatA);
    REG("SetEnvironmentVariableA", w32_SetEnvA);
    REG("SetEnvironmentVariableW", w32_SetEnvW);
    REG("GetConsoleCP", w32_GetACP);
    REG("GetConsoleMode", w32_GetConsoleMode);
    REG("WriteConsoleW", w32_WriteConsoleW);
    REG("SetStdHandle", w32_ret1_2);
    REG("SetHandleCount", w32_SetHandleCount);
    REG("HeapSetInformation", w32_ret1_4);
    REG("LocalFree", w32_ret0_1);
    REG("FormatMessageA", w32_FormatMessageA);
    REG("lstrcpyA", w32_lstrcpyA);
    REG("lstrlenA", w32_lstrlenA);
    REG("wsprintfA", s32_sprintf);
    /* Advapi32 Registry */
    REG("RegOpenKeyExA", w32_RegOpenKeyExA);
    REG("RegOpenKeyExW", w32_RegOpenKeyExW);
    REG("RegCreateKeyExA", w32_RegCreateKeyExA);
    REG("RegCreateKeyExW", w32_RegCreateKeyExW);
    REG("RegQueryValueExA", w32_RegQueryValueExA);
    REG("RegQueryValueExW", w32_RegQueryValueExW);
    REG("RegSetValueExA", w32_RegSetValueExA);
    REG("RegSetValueExW", w32_RegSetValueExW);
    REG("RegCloseKey", w32_ret0_1);
    /* RPCRT4 / Winsock / Shell32 */
    REG("UuidCreate", w32_UuidCreate);
    REG("UuidToStringA", w32_UuidToStringA);
    REG("UuidFromStringA", w32_UuidFromStringA);
    REG("RpcStringFreeA", w32_ret0_1);
    REG("htonl", w32_htonl);   REG("#8", w32_htonl);   REG("wsock32.dll!#8", w32_htonl);
    REG("htons", w32_htons);   REG("#9", w32_htons);   REG("wsock32.dll!#9", w32_htons);
    REG("ntohl", w32_ntohl);   REG("#14", w32_ntohl);  REG("wsock32.dll!#14", w32_ntohl);
    REG("ntohs", w32_ntohs);   REG("#15", w32_ntohs);  REG("wsock32.dll!#15", w32_ntohs);
    REG("gethostname", w32_gethostname); REG("#57", w32_gethostname); REG("wsock32.dll!#57", w32_gethostname);
    REG("gethostbyname", w32_gethostbyname); REG("#52", w32_gethostbyname); REG("wsock32.dll!#52", w32_gethostbyname);
    REG("WSAStartup", w32_WSAStartup); REG("#115", w32_WSAStartup); REG("wsock32.dll!#115", w32_WSAStartup);
    REG("WSACleanup", w32_ret0_0);     REG("#116", w32_ret0_0);     REG("wsock32.dll!#116", w32_ret0_0);
    REG("ShellExecuteA", w32_ShellExecuteA);
    REG("ShellExecuteExA", w32_ret1_1);
    REG("SHGetSpecialFolderPathA", w32_SHGetSpecialFolderPathA);
    REG("SHGetFileInfoA", w32_ret0_5);
    REG("SHGetFileInfoW", w32_ret0_5);
    REG("Shell_NotifyIconA", w32_ret1_2);
    REG("DragQueryFileA", w32_ret0_4);
    REG("shell32.dll!#680", w32_ret0_0); REG("#680", w32_ret0_0);
    REG("SHDeleteKeyA", w32_ret0_2s);
    REG("GetUserNameA", w32_GetComputerOrUser);
    REG("RegDeleteValueA", w32_ret0_2s);
    /* Extended Kernel32 */
    REG("AllocConsole", w32_ret1_0);
    REG("CreateDirectoryA", w32_CreateDirectoryA);
    REG("CreateEventA", w32_CreateEventA);
    REG("CreateEventW", w32_CreateEventW);
    REG("OpenEventA", w32_OpenEventA);
    REG("SetEvent", w32_SetEvent);
    REG("ResetEvent", w32_ResetEvent);
    REG("CreateMutexA", w32_CreateMutexA);
    REG("CreateMutexW", w32_CreateMutexW);
    REG("ReleaseMutex", w32_ReleaseMutex);
    REG("CreateSemaphoreA", w32_CreateSemaphoreA);
    REG("ReleaseSemaphore", w32_ReleaseSemaphore);
    REG("CreatePipe", w32_ret0_4);
    REG("DeviceIoControl", w32_ret0_8);
    REG("DosDateTimeToFileTime", w32_ret1_3);
    REG("FileTimeToDosDateTime", w32_ret1_3);
    REG("SystemTimeToFileTime", w32_SystemTimeToFileTime);
    REG("DuplicateHandle", w32_DuplicateHandle);
    REG("FindFirstFileA", w32_FindFirstFileA);
    REG("GetComputerNameA", w32_GetComputerOrUser);
    REG("GetConsoleScreenBufferInfo", w32_ret0_2s);
    REG("GetCurrentDirectoryA", w32_GetCurrentDirectoryA);
    REG("SetCurrentDirectoryA", w32_SetCurrentDirectoryA);
    REG("GetDiskFreeSpaceA", w32_ret1_5);
    REG("GetDiskFreeSpaceExA", w32_GetDiskFreeSpaceExA);
    REG("GetEnvironmentVariableA", w32_GetEnvironmentVariableA);
    REG("GetExitCodeProcess", w32_ret1_2);
    REG("GetFileSize", w32_GetFileSize);
    REG("GetFileSizeEx", w32_GetFileSizeEx);
    REG("GetLogicalDriveStringsA", w32_GetLogicalDriveStringsA);
    REG("GetOverlappedResult", w32_GetOverlappedResult);
    REG("GetProcessAffinityMask", w32_GetProcessAffinityMask);
    REG("GetProcessTimes", w32_ret1_5);
    REG("GetThreadContext", w32_ret0_2s);
    REG("SetThreadContext", w32_ret0_2s);
    REG("GetThreadPriority", w32_ret0_1);
    REG("SetThreadPriority", w32_ret1_2);
    REG("SetThreadPriorityBoost", w32_ret1_2);
    REG("GlobalAlloc", w32_GlobalAlloc);
    REG("GlobalFree", w32_ret0_1);
    REG("GlobalLock", w32_GlobalLock);
    REG("GlobalUnlock", w32_ret1_1);
    REG("GlobalSize", w32_ret0_1);
    REG("GlobalMemoryStatus", w32_GlobalMemoryStatus);
    REG("GlobalMemoryStatusEx", w32_GlobalMemoryStatusEx);
    REG("HeapValidate", w32_ret1_3);
    REG("HeapWalk", w32_ret0_2s);
    REG("InterlockedExchangeAdd", w32_InterlockedXchgAdd);
    REG("MoveFileA", w32_MoveFileA);
    REG("OpenThread", w32_ret0_3);
    REG("SetConsoleCtrlHandler", w32_ret1_2);
    REG("SetConsoleTextAttribute", w32_ret1_2);
    REG("SetErrorMode", w32_ret0_1);
    REG("SetFileAttributesA", w32_ret1_2);
    REG("SetFileTime", w32_ret1_4);
    REG("SetPriorityClass", w32_ret1_2);
    REG("SetProcessAffinityMask", w32_ret1_2);
    REG("SetThreadAffinityMask", w32_ret1_2);
    REG("SuspendThread", w32_ret0_1);
    REG("TerminateThread", w32_ret1_2);
    /* OLE32 / OLEAUT32 / IPHlpApi / WinINet / IMM32 / WinMM / AVI / Bink / Winsock */
    REG("CoInitialize", w32_ret0_1); REG("CoUninitialize", w32_ret0_0);
    REG("CoInitializeSecurity", w32_ret0_9); REG("CoSetProxyBlanket", w32_ret0_8);
    REG("CoCreateInstance", w32_ret_e_fail_5);
    REG("OleInitialize", w32_ret0_1); REG("RegisterDragDrop", w32_ret0_2s);
    REG("RevokeDragDrop", w32_ret0_1); REG("ReleaseStgMedium", w32_ret0_1);
    REG("oleaut32.dll!#2", w32_ret0_1); REG("oleaut32.dll!#6", w32_ret0_1);
    REG("#2", w32_ret_neg1_3); REG("#6", w32_ret0_1);
    REG("GetAdaptersInfo", w32_ret0_2s);
    REG("InternetOpenA", w32_ret0_5); REG("InternetOpenUrlA", w32_ret0_6);
    REG("InternetReadFile", w32_ret0_4); REG("InternetCloseHandle", w32_ret1_1);
    REG("InternetCrackUrlA", w32_ret0_4); REG("InternetSetStatusCallback", w32_ret0_2s);
    REG("HttpQueryInfoA", w32_ret0_5);
    REG("ImmGetContext", w32_ret0_1); REG("ImmReleaseContext", w32_ret1_2);
    REG("ImmGetCompositionStringW", w32_ret0_4); REG("ImmGetCandidateListCountW", w32_ret0_2s);
    REG("ImmGetCandidateListW", w32_ret0_4); REG("ImmGetConversionStatus", w32_ret0_3);
    REG("ImmSetConversionStatus", w32_ret0_3); REG("ImmGetProperty", w32_ret0_2s);
    REG("ImmIsUIMessageA", w32_ret0_4); REG("ImmNotifyIME", w32_ret0_4);
    REG("ImmSetCandidateWindow", w32_ret0_2s);
    REG("PlaySoundA", w32_ret1_3);
    REG("joyGetNumDevs", w32_ret0_0); REG("joyGetDevCapsA", w32_ret1_3); REG("joyGetPosEx", w32_ret1_2);
    REG("mixerGetNumDevs", w32_ret0_0); REG("mixerOpen", w32_ret1_5); REG("mixerClose", w32_ret0_1);
    REG("mixerGetDevCapsA", w32_ret1_3); REG("mixerGetLineInfoA", w32_ret1_3);
    REG("mixerGetLineControlsA", w32_ret1_3); REG("mixerGetControlDetailsA", w32_ret1_3);
    REG("mixerSetControlDetails", w32_ret1_3);
    REG("waveOutOpen", w32_ret0_6); REG("waveOutClose", w32_ret0_1); REG("waveOutReset", w32_ret0_1);
    REG("waveOutPrepareHeader", w32_ret0_3); REG("waveOutUnprepareHeader", w32_ret0_3); REG("waveOutWrite", w32_ret0_3);
    REG("AVIFileInit", w32_ret0_0); REG("AVIFileExit", w32_ret0_0);
    REG("AVIFileOpenA", w32_ret1_4); REG("AVIFileRelease", w32_ret0_1);
    REG("AVIFileInfoA", w32_ret1_3); REG("AVIFileGetStream", w32_ret1_4);
    REG("AVIFileCreateStreamA", w32_ret1_3); REG("AVIMakeCompressedStream", w32_ret1_4);
    REG("AVISaveOptions", w32_ret0_5); REG("AVIStreamRelease", w32_ret0_1);
    REG("AVIStreamStart", w32_ret0_1); REG("AVIStreamLength", w32_ret0_1);
    REG("AVIStreamSetFormat", w32_ret1_4); REG("AVIStreamWrite", w32_ret1_8);
    REG("AVIStreamGetFrameOpen", w32_ret0_2s); REG("AVIStreamGetFrame", w32_ret0_2s);
    REG("AVIStreamGetFrameClose", w32_ret0_1);
    REG("BinkOpen", w32_ret0_2s); REG("BinkClose", w32_ret0_1); REG("BinkDoFrame", w32_ret0_1);
    REG("BinkNextFrame", w32_ret0_1); REG("BinkWait", w32_ret0_1); REG("BinkShouldSkip", w32_ret0_1);
    REG("BinkPause", w32_ret0_2s); REG("BinkGoto", w32_ret0_3); REG("BinkSetVolume", w32_ret0_3);
    REG("BinkSetSoundSystem", w32_ret0_2s); REG("BinkSetMemory", w32_ret0_2s);
    REG("BinkGetFrameBuffersInfo", w32_ret0_2s); REG("BinkRegisterFrameBuffers", w32_ret0_2s);
    REG("BinkGetTrackID", w32_ret0_2s); REG("BinkSetSoundTrack", w32_ret0_2s);
    REG("BinkSetMixBinVolumes", w32_ret0_5); REG("BinkOpenDirectSound", w32_ret0_1);
    REG("BinkOpenMiles", w32_ret0_1); REG("BinkOpenWaveOut", w32_ret0_1);
    REG("_BinkOpen@8", w32_ret0_2s); REG("_BinkClose@4", w32_ret0_1); REG("_BinkDoFrame@4", w32_ret0_1);
    REG("_BinkNextFrame@4", w32_ret0_1); REG("_BinkWait@4", w32_ret0_1); REG("_BinkGoto@12", w32_ret0_3);
    REG("_BinkSetVolume@12", w32_ret0_3); REG("_BinkSetSoundSystem@8", w32_ret0_2s);
    REG("_BinkSetSoundTrack@8", w32_ret0_2s); REG("_BinkOpenDirectSound@4", w32_ret0_1);
    REG("_BinkGetRealtime@12", w32_ret0_3); REG("_BinkCopyToBufferRect@44", w32_ret0_11);
    REG("DirectInput8Create", w32_DirectInput8Create);
    REG("dsound.dll!#11", w32_DirectSoundCreate8); REG("DirectSoundCreate8", w32_DirectSoundCreate8);
    REG("CoInitializeEx", w32_ret0_2s);
    REG("SHGetFolderPathA", w32_SHGetFolderPathA);
    REG("SHCreateDirectoryExA", w32_SHCreateDirectoryExA);
    REG("timeSetEvent", w32_ret1_5); REG("timeKillEvent", w32_ret0_1);
    REG("CompareStringA", w32_CompareStringA); REG("GetStringTypeA", w32_GetStringTypeA);
    REG("GetConsoleOutputCP", w32_GetConsoleOutputCP); REG("LCMapStringA", w32_LCMapStringA);
    REG("FatalAppExitA", w32_FatalAppExitA); REG("SetFilePointerEx", w32_SetFilePointerEx);
    REG("GetFileAttributesExA", w32_GetFileAttributesExA); REG("DebugBreak", w32_ret0_0);
    REG("GetUserGeoID", w32_GetUserGeoID); REG("GetUserDefaultLangID", w32_GetUserDefaultLangID);
    REG("VerifyVersionInfoA", w32_ret1_4); REG("VerSetConditionMask", w32_VerSetConditionMask);
    REG("ExpandEnvironmentStringsA", w32_ExpandEnvironmentStringsA);
    REG("SetThreadExecutionState", w32_SetThreadExecutionState);
    REG("XInputGetState", w32_xinput_2); REG("xinput1_3.dll!#2", w32_xinput_2);
    REG("XInputSetState", w32_xinput_2); REG("xinput1_3.dll!#3", w32_xinput_2);
    REG("XInputGetCapabilities", w32_xinput_3); REG("xinput1_3.dll!#4", w32_xinput_3);
    REG("XInputEnable", w32_ret0_1); REG("xinput1_3.dll!#5", w32_ret0_1);
    REG("wsock32.dll!#1", w32_ret_neg1_3); REG("#1", w32_ret_neg1_3);
    REG("wsock32.dll!#2", w32_bind);       REG("bind", w32_bind);
    REG("wsock32.dll!#3", w32_closesocket); REG("#3", w32_closesocket); REG("closesocket", w32_closesocket);
    REG("wsock32.dll!#4", w32_ret_neg1_3); REG("#4", w32_ret_neg1_3);
    REG("wsock32.dll!#6", w32_getsockname); REG("getsockname", w32_getsockname);
    REG("wsock32.dll!#7", w32_ret0_5);
    REG("ws2_32.dll!#1", w32_ret_neg1_3); REG("ws2_32.dll!#2", w32_bind);
    REG("ws2_32.dll!#3", w32_closesocket); REG("ws2_32.dll!#4", w32_ret_neg1_3);
    REG("ws2_32.dll!#5", w32_ret_neg1_3); REG("ws2_32.dll!#6", w32_getsockname);
    REG("ws2_32.dll!#7", w32_ret0_5);     REG("ws2_32.dll!#8", w32_htonl);
    REG("ws2_32.dll!#9", w32_htons);      REG("ws2_32.dll!#10", w32_ioctlsocket);
    REG("ws2_32.dll!#11", w32_inet_addr); REG("ws2_32.dll!#12", w32_ret0_1);
    REG("ws2_32.dll!#13", w32_ret0_2s);   REG("ws2_32.dll!#14", w32_ntohl);
    REG("ws2_32.dll!#15", w32_ntohs);
    REG("ws2_32.dll!#16", w32_ret_neg1_4); REG("ws2_32.dll!#17", w32_recvfrom);
    REG("ws2_32.dll!#18", w32_ret0_5);     REG("ws2_32.dll!#19", w32_ret_neg1_4);
    REG("ws2_32.dll!#20", w32_sendto);     REG("ws2_32.dll!#21", w32_setsockopt);
    REG("ws2_32.dll!#22", w32_ret0_2s);    REG("ws2_32.dll!#23", w32_socket);
    REG("ws2_32.dll!#111", w32_WSAGetLastError);
    REG("ws2_32.dll!#112", w32_ret0_1);
    /* Portal 1 / Source 2013 extra Win32 + SDL2/FreeType/FontConfig */
    REG("CryptAcquireContextA", w32_ret1_5); REG("CryptGenRandom", w32_CryptGenRandom);
    REG("CryptReleaseContext", w32_ret1_2); REG("RegOpenKeyA", w32_ret0_3);
    REG("ActivateActCtx", w32_ret1_2); REG("DeactivateActCtx", w32_ret1_2);
    REG("CreateActCtxA", w32_ret_neg1_1_fn);
    REG("AreFileApisANSI", w32_ret1_0); REG("CreateDirectoryW", w32_CreateDirectoryW);
    REG("CreateSemaphoreW", w32_CreateSemaphoreW); REG("DeleteFileW", w32_DeleteFileW);
    REG("CreateTimerQueue", w32_ret1_0); REG("CreateTimerQueueTimer", w32_ret0_7);
    REG("ChangeTimerQueueTimer", w32_ret1_4); REG("DeleteTimerQueueTimer", w32_ret1_3);
    REG("CreateToolhelp32Snapshot", w32_ret_neg1_2_fn);
    REG("Process32First", w32_ret0_2s); REG("Process32Next", w32_ret0_2s);
    REG("Thread32First", w32_ret0_2s); REG("Thread32Next", w32_ret0_2s);
    REG("EnumSystemLocalesW", w32_ret1_2); REG("ExitThread", w32_ExitThread);
    REG("FreeLibraryAndExitThread", w32_FreeLibraryAndExitThread);
    REG("FindFirstFileExW", w32_FindFirstFileExW);
    REG("GetDateFormatW", w32_ret0_6); REG("GetTimeFormatW", w32_ret0_6);
    REG("GetFileAttributesW", w32_GetFileAttributesW); REG("GetFileAttributesExW", w32_GetFileAttributesExW);
    REG("GetFullPathNameW", w32_GetFullPathNameW); REG("MoveFileExW", w32_MoveFileExW);
    REG("GetLogicalProcessorInformation", w32_ret0_2s); REG("GetNumaHighestNodeNumber", w32_ret0_1);
    REG("GetLongPathNameA", w32_GetShortLongPathA); REG("GetShortPathNameA", w32_GetShortLongPathA);
    REG("GetSystemDirectoryA", w32_GetSystemDirectoryA); REG("GetTempPathA", w32_GetTempPathA);
    REG("GetSystemTime", w32_GetSystemTime); REG("GetThreadTimes", w32_ret1_5);
    REG("GetNumberOfConsoleInputEvents", w32_ret0_2s); REG("ReadConsoleInputA", w32_ret0_4);
    REG("ReadConsoleW", w32_ret0_5); REG("SetConsoleMode", w32_ret1_2);
    REG("InitializeSListHead", w32_InitializeSListHead);
    REG("InterlockedPushEntrySList", w32_InterlockedPushEntrySList);
    REG("InterlockedPopEntrySList", w32_InterlockedPopEntrySList);
    REG("InterlockedFlushSList", w32_InterlockedFlushSList);
    REG("QueryDepthSList", w32_QueryDepthSList);
    REG("OpenFileMappingW", w32_ret0_3); REG("OpenProcess", w32_ret0_3);
    REG("RegisterWaitForSingleObject", w32_ret0_6); REG("UnregisterWait", w32_ret1_1);
    REG("UnregisterWaitEx", w32_ret1_2); REG("SetFileAttributesW", w32_ret1_2);
    REG("SignalObjectAndWait", w32_ret0_4); REG("SwitchToThread", w32_SwitchToThread);
    REG("SystemTimeToTzSpecificLocalTime", w32_SystemTimeToTzSpecificLocalTime); REG("VerifyVersionInfoW", w32_ret1_4);
    REG("lstrcatA", w32_lstrcatA);
    REG("oleaut32.dll!#8", w32_ret0_1); REG("oleaut32.dll!#9", w32_ret0_1);
    REG("SHBrowseForFolderW", w32_ret0_1); REG("SHGetPathFromIDListW", w32_ret0_2s);
    REG("SteamAPI_SetBreakpadAppID", s32_steam_ret0);
    REG("SteamInternal_GameServer_Init_V2", s32_steam_ret0);
    REG("SteamInternal_SteamAPI_Init", s32_steam_ret0);
    /* 32-bit cdecl SDL2 gamepad/joystick & FreeType/FontConfig stubs (GDI32 handles fonts) */
    REG("SDL_AddEventWatch", s32_steam_ret0); REG("SDL_DelEventWatch", s32_steam_ret0);
    REG("SDL_GameControllerClose", s32_steam_ret0); REG("SDL_GameControllerGetJoystick", s32_steam_ret0);
    REG("SDL_GameControllerOpen", s32_steam_ret0); REG("SDL_GetError", w32_cdecl_empty_str);
    REG("SDL_HapticClose", s32_steam_ret0); REG("SDL_HapticOpenFromJoystick", s32_steam_ret0);
    REG("SDL_HapticRumbleInit", s32_steam_ret0); REG("SDL_HapticRumblePlay", s32_steam_ret0);
    REG("SDL_HapticRumbleStop", s32_steam_ret0); REG("SDL_InitSubSystem", s32_steam_ret0);
    REG("SDL_IsGameController", s32_steam_ret0); REG("SDL_JoystickClose", s32_steam_ret0);
    REG("SDL_JoystickGetDeviceGUID", s32_steam_ret0); REG("SDL_JoystickGetGUIDString", s32_steam_ret0);
    REG("SDL_JoystickInstanceID", s32_steam_ret0); REG("SDL_JoystickNameForIndex", w32_cdecl_empty_str);
    REG("SDL_JoystickOpen", s32_steam_ret0); REG("SDL_NumJoysticks", s32_steam_ret0);
    REG("SDL_PollEvent", s32_steam_ret0); REG("SDL_PumpEvents", s32_steam_ret0);
    REG("SDL_QuitSubSystem", s32_steam_ret0); REG("SDL_SetHint", w32_cdecl_ret1);
    REG("SDL_WasInit", s32_steam_ret0); REG("SDL_setenv", s32_steam_ret0);
    REG("FT_Init_FreeType", w32_FT_Init_FreeType); REG("FT_Done_FreeType", s32_steam_ret0);
    REG("FT_Done_Face", s32_steam_ret0); REG("FT_Get_Char_Index", s32_steam_ret0);
    REG("FT_Get_Kerning", s32_steam_ret0); REG("FT_Get_Postscript_Name", w32_cdecl_empty_str);
    REG("FT_Load_Char", w32_cdecl_ret1); REG("FT_Load_Glyph", w32_cdecl_ret1);
    REG("FT_New_Face", w32_cdecl_ret1); REG("FT_New_Memory_Face", w32_cdecl_ret1);
    REG("FT_Request_Size", s32_steam_ret0); REG("FT_Select_Charmap", s32_steam_ret0);
    REG("FT_Select_Size", s32_steam_ret0); REG("FT_Set_Pixel_Sizes", s32_steam_ret0);
    REG("FcConfigAppFontAddFile", s32_steam_ret0); REG("FcConfigSetCurrent", s32_steam_ret0);
    REG("FcConfigSubstitute", s32_steam_ret0); REG("FcDefaultSubstitute", s32_steam_ret0);
    REG("FcFontMatch", s32_steam_ret0); REG("FcInitLoadConfigAndFonts", s32_steam_ret0);
    REG("FcPatternAdd", s32_steam_ret0); REG("FcPatternCreate", s32_steam_ret0);
    REG("FcPatternDestroy", s32_steam_ret0); REG("FcPatternGetString", w32_cdecl_ret1);
    REG("wsock32.dll!#10", w32_inet_addr); REG("#10", w32_inet_addr);
    REG("wsock32.dll!#12", w32_ioctlsocket); REG("#12", w32_ioctlsocket); REG("ioctlsocket", w32_ioctlsocket);
    REG("wsock32.dll!#13", w32_ret0_2s);   REG("#13", w32_ret0_2s);
    REG("wsock32.dll!#16", w32_ret_neg1_4); REG("#16", w32_ret_neg1_4);
    REG("wsock32.dll!#17", w32_recvfrom);  REG("#17", w32_recvfrom); REG("recvfrom", w32_recvfrom);
    REG("wsock32.dll!#18", w32_ret0_5);    REG("#18", w32_ret0_5);
    REG("wsock32.dll!#19", w32_ret_neg1_4); REG("#19", w32_ret_neg1_4);
    REG("wsock32.dll!#20", w32_sendto);    REG("#20", w32_sendto); REG("sendto", w32_sendto);
    REG("wsock32.dll!#21", w32_setsockopt); REG("#21", w32_setsockopt); REG("setsockopt", w32_setsockopt);
    REG("wsock32.dll!#23", w32_socket);    REG("#23", w32_socket); REG("socket", w32_socket);
    REG("wsock32.dll!#111", w32_WSAGetLastError); REG("#111", w32_WSAGetLastError); REG("WSAGetLastError", w32_WSAGetLastError);
    REG("wsock32.dll!#151", w32_ret0_2s);  REG("#151", w32_ret0_2s);
    REG("WSASendTo", w32_ret0_9);
    /* 32-bit SteamAPI */
    REG("SteamAPI_GetSteamInstallPath", s32_SteamAPI_GetSteamInstallPath);
    REG("SteamAPI_SetMiniDumpComment", s32_steam_ret0);
    REG("SteamAPI_UseBreakpadCrashHandler", s32_steam_ret0);
    REG("SteamAPI_WriteMiniDump", s32_steam_ret0);
    REG("SteamGameServer_GetIPCCallCount", s32_steam_ret0);
    REG("SteamGameServer_RunCallbacks", s32_steam_ret0);
    REG("SteamGameServer_Shutdown", s32_steam_ret0);
    REG("SteamInternal_GameServer_Init", s32_steam_ret0);
    REG("SteamAPI_Init", s32_steam_ret1);
    REG("SteamAPI_InitSafe", s32_steam_ret1);
    REG("SteamAPI_InitFlat", s32_steam_ret0);
    REG("SteamAPI_Shutdown", s32_steam_ret0);
    REG("SteamAPI_RunCallbacks", s32_steam_ret0);
    REG("SteamAPI_IsSteamRunning", s32_steam_ret1);
    REG("SteamAPI_RestartAppIfNecessary", s32_steam_ret0);
    REG("SteamAPI_SetTryCatchCallbacks", s32_steam_ret0);
    REG("SteamAPI_GetHSteamUser", s32_steam_ret1);
    REG("SteamAPI_GetHSteamPipe", s32_steam_ret1);
    REG("SteamGameServer_GetHSteamUser", s32_steam_ret0);
    REG("SteamGameServer_GetHSteamPipe", s32_steam_ret0);
    REG("SteamInternal_ContextInit", s32_SteamInternal_ContextInit);
    REG("SteamInternal_CreateInterface", s32_SteamInternal_CreateInterface);
    REG("SteamInternal_FindOrCreateUserInterface", s32_SteamInternal_FindOrCreateUserInterface);
    REG("SteamInternal_FindOrCreateGameServerInterface", s32_steam_ret0);
    REG("SteamAPI_RegisterCallback", s32_steam_ret0);
    REG("SteamAPI_UnregisterCallback", s32_steam_ret0);
    REG("SteamAPI_RegisterCallResult", s32_steam_ret0);
    REG("SteamAPI_UnregisterCallResult", s32_steam_ret0);
    REG("SteamUser", s32_SteamUser);
    REG("SteamFriends", s32_SteamFriends);
    REG("SteamApps", s32_SteamApps);
    REG("SteamUtils", s32_SteamUtils);
    REG("SteamUserStats", s32_SteamUserStats);
    REG("SteamRemoteStorage", s32_SteamRemote);
    #undef REG
    rt_register_win32_ui32();
    rt_register_ddraw32();
    rt_register_d3d9_32();
    rt_register_mac_legacy32();
}
#endif
