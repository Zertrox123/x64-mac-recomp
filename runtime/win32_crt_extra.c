#include "win32_common.h"
#include "win64_abi.h"
#include <SDL.h>

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <locale.h>
#include <mach/mach.h>
#include <malloc/malloc.h>
#include <math.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>

/* ---- Shared UTF-16LE <-> UTF-8 codec + Windows->POSIX path normalization ---- */
size_t win32_w16_to_u8(const uint16_t *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return 0;
    if (!src) { dst[0] = '\0'; return 0; }
    size_t out = 0;
    while (*src) {
        uint32_t cp = *src++;
        if (cp >= 0xD800U && cp <= 0xDBFFU && src[0] >= 0xDC00U && src[0] <= 0xDFFFU) {
            cp = 0x10000U + (((cp - 0xD800U) << 10) | ((uint32_t)(*src++) - 0xDC00U));
        }
        if (cp < 0x80U) {
            if (out + 1 >= cap) break;
            dst[out++] = (char)cp;
        } else if (cp < 0x800U) {
            if (out + 2 >= cap) break;
            dst[out++] = (char)(0xC0U | (cp >> 6));
            dst[out++] = (char)(0x80U | (cp & 0x3FU));
        } else if (cp < 0x10000U) {
            if (out + 3 >= cap) break;
            dst[out++] = (char)(0xE0U | (cp >> 12));
            dst[out++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
            dst[out++] = (char)(0x80U | (cp & 0x3FU));
        } else {
            if (out + 4 >= cap) break;
            dst[out++] = (char)(0xF0U | (cp >> 18));
            dst[out++] = (char)(0x80U | ((cp >> 12) & 0x3FU));
            dst[out++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
            dst[out++] = (char)(0x80U | (cp & 0x3FU));
        }
    }
    dst[out] = '\0';
    return out;
}

size_t win32_u8_to_w16(const char *src, uint16_t *dst, size_t cap) {
    if (!dst || cap == 0) return 0;
    if (!src) { dst[0] = 0; return 0; }
    const uint8_t *s = (const uint8_t *)src;
    size_t out = 0;
    while (*s && out + 1 < cap) {
        uint8_t b0 = *s++;
        uint32_t cp;
        if (b0 < 0x80U) {
            cp = b0;
        } else if ((b0 & 0xE0U) == 0xC0U && (s[0] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(s[0] & 0x3FU);
            s += 1;
        } else if ((b0 & 0xF0U) == 0xE0U && (s[0] & 0xC0U) == 0x80U && (s[1] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(s[0] & 0x3FU) << 6) | (uint32_t)(s[1] & 0x3FU);
            s += 2;
        } else if ((b0 & 0xF8U) == 0xF0U && (s[0] & 0xC0U) == 0x80U &&
                   (s[1] & 0xC0U) == 0x80U && (s[2] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(b0 & 0x07U) << 18) | ((uint32_t)(s[0] & 0x3FU) << 12) |
                 ((uint32_t)(s[1] & 0x3FU) << 6) | (uint32_t)(s[2] & 0x3FU);
            s += 3;
        } else {
            cp = b0;
        }
        if (cp <= 0xFFFFU) {
            dst[out++] = (uint16_t)cp;
        } else if (cp <= 0x10FFFFU) {
            if (out + 2 >= cap) break;
            cp -= 0x10000U;
            dst[out++] = (uint16_t)(0xD800U + (cp >> 10));
            dst[out++] = (uint16_t)(0xDC00U + (cp & 0x3FFU));
        }
    }
    dst[out] = 0;
    return out;
}

static size_t posix_to_win_path(const char *px, char *out, size_t cap) {
    if (!px || cap < 4) { if (cap) out[0] = '\0'; return 0; }
    size_t j = 0;
    if (px[0] == '/') { out[j++] = 'C'; out[j++] = ':'; }
    for (size_t i = 0; px[i] && j + 1 < cap; i++) {
        out[j++] = (px[i] == '/') ? '\\' : px[i];
    }
    out[j] = '\0';
    return j;
}

void win32_path_to_posix(const char *in, char *out, size_t cap) {
    if (!in || cap == 0) { if (cap) out[0] = '\0'; return; }
    /* Handle extended Win32 prefixes: \\?\UNC\, //?/UNC/, \\?\, //?/, \\.\ */
    size_t j = 0;
    if ((strncmp(in, "\\\\?\\UNC\\", 8) == 0 || strncmp(in, "//?/UNC/", 8) == 0 ||
         strncmp(in, "\\\\?\\unc\\", 8) == 0 || strncmp(in, "//?/unc/", 8) == 0)) {
        in += 8;
        if (j + 2 < cap) { out[j++] = '/'; out[j++] = '/'; }
    } else if (strncmp(in, "\\\\?\\", 4) == 0 || strncmp(in, "//?/", 4) == 0 ||
               strncmp(in, "\\\\.\\", 4) == 0 || strncmp(in, "//./", 4) == 0) {
        in += 4;
    }
    if (isalpha((unsigned char)in[0]) && in[1] == ':') in += 2;
    for (size_t i = 0; in[i] && j + 1 < cap; i++) {
        out[j++] = (in[i] == '\\') ? '/' : in[i];
    }
    out[j] = '\0';
}

#define w16_to_u8 win32_w16_to_u8
#define u8_to_w16 win32_u8_to_w16
#define win_path_to_posix win32_path_to_posix

static void crt_mkdirs(const char *path) {
    char tmp[1024];
    if (!path || !path[0]) return;
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

/* ---- Time & FILETIME (100ns ticks since 1601-01-01) ---- */
static uint64_t unix_to_filetime(time_t sec, long nsec) {
    return ((uint64_t)sec + 11644473600ULL) * 10000000ULL + (uint64_t)(nsec / 100);
}

static void w_GetSystemTimeAsFileTime(CPU64 *c, void *ud) {
    (void)ud;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint64_t ft = unix_to_filetime(tv.tv_sec, tv.tv_usec * 1000L);
    if (c->rcx) W64(c->rcx, ft);
}

static void write_systemtime(uint64_t dst, const struct tm *tm, uint16_t ms) {
    if (!dst || !tm) return;
    W16(dst + 0,  (uint16_t)(tm->tm_year + 1900));
    W16(dst + 2,  (uint16_t)(tm->tm_mon + 1));
    W16(dst + 4,  (uint16_t)tm->tm_wday);
    W16(dst + 6,  (uint16_t)tm->tm_mday);
    W16(dst + 8,  (uint16_t)tm->tm_hour);
    W16(dst + 10, (uint16_t)tm->tm_min);
    W16(dst + 12, (uint16_t)tm->tm_sec);
    W16(dst + 14, ms);
}

static void w_GetSystemTime(CPU64 *c, void *ud) {
    (void)ud;
    struct timeval tv; gettimeofday(&tv, NULL);
    struct tm tm; gmtime_r(&tv.tv_sec, &tm);
    write_systemtime(c->rcx, &tm, (uint16_t)(tv.tv_usec / 1000));
}
static void w_GetLocalTime(CPU64 *c, void *ud) {
    (void)ud;
    struct timeval tv; gettimeofday(&tv, NULL);
    struct tm tm; localtime_r(&tv.tv_sec, &tm);
    write_systemtime(c->rcx, &tm, (uint16_t)(tv.tv_usec / 1000));
}
static void w_FileTimeToSystemTime(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ft = c->rcx ? R64(c->rcx) : 0;
    time_t sec = (ft >= 116444736000000000ULL) ? (time_t)((ft - 116444736000000000ULL) / 10000000ULL) : 0;
    struct tm tm; gmtime_r(&sec, &tm);
    write_systemtime(c->rdx, &tm, (uint16_t)((ft / 10000ULL) % 1000ULL));
    c->rax = 1;
}
static void w_SystemTimeToFileTime(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W64(c->rdx, 116444736000000000ULL);
    c->rax = 1;
}
static void w_SystemTimeToTzSpecificLocalTime(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx && c->r8) memcpy((void *)(uintptr_t)c->r8, (const void *)(uintptr_t)c->rdx, 16);
    c->rax = 1;
}
static void w_GetTimeZoneInformation(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 172);
    c->rax = 0; /* TIME_ZONE_ID_UNKNOWN */
}

/* ---- FLS (Fiber Local Storage) ---- */
#define MAX_WIN_FLS 128
static pthread_key_t   g_fls_keys[MAX_WIN_FLS];
static int             g_fls_used[MAX_WIN_FLS];
static uint64_t        g_fls_callback[MAX_WIN_FLS]; /* run with the thread's value when the thread ends */
static pthread_mutex_t g_fls_mu = PTHREAD_MUTEX_INITIALIZER;

static void w_FlsAlloc(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_fls_mu);
    for (int i = 0; i < MAX_WIN_FLS; i++) {
        if (!g_fls_used[i]) {
            g_fls_used[i] = 1;
            g_fls_callback[i] = c->rcx;
            pthread_key_create(&g_fls_keys[i], NULL);
            pthread_mutex_unlock(&g_fls_mu);
            c->rax = (uint64_t)i;
            return;
        }
    }
    pthread_mutex_unlock(&g_fls_mu);
    c->rax = 0xFFFFFFFFU;
}
static void w_FlsGetValue(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rcx;
    pthread_mutex_lock(&g_fls_mu);
    uint64_t v = (idx < MAX_WIN_FLS && g_fls_used[idx])
        ? (uint64_t)(uintptr_t)pthread_getspecific(g_fls_keys[idx]) : 0;
    pthread_mutex_unlock(&g_fls_mu);
    c->rax = v;
}
static void w_FlsSetValue(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rcx;
    pthread_mutex_lock(&g_fls_mu);
    if (idx < MAX_WIN_FLS && g_fls_used[idx]) {
        pthread_setspecific(g_fls_keys[idx], (void *)(uintptr_t)c->rdx);
        c->rax = 1;
    } else c->rax = 0;
    pthread_mutex_unlock(&g_fls_mu);
}
static void w_FlsFree(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rcx;
    pthread_mutex_lock(&g_fls_mu);
    if (idx < MAX_WIN_FLS && g_fls_used[idx]) {
        pthread_key_delete(g_fls_keys[idx]);
        g_fls_used[idx] = 0;
        g_fls_callback[idx] = 0;
        c->rax = 1;
    } else c->rax = 0;
    pthread_mutex_unlock(&g_fls_mu);
}
/* End of a guest thread: hand each FLS value to its callback, as Windows does. IL2CPP relies on it to
 * unregister the thread from the garbage collector before its stack goes away. */
static void run_fls_callbacks(CPU64 *c) {
    int halted = c->halted;
    c->halted = 0;
    for (int i = 0; i < MAX_WIN_FLS; i++) {
        pthread_mutex_lock(&g_fls_mu);
        uint64_t cb = g_fls_used[i] ? g_fls_callback[i] : 0;
        uint64_t value = cb ? (uint64_t)(uintptr_t)pthread_getspecific(g_fls_keys[i]) : 0;
        if (value) pthread_setspecific(g_fls_keys[i], NULL);
        pthread_mutex_unlock(&g_fls_mu);
        if (value) rt_invoke_win64(c, cb, value, 0, 0, 0, 0, 0);
    }
    c->halted = halted;
}

/* DLL_THREAD_ATTACH / DLL_THREAD_DETACH for guest libraries: the PE TLS callbacks of a module (C++ thread_local
 * constructors and destructors), then its DllMain. */
static pthread_mutex_t g_loader_mu = PTHREAD_RECURSIVE_MUTEX_INITIALIZER; /* Windows serialises these calls too */
static uint8_t         g_thread_calls_off[256];                           /* DisableThreadLibraryCalls */

static void dll_thread_notify(CPU64 *c, size_t i, uint32_t reason) {
    if (i < sizeof(g_thread_calls_off) && g_thread_calls_off[i]) return;
    uint64_t mod = g_rt_dll_inits[i].hmodule, size = 0;
    for (size_t m = 0; m < g_rt_module_count; m++)
        if (g_rt_modules[m].map_addr == mod) size = g_rt_modules[m].mem_size;
    for (size_t t = 0; t < g_rt_init_array_count; t++)
        if (g_rt_init_array[t] - mod < size) rt_invoke_win64(c, g_rt_init_array[t], mod, reason, 0, 0, 0, 0);
    rt_invoke_win64(c, g_rt_dll_inits[i].entry, mod, reason, 0, 0, 0, 0);
}

size_t win32_guest_thread_attach(CPU64 *c) {
    pthread_mutex_lock(&g_loader_mu);
    size_t n = g_rt_dlls_attached; /* a library still being initialised must not hear about threads */
    for (size_t i = 0; i < n; i++) dll_thread_notify(c, i, 2);
    pthread_mutex_unlock(&g_loader_mu);
    return n;
}

void win32_guest_thread_detach(CPU64 *c, size_t attached) {
    int halted = c->halted; /* set when the thread ended through ExitThread */
    c->halted = 0;
    run_fls_callbacks(c);
    pthread_mutex_lock(&g_loader_mu);
    for (size_t i = attached; i-- > 0;) dll_thread_notify(c, i, 3);
    pthread_mutex_unlock(&g_loader_mu);
    c->halted = halted;
}

static void w_DisableThreadLibraryCalls(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = 0;
    for (size_t i = 0; i < g_rt_dll_init_count && i < sizeof(g_thread_calls_off); i++) {
        if (g_rt_dll_inits[i].hmodule != c->rcx) continue;
        g_thread_calls_off[i] = 1;
        c->rax = 1;
    }
}

/* ---- SRWLock, ConditionVariable, InitOnce, SList (lock-free fast lookup) ---- */
#define SRW_HASH_SIZE 65536U
#define SRW_HASH_MASK (SRW_HASH_SIZE - 1U)
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             readers;
    int             writer;
} SrwLock;
typedef struct { uint64_t addr; SrwLock        *srw; } SrwEnt;
typedef struct { uint64_t addr; pthread_cond_t  *cv; } CvEnt;
static pthread_mutex_t g_srw_map_mu = PTHREAD_MUTEX_INITIALIZER;
static SrwEnt  g_srw_ht[SRW_HASH_SIZE];
static CvEnt   g_cv_ht[SRW_HASH_SIZE];
static SrwEnt *g_srw_ov = NULL; static size_t g_srw_ov_n = 0, g_srw_ov_cap = 0;
static CvEnt  *g_cv_ov  = NULL; static size_t g_cv_ov_n  = 0, g_cv_ov_cap  = 0;

static inline uint32_t srw_hash(uint64_t a) {
    a ^= a >> 33; a *= 0xff51afd7ed558ccdULL; a ^= a >> 33;
    return (uint32_t)a & SRW_HASH_MASK;
}

static SrwLock *srw_alloc(void) {
    SrwLock *s = (SrwLock *)calloc(1, sizeof(SrwLock));
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cv, NULL);
    return s;
}
static SrwLock *get_srw(uint64_t addr) {
    uint64_t key = addr ? addr : 1ULL;
    uint32_t idx = srw_hash(key);
    for (uint32_t probe = 0; probe < 32; probe++) {
        SrwEnt *e = &g_srw_ht[(idx + probe) & SRW_HASH_MASK];
        SrwLock *s = __atomic_load_n(&e->srw, __ATOMIC_ACQUIRE);
        if (!s) break;
        if (e->addr == key) return s;
    }
    pthread_mutex_lock(&g_srw_map_mu);
    for (uint32_t probe = 0; probe < 32; probe++) {
        SrwEnt *e = &g_srw_ht[(idx + probe) & SRW_HASH_MASK];
        if (!e->srw) {
            SrwLock *s = srw_alloc();
            e->addr = key;
            __atomic_store_n(&e->srw, s, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_srw_map_mu);
            return s;
        }
        if (e->addr == key) {
            SrwLock *s = e->srw;
            pthread_mutex_unlock(&g_srw_map_mu);
            return s;
        }
    }
    for (size_t i = 0; i < g_srw_ov_n; i++) {
        if (g_srw_ov[i].addr == key) {
            SrwLock *s = g_srw_ov[i].srw;
            pthread_mutex_unlock(&g_srw_map_mu);
            return s;
        }
    }
    if (g_srw_ov_n == g_srw_ov_cap) {
        g_srw_ov_cap = g_srw_ov_cap ? g_srw_ov_cap * 2 : 64;
        g_srw_ov = (SrwEnt *)realloc(g_srw_ov, g_srw_ov_cap * sizeof(SrwEnt));
    }
    SrwLock *s = srw_alloc();
    g_srw_ov[g_srw_ov_n].addr = key; g_srw_ov[g_srw_ov_n].srw = s; g_srw_ov_n++;
    pthread_mutex_unlock(&g_srw_map_mu);
    return s;
}
static pthread_cond_t *get_cv(uint64_t addr) {
    uint64_t key = addr ? addr : 1ULL;
    uint32_t idx = srw_hash(key);
    for (uint32_t probe = 0; probe < 32; probe++) {
        CvEnt *e = &g_cv_ht[(idx + probe) & SRW_HASH_MASK];
        pthread_cond_t *cv = __atomic_load_n(&e->cv, __ATOMIC_ACQUIRE);
        if (!cv) break;
        if (e->addr == key) return cv;
    }
    pthread_mutex_lock(&g_srw_map_mu);
    for (uint32_t probe = 0; probe < 32; probe++) {
        CvEnt *e = &g_cv_ht[(idx + probe) & SRW_HASH_MASK];
        if (!e->cv) {
            pthread_cond_t *cv = (pthread_cond_t *)calloc(1, sizeof(pthread_cond_t));
            pthread_cond_init(cv, NULL);
            e->addr = key;
            __atomic_store_n(&e->cv, cv, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_srw_map_mu);
            return cv;
        }
        if (e->addr == key) {
            pthread_cond_t *cv = e->cv;
            pthread_mutex_unlock(&g_srw_map_mu);
            return cv;
        }
    }
    for (size_t i = 0; i < g_cv_ov_n; i++) {
        if (g_cv_ov[i].addr == key) {
            pthread_cond_t *cv = g_cv_ov[i].cv;
            pthread_mutex_unlock(&g_srw_map_mu);
            return cv;
        }
    }
    if (g_cv_ov_n == g_cv_ov_cap) {
        g_cv_ov_cap = g_cv_ov_cap ? g_cv_ov_cap * 2 : 64;
        g_cv_ov = (CvEnt *)realloc(g_cv_ov, g_cv_ov_cap * sizeof(CvEnt));
    }
    pthread_cond_t *cv = (pthread_cond_t *)calloc(1, sizeof(pthread_cond_t));
    pthread_cond_init(cv, NULL);
    g_cv_ov[g_cv_ov_n].addr = key; g_cv_ov[g_cv_ov_n].cv = cv; g_cv_ov_n++;
    pthread_mutex_unlock(&g_srw_map_mu);
    return cv;
}

static void w_InitializeSRWLock(CPU64 *c, void *ud)          { (void)ud; if (c->rcx) W64(c->rcx, 0); get_srw(c->rcx); }
static void w_AcquireSRWLockExclusive(CPU64 *c, void *ud) {
    (void)ud;
    SrwLock *s = get_srw(c->rcx);
    pthread_mutex_lock(&s->mu);
    while (s->writer || s->readers > 0) pthread_cond_wait(&s->cv, &s->mu);
    s->writer = 1;
    pthread_mutex_unlock(&s->mu);
}
static void w_TryAcquireSRWLockExclusive(CPU64 *c, void *ud) {
    (void)ud;
    SrwLock *s = get_srw(c->rcx);
    pthread_mutex_lock(&s->mu);
    int ok = (!s->writer && s->readers == 0);
    if (ok) s->writer = 1;
    pthread_mutex_unlock(&s->mu);
    c->rax = (uint64_t)ok;
}
static void w_ReleaseSRWLockExclusive(CPU64 *c, void *ud) {
    (void)ud;
    SrwLock *s = get_srw(c->rcx);
    pthread_mutex_lock(&s->mu);
    s->writer = 0;
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
}
/* Do not block readers behind waiting writers so recursive shared reads never deadlock. */
static void w_AcquireSRWLockShared(CPU64 *c, void *ud) {
    (void)ud;
    SrwLock *s = get_srw(c->rcx);
    pthread_mutex_lock(&s->mu);
    while (s->writer) pthread_cond_wait(&s->cv, &s->mu);
    s->readers++;
    pthread_mutex_unlock(&s->mu);
}
static void w_TryAcquireSRWLockShared(CPU64 *c, void *ud) {
    (void)ud;
    SrwLock *s = get_srw(c->rcx);
    pthread_mutex_lock(&s->mu);
    int ok = !s->writer;
    if (ok) s->readers++;
    pthread_mutex_unlock(&s->mu);
    c->rax = (uint64_t)ok;
}
static void w_ReleaseSRWLockShared(CPU64 *c, void *ud) {
    (void)ud;
    SrwLock *s = get_srw(c->rcx);
    pthread_mutex_lock(&s->mu);
    if (s->readers > 0 && --s->readers == 0) pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
}
static void w_InitializeConditionVariable(CPU64 *c, void *ud){ (void)ud; get_cv(c->rcx); }
static void w_WakeConditionVariable(CPU64 *c, void *ud)      { (void)ud; pthread_cond_signal(get_cv(c->rcx)); }
static void w_WakeAllConditionVariable(CPU64 *c, void *ud)   { (void)ud; pthread_cond_broadcast(get_cv(c->rcx)); }
extern pthread_mutex_t *win32_lookup_cs(uint64_t addr);
extern void win32_set_last_error(uint32_t err);
/* Record why a file call on `px` failed. .NET reads GetLastError()==0 after a failed
 * GetFileAttributesEx as "the file exists", so every failure path must report something. */
static void fs_fail(const char *px) {
    int e = errno;
    uint32_t w;
    switch (e) {
    case EACCES: case EPERM: case EISDIR: w = 5U; break; /* ERROR_ACCESS_DENIED */
    case EEXIST:       w = 183U; break; /* ERROR_ALREADY_EXISTS */
    case ENOTEMPTY:    w = 145U; break; /* ERROR_DIR_NOT_EMPTY */
    case ENOSPC:       w = 112U; break; /* ERROR_DISK_FULL */
    case ENAMETOOLONG: w = 206U; break; /* ERROR_FILENAME_EXCED_RANGE */
    case ENOTDIR:      w = 3U; break;
    case ENOENT: {     /* a missing leaf is FILE_NOT_FOUND, a missing directory PATH_NOT_FOUND */
        char dir[1024];
        struct stat st;
        snprintf(dir, sizeof(dir), "%s", px ? px : "");
        size_t n = strlen(dir);
        while (n > 1 && dir[n - 1] == '/') dir[--n] = 0;
        char *sl = strrchr(dir, '/');
        if (sl && sl != dir) *sl = 0;
        w = (!sl || sl == dir || stat(dir, &st) == 0) ? 2U : 3U;
        break;
    }
    default: w = 2U; break;
    }
    win32_set_last_error(w);
}
static void sleep_cv_with_mutex(CPU64 *c, pthread_mutex_t *mu) {
    uint32_t ms = (uint32_t)c->r8;
    int rc;
    if (ms == 0xFFFFFFFFU) {
        rc = pthread_cond_wait(get_cv(c->rcx), mu);
    } else {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += (time_t)(ms / 1000U);
        ts.tv_nsec += (long)(ms % 1000U) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        rc = pthread_cond_timedwait(get_cv(c->rcx), mu, &ts);
    }
    if (rc == 0) {
        c->rax = 1;
    } else {
        if (rc == ETIMEDOUT) win32_set_last_error(1460U /* ERROR_TIMEOUT */);
        c->rax = 0;
    }
}
static void w_SleepConditionVariableSRW(CPU64 *c, void *ud) {
    (void)ud;
    SrwLock *s = get_srw(c->rdx);
    pthread_cond_t *cv = get_cv(c->rcx);
    uint32_t ms = (uint32_t)c->r8;
    int shared = (c->r9 & 1ULL) != 0; /* CONDITION_VARIABLE_LOCKMODE_SHARED */
    pthread_mutex_lock(&s->mu);
    if (shared) {
        if (s->readers > 0 && --s->readers == 0) pthread_cond_broadcast(&s->cv);
    } else {
        s->writer = 0;
        pthread_cond_broadcast(&s->cv);
    }
    int rc;
    if (ms == 0xFFFFFFFFU) {
        rc = pthread_cond_wait(cv, &s->mu);
    } else {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += (time_t)(ms / 1000U);
        ts.tv_nsec += (long)(ms % 1000U) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        rc = pthread_cond_timedwait(cv, &s->mu, &ts);
    }
    if (shared) {
        while (s->writer) pthread_cond_wait(&s->cv, &s->mu);
        s->readers++;
    } else {
        while (s->writer || s->readers > 0) pthread_cond_wait(&s->cv, &s->mu);
        s->writer = 1;
    }
    pthread_mutex_unlock(&s->mu);
    if (rc == 0) {
        c->rax = 1;
    } else {
        if (rc == ETIMEDOUT) win32_set_last_error(1460U /* ERROR_TIMEOUT */);
        c->rax = 0;
    }
}
static void w_SleepConditionVariableCS(CPU64 *c, void *ud) {
    (void)ud;
    sleep_cv_with_mutex(c, win32_lookup_cs(c->rdx));
}
static void w_InitializeSListHead(CPU64 *c, void *ud)        { (void)ud; if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 16); }

static pthread_mutex_t g_init_once_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_init_once_cv = PTHREAD_COND_INITIALIZER;
static void w_InitOnceBeginInitialize(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t *once = (uint64_t *)(uintptr_t)c->rcx;
    uint32_t flags = (uint32_t)c->rdx;
    uint64_t pending_va = c->r8;
    uint64_t ctx_va = c->r9;
    pthread_mutex_lock(&g_init_once_mu);
    for (;;) {
        uint64_t cur = __atomic_load_n(once, __ATOMIC_ACQUIRE);
        if (cur & 2ULL) { /* already completed */
            pthread_mutex_unlock(&g_init_once_mu);
            if (pending_va) W32(pending_va, 0);
            if (ctx_va) W64(ctx_va, cur & ~3ULL);
            c->rax = 1;
            return;
        }
        if (flags & 1) { /* INIT_ONCE_CHECK_ONLY */
            pthread_mutex_unlock(&g_init_once_mu);
            if (pending_va) W32(pending_va, 0);
            c->rax = 0;
            return;
        }
        if (!(cur & 1ULL)) {
            __atomic_store_n(once, 1ULL, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_init_once_mu);
            if (pending_va) W32(pending_va, 1);
            c->rax = 1;
            return;
        }
        pthread_cond_wait(&g_init_once_cv, &g_init_once_mu);
    }
}
static void w_InitOnceComplete(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t *once = (uint64_t *)(uintptr_t)c->rcx;
    uint32_t flags = (uint32_t)c->rdx;
    uint64_t ctx = c->r8;
    pthread_mutex_lock(&g_init_once_mu);
    if (flags & 4U /* INIT_ONCE_INIT_FAILED */) __atomic_store_n(once, 0ULL, __ATOMIC_RELEASE);
    else __atomic_store_n(once, (ctx & ~3ULL) | 2ULL, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&g_init_once_cv);
    pthread_mutex_unlock(&g_init_once_mu);
    c->rax = 1;
}
static void w_InitOnceExecuteOnce(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t *once = (uint64_t *)(uintptr_t)c->rcx;
    uint64_t cb = c->rdx, param = c->r8, ctx_va = c->r9;
    pthread_mutex_lock(&g_init_once_mu);
    for (;;) {
        uint64_t cur = __atomic_load_n(once, __ATOMIC_ACQUIRE);
        if (cur & 2ULL) {
            pthread_mutex_unlock(&g_init_once_mu);
            if (ctx_va) W64(ctx_va, cur & ~3ULL);
            c->rax = 1;
            return;
        }
        if (!(cur & 1ULL)) {
            __atomic_store_n(once, 1ULL, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_init_once_mu);
            uint64_t ok = rt_invoke_win64(c, cb, c->rcx, param, ctx_va, 0, 0, 0);
            uint64_t out_ctx = ctx_va ? R64(ctx_va) : 0;
            pthread_mutex_lock(&g_init_once_mu);
            __atomic_store_n(once, ok ? ((out_ctx & ~3ULL) | 2ULL) : 0ULL, __ATOMIC_RELEASE);
            pthread_cond_broadcast(&g_init_once_cv);
            pthread_mutex_unlock(&g_init_once_mu);
            c->rax = ok ? 1 : 0;
            return;
        }
        pthread_cond_wait(&g_init_once_cv, &g_init_once_mu);
    }
}

/* ---- Process / Environment / CommandLine / StartupInfo ---- */
static char     *g_cmdline_a = NULL;
static uint16_t *g_cmdline_w = NULL;

static void build_cmdlines(void) {
    if (g_cmdline_a) return;
    size_t cap = 4096;
    g_cmdline_a = (char *)calloc(1, cap);
    size_t pos = 0;
    for (int i = 0; i < g_rt_argc; i++) {
        if (i > 0 && pos + 1 < cap) g_cmdline_a[pos++] = ' ';
        const char *a = g_rt_argv[i];
        int need_q = (strchr(a, ' ') != NULL);
        if (need_q && pos + 1 < cap) g_cmdline_a[pos++] = '"';
        for (size_t k = 0; a[k] && pos + 2 < cap; k++) g_cmdline_a[pos++] = a[k];
        if (need_q && pos + 1 < cap) g_cmdline_a[pos++] = '"';
    }
    g_cmdline_a[pos] = '\0';
    g_cmdline_w = (uint16_t *)calloc(pos + 2, 2);
    u8_to_w16(g_cmdline_a, g_cmdline_w, pos + 2);
}

static void w_GetCommandLineA(CPU64 *c, void *ud) { (void)ud; build_cmdlines(); c->rax = (uint64_t)(uintptr_t)g_cmdline_a; }
static void w_GetCommandLineW(CPU64 *c, void *ud) { (void)ud; build_cmdlines(); c->rax = (uint64_t)(uintptr_t)g_cmdline_w; }

static void w_GetEnvironmentStringsW(CPU64 *c, void *ud) {
    (void)ud;
    size_t total = 4;
    for (char **e = g_rt_envp; e && *e; e++) total += strlen(*e) + 1;
    uint16_t *buf = (uint16_t *)calloc(total + 2, 2);
    size_t pos = 0;
    for (char **e = g_rt_envp; e && *e; e++) {
        pos += u8_to_w16(*e, buf + pos, total - pos) + 1;
    }
    buf[pos] = 0;
    c->rax = (uint64_t)(uintptr_t)buf;
}
static void w_FreeEnvironmentStringsW(CPU64 *c, void *ud) { (void)ud; free((void *)(uintptr_t)c->rcx); c->rax = 1; }
static const char *win32_getenv_or_synth(const char *name, char *buf, size_t cap) {
    if (!name) return NULL;
    const char *v = getenv(name);
    if (v) return v;
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    if (strcasecmp(name, "APPDATA") == 0 || strcasecmp(name, "LOCALAPPDATA") == 0) {
        char px[1024];
        rt_app_support_dir(home, px, sizeof(px));
        crt_mkdirs(px);
        posix_to_win_path(px, buf, cap);
        return buf;
    }
    if (strcasecmp(name, "USERPROFILE") == 0) {
        posix_to_win_path(home, buf, cap);
        return buf;
    }
    return NULL;
}
static void w_GetEnvironmentVariableA(CPU64 *c, void *ud) {
    (void)ud;
    char sbuf[1024];
    const char *v = win32_getenv_or_synth((const char *)(uintptr_t)c->rcx, sbuf, sizeof(sbuf));
    if (!v) { win32_set_last_error(203U /* ERROR_ENVVAR_NOT_FOUND */); c->rax = 0; return; }
    win32_set_last_error(0);
    size_t n = strlen(v);
    if (c->rdx && c->r8 > n) { memcpy((void *)(uintptr_t)c->rdx, v, n + 1); c->rax = n; }
    else c->rax = n + 1;
}
static void w_SetEnvironmentVariableA(CPU64 *c, void *ud) {
    (void)ud;
    const char *k = (const char *)(uintptr_t)c->rcx;
    const char *v = (const char *)(uintptr_t)c->rdx;
    if (k) { if (v) setenv(k, v, 1); else unsetenv(k); }
    c->rax = 1;
}
static void w_SetEnvironmentVariableW(CPU64 *c, void *ud) {
    (void)ud;
    char k[256], v[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, k, sizeof(k));
    if (c->rdx) { w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, v, sizeof(v)); setenv(k, v, 1); }
    else unsetenv(k);
    c->rax = 1;
}

static void w_GetStartupInfoW(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) { memset((void *)(uintptr_t)c->rcx, 0, 104); W32(c->rcx, 104); }
}
static void w_GetCurrentProcess(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)-1LL; }
static void w_GetCurrentThread(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)-2LL; }
static void w_GetCurrentProcessorNumber(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w_EncodePointer(CPU64 *c, void *ud)     { (void)ud; c->rax = c->rcx; }
static void w_DecodePointer(CPU64 *c, void *ud)     { (void)ud; c->rax = c->rcx; }
static void w_IsDebuggerPresent(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w_IsProcessorFeaturePresent(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t f = (uint32_t)c->rcx;
    /* SSE(6), SSE2(10), SSE3(13), CMPXCHG16B(14), RDTSC(8), FASTFAIL(23) */
    c->rax = (f == 6 || f == 8 || f == 10 || f == 13 || f == 23) ? 1 : 0;
}
static void w_GetACP(CPU64 *c, void *ud) { (void)ud; c->rax = 65001; /* UTF-8 */ }
static void w_GetOEMCP(CPU64 *c, void *ud) { (void)ud; c->rax = 65001; }
static void w_IsValidCodePage(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void w_GetCPInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) { memset((void *)(uintptr_t)c->rdx, 0, 20); W32(c->rdx, 1); W8(c->rdx + 4, '?'); }
    c->rax = 1;
}
static void w_GetFileType(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx <= 3) c->rax = 2; /* FILE_TYPE_CHAR */
    else c->rax = 1; /* FILE_TYPE_DISK */
}
static void w_GetModuleHandleExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = (uint32_t)c->rcx;
    uint64_t out_va = c->r8;
    uint64_t base = 0;
    if (flags & 4) { /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */
        uint64_t addr = c->rdx;
        for (size_t i = 0; i < g_rt_module_count; i++) {
            if (addr >= g_rt_modules[i].map_addr && addr < g_rt_modules[i].map_addr + g_rt_modules[i].mem_size) {
                base = g_rt_modules[i].map_addr;
                break;
            }
        }
    } else if (c->rdx) {
        char buf[260];
        w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, buf, sizeof(buf));
        base = rt_find_module_base(buf);
    } else {
        base = rt_find_module_base(NULL);
    }
    if (out_va) W64(out_va, base);
    c->rax = (base != 0) ? 1 : 0;
}
static void w_HeapSize(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->r8 ? (uint64_t)malloc_size((const void *)(uintptr_t)c->r8) : 0;
}
static void w_msize(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? (uint64_t)malloc_size((const void *)(uintptr_t)c->rcx) : 0;
}
static void w_LocalFree(CPU64 *c, void *ud){ (void)ud; free((void *)(uintptr_t)c->rcx); c->rax = 0; }
static void w_GetLargePageMinimum(CPU64 *c, void *ud) { (void)ud; c->rax = 2 * 1024 * 1024; }
static void w_GetVersion(CPU64 *c, void *ud) { (void)ud; c->rax = 0x4A61000AULL; /* Win10 */ }
static void w_GetVersionExA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        W32(c->rcx + 4, 10); W32(c->rcx + 8, 0); W32(c->rcx + 12, 19045); W32(c->rcx + 16, 2);
    }
    c->rax = 1;
}
static void w_GlobalMemoryStatusEx(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    uint64_t memsize = 16ULL * 1024 * 1024 * 1024;
    size_t sz = sizeof(memsize);
    sysctlbyname("hw.memsize", &memsize, &sz, NULL, 0);
    W32(c->rcx + 0, 64); W32(c->rcx + 4, 30);
    W64(c->rcx + 8, memsize); W64(c->rcx + 16, memsize / 2);
    W64(c->rcx + 24, memsize); W64(c->rcx + 32, memsize / 2);
    W64(c->rcx + 40, 1ULL << 46); W64(c->rcx + 48, 1ULL << 45);
    W64(c->rcx + 56, 0);
    c->rax = 1;
}
static void w_GetProcessAffinityMask(CPU64 *c, void *ud) {
    (void)ud;
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    uint64_t mask = (ncpu >= 64) ? ~0ULL : ((1ULL << ncpu) - 1ULL);
    if (c->rdx) W64(c->rdx, mask);
    if (c->r8)  W64(c->r8, mask);
    c->rax = 1;
}
static void w_GetNumaHighestNodeNumber(CPU64 *c, void *ud) { (void)ud; if (c->rcx) W32(c->rcx, 0); c->rax = 1; }
static void w_GetNumaProcessorNode(CPU64 *c, void *ud)     { (void)ud; if (c->rdx) W8(c->rdx, 0); c->rax = 1; }
static void w_GetNumaNodeProcessorMask(CPU64 *c, void *ud) { (void)ud; if (c->rdx) W64(c->rdx, 0xFFULL); c->rax = 1; }
static void w_SwitchToThread(CPU64 *c, void *ud) { (void)ud; sched_yield(); c->rax = 1; }
static void w_SleepEx(CPU64 *c, void *ud) { (void)ud; usleep((useconds_t)c->rcx * 1000U); c->rax = 0; }
static void w_TerminateProcess(CPU64 *c, void *ud) {
    (void)ud;
    if (getenv("ELF64_TRACE") || getenv("ELF64_EXIT_TRACE")) {
        fprintf(stderr, "[win32] TerminateProcess(code=%d) caller=0x%llx\n",
                (int)c->rdx, (unsigned long long)R64(c->rsp));
        void *bt[64];
        int n = backtrace(bt, 64);
        backtrace_symbols_fd(bt, n, 2);
    }
    c->exit_code = (int)c->rdx; c->halted = 1; c->rax = 1;
}
static void w_ExitThread(CPU64 *c, void *ud)                  { (void)ud; c->halted = 1; }

/* ---- Filesystem (CreateFileA/W, ReadFile, GetFileAttributesA/W, Dir, Paths) ---- */
static void w_GetCurrentDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    char cwd[1024], win[1024];
    if (!getcwd(cwd, sizeof(cwd))) { c->rax = 0; return; }
    size_t n = posix_to_win_path(cwd, win, sizeof(win));
    if (c->rdx && c->rcx > n) { memcpy((void *)(uintptr_t)c->rdx, win, n + 1); c->rax = n; }
    else c->rax = n + 1;
}
static void w_GetCurrentDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    char cwd[1024], win[1024];
    if (!getcwd(cwd, sizeof(cwd))) { c->rax = 0; return; }
    size_t n = posix_to_win_path(cwd, win, sizeof(win));
    if (c->rdx && c->rcx > n) c->rax = u8_to_w16(win, (uint16_t *)(uintptr_t)c->rdx, (size_t)c->rcx);
    else c->rax = n + 1;
}
static void w_SetCurrentDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win_path_to_posix(u8, px, sizeof(px));
    c->rax = (chdir(px) == 0) ? 1 : 0;
}
static void w_GetFullPathNameW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024], resolved[1024], win[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win_path_to_posix(u8, px, sizeof(px));
    const char *res = realpath(px, resolved) ? resolved : px;
    size_t n = posix_to_win_path(res, win, sizeof(win));
    if (c->r8 && c->rdx > n) {
        u8_to_w16(win, (uint16_t *)(uintptr_t)c->r8, (size_t)c->rdx);
        if (c->r9) {
            uint16_t *wbuf = (uint16_t *)(uintptr_t)c->r8;
            uint16_t *last = wbuf;
            for (uint16_t *p = wbuf; *p; p++) if (*p == '/' || *p == '\\') last = p + 1;
            W64(c->r9, (uint64_t)(uintptr_t)last);
        }
        c->rax = n;
    } else c->rax = n + 1;
}
static uint32_t posix_stat_attrs(const char *path) {
    char px[1024];
    win_path_to_posix(path, px, sizeof(px));
    struct stat st;
    if (stat(px, &st) != 0) { fs_fail(px); return 0xFFFFFFFFU; }
    return S_ISDIR(st.st_mode) ? 0x10U : 0x80U;
}
static void w_GetFileAttributesA(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? posix_stat_attrs((const char *)(uintptr_t)c->rcx) : 0xFFFFFFFFU;
}
static void w_GetFileAttributesW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    c->rax = posix_stat_attrs(u8);
    if (getenv("ELF64_FS_LOG")) fprintf(stderr, "[fs] GetFileAttributesW('%s') -> 0x%llx\n", u8, (unsigned long long)c->rax);
}
static void w_PathFileExistsW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    c->rax = (posix_stat_attrs(u8) != 0xFFFFFFFFU) ? 1U : 0U;
}
/* WIN32_FILE_ATTRIBUTE_DATA */
static uint64_t fill_attribute_data(const char *px, uint64_t out) {
    struct stat st;
    if (stat(px, &st) != 0) { fs_fail(px); return 0; }
    if (out) {
        W32(out + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
        W64(out + 4, unix_to_filetime(st.st_birthtimespec.tv_sec, st.st_birthtimespec.tv_nsec));
        W64(out + 12, unix_to_filetime(st.st_atimespec.tv_sec, st.st_atimespec.tv_nsec));
        W64(out + 20, unix_to_filetime(st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec));
        W32(out + 28, S_ISDIR(st.st_mode) ? 0U : (uint32_t)((uint64_t)st.st_size >> 32));
        W32(out + 32, S_ISDIR(st.st_mode) ? 0U : (uint32_t)st.st_size);
    }
    return 1;
}
static void w_GetFileAttributesExA(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024];
    win_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = fill_attribute_data(px, c->r8);
}
static void w_GetFileAttributesExW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win_path_to_posix(u8, px, sizeof(px));
    c->rax = fill_attribute_data(px, c->r8);
}
static void w_CreateDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (mkdir(px, 0755) == 0 || errno == EEXIST) ? 1 : 0;
    if (!c->rax) fs_fail(px);
}
static void w_CreateDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024]; w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win_path_to_posix(u8, px, sizeof(px));
    for (char *p = px + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(px, 0755); *p = '/'; }
    }
    c->rax = (mkdir(px, 0755) == 0 || errno == EEXIST) ? 1 : 0;
    if (!c->rax) fs_fail(px);
}
static void w_GetTempPathA(CPU64 *c, void *ud) {
    (void)ud;
    const char *t = "/tmp/";
    if (c->rdx && c->rcx > 5) memcpy((void *)(uintptr_t)c->rdx, t, 6);
    c->rax = 5;
}
static void w_GetTempPathW(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx && c->rcx > 5) u8_to_w16("/tmp/", (uint16_t *)(uintptr_t)c->rdx, (size_t)c->rcx);
    c->rax = 5;
}

/* Simple fd-backed CreateFileA/W handles (offset by 0x20000 to avoid colliding with WH_*) */
static uint64_t open_win_file(const char *path, uint32_t access, uint32_t disp) {
    char px[1024];
    win_path_to_posix(path, px, sizeof(px));
    int flags = O_RDONLY;
    if ((access & 0x40000000U) && (access & 0x80000000U)) flags = O_RDWR;
    else if (access & 0x40000000U) flags = O_WRONLY;
    if (disp == 2 /* CREATE_ALWAYS */) flags |= O_CREAT | O_TRUNC;
    else if (disp == 1 /* CREATE_NEW */) flags |= O_CREAT | O_EXCL;
    else if (disp == 4 /* OPEN_ALWAYS */) flags |= O_CREAT;
    else if (disp == 5 /* TRUNCATE_EXISTING */) flags |= O_TRUNC;
    int fd = open(px, flags, 0644);
    if (getenv("ELF64_TRACE")) {
        fprintf(stderr, "[fs] open('%s', flags=0x%x) -> fd=%d\n", px, flags, fd);
    }
    if (fd < 0) { if (errno == EEXIST) win32_set_last_error(80U /* ERROR_FILE_EXISTS */); else fs_fail(px); return WIN32_INVALID_HANDLE; }
    win32_set_last_error(0);
    return win32_fd_to_handle(fd);
}
/* ---- File Mapping (CreateFileMappingA/W, MapViewOfFile, UnmapViewOfFile) ---- */
typedef struct {
    int      used;
    int      fd;     /* dup'd fd or -1 for anonymous mapping */
    size_t   max_sz;
    uint32_t prot;
} WinFileMap;

typedef struct {
    void  *base;
    void  *raw; /* page-aligned mmap base (differs from base when file offset isn't page-aligned) */
    size_t len;
} WinMapView;

#define MAX_WIN_MAPS  WIN32_HANDLE_MAP_MAX
#define MAX_WIN_VIEWS 256
static WinFileMap g_win_maps[MAX_WIN_MAPS];
static WinMapView g_win_views[MAX_WIN_VIEWS];
static pthread_mutex_t g_win_map_mu = PTHREAD_MUTEX_INITIALIZER;

int win32_close_file_mapping(uint64_t h) {
    if (h < WIN32_HANDLE_MAP_BASE || h >= WIN32_HANDLE_MAP_BASE + MAX_WIN_MAPS) return 0;
    uint64_t idx = h - WIN32_HANDLE_MAP_BASE;
    pthread_mutex_lock(&g_win_map_mu);
    if (g_win_maps[idx].used) {
        if (g_win_maps[idx].fd >= 0) close(g_win_maps[idx].fd);
        g_win_maps[idx].used = 0;
        g_win_maps[idx].fd = -1;
    }
    pthread_mutex_unlock(&g_win_map_mu);
    return 1;
}

static void w_CreateFileMappingCommon(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hfile = c->rcx;
    uint32_t fl_prot = (uint32_t)c->r8;
    uint32_t max_hi = (uint32_t)c->r9;
    uint32_t max_lo = (uint32_t)win64_arg_i(c, 4);
    uint64_t max_sz = ((uint64_t)max_hi << 32) | (uint64_t)max_lo;
    int fd = -1;
    if (hfile != WIN32_INVALID_HANDLE) {
        int orig_fd = win32_handle_to_fd(hfile);
        if (orig_fd < 0) { c->rax = 0; return; }
        struct stat st;
        if (fstat(orig_fd, &st) != 0) { c->rax = 0; return; }
        if (max_sz == 0) max_sz = (size_t)st.st_size;
        fd = dup(orig_fd);
        if (fd < 0) { c->rax = 0; return; }
    } else if (max_sz == 0) {
        max_sz = 4096;
    }
    pthread_mutex_lock(&g_win_map_mu);
    uint64_t out_h = 0;
    for (uint32_t i = 0; i < MAX_WIN_MAPS; i++) {
        if (!g_win_maps[i].used) {
            g_win_maps[i].used = 1;
            g_win_maps[i].fd = fd;
            g_win_maps[i].max_sz = (size_t)max_sz;
            g_win_maps[i].prot = fl_prot;
            out_h = WIN32_HANDLE_MAP_BASE + (uint64_t)i;
            break;
        }
    }
    pthread_mutex_unlock(&g_win_map_mu);
    if (!out_h && fd >= 0) close(fd);
    c->rax = out_h;
}

static void w_MapViewOfFile(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hmap = c->rcx;
    uint32_t access = (uint32_t)c->rdx;
    uint64_t off = ((uint64_t)(uint32_t)c->r8 << 32) | (uint64_t)(uint32_t)c->r9;
    size_t nbytes = (size_t)win64_arg_i(c, 4);
    if (hmap < WIN32_HANDLE_MAP_BASE || hmap >= WIN32_HANDLE_MAP_BASE + MAX_WIN_MAPS) { c->rax = 0; return; }
    uint64_t idx = hmap - WIN32_HANDLE_MAP_BASE;
    pthread_mutex_lock(&g_win_map_mu);
    if (!g_win_maps[idx].used) { pthread_mutex_unlock(&g_win_map_mu); c->rax = 0; return; }
    int fd = g_win_maps[idx].fd;
    size_t max_sz = g_win_maps[idx].max_sz;
    uint32_t fl_prot = g_win_maps[idx].prot;
    pthread_mutex_unlock(&g_win_map_mu);
    if (nbytes == 0) nbytes = (max_sz > off) ? (max_sz - (size_t)off) : 4096;
    if (fd >= 0 && max_sz > 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && (uint64_t)st.st_size < max_sz && (fl_prot & 0xCCU))
            (void)ftruncate(fd, (off_t)max_sz);
    }
    uint64_t pg = (uint64_t)getpagesize();
    uint64_t off_a = off & ~(pg - 1ULL);
    size_t delta = (size_t)(off - off_a);
    size_t map_len = nbytes + delta;
    int mprot = PROT_READ;
    if ((access & 0x2U /* FILE_MAP_WRITE */) || (fl_prot & 0xCCU)) mprot |= PROT_WRITE;
    int is_copy = (access & 0x1U /* FILE_MAP_COPY */) && !(access & 0x000F0000U /* ALL_ACCESS */);
    int mflags = (fd >= 0) ? MAP_PRIVATE : (MAP_PRIVATE | MAP_ANON);
    if (fd >= 0 && (access & 0x2U) && !is_copy) mflags = MAP_SHARED;
    void *p = mmap(NULL, map_len, mprot, mflags, fd, (off_t)off_a);
    if (p == MAP_FAILED && (mprot & PROT_WRITE)) {
        p = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, (off_t)off_a);
    }
    if (p == MAP_FAILED) { c->rax = 0; return; }
    void *ret = (uint8_t *)p + delta;
    pthread_mutex_lock(&g_win_map_mu);
    for (int i = 0; i < MAX_WIN_VIEWS; i++) {
        if (!g_win_views[i].base) { g_win_views[i].base = ret; g_win_views[i].raw = p; g_win_views[i].len = map_len; break; }
    }
    pthread_mutex_unlock(&g_win_map_mu);
    c->rax = (uint64_t)(uintptr_t)ret;
}

static void w_UnmapViewOfFile(CPU64 *c, void *ud) {
    (void)ud;
    void *base = (void *)(uintptr_t)c->rcx;
    if (!base) { c->rax = 0; return; }
    pthread_mutex_lock(&g_win_map_mu);
    for (int i = 0; i < MAX_WIN_VIEWS; i++) {
        if (g_win_views[i].base == base) {
            munmap(g_win_views[i].raw ? g_win_views[i].raw : g_win_views[i].base, g_win_views[i].len);
            g_win_views[i].base = NULL;
            g_win_views[i].raw = NULL;
            g_win_views[i].len = 0;
            dyn_x86_invalidate();
            break;
        }
    }
    pthread_mutex_unlock(&g_win_map_mu);
    c->rax = 1;
}

static void w_CreateFileA(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = open_win_file((const char *)(uintptr_t)c->rcx, (uint32_t)c->rdx, (uint32_t)win64_arg_i(c, 4));
}
static void w_CreateFileW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024]; w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    c->rax = open_win_file(u8, (uint32_t)c->rdx, (uint32_t)win64_arg_i(c, 4));
    if (getenv("ELF64_FS_LOG")) fprintf(stderr, "[fs] CreateFileW('%s') -> 0x%llx\n", u8, (unsigned long long)c->rax);
}
static void w_ReadFile(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (c->rcx == 1) ? STDIN_FILENO : win32_handle_to_fd(c->rcx);
    if (fd < 0) { c->rax = 0; return; }
    uint64_t ov = win64_arg_i(c, 4);
    uint32_t req = (uint32_t)c->r8;
    ssize_t n;
    if (ov) {
        uint64_t off = (uint64_t)R32(ov + 16) | ((uint64_t)R32(ov + 20) << 32);
        n = pread(fd, (void *)(uintptr_t)c->rdx, (size_t)req, (off_t)off);
        uint64_t st = 0;
        if (n < 0) {
            st = (errno == EBADF) ? 6U : (errno == EACCES || errno == EPERM) ? 5U : 1117U;
            win32_set_last_error((uint32_t)st);
        } else if (n == 0 && req > 0) {
            st = 0xC0000011ULL; /* STATUS_END_OF_FILE */
            win32_set_last_error(38U /* ERROR_HANDLE_EOF */);
        }
        __atomic_store_n((uint64_t *)(uintptr_t)(ov + 0), st, __ATOMIC_RELEASE);
        W64(ov + 8, n >= 0 ? (uint64_t)n : 0ULL);
        uint64_t hev = R64(ov + 24) & ~1ULL;
        if (hev) {
            void *sud = NULL;
            RTShimFn set_ev = rt_find_shim("SetEvent", &sud);
            if (set_ev) { CPU64 tmp = {0}; tmp.rcx = hev; set_ev(&tmp, sud); }
        }
    } else {
        n = read(fd, (void *)(uintptr_t)c->rdx, (size_t)req);
    }
    if (getenv("ELF64_TRACE")) {
        fprintf(stderr, "[fs] read(fd=%d, len=%u, ov=0x%llx) -> %zd\n",
                fd, req, (unsigned long long)ov, n);
    }
    if (c->r9) W32(c->r9, n >= 0 ? (uint32_t)n : 0);
    c->rax = (n >= 0) ? 1 : 0;
}
static void w_GetOverlappedResult(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ov = c->rdx, p_bytes = c->r8;
    int wait = (c->r9 != 0);
    if (!ov) { win32_set_last_error(87U); c->rax = 0; return; }
    uint64_t st = __atomic_load_n((uint64_t *)(uintptr_t)ov, __ATOMIC_ACQUIRE);
    if (st == 0x103ULL /* STATUS_PENDING */) {
        if (!wait) { win32_set_last_error(996U /* ERROR_IO_INCOMPLETE */); c->rax = 0; return; }
        uint64_t hev = R64(ov + 24) & ~1ULL;
        if (hev) {
            void *sud = NULL;
            RTShimFn wfs = rt_find_shim("WaitForSingleObject", &sud);
            if (wfs) { CPU64 tmp = {0}; tmp.rcx = hev; tmp.rdx = 0xFFFFFFFFU; wfs(&tmp, sud); }
        }
        st = __atomic_load_n((uint64_t *)(uintptr_t)ov, __ATOMIC_ACQUIRE);
        if (st == 0x103ULL) { win32_set_last_error(996U); c->rax = 0; return; }
    }
    if (p_bytes) W32(p_bytes, (uint32_t)R64(ov + 8));
    if (st == 0) { c->rax = 1; return; }
    win32_set_last_error(st == 0xC0000011ULL ? 38U /* ERROR_HANDLE_EOF */ : (uint32_t)st);
    c->rax = 0;
}
static void w_GetFileSizeEx(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { c->rax = 0; return; }
    if (c->rdx) W64(c->rdx, (uint64_t)st.st_size);
    c->rax = 1;
}
static void w_SetFilePointerEx(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    if (fd < 0) { c->rax = 0; return; }
    int whence = (c->r9 == 1) ? SEEK_CUR : ((c->r9 == 2) ? SEEK_END : SEEK_SET);
    off_t r = lseek(fd, (off_t)c->rdx, whence);
    if (r < 0) { c->rax = 0; return; }
    if (c->r8) W64(c->r8, (uint64_t)r);
    c->rax = 1;
}
static void w_FlushFileBuffers(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void w_WriteConsoleW(CPU64 *c, void *ud) {
    (void)ud;
    char buf[2048];
    uint32_t cnt = (uint32_t)c->r8;
    const uint16_t *w = (const uint16_t *)(uintptr_t)c->rdx;
    size_t n = 0;
    for (uint32_t i = 0; i < cnt && n + 1 < sizeof(buf); i++) buf[n++] = (w[i] < 128) ? (char)w[i] : '?';
    fwrite(buf, 1, n, (c->rcx == 3) ? stderr : stdout);
    if (c->r9) W32(c->r9, cnt);
    c->rax = 1;
}
static void w_OutputDebugStringW(CPU64 *c, void *ud) {
    (void)ud;
    char buf[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, buf, sizeof(buf));
    fprintf(stderr, "[ODS] %s", buf);
}
/* ---- Real POSIX FindFirstFileA/W + FindNextFileA/W + FindClose ---- */
typedef struct {
    DIR  *dir;
    char  dir_path[1024];
    char  pattern[256];
} WinFindObj;

static WinFindObj *g_finds[WIN32_HANDLE_FIND_MAX];

static int match_wildcard(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return 1;
            for (; *str; str++) if (match_wildcard(pat, str)) return 1;
            return 0;
        }
        if (*pat == '?' || tolower((unsigned char)*pat) == tolower((unsigned char)*str)) {
            if (!*str) return 0;
            pat++; str++;
        } else return 0;
    }
    return *str == '\0';
}

static int fill_find_next(WinFindObj *fo, uint64_t data_va, int is_wide) {
    struct dirent *de;
    while ((de = readdir(fo->dir)) != NULL) {
        if (!match_wildcard(fo->pattern, de->d_name)) continue;
        char full[1280];
        snprintf(full, sizeof(full), "%s/%s", fo->dir_path, de->d_name);
        struct stat st;
        memset(&st, 0, sizeof(st));
        stat(full, &st);
        uint32_t attrs = S_ISDIR(st.st_mode) ? 0x10U : 0x80U;
        uint64_t mft = unix_to_filetime(st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec);
        if (is_wide) {
            memset((void *)(uintptr_t)data_va, 0, 592);
            W32(data_va + 0, attrs);
            W64(data_va + 20, mft);
            W32(data_va + 28, (uint32_t)((uint64_t)st.st_size >> 32));
            W32(data_va + 32, (uint32_t)st.st_size);
            u8_to_w16(de->d_name, (uint16_t *)(uintptr_t)(data_va + 44), 260);
        } else {
            memset((void *)(uintptr_t)data_va, 0, 320);
            W32(data_va + 0, attrs);
            W64(data_va + 20, mft);
            W32(data_va + 28, (uint32_t)((uint64_t)st.st_size >> 32));
            W32(data_va + 32, (uint32_t)st.st_size);
            snprintf((char *)(uintptr_t)(data_va + 44), 260, "%s", de->d_name);
        }
        return 1;
    }
    return 0;
}

static uint64_t start_find(const char *win_spec, uint64_t data_va, int is_wide) {
    char px[1024];
    win_path_to_posix(win_spec, px, sizeof(px));
    char *slash = strrchr(px, '/');
    char dirp[1024], pat[256];
    if (slash) {
        size_t dl = (size_t)(slash - px);
        if (dl == 0) strcpy(dirp, "/");
        else { memcpy(dirp, px, dl); dirp[dl] = '\0'; }
        snprintf(pat, sizeof(pat), "%s", slash + 1);
    } else {
        strcpy(dirp, ".");
        snprintf(pat, sizeof(pat), "%s", px);
    }
    DIR *d = opendir(dirp);
    if (!d) { win32_set_last_error(3U /* ERROR_PATH_NOT_FOUND */); return (uint64_t)-1LL; }
    WinFindObj *fo = (WinFindObj *)calloc(1, sizeof(WinFindObj));
    fo->dir = d;
    snprintf(fo->dir_path, sizeof(fo->dir_path), "%s", dirp);
    snprintf(fo->pattern, sizeof(fo->pattern), "%s", pat);
    if (!fill_find_next(fo, data_va, is_wide)) {
        if (getenv("ELF64_FS_LOG")) fprintf(stderr, "[fs] FindFirstFile('%s') dir='%s' pat='%s' -> EMPTY\n", win_spec, dirp, pat);
        closedir(d); free(fo);
        win32_set_last_error(2U /* ERROR_FILE_NOT_FOUND */);
        return (uint64_t)-1LL;
    }
    if (getenv("ELF64_FS_LOG")) fprintf(stderr, "[fs] FindFirstFile('%s') dir='%s' pat='%s' -> HIT\n", win_spec, dirp, pat);
    for (uint32_t i = 0; i < WIN32_HANDLE_FIND_MAX; i++) {
        if (!g_finds[i]) { g_finds[i] = fo; return WIN32_HANDLE_FIND_BASE + (uint64_t)i; }
    }
    closedir(d); free(fo);
    return WIN32_INVALID_HANDLE;
}

static void w_FindFirstFileA(CPU64 *c, void *ud)   { (void)ud; c->rax = c->rcx ? start_find((const char *)(uintptr_t)c->rcx, c->rdx, 0) : WIN32_INVALID_HANDLE; }
static void w_FindFirstFileExA(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx ? start_find((const char *)(uintptr_t)c->rcx, c->r8, 0) : WIN32_INVALID_HANDLE; }
static void w_FindFirstFileW(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = WIN32_INVALID_HANDLE; return; }
    char u8[1024]; w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    c->rax = start_find(u8, c->rdx, 1);
}
static void w_FindFirstFileExW(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = WIN32_INVALID_HANDLE; return; }
    char u8[1024]; w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    c->rax = start_find(u8, c->r8, 1);
}
static void w_FindNextFileA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx < WIN32_HANDLE_FIND_BASE || c->rcx >= WIN32_HANDLE_FIND_BASE + WIN32_HANDLE_FIND_MAX) { c->rax = 0; return; }
    WinFindObj *fo = g_finds[c->rcx - WIN32_HANDLE_FIND_BASE];
    c->rax = fo ? (uint64_t)fill_find_next(fo, c->rdx, 0) : 0;
    if (!c->rax) win32_set_last_error(18U /* ERROR_NO_MORE_FILES */);
}
static void w_FindNextFileW(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx < WIN32_HANDLE_FIND_BASE || c->rcx >= WIN32_HANDLE_FIND_BASE + WIN32_HANDLE_FIND_MAX) { c->rax = 0; return; }
    WinFindObj *fo = g_finds[c->rcx - WIN32_HANDLE_FIND_BASE];
    c->rax = fo ? (uint64_t)fill_find_next(fo, c->rdx, 1) : 0;
    if (!c->rax) win32_set_last_error(18U /* ERROR_NO_MORE_FILES */);
}
static void w_FindClose(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= WIN32_HANDLE_FIND_BASE && c->rcx < WIN32_HANDLE_FIND_BASE + WIN32_HANDLE_FIND_MAX) {
        WinFindObj *fo = g_finds[c->rcx - WIN32_HANDLE_FIND_BASE];
        if (fo) { closedir(fo->dir); free(fo); g_finds[c->rcx - WIN32_HANDLE_FIND_BASE] = NULL; }
    }
    c->rax = 1;
}

static void w_GetFileSize(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { c->rax = 0xFFFFFFFFU; return; }
    if (c->rdx) W32(c->rdx, (uint32_t)((uint64_t)st.st_size >> 32));
    c->rax = (uint32_t)st.st_size;
}
static void w_SetFilePointer(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    if (fd < 0) { c->rax = 0xFFFFFFFFU; return; }
    int64_t dist = (int32_t)c->rdx;
    if (c->r8) dist = ((int64_t)(int32_t)R32(c->r8) << 32) | (uint32_t)c->rdx;
    int whence = (c->r9 == 1) ? SEEK_CUR : ((c->r9 == 2) ? SEEK_END : SEEK_SET);
    off_t r = lseek(fd, (off_t)dist, whence);
    if (r < 0) { c->rax = 0xFFFFFFFFU; return; }
    if (c->r8) W32(c->r8, (uint32_t)((uint64_t)r >> 32));
    c->rax = (uint32_t)r;
}
static void w_SetEndOfFile(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    if (fd < 0) { c->rax = 0; return; }
    off_t pos = lseek(fd, 0, SEEK_CUR);
    c->rax = (pos >= 0 && ftruncate(fd, pos) == 0) ? 1 : 0;
}
static void w_GetFileInformationByHandle(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    struct stat st;
    if (fd < 0 || !c->rdx || fstat(fd, &st) != 0) { c->rax = 0; return; }
    memset((void *)(uintptr_t)c->rdx, 0, 52);
    W32(c->rdx + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
    W32(c->rdx + 32, (uint32_t)((uint64_t)st.st_size >> 32));
    W32(c->rdx + 36, (uint32_t)st.st_size);
    W32(c->rdx + 40, 1);
    c->rax = 1;
}
static void w_GetFileInformationByHandleEx(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    uint32_t cls = (uint32_t)c->rdx;
    uint64_t buf = c->r8;
    uint32_t sz = (uint32_t)c->r9;
    struct stat st;
    if (fd < 0 || !buf || fstat(fd, &st) != 0) { win32_set_last_error(6); c->rax = 0; return; }
    if (cls == 0U /* FileBasicInfo */ && sz >= 40U) {
        uint64_t ct = unix_to_filetime(st.st_birthtimespec.tv_sec, st.st_birthtimespec.tv_nsec);
        uint64_t at = unix_to_filetime(st.st_atimespec.tv_sec, st.st_atimespec.tv_nsec);
        uint64_t mt = unix_to_filetime(st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec);
        uint64_t ch = unix_to_filetime(st.st_ctimespec.tv_sec, st.st_ctimespec.tv_nsec);
        W64(buf + 0, ct); W64(buf + 8, at); W64(buf + 16, mt); W64(buf + 24, ch);
        W32(buf + 32, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
        W32(buf + 36, 0);
        c->rax = 1;
        return;
    }
    if (cls == 1U /* FileStandardInfo */ && sz >= 24U) {
        uint64_t fsz = (uint64_t)(st.st_size > 0 ? st.st_size : 0);
        uint64_t alloc = (fsz + 4095ULL) & ~4095ULL;
        memset((void *)(uintptr_t)buf, 0, 24);
        W64(buf + 0, alloc);
        W64(buf + 8, fsz);
        W32(buf + 16, st.st_nlink ? (uint32_t)st.st_nlink : 1U);
        W8(buf + 20, 0);
        W8(buf + 21, S_ISDIR(st.st_mode) ? 1U : 0U);
        c->rax = 1;
        return;
    }
    if (cls == 9U /* FileAttributeTagInfo */ && sz >= 8U) {
        W32(buf + 0, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
        W32(buf + 4, 0);
        c->rax = 1;
        return;
    }
    win32_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
    c->rax = 0;
}
static void w_DeleteFileA(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024]; win_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (unlink(px) == 0) ? 1 : 0;
    if (!c->rax) fs_fail(px);
}
static void w_DeleteFileW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024]; w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win_path_to_posix(u8, px, sizeof(px));
    c->rax = (unlink(px) == 0) ? 1 : 0;
    if (!c->rax) fs_fail(px);
}
static void w_CryptAcquireContextA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W64(c->rcx, 0x50001ULL);
    c->rax = 1;
}
static void w_CryptGenRandom(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8 && c->rdx) arc4random_buf((void *)(uintptr_t)c->r8, (size_t)(uint32_t)c->rdx);
    c->rax = 1;
}
static void w_CryptReleaseContext(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }

static void w_GetConsoleMode(CPU64 *c, void *ud) { (void)ud; if (c->rdx) W32(c->rdx, 7); c->rax = 1; }
static void w_GetConsoleScreenBufferInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        memset((void *)(uintptr_t)c->rdx, 0, 22);
        W16(c->rdx + 0, 120); W16(c->rdx + 2, 40); /* dwSize */
        W16(c->rdx + 8, 7);                        /* wAttributes */
        W16(c->rdx + 14, 119); W16(c->rdx + 16, 39); /* srWindow Right/Bottom */
        W16(c->rdx + 18, 120); W16(c->rdx + 20, 40); /* dwMaximumWindowSize */
    }
    c->rax = 1;
}

/* ---- Locale / String helpers (MSVC CRT) ---- */
static void w_GetStringTypeW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->rdx;
    int len = (int)c->r8;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->r9;
    if (len < 0) { len = 0; while (src[len]) len++; len++; }
    for (int i = 0; i < len; i++) {
        uint16_t ch = src[i], fl = 0;
        if (ch < 128) {
            if (isupper(ch)) fl |= 0x0001;
            if (islower(ch)) fl |= 0x0002;
            if (isdigit(ch)) fl |= 0x0004;
            if (isspace(ch)) fl |= 0x0008;
            if (ispunct(ch)) fl |= 0x0010;
            if (iscntrl(ch)) fl |= 0x0020;
            if (ch == ' ' || ch == '\t') fl |= 0x0040;
            if (isxdigit(ch)) fl |= 0x0080;
            if (isalpha(ch)) fl |= 0x0100;
        }
        dst[i] = fl;
    }
    c->rax = 1;
}
static void w_LCMapStringEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = (uint32_t)c->rdx;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->r8;
    int slen = (int)c->r9;
    uint16_t *dst = (uint16_t *)(uintptr_t)win64_arg_i(c, 4);
    int dlen = (int)win64_arg_i(c, 5);
    if (slen < 0) { slen = 0; while (src[slen]) slen++; slen++; }
    if (dlen == 0 || !dst) { c->rax = (uint64_t)slen; return; }
    int n = slen < dlen ? slen : dlen;
    for (int i = 0; i < n; i++) {
        uint16_t ch = src[i];
        if ((flags & 0x100) && ch < 128) ch = (uint16_t)tolower(ch);
        if ((flags & 0x200) && ch < 128) ch = (uint16_t)toupper(ch);
        dst[i] = ch;
    }
    c->rax = (uint64_t)n;
}
static void w_LCMapStringW(CPU64 *c, void *ud) {
    /* Same signature as LCMapStringEx for the first 6 args! */
    w_LCMapStringEx(c, ud);
}
static void w_CompareStringW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->r8;
    const uint16_t *b = (const uint16_t *)(uintptr_t)win64_arg_i(c, 4);
    while (*a && *a == *b) { a++; b++; }
    c->rax = (*a < *b) ? 1 : ((*a > *b) ? 3 : 2); /* CSTR_LESS_THAN=1, EQUAL=2, GREATER=3 */
}

/* ---- User32 / Advapi32 / BCrypt / Ole32 / WinMM / SteamAPI / Misc ---- */
static void w_wsprintfW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *fmt = (const uint16_t *)(uintptr_t)c->rdx;
    if (!dst || !fmt) { c->rax = 0; return; }
    int slot = 2;
    size_t pos = 0;
    while (*fmt && pos < 1020) {
        if (*fmt != '%') { dst[pos++] = *fmt++; continue; }
        fmt++;
        if (*fmt == '%') { dst[pos++] = '%'; fmt++; continue; }
        while (*fmt && (*fmt == '-' || *fmt == '+' || *fmt == '0' || (*fmt >= '0' && *fmt <= '9'))) fmt++;
        if (*fmt == 'l' || *fmt == 'h') fmt++;
        uint16_t conv = *fmt ? *fmt++ : 0;
        if (conv == 's' || conv == 'S') {
            const uint16_t *ws = (const uint16_t *)(uintptr_t)win64_arg_i(c, slot++);
            if (ws) while (*ws && pos < 1020) dst[pos++] = *ws++;
        } else if (conv == 'c') {
            dst[pos++] = (uint16_t)win64_arg_i(c, slot++);
        } else {
            char tmp[64];
            uint64_t v = win64_arg_i(c, slot++);
            int n = (conv == 'x' || conv == 'X')
                ? snprintf(tmp, sizeof(tmp), (conv == 'X') ? "%X" : "%x", (unsigned)v)
                : snprintf(tmp, sizeof(tmp), (conv == 'u') ? "%u" : "%d", (int)v);
            for (int i = 0; i < n && pos < 1020; i++) dst[pos++] = (uint8_t)tmp[i];
        }
    }
    dst[pos] = 0;
    c->rax = pos;
}

static void w_wsprintfA(CPU64 *c, void *ud) {
    (void)ud;
    char *dst = (char *)(uintptr_t)c->rcx;
    const char *fmt = (const char *)(uintptr_t)c->rdx;
    if (!dst || !fmt) { c->rax = 0; return; }
    int slot = 2;
    size_t pos = 0;
    while (*fmt && pos < 1020) {
        if (*fmt != '%') { dst[pos++] = *fmt++; continue; }
        fmt++;
        if (*fmt == '%') { dst[pos++] = '%'; fmt++; continue; }
        while (*fmt && (*fmt == '-' || *fmt == '+' || *fmt == '0' || (*fmt >= '0' && *fmt <= '9'))) fmt++;
        if (*fmt == 'l' || *fmt == 'h') fmt++;
        char conv = *fmt ? *fmt++ : 0;
        if (conv == 's') {
            const char *s = (const char *)(uintptr_t)win64_arg_i(c, slot++);
            if (s) while (*s && pos < 1020) dst[pos++] = *s++;
        } else if (conv == 'c') {
            dst[pos++] = (char)win64_arg_i(c, slot++);
        } else {
            char tmp[64];
            uint64_t v = win64_arg_i(c, slot++);
            int n = (conv == 'x' || conv == 'X')
                ? snprintf(tmp, sizeof(tmp), (conv == 'X') ? "%X" : "%x", (unsigned)v)
                : snprintf(tmp, sizeof(tmp), (conv == 'u') ? "%u" : "%d", (int)v);
            for (int i = 0; i < n && pos < 1020; i++) dst[pos++] = tmp[i];
        }
    }
    dst[pos] = '\0';
    c->rax = pos;
}

extern void win32_desktop_size(int *w, int *h);
extern void win32_fit_window_size(SDL_Window *win, int req_w, int req_h);
extern void win32_post_size(uint64_t hwnd, int w, int h);
extern void win32_send_size_sync(CPU64 *c, uint64_t hwnd, int w, int h);
extern void win32_send_move_sync(CPU64 *c, uint64_t hwnd, int x, int y);
extern void win32_set_raw_mouse_registered(int reg);

static void w_MsgWaitForMultipleObjects(CPU64 *c, void *ud) {
    (void)ud;
    if ((uint32_t)c->rcx == 0) {
        uint32_t ms = (uint32_t)c->r9;
        if (ms > 0 && ms != 0xFFFFFFFFU) {
            struct timespec ts = { ms / 1000U, (long)(ms % 1000U) * 1000000L };
            nanosleep(&ts, NULL);
        }
        c->rax = 258; /* WAIT_TIMEOUT */
        return;
    }
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("WaitForMultipleObjects", &sud);
    if (!fn) { c->rax = 258; return; }
    fn(c, sud);
}
static void w_GetSystemMetrics(CPU64 *c, void *ud) {
    (void)ud;
    int idx = (int)c->rcx;
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    if (idx == 0 || idx == 16 || idx == 78) c->rax = (uint64_t)dw;
    else if (idx == 1 || idx == 17 || idx == 79) c->rax = (uint64_t)dh;
    else if (idx == 80) c->rax = 1; /* SM_CMONITORS */
    else c->rax = 0;
}
static void w_SystemFunction036(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) arc4random_buf((void *)(uintptr_t)c->rcx, (size_t)(uint32_t)c->rdx);
    c->rax = 1;
}
static void w_BCryptGenRandom(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx && c->r8) arc4random_buf((void *)(uintptr_t)c->rdx, (size_t)(uint32_t)c->r8);
    c->rax = 0; /* STATUS_SUCCESS */
}
static void w_CreateMutexA(CPU64 *c, void *ud)     { (void)ud; c->rax = WIN32_HANDLE_MUTEX_DUMMY; }
static void w_ret_0(CPU64 *c, void *ud)  { (void)ud; c->rax = 0; }
static void w_ret_1(CPU64 *c, void *ud)  { (void)ud; c->rax = 1; }
static void w_ret_err2(CPU64 *c, void *ud){ (void)ud; c->rax = 2; /* ERROR_FILE_NOT_FOUND */ }
static void w_ret_inv(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)-1LL; }
static void w_ret_efail(CPU64 *c, void *ud) { (void)ud; c->rax = 0x80004005ULL; /* E_FAIL */ }

/* ---- Engine Kernel32 / Filesystem / Memory / Process extras ---- */
static void w_GetLongShortPathA(CPU64 *c, void *ud) {
    (void)ud;
    const char *src = (const char *)(uintptr_t)c->rcx;
    char *dst = (char *)(uintptr_t)c->rdx;
    uint32_t cap = (uint32_t)c->r8;
    if (!src) { c->rax = 0; return; }
    size_t n = strlen(src);
    if (!dst || cap <= n) { c->rax = n + 1; return; }
    memcpy(dst, src, n + 1);
    c->rax = n;
}
static void w_GetShortPathW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->rcx;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rdx;
    uint32_t cap = (uint32_t)c->r8;
    if (!src) { c->rax = 0; return; }
    size_t n = 0; while (src[n]) n++;
    if (!dst || cap <= n) { c->rax = n + 1; return; }
    memcpy(dst, src, (n + 1) * 2);
    c->rax = n;
}
static void w_GetDiskFreeSpaceExA(CPU64 *c, void *ud) {
    (void)ud;
    char p[2048];
    if (c->rcx) win_path_to_posix((const char *)(uintptr_t)c->rcx, p, sizeof(p));
    else strcpy(p, ".");
    struct statvfs st;
    if (statvfs(p, &st) != 0 && statvfs(".", &st) != 0) { c->rax = 0; return; }
    uint64_t avail = (uint64_t)st.f_bavail * (uint64_t)st.f_frsize;
    uint64_t total = (uint64_t)st.f_blocks * (uint64_t)st.f_frsize;
    uint64_t freeb = (uint64_t)st.f_bfree * (uint64_t)st.f_frsize;
    if (c->rdx) W64(c->rdx, avail);
    if (c->r8)  W64(c->r8, total);
    if (c->r9)  W64(c->r9, freeb);
    c->rax = 1;
}
static void w_GetFileTime(CPU64 *c, void *ud) {
    (void)ud;
    int fd = win32_handle_to_fd(c->rcx);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { c->rax = 0; return; }
    uint64_t ft = ((uint64_t)st.st_mtime + 11644473600ULL) * 10000000ULL;
    if (c->rdx) W64(c->rdx, ft);
    if (c->r8)  W64(c->r8, ft);
    if (c->r9)  W64(c->r9, ft);
    c->rax = 1;
}
static void w_GetProcessTimes(CPU64 *c, void *ud) {
    (void)ud;
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    getrusage(RUSAGE_SELF, &ru);
    uint64_t ut = (uint64_t)ru.ru_utime.tv_sec * 10000000ULL + (uint64_t)ru.ru_utime.tv_usec * 10ULL;
    uint64_t kt = (uint64_t)ru.ru_stime.tv_sec * 10000000ULL + (uint64_t)ru.ru_stime.tv_usec * 10ULL;
    if (c->rdx) W64(c->rdx, 0);
    if (c->r8)  W64(c->r8, 0);
    if (c->r9)  W64(c->r9, kt);
    uint64_t p_user = win64_arg_i(c, 4);
    if (p_user) W64(p_user, ut);
    c->rax = 1;
}
static void w_K32GetProcessMemoryInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out = c->rdx;
    uint32_t cb = (uint32_t)c->r8;
    if (!out || cb < 40) { c->rax = 0; return; }
    memset((void *)(uintptr_t)out, 0, cb);
    W32(out, cb);
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t cnt = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &cnt) == KERN_SUCCESS) {
        if (cb >= 24) W64(out + 16, info.resident_size);
        if (cb >= 64) W64(out + 56, info.virtual_size);
    }
    c->rax = 1;
}
extern int win32_vm_region(uint64_t addr, uint64_t *base, uint64_t *size);
static void put_mbi(uint64_t out, uint64_t base, uint64_t alloc, uint64_t end, uint32_t prot) {
    W64(out + 0, base);          /* BaseAddress */
    W64(out + 8, alloc);         /* AllocationBase */
    W32(out + 16, 0x04);         /* AllocationProtect = PAGE_READWRITE */
    W64(out + 24, end - base);   /* RegionSize */
    W32(out + 32, 0x1000);       /* MEM_COMMIT */
    W32(out + 36, prot);
    W32(out + 40, 0x20000);      /* MEM_PRIVATE */
}
static void w_VirtualQuery(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t qaddr = c->rcx;
    uint64_t out = c->rdx;
    size_t len = (size_t)c->r8;
    if (!out || len < 48) { c->rax = 0; return; }
    memset((void *)(uintptr_t)out, 0, 48);
    /* BaseAddress is the queried page and RegionSize counts from there, not from the start of the region:
     * Boehm GC takes page + RegionSize as the top of a stack. */
    uint64_t page = qaddr & ~0xFFFULL;
    uint64_t lo = 0, hi = 0;
    if (rt_find_guest_stack(qaddr, &lo, &hi)) {
        /* Windows stacks end in a guard page; Boehm GC walks down until it finds it. */
        uint64_t guard_end = lo + 0x4000ULL;
        if (qaddr < guard_end) put_mbi(out, page, lo, guard_end, 0x104 /* PAGE_READWRITE | PAGE_GUARD */);
        else put_mbi(out, page, lo, hi, 0x04);
        c->rax = 48;
        return;
    }
    if (win32_vm_region(qaddr, &lo, &hi)) { /* hi = size */
        put_mbi(out, page, lo, lo + hi, 0x04);
        c->rax = 48;
        return;
    }
    vm_address_t raddr = (vm_address_t)qaddr;
    vm_size_t rsize = 0;
    vm_region_submap_info_data_64_t info;
    natural_t depth = 0;
    kern_return_t kr;
    for (;;) { /* descend into submaps: the shared cache is one region at depth 0 */
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        raddr = (vm_address_t)qaddr;
        kr = vm_region_recurse_64(mach_task_self(), &raddr, &rsize, &depth, (vm_region_recurse_info_t)&info, &count);
        if (kr != KERN_SUCCESS || !info.is_submap) break;
        depth++;
    }
    if (kr != KERN_SUCCESS || (uint64_t)raddr > qaddr) {
        uint64_t span = (kr == KERN_SUCCESS && (uint64_t)raddr > page) ? ((uint64_t)raddr - page) : 0x10000ULL;
        W64(out + 0, page);        /* BaseAddress */
        W64(out + 8, 0);           /* AllocationBase */
        W32(out + 16, 0x01);       /* PAGE_NOACCESS */
        W64(out + 24, span);       /* RegionSize */
        W32(out + 32, 0x10000);    /* MEM_FREE */
        W32(out + 36, 0x01);       /* PAGE_NOACCESS */
        W32(out + 40, 0);
        c->rax = 48;
        return;
    }
    vm_prot_t p = info.protection;
    uint32_t wprot = 0x01; /* PAGE_NOACCESS */
    if ((p & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) wprot = 0x40;
    else if ((p & (VM_PROT_READ | VM_PROT_EXECUTE)) == (VM_PROT_READ | VM_PROT_EXECUTE)) wprot = 0x20;
    else if (p & VM_PROT_EXECUTE) wprot = 0x10;
    else if ((p & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)) wprot = 0x04;
    else if (p & VM_PROT_READ) wprot = 0x02;
    W64(out + 0, page);             /* BaseAddress */
    W64(out + 8, (uint64_t)raddr);  /* AllocationBase */
    W32(out + 16, wprot);
    W64(out + 24, (uint64_t)raddr + rsize - page); /* RegionSize */
    W32(out + 32, 0x1000);          /* MEM_COMMIT */
    W32(out + 36, wprot);
    W32(out + 40, 0x20000);         /* MEM_PRIVATE */
    c->rax = 48;
}
static void w_RemoveDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    char u8[2048], p[2048];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win_path_to_posix(u8, p, sizeof(p));
    c->rax = (rmdir(p) == 0) ? 1 : 0;
    if (!c->rax) fs_fail(p);
}
static void w_MoveFileW(CPU64 *c, void *ud) {
    (void)ud;
    char a8[2048], b8[2048], pa[2048], pb[2048];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, a8, sizeof(a8));
    w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, b8, sizeof(b8));
    win_path_to_posix(a8, pa, sizeof(pa));
    win_path_to_posix(b8, pb, sizeof(pb));
    /* MoveFile never replaces an existing target. */
    c->rax = (renamex_np(pa, pb, RENAME_EXCL) == 0) ? 1 : 0;
    if (!c->rax) fs_fail(errno == EEXIST ? pb : pa);
}
static void w_CopyFileW(CPU64 *c, void *ud) {
    (void)ud;
    char a8[2048], b8[2048], pa[2048], pb[2048];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, a8, sizeof(a8));
    w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, b8, sizeof(b8));
    win_path_to_posix(a8, pa, sizeof(pa));
    win_path_to_posix(b8, pb, sizeof(pb));
    int in = open(pa, O_RDONLY);
    if (in < 0) { fs_fail(pa); c->rax = 0; return; }
    int out = open(pb, O_WRONLY | O_CREAT | ((uint32_t)c->r8 ? O_EXCL : O_TRUNC), 0644);
    if (out < 0) {
        if (errno == EEXIST) win32_set_last_error(80U); else fs_fail(pb);
        close(in); c->rax = 0; return;
    }
    char buf[8192]; ssize_t n; int ok = 1;
    while ((n = read(in, buf, sizeof(buf))) > 0) { if (write(out, buf, (size_t)n) != n) { ok = 0; break; } }
    if (n < 0) ok = 0;
    close(in); close(out);
    c->rax = ok ? 1 : 0;
}
static void w_CreatePipe(CPU64 *c, void *ud) {
    (void)ud;
    int fds[2];
    if (pipe(fds) != 0) { c->rax = 0; return; }
    if (c->rcx) W64(c->rcx, win32_fd_to_handle(fds[0]));
    if (c->rdx) W64(c->rdx, win32_fd_to_handle(fds[1]));
    c->rax = 1;
}
static void w_GetTempFileNameW(CPU64 *c, void *ud) {
    (void)ud;
    static uint32_t seq = 1;
    char dir8[1024], pfx8[64], out8[1200];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, dir8, sizeof(dir8));
    w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, pfx8, sizeof(pfx8));
    uint32_t id = (uint32_t)c->r8 ? (uint32_t)c->r8 : seq++;
    snprintf(out8, sizeof(out8), "%s/%s%04x.tmp", dir8[0] ? dir8 : "/tmp", pfx8, id & 0xFFFFU);
    if (c->r9) u8_to_w16(out8, (uint16_t *)(uintptr_t)c->r9, 260);
    c->rax = id;
}

/* ---- RPCRT4 UUIDs ---- */
static void w_UuidCreate(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        uint8_t *u = (uint8_t *)(uintptr_t)c->rcx;
        arc4random_buf(u, 16);
        u[7] = (uint8_t)((u[7] & 0x0F) | 0x40);
        u[8] = (uint8_t)((u[8] & 0x3F) | 0x80);
    }
    c->rax = 0; /* RPC_S_OK */
}
static void w_UuidToStringA(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 87; return; }
    const uint8_t *u = (const uint8_t *)(uintptr_t)c->rcx;
    uint32_t d1 = R32(c->rcx); uint16_t d2 = R16(c->rcx + 4); uint16_t d3 = R16(c->rcx + 6);
    char *s = (char *)malloc(40);
    snprintf(s, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             d1, d2, d3, u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    W64(c->rdx, (uint64_t)(uintptr_t)s);
    c->rax = 0;
}
static void w_UuidFromStringA(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 1705; return; }
    unsigned d1, d2, d3, b[8];
    if (sscanf((const char *)(uintptr_t)c->rcx,
               "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
               &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11) {
        c->rax = 1705; return;
    }
    W32(c->rdx, d1); W16(c->rdx + 4, (uint16_t)d2); W16(c->rdx + 6, (uint16_t)d3);
    uint8_t *u = (uint8_t *)(uintptr_t)c->rdx;
    for (int i = 0; i < 8; i++) u[8 + i] = (uint8_t)b[i];
    c->rax = 0;
}
static void w_UuidEqual(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8) W32(c->r8, 0);
    c->rax = (c->rcx && c->rdx && memcmp((void *)(uintptr_t)c->rcx, (void *)(uintptr_t)c->rdx, 16) == 0) ? 1 : 0;
}
static void w_RpcStringFreeA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        uint64_t p = R64(c->rcx);
        if (p) free((void *)(uintptr_t)p);
        W64(c->rcx, 0);
    }
    c->rax = 0;
}

/* ---- User32 / GDI32 Window + Display helpers ---- */
static uint64_t g_wnd_long[64][4]; /* 0:STYLE, 1:EXSTYLE, 2:WNDPROC, 3:USERDATA */
static int wnd_slot(uint64_t hwnd) { return (hwnd >= 0x1000 && hwnd < 0x1040) ? (int)(hwnd - 0x1000) : 0; }
static int wnd_idx(int n) {
    if (n == -16) return 0; if (n == -20) return 1; if (n == -4) return 2; return 3;
}
extern uint32_t win32_get_hwnd_style(uint64_t hwnd);
extern uint32_t win32_set_hwnd_style(uint64_t hwnd, uint32_t style);
static void w_GetWindowLongPtr(CPU64 *c, void *ud) {
    (void)ud;
    if ((int)c->rdx == -4) { c->rax = win32_get_wndproc(c->rcx); return; }
    if ((int)c->rdx == -16) { c->rax = win32_get_hwnd_style(c->rcx); return; }
    c->rax = g_wnd_long[wnd_slot(c->rcx)][wnd_idx((int)c->rdx)];
}
static void w_SetWindowLongPtr(CPU64 *c, void *ud) {
    (void)ud;
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] SetWindowLongPtr hwnd=0x%llx idx=%d val=0x%llx\n",
                (unsigned long long)c->rcx, (int)c->rdx, (unsigned long long)c->r8);
    if ((int)c->rdx == -4) { c->rax = win32_set_wndproc(c->rcx, c->r8); return; }
    if ((int)c->rdx == -16) { c->rax = win32_set_hwnd_style(c->rcx, (uint32_t)c->r8); return; }
    int s = wnd_slot(c->rcx), idx = wnd_idx((int)c->rdx);
    uint64_t prev = g_wnd_long[s][idx];
    g_wnd_long[s][idx] = c->r8;
    c->rax = prev;
}
extern void win32_get_backbuffer_size(int *w, int *h);
extern void win32_set_hwnd_size(uint64_t hwnd, int w, int h);
extern void win32_get_hwnd_size(uint64_t hwnd, int *w, int *h);
extern void win32_set_hwnd_pos(uint64_t hwnd, int x, int y);
extern void win32_get_hwnd_pos(uint64_t hwnd, int *x, int *y);
extern uint64_t win32_set_capture(uint64_t hwnd);
extern void win32_release_capture(void);
static void w_GetWindowRect(CPU64 *c, void *ud) {
    (void)ud;
    int ox = 0, oy = 0, w = 1280, h = 720;
    win32_get_hwnd_pos(c->rcx, &ox, &oy);
    win32_get_hwnd_size(c->rcx, &w, &h);
    if (c->rdx) {
        W32(c->rdx, (uint32_t)ox);
        W32(c->rdx + 4, (uint32_t)oy);
        W32(c->rdx + 8, (uint32_t)(ox + w));
        W32(c->rdx + 12, (uint32_t)(oy + h));
    }
    c->rax = 1;
}
static void w_ClientToScreen(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        int ox = 0, oy = 0;
        win32_get_hwnd_pos(c->rcx, &ox, &oy);
        int32_t x = (int32_t)R32(c->rdx) + ox;
        int32_t y = (int32_t)R32(c->rdx + 4) + oy;
        W32(c->rdx, (uint32_t)x);
        W32(c->rdx + 4, (uint32_t)y);
    }
    c->rax = 1;
}
static void w_ScreenToClient(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        int ox = 0, oy = 0;
        win32_get_hwnd_pos(c->rcx, &ox, &oy);
        int32_t x = (int32_t)R32(c->rdx) - ox;
        int32_t y = (int32_t)R32(c->rdx + 4) - oy;
        W32(c->rdx, (uint32_t)x);
        W32(c->rdx + 4, (uint32_t)y);
    }
    c->rax = 1;
}
static void w_GetDC(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? c->rcx : win32_primary_hwnd();
}
static void w_SetWindowPos(CPU64 *c, void *ud) {
    (void)ud;
    int x  = (int)c->r8;
    int y  = (int)c->r9;
    int cx = (int)win64_arg_i(c, 4);
    int cy = (int)win64_arg_i(c, 5);
    uint32_t flags = (uint32_t)win64_arg_i(c, 6);
    SDL_Window *win = win32_hwnd_to_sdl(c->rcx);
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] SetWindowPos hwnd=0x%llx (%d,%d) %dx%d flags=0x%x\n",
                (unsigned long long)c->rcx, x, y, cx, cy, flags);
    int moved = 0;
    if (!(flags & 0x0002U /* SWP_NOMOVE */) && x >= -4096 && x <= 8192 && y >= -4096 && y <= 8192) {
        win32_set_hwnd_pos(c->rcx, x, y);
        moved = 1;
    }
    int resized = 0;
    if (win && !(flags & 0x0001U /* SWP_NOSIZE */) && cx > 64 && cy > 64 && cx <= 8192 && cy <= 8192) {
        win32_set_hwnd_size(c->rcx, cx, cy);
        win32_fit_window_size(win, cx, cy);
        int aw = cx, ah = cy;
        win32_get_hwnd_size(c->rcx, &aw, &ah);
        win32_send_size_sync(c, c->rcx, aw, ah);
        resized = 1;
    }
    if (moved && !resized) win32_send_move_sync(c, c->rcx, x, y);
    if (win && !getenv("ELF64_HEADLESS")) {
        if (flags & 0x0040U /* SWP_SHOWWINDOW */) { SDL_ShowWindow(win); SDL_RaiseWindow(win); }
        else if (flags & 0x0080U /* SWP_HIDEWINDOW */) { SDL_HideWindow(win); }
    }
    c->rax = 1;
}
static void w_MoveWindow(CPU64 *c, void *ud) {
    (void)ud;
    int x = (int)c->rdx;
    int y = (int)c->r8;
    int w = (int)c->r9;
    int h = (int)win64_arg_i(c, 4);
    SDL_Window *win = win32_hwnd_to_sdl(c->rcx);
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] MoveWindow hwnd=0x%llx (%d,%d) %dx%d\n", (unsigned long long)c->rcx, x, y, w, h);
    if (x >= -4096 && x <= 8192 && y >= -4096 && y <= 8192)
        win32_set_hwnd_pos(c->rcx, x, y);
    if (win && w > 64 && h > 64 && w <= 8192 && h <= 8192) {
        win32_set_hwnd_size(c->rcx, w, h);
        win32_fit_window_size(win, w, h);
        int aw = w, ah = h;
        win32_get_hwnd_size(c->rcx, &aw, &ah);
        win32_send_size_sync(c, c->rcx, aw, ah);
    }
    c->rax = 1;
}
static void w_EnumDisplaySettingsA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t mode = (uint32_t)c->rdx;
    uint64_t dm = c->r8;
    if (!dm) { c->rax = 0; return; }
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    static const struct { uint32_t w, h; } modes[] = {
        {800, 600}, {1024, 768}, {1280, 720}, {1280, 800},
        {1440, 900}, {1600, 900}, {1680, 1050}, {1920, 1080}
    };
    uint32_t w = (uint32_t)dw, h = (uint32_t)dh;
    if (mode == 0xFFFFFFFFU || mode == 0xFFFFFFFEU) {
        w = (uint32_t)dw; h = (uint32_t)dh;
    } else if (mode < 8) {
        w = modes[mode].w; h = modes[mode].h;
    } else if (mode == 8) {
        w = (uint32_t)dw; h = (uint32_t)dh;
    } else {
        c->rax = 0; return;
    }
    memset((void *)(uintptr_t)dm, 0, 156);
    W16(dm + 36, 156);   /* dmSize */
    W32(dm + 40, 0x001C0000U); /* DM_BITSPERPEL|DM_PELSWIDTH|DM_PELSHEIGHT|DM_DISPLAYFREQUENCY */
    W32(dm + 104, 32);   /* dmBitsPerPel */
    W32(dm + 108, w);    /* dmPelsWidth */
    W32(dm + 112, h);    /* dmPelsHeight */
    W32(dm + 120, 60);   /* dmDisplayFrequency */
    c->rax = 1;
}
static void w_GetDeviceCaps(CPU64 *c, void *ud) {
    (void)ud;
    int idx = (int)c->rdx;
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    if (idx == 8) c->rax = (uint64_t)dw;        /* HORZRES */
    else if (idx == 10) c->rax = (uint64_t)dh;  /* VERTRES */
    else if (idx == 12) c->rax = 32;    /* BITSPIXEL */
    else if (idx == 88 || idx == 90) c->rax = 96; /* LOGPIXELSX/Y */
    else if (idx == 116) c->rax = 60;   /* VREFRESH */
    else c->rax = 1;
}
static void w_GetWindowThreadProcessId(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pid = (uint32_t)getpid();
    if (c->rdx) W32(c->rdx, pid);
    c->rax = pid;
}

/* ---- GlobalAlloc / GDI32 DIB+Font / WinMM / User32 / Shell32 / OLE32 ---- */
typedef struct { void *ptr; size_t size; } GlobalSlot;
static GlobalSlot g_globals[256];
static pthread_mutex_t g_glob_mu = PTHREAD_MUTEX_INITIALIZER;

static void w_GlobalAlloc(CPU64 *c, void *ud) {
    (void)ud;
    size_t sz = (size_t)c->rdx;
    if (sz == 0) sz = 16;
    void *p = calloc(1, sz);
    if (!p) { c->rax = 0; return; }
    pthread_mutex_lock(&g_glob_mu);
    for (int i = 0; i < 256; i++) {
        if (!g_globals[i].ptr) { g_globals[i].ptr = p; g_globals[i].size = sz; break; }
    }
    pthread_mutex_unlock(&g_glob_mu);
    c->rax = (uint64_t)(uintptr_t)p;
}
static void w_GlobalLock(CPU64 *c, void *ud)   { (void)ud; c->rax = c->rcx; }
static void w_GlobalUnlock(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w_GlobalSize(CPU64 *c, void *ud) {
    (void)ud;
    void *p = (void *)(uintptr_t)c->rcx;
    size_t sz = 0;
    pthread_mutex_lock(&g_glob_mu);
    for (int i = 0; i < 256; i++) {
        if (g_globals[i].ptr == p) { sz = g_globals[i].size; break; }
    }
    pthread_mutex_unlock(&g_glob_mu);
    c->rax = sz;
}
static void w_GlobalFree(CPU64 *c, void *ud) {
    (void)ud;
    void *p = (void *)(uintptr_t)c->rcx;
    if (p) {
        pthread_mutex_lock(&g_glob_mu);
        for (int i = 0; i < 256; i++) {
            if (g_globals[i].ptr == p) { g_globals[i].ptr = NULL; g_globals[i].size = 0; break; }
        }
        pthread_mutex_unlock(&g_glob_mu);
        free(p);
    }
    c->rax = 0;
}
static void w_GetLogicalDriveStringsA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cap = (uint32_t)c->rcx;
    char *dst = (char *)(uintptr_t)c->rdx;
    if (dst && cap >= 5) { memcpy(dst, "C:\\\0\0", 5); }
    c->rax = 4;
}

static void w_longjmp(CPU64 *c, void *ud) {
    (void)ud;
    rt_longjmp_unwind(c, c->rcx, c->rdx);
    c->rax = 0;
}
static void w_GetKeyboardLayout(CPU64 *c, void *ud) { (void)ud; c->rax = 0x04090409ULL; }
static void w_GetKeyboardLayoutList(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= 1 && c->rdx) W64(c->rdx, 0x04090409ULL);
    c->rax = 1;
}
static void w_RegisterWindowMessageA(CPU64 *c, void *ud) {
    (void)ud;
    static uint32_t msg = 0xC100;
    c->rax = msg++;
}
static void w_GetCursorPos(CPU64 *c, void *ud) {
    (void)ud;
    int x = 640, y = 360, ox = 0, oy = 0;
    win32_get_mouse_xy(&x, &y);
    win32_get_hwnd_pos(win32_primary_hwnd(), &ox, &oy);
    if (c->rcx) { W32(c->rcx, (uint32_t)(ox + x)); W32(c->rcx + 4, (uint32_t)(oy + y)); }
    c->rax = 1;
}
extern uint64_t win32_primary_hwnd(void);
extern uint32_t win32_map_virtual_key(uint32_t code, uint32_t map_type);
extern void     win32_set_mouse_xy(int x, int y);
extern int      win32_show_cursor(int show);
extern uint32_t win32_get_raw_input_data(uint64_t hraw, uint32_t cmd, uint64_t pdata, uint64_t pcb_va);

static void w_SetCursorPos(CPU64 *c, void *ud) {
    (void)ud;
    int ox = 0, oy = 0;
    win32_get_hwnd_pos(win32_primary_hwnd(), &ox, &oy);
    int cx = (int)c->rcx - ox, cy = (int)c->rdx - oy;
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] SetCursorPos(%d,%d) client=(%d,%d) rel=%d\n",
                (int)c->rcx, (int)c->rdx, cx, cy, (int)SDL_GetRelativeMouseMode());
    win32_set_mouse_xy(cx, cy);
    if (!SDL_GetRelativeMouseMode() && !getenv("ELF64_HEADLESS")) {
        SDL_Window *w = win32_hwnd_to_sdl(win32_primary_hwnd());
        if (w) SDL_WarpMouseInWindow(w, cx, cy);
    }
    c->rax = 1;
}
static void w_ShowCursor(CPU64 *c, void *ud) {
    (void)ud;
    int r = win32_show_cursor((int)c->rcx);
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] ShowCursor(%d) -> %d rel=%d\n", (int)c->rcx, r, (int)SDL_GetRelativeMouseMode());
    c->rax = (uint64_t)(int64_t)r;
}
static uint64_t g_last_hcursor = 1;
static void w_SetCursor(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t prev = g_last_hcursor;
    g_last_hcursor = c->rcx;
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] SetCursor(0x%llx) rel=%d\n", (unsigned long long)c->rcx, (int)SDL_GetRelativeMouseMode());
    c->rax = prev;
}
static void w_GetRawInputData(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t r = win32_get_raw_input_data(c->rcx, (uint32_t)c->rdx, c->r8, c->r9);
    if (getenv("ELF64_IO_LOG") && c->r8 && r >= 40 && r != (uint32_t)-1) {
        uint32_t t = R32(c->r8);
        if (t == 0 && r >= 48)
            fprintf(stderr, "[io] GetRawInputData(h=0x%llx) mouse d=(%d,%d) btn=0x%x data=0x%x\n",
                    (unsigned long long)c->rcx, (int32_t)R32(c->r8 + 36), (int32_t)R32(c->r8 + 40),
                    R16(c->r8 + 28), R16(c->r8 + 30));
        else if (t == 1)
            fprintf(stderr, "[io] GetRawInputData(h=0x%llx) kbd vk=0x%x vsc=0x%x flags=0x%x\n",
                    (unsigned long long)c->rcx, R16(c->r8 + 30), R16(c->r8 + 24), R16(c->r8 + 26));
    }
    c->rax = r;
}
extern void win32_set_raw_kbd_registered(int reg);
static void w_RegisterRawInputDevices(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t n = (uint32_t)c->rdx;
    for (uint32_t i = 0; i < n && i < 16 && c->rcx; i++) {
        uint64_t p = c->rcx + (uint64_t)i * 16;
        uint16_t page = R16(p), usage = R16(p + 2);
        uint32_t flags = R32(p + 4);
        if (page == 0x1 && usage == 0x2)
            win32_set_raw_mouse_registered((flags & 0x1U /* RIDEV_REMOVE */) == 0);
        else if (page == 0x1 && usage == 0x6)
            win32_set_raw_kbd_registered((flags & 0x1U /* RIDEV_REMOVE */) == 0);
        if (getenv("ELF64_IO_LOG"))
            fprintf(stderr, "[io] RegisterRawInputDevices[%u] page=0x%x usage=0x%x flags=0x%x hwnd=0x%llx\n",
                    i, page, usage, flags, (unsigned long long)R64(p + 8));
    }
    c->rax = 1;
}
static void w_SetCapture(CPU64 *c, void *ud) {
    (void)ud;
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] SetCapture(0x%llx)\n", (unsigned long long)c->rcx);
    c->rax = win32_set_capture(c->rcx);
}
static void w_ReleaseCapture(CPU64 *c, void *ud) {
    (void)ud;
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[io] ReleaseCapture()\n");
    win32_release_capture();
    c->rax = 1;
}
static void w_GetKeyState(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = win32_vk_is_down((int)c->rcx) ? 0x8000ULL : 0ULL;
}
static void w_MapVirtualKey(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = win32_map_virtual_key((uint32_t)c->rcx, (uint32_t)c->rdx);
}
static void w_GetForegroundWindow(CPU64 *c, void *ud) { (void)ud; c->rax = win32_primary_hwnd(); }

static void w_CoTaskMemAlloc(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)malloc(c->rcx ? (size_t)c->rcx : 1);
}
static void w_CoTaskMemRealloc(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)realloc((void *)(uintptr_t)c->rcx, c->rdx ? (size_t)c->rdx : 1);
}
static void w_CoTaskMemFree(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) free((void *)(uintptr_t)c->rcx);
}
static void w_VariantInit(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 24);
}
static void w_VariantClear(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 24);
    c->rax = 0;
}
static void w_VariantCopy(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) memcpy((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, 24);
    c->rax = 0;
}
static uint64_t bstr_alloc_bytes(const void *src, uint32_t byte_len) {
    if (byte_len > UINT32_MAX - 6U) return 0;
    uint8_t *raw = (uint8_t *)calloc(1, (size_t)byte_len + 6U);
    if (!raw) return 0;
    memcpy(raw, &byte_len, 4);
    if (src && byte_len) memcpy(raw + 4, src, byte_len);
    return (uint64_t)(uintptr_t)(raw + 4);
}
static void w_SysAllocStringLen(CPU64 *c, void *ud) {
    (void)ud;
    if ((uint32_t)c->rdx > (UINT32_MAX - 6U) / 2U) { c->rax = 0; return; }
    c->rax = bstr_alloc_bytes((const void *)(uintptr_t)c->rcx, (uint32_t)c->rdx * 2u);
}
static void w_SysAllocStringByteLen(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = bstr_alloc_bytes((const void *)(uintptr_t)c->rcx, (uint32_t)c->rdx);
}
static void w_SysAllocString(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    uint32_t n = 0; while (s[n]) n++;
    c->rax = bstr_alloc_bytes(s, n * 2u);
}
static void w_SysFreeString(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) free((uint8_t *)(uintptr_t)c->rcx - 4);
}
static void w_SysStringByteLen(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    uint32_t n = 0; memcpy(&n, (const uint8_t *)(uintptr_t)c->rcx - 4, 4);
    c->rax = n;
}
static void w_SysStringLen(CPU64 *c, void *ud) {
    w_SysStringByteLen(c, ud);
    c->rax /= 2;
}
static void w_SysReAllocStringLen(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    uint64_t old = R64(c->rcx);
    if ((uint32_t)c->r8 > (UINT32_MAX - 6U) / 2U) { c->rax = 0; return; }
    uint64_t nb = bstr_alloc_bytes((const void *)(uintptr_t)c->rdx, (uint32_t)c->r8 * 2u);
    if (!nb) { c->rax = 0; return; }
    if (old) free((uint8_t *)(uintptr_t)old - 4);
    W64(c->rcx, nb);
    c->rax = 1;
}
static void w_SysReAllocString(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    uint32_t n = 0;
    if (c->rdx) { const uint16_t *s = (const uint16_t *)(uintptr_t)c->rdx; while (s[n]) n++; }
    uint64_t old = R64(c->rcx);
    uint64_t nb = c->rdx ? bstr_alloc_bytes((const void *)(uintptr_t)c->rdx, n * 2u) : 0;
    if (old) free((uint8_t *)(uintptr_t)old - 4);
    W64(c->rcx, nb);
    c->rax = 1;
}
static void w_SHGetSpecialFolderPathA(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    int csidl = (int)c->r8 & 0xFF;
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    char px[1024];
    if (csidl == 0x28 /* CSIDL_PROFILE */)
        snprintf(px, sizeof(px), "%s", home);
    else if (csidl == 0x05 /* CSIDL_PERSONAL */)
        snprintf(px, sizeof(px), "%s/Documents", home);
    else if (csidl == 0x00 || csidl == 0x10 /* CSIDL_DESKTOP */)
        snprintf(px, sizeof(px), "%s/Desktop", home);
    else
        rt_app_support_dir(home, px, sizeof(px));
    crt_mkdirs(px);
    posix_to_win_path(px, (char *)(uintptr_t)c->rdx, 260);
    c->rax = 1;
}
static void w_GetComputerNameExW(CPU64 *c, void *ud) {
    (void)ud;
    char host[256] = "macOS";
    gethostname(host, sizeof(host) - 1);
    size_t n = strlen(host);
    uint32_t cap = c->r8 ? R32(c->r8) : 0;
    if (c->rdx && cap > n) {
        u8_to_w16(host, (uint16_t *)(uintptr_t)c->rdx, cap);
        if (c->r8) W32(c->r8, (uint32_t)n);
        c->rax = 1;
    } else {
        if (c->r8) W32(c->r8, (uint32_t)(n + 1));
        c->rax = 0;
    }
}
static void w_CreateIoCompletionPort(CPU64 *c, void *ud) { (void)ud; c->rax = 0x30050ULL; }
static void w_GetQueuedCompletionStatus(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ms = (uint32_t)win64_arg_i(c, 4);
    if (ms > 0 && ms < 5000) usleep(ms * 1000U);
    else if (ms != 0) usleep(50000);
    c->rax = 0; /* WAIT_TIMEOUT */
}
static void w_CompareStringEx(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->r8;
    int alen = (int)c->r9;
    const uint16_t *b = (const uint16_t *)(uintptr_t)win64_arg_i(c, 4);
    int blen = (int)win64_arg_i(c, 5);
    if (!a || !b) { c->rax = 2; return; }
    int i = 0;
    for (;;) {
        int ea = (alen >= 0) ? (i >= alen) : (a[i] == 0);
        int eb = (blen >= 0) ? (i >= blen) : (b[i] == 0);
        if (ea && eb) { c->rax = 2; return; }
        if (ea) { c->rax = 1; return; }
        if (eb) { c->rax = 3; return; }
        if (a[i] != b[i]) { c->rax = (a[i] < b[i]) ? 1 : 3; return; }
        i++;
    }
}
static void w_GetKeyboardState(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        uint8_t *buf = (uint8_t *)(uintptr_t)c->rcx;
        for (int i = 0; i < 256; i++) buf[i] = win32_vk_is_down(i) ? 0x80 : 0;
    }
    c->rax = 1;
}
static void w_GetWindowInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        int ox = 0, oy = 0, w = 1280, h = 720;
        win32_get_hwnd_pos(c->rcx, &ox, &oy);
        win32_get_hwnd_size(c->rcx, &w, &h);
        memset((void *)(uintptr_t)c->rdx, 0, 60);
        W32(c->rdx + 0, 60);
        W32(c->rdx + 4, (uint32_t)ox);       W32(c->rdx + 8, (uint32_t)oy);
        W32(c->rdx + 12, (uint32_t)(ox + w)); W32(c->rdx + 16, (uint32_t)(oy + h));
        W32(c->rdx + 20, (uint32_t)ox);       W32(c->rdx + 24, (uint32_t)oy);
        W32(c->rdx + 28, (uint32_t)(ox + w)); W32(c->rdx + 32, (uint32_t)(oy + h));
        W32(c->rdx + 36, win32_get_hwnd_style(c->rcx));
        W32(c->rdx + 44, 1 /* WS_ACTIVECAPTION */);
    }
    c->rax = 1;
}

/* ---- Team Fortress 2 / Source 1 x64: MSVCRT, SDL2, Kernel32, User32, Winsock1 ---- */
static uint8_t g_win_iob[3 * 48];
uint64_t win32_iob_ptr(uint32_t idx) {
    W32((uint64_t)(uintptr_t)&g_win_iob[0 * 48 + 24], 0);
    W32((uint64_t)(uintptr_t)&g_win_iob[1 * 48 + 24], 1);
    W32((uint64_t)(uintptr_t)&g_win_iob[2 * 48 + 24], 2);
    if (idx > 2) idx = 1;
    return (uint64_t)(uintptr_t)&g_win_iob[idx * 48];
}
static void w_iob_func(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = win32_iob_ptr(0);
}
FILE *win32_file_ptr(uint64_t va) {
    if (!va) return NULL;
    uint64_t base = (uint64_t)(uintptr_t)g_win_iob;
    if (va == base + 0 * 48) return stdin;
    if (va == base + 1 * 48) return stdout;
    if (va == base + 2 * 48) return stderr;
    return (FILE *)(uintptr_t)va;
}
#define win_file_ptr win32_file_ptr
static void w_lc_codepage_func(CPU64 *c, void *ud) { (void)ud; c->rax = 65001; }
static void w_mb_cur_max_func(CPU64 *c, void *ud)  { (void)ud; c->rax = 4; }
static void w_aligned_malloc(CPU64 *c, void *ud) {
    (void)ud;
    size_t sz = c->rcx ? (size_t)c->rcx : 16;
    size_t al = (c->rdx >= 16 && (c->rdx & (c->rdx - 1)) == 0) ? (size_t)c->rdx : 16;
    void *p = NULL;
    if (posix_memalign(&p, al, sz) != 0) p = NULL;
    c->rax = (uint64_t)(uintptr_t)p;
}
static void w_aligned_free(CPU64 *c, void *ud) { (void)ud; if (c->rcx) free((void *)(uintptr_t)c->rcx); }
static void w_errno_ptr(CPU64 *c, void *ud)    { (void)ud; c->rax = (uint64_t)(uintptr_t)&errno; }
static void w_fdopen(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)fdopen((int)c->rcx, c->rdx ? (const char *)(uintptr_t)c->rdx : "r");
}
static void w_filelengthi64(CPU64 *c, void *ud) {
    (void)ud;
    struct stat st;
    c->rax = (fstat((int)c->rcx, &st) == 0) ? (uint64_t)st.st_size : (uint64_t)-1LL;
}
static void w_fstat64(CPU64 *c, void *ud) {
    (void)ud;
    struct stat st;
    if (!c->rdx || fstat((int)c->rcx, &st) != 0) { c->rax = (uint64_t)-1LL; return; }
    memset((void *)(uintptr_t)c->rdx, 0, 56);
    W16(c->rdx + 6, (uint16_t)st.st_mode);
    W16(c->rdx + 8, 1);
    W64(c->rdx + 24, (uint64_t)st.st_size);
    W64(c->rdx + 32, (uint64_t)st.st_atimespec.tv_sec);
    W64(c->rdx + 40, (uint64_t)st.st_mtimespec.tv_sec);
    W64(c->rdx + 48, (uint64_t)st.st_ctimespec.tv_sec);
    c->rax = 0;
}
static void w_gmtime64(CPU64 *c, void *ud) {
    (void)ud;
    static _Thread_local int32_t win_tm[9];
    time_t t = c->rcx ? (time_t)R64(c->rcx) : time(NULL);
    struct tm tm;
    if (!gmtime_r(&t, &tm)) { c->rax = 0; return; }
    win_tm[0] = tm.tm_sec; win_tm[1] = tm.tm_min; win_tm[2] = tm.tm_hour;
    win_tm[3] = tm.tm_mday; win_tm[4] = tm.tm_mon; win_tm[5] = tm.tm_year;
    win_tm[6] = tm.tm_wday; win_tm[7] = tm.tm_yday; win_tm[8] = tm.tm_isdst;
    c->rax = (uint64_t)(uintptr_t)win_tm;
}
static void w_initterm(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t cur = c->rcx, end = c->rdx;
    for (; cur < end; cur += 8) {
        uint64_t fn = R64(cur);
        if (fn > 0x10000ULL) rt_invoke_win64(c, fn, 0, 0, 0, 0, 0, 0);
    }
    c->rax = 0;
}
static void w_lseeki64(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)lseek((int)c->rcx, (off_t)c->rdx, (int)c->r8);
}
static void w_crt_read(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)read((int)c->rcx, (void *)(uintptr_t)c->rdx, (size_t)(uint32_t)c->r8);
}
static void w_crt_write(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)write((int)c->rcx, (const void *)(uintptr_t)c->rdx, (size_t)(uint32_t)c->r8);
}
static void w_strdup(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? (uint64_t)(uintptr_t)strdup((const char *)(uintptr_t)c->rcx) : 0;
}
static void w_ultoa(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t v = (uint32_t)c->rcx;
    char *dst = (char *)(uintptr_t)c->rdx;
    int radix = (int)c->r8;
    if (dst) {
        if (radix == 16) snprintf(dst, 32, "%x", v);
        else snprintf(dst, 32, "%u", v);
    }
    c->rax = c->rdx;
}
static void w_wcslen(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    size_t n = 0;
    if (s) while (s[n]) n++;
    c->rax = n;
}
static void w_wcscmp(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *b = (const uint16_t *)(uintptr_t)c->rdx;
    if (!a || !b) { c->rax = a ? 1 : (b ? (uint64_t)-1LL : 0); return; }
    while (*a && *a == *b) { a++; b++; }
    c->rax = (uint64_t)(int64_t)((int)*a - (int)*b);
}
static void w_wcsicmp(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *b = (const uint16_t *)(uintptr_t)c->rdx;
    if (!a || !b) { c->rax = a ? 1 : (b ? (uint64_t)-1LL : 0); return; }
    while (*a && towlower(*a) == towlower(*b)) { a++; b++; }
    c->rax = (uint64_t)(int64_t)((int)towlower(*a) - (int)towlower(*b));
}
static void w_wcsxfrm(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->rdx;
    size_t cap = (size_t)c->r8, n = 0;
    if (src) while (src[n]) { if (dst && n + 1 < cap) dst[n] = src[n]; n++; }
    if (dst && cap) dst[n < cap ? n : cap - 1] = 0;
    c->rax = n;
}
static void w_wcsftime(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) W16(c->rcx, 0);
    c->rax = 0;
}
static void w_wfopen(CPU64 *c, void *ud) {
    (void)ud;
    char u8[1024], px[1024], mode[32], cmode[16];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, u8, sizeof(u8));
    win_path_to_posix(u8, px, sizeof(px));
    w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, mode, sizeof(mode));
    size_t j = 0;
    for (size_t i = 0; mode[i] && j + 1 < sizeof(cmode); i++) {
        char ch = mode[i];
        if (ch == 'r' || ch == 'w' || ch == 'a' || ch == '+' || ch == 'b') cmode[j++] = ch;
    }
    if (!j) cmode[j++] = 'r';
    cmode[j] = '\0';
    c->rax = (uint64_t)(uintptr_t)fopen(px, cmode);
}
static void w_fputc(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rdx);
    c->rax = f ? (uint64_t)(int64_t)fputc((int)c->rcx, f) : (uint64_t)-1LL;
}
static void w_getc(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rcx);
    c->rax = f ? (uint64_t)(int64_t)getc(f) : (uint64_t)-1LL;
}
static void w_ungetc(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rdx);
    c->rax = f ? (uint64_t)(int64_t)ungetc((int)c->rcx, f) : (uint64_t)-1LL;
}
static void w_setvbuf(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rcx);
    if (!f) { c->rax = (uint64_t)-1LL; return; }
    int mode = (c->r8 == 4 /* _IONBF */) ? _IONBF : ((c->r8 == 64) ? _IOLBF : _IOFBF);
    c->rax = (uint64_t)(int64_t)setvbuf(f, (char *)(uintptr_t)c->rdx, mode, (size_t)c->r9);
}
static void w_vfprintf(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rcx);
    const char *fmt = (const char *)(uintptr_t)c->rdx;
    if (!f || !fmt) { c->rax = 0; return; }
    c->rax = (uint64_t)(int64_t)fputs(fmt, f);
}
static void w_setlocale(CPU64 *c, void *ud) {
    (void)ud;
    static const char *c_loc = "C";
    c->rax = (uint64_t)(uintptr_t)c_loc;
}
static void w_localeconv(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)localeconv();
}
static void w_strerror(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)strerror((int)c->rcx);
}
static void w_strcoll(CPU64 *c, void *ud) {
    (void)ud;
    const char *a = (const char *)(uintptr_t)c->rcx;
    const char *b = (const char *)(uintptr_t)c->rdx;
    c->rax = (a && b) ? (uint64_t)(int64_t)strcmp(a, b) : 0;
}
static void w_strxfrm(CPU64 *c, void *ud) {
    (void)ud;
    char *dst = (char *)(uintptr_t)c->rcx;
    const char *src = (const char *)(uintptr_t)c->rdx;
    size_t cap = (size_t)c->r8;
    size_t n = src ? strlen(src) : 0;
    if (dst && cap) {
        size_t cp = (n < cap - 1) ? n : cap - 1;
        if (src) memcpy(dst, src, cp);
        dst[cp] = '\0';
    }
    c->rax = n;
}
static void w_strftime(CPU64 *c, void *ud) {
    (void)ud;
    char *s = (char *)(uintptr_t)c->rcx;
    size_t mx = (size_t)c->rdx;
    const char *fmt = (const char *)(uintptr_t)c->r8;
    if (!s || !mx || !fmt || !c->r9) { c->rax = 0; return; }
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    tm.tm_sec   = (int)R32(c->r9 + 0);
    tm.tm_min   = (int)R32(c->r9 + 4);
    tm.tm_hour  = (int)R32(c->r9 + 8);
    tm.tm_mday  = (int)R32(c->r9 + 12);
    tm.tm_mon   = (int)R32(c->r9 + 16);
    tm.tm_year  = (int)R32(c->r9 + 20);
    tm.tm_wday  = (int)R32(c->r9 + 24);
    tm.tm_yday  = (int)R32(c->r9 + 28);
    tm.tm_isdst = (int)R32(c->r9 + 32);
    c->rax = strftime(s, mx, fmt, &tm);
}
static void w_towlower(CPU64 *c, void *ud) { (void)ud; c->rax = (uint16_t)towlower((wint_t)(uint16_t)c->rcx); }
static void w_towupper(CPU64 *c, void *ud) { (void)ud; c->rax = (uint16_t)towupper((wint_t)(uint16_t)c->rcx); }
static void w_iswctype(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t wc = (uint16_t)c->rcx;
    uint16_t mask = (uint16_t)c->rdx;
    int r = 0;
    if ((mask & 0x0103) && iswalpha(wc)) r |= 1;
    if ((mask & 0x0004) && iswdigit(wc)) r |= 4;
    if ((mask & 0x0008) && iswspace(wc)) r |= 8;
    if ((mask & 0x0010) && iswpunct(wc)) r |= 16;
    if ((mask & 0x0020) && iswcntrl(wc)) r |= 32;
    if ((mask & 0x0080) && iswxdigit(wc)) r |= 128;
    c->rax = (uint64_t)r;
}

/* Kernel32 extras for TF2 */
static void w_CopyFileA(CPU64 *c, void *ud) {
    (void)ud;
    char sp[1024], dp[1024];
    win_path_to_posix((const char *)(uintptr_t)c->rcx, sp, sizeof(sp));
    win_path_to_posix((const char *)(uintptr_t)c->rdx, dp, sizeof(dp));
    int sfd = open(sp, O_RDONLY);
    if (sfd < 0) { fs_fail(sp); c->rax = 0; return; }
    int dfd = open(dp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dfd < 0) { fs_fail(dp); close(sfd); c->rax = 0; return; }
    char buf[8192];
    ssize_t n; int ok = 1;
    while ((n = read(sfd, buf, sizeof(buf))) > 0) { if (write(dfd, buf, (size_t)n) != n) { ok = 0; break; } }
    if (n < 0) ok = 0;
    close(dfd); close(sfd);
    c->rax = ok ? 1 : 0;
}
static void w_MoveFileExA(CPU64 *c, void *ud) {
    (void)ud;
    char sp[1024], dp[1024];
    win_path_to_posix((const char *)(uintptr_t)c->rcx, sp, sizeof(sp));
    win_path_to_posix((const char *)(uintptr_t)c->rdx, dp, sizeof(dp));
    c->rax = (rename(sp, dp) == 0) ? 1 : 0;
    if (!c->rax) fs_fail(sp);
}
static void w_MoveFileExW(CPU64 *c, void *ud) {
    if (!c->rcx || !c->rdx) { c->rax = 0; return; }
    char sp[1024], dp[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, sp, sizeof(sp));
    w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, dp, sizeof(dp));
    uint64_t sc = c->rcx, sd = c->rdx;
    c->rcx = (uint64_t)(uintptr_t)sp;
    c->rdx = (uint64_t)(uintptr_t)dp;
    w_MoveFileExA(c, ud);
    c->rcx = sc;
    c->rdx = sd;
}
static void w_SetCurrentDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    char px[1024];
    win_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    c->rax = (chdir(px) == 0) ? 1 : 0;
}
static void w_GetFullPathNameA(CPU64 *c, void *ud) {
    (void)ud;
    const char *src = (const char *)(uintptr_t)c->rcx;
    uint32_t cap = (uint32_t)c->rdx;
    char *dst = (char *)(uintptr_t)c->r8;
    char px[1024], full[1024], win[1024];
    win_path_to_posix(src, px, sizeof(px));
    if (px[0] == '/') snprintf(full, sizeof(full), "%s", px);
    else {
        char cwd[512];
        if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/tmp");
        snprintf(full, sizeof(full), "%s/%s", cwd, px);
    }
    size_t n = posix_to_win_path(full, win, sizeof(win));
    if (dst && cap > n) {
        memcpy(dst, win, n + 1);
        if (c->r9) {
            char *sl = strrchr(dst, '\\');
            W64(c->r9, (uint64_t)(uintptr_t)(sl ? sl + 1 : dst));
        }
        c->rax = n;
    } else c->rax = n + 1;
}
static void w_GetWindowsDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx >= 11) memcpy((void *)(uintptr_t)c->rcx, "C:\\Windows", 11);
    c->rax = 10;
}
static void w_GetEnvironmentVariableW(CPU64 *c, void *ud) {
    (void)ud;
    char name[256], sbuf[1024];
    w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, name, sizeof(name));
    const char *val = win32_getenv_or_synth(name, sbuf, sizeof(sbuf));
    if (!val) { win32_set_last_error(203U /* ERROR_ENVVAR_NOT_FOUND */); c->rax = 0; return; }
    win32_set_last_error(0);
    size_t len = strlen(val);
    if (c->rdx && c->r8 > len) {
        u8_to_w16(val, (uint16_t *)(uintptr_t)c->rdx, (size_t)c->r8);
        c->rax = len;
    } else c->rax = len + 1;
}
static void w_SetWindowTextA(CPU64 *c, void *ud) {
    (void)ud;
    SDL_Window *w = win32_hwnd_to_sdl(c->rcx);
    if (w && c->rdx) SDL_SetWindowTitle(w, (const char *)(uintptr_t)c->rdx);
    c->rax = 1;
}
static void w_SetWindowTextW(CPU64 *c, void *ud) {
    (void)ud;
    SDL_Window *w = win32_hwnd_to_sdl(c->rcx);
    if (w && c->rdx) {
        char u8[512];
        w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, u8, sizeof(u8));
        SDL_SetWindowTitle(w, u8);
    }
    c->rax = 1;
}
static void w_SHGetFolderPathW(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_va = win64_arg_i(c, 4);
    if (!out_va) { c->rax = 0x80070057ULL; return; }
    int csidl = (int)c->rdx & 0xFF;
    char sbuf[1024], px[1024], win[1024];
    const char *p = NULL;
    if (csidl == 0x28 || csidl == 0x05 || csidl == 0x00 || csidl == 0x10) {
        const char *home = getenv("HOME");
        if (!home) home = "/tmp";
        if (csidl == 0x28) snprintf(px, sizeof(px), "%s", home);
        else if (csidl == 0x05) snprintf(px, sizeof(px), "%s/Documents", home);
        else snprintf(px, sizeof(px), "%s/Desktop", home);
    } else {
        p = win32_getenv_or_synth("APPDATA", sbuf, sizeof(sbuf));
        win_path_to_posix(p ? p : "/tmp", px, sizeof(px));
    }
    crt_mkdirs(px);
    posix_to_win_path(px, win, sizeof(win));
    u8_to_w16(win, (uint16_t *)(uintptr_t)out_va, 260);
    c->rax = 0; /* S_OK */
}
static void w_GetModuleHandleExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = (uint32_t)c->rcx;
    uint64_t base = 0;
    if (flags & 4 /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */) {
        for (size_t i = 0; i < g_rt_module_count; i++) {
            if (c->rdx >= g_rt_modules[i].map_addr && c->rdx < g_rt_modules[i].map_addr + g_rt_modules[i].mem_size) {
                base = g_rt_modules[i].map_addr;
                break;
            }
        }
        if (!base && g_rt_module_count) base = g_rt_modules[0].map_addr;
    } else {
        const char *name = (const char *)(uintptr_t)c->rdx;
        base = rt_find_module_base(name);
    }
    if (c->r8) W64(c->r8, base);
    c->rax = base ? 1 : 0;
}
/* Processor topology. Engines size their worker pools from it. Each Mac core is one logical processor. */
static uint32_t sysctl_u32(const char *name) {
    uint32_t v = 0;
    size_t n = sizeof(v);
    return sysctlbyname(name, &v, &n, NULL, 0) == 0 ? v : 0;
}
static uint32_t cpu_count(uint32_t *perf) {
    uint32_t n = (uint32_t)sysconf(_SC_NPROCESSORS_ONLN), p = sysctl_u32("hw.perflevel0.logicalcpu");
    if (n < 1) n = 1;
    if (n > 63) n = 63;
    *perf = p && p < n ? p : n;
    return n;
}
static void w_GetLogicalProcessorInformation(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t perf, n = cpu_count(&perf), need = n * 32U;
    c->rax = 0;
    if (!c->rdx) { win32_set_last_error(87); return; }
    uint32_t cap = R32(c->rdx);
    W32(c->rdx, need);
    if (!c->rcx || cap < need) { win32_set_last_error(122); return; } /* ERROR_INSUFFICIENT_BUFFER */
    memset((void *)(uintptr_t)c->rcx, 0, need);
    for (uint32_t i = 0; i < n; i++) W64(c->rcx + i * 32ULL, 1ULL << i); /* Relationship 0 = RelationProcessorCore */
    c->rax = 1;
}
/* Appends one SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX of `size` bytes when it fits; always advances *at. */
static uint64_t lpi_ex_record(uint64_t buf, uint32_t cap, uint32_t *at, uint32_t relation, uint32_t size) {
    uint64_t e = buf && *at + size <= cap ? buf + *at : 0;
    *at += size;
    if (!e) return 0;
    memset((void *)(uintptr_t)e, 0, size);
    W32(e, relation);
    W32(e + 4, size);
    return e;
}
static void w_GetLogicalProcessorInformationEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t want = (uint32_t)c->rcx, perf, n = cpu_count(&perf), at = 0;
    uint64_t buf = c->rdx, len_p = c->r8, all = (1ULL << n) - 1, e;
    c->rax = 0;
    if (!len_p) { win32_set_last_error(87); return; }
    uint32_t cap = R32(len_p);
    int any = want == 0xFFFF; /* RelationAll */
    if (any || want == 0) /* RelationProcessorCore: Flags, EfficiencyClass (higher = faster), GroupCount, GROUP_AFFINITY */
        for (uint32_t i = 0; i < n; i++)
            if ((e = lpi_ex_record(buf, cap, &at, 0, 48))) { W8(e + 9, perf < n && i < perf); W16(e + 30, 1); W64(e + 32, 1ULL << i); }
    if (any || want == 1) /* RelationNumaNode */
        if ((e = lpi_ex_record(buf, cap, &at, 1, 48))) { W16(e + 30, 1); W64(e + 32, all); }
    if (any || want == 2) /* RelationCache: one unified L2 per kind of core */
        for (int k = 0; k < (perf < n ? 2 : 1); k++)
            if ((e = lpi_ex_record(buf, cap, &at, 2, 56))) {
                uint32_t sz = sysctl_u32(k ? "hw.perflevel1.l2cachesize" : "hw.perflevel0.l2cachesize");
                W8(e + 8, 2); W8(e + 9, 8); W16(e + 10, 64); W32(e + 12, sz ? sz : 4U << 20); W16(e + 38, 1);
                W64(e + 40, k ? all & ~((1ULL << perf) - 1) : (1ULL << perf) - 1);
            }
    if (any || want == 3) /* RelationProcessorPackage */
        if ((e = lpi_ex_record(buf, cap, &at, 3, 48))) { W16(e + 30, 1); W64(e + 32, all); }
    if (any || want == 4) /* RelationGroup: one group holding every processor */
        if ((e = lpi_ex_record(buf, cap, &at, 4, 80))) { W16(e + 8, 1); W16(e + 10, 1); W8(e + 32, (uint8_t)n); W8(e + 33, (uint8_t)n); W64(e + 72, all); }
    if (!at) { win32_set_last_error(87); return; }
    W32(len_p, at);
    if (!buf || cap < at) { win32_set_last_error(122); return; }
    c->rax = 1;
}
static void w_GlobalMemoryStatus(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) return;
    uint64_t phys = 16ULL * 1024 * 1024 * 1024;
    memset((void *)(uintptr_t)c->rcx, 0, 56);
    W32(c->rcx + 0, 56);
    W32(c->rcx + 4, 25);
    W64(c->rcx + 8, phys);
    W64(c->rcx + 16, phys * 3 / 4);
    W64(c->rcx + 24, phys);
    W64(c->rcx + 32, phys * 3 / 4);
    W64(c->rcx + 40, 0x7FFFFFFFFFFFULL);
    W64(c->rcx + 48, 0x7FFFFFFFFFFFULL);
}
static void w_GetTempFileNameA(CPU64 *c, void *ud) {
    (void)ud;
    static uint32_t seq = 1;
    if (c->r9) snprintf((char *)(uintptr_t)c->r9, 260, "C:\\tmp\\tf2_%u.tmp", seq++);
    c->rax = seq;
}
static void w_FileTimeToLocalFileTime(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) W64(c->rdx, R64(c->rcx));
    c->rax = 1;
}
static void w_FileTimeToDosDateTime(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W16(c->rdx, 0x5421);
    if (c->r8)  W16(c->r8, 0x6000);
    c->rax = 1;
}
static void w_GetDateFormatA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out = win64_arg_i(c, 4);
    int cap = (int)win64_arg_i(c, 5);
    if (out && cap >= 11) memcpy((void *)(uintptr_t)out, "2026-11-22", 11);
    c->rax = 11;
}
static void w_GetTimeFormatA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out = win64_arg_i(c, 4);
    int cap = (int)win64_arg_i(c, 5);
    if (out && cap >= 9) memcpy((void *)(uintptr_t)out, "12:00:00", 9);
    c->rax = 9;
}
static void w_lstrcpyA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) strcpy((char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx);
    c->rax = c->rcx;
}
static void w_lstrcatA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) strcat((char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx);
    c->rax = c->rcx;
}

/* User32 extras for TF2 & DXVK */
static void w_SetRect(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        W32(c->rcx + 0, (uint32_t)c->rdx);
        W32(c->rcx + 4, (uint32_t)c->r8);
        W32(c->rcx + 8, (uint32_t)c->r9);
        W32(c->rcx + 12, (uint32_t)win64_arg_i(c, 4));
    }
    c->rax = 1;
}
static void w_OffsetRect(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        int32_t dx = (int32_t)c->rdx, dy = (int32_t)c->r8;
        W32(c->rcx + 0, (uint32_t)((int32_t)R32(c->rcx + 0) + dx));
        W32(c->rcx + 4, (uint32_t)((int32_t)R32(c->rcx + 4) + dy));
        W32(c->rcx + 8, (uint32_t)((int32_t)R32(c->rcx + 8) + dx));
        W32(c->rcx + 12, (uint32_t)((int32_t)R32(c->rcx + 12) + dy));
    }
    c->rax = 1;
}
static void w_MonitorFromPoint(CPU64 *c, void *ud) { (void)ud; c->rax = 0x60001ULL; }
static void w_EnumDisplayMonitors(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t fn = c->r8, data = c->r9;
    if (fn > 0x10000ULL) {
        int dw = 1920, dh = 1080;
        win32_desktop_size(&dw, &dh);
        int32_t rc[4] = { 0, 0, dw, dh };
        rt_invoke_win64(c, fn, 0x60001ULL, 0, (uint64_t)(uintptr_t)rc, data, 0, 0);
    }
    c->rax = 1;
}
static void w_GetMonitorInfoW(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    uint32_t cb = R32(c->rdx);
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    W32(c->rdx + 4, 0);  W32(c->rdx + 8, 0);  W32(c->rdx + 12, (uint32_t)dw); W32(c->rdx + 16, (uint32_t)dh);
    W32(c->rdx + 20, 0); W32(c->rdx + 24, 0); W32(c->rdx + 28, (uint32_t)dw); W32(c->rdx + 32, (uint32_t)dh);
    W32(c->rdx + 36, 1 /* MONITORINFOF_PRIMARY */);
    if (cb >= 104) u8_to_w16("\\\\.\\DISPLAY1", (uint16_t *)(uintptr_t)(c->rdx + 40), 32);
    c->rax = 1;
}
static void w_EnumDisplayDevicesA(CPU64 *c, void *ud) {
    (void)ud;
    if ((uint32_t)c->rdx != 0 || !c->r8) { c->rax = 0; return; }
    uint32_t cb = R32(c->r8);
    memset((void *)(uintptr_t)c->r8, 0, cb ? cb : 424);
    W32(c->r8 + 0, cb ? cb : 424);
    snprintf((char *)(uintptr_t)(c->r8 + 4), 32, "\\\\.\\DISPLAY1");
    snprintf((char *)(uintptr_t)(c->r8 + 36), 128, "Apple Silicon GPU");
    W32(c->r8 + 164, 0x5 /* DISPLAY_DEVICE_ACTIVE | DISPLAY_DEVICE_PRIMARY_DEVICE */);
    c->rax = 1;
}
static void w_EnumDisplaySettingsW(CPU64 *c, void *ud) {
    (void)ud;
    int idx = (int)c->rdx;
    uint64_t dm = c->r8;
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    static const int modes[][2] = {
        {1920, 1080}, {1600, 900}, {1366, 768}, {1280, 720},
        {1440, 900},  {1280, 800}, {1024, 768}, {800, 600}
    };
    int w = dw, h = dh;
    if (idx >= 0) {
        if (idx >= 8) { c->rax = 0; return; }
        w = (idx == 0) ? dw : modes[idx][0];
        h = (idx == 0) ? dh : modes[idx][1];
    }
    if (dm) {
        memset((void *)(uintptr_t)dm, 0, 220);
        W16(dm + 68, 220);
        W32(dm + 72, 0x5C0000);
        W32(dm + 168, 32);
        W32(dm + 172, (uint32_t)w);
        W32(dm + 176, (uint32_t)h);
        W32(dm + 184, 60);
    }
    c->rax = 1;
}
static void w_GetDisplayConfigBufferSizes(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx || !c->r8) { c->rax = 87; return; }
    W32(c->rdx, 1);
    W32(c->r8, 2);
    c->rax = 0;
}
static void w_QueryDisplayConfig(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p_npath = c->rdx, paths = c->r8, p_nmode = c->r9;
    uint64_t modes = win64_arg_i(c, 4), topo = win64_arg_i(c, 5);
    if (!p_npath || !paths || !p_nmode || !modes || R32(p_npath) < 1 || R32(p_nmode) < 2) { c->rax = 122; return; }
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    memset((void *)(uintptr_t)paths, 0, 72);
    W32(paths + 0, 1); W32(paths + 12, 0); W32(paths + 16, 1);
    W32(paths + 20, 1); W32(paths + 28, 1); W32(paths + 32, 1);
    W32(paths + 36, 10); W32(paths + 40, 1); W32(paths + 44, 1);
    W32(paths + 48, 60); W32(paths + 52, 1); W32(paths + 56, 1);
    W32(paths + 60, 1); W32(paths + 64, 1); W32(paths + 68, 1);
    memset((void *)(uintptr_t)modes, 0, 128);
    W32(modes + 0, 1); W32(modes + 4, 0); W32(modes + 8, 1);
    W32(modes + 16, (uint32_t)dw); W32(modes + 20, (uint32_t)dh); W32(modes + 24, 4);
    uint64_t tm = modes + 64;
    W32(tm + 0, 2); W32(tm + 4, 1); W32(tm + 8, 1);
    W64(tm + 16, (uint64_t)dw * (uint64_t)dh * 60ULL);
    W32(tm + 24, (uint32_t)dh * 60U); W32(tm + 28, 1);
    W32(tm + 32, 60); W32(tm + 36, 1);
    W32(tm + 40, (uint32_t)dw); W32(tm + 44, (uint32_t)dh);
    W32(tm + 48, (uint32_t)dw); W32(tm + 52, (uint32_t)dh);
    W32(tm + 56, 255); W32(tm + 60, 1);
    W32(p_npath, 1); W32(p_nmode, 2);
    if (topo) W32(topo, 1);
    c->rax = 0;
}
static void w_DisplayConfigGetDeviceInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pkt = c->rcx;
    if (!pkt) { c->rax = 87; return; }
    uint32_t type = R32(pkt + 0), sz = R32(pkt + 4);
    if (type == 1 && sz >= 84) {
        u8_to_w16("\\\\.\\DISPLAY1", (uint16_t *)(uintptr_t)(pkt + 20), 32);
        c->rax = 0; return;
    }
    if (type == 2 && sz >= 420) {
        memset((void *)(uintptr_t)(pkt + 20), 0, 400);
        W32(pkt + 24, 10);
        u8_to_w16("Display", (uint16_t *)(uintptr_t)(pkt + 36), 64);
        u8_to_w16("\\\\.\\DISPLAY1", (uint16_t *)(uintptr_t)(pkt + 164), 128);
        c->rax = 0; return;
    }
    if (type == 4 && sz >= 276) {
        u8_to_w16("\\\\.\\DISPLAY1", (uint16_t *)(uintptr_t)(pkt + 20), 128);
        c->rax = 0; return;
    }
    c->rax = 87;
}
static void w_AllocateLocallyUniqueId(CPU64 *c, void *ud) {
    (void)ud;
    static uint64_t seq = 0x1000;
    if (c->rcx) W64(c->rcx, ++seq);
    c->rax = 1;
}

/* SDL2.dll Win64 wrappers for launcher.dll / inputsystem.dll */
static void w_SDL_SetHint(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)SDL_SetHint((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx);
}
static void w_SDL_WasInit(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)SDL_WasInit((Uint32)c->rcx);
}
static void w_SDL_setenv(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)SDL_setenv((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx, (int)c->r8);
}
static void w_SDL_GetError(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)SDL_GetError();
}

/* Additional Win64 MSVCRT stdio/string functions */
static void w_fopen(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 0; return; }
    char px[1024], cmode[16];
    win_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    const char *mode = (const char *)(uintptr_t)c->rdx;
    size_t j = 0;
    for (size_t i = 0; mode[i] && j + 1 < sizeof(cmode); i++) {
        char ch = mode[i];
        if (ch == 'r' || ch == 'w' || ch == 'a' || ch == '+' || ch == 'b') cmode[j++] = ch;
    }
    if (!j) cmode[j++] = 'r';
    cmode[j] = '\0';
    c->rax = (uint64_t)(uintptr_t)fopen(px, cmode);
}
static void w_fclose(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rcx);
    if (!f || f == stdin || f == stdout || f == stderr) { c->rax = 0; return; }
    c->rax = (uint64_t)(int64_t)fclose(f);
}
static void w_fflush(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rcx);
    c->rax = (uint64_t)(int64_t)fflush(f);
}
static void w_fread(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->r9);
    c->rax = (f && c->rcx) ? (uint64_t)fread((void *)(uintptr_t)c->rcx, (size_t)c->rdx, (size_t)c->r8, f) : 0;
}
static void w_fwrite(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->r9);
    c->rax = (f && c->rcx) ? (uint64_t)fwrite((const void *)(uintptr_t)c->rcx, (size_t)c->rdx, (size_t)c->r8, f) : 0;
}
static void w_ftell(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rcx);
    c->rax = f ? (uint64_t)(int64_t)ftell(f) : (uint64_t)-1LL;
}
static void w_fputs(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rdx);
    c->rax = (f && c->rcx) ? (uint64_t)(int64_t)fputs((const char *)(uintptr_t)c->rcx, f) : (uint64_t)-1LL;
}
static void w_fprintf(CPU64 *c, void *ud) {
    (void)ud;
    FILE *f = win_file_ptr(c->rcx);
    const char *fmt = (const char *)(uintptr_t)c->rdx;
    if (!f || !fmt) { c->rax = 0; return; }
    char buf[2048];
    int slot = 2;
    size_t pos = 0;
    while (*fmt && pos < sizeof(buf) - 64) {
        if (*fmt != '%') { buf[pos++] = *fmt++; continue; }
        fmt++;
        if (*fmt == '%') { buf[pos++] = '%'; fmt++; continue; }
        while (*fmt && (*fmt == '-' || *fmt == '+' || *fmt == '0' || *fmt == '#' || *fmt == '.' || (*fmt >= '0' && *fmt <= '9'))) fmt++;
        if (*fmt == 'l') { fmt++; if (*fmt == 'l') fmt++; }
        else if (*fmt == 'I') { fmt++; if (fmt[0] == '6' && fmt[1] == '4') fmt += 2; else if (fmt[0] == '3' && fmt[1] == '2') fmt += 2; }
        else if (*fmt == 'z' || *fmt == 'h') fmt++;
        char conv = *fmt ? *fmt++ : 0;
        if (!conv) break;
        if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            double dv = win64_arg_d(c, slot++);
            pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "%g", dv);
            continue;
        }
        uint64_t v = win64_arg_i(c, slot++);
        if (conv == 's') {
            const char *s = (const char *)(uintptr_t)v;
            if (!s) s = "(null)";
            while (*s && pos < sizeof(buf) - 2) buf[pos++] = *s++;
        } else if (conv == 'c') {
            buf[pos++] = (char)v;
        } else if (conv == 'x' || conv == 'X' || conv == 'p') {
            pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, (conv == 'X') ? "%llX" : "%llx", (unsigned long long)v);
        } else if (conv == 'o') {
            pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "%llo", (unsigned long long)v);
        } else if (conv == 'u') {
            pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "%llu", (unsigned long long)v);
        } else {
            pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "%lld", (long long)v);
        }
    }
    buf[pos] = '\0';
    fwrite(buf, 1, pos, f);
    c->rax = pos;
}
static void w_getenv(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? (uint64_t)(uintptr_t)getenv((const char *)(uintptr_t)c->rcx) : 0;
}
static void w_memchr(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? (uint64_t)(uintptr_t)memchr((const void *)(uintptr_t)c->rcx, (int)c->rdx, (size_t)c->r8) : 0;
}
static void w_strchr(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? (uint64_t)(uintptr_t)strchr((const char *)(uintptr_t)c->rcx, (int)c->rdx) : 0;
}
static void w_strrchr(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? (uint64_t)(uintptr_t)strrchr((const char *)(uintptr_t)c->rcx, (int)c->rdx) : 0;
}
static void w_strstr(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (c->rcx && c->rdx) ? (uint64_t)(uintptr_t)strstr((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx) : 0;
}
static void w_strncpy(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) strncpy((char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx, (size_t)c->r8);
    c->rax = c->rcx;
}

/* ---- Source Engine vstdlib.dll Coroutine_* host-thread implementation ----
 * vstdlib.dll implements cooperative coroutines via raw guest stack copying and
 * custom inline longjmp into the middle of lifted functions, which cannot work
 * when lifted C frames live on the host ARM64 stack. Replace with 1:1 pthread
 * + condvar lockstep handoff so each coroutine has real host + guest stacks. */
#define VSTD_MAX_COROS 1024
extern __thread uint32_t g_win32_tid_override;
extern uint32_t win32_current_tid(void);
typedef struct VstdCoro {
    int32_t         id;
    int             in_use;
    uint64_t        fn;
    uint64_t        param;
    uint32_t        owner_tid;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       th;
    int             started;
    int             running;
    int             done;
    int             cancel;
    int             active;
    sigjmp_buf      cancel_jb;
} VstdCoro;

static pthread_mutex_t g_coro_mu = PTHREAD_MUTEX_INITIALIZER;
static VstdCoro       *g_coros[VSTD_MAX_COROS];
static __thread VstdCoro *tls_cur_coro = NULL;

static VstdCoro *coro_lookup(int32_t id) {
    if (id <= 0 || id >= VSTD_MAX_COROS) return NULL;
    pthread_mutex_lock(&g_coro_mu);
    VstdCoro *co = g_coros[id];
    if (co && !co->in_use) co = NULL;
    pthread_mutex_unlock(&g_coro_mu);
    return co;
}

static void *coro_thread_main(void *arg) {
    VstdCoro *co = (VstdCoro *)arg;
    CPU64 cpu;
    rt_init_thread_cpu(&cpu, 2 * 1024 * 1024);
    tls_cur_coro = co;
    g_win32_tid_override = co->owner_tid;
    if (cpu.gs_base) W32(cpu.gs_base + 0x48, co->owner_tid);
    if (sigsetjmp(co->cancel_jb, 0) == 0) {
        rt_invoke_win64(&cpu, co->fn, co->param, 0, 0, 0, 0, 0);
    }
    g_win32_tid_override = 0;
    tls_cur_coro = NULL;
    rt_destroy_thread_cpu(&cpu);
    pthread_mutex_lock(&co->mu);
    co->done = 1;
    co->active = 0;
    co->running = 0;
    pthread_cond_signal(&co->cv);
    pthread_mutex_unlock(&co->mu);
    return NULL;
}

static void w_Coroutine_Create(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_coro_mu);
    int32_t slot = 0;
    for (int32_t i = 1; i < VSTD_MAX_COROS; i++) {
        if (!g_coros[i] || !g_coros[i]->in_use) { slot = i; break; }
    }
    if (!slot) { pthread_mutex_unlock(&g_coro_mu); c->rax = 0; return; }
    VstdCoro *co = g_coros[slot];
    if (!co) {
        co = (VstdCoro *)calloc(1, sizeof(VstdCoro));
        pthread_mutex_init(&co->mu, NULL);
        pthread_cond_init(&co->cv, NULL);
        g_coros[slot] = co;
    }
    co->id = slot;
    co->in_use = 1;
    co->fn = c->rcx;
    co->param = c->rdx;
    co->started = 0;
    co->running = 0;
    co->done = 0;
    co->cancel = 0;
    co->active = 1;
    pthread_mutex_unlock(&g_coro_mu);
    c->rax = (uint64_t)(uint32_t)slot;
}

static void w_Coroutine_Continue(CPU64 *c, void *ud) {
    (void)ud;
    int32_t id = (int32_t)c->rcx;
    VstdCoro *co = coro_lookup(id);
    if (!co) { c->rax = 0; return; }
    pthread_mutex_lock(&co->mu);
    if (!co->active || co->done) {
        pthread_mutex_unlock(&co->mu);
        c->rax = 0;
        return;
    }
    co->owner_tid = win32_current_tid();
    co->running = 1;
    if (!co->started) {
        co->started = 1;
        if (pthread_create(&co->th, NULL, coro_thread_main, co) != 0) {
            co->started = 0; co->running = 0; co->done = 1; co->active = 0;
            pthread_mutex_unlock(&co->mu);
            c->rax = 0;
            return;
        }
    } else {
        pthread_cond_signal(&co->cv);
    }
    while (co->running && !co->done) {
        pthread_cond_wait(&co->cv, &co->mu);
    }
    int still_active = (!co->done && co->active);
    int need_join = (co->done && co->started);
    if (need_join) co->started = 0;
    pthread_mutex_unlock(&co->mu);
    if (need_join) {
        pthread_join(co->th, NULL);
        pthread_mutex_lock(&g_coro_mu);
        co->in_use = 0;
        pthread_mutex_unlock(&g_coro_mu);
    }
    c->rax = (uint64_t)(still_active ? 1 : 0);
}

static void w_Coroutine_YieldToMain(CPU64 *c, void *ud) {
    (void)ud; (void)c;
    VstdCoro *co = tls_cur_coro;
    if (!co) return;
    pthread_mutex_lock(&co->mu);
    co->running = 0;
    pthread_cond_signal(&co->cv);
    while (!co->running && !co->cancel) {
        pthread_cond_wait(&co->cv, &co->mu);
    }
    int do_cancel = co->cancel;
    uint32_t otid = co->owner_tid;
    pthread_mutex_unlock(&co->mu);
    if (do_cancel) siglongjmp(co->cancel_jb, 1);
    g_win32_tid_override = otid;
    if (c && c->gs_base) W32(c->gs_base + 0x48, otid);
}

static void w_Coroutine_Cancel(CPU64 *c, void *ud) {
    (void)ud;
    int32_t id = (int32_t)c->rcx;
    VstdCoro *co = coro_lookup(id);
    if (!co) return;
    pthread_mutex_lock(&co->mu);
    co->cancel = 1;
    co->active = 0;
    int need_join = (co->started && co != tls_cur_coro);
    if (need_join) {
        co->started = 0;
        pthread_cond_signal(&co->cv);
    } else if (!co->started) {
        co->done = 1;
    }
    pthread_mutex_unlock(&co->mu);
    if (need_join) pthread_join(co->th, NULL);
    if (co != tls_cur_coro) {
        pthread_mutex_lock(&g_coro_mu);
        co->in_use = 0;
        pthread_mutex_unlock(&g_coro_mu);
    }
}

static void w_Coroutine_IsActive(CPU64 *c, void *ud) {
    (void)ud;
    VstdCoro *co = coro_lookup((int32_t)c->rcx);
    c->rax = (co && co->active && !co->done) ? 1 : 0;
}
static void w_Coroutine_GetCurrentlyActive(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = tls_cur_coro ? (uint64_t)(uint32_t)tls_cur_coro->id : 0;
}
static void w_Coroutine_GetStackDepth(CPU64 *c, void *ud) { (void)ud; c->rax = 1024; }

void rt_register_win32_extra(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    /* Time */
    REG("GetSystemTimeAsFileTime", w_GetSystemTimeAsFileTime);
    REG("GetSystemTime", w_GetSystemTime); REG("GetLocalTime", w_GetLocalTime);
    REG("FileTimeToSystemTime", w_FileTimeToSystemTime); REG("SystemTimeToFileTime", w_SystemTimeToFileTime);
    REG("SystemTimeToTzSpecificLocalTime", w_SystemTimeToTzSpecificLocalTime);
    REG("GetTimeZoneInformation", w_GetTimeZoneInformation);
    /* FLS / Sync / SList / InitOnce */
    REG("DisableThreadLibraryCalls", w_DisableThreadLibraryCalls);
    REG("FlsAlloc", w_FlsAlloc); REG("FlsGetValue", w_FlsGetValue);
    REG("FlsSetValue", w_FlsSetValue); REG("FlsFree", w_FlsFree);
    REG("InitializeCriticalSectionEx", w_ret_1);
    REG("InitializeSRWLock", w_InitializeSRWLock);
    REG("AcquireSRWLockExclusive", w_AcquireSRWLockExclusive);
    REG("TryAcquireSRWLockExclusive", w_TryAcquireSRWLockExclusive);
    REG("ReleaseSRWLockExclusive", w_ReleaseSRWLockExclusive);
    REG("AcquireSRWLockShared", w_AcquireSRWLockShared);
    REG("TryAcquireSRWLockShared", w_TryAcquireSRWLockShared);
    REG("ReleaseSRWLockShared", w_ReleaseSRWLockShared);
    REG("InitializeConditionVariable", w_InitializeConditionVariable);
    REG("WakeConditionVariable", w_WakeConditionVariable);
    REG("WakeAllConditionVariable", w_WakeAllConditionVariable);
    REG("SleepConditionVariableSRW", w_SleepConditionVariableSRW);
    REG("SleepConditionVariableCS", w_SleepConditionVariableCS);
    REG("InitializeSListHead", w_InitializeSListHead);
    REG("InitOnceBeginInitialize", w_InitOnceBeginInitialize);
    REG("InitOnceComplete", w_InitOnceComplete);
    REG("InitOnceExecuteOnce", w_InitOnceExecuteOnce);
    REG("CreateMutexA", w_CreateMutexA); REG("ReleaseMutex", w_ret_1);
    REG("OpenEventA", w_ret_0);
    /* Process / Env / CRT */
    REG("GetCommandLineA", w_GetCommandLineA); REG("GetCommandLineW", w_GetCommandLineW);
    REG("GetEnvironmentStringsW", w_GetEnvironmentStringsW); REG("FreeEnvironmentStringsW", w_FreeEnvironmentStringsW);
    REG("GetEnvironmentVariableA", w_GetEnvironmentVariableA);
    REG("SetEnvironmentVariableA", w_SetEnvironmentVariableA); REG("SetEnvironmentVariableW", w_SetEnvironmentVariableW);
    REG("GetStartupInfoW", w_GetStartupInfoW);
    REG("GetCurrentProcess", w_GetCurrentProcess); REG("GetCurrentThread", w_GetCurrentThread);
    REG("GetCurrentProcessorNumber", w_GetCurrentProcessorNumber);
    REG("EncodePointer", w_EncodePointer); REG("DecodePointer", w_DecodePointer);
    REG("IsDebuggerPresent", w_IsDebuggerPresent); REG("IsProcessorFeaturePresent", w_IsProcessorFeaturePresent);
    REG("GetACP", w_GetACP); REG("GetOEMCP", w_GetOEMCP);
    REG("IsValidCodePage", w_IsValidCodePage); REG("IsValidLocale", w_ret_1); REG("GetCPInfo", w_GetCPInfo);
    REG("GetFileType", w_GetFileType); REG("GetModuleHandleExW", w_GetModuleHandleExW);
    REG("HeapSize", w_HeapSize); REG("_msize", w_msize); REG("LocalFree", w_LocalFree);
    REG("GetLargePageMinimum", w_GetLargePageMinimum);
    REG("GetVersion", w_GetVersion); REG("GetVersionExA", w_GetVersionExA);
    REG("GlobalMemoryStatusEx", w_GlobalMemoryStatusEx);
    REG("GetProcessAffinityMask", w_GetProcessAffinityMask);
    REG("SetProcessAffinityMask", w_ret_1); REG("SetThreadAffinityMask", w_ret_1);
    REG("SetThreadPriority", w_ret_1); REG("GetThreadPriority", w_ret_0);
    REG("SetThreadIdealProcessor", w_ret_0); REG("SetPriorityClass", w_ret_1);
    REG("GetNumaHighestNodeNumber", w_GetNumaHighestNodeNumber);
    REG("GetNumaProcessorNode", w_GetNumaProcessorNode);
    REG("GetNumaNodeProcessorMask", w_GetNumaNodeProcessorMask);
    REG("SwitchToThread", w_SwitchToThread); REG("SleepEx", w_SleepEx);
    REG("SetErrorMode", w_ret_0); REG("SetConsoleCtrlHandler", w_ret_1);
    REG("TerminateProcess", w_TerminateProcess); REG("ExitThread", w_ExitThread);
    REG("FreeLibraryAndExitThread", w_ExitThread);
    /* Filesystem / Console */
    REG("GetCurrentDirectoryA", w_GetCurrentDirectoryA); REG("GetCurrentDirectoryW", w_GetCurrentDirectoryW);
    REG("SetCurrentDirectoryW", w_SetCurrentDirectoryW); REG("GetFullPathNameW", w_GetFullPathNameW);
    REG("GetFileAttributesA", w_GetFileAttributesA); REG("GetFileAttributesW", w_GetFileAttributesW);
    REG("PathFileExistsW", w_PathFileExistsW);
    REG("GetFileAttributesExA", w_GetFileAttributesExA); REG("GetFileAttributesExW", w_GetFileAttributesExW);
    REG("CreateDirectoryA", w_CreateDirectoryA); REG("CreateDirectoryW", w_CreateDirectoryW);
    REG("GetTempPathA", w_GetTempPathA); REG("GetTempPathW", w_GetTempPathW);
    REG("CreateFileA", w_CreateFileA); REG("CreateFileW", w_CreateFileW);
    REG("ReadFile", w_ReadFile); REG("GetFileSizeEx", w_GetFileSizeEx);
    REG("SetFilePointerEx", w_SetFilePointerEx); REG("FlushFileBuffers", w_FlushFileBuffers);
    REG("WriteConsoleW", w_WriteConsoleW); REG("OutputDebugStringW", w_OutputDebugStringW);
    REG("GetConsoleMode", w_GetConsoleMode); REG("SetConsoleMode", w_ret_1);
    REG("GetConsoleScreenBufferInfo", w_GetConsoleScreenBufferInfo);
    REG("SetConsoleTextAttribute", w_ret_1); REG("SetConsoleTitleA", w_ret_1);
    REG("GetConsoleTitleA", w_ret_0); REG("SetConsoleScreenBufferSize", w_ret_1);
    REG("SetConsoleWindowInfo", w_ret_1); REG("GetLargestConsoleWindowSize", w_ret_0);
    REG("GetNumberOfConsoleInputEvents", w_ret_0); REG("ReadConsoleInputA", w_ret_0);
    REG("ReadConsoleOutputCharacterA", w_ret_0); REG("WriteConsoleOutputA", w_ret_1);
    REG("WriteConsoleInputA", w_ret_0); REG("ReadConsoleW", w_ret_0); REG("SetStdHandle", w_ret_1);
    REG("GetConsoleOutputCP", w_GetACP); REG("AttachConsole", w_ret_0); REG("AllocConsole", w_ret_0);
    REG("FreeConsole", w_ret_1);
    REG("FindFirstFileA", w_FindFirstFileA); REG("FindFirstFileExA", w_FindFirstFileExA);
    REG("FindFirstFileW", w_FindFirstFileW); REG("FindFirstFileExW", w_FindFirstFileExW);
    REG("FindNextFileA", w_FindNextFileA); REG("FindNextFileW", w_FindNextFileW);
    REG("FindClose", w_FindClose);
    REG("GetFileSize", w_GetFileSize); REG("SetFilePointer", w_SetFilePointer);
    REG("SetEndOfFile", w_SetEndOfFile); REG("GetFileInformationByHandle", w_GetFileInformationByHandle);
    REG("GetFileInformationByHandleEx", w_GetFileInformationByHandleEx);
    REG("DeleteFileA", w_DeleteFileA); REG("DeleteFileW", w_DeleteFileW);
    REG("MoveFileExW", w_MoveFileExW); REG("SetFileAttributesW", w_ret_1);
    REG("AreFileApisANSI", w_ret_1); REG("GetDriveTypeW", w_ret_1);
    REG("GetDiskFreeSpaceA", w_ret_0); REG("GetLocaleInfoEx", w_ret_0);
    REG("FormatMessageA", w_ret_0); REG("FormatMessageW", w_ret_0);
    REG("CreateFileMappingA", w_CreateFileMappingCommon); REG("CreateFileMappingW", w_CreateFileMappingCommon);
    REG("MapViewOfFile", w_MapViewOfFile); REG("MapViewOfFileEx", w_MapViewOfFile);
    REG("UnmapViewOfFile", w_UnmapViewOfFile);
    REG("ConnectNamedPipe", w_ret_0); REG("CreateNamedPipeA", w_ret_inv);
    REG("DeviceIoControl", w_ret_0); REG("GetOverlappedResult", w_GetOverlappedResult);
    REG("PeekNamedPipe", w_ret_0);
    REG("CryptAcquireContextA", w_CryptAcquireContextA); REG("CryptAcquireContextW", w_CryptAcquireContextA);
    REG("CryptGenRandom", w_CryptGenRandom); REG("CryptReleaseContext", w_CryptReleaseContext);
    REG("SHGetFileInfoW", w_ret_0);
    REG("GetStringTypeW", w_GetStringTypeW); REG("LCMapStringEx", w_LCMapStringEx);
    REG("LCMapStringW", w_LCMapStringW); REG("CompareStringW", w_CompareStringW);
    REG("GetLocaleInfoW", w_ret_0); REG("GetUserDefaultLCID", w_ret_0);
    /* User32 / Advapi32 / BCrypt / Ole32 / WinMM / DbgHelp / SteamAPI */
    REG("wsprintfA", w_wsprintfA); REG("wsprintfW", w_wsprintfW);
    REG("GetSystemMetrics", w_GetSystemMetrics); REG("FindWindowA", w_ret_0);
    REG("GetDesktopWindow", w_ret_0); REG("GetShellWindow", w_ret_0);
    REG("EventRegister", w_ret_0); REG("EventUnregister", w_ret_0); REG("EventWriteTransfer", w_ret_0);
    REG("SystemFunction036", w_SystemFunction036); REG("BCryptGenRandom", w_BCryptGenRandom);
    REG("CoInitialize", w_ret_0); REG("CoUninitialize", w_ret_0);
    REG("timeBeginPeriod", w_ret_0);
    REG("SetCurrentProcessExplicitAppUserModelID", w_ret_0);
    REG("SHGetFolderPathW", w_SHGetFolderPathW); REG("ShellExecuteA", w_ret_0);
    REG("GetFileVersionInfoSizeW", w_ret_0); REG("GetFileVersionInfoW", w_ret_0); REG("VerQueryValueW", w_ret_0);
    REG("SymInitialize", w_ret_0); REG("SymSetOptions", w_ret_0); REG("SymGetOptions", w_ret_0);
    /* Engine Kernel32 / FS / Memory / Process */
    REG("GetLongPathNameA", w_GetLongShortPathA); REG("GetShortPathNameA", w_GetLongShortPathA);
    REG("GetShortPathNameW", w_GetShortPathW); REG("GetDiskFreeSpaceExA", w_GetDiskFreeSpaceExA);
    REG("GetFileTime", w_GetFileTime); REG("GetProcessTimes", w_GetProcessTimes);
    REG("K32GetProcessMemoryInfo", w_K32GetProcessMemoryInfo);
    REG("VirtualQuery", w_VirtualQuery); REG("VirtualUnlock", w_ret_1);
    REG("RemoveDirectoryW", w_RemoveDirectoryW); REG("MoveFileW", w_MoveFileW);
    REG("CopyFileW", w_CopyFileW); REG("CopyFileExW", w_CopyFileW); REG("CreatePipe", w_CreatePipe);
    REG("GetTempFileNameW", w_GetTempFileNameW); REG("ReplaceFileW", w_ret_0);
    REG("CreateNamedPipeW", w_ret_inv); REG("DisconnectNamedPipe", w_ret_1);
    REG("SetNamedPipeHandleState", w_ret_0); REG("TransactNamedPipe", w_ret_0); REG("WaitNamedPipeW", w_ret_0);
    REG("LockFileEx", w_ret_1); REG("UnlockFileEx", w_ret_1);
    REG("OpenMutexA", w_ret_0); REG("SetThreadPriorityBoost", w_ret_1);
    REG("EnumSystemLocalesW", w_ret_1); REG("GetDateFormatW", w_ret_0); REG("GetTimeFormatW", w_ret_0);
    REG("GetBinaryTypeW", w_ret_0); REG("CreateProcessA", w_ret_0); REG("CreateProcessW", w_ret_0);
    REG("GetExitCodeProcess", w_ret_0); REG("OpenProcess", w_ret_0);
    REG("TerminateThread", w_ret_0); REG("SetThreadContext", w_ret_0);
    REG("CreateToolhelp32Snapshot", w_ret_inv); REG("Module32FirstW", w_ret_0); REG("Module32NextW", w_ret_0);
    /* RPCRT4 */
    REG("UuidCreate", w_UuidCreate); REG("UuidToStringA", w_UuidToStringA);
    REG("UuidFromStringA", w_UuidFromStringA); REG("UuidEqual", w_UuidEqual);
    REG("RpcStringFreeA", w_RpcStringFreeA);
    /* User32 / GDI32 / Imm32 */
    REG("GetWindowLongA", w_GetWindowLongPtr); REG("GetWindowLongPtrW", w_GetWindowLongPtr);
    REG("SetWindowLongA", w_SetWindowLongPtr); REG("SetWindowLongPtrW", w_SetWindowLongPtr);
    REG("GetWindowRect", w_GetWindowRect); REG("EnumDisplaySettingsA", w_EnumDisplaySettingsA);
    REG("GetDeviceCaps", w_GetDeviceCaps); REG("GetWindowThreadProcessId", w_GetWindowThreadProcessId);
    REG("AdjustWindowRect", w_ret_1); REG("AdjustWindowRectEx", w_ret_1);
    REG("ChangeDisplaySettingsA", w_ret_0); REG("ChangeDisplaySettingsExA", w_ret_0);
    REG("ClientToScreen", w_ClientToScreen); REG("ScreenToClient", w_ScreenToClient);
    REG("BeginPaint", w_ret_1); REG("EndPaint", w_ret_1); REG("GetDC", w_GetDC); REG("ReleaseDC", w_ret_1);
    REG("InvalidateRect", w_ret_1); REG("IsIconic", w_ret_0); REG("IsWindowVisible", w_ret_1);
    REG("MoveWindow", w_MoveWindow); REG("SetWindowPos", w_SetWindowPos); REG("SetWindowTextA", w_SetWindowTextA);
    REG("SetForegroundWindow", w_ret_1); REG("ShowCursor", w_ShowCursor); REG("ReleaseCapture", w_ReleaseCapture);
    REG("LoadCursorA", w_ret_1); REG("LoadIconA", w_ret_1); REG("LoadImageA", w_ret_1);
    REG("UnregisterClassW", w_ret_1);
    REG("GetKeyState", w_GetKeyState);
    REG("EnumWindows", w_ret_1); REG("DialogBoxParamA", w_ret_0); REG("EndDialog", w_ret_1);
    REG("GetDlgItemInt", w_ret_0); REG("SetDlgItemInt", w_ret_1); REG("SetDlgItemTextA", w_ret_1);
    REG("ImmIsUIMessageA", w_ret_0);
    /* Winsock2 (ws2_32.dll ordinals + named) */
    /* Advapi32 / DbgHelp / WinHTTP / WinINet / IPHlpApi / Video64 / SteamAPI */
    REG("OpenProcessToken", w_ret_0); REG("LookupPrivilegeValueA", w_ret_0); REG("AdjustTokenPrivileges", w_ret_0);
    REG("BuildExplicitAccessWithNameW", w_ret_0); REG("BuildSecurityDescriptorW", w_ret_err2);
    REG("ConvertStringSecurityDescriptorToSecurityDescriptorW", w_ret_0);
    REG("MiniDumpWriteDump", w_ret_0); REG("StackWalk64", w_ret_0); REG("SymFromAddr", w_ret_0);
    REG("SymFunctionTableAccess64", w_ret_0); REG("SymGetModuleBase64", w_ret_0);
    REG("VideoPlaybackInitialize", w_ret_0); REG("VideoPlaybackShutdown", w_ret_0);
    /* Core engine 18-module shims: Kernel32 Global*, GDI32 DIB/Font, User32, IMM32, WinMM, OLE32, Shell32 */
    REG("GlobalAlloc", w_GlobalAlloc); REG("GlobalLock", w_GlobalLock);
    REG("GlobalUnlock", w_GlobalUnlock); REG("GlobalSize", w_GlobalSize);
    REG("GlobalFree", w_GlobalFree); REG("GetLogicalDriveStringsA", w_GetLogicalDriveStringsA);
    REG("SHDeleteKeyA", w_ret_err2);
    REG("GetWindowLongPtrA", w_GetWindowLongPtr); REG("SetWindowLongPtrA", w_SetWindowLongPtr);
    REG("GetKeyboardLayout", w_GetKeyboardLayout); REG("GetKeyboardLayoutList", w_GetKeyboardLayoutList);
    REG("ActivateKeyboardLayout", w_GetKeyboardLayout); REG("LoadKeyboardLayoutA", w_GetKeyboardLayout);
    REG("UnloadKeyboardLayout", w_ret_1); REG("MapVirtualKeyExA", w_MapVirtualKey);
    REG("MapVirtualKeyA", w_MapVirtualKey); REG("MapVirtualKeyExW", w_MapVirtualKey);
    REG("UnregisterClassA", w_ret_1);
    REG("RegisterWindowMessageA", w_RegisterWindowMessageA);
    REG("GetCursorPos", w_GetCursorPos); REG("SetCursorPos", w_SetCursorPos);
    REG("GetFocus", w_GetForegroundWindow); REG("SetFocus", w_GetForegroundWindow);
    REG("GetForegroundWindow", w_GetForegroundWindow); REG("SetActiveWindow", w_GetForegroundWindow);
    REG("GetParent", w_ret_0); REG("WindowFromPoint", w_GetForegroundWindow); REG("GetTopWindow", w_GetForegroundWindow);
    REG("IsWindowEnabled", w_ret_1); REG("ValidateRect", w_ret_1); REG("FlashWindow", w_ret_1);
    REG("SetWindowTextW", w_SetWindowTextW); REG("SetCapture", w_SetCapture); REG("SetCursor", w_SetCursor);
    REG("GetMessageA", w_ret_0); REG("GetGUIThreadInfo", w_ret_0);
    REG("SystemParametersInfoA", w_ret_0); REG("RegisterRawInputDevices", w_RegisterRawInputDevices); REG("GetRawInputData", w_GetRawInputData);
    REG("CopyIcon", w_ret_1); REG("CreateIconIndirect", w_ret_1); REG("DestroyCursor", w_ret_1);
    REG("DestroyIcon", w_ret_1); REG("DrawIconEx", w_ret_1); REG("GetIconInfo", w_ret_0);
    REG("LoadCursorFromFileA", w_ret_1);
    REG("ImmGetContext", w_ret_0); REG("ImmReleaseContext", w_ret_1);
    REG("ImmGetCandidateListCountW", w_ret_0); REG("ImmGetCandidateListW", w_ret_0);
    REG("ImmGetCompositionStringW", w_ret_0); REG("ImmGetConversionStatus", w_ret_0);
    REG("ImmSetConversionStatus", w_ret_1); REG("ImmGetProperty", w_ret_0);
    REG("ImmNotifyIME", w_ret_1); REG("ImmSetCandidateWindow", w_ret_1);
    REG("CoInitializeEx", w_ret_0); REG("OleInitialize", w_ret_0);
    REG("CoTaskMemAlloc", w_CoTaskMemAlloc); REG("CoTaskMemRealloc", w_CoTaskMemRealloc);
    REG("CoTaskMemFree", w_CoTaskMemFree);
    REG("VariantInit", w_VariantInit); REG("VariantClear", w_VariantClear); REG("VariantCopy", w_VariantCopy);
    REG("SysAllocString", w_SysAllocString); REG("SysAllocStringByteLen", w_SysAllocStringByteLen);
    REG("SysAllocStringLen", w_SysAllocStringLen); REG("SysFreeString", w_SysFreeString);
    REG("SysReAllocString", w_SysReAllocString); REG("SysReAllocStringLen", w_SysReAllocStringLen);
    REG("SysStringByteLen", w_SysStringByteLen); REG("SysStringLen", w_SysStringLen);
    REG("RegisterDragDrop", w_ret_0);
    REG("RevokeDragDrop", w_ret_0); REG("ReleaseStgMedium", w_ret_0);
    REG("oleaut32.dll!#2", w_SysAllocString);
    REG("oleaut32.dll!#4", w_SysAllocStringLen);
    REG("oleaut32.dll!#6", w_SysFreeString);
    REG("oleaut32.dll!#7", w_SysStringLen);
    REG("oleaut32.dll!#8", w_VariantInit);
    REG("oleaut32.dll!#9", w_VariantClear);
    REG("oleaut32.dll!#10", w_VariantCopy);
    REG("oleaut32.dll!#16", w_ret_0); REG("oleaut32.dll!#17", w_ret_0);
    REG("oleaut32.dll!#19", w_ret_efail); REG("oleaut32.dll!#20", w_ret_efail);
    REG("oleaut32.dll!#23", w_ret_efail); REG("oleaut32.dll!#24", w_ret_0);
    REG("oleaut32.dll!#26", w_ret_efail); REG("oleaut32.dll!#77", w_ret_efail);
    REG("oleaut32.dll!#161", w_ret_efail); REG("oleaut32.dll!#162", w_ret_efail);
    REG("oleaut32.dll!#277", w_ret_efail); REG("oleaut32.dll!#314", w_ret_efail);
    REG("oleaut32.dll!#411", w_ret_0);
    REG("DragQueryFileA", w_ret_0); REG("SHGetFileInfoA", w_ret_0);
    REG("SHGetSpecialFolderPathA", w_SHGetSpecialFolderPathA); REG("Shell_NotifyIconA", w_ret_1);
    /* Remaining 24-module game shims: wsock32 ordinals, IMM32, User32, Advapi32 W, Video64, SteamPipe, CompareStringEx */
    REG("CompareStringEx", w_CompareStringEx);
    REG("GetAsyncKeyState", w_GetKeyState); REG("GetKeyboardState", w_GetKeyboardState);
    REG("GetWindowInfo", w_GetWindowInfo); REG("MapVirtualKeyW", w_MapVirtualKey);
    REG("SendInput", w_ret_0); REG("ToUnicodeEx", w_ret_0);
    REG("ImmAssociateContextEx", w_ret_1); REG("ImmGetIMEFileNameA", w_ret_0);
    REG("ImmGetOpenStatus", w_ret_0); REG("ImmGetVirtualKey", w_ret_0);
    REG("ImmIsUIMessageW", w_ret_0); REG("ImmSetCompositionStringW", w_ret_0);
    REG("ImmSetCompositionWindow", w_ret_1); REG("ImmSetOpenStatus", w_ret_1);
    REG("CreateVideoPlayer", w_ret_0); REG("DeleteVideoPlayer", w_ret_0);
    /* engineaudio.dll: WinMM mixer, DirectSound, XAudio2, Steam Audio (phonon) */
    REG("DiscordCreate", w_ret_err2);
    /* Panorama Win32 / IOCP / Winsock2 / MSWSock / Shlwapi */
    REG("CreateIoCompletionPort", w_CreateIoCompletionPort);
    REG("GetQueuedCompletionStatus", w_GetQueuedCompletionStatus);
    REG("PostQueuedCompletionStatus", w_ret_1);
    REG("CancelIo", w_ret_1); REG("QueueUserAPC", w_ret_1);
    REG("ReadDirectoryChangesW", w_ret_0);
    REG("GetComputerNameExW", w_GetComputerNameExW);
    REG("VerSetConditionMask", w_ret_0); REG("VerifyVersionInfoA", w_ret_1);
    REG("timeEndPeriod", w_ret_0); REG("VideoPlaybackRunFrame", w_ret_0);
    REG("GetDlgItem", w_ret_0); REG("AssocQueryStringA", w_ret_err2);
    /* Team Fortress 2 / Source 1 x64: MSVCRT, SDL2, Kernel32, User32, Winsock1, Steam, HarfBuzz, FBX */
    REG("___lc_codepage_func", w_lc_codepage_func); REG("___mb_cur_max_func", w_mb_cur_max_func);
    REG("__iob_func", w_iob_func); REG("__setusermatherr", w_ret_0);
    REG("_aligned_malloc", w_aligned_malloc); REG("_aligned_free", w_aligned_free);
    REG("_amsg_exit", w_TerminateProcess); REG("_assert", w_ret_0);
    REG("_endthreadex", w_ExitThread); REG("_errno", w_errno_ptr);
    REG("_fdopen", w_fdopen); REG("_filelengthi64", w_filelengthi64);
    REG("_fstat64", w_fstat64);
    REG("_gmtime64", w_gmtime64); REG("_initterm", w_initterm);
    REG("_lock", w_ret_0); REG("_unlock", w_ret_0);
    REG("_lseeki64", w_lseeki64); REG("_read", w_crt_read); REG("_write", w_crt_write);
    REG("_setjmp", w_ret_0); REG("longjmp", w_longjmp);
    REG("_strdup", w_strdup); REG("_ultoa", w_ultoa);
    REG("_wcsicmp", w_wcsicmp); REG("_wfopen", w_wfopen);
    REG("fputc", w_fputc); REG("putc", w_fputc); REG("putwc", w_fputc);
    REG("getc", w_getc); REG("getwc", w_getc);
    REG("ungetwc", w_ungetc);
    REG("iswctype", w_iswctype); REG("towlower", w_towlower); REG("towupper", w_towupper);
    REG("localeconv", w_localeconv); REG("setlocale", w_setlocale);
    REG("setvbuf", w_setvbuf); REG("signal", w_ret_0);
    REG("strcoll", w_strcoll); REG("strerror", w_strerror);
    REG("strftime", w_strftime); REG("strxfrm", w_strxfrm);
    REG("vfprintf", w_vfprintf);
    REG("wcscmp", w_wcscmp); REG("wcscoll", w_wcscmp);
    REG("wcsftime", w_wcsftime); REG("wcslen", w_wcslen); REG("wcsxfrm", w_wcsxfrm);
    REG("abort", w_TerminateProcess);
    REG("fopen", w_fopen); REG("fclose", w_fclose); REG("fflush", w_fflush);
    REG("fread", w_fread); REG("fwrite", w_fwrite); REG("ftell", w_ftell);
    REG("fputs", w_fputs); REG("fprintf", w_fprintf);
    REG("getenv", w_getenv); REG("memchr", w_memchr);
    REG("strchr", w_strchr); REG("strrchr", w_strrchr); REG("strstr", w_strstr);
    REG("strcpy", w_lstrcpyA); REG("strcat", w_lstrcatA); REG("strncpy", w_strncpy);
    REG("SDL_GetError", w_SDL_GetError); REG("SDL_InitSubSystem", w_ret_0); REG("SDL_PollEvent", w_ret_0);
    /* Kernel32 TF2 (VEH / __C_specific_handler registered by win32_seh.c) */
    REG("CopyFileA", w_CopyFileA); REG("CopyFileExA", w_CopyFileA);
    REG("MoveFileA", w_MoveFileExA); REG("MoveFileExA", w_MoveFileExA); REG("ReplaceFileA", w_MoveFileExA);
    REG("SetCurrentDirectoryA", w_SetCurrentDirectoryA);
    REG("GetFullPathNameA", w_GetFullPathNameA); REG("GetWindowsDirectoryA", w_GetWindowsDirectoryA);
    REG("GetEnvironmentVariableW", w_GetEnvironmentVariableW);
    REG("GetModuleHandleExA", w_GetModuleHandleExA);
    REG("GetLogicalProcessorInformation", w_GetLogicalProcessorInformation);
    REG("GetLogicalProcessorInformationEx", w_GetLogicalProcessorInformationEx);
    REG("GlobalMemoryStatus", w_GlobalMemoryStatus);
    REG("GetTempFileNameA", w_GetTempFileNameA);
    REG("FileTimeToLocalFileTime", w_FileTimeToLocalFileTime);
    REG("FileTimeToDosDateTime", w_FileTimeToDosDateTime);
    REG("GetConsoleCP", w_GetACP);
    REG("GetDateFormatA", w_GetDateFormatA); REG("GetTimeFormatA", w_GetTimeFormatA);
    REG("GetHandleInformation", w_ret_1); REG("SetHandleInformation", w_ret_1);
    REG("HeapValidate", w_ret_1); REG("HeapWalk", w_ret_0);
    REG("IsDBCSLeadByteEx", w_ret_0); REG("OpenFileMappingW", w_ret_0);
    REG("Process32First", w_ret_0); REG("Process32Next", w_ret_0);
    REG("ReadConsoleInputW", w_ret_0); REG("WinExec", w_ret_0);
    REG("lstrcpyA", w_lstrcpyA); REG("lstrcatA", w_lstrcatA);
    /* User32 / GDI32 / Advapi32 / OLE TF2 */
    REG("ChangeDisplaySettingsExW", w_ret_0);
    REG("DisplayConfigGetDeviceInfo", w_DisplayConfigGetDeviceInfo);
    REG("GetDisplayConfigBufferSizes", w_GetDisplayConfigBufferSizes);
    REG("QueryDisplayConfig", w_QueryDisplayConfig);
    REG("EnumChildWindows", w_ret_1);
    REG("EnumDisplayDevicesA", w_EnumDisplayDevicesA);
    REG("EnumDisplayMonitors", w_EnumDisplayMonitors);
    REG("EnumDisplaySettingsW", w_EnumDisplaySettingsW);
    REG("GetMonitorInfoW", w_GetMonitorInfoW);
    REG("MonitorFromPoint", w_MonitorFromPoint);
    REG("FillRect", w_ret_1); REG("FlashWindowEx", w_ret_1); REG("UpdateWindow", w_ret_1);
    REG("GetActiveWindow", w_GetForegroundWindow);
    REG("GetDCEx", w_ret_1);
    REG("GetWindowLongW", w_GetWindowLongPtr); REG("SetWindowLongW", w_SetWindowLongPtr);
    REG("IsWindow", w_ret_1); REG("IsWindowUnicode", w_ret_0);
    REG("LoadStringA", w_ret_0); REG("MsgWaitForMultipleObjects", w_MsgWaitForMultipleObjects);
    REG("OffsetRect", w_OffsetRect); REG("SetRect", w_SetRect);
    REG("PostMessageA", w_ret_1); REG("PostMessageW", w_ret_1);
    REG("SetProcessDPIAware", w_ret_1);
    REG("AllocateLocallyUniqueId", w_AllocateLocallyUniqueId);
    REG("RegNotifyChangeKeyValue", w_ret_err2);
    REG("CoSetProxyBlanket", w_ret_0);
    /* Winsock1 (wsock32.dll) ordinals */
    REG("RtlDllShutdownInProgress", w_ret_0);
    /* SteamAPI TF2 */
    /* SDL2.dll TF2 */
    REG("SDL_AddEventWatch", w_ret_0); REG("SDL_DelEventWatch", w_ret_0);
    REG("SDL_GameControllerClose", w_ret_0); REG("SDL_GameControllerGetJoystick", w_ret_0);
    REG("SDL_GameControllerOpen", w_ret_0); REG("SDL_HapticClose", w_ret_0);
    REG("SDL_HapticOpenFromJoystick", w_ret_0); REG("SDL_HapticRumbleInit", w_ret_0);
    REG("SDL_HapticRumblePlay", w_ret_0); REG("SDL_HapticRumbleStop", w_ret_0);
    REG("SDL_IsGameController", w_ret_0); REG("SDL_JoystickClose", w_ret_0);
    REG("SDL_JoystickGetDeviceGUID", w_ret_0); REG("SDL_JoystickGetGUIDString", w_ret_0);
    REG("SDL_JoystickInstanceID", w_ret_0); REG("SDL_JoystickNameForIndex", w_ret_0);
    REG("SDL_JoystickOpen", w_ret_0); REG("SDL_NumJoysticks", w_ret_0);
    REG("SDL_PumpEvents", w_ret_0); REG("SDL_QuitSubSystem", w_ret_0);
    REG("SDL_SetHint", w_SDL_SetHint); REG("SDL_WasInit", w_SDL_WasInit);
    REG("SDL_setenv", w_SDL_setenv);
    /* HarfBuzz optional auto-hinter hooks in libfreetype-6.dll */
    REG("hb_blob_create", w_ret_0); REG("hb_blob_destroy", w_ret_0);
    REG("hb_buffer_add_utf8", w_ret_0); REG("hb_buffer_clear_contents", w_ret_0);
    REG("hb_buffer_create", w_ret_0); REG("hb_buffer_destroy", w_ret_0);
    REG("hb_buffer_get_glyph_infos", w_ret_0); REG("hb_buffer_get_glyph_positions", w_ret_0);
    REG("hb_buffer_get_length", w_ret_0); REG("hb_buffer_guess_segment_properties", w_ret_0);
    REG("hb_face_create", w_ret_0); REG("hb_face_create_for_tables", w_ret_0);
    REG("hb_face_destroy", w_ret_0); REG("hb_face_set_index", w_ret_0);
    REG("hb_face_set_upem", w_ret_0); REG("hb_font_create", w_ret_0);
    REG("hb_font_destroy", w_ret_0); REG("hb_font_get_face", w_ret_0);
    REG("hb_font_set_scale", w_ret_0); REG("hb_ot_layout_collect_lookups", w_ret_0);
    REG("hb_ot_layout_lookup_collect_glyphs", w_ret_0);
    REG("hb_ot_layout_lookup_would_substitute", w_ret_0);
    REG("hb_ot_tags_from_script_and_language", w_ret_0);
    REG("hb_set_create", w_ret_0); REG("hb_set_destroy", w_ret_0);
    REG("hb_set_is_empty", w_ret_1); REG("hb_set_next", w_ret_0);
    REG("hb_set_subtract", w_ret_0); REG("hb_shape", w_ret_0);
    /* Autodesk FBX SDK authoring tool stubs in client.dll */
    REG("??0FbxProperty@fbxsdk@@QEAA@AEBVFbxPropertyHandle@1@@Z", w_ret_0);
    REG("??0FbxStatus@fbxsdk@@QEAA@AEBV01@@Z", w_ret_0);
    REG("??0FbxString@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??0FbxVector2@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??0FbxVector4@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??1FbxCriteria@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??1FbxProperty@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??1FbxPropertyHandle@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??1FbxQuaternion@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??1FbxString@fbxsdk@@QEAA@XZ", w_ret_0);
    REG("??AFbxQuaternion@fbxsdk@@QEBAAEBNH@Z", w_ret_0);
    REG("??YFbxString@fbxsdk@@QEAAAEBV01@PEBD@Z", w_ret_0);
    REG("?Buffer@FbxString@fbxsdk@@QEAAPEADXZ", w_ret_0);
    REG("?ClassId@FbxAnimLayer@fbxsdk@@2VFbxClassId@2@A", w_ret_0);
    REG("?ClassId@FbxAnimStack@fbxsdk@@2VFbxClassId@2@A", w_ret_0);
    REG("?ClassId@FbxBlendShape@fbxsdk@@2VFbxClassId@2@A", w_ret_0);
    REG("?ClassId@FbxFileTexture@fbxsdk@@2VFbxClassId@2@A", w_ret_0);
    REG("?ClassId@FbxLayeredTexture@fbxsdk@@2VFbxClassId@2@A", w_ret_0);
    REG("?ClassId@FbxSkin@fbxsdk@@2VFbxClassId@2@A", w_ret_0);
    REG("?ClassId@FbxTexture@fbxsdk@@2VFbxClassId@2@A", w_ret_0);
    REG("?Create@FbxIOSettings@fbxsdk@@SAPEAV12@PEAVFbxManager@2@PEBD@Z", w_ret_0);
    REG("?Create@FbxImporter@fbxsdk@@SAPEAV12@PEAVFbxManager@2@PEBD@Z", w_ret_0);
    REG("?Create@FbxManager@fbxsdk@@SAPEAV12@XZ", w_ret_0);
    REG("?Create@FbxScene@fbxsdk@@SAPEAV12@PEAVFbxManager@2@PEBD@Z", w_ret_0);
    REG("?Destroy@FbxObject@fbxsdk@@QEAAX_N@Z", w_ret_0);
    REG("?EvaluateGlobalTransform@FbxNode@fbxsdk@@QEAAAEAVFbxAMatrix@2@VFbxTime@2@W4EPivotSet@12@_N2@Z", w_ret_0);
    REG("?FbxFree@fbxsdk@@YAXPEAX@Z", w_ret_0);
    REG("?FillAnimStackNameArray@FbxDocument@fbxsdk@@QEAAXAEAV?$FbxArray@PEAVFbxString@fbxsdk@@$0BA@@2@@Z", w_ret_0);
    REG("?Find@FbxPropertyHandle@fbxsdk@@QEBA?AV12@PEBD_N@Z", w_ret_0);
    REG("?GetActiveAnimStackName@FbxImporter@fbxsdk@@QEAA?AVFbxString@2@XZ", w_ret_0);
    REG("?GetAnimStackCount@FbxImporter@fbxsdk@@QEAAHXZ", w_ret_0);
    REG("?GetAt@FbxLayerElementArray@fbxsdk@@QEBA_NHPEAPEAXW4EFbxType@2@@Z", w_ret_0);
    REG("?GetBlendShapeChannel@FbxBlendShape@fbxsdk@@QEAAPEAVFbxBlendShapeChannel@2@H@Z", w_ret_0);
    REG("?GetBlendShapeChannelCount@FbxBlendShape@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetChild@FbxNode@fbxsdk@@QEAAPEAV12@H@Z", w_ret_0);
    REG("?GetChildCount@FbxNode@fbxsdk@@QEBAH_N@Z", w_ret_0);
    REG("?GetCluster@FbxSkin@fbxsdk@@QEAAPEAVFbxCluster@2@H@Z", w_ret_0);
    REG("?GetClusterCount@FbxSkin@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetControlPointIndices@FbxCluster@fbxsdk@@QEBAPEAHXZ", w_ret_0);
    REG("?GetControlPointIndices@FbxShape@fbxsdk@@QEBAPEAHXZ", w_ret_0);
    REG("?GetControlPointIndicesCount@FbxCluster@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetControlPointIndicesCount@FbxShape@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetControlPointWeights@FbxCluster@fbxsdk@@QEBAPEANXZ", w_ret_0);
    REG("?GetCount@FbxLayerElementArray@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetDeformer@FbxGeometry@fbxsdk@@QEBAPEAVFbxDeformer@2@HW4EDeformerType@32@PEAVFbxStatus@2@@Z", w_ret_0);
    REG("?GetDeformerCount@FbxGeometry@fbxsdk@@QEBAHW4EDeformerType@FbxDeformer@2@@Z", w_ret_0);
    REG("?GetDirectArray@?$FbxLayerElementTemplate@VFbxVector2@fbxsdk@@@fbxsdk@@QEBAAEAV?$FbxLayerElementArrayTemplate@VFbxVector2@fbxsdk@@@2@XZ", w_ret_0);
    REG("?GetDirectArray@?$FbxLayerElementTemplate@VFbxVector4@fbxsdk@@@fbxsdk@@QEBAAEAV?$FbxLayerElementArrayTemplate@VFbxVector4@fbxsdk@@@2@XZ", w_ret_0);
    REG("?GetDuration@FbxTimeSpan@fbxsdk@@QEBA?AVFbxTime@2@XZ", w_ret_0);
    REG("?GetElementMaterial@FbxGeometryBase@fbxsdk@@QEAAPEAVFbxLayerElementMaterial@2@H@Z", w_ret_0);
    REG("?GetElementMaterialCount@FbxGeometryBase@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetElementNormal@FbxGeometryBase@fbxsdk@@QEAAPEAVFbxLayerElementNormal@2@H@Z", w_ret_0);
    REG("?GetElementNormalCount@FbxGeometryBase@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetElementUV@FbxGeometryBase@fbxsdk@@QEAAPEAVFbxLayerElementUV@2@HW4EType@FbxLayerElement@2@@Z", w_ret_0);
    REG("?GetElementUVCount@FbxGeometryBase@fbxsdk@@QEBAHW4EType@FbxLayerElement@2@@Z", w_ret_0);
    REG("?GetErrorString@FbxStatus@fbxsdk@@QEBAPEBDXZ", w_ret_0);
    REG("?GetFileFormatVersion@FbxManager@fbxsdk@@SAXAEAH00@Z", w_ret_0);
    REG("?GetFileName@FbxFileTexture@fbxsdk@@QEBAPEBDXZ", w_ret_0);
    REG("?GetFileVersion@FbxImporter@fbxsdk@@QEAAXAEAH00@Z", w_ret_0);
    REG("?GetFrameCount@FbxTime@fbxsdk@@QEBA_JW4EMode@12@@Z", w_ret_0);
    REG("?GetFrameRate@FbxImporter@fbxsdk@@QEAA_NAEAW4EMode@FbxTime@2@@Z", w_ret_0);
    REG("?GetFrameRate@FbxTime@fbxsdk@@SANW4EMode@12@@Z", w_ret_0);
    REG("?GetLink@FbxCluster@fbxsdk@@QEAAPEAVFbxNode@2@XZ", w_ret_0);
    REG("?GetLinkMode@FbxCluster@fbxsdk@@QEBA?AW4ELinkMode@12@XZ", w_ret_0);
    REG("?GetMaterial@FbxNode@fbxsdk@@QEBAPEAVFbxSurfaceMaterial@2@H@Z", w_ret_0);
    REG("?GetMaterialCount@FbxNode@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetName@FbxObject@fbxsdk@@QEBAPEBDXZ", w_ret_0);
    REG("?GetNameOnly@FbxObject@fbxsdk@@QEBA?AVFbxString@2@XZ", w_ret_0);
    REG("?GetNode@FbxNodeAttribute@fbxsdk@@QEBAPEAVFbxNode@2@H@Z", w_ret_0);
    REG("?GetNodeAttribute@FbxNode@fbxsdk@@QEAAPEAVFbxNodeAttribute@2@XZ", w_ret_0);
    REG("?GetPolygonCount@FbxMesh@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetPolygonSize@FbxMesh@fbxsdk@@QEBAHH@Z", w_ret_0);
    REG("?GetPolygonVertex@FbxMesh@fbxsdk@@QEBAHHH@Z", w_ret_0);
    REG("?GetQ@FbxAMatrix@fbxsdk@@QEBA?AVFbxQuaternion@2@XZ", w_ret_0);
    REG("?GetRootNode@FbxScene@fbxsdk@@QEBAPEAVFbxNode@2@XZ", w_ret_0);
    REG("?GetSecondDouble@FbxTime@fbxsdk@@QEBANXZ", w_ret_0);
    REG("?GetSrcObject@FbxProperty@fbxsdk@@QEBAPEAVFbxObject@2@AEBVFbxCriteria@2@H@Z", w_ret_0);
    REG("?GetSrcObjectCount@FbxProperty@fbxsdk@@QEBAHAEBVFbxCriteria@2@@Z", w_ret_0);
    REG("?GetT@FbxAMatrix@fbxsdk@@QEBA?AVFbxVector4@2@XZ", w_ret_0);
    REG("?GetTakeInfo@FbxDocument@fbxsdk@@QEBAPEAVFbxTakeInfo@2@AEBVFbxString@2@@Z", w_ret_0);
    REG("?GetTakeInfo@FbxImporter@fbxsdk@@QEAAPEAVFbxTakeInfo@2@H@Z", w_ret_0);
    REG("?GetTargetShape@FbxBlendShapeChannel@fbxsdk@@QEAAPEAVFbxShape@2@H@Z", w_ret_0);
    REG("?GetTargetShapeCount@FbxBlendShapeChannel@fbxsdk@@QEBAHXZ", w_ret_0);
    REG("?GetTextureUVIndex@FbxMesh@fbxsdk@@QEAAHHHW4EType@FbxLayerElement@2@@Z", w_ret_0);
    REG("?GetVersion@FbxManager@fbxsdk@@SAPEBD_N@Z", w_ret_0);
    REG("?Import@FbxImporter@fbxsdk@@QEAA_NPEAVFbxDocument@2@_N@Z", w_ret_0);
    REG("?Is@FbxClassId@fbxsdk@@QEBA_NAEBV12@@Z", w_ret_0);
    REG("?IsFBX@FbxImporter@fbxsdk@@QEAA_NXZ", w_ret_0);
    REG("?ObjectType@FbxCriteria@fbxsdk@@SA?AV12@AEBVFbxClassId@2@@Z", w_ret_0);
    REG("?ParseForGlobalSettings@FbxImporter@fbxsdk@@QEAAX_N@Z", w_ret_0);
    REG("?SetBoolProp@FbxIOSettings@fbxsdk@@QEAAXPEBD_N@Z", w_ret_0);
    REG("?SetCurrentAnimationStack@FbxScene@fbxsdk@@QEAAXPEAVFbxAnimStack@2@@Z", w_ret_0);
    REG("?SetFrame@FbxTime@fbxsdk@@QEAAX_JW4EMode@12@@Z", w_ret_0);
    REG("?sDiffuse@FbxSurfaceMaterial@fbxsdk@@2PEBDEB", w_ret_0);
    /* Source Engine vstdlib.dll Coroutine_* overrides */
    REG("vstdlib.dll!Coroutine_Create", w_Coroutine_Create);
    REG("vstdlib.dll!Coroutine_Continue", w_Coroutine_Continue);
    REG("vstdlib.dll!Coroutine_YieldToMain", w_Coroutine_YieldToMain);
    REG("vstdlib.dll!Coroutine_Cancel", w_Coroutine_Cancel);
    REG("vstdlib.dll!Coroutine_IsActive", w_Coroutine_IsActive);
    REG("vstdlib.dll!Coroutine_GetCurrentlyActive", w_Coroutine_GetCurrentlyActive);
    REG("vstdlib.dll!Coroutine_GetStackDepth", w_Coroutine_GetStackDepth);
    REG("vstdlib.dll!Coroutine_ReleaseThreadMemory", w_ret_0);
    REG("vstdlib.dll!Coroutine_ValidateGlobals", w_ret_0);
    REG("vstdlib.dll!Coroutine_DebugBreak", w_ret_0);
    REG("vstdlib.dll!Coroutine_DebugAssert", w_ret_0);
    #undef REG
    rt_register_win32_seh();
    rt_register_win32_native_mac64();
    rt_register_win32_steam();
    rt_register_win32_eos();
    rt_register_win32_net();
    rt_register_win32_curl();
    rt_register_win32_gdi();
    rt_register_win32_audio();
    rt_register_win32_godot();
    rt_register_win32_ucrt();
    rt_register_win32_compat();
    rt_register_hostfxr_dotnet();
    rt_register_opengl();
}
