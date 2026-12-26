#include <stdatomic.h>
#include "win32_common.h"
#include "win64_abi.h"

#include <SDL.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern uint64_t win32_steam_flat_proc(const char *sym);
static _Thread_local uint32_t g_last_error = 0;

uint32_t win32_get_last_error(void) { return g_last_error; }

/* ---- Win64 variadic printf engine (unified slot indexing) ---- */
static int win64_vsnprintf(char *out, size_t cap, const char *fmt, const CPU64 *c, int first_slot) {
    if (!fmt) {
        if (out && cap) out[0] = '\0';
        return 0;
    }
    int slot = first_slot;
    size_t pos = 0;
    const char *p = fmt;
    while (*p) {
        if (*p != '%') {
            if (pos + 1 < cap) out[pos] = *p;
            pos++; p++;
            continue;
        }
        p++;
        if (*p == '%') {
            if (pos + 1 < cap) out[pos] = '%';
            pos++; p++;
            continue;
        }
        char spec[64];
        size_t sl = 0;
        spec[sl++] = '%';
        while (*p && strchr("-+ #0", *p) && sl < 46) spec[sl++] = *p++;
        int has_w_star = 0, has_p_star = 0;
        int w_arg = 0, p_arg = 0;
        if (*p == '*') { has_w_star = 1; spec[sl++] = *p++; w_arg = (int)win64_arg_i(c, slot++); }
        else while (*p >= '0' && *p <= '9' && sl < 46) spec[sl++] = *p++;
        if (*p == '.') {
            spec[sl++] = *p++;
            if (*p == '*') { has_p_star = 1; spec[sl++] = *p++; p_arg = (int)win64_arg_i(c, slot++); }
            else while (*p >= '0' && *p <= '9' && sl < 46) spec[sl++] = *p++;
        }
        int is_64 = 0;
        if (*p == 'I' && p[1] == '6' && p[2] == '4') {
            is_64 = 1; spec[sl++] = 'l'; spec[sl++] = 'l'; p += 3;
        } else if (*p == 'I' && p[1] == '3' && p[2] == '2') {
            p += 3;
        } else if (*p == 'l') {
            spec[sl++] = *p++;
            if (*p == 'l') { is_64 = 1; spec[sl++] = *p++; }
        } else if (*p == 'z') {
            is_64 = 1; spec[sl++] = *p++;
        } else if (*p == 'h') {
            spec[sl++] = *p++; if (*p == 'h') spec[sl++] = *p++;
        }
        char conv = *p ? *p++ : '\0';
        if (!conv) break;
        spec[sl++] = conv;
        spec[sl] = '\0';

        char tmp[1024];
        int n = 0;
        #define W64_SN(arg) \
            (has_w_star && has_p_star ? snprintf(tmp, sizeof(tmp), spec, w_arg, p_arg, (arg)) : \
             has_w_star               ? snprintf(tmp, sizeof(tmp), spec, w_arg, (arg)) : \
             has_p_star               ? snprintf(tmp, sizeof(tmp), spec, p_arg, (arg)) : \
                                        snprintf(tmp, sizeof(tmp), spec, (arg)))
        if (conv == 'n') {
            uint64_t np = win64_arg_i(c, slot++);
            if (np) { if (is_64) W64(np, pos); else W32(np, (uint32_t)pos); }
            continue;
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            double d = win64_arg_d(c, slot++);
            n = W64_SN(d);
        } else if (conv == 's') {
            const char *s = (const char *)(uintptr_t)win64_arg_i(c, slot++);
            n = W64_SN(s ? s : "(null)");
        } else if (conv == 'p') {
            void *ptr = (void *)(uintptr_t)win64_arg_i(c, slot++);
            n = W64_SN(ptr);
        } else {
            uint64_t v = win64_arg_i(c, slot++);
            if (is_64) n = W64_SN((long long)v);
            else       n = W64_SN((int)v);
        }
        #undef W64_SN
        if (n > 0) {
            int avail = n < (int)sizeof(tmp) ? n : (int)sizeof(tmp) - 1;
            for (int i = 0; i < avail; i++) {
                if (pos + 1 < cap) out[pos] = tmp[i];
                pos++;
            }
            if (n > avail) pos += (size_t)(n - avail);
        }
    }
    if (cap > 0) out[(pos < cap) ? pos : (cap - 1)] = '\0';
    return (int)pos;
}

/* ---- Win32 Handle table (threads, events, files, windows) ---- */
typedef enum {
    WH_NONE = 0,
    WH_THREAD = 1,
    WH_EVENT = 2,
    WH_FILE = 3,
    WH_SEMAPHORE = 4,
    WH_TIMER = 5,
} WinHandleKind;

typedef struct WinHandleObj {
    WinHandleKind  kind;
    struct WinHandleObj *next_thread; /* g_threads list, for OpenThread */
    uint32_t       ostid;
    pthread_t      tid;
    pthread_cond_t ev_cv;
    int            joined;
    int            finished;
    int            detached;
    int            suspended;
    int            mach_suspended;
    CPU64         *cpu;
    int            waiters;
    int            closed;     /* every handle to the object was closed */
    int            handles;    /* open handles (DuplicateHandle adds one) */
    int            ev_signaled;
    int            ev_manual;
    int            fd;
    int32_t        sem_count;
    int32_t        sem_max;
    int            timer_armed;
    struct timespec timer_due;
    int64_t        timer_period_ns;
} WinHandleObj;

static pthread_mutex_t g_wh_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_wh_cv = PTHREAD_COND_INITIALIZER;
static int             g_wh_multi_waiters = 0;
static WinHandleObj   *g_wh_slots[8192];
static uint32_t        g_wh_next = 0;
static WinHandleObj   *g_threads;      /* every live thread object, its handles closed or not */

static void thread_unlist_locked(const WinHandleObj *ho) {
    for (WinHandleObj **pp = &g_threads; *pp; pp = &(*pp)->next_thread)
        if (*pp == ho) { *pp = ho->next_thread; return; }
}

static void wh_free_locked(WinHandleObj *ho) {
    if (!ho || !ho->closed || ho->waiters > 0) return;
    if (ho->kind == WH_THREAD && !ho->finished) return;
    if (ho->kind == WH_THREAD) thread_unlist_locked(ho);
    pthread_cond_destroy(&ho->ev_cv);
    free(ho);
}

/* 4-byte aligned handles so OVERLAPPED.hEvent & ~1ULL always recovers the original handle. */
static int wh_handle_to_idx(uint64_t h) {
    if (h < WIN32_HANDLE_SYNC_BASE || h >= WIN32_HANDLE_SYNC_BASE + 8192ULL * 4ULL || (h & 3ULL) != 0) return -1;
    return (int)((h - WIN32_HANDLE_SYNC_BASE) >> 2);
}
static uint64_t wh_add_handle_locked(WinHandleObj *obj) {
    for (uint32_t i = 0; i < 8192; i++) {
        uint32_t idx = (g_wh_next + i) & 8191;
        if (!g_wh_slots[idx]) {
            g_wh_slots[idx] = obj;
            g_wh_next = idx + 1;
            obj->handles++;
            return WIN32_HANDLE_SYNC_BASE + (uint64_t)idx * 4ULL;
        }
    }
    return 0;
}
static uint64_t wh_alloc(WinHandleObj *obj) {
    pthread_cond_init(&obj->ev_cv, NULL);
    pthread_mutex_lock(&g_wh_mu);
    uint64_t h = wh_add_handle_locked(obj);
    pthread_mutex_unlock(&g_wh_mu);
    if (!h) pthread_cond_destroy(&obj->ev_cv);
    return h;
}
static WinHandleObj *wh_get(uint64_t h) {
    int idx = wh_handle_to_idx(h);
    return (idx >= 0) ? g_wh_slots[idx] : NULL;
}

/* ---- CRITICAL_SECTION lock-free open-addressing table (Windows 40B vs macOS 64B mutex) ---- */
#define CS_HASH_SIZE 65536U
#define CS_HASH_MASK (CS_HASH_SIZE - 1U)
typedef struct {
    uint64_t         guest_addr;
    pthread_mutex_t *mu;
} CsEntry;

static pthread_mutex_t g_cs_map_mu = PTHREAD_MUTEX_INITIALIZER;
static CsEntry         g_cs_ht[CS_HASH_SIZE];
static CsEntry        *g_cs_overflow = NULL;
static size_t          g_cs_ov_n = 0, g_cs_ov_cap = 0;

static inline uint32_t cs_hash(uint64_t a) {
    a ^= a >> 33; a *= 0xff51afd7ed558ccdULL; a ^= a >> 33;
    return (uint32_t)a & CS_HASH_MASK;
}

pthread_mutex_t *win32_lookup_cs(uint64_t addr) {
    uint64_t key = addr ? addr : 1ULL;
    uint32_t idx = cs_hash(key);
    /* Lock-free fast path (release/acquire on mu pointer). */
    for (uint32_t probe = 0; probe < 32; probe++) {
        CsEntry *e = &g_cs_ht[(idx + probe) & CS_HASH_MASK];
        pthread_mutex_t *m = __atomic_load_n(&e->mu, __ATOMIC_ACQUIRE);
        if (!m) break;
        if (e->guest_addr == key) return m;
    }
    pthread_mutex_lock(&g_cs_map_mu);
    for (uint32_t probe = 0; probe < 32; probe++) {
        CsEntry *e = &g_cs_ht[(idx + probe) & CS_HASH_MASK];
        if (!e->mu) {
            pthread_mutex_t *m = (pthread_mutex_t *)calloc(1, sizeof(pthread_mutex_t));
            pthread_mutexattr_t attr;
            pthread_mutexattr_init(&attr);
            pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
            pthread_mutex_init(m, &attr);
            pthread_mutexattr_destroy(&attr);
            e->guest_addr = key;
            __atomic_store_n(&e->mu, m, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_cs_map_mu);
            return m;
        }
        if (e->guest_addr == key) {
            pthread_mutex_t *m = e->mu;
            pthread_mutex_unlock(&g_cs_map_mu);
            return m;
        }
    }
    for (size_t i = 0; i < g_cs_ov_n; i++) {
        if (g_cs_overflow[i].guest_addr == key) {
            pthread_mutex_t *m = g_cs_overflow[i].mu;
            pthread_mutex_unlock(&g_cs_map_mu);
            return m;
        }
    }
    if (g_cs_ov_n == g_cs_ov_cap) {
        g_cs_ov_cap = g_cs_ov_cap ? g_cs_ov_cap * 2 : 64;
        g_cs_overflow = (CsEntry *)realloc(g_cs_overflow, g_cs_ov_cap * sizeof(CsEntry));
    }
    pthread_mutex_t *m = (pthread_mutex_t *)calloc(1, sizeof(pthread_mutex_t));
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(m, &attr);
    pthread_mutexattr_destroy(&attr);
    g_cs_overflow[g_cs_ov_n].guest_addr = key;
    g_cs_overflow[g_cs_ov_n].mu = m;
    g_cs_ov_n++;
    pthread_mutex_unlock(&g_cs_map_mu);
    return m;
}

/* ---- TLS slots (TlsAlloc / TlsGetValue / TlsSetValue) ---- */
#define MAX_WIN_TLS 1088
static pthread_key_t g_win_tls_keys[MAX_WIN_TLS];
static int           g_win_tls_used[MAX_WIN_TLS];
static pthread_mutex_t g_win_tls_mu = PTHREAD_MUTEX_INITIALIZER;

/* ---- Kernel32 shims ---- */
static void w_GetProcessHeap(CPU64 *c, void *ud) { (void)ud; c->rax = WIN32_HANDLE_HEAP_DEFAULT; }
static void w_HeapAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = (uint32_t)c->rdx;
    size_t sz = (size_t)c->r8;
    void *p = (flags & 0x08) ? calloc(1, sz ? sz : 1) : malloc(sz ? sz : 1);
    c->rax = (uint64_t)(uintptr_t)p;
}
static void w_HeapReAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = (uint32_t)c->rdx;
    size_t sz = (size_t)c->r9;
    void *p = realloc((void *)(uintptr_t)c->r8, sz ? sz : 1);
    if (p && (flags & 0x08) && !c->r8) memset(p, 0, sz ? sz : 1);
    c->rax = (uint64_t)(uintptr_t)p;
}
static void w_HeapFree(CPU64 *c, void *ud) {
    (void)ud;
    free((void *)(uintptr_t)c->r8);
    c->rax = 1;
}
typedef struct { uint64_t base; size_t size; } VmRegion;
static pthread_mutex_t g_vm_mu = PTHREAD_MUTEX_INITIALIZER;
static VmRegion *g_vm_regs = NULL;
static size_t    g_vm_n = 0, g_vm_cap = 0;

static void vm_track_add(uint64_t base, size_t size) {
    pthread_mutex_lock(&g_vm_mu);
    if (g_vm_n == g_vm_cap) {
        g_vm_cap = g_vm_cap ? g_vm_cap * 2 : 64;
        g_vm_regs = (VmRegion *)realloc(g_vm_regs, g_vm_cap * sizeof(VmRegion));
    }
    g_vm_regs[g_vm_n].base = base;
    g_vm_regs[g_vm_n].size = size;
    g_vm_n++;
    pthread_mutex_unlock(&g_vm_mu);
}

int win32_vm_region(uint64_t addr, uint64_t *base, uint64_t *size) {
    int hit = 0;
    pthread_mutex_lock(&g_vm_mu);
    for (size_t i = 0; i < g_vm_n && !hit; i++) {
        if (addr >= g_vm_regs[i].base && addr - g_vm_regs[i].base < g_vm_regs[i].size) {
            *base = g_vm_regs[i].base;
            *size = g_vm_regs[i].size;
            hit = 1;
        }
    }
    pthread_mutex_unlock(&g_vm_mu);
    return hit;
}

/* Decommitted pages read back as zero once committed again; garbage collectors rely on it. */
static void vm_decommit(uint64_t addr, uint64_t size) {
    uint64_t base = 0, len = 0;
    if (!win32_vm_region(addr, &base, &len)) return;
    uint64_t lo = addr & ~0xFFFULL;
    uint64_t hi = size ? (addr + size + 0xFFFULL) & ~0xFFFULL : base + len;
    if (hi > base + len) hi = base + len;
    uint64_t plo = (lo + 0x3FFFULL) & ~0x3FFFULL, phi = hi & ~0x3FFFULL; /* whole 16 KiB host pages */
    if (plo >= phi || mmap((void *)(uintptr_t)plo, (size_t)(phi - plo), PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) == MAP_FAILED) {
        memset((void *)(uintptr_t)lo, 0, (size_t)(hi - lo));
        return;
    }
    memset((void *)(uintptr_t)lo, 0, (size_t)(plo - lo));
    memset((void *)(uintptr_t)phi, 0, (size_t)(hi - phi));
}

static int vm_contains(uint64_t addr) {
    pthread_mutex_lock(&g_vm_mu);
    for (size_t i = 0; i < g_vm_n; i++) {
        if (addr >= g_vm_regs[i].base && addr < g_vm_regs[i].base + g_vm_regs[i].size) {
            pthread_mutex_unlock(&g_vm_mu);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_vm_mu);
    return 0;
}

static size_t vm_track_remove(uint64_t base) {
    pthread_mutex_lock(&g_vm_mu);
    for (size_t i = 0; i < g_vm_n; i++) {
        if (g_vm_regs[i].base == base) {
            size_t sz = g_vm_regs[i].size;
            g_vm_regs[i] = g_vm_regs[--g_vm_n];
            pthread_mutex_unlock(&g_vm_mu);
            return sz;
        }
    }
    pthread_mutex_unlock(&g_vm_mu);
    return 0;
}

static int win_prot_to_posix(uint32_t np) {
    int prot = PROT_READ | PROT_WRITE;
    uint32_t base_p = np & 0xFFU;
    if (base_p == 0x02 /* R */ || base_p == 0x10 /* X */ || base_p == 0x20 /* RX */) prot = PROT_READ; /* guest code is lifted */
    else if (base_p == 0x01 /* NOACCESS */) prot = PROT_NONE;
    if (np & 0x100U /* PAGE_GUARD */) prot = PROT_NONE;
    return prot;
}

static void w_VirtualAlloc(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t req_addr = c->rcx;
    size_t   req_sz   = (size_t)c->rdx;
    size_t   sz       = req_sz ? req_sz : 0x10000;
    uint32_t fl_type  = (uint32_t)c->r8;
    sz = (sz + 0x3FFFULL) & ~0x3FFFULL;

    /* MEM_COMMIT (0x1000) without MEM_RESERVE (0x2000) inside an already-reserved region. */
    if ((fl_type & 0x1000) && !(fl_type & 0x2000) && req_addr && vm_contains(req_addr)) {
        uint64_t pg = (uint64_t)getpagesize();
        uint64_t base = req_addr & ~0xFFFULL;
        uint64_t lo = base & ~(pg - 1ULL);
        uint64_t hi = (base + (req_sz ? req_sz : 0x1000) + pg - 1ULL) & ~(pg - 1ULL);
        mprotect((void *)(uintptr_t)lo, (size_t)(hi - lo), win_prot_to_posix((uint32_t)c->r9));
        c->rax = base; /* guest pages are 4 KiB: callers check they got what they asked */
        return;
    }

    /* Windows VirtualAlloc guarantees >=64 KiB alignment; align >=4 MiB requests to 4 MiB
     * (satisfies mimalloc 4 MiB / 8 MiB segment alignment on the first try). */
    size_t align = 0x10000;
    if (sz >= 0x400000) align = 0x400000;
    if (sz >= 0x800000) align = 0x800000;

    size_t total = sz + align;
    void *raw = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (raw == MAP_FAILED) { c->rax = 0; return; }
    uint64_t raw_u = (uint64_t)(uintptr_t)raw;
    uint64_t aligned = (raw_u + align - 1ULL) & ~(uint64_t)(align - 1ULL);
    if (aligned > raw_u) munmap((void *)(uintptr_t)raw_u, (size_t)(aligned - raw_u));
    uint64_t end_u = raw_u + total;
    if (end_u > aligned + sz) munmap((void *)(uintptr_t)(aligned + sz), (size_t)(end_u - (aligned + sz)));

    vm_track_add(aligned, sz);
    c->rax = aligned;
}
static void w_VirtualFree(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t addr = c->rcx;
    size_t sz = (size_t)c->rdx;
    uint32_t fl = (uint32_t)c->r8;
    if ((fl & 0x8000 /* MEM_RELEASE */) && addr) {
        size_t tracked = vm_track_remove(addr);
        if (tracked) munmap((void *)(uintptr_t)addr, tracked);
        else if (sz) munmap((void *)(uintptr_t)addr, sz);
        dyn_x86_invalidate();
    } else if ((fl & 0x4000 /* MEM_DECOMMIT */) && addr) {
        vm_decommit(addr, sz);
    }
    c->rax = 1;
}
static void w_VirtualProtect(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t addr = c->rcx;
    size_t sz = (size_t)c->rdx;
    uint32_t np = (uint32_t)c->r8;
    if (c->r9) W32(c->r9, 0x04 /* PAGE_READWRITE */);
    if (!addr || sz == 0) { c->rax = 0; return; }
    uint64_t pg = (uint64_t)getpagesize();
    uint64_t lo = addr & ~(pg - 1ULL);
    uint64_t hi = (addr + sz + pg - 1ULL) & ~(pg - 1ULL);
    c->rax = (mprotect((void *)(uintptr_t)lo, (size_t)(hi - lo), win_prot_to_posix(np)) == 0) ? 1 : 0;
}

void win32_set_last_error(uint32_t err) { g_last_error = err; }
static void w_GetLastError(CPU64 *c, void *ud) { (void)ud; c->rax = g_last_error; }
static void w_SetLastError(CPU64 *c, void *ud) { (void)ud; g_last_error = (uint32_t)c->rcx; }

static int is_host_system_dll(const char *name) {
    if (!name) return 0;
    const char *base = name;
    for (const char *p = name; *p; p++) if (*p == '/' || *p == '\\') base = p + 1;
    static const char *const sys[] = {
        "kernel32", "kernelbase", "ntdll", "user32", "gdi32", "advapi32",
        "ole32", "oleaut32", "shell32", "shlwapi", "version", "winmm",
        "bcrypt", "ws2_32", "wsock32", "dbghelp", "winhttp", "wininet", "d3d11", "dxgi",
        "imm32", "dsound", "rpcrt4", "iphlpapi", "vulkan-1", "sdl2",
        "hostfxr", "dwmapi", "shcore", "avrt", "crypt32", "hid", "dwrite",
        "uiautomationcore", "uxtheme", "xinput1_4", "xinput1_3", "xinput9_1_0",
        "opengl32", "glu32", "d3d12", "psapi", "setupapi", "comdlg32", "comctl32",
        "msvcp140", "vcruntime140_1", "dinput8", "d3dcompiler_47",
        "xaudio2_9", "xaudio2_9redist", "xaudio2_8", "xaudio2_7", "x3daudio1_7", "xapofx1_5", "openal32", "wlanapi", "netapi32",
        "secur32", "security", "powrprof", "wtsapi32", "pdh", "propsys", "mfplat", "mfreadwrite",
        "ncrypt", "normaliz", "mswsock", "dnsapi", "cryptsp", "rsaenh", "userenv",
        "libfreetype-6", "libfontconfig-1", "libfbxsdk",
        "ucrtbase", "msvcrt", "vcruntime140", "steam_api64",
        "mono-2.0-bdwgc", "mono-2.0-sgen", "mono", "monoposixhelper",
        "eossdk-win64-shipping", "eossdk-win32-shipping", NULL
    };
    if (strncasecmp(base, "api-ms-win-", 11) == 0) return 1;
    for (int i = 0; sys[i]; i++) {
        size_t n = strlen(sys[i]);
        if (strncasecmp(base, sys[i], n) == 0 && (base[n] == '\0' || strcasecmp(base + n, ".dll") == 0))
            return 1;
    }
    return 0;
}

uint64_t win32_host_hmodule(void) {
    /* Readable minimal PE32+ header so guest code inspecting DOS/NT headers on host DLLs never faults. */
    static uint8_t pe[4096];
    static int inited = 0;
    if (!inited) {
        pe[0] = 'M'; pe[1] = 'Z';
        pe[0x3C] = 0x80; /* e_lfanew = 0x80 */
        pe[0x80] = 'P'; pe[0x81] = 'E';
        pe[0x84] = 0x64; pe[0x85] = 0x86; /* IMAGE_FILE_MACHINE_AMD64 */
        pe[0x94] = 0xF0;                  /* SizeOfOptionalHeader = 240 */
        pe[0x98] = 0x0B; pe[0x99] = 0x02; /* IMAGE_NT_OPTIONAL_HDR64_MAGIC */
        pe[0xD0] = 0x00; pe[0xD1] = 0x10; /* SizeOfImage = 0x1000 */
        inited = 1;
    }
    return (uint64_t)(uintptr_t)pe;
}

/* GetModuleHandle reports loaded modules only. The Mono runtime is loaded on demand: before the game
 * calls LoadLibrary on it (never, in an IL2CPP title) the truthful answer is "not loaded". */
static atomic_int g_mono_requested;
static int is_unloaded_mono(const char *name) {
    const char *base = name;
    for (const char *p = name; *p; p++) if (*p == '/' || *p == '\\') base = p + 1;
    return strncasecmp(base, "mono", 4) == 0 && !atomic_load(&g_mono_requested);
}
static void note_mono_load(const char *name) {
    if (name && is_unloaded_mono(name)) atomic_store(&g_mono_requested, 1);
}
static _Thread_local char g_last_host_dll[64];
static void remember_host_dll(const char *name) {
    if (!name || !*name) return;
    const char *base = name;
    for (const char *p = name; *p; p++) if (*p == '/' || *p == '\\') base = p + 1;
    size_t i = 0;
    for (; base[i] && i + 5 < sizeof(g_last_host_dll); i++) {
        char ch = base[i];
        g_last_host_dll[i] = (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
    }
    g_last_host_dll[i] = '\0';
    if (!strchr(g_last_host_dll, '.')) memcpy(g_last_host_dll + i, ".dll", 5);
}
static void w_GetModuleHandleA(CPU64 *c, void *ud) {
    (void)ud;
    const char *name = (const char *)(uintptr_t)c->rcx;
    uint64_t base = rt_find_module_base(name);
    if (!base && name && strstr(name, "client_legacyui")) base = rt_find_module_base("client.dll");
    if (!base && name && strstr(name, "d3d9")) base = rt_find_module_base("dxvk_d3d9.dll");
    if (name && strstr(name, "shaderapidx9") && rt_find_module_base("shaderapivk.dll"))
        base = rt_find_module_base("shaderapivk.dll");
    if (!base && name && is_host_system_dll(name) && !is_unloaded_mono(name)) {
        remember_host_dll(name);
        base = win32_host_hmodule();
    }
    if (!base && name && getenv("ELF64_TRACE")) {
        fprintf(stderr, "[win32] LoadLibrary/GetModuleHandle('%s') -> NULL (not loaded)\n", name);
    }
    c->rax = base;
}
static void w_GetModuleHandleW(CPU64 *c, void *ud) {
    (void)ud;
    char buf[260];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, buf, sizeof(buf));
    uint64_t base = rt_find_module_base(c->rcx ? buf : NULL);
    if (!base && c->rcx && strstr(buf, "d3d9")) base = rt_find_module_base("dxvk_d3d9.dll");
    if (c->rcx && strstr(buf, "shaderapidx9") && rt_find_module_base("shaderapivk.dll"))
        base = rt_find_module_base("shaderapivk.dll");
    if (!base && c->rcx && is_host_system_dll(buf) && !is_unloaded_mono(buf)) {
        remember_host_dll(buf);
        base = win32_host_hmodule();
    }
    if (!base && c->rcx && getenv("ELF64_TRACE")) {
        fprintf(stderr, "[win32] LoadLibraryW/GetModuleHandleW('%s') -> NULL (not loaded)\n", buf);
    }
    c->rax = base;
}
static void w_LoadLibraryA(CPU64 *c, void *ud) {
    note_mono_load((const char *)(uintptr_t)c->rcx);
    w_GetModuleHandleA(c, ud);
}
static void w_LoadLibraryW(CPU64 *c, void *ud) {
    char buf[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, buf, sizeof(buf));
    if (c->rcx) note_mono_load(buf);
    w_GetModuleHandleW(c, ud);
}
static void w_FreeLibrary(CPU64 *c, void *ud)  { (void)ud; c->rax = 1; }

static void w_SearchPathW(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    char name[260], ext[32];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, name, sizeof(name));
    ext[0] = '\0';
    if (c->r8) win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r8, ext, sizeof(ext));
    char full[300];
    snprintf(full, sizeof(full), "%s%s", name, (!strchr(name, '.') && ext[0]) ? ext : "");
    if (!rt_find_module_base(full) && !is_host_system_dll(full)) {
        char pbuf[512];
        win32_path_to_posix(full, pbuf, sizeof(pbuf));
        struct stat st;
        if (stat(pbuf, &st) != 0) { c->rax = 0; return; }
    }
    char out[320];
    const char *base = full;
    for (const char *p = full; *p; p++) if (*p == '/' || *p == '\\') base = p + 1;
    int n = snprintf(out, sizeof(out), "C:\\Windows\\System32\\%s", base);
    uint32_t cap = (uint32_t)c->r9;
    uint64_t dst = win64_arg_i(c, 4);
    uint64_t file_part_out = win64_arg_i(c, 5);
    if (dst && cap > (uint32_t)n) {
        for (int i = 0; i <= n; i++) W16(dst + (uint64_t)i * 2ULL, (uint8_t)out[i]);
        if (file_part_out) W64(file_part_out, dst + 20ULL * 2ULL); /* offset of base after C:\Windows\System32\ */
        c->rax = (uint32_t)n;
    } else {
        c->rax = (uint32_t)(n + 1);
    }
}

static uint64_t resolve_ordinal_shim(uint64_t hmod, uint32_t ord) {
    static const char *const k_ord_dlls[] = {
        "ws2_32.dll", "wsock32.dll", "oleaut32.dll", "shlwapi.dll", "uxtheme.dll",
        "comctl32.dll", "winspool.drv", "dsound.dll", "dinput8.dll",
        "xaudio2_9redist.dll", "xaudio2_8.dll", "xinput1_3.dll", "xinput9_1_0.dll", NULL
    };
    char key[96];
    void *sud = NULL;
    RTShimFn fn = NULL;
    if (hmod && hmod != win32_host_hmodule()) {
        for (size_t i = 0; i < g_rt_module_count; i++) {
            if (g_rt_modules[i].map_addr == hmod) {
                char lower[64];
                size_t j = 0;
                for (; g_rt_modules[i].name[j] && j + 1 < sizeof(lower); j++) {
                    char ch = g_rt_modules[i].name[j];
                    lower[j] = (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
                }
                lower[j] = '\0';
                snprintf(key, sizeof(key), "%s!#%u", lower, ord);
                fn = rt_find_shim(key, &sud);
                if (fn) return rt_alloc_dynamic_thunk(key, fn, sud);
                return 0;
            }
        }
    }
    if (g_last_host_dll[0]) {
        snprintf(key, sizeof(key), "%s!#%u", g_last_host_dll, ord);
        fn = rt_find_shim(key, &sud);
        if (fn) return rt_alloc_dynamic_thunk(key, fn, sud);
    }
    snprintf(key, sizeof(key), "#%u", ord);
    fn = rt_find_shim(key, &sud);
    if (fn) return rt_alloc_dynamic_thunk(key, fn, sud);
    for (int i = 0; k_ord_dlls[i]; i++) {
        snprintf(key, sizeof(key), "%s!#%u", k_ord_dlls[i], ord);
        fn = rt_find_shim(key, &sud);
        if (fn) return rt_alloc_dynamic_thunk(key, fn, sud);
    }
    return 0;
}

static void w_GetProcAddress(CPU64 *c, void *ud) {
    (void)ud;
    const char *sym = (const char *)(uintptr_t)c->rdx;
    if (!sym) { c->rax = 0; return; }
    if ((uintptr_t)sym < 0x10000) {
        c->rax = resolve_ordinal_shim(c->rcx, (uint32_t)(uintptr_t)sym);
        return;
    }
    uint64_t host_hm = win32_host_hmodule();
    if (sym[0] == 'S' && (!c->rcx || c->rcx == host_hm)) {
        uint64_t st = win32_steam_flat_proc(sym);
        if (st) { c->rax = st; return; }
    }
    if (c->rcx && c->rcx != host_hm) {
        uint64_t mod_exp = rt_lookup_export_in_module(c->rcx, sym);
        if (mod_exp) { c->rax = mod_exp; return; }
        /* Guest module does not export this symbol; do not cross-leak another DLL's export! */
        for (size_t i = 0; i < g_rt_module_count; i++) {
            if (g_rt_modules[i].map_addr == c->rcx) { c->rax = 0; return; }
        }
    }
    if (c->rcx == host_hm) {
        void *sud = NULL;
        RTShimFn fn = rt_find_shim(sym, &sud);
        c->rax = fn ? rt_alloc_dynamic_thunk(sym, fn, sud) : 0;
        return;
    }
    uint64_t exp = rt_lookup_export(sym);
    if (exp) { c->rax = exp; return; }
    void *sud = NULL;
    RTShimFn fn = rt_find_shim(sym, &sud);
    c->rax = fn ? rt_alloc_dynamic_thunk(sym, fn, sud) : 0;
}

static void format_win_module_path(uint64_t hmod, char *out, size_t cap) {
    const char *mname = (g_rt_module_count > 0) ? g_rt_modules[0].name : "guest.exe";
    for (size_t i = 0; i < g_rt_module_count; i++) {
        if (hmod && g_rt_modules[i].map_addr == hmod) {
            mname = g_rt_modules[i].name;
            break;
        }
    }
    const char *root = getenv("ELF64_WIN_ROOT");
    char cwd[512];
    if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/tmp");
    if (!root || !*root) root = cwd;
    char probe[1024], raw[1024];
    snprintf(probe, sizeof(probe), "%s/%s", cwd, mname);
    if (access(probe, F_OK) == 0) {
        snprintf(raw, sizeof(raw), "C:%s\\%s", cwd, mname);
    } else {
        snprintf(probe, sizeof(probe), "%s/%s", root, mname);
        if (access(probe, F_OK) == 0) {
            snprintf(raw, sizeof(raw), "C:%s\\%s", root, mname);
        } else {
            snprintf(probe, sizeof(probe), "%s/bin/x64/%s", root, mname);
            if (access(probe, F_OK) == 0) {
                snprintf(raw, sizeof(raw), "C:%s\\bin\\x64\\%s", root, mname);
            } else {
                snprintf(probe, sizeof(probe), "%s/bin/win64/%s", root, mname);
                if (access(probe, F_OK) == 0) {
                    snprintf(raw, sizeof(raw), "C:%s\\bin\\win64\\%s", root, mname);
                } else {
                    snprintf(raw, sizeof(raw), "C:%s\\%s", root, mname);
                }
            }
        }
    }
    size_t j = 0;
    for (size_t i = 0; raw[i] && j + 1 < cap; i++) {
        out[j++] = (raw[i] == '/') ? '\\' : raw[i];
    }
    out[j] = '\0';
}

static void w_GetModuleFileNameA(CPU64 *c, void *ud) {
    (void)ud;
    char *buf = (char *)(uintptr_t)c->rdx;
    uint32_t sz = (uint32_t)c->r8;
    char path[1024];
    format_win_module_path(c->rcx, path, sizeof(path));
    size_t n = strlen(path);
    if (n >= sz) n = sz ? sz - 1 : 0;
    if (buf && sz) { memcpy(buf, path, n); buf[n] = '\0'; }
    c->rax = n;
}
static void w_GetModuleFileNameW(CPU64 *c, void *ud) {
    (void)ud;
    char path[1024];
    format_win_module_path(c->rcx, path, sizeof(path));
    c->rax = win32_u8_to_w16(path, (uint16_t *)(uintptr_t)c->rdx, (size_t)c->r8);
}

static void w_QueryPerformanceFrequency(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W64(c->rcx, 1000000000ULL);
    c->rax = 1;
}
static void w_QueryPerformanceCounter(CPU64 *c, void *ud) {
    (void)ud;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (c->rcx) W64(c->rcx, (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec);
    c->rax = 1;
}
static void w_GetTickCount64(CPU64 *c, void *ud) {
    (void)ud;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    c->rax = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}
static void w_GetTickCount(CPU64 *c, void *ud) { w_GetTickCount64(c, ud); SET32(c->rax, c->rax); }
extern void win32_poll_audio_callbacks(CPU64 *c);
static void w_Sleep(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ms = (uint32_t)c->rcx;
    win32_poll_audio_callbacks(c);
    if (ms == 0xFFFFFFFFU) {
        struct timespec ts = { 60, 0 };
        for (;;) { nanosleep(&ts, NULL); win32_poll_audio_callbacks(c); }
    } else if (ms > 0) {
        struct timespec ts = { (time_t)(ms / 1000U), (long)((ms % 1000U) * 1000000U) };
        nanosleep(&ts, NULL);
    }
    win32_poll_audio_callbacks(c);
}
__thread uint32_t g_win32_tid_override = 0;
uint32_t win32_current_tid(void) {
    if (g_win32_tid_override) return g_win32_tid_override;
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);
    return (uint32_t)tid;
}
static void w_GetCurrentThreadId(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = win32_current_tid();
}
static void w_GetCurrentProcessId(CPU64 *c, void *ud) { (void)ud; c->rax = (uint32_t)getpid(); }
static void w_GetSystemInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) return;
    memset((void *)(uintptr_t)c->rcx, 0, 48);
    W16(c->rcx + 0, 9);           /* PROCESSOR_ARCHITECTURE_AMD64 */
    W32(c->rcx + 4, 4096);        /* dwPageSize */
    W32(c->rcx + 32, (uint32_t)sysconf(_SC_NPROCESSORS_ONLN)); /* dwNumberOfProcessors */
    W32(c->rcx + 40, 65536);      /* dwAllocationGranularity */
}

/* CriticalSection */
static void w_InitializeCriticalSection(CPU64 *c, void *ud) { (void)ud; win32_lookup_cs(c->rcx); }
static void w_InitializeCriticalSectionAndSpinCount(CPU64 *c, void *ud) { (void)ud; win32_lookup_cs(c->rcx); c->rax = 1; }
static void w_EnterCriticalSection(CPU64 *c, void *ud)    { (void)ud; pthread_mutex_lock(win32_lookup_cs(c->rcx)); }
static void w_TryEnterCriticalSection(CPU64 *c, void *ud) { (void)ud; c->rax = (pthread_mutex_trylock(win32_lookup_cs(c->rcx)) == 0) ? 1 : 0; }
static void w_LeaveCriticalSection(CPU64 *c, void *ud)    { (void)ud; pthread_mutex_unlock(win32_lookup_cs(c->rcx)); }
static void w_DeleteCriticalSection(CPU64 *c, void *ud)   { (void)ud; (void)c; }

/* Threads & Events */
typedef struct { uint64_t fn; uint64_t param; WinHandleObj *ho; } WinThreadStart;

/* The object behind GetCurrentThread(). Duplicates share it, so they see the thread finish. */
static _Thread_local WinHandleObj *g_cur_thread_ho;
static pthread_key_t  g_foreign_thread_key;
static pthread_once_t g_foreign_thread_once = PTHREAD_ONCE_INIT;
static void foreign_thread_exit(void *p) { /* a thread the guest did not create */
    WinHandleObj *ho = (WinHandleObj *)p;
    pthread_mutex_lock(&g_wh_mu);
    ho->finished = 1;
    ho->cpu = NULL;
    pthread_cond_broadcast(&ho->ev_cv);
    if (g_wh_multi_waiters > 0) pthread_cond_broadcast(&g_wh_cv);
    wh_free_locked(ho);
    pthread_mutex_unlock(&g_wh_mu);
}
static void foreign_thread_key_init(void) { pthread_key_create(&g_foreign_thread_key, foreign_thread_exit); }
static WinHandleObj *current_thread_object(void) {
    if (g_cur_thread_ho) return g_cur_thread_ho;
    WinHandleObj *ho = (WinHandleObj *)calloc(1, sizeof(WinHandleObj));
    if (!ho) return NULL;
    ho->kind = WH_THREAD;
    ho->tid = pthread_self();
    ho->detached = 1;
    ho->joined = 1; /* not ours to join */
    ho->closed = 1; /* no handle yet */
    ho->cpu = g_tls_cpu;
    pthread_cond_init(&ho->ev_cv, NULL);
    pthread_once(&g_foreign_thread_once, foreign_thread_key_init);
    pthread_setspecific(g_foreign_thread_key, ho);
    ho->ostid = win32_current_tid();
    pthread_mutex_lock(&g_wh_mu);
    ho->next_thread = g_threads;
    g_threads = ho;
    pthread_mutex_unlock(&g_wh_mu);
    g_cur_thread_ho = ho;
    return ho;
}

static void *win_thread_tramp(void *p) {
    WinThreadStart st = *(WinThreadStart *)p;
    free(p);
    pthread_mutex_lock(&g_wh_mu);
    st.ho->ostid = win32_current_tid();
    while (st.ho->suspended > 0) {
        pthread_cond_wait(&st.ho->ev_cv, &g_wh_mu);
    }
    pthread_mutex_unlock(&g_wh_mu);
    CPU64 cpu;
    rt_init_thread_cpu(&cpu, 4 * 1024 * 1024);
    pthread_mutex_lock(&g_wh_mu);
    st.ho->cpu = &cpu;
    pthread_mutex_unlock(&g_wh_mu);
    g_cur_thread_ho = st.ho;
    size_t attached = win32_guest_thread_attach(&cpu);
    uint64_t r = rt_invoke_win64(&cpu, st.fn, st.param, 0, 0, 0, 0, 0);
    win32_guest_thread_detach(&cpu, attached);
    pthread_mutex_lock(&g_wh_mu);
    /* Finished and context-less at once: a collector must never see an active thread without a stack. */
    st.ho->cpu = NULL;
    st.ho->finished = 1;
    g_cur_thread_ho = NULL;
    pthread_cond_broadcast(&st.ho->ev_cv);
    if (g_wh_multi_waiters > 0) pthread_cond_broadcast(&g_wh_cv);
    wh_free_locked(st.ho);
    pthread_mutex_unlock(&g_wh_mu);
    rt_destroy_thread_cpu(&cpu);
    return (void *)(uintptr_t)r;
}

void win32_notify_thread_exit(void) {
    /* Wake WaitForSingleObject/MultipleObjects when a fiber exits via pthread_exit(). */
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = g_cur_thread_ho;
    g_cur_thread_ho = NULL;
    if (ho) {
        ho->cpu = NULL;
        ho->finished = 1;
        pthread_cond_broadcast(&ho->ev_cv);
        if (g_wh_multi_waiters > 0) pthread_cond_broadcast(&g_wh_cv);
        wh_free_locked(ho);
    }
    pthread_mutex_unlock(&g_wh_mu);
    g_tls_cpu = NULL;
}

static void w_CreateThread(CPU64 *c, void *ud) {
    (void)ud;
    WinHandleObj *ho = (WinHandleObj *)calloc(1, sizeof(WinHandleObj));
    ho->kind = WH_THREAD;
    uint32_t flags = (uint32_t)win64_arg_i(c, 4);
    uint64_t tid_out = win64_arg_i(c, 5);
    ho->suspended = (flags & 0x4U) ? 1 : 0; /* CREATE_SUSPENDED */
    WinThreadStart *st = (WinThreadStart *)malloc(sizeof(WinThreadStart));
    st->fn = c->r8;
    st->param = c->r9;
    st->ho = ho;
    uint64_t handle = wh_alloc(ho);
    pthread_mutex_lock(&g_wh_mu);
    ho->next_thread = g_threads;
    g_threads = ho;
    pthread_mutex_unlock(&g_wh_mu);
    if (!handle || pthread_create(&ho->tid, NULL, win_thread_tramp, st) != 0) {
        pthread_mutex_lock(&g_wh_mu);
        thread_unlist_locked(ho);
        if (handle) g_wh_slots[wh_handle_to_idx(handle)] = NULL;
        pthread_mutex_unlock(&g_wh_mu);
        if (handle) pthread_cond_destroy(&ho->ev_cv);
        free(st); free(ho); c->rax = 0; return;
    }
    uint64_t tid = 0;
    pthread_threadid_np(ho->tid, &tid);
    pthread_mutex_lock(&g_wh_mu);
    ho->ostid = (uint32_t)tid;
    pthread_mutex_unlock(&g_wh_mu);
    if (tid_out) W32(tid_out, (uint32_t)tid);
    c->rax = handle;
}
static void w_SuspendThread(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    if (!ho || ho->kind != WH_THREAD || ho->finished) {
        pthread_mutex_unlock(&g_wh_mu);
        c->rax = 0xFFFFFFFFU;
        return;
    }
    uint32_t prev = (uint32_t)ho->suspended;
    int need_mach = (ho->suspended == 0 && ho->cpu != NULL && !pthread_equal(ho->tid, pthread_self()));
    mach_port_t mt = need_mach ? pthread_mach_thread_np(ho->tid) : MACH_PORT_NULL;
    ho->suspended++;
    if (need_mach && mt != MACH_PORT_NULL) ho->mach_suspended = 1;
    /* Suspend while holding the locks a collector needs next (GetThreadContext, VirtualQuery,
     * VirtualAlloc), so the target can never be frozen with one of them taken. */
    pthread_mutex_lock(&g_vm_mu);
    int failed = need_mach && mt != MACH_PORT_NULL && thread_suspend(mt) != KERN_SUCCESS;
    pthread_mutex_unlock(&g_vm_mu);
    if (failed) {
        ho->mach_suspended = 0;
        if (ho->suspended > 0) ho->suspended--;
    }
    pthread_mutex_unlock(&g_wh_mu);
    c->rax = failed ? 0xFFFFFFFFU : prev;
}
static void w_ResumeThread(CPU64 *c, void *ud) {
    (void)ud;
    mach_port_t mt = MACH_PORT_NULL;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    uint32_t prev = 0;
    if (ho && ho->kind == WH_THREAD && ho->suspended > 0) {
        prev = (uint32_t)ho->suspended;
        ho->suspended--;
        if (ho->suspended == 0) {
            pthread_cond_broadcast(&ho->ev_cv);
            if (ho->mach_suspended) {
                ho->mach_suspended = 0;
                mt = pthread_mach_thread_np(ho->tid);
            }
        }
    }
    pthread_mutex_unlock(&g_wh_mu);
    if (mt != MACH_PORT_NULL) thread_resume(mt);
    c->rax = prev;
}
static void w_DuplicateHandle(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t src = c->rdx;
    uint64_t dst_ptr = c->r9;
    if (!dst_ptr) { c->rax = 0; return; }
    if (src == (uint64_t)-1ULL /* GetCurrentProcess() */) { W64(dst_ptr, src); c->rax = 1; return; }
    WinHandleObj *cur = src == (uint64_t)-2ULL /* GetCurrentThread() */ ? current_thread_object() : NULL;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = cur ? cur : wh_get(src);
    uint64_t h = ho ? wh_add_handle_locked(ho) : src; /* files and mappings keep their handle value */
    if (ho && h) ho->closed = 0;
    if (ho && h && ((uint32_t)win64_arg_i(c, 6) & 1U) && !cur) { /* DUPLICATE_CLOSE_SOURCE */
        g_wh_slots[wh_handle_to_idx(src)] = NULL;
        ho->handles--;
    }
    pthread_mutex_unlock(&g_wh_mu);
    if (!h) { c->rax = 0; return; }
    W64(dst_ptr, h);
    c->rax = 1;
}
/* Callers that keep only a thread id reopen the thread to wait for it, often after closing the creation handle. */
static void w_OpenThread(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t want = (uint32_t)c->r8;
    WinHandleObj *ho = want == win32_current_tid() ? current_thread_object() : NULL;
    uint64_t h = 0;
    pthread_mutex_lock(&g_wh_mu);
    if (!ho) for (ho = g_threads; ho && ho->ostid != want; ho = ho->next_thread) { }
    if (ho && want) h = wh_add_handle_locked(ho);
    if (h) ho->closed = 0;
    pthread_mutex_unlock(&g_wh_mu);
    if (!h) win32_set_last_error(87U); /* ERROR_INVALID_PARAMETER: no such thread */
    c->rax = h;
}
static void w_GetThreadId(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx == (uint64_t)-2ULL) { c->rax = win32_current_tid(); return; }
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    c->rax = ho && ho->kind == WH_THREAD ? ho->ostid : 0U;
    pthread_mutex_unlock(&g_wh_mu);
}
static void w_GetThreadContext(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ctx = c->rdx;
    if (!ctx) { c->rax = 0; return; }
    CPU64 *tcpu = NULL;
    if (c->rcx == (uint64_t)-2ULL) {
        tcpu = g_tls_cpu;
    } else {
        pthread_mutex_lock(&g_wh_mu);
        WinHandleObj *ho = wh_get(c->rcx);
        if (ho && ho->kind == WH_THREAD && !ho->finished) tcpu = ho->cpu;
        pthread_mutex_unlock(&g_wh_mu);
    }
    if (!tcpu) { c->rax = 0; return; }
    W64(ctx + 0x78, tcpu->rax);
    W64(ctx + 0x80, tcpu->rcx);
    W64(ctx + 0x88, tcpu->rdx);
    W64(ctx + 0x90, tcpu->rbx);
    W64(ctx + 0x98, tcpu->rsp);
    W64(ctx + 0xa0, tcpu->rbp);
    W64(ctx + 0xa8, tcpu->rsi);
    W64(ctx + 0xb0, tcpu->rdi);
    W64(ctx + 0xb8, tcpu->r8);
    W64(ctx + 0xc0, tcpu->r9);
    W64(ctx + 0xc8, tcpu->r10);
    W64(ctx + 0xd0, tcpu->r11);
    W64(ctx + 0xd8, tcpu->r12);
    W64(ctx + 0xe0, tcpu->r13);
    W64(ctx + 0xe8, tcpu->r14);
    W64(ctx + 0xf0, tcpu->r15);
    W64(ctx + 0xf8, tcpu->rip);
    c->rax = 1;
}

static void w_CreateEventA(CPU64 *c, void *ud) {
    (void)ud;
    WinHandleObj *ho = (WinHandleObj *)calloc(1, sizeof(WinHandleObj));
    ho->kind = WH_EVENT;
    ho->ev_manual = (int)(c->rdx != 0);
    ho->ev_signaled = (int)(c->r8 != 0);
    c->rax = wh_alloc(ho);
}
static void w_CreateEventExA(CPU64 *c, void *ud) {
    (void)ud;
    WinHandleObj *ho = (WinHandleObj *)calloc(1, sizeof(WinHandleObj));
    ho->kind = WH_EVENT;
    ho->ev_manual = (int)((c->r8 & 1ULL) != 0);
    ho->ev_signaled = (int)((c->r8 & 2ULL) != 0);
    c->rax = wh_alloc(ho);
}
static void w_SetEvent(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    if (!ho || ho->kind != WH_EVENT) { pthread_mutex_unlock(&g_wh_mu); c->rax = 0; return; }
    ho->ev_signaled = 1;
    if (ho->ev_manual) pthread_cond_broadcast(&ho->ev_cv);
    else               pthread_cond_signal(&ho->ev_cv);
    if (g_wh_multi_waiters > 0) pthread_cond_broadcast(&g_wh_cv);
    pthread_mutex_unlock(&g_wh_mu);
    c->rax = 1;
}
static void w_ResetEvent(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    if (!ho || ho->kind != WH_EVENT) { pthread_mutex_unlock(&g_wh_mu); c->rax = 0; return; }
    ho->ev_signaled = 0;
    pthread_mutex_unlock(&g_wh_mu);
    c->rax = 1;
}
static void w_CreateSemaphoreA(CPU64 *c, void *ud) {
    (void)ud;
    WinHandleObj *ho = (WinHandleObj *)calloc(1, sizeof(WinHandleObj));
    ho->kind = WH_SEMAPHORE;
    ho->sem_count = (int32_t)c->rdx;
    ho->sem_max = ((int32_t)c->r8 > 0) ? (int32_t)c->r8 : 0x7fffffff;
    c->rax = wh_alloc(ho);
}
static void w_ReleaseSemaphore(CPU64 *c, void *ud) {
    (void)ud;
    int32_t rel = (int32_t)c->rdx;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    if (!ho || ho->kind != WH_SEMAPHORE || rel <= 0 || (int64_t)ho->sem_count + rel > ho->sem_max) {
        pthread_mutex_unlock(&g_wh_mu);
        c->rax = 0;
        return;
    }
    if (c->r8) W32(c->r8, (uint32_t)ho->sem_count);
    ho->sem_count += rel;
    if (rel == 1) pthread_cond_signal(&ho->ev_cv);
    else          pthread_cond_broadcast(&ho->ev_cv);
    if (g_wh_multi_waiters > 0) pthread_cond_broadcast(&g_wh_cv);
    pthread_mutex_unlock(&g_wh_mu);
    c->rax = 1;
}

static int ts_cmp(const struct timespec *a, const struct timespec *b) {
    if (a->tv_sec != b->tv_sec) return (a->tv_sec < b->tv_sec) ? -1 : 1;
    if (a->tv_nsec != b->tv_nsec) return (a->tv_nsec < b->tv_nsec) ? -1 : 1;
    return 0;
}
static void ts_add_ns(struct timespec *t, int64_t ns) {
    t->tv_sec += (time_t)(ns / 1000000000LL);
    t->tv_nsec += (long)(ns % 1000000000LL);
    if (t->tv_nsec >= 1000000000L) { t->tv_sec++; t->tv_nsec -= 1000000000L; }
}
static void wh_timer_refresh_locked(WinHandleObj *ho, const struct timespec *now) {
    if (!ho || ho->kind != WH_TIMER || !ho->timer_armed || ts_cmp(now, &ho->timer_due) < 0) return;
    ho->ev_signaled = 1;
    if (ho->timer_period_ns > 0) {
        ts_add_ns(&ho->timer_due, ho->timer_period_ns);
        if (ts_cmp(now, &ho->timer_due) >= 0) {
            ho->timer_due = *now;
            ts_add_ns(&ho->timer_due, ho->timer_period_ns);
        }
    } else {
        ho->timer_armed = 0;
    }
}
static void w_CreateWaitableTimerA(CPU64 *c, void *ud) {
    (void)ud;
    WinHandleObj *ho = (WinHandleObj *)calloc(1, sizeof(WinHandleObj));
    ho->kind = WH_TIMER;
    ho->ev_manual = (c->rdx != 0) ? 1 : 0;
    c->rax = wh_alloc(ho);
}
static void w_CreateWaitableTimerExA(CPU64 *c, void *ud) {
    (void)ud;
    WinHandleObj *ho = (WinHandleObj *)calloc(1, sizeof(WinHandleObj));
    ho->kind = WH_TIMER;
    ho->ev_manual = ((uint32_t)c->r8 & 1U) ? 1 : 0; /* CREATE_WAITABLE_TIMER_MANUAL_RESET */
    c->rax = wh_alloc(ho);
}
static void w_SetWaitableTimer(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    int64_t due100 = (int64_t)R64(c->rdx);
    int32_t period_ms = (int32_t)c->r8;
    struct timespec due;
    if (due100 <= 0) {
        clock_gettime(CLOCK_REALTIME, &due);
        uint64_t rel100 = (due100 == INT64_MIN) ? (uint64_t)3153600000000000ULL : (uint64_t)(-due100);
        if (rel100 > 3153600000000000ULL) rel100 = 3153600000000000ULL;
        ts_add_ns(&due, (int64_t)rel100 * 100LL);
    } else {
        int64_t unix100 = due100 - 116444736000000000LL;
        if (unix100 <= 0) {
            clock_gettime(CLOCK_REALTIME, &due);
        } else {
            due.tv_sec = (time_t)(unix100 / 10000000LL);
            due.tv_nsec = (long)((unix100 % 10000000LL) * 100LL);
        }
    }
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    if (!ho || ho->kind != WH_TIMER) { pthread_mutex_unlock(&g_wh_mu); c->rax = 0; return; }
    ho->timer_due = due;
    ho->timer_period_ns = (period_ms > 0) ? (int64_t)period_ms * 1000000LL : 0;
    ho->timer_armed = 1;
    ho->ev_signaled = 0;
    pthread_cond_broadcast(&ho->ev_cv);
    if (g_wh_multi_waiters > 0) pthread_cond_broadcast(&g_wh_cv);
    pthread_mutex_unlock(&g_wh_mu);
    c->rax = 1;
}
static void w_CancelWaitableTimer(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    if (!ho || ho->kind != WH_TIMER) { pthread_mutex_unlock(&g_wh_mu); c->rax = 0; return; }
    ho->timer_armed = 0;
    pthread_mutex_unlock(&g_wh_mu);
    c->rax = 1;
}

static int wh_is_signaled_locked(uint64_t h) {
    if (h >= WIN32_HANDLE_MUTEX_BASE && h < WIN32_HANDLE_MUTEX_LIMIT) return 1; /* mutex */
    WinHandleObj *ho = wh_get(h);
    if (!ho) return 1;
    if (ho->kind == WH_EVENT || ho->kind == WH_TIMER) return ho->ev_signaled;
    if (ho->kind == WH_SEMAPHORE) return ho->sem_count > 0;
    if (ho->kind == WH_THREAD) return ho->finished;
    return 1;
}

static __thread int g_tls_waited_thread; /* the satisfied wait was on a thread, which then has to be joined */
static void wh_consume_locked(uint64_t h) {
    WinHandleObj *ho = wh_get(h);
    if (!ho) return;
    if (ho->kind == WH_THREAD) g_tls_waited_thread = 1;
    if ((ho->kind == WH_EVENT || ho->kind == WH_TIMER) && !ho->ev_manual) ho->ev_signaled = 0;
    else if (ho->kind == WH_SEMAPHORE && ho->sem_count > 0) ho->sem_count--;
}

static uint32_t wait_handles_impl(const uint64_t *handles, uint32_t count, int wait_all, uint32_t ms) {
    if (count == 0) return 0xFFFFFFFFU;
    struct timespec deadline;
    int has_timeout = (ms != 0xFFFFFFFFU && ms != 0);
    if (has_timeout) {
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += (time_t)(ms / 1000U);
        deadline.tv_nsec += (long)(ms % 1000U) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }
    }

    pthread_mutex_lock(&g_wh_mu);
    for (;;) {
        struct timespec now;
        int have_now = 0;
        int has_timer_dl = 0;
        struct timespec timer_dl = {0, 0};
        for (uint32_t i = 0; i < count; i++) {
            WinHandleObj *ho = wh_get(handles[i]);
            if (!ho || ho->kind != WH_TIMER || !ho->timer_armed) continue;
            if (!have_now) { clock_gettime(CLOCK_REALTIME, &now); have_now = 1; }
            wh_timer_refresh_locked(ho, &now);
            if (ho->timer_armed && (!has_timer_dl || ts_cmp(&ho->timer_due, &timer_dl) < 0)) {
                timer_dl = ho->timer_due;
                has_timer_dl = 1;
            }
        }
        if (wait_all) {
            int all_ready = 1;
            for (uint32_t i = 0; i < count; i++) {
                if (!wh_is_signaled_locked(handles[i])) { all_ready = 0; break; }
            }
            if (all_ready) {
                for (uint32_t i = 0; i < count; i++) wh_consume_locked(handles[i]);
                pthread_mutex_unlock(&g_wh_mu);
                return 0;
            }
        } else {
            for (uint32_t i = 0; i < count; i++) {
                if (wh_is_signaled_locked(handles[i])) {
                    wh_consume_locked(handles[i]);
                    pthread_mutex_unlock(&g_wh_mu);
                    return i; /* WAIT_OBJECT_0 + i */
                }
            }
        }
        if (ms == 0) {
            pthread_mutex_unlock(&g_wh_mu);
            return 0x102; /* WAIT_TIMEOUT */
        }
        int use_timer_dl = (has_timer_dl && (!has_timeout || ts_cmp(&timer_dl, &deadline) < 0));
        int eff_has_dl = (has_timeout || has_timer_dl);
        const struct timespec *eff_dl = use_timer_dl ? &timer_dl : &deadline;
        WinHandleObj *single_ho = (count == 1) ? wh_get(handles[0]) : NULL;
        if (single_ho) {
            single_ho->waiters++;
            int rc = eff_has_dl
                ? pthread_cond_timedwait(&single_ho->ev_cv, &g_wh_mu, eff_dl)
                : pthread_cond_wait(&single_ho->ev_cv, &g_wh_mu);
            single_ho->waiters--;
            int was_closed = single_ho->closed;
            wh_free_locked(single_ho);
            if (was_closed) {
                pthread_mutex_unlock(&g_wh_mu);
                win32_set_last_error(6U /* ERROR_INVALID_HANDLE */);
                return 0xFFFFFFFFU;
            }
            if (rc == ETIMEDOUT && !use_timer_dl) {
                pthread_mutex_unlock(&g_wh_mu);
                return 0x102;
            }
        } else {
            g_wh_multi_waiters++;
            int rc = eff_has_dl
                ? pthread_cond_timedwait(&g_wh_cv, &g_wh_mu, eff_dl)
                : pthread_cond_wait(&g_wh_cv, &g_wh_mu);
            g_wh_multi_waiters--;
            if (rc == ETIMEDOUT && !use_timer_dl) {
                pthread_mutex_unlock(&g_wh_mu);
                return 0x102;
            }
        }
    }
}

static void wh_join_if_thread(uint64_t h) {
    pthread_t to_join = 0;
    int do_join = 0;
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(h);
    if (ho && ho->kind == WH_THREAD && !ho->joined && !ho->detached) {
        ho->joined = 1;
        to_join = ho->tid;
        do_join = 1;
    }
    pthread_mutex_unlock(&g_wh_mu);
    if (do_join) pthread_join(to_join, NULL);
}

static void w_WaitForSingleObject(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t h = c->rcx;
    uint32_t ms = (uint32_t)c->rdx;
    g_tls_waited_thread = 0;
    uint32_t r = wait_handles_impl(&h, 1, 0, ms);
    if (r == 0 && g_tls_waited_thread) wh_join_if_thread(h);
    c->rax = r;
}
static void w_WaitForMultipleObjects(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t count = (uint32_t)c->rcx;
    uint64_t arr_va = c->rdx;
    int wait_all = (int)(c->r8 != 0);
    uint32_t ms = (uint32_t)c->r9;
    if (count == 0 || count > 64 || !arr_va) { c->rax = 0xFFFFFFFFU; return; }
    uint64_t hs[64];
    for (uint32_t i = 0; i < count; i++) hs[i] = R64(arr_va + i * 8ULL);
    g_tls_waited_thread = 0;
    uint32_t r = wait_handles_impl(hs, count, wait_all, ms);
    if (g_tls_waited_thread) {
        if (wait_all && r == 0) {
            for (uint32_t i = 0; i < count; i++) wh_join_if_thread(hs[i]);
        } else if (!wait_all && r < count) {
            wh_join_if_thread(hs[r]);
        }
    }
    c->rax = r;
}
static void w_GetExitCodeThread(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    uint32_t code = (ho && ho->kind == WH_THREAD && !ho->finished) ? 259U /* STILL_ACTIVE */ : 0U;
    pthread_mutex_unlock(&g_wh_mu);
    W32(c->rdx, code);
    c->rax = 1;
}
static void w_CloseHandle(CPU64 *c, void *ud) {
    (void)ud;
    if (win32_close_file_mapping(c->rcx)) { c->rax = 1; return; }
    int fd = win32_handle_to_fd(c->rcx);
    if (fd >= 0) {
        if (fd > 2) close(fd);
        c->rax = 1;
        return;
    }
    pthread_mutex_lock(&g_wh_mu);
    WinHandleObj *ho = wh_get(c->rcx);
    if (!ho) { pthread_mutex_unlock(&g_wh_mu); c->rax = 1; return; }
    g_wh_slots[wh_handle_to_idx(c->rcx)] = NULL;
    if (--ho->handles > 0) { pthread_mutex_unlock(&g_wh_mu); c->rax = 1; return; }
    ho->closed = 1;
    int fd_to_close = (ho->kind == WH_FILE && ho->fd >= 0) ? ho->fd : -1;
    if (ho->kind == WH_THREAD && !ho->joined && !ho->detached) {
        ho->detached = 1;
        pthread_detach(ho->tid);
    }
    pthread_cond_broadcast(&ho->ev_cv);
    if (g_wh_multi_waiters > 0) pthread_cond_broadcast(&g_wh_cv);
    wh_free_locked(ho);
    pthread_mutex_unlock(&g_wh_mu);
    if (fd_to_close >= 0) close(fd_to_close);
    c->rax = 1;
}

/* TLS */
static void w_TlsAlloc(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_win_tls_mu);
    for (int i = 0; i < MAX_WIN_TLS; i++) {
        if (!g_win_tls_used[i]) {
            g_win_tls_used[i] = 1;
            pthread_key_create(&g_win_tls_keys[i], NULL);
            pthread_mutex_unlock(&g_win_tls_mu);
            c->rax = (uint64_t)i;
            return;
        }
    }
    pthread_mutex_unlock(&g_win_tls_mu);
    c->rax = 0xFFFFFFFFU;
}
static void w_TlsGetValue(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rcx;
    pthread_mutex_lock(&g_win_tls_mu);
    if (idx < MAX_WIN_TLS && g_win_tls_used[idx]) {
        c->rax = (uint64_t)(uintptr_t)pthread_getspecific(g_win_tls_keys[idx]);
        win32_set_last_error(0);
    } else {
        c->rax = 0;
        win32_set_last_error(87U /* ERROR_INVALID_PARAMETER */);
    }
    pthread_mutex_unlock(&g_win_tls_mu);
}
static void w_TlsSetValue(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rcx;
    pthread_mutex_lock(&g_win_tls_mu);
    if (idx < MAX_WIN_TLS && g_win_tls_used[idx]) {
        pthread_setspecific(g_win_tls_keys[idx], (void *)(uintptr_t)c->rdx);
        c->rax = 1;
    } else c->rax = 0;
    pthread_mutex_unlock(&g_win_tls_mu);
}
static void w_TlsFree(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rcx;
    pthread_mutex_lock(&g_win_tls_mu);
    if (idx < MAX_WIN_TLS && g_win_tls_used[idx]) {
        pthread_key_delete(g_win_tls_keys[idx]);
        g_win_tls_used[idx] = 0;
        c->rax = 1;
    } else c->rax = 0;
    pthread_mutex_unlock(&g_win_tls_mu);
}

/* Console / File I/O */
static void w_GetStdHandle(CPU64 *c, void *ud) {
    (void)ud;
    int32_t id = (int32_t)c->rcx;
    if (id == -10) c->rax = 1;      /* stdin */
    else if (id == -11) c->rax = 2; /* stdout */
    else if (id == -12) c->rax = 3; /* stderr */
    else c->rax = (uint64_t)-1;
}
static void w_WriteFile(CPU64 *c, void *ud) {
    (void)ud;
    int fd = -1, close_fd = 0;
    if (c->rcx == 2) fd = STDOUT_FILENO;
    else if (c->rcx == 3) fd = STDERR_FILENO;
    else if ((fd = win32_handle_to_fd(c->rcx)) < 0) {
        pthread_mutex_lock(&g_wh_mu);
        WinHandleObj *ho = wh_get(c->rcx);
        if (ho && ho->kind == WH_FILE && ho->fd >= 0) {
            fd = dup(ho->fd);
            if (fd >= 0) close_fd = 1;
        }
        pthread_mutex_unlock(&g_wh_mu);
    }
    if (fd < 0) { c->rax = 0; return; }
    uint64_t ov = win64_arg_i(c, 4);
    ssize_t n;
    if (ov) {
        uint64_t off = (uint64_t)R32(ov + 16) | ((uint64_t)R32(ov + 20) << 32);
        n = pwrite(fd, (const void *)(uintptr_t)c->rdx, (size_t)(uint32_t)c->r8, (off_t)off);
        uint64_t st = 0;
        if (n < 0) {
            st = (errno == ENOSPC) ? 112U : (errno == EBADF) ? 6U : (errno == EACCES || errno == EPERM) ? 5U : 1117U;
            win32_set_last_error((uint32_t)st);
        }
        __atomic_store_n((uint64_t *)(uintptr_t)(ov + 0), st, __ATOMIC_RELEASE);
        W64(ov + 8, n >= 0 ? (uint64_t)n : 0ULL);
        uint64_t hev = R64(ov + 24) & ~1ULL;
        if (hev) { CPU64 tmp = {0}; tmp.rcx = hev; w_SetEvent(&tmp, NULL); }
    } else {
        n = write(fd, (const void *)(uintptr_t)c->rdx, (size_t)(uint32_t)c->r8);
    }
    if (close_fd) close(fd);
    if (c->r9) W32(c->r9, n >= 0 ? (uint32_t)n : 0);
    c->rax = (n >= 0) ? 1 : 0;
}
static void w_OutputDebugStringA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) fprintf(stderr, "[ODS] %s", (const char *)(uintptr_t)c->rcx);
}
static uint32_t utf8_next_cp(const uint8_t *src, size_t nbytes, size_t *pi) {
    size_t i = *pi;
    uint32_t uc = src[i++];
    if (uc >= 0x80U) {
        if ((uc & 0xE0U) == 0xC0U && i < nbytes && (src[i] & 0xC0U) == 0x80U) {
            uc = ((uc & 0x1FU) << 6) | (src[i++] & 0x3FU);
        } else if ((uc & 0xF0U) == 0xE0U && i + 1 < nbytes &&
                   (src[i] & 0xC0U) == 0x80U && (src[i + 1] & 0xC0U) == 0x80U) {
            uc = ((uc & 0x0FU) << 12) | ((src[i] & 0x3FU) << 6) | (src[i + 1] & 0x3FU);
            i += 2;
        } else if ((uc & 0xF8U) == 0xF0U && i + 2 < nbytes &&
                   (src[i] & 0xC0U) == 0x80U && (src[i + 1] & 0xC0U) == 0x80U && (src[i + 2] & 0xC0U) == 0x80U) {
            uc = ((uc & 0x07U) << 18) | ((src[i] & 0x3FU) << 12) | ((src[i + 1] & 0x3FU) << 6) | (src[i + 2] & 0x3FU);
            i += 3;
        }
    }
    *pi = i;
    return uc;
}
static void w_MultiByteToWideChar(CPU64 *c, void *ud) {
    (void)ud;
    static const uint16_t k_cp1252[32] = {
        0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
        0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
        0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
        0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
    };
    uint32_t cp = (uint32_t)c->rcx;
    const uint8_t *src = (const uint8_t *)(uintptr_t)c->r8;
    int slen = (int)(int32_t)c->r9;
    uint16_t *dst = (uint16_t *)(uintptr_t)win64_arg_i(c, 4);
    int dst_cap = (int)(int32_t)win64_arg_i(c, 5);
    if (!src) { c->rax = 0; return; }
    size_t nbytes = (slen < 0) ? (strlen((const char *)src) + 1) : (size_t)slen;
    size_t out = 0;
    size_t i = 0;
    while (i < nbytes) {
        uint32_t uc = (cp == 65001U) ? utf8_next_cp(src, nbytes, &i) : src[i++];
        if (cp != 65001U && uc >= 0x80U && uc <= 0x9FU) uc = k_cp1252[uc - 0x80U];
        if (uc <= 0xFFFFU) {
            if (dst && dst_cap > 0 && out < (size_t)dst_cap) dst[out] = (uint16_t)uc;
            out++;
        } else {
            uint32_t v = uc - 0x10000U;
            if (dst && dst_cap > 0 && out + 1 < (size_t)dst_cap) {
                dst[out] = (uint16_t)(0xD800U + (v >> 10));
                dst[out + 1] = (uint16_t)(0xDC00U + (v & 0x3FFU));
            }
            out += 2;
        }
    }
    if (dst && dst_cap > 0 && out > (size_t)dst_cap) out = (size_t)dst_cap;
    c->rax = out;
}
static void w_WideCharToMultiByte(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->r8;
    int slen = (int)(int32_t)c->r9;
    char *dst = (char *)(uintptr_t)win64_arg_i(c, 4);
    int dst_cap = (int)(int32_t)win64_arg_i(c, 5);
    if (!src) { c->rax = 0; return; }
    size_t nchars = 0;
    if (slen < 0) {
        while (src[nchars]) nchars++;
        nchars++; /* include NUL */
    } else {
        nchars = (size_t)slen;
    }
    size_t out = 0;
    for (size_t i = 0; i < nchars; i++) {
        uint32_t uc = src[i];
        if (uc >= 0xD800U && uc <= 0xDBFFU && i + 1 < nchars &&
            src[i + 1] >= 0xDC00U && src[i + 1] <= 0xDFFFU) {
            uc = 0x10000U + (((uc - 0xD800U) << 10) | (src[++i] - 0xDC00U));
        }
        char tmp[4];
        size_t nb = 0;
        if (uc < 0x80U) { tmp[0] = (char)uc; nb = 1; }
        else if (uc < 0x800U) { tmp[0] = (char)(0xC0U | (uc >> 6)); tmp[1] = (char)(0x80U | (uc & 0x3FU)); nb = 2; }
        else if (uc < 0x10000U) {
            tmp[0] = (char)(0xE0U | (uc >> 12));
            tmp[1] = (char)(0x80U | ((uc >> 6) & 0x3FU));
            tmp[2] = (char)(0x80U | (uc & 0x3FU));
            nb = 3;
        } else {
            tmp[0] = (char)(0xF0U | (uc >> 18));
            tmp[1] = (char)(0x80U | ((uc >> 12) & 0x3FU));
            tmp[2] = (char)(0x80U | ((uc >> 6) & 0x3FU));
            tmp[3] = (char)(0x80U | (uc & 0x3FU));
            nb = 4;
        }
        if (dst && dst_cap > 0) {
            if (out + nb > (size_t)dst_cap) break;
            memcpy(dst + out, tmp, nb);
        }
        out += nb;
    }
    c->rax = out;
}
static void w_ExitProcess(CPU64 *c, void *ud) {
    (void)ud;
    c->exit_code = (int)c->rcx;
    c->halted = 1;
}

/* ---- UCRT / MSVCRT (Win64 ABI) ---- */
static void w_malloc(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(uintptr_t)malloc((size_t)c->rcx); }
static void w_calloc(CPU64 *c, void *ud)  { (void)ud; c->rax = (uint64_t)(uintptr_t)calloc((size_t)c->rcx, (size_t)c->rdx); }
static void w_realloc(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)realloc((void *)(uintptr_t)c->rcx, (size_t)c->rdx); }
static void w_free(CPU64 *c, void *ud)    { (void)ud; free((void *)(uintptr_t)c->rcx); }
static void w_memcpy(CPU64 *c, void *ud) {
    (void)ud;
    size_t n = (size_t)c->r8;
    if (n && c->rcx && c->rdx) memcpy((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, n);
    c->rax = c->rcx;
}
static void w_memmove(CPU64 *c, void *ud) {
    (void)ud;
    size_t n = (size_t)c->r8;
    if (n && c->rcx && c->rdx) memmove((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, n);
    c->rax = c->rcx;
}
static void w_memset(CPU64 *c, void *ud) {
    (void)ud;
    size_t n = (size_t)c->r8;
    if (n && c->rcx) memset((void *)(uintptr_t)c->rcx, (int)c->rdx, n);
    c->rax = c->rcx;
}
static void w_memcmp(CPU64 *c, void *ud) {
    (void)ud;
    size_t n = (size_t)c->r8;
    c->rax = (n && c->rcx && c->rdx) ? (uint64_t)(int64_t)memcmp((const void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, n) : 0;
}
static void w_strlen(CPU64 *c, void *ud)  { (void)ud; c->rax = c->rcx ? strlen((const char *)(uintptr_t)c->rcx) : 0; }
static void w_strcmp(CPU64 *c, void *ud)  { (void)ud; c->rax = (c->rcx && c->rdx) ? (uint64_t)(int64_t)strcmp((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx) : 0; }
static void w_strncmp(CPU64 *c, void *ud) { (void)ud; c->rax = (c->rcx && c->rdx && c->r8) ? (uint64_t)(int64_t)strncmp((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx, (size_t)c->r8) : 0; }
static void w_stricmp(CPU64 *c, void *ud) { (void)ud; c->rax = (c->rcx && c->rdx) ? (uint64_t)(int64_t)strcasecmp((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx) : 0; }
static void w_puts(CPU64 *c, void *ud)    { (void)ud; c->rax = (uint64_t)(int64_t)puts(c->rcx ? (const char *)(uintptr_t)c->rcx : ""); }
static void w_printf(CPU64 *c, void *ud) {
    (void)ud;
    char buf[4096];
    int n = win64_vsnprintf(buf, sizeof(buf), (const char *)(uintptr_t)c->rcx, c, 1);
    fwrite(buf, 1, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1), stdout);
    c->rax = (uint64_t)(int64_t)n;
}
static void w_snprintf(CPU64 *c, void *ud) {
    (void)ud;
    int n = win64_vsnprintf((char *)(uintptr_t)c->rcx, (size_t)c->rdx, (const char *)(uintptr_t)c->r8, c, 3);
    c->rax = (uint64_t)(int64_t)n;
}

static _Thread_local uint64_t g_wqsort_cmp = 0;
static int win64_qsort_tramp(const void *a, const void *b) {
    return (int)(int32_t)rt_invoke_win64(g_tls_cpu, g_wqsort_cmp,
                                         (uint64_t)(uintptr_t)a, (uint64_t)(uintptr_t)b,
                                         0, 0, 0, 0);
}
static void w_qsort(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t prev = g_wqsort_cmp;
    g_wqsort_cmp = c->r9;
    qsort((void *)(uintptr_t)c->rcx, (size_t)c->rdx, (size_t)c->r8, win64_qsort_tramp);
    g_wqsort_cmp = prev;
}

/* ---- User32 -> SDL2 Windowing & Input ---- */
extern void win32_poll_audio_callbacks(CPU64 *c);

typedef struct {
    SDL_Window *sdl;
    int         x, y;
    int         w, h;
    int         borderless;
    int         borderless_fs;
    uint32_t    style;
    uint64_t    wndproc;
} WinHwndObj;

typedef struct {
    char     name[64];
    uint64_t wndproc;
} WinClassObj;

typedef struct {
    uint64_t hwnd;
    uint32_t wm;
    uint64_t wp;
    uint64_t lp;
    int      mx, my;
} WinQueuedMsg;

static WinHwndObj  *g_hwnds[64];
static WinClassObj  g_wndclasses[32];
static int          g_wndclass_count = 0;
static uint64_t     g_last_class_wndproc = 0;
static uint64_t     g_primary_hwnd = 0x1000ULL;
static uint64_t     g_capture_hwnd = 0;
static uint8_t      g_vk_down[256];
static uint8_t      g_xbtn_down[2];
static int          g_mouse_x = 640, g_mouse_y = 360;
#define WIN32_MSG_Q_SIZE 512
#define WIN32_MSG_Q_MASK (WIN32_MSG_Q_SIZE - 1)
static WinQueuedMsg g_msg_q[WIN32_MSG_Q_SIZE];
static int          g_msg_head = 0, g_msg_tail = 0;
static int          g_sendmsg_depth = 0;
static uint8_t      g_raw_ring[WIN32_MSG_Q_SIZE][48];
static uint32_t     g_raw_seq = 0;
static uint8_t      g_raw_buf_q[WIN32_MSG_Q_SIZE][48];
static uint64_t     g_raw_buf_hraw[WIN32_MSG_Q_SIZE];
static int          g_raw_buf_head = 0, g_raw_buf_tail = 0;
typedef struct {
    uint64_t hwnd;
    uint64_t id;
    uint32_t elapse_ms;
    uint64_t next_fire_ms;
    uint64_t cb;
    int      active;
} WinTimerObj;
static WinTimerObj  g_timers[32];
static uint64_t     g_next_timer_id = 100;
static int          g_cursor_count = 0;
static int          g_cursor_clipped = 0;
static int          g_cursor_locked = 0;
static int          g_clip_rect[4]; /* ClipCursor rectangle, screen coordinates */
static int          g_raw_mouse_reg = 0;
static int          g_raw_kbd_reg = 0;
static int          g_bb_w = 0, g_bb_h = 0;
static int          g_last_wm_size_w = 0, g_last_wm_size_h = 0;

void win32_desktop_size(int *w, int *h) {
    int dw = 1512, dh = 982;
    if (!getenv("ELF64_HEADLESS")) {
        SDL_SetHint(SDL_HINT_VIDEO_MAC_FULLSCREEN_SPACES, "0");
        if (!SDL_WasInit(SDL_INIT_VIDEO)) SDL_Init(SDL_INIT_VIDEO);
        SDL_DisplayMode dm;
        if (SDL_GetDesktopDisplayMode(0, &dm) == 0 && dm.w >= 640 && dm.h >= 480) {
            dw = dm.w; dh = dm.h;
        }
    } else {
        dw = 1920; dh = 1080;
    }
    if (w) *w = dw;
    if (h) *h = dh;
}

static WinHwndObj *win32_find_hwnd_for_sdl(SDL_Window *win) {
    for (int i = 0; i < 64; i++) {
        if (g_hwnds[i] && g_hwnds[i]->sdl == win) return g_hwnds[i];
    }
    return NULL;
}

static int io_log_enabled(void);
void win32_post_size(uint64_t hwnd, int w, int h);
void win32_sync_drawable_size(uint64_t hwnd);
static void win32_sync_drawable_size_ex(uint64_t hwnd, int post_msg);

void win32_fit_window_size(SDL_Window *win, int req_w, int req_h) {
    if (!win || req_w < 64 || req_h < 64 || req_w > 8192 || req_h > 8192) return;
    WinHwndObj *o = win32_find_hwnd_for_sdl(win);
    uint32_t wf = SDL_GetWindowFlags(win);
    int is_fs = (wf & (SDL_WINDOW_FULLSCREEN | SDL_WINDOW_FULLSCREEN_DESKTOP)) != 0;
    int borderless = o ? o->borderless : ((wf & SDL_WINDOW_BORDERLESS) != 0);
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    if (!getenv("ELF64_HEADLESS") && borderless && req_w >= dw && req_h >= dh) {
        /* Use borderless desktop-sized window instead of macOS Space fullscreen
         * so MoltenVK swapchain init never stalls before the event loop pumps. */
        SDL_SetWindowBordered(win, SDL_FALSE);
        SDL_SetWindowSize(win, dw, dh);
        SDL_SetWindowPosition(win, 0, 0);
        if (o) o->borderless_fs = 1;
        for (int i = 0; i < 64; i++) {
            if (g_hwnds[i] == o) { win32_sync_drawable_size_ex((uint64_t)(0x1000 + i), 0); break; }
        }
        return;
    }
    if (o && o->borderless_fs) {
        if (!getenv("ELF64_HEADLESS") && is_fs) SDL_SetWindowFullscreen(win, 0);
        o->borderless_fs = 0;
        is_fs = 0;
    }
    if (is_fs) return;
    if (!getenv("ELF64_HEADLESS")) {
        SDL_SetWindowBordered(win, borderless ? SDL_FALSE : SDL_TRUE);
    }
    int fw = req_w, fh = req_h;
    if (!getenv("ELF64_HEADLESS")) {
        SDL_Rect ub;
        if (SDL_GetDisplayUsableBounds(0, &ub) == 0 && ub.w >= 320 && ub.h >= 240) {
            int max_w = ub.w;
            int max_h = (ub.h > 40) ? (ub.h - 36) : ub.h;
            if (fw > max_w || fh > max_h) {
                double sx = (double)max_w / (double)fw;
                double sy = (double)max_h / (double)fh;
                double sc = sx < sy ? sx : sy;
                fw = (int)(fw * sc);
                fh = (int)(fh * sc);
            }
        }
    }
    if (fw < 320) fw = 320;
    if (fh < 200) fh = 200;
    SDL_SetWindowSize(win, fw, fh);
    if (!getenv("ELF64_HEADLESS")) {
        SDL_SetWindowPosition(win, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED);
    }
    for (int i = 0; i < 64; i++) {
        if (g_hwnds[i] == o) { win32_sync_drawable_size_ex((uint64_t)(0x1000 + i), 0); break; }
    }
}

static void win32_sync_drawable_size_ex(uint64_t hwnd, int post_msg) {
    /* In D3D11 mode, g_bb_w/g_bb_h drives backbuffer size; skip overriding HWND size. */
    if (g_bb_w > 0 && g_bb_h > 0) return;
    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64 || !g_hwnds[hwnd - 0x1000]) return;
    WinHwndObj *o = g_hwnds[hwnd - 0x1000];
    if (!o->sdl) return;
    int dw = 0, dh = 0, ww = 0, wh = 0;
    SDL_GetWindowSize(o->sdl, &ww, &wh);
    if (SDL_GetWindowFlags(o->sdl) & SDL_WINDOW_OPENGL) {
        SDL_GL_GetDrawableSize(o->sdl, &dw, &dh);
    } else {
        SDL_Metal_GetDrawableSize(o->sdl, &dw, &dh);
    }
    if (dw <= 0 || dh <= 0) { dw = ww; dh = wh; }
    if (io_log_enabled())
        fprintf(stderr, "[io] sync_drawable hwnd=0x%llx win=%dx%d drawable=%dx%d post=%d\n",
                (unsigned long long)hwnd, ww, wh, dw, dh, post_msg);
    if (dw >= 64 && dh >= 64) {
        o->w = dw;
        o->h = dh;
        if (post_msg) win32_post_size(hwnd, dw, dh);
    }
}

void win32_sync_drawable_size(uint64_t hwnd) {
    win32_sync_drawable_size_ex(hwnd, 1);
}

SDL_Window *win32_ensure_gl_window(uint64_t hwnd, int major, int minor, int core_profile) {
    if (!SDL_WasInit(SDL_INIT_VIDEO)) SDL_Init(SDL_INIT_VIDEO);
    SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);
    SDL_GL_SetAttribute(SDL_GL_RED_SIZE, 8);
    SDL_GL_SetAttribute(SDL_GL_GREEN_SIZE, 8);
    SDL_GL_SetAttribute(SDL_GL_BLUE_SIZE, 8);
    SDL_GL_SetAttribute(SDL_GL_ALPHA_SIZE, 8);
    SDL_GL_SetAttribute(SDL_GL_DEPTH_SIZE, 24);
    SDL_GL_SetAttribute(SDL_GL_STENCIL_SIZE, 8);
    if (core_profile) {
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_FLAGS, SDL_GL_CONTEXT_FORWARD_COMPATIBLE_FLAG);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, major >= 3 ? major : 3);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, major >= 4 ? minor : 2);
    } else {
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_COMPATIBILITY);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_FLAGS, 0);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 2);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 1);
    }

    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64 || !g_hwnds[hwnd - 0x1000]) {
        hwnd = win32_primary_hwnd();
    }
    WinHwndObj *o = (hwnd >= 0x1000 && hwnd < 0x1000 + 64) ? g_hwnds[hwnd - 0x1000] : NULL;
    if (!o) return NULL;
    if (o->sdl && (SDL_GetWindowFlags(o->sdl) & SDL_WINDOW_OPENGL)) {
        return o->sdl;
    }
    char title[256] = "x64-mac-recomp";
    int x = SDL_WINDOWPOS_CENTERED, y = SDL_WINDOWPOS_CENTERED;
    int w = o->w > 1 ? o->w : 64;
    int h = o->h > 1 ? o->h : 64;
    uint32_t extra = (o->borderless ? SDL_WINDOW_BORDERLESS : 0);
    if (o->sdl) {
        const char *t = SDL_GetWindowTitle(o->sdl);
        if (t && *t) snprintf(title, sizeof(title), "%s", t);
        SDL_GetWindowPosition(o->sdl, &x, &y);
        SDL_GetWindowSize(o->sdl, &w, &h);
        if (SDL_GetWindowFlags(o->sdl) & SDL_WINDOW_HIDDEN) extra |= SDL_WINDOW_HIDDEN;
        SDL_DestroyWindow(o->sdl);
        o->sdl = NULL;
    } else {
        extra |= SDL_WINDOW_HIDDEN;
    }
    if (getenv("ELF64_HEADLESS")) extra |= SDL_WINDOW_HIDDEN;
    o->sdl = SDL_CreateWindow(title, x, y, w, h, SDL_WINDOW_OPENGL | extra);
    if (o->sdl && w >= 64 && h >= 64) {
        win32_sync_drawable_size(hwnd);
    }
    return o->sdl;
}

uint32_t win32_get_hwnd_style(uint64_t hwnd) {
    if (hwnd >= 0x1000 && hwnd < 0x1000 + 64 && g_hwnds[hwnd - 0x1000])
        return g_hwnds[hwnd - 0x1000]->style;
    return 0;
}

uint32_t win32_set_hwnd_style(uint64_t hwnd, uint32_t style) {
    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64 || !g_hwnds[hwnd - 0x1000]) return 0;
    WinHwndObj *o = g_hwnds[hwnd - 0x1000];
    uint32_t prev = o->style;
    o->style = style;
    o->borderless = (style & 0x00C00000U) == 0;
    if (o->sdl && !getenv("ELF64_HEADLESS")) {
        SDL_SetWindowBordered(o->sdl, o->borderless ? SDL_FALSE : SDL_TRUE);
        if ((style & 0x10000000U /* WS_VISIBLE */) &&
            (SDL_GetWindowFlags(o->sdl) & SDL_WINDOW_HIDDEN)) {
            SDL_ShowWindow(o->sdl);
            SDL_RaiseWindow(o->sdl);
        }
    }
    return prev;
}

void win32_clear_borderless_fs(uint64_t hwnd) {
    if (hwnd >= 0x1000 && hwnd < 0x1000 + 64 && g_hwnds[hwnd - 0x1000])
        g_hwnds[hwnd - 0x1000]->borderless_fs = 0;
}

uint64_t win32_primary_hwnd(void);
uint64_t win32_get_wndproc(uint64_t hwnd);
static void msg_push(uint64_t hwnd, uint32_t wm, uint64_t wp, uint64_t lp);

void win32_post_size(uint64_t hwnd, int w, int h) {
    if (w < 64 || h < 64) return;
    if (w == g_last_wm_size_w && h == g_last_wm_size_h) return;
    g_last_wm_size_w = w; g_last_wm_size_h = h;
    uint64_t lp = ((uint64_t)(uint16_t)h << 16) | (uint16_t)w;
    msg_push(hwnd ? hwnd : win32_primary_hwnd(), 0x0005 /* WM_SIZE */, 0, lp);
}

/* Synchronous WM_WINDOWPOSCHANGED + WM_SIZE delivery matching Win32 MoveWindow / SetWindowPos. */
void win32_send_size_sync(CPU64 *c, uint64_t hwnd, int w, int h) {
    if (w < 64 || h < 64) return;
    uint64_t h_use = hwnd ? hwnd : win32_primary_hwnd();
    if (w == g_last_wm_size_w && h == g_last_wm_size_h) return;
    g_last_wm_size_w = w; g_last_wm_size_h = h;
    uint64_t lp = ((uint64_t)(uint16_t)h << 16) | (uint16_t)w;
    uint64_t fn = win32_get_wndproc(h_use);
    if (c && fn > 0x10000ULL && g_sendmsg_depth < 16) {
        struct { uint64_t hwnd, after; int32_t x, y, cx, cy; uint32_t flags, pad; } wpos;
        memset(&wpos, 0, sizeof(wpos));
        wpos.hwnd = h_use;
        if (h_use >= 0x1000 && h_use < 0x1000 + 64 && g_hwnds[h_use - 0x1000]) {
            wpos.x = g_hwnds[h_use - 0x1000]->x;
            wpos.y = g_hwnds[h_use - 0x1000]->y;
        }
        wpos.cx = w; wpos.cy = h;
        if (io_log_enabled())
            fprintf(stderr, "[io] SendSizeSync hwnd=0x%llx %dx%d fn=0x%llx\n",
                    (unsigned long long)h_use, w, h, (unsigned long long)fn);
        g_sendmsg_depth++;
        rt_invoke_win64(c, fn, h_use, 0x0047 /* WM_WINDOWPOSCHANGED */, 0, (uint64_t)(uintptr_t)&wpos, 0, 0);
        uint64_t mlp = ((uint64_t)(uint16_t)wpos.y << 16) | (uint16_t)wpos.x;
        rt_invoke_win64(c, fn, h_use, 0x0003 /* WM_MOVE */, 0, mlp, 0, 0);
        rt_invoke_win64(c, fn, h_use, 0x0005 /* WM_SIZE */, 0, lp, 0, 0);
        g_sendmsg_depth--;
        return;
    }
    msg_push(h_use, 0x0005 /* WM_SIZE */, 0, lp);
}

void win32_send_move_sync(CPU64 *c, uint64_t hwnd, int x, int y) {
    uint64_t h_use = hwnd ? hwnd : win32_primary_hwnd();
    uint64_t lp = ((uint64_t)(uint16_t)y << 16) | (uint16_t)x;
    uint64_t fn = win32_get_wndproc(h_use);
    if (c && fn > 0x10000ULL && g_sendmsg_depth < 16) {
        g_sendmsg_depth++;
        rt_invoke_win64(c, fn, h_use, 0x0003 /* WM_MOVE */, 0, lp, 0, 0);
        g_sendmsg_depth--;
        return;
    }
    msg_push(h_use, 0x0003 /* WM_MOVE */, 0, lp);
}

void win32_set_hwnd_pos(uint64_t hwnd, int x, int y) {
    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64 || !g_hwnds[hwnd - 0x1000]) return;
    g_hwnds[hwnd - 0x1000]->x = x;
    g_hwnds[hwnd - 0x1000]->y = y;
}
void win32_get_hwnd_pos(uint64_t hwnd, int *x, int *y) {
    if (hwnd >= 0x1000 && hwnd < 0x1000 + 64 && g_hwnds[hwnd - 0x1000]) {
        if (x) *x = g_hwnds[hwnd - 0x1000]->x;
        if (y) *y = g_hwnds[hwnd - 0x1000]->y;
        return;
    }
    if (x) *x = 0;
    if (y) *y = 0;
}
uint64_t win32_set_capture(uint64_t hwnd) {
    uint64_t prev = g_capture_hwnd;
    g_capture_hwnd = hwnd;
    return prev;
}
uint64_t win32_get_capture(void) { return g_capture_hwnd; }
void win32_release_capture(void) { g_capture_hwnd = 0; }

void win32_set_hwnd_size(uint64_t hwnd, int w, int h) {
    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64 || !g_hwnds[hwnd - 0x1000]) return;
    if (w > 0 && h > 0) { g_hwnds[hwnd - 0x1000]->w = w; g_hwnds[hwnd - 0x1000]->h = h; }
}
void win32_get_hwnd_size(uint64_t hwnd, int *w, int *h) {
    if (hwnd >= 0x1000 && hwnd < 0x1000 + 64 && g_hwnds[hwnd - 0x1000]) {
        if (w) *w = g_hwnds[hwnd - 0x1000]->w;
        if (h) *h = g_hwnds[hwnd - 0x1000]->h;
        return;
    }
    if (w) *w = g_bb_w > 0 ? g_bb_w : 1280;
    if (h) *h = g_bb_h > 0 ? g_bb_h : 720;
}
void win32_set_backbuffer_size(int w, int h) {
    if (w > 0 && h > 0) { g_bb_w = w; g_bb_h = h; }
}
void win32_get_backbuffer_size(int *w, int *h) {
    if (w) *w = g_bb_w;
    if (h) *h = g_bb_h;
}
static void scale_sdl_mouse(Uint32 win_id, int sx, int sy, int *ox, int *oy) {
    SDL_Window *w = SDL_GetWindowFromID(win_id);
    if (w) {
        int tw = g_bb_w, th = g_bb_h;
        if (tw <= 0 || th <= 0) {
            WinHwndObj *o = win32_find_hwnd_for_sdl(w);
            if (o && o->w > 0 && o->h > 0) { tw = o->w; th = o->h; }
        }
        if (tw > 0 && th > 0) {
            int ww = 0, wh = 0;
            SDL_GetWindowSize(w, &ww, &wh);
            if (ww > 0 && wh > 0 && (ww != tw || wh != th)) {
                *ox = (int)((int64_t)sx * tw / ww);
                *oy = (int)((int64_t)sy * th / wh);
                return;
            }
        }
    }
    *ox = sx; *oy = sy;
}

static void mouse_post_move(uint64_t h);
/* Windows never lets the pointer leave the ClipCursor rectangle. A game that locks the pointer clips it to one
 * pixel at the centre and then aims its UI ray from the pointer position, so relative motion must not move it. */
static void mouse_clamp(void) {
    if (!g_cursor_clipped) return;
    int ox = 0, oy = 0;
    win32_get_hwnd_pos(win32_primary_hwnd(), &ox, &oy);
    int l = g_clip_rect[0] - ox, t = g_clip_rect[1] - oy, rr = g_clip_rect[2] - ox - 1, b = g_clip_rect[3] - oy - 1;
    if (g_mouse_x > rr) g_mouse_x = rr;
    if (g_mouse_y > b) g_mouse_y = b;
    if (g_mouse_x < l) g_mouse_x = l;
    if (g_mouse_y < t) g_mouse_y = t;
}
void win32_set_mouse_xy(int x, int y) { g_mouse_x = x; g_mouse_y = y; mouse_clamp(); }
void win32_set_raw_mouse_registered(int reg) { g_raw_mouse_reg = reg ? 1 : 0; }
void win32_set_raw_kbd_registered(int reg) { g_raw_kbd_reg = reg ? 1 : 0; }

void win32_clip_cursor(const int *rect, int locked) {
    int was_locked = g_cursor_locked, ox = g_mouse_x, oy = g_mouse_y;
    if (rect) memcpy(g_clip_rect, rect, sizeof(g_clip_rect));
    g_cursor_clipped = rect ? 1 : 0;
    g_cursor_locked = locked ? 1 : 0;
    mouse_clamp();
    if (locked && (!was_locked || ox != g_mouse_x || oy != g_mouse_y)) mouse_post_move(win32_primary_hwnd());
    if (!getenv("ELF64_HEADLESS")) {
        SDL_Window *w = win32_hwnd_to_sdl(win32_primary_hwnd());
        if (w) SDL_SetWindowMouseGrab(w, g_cursor_clipped ? SDL_TRUE : SDL_FALSE);
        SDL_bool want = g_cursor_locked ? SDL_TRUE : SDL_FALSE;
        if (SDL_GetRelativeMouseMode() != want) {
            if (want && w) SDL_RaiseWindow(w);
            SDL_SetRelativeMouseMode(want);
        }
    }
}

int win32_show_cursor(int show) {
    g_cursor_count = show ? 0 : -1;
    if (!getenv("ELF64_HEADLESS"))
        SDL_ShowCursor(show ? SDL_ENABLE : SDL_DISABLE);
    return g_cursor_count;
}

static uint32_t raw_rec_size(const uint8_t *p) {
    uint32_t sz = 0;
    memcpy(&sz, p + 4, 4);
    return (sz >= 24U && sz <= 48U) ? sz : 48U;
}

void win32_get_clip_rect(int out[4]) {
    if (g_cursor_clipped) { memcpy(out, g_clip_rect, sizeof(g_clip_rect)); return; }
    out[0] = out[1] = 0; out[2] = 1920; out[3] = 1080;
}

uint32_t win32_get_raw_input_data(uint64_t hraw, uint32_t cmd, uint64_t pdata, uint64_t pcb_va) {
    if (!pcb_va) return (uint32_t)-1;
    uint32_t idx = (uint32_t)(hraw - 0x7A0000ULL);
    if (hraw < 0x7A0000ULL || idx >= (uint32_t)WIN32_MSG_Q_SIZE) return (uint32_t)-1;
    uint32_t need = (cmd == 0x10000005U /* RID_HEADER */) ? 24U : raw_rec_size(g_raw_ring[idx]);
    if (!pdata) { W32(pcb_va, need); return 0; }
    uint32_t cap = R32(pcb_va);
    if (cap < need) { W32(pcb_va, need); return (uint32_t)-1; }
    memcpy((void *)(uintptr_t)pdata, g_raw_ring[idx], need);
    /* Remove from buffered queue so a follow-up GetRawInputBuffer does not double-deliver. */
    if (cmd == 0x10000003U /* RID_INPUT */ && g_raw_buf_head != g_raw_buf_tail) {
        int r = g_raw_buf_head, w = g_raw_buf_head;
        while (r != g_raw_buf_tail) {
            if (g_raw_buf_hraw[r] != hraw) {
                if (w != r) {
                    memcpy(g_raw_buf_q[w], g_raw_buf_q[r], 48);
                    g_raw_buf_hraw[w] = g_raw_buf_hraw[r];
                }
                w = (w + 1) & WIN32_MSG_Q_MASK;
            }
            r = (r + 1) & WIN32_MSG_Q_MASK;
        }
        g_raw_buf_tail = w;
    }
    W32(pcb_va, need);
    return need;
}

static void pump_sdl_to_msgq(void);

static uint64_t push_raw_record(const uint8_t *rec, uint32_t sz) {
    uint32_t seq = g_raw_seq++;
    uint32_t idx = seq & (uint32_t)WIN32_MSG_Q_MASK;
    uint64_t hraw = 0x7A0000ULL + idx;
    memset(g_raw_ring[idx], 0, 48);
    memcpy(g_raw_ring[idx], rec, sz);
    int next = (g_raw_buf_tail + 1) & WIN32_MSG_Q_MASK;
    if (next == g_raw_buf_head) g_raw_buf_head = (g_raw_buf_head + 1) & WIN32_MSG_Q_MASK;
    memset(g_raw_buf_q[g_raw_buf_tail], 0, 48);
    memcpy(g_raw_buf_q[g_raw_buf_tail], rec, sz);
    g_raw_buf_hraw[g_raw_buf_tail] = hraw;
    g_raw_buf_tail = next;
    return hraw;
}

static uint64_t push_raw_mouse(int dx, int dy, uint16_t btn_flags, uint16_t btn_data) {
    uint8_t p[48];
    memset(p, 0, sizeof(p));
    uint32_t dwType = 0, dwSize = 48;
    uint64_t hDev = 0x10001ULL;
    memcpy(p + 0,  &dwType, 4);
    memcpy(p + 4,  &dwSize, 4);
    memcpy(p + 8,  &hDev, 8);
    memcpy(p + 28, &btn_flags, 2);
    memcpy(p + 30, &btn_data, 2);
    int32_t lx = dx, ly = dy;
    memcpy(p + 36, &lx, 4);
    memcpy(p + 40, &ly, 4);
    return push_raw_record(p, 48U);
}

static uint64_t push_raw_keyboard(uint16_t vk, uint16_t vsc, int ext, int dn, uint32_t wm) {
    uint8_t p[40];
    memset(p, 0, sizeof(p));
    uint32_t dwType = 1 /* RIM_TYPEKEYBOARD */, dwSize = 40;
    uint64_t hDev = 0x10002ULL;
    uint16_t flags = (uint16_t)((dn ? 0U : 1U /* RI_KEY_BREAK */) | (ext ? 2U /* RI_KEY_E0 */ : 0U));
    memcpy(p + 0,  &dwType, 4);
    memcpy(p + 4,  &dwSize, 4);
    memcpy(p + 8,  &hDev, 8);
    memcpy(p + 24, &vsc, 2);
    memcpy(p + 26, &flags, 2);
    memcpy(p + 30, &vk, 2);
    memcpy(p + 32, &wm, 4);
    return push_raw_record(p, 40U);
}

uint32_t win32_get_raw_input_buffer(uint64_t pdata, uint64_t pcb_va, uint32_t hdr_sz) {
    (void)hdr_sz;
    pump_sdl_to_msgq();
    if (!pcb_va) return (uint32_t)-1;
    if (!pdata) {
        W32(pcb_va, (g_raw_buf_head != g_raw_buf_tail) ? raw_rec_size(g_raw_buf_q[g_raw_buf_head]) : 0U);
        return 0;
    }
    if (g_raw_buf_head == g_raw_buf_tail) return 0;
    uint32_t cap = R32(pcb_va);
    uint32_t first_sz = raw_rec_size(g_raw_buf_q[g_raw_buf_head]);
    if (cap < first_sz) {
        W32(pcb_va, first_sz);
        return (uint32_t)-1;
    }
    uint32_t count = 0;
    uint32_t off = 0;
    while (g_raw_buf_head != g_raw_buf_tail) {
        uint32_t sz = raw_rec_size(g_raw_buf_q[g_raw_buf_head]);
        if (off + sz > cap) break;
        memcpy((void *)(uintptr_t)(pdata + off), g_raw_buf_q[g_raw_buf_head], sz);
        g_raw_buf_head = (g_raw_buf_head + 1) & WIN32_MSG_Q_MASK;
        off += sz;
        count++;
    }
    /* Remove matching WM_INPUT entries from msg queue to avoid double delivery. */
    if (count > 0 && g_msg_head != g_msg_tail) {
        int r = g_msg_head, w = g_msg_head;
        while (r != g_msg_tail) {
            if (g_msg_q[r].wm != 0x00FF) {
                if (w != r) g_msg_q[w] = g_msg_q[r];
                w = (w + 1) & WIN32_MSG_Q_MASK;
            }
            r = (r + 1) & WIN32_MSG_Q_MASK;
        }
        g_msg_tail = w;
    }
    return count;
}

static int io_log_enabled(void) {
    static int cached = -1;
    if (cached < 0) cached = (getenv("ELF64_IO_LOG") != NULL) ? 1 : 0;
    return cached;
}

uint64_t win32_primary_hwnd(void) {
    if (g_primary_hwnd >= 0x1000 && g_primary_hwnd < 0x1000 + 64 && g_hwnds[g_primary_hwnd - 0x1000])
        return g_primary_hwnd;
    for (int i = 63; i >= 0; i--) {
        if (g_hwnds[i]) return (uint64_t)(0x1000 + i);
    }
    return 0x1000ULL;
}
SDL_Window *win32_hwnd_to_sdl(uint64_t hwnd) {
    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64) return NULL;
    WinHwndObj *o = g_hwnds[hwnd - 0x1000];
    return o ? o->sdl : NULL;
}
uint64_t win32_get_wndproc(uint64_t hwnd) {
    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64) return 0;
    return g_hwnds[hwnd - 0x1000] ? g_hwnds[hwnd - 0x1000]->wndproc : 0;
}
uint64_t win32_set_wndproc(uint64_t hwnd, uint64_t fn) {
    if (hwnd < 0x1000 || hwnd >= 0x1000 + 64 || !g_hwnds[hwnd - 0x1000]) return 0;
    uint64_t prev = g_hwnds[hwnd - 0x1000]->wndproc;
    g_hwnds[hwnd - 0x1000]->wndproc = fn;
    if (io_log_enabled())
        fprintf(stderr, "[io] SetWndProc hwnd=0x%llx prev=0x%llx new=0x%llx\n",
                (unsigned long long)hwnd, (unsigned long long)prev, (unsigned long long)fn);
    return prev;
}
int  win32_vk_is_down(int vk) { return (vk >= 0 && vk < 256) ? (int)g_vk_down[vk] : 0; }
void win32_get_mouse_xy(int *x, int *y) { if (x) *x = g_mouse_x; if (y) *y = g_mouse_y; }

/* Bidirectional VK <-> Windows PS/2 Set-1 scancode table (ext=1 sets WM_KEYDOWN bit 24). */
static const struct { SDL_Scancode sdl; uint8_t vk; uint8_t vsc; uint8_t ext; } g_keymap[] = {
    {SDL_SCANCODE_ESCAPE, 0x1B, 0x01, 0}, {SDL_SCANCODE_1, '1', 0x02, 0}, {SDL_SCANCODE_2, '2', 0x03, 0},
    {SDL_SCANCODE_3, '3', 0x04, 0}, {SDL_SCANCODE_4, '4', 0x05, 0}, {SDL_SCANCODE_5, '5', 0x06, 0},
    {SDL_SCANCODE_6, '6', 0x07, 0}, {SDL_SCANCODE_7, '7', 0x08, 0}, {SDL_SCANCODE_8, '8', 0x09, 0},
    {SDL_SCANCODE_9, '9', 0x0A, 0}, {SDL_SCANCODE_0, '0', 0x0B, 0}, {SDL_SCANCODE_MINUS, 0xBD, 0x0C, 0},
    {SDL_SCANCODE_EQUALS, 0xBB, 0x0D, 0}, {SDL_SCANCODE_BACKSPACE, 0x08, 0x0E, 0},
    {SDL_SCANCODE_TAB, 0x09, 0x0F, 0}, {SDL_SCANCODE_Q, 'Q', 0x10, 0}, {SDL_SCANCODE_W, 'W', 0x11, 0},
    {SDL_SCANCODE_E, 'E', 0x12, 0}, {SDL_SCANCODE_R, 'R', 0x13, 0}, {SDL_SCANCODE_T, 'T', 0x14, 0},
    {SDL_SCANCODE_Y, 'Y', 0x15, 0}, {SDL_SCANCODE_U, 'U', 0x16, 0}, {SDL_SCANCODE_I, 'I', 0x17, 0},
    {SDL_SCANCODE_O, 'O', 0x18, 0}, {SDL_SCANCODE_P, 'P', 0x19, 0}, {SDL_SCANCODE_LEFTBRACKET, 0xDB, 0x1A, 0},
    {SDL_SCANCODE_RIGHTBRACKET, 0xDD, 0x1B, 0}, {SDL_SCANCODE_RETURN, 0x0D, 0x1C, 0},
    {SDL_SCANCODE_KP_ENTER, 0x0D, 0x1C, 1},
    {SDL_SCANCODE_LCTRL, 0x11, 0x1D, 0}, {SDL_SCANCODE_A, 'A', 0x1E, 0}, {SDL_SCANCODE_S, 'S', 0x1F, 0},
    {SDL_SCANCODE_D, 'D', 0x20, 0}, {SDL_SCANCODE_F, 'F', 0x21, 0}, {SDL_SCANCODE_G, 'G', 0x22, 0},
    {SDL_SCANCODE_H, 'H', 0x23, 0}, {SDL_SCANCODE_J, 'J', 0x24, 0}, {SDL_SCANCODE_K, 'K', 0x25, 0},
    {SDL_SCANCODE_L, 'L', 0x26, 0}, {SDL_SCANCODE_SEMICOLON, 0xBA, 0x27, 0},
    {SDL_SCANCODE_APOSTROPHE, 0xDE, 0x28, 0}, {SDL_SCANCODE_GRAVE, 0xC0, 0x29, 0},
    {SDL_SCANCODE_LSHIFT, 0x10, 0x2A, 0}, {SDL_SCANCODE_BACKSLASH, 0xDC, 0x2B, 0},
    {SDL_SCANCODE_Z, 'Z', 0x2C, 0}, {SDL_SCANCODE_X, 'X', 0x2D, 0}, {SDL_SCANCODE_C, 'C', 0x2E, 0},
    {SDL_SCANCODE_V, 'V', 0x2F, 0}, {SDL_SCANCODE_B, 'B', 0x30, 0}, {SDL_SCANCODE_N, 'N', 0x31, 0},
    {SDL_SCANCODE_M, 'M', 0x32, 0}, {SDL_SCANCODE_COMMA, 0xBC, 0x33, 0}, {SDL_SCANCODE_PERIOD, 0xBE, 0x34, 0},
    {SDL_SCANCODE_SLASH, 0xBF, 0x35, 0}, {SDL_SCANCODE_RSHIFT, 0x10, 0x36, 0},
    {SDL_SCANCODE_LALT, 0x12, 0x38, 0}, {SDL_SCANCODE_SPACE, 0x20, 0x39, 0},
    {SDL_SCANCODE_CAPSLOCK, 0x14, 0x3A, 0},
    {SDL_SCANCODE_F1, 0x70, 0x3B, 0}, {SDL_SCANCODE_F2, 0x71, 0x3C, 0}, {SDL_SCANCODE_F3, 0x72, 0x3D, 0},
    {SDL_SCANCODE_F4, 0x73, 0x3E, 0}, {SDL_SCANCODE_F5, 0x74, 0x3F, 0}, {SDL_SCANCODE_F6, 0x75, 0x40, 0},
    {SDL_SCANCODE_F7, 0x76, 0x41, 0}, {SDL_SCANCODE_F8, 0x77, 0x42, 0}, {SDL_SCANCODE_F9, 0x78, 0x43, 0},
    {SDL_SCANCODE_F10, 0x79, 0x44, 0}, {SDL_SCANCODE_F11, 0x7A, 0x57, 0}, {SDL_SCANCODE_F12, 0x7B, 0x58, 0},
    {SDL_SCANCODE_HOME, 0x24, 0x47, 1}, {SDL_SCANCODE_UP, 0x26, 0x48, 1},
    {SDL_SCANCODE_PAGEUP, 0x21, 0x49, 1}, {SDL_SCANCODE_LEFT, 0x25, 0x4B, 1},
    {SDL_SCANCODE_RIGHT, 0x27, 0x4D, 1}, {SDL_SCANCODE_END, 0x23, 0x4F, 1},
    {SDL_SCANCODE_DOWN, 0x28, 0x50, 1}, {SDL_SCANCODE_PAGEDOWN, 0x22, 0x51, 1},
    {SDL_SCANCODE_INSERT, 0x2D, 0x52, 1}, {SDL_SCANCODE_DELETE, 0x2E, 0x53, 1},
    {SDL_SCANCODE_RCTRL, 0x11, 0x1D, 1}, {SDL_SCANCODE_RALT, 0x12, 0x38, 1},
};

uint32_t win32_map_virtual_key(uint32_t code, uint32_t map_type) {
    size_t n = sizeof(g_keymap) / sizeof(g_keymap[0]);
    if (map_type == 0 || map_type == 4) { /* MAPVK_VK_TO_VSC(_EX) */
        for (size_t i = 0; i < n; i++) if (g_keymap[i].vk == code) return g_keymap[i].vsc;
    } else if (map_type == 1 || map_type == 3) { /* MAPVK_VSC_TO_VK(_EX) */
        for (size_t i = 0; i < n; i++) if (g_keymap[i].vsc == (code & 0xFF)) return g_keymap[i].vk;
    } else if (map_type == 2) { /* MAPVK_VK_TO_CHAR */
        if ((code >= 'A' && code <= 'Z') || (code >= '0' && code <= '9') || code == ' ') return code;
    }
    return 0;
}

static void sdl_key_to_vk_vsc(SDL_Keysym ks, int *out_vk, int *out_vsc, int *out_ext) {
    *out_ext = 0;
    size_t n = sizeof(g_keymap) / sizeof(g_keymap[0]);
    for (size_t i = 0; i < n; i++) {
        if (g_keymap[i].sdl == ks.scancode) {
            *out_vk = g_keymap[i].vk; *out_vsc = g_keymap[i].vsc; *out_ext = g_keymap[i].ext;
            return;
        }
    }
    if (ks.sym >= 'a' && ks.sym <= 'z') { *out_vk = (int)(ks.sym - 'a' + 'A'); *out_vsc = (int)win32_map_virtual_key((uint32_t)*out_vk, 0); return; }
    if (ks.sym >= '0' && ks.sym <= '9') { *out_vk = (int)ks.sym; *out_vsc = (int)win32_map_virtual_key((uint32_t)*out_vk, 0); return; }
    *out_vk = 0; *out_vsc = 0;
}

static void msg_push(uint64_t hwnd, uint32_t wm, uint64_t wp, uint64_t lp) {
    int next = (g_msg_tail + 1) & WIN32_MSG_Q_MASK;
    if (next == g_msg_head) g_msg_head = (g_msg_head + 1) & WIN32_MSG_Q_MASK;
    int ox = 0, oy = 0;
    win32_get_hwnd_pos(hwnd ? hwnd : win32_primary_hwnd(), &ox, &oy);
    g_msg_q[g_msg_tail] = (WinQueuedMsg){ hwnd, wm, wp, lp, ox + g_mouse_x, oy + g_mouse_y };
    g_msg_tail = next;
}

static uint64_t hwnd_for_sdl_id(Uint32 win_id) {
    for (int i = 0; i < 64; i++) {
        if (g_hwnds[i] && g_hwnds[i]->sdl && SDL_GetWindowID(g_hwnds[i]->sdl) == win_id)
            return (uint64_t)(0x1000 + i);
    }
    return win32_primary_hwnd();
}

static void register_class_common(CPU64 *c, int wide) {
    /* Both WNDCLASS and WNDCLASSEX have lpfnWndProc at +8 and lpszClassName at +64 on Win64. */
    if (c->rcx) {
        uint64_t wp = R64(c->rcx + 8);
        uint64_t cn_va = R64(c->rcx + 64);
        char cname[64] = {0};
        if (cn_va > 0xFFFFULL) {
            if (wide) win32_w16_to_u8((const uint16_t *)(uintptr_t)cn_va, cname, sizeof(cname));
            else      snprintf(cname, sizeof(cname), "%s", (const char *)(uintptr_t)cn_va);
        }
        if (wp) {
            g_last_class_wndproc = wp;
            if (cname[0]) {
                int slot = -1;
                for (int i = 0; i < g_wndclass_count; i++) {
                    if (strcasecmp(g_wndclasses[i].name, cname) == 0) { slot = i; break; }
                }
                if (slot < 0 && g_wndclass_count < 32) slot = g_wndclass_count++;
                if (slot >= 0) {
                    snprintf(g_wndclasses[slot].name, sizeof(g_wndclasses[slot].name), "%s", cname);
                    g_wndclasses[slot].wndproc = wp;
                }
            }
            if (io_log_enabled())
                fprintf(stderr, "[io] RegisterClass(%s) wp=0x%llx\n", cname, (unsigned long long)wp);
        }
    }
    c->rax = 0xC001;
}
static void w_RegisterClassA(CPU64 *c, void *ud) { (void)ud; register_class_common(c, 0); }
static void w_RegisterClassW(CPU64 *c, void *ud) { (void)ud; register_class_common(c, 1); }

static uint64_t lookup_class_wndproc(const char *cname) {
    if (cname && cname[0]) {
        for (int i = 0; i < g_wndclass_count; i++) {
            if (strcasecmp(g_wndclasses[i].name, cname) == 0) return g_wndclasses[i].wndproc;
        }
    }
    return g_last_class_wndproc;
}

static void create_window_common(CPU64 *c, const char *cls_name, const char *title) {
    uint32_t style = (uint32_t)c->r9;
    int raw_x = (int)win64_arg_i(c, 4);
    int raw_y = (int)win64_arg_i(c, 5);
    int raw_w = (int)win64_arg_i(c, 6);
    int raw_h = (int)win64_arg_i(c, 7);
    uint64_t parent = win64_arg_i(c, 8);
    int is_helper = (g_primary_hwnd != 0) &&
                    ((raw_w <= 1 && raw_h <= 1) || (style & 0x48000000U /* WS_CHILD | WS_DISABLED */) ||
                     parent != 0 || (cls_name && strcasecmp(cls_name, "shaderdx8") == 0));
    int w = (raw_w > 0 && raw_w <= 8192) ? raw_w : (is_helper ? 1 : 1280);
    int h = (raw_h > 0 && raw_h <= 8192) ? raw_h : (is_helper ? 1 : 720);
    SDL_Window *win = NULL;
    int borderless = (style & 0x00C00000U) == 0;
    if (!is_helper) {
        SDL_SetHint(SDL_HINT_VIDEO_MAC_FULLSCREEN_SPACES, "0");
        if (!SDL_WasInit(SDL_INIT_VIDEO)) SDL_Init(SDL_INIT_VIDEO);
        uint32_t flags = SDL_WINDOW_METAL | ((style & 0x10000000U) ? 0 : SDL_WINDOW_HIDDEN)
                       | (borderless ? SDL_WINDOW_BORDERLESS : 0);
        win = SDL_CreateWindow((title && *title) ? title : "x64-mac-recomp",
                               SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                               w, h, flags);
        if (!win) { c->rax = 0; return; }
    }
    WinHwndObj *o = (WinHwndObj *)calloc(1, sizeof(WinHwndObj));
    o->sdl = win;
    o->x = (raw_x != (int)0x80000000U && raw_x >= -4096 && raw_x <= 8192) ? raw_x : 0;
    o->y = (raw_y != (int)0x80000000U && raw_y >= -4096 && raw_y <= 8192) ? raw_y : 0;
    o->w = w; o->h = h; o->borderless = borderless; o->style = style; o->wndproc = lookup_class_wndproc(cls_name);
    for (int i = 0; i < 64; i++) {
        if (!g_hwnds[i]) {
            g_hwnds[i] = o;
            uint64_t hwnd = (uint64_t)(0x1000 + i);
            if (!is_helper && w >= 320 && h >= 200) g_primary_hwnd = hwnd;
            if (io_log_enabled())
                fprintf(stderr, "[io] CreateWindow hwnd=0x%llx cls='%s' title='%s' %dx%d helper=%d wp=0x%llx\n",
                        (unsigned long long)hwnd, cls_name ? cls_name : "", title ? title : "",
                        w, h, is_helper, (unsigned long long)o->wndproc);
            c->rax = hwnd;
            return;
        }
    }
    if (win) SDL_DestroyWindow(win);
    free(o); c->rax = 0;
}
static void w_CreateWindowExA(CPU64 *c, void *ud) {
    (void)ud;
    const char *cls = (c->rdx > 0xFFFFULL) ? (const char *)(uintptr_t)c->rdx : "";
    create_window_common(c, cls, c->r8 ? (const char *)(uintptr_t)c->r8 : "");
}
static void w_CreateWindowExW(CPU64 *c, void *ud) {
    (void)ud;
    char cls[64] = {0}, title[256] = {0};
    if (c->rdx > 0xFFFFULL) win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, cls, sizeof(cls));
    if (c->r8) win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r8, title, sizeof(title));
    create_window_common(c, cls, title);
}
static void w_ShowWindow(CPU64 *c, void *ud) {
    (void)ud;
    SDL_Window *w = win32_hwnd_to_sdl(c->rcx);
    int cmd = (int)c->rdx;
    if (io_log_enabled())
        fprintf(stderr, "[io] ShowWindow hwnd=0x%llx cmd=%d\n", (unsigned long long)c->rcx, cmd);
    if (w && !getenv("ELF64_HEADLESS")) {
        if (cmd == 0) {
            SDL_HideWindow(w);
        } else {
            int was_hidden = (SDL_GetWindowFlags(w) & SDL_WINDOW_HIDDEN) != 0;
            if (cmd == 3 /* SW_MAXIMIZE */) {
                SDL_MaximizeWindow(w);
                win32_sync_drawable_size_ex(c->rcx, 0);
                int aw = 0, ah = 0;
                win32_get_hwnd_size(c->rcx, &aw, &ah);
                win32_send_size_sync(c, c->rcx, aw, ah);
            } else if (was_hidden) {
                SDL_ShowWindow(w);
                SDL_RaiseWindow(w);
                g_primary_hwnd = c->rcx;
                msg_push(c->rcx, 0x001C /* WM_ACTIVATEAPP */, 1, 0);
                msg_push(c->rcx, 0x0006 /* WM_ACTIVATE */, 1, 0);
                msg_push(c->rcx, 0x0007 /* WM_SETFOCUS */, 0, 0);
            }
        }
    }
    c->rax = 1;
}
static void w_DestroyWindow(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= 0x1000 && c->rcx < 0x1000 + 64 && g_hwnds[c->rcx - 0x1000]) {
        WinHwndObj *o = g_hwnds[c->rcx - 0x1000];
        if (o->sdl) SDL_DestroyWindow(o->sdl);
        free(o);
        g_hwnds[c->rcx - 0x1000] = NULL;
    }
    c->rax = 1;
}
static void w_GetClientRect(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    int w = 1280, h = 720;
    win32_get_hwnd_size(c->rcx, &w, &h);
    W32(c->rdx + 0, 0); W32(c->rdx + 4, 0);
    W32(c->rdx + 8, (uint32_t)w); W32(c->rdx + 12, (uint32_t)h);
    c->rax = 1;
}

static uint64_t mouse_mk_flags(void) {
    uint64_t f = 0;
    if (g_vk_down[0x01]) f |= 0x0001; /* MK_LBUTTON */
    if (g_vk_down[0x02]) f |= 0x0002; /* MK_RBUTTON */
    if (g_vk_down[0x10]) f |= 0x0004; /* MK_SHIFT */
    if (g_vk_down[0x11]) f |= 0x0008; /* MK_CONTROL */
    if (g_vk_down[0x04]) f |= 0x0010; /* MK_MBUTTON */
    return f;
}

static int pointer_any_btn(void) {
    return g_vk_down[0x01] || g_vk_down[0x02] || g_vk_down[0x04] || g_xbtn_down[0] || g_xbtn_down[1];
}

static uint64_t pointer_wparam(void) {
    uint32_t f = 0x0002U /* POINTER_MESSAGE_FLAG_INRANGE */;
    if (g_vk_down[0x01]) f |= 0x0014U; /* INCONTACT | FIRSTBUTTON */
    if (g_vk_down[0x02]) f |= 0x0024U; /* INCONTACT | SECONDBUTTON */
    if (g_vk_down[0x04]) f |= 0x0044U; /* INCONTACT | THIRDBUTTON */
    if (g_xbtn_down[0])  f |= 0x0084U; /* INCONTACT | FOURTHBUTTON */
    if (g_xbtn_down[1])  f |= 0x0104U; /* INCONTACT | FIFTHBUTTON */
    return 1ULL | ((uint64_t)f << 16);
}

static uint64_t pointer_screen_lp(uint64_t hwnd) {
    int ox = 0, oy = 0;
    win32_get_hwnd_pos(hwnd ? hwnd : win32_primary_hwnd(), &ox, &oy);
    return ((uint64_t)(uint16_t)(oy + g_mouse_y) << 16) | (uint16_t)(ox + g_mouse_x);
}

static uint64_t win32_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static void w_SetTimer(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hwnd   = c->rcx ? c->rcx : win32_primary_hwnd();
    uint64_t id     = c->rdx ? c->rdx : (g_next_timer_id++);
    uint32_t elapse = (uint32_t)c->r8;
    uint64_t cb     = c->r9;
    uint64_t now    = win32_now_ms();
    int slot = -1;
    for (int i = 0; i < 32; i++) {
        if (g_timers[i].active && g_timers[i].hwnd == hwnd && g_timers[i].id == id) { slot = i; break; }
        if (slot < 0 && !g_timers[i].active) slot = i;
    }
    if (slot >= 0) {
        g_timers[slot] = (WinTimerObj){ hwnd, id, elapse, now + elapse, cb, 1 };
    }
    if (io_log_enabled())
        fprintf(stderr, "[io] SetTimer hwnd=0x%llx id=%llu elapse=%u\n",
                (unsigned long long)hwnd, (unsigned long long)id, elapse);
    c->rax = id;
}

static void w_KillTimer(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hwnd = c->rcx ? c->rcx : win32_primary_hwnd();
    uint64_t id   = c->rdx;
    for (int i = 0; i < 32; i++) {
        if (g_timers[i].active && g_timers[i].hwnd == hwnd && g_timers[i].id == id)
            g_timers[i].active = 0;
    }
    c->rax = 1;
}

static void pump_timers_to_msgq(void) {
    uint64_t now = win32_now_ms();
    for (int i = 0; i < 32; i++) {
        if (g_timers[i].active && now >= g_timers[i].next_fire_ms) {
            msg_push(g_timers[i].hwnd, 0x0113 /* WM_TIMER */, g_timers[i].id, g_timers[i].cb);
            uint32_t step = g_timers[i].elapse_ms > 0 ? g_timers[i].elapse_ms : 10U;
            g_timers[i].next_fire_ms = now + step;
        }
    }
}

static volatile uint32_t g_script_frame = 0;

void win32_script_input_tick(uint32_t frame) {
    __atomic_store_n(&g_script_frame, frame, __ATOMIC_RELEASE);
}

/* Test hook: ELF64_CONTROL_FILE names a file that a test driver appends commands to, one per line:
 * move X Y | look DX DY | down [BTN] | up [BTN] | click X Y | keydown VK | keyup VK | dump PATH | quit */
static char g_ctl_dump[1024];
static char g_ctl_frame[1024];
static atomic_int g_ctl_dump_ready, g_ctl_frame_ready, g_ctl_quit;
const char *win32_control_take_frame(void) {
    return atomic_exchange(&g_ctl_frame_ready, 0) ? g_ctl_frame : NULL;
}
const char *win32_control_take_dump(void) {
    return atomic_exchange(&g_ctl_dump_ready, 0) ? g_ctl_dump : NULL;
}
int win32_control_quit(void) { return atomic_load(&g_ctl_quit); }

static uint16_t control_vk_to_scan(int vk) {
    static const char letters[] = "\x1e\x30\x2e\x20\x12\x21\x22\x23\x17\x24\x25\x26\x32\x31\x18\x19\x10\x13\x1f\x14\x16\x2f\x11\x2d\x15\x2c";
    if (vk >= 'A' && vk <= 'Z') return (uint8_t)letters[vk - 'A'];
    if (vk >= '1' && vk <= '9') return (uint16_t)(vk - '1' + 2);
    if (vk >= 0x70 && vk <= 0x79) return (uint16_t)(vk - 0x70 + 0x3B); /* F1-F10 */
    switch (vk) {
        case '0': return 0x0B; case 0x08: return 0x0E; case 0x09: return 0x0F; case 0x0D: return 0x1C;
        case 0x10: case 0xA0: return 0x2A; case 0x11: case 0xA2: return 0x1D; case 0x1B: return 0x01;
        case 0x20: return 0x39; default: return 0;
    }
}
static void mouse_post_move(uint64_t h) {
    msg_push(h, 0x0245 /* WM_POINTERUPDATE */, pointer_wparam(), pointer_screen_lp(h));
    msg_push(h, 0x0200 /* WM_MOUSEMOVE */, mouse_mk_flags(), ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x);
}
static void control_move(uint64_t h, int x, int y) {
    int dx = x - g_mouse_x, dy = y - g_mouse_y;
    g_mouse_x = x; g_mouse_y = y;
    mouse_clamp();
    if (g_raw_mouse_reg && (dx || dy)) msg_push(h, 0x00FF, 0, push_raw_mouse(dx, dy, 0, 0));
    mouse_post_move(h);
}
static void control_button(uint64_t h, int right, int dn) {
    g_vk_down[right ? 0x02 : 0x01] = (uint8_t)dn;
    if (g_raw_mouse_reg) msg_push(h, 0x00FF, 0, push_raw_mouse(0, 0, (uint16_t)((dn ? 1 : 2) << (right ? 2 : 0)), 0));
    uint64_t lp = ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x;
    msg_push(h, dn ? 0x0246U : 0x0247U, pointer_wparam(), pointer_screen_lp(h));
    msg_push(h, (dn ? 0x0201U : 0x0202U) + (right ? 3U : 0U), mouse_mk_flags(), lp);
}
static void control_wheel(uint64_t h, int notches) {
    uint16_t delta = (uint16_t)(int16_t)(notches * 120);
    if (g_raw_mouse_reg) msg_push(h, 0x00FF, 0, push_raw_mouse(0, 0, 0x0400 /* RI_MOUSE_WHEEL */, delta));
    msg_push(h, 0x024E /* WM_POINTERWHEEL */, 1ULL | ((uint64_t)delta << 16), pointer_screen_lp(h));
    msg_push(h, 0x020A /* WM_MOUSEWHEEL */, mouse_mk_flags() | ((uint64_t)delta << 16), pointer_screen_lp(h));
}
static void control_key(uint64_t h, int vk, int dn) {
    if (vk <= 0 || vk >= 256) return;
    uint16_t sc = control_vk_to_scan(vk);
    uint32_t wm = dn ? 0x0100U : 0x0101U;
    g_vk_down[vk] = (uint8_t)dn;
    if (g_raw_kbd_reg) msg_push(h, 0x00FF, 0, push_raw_keyboard((uint16_t)vk, sc, 0, dn, wm));
    msg_push(h, wm, (uint64_t)vk, 1ULL | ((uint64_t)sc << 16) | (dn ? 0ULL : (3ULL << 30)));
}
static void win32_control_file_drain(void) {
    static const char *path;
    static int init, clicking;
    static long pos;
    static uint32_t next_at;
    if (!init) { init = 1; path = getenv("ELF64_CONTROL_FILE"); }
    if (!path || !*path) return;
    uint32_t frame = __atomic_load_n(&g_script_frame, __ATOMIC_ACQUIRE);
    if (frame < next_at) return;
    uint64_t h = win32_primary_hwnd();
    if (clicking == 1) { control_button(h, 0, 1); clicking = 2; next_at = frame + 6; return; }
    if (clicking == 2) { control_button(h, 0, 0); clicking = 0; next_at = frame + 2; return; }
    FILE *f = fopen(path, "r");
    if (!f) return;
    fseek(f, pos, SEEK_SET);
    char ln[1100], op[16];
    int a = 0, b = 0;
    if (fgets(ln, sizeof(ln), f) && strchr(ln, '\n')) { /* one command per call, complete lines only */
        pos = ftell(f);
        ln[strcspn(ln, "\n")] = 0;
        if (sscanf(ln, "%15s %i %i", op, &a, &b) >= 1) {
            if (strcmp(op, "move") == 0) control_move(h, a, b);
            else if (strcmp(op, "look") == 0) { if (g_raw_mouse_reg) msg_push(h, 0x00FF, 0, push_raw_mouse(a, b, 0, 0)); }
            else if (strcmp(op, "click") == 0) { control_move(h, a, b); clicking = 1; next_at = frame + 10; }
            else if (strcmp(op, "down") == 0) control_button(h, a, 1);
            else if (strcmp(op, "up") == 0) control_button(h, a, 0);
            else if (strcmp(op, "wheel") == 0) control_wheel(h, a);
            else if (strcmp(op, "keydown") == 0) control_key(h, a, 1);
            else if (strcmp(op, "keyup") == 0) control_key(h, a, 0);
            else if (strcmp(op, "quit") == 0) atomic_store(&g_ctl_quit, 1);
            else if (strcmp(op, "dump") == 0 && strlen(ln) > 5) {
                snprintf(g_ctl_dump, sizeof(g_ctl_dump), "%s", ln + 5);
                atomic_store(&g_ctl_dump_ready, 1);
            } else if (strcmp(op, "frame") == 0 && strlen(ln) > 6) {
                snprintf(g_ctl_frame, sizeof(g_ctl_frame), "%s", ln + 6);
                atomic_store(&g_ctl_frame_ready, 1);
            }
        }
    }
    fclose(f);
}

static void win32_script_input_drain(void) {
    win32_control_file_drain();
    static int parsed = 0;
    static struct { uint32_t f; int kind, a, b, done; } evs[64];
    static int nevs = 0;
    if (!parsed) {
        parsed = 1;
        const char *spec = getenv("ELF64_INPUT_SCRIPT");
        if (spec && *spec) {
            char buf[1024];
            snprintf(buf, sizeof(buf), "%s", spec);
            for (char *sv = NULL, *tok = strtok_r(buf, ",", &sv); tok && nevs < 60; tok = strtok_r(NULL, ",", &sv)) {
                unsigned f = 0; int x = 0, y = 0; char op[16] = {0};
                if (sscanf(tok, "%u:%15[^:]:%d:%d", &f, op, &x, &y) >= 3) {
                    if (strcmp(op, "move") == 0) {
                        evs[nevs++] = (typeof(evs[0])){ f, 0, x, y, 0 };
                    } else if (strcmp(op, "click") == 0) {
                        evs[nevs++] = (typeof(evs[0])){ f, 0, x, y, 0 };
                        evs[nevs++] = (typeof(evs[0])){ f + 3, 1, 1, 0, 0 };
                        evs[nevs++] = (typeof(evs[0])){ f + 8, 1, 0, 0, 0 };
                    } else if (strcmp(op, "key") == 0) {
                        evs[nevs++] = (typeof(evs[0])){ f, 2, x, 1, 0 };
                        evs[nevs++] = (typeof(evs[0])){ f + 4, 2, x, 0, 0 };
                    }
                }
            }
        }
    }
    if (!nevs) return;
    uint32_t frame = __atomic_load_n(&g_script_frame, __ATOMIC_ACQUIRE);
    uint64_t h = win32_primary_hwnd();
    for (int i = 0; i < nevs; i++) {
        if (evs[i].done || evs[i].f > frame) continue;
        evs[i].done = 1;
        if (evs[i].kind == 0) {
            int dx = evs[i].a - g_mouse_x, dy = evs[i].b - g_mouse_y;
            g_mouse_x = evs[i].a; g_mouse_y = evs[i].b;
            mouse_clamp();
            if (g_raw_mouse_reg && (dx || dy)) msg_push(h, 0x00FF, 0, push_raw_mouse(dx, dy, 0, 0));
            uint64_t lp = ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x;
            msg_push(h, 0x0245, pointer_wparam(), pointer_screen_lp(h));
            msg_push(h, 0x0200, mouse_mk_flags(), lp);
        } else if (evs[i].kind == 1) {
            int dn = evs[i].a;
            g_vk_down[0x01] = (uint8_t)dn;
            if (g_raw_mouse_reg) msg_push(h, 0x00FF, 0, push_raw_mouse(0, 0, dn ? 0x0001 : 0x0002, 0));
            uint64_t lp = ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x;
            msg_push(h, dn ? 0x0246U : 0x0247U, pointer_wparam(), pointer_screen_lp(h));
            msg_push(h, dn ? 0x0201U : 0x0202U, mouse_mk_flags(), lp);
        } else if (evs[i].kind == 2) {
            int vk = evs[i].a, dn = evs[i].b;
            if (vk > 0 && vk < 256) g_vk_down[vk] = (uint8_t)dn;
            uint32_t wm = dn ? 0x0100U : 0x0101U;
            if (g_raw_kbd_reg) msg_push(h, 0x00FF, 0, push_raw_keyboard((uint16_t)vk, 0, 0, dn, wm));
            msg_push(h, wm, (uint64_t)vk, 1ULL | (dn ? 0ULL : (3ULL << 30)));
        }
    }
}

static void pump_sdl_to_msgq(void) {
    win32_script_input_drain();
    pump_timers_to_msgq();
    SDL_Event ev;
    while (SDL_PollEvent(&ev)) {
        if (ev.type == SDL_QUIT) {
            SDL_SetRelativeMouseMode(SDL_FALSE);
            msg_push(win32_primary_hwnd(), 0x0012 /* WM_QUIT */, 0, 0);
        } else if (ev.type == SDL_MOUSEMOTION) {
            uint64_t h = hwnd_for_sdl_id(ev.motion.windowID);
            int rel = SDL_GetRelativeMouseMode() ? 1 : 0;
            if (rel) {
                g_mouse_x += ev.motion.xrel;
                g_mouse_y += ev.motion.yrel;
            } else {
                scale_sdl_mouse(ev.motion.windowID, ev.motion.x, ev.motion.y, &g_mouse_x, &g_mouse_y);
            }
            mouse_clamp();
            if (g_raw_mouse_reg && (ev.motion.xrel || ev.motion.yrel)) {
                if (io_log_enabled() && rel)
                    fprintf(stderr, "[io] sdl_motion rel=1 d=(%d,%d)\n", ev.motion.xrel, ev.motion.yrel);
                uint64_t hraw = push_raw_mouse(ev.motion.xrel, ev.motion.yrel, 0, 0);
                msg_push(h, 0x00FF /* WM_INPUT */, 0, hraw);
            }
            if (!rel) {
                uint64_t lp = ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x;
                msg_push(h, 0x0245 /* WM_POINTERUPDATE */, pointer_wparam(), pointer_screen_lp(h));
                msg_push(h, 0x0200 /* WM_MOUSEMOVE */, mouse_mk_flags(), lp);
            } else if (!g_raw_mouse_reg) {
                uint64_t lp = ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x;
                msg_push(h, 0x0200 /* WM_MOUSEMOVE */, mouse_mk_flags(), lp);
            }
        } else if (ev.type == SDL_MOUSEBUTTONDOWN || ev.type == SDL_MOUSEBUTTONUP) {
            uint64_t h = hwnd_for_sdl_id(ev.button.windowID);
            int dn = (ev.type == SDL_MOUSEBUTTONDOWN);
            int was_down = pointer_any_btn();
            if (!SDL_GetRelativeMouseMode())
                scale_sdl_mouse(ev.button.windowID, ev.button.x, ev.button.y, &g_mouse_x, &g_mouse_y);
            mouse_clamp();
            uint64_t lp = ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x;
            uint32_t wm = 0;
            uint16_t ri_btn = 0;
            if (ev.button.button == SDL_BUTTON_LEFT)       { wm = dn ? 0x0201 : 0x0202; ri_btn = dn ? 0x0001 : 0x0002; g_vk_down[0x01] = (uint8_t)dn; }
            else if (ev.button.button == SDL_BUTTON_RIGHT) { wm = dn ? 0x0204 : 0x0205; ri_btn = dn ? 0x0004 : 0x0008; g_vk_down[0x02] = (uint8_t)dn; }
            else if (ev.button.button == SDL_BUTTON_MIDDLE){ wm = dn ? 0x0207 : 0x0208; ri_btn = dn ? 0x0010 : 0x0020; g_vk_down[0x04] = (uint8_t)dn; }
            else if (ev.button.button == SDL_BUTTON_X1)    { ri_btn = dn ? 0x0040 : 0x0080; g_xbtn_down[0] = (uint8_t)dn; }
            else if (ev.button.button == SDL_BUTTON_X2)    { ri_btn = dn ? 0x0100 : 0x0200; g_xbtn_down[1] = (uint8_t)dn; }
            if (g_raw_mouse_reg && ri_btn) {
                uint64_t hraw = push_raw_mouse(0, 0, ri_btn, 0);
                msg_push(h, 0x00FF /* WM_INPUT */, 0, hraw);
            }
            if (ri_btn) {
                int now_down = pointer_any_btn();
                uint32_t pwm = (dn && !was_down) ? 0x0246U /* WM_POINTERDOWN */
                             : (!dn && !now_down) ? 0x0247U /* WM_POINTERUP */
                             : 0x0245U /* WM_POINTERUPDATE */;
                msg_push(h, pwm, pointer_wparam(), pointer_screen_lp(h));
            }
            if (wm) {
                if (io_log_enabled())
                    fprintf(stderr, "[io] mouse btn=%d dn=%d xy=(%d,%d) raw=%d hwnd=0x%llx\n",
                            ev.button.button, dn, g_mouse_x, g_mouse_y, g_raw_mouse_reg, (unsigned long long)h);
                msg_push(h, wm, mouse_mk_flags(), lp);
            }
        } else if (ev.type == SDL_MOUSEWHEEL) {
            uint64_t h = hwnd_for_sdl_id(ev.wheel.windowID);
            float wy = (ev.wheel.preciseY != 0.0f) ? ev.wheel.preciseY : (float)ev.wheel.y;
            float wx = (ev.wheel.preciseX != 0.0f) ? ev.wheel.preciseX : (float)ev.wheel.x;
            int16_t delta = (int16_t)(wy * 120.0f);
            int16_t hdelta = (int16_t)(wx * 120.0f);
            if (io_log_enabled())
                fprintf(stderr, "[io] sdl_wheel y=%d py=%.2f x=%d px=%.2f delta=%d raw=%d hwnd=0x%llx\n",
                        ev.wheel.y, ev.wheel.preciseY, ev.wheel.x, ev.wheel.preciseX, delta, g_raw_mouse_reg, (unsigned long long)h);
            if (g_raw_mouse_reg && delta) {
                uint64_t hraw = push_raw_mouse(0, 0, 0x0400 /* RI_MOUSE_WHEEL */, (uint16_t)delta);
                msg_push(h, 0x00FF /* WM_INPUT */, 0, hraw);
            }
            if (delta) {
                msg_push(h, 0x024E /* WM_POINTERWHEEL */, 1ULL | ((uint64_t)(uint16_t)delta << 16), pointer_screen_lp(h));
                uint64_t wp = ((uint64_t)(uint16_t)delta << 16) | mouse_mk_flags();
                uint64_t lp = ((uint64_t)(uint16_t)g_mouse_y << 16) | (uint16_t)g_mouse_x;
                msg_push(h, 0x020A /* WM_MOUSEWHEEL */, wp, lp);
            }
            if (hdelta)
                msg_push(h, 0x024F /* WM_POINTERHWHEEL */, 1ULL | ((uint64_t)(uint16_t)hdelta << 16), pointer_screen_lp(h));
        } else if (ev.type == SDL_KEYDOWN || ev.type == SDL_KEYUP) {
            uint64_t h = hwnd_for_sdl_id(ev.key.windowID);
            int dn = (ev.type == SDL_KEYDOWN);
            int vk = 0, vsc = 0, ext = 0;
            sdl_key_to_vk_vsc(ev.key.keysym, &vk, &vsc, &ext);
            if (vk) {
                g_vk_down[vk] = (uint8_t)dn;
                uint32_t wm = dn ? 0x0100 : 0x0101;
                uint64_t lp = 1ULL | ((uint64_t)(vsc & 0xFF) << 16)
                            | (ext ? (1ULL << 24) : 0ULL)
                            | (dn ? 0ULL : (3ULL << 30));
                if (g_raw_kbd_reg) {
                    uint64_t hraw = push_raw_keyboard((uint16_t)vk, (uint16_t)vsc, ext, dn, wm);
                    msg_push(h, 0x00FF /* WM_INPUT */, 0, hraw);
                }
                if (io_log_enabled())
                    fprintf(stderr, "[io] key vk=0x%02x vsc=0x%02x dn=%d raw=%d hwnd=0x%llx\n",
                            vk, vsc, dn, g_raw_kbd_reg, (unsigned long long)h);
                msg_push(h, wm, (uint64_t)vk, lp);
            }
        } else if (ev.type == SDL_TEXTINPUT && ev.text.text[0]) {
            uint64_t h = hwnd_for_sdl_id(ev.text.windowID);
            const uint8_t *s = (const uint8_t *)ev.text.text;
            size_t n = strlen(ev.text.text), i = 0;
            while (i < n) {
                uint32_t uc = utf8_next_cp(s, n, &i);
                if (uc <= 0xFFFFU) {
                    msg_push(h, 0x0102 /* WM_CHAR */, uc, 1ULL);
                } else {
                    uint32_t v = uc - 0x10000U;
                    msg_push(h, 0x0102, 0xD800U + (v >> 10), 1ULL);
                    msg_push(h, 0x0102, 0xDC00U + (v & 0x3FFU), 1ULL);
                }
            }
        } else if (ev.type == SDL_WINDOWEVENT) {
            uint64_t h = hwnd_for_sdl_id(ev.window.windowID);
            if (ev.window.event == SDL_WINDOWEVENT_FOCUS_GAINED) {
                if (!getenv("ELF64_HEADLESS")) {
                    SDL_SetRelativeMouseMode(g_cursor_locked ? SDL_TRUE : SDL_FALSE);
                    SDL_ShowCursor(g_cursor_count < 0 ? SDL_DISABLE : SDL_ENABLE);
                }
                msg_push(h, 0x001C /* WM_ACTIVATEAPP */, 1, 0);
                msg_push(h, 0x0006 /* WM_ACTIVATE */, 1, 0);
                msg_push(h, 0x0007 /* WM_SETFOCUS */, 0, 0);
            } else if (ev.window.event == SDL_WINDOWEVENT_FOCUS_LOST) {
                memset(g_vk_down, 0, sizeof(g_vk_down));
                memset(g_xbtn_down, 0, sizeof(g_xbtn_down));
                SDL_SetRelativeMouseMode(SDL_FALSE);
                SDL_ShowCursor(SDL_ENABLE);
                msg_push(h, 0x001C /* WM_ACTIVATEAPP */, 0, 0);
                msg_push(h, 0x0006 /* WM_ACTIVATE */, 0, 0);
                msg_push(h, 0x0008 /* WM_KILLFOCUS */, 0, 0);
            } else if (ev.window.event == SDL_WINDOWEVENT_SIZE_CHANGED ||
                       ev.window.event == SDL_WINDOWEVENT_RESIZED) {
                win32_sync_drawable_size(h);
            }
        }
    }
}

static void w_PeekMessageA(CPU64 *c, void *ud) {
    (void)ud;
    win32_poll_audio_callbacks(c);
    pump_sdl_to_msgq();
    uint64_t msg_va = c->rcx;
    uint32_t fmin   = (uint32_t)c->r8;
    uint32_t fmax   = (uint32_t)c->r9;
    uint32_t remove = (uint32_t)win64_arg_i(c, 4);
    if (g_msg_head != g_msg_tail && msg_va) {
        int cur = g_msg_head;
        int found = -1;
        while (cur != g_msg_tail) {
            uint32_t wm = g_msg_q[cur].wm;
            if ((fmin == 0 && fmax == 0) || (wm >= fmin && wm <= fmax)) {
                found = cur;
                break;
            }
            cur = (cur + 1) & WIN32_MSG_Q_MASK;
        }
        if (found >= 0) {
            WinQueuedMsg m = g_msg_q[found];
            if (remove & 1U) {
                if (found == g_msg_head) {
                    g_msg_head = (g_msg_head + 1) & WIN32_MSG_Q_MASK;
                } else {
                    int p = found;
                    while (p != g_msg_head) {
                        int prev = (p - 1) & WIN32_MSG_Q_MASK;
                        g_msg_q[p] = g_msg_q[prev];
                        p = prev;
                    }
                    g_msg_head = (g_msg_head + 1) & WIN32_MSG_Q_MASK;
                }
            }
            memset((void *)(uintptr_t)msg_va, 0, 48);
            W64(msg_va + 0, m.hwnd);
            W32(msg_va + 8, m.wm);
            W64(msg_va + 16, m.wp);
            W64(msg_va + 24, m.lp);
            W32(msg_va + 36, (uint32_t)m.mx);
            W32(msg_va + 40, (uint32_t)m.my);
            c->rax = 1;
            return;
        }
    }
    c->rax = 0;
}
static void w_TranslateMessage(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w_PostQuitMessage(CPU64 *c, void *ud) {
    (void)ud;
    msg_push(win32_primary_hwnd(), 0x0012 /* WM_QUIT */, (uint64_t)(int64_t)(int32_t)c->rcx, 0);
    c->rax = 0;
}
static void w_DispatchMessageA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t msg_va = c->rcx;
    if (!msg_va) { c->rax = 0; return; }
    uint64_t hwnd = R64(msg_va + 0);
    uint32_t wm   = R32(msg_va + 8);
    uint64_t wp   = R64(msg_va + 16);
    uint64_t lp   = R64(msg_va + 24);
    uint64_t fn   = win32_get_wndproc(hwnd);
    if (fn && wm && wm != 0x0012) {
        if (io_log_enabled() && wm != 0x0200 && wm != 0x00FF)
            fprintf(stderr, "[io] Dispatch hwnd=0x%llx wm=0x%x wp=0x%llx lp=0x%llx fn=0x%llx\n",
                    (unsigned long long)hwnd, wm, (unsigned long long)wp, (unsigned long long)lp, (unsigned long long)fn);
        c->rax = rt_invoke_win64(c, fn, hwnd, (uint64_t)wm, wp, lp, 0, 0);
        return;
    }
    c->rax = 0;
}
static void w_CallWindowProc(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t fn = c->rcx;
    if (fn > 0x10000ULL && g_sendmsg_depth < 16) {
        g_sendmsg_depth++;
        c->rax = rt_invoke_win64(c, fn, c->rdx, c->r8, c->r9, win64_arg_i(c, 4), 0, 0);
        g_sendmsg_depth--;
        return;
    }
    c->rax = 0;
}
static void w_SendMessage(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t fn = win32_get_wndproc(c->rcx);
    if (fn > 0x10000ULL && g_sendmsg_depth < 16) {
        g_sendmsg_depth++;
        c->rax = rt_invoke_win64(c, fn, c->rcx, c->rdx, c->r8, c->r9, 0, 0);
        g_sendmsg_depth--;
        return;
    }
    c->rax = 0;
}
static void w_DefWindowProcA(CPU64 *c, void *ud)   { (void)ud; c->rax = 0; }

static const Win32ShimEntry k_win32_64_shims[] = {
    /* Kernel32: memory, errors, modules, timing, sync, threads, TLS, console, UTF */
    { "GetProcessHeap",                       w_GetProcessHeap },
    { "HeapAlloc",                            w_HeapAlloc },
    { "HeapReAlloc",                          w_HeapReAlloc },
    { "HeapFree",                             w_HeapFree },
    { "VirtualAlloc",                         w_VirtualAlloc },
    { "VirtualFree",                          w_VirtualFree },
    { "VirtualProtect",                       w_VirtualProtect },
    { "GetLastError",                         w_GetLastError },
    { "SetLastError",                         w_SetLastError },
    { "GetModuleHandleA",                     w_GetModuleHandleA },
    { "GetModuleHandleW",                     w_GetModuleHandleW },
    { "LoadLibraryA",                         w_LoadLibraryA },
    { "LoadLibraryW",                         w_LoadLibraryW },
    { "LoadLibraryExA",                       w_LoadLibraryA },
    { "LoadLibraryExW",                       w_LoadLibraryW },
    { "SearchPathW",                          w_SearchPathW },
    { "FreeLibrary",                          w_FreeLibrary },
    { "GetProcAddress",                       w_GetProcAddress },
    { "GetModuleFileNameA",                   w_GetModuleFileNameA },
    { "GetModuleFileNameW",                   w_GetModuleFileNameW },
    { "QueryPerformanceFrequency",            w_QueryPerformanceFrequency },
    { "QueryPerformanceCounter",              w_QueryPerformanceCounter },
    { "GetTickCount",                         w_GetTickCount },
    { "GetTickCount64",                       w_GetTickCount64 },
    { "Sleep",                                w_Sleep },
    { "GetCurrentThreadId",                   w_GetCurrentThreadId },
    { "GetCurrentProcessId",                  w_GetCurrentProcessId },
    { "GetSystemInfo",                        w_GetSystemInfo },
    { "GetNativeSystemInfo",                  w_GetSystemInfo },
    { "InitializeCriticalSection",            w_InitializeCriticalSection },
    { "InitializeCriticalSectionAndSpinCount",w_InitializeCriticalSectionAndSpinCount },
    { "EnterCriticalSection",                 w_EnterCriticalSection },
    { "TryEnterCriticalSection",              w_TryEnterCriticalSection },
    { "LeaveCriticalSection",                 w_LeaveCriticalSection },
    { "DeleteCriticalSection",                w_DeleteCriticalSection },
    { "CreateThread",                         w_CreateThread },
    { "_beginthreadex",                       w_CreateThread },
    { "SuspendThread",                        w_SuspendThread },
    { "ResumeThread",                         w_ResumeThread },
    { "OpenThread", w_OpenThread }, { "GetThreadId", w_GetThreadId },
    { "DuplicateHandle",                      w_DuplicateHandle },
    { "GetThreadContext",                     w_GetThreadContext },
    { "CreateEventA",                         w_CreateEventA },
    { "CreateEventW",                         w_CreateEventA },
    { "CreateEventExA",                       w_CreateEventExA },
    { "CreateEventExW",                       w_CreateEventExA },
    { "SetEvent",                             w_SetEvent },
    { "ResetEvent",                           w_ResetEvent },
    { "CreateSemaphoreA",                     w_CreateSemaphoreA },
    { "CreateSemaphoreW",                     w_CreateSemaphoreA },
    { "CreateSemaphoreExA",                   w_CreateSemaphoreA },
    { "CreateSemaphoreExW",                   w_CreateSemaphoreA },
    { "CreateWaitableTimerA",                 w_CreateWaitableTimerA },
    { "CreateWaitableTimerW",                 w_CreateWaitableTimerA },
    { "CreateWaitableTimerExA",               w_CreateWaitableTimerExA },
    { "CreateWaitableTimerExW",               w_CreateWaitableTimerExA },
    { "SetWaitableTimer",                     w_SetWaitableTimer },
    { "SetWaitableTimerEx",                   w_SetWaitableTimer },
    { "CancelWaitableTimer",                  w_CancelWaitableTimer },
    { "ReleaseSemaphore",                     w_ReleaseSemaphore },
    { "WaitForSingleObject",                  w_WaitForSingleObject },
    { "WaitForSingleObjectEx",                w_WaitForSingleObject },
    { "WaitForMultipleObjects",               w_WaitForMultipleObjects },
    { "WaitForMultipleObjectsEx",             w_WaitForMultipleObjects },
    { "GetExitCodeThread",                    w_GetExitCodeThread },
    { "CloseHandle",                          w_CloseHandle },
    { "TlsAlloc",                             w_TlsAlloc },
    { "TlsGetValue",                          w_TlsGetValue },
    { "TlsSetValue",                          w_TlsSetValue },
    { "TlsFree",                              w_TlsFree },
    { "GetStdHandle",                         w_GetStdHandle },
    { "WriteFile",                            w_WriteFile },
    { "OutputDebugStringA",                   w_OutputDebugStringA },
    { "MultiByteToWideChar",                  w_MultiByteToWideChar },
    { "WideCharToMultiByte",                  w_WideCharToMultiByte },
    { "ExitProcess",                          w_ExitProcess },

    /* UCRT / MSVCRT */
    { "malloc",    w_malloc },    { "calloc",   w_calloc },
    { "realloc",   w_realloc },   { "free",     w_free },
    { "memcpy",    w_memcpy },    { "memmove",  w_memmove },
    { "memset",    w_memset },    { "memcmp",   w_memcmp },
    { "strlen",    w_strlen },    { "strcmp",   w_strcmp },
    { "strncmp",   w_strncmp },   { "_stricmp", w_stricmp },
    { "puts",      w_puts },      { "printf",   w_printf },   { "_cprintf", w_printf },
    { "snprintf",  w_snprintf },  { "_snprintf",w_snprintf },
    { "qsort",     w_qsort },     { "exit",     w_ExitProcess },
    { "_exit",     w_ExitProcess },

    /* User32 windowing & message pump (SDL2-backed) */
    { "RegisterClassA",    w_RegisterClassA },   { "RegisterClassW",   w_RegisterClassW },
    { "RegisterClassExA",  w_RegisterClassA },   { "RegisterClassExW", w_RegisterClassW },
    { "CreateWindowExA",   w_CreateWindowExA },  { "CreateWindowExW",  w_CreateWindowExW },
    { "ShowWindow",        w_ShowWindow },       { "DestroyWindow",    w_DestroyWindow },
    { "GetClientRect",     w_GetClientRect },
    { "PeekMessageA",      w_PeekMessageA },     { "PeekMessageW",     w_PeekMessageA },
    { "TranslateMessage",  w_TranslateMessage },
    { "PostQuitMessage",   w_PostQuitMessage },
    { "DispatchMessageA",  w_DispatchMessageA }, { "DispatchMessageW", w_DispatchMessageA },
    { "DefWindowProcA",    w_DefWindowProcA },   { "DefWindowProcW",   w_DefWindowProcA },
    { "CallWindowProcA",   w_CallWindowProc },   { "CallWindowProcW",  w_CallWindowProc },
    { "SendMessageA",      w_SendMessage },      { "SendMessageW",     w_SendMessage },
    { "SetTimer",          w_SetTimer },         { "KillTimer",        w_KillTimer },
};

void rt_register_win32_64(void) {
    win32_register_table(k_win32_64_shims, sizeof(k_win32_64_shims) / sizeof(k_win32_64_shims[0]));
}
