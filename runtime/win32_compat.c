#include "runtime64.h"
#include "win32_common.h"
#include "win64_abi.h"

#include <CommonCrypto/CommonCrypto.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>

extern void win32_set_last_error(uint32_t err);

static void w_c_ret0(CPU64 *c, void *ud)       { (void)ud; c->rax = 0; }
static void w_c_ret0_nomore(CPU64 *c, void *ud) { (void)ud; win32_set_last_error(259U /* ERROR_NO_MORE_ITEMS */); c->rax = 0; }
static void w_c_ret1(CPU64 *c, void *ud)       { (void)ud; c->rax = 1; }
static void w_c_ret_inv(CPU64 *c, void *ud)    { (void)ud; c->rax = ~0ULL; }
static void w_c_ret_err2(CPU64 *c, void *ud)   { (void)ud; c->rax = 2; }
static void w_c_ret_err5(CPU64 *c, void *ud)   { (void)ud; c->rax = 5; }
static void w_c_ret_efail(CPU64 *c, void *ud)  { (void)ud; c->rax = 0x80004005ULL; /* E_FAIL */ }
static void w_c_ret_enoif(CPU64 *c, void *ud)  { (void)ud; c->rax = 0x80004002ULL; /* E_NOINTERFACE */ }
static void w_c_ret_enotimpl(CPU64 *c, void *ud) { (void)ud; c->rax = 0x80004001ULL; /* E_NOTIMPL */ }

/* ---- Kernel32: memory, strings, environment, process/system info, threadpool, SList ---- */

static void w_LocalAlloc(CPU64 *c, void *ud) {
    (void)ud;
    size_t sz = (size_t)c->rdx;
    if (sz == 0) sz = 1;
    void *p = calloc(1, sz);
    c->rax = (uint64_t)(uintptr_t)p;
}
static void w_LocalReAlloc(CPU64 *c, void *ud) {
    (void)ud;
    void *p = (void *)(uintptr_t)c->rcx;
    size_t sz = (size_t)c->rdx;
    c->rax = (uint64_t)(uintptr_t)realloc(p, sz ? sz : 1);
}
static void w_lstrcmpiA(CPU64 *c, void *ud) {
    (void)ud;
    const char *a = (const char *)(uintptr_t)c->rcx;
    const char *b = (const char *)(uintptr_t)c->rdx;
    if (!a) a = "";
    if (!b) b = "";
    c->rax = (uint64_t)(int64_t)strcasecmp(a, b);
}
static void w_lstrcmpiW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *b = (const uint16_t *)(uintptr_t)c->rdx;
    if (!a && !b) { c->rax = 0; return; }
    if (!a) { c->rax = (uint64_t)-1LL; return; }
    if (!b) { c->rax = 1; return; }
    while (*a && *b) {
        wint_t ca = towlower((wint_t)*a), cb = towlower((wint_t)*b);
        if (ca != cb) { c->rax = (uint64_t)(int64_t)((int)ca - (int)cb); return; }
        a++; b++;
    }
    c->rax = (uint64_t)(int64_t)((int)*a - (int)*b);
}
static void w_lstrcmpW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *a = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *b = (const uint16_t *)(uintptr_t)c->rdx;
    if (!a && !b) { c->rax = 0; return; }
    if (!a) { c->rax = (uint64_t)-1LL; return; }
    if (!b) { c->rax = 1; return; }
    while (*a && *b && *a == *b) { a++; b++; }
    c->rax = (uint64_t)(int64_t)((int)*a - (int)*b);
}

static size_t expand_env_u8(const char *src, char *out, size_t cap) {
    size_t oi = 0;
    if (!src) src = "";
    for (size_t i = 0; src[i]; ) {
        if (src[i] == '%') {
            const char *end = strchr(src + i + 1, '%');
            if (end && end > src + i + 1 && (size_t)(end - (src + i + 1)) < 128) {
                char var[128];
                size_t vl = (size_t)(end - (src + i + 1));
                memcpy(var, src + i + 1, vl);
                var[vl] = 0;
                const char *val = getenv(var);
                if (!val && (strcasecmp(var, "USERPROFILE") == 0 || strcasecmp(var, "HOME") == 0))
                    val = getenv("HOME");
                if (!val && (strcasecmp(var, "TEMP") == 0 || strcasecmp(var, "TMP") == 0))
                    val = "/tmp";
                if (!val && (strcasecmp(var, "APPDATA") == 0 || strcasecmp(var, "LOCALAPPDATA") == 0))
                    val = getenv("HOME");
                if (!val && (strcasecmp(var, "SystemRoot") == 0 || strcasecmp(var, "WINDIR") == 0))
                    val = "C:\\Windows";
                if (val) {
                    size_t l = strlen(val);
                    if (out && oi + 1 < cap) {
                        size_t cp = (oi + l < cap) ? l : (cap - 1 - oi);
                        memcpy(out + oi, val, cp);
                    }
                    oi += l;
                    i = (size_t)(end - src) + 1;
                    continue;
                }
            }
        }
        if (out && oi + 1 < cap) out[oi] = src[i];
        oi++;
        i++;
    }
    if (out && cap > 0) out[(oi < cap) ? oi : (cap - 1)] = 0;
    return oi + 1;
}
static void w_ExpandEnvironmentStringsA(CPU64 *c, void *ud) {
    (void)ud;
    const char *src = (const char *)(uintptr_t)c->rcx;
    char *dst = (char *)(uintptr_t)c->rdx;
    size_t cap = (size_t)(uint32_t)c->r8;
    c->rax = (uint64_t)expand_env_u8(src, dst, cap);
}
static void w_ExpandEnvironmentStringsW(CPU64 *c, void *ud) {
    (void)ud;
    char src_u8[2048], exp_u8[4096];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, src_u8, sizeof(src_u8));
    expand_env_u8(src_u8, exp_u8, sizeof(exp_u8));
    size_t need = strlen(exp_u8) + 1;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rdx;
    size_t cap = (size_t)(uint32_t)c->r8;
    if (dst && cap > 0) win32_u8_to_w16(exp_u8, dst, cap);
    c->rax = (uint64_t)need;
}

static void w_GetVersionExW(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p = c->rcx;
    if (!p) { c->rax = 0; return; }
    uint32_t sz = R32(p);
    if (sz < 276) { c->rax = 0; return; }
    W32(p + 4, 10);    /* dwMajorVersion */
    W32(p + 8, 0);     /* dwMinorVersion */
    W32(p + 12, 19045);/* dwBuildNumber */
    W32(p + 16, 2);    /* VER_PLATFORM_WIN32_NT */
    W16(p + 20, 0);    /* szCSDVersion[0] */
    if (sz >= 284) {
        W16(p + 276, 0); W16(p + 278, 0); /* ServicePackMajor/Minor */
        W16(p + 280, 0x100); /* SuiteMask */
        W8(p + 282, 1);      /* VER_NT_WORKSTATION */
    }
    c->rax = 1;
}
static void w_GetProductInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out = win64_arg_i(c, 4);
    if (out) W32(out, 48); /* PRODUCT_PROFESSIONAL */
    c->rax = 1;
}
static void w_GetProcessId(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uint32_t)getpid();
}
static void w_ProcessIdToSessionId(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 1);
    c->rax = 1;
}
static void w_IsWow64Process(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 0); /* native 64-bit, not WOW64 */
    c->rax = 1;
}
static void w_CheckRemoteDebuggerPresent(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 0);
    c->rax = 1;
}
static void w_GetSystemDirectoryA(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = "C:\\Windows\\System32";
    size_t len = strlen(s);
    if (c->rcx && c->rdx > len) memcpy((void *)(uintptr_t)c->rcx, s, len + 1);
    c->rax = (uint64_t)len;
}
static void w_GetSystemDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = "C:\\Windows\\System32";
    size_t len = strlen(s);
    if (c->rcx && c->rdx > len) win32_u8_to_w16(s, (uint16_t *)(uintptr_t)c->rcx, (size_t)c->rdx);
    c->rax = (uint64_t)len;
}
static void w_GetWindowsDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = "C:\\Windows";
    size_t len = strlen(s);
    if (c->rcx && c->rdx > len) win32_u8_to_w16(s, (uint16_t *)(uintptr_t)c->rcx, (size_t)c->rdx);
    c->rax = (uint64_t)len;
}
static void w_GetDiskFreeSpaceW(CPU64 *c, void *ud) {
    (void)ud;
    char path_u8[1024] = "/", posix_p[1024] = "/";
    if (c->rcx) {
        win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, path_u8, sizeof(path_u8));
        win32_path_to_posix(path_u8, posix_p, sizeof(posix_p));
    }
    struct statvfs st;
    if (statvfs(posix_p, &st) != 0 && statvfs("/", &st) != 0) { c->rax = 0; return; }
    uint32_t bps = 4096;
    uint32_t spc = (st.f_frsize >= bps) ? (uint32_t)(st.f_frsize / bps) : 1;
    if (c->rdx) W32(c->rdx, spc);
    if (c->r8)  W32(c->r8, bps);
    if (c->r9)  W32(c->r9, (uint32_t)(st.f_bavail > 0xFFFFFFFFULL ? 0xFFFFFFFFU : st.f_bavail));
    uint64_t tot_va = win64_arg_i(c, 4);
    if (tot_va) W32(tot_va, (uint32_t)(st.f_blocks > 0xFFFFFFFFULL ? 0xFFFFFFFFU : st.f_blocks));
    c->rax = 1;
}
static void w_GetVolumePathNameW(CPU64 *c, void *ud) {
    (void)ud;
    const char *root = "C:\\";
    if (c->rdx && c->r8 >= 4) {
        win32_u8_to_w16(root, (uint16_t *)(uintptr_t)c->rdx, (size_t)c->r8);
        c->rax = 1;
    } else c->rax = 0;
}
static void w_GetSystemPowerStatus(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    /* SYSTEM_POWER_STATUS (12B): ACLineStatus=1, BatteryFlag=1, BatteryLifePercent=100, SystemStatusFlag=0, BatteryLifeTime=-1, BatteryFullLifeTime=-1 */
    W8(c->rcx + 0, 1);
    W8(c->rcx + 1, 1);
    W8(c->rcx + 2, 100);
    W8(c->rcx + 3, 0);
    W32(c->rcx + 4, 0xFFFFFFFFU);
    W32(c->rcx + 8, 0xFFFFFFFFU);
    c->rax = 1;
}
static void w_QueryUnbiasedInterruptTime(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ticks = (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100ULL;
    W64(c->rcx, ticks);
    c->rax = 1;
}
static void w_QueryThreadCycleTime(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        W64(c->rdx, (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec);
    }
    c->rax = 1;
}
static void w_CreateHardLinkW(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 0; return; }
    char dst_u8[1024], src_u8[1024], dst_p[1024], src_p[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, dst_u8, sizeof(dst_u8));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, src_u8, sizeof(src_u8));
    win32_path_to_posix(dst_u8, dst_p, sizeof(dst_p));
    win32_path_to_posix(src_u8, src_p, sizeof(src_p));
    c->rax = (link(src_p, dst_p) == 0) ? 1 : 0;
}
static void w_CreateMutexW(CPU64 *c, void *ud) {
    (void)ud;
    static uint64_t next_mtx = 0x31000ULL;
    c->rax = __atomic_fetch_add(&next_mtx, 1, __ATOMIC_RELAXED);
}
static void w_CreateJobObjectW(CPU64 *c, void *ud) {
    (void)ud;
    static uint64_t next_job = 0x32000ULL;
    c->rax = __atomic_fetch_add(&next_job, 1, __ATOMIC_RELAXED);
}
static void w_IsProcessInJob(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8) W32(c->r8, 0);
    c->rax = 1;
}
static void w_GetPriorityClass(CPU64 *c, void *ud) { (void)ud; c->rax = 0x20; /* NORMAL_PRIORITY_CLASS */ }
static void w_GetProcessHandleCount(CPU64 *c, void *ud) { (void)ud; if (c->rdx) W32(c->rdx, 32); c->rax = 1; }
static void w_GetProcessHeaps(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t n = (uint32_t)c->rcx;
    if (n >= 1 && c->rdx) W64(c->rdx, 0x10001ULL);
    c->rax = 1;
}
static void w_GetProcessIoCounters(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) memset((void *)(uintptr_t)c->rdx, 0, 48);
    c->rax = 1;
}
static void w_GetThreadPriorityBoost(CPU64 *c, void *ud) { (void)ud; if (c->rdx) W32(c->rdx, 0); c->rax = 1; }
static void w_GetUserDefaultLangID(CPU64 *c, void *ud) { (void)ud; c->rax = 0x0409; /* en-US */ }
static void w_GetSystemDefaultLCID(CPU64 *c, void *ud) { (void)ud; c->rax = 0x0409; }
static void w_GetUserDefaultLocaleName(CPU64 *c, void *ud) {
    (void)ud;
    const char *loc = "en-US";
    if (c->rcx && c->rdx >= 6) win32_u8_to_w16(loc, (uint16_t *)(uintptr_t)c->rcx, (size_t)c->rdx);
    c->rax = 6;
}
static void w_ResolveLocaleName(CPU64 *c, void *ud) {
    (void)ud;
    const char *loc = "en-US";
    if (c->rdx && c->r8 >= 6) win32_u8_to_w16(loc, (uint16_t *)(uintptr_t)c->rdx, (size_t)c->r8);
    c->rax = 6;
}
static void w_GetThreadPreferredUILanguages(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 1);
    if (c->r9) {
        uint32_t cap = R32(c->r9);
        if (c->r8 && cap >= 7) {
            win32_u8_to_w16("en-US", (uint16_t *)(uintptr_t)c->r8, 6);
            W16(c->r8 + 12, 0); /* double-NUL */
        }
        W32(c->r9, 7);
    }
    c->rax = 1;
}
static void w_TzSpecificLocalTimeToSystemTime(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx || !c->r8) { c->rax = 0; return; }
    /* Pass through SYSTEMTIME (16B) adjusted by local gmtoff */
    uint16_t st[8];
    memcpy(st, (const void *)(uintptr_t)c->rdx, 16);
    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_year = (int)st[0] - 1900;
    t.tm_mon  = (int)st[1] - 1;
    t.tm_mday = (int)st[3];
    t.tm_hour = (int)st[4];
    t.tm_min  = (int)st[5];
    t.tm_sec  = (int)st[6];
    t.tm_isdst = -1;
    time_t epoch = mktime(&t);
    struct tm utc;
    if (epoch != (time_t)-1 && gmtime_r(&epoch, &utc)) {
        st[0] = (uint16_t)(utc.tm_year + 1900);
        st[1] = (uint16_t)(utc.tm_mon + 1);
        st[2] = (uint16_t)utc.tm_wday;
        st[3] = (uint16_t)utc.tm_mday;
        st[4] = (uint16_t)utc.tm_hour;
        st[5] = (uint16_t)utc.tm_min;
        st[6] = (uint16_t)utc.tm_sec;
    }
    memcpy((void *)(uintptr_t)c->r8, st, 16);
    c->rax = 1;
}

/* Win32 Virtual*Ex / ReadProcessMemory / WriteProcessMemory (current process) */
static void w_VirtualAllocEx(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t addr = c->rdx;
    size_t sz = (size_t)c->r8;
    if (sz == 0) sz = 4096;
    sz = (sz + 16383ULL) & ~16383ULL;
    void *p = mmap((void *)(uintptr_t)addr, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    c->rax = (p == MAP_FAILED) ? 0 : (uint64_t)(uintptr_t)p;
}
static void w_VirtualFreeEx(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t addr = c->rdx;
    size_t sz = (size_t)c->r8;
    uint32_t ftype = (uint32_t)c->r9;
    if ((ftype & 0x8000U /* MEM_RELEASE */) && addr && sz) {
        munmap((void *)(uintptr_t)addr, sz);
        dyn_x86_invalidate();
    }
    c->rax = 1;
}
static void w_VirtualProtectEx(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t oldp = win64_arg_i(c, 4);
    if (oldp) W32(oldp, 0x04 /* PAGE_READWRITE */);
    c->rax = 1;
}
static void w_VirtualQueryEx(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t addr = c->rdx, mbi = c->r8;
    size_t len = (size_t)c->r9;
    if (!mbi || len < 48) { c->rax = 0; return; }
    memset((void *)(uintptr_t)mbi, 0, 48);
    uint64_t base = addr & ~4095ULL;
    W64(mbi + 0, base);
    W64(mbi + 8, base);
    W32(mbi + 16, 0x04);
    W64(mbi + 24, 65536);
    W32(mbi + 32, 0x1000); /* MEM_COMMIT */
    W32(mbi + 36, 0x04);   /* PAGE_READWRITE */
    W32(mbi + 40, 0x20000);/* MEM_PRIVATE */
    c->rax = 48;
}
static void w_ReadProcessMemory(CPU64 *c, void *ud) {
    (void)ud;
    const void *src = (const void *)(uintptr_t)c->rdx;
    void *dst = (void *)(uintptr_t)c->r8;
    size_t sz = (size_t)c->r9;
    uint64_t nread = win64_arg_i(c, 4);
    if (!src || !dst) { c->rax = 0; return; }
    memcpy(dst, src, sz);
    if (nread) W64(nread, (uint64_t)sz);
    c->rax = 1;
}
static void w_WriteProcessMemory(CPU64 *c, void *ud) {
    (void)ud;
    void *dst = (void *)(uintptr_t)c->rdx;
    const void *src = (const void *)(uintptr_t)c->r8;
    size_t sz = (size_t)c->r9;
    uint64_t nwr = win64_arg_i(c, 4);
    if (!src || !dst) { c->rax = 0; return; }
    memcpy(dst, src, sz);
    if (nwr) W64(nwr, (uint64_t)sz);
    c->rax = 1;
}

/* Win32 SList */
static pthread_mutex_t g_slist_mu = PTHREAD_MUTEX_INITIALIZER;
static void w_InterlockedPushEntrySList(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t head_va = c->rcx, entry_va = c->rdx;
    if (!head_va || !entry_va) { c->rax = 0; return; }
    pthread_mutex_lock(&g_slist_mu);
    uint64_t first = R64(head_va + 8);
    W64(entry_va, first);
    W64(head_va + 8, entry_va);
    W16(head_va, (uint16_t)(R16(head_va) + 1U));
    pthread_mutex_unlock(&g_slist_mu);
    c->rax = first;
}
static void w_InterlockedPopEntrySList(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t head_va = c->rcx;
    if (!head_va) { c->rax = 0; return; }
    pthread_mutex_lock(&g_slist_mu);
    uint64_t first = R64(head_va + 8);
    if (first) {
        W64(head_va + 8, R64(first));
        uint16_t depth = R16(head_va);
        if (depth > 0) W16(head_va, (uint16_t)(depth - 1U));
    }
    pthread_mutex_unlock(&g_slist_mu);
    c->rax = first;
}
static void w_InterlockedFlushSList(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t head_va = c->rcx;
    if (!head_va) { c->rax = 0; return; }
    pthread_mutex_lock(&g_slist_mu);
    uint64_t first = R64(head_va + 8);
    W64(head_va + 8, 0);
    W16(head_va, 0);
    pthread_mutex_unlock(&g_slist_mu);
    c->rax = first;
}
static void w_QueryDepthSList(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t head_va = c->rcx;
    if (!head_va) { c->rax = 0; return; }
    pthread_mutex_lock(&g_slist_mu);
    uint16_t depth = R16(head_va);
    pthread_mutex_unlock(&g_slist_mu);
    c->rax = depth;
}

/* Win32 Threadpool (CreateThreadpoolWork / SubmitThreadpoolWork / WaitForThreadpoolWorkCallbacks / QueueUserWorkItem) */
typedef struct {
    uint64_t fn_va;
    uint64_t ctx_va;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int pending;
    int closed;
} WinTpWork;

typedef struct {
    WinTpWork *work;
    uint64_t fn_va;
    uint64_t ctx_va;
    int is_tp;
} WinTpTaskArg;

static void *tp_worker_main(void *arg) {
    WinTpTaskArg *ta = (WinTpTaskArg *)arg;
    CPU64 sub;
    rt_init_thread_cpu(&sub, 1024 * 1024);
    size_t attached = win32_guest_thread_attach(&sub);
    if (ta->is_tp) {
        /* PTP_WORK_CALLBACK(Instance, Context, Work) */
        rt_invoke_win64(&sub, ta->fn_va, 0, ta->ctx_va, (uint64_t)(uintptr_t)ta->work, 0, 0, 0);
    } else {
        /* LPTHREAD_START_ROUTINE(Context) */
        rt_invoke_win64(&sub, ta->fn_va, ta->ctx_va, 0, 0, 0, 0, 0);
    }
    win32_guest_thread_detach(&sub, attached);
    rt_destroy_thread_cpu(&sub);
    if (ta->work) {
        WinTpWork *w = ta->work;
        int destroy = 0;
        pthread_mutex_lock(&w->mu);
        w->pending--;
        if (w->pending <= 0) {
            if (w->closed) destroy = 1;
            else pthread_cond_broadcast(&w->cv);
        }
        pthread_mutex_unlock(&w->mu);
        if (destroy) {
            pthread_mutex_destroy(&w->mu);
            pthread_cond_destroy(&w->cv);
            free(w);
        }
    }
    free(ta);
    return NULL;
}
static void w_CreateThreadpoolWork(CPU64 *c, void *ud) {
    (void)ud;
    WinTpWork *w = (WinTpWork *)calloc(1, sizeof(WinTpWork));
    if (!w) { c->rax = 0; return; }
    w->fn_va = c->rcx;
    w->ctx_va = c->rdx;
    pthread_mutex_init(&w->mu, NULL);
    pthread_cond_init(&w->cv, NULL);
    c->rax = (uint64_t)(uintptr_t)w;
}
static void w_SubmitThreadpoolWork(CPU64 *c, void *ud) {
    (void)ud;
    WinTpWork *w = (WinTpWork *)(uintptr_t)c->rcx;
    if (!w || !w->fn_va) return;
    WinTpTaskArg *ta = (WinTpTaskArg *)calloc(1, sizeof(WinTpTaskArg));
    if (!ta) return;
    ta->work = w; ta->fn_va = w->fn_va; ta->ctx_va = w->ctx_va; ta->is_tp = 1;
    pthread_mutex_lock(&w->mu);
    if (w->closed) { pthread_mutex_unlock(&w->mu); free(ta); return; }
    w->pending++;
    pthread_mutex_unlock(&w->mu);
    pthread_t th;
    if (pthread_create(&th, NULL, tp_worker_main, ta) == 0) {
        pthread_detach(th);
    } else {
        pthread_mutex_lock(&w->mu);
        w->pending--;
        pthread_mutex_unlock(&w->mu);
        free(ta);
    }
}
static void w_WaitForThreadpoolWorkCallbacks(CPU64 *c, void *ud) {
    (void)ud;
    WinTpWork *w = (WinTpWork *)(uintptr_t)c->rcx;
    if (!w) return;
    pthread_mutex_lock(&w->mu);
    while (w->pending > 0) pthread_cond_wait(&w->cv, &w->mu);
    pthread_mutex_unlock(&w->mu);
}
static void w_CloseThreadpoolWork(CPU64 *c, void *ud) {
    (void)ud;
    WinTpWork *w = (WinTpWork *)(uintptr_t)c->rcx;
    if (!w) return;
    int destroy = 0;
    pthread_mutex_lock(&w->mu);
    w->closed = 1;
    if (w->pending <= 0) destroy = 1;
    pthread_mutex_unlock(&w->mu);
    if (destroy) {
        pthread_mutex_destroy(&w->mu);
        pthread_cond_destroy(&w->cv);
        free(w);
    }
}
static void w_QueueUserWorkItem(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    WinTpTaskArg *ta = (WinTpTaskArg *)calloc(1, sizeof(WinTpTaskArg));
    if (!ta) { c->rax = 0; return; }
    ta->fn_va = c->rcx; ta->ctx_va = c->rdx; ta->is_tp = 0;
    pthread_t th;
    if (pthread_create(&th, NULL, tp_worker_main, ta) == 0) {
        pthread_detach(th);
        c->rax = 1;
    } else {
        free(ta);
        c->rax = 0;
    }
}

/* ---- User32: rects, chars, window helpers, system metrics ---- */

static void w_CharNextW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *p = (const uint16_t *)(uintptr_t)c->rcx;
    c->rax = (p && *p) ? (uint64_t)(uintptr_t)(p + 1) : c->rcx;
}
static void w_CharUpperW(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx < 0x10000ULL) {
        c->rax = (uint64_t)(uint16_t)towupper((wint_t)(uint16_t)c->rcx);
        return;
    }
    uint16_t *p = (uint16_t *)(uintptr_t)c->rcx;
    for (size_t i = 0; p[i]; i++) p[i] = (uint16_t)towupper((wint_t)p[i]);
    c->rax = c->rcx;
}
static void w_InflateRect(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    int32_t dx = (int32_t)c->rdx, dy = (int32_t)c->r8;
    W32(c->rcx + 0, (uint32_t)((int32_t)R32(c->rcx + 0) - dx));
    W32(c->rcx + 4, (uint32_t)((int32_t)R32(c->rcx + 4) - dy));
    W32(c->rcx + 8, (uint32_t)((int32_t)R32(c->rcx + 8) + dx));
    W32(c->rcx + 12, (uint32_t)((int32_t)R32(c->rcx + 12) + dy));
    c->rax = 1;
}
static void w_IntersectRect(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx || !c->r8) { c->rax = 0; return; }
    int32_t l1 = (int32_t)R32(c->rdx + 0), t1 = (int32_t)R32(c->rdx + 4);
    int32_t r1 = (int32_t)R32(c->rdx + 8), b1 = (int32_t)R32(c->rdx + 12);
    int32_t l2 = (int32_t)R32(c->r8  + 0), t2 = (int32_t)R32(c->r8  + 4);
    int32_t r2 = (int32_t)R32(c->r8  + 8), b2 = (int32_t)R32(c->r8  + 12);
    int32_t l = (l1 > l2) ? l1 : l2, t = (t1 > t2) ? t1 : t2;
    int32_t r = (r1 < r2) ? r1 : r2, b = (b1 < b2) ? b1 : b2;
    if (l >= r || t >= b) {
        memset((void *)(uintptr_t)c->rcx, 0, 16);
        c->rax = 0;
    } else {
        W32(c->rcx + 0, (uint32_t)l); W32(c->rcx + 4, (uint32_t)t);
        W32(c->rcx + 8, (uint32_t)r); W32(c->rcx + 12, (uint32_t)b);
        c->rax = 1;
    }
}
static void w_IsRectEmpty(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 1; return; }
    int32_t l = (int32_t)R32(c->rcx + 0), t = (int32_t)R32(c->rcx + 4);
    int32_t r = (int32_t)R32(c->rcx + 8), b = (int32_t)R32(c->rcx + 12);
    c->rax = (l >= r || t >= b) ? 1 : 0;
}
static void w_SetRectEmpty(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    memset((void *)(uintptr_t)c->rcx, 0, 16);
    c->rax = 1;
}
static void w_GetSysColor(CPU64 *c, void *ud) {
    (void)ud;
    int idx = (int)c->rcx;
    switch (idx) {
        case 5: /* COLOR_WINDOW */     c->rax = 0x00FFFFFFULL; break;
        case 8: /* COLOR_WINDOWTEXT */ c->rax = 0x00000000ULL; break;
        case 15: /* COLOR_3DFACE */    c->rax = 0x00F0F0F0ULL; break;
        default:                       c->rax = 0x00808080ULL; break;
    }
}
static void w_GetSysColorBrush(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = 0x71000ULL + ((uint64_t)(uint32_t)c->rcx & 0xFFULL);
}
static void w_GetCaretBlinkTime(CPU64 *c, void *ud) { (void)ud; c->rax = 530; }
static void w_GetLastInputInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint32_t ms = (uint32_t)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL);
    W32(c->rcx + 4, ms);
    c->rax = 1;
}
extern uint64_t win32_primary_hwnd(void);
extern void win32_get_hwnd_pos(uint64_t hwnd, int *x, int *y);
extern uint64_t win32_get_capture(void);
static void w_GetMessagePos(CPU64 *c, void *ud) {
    (void)ud;
    int x = 0, y = 0, ox = 0, oy = 0;
    win32_get_mouse_xy(&x, &y);
    win32_get_hwnd_pos(win32_primary_hwnd(), &ox, &oy);
    c->rax = ((uint64_t)(uint16_t)(oy + y) << 16) | (uint16_t)(ox + x);
}
static void w_GetCursorInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || R32(c->rcx) < 24) { c->rax = 0; return; }
    int x = 0, y = 0, ox = 0, oy = 0;
    win32_get_mouse_xy(&x, &y);
    win32_get_hwnd_pos(win32_primary_hwnd(), &ox, &oy);
    W32(c->rcx + 4, 1); /* CURSOR_SHOWING */
    W64(c->rcx + 8, 1); /* hCursor */
    W32(c->rcx + 16, (uint32_t)(ox + x));
    W32(c->rcx + 20, (uint32_t)(oy + y));
    c->rax = 1;
}
static void w_GetCapture(CPU64 *c, void *ud) { (void)ud; c->rax = win32_get_capture(); }
static void w_MapWindowPoints(CPU64 *c, void *ud) {
    (void)ud;
    int fx = 0, fy = 0, tx = 0, ty = 0;
    if (c->rcx) win32_get_hwnd_pos(c->rcx, &fx, &fy);
    if (c->rdx) win32_get_hwnd_pos(c->rdx, &tx, &ty);
    int dx = fx - tx, dy = fy - ty;
    uint32_t n = (uint32_t)c->r9;
    if (c->r8) {
        for (uint32_t i = 0; i < n; i++) {
            uint64_t p = c->r8 + (uint64_t)i * 8;
            W32(p, (uint32_t)((int32_t)R32(p) + dx));
            W32(p + 4, (uint32_t)((int32_t)R32(p + 4) + dy));
        }
    }
    c->rax = ((uint64_t)(uint16_t)dy << 16) | (uint16_t)dx;
}
static void w_GetKeyboardLayoutNameW(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) win32_u8_to_w16("00000409", (uint16_t *)(uintptr_t)c->rcx, 9);
    c->rax = 1;
}
static void w_RegisterWindowMessageW(CPU64 *c, void *ud) {
    (void)ud;
    static uint32_t next_msg = 0xC010U;
    c->rax = __atomic_fetch_add(&next_msg, 1, __ATOMIC_RELAXED);
}
static void w_GetAncestor(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx; }
static void w_MonitorFromRect(CPU64 *c, void *ud) { (void)ud; c->rax = 0x50001ULL; }
static void w_BeginDeferWindowPos(CPU64 *c, void *ud) { (void)ud; c->rax = 0x51001ULL; }
static void w_DeferWindowPos(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx; }
static void w_GetClassNameW(CPU64 *c, void *ud) {
    (void)ud;
    const char *cn = "Win32Window";
    size_t len = strlen(cn);
    if (c->rdx && c->r8 > len) win32_u8_to_w16(cn, (uint16_t *)(uintptr_t)c->rdx, (size_t)c->r8);
    c->rax = (uint64_t)len;
}
static void w_MsgWaitForMultipleObjectsEx(CPU64 *c, void *ud) {
    (void)ud;
    if ((uint32_t)c->rcx == 0) {
        uint32_t timeout = (uint32_t)c->r8;
        if (timeout > 0 && timeout != 0xFFFFFFFFU) {
            struct timespec ts = { timeout / 1000U, (long)(timeout % 1000U) * 1000000L };
            nanosleep(&ts, NULL);
        }
        c->rax = 258; /* WAIT_TIMEOUT */
        return;
    }
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("WaitForMultipleObjects", &sud);
    if (!fn) { c->rax = 258; return; }
    CPU64 tmp = {0};
    tmp.rcx = c->rcx;
    tmp.rdx = c->rdx;
    tmp.r8  = (win64_arg_i(c, 4) & 1ULL) ? 1 : 0; /* MWMO_WAITALL */
    tmp.r9  = (uint32_t)c->r8;
    fn(&tmp, sud);
    c->rax = tmp.rax;
}
static void w_SignalObjectAndWait(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hsig = c->rcx, hwait = c->rdx;
    uint32_t ms = (uint32_t)c->r8;
    int signaled = 0;
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("SetEvent", &sud);
    if (fn) { CPU64 tmp = {0}; tmp.rcx = hsig; fn(&tmp, sud); signaled = (tmp.rax != 0); }
    if (!signaled && (fn = rt_find_shim("ReleaseSemaphore", &sud))) {
        CPU64 tmp = {0}; tmp.rcx = hsig; tmp.rdx = 1; fn(&tmp, sud); signaled = (tmp.rax != 0);
    }
    if (!signaled && hsig >= WIN32_HANDLE_MUTEX_BASE && hsig < WIN32_HANDLE_MUTEX_LIMIT &&
        (fn = rt_find_shim("ReleaseMutex", &sud))) {
        CPU64 tmp = {0}; tmp.rcx = hsig; fn(&tmp, sud); signaled = (tmp.rax != 0);
    }
    if (!signaled) { win32_set_last_error(6U /* ERROR_INVALID_HANDLE */); c->rax = 0xFFFFFFFFU; return; }
    fn = rt_find_shim("WaitForSingleObject", &sud);
    if (!fn) { c->rax = 0xFFFFFFFFU; return; }
    CPU64 tmp = {0}; tmp.rcx = hwait; tmp.rdx = ms;
    fn(&tmp, sud);
    c->rax = tmp.rax;
}
static void w_GetOverlappedResultEx(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ov = c->rdx, p_bytes = c->r8;
    uint32_t ms = (uint32_t)c->r9;
    if (!ov) { win32_set_last_error(87U); c->rax = 0; return; }
    uint64_t st = __atomic_load_n((uint64_t *)(uintptr_t)ov, __ATOMIC_ACQUIRE);
    if (st == 0x103ULL /* STATUS_PENDING */) {
        if (ms == 0) { win32_set_last_error(996U /* ERROR_IO_INCOMPLETE */); c->rax = 0; return; }
        uint64_t hev = R64(ov + 24) & ~1ULL;
        if (!hev) { win32_set_last_error(996U); c->rax = 0; return; }
        void *sud = NULL;
        RTShimFn wfs = rt_find_shim("WaitForSingleObject", &sud);
        if (wfs) {
            CPU64 tmp = {0}; tmp.rcx = hev; tmp.rdx = ms;
            wfs(&tmp, sud);
            if (tmp.rax == 0x102U /* WAIT_TIMEOUT */) { win32_set_last_error(258U); c->rax = 0; return; }
            if (tmp.rax == 0xFFFFFFFFU) { c->rax = 0; return; }
        }
        st = __atomic_load_n((uint64_t *)(uintptr_t)ov, __ATOMIC_ACQUIRE);
        if (st == 0x103ULL) { win32_set_last_error(996U); c->rax = 0; return; }
    }
    if (p_bytes) W32(p_bytes, (uint32_t)R64(ov + 8));
    if (st == 0) { c->rax = 1; return; }
    win32_set_last_error(st == 0xC0000011ULL ? 38U /* ERROR_HANDLE_EOF */ : (uint32_t)st);
    c->rax = 0;
}

/* ---- WinMM ---- */
static void w_timeGetTime(CPU64 *c, void *ud) {
    (void)ud;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    c->rax = (uint64_t)(uint32_t)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL);
}

/* ---- GDI32 extras ---- */
static void w_CreateFontHandle(CPU64 *c, void *ud) {
    (void)ud;
    static uint64_t next_font = 0x72000ULL;
    c->rax = __atomic_fetch_add(&next_font, 1, __ATOMIC_RELAXED);
}
static void w_GetTextMetricsW(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    memset((void *)(uintptr_t)c->rdx, 0, 60);
    W32(c->rdx + 0, 16); /* tmHeight */
    W32(c->rdx + 4, 13); /* tmAscent */
    W32(c->rdx + 8, 3);  /* tmDescent */
    W32(c->rdx + 20, 8); /* tmAveCharWidth */
    W32(c->rdx + 24, 16);/* tmMaxCharWidth */
    W32(c->rdx + 28, 400);/* tmWeight */
    c->rax = 1;
}
static void w_GetTextFaceA(CPU64 *c, void *ud) {
    (void)ud;
    const char *f = "Segoe UI";
    size_t n = strlen(f) + 1;
    if (c->r8 && c->rdx >= n) memcpy((void *)(uintptr_t)c->r8, f, n);
    c->rax = (uint64_t)n;
}

/* ---- MSVC C++ Runtime (msvcp140.dll) core shims ---- */
#define MSVCP_HT_BUCKETS 1024U
typedef struct MsvcpMtx { uint64_t addr; pthread_mutex_t mu; int inited; struct MsvcpMtx *next; } MsvcpMtx;
typedef struct MsvcpCnd { uint64_t addr; pthread_cond_t  cv; int inited; struct MsvcpCnd *next; } MsvcpCnd;
static pthread_mutex_t g_msvcp_ht_mu = PTHREAD_MUTEX_INITIALIZER;
static MsvcpMtx *g_msvcp_mtx_ht[MSVCP_HT_BUCKETS];
static MsvcpCnd *g_msvcp_cnd_ht[MSVCP_HT_BUCKETS];
static pthread_mutex_t g_msvcp_lockit_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_msvcp_cout[256];
static uint8_t g_msvcp_locimp[128];
static uint64_t g_msvcp_facet_id = 1;

static inline uint32_t msvcp_ht_idx(uint64_t a) {
    return (uint32_t)((a ^ (a >> 13) ^ (a >> 27)) & (MSVCP_HT_BUCKETS - 1U));
}
static MsvcpMtx *get_msvcp_mtx(uint64_t addr) {
    if (!addr) return NULL;
    uint64_t p = R64(addr);
    if (p >= 0x10000ULL) return (MsvcpMtx *)(uintptr_t)p;
    uint32_t b = msvcp_ht_idx(addr);
    pthread_mutex_lock(&g_msvcp_ht_mu);
    for (MsvcpMtx *m = g_msvcp_mtx_ht[b]; m; m = m->next) {
        if (m->addr == addr) { pthread_mutex_unlock(&g_msvcp_ht_mu); return m; }
    }
    MsvcpMtx *m = (MsvcpMtx *)calloc(1, sizeof(MsvcpMtx));
    m->addr = addr;
    pthread_mutex_init(&m->mu, NULL);
    m->inited = 1;
    m->next = g_msvcp_mtx_ht[b];
    g_msvcp_mtx_ht[b] = m;
    pthread_mutex_unlock(&g_msvcp_ht_mu);
    return m;
}
static MsvcpCnd *get_msvcp_cnd(uint64_t addr) {
    if (!addr) return NULL;
    uint64_t p = R64(addr);
    if (p >= 0x10000ULL) return (MsvcpCnd *)(uintptr_t)p;
    uint32_t b = msvcp_ht_idx(addr);
    pthread_mutex_lock(&g_msvcp_ht_mu);
    for (MsvcpCnd *cv = g_msvcp_cnd_ht[b]; cv; cv = cv->next) {
        if (cv->addr == addr) { pthread_mutex_unlock(&g_msvcp_ht_mu); return cv; }
    }
    MsvcpCnd *cv = (MsvcpCnd *)calloc(1, sizeof(MsvcpCnd));
    cv->addr = addr;
    pthread_cond_init(&cv->cv, NULL);
    cv->inited = 1;
    cv->next = g_msvcp_cnd_ht[b];
    g_msvcp_cnd_ht[b] = cv;
    pthread_mutex_unlock(&g_msvcp_ht_mu);
    return cv;
}

static void w_msvcp_ret_this(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx; }
static void w_msvcp_Mtx_init_in_situ(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        MsvcpMtx *m = (MsvcpMtx *)calloc(1, sizeof(MsvcpMtx));
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        if (c->rdx & 0x100) pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&m->mu, &attr);
        pthread_mutexattr_destroy(&attr);
        m->inited = 1;
        W64(c->rcx, (uint64_t)(uintptr_t)m);
    }
    c->rax = 0;
}
static void w_msvcp_Mtx_destroy_in_situ(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) return;
    uint64_t p = R64(c->rcx);
    if (p >= 0x10000ULL) {
        MsvcpMtx *m = (MsvcpMtx *)(uintptr_t)p;
        if (m->inited) { pthread_mutex_destroy(&m->mu); free(m); W64(c->rcx, 0); }
        return;
    }
    uint32_t b = msvcp_ht_idx(c->rcx);
    pthread_mutex_lock(&g_msvcp_ht_mu);
    for (MsvcpMtx **pp = &g_msvcp_mtx_ht[b]; *pp; pp = &(*pp)->next) {
        if ((*pp)->addr == c->rcx) {
            MsvcpMtx *m = *pp;
            *pp = m->next;
            pthread_mutex_unlock(&g_msvcp_ht_mu);
            pthread_mutex_destroy(&m->mu);
            free(m);
            return;
        }
    }
    pthread_mutex_unlock(&g_msvcp_ht_mu);
}
static void w_msvcp_Mtx_lock(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpMtx *m = get_msvcp_mtx(c->rcx);
    if (m && m->inited) pthread_mutex_lock(&m->mu);
    c->rax = 0;
}
static void w_msvcp_Mtx_trylock(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpMtx *m = get_msvcp_mtx(c->rcx);
    if (m && m->inited) c->rax = (pthread_mutex_trylock(&m->mu) == 0) ? 0 : 3 /* _Thrd_busy */;
    else c->rax = 0;
}
static void w_msvcp_Mtx_unlock(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpMtx *m = get_msvcp_mtx(c->rcx);
    if (m && m->inited) pthread_mutex_unlock(&m->mu);
    c->rax = 0;
}
static void w_msvcp_Cnd_init_in_situ(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        MsvcpCnd *cv = (MsvcpCnd *)calloc(1, sizeof(MsvcpCnd));
        pthread_cond_init(&cv->cv, NULL);
        cv->inited = 1;
        W64(c->rcx, (uint64_t)(uintptr_t)cv);
    }
    c->rax = 0;
}
static void w_msvcp_Cnd_destroy_in_situ(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) return;
    uint64_t p = R64(c->rcx);
    if (p >= 0x10000ULL) {
        MsvcpCnd *cv = (MsvcpCnd *)(uintptr_t)p;
        if (cv->inited) { pthread_cond_destroy(&cv->cv); free(cv); W64(c->rcx, 0); }
        return;
    }
    uint32_t b = msvcp_ht_idx(c->rcx);
    pthread_mutex_lock(&g_msvcp_ht_mu);
    for (MsvcpCnd **pp = &g_msvcp_cnd_ht[b]; *pp; pp = &(*pp)->next) {
        if ((*pp)->addr == c->rcx) {
            MsvcpCnd *cv = *pp;
            *pp = cv->next;
            pthread_mutex_unlock(&g_msvcp_ht_mu);
            pthread_cond_destroy(&cv->cv);
            free(cv);
            return;
        }
    }
    pthread_mutex_unlock(&g_msvcp_ht_mu);
}
static void w_msvcp_Cnd_wait(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpCnd *cv = get_msvcp_cnd(c->rcx);
    MsvcpMtx *m  = get_msvcp_mtx(c->rdx);
    if (cv && cv->inited && m && m->inited) pthread_cond_wait(&cv->cv, &m->mu);
    c->rax = 0;
}
static void w_Cnd_timedwait(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpCnd *cv = get_msvcp_cnd(c->rcx);
    MsvcpMtx *m  = get_msvcp_mtx(c->rdx);
    if (!cv || !m) { c->rax = 4; return; } /* _Thrd_error */
    if (!c->r8) {
        c->rax = (pthread_cond_wait(&cv->cv, &m->mu) == 0) ? 0 : 4;
        return;
    }
    struct timespec ts = { (time_t)R64(c->r8), (long)(int32_t)R32(c->r8 + 8) };
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += ts.tv_nsec / 1000000000L; ts.tv_nsec %= 1000000000L; }
    else if (ts.tv_nsec < 0) { ts.tv_sec--; ts.tv_nsec += 1000000000L; }
    if (ts.tv_sec < 0) { c->rax = 2; return; }
    int rc = pthread_cond_timedwait(&cv->cv, &m->mu, &ts);
    c->rax = (rc == 0) ? 0 : ((rc == ETIMEDOUT) ? 2 /* _Thrd_timedout */ : 4 /* _Thrd_error */);
}
static void w_msvcp_Cnd_signal(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpCnd *cv = get_msvcp_cnd(c->rcx);
    if (cv && cv->inited) pthread_cond_signal(&cv->cv);
    c->rax = 0;
}
static void w_msvcp_Cnd_broadcast(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpCnd *cv = get_msvcp_cnd(c->rcx);
    if (cv && cv->inited) pthread_cond_broadcast(&cv->cv);
    c->rax = 0;
}
typedef struct {
    pthread_t tid;
    uint64_t  fn;
    uint64_t  arg;
    int       res;
    int       finished;
    int       detached;
    int       joined;
} MsvcpThrd;
static pthread_mutex_t g_msvcp_thrd_mu = PTHREAD_MUTEX_INITIALIZER;
static void *msvcp_thrd_tramp(void *p) {
    MsvcpThrd *t = (MsvcpThrd *)p;
    CPU64 cpu;
    rt_init_thread_cpu(&cpu, 4 * 1024 * 1024);
    size_t attached = win32_guest_thread_attach(&cpu);
    int r = (int)rt_invoke_win64(&cpu, t->fn, t->arg, 0, 0, 0, 0, 0);
    win32_guest_thread_detach(&cpu, attached);
    rt_destroy_thread_cpu(&cpu);
    pthread_mutex_lock(&g_msvcp_thrd_mu);
    t->res = r;
    t->finished = 1;
    int drop = t->detached;
    pthread_mutex_unlock(&g_msvcp_thrd_mu);
    if (drop) free(t);
    return NULL;
}
static void w_msvcp_Thrd_start(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 4; return; } /* _Thrd_error */
    MsvcpThrd *t = (MsvcpThrd *)calloc(1, sizeof(MsvcpThrd));
    if (!t) { c->rax = 4; return; }
    t->fn = c->rdx;
    t->arg = c->r8;
    if (pthread_create(&t->tid, NULL, msvcp_thrd_tramp, t) != 0) { free(t); c->rax = 4; return; }
    uint64_t ostid = 0;
    pthread_threadid_np(t->tid, &ostid);
    W64(c->rcx + 0, (uint64_t)(uintptr_t)t);
    W32(c->rcx + 8, (uint32_t)ostid);
    c->rax = 0; /* _Thrd_success */
}
static void w_msvcp_Thrd_detach(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpThrd *t = c->rcx ? (MsvcpThrd *)(uintptr_t)R64(c->rcx) : NULL;
    if (!t) { c->rax = 4; return; }
    pthread_mutex_lock(&g_msvcp_thrd_mu);
    if (t->detached || t->joined) { pthread_mutex_unlock(&g_msvcp_thrd_mu); c->rax = 4; return; }
    t->detached = 1;
    pthread_t tid = t->tid;
    int drop = t->finished;
    pthread_mutex_unlock(&g_msvcp_thrd_mu);
    int rc = pthread_detach(tid);
    if (drop) free(t);
    c->rax = (rc == 0) ? 0 : 4;
}
static void w_msvcp_Thrd_join(CPU64 *c, void *ud) {
    (void)ud;
    MsvcpThrd *t = c->rcx ? (MsvcpThrd *)(uintptr_t)R64(c->rcx) : NULL;
    if (!t) { c->rax = 4; return; }
    pthread_mutex_lock(&g_msvcp_thrd_mu);
    if (t->detached || t->joined) { pthread_mutex_unlock(&g_msvcp_thrd_mu); c->rax = 4; return; }
    t->joined = 1;
    pthread_t tid = t->tid;
    pthread_mutex_unlock(&g_msvcp_thrd_mu);
    int rc = pthread_join(tid, NULL);
    if (rc == 0 && c->rdx) W32(c->rdx, (uint32_t)t->res);
    free(t);
    c->rax = (rc == 0) ? 0 : 4;
}
static void w_msvcp_Thrd_id(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint32_t)(uintptr_t)pthread_self();
}
static void w_msvcp_Thrd_sleep(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        int64_t sec = (int64_t)R64(c->rcx);
        int32_t nsec = (int32_t)R32(c->rcx + 8);
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        int64_t ds = sec - (int64_t)now.tv_sec;
        int64_t dn = (int64_t)nsec - (int64_t)now.tv_nsec;
        if (dn < 0) { ds--; dn += 1000000000LL; }
        if (ds > 0 || (ds == 0 && dn > 0)) {
            struct timespec req = { (time_t)(ds > 10 ? 10 : ds), (long)dn };
            nanosleep(&req, NULL);
        }
    }
    c->rax = 0;
}
static void w_msvcp_Query_perf_counter(CPU64 *c, void *ud) {
    (void)ud;
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    c->rax = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static void w_msvcp_Query_perf_freq(CPU64 *c, void *ud) { (void)ud; c->rax = 1000000000ULL; }
static void w_msvcp_Xtime_get_ticks(CPU64 *c, void *ud) {
    (void)ud;
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    c->rax = (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100ULL;
}
static void w_msvcp_Random_device(CPU64 *c, void *ud) { (void)ud; c->rax = arc4random(); }
static void w_msvcp_Strcoll(CPU64 *c, void *ud) {
    (void)ud;
    const char *a = (const char *)(uintptr_t)c->rcx, *ae = (const char *)(uintptr_t)c->rdx;
    const char *b = (const char *)(uintptr_t)c->r8,  *be = (const char *)(uintptr_t)c->r9;
    size_t la = (a && ae >= a) ? (size_t)(ae - a) : 0;
    size_t lb = (b && be >= b) ? (size_t)(be - b) : 0;
    size_t m = la < lb ? la : lb;
    int r = m ? memcmp(a, b, m) : 0;
    if (r == 0 && la != lb) r = (la < lb) ? -1 : 1;
    c->rax = (uint64_t)(int64_t)r;
}
static void w_msvcp_Strxfrm(CPU64 *c, void *ud) {
    (void)ud;
    char *d = (char *)(uintptr_t)c->rcx, *de = (char *)(uintptr_t)c->rdx;
    const char *s = (const char *)(uintptr_t)c->r8, *se = (const char *)(uintptr_t)c->r9;
    size_t ls = (s && se >= s) ? (size_t)(se - s) : 0;
    size_t ld = (d && de >= d) ? (size_t)(de - d) : 0;
    if (d && s && ls <= ld) memcpy(d, s, ls);
    c->rax = ls;
}
static void w_msvcp_FiopenA(CPU64 *c, void *ud) {
    (void)ud;
    const char *path = (const char *)(uintptr_t)c->rcx;
    int mode = (int)c->rdx;
    const char *m = (mode & 2 /* out */) ? ((mode & 0x20) ? "wb" : "w") : ((mode & 0x20) ? "rb" : "r");
    if ((mode & 3) == 3) m = (mode & 0x20) ? "r+b" : "r+";
    FILE *fp = path ? fopen(path, m) : NULL;
    c->rax = (uint64_t)(uintptr_t)fp;
}
static void w_msvcp_Lockit_ctor(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_msvcp_lockit_mu);
    c->rax = c->rcx;
}
static void w_msvcp_Lockit_dtor(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_unlock(&g_msvcp_lockit_mu);
}
static void w_msvcp_Getgloballocale(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)g_msvcp_locimp;
}
static void w_msvcp_id_op_size_t(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        uint64_t v = R64(c->rcx);
        if (!v) { v = __atomic_fetch_add(&g_msvcp_facet_id, 1, __ATOMIC_RELAXED); W64(c->rcx, v); }
        c->rax = v;
    } else c->rax = 1;
}
static void w_msvcp_Getcat(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        static uint8_t dummy_facet[64];
        W64(c->rcx, (uint64_t)(uintptr_t)dummy_facet);
    }
    c->rax = 1;
}
static void w_msvcp_tolower_ch(CPU64 *c, void *ud) {
    (void)ud;
    uint8_t ch = (uint8_t)c->rdx;
    c->rax = (ch >= 'A' && ch <= 'Z') ? (uint64_t)(ch + 32) : (uint64_t)ch;
}
static void w_msvcp_tolower_rng(CPU64 *c, void *ud) {
    (void)ud;
    char *a = (char *)(uintptr_t)c->rdx, *e = (char *)(uintptr_t)c->r8;
    if (a && e) {
        for (char *p = a; p < e; p++) {
            if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
        }
    }
    c->rax = (uint64_t)(uintptr_t)e;
}
static void w_msvcp_widen(CPU64 *c, void *ud) { (void)ud; c->rax = (uint8_t)c->rdx; }
static void w_msvcp_ostream_int(CPU64 *c, void *ud) { (void)ud; printf("%d", (int32_t)c->rdx); c->rax = c->rcx; }
static void w_msvcp_ostream_uint(CPU64 *c, void *ud) { (void)ud; printf("%u", (uint32_t)c->rdx); c->rax = c->rcx; }
static void w_msvcp_ostream_dbl(CPU64 *c, void *ud) { (void)ud; printf("%g", win64_arg_d(c, 1)); c->rax = c->rcx; }
static void w_msvcp_ostream_put(CPU64 *c, void *ud) { (void)ud; putchar((int)(uint8_t)c->rdx); c->rax = c->rcx; }
static void w_msvcp_ostream_flush(CPU64 *c, void *ud) { (void)ud; fflush(stdout); c->rax = c->rcx; }
static void w_msvcp_sputn(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = (const char *)(uintptr_t)c->rdx;
    int64_t n = (int64_t)c->r8;
    if (s && n > 0) fwrite(s, 1, (size_t)n, stdout);
    c->rax = (uint64_t)(n > 0 ? n : 0);
}
static void w_msvcp_sputc(CPU64 *c, void *ud) {
    (void)ud;
    int ch = (int)(uint8_t)c->rdx;
    putchar(ch);
    c->rax = (uint64_t)ch;
}
static void w_msvcp_Syserror_map(CPU64 *c, void *ud) {
    (void)ud;
    const char *msg = strerror((int)c->rcx);
    c->rax = (uint64_t)(uintptr_t)(msg ? msg : "unknown error");
}
static void w_msvcp_throw_fatal(CPU64 *c, void *ud) {
    const char *tag = (const char *)ud;
    fprintf(stderr, "x64-mac-recomp: msvcp140 %s(%s)\n", tag ? tag : "throw",
            c->rcx > 0x10000ULL ? (const char *)(uintptr_t)c->rcx : "");
    c->halted = 1;
    c->exit_code = 1;
}
static void w_msvcp_cout_sym(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(uintptr_t)g_msvcp_cout; }
static void w_GetTextFaceW(CPU64 *c, void *ud) {
    (void)ud;
    const char *f = "Segoe UI";
    size_t n = strlen(f) + 1;
    if (c->r8 && c->rdx >= n) win32_u8_to_w16(f, (uint16_t *)(uintptr_t)c->r8, (size_t)c->rdx);
    c->rax = (uint64_t)n;
}
static void w_GetWorldTransform(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    float xf[6] = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
    memcpy((void *)(uintptr_t)c->rdx, xf, sizeof(xf));
    c->rax = 1;
}
static void w_GetClipBox(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        int w = 1280, h = 720;
        win32_desktop_size(&w, &h);
        W32(c->rdx + 0, 0); W32(c->rdx + 4, 0);
        W32(c->rdx + 8, (uint32_t)w); W32(c->rdx + 12, (uint32_t)h);
    }
    c->rax = 2; /* SIMPLEREGION */
}

/* ---- Shlwapi: Path*W ---- */
static void w_PathFindFileNameW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *p = (const uint16_t *)(uintptr_t)c->rcx;
    if (!p) { c->rax = 0; return; }
    const uint16_t *last = p;
    for (const uint16_t *q = p; *q; q++) {
        if ((*q == '\\' || *q == '/') && q[1]) last = q + 1;
    }
    c->rax = (uint64_t)(uintptr_t)last;
}
static void w_PathFindExtensionW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *p = (const uint16_t *)(uintptr_t)c->rcx;
    if (!p) { c->rax = 0; return; }
    const uint16_t *dot = NULL, *q = p;
    for (; *q; q++) {
        if (*q == '.') dot = q;
        else if (*q == '\\' || *q == '/' || *q == ' ') dot = NULL;
    }
    c->rax = (uint64_t)(uintptr_t)(dot ? dot : q);
}
static void w_PathRemoveExtensionW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *p = (uint16_t *)(uintptr_t)c->rcx;
    if (!p) return;
    uint16_t *dot = NULL;
    for (uint16_t *q = p; *q; q++) {
        if (*q == '.') dot = q;
        else if (*q == '\\' || *q == '/') dot = NULL;
    }
    if (dot) *dot = 0;
}
static int match_spec_w(const uint16_t *s, const uint16_t *pat) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return 1;
            for (; *s; s++) if (match_spec_w(s, pat)) return 1;
            return 0;
        }
        if (!*s) return 0;
        if (*pat != '?' && towlower((wint_t)*pat) != towlower((wint_t)*s)) return 0;
        pat++; s++;
    }
    return *s == 0;
}
static void w_PathMatchSpecW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *pat = (const uint16_t *)(uintptr_t)c->rdx;
    if (!s || !pat) { c->rax = 0; return; }
    /* Specs can be ';' separated */
    const uint16_t *cur = pat;
    while (*cur) {
        uint16_t tok[256];
        size_t n = 0;
        while (*cur && *cur != ';' && n + 1 < 256) tok[n++] = *cur++;
        tok[n] = 0;
        if (*cur == ';') cur++;
        if (match_spec_w(s, tok)) { c->rax = 1; return; }
    }
    c->rax = 0;
}

static int compat_mkdirs(const char *path);
/* ---- Shell32 / Userenv / Advapi32 ---- */
static void w_SHGetSpecialFolderPathW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rdx;
    if (!dst) { c->rax = 0; return; }
    int csidl = (int)c->r8 & 0xFF;
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    char px[1024], win[1024];
    if (csidl == 0x28 /* CSIDL_PROFILE */)
        snprintf(px, sizeof(px), "%s", home);
    else if (csidl == 0x05 /* CSIDL_PERSONAL */)
        snprintf(px, sizeof(px), "%s/Documents", home);
    else if (csidl == 0x00 || csidl == 0x10 /* CSIDL_DESKTOP */)
        snprintf(px, sizeof(px), "%s/Desktop", home);
    else
        rt_app_support_dir(home, px, sizeof(px));
    compat_mkdirs(px);
    snprintf(win, sizeof(win), "%s%s", px[0] == '/' ? "C:" : "", px);
    for (char *p = win; *p; p++) if (*p == '/') *p = '\\';
    win32_u8_to_w16(win, dst, 260);
    c->rax = 1;
}
static void w_GetUserProfileDirectoryW(CPU64 *c, void *ud) {
    (void)ud;
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    size_t need = strlen(home) + 1;
    uint32_t cap = c->r8 ? R32(c->r8) : 0;
    if (c->rdx && cap >= need) {
        win32_u8_to_w16(home, (uint16_t *)(uintptr_t)c->rdx, cap);
        if (c->r8) W32(c->r8, (uint32_t)need);
        c->rax = 1;
    } else {
        if (c->r8) W32(c->r8, (uint32_t)need);
        c->rax = 0;
    }
}
static void w_GetUserNameW(CPU64 *c, void *ud) {
    (void)ud;
    const char *u = getenv("USER");
    if (!u) u = "user";
    size_t need = strlen(u) + 1;
    uint32_t cap = c->rdx ? R32(c->rdx) : 0;
    if (c->rcx && cap >= need) {
        win32_u8_to_w16(u, (uint16_t *)(uintptr_t)c->rcx, cap);
        if (c->rdx) W32(c->rdx, (uint32_t)need);
        c->rax = 1;
    } else {
        if (c->rdx) W32(c->rdx, (uint32_t)need);
        c->rax = 0;
    }
}
static void w_InitializeSecurityDescriptor(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 40);
    c->rax = 1;
}
static void w_InitializeAcl(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx >= 8) {
        memset((void *)(uintptr_t)c->rcx, 0, (size_t)c->rdx);
        W8(c->rcx + 0, (uint8_t)c->r8);
        W16(c->rcx + 2, (uint16_t)c->rdx);
    }
    c->rax = 1;
}
static void w_AllocateAndInitializeSid(CPU64 *c, void *ud) {
    (void)ud;
    uint8_t nsub = (uint8_t)c->rdx;
    if (nsub > 15) { c->rax = 0; return; }
    uint64_t out_va = win64_arg_i(c, 10);
    uint8_t *sid = (uint8_t *)calloc(1, 68);
    if (!sid) { c->rax = 0; return; }
    sid[0] = 1; /* Revision */
    sid[1] = nsub;
    if (out_va) W64(out_va, (uint64_t)(uintptr_t)sid);
    c->rax = 1;
}
static void w_CreateWellKnownSid(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out = c->r8, cb_va = c->r9;
    uint32_t need = 16;
    if (out && cb_va && R32(cb_va) >= need) {
        memset((void *)(uintptr_t)out, 0, need);
        W8(out + 0, 1); W8(out + 1, 1);
        W32(cb_va, need);
        c->rax = 1;
    } else {
        if (cb_va) W32(cb_va, need);
        c->rax = 0;
    }
}
static void w_FreeSid(CPU64 *c, void *ud) { (void)ud; free((void *)(uintptr_t)c->rcx); c->rax = 0; }
static void w_GetLengthSid(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    uint8_t cnt = R8(c->rcx + 1);
    c->rax = 8ULL + (uint64_t)cnt * 4ULL;
}
static void w_CopySid(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cap = (uint32_t)c->rcx;
    if (!c->rdx || !c->r8) { c->rax = 0; return; }
    uint32_t len = 8U + (uint32_t)R8(c->r8 + 1) * 4U;
    if (cap < len) { c->rax = 0; return; }
    memcpy((void *)(uintptr_t)c->rdx, (const void *)(uintptr_t)c->r8, len);
    c->rax = 1;
}
static void w_EqualSid(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 0; return; }
    uint32_t l1 = 8U + (uint32_t)R8(c->rcx + 1) * 4U;
    uint32_t l2 = 8U + (uint32_t)R8(c->rdx + 1) * 4U;
    c->rax = (l1 == l2 && memcmp((const void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, l1) == 0) ? 1 : 0;
}

/* ---- OLE32: CoCreateGuid, CLSIDFromString ---- */
static void w_CoCreateGuid(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0x80070057ULL; return; }
    uint8_t g[16];
    arc4random_buf(g, sizeof(g));
    g[7] = (uint8_t)((g[7] & 0x0F) | 0x40); /* UUID v4 */
    g[8] = (uint8_t)((g[8] & 0x3F) | 0x80); /* RFC 4122 */
    memcpy((void *)(uintptr_t)c->rcx, g, 16);
    c->rax = 0; /* S_OK */
}
static void w_CLSIDFromString(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 0x800401F3ULL; return; }
    char s[64];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, s, sizeof(s));
    unsigned int d1, d2, d3, b[8];
    const char *p = (s[0] == '{') ? s + 1 : s;
    if (sscanf(p, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
               &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) == 11) {
        W32(c->rdx + 0, d1);
        W16(c->rdx + 4, (uint16_t)d2);
        W16(c->rdx + 6, (uint16_t)d3);
        for (int i = 0; i < 8; i++) W8(c->rdx + 8 + i, (uint8_t)b[i]);
        c->rax = 0;
        return;
    }
    c->rax = 0x800401F3ULL; /* CO_E_CLASSSTRING */
}

/* ---- DWM / DbgHelp / WinRT ---- */
static void w_DwmIsCompositionEnabled(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W32(c->rcx, 1);
    c->rax = 0; /* S_OK */
}
static void w_DwmGetColorizationColor(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W32(c->rcx, 0xFF0078D7U);
    if (c->rdx) W32(c->rdx, 0);
    c->rax = 0;
}
static void w_DwmGetCompositionTimingInfo(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0x80070057ULL; return; }
    uint32_t sz = R32(c->rdx);
    if (sz >= 8) memset((uint8_t *)(uintptr_t)c->rdx + 4, 0, sz - 4);
    if (sz >= 20) { W32(c->rdx + 4, 60); W32(c->rdx + 8, 1); } /* 60Hz */
    c->rax = 0;
}
static void w_UnDecorateSymbolName(CPU64 *c, void *ud) {
    (void)ud;
    const char *src = (const char *)(uintptr_t)c->rcx;
    char *dst = (char *)(uintptr_t)c->rdx;
    uint32_t cap = (uint32_t)c->r8;
    if (!src || !dst || cap == 0) { c->rax = 0; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
    c->rax = (uint64_t)n;
}
static void w_WindowsCreateString(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->rcx;
    uint32_t len = (uint32_t)c->rdx;
    uint64_t out_va = c->r8;
    if (!out_va) { c->rax = 0x80070057ULL; return; }
    if (len == 0) { W64(out_va, 0); c->rax = 0; return; }
    uint8_t *hs = (uint8_t *)calloc(1, 24 + ((size_t)len + 1) * sizeof(uint16_t));
    if (!hs) { W64(out_va, 0); c->rax = 0x8007000EULL; return; }
    W32((uint64_t)(uintptr_t)(hs + 4), len);
    uint64_t buf_va = (uint64_t)(uintptr_t)(hs + 24);
    W64((uint64_t)(uintptr_t)(hs + 16), buf_va);
    if (src) memcpy(hs + 24, src, (size_t)len * sizeof(uint16_t));
    W64(out_va, (uint64_t)(uintptr_t)hs);
    c->rax = 0;
}
static void w_WindowsDeleteString(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hs = c->rcx;
    if (hs && !(R32(hs) & 1U)) free((void *)(uintptr_t)hs);
    c->rax = 0;
}
static void w_PowerDeterminePlatformRoleEx(CPU64 *c, void *ud) { (void)ud; c->rax = 2; /* PlatformRoleMobile */ }

/* ---- Additional Win32 / BCrypt / HID / Shlwapi / Ole32 / WLDAP32 shims ---- */
static void w_GetComputerNameA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) {
        uint32_t cap = R32(c->rdx);
        const char *nm = "mac-arm64";
        uint32_t len = (uint32_t)strlen(nm);
        if (cap > len) { memcpy((void *)(uintptr_t)c->rcx, nm, len + 1); W32(c->rdx, len); c->rax = 1; return; }
    }
    c->rax = 0;
}
static void w_GetComputerNameW(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) {
        uint32_t cap = R32(c->rdx);
        if (cap > 9) { win32_u8_to_w16("mac-arm64", (uint16_t *)(uintptr_t)c->rcx, cap); W32(c->rdx, 9); c->rax = 1; return; }
    }
    c->rax = 0;
}
static void w_GetUserNameA(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) {
        const char *u = getenv("USER"); if (!u || !u[0]) u = "user";
        uint32_t len = (uint32_t)strlen(u), cap = R32(c->rdx);
        if (cap > len) { memcpy((void *)(uintptr_t)c->rcx, u, len + 1); W32(c->rdx, len + 1); c->rax = 1; return; }
    }
    c->rax = 0;
}
/* The interactive window station and its desktop: callers read their names and the "visible" flag. */
#define HWINSTA_USER 0x51ULL
#define HDESK_USER   0x52ULL
static void w_GetProcessWindowStation(CPU64 *c, void *ud) { (void)ud; c->rax = HWINSTA_USER; }
static void w_GetThreadDesktop(CPU64 *c, void *ud) { (void)ud; c->rax = HDESK_USER; }
static void user_object_information(CPU64 *c, int wide) {
    int index = (int)c->rdx, desk = c->rcx != HWINSTA_USER;
    uint32_t cap = (uint32_t)c->r9, need;
    uint64_t need_p = win64_arg_i(c, 4);
    uint8_t out[32] = {0};
    if (index == 1) { /* UOI_FLAGS: USEROBJECTFLAGS, dwFlags = WSF_VISIBLE for the window station */
        W32((uint64_t)(uintptr_t)out + 8, desk ? 0 : 1);
        need = 12;
    } else if (index == 2 || index == 3) { /* UOI_NAME, UOI_TYPE */
        const char *t = index == 2 ? (desk ? "Default" : "WinSta0") : (desk ? "Desktop" : "WindowStation");
        size_t n = strlen(t) + 1;
        for (size_t i = 0; i < n; i++) out[wide ? i * 2 : i] = (uint8_t)t[i];
        need = (uint32_t)(wide ? n * 2 : n);
    } else { win32_set_last_error(87); c->rax = 0; return; }
    if (need_p) W32(need_p, need);
    if (!c->r8 || cap < need) { win32_set_last_error(122); c->rax = 0; return; } /* ERROR_INSUFFICIENT_BUFFER */
    memcpy((void *)(uintptr_t)c->r8, out, need);
    c->rax = 1;
}
static void w_GetUserObjectInformation(CPU64 *c, void *ud)   { (void)ud; user_object_information(c, 0); }
static void w_GetUserObjectInformation_w(CPU64 *c, void *ud) { (void)ud; user_object_information(c, 1); }
static void w_GetActiveProcessorCount(CPU64 *c, void *ud) {
    (void)ud;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    c->rax = (uint64_t)(n > 0 ? n : 4);
}
static void w_CopyRect(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) { memcpy((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, 16); c->rax = 1; }
    else c->rax = 0;
}
static void w_PathIsRelativeA(CPU64 *c, void *ud) {
    (void)ud;
    const char *p = (const char *)(uintptr_t)c->rcx;
    if (!p || !p[0]) { c->rax = 1; return; }
    c->rax = (p[0] == '/' || p[0] == '\\' || (isalpha((unsigned char)p[0]) && p[1] == ':')) ? 0ULL : 1ULL;
}
static void w_PathIsRelativeW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *p = (const uint16_t *)(uintptr_t)c->rcx;
    if (!p || !p[0]) { c->rax = 1; return; }
    c->rax = (p[0] == '/' || p[0] == '\\' || (p[0] < 128 && isalpha((int)p[0]) && p[1] == ':')) ? 0ULL : 1ULL;
}
static void w_PathIsUNCW(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *p = (const uint16_t *)(uintptr_t)c->rcx;
    c->rax = (p && p[0] == '\\' && p[1] == '\\') ? 1ULL : 0ULL;
}
static void w_PathAppendA(CPU64 *c, void *ud) {
    (void)ud;
    char *d = (char *)(uintptr_t)c->rcx; const char *m = (const char *)(uintptr_t)c->rdx;
    if (d && m) {
        size_t l = strnlen(d, 260);
        if (l >= 260) { c->rax = 0; return; }
        int need_sep = (l > 0 && d[l - 1] != '\\' && d[l - 1] != '/' && m[0] != '\\' && m[0] != '/');
        size_t ml = strlen(m);
        if (l + (size_t)need_sep + ml >= 260) { c->rax = 0; return; }
        if (need_sep) d[l++] = '\\';
        memcpy(d + l, m, ml + 1);
        c->rax = 1;
    } else c->rax = 0;
}
static void w_PathCombineW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *dir = (const uint16_t *)(uintptr_t)c->rdx;
    const uint16_t *f = (const uint16_t *)(uintptr_t)c->r8;
    if (!d) { c->rax = 0; return; }
    char a[1024] = "", b[1024] = "", out[2048];
    if (dir) win32_w16_to_u8(dir, a, sizeof(a));
    if (f)   win32_w16_to_u8(f, b, sizeof(b));
    if (a[0] && b[0]) snprintf(out, sizeof(out), "%s\\%s", a, b);
    else snprintf(out, sizeof(out), "%s%s", a, b);
    win32_u8_to_w16(out, d, 260);
    c->rax = c->rcx;
}
static void w_PathCanonicalizeW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *d = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *s = (const uint16_t *)(uintptr_t)c->rdx;
    if (d && s) {
        size_t i = 0; while (i < 259 && s[i]) { d[i] = s[i]; i++; }
        d[i] = 0; c->rax = 1;
    } else c->rax = 0;
}
static void w_StringFromGUID2(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx || c->r8 < 39) { c->rax = 0; return; }
    uint32_t d1 = R32(c->rcx); uint16_t d2 = R16(c->rcx + 4), d3 = R16(c->rcx + 6);
    const uint8_t *d4 = (const uint8_t *)(uintptr_t)(c->rcx + 8);
    char buf[64];
    snprintf(buf, sizeof(buf), "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             d1, d2, d3, d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]);
    win32_u8_to_w16(buf, (uint16_t *)(uintptr_t)c->rdx, (size_t)c->r8);
    c->rax = 39;
}
static void w_StringFromCLSID(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx || !c->rdx) { c->rax = 0x80070057ULL; return; }
    uint16_t *out = (uint16_t *)calloc(40, 2);
    uint64_t sr = c->rdx, sr8 = c->r8;
    c->rdx = (uint64_t)(uintptr_t)out; c->r8 = 40;
    w_StringFromGUID2(c, NULL);
    c->rdx = sr; c->r8 = sr8;
    W64(c->rdx, (uint64_t)(uintptr_t)out);
    c->rax = 0;
}
static void w_PropVariantCopy(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) { memcpy((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, 24); c->rax = 0; }
    else c->rax = 0x80070057ULL;
}
/* BCrypt hashing (and HMAC) over CommonCrypto; the guest picks the algorithm, MD5 included. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
typedef struct { uint32_t magic, len, block; int hmac_alg; int hmac; } BcAlg;
typedef struct {
    uint32_t magic; int owned; BcAlg alg;
    union { CC_MD5_CTX md5; CC_SHA1_CTX sha1; CC_SHA256_CTX sha256; CC_SHA512_CTX sha512; CCHmacContext hm; } u;
} BcHash;
#define BC_ALG  0x474C4142U
#define BC_HASH 0x48534148U
static void bc_reset(BcHash *h, const void *key, size_t kn) {
    if (h->alg.hmac) { CCHmacInit(&h->u.hm, (CCHmacAlgorithm)h->alg.hmac_alg, key ? key : "", kn); return; }
    switch (h->alg.hmac_alg) {
    case kCCHmacAlgMD5:    CC_MD5_Init(&h->u.md5); break;
    case kCCHmacAlgSHA1:   CC_SHA1_Init(&h->u.sha1); break;
    case kCCHmacAlgSHA256: CC_SHA256_Init(&h->u.sha256); break;
    case kCCHmacAlgSHA384: CC_SHA384_Init(&h->u.sha512); break;
    default:               CC_SHA512_Init(&h->u.sha512); break;
    }
}
static void w_BCryptOpenAlgorithmProvider(CPU64 *c, void *ud) {
    (void)ud;
    static const struct { const char *n; int a; uint32_t len, block; } t[] = {
        { "MD5", kCCHmacAlgMD5, 16, 64 }, { "SHA1", kCCHmacAlgSHA1, 20, 64 }, { "SHA256", kCCHmacAlgSHA256, 32, 64 },
        { "SHA384", kCCHmacAlgSHA384, 48, 128 }, { "SHA512", kCCHmacAlgSHA512, 64, 128 } };
    char nm[64] = "";
    if (!c->rcx || !c->rdx) { c->rax = 0xC000000DULL; return; }
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, nm, sizeof(nm));
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        if (strcmp(nm, t[i].n) != 0) continue;
        BcAlg *a = (BcAlg *)calloc(1, sizeof(*a));
        if (!a) { c->rax = 0xC0000017ULL; return; }
        *a = (BcAlg){ BC_ALG, t[i].len, t[i].block, t[i].a, (c->r9 & 8U) != 0 /* BCRYPT_ALG_HANDLE_HMAC_FLAG */ };
        W64(c->rcx, (uint64_t)(uintptr_t)a);
        c->rax = 0;
        return;
    }
    W64(c->rcx, 0);
    c->rax = 0xC0000225ULL; /* STATUS_NOT_FOUND */
}
static void w_BCryptCloseAlgorithmProvider(CPU64 *c, void *ud) {
    (void)ud;
    BcAlg *a = (BcAlg *)(uintptr_t)c->rcx;
    if (a && a->magic == BC_ALG) { a->magic = 0; free(a); }
    c->rax = 0;
}
static void w_BCryptGetProperty(CPU64 *c, void *ud) {
    (void)ud;
    const uint32_t *m = (const uint32_t *)(uintptr_t)c->rcx;
    const BcAlg *a = !m ? NULL : *m == BC_ALG ? (const BcAlg *)(const void *)m : *m == BC_HASH ? &((const BcHash *)(const void *)m)->alg : NULL;
    char nm[64] = "";
    uint32_t v;
    uint64_t res = win64_arg_i(c, 4);
    if (!a || !c->rdx) { c->rax = 0xC0000008ULL; return; }
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, nm, sizeof(nm));
    if (strcmp(nm, "ObjectLength") == 0) v = (uint32_t)sizeof(BcHash);
    else if (strcmp(nm, "HashDigestLength") == 0) v = a->len;
    else if (strcmp(nm, "HashBlockLength") == 0) v = a->block;
    else { c->rax = 0xC00000BBULL; return; }
    if (res) W32(res, 4);
    if (!c->r8) { c->rax = 0; return; }
    if ((uint32_t)c->r9 < 4) { c->rax = 0xC0000023ULL; return; } /* STATUS_BUFFER_TOO_SMALL */
    W32(c->r8, v);
    c->rax = 0;
}
static void w_BCryptCreateHash(CPU64 *c, void *ud) {
    (void)ud;
    BcAlg *a = (BcAlg *)(uintptr_t)c->rcx;
    if (!a || a->magic != BC_ALG || !c->rdx) { c->rax = 0xC0000008ULL; return; }
    /* The state lives on our heap: the caller's object buffer has no alignment guarantee. */
    BcHash *h = (BcHash *)calloc(1, sizeof(*h));
    if (!h) { c->rax = 0xC0000017ULL; return; }
    h->magic = BC_HASH; h->alg = *a;
    bc_reset(h, (const void *)(uintptr_t)win64_arg_i(c, 4), (uint32_t)win64_arg_i(c, 5));
    W64(c->rdx, (uint64_t)(uintptr_t)h);
    c->rax = 0;
}
static void w_BCryptDuplicateHash(CPU64 *c, void *ud) {
    (void)ud;
    BcHash *h = (BcHash *)(uintptr_t)c->rcx, *n = (h && h->magic == BC_HASH && c->rdx) ? (BcHash *)malloc(sizeof(*n)) : NULL;
    if (!n) { c->rax = 0xC0000008ULL; return; }
    *n = *h;
    W64(c->rdx, (uint64_t)(uintptr_t)n);
    c->rax = 0;
}
static void w_BCryptHashData(CPU64 *c, void *ud) {
    (void)ud;
    BcHash *h = (BcHash *)(uintptr_t)c->rcx;
    const void *p = (const void *)(uintptr_t)c->rdx;
    CC_LONG n = (CC_LONG)c->r8;
    if (!h || h->magic != BC_HASH) { c->rax = 0xC0000008ULL; return; }
    if (h->alg.hmac) CCHmacUpdate(&h->u.hm, p, n);
    else switch (h->alg.hmac_alg) {
    case kCCHmacAlgMD5:    CC_MD5_Update(&h->u.md5, p, n); break;
    case kCCHmacAlgSHA1:   CC_SHA1_Update(&h->u.sha1, p, n); break;
    case kCCHmacAlgSHA256: CC_SHA256_Update(&h->u.sha256, p, n); break;
    case kCCHmacAlgSHA384: CC_SHA384_Update(&h->u.sha512, p, n); break;
    default:               CC_SHA512_Update(&h->u.sha512, p, n); break;
    }
    c->rax = 0;
}
static void w_BCryptFinishHash(CPU64 *c, void *ud) {
    (void)ud;
    BcHash *h = (BcHash *)(uintptr_t)c->rcx;
    uint8_t out[64];
    if (!h || h->magic != BC_HASH) { c->rax = 0xC0000008ULL; return; }
    if (!c->rdx || (uint32_t)c->r8 != h->alg.len) { c->rax = 0xC000000DULL; return; }
    if (h->alg.hmac) CCHmacFinal(&h->u.hm, out);
    else switch (h->alg.hmac_alg) {
    case kCCHmacAlgMD5:    CC_MD5_Final(out, &h->u.md5); break;
    case kCCHmacAlgSHA1:   CC_SHA1_Final(out, &h->u.sha1); break;
    case kCCHmacAlgSHA256: CC_SHA256_Final(out, &h->u.sha256); break;
    case kCCHmacAlgSHA384: CC_SHA384_Final(out, &h->u.sha512); break;
    default:               CC_SHA512_Final(out, &h->u.sha512); break;
    }
    memcpy((void *)(uintptr_t)c->rdx, out, h->alg.len);
    c->rax = 0;
}
static void w_BCryptDestroyHash(CPU64 *c, void *ud) {
    (void)ud;
    BcHash *h = (BcHash *)(uintptr_t)c->rcx;
    if (h && h->magic == BC_HASH) { h->magic = 0; free(h); }
    c->rax = 0;
}
/* Legacy CryptoAPI hashes share the BCrypt state. */
static void w_CryptCreateHash(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out = win64_arg_i(c, 4);
    BcAlg a = { BC_ALG, 0, 64, 0, 0 };
    switch ((uint32_t)c->rdx) {
    case 0x8003U: a.len = 16; a.hmac_alg = kCCHmacAlgMD5; break;
    case 0x8004U: a.len = 20; a.hmac_alg = kCCHmacAlgSHA1; break;
    case 0x800CU: a.len = 32; a.hmac_alg = kCCHmacAlgSHA256; break;
    case 0x800DU: a.len = 48; a.hmac_alg = kCCHmacAlgSHA384; a.block = 128; break;
    case 0x800EU: a.len = 64; a.hmac_alg = kCCHmacAlgSHA512; a.block = 128; break;
    default: win32_set_last_error(0x80090008U); c->rax = 0; return; /* NTE_BAD_ALGID */
    }
    BcHash *h = out ? (BcHash *)calloc(1, sizeof(*h)) : NULL;
    if (!h) { win32_set_last_error(87U); c->rax = 0; return; }
    h->magic = BC_HASH; h->alg = a;
    bc_reset(h, NULL, 0);
    W64(out, (uint64_t)(uintptr_t)h);
    c->rax = 1;
}
static void w_CryptHashData(CPU64 *c, void *ud) { w_BCryptHashData(c, ud); c->rax = c->rax == 0; }
static void w_CryptDestroyHash(CPU64 *c, void *ud) { w_BCryptDestroyHash(c, ud); c->rax = 1; }
static void w_CryptGetHashParam(CPU64 *c, void *ud) {
    (void)ud;
    BcHash *h = (BcHash *)(uintptr_t)c->rcx;
    uint32_t what = (uint32_t)c->rdx;
    if (!h || h->magic != BC_HASH || !c->r9 || (what != 2U && what != 4U)) { win32_set_last_error(87U); c->rax = 0; return; }
    uint32_t need = what == 4U ? 4U : h->alg.len, cap = R32(c->r9);
    W32(c->r9, need);
    if (!c->r8) { c->rax = 1; return; }
    if (cap < need) { win32_set_last_error(234U); c->rax = 0; return; }
    if (what == 4U) { W32(c->r8, h->alg.len); c->rax = 1; return; }
    BcHash copy = *h; /* HP_HASHVAL may be read more than once */
    CPU64 t;
    memset(&t, 0, sizeof(t));
    t.rcx = (uint64_t)(uintptr_t)&copy; t.rdx = c->r8; t.r8 = need;
    w_BCryptFinishHash(&t, NULL);
    c->rax = t.rax == 0;
}
#pragma clang diagnostic pop
/* crypt32 certificate stores and chain validation. Trust decisions are macOS's own (SecTrust),
 * so games validate TLS peers against the system roots, host name included. */
#define CERT_MAGIC 0x54524543U
typedef struct { CFMutableArrayRef certs; } CertStore;
typedef struct { uint8_t ctx[40]; uint32_t magic; int refs; CFDataRef der; CertStore *own; uint8_t info[256]; } CertCtx;
typedef struct { uint8_t ctx[64]; uint32_t magic; int refs; CFMutableArrayRef certs; } CertChain;
static struct {
    SecCertificateRef (*create)(CFAllocatorRef, CFDataRef);
    CFDataRef (*data)(SecCertificateRef);
    SecPolicyRef (*ssl)(Boolean, CFStringRef);
    OSStatus (*trust)(CFTypeRef, CFTypeRef, SecTrustRef *);
    bool (*eval)(SecTrustRef, CFErrorRef *);
} g_sec;
static pthread_once_t g_sec_once = PTHREAD_ONCE_INIT;
static void sec_load(void) {
    void *h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW | RTLD_LOCAL);
    if (!h) return;
    *(void **)&g_sec.ssl = dlsym(h, "SecPolicyCreateSSL");
    *(void **)&g_sec.trust = dlsym(h, "SecTrustCreateWithCertificates");
    *(void **)&g_sec.eval = dlsym(h, "SecTrustEvaluateWithError");
    *(void **)&g_sec.create = dlsym(h, "SecCertificateCreateWithData");
    *(void **)&g_sec.data = dlsym(h, "SecCertificateCopyData");
}
/* Returns 0 when trusted, else the matching CERT_E_* code. The leaf is certs[0]. */
static uint32_t cert_evaluate(CFArrayRef certs, const char *host) {
    uint32_t res = 0x800B010AU; /* CERT_E_CHAINING */
    CFStringRef hs = host ? CFStringCreateWithCString(NULL, host, kCFStringEncodingUTF8) : NULL;
    SecPolicyRef pol = g_sec.ssl ? g_sec.ssl(true, hs) : NULL;
    SecTrustRef tr = NULL;
    if (pol && g_sec.trust && g_sec.eval && g_sec.trust(certs, pol, &tr) == 0 && tr) {
        CFErrorRef err = NULL;
        if (g_sec.eval(tr, &err)) res = 0;
        else if (err) {
            switch ((int)CFErrorGetCode(err)) {
            case -67602: res = 0x800B010FU; break; /* errSecHostNameMismatch  -> CERT_E_CN_NO_MATCH */
            case -67818: res = 0x800B0101U; break; /* errSecCertificateExpired -> CERT_E_EXPIRED */
            case -67820: res = 0x800B010CU; break; /* errSecCertificateRevoked -> CERT_E_REVOKED */
            default:     res = 0x800B0109U; break; /* CERT_E_UNTRUSTEDROOT */
            }
        }
        if (err) CFRelease(err);
    }
    if (tr) CFRelease(tr);
    if (pol) CFRelease(pol);
    if (hs) CFRelease(hs);
    return res;
}
static void w_CertOpenStore(CPU64 *c, void *ud) {
    (void)ud;
    /* CERT_STORE_PROV_MEMORY (2), or a system store, which opens empty: SecTrust supplies the roots. */
    CertStore *st = (CertStore *)calloc(1, sizeof(*st));
    pthread_once(&g_sec_once, sec_load);
    if (st) st->certs = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    c->rax = (uint64_t)(uintptr_t)st;
}
static void w_CertCloseStore(CPU64 *c, void *ud) {
    (void)ud;
    CertStore *st = (CertStore *)(uintptr_t)c->rcx;
    if (st) { if (st->certs) CFRelease(st->certs); free(st); }
    c->rax = 1;
}
static CertCtx *cert_ctx_new(CFDataRef der, uint64_t store) { /* takes over the reference to der */
    CertCtx *x = (CertCtx *)calloc(1, sizeof(*x));
    if (!x) { CFRelease(der); return NULL; }
    x->magic = CERT_MAGIC; x->refs = 1; x->der = der;
    uint64_t b = (uint64_t)(uintptr_t)x;
    W32(b, 1U); /* X509_ASN_ENCODING */
    W64(b + 8, (uint64_t)(uintptr_t)CFDataGetBytePtr(der));
    W32(b + 16, (uint32_t)CFDataGetLength(der));
    W64(b + 24, (uint64_t)(uintptr_t)x->info);
    W64(b + 32, store);
    return x;
}
/* A peer's chain (SecCertificateRef, leaf first) as a CERT_CONTEXT whose store holds the other certificates. */
uint64_t win32_cert_context_from_chain(CFArrayRef chain) {
    pthread_once(&g_sec_once, sec_load);
    CertStore *st = g_sec.data ? (CertStore *)calloc(1, sizeof(*st)) : NULL;
    if (!st) return 0;
    st->certs = CFArrayCreateMutableCopy(NULL, 0, chain);
    CFDataRef d = g_sec.data((SecCertificateRef)(uintptr_t)CFArrayGetValueAtIndex(chain, 0));
    CertCtx *x = d ? cert_ctx_new(d, (uint64_t)(uintptr_t)st) : NULL;
    if (!x) { CFRelease(st->certs); free(st); return 0; }
    x->own = st;
    return (uint64_t)(uintptr_t)x;
}
static void w_CertAddEncodedCertificateToStore(CPU64 *c, void *ud) {
    (void)ud;
    CertStore *st = (CertStore *)(uintptr_t)c->rcx;
    uint64_t out = win64_arg_i(c, 5);
    pthread_once(&g_sec_once, sec_load);
    CFDataRef d = c->r8 && g_sec.create ? CFDataCreate(NULL, (const UInt8 *)(uintptr_t)c->r8, (CFIndex)(uint32_t)c->r9) : NULL;
    SecCertificateRef sc = d ? g_sec.create(NULL, d) : NULL;
    if (out) W64(out, 0);
    if (!sc) { if (d) CFRelease(d); win32_set_last_error(0x8009310BU); c->rax = 0; return; } /* CRYPT_E_ASN1_BADTAG */
    if (st && st->certs) CFArrayAppendValue(st->certs, sc);
    CFRelease(sc);
    if (out) {
        CertCtx *x = cert_ctx_new(d, c->rcx);
        if (!x) { c->rax = 0; return; }
        W64(out, (uint64_t)(uintptr_t)x);
    } else CFRelease(d);
    c->rax = 1;
}
static void w_CertFreeCertificateContext(CPU64 *c, void *ud) {
    (void)ud;
    CertCtx *x = (CertCtx *)(uintptr_t)c->rcx;
    if (x && x->magic == CERT_MAGIC && __atomic_sub_fetch(&x->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        x->magic = 0; CFRelease(x->der);
        if (x->own) { if (x->own->certs) CFRelease(x->own->certs); free(x->own); }
        free(x);
    }
    c->rax = 1;
}
static void w_CertDuplicateCertificateContext(CPU64 *c, void *ud) {
    (void)ud;
    CertCtx *x = (CertCtx *)(uintptr_t)c->rcx;
    if (x && x->magic == CERT_MAGIC) __atomic_add_fetch(&x->refs, 1, __ATOMIC_ACQ_REL);
    c->rax = c->rcx;
}
static void w_CertGetCertificateChain(CPU64 *c, void *ud) {
    (void)ud;
    CertCtx *x = (CertCtx *)(uintptr_t)c->rdx;
    CertStore *extra = (CertStore *)(uintptr_t)c->r9;
    uint64_t out = win64_arg_i(c, 7);
    if (!x || x->magic != CERT_MAGIC || !out) { win32_set_last_error(87U); c->rax = 0; return; }
    if (!extra) extra = (CertStore *)(uintptr_t)R64((uint64_t)(uintptr_t)x + 32);
    CertChain *ch = (CertChain *)calloc(1, sizeof(*ch));
    SecCertificateRef leaf = g_sec.create(NULL, x->der);
    if (!ch || !leaf) { free(ch); if (leaf) CFRelease(leaf); c->rax = 0; return; }
    ch->magic = CERT_MAGIC; ch->refs = 1;
    ch->certs = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    CFArrayAppendValue(ch->certs, leaf);
    CFRelease(leaf);
    if (extra && extra->certs) CFArrayAppendArray(ch->certs, extra->certs, CFRangeMake(0, CFArrayGetCount(extra->certs)));
    uint32_t e = cert_evaluate(ch->certs, NULL);
    uint64_t b = (uint64_t)(uintptr_t)ch;
    W32(b, 56U);
    /* CERT_TRUST_IS_NOT_TIME_VALID 1, IS_REVOKED 4, IS_UNTRUSTED_ROOT 0x20 */
    W32(b + 4, e == 0 ? 0U : e == 0x800B0101U ? 1U : e == 0x800B010CU ? 4U : 0x20U);
    W64(out, b);
    c->rax = 1;
}
static void w_CertFreeCertificateChain(CPU64 *c, void *ud) {
    (void)ud;
    CertChain *ch = (CertChain *)(uintptr_t)c->rcx;
    if (ch && ch->magic == CERT_MAGIC) { ch->magic = 0; CFRelease(ch->certs); free(ch); }
}
static void w_CertVerifyCertificateChainPolicy(CPU64 *c, void *ud) {
    (void)ud;
    CertChain *ch = (CertChain *)(uintptr_t)c->rdx;
    uint64_t para = c->r8, st = c->r9;
    if (!ch || ch->magic != CERT_MAGIC || !st) { win32_set_last_error(87U); c->rax = 0; return; }
    char host[512] = "";
    if (c->rcx == 4 && para) { /* CERT_CHAIN_POLICY_SSL: pvExtraPolicyPara -> SSL_EXTRA.pwszServerName */
        uint64_t ex = R64(para + 8), nm = ex ? R64(ex + 16) : 0;
        if (nm) win32_w16_to_u8((const uint16_t *)(uintptr_t)nm, host, sizeof(host));
    }
    uint32_t e = cert_evaluate(ch->certs, host[0] ? host : NULL);
    W32(st + 4, e);
    W32(st + 8, e ? 0U : 0xFFFFFFFFU);
    W32(st + 12, e ? 0U : 0xFFFFFFFFU);
    c->rax = 1; /* the call succeeded; the verdict is in dwError */
}
static void w_PathCombineA(CPU64 *c, void *ud) {
    (void)ud;
    char *d = (char *)(uintptr_t)c->rcx;
    const char *a = (const char *)(uintptr_t)c->rdx, *b = (const char *)(uintptr_t)c->r8;
    char out[1024];
    if (!d || (!a && !b)) { c->rax = 0; return; }
    if (!a) a = "";
    if (!b) b = "";
    size_t l = strlen(a);
    if (b[0] == '\\' || (b[0] && b[1] == ':')) snprintf(out, sizeof(out), "%s", b);
    else snprintf(out, sizeof(out), "%s%s%s", a, (l && b[0] && a[l - 1] != '\\' && a[l - 1] != '/') ? "\\" : "", b);
    snprintf(d, 260, "%s", out);
    c->rax = c->rcx;
}
static void w_PathStripPathA(CPU64 *c, void *ud) {
    (void)ud;
    char *p = (char *)(uintptr_t)c->rcx, *b = p;
    if (!p) return;
    for (char *q = p; *q; q++) if ((*q == '\\' || *q == '/' || *q == ':') && q[1] && q[1] != '\\') b = q + 1;
    if (b != p) memmove(p, b, strlen(b) + 1);
}
/* DMO_MEDIA_TYPE (x64): pUnk +64, cbFormat +72, pbFormat +80, 88 bytes. */
static void w_MoInitMediaType(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0x80004003ULL; return; }
    memset((void *)(uintptr_t)c->rcx, 0, 88);
    if ((uint32_t)c->rdx) {
        void *aud = NULL;
        RTShimFn fn = rt_find_shim("CoTaskMemAlloc", &aud);
        CPU64 t;
        memset(&t, 0, sizeof(t));
        t.rcx = (uint32_t)c->rdx;
        if (fn) fn(&t, aud);
        if (!t.rax) { c->rax = 0x8007000EULL; return; }
        W64(c->rcx + 80, t.rax);
        W32(c->rcx + 72, (uint32_t)c->rdx);
    }
    c->rax = 0;
}
static void w_MoFreeMediaType(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && R64(c->rcx + 80)) {
        void *fud = NULL;
        RTShimFn fn = rt_find_shim("CoTaskMemFree", &fud);
        CPU64 t;
        memset(&t, 0, sizeof(t));
        t.rcx = R64(c->rcx + 80);
        if (fn) fn(&t, fud);
        W64(c->rcx + 80, 0); W32(c->rcx + 72, 0);
    }
    c->rax = 0;
}
static void w_RtlGetDeviceFamilyInfoEnum(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W64(c->rcx, (10ULL << 48) | (19045ULL << 16)); /* same build GetVersionEx reports */
    if (c->rdx) W32(c->rdx, 3U); /* DEVICEFAMILYINFOENUM_DESKTOP */
    if (c->r8)  W32(c->r8, 3U);  /* DEVICEFAMILYDEVICEFORM_DESKTOP */
}
static void w_CoGetApartmentType(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W32(c->rcx, 1U); /* APTTYPE_MTA */
    if (c->rdx) W32(c->rdx, 0U);
    c->rax = 0;
}
static void w_BCryptFail(CPU64 *c, void *ud) { (void)ud; c->rax = 0xC00000BBULL; /* STATUS_NOT_SUPPORTED */ }
static void w_HidD_GetHidGuid(CPU64 *c, void *ud) {
    (void)ud;
    static const uint8_t k_hid[16] = { 0xB2,0x55,0x1E,0x4D, 0x6F,0xF1, 0xCF,0x11, 0x88,0xCB, 0x00,0x11,0x11,0x00,0x00,0x30 };
    if (c->rcx) memcpy((void *)(uintptr_t)c->rcx, k_hid, 16);
}

static void w_GetSystemTimePreciseAsFileTime(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        uint64_t ft = ((uint64_t)ts.tv_sec + 11644473600ULL) * 10000000ULL + (uint64_t)(ts.tv_nsec / 100);
        W32(c->rcx, (uint32_t)ft);
        W32(c->rcx + 4, (uint32_t)(ft >> 32));
    }
}
static void w_QueryFullProcessImageNameA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t buf = c->r8, psize = c->r9;
    const char *name = (g_rt_argc > 0 && g_rt_argv && g_rt_argv[0]) ? g_rt_argv[0] : "C:\\app.exe";
    uint32_t cap = psize ? R32(psize) : 0;
    size_t n = strlen(name);
    if (!buf || !psize || cap == 0) { c->rax = 0; return; }
    if (n >= cap) n = cap - 1;
    memcpy((void *)(uintptr_t)buf, name, n);
    W8(buf + n, 0);
    W32(psize, (uint32_t)n);
    c->rax = 1;
}
static void w_SetThreadDescription(CPU64 *c, void *ud) { (void)ud; c->rax = 0; /* S_OK */ }
static void w_GetThreadDescription(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        uint16_t *s = (uint16_t *)calloc(1, 2);
        W64(c->rdx, (uint64_t)(uintptr_t)s);
    }
    c->rax = 0;
}

/* ---- Unreal Engine 4/5, Unity, GameMaker, and MSVC C++20 runtime shims ---- */

static uint64_t w_alloc_pages(uint64_t hint, size_t sz) {
    if (sz == 0) sz = 4096;
    sz = (sz + 4095U) & ~(size_t)4095U;
    void *p = mmap((void *)(uintptr_t)hint, sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) {
        p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    }
    return (p == MAP_FAILED) ? 0ULL : (uint64_t)(uintptr_t)p;
}

static void w_VirtualAlloc2(CPU64 *c, void *ud) {
    (void)ud;
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("VirtualAlloc", &sud);
    if (!fn) { c->rax = 0; return; }
    CPU64 tmp = {0};
    tmp.rcx = c->rdx;
    tmp.rdx = c->r8;
    tmp.r8  = c->r9;
    tmp.r9  = win64_arg_i(c, 4);
    fn(&tmp, sud);
    c->rax = tmp.rax;
}

static void w_VirtualAllocFromApp(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = w_alloc_pages(c->rcx, (size_t)c->rdx);
}

static void w_CreateFileMapping2(CPU64 *c, void *ud) {
    (void)ud;
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("CreateFileMappingW", &sud);
    if (!fn) { c->rax = 0; return; }
    uint64_t max_sz = win64_arg_i(c, 5);
    uint64_t stk[6] = {0};
    stk[5] = (uint32_t)max_sz;
    CPU64 tmp = {0};
    tmp.rsp = (uint64_t)(uintptr_t)stk;
    tmp.rcx = c->rcx;
    tmp.rdx = c->rdx;
    tmp.r8  = (uint32_t)c->r9 | (uint32_t)win64_arg_i(c, 4);
    tmp.r9  = (uint32_t)(max_sz >> 32);
    fn(&tmp, sud);
    c->rax = tmp.rax;
}

static void w_MapViewOfFile3(CPU64 *c, void *ud) {
    (void)ud;
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("MapViewOfFile", &sud);
    if (!fn) { c->rax = 0; return; }
    uint64_t off = c->r9;
    uint32_t prot = (uint32_t)win64_arg_i(c, 6);
    uint64_t stk[6] = {0};
    stk[5] = win64_arg_i(c, 4);
    CPU64 tmp = {0};
    tmp.rsp = (uint64_t)(uintptr_t)stk;
    tmp.rcx = c->rcx;
    tmp.rdx = (prot & 0xCCU) ? 0x06U : 0x04U; /* FILE_MAP_READ | optional FILE_MAP_WRITE */
    tmp.r8  = (uint32_t)(off >> 32);
    tmp.r9  = (uint32_t)off;
    fn(&tmp, sud);
    c->rax = tmp.rax;
}

static void w_GetCurrentProcessorNumberEx(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W32(c->rcx, 0);
    c->rax = 0;
}

static void w_GetSystemCpuSetInformation(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t buf = c->rcx;
    uint32_t buflen = (uint32_t)c->rdx;
    uint64_t retlen_p = c->r8;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    if (ncpu > 64) ncpu = 64;
    uint32_t need = (uint32_t)ncpu * 32U;
    if (retlen_p) W32(retlen_p, need);
    if (!buf || buflen < need) {
        c->rax = 0;
        return;
    }
    for (long i = 0; i < ncpu; i++) {
        uint64_t e = buf + (uint64_t)i * 32ULL;
        memset((void *)(uintptr_t)e, 0, 32);
        W32(e + 0, 32);                /* Size */
        W32(e + 4, 0);                 /* CpuSetInformation */
        W32(e + 8, 0x100U + (uint32_t)i); /* Id */
        W16(e + 12, 0);                /* Group */
        W8(e + 14, (uint8_t)i);        /* LogicalProcessorIndex */
        W8(e + 15, (uint8_t)i);        /* CoreIndex */
        W8(e + 16, 0);                 /* LastLevelCacheIndex */
        W8(e + 17, 0);                 /* NumaNodeIndex */
        W8(e + 18, 0);                 /* EfficiencyClass */
    }
    c->rax = 1;
}

static void w_GetSystemTimes(CPU64 *c, void *ud) {
    (void)ud;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t t100 = (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100ULL;
    if (c->rcx) W64(c->rcx, t100 / 2);
    if (c->rdx) W64(c->rdx, t100);
    if (c->r8)  W64(c->r8,  t100 / 4);
    c->rax = 1;
}

static void w_QueryProcessCycleTime(CPU64 *c, void *ud) {
    (void)ud;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t cyc = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    if (c->rdx) W64(c->rdx, cyc);
    c->rax = 1;
}

static void w_GetLogicalDriveStringsW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t n = (uint32_t)c->rcx;
    uint64_t buf = c->rdx;
    static const uint16_t kDrive[5] = {'C', ':', '\\', 0, 0};
    if (buf && n >= 5) memcpy((void *)(uintptr_t)buf, kDrive, sizeof(kDrive));
    c->rax = 4;
}

static void w_GetDpi96(CPU64 *c, void *ud) { (void)ud; c->rax = 96; }
static void w_GetAwarenessPerMonitor(CPU64 *c, void *ud) { (void)ud; c->rax = 2; }
static void w_GetThreadDpiCtx(CPU64 *c, void *ud) { (void)ud; c->rax = (uint64_t)(int64_t)-4; }

static void w_AdjustWindowRectExForDpi(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = c->rcx ? 1 : 0;
}

static void w_GetPointerDevices(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) W32(c->rcx, 0U);
    c->rax = 1;
}

static void w_GetSystemMetricsForDpi(CPU64 *c, void *ud) {
    (void)ud;
    int idx = (int)c->rcx;
    switch (idx) {
        case 0:  case 78: c->rax = 1920; break; /* SM_CXSCREEN / SM_CXVIRTUALSCREEN */
        case 1:  case 79: c->rax = 1080; break; /* SM_CYSCREEN / SM_CYVIRTUALSCREEN */
        case 80: c->rax = 1; break;             /* SM_CMONITORS */
        default: c->rax = 0; break;
    }
}

static void w_PowerGetActiveScheme(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) {
        void *guid = calloc(1, 16);
        W64(c->rdx, (uint64_t)(uintptr_t)guid);
    }
    c->rax = 0;
}

/* ---- Fibers (ConvertThreadToFiber[Ex], CreateFiber[Ex], SwitchToFiber, DeleteFiber,
 * ConvertFiberToThread) ----
 *
 * Every fiber owns a CPU64 (guest registers, guest stack, dispatch cache) and a host
 * stack, because lifted frames keep their CPU64 pointer on the host stack. A fiber may
 * resume on another OS thread (job systems do that), so on each switch the target CPU64
 * takes the running thread's TEB (gs_base), and the TEB's FiberData (+0x20) and
 * StackBase/StackLimit (+0x08/+0x10) follow the fiber, as on Windows. GetCurrentFiber()
 * and GetFiberData() are inline TEB reads in guest code, so they work unchanged. Host
 * stacks are swapped by w32_fiber_swap (AAPCS64 callee-saved registers only).
 *
 * Known limit: SEH and setjmp bookkeeping are thread-locals in runtime64.c, so an
 * exception or longjmp that crosses a fiber switch is not separated per fiber.
 */
#if !defined(__aarch64__)
#error "win32 fibers: host stack switching is implemented for arm64 only"
#endif

#define TEB_STACK_BASE  0x08
#define TEB_STACK_LIMIT 0x10
#define TEB_FIBER_DATA  0x20

#define FIBER_MAGIC              0x5245424946323357ULL /* "W32FIBER" */
#define FIBER_DEFAULT_GUEST_STACK (1u << 20)
#define FIBER_MIN_GUEST_STACK     (256u << 10)
#define FIBER_HOST_STACK          (4u << 20)
#define SWAP_FRAME_BYTES          160

typedef struct Win32Fiber {
    uint64_t param;            /* +0x00: GetFiberData() reads *(void **)GetCurrentFiber() */
    uint64_t magic;
    uint64_t start;            /* guest LPFIBER_START_ROUTINE */
    CPU64   *cpu;              /* register file the fiber's lifted frames use */
    int      owns_cpu;         /* 0: a converted thread, cpu belongs to the thread */
    uint64_t stack_hi, stack_lo; /* guest stack, published as TEB StackBase/StackLimit */
    void    *host_sp;          /* saved host sp while suspended */
    void    *host_stack;
    size_t   host_stack_size;
} Win32Fiber;

void w32_fiber_swap(void **save_sp, void *load_sp);
void w32_fiber_trampoline(void);
void w32_fiber_entry(Win32Fiber *f);

/* Save x19-x30 and d8-d15 on the current stack, store sp in *save_sp, load
 * load_sp, restore the same set from it and return into the other context.
 * A new fiber's frame has x19 = fiber and x30 = w32_fiber_trampoline. */
__asm__(
    ".text\n"
    ".p2align 2\n"
    ".globl _w32_fiber_swap\n"
    "_w32_fiber_swap:\n"
    "    sub  sp, sp, #160\n"
    "    stp  x19, x20, [sp, #0]\n"
    "    stp  x21, x22, [sp, #16]\n"
    "    stp  x23, x24, [sp, #32]\n"
    "    stp  x25, x26, [sp, #48]\n"
    "    stp  x27, x28, [sp, #64]\n"
    "    stp  x29, x30, [sp, #80]\n"
    "    stp  d8,  d9,  [sp, #96]\n"
    "    stp  d10, d11, [sp, #112]\n"
    "    stp  d12, d13, [sp, #128]\n"
    "    stp  d14, d15, [sp, #144]\n"
    "    mov  x9, sp\n"
    "    str  x9, [x0]\n"
    "    mov  sp, x1\n"
    "    ldp  x19, x20, [sp, #0]\n"
    "    ldp  x21, x22, [sp, #16]\n"
    "    ldp  x23, x24, [sp, #32]\n"
    "    ldp  x25, x26, [sp, #48]\n"
    "    ldp  x27, x28, [sp, #64]\n"
    "    ldp  x29, x30, [sp, #80]\n"
    "    ldp  d8,  d9,  [sp, #96]\n"
    "    ldp  d10, d11, [sp, #112]\n"
    "    ldp  d12, d13, [sp, #128]\n"
    "    ldp  d14, d15, [sp, #144]\n"
    "    add  sp, sp, #160\n"
    "    ret\n"
    ".p2align 2\n"
    ".globl _w32_fiber_trampoline\n"
    "_w32_fiber_trampoline:\n"
    "    mov  x0, x19\n"
    "    bl   _w32_fiber_entry\n"
    "    brk  #1\n");

static Win32Fiber *fiber_from(uint64_t addr) {
    Win32Fiber *f = (Win32Fiber *)(uintptr_t)addr;
    return (f && f->magic == FIBER_MAGIC) ? f : NULL;
}

static Win32Fiber *current_fiber(const CPU64 *c) {
    return c->gs_base ? fiber_from(R64(c->gs_base + TEB_FIBER_DATA)) : NULL;
}

void w32_fiber_entry(Win32Fiber *f) {
    rt_invoke_win64(f->cpu, f->start, f->param, 0, 0, 0, 0, 0);
    /* On Windows a fiber start routine that returns exits the thread. */
    fprintf(stderr, "[win32] fiber start routine 0x%llx returned; exiting thread\n",
            (unsigned long long)f->start);
    /* shortcut: exiting from a running fiber leaks its host stack and CPU64 until exit (active stack cannot be unmapped). */
    win32_notify_thread_exit();
    pthread_exit(NULL);
}

static Win32Fiber *convert_thread(CPU64 *c, uint64_t param) {
    if (!c->gs_base || current_fiber(c)) return NULL; /* ERROR_ALREADY_FIBER */
    Win32Fiber *f = (Win32Fiber *)calloc(1, sizeof(*f));
    if (!f) return NULL;
    f->magic = FIBER_MAGIC;
    f->param = param;
    f->cpu = c;
    f->stack_hi = R64(c->gs_base + TEB_STACK_BASE);
    f->stack_lo = R64(c->gs_base + TEB_STACK_LIMIT);
    W64(c->gs_base + TEB_FIBER_DATA, (uint64_t)(uintptr_t)f);
    return f;
}

static Win32Fiber *create_fiber(size_t guest_stack, uint64_t start, uint64_t param) {
    if (!start) return NULL;
    if (guest_stack == 0) guest_stack = FIBER_DEFAULT_GUEST_STACK;
    if (guest_stack < FIBER_MIN_GUEST_STACK) guest_stack = FIBER_MIN_GUEST_STACK;
    Win32Fiber *f = (Win32Fiber *)calloc(1, sizeof(*f));
    CPU64 *cpu = (CPU64 *)calloc(1, sizeof(*cpu));
    void *host = mmap(NULL, FIBER_HOST_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (!f || !cpu || host == MAP_FAILED) {
        free(f); free(cpu);
        if (host != MAP_FAILED) munmap(host, FIBER_HOST_STACK);
        return NULL;
    }
    mprotect(host, (size_t)getpagesize(), PROT_NONE); /* guard page */

    CPU64 *running = g_tls_cpu; /* rt_init_thread_cpu() claims g_tls_cpu */
    rt_init_thread_cpu(cpu, guest_stack);
    g_tls_cpu = running;

    f->magic = FIBER_MAGIC;
    f->param = param;
    f->start = start;
    f->cpu = cpu;
    f->owns_cpu = 1;
    f->stack_hi = R64(cpu->gs_base + TEB_STACK_BASE);
    f->stack_lo = R64(cpu->gs_base + TEB_STACK_LIMIT);
    f->host_stack = host;
    f->host_stack_size = FIBER_HOST_STACK;

    uint64_t *frame = (uint64_t *)((uint8_t *)host + FIBER_HOST_STACK - SWAP_FRAME_BYTES);
    memset(frame, 0, SWAP_FRAME_BYTES);
    frame[0] = (uint64_t)(uintptr_t)f;                     /* x19 */
    frame[11] = (uint64_t)(uintptr_t)w32_fiber_trampoline; /* x30 (x29 = 0 ends backtraces) */
    f->host_sp = frame;
    return f;
}

static void switch_to(CPU64 *c, Win32Fiber *to) {
    Win32Fiber *cur = current_fiber(c);
    if (!to || !cur || cur == to) return; /* switching from a non-fiber thread is undefined */
    uint64_t teb = c->gs_base;
    to->cpu->gs_base = teb;
    to->cpu->fs_base = c->fs_base;
    W64(teb + TEB_FIBER_DATA, (uint64_t)(uintptr_t)to);
    W64(teb + TEB_STACK_BASE, to->stack_hi);
    W64(teb + TEB_STACK_LIMIT, to->stack_lo);
    g_tls_cpu = to->cpu;
    /* When this returns, whoever switched back to cur (possibly on another
     * thread) has already published cur's TEB state and g_tls_cpu. */
    w32_fiber_swap(&cur->host_sp, to->host_sp);
}

static void delete_fiber(CPU64 *c, Win32Fiber *f) {
    if (!f) return;
    if (f == current_fiber(c)) {
        /* Windows: deleting the running fiber exits the thread. */
        fprintf(stderr, "[win32] DeleteFiber on the running fiber; exiting thread\n");
        /* shortcut: self-deleting the running fiber leaks its host stack and CPU64 until exit (active stack cannot be unmapped). */
        win32_notify_thread_exit();
        pthread_exit(NULL);
    }
    f->magic = 0;
    if (f->owns_cpu) {
        rt_destroy_thread_cpu(f->cpu);
        free(f->cpu);
        munmap(f->host_stack, f->host_stack_size);
    }
    free(f);
}

/* ---- kernel32 shims ---- */
static void w_ConvertThreadToFiber(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)convert_thread(c, c->rcx);
}
static void w_ConvertThreadToFiberEx(CPU64 *c, void *ud) {
    (void)ud; /* dwFlags (FIBER_FLAG_FLOAT_SWITCH): float state is per CPU64 anyway */
    c->rax = (uint64_t)(uintptr_t)convert_thread(c, c->rcx);
}
static void w_CreateFiber(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)(uintptr_t)create_fiber((size_t)c->rcx, c->rdx, c->r8);
}
static void w_CreateFiberEx(CPU64 *c, void *ud) {
    (void)ud;
    size_t commit = (size_t)c->rcx, reserve = (size_t)c->rdx;
    c->rax = (uint64_t)(uintptr_t)create_fiber(reserve > commit ? reserve : commit, c->r9,
                                               win64_arg_i(c, 4));
}
static void w_SwitchToFiber(CPU64 *c, void *ud) {
    (void)ud;
    switch_to(c, fiber_from(c->rcx));
}
static void w_DeleteFiber(CPU64 *c, void *ud) {
    (void)ud;
    delete_fiber(c, fiber_from(c->rcx));
}
static void w_ConvertFiberToThread(CPU64 *c, void *ud) {
    (void)ud;
    Win32Fiber *f = current_fiber(c);
    if (!f) { c->rax = 0; return; }
    W64(c->gs_base + TEB_FIBER_DATA, 0);
    f->magic = 0;
    if (!f->owns_cpu) free(f);
    /* shortcut: converting a created fiber leaves its host stack and CPU64 allocated while the thread keeps running on them. */
    c->rax = 1;
}

static void w_GetQueuedCompletionStatusEx(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p_removed = c->r9;
    uint32_t timeout_ms = (uint32_t)win64_arg_i(c, 4);
    if (p_removed) W32(p_removed, 0);
    if (timeout_ms > 0 && timeout_ms != 0xFFFFFFFFU) {
        uint32_t ms = timeout_ms > 10 ? 10 : timeout_ms;
        struct timespec ts = {0, (long)ms * 1000000L};
        nanosleep(&ts, NULL);
    }
    c->rax = 0;
}

/* Real pthread-backed C++20 std::atomic::wait / notify_one / notify_all */
#define ATOMIC_WAIT_BUCKETS 64
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
} AtomicWaitBucket;
static AtomicWaitBucket g_aw_buckets[ATOMIC_WAIT_BUCKETS];
static pthread_once_t g_aw_once = PTHREAD_ONCE_INIT;

static void aw_init_buckets(void) {
    for (int i = 0; i < ATOMIC_WAIT_BUCKETS; i++) {
        pthread_mutex_init(&g_aw_buckets[i].mu, NULL);
        pthread_cond_init(&g_aw_buckets[i].cv, NULL);
    }
}

static AtomicWaitBucket *aw_bucket(uint64_t addr) {
    pthread_once(&g_aw_once, aw_init_buckets);
    return &g_aw_buckets[(addr >> 3) & (ATOMIC_WAIT_BUCKETS - 1)];
}

static void w_std_atomic_wait(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t addr = c->rcx, cmp = c->rdx;
    size_t sz = (size_t)c->r8;
    uint32_t timeout_ms = (uint32_t)c->r9;
    if (!addr || !cmp || sz == 0 || sz > 64) { c->rax = 1; return; }
    AtomicWaitBucket *b = aw_bucket(addr);
    pthread_mutex_lock(&b->mu);
    int ok = 1;
    if (memcmp((const void *)(uintptr_t)addr, (const void *)(uintptr_t)cmp, sz) == 0) {
        if (timeout_ms == 0xFFFFFFFFU) {
            while (memcmp((const void *)(uintptr_t)addr, (const void *)(uintptr_t)cmp, sz) == 0) {
                pthread_cond_wait(&b->cv, &b->mu);
            }
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += timeout_ms / 1000U;
            ts.tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            int r = pthread_cond_timedwait(&b->cv, &b->mu, &ts);
            if (r == ETIMEDOUT &&
                memcmp((const void *)(uintptr_t)addr, (const void *)(uintptr_t)cmp, sz) == 0) {
                ok = 0;
            }
        }
    }
    pthread_mutex_unlock(&b->mu);
    c->rax = (uint64_t)ok;
}

static void w_std_atomic_notify_one(CPU64 *c, void *ud) {
    (void)ud;
    AtomicWaitBucket *b = aw_bucket(c->rcx);
    pthread_mutex_lock(&b->mu);
    pthread_cond_signal(&b->cv);
    pthread_mutex_unlock(&b->mu);
    c->rax = 0;
}

static void w_std_atomic_notify_all(CPU64 *c, void *ud) {
    (void)ud;
    AtomicWaitBucket *b = aw_bucket(c->rcx);
    pthread_mutex_lock(&b->mu);
    pthread_cond_broadcast(&b->cv);
    pthread_mutex_unlock(&b->mu);
    c->rax = 0;
}

static void w_Thrd_yield(CPU64 *c, void *ud) {
    (void)ud;
    sched_yield();
    c->rax = 0;
}

/* 3D Spatial Audio (X3DAudio) */
static void w_X3DAudioInitialize(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t mask = (uint32_t)c->rcx;
    float sos = win64_arg_f(c, 1);
    uint64_t inst = c->r8;
    if (inst) {
        memset((void *)(uintptr_t)inst, 0, 20);
        W32(inst + 0, mask ? mask : 3U);
        memcpy((void *)(uintptr_t)(inst + 4), &sos, sizeof(float));
    }
    c->rax = 0; /* S_OK */
}

static void w_X3DAudioCalculate(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p_listener = c->rdx;
    uint64_t p_emitter = c->r8;
    uint64_t p_dsp = win64_arg_i(c, 4);
    if (!p_dsp) { c->rax = 0; return; }
    float lx = 0, ly = 0, lz = 0, ex = 0, ey = 0, ez = 0;
    float fx = 0, fy = 0, fz = 1, ux = 0, uy = 1, uz = 0;
    float scaler = 1.0f;
    if (p_listener) {
        memcpy(&fx, (const void *)(uintptr_t)(p_listener + 0), 4);
        memcpy(&fy, (const void *)(uintptr_t)(p_listener + 4), 4);
        memcpy(&fz, (const void *)(uintptr_t)(p_listener + 8), 4);
        memcpy(&ux, (const void *)(uintptr_t)(p_listener + 12), 4);
        memcpy(&uy, (const void *)(uintptr_t)(p_listener + 16), 4);
        memcpy(&uz, (const void *)(uintptr_t)(p_listener + 20), 4);
        memcpy(&lx, (const void *)(uintptr_t)(p_listener + 24), 4);
        memcpy(&ly, (const void *)(uintptr_t)(p_listener + 28), 4);
        memcpy(&lz, (const void *)(uintptr_t)(p_listener + 32), 4);
    }
    if (p_emitter) {
        memcpy(&ex, (const void *)(uintptr_t)(p_emitter + 24), 4);
        memcpy(&ey, (const void *)(uintptr_t)(p_emitter + 28), 4);
        memcpy(&ez, (const void *)(uintptr_t)(p_emitter + 32), 4);
        float sc = 0.0f;
        memcpy(&sc, (const void *)(uintptr_t)(p_emitter + 68), 4);
        if (sc > 0.0001f) scaler = sc;
    }
    float dx = ex - lx, dy = ey - ly, dz = ez - lz;
    float dist = sqrtf(dx * dx + dy * dy + dz * dz);
    float gain = 1.0f / (1.0f + dist / scaler);
    /* Right vector = up x front */
    float rx = uy * fz - uz * fy, ry = uz * fx - ux * fz, rz = ux * fy - uy * fx;
    float rlen = sqrtf(rx * rx + ry * ry + rz * rz);
    float pan = 0.0f;
    if (dist > 0.0001f && rlen > 0.0001f) {
        pan = (dx * rx + dy * ry + dz * rz) / (dist * rlen);
        if (pan < -1.0f) pan = -1.0f;
        if (pan >  1.0f) pan =  1.0f;
    }
    float panL = gain * sqrtf(0.5f * (1.0f - pan));
    float panR = gain * sqrtf(0.5f * (1.0f + pan));

    /* X3DAUDIO_DSP_SETTINGS (Win64): pMatrixCoefficients(+0), pDelayTimes(+8),
       SrcChannelCount(+16), DstChannelCount(+20), LPFDirect(+24), LPFReverb(+28),
       ReverbLevel(+32), DopplerFactor(+36), EmitterToListenerAngle(+40),
       EmitterToListenerDistance(+44) */
    uint64_t p_mat = R64(p_dsp + 0);
    uint32_t src_ch = R32(p_dsp + 16);
    uint32_t dst_ch = R32(p_dsp + 20);
    if (p_mat && src_ch > 0 && dst_ch > 0 && src_ch <= 16 && dst_ch <= 16) {
        for (uint32_t d = 0; d < dst_ch; d++) {
            float g = (dst_ch == 1) ? gain : (d == 0 ? panL : (d == 1 ? panR : gain * 0.5f));
            for (uint32_t s = 0; s < src_ch; s++) {
                uint64_t idx = (uint64_t)d * src_ch + s;
                memcpy((void *)(uintptr_t)(p_mat + idx * 4ULL), &g, 4);
            }
        }
    }
    float doppler = 1.0f;
    memcpy((void *)(uintptr_t)(p_dsp + 36), &doppler, 4);
    memcpy((void *)(uintptr_t)(p_dsp + 44), &dist, 4);
    c->rax = 0;
}

static void w_XInputGetKeystroke(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = 4306; /* ERROR_EMPTY */
}

/* WinRT HSTRING_HEADER backed reference strings */
static void w_WindowsCreateStringReference(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t src = c->rcx;
    uint32_t len = (uint32_t)c->rdx;
    uint64_t hdr = c->r8;
    uint64_t out_hs = c->r9;
    if (!hdr || !out_hs) { c->rax = 0x80070057ULL; return; }
    memset((void *)(uintptr_t)hdr, 0, 24);
    W32(hdr + 0, 1U);     /* HSTRING_REFERENCE_FLAG */
    W32(hdr + 4, len);
    W64(hdr + 16, src);
    W64(out_hs, hdr);
    c->rax = 0; /* S_OK */
}

static void w_WindowsGetStringRawBuffer(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hs = c->rcx;
    uint64_t p_len = c->rdx;
    if (!hs) {
        if (p_len) W32(p_len, 0);
        static const uint16_t kEmpty = 0;
        c->rax = (uint64_t)(uintptr_t)&kEmpty;
        return;
    }
    uint32_t len = R32(hs + 4);
    uint64_t ptr = R64(hs + 16);
    if (p_len) W32(p_len, len);
    c->rax = ptr;
}

static void w_WindowsDuplicateString(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hs = c->rcx, out_va = c->rdx;
    if (!out_va) { c->rax = 0x80070057ULL; return; }
    if (!hs) { W64(out_va, 0); c->rax = 0; return; }
    uint32_t len = R32(hs + 4);
    uint64_t ptr = R64(hs + 16);
    uint8_t *dup = (uint8_t *)calloc(1, 24 + ((size_t)len + 1) * 2);
    if (!dup) { W64(out_va, 0); c->rax = 0x8007000EULL; return; }
    W32((uint64_t)(uintptr_t)(dup + 4), len);
    uint64_t buf_va = (uint64_t)(uintptr_t)(dup + 24);
    W64((uint64_t)(uintptr_t)(dup + 16), buf_va);
    if (ptr && len) memcpy(dup + 24, (const void *)(uintptr_t)ptr, (size_t)len * 2);
    W64(out_va, (uint64_t)(uintptr_t)dup);
    c->rax = 0;
}

static void w_WindowsCompareStringOrdinal(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t h1 = c->rcx, h2 = c->rdx, out_va = c->r8;
    if (!out_va) { c->rax = 0x80070057ULL; return; }
    uint32_t l1 = h1 ? R32(h1 + 4) : 0, l2 = h2 ? R32(h2 + 4) : 0;
    const uint16_t *p1 = h1 ? (const uint16_t *)(uintptr_t)R64(h1 + 16) : NULL;
    const uint16_t *p2 = h2 ? (const uint16_t *)(uintptr_t)R64(h2 + 16) : NULL;
    uint32_t n = l1 < l2 ? l1 : l2;
    int32_t cmp = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint16_t a = p1 ? p1[i] : 0, b = p2 ? p2[i] : 0;
        if (a != b) { cmp = (a < b) ? -1 : 1; break; }
    }
    if (cmp == 0 && l1 != l2) cmp = (l1 < l2) ? -1 : 1;
    W32(out_va, (uint32_t)cmp);
    c->rax = 0;
}

static void w_PropVariantInit(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 24);
    c->rax = 0;
}

static uint32_t compat_errno_to_win32(int err) {
    switch (err) {
        case 0:            return 0U;
        case EACCES:
        case EPERM:        return 5U;   /* ERROR_ACCESS_DENIED */
        case ENOENT:       return 3U;   /* ERROR_PATH_NOT_FOUND */
        case ENOTDIR:      return 267U; /* ERROR_DIRECTORY */
        case ENAMETOOLONG: return 206U; /* ERROR_FILENAME_EXCED_RANGE */
        case ENOSPC:       return 112U; /* ERROR_DISK_FULL */
        case EEXIST:       return 183U; /* ERROR_ALREADY_EXISTS */
        default:           return 1U;
    }
}

static int compat_mkdirs(const char *path) {
    char tmp[1024];
    if (!path || !path[0]) { win32_set_last_error(161U); return 161; }
    win32_path_to_posix(path, tmp, sizeof(tmp));
    size_t n = strlen(tmp);
    if (n == 0 || n >= sizeof(tmp)) { win32_set_last_error(161U); return 161; }
    while (n > 1 && tmp[n - 1] == '/') tmp[--n] = '\0';
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                uint32_t we = compat_errno_to_win32(errno);
                win32_set_last_error(we);
                return (int)we;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0) {
        int e = errno;
        struct stat st;
        if (e == EEXIST && stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) {
            win32_set_last_error(0);
            return 0;
        }
        uint32_t we = compat_errno_to_win32(e);
        win32_set_last_error(we);
        return (int)we;
    }
    win32_set_last_error(0);
    return 0;
}

static void w_SHCreateDirectoryExA(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { win32_set_last_error(161U); c->rax = 161; return; }
    c->rax = (uint64_t)(uint32_t)compat_mkdirs((const char *)(uintptr_t)c->rdx);
}

static void w_SHCreateDirectoryExW(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { win32_set_last_error(161U); c->rax = 161; return; }
    char buf[1024];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, buf, sizeof(buf));
    c->rax = (uint64_t)(uint32_t)compat_mkdirs(buf);
}

static void w_CheckTokenMembership(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8) W32(c->r8, 0);
    c->rax = 1;
}

/* Additional UCRT / VCRuntime / UE4 Win64 helpers */
static void w_crt_wcstoi64(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *w = (const uint16_t *)(uintptr_t)c->rcx;
    uint64_t endp = c->rdx;
    int base = (int)c->r8;
    if (!w) { if (endp) W64(endp, 0); c->rax = 0; return; }
    char buf[128];
    size_t i = 0;
    while (w[i] && i + 1 < sizeof(buf)) { buf[i] = (char)(w[i] & 0x7F); i++; }
    buf[i] = '\0';
    char *ep = NULL;
    int64_t v = strtoll(buf, &ep, base);
    if (endp) W64(endp, c->rcx + (uint64_t)(ep - buf) * 2ULL);
    c->rax = (uint64_t)v;
}

static void w_crt_wtoi64(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *w = (const uint16_t *)(uintptr_t)c->rcx;
    if (!w) { c->rax = 0; return; }
    char buf[128];
    size_t i = 0;
    while (w[i] && i + 1 < sizeof(buf)) { buf[i] = (char)(w[i] & 0x7F); i++; }
    buf[i] = '\0';
    c->rax = (uint64_t)strtoll(buf, NULL, 10);
}

static void w_crt_wtof(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *w = (const uint16_t *)(uintptr_t)c->rcx;
    double v = 0.0;
    if (w) {
        char buf[128];
        size_t i = 0;
        while (w[i] && i + 1 < sizeof(buf)) { buf[i] = (char)(w[i] & 0x7F); i++; }
        buf[i] = '\0';
        v = strtod(buf, NULL);
    }
    c->xmm[0].df[0] = v;
}

static void w_crt_div(CPU64 *c, void *ud) {
    (void)ud;
    int32_t num = (int32_t)c->rcx, den = (int32_t)c->rdx;
    int32_t q = den ? (num / den) : 0;
    int32_t r = den ? (num % den) : 0;
    c->rax = ((uint64_t)(uint32_t)q) | (((uint64_t)(uint32_t)r) << 32);
}

static void w_crt_wcsrchr(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *w = (const uint16_t *)(uintptr_t)c->rcx;
    uint16_t ch = (uint16_t)c->rdx;
    if (!w) { c->rax = 0; return; }
    const uint16_t *last = NULL;
    for (;;) {
        if (*w == ch) last = w;
        if (*w == 0) break;
        w++;
    }
    c->rax = (uint64_t)(uintptr_t)last;
}

static void w_crt_dtest(CPU64 *c, void *ud) {
    (void)ud;
    double v = 0.0;
    if (c->rcx) memcpy(&v, (const void *)(uintptr_t)c->rcx, sizeof(double));
    int cls = fpclassify(v);
    c->rax = (cls == FP_NAN) ? 2 : (cls == FP_INFINITE) ? 1 : (cls == FP_ZERO) ? 0 : (uint64_t)-1;
}

static void w_crt_fpclass(CPU64 *c, void *ud) {
    (void)ud;
    double v = c->xmm[0].df[0];
    if (isnan(v)) c->rax = 0x0002; /* _FPCLASS_QNAN */
    else if (isinf(v)) c->rax = signbit(v) ? 0x0004 : 0x0200;
    else if (v == 0.0) c->rax = signbit(v) ? 0x0020 : 0x0040;
    else c->rax = signbit(v) ? 0x0008 : 0x0100;
}

static void w_std_type_info_name(CPU64 *c, void *ud) {
    (void)ud;
    /* __std_type_info_data: { const char *_UndecoratedName; char _DecoratedName[1]; } */
    uint64_t data = c->rcx;
    if (!data) { c->rax = (uint64_t)(uintptr_t)"unknown"; return; }
    uint64_t undec = R64(data);
    c->rax = undec ? undec : (data + 8);
}

static void w_std_type_info_compare(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t a = c->rcx, b = c->rdx;
    if (a == b) { c->rax = 0; return; }
    if (!a || !b) { c->rax = a ? 1 : (uint64_t)(int64_t)-1; return; }
    int r = strcmp((const char *)(uintptr_t)(a + 8), (const char *)(uintptr_t)(b + 8));
    c->rax = (uint64_t)(int64_t)r;
}

static void w_PathAppendW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->rcx;
    const uint16_t *more = (const uint16_t *)(uintptr_t)c->rdx;
    if (!dst || !more) { c->rax = 0; return; }
    size_t n = 0;
    while (dst[n] && n < 250) n++;
    if (n > 0 && dst[n - 1] != '\\' && dst[n - 1] != '/' && more[0] != '\\' && more[0] != '/') {
        dst[n++] = '\\';
    }
    size_t j = 0;
    while (more[j] && n + 1 < 260) dst[n++] = more[j++];
    dst[n] = 0;
    c->rax = 1;
}

static void w_PathRemoveFileSpecW(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t *p = (uint16_t *)(uintptr_t)c->rcx;
    if (!p) { c->rax = 0; return; }
    size_t n = 0, last = (size_t)-1;
    while (p[n]) {
        if (p[n] == '\\' || p[n] == '/') last = n;
        n++;
    }
    if (last != (size_t)-1) { p[last] = 0; c->rax = 1; }
    else { c->rax = 0; }
}

static void w_GetUserPreferredUILanguages(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 1);
    static const uint16_t kEnUs[7] = {'e', 'n', '-', 'U', 'S', 0, 0};
    uint64_t p_sz = c->r9;
    uint32_t cap = p_sz ? R32(p_sz) : 0;
    if (p_sz) W32(p_sz, 7);
    if (c->r8 && cap >= 7) {
        memcpy((void *)(uintptr_t)c->r8, kEnUs, sizeof(kEnUs));
        c->rax = 1;
    } else if (!c->r8) {
        c->rax = 1;
    } else {
        c->rax = 0;
    }
}

static void w_IdnToAscii(CPU64 *c, void *ud) {
    (void)ud;
    const uint16_t *src = (const uint16_t *)(uintptr_t)c->rdx;
    int slen = (int)c->r8;
    uint16_t *dst = (uint16_t *)(uintptr_t)c->r9;
    int dcap = (int)win64_arg_i(c, 4);
    if (!src) { c->rax = 0; return; }
    int n = 0;
    while ((slen < 0 ? src[n] != 0 : n < slen)) n++;
    if (slen < 0) n++; /* include NUL */
    if (dst && dcap >= n) memcpy(dst, src, (size_t)n * 2U);
    c->rax = (uint64_t)n;
}

static void w_IIDFromString(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) memset((void *)(uintptr_t)c->rdx, 0, 16);
    c->rax = 0;
}

/* MSVC std::call_once (?_Execute_once@std@@...) + __ExceptionPtr* */
static pthread_mutex_t g_std_once_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_std_once_cv = PTHREAD_COND_INITIALIZER;
static uint64_t g_std_once_active[64];
static int g_std_once_n = 0;
static void w_std_Execute_once(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t flag_va = c->rcx;
    uint64_t cb_va   = c->rdx;
    uint64_t pv      = c->r8;
    if (!flag_va) { c->rax = 0; return; }
    pthread_mutex_lock(&g_std_once_mu);
    for (;;) {
        if (__atomic_load_n((uint64_t *)(uintptr_t)flag_va, __ATOMIC_ACQUIRE) != 0) {
            pthread_mutex_unlock(&g_std_once_mu);
            c->rax = 1;
            return;
        }
        int busy = 0;
        for (int i = 0; i < g_std_once_n; i++) if (g_std_once_active[i] == flag_va) { busy = 1; break; }
        if (!busy) break;
        pthread_cond_wait(&g_std_once_cv, &g_std_once_mu);
    }
    int slot = (g_std_once_n < 64) ? g_std_once_n++ : -1;
    if (slot >= 0) g_std_once_active[slot] = flag_va;
    pthread_mutex_unlock(&g_std_once_mu);
    uint64_t ctx_out = 0;
    uint64_t ok = 1;
    if (cb_va) ok = rt_invoke_win64(c, cb_va, flag_va, pv, (uint64_t)(uintptr_t)&ctx_out, 0, 0, 0);
    pthread_mutex_lock(&g_std_once_mu);
    if (ok) __atomic_store_n((uint64_t *)(uintptr_t)flag_va, 1ULL, __ATOMIC_RELEASE);
    if (slot >= 0) {
        for (int i = 0; i < g_std_once_n; i++) {
            if (g_std_once_active[i] == flag_va) { g_std_once_active[i] = g_std_once_active[--g_std_once_n]; break; }
        }
    }
    pthread_cond_broadcast(&g_std_once_cv);
    pthread_mutex_unlock(&g_std_once_mu);
    c->rax = ok ? 1 : 0;
}

static void w_ExceptionPtrCreate(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 16);
    c->rax = 0;
}
static void w_ExceptionPtrDestroy(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) memset((void *)(uintptr_t)c->rcx, 0, 16);
    c->rax = 0;
}
static void w_ExceptionPtrToBool(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (c->rcx && R64(c->rcx) != 0) ? 1 : 0;
}
static void w_ExceptionPtrCopy(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx && c->rdx) memcpy((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx, 16);
    c->rax = 0;
}

static void w_SetHandleCount(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx; }

static void w_GetPointerType(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0; return; }
    W32(c->rdx, 4U /* PT_MOUSE */);
    c->rax = 1;
}
static void w_GetPointerInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p = c->rdx;
    if (!p) { c->rax = 0; return; }
    int mx = 0, my = 0, ox = 0, oy = 0;
    uint64_t hwnd = win32_primary_hwnd();
    win32_get_mouse_xy(&mx, &my);
    win32_get_hwnd_pos(hwnd, &ox, &oy);
    memset((void *)(uintptr_t)p, 0, 96);
    W32(p + 0, 4U /* PT_MOUSE */);
    W32(p + 4, (uint32_t)c->rcx);
    W64(p + 24, hwnd);
    W32(p + 32, (uint32_t)(ox + mx)); W32(p + 36, (uint32_t)(oy + my));
    W32(p + 48, (uint32_t)(ox + mx)); W32(p + 52, (uint32_t)(oy + my));
    c->rax = 1;
}

static void w_GetRawInputDeviceList(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t list = c->rcx, pnum = c->rdx;
    uint32_t cb = (uint32_t)c->r8;
    if (!pnum || cb != 16U) { win32_set_last_error(87U); c->rax = (uint32_t)-1; return; }
    if (!list) { W32(pnum, 2U); c->rax = 0; return; }
    if (R32(pnum) < 2U) { W32(pnum, 2U); win32_set_last_error(122U); c->rax = (uint32_t)-1; return; }
    W64(list + 0,  0x10001ULL); W32(list + 8,  0U /* RIM_TYPEMOUSE */);    W32(list + 12, 0U);
    W64(list + 16, 0x10002ULL); W32(list + 24, 1U /* RIM_TYPEKEYBOARD */); W32(list + 28, 0U);
    W32(pnum, 2U);
    c->rax = 2U;
}
static void raw_input_device_info(CPU64 *c, int wide) {
    uint64_t hdev = c->rcx, pdata = c->r8, pcb = c->r9;
    uint32_t cmd = (uint32_t)c->rdx;
    int is_mouse = (hdev == 0x10001ULL), is_kbd = (hdev == 0x10002ULL);
    if (!pcb || (!is_mouse && !is_kbd)) { c->rax = (uint32_t)-1; return; }
    if (cmd == 0x20000007U /* RIDI_DEVICENAME */) {
        const char *name = is_mouse ? "\\\\?\\HID#ELF64_MOUSE#1" : "\\\\?\\HID#ELF64_KBD#1";
        uint32_t need = (uint32_t)strlen(name) + 1U;
        if (!pdata) { W32(pcb, need); c->rax = 0; return; }
        if (R32(pcb) < need) { W32(pcb, need); c->rax = (uint32_t)-1; return; }
        if (wide) win32_u8_to_w16(name, (uint16_t *)(uintptr_t)pdata, need);
        else      memcpy((void *)(uintptr_t)pdata, name, need);
        W32(pcb, need);
        c->rax = need;
    } else if (cmd == 0x2000000BU /* RIDI_DEVICEINFO */) {
        const uint32_t need = 32U;
        if (!pdata) { W32(pcb, need); c->rax = 0; return; }
        if (R32(pcb) < need) { W32(pcb, need); c->rax = (uint32_t)-1; return; }
        memset((void *)(uintptr_t)pdata, 0, need);
        W32(pdata + 0, need);
        if (is_mouse) {
            W32(pdata + 4, 0U); W32(pdata + 8, 1U); W32(pdata + 12, 5U); W32(pdata + 16, 125U); W32(pdata + 20, 1U);
        } else {
            W32(pdata + 4, 1U); W32(pdata + 8, 4U); W32(pdata + 16, 1U);
            W32(pdata + 20, 12U); W32(pdata + 24, 3U); W32(pdata + 28, 104U);
        }
        W32(pcb, need);
        c->rax = need;
    } else if (cmd == 0x20000005U /* RIDI_PREPARSEDDATA */) {
        W32(pcb, 0U);
        c->rax = 0;
    } else {
        c->rax = (uint32_t)-1;
    }
}
static void w_GetRawInputDeviceInfoA(CPU64 *c, void *ud) { (void)ud; raw_input_device_info(c, 0); }
static void w_GetRawInputDeviceInfoW(CPU64 *c, void *ud) { (void)ud; raw_input_device_info(c, 1); }

void rt_register_win32_compat(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)

    /* Kernel32 */
    REG("LocalAlloc", w_LocalAlloc); REG("LocalReAlloc", w_LocalReAlloc);
    REG("lstrcmpiA", w_lstrcmpiA); REG("lstrcmpiW", w_lstrcmpiW); REG("lstrcmpW", w_lstrcmpW);
    REG("ExpandEnvironmentStringsA", w_ExpandEnvironmentStringsA);
    REG("ExpandEnvironmentStringsW", w_ExpandEnvironmentStringsW);
    REG("GetVersionExW", w_GetVersionExW); REG("GetProductInfo", w_GetProductInfo);
    REG("GetProcessId", w_GetProcessId); REG("ProcessIdToSessionId", w_ProcessIdToSessionId);
    REG("IsWow64Process", w_IsWow64Process); REG("CheckRemoteDebuggerPresent", w_CheckRemoteDebuggerPresent);
    REG("GetSystemDirectoryA", w_GetSystemDirectoryA); REG("GetSystemDirectoryW", w_GetSystemDirectoryW);
    REG("GetWindowsDirectoryW", w_GetWindowsDirectoryW);
    REG("GetDiskFreeSpaceW", w_GetDiskFreeSpaceW); REG("GetVolumePathNameW", w_GetVolumePathNameW);
    REG("GetSystemPowerStatus", w_GetSystemPowerStatus);
    REG("QueryUnbiasedInterruptTime", w_QueryUnbiasedInterruptTime);
    REG("QueryThreadCycleTime", w_QueryThreadCycleTime);
    REG("CreateHardLinkW", w_CreateHardLinkW); REG("CreateMutexW", w_CreateMutexW);
    REG("CreateJobObjectW", w_CreateJobObjectW); REG("AssignProcessToJobObject", w_c_ret1);
    REG("IsProcessInJob", w_IsProcessInJob); REG("QueryInformationJobObject", w_c_ret0);
    REG("SetInformationJobObject", w_c_ret1); REG("TerminateJobObject", w_c_ret1);
    REG("GetPriorityClass", w_GetPriorityClass); REG("GetProcessHandleCount", w_GetProcessHandleCount);
    REG("GetProcessHeaps", w_GetProcessHeaps); REG("GetProcessIoCounters", w_GetProcessIoCounters);
    REG("GetThreadPriorityBoost", w_GetThreadPriorityBoost);
    REG("GetUserDefaultLangID", w_GetUserDefaultLangID); REG("GetSystemDefaultLCID", w_GetSystemDefaultLCID);
    REG("GetThreadLocale", w_GetSystemDefaultLCID); REG("GetUserDefaultLocaleName", w_GetUserDefaultLocaleName);
    REG("GetSystemDefaultLocaleName", w_GetUserDefaultLocaleName);
    REG("GetSystemTimePreciseAsFileTime", w_GetSystemTimePreciseAsFileTime);
    REG("QueryFullProcessImageNameA", w_QueryFullProcessImageNameA);
    REG("SetThreadDescription", w_SetThreadDescription); REG("GetThreadDescription", w_GetThreadDescription);
    REG("SetFileInformationByHandle", w_c_ret1); REG("DXGIGetDebugInterface1", w_c_ret_err5);
    REG("ResolveLocaleName", w_ResolveLocaleName); REG("GetThreadPreferredUILanguages", w_GetThreadPreferredUILanguages);
    REG("TzSpecificLocalTimeToSystemTime", w_TzSpecificLocalTimeToSystemTime);
    REG("VirtualAllocEx", w_VirtualAllocEx); REG("VirtualFreeEx", w_VirtualFreeEx);
    REG("VirtualProtectEx", w_VirtualProtectEx); REG("VirtualQueryEx", w_VirtualQueryEx);
    REG("ReadProcessMemory", w_ReadProcessMemory); REG("WriteProcessMemory", w_WriteProcessMemory);
    REG("FlushInstructionCache", w_c_ret1); REG("FlushViewOfFile", w_c_ret1);
    REG("InterlockedPushEntrySList", w_InterlockedPushEntrySList);
    REG("InterlockedPopEntrySList", w_InterlockedPopEntrySList);
    REG("InterlockedFlushSList", w_InterlockedFlushSList);
    REG("CreateThreadpool", w_c_ret1); REG("CloseThreadpool", w_c_ret0);
    REG("SetThreadpoolThreadMaximum", w_c_ret0); REG("SetThreadpoolThreadMinimum", w_c_ret1);
    REG("CreateThreadpoolWork", w_CreateThreadpoolWork); REG("SubmitThreadpoolWork", w_SubmitThreadpoolWork);
    REG("WaitForThreadpoolWorkCallbacks", w_WaitForThreadpoolWorkCallbacks);
    REG("CloseThreadpoolWork", w_CloseThreadpoolWork); REG("QueueUserWorkItem", w_QueueUserWorkItem);
    REG("CallbackMayRunLong", w_c_ret1);
    REG("CreateMemoryResourceNotification", w_c_ret0);
    REG("CreateRemoteThread", w_c_ret0); REG("DebugBreak", w_c_ret0);
    REG("RaiseFailFastException", w_c_ret0); REG("GetErrorMode", w_c_ret0);
    REG("HeapCompact", w_c_ret0); REG("HeapLock", w_c_ret1); REG("HeapUnlock", w_c_ret1);
    REG("HeapSetInformation", w_c_ret1);
    REG("CancelIoEx", w_c_ret1); REG("CancelSynchronousIo", w_c_ret0);
    REG("LockFile", w_c_ret1); REG("UnlockFile", w_c_ret1); REG("SetFileTime", w_c_ret1);
    REG("SetFileInformationByHandle", w_c_ret1); REG("SetFileCompletionNotificationModes", w_c_ret1);
    REG("ReOpenFile", w_c_ret_inv);
    REG("FindResourceW", w_c_ret0); REG("LoadResource", w_c_ret0);
    REG("LockResource", w_c_ret0); REG("SizeofResource", w_c_ret0);
    REG("FindFirstChangeNotificationW", w_c_ret_inv); REG("FindCloseChangeNotification", w_c_ret1);
    REG("EnumSystemLocalesEx", w_c_ret1); REG("GetCurrencyFormatEx", w_c_ret0);
    REG("GetDateFormatEx", w_c_ret0); REG("GetTimeFormatEx", w_c_ret0); REG("GetNumberFormatEx", w_c_ret0);
    REG("GetPrivateProfileStringW", w_c_ret0); REG("GetNamedPipeHandleStateW", w_c_ret0);
    REG("QueryDosDeviceW", w_c_ret0); REG("Process32FirstW", w_c_ret0); REG("Process32NextW", w_c_ret0);
    REG("K32GetModuleFileNameExW", w_c_ret0); REG("K32GetModuleInformation", w_c_ret0);
    REG("K32QueryWorkingSetEx", w_c_ret0); REG("Wow64GetThreadContext", w_c_ret0);
    REG("RtlAddFunctionTable", w_c_ret1); REG("RtlDeleteFunctionTable", w_c_ret1);
    REG("RegisterWaitForSingleObject", w_c_ret0); REG("UnregisterWait", w_c_ret1); REG("UnregisterWaitEx", w_c_ret1);
    REG("SignalObjectAndWait", w_SignalObjectAndWait); REG("SetProcessShutdownParameters", w_c_ret1);
    /* Console & Serial */
    REG("FillConsoleOutputAttribute", w_c_ret1); REG("FillConsoleOutputCharacterW", w_c_ret1);
    REG("GetConsoleCursorInfo", w_c_ret0); REG("SetConsoleCursorInfo", w_c_ret1);
    REG("SetConsoleCursorPosition", w_c_ret1); REG("GetConsoleTitleW", w_c_ret0);
    REG("SetConsoleTitleW", w_c_ret1); REG("WriteConsoleInputW", w_c_ret1);
    REG("ClearCommError", w_c_ret0); REG("EscapeCommFunction", w_c_ret0);
    REG("GetCommModemStatus", w_c_ret0); REG("GetCommState", w_c_ret0);
    REG("SetCommState", w_c_ret0); REG("SetCommTimeouts", w_c_ret0); REG("PurgeComm", w_c_ret0);

    /* User32 */
    REG("CharNextW", w_CharNextW); REG("CharUpperW", w_CharUpperW);
    REG("InflateRect", w_InflateRect); REG("IntersectRect", w_IntersectRect);
    REG("IsRectEmpty", w_IsRectEmpty); REG("SetRectEmpty", w_SetRectEmpty);
    REG("GetSysColor", w_GetSysColor); REG("GetSysColorBrush", w_GetSysColorBrush);
    REG("GetCaretBlinkTime", w_GetCaretBlinkTime); REG("GetLastInputInfo", w_GetLastInputInfo);
    REG("GetMessagePos", w_GetMessagePos); REG("GetCursorInfo", w_GetCursorInfo);
    REG("GetKeyboardLayoutNameW", w_GetKeyboardLayoutNameW);
    REG("RegisterWindowMessageW", w_RegisterWindowMessageW);
    REG("GetAncestor", w_GetAncestor); REG("MonitorFromRect", w_MonitorFromRect);
    REG("BeginDeferWindowPos", w_BeginDeferWindowPos); REG("DeferWindowPos", w_DeferWindowPos);
    REG("EndDeferWindowPos", w_c_ret1); REG("GetClassNameW", w_GetClassNameW);
    REG("MsgWaitForMultipleObjectsEx", w_MsgWaitForMultipleObjectsEx);
    REG("ChangeWindowMessageFilterEx", w_c_ret1); REG("DefRawInputProc", w_c_ret0);
    REG("GetRawInputDeviceList", w_GetRawInputDeviceList);
    REG("GetRawInputDeviceInfoA", w_GetRawInputDeviceInfoA);
    REG("GetRawInputDeviceInfoW", w_GetRawInputDeviceInfoW); REG("MapWindowPoints", w_MapWindowPoints);
    REG("SendMessageTimeoutW", w_c_ret0); REG("SetClassLongPtrW", w_c_ret0);
    REG("GetClassInfoExW", w_c_ret0); REG("SetKeyboardState", w_c_ret1);
    REG("GetQueueStatus", w_c_ret0); REG("GetCapture", w_GetCapture);
    REG("GetWindow", w_c_ret0); REG("GetWindowDC", w_c_ret1); REG("GetWindowRgn", w_c_ret0);
    REG("IsChild", w_c_ret0); REG("EnableWindow", w_c_ret1); REG("SetParent", w_c_ret0);
    REG("FindWindowW", w_c_ret0); REG("FindWindowExW", w_c_ret0); REG("EnumThreadWindows", w_c_ret1);
    REG("CountClipboardFormats", w_c_ret0); REG("EnumClipboardFormats", w_c_ret0);
    REG("GetClipboardFormatNameW", w_c_ret0); REG("GetClipboardSequenceNumber", w_c_ret1);
    REG("GetLayeredWindowAttributes", w_c_ret0); REG("UpdateLayeredWindow", w_c_ret1);
    REG("UpdateLayeredWindowIndirect", w_c_ret1); REG("GetGuiResources", w_c_ret0);
    REG("GetSystemMenu", w_c_ret0); REG("EnableMenuItem", w_c_ret0);
    REG("SetMenuDefaultItem", w_c_ret1); REG("TrackPopupMenu", w_c_ret0);
    REG("DrawEdge", w_c_ret1); REG("DrawFocusRect", w_c_ret1); REG("DrawFrameControl", w_c_ret1);
    REG("FrameRect", w_c_ret1); REG("InvertRect", w_c_ret1); REG("PrintWindow", w_c_ret0);
    REG("PrivateExtractIconsW", w_c_ret0);
    REG("CreateDesktopW", w_c_ret0); REG("CloseDesktop", w_c_ret1); REG("OpenInputDesktop", w_c_ret0);
    REG("GetThreadDesktop", w_GetThreadDesktop); REG("SetThreadDesktop", w_c_ret1);
    REG("GetProcessWindowStation", w_GetProcessWindowStation);
    REG("GetUserObjectInformationA", w_GetUserObjectInformation); REG("GetUserObjectInformationW", w_GetUserObjectInformation_w);
    REG("CreateWindowStationW", w_c_ret0); REG("CloseWindowStation", w_c_ret1);
    REG("SetProcessWindowStation", w_c_ret1);
    REG("RegisterHotKey", w_c_ret1); REG("UnregisterHotKey", w_c_ret1);
    REG("RegisterPowerSettingNotification", w_c_ret1); REG("UnregisterPowerSettingNotification", w_c_ret1);
    REG("SetWindowsHookExW", w_c_ret0); REG("SetWinEventHook", w_c_ret0);
    REG("UnhookWinEvent", w_c_ret1); REG("NotifyWinEvent", w_c_ret0);

    /* GDI32 + MSImg32 */
    REG("CreateFontW", w_CreateFontHandle); REG("CreateFontIndirectA", w_CreateFontHandle);
    REG("CreateFontIndirectW", w_CreateFontHandle); REG("GetTextMetricsW", w_GetTextMetricsW);
    REG("GetTextFaceA", w_GetTextFaceA); REG("GetTextFaceW", w_GetTextFaceW);
    REG("GetWorldTransform", w_GetWorldTransform); REG("SetWorldTransform", w_c_ret1);
    REG("ModifyWorldTransform", w_c_ret1); REG("GetClipBox", w_GetClipBox);
    REG("GetClipRgn", w_c_ret0); REG("SelectClipRgn", w_c_ret1); REG("IntersectClipRect", w_c_ret1);
    REG("SelectClipPath", w_c_ret1);
    REG("EqualRgn", w_c_ret0); REG("GetRegionData", w_c_ret0);
    REG("GetObjectW", w_c_ret0); REG("GetObjectType", w_c_ret0);
    REG("GetCurrentObject", w_c_ret1); REG("SaveDC", w_c_ret1); REG("RestoreDC", w_c_ret1);
    REG("CancelDC", w_c_ret1); REG("GdiFlush", w_c_ret1); REG("GdiComment", w_c_ret1);
    REG("GdiAlphaBlend", w_c_ret1); REG("AlphaBlend", w_c_ret1);
    REG("BeginPath", w_c_ret1); REG("EndPath", w_c_ret1); REG("CloseFigure", w_c_ret1);
    REG("FillPath", w_c_ret1); REG("StrokePath", w_c_ret1); REG("StrokeAndFillPath", w_c_ret1);
    REG("WidenPath", w_c_ret1); REG("LineTo", w_c_ret1); REG("PolyBezierTo", w_c_ret1);
    REG("ExtCreatePen", w_c_ret1); REG("CreateDIBitmap", w_c_ret1);
    REG("SetDIBits", w_c_ret0); REG("StretchDIBits", w_c_ret0);
    REG("SetStretchBltMode", w_c_ret1); REG("SetROP2", w_c_ret1); REG("SetPolyFillMode", w_c_ret1);
    REG("SetGraphicsMode", w_c_ret1); REG("SetArcDirection", w_c_ret1); REG("SetMiterLimit", w_c_ret1);
    REG("SetBrushOrgEx", w_c_ret1); REG("SetDCBrushColor", w_c_ret0); REG("SetDCPenColor", w_c_ret0);
    REG("GetCharWidthW", w_c_ret0); REG("GetFontData", w_c_ret_inv);
    REG("GetFontUnicodeRanges", w_c_ret0); REG("GetGlyphIndicesW", w_c_ret_inv);
    REG("GetOutlineTextMetricsW", w_c_ret0); REG("GetTextExtentPointI", w_c_ret0);
    REG("EnumFontFamiliesExW", w_c_ret0); REG("GetICMProfileW", w_c_ret0); REG("ExtEscape", w_c_ret0);
    REG("CreateEnhMetaFileW", w_c_ret0); REG("CloseEnhMetaFile", w_c_ret0); REG("DeleteEnhMetaFile", w_c_ret1);
    REG("EnumEnhMetaFile", w_c_ret0); REG("GetEnhMetaFileBits", w_c_ret0); REG("GetEnhMetaFileHeader", w_c_ret0);
    REG("PlayEnhMetaFile", w_c_ret0); REG("PlayEnhMetaFileRecord", w_c_ret0); REG("SetEnhMetaFileBits", w_c_ret0);
    REG("StartDocW", w_c_ret_inv); REG("EndDoc", w_c_ret0); REG("StartPage", w_c_ret0);
    REG("EndPage", w_c_ret0); REG("SetAbortProc", w_c_ret0);

    /* Advapi32 */
    REG("GetUserNameW", w_GetUserNameW);
    REG("InitializeSecurityDescriptor", w_InitializeSecurityDescriptor);
    REG("SetSecurityDescriptorDacl", w_c_ret1); REG("GetSecurityDescriptorDacl", w_c_ret0);
    REG("GetSecurityDescriptorSacl", w_c_ret0); REG("InitializeAcl", w_InitializeAcl);
    REG("GetAce", w_c_ret0); REG("SetEntriesInAclW", w_c_ret_err5);
    REG("InitializeSid", w_c_ret1); REG("AllocateAndInitializeSid", w_AllocateAndInitializeSid);
    REG("CreateWellKnownSid", w_CreateWellKnownSid); REG("FreeSid", w_FreeSid);
    REG("GetLengthSid", w_GetLengthSid); REG("CopySid", w_CopySid); REG("EqualSid", w_EqualSid);
    REG("IsValidSid", w_c_ret1); REG("ConvertSidToStringSidW", w_c_ret0); REG("ConvertStringSidToSidW", w_c_ret0);
    REG("AccessCheck", w_c_ret0); REG("MapGenericMask", w_c_ret0);
    REG("GetKernelObjectSecurity", w_c_ret0); REG("SetKernelObjectSecurity", w_c_ret0);
    REG("GetSecurityInfo", w_c_ret_err5); REG("SetSecurityInfo", w_c_ret_err5);
    REG("GetNamedSecurityInfoW", w_c_ret_err5);
    REG("DuplicateToken", w_c_ret0); REG("DuplicateTokenEx", w_c_ret0); REG("CreateRestrictedToken", w_c_ret0);
    REG("SetThreadToken", w_c_ret1); REG("SetTokenInformation", w_c_ret1);
    REG("ImpersonateAnonymousToken", w_c_ret1); REG("ImpersonateLoggedOnUser", w_c_ret1);
    REG("ImpersonateNamedPipeClient", w_c_ret1); REG("RevertToSelf", w_c_ret1);
    REG("CreateProcessAsUserW", w_c_ret0);
    REG("RegDisablePredefinedCache", w_c_ret0);
    REG("EventWrite", w_c_ret0); REG("RegisterEventSourceA", w_c_ret0); REG("ReportEventA", w_c_ret1);

    /* Shlwapi / Shell32 / Userenv */
    REG("PathFindFileNameW", w_PathFindFileNameW); REG("PathFindExtensionW", w_PathFindExtensionW);
    REG("PathRemoveExtensionW", w_PathRemoveExtensionW); REG("PathMatchSpecW", w_PathMatchSpecW);
    REG("AssocQueryStringW", w_c_ret_efail); REG("shlwapi.dll!#12", w_c_ret0);
    REG("SHGetSpecialFolderPathW", w_SHGetSpecialFolderPathW);
    REG("GetCurrentProcessExplicitAppUserModelID", w_c_ret_efail);
    REG("SHAddToRecentDocs", w_c_ret0); REG("SHAppBarMessage", w_c_ret0);
    REG("SHChangeNotify", w_c_ret0); REG("SHGetDesktopFolder", w_c_ret_efail);
    REG("SHOpenFolderAndSelectItems", w_c_ret_efail); REG("ShellExecuteExW", w_c_ret0);
    REG("GetUserProfileDirectoryW", w_GetUserProfileDirectoryW);
    REG("CreateEnvironmentBlock", w_c_ret0); REG("DestroyEnvironmentBlock", w_c_ret1);

    /* OLE32 / OLEAut32 / PropSys / UrlMon / OLEAcc */
    REG("CoCreateGuid", w_CoCreateGuid); REG("CLSIDFromString", w_CLSIDFromString);
    REG("CoRegisterInitializeSpy", w_c_ret0); REG("CoRevokeInitializeSpy", w_c_ret0);
    REG("CreateStreamOnHGlobal", w_c_ret_enotimpl); REG("GetHGlobalFromStream", w_c_ret_efail);
    REG("CreateILockBytesOnHGlobal", w_c_ret_enotimpl); REG("GetHGlobalFromILockBytes", w_c_ret_efail);
    REG("StgCreateDocfileOnILockBytes", w_c_ret_enotimpl); REG("DoDragDrop", w_c_ret_efail);
    REG("OleDuplicateData", w_c_ret0);
    REG("InitPropVariantFromCLSID", w_c_ret_efail); REG("VariantCompare", w_c_ret0);
    REG("CoInternetCreateSecurityManager", w_c_ret_enoif);
    REG("AccessibleChildren", w_c_ret_efail); REG("AccessibleObjectFromWindow", w_c_ret_efail);
    REG("CreateStdAccessibleObject", w_c_ret_efail); REG("LresultFromObject", w_c_ret0);
    REG("WindowFromAccessibleObject", w_c_ret_efail);
    REG("UiaClientsAreListening", w_c_ret0); REG("UiaRaiseStructureChangedEvent", w_c_ret0);

    /* DWM / UxTheme / ComCtl32 / ComDlg32 / IMM32 / USP10 */
    REG("DwmIsCompositionEnabled", w_DwmIsCompositionEnabled);
    REG("DwmGetColorizationColor", w_DwmGetColorizationColor);
    REG("DwmGetCompositionTimingInfo", w_DwmGetCompositionTimingInfo);
    REG("DwmExtendFrameIntoClientArea", w_c_ret0); REG("DwmDefWindowProc", w_c_ret0);
    REG("IsAppThemed", w_c_ret0); REG("OpenThemeData", w_c_ret0); REG("CloseThemeData", w_c_ret0);
    REG("DrawThemeBackground", w_c_ret_efail); REG("GetThemeBackgroundContentRect", w_c_ret_efail);
    REG("GetThemePartSize", w_c_ret_efail); REG("uxtheme.dll!#47", w_c_ret0);
    REG("InitCommonControlsEx", w_c_ret1);
    REG("comctl32.dll!#345", w_c_ret0); REG("comctl32.dll!#410", w_c_ret0);
    REG("comctl32.dll!#412", w_c_ret0); REG("comctl32.dll!#413", w_c_ret0);
    REG("ChooseColorW", w_c_ret0); REG("PrintDlgExW", w_c_ret_efail);
    REG("ImmGetIMEFileNameW", w_c_ret0);
    REG("ScriptFreeCache", w_c_ret0); REG("ScriptItemize", w_c_ret_efail); REG("ScriptShape", w_c_ret_efail);

    /* DbgHelp / PowrProf / WTS / WinRT */
    REG("UnDecorateSymbolName", w_UnDecorateSymbolName); REG("SymCleanup", w_c_ret1);
    REG("SymGetLineFromAddr64", w_c_ret0); REG("SymGetSearchPathW", w_c_ret0); REG("SymSetSearchPathW", w_c_ret1);
    REG("CallNtPowerInformation", w_c_ret_err5); REG("PowerDeterminePlatformRoleEx", w_PowerDeterminePlatformRoleEx);
    REG("WTSFreeMemory", w_c_ret0); REG("WTSQuerySessionInformationW", w_c_ret0);
    REG("WTSRegisterSessionNotification", w_c_ret1); REG("WTSUnRegisterSessionNotification", w_c_ret1);
    REG("RoInitialize", w_c_ret0);
    REG("WindowsCreateString", w_WindowsCreateString); REG("WindowsDeleteString", w_WindowsDeleteString);

    /* WinMM (waveInGetNumDevs / midiOutGetNumDevs / midiOutGetDevCapsW registered by win32_audio.c) */
    REG("timeGetTime", w_timeGetTime);
    REG("midiInAddBuffer", w_c_ret_err2); REG("midiInGetDevCapsW", w_c_ret_err2);
    REG("midiInPrepareHeader", w_c_ret0); REG("midiInReset", w_c_ret0); REG("midiInUnprepareHeader", w_c_ret0);
    REG("midiOutOpen", w_c_ret_err2); REG("midiOutClose", w_c_ret0);
    REG("midiOutPrepareHeader", w_c_ret0); REG("midiOutUnprepareHeader", w_c_ret0);
    REG("midiOutShortMsg", w_c_ret0); REG("midiOutLongMsg", w_c_ret0); REG("midiOutReset", w_c_ret0);

    /* Crypt32 / Secur32 / NCrypt */
    REG("CertAddCertificateContextToStore", w_c_ret0);
    REG("CertCompareCertificateName", w_c_ret0);
    REG("CertCreateCertificateChainEngine", w_c_ret0); REG("CertFreeCertificateChainEngine", w_c_ret0);
    REG("CertFindChainInStore", w_c_ret0); REG("CertFindExtension", w_c_ret0);
    REG("CertGetCertificateChain", w_CertGetCertificateChain);
    REG("CertGetIssuerCertificateFromStore", w_c_ret0); REG("CertSetCertificateContextProperty", w_c_ret0);
    REG("CertVerifyTimeValidity", w_c_ret0);
    REG("CryptAcquireCertificatePrivateKey", w_c_ret0); REG("CryptDecodeObjectEx", w_c_ret0);
    REG("CryptInstallOIDFunctionAddress", w_c_ret1); REG("CryptProtectData", w_c_ret0);
    REG("CryptUnprotectData", w_c_ret0); REG("CryptVerifyCertificateSignatureEx", w_c_ret0);
    REG("CompleteAuthToken", w_c_ret0);
    rt_register_win32_schannel();
    REG("NCryptFreeObject", w_c_ret0); REG("NCryptGetProperty", w_c_ret_efail); REG("NCryptSignHash", w_c_ret_efail);

    /* Hardware / Device / Print / Media / D3D9Ex stubs */
    REG("SetupDiCreateDeviceInfoList", w_c_ret_inv); REG("SetupDiDeleteDeviceInfo", w_c_ret0);
    REG("SetupDiDestroyDeviceInfoList", w_c_ret1); REG("SetupDiEnumDeviceInfo", w_c_ret0_nomore);
    REG("SetupDiEnumDeviceInterfaces", w_c_ret0); REG("SetupDiGetClassDevsA", w_c_ret_inv);
    REG("SetupDiGetClassDevsW", w_c_ret_inv); REG("SetupDiGetDeviceInstanceIdW", w_c_ret0);
    REG("SetupDiGetDeviceInterfaceDetailA", w_c_ret0); REG("SetupDiGetDeviceInterfaceDetailW", w_c_ret0);
    REG("SetupDiGetDevicePropertyW", w_c_ret0); REG("SetupDiGetDeviceRegistryPropertyA", w_c_ret0);
    REG("SetupDiGetDeviceRegistryPropertyW", w_c_ret0); REG("SetupDiOpenDevRegKey", w_c_ret_inv);
    REG("SetupDiOpenDeviceInfoW", w_c_ret0); REG("SetupDiOpenDeviceInterfaceRegKey", w_c_ret_inv);
    REG("SetupDiOpenDeviceInterfaceW", w_c_ret0);
    REG("CM_Get_DevNode_PropertyW", w_c_ret_err2); REG("CM_Get_Device_IDA", w_c_ret_err2);
    REG("CM_Get_Device_IDW", w_c_ret_err2); REG("CM_Get_Parent", w_c_ret_err2); REG("CM_Locate_DevNodeW", w_c_ret_err2);
    REG("HidD_GetAttributes", w_c_ret0); REG("HidD_GetSerialNumberString", w_c_ret0);
    REG("HidP_GetButtonCaps", w_c_ret0); REG("HidP_GetValueCaps", w_c_ret0);
    REG("WinUsb_Initialize", w_c_ret0); REG("WinUsb_Free", w_c_ret1); REG("WinUsb_AbortPipe", w_c_ret0);
    REG("WinUsb_ControlTransfer", w_c_ret0); REG("WinUsb_FlushPipe", w_c_ret0);
    REG("WinUsb_GetAssociatedInterface", w_c_ret0); REG("WinUsb_GetOverlappedResult", w_c_ret0);
    REG("WinUsb_ReadPipe", w_c_ret0); REG("WinUsb_ResetPipe", w_c_ret0);
    REG("WinUsb_SetCurrentAlternateSetting", w_c_ret0); REG("WinUsb_SetPipePolicy", w_c_ret0);
    REG("WinUsb_WritePipe", w_c_ret0);
    REG("BluetoothEnableDiscovery", w_c_ret0); REG("BluetoothEnableIncomingConnections", w_c_ret0);
    REG("BluetoothFindFirstRadio", w_c_ret0); REG("BluetoothFindNextRadio", w_c_ret0);
    REG("BluetoothFindRadioClose", w_c_ret1); REG("BluetoothGetRadioInfo", w_c_ret_err2);
    REG("BluetoothFindFirstDevice", w_c_ret0); REG("BluetoothFindNextDevice", w_c_ret0);
    REG("BluetoothFindDeviceClose", w_c_ret1); REG("BluetoothIsConnectable", w_c_ret0);
    REG("BluetoothSdpGetAttributeValue", w_c_ret_err2); REG("BluetoothSdpGetContainerElementData", w_c_ret_err2);
    REG("BluetoothGATTGetServices", w_c_ret_efail); REG("BluetoothGATTGetCharacteristics", w_c_ret_efail);
    REG("BluetoothGATTGetDescriptors", w_c_ret_efail); REG("BluetoothGATTGetCharacteristicValue", w_c_ret_efail);
    REG("BluetoothGATTSetCharacteristicValue", w_c_ret_efail); REG("BluetoothGATTSetDescriptorValue", w_c_ret_efail);
    REG("BluetoothGATTRegisterEvent", w_c_ret_efail); REG("BluetoothGATTUnregisterEvent", w_c_ret_efail);
    REG("OpenPrinterW", w_c_ret0); REG("ClosePrinter", w_c_ret1); REG("EnumPrintersW", w_c_ret0);
    REG("GetPrinterW", w_c_ret0); REG("GetPrinterDriverW", w_c_ret0);
    REG("DeviceCapabilitiesW", w_c_ret_inv); REG("DocumentPropertiesW", w_c_ret_inv);
    REG("winspool.drv!#203", w_c_ret0);
    REG("MFStartup", w_c_ret_enotimpl); REG("MFShutdown", w_c_ret0);
    REG("MFCreateAlignedMemoryBuffer", w_c_ret_enotimpl); REG("MFCreateAttributes", w_c_ret_enotimpl);
    REG("MFCreateDXGIDeviceManager", w_c_ret_enotimpl); REG("MFCreateMediaType", w_c_ret_enotimpl);
    REG("MFCreateMemoryBuffer", w_c_ret_enotimpl); REG("MFCreateSample", w_c_ret_enotimpl);
    REG("MFFrameRateToAverageTimePerFrame", w_c_ret_enotimpl); REG("MFTEnum", w_c_ret_enotimpl);
    REG("MFTEnumEx", w_c_ret_enotimpl); REG("MFCreateDeviceSource", w_c_ret_enotimpl);
    REG("MFEnumDeviceSources", w_c_ret_enotimpl); REG("MFGetService", w_c_ret_enotimpl);
    REG("MFCreateSourceReaderFromMediaSource", w_c_ret_enotimpl);
    REG("DXVA2CreateDirect3DDeviceManager9", w_c_ret_enotimpl); REG("DXVA2CreateVideoService", w_c_ret_enotimpl);
    REG("Direct3DCreate9Ex", w_c_ret_enotimpl);

    /* MSVC C++ Runtime (msvcp140.dll) */
    REG("_Mtx_init_in_situ", w_msvcp_Mtx_init_in_situ);
    REG("_Mtx_destroy_in_situ", w_msvcp_Mtx_destroy_in_situ);
    REG("_Mtx_lock", w_msvcp_Mtx_lock); REG("_Mtx_trylock", w_msvcp_Mtx_trylock); REG("_Mtx_unlock", w_msvcp_Mtx_unlock);
    REG("_Cnd_init_in_situ", w_msvcp_Cnd_init_in_situ);
    REG("_Cnd_destroy_in_situ", w_msvcp_Cnd_destroy_in_situ);
    REG("_Cnd_wait", w_msvcp_Cnd_wait); REG("_Cnd_signal", w_msvcp_Cnd_signal);
    REG("_Cnd_broadcast", w_msvcp_Cnd_broadcast); REG("_Cnd_do_broadcast_at_thread_exit", w_c_ret0);
    REG("_Thrd_id", w_msvcp_Thrd_id); REG("_Thrd_sleep", w_msvcp_Thrd_sleep);
    REG("_Thrd_detach", w_msvcp_Thrd_detach); REG("_Thrd_join", w_msvcp_Thrd_join);
    REG("_Query_perf_counter", w_msvcp_Query_perf_counter);
    REG("_Query_perf_frequency", w_msvcp_Query_perf_freq);
    REG("_Xtime_get_ticks", w_msvcp_Xtime_get_ticks);
    REG("_Strcoll", w_msvcp_Strcoll); REG("_Strxfrm", w_msvcp_Strxfrm);
    REG("?_Random_device@std@@YAIXZ", w_msvcp_Random_device);
    REG("?_Syserror_map@std@@YAPEBDH@Z", w_msvcp_Syserror_map);
    REG("?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z", w_msvcp_FiopenA);
    REG("?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z", w_c_ret0);
    REG("??0_Lockit@std@@QEAA@H@Z", w_msvcp_Lockit_ctor);
    REG("??1_Lockit@std@@QEAA@XZ", w_msvcp_Lockit_dtor);
    REG("??0_Locinfo@std@@QEAA@PEBD@Z", w_msvcp_ret_this);
    REG("??1_Locinfo@std@@QEAA@XZ", w_c_ret0);
    REG("?_Getcoll@_Locinfo@std@@QEBA?AU_Collvec@@XZ", w_c_ret0);
    REG("?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ", w_msvcp_Getgloballocale);
    REG("?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z", w_msvcp_Getgloballocale);
    REG("??Bid@locale@std@@QEAA_KXZ", w_msvcp_id_op_size_t);
    REG("??0facet@locale@std@@IEAA@_K@Z", w_msvcp_ret_this);
    REG("??1facet@locale@std@@MEAA@XZ", w_c_ret0);
    REG("?_Incref@facet@locale@std@@UEAAXXZ", w_c_ret0);
    REG("?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ", w_c_ret0);
    REG("?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", w_msvcp_Getcat);
    REG("?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", w_msvcp_Getcat);
    REG("?always_noconv@codecvt_base@std@@QEBA_NXZ", w_c_ret1);
    REG("?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", w_c_ret0);
    REG("?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", w_c_ret0);
    REG("?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", w_c_ret0);
    REG("?tolower@?$ctype@D@std@@QEBADD@Z", w_msvcp_tolower_ch);
    REG("?tolower@?$ctype@D@std@@QEBAPEBDPEADPEBD@Z", w_msvcp_tolower_rng);
    REG("?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z", w_msvcp_widen);
    REG("?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A", w_msvcp_id_op_size_t);
    REG("?id@?$collate@D@std@@2V0locale@2@A", w_msvcp_id_op_size_t);
    REG("?id@?$ctype@D@std@@2V0locale@2@A", w_msvcp_id_op_size_t);
    REG("?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", w_msvcp_cout_sym);
    REG("??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ", w_msvcp_ret_this);
    REG("??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ", w_c_ret0);
    REG("??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ", w_msvcp_ret_this);
    REG("??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ", w_c_ret0);
    REG("??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", w_msvcp_ret_this);
    REG("??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ", w_c_ret0);
    REG("??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", w_msvcp_ret_this);
    REG("??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ", w_c_ret0);
    REG("??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z", w_msvcp_ret_this);
    REG("??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ", w_c_ret0);
    REG("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z", w_msvcp_ostream_int);
    REG("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z", w_msvcp_ostream_uint);
    REG("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z", w_msvcp_ostream_dbl);
    REG("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z", w_msvcp_ret_this);
    REG("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAVios_base@1@AEAV21@@Z@Z", w_msvcp_ret_this);
    REG("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z", w_msvcp_ret_this);
    REG("?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z", w_msvcp_ostream_put);
    REG("?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ", w_msvcp_ostream_flush);
    REG("?rdbuf@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@PEAV32@@Z", w_c_ret0);
    REG("?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", w_c_ret0);
    REG("?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ", w_c_ret0);
    REG("?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", w_c_ret0);
    REG("?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", w_c_ret0);
    REG("?_Ipfx@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA_N_N@Z", w_c_ret1);
    REG("?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ", w_c_ret0);
    REG("?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", w_c_ret0);
    REG("?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ", w_msvcp_ret_this);
    REG("?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z", w_c_ret0);
    REG("?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z", w_msvcp_ret_this);
    REG("?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ", w_c_ret0);
    REG("?sgetc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ", w_c_ret_inv);
    REG("?sbumpc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ", w_c_ret_inv);
    REG("?snextc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ", w_c_ret_inv);
    REG("?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ", w_c_ret_inv);
    REG("?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z", w_msvcp_sputc);
    REG("?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z", w_msvcp_sputn);
    REG("?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z", w_msvcp_sputn);
    REG("?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z", w_c_ret0);
    REG("?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ", w_c_ret0);
    REG("?uncaught_exception@std@@YA_NXZ", w_c_ret0);
    REG("?set_new_handler@std@@YAP6AXXZP6AXXZ@Z", w_c_ret0);
    REG("GetLocaleInfoA", w_c_ret0);
    REG("CM_Locate_DevNodeA", w_c_ret0);
    REG("ExtractIconExW", w_c_ret0);

    /* Heavy-game Kernel32 / User32 / Ole32 / Shlwapi / HID / BCrypt / WLDAP32 shims */
    REG("GetComputerNameA", w_GetComputerNameA); REG("GetComputerNameW", w_GetComputerNameW);
    REG("GetUserNameA", w_GetUserNameA);
    REG("GetActiveProcessorCount", w_GetActiveProcessorCount);
    REG("GetActiveProcessorGroupCount", w_c_ret1);
    REG("FlushProcessWriteBuffers", w_c_ret0);
    REG("QueryDepthSList", w_QueryDepthSList); REG("HeapQueryInformation", w_c_ret0);
    REG("SetDllDirectoryW", w_c_ret1); REG("SetThreadErrorMode", w_c_ret1);
    REG("SetFileAttributesA", w_c_ret1); REG("SetProcessDEPPolicy", w_c_ret1); REG("SetSearchPathMode", w_c_ret1);
    REG("GetBinaryTypeA", w_c_ret0);
    REG("FlushConsoleInputBuffer", w_c_ret1); REG("PeekConsoleInputW", w_c_ret0);
    REG("EnumResourceLanguagesA", w_c_ret0); REG("EnumSystemLocalesA", w_c_ret0);
    REG("FindFirstVolumeW", w_c_ret_inv); REG("FindNextVolumeW", w_c_ret0); REG("FindVolumeClose", w_c_ret1);
    REG("CreateTimerQueue", w_c_ret1); REG("CreateTimerQueueTimer", w_c_ret0);
    REG("ChangeTimerQueueTimer", w_c_ret0); REG("DeleteTimerQueueTimer", w_c_ret1);
    REG("CreateThreadpoolTimer", w_c_ret0); REG("CloseThreadpoolTimer", w_c_ret0);
    REG("Thread32First", w_c_ret0); REG("Thread32Next", w_c_ret0);
    REG("RegLoadMUIStringW", w_c_ret_err5);
    REG("CopyRect", w_CopyRect); REG("DragDetect", w_c_ret0);
    REG("DialogBoxParamW", w_c_ret_inv); REG("GetKeyNameTextW", w_c_ret0);
    REG("SendDlgItemMessageW", w_c_ret0);
    REG("SendMessageTimeoutA", w_c_ret0); REG("SetDlgItemTextW", w_c_ret0);
    REG("CheckMenuItem", w_c_ret0); REG("DeleteMenu", w_c_ret0);
    REG("GetClipboardFormatNameA", w_c_ret0); REG("InsertMenuW", w_c_ret0);
    REG("LoadStringW", w_c_ret0); REG("SetPixel", w_c_ret0);
    REG("ImmGetCompositionFontW", w_c_ret0);
    REG("DirectSoundEnumerateW", w_c_ret0);
    REG("SetupDiGetDeviceInstanceIdA", w_c_ret0); REG("SetupDiGetDeviceInterfaceAlias", w_c_ret0);
    REG("SHBrowseForFolderW", w_c_ret0); REG("SHGetPathFromIDListW", w_c_ret0);
    REG("PathIsRelativeA", w_PathIsRelativeA); REG("PathIsRelativeW", w_PathIsRelativeW);
    REG("PathIsUNCW", w_PathIsUNCW); REG("PathAppendA", w_PathAppendA);
    REG("PathCombineW", w_PathCombineW); REG("PathCanonicalizeW", w_PathCanonicalizeW);
    REG("SHDeleteKeyW", w_c_ret0);
    REG("StringFromGUID2", w_StringFromGUID2); REG("StringFromCLSID", w_StringFromCLSID);
    REG("PropVariantCopy", w_PropVariantCopy);
    REG("CoGetInterfaceAndReleaseStream", w_c_ret_enoif);
    REG("CoMarshalInterThreadInterfaceInStream", w_c_ret_enoif);
    REG("oleaut32.dll!#12", w_c_ret0);
    REG("HidD_GetHidGuid", w_HidD_GetHidGuid); REG("HidD_GetManufacturerString", w_c_ret0);
    REG("HidP_GetData", w_c_ret0); REG("HidP_MaxDataListLength", w_c_ret0);
    REG("HidP_SetUsageValue", w_c_ret0); REG("HidP_SetUsages", w_c_ret0);
    REG("CryptCreateHash", w_CryptCreateHash); REG("CryptHashData", w_CryptHashData);
    REG("CryptGetHashParam", w_CryptGetHashParam); REG("CryptDestroyHash", w_CryptDestroyHash);
    REG("CertOpenStore", w_CertOpenStore); REG("CertOpenSystemStoreA", w_CertOpenStore); REG("CertOpenSystemStoreW", w_CertOpenStore);
    REG("CertCloseStore", w_CertCloseStore); REG("CertAddEncodedCertificateToStore", w_CertAddEncodedCertificateToStore);
    REG("CertFreeCertificateContext", w_CertFreeCertificateContext); REG("CertDuplicateCertificateContext", w_CertDuplicateCertificateContext);
    REG("CertFreeCertificateChain", w_CertFreeCertificateChain); REG("CertVerifyCertificateChainPolicy", w_CertVerifyCertificateChainPolicy);
    REG("BCryptOpenAlgorithmProvider", w_BCryptOpenAlgorithmProvider); REG("BCryptCloseAlgorithmProvider", w_BCryptCloseAlgorithmProvider);
    REG("BCryptCreateHash", w_BCryptCreateHash); REG("BCryptDestroyHash", w_BCryptDestroyHash);
    REG("BCryptDuplicateHash", w_BCryptDuplicateHash); REG("BCryptHashData", w_BCryptHashData);
    REG("BCryptFinishHash", w_BCryptFinishHash); REG("BCryptGetProperty", w_BCryptGetProperty);
    REG("PathCombineA", w_PathCombineA); REG("PathStripPathA", w_PathStripPathA);
    REG("MoInitMediaType", w_MoInitMediaType); REG("MoFreeMediaType", w_MoFreeMediaType);
    REG("RtlGetDeviceFamilyInfoEnum", w_RtlGetDeviceFamilyInfoEnum); REG("GetIntegratedDisplaySize", w_c_ret_efail);
    REG("CoGetApartmentType", w_CoGetApartmentType); REG("RoSetErrorReportingFlags", w_c_ret0);
    REG("RegisterDeviceNotificationA", w_c_ret1); REG("PostThreadMessageA", w_c_ret1);
    REG("BCryptSetProperty", w_BCryptFail); REG("BCryptGenerateSymmetricKey", w_BCryptFail);
    REG("BCryptDestroyKey", w_c_ret0); REG("BCryptEncrypt", w_BCryptFail);
    REG("CryptQueryObject", w_c_ret0); REG("CryptStringToBinaryA", w_c_ret0); REG("PFXImportCertStore", w_c_ret0);
    REG("AvRevertMmThreadCharacteristics", w_c_ret1);
    REG("if_nametoindex", w_c_ret0);
    REG("ber_free", w_c_ret0); REG("ldap_bind_s", w_c_ret_inv); REG("ldap_err2string", w_c_ret0);
    REG("ldap_first_attribute", w_c_ret0); REG("ldap_first_entry", w_c_ret0); REG("ldap_get_dn", w_c_ret0);
    REG("ldap_get_values_len", w_c_ret0); REG("ldap_init", w_c_ret0); REG("ldap_memfree", w_c_ret0);
    REG("ldap_msgfree", w_c_ret0); REG("ldap_next_attribute", w_c_ret0); REG("ldap_next_entry", w_c_ret0);
    REG("ldap_search_s", w_c_ret_inv); REG("ldap_set_option", w_c_ret0); REG("ldap_simple_bind_s", w_c_ret_inv);
    REG("ldap_sslinit", w_c_ret0); REG("ldap_unbind_s", w_c_ret0); REG("ldap_value_free_len", w_c_ret0);
    rt_register_shim("?_Xbad_alloc@std@@YAXXZ", w_msvcp_throw_fatal, (void *)"_Xbad_alloc");
    rt_register_shim("?_Xbad_function_call@std@@YAXXZ", w_msvcp_throw_fatal, (void *)"_Xbad_function_call");
    rt_register_shim("?_Xinvalid_argument@std@@YAXPEBD@Z", w_msvcp_throw_fatal, (void *)"_Xinvalid_argument");
    rt_register_shim("?_Xlength_error@std@@YAXPEBD@Z", w_msvcp_throw_fatal, (void *)"_Xlength_error");
    rt_register_shim("?_Xout_of_range@std@@YAXPEBD@Z", w_msvcp_throw_fatal, (void *)"_Xout_of_range");
    rt_register_shim("?_Xregex_error@std@@YAXW4error_type@regex_constants@1@@Z", w_msvcp_throw_fatal, (void *)"_Xregex_error");
    rt_register_shim("?_Throw_C_error@std@@YAXH@Z", w_msvcp_throw_fatal, (void *)"_Throw_C_error");
    rt_register_shim("?_Throw_Cpp_error@std@@YAXH@Z", w_msvcp_throw_fatal, (void *)"_Throw_Cpp_error");

    /* Unreal Engine 4/5, Unity, GameMaker, and MSVC C++20 runtime shims */
    REG("VirtualAlloc2", w_VirtualAlloc2);
    REG("VirtualAllocFromApp", w_VirtualAllocFromApp);
    REG("CreateFileMapping2", w_CreateFileMapping2);
    REG("MapViewOfFile3", w_MapViewOfFile3);
    REG("PrefetchVirtualMemory", w_c_ret1);
    REG("DiscardVirtualMemory", w_c_ret0);
    REG("OfferVirtualMemory", w_c_ret0);
    REG("ReclaimVirtualMemory", w_c_ret0);
    REG("SetProcessWorkingSetSizeEx", w_c_ret1);
    REG("SetFileValidData", w_c_ret1);
    REG("GetCurrentProcessorNumberEx", w_GetCurrentProcessorNumberEx);
    REG("GetSystemCpuSetInformation", w_GetSystemCpuSetInformation);
    REG("SetThreadSelectedCpuSets", w_c_ret1);
    REG("GetSystemTimes", w_GetSystemTimes);
    REG("QueryProcessCycleTime", w_QueryProcessCycleTime);
    REG("GetLogicalDriveStringsW", w_GetLogicalDriveStringsW);
    REG("FindNextChangeNotification", w_c_ret0);

    /* High-DPI, Display, Power, DWM */
    REG("GetDpiForWindow", w_GetDpi96);
    REG("GetDpiForSystem", w_GetDpi96);
    REG("SetProcessDpiAwarenessContext", w_c_ret1);
    REG("EnableNonClientDpiScaling", w_c_ret1);
    REG("AdjustWindowRectExForDpi", w_AdjustWindowRectExForDpi);
    REG("GetSystemMetricsForDpi", w_GetSystemMetricsForDpi);
    REG("SystemParametersInfoForDpi", w_c_ret0);
    REG("GetPointerDevices", w_GetPointerDevices);
    REG("GetPointerPenInfoHistory", w_c_ret0);
    REG("GetPointerTouchInfo", w_c_ret0);
    REG("GetPointerTouchInfoHistory", w_c_ret0);
    REG("AreDpiAwarenessContextsEqual", w_c_ret1);
    REG("GetAwarenessFromDpiAwarenessContext", w_GetAwarenessPerMonitor);
    REG("GetThreadDpiAwarenessContext", w_GetThreadDpiCtx);
    REG("DwmFlush", w_c_ret0);
    REG("PowerSetActiveScheme", w_c_ret0);
    REG("PowerGetActiveScheme", w_PowerGetActiveScheme);

    /* Fibers, IOCP, Overlapped, Waitable Timers */
    REG("ConvertThreadToFiber", w_ConvertThreadToFiber);
    REG("ConvertThreadToFiberEx", w_ConvertThreadToFiberEx);
    REG("CreateFiber", w_CreateFiber);
    REG("CreateFiberEx", w_CreateFiberEx);
    REG("SwitchToFiber", w_SwitchToFiber);
    REG("DeleteFiber", w_DeleteFiber);
    REG("ConvertFiberToThread", w_ConvertFiberToThread);
    REG("GetQueuedCompletionStatusEx", w_GetQueuedCompletionStatusEx);
    REG("GetOverlappedResultEx", w_GetOverlappedResultEx);

    /* Modern MSVC C++17/20 Concurrency & std::atomic::wait */
    REG("__std_atomic_wait_direct", w_std_atomic_wait);
    REG("__std_atomic_wait_indirect", w_std_atomic_wait);
    REG("__std_atomic_notify_one_direct", w_std_atomic_notify_one);
    REG("__std_atomic_notify_one_indirect", w_std_atomic_notify_one);
    REG("__std_atomic_notify_all_direct", w_std_atomic_notify_all);
    REG("__std_atomic_notify_all_indirect", w_std_atomic_notify_all);
    REG("_Cnd_timedwait", w_Cnd_timedwait);
    REG("_Thrd_start", w_msvcp_Thrd_start);
    REG("_Thrd_hardware_concurrency", w_GetActiveProcessorCount);
    REG("_Thrd_yield", w_Thrd_yield);
    REG("__std_tzdb_get_time_zones", w_c_ret0);
    REG("__std_tzdb_get_current_zone", w_c_ret0);

    /* 3D Spatial Audio (X3DAudio) & Media Foundation & XInput */
    REG("X3DAudioInitialize", w_X3DAudioInitialize);
    REG("X3DAudioCalculate", w_X3DAudioCalculate);
    REG("MFCreateSourceReaderFromURL", w_c_ret_enotimpl);
    REG("MFCreateAsyncResult", w_c_ret_enotimpl);
    REG("XInputGetKeystroke", w_XInputGetKeystroke);

    /* DbgHelp, StackWalk, ETW / TraceLogging */
    REG("SymInitializeW", w_c_ret1);
    REG("SymGetLineFromAddrW64", w_c_ret0);
    REG("SymGetModuleInfo64", w_c_ret0);
    REG("SymLoadModuleExW", w_c_ret0);
    REG("SymRefreshModuleList", w_c_ret1);
    REG("RtlCaptureStackBackTrace", w_c_ret0);
    REG("EventSetInformation", w_c_ret0);
    REG("EventEnabled", w_c_ret0);
    REG("EventProviderEnabled", w_c_ret0);
    REG("RegisterTraceGuidsW", w_c_ret0);
    REG("UnregisterTraceGuids", w_c_ret0);

    /* WinRT / HSTRING, COM, Shell, HTTP, Security, Locale */
    REG("RoUninitialize", w_c_ret0);
    REG("RoActivateInstance", w_c_ret_enoif);
    REG("WindowsCreateStringReference", w_WindowsCreateStringReference);
    REG("WindowsGetStringRawBuffer", w_WindowsGetStringRawBuffer);
    REG("WindowsDuplicateString", w_WindowsDuplicateString);
    REG("WindowsCompareStringOrdinal", w_WindowsCompareStringOrdinal);
    REG("RoGetAgileReference", w_c_ret_enoif);
    REG("D3D11On12CreateDevice", w_c_ret_enoif);
    REG("IcmpCreateFile", w_c_ret_inv);
    REG("IcmpCloseHandle", w_c_ret1);
    REG("IcmpSendEcho", w_c_ret0);
    REG("GetAddrInfoExCancel", w_c_ret0);
    REG("SetHandleCount", w_SetHandleCount);
    REG("EnableMouseInPointer", w_c_ret1);
    REG("IsMouseInPointerEnabled", w_c_ret1);
    REG("GetPointerType", w_GetPointerType);
    REG("GetPointerInfo", w_GetPointerInfo);
    REG("UiaDisconnectAllProviders", w_c_ret0);
    REG("UiaRaiseNotificationEvent", w_c_ret0);
    REG("CryptEncodeObject", w_c_ret0);
    REG("CoWaitForMultipleHandles", w_c_ret0);
    REG("PropVariantInit", w_PropVariantInit);
    REG("SHCreateDirectoryExW", w_SHCreateDirectoryExW);
    REG("SHCreateDirectoryExA", w_SHCreateDirectoryExA);
    /* WinHttpQueryDataAvailable & WinHttpSetOption are registered by win32_net.c (libcurl-backed). */
    REG("InternetOpenW", w_c_ret0);
    REG("InternetOpenUrlW", w_c_ret0);
    REG("GetIpForwardTable", w_c_ret_err5);
    REG("CheckTokenMembership", w_CheckTokenMembership);
    REG("LookupAccountSidW", w_c_ret0);
    REG("IsValidLocaleName", w_c_ret1);

    /* Additional UCRT / VCRuntime / UE4 shims */
    REG("_wcstoi64", w_crt_wcstoi64);
    REG("_wtoi64", w_crt_wtoi64);
    REG("_wtof", w_crt_wtof);
    REG("div", w_crt_div);
    REG("wcsrchr", w_crt_wcsrchr);
    REG("_dtest", w_crt_dtest);
    REG("_fpclass", w_crt_fpclass);
    REG("_get_heap_handle", w_c_ret1);
    REG("_heapchk", w_c_ret_inv);
    REG("_cputs", w_c_ret0);
    REG("__RTtypeid", w_c_ret0);
    REG("__std_type_info_name", w_std_type_info_name);
    REG("__std_type_info_compare", w_std_type_info_compare);
    REG("_set_purecall_handler", w_c_ret0);
    REG("PathAppendW", w_PathAppendW);
    REG("PathRemoveFileSpecW", w_PathRemoveFileSpecW);
    REG("IIDFromString", w_IIDFromString);
    REG("CreateFX", w_c_ret_enotimpl);
    REG("IdnToAscii", w_IdnToAscii);
    REG("TextOutW", w_c_ret1);
    REG("ImmCreateContext", w_c_ret1);
    REG("ImmDestroyContext", w_c_ret1);
    REG("ImmGetDescriptionW", w_c_ret0);
    REG("GetUserPreferredUILanguages", w_GetUserPreferredUILanguages);
    REG("K32EnumProcessModulesEx", w_c_ret0);
    REG("K32GetModuleFileNameExA", w_c_ret0);
    REG("GetDllDirectoryW", w_c_ret0);
    REG("WinHttpGetDefaultProxyConfiguration", w_c_ret0);
    REG("CertGetNameStringW", w_c_ret0);
    REG("SymUnloadModule64", w_c_ret1);
    REG("D3DPERF_BeginEvent", w_c_ret0);
    REG("D3DPERF_EndEvent", w_c_ret0);
    REG("SetupDiGetClassDevsExW", w_c_ret_inv);
    REG("SetupGetInfDriverStoreLocationW", w_c_ret0);
    REG("MFCreateAudioRendererActivate", w_c_ret_enotimpl);
    REG("MFCreateMediaSession", w_c_ret_enotimpl);
    REG("MFCreateSampleGrabberSinkActivate", w_c_ret_enotimpl);
    REG("MFCreateTopology", w_c_ret_enotimpl);
    REG("MFCreateTopologyNode", w_c_ret_enotimpl);
    REG("MFCreateEventQueue", w_c_ret_enotimpl);
    REG("MFCreateSourceResolver", w_c_ret_enotimpl);
    REG("MFInvokeCallback", w_c_ret0);
    REG("MFPutWaitingWorkItem", w_c_ret0);
    REG("MFPutWorkItem", w_c_ret0);
    REG("MFCreateSinkWriterFromURL", w_c_ret_enotimpl);
    REG("?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z", w_std_Execute_once);
    REG("?__ExceptionPtrCreate@@YAXPEAX@Z", w_ExceptionPtrCreate);
    REG("?__ExceptionPtrDestroy@@YAXPEAX@Z", w_ExceptionPtrDestroy);
    REG("?__ExceptionPtrToBool@@YA_NPEBX@Z", w_ExceptionPtrToBool);
    REG("?__ExceptionPtrCopy@@YAXPEAXPEBX@Z", w_ExceptionPtrCopy);
    REG("?__ExceptionPtrAssign@@YAXPEAXPEBX@Z", w_ExceptionPtrCopy);
    REG("?__ExceptionPtrCurrentException@@YAXPEAX@Z", w_ExceptionPtrCreate);
    REG("?__ExceptionPtrRethrow@@YAXPEBX@Z", w_c_ret0);
    REG("?_XGetLastError@std@@YAXXZ", w_c_ret0);
    REG("__vcrt_InitializeCriticalSectionEx", w_c_ret1);
    REG("SetCriticalSectionSpinCount", w_c_ret0);
    REG("LoadCursorFromFileW", w_c_ret1);
    REG("__telemetry_main_invoke_trigger", w_c_ret0);
    REG("__telemetry_main_return_trigger", w_c_ret0);

    #undef REG
}
