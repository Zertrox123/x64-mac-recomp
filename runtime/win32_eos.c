#include "win32_common.h"
#include "win64_abi.h"
#include "runtime64.h"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ============================================================================
 * Native macOS ARM64 Epic Online Services (EOS) + Anti-Cheat Dynamic Bridge
 *
 * Bridges Windows x64 EOSSDK-Win64-Shipping.dll imports dynamically at runtime
 * to Epic's official universal/ARM64 macOS libEOSSDK-Mac-Shipping.dylib:
 *   - Full Win64 x86_64 <-> ARM64 C ABI forwarding for all EOS_* APIs
 *     (Auth, Connect, Lobby, Sessions, P2P, Friends, Presence, RTC, UI,
 *      Achievements, Stats, Ecom, Storage, AntiCheatClient, AntiCheatServer)
 *   - Automatic guest x86_64 callback trampoline bridging (CompletionDelegate,
 *     AddNotify*, AntiCheat notifications, Read/Write storage callbacks)
 *   - Windows->POSIX path & platform-options marshaling (EOS_InitializeOptions,
 *     EOS_Platform_Options CacheDirectory/RTCOptions, AntiCheat integrity path)
 *   - Clean offline fallback when libEOSSDK-Mac-Shipping.dylib is not installed
 * ============================================================================ */

#define EOS_RESULT_SUCCESS         0
#define EOS_RESULT_NO_CONNECTION   1
#define EOS_RESULT_NOT_CONFIGURED 12

#define EOS_MAX_VOID_CBS 128
#define EOS_MAX_RW_CBS    16
#define EOS_MAX_SYMS    1024

typedef void    (*EosVoidCbFn)(const void *data);
typedef int32_t (*EosReadCbFn)(const void *data);
typedef int32_t (*EosWriteCbFn)(const void *data, void *buf, uint32_t *written);

typedef struct {
    char  name[128];
    void *native_fn;
    int   resolved;
} EosSymDesc;

static pthread_mutex_t g_eos_mu = PTHREAD_MUTEX_INITIALIZER;
static void           *g_eos_dl = NULL;
static int             g_eos_dl_tried = 0;
static int             g_eos_ac_logged = 0;

static uint64_t        g_void_cbs[EOS_MAX_VOID_CBS];
static int             g_void_cb_cnt = 0;
static uint64_t        g_read_cbs[EOS_MAX_RW_CBS];
static int             g_read_cb_cnt = 0;
static uint64_t        g_write_cbs[EOS_MAX_RW_CBS];
static int             g_write_cb_cnt = 0;

static EosSymDesc      g_eos_syms[EOS_MAX_SYMS];
static int             g_eos_sym_cnt = 0;

static _Thread_local CPU64 g_eos_bg_cpu;
static _Thread_local int   g_eos_bg_cpu_init = 0;

static CPU64 *eos_thread_cpu(void) {
    if (g_tls_cpu) return g_tls_cpu;
    if (!g_eos_bg_cpu_init) {
        rt_init_thread_cpu(&g_eos_bg_cpu, 1024 * 1024);
        g_eos_bg_cpu_init = 1;
    }
    g_tls_cpu = &g_eos_bg_cpu;
    return &g_eos_bg_cpu;
}

static void eos_mkdir_p(const char *path) {
    if (!path || !path[0]) return;
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

/* ---- Native macOS libEOSSDK-Mac-Shipping.dylib loader ---- */
static void *eos_try_open(const char *path) {
    if (!path || !path[0]) return NULL;
    void *h = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
    if (h) {
        fprintf(stderr, "[EOS] Loaded native macOS ARM64 SDK: %s\n", path);
    }
    return h;
}

static void *eos_dl(void) {
    const char *off = getenv("ELF64_EOS_OFFLINE");
    if (off && off[0] && off[0] != '0') return NULL;
    pthread_mutex_lock(&g_eos_mu);
    if (g_eos_dl_tried) {
        void *h = g_eos_dl;
        pthread_mutex_unlock(&g_eos_mu);
        return h;
    }
    g_eos_dl_tried = 1;

    const char *env = getenv("ELF64_EOS_DYLIB");
    if (env && *env) g_eos_dl = eos_try_open(env);

    if (!g_eos_dl) {
        char exe[1024];
        uint32_t sz = (uint32_t)sizeof(exe);
        if (_NSGetExecutablePath(exe, &sz) == 0) {
            char *sl = strrchr(exe, '/');
            if (sl) {
                *sl = '\0';
                char cand[1280];
                snprintf(cand, sizeof(cand), "%s/libEOSSDK-Mac-Shipping.dylib", exe);
                g_eos_dl = eos_try_open(cand);
                if (!g_eos_dl) {
                    snprintf(cand, sizeof(cand), "%s/../Frameworks/libEOSSDK-Mac-Shipping.dylib", exe);
                    g_eos_dl = eos_try_open(cand);
                }
            }
        }
    }

    if (!g_eos_dl) {
        const char *root = getenv("ELF64_WIN_ROOT");
        if (root && *root) {
            char cand[1280];
            snprintf(cand, sizeof(cand), "%s/libEOSSDK-Mac-Shipping.dylib", root);
            g_eos_dl = eos_try_open(cand);
        }
    }

    if (!g_eos_dl) g_eos_dl = eos_try_open("./libEOSSDK-Mac-Shipping.dylib");

    if (!g_eos_dl) {
        const char *home = getenv("HOME");
        if (home && *home) {
            char cand[1280];
            snprintf(cand, sizeof(cand),
                     "%s/Library/Application Support/x64-mac-recomp/libEOSSDK-Mac-Shipping.dylib",
                     home);
            g_eos_dl = eos_try_open(cand);
        }
    }

    if (!g_eos_dl) g_eos_dl = eos_try_open("/opt/homebrew/lib/libEOSSDK-Mac-Shipping.dylib");
    if (!g_eos_dl) g_eos_dl = eos_try_open("/usr/local/lib/libEOSSDK-Mac-Shipping.dylib");
    if (!g_eos_dl) g_eos_dl = eos_try_open("libEOSSDK-Mac-Shipping.dylib");

    if (!g_eos_dl) {
        fprintf(stderr,
                "[EOS] Native libEOSSDK-Mac-Shipping.dylib not found (offline fallback). "
                "Place Epic's macOS ARM64 SDK dylib in ~/Library/Application Support/x64-mac-recomp/ "
                "or set ELF64_EOS_DYLIB.\n");
    }

    void *h = g_eos_dl;
    pthread_mutex_unlock(&g_eos_mu);
    return h;
}

/* ---- Typed ARM64 -> Guest Win64 Callback Trampoline Pools ---- */
static void eos_dispatch_void(int idx, const void *data) {
    uint64_t fn = g_void_cbs[idx];
    if (!fn) return;
    CPU64 *c = eos_thread_cpu();
    rt_invoke_win64(c, fn, (uint64_t)(uintptr_t)data, 0, 0, 0, 0, 0);
}

static int32_t eos_dispatch_read(int idx, const void *data) {
    uint64_t fn = g_read_cbs[idx];
    if (!fn) return 2; /* EOS_RR_FailRequest */
    CPU64 *c = eos_thread_cpu();
    return (int32_t)rt_invoke_win64(c, fn, (uint64_t)(uintptr_t)data, 0, 0, 0, 0, 0);
}

static int32_t eos_dispatch_write(int idx, const void *data, void *buf, uint32_t *written) {
    uint64_t fn = g_write_cbs[idx];
    if (!fn) return 3; /* EOS_WR_FailRequest */
    CPU64 *c = eos_thread_cpu();
    return (int32_t)rt_invoke_win64(c, fn, (uint64_t)(uintptr_t)data,
                                    (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)written,
                                    0, 0, 0);
}

#define DEF_VOID_TRAMP(N) \
    static void eos_vt_##N(const void *d) { eos_dispatch_void(N, d); }
#define DEF_VOID_TRAMP8(B) \
    DEF_VOID_TRAMP(B##0) DEF_VOID_TRAMP(B##1) DEF_VOID_TRAMP(B##2) DEF_VOID_TRAMP(B##3) \
    DEF_VOID_TRAMP(B##4) DEF_VOID_TRAMP(B##5) DEF_VOID_TRAMP(B##6) DEF_VOID_TRAMP(B##7)

DEF_VOID_TRAMP(0)  DEF_VOID_TRAMP(1)  DEF_VOID_TRAMP(2)  DEF_VOID_TRAMP(3)
DEF_VOID_TRAMP(4)  DEF_VOID_TRAMP(5)  DEF_VOID_TRAMP(6)  DEF_VOID_TRAMP(7)
DEF_VOID_TRAMP(8)  DEF_VOID_TRAMP(9)
DEF_VOID_TRAMP8(1) DEF_VOID_TRAMP(18) DEF_VOID_TRAMP(19)
DEF_VOID_TRAMP8(2) DEF_VOID_TRAMP(28) DEF_VOID_TRAMP(29)
DEF_VOID_TRAMP8(3) DEF_VOID_TRAMP(38) DEF_VOID_TRAMP(39)
DEF_VOID_TRAMP8(4) DEF_VOID_TRAMP(48) DEF_VOID_TRAMP(49)
DEF_VOID_TRAMP8(5) DEF_VOID_TRAMP(58) DEF_VOID_TRAMP(59)
DEF_VOID_TRAMP8(6) DEF_VOID_TRAMP(68) DEF_VOID_TRAMP(69)
DEF_VOID_TRAMP8(7) DEF_VOID_TRAMP(78) DEF_VOID_TRAMP(79)
DEF_VOID_TRAMP8(8) DEF_VOID_TRAMP(88) DEF_VOID_TRAMP(89)
DEF_VOID_TRAMP8(9) DEF_VOID_TRAMP(98) DEF_VOID_TRAMP(99)
DEF_VOID_TRAMP8(10) DEF_VOID_TRAMP(108) DEF_VOID_TRAMP(109)
DEF_VOID_TRAMP8(11) DEF_VOID_TRAMP(118) DEF_VOID_TRAMP(119)
DEF_VOID_TRAMP8(12)

static const EosVoidCbFn k_void_tramps[EOS_MAX_VOID_CBS] = {
    eos_vt_0,   eos_vt_1,   eos_vt_2,   eos_vt_3,   eos_vt_4,   eos_vt_5,   eos_vt_6,   eos_vt_7,
    eos_vt_8,   eos_vt_9,   eos_vt_10,  eos_vt_11,  eos_vt_12,  eos_vt_13,  eos_vt_14,  eos_vt_15,
    eos_vt_16,  eos_vt_17,  eos_vt_18,  eos_vt_19,  eos_vt_20,  eos_vt_21,  eos_vt_22,  eos_vt_23,
    eos_vt_24,  eos_vt_25,  eos_vt_26,  eos_vt_27,  eos_vt_28,  eos_vt_29,  eos_vt_30,  eos_vt_31,
    eos_vt_32,  eos_vt_33,  eos_vt_34,  eos_vt_35,  eos_vt_36,  eos_vt_37,  eos_vt_38,  eos_vt_39,
    eos_vt_40,  eos_vt_41,  eos_vt_42,  eos_vt_43,  eos_vt_44,  eos_vt_45,  eos_vt_46,  eos_vt_47,
    eos_vt_48,  eos_vt_49,  eos_vt_50,  eos_vt_51,  eos_vt_52,  eos_vt_53,  eos_vt_54,  eos_vt_55,
    eos_vt_56,  eos_vt_57,  eos_vt_58,  eos_vt_59,  eos_vt_60,  eos_vt_61,  eos_vt_62,  eos_vt_63,
    eos_vt_64,  eos_vt_65,  eos_vt_66,  eos_vt_67,  eos_vt_68,  eos_vt_69,  eos_vt_70,  eos_vt_71,
    eos_vt_72,  eos_vt_73,  eos_vt_74,  eos_vt_75,  eos_vt_76,  eos_vt_77,  eos_vt_78,  eos_vt_79,
    eos_vt_80,  eos_vt_81,  eos_vt_82,  eos_vt_83,  eos_vt_84,  eos_vt_85,  eos_vt_86,  eos_vt_87,
    eos_vt_88,  eos_vt_89,  eos_vt_90,  eos_vt_91,  eos_vt_92,  eos_vt_93,  eos_vt_94,  eos_vt_95,
    eos_vt_96,  eos_vt_97,  eos_vt_98,  eos_vt_99,  eos_vt_100, eos_vt_101, eos_vt_102, eos_vt_103,
    eos_vt_104, eos_vt_105, eos_vt_106, eos_vt_107, eos_vt_108, eos_vt_109, eos_vt_110, eos_vt_111,
    eos_vt_112, eos_vt_113, eos_vt_114, eos_vt_115, eos_vt_116, eos_vt_117, eos_vt_118, eos_vt_119,
    eos_vt_120, eos_vt_121, eos_vt_122, eos_vt_123, eos_vt_124, eos_vt_125, eos_vt_126, eos_vt_127,
};

#define DEF_RW_TRAMP(N) \
    static int32_t eos_rt_##N(const void *d) { return eos_dispatch_read(N, d); } \
    static int32_t eos_wt_##N(const void *d, void *b, uint32_t *w) { return eos_dispatch_write(N, d, b, w); }

DEF_RW_TRAMP(0)  DEF_RW_TRAMP(1)  DEF_RW_TRAMP(2)  DEF_RW_TRAMP(3)
DEF_RW_TRAMP(4)  DEF_RW_TRAMP(5)  DEF_RW_TRAMP(6)  DEF_RW_TRAMP(7)
DEF_RW_TRAMP(8)  DEF_RW_TRAMP(9)  DEF_RW_TRAMP(10) DEF_RW_TRAMP(11)
DEF_RW_TRAMP(12) DEF_RW_TRAMP(13) DEF_RW_TRAMP(14) DEF_RW_TRAMP(15)

static const EosReadCbFn k_read_tramps[EOS_MAX_RW_CBS] = {
    eos_rt_0, eos_rt_1, eos_rt_2, eos_rt_3, eos_rt_4, eos_rt_5, eos_rt_6, eos_rt_7,
    eos_rt_8, eos_rt_9, eos_rt_10, eos_rt_11, eos_rt_12, eos_rt_13, eos_rt_14, eos_rt_15,
};
static const EosWriteCbFn k_write_tramps[EOS_MAX_RW_CBS] = {
    eos_wt_0, eos_wt_1, eos_wt_2, eos_wt_3, eos_wt_4, eos_wt_5, eos_wt_6, eos_wt_7,
    eos_wt_8, eos_wt_9, eos_wt_10, eos_wt_11, eos_wt_12, eos_wt_13, eos_wt_14, eos_wt_15,
};

static EosVoidCbFn eos_wrap_void_cb(uint64_t guest_fn) {
    if (!guest_fn) return NULL;
    pthread_mutex_lock(&g_eos_mu);
    for (int i = 0; i < g_void_cb_cnt; i++) {
        if (g_void_cbs[i] == guest_fn) {
            pthread_mutex_unlock(&g_eos_mu);
            return k_void_tramps[i];
        }
    }
    if (g_void_cb_cnt >= EOS_MAX_VOID_CBS) {
        pthread_mutex_unlock(&g_eos_mu);
        return NULL;
    }
    int idx = g_void_cb_cnt++;
    g_void_cbs[idx] = guest_fn;
    pthread_mutex_unlock(&g_eos_mu);
    return k_void_tramps[idx];
}

static EosReadCbFn eos_wrap_read_cb(uint64_t guest_fn) {
    if (!guest_fn) return NULL;
    pthread_mutex_lock(&g_eos_mu);
    for (int i = 0; i < g_read_cb_cnt; i++) {
        if (g_read_cbs[i] == guest_fn) {
            pthread_mutex_unlock(&g_eos_mu);
            return k_read_tramps[i];
        }
    }
    if (g_read_cb_cnt >= EOS_MAX_RW_CBS) {
        pthread_mutex_unlock(&g_eos_mu);
        return NULL;
    }
    int idx = g_read_cb_cnt++;
    g_read_cbs[idx] = guest_fn;
    pthread_mutex_unlock(&g_eos_mu);
    return k_read_tramps[idx];
}

static EosWriteCbFn eos_wrap_write_cb(uint64_t guest_fn) {
    if (!guest_fn) return NULL;
    pthread_mutex_lock(&g_eos_mu);
    for (int i = 0; i < g_write_cb_cnt; i++) {
        if (g_write_cbs[i] == guest_fn) {
            pthread_mutex_unlock(&g_eos_mu);
            return k_write_tramps[i];
        }
    }
    if (g_write_cb_cnt >= EOS_MAX_RW_CBS) {
        pthread_mutex_unlock(&g_eos_mu);
        return NULL;
    }
    int idx = g_write_cb_cnt++;
    g_write_cbs[idx] = guest_fn;
    pthread_mutex_unlock(&g_eos_mu);
    return k_write_tramps[idx];
}

static uint64_t eos_marshal_arg(uint64_t arg) {
    if (arg && rt_is_lifted_code(arg)) {
        EosVoidCbFn cb = eos_wrap_void_cb(arg);
        return (uint64_t)(uintptr_t)cb;
    }
    return arg;
}

static void *eos_sym(const char *name) {
    void *dl = eos_dl();
    return dl ? dlsym(dl, name) : NULL;
}

/* ---- Specialized EOS ABI Marshaling Shims ---- */

static void w_EOS_Initialize(CPU64 *c, void *ud) {
    (void)ud;
    typedef int32_t (*Fn)(const void *);
    Fn fn = (Fn)eos_sym("EOS_Initialize");
    if (!fn) {
        c->rax = EOS_RESULT_NOT_CONFIGURED;
        return;
    }
    const uint8_t *src = (const uint8_t *)(uintptr_t)c->rcx;
    if (!src) {
        c->rax = (uint64_t)(uint32_t)fn(NULL);
        return;
    }
    /* Copy EOS_InitializeOptions by ApiVersion and clear guest allocator & Win-only pointers
     * so native ARM64 EOS uses native malloc/realloc/free safely across threads. */
    uint8_t copy[72];
    memset(copy, 0, sizeof(copy));
    int32_t ver = 0;
    memcpy(&ver, src, sizeof(ver));
    size_t sz = (ver <= 1) ? 56 : (ver <= 3) ? 64 : 72;
    memcpy(copy, src, sz);
    memset(copy + 8, 0, 24); /* Allocate/Reallocate/ReleaseMemoryFunction = NULL */
    if (ver >= 2) memset(copy + 56, 0, 8); /* SystemInitializeOptions = NULL */

    CPU64 *prev = g_tls_cpu;
    g_tls_cpu = c;
    int32_t res = fn(copy);
    g_tls_cpu = prev;
    c->rax = (uint64_t)(uint32_t)res;
}

typedef struct {
    int32_t ApiVersion;
    int32_t _pad0;
    void   *PlatformSpecificOptions;
    int32_t BackgroundMode;
    int32_t _pad1;
} EosPlatformRtcOpts;

static void w_EOS_Platform_Create(CPU64 *c, void *ud) {
    (void)ud;
    typedef void *(*Fn)(const void *);
    Fn fn = (Fn)eos_sym("EOS_Platform_Create");
    if (!fn) {
        c->rax = 0;
        return;
    }
    const uint8_t *src = (const uint8_t *)(uintptr_t)c->rcx;
    if (!src) {
        c->rax = (uint64_t)(uintptr_t)fn(NULL);
        return;
    }
    uint8_t copy[144];
    memset(copy, 0, sizeof(copy));
    int32_t ver = 0;
    memcpy(&ver, src, sizeof(ver));
    size_t sz = 144;
    if (ver <= 5) sz = 96;
    else if (ver <= 8) sz = 104;
    else if (ver <= 10) sz = 112;
    else if (ver == 11) sz = 120;
    else if (ver == 12) sz = 128;
    else if (ver == 13) sz = 136;
    memcpy(copy, src, sz);

    /* Convert Windows CacheDirectory (offset 96) to a valid macOS POSIX path. */
    char cache_posix[1024];
    if (ver >= 6) {
        const char *win_cache = NULL;
        memcpy(&win_cache, copy + 96, sizeof(win_cache));
        if (win_cache && win_cache[0]) {
            win32_path_to_posix(win_cache, cache_posix, sizeof(cache_posix));
            eos_mkdir_p(cache_posix);
            const char *p = cache_posix;
            memcpy(copy + 96, &p, sizeof(p));
        }
    }

    /* Strip Windows-only EOS_Windows_RTCOptions (XAudio29DllPath) so macOS CoreAudio RTC works. */
    EosPlatformRtcOpts rtc_copy;
    if (ver >= 11) {
        const uint8_t *rtc_src = NULL;
        memcpy(&rtc_src, copy + 112, sizeof(rtc_src));
        if (rtc_src) {
            memset(&rtc_copy, 0, sizeof(rtc_copy));
            memcpy(&rtc_copy.ApiVersion, rtc_src, sizeof(rtc_copy.ApiVersion));
            rtc_copy.PlatformSpecificOptions = NULL;
            if (rtc_copy.ApiVersion >= 2) {
                memcpy(&rtc_copy.BackgroundMode, rtc_src + 16, sizeof(rtc_copy.BackgroundMode));
            }
            const void *rp = &rtc_copy;
            memcpy(copy + 112, &rp, sizeof(rp));
        }
    }

    if (ver >= 13) {
        memset(copy + 128, 0, 8); /* SystemSpecificOptions = NULL on macOS */
    }

    CPU64 *prev = g_tls_cpu;
    g_tls_cpu = c;
    void *plat = fn(copy);
    g_tls_cpu = prev;
    c->rax = (uint64_t)(uintptr_t)plat;
}

static void w_EOS_Platform_GetAntiCheatClientInterface(CPU64 *c, void *ud) {
    (void)ud;
    typedef void *(*Fn)(void *);
    Fn fn = (Fn)eos_sym("EOS_Platform_GetAntiCheatClientInterface");
    if (!fn) {
        c->rax = 0;
        return;
    }
    void *iface = fn((void *)(uintptr_t)c->rcx);
    if (!g_eos_ac_logged) {
        g_eos_ac_logged = 1;
        fprintf(stderr, "[EOS/AntiCheat] Native ARM64 AntiCheatClient interface: %s\n",
                iface ? "ready" : "unavailable (requires EOS SDK 1.16.4+ and macOS EAC config)");
    }
    c->rax = (uint64_t)(uintptr_t)iface;
}

static void w_EOS_AntiCheatClient_BeginSession(CPU64 *c, void *ud) {
    (void)ud;
    typedef int32_t (*Fn)(void *, const void *);
    typedef const char *(*StrFn)(int32_t);
    Fn fn = (Fn)eos_sym("EOS_AntiCheatClient_BeginSession");
    if (!fn) {
        c->rax = EOS_RESULT_NOT_CONFIGURED;
        return;
    }
    CPU64 *prev = g_tls_cpu;
    g_tls_cpu = c;
    int32_t res = fn((void *)(uintptr_t)c->rcx, (const void *)(uintptr_t)c->rdx);
    g_tls_cpu = prev;
    StrFn to_str = (StrFn)eos_sym("EOS_EResult_ToString");
    fprintf(stderr, "[EOS/AntiCheat] BeginSession -> %s (%d)\n",
            to_str ? to_str(res) : "result", res);
    c->rax = (uint64_t)(uint32_t)res;
}

static void w_EOS_AntiCheatClient_AddExternalIntegrityCatalog(CPU64 *c, void *ud) {
    (void)ud;
    typedef int32_t (*Fn)(void *, const void *);
    Fn fn = (Fn)eos_sym("EOS_AntiCheatClient_AddExternalIntegrityCatalog");
    if (!fn) {
        c->rax = EOS_RESULT_NOT_CONFIGURED;
        return;
    }
    const uint8_t *src = (const uint8_t *)(uintptr_t)c->rdx;
    if (!src) {
        c->rax = (uint64_t)(uint32_t)fn((void *)(uintptr_t)c->rcx, NULL);
        return;
    }
    struct {
        int32_t     ApiVersion;
        int32_t     _pad;
        const char *PathToBinFile;
    } opts;
    memcpy(&opts, src, sizeof(opts));
    char posix_path[1024];
    if (opts.PathToBinFile && opts.PathToBinFile[0]) {
        win32_path_to_posix(opts.PathToBinFile, posix_path, sizeof(posix_path));
        opts.PathToBinFile = posix_path;
    }
    CPU64 *prev = g_tls_cpu;
    g_tls_cpu = c;
    int32_t res = fn((void *)(uintptr_t)c->rcx, &opts);
    g_tls_cpu = prev;
    c->rax = (uint64_t)(uint32_t)res;
}

static void eos_storage_rw_common(CPU64 *c, const char *sym, int is_write) {
    typedef void *(*Fn)(void *, const void *, void *, EosVoidCbFn);
    Fn fn = (Fn)eos_sym(sym);
    if (!fn) {
        c->rax = 0;
        return;
    }
    const uint8_t *src = (const uint8_t *)(uintptr_t)c->rdx;
    uint8_t copy[48];
    const void *opts_arg = NULL;
    if (src) {
        memcpy(copy, src, sizeof(copy));
        uint64_t rw_cb = 0, prog_cb = 0;
        memcpy(&rw_cb, copy + 32, sizeof(rw_cb));
        memcpy(&prog_cb, copy + 40, sizeof(prog_cb));
        if (rw_cb && rt_is_lifted_code(rw_cb)) {
            if (is_write) {
                EosWriteCbFn w = eos_wrap_write_cb(rw_cb);
                memcpy(copy + 32, &w, sizeof(w));
            } else {
                EosReadCbFn r = eos_wrap_read_cb(rw_cb);
                memcpy(copy + 32, &r, sizeof(r));
            }
        }
        if (prog_cb && rt_is_lifted_code(prog_cb)) {
            EosVoidCbFn p = eos_wrap_void_cb(prog_cb);
            memcpy(copy + 40, &p, sizeof(p));
        }
        opts_arg = copy;
    }
    EosVoidCbFn done_cb = (c->r9 && rt_is_lifted_code(c->r9))
                              ? eos_wrap_void_cb(c->r9)
                              : (EosVoidCbFn)(uintptr_t)c->r9;
    CPU64 *prev = g_tls_cpu;
    g_tls_cpu = c;
    void *req = fn((void *)(uintptr_t)c->rcx, opts_arg, (void *)(uintptr_t)c->r8, done_cb);
    g_tls_cpu = prev;
    c->rax = (uint64_t)(uintptr_t)req;
}

static void w_EOS_PlayerDataStorage_ReadFile(CPU64 *c, void *ud)  { (void)ud; eos_storage_rw_common(c, "EOS_PlayerDataStorage_ReadFile", 0); }
static void w_EOS_PlayerDataStorage_WriteFile(CPU64 *c, void *ud) { (void)ud; eos_storage_rw_common(c, "EOS_PlayerDataStorage_WriteFile", 1); }
static void w_EOS_TitleStorage_ReadFile(CPU64 *c, void *ud)       { (void)ud; eos_storage_rw_common(c, "EOS_TitleStorage_ReadFile", 0); }

static void w_EOS_EResult_ToString(CPU64 *c, void *ud) {
    (void)ud;
    typedef const char *(*Fn)(int32_t);
    Fn fn = (Fn)eos_sym("EOS_EResult_ToString");
    if (fn) {
        c->rax = (uint64_t)(uintptr_t)fn((int32_t)c->rcx);
        return;
    }
    switch ((int32_t)c->rcx) {
        case EOS_RESULT_SUCCESS:        c->rax = (uint64_t)(uintptr_t)"EOS_Success"; break;
        case EOS_RESULT_NO_CONNECTION:  c->rax = (uint64_t)(uintptr_t)"EOS_NoConnection"; break;
        case EOS_RESULT_NOT_CONFIGURED: c->rax = (uint64_t)(uintptr_t)"EOS_NotConfigured"; break;
        default:                        c->rax = (uint64_t)(uintptr_t)"EOS_UnexpectedError"; break;
    }
}

static void w_EOS_EResult_IsOperationComplete(CPU64 *c, void *ud) {
    (void)ud;
    typedef int32_t (*Fn)(int32_t);
    Fn fn = (Fn)eos_sym("EOS_EResult_IsOperationComplete");
    if (fn) {
        c->rax = (uint64_t)(uint32_t)fn((int32_t)c->rcx);
        return;
    }
    /* Every EOS_EResult except EOS_OperationWillRetry (19) is terminal. */
    c->rax = ((int32_t)c->rcx != 19) ? 1ULL : 0ULL;
}

/* ---- Generic Dynamic ARM64 Bridge for All Remaining EOS_* Symbols ---- */
static void w_eos_generic(CPU64 *c, void *ud) {
    EosSymDesc *desc = (EosSymDesc *)ud;
    if (!desc) {
        c->rax = 0;
        return;
    }
    if (!__atomic_load_n(&desc->resolved, __ATOMIC_ACQUIRE)) {
        void *dl = eos_dl();
        pthread_mutex_lock(&g_eos_mu);
        if (!__atomic_load_n(&desc->resolved, __ATOMIC_RELAXED)) {
            desc->native_fn = dl ? dlsym(dl, desc->name) : NULL;
            __atomic_store_n(&desc->resolved, 1, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_eos_mu);
    }
    if (!desc->native_fn) {
        c->rax = 0;
        return;
    }
    typedef uint64_t (*Arm64EosFn)(uint64_t, uint64_t, uint64_t, uint64_t,
                                   uint64_t, uint64_t, uint64_t, uint64_t);
    Arm64EosFn fn = (Arm64EosFn)desc->native_fn;
    uint64_t a0 = eos_marshal_arg(c->rcx);
    uint64_t a1 = eos_marshal_arg(c->rdx);
    uint64_t a2 = eos_marshal_arg(c->r8);
    uint64_t a3 = eos_marshal_arg(c->r9);
    uint64_t a4 = c->rsp ? win64_arg_i(c, 4) : 0;
    uint64_t a5 = c->rsp ? win64_arg_i(c, 5) : 0;
    uint64_t a6 = c->rsp ? win64_arg_i(c, 6) : 0;
    uint64_t a7 = c->rsp ? win64_arg_i(c, 7) : 0;

    CPU64 *prev = g_tls_cpu;
    g_tls_cpu = c;
    uint64_t r = fn(a0, a1, a2, a3, a4, a5, a6, a7);
    g_tls_cpu = prev;
    c->rax = r;
}

RTShimFn win32_eos_find_shim(const char *name, void **out_userdata) {
    if (!name) return NULL;
    const char *sym = name;
    const char *bang = strchr(name, '!');
    if (bang) sym = bang + 1;
    if (strncmp(sym, "EOS_", 4) != 0) return NULL;

    /* Specialized ABI wrappers take precedence over generic pass-through. */
    if (strcmp(sym, "EOS_Initialize") == 0) return w_EOS_Initialize;
    if (strcmp(sym, "EOS_Platform_Create") == 0) return w_EOS_Platform_Create;
    if (strcmp(sym, "EOS_Platform_GetAntiCheatClientInterface") == 0) return w_EOS_Platform_GetAntiCheatClientInterface;
    if (strcmp(sym, "EOS_AntiCheatClient_BeginSession") == 0) return w_EOS_AntiCheatClient_BeginSession;
    if (strcmp(sym, "EOS_AntiCheatClient_AddExternalIntegrityCatalog") == 0) return w_EOS_AntiCheatClient_AddExternalIntegrityCatalog;
    if (strcmp(sym, "EOS_PlayerDataStorage_ReadFile") == 0) return w_EOS_PlayerDataStorage_ReadFile;
    if (strcmp(sym, "EOS_PlayerDataStorage_WriteFile") == 0) return w_EOS_PlayerDataStorage_WriteFile;
    if (strcmp(sym, "EOS_TitleStorage_ReadFile") == 0) return w_EOS_TitleStorage_ReadFile;
    if (strcmp(sym, "EOS_EResult_ToString") == 0) return w_EOS_EResult_ToString;
    if (strcmp(sym, "EOS_EResult_IsOperationComplete") == 0) return w_EOS_EResult_IsOperationComplete;

    pthread_mutex_lock(&g_eos_mu);
    for (int i = 0; i < g_eos_sym_cnt; i++) {
        if (strcmp(g_eos_syms[i].name, sym) == 0) {
            if (out_userdata) *out_userdata = &g_eos_syms[i];
            pthread_mutex_unlock(&g_eos_mu);
            return w_eos_generic;
        }
    }
    if (g_eos_sym_cnt >= EOS_MAX_SYMS) {
        pthread_mutex_unlock(&g_eos_mu);
        return NULL;
    }
    EosSymDesc *d = &g_eos_syms[g_eos_sym_cnt++];
    snprintf(d->name, sizeof(d->name), "%s", sym);
    d->native_fn = NULL;
    d->resolved = 0;
    if (out_userdata) *out_userdata = d;
    pthread_mutex_unlock(&g_eos_mu);
    return w_eos_generic;
}

static const Win32ShimEntry k_win32_eos_shims[] = {
    {"EOS_Initialize", w_EOS_Initialize},
    {"EOS_Platform_Create", w_EOS_Platform_Create},
    {"EOS_Platform_GetAntiCheatClientInterface", w_EOS_Platform_GetAntiCheatClientInterface},
    {"EOS_AntiCheatClient_BeginSession", w_EOS_AntiCheatClient_BeginSession},
    {"EOS_AntiCheatClient_AddExternalIntegrityCatalog", w_EOS_AntiCheatClient_AddExternalIntegrityCatalog},
    {"EOS_PlayerDataStorage_ReadFile", w_EOS_PlayerDataStorage_ReadFile},
    {"EOS_PlayerDataStorage_WriteFile", w_EOS_PlayerDataStorage_WriteFile},
    {"EOS_TitleStorage_ReadFile", w_EOS_TitleStorage_ReadFile},
    {"EOS_EResult_ToString", w_EOS_EResult_ToString},
    {"EOS_EResult_IsOperationComplete", w_EOS_EResult_IsOperationComplete},
};

void rt_register_win32_eos(void) {
    win32_register_table(k_win32_eos_shims, sizeof(k_win32_eos_shims) / sizeof(k_win32_eos_shims[0]));
}
