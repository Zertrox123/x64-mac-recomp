#include "win32_common.h"
#include "win64_abi.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ============================================================================
 * Native macOS ARM64 Dual-Mode Steamworks Runtime (100% original architecture)
 *
 * Mode 1 (Live Native Steam):
 *   Bridges directly to Valve's native macOS libsteam_api.dylib when Steam is
 *   running, with:
 *   - Full MSVC x64 <-> Itanium ARM64 vtable & CSteamID hidden-sret marshaling
 *   - Real CCallbackBase & CCallResult async proxy bridge (handling MSVC's
 *     reversed overloaded Run() vtable order vs Itanium ARM64!)
 *   - SteamAPI_ManualDispatch_* (modern SDK 1.48+ callback loop)
 *   - SteamAPI_InitEx / SteamAPI_InitFlat + Flat C API (Unity/GodotSteam)
 *
 * Mode 2 (Seamless Persistent Local Backend):
 *   When Steam is not running (or ELF64_STEAM_OFFLINE=1), transparently serves
 *   spec-compliant MSVC x64 ISteam* interfaces backed by native macOS storage
 *   in ~/Library/Application Support/x64-mac-recomp/steam/<appid>/ (or
 *   ELF64_STEAM_DIR): real Cloud save files, persistent achievements & stats,
 *   real async CCallbackBase / ManualDispatch delivery, and real CSteamID.
 * ============================================================================ */

#define STEAM_MAX_PROXIES   96
#define STEAM_MAX_CBS       512
#define STEAM_MAX_QEVENTS   64
#define STEAM_MAX_STATS     256
#define STEAM_MAX_ACHS      256
#define STEAM_VT_SLOTS      128

#define STEAM_CB_USER_STATS_RECEIVED  1101
#define STEAM_CB_USER_STATS_STORED    1102
#define STEAM_CB_ACHIEVEMENT_STORED   1103

typedef enum {
    ST_IFACE_UNKNOWN = 0,
    ST_IFACE_CLIENT,
    ST_IFACE_USER,
    ST_IFACE_FRIENDS,
    ST_IFACE_UTILS,
    ST_IFACE_MATCHMAKING,
    ST_IFACE_USERSTATS,
    ST_IFACE_APPS,
    ST_IFACE_REMOTESTORAGE,
    ST_IFACE_SCREENSHOTS,
    ST_IFACE_HTTP,
    ST_IFACE_INPUT,
    ST_IFACE_UGC,
    ST_IFACE_NETWORKING,
    ST_IFACE_NETSOCKETS,
    ST_IFACE_NETUTILS,
    ST_IFACE_INVENTORY,
    ST_IFACE_HTMLSURFACE,
    ST_IFACE_GENERIC
} SteamIfaceKind;

typedef struct {
    uint64_t      *lpVtbl;
    void          *real_obj; /* non-NULL in Live Native Steam mode */
    SteamIfaceKind kind;
    char           ver[64];
} SteamProxy;

/* Native ARM64 Itanium-ABI CCallbackBase proxy handed to real libsteam_api.dylib.
 * Layout matches Valve's CCallbackBase on macOS ARM64:
 *   +0: vtable ptr -> [0] Run(pvParam), [1] Run(pvParam, bIOFail, hCall), [2] GetCallbackSizeBytes()
 *   +8: uint8_t m_nCallbackFlags
 *  +12: int32_t m_iCallback */
typedef struct {
    void    **vtable;
    uint8_t   flags;
    uint8_t   pad[3];
    int32_t   callback_id;
    /* Bridge fields (invisible to libsteam_api.dylib) */
    int       used;
    uint64_t  guest_cb;
    uint64_t  api_call; /* non-zero for CallResult */
} HostCallbackProxy;

typedef struct {
    int32_t  h_user;
    int32_t  callback_id;
    uint64_t api_call;
    uint8_t  payload[256];
    int32_t  payload_sz;
} LocalQueuedEvent;

typedef struct {
    int   used;
    char  name[96];
    int   is_float;
    int32_t iv;
    float   fv;
} LocalStat;

typedef struct {
    int  used;
    char name[96];
    int  unlocked;
} LocalAch;

static pthread_mutex_t g_steam_mu = PTHREAD_MUTEX_INITIALIZER;
static void           *g_steam_dl = NULL;
static int             g_steam_dl_tried = 0;
static int             g_steam_live = 0;
static int             g_steam_inited = 0;
static uint64_t        g_steam_ctx_gen = 1;
static uint32_t        g_steam_appid = 480;
static uint64_t        g_steam_id64 = 76561198000000001ULL;
static time_t          g_steam_start_ts = 0;
static char            g_steam_persona[128] = "Player";
static char            g_steam_lang[32] = "english";
static char            g_steam_storage_dir[1024] = "";

static uint64_t        g_live_vt[STEAM_VT_SLOTS];
static uint64_t        g_local_vt[STEAM_VT_SLOTS];
static int             g_vts_init = 0;

static SteamProxy     *g_proxies[STEAM_MAX_PROXIES];
static int             g_proxy_cnt = 0;
static HostCallbackProxy g_cb_proxies[STEAM_MAX_CBS];
static LocalQueuedEvent  g_evq[STEAM_MAX_QEVENTS];
static int             g_evq_head = 0, g_evq_tail = 0;
static LocalQueuedEvent g_manual_cur;
static int             g_manual_has_cur = 0;

static LocalStat       g_stats[STEAM_MAX_STATS];
static LocalAch        g_achs[STEAM_MAX_ACHS];
static int             g_stats_loaded = 0;

static void w_steam_ret0(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w_steam_ret1(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }

/* ---- Directory / persistence helpers ---- */
static void mkdir_p(const char *path) {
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

static void steam_ensure_env(void) {
    if (!g_steam_start_ts) g_steam_start_ts = time(NULL);
    const char *env_id = getenv("SteamAppId");
    if (!env_id || !env_id[0]) {
        const char *root = getenv("ELF64_WIN_ROOT");
        char p[1024];
        snprintf(p, sizeof(p), "%s/steam_appid.txt", (root && *root) ? root : ".");
        FILE *f = fopen(p, "r");
        if (f) {
            char buf[32] = {0};
            if (fgets(buf, sizeof(buf), f)) {
                char *nl = strpbrk(buf, "\r\n \t");
                if (nl) *nl = '\0';
                if (buf[0]) {
                    setenv("SteamAppId", buf, 0);
                    setenv("SteamGameId", buf, 0);
                    env_id = getenv("SteamAppId");
                }
            }
            fclose(f);
        }
    }
    if (env_id && env_id[0]) {
        uint32_t v = (uint32_t)strtoul(env_id, NULL, 10);
        if (v) g_steam_appid = v;
    }
    const char *user = getenv("USER");
    if (user && user[0]) snprintf(g_steam_persona, sizeof(g_steam_persona), "%s", user);
    const char *lang = getenv("LANG");
    if (lang) {
        if (strncmp(lang, "fr", 2) == 0) snprintf(g_steam_lang, sizeof(g_steam_lang), "french");
        else if (strncmp(lang, "de", 2) == 0) snprintf(g_steam_lang, sizeof(g_steam_lang), "german");
        else if (strncmp(lang, "es", 2) == 0) snprintf(g_steam_lang, sizeof(g_steam_lang), "spanish");
        else if (strncmp(lang, "ja", 2) == 0) snprintf(g_steam_lang, sizeof(g_steam_lang), "japanese");
    }
    const char *custom_dir = getenv("ELF64_STEAM_DIR");
    char want_dir[1024];
    if (custom_dir && custom_dir[0]) {
        snprintf(want_dir, sizeof(want_dir), "%s/%u", custom_dir, g_steam_appid);
    } else {
        const char *home = getenv("HOME");
        snprintf(want_dir, sizeof(want_dir), "%s/Library/Application Support/x64-mac-recomp/steam/%u",
                 home ? home : "/tmp", g_steam_appid);
    }
    if (strcmp(g_steam_storage_dir, want_dir) != 0) {
        snprintf(g_steam_storage_dir, sizeof(g_steam_storage_dir), "%s", want_dir);
        g_stats_loaded = 0;
        memset(g_stats, 0, sizeof(g_stats));
        memset(g_achs, 0, sizeof(g_achs));
    }
}

static void steam_stats_load_locked(void) {
    if (g_stats_loaded) return;
    g_stats_loaded = 1;
    char p[1152];
    snprintf(p, sizeof(p), "%s/stats.tsv", g_steam_storage_dir);
    FILE *f = fopen(p, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        if (strncmp(line, "A\t", 2) == 0) {
            char *sep = strchr(line + 2, '\t');
            if (!sep) continue;
            *sep = '\0';
            for (int i = 0; i < STEAM_MAX_ACHS; i++) {
                if (!g_achs[i].used) {
                    g_achs[i].used = 1;
                    snprintf(g_achs[i].name, sizeof(g_achs[i].name), "%s", line + 2);
                    g_achs[i].unlocked = atoi(sep + 1) != 0;
                    break;
                }
            }
        } else if ((line[0] == 'I' || line[0] == 'F') && line[1] == '\t') {
            char *sep = strchr(line + 2, '\t');
            if (!sep) continue;
            *sep = '\0';
            for (int i = 0; i < STEAM_MAX_STATS; i++) {
                if (!g_stats[i].used) {
                    g_stats[i].used = 1;
                    g_stats[i].is_float = (line[0] == 'F');
                    snprintf(g_stats[i].name, sizeof(g_stats[i].name), "%s", line + 2);
                    if (g_stats[i].is_float) g_stats[i].fv = strtof(sep + 1, NULL);
                    else g_stats[i].iv = (int32_t)strtol(sep + 1, NULL, 10);
                    break;
                }
            }
        }
    }
    fclose(f);
}

static void steam_stats_save_locked(void) {
    mkdir_p(g_steam_storage_dir);
    char p[1152];
    snprintf(p, sizeof(p), "%s/stats.tsv", g_steam_storage_dir);
    FILE *f = fopen(p, "w");
    if (!f) return;
    for (int i = 0; i < STEAM_MAX_ACHS; i++) {
        if (g_achs[i].used) fprintf(f, "A\t%s\t%d\n", g_achs[i].name, g_achs[i].unlocked ? 1 : 0);
    }
    for (int i = 0; i < STEAM_MAX_STATS; i++) {
        if (g_stats[i].used) {
            if (g_stats[i].is_float) fprintf(f, "F\t%s\t%.7g\n", g_stats[i].name, g_stats[i].fv);
            else fprintf(f, "I\t%s\t%d\n", g_stats[i].name, g_stats[i].iv);
        }
    }
    fclose(f);
}

static void steam_cloud_path(const char *fname, char *out, size_t cap) {
    char clean[256];
    size_t j = 0;
    if (fname) {
        for (size_t i = 0; fname[i] && j + 1 < sizeof(clean); i++) {
            char ch = fname[i];
            if (ch == '\\') ch = '/';
            if (ch == '.' && fname[i + 1] == '.') { i++; continue; }
            if (ch == '/' && j == 0) continue;
            clean[j++] = ch;
        }
    }
    clean[j] = '\0';
    snprintf(out, cap, "%s/cloud/%s", g_steam_storage_dir, clean[0] ? clean : "_unnamed");
}

/* ---- Interface classification ---- */
static SteamIfaceKind steam_classify_ver(const char *ver) {
    if (!ver) return ST_IFACE_UNKNOWN;
    if (strncasecmp(ver, "SteamClient", 11) == 0) return ST_IFACE_CLIENT;
    if (strncasecmp(ver, "SteamUserStats", 14) == 0) return ST_IFACE_USERSTATS;
    if (strncasecmp(ver, "SteamUser", 9) == 0) return ST_IFACE_USER;
    if (strncasecmp(ver, "SteamFriends", 12) == 0) return ST_IFACE_FRIENDS;
    if (strncasecmp(ver, "SteamUtils", 10) == 0) return ST_IFACE_UTILS;
    if (strncasecmp(ver, "SteamMatchMaking", 16) == 0) return ST_IFACE_MATCHMAKING;
    if (strncasecmp(ver, "STEAMAPPS", 9) == 0 || strncasecmp(ver, "SteamApps", 9) == 0) return ST_IFACE_APPS;
    if (strncasecmp(ver, "STEAMREMOTESTORAGE", 18) == 0) return ST_IFACE_REMOTESTORAGE;
    if (strncasecmp(ver, "STEAMSCREENSHOTS", 16) == 0) return ST_IFACE_SCREENSHOTS;
    if (strncasecmp(ver, "STEAMHTTP", 9) == 0) return ST_IFACE_HTTP;
    if (strncasecmp(ver, "SteamInput", 10) == 0 || strncasecmp(ver, "SteamController", 15) == 0) return ST_IFACE_INPUT;
    if (strncasecmp(ver, "STEAMUGC", 8) == 0) return ST_IFACE_UGC;
    if (strncasecmp(ver, "SteamNetworkingSockets", 22) == 0) return ST_IFACE_NETSOCKETS;
    if (strncasecmp(ver, "SteamNetworkingUtils", 20) == 0) return ST_IFACE_NETUTILS;
    if (strncasecmp(ver, "SteamNetworking", 15) == 0) return ST_IFACE_NETWORKING;
    if (strncasecmp(ver, "STEAMINVENTORY", 14) == 0) return ST_IFACE_INVENTORY;
    if (strncasecmp(ver, "STEAMHTMLSURFACE", 16) == 0) return ST_IFACE_HTMLSURFACE;
    return ST_IFACE_GENERIC;
}

static int steam_is_csteamid_sret(SteamIfaceKind kind, size_t slot) {
    if (kind == ST_IFACE_USER && slot == 2) return 1;        /* GetSteamID */
    if (kind == ST_IFACE_APPS && slot == 17) return 1;       /* GetAppOwner */
    /* ISteamFriends015..017: GetFriendByIndex(4), GetClanByIndex(19), GetFriendFromSourceByIndex(25),
       GetCoplayFriend(51), GetClanOfficerByIndex(57), GetClanOwner(58). */
    if (kind == ST_IFACE_FRIENDS && (slot == 4 || slot == 19 || slot == 25 || slot == 51 || slot == 57 || slot == 58)) return 1;
    if (kind == ST_IFACE_MATCHMAKING && (slot == 12 || slot == 18 || slot == 35)) return 1;
    return 0;
}

/* ---- Native macOS libsteam_api.dylib loader ---- */
static void *steam_dl(void) {
    const char *off = getenv("ELF64_STEAM_OFFLINE");
    if (off && off[0] && off[0] != '0') return NULL;
    if (g_steam_dl_tried) return g_steam_dl;
    g_steam_dl_tried = 1;
    const char *env = getenv("ELF64_STEAM_DYLIB");
    if (env && *env) g_steam_dl = dlopen(env, RTLD_LAZY | RTLD_LOCAL);
    const char *home = getenv("HOME");
    if (!g_steam_dl && home && *home) {
        const char *cands[3] = {
            "%s/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/Frameworks/Steam Helper.app/Contents/MacOS/libsteam_api.dylib",
            "%s/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/libsteam_api.dylib",
            "%s/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/steamclient.dylib"
        };
        for (int i = 0; i < 3 && !g_steam_dl; i++) {
            char p[1024];
            snprintf(p, sizeof(p), cands[i], home);
            g_steam_dl = dlopen(p, RTLD_LAZY | RTLD_LOCAL);
        }
    }
    if (!g_steam_dl) g_steam_dl = dlopen("libsteam_api.dylib", RTLD_LAZY | RTLD_LOCAL);
    return g_steam_dl;
}

static uint64_t steam_wrap_iface(void *real_obj, SteamIfaceKind kind, const char *ver);

/* ---- Native ARM64 <-> MSVC x64 CCallbackBase Proxy Bridge ----
 * MSVC x64 reverses overloaded virtual methods in vtables vs Itanium ARM64:
 *   Itanium (macOS ARM64): [0] Run(pvParam), [1] Run(pvParam, bIOFail, hCall), [2] GetCallbackSizeBytes()
 *   MSVC    (Windows x64): [0] Run(pvParam, bIOFail, hCall), [1] Run(pvParam), [2] GetCallbackSizeBytes() */
static void steam_invoke_guest_cb_run1(CPU64 *c, uint64_t guest_cb, void *pvParam) {
    if (!c || !guest_cb) return;
    uint64_t vtbl = R64(guest_cb);
    if (!vtbl) return;
    uint64_t run1_fn = R64(vtbl + 8ULL); /* MSVC slot 1: Run(void *pvParam) */
    if (run1_fn && rt_is_lifted_code(run1_fn)) {
        rt_invoke_win64(c, run1_fn, guest_cb, (uint64_t)(uintptr_t)pvParam, 0, 0, 0, 0);
    }
}

static void steam_invoke_guest_cb_run3(CPU64 *c, uint64_t guest_cb, void *pvParam, bool bIOFail, uint64_t hCall) {
    if (!c || !guest_cb) return;
    uint64_t vtbl = R64(guest_cb);
    if (!vtbl) return;
    uint64_t run3_fn = R64(vtbl + 0ULL); /* MSVC slot 0: Run(void*, bool, SteamAPICall_t) */
    if (run3_fn && rt_is_lifted_code(run3_fn)) {
        rt_invoke_win64(c, run3_fn, guest_cb, (uint64_t)(uintptr_t)pvParam, bIOFail ? 1ULL : 0ULL, hCall, 0, 0);
    }
}

/* Valve Steamworks SDK uses #pragma pack(4) on macOS/Linux vs #pragma pack(8) on Win64.
 * Convert macOS callback structs whose uint64 fields shift under pack(8) (e.g. LobbyCreated_t 513). */
/* Steamworks structs are pack(4) on macOS and pack(8) on Windows, so any callback with a 64-bit
 * field after a 32-bit one moves. Field codes: 1/4/8 = scalars, I = CSteamID (8 bytes, align 1),
 * N = char[260], B = SteamNetConnectionInfo_t (696 bytes, contains int64). */
static const struct { int32_t id; const char *f; } k_cb_pack[] = {
    { 152, "481" },     /* MicroTxnAuthorizationResponse_t */
    { 304, "84" },      /* PersonaStateChange_t */
    { 504, "8414" },    /* LobbyEnter_t */
    { 505, "881" },     /* LobbyDataUpdate_t */
    { 506, "8884" },    /* LobbyChatUpdate_t */
    { 512, "881" },     /* LobbyKicked_t */
    { 513, "48" },      /* LobbyCreated_t */
    { 1101, "84I" },    /* UserStatsReceived_t */
    { 1102, "84" },     /* UserStatsStored_t */
    { 1104, "81" },     /* LeaderboardFindResult_t */
    { 1105, "884" },    /* LeaderboardScoresDownloaded_t */
    { 1106, "184144" }, /* LeaderboardScoreUploaded_t */
    { 1221, "4B4" },    /* SteamNetConnectionStatusChangedCallback_t */
    { 1307, "48N" },    /* RemoteStorageFileShareResult_t */
    { 3403, "481" },    /* CreateItemResult_t */
    { 4704, "488" },    /* SteamInventoryStartPurchaseResult_t */
};
static const char *steam_cb_fields(int32_t cb_id) {
    for (size_t i = 0; i < sizeof(k_cb_pack) / sizeof(k_cb_pack[0]); i++) if (k_cb_pack[i].id == cb_id) return k_cb_pack[i].f;
    return NULL;
}
/* Lay the fields out with the given packing; copy mac -> win64 along the way when buffers are given. */
static int steam_cb_layout(const char *f, int pack, const uint8_t *src, uint8_t *dst) {
    int o = 0, m = 0, maxa = 1;
    for (; *f; f++) {
        int sz = *f == '1' ? 1 : *f == '4' ? 4 : *f == 'N' ? 260 : *f == 'B' ? 696 : 8;
        int al = *f == 'I' || *f == 'N' ? 1 : *f == 'B' ? 8 : sz;
        int a = al > pack ? pack : al, am = al > 4 ? 4 : al;
        if (a > maxa) maxa = a;
        o = (o + a - 1) / a * a;
        m = (m + am - 1) / am * am;
        if (src && dst) memcpy(dst + o, src + m, (size_t)sz);
        o += sz; m += sz;
    }
    return (o + maxa - 1) / maxa * maxa;
}
static int steam_cb_win_size_if_packed(int32_t cb_id) {
    const char *f = steam_cb_fields(cb_id);
    return f ? steam_cb_layout(f, 8, NULL, NULL) : 0;
}
static int steam_cb_mac_size(int32_t cb_id, int win_sz) {
    const char *f = steam_cb_fields(cb_id);
    return f && win_sz == steam_cb_layout(f, 8, NULL, NULL) ? steam_cb_layout(f, 4, NULL, NULL) : win_sz;
}
static void steam_cb_unpack_to_win64(int32_t cb_id, const void *src, void *dst, int win_sz) {
    if (!src || !dst || win_sz <= 0) return;
    const char *f = steam_cb_fields(cb_id);
    if (f && win_sz == steam_cb_layout(f, 8, NULL, NULL)) {
        memset(dst, 0, (size_t)win_sz);
        steam_cb_layout(f, 8, (const uint8_t *)src, (uint8_t *)dst);
    } else memcpy(dst, src, (size_t)win_sz);
}

static void host_cb_run1(HostCallbackProxy *self, void *pvParam) {
    if (getenv("ELF64_STEAM_TRACE")) {
        if (self && self->callback_id == 1203 && pvParam) {
            fprintf(stderr, "[steam] run1 cb_id=1203 P2PSessionConnectFail remote=0x%llx err=%u\n",
                    (unsigned long long)R64((uint64_t)(uintptr_t)pvParam),
                    (unsigned)R8((uint64_t)(uintptr_t)pvParam + 8));
        } else if (self && self->callback_id == 1202 && pvParam) {
            fprintf(stderr, "[steam] run1 cb_id=1202 P2PSessionRequest remote=0x%llx\n",
                    (unsigned long long)R64((uint64_t)(uintptr_t)pvParam));
        } else {
            fprintf(stderr, "[steam] run1 cb_id=%d guest=0x%llx pv=%p\n", self ? self->callback_id : -1,
                    (unsigned long long)(self ? self->guest_cb : 0), pvParam);
        }
    }
    if (!self || !g_tls_cpu) return;
    int wsz = steam_cb_win_size_if_packed(self->callback_id);
    if (pvParam && wsz > 0) {
        uint8_t tmp[1024]; /* the largest, SteamNetConnectionStatusChangedCallback_t, takes 712 */
        steam_cb_unpack_to_win64(self->callback_id, pvParam, tmp, wsz);
        steam_invoke_guest_cb_run1(g_tls_cpu, self->guest_cb, tmp);
        return;
    }
    steam_invoke_guest_cb_run1(g_tls_cpu, self->guest_cb, pvParam);
}
static void host_cb_run3(HostCallbackProxy *self, void *pvParam, bool bIOFail, uint64_t hCall) {
    if (getenv("ELF64_STEAM_TRACE"))
        fprintf(stderr, "[steam] run3 cb_id=%d hcall=%llu fail=%d guest=0x%llx\n", self ? self->callback_id : -1,
                (unsigned long long)hCall, (int)bIOFail, (unsigned long long)(self ? self->guest_cb : 0));
    if (!self || !g_tls_cpu) return;
    int wsz = steam_cb_win_size_if_packed(self->callback_id);
    if (pvParam && wsz > 0) {
        uint8_t tmp[1024]; /* the largest, SteamNetConnectionStatusChangedCallback_t, takes 712 */
        steam_cb_unpack_to_win64(self->callback_id, pvParam, tmp, wsz);
        steam_invoke_guest_cb_run3(g_tls_cpu, self->guest_cb, tmp, bIOFail, hCall);
        return;
    }
    steam_invoke_guest_cb_run3(g_tls_cpu, self->guest_cb, pvParam, bIOFail, hCall);
}
static int host_cb_get_size(HostCallbackProxy *self) {
    if (!self || !self->guest_cb || !g_tls_cpu) return 0;
    uint64_t vtbl = R64(self->guest_cb);
    uint64_t fn = vtbl ? R64(vtbl + 16ULL) : 0; /* slot 2 in both MSVC and Itanium */
    int win_sz = (fn && rt_is_lifted_code(fn)) ? (int)rt_invoke_win64(g_tls_cpu, fn, self->guest_cb, 0, 0, 0, 0, 0) : 0;
    return steam_cb_mac_size(self->callback_id, win_sz);
}
static void *g_host_cb_vtbl[3] = {
    (void *)host_cb_run1,
    (void *)host_cb_run3,
    (void *)host_cb_get_size
};

static void steam_push_local_event(int32_t cb_id, uint64_t api_call, const void *data, int32_t sz) {
    pthread_mutex_lock(&g_steam_mu);
    int next = (g_evq_tail + 1) % STEAM_MAX_QEVENTS;
    if (next != g_evq_head) {
        LocalQueuedEvent *e = &g_evq[g_evq_tail];
        e->h_user = 1;
        e->callback_id = cb_id;
        e->api_call = api_call;
        e->payload_sz = (sz > (int32_t)sizeof(e->payload)) ? (int32_t)sizeof(e->payload) : sz;
        if (data && e->payload_sz > 0) memcpy(e->payload, data, (size_t)e->payload_sz);
        g_evq_tail = next;
    }
    pthread_mutex_unlock(&g_steam_mu);
}

/* ---- Live Native Steam vtable trampoline ---- */
static void steam_noop_cb(void) {}

static int looks_like_steam_ver(uint64_t va) {
    if (va < 0x100000ULL) return 0;
    const char *s = (const char *)(uintptr_t)va;
    return (strncmp(s, "Steam", 5) == 0 || strncmp(s, "STEAM", 5) == 0);
}

static uint64_t steam_maybe_unwrap_arg(uint64_t arg) {
    if (arg < 0x100000ULL) return arg;
    for (int i = 0; i < g_proxy_cnt; i++) {
        if ((uint64_t)(uintptr_t)g_proxies[i] == arg && g_proxies[i]->real_obj) {
            return (uint64_t)(uintptr_t)g_proxies[i]->real_obj;
        }
    }
    if (rt_is_lifted_code(arg)) return (uint64_t)(uintptr_t)steam_noop_cb;
    return arg;
}

static uint64_t flat_float_bits(CPU64 *c, int pos) {
    return pos < 4 ? c->xmm[pos].q[0] : win64_arg_i(c, pos);
}
static uint64_t steam_call_with_floats(CPU64 *c, void *fn, uint64_t obj, const char *floats) {
    uint64_t a[12];
    double d[8] = { 0 };
    int na = 0, nd = 0;
    size_t flen = floats ? strlen(floats) : 0;
    a[na++] = obj;
    for (int i = 1; i < 12; i++) {
        char k = (size_t)i < flen ? floats[i] : 'i';
        if (k == 'i') {
            a[na++] = steam_maybe_unwrap_arg(win64_arg_i(c, i));
        } else {
            uint64_t v = flat_float_bits(c, i); /* a float sits in the low half of d0..d7, as in xmm */
            memcpy(&d[nd++], &v, 8);
        }
    }
    while (na < 12) a[na++] = 0;
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                           double, double, double, double, uint64_t, uint64_t, uint64_t, uint64_t);
    return ((Fn)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], d[0], d[1], d[2], d[3], a[8], a[9], a[10], a[11]);
}

static void steam_live_trampoline(CPU64 *c, void *ud) {
    size_t slot = (size_t)(uintptr_t)ud;
    SteamProxy *px = (SteamProxy *)(uintptr_t)c->rcx;
    if (!px || !px->real_obj) { c->rax = 0; return; }
    void **rvt = *(void ***)px->real_obj;
    /* Itanium ABI puts 2 vtable slots (D1, D0) for virtual ~ISteamHTMLSurface(); MSVC puts 1. */
    if (px->kind == ST_IFACE_HTMLSURFACE) {
        if (slot == 0) { c->rax = 0; return; }
        slot += 1;
    }
    /* MSVC reverses overloaded GetStat/SetStat slots vs Itanium ABI (matching steam_local_trampoline). */
    const char *floats = NULL;
    if (px->kind == ST_IFACE_USERSTATS) {
        if (slot == 1) slot = 2;
        else if (slot == 2) slot = 1;
        else if (slot == 3) slot = 4;
        else if (slot == 4) slot = 3;
        if (slot == 4) floats = "iif";       /* SetStat(const char*, float) */
        else if (slot == 5) floats = "iifd"; /* UpdateAvgRateStat(const char*, float, double) */
    }
    if (px->kind == ST_IFACE_NETSOCKETS && slot == 46) {
        c->rax = 0;
        return;
    }
    typedef uint64_t (*Arm64Fn)(uint64_t, uint64_t, uint64_t, uint64_t,
                                uint64_t, uint64_t, uint64_t, uint64_t);
    Arm64Fn fn = (Arm64Fn)rvt[slot];
    if (steam_is_csteamid_sret(px->kind, slot)) {
        uint64_t id = fn((uint64_t)(uintptr_t)px->real_obj,
                         steam_maybe_unwrap_arg(c->r8), steam_maybe_unwrap_arg(c->r9),
                         win64_arg_i(c, 4), win64_arg_i(c, 5), win64_arg_i(c, 6), 0, 0);
        if (getenv("ELF64_STEAM_TRACE") && px->kind == ST_IFACE_MATCHMAKING)
            fprintf(stderr, "[steam] %s[%zu] sret(0x%llx,0x%llx) -> 0x%llx\n", px->ver, slot,
                    (unsigned long long)c->r8, (unsigned long long)c->r9, (unsigned long long)id);
        if (c->rdx && !(c->rdx >= 0x0110000000000000ULL && c->rdx < 0x0190000000000000ULL)) W64(c->rdx, id);
        c->rax = c->rdx;
        return;
    }
    if (px->kind == ST_IFACE_UTILS && slot == 13 && c->r8) {
        /* ISteamUtils::GetAPICallResult(hCall, pCallback, cubCallback, iCallbackExpected, pbFailed) */
        int win_sz = (int)(uint32_t)c->r9;
        int32_t cb_id = (int32_t)(uint32_t)win64_arg_i(c, 4);
        int mac_sz = steam_cb_mac_size(cb_id, win_sz);
        if (mac_sz != win_sz && win_sz > 0 && win_sz <= 1024) {
            uint8_t tmp[1024];
            memset(tmp, 0, sizeof(tmp));
            uint64_t r = fn((uint64_t)(uintptr_t)px->real_obj, c->rdx, (uint64_t)(uintptr_t)tmp,
                            (uint64_t)(uint32_t)mac_sz, (uint64_t)(uint32_t)cb_id, win64_arg_i(c, 5), 0, 0);
            if (r & 0xFF) {
                steam_cb_unpack_to_win64(cb_id, tmp, (void *)(uintptr_t)c->r8, win_sz);
            }
            if (getenv("ELF64_STEAM_TRACE"))
                fprintf(stderr, "[steam] GetAPICallResult(cb=%d win=%d mac=%d) -> %llu fail=%u d0=0x%llx d1=0x%llx d2=0x%llx\n",
                        cb_id, win_sz, mac_sz, (unsigned long long)(r & 0xFF),
                        win64_arg_i(c, 5) ? R8(win64_arg_i(c, 5)) : 0,
                        (unsigned long long)R64(c->r8),
                        win_sz >= 16 ? (unsigned long long)R64(c->r8 + 8) : 0ULL,
                        win_sz >= 24 ? (unsigned long long)R64(c->r8 + 16) : 0ULL);
            c->rax = r;
            return;
        }
    }
    uint64_t r = floats
        ? steam_call_with_floats(c, (void *)fn, (uint64_t)(uintptr_t)px->real_obj, floats)
        : fn((uint64_t)(uintptr_t)px->real_obj,
             steam_maybe_unwrap_arg(c->rdx), steam_maybe_unwrap_arg(c->r8),
             steam_maybe_unwrap_arg(c->r9),
             win64_arg_i(c, 4), win64_arg_i(c, 5), win64_arg_i(c, 6), win64_arg_i(c, 7));
    if (getenv("ELF64_STEAM_TRACE")) {
        if (px->kind == ST_IFACE_FRIENDS && slot == 3) {
            fprintf(stderr, "[steam] GetFriendCount(0x%llx) -> %lld\n", (unsigned long long)c->rdx, (long long)(int32_t)r);
        }
        if (px->kind == ST_IFACE_NETWORKING && slot == 2) {
            static int last_rch = -999999;
            int ch = (int)win64_arg_i(c, 5);
            if (ch != last_rch || (r & 0xFF)) {
                last_rch = ch;
                fprintf(stderr, "[steam] ReadP2PPacket(ch=%d sz=%u src=0x%llx) -> %llu\n",
                        ch, c->r9 ? R32(c->r9) : 0U,
                        win64_arg_i(c, 4) ? (unsigned long long)R64(win64_arg_i(c, 4)) : 0ULL,
                        (unsigned long long)(r & 0xFF));
            }
        }
        int skip = (px->kind == ST_IFACE_NETWORKING && slot == 2)
                || (px->kind == ST_IFACE_UTILS && (slot == 5 || slot == 6 || (slot == 11 && r == 0)))
                || (px->kind == ST_IFACE_USER && slot == 1)
                || (px->kind == ST_IFACE_FRIENDS);
        if (!skip && (px->kind == ST_IFACE_MATCHMAKING || px->kind == ST_IFACE_USER || px->kind == ST_IFACE_UTILS || px->kind == ST_IFACE_NETWORKING || px->kind == ST_IFACE_NETSOCKETS)) {
            if (px->kind == ST_IFACE_MATCHMAKING && slot == 20 && c->r8 && c->r9) {
                fprintf(stderr, "[steam] SetLobbyData(0x%llx, '%s', '%s') -> %llu\n",
                        (unsigned long long)c->rdx, (const char *)(uintptr_t)c->r8, (const char *)(uintptr_t)c->r9, (unsigned long long)r);
            } else if (px->kind == ST_IFACE_MATCHMAKING && slot == 19 && c->r8) {
                fprintf(stderr, "[steam] GetLobbyData(0x%llx, '%s') -> '%s'\n",
                        (unsigned long long)c->rdx, (const char *)(uintptr_t)c->r8, r ? (const char *)(uintptr_t)r : "(null)");
            } else if (px->kind == ST_IFACE_NETWORKING && slot == 0) {
                fprintf(stderr, "[steam] SendP2PPacket(dst=0x%llx len=%u type=%u ch=%d) -> %llu\n",
                        (unsigned long long)c->rdx, (uint32_t)c->r9, (uint32_t)win64_arg_i(c, 4), (int)win64_arg_i(c, 5), (unsigned long long)(r & 0xFF));
            } else if (px->kind == ST_IFACE_NETWORKING && slot == 2) {
                fprintf(stderr, "[steam] ReadP2PPacket(sz=%u src=0x%llx ch=%d) -> %llu\n",
                        c->r9 ? R32(c->r9) : 0U, win64_arg_i(c, 4) ? (unsigned long long)R64(win64_arg_i(c, 4)) : 0ULL,
                        (int)win64_arg_i(c, 5), (unsigned long long)(r & 0xFF));
            } else if (px->kind == ST_IFACE_NETWORKING && slot == 6 && c->r8) {
                static uint64_t last_sig = ~0ULL;
                uint64_t p = c->r8;
                uint64_t sig = ((uint64_t)R8(p) << 0) | ((uint64_t)R8(p+1) << 8) | ((uint64_t)R8(p+2) << 16)
                             | ((uint64_t)R8(p+3) << 24) | ((uint64_t)R32(p+12) << 32);
                if (sig != last_sig) {
                    last_sig = sig;
                    fprintf(stderr, "[steam] GetP2PSessionState(0x%llx) -> ok=%llu act=%u conn=%u err=%u relay=%u qB=%d qP=%d ip=0x%x port=%u\n",
                            (unsigned long long)c->rdx, (unsigned long long)(r & 0xFF),
                            R8(p), R8(p+1), R8(p+2), R8(p+3), (int32_t)R32(p+4), (int32_t)R32(p+8), R32(p+12), R16(p+16));
                }
            } else {
                fprintf(stderr, "[steam] %s[%zu](0x%llx,0x%llx,0x%llx,0x%llx,0x%llx) -> 0x%llx\n", px->ver, slot,
                        (unsigned long long)c->rdx, (unsigned long long)c->r8, (unsigned long long)c->r9,
                        (unsigned long long)win64_arg_i(c, 4), (unsigned long long)win64_arg_i(c, 5), (unsigned long long)r);
            }
        }
    }
    if (r && px->kind == ST_IFACE_CLIENT) {
        const char *subver = NULL;
        if (looks_like_steam_ver(c->r9)) subver = (const char *)(uintptr_t)c->r9;
        else if (looks_like_steam_ver(c->r8)) subver = (const char *)(uintptr_t)c->r8;
        if (subver) r = steam_wrap_iface((void *)(uintptr_t)r, steam_classify_ver(subver), subver);
    }
    c->rax = r;
}

/* ---- Local Persistent Steamworks Backend (Offline / Fallback) ---- */
static void steam_local_trampoline(CPU64 *c, void *ud) {
    size_t slot = (size_t)(uintptr_t)ud;
    SteamProxy *px = (SteamProxy *)(uintptr_t)c->rcx;
    if (!px) { c->rax = 0; return; }
    steam_ensure_env();

    switch (px->kind) {
        case ST_IFACE_CLIENT: {
            if (slot == 0) { c->rax = 1; return; } /* CreateSteamPipe */
            if (slot == 1) { c->rax = 1; return; } /* BReleaseSteamPipe */
            if (slot == 2) { c->rax = 1; return; } /* ConnectToGlobalUser */
            if (slot == 3) { c->rax = 1; return; } /* CreateLocalUser */
            const char *sv = NULL;
            if (looks_like_steam_ver(c->r9)) sv = (const char *)(uintptr_t)c->r9;
            else if (looks_like_steam_ver(c->r8)) sv = (const char *)(uintptr_t)c->r8;
            if (sv) { c->rax = steam_wrap_iface(NULL, steam_classify_ver(sv), sv); return; }
            c->rax = 0;
            return;
        }
        case ST_IFACE_USER: {
            if (slot == 0) { c->rax = 1; return; } /* GetHSteamUser */
            if (slot == 1) { c->rax = 1; return; } /* BLoggedOn */
            if (slot == 2) { /* GetSteamID (MSVC sret in rdx) */
                if (c->rdx) W64(c->rdx, g_steam_id64);
                c->rax = c->rdx;
                return;
            }
            if (slot == 14) { c->rax = 0; return; } /* BIsBehindNAT */
            c->rax = 0;
            return;
        }
        case ST_IFACE_FRIENDS: {
            if (slot == 0) { c->rax = (uint64_t)(uintptr_t)g_steam_persona; return; } /* GetPersonaName */
            if (slot == 2) { c->rax = 1; return; } /* GetPersonaState = k_EPersonaStateOnline */
            if (slot == 3) { c->rax = 0; return; } /* GetFriendCount */
            if (steam_is_csteamid_sret(ST_IFACE_FRIENDS, slot)) {
                if (c->rdx) W64(c->rdx, g_steam_id64);
                c->rax = c->rdx;
                return;
            }
            c->rax = 0;
            return;
        }
        case ST_IFACE_UTILS: {
            if (slot == 0) { c->rax = (uint64_t)(time(NULL) - g_steam_start_ts); return; } /* GetSecondsSinceAppActive */
            if (slot == 4) { c->rax = (uint64_t)(uintptr_t)"US"; return; } /* GetIPCountry */
            if (slot == 7) { c->rax = 255; return; } /* GetCurrentBatteryPower (AC) */
            if (slot == 8) { c->rax = 255U; return; } /* GetCurrentBatteryPower (AC) */
            if (slot == 9) { c->rax = g_steam_appid; return; } /* GetAppID */
            if (slot == 11) { /* IsAPICallCompleted */
                if (c->r8) W8(c->r8, 0);
                c->rax = 1;
                return;
            }
            if (slot == 14) { c->rax = 1; return; } /* IsOverlayEnabled */
            c->rax = 0;
            return;
        }
        case ST_IFACE_APPS: {
            if (slot == 0) { c->rax = 1; return; } /* BIsSubscribed */
            if (slot == 1) { c->rax = 0; return; } /* BIsLowViolence */
            if (slot == 2) { c->rax = 0; return; } /* BIsCybercafe */
            if (slot == 3) { c->rax = 0; return; } /* BIsVACBanned */
            if (slot == 4) { c->rax = (uint64_t)(uintptr_t)g_steam_lang; return; } /* GetCurrentGameLanguage */
            if (slot == 5) { c->rax = (uint64_t)(uintptr_t)"english,french,german,spanish,japanese"; return; }
            if (slot == 6 || slot == 7) { c->rax = 1; return; } /* BIsSubscribedApp / BIsDlcInstalled */
            if (slot == 17) { if (c->rdx) W64(c->rdx, g_steam_id64); c->rax = c->rdx; return; }
            if (slot == 22) { c->rax = 1; return; } /* GetAppBuildId */
            c->rax = 0;
            return;
        }
        case ST_IFACE_REMOTESTORAGE: {
            const char *fn = (const char *)(uintptr_t)c->rdx;
            char path[1152];
            if (slot == 0) { /* FileWrite(pchFile, pvData, cubData) */
                if (!fn || !c->r8) { c->rax = 0; return; }
                steam_cloud_path(fn, path, sizeof(path));
                char dir[1152]; snprintf(dir, sizeof(dir), "%s", path);
                char *sl = strrchr(dir, '/');
                if (sl) { *sl = '\0'; mkdir_p(dir); }
                FILE *f = fopen(path, "wb");
                if (!f) { c->rax = 0; return; }
                size_t sz = (size_t)(uint32_t)c->r9;
                size_t wr = sz ? fwrite((const void *)(uintptr_t)c->r8, 1, sz, f) : 0;
                fclose(f);
                c->rax = (wr == sz) ? 1 : 0;
                return;
            }
            if (slot == 1) { /* FileRead(pchFile, pvData, cubDataToRead) */
                if (!fn || !c->r8) { c->rax = 0; return; }
                steam_cloud_path(fn, path, sizeof(path));
                FILE *f = fopen(path, "rb");
                if (!f) { c->rax = 0; return; }
                size_t rd = fread((void *)(uintptr_t)c->r8, 1, (size_t)(uint32_t)c->r9, f);
                fclose(f);
                c->rax = (uint64_t)rd;
                return;
            }
            if (slot == 5) { /* FileDelete(pchFile) */
                if (!fn) { c->rax = 0; return; }
                steam_cloud_path(fn, path, sizeof(path));
                c->rax = (unlink(path) == 0) ? 1 : 0;
                return;
            }
            if (slot == 9) { /* FileExists(pchFile) */
                if (!fn) { c->rax = 0; return; }
                steam_cloud_path(fn, path, sizeof(path));
                c->rax = (access(path, F_OK) == 0) ? 1 : 0;
                return;
            }
            if (slot == 10) { c->rax = 1; return; } /* FilePersisted */
            if (slot == 11) { /* GetFileSize(pchFile) */
                if (!fn) { c->rax = 0; return; }
                steam_cloud_path(fn, path, sizeof(path));
                struct stat st;
                c->rax = (stat(path, &st) == 0) ? (uint64_t)st.st_size : 0;
                return;
            }
            if (slot == 16 || slot == 17) { c->rax = 1; return; } /* IsCloudEnabledForAccount/App */
            if (slot == 19) { /* GetQuota(pnTotal, pnAvail) */
                if (c->rdx) W64(c->rdx, 100ULL * 1024ULL * 1024ULL);
                if (c->r8)  W64(c->r8,  99ULL * 1024ULL * 1024ULL);
                c->rax = 1;
                return;
            }
            c->rax = 0;
            return;
        }
        case ST_IFACE_USERSTATS: {
            pthread_mutex_lock(&g_steam_mu);
            steam_stats_load_locked();
            if (slot == 0) { /* RequestCurrentStats() -> fires UserStatsReceived_t callback */
                struct __attribute__((packed)) { uint64_t game_id; int32_t eresult; uint64_t steam_id; } ev = {
                    (uint64_t)g_steam_appid, 1 /* k_EResultOK */, g_steam_id64
                };
                pthread_mutex_unlock(&g_steam_mu);
                steam_push_local_event(STEAM_CB_USER_STATS_RECEIVED, 0, &ev, (int32_t)sizeof(ev));
                c->rax = 1;
                return;
            }
            const char *name = (const char *)(uintptr_t)c->rdx;
            /* MSVC overloads for GetStat/SetStat: slots 1..4 */
            if (slot == 1 || slot == 2) { /* GetStat(pchName, int32/float *pData) */
                int found = 0;
                for (int i = 0; i < STEAM_MAX_STATS && name; i++) {
                    if (g_stats[i].used && strcmp(g_stats[i].name, name) == 0) {
                        if (c->r8) {
                            if (g_stats[i].is_float) memcpy((void *)(uintptr_t)c->r8, &g_stats[i].fv, 4);
                            else W32(c->r8, (uint32_t)g_stats[i].iv);
                        }
                        found = 1;
                        break;
                    }
                }
                if (!found && c->r8) W32(c->r8, 0);
                pthread_mutex_unlock(&g_steam_mu);
                c->rax = 1;
                return;
            }
            if (slot == 3 || slot == 4) { /* SetStat(pchName, int32/float nData) */
                if (name) {
                    int is_f = (slot == 3); /* MSVC reverses overloaded float/int SetStat */
                    int idx = -1;
                    for (int i = 0; i < STEAM_MAX_STATS; i++) {
                        if (g_stats[i].used && strcmp(g_stats[i].name, name) == 0) { idx = i; break; }
                        if (!g_stats[i].used && idx < 0) idx = i;
                    }
                    if (idx >= 0) {
                        g_stats[idx].used = 1;
                        snprintf(g_stats[idx].name, sizeof(g_stats[idx].name), "%s", name);
                        g_stats[idx].is_float = is_f;
                        if (is_f) g_stats[idx].fv = c->xmm[2].f[0];
                        else g_stats[idx].iv = (int32_t)c->r8;
                    }
                }
                pthread_mutex_unlock(&g_steam_mu);
                c->rax = 1;
                return;
            }
            if (slot == 6) { /* GetAchievement(pchName, bool *pbAchieved) */
                uint8_t got = 0;
                for (int i = 0; i < STEAM_MAX_ACHS && name; i++) {
                    if (g_achs[i].used && strcmp(g_achs[i].name, name) == 0) { got = (uint8_t)g_achs[i].unlocked; break; }
                }
                if (c->r8) W8(c->r8, got);
                pthread_mutex_unlock(&g_steam_mu);
                c->rax = 1;
                return;
            }
            if (slot == 7 || slot == 8) { /* SetAchievement / ClearAchievement */
                int unlock = (slot == 7);
                if (name) {
                    int idx = -1;
                    for (int i = 0; i < STEAM_MAX_ACHS; i++) {
                        if (g_achs[i].used && strcmp(g_achs[i].name, name) == 0) { idx = i; break; }
                        if (!g_achs[i].used && idx < 0) idx = i;
                    }
                    if (idx >= 0) {
                        g_achs[idx].used = 1;
                        snprintf(g_achs[idx].name, sizeof(g_achs[idx].name), "%s", name);
                        g_achs[idx].unlocked = unlock;
                    }
                }
                pthread_mutex_unlock(&g_steam_mu);
                c->rax = 1;
                return;
            }
            if (slot == 10) { /* StoreStats() */
                steam_stats_save_locked();
                pthread_mutex_unlock(&g_steam_mu);
                struct { uint64_t game_id; int32_t eresult; } ev = { (uint64_t)g_steam_appid, 1 };
                steam_push_local_event(STEAM_CB_USER_STATS_STORED, 0, &ev, (int32_t)sizeof(ev));
                c->rax = 1;
                return;
            }
            pthread_mutex_unlock(&g_steam_mu);
            c->rax = 0;
            return;
        }
        default:
            c->rax = 0;
            return;
    }
}

static uint64_t steam_wrap_iface(void *real_obj, SteamIfaceKind kind, const char *ver) {
    pthread_mutex_lock(&g_steam_mu);
    if (!g_vts_init) {
        for (size_t i = 0; i < STEAM_VT_SLOTS; i++) {
            g_live_vt[i]  = rt_alloc_dynamic_thunk("ISteam::live",  steam_live_trampoline,  (void *)(uintptr_t)i);
            g_local_vt[i] = rt_alloc_dynamic_thunk("ISteam::local", steam_local_trampoline, (void *)(uintptr_t)i);
        }
        g_vts_init = 1;
    }
    for (int i = 0; i < g_proxy_cnt; i++) {
        if (real_obj && g_proxies[i]->real_obj == real_obj) {
            uint64_t res = (uint64_t)(uintptr_t)g_proxies[i];
            pthread_mutex_unlock(&g_steam_mu);
            return res;
        }
        if (!real_obj && !g_proxies[i]->real_obj && g_proxies[i]->kind == kind &&
            (!ver || strcmp(g_proxies[i]->ver, ver) == 0)) {
            uint64_t res = (uint64_t)(uintptr_t)g_proxies[i];
            pthread_mutex_unlock(&g_steam_mu);
            return res;
        }
    }
    SteamProxy *px = (SteamProxy *)calloc(1, sizeof(SteamProxy));
    px->lpVtbl = real_obj ? g_live_vt : g_local_vt;
    px->real_obj = real_obj;
    px->kind = kind;
    if (ver) snprintf(px->ver, sizeof(px->ver), "%s", ver);
    if (g_proxy_cnt < STEAM_MAX_PROXIES) g_proxies[g_proxy_cnt++] = px;
    pthread_mutex_unlock(&g_steam_mu);
    return (uint64_t)(uintptr_t)px;
}

static uint64_t steam_get_interface(SteamIfaceKind kind, const char *ver) {
    void *dl = g_steam_live ? steam_dl() : NULL;
    if (dl && ver) {
        typedef void *(*CreateFn)(const char *);
        typedef void *(*FindFn)(int32_t, const char *);
        typedef int32_t (*HUserFn)(void);
        void *obj = NULL;
        if (kind == ST_IFACE_CLIENT) {
            CreateFn cf = (CreateFn)dlsym(dl, "SteamInternal_CreateInterface");
            if (cf) obj = cf(ver);
        } else {
            HUserFn uf = (HUserFn)dlsym(dl, "SteamAPI_GetHSteamUser");
            FindFn ff = (FindFn)dlsym(dl, "SteamInternal_FindOrCreateUserInterface");
            if (uf && ff) obj = ff(uf(), ver);
        }
        if (obj) return steam_wrap_iface(obj, kind, ver);
    }
    return steam_wrap_iface(NULL, kind, ver);
}

/* ---- Core SteamAPI lifecycle & callback shims ---- */
static int steam_init_common(char *out_err, size_t err_cap) {
    steam_ensure_env();
    void *dl = steam_dl();
    if (dl) {
        typedef bool (*InitFn)(void);
        InitFn fn = (InitFn)dlsym(dl, "SteamAPI_InitSafe");
        if (!fn) fn = (InitFn)dlsym(dl, "SteamAPI_Init");
        if (fn && fn()) {
            g_steam_live = 1;
            g_steam_inited = 1;
            g_steam_ctx_gen++;
            return 1;
        }
    }
    /* Seamless persistent local fallback when Steam client is unavailable/offline. */
    g_steam_live = 0;
    g_steam_inited = 1;
    g_steam_ctx_gen++;
    if (out_err && err_cap) out_err[0] = '\0';
    return 1;
}

static void w_SteamAPI_InitSafe(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)steam_init_common(NULL, 0);
}
static void w_SteamAPI_InitFlat(CPU64 *c, void *ud) {
    (void)ud;
    char *err = (char *)(uintptr_t)c->rcx;
    int ok = steam_init_common(err, err ? 1024 : 0);
    c->rax = ok ? 0ULL /* k_ESteamAPIInitResult_OK */ : 1ULL;
}
static void w_SteamInternal_SteamAPI_Init(CPU64 *c, void *ud) {
    (void)ud;
    char *err = (char *)(uintptr_t)c->rdx;
    int ok = steam_init_common(err, err ? 1024 : 0);
    c->rax = ok ? 0ULL /* k_ESteamAPIInitResult_OK */ : 1ULL;
}
static void w_SteamAPI_Shutdown(CPU64 *c, void *ud) {
    (void)ud;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef void (*Fn)(void);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_Shutdown") : NULL;
        if (fn) fn();
    } else {
        pthread_mutex_lock(&g_steam_mu);
        if (g_stats_loaded) steam_stats_save_locked();
        pthread_mutex_unlock(&g_steam_mu);
    }
    g_steam_inited = 0;
    g_steam_live = 0;
    c->rax = 0;
}

static void w_SteamAPI_RegisterCallback(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t guest_cb = c->rcx;
    int32_t cb_id = (int32_t)c->rdx;
    if (!guest_cb) return;
    W8(guest_cb + 8ULL, R8(guest_cb + 8ULL) | 1U);
    W32(guest_cb + 12ULL, (uint32_t)cb_id);
    pthread_mutex_lock(&g_steam_mu);
    HostCallbackProxy *hp = NULL;
    for (int i = 0; i < STEAM_MAX_CBS; i++) {
        if (!g_cb_proxies[i].used) { hp = &g_cb_proxies[i]; break; }
    }
    if (hp) {
        hp->used = 1;
        hp->vtable = g_host_cb_vtbl;
        hp->flags = 0;
        hp->callback_id = cb_id;
        hp->guest_cb = guest_cb;
        hp->api_call = 0;
    }
    pthread_mutex_unlock(&g_steam_mu);
    if (hp && g_steam_live) {
        void *dl = steam_dl();
        typedef void (*RegFn)(void *, int32_t);
        RegFn fn = dl ? (RegFn)dlsym(dl, "SteamAPI_RegisterCallback") : NULL;
        if (fn) fn(hp, cb_id);
    }
}

static void w_SteamAPI_UnregisterCallback(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t guest_cb = c->rcx;
    HostCallbackProxy *found = NULL;
    pthread_mutex_lock(&g_steam_mu);
    for (int i = 0; i < STEAM_MAX_CBS; i++) {
        if (g_cb_proxies[i].used == 1 && g_cb_proxies[i].guest_cb == guest_cb && g_cb_proxies[i].api_call == 0) {
            found = &g_cb_proxies[i];
            found->used = 2; /* keep reserved until native unregister completes */
            break;
        }
    }
    pthread_mutex_unlock(&g_steam_mu);
    if (found) {
        if (g_steam_live) {
            void *dl = steam_dl();
            typedef void (*UnregFn)(void *);
            UnregFn fn = dl ? (UnregFn)dlsym(dl, "SteamAPI_UnregisterCallback") : NULL;
            if (fn) fn(found);
        }
        pthread_mutex_lock(&g_steam_mu);
        found->used = 0;
        pthread_mutex_unlock(&g_steam_mu);
    }
}

static void w_SteamAPI_RegisterCallResult(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t guest_cb = c->rcx, hcall = c->rdx;
    if (!guest_cb || !hcall) return;
    pthread_mutex_lock(&g_steam_mu);
    HostCallbackProxy *hp = NULL;
    for (int i = 0; i < STEAM_MAX_CBS; i++) {
        if (!g_cb_proxies[i].used) { hp = &g_cb_proxies[i]; break; }
    }
    if (hp) {
        hp->used = 1;
        hp->vtable = g_host_cb_vtbl;
        hp->flags = 0;
        hp->callback_id = (int32_t)R32(guest_cb + 12ULL);
        hp->guest_cb = guest_cb;
        hp->api_call = hcall;
    }
    pthread_mutex_unlock(&g_steam_mu);
    if (hp && g_steam_live) {
        void *dl = steam_dl();
        typedef void (*RegFn)(void *, uint64_t);
        RegFn fn = dl ? (RegFn)dlsym(dl, "SteamAPI_RegisterCallResult") : NULL;
        if (fn) fn(hp, hcall);
    }
}

static void w_SteamAPI_UnregisterCallResult(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t guest_cb = c->rcx, hcall = c->rdx;
    HostCallbackProxy *found = NULL;
    pthread_mutex_lock(&g_steam_mu);
    for (int i = 0; i < STEAM_MAX_CBS; i++) {
        if (g_cb_proxies[i].used == 1 && g_cb_proxies[i].guest_cb == guest_cb && g_cb_proxies[i].api_call == hcall) {
            found = &g_cb_proxies[i];
            found->used = 2;
            break;
        }
    }
    pthread_mutex_unlock(&g_steam_mu);
    if (found) {
        if (g_steam_live) {
            void *dl = steam_dl();
            typedef void (*UnregFn)(void *, uint64_t);
            UnregFn fn = dl ? (UnregFn)dlsym(dl, "SteamAPI_UnregisterCallResult") : NULL;
            if (fn) fn(found, hcall);
        }
        pthread_mutex_lock(&g_steam_mu);
        found->used = 0;
        pthread_mutex_unlock(&g_steam_mu);
    }
}

static void w_SteamAPI_RunCallbacks(CPU64 *c, void *ud) {
    (void)ud;
    CPU64 *prev_cpu = g_tls_cpu;
    g_tls_cpu = c;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef void (*Fn)(void);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_RunCallbacks") : NULL;
        if (fn) fn();
    }
    /* Drain local queued events to registered guest CCallbackBase / CCallResult objects. */
    for (;;) {
        LocalQueuedEvent ev;
        int has = 0;
        pthread_mutex_lock(&g_steam_mu);
        if (g_evq_head != g_evq_tail) {
            ev = g_evq[g_evq_head];
            g_evq_head = (g_evq_head + 1) % STEAM_MAX_QEVENTS;
            has = 1;
        }
        if (!has) { pthread_mutex_unlock(&g_steam_mu); break; }
        uint64_t fire_gcb[64];
        int fire_is_res[64];
        int fire_n = 0;
        for (int i = 0; i < STEAM_MAX_CBS && fire_n < 64; i++) {
            if (g_cb_proxies[i].used != 1) continue;
            if (ev.api_call && g_cb_proxies[i].api_call == ev.api_call) {
                fire_gcb[fire_n] = g_cb_proxies[i].guest_cb;
                fire_is_res[fire_n++] = 1;
                g_cb_proxies[i].used = 0;
            } else if (!ev.api_call && g_cb_proxies[i].api_call == 0 && g_cb_proxies[i].callback_id == ev.callback_id) {
                fire_gcb[fire_n] = g_cb_proxies[i].guest_cb;
                fire_is_res[fire_n++] = 0;
            }
        }
        pthread_mutex_unlock(&g_steam_mu);
        for (int k = 0; k < fire_n; k++) {
            if (fire_is_res[k]) steam_invoke_guest_cb_run3(c, fire_gcb[k], ev.payload, false, ev.api_call);
            else steam_invoke_guest_cb_run1(c, fire_gcb[k], ev.payload);
        }
    }
    g_tls_cpu = prev_cpu;
    c->rax = 0;
}

/* ---- SteamAPI_ManualDispatch_* (modern SDK 1.48+ manual callback pump) ---- */
static void w_SteamAPI_ManualDispatch_Init(CPU64 *c, void *ud) {
    (void)ud;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef void (*Fn)(void);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_ManualDispatch_Init") : NULL;
        if (fn) fn();
    }
    c->rax = 0;
}
static void w_SteamAPI_ManualDispatch_RunFrame(CPU64 *c, void *ud) {
    (void)ud;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef void (*Fn)(int32_t);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_ManualDispatch_RunFrame") : NULL;
        if (fn) fn((int32_t)c->rcx);
    }
    c->rax = 0;
}
/* The next two also stand in for Valve's functions when managed code (Facepunch.Steamworks) P/Invokes them:
 * its structures have the Windows layout, so payloads must be converted there as well. */
bool rt_steam_host_next_callback(int32_t pipe, void *msg) {
    void *dl = steam_dl();
    typedef bool (*Fn)(int32_t, void *);
    Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_ManualDispatch_GetNextCallback") : NULL;
    if (!fn || !msg || !fn(pipe, msg)) return false;
    /* CallbackMsg_t itself has the same offsets on both platforms; its payload may not. */
    static uint8_t repacked[1024]; /* valid until FreeLastCallback, like Steam's own buffer */
    uint64_t out_msg = (uint64_t)(uintptr_t)msg;
    int32_t id = (int32_t)R32(out_msg + 4);
    uint64_t pp = R64(out_msg + 8);
    int win = steam_cb_win_size_if_packed(id);
    if (win > 0 && win <= (int)sizeof(repacked) && pp) {
        steam_cb_unpack_to_win64(id, (const void *)(uintptr_t)pp, repacked, win);
        W64(out_msg + 8, (uint64_t)(uintptr_t)repacked);
        W32(out_msg + 16, (uint32_t)win);
    } else if (id == 703 && pp) { /* SteamAPICallCompleted_t: +8 iCallback, +12 cubParam */
        int rw = steam_cb_win_size_if_packed((int32_t)R32(pp + 8));
        if (rw > 0) {
            memcpy(repacked, (const void *)(uintptr_t)pp, 16);
            W32((uint64_t)(uintptr_t)repacked + 12, (uint32_t)rw);
            W64(out_msg + 8, (uint64_t)(uintptr_t)repacked);
        }
    }
    return true;
}
bool rt_steam_host_call_result(void *utils, uint64_t call, void *out, int32_t win, int32_t id, bool *failed) {
    void *dl = steam_dl();
    typedef bool (*Fn)(void *, uint64_t, void *, int, int, bool *);
    Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_ISteamUtils_GetAPICallResult") : NULL;
    if (!fn) return false;
    int mac = steam_cb_mac_size(id, win);
    uint8_t tmp[1024];
    int conv = mac != win && out && mac <= (int)sizeof(tmp);
    bool ok = fn(utils, call, conv ? (void *)tmp : out, conv ? mac : win, id, failed);
    if (ok && conv) steam_cb_unpack_to_win64(id, tmp, out, win);
    return ok;
}
static void w_SteamAPI_ManualDispatch_GetNextCallback(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_msg = c->rdx;
    if (g_steam_live) {
        void *dl = steam_dl();
        if (dl && out_msg && dlsym(dl, "SteamAPI_ManualDispatch_GetNextCallback")) {
            c->rax = rt_steam_host_next_callback((int32_t)c->rcx, (void *)(uintptr_t)out_msg) ? 1 : 0;
            return;
        }
    }
    pthread_mutex_lock(&g_steam_mu);
    if (g_evq_head != g_evq_tail && out_msg) {
        g_manual_cur = g_evq[g_evq_head];
        g_evq_head = (g_evq_head + 1) % STEAM_MAX_QEVENTS;
        g_manual_has_cur = 1;
        /* CallbackMsg_t (x64): +0 m_hSteamUser(i32), +4 m_iCallback(i32), +8 m_pubParam(ptr), +16 m_cubParam(i32) */
        W32(out_msg + 0, (uint32_t)g_manual_cur.h_user);
        W32(out_msg + 4, (uint32_t)g_manual_cur.callback_id);
        W64(out_msg + 8, (uint64_t)(uintptr_t)g_manual_cur.payload);
        W32(out_msg + 16, (uint32_t)g_manual_cur.payload_sz);
        pthread_mutex_unlock(&g_steam_mu);
        c->rax = 1;
        return;
    }
    pthread_mutex_unlock(&g_steam_mu);
    c->rax = 0;
}
static void w_SteamAPI_ManualDispatch_FreeLastCallback(CPU64 *c, void *ud) {
    (void)ud;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef void (*Fn)(int32_t);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_ManualDispatch_FreeLastCallback") : NULL;
        if (fn) fn((int32_t)c->rcx);
    }
    g_manual_has_cur = 0;
    c->rax = 0;
}
static void w_SteamAPI_ManualDispatch_GetAPICallResult(CPU64 *c, void *ud) {
    (void)ud;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef bool (*Fn)(int32_t, uint64_t, void *, int, int, bool *);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_ManualDispatch_GetAPICallResult") : NULL;
        if (fn) {
            int32_t id = (int32_t)win64_arg_i(c, 4);
            int win = (int)c->r9, mac = steam_cb_mac_size(id, win);
            uint8_t tmp[1024];
            int conv = mac != win && c->r8 && mac <= (int)sizeof(tmp);
            bool ok = fn((int32_t)c->rcx, c->rdx, conv ? (void *)tmp : (void *)(uintptr_t)c->r8, conv ? mac : win,
                         id, (bool *)(uintptr_t)win64_arg_i(c, 5));
            if (ok && conv) steam_cb_unpack_to_win64(id, tmp, (void *)(uintptr_t)c->r8, win);
            c->rax = ok ? 1 : 0;
            return;
        }
    }
    c->rax = 0;
}

static void w_SteamAPI_GetHSteamUser(CPU64 *c, void *ud) {
    (void)ud;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef int32_t (*Fn)(void);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_GetHSteamUser") : NULL;
        if (fn) { c->rax = (uint64_t)(uint32_t)fn(); return; }
    }
    c->rax = g_steam_inited ? 1 : 0;
}
static void w_SteamAPI_GetHSteamPipe(CPU64 *c, void *ud) {
    (void)ud;
    if (g_steam_live) {
        void *dl = steam_dl();
        typedef int32_t (*Fn)(void);
        Fn fn = dl ? (Fn)dlsym(dl, "SteamAPI_GetHSteamPipe") : NULL;
        if (fn) { c->rax = (uint64_t)(uint32_t)fn(); return; }
    }
    c->rax = g_steam_inited ? 1 : 0;
}
static void w_SteamInternal_CreateInterface(CPU64 *c, void *ud) {
    (void)ud;
    const char *ver = (const char *)(uintptr_t)c->rcx;
    c->rax = ver ? steam_get_interface(steam_classify_ver(ver), ver) : 0;
}
static void w_SteamInternal_FindOrCreateUserInterface(CPU64 *c, void *ud) {
    (void)ud;
    const char *ver = (const char *)(uintptr_t)c->rdx;
    c->rax = ver ? steam_get_interface(steam_classify_ver(ver), ver) : 0;
}
static void w_SteamInternal_ContextInit(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ctx = c->rcx;
    if (!ctx) { c->rax = 0; return; }
    uint64_t init_fn = R64(ctx);
    uint64_t gen = R64(ctx + 8);
    if (gen != g_steam_ctx_gen) {
        W64(ctx + 8, g_steam_ctx_gen);
        W64(ctx + 16, 0);
        if (init_fn) {
            uint64_t saved_rcx = c->rcx, saved_rsp = c->rsp;
            c->rcx = ctx + 16;
            c->rsp = (c->rsp - 48ULL) & ~15ULL;
            push64(c, 0ULL);
            rt_call(c, init_fn);
            c->rsp = saved_rsp;
            c->rcx = saved_rcx;
        }
    }
    c->rax = ctx + 16;
}
static void w_SteamAPI_GetSteamInstallPath(CPU64 *c, void *ud) {
    (void)ud;
    static char path[1024];
    if (!path[0]) {
        const char *home = getenv("HOME");
        snprintf(path, sizeof(path), "%s/Library/Application Support/Steam", home ? home : "");
    }
    c->rax = (uint64_t)(uintptr_t)path;
}

/* ---- Direct global accessors + Flat C API (Unity Steamworks.NET / GodotSteam) ---- */
static void w_SteamClient(CPU64 *c, void *ud)        { (void)ud; c->rax = steam_get_interface(ST_IFACE_CLIENT, "SteamClient021"); }
static void w_SteamUser(CPU64 *c, void *ud)          { (void)ud; c->rax = steam_get_interface(ST_IFACE_USER, "SteamUser023"); }
static void w_SteamFriends(CPU64 *c, void *ud)       { (void)ud; c->rax = steam_get_interface(ST_IFACE_FRIENDS, "SteamFriends017"); }
static void w_SteamUtils(CPU64 *c, void *ud)         { (void)ud; c->rax = steam_get_interface(ST_IFACE_UTILS, "SteamUtils010"); }
static void w_SteamMatchmaking(CPU64 *c, void *ud)   { (void)ud; c->rax = steam_get_interface(ST_IFACE_MATCHMAKING, "SteamMatchMaking009"); }
static void w_SteamUserStats(CPU64 *c, void *ud)     { (void)ud; c->rax = steam_get_interface(ST_IFACE_USERSTATS, "STEAMUSERSTATS_INTERFACE_VERSION012"); }
static void w_SteamApps(CPU64 *c, void *ud)          { (void)ud; c->rax = steam_get_interface(ST_IFACE_APPS, "STEAMAPPS_INTERFACE_VERSION008"); }
static void w_SteamRemoteStorage(CPU64 *c, void *ud) { (void)ud; c->rax = steam_get_interface(ST_IFACE_REMOTESTORAGE, "STEAMREMOTESTORAGE_INTERFACE_VERSION016"); }
static void w_SteamScreenshots(CPU64 *c, void *ud)   { (void)ud; c->rax = steam_get_interface(ST_IFACE_SCREENSHOTS, "STEAMSCREENSHOTS_INTERFACE_VERSION003"); }
static void w_SteamInput(CPU64 *c, void *ud)         { (void)ud; c->rax = steam_get_interface(ST_IFACE_INPUT, "SteamInput006"); }
static void w_SteamUGC(CPU64 *c, void *ud)           { (void)ud; c->rax = steam_get_interface(ST_IFACE_UGC, "STEAMUGC_INTERFACE_VERSION020"); }
static void w_SteamNetworking(CPU64 *c, void *ud)    { (void)ud; c->rax = steam_get_interface(ST_IFACE_NETWORKING, "SteamNetworking006"); }
static void w_SteamNetSockets(CPU64 *c, void *ud)    { (void)ud; c->rax = steam_get_interface(ST_IFACE_NETSOCKETS, "SteamNetworkingSockets012"); }
static void w_SteamNetUtils(CPU64 *c, void *ud)      { (void)ud; c->rax = steam_get_interface(ST_IFACE_NETUTILS, "SteamNetworkingUtils004"); }
static void w_SteamInventory(CPU64 *c, void *ud)     { (void)ud; c->rax = steam_get_interface(ST_IFACE_INVENTORY, "STEAMINVENTORY_INTERFACE_V003"); }

static void steam_dispatch_slot(CPU64 *c, size_t slot) {
    SteamProxy *px = (SteamProxy *)(uintptr_t)c->rcx;
    if (px && px->real_obj) steam_live_trampoline(c, (void *)(uintptr_t)slot);
    else                    steam_local_trampoline(c, (void *)(uintptr_t)slot);
}

static void w_flat_User_GetSteamID(CPU64 *c, void *ud) {
    (void)ud;
    SteamProxy *px = (SteamProxy *)(uintptr_t)c->rcx;
    if (px && px->real_obj) {
        typedef uint64_t (*Fn)(void *);
        void **rvt = *(void ***)px->real_obj;
        c->rax = ((Fn)rvt[2])(px->real_obj);
        return;
    }
    steam_ensure_env();
    c->rax = g_steam_id64;
}
static void w_flat_Friends_GetPersonaName(CPU64 *c, void *ud) { (void)ud; steam_dispatch_slot(c, 0); }
static void w_flat_Utils_GetAppID(CPU64 *c, void *ud)         { (void)ud; steam_dispatch_slot(c, 9); }
static void w_flat_Apps_GetLang(CPU64 *c, void *ud)           { (void)ud; steam_dispatch_slot(c, 4); }
static void w_flat_RS_FileWrite(CPU64 *c, void *ud)           { (void)ud; steam_dispatch_slot(c, 0); }
static void w_flat_RS_FileRead(CPU64 *c, void *ud)            { (void)ud; steam_dispatch_slot(c, 1); }
static void w_flat_RS_FileExists(CPU64 *c, void *ud)          { (void)ud; steam_dispatch_slot(c, 9); }
static void w_flat_RS_GetFileSize(CPU64 *c, void *ud)         { (void)ud; steam_dispatch_slot(c, 11); }
static void w_flat_US_SetAch(CPU64 *c, void *ud)              { (void)ud; steam_dispatch_slot(c, 7); }
static void w_flat_US_GetAch(CPU64 *c, void *ud)              { (void)ud; steam_dispatch_slot(c, 6); }
static void w_flat_US_StoreStats(CPU64 *c, void *ud)          { (void)ud; steam_dispatch_slot(c, 10); }

/* ---- Flat C API forwarder ----
 * IL2CPP titles resolve SteamAPI_ISteam*_Method through GetProcAddress. While Steam is running, every
 * such call goes to Valve's macOS library, so ownership, DLC, lobbies and tickets are Steam's answers. */
typedef struct FlatEntry {
    struct FlatEntry *next;
    char      name[128];
    RTShimFn  local;      /* offline implementation, if one is registered */
    void     *local_ud;
    void     *fn;
    int       tried;
    const char *floats;   /* per Win64 position: f = float, d = double, i = integer */
} FlatEntry;
static FlatEntry *g_flat = NULL;
static void w_steam_flat(CPU64 *c, void *ud) {
    FlatEntry *e = (FlatEntry *)ud;
    if (!g_steam_live) {
        if (e->local) { e->local(c, e->local_ud); return; }
        if (strncmp(e->name, "SteamAPI_ISteamClient_", 22) == 0 && c->rcx) {
            const char *m = e->name + 22;
            if (strcmp(m, "CreateSteamPipe") == 0)            { steam_local_trampoline(c, (void *)(uintptr_t)0); return; }
            if (strcmp(m, "BReleaseSteamPipe") == 0)          { steam_local_trampoline(c, (void *)(uintptr_t)1); return; }
            if (strcmp(m, "ConnectToGlobalUser") == 0)        { steam_local_trampoline(c, (void *)(uintptr_t)2); return; }
            if (strcmp(m, "CreateLocalUser") == 0)            { steam_local_trampoline(c, (void *)(uintptr_t)3); return; }
            if (strncmp(m, "GetISteam", 9) == 0)              { steam_local_trampoline(c, (void *)(uintptr_t)4); return; }
        }
        c->rax = 0;
        return;
    }
    if (!e->tried) {
        void *dl = steam_dl();
        e->fn = dl ? dlsym(dl, e->name) : NULL;
        e->tried = 1;
        if (!e->fn) fprintf(stderr, "[steam] %s is not in this libsteam_api.dylib\n", e->name);
    }
    if (!e->fn) { c->rax = 0; return; }
    if (strcmp(e->name, "SteamAPI_ISteamUtils_GetAPICallResult") == 0) {
        c->rax = rt_steam_host_call_result((void *)(uintptr_t)steam_maybe_unwrap_arg(c->rcx), c->rdx, (void *)(uintptr_t)c->r8,
                                           (int32_t)c->r9, (int32_t)win64_arg_i(c, 4), (bool *)(uintptr_t)win64_arg_i(c, 5));
        return;
    }
    if (strstr(e->name, "_GetAnalogActionData")) {
        /* 13-byte struct: hidden pointer first on Win64, returned in x0:x1 on arm64. */
        typedef struct { uint64_t a, b; } R2;
        R2 r = ((R2 (*)(uint64_t, uint64_t, uint64_t))e->fn)(steam_maybe_unwrap_arg(c->rdx), c->r8, c->r9);
        if (c->rcx) memcpy((void *)(uintptr_t)c->rcx, &r, 13);
        c->rax = c->rcx;
        return;
    }
    c->rax = steam_call_with_floats(c, e->fn, steam_maybe_unwrap_arg(c->rcx), e->floats);
    if (getenv("ELF64_STEAM_TRACE"))
        fprintf(stderr, "[steam] %s(0x%llx, 0x%llx, 0x%llx) -> 0x%llx\n", e->name + 9, (unsigned long long)c->rdx,
                (unsigned long long)c->r8, (unsigned long long)c->r9, (unsigned long long)c->rax);
}
/* Called by GetProcAddress; 0 when `sym` is not a flat Steamworks method. */
uint64_t win32_steam_flat_proc(const char *sym) {
    if (strncmp(sym, "SteamAPI_ISteam", 15) != 0 && strncmp(sym, "SteamAPI_SteamNetworking", 24) != 0) return 0;
    static const struct { const char *n, *f; } fl[] = {
        { "SteamAPI_ISteamUserStats_SetStatFloat", "iif" }, { "SteamAPI_ISteamUserStats_UpdateAvgRateStat", "iifd" },
        { "SteamAPI_ISteamMusic_SetVolume", "if" }, { "SteamAPI_ISteamHTMLSurface_SetPageScaleFactor", "iifii" },
        { "SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueFloat", "iif" },
        { "SteamAPI_ISteamNetworkingUtils_SetConnectionConfigValueFloat", "iiif" },
        { "SteamAPI_ISteamTimeline_SetTimelineTooltip", "iif" },
        { "SteamAPI_ISteamTimeline_ClearTimelineTooltip", "if" },
        { "SteamAPI_ISteamTimeline_AddInstantaneousTimelineEvent", "iiiiifi" },
        { "SteamAPI_ISteamTimeline_AddRangeTimelineEvent", "iiiiiffi" },
        { "SteamAPI_ISteamTimeline_StartRangeTimelineEvent", "iiiiifi" },
        { "SteamAPI_ISteamTimeline_EndRangeTimelineEvent", "iif" } };
    void *lud = NULL;
    RTShimFn local = rt_find_shim(sym, &lud);
    pthread_mutex_lock(&g_steam_mu);
    FlatEntry *e = g_flat;
    while (e && strcmp(e->name, sym) != 0) e = e->next;
    if (!e && (e = (FlatEntry *)calloc(1, sizeof(*e)))) {
        snprintf(e->name, sizeof(e->name), "%s", sym);
        e->local = local; e->local_ud = lud;
        for (size_t i = 0; i < sizeof(fl) / sizeof(fl[0]); i++) if (strcmp(sym, fl[i].n) == 0) e->floats = fl[i].f;
        e->next = g_flat;
        g_flat = e;
    }
    pthread_mutex_unlock(&g_steam_mu);
    return e ? rt_alloc_dynamic_thunk(e->name, w_steam_flat, e) : 0;
}

static const Win32ShimEntry k_win32_steam_shims[] = {
    {"SteamAPI_Init", w_SteamAPI_InitSafe},
    {"SteamAPI_InitSafe", w_SteamAPI_InitSafe},
    {"SteamAPI_InitEx", w_SteamAPI_InitFlat},
    {"SteamAPI_InitFlat", w_SteamAPI_InitFlat},
    {"SteamInternal_SteamAPI_Init", w_SteamInternal_SteamAPI_Init},
    {"SteamAPI_Shutdown", w_SteamAPI_Shutdown},
    {"SteamAPI_RunCallbacks", w_SteamAPI_RunCallbacks},
    {"SteamAPI_GetHSteamUser", w_SteamAPI_GetHSteamUser},
    {"SteamAPI_GetHSteamPipe", w_SteamAPI_GetHSteamPipe},
    {"SteamAPI_GetSteamInstallPath", w_SteamAPI_GetSteamInstallPath},
    {"SteamAPI_ReleaseCurrentThreadMemory", w_steam_ret0},
    {"SteamInternal_ContextInit", w_SteamInternal_ContextInit},
    {"SteamInternal_CreateInterface", w_SteamInternal_CreateInterface},
    {"SteamInternal_FindOrCreateUserInterface", w_SteamInternal_FindOrCreateUserInterface},
    {"SteamInternal_FindOrCreateGameServerInterface", w_steam_ret0},
    {"SteamInternal_GameServer_Init", w_steam_ret0},
    {"SteamInternal_GameServer_Init_V2", w_steam_ret0},
    {"SteamAPI_IsSteamRunning", w_steam_ret1},
    {"SteamAPI_RestartAppIfNecessary", w_steam_ret0},
    {"SteamAPI_SetTryCatchCallbacks", w_steam_ret0},
    {"SteamAPI_RegisterCallback", w_SteamAPI_RegisterCallback},
    {"SteamAPI_UnregisterCallback", w_SteamAPI_UnregisterCallback},
    {"SteamAPI_RegisterCallResult", w_SteamAPI_RegisterCallResult},
    {"SteamAPI_UnregisterCallResult", w_SteamAPI_UnregisterCallResult},
    {"SteamAPI_ManualDispatch_Init", w_SteamAPI_ManualDispatch_Init},
    {"SteamAPI_ManualDispatch_RunFrame", w_SteamAPI_ManualDispatch_RunFrame},
    {"SteamAPI_ManualDispatch_GetNextCallback", w_SteamAPI_ManualDispatch_GetNextCallback},
    {"SteamAPI_ManualDispatch_FreeLastCallback", w_SteamAPI_ManualDispatch_FreeLastCallback},
    {"SteamAPI_ManualDispatch_GetAPICallResult", w_SteamAPI_ManualDispatch_GetAPICallResult},
    {"SteamAPI_SetBreakpadAppID", w_steam_ret0},
    {"SteamAPI_SetMiniDumpComment", w_steam_ret0},
    {"SteamAPI_UseBreakpadCrashHandler", w_steam_ret0},
    {"SteamAPI_WriteMiniDump", w_steam_ret0},
    {"SteamGameServer_GetHSteamUser", w_steam_ret0},
    {"SteamGameServer_GetHSteamPipe", w_steam_ret0},
    {"SteamGameServer_RunCallbacks", w_steam_ret0},
    {"SteamGameServer_Shutdown", w_steam_ret0},
    {"SteamGameServer_BSecure", w_steam_ret0},
    {"SteamGameServer_GetIPCCallCount", w_steam_ret0},
    /* Global Steamworks accessors */
    {"SteamClient", w_SteamClient},
    {"SteamUser", w_SteamUser},
    {"SteamFriends", w_SteamFriends},
    {"SteamUtils", w_SteamUtils},
    {"SteamMatchmaking", w_SteamMatchmaking},
    {"SteamUserStats", w_SteamUserStats},
    {"SteamApps", w_SteamApps},
    {"SteamRemoteStorage", w_SteamRemoteStorage},
    {"SteamScreenshots", w_SteamScreenshots},
    {"SteamInput", w_SteamInput},
    {"SteamController", w_SteamInput},
    {"SteamUGC", w_SteamUGC},
    {"SteamNetworking", w_SteamNetworking},
    {"SteamNetworkingSockets", w_SteamNetSockets},
    {"SteamNetworkingUtils", w_SteamNetUtils},
    {"SteamInventory", w_SteamInventory},
    /* Flat C Steamworks API (Unity Steamworks.NET / GodotSteam) */
    {"SteamAPI_SteamUser_v023", w_SteamUser},
    {"SteamAPI_SteamFriends_v017", w_SteamFriends},
    {"SteamAPI_SteamUtils_v010", w_SteamUtils},
    {"SteamAPI_SteamApps_v008", w_SteamApps},
    {"SteamAPI_SteamUserStats_v012", w_SteamUserStats},
    {"SteamAPI_SteamRemoteStorage_v016", w_SteamRemoteStorage},
    {"SteamAPI_ISteamUser_BLoggedOn", w_steam_ret1},
    {"SteamAPI_ISteamUser_GetSteamID", w_flat_User_GetSteamID},
    {"SteamAPI_ISteamFriends_GetPersonaName", w_flat_Friends_GetPersonaName},
    {"SteamAPI_ISteamUtils_GetAppID", w_flat_Utils_GetAppID},
    {"SteamAPI_ISteamApps_BIsSubscribed", w_steam_ret1},
    {"SteamAPI_ISteamApps_BIsSubscribedApp", w_steam_ret1},
    {"SteamAPI_ISteamApps_BIsDlcInstalled", w_steam_ret1},
    {"SteamAPI_ISteamApps_GetCurrentGameLanguage", w_flat_Apps_GetLang},
    {"SteamAPI_ISteamRemoteStorage_FileWrite", w_flat_RS_FileWrite},
    {"SteamAPI_ISteamRemoteStorage_FileRead", w_flat_RS_FileRead},
    {"SteamAPI_ISteamRemoteStorage_FileExists", w_flat_RS_FileExists},
    {"SteamAPI_ISteamRemoteStorage_GetFileSize", w_flat_RS_GetFileSize},
    {"SteamAPI_ISteamUserStats_SetAchievement", w_flat_US_SetAch},
    {"SteamAPI_ISteamUserStats_GetAchievement", w_flat_US_GetAch},
    {"SteamAPI_ISteamUserStats_StoreStats", w_flat_US_StoreStats},
};

void rt_register_win32_steam(void) {
    win32_register_table(k_win32_steam_shims, sizeof(k_win32_steam_shims) / sizeof(k_win32_steam_shims[0]));
}
