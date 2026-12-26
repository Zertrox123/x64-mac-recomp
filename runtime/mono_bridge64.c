/* Native ARM64 Mono bridge for statically recompiled Win64 Unity Mono games.
 *
 * Bridges mono-2.0-bdwgc.dll / mono.dll C API calls from lifted x86_64 Win64
 * guest code to a native ARM64 libmonosgen-2.0.dylib / libmonobdwgc-2.0.dylib
 * loaded dynamically via dlopen (zero link-time dependency on Mono).
 *
 * Includes:
 * - Automatic dynamic resolution for all upstream mono_* symbols via dlsym
 * - Unity-fork mono_unity_* / incremental GC / userdata / liveness adapters
 * - Windows-to-POSIX path translation for assembly/config/data directories
 * - 4096-slot static ARM64 InternalCall trampoline table preserving GPR + FPR
 *   args/returns and translating AAPCS64 -> Win64 parameter layouts. */

#ifndef ELF64_ARCH32
#include "runtime64.h"
#include "win64_abi.h"

#include <stdatomic.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static void *g_mono_dl = NULL;
static int   g_mono_tried = 0;

static void *mono_sym(const char *name);
static void mono_addressables_loaded(void *assembly, void *userdata);

static int32_t mono_unity_remap_path(void *path, void **new_path) {
    (void)path;
    if (new_path) *new_path = NULL;
    return 0;
}

static void *mono_gchandle_icall_get_target(uintptr_t handle) {
    typedef void *(*Fn)(uintptr_t);
    Fn fn = (Fn)mono_sym("mono_gchandle_get_target_v2");
    if (!fn || !handle) return NULL;
    return fn(handle & ~(uintptr_t)1);
}

static void mono_gchandle_icall_free_handle(uintptr_t handle) {
    typedef void (*Fn)(uintptr_t);
    Fn fn = (Fn)mono_sym("mono_gchandle_free_v2");
    if (fn && handle) fn(handle & ~(uintptr_t)1);
}

static int32_t mono_gchandle_icall_check_domain(uintptr_t handle) {
    (void)handle;
    return 1;
}

static void mono_register_compat_icalls(void) {
    static int done = 0;
    if (done) return;
    typedef void (*AddFn)(const char *, const void *);
    AddFn add_ic = (AddFn)mono_sym("mono_add_internal_call");
    if (!add_ic) return;
    done = 1;
    add_ic("System.IO.MonoIO::RemapPath", (const void *)mono_unity_remap_path);
    add_ic("System.Runtime.InteropServices.GCHandle::GetTarget", (const void *)mono_gchandle_icall_get_target);
    add_ic("System.Runtime.InteropServices.GCHandle::FreeHandle", (const void *)mono_gchandle_icall_free_handle);
    add_ic("System.Runtime.InteropServices.GCHandle::CheckCurrentDomain", (const void *)mono_gchandle_icall_check_domain);
    typedef void (*LoadHookFn)(void (*)(void *, void *), void *);
    LoadHookFn install_hook = (LoadHookFn)mono_sym("mono_install_assembly_load_hook");
    if (install_hook) install_hook(mono_addressables_loaded, NULL);
}

static char g_mono_bcl_dir[512] = "";
static char g_mono_etc_dir[512] = "";
static char g_mono_lib_dir[512] = "";

/* ---- Host mscorlib with Unity's List<T> layout ----
 * Unity's Mono has { _items +0x10, _size +0x18, _version +0x1c }. Upstream adds an instance field
 * _syncRoot, which moves _size and _version. Unity's engine code and its managed helpers
 * (NoAllocHelpers) rely on the short layout, so load a cached copy of the host mscorlib in which
 * _syncRoot is static: ldfld/ldflda accept static fields, and only ICollection.SyncRoot uses it.
 * The copy gets its own MVID so that Mono rejects AOT images built against the original. */
static uint32_t cl_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint32_t cl_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t cl_idx(const uint8_t *p, int wide) { return wide ? cl_u32(p) : cl_u16(p); }

/* Edits a CLI image in place. Returns 1 when List<T>._syncRoot is (now) static, 0 otherwise. */
int rt_mono_patch_corlib_list(uint8_t *b, size_t n) {
#define CL_NEED(off, len) do { if ((size_t)(off) > n || (size_t)(len) > n - (size_t)(off)) return 0; } while (0)
    CL_NEED(0, 0x40);
    size_t pe = cl_u32(b + 0x3c);
    CL_NEED(pe, 0x18 + 0xf0);
    if (memcmp(b + pe, "PE\0\0", 4) != 0) return 0;
    uint32_t nsec = cl_u16(b + pe + 6), optsz = cl_u16(b + pe + 0x14);
    const uint8_t *opt = b + pe + 0x18;
    uint32_t cli_rva = cl_u32(opt + (cl_u16(opt) == 0x20b ? 0x70 : 0x60) + 14 * 8);
    size_t sec = pe + 0x18 + optsz;
    CL_NEED(sec, (size_t)nsec * 40);
#define CL_OFF(rva, out) do { \
        size_t _o = 0; \
        for (uint32_t _i = 0; _i < nsec; _i++) { \
            const uint8_t *_s = b + sec + _i * 40; \
            if ((rva) >= cl_u32(_s + 12) && (rva) - cl_u32(_s + 12) < cl_u32(_s + 16)) \
                _o = (size_t)(rva) - cl_u32(_s + 12) + cl_u32(_s + 20); \
        } \
        if (!_o) return 0; \
        (out) = _o; \
    } while (0)
    size_t cli, md;
    CL_OFF(cli_rva, cli);
    CL_NEED(cli, 0x48);
    uint32_t md_rva = cl_u32(b + cli + 8);
    CL_OFF(md_rva, md);
    CL_NEED(md, 20);
    if (cl_u32(b + md) != 0x424A5342U) return 0;
    size_t p = md + 16 + cl_u32(b + md + 12);
    CL_NEED(p, 4);
    uint32_t nstreams = cl_u16(b + p + 2);
    size_t tables = 0, strings = 0, guids = 0, strings_len = 0;
    p += 4;
    for (uint32_t i = 0; i < nstreams; i++) {
        CL_NEED(p, 12);
        size_t off = md + cl_u32(b + p), len = cl_u32(b + p + 4), nm = p + 8, e = nm;
        while (e < n && b[e]) e++;
        if (e >= n) return 0;
        const char *name = (const char *)b + nm;
        if (!strcmp(name, "#~")) tables = off;
        else if (!strcmp(name, "#Strings")) { strings = off; strings_len = len; }
        else if (!strcmp(name, "#GUID")) guids = off;
        p = nm + (((e - nm) + 4) & ~(size_t)3);
    }
    if (!tables || !strings || !guids) return 0;
    CL_NEED(tables, 24);
    CL_NEED(strings, strings_len);
    uint8_t heaps = b[tables + 6];
    uint64_t valid;
    memcpy(&valid, b + tables + 8, 8);
    uint32_t rows[64] = {0};
    p = tables + 24;
    for (int i = 0; i < 64; i++) {
        if (!(valid >> i & 1)) continue;
        CL_NEED(p, 4);
        rows[i] = cl_u32(b + p);
        p += 4;
    }
    if (rows[3] || rows[5]) return 0; /* FieldPtr/MethodPtr: uncompressed metadata */
    int sw = heaps & 1, gw = heaps >> 1 & 1, bw = heaps >> 2 & 1;
    size_t ss = sw ? 4 : 2, gs = gw ? 4 : 2, bs = bw ? 4 : 2;
    int scopew = rows[0] >= 0x4000 || rows[0x1a] >= 0x4000 || rows[0x23] >= 0x4000 || rows[1] >= 0x4000;
    int extw = rows[2] >= 0x4000 || rows[1] >= 0x4000 || rows[0x1b] >= 0x4000;
    int fw = rows[4] >= 0x10000, mw = rows[6] >= 0x10000;
    size_t t_mod = p, t_ref = t_mod + rows[0] * (2 + ss + 3 * gs);
    size_t t_def = t_ref + rows[1] * ((scopew ? 4U : 2U) + 2 * ss);
    size_t dsz = 4 + 2 * ss + (extw ? 4U : 2U) + (fw ? 4U : 2U) + (mw ? 4U : 2U), fsz = 2 + ss + bs;
    size_t t_fld = t_def + rows[2] * dsz;
    CL_NEED(t_fld, rows[4] * fsz);
    if (!rows[0]) return 0;
#define CL_STR(off, lit) ((size_t)(off) + sizeof(lit) <= strings_len && !memcmp(b + strings + (off), lit, sizeof(lit)))
    for (uint32_t i = 0; i < rows[2]; i++) {
        const uint8_t *r = b + t_def + i * dsz;
        if (!CL_STR(cl_idx(r + 4, sw), "List`1") || !CL_STR(cl_idx(r + 4 + ss, sw), "System.Collections.Generic")) continue;
        size_t fo = 4 + 2 * ss + (extw ? 4U : 2U);
        uint32_t f0 = cl_idx(r + fo, fw), f1 = i + 1 < rows[2] ? cl_idx(r + dsz + fo, fw) : rows[4] + 1;
        for (uint32_t f = f0; f >= 1 && f < f1 && f <= rows[4]; f++) {
            uint8_t *fr = b + t_fld + (f - 1) * fsz;
            if (!CL_STR(cl_idx(fr + 2, sw), "_syncRoot")) continue;
            if (fr[0] & 0x10) return 1;
            uint32_t mvid = cl_idx(b + t_mod + 2 + ss, gw);
            if (!mvid) return 0;
            CL_NEED(guids + (mvid - 1) * 16ULL, 16);
            fr[0] |= 0x10; /* fdStatic */
            b[guids + (mvid - 1) * 16ULL + 15] ^= 0x5a;
            return 1;
        }
        return 0;
    }
    return 0;
#undef CL_STR
#undef CL_OFF
#undef CL_NEED
}

/* Directory holding the adapted mscorlib.dll, or "" when it is unavailable. Refreshed when the host file changes. */
static const char *mono_unity_corlib_dir(void) {
    static char dir[768];
    static int done;
    if (done) return dir;
    done = 1;
    const char *home = getenv("HOME");
    char src[600], dst[800], tmp[832];
    struct stat st;
    snprintf(src, sizeof(src), "%s/mscorlib.dll", g_mono_bcl_dir);
    if (!g_mono_bcl_dir[0] || !home || !*home || stat(src, &st) != 0 || st.st_size <= 0) return dir;
    char want[768];
    int n = snprintf(want, sizeof(want), "%s/Library/Caches", home);
    if (n < 0 || (size_t)n >= sizeof(want)) return dir;
    mkdir(want, 0755);
    int m = snprintf(want + n, sizeof(want) - (size_t)n, "/x64-mac-recomp");
    if (m < 0 || (size_t)m >= sizeof(want) - (size_t)n) return dir;
    n += m;
    mkdir(want, 0755);
    m = snprintf(want + n, sizeof(want) - (size_t)n, "/mono-corlib-%llx-%llx", (unsigned long long)st.st_size,
                 (unsigned long long)st.st_mtimespec.tv_sec);
    if (m < 0 || (size_t)m >= sizeof(want) - (size_t)n) return dir;
    n += m;
    mkdir(want, 0755);
    snprintf(dst, sizeof(dst), "%s/mscorlib.dll", want);
    struct stat dt;
    if (stat(dst, &dt) != 0 || dt.st_size != st.st_size) {
        uint8_t *buf = malloc((size_t)st.st_size);
        FILE *f = buf ? fopen(src, "rb") : NULL;
        int ok = f && fread(buf, 1, (size_t)st.st_size, f) == (size_t)st.st_size;
        if (f) fclose(f);
        ok = ok && rt_mono_patch_corlib_list(buf, (size_t)st.st_size);
        if (ok) {
            snprintf(tmp, sizeof(tmp), "%s.%d", dst, (int)getpid());
            f = fopen(tmp, "wb");
            ok = f && fwrite(buf, 1, (size_t)st.st_size, f) == (size_t)st.st_size;
            if (f && fclose(f) != 0) ok = 0;
            if (!ok || rename(tmp, dst) != 0) { unlink(tmp); ok = 0; }
        }
        free(buf);
        if (!ok) {
            fprintf(stderr, "mono_bridge64: cannot prepare the Unity-compatible mscorlib in %s\n", want);
            return dir;
        }
    }
    snprintf(dir, sizeof(dir), "%s", want);
    return dir;
}

static void mono_sanitize_gc_params(void) {
    /* Unity sets MONO_GC_PARAMS=incremental=3 for BDWGC; override for SGen so
     * nursery collections do not move raw MonoObject* pointers held by Unity C++. */
    const char *gcp = getenv("MONO_GC_PARAMS");
    if (!gcp || strstr(gcp, "incremental") != NULL) {
        setenv("MONO_GC_PARAMS", "nursery-size=256m,evacuation-threshold=0,no-dynamic-nursery", 1);
    }
}

typedef void (*DllMapFn)(void *, const char *, const char *, const char *, const char *);

/* Managed Steam wrappers (Facepunch.Steamworks) are built for one SDK release and for Windows structures.
 * Redirect the few imports for which Valve's macOS library differs; all others go straight to it. */
static void mono_map_steam_fn(DllMapFn dmap, const char *name, const char *lib, const char *target) {
    dmap(NULL, "steam_api64", name, lib, target);
    dmap(NULL, "steam_api64.dll", name, lib, target);
}
static void mono_map_steam_compat(DllMapFn dmap, const char *path) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) return;
    mono_map_steam_fn(dmap, "SteamAPI_ManualDispatch_GetNextCallback", "__Internal", "rt_steam_host_next_callback");
    mono_map_steam_fn(dmap, "SteamAPI_ISteamUtils_GetAPICallResult", "__Internal", "rt_steam_host_call_result");
    /* Since SDK 1.58 SteamAPI_Init is an inline wrapper in Valve's headers and no longer exported. */
    if (!dlsym(h, "SteamAPI_Init") && dlsym(h, "SteamAPI_InitSafe"))
        mono_map_steam_fn(dmap, "SteamAPI_Init", path, "SteamAPI_InitSafe");
    /* Interface accessors carry a version (SteamAPI_SteamInput_v001). The flat methods of a library only match
     * its own version of the interface, so an older request gets the accessor this library has. */
    static const char *const ifaces[] = {
        "AppList", "Apps", "Controller", "Friends", "GameSearch", "GameServer", "GameServerApps", "GameServerHTTP",
        "GameServerInventory", "GameServerNetworking", "GameServerNetworkingMessages", "GameServerNetworkingSockets",
        "GameServerStats", "GameServerUGC", "GameServerUtils", "HTMLSurface", "HTTP", "Input", "Inventory",
        "Matchmaking", "MatchmakingServers", "Music", "MusicRemote", "Networking", "NetworkingMessages",
        "NetworkingSockets", "NetworkingUtils", "ParentalSettings", "Parties", "RemotePlay", "RemoteStorage",
        "Screenshots", "TV", "UGC", "User", "UserStats", "Utils", "Video",
    };
    for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
        char have[96] = "", want[96];
        int v = 40;
        for (; v > 1; v--) {
            snprintf(have, sizeof(have), "SteamAPI_Steam%s_v%03d", ifaces[i], v);
            if (dlsym(h, have)) break;
            snprintf(have, sizeof(have), "SteamAPI_Steam%s_SteamAPI_v%03d", ifaces[i], v); /* networking interfaces */
            if (dlsym(h, have)) break;
        }
        for (int old = 1; v > 1 && old < v; old++) {
            snprintf(want, sizeof(want), "SteamAPI_Steam%s_v%03d", ifaces[i], old);
            if (!dlsym(h, want)) mono_map_steam_fn(dmap, want, path, have);
            snprintf(want, sizeof(want), "SteamAPI_Steam%s_SteamAPI_v%03d", ifaces[i], old);
            if (strstr(have, "_SteamAPI_v") && !dlsym(h, want)) mono_map_steam_fn(dmap, want, path, have);
        }
    }
}

static void *mono_load_lib(void) {
    if (g_mono_tried) return g_mono_dl;
    g_mono_tried = 1;
    mono_sanitize_gc_params();
    const char *env = getenv("ELF64_MONO_DYLIB");
    const char *cands[] = {
        env,
        "/opt/homebrew/opt/mono/lib/libmonosgen-2.0.dylib",
        "/opt/homebrew/lib/libmonosgen-2.0.dylib",
        "/usr/local/opt/mono/lib/libmonosgen-2.0.dylib",
        "/Library/Frameworks/Mono.framework/Versions/Current/lib/libmonosgen-2.0.dylib",
        "libmonobdwgc-2.0.dylib",
        "libmonosgen-2.0.dylib",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (!cands[i] || !cands[i][0]) continue;
        void *h = dlopen(cands[i], RTLD_NOW | RTLD_GLOBAL);
        if (h) {
            g_mono_dl = h;
            /* Derive matching host BCL & etc directories next to the loaded libmonosgen dylib. */
            const char *lib_slash = strstr(cands[i], "/lib/");
            if (lib_slash) {
                size_t pref_len = (size_t)(lib_slash - cands[i]);
                if (pref_len < 400) {
                    snprintf(g_mono_lib_dir, sizeof(g_mono_lib_dir), "%.*s/lib", (int)pref_len, cands[i]);
                    snprintf(g_mono_bcl_dir, sizeof(g_mono_bcl_dir), "%.*s/lib/mono/4.5", (int)pref_len, cands[i]);
                    snprintf(g_mono_etc_dir, sizeof(g_mono_etc_dir), "%.*s/etc", (int)pref_len, cands[i]);
                }
            }
            if (getenv("ELF64_IO_LOG") || getenv("ELF64_TRACE"))
                fprintf(stderr, "[mono] loaded native ARM64 Mono: %s\n", cands[i]);
            /* Map Windows P/Invoke steam_api64 -> Valve's native macOS libsteam_api.dylib */
            DllMapFn dmap = (DllMapFn)dlsym(h, "mono_dllmap_insert");
            const char *home = getenv("HOME");
            const char *steam_path = getenv("ELF64_STEAM_DYLIB");
            char fallback[1024];
            if ((!steam_path || !*steam_path) && home && *home) {
                snprintf(fallback, sizeof(fallback),
                         "%s/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/Frameworks/Steam Helper.app/Contents/MacOS/libsteam_api.dylib",
                         home);
                steam_path = fallback;
            }
            if (dmap && steam_path && *steam_path && access(steam_path, R_OK) == 0) {
                dmap(NULL, "steam_api64", NULL, steam_path, NULL);
                dmap(NULL, "steam_api64.dll", NULL, steam_path, NULL);
                mono_map_steam_compat(dmap, steam_path);
            }
            /* Optional generic DLL remap list: "name=/abs/path.dylib;name2=/abs/path2.dylib" */
            const char *extra_map = getenv("ELF64_DLLMAP");
            if (dmap && extra_map && *extra_map) {
                char buf[2048];
                snprintf(buf, sizeof(buf), "%s", extra_map);
                for (char *save = NULL, *tok = strtok_r(buf, ";", &save); tok; tok = strtok_r(NULL, ";", &save)) {
                    char *eq = strchr(tok, '=');
                    if (!eq || eq == tok || !eq[1]) continue;
                    *eq = '\0';
                    if (access(eq + 1, R_OK) == 0) dmap(NULL, tok, NULL, eq + 1, NULL);
                }
            }
            return h;
        }
    }
    return NULL;
}

/* Bridged Mono calls resolve their target every time and some run thousands of times per frame, so lookups
 * are cached by the caller's string. The stored copy guards against a reused buffer holding another name. */
typedef struct { const char *key; void *sym; char name[]; } MonoSymEntry;
static _Atomic(MonoSymEntry *) g_mono_syms[1024];

static void *mono_sym(const char *name) {
    _Atomic(MonoSymEntry *) *slot = &g_mono_syms[(((uintptr_t)name * 0x9E3779B97F4A7C15ULL) >> 54) & 1023U];
    MonoSymEntry *e = atomic_load_explicit(slot, memory_order_acquire);
    if (e && e->key == name && strcmp(e->name, name) == 0) return e->sym;
    void *h = mono_load_lib();
    void *sym = h ? dlsym(h, name) : NULL;
    if (sym && !e) { /* first come keeps the slot, so entries never have to be freed */
        size_t n = strlen(name) + 1;
        MonoSymEntry *fresh = (MonoSymEntry *)malloc(sizeof(*fresh) + n), *none = NULL;
        if (fresh) {
            fresh->key = name;
            fresh->sym = sym;
            memcpy(fresh->name, name, n);
            if (!atomic_compare_exchange_strong(slot, &none, fresh)) free(fresh);
        }
    }
    return sym;
}

static void mono_addressables_loaded(void *assembly, void *userdata) {
    (void)userdata;
    typedef void *(*GetPtrFn)(void *);
    typedef const char *(*NameFn)(void *);
    GetPtrFn get_assembly_name = (GetPtrFn)mono_sym("mono_assembly_get_name");
    NameFn get_name = (NameFn)mono_sym("mono_assembly_name_get_name");
    if (!get_assembly_name || !get_name) return;
    const char *name = get_name(get_assembly_name(assembly));
    if (!name || strcmp(name, "Unity.Addressables") != 0) return;

    typedef void *(*ClassFn)(void *, const char *, const char *);
    typedef void *(*FieldFn)(void *, const char *);
    typedef void *(*DomainFn)(void);
    typedef void *(*VtableFn)(void *, void *);
    typedef void *(*BoxedFieldFn)(void *, void *, void *);
    typedef int (*TypeEnumFn)(void *);
    typedef void (*InitFn)(void *);
    typedef void (*SetStaticFn)(void *, void *, void *);
    GetPtrFn get_image = (GetPtrFn)mono_sym("mono_assembly_get_image");
    ClassFn get_class = (ClassFn)mono_sym("mono_class_from_name");
    FieldFn get_field = (FieldFn)mono_sym("mono_class_get_field_from_name");
    DomainFn get_domain = (DomainFn)mono_sym("mono_domain_get");
    VtableFn get_vtable = (VtableFn)mono_sym("mono_class_vtable");
    GetPtrFn get_field_type = (GetPtrFn)mono_sym("mono_field_get_type");
    TypeEnumFn get_type_enum = (TypeEnumFn)mono_sym("mono_type_get_type");
    BoxedFieldFn get_constant = (BoxedFieldFn)mono_sym("mono_field_get_value_object");
    GetPtrFn unbox = (GetPtrFn)mono_sym("mono_object_unbox");
    InitFn init = (InitFn)mono_sym("mono_runtime_class_init");
    SetStaticFn set_static = (SetStaticFn)mono_sym("mono_field_static_set_value");
    if (!get_image || !get_class || !get_field || !get_domain || !get_vtable ||
        !get_field_type || !get_type_enum ||
        !get_constant || !unbox || !init || !set_static) return;
    void *klass = get_class(get_image(assembly), "UnityEngine.AddressableAssets.ResourceLocators", "ContentCatalogData");
    if (!klass) return;
    void *version = get_field(klass, "kVersion");
    void *magic = get_field(klass, "kMagic");
    void *domain = get_domain();
    if (!version || !magic || !domain) return;
    const int mono_type_i4 = 0x08;
    if (get_type_enum(get_field_type(version)) != mono_type_i4 ||
        get_type_enum(get_field_type(magic)) != mono_type_i4) return;
    void *boxed = get_constant(domain, version, NULL);
    if (!boxed || *(const int32_t *)unbox(boxed) != 2) return;
    void *vtable = get_vtable(domain, klass);
    if (!vtable) return;

    /* V2 catalogs store Unity Mono's legacy hash of "ContentCatalogData".
     * Upstream Mono uses Marvin for String.GetHashCode. Keep the magic and
     * version checks in the catalog reader by setting the expected V2 magic. */
    int32_t legacy_magic = 0x0de38942;
    init(vtable);
    set_static(vtable, magic, &legacy_magic);
}

/* Unity's native serializer and ScriptingList helpers assume +0x18 for both
 * array length and List<T>._size (and +0x1c for _version); upstream Mono
 * places _syncRoot at +0x18, _size at +0x20 and _version at +0x24. */
static uint64_t rt_mono_list_field_address(uint64_t object, const char *name, int allow_array) {
    typedef void *(*GetClassFn)(void *);
    typedef int (*GetRankFn)(void *);
    typedef void *(*GetFieldFn)(void *, const char *);
    typedef uint32_t (*GetOffsetFn)(void *);
    static GetClassFn get_class;
    static GetRankFn get_rank;
    static GetFieldFn get_field;
    static GetOffsetFn get_offset;
    if (!get_class) {
        get_class = (GetClassFn)mono_sym("mono_object_get_class");
        get_rank = (GetRankFn)mono_sym("mono_class_get_rank");
        get_field = (GetFieldFn)mono_sym("mono_class_get_field_from_name");
        get_offset = (GetOffsetFn)mono_sym("mono_field_get_offset");
    }
    if (object && get_class && get_rank && get_field && get_offset) {
        void *klass = get_class((void *)(uintptr_t)object);
        if (allow_array && get_rank(klass) > 0) return object + 0x18;
        void *field = get_field(klass, name);
        if (field) return object + get_offset(field);
    }
    fprintf(stderr, "mono_bridge64: cannot resolve List<T>.%s\n", name);
    abort();
}

uint64_t rt_mono_list_size_address(uint64_t object) {
    return rt_mono_list_field_address(object, "_size", 1);
}

uint64_t rt_mono_list_version_address(uint64_t object) {
    return rt_mono_list_field_address(object, "_version", 0);
}

/* ---- Bidirectional C# InternalCall -> lifted Win64 x86_64 trampoline table ---- */
#define MONO_MAX_ICALLS 32768
#define MONO_MAX_ICALL_ARGS 16
enum {
    IC_INT = 0,
    IC_F32 = 1,
    IC_F64 = 2,
    IC_HFA2_F32 = 3, /* 8B  (Vector2):  2 ARM64 FPRs <-> Win64 1 GPR */
    IC_HFA3_F32 = 4, /* 12B (Vector3):  3 ARM64 FPRs <-> Win64 hidden ptr */
    IC_HFA4_F32 = 5, /* 16B (Color/Rect/Quat): 4 ARM64 FPRs <-> Win64 hidden ptr */
    IC_STRUCT16 = 6, /* Up to 16B: ARM64 GPRs <-> Win64 pointer */
    IC_STRUCTBG = 7, /* >16B non-HFA:   ARM64 ptr (xN / x8) <-> Win64 hidden ptr */
    IC_HFA2_F64 = 8, /* 16B (double2):  2 ARM64 D-FPRs <-> Win64 hidden ptr */
};
typedef struct {
    uint8_t kind;
    uint8_t size;
    uint8_t stack_size;
    uint8_t stack_align;
} MonoIcallType;

typedef struct {
    uint64_t target;
    char    *name;
    int      sig_checked;
    int      has_this;
    int      nparams;
    MonoIcallType result;
    MonoIcallType args[MONO_MAX_ICALL_ARGS];
} MonoIcallSlot;

static MonoIcallSlot    g_mono_icalls[MONO_MAX_ICALLS];
static size_t           g_mono_icall_count = 0;
static pthread_mutex_t  g_mono_mu = PTHREAD_MUTEX_INITIALIZER;
static __thread CPU64  *g_mono_tls_cpu = NULL;
static __thread CPU64   g_mono_fallback_cpu;
static __thread int     g_mono_fallback_init = 0;

/* MonoTypeEnum constants */
#define MONO_TYPE_VOID      0x01
#define MONO_TYPE_R4        0x0C
#define MONO_TYPE_R8        0x0D
#define MONO_TYPE_VALUETYPE 0x11

static int mono_hfa_collect(void *cls, int *elem_te, int *count, int depth) {
    if (!cls || depth > 8) return 0;
    typedef int (*TypeEnumFn)(void *);
    typedef void *(*ClsFromTypeFn)(void *);
    typedef void *(*ClsFieldsFn)(void *, void **);
    typedef void *(*FldTypeFn)(void *);
    typedef uint32_t (*FldFlagsFn)(void *);
    TypeEnumFn type_enum = (TypeEnumFn)mono_sym("mono_type_get_type");
    ClsFromTypeFn cls_from_t = (ClsFromTypeFn)mono_sym("mono_class_from_mono_type");
    ClsFieldsFn get_flds = (ClsFieldsFn)mono_sym("mono_class_get_fields");
    FldTypeFn fld_type = (FldTypeFn)mono_sym("mono_field_get_type");
    FldFlagsFn fld_flags = (FldFlagsFn)mono_sym("mono_field_get_flags");
    if (!type_enum || !get_flds || !fld_type || !fld_flags) return 0;
    void *iter = NULL, *f = NULL;
    int saw = 0;
    while ((f = get_flds(cls, &iter)) != NULL) {
        if (fld_flags(f) & 0x0010U) continue; /* skip static */
        void *ft = fld_type(f);
        if (!ft) return 0;
        int te = type_enum(ft);
        if (te == MONO_TYPE_R4 || te == MONO_TYPE_R8) {
            if (*elem_te == 0) *elem_te = te;
            else if (*elem_te != te) return 0;
            (*count)++;
            if (*count > 4) return 0;
            saw = 1;
        } else if (te == MONO_TYPE_VALUETYPE && cls_from_t) {
            if (!mono_hfa_collect(cls_from_t(ft), elem_te, count, depth + 1)) return 0;
            saw = 1;
        } else {
            return 0;
        }
    }
    return saw;
}

static MonoIcallType mono_classify_type(void *pt) {
    const MonoIcallType pointer = { IC_INT, 8, 8, 8 };
    if (!pt) return pointer;
    typedef int   (*TypeEnumFn)(void *);
    typedef int   (*TypeByrefFn)(void *);
    typedef int   (*TypeSizeFn)(void *, int *);
    typedef void *(*ClsFromTypeFn)(void *);
    typedef int   (*ClsIsEnumFn)(void *);
    TypeEnumFn type_enum = (TypeEnumFn)mono_sym("mono_type_get_type");
    TypeByrefFn is_byref = (TypeByrefFn)mono_sym("mono_type_is_byref");
    if (!type_enum || (is_byref && is_byref(pt))) return pointer;
    TypeSizeFn type_size = (TypeSizeFn)mono_sym("mono_type_size");
    int te = type_enum(pt);
    if (te == MONO_TYPE_R4) return (MonoIcallType){ IC_F32, 4, 4, 4 };
    if (te == MONO_TYPE_R8) return (MonoIcallType){ IC_F64, 8, 8, 8 };
    if (te >= 0x02 && te <= 0x09 && type_size) { /* bool through uint32 */
        int align = 0;
        int sz = type_size(pt, &align);
        if (sz == 1 || sz == 2 || sz == 4) return (MonoIcallType){ IC_INT, sz, sz, sz };
    }
    if (te != MONO_TYPE_VALUETYPE) return pointer;

    ClsFromTypeFn cls_from_t = (ClsFromTypeFn)mono_sym("mono_class_from_mono_type");
    ClsIsEnumFn cls_is_enum = (ClsIsEnumFn)mono_sym("mono_class_is_enum");
    void *cls = cls_from_t ? cls_from_t(pt) : NULL;
    if (cls && cls_is_enum && cls_is_enum(cls)) {
        ClsFromTypeFn enum_basetype = (ClsFromTypeFn)mono_sym("mono_class_enum_basetype");
        return enum_basetype ? mono_classify_type(enum_basetype(cls)) : pointer;
    }
    int align = 0;
    int sz = type_size ? type_size(pt, &align) : 8;
    if (sz <= 0) return pointer;
    if (sz > 16) return (MonoIcallType){ IC_STRUCTBG, 8, 8, 8 };
    MonoIcallType aggregate = {
        IC_STRUCT16, sz, (sz + 7) & ~7, align > 0 ? align : 8,
    };

    /* Detect 2/3/4-float or 2-double HFA structs (including nested value types). */
    if (cls && (sz == 8 || sz == 12 || sz == 16)) {
        int elem_te = 0, nf = 0;
        if (mono_hfa_collect(cls, &elem_te, &nf, 0)) {
            if (elem_te == MONO_TYPE_R4 && nf >= 2 && nf <= 4 && sz == nf * 4) {
                aggregate.kind = (uint8_t)(IC_HFA2_F32 + nf - 2);
                return aggregate;
            }
            if (elem_te == MONO_TYPE_R8 && nf == 2 && sz == 16) {
                aggregate.kind = IC_HFA2_F64;
                return aggregate;
            }
        }
    }
    if (sz == 1 || sz == 2 || sz == 4 || sz == 8) aggregate.kind = IC_INT;
    return aggregate;
}

typedef struct { const char *desc_name; void *method; } IcallFindCtx;

static void icall_find_in_asm(void *assembly, void *ud) {
    IcallFindCtx *ctx = (IcallFindCtx *)ud;
    if (ctx->method) return;
    typedef void *(*GetImgFn)(void *);
    typedef void *(*DescNewFn)(const char *, int);
    typedef void *(*DescSearchFn)(void *, void *);
    typedef void  (*DescFreeFn)(void *);
    typedef void *(*MethClassFn)(void *);
    typedef const char *(*MethNameFn)(void *);
    typedef void *(*ClsMethsFn)(void *, void **);
    typedef uint32_t (*MethFlagsFn)(void *, uint32_t *);
    GetImgFn get_img = (GetImgFn)mono_sym("mono_assembly_get_image");
    DescNewFn dnew = (DescNewFn)mono_sym("mono_method_desc_new");
    DescSearchFn dsearch = (DescSearchFn)mono_sym("mono_method_desc_search_in_image");
    DescFreeFn dfree = (DescFreeFn)mono_sym("mono_method_desc_free");
    MethClassFn mcls = (MethClassFn)mono_sym("mono_method_get_class");
    MethNameFn mname = (MethNameFn)mono_sym("mono_method_get_name");
    ClsMethsFn cmeths = (ClsMethsFn)mono_sym("mono_class_get_methods");
    MethFlagsFn mflags = (MethFlagsFn)mono_sym("mono_method_get_flags");
    if (!get_img || !dnew || !dsearch || !dfree) return;
    void *img = get_img(assembly);
    if (!img) return;
    void *desc = dnew(ctx->desc_name, 1);
    if (!desc) return;
    void *hit = dsearch(desc, img);
    dfree(desc);
    if (!hit) return;
    /* When overloaded, prefer the internalcall method (iflags & 0x1000) over managed wrappers. */
    if (!strchr(ctx->desc_name, '(') && mcls && mname && cmeths && mflags) {
        uint32_t iflags = 0;
        mflags(hit, &iflags);
        if (!(iflags & 0x1000U)) {
            const char *target = mname(hit);
            void *klass = mcls(hit);
            void *iter = NULL, *m = NULL;
            while (klass && target && (m = cmeths(klass, &iter)) != NULL) {
                const char *mn = mname(m);
                if (!mn || strcmp(mn, target) != 0) continue;
                uint32_t mi = 0;
                mflags(m, &mi);
                if (mi & 0x1000U) { hit = m; break; }
            }
        }
    }
    ctx->method = hit;
}

static void mono_slot_set_signature(MonoIcallSlot *sl, void *method, int pinvoke) {
    typedef void *(*MethodSigFn)(void *);
    typedef int   (*SigHasThisFn)(void *);
    typedef void *(*SigGetParamsFn)(void *, void **);
    typedef void *(*SigGetRetFn)(void *);
    MethodSigFn get_sig = (MethodSigFn)mono_sym("mono_method_signature");
    SigHasThisFn has_this = (SigHasThisFn)mono_sym("mono_signature_is_instance");
    SigGetParamsFn get_params = (SigGetParamsFn)mono_sym("mono_signature_get_params");
    SigGetRetFn get_ret = (SigGetRetFn)mono_sym("mono_signature_get_return_type");
    int (*type_enum)(void *) = (int (*)(void *))mono_sym("mono_type_get_type");
    void *sig = (get_sig && get_params) ? get_sig(method) : NULL;
    if (!sig) return;
    sl->result = mono_classify_type(get_ret ? get_ret(sig) : NULL);
    int idx = 0;
    if (has_this && has_this(sig)) {
        sl->has_this = 1;
        sl->args[idx++] = mono_classify_type(NULL);
    }
    void *iter = NULL;
    void *pt = NULL;
    while (idx < MONO_MAX_ICALL_ARGS && (pt = get_params(sig, &iter)) != NULL) {
        MonoIcallType t = mono_classify_type(pt);
        if (pinvoke && t.kind == IC_INT && t.size < 4 && type_enum && type_enum(pt) == 0x02)
            t = (MonoIcallType){ IC_INT, 4, 4, 4 }; /* bool is marshalled as a Win32 BOOL */
        sl->args[idx++] = t;
    }
    sl->nparams = idx;
}

static const void *mono_icall_tramp_ptr(size_t slot);

/* ---- [DllImport] of a lifted plugin DLL ----
 * The host Mono cannot dlopen a Windows DLL, so answer its loader fallback with the lifted module and
 * hand out the same trampolines as internal calls, using the signature from the image's ImplMap table. */
typedef struct { const char *module, *symbol; void *method; } PinvokeFindCtx;

static int pinvoke_module_matches(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la > 4 && !strcasecmp(a + la - 4, ".dll")) la -= 4;
    if (lb > 4 && !strcasecmp(b + lb - 4, ".dll")) lb -= 4;
    return la == lb && !strncasecmp(a, b, la);
}

static void pinvoke_find_in_asm(void *assembly, void *ud) {
    PinvokeFindCtx *ctx = (PinvokeFindCtx *)ud;
    typedef void *(*GetImgFn)(void *);
    typedef const void *(*TableFn)(void *, int);
    typedef int (*RowsFn)(const void *);
    typedef void (*DecodeFn)(const void *, int, uint32_t *, int);
    typedef const char *(*StringFn)(void *, uint32_t);
    typedef void *(*GetMethodFn)(void *, uint32_t, void *);
    GetImgFn get_img = (GetImgFn)mono_sym("mono_assembly_get_image");
    TableFn table = (TableFn)mono_sym("mono_image_get_table_info");
    RowsFn rows = (RowsFn)mono_sym("mono_table_info_get_rows");
    DecodeFn decode = (DecodeFn)mono_sym("mono_metadata_decode_row");
    StringFn str = (StringFn)mono_sym("mono_metadata_string_heap");
    GetMethodFn get_method = (GetMethodFn)mono_sym("mono_get_method");
    void *img = (!ctx->method && get_img) ? get_img(assembly) : NULL;
    if (!img || !table || !rows || !decode || !str || !get_method) return;
    const void *implmap = table(img, 0x1c), *modref = table(img, 0x1a);
    int n = implmap ? rows(implmap) : 0;
    for (int i = 0; i < n; i++) {
        uint32_t col[4], mod[1]; /* flags, member forwarded, import name, import scope */
        decode(implmap, i, col, 4);
        if (strcmp(str(img, col[2]), ctx->symbol) != 0 || !(col[1] & 1) || !col[3]) continue;
        decode(modref, (int)col[3] - 1, mod, 1);
        if (!pinvoke_module_matches(str(img, mod[0]), ctx->module)) continue;
        ctx->method = get_method(img, 0x06000000U | (col[1] >> 1), NULL);
        if (ctx->method) return;
    }
}

static void *pinvoke_load(const char *name, int flags, char **err, void *ud) {
    (void)flags; (void)err; (void)ud;
    if (!name) return NULL;
    const char *base = name;
    for (const char *q = name; *q; q++) if (*q == '/' || *q == '\\') base = q + 1;
    for (size_t i = 0; i < g_rt_module_count; i++)
        if (pinvoke_module_matches(base, g_rt_modules[i].name)) return (void *)&g_rt_modules[i];
    return NULL;
}

static void *pinvoke_symbol(void *handle, const char *name, char **err, void *ud) {
    (void)err; (void)ud;
    size_t mi = 0;
    while (mi < g_rt_module_count && (void *)&g_rt_modules[mi] != handle) mi++;
    if (mi == g_rt_module_count || !name) return NULL;
    uint64_t target = rt_lookup_export_in_module(g_rt_modules[mi].map_addr, name);
    if (!target || !rt_is_lifted_code(target)) return NULL;
    char key[320];
    snprintf(key, sizeof(key), "%s!%s", g_rt_modules[mi].name, name);
    pthread_mutex_lock(&g_mono_mu);
    for (size_t i = 0; i < g_mono_icall_count; i++) {
        if (g_mono_icalls[i].target == target && g_mono_icalls[i].name && !strcmp(g_mono_icalls[i].name, key)) {
            pthread_mutex_unlock(&g_mono_mu);
            return (void *)(uintptr_t)mono_icall_tramp_ptr(i);
        }
    }
    pthread_mutex_unlock(&g_mono_mu);

    typedef void  (*AsmForEachFn)(void (*)(void *, void *), void *);
    AsmForEachFn foreach_asm = (AsmForEachFn)mono_sym("mono_assembly_foreach");
    PinvokeFindCtx ctx = { g_rt_modules[mi].name, name, NULL };
    if (foreach_asm) foreach_asm(pinvoke_find_in_asm, &ctx);
    if (!ctx.method) return NULL;
    MonoIcallSlot sl = { .target = target, .name = strdup(key), .sig_checked = 1 };
    mono_slot_set_signature(&sl, ctx.method, 1);
    pthread_mutex_lock(&g_mono_mu);
    size_t slot = g_mono_icall_count;
    if (slot < MONO_MAX_ICALLS) { g_mono_icalls[slot] = sl; g_mono_icall_count++; }
    pthread_mutex_unlock(&g_mono_mu);
    return slot < MONO_MAX_ICALLS ? (void *)(uintptr_t)mono_icall_tramp_ptr(slot) : NULL;
}

static void mono_register_pinvoke_loader(void) {
    static int done;
    typedef void *(*RegFn)(void *(*)(const char *, int, char **, void *), void *(*)(void *, const char *, char **, void *),
                           void *(*)(void *, void *), void *);
    RegFn reg = done ? NULL : (RegFn)mono_sym("mono_dl_fallback_register");
    done = 1;
    if (reg) reg(pinvoke_load, pinvoke_symbol, NULL, NULL);
}

static void mono_icall_find_sig(MonoIcallSlot *sl) {
    if (!sl->name) return;
    typedef void  (*AsmForEachFn)(void (*)(void *, void *), void *);
    AsmForEachFn foreach_asm = (AsmForEachFn)mono_sym("mono_assembly_foreach");
    if (!foreach_asm) return;

    /* mono_add_internal_call uses "Ns.Type::Method"; mono_method_desc_new expects ':' and '/' for nested types. */
    char dbuf[512];
    const char *cc = strstr(sl->name, "::");
    if (cc && strlen(sl->name) < sizeof(dbuf) - 1) {
        size_t pre = (size_t)(cc - sl->name);
        memcpy(dbuf, sl->name, pre);
        dbuf[pre] = ':';
        strcpy(dbuf + pre + 1, cc + 2);
    } else {
        snprintf(dbuf, sizeof(dbuf), "%s", sl->name);
    }
    for (char *q = dbuf; *q; q++) {
        if (*q == '+') *q = '/';
    }

    IcallFindCtx ctx = { dbuf, NULL };
    foreach_asm(icall_find_in_asm, &ctx);
    if (ctx.method) {
        mono_slot_set_signature(sl, ctx.method, 0);
    } else {
        static uint64_t s_warned[256];
        static int s_warn_cnt = 0;
        uint64_t h = 1469598103934665603ULL;
        for (const unsigned char *q = (const unsigned char *)sl->name; *q; q++)
            h = (h ^ *q) * 1099511628211ULL;
        h |= 1ULL;
        int first = 0;
        pthread_mutex_lock(&g_mono_mu);
        uint32_t idx = (uint32_t)(h & 255U);
        if (s_warned[idx] != h && s_warn_cnt < 256) {
            s_warned[idx] = h;
            s_warn_cnt++;
            first = 1;
        }
        pthread_mutex_unlock(&g_mono_mu);
        if (first) fprintf(stderr, "[mono] warning: unresolved icall signature '%s'\n", sl->name);
    }
}
/* Job workers can make the first call of an internal call at the same moment, so the signature is built aside
 * and sig_checked is only set once the slot holds all of it. */
static void mono_icall_resolve_sig(MonoIcallSlot *sl) {
    MonoIcallSlot full = { .target = sl->target, .name = sl->name };
    mono_icall_find_sig(&full);
    pthread_mutex_lock(&g_mono_mu);
    if (!sl->sig_checked) {
        sl->has_this = full.has_this;
        sl->nparams = full.nparams;
        sl->result = full.result;
        memcpy(sl->args, full.args, sizeof(sl->args));
        __atomic_store_n(&sl->sig_checked, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_mono_mu);
}

static inline void w64_put_slot(CPU64 *c, uint64_t frame_rsp, int slot, uint64_t val, int is_xmm, Xmm128 fv) {
    if (is_xmm) {
        if (slot < 4) c->xmm[slot] = fv;
        else W64(frame_rsp + 0x20ULL + (uint64_t)(slot - 4) * 8ULL, fv.q[0]);
    } else {
        if (slot == 0) c->rcx = val;
        else if (slot == 1) c->rdx = val;
        else if (slot == 2) c->r8 = val;
        else if (slot == 3) c->r9 = val;
        else W64(frame_rsp + 0x20ULL + (uint64_t)(slot - 4) * 8ULL, val);
    }
}

static void mono_read_stack_arg(void *dest, const uint8_t *stack, size_t *offset, MonoIcallType arg) {
    /* Darwin packs spilled scalar arguments to their natural size and alignment.
     * Mono rounds spilled value types up to eight bytes. */
    *offset = (*offset + arg.stack_align - 1) & ~((size_t)arg.stack_align - 1);
    memcpy(dest, stack + *offset, arg.size);
    *offset += arg.stack_size;
}


static CPU64 *mono_current_cpu(void) {
    if (g_mono_tls_cpu) return g_mono_tls_cpu;
    if (!g_mono_fallback_init) {
        rt_init_thread_cpu(&g_mono_fallback_cpu, 4 * 1024 * 1024);
        g_mono_fallback_init = 1;
    }
    return &g_mono_fallback_cpu;
}

void mono_icall_bridge_call(uint64_t slot, const uint64_t *gprs, const Xmm128 *fprs,
                            const uint8_t *stack, uint64_t *out_gpr, Xmm128 *out_fpr) {
    out_gpr[0] = 0; out_gpr[1] = 0;
    memset(out_fpr, 0, sizeof(Xmm128) * 4);
    if (slot >= MONO_MAX_ICALLS) return;
    MonoIcallSlot *sl = &g_mono_icalls[slot];
    if (!sl->target) return;
    if (!__atomic_load_n(&sl->sig_checked, __ATOMIC_ACQUIRE)) mono_icall_resolve_sig(sl);


    CPU64 *c = mono_current_cpu();

    uint64_t saved_rcx = c->rcx, saved_rdx = c->rdx, saved_r8 = c->r8, saved_r9 = c->r9;
    uint64_t saved_rax = c->rax, saved_rip = c->rip, saved_rsp = c->rsp;
    Xmm128 saved_xmm[6];
    for (int i = 0; i < 6; i++) saved_xmm[i] = c->xmm[i];

    /* Reserve Win64 slots including shadow space and the hidden return pointer,
     * then aligned storage for each argument and return value passed indirectly. */
    const size_t max_slots = MONO_MAX_ICALL_ARGS + 1;
    const size_t arg_area = (max_slots * 8 + 15) & ~(size_t)15;
    c->rsp = (c->rsp - 16ULL) & ~15ULL;
    c->rsp -= arg_area + max_slots * 16;
    uint64_t frame_rsp = c->rsp;
    uint64_t scratch_va = frame_rsp + arg_area;

    int win_slot = 0;
    int gi = 0, fi = 0, start_k = 0;
    uint64_t sret_va = 0;
    uint8_t rk = sl->result.kind;
    if (rk == IC_HFA3_F32 || rk == IC_HFA4_F32 || rk == IC_HFA2_F64 || rk == IC_STRUCT16) {
        sret_va = scratch_va;
        scratch_va += 16ULL;
        memset((void *)(uintptr_t)sret_va, 0, 16);
    } else if (rk == IC_STRUCTBG) {
        /* ARM64 passes >16B sret pointer in x8 (gprs[8]). */
        sret_va = gprs[8];
    }
    if (sret_va) {
        if (sl->has_this) {
            /* Win64 instance methods place `this` in rcx and hidden sret in rdx. */
            w64_put_slot(c, frame_rsp, win_slot++, gprs[gi++], 0, (Xmm128){0});
            start_k = 1;
        }
        w64_put_slot(c, frame_rsp, win_slot++, sret_va, 0, (Xmm128){0});
    }

    if (sl->nparams > start_k) {
        size_t stack_offset = 0;
        for (int k = start_k; k < sl->nparams; k++) {
            MonoIcallType arg = sl->args[k];
            uint8_t ak = arg.kind;
            if (ak == IC_F32 || ak == IC_F64) {
                Xmm128 fv = {0};
                if (fi < 8) fv = fprs[fi++];
                else mono_read_stack_arg(&fv, stack, &stack_offset, arg);
                w64_put_slot(c, frame_rsp, win_slot++, 0, 1, fv);
            } else if (ak == IC_HFA2_F32) {
                uint32_t f0, f1;
                if (fi + 2 <= 8) {
                    memcpy(&f0, &fprs[fi], 4); memcpy(&f1, &fprs[fi + 1], 4); fi += 2;
                } else {
                    fi = 8;
                    uint64_t packed;
                    mono_read_stack_arg(&packed, stack, &stack_offset, arg);
                    f0 = (uint32_t)packed; f1 = (uint32_t)(packed >> 32);
                }
                uint64_t gv = (uint64_t)f0 | ((uint64_t)f1 << 32);
                w64_put_slot(c, frame_rsp, win_slot++, gv, 0, (Xmm128){0});
            } else if (ak == IC_HFA3_F32 || ak == IC_HFA4_F32) {
                int nf = (ak == IC_HFA3_F32) ? 3 : 4;
                uint32_t fbuf[4] = {0, 0, 0, 0};
                if (fi + nf <= 8) {
                    for (int j = 0; j < nf; j++) memcpy(&fbuf[j], &fprs[fi + j], 4);
                    fi += nf;
                } else {
                    fi = 8;
                    mono_read_stack_arg(fbuf, stack, &stack_offset, arg);
                }
                uint64_t dst = scratch_va; scratch_va += 16ULL;
                memcpy((void *)(uintptr_t)dst, fbuf, 16);
                w64_put_slot(c, frame_rsp, win_slot++, dst, 0, (Xmm128){0});
            } else if (ak == IC_HFA2_F64) {
                uint64_t dbuf[2] = {0, 0};
                if (fi + 2 <= 8) {
                    memcpy(&dbuf[0], &fprs[fi], 8);
                    memcpy(&dbuf[1], &fprs[fi + 1], 8);
                    fi += 2;
                } else {
                    fi = 8;
                    mono_read_stack_arg(dbuf, stack, &stack_offset, arg);
                }
                uint64_t dst = scratch_va; scratch_va += 16ULL;
                memcpy((void *)(uintptr_t)dst, dbuf, 16);
                w64_put_slot(c, frame_rsp, win_slot++, dst, 0, (Xmm128){0});
            } else if (ak == IC_STRUCT16) {
                void *dst = (void *)(uintptr_t)scratch_va;
                int nregs = (arg.size + 7) / 8;
                if (gi + nregs <= 8) {
                    memcpy(dst, &gprs[gi], arg.size);
                    gi += nregs;
                } else {
                    gi = 8;
                    mono_read_stack_arg(dst, stack, &stack_offset, arg);
                }
                w64_put_slot(c, frame_rsp, win_slot++, scratch_va, 0, (Xmm128){0});
                scratch_va += 16;
            } else {
                uint64_t gv = 0;
                if (gi < 8) gv = gprs[gi++];
                else mono_read_stack_arg(&gv, stack, &stack_offset, arg);
                w64_put_slot(c, frame_rsp, win_slot++, gv, 0, (Xmm128){0});
            }
        }
    } else if (!sret_va) {
        c->rcx = gprs[0]; c->rdx = gprs[1]; c->r8 = gprs[2]; c->r9 = gprs[3];
        for (int i = 0; i < 4; i++) c->xmm[i] = fprs[i];
        for (int i = 4; i < 8; i++) W64(frame_rsp + 0x20ULL + (uint64_t)(i - 4) * 8ULL, gprs[i]);
    }

    push64(c, 0xDEADBEEFULL);
    rt_call(c, sl->target);

    /* Unity 2022/6 Application.get_*Path[_Injected] returns "C:/..." UTF-16;
     * strip "C:" so POSIX Mono File/Directory APIs open the real macOS path cleanly. */
    if (sl->name && strncmp(sl->name, "UnityEngine.Application::get_", 29) == 0 &&
        strstr(sl->name, "Path") != NULL) {
        if (strstr(sl->name, "Path_Injected") != NULL && gprs[0]) {
            uint64_t sw = gprs[0];
            uint64_t beg = R64(sw);
            uint32_t len = R32(sw + 8ULL);
            if (beg && len >= 3 && len < 4096) {
                uint16_t *u = (uint16_t *)(uintptr_t)beg;
                if (((u[0] == 'C' || u[0] == 'c') && u[1] == ':') && (u[2] == '/' || u[2] == '\\')) {
                    memmove(u, u + 2, (size_t)(len - 2) * sizeof(uint16_t));
                    len -= 2;
                    for (uint32_t i = 0; i < len; i++) if (u[i] == '\\') u[i] = '/';
                    W32(sw + 8ULL, len);
                }
            }
        } else if (c->rax && rk == IC_INT) {
            typedef void *(*StrNew16Fn)(void *, const uint16_t *, int32_t);
            typedef void *(*DomGetFn)(void);
            typedef uint16_t *(*StrCharsFn)(void *);
            typedef int32_t (*StrLenFn)(void *);
            StrNew16Fn snew = (StrNew16Fn)mono_sym("mono_string_new_utf16");
            DomGetFn dget = (DomGetFn)mono_sym("mono_domain_get");
            StrCharsFn schars = (StrCharsFn)mono_sym("mono_string_chars");
            StrLenFn slen = (StrLenFn)mono_sym("mono_string_length");
            void *ms = (void *)(uintptr_t)c->rax;
            if (snew && dget && schars && slen) {
                uint16_t *u = schars(ms);
                int32_t len = slen(ms);
                if (u && len >= 3 && len < 4096 &&
                    ((u[0] == 'C' || u[0] == 'c') && u[1] == ':') && (u[2] == '/' || u[2] == '\\')) {
                    uint16_t tmp[4096];
                    int32_t nlen = len - 2;
                    for (int32_t i = 0; i < nlen; i++) tmp[i] = (u[i + 2] == '\\') ? '/' : u[i + 2];
                    void *fixed = snew(dget(), tmp, nlen);
                    if (fixed) c->rax = (uint64_t)(uintptr_t)fixed;
                }
            }
        }
    }

    if (rk == IC_HFA2_F32) {
        uint32_t f0 = (uint32_t)c->rax, f1 = (uint32_t)(c->rax >> 32);
        memcpy(&out_fpr[0], &f0, 4);
        memcpy(&out_fpr[1], &f1, 4);
    } else if (rk == IC_HFA3_F32 || rk == IC_HFA4_F32) {
        int nf = (rk == IC_HFA3_F32) ? 3 : 4;
        const uint32_t *src = (const uint32_t *)(uintptr_t)sret_va;
        for (int j = 0; j < nf; j++) memcpy(&out_fpr[j], &src[j], 4);
    } else if (rk == IC_HFA2_F64) {
        const uint64_t *src = (const uint64_t *)(uintptr_t)sret_va;
        memcpy(&out_fpr[0], &src[0], 8);
        memcpy(&out_fpr[1], &src[1], 8);
    } else if (rk == IC_STRUCT16) {
        out_gpr[0] = R64(sret_va);
        out_gpr[1] = R64(sret_va + 8ULL);
    } else {
        out_gpr[0] = c->rax;
        out_gpr[1] = c->rdx;
        out_fpr[0] = c->xmm[0];
    }

    c->rcx = saved_rcx; c->rdx = saved_rdx; c->r8 = saved_r8; c->r9 = saved_r9;
    c->rax = saved_rax; c->rip = saved_rip; c->rsp = saved_rsp;
    for (int i = 0; i < 6; i++) c->xmm[i] = saved_xmm[i];
}

#if defined(__aarch64__)
extern void mono_icall_tramp_table(void);
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl _mono_icall_arm64_common\n"
    "_mono_icall_arm64_common:\n"
    "  stp x29, x30, [sp, #-16]!\n"
    "  mov x29, sp\n"
    "  sub sp, sp, #304\n"
    "  stp x0, x1, [sp, #0]\n"
    "  stp x2, x3, [sp, #16]\n"
    "  stp x4, x5, [sp, #32]\n"
    "  stp x6, x7, [sp, #48]\n"
    "  str x8, [sp, #64]\n"
    "  stp q0, q1, [sp, #80]\n"
    "  stp q2, q3, [sp, #112]\n"
    "  stp q4, q5, [sp, #144]\n"
    "  stp q6, q7, [sp, #176]\n"
    "  mov x0, x16\n"
    "  add x1, sp, #0\n"
    "  add x2, sp, #80\n"
    "  add x3, x29, #16\n"
    "  add x4, sp, #208\n"
    "  add x5, sp, #224\n"
    "  bl _mono_icall_bridge_call\n"
    "  ldp x0, x1, [sp, #208]\n"
    "  ldp q0, q1, [sp, #224]\n"
    "  ldp q2, q3, [sp, #256]\n"
    "  add sp, sp, #304\n"
    "  ldp x29, x30, [sp], #16\n"
    "  ret\n"
    ".p2align 4\n"
    ".globl _mono_icall_tramp_table\n"
    "_mono_icall_tramp_table:\n"
    ".set _ic_idx, 0\n"
    ".rept 32768\n"
    "  mov x16, #_ic_idx\n"
    "  b _mono_icall_arm64_common\n"
    "  .set _ic_idx, _ic_idx + 1\n"
    ".endr\n"
);

static const void *mono_icall_tramp_ptr(size_t slot) {
    return (const uint8_t *)(uintptr_t)mono_icall_tramp_table + slot * 8ULL;
}
#else
static uint64_t mono_icall_fallback_c(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    return 0;
}
static const void *mono_icall_tramp_ptr(size_t slot) { (void)slot; return (const void *)mono_icall_fallback_c; }
#endif

/* Win64 stack arg helpers (rsp points at return address; [rsp+0x28]=arg4, [rsp+0x30]=arg5) */
static inline uint64_t m_w64_arg4(CPU64 *c) { return R64(c->rsp + 0x28ULL); }
static inline uint64_t m_w64_arg5(CPU64 *c) { return R64(c->rsp + 0x30ULL); }
static inline uint64_t m_w64_arg6(CPU64 *c) { return R64(c->rsp + 0x38ULL); }
static inline uint64_t m_w64_arg7(CPU64 *c) { return R64(c->rsp + 0x40ULL); }

/* ---- Generic forwarder (ARM64 safely ignores unused trailing register args) ---- */
static void m_fwd_dyn(CPU64 *c, void *ud) {
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    Fn fn = (Fn)ud;
    g_mono_tls_cpu = c;
    c->rax = fn ? fn(c->rcx, c->rdx, c->r8, c->r9, m_w64_arg4(c), m_w64_arg5(c), m_w64_arg6(c), m_w64_arg7(c)) : 0;
}

static void m_ret0(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void m_ret1(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }

static void m_jit_init_version(CPU64 *c, void *ud) {
    typedef uint64_t (*Fn)(const char *, const char *);
    Fn fn = (Fn)mono_sym((const char *)ud);
    if (!fn) { c->rax = 0; return; }
    mono_sanitize_gc_params();
    g_mono_tls_cpu = c;
    const char *trace = getenv("ELF64_MONO_TRACE"); /* e.g. "M:Namespace.Class:Method" (mono --trace syntax) */
    typedef int (*TraceFn)(const char *);
    TraceFn set_trace = (trace && *trace) ? (TraceFn)mono_sym("mono_jit_set_trace_options") : NULL;
    if (set_trace && !set_trace(trace)) fprintf(stderr, "mono_bridge64: bad ELF64_MONO_TRACE\n");
    c->rax = fn((const char *)(uintptr_t)c->rcx, (const char *)(uintptr_t)c->rdx);
    mono_register_compat_icalls();
    mono_register_pinvoke_loader();
}
static void m_init_sanitize(CPU64 *c, void *ud) {
    mono_sanitize_gc_params();
    m_fwd_dyn(c, mono_sym((const char *)ud));
}

/* ---- Path-translating Mono entry points (Windows '\' -> POSIX '/') ---- */
static void m_set_dirs(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*Fn)(const char *, const char *);
    Fn fn = (Fn)mono_sym("mono_set_dirs");
    if (!fn) return;
    char d1[512], d2[512];
    const char *a1 = NULL, *a2 = NULL;
    if (g_mono_lib_dir[0] && g_mono_etc_dir[0]) {
        a1 = g_mono_lib_dir;
        a2 = g_mono_etc_dir;
    } else {
        if (c->rcx) { win32_path_to_posix((const char *)(uintptr_t)c->rcx, d1, sizeof(d1)); a1 = d1; }
        if (c->rdx) { win32_path_to_posix((const char *)(uintptr_t)c->rdx, d2, sizeof(d2)); a2 = d2; }
    }
    g_mono_tls_cpu = c;
    fn(a1, a2);
}

static size_t mono_prepend_host_bcl(char *out, size_t out_sz) {
    if (!g_mono_bcl_dir[0]) return 0;
    const char *corlib = mono_unity_corlib_dir();
    int n = snprintf(out, out_sz, "%s%s%s:%s/Facades", corlib, *corlib ? ":" : "", g_mono_bcl_dir, g_mono_bcl_dir);
    return (n > 0 && (size_t)n < out_sz) ? (size_t)n : 0;
}

static void m_set_assemblies_path(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*Fn)(const char *);
    Fn fn = (Fn)mono_sym("mono_set_assemblies_path");
    if (!fn || !c->rcx) return;
    const char *src = (const char *)(uintptr_t)c->rcx;
    char out[2048];
    size_t pos = mono_prepend_host_bcl(out, sizeof(out));
    const char *cur = src;
    while (*cur && pos + 8 < sizeof(out)) {
        const char *sep = strchr(cur, ';');
        size_t len = sep ? (size_t)(sep - cur) : strlen(cur);
        char part[512], ppart[512];
        if (len >= sizeof(part)) len = sizeof(part) - 1;
        memcpy(part, cur, len); part[len] = '\0';
        win32_path_to_posix(part, ppart, sizeof(ppart));
        if (pos > 0) out[pos++] = ':';
        size_t pl = strlen(ppart);
        if (pos + pl + 1 < sizeof(out)) { memcpy(out + pos, ppart, pl); pos += pl; }
        if (!sep) break;
        cur = sep + 1;
    }
    out[pos] = '\0';
    g_mono_tls_cpu = c;
    fn(out);
}

static void m_set_assemblies_path_null_sep(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*Fn)(const char *);
    Fn fn = (Fn)mono_sym("mono_set_assemblies_path");
    if (!fn || !c->rcx) return;
    const char *cur = (const char *)(uintptr_t)c->rcx;
    char out[2048];
    size_t pos = mono_prepend_host_bcl(out, sizeof(out));
    while (*cur && pos + 8 < sizeof(out)) {
        char ppart[512];
        win32_path_to_posix(cur, ppart, sizeof(ppart));
        if (pos > 0) out[pos++] = ':';
        size_t pl = strlen(ppart);
        if (pos + pl + 1 < sizeof(out)) { memcpy(out + pos, ppart, pl); pos += pl; }
        cur += strlen(cur) + 1;
    }
    out[pos] = '\0';
    g_mono_tls_cpu = c;
    fn(out);
}

static int g_mono_log_init = 0;
static int g_mono_log_en = 0;
static int mono_log_on(void) {
    if (!g_mono_log_init) { g_mono_log_init = 1; g_mono_log_en = (getenv("ELF64_MONO_LOG") != NULL); }
    return g_mono_log_en;
}

typedef struct { CPU64 *c; uint64_t fn; uint64_t ud; } MonoForEachCtx;
static void mono_asm_foreach_cb(void *assembly, void *ud) {
    MonoForEachCtx *ctx = (MonoForEachCtx *)ud;
    if (ctx && ctx->c && ctx->fn)
        rt_invoke_win64(ctx->c, ctx->fn, (uint64_t)(uintptr_t)assembly, ctx->ud, 0, 0, 0, 0);
}
static void m_assembly_foreach(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*Fn)(void (*)(void *, void *), void *);
    Fn fn = (Fn)mono_sym("mono_assembly_foreach");
    if (!fn || !c->rcx) return;
    MonoForEachCtx ctx = { c, c->rcx, c->rdx };
    g_mono_tls_cpu = c;
    fn(mono_asm_foreach_cb, &ctx);
}

static void m_class_from_name(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, const char *, const char *);
    Fn fn = (Fn)mono_sym("mono_class_from_name");
    if (!fn) { c->rax = 0; return; }
    const char *ns = c->rdx ? (const char *)(uintptr_t)c->rdx : "";
    const char *nm = c->r8 ? (const char *)(uintptr_t)c->r8 : "";
    g_mono_tls_cpu = c;
    uint64_t res = fn(c->rcx, ns, nm);
    if (mono_log_on()) {
        static int cnt = 0;
        if (cnt < 60 || !res) {
            if (cnt < 120) fprintf(stderr, "[mono] class_from_name(img=%p, '%s', '%s') -> %p\n",
                                   (void *)(uintptr_t)c->rcx, ns, nm, (void *)(uintptr_t)res);
            cnt++;
        }
    }
    c->rax = res;
}

static void m_domain_assembly_open(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, const char *);
    Fn fn = (Fn)mono_sym("mono_domain_assembly_open");
    if (!fn || !c->rdx) { c->rax = 0; return; }
    char pbuf[512];
    win32_path_to_posix((const char *)(uintptr_t)c->rdx, pbuf, sizeof(pbuf));
    g_mono_tls_cpu = c;
    uint64_t res = fn(c->rcx, pbuf);
    if (mono_log_on())
        fprintf(stderr, "[mono] domain_assembly_open('%s') -> %p\n", pbuf, (void *)(uintptr_t)res);
    c->rax = res;
}

typedef struct { uint64_t fn; uint64_t ud; } MonoHookCtx;
static void mono_asm_load_hook_cb(void *assembly, void *ud) {
    MonoHookCtx *ctx = (MonoHookCtx *)ud;
    if (ctx && ctx->fn)
        rt_invoke_win64(mono_current_cpu(), ctx->fn, (uint64_t)(uintptr_t)assembly, ctx->ud, 0, 0, 0, 0);
}
static void *mono_asm_preload_hook_cb(void *aname, char **assemblies_path, void *ud) {
    MonoHookCtx *ctx = (MonoHookCtx *)ud;
    if (!ctx || !ctx->fn) return NULL;
    return (void *)(uintptr_t)rt_invoke_win64(
        mono_current_cpu(), ctx->fn, (uint64_t)(uintptr_t)aname,
        (uint64_t)(uintptr_t)assemblies_path, ctx->ud, 0, 0, 0);
}
static void *mono_asm_search_hook_cb(void *aname, void *ud) {
    MonoHookCtx *ctx = (MonoHookCtx *)ud;
    if (!ctx || !ctx->fn) return NULL;
    return (void *)(uintptr_t)rt_invoke_win64(
        mono_current_cpu(), ctx->fn, (uint64_t)(uintptr_t)aname, ctx->ud, 0, 0, 0, 0);
}
static void m_install_asm_hook(CPU64 *c, void *ud) {
    const char *sym = (const char *)ud;
    if (!c->rcx) return;
    MonoHookCtx *ctx = (MonoHookCtx *)malloc(sizeof(*ctx));
    if (!ctx) return;
    ctx->fn = c->rcx;
    ctx->ud = c->rdx;
    g_mono_tls_cpu = c;
    if (strcmp(sym, "mono_install_assembly_load_hook") == 0) {
        void (*fn)(void (*)(void *, void *), void *) =
            (void (*)(void (*)(void *, void *), void *))mono_sym(sym);
        if (fn) fn(mono_asm_load_hook_cb, ctx);
        else free(ctx);
    } else if (strcmp(sym, "mono_install_assembly_search_hook") == 0) {
        void (*fn)(void *(*)(void *, void *), void *) =
            (void (*)(void *(*)(void *, void *), void *))mono_sym(sym);
        if (fn) fn(mono_asm_search_hook_cb, ctx);
        else free(ctx);
    } else {
        void (*fn)(void *(*)(void *, char **, void *), void *) =
            (void (*)(void *(*)(void *, char **, void *), void *))mono_sym(sym);
        if (fn) fn(mono_asm_preload_hook_cb, ctx);
        else free(ctx);
    }
}

static void m_set_config_dir(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*Fn)(const char *);
    Fn fn = (Fn)mono_sym("mono_set_config_dir");
    if (!fn) return;
    char pbuf[512];
    const char *arg = NULL;
    if (g_mono_etc_dir[0]) arg = g_mono_etc_dir;
    else if (c->rcx) { win32_path_to_posix((const char *)(uintptr_t)c->rcx, pbuf, sizeof(pbuf)); arg = pbuf; }
    g_mono_tls_cpu = c;
    fn(arg);
}

static void m_path_open_2(CPU64 *c, void *ud) {
    const char *sym = (const char *)ud;
    typedef uint64_t (*Fn)(const char *, uint64_t);
    Fn fn = (Fn)mono_sym(sym);
    if (!fn || !c->rcx) { c->rax = 0; return; }
    char pbuf[512];
    win32_path_to_posix((const char *)(uintptr_t)c->rcx, pbuf, sizeof(pbuf));
    g_mono_tls_cpu = c;
    uint64_t res = fn(pbuf, c->rdx);
    if (mono_log_on())
        fprintf(stderr, "[mono] %s('%s') -> %p\n", sym, pbuf, (void *)(uintptr_t)res);
    c->rax = res;
}

static void m_path_open_3(CPU64 *c, void *ud) {
    const char *sym = (const char *)ud;
    typedef uint64_t (*Fn)(const char *, uint64_t, uint64_t);
    Fn fn = (Fn)mono_sym(sym);
    if (!fn || !c->rcx) { c->rax = 0; return; }
    char pbuf[512];
    win32_path_to_posix((const char *)(uintptr_t)c->rcx, pbuf, sizeof(pbuf));
    g_mono_tls_cpu = c;
    uint64_t res = fn(pbuf, c->rdx, c->r8);
    if (mono_log_on())
        fprintf(stderr, "[mono] %s('%s') -> %p\n", sym, pbuf, (void *)(uintptr_t)res);
    c->rax = res;
}

static void m_assembly_load_from(CPU64 *c, void *ud) {
    typedef uint64_t (*Fn)(uint64_t, const char *, uint64_t, uint64_t);
    Fn fn = (Fn)mono_sym((const char *)ud);
    if (!fn) { c->rax = 0; return; }
    char pbuf[512];
    const char *p = NULL;
    if (c->rdx) { win32_path_to_posix((const char *)(uintptr_t)c->rdx, pbuf, sizeof(pbuf)); p = pbuf; }
    g_mono_tls_cpu = c;
    c->rax = fn(c->rcx, p, c->r8, c->r9);
}

static void m_image_open_from_data_with_name(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, const char *);
    Fn fn = (Fn)mono_sym("mono_image_open_from_data_with_name");
    if (!fn) { c->rax = 0; return; }
    uint64_t refonly = m_w64_arg4(c);
    uint64_t name_va = m_w64_arg5(c);
    char pbuf[512];
    const char *p = NULL;
    if (name_va) { win32_path_to_posix((const char *)(uintptr_t)name_va, pbuf, sizeof(pbuf)); p = pbuf; }
    g_mono_tls_cpu = c;
    c->rax = fn(c->rcx, c->rdx, c->r8, c->r9, refonly, p);
}

static void m_error_init_ptr(void *err) {
    if (!err) return;
    typedef void (*ErrInitFn)(void *);
    ErrInitFn fn = (ErrInitFn)mono_sym("mono_error_init");
    if (fn) fn(err);
    else memset(err, 0, 128);
}

static void m_unity_class_get_checked(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, uint64_t);
    Fn fn = (Fn)mono_sym("mono_class_get");
    m_error_init_ptr((void *)(uintptr_t)c->r8);
    g_mono_tls_cpu = c;
    c->rax = fn ? fn(c->rcx, c->rdx) : 0;
}

static void m_unity_field_from_token_checked(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t);
    Fn fn = (Fn)mono_sym("mono_field_from_token");
    m_error_init_ptr((void *)(uintptr_t)m_w64_arg4(c));
    g_mono_tls_cpu = c;
    c->rax = fn ? fn(c->rcx, c->rdx, c->r8, c->r9) : 0;
}

static void m_unity_get_method_checked(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t);
    Fn fn = (Fn)mono_sym("mono_get_method");
    /* Signature: (MonoImage *image, uint32_t token, MonoClass *klass, MonoGenericContext *ctx, MonoError *err) */
    m_error_init_ptr((void *)(uintptr_t)m_w64_arg4(c));
    g_mono_tls_cpu = c;
    c->rax = fn ? fn(c->rcx, c->rdx, c->r8) : 0;
}

static void m_config_parse(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*Fn)(const char *);
    Fn fn = (Fn)mono_sym("mono_config_parse");
    if (!fn) return;
    char pbuf[512];
    const char *arg = NULL;
    if (!g_mono_etc_dir[0] && c->rcx) {
        win32_path_to_posix((const char *)(uintptr_t)c->rcx, pbuf, sizeof(pbuf));
        arg = pbuf;
    }
    g_mono_tls_cpu = c;
    fn(arg);
}

static void m_unity_domain_set_config(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*Fn)(uint64_t, const char *, const char *);
    Fn fn = (Fn)mono_sym("mono_domain_set_config");
    if (!fn) return;
    char bdir[512], cfile[512];
    const char *a1 = NULL, *a2 = NULL;
    if (c->rdx) { win32_path_to_posix((const char *)(uintptr_t)c->rdx, bdir, sizeof(bdir)); a1 = bdir; }
    if (c->r8)  { win32_path_to_posix((const char *)(uintptr_t)c->r8, cfile, sizeof(cfile)); a2 = cfile; }
    g_mono_tls_cpu = c;
    fn(c->rcx, a1, a2);
}

static void m_add_internal_call(CPU64 *c, void *ud) {
    (void)ud;
    typedef void (*AddFn)(const char *, const void *);
    AddFn fn = (AddFn)mono_sym("mono_add_internal_call");
    const char *name = (const char *)(uintptr_t)c->rcx;
    uint64_t guest_fn = c->rdx;
    if (!fn || !name || !guest_fn) return;
    mono_register_compat_icalls();
    if (rt_is_lifted_code(guest_fn)) {
        pthread_mutex_lock(&g_mono_mu);
        if (g_mono_icall_count < MONO_MAX_ICALLS) {
            size_t slot = g_mono_icall_count++;
            g_mono_icalls[slot].target = guest_fn;
            g_mono_icalls[slot].name = strdup(name);
            g_mono_icalls[slot].sig_checked = 0;
            g_mono_icalls[slot].nparams = 0;
            g_mono_icalls[slot].result.kind = IC_INT;
            pthread_mutex_unlock(&g_mono_mu);
            fn(name, mono_icall_tramp_ptr(slot));
            return;
        }
        pthread_mutex_unlock(&g_mono_mu);
        fprintf(stderr, "[mono] ERROR: internal call table full (%zu) for %s\n", g_mono_icall_count, name);
        return;
    }
    fn(name, (const void *)(uintptr_t)guest_fn);
}

/* ---- Unity-specific Mono fork adapters ---- */
#define MONO_UD_CAP 131072
typedef struct { uint64_t klass; uint64_t data; } MonoUdEnt;
static MonoUdEnt g_mono_ud[MONO_UD_CAP];

uint64_t rt_mono_class_get_userdata(uint64_t klass) {
    uint64_t out = 0;
    if (klass) {
        pthread_mutex_lock(&g_mono_mu);
        uint32_t h = (uint32_t)((klass >> 4) ^ (klass >> 18)) & (MONO_UD_CAP - 1);
        for (uint32_t i = 0; i < MONO_UD_CAP; i++) {
            uint32_t idx = (h + i) & (MONO_UD_CAP - 1);
            if (g_mono_ud[idx].klass == klass) { out = g_mono_ud[idx].data; break; }
            if (g_mono_ud[idx].klass == 0) break;
        }
        pthread_mutex_unlock(&g_mono_mu);
    }
    return out;
}

static void m_class_set_userdata(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) return;
    pthread_mutex_lock(&g_mono_mu);
    uint32_t h = (uint32_t)((c->rcx >> 4) ^ (c->rcx >> 18)) & (MONO_UD_CAP - 1);
    for (uint32_t i = 0; i < MONO_UD_CAP; i++) {
        uint32_t idx = (h + i) & (MONO_UD_CAP - 1);
        if (g_mono_ud[idx].klass == c->rcx || g_mono_ud[idx].klass == 0) {
            g_mono_ud[idx].klass = c->rcx;
            g_mono_ud[idx].data = c->rdx;
            pthread_mutex_unlock(&g_mono_mu);
            return;
        }
    }
    static int s_ud_full_warned = 0;
    if (!s_ud_full_warned) {
        s_ud_full_warned = 1;
        fprintf(stderr, "mono_bridge64: class userdata table full (%u entries)\n", (unsigned)MONO_UD_CAP);
    }
    pthread_mutex_unlock(&g_mono_mu);
}

static void m_class_get_userdata(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = rt_mono_class_get_userdata(c->rcx);
}

static void m_unity_const_16(CPU64 *c, void *ud)   { (void)ud; c->rax = 16; }
static void m_unity_const_24(CPU64 *c, void *ud)   { (void)ud; c->rax = 24; }
static void m_unity_const_32(CPU64 *c, void *ud)   { (void)ud; c->rax = 32; }
static void m_unity_const_4096(CPU64 *c, void *ud) { (void)ud; c->rax = 4096; }

static void m_unity_class_is_abstract(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint32_t (*Fn)(uint64_t);
    Fn fn = (Fn)mono_sym("mono_class_get_flags");
    c->rax = (fn && c->rcx && (fn(c->rcx) & 0x80U)) ? 1 : 0;
}
static void m_unity_class_is_interface(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint32_t (*Fn)(uint64_t);
    Fn fn = (Fn)mono_sym("mono_class_get_flags");
    c->rax = (fn && c->rcx && (fn(c->rcx) & 0x20U)) ? 1 : 0;
}
static void m_unity_class_field_is_literal(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint32_t (*Fn)(uint64_t);
    Fn fn = (Fn)mono_sym("mono_field_get_flags");
    c->rax = (fn && c->rcx && (fn(c->rcx) & 0x40U)) ? 1 : 0;
}
static void m_unity_string_empty(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*DomFn)(void);
    typedef uint64_t (*EmpFn)(uint64_t);
    DomFn d = (DomFn)mono_sym("mono_domain_get");
    EmpFn e = (EmpFn)mono_sym("mono_string_empty");
    c->rax = (d && e) ? e(d()) : 0;
}
static void m_unity_array_new_2d(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uintptr_t *, intptr_t *);
    Fn fn = (Fn)mono_sym("mono_array_new_full");
    uintptr_t lens[2] = { (uintptr_t)c->r8, (uintptr_t)c->r9 };
    c->rax = fn ? fn(c->rcx, c->rdx, lens, NULL) : 0;
}
static void m_unity_array_new_3d(CPU64 *c, void *ud) {
    (void)ud;
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uintptr_t *, intptr_t *);
    Fn fn = (Fn)mono_sym("mono_array_new_full");
    uintptr_t lens[3] = { (uintptr_t)c->r8, (uintptr_t)c->r9, (uintptr_t)m_w64_arg4(c) };
    c->rax = fn ? fn(c->rcx, c->rdx, lens, NULL) : 0;
}
/* shortcut: walks live Mono heap via mono_gc_walk_heap instead of exact static/root tracing; tighten to field tracing once SGen write barriers and GC collection are enabled */
typedef int (*MonoIsSubclassFn)(void *, void *, int);
typedef struct {
    void             *filter;
    MonoIsSubclassFn  is_sub;
    uint64_t          cb;
    uint64_t          ud;
    void            **items;
    size_t            count;
    size_t            cap;
} MonoLivenessState;

static void liveness_push(MonoLivenessState *st, void *obj) {
    if (st->count == st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 1024;
        void **ni = (void **)realloc(st->items, ncap * sizeof(void *));
        if (!ni) return;
        st->items = ni;
        st->cap = ncap;
    }
    st->items[st->count++] = obj;
}
static void liveness_flush(CPU64 *c, MonoLivenessState *st) {
    if (!st->cb || st->count == 0) { st->count = 0; return; }
    for (size_t i = 0; i < st->count; i += 64) {
        size_t n = st->count - i;
        if (n > 64) n = 64;
        rt_invoke_win64(c, st->cb, (uint64_t)(uintptr_t)(st->items + i), (uint64_t)n, st->ud, 0, 0, 0);
    }
    st->count = 0;
}
static int liveness_heap_cb(void *obj, void *klass, uintptr_t size, uintptr_t num,
                            void **refs, uintptr_t *offsets, void *data) {
    (void)size; (void)num; (void)refs; (void)offsets;
    MonoLivenessState *st = (MonoLivenessState *)data;
    if (!obj || !klass) return 0;
    if (!st->filter || (st->is_sub && st->is_sub(klass, st->filter, 0))) liveness_push(st, obj);
    return 0;
}
static void m_unity_liveness_alloc(CPU64 *c, void *ud) {
    (void)ud;
    MonoLivenessState *st = (MonoLivenessState *)calloc(1, sizeof(MonoLivenessState));
    if (st) {
        st->filter = (void *)(uintptr_t)c->rcx;
        st->is_sub = (MonoIsSubclassFn)mono_sym("mono_class_is_subclass_of");
        st->cb = c->r8;
        st->ud = c->r9;
    }
    c->rax = (uint64_t)(uintptr_t)st;
}
static void m_unity_liveness_from_root(CPU64 *c, void *ud) {
    (void)ud;
    void *obj = (void *)(uintptr_t)c->rcx;
    MonoLivenessState *st = (MonoLivenessState *)(uintptr_t)c->rdx;
    if (!obj || !st || !st->cb) return;
    typedef void *(*GetClassFn)(void *);
    GetClassFn get_cls = (GetClassFn)mono_sym("mono_object_get_class");
    void *klass = get_cls ? get_cls(obj) : NULL;
    if (klass && (!st->filter || (st->is_sub && st->is_sub(klass, st->filter, 0)))) {
        liveness_push(st, obj);
        liveness_flush(c, st);
    }
}
static void m_unity_liveness_from_statics(CPU64 *c, void *ud) {
    (void)ud;
    MonoLivenessState *st = (MonoLivenessState *)(uintptr_t)c->rcx;
    if (!st || !st->cb) return;
    typedef int (*WalkFn)(int, int (*)(void *, void *, uintptr_t, uintptr_t, void **, uintptr_t *, void *), void *);
    WalkFn walk = (WalkFn)mono_sym("mono_gc_walk_heap");
    if (walk) walk(0, liveness_heap_cb, st);
    liveness_flush(c, st);
}
static void m_unity_liveness_free(CPU64 *c, void *ud) {
    (void)ud;
    MonoLivenessState *st = (MonoLivenessState *)(uintptr_t)c->rcx;
    if (st) { free(st->items); free(st); }
}
static void m_unity_method_is_generic(CPU64 *c, void *ud) {
    (void)ud;
    void *m = (void *)(uintptr_t)c->rcx;
    if (!m) { c->rax = 0; return; }
    typedef void *(*fn_t)(void *);
    fn_t fn = (fn_t)mono_sym("mono_method_get_generic_container");
    c->rax = (fn && fn(m) != NULL) ? 1 : 0;
}
static void m_unity_method_is_inflated(CPU64 *c, void *ud) {
    (void)ud;
    void *m = (void *)(uintptr_t)c->rcx;
    if (!m) { c->rax = 0; return; }
    typedef void *(*fn_t)(void *);
    fn_t fn = (fn_t)mono_sym("mono_method_get_context");
    c->rax = (fn && fn(m) != NULL) ? 1 : 0;
}
static void m_unity_reflection_method_get_method(CPU64 *c, void *ud) {
    (void)ud;
    void *rm = (void *)(uintptr_t)c->rcx;
    if (!rm) { c->rax = 0; return; }
    /* MonoReflectionMethod (RuntimeMethodInfo) stores MonoMethod* in field "mhandle" (offset 16 in Mono 6.x). */
    typedef void *(*get_cls_t)(void *);
    typedef void *(*get_fld_t)(void *, const char *);
    typedef uint32_t (*get_off_t)(void *);
    get_cls_t get_cls = (get_cls_t)mono_sym("mono_object_get_class");
    get_fld_t get_fld = (get_fld_t)mono_sym("mono_class_get_field_from_name");
    get_off_t get_off = (get_off_t)mono_sym("mono_field_get_offset");
    uint32_t off = 16;
    if (get_cls && get_fld && get_off) {
        void *cls = get_cls(rm);
        void *fld = cls ? get_fld(cls, "mhandle") : NULL;
        if (fld) off = get_off(fld);
    }
    void *m = NULL;
    memcpy(&m, (const char *)rm + off, sizeof(m));
    c->rax = (uint64_t)(uintptr_t)m;
}

/* Unity 6 fast-path dereferences GC handles with bit 0 == 0 as MonoObject**,
 * whereas upstream Mono 6.14 SGen shifts handles left by 1 (bit 0 always 0).
 * ORing bit 0 = 1 routes Unity C++ through mono_gchandle_get_target_v2 while
 * our GCHandle::GetTarget icall override strips bit 0 for C# UnmarshalUnityObject.
 * Pin strong handles so SGen never moves objects referenced by Unity C++. */
static void m_gchandle_new_v2(CPU64 *c, void *ud) {
    const char *sym = (const char *)ud;
    void *raw = mono_sym(sym);
    if (!raw) { c->rax = 0; return; }
    g_mono_tls_cpu = c;
    int is_v2 = (strstr(sym, "_v2") != NULL);
    int pin = (strcmp(sym, "mono_gchandle_new_v2") == 0 || strcmp(sym, "mono_gchandle_new") == 0);
    uint64_t flag = pin ? 1ULL : c->rdx;
    uint64_t h = is_v2
        ? ((uint64_t (*)(uint64_t, uint64_t))raw)(c->rcx, flag)
        : (uint64_t)((uint32_t (*)(uint64_t, uint64_t))raw)(c->rcx, flag);
    c->rax = h ? (h | 1ULL) : 0ULL;
}
static void m_gchandle_get_target_v2(CPU64 *c, void *ud) {
    const char *sym = (const char *)ud;
    void *raw = mono_sym(sym);
    if (!raw || !c->rcx) { c->rax = 0; return; }
    g_mono_tls_cpu = c;
    if (strstr(sym, "_v2")) c->rax = ((uint64_t (*)(uint64_t))raw)(c->rcx & ~1ULL);
    else c->rax = ((uint64_t (*)(uint32_t))raw)((uint32_t)(c->rcx & ~1ULL));
}
static void m_gchandle_free_v2(CPU64 *c, void *ud) {
    const char *sym = (const char *)ud;
    void *raw = mono_sym(sym);
    if (!raw || !c->rcx) return;
    g_mono_tls_cpu = c;
    if (strstr(sym, "_v2")) ((void (*)(uint64_t))raw)(c->rcx & ~1ULL);
    else ((void (*)(uint32_t))raw)((uint32_t)(c->rcx & ~1ULL));
}

/* Mono 6.x MonoClass layout (verified against libmonosgen-2.0.dylib):
 * +0x1b: uint8_t class_kind (1=DEF, 2=GTD, 3=GINST, 4=GPARAM, 5=ARRAY, 6=POINTER)
 * +0x20: uint16_t flags bitfield (bit 4 = blittable)
 * +0xe0: MonoGenericClass* generic_class (when class_kind == 3), whose [0] is container_class. */
static void m_class_is_generic(CPU64 *c, void *ud) {
    (void)ud;
    const uint8_t *k = (const uint8_t *)(uintptr_t)c->rcx;
    c->rax = (k && k[0x1b] == 2) ? 1ULL : 0ULL;
}
static void m_class_is_inflated(CPU64 *c, void *ud) {
    (void)ud;
    const uint8_t *k = (const uint8_t *)(uintptr_t)c->rcx;
    c->rax = (k && k[0x1b] == 3) ? 1ULL : 0ULL;
}
static void m_class_is_blittable(CPU64 *c, void *ud) {
    (void)ud;
    void *k = (void *)(uintptr_t)c->rcx;
    if (!k) { c->rax = 0; return; }
    typedef int (*InitFn)(void *);
    InitFn init_fn = (InitFn)mono_sym("mono_class_init");
    if (init_fn) { g_mono_tls_cpu = c; init_fn(k); }
    uint16_t bits = 0;
    memcpy(&bits, (const uint8_t *)k + 0x20, sizeof(bits));
    c->rax = (bits & 0x10U) ? 1ULL : 0ULL;
}
static void m_unity_class_get_gtd(CPU64 *c, void *ud) {
    (void)ud;
    const uint8_t *k = (const uint8_t *)(uintptr_t)c->rcx;
    if (!k) { c->rax = 0; return; }
    if (k[0x1b] == 2) { c->rax = (uint64_t)(uintptr_t)k; return; }
    if (k[0x1b] == 3) {
        void *gcls = NULL;
        memcpy(&gcls, k + 0xe0, sizeof(gcls));
        void *ccls = NULL;
        if (gcls) memcpy(&ccls, gcls, sizeof(ccls));
        c->rax = (uint64_t)(uintptr_t)ccls;
        return;
    }
    c->rax = 0;
}
static void m_unity_class_is_open(CPU64 *c, void *ud) {
    (void)ud;
    const uint8_t *k = (const uint8_t *)(uintptr_t)c->rcx;
    c->rax = (k && (k[0x1b] == 2 || k[0x1b] == 4)) ? 1ULL : 0ULL;
}
static void m_unity_type_is_pointer(CPU64 *c, void *ud) {
    (void)ud;
    typedef int (*Fn)(void *);
    Fn fn = (Fn)mono_sym("mono_type_get_type");
    c->rax = (fn && c->rcx && fn((void *)(uintptr_t)c->rcx) == 0x0F) ? 1ULL : 0ULL;
}
static void m_type_get_attrs(CPU64 *c, void *ud) {
    (void)ud;
    /* In Mono 6.14 MonoType, attrs occupies the low 16 bits at +0x8 (type byte is +0xa). */
    c->rax = c->rcx ? (uint64_t)*(const uint16_t *)(uintptr_t)(c->rcx + 8ULL) : 0ULL;
}
static void m_unity_type_is_static(CPU64 *c, void *ud) {
    m_type_get_attrs(c, ud);
    c->rax = (c->rax & 0x0010ULL) ? 1ULL : 0ULL;
}
static void m_custom_attrs_get_attrs(CPU64 *c, void *ud) {
    (void)ud;
    typedef void *(*ConstructFn)(void *);
    typedef void *(*DomFn)(void);
    typedef void *(*ArrNewFn)(void *, void *, uintptr_t);
    typedef uintptr_t (*ArrLenFn)(void *);
    typedef void *(*ObjClsFn)(void *);
    typedef int (*AssignFn)(void *, void *);
    ConstructFn cfn = (ConstructFn)mono_sym("mono_custom_attrs_construct");
    if (!cfn || !c->rcx) { c->rax = 0; return; }
    g_mono_tls_cpu = c;
    void *all = cfn((void *)(uintptr_t)c->rcx);
    void *filter = (void *)(uintptr_t)c->rdx;
    if (!all || !filter) { c->rax = (uint64_t)(uintptr_t)all; return; }
    DomFn get_dom = (DomFn)mono_sym("mono_domain_get");
    ArrNewFn arr_new = (ArrNewFn)mono_sym("mono_array_new");
    ArrLenFn arr_len = (ArrLenFn)mono_sym("mono_array_length");
    ObjClsFn obj_cls = (ObjClsFn)mono_sym("mono_object_get_class");
    AssignFn is_assign = (AssignFn)mono_sym("mono_class_is_assignable_from");
    if (!get_dom || !arr_new || !arr_len || !obj_cls || !is_assign) {
        c->rax = (uint64_t)(uintptr_t)all;
        return;
    }
    uintptr_t n = arr_len(all);
    void **elems = (void **)((uint8_t *)all + 32);
    uintptr_t match = 0;
    for (uintptr_t i = 0; i < n; i++) {
        if (elems[i] && is_assign(filter, obj_cls(elems[i]))) match++;
    }
    void *out = arr_new(get_dom(), filter, match);
    if (out && match > 0) {
        void **dst = (void **)((uint8_t *)out + 32);
        uintptr_t k = 0;
        for (uintptr_t i = 0; i < n; i++) {
            if (elems[i] && is_assign(filter, obj_cls(elems[i]))) dst[k++] = elems[i];
        }
    }
    c->rax = (uint64_t)(uintptr_t)out;
}

static void m_assembly_name_parse(CPU64 *c, void *ud) {
    (void)ud;
    typedef void *(*NewFn)(const char *);
    typedef void (*FreeFn)(void *);
    NewFn an_new = (NewFn)mono_sym("mono_assembly_name_new");
    FreeFn m_free = (FreeFn)mono_sym("mono_free");
    if (!an_new || !c->rcx || !c->rdx) { c->rax = 0; return; }
    g_mono_tls_cpu = c;
    void *tmp = an_new((const char *)(uintptr_t)c->rcx);
    if (!tmp) { c->rax = 0; return; }
    memcpy((void *)(uintptr_t)c->rdx, tmp, 0x50); /* sizeof(MonoAssemblyName) == 80 */
    if (m_free) m_free(tmp);
    c->rax = 1;
}

static void m_alias(CPU64 *c, void *ud) {
    void *sym = mono_sym((const char *)ud);
    m_fwd_dyn(c, sym);
}

/* Dynamic lookup fallback for any upstream mono_* symbol exported by libmonosgen-2.0.dylib. */
RTShimFn mono_bridge_find_shim(const char *name, void **out_userdata) {
    if (!name || strncmp(name, "mono_", 5) != 0) return NULL;
    void *sym = mono_sym(name);
    if (sym) {
        if (out_userdata) *out_userdata = sym;
        return m_fwd_dyn;
    }
    return NULL;
}

void rt_register_mono_bridge64(void) {
    #define REG(nm, fn, ud) rt_register_shim(nm, fn, (void *)(ud))
    #define ALIAS(nm, target) rt_register_shim(nm, m_alias, (void *)(target))

    /* Path-translating core entry points */
    REG("mono_init", m_init_sanitize, "mono_init");
    REG("mono_init_from_assembly", m_init_sanitize, "mono_init_from_assembly");
    REG("mono_init_version", m_init_sanitize, "mono_init_version");
    REG("mono_jit_init", m_jit_init_version, "mono_jit_init");
    REG("mono_jit_init_version", m_jit_init_version, "mono_jit_init_version");
    REG("mono_jit_init_version_for_test_only", m_jit_init_version, "mono_jit_init_version_for_test_only");
    REG("mono_set_dirs", m_set_dirs, NULL);
    REG("mono_set_config_dir", m_set_config_dir, NULL);
    REG("mono_set_assemblies_path", m_set_assemblies_path, NULL);
    REG("mono_set_assemblies_path_null_separated", m_set_assemblies_path_null_sep, NULL);
    REG("mono_domain_assembly_open", m_domain_assembly_open, NULL);
    REG("mono_assembly_open", m_path_open_2, "mono_assembly_open");
    REG("mono_assembly_open_full", m_path_open_3, "mono_assembly_open_full");
    REG("mono_image_open", m_path_open_2, "mono_image_open");
    REG("mono_image_open_full", m_path_open_3, "mono_image_open_full");
    REG("mono_assembly_load_from", m_assembly_load_from, "mono_assembly_load_from");
    REG("mono_assembly_load_from_full", m_assembly_load_from, "mono_assembly_load_from_full");
    REG("mono_assembly_foreach", m_assembly_foreach, NULL);
    REG("mono_install_assembly_preload_hook", m_install_asm_hook, "mono_install_assembly_preload_hook");
    REG("mono_install_assembly_load_hook", m_install_asm_hook, "mono_install_assembly_load_hook");
    REG("mono_install_assembly_search_hook", m_install_asm_hook, "mono_install_assembly_search_hook");
    REG("mono_install_assembly_refonly_preload_hook", m_install_asm_hook, "mono_install_assembly_refonly_preload_hook");
    REG("mono_class_from_name", m_class_from_name, NULL);
    REG("mono_image_open_from_data_with_name", m_image_open_from_data_with_name, NULL);
    REG("mono_config_parse", m_config_parse, NULL);
    REG("mono_unity_domain_set_config", m_unity_domain_set_config, NULL);
    REG("mono_add_internal_call", m_add_internal_call, NULL);

    /* Unity-fork Mono aliases & adapters (do not overwrite GLib g_free registered by cairo_pango64) */
    ALIAS("mono_unity_g_free", "mono_free");
    REG("unity_mono_method_is_generic", m_unity_method_is_generic, NULL);
    REG("unity_mono_method_is_inflated", m_unity_method_is_inflated, NULL);
    REG("unity_mono_reflection_method_get_method", m_unity_reflection_method_get_method, NULL);
    /* shortcut: skip Unity jit cleanup under SGen because mono_jit_cleanup forces a full major GC over unbarriered C++ writes */
    REG("mono_unity_jit_cleanup", m_ret0, NULL);
    ALIAS("mono_unity_class_get", "mono_class_get");
    REG("mono_unity_class_get_checked", m_unity_class_get_checked, NULL);
    ALIAS("mono_unity_class_get_data_size", "mono_class_data_size");
    ALIAS("mono_unity_class_try_get_vtable", "mono_class_vtable");
    ALIAS("mono_unity_vtable_get_static_field_data", "mono_vtable_get_static_field_data");
    ALIAS("mono_unity_custom_attrs_construct", "mono_custom_attrs_construct");
    REG("mono_unity_field_from_token_checked", m_unity_field_from_token_checked, NULL);
    REG("mono_unity_get_method_checked", m_unity_get_method_checked, NULL);
    REG("mono_class_is_blittable", m_class_is_blittable, NULL);
    REG("mono_assembly_name_parse", m_assembly_name_parse, NULL);

    REG("mono_class_get_userdata", m_class_get_userdata, NULL);
    REG("mono_class_set_userdata", m_class_set_userdata, NULL);
    REG("mono_class_get_userdata_offset", m_ret0, NULL);
    REG("mono_unity_object_header_size", m_unity_const_16, NULL);
    REG("mono_unity_offset_of_array_bounds_in_array_object_header", m_unity_const_16, NULL);
    REG("mono_unity_offset_of_array_length_in_array_object_header", m_unity_const_24, NULL);
    REG("mono_unity_array_object_header_size", m_unity_const_32, NULL);
    REG("mono_unity_allocation_granularity", m_unity_const_4096, NULL);
    REG("mono_unity_class_is_abstract", m_unity_class_is_abstract, NULL);
    REG("mono_unity_class_is_interface", m_unity_class_is_interface, NULL);
    REG("mono_unity_class_is_inited", m_ret1, NULL);
    REG("mono_unity_class_has_failure", m_ret0, NULL);
    REG("mono_unity_class_field_is_literal", m_unity_class_field_is_literal, NULL);
    REG("mono_unity_string_empty_wrapper", m_unity_string_empty, NULL);
    REG("mono_unity_array_new_2d", m_unity_array_new_2d, NULL);
    REG("mono_unity_array_new_3d", m_unity_array_new_3d, NULL);
    REG("mono_unity_liveness_allocate_struct", m_unity_liveness_alloc, NULL);
    REG("mono_unity_liveness_free_struct", m_unity_liveness_free, NULL);
    REG("mono_unity_liveness_calculation_from_root", m_unity_liveness_from_root, NULL);
    REG("mono_unity_liveness_calculation_from_statics", m_unity_liveness_from_statics, NULL);
    REG("mono_unity_liveness_finalize", m_ret0, NULL);

    /* Safe no-op / status stubs for Unity-specific diagnostics & incremental GC hooks */
    REG("mono_unity_set_vprintf_func", m_ret0, NULL);
    REG("mono_unity_install_memory_callbacks", m_ret0, NULL);
    REG("mono_unity_install_unitytls_interface", m_ret0, NULL);
    REG("mono_unity_set_data_dir", m_ret0, NULL);
    REG("mono_unity_set_embeddinghostname", m_ret0, NULL);
    REG("mono_unity_runtime_set_main_args", m_ret0, NULL);
    REG("mono_unity_gc_disable", m_ret0, NULL);
    REG("mono_unity_gc_enable", m_ret0, NULL);
    REG("mono_unity_gc_set_mode", m_ret0, NULL);
    REG("mono_unity_start_gc_world", m_ret0, NULL);
    REG("mono_unity_stop_gc_world", m_ret0, NULL);
    REG("mono_unity_gc_handles_foreach_get_target", m_ret0, NULL);
    REG("mono_unity_gc_heap_foreach", m_ret0, NULL);
    REG("mono_unity_heap_validation_from_statics", m_ret0, NULL);
    REG("mono_unity_lock_dynamic_function_access_tables64", m_ret0, NULL);
    REG("mono_unity_unlock_dynamic_function_access_tables64", m_ret0, NULL);
    REG("mono_unity_class_for_each", m_ret0, NULL);
    REG("mono_unity_class_is_open_constructed_type", m_unity_class_is_open, NULL);
    REG("mono_unity_class_get_generic_type_definition", m_unity_class_get_gtd, NULL);
    REG("mono_unity_error_convert_to_exception", m_ret0, NULL);
    REG("mono_unity_loader_get_last_error_and_error_prepare_exception", m_ret0, NULL);
    REG("mono_unity_managed_callstack", m_ret0, NULL);
    REG("mono_unity_type_get_name_full_chunked", m_ret0, NULL);
    REG("mono_unity_type_is_pointer_type", m_unity_type_is_pointer, NULL);
    REG("mono_type_get_attrs", m_type_get_attrs, NULL);
    REG("mono_unity_type_is_static", m_unity_type_is_static, NULL);
    REG("mono_unity_assembly_mempool_chunk_foreach", m_ret0, NULL);
    REG("mono_unity_domain_mempool_chunk_foreach", m_ret0, NULL);
    REG("mono_unity_image_set_mempool_chunk_foreach", m_ret0, NULL);
    REG("mono_unity_root_domain_mempool_chunk_foreach", m_ret0, NULL);
    REG("mono_class_is_generic", m_class_is_generic, NULL);
    REG("mono_class_is_inflated", m_class_is_inflated, NULL);
    /* shortcut: skip Unity C++ explicit mono_gc_collect under SGen to avoid walking unbarriered C++ writes, upgrade with full write-barrier shim */
    REG("mono_gc_collect", m_ret0, NULL);
    REG("mono_gc_collect_a_little", m_ret0, NULL);
    REG("mono_gc_is_incremental", m_ret0, NULL);
    REG("mono_gc_set_incremental", m_ret0, NULL);
    REG("mono_gc_get_max_time_slice_ns", m_ret0, NULL);
    REG("mono_gc_set_max_time_slice_ns", m_ret0, NULL);
    REG("mono_gc_start_incremental_collection", m_ret0, NULL);
    REG("mono_gc_set_heap_validate_frequency", m_ret0, NULL);
    REG("mono_gc_set_heap_verifier_callback", m_ret0, NULL);
    REG("mono_gchandle_new", m_gchandle_new_v2, "mono_gchandle_new");
    REG("mono_gchandle_new_weakref", m_gchandle_new_v2, "mono_gchandle_new_weakref");
    REG("mono_gchandle_get_target", m_gchandle_get_target_v2, "mono_gchandle_get_target");
    REG("mono_gchandle_free", m_gchandle_free_v2, "mono_gchandle_free");
    REG("mono_gchandle_new_v2", m_gchandle_new_v2, "mono_gchandle_new_v2");
    REG("mono_gchandle_new_weakref_v2", m_gchandle_new_v2, "mono_gchandle_new_weakref_v2");
    REG("mono_gchandle_get_target_v2", m_gchandle_get_target_v2, "mono_gchandle_get_target_v2");
    REG("mono_gchandle_free_v2", m_gchandle_free_v2, "mono_gchandle_free_v2");
    REG("mono_gchandle_is_in_domain_v2", m_ret1, NULL);
    REG("mono_set_find_plugin_callback", m_ret0, NULL);
    REG("mono_dl_fallback_register", m_ret0, NULL);
    REG("mono_dl_fallback_unregister", m_ret0, NULL);
    REG("mono_thread_has_sufficient_execution_stack", m_ret1, NULL);
    REG("mono_thread_pool_cleanup", m_ret0, NULL);
    REG("mono_thread_pop_appdomain_ref", m_ret0, NULL);
    REG("mono_thread_push_appdomain_ref", m_ret0, NULL);
    REG("mono_thread_suspend_all_other_threads", m_ret0, NULL);
    REG("mono_threads_set_shutting_down", m_ret0, NULL);
    REG("mono_runtime_unhandled_exception_policy_set", m_ret0, NULL);
    REG("mono_verifier_set_mode", m_ret0, NULL);
    REG("mono_debug_lookup_source_location_by_il", m_ret0, NULL);
    REG("mono_custom_attrs_get_attrs", m_custom_attrs_get_attrs, NULL);
    REG("mono_profiler_create", m_ret0, NULL);
    REG("mono_profiler_install", m_ret0, NULL);
    REG("mono_profiler_install_gc", m_ret0, NULL);
    REG("mono_profiler_load", m_ret0, NULL);
    REG("mono_profiler_set_events", m_ret0, NULL);
    REG("mono_profiler_enable_coverage", m_ret0, NULL);
    REG("mono_profiler_get_coverage_data", m_ret0, NULL);
    REG("mono_profiler_set_coverage_filter_callback", m_ret0, NULL);
    REG("mono_profiler_get_all_coverage_data", m_ret0, NULL);
    REG("mono_profiler_reset_all_coverage", m_ret0, NULL);
    REG("mono_profiler_reset_coverage", m_ret0, NULL);
    REG("mono_trace_set_log_handler", m_ret0, NULL);

    #undef REG
    #undef ALIAS
}
#endif
