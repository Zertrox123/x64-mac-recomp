#import <Cocoa/Cocoa.h>
#import <Foundation/Foundation.h>

#include "win32_common.h"
#include "win64_abi.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Native macOS 64-bit Win32 Registry (.plist), NSAlert MessageBox, and NSMenu ---- */

#define REG64_HKEY_BASE  0x71000000ULL
#define REG64_MAX_HKEYS  256
#define MENU64_BASE      0x72000000ULL
#define MENU64_MAX       64
#define MENU64_MAX_ITMS  64

#define ERROR_SUCCESS_W         0U
#define ERROR_FILE_NOT_FOUND_W  2U
#define ERROR_INVALID_HANDLE_W  6U
#define ERROR_MORE_DATA_W       234U
#define ERROR_NO_MORE_ITEMS_W   259U

#define REG_SZ_W         1U
#define REG_EXPAND_SZ_W  2U
#define REG_BINARY_W     3U
#define REG_DWORD_W      4U
#define REG_QWORD_W      11U

typedef struct {
    int  used;
    char path[512];
} RegHandle64;

static RegHandle64            g_hkeys[REG64_MAX_HKEYS];
static pthread_mutex_t        g_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary   *g_reg_store = nil;
static char                   g_reg_plist_path[1024] = "";

static int is_headless_mac64(void) {
    const char *hl = getenv("ELF64_HEADLESS");
    const char *vd = getenv("SDL_VIDEODRIVER");
    return (hl && hl[0] && hl[0] != '0') || (vd && strcmp(vd, "dummy") == 0);
}

static const char *reg_predef_name(uint64_t hkey) {
    switch ((uint32_t)hkey) {
        case 0x80000000U: return "HKCR";
        case 0x80000001U: return "HKCU";
        case 0x80000002U: return "HKLM";
        case 0x80000003U: return "HKU";
        case 0x80000005U: return "HKCC";
        default: return NULL;
    }
}

static void reg_ensure_loaded_locked(void) {
    const char *env_p = getenv("ELF64_REG_PLIST");
    char want_path[1024];
    if (env_p && env_p[0]) {
        snprintf(want_path, sizeof(want_path), "%s", env_p);
    } else {
        const char *home = getenv("HOME");
        snprintf(want_path, sizeof(want_path), "%s/Library/Application Support/x64-mac-recomp/registry.plist",
                 home ? home : "/tmp");
    }
    if (g_reg_store && strcmp(g_reg_plist_path, want_path) == 0) return;
    snprintf(g_reg_plist_path, sizeof(g_reg_plist_path), "%s", want_path);
    @autoreleasepool {
        NSString *p = [NSString stringWithUTF8String:g_reg_plist_path];
        NSData *d = [NSData dataWithContentsOfFile:p];
        NSMutableDictionary *loaded = nil;
        if (d) {
            id obj = [NSPropertyListSerialization propertyListWithData:d
                                                               options:NSPropertyListMutableContainersAndLeaves
                                                                format:NULL
                                                                 error:NULL];
            if ([obj isKindOfClass:[NSMutableDictionary class]]) loaded = (NSMutableDictionary *)obj;
        }
        if (!loaded) loaded = [[NSMutableDictionary alloc] init];
#if !__has_feature(objc_arc)
        [loaded retain];
        [g_reg_store release];
#endif
        g_reg_store = loaded;
    }
}

static void reg_save_locked(void) {
    if (!g_reg_store || !g_reg_plist_path[0]) return;
    @autoreleasepool {
        NSString *p = [NSString stringWithUTF8String:g_reg_plist_path];
        NSString *dir = [p stringByDeletingLastPathComponent];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:NULL];
        NSData *d = [NSPropertyListSerialization dataWithPropertyList:g_reg_store
                                                               format:NSPropertyListXMLFormat_v1_0
                                                              options:0
                                                                error:NULL];
        if (d) [d writeToFile:p atomically:YES];
    }
}

static int reg_resolve_path_locked(uint64_t hkey, const char *subkey, char *out, size_t cap) {
    const char *base = reg_predef_name(hkey);
    if (!base && hkey >= REG64_HKEY_BASE && hkey < REG64_HKEY_BASE + REG64_MAX_HKEYS) {
        RegHandle64 *rh = &g_hkeys[hkey - REG64_HKEY_BASE];
        if (rh->used) base = rh->path;
    }
    if (!base) return 0;
    char norm[512];
    size_t j = 0;
    if (subkey) {
        while (*subkey == '\\' || *subkey == '/') subkey++;
        for (size_t i = 0; subkey[i] && j + 1 < sizeof(norm); i++) {
            char ch = subkey[i];
            if (ch == '\\') ch = '/';
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            norm[j++] = ch;
        }
        while (j > 0 && norm[j - 1] == '/') j--;
    }
    norm[j] = '\0';
    if (j > 0) snprintf(out, cap, "%s/%s", base, norm);
    else       snprintf(out, cap, "%s", base);
    return 1;
}

static uint64_t reg_alloc_handle_locked(const char *full_path) {
    for (int i = 1; i < REG64_MAX_HKEYS; i++) {
        if (!g_hkeys[i].used) {
            g_hkeys[i].used = 1;
            snprintf(g_hkeys[i].path, sizeof(g_hkeys[i].path), "%s", full_path);
            return REG64_HKEY_BASE + (uint64_t)i;
        }
    }
    return 0;
}

static NSString *safe_nsstr_u8(const char *s) {
    if (!s) return @"";
    NSString *ns = [NSString stringWithUTF8String:s];
    if (ns) return ns;
    ns = [[NSString alloc] initWithBytes:s length:strlen(s) encoding:NSWindowsCP1252StringEncoding];
    return ns ? ns : @"";
}
static NSMutableDictionary *reg_get_key_dict_locked(const char *path, int create) {
    reg_ensure_loaded_locked();
    NSString *k = safe_nsstr_u8(path);
    id existing = [g_reg_store objectForKey:k];
    if ([existing isKindOfClass:[NSMutableDictionary class]]) return (NSMutableDictionary *)existing;
    if (!create) return nil;
    NSMutableDictionary *nd = [NSMutableDictionary dictionary];
    [g_reg_store setObject:nd forKey:k];
    reg_save_locked();
    return nd;
}

static void reg_norm_valname(const char *in, char *out, size_t cap) {
    if (!in || !in[0]) { snprintf(out, cap, "(default)"); return; }
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 1 < cap; i++) {
        char ch = in[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
        out[j++] = ch;
    }
    out[j] = '\0';
}

static void reg_open_or_create(CPU64 *c, uint64_t hkey, const char *sub,
                               uint64_t phk_va, uint64_t disp_va, int create) {
    pthread_mutex_lock(&g_reg_mu);
    char full[512];
    if (!reg_resolve_path_locked(hkey, sub, full, sizeof(full))) {
        pthread_mutex_unlock(&g_reg_mu);
        c->rax = ERROR_INVALID_HANDLE_W;
        return;
    }
    uint32_t err = ERROR_FILE_NOT_FOUND_W;
    @autoreleasepool {
        int existed = (reg_get_key_dict_locked(full, 0) != nil);
        NSMutableDictionary *kd = reg_get_key_dict_locked(full, create);
        if (kd) {
            uint64_t nh = reg_alloc_handle_locked(full);
            if (phk_va) W64(phk_va, nh);
            if (disp_va) W32(disp_va, existed ? 2U /* REG_OPENED_EXISTING_KEY */ : 1U /* REG_CREATED_NEW_KEY */);
            err = nh ? ERROR_SUCCESS_W : ERROR_INVALID_HANDLE_W;
        }
    }
    pthread_mutex_unlock(&g_reg_mu);
    c->rax = err;
}

static void w_RegCreateKeyExA(CPU64 *c, void *ud) {
    (void)ud;
    reg_open_or_create(c, c->rcx, (const char *)(uintptr_t)c->rdx, win64_arg_i(c, 7), win64_arg_i(c, 8), 1);
}
static void w_RegCreateKeyExW(CPU64 *c, void *ud) {
    (void)ud;
    char sub[512]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, sub, sizeof(sub));
    reg_open_or_create(c, c->rcx, sub, win64_arg_i(c, 7), win64_arg_i(c, 8), 1);
}
static void w_RegCreateKeyW(CPU64 *c, void *ud) {
    (void)ud;
    char sub[512]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, sub, sizeof(sub));
    reg_open_or_create(c, c->rcx, sub, c->r8, 0, 1);
}
static void w_RegOpenKeyExA(CPU64 *c, void *ud) {
    (void)ud;
    reg_open_or_create(c, c->rcx, (const char *)(uintptr_t)c->rdx, win64_arg_i(c, 4), 0, 0);
}
static void w_RegOpenKeyExW(CPU64 *c, void *ud) {
    (void)ud;
    char sub[512]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, sub, sizeof(sub));
    reg_open_or_create(c, c->rcx, sub, win64_arg_i(c, 4), 0, 0);
}
static void w_RegOpenKeyA(CPU64 *c, void *ud) {
    (void)ud;
    reg_open_or_create(c, c->rcx, (const char *)(uintptr_t)c->rdx, c->r8, 0, 0);
}
static void w_RegOpenKeyW(CPU64 *c, void *ud) {
    (void)ud;
    char sub[512]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, sub, sizeof(sub));
    reg_open_or_create(c, c->rcx, sub, c->r8, 0, 0);
}

static void reg_set_value(CPU64 *c, uint64_t hkey, const char *vname, uint32_t type,
                          uint64_t data_va, uint32_t cb, int wide) {
    pthread_mutex_lock(&g_reg_mu);
    char full[512], vn[256];
    if (!reg_resolve_path_locked(hkey, NULL, full, sizeof(full))) {
        pthread_mutex_unlock(&g_reg_mu);
        c->rax = ERROR_INVALID_HANDLE_W;
        return;
    }
    reg_norm_valname(vname, vn, sizeof(vn));
    @autoreleasepool {
        NSMutableDictionary *kd = reg_get_key_dict_locked(full, 1);
        NSData *payload = nil;
        if ((type == REG_SZ_W || type == REG_EXPAND_SZ_W) && wide && data_va) {
            size_t nunits = cb / 2U;
            uint16_t wbuf[1024];
            if (nunits >= 1024) nunits = 1023;
            const uint16_t *src = (const uint16_t *)(uintptr_t)data_va;
            size_t k = 0;
            while (k < nunits && src[k]) { wbuf[k] = src[k]; k++; }
            wbuf[k] = 0;
            char u8[2048];
            win32_w16_to_u8(wbuf, u8, sizeof(u8));
            payload = [NSData dataWithBytes:u8 length:strlen(u8) + 1];
        } else if (data_va && cb > 0) {
            payload = [NSData dataWithBytes:(const void *)(uintptr_t)data_va length:cb];
        } else {
            payload = [NSData data];
        }
        [kd setObject:@{ @"type": @(type), @"data": payload } forKey:safe_nsstr_u8(vn)];
        reg_save_locked();
    }
    pthread_mutex_unlock(&g_reg_mu);
    c->rax = ERROR_SUCCESS_W;
}

static void w_RegSetValueExA(CPU64 *c, void *ud) {
    (void)ud;
    reg_set_value(c, c->rcx, (const char *)(uintptr_t)c->rdx, (uint32_t)c->r9,
                  win64_arg_i(c, 4), (uint32_t)win64_arg_i(c, 5), 0);
}
static void w_RegSetValueExW(CPU64 *c, void *ud) {
    (void)ud;
    char vn[256]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, vn, sizeof(vn));
    reg_set_value(c, c->rcx, vn, (uint32_t)c->r9,
                  win64_arg_i(c, 4), (uint32_t)win64_arg_i(c, 5), 1);
}

static void reg_query_value(CPU64 *c, uint64_t hkey, const char *sub, const char *vname,
                            uint64_t ptype, uint64_t pdata, uint64_t pcb, int wide) {
    pthread_mutex_lock(&g_reg_mu);
    char full[512], vn[256];
    if (!reg_resolve_path_locked(hkey, sub, full, sizeof(full))) {
        pthread_mutex_unlock(&g_reg_mu);
        c->rax = ERROR_INVALID_HANDLE_W;
        return;
    }
    reg_norm_valname(vname, vn, sizeof(vn));
    uint32_t err = ERROR_FILE_NOT_FOUND_W;
    @autoreleasepool {
        NSMutableDictionary *kd = reg_get_key_dict_locked(full, 0);
        NSDictionary *entry = kd ? [kd objectForKey:safe_nsstr_u8(vn)] : nil;
        if ([entry isKindOfClass:[NSDictionary class]]) {
            uint32_t type = [[entry objectForKey:@"type"] unsignedIntValue];
            NSData *raw = [entry objectForKey:@"data"];
            if (ptype) W32(ptype, type);
            uint32_t cap = pcb ? R32(pcb) : 0U;
            if ((type == REG_SZ_W || type == REG_EXPAND_SZ_W) && wide) {
                uint16_t wtmp[1024];
                char u8buf[2048];
                size_t rlen = (raw && raw.length) ? raw.length : 0;
                if (rlen >= sizeof(u8buf)) rlen = sizeof(u8buf) - 1;
                if (rlen) memcpy(u8buf, raw.bytes, rlen);
                u8buf[rlen] = '\0';
                size_t wn = win32_u8_to_w16(u8buf, wtmp, 1024);
                uint32_t need = (uint32_t)((wn + 1) * 2);
                if (pcb) W32(pcb, need);
                if (!pdata) {
                    err = ERROR_SUCCESS_W;
                } else if (cap < need) {
                    err = ERROR_MORE_DATA_W;
                } else {
                    memcpy((void *)(uintptr_t)pdata, wtmp, need);
                    err = ERROR_SUCCESS_W;
                }
            } else {
                uint32_t need = raw ? (uint32_t)raw.length : 0U;
                if (pcb) W32(pcb, need);
                if (!pdata) {
                    err = ERROR_SUCCESS_W;
                } else if (cap < need) {
                    err = ERROR_MORE_DATA_W;
                } else {
                    if (need) memcpy((void *)(uintptr_t)pdata, raw.bytes, need);
                    err = ERROR_SUCCESS_W;
                }
            }
        }
    }
    pthread_mutex_unlock(&g_reg_mu);
    c->rax = err;
}

static void w_RegQueryValueExA(CPU64 *c, void *ud) {
    (void)ud;
    reg_query_value(c, c->rcx, NULL, (const char *)(uintptr_t)c->rdx,
                    c->r9, win64_arg_i(c, 4), win64_arg_i(c, 5), 0);
}
static void w_RegQueryValueExW(CPU64 *c, void *ud) {
    (void)ud;
    char vn[256]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, vn, sizeof(vn));
    reg_query_value(c, c->rcx, NULL, vn, c->r9, win64_arg_i(c, 4), win64_arg_i(c, 5), 1);
}
static void w_RegGetValueA(CPU64 *c, void *ud) {
    (void)ud;
    reg_query_value(c, c->rcx, (const char *)(uintptr_t)c->rdx, (const char *)(uintptr_t)c->r8,
                    win64_arg_i(c, 4), win64_arg_i(c, 5), win64_arg_i(c, 6), 0);
}
static void w_RegGetValueW(CPU64 *c, void *ud) {
    (void)ud;
    char sub[512], vn[256];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, sub, sizeof(sub));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r8, vn, sizeof(vn));
    reg_query_value(c, c->rcx, sub, vn, win64_arg_i(c, 4), win64_arg_i(c, 5), win64_arg_i(c, 6), 1);
}

static void reg_delete_value(CPU64 *c, uint64_t hkey, const char *vname) {
    pthread_mutex_lock(&g_reg_mu);
    char full[512], vn[256];
    if (!reg_resolve_path_locked(hkey, NULL, full, sizeof(full))) {
        pthread_mutex_unlock(&g_reg_mu);
        c->rax = ERROR_INVALID_HANDLE_W;
        return;
    }
    reg_norm_valname(vname, vn, sizeof(vn));
    uint32_t err = ERROR_FILE_NOT_FOUND_W;
    @autoreleasepool {
        NSMutableDictionary *kd = reg_get_key_dict_locked(full, 0);
        NSString *k = safe_nsstr_u8(vn);
        if (kd && [kd objectForKey:k]) {
            [kd removeObjectForKey:k];
            reg_save_locked();
            err = ERROR_SUCCESS_W;
        }
    }
    pthread_mutex_unlock(&g_reg_mu);
    c->rax = err;
}
static void w_RegDeleteValueA(CPU64 *c, void *ud) { (void)ud; reg_delete_value(c, c->rcx, (const char *)(uintptr_t)c->rdx); }
static void w_RegDeleteValueW(CPU64 *c, void *ud) {
    (void)ud;
    char vn[256]; win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, vn, sizeof(vn));
    reg_delete_value(c, c->rcx, vn);
}
static void w_RegDeleteKeyW(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_reg_mu);
    char sub[512], full[512];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, sub, sizeof(sub));
    uint32_t err = ERROR_FILE_NOT_FOUND_W;
    if (reg_resolve_path_locked(c->rcx, sub, full, sizeof(full))) {
        @autoreleasepool {
            reg_ensure_loaded_locked();
            NSString *k = safe_nsstr_u8(full);
            if ([g_reg_store objectForKey:k]) {
                [g_reg_store removeObjectForKey:k];
                reg_save_locked();
                err = ERROR_SUCCESS_W;
            }
        }
    }
    pthread_mutex_unlock(&g_reg_mu);
    c->rax = err;
}
static void w_RegCloseKey(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_reg_mu);
    if (c->rcx >= REG64_HKEY_BASE && c->rcx < REG64_HKEY_BASE + REG64_MAX_HKEYS) {
        g_hkeys[c->rcx - REG64_HKEY_BASE].used = 0;
    }
    pthread_mutex_unlock(&g_reg_mu);
    c->rax = ERROR_SUCCESS_W;
}
static void w_RegEnumNoMore(CPU64 *c, void *ud) { (void)ud; c->rax = ERROR_NO_MORE_ITEMS_W; }
static void w_RegQueryInfoKey(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p_sub = win64_arg_i(c, 4), p_vals = win64_arg_i(c, 7);
    if (p_sub) W32(p_sub, 0);
    if (p_vals) W32(p_vals, 0);
    c->rax = ERROR_SUCCESS_W;
}

/* ---- Native macOS NSAlert for 64-bit MessageBoxA / MessageBoxW ---- */
static uint32_t run_native_alert64(const char *cap, const char *msg, uint32_t type) {
    if (is_headless_mac64() || ![NSThread isMainThread]) {
        fprintf(stderr, "[MessageBox] %s: %s\n", cap ? cap : "", msg ? msg : "");
        return 1U;
    }
    @autoreleasepool {
        if (!NSApp) [NSApplication sharedApplication];
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = [NSString stringWithUTF8String:(cap && cap[0]) ? cap : "Notice"];
        alert.informativeText = [NSString stringWithUTF8String:msg ? msg : ""];
        uint32_t btns = type & 0x0FU;
        uint32_t ret = 1U;
        if (btns == 1U) {
            [alert addButtonWithTitle:@"OK"];
            [alert addButtonWithTitle:@"Cancel"];
            ret = ([alert runModal] == NSAlertFirstButtonReturn) ? 1U : 2U;
        } else if (btns == 4U) {
            [alert addButtonWithTitle:@"Yes"];
            [alert addButtonWithTitle:@"No"];
            ret = ([alert runModal] == NSAlertFirstButtonReturn) ? 6U : 7U;
        } else {
            [alert addButtonWithTitle:@"OK"];
            [alert runModal];
        }
#if !__has_feature(objc_arc)
        [alert release];
#endif
        return ret;
    }
}

static void w_MessageBoxA_mac(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = run_native_alert64((const char *)(uintptr_t)c->r8, (const char *)(uintptr_t)c->rdx, (uint32_t)c->r9);
}
static void w_MessageBoxW_mac(CPU64 *c, void *ud) {
    (void)ud;
    char msg[1024], cap[256];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, msg, sizeof(msg));
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r8, cap, sizeof(cap));
    c->rax = run_native_alert64(cap, msg, (uint32_t)c->r9);
}

/* ---- Native macOS NSMenu for 64-bit Win32 Menus ---- */
typedef struct {
    uint64_t id;
    uint32_t flags;
    uint64_t submenu;
    char     text[128];
} MenuItem64;

typedef struct {
    int        used;
    int        count;
    MenuItem64 items[MENU64_MAX_ITMS];
} WinMenu64;

static WinMenu64 g_menus64[MENU64_MAX];
static uint64_t  g_active_menu64 = 0;

static WinMenu64 *menu64_get(uint64_t hm) {
    if (hm < MENU64_BASE || hm >= MENU64_BASE + MENU64_MAX) return NULL;
    return g_menus64[hm - MENU64_BASE].used ? &g_menus64[hm - MENU64_BASE] : NULL;
}
static uint64_t menu64_alloc(void) {
    for (int i = 1; i < MENU64_MAX; i++) {
        if (!g_menus64[i].used) {
            memset(&g_menus64[i], 0, sizeof(g_menus64[i]));
            g_menus64[i].used = 1;
            return MENU64_BASE + (uint64_t)i;
        }
    }
    return 0;
}
static void menu64_sync_nsmenu(uint64_t hm) {
    WinMenu64 *top = menu64_get(hm);
    if (!top || is_headless_mac64()) return;
    if (![NSThread isMainThread]) return;
    @autoreleasepool {
        if (!NSApp) [NSApplication sharedApplication];
        NSMenu *bar = [[NSMenu alloc] initWithTitle:@""];
        for (int i = 0; i < top->count; i++) {
            NSString *tt = [safe_nsstr_u8(top->items[i].text[0] ? top->items[i].text : "Menu")
                            stringByReplacingOccurrencesOfString:@"&" withString:@""];
            NSMenuItem *holder = [[NSMenuItem alloc] initWithTitle:tt action:nil keyEquivalent:@""];
            NSMenu *sub = [[NSMenu alloc] initWithTitle:tt];
            WinMenu64 *sm = menu64_get(top->items[i].submenu);
            if (sm) {
                for (int j = 0; j < sm->count; j++) {
                    NSString *it = [safe_nsstr_u8(sm->items[j].text)
                                    stringByReplacingOccurrencesOfString:@"&" withString:@""];
                    NSMenuItem *mi = [[NSMenuItem alloc] initWithTitle:it action:nil keyEquivalent:@""];
                    mi.tag = (NSInteger)sm->items[j].id;
                    [sub addItem:mi];
#if !__has_feature(objc_arc)
                    [mi release];
#endif
                }
            }
            holder.submenu = sub;
            [bar addItem:holder];
#if !__has_feature(objc_arc)
            [sub release];
            [holder release];
#endif
        }
        [NSApp setMainMenu:bar];
#if !__has_feature(objc_arc)
        [bar release];
#endif
    }
}

static void w_CreateMenu64(CPU64 *c, void *ud) { (void)ud; c->rax = menu64_alloc(); }
static void w_DestroyMenu64(CPU64 *c, void *ud) {
    (void)ud;
    WinMenu64 *m = menu64_get(c->rcx);
    if (m) memset(m, 0, sizeof(*m));
    c->rax = m ? 1 : 0;
}
static void w_AppendMenu64(CPU64 *c, int wide) {
    WinMenu64 *m = menu64_get(c->rcx);
    if (!m || m->count >= MENU64_MAX_ITMS) { c->rax = 0; return; }
    MenuItem64 *it = &m->items[m->count++];
    it->flags = (uint32_t)c->rdx;
    it->id = c->r8;
    it->submenu = (it->flags & 0x10U) ? c->r8 : 0;
    if (c->r9) {
        if (wide) win32_w16_to_u8((const uint16_t *)(uintptr_t)c->r9, it->text, sizeof(it->text));
        else snprintf(it->text, sizeof(it->text), "%s", (const char *)(uintptr_t)c->r9);
    }
    c->rax = 1;
}
static void w_AppendMenuA64(CPU64 *c, void *ud) { (void)ud; w_AppendMenu64(c, 0); }
static void w_AppendMenuW64(CPU64 *c, void *ud) { (void)ud; w_AppendMenu64(c, 1); }
static void w_SetMenu64(CPU64 *c, void *ud) { (void)ud; g_active_menu64 = c->rdx; menu64_sync_nsmenu(c->rdx); c->rax = 1; }
static void w_GetMenu64(CPU64 *c, void *ud) { (void)ud; c->rax = g_active_menu64; }
static void w_GetSubMenu64(CPU64 *c, void *ud) {
    (void)ud;
    WinMenu64 *m = menu64_get(c->rcx);
    int pos = (int)c->rdx;
    c->rax = (m && pos >= 0 && pos < m->count) ? m->items[pos].submenu : 0;
}
static void w_GetMenuItemCount64(CPU64 *c, void *ud) {
    (void)ud;
    WinMenu64 *m = menu64_get(c->rcx);
    c->rax = m ? (uint64_t)m->count : (uint64_t)-1LL;
}
static void w_DrawMenuBar64(CPU64 *c, void *ud) { (void)ud; if (g_active_menu64) menu64_sync_nsmenu(g_active_menu64); c->rax = 1; }

static const Win32ShimEntry k_win32_native_mac64_shims[] = {
    /* Persistent macOS .plist Registry */
    {"RegCreateKeyExA", w_RegCreateKeyExA}, {"RegCreateKeyExW", w_RegCreateKeyExW},
    {"RegCreateKeyW", w_RegCreateKeyW},
    {"RegOpenKeyExA", w_RegOpenKeyExA}, {"RegOpenKeyExW", w_RegOpenKeyExW},
    {"RegOpenKeyA", w_RegOpenKeyA}, {"RegOpenKeyW", w_RegOpenKeyW},
    {"RegSetValueExA", w_RegSetValueExA}, {"RegSetValueExW", w_RegSetValueExW},
    {"RegQueryValueExA", w_RegQueryValueExA}, {"RegQueryValueExW", w_RegQueryValueExW},
    {"RegGetValueA", w_RegGetValueA}, {"RegGetValueW", w_RegGetValueW},
    {"RegDeleteValueA", w_RegDeleteValueA}, {"RegDeleteValueW", w_RegDeleteValueW},
    {"RegDeleteKeyW", w_RegDeleteKeyW}, {"RegDeleteKeyExW", w_RegDeleteKeyW},
    {"RegEnumKeyExA", w_RegEnumNoMore}, {"RegEnumKeyExW", w_RegEnumNoMore},
    {"RegEnumValueW", w_RegEnumNoMore},
    {"RegQueryInfoKeyA", w_RegQueryInfoKey}, {"RegQueryInfoKeyW", w_RegQueryInfoKey},
    {"RegCloseKey", w_RegCloseKey},
    /* Native NSAlert MessageBox */
    {"MessageBoxA", w_MessageBoxA_mac}, {"MessageBoxW", w_MessageBoxW_mac},
    /* Native NSMenu 64-bit */
    {"CreateMenu", w_CreateMenu64}, {"CreatePopupMenu", w_CreateMenu64},
    {"DestroyMenu", w_DestroyMenu64},
    {"AppendMenuA", w_AppendMenuA64}, {"AppendMenuW", w_AppendMenuW64},
    {"SetMenu", w_SetMenu64}, {"GetMenu", w_GetMenu64},
    {"GetSubMenu", w_GetSubMenu64}, {"GetMenuItemCount", w_GetMenuItemCount64},
    {"DrawMenuBar", w_DrawMenuBar64},
};

void rt_register_win32_native_mac64(void) {
    win32_register_table(k_win32_native_mac64_shims,
                         sizeof(k_win32_native_mac64_shims) / sizeof(k_win32_native_mac64_shims[0]));
}
