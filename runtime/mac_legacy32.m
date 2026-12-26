#ifdef ELF64_ARCH32
#import <Cocoa/Cocoa.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreText/CoreText.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include "runtime32_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

/* ---- 32-bit macOS Legacy Carbon (CoreFoundation, HIToolbox, QuickDraw) & Cocoa/ObjC Bridge ---- */

#define MAC32_OBJ_BASE    0x68000000U
#define MAC32_MAX_OBJS    1024
#define MAC32_SEL_BASE    0x69000000U
#define MAC32_MAX_SELS    512
#define MAC32_WND_BASE    0x6A000000U
#define MAC32_MAX_WNDS    64
#define MAC32_MENU_BASE   0x6B000000U
#define MAC32_MAX_MENUS   64
#define MAC32_MAX_HNDLS   256
#define MAC32_MAX_EVH     64

static __strong id g_mac_objs[MAC32_MAX_OBJS];
static int         g_mac_obj_used[MAC32_MAX_OBJS];
static SEL         g_mac_sels[MAC32_MAX_SELS];
static int         g_mac_sel_count = 1;

typedef struct {
    int       used;
    int16_t   top, left, bottom, right;
    int       w, h;
    int       visible;
    char      title[256];
    uint32_t  fg_argb;
    uint32_t  bg_argb;
    int       pen_x, pen_y;
    uint32_t *fb;
    uint32_t  ns_win_handle; /* wrapped NSWindow if non-headless */
} CarbonWnd32;

typedef struct {
    int      used;
    int16_t  menu_id;
    char     title[128];
    int      item_count;
    char     items[64][128];
    uint32_t cmd_ids[64];
} CarbonMenu32;

typedef struct {
    int      used;
    uint32_t target;
    uint32_t upp;
    uint32_t userdata;
    uint32_t ev_class;
    uint32_t ev_kind;
} CarbonEvHandler32;

typedef struct {
    uint32_t ev_class;
    uint32_t ev_kind;
    uint32_t cmd_id;
} CarbonEvent32;

typedef struct {
    int      used;
    uint32_t master_ptr_va; /* 32-bit guest VA holding ptr to block (Handle = uint32_t*) */
    uint32_t data_va;
    uint32_t size;
} MacMemRec32;

static CarbonWnd32       g_cwnds[MAC32_MAX_WNDS];
static CarbonMenu32      g_cmenus[MAC32_MAX_MENUS];
static CarbonEvHandler32 g_cevh[MAC32_MAX_EVH];
static MacMemRec32       g_mems[MAC32_MAX_HNDLS];
static uint32_t          g_cur_port = 0;
static int               g_app_loop_quit = 0;

/* ---- Native macOS AppKit Menu Action Target + NSAlert / NSMenu / Carbon NSWindow helpers ---- */
@interface Mac32MenuTarget : NSObject
- (void)onWin32MenuItem:(id)sender;
@end

@implementation Mac32MenuTarget
- (void)onWin32MenuItem:(id)sender {
    NSMenuItem *it = (NSMenuItem *)sender;
    NSNumber *hwndNum = (NSNumber *)it.representedObject;
    uint32_t hwnd = hwndNum ? [hwndNum unsignedIntValue] : 0U;
    uint32_t cmd  = (uint32_t)it.tag;
    win32_ui32_post_command(hwnd, cmd);
}
@end

static Mac32MenuTarget *g_menu_target = nil;

static void mac32_ensure_nsapp(void) {
    if (win32_ui32_is_headless()) return;
    @autoreleasepool {
        if (!NSApp) {
            [NSApplication sharedApplication];
            [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        }
        if (!g_menu_target) g_menu_target = [[Mac32MenuTarget alloc] init];
    }
}

static NSString *mac32_nsstring(const char *s) {
    if (!s) return @"";
    NSString *ns = [NSString stringWithUTF8String:s];
    if (!ns) ns = [[NSString alloc] initWithCString:s encoding:NSWindowsCP1252StringEncoding];
    return ns ? ns : @"";
}

int mac32_native_alert(const char *caption, const char *text, uint32_t mb_type) {
    if (win32_ui32_is_headless()) {
        fprintf(stderr, "[MessageBox32] %s: %s\n", caption ? caption : "", text ? text : "");
        return 1; /* IDOK */
    }
    @autoreleasepool {
        mac32_ensure_nsapp();
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = mac32_nsstring((caption && caption[0]) ? caption : "Notice");
        alert.informativeText = mac32_nsstring(text);
        uint32_t btns = mb_type & 0x0FU;
        if (btns == 1U /* MB_OKCANCEL */) {
            [alert addButtonWithTitle:@"OK"];
            [alert addButtonWithTitle:@"Cancel"];
            NSModalResponse r = [alert runModal];
            return (r == NSAlertFirstButtonReturn) ? 1 : 2;
        } else if (btns == 4U /* MB_YESNO */) {
            [alert addButtonWithTitle:@"Yes"];
            [alert addButtonWithTitle:@"No"];
            NSModalResponse r = [alert runModal];
            return (r == NSAlertFirstButtonReturn) ? 6 : 7;
        }
        [alert addButtonWithTitle:@"OK"];
        [alert runModal];
        return 1;
    }
}

void mac32_native_sync_win32_menu(uint32_t hwnd, const char **top_titles, int top_count,
                                  const char **item_titles, const uint32_t *item_ids,
                                  const int *item_top_idx, int item_count) {
    if (win32_ui32_is_headless() || top_count <= 0) return;
    @autoreleasepool {
        mac32_ensure_nsapp();
        NSMenu *bar = [[NSMenu alloc] initWithTitle:@""];
        NSMenuItem *appHolder = [[NSMenuItem alloc] initWithTitle:@"App" action:nil keyEquivalent:@""];
        NSMenu *appSub = [[NSMenu alloc] initWithTitle:@"App"];
        [appSub addItemWithTitle:@"Quit" action:@selector(terminate:) keyEquivalent:@"q"];
        appHolder.submenu = appSub;
        [bar addItem:appHolder];

        for (int t = 0; t < top_count; t++) {
            NSString *tt = mac32_nsstring(top_titles[t] ? top_titles[t] : "Menu");
            tt = [tt stringByReplacingOccurrencesOfString:@"&" withString:@""];
            NSMenuItem *holder = [[NSMenuItem alloc] initWithTitle:tt action:nil keyEquivalent:@""];
            NSMenu *sub = [[NSMenu alloc] initWithTitle:tt];
            for (int j = 0; j < item_count; j++) {
                if (item_top_idx[j] != t) continue;
                const char *raw = item_titles[j];
                if (!raw || !raw[0]) { [sub addItem:[NSMenuItem separatorItem]]; continue; }
                NSString *it_t = [mac32_nsstring(raw) stringByReplacingOccurrencesOfString:@"&" withString:@""];
                NSMenuItem *mi = [[NSMenuItem alloc] initWithTitle:it_t
                                                            action:@selector(onWin32MenuItem:)
                                                     keyEquivalent:@""];
                mi.target = g_menu_target;
                mi.tag = (NSInteger)item_ids[j];
                mi.representedObject = @(hwnd);
                [sub addItem:mi];
            }
            holder.submenu = sub;
            [bar addItem:holder];
        }
        [NSApp setMainMenu:bar];
    }
}

static id mac32_unwrap_obj(uint32_t h);

void mac32_native_draw_text_argb(uint32_t *argb, int w, int h, int x, int y,
                                 const char *text, uint32_t color_argb) {
    if (!argb || w <= 0 || h <= 0 || !text || !text[0]) return;
    @autoreleasepool {
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(
            argb, (size_t)w, (size_t)h, 8, (size_t)w * 4U, cs,
            kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst);
        if (ctx) {
            CGFloat r = (CGFloat)((color_argb >> 16) & 0xFFU) / 255.0;
            CGFloat g = (CGFloat)((color_argb >> 8) & 0xFFU) / 255.0;
            CGFloat b = (CGFloat)(color_argb & 0xFFU) / 255.0;
            CGFloat comps[4] = { r, g, b, 1.0 };
            CGColorRef col = CGColorCreate(cs, comps);
            CTFontRef font = CTFontCreateWithName(CFSTR("Helvetica"), 14.0, NULL);
            CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, text, kCFStringEncodingUTF8);
            if (s && font && col) {
                const void *keys[2] = { kCTFontAttributeName, kCTForegroundColorAttributeName };
                const void *vals[2] = { font, col };
                CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 2,
                                                           &kCFTypeDictionaryKeyCallBacks,
                                                           &kCFTypeDictionaryValueCallBacks);
                CFAttributedStringRef astr = CFAttributedStringCreate(kCFAllocatorDefault, s, attrs);
                CTLineRef line = CTLineCreateWithAttributedString(astr);
                CGContextSetTextMatrix(ctx, CGAffineTransformIdentity);
                /* Win32 Y=0 is top; CoreGraphics Y=0 is bottom (baseline ~ y + 12). */
                CGContextSetTextPosition(ctx, (CGFloat)x, (CGFloat)(h - y - 12));
                CTLineDraw(line, ctx);
                CFRelease(line);
                CFRelease(astr);
                CFRelease(attrs);
            }
            if (s) CFRelease(s);
            if (font) CFRelease(font);
            if (col) CGColorRelease(col);
            CGContextRelease(ctx);
        }
        CGColorSpaceRelease(cs);
    }
}

static void cwnd_release_fb(void *info, const void *data, size_t size) {
    (void)info; (void)size;
    free((void *)data);
}
static void cwnd_sync_native_fb(CarbonWnd32 *w) {
    if (!w || !w->fb || !w->ns_win_handle || win32_ui32_is_headless()) return;
    @autoreleasepool {
        NSWindow *nsw = (NSWindow *)mac32_unwrap_obj(w->ns_win_handle);
        if (!nsw) return;
        size_t fb_len = (size_t)w->w * (size_t)w->h * 4U;
        void *fb_copy = malloc(fb_len);
        if (!fb_copy) return;
        memcpy(fb_copy, w->fb, fb_len);
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGDataProviderRef prov = CGDataProviderCreateWithData(NULL, fb_copy, fb_len, cwnd_release_fb);
        CGImageRef img = CGImageCreate((size_t)w->w, (size_t)w->h, 8, 32, (size_t)w->w * 4U, cs,
                                       kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst,
                                       prov, NULL, false, kCGRenderingIntentDefault);
        if (img) {
            NSImage *nsi = [[NSImage alloc] initWithCGImage:img size:NSMakeSize(w->w, w->h)];
            NSImageView *iv = (NSImageView *)nsw.contentView;
            if ([iv isKindOfClass:[NSImageView class]]) iv.image = nsi;
            CGImageRelease(img);
        }
        CGDataProviderRelease(prov);
        CGColorSpaceRelease(cs);
    }
}

/* ---- 32-bit <-> 64-bit native Cocoa/CF object bridge ---- */
static uint32_t mac32_wrap_obj(id obj) {
    if (!obj) return 0;
    for (int i = 1; i < MAC32_MAX_OBJS; i++) {
        if (g_mac_obj_used[i] && g_mac_objs[i] == obj) return MAC32_OBJ_BASE + (uint32_t)i;
    }
    for (int i = 1; i < MAC32_MAX_OBJS; i++) {
        if (!g_mac_obj_used[i]) {
            g_mac_obj_used[i] = 1;
            g_mac_objs[i] = obj;
            return MAC32_OBJ_BASE + (uint32_t)i;
        }
    }
    return 0;
}

static id mac32_unwrap_obj(uint32_t h) {
    if (h < MAC32_OBJ_BASE || h >= MAC32_OBJ_BASE + MAC32_MAX_OBJS) return nil;
    uint32_t idx = h - MAC32_OBJ_BASE;
    return g_mac_obj_used[idx] ? g_mac_objs[idx] : nil;
}

static uint32_t mac32_wrap_cf(CFTypeRef ref) {
    if (!ref) return 0;
    return mac32_wrap_obj((__bridge id)ref);
}

static CFTypeRef mac32_unwrap_cf(uint32_t h) {
    return (__bridge CFTypeRef)mac32_unwrap_obj(h);
}

static uint32_t mac32_wrap_sel(SEL sel) {
    if (!sel) return 0;
    for (int i = 1; i < g_mac_sel_count; i++) {
        if (g_mac_sels[i] == sel) return MAC32_SEL_BASE + (uint32_t)i;
    }
    if (g_mac_sel_count < MAC32_MAX_SELS) {
        int idx = g_mac_sel_count++;
        g_mac_sels[idx] = sel;
        return MAC32_SEL_BASE + (uint32_t)idx;
    }
    return 0;
}

static SEL mac32_unwrap_sel(uint32_t h) {
    if (h >= MAC32_SEL_BASE && h < MAC32_SEL_BASE + (uint32_t)g_mac_sel_count) {
        return g_mac_sels[h - MAC32_SEL_BASE];
    }
    if (h >= 0x1000U && h < MAC32_OBJ_BASE) {
        const char *s = x86_cstr(h);
        if (s && s[0]) return sel_registerName(s);
    }
    return (SEL)0;
}

static uint32_t mac32_alloc_cstr(const char *s) {
    if (!s) return 0;
    size_t len = strlen(s) + 1;
    uint32_t va = rt_alloc32(len);
    memcpy(RT_PTR(va), s, len);
    return va;
}

/* ---- CoreFoundation 32-bit shims ---- */
static void m32_CFStringCreateWithCString(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = x86_cstr(x86_arg(c, 1));
    if (!s) { c->rax = 0; return; }
    @autoreleasepool {
        NSString *ns = mac32_nsstring(s);
        c->rax = mac32_wrap_obj(ns);
    }
}
static void m32_CFStringGetLength(CPU64 *c, void *ud) {
    (void)ud;
    CFTypeRef ref = mac32_unwrap_cf(x86_arg(c, 0));
    c->rax = (ref && CFGetTypeID(ref) == CFStringGetTypeID()) ? (uint32_t)CFStringGetLength((CFStringRef)ref) : 0;
}
static void m32_CFStringGetCString(CPU64 *c, void *ud) {
    (void)ud;
    CFTypeRef ref = mac32_unwrap_cf(x86_arg(c, 0));
    uint32_t dst = x86_arg(c, 1), cap = x86_arg(c, 2);
    if (!ref || !dst || cap == 0 || CFGetTypeID(ref) != CFStringGetTypeID()) { c->rax = 0; return; }
    Boolean ok = CFStringGetCString((CFStringRef)ref, (char *)RT_PTR(dst), (CFIndex)cap, kCFStringEncodingUTF8);
    c->rax = ok ? 1 : 0;
}
static void m32_CFRetain(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0);
    c->rax = h;
}
static void m32_CFRelease(CPU64 *c, void *ud) {
    (void)ud;
    (void)x86_arg(c, 0);
}
static void m32_CFArrayCreate(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t vals = x86_arg(c, 1); int32_t cnt = (int32_t)x86_arg(c, 2);
    @autoreleasepool {
        NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)(cnt > 0 ? cnt : 0)];
        for (int32_t i = 0; i < cnt && vals; i++) {
            id o = mac32_unwrap_obj(R32(vals + (uint32_t)i * 4U));
            [arr addObject:(o ? o : [NSNull null])];
        }
        c->rax = mac32_wrap_obj([arr copy]);
    }
}
static void m32_CFArrayGetCount(CPU64 *c, void *ud) {
    (void)ud;
    id o = mac32_unwrap_obj(x86_arg(c, 0));
    c->rax = [o isKindOfClass:[NSArray class]] ? (uint32_t)[(NSArray *)o count] : 0;
}
static void m32_CFArrayGetValueAtIndex(CPU64 *c, void *ud) {
    (void)ud;
    id o = mac32_unwrap_obj(x86_arg(c, 0));
    uint32_t idx = x86_arg(c, 1);
    if ([o isKindOfClass:[NSArray class]] && idx < [(NSArray *)o count]) {
        c->rax = mac32_wrap_obj([(NSArray *)o objectAtIndex:idx]);
    } else c->rax = 0;
}
static void m32_CFDictionaryCreateMutable(CPU64 *c, void *ud) {
    (void)ud;
    @autoreleasepool { c->rax = mac32_wrap_obj([NSMutableDictionary dictionary]); }
}
static void m32_CFDictionarySetValue(CPU64 *c, void *ud) {
    (void)ud;
    id d = mac32_unwrap_obj(x86_arg(c, 0)), k = mac32_unwrap_obj(x86_arg(c, 1)), v = mac32_unwrap_obj(x86_arg(c, 2));
    if ([d isKindOfClass:[NSMutableDictionary class]] && k && v) [(NSMutableDictionary *)d setObject:v forKey:k];
}
static void m32_CFDictionaryGetValue(CPU64 *c, void *ud) {
    (void)ud;
    id d = mac32_unwrap_obj(x86_arg(c, 0)), k = mac32_unwrap_obj(x86_arg(c, 1));
    c->rax = ([d isKindOfClass:[NSDictionary class]] && k) ? mac32_wrap_obj([(NSDictionary *)d objectForKey:k]) : 0;
}
static void m32_CFNumberCreate(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t type = x86_arg(c, 1), vptr = x86_arg(c, 2);
    if (!vptr) { c->rax = 0; return; }
    @autoreleasepool {
        NSNumber *num = (type == 5 || type == 6 || type == 12 || type == 13)
                        ? @(x86_arg_f32(c, 2))
                        : @((int32_t)R32(vptr));
        if (type == 5 || type == 12) { float f; memcpy(&f, RT_PTR(vptr), 4); num = @(f); }
        else if (type == 6 || type == 13) { double d; memcpy(&d, RT_PTR(vptr), 8); num = @(d); }
        else if (type == 1 || type == 7) { int8_t v = (int8_t)R8(vptr); num = @(v); }
        else if (type == 2 || type == 8) { int16_t v = (int16_t)R16(vptr); num = @(v); }
        else if (type == 4 || type == 11) { int64_t v = (int64_t)R64(vptr); num = @(v); }
        c->rax = mac32_wrap_obj(num);
    }
}
static void m32_CFNumberGetValue(CPU64 *c, void *ud) {
    (void)ud;
    id o = mac32_unwrap_obj(x86_arg(c, 0));
    uint32_t type = x86_arg(c, 1), dst = x86_arg(c, 2);
    if (![o isKindOfClass:[NSNumber class]] || !dst) { c->rax = 0; return; }
    NSNumber *n = (NSNumber *)o;
    if (type == 5 || type == 12) { float f = [n floatValue]; memcpy(RT_PTR(dst), &f, 4); }
    else if (type == 6 || type == 13) { double d = [n doubleValue]; memcpy(RT_PTR(dst), &d, 8); }
    else if (type == 1 || type == 7) W8(dst, (uint8_t)[n charValue]);
    else if (type == 2 || type == 8) W16(dst, (uint16_t)[n shortValue]);
    else if (type == 4 || type == 11) W64(dst, (uint64_t)[n longLongValue]);
    else W32(dst, (uint32_t)[n intValue]);
    c->rax = 1;
}
static void m32_CFBundleGetMainBundle(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = mac32_wrap_cf(CFBundleGetMainBundle());
}
static void m32_CFBundleCopyBundleURL(CPU64 *c, void *ud) {
    (void)ud;
    CFTypeRef b = mac32_unwrap_cf(x86_arg(c, 0));
    if (!b) { c->rax = 0; return; }
    CFURLRef url = CFBundleCopyBundleURL((CFBundleRef)b);
    c->rax = mac32_wrap_cf(url);
    if (url) CFRelease(url);
}
static void m32_CFURLCopyFileSystemPath(CPU64 *c, void *ud) {
    (void)ud;
    CFTypeRef u = mac32_unwrap_cf(x86_arg(c, 0));
    if (!u) { c->rax = 0; return; }
    CFStringRef p = CFURLCopyFileSystemPath((CFURLRef)u, kCFURLPOSIXPathStyle);
    c->rax = mac32_wrap_cf(p);
    if (p) CFRelease(p);
}
static void m32_CFRunLoopGetCurrent(CPU64 *c, void *ud) { (void)ud; c->rax = mac32_wrap_cf(CFRunLoopGetCurrent()); }
static void m32_CFRunLoopRun(CPU64 *c, void *ud)        { (void)ud; c->rax = 0; }
static void m32_CFRunLoopStop(CPU64 *c, void *ud)       { (void)c; (void)ud; g_app_loop_quit = 1; }
static void m32_CFRunLoopRunInMode(CPU64 *c, void *ud)  { (void)ud; c->rax = 2 /* kCFRunLoopRunStopped */; }

/* ---- Carbon HIToolbox Windows, Menus, Events & QuickDraw ---- */
static CarbonWnd32 *cwnd_from_ref(uint32_t ref) {
    if (ref < MAC32_WND_BASE || ref >= MAC32_WND_BASE + MAC32_MAX_WNDS) return NULL;
    CarbonWnd32 *w = &g_cwnds[ref - MAC32_WND_BASE];
    return w->used ? w : NULL;
}
static CarbonMenu32 *cmenu_from_ref(uint32_t ref) {
    if (ref < MAC32_MENU_BASE || ref >= MAC32_MENU_BASE + MAC32_MAX_MENUS) return NULL;
    CarbonMenu32 *m = &g_cmenus[ref - MAC32_MENU_BASE];
    return m->used ? m : NULL;
}

static uint32_t cwnd_create(int16_t top, int16_t left, int16_t bottom, int16_t right, const char *title) {
    for (int i = 1; i < MAC32_MAX_WNDS; i++) {
        if (!g_cwnds[i].used) {
            CarbonWnd32 *w = &g_cwnds[i];
            memset(w, 0, sizeof(*w));
            w->used = 1;
            w->top = top; w->left = left; w->bottom = bottom; w->right = right;
            w->w = (right > left) ? (right - left) : 640;
            w->h = (bottom > top) ? (bottom - top) : 480;
            w->fg_argb = 0xFF000000U;
            w->bg_argb = 0xFFFFFFFFU;
            w->fb = (uint32_t *)malloc((size_t)w->w * (size_t)w->h * 4U);
            if (w->fb) {
                for (int k = 0; k < w->w * w->h; k++) w->fb[k] = 0xFFFFFFFFU;
            }
            if (title) snprintf(w->title, sizeof(w->title), "%s", title);
            if (!win32_ui32_is_headless()) {
                @autoreleasepool {
                    mac32_ensure_nsapp();
                    NSRect rc = NSMakeRect(left, top, w->w, w->h);
                    NSWindow *nsw = [[NSWindow alloc] initWithContentRect:rc
                                                                styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                                                                  backing:NSBackingStoreBuffered
                                                                    defer:NO];
                    nsw.releasedWhenClosed = NO;
                    nsw.title = mac32_nsstring(w->title[0] ? w->title : "Carbon Window");
                    NSImageView *iv = [[NSImageView alloc] initWithFrame:NSMakeRect(0, 0, w->w, w->h)];
                    iv.imageScaling = NSImageScaleAxesIndependently;
                    nsw.contentView = iv;
                    w->ns_win_handle = mac32_wrap_obj(nsw);
                }
            }
            uint32_t ref = MAC32_WND_BASE + (uint32_t)i;
            if (!g_cur_port) g_cur_port = ref;
            return ref;
        }
    }
    return 0;
}

static void m32_CreateNewWindow(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t rect_va = x86_arg(c, 2), out_va = x86_arg(c, 3);
    int16_t t = 50, l = 50, b = 530, r = 690;
    if (rect_va) {
        t = (int16_t)R16(rect_va + 0); l = (int16_t)R16(rect_va + 2);
        b = (int16_t)R16(rect_va + 4); r = (int16_t)R16(rect_va + 6);
    }
    uint32_t ref = cwnd_create(t, l, b, r, "Carbon Window");
    if (out_va) W32(out_va, ref);
    c->rax = ref ? 0 : (uint32_t)-108; /* noErr or memFullErr */
}
static void m32_NewCWindow(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t rect_va = x86_arg(c, 1), pstr_va = x86_arg(c, 2);
    int16_t t = 50, l = 50, b = 530, r = 690;
    if (rect_va) {
        t = (int16_t)R16(rect_va + 0); l = (int16_t)R16(rect_va + 2);
        b = (int16_t)R16(rect_va + 4); r = (int16_t)R16(rect_va + 6);
    }
    char title[256] = "Carbon Window";
    if (pstr_va) {
        const uint8_t *ps = (const uint8_t *)RT_PTR(pstr_va);
        size_t len = ps[0];
        if (len >= sizeof(title)) len = sizeof(title) - 1;
        memcpy(title, ps + 1, len);
        title[len] = '\0';
    }
    c->rax = cwnd_create(t, l, b, r, title);
}
static void m32_DisposeWindow(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ref = x86_arg(c, 0);
    CarbonWnd32 *w = cwnd_from_ref(ref);
    if (!w) return;
    if (w->ns_win_handle) {
        if (!win32_ui32_is_headless()) {
            @autoreleasepool { [(NSWindow *)mac32_unwrap_obj(w->ns_win_handle) close]; }
        }
        if (w->ns_win_handle >= MAC32_OBJ_BASE && w->ns_win_handle < MAC32_OBJ_BASE + MAC32_MAX_OBJS) {
            uint32_t idx = w->ns_win_handle - MAC32_OBJ_BASE;
            g_mac_objs[idx] = nil;
            g_mac_obj_used[idx] = 0;
        }
    }
    if (g_cur_port == ref) g_cur_port = 0;
    free(w->fb);
    memset(w, 0, sizeof(*w));
}
static void m32_ShowWindow(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    if (w) {
        w->visible = 1;
        if (w->ns_win_handle && !win32_ui32_is_headless()) {
            @autoreleasepool {
                NSWindow *nsw = (NSWindow *)mac32_unwrap_obj(w->ns_win_handle);
                [nsw makeKeyAndOrderFront:nil];
                cwnd_sync_native_fb(w);
            }
        }
    }
}
static void m32_HideWindow(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    if (w) {
        w->visible = 0;
        if (w->ns_win_handle && !win32_ui32_is_headless()) {
            @autoreleasepool { [(NSWindow *)mac32_unwrap_obj(w->ns_win_handle) orderOut:nil]; }
        }
    }
}
static void m32_SelectWindow(CPU64 *c, void *ud) { (void)c; (void)ud; }
static void m32_SetWindowTitleWithCFString(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    CFTypeRef s = mac32_unwrap_cf(x86_arg(c, 1));
    if (w && s && CFGetTypeID(s) == CFStringGetTypeID()) {
        CFStringGetCString((CFStringRef)s, w->title, sizeof(w->title), kCFStringEncodingUTF8);
        if (w->ns_win_handle && !win32_ui32_is_headless()) {
            @autoreleasepool {
                [(NSWindow *)mac32_unwrap_obj(w->ns_win_handle) setTitle:mac32_nsstring(w->title)];
            }
        }
    }
    c->rax = 0;
}
static void m32_CopyWindowTitleAsCFString(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    uint32_t out = x86_arg(c, 1);
    if (w && out) {
        @autoreleasepool { W32(out, mac32_wrap_obj(mac32_nsstring(w->title))); }
        c->rax = 0;
    } else c->rax = (uint32_t)-50;
}
static void m32_GetWindowBounds(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    uint32_t rc = x86_arg(c, 2);
    if (w && rc) {
        W16(rc + 0, (uint16_t)w->top); W16(rc + 2, (uint16_t)w->left);
        W16(rc + 4, (uint16_t)w->bottom); W16(rc + 6, (uint16_t)w->right);
        c->rax = 0;
    } else c->rax = (uint32_t)-50;
}
static void m32_SetWindowBounds(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    uint32_t rc = x86_arg(c, 2);
    if (w && rc) {
        w->top = (int16_t)R16(rc + 0); w->left = (int16_t)R16(rc + 2);
        w->bottom = (int16_t)R16(rc + 4); w->right = (int16_t)R16(rc + 6);
        w->w = (w->right > w->left) ? (w->right - w->left) : 1;
        w->h = (w->bottom > w->top) ? (w->bottom - w->top) : 1;
        free(w->fb);
        w->fb = (uint32_t *)calloc((size_t)w->w * (size_t)w->h, 4U);
    }
    c->rax = 0;
}
static void m32_MoveWindow(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    int16_t h = (int16_t)x86_arg(c, 1), v = (int16_t)x86_arg(c, 2);
    if (w) { w->left = h; w->top = v; w->right = (int16_t)(h + w->w); w->bottom = (int16_t)(v + w->h); }
}
static void m32_SizeWindow(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0));
    int16_t nw = (int16_t)x86_arg(c, 1), nh = (int16_t)x86_arg(c, 2);
    if (w && nw > 0 && nh > 0) {
        w->w = nw; w->h = nh; w->right = (int16_t)(w->left + nw); w->bottom = (int16_t)(w->top + nh);
        free(w->fb);
        w->fb = (uint32_t *)calloc((size_t)w->w * (size_t)w->h, 4U);
    }
}
static void m32_GetWindowPort(CPU64 *c, void *ud)     { (void)ud; c->rax = x86_arg(c, 0); }
static void m32_SetPortWindowPort(CPU64 *c, void *ud) { (void)ud; g_cur_port = x86_arg(c, 0); }
static void m32_SetPort(CPU64 *c, void *ud)           { (void)ud; g_cur_port = x86_arg(c, 0); }
static void m32_GetPort(CPU64 *c, void *ud)           { (void)ud; uint32_t p = x86_arg(c, 0); if (p) W32(p, g_cur_port); }

/* QuickDraw drawing */
static uint32_t qd_rgb_to_argb(uint32_t rgb_va) {
    if (!rgb_va) return 0xFF000000U;
    uint32_t r = R16(rgb_va + 0) >> 8;
    uint32_t g = R16(rgb_va + 2) >> 8;
    uint32_t b = R16(rgb_va + 4) >> 8;
    return 0xFF000000U | (r << 16) | (g << 8) | b;
}
static void m32_RGBForeColor(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    if (w) w->fg_argb = qd_rgb_to_argb(x86_arg(c, 0));
}
static void m32_RGBBackColor(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    if (w) w->bg_argb = qd_rgb_to_argb(x86_arg(c, 0));
}
static void qd_fill_rect(CarbonWnd32 *w, uint32_t rect_va, uint32_t argb) {
    if (!w || !w->fb || !rect_va) return;
    int y0 = (int16_t)R16(rect_va + 0), x0 = (int16_t)R16(rect_va + 2);
    int y1 = (int16_t)R16(rect_va + 4), x1 = (int16_t)R16(rect_va + 6);
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > w->w) x1 = w->w;
    if (y1 > w->h) y1 = w->h;
    for (int y = y0; y < y1; y++) {
        for (int x = x0; x < x1; x++) w->fb[(size_t)y * (size_t)w->w + (size_t)x] = argb;
    }
}
static void m32_PaintRect(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    if (w) qd_fill_rect(w, x86_arg(c, 0), w->fg_argb);
}
static void m32_EraseRect(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    if (w) qd_fill_rect(w, x86_arg(c, 0), w->bg_argb);
}
static void m32_FrameRect(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    uint32_t rc = x86_arg(c, 0);
    if (!w || !w->fb || !rc) return;
    int y0 = (int16_t)R16(rc + 0), x0 = (int16_t)R16(rc + 2);
    int y1 = (int16_t)R16(rc + 4) - 1, x1 = (int16_t)R16(rc + 6) - 1;
    for (int x = x0; x <= x1; x++) {
        if (x >= 0 && x < w->w) {
            if (y0 >= 0 && y0 < w->h) w->fb[(size_t)y0 * (size_t)w->w + (size_t)x] = w->fg_argb;
            if (y1 >= 0 && y1 < w->h) w->fb[(size_t)y1 * (size_t)w->w + (size_t)x] = w->fg_argb;
        }
    }
    for (int y = y0; y <= y1; y++) {
        if (y >= 0 && y < w->h) {
            if (x0 >= 0 && x0 < w->w) w->fb[(size_t)y * (size_t)w->w + (size_t)x0] = w->fg_argb;
            if (x1 >= 0 && x1 < w->w) w->fb[(size_t)y * (size_t)w->w + (size_t)x1] = w->fg_argb;
        }
    }
}
static void m32_GetCPixel(CPU64 *c, void *ud) {
    (void)ud;
    int x = (int16_t)x86_arg(c, 0), y = (int16_t)x86_arg(c, 1);
    uint32_t out_rgb = x86_arg(c, 2);
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    if (w && w->fb && out_rgb && x >= 0 && y >= 0 && x < w->w && y < w->h) {
        uint32_t p = w->fb[(size_t)y * (size_t)w->w + (size_t)x];
        W16(out_rgb + 0, (uint16_t)(((p >> 16) & 0xFFU) * 257U));
        W16(out_rgb + 2, (uint16_t)(((p >> 8) & 0xFFU) * 257U));
        W16(out_rgb + 4, (uint16_t)((p & 0xFFU) * 257U));
    }
}
static void m32_MoveTo(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    if (w) { w->pen_x = (int16_t)x86_arg(c, 0); w->pen_y = (int16_t)x86_arg(c, 1); }
}
static void m32_LineTo(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(g_cur_port);
    if (w) { w->pen_x = (int16_t)x86_arg(c, 0); w->pen_y = (int16_t)x86_arg(c, 1); }
}
static void m32_QDFlushPortBuffer(CPU64 *c, void *ud) {
    (void)ud;
    CarbonWnd32 *w = cwnd_from_ref(x86_arg(c, 0) ? x86_arg(c, 0) : g_cur_port);
    if (w) cwnd_sync_native_fb(w);
}

/* Carbon Menus */
static void m32_CreateNewMenu(CPU64 *c, void *ud) {
    (void)ud;
    int16_t id = (int16_t)x86_arg(c, 0); uint32_t out = x86_arg(c, 2);
    for (int i = 1; i < MAC32_MAX_MENUS; i++) {
        if (!g_cmenus[i].used) {
            memset(&g_cmenus[i], 0, sizeof(g_cmenus[i]));
            g_cmenus[i].used = 1;
            g_cmenus[i].menu_id = id;
            if (out) W32(out, MAC32_MENU_BASE + (uint32_t)i);
            c->rax = 0;
            return;
        }
    }
    c->rax = (uint32_t)-108;
}
static void m32_AppendMenuItemTextWithCFString(CPU64 *c, void *ud) {
    (void)ud;
    CarbonMenu32 *m = cmenu_from_ref(x86_arg(c, 0));
    CFTypeRef s = mac32_unwrap_cf(x86_arg(c, 1));
    uint32_t cmd = x86_arg(c, 3), out_idx = x86_arg(c, 4);
    if (!m || m->item_count >= 64) { c->rax = (uint32_t)-50; return; }
    int idx = m->item_count++;
    if (s && CFGetTypeID(s) == CFStringGetTypeID()) {
        CFStringGetCString((CFStringRef)s, m->items[idx], sizeof(m->items[idx]), kCFStringEncodingUTF8);
    }
    m->cmd_ids[idx] = cmd;
    if (out_idx) W16(out_idx, (uint16_t)(idx + 1));
    c->rax = 0;
}
static void m32_CountMenuItems(CPU64 *c, void *ud) {
    (void)ud;
    CarbonMenu32 *m = cmenu_from_ref(x86_arg(c, 0));
    c->rax = m ? (uint32_t)m->item_count : 0;
}
static void m32_GetMenuItemCommandID(CPU64 *c, void *ud) {
    (void)ud;
    CarbonMenu32 *m = cmenu_from_ref(x86_arg(c, 0));
    int idx = (int)(uint16_t)x86_arg(c, 1) - 1;
    uint32_t out = x86_arg(c, 2);
    if (m && idx >= 0 && idx < m->item_count && out) { W32(out, m->cmd_ids[idx]); c->rax = 0; }
    else c->rax = (uint32_t)-50;
}
static void m32_SetMenuItemCommandID(CPU64 *c, void *ud) {
    (void)ud;
    CarbonMenu32 *m = cmenu_from_ref(x86_arg(c, 0));
    int idx = (int)(uint16_t)x86_arg(c, 1) - 1;
    if (m && idx >= 0 && idx < m->item_count) { m->cmd_ids[idx] = x86_arg(c, 2); c->rax = 0; }
    else c->rax = (uint32_t)-50;
}
static void m32_DrawMenuBar(CPU64 *c, void *ud) {
    (void)c; (void)ud;
    if (win32_ui32_is_headless()) return;
    @autoreleasepool {
        mac32_ensure_nsapp();
        NSMenu *bar = [[NSMenu alloc] initWithTitle:@""];
        for (int i = 1; i < MAC32_MAX_MENUS; i++) {
            if (!g_cmenus[i].used) continue;
            NSString *mt = mac32_nsstring(g_cmenus[i].title[0] ? g_cmenus[i].title : "Menu");
            NSMenuItem *holder = [[NSMenuItem alloc] initWithTitle:mt action:nil keyEquivalent:@""];
            NSMenu *sub = [[NSMenu alloc] initWithTitle:mt];
            for (int j = 0; j < g_cmenus[i].item_count; j++) {
                NSString *it = mac32_nsstring(g_cmenus[i].items[j]);
                NSMenuItem *mi = [[NSMenuItem alloc] initWithTitle:it action:nil keyEquivalent:@""];
                mi.tag = (NSInteger)g_cmenus[i].cmd_ids[j];
                [sub addItem:mi];
            }
            holder.submenu = sub;
            [bar addItem:holder];
        }
        if (bar.numberOfItems > 0) [NSApp setMainMenu:bar];
    }
}
static void m32_noop_0(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }

/* Carbon Events */
static void m32_GetWindowEventTarget(CPU64 *c, void *ud)      { (void)ud; c->rax = x86_arg(c, 0); }
static void m32_GetApplicationEventTarget(CPU64 *c, void *ud) { (void)ud; c->rax = 0x6A00FFFFU; }
static void m32_InstallEventHandler(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t tgt = x86_arg(c, 0), upp = x86_arg(c, 1), nspec = x86_arg(c, 2), specs = x86_arg(c, 3);
    uint32_t userd = x86_arg(c, 4), out_ref = x86_arg(c, 5);
    for (int i = 1; i < MAC32_MAX_EVH; i++) {
        if (!g_cevh[i].used) {
            g_cevh[i].used = 1;
            g_cevh[i].target = tgt;
            g_cevh[i].upp = upp;
            g_cevh[i].userdata = userd;
            g_cevh[i].ev_class = (nspec && specs) ? R32(specs) : 0;
            g_cevh[i].ev_kind  = (nspec && specs) ? R32(specs + 4U) : 0;
            if (out_ref) W32(out_ref, 0x6C000000U + (uint32_t)i);
            c->rax = 0;
            return;
        }
    }
    c->rax = (uint32_t)-108;
}
static void m32_RunApplicationEventLoop(CPU64 *c, void *ud) {
    (void)ud;
    g_app_loop_quit = 0;
    /* Fire any installed window/app event handlers once with a synthetic update event if not quit. */
    uint32_t ev_va = rt_alloc32(sizeof(CarbonEvent32));
    for (int i = 1; i < MAC32_MAX_EVH && !g_app_loop_quit; i++) {
        if (g_cevh[i].used && g_cevh[i].upp) {
            W32(ev_va + 0, g_cevh[i].ev_class);
            W32(ev_va + 4, g_cevh[i].ev_kind);
            uint32_t args[3] = { 0, ev_va, g_cevh[i].userdata };
            rt_invoke_x86(c, g_cevh[i].upp, 3, args);
        }
    }
}
static void m32_QuitApplicationEventLoop(CPU64 *c, void *ud) { (void)c; (void)ud; g_app_loop_quit = 1; }
static void m32_GetEventClass(CPU64 *c, void *ud) { (void)ud; uint32_t ev = x86_arg(c, 0); c->rax = ev ? R32(ev) : 0; }
static void m32_GetEventKind(CPU64 *c, void *ud)  { (void)ud; uint32_t ev = x86_arg(c, 0); c->rax = ev ? R32(ev + 4U) : 0; }
static void m32_CallNextEventHandler(CPU64 *c, void *ud) { (void)ud; c->rax = (uint32_t)-9874; /* eventNotHandledErr */ }

/* Carbon Memory Manager & Time */
static void m32_NewPtr(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sz = x86_arg(c, 0);
    uint32_t va = rt_alloc32(sz ? sz : 16U);
    for (int i = 0; i < MAC32_MAX_HNDLS; i++) {
        if (!g_mems[i].used) { g_mems[i] = (MacMemRec32){ 1, 0, va, sz }; break; }
    }
    c->rax = va;
}
static void m32_DisposePtr(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0);
    for (int i = 0; i < MAC32_MAX_HNDLS; i++) {
        if (g_mems[i].used && !g_mems[i].master_ptr_va && g_mems[i].data_va == p) {
            memset(&g_mems[i], 0, sizeof(g_mems[i]));
            break;
        }
    }
    c->rax = 0;
}
static void m32_GetPtrSize(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 0);
    for (int i = 0; i < MAC32_MAX_HNDLS; i++) {
        if (g_mems[i].used && g_mems[i].data_va == p) { c->rax = g_mems[i].size; return; }
    }
    c->rax = 0;
}
static void m32_NewHandle(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sz = x86_arg(c, 0);
    uint32_t mp = rt_alloc32(8U);
    uint32_t data = rt_alloc32(sz ? sz : 16U);
    W32(mp, data);
    for (int i = 0; i < MAC32_MAX_HNDLS; i++) {
        if (!g_mems[i].used) { g_mems[i] = (MacMemRec32){ 1, mp, data, sz }; break; }
    }
    c->rax = mp;
}
static void m32_DisposeHandle(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0);
    for (int i = 0; i < MAC32_MAX_HNDLS; i++) {
        if (g_mems[i].used && g_mems[i].master_ptr_va == h) {
            memset(&g_mems[i], 0, sizeof(g_mems[i]));
            break;
        }
    }
    c->rax = 0;
}
static void m32_GetHandleSize(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0);
    for (int i = 0; i < MAC32_MAX_HNDLS; i++) {
        if (g_mems[i].used && g_mems[i].master_ptr_va == h) { c->rax = g_mems[i].size; return; }
    }
    c->rax = 0;
}
static void m32_BlockMove(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t s = x86_arg(c, 0), d = x86_arg(c, 1), n = x86_arg(c, 2);
    if (s && d && n) memmove(RT_PTR(d), RT_PTR(s), n);
}
static void m32_TickCount(CPU64 *c, void *ud) {
    (void)ud;
    struct timeval tv; gettimeofday(&tv, NULL);
    c->rax = (uint32_t)((uint64_t)tv.tv_sec * 60ULL + (uint64_t)tv.tv_usec / 16667ULL);
}
static void m32_Microseconds(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 0);
    if (out) {
        struct timeval tv; gettimeofday(&tv, NULL);
        uint64_t us = (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
        W32(out + 0, (uint32_t)(us >> 32));
        W32(out + 4, (uint32_t)us);
    }
}

/* ---- 32-bit Objective-C / Cocoa Runtime Bridge ---- */
static void m32_objc_getClass(CPU64 *c, void *ud) {
    (void)ud;
    const char *nm = x86_cstr(x86_arg(c, 0));
    Class cls = nm ? objc_getClass(nm) : Nil;
    c->rax = mac32_wrap_obj((id)cls);
}
static void m32_sel_registerName(CPU64 *c, void *ud) {
    (void)ud;
    const char *nm = x86_cstr(x86_arg(c, 0));
    c->rax = nm ? mac32_wrap_sel(sel_registerName(nm)) : 0;
}
static void m32_sel_getName(CPU64 *c, void *ud) {
    (void)ud;
    SEL s = mac32_unwrap_sel(x86_arg(c, 0));
    c->rax = s ? mac32_alloc_cstr(sel_getName(s)) : 0;
}
static void m32_object_getClass(CPU64 *c, void *ud) {
    (void)ud;
    id o = mac32_unwrap_obj(x86_arg(c, 0));
    c->rax = o ? mac32_wrap_obj((id)object_getClass(o)) : 0;
}
static void m32_class_getName(CPU64 *c, void *ud) {
    (void)ud;
    id o = mac32_unwrap_obj(x86_arg(c, 0));
    c->rax = o ? mac32_alloc_cstr(class_getName((Class)o)) : 0;
}

static void mac32_msg_send_impl(CPU64 *c, int is_stret) {
    uint32_t stret_va = is_stret ? x86_arg(c, 0) : 0;
    int base = is_stret ? 1 : 0;
    uint32_t recv_h = x86_arg(c, base);
    uint32_t sel_h  = x86_arg(c, base + 1);
    id recv = mac32_unwrap_obj(recv_h);
    SEL sel = mac32_unwrap_sel(sel_h);
    if (!recv || !sel) { c->rax = stret_va; return; }
    const char *sname = sel_getName(sel);
    @autoreleasepool {
        if (!is_stret && strcmp(sname, "alloc") == 0) {
            id res = ((id (*)(id, SEL))objc_msgSend)(recv, sel);
            c->rax = mac32_wrap_obj(res);
            return;
        }
        if (!is_stret && (strcmp(sname, "init") == 0 || strcmp(sname, "new") == 0 ||
            strcmp(sname, "sharedApplication") == 0 || strcmp(sname, "dictionary") == 0 ||
            strcmp(sname, "array") == 0 || strcmp(sname, "mainMenu") == 0 ||
            strcmp(sname, "title") == 0 || strcmp(sname, "contentView") == 0 ||
            strcmp(sname, "description") == 0)) {
            id res = ((id (*)(id, SEL))objc_msgSend)(recv, sel);
            c->rax = mac32_wrap_obj(res);
            return;
        }
        if (!is_stret && (strcmp(sname, "retain") == 0 || strcmp(sname, "autorelease") == 0)) {
            c->rax = recv_h;
            return;
        }
        if (!is_stret && (strcmp(sname, "release") == 0 || strcmp(sname, "drain") == 0 ||
            strcmp(sname, "close") == 0)) {
            if (strcmp(sname, "close") == 0 && [recv respondsToSelector:sel]) {
                ((void (*)(id, SEL))objc_msgSend)(recv, sel);
            }
            c->rax = 0;
            return;
        }
        if (!is_stret && (strcmp(sname, "stringWithUTF8String:") == 0 || strcmp(sname, "initWithUTF8String:") == 0)) {
            const char *s = x86_cstr(x86_arg(c, 2));
            id res = s ? ((id (*)(id, SEL, const char *))objc_msgSend)(recv, sel, s) : nil;
            if (!res && s) res = mac32_nsstring(s);
            c->rax = mac32_wrap_obj(res);
            return;
        }
        if (!is_stret && strcmp(sname, "UTF8String") == 0) {
            const char *s = ((const char *(*)(id, SEL))objc_msgSend)(recv, sel);
            c->rax = mac32_alloc_cstr(s);
            return;
        }
        if (!is_stret && (strcmp(sname, "length") == 0 || strcmp(sname, "count") == 0 ||
            strcmp(sname, "intValue") == 0 || strcmp(sname, "integerValue") == 0 ||
            strcmp(sname, "hash") == 0 || strcmp(sname, "isVisible") == 0 ||
            strcmp(sname, "boolValue") == 0)) {
            NSUInteger v = ((NSUInteger (*)(id, SEL))objc_msgSend)(recv, sel);
            c->rax = (uint32_t)v;
            return;
        }
        if (!is_stret && (strcmp(sname, "isEqualToString:") == 0 || strcmp(sname, "isEqual:") == 0)) {
            id arg = mac32_unwrap_obj(x86_arg(c, 2));
            BOOL b = ((BOOL (*)(id, SEL, id))objc_msgSend)(recv, sel, arg);
            c->rax = b ? 1U : 0U;
            return;
        }
        if (!is_stret && (strcmp(sname, "stringByAppendingString:") == 0 || strcmp(sname, "objectForKey:") == 0 ||
            strcmp(sname, "arrayWithObject:") == 0)) {
            id arg = mac32_unwrap_obj(x86_arg(c, 2));
            id res = ((id (*)(id, SEL, id))objc_msgSend)(recv, sel, arg);
            c->rax = mac32_wrap_obj(res);
            return;
        }
        if (!is_stret && (strcmp(sname, "numberWithInt:") == 0 || strcmp(sname, "numberWithInteger:") == 0)) {
            int32_t v = (int32_t)x86_arg(c, 2);
            c->rax = mac32_wrap_obj(@(v));
            return;
        }
        if (!is_stret && strcmp(sname, "objectAtIndex:") == 0) {
            NSUInteger idx = x86_arg(c, 2);
            id res = ((id (*)(id, SEL, NSUInteger))objc_msgSend)(recv, sel, idx);
            c->rax = mac32_wrap_obj(res);
            return;
        }
        if (!is_stret && (strcmp(sname, "setTitle:") == 0 || strcmp(sname, "setMainMenu:") == 0 ||
            strcmp(sname, "addItem:") == 0 || strcmp(sname, "setSubmenu:") == 0 ||
            strcmp(sname, "makeKeyAndOrderFront:") == 0 || strcmp(sname, "orderOut:") == 0)) {
            id arg = mac32_unwrap_obj(x86_arg(c, 2));
            ((void (*)(id, SEL, id))objc_msgSend)(recv, sel, arg);
            c->rax = 0;
            return;
        }
        if (!is_stret && strcmp(sname, "setObject:forKey:") == 0) {
            id v = mac32_unwrap_obj(x86_arg(c, 2)), k = mac32_unwrap_obj(x86_arg(c, 3));
            if (v && k) ((void (*)(id, SEL, id, id))objc_msgSend)(recv, sel, v, k);
            c->rax = 0;
            return;
        }
        if (!is_stret && strcmp(sname, "setActivationPolicy:") == 0) {
            BOOL ok = ((BOOL (*)(id, SEL, NSInteger))objc_msgSend)(recv, sel, (NSInteger)(int32_t)x86_arg(c, 2));
            c->rax = ok ? 1U : 0U;
            return;
        }
        if (!is_stret && strcmp(sname, "initWithTitle:") == 0) {
            id t = mac32_unwrap_obj(x86_arg(c, 2));
            id res = ((id (*)(id, SEL, id))objc_msgSend)(recv, sel, t ? t : @"");
            c->rax = mac32_wrap_obj(res);
            return;
        }
        if (!is_stret && strcmp(sname, "initWithTitle:action:keyEquivalent:") == 0) {
            id t = mac32_unwrap_obj(x86_arg(c, 2));
            SEL act = mac32_unwrap_sel(x86_arg(c, 3));
            id ke = mac32_unwrap_obj(x86_arg(c, 4));
            id res = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(recv, sel, t ? t : @"", act, ke ? ke : @"");
            c->rax = mac32_wrap_obj(res);
            return;
        }
        if (!is_stret && strcmp(sname, "initWithContentRect:styleMask:backing:defer:") == 0) {
            /* 32-bit i386 NSRect = 4 x float (16 bytes) at args[2..5], style=arg[6], backing=arg[7], defer=arg[8] */
            NSRect rc = NSMakeRect(x86_arg_f32(c, 2), x86_arg_f32(c, 3),
                                   x86_arg_f32(c, 4), x86_arg_f32(c, 5));
            NSUInteger style = x86_arg(c, 6);
            NSBackingStoreType backing = (NSBackingStoreType)x86_arg(c, 7);
            BOOL defer = x86_arg(c, 8) != 0;
            id res = [(NSWindow *)recv initWithContentRect:rc styleMask:style backing:backing defer:defer];
            c->rax = mac32_wrap_obj(res);
            return;
        }
        /* Generic dynamic NSInvocation bridge for ANY native Cocoa selector & arguments! */
        if ([recv respondsToSelector:sel]) {
            NSMethodSignature *sig = [recv methodSignatureForSelector:sel];
            if (sig) {
                NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
                [inv setTarget:recv];
                [inv setSelector:sel];
                int slot = base + 2;
                NSUInteger nargs = sig.numberOfArguments;
                /* Hold strong refs for bridged objects across [inv invoke]. */
                id tmp_objs[16] = {nil};
                int ntmp = 0;
                int ok = 1;
                for (NSUInteger i = 2; i < nargs && ok; i++) {
                    const char *at = [sig getArgumentTypeAtIndex:i];
                    while (at && (*at == 'r' || *at == 'n' || *at == 'N' || *at == 'o' || *at == 'O' || *at == 'R' || *at == 'V')) at++;
                    if (!at) { ok = 0; break; }
                    char ch = at[0];
                    if (ch == '@' || ch == '#') {
                        id arg = mac32_unwrap_obj(x86_arg(c, slot++));
                        if (ntmp < 16) tmp_objs[ntmp++] = arg;
                        [inv setArgument:&arg atIndex:(NSInteger)i];
                    } else if (ch == ':') {
                        SEL sarg = mac32_unwrap_sel(x86_arg(c, slot++));
                        [inv setArgument:&sarg atIndex:(NSInteger)i];
                    } else if (ch == '*') {
                        const char *cs = x86_cstr(x86_arg(c, slot++));
                        [inv setArgument:&cs atIndex:(NSInteger)i];
                    } else if (ch == 'c' || ch == 'B') {
                        BOOL b = x86_arg(c, slot++) != 0;
                        [inv setArgument:&b atIndex:(NSInteger)i];
                    } else if (ch == 's' || ch == 'S') {
                        int16_t v = (int16_t)x86_arg(c, slot++);
                        [inv setArgument:&v atIndex:(NSInteger)i];
                    } else if (ch == 'i' || ch == 'I') {
                        int32_t v = (int32_t)x86_arg(c, slot++);
                        [inv setArgument:&v atIndex:(NSInteger)i];
                    } else if (ch == 'l' || ch == 'q') {
                        /* On arm64, NSInteger encodes as 'q' but i386 callers pass 1 32-bit slot. */
                        int64_t v = (int64_t)(int32_t)x86_arg(c, slot++);
                        [inv setArgument:&v atIndex:(NSInteger)i];
                    } else if (ch == 'L' || ch == 'Q') {
                        uint64_t v = (uint64_t)x86_arg(c, slot++);
                        [inv setArgument:&v atIndex:(NSInteger)i];
                    } else if (ch == 'f') {
                        float fv = x86_arg_f32(c, slot++);
                        [inv setArgument:&fv atIndex:(NSInteger)i];
                    } else if (ch == 'd') {
                        uint64_t bits = (uint64_t)x86_arg(c, slot) | ((uint64_t)x86_arg(c, slot + 1) << 32);
                        slot += 2;
                        double dv = 0.0; memcpy(&dv, &bits, 8);
                        [inv setArgument:&dv atIndex:(NSInteger)i];
                    } else if (ch == '{' && strstr(at, "CGRect")) {
                        NSRect rc = NSMakeRect(x86_arg_f32(c, slot), x86_arg_f32(c, slot + 1),
                                               x86_arg_f32(c, slot + 2), x86_arg_f32(c, slot + 3));
                        slot += 4;
                        [inv setArgument:&rc atIndex:(NSInteger)i];
                    } else if (ch == '{' && (strstr(at, "CGPoint") || strstr(at, "CGSize"))) {
                        NSPoint pt = NSMakePoint(x86_arg_f32(c, slot), x86_arg_f32(c, slot + 1));
                        slot += 2;
                        [inv setArgument:&pt atIndex:(NSInteger)i];
                    } else {
                        uint32_t p = x86_arg(c, slot++);
                        uintptr_t pv = p ? (uintptr_t)RT_PTR(p) : 0;
                        [inv setArgument:&pv atIndex:(NSInteger)i];
                    }
                }
                if (ok) {
                    [inv invoke];
                    const char *rt = sig.methodReturnType;
                    while (rt && (*rt == 'r' || *rt == 'V')) rt++;
                    if (is_stret) {
                        if (stret_va && rt && rt[0] == '{') {
                            if (strstr(rt, "CGRect")) {
                                NSRect rc = NSZeroRect;
                                [inv getReturnValue:&rc];
                                float out[4] = { (float)rc.origin.x, (float)rc.origin.y,
                                                 (float)rc.size.width, (float)rc.size.height };
                                memcpy(RT_PTR(stret_va), out, sizeof(out));
                            } else if (strstr(rt, "CGPoint") || strstr(rt, "CGSize")) {
                                NSPoint pt = NSZeroPoint;
                                [inv getReturnValue:&pt];
                                float out[2] = { (float)pt.x, (float)pt.y };
                                memcpy(RT_PTR(stret_va), out, sizeof(out));
                            } else if (sig.methodReturnLength > 0 && sig.methodReturnLength <= 16) {
                                void *rb = calloc(1, sig.methodReturnLength);
                                if (rb) {
                                    [inv getReturnValue:rb];
                                    memcpy(RT_PTR(stret_va), rb, sig.methodReturnLength);
                                    free(rb);
                                }
                            }
                        }
                        c->rax = stret_va;
                    } else if (rt && (rt[0] == '@' || rt[0] == '#')) {
                        __unsafe_unretained id res = nil;
                        [inv getReturnValue:&res];
                        c->rax = mac32_wrap_obj(res);
                    } else if (rt && rt[0] == '*') {
                        const char *cs = NULL;
                        [inv getReturnValue:&cs];
                        c->rax = mac32_alloc_cstr(cs);
                    } else if (rt && rt[0] == 'v') {
                        c->rax = 0;
                    } else if (rt && (rt[0] == 'c' || rt[0] == 'B')) {
                        BOOL bv = NO;
                        [inv getReturnValue:&bv];
                        c->rax = bv ? 1U : 0U;
                    } else if (rt && (rt[0] == 'q' || rt[0] == 'Q' || rt[0] == 'l' || rt[0] == 'L')) {
                        uint64_t rv = 0;
                        [inv getReturnValue:&rv];
                        c->rax = (uint32_t)rv;
                    } else if (rt && (rt[0] == 'i' || rt[0] == 'I' || rt[0] == 's' || rt[0] == 'S')) {
                        uint32_t rv = 0;
                        [inv getReturnValue:&rv];
                        c->rax = rv;
                    } else if (rt && rt[0] == 'f') {
                        float rv = 0.0f;
                        [inv getReturnValue:&rv];
                        fpu_push(c, (double)rv);
                        c->rax = 0;
                    } else if (rt && rt[0] == 'd') {
                        double rv = 0.0;
                        [inv getReturnValue:&rv];
                        fpu_push(c, rv);
                        c->rax = 0;
                    } else {
                        c->rax = 0;
                    }
                    (void)tmp_objs;
                    return;
                }
            }
        }
    }
    c->rax = stret_va;
}
static void m32_objc_msgSend(CPU64 *c, void *ud)       { (void)ud; mac32_msg_send_impl(c, 0); }
static void m32_objc_msgSend_stret(CPU64 *c, void *ud) { (void)ud; mac32_msg_send_impl(c, 1); }

static void m32_NSLog(CPU64 *c, void *ud) {
    (void)ud;
    id fmt = mac32_unwrap_obj(x86_arg(c, 0));
    if ([fmt isKindOfClass:[NSString class]]) {
        fprintf(stderr, "[NSLog32] %s\n", [(NSString *)fmt UTF8String]);
    }
}
static void m32_NSApplicationMain(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }

/* Register with leading '_' so Mach-O i386 imports match directly without colliding with PE32 Win32 APIs. */
static const Shim32Entry k_mac_legacy32_shims[] = {
    /* CoreFoundation */
    {"_CFStringCreateWithCString", m32_CFStringCreateWithCString},
    {"_CFStringGetLength", m32_CFStringGetLength},
    {"_CFStringGetCString", m32_CFStringGetCString},
    {"_CFRetain", m32_CFRetain}, {"_CFRelease", m32_CFRelease},
    {"_CFArrayCreate", m32_CFArrayCreate},
    {"_CFArrayGetCount", m32_CFArrayGetCount},
    {"_CFArrayGetValueAtIndex", m32_CFArrayGetValueAtIndex},
    {"_CFDictionaryCreateMutable", m32_CFDictionaryCreateMutable},
    {"_CFDictionarySetValue", m32_CFDictionarySetValue},
    {"_CFDictionaryGetValue", m32_CFDictionaryGetValue},
    {"_CFNumberCreate", m32_CFNumberCreate}, {"_CFNumberGetValue", m32_CFNumberGetValue},
    {"_CFBundleGetMainBundle", m32_CFBundleGetMainBundle},
    {"_CFBundleCopyBundleURL", m32_CFBundleCopyBundleURL},
    {"_CFURLCopyFileSystemPath", m32_CFURLCopyFileSystemPath},
    {"_CFRunLoopGetCurrent", m32_CFRunLoopGetCurrent},
    {"_CFRunLoopRun", m32_CFRunLoopRun}, {"_CFRunLoopStop", m32_CFRunLoopStop},
    {"_CFRunLoopRunInMode", m32_CFRunLoopRunInMode},
    /* Carbon HIToolbox Windows / Menus / Events */
    {"_CreateNewWindow", m32_CreateNewWindow}, {"_NewCWindow", m32_NewCWindow},
    {"_DisposeWindow", m32_DisposeWindow},
    {"_ShowWindow", m32_ShowWindow}, {"_HideWindow", m32_HideWindow}, {"_SelectWindow", m32_SelectWindow},
    {"_SetWindowTitleWithCFString", m32_SetWindowTitleWithCFString},
    {"_CopyWindowTitleAsCFString", m32_CopyWindowTitleAsCFString},
    {"_GetWindowBounds", m32_GetWindowBounds}, {"_SetWindowBounds", m32_SetWindowBounds},
    {"_MoveWindow", m32_MoveWindow}, {"_SizeWindow", m32_SizeWindow},
    {"_GetWindowPort", m32_GetWindowPort}, {"_SetPortWindowPort", m32_SetPortWindowPort},
    {"_GetWindowEventTarget", m32_GetWindowEventTarget},
    {"_GetApplicationEventTarget", m32_GetApplicationEventTarget},
    {"_InstallEventHandler", m32_InstallEventHandler}, {"_RemoveEventHandler", m32_noop_0},
    {"_RunApplicationEventLoop", m32_RunApplicationEventLoop},
    {"_QuitApplicationEventLoop", m32_QuitApplicationEventLoop},
    {"_GetEventClass", m32_GetEventClass}, {"_GetEventKind", m32_GetEventKind},
    {"_CallNextEventHandler", m32_CallNextEventHandler},
    {"_CreateNewMenu", m32_CreateNewMenu}, {"_InsertMenu", m32_noop_0},
    {"_AppendMenuItemTextWithCFString", m32_AppendMenuItemTextWithCFString},
    {"_CountMenuItems", m32_CountMenuItems},
    {"_GetMenuItemCommandID", m32_GetMenuItemCommandID},
    {"_SetMenuItemCommandID", m32_SetMenuItemCommandID},
    {"_DeleteMenu", m32_noop_0}, {"_ClearMenuBar", m32_noop_0}, {"_DrawMenuBar", m32_DrawMenuBar},
    /* QuickDraw */
    {"_SetPort", m32_SetPort}, {"_GetPort", m32_GetPort},
    {"_RGBForeColor", m32_RGBForeColor}, {"_RGBBackColor", m32_RGBBackColor},
    {"_PaintRect", m32_PaintRect}, {"_EraseRect", m32_EraseRect}, {"_FrameRect", m32_FrameRect},
    {"_GetCPixel", m32_GetCPixel}, {"_MoveTo", m32_MoveTo}, {"_LineTo", m32_LineTo},
    {"_QDFlushPortBuffer", m32_QDFlushPortBuffer},
    /* Carbon Memory Manager & Time */
    {"_NewPtr", m32_NewPtr}, {"_NewPtrClear", m32_NewPtr},
    {"_DisposePtr", m32_DisposePtr}, {"_GetPtrSize", m32_GetPtrSize},
    {"_NewHandle", m32_NewHandle}, {"_NewHandleClear", m32_NewHandle},
    {"_DisposeHandle", m32_DisposeHandle}, {"_HLock", m32_noop_0}, {"_HUnlock", m32_noop_0},
    {"_GetHandleSize", m32_GetHandleSize},
    {"_BlockMove", m32_BlockMove}, {"_BlockMoveData", m32_BlockMove},
    {"_TickCount", m32_TickCount}, {"_Microseconds", m32_Microseconds},
    {"_InitCursor", m32_noop_0}, {"_ShowCursor", m32_noop_0}, {"_HideCursor", m32_noop_0},
    /* Objective-C / Cocoa Runtime Bridge */
    {"_objc_getClass", m32_objc_getClass}, {"_objc_lookUpClass", m32_objc_getClass},
    {"_sel_registerName", m32_sel_registerName}, {"_sel_getName", m32_sel_getName},
    {"_object_getClass", m32_object_getClass}, {"_class_getName", m32_class_getName},
    {"_objc_msgSend", m32_objc_msgSend}, {"_objc_msgSend_stret", m32_objc_msgSend_stret},
    {"_objc_msgSend_fpret", m32_objc_msgSend},
    {"_NSLog", m32_NSLog}, {"_NSApplicationMain", m32_NSApplicationMain}, {"_NSBeep", m32_noop_0},
};

void rt_register_mac_legacy32(void) {
    rt_register_table32(k_mac_legacy32_shims, sizeof(k_mac_legacy32_shims) / sizeof(k_mac_legacy32_shims[0]));
}
#endif
