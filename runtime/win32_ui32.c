#ifdef ELF64_ARCH32
#include "runtime32_common.h"

#include <SDL.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

/* ---- 32-bit Win32 Window, Menu, Dialog, and GDI32 subsystem ---- */

#define UI32_MAX_CLASSES   64
#define UI32_MAX_WINDOWS   64
#define UI32_MAX_MENUS     64
#define UI32_MAX_MENU_ITMS 64
#define UI32_MAX_CTRLS     64
#define UI32_MAX_GDI       8192
#define UI32_MAX_DCS       1024
#define UI32_MAX_MSGS      256

#define UI32_HWND_BASE     0x41000000U
#define UI32_HMENU_BASE    0x42000000U
#define UI32_HDC_BASE      0x43000000U
#define UI32_HGDI_BASE     0x44000000U

#define WM_CREATE          0x0001U
#define WM_DESTROY         0x0002U
#define WM_SIZE            0x0005U
#define WM_PAINT           0x000FU
#define WM_CLOSE           0x0010U
#define WM_QUIT            0x0012U
#define WM_INPUT           0x00FFU
#define WM_KEYDOWN         0x0100U
#define WM_KEYUP           0x0101U
#define WM_CHAR            0x0102U
#define WM_SYSKEYDOWN      0x0104U
#define WM_SYSKEYUP        0x0105U
#define WM_INITDIALOG      0x0110U
#define WM_COMMAND         0x0111U
#define WM_MOUSEMOVE       0x0200U
#define WM_LBUTTONDOWN     0x0201U
#define WM_LBUTTONUP       0x0202U
#define WM_RBUTTONDOWN     0x0204U
#define WM_RBUTTONUP       0x0205U
#define WM_MBUTTONDOWN     0x0207U
#define WM_MBUTTONUP       0x0208U
#define WM_MOUSEWHEEL      0x020AU

extern uint32_t w32_wait_multi_impl(uint32_t cnt, uint32_t handles, uint32_t wait_all, uint32_t ms);

typedef struct {
    int      used;
    char     name[128];
    uint32_t wndproc;
    uint32_t style;
    uint32_t hbrush;
} WndClass32;

typedef struct {
    int      used;
    uint32_t id;
    uint32_t hwnd;
    uint32_t checked;
    char     text[256];
} DlgCtrl32;

typedef struct {
    int           used;
    uint32_t      hwnd;
    uint32_t      parent;
    uint32_t      wndproc;
    uint32_t      style;
    uint32_t      exstyle;
    uint32_t      hmenu;
    uint32_t      userdata;
    int           x, y, w, h;
    int           visible;
    int           is_dialog;
    int           dlg_ended;
    int32_t       dlg_result;
    char          title[256];
    SDL_Window   *sdl_win;
    SDL_Renderer *sdl_ren;
    SDL_Texture  *sdl_tex;
    uint32_t     *fb;
    int           fb_w, fb_h;
    DlgCtrl32     ctrls[UI32_MAX_CTRLS];
} Win32Wnd;

typedef struct {
    int      used;
    uint32_t id;
    uint32_t flags;
    uint32_t submenu;
    char     text[128];
} MenuItem32;

typedef struct {
    int        used;
    int        is_popup;
    int        count;
    MenuItem32 items[UI32_MAX_MENU_ITMS];
} Win32Menu;

typedef enum {
    GDI32_NONE = 0,
    GDI32_BRUSH,
    GDI32_PEN,
    GDI32_BITMAP,
    GDI32_FONT
} Gdi32Kind;

typedef struct {
    Gdi32Kind kind;
    uint32_t  color;   /* 0x00BBGGRR COLORREF */
    int       w, h;
    uint32_t *pixels;  /* ARGB8888 host pixels */
    uint32_t  guest_bits; /* 32-bit guest VA if DIBSection */
    size_t    guest_bytes;
} Gdi32Obj;

typedef struct {
    int      used;
    uint32_t hwnd;     /* 0 for memory DC */
    uint32_t sel_bmp;
    uint32_t sel_brush;
    uint32_t sel_pen;
    uint32_t sel_font;
    uint32_t text_color;
    uint32_t bk_color;
    int      bk_mode;
} Gdi32DC;

typedef struct {
    uint32_t hwnd, msg, wp, lp;
} Msg32;

static WndClass32 g_classes[UI32_MAX_CLASSES];
static Win32Wnd   g_wnds[UI32_MAX_WINDOWS];
static Win32Menu  g_menus[UI32_MAX_MENUS];
static Gdi32Obj   g_gdi[UI32_MAX_GDI];
static Gdi32DC    g_dcs[UI32_MAX_DCS];
static Msg32      g_msgq[UI32_MAX_MSGS];
static int        g_msg_head = 0, g_msg_tail = 0;
static int        g_quit_posted = 0;
static uint32_t   g_quit_code = 0;
static uint32_t   g_active_hwnd = 0;
static int        g_sdl_ready = -1; /* -1 uninit, 0 headless, 1 video ready */
static uint8_t    g_vk_down[256];
static uint8_t    g_vk_toggle[256];
static int32_t    g_mouse_x = 0, g_mouse_y = 0;
static uint32_t   g_mouse_btns = 0;
static int32_t    g_cursor_cnt = 0;
static int32_t    g_clip_active = 0, g_clip_l = 0, g_clip_t = 0, g_clip_r = 0, g_clip_b = 0;
static int32_t    g_raw_mouse_enabled = 0;

#define RAW_Q_SIZE 64
#define RAW_H_BASE 0x46000000U
typedef struct {
    int32_t  dx, dy;
    uint16_t btn_flags;
    uint16_t btn_data;
} RawMouseEv;
static RawMouseEv g_raw_q[RAW_Q_SIZE];
static uint32_t   g_raw_seq = 0;

static uint32_t raw_push_mouse(int32_t dx, int32_t dy, uint16_t flags, uint16_t data) {
    uint32_t seq = g_raw_seq++;
    uint32_t slot = seq % RAW_Q_SIZE;
    g_raw_q[slot] = (RawMouseEv){ dx, dy, flags, data };
    return RAW_H_BASE + (seq & 0x00FFFFFFU);
}

typedef struct { uint32_t va; size_t bytes; } DibFreeEnt;
#define DIB_FREE_MAX 256
static DibFreeEnt g_dib_free[DIB_FREE_MAX];
static int        g_dib_free_cnt = 0;

static uint32_t dib_alloc_bits(size_t sz) {
    if (!sz) sz = 16U;
    for (int i = 0; i < g_dib_free_cnt; i++) {
        if (g_dib_free[i].bytes >= sz && g_dib_free[i].bytes <= sz * 4U + 4096U) {
            uint32_t va = g_dib_free[i].va;
            g_dib_free[i] = g_dib_free[--g_dib_free_cnt];
            memset(RT_PTR(va), 0, sz);
            return va;
        }
    }
    return rt_alloc32(sz);
}
static void dib_free_bits(uint32_t va, size_t bytes) {
    if (!va || !bytes) return;
    if (g_dib_free_cnt < DIB_FREE_MAX) g_dib_free[g_dib_free_cnt++] = (DibFreeEnt){ va, bytes };
}

static uint32_t colorref_to_argb(uint32_t cr) {
    uint32_t r = cr & 0xFFU;
    uint32_t g = (cr >> 8) & 0xFFU;
    uint32_t b = (cr >> 16) & 0xFFU;
    return 0xFF000000U | (r << 16) | (g << 8) | b;
}

static uint32_t argb_to_colorref(uint32_t argb) {
    uint32_t r = (argb >> 16) & 0xFFU;
    uint32_t g = (argb >> 8) & 0xFFU;
    uint32_t b = argb & 0xFFU;
    return (b << 16) | (g << 8) | r;
}

int win32_ui32_is_headless(void) {
    if (g_sdl_ready >= 0) return g_sdl_ready == 0;
    const char *hl = getenv("ELF64_HEADLESS");
    const char *vd = getenv("SDL_VIDEODRIVER");
    if ((hl && hl[0] && hl[0] != '0') || (vd && strcmp(vd, "dummy") == 0)) {
        g_sdl_ready = 0;
        return 1;
    }
    if (SDL_InitSubSystem(SDL_INIT_VIDEO) == 0) {
        g_sdl_ready = 1;
        return 0;
    }
    g_sdl_ready = 0;
    return 1;
}

static Win32Wnd *wnd_from_hwnd(uint32_t hwnd) {
    if (hwnd < UI32_HWND_BASE || hwnd >= UI32_HWND_BASE + UI32_MAX_WINDOWS) return NULL;
    Win32Wnd *w = &g_wnds[hwnd - UI32_HWND_BASE];
    return w->used ? w : NULL;
}

static Win32Menu *menu_from_hmenu(uint32_t hm) {
    if (hm < UI32_HMENU_BASE || hm >= UI32_HMENU_BASE + UI32_MAX_MENUS) return NULL;
    Win32Menu *m = &g_menus[hm - UI32_HMENU_BASE];
    return m->used ? m : NULL;
}

static Gdi32DC *dc_from_hdc(uint32_t hdc) {
    if (hdc < UI32_HDC_BASE || hdc >= UI32_HDC_BASE + UI32_MAX_DCS) return NULL;
    Gdi32DC *dc = &g_dcs[hdc - UI32_HDC_BASE];
    return dc->used ? dc : NULL;
}

static Gdi32Obj *gdi_from_handle(uint32_t h) {
    if (h < UI32_HGDI_BASE || h >= UI32_HGDI_BASE + UI32_MAX_GDI) return NULL;
    Gdi32Obj *o = &g_gdi[h - UI32_HGDI_BASE];
    return o->kind != GDI32_NONE ? o : NULL;
}

static uint32_t gdi_alloc_handle(Gdi32Kind kind) {
    for (int i = 1; i < UI32_MAX_GDI; i++) {
        if (g_gdi[i].kind == GDI32_NONE) {
            memset(&g_gdi[i], 0, sizeof(g_gdi[i]));
            g_gdi[i].kind = kind;
            return UI32_HGDI_BASE + (uint32_t)i;
        }
    }
    return 0;
}

static void wnd_ensure_fb(Win32Wnd *w, int fw, int fh) {
    if (fw < 1) fw = 1;
    if (fh < 1) fh = 1;
    if (w->fb && w->fb_w == fw && w->fb_h == fh) return;
    free(w->fb);
    w->fb = (uint32_t *)calloc((size_t)fw * (size_t)fh, sizeof(uint32_t));
    w->fb_w = fw;
    w->fb_h = fh;
    if (w->sdl_ren) {
        if (w->sdl_tex) SDL_DestroyTexture(w->sdl_tex);
        w->sdl_tex = SDL_CreateTexture(w->sdl_ren, SDL_PIXELFORMAT_ARGB8888,
                                       SDL_TEXTUREACCESS_STREAMING, fw, fh);
    }
}

static void wnd_flush_sdl(Win32Wnd *w) {
    if (!w || !w->fb || !w->sdl_ren || !w->sdl_tex) return;
    SDL_UpdateTexture(w->sdl_tex, NULL, w->fb, w->fb_w * 4);
    SDL_RenderClear(w->sdl_ren);
    SDL_RenderCopy(w->sdl_ren, w->sdl_tex, NULL, NULL);
    SDL_RenderPresent(w->sdl_ren);
}

void win32_ui32_get_client_size(uint32_t hwnd, int *out_w, int *out_h) {
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (out_w) *out_w = (w && w->w > 0) ? w->w : 640;
    if (out_h) *out_h = (w && w->h > 0) ? w->h : 480;
}

void win32_ui32_present_argb(uint32_t hwnd, const uint32_t *argb, int w, int h, int pitch_px) {
    if (!argb || w <= 0 || h <= 0) return;
    Win32Wnd *wnd = wnd_from_hwnd(hwnd);
    if (!wnd && g_active_hwnd) wnd = wnd_from_hwnd(g_active_hwnd);
    if (!wnd) return;
    wnd_ensure_fb(wnd, w, h);
    if (!wnd->fb) return;
    int stride = (pitch_px >= w) ? pitch_px : w;
    for (int y = 0; y < h; y++) {
        memcpy(wnd->fb + (size_t)y * (size_t)w, argb + (size_t)y * (size_t)stride, (size_t)w * 4U);
    }
    wnd_flush_sdl(wnd);
}

uint32_t win32_ui32_readback_pixel(uint32_t hwnd, int x, int y) {
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w || !w->fb || x < 0 || y < 0 || x >= w->fb_w || y >= w->fb_h) return 0;
    return w->fb[(size_t)y * (size_t)w->fb_w + (size_t)x];
}

static void msgq_push(uint32_t hwnd, uint32_t msg, uint32_t wp, uint32_t lp) {
    int next = (g_msg_tail + 1) % UI32_MAX_MSGS;
    if (next == g_msg_head) return;
    g_msgq[g_msg_tail] = (Msg32){ hwnd, msg, wp, lp };
    g_msg_tail = next;
}

void win32_ui32_post_command(uint32_t hwnd, uint32_t cmd_id) {
    msgq_push(hwnd, WM_COMMAND, cmd_id & 0xFFFFU, 0);
}

static int msgq_pop(Msg32 *out, int remove_flag) {
    if (g_msg_head == g_msg_tail) return 0;
    *out = g_msgq[g_msg_head];
    if (remove_flag) g_msg_head = (g_msg_head + 1) % UI32_MAX_MSGS;
    return 1;
}

static uint8_t sdl_scancode_to_vk(SDL_Scancode sc) {
    if (sc >= SDL_SCANCODE_A && sc <= SDL_SCANCODE_Z) return (uint8_t)('A' + (sc - SDL_SCANCODE_A));
    if (sc >= SDL_SCANCODE_1 && sc <= SDL_SCANCODE_9) return (uint8_t)('1' + (sc - SDL_SCANCODE_1));
    if (sc == SDL_SCANCODE_0) return '0';
    if (sc >= SDL_SCANCODE_F1 && sc <= SDL_SCANCODE_F12) return (uint8_t)(0x70 + (sc - SDL_SCANCODE_F1));
    switch (sc) {
        case SDL_SCANCODE_RETURN:       return 0x0D;
        case SDL_SCANCODE_ESCAPE:       return 0x1B;
        case SDL_SCANCODE_BACKSPACE:    return 0x08;
        case SDL_SCANCODE_TAB:          return 0x09;
        case SDL_SCANCODE_SPACE:        return 0x20;
        case SDL_SCANCODE_LEFT:         return 0x25;
        case SDL_SCANCODE_UP:           return 0x26;
        case SDL_SCANCODE_RIGHT:        return 0x27;
        case SDL_SCANCODE_DOWN:         return 0x28;
        case SDL_SCANCODE_INSERT:       return 0x2D;
        case SDL_SCANCODE_DELETE:       return 0x2E;
        case SDL_SCANCODE_HOME:         return 0x24;
        case SDL_SCANCODE_END:          return 0x23;
        case SDL_SCANCODE_PAGEUP:       return 0x21;
        case SDL_SCANCODE_PAGEDOWN:     return 0x22;
        case SDL_SCANCODE_CAPSLOCK:     return 0x14;
        case SDL_SCANCODE_LSHIFT:       return 0xA0;
        case SDL_SCANCODE_RSHIFT:       return 0xA1;
        case SDL_SCANCODE_LCTRL:        return 0xA2;
        case SDL_SCANCODE_RCTRL:        return 0xA3;
        case SDL_SCANCODE_LALT:         return 0xA4;
        case SDL_SCANCODE_RALT:         return 0xA5;
        case SDL_SCANCODE_GRAVE:        return 0xC0;
        case SDL_SCANCODE_MINUS:        return 0xBD;
        case SDL_SCANCODE_EQUALS:       return 0xBB;
        case SDL_SCANCODE_LEFTBRACKET:  return 0xDB;
        case SDL_SCANCODE_RIGHTBRACKET: return 0xDD;
        case SDL_SCANCODE_BACKSLASH:    return 0xDC;
        case SDL_SCANCODE_SEMICOLON:    return 0xBA;
        case SDL_SCANCODE_APOSTROPHE:   return 0xDE;
        case SDL_SCANCODE_COMMA:        return 0xBC;
        case SDL_SCANCODE_PERIOD:       return 0xBE;
        case SDL_SCANCODE_SLASH:        return 0xBF;
        default:                        return 0;
    }
}

static void ui32_update_mod_vk(uint8_t vk, int down) {
    g_vk_down[vk] = down ? 1 : 0;
    if (vk == 0xA0 || vk == 0xA1) g_vk_down[0x10] = (g_vk_down[0xA0] || g_vk_down[0xA1]) ? 1 : 0;
    else if (vk == 0xA2 || vk == 0xA3) g_vk_down[0x11] = (g_vk_down[0xA2] || g_vk_down[0xA3]) ? 1 : 0;
    else if (vk == 0xA4 || vk == 0xA5) g_vk_down[0x12] = (g_vk_down[0xA4] || g_vk_down[0xA5]) ? 1 : 0;
    if (down && vk == 0x14) g_vk_toggle[0x14] ^= 1U;
}

static void ui32_pump_sdl(void) {
    if (win32_ui32_is_headless()) return;
    SDL_Event ev;
    while (SDL_PollEvent(&ev)) {
        if (ev.type == SDL_QUIT) {
            msgq_push(g_active_hwnd, WM_CLOSE, 0, 0);
            g_quit_posted = 1;
        } else if (ev.type == SDL_KEYDOWN || ev.type == SDL_KEYUP) {
            int down = (ev.type == SDL_KEYDOWN);
            uint8_t vk = sdl_scancode_to_vk(ev.key.keysym.scancode);
            if (vk) {
                ui32_update_mod_vk(vk, down);
                uint32_t msg = (vk == 0xA4 || vk == 0xA5 || vk == 0x12)
                               ? (down ? WM_SYSKEYDOWN : WM_SYSKEYUP)
                               : (down ? WM_KEYDOWN : WM_KEYUP);
                uint32_t lp = 1U | ((uint32_t)(ev.key.keysym.scancode & 0xFF) << 16);
                if (!down) lp |= 0xC0000000U;
                else if (ev.key.repeat) lp |= 0x40000000U;
                msgq_push(g_active_hwnd, msg, vk, lp);
            }
        } else if (ev.type == SDL_TEXTINPUT) {
            const uint8_t *s = (const uint8_t *)ev.text.text;
            while (*s) {
                uint8_t b0 = *s++;
                uint32_t cp = b0;
                if ((b0 & 0xE0U) == 0xC0U && (s[0] & 0xC0U) == 0x80U) {
                    cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(*s++ & 0x3FU);
                } else if ((b0 & 0xF0U) == 0xE0U && (s[0] & 0xC0U) == 0x80U && (s[1] & 0xC0U) == 0x80U) {
                    cp = ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(s[0] & 0x3FU) << 6) | (uint32_t)(s[1] & 0x3FU);
                    s += 2;
                } else if ((b0 & 0xF8U) == 0xF0U && s[0] && s[1] && s[2]) {
                    s += 3;
                    continue;
                }
                if (cp <= 0xFFFFU) msgq_push(g_active_hwnd, WM_CHAR, cp, 1U);
            }
        } else if (ev.type == SDL_MOUSEMOTION) {
            g_mouse_x = ev.motion.x;
            g_mouse_y = ev.motion.y;
            uint32_t lp = ((uint32_t)g_mouse_x & 0xFFFFU) | (((uint32_t)g_mouse_y & 0xFFFFU) << 16);
            msgq_push(g_active_hwnd, WM_MOUSEMOVE, g_mouse_btns, lp);
            if (g_raw_mouse_enabled && (ev.motion.xrel || ev.motion.yrel)) {
                uint32_t h = raw_push_mouse(ev.motion.xrel, ev.motion.yrel, 0, 0);
                msgq_push(g_active_hwnd, WM_INPUT, 0, h);
            }
        } else if (ev.type == SDL_MOUSEBUTTONDOWN || ev.type == SDL_MOUSEBUTTONUP) {
            int down = (ev.type == SDL_MOUSEBUTTONDOWN);
            g_mouse_x = ev.button.x;
            g_mouse_y = ev.button.y;
            uint32_t msg = 0, mk = 0;
            uint8_t vk = 0;
            uint16_t ri = 0;
            if (ev.button.button == SDL_BUTTON_LEFT) {
                msg = down ? WM_LBUTTONDOWN : WM_LBUTTONUP; mk = 0x0001U; vk = 0x01; ri = down ? 0x0001U : 0x0002U;
            } else if (ev.button.button == SDL_BUTTON_RIGHT) {
                msg = down ? WM_RBUTTONDOWN : WM_RBUTTONUP; mk = 0x0002U; vk = 0x02; ri = down ? 0x0004U : 0x0008U;
            } else if (ev.button.button == SDL_BUTTON_MIDDLE) {
                msg = down ? WM_MBUTTONDOWN : WM_MBUTTONUP; mk = 0x0010U; vk = 0x04; ri = down ? 0x0010U : 0x0020U;
            }
            if (msg) {
                if (down) g_mouse_btns |= mk; else g_mouse_btns &= ~mk;
                g_vk_down[vk] = down ? 1 : 0;
                uint32_t lp = ((uint32_t)g_mouse_x & 0xFFFFU) | (((uint32_t)g_mouse_y & 0xFFFFU) << 16);
                msgq_push(g_active_hwnd, msg, g_mouse_btns, lp);
                if (g_raw_mouse_enabled) {
                    uint32_t h = raw_push_mouse(0, 0, ri, 0);
                    msgq_push(g_active_hwnd, WM_INPUT, 0, h);
                }
            }
        } else if (ev.type == SDL_MOUSEWHEEL) {
            int32_t delta = ev.wheel.y * 120;
            uint32_t wp = ((uint32_t)(uint16_t)(int16_t)delta << 16) | (g_mouse_btns & 0xFFFFU);
            Win32Wnd *aw = wnd_from_hwnd(g_active_hwnd);
            int32_t sx = g_mouse_x + (aw ? aw->x : 0);
            int32_t sy = g_mouse_y + (aw ? aw->y : 0);
            uint32_t lp = ((uint32_t)sx & 0xFFFFU) | (((uint32_t)sy & 0xFFFFU) << 16);
            msgq_push(g_active_hwnd, WM_MOUSEWHEEL, wp, lp);
            if (g_raw_mouse_enabled) {
                uint32_t h = raw_push_mouse(0, 0, 0x0400U /* RI_MOUSE_WHEEL */, (uint16_t)(int16_t)delta);
                msgq_push(g_active_hwnd, WM_INPUT, 0, h);
            }
        } else if (ev.type == SDL_WINDOWEVENT && ev.window.event == SDL_WINDOWEVENT_SIZE_CHANGED) {
            Win32Wnd *aw = wnd_from_hwnd(g_active_hwnd);
            int nw = ev.window.data1, nh = ev.window.data2;
            if (aw && nw > 0 && nh > 0) {
                aw->w = nw;
                aw->h = nh;
                wnd_ensure_fb(aw, nw, nh);
                uint32_t lp = ((uint32_t)nw & 0xFFFFU) | (((uint32_t)nh & 0xFFFFU) << 16);
                msgq_push(aw->hwnd, WM_SIZE, 0U, lp);
            }
        }
    }
}

static uint32_t ui32_call_wndproc(CPU64 *c, Win32Wnd *w, uint32_t msg, uint32_t wp, uint32_t lp) {
    if (!w || !w->wndproc) return 0;
    uint32_t args[4] = { w->hwnd, msg, wp, lp };
    return rt_invoke_x86(c, w->wndproc, 4, args);
}

static DlgCtrl32 *dlg_find_ctrl(Win32Wnd *w, uint32_t id, int create) {
    if (!w) return NULL;
    for (int i = 0; i < UI32_MAX_CTRLS; i++) {
        if (w->ctrls[i].used && w->ctrls[i].id == id) return &w->ctrls[i];
    }
    if (!create) return NULL;
    for (int i = 0; i < UI32_MAX_CTRLS; i++) {
        if (!w->ctrls[i].used) {
            memset(&w->ctrls[i], 0, sizeof(w->ctrls[i]));
            w->ctrls[i].used = 1;
            w->ctrls[i].id = id;
            w->ctrls[i].hwnd = 0x45000000U + ((w->hwnd - UI32_HWND_BASE) << 8) + (uint32_t)i;
            return &w->ctrls[i];
        }
    }
    return NULL;
}

static uint32_t alloc_window(const char *cls_name, const char *title, uint32_t style, uint32_t exstyle,
                             int x, int y, int w, int h, uint32_t parent, uint32_t hmenu,
                             uint32_t wndproc_override, int is_dialog) {
    int slot = -1;
    for (int i = 1; i < UI32_MAX_WINDOWS; i++) {
        if (!g_wnds[i].used) { slot = i; break; }
    }
    if (slot < 0) return 0;
    Win32Wnd *wnd = &g_wnds[slot];
    memset(wnd, 0, sizeof(*wnd));
    wnd->used = 1;
    wnd->hwnd = UI32_HWND_BASE + (uint32_t)slot;
    wnd->parent = parent;
    wnd->style = style;
    wnd->exstyle = exstyle;
    wnd->hmenu = hmenu;
    wnd->x = (x == (int)0x80000000) ? 100 : x;
    wnd->y = (y == (int)0x80000000) ? 100 : y;
    wnd->w = (w <= 0 || w == (int)0x80000000) ? 640 : w;
    wnd->h = (h <= 0 || h == (int)0x80000000) ? 480 : h;
    wnd->is_dialog = is_dialog;
    if (title) snprintf(wnd->title, sizeof(wnd->title), "%s", title);
    if (wndproc_override) {
        wnd->wndproc = wndproc_override;
    } else if (cls_name) {
        for (int i = 0; i < UI32_MAX_CLASSES; i++) {
            if (g_classes[i].used && strcasecmp(g_classes[i].name, cls_name) == 0) {
                wnd->wndproc = g_classes[i].wndproc;
                break;
            }
        }
    }
    wnd_ensure_fb(wnd, wnd->w, wnd->h);
    if (!parent && !win32_ui32_is_headless()) {
        wnd->sdl_win = SDL_CreateWindow(wnd->title[0] ? wnd->title : "Win32 App",
                                        SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                                        wnd->w, wnd->h, SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE);
        if (wnd->sdl_win) {
            wnd->sdl_ren = SDL_CreateRenderer(wnd->sdl_win, -1, SDL_RENDERER_ACCELERATED);
            if (!wnd->sdl_ren) wnd->sdl_ren = SDL_CreateRenderer(wnd->sdl_win, -1, SDL_RENDERER_SOFTWARE);
            if (wnd->sdl_ren) {
                wnd->sdl_tex = SDL_CreateTexture(wnd->sdl_ren, SDL_PIXELFORMAT_ARGB8888,
                                                 SDL_TEXTUREACCESS_STREAMING, wnd->w, wnd->h);
            }
        }
    }
    if (!g_active_hwnd) g_active_hwnd = wnd->hwnd;
    return wnd->hwnd;
}

/* ---- Window class & lifecycle shims ---- */
static uint32_t register_class_common(uint32_t style, uint32_t wndproc, uint32_t hbrush, const char *name) {
    if (!name || !name[0]) return 0;
    for (int i = 0; i < UI32_MAX_CLASSES; i++) {
        if (g_classes[i].used && strcasecmp(g_classes[i].name, name) == 0) {
            g_classes[i].wndproc = wndproc;
            g_classes[i].style = style;
            g_classes[i].hbrush = hbrush;
            return (uint32_t)(0xC000 + i);
        }
    }
    for (int i = 0; i < UI32_MAX_CLASSES; i++) {
        if (!g_classes[i].used) {
            g_classes[i].used = 1;
            g_classes[i].style = style;
            g_classes[i].wndproc = wndproc;
            g_classes[i].hbrush = hbrush;
            snprintf(g_classes[i].name, sizeof(g_classes[i].name), "%s", name);
            return (uint32_t)(0xC000 + i);
        }
    }
    return 0;
}

static void u32_RegisterClassA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!lp) { c->rax = 0; return; }
    uint32_t style = R32(lp + 0), proc = R32(lp + 4), hbr = R32(lp + 28), name_p = R32(lp + 36);
    c->rax = register_class_common(style, proc, hbr, x86_cstr(name_p));
}
static void u32_RegisterClassW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!lp) { c->rax = 0; return; }
    char name[128]; x86_w16_to_u8(R32(lp + 36), name, sizeof(name));
    c->rax = register_class_common(R32(lp + 0), R32(lp + 4), R32(lp + 28), name);
}
static void u32_RegisterClassExA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!lp) { c->rax = 0; return; }
    c->rax = register_class_common(R32(lp + 4), R32(lp + 8), R32(lp + 32), x86_cstr(R32(lp + 40)));
}
static void u32_RegisterClassExW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lp = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!lp) { c->rax = 0; return; }
    char name[128]; x86_w16_to_u8(R32(lp + 40), name, sizeof(name));
    c->rax = register_class_common(R32(lp + 4), R32(lp + 8), R32(lp + 32), name);
}
static void u32_UnregisterClass(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 1; }

static void u32_CreateWindowExCommon(CPU64 *c, int wide) {
    uint32_t exstyle = x86_arg(c, 0), cls_p = x86_arg(c, 1), title_p = x86_arg(c, 2);
    uint32_t style = x86_arg(c, 3);
    int x = (int)(int32_t)x86_arg(c, 4), y = (int)(int32_t)x86_arg(c, 5);
    int w = (int)(int32_t)x86_arg(c, 6), h = (int)(int32_t)x86_arg(c, 7);
    uint32_t parent = x86_arg(c, 8), hmenu = x86_arg(c, 9), lpParam = x86_arg(c, 11);
    stdcall_clean(c, 12);
    char cls[128] = "", title[256] = "";
    if (cls_p >= 0x10000U) {
        if (wide) x86_w16_to_u8(cls_p, cls, sizeof(cls));
        else snprintf(cls, sizeof(cls), "%s", x86_cstr(cls_p));
    } else if (cls_p >= 0xC000U && cls_p < 0xC000U + UI32_MAX_CLASSES) {
        snprintf(cls, sizeof(cls), "%s", g_classes[cls_p - 0xC000U].name);
    }
    if (title_p) {
        if (wide) x86_w16_to_u8(title_p, title, sizeof(title));
        else snprintf(title, sizeof(title), "%s", x86_cstr(title_p));
    }
    uint32_t hwnd = alloc_window(cls, title, style, exstyle, x, y, w, h, parent, hmenu, 0, 0);
    Win32Wnd *wnd = wnd_from_hwnd(hwnd);
    if (wnd && wnd->wndproc) ui32_call_wndproc(c, wnd, WM_CREATE, 0, lpParam);
    c->rax = hwnd;
}
static void u32_CreateWindowExA(CPU64 *c, void *ud) { (void)ud; u32_CreateWindowExCommon(c, 0); }
static void u32_CreateWindowExW(CPU64 *c, void *ud) { (void)ud; u32_CreateWindowExCommon(c, 1); }

static void u32_DestroyWindow(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0); stdcall_clean(c, 1);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    if (w->wndproc) ui32_call_wndproc(c, w, WM_DESTROY, 0, 0);
    if (w->sdl_tex) SDL_DestroyTexture(w->sdl_tex);
    if (w->sdl_ren) SDL_DestroyRenderer(w->sdl_ren);
    if (w->sdl_win) SDL_DestroyWindow(w->sdl_win);
    free(w->fb);
    memset(w, 0, sizeof(*w));
    if (g_active_hwnd == hwnd) g_active_hwnd = 0;
    c->rax = 1;
}

static void u32_ShowWindow(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), cmd = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    int prev = w->visible;
    w->visible = (cmd != 0);
    if (w->sdl_win) { if (w->visible) SDL_ShowWindow(w->sdl_win); else SDL_HideWindow(w->sdl_win); }
    c->rax = (uint32_t)prev;
}
static void u32_UpdateWindow(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0); stdcall_clean(c, 1);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (w && w->wndproc) ui32_call_wndproc(c, w, WM_PAINT, 0, 0);
    if (w) wnd_flush_sdl(w);
    c->rax = 1;
}
static void u32_SetWindowTextA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), sp = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    snprintf(w->title, sizeof(w->title), "%s", sp ? x86_cstr(sp) : "");
    if (w->sdl_win) SDL_SetWindowTitle(w->sdl_win, w->title);
    c->rax = 1;
}
static void u32_SetWindowTextW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), wp = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    x86_w16_to_u8(wp, w->title, sizeof(w->title));
    if (w->sdl_win) SDL_SetWindowTitle(w->sdl_win, w->title);
    c->rax = 1;
}
static void u32_GetWindowTextA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), dst = x86_arg(c, 1), cap = x86_arg(c, 2); stdcall_clean(c, 3);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w || !dst || cap == 0) { c->rax = 0; return; }
    int n = snprintf((char *)RT_PTR(dst), cap, "%s", w->title);
    c->rax = (n >= 0 && (uint32_t)n < cap) ? (uint32_t)n : (cap - 1U);
}
static void u32_GetWindowTextW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), dst = x86_arg(c, 1), cap = x86_arg(c, 2); stdcall_clean(c, 3);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    c->rax = (w && dst && cap) ? (uint32_t)x86_u8_to_w16(w->title, dst, cap) : 0;
}
static void u32_GetWindowTextLength(CPU64 *c, void *ud) {
    (void)ud;
    Win32Wnd *w = wnd_from_hwnd(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = w ? (uint32_t)strlen(w->title) : 0;
}
static void u32_GetClientRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), rc = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!rc) { c->rax = 0; return; }
    W32(rc + 0, 0); W32(rc + 4, 0);
    W32(rc + 8, (uint32_t)(w ? w->w : 640));
    W32(rc + 12, (uint32_t)(w ? w->h : 480));
    c->rax = 1;
}
static void u32_GetWindowRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), rc = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!rc) { c->rax = 0; return; }
    int x = w ? w->x : 0, y = w ? w->y : 0;
    W32(rc + 0, (uint32_t)x); W32(rc + 4, (uint32_t)y);
    W32(rc + 8, (uint32_t)(x + (w ? w->w : 640)));
    W32(rc + 12, (uint32_t)(y + (w ? w->h : 480)));
    c->rax = 1;
}
static void u32_AdjustWindowRect(CPU64 *c, void *ud)   { (void)ud; stdcall_clean(c, 3); c->rax = 1; }
static void u32_AdjustWindowRectEx(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 4); c->rax = 1; }
static void u32_MoveWindow(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0);
    int x = (int)(int32_t)x86_arg(c, 1), y = (int)(int32_t)x86_arg(c, 2);
    int nw = (int)(int32_t)x86_arg(c, 3), nh = (int)(int32_t)x86_arg(c, 4);
    stdcall_clean(c, 6);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    w->x = x; w->y = y;
    if (nw > 0 && nh > 0) { w->w = nw; w->h = nh; wnd_ensure_fb(w, nw, nh); }
    if (w->sdl_win) SDL_SetWindowSize(w->sdl_win, w->w, w->h);
    c->rax = 1;
}
static void u32_SetWindowPos(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0);
    int nw = (int)(int32_t)x86_arg(c, 4), nh = (int)(int32_t)x86_arg(c, 5);
    uint32_t flags = x86_arg(c, 6);
    stdcall_clean(c, 7);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    if (!(flags & 1U /* SWP_NOSIZE */) && nw > 0 && nh > 0) {
        w->w = nw; w->h = nh; wnd_ensure_fb(w, nw, nh);
        if (w->sdl_win) SDL_SetWindowSize(w->sdl_win, w->w, w->h);
    }
    c->rax = 1;
}
static void u32_GetWindowLong(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0); int idx = (int)(int32_t)x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    if (idx == -16) c->rax = w->style;
    else if (idx == -20) c->rax = w->exstyle;
    else if (idx == -4) c->rax = w->wndproc;
    else if (idx == -21) c->rax = w->userdata;
    else c->rax = 0;
}
static void u32_SetWindowLong(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0); int idx = (int)(int32_t)x86_arg(c, 1);
    uint32_t val = x86_arg(c, 2); stdcall_clean(c, 3);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!w) { c->rax = 0; return; }
    uint32_t prev = 0;
    if (idx == -16) { prev = w->style; w->style = val; }
    else if (idx == -20) { prev = w->exstyle; w->exstyle = val; }
    else if (idx == -4) { prev = w->wndproc; w->wndproc = val; }
    else if (idx == -21) { prev = w->userdata; w->userdata = val; }
    c->rax = prev;
}

/* ---- Message loop & dispatch ---- */
static void u32_DefWindowProc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), msg = x86_arg(c, 1); stdcall_clean(c, 4);
    if (msg == WM_CLOSE) {
        Win32Wnd *w = wnd_from_hwnd(hwnd);
        if (w) { w->dlg_ended = 1; g_quit_posted = 1; }
    }
    c->rax = 0;
}
static void u32_SendMessage(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), msg = x86_arg(c, 1), wp = x86_arg(c, 2), lp = x86_arg(c, 3);
    stdcall_clean(c, 4);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    c->rax = w ? ui32_call_wndproc(c, w, msg, wp, lp) : 0;
}
static void u32_PostMessage(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), msg = x86_arg(c, 1), wp = x86_arg(c, 2), lp = x86_arg(c, 3);
    stdcall_clean(c, 4);
    msgq_push(hwnd, msg, wp, lp);
    c->rax = 1;
}
static void u32_PostQuitMessage(CPU64 *c, void *ud) {
    (void)ud;
    g_quit_code = x86_arg(c, 0); stdcall_clean(c, 1);
    g_quit_posted = 1;
    msgq_push(0, WM_QUIT, g_quit_code, 0);
}
static void write_msg32(uint32_t lpMsg, const Msg32 *m) {
    if (!lpMsg) return;
    memset(RT_PTR(lpMsg), 0, 28);
    W32(lpMsg + 0, m->hwnd);
    W32(lpMsg + 4, m->msg);
    W32(lpMsg + 8, m->wp);
    W32(lpMsg + 12, m->lp);
}
static void u32_PeekMessage(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lpMsg = x86_arg(c, 0), rem = x86_arg(c, 4); stdcall_clean(c, 5);
    ui32_pump_sdl();
    Msg32 m;
    if (msgq_pop(&m, (rem & 1U) != 0)) {
        write_msg32(lpMsg, &m);
        c->rax = 1;
    } else {
        c->rax = 0;
    }
}
static void u32_GetMessage(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lpMsg = x86_arg(c, 0); stdcall_clean(c, 4);
    Msg32 m;
    for (;;) {
        ui32_pump_sdl();
        if (msgq_pop(&m, 1)) break;
        if (g_quit_posted) {
            m = (Msg32){ 0, WM_QUIT, g_quit_code, 0 };
            break;
        }
        usleep(2000);
    }
    write_msg32(lpMsg, &m);
    c->rax = (m.msg == WM_QUIT) ? 0 : 1;
}
static void u32_TranslateMessage(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 0; }
static void u32_DispatchMessage(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t lpMsg = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!lpMsg) { c->rax = 0; return; }
    Win32Wnd *w = wnd_from_hwnd(R32(lpMsg + 0));
    c->rax = w ? ui32_call_wndproc(c, w, R32(lpMsg + 4), R32(lpMsg + 8), R32(lpMsg + 12)) : 0;
}

/* ---- Menus ---- */
static uint32_t alloc_menu(int is_popup) {
    for (int i = 1; i < UI32_MAX_MENUS; i++) {
        if (!g_menus[i].used) {
            memset(&g_menus[i], 0, sizeof(g_menus[i]));
            g_menus[i].used = 1;
            g_menus[i].is_popup = is_popup;
            return UI32_HMENU_BASE + (uint32_t)i;
        }
    }
    return 0;
}
static void u32_CreateMenu(CPU64 *c, void *ud)      { (void)ud; c->rax = alloc_menu(0); }
static void u32_CreatePopupMenu(CPU64 *c, void *ud) { (void)ud; c->rax = alloc_menu(1); }
static void u32_DestroyMenu(CPU64 *c, void *ud) {
    (void)ud;
    Win32Menu *m = menu_from_hmenu(x86_arg(c, 0)); stdcall_clean(c, 1);
    if (m) memset(m, 0, sizeof(*m));
    c->rax = m ? 1 : 0;
}
static void u32_AppendMenuCommon(CPU64 *c, int wide) {
    uint32_t hm = x86_arg(c, 0), flags = x86_arg(c, 1), id = x86_arg(c, 2), txt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    Win32Menu *m = menu_from_hmenu(hm);
    if (!m || m->count >= UI32_MAX_MENU_ITMS) { c->rax = 0; return; }
    MenuItem32 *it = &m->items[m->count++];
    it->used = 1; it->flags = flags; it->id = id;
    it->submenu = (flags & 0x10U /* MF_POPUP */) ? id : 0;
    if (txt) {
        if (wide) x86_w16_to_u8(txt, it->text, sizeof(it->text));
        else snprintf(it->text, sizeof(it->text), "%s", x86_cstr(txt));
    }
    c->rax = 1;
}
static void u32_AppendMenuA(CPU64 *c, void *ud) { (void)ud; u32_AppendMenuCommon(c, 0); }
static void u32_AppendMenuW(CPU64 *c, void *ud) { (void)ud; u32_AppendMenuCommon(c, 1); }
static void u32_InsertModifyMenu(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 5); c->rax = 1; }
static void ui32_sync_native_menu(uint32_t hwnd, uint32_t hm) {
    Win32Menu *top = menu_from_hmenu(hm);
    if (!top || win32_ui32_is_headless()) return;
    const char *top_t[UI32_MAX_MENU_ITMS];
    const char *itm_t[UI32_MAX_MENU_ITMS * 4];
    uint32_t    itm_id[UI32_MAX_MENU_ITMS * 4];
    int         itm_top[UI32_MAX_MENU_ITMS * 4];
    int nt = 0, ni = 0;
    for (int i = 0; i < top->count && nt < UI32_MAX_MENU_ITMS; i++) {
        top_t[nt] = top->items[i].text[0] ? top->items[i].text : "Menu";
        Win32Menu *sub = top->items[i].submenu ? menu_from_hmenu(top->items[i].submenu) : NULL;
        if (sub) {
            for (int j = 0; j < sub->count && ni < UI32_MAX_MENU_ITMS * 4; j++) {
                itm_t[ni] = sub->items[j].text;
                itm_id[ni] = sub->items[j].id;
                itm_top[ni] = nt;
                ni++;
            }
        }
        nt++;
    }
    mac32_native_sync_win32_menu(hwnd, top_t, nt, itm_t, itm_id, itm_top, ni);
}
static void u32_SetMenu(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), hm = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (w) { w->hmenu = hm; ui32_sync_native_menu(hwnd, hm); }
    c->rax = w ? 1 : 0;
}
static void u32_GetMenu(CPU64 *c, void *ud) {
    (void)ud;
    Win32Wnd *w = wnd_from_hwnd(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = w ? w->hmenu : 0;
}
static void u32_GetSubMenu(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hm = x86_arg(c, 0); int pos = (int)(int32_t)x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Menu *m = menu_from_hmenu(hm);
    c->rax = (m && pos >= 0 && pos < m->count) ? m->items[pos].submenu : 0;
}
static void u32_GetMenuItemCount(CPU64 *c, void *ud) {
    (void)ud;
    Win32Menu *m = menu_from_hmenu(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = m ? (uint32_t)m->count : 0xFFFFFFFFU;
}
static void u32_CheckEnableMenuItem(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hm = x86_arg(c, 0), id = x86_arg(c, 1), fl = x86_arg(c, 2); stdcall_clean(c, 3);
    Win32Menu *m = menu_from_hmenu(hm);
    if (!m) { c->rax = 0xFFFFFFFFU; return; }
    for (int i = 0; i < m->count; i++) {
        if (m->items[i].id == id || ((fl & 0x400U /* MF_BYPOSITION */) && (uint32_t)i == id)) {
            uint32_t prev = m->items[i].flags;
            m->items[i].flags = (prev & ~0x0BU) | (fl & 0x0BU);
            c->rax = prev & 0x0BU;
            return;
        }
    }
    c->rax = 0xFFFFFFFFU;
}
static void u32_GetMenuState(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hm = x86_arg(c, 0), id = x86_arg(c, 1), fl = x86_arg(c, 2); stdcall_clean(c, 3);
    Win32Menu *m = menu_from_hmenu(hm);
    if (!m) { c->rax = 0xFFFFFFFFU; return; }
    for (int i = 0; i < m->count; i++) {
        if (m->items[i].id == id || ((fl & 0x400U) && (uint32_t)i == id)) {
            c->rax = m->items[i].flags;
            return;
        }
    }
    c->rax = 0xFFFFFFFFU;
}
static void u32_DrawMenuBar(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0); stdcall_clean(c, 1);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (w && w->hmenu) ui32_sync_native_menu(hwnd, w->hmenu);
    c->rax = 1;
}
static void u32_TrackPopupMenu(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 7); c->rax = 1; }

/* ---- Dialogs ---- */
static void u32_DialogBoxCommon(CPU64 *c, int modal) {
    uint32_t parent = x86_arg(c, 2), dlgproc = x86_arg(c, 3), initParam = x86_arg(c, 4);
    stdcall_clean(c, 5);
    uint32_t hdlg = alloc_window(NULL, "Dialog", 0, 0, 100, 100, 400, 300, parent, 0, dlgproc, 1);
    Win32Wnd *w = wnd_from_hwnd(hdlg);
    if (!w) { c->rax = modal ? 0xFFFFFFFFU : 0; return; }
    if (dlgproc) ui32_call_wndproc(c, w, WM_INITDIALOG, 0, initParam);
    if (!modal) { c->rax = hdlg; return; }
    int guard = 0;
    while (w->used && !w->dlg_ended && guard++ < 256) {
        Msg32 m;
        if (!msgq_pop(&m, 1)) break;
        if (m.msg == WM_QUIT) { g_quit_posted = 1; break; }
        Win32Wnd *tw = wnd_from_hwnd(m.hwnd ? m.hwnd : hdlg);
        if (tw) ui32_call_wndproc(c, tw, m.msg, m.wp, m.lp);
    }
    int32_t res = w->dlg_result;
    free(w->fb);
    memset(w, 0, sizeof(*w));
    c->rax = (uint32_t)res;
}
static void u32_DialogBoxParam(CPU64 *c, void *ud)    { (void)ud; u32_DialogBoxCommon(c, 1); }
static void u32_CreateDialogParam(CPU64 *c, void *ud) { (void)ud; u32_DialogBoxCommon(c, 0); }
static void u32_EndDialog(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0); int32_t res = (int32_t)x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hdlg);
    if (w) { w->dlg_ended = 1; w->dlg_result = res; }
    c->rax = w ? 1 : 0;
}
static void u32_GetDlgItem(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1); stdcall_clean(c, 2);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 1);
    c->rax = ct ? ct->hwnd : 0;
}
static void u32_SetDlgItemTextA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1), sp = x86_arg(c, 2); stdcall_clean(c, 3);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 1);
    if (ct) snprintf(ct->text, sizeof(ct->text), "%s", sp ? x86_cstr(sp) : "");
    c->rax = ct ? 1 : 0;
}
static void u32_SetDlgItemTextW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1), wp = x86_arg(c, 2); stdcall_clean(c, 3);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 1);
    if (ct) x86_w16_to_u8(wp, ct->text, sizeof(ct->text));
    c->rax = ct ? 1 : 0;
}
static void u32_GetDlgItemTextA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1), dst = x86_arg(c, 2), cap = x86_arg(c, 3);
    stdcall_clean(c, 4);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 0);
    if (!ct || !dst || cap == 0) { c->rax = 0; return; }
    int n = snprintf((char *)RT_PTR(dst), cap, "%s", ct->text);
    c->rax = (n >= 0 && (uint32_t)n < cap) ? (uint32_t)n : (cap - 1U);
}
static void u32_GetDlgItemTextW(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1), dst = x86_arg(c, 2), cap = x86_arg(c, 3);
    stdcall_clean(c, 4);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 0);
    c->rax = (ct && dst && cap) ? (uint32_t)x86_u8_to_w16(ct->text, dst, cap) : 0;
}
static void u32_SetDlgItemInt(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1), val = x86_arg(c, 2), is_signed = x86_arg(c, 3);
    stdcall_clean(c, 4);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 1);
    if (ct) {
        if (is_signed) snprintf(ct->text, sizeof(ct->text), "%d", (int32_t)val);
        else snprintf(ct->text, sizeof(ct->text), "%u", val);
    }
    c->rax = ct ? 1 : 0;
}
static void u32_GetDlgItemInt(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1), pOk = x86_arg(c, 2), is_signed = x86_arg(c, 3);
    stdcall_clean(c, 4);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 0);
    if (!ct) { if (pOk) W32(pOk, 0); c->rax = 0; return; }
    char *end = NULL;
    long v = is_signed ? strtol(ct->text, &end, 10) : (long)strtoul(ct->text, &end, 10);
    if (pOk) W32(pOk, (end && end != ct->text) ? 1U : 0U);
    c->rax = (uint32_t)v;
}
static void u32_CheckDlgButton(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1), chk = x86_arg(c, 2); stdcall_clean(c, 3);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 1);
    if (ct) ct->checked = chk;
    c->rax = ct ? 1 : 0;
}
static void u32_IsDlgButtonChecked(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdlg = x86_arg(c, 0), id = x86_arg(c, 1); stdcall_clean(c, 2);
    DlgCtrl32 *ct = dlg_find_ctrl(wnd_from_hwnd(hdlg), id, 0);
    c->rax = ct ? ct->checked : 0;
}
static void u32_SendDlgItemMessage(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 5); c->rax = 0; }
static void u32_MessageBoxA(CPU64 *c, void *ud) {
    (void)ud;
    const char *msg = x86_cstr(x86_arg(c, 1)), *cap = x86_cstr(x86_arg(c, 2));
    uint32_t type = x86_arg(c, 3);
    stdcall_clean(c, 4);
    c->rax = (uint32_t)mac32_native_alert(cap ? cap : "", msg ? msg : "", type);
}
static void u32_MessageBoxW(CPU64 *c, void *ud) {
    (void)ud;
    char msg[256], cap[128];
    x86_w16_to_u8(x86_arg(c, 1), msg, sizeof(msg));
    x86_w16_to_u8(x86_arg(c, 2), cap, sizeof(cap));
    uint32_t type = x86_arg(c, 3);
    stdcall_clean(c, 4);
    c->rax = (uint32_t)mac32_native_alert(cap, msg, type);
}

/* ---- GDI32 (real ARGB8888 surfaces + DIBSection + Blit) ---- */
static uint32_t dc_alloc(uint32_t hwnd) {
    for (int i = 1; i < UI32_MAX_DCS; i++) {
        if (!g_dcs[i].used) {
            memset(&g_dcs[i], 0, sizeof(g_dcs[i]));
            g_dcs[i].used = 1;
            g_dcs[i].hwnd = hwnd;
            g_dcs[i].bk_color = 0x00FFFFFFU;
            return UI32_HDC_BASE + (uint32_t)i;
        }
    }
    return 0;
}
static uint32_t *dc_get_surface(Gdi32DC *dc, int *out_w, int *out_h) {
    if (!dc) return NULL;
    if (dc->hwnd) {
        Win32Wnd *w = wnd_from_hwnd(dc->hwnd);
        if (!w || !w->fb) return NULL;
        *out_w = w->fb_w; *out_h = w->fb_h;
        return w->fb;
    }
    Gdi32Obj *bmp = gdi_from_handle(dc->sel_bmp);
    if (!bmp || bmp->kind != GDI32_BITMAP) return NULL;
    *out_w = bmp->w; *out_h = bmp->h;
    return bmp->guest_bits ? (uint32_t *)RT_PTR(bmp->guest_bits) : bmp->pixels;
}

static void g32_GetDC(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0); stdcall_clean(c, 1);
    c->rax = dc_alloc(hwnd ? hwnd : g_active_hwnd);
}
static void g32_ReleaseDC(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), hdc = x86_arg(c, 1); stdcall_clean(c, 2);
    Gdi32DC *dc = dc_from_hdc(hdc);
    if (dc) {
        Win32Wnd *w = wnd_from_hwnd(hwnd ? hwnd : dc->hwnd);
        if (w) wnd_flush_sdl(w);
        dc->used = 0;
    }
    c->rax = 1;
}
static void g32_BeginPaint(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), lp = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t hdc = dc_alloc(hwnd);
    if (lp) {
        Win32Wnd *w = wnd_from_hwnd(hwnd);
        memset(RT_PTR(lp), 0, 64);
        W32(lp + 0, hdc);
        W32(lp + 16, (uint32_t)(w ? w->w : 640));
        W32(lp + 20, (uint32_t)(w ? w->h : 480));
    }
    c->rax = hdc;
}
static void g32_EndPaint(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), lp = x86_arg(c, 1); stdcall_clean(c, 2);
    if (lp) {
        Gdi32DC *dc = dc_from_hdc(R32(lp + 0));
        if (dc) dc->used = 0;
    }
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (w) wnd_flush_sdl(w);
    c->rax = 1;
}
static void g32_CreateCompatibleDC(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = dc_alloc(0); }
static void g32_DeleteDC(CPU64 *c, void *ud) {
    (void)ud;
    Gdi32DC *dc = dc_from_hdc(x86_arg(c, 0)); stdcall_clean(c, 1);
    if (dc) dc->used = 0;
    c->rax = dc ? 1 : 0;
}
static void g32_CreateCompatibleBitmap(CPU64 *c, void *ud) {
    (void)ud;
    int w = (int)(int32_t)x86_arg(c, 1), h = (int)(int32_t)x86_arg(c, 2); stdcall_clean(c, 3);
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    uint32_t hobj = gdi_alloc_handle(GDI32_BITMAP);
    Gdi32Obj *o = gdi_from_handle(hobj);
    if (o) { o->w = w; o->h = h; o->pixels = (uint32_t *)calloc((size_t)w * (size_t)h, 4U); }
    c->rax = hobj;
}
static void g32_CreateDIBSection(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t bmi = x86_arg(c, 1), ppv = x86_arg(c, 3); stdcall_clean(c, 6);
    int64_t w64 = bmi ? (int64_t)(int32_t)R32(bmi + 4) : 64;
    int64_t h64 = bmi ? (int64_t)(int32_t)R32(bmi + 8) : 64;
    if (h64 < 0) h64 = -h64;
    if (w64 < 1) w64 = 1;
    if (h64 < 1) h64 = 1;
    if (w64 > 16384 || h64 > 16384) { c->rax = 0; return; }
    int w = (int)w64, h = (int)h64;
    uint32_t hobj = gdi_alloc_handle(GDI32_BITMAP);
    Gdi32Obj *o = gdi_from_handle(hobj);
    if (o) {
        o->w = w; o->h = h;
        o->guest_bytes = (size_t)w * (size_t)h * 4U;
        o->guest_bits = dib_alloc_bits(o->guest_bytes);
        if (ppv) W32(ppv, o->guest_bits);
    }
    c->rax = hobj;
}
static void g32_CreateSolidBrush(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cr = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t hobj = gdi_alloc_handle(GDI32_BRUSH);
    Gdi32Obj *o = gdi_from_handle(hobj);
    if (o) o->color = cr;
    c->rax = hobj;
}
static void g32_CreatePen(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cr = x86_arg(c, 2); stdcall_clean(c, 3);
    uint32_t hobj = gdi_alloc_handle(GDI32_PEN);
    Gdi32Obj *o = gdi_from_handle(hobj);
    if (o) o->color = cr;
    c->rax = hobj;
}
static uint32_t g_stock_objs[24];
static void g32_GetStockObject(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = x86_arg(c, 0); stdcall_clean(c, 1);
    if (idx < 24 && g_stock_objs[idx]) { c->rax = g_stock_objs[idx]; return; }
    uint32_t cr = (idx == 0) ? 0x00FFFFFFU : (idx == 4 ? 0x00000000U : 0x00808080U);
    uint32_t hobj = gdi_alloc_handle(GDI32_BRUSH);
    Gdi32Obj *o = gdi_from_handle(hobj);
    if (o) o->color = cr;
    if (idx < 24) g_stock_objs[idx] = hobj;
    c->rax = hobj;
}
static void g32_SelectObject(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdc = x86_arg(c, 0), hobj = x86_arg(c, 1); stdcall_clean(c, 2);
    Gdi32DC *dc = dc_from_hdc(hdc);
    Gdi32Obj *o = gdi_from_handle(hobj);
    if (!dc || !o) { c->rax = 0; return; }
    uint32_t prev = 0;
    if (o->kind == GDI32_BITMAP) { prev = dc->sel_bmp; dc->sel_bmp = hobj; }
    else if (o->kind == GDI32_BRUSH) { prev = dc->sel_brush; dc->sel_brush = hobj; }
    else if (o->kind == GDI32_PEN) { prev = dc->sel_pen; dc->sel_pen = hobj; }
    else if (o->kind == GDI32_FONT) { prev = dc->sel_font; dc->sel_font = hobj; }
    c->rax = prev ? prev : hobj;
}
static void g32_DeleteObject(CPU64 *c, void *ud) {
    (void)ud;
    Gdi32Obj *o = gdi_from_handle(x86_arg(c, 0)); stdcall_clean(c, 1);
    if (o) {
        free(o->pixels);
        if (o->guest_bits) dib_free_bits(o->guest_bits, o->guest_bytes);
        memset(o, 0, sizeof(*o));
    }
    c->rax = o ? 1 : 0;
}
static void g32_FillRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdc = x86_arg(c, 0), rc = x86_arg(c, 1), hbr = x86_arg(c, 2); stdcall_clean(c, 3);
    int sw = 0, sh = 0;
    uint32_t *pix = dc_get_surface(dc_from_hdc(hdc), &sw, &sh);
    if (!pix || !rc) { c->rax = 0; return; }
    Gdi32Obj *br = gdi_from_handle(hbr);
    uint32_t argb = br ? colorref_to_argb(br->color) : 0xFFFFFFFFU;
    int x0 = (int)(int32_t)R32(rc + 0), y0 = (int)(int32_t)R32(rc + 4);
    int x1 = (int)(int32_t)R32(rc + 8), y1 = (int)(int32_t)R32(rc + 12);
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > sw) x1 = sw;
    if (y1 > sh) y1 = sh;
    for (int y = y0; y < y1; y++) {
        for (int x = x0; x < x1; x++) pix[(size_t)y * (size_t)sw + (size_t)x] = argb;
    }
    c->rax = 1;
}
static void g32_Rectangle(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdc = x86_arg(c, 0);
    int x0 = (int)(int32_t)x86_arg(c, 1), y0 = (int)(int32_t)x86_arg(c, 2);
    int x1 = (int)(int32_t)x86_arg(c, 3), y1 = (int)(int32_t)x86_arg(c, 4);
    stdcall_clean(c, 5);
    Gdi32DC *dc = dc_from_hdc(hdc);
    int sw = 0, sh = 0;
    uint32_t *pix = dc_get_surface(dc, &sw, &sh);
    if (!pix) { c->rax = 0; return; }
    Gdi32Obj *br = gdi_from_handle(dc->sel_brush);
    uint32_t argb = br ? colorref_to_argb(br->color) : 0xFFFFFFFFU;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > sw) x1 = sw;
    if (y1 > sh) y1 = sh;
    for (int y = y0; y < y1; y++) {
        for (int x = x0; x < x1; x++) pix[(size_t)y * (size_t)sw + (size_t)x] = argb;
    }
    c->rax = 1;
}
static void g32_SetPixel(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdc = x86_arg(c, 0);
    int x = (int)(int32_t)x86_arg(c, 1), y = (int)(int32_t)x86_arg(c, 2);
    uint32_t cr = x86_arg(c, 3); stdcall_clean(c, 4);
    int sw = 0, sh = 0;
    uint32_t *pix = dc_get_surface(dc_from_hdc(hdc), &sw, &sh);
    if (pix && x >= 0 && y >= 0 && x < sw && y < sh) pix[(size_t)y * (size_t)sw + (size_t)x] = colorref_to_argb(cr);
    c->rax = cr;
}
static void g32_GetPixel(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdc = x86_arg(c, 0);
    int x = (int)(int32_t)x86_arg(c, 1), y = (int)(int32_t)x86_arg(c, 2);
    stdcall_clean(c, 3);
    int sw = 0, sh = 0;
    uint32_t *pix = dc_get_surface(dc_from_hdc(hdc), &sw, &sh);
    if (pix && x >= 0 && y >= 0 && x < sw && y < sh) c->rax = argb_to_colorref(pix[(size_t)y * (size_t)sw + (size_t)x]);
    else c->rax = 0xFFFFFFFFU;
}
static void g32_BitBlt(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ddc = x86_arg(c, 0);
    int dx = (int)(int32_t)x86_arg(c, 1), dy = (int)(int32_t)x86_arg(c, 2);
    int bw = (int)(int32_t)x86_arg(c, 3), bh = (int)(int32_t)x86_arg(c, 4);
    uint32_t sdc = x86_arg(c, 5);
    int sx = (int)(int32_t)x86_arg(c, 6), sy = (int)(int32_t)x86_arg(c, 7);
    stdcall_clean(c, 9);
    int dw = 0, dh = 0, sw = 0, sh = 0;
    uint32_t *dp = dc_get_surface(dc_from_hdc(ddc), &dw, &dh);
    uint32_t *sp = dc_get_surface(dc_from_hdc(sdc), &sw, &sh);
    if (!dp || !sp) { c->rax = 0; return; }
    for (int y = 0; y < bh; y++) {
        int ty = dy + y, fy = sy + y;
        if (ty < 0 || ty >= dh || fy < 0 || fy >= sh) continue;
        for (int x = 0; x < bw; x++) {
            int tx = dx + x, fx = sx + x;
            if (tx < 0 || tx >= dw || fx < 0 || fx >= sw) continue;
            dp[(size_t)ty * (size_t)dw + (size_t)tx] = sp[(size_t)fy * (size_t)sw + (size_t)fx];
        }
    }
    c->rax = 1;
}
static void g32_StretchBlt(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 11); c->rax = 1; }
static void g32_StretchDIBits(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ddc = x86_arg(c, 0);
    int dx = (int)(int32_t)x86_arg(c, 1), dy = (int)(int32_t)x86_arg(c, 2);
    int dw = (int)(int32_t)x86_arg(c, 3), dh = (int)(int32_t)x86_arg(c, 4);
    int sw = (int)(int32_t)x86_arg(c, 7), sh = (int)(int32_t)x86_arg(c, 8);
    uint32_t bits_p = x86_arg(c, 9), bmi_p = x86_arg(c, 10);
    stdcall_clean(c, 13);
    int surf_w = 0, surf_h = 0;
    uint32_t *dp = dc_get_surface(dc_from_hdc(ddc), &surf_w, &surf_h);
    if (!dp || !bits_p || sw <= 0 || sh <= 0 || dw <= 0 || dh <= 0) { c->rax = 0; return; }
    int bpp = bmi_p ? (int)R16(bmi_p + 14) : 32;
    if (bpp != 32) { c->rax = 0; return; }
    const uint32_t *sp = (const uint32_t *)RT_PTR(bits_p);
    for (int y = 0; y < dh; y++) {
        int ty = dy + y;
        if (ty < 0 || ty >= surf_h) continue;
        int fy = (int)(((int64_t)y * sh) / dh);
        for (int x = 0; x < dw; x++) {
            int tx = dx + x;
            if (tx < 0 || tx >= surf_w) continue;
            int fx = (int)(((int64_t)x * sw) / dw);
            dp[(size_t)ty * (size_t)surf_w + (size_t)tx] = sp[(size_t)fy * (size_t)sw + (size_t)fx] | 0xFF000000U;
        }
    }
    c->rax = (uint32_t)sh;
}
static void g32_TextOutCommon(CPU64 *c, int wide) {
    uint32_t hdc = x86_arg(c, 0);
    int x = (int)(int32_t)x86_arg(c, 1), y = (int)(int32_t)x86_arg(c, 2);
    uint32_t sp = x86_arg(c, 3); int len = (int)(int32_t)x86_arg(c, 4);
    stdcall_clean(c, 5);
    Gdi32DC *dc = dc_from_hdc(hdc);
    int sw = 0, sh = 0;
    uint32_t *pix = dc_get_surface(dc, &sw, &sh);
    if (pix && sp && len != 0) {
        char buf[512];
        if (wide) {
            x86_w16_to_u8(sp, buf, sizeof(buf));
            if (len > 0 && (size_t)len < sizeof(buf)) buf[len] = '\0';
        } else {
            const char *s = x86_cstr(sp);
            size_t n = (len > 0) ? (size_t)len : (s ? strlen(s) : 0);
            if (n >= sizeof(buf)) n = sizeof(buf) - 1;
            if (s && n) memcpy(buf, s, n);
            buf[n] = '\0';
        }
        mac32_native_draw_text_argb(pix, sw, sh, x, y, buf, colorref_to_argb(dc->text_color));
    }
    c->rax = 1;
}
static void g32_TextOutA(CPU64 *c, void *ud) { (void)ud; g32_TextOutCommon(c, 0); }
static void g32_TextOutW(CPU64 *c, void *ud) { (void)ud; g32_TextOutCommon(c, 1); }
static void g32_DrawTextCommon(CPU64 *c, int wide) {
    uint32_t hdc = x86_arg(c, 0), sp = x86_arg(c, 1);
    int len = (int)(int32_t)x86_arg(c, 2);
    uint32_t rc = x86_arg(c, 3);
    stdcall_clean(c, 5);
    Gdi32DC *dc = dc_from_hdc(hdc);
    int sw = 0, sh = 0;
    uint32_t *pix = dc_get_surface(dc, &sw, &sh);
    if (pix && sp && rc) {
        char buf[512];
        if (wide) x86_w16_to_u8(sp, buf, sizeof(buf));
        else {
            const char *s = x86_cstr(sp);
            size_t n = (len >= 0) ? (size_t)len : (s ? strlen(s) : 0);
            if (n >= sizeof(buf)) n = sizeof(buf) - 1;
            if (s && n) memcpy(buf, s, n);
            buf[n] = '\0';
        }
        int x = (int)(int32_t)R32(rc + 0), y = (int)(int32_t)R32(rc + 4);
        mac32_native_draw_text_argb(pix, sw, sh, x, y, buf, colorref_to_argb(dc->text_color));
    }
    c->rax = 16;
}
static void g32_DrawTextA(CPU64 *c, void *ud) { (void)ud; g32_DrawTextCommon(c, 0); }
static void g32_DrawTextW(CPU64 *c, void *ud) { (void)ud; g32_DrawTextCommon(c, 1); }
static void g32_SetBkMode(CPU64 *c, void *ud) {
    (void)ud;
    Gdi32DC *dc = dc_from_hdc(x86_arg(c, 0));
    int mode = (int)(int32_t)x86_arg(c, 1); stdcall_clean(c, 2);
    int prev = dc ? dc->bk_mode : 1;
    if (dc) dc->bk_mode = mode;
    c->rax = (uint32_t)prev;
}
static void g32_SetTextColor(CPU64 *c, void *ud) {
    (void)ud;
    Gdi32DC *dc = dc_from_hdc(x86_arg(c, 0));
    uint32_t cr = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t prev = dc ? dc->text_color : 0;
    if (dc) dc->text_color = cr;
    c->rax = prev;
}
static void g32_SetBkColor(CPU64 *c, void *ud) {
    (void)ud;
    Gdi32DC *dc = dc_from_hdc(x86_arg(c, 0));
    uint32_t cr = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t prev = dc ? dc->bk_color : 0x00FFFFFFU;
    if (dc) dc->bk_color = cr;
    c->rax = prev;
}
static void g32_GetDeviceCaps(CPU64 *c, void *ud) {
    (void)ud;
    int idx = (int)(int32_t)x86_arg(c, 1); stdcall_clean(c, 2);
    if (idx == 12 /* BITSPIXEL */) c->rax = 32;
    else if (idx == 8 /* HORZRES */) c->rax = 1920;
    else if (idx == 10 /* VERTRES */) c->rax = 1080;
    else if (idx == 88 || idx == 90 /* LOGPIXELS */) c->rax = 96;
    else c->rax = 1;
}
static void g32_InvalidateRect(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 3); c->rax = 1; }
static void g32_ValidateRect(CPU64 *c, void *ud)   { (void)ud; stdcall_clean(c, 2); c->rax = 1; }

/* ---- Misc User32 / WinMM 32-bit helpers ---- */
static void u32_GetSystemMetrics(CPU64 *c, void *ud) {
    (void)ud;
    int idx = (int)(int32_t)x86_arg(c, 0); stdcall_clean(c, 1);
    c->rax = (idx == 0) ? 1920U : ((idx == 1) ? 1080U : 0U);
}
static void u32_GetKeyState(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t vk = x86_arg(c, 0) & 0xFFU; stdcall_clean(c, 1);
    uint16_t st = (g_vk_down[vk] ? 0x8000U : 0U) | (g_vk_toggle[vk] ? 0x0001U : 0U);
    c->rax = (uint32_t)(int32_t)(int16_t)st;
}
static void u32_GetCursorPos(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pt = x86_arg(c, 0); stdcall_clean(c, 1);
    Win32Wnd *w = wnd_from_hwnd(g_active_hwnd);
    if (pt) {
        W32(pt + 0, (uint32_t)(g_mouse_x + (w ? w->x : 0)));
        W32(pt + 4, (uint32_t)(g_mouse_y + (w ? w->y : 0)));
    }
    c->rax = 1;
}
static void u32_SetCursorPos(CPU64 *c, void *ud) {
    (void)ud;
    int32_t sx = (int32_t)x86_arg(c, 0), sy = (int32_t)x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(g_active_hwnd);
    int32_t cx = sx - (w ? w->x : 0);
    int32_t cy = sy - (w ? w->y : 0);
    g_mouse_x = cx;
    g_mouse_y = cy;
    if (w && w->sdl_win && !win32_ui32_is_headless()) SDL_WarpMouseInWindow(w->sdl_win, cx, cy);
    c->rax = 1;
}
static void u32_ScreenToClient(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), pt = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!pt) { c->rax = 0; return; }
    int32_t x = (int32_t)R32(pt + 0) - (w ? w->x : 0);
    int32_t y = (int32_t)R32(pt + 4) - (w ? w->y : 0);
    W32(pt + 0, (uint32_t)x);
    W32(pt + 4, (uint32_t)y);
    c->rax = 1;
}
static void u32_ClientToScreen(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 0), pt = x86_arg(c, 1); stdcall_clean(c, 2);
    Win32Wnd *w = wnd_from_hwnd(hwnd);
    if (!pt) { c->rax = 0; return; }
    int32_t x = (int32_t)R32(pt + 0) + (w ? w->x : 0);
    int32_t y = (int32_t)R32(pt + 4) + (w ? w->y : 0);
    W32(pt + 0, (uint32_t)x);
    W32(pt + 4, (uint32_t)y);
    c->rax = 1;
}
static void u32_ShowCursor(CPU64 *c, void *ud) {
    (void)ud;
    int32_t show = (int32_t)x86_arg(c, 0); stdcall_clean(c, 1);
    if (show) g_cursor_cnt++;
    else g_cursor_cnt--;
    if (!win32_ui32_is_headless()) SDL_ShowCursor(g_cursor_cnt >= 0 ? SDL_ENABLE : SDL_DISABLE);
    c->rax = (uint32_t)g_cursor_cnt;
}
static void u32_ClipCursor(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t rc = x86_arg(c, 0); stdcall_clean(c, 1);
    if (rc) {
        g_clip_l = (int32_t)R32(rc + 0); g_clip_t = (int32_t)R32(rc + 4);
        g_clip_r = (int32_t)R32(rc + 8); g_clip_b = (int32_t)R32(rc + 12);
        g_clip_active = 1;
    } else {
        g_clip_active = 0;
    }
    c->rax = 1;
}
static void u32_GetClipCursor(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t rc = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!rc) { c->rax = 0; return; }
    W32(rc + 0, (uint32_t)(g_clip_active ? g_clip_l : 0));
    W32(rc + 4, (uint32_t)(g_clip_active ? g_clip_t : 0));
    W32(rc + 8, (uint32_t)(g_clip_active ? g_clip_r : 1920));
    W32(rc + 12, (uint32_t)(g_clip_active ? g_clip_b : 1080));
    c->rax = 1;
}
static void u32_RegisterRawInputDevices(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t devs = x86_arg(c, 0), cnt = x86_arg(c, 1), cbsz = x86_arg(c, 2);
    stdcall_clean(c, 3);
    if (devs && cnt > 0 && cbsz >= 12U) {
        for (uint32_t i = 0; i < cnt; i++) {
            uint32_t d = devs + i * cbsz;
            uint16_t page = R16(d + 0), usage = R16(d + 2);
            uint32_t flags = R32(d + 4);
            if (page == 1U && usage == 2U) g_raw_mouse_enabled = (flags & 1U /* RIDEV_REMOVE */) ? 0 : 1;
        }
    }
    c->rax = 1;
}
static void u32_GetRawInputData(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hraw = x86_arg(c, 0), cmd = x86_arg(c, 1), pdata = x86_arg(c, 2), pcb = x86_arg(c, 3);
    stdcall_clean(c, 5);
    uint32_t need = (cmd == 0x10000005U /* RID_HEADER */) ? 16U : 40U;
    if (!pcb) { c->rax = 0xFFFFFFFFU; return; }
    if (!pdata) { W32(pcb, need); c->rax = 0U; return; }
    if (R32(pcb) < need) { W32(pcb, need); c->rax = 0xFFFFFFFFU; return; }
    memset(RT_PTR(pdata), 0, need);
    W32(pdata + 0, 0U /* RIM_TYPEMOUSE */);
    W32(pdata + 4, 40U);
    W32(pdata + 8, 1U);
    if (need == 40U && hraw >= RAW_H_BASE && hraw < RAW_H_BASE + 0x01000000U) {
        const RawMouseEv *ev = &g_raw_q[(hraw - RAW_H_BASE) % RAW_Q_SIZE];
        W16(pdata + 16 + 4, ev->btn_flags);
        W16(pdata + 16 + 6, ev->btn_data);
        W32(pdata + 16 + 12, (uint32_t)ev->dx);
        W32(pdata + 16 + 16, (uint32_t)ev->dy);
    }
    W32(pcb, need);
    c->rax = need;
}
static void u32_MsgWaitForMultipleObjects(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t cnt = x86_arg(c, 0), handles = x86_arg(c, 1), wait_all = x86_arg(c, 2), ms = x86_arg(c, 3);
    stdcall_clean(c, 5);
    ui32_pump_sdl();
    if (g_msg_head != g_msg_tail) { c->rax = cnt; return; }
    if (ms == 0U) {
        c->rax = (cnt > 0 && handles) ? w32_wait_multi_impl(cnt, handles, wait_all, 0U) : 0x102U;
        return;
    }
    struct timeval tv0, tv1;
    gettimeofday(&tv0, NULL);
    for (;;) {
        uint32_t slice = 5U;
        if (ms != 0xFFFFFFFFU) {
            gettimeofday(&tv1, NULL);
            uint64_t elapsed = (uint64_t)(tv1.tv_sec - tv0.tv_sec) * 1000ULL +
                               (uint64_t)(tv1.tv_usec - tv0.tv_usec) / 1000ULL;
            if (elapsed >= ms) { c->rax = 0x102U /* WAIT_TIMEOUT */; return; }
            uint32_t rem = (uint32_t)(ms - elapsed);
            if (rem < slice) slice = rem;
        }
        if (cnt > 0 && handles) {
            uint32_t r = w32_wait_multi_impl(cnt, handles, wait_all, slice);
            if (r != 0x102U) { c->rax = r; return; }
        } else {
            usleep(slice * 1000U);
        }
        ui32_pump_sdl();
        if (g_msg_head != g_msg_tail || g_quit_posted) { c->rax = cnt; return; }
    }
}
static void u32_ret1_0(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void u32_ret1_1(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 1; }
static void u32_ret1_2(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 1; }
static void u32_ret0_1(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 0; }
static void u32_ret1_4(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 4); c->rax = 1; }
static void u32_ret1_6(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 6); c->rax = 1; }
static void u32_GetActiveWnd(CPU64 *c, void *ud) { (void)ud; c->rax = g_active_hwnd; }
static void u32_IsWindow(CPU64 *c, void *ud) {
    (void)ud;
    Win32Wnd *w = wnd_from_hwnd(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = w ? 1 : 0;
}
static void u32_IsWindowVisible(CPU64 *c, void *ud) {
    (void)ud;
    Win32Wnd *w = wnd_from_hwnd(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = (w && w->visible) ? 1 : 0;
}
static void u32_timeGetTime(CPU64 *c, void *ud) {
    (void)ud;
    struct timeval tv; gettimeofday(&tv, NULL);
    c->rax = (uint32_t)((uint64_t)tv.tv_sec * 1000ULL + (uint64_t)tv.tv_usec / 1000ULL);
}
static void u32_FindWindowCommon(CPU64 *c, int wide) {
    uint32_t cls_p = x86_arg(c, 0), title_p = x86_arg(c, 1);
    stdcall_clean(c, 2);
    char want_t[256] = "";
    if (title_p) {
        if (wide) x86_w16_to_u8(title_p, want_t, sizeof(want_t));
        else snprintf(want_t, sizeof(want_t), "%s", x86_cstr(title_p));
    }
    (void)cls_p;
    for (int i = 1; i < UI32_MAX_WINDOWS; i++) {
        if (!g_wnds[i].used) continue;
        if (!want_t[0] || strcasecmp(g_wnds[i].title, want_t) == 0) {
            c->rax = g_wnds[i].hwnd;
            return;
        }
    }
    c->rax = 0;
}
static void u32_FindWindowA(CPU64 *c, void *ud) { (void)ud; u32_FindWindowCommon(c, 0); }
static void u32_FindWindowW(CPU64 *c, void *ud) { (void)ud; u32_FindWindowCommon(c, 1); }
static void u32_SystemParametersInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t action = x86_arg(c, 0), pv = x86_arg(c, 2);
    stdcall_clean(c, 4);
    if (action == 48U /* SPI_GETWORKAREA */ && pv) {
        W32(pv + 0, 0); W32(pv + 4, 0); W32(pv + 8, 1920U); W32(pv + 12, 1080U);
    }
    c->rax = 1;
}
static void g32_GetObject(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 0), cb = x86_arg(c, 1), pv = x86_arg(c, 2);
    stdcall_clean(c, 3);
    Gdi32Obj *o = gdi_from_handle(h);
    if (!o) { c->rax = 0; return; }
    if (o->kind == GDI32_BITMAP) {
        if (pv && cb >= 24U) {
            memset(RT_PTR(pv), 0, 24U);
            W32(pv + 4, (uint32_t)o->w);
            W32(pv + 8, (uint32_t)o->h);
            W32(pv + 12, (uint32_t)o->w * 4U);
            W16(pv + 16, 1U);
            W16(pv + 18, 32U);
            W32(pv + 20, o->guest_bits);
        }
        c->rax = 24U;
        return;
    }
    c->rax = 0;
}
static void g32_GetDIBits(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hbmp = x86_arg(c, 1), start = x86_arg(c, 2), lines = x86_arg(c, 3);
    uint32_t bits = x86_arg(c, 4), bmi = x86_arg(c, 5);
    stdcall_clean(c, 7);
    Gdi32Obj *o = gdi_from_handle(hbmp);
    const uint32_t *px = o ? (o->pixels ? o->pixels : (const uint32_t *)(o->guest_bits ? RT_PTR(o->guest_bits) : NULL)) : NULL;
    if (!o || o->kind != GDI32_BITMAP || !px || o->w <= 0 || o->h <= 0) { c->rax = 0; return; }
    int32_t bh = bmi ? (int32_t)R32(bmi + 8) : o->h;
    int top_down = (bh < 0);
    if (bmi) {
        W32(bmi + 4, (uint32_t)o->w);
        W32(bmi + 8, (uint32_t)o->h);
        W16(bmi + 12, 1U);
        W16(bmi + 14, 32U);
        W32(bmi + 20, (uint32_t)o->w * (uint32_t)o->h * 4U);
    }
    if (!bits) { c->rax = 1; return; }
    uint32_t copied = 0;
    for (uint32_t row = 0; row < lines; row++) {
        int y = (int)(start + row);
        if (y >= o->h) break;
        int sy = top_down ? y : (o->h - 1 - y);
        memcpy((uint8_t *)RT_PTR(bits) + (size_t)row * (size_t)o->w * 4U,
               px + (size_t)sy * (size_t)o->w, (size_t)o->w * 4U);
        copied++;
    }
    c->rax = copied;
}

static void u32_CallWindowProc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t fn = x86_arg(c, 0), hwnd = x86_arg(c, 1), msg = x86_arg(c, 2), wp = x86_arg(c, 3), lp = x86_arg(c, 4);
    stdcall_clean(c, 5);
    if (fn && rt_is_lifted_code((uint64_t)fn)) {
        uint32_t args[4] = { hwnd, msg, wp, lp };
        c->rax = rt_invoke_x86(c, fn, 4, args);
    } else c->rax = 0;
}
static void u32_GetParent(CPU64 *c, void *ud) {
    (void)ud;
    Win32Wnd *w = wnd_from_hwnd(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = w ? w->parent : 0;
}
static void u32_GetWindowThreadProcessId(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ppid = x86_arg(c, 1); stdcall_clean(c, 2);
    if (ppid) W32(ppid, 1000U);
    c->rax = 1U;
}
static void u32_GetMonitorInfoA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t mi = x86_arg(c, 1); stdcall_clean(c, 2);
    if (mi) {
        W32(mi + 4, 0); W32(mi + 8, 0); W32(mi + 12, 1920U); W32(mi + 16, 1080U);
        W32(mi + 20, 0); W32(mi + 24, 0); W32(mi + 28, 1920U); W32(mi + 32, 1080U);
        W32(mi + 36, 1U /* MONITORINFOF_PRIMARY */);
    }
    c->rax = 1;
}
static void u32_SetRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t rc = x86_arg(c, 0);
    uint32_t l = x86_arg(c, 1), t = x86_arg(c, 2), r = x86_arg(c, 3), b = x86_arg(c, 4);
    stdcall_clean(c, 5);
    if (rc) { W32(rc, l); W32(rc + 4, t); W32(rc + 8, r); W32(rc + 12, b); }
    c->rax = 1;
}
static uint32_t g_regmsg_next = 0xC100U;
static void u32_RegisterWindowMessageA(CPU64 *c, void *ud) {
    (void)ud; stdcall_clean(c, 1); c->rax = g_regmsg_next++;
}
static uint32_t g_clip32_data = 0;
static void u32_SetClipboardData(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h = x86_arg(c, 1); stdcall_clean(c, 2);
    g_clip32_data = h;
    c->rax = h;
}
static void u32_GetClipboardData(CPU64 *c, void *ud) {
    (void)ud; stdcall_clean(c, 1); c->rax = g_clip32_data;
}
static void u32_SetActiveWindow(CPU64 *c, void *ud) {
    (void)ud; uint32_t h = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t prev = g_active_hwnd; if (h) g_active_hwnd = h; c->rax = prev;
}
static void u32_WindowFromPoint(CPU64 *c, void *ud) {
    (void)ud; stdcall_clean(c, 2); c->rax = g_active_hwnd;
}
static void u32_ret0_2(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 0; }
static void u32_ret0_3(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 3); c->rax = 0; }
static void u32_ret0_4(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 4); c->rax = 0; }
static void u32_ret0_5(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 5); c->rax = 0; }
static void u32_ret0_7(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 7); c->rax = 0; }
static void u32_ret0_9(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 9); c->rax = 0; }
static void u32_ret1_3(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 3); c->rax = 1; }
static void u32_ret1_5(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 5); c->rax = 1; }
static void u32_EnumDisplaySettingsA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t mode = x86_arg(c, 1), dm = x86_arg(c, 2); stdcall_clean(c, 3);
    if (mode != 0xFFFFFFFFU && mode != 0xFFFFFFFEU && mode > 0U) { c->rax = 0; return; }
    if (dm) {
        W16(dm + 36, 156); W32(dm + 40, 0x001C0000U);
        W32(dm + 104, 32U); W32(dm + 108, 1280U); W32(dm + 112, 720U); W32(dm + 120, 60U);
    }
    c->rax = 1;
}
static void g32_CreateBitmap(CPU64 *c, void *ud) {
    (void)ud;
    int w = (int)x86_arg(c, 0), h = (int)x86_arg(c, 1); stdcall_clean(c, 5);
    if (w < 1) w = 1; if (h < 1) h = 1;
    uint32_t hb = gdi_alloc_handle(GDI32_BITMAP);
    Gdi32Obj *o = gdi_from_handle(hb);
    if (o) { o->w = w; o->h = h; o->pixels = (uint32_t *)calloc((size_t)w * (size_t)h, 4U); }
    c->rax = hb;
}
static void g32_CreateFontCommon(CPU64 *c) {
    int fh = (int)(int32_t)x86_arg(c, 0);
    stdcall_clean(c, 14);
    if (fh < 0) fh = -fh;
    if (fh < 8) fh = 16;
    if (fh > 128) fh = 128;
    uint32_t hf = gdi_alloc_handle(GDI32_FONT);
    Gdi32Obj *o = gdi_from_handle(hf);
    if (o) o->h = fh;
    c->rax = hf;
}
static void g32_CreateFontA(CPU64 *c, void *ud) { (void)ud; g32_CreateFontCommon(c); }
static void g32_CreateFontW(CPU64 *c, void *ud) { (void)ud; g32_CreateFontCommon(c); }
static void g32_GetTextColor(CPU64 *c, void *ud) {
    (void)ud; Gdi32DC *dc = dc_from_hdc(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = dc ? dc->text_color : 0U;
}
static void g32_GetBkColor(CPU64 *c, void *ud) {
    (void)ud; Gdi32DC *dc = dc_from_hdc(x86_arg(c, 0)); stdcall_clean(c, 1);
    c->rax = dc ? dc->bk_color : 0x00FFFFFFU;
}
static void g32_GetTextExtentPoint32A(CPU64 *c, void *ud) {
    (void)ud;
    int len = (int)x86_arg(c, 2); uint32_t psz = x86_arg(c, 3); stdcall_clean(c, 4);
    if (psz) { W32(psz + 0, (uint32_t)(len > 0 ? len * 8 : 8)); W32(psz + 4, 16U); }
    c->rax = 1;
}
static void g32_GetTextMetricsCommon(CPU64 *c, size_t sz) {
    uint32_t hdc = x86_arg(c, 0), tm = x86_arg(c, 1); stdcall_clean(c, 2);
    Gdi32DC *dc = dc_from_hdc(hdc);
    Gdi32Obj *fo = dc ? gdi_from_handle(dc->sel_font) : NULL;
    uint32_t fh = (fo && fo->h > 0) ? (uint32_t)fo->h : 16U;
    uint32_t asc = (fh * 4U) / 5U, desc = fh - asc, cw = (fh * 3U) / 5U;
    if (cw < 6U) cw = 6U;
    if (tm) {
        memset(RT_PTR(tm), 0, sz);
        W32(tm + 0, fh); W32(tm + 4, asc); W32(tm + 8, desc);
        W32(tm + 20, cw); W32(tm + 24, fh);
    }
    c->rax = 1;
}
static void g32_GetTextMetricsA(CPU64 *c, void *ud) { (void)ud; g32_GetTextMetricsCommon(c, 56); }
static void g32_GetTextMetricsW(CPU64 *c, void *ud) { (void)ud; g32_GetTextMetricsCommon(c, 60); }
static void g32_GetCharABCWidths(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hdc = x86_arg(c, 0), first = x86_arg(c, 1), last = x86_arg(c, 2), out = x86_arg(c, 3);
    stdcall_clean(c, 4);
    Gdi32DC *dc = dc_from_hdc(hdc);
    Gdi32Obj *fo = dc ? gdi_from_handle(dc->sel_font) : NULL;
    uint32_t cw = (fo && fo->h > 0) ? ((uint32_t)fo->h * 3U) / 5U : 9U;
    if (cw < 6U) cw = 6U;
    if (out && last >= first && last - first < 1024U) {
        for (uint32_t i = 0; i <= last - first; i++) {
            uint32_t ch = first + i;
            uint32_t b = (ch == ' ') ? (cw / 2U) : cw;
            W32(out + i * 12U + 0, 0U); W32(out + i * 12U + 4, b); W32(out + i * 12U + 8, 1U);
        }
    }
    c->rax = 1;
}
static void g32_ExtTextOutCommon(CPU64 *c, int wide) {
    uint32_t hdc = x86_arg(c, 0);
    int x = (int)(int32_t)x86_arg(c, 1), y = (int)(int32_t)x86_arg(c, 2);
    uint32_t opts = x86_arg(c, 3), lprc = x86_arg(c, 4), sp = x86_arg(c, 5);
    int len = (int)(int32_t)x86_arg(c, 6);
    stdcall_clean(c, 8);
    Gdi32DC *dc = dc_from_hdc(hdc);
    int sw = 0, sh = 0;
    uint32_t *pix = dc_get_surface(dc, &sw, &sh);
    if (pix) {
        if ((opts & 2U /* ETO_OPAQUE */) && lprc) {
            int l = (int)(int32_t)R32(lprc + 0), t = (int)(int32_t)R32(lprc + 4);
            int r = (int)(int32_t)R32(lprc + 8), b = (int)(int32_t)R32(lprc + 12);
            if (l < 0) l = 0;
            if (t < 0) t = 0;
            if (r > sw) r = sw;
            if (b > sh) b = sh;
            uint32_t bg = colorref_to_argb(dc->bk_color) & 0x00FFFFFFU;
            for (int py = t; py < b; py++)
                for (int px = l; px < r; px++)
                    pix[(size_t)py * (size_t)sw + (size_t)px] = bg;
        }
        if (sp && len > 0) {
            char buf[512];
            if (wide) {
                int k = 0;
                for (int i = 0; i < len && k < (int)sizeof(buf) - 4; i++) {
                    uint16_t ch = R16(sp + (uint32_t)i * 2U);
                    if (ch == 0) break;
                    if (ch < 0x80U) buf[k++] = (char)ch;
                    else if (ch < 0x800U) {
                        buf[k++] = (char)(0xC0U | (ch >> 6));
                        buf[k++] = (char)(0x80U | (ch & 0x3FU));
                    } else {
                        buf[k++] = (char)(0xE0U | (ch >> 12));
                        buf[k++] = (char)(0x80U | ((ch >> 6) & 0x3FU));
                        buf[k++] = (char)(0x80U | (ch & 0x3FU));
                    }
                }
                buf[k] = '\0';
            } else {
                const char *s = x86_cstr(sp);
                size_t n = (size_t)len;
                if (n >= sizeof(buf)) n = sizeof(buf) - 1;
                if (s && n) memcpy(buf, s, n);
                buf[n] = '\0';
            }
            if (buf[0]) mac32_native_draw_text_argb(pix, sw, sh, x, y, buf, colorref_to_argb(dc->text_color));
        }
    }
    c->rax = 1;
}
static void g32_ExtTextOutA(CPU64 *c, void *ud) { (void)ud; g32_ExtTextOutCommon(c, 0); }
static void g32_ExtTextOutW(CPU64 *c, void *ud) { (void)ud; g32_ExtTextOutCommon(c, 1); }
static void g32_GetGlyphOutlineA(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t gm = x86_arg(c, 3); stdcall_clean(c, 7);
    if (gm) { memset(RT_PTR(gm), 0, 20); W32(gm + 0, 8U); W32(gm + 4, 14U); W16(gm + 16, 8U); }
    c->rax = 0;
}

static const Shim32Entry k_win32_ui32_shims[] = {
    /* Windows */
    {"RegisterClassA", u32_RegisterClassA}, {"RegisterClassW", u32_RegisterClassW},
    {"RegisterClassExA", u32_RegisterClassExA}, {"RegisterClassExW", u32_RegisterClassExW},
    {"UnregisterClassA", u32_UnregisterClass}, {"UnregisterClassW", u32_UnregisterClass},
    {"CreateWindowExA", u32_CreateWindowExA}, {"CreateWindowExW", u32_CreateWindowExW},
    {"DestroyWindow", u32_DestroyWindow}, {"ShowWindow", u32_ShowWindow}, {"UpdateWindow", u32_UpdateWindow},
    {"SetWindowTextA", u32_SetWindowTextA}, {"SetWindowTextW", u32_SetWindowTextW},
    {"GetWindowTextA", u32_GetWindowTextA}, {"GetWindowTextW", u32_GetWindowTextW},
    {"GetWindowTextLengthA", u32_GetWindowTextLength}, {"GetWindowTextLengthW", u32_GetWindowTextLength},
    {"GetClientRect", u32_GetClientRect}, {"GetWindowRect", u32_GetWindowRect},
    {"AdjustWindowRect", u32_AdjustWindowRect}, {"AdjustWindowRectEx", u32_AdjustWindowRectEx},
    {"MoveWindow", u32_MoveWindow}, {"SetWindowPos", u32_SetWindowPos},
    {"GetWindowLongA", u32_GetWindowLong}, {"GetWindowLongW", u32_GetWindowLong},
    {"SetWindowLongA", u32_SetWindowLong}, {"SetWindowLongW", u32_SetWindowLong},
    {"DefWindowProcA", u32_DefWindowProc}, {"DefWindowProcW", u32_DefWindowProc},
    {"SendMessageA", u32_SendMessage}, {"SendMessageW", u32_SendMessage},
    {"PostMessageA", u32_PostMessage}, {"PostMessageW", u32_PostMessage},
    {"PostQuitMessage", u32_PostQuitMessage},
    {"PeekMessageA", u32_PeekMessage}, {"PeekMessageW", u32_PeekMessage},
    {"GetMessageA", u32_GetMessage}, {"GetMessageW", u32_GetMessage},
    {"TranslateMessage", u32_TranslateMessage},
    {"DispatchMessageA", u32_DispatchMessage}, {"DispatchMessageW", u32_DispatchMessage},
    /* Menus */
    {"CreateMenu", u32_CreateMenu}, {"CreatePopupMenu", u32_CreatePopupMenu},
    {"DestroyMenu", u32_DestroyMenu},
    {"AppendMenuA", u32_AppendMenuA}, {"AppendMenuW", u32_AppendMenuW},
    {"InsertMenuA", u32_InsertModifyMenu}, {"InsertMenuW", u32_InsertModifyMenu},
    {"ModifyMenuA", u32_InsertModifyMenu}, {"ModifyMenuW", u32_InsertModifyMenu},
    {"SetMenu", u32_SetMenu}, {"GetMenu", u32_GetMenu}, {"GetSubMenu", u32_GetSubMenu},
    {"GetMenuItemCount", u32_GetMenuItemCount},
    {"CheckMenuItem", u32_CheckEnableMenuItem}, {"EnableMenuItem", u32_CheckEnableMenuItem},
    {"GetMenuState", u32_GetMenuState},
    {"DrawMenuBar", u32_DrawMenuBar}, {"TrackPopupMenu", u32_TrackPopupMenu},
    /* Dialogs */
    {"DialogBoxParamA", u32_DialogBoxParam}, {"DialogBoxParamW", u32_DialogBoxParam},
    {"DialogBoxIndirectParamA", u32_DialogBoxParam}, {"DialogBoxIndirectParamW", u32_DialogBoxParam},
    {"CreateDialogParamA", u32_CreateDialogParam}, {"CreateDialogParamW", u32_CreateDialogParam},
    {"EndDialog", u32_EndDialog}, {"GetDlgItem", u32_GetDlgItem},
    {"SetDlgItemTextA", u32_SetDlgItemTextA}, {"SetDlgItemTextW", u32_SetDlgItemTextW},
    {"GetDlgItemTextA", u32_GetDlgItemTextA}, {"GetDlgItemTextW", u32_GetDlgItemTextW},
    {"SetDlgItemInt", u32_SetDlgItemInt}, {"GetDlgItemInt", u32_GetDlgItemInt},
    {"CheckDlgButton", u32_CheckDlgButton}, {"IsDlgButtonChecked", u32_IsDlgButtonChecked},
    {"SendDlgItemMessageA", u32_SendDlgItemMessage}, {"SendDlgItemMessageW", u32_SendDlgItemMessage},
    {"MessageBoxA", u32_MessageBoxA}, {"MessageBoxW", u32_MessageBoxW},
    /* GDI32 */
    {"GetDC", g32_GetDC}, {"ReleaseDC", g32_ReleaseDC},
    {"BeginPaint", g32_BeginPaint}, {"EndPaint", g32_EndPaint},
    {"InvalidateRect", g32_InvalidateRect}, {"ValidateRect", g32_ValidateRect},
    {"CreateCompatibleDC", g32_CreateCompatibleDC}, {"DeleteDC", g32_DeleteDC},
    {"CreateCompatibleBitmap", g32_CreateCompatibleBitmap}, {"CreateDIBSection", g32_CreateDIBSection},
    {"CreateSolidBrush", g32_CreateSolidBrush}, {"CreatePen", g32_CreatePen},
    {"GetStockObject", g32_GetStockObject}, {"SelectObject", g32_SelectObject},
    {"DeleteObject", g32_DeleteObject},
    {"FillRect", g32_FillRect}, {"Rectangle", g32_Rectangle},
    {"SetPixel", g32_SetPixel}, {"GetPixel", g32_GetPixel},
    {"BitBlt", g32_BitBlt}, {"StretchBlt", g32_StretchBlt}, {"StretchDIBits", g32_StretchDIBits},
    {"TextOutA", g32_TextOutA}, {"TextOutW", g32_TextOutW},
    {"DrawTextA", g32_DrawTextA}, {"DrawTextW", g32_DrawTextW},
    {"SetBkMode", g32_SetBkMode}, {"SetTextColor", g32_SetTextColor}, {"SetBkColor", g32_SetBkColor},
    {"GetDeviceCaps", g32_GetDeviceCaps},
    {"GetObjectA", g32_GetObject}, {"GetObjectW", g32_GetObject}, {"GetDIBits", g32_GetDIBits},
    {"SetDIBits", u32_ret0_7}, {"CreateBitmap", g32_CreateBitmap}, {"CreateFontA", g32_CreateFontA}, {"CreateFontW", g32_CreateFontW},
    {"CreateRectRgn", u32_ret1_4}, {"SetRectRgn", u32_ret1_5},
    {"ExtTextOutA", g32_ExtTextOutA}, {"ExtTextOutW", g32_ExtTextOutW},
    {"GetBkColor", g32_GetBkColor}, {"GetTextColor", g32_GetTextColor},
    {"GetCharABCWidthsA", g32_GetCharABCWidths}, {"GetCharABCWidthsW", g32_GetCharABCWidths},
    {"GetGlyphOutlineA", g32_GetGlyphOutlineA}, {"GetGlyphOutlineW", g32_GetGlyphOutlineA},
    {"GetTextExtentPoint32A", g32_GetTextExtentPoint32A}, {"GetTextExtentPoint32W", g32_GetTextExtentPoint32A},
    {"GetTextMetricsA", g32_GetTextMetricsA}, {"GetTextMetricsW", g32_GetTextMetricsW},
    {"AddFontMemResourceEx", u32_ret1_4}, {"RemoveFontMemResourceEx", u32_ret1_1}, {"RemoveFontResourceA", u32_ret1_1},
    {"AddFontResourceA", u32_ret1_1}, {"EnumFontFamiliesExA", u32_ret0_5},
    {"MoveToEx", u32_ret1_4}, {"Polygon", u32_ret1_3}, {"Polyline", u32_ret1_3},
    {"SetMapMode", u32_ret1_2}, {"SetTextAlign", u32_ret0_2}, {"SetViewportOrgEx", u32_ret1_4},
    /* Misc User32 / WinMM */
    {"FindWindowA", u32_FindWindowA}, {"FindWindowW", u32_FindWindowW},
    {"SystemParametersInfoA", u32_SystemParametersInfo}, {"SystemParametersInfoW", u32_SystemParametersInfo},
    {"CallWindowProcA", u32_CallWindowProc}, {"CallWindowProcW", u32_CallWindowProc}, {"GetParent", u32_GetParent},
    {"ChangeDisplaySettingsExA", u32_ret0_5}, {"EnumDisplaySettingsA", u32_EnumDisplaySettingsA},
    {"FlashWindowEx", u32_ret1_1}, {"LoadStringA", u32_ret0_4},
    {"GetWindowThreadProcessId", u32_GetWindowThreadProcessId}, {"GetMonitorInfoA", u32_GetMonitorInfoA},
    {"SetRect", u32_SetRect}, {"RegisterWindowMessageA", u32_RegisterWindowMessageA},
    {"OpenClipboard", u32_ret1_1}, {"CloseClipboard", u32_ret1_0}, {"EmptyClipboard", u32_ret1_0},
    {"SetClipboardData", u32_SetClipboardData}, {"GetClipboardData", u32_GetClipboardData},
    {"ChangeDisplaySettingsA", u32_ret0_2}, {"ActivateKeyboardLayout", u32_ret0_2},
    {"GetKeyboardLayout", u32_ret0_1}, {"GetKeyboardLayoutList", u32_ret0_2},
    {"LoadKeyboardLayoutA", u32_ret0_2}, {"MapVirtualKeyExA", u32_ret0_3},
    {"CopyIcon", u32_ret1_1}, {"CreateIconIndirect", u32_ret1_1}, {"DestroyCursor", u32_ret1_1},
    {"DestroyIcon", u32_ret1_1}, {"DrawIconEx", u32_ret0_9}, {"GetIconInfo", u32_ret0_2},
    {"LoadCursorFromFileA", u32_ret1_1},
    {"EnumWindows", u32_ret1_2}, {"EnumChildWindows", u32_ret1_3}, {"FlashWindow", u32_ret0_2},
    {"GetDesktopWindow", u32_GetActiveWnd}, {"GetShellWindow", u32_GetActiveWnd},
    {"GetFocus", u32_GetActiveWnd}, {"SetActiveWindow", u32_SetActiveWindow},
    {"GetGUIThreadInfo", u32_ret0_2}, {"IsWindowEnabled", u32_ret1_1},
    {"MsgWaitForMultipleObjects", u32_MsgWaitForMultipleObjects}, {"WindowFromPoint", u32_WindowFromPoint},
    {"GetSystemMetrics", u32_GetSystemMetrics},
    {"GetKeyState", u32_GetKeyState}, {"GetAsyncKeyState", u32_GetKeyState},
    {"GetCursorPos", u32_GetCursorPos}, {"SetCursorPos", u32_SetCursorPos},
    {"ScreenToClient", u32_ScreenToClient}, {"ClientToScreen", u32_ClientToScreen},
    {"ClipCursor", u32_ClipCursor}, {"GetClipCursor", u32_GetClipCursor},
    {"RegisterRawInputDevices", u32_RegisterRawInputDevices}, {"GetRawInputData", u32_GetRawInputData},
    {"SetTimer", u32_ret1_4}, {"KillTimer", u32_ret1_2},
    {"LoadCursorA", u32_ret1_2}, {"LoadCursorW", u32_ret1_2},
    {"LoadIconA", u32_ret1_2}, {"LoadIconW", u32_ret1_2},
    {"LoadImageA", u32_ret1_6}, {"LoadImageW", u32_ret1_6},
    {"SetCursor", u32_ret1_1}, {"ShowCursor", u32_ShowCursor},
    {"SetCapture", u32_ret1_1}, {"ReleaseCapture", u32_ret1_0},
    {"GetForegroundWindow", u32_GetActiveWnd}, {"GetActiveWindow", u32_GetActiveWnd},
    {"SetFocus", u32_ret1_1}, {"SetForegroundWindow", u32_ret1_1},
    {"IsWindow", u32_IsWindow}, {"IsWindowVisible", u32_IsWindowVisible}, {"IsIconic", u32_ret0_1},
    {"timeGetTime", u32_timeGetTime}, {"timeBeginPeriod", u32_ret0_1}, {"timeEndPeriod", u32_ret0_1},
};

void rt_register_win32_ui32(void) {
    rt_register_table32(k_win32_ui32_shims, sizeof(k_win32_ui32_shims) / sizeof(k_win32_ui32_shims[0]));
}
#endif
