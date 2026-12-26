#include "runtime64.h"
#include "win64_abi.h"

#include <CoreGraphics/CoreGraphics.h>
#include <CoreText/CoreText.h>
#include <ctype.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void w_gdi_ret0(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void w_gdi_ret1(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }

typedef struct { int w, h, bpp, top_down; size_t stride; void *bits; } GdiBmp;
typedef struct {
    CTFontRef ct;
    int       height, ascent, descent, leading, ave_w, max_w, weight;
} GdiFont;
typedef struct {
    int      in_use;
    uint64_t hbmp;
    uint64_t hfont;
    uint32_t text_color;
    uint32_t bk_color;
    int      bk_mode;
    uint32_t text_align;
    int      cur_x, cur_y;
} GdiDC;
typedef struct {
    char      family[128];
    CGFontRef cg;
} AddedFont;

#define GDI_MAX_BMPS  2048
#define GDI_MAX_DCS   2048
#define GDI_MAX_FONTS 2048

static GdiBmp    g_gdi_bmps[GDI_MAX_BMPS];
static GdiFont   g_gdi_fonts[GDI_MAX_FONTS];
static GdiDC     g_gdi_dcs[GDI_MAX_DCS];
static AddedFont g_added_fonts[128];
static int       g_added_font_cnt = 0;
static pthread_mutex_t g_gdi_mu = PTHREAD_MUTEX_INITIALIZER;

static int gdi_strcasecmp_nospace(const char *a, const char *b) {
    while (*a || *b) {
        while (*a == ' ' || *a == '-' || *a == '_') a++;
        while (*b == ' ' || *b == '-' || *b == '_') b++;
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        if (!*a) break;
        a++; b++;
    }
    return 0;
}

static void gdi_register_cgfont(CGFontRef cg, const char *fallback_name) {
    if (!cg) return;
    CTFontRef tmp = CTFontCreateWithGraphicsFont(cg, 16.0, NULL, NULL);
    char fam[128] = {0};
    if (tmp) {
        CFStringRef cfs = CTFontCopyFamilyName(tmp);
        if (cfs) {
            CFStringGetCString(cfs, fam, sizeof(fam), kCFStringEncodingUTF8);
            CFRelease(cfs);
        }
        CFRelease(tmp);
    }
    if (!fam[0] && fallback_name) snprintf(fam, sizeof(fam), "%s", fallback_name);
    pthread_mutex_lock(&g_gdi_mu);
    if (g_added_font_cnt < 128) {
        snprintf(g_added_fonts[g_added_font_cnt].family, sizeof(g_added_fonts[0].family), "%s", fam);
        g_added_fonts[g_added_font_cnt].cg = CGFontRetain(cg);
        g_added_font_cnt++;
    }
    pthread_mutex_unlock(&g_gdi_mu);
}

static void w_AddFontResourceA(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    char px[1024];
    win32_path_to_posix((const char *)(uintptr_t)c->rcx, px, sizeof(px));
    CGDataProviderRef prov = CGDataProviderCreateWithFilename(px);
    if (!prov) { c->rax = 0; return; }
    CGFontRef cg = CGFontCreateWithDataProvider(prov);
    CGDataProviderRelease(prov);
    if (!cg) { c->rax = 0; return; }
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)px, (CFIndex)strlen(px), false);
    if (url) {
        CTFontManagerRegisterFontsForURL(url, kCTFontManagerScopeProcess, NULL);
        CFRelease(url);
    }
    const char *base = strrchr(px, '/');
    gdi_register_cgfont(cg, base ? base + 1 : px);
    CGFontRelease(cg);
    c->rax = 1;
}

static void w_AddFontMemResourceEx(CPU64 *c, void *ud) {
    (void)ud;
    const void *data = (const void *)(uintptr_t)c->rcx;
    uint32_t len = (uint32_t)c->rdx;
    uint64_t p_num = c->r9;
    if (!data || !len) { c->rax = 0; return; }
    void *copy = malloc(len);
    if (!copy) { c->rax = 0; return; }
    memcpy(copy, data, len);
    CGDataProviderRef prov = CGDataProviderCreateWithData(NULL, copy, len, NULL);
    CGFontRef cg = prov ? CGFontCreateWithDataProvider(prov) : NULL;
    if (prov) CGDataProviderRelease(prov);
    if (cg) {
        gdi_register_cgfont(cg, "MemFont");
        CGFontRelease(cg);
        if (p_num) W32(p_num, 1);
        c->rax = 0x53001ULL;
        return;
    }
    free(copy);
    c->rax = 0;
}

static void w_EnumFontFamiliesExA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t lf_va = c->rdx;
    uint64_t proc = c->r8;
    uint64_t lparam = c->r9;
    if (!proc) { c->rax = 1; return; }
    uint8_t *elf = (uint8_t *)calloc(1, 320);
    uint8_t *ntm = (uint8_t *)calloc(1, 128);
    if (lf_va) {
        memcpy(elf, (const void *)(uintptr_t)lf_va, 60);
        memcpy(elf + 60, (const void *)(uintptr_t)(lf_va + 28), 32);
    }
    W32((uint64_t)(uintptr_t)ntm + 0, 16);
    W32((uint64_t)(uintptr_t)ntm + 4, 13);
    W32((uint64_t)(uintptr_t)ntm + 8, 3);
    W32((uint64_t)(uintptr_t)ntm + 20, 8);
    W32((uint64_t)(uintptr_t)ntm + 24, 16);
    W32((uint64_t)(uintptr_t)ntm + 28, 400);
    uint64_t r = rt_invoke_win64(c, proc, (uint64_t)(uintptr_t)elf,
                                 (uint64_t)(uintptr_t)ntm, 4 /* TRUETYPE_FONTTYPE */, lparam, 0, 0);
    free(elf);
    free(ntm);
    c->rax = r;
}

static GdiDC *gdi_dc_get(uint64_t hdc) {
    if (hdc >= 0x51000ULL && hdc < 0x51000ULL + GDI_MAX_DCS) {
        GdiDC *dc = &g_gdi_dcs[hdc - 0x51000ULL];
        if (dc->in_use) return dc;
    }
    return NULL;
}
static GdiBmp *gdi_bmp_get(uint64_t h) {
    if (h >= 0x50000ULL && h < 0x50000ULL + GDI_MAX_BMPS) {
        GdiBmp *b = &g_gdi_bmps[h - 0x50000ULL];
        if (b->bits) return b;
    }
    return NULL;
}
static GdiFont *gdi_font_get(uint64_t h) {
    if (h >= 0x52000ULL && h < 0x52000ULL + GDI_MAX_FONTS) {
        GdiFont *f = &g_gdi_fonts[h - 0x52000ULL];
        if (f->ct) return f;
    }
    return NULL;
}

static void w_CreateCompatibleDC(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    for (int i = 0; i < GDI_MAX_DCS; i++) {
        if (!g_gdi_dcs[i].in_use) {
            memset(&g_gdi_dcs[i], 0, sizeof(g_gdi_dcs[i]));
            g_gdi_dcs[i].in_use = 1;
            g_gdi_dcs[i].text_color = 0x00FFFFFFU;
            g_gdi_dcs[i].bk_color = 0x00000000U;
            pthread_mutex_unlock(&g_gdi_mu);
            c->rax = 0x51000ULL + (uint64_t)i;
            return;
        }
    }
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = 0;
}

static void w_DeleteDC(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= 0x51000ULL && c->rcx < 0x51000ULL + GDI_MAX_DCS) {
        pthread_mutex_lock(&g_gdi_mu);
        g_gdi_dcs[c->rcx - 0x51000ULL].in_use = 0;
        pthread_mutex_unlock(&g_gdi_mu);
    }
    c->rax = 1;
}

static void w_CreateFontA(CPU64 *c, void *ud) {
    (void)ud;
    int32_t cHeight = (int32_t)c->rcx;
    int32_t cWeight = (int32_t)win64_arg_i(c, 4);
    uint32_t bItalic = (uint32_t)win64_arg_i(c, 5);
    const char *face = (const char *)(uintptr_t)win64_arg_i(c, 13);
    CGFloat pt = (cHeight < 0) ? (CGFloat)(-cHeight) : (cHeight > 0 ? (CGFloat)cHeight * 0.82 : 16.0);
    if (pt < 4.0) pt = 4.0;

    CTFontRef ct = NULL;
    if (face && *face) {
        pthread_mutex_lock(&g_gdi_mu);
        for (int i = g_added_font_cnt - 1; i >= 0; i--) {
            if (gdi_strcasecmp_nospace(g_added_fonts[i].family, face) == 0) {
                ct = CTFontCreateWithGraphicsFont(g_added_fonts[i].cg, pt, NULL, NULL);
                break;
            }
        }
        pthread_mutex_unlock(&g_gdi_mu);
        if (!ct) {
            const char *mapped = face;
            if (strcasecmp(face, "Tahoma") == 0 || strcasecmp(face, "Segoe UI") == 0 ||
                strcasecmp(face, "MS Shell Dlg") == 0 || strcasecmp(face, "MS Sans Serif") == 0)
                mapped = "Helvetica Neue";
            CFStringRef cfs = CFStringCreateWithCString(NULL, mapped, kCFStringEncodingUTF8);
            if (cfs) {
                CTFontDescriptorRef desc = CTFontDescriptorCreateWithNameAndSize(cfs, pt);
                CFRelease(cfs);
                if (desc) {
                    CTFontRef cand = CTFontCreateWithFontDescriptor(desc, pt, NULL);
                    CFRelease(desc);
                    if (cand) ct = cand;
                }
            }
        }
    }
    if (!ct) ct = CTFontCreateUIFontForLanguage(kCTFontUIFontSystem, pt, NULL);
    CTFontSymbolicTraits traits = 0;
    if (cWeight >= 600) traits |= kCTFontBoldTrait;
    if (bItalic) traits |= kCTFontItalicTrait;
    if (traits && ct) {
        CTFontRef styled = CTFontCreateCopyWithSymbolicTraits(ct, pt, NULL, traits, traits);
        if (styled) { CFRelease(ct); ct = styled; }
    }

    int asc = (int)ceil(CTFontGetAscent(ct));
    int des = (int)ceil(CTFontGetDescent(ct));
    int lead = (int)ceil(CTFontGetLeading(ct));
    if (asc < 1) asc = (int)ceil(pt * 0.8);
    if (des < 1) des = (int)ceil(pt * 0.2);
    int h = asc + des;
    UniChar sample = 'x';
    CGGlyph sg = 0;
    CGSize sadv = { pt * 0.5, 0 };
    if (CTFontGetGlyphsForCharacters(ct, &sample, &sg, 1))
        CTFontGetAdvancesForGlyphs(ct, kCTFontOrientationHorizontal, &sg, &sadv, 1);

    pthread_mutex_lock(&g_gdi_mu);
    for (int i = 0; i < GDI_MAX_FONTS; i++) {
        if (!g_gdi_fonts[i].ct) {
            g_gdi_fonts[i].ct = ct;
            g_gdi_fonts[i].height = h;
            g_gdi_fonts[i].ascent = asc;
            g_gdi_fonts[i].descent = des;
            g_gdi_fonts[i].leading = lead;
            g_gdi_fonts[i].ave_w = (int)ceil(sadv.width);
            g_gdi_fonts[i].max_w = (int)ceil(pt * 1.25);
            g_gdi_fonts[i].weight = cWeight ? cWeight : 400;
            pthread_mutex_unlock(&g_gdi_mu);
            c->rax = 0x52000ULL + (uint64_t)i;
            return;
        }
    }
    pthread_mutex_unlock(&g_gdi_mu);
    CFRelease(ct);
    c->rax = 0;
}

static void w_SelectObject(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    uint64_t h = c->rdx;
    uint64_t prev = 1;
    if (dc) {
        if (h >= 0x50000ULL && h < 0x50000ULL + GDI_MAX_BMPS) { prev = dc->hbmp ? dc->hbmp : 1; dc->hbmp = h; }
        else if (h >= 0x52000ULL && h < 0x52000ULL + GDI_MAX_FONTS) { prev = dc->hfont ? dc->hfont : 1; dc->hfont = h; }
    }
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = prev;
}

static void w_SetTextColor(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    uint32_t prev = dc ? dc->text_color : 0x00FFFFFFU;
    if (dc) dc->text_color = (uint32_t)c->rdx;
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = prev;
}
static void w_GetTextColor(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    c->rax = dc ? dc->text_color : 0x00FFFFFFU;
    pthread_mutex_unlock(&g_gdi_mu);
}
static void w_SetBkColor(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    uint32_t prev = dc ? dc->bk_color : 0;
    if (dc) dc->bk_color = (uint32_t)c->rdx;
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = prev;
}
static void w_GetBkColor(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    c->rax = dc ? dc->bk_color : 0;
    pthread_mutex_unlock(&g_gdi_mu);
}
static void w_SetBkMode(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    int prev = dc ? dc->bk_mode : 1;
    if (dc) dc->bk_mode = (int)c->rdx;
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = (uint64_t)(uint32_t)prev;
}
static void w_SetTextAlign(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    uint32_t prev = dc ? dc->text_align : 0;
    if (dc) dc->text_align = (uint32_t)c->rdx;
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = prev;
}
static void w_MoveToEx(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    if (dc) {
        if (c->r9) { W32(c->r9, (uint32_t)dc->cur_x); W32(c->r9 + 4, (uint32_t)dc->cur_y); }
        dc->cur_x = (int32_t)c->rdx;
        dc->cur_y = (int32_t)c->r8;
    }
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = 1;
}

static void w_CreateDIBSection(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t bmi = c->rdx;
    uint64_t ppv = c->r9;
    int w = bmi ? (int32_t)R32(bmi + 4) : 16;
    int64_t raw_h = bmi ? (int64_t)(int32_t)R32(bmi + 8) : -16;
    int top_down = (raw_h < 0);
    int64_t h64 = top_down ? -raw_h : raw_h;
    if (w <= 0) w = 16;
    if (h64 == 0) h64 = 16;
    if (w > 16384 || h64 > 16384) { c->rax = 0; return; }
    int h = (int)h64;
    int bpp = bmi ? (int)R16(bmi + 14) : 32;
    if (bpp < 8) bpp = 32;
    size_t stride = (((size_t)w * (size_t)bpp + 31) / 32) * 4;
    if (stride > (SIZE_MAX - 64) / (size_t)h) { c->rax = 0; return; }
    void *bits = calloc(1, stride * (size_t)h + 64);
    if (!bits) { c->rax = 0; return; }
    pthread_mutex_lock(&g_gdi_mu);
    for (int i = 0; i < GDI_MAX_BMPS; i++) {
        if (!g_gdi_bmps[i].bits) {
            g_gdi_bmps[i].w = w; g_gdi_bmps[i].h = h; g_gdi_bmps[i].bpp = bpp;
            g_gdi_bmps[i].top_down = top_down; g_gdi_bmps[i].stride = stride; g_gdi_bmps[i].bits = bits;
            pthread_mutex_unlock(&g_gdi_mu);
            if (ppv) W64(ppv, (uint64_t)(uintptr_t)bits);
            c->rax = 0x50000ULL + (uint64_t)i;
            return;
        }
    }
    pthread_mutex_unlock(&g_gdi_mu);
    free(bits);
    c->rax = 0;
}
#define GDI_MAX_RGNS 256
typedef struct { int used; int32_t l, t, r, b; } GdiRgn;
static GdiRgn g_gdi_rgns[GDI_MAX_RGNS];

static uint64_t gdi_rgn_alloc(int32_t l, int32_t t, int32_t r, int32_t b) {
    if (l > r) { int32_t tmp = l; l = r; r = tmp; }
    if (t > b) { int32_t tmp = t; t = b; b = tmp; }
    pthread_mutex_lock(&g_gdi_mu);
    for (int i = 0; i < GDI_MAX_RGNS; i++) {
        if (!g_gdi_rgns[i].used) {
            g_gdi_rgns[i] = (GdiRgn){ 1, l, t, r, b };
            pthread_mutex_unlock(&g_gdi_mu);
            return 0x54000ULL + (uint64_t)i;
        }
    }
    pthread_mutex_unlock(&g_gdi_mu);
    return 0;
}
static void w_CreateRectRgn(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = gdi_rgn_alloc((int32_t)c->rcx, (int32_t)c->rdx, (int32_t)c->r8, (int32_t)c->r9);
}
static void w_CreateRectRgnIndirect(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rcx) { c->rax = 0; return; }
    c->rax = gdi_rgn_alloc((int32_t)R32(c->rcx), (int32_t)R32(c->rcx + 4),
                           (int32_t)R32(c->rcx + 8), (int32_t)R32(c->rcx + 12));
}
static void w_SetRectRgn(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= 0x54000ULL && c->rcx < 0x54000ULL + GDI_MAX_RGNS) {
        int32_t l = (int32_t)c->rdx, t = (int32_t)c->r8;
        int32_t r = (int32_t)c->r9, b = (int32_t)win64_arg_i(c, 4);
        if (l > r) { int32_t tmp = l; l = r; r = tmp; }
        if (t > b) { int32_t tmp = t; t = b; b = tmp; }
        pthread_mutex_lock(&g_gdi_mu);
        g_gdi_rgns[c->rcx - 0x54000ULL] = (GdiRgn){ 1, l, t, r, b };
        pthread_mutex_unlock(&g_gdi_mu);
        c->rax = 1;
        return;
    }
    c->rax = 0;
}
static void w_PtInRegion(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= 0x54000ULL && c->rcx < 0x54000ULL + GDI_MAX_RGNS) {
        int32_t x = (int32_t)c->rdx, y = (int32_t)c->r8;
        pthread_mutex_lock(&g_gdi_mu);
        GdiRgn r = g_gdi_rgns[c->rcx - 0x54000ULL];
        pthread_mutex_unlock(&g_gdi_mu);
        c->rax = (r.used && x >= r.l && x < r.r && y >= r.t && y < r.b) ? 1 : 0;
        return;
    }
    c->rax = 0;
}
static void w_RectInRegion(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= 0x54000ULL && c->rcx < 0x54000ULL + GDI_MAX_RGNS && c->rdx) {
        int32_t ql = (int32_t)R32(c->rdx), qt = (int32_t)R32(c->rdx + 4);
        int32_t qr = (int32_t)R32(c->rdx + 8), qb = (int32_t)R32(c->rdx + 12);
        pthread_mutex_lock(&g_gdi_mu);
        GdiRgn r = g_gdi_rgns[c->rcx - 0x54000ULL];
        pthread_mutex_unlock(&g_gdi_mu);
        c->rax = (r.used && ql < r.r && qr > r.l && qt < r.b && qb > r.t) ? 1 : 0;
        return;
    }
    c->rax = 0;
}
static void w_GetRgnBox(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx >= 0x54000ULL && c->rcx < 0x54000ULL + GDI_MAX_RGNS) {
        pthread_mutex_lock(&g_gdi_mu);
        GdiRgn r = g_gdi_rgns[c->rcx - 0x54000ULL];
        pthread_mutex_unlock(&g_gdi_mu);
        if (r.used) {
            if (c->rdx) {
                W32(c->rdx, (uint32_t)r.l); W32(c->rdx + 4, (uint32_t)r.t);
                W32(c->rdx + 8, (uint32_t)r.r); W32(c->rdx + 12, (uint32_t)r.b);
            }
            c->rax = (r.l < r.r && r.t < r.b) ? 2 /* SIMPLEREGION */ : 1 /* NULLREGION */;
            return;
        }
    }
    c->rax = 0;
}

static void w_DeleteObject(CPU64 *c, void *ud) {
    (void)ud;
    pthread_mutex_lock(&g_gdi_mu);
    if (c->rcx >= 0x50000ULL && c->rcx < 0x50000ULL + GDI_MAX_BMPS) {
        size_t idx = (size_t)(c->rcx - 0x50000ULL);
        free(g_gdi_bmps[idx].bits);
        memset(&g_gdi_bmps[idx], 0, sizeof(g_gdi_bmps[idx]));
    } else if (c->rcx >= 0x52000ULL && c->rcx < 0x52000ULL + GDI_MAX_FONTS) {
        size_t idx = (size_t)(c->rcx - 0x52000ULL);
        if (g_gdi_fonts[idx].ct) CFRelease(g_gdi_fonts[idx].ct);
        memset(&g_gdi_fonts[idx], 0, sizeof(g_gdi_fonts[idx]));
    } else if (c->rcx >= 0x54000ULL && c->rcx < 0x54000ULL + GDI_MAX_RGNS) {
        memset(&g_gdi_rgns[c->rcx - 0x54000ULL], 0, sizeof(GdiRgn));
    }
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = 1;
}
static void w_GetObjectA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t h = c->rcx;
    int cb = (int)c->rdx;
    uint64_t out = c->r8;
    pthread_mutex_lock(&g_gdi_mu);
    GdiBmp *b = gdi_bmp_get(h);
    if (b && out && cb >= 32) {
        memset((void *)(uintptr_t)out, 0, (size_t)cb);
        W32(out + 4, (uint32_t)b->w);
        W32(out + 8, (uint32_t)b->h);
        W32(out + 12, (uint32_t)b->stride);
        W16(out + 16, 1);
        W16(out + 18, (uint16_t)b->bpp);
        W64(out + 24, (uint64_t)(uintptr_t)b->bits);
        pthread_mutex_unlock(&g_gdi_mu);
        c->rax = 32;
        return;
    }
    pthread_mutex_unlock(&g_gdi_mu);
    c->rax = 0;
}
static void w_GetTextMetricsA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t tm = c->rdx;
    if (!tm) { c->rax = 0; return; }
    memset((void *)(uintptr_t)tm, 0, 56);
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    GdiFont *f = dc ? gdi_font_get(dc->hfont) : NULL;
    int h = f ? f->height : 16, asc = f ? f->ascent : 13, des = f ? f->descent : 3;
    int lead = f ? f->leading : 0, ave = f ? f->ave_w : 8, maxw = f ? f->max_w : 16, wt = f ? f->weight : 400;
    pthread_mutex_unlock(&g_gdi_mu);
    W32(tm + 0, (uint32_t)h);
    W32(tm + 4, (uint32_t)asc);
    W32(tm + 8, (uint32_t)des);
    W32(tm + 12, 0);
    W32(tm + 16, (uint32_t)lead);
    W32(tm + 20, (uint32_t)ave);
    W32(tm + 24, (uint32_t)maxw);
    W32(tm + 28, (uint32_t)wt);
    W8(tm + 48, 32);
    W8(tm + 49, 255);
    W8(tm + 50, 32);
    W8(tm + 51, 32);
    c->rax = 1;
}
static void w_GetCharABCWidths(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t first = (uint32_t)c->rdx, last = (uint32_t)c->r8;
    uint64_t out = c->r9;
    if (!out || last < first || (last - first) > 65536) { c->rax = 0; return; }
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    GdiFont *f = dc ? gdi_font_get(dc->hfont) : NULL;
    CTFontRef ct = f ? (CTFontRef)CFRetain(f->ct) : NULL;
    pthread_mutex_unlock(&g_gdi_mu);
    for (uint32_t i = 0; i <= last - first; i++) {
        uint32_t ch = first + i;
        int32_t a = 0, b = 8, cc = 1;
        if (ct) {
            UniChar uc = (UniChar)ch;
            CGGlyph g = 0;
            if (CTFontGetGlyphsForCharacters(ct, &uc, &g, 1)) {
                CGSize adv = {0, 0};
                CGRect bb = CGRectZero;
                CTFontGetAdvancesForGlyphs(ct, kCTFontOrientationHorizontal, &g, &adv, 1);
                CTFontGetBoundingRectsForGlyphs(ct, kCTFontOrientationHorizontal, &g, &bb, 1);
                int32_t adv_i = (int32_t)llround(adv.width);
                if (bb.size.width > 0.001) {
                    a = (int32_t)floor(bb.origin.x);
                    b = (int32_t)ceil(bb.origin.x + bb.size.width) - a;
                    if (b < 1) b = 1;
                    cc = adv_i - a - b;
                } else {
                    a = 0; b = 0; cc = adv_i;
                }
            } else {
                a = 0; b = 0; cc = (int32_t)ceil(CTFontGetSize(ct) * 0.35);
            }
        }
        W32(out + i * 12ULL + 0, (uint32_t)a);
        W32(out + i * 12ULL + 4, (uint32_t)b);
        W32(out + i * 12ULL + 8, (uint32_t)cc);
    }
    if (ct) CFRelease(ct);
    c->rax = 1;
}
static void w_GetTextExtentPoint32A(CPU64 *c, void *ud) {
    (void)ud;
    const char *s = (const char *)(uintptr_t)c->rdx;
    int len = (int)c->r8;
    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(c->rcx);
    GdiFont *f = dc ? gdi_font_get(dc->hfont) : NULL;
    CTFontRef ct = f ? (CTFontRef)CFRetain(f->ct) : NULL;
    int fh = f ? f->height : 16;
    pthread_mutex_unlock(&g_gdi_mu);
    double w = 0;
    if (ct && s && len > 0) {
        for (int i = 0; i < len; i++) {
            UniChar uc = (UniChar)(uint8_t)s[i];
            CGGlyph g = 0;
            if (CTFontGetGlyphsForCharacters(ct, &uc, &g, 1)) {
                CGSize adv = {0, 0};
                CTFontGetAdvancesForGlyphs(ct, kCTFontOrientationHorizontal, &g, &adv, 1);
                w += adv.width;
            }
        }
    } else if (len > 0) {
        w = len * 8.0;
    }
    if (ct) CFRelease(ct);
    if (c->r9) { W32(c->r9, (uint32_t)llround(w)); W32(c->r9 + 4, (uint32_t)fh); }
    c->rax = 1;
}
static void gdi_ext_text_out(CPU64 *c, int is_wide) {
    uint64_t hdc = c->rcx;
    int32_t x = (int32_t)c->rdx;
    int32_t y = (int32_t)c->r8;
    uint32_t opts = (uint32_t)c->r9;
    uint64_t rect_va = win64_arg_i(c, 4);
    uint64_t str_va = win64_arg_i(c, 5);
    int count = (int32_t)win64_arg_i(c, 6);

    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(hdc);
    GdiBmp *b = dc ? gdi_bmp_get(dc->hbmp) : NULL;
    GdiFont *f = dc ? gdi_font_get(dc->hfont) : NULL;
    if (!dc || !b || !b->bits || b->bpp != 32) {
        pthread_mutex_unlock(&g_gdi_mu);
        c->rax = 1;
        return;
    }
    uint32_t ta = dc->text_align;
    if (ta & 1) { x = dc->cur_x; y = dc->cur_y; }
    uint32_t tc = dc->text_color, bc = dc->bk_color;
    int bw = b->w, bh = b->h, td = b->top_down;
    size_t stride = b->stride;
    void *bits = b->bits;
    CTFontRef ct = f ? (CTFontRef)CFRetain(f->ct) : NULL;
    int asc = f ? f->ascent : 13;

    if ((opts & 2U) && rect_va) {
        int32_t rl = (int32_t)R32(rect_va + 0), rt = (int32_t)R32(rect_va + 4);
        int32_t rr = (int32_t)R32(rect_va + 8), rb = (int32_t)R32(rect_va + 12);
        if (rl < 0) rl = 0; if (rt < 0) rt = 0;
        if (rr > bw) rr = bw; if (rb > bh) rb = bh;
        uint32_t bgra = 0xFF000000U | ((bc & 0xFFU) << 16) | (bc & 0xFF00U) | ((bc >> 16) & 0xFFU);
        for (int py = rt; py < rb; py++) {
            int row = td ? py : (bh - 1 - py);
            uint32_t *dst = (uint32_t *)((uint8_t *)bits + (size_t)row * stride);
            for (int px = rl; px < rr; px++) dst[px] = bgra;
        }
    }

    if (ct && str_va && count > 0) {
        if (count > 256) count = 256;
        UniChar ucs[256];
        CGGlyph glyphs[256];
        for (int i = 0; i < count; i++) {
            ucs[i] = is_wide ? R16(str_va + (uint64_t)i * 2) : (UniChar)R8(str_va + (uint64_t)i);
        }
        CTFontGetGlyphsForCharacters(ct, ucs, glyphs, count);
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(bits, (size_t)bw, (size_t)bh, 8, stride, cs,
                                                 kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little);
        CGColorSpaceRelease(cs);
        if (ctx) {
            if (!td) {
                CGContextTranslateCTM(ctx, 0, (CGFloat)bh);
                CGContextScaleCTM(ctx, 1.0, -1.0);
            }
            CGContextSetAllowsAntialiasing(ctx, true);
            CGContextSetShouldAntialias(ctx, true);
            CGContextSetAllowsFontSmoothing(ctx, false);
            CGContextSetShouldSmoothFonts(ctx, false);
            CGContextSetRGBFillColor(ctx, (CGFloat)(tc & 0xFFU) / 255.0,
                                     (CGFloat)((tc >> 8) & 0xFFU) / 255.0,
                                     (CGFloat)((tc >> 16) & 0xFFU) / 255.0, 1.0);
            CGFloat pen_x = (CGFloat)x;
            CGFloat base_y = (CGFloat)bh - (CGFloat)(y + asc);
            for (int i = 0; i < count; i++) {
                if (glyphs[i]) {
                    CGPoint pt = CGPointMake(pen_x, base_y);
                    CTFontDrawGlyphs(ct, &glyphs[i], &pt, 1, ctx);
                }
                CGSize adv = {0, 0};
                CTFontGetAdvancesForGlyphs(ct, kCTFontOrientationHorizontal, &glyphs[i], &adv, 1);
                pen_x += adv.width;
            }
            CGContextRelease(ctx);
            if (ta & 1) {
                GdiDC *dc2 = gdi_dc_get(hdc);
                if (dc2) dc2->cur_x = (int32_t)llround(pen_x);
            }
        }
    }
    pthread_mutex_unlock(&g_gdi_mu);
    if (ct) CFRelease(ct);
    c->rax = 1;
}
static void w_ExtTextOutA(CPU64 *c, void *ud) { (void)ud; gdi_ext_text_out(c, 0); }
static void w_ExtTextOutW(CPU64 *c, void *ud) { (void)ud; gdi_ext_text_out(c, 1); }

static void w_GetGlyphOutlineA(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hdc = c->rcx;
    uint32_t uChar = (uint32_t)c->rdx;
    uint32_t fuFormat = (uint32_t)c->r8;
    uint64_t gm = c->r9;
    uint32_t cb = (uint32_t)win64_arg_i(c, 4);
    uint64_t buf = win64_arg_i(c, 5);

    pthread_mutex_lock(&g_gdi_mu);
    GdiDC *dc = gdi_dc_get(hdc);
    GdiFont *f = dc ? gdi_font_get(dc->hfont) : NULL;
    CTFontRef ct = f ? (CTFontRef)CFRetain(f->ct) : NULL;
    pthread_mutex_unlock(&g_gdi_mu);

    if (!ct) {
        if (gm) {
            memset((void *)(uintptr_t)gm, 0, 20);
            W32(gm + 0, 8); W32(gm + 4, 14); W32(gm + 8, 0); W32(gm + 12, 13);
            W16(gm + 16, 9); W16(gm + 18, 0);
        }
        uint32_t need = 8 * 14;
        if (buf && cb >= need) memset((void *)(uintptr_t)buf, 0, need);
        c->rax = need;
        return;
    }

    UniChar uc = (UniChar)(uChar & 0xFFFFU);
    CGGlyph g = 0;
    CTFontGetGlyphsForCharacters(ct, &uc, &g, 1);
    CGSize adv = {0, 0};
    CGRect bb = CGRectZero;
    if (g) {
        CTFontGetAdvancesForGlyphs(ct, kCTFontOrientationHorizontal, &g, &adv, 1);
        CTFontGetBoundingRectsForGlyphs(ct, kCTFontOrientationHorizontal, &g, &bb, 1);
    }
    int32_t gx = (bb.size.width > 0.001) ? (int32_t)floor(bb.origin.x) : 0;
    int32_t gy = (bb.size.height > 0.001) ? (int32_t)ceil(bb.origin.y + bb.size.height) : 0;
    int32_t bw = (bb.size.width > 0.001) ? (int32_t)ceil(bb.origin.x + bb.size.width) - gx : 0;
    int32_t bh = (bb.size.height > 0.001) ? gy - (int32_t)floor(bb.origin.y) : 0;
    if (bw < 0) bw = 0;
    if (bh < 0) bh = 0;

    if (gm) {
        memset((void *)(uintptr_t)gm, 0, 20);
        W32(gm + 0, (uint32_t)bw);
        W32(gm + 4, (uint32_t)bh);
        W32(gm + 8, (uint32_t)gx);
        W32(gm + 12, (uint32_t)gy);
        W16(gm + 16, (uint16_t)(int16_t)llround(adv.width));
        W16(gm + 18, 0);
    }

    uint32_t fmt = fuFormat & 0x7FU;
    if (fmt == 0 /* GGO_METRICS */ || bw == 0 || bh == 0) {
        CFRelease(ct);
        c->rax = 0;
        return;
    }
    uint32_t pitch = (fmt == 1 /* GGO_BITMAP */) ? (uint32_t)(((bw + 31) / 32) * 4) : (uint32_t)((bw + 3) & ~3);
    uint32_t need = pitch * (uint32_t)bh;
    if (!buf || cb == 0) {
        CFRelease(ct);
        c->rax = need;
        return;
    }
    if (cb < need) {
        CFRelease(ct);
        c->rax = 0xFFFFFFFFULL; /* GDI_ERROR */
        return;
    }

    uint32_t gray_pitch = (uint32_t)((bw + 3) & ~3);
    uint8_t *tmp = (uint8_t *)calloc((size_t)gray_pitch, (size_t)bh);
    if (tmp) {
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceGray();
        CGContextRef ctx = CGBitmapContextCreate(tmp, (size_t)bw, (size_t)bh, 8, gray_pitch, cs, kCGImageAlphaNone);
        CGColorSpaceRelease(cs);
        if (ctx) {
            CGContextSetAllowsAntialiasing(ctx, fmt != 1);
            CGContextSetShouldAntialias(ctx, fmt != 1);
            CGContextSetAllowsFontSmoothing(ctx, false);
            CGContextSetShouldSmoothFonts(ctx, false);
            CGContextSetGrayFillColor(ctx, 1.0, 1.0);
            CGPoint pt = CGPointMake((CGFloat)(-gx), (CGFloat)(bh - gy));
            CTFontDrawGlyphs(ct, &g, &pt, 1, ctx);
            CGContextRelease(ctx);
        }
        uint8_t *dst = (uint8_t *)(uintptr_t)buf;
        memset(dst, 0, need);
        if (fmt == 1) {
            for (int y = 0; y < bh; y++) {
                for (int x = 0; x < bw; x++) {
                    if (tmp[(size_t)y * gray_pitch + (size_t)x] >= 128)
                        dst[(size_t)y * pitch + (size_t)(x >> 3)] |= (uint8_t)(0x80U >> (x & 7));
                }
            }
        } else {
            uint32_t maxv = (fmt == 4) ? 4U : (fmt == 5) ? 16U : 64U;
            for (int y = 0; y < bh; y++) {
                for (int x = 0; x < bw; x++) {
                    uint32_t v = tmp[(size_t)y * gray_pitch + (size_t)x];
                    dst[(size_t)y * pitch + (size_t)x] = (uint8_t)((v * maxv + 127U) / 255U);
                }
            }
        }
        free(tmp);
    }
    CFRelease(ct);
    c->rax = need;
}


void rt_register_win32_gdi(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    REG("CreateDIBSection", w_CreateDIBSection); REG("DeleteObject", w_DeleteObject);
    REG("GetObjectA", w_GetObjectA); REG("GetTextMetricsA", w_GetTextMetricsA);
    REG("GetCharABCWidthsA", w_GetCharABCWidths); REG("GetCharABCWidthsW", w_GetCharABCWidths);
    REG("GetTextExtentPoint32A", w_GetTextExtentPoint32A);
    REG("GetGlyphOutlineA", w_GetGlyphOutlineA); REG("GetGlyphOutlineW", w_GetGlyphOutlineA);
    REG("CreateCompatibleDC", w_CreateCompatibleDC); REG("DeleteDC", w_DeleteDC);
    REG("CreateBitmap", w_gdi_ret1); REG("CreateCompatibleBitmap", w_gdi_ret1);
    REG("CreateFontA", w_CreateFontA); REG("CreatePen", w_gdi_ret1);
    REG("CreateRectRgn", w_CreateRectRgn); REG("CreateRectRgnIndirect", w_CreateRectRgnIndirect);
    REG("CreateRoundRectRgn", w_CreateRectRgn); REG("PtInRegion", w_PtInRegion);
    REG("RectInRegion", w_RectInRegion); REG("GetRgnBox", w_GetRgnBox);
    REG("CreateSolidBrush", w_gdi_ret1);
    REG("SelectObject", w_SelectObject);
    REG("AddFontResourceA", w_AddFontResourceA); REG("AddFontMemResourceEx", w_AddFontMemResourceEx);
    REG("RemoveFontMemResourceEx", w_gdi_ret1); REG("RemoveFontResourceA", w_gdi_ret1);
    REG("EnumFontFamiliesExA", w_EnumFontFamiliesExA); REG("GetStockObject", w_gdi_ret1);
    REG("BitBlt", w_gdi_ret1); REG("StretchBlt", w_gdi_ret1); REG("GetDIBits", w_gdi_ret0);
    REG("ExtTextOutA", w_ExtTextOutA); REG("ExtTextOutW", w_ExtTextOutW);
    REG("GetBkColor", w_GetBkColor); REG("SetBkColor", w_SetBkColor); REG("SetBkMode", w_SetBkMode);
    REG("GetTextColor", w_GetTextColor); REG("SetTextColor", w_SetTextColor); REG("SetTextAlign", w_SetTextAlign);
    REG("SetMapMode", w_gdi_ret1); REG("SetRectRgn", w_SetRectRgn); REG("SetViewportOrgEx", w_gdi_ret1);
    REG("MoveToEx", w_MoveToEx); REG("Polygon", w_gdi_ret1); REG("Polyline", w_gdi_ret1);
    #undef REG
}
