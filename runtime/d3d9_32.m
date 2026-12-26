#ifdef ELF64_ARCH32
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include "runtime32_common.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- 32-bit Direct3D 9 (d3d9.dll) -> Native Apple Metal backend ---- */

#define D3D9_MAX_BUFS    2048
#define D3D9_MAX_TEXS    4096
#define D3D9_MAX_SURFS   4096
#define D3D9_MAX_SHADERS 4096
#define D3D9_MAX_PSOS    1024
#define D3D9_MAX_VDECLS  256
#define D3D9_MAX_STAGES  16
#define D3D9_MAX_MRTS    4

#define D3DFVF_XYZ       0x002U
#define D3DFVF_XYZRHW    0x004U
#define D3DFVF_NORMAL    0x010U
#define D3DFVF_DIFFUSE   0x040U
#define D3DFVF_SPECULAR  0x080U
#define D3DFVF_TEXCOUNT_SHIFT 8U
#define D3DFVF_TEXCOUNT_MASK  0x0F00U

#define D3DTS_VIEW       2U
#define D3DTS_PROJECTION 3U
#define D3DTS_WORLD      256U

typedef struct {
    float pos[4];
    float normal[4];
    float color[2][4];
    float uv[8][4];
    float blendw[4];
    float blendi[4];
    float tangent[4];
    float binormal[4];
} D3D9MtlVert;

typedef struct {
    uint16_t stream;
    uint16_t offset;
    uint8_t  type;
    uint8_t  method;
    uint8_t  usage;
    uint8_t  usage_idx;
} D3D9VertElem;

typedef struct {
    int          used;
    int          count;
    D3D9VertElem elems[16];
} D3D9VDecl;

typedef struct {
    float mvp[16];
    float inv_vp[4]; /* (2/w, 2/h, is_rhw, has_tex) */
} D3D9MtlUniforms;

typedef struct {
    int      used;
    uint32_t size;
    uint32_t fvf;
    uint32_t fmt;
    uint32_t guest_va;
    size_t   guest_cap;
} D3D9Buf;

typedef struct {
    int                     used;
    int                     w, h;
    int                     levels;
    uint32_t                fmt;
    uint32_t                usage;
    uint32_t                guest_va;
    size_t                  guest_cap;
    uint32_t                mip_scratch_va;
    uint8_t                 is_rt_only;
    uint8_t                 tex_obj_alive;
    __strong id<MTLTexture> mtl_tex;
    uint32_t                surf_obj;
} D3D9Tex;

typedef struct {
    int                     used;
    int                     w, h;
    uint32_t                fmt;
    uint32_t                tex_id;     /* 0 = backbuffer / standalone DS / offscreen */
    uint32_t                level;
    uint32_t                guest_va;
    size_t                  guest_cap;
    __strong id<MTLTexture> ds_tex;
} D3D9Surf;

typedef struct {
    int                      used;
    int                      is_ps;
    int                      mrt_count;
    int                      compile_failed;
    __strong id<MTLFunction> mtl_fn;
} D3D9Shader;

typedef struct {
    int                                 used;
    uint32_t                            vs_id;
    uint32_t                            ps_id;
    int                                 blend;
    uint32_t                            src_blend;
    uint32_t                            dst_blend;
    int                                 has_depth;
    int                                 mrt_count;
    MTLPixelFormat                      rt_fmts[D3D9_MAX_MRTS];
    __strong id<MTLRenderPipelineState> pso;
} D3D9PsoCache;

#define D3D9_MAX_STREAMS 8
typedef struct {
    int                          ready;
    uint32_t                     hwnd;
    int                          w, h;
    uint32_t                     fvf;
    uint32_t                     bound_vdecl;
    uint32_t                     stream_vb[D3D9_MAX_STREAMS];
    uint32_t                     stream_off[D3D9_MAX_STREAMS];
    uint32_t                     stream_stride[D3D9_MAX_STREAMS];
    uint32_t                     stream_freq[D3D9_MAX_STREAMS];
    uint32_t                     index_buf;
    uint32_t                     bound_tex[D3D9_MAX_STAGES];
    uint32_t                     samp_states[D3D9_MAX_STAGES][16];
    uint8_t                      samp_dirty[D3D9_MAX_STAGES];
    uint32_t                     rt_surf[D3D9_MAX_MRTS]; /* surf_id, 0 = backbuffer for [0], none for [1..3] */
    uint32_t                     bound_vs;
    uint32_t                     bound_ps;
    uint32_t                     render_states[256];
    float                        vs_consts[256][4];
    float                        ps_consts[256][4];
    int32_t                      vs_const_i[16][4];
    int32_t                      ps_const_i[16][4];
    uint32_t                     vs_const_b[16];
    uint32_t                     ps_const_b[16];
    float                        mat_world[16];
    float                        mat_view[16];
    float                        mat_proj[16];
    int                          vp_set;
    uint32_t                     vp_x, vp_y, vp_w, vp_h;
    float                        vp_minz, vp_maxz;
    int                          scissor_set;
    int32_t                      sc_l, sc_t, sc_r, sc_b;
    uint32_t                     backbuf_surf_obj;
    uint32_t                     ds_surf_obj;
    uint32_t                     bound_ds_surf_obj;
    int                          ds_explicit_null;
    uint32_t                    *readback_buf;
    __strong id<MTLDevice>              mtl_dev;
    __strong id<MTLCommandQueue>        mtl_q;
    __strong id<MTLTexture>             mtl_rt;
    __strong id<MTLTexture>             mtl_depth;
    __strong id<MTLTexture>             mtl_dummy_tex;
    __strong id<MTLDepthStencilState>   mtl_dss_off;
    __strong id<MTLDepthStencilState>   mtl_dss_on;
    __strong id<MTLDepthStencilState>   mtl_dss_ro;
    __strong id<MTLDepthStencilState>   mtl_dss_cache[2][2][9];
    __strong id<MTLFunction>            mtl_default_vs;
    __strong id<MTLFunction>            mtl_default_fs;
    __strong id<MTLRenderPipelineState> mtl_pso;
    __strong id<MTLRenderPipelineState> mtl_pso_blend;
    __strong id<MTLSamplerState>        mtl_samp;
    __strong id<MTLSamplerState>        mtl_samps[D3D9_MAX_STAGES];
} D3D9State;

static D3D9State    g_d3d9;
static D3D9Buf      g_d3d9_bufs[D3D9_MAX_BUFS];
static D3D9Tex      g_d3d9_texs[D3D9_MAX_TEXS];
static D3D9Surf     g_d3d9_surfs[D3D9_MAX_SURFS];
static D3D9Shader   g_d3d9_shaders[D3D9_MAX_SHADERS];
static D3D9PsoCache g_d3d9_psos[D3D9_MAX_PSOS];
static D3D9VDecl    g_d3d9_vdecls[D3D9_MAX_VDECLS];

static uint32_t g_vt_d3d9 = 0, g_vt_dev9 = 0, g_vt_buf9 = 0, g_vt_tex9 = 0, g_vt_cube9 = 0, g_vt_surf9 = 0, g_vt_shd9 = 0, g_vt_vdecl9 = 0, g_vt_query9 = 0, g_vt_swap9 = 0, g_vt_sb9 = 0;
static uint32_t g_d3d9_obj = 0, g_dev9_obj = 0, g_swap9_obj = 0;

static const char *k_d3d9_msl =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "struct VIn {\n"
    "    float4 pos;\n"
    "    float4 normal;\n"
    "    float4 color[2];\n"
    "    float4 uv[8];\n"
    "    float4 blendw;\n"
    "    float4 blendi;\n"
    "    float4 tangent;\n"
    "    float4 binormal;\n"
    "};\n"
    "struct Uniforms {\n"
    "    float4x4 mvp;\n"
    "    float4   info;\n"
    "};\n"
    "struct VOut {\n"
    "    float4 pos [[position]];\n"
    "    float4 oD0;\n"
    "    float4 oD1;\n"
    "    float4 oT0;\n"
    "    float4 oT1;\n"
    "    float4 oT2;\n"
    "    float4 oT3;\n"
    "    float4 oT4;\n"
    "    float4 oT5;\n"
    "    float4 oT6;\n"
    "    float4 oT7;\n"
    "};\n"
    "vertex VOut d3d9_vs(uint vid [[vertex_id]],\n"
    "                    constant VIn *verts [[buffer(0)]],\n"
    "                    constant Uniforms &u [[buffer(1)]]) {\n"
    "    VIn v = verts[vid];\n"
    "    VOut o;\n"
    "    if (u.info.z > 0.5f) {\n"
    "        o.pos = float4(v.pos.x * u.info.x - 1.0f, 1.0f - v.pos.y * u.info.y, v.pos.z, 1.0f);\n"
    "    } else {\n"
    "        o.pos = u.mvp * float4(v.pos.xyz, 1.0f);\n"
    "    }\n"
    "    o.oD0 = v.color[0]; o.oD1 = v.color[1];\n"
    "    o.oT0 = v.uv[0]; o.oT1 = v.uv[1]; o.oT2 = v.uv[2]; o.oT3 = v.uv[3];\n"
    "    o.oT4 = v.uv[4]; o.oT5 = v.uv[5]; o.oT6 = v.uv[6]; o.oT7 = v.uv[7];\n"
    "    return o;\n"
    "}\n"
    "fragment float4 d3d9_fs(VOut in [[stage_in]],\n"
    "                        constant Uniforms &u [[buffer(1)]],\n"
    "                        texture2d<float> tex0 [[texture(0)]],\n"
    "                        sampler samp0 [[sampler(0)]]) {\n"
    "    float4 c = in.oD0;\n"
    "    if (u.info.w > 0.5f) c *= tex0.sample(samp0, in.oT0.xy);\n"
    "    return c;\n"
    "}\n";

static void mat4_identity(float *m) {
    memset(m, 0, 16 * sizeof(float));
    m[0] = m[5] = m[10] = m[15] = 1.0f;
}

static void mat4_mul(float *out, const float *a, const float *b) {
    float r[16];
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 4; col++) {
            float s = 0.0f;
            for (int k = 0; k < 4; k++) s += a[row * 4 + k] * b[k * 4 + col];
            r[row * 4 + col] = s;
        }
    }
    memcpy(out, r, sizeof(r));
}

typedef struct { uint32_t va; size_t cap; } D9GuestFree;
#define D9_GUEST_FREE_MAX 512
static D9GuestFree g_d9_guest_free[D9_GUEST_FREE_MAX];
static int         g_d9_guest_free_cnt = 0;

static uint32_t d9_alloc_guest(size_t sz, size_t *out_cap) {
    if (sz == 0) sz = 16;
    for (int i = 0; i < g_d9_guest_free_cnt; i++) {
        if (g_d9_guest_free[i].cap >= sz && g_d9_guest_free[i].cap <= sz * 4U + 4096U) {
            uint32_t va = g_d9_guest_free[i].va;
            if (out_cap) *out_cap = g_d9_guest_free[i].cap;
            g_d9_guest_free[i] = g_d9_guest_free[--g_d9_guest_free_cnt];
            memset(RT_PTR(va), 0, sz);
            return va;
        }
    }
    uint32_t va = rt_alloc32(sz);
    if (out_cap) *out_cap = va ? sz : 0;
    return va;
}
static void d9_free_guest(uint32_t va, size_t cap) {
    if (!va || !cap) return;
    if (g_d9_guest_free_cnt < D9_GUEST_FREE_MAX) {
        g_d9_guest_free[g_d9_guest_free_cnt++] = (D9GuestFree){ va, cap };
    }
}

static int d9_fmt_is_depth(uint32_t fmt) {
    return fmt == 71U /* D32 */ || fmt == 75U /* D24S8 */ || fmt == 77U /* D24X8 */ ||
           fmt == 80U /* D16 */ || fmt == 0x5A544E49U /* INTZ */;
}
static MTLPixelFormat d9_fmt_to_mtl(uint32_t fmt) {
    switch (fmt) {
        case 0x31545844U: return MTLPixelFormatBC1_RGBA;        /* DXT1 */
        case 0x33545844U: return MTLPixelFormatBC2_RGBA;        /* DXT3 */
        case 0x35545844U: return MTLPixelFormatBC3_RGBA;        /* DXT5 */
        case 0x31495441U: return MTLPixelFormatBC4_RUnorm;      /* ATI1 */
        case 0x32495441U: return MTLPixelFormatBC5_RGUnorm;     /* ATI2 */
        case 28U:         return MTLPixelFormatA8Unorm;         /* D3DFMT_A8 */
        case 31U:         return MTLPixelFormatRGB10A2Unorm;    /* A2B10G10R10 */
        case 32U:         return MTLPixelFormatRGBA8Unorm;      /* D3DFMT_A8B8G8R8 */
        case 34U:         return MTLPixelFormatRG16Unorm;       /* G16R16 */
        case 35U:         return MTLPixelFormatBGR10A2Unorm;    /* A2R10G10B10 */
        case 71U:         return MTLPixelFormatDepth32Float;    /* D32 */
        case 75U:         return MTLPixelFormatDepth32Float_Stencil8; /* D24S8 */
        case 77U:         return MTLPixelFormatDepth32Float_Stencil8; /* D24X8 */
        case 80U:         return MTLPixelFormatDepth16Unorm;    /* D16 */
        case 0x5A544E49U: return MTLPixelFormatDepth32Float_Stencil8; /* INTZ */
        case 111U:        return MTLPixelFormatR16Float;        /* R16F */
        case 112U:        return MTLPixelFormatRG16Float;       /* G16R16F */
        case 113U:        return MTLPixelFormatRGBA16Float;     /* A16B16G16R16F */
        case 114U:        return MTLPixelFormatR32Float;        /* R32F */
        case 115U:        return MTLPixelFormatRG32Float;       /* G32R32F */
        case 116U:        return MTLPixelFormatRGBA32Float;     /* A32B32G32R32F */
        default:          return MTLPixelFormatBGRA8Unorm;
    }
}
static int d9_fmt_is_bc(uint32_t fmt) {
    return fmt == 0x31545844U || fmt == 0x33545844U || fmt == 0x35545844U ||
           fmt == 0x31495441U || fmt == 0x32495441U;
}
static size_t d9_row_pitch(uint32_t fmt, int w) {
    if (w < 1) w = 1;
    if (fmt == 0x31545844U || fmt == 0x31495441U) return (size_t)((w + 3) / 4) * 8U;
    if (fmt == 0x33545844U || fmt == 0x35545844U || fmt == 0x32495441U) return (size_t)((w + 3) / 4) * 16U;
    if (fmt == 20U) return (size_t)w * 3U; /* R8G8B8 */
    if (fmt == 23U || fmt == 25U || fmt == 26U || fmt == 51U || fmt == 60U || fmt == 80U || fmt == 111U) return (size_t)w * 2U; /* 16-bit */
    if (fmt == 28U || fmt == 50U) return (size_t)w; /* A8 / L8 */
    if (fmt == 36U || fmt == 110U || fmt == 113U || fmt == 115U) return (size_t)w * 8U; /* 64-bit */
    if (fmt == 116U) return (size_t)w * 16U; /* 128-bit */
    return (size_t)w * 4U;
}
static size_t d9_tex_bytes(uint32_t fmt, int w, int h) {
    if (h < 1) h = 1;
    size_t rows = d9_fmt_is_bc(fmt) ? (size_t)((h + 3) / 4) : (size_t)h;
    return d9_row_pitch(fmt, w) * rows + 4096U;
}
static uint32_t g_d9_mip_scratch_va = 0;
static uint32_t d9_get_mip_scratch(void) {
    if (!g_d9_mip_scratch_va) g_d9_mip_scratch_va = rt_alloc32(16U * 1024U * 1024U);
    return g_d9_mip_scratch_va;
}
static MTLBlendFactor d9_blend_to_mtl(uint32_t b, MTLBlendFactor def) {
    switch (b) {
        case 1U: return MTLBlendFactorZero;
        case 2U: return MTLBlendFactorOne;
        case 3U: return MTLBlendFactorSourceColor;
        case 4U: return MTLBlendFactorOneMinusSourceColor;
        case 5U: return MTLBlendFactorSourceAlpha;
        case 6U: return MTLBlendFactorOneMinusSourceAlpha;
        case 7U: return MTLBlendFactorDestinationAlpha;
        case 8U: return MTLBlendFactorOneMinusDestinationAlpha;
        case 9U: return MTLBlendFactorDestinationColor;
        case 10U: return MTLBlendFactorOneMinusDestinationColor;
        default: return def;
    }
}

static void d3d9_ensure_metal(int w, int h) {
    if (w < 1) w = 640;
    if (h < 1) h = 480;
    @autoreleasepool {
        if (!g_d3d9.mtl_dev) {
            g_d3d9.mtl_dev = MTLCreateSystemDefaultDevice();
            if (!g_d3d9.mtl_dev) return;
            g_d3d9.mtl_q = [g_d3d9.mtl_dev newCommandQueue];
            NSError *err = nil;
            id<MTLLibrary> lib = [g_d3d9.mtl_dev newLibraryWithSource:[NSString stringWithUTF8String:k_d3d9_msl]
                                                              options:nil error:&err];
            if (lib) {
                g_d3d9.mtl_default_vs = [lib newFunctionWithName:@"d3d9_vs"];
                g_d3d9.mtl_default_fs = [lib newFunctionWithName:@"d3d9_fs"];
                MTLRenderPipelineDescriptor *pd = [[MTLRenderPipelineDescriptor alloc] init];
                pd.vertexFunction = g_d3d9.mtl_default_vs;
                pd.fragmentFunction = g_d3d9.mtl_default_fs;
                pd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
                pd.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float_Stencil8;
                pd.stencilAttachmentPixelFormat = MTLPixelFormatDepth32Float_Stencil8;
                g_d3d9.mtl_pso = [g_d3d9.mtl_dev newRenderPipelineStateWithDescriptor:pd error:&err];
                pd.colorAttachments[0].blendingEnabled = YES;
                pd.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorSourceAlpha;
                pd.colorAttachments[0].destinationRGBBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
                pd.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorOne;
                pd.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
                g_d3d9.mtl_pso_blend = [g_d3d9.mtl_dev newRenderPipelineStateWithDescriptor:pd error:&err];
            }
            MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
            sd.minFilter = MTLSamplerMinMagFilterLinear;
            sd.magFilter = MTLSamplerMinMagFilterLinear;
            sd.sAddressMode = MTLSamplerAddressModeRepeat;
            sd.tAddressMode = MTLSamplerAddressModeRepeat;
            g_d3d9.mtl_samp = [g_d3d9.mtl_dev newSamplerStateWithDescriptor:sd];

            MTLDepthStencilDescriptor *dsd = [[MTLDepthStencilDescriptor alloc] init];
            dsd.depthCompareFunction = MTLCompareFunctionAlways;
            dsd.depthWriteEnabled = NO;
            g_d3d9.mtl_dss_off = [g_d3d9.mtl_dev newDepthStencilStateWithDescriptor:dsd];
            dsd.depthCompareFunction = MTLCompareFunctionLessEqual;
            dsd.depthWriteEnabled = YES;
            g_d3d9.mtl_dss_on = [g_d3d9.mtl_dev newDepthStencilStateWithDescriptor:dsd];
            dsd.depthWriteEnabled = NO;
            g_d3d9.mtl_dss_ro = [g_d3d9.mtl_dev newDepthStencilStateWithDescriptor:dsd];

            MTLTextureDescriptor *dt = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                          width:1 height:1 mipmapped:NO];
            dt.usage = MTLTextureUsageShaderRead;
            dt.storageMode = MTLStorageModeShared;
            g_d3d9.mtl_dummy_tex = [g_d3d9.mtl_dev newTextureWithDescriptor:dt];
            uint32_t white = 0xFFFFFFFFU;
            [g_d3d9.mtl_dummy_tex replaceRegion:MTLRegionMake2D(0, 0, 1, 1) mipmapLevel:0 withBytes:&white bytesPerRow:4];
            g_d3d9.render_states[14 /* D3DRS_ZWRITEENABLE */] = 1U;
            g_d3d9.render_states[19 /* D3DRS_SRCBLEND */] = 5U;
            g_d3d9.render_states[20 /* D3DRS_DESTBLEND */] = 6U;
            g_d3d9.render_states[23 /* D3DRS_ZFUNC */] = 4U; /* D3DCMP_LESSEQUAL */
            for (int s = 0; s < D3D9_MAX_STAGES; s++) {
                g_d3d9.samp_states[s][1] = 1U; /* ADDRESSU = WRAP */
                g_d3d9.samp_states[s][2] = 1U; /* ADDRESSV = WRAP */
                g_d3d9.samp_states[s][3] = 1U; /* ADDRESSW = WRAP */
                g_d3d9.samp_states[s][5] = 2U; /* MAGFILTER = LINEAR */
                g_d3d9.samp_states[s][6] = 2U; /* MINFILTER = LINEAR */
                g_d3d9.samp_states[s][7] = 2U; /* MIPFILTER = LINEAR */
                g_d3d9.samp_states[s][10] = 1U; /* MAXANISOTROPY */
                g_d3d9.samp_dirty[s] = 1;
            }
            for (int st = 0; st < D3D9_MAX_STREAMS; st++) g_d3d9.stream_freq[st] = 1U;
        }
        if (!g_d3d9.mtl_rt || g_d3d9.w != w || g_d3d9.h != h) {
            g_d3d9.w = w;
            g_d3d9.h = h;
            MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                          width:(NSUInteger)w
                                                                                         height:(NSUInteger)h
                                                                                      mipmapped:NO];
            td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
            td.storageMode = MTLStorageModeShared;
            g_d3d9.mtl_rt = [g_d3d9.mtl_dev newTextureWithDescriptor:td];
            MTLTextureDescriptor *zd = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float_Stencil8
                                                                                          width:(NSUInteger)w
                                                                                         height:(NSUInteger)h
                                                                                      mipmapped:NO];
            zd.usage = MTLTextureUsageRenderTarget;
            zd.storageMode = MTLStorageModePrivate;
            g_d3d9.mtl_depth = [g_d3d9.mtl_dev newTextureWithDescriptor:zd];
            free(g_d3d9.readback_buf);
            g_d3d9.readback_buf = (uint32_t *)calloc((size_t)w * (size_t)h, 4U);
        }
    }
}

static void d3d9_readback_rt(void) {
    if (!g_d3d9.mtl_rt || !g_d3d9.readback_buf) return;
    @autoreleasepool {
        [g_d3d9.mtl_rt getBytes:g_d3d9.readback_buf
                    bytesPerRow:(NSUInteger)g_d3d9.w * 4U
                     fromRegion:MTLRegionMake2D(0, 0, (NSUInteger)g_d3d9.w, (NSUInteger)g_d3d9.h)
                    mipmapLevel:0];
    }
}

/* ---- Generic COM helpers ---- */
static void d9_unk_QI(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), ppv = x86_arg(c, 2); stdcall_clean(c, 3);
    if (ppv) W32(ppv, self);
    if (self) W32(self + 12U, R32(self + 12U) + 1U);
    c->rax = 0;
}
static void d9_unk_AddRef(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t rc = self ? (R32(self + 12U) + 1U) : 1U;
    if (self) W32(self + 12U, rc);
    c->rax = rc;
}
static void d9_reclaim_tex_if_unused(uint32_t tid) {
    if (tid < 1U || tid >= D3D9_MAX_TEXS || !g_d3d9_texs[tid].used) return;
    D3D9Tex *tx = &g_d3d9_texs[tid];
    if (tx->tex_obj_alive) return;
    for (int i = 1; i < D3D9_MAX_SURFS; i++) {
        if (g_d3d9_surfs[i].used && g_d3d9_surfs[i].tex_id == tid) return;
    }
    for (int s = 0; s < D3D9_MAX_STAGES; s++) {
        if (g_d3d9.bound_tex[s] == tid) g_d3d9.bound_tex[s] = 0U;
    }
    d9_free_guest(tx->guest_va, tx->guest_cap);
    tx->mtl_tex = nil;
    *tx = (D3D9Tex){0};
}
static void d9_unk_Release(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    if (!self) { c->rax = 0; return; }
    uint32_t prev = R32(self + 12U);
    uint32_t rc = (prev > 0U) ? (prev - 1U) : 0U;
    W32(self + 12U, rc);
    if (prev == 1U && self != g_d3d9_obj && self != g_dev9_obj && self != g_swap9_obj &&
        self != g_d3d9.backbuf_surf_obj && self != g_d3d9.ds_surf_obj) {
        uint32_t vt = R32(self + 0U);
        uint32_t id = R32(self + 4U);
        if (vt == g_vt_buf9 && id >= 1U && id < D3D9_MAX_BUFS && g_d3d9_bufs[id].used) {
            for (int s = 0; s < D3D9_MAX_STREAMS; s++) {
                if (g_d3d9.stream_vb[s] == id) g_d3d9.stream_vb[s] = 0U;
            }
            if (g_d3d9.index_buf == id) g_d3d9.index_buf = 0U;
            d9_free_guest(g_d3d9_bufs[id].guest_va, g_d3d9_bufs[id].guest_cap);
            memset(&g_d3d9_bufs[id], 0, sizeof(g_d3d9_bufs[id]));
        } else if ((vt == g_vt_tex9 || vt == g_vt_cube9) && id >= 1U && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used) {
            for (int s = 0; s < D3D9_MAX_STAGES; s++) {
                if (g_d3d9.bound_tex[s] == id) g_d3d9.bound_tex[s] = 0U;
            }
            g_d3d9_texs[id].tex_obj_alive = 0;
            d9_reclaim_tex_if_unused(id);
        } else if (vt == g_vt_surf9 && id >= 1U && id < D3D9_MAX_SURFS && g_d3d9_surfs[id].used) {
            D3D9Surf *sf = &g_d3d9_surfs[id];
            for (int m = 0; m < D3D9_MAX_MRTS; m++) {
                if (g_d3d9.rt_surf[m] == id) g_d3d9.rt_surf[m] = 0U;
            }
            if (g_d3d9.bound_ds_surf_obj == self) {
                g_d3d9.bound_ds_surf_obj = 0U;
                g_d3d9.ds_explicit_null = 0;
            }
            uint32_t tid = sf->tex_id;
            if (tid >= 1U && tid < D3D9_MAX_TEXS && g_d3d9_texs[tid].used && g_d3d9_texs[tid].surf_obj == self) {
                g_d3d9_texs[tid].surf_obj = 0U;
            }
            d9_free_guest(sf->guest_va, sf->guest_cap);
            sf->ds_tex = nil;
            *sf = (D3D9Surf){0};
            if (tid >= 1U && tid < D3D9_MAX_TEXS) d9_reclaim_tex_if_unused(tid);
        } else if (vt == g_vt_shd9 && id >= 1U && id < D3D9_MAX_SHADERS && g_d3d9_shaders[id].used) {
            int is_ps = g_d3d9_shaders[id].is_ps;
            if (!is_ps && g_d3d9.bound_vs == id) g_d3d9.bound_vs = 0U;
            if (is_ps && g_d3d9.bound_ps == id) g_d3d9.bound_ps = 0U;
            for (int p = 0; p < D3D9_MAX_PSOS; p++) {
                if (g_d3d9_psos[p].used &&
                    ((!is_ps && g_d3d9_psos[p].vs_id == id) || (is_ps && g_d3d9_psos[p].ps_id == id))) {
                    g_d3d9_psos[p].pso = nil;
                    g_d3d9_psos[p].used = 0;
                }
            }
            g_d3d9_shaders[id].mtl_fn = nil;
            g_d3d9_shaders[id] = (D3D9Shader){0};
        } else if (vt == g_vt_vdecl9 && id >= 1U && id < D3D9_MAX_VDECLS && g_d3d9_vdecls[id].used) {
            if (g_d3d9.bound_vdecl == id) g_d3d9.bound_vdecl = 0U;
            memset(&g_d3d9_vdecls[id], 0, sizeof(g_d3d9_vdecls[id]));
        }
    }
    c->rax = rc;
}
static void d9_ok_1(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 1); c->rax = 0; }
static void d9_ok_2(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 2); c->rax = 0; }
static void d9_ok_3(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 3); c->rax = 0; }
static void d9_ok_4(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 4); c->rax = 0; }
static void d9_ok_5(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 5); c->rax = 0; }
static void d9_ok_6(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 6); c->rax = 0; }
static void d9_ok_7(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 7); c->rax = 0; }

/* ---- IDirect3DVertexBuffer9 / IDirect3DIndexBuffer9 ---- */
static void d9b_Lock(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), off = x86_arg(c, 1), ppb = x86_arg(c, 3);
    stdcall_clean(c, 5);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_BUFS && g_d3d9_bufs[id].used && ppb) {
        W32(ppb, g_d3d9_bufs[id].guest_va + off);
        c->rax = 0;
        return;
    }
    c->rax = 0x80070057U;
}
static void d9b_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), desc = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_BUFS && g_d3d9_bufs[id].used && desc) {
        memset(RT_PTR(desc), 0, 32);
        W32(desc + 0, g_d3d9_bufs[id].fmt);
        W32(desc + 16, g_d3d9_bufs[id].size);
        W32(desc + 20, g_d3d9_bufs[id].fvf);
    }
    c->rax = 0;
}

/* ---- IDirect3DSurface9 / IDirect3DTexture9 ---- */
static int d9_calc_levels(int w, int h, uint32_t req) {
    if (req >= 1U && req <= 16U) return (int)req;
    int m = (w > h) ? w : h;
    int l = 1;
    while (m > 1) { m >>= 1; l++; }
    return l;
}
static uint32_t d9_alloc_surf_lvl(int w, int h, uint32_t tex_id, uint32_t level) {
    for (int i = 1; i < D3D9_MAX_SURFS; i++) {
        if (!g_d3d9_surfs[i].used) {
            g_d3d9_surfs[i] = (D3D9Surf){0};
            g_d3d9_surfs[i].used = 1;
            g_d3d9_surfs[i].w = w;
            g_d3d9_surfs[i].h = h;
            g_d3d9_surfs[i].tex_id = tex_id;
            g_d3d9_surfs[i].level = level;
            return com32_alloc_obj(g_vt_surf9, (uint32_t)i, 0xD905U);
        }
    }
    return 0;
}
static uint32_t d9_alloc_surf(int w, int h, uint32_t tex_id) {
    return d9_alloc_surf_lvl(w, h, tex_id, 0U);
}
static void d9s_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), desc = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_SURFS && g_d3d9_surfs[id].used && desc) {
        memset(RT_PTR(desc), 0, 32);
        uint32_t fmt = g_d3d9_surfs[id].fmt;
        if (!fmt && g_d3d9_surfs[id].tex_id >= 1U && g_d3d9_surfs[id].tex_id < D3D9_MAX_TEXS)
            fmt = g_d3d9_texs[g_d3d9_surfs[id].tex_id].fmt;
        W32(desc + 0, fmt ? fmt : 21U /* D3DFMT_A8R8G8B8 */);
        W32(desc + 24, (uint32_t)g_d3d9_surfs[id].w);
        W32(desc + 28, (uint32_t)g_d3d9_surfs[id].h);
    }
    c->rax = 0;
}
static void d9_ensure_tex_mtl(D3D9Tex *tx) {
    if (!tx || !tx->used || !g_d3d9.mtl_dev || tx->mtl_tex) return;
    @autoreleasepool {
        MTLPixelFormat pf = d9_fmt_to_mtl(tx->fmt);
        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:pf
                                                                                      width:(NSUInteger)tx->w
                                                                                     height:(NSUInteger)tx->h
                                                                                  mipmapped:NO];
        if (d9_fmt_is_depth(tx->fmt)) {
            td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
            td.storageMode = MTLStorageModePrivate;
        } else {
            int can_rt = !d9_fmt_is_bc(tx->fmt) && pf != MTLPixelFormatA8Unorm;
            td.usage = MTLTextureUsageShaderRead | (can_rt ? MTLTextureUsageRenderTarget : 0);
            td.storageMode = MTLStorageModeShared;
        }
        tx->mtl_tex = [g_d3d9.mtl_dev newTextureWithDescriptor:td];
    }
}
static void d9s_LockRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), lr = x86_arg(c, 1), prect = x86_arg(c, 2); stdcall_clean(c, 4);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id < 1U || id >= D3D9_MAX_SURFS || !g_d3d9_surfs[id].used || !lr) { c->rax = 0x80070057U; return; }
    D3D9Surf *sf = &g_d3d9_surfs[id];
    if (sf->tex_id >= 1U && sf->tex_id < D3D9_MAX_TEXS && g_d3d9_texs[sf->tex_id].used) {
        D3D9Tex *tx = &g_d3d9_texs[sf->tex_id];
        if (sf->level > 0U) {
            int mw = sf->w > 0 ? sf->w : 1;
            W32(lr + 0, (uint32_t)d9_row_pitch(tx->fmt, mw));
            W32(lr + 4, d9_get_mip_scratch());
            c->rax = 0;
            return;
        }
        size_t pitch = d9_row_pitch(tx->fmt, tx->w);
        if (tx->mtl_tex && (tx->usage & 1U /* D3DUSAGE_RENDERTARGET */) &&
            !d9_fmt_is_bc(tx->fmt) && !d9_fmt_is_depth(tx->fmt)) {
            @autoreleasepool {
                if (tx->fmt == 20U || tx->fmt == 50U || tx->fmt == 51U || tx->fmt == 23U || tx->fmt == 26U) {
                    size_t npix = (size_t)tx->w * (size_t)tx->h;
                    uint8_t *tmp = (uint8_t *)malloc(npix * 4U);
                    if (tmp) {
                        [tx->mtl_tex getBytes:tmp
                                  bytesPerRow:(NSUInteger)tx->w * 4U
                                   fromRegion:MTLRegionMake2D(0, 0, (NSUInteger)tx->w, (NSUInteger)tx->h)
                                  mipmapLevel:0];
                        uint8_t *dst = (uint8_t *)RT_PTR(tx->guest_va);
                        for (size_t i = 0; i < npix; i++) {
                            uint8_t b = tmp[i * 4 + 0], g = tmp[i * 4 + 1], r = tmp[i * 4 + 2], a = tmp[i * 4 + 3];
                            if (tx->fmt == 20U) {
                                dst[i * 3 + 0] = b; dst[i * 3 + 1] = g; dst[i * 3 + 2] = r;
                            } else if (tx->fmt == 50U) {
                                dst[i] = r;
                            } else if (tx->fmt == 51U) {
                                dst[i * 2 + 0] = r; dst[i * 2 + 1] = a;
                            } else if (tx->fmt == 23U) {
                                uint16_t v = (uint16_t)(((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
                                dst[i * 2 + 0] = (uint8_t)v; dst[i * 2 + 1] = (uint8_t)(v >> 8);
                            } else {
                                uint16_t v = (uint16_t)(((a >> 4) << 12) | ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4));
                                dst[i * 2 + 0] = (uint8_t)v; dst[i * 2 + 1] = (uint8_t)(v >> 8);
                            }
                        }
                        free(tmp);
                    }
                } else {
                    [tx->mtl_tex getBytes:RT_PTR(tx->guest_va)
                              bytesPerRow:pitch
                               fromRegion:MTLRegionMake2D(0, 0, (NSUInteger)tx->w, (NSUInteger)tx->h)
                              mipmapLevel:0];
                }
            }
        }
        uint32_t ptr = tx->guest_va;
        if (prect && !d9_fmt_is_bc(tx->fmt)) {
            int32_t rl = (int32_t)R32(prect + 0), rt = (int32_t)R32(prect + 4);
            if (rl > 0 || rt > 0) {
                size_t bpp = pitch / (size_t)(tx->w > 0 ? tx->w : 1);
                if (rl < 0) rl = 0;
                if (rt < 0) rt = 0;
                if (rl < tx->w && rt < tx->h) ptr += (uint32_t)((size_t)rt * pitch + (size_t)rl * bpp);
            }
        }
        W32(lr + 0, (uint32_t)pitch);
        W32(lr + 4, ptr);
    } else {
        size_t sz = (size_t)g_d3d9.w * (size_t)g_d3d9.h * 4U;
        if (!sf->guest_va) sf->guest_va = d9_alloc_guest(sz, &sf->guest_cap);
        d3d9_readback_rt();
        if (g_d3d9.readback_buf) memcpy(RT_PTR(sf->guest_va), g_d3d9.readback_buf, sz);
        W32(lr + 0, (uint32_t)g_d3d9.w * 4U);
        W32(lr + 4, sf->guest_va);
    }
    c->rax = 0;
}
static void d9_upload_tex(D3D9Tex *tx) {
    if (!tx || !tx->used || !tx->guest_va || !g_d3d9.mtl_dev || d9_fmt_is_depth(tx->fmt)) return;
    d9_ensure_tex_mtl(tx);
    @autoreleasepool {
        if (!tx->mtl_tex) return;
        const uint8_t *src = (const uint8_t *)RT_PTR(tx->guest_va);
        size_t npix = (size_t)tx->w * (size_t)tx->h;
        if (tx->fmt == 22U /* X8R8G8B8 */ || tx->fmt == 20U /* R8G8B8 */ ||
            tx->fmt == 50U /* L8 */ || tx->fmt == 51U /* A8L8 */ ||
            tx->fmt == 23U /* R5G6B5 */ || tx->fmt == 26U /* A4R4G4B4 */) {
            uint8_t *tmp = (uint8_t *)malloc(npix * 4U);
            if (!tmp) return;
            for (size_t i = 0; i < npix; i++) {
                uint8_t b = 0, g = 0, r = 0, a = 255;
                if (tx->fmt == 22U) {
                    b = src[i * 4 + 0]; g = src[i * 4 + 1]; r = src[i * 4 + 2]; a = 255;
                } else if (tx->fmt == 20U) {
                    b = src[i * 3 + 0]; g = src[i * 3 + 1]; r = src[i * 3 + 2]; a = 255;
                } else if (tx->fmt == 50U) {
                    b = g = r = src[i]; a = 255;
                } else if (tx->fmt == 51U) {
                    b = g = r = src[i * 2 + 0]; a = src[i * 2 + 1];
                } else if (tx->fmt == 23U) {
                    uint16_t v = (uint16_t)(src[i * 2] | (src[i * 2 + 1] << 8));
                    r = (uint8_t)(((v >> 11) & 31U) * 255U / 31U);
                    g = (uint8_t)(((v >> 5) & 63U) * 255U / 63U);
                    b = (uint8_t)((v & 31U) * 255U / 31U);
                } else if (tx->fmt == 26U) {
                    uint16_t v = (uint16_t)(src[i * 2] | (src[i * 2 + 1] << 8));
                    b = (uint8_t)((v & 15U) * 17U); g = (uint8_t)(((v >> 4) & 15U) * 17U);
                    r = (uint8_t)(((v >> 8) & 15U) * 17U); a = (uint8_t)(((v >> 12) & 15U) * 17U);
                }
                tmp[i * 4 + 0] = b; tmp[i * 4 + 1] = g; tmp[i * 4 + 2] = r; tmp[i * 4 + 3] = a;
            }
            [tx->mtl_tex replaceRegion:MTLRegionMake2D(0, 0, (NSUInteger)tx->w, (NSUInteger)tx->h)
                           mipmapLevel:0
                             withBytes:tmp
                           bytesPerRow:(NSUInteger)tx->w * 4U];
            free(tmp);
            return;
        }
        [tx->mtl_tex replaceRegion:MTLRegionMake2D(0, 0, (NSUInteger)tx->w, (NSUInteger)tx->h)
                       mipmapLevel:0
                         withBytes:src
                       bytesPerRow:d9_row_pitch(tx->fmt, tx->w)];
    }
}
static void d9s_UnlockRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_SURFS && g_d3d9_surfs[id].used && g_d3d9_surfs[id].tex_id && g_d3d9_surfs[id].level == 0U) {
        d9_upload_tex(&g_d3d9_texs[g_d3d9_surfs[id].tex_id]);
    }
    c->rax = 0;
}
static void d9t_GetLevelCount(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used) {
        c->rax = (uint32_t)(g_d3d9_texs[id].levels > 0 ? g_d3d9_texs[id].levels : 1);
        return;
    }
    c->rax = 1U;
}
static void d9t_GetLevelDesc(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), level = x86_arg(c, 1), desc = x86_arg(c, 2); stdcall_clean(c, 3);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used && desc) {
        int mw = g_d3d9_texs[id].w >> (level < 16U ? level : 15U); if (mw < 1) mw = 1;
        int mh = g_d3d9_texs[id].h >> (level < 16U ? level : 15U); if (mh < 1) mh = 1;
        memset(RT_PTR(desc), 0, 32);
        W32(desc + 0, g_d3d9_texs[id].fmt);
        W32(desc + 24, (uint32_t)mw);
        W32(desc + 28, (uint32_t)mh);
    }
    c->rax = 0;
}
static void d9t_GetSurfaceLevel(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), level = x86_arg(c, 1), out = x86_arg(c, 2); stdcall_clean(c, 3);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used && out) {
        if (level == 0U) {
            if (!g_d3d9_texs[id].surf_obj) {
                g_d3d9_texs[id].surf_obj = d9_alloc_surf_lvl(g_d3d9_texs[id].w, g_d3d9_texs[id].h, id, 0U);
            }
            W32(out, g_d3d9_texs[id].surf_obj);
        } else {
            int mw = g_d3d9_texs[id].w >> (level < 16U ? level : 15U); if (mw < 1) mw = 1;
            int mh = g_d3d9_texs[id].h >> (level < 16U ? level : 15U); if (mh < 1) mh = 1;
            W32(out, d9_alloc_surf_lvl(mw, mh, id, level));
        }
        c->rax = 0;
        return;
    }
    c->rax = 0x80070057U;
}
static void d9t_LockRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), level = x86_arg(c, 1), lr = x86_arg(c, 2), prect = x86_arg(c, 3);
    stdcall_clean(c, 5);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (id >= 1U && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used && lr) {
        D3D9Tex *tx = &g_d3d9_texs[id];
        if (level > 0U) {
            int mw = tx->w >> (level < 16U ? level : 15U); if (mw < 1) mw = 1;
            W32(lr + 0, (uint32_t)d9_row_pitch(tx->fmt, mw));
            W32(lr + 4, d9_get_mip_scratch());
            c->rax = 0;
            return;
        }
        size_t pitch = d9_row_pitch(tx->fmt, tx->w);
        uint32_t ptr = tx->guest_va;
        if (prect && !d9_fmt_is_bc(tx->fmt)) {
            int32_t rl = (int32_t)R32(prect + 0), rt = (int32_t)R32(prect + 4);
            if (rl > 0 || rt > 0) {
                size_t bpp = pitch / (size_t)(tx->w > 0 ? tx->w : 1);
                if (rl < 0) rl = 0;
                if (rt < 0) rt = 0;
                if (rl < tx->w && rt < tx->h) ptr += (uint32_t)((size_t)rt * pitch + (size_t)rl * bpp);
            }
        }
        W32(lr + 0, (uint32_t)pitch);
        W32(lr + 4, ptr);
        c->rax = 0;
        return;
    }
    c->rax = 0x80070057U;
}
static void d9t_UnlockRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), level = x86_arg(c, 1); stdcall_clean(c, 2);
    uint32_t id = self ? R32(self + 4U) : 0;
    if (level == 0U && id >= 1U && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used) d9_upload_tex(&g_d3d9_texs[id]);
    c->rax = 0;
}

/* ---- IDirect3DDevice9 core rendering ---- */
static void d9_put_f32(uint32_t va, float v) {
    uint32_t b; memcpy(&b, &v, 4); W32(va, b);
}
static void d9_fill_caps(uint32_t caps_va) {
    if (!caps_va) return;
    memset(RT_PTR(caps_va), 0, 304);
    W32(caps_va + 0,   1U /* D3DDEVTYPE_HAL */);
    W32(caps_va + 8,   0x00020000U /* D3DCAPS_READ_SCANLINE */);
    W32(caps_va + 12,  0x60020000U /* CANAUTOGENMIPMAP|DYNAMICTEXTURES|FULLSCREENGAMMA */);
    W32(caps_va + 16,  0x000003A0U /* Caps3 */);
    W32(caps_va + 20,  0x8000000FU /* PresentationIntervals */);
    W32(caps_va + 24,  1U /* D3DCURSORCAPS_COLOR */);
    W32(caps_va + 28,  0x00199FF0U /* DevCaps: HWTRANSFORMANDLIGHT|PUREDEVICE|HWRASTERIZATION|... */);
    W32(caps_va + 32,  0x001ECFF2U /* PrimitiveMiscCaps */);
    W32(caps_va + 36,  0x06332191U /* RasterCaps: ZTEST|ANISOTROPY|DEPTHBIAS|SLOPESCALEDEPTHBIAS|FOG */);
    W32(caps_va + 40,  0x000000FFU /* ZCmpCaps */);
    W32(caps_va + 44,  0x00003FFFU /* SrcBlendCaps */);
    W32(caps_va + 48,  0x00003FFFU /* DestBlendCaps */);
    W32(caps_va + 52,  0x000000FFU /* AlphaCmpCaps */);
    W32(caps_va + 56,  0x00084208U /* ShadeCaps */);
    W32(caps_va + 60,  0x000169C5U /* TextureCaps */);
    W32(caps_va + 64,  0x03030700U /* TextureFilterCaps */);
    W32(caps_va + 68,  0x03030700U /* CubeTextureFilterCaps */);
    W32(caps_va + 72,  0x03030700U /* VolumeTextureFilterCaps */);
    W32(caps_va + 76,  0x0000003FU /* TextureAddressCaps */);
    W32(caps_va + 80,  0x0000003FU /* VolumeTextureAddressCaps */);
    W32(caps_va + 84,  0x0000001FU /* LineCaps */);
    W32(caps_va + 88,  4096U /* MaxTextureWidth */);
    W32(caps_va + 92,  4096U /* MaxTextureHeight */);
    W32(caps_va + 96,  256U /* MaxVolumeExtent */);
    W32(caps_va + 100, 8192U /* MaxTextureRepeat */);
    W32(caps_va + 104, 8192U /* MaxTextureAspectRatio */);
    W32(caps_va + 108, 16U /* MaxAnisotropy */);
    d9_put_f32(caps_va + 112, 1e10f);
    d9_put_f32(caps_va + 116, -1e8f);
    d9_put_f32(caps_va + 120, -1e8f);
    d9_put_f32(caps_va + 124, 1e8f);
    d9_put_f32(caps_va + 128, 1e8f);
    W32(caps_va + 136, 0x000001FFU /* StencilCaps */);
    W32(caps_va + 140, 0x00100008U /* FVFCaps */);
    W32(caps_va + 144, 0x00FFFFFFU /* TextureOpCaps */);
    W32(caps_va + 148, 8U /* MaxTextureBlendStages */);
    W32(caps_va + 152, 8U /* MaxSimultaneousTextures */);
    W32(caps_va + 156, 0x0000017BU /* VertexProcessingCaps */);
    W32(caps_va + 160, 8U /* MaxActiveLights */);
    W32(caps_va + 164, 6U /* MaxUserClipPlanes */);
    W32(caps_va + 168, 4U /* MaxVertexBlendMatrices */);
    W32(caps_va + 172, 255U /* MaxVertexBlendMatrixIndex */);
    d9_put_f32(caps_va + 176, 64.0f /* MaxPointSize */);
    W32(caps_va + 180, 1048576U /* MaxPrimitiveCount */);
    W32(caps_va + 184, 1048576U /* MaxVertexIndex */);
    W32(caps_va + 188, 8U /* MaxStreams */);
    W32(caps_va + 192, 255U /* MaxStreamStride */);
    W32(caps_va + 196, 0xFFFE0300U /* VS 3.0 */);
    W32(caps_va + 200, 256U /* MaxVertexShaderConst */);
    W32(caps_va + 204, 0xFFFF0300U /* PS 3.0 */);
    d9_put_f32(caps_va + 208, 65504.0f /* PixelShader1xMaxValue */);
    W32(caps_va + 212, 0x00000051U /* DevCaps2: STREAMOFFSET|CAN_STRETCHRECT_FROM_TEXTURES|VERTEXELEMENTSCANSHARESTREAMOFFSET */);
    W32(caps_va + 236, 0x000003FFU /* DeclTypes */);
    W32(caps_va + 240, 4U /* NumSimultaneousRTs */);
    W32(caps_va + 244, 0x03000300U /* StretchRectFilterCaps */);
    /* VS20Caps */
    W32(caps_va + 248, 1U /* PREDICATION */);
    W32(caps_va + 252, 24U /* DynamicFlowControlDepth */);
    W32(caps_va + 256, 32U /* NumTemps */);
    W32(caps_va + 260, 4U /* StaticFlowControlDepth */);
    /* PS20Caps */
    W32(caps_va + 264, 0x1FU /* ARBITRARYSWIZZLE|GRADIENTINSTRUCTIONS|PREDICATION|NODEPENDENTREADLIMIT|NOTEXINSTRUCTIONLIMIT */);
    W32(caps_va + 268, 24U /* DynamicFlowControlDepth */);
    W32(caps_va + 272, 32U /* NumTemps */);
    W32(caps_va + 276, 4U /* StaticFlowControlDepth */);
    W32(caps_va + 280, 512U /* NumInstructionSlots */);
    W32(caps_va + 284, 0x03030700U /* VertexTextureFilterCaps */);
    W32(caps_va + 288, 65535U /* MaxVShaderInstructionsExecuted */);
    W32(caps_va + 292, 65535U /* MaxPShaderInstructionsExecuted */);
    W32(caps_va + 296, 4096U /* MaxVertexShader30InstructionSlots */);
    W32(caps_va + 300, 4096U /* MaxPixelShader30InstructionSlots */);
}

static void d9d_GetDirect3D(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, g_d3d9_obj);
    c->rax = 0;
}
static void d9d_GetDeviceCaps(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    d9_fill_caps(out);
    c->rax = 0;
}
static void d9d_GetAvailableTextureMem(CPU64 *c, void *ud) {
    (void)ud; stdcall_clean(c, 1); c->rax = 512U * 1024U * 1024U;
}
static void d9d_GetDisplayMode(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (out) { W32(out + 0, (uint32_t)g_d3d9.w); W32(out + 4, (uint32_t)g_d3d9.h); W32(out + 8, 60U); W32(out + 12, 22U); }
    c->rax = 0;
}
static void d9d_Reset(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pp = x86_arg(c, 1); stdcall_clean(c, 2);
    int w = pp ? (int)R32(pp + 0) : g_d3d9.w;
    int h = pp ? (int)R32(pp + 4) : g_d3d9.h;
    g_d3d9.bound_ds_surf_obj = 0U;
    g_d3d9.ds_explicit_null = 0;
    if (w > 0 && h > 0) d3d9_ensure_metal(w, h);
    c->rax = 0;
}
static uint32_t g_d3d9_present_count = 0, g_d3d9_draw_count = 0, g_d3d9_clear_count = 0, g_d3d9_last_clear = 0;
static void d9d_Present(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h_ov = x86_arg(c, 3); stdcall_clean(c, 5);
    g_d3d9_present_count++;
    d3d9_readback_rt();
    if (g_d3d9.readback_buf) {
        win32_ui32_present_argb(h_ov ? h_ov : g_d3d9.hwnd, g_d3d9.readback_buf, g_d3d9.w, g_d3d9.h, g_d3d9.w);
        const char *dump = getenv("ELF64_D3D9_DUMP");
        if (dump && dump[0] && (g_d3d9_present_count == 1 || g_d3d9_present_count == 10 || g_d3d9_present_count == 30 || g_d3d9_present_count == 120)) {
            FILE *fp = fopen(dump, "wb");
            if (fp) {
                fprintf(fp, "P6\n%d %d\n255\n", g_d3d9.w, g_d3d9.h);
                for (int i = 0; i < g_d3d9.w * g_d3d9.h; i++) {
                    uint32_t px = g_d3d9.readback_buf[i];
                    uint8_t rgb[3] = { (uint8_t)((px >> 16) & 0xFF), (uint8_t)((px >> 8) & 0xFF), (uint8_t)(px & 0xFF) };
                    fwrite(rgb, 1, 3, fp);
                }
                fclose(fp);
            }
        }
    }
    if (getenv("ELF64_D3D9_TRACE") && (g_d3d9_present_count <= 5 || (g_d3d9_present_count % 30) == 0)) {
        fprintf(stderr, "[D3D9-Metal] Present #%u (%dx%d) draws=%u clears=%u last_clear=0x%08x vs=%u ps=%u rt0=%u\n",
                g_d3d9_present_count, g_d3d9.w, g_d3d9.h, g_d3d9_draw_count, g_d3d9_clear_count, g_d3d9_last_clear,
                g_d3d9.bound_vs, g_d3d9.bound_ps, g_d3d9.rt_surf[0]);
    }
    c->rax = 0;
}
static void d9d_GetBackBuffer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 4); stdcall_clean(c, 5);
    if (!g_d3d9.backbuf_surf_obj) g_d3d9.backbuf_surf_obj = d9_alloc_surf(g_d3d9.w, g_d3d9.h, 0);
    if (out) W32(out, g_d3d9.backbuf_surf_obj);
    c->rax = 0;
}
static id<MTLTexture> d9_get_rt_tex(int idx) {
    if (idx < 0 || idx >= D3D9_MAX_MRTS) return nil;
    uint32_t sid = g_d3d9.rt_surf[idx];
    if (sid == 0U) return (idx == 0) ? g_d3d9.mtl_rt : nil;
    if (sid < D3D9_MAX_SURFS && g_d3d9_surfs[sid].used) {
        uint32_t tid = g_d3d9_surfs[sid].tex_id;
        if (tid == 0U) return g_d3d9.mtl_rt;
        if (tid < D3D9_MAX_TEXS && g_d3d9_texs[tid].used) {
            d9_ensure_tex_mtl(&g_d3d9_texs[tid]);
            return g_d3d9_texs[tid].mtl_tex;
        }
    }
    return (idx == 0) ? g_d3d9.mtl_rt : nil;
}
static void d9d_SetRenderTarget(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = x86_arg(c, 1), surf_obj = x86_arg(c, 2); stdcall_clean(c, 3);
    if (idx < D3D9_MAX_MRTS) {
        g_d3d9.rt_surf[idx] = surf_obj ? R32(surf_obj + 4U) : 0U;
    }
    c->rax = 0;
}
static void d9d_GetRenderTarget(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = x86_arg(c, 1), out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (!g_d3d9.backbuf_surf_obj) g_d3d9.backbuf_surf_obj = d9_alloc_surf(g_d3d9.w, g_d3d9.h, 0);
    if (out) {
        uint32_t sid = (idx < D3D9_MAX_MRTS) ? g_d3d9.rt_surf[idx] : 0U;
        if (sid && sid < D3D9_MAX_SURFS && g_d3d9_surfs[sid].used && g_d3d9_surfs[sid].tex_id) {
            W32(out, g_d3d9_texs[g_d3d9_surfs[sid].tex_id].surf_obj);
        } else {
            W32(out, (idx == 0) ? g_d3d9.backbuf_surf_obj : 0U);
        }
    }
    c->rax = 0;
}
static id<MTLTexture> d9_get_ds_tex(void) {
    if (g_d3d9.ds_explicit_null) return nil;
    uint32_t obj = g_d3d9.bound_ds_surf_obj;
    if (obj && obj != g_d3d9.ds_surf_obj) {
        uint32_t sid = R32(obj + 4U);
        if (sid >= 1U && sid < D3D9_MAX_SURFS && g_d3d9_surfs[sid].used) {
            if (g_d3d9_surfs[sid].ds_tex) return g_d3d9_surfs[sid].ds_tex;
            uint32_t tid = g_d3d9_surfs[sid].tex_id;
            if (tid >= 1U && tid < D3D9_MAX_TEXS && g_d3d9_texs[tid].used && d9_fmt_is_depth(g_d3d9_texs[tid].fmt)) {
                d9_ensure_tex_mtl(&g_d3d9_texs[tid]);
                return g_d3d9_texs[tid].mtl_tex;
            }
        }
    }
    return g_d3d9.mtl_depth;
}
static void d9d_SetDepthStencilSurface(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t obj = x86_arg(c, 1); stdcall_clean(c, 2);
    g_d3d9.bound_ds_surf_obj = obj;
    g_d3d9.ds_explicit_null = (obj == 0U);
    c->rax = 0;
}
static void d9d_GetDepthStencilSurface(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (!g_d3d9.ds_surf_obj) g_d3d9.ds_surf_obj = d9_alloc_surf(g_d3d9.w, g_d3d9.h, 0);
    if (!g_d3d9.bound_ds_surf_obj && !g_d3d9.ds_explicit_null) g_d3d9.bound_ds_surf_obj = g_d3d9.ds_surf_obj;
    if (out) W32(out, g_d3d9.ds_explicit_null ? 0U : g_d3d9.bound_ds_surf_obj);
    c->rax = g_d3d9.ds_explicit_null ? 0x8876086CU /* D3DERR_NOTFOUND */ : 0U;
}
static void d9d_CreateDepthStencilSurface(CPU64 *c, void *ud) {
    (void)ud;
    int w = (int)x86_arg(c, 1), h = (int)x86_arg(c, 2);
    uint32_t fmt = x86_arg(c, 3), out = x86_arg(c, 7); stdcall_clean(c, 9);
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    uint32_t obj = d9_alloc_surf(w, h, 0);
    if (obj) {
        uint32_t sid = R32(obj + 4U);
        g_d3d9_surfs[sid].fmt = fmt ? fmt : 75U /* D3DFMT_D24S8 */;
        if (g_d3d9.mtl_dev) {
            @autoreleasepool {
                MTLTextureDescriptor *zd = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float_Stencil8
                                                                                              width:(NSUInteger)w
                                                                                             height:(NSUInteger)h
                                                                                          mipmapped:NO];
                zd.usage = MTLTextureUsageRenderTarget;
                zd.storageMode = MTLStorageModePrivate;
                g_d3d9_surfs[sid].ds_tex = [g_d3d9.mtl_dev newTextureWithDescriptor:zd];
            }
        }
    }
    if (out) W32(out, obj);
    c->rax = obj ? 0U : 0x8007000EU;
}
static void d9d_CreateOffscreenPlainSurface(CPU64 *c, void *ud) {
    (void)ud;
    int w = (int)x86_arg(c, 1), h = (int)x86_arg(c, 2);
    uint32_t out = x86_arg(c, 5); stdcall_clean(c, 7);
    if (out) W32(out, d9_alloc_surf(w > 0 ? w : 1, h > 0 ? h : 1, 0));
    c->rax = 0;
}
static void d9_res_GetType_tex(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 1); c->rax = 3U; /* D3DRTYPE_TEXTURE */ }
static void d9_res_GetType_cube(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 5U; /* D3DRTYPE_CUBETEXTURE */ }
static void d9_res_GetType_surf(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 1U; /* D3DRTYPE_SURFACE */ }
static void d9_res_GetType_buf(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    uint32_t id = self ? R32(self + 4U) : 0U;
    c->rax = (id >= 1U && id < D3D9_MAX_BUFS && g_d3d9_bufs[id].fmt != 0U) ? 7U /* INDEXBUFFER */ : 6U /* VERTEXBUFFER */;
}
static void d9_res_GetDevice(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, g_dev9_obj);
    c->rax = 0;
}
static void d9q_GetType(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    c->rax = self ? R32(self + 4U) : 8U;
}
static void d9q_GetDataSize(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 4U; }
static void d9q_GetData(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t p = x86_arg(c, 1), sz = x86_arg(c, 2); stdcall_clean(c, 4);
    if (p && sz >= 4U) W32(p, 1U);
    else if (p && sz >= 1U) W8(p, 1U);
    c->rax = 0; /* S_OK */
}
static void d9d_CreateQuery(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t qtype = x86_arg(c, 1), out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (out) W32(out, com32_alloc_obj(g_vt_query9, qtype, 0xD908U));
    c->rax = 0;
}
static void d9d_CreateStateBlock(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (out) W32(out, com32_alloc_obj(g_vt_sb9, 0U, 0xD909U));
    c->rax = 0;
}
static void d9sc_Present(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t h_ov = x86_arg(c, 3); stdcall_clean(c, 6);
    d3d9_readback_rt();
    if (g_d3d9.readback_buf)
        win32_ui32_present_argb(h_ov ? h_ov : g_d3d9.hwnd, g_d3d9.readback_buf, g_d3d9.w, g_d3d9.h, g_d3d9.w);
    c->rax = 0;
}
static void d9sc_GetBackBuffer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 3); stdcall_clean(c, 4);
    if (!g_d3d9.backbuf_surf_obj) g_d3d9.backbuf_surf_obj = d9_alloc_surf(g_d3d9.w, g_d3d9.h, 0);
    if (out) W32(out, g_d3d9.backbuf_surf_obj);
    c->rax = 0;
}
static void d9d_GetSwapChain(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (!g_swap9_obj) g_swap9_obj = com32_alloc_obj(g_vt_swap9, 0U, 0xD90AU);
    if (out) W32(out, g_swap9_obj);
    c->rax = 0;
}
static void d9cube_GetCubeMapSurface(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), out = x86_arg(c, 3); stdcall_clean(c, 4);
    uint32_t id = self ? R32(self + 4U) : 0U;
    if (id && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used) {
        if (!g_d3d9_texs[id].surf_obj)
            g_d3d9_texs[id].surf_obj = d9_alloc_surf(g_d3d9_texs[id].w, g_d3d9_texs[id].h, id);
        if (out) W32(out, g_d3d9_texs[id].surf_obj);
        c->rax = 0; return;
    }
    if (out) W32(out, d9_alloc_surf(64, 64, 0));
    c->rax = 0;
}
static void d9cube_LockRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0), level = x86_arg(c, 2), out = x86_arg(c, 3); stdcall_clean(c, 6);
    uint32_t id = self ? R32(self + 4U) : 0U;
    if (id && id < D3D9_MAX_TEXS && g_d3d9_texs[id].used && out) {
        D3D9Tex *tx = &g_d3d9_texs[id];
        int mw = tx->w >> (level < 16U ? level : 15U); if (mw < 1) mw = 1;
        W32(out + 0, (uint32_t)d9_row_pitch(tx->fmt, mw));
        W32(out + 4, (level > 0U) ? d9_get_mip_scratch() : tx->guest_va);
    }
    c->rax = 0;
}
static void d9d_CreateCubeTexture(CPU64 *c, void *ud) {
    (void)ud;
    int edge = (int)x86_arg(c, 1);
    uint32_t levels = x86_arg(c, 2), usage = x86_arg(c, 3), fmt = x86_arg(c, 4), out = x86_arg(c, 6);
    stdcall_clean(c, 8);
    if (edge < 1) edge = 1;
    for (int i = 1; i < D3D9_MAX_TEXS; i++) {
        if (!g_d3d9_texs[i].used) {
            g_d3d9_texs[i].used = 1; g_d3d9_texs[i].w = edge; g_d3d9_texs[i].h = edge;
            g_d3d9_texs[i].levels = d9_calc_levels(edge, edge, levels);
            g_d3d9_texs[i].fmt = fmt ? fmt : 21U; g_d3d9_texs[i].usage = usage;
            g_d3d9_texs[i].guest_va = d9_alloc_guest(d9_tex_bytes(g_d3d9_texs[i].fmt, edge, edge), &g_d3d9_texs[i].guest_cap);
            g_d3d9_texs[i].is_rt_only = 0; g_d3d9_texs[i].tex_obj_alive = 1;
            g_d3d9_texs[i].mtl_tex = nil; g_d3d9_texs[i].surf_obj = 0;
            if (out) W32(out, com32_alloc_obj(g_vt_cube9, (uint32_t)i, 0xD904U));
            c->rax = 0; return;
        }
    }
    if (out) W32(out, 0);
    c->rax = 0x8007000EU;
}
static void d9d_CreateVolumeTexture(CPU64 *c, void *ud) {
    (void)ud;
    int w = (int)x86_arg(c, 1), h = (int)x86_arg(c, 2), d = (int)x86_arg(c, 3);
    uint32_t levels = x86_arg(c, 4), usage = x86_arg(c, 5), fmt = x86_arg(c, 6), out = x86_arg(c, 8);
    stdcall_clean(c, 10);
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    if (d < 1) d = 1;
    for (int i = 1; i < D3D9_MAX_TEXS; i++) {
        if (!g_d3d9_texs[i].used) {
            g_d3d9_texs[i].used = 1; g_d3d9_texs[i].w = w; g_d3d9_texs[i].h = h;
            g_d3d9_texs[i].levels = d9_calc_levels(w, h, levels);
            g_d3d9_texs[i].fmt = fmt ? fmt : 21U; g_d3d9_texs[i].usage = usage;
            g_d3d9_texs[i].guest_va = d9_alloc_guest(d9_tex_bytes(g_d3d9_texs[i].fmt, w, h) * (size_t)d, &g_d3d9_texs[i].guest_cap);
            g_d3d9_texs[i].is_rt_only = 0; g_d3d9_texs[i].tex_obj_alive = 1;
            g_d3d9_texs[i].mtl_tex = nil; g_d3d9_texs[i].surf_obj = 0;
            if (out) W32(out, com32_alloc_obj(g_vt_tex9, (uint32_t)i, 0xD904U));
            c->rax = 0; return;
        }
    }
    if (out) W32(out, 0);
    c->rax = 0x8007000EU;
}
static void d9d_CreateRenderTarget(CPU64 *c, void *ud) {
    (void)ud;
    int w = (int)x86_arg(c, 1), h = (int)x86_arg(c, 2);
    uint32_t fmt = x86_arg(c, 3), out = x86_arg(c, 7);
    stdcall_clean(c, 9);
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    for (int i = 1; i < D3D9_MAX_TEXS; i++) {
        if (!g_d3d9_texs[i].used) {
            g_d3d9_texs[i].used = 1;
            g_d3d9_texs[i].w = w; g_d3d9_texs[i].h = h;
            g_d3d9_texs[i].fmt = fmt ? fmt : 21U;
            g_d3d9_texs[i].usage = 1U;
            g_d3d9_texs[i].guest_va = d9_alloc_guest(d9_tex_bytes(g_d3d9_texs[i].fmt, w, h), &g_d3d9_texs[i].guest_cap);
            g_d3d9_texs[i].is_rt_only = 1;
            g_d3d9_texs[i].tex_obj_alive = 0;
            g_d3d9_texs[i].mtl_tex = nil;
            d9_ensure_tex_mtl(&g_d3d9_texs[i]);
            g_d3d9_texs[i].surf_obj = d9_alloc_surf(w, h, (uint32_t)i);
            if (out) W32(out, g_d3d9_texs[i].surf_obj);
            c->rax = 0;
            return;
        }
    }
    c->rax = 0x8007000EU;
}
static void d9d_CreateTexture(CPU64 *c, void *ud) {
    (void)ud;
    int w = (int)x86_arg(c, 1), h = (int)x86_arg(c, 2);
    uint32_t levels = x86_arg(c, 3), usage = x86_arg(c, 4), fmt = x86_arg(c, 5), out = x86_arg(c, 7);
    stdcall_clean(c, 9);
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    for (int i = 1; i < D3D9_MAX_TEXS; i++) {
        if (!g_d3d9_texs[i].used) {
            g_d3d9_texs[i].used = 1;
            g_d3d9_texs[i].w = w;
            g_d3d9_texs[i].h = h;
            g_d3d9_texs[i].levels = d9_calc_levels(w, h, levels);
            g_d3d9_texs[i].fmt = fmt ? fmt : 21U;
            g_d3d9_texs[i].usage = usage;
            g_d3d9_texs[i].guest_va = d9_fmt_is_depth(g_d3d9_texs[i].fmt) ? 0U :
                d9_alloc_guest(d9_tex_bytes(g_d3d9_texs[i].fmt, w, h), &g_d3d9_texs[i].guest_cap);
            if (d9_fmt_is_depth(g_d3d9_texs[i].fmt)) g_d3d9_texs[i].guest_cap = 0U;
            g_d3d9_texs[i].is_rt_only = 0;
            g_d3d9_texs[i].tex_obj_alive = 1;
            g_d3d9_texs[i].mip_scratch_va = 0;
            g_d3d9_texs[i].mtl_tex = nil;
            g_d3d9_texs[i].surf_obj = 0;
            if ((usage & 1U) || d9_fmt_is_depth(g_d3d9_texs[i].fmt)) d9_ensure_tex_mtl(&g_d3d9_texs[i]);
            if (out) W32(out, com32_alloc_obj(g_vt_tex9, (uint32_t)i, 0xD904U));
            c->rax = 0;
            return;
        }
    }
    c->rax = 0x8007000EU;
}
static void d9d_CreateBufferCommon(CPU64 *c, uint32_t len, uint32_t fvf, uint32_t fmt, uint32_t out) {
    if (len == 0) len = 64;
    for (int i = 1; i < D3D9_MAX_BUFS; i++) {
        if (!g_d3d9_bufs[i].used) {
            g_d3d9_bufs[i].used = 1;
            g_d3d9_bufs[i].size = len;
            g_d3d9_bufs[i].fvf = fvf;
            g_d3d9_bufs[i].fmt = fmt;
            g_d3d9_bufs[i].guest_va = d9_alloc_guest(len, &g_d3d9_bufs[i].guest_cap);
            if (out) W32(out, com32_alloc_obj(g_vt_buf9, (uint32_t)i, 0xD903U));
            c->rax = 0;
            return;
        }
    }
    c->rax = 0x8007000EU;
}
static void d9d_CreateVertexBuffer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t len = x86_arg(c, 1), fvf = x86_arg(c, 3), out = x86_arg(c, 5);
    stdcall_clean(c, 7);
    d9d_CreateBufferCommon(c, len, fvf, 0, out);
}
static void d9d_CreateIndexBuffer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t len = x86_arg(c, 1), fmt = x86_arg(c, 3), out = x86_arg(c, 5);
    stdcall_clean(c, 7);
    d9d_CreateBufferCommon(c, len, 0, fmt, out);
}
static void d9d_Clear(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = x86_arg(c, 3), col = x86_arg(c, 4), z_bits = x86_arg(c, 5), stencil = x86_arg(c, 6);
    stdcall_clean(c, 7);
    g_d3d9_clear_count++; g_d3d9_last_clear = col;
    float zval = 1.0f;
    memcpy(&zval, &z_bits, 4);
    id<MTLTexture> rt0 = d9_get_rt_tex(0);
    id<MTLTexture> ds = d9_get_ds_tex();
    if (g_d3d9.mtl_q && (flags & 7U) && (rt0 || ds)) {
        double a = (double)((col >> 24) & 0xFFU) / 255.0;
        double r = (double)((col >> 16) & 0xFFU) / 255.0;
        double g = (double)((col >> 8) & 0xFFU) / 255.0;
        double b = (double)(col & 0xFFU) / 255.0;
        @autoreleasepool {
            id<MTLCommandBuffer> cb = [g_d3d9.mtl_q commandBuffer];
            MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
            int attached = 0;
            if ((flags & 1U /* D3DCLEAR_TARGET */) && rt0) {
                for (int i = 0; i < D3D9_MAX_MRTS; i++) {
                    id<MTLTexture> rti = d9_get_rt_tex(i);
                    if (!rti) continue;
                    if (i > 0 && (rti.width != rt0.width || rti.height != rt0.height)) continue;
                    rp.colorAttachments[(NSUInteger)i].texture = rti;
                    rp.colorAttachments[(NSUInteger)i].loadAction = MTLLoadActionClear;
                    rp.colorAttachments[(NSUInteger)i].storeAction = MTLStoreActionStore;
                    rp.colorAttachments[(NSUInteger)i].clearColor = MTLClearColorMake(r, g, b, a);
                }
                attached = 1;
            }
            if ((flags & 6U /* ZBUFFER | STENCIL */) && ds &&
                (!attached || (ds.width == rt0.width && ds.height == rt0.height))) {
                if (flags & 2U /* D3DCLEAR_ZBUFFER */) {
                    rp.depthAttachment.texture = ds;
                    rp.depthAttachment.loadAction = MTLLoadActionClear;
                    rp.depthAttachment.storeAction = MTLStoreActionStore;
                    rp.depthAttachment.clearDepth = (double)zval;
                    attached = 1;
                }
                if (flags & 4U /* D3DCLEAR_STENCIL */) {
                    rp.stencilAttachment.texture = ds;
                    rp.stencilAttachment.loadAction = MTLLoadActionClear;
                    rp.stencilAttachment.storeAction = MTLStoreActionStore;
                    rp.stencilAttachment.clearStencil = stencil & 0xFFU;
                    attached = 1;
                }
            }
            if (attached) {
                id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rp];
                [enc endEncoding];
                [cb commit];
                [cb waitUntilCompleted];
            }
        }
    }
    c->rax = 0;
}
static void d9d_SetViewport(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t vp = x86_arg(c, 1); stdcall_clean(c, 2);
    if (vp) {
        g_d3d9.vp_set = 1;
        g_d3d9.vp_x = R32(vp + 0); g_d3d9.vp_y = R32(vp + 4);
        g_d3d9.vp_w = R32(vp + 8); g_d3d9.vp_h = R32(vp + 12);
        uint32_t mn = R32(vp + 16), mx = R32(vp + 20);
        memcpy(&g_d3d9.vp_minz, &mn, 4); memcpy(&g_d3d9.vp_maxz, &mx, 4);
    }
    c->rax = 0;
}
static void d9d_GetViewport(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t vp = x86_arg(c, 1); stdcall_clean(c, 2);
    if (vp) {
        W32(vp + 0, g_d3d9.vp_set ? g_d3d9.vp_x : 0U);
        W32(vp + 4, g_d3d9.vp_set ? g_d3d9.vp_y : 0U);
        W32(vp + 8, g_d3d9.vp_set ? g_d3d9.vp_w : (uint32_t)g_d3d9.w);
        W32(vp + 12, g_d3d9.vp_set ? g_d3d9.vp_h : (uint32_t)g_d3d9.h);
        float mn = g_d3d9.vp_set ? g_d3d9.vp_minz : 0.0f, mx = g_d3d9.vp_set ? g_d3d9.vp_maxz : 1.0f;
        uint32_t mnb, mxb; memcpy(&mnb, &mn, 4); memcpy(&mxb, &mx, 4);
        W32(vp + 16, mnb); W32(vp + 20, mxb);
    }
    c->rax = 0;
}
static void d9d_SetScissorRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t rc = x86_arg(c, 1); stdcall_clean(c, 2);
    if (rc) {
        g_d3d9.scissor_set = 1;
        g_d3d9.sc_l = (int32_t)R32(rc + 0); g_d3d9.sc_t = (int32_t)R32(rc + 4);
        g_d3d9.sc_r = (int32_t)R32(rc + 8); g_d3d9.sc_b = (int32_t)R32(rc + 12);
    }
    c->rax = 0;
}
static void d9d_UpdateTexture(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t src_obj = x86_arg(c, 1), dst_obj = x86_arg(c, 2); stdcall_clean(c, 3);
    uint32_t sid = src_obj ? R32(src_obj + 4U) : 0U, did = dst_obj ? R32(dst_obj + 4U) : 0U;
    if (sid >= 1U && sid < D3D9_MAX_TEXS && g_d3d9_texs[sid].used &&
        did >= 1U && did < D3D9_MAX_TEXS && g_d3d9_texs[did].used) {
        D3D9Tex *st = &g_d3d9_texs[sid], *dt = &g_d3d9_texs[did];
        if (st->guest_va && dt->guest_va) {
            size_t sbytes = d9_tex_bytes(st->fmt, st->w, st->h);
            size_t dbytes = d9_tex_bytes(dt->fmt, dt->w, dt->h);
            size_t n = (sbytes < dbytes) ? sbytes : dbytes;
            memcpy(RT_PTR(dt->guest_va), RT_PTR(st->guest_va), n);
            d9_upload_tex(dt);
        }
    }
    c->rax = 0;
}
static void d9d_UpdateSurface(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t src_obj = x86_arg(c, 1), dst_obj = x86_arg(c, 3); stdcall_clean(c, 5);
    uint32_t sid = src_obj ? R32(src_obj + 4U) : 0U, did = dst_obj ? R32(dst_obj + 4U) : 0U;
    if (sid >= 1U && sid < D3D9_MAX_SURFS && g_d3d9_surfs[sid].used &&
        did >= 1U && did < D3D9_MAX_SURFS && g_d3d9_surfs[did].used) {
        uint32_t stid = g_d3d9_surfs[sid].tex_id, dtid = g_d3d9_surfs[did].tex_id;
        if (stid && dtid && stid < D3D9_MAX_TEXS && dtid < D3D9_MAX_TEXS &&
            g_d3d9_texs[stid].guest_va && g_d3d9_texs[dtid].guest_va) {
            D3D9Tex *st = &g_d3d9_texs[stid], *dt = &g_d3d9_texs[dtid];
            size_t sbytes = d9_tex_bytes(st->fmt, st->w, st->h);
            size_t dbytes = d9_tex_bytes(dt->fmt, dt->w, dt->h);
            memcpy(RT_PTR(dt->guest_va), RT_PTR(st->guest_va), sbytes < dbytes ? sbytes : dbytes);
            d9_upload_tex(dt);
        }
    }
    c->rax = 0;
}
static void d9d_StretchRect(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t src_obj = x86_arg(c, 1), dst_obj = x86_arg(c, 3); stdcall_clean(c, 6);
    uint32_t sid = src_obj ? R32(src_obj + 4U) : 0U, did = dst_obj ? R32(dst_obj + 4U) : 0U;
    id<MTLTexture> st = (sid && sid < D3D9_MAX_SURFS && g_d3d9_surfs[sid].tex_id)
                        ? g_d3d9_texs[g_d3d9_surfs[sid].tex_id].mtl_tex : g_d3d9.mtl_rt;
    id<MTLTexture> dt = (did && did < D3D9_MAX_SURFS && g_d3d9_surfs[did].tex_id)
                        ? g_d3d9_texs[g_d3d9_surfs[did].tex_id].mtl_tex : g_d3d9.mtl_rt;
    if (g_d3d9.mtl_q && st && dt && st != dt) {
        NSUInteger cw = (st.width < dt.width) ? st.width : dt.width;
        NSUInteger ch = (st.height < dt.height) ? st.height : dt.height;
        @autoreleasepool {
            id<MTLCommandBuffer> cb = [g_d3d9.mtl_q commandBuffer];
            id<MTLBlitCommandEncoder> bl = [cb blitCommandEncoder];
            [bl copyFromTexture:st sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
                     sourceSize:MTLSizeMake(cw, ch, 1) toTexture:dt destinationSlice:0 destinationLevel:0
              destinationOrigin:MTLOriginMake(0, 0, 0)];
            [bl endEncoding];
            [cb commit];
            [cb waitUntilCompleted];
        }
    }
    c->rax = 0;
}
static void d9d_ColorFill(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t surf_obj = x86_arg(c, 1), col = x86_arg(c, 3); stdcall_clean(c, 4);
    uint32_t sid = surf_obj ? R32(surf_obj + 4U) : 0U;
    id<MTLTexture> dt = (sid && sid < D3D9_MAX_SURFS && g_d3d9_surfs[sid].tex_id)
                        ? g_d3d9_texs[g_d3d9_surfs[sid].tex_id].mtl_tex : g_d3d9.mtl_rt;
    if (g_d3d9.mtl_q && dt) {
        @autoreleasepool {
            id<MTLCommandBuffer> cb = [g_d3d9.mtl_q commandBuffer];
            MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
            rp.colorAttachments[0].texture = dt;
            rp.colorAttachments[0].loadAction = MTLLoadActionClear;
            rp.colorAttachments[0].storeAction = MTLStoreActionStore;
            rp.colorAttachments[0].clearColor = MTLClearColorMake(
                (double)((col >> 16) & 0xFFU) / 255.0, (double)((col >> 8) & 0xFFU) / 255.0,
                (double)(col & 0xFFU) / 255.0, (double)((col >> 24) & 0xFFU) / 255.0);
            id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rp];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];
        }
    }
    c->rax = 0;
}
static void d9d_SetTransform(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t st = x86_arg(c, 1), mp = x86_arg(c, 2); stdcall_clean(c, 3);
    if (mp) {
        if (st == D3DTS_WORLD) memcpy(g_d3d9.mat_world, RT_PTR(mp), 64);
        else if (st == D3DTS_VIEW) memcpy(g_d3d9.mat_view, RT_PTR(mp), 64);
        else if (st == D3DTS_PROJECTION) memcpy(g_d3d9.mat_proj, RT_PTR(mp), 64);
    }
    c->rax = 0;
}
static void d9d_SetRenderState(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t st = x86_arg(c, 1), val = x86_arg(c, 2); stdcall_clean(c, 3);
    if (st < 256U) g_d3d9.render_states[st] = val;
    c->rax = 0;
}
static void d9d_GetRenderState(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t st = x86_arg(c, 1), out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (out) W32(out, (st < 256U) ? g_d3d9.render_states[st] : 0U);
    c->rax = 0;
}
static void d9d_SetTexture(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t stage = x86_arg(c, 1), tex_obj = x86_arg(c, 2); stdcall_clean(c, 3);
    if (stage < D3D9_MAX_STAGES) g_d3d9.bound_tex[stage] = tex_obj ? R32(tex_obj + 4U) : 0U;
    c->rax = 0;
}
static MTLSamplerAddressMode d9_addr_to_mtl(uint32_t mode) {
    switch (mode) {
        case 2U: return MTLSamplerAddressModeMirrorRepeat;
        case 3U: return MTLSamplerAddressModeClampToEdge;
        case 4U: return MTLSamplerAddressModeClampToBorderColor;
        case 5U: return MTLSamplerAddressModeMirrorClampToEdge;
        default: return MTLSamplerAddressModeRepeat;
    }
}
static id<MTLSamplerState> d9_get_sampler(int stage) {
    if (stage < 0 || stage >= D3D9_MAX_STAGES || !g_d3d9.mtl_dev) return g_d3d9.mtl_samp;
    if (!g_d3d9.mtl_samps[stage] || g_d3d9.samp_dirty[stage]) {
        const uint32_t *st = g_d3d9.samp_states[stage];
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        sd.sAddressMode = d9_addr_to_mtl(st[1]);
        sd.tAddressMode = d9_addr_to_mtl(st[2]);
        sd.rAddressMode = d9_addr_to_mtl(st[3]);
        sd.magFilter = (st[5] == 1U) ? MTLSamplerMinMagFilterNearest : MTLSamplerMinMagFilterLinear;
        sd.minFilter = (st[6] == 1U) ? MTLSamplerMinMagFilterNearest : MTLSamplerMinMagFilterLinear;
        sd.mipFilter = (st[7] == 0U) ? MTLSamplerMipFilterNotMipmapped :
                       ((st[7] == 1U) ? MTLSamplerMipFilterNearest : MTLSamplerMipFilterLinear);
        uint32_t aniso = st[10];
        if (aniso < 1U) aniso = 1U;
        if (aniso > 16U) aniso = 16U;
        sd.maxAnisotropy = (NSUInteger)aniso;
        sd.lodMinClamp = (float)st[9];
        g_d3d9.mtl_samps[stage] = [g_d3d9.mtl_dev newSamplerStateWithDescriptor:sd];
        g_d3d9.samp_dirty[stage] = 0;
    }
    return g_d3d9.mtl_samps[stage] ? g_d3d9.mtl_samps[stage] : g_d3d9.mtl_samp;
}
static void d9d_GetSamplerState(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t stage = x86_arg(c, 1), type = x86_arg(c, 2), out = x86_arg(c, 3); stdcall_clean(c, 4);
    if (out) W32(out, (stage < D3D9_MAX_STAGES && type < 16U) ? g_d3d9.samp_states[stage][type] : 0U);
    c->rax = 0;
}
static void d9d_SetSamplerState(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t stage = x86_arg(c, 1), type = x86_arg(c, 2), val = x86_arg(c, 3); stdcall_clean(c, 4);
    if (stage < D3D9_MAX_STAGES && type < 16U && g_d3d9.samp_states[stage][type] != val) {
        g_d3d9.samp_states[stage][type] = val;
        g_d3d9.samp_dirty[stage] = 1;
    }
    c->rax = 0;
}
static void d9d_CreateVertexDeclaration(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t elems_va = x86_arg(c, 1), out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (!elems_va || !out) { c->rax = 0x80070057U; return; }
    for (int i = 1; i < D3D9_MAX_VDECLS; i++) {
        if (!g_d3d9_vdecls[i].used) {
            D3D9VDecl *vd = &g_d3d9_vdecls[i];
            memset(vd, 0, sizeof(*vd));
            vd->used = 1;
            for (int k = 0; k < 16; k++) {
                uint32_t ea = elems_va + (uint32_t)k * 8U;
                uint16_t stream = R16(ea + 0);
                uint8_t type = R8(ea + 4);
                if (stream == 0xFFU || type == 17U /* D3DDECLTYPE_UNUSED */) break;
                vd->elems[vd->count].stream = stream;
                vd->elems[vd->count].offset = R16(ea + 2);
                vd->elems[vd->count].type = type;
                vd->elems[vd->count].method = R8(ea + 5);
                vd->elems[vd->count].usage = R8(ea + 6);
                vd->elems[vd->count].usage_idx = R8(ea + 7);
                vd->count++;
            }
            W32(out, com32_alloc_obj(g_vt_vdecl9, (uint32_t)i, 0xD908U));
            c->rax = 0;
            return;
        }
    }
    c->rax = 0x8007000EU;
}
static void d9d_SetVertexDeclaration(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t vd = x86_arg(c, 1); stdcall_clean(c, 2);
    g_d3d9.bound_vdecl = vd ? R32(vd + 4U) : 0U;
    c->rax = 0;
}
static void d9d_GetVertexDeclaration(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, 0);
    c->rax = 0;
}
static void d9d_SetFVF(CPU64 *c, void *ud) {
    (void)ud;
    g_d3d9.fvf = x86_arg(c, 1);
    g_d3d9.bound_vdecl = 0;
    stdcall_clean(c, 2);
    c->rax = 0;
}
static void d9d_GetFVF(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, g_d3d9.fvf);
    c->rax = 0;
}
static void d9d_SetStreamSource(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t stream = x86_arg(c, 1), vb = x86_arg(c, 2), off = x86_arg(c, 3), stride = x86_arg(c, 4);
    stdcall_clean(c, 5);
    if (stream < D3D9_MAX_STREAMS) {
        g_d3d9.stream_vb[stream] = vb ? R32(vb + 4U) : 0U;
        g_d3d9.stream_off[stream] = off;
        g_d3d9.stream_stride[stream] = stride;
    }
    c->rax = 0;
}
static void d9d_SetStreamSourceFreq(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t stream = x86_arg(c, 1), freq = x86_arg(c, 2); stdcall_clean(c, 3);
    if (stream < D3D9_MAX_STREAMS) g_d3d9.stream_freq[stream] = freq ? freq : 1U;
    c->rax = 0;
}
static void d9d_GetStreamSourceFreq(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t stream = x86_arg(c, 1), out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (out) W32(out, (stream < D3D9_MAX_STREAMS && g_d3d9.stream_freq[stream]) ? g_d3d9.stream_freq[stream] : 1U);
    c->rax = 0;
}
static void d9d_SetIndices(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ib = x86_arg(c, 1); stdcall_clean(c, 2);
    g_d3d9.index_buf = ib ? R32(ib + 4U) : 0U;
    c->rax = 0;
}

static uint32_t d9_prim_vert_count(uint32_t ptype, uint32_t pcnt) {
    if (ptype == 1U /* POINTLIST */) return pcnt;
    if (ptype == 2U /* LINELIST */) return pcnt * 2U;
    if (ptype == 3U /* LINESTRIP */) return pcnt + 1U;
    if (ptype == 4U /* TRIANGLELIST */) return pcnt * 3U;
    if (ptype == 5U /* TRIANGLESTRIP */ || ptype == 6U /* TRIANGLEFAN */) return pcnt + 2U;
    return pcnt * 3U;
}

static float d9_half_to_float(uint16_t h) {
    uint32_t s = (uint32_t)(h >> 15) << 31;
    uint32_t e = (h >> 10) & 0x1FU;
    uint32_t m = h & 0x3FFU;
    uint32_t f;
    if (e == 0) {
        if (m == 0) f = s;
        else {
            e = 127 - 14;
            while ((m & 0x400U) == 0) { m <<= 1; e--; }
            f = s | (e << 23) | ((m & 0x3FFU) << 13);
        }
    } else if (e == 31) {
        f = s | (0xFFU << 23) | (m << 13);
    } else {
        f = s | ((e + 112U) << 23) | (m << 13);
    }
    float out = 0.0f;
    memcpy(&out, &f, 4);
    return out;
}

static void d9_unpack_elem(const uint8_t *p, uint8_t type, float dst[4]) {
    dst[0] = dst[1] = dst[2] = 0.0f; dst[3] = 1.0f;
    switch (type) {
        case 0: memcpy(dst, p, 4); break;                 /* FLOAT1 */
        case 1: memcpy(dst, p, 8); break;                 /* FLOAT2 */
        case 2: memcpy(dst, p, 12); break;                /* FLOAT3 */
        case 3: memcpy(dst, p, 16); break;                /* FLOAT4 */
        case 4: {                                         /* D3DCOLOR (BGRA8) */
            uint32_t col = 0; memcpy(&col, p, 4);
            dst[0] = (float)((col >> 16) & 0xFFU) / 255.0f;
            dst[1] = (float)((col >> 8) & 0xFFU) / 255.0f;
            dst[2] = (float)(col & 0xFFU) / 255.0f;
            dst[3] = (float)((col >> 24) & 0xFFU) / 255.0f;
            break;
        }
        case 5: /* UBYTE4 */
            dst[0] = (float)p[0]; dst[1] = (float)p[1]; dst[2] = (float)p[2]; dst[3] = (float)p[3];
            break;
        case 6: { /* SHORT2 */
            int16_t s[2]; memcpy(s, p, 4);
            dst[0] = (float)s[0]; dst[1] = (float)s[1];
            break;
        }
        case 7: { /* SHORT4 */
            int16_t s[4]; memcpy(s, p, 8);
            dst[0] = (float)s[0]; dst[1] = (float)s[1]; dst[2] = (float)s[2]; dst[3] = (float)s[3];
            break;
        }
        case 8: /* UBYTE4N */
            dst[0] = (float)p[0] / 255.0f; dst[1] = (float)p[1] / 255.0f;
            dst[2] = (float)p[2] / 255.0f; dst[3] = (float)p[3] / 255.0f;
            break;
        case 9: { /* SHORT2N */
            int16_t s[2]; memcpy(s, p, 4);
            dst[0] = (float)s[0] / 32767.0f; dst[1] = (float)s[1] / 32767.0f;
            break;
        }
        case 10: { /* SHORT4N */
            int16_t s[4]; memcpy(s, p, 8);
            dst[0] = (float)s[0] / 32767.0f; dst[1] = (float)s[1] / 32767.0f;
            dst[2] = (float)s[2] / 32767.0f; dst[3] = (float)s[3] / 32767.0f;
            break;
        }
        case 11: { /* USHORT2N */
            uint16_t u[2]; memcpy(u, p, 4);
            dst[0] = (float)u[0] / 65535.0f; dst[1] = (float)u[1] / 65535.0f;
            break;
        }
        case 12: { /* USHORT4N */
            uint16_t u[4]; memcpy(u, p, 8);
            dst[0] = (float)u[0] / 65535.0f; dst[1] = (float)u[1] / 65535.0f;
            dst[2] = (float)u[2] / 65535.0f; dst[3] = (float)u[3] / 65535.0f;
            break;
        }
        case 13: { /* UDEC3 */
            uint32_t v = 0; memcpy(&v, p, 4);
            dst[0] = (float)(v & 0x3FFU);
            dst[1] = (float)((v >> 10) & 0x3FFU);
            dst[2] = (float)((v >> 20) & 0x3FFU);
            break;
        }
        case 14: { /* DEC3N */
            uint32_t v = 0; memcpy(&v, p, 4);
            int32_t x = ((int32_t)((v & 0x3FFU) << 22)) >> 22;
            int32_t y = ((int32_t)(((v >> 10) & 0x3FFU) << 22)) >> 22;
            int32_t z = ((int32_t)(((v >> 20) & 0x3FFU) << 22)) >> 22;
            dst[0] = (float)x / 511.0f;
            dst[1] = (float)y / 511.0f;
            dst[2] = (float)z / 511.0f;
            break;
        }
        case 15: { /* FLOAT16_2 */
            uint16_t h[2]; memcpy(h, p, 4);
            dst[0] = d9_half_to_float(h[0]); dst[1] = d9_half_to_float(h[1]);
            break;
        }
        case 16: { /* FLOAT16_4 */
            uint16_t h[4]; memcpy(h, p, 8);
            dst[0] = d9_half_to_float(h[0]); dst[1] = d9_half_to_float(h[1]);
            dst[2] = d9_half_to_float(h[2]); dst[3] = d9_half_to_float(h[3]);
            break;
        }
        default: memcpy(dst, p, 12); break;
    }
}

static size_t d9_decl_type_size(uint8_t type) {
    switch (type) {
        case 0: case 4: case 5: case 6: case 8: case 9: case 11: case 13: case 14: case 15: return 4;
        case 1: case 7: case 10: case 12: case 16: return 8;
        case 2: return 12;
        case 3: return 16;
        default: return 12;
    }
}

static void d9_unpack_vertex(const uint8_t *src0, size_t src0_avail, uint32_t vidx, uint32_t inst_idx, uint32_t fvf, D3D9MtlVert *out) {
    memset(out, 0, sizeof(*out));
    out->color[0][0] = out->color[0][1] = out->color[0][2] = out->color[0][3] = 1.0f;
    out->color[1][0] = out->color[1][1] = out->color[1][2] = out->color[1][3] = 1.0f;
    out->pos[3] = 1.0f;
    out->normal[2] = 1.0f;
    if (g_d3d9.bound_vdecl >= 1U && g_d3d9.bound_vdecl < D3D9_MAX_VDECLS && g_d3d9_vdecls[g_d3d9.bound_vdecl].used) {
        const D3D9VDecl *vd = &g_d3d9_vdecls[g_d3d9.bound_vdecl];
        for (int i = 0; i < vd->count; i++) {
            const D3D9VertElem *e = &vd->elems[i];
            size_t esz = d9_decl_type_size(e->type);
            const uint8_t *sptr = NULL;
            if (e->stream == 0) {
                if ((size_t)e->offset <= src0_avail && esz <= src0_avail - (size_t)e->offset)
                    sptr = src0;
            } else if (e->stream < D3D9_MAX_STREAMS) {
                uint32_t vbid = g_d3d9.stream_vb[e->stream];
                uint32_t st = g_d3d9.stream_stride[e->stream];
                if (vbid >= 1U && vbid < D3D9_MAX_BUFS && g_d3d9_bufs[vbid].used && st > 0) {
                    uint32_t soff = g_d3d9.stream_off[e->stream];
                    uint32_t bsz = g_d3d9_bufs[vbid].size;
                    uint32_t sf = g_d3d9.stream_freq[e->stream];
                    uint32_t sidx = vidx;
                    if (sf & 0x80000000U /* D3DSTREAMSOURCE_INSTANCEDATA */) {
                        uint32_t div = sf & 0x3FFFFFFFU;
                        sidx = inst_idx / (div ? div : 1U);
                    }
                    if (soff <= bsz && (size_t)sidx <= (size_t)(bsz - soff) / st) {
                        size_t off = (size_t)soff + (size_t)sidx * (size_t)st;
                        if ((size_t)e->offset <= bsz - off && esz <= bsz - off - (size_t)e->offset)
                            sptr = (const uint8_t *)RT_PTR(g_d3d9_bufs[vbid].guest_va) + off;
                    }
                }
            }
            if (!sptr) continue;
            float v[4];
            d9_unpack_elem(sptr + e->offset, e->type, v);
            if (e->usage == 0 /* POSITION */ || e->usage == 9 /* POSITIONT */) memcpy(out->pos, v, 16);
            else if (e->usage == 1 /* BLENDWEIGHT */) memcpy(out->blendw, v, 16);
            else if (e->usage == 2 /* BLENDINDICES */) memcpy(out->blendi, v, 16);
            else if (e->usage == 3 /* NORMAL */) memcpy(out->normal, v, 16);
            else if (e->usage == 6 /* TANGENT */) memcpy(out->tangent, v, 16);
            else if (e->usage == 7 /* BINORMAL */) memcpy(out->binormal, v, 16);
            else if (e->usage == 10 /* COLOR */ && e->usage_idx < 2) memcpy(out->color[e->usage_idx], v, 16);
            else if (e->usage == 5 /* TEXCOORD */ && e->usage_idx < 8) memcpy(out->uv[e->usage_idx], v, 16);
        }
        return;
    }
    size_t off = 0;
    if (fvf & D3DFVF_XYZRHW) {
        if (src0_avail < 16U) return;
        memcpy(out->pos, src0 + off, 16);
        off += 16;
    } else {
        if (src0_avail < 12U) return;
        memcpy(out->pos, src0 + off, 12);
        out->pos[3] = 1.0f;
        off += 12;
    }
    if (fvf & D3DFVF_NORMAL) {
        if (src0_avail - off < 12U) return;
        memcpy(out->normal, src0 + off, 12);
        off += 12;
    }
    if (fvf & D3DFVF_DIFFUSE) {
        if (src0_avail - off < 4U) return;
        uint32_t col = 0;
        memcpy(&col, src0 + off, 4);
        off += 4;
        out->color[0][0] = (float)((col >> 16) & 0xFFU) / 255.0f;
        out->color[0][1] = (float)((col >> 8) & 0xFFU) / 255.0f;
        out->color[0][2] = (float)(col & 0xFFU) / 255.0f;
        out->color[0][3] = (float)((col >> 24) & 0xFFU) / 255.0f;
    }
    if (fvf & D3DFVF_SPECULAR) {
        if (src0_avail - off < 4U) return;
        off += 4;
    }
    uint32_t tcnt = (fvf & D3DFVF_TEXCOUNT_MASK) >> D3DFVF_TEXCOUNT_SHIFT;
    for (uint32_t t = 0; t < tcnt && t < 8U; t++) {
        if (src0_avail - off < 8U) break;
        memcpy(out->uv[t], src0 + off, 8);
        off += 8;
    }
}

/* ---- Native D3D9 SM 1.1 / 2.0 / 3.0 Bytecode -> Metal Shading Language (MSL) Compiler ---- */
typedef struct {
    int8_t usage[16];
    uint8_t idx[16];
} D9DclMap;

static const char *d9_sm3_io_name(int is_ps, uint32_t rnum, const D9DclMap *io_map) {
    static char tmp[24];
    int u = (rnum < 16U) ? io_map->usage[rnum] : -1;
    uint32_t ui = (rnum < 16U) ? io_map->idx[rnum] : 0U;
    if (!is_ps) {
        if (u == 0 || u == 9) return "oPos";
        if (u == 10) return (ui == 1U) ? "oD1" : "oD0";
        if (u == 5) { snprintf(tmp, sizeof(tmp), "oT%u", ui & 7U); return tmp; }
        if (rnum == 0) return "oPos";
        if (rnum == 1) return "oD0";
        snprintf(tmp, sizeof(tmp), "oT%u", (rnum - 2U) & 7U);
        return tmp;
    } else {
        if (u == 10) return (ui == 1U) ? "in.oD1" : "in.oD0";
        if (u == 5) { snprintf(tmp, sizeof(tmp), "in.oT%u", ui & 7U); return tmp; }
        if (rnum == 0) return "in.oD0";
        snprintf(tmp, sizeof(tmp), "in.oT%u", (rnum - 1U) & 7U);
        return tmp;
    }
}

static void d9_fmt_reg(char *buf, size_t cap, uint32_t tok, uint32_t rel_tok, int is_ps, int is_dst,
                       int is_sm3, const uint8_t def_mask[256], const D9DclMap *sm3_io) {
    static const char ch[4] = {'x', 'y', 'z', 'w'};
    uint32_t rnum = tok & 0x7FFU;
    uint32_t rtype = ((tok >> 28) & 0x7U) | ((tok >> 8) & 0x18U);
    int has_rel = (!is_dst && ((tok & (1U << 13)) != 0));
    const char *base = "r[0]";
    char tmp[96];
    switch (rtype) {
        case 0: snprintf(tmp, sizeof(tmp), "r[%u]", rnum & 31U); base = tmp; break;
        case 1: /* D3DSPR_INPUT */
            if (!is_ps) {
                snprintf(tmp, sizeof(tmp), "in_v[%u]", rnum & 15U);
                base = tmp;
            } else if (is_sm3) {
                base = d9_sm3_io_name(1, rnum, sm3_io);
            } else {
                base = (rnum == 1U) ? "in.oD1" : "in.oD0";
            }
            break;
        case 2: { /* D3DSPR_CONST */
            uint32_t ci = rnum & 255U;
            if (has_rel) {
                uint32_t rsw = (rel_tok >> 16) & 3U;
                uint32_t rrt = ((rel_tok >> 28) & 0x7U) | ((rel_tok >> 8) & 0x18U);
                const char *rreg = (rrt == 15U /* LOOP */) ? "aL" : "int(a0.%c)";
                if (rrt == 15U) snprintf(tmp, sizeof(tmp), "c[clamp(aL + %u, 0, 255)]", ci);
                else snprintf(tmp, sizeof(tmp), "c[clamp(int(a0.%c) + %u, 0, 255)]", ch[rsw], ci);
                (void)rreg;
                base = tmp;
            } else if (def_mask && def_mask[ci]) {
                snprintf(tmp, sizeof(tmp), "def_c%u", ci);
                base = tmp;
            } else {
                snprintf(tmp, sizeof(tmp), "c[%u]", ci);
                base = tmp;
            }
            break;
        }
        case 3: /* D3DSPR_TEXTURE (PS) / D3DSPR_ADDR (VS) */
            if (is_ps) { snprintf(tmp, sizeof(tmp), "in.oT%u", rnum & 7U); base = tmp; }
            else base = "a0";
            break;
        case 4: /* D3DSPR_RASTOUT: 0=oPos, 1=oFog, 2=oPts */
            base = (rnum == 0U) ? "oPos" : ((rnum == 1U) ? "oFog" : "oPts");
            break;
        case 5: /* D3DSPR_ATTROUT (oD0 / oD1) */
            base = (rnum == 1U) ? "oD1" : "oD0";
            break;
        case 6: /* D3DSPR_TEXCRDOUT (SM1/2: oT0..oT7) vs D3DSPR_OUTPUT (SM3: o0..o11) */
            if (!is_ps) {
                if (!is_sm3) {
                    snprintf(tmp, sizeof(tmp), "oT%u", rnum & 7U);
                    base = tmp;
                } else {
                    base = d9_sm3_io_name(0, rnum, sm3_io);
                }
            } else base = "oC0";
            break;
        case 7: /* D3DSPR_CONSTINT */
            snprintf(tmp, sizeof(tmp), "float4(ic[%u])", rnum & 15U);
            base = tmp;
            break;
        case 8: /* D3DSPR_COLOROUT (MRT oC0..oC3) */
            snprintf(tmp, sizeof(tmp), "oC%u", rnum & 3U);
            base = tmp;
            break;
        case 9: /* D3DSPR_DEPTHOUT */
            base = is_ps ? "oDepth" : "r[0]";
            break;
        case 14: /* D3DSPR_CONSTBOOL */
            snprintf(tmp, sizeof(tmp), "float4(bc[%u] ? 1.0f : 0.0f)", rnum & 15U);
            base = tmp;
            break;
        case 15: /* D3DSPR_LOOP */
            base = "float4((float)aL)";
            break;
        case 17: /* D3DSPR_MISCTYPE: 0=vPos, 1=vFace */
            base = is_ps ? ((rnum == 1U) ? "_vface" : "in.pos") : "float4(0.0f)";
            break;
        default: base = "r[0]"; break;
    }
    if (is_dst) {
        uint32_t mask = (tok >> 16) & 0xFU;
        if (mask == 0 || mask == 0xFU) snprintf(buf, cap, "%s", base);
        else {
            char sw[6] = ".";
            int k = 1;
            if (mask & 1U) sw[k++] = 'x';
            if (mask & 2U) sw[k++] = 'y';
            if (mask & 4U) sw[k++] = 'z';
            if (mask & 8U) sw[k++] = 'w';
            sw[k] = '\0';
            snprintf(buf, cap, "%s%s", base, sw);
        }
        return;
    }
    uint32_t sw = (tok >> 16) & 0xFFU;
    uint32_t mod = (tok >> 24) & 0xFU;
    char sws[6];
    if (sw == 0xE4U) sws[0] = '\0';
    else {
        sws[0] = '.';
        sws[1] = ch[sw & 3U];
        sws[2] = ch[(sw >> 2) & 3U];
        sws[3] = ch[(sw >> 4) & 3U];
        sws[4] = ch[(sw >> 6) & 3U];
        sws[5] = '\0';
    }
    if (mod == 1U) snprintf(buf, cap, "(-(%s%s))", base, sws);
    else if (mod == 2U) snprintf(buf, cap, "((%s%s) - 0.5f)", base, sws);
    else if (mod == 3U) snprintf(buf, cap, "(-((%s%s) - 0.5f))", base, sws);
    else if (mod == 4U) snprintf(buf, cap, "(2.0f * (%s%s) - 1.0f)", base, sws);
    else if (mod == 5U) snprintf(buf, cap, "(-(2.0f * (%s%s) - 1.0f))", base, sws);
    else if (mod == 6U) snprintf(buf, cap, "(1.0f - (%s%s))", base, sws);
    else if (mod == 11U) snprintf(buf, cap, "abs(%s%s)", base, sws);
    else if (mod == 12U) snprintf(buf, cap, "(-abs(%s%s))", base, sws);
    else snprintf(buf, cap, "%s%s", base, sws);
}

static const char *d9_mask_swiz(uint32_t dst_tok) {
    uint32_t m = (dst_tok >> 16) & 0xFU;
    if (m == 0 || m == 0xFU) return "";
    static const char *const k_tbl[16] = {
        "", ".x", ".y", ".xy", ".z", ".xz", ".yz", ".xyz",
        ".w", ".xw", ".yw", ".xyw", ".zw", ".xzw", ".yzw", ""
    };
    return k_tbl[m];
}

static int d9_buf_append(char **buf, size_t *cap, size_t *pos, const char *fmt, ...) {
    if (!buf || !*buf) return 0;
    for (;;) {
        va_list ap;
        va_start(ap, fmt);
        size_t avail = (*cap > *pos) ? (*cap - *pos) : 0;
        int need = vsnprintf(*buf + *pos, avail, fmt, ap);
        va_end(ap);
        if (need < 0) return 0;
        if ((size_t)need < avail) {
            *pos += (size_t)need;
            return 1;
        }
        size_t ncap = *cap * 2U;
        while (ncap <= *pos + (size_t)need + 1U) ncap *= 2U;
        char *nb = (char *)realloc(*buf, ncap);
        if (!nb) return 0;
        *buf = nb;
        *cap = ncap;
    }
}

static id<MTLFunction> d9_compile_bytecode(const uint32_t *bc, int expect_ps, int *out_mrt_count) {
    if (out_mrt_count) *out_mrt_count = 1;
    if (!bc || !g_d3d9.mtl_dev) return nil;
    uint32_t ver = bc[0];
    int is_ps = ((ver >> 16) == 0xFFFFU);
    int is_vs = ((ver >> 16) == 0xFFFEU);
    int is_sm3 = ((ver & 0xFF00U) >= 0x0300U);
    if (!is_ps && !is_vs) return nil;
    if (expect_ps != is_ps) return nil;

    /* Pre-scan for DEF/DEFI/DEFB, DCL input/output semantics, oDepth, and MRT oC1..oC3 */
    uint8_t def_mask[256] = {0};
    float def_vals[256][4];
    uint8_t defi_mask[16] = {0};
    int32_t defi_vals[16][4];
    uint8_t defb_mask[16] = {0};
    uint32_t defb_vals[16] = {0};
    D9DclMap v_in_map, sm3_io_map;
    for (int i = 0; i < 16; i++) {
        v_in_map.usage[i] = -1; v_in_map.idx[i] = 0;
        sm3_io_map.usage[i] = -1; sm3_io_map.idx[i] = 0;
    }
    int max_mrt = 0;
    int has_depthout = 0;
    {
        size_t sidx = 1;
        for (int g = 0; g < 8192; g++) {
            uint32_t tok = bc[sidx++];
            uint32_t op = tok & 0xFFFFU;
            if (op == 0xFFFFU) break;
            if (op == 0xFFFEU) { sidx += (tok >> 16) & 0x7FFFU; continue; }
            uint32_t np = (tok >> 24) & 0xFU;
            if (op == 81U /* DEF */) {
                uint32_t dst = bc[sidx++];
                uint32_t rnum = dst & 255U;
                memcpy(def_vals[rnum], &bc[sidx], 16);
                def_mask[rnum] = 1;
                sidx += 4;
                continue;
            }
            if (op == 48U /* DEFI */) {
                uint32_t dst = bc[sidx++];
                uint32_t rnum = dst & 15U;
                memcpy(defi_vals[rnum], &bc[sidx], 16);
                defi_mask[rnum] = 1;
                sidx += 4;
                continue;
            }
            if (op == 47U /* DEFB */) {
                uint32_t dst = bc[sidx++];
                uint32_t rnum = dst & 15U;
                defb_vals[rnum] = bc[sidx++] ? 1U : 0U;
                defb_mask[rnum] = 1;
                continue;
            }
            if (op == 31U /* DCL */) {
                uint32_t dlen = np ? np : 2U;
                if (dlen >= 2U) {
                    uint32_t u = bc[sidx] & 0x1FU;
                    uint32_t ui = (bc[sidx] >> 16) & 0xFU;
                    uint32_t d = bc[sidx + 1U];
                    uint32_t rt = ((d >> 28) & 0x7U) | ((d >> 8) & 0x18U);
                    uint32_t rn = d & 15U;
                    if (!is_ps && rt == 1U) {
                        v_in_map.usage[rn] = (int8_t)u; v_in_map.idx[rn] = (uint8_t)ui;
                    } else if (!is_ps && is_sm3 && rt == 6U) {
                        sm3_io_map.usage[rn] = (int8_t)u; sm3_io_map.idx[rn] = (uint8_t)ui;
                    } else if (is_ps && is_sm3 && rt == 1U) {
                        sm3_io_map.usage[rn] = (int8_t)u; sm3_io_map.idx[rn] = (uint8_t)ui;
                    }
                }
                sidx += dlen;
                continue;
            }
            if (op == 0U || op == 42U || op == 43U || op == 39U || op == 28U || op == 29U || op == 44U) continue;
            if (np == 0 || np > 8U) break;
            uint32_t dst = bc[sidx];
            uint32_t rt = ((dst >> 28) & 0x7U) | ((dst >> 8) & 0x18U);
            if (is_ps && rt == 8U) {
                int ci = (int)(dst & 3U);
                if (ci > max_mrt) max_mrt = ci;
            } else if (is_ps && rt == 9U) {
                has_depthout = 1;
            }
            sidx += np;
        }
    }
    int mrt_cnt = is_ps ? (max_mrt + 1) : 1;
    int use_fout = is_ps && (mrt_cnt > 1 || has_depthout);
    if (out_mrt_count) *out_mrt_count = mrt_cnt;

    size_t cap = 16384, pos = 0;
    char *src = (char *)malloc(cap);
    if (!src) return nil;
    int emit_ok = 1;
    #define EMIT(...) do { \
        if (emit_ok && !d9_buf_append(&src, &cap, &pos, __VA_ARGS__)) emit_ok = 0; \
    } while (0)

    EMIT("#include <metal_stdlib>\nusing namespace metal;\n"
         "struct VIn { float4 pos; float4 normal; float4 color[2]; float4 uv[8]; float4 blendw; float4 blendi; float4 tangent; float4 binormal; };\n"
         "struct Uniforms { float4x4 mvp; float4 info; };\n"
         "struct VOut { float4 pos [[position]]; float4 oD0; float4 oD1; float4 oT0; float4 oT1; float4 oT2; float4 oT3; float4 oT4; float4 oT5; float4 oT6; float4 oT7; };\n");
    if (use_fout) {
        EMIT("struct FOut {\n");
        for (int m = 0; m < mrt_cnt; m++) EMIT("    float4 c%d [[color(%d)]];\n", m, m);
        if (has_depthout) EMIT("    float depth [[depth(any)]];\n");
        EMIT("};\n");
    }
    if (!is_ps) {
        EMIT("vertex VOut d3d9_user_vs(uint vid [[vertex_id]],\n"
             "                         constant VIn *verts [[buffer(0)]],\n"
             "                         constant Uniforms &u [[buffer(1)]],\n"
             "                         constant float4 *c [[buffer(2)]],\n"
             "                         constant int4 *ic_in [[buffer(4)]],\n"
             "                         constant uint *bc_in [[buffer(5)]]) {\n"
             "    VIn v = verts[vid];\n"
             "    float4 r[32]; for (int i=0;i<32;i++) r[i]=float4(0.0f);\n"
             "    int4 ic[16]; for (int i=0;i<16;i++) ic[i]=ic_in[i];\n"
             "    uint bc[16]; for (int i=0;i<16;i++) bc[i]=bc_in[i];\n"
             "    float4 a0 = float4(0.0f); int aL = 0;\n"
             "    float4 in_v[16]; for (int i=0;i<16;i++) in_v[i]=float4(0.0f,0.0f,0.0f,1.0f);\n"
             "    in_v[0] = v.pos; in_v[1] = v.color[0]; in_v[2] = v.uv[0]; in_v[3] = v.normal;\n");
        for (int vi = 0; vi < 16; vi++) {
            int u = v_in_map.usage[vi];
            uint32_t ui = v_in_map.idx[vi];
            if (u == 0 || u == 9) EMIT("    in_v[%d] = v.pos;\n", vi);
            else if (u == 1)      EMIT("    in_v[%d] = v.blendw;\n", vi);
            else if (u == 2)      EMIT("    in_v[%d] = v.blendi;\n", vi);
            else if (u == 3)      EMIT("    in_v[%d] = v.normal;\n", vi);
            else if (u == 5)      EMIT("    in_v[%d] = v.uv[%u];\n", vi, ui & 7U);
            else if (u == 6)      EMIT("    in_v[%d] = v.tangent;\n", vi);
            else if (u == 7)      EMIT("    in_v[%d] = v.binormal;\n", vi);
            else if (u == 10)     EMIT("    in_v[%d] = v.color[%u];\n", vi, ui & 1U);
        }
        EMIT("    float4 oPos = float4(0.0f, 0.0f, 0.0f, 1.0f), oFog = float4(0.0f), oPts = float4(1.0f);\n"
             "    float4 oD0 = v.color[0], oD1 = v.color[1];\n"
             "    float4 oT0 = v.uv[0], oT1 = v.uv[1], oT2 = v.uv[2], oT3 = v.uv[3];\n"
             "    float4 oT4 = v.uv[4], oT5 = v.uv[5], oT6 = v.uv[6], oT7 = v.uv[7];\n"
             "    (void)a0; (void)aL; (void)in_v; (void)u; (void)ic; (void)bc; (void)oFog; (void)oPts;\n");
    } else {
        EMIT("fragment %s d3d9_user_fs(VOut in [[stage_in]],\n"
             "                             bool _ff [[front_facing]],\n"
             "                             constant Uniforms &u [[buffer(1)]],\n"
             "                             constant float4 *c [[buffer(3)]],\n"
             "                             constant int4 *ic_in [[buffer(4)]],\n"
             "                             constant uint *bc_in [[buffer(5)]],\n",
             use_fout ? "FOut" : "float4");
        for (int s = 0; s < D3D9_MAX_STAGES; s++) {
            EMIT("                             texture2d<float> tex%d [[texture(%d)]],\n", s, s);
        }
        for (int s = 0; s < D3D9_MAX_STAGES; s++) {
            EMIT("                             sampler samp%d [[sampler(%d)]]%s\n",
                 s, s, (s + 1 < D3D9_MAX_STAGES) ? "," : ") {");
        }
        EMIT("    float4 r[32]; for (int i=0;i<32;i++) r[i]=float4(0.0f);\n"
             "    int4 ic[16]; for (int i=0;i<16;i++) ic[i]=ic_in[i];\n"
             "    uint bc[16]; for (int i=0;i<16;i++) bc[i]=bc_in[i];\n"
             "    int aL = 0;\n"
             "    const float4 _vface = float4(_ff ? 1.0f : -1.0f);\n"
             "    float4 oC0 = in.oD0, oC1 = float4(0.0f), oC2 = float4(0.0f), oC3 = float4(0.0f), oDepth = float4(0.0f);\n"
             "    (void)u; (void)c; (void)ic; (void)bc; (void)aL; (void)_vface; (void)oC1; (void)oC2; (void)oC3; (void)oDepth;\n");
    }
    for (int ci = 0; ci < 256; ci++) {
        if (def_mask[ci]) {
            EMIT("    const float4 def_c%d = float4((float)(%.9g), (float)(%.9g), (float)(%.9g), (float)(%.9g));\n",
                 ci, def_vals[ci][0], def_vals[ci][1], def_vals[ci][2], def_vals[ci][3]);
        }
    }
    for (int ii = 0; ii < 16; ii++) {
        if (defi_mask[ii]) {
            EMIT("    ic[%d] = int4(%d, %d, %d, %d);\n",
                 ii, defi_vals[ii][0], defi_vals[ii][1], defi_vals[ii][2], defi_vals[ii][3]);
        }
        if (defb_mask[ii]) EMIT("    bc[%d] = %uU;\n", ii, defb_vals[ii]);
    }

    size_t idx = 1;
    int brace_depth = 0;
    char blk_kind[64] = {0};
    for (int guard = 0; guard < 8192; guard++) {
        uint32_t tok = bc[idx++];
        uint32_t op = tok & 0xFFFFU;
        if (op == 0xFFFFU /* D3DSIO_END */) break;
        if (op == 0xFFFEU /* D3DSIO_COMMENT */) {
            idx += (tok >> 16) & 0x7FFFU;
            continue;
        }
        uint32_t nparam = (tok >> 24) & 0xFU;
        if (op == 81U /* D3DSIO_DEF */ || op == 48U /* D3DSIO_DEFI */) { idx += 5; continue; }
        if (op == 47U /* D3DSIO_DEFB */) { idx += 2; continue; }
        if (op == 31U /* D3DSIO_DCL */) { idx += (nparam ? nparam : 2U); continue; }
        if (op == 0U /* NOP */ || op == 28U /* RET */) continue;
        if (op == 42U /* ELSE */) { if (brace_depth > 0 && blk_kind[brace_depth - 1] == 'i') EMIT("    } else {\n"); continue; }
        if (op == 43U /* ENDIF */ || op == 39U /* ENDREP */ || op == 29U /* ENDLOOP */) {
            if (brace_depth > 0) {
                char bk = blk_kind[--brace_depth];
                if (bk == 'l') EMIT("    } aL = _prev_aL%d; }\n", brace_depth);
                else EMIT("    }\n");
            }
            continue;
        }
        if (op == 44U /* BREAK */) { if (brace_depth > 0) EMIT("    break;\n"); continue; }
        if (nparam == 0 || nparam > 8U) break;
        uint32_t raw_p[8] = {0};
        for (uint32_t k = 0; k < nparam; k++) raw_p[k] = bc[idx++];
        /* Unpack logical operands, pairing relative-addressing tokens with their base param */
        uint32_t p[6] = {0}, rel[6] = {0};
        uint32_t nops = 0;
        for (uint32_t k = 0; k < nparam && nops < 6U; k++) {
            p[nops] = raw_p[k];
            rel[nops] = 0U;
            if ((raw_p[k] & (1U << 13)) && (k + 1U < nparam)) {
                rel[nops] = raw_p[++k];
            }
            nops++;
        }
        if (op == 40U /* IF */) {
            uint32_t rt = ((p[0] >> 28) & 0x7U) | ((p[0] >> 8) & 0x18U);
            if (rt == 14U) EMIT("    if (bc[%u] != 0U) {\n", p[0] & 15U);
            else {
                char a0[96]; d9_fmt_reg(a0, sizeof(a0), p[0], rel[0], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
                EMIT("    if ((%s).x != 0.0f) {\n", a0);
            }
            if (brace_depth < 64) blk_kind[brace_depth++] = 'i';
            continue;
        }
        if (op == 41U /* IFC */ || op == 45U /* BREAKC */) {
            char a0[96], a1[96];
            d9_fmt_reg(a0, sizeof(a0), p[0], rel[0], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
            d9_fmt_reg(a1, sizeof(a1), p[1], rel[1], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
            uint32_t cmp_op = (tok >> 16) & 7U;
            const char *cop = ">";
            if (cmp_op == 2) cop = "=="; else if (cmp_op == 3) cop = ">=";
            else if (cmp_op == 4) cop = "<"; else if (cmp_op == 5) cop = "!=";
            else if (cmp_op == 6) cop = "<=";
            if (op == 45U) { if (brace_depth > 0) EMIT("    if ((%s).x %s (%s).x) break;\n", a0, cop, a1); }
            else {
                EMIT("    if ((%s).x %s (%s).x) {\n", a0, cop, a1);
                if (brace_depth < 64) blk_kind[brace_depth++] = 'i';
            }
            continue;
        }
        if (op == 38U /* REP */) {
            uint32_t ri = p[0] & 15U;
            EMIT("    for (int _rep%d = 0; _rep%d < clamp(ic[%u].x, 0, 64); _rep%d++) {\n", guard, guard, ri, guard);
            if (brace_depth < 64) blk_kind[brace_depth++] = 'r';
            continue;
        }
        if (op == 27U /* LOOP */ && nops >= 2U && brace_depth < 64) {
            uint32_t ri = p[1] & 15U;
            EMIT("    { int _prev_aL%d = aL; for (int _lp%d = 0; _lp%d < clamp(ic[%u].x, 0, 64); _lp%d++) { aL = ic[%u].y + _lp%d * ic[%u].z;\n",
                 brace_depth, guard, guard, ri, guard, ri, guard, ri);
            blk_kind[brace_depth++] = 'l';
            continue;
        }
        if (op == 65U /* TEXKILL */ && is_ps) {
            char a0[96]; d9_fmt_reg(a0, sizeof(a0), p[0], rel[0], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
            EMIT("    if (any((%s).xyz < 0.0f)) discard_fragment();\n", a0);
            continue;
        }
        char dst[96], s0[128] = "float4(0.0f)", s1[128] = "float4(0.0f)", s2[128] = "float4(0.0f)", s3[128] = "float4(0.0f)";
        d9_fmt_reg(dst, sizeof(dst), p[0], 0U, is_ps, 1, is_sm3, def_mask, &sm3_io_map);
        if (nops > 1) d9_fmt_reg(s0, sizeof(s0), p[1], rel[1], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
        if (nops > 2) d9_fmt_reg(s1, sizeof(s1), p[2], rel[2], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
        if (nops > 3) d9_fmt_reg(s2, sizeof(s2), p[3], rel[3], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
        if (nops > 4) d9_fmt_reg(s3, sizeof(s3), p[4], rel[4], is_ps, 0, is_sm3, def_mask, &sm3_io_map);
        const char *ms = d9_mask_swiz(p[0]);
        int sat = ((p[0] >> 20) & 1U) != 0;
        char rhs[768] = "float4(0.0f)";
        switch (op) {
            case 1:  snprintf(rhs, sizeof(rhs), "(%s)", s0); break;
            case 2:  snprintf(rhs, sizeof(rhs), "((%s) + (%s))", s0, s1); break;
            case 3:  snprintf(rhs, sizeof(rhs), "((%s) - (%s))", s0, s1); break;
            case 4:  snprintf(rhs, sizeof(rhs), "((%s) * (%s) + (%s))", s0, s1, s2); break;
            case 5:  snprintf(rhs, sizeof(rhs), "((%s) * (%s))", s0, s1); break;
            case 6:  snprintf(rhs, sizeof(rhs), "(1.0f / (%s))", s0); break;
            case 7:  snprintf(rhs, sizeof(rhs), "rsqrt(max(abs(%s), 1e-12f))", s0); break;
            case 8:  snprintf(rhs, sizeof(rhs), "float4(dot((%s).xyz, (%s).xyz))", s0, s1); break;
            case 9:  snprintf(rhs, sizeof(rhs), "float4(dot((%s), (%s)))", s0, s1); break;
            case 10: snprintf(rhs, sizeof(rhs), "min((%s), (%s))", s0, s1); break;
            case 11: snprintf(rhs, sizeof(rhs), "max((%s), (%s))", s0, s1); break;
            case 12: snprintf(rhs, sizeof(rhs), "select(float4(0.0f), float4(1.0f), (%s) < (%s))", s0, s1); break;
            case 13: snprintf(rhs, sizeof(rhs), "select(float4(0.0f), float4(1.0f), (%s) >= (%s))", s0, s1); break;
            case 14: snprintf(rhs, sizeof(rhs), "exp2(%s)", s0); break;
            case 15: snprintf(rhs, sizeof(rhs), "log2(max(abs(%s), 1e-12f))", s0); break;
            case 16: snprintf(rhs, sizeof(rhs), "float4(1.0f, max((%s).x, 0.0f), ((%s).x > 0.0f && (%s).y > 0.0f) ? pow((%s).y, clamp((%s).w, -128.0f, 128.0f)) : 0.0f, 1.0f)", s0, s0, s0, s0, s0); break;
            case 17: snprintf(rhs, sizeof(rhs), "float4(1.0f, (%s).y * (%s).y, (%s).z, (%s).w)", s0, s1, s0, s1); break;
            case 18: snprintf(rhs, sizeof(rhs), "mix((%s), (%s), (%s))", s2, s1, s0); break;
            case 19: snprintf(rhs, sizeof(rhs), "fract(%s)", s0); break;
            case 20: case 21: case 22: case 23: case 24: {
                static const char ch[4] = {'x', 'y', 'z', 'w'};
                uint32_t cn = p[2] & 255U;
                int m_rel = (p[2] & (1U << 13)) != 0;
                char r0[64], r1[64], r2[64], r3[64];
                if (m_rel) {
                    char rc = ch[(rel[2] >> 16) & 3U];
                    snprintf(r0, sizeof(r0), "c[clamp(int(a0.%c)+%u,0,255)]", rc, cn);
                    snprintf(r1, sizeof(r1), "c[clamp(int(a0.%c)+%u,0,255)]", rc, cn + 1U);
                    snprintf(r2, sizeof(r2), "c[clamp(int(a0.%c)+%u,0,255)]", rc, cn + 2U);
                    snprintf(r3, sizeof(r3), "c[clamp(int(a0.%c)+%u,0,255)]", rc, cn + 3U);
                } else {
                    snprintf(r0, sizeof(r0), "c[%u]", cn & 255U);
                    snprintf(r1, sizeof(r1), "c[%u]", (cn + 1U) & 255U);
                    snprintf(r2, sizeof(r2), "c[%u]", (cn + 2U) & 255U);
                    snprintf(r3, sizeof(r3), "c[%u]", (cn + 3U) & 255U);
                }
                if (op == 20) snprintf(rhs, sizeof(rhs), "float4(dot(%s,%s),dot(%s,%s),dot(%s,%s),dot(%s,%s))", s0, r0, s0, r1, s0, r2, s0, r3);
                else if (op == 21) snprintf(rhs, sizeof(rhs), "float4(dot(%s,%s),dot(%s,%s),dot(%s,%s),1.0f)", s0, r0, s0, r1, s0, r2);
                else if (op == 22) snprintf(rhs, sizeof(rhs), "float4(dot((%s).xyz,%s.xyz),dot((%s).xyz,%s.xyz),dot((%s).xyz,%s.xyz),dot((%s).xyz,%s.xyz))", s0, r0, s0, r1, s0, r2, s0, r3);
                else if (op == 23) snprintf(rhs, sizeof(rhs), "float4(dot((%s).xyz,%s.xyz),dot((%s).xyz,%s.xyz),dot((%s).xyz,%s.xyz),1.0f)", s0, r0, s0, r1, s0, r2);
                else snprintf(rhs, sizeof(rhs), "float4(dot((%s).xyz,%s.xyz),dot((%s).xyz,%s.xyz),0.0f,1.0f)", s0, r0, s0, r1);
                break;
            }
            case 32: snprintf(rhs, sizeof(rhs), "float4(pow(max(abs((%s).x), 1e-12f), (%s).x))", s0, s1); break;
            case 33: snprintf(rhs, sizeof(rhs), "float4(cross((%s).xyz, (%s).xyz), 0.0f)", s0, s1); break;
            case 34: snprintf(rhs, sizeof(rhs), "sign(%s)", s0); break;
            case 35: snprintf(rhs, sizeof(rhs), "abs(%s)", s0); break;
            case 36: snprintf(rhs, sizeof(rhs), "float4(normalize((%s).xyz), 0.0f)", s0); break;
            case 37: snprintf(rhs, sizeof(rhs), "float4(cos((%s).x), sin((%s).x), 0.0f, 1.0f)", s0, s0); break;
            case 46: /* D3DSIO_MOVA */
                snprintf(rhs, sizeof(rhs), "round(%s)", s0); break;
            case 66: { /* TEXLD / TEXLDP / TEXLDB */
                uint32_t samp = (nops > 2) ? (p[2] & 15U) : 0U;
                uint32_t sp = (tok >> 16) & 3U;
                if (is_ps) {
                    if (sp == 1U) snprintf(rhs, sizeof(rhs), "tex%u.sample(samp%u, (%s).xy / max(abs((%s).w), 1e-6f))", samp, samp, s0, s0);
                    else if (sp == 2U) snprintf(rhs, sizeof(rhs), "tex%u.sample(samp%u, (%s).xy, bias((%s).w))", samp, samp, s0, s0);
                    else snprintf(rhs, sizeof(rhs), "tex%u.sample(samp%u, (%s).xy)", samp, samp, s0);
                } else snprintf(rhs, sizeof(rhs), "float4(1.0f)");
                break;
            }
            case 80: snprintf(rhs, sizeof(rhs), "select((%s), (%s), (%s) > 0.5f)", s2, s1, s0); break;
            case 88: snprintf(rhs, sizeof(rhs), "select((%s), (%s), (%s) >= 0.0f)", s2, s1, s0); break;
            case 89: snprintf(rhs, sizeof(rhs), "((%s) + (%s))", s0, s1); break; /* BEM */
            case 90: snprintf(rhs, sizeof(rhs), "float4(dot((%s).xy, (%s).xy) + (%s).x)", s0, s1, s2); break; /* DP2ADD */
            case 91: snprintf(rhs, sizeof(rhs), is_ps ? "dfdx(%s)" : "float4(0.0f)", s0); break; /* DSX */
            case 92: snprintf(rhs, sizeof(rhs), is_ps ? "dfdy(%s)" : "float4(0.0f)", s0); break; /* DSY */
            case 93: { /* TEXLDD: dst, coord, sampler, ddx, ddy */
                uint32_t samp = (nops > 2) ? (p[2] & 15U) : 0U;
                if (is_ps) snprintf(rhs, sizeof(rhs), "tex%u.sample(samp%u, (%s).xy, gradient2d((%s).xy, (%s).xy))", samp, samp, s0, s2, s3);
                else snprintf(rhs, sizeof(rhs), "float4(1.0f)");
                break;
            }
            case 95: { /* TEXLDL */
                uint32_t samp = (nops > 2) ? (p[2] & 15U) : 0U;
                if (is_ps) snprintf(rhs, sizeof(rhs), "tex%u.sample(samp%u, (%s).xy, level((%s).w))", samp, samp, s0, s0);
                else snprintf(rhs, sizeof(rhs), "float4(1.0f)");
                break;
            }
            default: continue;
        }
        if (sat) EMIT("    { float4 _t = saturate(%s); %s = _t%s; }\n", rhs, dst, ms);
        else     EMIT("    { float4 _t = (%s); %s = _t%s; }\n", rhs, dst, ms);
    }
    while (brace_depth > 0) {
        char bk = blk_kind[--brace_depth];
        if (bk == 'l') EMIT("    } aL = _prev_aL%d; }\n", brace_depth);
        else EMIT("    }\n");
    }

    if (!is_ps) {
        EMIT("    VOut o; o.pos = oPos; o.oD0 = oD0; o.oD1 = oD1;\n"
             "    o.oT0 = oT0; o.oT1 = oT1; o.oT2 = oT2; o.oT3 = oT3;\n"
             "    o.oT4 = oT4; o.oT5 = oT5; o.oT6 = oT6; o.oT7 = oT7; return o;\n}\n");
    } else if (use_fout) {
        EMIT("    FOut fo;\n");
        for (int m = 0; m < mrt_cnt; m++) EMIT("    fo.c%d = oC%d;\n", m, m);
        if (has_depthout) EMIT("    fo.depth = oDepth.x;\n");
        EMIT("    return fo;\n}\n");
    } else {
        EMIT("    return oC0;\n}\n");
    }
    #undef EMIT

    if (!emit_ok) {
        fprintf(stderr, "[D3D9-MSL] OOM emitting shader (ps=%d)\n", is_ps);
        free(src);
        return nil;
    }

    id<MTLFunction> fn = nil;
    @autoreleasepool {
        NSError *err = nil;
        id<MTLLibrary> lib = [g_d3d9.mtl_dev newLibraryWithSource:[NSString stringWithUTF8String:src]
                                                          options:nil error:&err];
        if (lib) fn = [lib newFunctionWithName:(is_ps ? @"d3d9_user_fs" : @"d3d9_user_vs")];
        else {
            static int nerr = 0;
            if (++nerr <= 16 || getenv("ELF64_D3D9_TRACE")) {
                fprintf(stderr, "[D3D9-MSL] compile err (ps=%d ver=0x%x): %s\n",
                        is_ps, ver, err ? err.localizedDescription.UTF8String : "unknown");
            }
        }
    }
    free(src);
    return fn;
}

static id<MTLRenderPipelineState> d9_get_active_pso(int has_depth, int mrt_cnt) {
    if (g_d3d9.bound_vs && (g_d3d9.bound_vs >= D3D9_MAX_SHADERS ||
                            !g_d3d9_shaders[g_d3d9.bound_vs].used ||
                            g_d3d9_shaders[g_d3d9.bound_vs].compile_failed ||
                            !g_d3d9_shaders[g_d3d9.bound_vs].mtl_fn)) {
        return nil;
    }
    if (g_d3d9.bound_ps && (g_d3d9.bound_ps >= D3D9_MAX_SHADERS ||
                            !g_d3d9_shaders[g_d3d9.bound_ps].used ||
                            g_d3d9_shaders[g_d3d9.bound_ps].compile_failed ||
                            !g_d3d9_shaders[g_d3d9.bound_ps].mtl_fn)) {
        return nil;
    }
    int blend = g_d3d9.render_states[27 /* D3DRS_ALPHABLENDENABLE */] != 0;
    uint32_t sb = g_d3d9.render_states[19 /* D3DRS_SRCBLEND */];
    uint32_t db = g_d3d9.render_states[20 /* D3DRS_DESTBLEND */];
    MTLPixelFormat rt_fmts[D3D9_MAX_MRTS] = {0};
    id<MTLTexture> rt0 = d9_get_rt_tex(0);
    for (int m = 0; m < mrt_cnt && m < D3D9_MAX_MRTS; m++) {
        id<MTLTexture> rtm = d9_get_rt_tex(m);
        if (!rtm || (rt0 && (rtm.width != rt0.width || rtm.height != rt0.height))) rtm = rt0;
        rt_fmts[m] = rtm ? rtm.pixelFormat : MTLPixelFormatBGRA8Unorm;
    }
    if (!g_d3d9.bound_vs && !g_d3d9.bound_ps && has_depth && mrt_cnt == 1 &&
        rt_fmts[0] == MTLPixelFormatBGRA8Unorm && (!blend || (sb == 5U && db == 6U))) {
        return (blend && g_d3d9.mtl_pso_blend) ? g_d3d9.mtl_pso_blend : g_d3d9.mtl_pso;
    }
    for (int i = 0; i < D3D9_MAX_PSOS; i++) {
        if (g_d3d9_psos[i].used && g_d3d9_psos[i].vs_id == g_d3d9.bound_vs &&
            g_d3d9_psos[i].ps_id == g_d3d9.bound_ps && g_d3d9_psos[i].blend == blend &&
            g_d3d9_psos[i].src_blend == sb && g_d3d9_psos[i].dst_blend == db &&
            g_d3d9_psos[i].has_depth == has_depth && g_d3d9_psos[i].mrt_count == mrt_cnt &&
            memcmp(g_d3d9_psos[i].rt_fmts, rt_fmts, sizeof(rt_fmts)) == 0) {
            return g_d3d9_psos[i].pso;
        }
    }
    id<MTLFunction> vfn = g_d3d9.bound_vs ? g_d3d9_shaders[g_d3d9.bound_vs].mtl_fn : g_d3d9.mtl_default_vs;
    id<MTLFunction> ffn = g_d3d9.bound_ps ? g_d3d9_shaders[g_d3d9.bound_ps].mtl_fn : g_d3d9.mtl_default_fs;
    if (!vfn || !ffn) return nil;
    @autoreleasepool {
        NSError *err = nil;
        MTLRenderPipelineDescriptor *pd = [[MTLRenderPipelineDescriptor alloc] init];
        pd.vertexFunction = vfn;
        pd.fragmentFunction = ffn;
        for (int m = 0; m < mrt_cnt && m < D3D9_MAX_MRTS; m++) {
            pd.colorAttachments[(NSUInteger)m].pixelFormat = rt_fmts[m];
            if (blend && m == 0) {
                pd.colorAttachments[0].blendingEnabled = YES;
                pd.colorAttachments[0].sourceRGBBlendFactor = d9_blend_to_mtl(sb, MTLBlendFactorSourceAlpha);
                pd.colorAttachments[0].destinationRGBBlendFactor = d9_blend_to_mtl(db, MTLBlendFactorOneMinusSourceAlpha);
                pd.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorOne;
                pd.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
            }
        }
        if (has_depth) {
            pd.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float_Stencil8;
            pd.stencilAttachmentPixelFormat = MTLPixelFormatDepth32Float_Stencil8;
        }
        id<MTLRenderPipelineState> pso = [g_d3d9.mtl_dev newRenderPipelineStateWithDescriptor:pd error:&err];
        if (!pso) {
            static int perr = 0;
            if (++perr <= 16 || getenv("ELF64_D3D9_TRACE")) {
                fprintf(stderr, "[D3D9-PSO] create err (vs=%u ps=%u): %s\n",
                        g_d3d9.bound_vs, g_d3d9.bound_ps, err ? err.localizedDescription.UTF8String : "unknown");
            }
            return nil;
        }
        for (int i = 0; i < D3D9_MAX_PSOS; i++) {
            if (!g_d3d9_psos[i].used) {
                g_d3d9_psos[i].used = 1;
                g_d3d9_psos[i].vs_id = g_d3d9.bound_vs;
                g_d3d9_psos[i].ps_id = g_d3d9.bound_ps;
                g_d3d9_psos[i].blend = blend;
                g_d3d9_psos[i].src_blend = sb;
                g_d3d9_psos[i].dst_blend = db;
                g_d3d9_psos[i].has_depth = has_depth;
                g_d3d9_psos[i].mrt_count = mrt_cnt;
                memcpy(g_d3d9_psos[i].rt_fmts, rt_fmts, sizeof(rt_fmts));
                g_d3d9_psos[i].pso = pso;
                break;
            }
        }
        return pso;
    }
}

static void d9d_CreateShaderCommon(CPU64 *c, int is_ps) {
    uint32_t fn_va = x86_arg(c, 1), out = x86_arg(c, 2);
    stdcall_clean(c, 3);
    if (!fn_va || !out) { c->rax = 0x80070057U; return; }
    for (int i = 1; i < D3D9_MAX_SHADERS; i++) {
        if (!g_d3d9_shaders[i].used) {
            int mrt = 1;
            id<MTLFunction> fn = d9_compile_bytecode((const uint32_t *)RT_PTR(fn_va), is_ps, &mrt);
            g_d3d9_shaders[i].used = 1;
            g_d3d9_shaders[i].is_ps = is_ps;
            g_d3d9_shaders[i].mtl_fn = fn;
            g_d3d9_shaders[i].compile_failed = (fn == nil);
            g_d3d9_shaders[i].mrt_count = mrt;
            W32(out, com32_alloc_obj(g_vt_shd9, (uint32_t)i, is_ps ? 0xD907U : 0xD906U));
            c->rax = 0;
            return;
        }
    }
    c->rax = 0x8007000EU;
}
static void d9d_CreateVertexShader(CPU64 *c, void *ud) { (void)ud; d9d_CreateShaderCommon(c, 0); }
static void d9d_CreatePixelShader(CPU64 *c, void *ud)  { (void)ud; d9d_CreateShaderCommon(c, 1); }
static void d9d_SetVertexShader(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sh = x86_arg(c, 1); stdcall_clean(c, 2);
    g_d3d9.bound_vs = sh ? R32(sh + 4U) : 0U;
    c->rax = 0;
}
static void d9d_GetVertexShader(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, 0);
    c->rax = 0;
}
static void d9d_SetPixelShader(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t sh = x86_arg(c, 1); stdcall_clean(c, 2);
    g_d3d9.bound_ps = sh ? R32(sh + 4U) : 0U;
    c->rax = 0;
}
static void d9d_GetPixelShader(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, 0);
    c->rax = 0;
}
static void d9d_SetVSConstF(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 256U) {
        if (cnt > 256U - start) cnt = 256U - start;
        memcpy(g_d3d9.vs_consts[start], RT_PTR(data), (size_t)cnt * 16U);
    }
    c->rax = 0;
}
static void d9d_GetVSConstF(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 256U) {
        if (cnt > 256U - start) cnt = 256U - start;
        memcpy(RT_PTR(data), g_d3d9.vs_consts[start], (size_t)cnt * 16U);
    }
    c->rax = 0;
}
static void d9d_SetPSConstF(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 256U) {
        if (cnt > 256U - start) cnt = 256U - start;
        memcpy(g_d3d9.ps_consts[start], RT_PTR(data), (size_t)cnt * 16U);
    }
    c->rax = 0;
}
static void d9d_GetPSConstF(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 256U) {
        if (cnt > 256U - start) cnt = 256U - start;
        memcpy(RT_PTR(data), g_d3d9.ps_consts[start], (size_t)cnt * 16U);
    }
    c->rax = 0;
}

static void d9d_SetVSConstI(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 16U) {
        if (cnt > 16U - start) cnt = 16U - start;
        memcpy(g_d3d9.vs_const_i[start], RT_PTR(data), (size_t)cnt * 16U);
    }
    c->rax = 0;
}
static void d9d_SetVSConstB(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 16U) {
        if (cnt > 16U - start) cnt = 16U - start;
        for (uint32_t i = 0; i < cnt; i++) g_d3d9.vs_const_b[start + i] = R32(data + i * 4U) ? 1U : 0U;
    }
    c->rax = 0;
}
static void d9d_SetPSConstI(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 16U) {
        if (cnt > 16U - start) cnt = 16U - start;
        memcpy(g_d3d9.ps_const_i[start], RT_PTR(data), (size_t)cnt * 16U);
    }
    c->rax = 0;
}
static void d9d_SetPSConstB(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t start = x86_arg(c, 1), data = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (data && start < 16U) {
        if (cnt > 16U - start) cnt = 16U - start;
        for (uint32_t i = 0; i < cnt; i++) g_d3d9.ps_const_b[start + i] = R32(data + i * 4U) ? 1U : 0U;
    }
    c->rax = 0;
}

static MTLCompareFunction d9_cmp_to_mtl(uint32_t zf) {
    switch (zf) {
        case 1U: return MTLCompareFunctionNever;
        case 2U: return MTLCompareFunctionLess;
        case 3U: return MTLCompareFunctionEqual;
        case 4U: return MTLCompareFunctionLessEqual;
        case 5U: return MTLCompareFunctionGreater;
        case 6U: return MTLCompareFunctionNotEqual;
        case 7U: return MTLCompareFunctionGreaterEqual;
        case 8U: return MTLCompareFunctionAlways;
        default: return MTLCompareFunctionLessEqual;
    }
}
static id<MTLDepthStencilState> d9_get_dss(int z_en, int z_wr, uint32_t z_func) {
    int e = z_en ? 1 : 0, w = z_wr ? 1 : 0;
    uint32_t f = (z_func >= 1U && z_func <= 8U) ? z_func : 4U;
    if (!e) return g_d3d9.mtl_dss_off;
    if (!g_d3d9.mtl_dss_cache[e][w][f] && g_d3d9.mtl_dev) {
        MTLDepthStencilDescriptor *dsd = [[MTLDepthStencilDescriptor alloc] init];
        dsd.depthCompareFunction = d9_cmp_to_mtl(f);
        dsd.depthWriteEnabled = w ? YES : NO;
        g_d3d9.mtl_dss_cache[e][w][f] = [g_d3d9.mtl_dev newDepthStencilStateWithDescriptor:dsd];
    }
    return g_d3d9.mtl_dss_cache[e][w][f] ? g_d3d9.mtl_dss_cache[e][w][f] : (w ? g_d3d9.mtl_dss_on : g_d3d9.mtl_dss_ro);
}

static void d9_submit_draw(uint32_t ptype, uint32_t pcnt, const uint8_t *vbase, uint32_t stride,
                           size_t vb_bytes, const uint8_t *idx_ptr, size_t ib_bytes, int idx_32, int base_v) {
    id<MTLTexture> rt0 = d9_get_rt_tex(0);
    if (!g_d3d9.mtl_q || !rt0 || !g_d3d9.mtl_pso || !vbase || stride == 0 || pcnt == 0) return;
    uint32_t src_verts = d9_prim_vert_count(ptype, pcnt);
    if (src_verts == 0 || src_verts > 262144U) return;
    size_t isz = idx_32 ? 4U : 2U;
    if (idx_ptr && ib_bytes != SIZE_MAX && (size_t)src_verts > ib_bytes / isz) return;
    int is_fan = (ptype == 6U /* D3DPT_TRIANGLEFAN */);
    uint32_t draw_verts = is_fan ? (pcnt * 3U) : src_verts;
    if (draw_verts == 0 || draw_verts > 262144U) return;

    uint32_t inst_cnt = 1U;
    if (g_d3d9.stream_freq[0] & 0x40000000U /* D3DSTREAMSOURCE_INDEXEDDATA */) {
        uint32_t n = g_d3d9.stream_freq[0] & 0x3FFFFFFFU;
        if (n > 0U) inst_cnt = n;
    }
    uint32_t max_inst = 262144U / draw_verts;
    if (max_inst < 1U) max_inst = 1U;
    if (inst_cnt > max_inst) inst_cnt = max_inst;

    size_t max_verts = vb_bytes / stride;
    uint32_t total_verts = draw_verts * inst_cnt;
    D3D9MtlVert *verts = (D3D9MtlVert *)calloc(total_verts, sizeof(D3D9MtlVert));
    if (!verts) return;
    D3D9MtlVert *fan_src = is_fan ? (D3D9MtlVert *)calloc(src_verts, sizeof(D3D9MtlVert)) : NULL;
    if (is_fan && !fan_src) { free(verts); return; }

    for (uint32_t inst = 0; inst < inst_cnt; inst++) {
        D3D9MtlVert *dst = verts + (size_t)inst * (size_t)draw_verts;
        D3D9MtlVert *tmp = is_fan ? fan_src : dst;
        if (is_fan) memset(tmp, 0, (size_t)src_verts * sizeof(D3D9MtlVert));
        for (uint32_t i = 0; i < src_verts; i++) {
            int64_t sv;
            if (idx_ptr) {
                if (idx_32) { uint32_t v32 = 0; memcpy(&v32, idx_ptr + (size_t)i * 4U, 4); sv = (int64_t)v32 + (int64_t)base_v; }
                else        { uint16_t v16 = 0; memcpy(&v16, idx_ptr + (size_t)i * 2U, 2); sv = (int64_t)v16 + (int64_t)base_v; }
            } else {
                sv = (int64_t)i + (int64_t)base_v;
            }
            if (sv < 0 || (size_t)sv >= max_verts) continue;
            size_t voff = (size_t)sv * (size_t)stride;
            d9_unpack_vertex(vbase + voff, vb_bytes - voff, (uint32_t)sv, inst, g_d3d9.fvf, &tmp[i]);
        }
        if (is_fan) {
            for (uint32_t t = 0; t < pcnt; t++) {
                dst[t * 3U + 0U] = fan_src[0];
                dst[t * 3U + 1U] = fan_src[t + 1U];
                dst[t * 3U + 2U] = fan_src[t + 2U];
            }
        }
    }
    free(fan_src);

    D3D9MtlUniforms u;
    float wv[16];
    mat4_mul(wv, g_d3d9.mat_world, g_d3d9.mat_view);
    mat4_mul(u.mvp, wv, g_d3d9.mat_proj);
    u.inv_vp[0] = 2.0f / (float)rt0.width;
    u.inv_vp[1] = 2.0f / (float)rt0.height;
    u.inv_vp[2] = (!g_d3d9.bound_vdecl && (g_d3d9.fvf & D3DFVF_XYZRHW)) ? 1.0f : 0.0f;
    id<MTLTexture> tex0 = nil;
    if (g_d3d9.bound_tex[0] >= 1U && g_d3d9.bound_tex[0] < D3D9_MAX_TEXS && g_d3d9_texs[g_d3d9.bound_tex[0]].used) {
        tex0 = g_d3d9_texs[g_d3d9.bound_tex[0]].mtl_tex;
    }
    u.inv_vp[3] = tex0 ? 1.0f : 0.0f;

    MTLPrimitiveType mt = MTLPrimitiveTypeTriangle;
    if (ptype == 1U) mt = MTLPrimitiveTypePoint;
    else if (ptype == 2U) mt = MTLPrimitiveTypeLine;
    else if (ptype == 3U) mt = MTLPrimitiveTypeLineStrip;
    else if (ptype == 5U) mt = MTLPrimitiveTypeTriangleStrip;

    int ps_mrt = (g_d3d9.bound_ps && g_d3d9.bound_ps < D3D9_MAX_SHADERS && g_d3d9_shaders[g_d3d9.bound_ps].used)
                 ? g_d3d9_shaders[g_d3d9.bound_ps].mrt_count : 1;
    if (ps_mrt < 1) ps_mrt = 1;
    if (ps_mrt > D3D9_MAX_MRTS) ps_mrt = D3D9_MAX_MRTS;
    id<MTLTexture> ds = d9_get_ds_tex();
    int has_depth = (ds && ds.width == rt0.width && ds.height == rt0.height);

    id<MTLRenderPipelineState> pso = d9_get_active_pso(has_depth, ps_mrt);
    if (!pso) { free(verts); return; }

    @autoreleasepool {
        id<MTLCommandBuffer> cb = [g_d3d9.mtl_q commandBuffer];
        MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
        for (int m = 0; m < ps_mrt; m++) {
            id<MTLTexture> rtm = d9_get_rt_tex(m);
            if (!rtm || rtm.width != rt0.width || rtm.height != rt0.height) rtm = rt0;
            rp.colorAttachments[(NSUInteger)m].texture = rtm;
            rp.colorAttachments[(NSUInteger)m].loadAction = MTLLoadActionLoad;
            rp.colorAttachments[(NSUInteger)m].storeAction = MTLStoreActionStore;
        }
        if (has_depth) {
            rp.depthAttachment.texture = ds;
            rp.depthAttachment.loadAction = MTLLoadActionLoad;
            rp.depthAttachment.storeAction = MTLStoreActionStore;
            rp.stencilAttachment.texture = ds;
            rp.stencilAttachment.loadAction = MTLLoadActionLoad;
            rp.stencilAttachment.storeAction = MTLStoreActionStore;
        }
        id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rp];
        [enc setRenderPipelineState:pso];
        if (has_depth) {
            int z_en = g_d3d9.render_states[7 /* D3DRS_ZENABLE */] != 0;
            int z_wr = g_d3d9.render_states[14 /* D3DRS_ZWRITEENABLE */] != 0;
            uint32_t z_fn = g_d3d9.render_states[23 /* D3DRS_ZFUNC */];
            id<MTLDepthStencilState> dss = d9_get_dss(z_en, z_wr, z_fn);
            if (dss) [enc setDepthStencilState:dss];
        }
        uint32_t cull = g_d3d9.render_states[22 /* D3DRS_CULLMODE */];
        if (cull == 2U /* CW */) [enc setCullMode:MTLCullModeFront];
        else if (cull == 3U /* CCW */) [enc setCullMode:MTLCullModeBack];
        else [enc setCullMode:MTLCullModeNone];
        if (g_d3d9.vp_set && g_d3d9.vp_w > 0 && g_d3d9.vp_h > 0 &&
            g_d3d9.vp_x + g_d3d9.vp_w <= rt0.width && g_d3d9.vp_y + g_d3d9.vp_h <= rt0.height) {
            MTLViewport vp = { (double)g_d3d9.vp_x, (double)g_d3d9.vp_y, (double)g_d3d9.vp_w, (double)g_d3d9.vp_h,
                               (double)g_d3d9.vp_minz, (double)g_d3d9.vp_maxz };
            [enc setViewport:vp];
        }
        if (g_d3d9.render_states[174 /* D3DRS_SCISSORTESTENABLE */] && g_d3d9.scissor_set) {
            int32_t l = g_d3d9.sc_l < 0 ? 0 : g_d3d9.sc_l;
            int32_t t = g_d3d9.sc_t < 0 ? 0 : g_d3d9.sc_t;
            int32_t r = g_d3d9.sc_r > (int32_t)rt0.width ? (int32_t)rt0.width : g_d3d9.sc_r;
            int32_t b = g_d3d9.sc_b > (int32_t)rt0.height ? (int32_t)rt0.height : g_d3d9.sc_b;
            if (r > l && b > t) {
                MTLScissorRect sr = { (NSUInteger)l, (NSUInteger)t, (NSUInteger)(r - l), (NSUInteger)(b - t) };
                [enc setScissorRect:sr];
            }
        }
        id<MTLBuffer> vbuf = [g_d3d9.mtl_dev newBufferWithBytes:verts
                                                         length:(size_t)total_verts * sizeof(D3D9MtlVert)
                                                        options:MTLResourceStorageModeShared];
        [enc setVertexBuffer:vbuf offset:0 atIndex:0];
        [enc setVertexBytes:&u length:sizeof(u) atIndex:1];
        [enc setVertexBytes:g_d3d9.vs_consts length:sizeof(g_d3d9.vs_consts) atIndex:2];
        [enc setVertexBytes:g_d3d9.vs_const_i length:sizeof(g_d3d9.vs_const_i) atIndex:4];
        [enc setVertexBytes:g_d3d9.vs_const_b length:sizeof(g_d3d9.vs_const_b) atIndex:5];
        [enc setFragmentBytes:&u length:sizeof(u) atIndex:1];
        [enc setFragmentBytes:g_d3d9.ps_consts length:sizeof(g_d3d9.ps_consts) atIndex:3];
        [enc setFragmentBytes:g_d3d9.ps_const_i length:sizeof(g_d3d9.ps_const_i) atIndex:4];
        [enc setFragmentBytes:g_d3d9.ps_const_b length:sizeof(g_d3d9.ps_const_b) atIndex:5];
        for (int s = 0; s < D3D9_MAX_STAGES; s++) {
            uint32_t tid = g_d3d9.bound_tex[s];
            id<MTLTexture> t = (tid >= 1U && tid < D3D9_MAX_TEXS && g_d3d9_texs[tid].used && g_d3d9_texs[tid].mtl_tex)
                               ? g_d3d9_texs[tid].mtl_tex : g_d3d9.mtl_dummy_tex;
            if (t) [enc setFragmentTexture:t atIndex:(NSUInteger)s];
            id<MTLSamplerState> smp = d9_get_sampler(s);
            if (smp) [enc setFragmentSamplerState:smp atIndex:(NSUInteger)s];
        }
        for (uint32_t inst = 0; inst < inst_cnt; inst++) {
            if (inst > 0U) [enc setVertexBufferOffset:(size_t)inst * (size_t)draw_verts * sizeof(D3D9MtlVert) atIndex:0];
            [enc drawPrimitives:mt vertexStart:0 vertexCount:draw_verts];
            g_d3d9_draw_count++;
        }
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
    }
    free(verts);
}

static void d9d_DrawPrimitive(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pt = x86_arg(c, 1), start = x86_arg(c, 2), cnt = x86_arg(c, 3);
    stdcall_clean(c, 4);
    uint32_t id = g_d3d9.stream_vb[0];
    if (id >= 1U && id < D3D9_MAX_BUFS && g_d3d9_bufs[id].used) {
        uint32_t off = g_d3d9.stream_off[0], sz = g_d3d9_bufs[id].size;
        if (off <= sz) {
            const uint8_t *base = (const uint8_t *)RT_PTR(g_d3d9_bufs[id].guest_va + off);
            d9_submit_draw(pt, cnt, base, g_d3d9.stream_stride[0], sz - off, NULL, 0, 0, (int)start);
        }
    }
    c->rax = 0;
}
static void d9d_DrawIndexedPrimitive(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pt = x86_arg(c, 1); int base_v = (int)(int32_t)x86_arg(c, 2);
    uint32_t start_i = x86_arg(c, 5), cnt = x86_arg(c, 6);
    stdcall_clean(c, 7);
    uint32_t vbid = g_d3d9.stream_vb[0], ibid = g_d3d9.index_buf;
    if (vbid >= 1U && vbid < D3D9_MAX_BUFS && g_d3d9_bufs[vbid].used &&
        ibid >= 1U && ibid < D3D9_MAX_BUFS && g_d3d9_bufs[ibid].used) {
        int is32 = (g_d3d9_bufs[ibid].fmt == 102U /* D3DFMT_INDEX32 */);
        uint32_t vb_off = g_d3d9.stream_off[0], vb_sz = g_d3d9_bufs[vbid].size;
        uint64_t ib_off = (uint64_t)start_i * (is32 ? 4U : 2U);
        uint32_t ib_sz = g_d3d9_bufs[ibid].size;
        if (vb_off <= vb_sz && ib_off <= ib_sz) {
            const uint8_t *vb = (const uint8_t *)RT_PTR(g_d3d9_bufs[vbid].guest_va + vb_off);
            const uint8_t *ib = (const uint8_t *)RT_PTR(g_d3d9_bufs[ibid].guest_va) + (size_t)ib_off;
            d9_submit_draw(pt, cnt, vb, g_d3d9.stream_stride[0], vb_sz - vb_off, ib, ib_sz - (size_t)ib_off, is32, base_v);
        }
    }
    c->rax = 0;
}
static void d9d_DrawPrimitiveUP(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pt = x86_arg(c, 1), cnt = x86_arg(c, 2), vptr = x86_arg(c, 3), stride = x86_arg(c, 4);
    stdcall_clean(c, 5);
    if (vptr) d9_submit_draw(pt, cnt, (const uint8_t *)RT_PTR(vptr), stride, SIZE_MAX, NULL, 0, 0, 0);
    c->rax = 0;
}
static void d9d_DrawIndexedPrimitiveUP(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t pt = x86_arg(c, 1), cnt = x86_arg(c, 4), iptr = x86_arg(c, 5), ifmt = x86_arg(c, 6);
    uint32_t vptr = x86_arg(c, 7), stride = x86_arg(c, 8);
    stdcall_clean(c, 9);
    if (vptr && iptr) {
        d9_submit_draw(pt, cnt, (const uint8_t *)RT_PTR(vptr), stride, SIZE_MAX,
                       (const uint8_t *)RT_PTR(iptr), SIZE_MAX, ifmt == 102U, 0);
    }
    c->rax = 0;
}

/* ---- IDirect3D9 ---- */
static void d9_GetAdapterCount(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); c->rax = 1; }
static void d9_GetAdapterIdentifier(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 3); stdcall_clean(c, 4);
    if (out) {
        memset(RT_PTR(out), 0, 1100);
        @autoreleasepool {
            id<MTLDevice> dev = g_d3d9.mtl_dev ? g_d3d9.mtl_dev : MTLCreateSystemDefaultDevice();
            const char *gpu = (dev && dev.name) ? [dev.name UTF8String] : "Apple Metal GPU";
            snprintf((char *)RT_PTR(out + 0), 512, "d3d9_metal");
            snprintf((char *)RT_PTR(out + 512), 512, "%s", gpu);
            snprintf((char *)RT_PTR(out + 1024), 32, "\\\\.\\DISPLAY1");
        }
        W64(out + 1056, 0x0009001200000001ULL); /* DriverVersion */
        W32(out + 1064, 0x106BU); /* VendorId: Apple */
        W32(out + 1068, 0x0001U); /* DeviceId */
        W32(out + 1080, 0x4D544C39U); /* DeviceIdentifier GUID */
    }
    c->rax = 0;
}
static void d9_GetAdapterModeCount(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 3); c->rax = 1; }
static void d9_EnumAdapterModes(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 4); stdcall_clean(c, 5);
    if (out) { W32(out + 0, 1280U); W32(out + 4, 720U); W32(out + 8, 60U); W32(out + 12, 22U); }
    c->rax = 0;
}
static void d9_GetAdapterDisplayMode(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 2); stdcall_clean(c, 3);
    if (out) { W32(out + 0, 1280U); W32(out + 4, 720U); W32(out + 8, 60U); W32(out + 12, 22U); }
    c->rax = 0;
}
static void d9_GetDeviceCaps(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 3); stdcall_clean(c, 4);
    d9_fill_caps(out);
    c->rax = 0;
}
static void d9_GetAdapterMonitor(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 1; }
static void d9_CreateDevice(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t hwnd = x86_arg(c, 3), pp = x86_arg(c, 5), out = x86_arg(c, 6);
    stdcall_clean(c, 7);
    int w = pp ? (int)R32(pp + 0) : 0;
    int h = pp ? (int)R32(pp + 4) : 0;
    uint32_t pp_hwnd = pp ? R32(pp + 24) : 0;
    uint32_t use_hwnd = pp_hwnd ? pp_hwnd : hwnd;
    if (w <= 0 || h <= 0) win32_ui32_get_client_size(use_hwnd, &w, &h);
    g_d3d9.hwnd = use_hwnd;
    mat4_identity(g_d3d9.mat_world);
    mat4_identity(g_d3d9.mat_view);
    mat4_identity(g_d3d9.mat_proj);
    d3d9_ensure_metal(w, h);
    g_d3d9.ready = 1;
    if (!g_dev9_obj) g_dev9_obj = com32_alloc_obj(g_vt_dev9, 1U, 0xD902U);
    if (out) W32(out, g_dev9_obj);
    c->rax = 0;
}

static void d3d9_init_vtables(void) {
    if (g_vt_d3d9) return;
    static const RTShimFn d9_fns[17] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9_ok_2, d9_GetAdapterCount, d9_GetAdapterIdentifier, d9_GetAdapterModeCount,
        d9_EnumAdapterModes, d9_GetAdapterDisplayMode, d9_ok_6, d9_ok_7,
        d9_ok_7, d9_ok_6, d9_ok_5, d9_GetDeviceCaps, d9_GetAdapterMonitor, d9_CreateDevice
    };
    static const RTShimFn dev_fns[119] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,           /* 0..2 */
        d9_ok_1, d9d_GetAvailableTextureMem, d9_ok_1,       /* 3..5 */
        d9d_GetDirect3D, d9d_GetDeviceCaps, d9d_GetDisplayMode, /* 6..8 */
        d9_ok_2, d9_ok_4, d9_ok_4, d9_ok_2,                 /* 9..12 */
        d9_ok_3, d9d_GetSwapChain, d9_ok_1, d9d_Reset, d9d_Present,  /* 13..17 */
        d9d_GetBackBuffer, d9_ok_3, d9_ok_2, d9_ok_4, d9_ok_3, /* 18..22 */
        d9d_CreateTexture, d9d_CreateVolumeTexture, d9d_CreateCubeTexture, /* 23..25 */
        d9d_CreateVertexBuffer, d9d_CreateIndexBuffer,      /* 26..27 */
        d9d_CreateRenderTarget, d9d_CreateDepthStencilSurface, d9d_UpdateSurface, d9d_UpdateTexture, d9_ok_3, d9_ok_3, /* 28..33 */
        d9d_StretchRect, d9d_ColorFill, d9d_CreateOffscreenPlainSurface, d9d_SetRenderTarget, d9d_GetRenderTarget, d9d_SetDepthStencilSurface, d9d_GetDepthStencilSurface, /* 34..40 */
        d9_ok_1, d9_ok_1, d9d_Clear,                        /* 41..43 */
        d9d_SetTransform, d9_ok_3, d9_ok_3, d9d_SetViewport, d9d_GetViewport, /* 44..48 */
        d9_ok_2, d9_ok_2, d9_ok_3, d9_ok_3, d9_ok_3, d9_ok_3, d9_ok_3, d9_ok_3, /* 49..56 */
        d9d_SetRenderState, d9d_GetRenderState,             /* 57..58 */
        d9d_CreateStateBlock, d9_ok_1, d9_ok_2, d9_ok_2, d9_ok_2, d9_ok_3, d9d_SetTexture, /* 59..65 */
        d9_ok_4, d9_ok_4, d9d_GetSamplerState, d9d_SetSamplerState, d9_ok_2,        /* 66..70 */
        d9_ok_3, d9_ok_3, d9_ok_2, d9_ok_2, d9d_SetScissorRect, d9_ok_2, /* 71..76 */
        d9_ok_2, d9_ok_1, d9_ok_2, d9_ok_1,                 /* 77..80 */
        d9d_DrawPrimitive, d9d_DrawIndexedPrimitive,        /* 81..82 */
        d9d_DrawPrimitiveUP, d9d_DrawIndexedPrimitiveUP,    /* 83..84 */
        d9_ok_7, d9d_CreateVertexDeclaration, d9d_SetVertexDeclaration, d9d_GetVertexDeclaration, d9d_SetFVF, d9d_GetFVF, /* 85..90 */
        d9d_CreateVertexShader, d9d_SetVertexShader, d9d_GetVertexShader, /* 91..93 */
        d9d_SetVSConstF, d9d_GetVSConstF, d9d_SetVSConstI, d9_ok_4, d9d_SetVSConstB, d9_ok_4, /* 94..99 */
        d9d_SetStreamSource, d9_ok_5, d9d_SetStreamSourceFreq, d9d_GetStreamSourceFreq, d9d_SetIndices, d9_ok_2, /* 100..105 */
        d9d_CreatePixelShader, d9d_SetPixelShader, d9d_GetPixelShader, d9d_SetPSConstF, d9d_GetPSConstF, d9d_SetPSConstI, d9_ok_4, d9d_SetPSConstB, d9_ok_4, /* 106..114 */
        d9_ok_4, d9_ok_4, d9_ok_2, d9d_CreateQuery          /* 115..118 */
    };
    static const RTShimFn buf_fns[14] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9_res_GetDevice, d9_ok_5, d9_ok_4, d9_ok_2, d9_ok_2, d9_ok_1, d9_ok_1, d9_res_GetType_buf,
        d9b_Lock, d9_ok_1, d9b_GetDesc
    };
    static const RTShimFn tex_fns[22] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9_res_GetDevice, d9_ok_5, d9_ok_4, d9_ok_2, d9_ok_2, d9_ok_1, d9_ok_1, d9_res_GetType_tex,
        d9_ok_2, d9_ok_1, d9t_GetLevelCount, d9_ok_2, d9_ok_1, d9_ok_1,
        d9t_GetLevelDesc, d9t_GetSurfaceLevel, d9t_LockRect, d9t_UnlockRect, d9_ok_2
    };
    static const RTShimFn cube_fns[22] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9_res_GetDevice, d9_ok_5, d9_ok_4, d9_ok_2, d9_ok_2, d9_ok_1, d9_ok_1, d9_res_GetType_cube,
        d9_ok_2, d9_ok_1, d9t_GetLevelCount, d9_ok_2, d9_ok_1, d9_ok_1,
        d9t_GetLevelDesc, d9cube_GetCubeMapSurface, d9cube_LockRect, d9_ok_3, d9_ok_3
    };
    static const RTShimFn surf_fns[17] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9_res_GetDevice, d9_ok_5, d9_ok_4, d9_ok_2, d9_ok_2, d9_ok_1, d9_ok_1, d9_res_GetType_surf,
        d9_ok_3, d9s_GetDesc, d9s_LockRect, d9s_UnlockRect, d9_ok_2, d9_ok_2
    };
    static const RTShimFn shd_fns[5] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release, d9_res_GetDevice, d9_ok_3
    };
    static const RTShimFn query_fns[8] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9_res_GetDevice, d9q_GetType, d9q_GetDataSize, d9_ok_2, d9q_GetData
    };
    static const RTShimFn swap_fns[10] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9sc_Present, d9_ok_2, d9sc_GetBackBuffer, d9_ok_2, d9d_GetDisplayMode, d9_res_GetDevice, d9_ok_2
    };
    static const RTShimFn sb_fns[6] = {
        d9_unk_QI, d9_unk_AddRef, d9_unk_Release,
        d9_res_GetDevice, d9_ok_1, d9_ok_1
    };
    g_vt_d3d9   = com32_build_vtable("IDirect3D9", d9_fns, 17);
    g_vt_dev9   = com32_build_vtable("IDirect3DDevice9", dev_fns, 119);
    g_vt_buf9   = com32_build_vtable("IDirect3DBuffer9", buf_fns, 14);
    g_vt_tex9   = com32_build_vtable("IDirect3DTexture9", tex_fns, 22);
    g_vt_cube9  = com32_build_vtable("IDirect3DCubeTexture9", cube_fns, 22);
    g_vt_surf9  = com32_build_vtable("IDirect3DSurface9", surf_fns, 17);
    g_vt_shd9   = com32_build_vtable("IDirect3DShader9", shd_fns, 5);
    g_vt_vdecl9 = com32_build_vtable("IDirect3DVertexDeclaration9", shd_fns, 5);
    g_vt_query9 = com32_build_vtable("IDirect3DQuery9", query_fns, 8);
    g_vt_swap9  = com32_build_vtable("IDirect3DSwapChain9", swap_fns, 10);
    g_vt_sb9    = com32_build_vtable("IDirect3DStateBlock9", sb_fns, 6);
}

static void s32_Direct3DCreate9(CPU64 *c, void *ud) {
    (void)ud;
    stdcall_clean(c, 1);
    d3d9_init_vtables();
    if (!g_d3d9_obj) g_d3d9_obj = com32_alloc_obj(g_vt_d3d9, 1U, 0xD901U);
    c->rax = g_d3d9_obj;
}
static void s32_Direct3DCreate9Ex(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 1); stdcall_clean(c, 2);
    d3d9_init_vtables();
    if (!g_d3d9_obj) g_d3d9_obj = com32_alloc_obj(g_vt_d3d9, 1U, 0xD901U);
    if (out) W32(out, g_d3d9_obj);
    c->rax = 0;
}

static void s32_D3DPERF_SetOptions(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 1); }
static void s32_D3DPERF_BeginEvent(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 2); c->rax = 0; }
static void s32_D3DPERF_EndEvent(CPU64 *c, void *ud)   { (void)ud; c->rax = 0; }

/* ---- Minimal D3DX9 (32-bit) math, buffer, texture & shader helpers ---- */
static uint32_t g_vt_d3dxbuf = 0;
static void d3dxbuf_GetBufferPointer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    c->rax = self ? R32(self + 4U) : 0;
}
static void d3dxbuf_GetBufferSize(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t self = x86_arg(c, 0); stdcall_clean(c, 1);
    c->rax = self ? R32(self + 8U) : 0;
}
static uint32_t d3dx_make_buffer(uint32_t nbytes) {
    if (!g_vt_d3dxbuf) {
        static const RTShimFn bfns[5] = {
            d9_unk_QI, d9_unk_AddRef, d9_unk_Release, d3dxbuf_GetBufferPointer, d3dxbuf_GetBufferSize
        };
        g_vt_d3dxbuf = com32_build_vtable("ID3DXBuffer", bfns, 5);
    }
    uint32_t mem = rt_alloc32(nbytes ? nbytes : 16U);
    return com32_alloc_obj(g_vt_d3dxbuf, mem, nbytes);
}
static void s32_D3DXCreateBuffer(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t nbytes = x86_arg(c, 0), out = x86_arg(c, 1); stdcall_clean(c, 2);
    if (out) W32(out, d3dx_make_buffer(nbytes));
    c->rax = 0;
}
static void s32_D3DXMatrixMultiply(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t po = x86_arg(c, 0), pa = x86_arg(c, 1), pb = x86_arg(c, 2); stdcall_clean(c, 3);
    if (po && pa && pb) {
        float a[16], b[16], r[16];
        memcpy(a, RT_PTR(pa), 64); memcpy(b, RT_PTR(pb), 64);
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++)
                r[i * 4 + j] = a[i * 4 + 0] * b[0 * 4 + j] + a[i * 4 + 1] * b[1 * 4 + j]
                             + a[i * 4 + 2] * b[2 * 4 + j] + a[i * 4 + 3] * b[3 * 4 + j];
        memcpy(RT_PTR(po), r, 64);
    }
    c->rax = po;
}
static void s32_D3DXMatrixLookAtLH(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t po = x86_arg(c, 0), pe = x86_arg(c, 1), pa = x86_arg(c, 2), pu = x86_arg(c, 3);
    stdcall_clean(c, 4);
    if (po && pe && pa && pu) {
        float e[3], a[3], u[3];
        memcpy(e, RT_PTR(pe), 12); memcpy(a, RT_PTR(pa), 12); memcpy(u, RT_PTR(pu), 12);
        float zx = a[0] - e[0], zy = a[1] - e[1], zz = a[2] - e[2];
        float zl = sqrtf(zx * zx + zy * zy + zz * zz);
        if (zl > 1e-6f) { zx /= zl; zy /= zl; zz /= zl; } else { zz = 1.0f; }
        float xx = u[1] * zz - u[2] * zy, xy = u[2] * zx - u[0] * zz, xz = u[0] * zy - u[1] * zx;
        float xl = sqrtf(xx * xx + xy * xy + xz * xz);
        if (xl > 1e-6f) { xx /= xl; xy /= xl; xz /= xl; } else { xx = 1.0f; }
        float yx = zy * xz - zz * xy, yy = zz * xx - zx * xz, yz = zx * xy - zy * xx;
        float m[16] = {
            xx, yx, zx, 0.0f,
            xy, yy, zy, 0.0f,
            xz, yz, zz, 0.0f,
            -(xx * e[0] + xy * e[1] + xz * e[2]),
            -(yx * e[0] + yy * e[1] + yz * e[2]),
            -(zx * e[0] + zy * e[1] + zz * e[2]),
            1.0f
        };
        memcpy(RT_PTR(po), m, 64);
    }
    c->rax = po;
}
static void s32_D3DXMatrixOrthoLH(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t po = x86_arg(c, 0), uw = x86_arg(c, 1), uh = x86_arg(c, 2), uzn = x86_arg(c, 3), uzf = x86_arg(c, 4);
    stdcall_clean(c, 5);
    if (po) {
        float w, h, zn, zf;
        memcpy(&w, &uw, 4); memcpy(&h, &uh, 4); memcpy(&zn, &uzn, 4); memcpy(&zf, &uzf, 4);
        float dz = (zf - zn); if (fabsf(dz) < 1e-6f) dz = 1.0f;
        float m[16] = {
            (fabsf(w) > 1e-6f) ? 2.0f / w : 1.0f, 0, 0, 0,
            0, (fabsf(h) > 1e-6f) ? 2.0f / h : 1.0f, 0, 0,
            0, 0, 1.0f / dz, 0,
            0, 0, zn / (zn - zf), 1.0f
        };
        memcpy(RT_PTR(po), m, 64);
    }
    c->rax = po;
}
static uint32_t d3dx_alloc_tex(int w, int h) {
    for (uint32_t i = 1; i < D3D9_MAX_TEXS; i++) {
        if (!g_d3d9_texs[i].used) {
            g_d3d9_texs[i].used = 1;
            g_d3d9_texs[i].w = w;
            g_d3d9_texs[i].h = h;
            g_d3d9_texs[i].fmt = 21U;
            g_d3d9_texs[i].usage = 0;
            g_d3d9_texs[i].guest_va = d9_alloc_guest((size_t)w * (size_t)h * 4U, &g_d3d9_texs[i].guest_cap);
            g_d3d9_texs[i].is_rt_only = 0;
            g_d3d9_texs[i].tex_obj_alive = 1;
            g_d3d9_texs[i].surf_obj = 0;
            return i;
        }
    }
    return 1U;
}
static void s32_D3DXCreateTextureFromFileInMemory(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 3); stdcall_clean(c, 4);
    d3d9_init_vtables();
    uint32_t id = d3dx_alloc_tex(64, 64);
    if (out) W32(out, com32_alloc_obj(g_vt_tex9, id, 0xD904U));
    c->rax = 0;
}
static void s32_D3DXCreateTextureFromFileInMemoryEx(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t w = x86_arg(c, 3), h = x86_arg(c, 4), pinfo = x86_arg(c, 12), out = x86_arg(c, 14);
    stdcall_clean(c, 15);
    d3d9_init_vtables();
    if (w == 0 || w > 2048U) w = 64;
    if (h == 0 || h > 2048U) h = 64;
    uint32_t id = d3dx_alloc_tex((int)w, (int)h);
    if (pinfo) { W32(pinfo + 0, w); W32(pinfo + 4, h); W32(pinfo + 8, 1); W32(pinfo + 12, 1); W32(pinfo + 16, 21U); }
    if (out) W32(out, com32_alloc_obj(g_vt_tex9, id, 0xD904U));
    c->rax = 0;
}
static void s32_D3DXCreateCubeTextureFromFileInMemory(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 3); stdcall_clean(c, 4);
    d3d9_init_vtables();
    uint32_t id = d3dx_alloc_tex(64, 64);
    if (out) W32(out, com32_alloc_obj(g_vt_cube9, id, 0xD90AU));
    c->rax = 0;
}
static void s32_D3DXSaveSurfaceToFileInMemory(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t out = x86_arg(c, 0); stdcall_clean(c, 5);
    if (out) W32(out, d3dx_make_buffer(64U));
    c->rax = 0;
}
static void s32_D3DXCompileShader(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t ppSh = x86_arg(c, 7), ppErr = x86_arg(c, 8), ppCt = x86_arg(c, 9);
    stdcall_clean(c, 10);
    if (ppSh) W32(ppSh, d3dx_make_buffer(16U));
    if (ppErr) W32(ppErr, 0);
    if (ppCt) W32(ppCt, 0);
    c->rax = 0x80004005U; /* E_FAIL when shader text needs HLSL compiler */
}
static void s32_d3dx_efail_7(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 7);  c->rax = 0x80004005U; }
static void s32_d3dx_efail_8(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 8);  c->rax = 0x80004005U; }
static void s32_d3dx_efail_9(CPU64 *c, void *ud)  { (void)ud; stdcall_clean(c, 9);  c->rax = 0x80004005U; }
static void s32_d3dx_efail_12(CPU64 *c, void *ud) { (void)ud; stdcall_clean(c, 12); c->rax = 0x80004005U; }

static const Shim32Entry k_d3d9_32_shims[] = {
    {"Direct3DCreate9", s32_Direct3DCreate9},
    {"Direct3DCreate9Ex", s32_Direct3DCreate9Ex},
    {"D3DPERF_SetOptions", s32_D3DPERF_SetOptions},
    {"D3DPERF_BeginEvent", s32_D3DPERF_BeginEvent},
    {"D3DPERF_EndEvent", s32_D3DPERF_EndEvent},
    {"D3DXCreateBuffer", s32_D3DXCreateBuffer},
    {"D3DXMatrixMultiply", s32_D3DXMatrixMultiply},
    {"D3DXMatrixLookAtLH", s32_D3DXMatrixLookAtLH},
    {"D3DXMatrixOrthoLH", s32_D3DXMatrixOrthoLH},
    {"D3DXCreateTextureFromFileInMemory", s32_D3DXCreateTextureFromFileInMemory},
    {"D3DXCreateTextureFromFileInMemoryEx", s32_D3DXCreateTextureFromFileInMemoryEx},
    {"D3DXCreateCubeTextureFromFileInMemory", s32_D3DXCreateCubeTextureFromFileInMemory},
    {"D3DXSaveSurfaceToFileInMemory", s32_D3DXSaveSurfaceToFileInMemory},
    {"D3DXCompileShader", s32_D3DXCompileShader},
    {"D3DXCreateEffect", s32_d3dx_efail_9},
    {"D3DXCreateEffectFromFileA", s32_d3dx_efail_8},
    {"D3DXCreateEffectCompiler", s32_d3dx_efail_7},
    {"D3DXCreateRenderToSurface", s32_d3dx_efail_7},
    {"D3DXCreateFontA", s32_d3dx_efail_12},
};

void rt_register_d3d9_32(void) {
    rt_register_table32(k_d3d9_32_shims, sizeof(k_d3d9_32_shims) / sizeof(k_d3d9_32_shims[0]));
}
#endif
