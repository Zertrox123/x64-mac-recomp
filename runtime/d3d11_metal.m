#import <Cocoa/Cocoa.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#include <SDL.h>
#include <SDL_metal.h>

#include "runtime64.h"
#include "win64_abi.h"
#include "dxbc_msl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>

#define S_OK_HR        0x00000000U
#define E_FAIL_HR      0x80004005U
#define E_INVALIDARG_H 0x80070057U

#if __has_feature(objc_arc)
#define MTL_DROP(x) do { (x) = nil; } while (0)
#else
#define MTL_DROP(x) do { if (x) { [(x) release]; (x) = nil; } } while (0)
#endif

/* ---- COM Object Definitions (first field is ALWAYS guest lpVtbl ptr) ---- */
typedef enum {
    COM_DEVICE = 1,
    COM_CONTEXT,
    COM_SWAPCHAIN,
    COM_FACTORY,
    COM_ADAPTER,
    COM_BUFFER,
    COM_TEXTURE2D,
    COM_RTV,
    COM_SRV,
    COM_UAV,
    COM_DSV,
    COM_SAMPLER,
    COM_BLEND_STATE,
    COM_DEPTH_STENCIL_STATE,
    COM_RASTERIZER_STATE,
    COM_VSHADER,
    COM_PSHADER,
    COM_CSHADER,
    COM_INPUT_LAYOUT,
    COM_GENERIC_STATE,
    COM_DXGI_DEVICE,
    COM_MULTITHREAD,
} ComKind;

typedef struct ComBase {
    const uint64_t *lpVtbl;
    ComKind         kind;
    int32_t         refcount;
} ComBase;

typedef struct {
    ComBase          base;
    id<MTLBuffer>    mtl_buf;
    id<MTLBuffer>    ring[4];
    uint32_t         ring_idx;
    uint32_t         ring_used;
    uint32_t         byte_width;
    uint32_t         bind_flags;
    uint32_t         usage;
    uint32_t         structure_stride;
} D3D11BufferObj;

typedef struct {
    ComBase          base;
    id<MTLTexture>   mtl_tex;
    id<MTLTexture>   view_arr;
    id<MTLTexture>   view_single;
    uint32_t         width;
    uint32_t         height;
    uint32_t         mip_levels;
    uint32_t         populated_mips;
    uint32_t         array_size;
    int              is_cube;
    uint32_t         dxgi_fmt;
    MTLPixelFormat   mtl_fmt;
    uint32_t         usage;
    uint8_t         *mapped_cpu;
    uint32_t         mapped_mip;
    uint32_t         mapped_slice;
    uint32_t         mapped_pitch;
    uint32_t         mapped_maptype;
    int              is_1d;
} D3D11Texture2DObj;

typedef struct {
    int      blend_enable;
    uint32_t src_blend;
    uint32_t dst_blend;
    uint32_t blend_op;
    uint32_t src_blend_alpha;
    uint32_t dst_blend_alpha;
    uint32_t blend_op_alpha;
    uint8_t  write_mask;
} D3D11RTBlend;

typedef struct {
    ComBase      base;
    int          independent_blend;
    D3D11RTBlend rt[8];
} D3D11BlendStateObj;

typedef struct {
    ComBase                 base;
    id<MTLDepthStencilState> mtl_dss;
} D3D11DepthStencilStateObj;

typedef struct {
    ComBase  base;
    uint32_t cull_mode;
    int      front_ccw;
    int      scissor_enable;
    int32_t  depth_bias;
    float    depth_bias_clamp;
    float    slope_depth_bias;
    int      depth_clamp; /* DepthClipEnable = FALSE */
} D3D11RasterizerStateObj;

typedef struct {
    ComBase            base;
    D3D11Texture2DObj *tex;
    MTLPixelFormat     mtl_fmt;
    id<MTLTexture>     mtl_view;
    uint32_t           mip_slice;
    uint32_t           first_slice;
    int                one_plane; /* a 3D view of the single depth plane first_slice */
} D3D11RTVObj;

enum {
    D3D11_SRV_DIMENSION_BUFFER = 1,
    D3D11_SRV_DIMENSION_TEXTURE1D = 2,
    D3D11_SRV_DIMENSION_TEXTURE1DARRAY = 3,
    D3D11_SRV_DIMENSION_TEXTURE2D = 4,
    D3D11_SRV_DIMENSION_TEXTURE2DARRAY = 5,
    D3D11_SRV_DIMENSION_TEXTURE3D = 8,
    D3D11_SRV_DIMENSION_TEXTURECUBE = 9,
    D3D11_SRV_DIMENSION_BUFFEREX = 11,
};

typedef struct {
    uint32_t format;
    uint32_t dimension;
    uint32_t subresources[4];
} D3D11ShaderResourceViewDesc;

typedef struct {
    ComBase            base;
    D3D11Texture2DObj *tex;
    D3D11BufferObj    *buf;
    D3D11ShaderResourceViewDesc desc;
    uint32_t           buf_dxgi_fmt;
    uint32_t           buf_first_elem;
    uint32_t           buf_num_elems;
    id<MTLTexture>     tbuf_cache[4];
    id<MTLBuffer>      tbuf_src[4];
    id<MTLTexture>     stencil_view;
    id<MTLBuffer>      counter_buf;
} D3D11SRVObj;

typedef struct {
    ComBase            base;
    D3D11Texture2DObj *tex;
    id<MTLTexture>     mtl_view;
    uint32_t           mip_slice;
    uint32_t           first_slice;
} D3D11DSVObj;

typedef struct {
    ComBase             base;
    id<MTLSamplerState> mtl_sampler;
    id<MTLSamplerState> mtl_sampler_nomip;
    uint32_t            cmp_func;
} D3D11SamplerObj;

typedef struct {
    ComBase          base;
    id<MTLFunction>  mtl_fn;
    id<MTLFunction>  mtl_fn_layered;
    id<MTLComputePipelineState> mtl_cpso;
    DxbcTranslated   info;
    uint8_t         *bc_copy;
    size_t           bc_len;
    int              is_pixel;
    int              is_compute;
    int              compiled;
} D3D11ShaderObj;

typedef struct {
    char     semantic[32];
    uint32_t sem_idx;
    uint32_t slot;
    uint32_t offset;
    uint32_t dxgi_fmt;
    uint32_t attr_idx;
    uint32_t slot_class;
    uint32_t step_rate;
} LayoutElem;

typedef struct {
    ComBase    base;
    LayoutElem elems[32];
    int        num_elems;
} D3D11InputLayoutObj;

typedef struct D3D11DeviceObj D3D11DeviceObj;
typedef struct D3D11ContextObj D3D11ContextObj;

struct D3D11ContextObj {
    ComBase              base;
    D3D11DeviceObj      *dev;
    D3D11RTVObj         *rtvs[8];
    D3D11DSVObj         *dsv;
    int                  num_rtvs;
    D3D11ShaderObj      *vs;
    D3D11ShaderObj      *ps;
    D3D11ShaderObj      *cs;
    D3D11InputLayoutObj *layout;
    D3D11BufferObj      *vbs[16];
    uint32_t             vb_strides[16];
    uint32_t             vb_offsets[16];
    D3D11BufferObj      *ib;
    uint32_t             ib_fmt;
    uint32_t             ib_offset;
    D3D11BufferObj      *vs_cbs[14];
    D3D11BufferObj      *ps_cbs[14];
    D3D11BufferObj      *cs_cbs[14];
    D3D11SRVObj         *vs_srvs[32];
    D3D11SRVObj         *ps_srvs[32];
    D3D11SRVObj         *cs_srvs[32];
    D3D11SRVObj         *cs_uavs[8];
    D3D11SRVObj         *ps_uavs[8];
    D3D11SamplerObj     *vs_samplers[16];
    D3D11SamplerObj     *ps_samplers[16];
    D3D11SamplerObj     *cs_samplers[16];
    D3D11BlendStateObj  *blend_state;
    float                blend_factor[4];
    int                  has_blend_factor;
    D3D11DepthStencilStateObj *ds_state;
    uint32_t             stencil_ref;
    D3D11RasterizerStateObj   *rs_state;
    uint32_t             topology;
    float                vp_x, vp_y, vp_w, vp_h, vp_minz, vp_maxz;
    int                  has_vp;
    int32_t              sc_l, sc_t, sc_r, sc_b;
    int                  has_scissor;
    id<MTLCommandBuffer>        pending_cb;
    id<MTLCommandBuffer>        last_cb;
    id<MTLRenderCommandEncoder> active_enc;
    D3D11Texture2DObj          *enc_rt[8];
    MTLPixelFormat              enc_rt_fmt[8];
    uint32_t                    enc_rt_mip[8];
    uint32_t                    enc_rt_slice[8];
    NSUInteger                  enc_layers;
    int                         enc_nrt;
    D3D11Texture2DObj          *enc_dt;
    uint32_t                    enc_dt_mip;
    uint32_t                    enc_dt_slice;
};

typedef struct {
    D3D11ShaderObj      *vs;
    D3D11ShaderObj      *ps;
    D3D11InputLayoutObj *layout;
    D3D11BlendStateObj  *blend;
    MTLPixelFormat       color_fmts[8];
    int                  num_rts;
    MTLPixelFormat       depth_fmt;
    uint32_t             vb_strides[16];
    uint16_t             vb_present;
    int                  layer_mode; /* 0 none, 1 slice from the instance id, 2.. slice written by the vertex shader */
    id<MTLRenderPipelineState> pso;
} PsoCacheEntry;

struct D3D11DeviceObj {
    ComBase            base;
    id<MTLDevice>      mtl_dev;
    id<MTLCommandQueue> mtl_queue;
    id<MTLSamplerState> default_sampler;
    id<MTLDepthStencilState> default_dss;
    id<MTLBuffer>      zero_vb;
    id<MTLBuffer>      uav_ctr_buf;
    D3D11ContextObj   *imm_ctx;
    PsoCacheEntry     *pso_cache;
    int                pso_count;
    int                pso_cap;
};

extern void win32_set_backbuffer_size(int w, int h);
extern void win32_set_hwnd_size(uint64_t hwnd, int w, int h);
extern void win32_get_hwnd_size(uint64_t hwnd, int *w, int *h);
extern void win32_fit_window_size(SDL_Window *win, int req_w, int req_h);
extern void win32_desktop_size(int *w, int *h);
extern void win32_clear_borderless_fs(uint64_t hwnd);

typedef struct {
    ComBase            base;
    D3D11DeviceObj    *dev;
    D3D11Texture2DObj *backbuffer;
    SDL_Window        *sdl_win;
    uint64_t           hwnd;
    SDL_MetalView      metal_view;
    CAMetalLayer      *metal_layer;
    uint32_t           width;
    uint32_t           height;
    int                is_fullscreen;
} DXGISwapChainObj;

static SDL_Window   *g_shared_metal_win  = NULL;
static SDL_MetalView g_shared_metal_view = NULL;

typedef struct {
    ComBase        base;
    id<MTLDevice>  mtl_dev;
} DXGIAdapterObj;

typedef struct {
    ComBase        base;
} DXGIFactoryObj;

typedef struct {
    ComBase         base;
    D3D11DeviceObj *dev;
    uint32_t        max_frame_latency;
} DXGIDeviceObj;

/* ---- Vtable storage (populated once via rt_alloc_dynamic_thunk) ---- */
static uint64_t g_vt_device[68];
static uint64_t g_vt_context[120];
static uint64_t g_vt_swapchain[20];
static uint64_t g_vt_factory[32];
static uint64_t g_vt_adapter[16];
static uint64_t g_vt_dxgi_device[16];
static uint64_t g_vt_tex2d[16];
static uint64_t g_vt_buffer[16];
static uint64_t g_vt_generic[16];
static uint64_t g_vt_srv[16];
static uint64_t g_vt_multithread[8];
static int      g_vt_ready = 0;

static int dxgi_is_depth(uint32_t fmt) {
    return (fmt == 20 || fmt == 40 || fmt == 44 || fmt == 45 || fmt == 55);
}

static int dxgi_is_bc(uint32_t fmt) {
    return ((fmt >= 70 && fmt <= 84) || (fmt >= 94 && fmt <= 99));
}

static uint32_t dxgi_block_bytes(uint32_t fmt) {
    switch (fmt) {
        case 70: case 71: case 72: /* BC1 */
        case 79: case 80: case 81: /* BC4 */
            return 8;
        case 73: case 74: case 75: /* BC2 */
        case 76: case 77: case 78: /* BC3 */
        case 82: case 83: case 84: /* BC5 */
        case 94: case 95: case 96: /* BC6H */
        case 97: case 98: case 99: /* BC7 */
            return 16;
        default: return 0;
    }
}

static uint32_t dxgi_bpp(uint32_t fmt) {
    switch (fmt) {
        case 60: case 61: case 62: case 63: case 64: case 65: return 1; /* R8 / A8 */
        case 48: case 49: case 50: case 51: case 52: case 53: case 54: case 56: case 57: case 58: case 59:
        case 85: case 86: case 115: return 2; /* RG8 / R16 / B5G6R5 / B5G5R5A1 / B4G4R4A4 */
        case 10: case 11: case 12: case 13: case 14:
        case 9: case 15: case 19: case 20: case 44: case 45: return 8; /* RGBA16 / RG32_TYPELESS / R32G8X24 */
        case 1:  case 2:  case 3:  case 4:  return 16;          /* RGBA32 */
        case 16: case 17: case 18: return 8;                    /* RG32 */
        default: return 4;                                      /* RGBA8 / BGRA8 / R32 / RG16 */
    }
}

static uint32_t dxgi_row_pitch(uint32_t fmt, uint32_t w) {
    uint32_t bb = dxgi_block_bytes(fmt);
    if (bb) return ((w + 3U) / 4U) * bb;
    return w * dxgi_bpp(fmt);
}

static uint32_t dxgi_num_rows(uint32_t fmt, uint32_t h) {
    return dxgi_is_bc(fmt) ? ((h + 3U) / 4U) : h;
}

static MTLPixelFormat dxgi_to_mtl_pixel(uint32_t fmt) {
    switch (fmt) {
        case 87: case 88: case 90: case 92: return MTLPixelFormatBGRA8Unorm;
        case 91: case 93:          return MTLPixelFormatBGRA8Unorm_sRGB;
        case 27: case 28:          return MTLPixelFormatRGBA8Unorm;
        case 29:                   return MTLPixelFormatRGBA8Unorm_sRGB;
        case 30:                   return MTLPixelFormatRGBA8Uint;
        case 31:                   return MTLPixelFormatRGBA8Snorm;
        case 32:                   return MTLPixelFormatRGBA8Sint;
        case 23: case 24:          return MTLPixelFormatRGB10A2Unorm;
        case 25:                   return MTLPixelFormatRGB10A2Uint;
        case 26:                   return MTLPixelFormatRG11B10Float;
        case 60: case 61:          return MTLPixelFormatR8Unorm;
        case 62:                   return MTLPixelFormatR8Uint;
        case 63:                   return MTLPixelFormatR8Snorm;
        case 64:                   return MTLPixelFormatR8Sint;
        case 65:                   return MTLPixelFormatA8Unorm;
        case 48: case 49:          return MTLPixelFormatRG8Unorm;
        case 50:                   return MTLPixelFormatRG8Uint;
        case 51:                   return MTLPixelFormatRG8Snorm;
        case 52:                   return MTLPixelFormatRG8Sint;
        case 53: case 54:          return MTLPixelFormatR16Float;
        case 56:                   return MTLPixelFormatR16Unorm;
        case 57:                   return MTLPixelFormatR16Uint;
        case 58:                   return MTLPixelFormatR16Snorm;
        case 59:                   return MTLPixelFormatR16Sint;
        case 33: case 34:          return MTLPixelFormatRG16Float;
        case 35:                   return MTLPixelFormatRG16Unorm;
        case 36:                   return MTLPixelFormatRG16Uint;
        case 37:                   return MTLPixelFormatRG16Snorm;
        case 38:                   return MTLPixelFormatRG16Sint;
        case 39: case 41:          return MTLPixelFormatR32Float;
        case 42:                   return MTLPixelFormatR32Uint;
        case 43:                   return MTLPixelFormatR32Sint;
        case 15: case 16:          return MTLPixelFormatRG32Float;
        case 17:                   return MTLPixelFormatRG32Uint;
        case 18:                   return MTLPixelFormatRG32Sint;
        case 9:  case 10:          return MTLPixelFormatRGBA16Float;
        case 11:                   return MTLPixelFormatRGBA16Unorm;
        case 12:                   return MTLPixelFormatRGBA16Uint;
        case 13:                   return MTLPixelFormatRGBA16Snorm;
        case 14:                   return MTLPixelFormatRGBA16Sint;
        case 1:  case 2:           return MTLPixelFormatRGBA32Float;
        case 3:                    return MTLPixelFormatRGBA32Uint;
        case 4:                    return MTLPixelFormatRGBA32Sint;
        case 70: case 71:          return MTLPixelFormatBC1_RGBA;
        case 72:                   return MTLPixelFormatBC1_RGBA_sRGB;
        case 73: case 74:          return MTLPixelFormatBC2_RGBA;
        case 75:                   return MTLPixelFormatBC2_RGBA_sRGB;
        case 76: case 77:          return MTLPixelFormatBC3_RGBA;
        case 78:                   return MTLPixelFormatBC3_RGBA_sRGB;
        case 79: case 80:          return MTLPixelFormatBC4_RUnorm;
        case 81:                   return MTLPixelFormatBC4_RSnorm;
        case 82: case 83:          return MTLPixelFormatBC5_RGUnorm;
        case 84:                   return MTLPixelFormatBC5_RGSnorm;
        case 94: case 95:          return MTLPixelFormatBC6H_RGBUfloat;
        case 96:                   return MTLPixelFormatBC6H_RGBFloat;
        case 97: case 98:          return MTLPixelFormatBC7_RGBAUnorm;
        case 99:                   return MTLPixelFormatBC7_RGBAUnorm_sRGB;
        case 19: case 20: case 44: case 45: return MTLPixelFormatDepth32Float_Stencil8;
        case 67:                   return MTLPixelFormatRGB9E5Float;
        case 85:                   return MTLPixelFormatB5G6R5Unorm;
        case 86:                   return MTLPixelFormatBGR5A1Unorm; /* 115 (B4G4R4A4) differs from Metal ABGR4 channel order */
        case 40:                   return MTLPixelFormatDepth32Float;
        case 55:                   return MTLPixelFormatDepth16Unorm; /* the unit of a depth bias depends on the format */
        case 5:  case 6:  case 7:  case 8:
        case 115:                  return MTLPixelFormatInvalid; /* RGB32 unsupported; B4G4R4A4 channel order differs */
        default:                   return MTLPixelFormatRGBA8Unorm;
    }
}

static int mtl_is_depth_fmt(MTLPixelFormat mf) {
    return mf == MTLPixelFormatDepth16Unorm ||
           mf == MTLPixelFormatDepth32Float ||
           mf == MTLPixelFormatDepth32Float_Stencil8;
}

static int mtl_is_srgb_fmt(MTLPixelFormat mf) {
    return mf == MTLPixelFormatRGBA8Unorm_sRGB ||
           mf == MTLPixelFormatBGRA8Unorm_sRGB ||
           mf == MTLPixelFormatBC1_RGBA_sRGB ||
           mf == MTLPixelFormatBC2_RGBA_sRGB ||
           mf == MTLPixelFormatBC3_RGBA_sRGB ||
           mf == MTLPixelFormatBC7_RGBAUnorm_sRGB;
}

static uint32_t mtl_min_row_pitch(MTLPixelFormat mf, uint32_t w) {
    if (w == 0) w = 1;
    switch (mf) {
        case MTLPixelFormatBC1_RGBA: case MTLPixelFormatBC1_RGBA_sRGB:
        case MTLPixelFormatBC4_RUnorm: case MTLPixelFormatBC4_RSnorm:
            return ((w + 3U) / 4U) * 8U;
        case MTLPixelFormatBC2_RGBA: case MTLPixelFormatBC2_RGBA_sRGB:
        case MTLPixelFormatBC3_RGBA: case MTLPixelFormatBC3_RGBA_sRGB:
        case MTLPixelFormatBC5_RGUnorm: case MTLPixelFormatBC5_RGSnorm:
        case MTLPixelFormatBC6H_RGBUfloat: case MTLPixelFormatBC6H_RGBFloat:
        case MTLPixelFormatBC7_RGBAUnorm: case MTLPixelFormatBC7_RGBAUnorm_sRGB:
            return ((w + 3U) / 4U) * 16U;
        case MTLPixelFormatR8Unorm: case MTLPixelFormatR8Uint:
        case MTLPixelFormatR8Snorm: case MTLPixelFormatR8Sint: case MTLPixelFormatA8Unorm:
            return w * 1U;
        case MTLPixelFormatRG8Unorm: case MTLPixelFormatRG8Uint:
        case MTLPixelFormatRG8Snorm: case MTLPixelFormatRG8Sint:
        case MTLPixelFormatR16Float: case MTLPixelFormatR16Unorm:
        case MTLPixelFormatR16Uint: case MTLPixelFormatR16Snorm: case MTLPixelFormatR16Sint:
        case MTLPixelFormatB5G6R5Unorm: case MTLPixelFormatBGR5A1Unorm: case MTLPixelFormatDepth16Unorm:
            return w * 2U;
        case MTLPixelFormatRGBA16Float: case MTLPixelFormatRGBA16Unorm:
        case MTLPixelFormatRGBA16Uint: case MTLPixelFormatRGBA16Snorm: case MTLPixelFormatRGBA16Sint:
        case MTLPixelFormatRG32Float: case MTLPixelFormatRG32Uint: case MTLPixelFormatRG32Sint:
            return w * 8U;
        case MTLPixelFormatRGBA32Float: case MTLPixelFormatRGBA32Uint: case MTLPixelFormatRGBA32Sint:
            return w * 16U;
        default:
            return w * 4U;
    }
}

static MTLBlendFactor d3d_to_mtl_blend(uint32_t b) {
    switch (b) {
        case 1:  return MTLBlendFactorZero;
        case 2:  return MTLBlendFactorOne;
        case 3:  return MTLBlendFactorSourceColor;
        case 4:  return MTLBlendFactorOneMinusSourceColor;
        case 5:  return MTLBlendFactorSourceAlpha;
        case 6:  return MTLBlendFactorOneMinusSourceAlpha;
        case 7:  return MTLBlendFactorDestinationAlpha;
        case 8:  return MTLBlendFactorOneMinusDestinationAlpha;
        case 9:  return MTLBlendFactorDestinationColor;
        case 10: return MTLBlendFactorOneMinusDestinationColor;
        case 11: return MTLBlendFactorSourceAlphaSaturated;
        case 14: return MTLBlendFactorBlendColor;
        case 15: return MTLBlendFactorOneMinusBlendColor;
        case 16: return MTLBlendFactorSource1Color;
        case 17: return MTLBlendFactorOneMinusSource1Color;
        case 18: return MTLBlendFactorSource1Alpha;
        case 19: return MTLBlendFactorOneMinusSource1Alpha;
        default: return MTLBlendFactorOne;
    }
}

static MTLBlendOperation d3d_to_mtl_blend_op(uint32_t op) {
    switch (op) {
        case 2: return MTLBlendOperationSubtract;
        case 3: return MTLBlendOperationReverseSubtract;
        case 4: return MTLBlendOperationMin;
        case 5: return MTLBlendOperationMax;
        case 1: default: return MTLBlendOperationAdd;
    }
}

static MTLCompareFunction d3d_to_mtl_cmp(uint32_t fn) {
    switch (fn) {
        case 1: return MTLCompareFunctionNever;
        case 2: return MTLCompareFunctionLess;
        case 3: return MTLCompareFunctionEqual;
        case 4: return MTLCompareFunctionLessEqual;
        case 5: return MTLCompareFunctionGreater;
        case 6: return MTLCompareFunctionNotEqual;
        case 7: return MTLCompareFunctionGreaterEqual;
        case 8: default: return MTLCompareFunctionAlways;
    }
}

static MTLVertexFormat dxgi_to_mtl_vertex(uint32_t fmt) {
    switch (fmt) {
        case 2:  return MTLVertexFormatFloat4;
        case 3:  return MTLVertexFormatUInt4;
        case 4:  return MTLVertexFormatInt4;
        case 6:  return MTLVertexFormatFloat3;
        case 7:  return MTLVertexFormatUInt3;
        case 8:  return MTLVertexFormatInt3;
        case 10: return MTLVertexFormatHalf4;
        case 11: return MTLVertexFormatUShort4Normalized;
        case 12: return MTLVertexFormatUShort4;
        case 13: return MTLVertexFormatShort4Normalized;
        case 14: return MTLVertexFormatShort4;
        case 16: return MTLVertexFormatFloat2;
        case 17: return MTLVertexFormatUInt2;
        case 18: return MTLVertexFormatInt2;
        case 24: return MTLVertexFormatUInt1010102Normalized;
        case 28: return MTLVertexFormatUChar4Normalized;
        case 30: return MTLVertexFormatUChar4;
        case 31: return MTLVertexFormatChar4Normalized;
        case 32: return MTLVertexFormatChar4;
        case 34: return MTLVertexFormatHalf2;
        case 35: return MTLVertexFormatUShort2Normalized;
        case 36: return MTLVertexFormatUShort2;
        case 37: return MTLVertexFormatShort2Normalized;
        case 38: return MTLVertexFormatShort2;
        case 41: return MTLVertexFormatFloat;
        case 42: return MTLVertexFormatUInt;
        case 43: return MTLVertexFormatInt;
        case 49: return MTLVertexFormatUChar2Normalized;
        case 50: return MTLVertexFormatUChar2;
        case 51: return MTLVertexFormatChar2Normalized;
        case 52: return MTLVertexFormatChar2;
        case 54: return MTLVertexFormatHalf;
        case 56: return MTLVertexFormatUShortNormalized;
        case 57: return MTLVertexFormatUShort;
        case 58: return MTLVertexFormatShortNormalized;
        case 59: return MTLVertexFormatShort;
        case 61: return MTLVertexFormatUCharNormalized;
        case 62: return MTLVertexFormatUChar;
        case 63: return MTLVertexFormatCharNormalized;
        case 64: return MTLVertexFormatChar;
        case 87: return MTLVertexFormatUChar4Normalized_BGRA;
        default: return MTLVertexFormatFloat4;
    }
}

static MTLPrimitiveType d3d_to_mtl_prim(uint32_t topo) {
    switch (topo) {
        case 1: return MTLPrimitiveTypePoint;
        case 2: return MTLPrimitiveTypeLine;
        case 3: return MTLPrimitiveTypeLineStrip;
        case 5: return MTLPrimitiveTypeTriangleStrip;
        case 4: default: return MTLPrimitiveTypeTriangle;
    }
}

static D3D11ContextObj *g_d3d11_ctxs[8];
static int              g_d3d11_ctx_count = 0;
static pthread_mutex_t  g_d3d11_mu;
static pthread_once_t   g_d3d11_mu_once = PTHREAD_ONCE_INIT;

static void d3d11_init_mutex(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_d3d11_mu, &attr);
    pthread_mutexattr_destroy(&attr);
}
static inline void d3d11_lock(void) {
    pthread_once(&g_d3d11_mu_once, d3d11_init_mutex);
    pthread_mutex_lock(&g_d3d11_mu);
}
static inline void d3d11_unlock(void) {
    pthread_mutex_unlock(&g_d3d11_mu);
}

static void ctx_end_pass(D3D11ContextObj *ctx);

static void ctx_unbind_object(ComBase *b) {
    if (!b) return;
    for (int ci = 0; ci < g_d3d11_ctx_count; ci++) {
        D3D11ContextObj *ctx = g_d3d11_ctxs[ci];
        if (!ctx) continue;
        switch (b->kind) {
            case COM_BUFFER: {
                D3D11BufferObj *buf = (D3D11BufferObj *)b;
                for (int i = 0; i < 16; i++) if (ctx->vbs[i] == buf) ctx->vbs[i] = NULL;
                if (ctx->ib == buf) ctx->ib = NULL;
                for (int i = 0; i < 14; i++) {
                    if (ctx->vs_cbs[i] == buf) ctx->vs_cbs[i] = NULL;
                    if (ctx->ps_cbs[i] == buf) ctx->ps_cbs[i] = NULL;
                    if (ctx->cs_cbs[i] == buf) ctx->cs_cbs[i] = NULL;
                }
                break;
            }
            case COM_TEXTURE2D: {
                D3D11Texture2DObj *t = (D3D11Texture2DObj *)b;
                int in_enc = (ctx->enc_dt == t);
                for (int i = 0; i < 8; i++) if (ctx->enc_rt[i] == t) in_enc = 1;
                if (in_enc) ctx_end_pass(ctx);
                break;
            }
            case COM_RTV: {
                D3D11RTVObj *v = (D3D11RTVObj *)b;
                for (int i = 0; i < 8; i++) if (ctx->rtvs[i] == v) ctx->rtvs[i] = NULL;
                break;
            }
            case COM_DSV: {
                D3D11DSVObj *v = (D3D11DSVObj *)b;
                if (ctx->dsv == v) ctx->dsv = NULL;
                break;
            }
            case COM_SRV: {
                D3D11SRVObj *v = (D3D11SRVObj *)b;
                for (int i = 0; i < 32; i++) {
                    if (ctx->vs_srvs[i] == v) ctx->vs_srvs[i] = NULL;
                    if (ctx->ps_srvs[i] == v) ctx->ps_srvs[i] = NULL;
                    if (ctx->cs_srvs[i] == v) ctx->cs_srvs[i] = NULL;
                }
                break;
            }
            case COM_UAV: {
                D3D11SRVObj *v = (D3D11SRVObj *)b;
                for (int i = 0; i < 8; i++) {
                    if (ctx->cs_uavs[i] == v) ctx->cs_uavs[i] = NULL;
                    if (ctx->ps_uavs[i] == v) ctx->ps_uavs[i] = NULL;
                }
                break;
            }
            default: break;
        }
    }
}

static int32_t com_addref_obj(ComBase *b) {
    return b ? __atomic_add_fetch(&b->refcount, 1, __ATOMIC_RELAXED) : 0;
}

static int32_t com_release_obj(ComBase *b) {
    if (!b) return 0;
    d3d11_lock();
    int32_t r = __atomic_sub_fetch(&b->refcount, 1, __ATOMIC_ACQ_REL);
    if (r > 0) { d3d11_unlock(); return r; }
    if (r < 0) { d3d11_unlock(); return 0; }
    switch (b->kind) {
        case COM_BUFFER: {
            D3D11BufferObj *buf = (D3D11BufferObj *)b;
            ctx_unbind_object(b);
            buf->mtl_buf = nil;
            for (int i = 0; i < 4; i++) MTL_DROP(buf->ring[i]);
            free(buf);
            break;
        }
        case COM_TEXTURE2D: {
            D3D11Texture2DObj *t = (D3D11Texture2DObj *)b;
            ctx_unbind_object(b);
            MTL_DROP(t->mtl_tex);
            MTL_DROP(t->view_arr);
            MTL_DROP(t->view_single);
            free(t->mapped_cpu);
            t->mapped_cpu = NULL;
            free(t);
            break;
        }
        case COM_RTV: {
            D3D11RTVObj *v = (D3D11RTVObj *)b;
            ctx_unbind_object(b);
            D3D11Texture2DObj *t = v->tex;
            v->tex = NULL;
            MTL_DROP(v->mtl_view);
            free(v);
            if (t) com_release_obj(&t->base);
            break;
        }
        case COM_DSV: {
            D3D11DSVObj *v = (D3D11DSVObj *)b;
            ctx_unbind_object(b);
            D3D11Texture2DObj *t = v->tex;
            v->tex = NULL;
            MTL_DROP(v->mtl_view);
            free(v);
            if (t) com_release_obj(&t->base);
            break;
        }
        case COM_SRV:
        case COM_UAV: {
            D3D11SRVObj *v = (D3D11SRVObj *)b;
            ctx_unbind_object(b);
            for (int i = 0; i < 4; i++) {
                MTL_DROP(v->tbuf_cache[i]);
                v->tbuf_src[i] = nil;
            }
            MTL_DROP(v->stencil_view);
            MTL_DROP(v->counter_buf);
            D3D11Texture2DObj *t = v->tex;
            D3D11BufferObj *buf = v->buf;
            v->tex = NULL;
            v->buf = NULL;
            free(v);
            if (t) com_release_obj(&t->base);
            if (buf) com_release_obj(&buf->base);
            break;
        }
        case COM_MULTITHREAD:
            free(b);
            break;
        default:
            /* Shaders, input layouts, and state objects stay allocated because pso_cache keys on raw pointers. */
            break;
    }
    d3d11_unlock();
    return 0;
}

/* ---- IUnknown methods ---- */
static void com_QueryInterface(CPU64 *c, void *ud) {
    (void)ud;
    ComBase *b = (ComBase *)(uintptr_t)c->rcx;
    uint32_t iid0 = c->rdx ? R32(c->rdx) : 0U;
    /* IID_IDXGIDevice(54ec77fa) / 1(77db970f) / 2(05008617) / 3(6007896c) / 4(95b4f95f) */
    if (b && b->kind == COM_DEVICE &&
        (iid0 == 0x54ec77faU || iid0 == 0x77db970fU || iid0 == 0x05008617U ||
         iid0 == 0x6007896cU || iid0 == 0x95b4f95fU)) {
        DXGIDeviceObj *dd = (DXGIDeviceObj *)calloc(1, sizeof(DXGIDeviceObj));
        dd->base.lpVtbl = g_vt_dxgi_device;
        dd->base.kind = COM_DXGI_DEVICE;
        dd->base.refcount = 1;
        dd->dev = (D3D11DeviceObj *)b;
        dd->max_frame_latency = 3;
        if (c->r8) W64(c->r8, (uint64_t)(uintptr_t)dd);
        c->rax = S_OK_HR;
        return;
    }
    /* IID_ID3D10Multithread / ID3D11Multithread (9b7e4e00-342c-4106-a19f-4f2704f689f0) */
    if (b && (b->kind == COM_DEVICE || b->kind == COM_CONTEXT) && iid0 == 0x9b7e4e00U) {
        ComBase *mt = (ComBase *)calloc(1, sizeof(ComBase));
        mt->lpVtbl = g_vt_multithread;
        mt->kind = COM_MULTITHREAD;
        mt->refcount = 1;
        if (c->r8) W64(c->r8, (uint64_t)(uintptr_t)mt);
        c->rax = S_OK_HR;
        return;
    }
    /* Optional debug/video interfaces we do not implement: return E_NOINTERFACE cleanly. */
    if (b && b->kind == COM_DEVICE &&
        (iid0 == 0x79cf2233U || iid0 == 0x6543dbb6U || iid0 == 0x10ec4d5bU)) {
        if (c->r8) W64(c->r8, 0);
        c->rax = 0x80004002ULL;
        return;
    }
    if (b && b->kind == COM_DXGI_DEVICE &&
        (iid0 == 0xdb6f6ddbU || iid0 == 0xa04bfb29U || iid0 == 0x9d06dffaU ||
         iid0 == 0xa05c8c37U || iid0 == 0x8992ab71U || iid0 == 0x8ffde202U)) {
        DXGIDeviceObj *dd = (DXGIDeviceObj *)b;
        if (dd->dev) com_addref_obj(&dd->dev->base);
        if (c->r8) W64(c->r8, (uint64_t)(uintptr_t)dd->dev);
        c->rax = S_OK_HR;
        return;
    }
    /* Return E_NOINTERFACE for ID3D11DeviceContext1..4 so callers use D3D11.0 vtable slots 0..114. */
    if (b && b->kind == COM_CONTEXT &&
        (iid0 == 0xbb2c6faaU || iid0 == 0x420d5b32U || iid0 == 0xb4e3c01dU || iid0 == 0x917600daU)) {
        if (c->r8) W64(c->r8, 0);
        c->rax = 0x80004002ULL;
        return;
    }
    /* Return E_NOINTERFACE for IDXGISwapChain1..4 so callers stay within g_vt_swapchain[20]. */
    if (b && b->kind == COM_SWAPCHAIN &&
        (iid0 == 0x790a45f7U || iid0 == 0xa8be2ac4U || iid0 == 0x94d99bdbU || iid0 == 0x3d585d5aU)) {
        if (c->r8) W64(c->r8, 0);
        c->rax = 0x80004002ULL;
        return;
    }
    if (c->r8) W64(c->r8, c->rcx);
    if (b) com_addref_obj(b);
    c->rax = S_OK_HR;
}
static void com_AddRef(CPU64 *c, void *ud) {
    (void)ud;
    ComBase *b = (ComBase *)(uintptr_t)c->rcx;
    c->rax = (uint32_t)com_addref_obj(b);
}
static void com_Release(CPU64 *c, void *ud) {
    (void)ud;
    ComBase *b = (ComBase *)(uintptr_t)c->rcx;
    c->rax = (uint32_t)com_release_obj(b);
}
static void com_stub_ok(CPU64 *c, void *ud) {
    (void)ud;
    if (getenv("ELF64_GFX_PROBE") && c->rcx > 0xffff && c->rdx > 0xffff && c->r8 && c->r9 > 0xffff &&
        R32(c->rdx) == 0x429b8c22U) {
        ComBase *obj = (ComBase *)(uintptr_t)c->rcx;
        if (obj->kind == COM_TEXTURE2D) {
            D3D11Texture2DObj *t = (D3D11Texture2DObj *)obj;
            fprintf(stderr, "[gfx-name] %p %ux%u %u %.*s\n", (void *)t, t->width, t->height, t->dxgi_fmt,
                    (int)(c->r8 < 100 ? c->r8 : 100), (const char *)(uintptr_t)c->r9);
        }
    }
    c->rax = S_OK_HR;
}
static void com_stub_void(CPU64 *c, void *ud) { (void)c; (void)ud; }
static void mt_SetProtected(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void mt_GetProtected(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }

static D3D11Texture2DObj *create_tex2d_ex(D3D11DeviceObj *dev, uint32_t w, uint32_t h,
                                          uint32_t dxgi_fmt, uint32_t usage,
                                          uint32_t mip_levels, uint32_t array_size, int is_cube,
                                          uint64_t init_arr_va) {
    if (w == 0) w = 1;
    if (h == 0) h = 1;
    if (w > 16384) w = 16384;
    if (h > 16384) h = 16384;
    if (array_size == 0) array_size = 1;
    if (is_cube && (array_size != 6 || w != h)) is_cube = 0;
    int is_depth = dxgi_is_depth(dxgi_fmt);
    int is_bc = dxgi_is_bc(dxgi_fmt);
    uint32_t max_dim = w > h ? w : h;
    uint32_t max_mips = 1;
    while ((1U << max_mips) <= max_dim) max_mips++;
    if (mip_levels == 0 || mip_levels > max_mips) mip_levels = max_mips;
    if (is_depth) mip_levels = 1;

    MTLPixelFormat mfmt = dxgi_to_mtl_pixel(dxgi_fmt);
    if (mfmt == MTLPixelFormatInvalid) return NULL;
    MTLTextureDescriptor *td;
    if (is_cube) {
        td = [MTLTextureDescriptor textureCubeDescriptorWithPixelFormat:mfmt size:w mipmapped:(mip_levels > 1)];
    } else {
        td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:mfmt width:w height:h mipmapped:(mip_levels > 1)];
        if (array_size > 1) {
            td.textureType = MTLTextureType2DArray;
            td.arrayLength = array_size;
        }
    }
    td.mipmapLevelCount = mip_levels;
    td.storageMode = is_depth ? MTLStorageModePrivate : MTLStorageModeShared;
    td.usage = is_depth
        ? (MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead |
           (mfmt == MTLPixelFormatDepth32Float_Stencil8 ? MTLTextureUsagePixelFormatView : 0))
        : ((usage == 3 || is_bc)
            ? (MTLTextureUsageShaderRead |
               (usage != 3 && ((dxgi_fmt >= 70 && dxgi_fmt <= 78) || (dxgi_fmt >= 97 && dxgi_fmt <= 99))
                    ? MTLTextureUsagePixelFormatView : 0))
            : (MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead |
               (mtl_is_srgb_fmt(mfmt) ? 0 : MTLTextureUsageShaderWrite) |
               ((dxgi_fmt == 1 || dxgi_fmt == 9 || dxgi_fmt == 15 || dxgi_fmt == 23 ||
                 dxgi_fmt == 27 || dxgi_fmt == 28 || dxgi_fmt == 29 || dxgi_fmt == 33 ||
                 dxgi_fmt == 39 || dxgi_fmt == 48 || dxgi_fmt == 53 || dxgi_fmt == 60 ||
                 dxgi_fmt == 87 || dxgi_fmt == 90 || dxgi_fmt == 91) ? MTLTextureUsagePixelFormatView : 0)));
    id<MTLTexture> tex = [dev->mtl_dev newTextureWithDescriptor:td];
    if (!tex) return NULL;
    uint32_t populated_mips = 0;
    if (init_arr_va && !is_depth) {
        uint32_t nslices = is_cube ? 6 : array_size;
        for (uint32_t sl = 0; sl < nslices; sl++) {
            for (uint32_t m = 0; m < mip_levels; m++) {
                uint32_t sub = sl * mip_levels + m;
                uint64_t src_va = R64(init_arr_va + (uint64_t)sub * 16ULL);
                uint32_t pitch  = R32(init_arr_va + (uint64_t)sub * 16ULL + 8ULL);
                if (!src_va) continue;
                uint32_t mw = w >> m; if (mw == 0) mw = 1;
                uint32_t mh = h >> m; if (mh == 0) mh = 1;
                uint32_t min_pitch = mtl_min_row_pitch(mfmt, mw);
                if (pitch < min_pitch) pitch = min_pitch;
                [tex replaceRegion:MTLRegionMake2D(0, 0, mw, mh) mipmapLevel:m slice:sl
                         withBytes:(const void *)(uintptr_t)src_va bytesPerRow:pitch bytesPerImage:0];
                if (m < 32) populated_mips |= (1U << m);
            }
        }
    }
    D3D11Texture2DObj *obj = (D3D11Texture2DObj *)calloc(1, sizeof(D3D11Texture2DObj));
    obj->base.lpVtbl = g_vt_tex2d;
    obj->base.kind = COM_TEXTURE2D;
    obj->base.refcount = 1;
    obj->mtl_tex = tex;
    obj->width = w;
    obj->height = h;
    obj->mip_levels = mip_levels;
    obj->populated_mips = populated_mips;
    obj->array_size = is_cube ? 6 : array_size;
    obj->is_cube = is_cube;
    obj->dxgi_fmt = dxgi_fmt;
    obj->mtl_fmt = mfmt;
    obj->usage = usage;
    return obj;
}

static D3D11Texture2DObj *create_tex2d_internal(D3D11DeviceObj *dev, uint32_t w, uint32_t h,
                                                uint32_t dxgi_fmt, uint32_t usage,
                                                uint32_t mip_levels, uint64_t init_arr_va) {
    return create_tex2d_ex(dev, w, h, dxgi_fmt, usage, mip_levels, 1, 0, init_arr_va);
}

static void tex2d_GetType(CPU64 *c, void *ud) {
    (void)ud;
    D3D11Texture2DObj *t = (D3D11Texture2DObj *)(uintptr_t)c->rcx;
    uint32_t dim = 3; /* D3D11_RESOURCE_DIMENSION_TEXTURE2D */
    if (t && t->mtl_tex && t->mtl_tex.textureType == MTLTextureType3D) dim = 4;
    else if (t && t->is_1d) dim = 2;
    if (c->rdx) W32(c->rdx, dim);
}
static void tex2d_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    D3D11Texture2DObj *t = (D3D11Texture2DObj *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx;
    if (!t || !d) return;
    uint32_t bind = dxgi_is_depth(t->dxgi_fmt) ? 0x40U : 0x28U;
    uint32_t mips = t->mip_levels ? t->mip_levels : 1;
    uint32_t fmt  = t->dxgi_fmt ? t->dxgi_fmt : 28;
    if (t->mtl_tex && t->mtl_tex.textureType == MTLTextureType3D) {
        /* D3D11_TEXTURE3D_DESC: 36 bytes */
        memset((void *)(uintptr_t)d, 0, 36);
        W32(d + 0,  t->width);
        W32(d + 4,  t->height);
        W32(d + 8,  t->array_size ? t->array_size : 1); /* Depth */
        W32(d + 12, mips);
        W32(d + 16, fmt);
        W32(d + 20, t->usage);
        W32(d + 24, bind);
    } else if (t->is_1d) {
        /* D3D11_TEXTURE1D_DESC: 32 bytes */
        memset((void *)(uintptr_t)d, 0, 32);
        W32(d + 0,  t->width);
        W32(d + 4,  mips);
        W32(d + 8,  t->array_size ? t->array_size : 1);
        W32(d + 12, fmt);
        W32(d + 16, t->usage);
        W32(d + 20, bind);
    } else {
        /* D3D11_TEXTURE2D_DESC: 44 bytes */
        memset((void *)(uintptr_t)d, 0, 44);
        W32(d + 0,  t->width);
        W32(d + 4,  t->height);
        W32(d + 8,  mips);
        W32(d + 12, t->array_size ? t->array_size : 1);
        W32(d + 16, fmt);
        W32(d + 20, 1); /* SampleDesc.Count */
        W32(d + 28, t->usage);
        W32(d + 32, bind);
    }
}
static void buf_GetType(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 1 /* D3D11_RESOURCE_DIMENSION_BUFFER */);
}
static void buf_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    D3D11BufferObj *b = (D3D11BufferObj *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx;
    if (!b || !d) return;
    memset((void *)(uintptr_t)d, 0, 24);
    W32(d + 0, b->byte_width);
    W32(d + 4, b->usage);
    W32(d + 8, b->bind_flags);
}

/* ---- ID3D11Device methods ---- */
static void dev_CreateBuffer(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx;
    uint64_t init_va = c->r8;
    uint64_t out_va  = c->r9;
    if (!dev || !desc_va || !out_va) { c->rax = E_INVALIDARG_H; return; }

    uint32_t byte_width = R32(desc_va + 0);
    uint32_t usage      = R32(desc_va + 4);
    uint32_t bind_flags = R32(desc_va + 8);
    if (byte_width == 0) byte_width = 16;
    uint32_t align_m = (bind_flags & 0x88U) ? 255U : 63U; /* SRV/UAV texture buffer views need >=256B alignment */
    if (byte_width > UINT32_MAX - align_m) { c->rax = E_INVALIDARG_H; return; }
    uint32_t alloc_len = (byte_width + align_m) & ~align_m;

    id<MTLBuffer> mb = [dev->mtl_dev newBufferWithLength:alloc_len options:MTLResourceStorageModeShared];
    if (!mb) { c->rax = E_FAIL_HR; return; }
    if (init_va) {
        uint64_t src_va = R64(init_va + 0);
        if (src_va) memcpy([mb contents], (const void *)(uintptr_t)src_va, byte_width);
    }

    D3D11BufferObj *obj = (D3D11BufferObj *)calloc(1, sizeof(D3D11BufferObj));
    obj->base.lpVtbl = g_vt_buffer;
    obj->base.kind = COM_BUFFER;
    obj->base.refcount = 1;
    obj->ring[0] = mb;
    obj->mtl_buf = mb;
    obj->byte_width = byte_width;
    obj->bind_flags = bind_flags;
    obj->usage = usage;
    obj->structure_stride = R32(desc_va + 20);
    W64(out_va, (uint64_t)(uintptr_t)obj);
    c->rax = S_OK_HR;
}

static void dev_CreateTexture1D(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx, init_va = c->r8, out_va = c->r9;
    if (!dev || !desc_va || !out_va) { c->rax = E_INVALIDARG_H; return; }
    uint32_t w = R32(desc_va + 0), mips = R32(desc_va + 4), arr = R32(desc_va + 8);
    uint32_t fmt = R32(desc_va + 12), usage = R32(desc_va + 16);
    D3D11Texture2DObj *t = create_tex2d_ex(dev, w, 1, fmt, usage, mips, arr ? arr : 1, 0, init_va);
    if (!t) { c->rax = E_FAIL_HR; return; }
    t->is_1d = 1;
    W64(out_va, (uint64_t)(uintptr_t)t);
    c->rax = S_OK_HR;
}

static void dev_CreateTexture3D(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx, init_va = c->r8, out_va = c->r9;
    if (!dev || !desc_va || !out_va) { c->rax = E_INVALIDARG_H; return; }
    uint32_t w = R32(desc_va + 0), h = R32(desc_va + 4), d = R32(desc_va + 8);
    uint32_t mips = R32(desc_va + 12), fmt = R32(desc_va + 16), usage = R32(desc_va + 20);
    if (w == 0) w = 1;
    if (h == 0) h = 1;
    if (d == 0) d = 1;
    if (w > 2048) w = 2048;
    if (h > 2048) h = 2048;
    if (d > 2048) d = 2048;
    uint32_t max_dim = w > h ? (w > d ? w : d) : (h > d ? h : d);
    uint32_t max_mips = 1;
    while ((1U << max_mips) <= max_dim) max_mips++;
    if (mips == 0 || mips > max_mips) mips = max_mips;
    MTLPixelFormat mfmt = dxgi_to_mtl_pixel(fmt);
    if (mfmt == MTLPixelFormatInvalid) { c->rax = E_FAIL_HR; return; }
    MTLTextureDescriptor *td = [[MTLTextureDescriptor alloc] init];
    td.textureType = MTLTextureType3D;
    td.pixelFormat = mfmt;
    td.width = w;
    td.height = h;
    td.depth = d;
    td.mipmapLevelCount = mips;
    td.storageMode = MTLStorageModeShared;
    td.usage = dxgi_is_bc(fmt) ? MTLTextureUsageShaderRead
        : (MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead | (mtl_is_srgb_fmt(mfmt) ? 0 : MTLTextureUsageShaderWrite));
    id<MTLTexture> tex = [dev->mtl_dev newTextureWithDescriptor:td];
    MTL_DROP(td);
    if (!tex) { c->rax = E_FAIL_HR; return; }
    if (init_va) {
        for (uint32_t m = 0; m < mips; m++) {
            uint64_t src_va = R64(init_va + (uint64_t)m * 16ULL);
            uint32_t pitch = R32(init_va + (uint64_t)m * 16ULL + 8ULL);
            uint32_t slice_pitch = R32(init_va + (uint64_t)m * 16ULL + 12ULL);
            if (!src_va) continue;
            uint32_t mw = w >> m; if (mw == 0) mw = 1;
            uint32_t mh = h >> m; if (mh == 0) mh = 1;
            uint32_t md = d >> m; if (md == 0) md = 1;
            uint32_t min_p = mtl_min_row_pitch(mfmt, mw);
            if (pitch < min_p) pitch = min_p;
            uint32_t min_sp = pitch * dxgi_num_rows(fmt, mh);
            if (slice_pitch < min_sp) slice_pitch = min_sp;
            [tex replaceRegion:MTLRegionMake3D(0, 0, 0, mw, mh, md) mipmapLevel:m slice:0
                     withBytes:(const void *)(uintptr_t)src_va bytesPerRow:pitch bytesPerImage:slice_pitch];
        }
    }
    D3D11Texture2DObj *obj = (D3D11Texture2DObj *)calloc(1, sizeof(D3D11Texture2DObj));
    obj->base.lpVtbl = g_vt_tex2d;
    obj->base.kind = COM_TEXTURE2D;
    obj->base.refcount = 1;
    obj->mtl_tex = tex;
    obj->width = w; obj->height = h; obj->mip_levels = mips; obj->array_size = d;
    obj->dxgi_fmt = fmt; obj->mtl_fmt = mfmt; obj->usage = usage;
    W64(out_va, (uint64_t)(uintptr_t)obj);
    c->rax = S_OK_HR;
}

static void dev_CreateGenericShader(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_va = win64_arg_i(c, 4);
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    ComBase *obj = (ComBase *)calloc(1, sizeof(ComBase));
    obj->lpVtbl = g_vt_generic; obj->kind = COM_GENERIC_STATE; obj->refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)obj);
    c->rax = S_OK_HR;
}

static void dev_CreateGenericShaderSO(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_va = win64_arg_i(c, 9);
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    ComBase *obj = (ComBase *)calloc(1, sizeof(ComBase));
    obj->lpVtbl = g_vt_generic; obj->kind = COM_GENERIC_STATE; obj->refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)obj);
    c->rax = S_OK_HR;
}

static void dev_CreateTexture2D(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx;
    uint64_t init_va = c->r8;
    uint64_t out_va  = c->r9;
    if (!dev || !desc_va || !out_va) { c->rax = E_INVALIDARG_H; return; }

    uint32_t w = R32(desc_va + 0);
    uint32_t h = R32(desc_va + 4);
    uint32_t mips = R32(desc_va + 8);
    uint32_t arr = R32(desc_va + 12);
    uint32_t fmt = R32(desc_va + 16);
    uint32_t samples = R32(desc_va + 20);
    uint32_t usage = R32(desc_va + 28);
    uint32_t bind = R32(desc_va + 32);
    uint32_t misc = R32(desc_va + 40);
    /* Typeless depth-stencil textures (e.g. UE4 R16_TYPELESS shadow maps) must use Metal depth formats. */
    if (bind & 0x40U /* D3D11_BIND_DEPTH_STENCIL */) {
        if (fmt == 53) fmt = 55; /* R16_TYPELESS -> D16_UNORM */
        else if (fmt == 39) fmt = 40; /* R32_TYPELESS -> D32_FLOAT */
        else if (fmt == 44) fmt = 45; /* R24G8_TYPELESS -> D24_UNORM_S8_UINT */
        else if (fmt == 19) fmt = 20; /* R32G8X24_TYPELESS -> D32_FLOAT_S8X24_UINT */
    }
    if (getenv("ELF64_D3D11_TRACE") && (arr > 1 || samples > 1 || (misc & 4))) {
        static int cnt = 0;
        if (cnt++ < 25) fprintf(stderr, "[d3d11] CreateTexture2D %ux%u fmt=%u arr=%u samples=%u misc=0x%x\n", w, h, fmt, arr, samples, misc);
    }

    D3D11Texture2DObj *obj = create_tex2d_ex(dev, w, h, fmt, usage, mips, arr, (misc & 4) != 0, init_va);
    if (!obj) { c->rax = E_FAIL_HR; return; }
    if (getenv("ELF64_GFX_PROBE") && (bind & 0x20U))
        fprintf(stderr, "[gfx-tex] ptr=%p %ux%u fmt=%u bind=%x ret=%llx\n", (void *)obj, w, h, fmt, bind,
                (unsigned long long)R64(c->rsp));
    W64(out_va, (uint64_t)(uintptr_t)obj);
    c->rax = S_OK_HR;
}

static void view_GetResource(CPU64 *c, void *ud) {
    (void)ud;
    ComBase *b = (ComBase *)(uintptr_t)c->rcx;
    uint64_t out_va = c->rdx;
    if (!b || !out_va) return;
    d3d11_lock();
    ComBase *res = NULL;
    if (b->kind == COM_RTV) res = &((D3D11RTVObj *)b)->tex->base;
    else if (b->kind == COM_DSV) res = &((D3D11DSVObj *)b)->tex->base;
    else if (b->kind == COM_SRV || b->kind == COM_UAV) {
        D3D11SRVObj *v = (D3D11SRVObj *)b;
        res = v->tex ? &v->tex->base : (v->buf ? &v->buf->base : NULL);
    }
    if (res) com_addref_obj(res);
    W64(out_va, (uint64_t)(uintptr_t)res);
    d3d11_unlock();
}

static int mtl_fmt_family(MTLPixelFormat f) {
    switch (f) {
        case MTLPixelFormatBC1_RGBA: case MTLPixelFormatBC1_RGBA_sRGB: return 1;
        case MTLPixelFormatBC2_RGBA: case MTLPixelFormatBC2_RGBA_sRGB: return 2;
        case MTLPixelFormatBC3_RGBA: case MTLPixelFormatBC3_RGBA_sRGB: return 3;
        case MTLPixelFormatBC7_RGBAUnorm: case MTLPixelFormatBC7_RGBAUnorm_sRGB: return 4;
        case MTLPixelFormatRGBA8Unorm: case MTLPixelFormatRGBA8Unorm_sRGB:
        case MTLPixelFormatRGBA8Uint: case MTLPixelFormatRGBA8Snorm: case MTLPixelFormatRGBA8Sint: return 5;
        case MTLPixelFormatBGRA8Unorm: case MTLPixelFormatBGRA8Unorm_sRGB: return 6;
        case MTLPixelFormatRGBA16Float: case MTLPixelFormatRGBA16Unorm:
        case MTLPixelFormatRGBA16Uint: case MTLPixelFormatRGBA16Snorm: case MTLPixelFormatRGBA16Sint: return 7;
        case MTLPixelFormatRGBA32Float: case MTLPixelFormatRGBA32Uint: case MTLPixelFormatRGBA32Sint: return 8;
        case MTLPixelFormatRG32Float: case MTLPixelFormatRG32Uint: case MTLPixelFormatRG32Sint: return 9;
        case MTLPixelFormatRG16Float: case MTLPixelFormatRG16Unorm:
        case MTLPixelFormatRG16Uint: case MTLPixelFormatRG16Snorm: case MTLPixelFormatRG16Sint: return 10;
        case MTLPixelFormatR32Float: case MTLPixelFormatR32Uint: case MTLPixelFormatR32Sint: return 11;
        case MTLPixelFormatR16Float: case MTLPixelFormatR16Unorm:
        case MTLPixelFormatR16Uint: case MTLPixelFormatR16Snorm: case MTLPixelFormatR16Sint: return 12;
        case MTLPixelFormatR8Unorm: case MTLPixelFormatR8Uint:
        case MTLPixelFormatR8Snorm: case MTLPixelFormatR8Sint: return 13;
        case MTLPixelFormatRG8Unorm: case MTLPixelFormatRG8Uint:
        case MTLPixelFormatRG8Snorm: case MTLPixelFormatRG8Sint: return 14;
        case MTLPixelFormatRGB10A2Unorm: case MTLPixelFormatRGB10A2Uint: return 15;
        default: return 0;
    }
}

static MTLPixelFormat dxgi_compat_view_fmt(MTLPixelFormat base, uint32_t view_dxgi_fmt) {
    if (!view_dxgi_fmt) return MTLPixelFormatInvalid;
    MTLPixelFormat want = dxgi_to_mtl_pixel(view_dxgi_fmt);
    if (want == base || want == MTLPixelFormatInvalid) return MTLPixelFormatInvalid;
    int fam = mtl_fmt_family(base);
    return (fam && fam == mtl_fmt_family(want)) ? want : MTLPixelFormatInvalid;
}

static id<MTLTexture> rtv_mtl_tex(D3D11RTVObj *rtv) {
    return (rtv && rtv->mtl_view) ? rtv->mtl_view : (rtv && rtv->tex ? rtv->tex->mtl_tex : nil);
}
static NSUInteger tex_layers(id<MTLTexture> t) {
    NSUInteger n = 0;
    if (!t) return 0;
    switch (t.textureType) {
        case MTLTextureType3D:        n = t.depth; break;
        case MTLTextureType2DArray:   n = t.arrayLength; break;
        case MTLTextureTypeCube:      n = 6; break;
        case MTLTextureTypeCubeArray: n = t.arrayLength * 6; break;
        default: break;
    }
    return n > 1 ? n : 0;
}
/* Number of slices a layered pass can reach through the view, 0 when it has a single one. */
static NSUInteger rtv_layers(D3D11RTVObj *rtv) {
    return (!rtv || rtv->one_plane) ? 0 : tex_layers(rtv_mtl_tex(rtv));
}
static MTLPixelFormat rtv_mtl_fmt(D3D11RTVObj *rtv) {
    return rtv ? (rtv->mtl_fmt ? rtv->mtl_fmt : (rtv->tex ? rtv->tex->mtl_fmt : MTLPixelFormatInvalid)) : MTLPixelFormatInvalid;
}

static void dev_CreateRenderTargetView(CPU64 *c, void *ud) {
    (void)ud;
    D3D11Texture2DObj *tex = (D3D11Texture2DObj *)(uintptr_t)c->rdx;
    uint64_t desc_va = c->r8;
    uint64_t out_va = c->r9;
    if (!tex || tex->base.kind != COM_TEXTURE2D || !out_va) { c->rax = E_INVALIDARG_H; return; }
    uint32_t df = desc_va ? R32(desc_va + 0) : 0;
    D3D11RTVObj *rtv = (D3D11RTVObj *)calloc(1, sizeof(D3D11RTVObj));
    rtv->base.lpVtbl = g_vt_generic;
    rtv->base.kind = COM_RTV;
    rtv->base.refcount = 1;
    rtv->tex = tex;
    rtv->mtl_fmt = tex->mtl_fmt;
    MTLPixelFormat vfmt = dxgi_compat_view_fmt(tex->mtl_fmt, df);
    if (vfmt == MTLPixelFormatInvalid) vfmt = tex->mtl_fmt;
    uint32_t dim = desc_va ? R32(desc_va + 4) : 0;
    uint32_t mip0 = 0, sl0 = 0, sl_cnt = 0;
    if (desc_va && tex->mtl_tex) {
        NSUInteger total_mips = tex->mtl_tex.mipmapLevelCount ? tex->mtl_tex.mipmapLevelCount : 1;
        MTLTextureType cur = tex->mtl_tex.textureType;
        NSUInteger total_slices = (cur == MTLTextureTypeCube) ? 6 :
                                  (cur == MTLTextureTypeCubeArray ? tex->mtl_tex.arrayLength * 6 :
                                  (cur == MTLTextureType3D ? 1 : tex->mtl_tex.arrayLength));
        if (total_slices == 0) total_slices = 1;
        if (dim == 2 || dim == 3 || dim == 4 || dim == 5 || dim == 8) {
            uint32_t rm = R32(desc_va + 8);
            if (rm < total_mips) mip0 = rm;
        }
        if (cur != MTLTextureType3D && (dim == 3 || dim == 5)) {
            uint32_t s0 = R32(desc_va + 12), sc = R32(desc_va + 16);
            if (s0 < total_slices) sl0 = s0;
            if (sc != 0 && sc != 0xFFFFFFFFU && sc <= total_slices - sl0) sl_cnt = sc;
            else sl_cnt = (uint32_t)(total_slices - sl0);
        } else {
            sl_cnt = (uint32_t)total_slices;
        }
        rtv->mip_slice = mip0;
        rtv->first_slice = sl0;
        if (cur == MTLTextureType3D && dim == 8 && R32(desc_va + 16) == 1) {
            uint32_t w0 = R32(desc_va + 12), dep = (uint32_t)(tex->mtl_tex.depth >> mip0);
            if (w0 < (dep ? dep : 1)) { rtv->first_slice = w0; rtv->one_plane = 1; }
        }
        if (vfmt != tex->mtl_fmt || mip0 > 0 || total_mips > 1 || sl0 > 0 || sl_cnt != total_slices) {
            MTLTextureType vtype = cur;
            if ((cur == MTLTextureTypeCube || cur == MTLTextureTypeCubeArray) && (sl_cnt % 6) != 0)
                vtype = (sl_cnt == 1) ? MTLTextureType2D : MTLTextureType2DArray;
            id<MTLTexture> vw = [tex->mtl_tex newTextureViewWithPixelFormat:vfmt
                                                               textureType:vtype
                                                                    levels:NSMakeRange(mip0, 1)
                                                                    slices:NSMakeRange(sl0, sl_cnt)];
            if (vw) {
                rtv->mtl_view = vw;
                rtv->mtl_fmt = vfmt;
            }
        }
    }
    com_addref_obj(&tex->base);
    W64(out_va, (uint64_t)(uintptr_t)rtv);
    c->rax = S_OK_HR;
}

static void dev_CreateInputLayout(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t descs_va = c->rdx;
    uint32_t count    = (uint32_t)c->r8;
    uint64_t out_va   = win64_arg_i(c, 5);
    if (!descs_va || !out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11InputLayoutObj *il = (D3D11InputLayoutObj *)calloc(1, sizeof(D3D11InputLayoutObj));
    il->base.lpVtbl = g_vt_generic;
    il->base.kind = COM_INPUT_LAYOUT;
    il->base.refcount = 1;
    if (count > 32) count = 32;
    il->num_elems = (int)count;
    uint32_t auto_off = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t e = descs_va + (uint64_t)i * 32ULL;
        const char *sname = (const char *)(uintptr_t)R64(e + 0);
        uint32_t sidx = R32(e + 8);
        uint32_t fmt  = R32(e + 12);
        uint32_t slot = R32(e + 16);
        uint32_t off  = R32(e + 20);
        if (off == 0xFFFFFFFFU) off = auto_off;
        snprintf(il->elems[i].semantic, sizeof(il->elems[i].semantic), "%s", sname ? sname : "");
        il->elems[i].sem_idx  = sidx;
        il->elems[i].slot     = slot;
        il->elems[i].dxgi_fmt = fmt;
        il->elems[i].offset   = off;
        il->elems[i].attr_idx = i;
        il->elems[i].slot_class = R32(e + 24);
        il->elems[i].step_rate  = R32(e + 28);
        uint32_t sz = (fmt == 2 || fmt == 3 || fmt == 4) ? 16 : ((fmt == 6 || fmt == 7 || fmt == 8) ? 12 : dxgi_bpp(fmt));
        auto_off = off + sz;
    }
    W64(out_va, (uint64_t)(uintptr_t)il);
    c->rax = S_OK_HR;
}

/* ELF64_SHADER_DUMP=<dir>: keep the bytecode (and MSL) of every shader that does not compile */
static void shader_save_failed(const D3D11ShaderObj *sh, const char *msl) {
    const char *dir = getenv("ELF64_SHADER_DUMP");
    if (!dir || !*dir || !sh->bc_copy) return;
    char path[1200];
    snprintf(path, sizeof(path), "%s/fail_%p.dxbc", dir, (const void *)sh);
    FILE *f = fopen(path, "wb");
    if (f) { fwrite(sh->bc_copy, 1, sh->bc_len, f); fclose(f); }
    if (!msl) return;
    snprintf(path, sizeof(path), "%s/fail_%p.msl", dir, (const void *)sh);
    if ((f = fopen(path, "w"))) { fputs(msl, f); fclose(f); }
}

static void ensure_shader_compiled(D3D11DeviceObj *dev, D3D11ShaderObj *sh) {
    if (!dev || !sh || sh->compiled) return;
    sh->compiled = 1;
    int expect_pixel = sh->is_pixel;
    if (!sh->bc_copy || dxbc_to_msl(sh->bc_copy, sh->bc_len, &sh->info) != 0) {
        fprintf(stderr, "d3d11_metal: DXBC -> MSL translation failed (pixel=%d cs=%d)\n", expect_pixel, sh->is_compute);
        shader_save_failed(sh, NULL);
        return;
    }
    @autoreleasepool {
        NSString *src = sh->info.msl_source ? [NSString stringWithUTF8String:sh->info.msl_source] : nil;
        if (!src) { shader_save_failed(sh, NULL); return; }
        NSError *err = nil;
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        opts.fastMathEnabled = NO;
#pragma clang diagnostic pop
        opts.preserveInvariance = YES;
        id<MTLLibrary> lib = [dev->mtl_dev newLibraryWithSource:src options:opts error:&err];
        if (!lib) {
            fprintf(stderr, "d3d11_metal: MSL compile fallback (pixel=%d cs=%d): %.600s\n",
                    expect_pixel, sh->is_compute, err ? [[err localizedDescription] UTF8String] : "?");
            shader_save_failed(sh, sh->info.msl_source);
            if (sh->is_compute) return;
            /* shortcut: compile minimal passthrough MSL fallback when a complex SM5 shader uses unimplemented DXBC features */
            NSString *fb = expect_pixel
                ? @"#include <metal_stdlib>\nusing namespace metal;\nfragment float4 fs_main() { return float4(1.0); }\n"
                : @"#include <metal_stdlib>\nusing namespace metal;\nstruct VSOut { float4 p [[position]]; };\nvertex VSOut vs_main() { VSOut o; o.p = float4(0.0,0.0,0.0,1.0); return o; }\n";
            lib = [dev->mtl_dev newLibraryWithSource:fb options:nil error:nil];
        }
        if (sh->is_compute) {
            sh->mtl_fn = lib ? [lib newFunctionWithName:@"cs_main"] : nil;
            if (sh->mtl_fn) {
                NSError *cerr = nil;
                sh->mtl_cpso = [dev->mtl_dev newComputePipelineStateWithFunction:sh->mtl_fn error:&cerr];
                if (!sh->mtl_cpso) {
                    fprintf(stderr, "d3d11_metal: compute PSO error: %s\n",
                            cerr ? [[cerr localizedDescription] UTF8String] : "?");
                }
            }
        } else {
            sh->mtl_fn = lib ? [lib newFunctionWithName:(expect_pixel ? @"fs_main" : @"vs_main")] : nil;
            if (!expect_pixel && lib) sh->mtl_fn_layered = [lib newFunctionWithName:@"vs_main_layered"];
        }
    }
}

static void create_shader_common(CPU64 *c, int stage) {
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    const void *bc = (const void *)(uintptr_t)c->rdx;
    size_t bclen = (size_t)c->r8;
    uint64_t out_va = win64_arg_i(c, 4);
    if (!dev || !bc || bclen < 32 || !out_va) { c->rax = E_INVALIDARG_H; return; }
    if (memcmp(bc, "DXBC", 4) != 0) { c->rax = E_FAIL_HR; return; }

    D3D11ShaderObj *sh = (D3D11ShaderObj *)calloc(1, sizeof(D3D11ShaderObj));
    sh->bc_copy = (uint8_t *)malloc(bclen);
    if (!sh->bc_copy) { free(sh); c->rax = E_FAIL_HR; return; }
    memcpy(sh->bc_copy, bc, bclen);
    sh->bc_len = bclen;
    sh->is_pixel = (stage == 1);
    sh->is_compute = (stage == 2);
    sh->base.lpVtbl = g_vt_generic;
    sh->base.kind = (stage == 2) ? COM_CSHADER : (stage == 1 ? COM_PSHADER : COM_VSHADER);
    sh->base.refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)sh);
    c->rax = S_OK_HR;
}

static void dev_CreateVertexShader(CPU64 *c, void *ud)  { (void)ud; create_shader_common(c, 0); }
static void dev_CreatePixelShader(CPU64 *c, void *ud)   { (void)ud; create_shader_common(c, 1); }
static void dev_CreateComputeShader(CPU64 *c, void *ud) { (void)ud; create_shader_common(c, 2); }

static void dev_CreateGenericState(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_va = c->r8;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    ComBase *s = (ComBase *)calloc(1, sizeof(ComBase));
    s->lpVtbl = g_vt_generic; s->kind = COM_GENERIC_STATE; s->refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)s);
    c->rax = S_OK_HR;
}
static void srv_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    D3D11SRVObj *srv = (D3D11SRVObj *)(uintptr_t)c->rcx;
    if (srv && c->rdx) memcpy((void *)(uintptr_t)c->rdx, &srv->desc, sizeof(srv->desc));
}

static D3D11ShaderResourceViewDesc srv_default_texture_desc(const D3D11Texture2DObj *tex) {
    D3D11ShaderResourceViewDesc desc = {
        .format = tex->dxgi_fmt,
        .dimension = D3D11_SRV_DIMENSION_TEXTURE2D,
        .subresources = {0, tex->mip_levels, 0, 0},
    };
    if (tex->mtl_tex.textureType == MTLTextureType3D) {
        desc.dimension = D3D11_SRV_DIMENSION_TEXTURE3D;
    } else if (tex->is_cube) {
        desc.dimension = D3D11_SRV_DIMENSION_TEXTURECUBE;
    } else if (tex->array_size > 1) {
        desc.dimension = tex->is_1d ? D3D11_SRV_DIMENSION_TEXTURE1DARRAY : D3D11_SRV_DIMENSION_TEXTURE2DARRAY;
        desc.subresources[3] = tex->array_size;
    } else if (tex->is_1d) {
        desc.dimension = D3D11_SRV_DIMENSION_TEXTURE1D;
    }
    return desc;
}

static void dev_CreateShaderResourceView(CPU64 *c, void *ud) {
    (void)ud;
    ComBase *res = (ComBase *)(uintptr_t)c->rdx;
    uint64_t desc_va = c->r8;
    uint64_t out_va = c->r9;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11SRVObj *srv = (D3D11SRVObj *)calloc(1, sizeof(D3D11SRVObj));
    if (!srv) { c->rax = E_FAIL_HR; return; }
    srv->base.lpVtbl = g_vt_srv;
    srv->base.kind = COM_SRV;
    srv->base.refcount = 1;
    if (desc_va) memcpy(&srv->desc, (const void *)(uintptr_t)desc_va, sizeof(srv->desc));
    if (res && res->kind == COM_TEXTURE2D) {
        srv->tex = (D3D11Texture2DObj *)res;
        com_addref_obj(res);
        if (!desc_va) srv->desc = srv_default_texture_desc(srv->tex);
    } else if (res && res->kind == COM_BUFFER) {
        srv->buf = (D3D11BufferObj *)res;
        com_addref_obj(res);
        if (!desc_va) {
            srv->desc.dimension = D3D11_SRV_DIMENSION_BUFFER;
            if (srv->buf->structure_stride)
                srv->desc.subresources[1] = srv->buf->byte_width / srv->buf->structure_stride;
        }
        if (srv->desc.dimension == D3D11_SRV_DIMENSION_BUFFER ||
            srv->desc.dimension == D3D11_SRV_DIMENSION_BUFFEREX) {
            srv->buf_dxgi_fmt   = srv->desc.format;
            srv->buf_first_elem = srv->desc.subresources[0];
            srv->buf_num_elems  = srv->desc.subresources[1];
        }
    }
    W64(out_va, (uint64_t)(uintptr_t)srv);
    c->rax = S_OK_HR;
}

static void dev_CreateUnorderedAccessView(CPU64 *c, void *ud) {
    (void)ud;
    ComBase *res = (ComBase *)(uintptr_t)c->rdx;
    uint64_t desc_va = c->r8;
    uint64_t out_va = c->r9;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11SRVObj *uav = (D3D11SRVObj *)calloc(1, sizeof(D3D11SRVObj));
    uav->base.lpVtbl = g_vt_generic;
    uav->base.kind = COM_UAV;
    uav->base.refcount = 1;
    if (res && res->kind == COM_TEXTURE2D) {
        uav->tex = (D3D11Texture2DObj *)res;
        com_addref_obj(res);
        if (desc_va) {
            uint32_t d[5] = {0};
            memcpy(d, (const void *)(uintptr_t)desc_va, 20);
            uav->desc.format = d[0];
            uav->desc.dimension = d[1];
            uav->desc.subresources[0] = d[2]; /* MipSlice */
            uav->desc.subresources[1] = 1;    /* UAVs always target a single mip */
            uav->desc.subresources[2] = d[3]; /* FirstArraySlice / FirstWSlice */
            uav->desc.subresources[3] = d[4]; /* ArraySize / WSize */
        }
    } else if (res && res->kind == COM_BUFFER) {
        uav->buf = (D3D11BufferObj *)res;
        com_addref_obj(res);
        if (desc_va) {
            uint32_t fmt = R32(desc_va + 0);
            uint32_t dim = R32(desc_va + 4);
            if (dim == 1) {
                uav->desc.format = fmt;
                uav->desc.dimension = dim;
                uav->desc.subresources[0] = R32(desc_va + 8);
                uav->desc.subresources[1] = R32(desc_va + 12);
                uav->desc.subresources[2] = R32(desc_va + 16);
                uav->buf_dxgi_fmt   = fmt;
                uav->buf_first_elem = uav->desc.subresources[0];
                uav->buf_num_elems  = uav->desc.subresources[1];
            }
        }
    }
    W64(out_va, (uint64_t)(uintptr_t)uav);
    c->rax = S_OK_HR;
}

static id<MTLTexture> tex_view_as(D3D11Texture2DObj *t, uint8_t want_dim) {
    if (!t || !t->mtl_tex) return nil;
    MTLTextureType cur = t->mtl_tex.textureType;
    if (want_dim == 5 && cur == MTLTextureType2D) {
        if (!t->view_arr)
            t->view_arr = [t->mtl_tex newTextureViewWithPixelFormat:t->mtl_fmt textureType:MTLTextureType2DArray levels:NSMakeRange(0, t->mtl_tex.mipmapLevelCount) slices:NSMakeRange(0, 1)];
        return t->view_arr ? t->view_arr : t->mtl_tex;
    }
    if (want_dim == 6 && cur == MTLTextureTypeCube) {
        if (!t->view_arr)
            t->view_arr = [t->mtl_tex newTextureViewWithPixelFormat:t->mtl_fmt textureType:MTLTextureTypeCubeArray levels:NSMakeRange(0, t->mtl_tex.mipmapLevelCount) slices:NSMakeRange(0, 6)];
        return t->view_arr ? t->view_arr : t->mtl_tex;
    }
    if (want_dim == 2 && cur == MTLTextureType2DArray) {
        if (!t->view_single)
            t->view_single = [t->mtl_tex newTextureViewWithPixelFormat:t->mtl_fmt textureType:MTLTextureType2D levels:NSMakeRange(0, t->mtl_tex.mipmapLevelCount) slices:NSMakeRange(0, 1)];
        return t->view_single ? t->view_single : t->mtl_tex;
    }
    if (want_dim == 4 && cur == MTLTextureTypeCubeArray) {
        if (!t->view_single)
            t->view_single = [t->mtl_tex newTextureViewWithPixelFormat:t->mtl_fmt textureType:MTLTextureTypeCube levels:NSMakeRange(0, t->mtl_tex.mipmapLevelCount) slices:NSMakeRange(0, 6)];
        return t->view_single ? t->view_single : t->mtl_tex;
    }
    return t->mtl_tex;
}
static id<MTLTexture> srv_tex_view_ex(D3D11SRVObj *srv, uint8_t want_dim, int is_uav) {
    D3D11Texture2DObj *t = srv ? srv->tex : NULL;
    if (!t || !t->mtl_tex) return nil;
    MTLTextureType cur = t->mtl_tex.textureType;
    MTLTextureType want = cur;
    if (want_dim == 5 && cur == MTLTextureType2D) want = MTLTextureType2DArray;
    else if (want_dim == 2 && cur == MTLTextureType2DArray) want = MTLTextureType2D;
    else if (want_dim == 6 && cur == MTLTextureTypeCube) want = MTLTextureTypeCubeArray;
    else if (want_dim == 4 && cur == MTLTextureTypeCubeArray) want = MTLTextureTypeCube;

    NSUInteger total_mips = t->mtl_tex.mipmapLevelCount;
    NSUInteger total_slices = (cur == MTLTextureTypeCube) ? 6 :
                              (cur == MTLTextureTypeCubeArray ? t->mtl_tex.arrayLength * 6 :
                              (cur == MTLTextureType3D ? 1 : t->mtl_tex.arrayLength));
    if (total_mips == 0) total_mips = 1;
    if (total_slices == 0) total_slices = 1;

    NSUInteger mip0 = 0, mip_cnt = total_mips, sl0 = 0, sl_cnt = total_slices;
    if (srv->desc.dimension != 0) {
        uint32_t m0 = srv->desc.subresources[0];
        uint32_t mc = srv->desc.subresources[1];
        if (m0 < total_mips) mip0 = m0;
        if (is_uav) mip_cnt = 1;
        else if (mc != 0 && mc != 0xFFFFFFFFU && mip0 + mc <= total_mips) mip_cnt = mc;
        else mip_cnt = total_mips - mip0;
        if (cur != MTLTextureType3D && (srv->desc.dimension == 3 || srv->desc.dimension == 5 || srv->desc.dimension == 10)) {
            uint32_t s0 = srv->desc.subresources[2];
            uint32_t sc = srv->desc.subresources[3];
            if (srv->desc.dimension == 10) { s0 *= 6; sc = (sc == 0 || sc == 0xFFFFFFFFU) ? 0 : sc * 6; }
            if (s0 < total_slices) sl0 = s0;
            if (sc != 0 && sc != 0xFFFFFFFFU && sc <= total_slices - sl0) sl_cnt = sc;
            else sl_cnt = total_slices - sl0;
        }
    }
    if (want == MTLTextureType2D || want == MTLTextureType3D) sl_cnt = 1;
    else if (want == MTLTextureTypeCube && sl_cnt >= 6) sl_cnt = 6;
    if (sl0 + sl_cnt > total_slices) sl_cnt = (sl0 < total_slices) ? (total_slices - sl0) : 1;

    int is_stencil = (t->mtl_fmt == MTLPixelFormatDepth32Float_Stencil8 && (srv->desc.format == 22 || srv->desc.format == 47));
    MTLPixelFormat vfmt = is_stencil ? MTLPixelFormatX32_Stencil8 : dxgi_compat_view_fmt(t->mtl_fmt, srv->desc.format);
    if (vfmt == MTLPixelFormatInvalid) vfmt = t->mtl_fmt;

    if (vfmt != t->mtl_fmt || want != cur || mip0 != 0 || mip_cnt != total_mips || sl0 != 0 || sl_cnt != total_slices) {
        if (!srv->stencil_view || srv->stencil_view.textureType != want || srv->stencil_view.pixelFormat != vfmt ||
            srv->stencil_view.parentRelativeLevel != mip0 || srv->stencil_view.mipmapLevelCount != mip_cnt ||
            srv->stencil_view.parentRelativeSlice != sl0 ||
            (want != MTLTextureType3D && want != MTLTextureType2D && srv->stencil_view.arrayLength * (want == MTLTextureTypeCube || want == MTLTextureTypeCubeArray ? 6 : 1) != sl_cnt)) {
            MTL_DROP(srv->stencil_view);
            if (is_stencil) {
                srv->stencil_view = [t->mtl_tex newTextureViewWithPixelFormat:vfmt textureType:want
                                                                      levels:NSMakeRange(mip0, mip_cnt)
                                                                      slices:NSMakeRange(sl0, sl_cnt)
                                                                     swizzle:MTLTextureSwizzleChannelsMake(MTLTextureSwizzleZero, MTLTextureSwizzleRed, MTLTextureSwizzleZero, MTLTextureSwizzleOne)];
            } else {
                srv->stencil_view = [t->mtl_tex newTextureViewWithPixelFormat:vfmt textureType:want
                                                                      levels:NSMakeRange(mip0, mip_cnt)
                                                                      slices:NSMakeRange(sl0, sl_cnt)];
            }
        }
        if (srv->stencil_view) return srv->stencil_view;
    }
    return tex_view_as(t, want_dim);
}
static id<MTLTexture> srv_tex_view(D3D11SRVObj *srv, uint8_t want_dim) {
    return srv_tex_view_ex(srv, want_dim, 0);
}
static NSUInteger srv_buf_byte_offset(const D3D11SRVObj *v) {
    if (!v || !v->buf || !v->buf_first_elem) return 0;
    int is_raw = (v->desc.dimension == D3D11_SRV_DIMENSION_BUFFEREX || v->base.kind == COM_UAV) &&
                 (v->desc.subresources[2] & 1U);
    NSUInteger elem_sz = v->buf->structure_stride ? v->buf->structure_stride
                       : (is_raw ? 4U : (v->buf_dxgi_fmt ? dxgi_bpp(v->buf_dxgi_fmt) : 4U));
    if (elem_sz == 0) elem_sz = 4U;
    NSUInteger off = (NSUInteger)v->buf_first_elem * elem_sz;
    return (off < v->buf->byte_width && (off & 3U) == 0) ? off : 0;
}

static id<MTLTexture> srv_get_texbuf(D3D11DeviceObj *dev, D3D11SRVObj *srv) {
    if (!dev || !srv || !srv->buf || !srv->buf->mtl_buf || !srv->buf_dxgi_fmt) return nil;
    uint32_t slot = srv->buf->ring_idx & 3U;
    id<MTLBuffer> mb = srv->buf->mtl_buf;
    if (srv->tbuf_src[slot] == mb && srv->tbuf_cache[slot]) return srv->tbuf_cache[slot];
    MTLPixelFormat mfmt = dxgi_to_mtl_pixel(srv->buf_dxgi_fmt);
    if (srv->buf_dxgi_fmt == 39) mfmt = MTLPixelFormatR32Uint; /* R32_TYPELESS raw buffer */
    else if (mfmt == MTLPixelFormatInvalid || mtl_is_depth_fmt(mfmt)) return nil;
    uint32_t bpp = mtl_min_row_pitch(mfmt, 1);
    if (bpp == 0) return nil;
    NSUInteger align = [dev->mtl_dev minimumTextureBufferAlignmentForPixelFormat:mfmt];
    if (align < bpp) align = bpp;
    NSUInteger buflen = [mb length];
    NSUInteger off = (NSUInteger)srv->buf_first_elem * bpp;
    if (off >= buflen || (align > 1 && (off % align) != 0)) return nil;
    NSUInteger max_elems = (buflen - off) / bpp;
    NSUInteger cnt = srv->buf_num_elems ? (NSUInteger)srv->buf_num_elems : max_elems;
    if (cnt > max_elems) cnt = max_elems;
    if (cnt == 0) return nil;
    NSUInteger bpr = ((cnt * bpp) + align - 1) & ~(align - 1);
    if (off + bpr > buflen) {
        bpr = ((buflen - off) / align) * align;
        cnt = bpr / bpp;
        if (cnt == 0) return nil;
    }
    MTLTextureDescriptor *td = [[MTLTextureDescriptor alloc] init];
    td.textureType = MTLTextureTypeTextureBuffer;
    td.pixelFormat = mfmt;
    td.width = cnt;
    td.resourceOptions = mb.resourceOptions;
    td.usage = MTLTextureUsageShaderRead | (mtl_is_srgb_fmt(mfmt) ? 0 : MTLTextureUsageShaderWrite);
    id<MTLTexture> tb = [mb newTextureWithDescriptor:td offset:off bytesPerRow:bpr];
    MTL_DROP(td);
    MTL_DROP(srv->tbuf_cache[slot]);
    srv->tbuf_src[slot] = mb;
    srv->tbuf_cache[slot] = tb;
    return tb;
}

static id<MTLTexture> dsv_mtl_tex(D3D11DSVObj *dsv) {
    if (!dsv) return nil;
    return dsv->mtl_view ? dsv->mtl_view : (dsv->tex ? dsv->tex->mtl_tex : nil);
}

static void dev_CreateDepthStencilView(CPU64 *c, void *ud) {
    (void)ud;
    ComBase *res = (ComBase *)(uintptr_t)c->rdx;
    uint64_t desc_va = c->r8;
    uint64_t out_va = c->r9;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11DSVObj *dsv = (D3D11DSVObj *)calloc(1, sizeof(D3D11DSVObj));
    dsv->base.lpVtbl = g_vt_generic;
    dsv->base.kind = COM_DSV;
    dsv->base.refcount = 1;
    if (res && res->kind == COM_TEXTURE2D) {
        D3D11Texture2DObj *tex = (D3D11Texture2DObj *)res;
        dsv->tex = tex;
        com_addref_obj(res);
        if (desc_va && tex->mtl_tex) {
            uint32_t dim = R32(desc_va + 4);
            NSUInteger total_mips = tex->mtl_tex.mipmapLevelCount ? tex->mtl_tex.mipmapLevelCount : 1;
            MTLTextureType cur = tex->mtl_tex.textureType;
            NSUInteger total_slices = (cur == MTLTextureTypeCube) ? 6 :
                                      (cur == MTLTextureTypeCubeArray ? tex->mtl_tex.arrayLength * 6 :
                                      (cur == MTLTextureType3D ? 1 : tex->mtl_tex.arrayLength));
            if (total_slices == 0) total_slices = 1;
            uint32_t mip0 = 0, sl0 = 0, sl_cnt = (uint32_t)total_slices;
            if (dim == 1 || dim == 2 || dim == 3 || dim == 4) {
                uint32_t rm = R32(desc_va + 12);
                if (rm < total_mips) mip0 = rm;
            }
            if (dim == 2 || dim == 4) {
                uint32_t s0 = R32(desc_va + 16), sc = R32(desc_va + 20);
                if (s0 < total_slices) sl0 = s0;
                if (sc != 0 && sc != 0xFFFFFFFFU && sc <= total_slices - sl0) sl_cnt = sc;
                else sl_cnt = (uint32_t)(total_slices - sl0);
            } else if (dim == 6) {
                uint32_t s0 = R32(desc_va + 12), sc = R32(desc_va + 16);
                if (s0 < total_slices) sl0 = s0;
                if (sc != 0 && sc != 0xFFFFFFFFU && sc <= total_slices - sl0) sl_cnt = sc;
                else sl_cnt = (uint32_t)(total_slices - sl0);
            }
            dsv->mip_slice = mip0;
            dsv->first_slice = sl0;
            if (mip0 > 0 || total_mips > 1 || sl0 > 0 || sl_cnt != total_slices) {
                MTLTextureType vtype = cur;
                if ((cur == MTLTextureTypeCube || cur == MTLTextureTypeCubeArray) && (sl_cnt % 6) != 0)
                    vtype = (sl_cnt == 1) ? MTLTextureType2D : MTLTextureType2DArray;
                else if (cur == MTLTextureType2DArray && sl_cnt == 1)
                    vtype = MTLTextureType2D;
                dsv->mtl_view = [tex->mtl_tex newTextureViewWithPixelFormat:tex->mtl_fmt
                                                               textureType:vtype
                                                                    levels:NSMakeRange(mip0, 1)
                                                                    slices:NSMakeRange(sl0, sl_cnt)];
            }
        }
    }
    W64(out_va, (uint64_t)(uintptr_t)dsv);
    c->rax = S_OK_HR;
}

static MTLSamplerAddressMode d3d_to_mtl_addr(uint32_t a) {
    switch (a) {
        case 2: return MTLSamplerAddressModeMirrorRepeat;
        case 3: return MTLSamplerAddressModeClampToEdge;
        case 4: return MTLSamplerAddressModeClampToBorderColor;
        case 1: default: return MTLSamplerAddressModeRepeat;
    }
}

static void dev_CreateSamplerState(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx;
    uint64_t out_va  = c->r8;
    if (!dev || !out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11SamplerObj *smp = (D3D11SamplerObj *)calloc(1, sizeof(D3D11SamplerObj));
    smp->base.lpVtbl = g_vt_generic;
    smp->base.kind = COM_SAMPLER;
    smp->base.refcount = 1;
    @autoreleasepool {
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        if (desc_va) {
            uint32_t filt = R32(desc_va + 0);
            uint32_t au = R32(desc_va + 4), av = R32(desc_va + 8), aw = R32(desc_va + 12);
            uint32_t max_aniso = R32(desc_va + 20);
            uint32_t cmp_fn = R32(desc_va + 24);
            smp->cmp_func = (cmp_fn >= 1 && cmp_fn <= 8) ? cmp_fn : 4U;
            float min_lod = 0.0f, max_lod = 1000.0f;
            memcpy(&min_lod, (const void *)(uintptr_t)(desc_va + 44), 4);
            memcpy(&max_lod, (const void *)(uintptr_t)(desc_va + 48), 4);
            if (!(min_lod >= 0.0f)) min_lod = 0.0f;
            if (!(max_lod >= min_lod)) max_lod = min_lod;
            int is_aniso  = (filt == 0x55 || filt == 0xd5 || filt == 0x155);
            int point_min = (!is_aniso && (filt & 0x10) == 0);
            int point_mag = (!is_aniso && (filt & 0x04) == 0);
            int point_mip = (!is_aniso && (filt & 0x01) == 0);
            sd.minFilter = point_min ? MTLSamplerMinMagFilterNearest : MTLSamplerMinMagFilterLinear;
            sd.magFilter = point_mag ? MTLSamplerMinMagFilterNearest : MTLSamplerMinMagFilterLinear;
            if (!point_min || !point_mag) smp->cmp_func |= 0x100U; /* comparison results are filtered */
            sd.mipFilter = point_mip ? MTLSamplerMipFilterNearest : MTLSamplerMipFilterLinear;
            sd.maxAnisotropy = is_aniso ? (max_aniso < 1 ? 1 : (max_aniso > 16 ? 16 : max_aniso)) : 1;
            sd.lodMinClamp = min_lod;
            sd.lodMaxClamp = max_lod;
            sd.sAddressMode = d3d_to_mtl_addr(au);
            sd.tAddressMode = d3d_to_mtl_addr(av);
            sd.rAddressMode = d3d_to_mtl_addr(aw);
            if (au == 4 || av == 4 || aw == 4) {
                float br = 0.0f, bg = 0.0f, bb = 0.0f, ba = 0.0f;
                memcpy(&br, (const void *)(uintptr_t)(desc_va + 28), 4);
                memcpy(&bg, (const void *)(uintptr_t)(desc_va + 32), 4);
                memcpy(&bb, (const void *)(uintptr_t)(desc_va + 36), 4);
                memcpy(&ba, (const void *)(uintptr_t)(desc_va + 40), 4);
                sd.borderColor = (ba < 0.5f) ? MTLSamplerBorderColorTransparentBlack
                               : ((br + bg + bb > 1.5f) ? MTLSamplerBorderColorOpaqueWhite
                                                        : MTLSamplerBorderColorOpaqueBlack);
            }
        } else {
            smp->cmp_func = 4U;
            sd.minFilter = MTLSamplerMinMagFilterLinear;
            sd.magFilter = MTLSamplerMinMagFilterLinear;
            sd.mipFilter = MTLSamplerMipFilterLinear;
            sd.sAddressMode = MTLSamplerAddressModeClampToEdge;
            sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
        }
        smp->mtl_sampler = [dev->mtl_dev newSamplerStateWithDescriptor:sd];
        sd.mipFilter = MTLSamplerMipFilterNotMipmapped;
        sd.maxAnisotropy = 1;
        sd.lodMinClamp = 0.0f;
        sd.lodMaxClamp = 0.0f;
        smp->mtl_sampler_nomip = [dev->mtl_dev newSamplerStateWithDescriptor:sd];
    }
    W64(out_va, (uint64_t)(uintptr_t)smp);
    c->rax = S_OK_HR;
}

static void dev_GetFeatureLevel(CPU64 *c, void *ud) { (void)ud; c->rax = 0xb000; /* D3D_FEATURE_LEVEL_11_0 */ }
static void dev_GetImmediateContext(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    if (dev && c->rdx) {
        com_addref_obj(&dev->imm_ctx->base);
        W64(c->rdx, (uint64_t)(uintptr_t)dev->imm_ctx);
    }
}

/* ---- ID3D11DeviceContext methods ---- */
static void ctx_VSSetConstantBuffers(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 14; i++)
        ctx->vs_cbs[start + i] = arr ? (D3D11BufferObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void ctx_PSSetConstantBuffers(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 14; i++)
        ctx->ps_cbs[start + i] = arr ? (D3D11BufferObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void ctx_VSSetShader(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    d3d11_lock();
    ctx->vs = (D3D11ShaderObj *)(uintptr_t)c->rdx;
    d3d11_unlock();
}
static void ctx_PSSetShader(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    d3d11_lock();
    ctx->ps = (D3D11ShaderObj *)(uintptr_t)c->rdx;
    d3d11_unlock();
}
static void ctx_IASetInputLayout(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    d3d11_lock();
    ctx->layout = (D3D11InputLayoutObj *)(uintptr_t)c->rdx;
    d3d11_unlock();
}
static void ctx_IASetVertexBuffers(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t bufs_va = c->r9;
    uint64_t strides_va = win64_arg_i(c, 4);
    uint64_t offsets_va = win64_arg_i(c, 5);
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 16; i++) {
        ctx->vbs[start + i] = bufs_va ? (D3D11BufferObj *)(uintptr_t)R64(bufs_va + i * 8ULL) : NULL;
        ctx->vb_strides[start + i] = strides_va ? R32(strides_va + i * 4ULL) : 0;
        ctx->vb_offsets[start + i] = offsets_va ? R32(offsets_va + i * 4ULL) : 0;
    }
    d3d11_unlock();
}
static void ctx_IASetIndexBuffer(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    d3d11_lock();
    ctx->ib = (D3D11BufferObj *)(uintptr_t)c->rdx;
    ctx->ib_fmt = (uint32_t)c->r8;
    ctx->ib_offset = (uint32_t)c->r9;
    d3d11_unlock();
}
static void ctx_IASetPrimitiveTopology(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    d3d11_lock();
    ctx->topology = (uint32_t)c->rdx;
    d3d11_unlock();
}
static void ctx_PSSetShaderResources(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 32; i++)
        ctx->ps_srvs[start + i] = arr ? (D3D11SRVObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void ctx_PSSetSamplers(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 16; i++)
        ctx->ps_samplers[start + i] = arr ? (D3D11SamplerObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void ctx_VSSetShaderResources(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 32; i++)
        ctx->vs_srvs[start + i] = arr ? (D3D11SRVObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void ctx_VSSetSamplers(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 16; i++)
        ctx->vs_samplers[start + i] = arr ? (D3D11SamplerObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void dev_CreateBlendState(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t desc_va = c->rdx;
    uint64_t out_va  = c->r8;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11BlendStateObj *bs = (D3D11BlendStateObj *)calloc(1, sizeof(D3D11BlendStateObj));
    bs->base.lpVtbl = g_vt_generic; bs->base.kind = COM_BLEND_STATE; bs->base.refcount = 1;
    for (int i = 0; i < 8; i++) bs->rt[i].write_mask = 0xF;
    if (desc_va) {
        bs->independent_blend = R32(desc_va + 4) != 0;
        int n = bs->independent_blend ? 8 : 1;
        for (int i = 0; i < n; i++) {
            uint64_t r = desc_va + 8ULL + (uint64_t)i * 32ULL;
            bs->rt[i].blend_enable    = R32(r + 0) != 0;
            bs->rt[i].src_blend       = R32(r + 4);
            bs->rt[i].dst_blend       = R32(r + 8);
            bs->rt[i].blend_op        = R32(r + 12);
            bs->rt[i].src_blend_alpha = R32(r + 16);
            bs->rt[i].dst_blend_alpha = R32(r + 20);
            bs->rt[i].blend_op_alpha  = R32(r + 24);
            bs->rt[i].write_mask      = R8(r + 28);
        }
        if (!bs->independent_blend) {
            for (int i = 1; i < 8; i++) bs->rt[i] = bs->rt[0];
        }
    }
    W64(out_va, (uint64_t)(uintptr_t)bs);
    c->rax = S_OK_HR;
}
static void dev_CreateBlendState1(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t desc_va = c->rdx;
    uint64_t out_va  = c->r8;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11BlendStateObj *bs = (D3D11BlendStateObj *)calloc(1, sizeof(D3D11BlendStateObj));
    bs->base.lpVtbl = g_vt_generic; bs->base.kind = COM_BLEND_STATE; bs->base.refcount = 1;
    for (int i = 0; i < 8; i++) bs->rt[i].write_mask = 0xF;
    if (desc_va) {
        bs->independent_blend = R32(desc_va + 4) != 0;
        int n = bs->independent_blend ? 8 : 1;
        for (int i = 0; i < n; i++) {
            uint64_t r = desc_va + 8ULL + (uint64_t)i * 40ULL; /* D3D11_RENDER_TARGET_BLEND_DESC1 */
            bs->rt[i].blend_enable    = R32(r + 0) != 0;
            bs->rt[i].src_blend       = R32(r + 8);
            bs->rt[i].dst_blend       = R32(r + 12);
            bs->rt[i].blend_op        = R32(r + 16);
            bs->rt[i].src_blend_alpha = R32(r + 20);
            bs->rt[i].dst_blend_alpha = R32(r + 24);
            bs->rt[i].blend_op_alpha  = R32(r + 28);
            bs->rt[i].write_mask      = R8(r + 36);
        }
        if (!bs->independent_blend) {
            for (int i = 1; i < 8; i++) bs->rt[i] = bs->rt[0];
        }
    }
    W64(out_va, (uint64_t)(uintptr_t)bs);
    c->rax = S_OK_HR;
}

static MTLStencilOperation d3d_to_mtl_stencil_op(uint32_t op) {
    switch (op) {
        case 2: return MTLStencilOperationZero;
        case 3: return MTLStencilOperationReplace;
        case 4: return MTLStencilOperationIncrementClamp;
        case 5: return MTLStencilOperationDecrementClamp;
        case 6: return MTLStencilOperationInvert;
        case 7: return MTLStencilOperationIncrementWrap;
        case 8: return MTLStencilOperationDecrementWrap;
        case 1: default: return MTLStencilOperationKeep;
    }
}

static void dev_CreateDepthStencilState(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx;
    uint64_t out_va  = c->r8;
    if (!dev || !out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11DepthStencilStateObj *ds = (D3D11DepthStencilStateObj *)calloc(1, sizeof(D3D11DepthStencilStateObj));
    ds->base.lpVtbl = g_vt_generic; ds->base.kind = COM_DEPTH_STENCIL_STATE; ds->base.refcount = 1;
    @autoreleasepool {
        MTLDepthStencilDescriptor *d = [[MTLDepthStencilDescriptor alloc] init];
        int depth_en = desc_va ? (R32(desc_va + 0) != 0) : 1;
        uint32_t wmask = desc_va ? R32(desc_va + 4) : 1;
        uint32_t dfunc = desc_va ? R32(desc_va + 8) : 2; /* LESS */
        d.depthCompareFunction = depth_en ? d3d_to_mtl_cmp(dfunc) : MTLCompareFunctionAlways;
        d.depthWriteEnabled = (depth_en && wmask != 0) ? YES : NO;
        if (desc_va && R32(desc_va + 12) != 0 /* StencilEnable */) {
            uint8_t rmask = R8(desc_va + 16);
            uint8_t smask = R8(desc_va + 17);
            MTLStencilDescriptor *f = [[MTLStencilDescriptor alloc] init];
            f.stencilFailureOperation   = d3d_to_mtl_stencil_op(R32(desc_va + 20));
            f.depthFailureOperation     = d3d_to_mtl_stencil_op(R32(desc_va + 24));
            f.depthStencilPassOperation = d3d_to_mtl_stencil_op(R32(desc_va + 28));
            f.stencilCompareFunction    = d3d_to_mtl_cmp(R32(desc_va + 32));
            f.readMask  = rmask;
            f.writeMask = smask;
            MTLStencilDescriptor *b = [[MTLStencilDescriptor alloc] init];
            b.stencilFailureOperation   = d3d_to_mtl_stencil_op(R32(desc_va + 36));
            b.depthFailureOperation     = d3d_to_mtl_stencil_op(R32(desc_va + 40));
            b.depthStencilPassOperation = d3d_to_mtl_stencil_op(R32(desc_va + 44));
            b.stencilCompareFunction    = d3d_to_mtl_cmp(R32(desc_va + 48));
            b.readMask  = rmask;
            b.writeMask = smask;
            d.frontFaceStencil = f;
            d.backFaceStencil  = b;
        }
        ds->mtl_dss = [dev->mtl_dev newDepthStencilStateWithDescriptor:d];
    }
    W64(out_va, (uint64_t)(uintptr_t)ds);
    c->rax = S_OK_HR;
}

static void dev_CreateRasterizerState(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t desc_va = c->rdx;
    uint64_t out_va  = c->r8;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    D3D11RasterizerStateObj *rs = (D3D11RasterizerStateObj *)calloc(1, sizeof(D3D11RasterizerStateObj));
    rs->base.lpVtbl = g_vt_generic; rs->base.kind = COM_RASTERIZER_STATE; rs->base.refcount = 1;
    rs->cull_mode      = desc_va ? R32(desc_va + 4) : 3; /* D3D11_CULL_BACK */
    rs->front_ccw      = desc_va ? (R32(desc_va + 8) != 0) : 0;
    if (desc_va) {
        rs->depth_bias = (int32_t)R32(desc_va + 12);
        uint32_t bc = R32(desc_va + 16), sb = R32(desc_va + 20);
        memcpy(&rs->depth_bias_clamp, &bc, 4);
        memcpy(&rs->slope_depth_bias, &sb, 4);
        rs->depth_clamp = R32(desc_va + 24) == 0;
    }
    rs->scissor_enable = desc_va ? (R32(desc_va + 28) != 0) : 0;
    W64(out_va, (uint64_t)(uintptr_t)rs);
    c->rax = S_OK_HR;
}

static void ctx_OMSetBlendState(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    d3d11_lock();
    ctx->blend_state = (b && b->kind == COM_BLEND_STATE) ? (D3D11BlendStateObj *)b : NULL;
    if (c->r8) {
        memcpy(ctx->blend_factor, (const void *)(uintptr_t)c->r8, 16);
        ctx->has_blend_factor = 1;
    } else {
        ctx->blend_factor[0] = ctx->blend_factor[1] = ctx->blend_factor[2] = ctx->blend_factor[3] = 1.0f;
        ctx->has_blend_factor = 0;
    }
    d3d11_unlock();
}
static void ctx_OMSetDepthStencilState(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    d3d11_lock();
    ctx->ds_state = (b && b->kind == COM_DEPTH_STENCIL_STATE) ? (D3D11DepthStencilStateObj *)b : NULL;
    ctx->stencil_ref = (uint32_t)c->r8;
    d3d11_unlock();
}
static void ctx_RSSetState(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    d3d11_lock();
    ctx->rs_state = (b && b->kind == COM_RASTERIZER_STATE) ? (D3D11RasterizerStateObj *)b : NULL;
    d3d11_unlock();
}
static void ctx_RSSetScissorRects(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t num = (uint32_t)c->rdx;
    uint64_t rva = c->r8;
    d3d11_lock();
    if (num > 0 && rva) {
        ctx->sc_l = (int32_t)R32(rva + 0); ctx->sc_t = (int32_t)R32(rva + 4);
        ctx->sc_r = (int32_t)R32(rva + 8); ctx->sc_b = (int32_t)R32(rva + 12);
        ctx->has_scissor = 1;
    } else {
        ctx->has_scissor = 0;
    }
    d3d11_unlock();
}

static void ctx_OMSetRenderTargets(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t num = (uint32_t)c->rdx;
    uint64_t rtvs_va = c->r8;
    if (num > 8) num = 8;
    d3d11_lock();
    ctx->num_rtvs = (int)num;
    for (uint32_t i = 0; i < num; i++) {
        ctx->rtvs[i] = rtvs_va ? (D3D11RTVObj *)(uintptr_t)R64(rtvs_va + i * 8ULL) : NULL;
    }
    ComBase *dsv = (ComBase *)(uintptr_t)c->r9;
    ctx->dsv = (dsv && dsv->kind == COM_DSV) ? (D3D11DSVObj *)dsv : NULL;
    d3d11_unlock();
}
static id<MTLBuffer> uav_ensure_ctr_buf(D3D11DeviceObj *dev, D3D11SRVObj *u) {
    if (!dev || !u) return nil;
    if (!u->counter_buf) {
        u->counter_buf = [dev->mtl_dev newBufferWithLength:4 options:MTLResourceStorageModeShared];
        if (u->counter_buf) memset([u->counter_buf contents], 0, 4);
    }
    return u->counter_buf;
}
static void ctx_flush_gpu(D3D11ContextObj *ctx, int wait);
static void uav_set_init_count(D3D11ContextObj *ctx, D3D11SRVObj *u, uint32_t init_cnt) {
    if (!ctx || !u || init_cnt == 0xFFFFFFFFU) return;
    if (ctx->pending_cb || ctx->last_cb) ctx_flush_gpu(ctx, 1);
    id<MTLBuffer> cb = uav_ensure_ctr_buf(ctx->dev, u);
    if (cb) memcpy([cb contents], &init_cnt, 4);
}
static void ctx_OMSetRenderTargetsAndUAVs(CPU64 *c, void *ud) {
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    if ((uint32_t)c->rdx != 0xFFFFFFFFU) ctx_OMSetRenderTargets(c, ud);
    uint32_t uav_start = R32(c->rsp + 0x28ULL);
    uint32_t num_uavs = R32(c->rsp + 0x30ULL);
    uint64_t uavs_va = R64(c->rsp + 0x38ULL);
    uint64_t init_va = R64(c->rsp + 0x40ULL);
    if (ctx && num_uavs != 0xFFFFFFFFU && num_uavs > 0) {
        d3d11_lock();
        for (uint32_t i = 0; i < num_uavs && uav_start + i < 8; i++) {
            D3D11SRVObj *u = uavs_va ? (D3D11SRVObj *)(uintptr_t)R64(uavs_va + i * 8ULL) : NULL;
            ctx->ps_uavs[uav_start + i] = u;
            if (init_va && u) uav_set_init_count(ctx, u, R32(init_va + i * 4ULL));
        }
        d3d11_unlock();
    }
}
static void ctx_OMGetRenderTargets(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t num = (uint32_t)c->rdx;
    uint64_t rtvs_va = c->r8;
    uint64_t dsv_va = c->r9;
    d3d11_lock();
    if (rtvs_va && num > 0) {
        if (num > 8) num = 8;
        for (uint32_t i = 0; i < num; i++) {
            D3D11RTVObj *r = (ctx && (int)i < ctx->num_rtvs) ? ctx->rtvs[i] : NULL;
            if (r) com_addref_obj(&r->base);
            W64(rtvs_va + i * 8ULL, (uint64_t)(uintptr_t)r);
        }
    }
    if (dsv_va) {
        D3D11DSVObj *d = ctx ? ctx->dsv : NULL;
        if (d) com_addref_obj(&d->base);
        W64(dsv_va, (uint64_t)(uintptr_t)d);
    }
    d3d11_unlock();
}
static void ctx_RSSetViewports(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t num = (uint32_t)c->rdx;
    uint64_t vp_va = c->r8;
    d3d11_lock();
    if (num > 0 && vp_va) {
        memcpy(&ctx->vp_x, (const void *)(uintptr_t)vp_va, 24);
        ctx->has_vp = 1;
    }
    d3d11_unlock();
}


static void ctx_end_pass(D3D11ContextObj *ctx) {
    if (!ctx || !ctx->active_enc) return;
    [ctx->active_enc endEncoding];
    ctx->active_enc = nil;
    ctx->enc_nrt = 0;
    ctx->enc_dt = NULL;
    for (int i = 0; i < 8; i++) ctx->enc_rt[i] = NULL;
}

static id<MTLCommandBuffer> ctx_ensure_cb(D3D11ContextObj *ctx) {
    if (!ctx->pending_cb) ctx->pending_cb = [ctx->dev->mtl_queue commandBuffer];
    return ctx->pending_cb;
}

static void ctx_flush_gpu(D3D11ContextObj *ctx, int wait) {
    if (!ctx) return;
    ctx_end_pass(ctx);
    if (ctx->pending_cb) {
        id<MTLCommandBuffer> cb = ctx->pending_cb;
        ctx->pending_cb = nil;
        [cb commit];
        ctx->last_cb = cb;
    }
    if (wait && ctx->last_cb) {
        [ctx->last_cb waitUntilCompleted];
        ctx->last_cb = nil;
    }
}




static uint32_t g_dbg_draws = 0, g_dbg_clears = 0, g_dbg_pso_fail = 0, g_dbg_frames = 0;

static void ctx_ClearRenderTargetView(CPU64 *c, void *ud) {
    (void)ud;
    g_dbg_clears++;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    D3D11RTVObj *rtv = (D3D11RTVObj *)(uintptr_t)c->rdx;
    if (getenv("ELF64_GFX_PROBE") && g_dbg_frames == (uint32_t)atoi(getenv("ELF64_GFX_PROBE")) && rtv && rtv->tex) {
        float cr = c->r8 ? *(const float *)(uintptr_t)c->r8 : 0, cg = c->r8 ? *(const float *)(uintptr_t)(c->r8 + 4) : 0;
        float cb = c->r8 ? *(const float *)(uintptr_t)(c->r8 + 8) : 0, ca = c->r8 ? *(const float *)(uintptr_t)(c->r8 + 12) : 0;
        fprintf(stderr, "[gpu-clear] tex=%p(%ux%u fmt=%u) rgba=(%.2f,%.2f,%.2f,%.2f)\n",
                (void *)rtv->tex, rtv->tex->width, rtv->tex->height, rtv->tex->dxgi_fmt, cr, cg, cb, ca);
    }
    uint64_t col_va = c->r8;
    if (!ctx || !rtv || !rtv->tex || !col_va) return;
    float rgba[4];
    memcpy(rgba, (const void *)(uintptr_t)col_va, 16);
    d3d11_lock();
    @autoreleasepool {
        ctx_end_pass(ctx);
        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
        rpd.colorAttachments[0].texture = rtv_mtl_tex(rtv);
        if (rtv->one_plane) rpd.colorAttachments[0].depthPlane = rtv->first_slice;
        rpd.renderTargetArrayLength = rtv_layers(rtv);
        rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
        rpd.colorAttachments[0].clearColor = MTLClearColorMake(rgba[0], rgba[1], rgba[2], rgba[3]);
        id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
        id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
        [enc endEncoding];
    }
    d3d11_unlock();
}

static void d3d11_fill_bufinfo(D3D11SRVObj *const srvs[32], D3D11SRVObj *const uavs[8], uint32_t out[40]) {
    memset(out, 0, 40 * sizeof(uint32_t));
    for (int i = 0; i < 32; i++) {
        D3D11SRVObj *s = srvs[i];
        if (!s || !s->buf) continue;
        if (s->buf_num_elems) out[i] = s->buf_num_elems;
        else if (s->buf->structure_stride) out[i] = s->buf->byte_width / s->buf->structure_stride;
        else out[i] = s->buf->byte_width;
    }
    for (int i = 0; i < 8; i++) {
        D3D11SRVObj *u = uavs ? uavs[i] : NULL;
        if (!u || !u->buf) continue;
        if (u->buf_num_elems) out[32 + i] = u->buf_num_elems;
        else if (u->buf->structure_stride) out[32 + i] = u->buf->byte_width / u->buf->structure_stride;
        else out[32 + i] = u->buf->byte_width;
    }
}

static void ctx_clear_uav_common(CPU64 *c, int is_float) {
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    uint64_t val_va = c->r8;
    if (!ctx || !b || b->kind != COM_UAV || !val_va) return;
    D3D11SRVObj *u = (D3D11SRVObj *)b;
    uint32_t uv[4];
    float fv[4];
    memcpy(uv, (const void *)(uintptr_t)val_va, 16);
    memcpy(fv, (const void *)(uintptr_t)val_va, 16);
    d3d11_lock();
    if (u->buf && u->buf->mtl_buf) {
        ctx_flush_gpu(ctx, 1);
        uint8_t *dst = (uint8_t *)[u->buf->mtl_buf contents];
        uint32_t len = u->buf->byte_width;
        uint32_t bpp = u->buf_dxgi_fmt ? dxgi_bpp(u->buf_dxgi_fmt) : 4U;
        uint32_t off = u->buf_dxgi_fmt ? (u->buf_first_elem * bpp) : 0U;
        if (u->buf_dxgi_fmt && u->buf_num_elems) {
            uint64_t end64 = (uint64_t)off + (uint64_t)u->buf_num_elems * bpp;
            if (end64 < len) len = (uint32_t)end64;
        }
        if (off < len) {
            if (uv[0] == 0 && (!u->buf_dxgi_fmt || (uv[1] == 0 && uv[2] == 0 && uv[3] == 0))) {
                memset(dst + off, 0, len - off);
            } else if (!u->buf_dxgi_fmt || bpp == 4U) {
                uint32_t *p = (uint32_t *)(dst + off), n = (len - off) / 4U;
                for (uint32_t i = 0; i < n; i++) p[i] = uv[0];
            } else if (bpp == 1U) {
                memset(dst + off, (uint8_t)uv[0], len - off);
            } else if (bpp == 2U) {
                uint16_t *p = (uint16_t *)(dst + off), n = (len - off) / 2U;
                for (uint32_t i = 0; i < n; i++) p[i] = (uint16_t)uv[0];
            } else {
                uint32_t *p = (uint32_t *)(dst + off), n = (len - off) / 4U, ncomp = bpp >= 16U ? 4U : 2U;
                for (uint32_t i = 0; i < n; i++) p[i] = uv[i % ncomp];
            }
        }
    } else if (u->tex && u->tex->mtl_tex && !mtl_is_depth_fmt(u->tex->mtl_fmt)) {
        id<MTLTexture> vt = srv_tex_view_ex(u, 0, 1);
        if (!vt) vt = u->tex->mtl_tex;
        if (is_float && (vt.usage & MTLTextureUsageRenderTarget)) {
            @autoreleasepool {
                ctx_end_pass(ctx);
                id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
                NSUInteger depth = (vt.textureType == MTLTextureType3D) ? vt.depth : 1;
                NSUInteger slices = (vt.textureType == MTLTextureTypeCube) ? 6
                                  : (vt.textureType == MTLTextureTypeCubeArray ? vt.arrayLength * 6
                                  : (vt.textureType == MTLTextureType3D ? 1 : vt.arrayLength));
                if (slices == 0) slices = 1;
                for (NSUInteger sl = 0; sl < slices; sl++) {
                    for (NSUInteger z = 0; z < depth; z++) {
                        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                        rpd.colorAttachments[0].texture = vt;
                        rpd.colorAttachments[0].slice = sl;
                        if (vt.textureType == MTLTextureType3D) rpd.colorAttachments[0].depthPlane = z;
                        rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
                        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
                        rpd.colorAttachments[0].clearColor = MTLClearColorMake(fv[0], fv[1], fv[2], fv[3]);
                        id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
                        [enc endEncoding];
                    }
                }
            }
        } else if (vt.storageMode != MTLStorageModePrivate && !dxgi_is_bc(u->tex->dxgi_fmt)) {
            ctx_flush_gpu(ctx, 1);
            uint32_t mw = (uint32_t)vt.width, mh = (uint32_t)vt.height;
            uint32_t md = (vt.textureType == MTLTextureType3D) ? (uint32_t)vt.depth : 1;
            uint32_t bpp = dxgi_bpp(u->tex->dxgi_fmt);
            uint32_t pitch = mw * bpp;
            uint32_t min_p = mtl_min_row_pitch(vt.pixelFormat, mw);
            if (pitch < min_p) pitch = min_p;
            uint8_t *row = (uint8_t *)calloc(1, pitch ? pitch : 16);
            if (row) {
                if (bpp == 1U) {
                    memset(row, (uint8_t)uv[0], mw);
                } else if (bpp == 2U) {
                    uint16_t *p = (uint16_t *)row;
                    for (uint32_t x = 0; x < mw; x++) p[x] = (uint16_t)uv[0];
                } else {
                    uint32_t ncomp = bpp >= 16U ? 4U : (bpp >= 8U ? 2U : 1U);
                    uint32_t *p = (uint32_t *)row;
                    for (uint32_t x = 0; x < mw; x++)
                        for (uint32_t k = 0; k < ncomp; k++) p[x * ncomp + k] = uv[k];
                }
                size_t slice_sz = (size_t)pitch * mh;
                uint8_t *img = (slice_sz <= (16U << 20)) ? (uint8_t *)malloc(slice_sz) : NULL;
                if (img) {
                    for (uint32_t y = 0; y < mh; y++) memcpy(img + (size_t)y * pitch, row, pitch);
                }
                NSUInteger slices = (vt.textureType == MTLTextureTypeCube) ? 6
                                  : (vt.textureType == MTLTextureTypeCubeArray ? vt.arrayLength * 6
                                  : (vt.textureType == MTLTextureType3D ? 1 : vt.arrayLength));
                if (slices == 0) slices = 1;
                for (NSUInteger sl = 0; sl < slices; sl++) {
                    for (uint32_t z = 0; z < md; z++) {
                        if (img) {
                            [vt replaceRegion:MTLRegionMake3D(0, 0, z, mw, mh, 1) mipmapLevel:0 slice:sl
                                    withBytes:img bytesPerRow:pitch bytesPerImage:slice_sz];
                        } else {
                            for (uint32_t y = 0; y < mh; y++)
                                [vt replaceRegion:MTLRegionMake3D(0, y, z, mw, 1, 1) mipmapLevel:0 slice:sl
                                        withBytes:row bytesPerRow:pitch bytesPerImage:pitch];
                        }
                    }
                }
                free(img);
                free(row);
            }
        }
    }
    d3d11_unlock();
}
static void ctx_ClearUnorderedAccessViewUint(CPU64 *c, void *ud)  { (void)ud; ctx_clear_uav_common(c, 0); }
static void ctx_ClearUnorderedAccessViewFloat(CPU64 *c, void *ud) { (void)ud; ctx_clear_uav_common(c, 1); }

static void ctx_ClearState(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    if (!ctx) return;
    d3d11_lock();
    ctx_end_pass(ctx);
    memset(ctx->rtvs, 0, sizeof(ctx->rtvs));
    ctx->dsv = NULL;
    ctx->num_rtvs = 0;
    ctx->vs = NULL; ctx->ps = NULL; ctx->cs = NULL;
    ctx->layout = NULL;
    memset(ctx->vbs, 0, sizeof(ctx->vbs));
    memset(ctx->vb_strides, 0, sizeof(ctx->vb_strides));
    memset(ctx->vb_offsets, 0, sizeof(ctx->vb_offsets));
    ctx->ib = NULL; ctx->ib_fmt = 0; ctx->ib_offset = 0;
    memset(ctx->vs_cbs, 0, sizeof(ctx->vs_cbs));
    memset(ctx->ps_cbs, 0, sizeof(ctx->ps_cbs));
    memset(ctx->cs_cbs, 0, sizeof(ctx->cs_cbs));
    memset(ctx->vs_srvs, 0, sizeof(ctx->vs_srvs));
    memset(ctx->ps_srvs, 0, sizeof(ctx->ps_srvs));
    memset(ctx->cs_srvs, 0, sizeof(ctx->cs_srvs));
    memset(ctx->cs_uavs, 0, sizeof(ctx->cs_uavs));
    memset(ctx->ps_uavs, 0, sizeof(ctx->ps_uavs));
    memset(ctx->vs_samplers, 0, sizeof(ctx->vs_samplers));
    memset(ctx->ps_samplers, 0, sizeof(ctx->ps_samplers));
    memset(ctx->cs_samplers, 0, sizeof(ctx->cs_samplers));
    ctx->blend_state = NULL;
    ctx->blend_factor[0] = ctx->blend_factor[1] = ctx->blend_factor[2] = ctx->blend_factor[3] = 1.0f;
    ctx->has_blend_factor = 0;
    ctx->ds_state = NULL; ctx->stencil_ref = 0;
    ctx->rs_state = NULL;
    ctx->topology = 0;
    ctx->has_vp = 0; ctx->has_scissor = 0;
    d3d11_unlock();
}

static void ctx_ClearDepthStencilView(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    if (!ctx || !b || b->kind != COM_DSV) return;
    D3D11DSVObj *dsv = (D3D11DSVObj *)b;
    id<MTLTexture> dt_tex = dsv_mtl_tex(dsv);
    if (!dsv->tex || !dt_tex) return;
    uint32_t flags = (uint32_t)c->r8;
    float depth = c->xmm[3].f[0];
    uint8_t stencil = (uint8_t)win64_arg_i(c, 4);
    if (!(depth >= 0.0f && depth <= 1.0f)) depth = 1.0f;
    d3d11_lock();
    @autoreleasepool {
        ctx_end_pass(ctx);
        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
        if (flags & 1) {
            rpd.depthAttachment.texture = dt_tex;
            rpd.depthAttachment.loadAction = MTLLoadActionClear;
            rpd.depthAttachment.storeAction = MTLStoreActionStore;
            rpd.depthAttachment.clearDepth = depth;
        }
        if ((flags & 2) && dsv->tex->mtl_fmt == MTLPixelFormatDepth32Float_Stencil8) {
            rpd.stencilAttachment.texture = dt_tex;
            rpd.stencilAttachment.loadAction = MTLLoadActionClear;
            rpd.stencilAttachment.storeAction = MTLStoreActionStore;
            rpd.stencilAttachment.clearStencil = stencil;
        }
        if (flags & 3) {
            rpd.renderTargetArrayLength = tex_layers(dt_tex);
            id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
            id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
            [enc endEncoding];
        }
    }
    d3d11_unlock();
}

/* Control command `frame <dir>`: log every draw and dispatch of the next frame to <dir>/log.txt and save each render
 * target (every third pixel, raw) when the target changes, so that a wrong pass can be found offline. */
static char   g_cap_dir[1024];
static FILE  *g_cap_log;
static int    g_cap_op, g_cap_file;
static D3D11Texture2DObj *g_cap_last;
static uint32_t g_cap_last_mip;

static void cap_save_target(D3D11ContextObj *ctx) {
    D3D11Texture2DObj *t = g_cap_last;
    g_cap_last = NULL;
    if (!t || !t->mtl_tex || g_cap_last_mip >= t->mtl_tex.mipmapLevelCount || t->mtl_tex.textureType == MTLTextureType3D) return;
    uint32_t w = t->width >> g_cap_last_mip, h = t->height >> g_cap_last_mip, bpp;
    if (w < 64 || h < 64) return;
    int depth = mtl_is_depth_fmt(t->mtl_fmt);
    switch (t->mtl_fmt) {
        case MTLPixelFormatR8Unorm: case MTLPixelFormatR8Uint: bpp = 1; break;
        case MTLPixelFormatRG8Unorm: case MTLPixelFormatR16Float: case MTLPixelFormatR16Unorm: case MTLPixelFormatDepth16Unorm: bpp = 2; break;
        case MTLPixelFormatRGBA16Float: case MTLPixelFormatRGBA16Unorm: case MTLPixelFormatRG32Float: case MTLPixelFormatRG32Uint: bpp = 8; break;
        case MTLPixelFormatRGBA32Float: case MTLPixelFormatRGBA32Uint: bpp = 16; break;
        default: bpp = 4; break;
    }
    ctx_flush_gpu(ctx, 1);
    @autoreleasepool {
        NSUInteger row = (NSUInteger)w * bpp;
        id<MTLBuffer> buf = [ctx->dev->mtl_dev newBufferWithLength:row * h options:MTLResourceStorageModeShared];
        id<MTLCommandBuffer> cb = [ctx->dev->mtl_queue commandBuffer];
        id<MTLBlitCommandEncoder> bl = [cb blitCommandEncoder];
        [bl copyFromTexture:t->mtl_tex sourceSlice:0 sourceLevel:g_cap_last_mip sourceOrigin:MTLOriginMake(0, 0, 0)
                 sourceSize:MTLSizeMake(w, h, 1) toBuffer:buf destinationOffset:0 destinationBytesPerRow:row
        destinationBytesPerImage:row * h
                    options:(depth && t->mtl_fmt == MTLPixelFormatDepth32Float_Stencil8) ? MTLBlitOptionDepthFromDepthStencil : MTLBlitOptionNone];
        [bl endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        char path[1200];
        snprintf(path, sizeof(path), "%s/t%03d_op%04d.raw", g_cap_dir, g_cap_file++, g_cap_op - 1);
        FILE *f = fopen(path, "wb");
        if (f) {
            uint32_t st = t->mtl_fmt == MTLPixelFormatDepth16Unorm ? 1 : 3; /* shadow maps in full */
            uint32_t hd[4] = {(w + st - 1) / st, (h + st - 1) / st, (uint32_t)t->mtl_fmt, bpp};
            fwrite(hd, 4, 4, f);
            const uint8_t *px = (const uint8_t *)[buf contents];
            for (uint32_t y = 0; y < h; y += st)
                for (uint32_t x = 0; x < w; x += st) fwrite(px + y * row + (size_t)x * bpp, 1, bpp, f);
            fclose(f);
        }
    }
}
static void cap_shader(const D3D11ShaderObj *sh) {
    if (!sh || !sh->info.msl_source) return;
    char path[1200];
    snprintf(path, sizeof(path), "%s/%p.msl", g_cap_dir, (const void *)sh);
    FILE *f = fopen(path, "r");
    if (f) { fclose(f); return; }
    if ((f = fopen(path, "w"))) { fputs(sh->info.msl_source, f); fclose(f); }
    snprintf(path, sizeof(path), "%s/%p.dxbc", g_cap_dir, (const void *)sh);
    if ((f = fopen(path, "wb"))) { fwrite(sh->bc_copy, 1, sh->bc_len, f); fclose(f); }
}
static void cap_views(const char *tag, D3D11SRVObj *const *v, int n) {
    for (int i = 0; i < n; i++) {
        if (v[i] && v[i]->tex)
            fprintf(g_cap_log, " %s%d=%p:%ux%ux%u/%u", tag, i, (void *)v[i]->tex, v[i]->tex->width, v[i]->tex->height, v[i]->tex->array_size, v[i]->desc.format);
        else if (v[i] && v[i]->buf) fprintf(g_cap_log, " %s%d=buf%u", tag, i, v[i]->buf->byte_width);
    }
}
/* Contents of the constant buffers, structured buffers and volume textures a pixel shader reads, once per shader. */
static void cap_inputs(D3D11ContextObj *ctx) {
    char path[1200];
    snprintf(path, sizeof(path), "%s/%p.msl", g_cap_dir, (const void *)ctx->ps);
    if (ctx->vs && ctx->dsv && !(ctx->num_rtvs > 0 && ctx->rtvs[0])) { /* depth-only pass: keep the constants of each vertex shader */
        char vp[1200];
        for (int i = 0; i < 14; i++) {
            D3D11BufferObj *b = ctx->vs_cbs[i];
            snprintf(vp, sizeof(vp), "%s/%p_%p_vcb%d.bin", g_cap_dir, (const void *)ctx->dsv, (const void *)ctx->vs, i);
            if (!b || !b->mtl_buf || access(vp, F_OK) == 0) continue;
            FILE *f = fopen(vp, "wb");
            if (f) { fwrite([b->mtl_buf contents], 1, b->byte_width, f); fclose(f); }
        }
    }
    if (!ctx->ps || access(path, F_OK) == 0) return; /* seen: cap_shader has written it */
    int volume = 0;
    for (int i = 0; i < 32; i++) {
        D3D11SRVObj *v = ctx->ps_srvs[i];
        volume |= v && v->tex && v->tex->mtl_tex && v->tex->mtl_tex.textureType == MTLTextureType3D;
    }
    if (!volume) return;
    for (int i = 0; i < 46; i++) {
        D3D11BufferObj *b = i < 14 ? ctx->ps_cbs[i] : (ctx->ps_srvs[i - 14] ? ctx->ps_srvs[i - 14]->buf : NULL);
        if (!b || !b->mtl_buf) continue;
        snprintf(path, sizeof(path), "%s/%p_%s%d.bin", g_cap_dir, (const void *)ctx->ps, i < 14 ? "cb" : "t", i < 14 ? i : i - 14);
        FILE *f = fopen(path, "wb");
        if (f) { fwrite([b->mtl_buf contents], 1, b->byte_width, f); fclose(f); }
    }
    ctx_flush_gpu(ctx, 1);
    for (int i = 0; i < 32; i++) {
        D3D11Texture2DObj *t = ctx->ps_srvs[i] ? ctx->ps_srvs[i]->tex : NULL;
        if (!t || !t->mtl_tex || t->mtl_tex.textureType != MTLTextureType3D) continue;
        snprintf(path, sizeof(path), "%s/%p.vol", g_cap_dir, (const void *)t);
        if (access(path, F_OK) == 0) continue;
        uint32_t w = (uint32_t)t->mtl_tex.width, h = (uint32_t)t->mtl_tex.height, d = (uint32_t)t->mtl_tex.depth;
        uint32_t bpp = t->mtl_fmt == MTLPixelFormatRGBA16Float ? 8 : (t->mtl_fmt == MTLPixelFormatR8Unorm ? 1 : 4);
        @autoreleasepool {
            NSUInteger row = (NSUInteger)w * bpp;
            id<MTLBuffer> buf = [ctx->dev->mtl_dev newBufferWithLength:row * h * d options:MTLResourceStorageModeShared];
            id<MTLCommandBuffer> cb = [ctx->dev->mtl_queue commandBuffer];
            id<MTLBlitCommandEncoder> bl = [cb blitCommandEncoder];
            [bl copyFromTexture:t->mtl_tex sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0) sourceSize:MTLSizeMake(w, h, d)
                       toBuffer:buf destinationOffset:0 destinationBytesPerRow:row destinationBytesPerImage:row * h];
            [bl endEncoding];
            [cb commit];
            [cb waitUntilCompleted];
            FILE *f = fopen(path, "wb");
            if (f) { fwrite([buf contents], 1, row * h * d, f); fclose(f); }
        }
    }
}
static void cap_op(D3D11ContextObj *ctx, int compute, uint32_t a, uint32_t b, uint32_t c3) {
    D3D11Texture2DObj *t = NULL;
    uint32_t mip = 0;
    if (compute) {
        for (int i = 0; i < 8 && !t; i++) if (ctx->cs_uavs[i] && ctx->cs_uavs[i]->tex) { t = ctx->cs_uavs[i]->tex; mip = ctx->cs_uavs[i]->desc.subresources[0]; }
    } else if (ctx->num_rtvs > 0 && ctx->rtvs[0]) { t = ctx->rtvs[0]->tex; mip = ctx->rtvs[0]->mip_slice; }
    else if (ctx->dsv) t = ctx->dsv->tex;
    if (compute || t != g_cap_last || mip != g_cap_last_mip) cap_save_target(ctx);
    if (compute) {
        fprintf(g_cap_log, "%04d CS %p ok=%d (%u,%u,%u)", g_cap_op, (void *)ctx->cs, ctx->cs && ctx->cs->mtl_cpso != nil, a, b, c3);
        cap_views("u", ctx->cs_uavs, 8);
        cap_views("t", ctx->cs_srvs, 32);
        cap_shader(ctx->cs);
    } else {
        fprintf(g_cap_log, "%04d DRAW vs=%p/%d ps=%p/%d n=%u inst=%u", g_cap_op, (void *)ctx->vs, ctx->vs && ctx->vs->mtl_fn != nil,
                (void *)ctx->ps, ctx->ps && ctx->ps->mtl_fn != nil, a, b);
        for (int i = 0; i < ctx->num_rtvs && i < 8; i++)
            if (ctx->rtvs[i] && ctx->rtvs[i]->tex)
                fprintf(g_cap_log, " rt%d=%p:%ux%u/%u.m%u", i, (void *)ctx->rtvs[i]->tex, ctx->rtvs[i]->tex->width, ctx->rtvs[i]->tex->height, ctx->rtvs[i]->tex->dxgi_fmt, ctx->rtvs[i]->mip_slice);
        if (ctx->dsv && ctx->dsv->tex) fprintf(g_cap_log, " ds=%p:%ux%u/%u", (void *)ctx->dsv->tex, ctx->dsv->tex->width, ctx->dsv->tex->height, ctx->dsv->tex->dxgi_fmt);
        fprintf(g_cap_log, " vp=%.0f,%.0f,%.0fx%.0f sref=%u", ctx->vp_x, ctx->vp_y, ctx->vp_w, ctx->vp_h, ctx->stencil_ref);
        if (ctx->rs_state && (ctx->rs_state->depth_bias || ctx->rs_state->slope_depth_bias != 0.0f))
            fprintf(g_cap_log, " bias=%d/%g/%g", ctx->rs_state->depth_bias, ctx->rs_state->slope_depth_bias, ctx->rs_state->depth_bias_clamp);
        if (ctx->rs_state && ctx->rs_state->scissor_enable) fprintf(g_cap_log, " sc=%d,%d,%d,%d", ctx->sc_l, ctx->sc_t, ctx->sc_r, ctx->sc_b);
        if (ctx->blend_state) fprintf(g_cap_log, " bl=%d/%x", ctx->blend_state->rt[0].blend_enable, ctx->blend_state->rt[0].write_mask);
        cap_views("t", ctx->ps_srvs, 32);
        cap_inputs(ctx);
        cap_shader(ctx->vs);
        cap_shader(ctx->ps);
    }
    fputc('\n', g_cap_log);
    g_cap_last = t;
    g_cap_last_mip = mip;
    g_cap_op++;
}
static void cap_frame_edge(D3D11ContextObj *ctx) {
    extern const char *win32_control_take_frame(void);
    if (g_cap_log) {
        cap_save_target(ctx);
        fclose(g_cap_log);
        g_cap_log = NULL;
        fprintf(stderr, "[d3d11_metal] captured %d operations -> %s\n", g_cap_op, g_cap_dir);
    }
    const char *dir = win32_control_take_frame();
    if (!dir) return;
    char path[1200];
    snprintf(g_cap_dir, sizeof(g_cap_dir), "%s", dir);
    snprintf(path, sizeof(path), "%s/log.txt", dir);
    g_cap_log = fopen(path, "w");
    g_cap_op = g_cap_file = 0;
    g_cap_last = NULL;
}

static void ctx_draw_common(D3D11ContextObj *ctx, int indexed, uint32_t count,
                            uint32_t start, int32_t base_vtx, uint32_t inst_cnt, uint32_t base_inst,
                            D3D11BufferObj *args, uint32_t args_off) {
    if (!ctx || !ctx->vs || count == 0 || inst_cnt == 0) return;
    D3D11Texture2DObj *rts[8] = {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL};
    int nrt = 0;
    uint32_t ref_w = 0, ref_h = 0;
    int max_rt = ctx->num_rtvs < 8 ? ctx->num_rtvs : 8;
    for (int i = 0; i < max_rt; i++) {
        if (ctx->rtvs[i] && ctx->rtvs[i]->tex && ctx->rtvs[i]->tex->mtl_tex) {
            uint32_t rw = ctx->rtvs[i]->tex->width >> ctx->rtvs[i]->mip_slice; if (rw == 0) rw = 1;
            uint32_t rh = ctx->rtvs[i]->tex->height >> ctx->rtvs[i]->mip_slice; if (rh == 0) rh = 1;
            if (ref_w == 0) { ref_w = rw; ref_h = rh; }
            if (rw == ref_w && rh == ref_h) {
                rts[i] = ctx->rtvs[i]->tex;
                nrt = i + 1;
            }
        }
    }
    D3D11Texture2DObj *dt = (ctx->dsv && ctx->dsv->tex && dsv_mtl_tex(ctx->dsv) &&
                             mtl_is_depth_fmt(ctx->dsv->tex->mtl_fmt)) ? ctx->dsv->tex : NULL;
    if (dt) {
        uint32_t dm = ctx->dsv->mip_slice;
        uint32_t dw = dt->width >> dm; if (dw == 0) dw = 1;
        uint32_t dh = dt->height >> dm; if (dh == 0) dh = 1;
        if (nrt > 0 && (dw != ref_w || dh != ref_h)) dt = NULL;
        else if (nrt == 0) { ref_w = dw; ref_h = dh; }
    }
    if (nrt == 0 && !dt) return;
    if (nrt > 0 && !ctx->ps) return;

    ensure_shader_compiled(ctx->dev, ctx->vs);
    if (ctx->ps) ensure_shader_compiled(ctx->dev, ctx->ps);
    if (getenv("ELF64_D3D11_TRACE") && g_dbg_frames == 29) {
        fprintf(stderr, "[f29] DRAW idx=%d cnt=%u inst=%u nrt=%d rt0=%p(%ux%u fmt=%u) dt=%p vs_ok=%d ps_ok=%d vp=(%.0f,%.0f %.0fx%.0f) topo=%u\n",
                indexed, count, inst_cnt, nrt,
                (void *)rts[0], ref_w, ref_h, rts[0] ? rts[0]->dxgi_fmt : 0,
                (void *)dt, ctx->vs->mtl_fn != nil, ctx->ps && ctx->ps->mtl_fn != nil,
                ctx->vp_x, ctx->vp_y, ctx->vp_w, ctx->vp_h, ctx->topology);
    }
    if (g_cap_log) cap_op(ctx, 0, count, inst_cnt, 0);
    if (ctx->rs_state && ctx->rs_state->scissor_enable && ctx->has_scissor &&
        ((ctx->sc_r > (int32_t)ref_w ? (int32_t)ref_w : ctx->sc_r) <= (ctx->sc_l < 0 ? 0 : ctx->sc_l) ||
         (ctx->sc_b > (int32_t)ref_h ? (int32_t)ref_h : ctx->sc_b) <= (ctx->sc_t < 0 ? 0 : ctx->sc_t))) return; /* empty scissor: nothing is drawn */
    if (!ctx->vs->mtl_fn || (nrt > 0 && (!ctx->ps || !ctx->ps->mtl_fn))) return;

    @autoreleasepool {
        MTLPixelFormat dfmt = dt ? dt->mtl_fmt : MTLPixelFormatInvalid;
        MTLPixelFormat cfmts[8] = {
            MTLPixelFormatInvalid, MTLPixelFormatInvalid, MTLPixelFormatInvalid, MTLPixelFormatInvalid,
            MTLPixelFormatInvalid, MTLPixelFormatInvalid, MTLPixelFormatInvalid, MTLPixelFormatInvalid
        };
        for (int i = 0; i < nrt; i++) cfmts[i] = rts[i] ? rtv_mtl_fmt(ctx->rtvs[i]) : MTLPixelFormatInvalid;

        int is_layered = (nrt > 0 && rts[0] && rts[0]->mtl_tex &&
                          (rts[0]->mtl_tex.textureType == MTLTextureType3D || rts[0]->array_size > 1) &&
                          inst_cnt > 1 && ctx->vs->mtl_fn_layered != nil && !ctx->vs->info.vs_writes_layer);
        MTLPrimitiveType prim = d3d_to_mtl_prim(ctx->topology);
        int layer_mode = is_layered;
        if (ctx->vs->info.vs_writes_layer)
            layer_mode = prim == MTLPrimitiveTypePoint ? 4 : (prim == MTLPrimitiveTypeLine || prim == MTLPrimitiveTypeLineStrip ? 3 : 2);
        NSUInteger layers = 0;
        int have_layers = 0;
        for (int i = 0; layer_mode && i < nrt; i++) {
            if (!rts[i]) continue;
            NSUInteger n = rtv_layers(ctx->rtvs[i]);
            if (!have_layers || n < layers) { layers = n; have_layers = 1; }
        }
        if (layer_mode && dt) {
            NSUInteger n = tex_layers(dsv_mtl_tex(ctx->dsv));
            if (!have_layers || n < layers) layers = n;
        }
        uint16_t vb_present = 0;
        for (uint32_t sl = 0; sl < 16; sl++) if (ctx->vbs[sl] != NULL) vb_present |= (uint16_t)(1U << sl);
        id<MTLRenderPipelineState> pso = nil;
        for (int i = 0; i < ctx->dev->pso_count; i++) {
            PsoCacheEntry *e = &ctx->dev->pso_cache[i];
            if (e->vs == ctx->vs && e->ps == ctx->ps && e->layout == ctx->layout &&
                e->blend == ctx->blend_state && e->num_rts == nrt && e->depth_fmt == dfmt &&
                e->layer_mode == layer_mode && e->vb_present == vb_present &&
                memcmp(e->color_fmts, cfmts, sizeof(cfmts)) == 0 &&
                memcmp(e->vb_strides, ctx->vb_strides, sizeof(e->vb_strides)) == 0) {
                pso = e->pso;
                break;
            }
        }
        if (!pso) {
            MTLRenderPipelineDescriptor *ppd = [[MTLRenderPipelineDescriptor alloc] init];
            ppd.vertexFunction = is_layered ? ctx->vs->mtl_fn_layered : ctx->vs->mtl_fn;
            if (layer_mode) ppd.inputPrimitiveTopology = layer_mode == 4 ? MTLPrimitiveTopologyClassPoint
                                                       : (layer_mode == 3 ? MTLPrimitiveTopologyClassLine : MTLPrimitiveTopologyClassTriangle);
            /* Depth-only passes still need the pixel shader when it cuts holes (alpha test) or writes depth. */
            ppd.fragmentFunction = (ctx->ps && (nrt > 0 || ctx->ps->info.ps_discards || ctx->ps->info.ps_writes_depth)) ? ctx->ps->mtl_fn : nil;
            for (int i = 0; i < nrt; i++) {
                if (cfmts[i] == MTLPixelFormatInvalid) continue;
                MTLRenderPipelineColorAttachmentDescriptor *ca = ppd.colorAttachments[i];
                ca.pixelFormat = cfmts[i];
                if (ctx->blend_state) {
                    const D3D11RTBlend *rtb = &ctx->blend_state->rt[ctx->blend_state->independent_blend ? i : 0];
                    ca.blendingEnabled = rtb->blend_enable ? YES : NO;
                    if (rtb->blend_enable) {
                        ca.sourceRGBBlendFactor        = d3d_to_mtl_blend(rtb->src_blend);
                        ca.destinationRGBBlendFactor   = d3d_to_mtl_blend(rtb->dst_blend);
                        ca.rgbBlendOperation           = d3d_to_mtl_blend_op(rtb->blend_op);
                        ca.sourceAlphaBlendFactor      = d3d_to_mtl_blend(rtb->src_blend_alpha);
                        ca.destinationAlphaBlendFactor = d3d_to_mtl_blend(rtb->dst_blend_alpha);
                        ca.alphaBlendOperation         = d3d_to_mtl_blend_op(rtb->blend_op_alpha);
                    }
                    MTLColorWriteMask wm = MTLColorWriteMaskNone;
                    if (rtb->write_mask & 1) wm |= MTLColorWriteMaskRed;
                    if (rtb->write_mask & 2) wm |= MTLColorWriteMaskGreen;
                    if (rtb->write_mask & 4) wm |= MTLColorWriteMaskBlue;
                    if (rtb->write_mask & 8) wm |= MTLColorWriteMaskAlpha;
                    ca.writeMask = wm;
                }
            }
            if (dfmt != MTLPixelFormatInvalid) {
                ppd.depthAttachmentPixelFormat = dfmt;
                if (dfmt == MTLPixelFormatDepth32Float_Stencil8) ppd.stencilAttachmentPixelFormat = dfmt;
            }
            if (ctx->layout && ctx->layout->num_elems > 0) {
                MTLVertexDescriptor *vd = [MTLVertexDescriptor vertexDescriptor];
                uint32_t max_end[16] = {0};
                uint32_t slot_cls[16] = {0};
                uint32_t slot_rate[16] = {0};
                for (int i = 0; i < ctx->layout->num_elems; i++) {
                    LayoutElem *e = &ctx->layout->elems[i];
                    if (e->slot >= 16) continue;
                    uint32_t aidx = e->attr_idx;
                    if (e->semantic[0] && ctx->vs && ctx->vs->info.num_inputs > 0) {
                        int matched = 0;
                        for (int k = 0; k < ctx->vs->info.num_inputs; k++) {
                            const DxbcSigElem *si = &ctx->vs->info.inputs[k];
                            if (strcasecmp(si->semantic, e->semantic) == 0 && si->semantic_index == e->sem_idx) {
                                aidx = si->reg & 31U;
                                matched = 1;
                                break;
                            }
                        }
                        if (!matched) continue;
                    }
                    if (aidx >= 31) continue;
                    vd.attributes[aidx].format = dxgi_to_mtl_vertex(e->dxgi_fmt);
                    vd.attributes[aidx].offset = e->offset;
                    vd.attributes[aidx].bufferIndex = e->slot;
                    uint32_t end_off = e->offset + 16;
                    if (end_off > max_end[e->slot]) max_end[e->slot] = end_off;
                    if (e->slot_class) {
                        slot_cls[e->slot] = e->slot_class;
                        slot_rate[e->slot] = e->step_rate;
                    }
                }
                for (uint32_t sl = 0; sl < 16; sl++) {
                    if (max_end[sl] == 0) continue;
                    if (sl < 16 && ctx->vbs[sl] && ctx->vb_strides[sl] > 0) {
                        vd.layouts[sl].stride = ctx->vb_strides[sl];
                        if (slot_cls[sl] == 1) {
                            if (slot_rate[sl] == 0) {
                                vd.layouts[sl].stepFunction = MTLVertexStepFunctionConstant;
                                vd.layouts[sl].stepRate = 0;
                            } else {
                                vd.layouts[sl].stepFunction = MTLVertexStepFunctionPerInstance;
                                vd.layouts[sl].stepRate = slot_rate[sl];
                            }
                        } else {
                            vd.layouts[sl].stepFunction = MTLVertexStepFunctionPerVertex;
                        }
                    } else {
                        vd.layouts[sl].stride = max_end[sl];
                        vd.layouts[sl].stepFunction = MTLVertexStepFunctionConstant;
                        vd.layouts[sl].stepRate = 0;
                    }
                }
                ppd.vertexDescriptor = vd;
            }
            NSError *err = nil;
            pso = [ctx->dev->mtl_dev newRenderPipelineStateWithDescriptor:ppd error:&err];
            if (!pso) {
                g_dbg_pso_fail++;
                if (getenv("ELF64_TRACE") || getenv("ELF64_D3D11_TRACE")) {
                    fprintf(stderr, "d3d11_metal: pipeline state error: %s\n",
                            err ? [[err localizedDescription] UTF8String] : "?");
                }
                return;
            }
            if (ctx->dev->pso_count >= ctx->dev->pso_cap) {
                int ncap = ctx->dev->pso_cap ? ctx->dev->pso_cap * 2 : 512;
                PsoCacheEntry *nb = (PsoCacheEntry *)calloc((size_t)ncap, sizeof(PsoCacheEntry));
                if (nb) {
                    /* ARC-safe copy: retain into new array and clear old strong refs before free. */
                    for (int i = 0; i < ctx->dev->pso_count; i++) {
                        nb[i] = ctx->dev->pso_cache[i];
                        ctx->dev->pso_cache[i].pso = nil;
                    }
                    free(ctx->dev->pso_cache);
                    ctx->dev->pso_cache = nb;
                    ctx->dev->pso_cap = ncap;
                }
            }
            if (ctx->dev->pso_count < ctx->dev->pso_cap) {
                PsoCacheEntry *e = &ctx->dev->pso_cache[ctx->dev->pso_count++];
                e->vs = ctx->vs; e->ps = ctx->ps; e->layout = ctx->layout; e->blend = ctx->blend_state;
                e->num_rts = nrt; memcpy(e->color_fmts, cfmts, sizeof(cfmts)); e->depth_fmt = dfmt;
                e->layer_mode = layer_mode;
                e->vb_present = vb_present;
                memcpy(e->vb_strides, ctx->vb_strides, sizeof(e->vb_strides)); e->pso = pso;
            }
        }

        uint32_t dt_mip = dt ? ctx->dsv->mip_slice : 0;
        uint32_t dt_slice = dt ? ctx->dsv->first_slice : 0;
        int same_pass = (ctx->active_enc != nil && ctx->enc_nrt == nrt && ctx->enc_dt == dt &&
                         ctx->enc_dt_mip == dt_mip && ctx->enc_dt_slice == dt_slice && ctx->enc_layers == layers);
        for (int i = 0; same_pass && i < 8; i++) {
            uint32_t m = (rts[i] && ctx->rtvs[i]) ? ctx->rtvs[i]->mip_slice : 0;
            uint32_t sl = (rts[i] && ctx->rtvs[i]) ? ctx->rtvs[i]->first_slice : 0;
            if (ctx->enc_rt[i] != rts[i] || ctx->enc_rt_fmt[i] != cfmts[i] ||
                ctx->enc_rt_mip[i] != m || ctx->enc_rt_slice[i] != sl) same_pass = 0;
        }
        if (same_pass) {
            for (int i = 0; i < 32; i++) {
                D3D11Texture2DObj *st = (ctx->ps_srvs[i] && ctx->ps_srvs[i]->tex) ? ctx->ps_srvs[i]->tex : NULL;
                if (!st) continue;
                for (int j = 0; j < nrt; j++) if (st == rts[j]) { same_pass = 0; break; }
                if (st == dt) same_pass = 0;
            }
        }
        if (!same_pass) {
            ctx_end_pass(ctx);
            MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
            for (int i = 0; i < nrt; i++) {
                if (!rts[i]) continue;
                rpd.colorAttachments[i].texture = rtv_mtl_tex(ctx->rtvs[i]);
                if (ctx->rtvs[i]->one_plane) rpd.colorAttachments[i].depthPlane = ctx->rtvs[i]->first_slice;
                rpd.colorAttachments[i].loadAction = MTLLoadActionLoad;
                rpd.colorAttachments[i].storeAction = MTLStoreActionStore;
            }
            rpd.renderTargetArrayLength = layers;
            if (dt) {
                id<MTLTexture> dt_tex = dsv_mtl_tex(ctx->dsv);
                rpd.depthAttachment.texture = dt_tex;
                rpd.depthAttachment.loadAction = MTLLoadActionLoad;
                rpd.depthAttachment.storeAction = MTLStoreActionStore;
                if (dfmt == MTLPixelFormatDepth32Float_Stencil8) {
                    rpd.stencilAttachment.texture = dt_tex;
                    rpd.stencilAttachment.loadAction = MTLLoadActionLoad;
                    rpd.stencilAttachment.storeAction = MTLStoreActionStore;
                }
            }
            id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
            ctx->active_enc = [cb renderCommandEncoderWithDescriptor:rpd];
            ctx->enc_nrt = nrt;
            ctx->enc_dt = dt;
            ctx->enc_dt_mip = dt_mip;
            ctx->enc_dt_slice = dt_slice;
            ctx->enc_layers = layers;
            for (int i = 0; i < 8; i++) {
                ctx->enc_rt[i] = rts[i];
                ctx->enc_rt_fmt[i] = cfmts[i];
                ctx->enc_rt_mip[i] = (rts[i] && ctx->rtvs[i]) ? ctx->rtvs[i]->mip_slice : 0;
                ctx->enc_rt_slice[i] = (rts[i] && ctx->rtvs[i]) ? ctx->rtvs[i]->first_slice : 0;
            }
        }

        id<MTLRenderCommandEncoder> enc = ctx->active_enc;
        [enc setRenderPipelineState:pso];
        if (dt) {
            if (ctx->ds_state && ctx->ds_state->mtl_dss) {
                [enc setDepthStencilState:ctx->ds_state->mtl_dss];
                [enc setStencilReferenceValue:ctx->stencil_ref];
            } else if (ctx->dev->default_dss) {
                [enc setDepthStencilState:ctx->dev->default_dss];
                [enc setStencilReferenceValue:0];
            }
        }
        [enc setBlendColorRed:ctx->blend_factor[0] green:ctx->blend_factor[1]
                         blue:ctx->blend_factor[2] alpha:ctx->blend_factor[3]];
        if (ctx->rs_state) {
            MTLCullMode cm = (ctx->rs_state->cull_mode == 2) ? MTLCullModeFront
                           : (ctx->rs_state->cull_mode == 3) ? MTLCullModeBack : MTLCullModeNone;
            [enc setCullMode:cm];
            [enc setFrontFacingWinding:ctx->rs_state->front_ccw ? MTLWindingCounterClockwise : MTLWindingClockwise];
            [enc setDepthBias:(float)ctx->rs_state->depth_bias
                   slopeScale:ctx->rs_state->slope_depth_bias
                        clamp:ctx->rs_state->depth_bias_clamp];
            [enc setDepthClipMode:ctx->rs_state->depth_clamp ? MTLDepthClipModeClamp : MTLDepthClipModeClip];
            if (ctx->rs_state->scissor_enable && ctx->has_scissor) {
                int32_t l = ctx->sc_l < 0 ? 0 : ctx->sc_l;
                int32_t t = ctx->sc_t < 0 ? 0 : ctx->sc_t;
                int32_t r = ctx->sc_r > (int32_t)ref_w ? (int32_t)ref_w : ctx->sc_r;
                int32_t b = ctx->sc_b > (int32_t)ref_h ? (int32_t)ref_h : ctx->sc_b;
                if (r > l && b > t) {
                    [enc setScissorRect:(MTLScissorRect){(NSUInteger)l, (NSUInteger)t, (NSUInteger)(r - l), (NSUInteger)(b - t)}];
                } else {
                    [enc setScissorRect:(MTLScissorRect){0, 0, ref_w, ref_h}];
                }
            } else {
                [enc setScissorRect:(MTLScissorRect){0, 0, ref_w, ref_h}];
            }
        } else {
            [enc setCullMode:MTLCullModeBack];
            [enc setFrontFacingWinding:MTLWindingClockwise];
            [enc setDepthBias:0.0f slopeScale:0.0f clamp:0.0f];
            [enc setDepthClipMode:MTLDepthClipModeClip];
            [enc setScissorRect:(MTLScissorRect){0, 0, ref_w, ref_h}];
        }

        MTLViewport vp;
        if (ctx->has_vp && ctx->vp_w > 0 && ctx->vp_h > 0) {
            vp = (MTLViewport){ ctx->vp_x, ctx->vp_y, ctx->vp_w, ctx->vp_h, ctx->vp_minz, ctx->vp_maxz };
        } else {
            vp = (MTLViewport){ 0.0, 0.0, (double)ref_w, (double)ref_h, 0.0, 1.0 };
        }
        [enc setViewport:vp];

        for (int i = 0; i < 16; i++) {
            if (ctx->vbs[i] && ctx->vbs[i]->mtl_buf) {
                [enc setVertexBuffer:ctx->vbs[i]->mtl_buf offset:ctx->vb_offsets[i] atIndex:(NSUInteger)i];
            } else if (ctx->dev->zero_vb) {
                [enc setVertexBuffer:ctx->dev->zero_vb offset:0 atIndex:(NSUInteger)i];
            }
        }
        for (uint32_t j = 0; j < ctx->vs->info.cb_buf_n; j++) {
            uint8_t r = ctx->vs->info.cb_buf_reg[j];
            NSUInteger sl = ctx->vs->info.cb_buf_slot[j];
            if (ctx->vs_cbs[r] && ctx->vs_cbs[r]->mtl_buf) {
                if (ctx->vs_cbs[r]->byte_width <= 4096) [enc setVertexBytes:[ctx->vs_cbs[r]->mtl_buf contents] length:ctx->vs_cbs[r]->byte_width atIndex:sl];
                else [enc setVertexBuffer:ctx->vs_cbs[r]->mtl_buf offset:0 atIndex:sl];
            } else if (ctx->dev->zero_vb) [enc setVertexBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (uint32_t j = 0; ctx->ps && j < ctx->ps->info.cb_buf_n; j++) {
            uint8_t r = ctx->ps->info.cb_buf_reg[j];
            NSUInteger sl = ctx->ps->info.cb_buf_slot[j];
            if (ctx->ps_cbs[r] && ctx->ps_cbs[r]->mtl_buf) {
                if (ctx->ps_cbs[r]->byte_width <= 4096) [enc setFragmentBytes:[ctx->ps_cbs[r]->mtl_buf contents] length:ctx->ps_cbs[r]->byte_width atIndex:sl];
                else [enc setFragmentBuffer:ctx->ps_cbs[r]->mtl_buf offset:0 atIndex:sl];
            } else if (ctx->dev->zero_vb) [enc setFragmentBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (uint32_t j = 0; ctx->ps && j < ctx->ps->info.uav_buf_n; j++) {
            uint8_t r = ctx->ps->info.uav_buf_reg[j];
            NSUInteger sl = ctx->ps->info.uav_buf_slot[j];
            D3D11SRVObj *u = (r < 8) ? ctx->ps_uavs[r] : NULL;
            if (u && u->buf && u->buf->mtl_buf) [enc setFragmentBuffer:u->buf->mtl_buf offset:srv_buf_byte_offset(u) atIndex:sl];
            else if (ctx->dev->zero_vb) [enc setFragmentBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (uint32_t j = 0; ctx->ps && j < ctx->ps->info.srv_buf_n; j++) {
            uint8_t r = ctx->ps->info.srv_buf_reg[j];
            NSUInteger sl = ctx->ps->info.srv_buf_slot[j];
            D3D11SRVObj *s = (r < 32) ? ctx->ps_srvs[r] : NULL;
            if (s && s->buf && s->buf->mtl_buf) [enc setFragmentBuffer:s->buf->mtl_buf offset:srv_buf_byte_offset(s) atIndex:sl];
            else if (ctx->dev->zero_vb) [enc setFragmentBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (uint32_t j = 0; j < ctx->vs->info.srv_buf_n; j++) {
            uint8_t r = ctx->vs->info.srv_buf_reg[j];
            NSUInteger sl = ctx->vs->info.srv_buf_slot[j];
            D3D11SRVObj *s = (r < 32) ? ctx->vs_srvs[r] : NULL;
            if (s && s->buf && s->buf->mtl_buf) [enc setVertexBuffer:s->buf->mtl_buf offset:srv_buf_byte_offset(s) atIndex:sl];
            else if (ctx->dev->zero_vb) [enc setVertexBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (int i = 0; i < 32; i++) {
            D3D11Texture2DObj *ptex = (ctx->ps_srvs[i] && ctx->ps_srvs[i]->tex) ? ctx->ps_srvs[i]->tex : NULL;
            D3D11Texture2DObj *vtex = (ctx->vs_srvs[i] && ctx->vs_srvs[i]->tex) ? ctx->vs_srvs[i]->tex : NULL;
            if (ptex && ptex->mtl_tex) {
                [enc setFragmentTexture:srv_tex_view(ctx->ps_srvs[i], ctx->ps ? ctx->ps->info.tex_dim[i] : 0) atIndex:(NSUInteger)i];
            } else if (ctx->ps_srvs[i] && ctx->ps_srvs[i]->buf_dxgi_fmt) {
                id<MTLTexture> ptb = srv_get_texbuf(ctx->dev, ctx->ps_srvs[i]);
                if (ptb) [enc setFragmentTexture:ptb atIndex:(NSUInteger)i];
            }
            if (vtex && vtex->mtl_tex) {
                [enc setVertexTexture:srv_tex_view(ctx->vs_srvs[i], ctx->vs->info.tex_dim[i]) atIndex:(NSUInteger)i];
            } else if (ctx->vs_srvs[i] && ctx->vs_srvs[i]->buf_dxgi_fmt) {
                id<MTLTexture> vtb = srv_get_texbuf(ctx->dev, ctx->vs_srvs[i]);
                if (vtb) [enc setVertexTexture:vtb atIndex:(NSUInteger)i];
            }
            if (i < 8 && ctx->ps_uavs[i]) {
                D3D11SRVObj *u = ctx->ps_uavs[i];
                if (u->tex && u->tex->mtl_tex) [enc setFragmentTexture:srv_tex_view_ex(u, ctx->ps ? ctx->ps->info.uav_dim[i] : 0, 1) atIndex:(NSUInteger)(32 + i)];
                else if (u->buf_dxgi_fmt) {
                    id<MTLTexture> utb = srv_get_texbuf(ctx->dev, u);
                    if (utb) [enc setFragmentTexture:utb atIndex:(NSUInteger)(32 + i)];
                }
            }
            if (i >= 16) continue;
            uint32_t pneed = (ptex && ptex->mip_levels > 1)
                ? (ptex->mip_levels >= 32 ? ~0U : ((1U << ptex->mip_levels) - 1U)) : 0;
            int pmip_ok = (pneed != 0 && (ptex->populated_mips & pneed) == pneed);
            id<MTLSamplerState> psmp = ctx->dev->default_sampler;
            if (ctx->ps_samplers[i]) {
                psmp = (pmip_ok && ctx->ps_samplers[i]->mtl_sampler)
                    ? ctx->ps_samplers[i]->mtl_sampler
                    : (ctx->ps_samplers[i]->mtl_sampler_nomip ? ctx->ps_samplers[i]->mtl_sampler_nomip : ctx->ps_samplers[i]->mtl_sampler);
            }
            if (psmp) [enc setFragmentSamplerState:psmp atIndex:(NSUInteger)i];

            uint32_t vneed = (vtex && vtex->mip_levels > 1)
                ? (vtex->mip_levels >= 32 ? ~0U : ((1U << vtex->mip_levels) - 1U)) : 0;
            int vmip_ok = (vneed != 0 && (vtex->populated_mips & vneed) == vneed);
            id<MTLSamplerState> vsmp = ctx->dev->default_sampler;
            if (ctx->vs_samplers[i]) {
                vsmp = (vmip_ok && ctx->vs_samplers[i]->mtl_sampler)
                    ? ctx->vs_samplers[i]->mtl_sampler
                    : (ctx->vs_samplers[i]->mtl_sampler_nomip ? ctx->vs_samplers[i]->mtl_sampler_nomip : ctx->vs_samplers[i]->mtl_sampler);
            }
            if (vsmp) [enc setVertexSamplerState:vsmp atIndex:(NSUInteger)i];
        }
        if (ctx->vs->info.uses_cmp_samp && ctx->vs->info.cmp_samp_slot != 0xFF) {
            uint32_t scmp[16];
            for (int k = 0; k < 16; k++) scmp[k] = (ctx->vs_samplers[k] && ctx->vs_samplers[k]->cmp_func) ? ctx->vs_samplers[k]->cmp_func : 4U;
            [enc setVertexBytes:scmp length:sizeof(scmp) atIndex:(NSUInteger)ctx->vs->info.cmp_samp_slot];
        }
        if (ctx->ps && ctx->ps->info.uses_cmp_samp && ctx->ps->info.cmp_samp_slot != 0xFF) {
            uint32_t scmp[16];
            for (int k = 0; k < 16; k++) scmp[k] = (ctx->ps_samplers[k] && ctx->ps_samplers[k]->cmp_func) ? ctx->ps_samplers[k]->cmp_func : 4U;
            [enc setFragmentBytes:scmp length:sizeof(scmp) atIndex:(NSUInteger)ctx->ps->info.cmp_samp_slot];
        }
        if (ctx->vs->info.uses_bufinfo && ctx->vs->info.bufinfo_slot != 0xFF) {
            uint32_t bsz[40];
            d3d11_fill_bufinfo(ctx->vs_srvs, NULL, bsz);
            [enc setVertexBytes:bsz length:sizeof(bsz) atIndex:(NSUInteger)ctx->vs->info.bufinfo_slot];
        }
        if (ctx->ps && ctx->ps->info.uses_bufinfo && ctx->ps->info.bufinfo_slot != 0xFF) {
            uint32_t bsz[40];
            d3d11_fill_bufinfo(ctx->ps_srvs, ctx->ps_uavs, bsz);
            [enc setFragmentBytes:bsz length:sizeof(bsz) atIndex:(NSUInteger)ctx->ps->info.bufinfo_slot];
        }

        if (args && !indexed) {
            [enc drawPrimitives:prim indirectBuffer:args->mtl_buf indirectBufferOffset:args_off];
        } else if (indexed && ctx->ib && ctx->ib->mtl_buf) {
            MTLIndexType itype = (ctx->ib_fmt == 57) ? MTLIndexTypeUInt16 : MTLIndexTypeUInt32;
            if (args) {
                [enc drawIndexedPrimitives:prim indexType:itype indexBuffer:ctx->ib->mtl_buf indexBufferOffset:ctx->ib_offset
                            indirectBuffer:args->mtl_buf indirectBufferOffset:args_off];
                return;
            }
            NSUInteger isz = (itype == MTLIndexTypeUInt16) ? 2 : 4;
            [enc drawIndexedPrimitives:prim indexCount:count indexType:itype
                           indexBuffer:ctx->ib->mtl_buf indexBufferOffset:(ctx->ib_offset + start * isz)
                         instanceCount:inst_cnt baseVertex:base_vtx baseInstance:base_inst];
        } else if (!args) {
            [enc drawPrimitives:prim vertexStart:start vertexCount:count
                  instanceCount:inst_cnt baseInstance:base_inst];
        }

    }
}

static void ctx_CSSetShader(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    d3d11_lock();
    ctx->cs = (b && b->kind == COM_CSHADER) ? (D3D11ShaderObj *)b : NULL;
    d3d11_unlock();
}
static void ctx_CSSetConstantBuffers(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 14; i++)
        ctx->cs_cbs[start + i] = arr ? (D3D11BufferObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void ctx_CSSetShaderResources(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 32; i++)
        ctx->cs_srvs[start + i] = arr ? (D3D11SRVObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
static void ctx_CopyStructureCount(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    D3D11BufferObj *dst = (D3D11BufferObj *)(uintptr_t)c->rdx;
    uint32_t dst_off = (uint32_t)c->r8;
    D3D11SRVObj *uav = (D3D11SRVObj *)(uintptr_t)c->r9;
    if (!ctx || !dst || dst->base.kind != COM_BUFFER || !dst->mtl_buf || !uav || uav->base.kind != COM_UAV) return;
    if (dst->byte_width < 4 || dst_off > dst->byte_width - 4) return;
    d3d11_lock();
    id<MTLBuffer> cb = uav_ensure_ctr_buf(ctx->dev, uav);
    if (cb) {
        @autoreleasepool {
            ctx_end_pass(ctx);
            id<MTLCommandBuffer> cmd = ctx_ensure_cb(ctx);
            id<MTLBlitCommandEncoder> bl = [cmd blitCommandEncoder];
            [bl copyFromBuffer:cb sourceOffset:0 toBuffer:dst->mtl_buf destinationOffset:dst_off size:4];
            [bl endEncoding];
        }
    }
    d3d11_unlock();
}
static void ctx_CSSetUnorderedAccessViews(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    uint64_t init_va = win64_arg_i(c, 4);
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 8; i++) {
        D3D11SRVObj *u = arr ? (D3D11SRVObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
        ctx->cs_uavs[start + i] = u;
        if (init_va && u) uav_set_init_count(ctx, u, R32(init_va + i * 4ULL));
    }
    d3d11_unlock();
}
static void ctx_CSSetSamplers(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t arr = c->r9;
    d3d11_lock();
    for (uint32_t i = 0; i < num && start + i < 16; i++)
        ctx->cs_samplers[start + i] = arr ? (D3D11SamplerObj *)(uintptr_t)R64(arr + i * 8ULL) : NULL;
    d3d11_unlock();
}
/* Group counts come from `args` at `args_off` when it is set: the GPU reads them, as it may still be writing them. */
static void ctx_dispatch_common(D3D11ContextObj *ctx, uint32_t gx, uint32_t gy, uint32_t gz, id<MTLBuffer> args, uint32_t args_off) {
    if (!ctx || !ctx->cs || (!args && (gx == 0 || gy == 0 || gz == 0))) return;
    ensure_shader_compiled(ctx->dev, ctx->cs);
    if (g_cap_log) cap_op(ctx, 1, gx, gy, gz);
    if (!ctx->cs->mtl_cpso) return;
    uint32_t tx = ctx->cs->info.cs_threads[0] ? ctx->cs->info.cs_threads[0] : 1;
    uint32_t ty = ctx->cs->info.cs_threads[1] ? ctx->cs->info.cs_threads[1] : 1;
    uint32_t tz = ctx->cs->info.cs_threads[2] ? ctx->cs->info.cs_threads[2] : 1;
    @autoreleasepool {
        ctx_end_pass(ctx);
        id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
        int use_ctr = ctx->cs->info.uses_uav_ctr && ctx->cs->info.uav_ctr_slot != 0xFF && ctx->dev->uav_ctr_buf != nil;
        if (use_ctr) {
            id<MTLBlitCommandEncoder> bl = [cb blitCommandEncoder];
            for (int i = 0; i < 8; i++) {
                D3D11SRVObj *u = ctx->cs_uavs[i];
                if (!u) continue;
                id<MTLBuffer> uc = uav_ensure_ctr_buf(ctx->dev, u);
                if (uc) [bl copyFromBuffer:uc sourceOffset:0 toBuffer:ctx->dev->uav_ctr_buf destinationOffset:(NSUInteger)(i * 4) size:4];
            }
            [bl endEncoding];
        }
        id<MTLComputeCommandEncoder> cenc = [cb computeCommandEncoder];
        [cenc setComputePipelineState:ctx->cs->mtl_cpso];
        for (int i = 0; i < 8; i++) {
            D3D11SRVObj *u = ctx->cs_uavs[i];
            if (u && u->tex && u->tex->mtl_tex) {
                [cenc setTexture:srv_tex_view_ex(u, ctx->cs->info.uav_dim[i], 1) atIndex:(NSUInteger)(32 + i)];
            } else if (u && u->buf_dxgi_fmt) {
                id<MTLTexture> utb = srv_get_texbuf(ctx->dev, u);
                if (utb) [cenc setTexture:utb atIndex:(NSUInteger)(32 + i)];
            }
        }
        for (uint32_t j = 0; j < ctx->cs->info.uav_buf_n; j++) {
            uint8_t r = ctx->cs->info.uav_buf_reg[j];
            NSUInteger sl = ctx->cs->info.uav_buf_slot[j];
            D3D11SRVObj *u = (r < 8) ? ctx->cs_uavs[r] : NULL;
            if (u && u->buf && u->buf->mtl_buf) [cenc setBuffer:u->buf->mtl_buf offset:srv_buf_byte_offset(u) atIndex:sl];
            else if (ctx->dev->zero_vb) [cenc setBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (uint32_t j = 0; j < ctx->cs->info.srv_buf_n; j++) {
            uint8_t r = ctx->cs->info.srv_buf_reg[j];
            NSUInteger sl = ctx->cs->info.srv_buf_slot[j];
            D3D11SRVObj *s = (r < 32) ? ctx->cs_srvs[r] : NULL;
            if (s && s->buf && s->buf->mtl_buf) [cenc setBuffer:s->buf->mtl_buf offset:srv_buf_byte_offset(s) atIndex:sl];
            else if (ctx->dev->zero_vb) [cenc setBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (uint32_t j = 0; j < ctx->cs->info.cb_buf_n; j++) {
            uint8_t r = ctx->cs->info.cb_buf_reg[j];
            NSUInteger sl = ctx->cs->info.cb_buf_slot[j];
            if (ctx->cs_cbs[r] && ctx->cs_cbs[r]->mtl_buf) {
                if (ctx->cs_cbs[r]->byte_width <= 4096) [cenc setBytes:[ctx->cs_cbs[r]->mtl_buf contents] length:ctx->cs_cbs[r]->byte_width atIndex:sl];
                else [cenc setBuffer:ctx->cs_cbs[r]->mtl_buf offset:0 atIndex:sl];
            } else if (ctx->dev->zero_vb) [cenc setBuffer:ctx->dev->zero_vb offset:0 atIndex:sl];
        }
        for (int i = 0; i < 32; i++) {
            D3D11Texture2DObj *ctex = (ctx->cs_srvs[i] && ctx->cs_srvs[i]->tex) ? ctx->cs_srvs[i]->tex : NULL;
            if (ctex && ctex->mtl_tex) {
                [cenc setTexture:srv_tex_view(ctx->cs_srvs[i], ctx->cs->info.tex_dim[i]) atIndex:(NSUInteger)i];
            } else if (ctx->cs_srvs[i] && ctx->cs_srvs[i]->buf_dxgi_fmt) {
                id<MTLTexture> ctb = srv_get_texbuf(ctx->dev, ctx->cs_srvs[i]);
                if (ctb) [cenc setTexture:ctb atIndex:(NSUInteger)i];
            }
            if (i < 16) {
                id<MTLSamplerState> csmp = ctx->cs_samplers[i] && ctx->cs_samplers[i]->mtl_sampler
                    ? ctx->cs_samplers[i]->mtl_sampler : ctx->dev->default_sampler;
                if (csmp) [cenc setSamplerState:csmp atIndex:(NSUInteger)i];
            }
        }
        if (ctx->cs->info.uses_cmp_samp && ctx->cs->info.cmp_samp_slot != 0xFF) {
            uint32_t scmp[16];
            for (int k = 0; k < 16; k++) scmp[k] = (ctx->cs_samplers[k] && ctx->cs_samplers[k]->cmp_func) ? ctx->cs_samplers[k]->cmp_func : 4U;
            [cenc setBytes:scmp length:sizeof(scmp) atIndex:(NSUInteger)ctx->cs->info.cmp_samp_slot];
        }
        if (ctx->cs->info.uses_bufinfo && ctx->cs->info.bufinfo_slot != 0xFF) {
            uint32_t bsz[40];
            d3d11_fill_bufinfo(ctx->cs_srvs, ctx->cs_uavs, bsz);
            [cenc setBytes:bsz length:sizeof(bsz) atIndex:(NSUInteger)ctx->cs->info.bufinfo_slot];
        }
        if (use_ctr) [cenc setBuffer:ctx->dev->uav_ctr_buf offset:0 atIndex:(NSUInteger)ctx->cs->info.uav_ctr_slot];
        if (args) [cenc dispatchThreadgroupsWithIndirectBuffer:args indirectBufferOffset:args_off threadsPerThreadgroup:MTLSizeMake(tx, ty, tz)];
        else      [cenc dispatchThreadgroups:MTLSizeMake(gx, gy, gz) threadsPerThreadgroup:MTLSizeMake(tx, ty, tz)];
        [cenc endEncoding];
        if (use_ctr) {
            id<MTLBlitCommandEncoder> bl = [cb blitCommandEncoder];
            for (int i = 0; i < 8; i++) {
                D3D11SRVObj *u = ctx->cs_uavs[i];
                if (u && u->counter_buf)
                    [bl copyFromBuffer:ctx->dev->uav_ctr_buf sourceOffset:(NSUInteger)(i * 4) toBuffer:u->counter_buf destinationOffset:0 size:4];
            }
            [bl endEncoding];
        }
    }
}
static void ctx_Dispatch(CPU64 *c, void *ud) {
    (void)ud;
    d3d11_lock();
    ctx_dispatch_common((D3D11ContextObj *)(uintptr_t)c->rcx, (uint32_t)c->rdx, (uint32_t)c->r8, (uint32_t)c->r9, nil, 0);
    d3d11_unlock();
}
static void ctx_DispatchIndirect(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    uint32_t off = (uint32_t)c->r8;
    if (!ctx || !b || b->kind != COM_BUFFER) return;
    d3d11_lock();
    D3D11BufferObj *buf = (D3D11BufferObj *)b;
    if (buf->mtl_buf && (off & 3) == 0 && buf->byte_width >= 12 && off <= buf->byte_width - 12) ctx_dispatch_common(ctx, 0, 0, 0, buf->mtl_buf, off);
    d3d11_unlock();
}

static void ctx_Draw(CPU64 *c, void *ud) {
    (void)ud;
    g_dbg_draws++;
    d3d11_lock();
    ctx_draw_common((D3D11ContextObj *)(uintptr_t)c->rcx, 0, (uint32_t)c->rdx, (uint32_t)c->r8, 0, 1, 0, NULL, 0);
    d3d11_unlock();
}
static void ctx_DrawIndexed(CPU64 *c, void *ud) {
    (void)ud;
    g_dbg_draws++;
    d3d11_lock();
    ctx_draw_common((D3D11ContextObj *)(uintptr_t)c->rcx, 1, (uint32_t)c->rdx, (uint32_t)c->r8, (int32_t)c->r9, 1, 0, NULL, 0);
    d3d11_unlock();
}

static void ctx_DrawIndexedInstanced(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx_cnt = (uint32_t)c->rdx;
    uint32_t inst_cnt = (uint32_t)c->r8;
    uint32_t start_idx = (uint32_t)c->r9;
    int32_t  base_vtx = (int32_t)win64_arg_i(c, 4);
    uint32_t start_inst = (uint32_t)win64_arg_i(c, 5);
    if (inst_cnt > 0) {
        d3d11_lock();
        ctx_draw_common((D3D11ContextObj *)(uintptr_t)c->rcx, 1, idx_cnt, start_idx, base_vtx, inst_cnt, start_inst, NULL, 0);
        d3d11_unlock();
    }
}
static void ctx_DrawInstanced(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t vtx_cnt = (uint32_t)c->rdx;
    uint32_t inst_cnt = (uint32_t)c->r8;
    uint32_t start_vtx = (uint32_t)c->r9;
    uint32_t start_inst = (uint32_t)win64_arg_i(c, 4);
    if (inst_cnt > 0) {
        d3d11_lock();
        ctx_draw_common((D3D11ContextObj *)(uintptr_t)c->rcx, 0, vtx_cnt, start_vtx, 0, inst_cnt, start_inst, NULL, 0);
        d3d11_unlock();
    }
}

/* The counts live in a GPU buffer whose layout Metal shares: count, instances, start(, base vertex), base instance. */
static void ctx_draw_indirect(CPU64 *c, int indexed) {
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    D3D11BufferObj *b = (D3D11BufferObj *)(uintptr_t)c->rdx;
    uint32_t off = (uint32_t)c->r8, need = indexed ? 20 : 16;
    if (!ctx || !b || b->base.kind != COM_BUFFER || !b->mtl_buf) return;
    if ((off & 3) || b->byte_width < need || off > b->byte_width - need) return;
    g_dbg_draws++;
    d3d11_lock();
    ctx_draw_common(ctx, indexed, 1, 0, 0, 1, 0, b, off);
    d3d11_unlock();
}
static void ctx_DrawIndexedInstancedIndirect(CPU64 *c, void *ud) { (void)ud; ctx_draw_indirect(c, 1); }
static void ctx_DrawInstancedIndirect(CPU64 *c, void *ud) { (void)ud; ctx_draw_indirect(c, 0); }

static void ctx_GenerateMips(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *b = (ComBase *)(uintptr_t)c->rdx;
    if (!ctx || !b || b->kind != COM_SRV) return;
    d3d11_lock();
    D3D11SRVObj *srv = (D3D11SRVObj *)b;
    if (srv->tex && srv->tex->mtl_tex && srv->tex->mip_levels > 1 &&
        !dxgi_is_bc(srv->tex->dxgi_fmt) && !dxgi_is_depth(srv->tex->dxgi_fmt)) {
        @autoreleasepool {
            ctx_end_pass(ctx);
            id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            [blit generateMipmapsForTexture:srv->tex->mtl_tex];
            [blit endEncoding];
        }
        srv->tex->populated_mips = (srv->tex->mip_levels >= 32) ? ~0U : ((1U << srv->tex->mip_levels) - 1U);
    }
    d3d11_unlock();
}

static void ctx_ResolveSubresource(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *dst = (ComBase *)(uintptr_t)c->rdx;
    uint32_t dst_sub = (uint32_t)c->r8;
    ComBase *src = (ComBase *)(uintptr_t)c->r9;
    uint32_t src_sub = (uint32_t)win64_arg_i(c, 4);
    if (!ctx || !dst || !src || dst->kind != COM_TEXTURE2D || src->kind != COM_TEXTURE2D) return;
    d3d11_lock();
    D3D11Texture2DObj *dt = (D3D11Texture2DObj *)dst;
    D3D11Texture2DObj *st = (D3D11Texture2DObj *)src;
    if (dt->mtl_tex && st->mtl_tex) {
        uint32_t dmips = dt->mip_levels ? dt->mip_levels : 1;
        uint32_t smips = st->mip_levels ? st->mip_levels : 1;
        uint32_t dmip = dst_sub % dmips, dsl = dst_sub / dmips;
        uint32_t smip = src_sub % smips, ssl = src_sub / smips;
        if (dsl >= (dt->array_size ? dt->array_size : 1)) dsl = 0;
        if (ssl >= (st->array_size ? st->array_size : 1)) ssl = 0;
        uint32_t dw = dt->width >> dmip; if (dw == 0) dw = 1;
        uint32_t dh = dt->height >> dmip; if (dh == 0) dh = 1;
        uint32_t sw = st->width >> smip; if (sw == 0) sw = 1;
        uint32_t sh = st->height >> smip; if (sh == 0) sh = 1;
        uint32_t w = dw < sw ? dw : sw;
        uint32_t h = dh < sh ? dh : sh;
        @autoreleasepool {
            ctx_end_pass(ctx);
            id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            [blit copyFromTexture:st->mtl_tex sourceSlice:ssl sourceLevel:smip
                     sourceOrigin:MTLOriginMake(0, 0, 0) sourceSize:MTLSizeMake(w, h, 1)
                        toTexture:dt->mtl_tex destinationSlice:dsl destinationLevel:dmip
                destinationOrigin:MTLOriginMake(0, 0, 0)];
            [blit endEncoding];
        }
        if (dmip < 32) dt->populated_mips |= (1U << dmip);
    }
    d3d11_unlock();
}

static void ctx_GetData(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p_data = c->r8;
    uint32_t sz = (uint32_t)c->r9;
    if (p_data && sz > 0 && sz <= 256) {
        memset((void *)(uintptr_t)p_data, 0, sz);
        if (sz == 4) W32(p_data, 1U);                 /* D3D11_QUERY_EVENT: TRUE */
        else if (sz == 8) W64(p_data, 1ULL);          /* Timestamp / Occlusion */
        else if (sz == 16) W64(p_data, 1000000000ULL);/* D3D11_QUERY_DATA_TIMESTAMP_DISJOINT */
    }
    c->rax = S_OK_HR;
}

static void ctx_Flush(CPU64 *c, void *ud) {
    (void)ud;
    d3d11_lock();
    ctx_flush_gpu((D3D11ContextObj *)(uintptr_t)c->rcx, 0);
    d3d11_unlock();
}

static void ctx_CopyResource(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *dst = (ComBase *)(uintptr_t)c->rdx;
    ComBase *src = (ComBase *)(uintptr_t)c->r8;
    if (!ctx || !dst || !src) return;
    d3d11_lock();
    if (dst->kind == COM_TEXTURE2D && src->kind == COM_TEXTURE2D) {
        D3D11Texture2DObj *dt = (D3D11Texture2DObj *)dst;
        D3D11Texture2DObj *st = (D3D11Texture2DObj *)src;
        if (!dt->mtl_tex || !st->mtl_tex) { d3d11_unlock(); return; }
        @autoreleasepool {
            ctx_end_pass(ctx);
            id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            uint32_t nm = st->mip_levels < dt->mip_levels ? st->mip_levels : dt->mip_levels;
            if (nm == 0) nm = 1;
            int vol = st->mtl_tex.textureType == MTLTextureType3D;
            uint32_t slices = vol ? 1 : (st->array_size < dt->array_size ? st->array_size : dt->array_size);
            if (slices == 0) slices = 1;
            for (uint32_t m = 0; m < nm; m++) {
                uint32_t md = vol ? (uint32_t)st->mtl_tex.depth >> m : 1; if (md == 0) md = 1;
                uint32_t mw = st->width >> m; if (mw == 0) mw = 1;
                uint32_t mh = st->height >> m; if (mh == 0) mh = 1;
                for (uint32_t sl = 0; sl < slices; sl++)
                    [blit copyFromTexture:st->mtl_tex sourceSlice:sl sourceLevel:m
                             sourceOrigin:MTLOriginMake(0, 0, 0)
                               sourceSize:MTLSizeMake(mw, mh, md)
                                toTexture:dt->mtl_tex destinationSlice:sl destinationLevel:m
                        destinationOrigin:MTLOriginMake(0, 0, 0)];
                if (m < 32) dt->populated_mips |= (1U << m);
            }
            [blit endEncoding];
        }
    } else if (dst->kind == COM_BUFFER && src->kind == COM_BUFFER) {
        ctx_flush_gpu(ctx, 1);
        D3D11BufferObj *db = (D3D11BufferObj *)dst;
        D3D11BufferObj *sb = (D3D11BufferObj *)src;
        uint32_t n = db->byte_width < sb->byte_width ? db->byte_width : sb->byte_width;
        memcpy([db->mtl_buf contents], [sb->mtl_buf contents], n);
    }
    d3d11_unlock();
}

static void ctx_CopySubresourceRegion(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *dst = (ComBase *)(uintptr_t)c->rdx;
    uint32_t dst_sub = (uint32_t)c->r8;
    uint32_t dst_x = (uint32_t)c->r9;
    uint32_t dst_y = (uint32_t)win64_arg_i(c, 4);
    uint32_t dst_z = (uint32_t)win64_arg_i(c, 5);
    ComBase *src = (ComBase *)(uintptr_t)win64_arg_i(c, 6);
    uint32_t src_sub = (uint32_t)win64_arg_i(c, 7);
    uint64_t src_box = win64_arg_i(c, 8);
    if (!ctx || !dst || !src) return;
    d3d11_lock();
    if (dst->kind == COM_TEXTURE2D && src->kind == COM_TEXTURE2D) {
        D3D11Texture2DObj *dt = (D3D11Texture2DObj *)dst;
        D3D11Texture2DObj *st = (D3D11Texture2DObj *)src;
        if (!dt->mtl_tex || !st->mtl_tex) { d3d11_unlock(); return; }
        if (dt->mtl_tex && st->mtl_tex) {
            /* A subresource is mip + slice * mips; a volume has one per mip and is addressed in depth by z. */
            uint32_t smips = st->mip_levels ? st->mip_levels : 1, dmips = dt->mip_levels ? dt->mip_levels : 1;
            uint32_t smip = src_sub % smips, sslice = src_sub / smips;
            uint32_t dmip = dst_sub % dmips, dslice = dst_sub / dmips;
            int s3d = st->mtl_tex.textureType == MTLTextureType3D, d3d = dt->mtl_tex.textureType == MTLTextureType3D;
            uint32_t sd = s3d ? (uint32_t)st->mtl_tex.depth >> smip : 1, dd = d3d ? (uint32_t)dt->mtl_tex.depth >> dmip : 1;
            if (sd == 0) sd = 1;
            if (dd == 0) dd = 1;
            uint32_t sz = 0, cd = sd;
            uint32_t sw = st->width >> smip; if (sw == 0) sw = 1;
            uint32_t sh = st->height >> smip; if (sh == 0) sh = 1;
            uint32_t dw = dt->width >> dmip; if (dw == 0) dw = 1;
            uint32_t dh = dt->height >> dmip; if (dh == 0) dh = 1;
            uint32_t sx = 0, sy = 0, cw = sw, ch = sh;
            if (src_box) {
                sx = R32(src_box + 0); sy = R32(src_box + 4);
                uint32_t sr = R32(src_box + 12), sb = R32(src_box + 16);
                cw = (sr > sx) ? (sr - sx) : 0;
                ch = (sb > sy) ? (sb - sy) : 0;
                if (s3d) {
                    uint32_t sk = R32(src_box + 20);
                    sz = R32(src_box + 8);
                    cd = (sk > sz) ? (sk - sz) : 0;
                }
            }
            if (!d3d) dst_z = 0;
            if (sx < sw && sy < sh && sz < sd && dst_x < dw && dst_y < dh && dst_z < dd && cw > 0 && ch > 0 && cd > 0 &&
                (s3d || sslice < st->array_size || sslice == 0) && (d3d || dslice < dt->array_size || dslice == 0)) {
                if (cd > sd - sz) cd = sd - sz;
                if (cd > dd - dst_z) cd = dd - dst_z;
                if (sx + cw > sw) cw = sw - sx;
                if (sy + ch > sh) ch = sh - sy;
                if (dst_x + cw > dw) cw = dw - dst_x;
                if (dst_y + ch > dh) ch = dh - dst_y;
                @autoreleasepool {
                    ctx_end_pass(ctx);
                    id<MTLCommandBuffer> cb = ctx_ensure_cb(ctx);
                    id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
                    [blit copyFromTexture:st->mtl_tex sourceSlice:s3d ? 0 : sslice sourceLevel:smip
                             sourceOrigin:MTLOriginMake(sx, sy, sz)
                               sourceSize:MTLSizeMake(cw, ch, cd)
                                toTexture:dt->mtl_tex destinationSlice:d3d ? 0 : dslice destinationLevel:dmip
                        destinationOrigin:MTLOriginMake(dst_x, dst_y, dst_z)];
                    [blit endEncoding];
                }
                if (dmip < 32) dt->populated_mips |= (1U << dmip);
            }
        }
    } else if (dst->kind == COM_BUFFER && src->kind == COM_BUFFER) {
        ctx_flush_gpu(ctx, 1);
        D3D11BufferObj *db = (D3D11BufferObj *)dst;
        D3D11BufferObj *sb = (D3D11BufferObj *)src;
        uint32_t sx = src_box ? R32(src_box + 0) : 0;
        uint32_t sr = src_box ? R32(src_box + 12) : sb->byte_width;
        if (sr > sx && dst_x < db->byte_width && sx < sb->byte_width) {
            uint32_t n = sr - sx;
            if (sx + n > sb->byte_width) n = sb->byte_width - sx;
            if (dst_x + n > db->byte_width) n = db->byte_width - dst_x;
            memcpy((uint8_t *)[db->mtl_buf contents] + dst_x, (const uint8_t *)[sb->mtl_buf contents] + sx, n);
        }
    }
    d3d11_unlock();
}

static void ctx_Map(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *res = (ComBase *)(uintptr_t)c->rdx;
    uint32_t subres = (uint32_t)c->r8;
    uint32_t map_type = (uint32_t)c->r9;
    uint64_t mapped_va = win64_arg_i(c, 5);
    if (!res || !mapped_va) { c->rax = E_INVALIDARG_H; return; }
    d3d11_lock();
    if (res->kind == COM_BUFFER) {
        D3D11BufferObj *b = (D3D11BufferObj *)res;
        if (ctx && map_type == 4 && (b->byte_width > 4096 || (b->bind_flags & ~4U) != 0)) {
            /* Rotate 4-slot ring on WRITE_DISCARD to avoid per-draw GPU stalls. */
            if (!b->ring[0]) b->ring[0] = b->mtl_buf;
            b->ring_idx = (b->ring_idx + 1U) & 3U;
            if (!b->ring[b->ring_idx]) {
                uint32_t align_m = (b->bind_flags & 0x88U) ? 255U : 63U;
                uint32_t alloc_len = (b->byte_width + align_m) & ~align_m;
                b->ring[b->ring_idx] = [ctx->dev->mtl_dev newBufferWithLength:alloc_len
                                                                      options:MTLResourceStorageModeShared];
            }
            if (++b->ring_used >= 4U) {
                ctx_flush_gpu(ctx, 1);
                b->ring_used = 0;
            }
            if (b->ring[b->ring_idx]) b->mtl_buf = b->ring[b->ring_idx];
        } else if (ctx && (map_type == 1 || map_type == 3)) {
            ctx_flush_gpu(ctx, 1);
        }
        W64(mapped_va + 0, (uint64_t)(uintptr_t)[b->mtl_buf contents]);
        W32(mapped_va + 8, b->byte_width);
        W32(mapped_va + 12, b->byte_width);
        c->rax = S_OK_HR;
        d3d11_unlock();
        return;
    }
    if (res->kind == COM_TEXTURE2D) {
        if (ctx && (map_type == 1 || map_type == 2 || map_type == 3 || map_type == 5)) ctx_flush_gpu(ctx, 1);
        D3D11Texture2DObj *t = (D3D11Texture2DObj *)res;
        uint32_t mips = t->mip_levels ? t->mip_levels : 1;
        uint32_t mip = subres % mips, slice = subres / mips;
        if (slice >= (t->array_size ? t->array_size : 1)) { mip = 0; slice = 0; }
        uint32_t mw = t->width >> mip; if (mw == 0) mw = 1;
        uint32_t mh = t->height >> mip; if (mh == 0) mh = 1;
        uint32_t row_pitch = dxgi_row_pitch(t->dxgi_fmt, mw);
        if (row_pitch < mtl_min_row_pitch(t->mtl_fmt, mw)) row_pitch = mtl_min_row_pitch(t->mtl_fmt, mw);
        uint32_t nrows = dxgi_num_rows(t->dxgi_fmt, mh);
        int vol = t->mtl_tex && t->mtl_tex.textureType == MTLTextureType3D;
        uint32_t md = vol ? (uint32_t)t->mtl_tex.depth >> mip : 1; if (md == 0) md = 1;
        size_t slice_bytes = (size_t)row_pitch * nrows, total = slice_bytes * md; /* a volume maps every depth slice */
        if (vol) slice = 0;
        if (t->mapped_cpu) free(t->mapped_cpu);
        t->mapped_cpu = (uint8_t *)calloc(1, total ? total : 16);
        t->mapped_mip = mip;
        t->mapped_slice = slice;
        t->mapped_pitch = row_pitch;
        t->mapped_maptype = map_type;
        if ((map_type == 1 || map_type == 2 || map_type == 3 || map_type == 5) && !dxgi_is_depth(t->dxgi_fmt) && t->mtl_tex &&
            t->mtl_tex.storageMode != MTLStorageModePrivate) {
            [t->mtl_tex getBytes:t->mapped_cpu bytesPerRow:row_pitch bytesPerImage:vol ? slice_bytes : 0
                      fromRegion:MTLRegionMake3D(0, 0, 0, mw, mh, md) mipmapLevel:mip slice:slice];
        }
        W64(mapped_va + 0, (uint64_t)(uintptr_t)t->mapped_cpu);
        W32(mapped_va + 8, row_pitch);
        W32(mapped_va + 12, (uint32_t)slice_bytes);
        c->rax = S_OK_HR;
        d3d11_unlock();
        return;
    }
    c->rax = E_FAIL_HR;
    d3d11_unlock();
}

static void ctx_Unmap(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *res = (ComBase *)(uintptr_t)c->rdx;
    if (res && res->kind == COM_TEXTURE2D) {
        d3d11_lock();
        D3D11Texture2DObj *t = (D3D11Texture2DObj *)res;
        if (t->mapped_cpu) {
            if (t->mapped_maptype != 1 && !dxgi_is_depth(t->dxgi_fmt) && t->mtl_tex) {
                if (ctx) ctx_flush_gpu(ctx, 1);
                uint32_t mip = t->mapped_mip < t->mip_levels ? t->mapped_mip : 0;
                uint32_t mw = t->width >> mip; if (mw == 0) mw = 1;
                uint32_t mh = t->height >> mip; if (mh == 0) mh = 1;
                int vol = t->mtl_tex.textureType == MTLTextureType3D;
                uint32_t md = vol ? (uint32_t)t->mtl_tex.depth >> mip : 1; if (md == 0) md = 1;
                [t->mtl_tex replaceRegion:MTLRegionMake3D(0, 0, 0, mw, mh, md) mipmapLevel:mip slice:t->mapped_slice
                                withBytes:t->mapped_cpu bytesPerRow:t->mapped_pitch
                            bytesPerImage:vol ? (NSUInteger)t->mapped_pitch * dxgi_num_rows(t->dxgi_fmt, mh) : 0];
                if (mip < 32) t->populated_mips |= (1U << mip);
            }
            free(t->mapped_cpu);
            t->mapped_cpu = NULL;
        }
        d3d11_unlock();
    }
}

static void ctx_UpdateSubresource(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    ComBase *res = (ComBase *)(uintptr_t)c->rdx;
    uint32_t subres = (uint32_t)c->r8;
    uint64_t box_va = c->r9;
    uint64_t src_va = win64_arg_i(c, 4);
    uint32_t src_pitch = (uint32_t)win64_arg_i(c, 5);
    if (!res || !src_va) return;
    d3d11_lock();
    if (res->kind == COM_BUFFER) {
        D3D11BufferObj *b = (D3D11BufferObj *)res;
        if (ctx && (b->byte_width > 4096 || (b->bind_flags & ~4U) != 0)) ctx_flush_gpu(ctx, 1);
        uint32_t off = box_va ? R32(box_va + 0) : 0;
        uint32_t end = box_va ? R32(box_va + 12) : b->byte_width;
        if (end > b->byte_width) end = b->byte_width;
        if (end > off) memcpy((uint8_t *)[b->mtl_buf contents] + off, (const void *)(uintptr_t)src_va, end - off);
    } else if (res->kind == COM_TEXTURE2D) {
        if (ctx) ctx_flush_gpu(ctx, 1);
        D3D11Texture2DObj *t = (D3D11Texture2DObj *)res;
        if (t->mtl_tex && !dxgi_is_depth(t->dxgi_fmt)) {
            uint32_t mips = t->mip_levels ? t->mip_levels : 1;
            uint32_t arr  = t->array_size ? t->array_size : 1;
            uint32_t mip  = subres % mips;
            uint32_t sl   = subres / mips;
            if (sl >= arr) sl = 0;
            uint32_t mw = t->width >> mip; if (mw == 0) mw = 1;
            uint32_t mh = t->height >> mip; if (mh == 0) mh = 1;
            uint32_t x = 0, y = 0, rw = mw, rh = mh;
            if (box_va) {
                x = R32(box_va + 0); y = R32(box_va + 4);
                uint32_t r = R32(box_va + 12), b = R32(box_va + 16);
                rw = (r > x) ? (r - x) : 0;
                rh = (b > y) ? (b - y) : 0;
            }
            if (x < mw && y < mh && rw > 0 && rh > 0) {
                if (x + rw > mw) rw = mw - x;
                if (y + rh > mh) rh = mh - y;
                uint32_t min_pitch = dxgi_row_pitch(t->dxgi_fmt, rw);
                uint32_t pitch = (src_pitch >= min_pitch) ? src_pitch : min_pitch;
                uint32_t min_p = mtl_min_row_pitch(t->mtl_fmt, rw);
                if (pitch < min_p) pitch = min_p;
                if (t->mtl_tex.textureType == MTLTextureType3D) {
                    uint32_t md = (uint32_t)t->mtl_tex.depth >> mip;
                    if (md == 0) md = 1;
                    uint32_t z0 = box_va ? R32(box_va + 8) : 0;
                    uint32_t z1 = box_va ? R32(box_va + 20) : md;
                    if (z0 < md && z1 > z0) {
                        uint32_t rd = z1 - z0;
                        if (rd > md - z0) rd = md - z0;
                        uint32_t sp = (uint32_t)win64_arg_i(c, 6);
                        uint32_t min_sp = pitch * dxgi_num_rows(t->dxgi_fmt, rh);
                        if (sp < min_sp) sp = min_sp;
                        [t->mtl_tex replaceRegion:MTLRegionMake3D(x, y, z0, rw, rh, rd) mipmapLevel:mip slice:0
                                        withBytes:(const void *)(uintptr_t)src_va bytesPerRow:pitch bytesPerImage:sp];
                    }
                } else {
                    [t->mtl_tex replaceRegion:MTLRegionMake2D(x, y, rw, rh) mipmapLevel:mip slice:sl
                                    withBytes:(const void *)(uintptr_t)src_va bytesPerRow:pitch bytesPerImage:0];
                }
                if (mip < 32) t->populated_mips |= (1U << mip);
            }
        }
    }
    d3d11_unlock();
}

/* ---- IDXGISwapChain / IDXGIAdapter / IDXGIFactory ---- */
static void sc_GetBuffer(CPU64 *c, void *ud) {
    (void)ud;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)(uintptr_t)c->rcx;
    uint64_t out_va = c->r9;
    if (!sc || !out_va) { c->rax = E_INVALIDARG_H; return; }
    d3d11_lock();
    if (!sc->backbuffer) { d3d11_unlock(); c->rax = E_INVALIDARG_H; return; }
    com_addref_obj(&sc->backbuffer->base);
    W64(out_va, (uint64_t)(uintptr_t)sc->backbuffer);
    d3d11_unlock();
    c->rax = S_OK_HR;
}

static void sc_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx;
    if (!sc || !d) { c->rax = E_INVALIDARG_H; return; }
    memset((void *)(uintptr_t)d, 0, 72);
    W32(d + 0, sc->width); W32(d + 4, sc->height);
    W32(d + 8, 60); W32(d + 12, 1);
    W32(d + 16, sc->backbuffer ? sc->backbuffer->dxgi_fmt : 28);
    W32(d + 28, 1);  /* SampleDesc.Count */
    W32(d + 36, 0x20 /* DXGI_USAGE_RENDER_TARGET_OUTPUT */);
    W32(d + 40, 1);  /* BufferCount */
    W64(d + 48, 0x1000ULL);
    W32(d + 56, 1);  /* Windowed */
    c->rax = S_OK_HR;
}

static uint64_t g_vt_output[16];

static void sc_SetFullscreenState(CPU64 *c, void *ud) {
    (void)ud;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)(uintptr_t)c->rcx;
    int fs = (c->rdx != 0);
    if (sc) {
        sc->is_fullscreen = fs;
        if (getenv("ELF64_IO_LOG"))
            fprintf(stderr, "[d3d11_metal] SetFullscreenState fs=%d\n", fs);
        if (sc->sdl_win && !getenv("ELF64_HEADLESS")) {
            void (^apply)(void) = ^{
                if (fs && sc->hwnd) win32_clear_borderless_fs(sc->hwnd);
                SDL_SetWindowFullscreen(sc->sdl_win, fs ? SDL_WINDOW_FULLSCREEN_DESKTOP : 0);
                if (!fs) win32_fit_window_size(sc->sdl_win, (int)sc->width, (int)sc->height);
                if (sc->metal_layer) sc->metal_layer.drawableSize = CGSizeMake(sc->width, sc->height);
            };
            if ([NSThread isMainThread]) apply();
            else dispatch_async(dispatch_get_main_queue(), apply);
        }
    }
    c->rax = S_OK_HR;
}

static void sc_GetFullscreenState(CPU64 *c, void *ud) {
    (void)ud;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)(uintptr_t)c->rcx;
    if (c->rdx) W32(c->rdx, sc ? (uint32_t)sc->is_fullscreen : 0U);
    if (c->r8)  W64(c->r8, 0);
    c->rax = S_OK_HR;
}

static void sc_ResizeBuffers(CPU64 *c, void *ud) {
    (void)ud;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)(uintptr_t)c->rcx;
    uint32_t w = (uint32_t)c->r8;
    uint32_t h = (uint32_t)c->r9;
    uint32_t fmt = (uint32_t)win64_arg_i(c, 4);
    if (!sc) { c->rax = E_INVALIDARG_H; return; }
    /* DXGI spec: 0 width/height queries the OutputWindow's current client rect. */
    if (w == 0 || h == 0) {
        int hw = (int)sc->width, hh = (int)sc->height;
        if (sc->hwnd) win32_get_hwnd_size(sc->hwnd, &hw, &hh);
        if (w == 0) w = hw > 0 ? (uint32_t)hw : sc->width;
        if (h == 0) h = hh > 0 ? (uint32_t)hh : sc->height;
    }
    if (fmt == 0 && sc->backbuffer) fmt = sc->backbuffer->dxgi_fmt;
    if (getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[d3d11_metal] ResizeBuffers %ux%u -> %ux%u fmt=%u\n", sc->width, sc->height, w, h, fmt);
    d3d11_lock();
    if (sc->dev && sc->dev->imm_ctx) {
        ctx_flush_gpu(sc->dev->imm_ctx, 1);
        for (int i = 0; i < 8; i++) {
            if (sc->dev->imm_ctx->rtvs[i] && sc->dev->imm_ctx->rtvs[i]->tex == sc->backbuffer)
                sc->dev->imm_ctx->rtvs[i] = NULL;
        }
    }
    if (w != sc->width || h != sc->height || (fmt && sc->backbuffer && fmt != sc->backbuffer->dxgi_fmt)) {
        D3D11Texture2DObj *old_bb = sc->backbuffer;
        sc->width = w; sc->height = h;
        sc->backbuffer = create_tex2d_internal(sc->dev, w, h, fmt ? fmt : 28, 0, 1, 0);
        if (old_bb) com_release_obj(&old_bb->base);
        win32_set_backbuffer_size((int)w, (int)h);
        if (sc->hwnd) win32_set_hwnd_size(sc->hwnd, (int)w, (int)h);
        if (sc->sdl_win && !sc->is_fullscreen && [NSThread isMainThread]) win32_fit_window_size(sc->sdl_win, (int)w, (int)h);
        if (sc->metal_layer) sc->metal_layer.drawableSize = CGSizeMake(w, h);
    }
    d3d11_unlock();
    c->rax = S_OK_HR;
}

static void sc_ResizeTarget(CPU64 *c, void *ud) {
    (void)ud;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)(uintptr_t)c->rcx;
    uint64_t mode_va = c->rdx;
    if (sc && mode_va) {
        uint32_t w = R32(mode_va + 0), h = R32(mode_va + 4);
        if (getenv("ELF64_IO_LOG"))
            fprintf(stderr, "[d3d11_metal] ResizeTarget %ux%u\n", w, h);
        if (sc->sdl_win && !sc->is_fullscreen && w >= 320 && h >= 200 && w <= 8192 && h <= 8192) {
            void (^apply)(void) = ^{
                if (sc->sdl_win && !sc->is_fullscreen) win32_fit_window_size(sc->sdl_win, (int)w, (int)h);
                if (sc->metal_layer) sc->metal_layer.drawableSize = CGSizeMake(sc->width, sc->height);
            };
            if ([NSThread isMainThread]) apply();
            else dispatch_async(dispatch_get_main_queue(), apply);
        }
    }
    c->rax = S_OK_HR;
}

static void sc_GetContainingOutput(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_va = c->rdx;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    ComBase *o = (ComBase *)calloc(1, sizeof(ComBase));
    o->lpVtbl = g_vt_output; o->kind = COM_GENERIC_STATE; o->refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)o);
    c->rax = S_OK_HR;
}

static FILE    *g_rec_fp = NULL;
static uint8_t *g_rec_buf = NULL;
static uint32_t g_rec_w = 0, g_rec_h = 0;

static void rec_close_atexit(void) {
    if (g_rec_fp) { pclose(g_rec_fp); g_rec_fp = NULL; }
    free(g_rec_buf); g_rec_buf = NULL;
}

static void rec_draw_cursor(uint8_t *px, uint32_t w, uint32_t h, int mx, int my) {
    static const char *arrow[14] = {
        "X           ",
        "XX          ",
        "X.X         ",
        "X..X        ",
        "X...X       ",
        "X....X      ",
        "X.....X     ",
        "X......X    ",
        "X.......X   ",
        "X....XXXX   ",
        "X..X..X     ",
        "X.X X..X    ",
        "XX   X..X   ",
        "     XXXX   ",
    };
    for (int dy = 0; dy < 14; dy++) {
        int y = my + dy;
        if (y < 0 || y >= (int)h) continue;
        for (int dx = 0; dx < 12; dx++) {
            char ch = arrow[dy][dx];
            if (ch == ' ') continue;
            int x = mx + dx;
            if (x < 0 || x >= (int)w) continue;
            uint8_t *p = px + ((size_t)y * w + (size_t)x) * 4;
            uint8_t v = (ch == '.') ? 255 : 15;
            p[0] = v; p[1] = v; p[2] = v; p[3] = 255;
        }
    }
}

static void rec_capture_frame(D3D11Texture2DObj *bb) {
    const char *rec_path = getenv("ELF64_RECORD_MP4");
    if (!rec_path || !*rec_path || !bb || !bb->mtl_tex) return;
    static uint64_t last_ns = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    if (last_ns && now_ns - last_ns < 33333333ULL) return;
    uint32_t w = bb->width, h = bb->height;
    if (!g_rec_fp) {
        const char *pix = (bb->mtl_fmt == MTLPixelFormatBGRA8Unorm) ? "bgra" : "rgba";
        char cmd[1024];
        char qpath[768];
        size_t qi = 0;
        for (const char *s = rec_path; *s && qi + 5 < sizeof(qpath); s++) {
            if (*s == '\'') { memcpy(qpath + qi, "'\\''", 4); qi += 4; }
            else qpath[qi++] = *s;
        }
        qpath[qi] = '\0';
        int cn = snprintf(cmd, sizeof(cmd),
                          "ffmpeg -y -loglevel error -f rawvideo -pix_fmt %s -s %ux%u -r 30 -i - "
                          "-c:v libx264 -preset ultrafast -crf 20 -pix_fmt yuv420p "
                          "-movflags +frag_keyframe+empty_moov+default_base_moof '%s'",
                          pix, w, h, qpath);
        if (cn < 0 || (size_t)cn >= sizeof(cmd)) return;
        g_rec_fp = popen(cmd, "w");
        g_rec_buf = (uint8_t *)malloc((size_t)w * h * 4);
        g_rec_w = w; g_rec_h = h;
        atexit(rec_close_atexit);
        fprintf(stderr, "[d3d11_metal] recording %ux%u@30fps -> %s\n", w, h, rec_path);
    }
    if (!g_rec_fp || !g_rec_buf || w != g_rec_w || h != g_rec_h) return;
    [bb->mtl_tex getBytes:g_rec_buf bytesPerRow:w * 4 fromRegion:MTLRegionMake2D(0, 0, w, h) mipmapLevel:0];
    if (!SDL_GetRelativeMouseMode()) {
        int mx = 0, my = 0;
        win32_get_mouse_xy(&mx, &my);
        rec_draw_cursor(g_rec_buf, w, h, mx, my);
    }
    int reps = last_ns ? (int)((now_ns - last_ns) / 33333333ULL) : 1;
    if (reps < 1) reps = 1;
    if (reps > 3) reps = 3;
    last_ns = now_ns;
    for (int i = 0; i < reps; i++) fwrite(g_rec_buf, 1, (size_t)w * h * 4, g_rec_fp);
    fflush(g_rec_fp);
}

static id<MTLRenderPipelineState> g_present_blit_pso = nil;
static id<MTLSamplerState>        g_present_blit_smp = nil;

static id<MTLRenderPipelineState> get_present_blit_pso(id<MTLDevice> dev, MTLPixelFormat dst_fmt) {
    if (g_present_blit_pso) return g_present_blit_pso;
    static NSString *const src =
        @"#include <metal_stdlib>\n"
         "using namespace metal;\n"
         "struct POut { float4 pos [[position]]; float2 uv; };\n"
         "vertex POut p_vs(uint vid [[vertex_id]]) {\n"
         "    float2 p = float2((vid == 1) ? 3.0 : -1.0, (vid == 2) ? -3.0 : 1.0);\n"
         "    POut o; o.pos = float4(p, 0.0, 1.0); o.uv = float2(p.x * 0.5 + 0.5, 0.5 - p.y * 0.5); return o;\n"
         "}\n"
         "fragment float4 p_ps(POut in [[stage_in]], texture2d<float> t [[texture(0)]], sampler s [[sampler(0)]]) {\n"
         "    return t.sample(s, in.uv);\n"
         "}\n";
    NSError *err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
    if (!lib) return nil;
    MTLRenderPipelineDescriptor *d = [[MTLRenderPipelineDescriptor alloc] init];
    d.vertexFunction = [lib newFunctionWithName:@"p_vs"];
    d.fragmentFunction = [lib newFunctionWithName:@"p_ps"];
    d.colorAttachments[0].pixelFormat = dst_fmt;
    g_present_blit_pso = [dev newRenderPipelineStateWithDescriptor:d error:&err];
    MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
    sd.minFilter = MTLSamplerMinMagFilterLinear;
    sd.magFilter = MTLSamplerMinMagFilterLinear;
    g_present_blit_smp = [dev newSamplerStateWithDescriptor:sd];
    return g_present_blit_pso;
}

static void sc_Present(CPU64 *c, void *ud) {
    (void)ud;
    static uint32_t g_present_frames = 0;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)(uintptr_t)c->rcx;
    if (sc) {
        d3d11_lock();
        if (sc->dev && sc->dev->imm_ctx) {
            int need_cpu = (getenv("ELF64_DUMP_FRAME") != NULL || getenv("ELF64_CONTROL_FILE") != NULL || getenv("ELF64_RECORD_MP4") != NULL);
            if (need_cpu) {
                ctx_flush_gpu(sc->dev->imm_ctx, 1);
                cap_frame_edge(sc->dev->imm_ctx);
            } else {
                ctx_end_pass(sc->dev->imm_ctx);
            }
        }
        if (sc->backbuffer) {
            g_present_frames++;
            g_dbg_frames = g_present_frames;
            extern void win32_script_input_tick(uint32_t frame);
            win32_script_input_tick(g_present_frames);
            if (g_present_frames == 1 && (getenv("ELF64_TRACE") || getenv("ELF64_DUMP_FRAME"))) {
                fprintf(stderr, "[d3d11_metal] FIRST FRAME PRESENTED (%ux%u)\n", sc->width, sc->height);
            }
            const char *diag_exit_env = getenv("ELF64_EXIT_AFTER_FRAMES");
            uint32_t diag_exit_f = diag_exit_env ? (uint32_t)atoi(diag_exit_env) : 0;
            if (getenv("ELF64_D3D11_TRACE") && (g_present_frames <= 5 || g_present_frames == 15 || g_present_frames == 30 || g_present_frames == 60 || (diag_exit_f && g_present_frames == diag_exit_f))) {
                D3D11Texture2DObj *rt0 = (sc->dev && sc->dev->imm_ctx && sc->dev->imm_ctx->rtvs[0]) ? sc->dev->imm_ctx->rtvs[0]->tex : NULL;
                fprintf(stderr, "[d3d11_diag] frame=%u draws=%u clears=%u pso_fail=%u pso_cnt=%d vs=%p ps=%p rtv0=%p(%ux%u fmt=%u) bb=%p\n",
                        g_present_frames, g_dbg_draws, g_dbg_clears, g_dbg_pso_fail,
                        sc->dev ? sc->dev->pso_count : 0,
                        sc->dev && sc->dev->imm_ctx ? (void *)sc->dev->imm_ctx->vs : NULL,
                        sc->dev && sc->dev->imm_ctx ? (void *)sc->dev->imm_ctx->ps : NULL,
                        (void *)rt0, rt0 ? rt0->width : 0, rt0 ? rt0->height : 0, rt0 ? rt0->dxgi_fmt : 0,
                        (void *)sc->backbuffer);
                if (g_present_frames == 30 && rt0 && rt0->mtl_tex && rt0->width > 0 && rt0->height > 0 &&
                    (rt0->mtl_fmt == MTLPixelFormatRGBA8Unorm || rt0->mtl_fmt == MTLPixelFormatRGBA8Unorm_sRGB ||
                     rt0->mtl_fmt == MTLPixelFormatBGRA8Unorm || rt0->mtl_fmt == MTLPixelFormatBGRA8Unorm_sRGB)) {
                    uint32_t rw = rt0->width, rh = rt0->height;
                    uint8_t *rpx = (uint8_t *)malloc((size_t)rw * rh * 4);
                    if (rpx) {
                        [rt0->mtl_tex getBytes:rpx bytesPerRow:rw * 4 fromRegion:MTLRegionMake2D(0, 0, rw, rh) mipmapLevel:0];
                        size_t nz = 0;
                        for (size_t i = 0; i < (size_t)rw * rh * 4; i++) if (rpx[i]) nz++;
                        fprintf(stderr, "[d3d11_diag] rtv0 nonzero=%zu/%zu\n", nz, (size_t)rw * rh * 4);
                        const char *dp = getenv("ELF64_DUMP_FRAME");
                        if (dp && *dp) {
                            char rpath[512];
                            snprintf(rpath, sizeof(rpath), "%s.rtv0.ppm", dp);
                            FILE *rf = fopen(rpath, "wb");
                            if (rf) {
                                fprintf(rf, "P6\n%u %u\n255\n", rw, rh);
                                int bgra = (rt0->mtl_fmt == MTLPixelFormatBGRA8Unorm || rt0->mtl_fmt == MTLPixelFormatBGRA8Unorm_sRGB);
                                for (size_t i = 0; i < (size_t)rw * rh; i++) {
                                    uint8_t rgb[3] = { bgra ? rpx[i*4+2] : rpx[i*4], rpx[i*4+1], bgra ? rpx[i*4] : rpx[i*4+2] };
                                    fwrite(rgb, 1, 3, rf);
                                }
                                fclose(rf);
                            }
                        }
                        free(rpx);
                    }
                }
            }
            const char *dump_path = getenv("ELF64_DUMP_FRAME");
            const char *exit_env  = getenv("ELF64_EXIT_AFTER_FRAMES");
            uint32_t exit_frame   = exit_env ? (uint32_t)atoi(exit_env) : 0;
            extern const char *win32_control_take_dump(void);
            extern int win32_control_quit(void);
            const char *ctl_dump = win32_control_take_dump();
            if (ctl_dump) dump_path = ctl_dump;
            if (win32_control_quit()) exit_frame = g_present_frames;
            if (dump_path && *dump_path &&
                (ctl_dump || g_present_frames == 3 || g_present_frames == 15 || (exit_frame && g_present_frames == exit_frame)) &&
                sc->backbuffer->mtl_tex) {
                uint32_t w = sc->backbuffer->width, h = sc->backbuffer->height;
                uint8_t *px = (uint8_t *)malloc((size_t)w * h * 4);
                if (px) {
                    [sc->backbuffer->mtl_tex getBytes:px bytesPerRow:w * 4 fromRegion:MTLRegionMake2D(0, 0, w, h) mipmapLevel:0];
                    FILE *f = fopen(dump_path, "wb");
                    if (f) {
                        fprintf(f, "P6\n%u %u\n255\n", w, h);
                        int is_bgra = (sc->backbuffer->mtl_fmt == MTLPixelFormatBGRA8Unorm ||
                                       sc->backbuffer->mtl_fmt == MTLPixelFormatBGRA8Unorm_sRGB);
                        int is_rgb10 = (sc->backbuffer->mtl_fmt == MTLPixelFormatRGB10A2Unorm);
                        for (size_t i = 0; i < (size_t)w * h; i++) {
                            uint8_t rgb[3];
                            if (is_rgb10) {
                                uint32_t v; memcpy(&v, px + i * 4, 4);
                                rgb[0] = (uint8_t)((v & 0x3FFU) >> 2);
                                rgb[1] = (uint8_t)(((v >> 10) & 0x3FFU) >> 2);
                                rgb[2] = (uint8_t)(((v >> 20) & 0x3FFU) >> 2);
                            } else {
                                rgb[0] = px[i*4 + (is_bgra?2:0)];
                                rgb[1] = px[i*4 + 1];
                                rgb[2] = px[i*4 + (is_bgra?0:2)];
                            }
                            fwrite(rgb, 1, 3, f);
                        }
                        fclose(f);
                        fprintf(stderr, "[d3d11_metal] dumped frame %u -> %s\n", g_present_frames, dump_path);
                    }
                    free(px);
                }
            }
            rec_capture_frame(sc->backbuffer);
            if (exit_frame && g_present_frames >= exit_frame) {
                fprintf(stderr, "[d3d11_metal] exiting cleanly at frame %u\n", g_present_frames);
                d3d11_unlock();
                _exit(0);
            }
        }
        CAMetalLayer *layer = sc->metal_layer;
        uint32_t lw = sc->width, lh = sc->height;
        int has_bb = (sc->backbuffer != NULL);
        d3d11_unlock();
        if (layer && has_bb) {
            if ([NSThread isMainThread]) SDL_PumpEvents();
            @autoreleasepool {
                layer.displaySyncEnabled = ((uint32_t)c->rdx != 0) ? YES : NO;
                if (layer.drawableSize.width != lw || layer.drawableSize.height != lh) {
                    layer.drawableSize = CGSizeMake(lw, lh);
                }
                id<CAMetalDrawable> drawable = [layer nextDrawable];
                d3d11_lock();
                if (drawable && sc->backbuffer && sc->backbuffer->mtl_tex) {
                    if (sc->dev && sc->dev->imm_ctx) ctx_end_pass(sc->dev->imm_ctx);
                    id<MTLCommandBuffer> cb = (sc->dev && sc->dev->imm_ctx && sc->dev->imm_ctx->pending_cb)
                        ? sc->dev->imm_ctx->pending_cb : [sc->dev->mtl_queue commandBuffer];
                    if (sc->dev && sc->dev->imm_ctx) sc->dev->imm_ctx->pending_cb = nil;
                    if (sc->backbuffer->mtl_fmt == drawable.texture.pixelFormat &&
                        sc->backbuffer->width == drawable.texture.width &&
                        sc->backbuffer->height == drawable.texture.height) {
                        id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
                        [blit copyFromTexture:sc->backbuffer->mtl_tex sourceSlice:0 sourceLevel:0
                                 sourceOrigin:MTLOriginMake(0, 0, 0)
                                   sourceSize:MTLSizeMake(sc->backbuffer->width, sc->backbuffer->height, 1)
                                    toTexture:drawable.texture destinationSlice:0 destinationLevel:0
                            destinationOrigin:MTLOriginMake(0, 0, 0)];
                        [blit endEncoding];
                    } else {
                        id<MTLRenderPipelineState> bpso = get_present_blit_pso(sc->dev->mtl_dev, drawable.texture.pixelFormat);
                        if (bpso) {
                            MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                            rpd.colorAttachments[0].texture = drawable.texture;
                            rpd.colorAttachments[0].loadAction = MTLLoadActionDontCare;
                            rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
                            id<MTLRenderCommandEncoder> renc = [cb renderCommandEncoderWithDescriptor:rpd];
                            [renc setRenderPipelineState:bpso];
                            [renc setFragmentTexture:sc->backbuffer->mtl_tex atIndex:0];
                            [renc setFragmentSamplerState:g_present_blit_smp atIndex:0];
                            [renc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
                            [renc endEncoding];
                        }
                    }
                    [cb presentDrawable:drawable];
                    [cb commit];
                    if (sc->dev && sc->dev->imm_ctx) sc->dev->imm_ctx->last_cb = cb;
                } else if (sc->dev && sc->dev->imm_ctx) {
                    ctx_flush_gpu(sc->dev->imm_ctx, 0);
                }
                d3d11_unlock();
            }
        } else if (sc->dev && sc->dev->imm_ctx) {
            d3d11_lock();
            ctx_flush_gpu(sc->dev->imm_ctx, 0);
            d3d11_unlock();
        }
    }
    c->rax = S_OK_HR;
}

static void adapter_GetDesc_n(CPU64 *c, size_t struct_sz) {
    DXGIAdapterObj *ad = (DXGIAdapterObj *)(uintptr_t)c->rcx;
    uint64_t dst = c->rdx;
    if (!ad || !dst) { c->rax = E_INVALIDARG_H; return; }
    memset((void *)(uintptr_t)dst, 0, struct_sz);
    const char *name = [[ad->mtl_dev name] UTF8String];
    uint16_t *wname = (uint16_t *)(uintptr_t)dst;
    for (size_t i = 0; name && name[i] && i < 127; i++) wname[i] = (uint8_t)name[i];
    W32(dst + 256, 0x106BU); /* Apple VendorId */
    W32(dst + 260, 0x0001U); /* DeviceId */
    W64(dst + 272, 4ULL * 1024 * 1024 * 1024); /* DedicatedVideoMemory: 4 GiB */
    W64(dst + 288, 8ULL * 1024 * 1024 * 1024); /* SharedSystemMemory: 8 GiB */
    c->rax = S_OK_HR;
}
static void adapter_GetDesc(CPU64 *c, void *ud)  { (void)ud; adapter_GetDesc_n(c, 304); }
static void adapter_GetDesc1(CPU64 *c, void *ud) { (void)ud; adapter_GetDesc_n(c, 312); }

static void output_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t dst = c->rdx;
    if (!dst) { c->rax = E_INVALIDARG_H; return; }
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    memset((void *)(uintptr_t)dst, 0, 96);
    const char *dn = "\\\\.\\DISPLAY1";
    uint16_t *w = (uint16_t *)(uintptr_t)dst;
    for (size_t i = 0; dn[i]; i++) w[i] = (uint8_t)dn[i];
    W32(dst + 64, 0); W32(dst + 68, 0); W32(dst + 72, (uint32_t)dw); W32(dst + 76, (uint32_t)dh);
    W32(dst + 80, 1); /* AttachedToDesktop */
    W32(dst + 84, 1); /* DXGI_MODE_ROTATION_IDENTITY */
    W64(dst + 88, 0x1001ULL); /* Monitor */
    c->rax = S_OK_HR;
}
static void output_GetDisplayModeList(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t fmt = (uint32_t)c->rdx;
    uint64_t p_num = c->r9;
    uint64_t p_desc = win64_arg_i(c, 4);
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    static const struct { uint32_t w, h; } base_modes[] = {
        {800, 600}, {1024, 768}, {1280, 720}, {1280, 800},
        {1280, 960}, {1366, 768}, {1440, 900}, {1600, 900},
        {1680, 1050}, {1920, 1080},
    };
    struct { uint32_t w, h; } modes[12];
    uint32_t count = 0;
    int has_desk = 0;
    for (size_t i = 0; i < sizeof(base_modes) / sizeof(base_modes[0]); i++) {
        if ((int)base_modes[i].w <= dw && (int)base_modes[i].h <= dh) {
            modes[count].w = base_modes[i].w;
            modes[count].h = base_modes[i].h;
            if ((int)modes[count].w == dw && (int)modes[count].h == dh) has_desk = 1;
            count++;
        }
    }
    if (!has_desk && dw >= 640 && dh >= 480) {
        modes[count].w = (uint32_t)dw; modes[count].h = (uint32_t)dh;
        count++;
    }
    if (!p_num) { c->rax = E_INVALIDARG_H; return; }
    if (!p_desc) { W32(p_num, count); c->rax = S_OK_HR; return; }
    uint32_t cap = R32(p_num);
    uint32_t n = cap < count ? cap : count;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t d = p_desc + i * 28ULL;
        memset((void *)(uintptr_t)d, 0, 28);
        W32(d + 0, modes[i].w); W32(d + 4, modes[i].h);
        W32(d + 8, 60); W32(d + 12, 1);
        W32(d + 16, fmt ? fmt : 87);
    }
    W32(p_num, n);
    c->rax = S_OK_HR;
}
static void output_FindClosestMatchingMode(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t req_va = c->rdx;
    uint64_t out_va = c->r8;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    int dw = 1920, dh = 1080;
    win32_desktop_size(&dw, &dh);
    uint32_t w = req_va ? R32(req_va + 0) : 0;
    uint32_t h = req_va ? R32(req_va + 4) : 0;
    uint32_t num = req_va ? R32(req_va + 8) : 0;
    uint32_t den = req_va ? R32(req_va + 12) : 0;
    uint32_t fmt = req_va ? R32(req_va + 16) : 0;
    if (w == 0 || h == 0) { w = (uint32_t)dw; h = (uint32_t)dh; }
    if (num == 0 || den == 0) { num = 60; den = 1; }
    if (fmt == 0) fmt = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    memset((void *)(uintptr_t)out_va, 0, 28);
    W32(out_va + 0, w); W32(out_va + 4, h);
    W32(out_va + 8, num); W32(out_va + 12, den);
    W32(out_va + 16, fmt);
    W32(out_va + 20, 1); /* DXGI_MODE_SCANLINE_ORDER_PROGRESSIVE */
    c->rax = S_OK_HR;
}
static void adapter_EnumOutputs(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rdx;
    uint64_t out_va = c->r8;
    if (idx > 0 || !out_va) { c->rax = 0x887A0002U; return; }
    ComBase *o = (ComBase *)calloc(1, sizeof(ComBase));
    o->lpVtbl = g_vt_output; o->kind = COM_GENERIC_STATE; o->refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)o);
    c->rax = S_OK_HR;
}
static void sc_attach_window_main(DXGISwapChainObj *sc) {
    uint32_t w = sc->width, h = sc->height;
    if (sc->hwnd) win32_set_hwnd_size(sc->hwnd, (int)w, (int)h);
    SDL_Window *win = win32_hwnd_to_sdl(sc->hwnd);
    if (!win && !getenv("ELF64_HEADLESS")) {
        if (!SDL_WasInit(SDL_INIT_VIDEO)) SDL_Init(SDL_INIT_VIDEO);
        win = SDL_CreateWindow("x64-mac-recomp (Metal)", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                               (int)w, (int)h, SDL_WINDOW_METAL | SDL_WINDOW_SHOWN);
    }
    if (win) {
        sc->sdl_win = win;
        win32_set_backbuffer_size((int)w, (int)h);
        win32_fit_window_size(win, (int)w, (int)h);
        if (!getenv("ELF64_HEADLESS")) {
            [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
            SDL_ShowWindow(win);
            SDL_RaiseWindow(win);
            [NSApp activateIgnoringOtherApps:YES];
        }
        if (g_shared_metal_win == win && g_shared_metal_view) {
            sc->metal_view = g_shared_metal_view;
        } else {
            sc->metal_view = SDL_Metal_CreateView(win);
            g_shared_metal_win = win;
            g_shared_metal_view = sc->metal_view;
        }
        if (sc->metal_view) {
            sc->metal_layer = (__bridge CAMetalLayer *)SDL_Metal_GetLayer(sc->metal_view);
            sc->metal_layer.device = sc->dev->mtl_dev;
            sc->metal_layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
            sc->metal_layer.drawableSize = CGSizeMake(w, h);
        }
    }
}

static void sc_attach_window(DXGISwapChainObj *sc) {
    if (!sc || !sc->dev) return;
    if ([NSThread isMainThread]) sc_attach_window_main(sc);
    else if (!getenv("ELF64_HEADLESS")) dispatch_sync(dispatch_get_main_queue(), ^{ sc_attach_window_main(sc); }); /* called unlocked */
    else if (sc->hwnd) win32_set_hwnd_size(sc->hwnd, (int)sc->width, (int)sc->height);
}

static void factory_CreateSwapChain(CPU64 *c, void *ud) {
    (void)ud;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)c->rdx;
    uint64_t sc_desc_va = c->r8;
    uint64_t pp_sc = c->r9;
    if (!dev || !pp_sc) { c->rax = E_INVALIDARG_H; return; }
    uint32_t w = sc_desc_va ? R32(sc_desc_va + 0) : 1280;
    uint32_t h = sc_desc_va ? R32(sc_desc_va + 4) : 720;
    uint32_t fmt = sc_desc_va ? R32(sc_desc_va + 16) : 28;
    uint64_t hwnd = sc_desc_va ? R64(sc_desc_va + 48) : 0;
    if ((w == 0 || h == 0) && hwnd) {
        int hw = 1280, hh = 720;
        win32_get_hwnd_size(hwnd, &hw, &hh);
        if (w == 0) w = hw > 0 ? (uint32_t)hw : 1280;
        if (h == 0) h = hh > 0 ? (uint32_t)hh : 720;
    }
    if (w == 0) w = 1280;
    if (h == 0) h = 720;
    uint32_t buf_cnt = sc_desc_va ? R32(sc_desc_va + 40) : 2;
    if (d3d12_try_create_swapchain(c->rdx, hwnd, w, h, fmt, buf_cnt, pp_sc)) {
        c->rax = S_OK_HR;
        return;
    }
    DXGISwapChainObj *sc = (DXGISwapChainObj *)calloc(1, sizeof(DXGISwapChainObj));
    sc->base.lpVtbl = g_vt_swapchain; sc->base.kind = COM_SWAPCHAIN; sc->base.refcount = 1;
    sc->dev = dev; sc->width = w; sc->height = h; sc->hwnd = hwnd;
    sc->backbuffer = create_tex2d_internal(dev, w, h, fmt, 0, 1, 0);
    sc_attach_window(sc);
    W64(pp_sc, (uint64_t)(uintptr_t)sc);
    c->rax = S_OK_HR;
}
static void dev_CheckFormatSupport(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8) W32(c->r8, 0x03FFFFFFU); /* includes TYPED_UNORDERED_ACCESS_VIEW (bit 25) */
    c->rax = S_OK_HR;
}
static void dev_CheckFeatureSupport(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t feat = (uint32_t)c->rdx;
    uint64_t data = c->r8;
    uint32_t sz   = (uint32_t)c->r9;
    if (!data || !sz) { c->rax = E_INVALIDARG_H; return; }
    if (feat == 0U /* THREADING */ && sz >= 8U) {
        W32(data + 0, 1U); /* DriverConcurrentCreates */
        W32(data + 4, 0U); /* DriverCommandLists */
        c->rax = S_OK_HR;
        return;
    }
    if ((feat == 5U /* D3D11_OPTIONS */ && sz >= 56U) ||
        (feat == 10U /* D3D11_OPTIONS1 */ && sz >= 16U) ||
        (feat == 15U /* D3D11_OPTIONS3 */ && sz >= 4U)) {
        memset((void *)(uintptr_t)data, 0, sz);
        if (feat == 15U) W32(data, 1U); /* VPAndRTArrayIndexFromAnyShaderFeedingRasterizer */
        c->rax = S_OK_HR;
        return;
    }
    if (feat == 2U /* FORMAT_SUPPORT */ && sz >= 8U) {
        W32(data + 4, 0x03FFFFFFU);
        c->rax = S_OK_HR;
        return;
    }
    if (feat == 3U /* FORMAT_SUPPORT2 */ && sz >= 8U) {
        W32(data + 4, 0x000007FFU); /* UAV typed load/store & atomics */
        c->rax = S_OK_HR;
        return;
    }
    if (feat == 14U /* D3D11_OPTIONS2 */ && sz >= 8U) {
        memset((void *)(uintptr_t)data, 0, sz);
        W32(data + 4, 1U); /* TypedUAVLoadAdditionalFormats */
        c->rax = S_OK_HR;
        return;
    }
    c->rax = E_INVALIDARG_H;
}
static void dev_CheckMultisampleQualityLevels(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t samples = (uint32_t)c->r8;
    if (c->r9) W32(c->r9, (samples == 1) ? 1U : 0U);
    c->rax = S_OK_HR;
}

static void dxgi_GetParentFactory(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pp_parent = c->r8;
    if (!pp_parent) { c->rax = E_INVALIDARG_H; return; }
    DXGIFactoryObj *fac = (DXGIFactoryObj *)calloc(1, sizeof(DXGIFactoryObj));
    fac->base.lpVtbl = g_vt_factory;
    fac->base.kind = COM_FACTORY;
    fac->base.refcount = 1;
    W64(pp_parent, (uint64_t)(uintptr_t)fac);
    c->rax = S_OK_HR;
}

static void factory_CreateSwapChainForHwnd(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t p_dev = c->rdx, hwnd = c->r8, desc_va = c->r9;
    uint64_t pp_sc = win64_arg_i(c, 6);
    if (!p_dev || !pp_sc) { c->rax = E_INVALIDARG_H; return; }
    /* DXGI_SWAP_CHAIN_DESC1: Width(0), Height(4), Format(8), Stereo(12), SampleDesc(16..23), BufferUsage(24), BufferCount(28) */
    uint32_t w = desc_va ? R32(desc_va + 0) : 1280;
    uint32_t h = desc_va ? R32(desc_va + 4) : 720;
    uint32_t fmt = desc_va ? R32(desc_va + 8) : 28;
    uint32_t buf_cnt = desc_va ? R32(desc_va + 28) : 2;
    if ((w == 0 || h == 0) && hwnd) {
        int hw = 1280, hh = 720;
        win32_get_hwnd_size(hwnd, &hw, &hh);
        if (w == 0) w = hw > 0 ? (uint32_t)hw : 1280;
        if (h == 0) h = hh > 0 ? (uint32_t)hh : 720;
    }
    if (w == 0) w = 1280;
    if (h == 0) h = 720;
    if (d3d12_try_create_swapchain(p_dev, hwnd, w, h, fmt, buf_cnt, pp_sc)) {
        c->rax = S_OK_HR;
        return;
    }
    /* Fallback to D3D11 SwapChain */
    D3D11DeviceObj *dev = (D3D11DeviceObj *)(uintptr_t)p_dev;
    DXGISwapChainObj *sc = (DXGISwapChainObj *)calloc(1, sizeof(DXGISwapChainObj));
    sc->base.lpVtbl = g_vt_swapchain; sc->base.kind = COM_SWAPCHAIN; sc->base.refcount = 1;
    sc->dev = dev; sc->width = w ? w : 1280; sc->height = h ? h : 720; sc->hwnd = hwnd;
    sc->backbuffer = create_tex2d_internal(dev, sc->width, sc->height, fmt, 0, 1, 0);
    sc_attach_window(sc);
    W64(pp_sc, (uint64_t)(uintptr_t)sc);
    c->rax = S_OK_HR;
}

static void factory_EnumAdapterByGpuPreference(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rdx;
    uint64_t out_va = win64_arg_i(c, 4);
    if (idx > 0 || !out_va) { c->rax = 0x887A0002U; /* DXGI_ERROR_NOT_FOUND */ return; }
    DXGIAdapterObj *ad = (DXGIAdapterObj *)calloc(1, sizeof(DXGIAdapterObj));
    ad->base.lpVtbl = g_vt_adapter; ad->base.kind = COM_ADAPTER; ad->base.refcount = 1;
    ad->mtl_dev = MTLCreateSystemDefaultDevice();
    W64(out_va, (uint64_t)(uintptr_t)ad);
    c->rax = S_OK_HR;
}

static void factory_EnumAdapters(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t idx = (uint32_t)c->rdx;
    uint64_t out_va = c->r8;
    if (idx > 0 || !out_va) { c->rax = 0x887A0002U; /* DXGI_ERROR_NOT_FOUND */ return; }
    DXGIAdapterObj *ad = (DXGIAdapterObj *)calloc(1, sizeof(DXGIAdapterObj));
    ad->base.lpVtbl = g_vt_adapter; ad->base.kind = COM_ADAPTER; ad->base.refcount = 1;
    ad->mtl_dev = MTLCreateSystemDefaultDevice();
    W64(out_va, (uint64_t)(uintptr_t)ad);
    c->rax = S_OK_HR;
}

static void dxgidev_GetAdapter(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out_va = c->rdx;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    DXGIAdapterObj *ad = (DXGIAdapterObj *)calloc(1, sizeof(DXGIAdapterObj));
    ad->base.lpVtbl = g_vt_adapter; ad->base.kind = COM_ADAPTER; ad->base.refcount = 1;
    ad->mtl_dev = MTLCreateSystemDefaultDevice();
    W64(out_va, (uint64_t)(uintptr_t)ad);
    c->rax = S_OK_HR;
}

static void dxgidev_SetMaxFrameLatency(CPU64 *c, void *ud) {
    (void)ud;
    DXGIDeviceObj *dd = (DXGIDeviceObj *)(uintptr_t)c->rcx;
    if (dd) dd->max_frame_latency = (uint32_t)c->rdx;
    c->rax = S_OK_HR;
}

static void dxgidev_GetMaxFrameLatency(CPU64 *c, void *ud) {
    (void)ud;
    DXGIDeviceObj *dd = (DXGIDeviceObj *)(uintptr_t)c->rcx;
    if (c->rdx) W32(c->rdx, dd ? dd->max_frame_latency : 3U);
    c->rax = S_OK_HR;
}

/* ---- Vtable initialization ---- */
static void com_stub_notimpl(CPU64 *c, void *ud) {
    static uint64_t seen = 0;
    size_t idx = (size_t)(uintptr_t)ud;
    if (idx < 64 && !(seen & (1ULL << idx))) { seen |= 1ULL << idx; fprintf(stderr, "[dev-NOTIMPL] slot=%zu\n", idx); }
    c->rax = 0x80004001ULL; /* E_NOTIMPL */
}
static void dev_notimpl_out1(CPU64 *c, void *ud) { (void)ud; if (c->rdx) W64(c->rdx, 0); c->rax = 0x80004001ULL; }
static void dev_notimpl_out2(CPU64 *c, void *ud) { (void)ud; if (c->r8)  W64(c->r8,  0); c->rax = 0x80004001ULL; }
static void dev_notimpl_out3(CPU64 *c, void *ud) { (void)ud; if (c->r9)  W64(c->r9,  0); c->rax = 0x80004001ULL; }
static void ctx_GetDevice(CPU64 *c, void *ud) {
    (void)ud;
    D3D11ContextObj *ctx = (D3D11ContextObj *)(uintptr_t)c->rcx;
    if (ctx && ctx->dev && c->rdx) {
        com_addref_obj(&ctx->dev->base);
        W64(c->rdx, (uint64_t)(uintptr_t)ctx->dev);
    } else if (c->rdx) {
        W64(c->rdx, 0);
    }
}
static void init_d3d11_vtables(void) {
    if (g_vt_ready) return;
    uint64_t t_qi   = rt_alloc_dynamic_thunk("IUnknown::QueryInterface", com_QueryInterface, NULL);
    uint64_t t_add  = rt_alloc_dynamic_thunk("IUnknown::AddRef", com_AddRef, NULL);
    uint64_t t_rel  = rt_alloc_dynamic_thunk("IUnknown::Release", com_Release, NULL);
    uint64_t t_ok   = rt_alloc_dynamic_thunk("COM::StubOK", com_stub_ok, NULL);
    uint64_t t_void = rt_alloc_dynamic_thunk("COM::StubVoid", com_stub_void, NULL);

    for (size_t i = 0; i < 43; i++)  g_vt_device[i] = t_ok;
    for (size_t i = 43; i < 68; i++) g_vt_device[i] = rt_alloc_dynamic_thunk("COM::StubNotImpl", com_stub_notimpl, (void *)(uintptr_t)(i - 10));
    for (size_t i = 0; i < 120; i++) g_vt_context[i] = t_void;
    for (size_t i = 0; i < 20; i++)  g_vt_swapchain[i] = t_ok;
    for (size_t i = 0; i < 32; i++)  g_vt_factory[i] = t_ok;
    for (size_t i = 0; i < 16; i++)  g_vt_adapter[i] = t_ok;
    for (size_t i = 0; i < 16; i++)  g_vt_dxgi_device[i] = t_ok;
    for (size_t i = 0; i < 16; i++)  g_vt_output[i]  = t_ok;
    for (size_t i = 0; i < 16; i++)  g_vt_tex2d[i]   = t_ok;
    for (size_t i = 0; i < 16; i++)  g_vt_buffer[i]  = t_ok;
    for (size_t i = 0; i < 16; i++)  g_vt_generic[i] = t_ok;
    for (size_t i = 0; i < 8; i++)   g_vt_multithread[i] = t_void;

    #define SET_IUNK(vt) do { (vt)[0]=t_qi; (vt)[1]=t_add; (vt)[2]=t_rel; } while(0)
    SET_IUNK(g_vt_device); SET_IUNK(g_vt_context); SET_IUNK(g_vt_swapchain);
    SET_IUNK(g_vt_factory); SET_IUNK(g_vt_adapter); SET_IUNK(g_vt_dxgi_device); SET_IUNK(g_vt_output);
    SET_IUNK(g_vt_tex2d); SET_IUNK(g_vt_buffer); SET_IUNK(g_vt_generic); SET_IUNK(g_vt_multithread);
    #undef SET_IUNK
    g_vt_multithread[5] = rt_alloc_dynamic_thunk("ID3D10Multithread::SetMultithreadProtected", mt_SetProtected, NULL);
    g_vt_multithread[6] = rt_alloc_dynamic_thunk("ID3D10Multithread::GetMultithreadProtected", mt_GetProtected, NULL);
    g_vt_tex2d[7]  = rt_alloc_dynamic_thunk("ID3D11Texture2D::GetType", tex2d_GetType, NULL);
    g_vt_tex2d[10] = rt_alloc_dynamic_thunk("ID3D11Texture2D::GetDesc", tex2d_GetDesc, NULL);
    g_vt_buffer[7] = rt_alloc_dynamic_thunk("ID3D11Buffer::GetType", buf_GetType, NULL);
    g_vt_buffer[10]= rt_alloc_dynamic_thunk("ID3D11Buffer::GetDesc", buf_GetDesc, NULL);
    g_vt_generic[7]= rt_alloc_dynamic_thunk("ID3D11View::GetResource", view_GetResource, NULL);
    memcpy(g_vt_srv, g_vt_generic, sizeof(g_vt_srv));
    g_vt_srv[8] = rt_alloc_dynamic_thunk("ID3D11ShaderResourceView::GetDesc", srv_GetDesc, NULL);

    /* ID3D11Device slots */
    g_vt_device[3]  = rt_alloc_dynamic_thunk("ID3D11Device::CreateBuffer", dev_CreateBuffer, NULL);
    g_vt_device[4]  = rt_alloc_dynamic_thunk("ID3D11Device::CreateTexture1D", dev_CreateTexture1D, NULL);
    g_vt_device[5]  = rt_alloc_dynamic_thunk("ID3D11Device::CreateTexture2D", dev_CreateTexture2D, NULL);
    g_vt_device[6]  = rt_alloc_dynamic_thunk("ID3D11Device::CreateTexture3D", dev_CreateTexture3D, NULL);
    g_vt_device[7]  = rt_alloc_dynamic_thunk("ID3D11Device::CreateShaderResourceView", dev_CreateShaderResourceView, NULL);
    g_vt_device[8]  = rt_alloc_dynamic_thunk("ID3D11Device::CreateUnorderedAccessView", dev_CreateUnorderedAccessView, NULL);
    g_vt_device[9]  = rt_alloc_dynamic_thunk("ID3D11Device::CreateRenderTargetView", dev_CreateRenderTargetView, NULL);
    g_vt_device[10] = rt_alloc_dynamic_thunk("ID3D11Device::CreateDepthStencilView", dev_CreateDepthStencilView, NULL);
    g_vt_device[11] = rt_alloc_dynamic_thunk("ID3D11Device::CreateInputLayout", dev_CreateInputLayout, NULL);
    g_vt_device[12] = rt_alloc_dynamic_thunk("ID3D11Device::CreateVertexShader", dev_CreateVertexShader, NULL);
    g_vt_device[13] = rt_alloc_dynamic_thunk("ID3D11Device::CreateGeometryShader", dev_CreateGenericShader, NULL);
    g_vt_device[14] = rt_alloc_dynamic_thunk("ID3D11Device::CreateGeometryShaderWithStreamOutput", dev_CreateGenericShaderSO, NULL);
    g_vt_device[15] = rt_alloc_dynamic_thunk("ID3D11Device::CreatePixelShader", dev_CreatePixelShader, NULL);
    g_vt_device[16] = rt_alloc_dynamic_thunk("ID3D11Device::CreateHullShader", dev_CreateGenericShader, NULL);
    g_vt_device[17] = rt_alloc_dynamic_thunk("ID3D11Device::CreateDomainShader", dev_CreateGenericShader, NULL);
    g_vt_device[18] = rt_alloc_dynamic_thunk("ID3D11Device::CreateComputeShader", dev_CreateComputeShader, NULL);
    g_vt_device[19] = rt_alloc_dynamic_thunk("ID3D11Device::CreateClassLinkage", dev_notimpl_out1, NULL);
    g_vt_device[20] = rt_alloc_dynamic_thunk("ID3D11Device::CreateBlendState", dev_CreateBlendState, NULL);
    g_vt_device[21] = rt_alloc_dynamic_thunk("ID3D11Device::CreateDepthStencilState", dev_CreateDepthStencilState, NULL);
    g_vt_device[22] = rt_alloc_dynamic_thunk("ID3D11Device::CreateRasterizerState", dev_CreateRasterizerState, NULL);
    g_vt_device[23] = rt_alloc_dynamic_thunk("ID3D11Device::CreateSamplerState", dev_CreateSamplerState, NULL);
    g_vt_device[24] = rt_alloc_dynamic_thunk("ID3D11Device::CreateQuery", dev_CreateGenericState, NULL);
    g_vt_device[25] = rt_alloc_dynamic_thunk("ID3D11Device::CreatePredicate", dev_CreateGenericState, NULL);
    g_vt_device[26] = rt_alloc_dynamic_thunk("ID3D11Device::CreateCounter", dev_CreateGenericState, NULL);
    g_vt_device[27] = rt_alloc_dynamic_thunk("ID3D11Device::CreateDeferredContext", dev_notimpl_out2, NULL);
    g_vt_device[28] = rt_alloc_dynamic_thunk("ID3D11Device::OpenSharedResource", dev_notimpl_out3, NULL);
    g_vt_device[29] = rt_alloc_dynamic_thunk("ID3D11Device::CheckFormatSupport", dev_CheckFormatSupport, NULL);
    g_vt_device[30] = rt_alloc_dynamic_thunk("ID3D11Device::CheckMultisampleQualityLevels", dev_CheckMultisampleQualityLevels, NULL);
    g_vt_device[33] = rt_alloc_dynamic_thunk("ID3D11Device::CheckFeatureSupport", dev_CheckFeatureSupport, NULL);
    g_vt_device[37] = rt_alloc_dynamic_thunk("ID3D11Device::GetFeatureLevel", dev_GetFeatureLevel, NULL);
    g_vt_device[40] = rt_alloc_dynamic_thunk("ID3D11Device::GetImmediateContext", dev_GetImmediateContext, NULL);
    g_vt_device[43] = rt_alloc_dynamic_thunk("ID3D11Device1::GetImmediateContext1", dev_GetImmediateContext, NULL);
    g_vt_device[45] = rt_alloc_dynamic_thunk("ID3D11Device1::CreateBlendState1", dev_CreateBlendState1, NULL);
    g_vt_device[46] = rt_alloc_dynamic_thunk("ID3D11Device1::CreateRasterizerState1", dev_CreateRasterizerState, NULL);
    g_vt_device[50] = rt_alloc_dynamic_thunk("ID3D11Device2::GetImmediateContext2", dev_GetImmediateContext, NULL);
    g_vt_device[54] = rt_alloc_dynamic_thunk("ID3D11Device3::CreateTexture2D1", dev_CreateTexture2D, NULL);
    g_vt_device[55] = rt_alloc_dynamic_thunk("ID3D11Device3::CreateTexture3D1", dev_CreateTexture3D, NULL);
    g_vt_device[56] = rt_alloc_dynamic_thunk("ID3D11Device3::CreateRasterizerState2", dev_CreateRasterizerState, NULL);
    g_vt_device[61] = rt_alloc_dynamic_thunk("ID3D11Device3::GetImmediateContext3", dev_GetImmediateContext, NULL);

    /* ID3D11DeviceContext slots */
    g_vt_context[3]  = rt_alloc_dynamic_thunk("ID3D11DeviceContext::GetDevice", ctx_GetDevice, NULL);
    g_vt_context[7]  = rt_alloc_dynamic_thunk("ID3D11DeviceContext::VSSetConstantBuffers", ctx_VSSetConstantBuffers, NULL);
    g_vt_context[8]  = rt_alloc_dynamic_thunk("ID3D11DeviceContext::PSSetShaderResources", ctx_PSSetShaderResources, NULL);
    g_vt_context[9]  = rt_alloc_dynamic_thunk("ID3D11DeviceContext::PSSetShader", ctx_PSSetShader, NULL);
    g_vt_context[10] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::PSSetSamplers", ctx_PSSetSamplers, NULL);
    g_vt_context[11] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::VSSetShader", ctx_VSSetShader, NULL);
    g_vt_context[12] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::DrawIndexed", ctx_DrawIndexed, NULL);
    g_vt_context[13] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::Draw", ctx_Draw, NULL);
    g_vt_context[14] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::Map", ctx_Map, NULL);
    g_vt_context[15] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::Unmap", ctx_Unmap, NULL);
    g_vt_context[16] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::PSSetConstantBuffers", ctx_PSSetConstantBuffers, NULL);
    g_vt_context[17] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::IASetInputLayout", ctx_IASetInputLayout, NULL);
    g_vt_context[18] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::IASetVertexBuffers", ctx_IASetVertexBuffers, NULL);
    g_vt_context[19] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::IASetIndexBuffer", ctx_IASetIndexBuffer, NULL);
    g_vt_context[20] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::DrawIndexedInstanced", ctx_DrawIndexedInstanced, NULL);
    g_vt_context[21] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::DrawInstanced", ctx_DrawInstanced, NULL);
    g_vt_context[24] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::IASetPrimitiveTopology", ctx_IASetPrimitiveTopology, NULL);
    g_vt_context[25] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::VSSetShaderResources", ctx_VSSetShaderResources, NULL);
    g_vt_context[26] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::VSSetSamplers", ctx_VSSetSamplers, NULL);
    g_vt_context[29] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::GetData", ctx_GetData, NULL);
    g_vt_context[33] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::OMSetRenderTargets", ctx_OMSetRenderTargets, NULL);
    g_vt_context[34] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::OMSetRenderTargetsAndUnorderedAccessViews", ctx_OMSetRenderTargetsAndUAVs, NULL);
    g_vt_context[35] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::OMSetBlendState", ctx_OMSetBlendState, NULL);
    g_vt_context[36] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::OMSetDepthStencilState", ctx_OMSetDepthStencilState, NULL);
    g_vt_context[39] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::DrawIndexedInstancedIndirect", ctx_DrawIndexedInstancedIndirect, NULL);
    g_vt_context[40] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::DrawInstancedIndirect", ctx_DrawInstancedIndirect, NULL);
    g_vt_context[41] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::Dispatch", ctx_Dispatch, NULL);
    g_vt_context[42] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::DispatchIndirect", ctx_DispatchIndirect, NULL);
    g_vt_context[43] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::RSSetState", ctx_RSSetState, NULL);
    g_vt_context[44] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::RSSetViewports", ctx_RSSetViewports, NULL);
    g_vt_context[45] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::RSSetScissorRects", ctx_RSSetScissorRects, NULL);
    g_vt_context[46] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CopySubresourceRegion", ctx_CopySubresourceRegion, NULL);
    g_vt_context[47] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CopyResource", ctx_CopyResource, NULL);
    g_vt_context[48] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::UpdateSubresource", ctx_UpdateSubresource, NULL);
    g_vt_context[49] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CopyStructureCount", ctx_CopyStructureCount, NULL);
    g_vt_context[50] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::ClearRenderTargetView", ctx_ClearRenderTargetView, NULL);
    g_vt_context[51] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::ClearUnorderedAccessViewUint", ctx_ClearUnorderedAccessViewUint, NULL);
    g_vt_context[52] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::ClearUnorderedAccessViewFloat", ctx_ClearUnorderedAccessViewFloat, NULL);
    g_vt_context[53] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::ClearDepthStencilView", ctx_ClearDepthStencilView, NULL);
    g_vt_context[54] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::GenerateMips", ctx_GenerateMips, NULL);
    g_vt_context[57] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::ResolveSubresource", ctx_ResolveSubresource, NULL);
    g_vt_context[67] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CSSetShaderResources", ctx_CSSetShaderResources, NULL);
    g_vt_context[68] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CSSetUnorderedAccessViews", ctx_CSSetUnorderedAccessViews, NULL);
    g_vt_context[69] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CSSetShader", ctx_CSSetShader, NULL);
    g_vt_context[70] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CSSetSamplers", ctx_CSSetSamplers, NULL);
    g_vt_context[71] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::CSSetConstantBuffers", ctx_CSSetConstantBuffers, NULL);
    g_vt_context[89] = rt_alloc_dynamic_thunk("ID3D11DeviceContext::OMGetRenderTargets", ctx_OMGetRenderTargets, NULL);
    g_vt_context[110]= rt_alloc_dynamic_thunk("ID3D11DeviceContext::ClearState", ctx_ClearState, NULL);
    g_vt_context[111]= rt_alloc_dynamic_thunk("ID3D11DeviceContext::Flush", ctx_Flush, NULL);
    g_vt_context[114]= rt_alloc_dynamic_thunk("ID3D11DeviceContext::FinishCommandList", dev_notimpl_out2, NULL);

    /* IDXGISwapChain / IDXGIAdapter / IDXGIOutput / IDXGIFactory slots */
    uint64_t t_get_parent = rt_alloc_dynamic_thunk("IDXGIObject::GetParent", dxgi_GetParentFactory, NULL);
    g_vt_swapchain[6] = t_get_parent;
    g_vt_swapchain[8] = rt_alloc_dynamic_thunk("IDXGISwapChain::Present", sc_Present, NULL);
    g_vt_swapchain[9] = rt_alloc_dynamic_thunk("IDXGISwapChain::GetBuffer", sc_GetBuffer, NULL);
    g_vt_swapchain[10]= rt_alloc_dynamic_thunk("IDXGISwapChain::SetFullscreenState", sc_SetFullscreenState, NULL);
    g_vt_swapchain[11]= rt_alloc_dynamic_thunk("IDXGISwapChain::GetFullscreenState", sc_GetFullscreenState, NULL);
    g_vt_swapchain[12]= rt_alloc_dynamic_thunk("IDXGISwapChain::GetDesc", sc_GetDesc, NULL);
    g_vt_swapchain[13]= rt_alloc_dynamic_thunk("IDXGISwapChain::ResizeBuffers", sc_ResizeBuffers, NULL);
    g_vt_swapchain[14]= rt_alloc_dynamic_thunk("IDXGISwapChain::ResizeTarget", sc_ResizeTarget, NULL);
    g_vt_swapchain[15]= rt_alloc_dynamic_thunk("IDXGISwapChain::GetContainingOutput", sc_GetContainingOutput, NULL);
    g_vt_adapter[6]   = t_get_parent;
    g_vt_adapter[7]   = rt_alloc_dynamic_thunk("IDXGIAdapter::EnumOutputs", adapter_EnumOutputs, NULL);
    g_vt_adapter[8]   = rt_alloc_dynamic_thunk("IDXGIAdapter::GetDesc", adapter_GetDesc, NULL);
    g_vt_adapter[10]  = rt_alloc_dynamic_thunk("IDXGIAdapter1::GetDesc1", adapter_GetDesc1, NULL);
    g_vt_dxgi_device[6]  = t_get_parent;
    g_vt_dxgi_device[7]  = rt_alloc_dynamic_thunk("IDXGIDevice::GetAdapter", dxgidev_GetAdapter, NULL);
    g_vt_dxgi_device[12] = rt_alloc_dynamic_thunk("IDXGIDevice1::SetMaximumFrameLatency", dxgidev_SetMaxFrameLatency, NULL);
    g_vt_dxgi_device[13] = rt_alloc_dynamic_thunk("IDXGIDevice1::GetMaximumFrameLatency", dxgidev_GetMaxFrameLatency, NULL);
    g_vt_output[7]    = rt_alloc_dynamic_thunk("IDXGIOutput::GetDesc", output_GetDesc, NULL);
    g_vt_output[8]    = rt_alloc_dynamic_thunk("IDXGIOutput::GetDisplayModeList", output_GetDisplayModeList, NULL);
    g_vt_output[9]    = rt_alloc_dynamic_thunk("IDXGIOutput::FindClosestMatchingMode", output_FindClosestMatchingMode, NULL);
    g_vt_factory[7]   = rt_alloc_dynamic_thunk("IDXGIFactory::EnumAdapters", factory_EnumAdapters, NULL);
    g_vt_factory[10]  = rt_alloc_dynamic_thunk("IDXGIFactory::CreateSwapChain", factory_CreateSwapChain, NULL);
    g_vt_factory[12]  = rt_alloc_dynamic_thunk("IDXGIFactory1::EnumAdapters1", factory_EnumAdapters, NULL);
    g_vt_factory[15]  = rt_alloc_dynamic_thunk("IDXGIFactory2::CreateSwapChainForHwnd", factory_CreateSwapChainForHwnd, NULL);
    g_vt_factory[27]  = rt_alloc_dynamic_thunk("IDXGIFactory4::EnumWarpAdapter", factory_EnumAdapters, NULL);
    g_vt_factory[29]  = rt_alloc_dynamic_thunk("IDXGIFactory6::EnumAdapterByGpuPreference", factory_EnumAdapterByGpuPreference, NULL);

    g_vt_ready = 1;
}

/* ---- Top-level DLL exports: D3D11CreateDevice*, CreateDXGIFactory* ---- */
static D3D11DeviceObj *create_device_internal(void) {
    init_d3d11_vtables();
    id<MTLDevice> mdev = MTLCreateSystemDefaultDevice();
    if (!mdev) return NULL;
    D3D11DeviceObj *dev = (D3D11DeviceObj *)calloc(1, sizeof(D3D11DeviceObj));
    dev->base.lpVtbl = g_vt_device;
    dev->base.kind = COM_DEVICE;
    dev->base.refcount = 1;
    dev->mtl_dev = mdev;
    dev->mtl_queue = [mdev newCommandQueue];
    MTLSamplerDescriptor *dsd = [[MTLSamplerDescriptor alloc] init];
    dsd.minFilter = MTLSamplerMinMagFilterLinear;
    dsd.magFilter = MTLSamplerMinMagFilterLinear;
    dsd.sAddressMode = MTLSamplerAddressModeRepeat;
    dsd.tAddressMode = MTLSamplerAddressModeRepeat;
    dev->default_sampler = [mdev newSamplerStateWithDescriptor:dsd];
    MTLDepthStencilDescriptor *ddss = [[MTLDepthStencilDescriptor alloc] init];
    ddss.depthCompareFunction = MTLCompareFunctionLess;
    ddss.depthWriteEnabled = YES;
    dev->default_dss = [mdev newDepthStencilStateWithDescriptor:ddss];
    dev->zero_vb = [mdev newBufferWithLength:4096 options:MTLResourceStorageModeShared];
    if (dev->zero_vb) memset([dev->zero_vb contents], 0, 4096);
    dev->uav_ctr_buf = [mdev newBufferWithLength:32 options:MTLResourceStorageModeShared];
    if (dev->uav_ctr_buf) memset([dev->uav_ctr_buf contents], 0, 32);

    D3D11ContextObj *ctx = (D3D11ContextObj *)calloc(1, sizeof(D3D11ContextObj));
    ctx->base.lpVtbl = g_vt_context;
    ctx->base.kind = COM_CONTEXT;
    ctx->base.refcount = 1;
    ctx->dev = dev;
    ctx->blend_factor[0] = ctx->blend_factor[1] = ctx->blend_factor[2] = ctx->blend_factor[3] = 1.0f;
    ctx->topology = 4; /* D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST */
    dev->imm_ctx = ctx;
    if (g_d3d11_ctx_count < 8) g_d3d11_ctxs[g_d3d11_ctx_count++] = ctx;
    return dev;
}

static void w_D3D11CreateDevice(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pp_dev = win64_arg_i(c, 7);
    uint64_t p_fl   = win64_arg_i(c, 8);
    uint64_t pp_ctx = win64_arg_i(c, 9);
    D3D11DeviceObj *dev = create_device_internal();
    if (!dev) { c->rax = E_FAIL_HR; return; }
    if (pp_dev) W64(pp_dev, (uint64_t)(uintptr_t)dev);
    if (p_fl)   W32(p_fl, 0xb000);
    if (pp_ctx) W64(pp_ctx, (uint64_t)(uintptr_t)dev->imm_ctx);
    c->rax = S_OK_HR;
}

static void w_D3D11CreateDeviceAndSwapChain(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t sc_desc_va = win64_arg_i(c, 7);
    uint64_t pp_sc      = win64_arg_i(c, 8);
    uint64_t pp_dev     = win64_arg_i(c, 9);
    uint64_t p_fl       = win64_arg_i(c, 10);
    uint64_t pp_ctx     = win64_arg_i(c, 11);

    D3D11DeviceObj *dev = create_device_internal();
    if (!dev) { c->rax = E_FAIL_HR; return; }

    uint32_t w = sc_desc_va ? R32(sc_desc_va + 0) : 800;
    uint32_t h = sc_desc_va ? R32(sc_desc_va + 4) : 600;
    uint32_t fmt = sc_desc_va ? R32(sc_desc_va + 16) : 28;
    uint64_t hwnd = sc_desc_va ? R64(sc_desc_va + 48) : 0;
    if (w == 0) w = 800;
    if (h == 0) h = 600;

    DXGISwapChainObj *sc = (DXGISwapChainObj *)calloc(1, sizeof(DXGISwapChainObj));
    sc->base.lpVtbl = g_vt_swapchain;
    sc->base.kind = COM_SWAPCHAIN;
    sc->base.refcount = 1;
    sc->dev = dev;
    sc->hwnd = hwnd;
    sc->width = w;
    sc->height = h;
    sc->backbuffer = create_tex2d_internal(dev, w, h, fmt, 0, 1, 0);
    sc_attach_window(sc);

    if (pp_sc)  W64(pp_sc, (uint64_t)(uintptr_t)sc);
    if (pp_dev) W64(pp_dev, (uint64_t)(uintptr_t)dev);
    if (p_fl)   W32(p_fl, 0xb000);
    if (pp_ctx) W64(pp_ctx, (uint64_t)(uintptr_t)dev->imm_ctx);
    c->rax = S_OK_HR;
}

static void w_CreateDXGIFactory(CPU64 *c, void *ud) {
    (void)ud;
    init_d3d11_vtables();
    uint64_t out_va = c->rdx;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    DXGIFactoryObj *fac = (DXGIFactoryObj *)calloc(1, sizeof(DXGIFactoryObj));
    fac->base.lpVtbl = g_vt_factory;
    fac->base.kind = COM_FACTORY;
    fac->base.refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)fac);
    c->rax = S_OK_HR;
}

static void w_CreateDXGIFactory2(CPU64 *c, void *ud) {
    (void)ud;
    init_d3d11_vtables();
    uint64_t out_va = c->r8;
    if (!out_va) { c->rax = E_INVALIDARG_H; return; }
    DXGIFactoryObj *fac = (DXGIFactoryObj *)calloc(1, sizeof(DXGIFactoryObj));
    fac->base.lpVtbl = g_vt_factory;
    fac->base.kind = COM_FACTORY;
    fac->base.refcount = 1;
    W64(out_va, (uint64_t)(uintptr_t)fac);
    c->rax = S_OK_HR;
}

void rt_register_d3d11_64(void) {
    rt_register_shim("D3D11CreateDevice", w_D3D11CreateDevice, NULL);
    rt_register_shim("D3D11CreateDeviceAndSwapChain", w_D3D11CreateDeviceAndSwapChain, NULL);
    rt_register_shim("CreateDXGIFactory", w_CreateDXGIFactory, NULL);
    rt_register_shim("CreateDXGIFactory1", w_CreateDXGIFactory, NULL);
    rt_register_shim("CreateDXGIFactory2", w_CreateDXGIFactory2, NULL);
    rt_register_d3d12_64();
}
