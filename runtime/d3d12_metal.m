#import <Cocoa/Cocoa.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#include <SDL.h>
#include <SDL_metal.h>

#include "runtime64.h"
#include "win64_abi.h"
#include "dxbc_msl.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define D12_S_OK         0x00000000U
#define D12_E_FAIL       0x80004005U
#define D12_E_NOIF       0x80004002U
#define D12_E_INVALIDARG 0x80070057U

#define D12_MAGIC_QUEUE  0xD312BEEFULL

#if __has_feature(objc_arc)
#define D12_RETAIN(x)  (x)
#define D12_RELEASE(x) ((void)(x))
#else
#define D12_RETAIN(x)  [(x) retain]
#define D12_RELEASE(x) [(x) release]
#endif

typedef enum {
    D12_COM_DEVICE = 100,
    D12_COM_QUEUE,
    D12_COM_ALLOCATOR,
    D12_COM_CMDLIST,
    D12_COM_PSO,
    D12_COM_ROOTSIG,
    D12_COM_DESCHEAP,
    D12_COM_RESOURCE,
    D12_COM_FENCE,
    D12_COM_BLOB,
    D12_COM_DEBUG,
    D12_COM_SWAPCHAIN3,
    D12_COM_STATEOBJ,
} D12ComKind;

typedef struct {
    const uint64_t *lpVtbl;
    uint32_t        magic;
    D12ComKind      kind;
    int32_t         refcount;
} D12ComBase;

typedef struct D12ResourceObj D12ResourceObj;
typedef struct D12DeviceObj   D12DeviceObj;

typedef struct {
    uint32_t       type; /* 0=empty, 1=RTV, 2=DSV, 3=CBV, 4=SRV, 5=UAV, 6=SAMPLER */
    D12ResourceObj *res;
    uint64_t       gpu_va;
    uint32_t       size_bytes;
    uint32_t       dxgi_fmt;
    id<MTLSamplerState> mtl_sampler;
    uint64_t       pad[2];
} D12DescSlot; /* 64 bytes */

static void d12_slot_clear(D12DescSlot *s) {
    s->type = 0; s->res = NULL; s->gpu_va = 0; s->size_bytes = 0; s->dxgi_fmt = 0; s->mtl_sampler = nil;
}

typedef struct {
    D12ComBase  base;
    uint32_t    heap_type; /* 0=CBV_SRV_UAV, 1=SAMPLER, 2=RTV, 3=DSV */
    uint32_t    num_descs;
    uint32_t    flags;
    D12DescSlot *slots;
} D12DescHeapObj;

struct D12ResourceObj {
    D12ComBase     base;
    D12DeviceObj  *dev;
    uint32_t       dim;        /* 1=BUFFER, 2=TEX1D, 3=TEX2D, 4=TEX3D */
    uint32_t       heap_type;  /* 1=DEFAULT, 2=UPLOAD, 3=READBACK */
    uint64_t       width;
    uint32_t       height;
    uint16_t       depth_or_array;
    uint16_t       mip_levels;
    uint32_t       dxgi_fmt;
    MTLPixelFormat mtl_fmt;
    uint32_t       flags;
    id<MTLBuffer>  mtl_buf;
    id<MTLTexture> mtl_tex;
    uint64_t       gpu_va;
};

typedef struct {
    D12ComBase   base;
    uint8_t     *data;
    size_t       size;
} D12BlobObj;

typedef struct {
    uint32_t param_type; /* 0=DESC_TABLE, 1=32BIT_CONST, 2=CBV, 3=SRV, 4=UAV */
    uint32_t shader_reg;
    uint32_t reg_space;
    uint32_t num_32bit;
    uint32_t range_type; /* for desc table first range: 0=SRV, 1=UAV, 2=CBV, 3=SAMPLER */
} D12RootParam;

typedef struct {
    D12ComBase    base;
    D12RootParam  params[32];
    uint32_t      num_params;
} D12RootSigObj;

typedef struct {
    uint32_t resource_type; /* IRResourceType: 0=Table,1=Const,2=CBV,3=SRV,4=UAV,5=Sampler */
    uint32_t space;
    uint32_t slot;
    uint32_t top_offset;
    uint64_t size_bytes;
} D12IrLoc;

typedef struct {
    int       is_ir;
    D12IrLoc  locs[32];
    uint32_t  num_locs;
    uint32_t  ab_size;
} D12IrStageLayout;

typedef struct {
    D12ComBase                  base;
    D12DeviceObj               *dev;
    D12RootSigObj              *root_sig;
    id<MTLRenderPipelineState>  mtl_pso;
    id<MTLComputePipelineState> mtl_cpso;
    uint32_t                    cs_threads[3];
    uint32_t                    ms_threads[3];
    uint32_t                    as_threads[3];
    int                         is_mesh_pso;
    D12IrStageLayout            vs_ir;
    D12IrStageLayout            ps_ir;
    D12IrStageLayout            cs_ir;
    id<MTLDepthStencilState>    mtl_dss;
    uint32_t                    cull_mode;
    int                         front_ccw;
    MTLPixelFormat              rtv_fmt[8];
    uint32_t                    num_rts;
    MTLPixelFormat              dsv_fmt;
    uint32_t                    vb_stride[8];
} D12PsoObj;

typedef struct {
    char     name[64];
    uint8_t  ident[32];
} D12ShaderIdEntry;

typedef struct {
    D12ComBase                  base;
    D12DeviceObj               *dev;
    uint32_t                    type; /* 3=RAYTRACING_PIPELINE */
    uint64_t                    stack_size;
    D12ShaderIdEntry            exports[32];
    uint32_t                    num_exports;
    id<MTLComputePipelineState> raygen_cpso;
    D12IrStageLayout            rg_ir;
} D12StateObj;

typedef struct {
    uint64_t                     gpu_va;
    id<MTLAccelerationStructure> mtl_as;
} D12RtasEntry;

typedef struct {
    D12ComBase       base;
    pthread_mutex_t  mu;
    pthread_cond_t   cv;
    uint64_t         completed;
} D12FenceObj;

typedef struct {
    D12ComBase           base;
    D12DeviceObj        *dev;
    id<MTLCommandQueue>  mtl_queue;
    id<MTLCommandBuffer> last_cmdbuf;
    uint32_t             type;
} D12CommandQueueObj;

typedef struct {
    D12ComBase base;
    uint32_t   type;
} D12CommandAllocatorObj;

typedef struct {
    D12ComBase       base;
    D12CommandQueueObj *queue;
    SDL_Window      *sdl_win;
    SDL_MetalView    metal_view;
    CAMetalLayer    *metal_layer;
    uint32_t         width;
    uint32_t         height;
    uint32_t         dxgi_fmt;
    uint32_t         buf_count;
    uint32_t         cur_idx;
    D12ResourceObj  *buffers[4];
} D12SwapChainObj;

typedef enum {
    CMD_CLEAR_RTV = 1,
    CMD_CLEAR_DSV,
    CMD_SET_PSO,
    CMD_SET_ROOTSIG,
    CMD_SET_VIEWPORTS,
    CMD_SET_SCISSORS,
    CMD_SET_TOPOLOGY,
    CMD_SET_VBS,
    CMD_SET_IB,
    CMD_SET_RTS,
    CMD_SET_ROOT_CBV,
    CMD_SET_ROOT_CONST,
    CMD_SET_ROOT_TABLE,
    CMD_DRAW,
    CMD_DRAW_INDEXED,
    CMD_DISPATCH,
    CMD_SET_CS_ROOTSIG,
    CMD_SET_CS_ROOT_CBV,
    CMD_SET_CS_ROOT_SRV,
    CMD_SET_CS_ROOT_UAV,
    CMD_SET_CS_ROOT_CONST,
    CMD_SET_CS_ROOT_TABLE,
    CMD_COPY_BUFFER,
    CMD_COPY_TEXTURE,
    CMD_COPY_RESOURCE,
    CMD_SET_PSO1,
    CMD_BUILD_RTAS,
    CMD_DISPATCH_RAYS,
    CMD_DISPATCH_MESH,
} D12CmdType;

typedef struct {
    D12CmdType type;
    union {
        struct { uint64_t rtv_handle; float rgba[4]; } clear_rtv;
        struct { uint64_t dsv_handle; uint32_t flags; float depth; uint8_t stencil; } clear_dsv;
        struct { D12PsoObj *pso; } set_pso;
        struct { D12RootSigObj *rs; } set_rs;
        struct { float x, y, w, h, zmin, zmax; } vp;
        struct { int32_t l, t, r, b; } sc;
        struct { uint32_t topo; } topo;
        struct { uint32_t start_slot, num; uint64_t va[8]; uint32_t size[8], stride[8]; } vbs;
        struct { uint64_t va; uint32_t size, fmt; } ib;
        struct { uint32_t num_rts; uint64_t rtv[8]; uint64_t dsv; } rts;
        struct { uint32_t param_idx; uint64_t va; } root_cbv;
        struct { uint32_t param_idx, offset32, count32; uint32_t vals[16]; } root_const;
        struct { uint32_t param_idx; uint64_t gpu_handle; } root_table;
        struct { uint32_t vtx_cnt, inst_cnt, start_vtx, start_inst; } draw;
        struct { uint32_t idx_cnt, inst_cnt, start_idx; int32_t base_vtx; uint32_t start_inst; } draw_idx;
        struct { uint32_t gx, gy, gz; } dispatch;
        struct { D12ResourceObj *dst, *src; uint64_t dst_off, src_off, num_bytes; } copy_buf;
        struct {
            D12ResourceObj *dst, *src;
            uint32_t dst_type, src_type; /* 0=SUBRES, 1=FOOTPRINT */
            uint32_t dst_sub, src_sub;
            uint64_t dst_off, src_off;
            uint32_t dst_w, dst_h, dst_pitch;
            uint32_t src_w, src_h, src_pitch;
            uint32_t dst_x, dst_y, dst_z;
        } copy_tex;
        struct { D12ResourceObj *dst, *src; } copy_res;
        struct { D12StateObj *so; } set_pso1;
        struct {
            uint64_t dst_va, scratch_va;
            uint32_t inputs_type; /* 0=TLAS, 1=BLAS */
            uint32_t num_descs;
            uint64_t vtx_va, idx_va;
            uint32_t vtx_cnt, vtx_stride, idx_cnt, idx_fmt;
        } build_rtas;
        struct { uint32_t w, h, d; uint64_t raygen_va; } dispatch_rays;
        struct { uint32_t gx, gy, gz; } dispatch_mesh;
    } u;
} D12Cmd;

typedef struct {
    D12ComBase    base;
    D12DeviceObj *dev;
    D12Cmd       *cmds;
    size_t        ncmds;
    size_t        cap;
    int           closed;
} D12CommandListObj;

#define D12_MAX_RTAS 64
struct D12DeviceObj {
    D12ComBase               base;
    id<MTLDevice>            mtl_dev;
    id<MTLCommandQueue>      default_queue;
    id<MTLSamplerState>      default_sampler;
    id<MTLDepthStencilState> default_dss;
    pthread_mutex_t          buf_mu;
    D12ResourceObj         **bufs;
    size_t                   nbufs;
    size_t                   bufs_cap;
    D12RtasEntry             rtas[D12_MAX_RTAS];
    size_t                   nrtas;
};

/* ---- Vtables ---- */
static uint64_t g_vt_d12_dev[68];
static uint64_t g_vt_d12_queue[24];
static uint64_t g_vt_d12_alloc[12];
static uint64_t g_vt_d12_cmdlist[84];
static uint64_t g_vt_d12_pso[12];
static uint64_t g_vt_d12_rootsig[12];
static uint64_t g_vt_d12_descheap[12];
static uint64_t g_vt_d12_res[20];
static uint64_t g_vt_d12_fence[14];
static uint64_t g_vt_d12_blob[8];
static uint64_t g_vt_d12_debug[8];
static uint64_t g_vt_d12_sc3[40];
static uint64_t g_vt_d12_stateobj[12];
static uint64_t g_vt_d12_soprops[8];
static int      g_d12_vt_ready = 0;

/* ---- Helpers ---- */
static MTLPixelFormat d12_dxgi_to_mtl_fmt(uint32_t fmt) {
    switch (fmt) {
        case 28: return MTLPixelFormatRGBA8Unorm;
        case 29: return MTLPixelFormatRGBA8Unorm_sRGB;
        case 87: return MTLPixelFormatBGRA8Unorm;
        case 91: return MTLPixelFormatBGRA8Unorm_sRGB;
        case 10: return MTLPixelFormatRGBA16Float;
        case 2:  return MTLPixelFormatRGBA32Float;
        case 41: return MTLPixelFormatR32Float;
        case 61: return MTLPixelFormatR8Unorm;
        case 40: return MTLPixelFormatDepth32Float;
        case 45: return MTLPixelFormatDepth32Float_Stencil8;
        case 20: return MTLPixelFormatDepth32Float_Stencil8;
        case 24: return MTLPixelFormatRGB10A2Unorm;
        case 26: return MTLPixelFormatRG11B10Float;
        case 71: return MTLPixelFormatBC1_RGBA;
        case 74: return MTLPixelFormatBC2_RGBA;
        case 77: return MTLPixelFormatBC3_RGBA;
        case 98: return MTLPixelFormatBC7_RGBAUnorm;
        default: return MTLPixelFormatRGBA8Unorm;
    }
}

static uint32_t d12_dxgi_bpp(uint32_t fmt) {
    switch (fmt) {
        case 61: return 1;
        case 10: return 8;
        case 2:  return 16;
        case 45: case 20: return 8;
        default: return 4;
    }
}

static MTLVertexFormat d12_dxgi_to_vtx_fmt(uint32_t fmt, uint32_t *out_sz) {
    switch (fmt) {
        case 2:  if (out_sz) *out_sz = 16; return MTLVertexFormatFloat4;
        case 6:  if (out_sz) *out_sz = 12; return MTLVertexFormatFloat3;
        case 16: if (out_sz) *out_sz = 8;  return MTLVertexFormatFloat2;
        case 41: if (out_sz) *out_sz = 4;  return MTLVertexFormatFloat;
        case 28: if (out_sz) *out_sz = 4;  return MTLVertexFormatUChar4Normalized;
        case 87: if (out_sz) *out_sz = 4;  return MTLVertexFormatUChar4Normalized_BGRA;
        case 30: if (out_sz) *out_sz = 4;  return MTLVertexFormatUChar4;
        case 3:  if (out_sz) *out_sz = 16; return MTLVertexFormatUInt4;
        case 4:  if (out_sz) *out_sz = 16; return MTLVertexFormatInt4;
        default: if (out_sz) *out_sz = 16; return MTLVertexFormatFloat4;
    }
}

static MTLBlendFactor d12_blend_factor(uint32_t f) {
    switch (f) {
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
        default: return MTLBlendFactorOne;
    }
}

static MTLBlendOperation d12_blend_op(uint32_t op) {
    switch (op) {
        case 2: return MTLBlendOperationSubtract;
        case 3: return MTLBlendOperationReverseSubtract;
        case 4: return MTLBlendOperationMin;
        case 5: return MTLBlendOperationMax;
        default: return MTLBlendOperationAdd;
    }
}

static MTLCompareFunction d12_cmp_func(uint32_t f) {
    switch (f) {
        case 1: return MTLCompareFunctionNever;
        case 2: return MTLCompareFunctionLess;
        case 3: return MTLCompareFunctionEqual;
        case 4: return MTLCompareFunctionLessEqual;
        case 5: return MTLCompareFunctionGreater;
        case 6: return MTLCompareFunctionNotEqual;
        case 7: return MTLCompareFunctionGreaterEqual;
        default: return MTLCompareFunctionAlways;
    }
}

static void d12_cmd_push(D12CommandListObj *cl, const D12Cmd *cmd) {
    if (cl->ncmds == cl->cap) {
        size_t ncap = cl->cap ? cl->cap * 2 : 64;
        cl->cmds = (D12Cmd *)realloc(cl->cmds, ncap * sizeof(D12Cmd));
        cl->cap = ncap;
    }
    cl->cmds[cl->ncmds++] = *cmd;
}

static id<MTLBuffer> d12_lookup_buf(D12DeviceObj *dev, uint64_t va, NSUInteger *out_off) {
    if (!dev || !va) return nil;
    pthread_mutex_lock(&dev->buf_mu);
    for (size_t i = 0; i < dev->nbufs; i++) {
        D12ResourceObj *r = dev->bufs[i];
        if (r && r->mtl_buf && va >= r->gpu_va && va < r->gpu_va + r->width) {
            id<MTLBuffer> mb = r->mtl_buf;
            if (out_off) *out_off = (NSUInteger)(va - r->gpu_va);
            pthread_mutex_unlock(&dev->buf_mu);
            return mb;
        }
    }
    pthread_mutex_unlock(&dev->buf_mu);
    return nil;
}

/* ---- Generic IUnknown ---- */
static void d12_QueryInterface(CPU64 *c, void *ud) {
    (void)ud;
    D12ComBase *obj = (D12ComBase *)(uintptr_t)c->rcx;
    uint64_t ppv = c->r8;
    if (!obj || !ppv) { c->rax = D12_E_INVALIDARG; return; }
    obj->refcount++;
    W64(ppv, (uint64_t)(uintptr_t)obj);
    c->rax = D12_S_OK;
}
static void d12_AddRef(CPU64 *c, void *ud) {
    (void)ud;
    D12ComBase *obj = (D12ComBase *)(uintptr_t)c->rcx;
    c->rax = obj ? (uint64_t)(++obj->refcount) : 1;
}
static void d12_Release(CPU64 *c, void *ud) {
    (void)ud;
    D12ComBase *obj = (D12ComBase *)(uintptr_t)c->rcx;
    if (!obj) { c->rax = 0; return; }
    if (obj->refcount > 0 && --obj->refcount == 0 && obj->kind == D12_COM_RESOURCE) {
        D12ResourceObj *r = (D12ResourceObj *)obj;
        if (r->dev) {
            pthread_mutex_lock(&r->dev->buf_mu);
            for (size_t i = 0; i < r->dev->nbufs; i++) {
                if (r->dev->bufs[i] == r) {
                    r->dev->bufs[i] = r->dev->bufs[--r->dev->nbufs];
                    break;
                }
            }
            pthread_mutex_unlock(&r->dev->buf_mu);
        }
    }
    c->rax = (uint64_t)obj->refcount;
}
static void d12_stub_ok(CPU64 *c, void *ud)   { (void)ud; c->rax = D12_S_OK; }
static void d12_stub_void(CPU64 *c, void *ud) { (void)ud; (void)c; }

/* ---- ID3DBlob ---- */
static void blob_GetBufferPointer(CPU64 *c, void *ud) {
    (void)ud;
    D12BlobObj *b = (D12BlobObj *)(uintptr_t)c->rcx;
    c->rax = b ? (uint64_t)(uintptr_t)b->data : 0;
}
static void blob_GetBufferSize(CPU64 *c, void *ud) {
    (void)ud;
    D12BlobObj *b = (D12BlobObj *)(uintptr_t)c->rcx;
    c->rax = b ? (uint64_t)b->size : 0;
}

/* ---- ID3D12Fence ---- */
static void fence_GetCompletedValue(CPU64 *c, void *ud) {
    (void)ud;
    D12FenceObj *f = (D12FenceObj *)(uintptr_t)c->rcx;
    if (!f) { c->rax = 0; return; }
    pthread_mutex_lock(&f->mu);
    uint64_t v = f->completed;
    pthread_mutex_unlock(&f->mu);
    c->rax = v;
}
static void fence_SetEventOnCompletion(CPU64 *c, void *ud) {
    (void)ud;
    D12FenceObj *f = (D12FenceObj *)(uintptr_t)c->rcx;
    uint64_t val = c->rdx;
    uint64_t hevent = c->r8;
    if (!f) { c->rax = D12_E_INVALIDARG; return; }
    pthread_mutex_lock(&f->mu);
    while (f->completed < val) pthread_cond_wait(&f->cv, &f->mu);
    pthread_mutex_unlock(&f->mu);
    if (hevent) {
        void *ev_ud = NULL;
        RTShimFn set_ev = rt_find_shim("SetEvent", &ev_ud);
        if (set_ev) {
            CPU64 sub = *c;
            sub.rcx = hevent;
            set_ev(&sub, ev_ud);
        }
    }
    c->rax = D12_S_OK;
}
static void fence_Signal(CPU64 *c, void *ud) {
    (void)ud;
    D12FenceObj *f = (D12FenceObj *)(uintptr_t)c->rcx;
    uint64_t val = c->rdx;
    if (!f) { c->rax = D12_E_INVALIDARG; return; }
    pthread_mutex_lock(&f->mu);
    if (val > f->completed) f->completed = val;
    pthread_cond_broadcast(&f->cv);
    pthread_mutex_unlock(&f->mu);
    c->rax = D12_S_OK;
}

/* ---- ID3D12Resource ---- */
static void res_Map(CPU64 *c, void *ud) {
    (void)ud;
    D12ResourceObj *r = (D12ResourceObj *)(uintptr_t)c->rcx;
    uint64_t pp_data = c->r9;
    if (!r) { c->rax = D12_E_INVALIDARG; return; }
    if (pp_data) {
        if (r->mtl_buf) W64(pp_data, (uint64_t)(uintptr_t)[r->mtl_buf contents]);
        else            W64(pp_data, 0);
    }
    c->rax = D12_S_OK;
}
static void res_Unmap(CPU64 *c, void *ud) { (void)ud; (void)c; }
static void res_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    D12ResourceObj *r = (D12ResourceObj *)(uintptr_t)c->rcx;
    uint64_t ret = c->rdx;
    if (r && ret) {
        memset((void *)(uintptr_t)ret, 0, 56);
        W32(ret + 0, r->dim);
        W64(ret + 8, 65536);
        W64(ret + 16, r->width);
        W32(ret + 24, r->height);
        W16(ret + 28, r->depth_or_array);
        W16(ret + 30, r->mip_levels);
        W32(ret + 32, r->dxgi_fmt);
        W32(ret + 36, 1); /* SampleDesc.Count */
        W32(ret + 48, r->flags);
    }
    c->rax = ret;
}
static void res_GetGPUVirtualAddress(CPU64 *c, void *ud) {
    (void)ud;
    D12ResourceObj *r = (D12ResourceObj *)(uintptr_t)c->rcx;
    c->rax = r ? r->gpu_va : 0;
}

/* ---- ID3D12DescriptorHeap ---- */
static void heap_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    D12DescHeapObj *h = (D12DescHeapObj *)(uintptr_t)c->rcx;
    uint64_t ret = c->rdx;
    if (h && ret) {
        W32(ret + 0, h->heap_type);
        W32(ret + 4, h->num_descs);
        W32(ret + 8, h->flags);
        W32(ret + 12, 0);
    }
    c->rax = ret;
}
static void heap_GetHandleStart(CPU64 *c, void *ud) {
    (void)ud;
    D12DescHeapObj *h = (D12DescHeapObj *)(uintptr_t)c->rcx;
    uint64_t ret = c->rdx;
    uint64_t ptr = (h && h->slots) ? (uint64_t)(uintptr_t)&h->slots[0] : 0;
    if (ret) {
        W64(ret, ptr);
        c->rax = ret;
    } else {
        c->rax = ptr;
    }
}

/* ---- ID3D12CommandAllocator ---- */
static void alloc_Reset(CPU64 *c, void *ud) { (void)ud; c->rax = D12_S_OK; }

/* ---- ID3D12GraphicsCommandList ---- */
static void cl_Close(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (cl) cl->closed = 1;
    c->rax = D12_S_OK;
}
static void cl_Reset(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    D12PsoObj *pso = (D12PsoObj *)(uintptr_t)c->r8;
    if (cl) {
        cl->ncmds = 0;
        cl->closed = 0;
        if (pso) {
            D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
            cmd.type = CMD_SET_PSO; cmd.u.set_pso.pso = pso;
            d12_cmd_push(cl, &cmd);
        }
    }
    c->rax = D12_S_OK;
}
static void cl_DrawInstanced(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_DRAW;
    cmd.u.draw.vtx_cnt = (uint32_t)c->rdx;
    cmd.u.draw.inst_cnt = (uint32_t)c->r8;
    cmd.u.draw.start_vtx = (uint32_t)c->r9;
    cmd.u.draw.start_inst = (uint32_t)win64_arg_i(c, 4);
    d12_cmd_push(cl, &cmd);
}
static void cl_DrawIndexedInstanced(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_DRAW_INDEXED;
    cmd.u.draw_idx.idx_cnt = (uint32_t)c->rdx;
    cmd.u.draw_idx.inst_cnt = (uint32_t)c->r8;
    cmd.u.draw_idx.start_idx = (uint32_t)c->r9;
    cmd.u.draw_idx.base_vtx = (int32_t)win64_arg_i(c, 4);
    cmd.u.draw_idx.start_inst = (uint32_t)win64_arg_i(c, 5);
    d12_cmd_push(cl, &cmd);
}
static void cl_Dispatch(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_DISPATCH;
    cmd.u.dispatch.gx = (uint32_t)c->rdx;
    cmd.u.dispatch.gy = (uint32_t)c->r8;
    cmd.u.dispatch.gz = (uint32_t)c->r9;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetComputeRootSignature(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_CS_ROOTSIG; cmd.u.set_rs.rs = (D12RootSigObj *)(uintptr_t)c->rdx;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetComputeRootDescriptorTable(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_CS_ROOT_TABLE;
    cmd.u.root_table.param_idx = (uint32_t)c->rdx;
    cmd.u.root_table.gpu_handle = c->r8;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetComputeRoot32BitConstant(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_CS_ROOT_CONST;
    cmd.u.root_const.param_idx = (uint32_t)c->rdx;
    cmd.u.root_const.vals[0] = (uint32_t)c->r8;
    cmd.u.root_const.offset32 = (uint32_t)c->r9;
    cmd.u.root_const.count32 = 1;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetComputeRoot32BitConstants(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint32_t cnt = (uint32_t)c->r8;
    uint64_t src = c->r9;
    if (!cl || !src || cnt == 0) return;
    if (cnt > 16) cnt = 16;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_CS_ROOT_CONST;
    cmd.u.root_const.param_idx = (uint32_t)c->rdx;
    cmd.u.root_const.count32 = cnt;
    cmd.u.root_const.offset32 = (uint32_t)win64_arg_i(c, 4);
    memcpy(cmd.u.root_const.vals, (const void *)(uintptr_t)src, cnt * 4);
    d12_cmd_push(cl, &cmd);
}
static void cl_SetComputeRootCBV(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_CS_ROOT_CBV; cmd.u.root_cbv.param_idx = (uint32_t)c->rdx; cmd.u.root_cbv.va = c->r8;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetComputeRootSRV(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_CS_ROOT_SRV; cmd.u.root_cbv.param_idx = (uint32_t)c->rdx; cmd.u.root_cbv.va = c->r8;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetComputeRootUAV(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_CS_ROOT_UAV; cmd.u.root_cbv.param_idx = (uint32_t)c->rdx; cmd.u.root_cbv.va = c->r8;
    d12_cmd_push(cl, &cmd);
}
static void cl_CopyBufferRegion(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_COPY_BUFFER;
    cmd.u.copy_buf.dst = (D12ResourceObj *)(uintptr_t)c->rdx;
    cmd.u.copy_buf.dst_off = c->r8;
    cmd.u.copy_buf.src = (D12ResourceObj *)(uintptr_t)c->r9;
    cmd.u.copy_buf.src_off = win64_arg_i(c, 4);
    cmd.u.copy_buf.num_bytes = win64_arg_i(c, 5);
    d12_cmd_push(cl, &cmd);
}
static void cl_CopyTextureRegion(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint64_t dst_va = c->rdx;
    uint32_t dst_x = (uint32_t)c->r8, dst_y = (uint32_t)c->r9;
    uint32_t dst_z = (uint32_t)win64_arg_i(c, 4);
    uint64_t src_va = win64_arg_i(c, 5);
    if (!cl || !dst_va || !src_va) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_COPY_TEXTURE;
    cmd.u.copy_tex.dst = (D12ResourceObj *)(uintptr_t)R64(dst_va + 0);
    cmd.u.copy_tex.dst_type = R32(dst_va + 8);
    if (cmd.u.copy_tex.dst_type == 0) {
        cmd.u.copy_tex.dst_sub = R32(dst_va + 16);
    } else {
        cmd.u.copy_tex.dst_off = R64(dst_va + 16);
        cmd.u.copy_tex.dst_w = R32(dst_va + 28);
        cmd.u.copy_tex.dst_h = R32(dst_va + 32);
        cmd.u.copy_tex.dst_pitch = R32(dst_va + 40);
    }
    cmd.u.copy_tex.src = (D12ResourceObj *)(uintptr_t)R64(src_va + 0);
    cmd.u.copy_tex.src_type = R32(src_va + 8);
    if (cmd.u.copy_tex.src_type == 0) {
        cmd.u.copy_tex.src_sub = R32(src_va + 16);
    } else {
        cmd.u.copy_tex.src_off = R64(src_va + 16);
        cmd.u.copy_tex.src_w = R32(src_va + 28);
        cmd.u.copy_tex.src_h = R32(src_va + 32);
        cmd.u.copy_tex.src_pitch = R32(src_va + 40);
    }
    cmd.u.copy_tex.dst_x = dst_x; cmd.u.copy_tex.dst_y = dst_y; cmd.u.copy_tex.dst_z = dst_z;
    d12_cmd_push(cl, &cmd);
}
static void cl_CopyResource(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_COPY_RESOURCE;
    cmd.u.copy_res.dst = (D12ResourceObj *)(uintptr_t)c->rdx;
    cmd.u.copy_res.src = (D12ResourceObj *)(uintptr_t)c->r8;
    d12_cmd_push(cl, &cmd);
}
static void cl_IASetPrimitiveTopology(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_TOPOLOGY; cmd.u.topo.topo = (uint32_t)c->rdx;
    d12_cmd_push(cl, &cmd);
}
static void cl_RSSetViewports(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint32_t n = (uint32_t)c->rdx;
    uint64_t p = c->r8;
    if (!cl || n == 0 || !p) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_VIEWPORTS;
    memcpy(&cmd.u.vp.x, (const void *)(uintptr_t)p, 24);
    d12_cmd_push(cl, &cmd);
}
static void cl_RSSetScissorRects(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint32_t n = (uint32_t)c->rdx;
    uint64_t p = c->r8;
    if (!cl || n == 0 || !p) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_SCISSORS;
    cmd.u.sc.l = (int32_t)R32(p + 0); cmd.u.sc.t = (int32_t)R32(p + 4);
    cmd.u.sc.r = (int32_t)R32(p + 8); cmd.u.sc.b = (int32_t)R32(p + 12);
    d12_cmd_push(cl, &cmd);
}
static void cl_SetPipelineState(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_PSO; cmd.u.set_pso.pso = (D12PsoObj *)(uintptr_t)c->rdx;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetGraphicsRootSignature(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_ROOTSIG; cmd.u.set_rs.rs = (D12RootSigObj *)(uintptr_t)c->rdx;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetGraphicsRootDescriptorTable(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_ROOT_TABLE;
    cmd.u.root_table.param_idx = (uint32_t)c->rdx;
    cmd.u.root_table.gpu_handle = c->r8;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetGraphicsRoot32BitConstant(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_ROOT_CONST;
    cmd.u.root_const.param_idx = (uint32_t)c->rdx;
    cmd.u.root_const.vals[0] = (uint32_t)c->r8;
    cmd.u.root_const.offset32 = (uint32_t)c->r9;
    cmd.u.root_const.count32 = 1;
    d12_cmd_push(cl, &cmd);
}
static void cl_SetGraphicsRoot32BitConstants(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint32_t cnt = (uint32_t)c->r8;
    uint64_t src = c->r9;
    if (!cl || !src || cnt == 0) return;
    if (cnt > 16) cnt = 16;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_ROOT_CONST;
    cmd.u.root_const.param_idx = (uint32_t)c->rdx;
    cmd.u.root_const.count32 = cnt;
    cmd.u.root_const.offset32 = (uint32_t)win64_arg_i(c, 4);
    memcpy(cmd.u.root_const.vals, (const void *)(uintptr_t)src, cnt * 4);
    d12_cmd_push(cl, &cmd);
}
static void cl_SetGraphicsRootConstantBufferView(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_ROOT_CBV;
    cmd.u.root_cbv.param_idx = (uint32_t)c->rdx;
    cmd.u.root_cbv.va = c->r8;
    d12_cmd_push(cl, &cmd);
}
static void cl_IASetIndexBuffer(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint64_t p = c->rdx;
    if (!cl || !p) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_IB;
    cmd.u.ib.va = R64(p + 0); cmd.u.ib.size = R32(p + 8); cmd.u.ib.fmt = R32(p + 12);
    d12_cmd_push(cl, &cmd);
}
static void cl_IASetVertexBuffers(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint32_t start = (uint32_t)c->rdx, num = (uint32_t)c->r8;
    uint64_t p = c->r9;
    if (!cl || !p || num == 0) return;
    if (num > 8) num = 8;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_VBS;
    cmd.u.vbs.start_slot = start; cmd.u.vbs.num = num;
    for (uint32_t i = 0; i < num; i++) {
        cmd.u.vbs.va[i]     = R64(p + i * 16 + 0);
        cmd.u.vbs.size[i]   = R32(p + i * 16 + 8);
        cmd.u.vbs.stride[i] = R32(p + i * 16 + 12);
    }
    d12_cmd_push(cl, &cmd);
}
static void cl_OMSetRenderTargets(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint32_t n = (uint32_t)c->rdx;
    uint64_t rtvs_va = c->r8;
    int single_range = (int)(uint32_t)c->r9;
    uint64_t dsv_va = win64_arg_i(c, 4);
    if (!cl) return;
    if (n > 8) n = 8;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_RTS;
    cmd.u.rts.num_rts = n;
    for (uint32_t i = 0; i < n; i++) {
        if (rtvs_va) {
            cmd.u.rts.rtv[i] = single_range ? (R64(rtvs_va) + i * sizeof(D12DescSlot)) : R64(rtvs_va + i * 8);
        }
    }
    cmd.u.rts.dsv = dsv_va ? R64(dsv_va) : 0;
    d12_cmd_push(cl, &cmd);
}
static void cl_ClearRenderTargetView(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint64_t rtv_h = c->rdx;
    uint64_t rgba_va = c->r8;
    if (!cl || !rtv_h || !rgba_va) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_CLEAR_RTV;
    cmd.u.clear_rtv.rtv_handle = rtv_h;
    memcpy(cmd.u.clear_rtv.rgba, (const void *)(uintptr_t)rgba_va, 16);
    d12_cmd_push(cl, &cmd);
}
static void cl_ClearDepthStencilView(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl || !c->rdx) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_CLEAR_DSV;
    cmd.u.clear_dsv.dsv_handle = c->rdx;
    cmd.u.clear_dsv.flags = (uint32_t)c->r8;
    cmd.u.clear_dsv.depth = win64_arg_f(c, 3);
    cmd.u.clear_dsv.stencil = (uint8_t)win64_arg_i(c, 4);
    d12_cmd_push(cl, &cmd);
}
static void cl_SetPipelineState1(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_SET_PSO1;
    cmd.u.set_pso1.so = (D12StateObj *)(uintptr_t)c->rdx;
    d12_cmd_push(cl, &cmd);
}
static void cl_BuildRaytracingAccelerationStructure(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx;
    if (!cl || !desc_va) return;
    /* D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC:
       +0 DestASData (8B), +8 Inputs (24B: +8 Type, +12 Flags, +16 NumDescs, +20 DescsLayout, +24 pGeomDescs/InstanceDescs),
       +32 SourceASData (8B), +40 ScratchASData (8B) */
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_BUILD_RTAS;
    cmd.u.build_rtas.dst_va = R64(desc_va + 0);
    cmd.u.build_rtas.inputs_type = R32(desc_va + 8);
    cmd.u.build_rtas.num_descs = R32(desc_va + 16);
    cmd.u.build_rtas.scratch_va = R64(desc_va + 40);
    uint64_t p_descs = R64(desc_va + 24);
    uint32_t layout = R32(desc_va + 20);
    if (cmd.u.build_rtas.inputs_type == 1 /* BOTTOM_LEVEL */ && cmd.u.build_rtas.num_descs > 0 && p_descs) {
        uint64_t g0 = (layout == 1 /* ARRAY_OF_POINTERS */) ? R64(p_descs) : p_descs;
        if (g0 && R32(g0 + 0) == 0 /* TRIANGLES */) {
            /* D3D12_RAYTRACING_GEOMETRY_DESC (+0 Type, +4 Flags, +8 Triangles:
               +8 Transform3x4, +16 IndexFormat, +20 VertexFormat, +24 IndexCount, +28 VertexCount,
               +32 IndexBuffer, +40 VertexBuffer.StartAddress, +48 VertexBuffer.StrideInBytes) */
            cmd.u.build_rtas.idx_fmt = R32(g0 + 16);
            cmd.u.build_rtas.idx_cnt = R32(g0 + 24);
            cmd.u.build_rtas.vtx_cnt = R32(g0 + 28);
            cmd.u.build_rtas.idx_va  = R64(g0 + 32);
            cmd.u.build_rtas.vtx_va  = R64(g0 + 40);
            cmd.u.build_rtas.vtx_stride = (uint32_t)R64(g0 + 48);
        }
    }
    d12_cmd_push(cl, &cmd);
}
static void cl_DispatchRays(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx;
    if (!cl || !desc_va) return;
    /* D3D12_DISPATCH_RAYS_DESC:
       +0 RayGenerationShaderRecord (StartAddress 8B, SizeInBytes 8B),
       +16 MissShaderTable (24B), +40 HitGroupTable (24B), +64 CallableShaderTable (24B),
       +88 Width (4B), +92 Height (4B), +96 Depth (4B) */
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_DISPATCH_RAYS;
    cmd.u.dispatch_rays.raygen_va = R64(desc_va + 0);
    cmd.u.dispatch_rays.w = R32(desc_va + 88);
    cmd.u.dispatch_rays.h = R32(desc_va + 92);
    cmd.u.dispatch_rays.d = R32(desc_va + 96);
    d12_cmd_push(cl, &cmd);
}
static void cl_DispatchMesh(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)c->rcx;
    if (!cl) return;
    D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.type = CMD_DISPATCH_MESH;
    cmd.u.dispatch_mesh.gx = (uint32_t)c->rdx;
    cmd.u.dispatch_mesh.gy = (uint32_t)c->r8;
    cmd.u.dispatch_mesh.gz = (uint32_t)c->r9;
    d12_cmd_push(cl, &cmd);
}

/* ---- Command List Execution on Apple Metal ---- */
typedef struct {
    D12PsoObj     *pso;
    D12StateObj   *so;
    D12RootSigObj *rs;
    uint64_t       rtv[8];
    uint32_t       num_rts;
    uint64_t       dsv;
    uint64_t       vb_va[8];
    uint32_t       vb_stride[8];
    uint64_t       ib_va;
    uint32_t       ib_fmt;
    uint32_t       topology;
    int            has_vp;
    MTLViewport    vp;
    int            has_sc;
    MTLScissorRect sc;
    uint64_t       cb_va[14];
    uint32_t       root_consts[14][16];
    uint32_t       root_const_len[14];
    D12ResourceObj *srvs[16];
    id<MTLSamplerState> samplers[16];
    D12DescSlot    *gfx_tables[32];
    /* Compute binding state */
    D12RootSigObj *cs_rs;
    uint64_t       cs_uav_va[8];
    uint64_t       cs_srv_va[8];
    D12ResourceObj *cs_uav_tex[8];
    D12ResourceObj *cs_srv_tex[8];
    uint64_t       cs_cb_va[14];
    uint32_t       cs_consts[14][16];
    uint32_t       cs_const_len[14];
    D12DescSlot    *cs_tables[32];
} D12ExecState;

/* Apple Metal Shader Converter (metal_irconverter_runtime) Top-Level Argument Buffer entry */
typedef struct {
    uint64_t gpu_va;
    uint64_t tex_id;
    uint64_t metadata;
} D12IrDescEntry;

static id<MTLAccelerationStructure> d12_lookup_rtas(D12DeviceObj *dev, uint64_t va) {
    if (!dev || !va) return nil;
    pthread_mutex_lock(&dev->buf_mu);
    for (size_t i = 0; i < dev->nrtas; i++) {
        if (dev->rtas[i].gpu_va == va) {
            id<MTLAccelerationStructure> as = dev->rtas[i].mtl_as;
            pthread_mutex_unlock(&dev->buf_mu);
            return as;
        }
    }
    pthread_mutex_unlock(&dev->buf_mu);
    return nil;
}

static void d12_store_rtas(D12DeviceObj *dev, uint64_t va, id<MTLAccelerationStructure> as) {
    if (!dev || !va || !as) return;
    pthread_mutex_lock(&dev->buf_mu);
    for (size_t i = 0; i < dev->nrtas; i++) {
        if (dev->rtas[i].gpu_va == va) {
            if (dev->rtas[i].mtl_as) D12_RELEASE(dev->rtas[i].mtl_as);
            dev->rtas[i].mtl_as = D12_RETAIN(as);
            pthread_mutex_unlock(&dev->buf_mu);
            return;
        }
    }
    if (dev->nrtas < D12_MAX_RTAS) {
        dev->rtas[dev->nrtas].gpu_va = va;
        dev->rtas[dev->nrtas].mtl_as = D12_RETAIN(as);
        dev->nrtas++;
    }
    pthread_mutex_unlock(&dev->buf_mu);
}

static size_t d12_build_ir_argbuf(D12DeviceObj *dev, const D12IrStageLayout *lay,
                                  D12ExecState *st, int is_compute,
                                  uint8_t *ab, size_t ab_cap,
                                  id<MTLComputeCommandEncoder> ce,
                                  id<MTLRenderCommandEncoder> re,
                                  NSMutableArray *keep_bufs) {
    memset(ab, 0, ab_cap);
    size_t ab_sz = lay->ab_size ? lay->ab_size : 256;
    if (ab_sz > ab_cap) ab_sz = ab_cap;
    for (uint32_t i = 0; i < lay->num_locs; i++) {
        const D12IrLoc *loc = &lay->locs[i];
        if (loc->top_offset + loc->size_bytes > ab_cap) continue;
        uint8_t *dst = ab + loc->top_offset;
        uint32_t s = loc->slot;
        switch (loc->resource_type) {
            case 1: { /* IRResourceTypeConstant */
                const uint32_t *vals = is_compute ? (s < 14 ? st->cs_consts[s] : NULL) : (s < 14 ? st->root_consts[s] : NULL);
                uint32_t cnt = is_compute ? (s < 14 ? st->cs_const_len[s] : 0) : (s < 14 ? st->root_const_len[s] : 0);
                if (vals && cnt) {
                    size_t n = (size_t)cnt * 4;
                    if (n > loc->size_bytes) n = (size_t)loc->size_bytes;
                    memcpy(dst, vals, n);
                }
                break;
            }
            case 2: { /* IRResourceTypeCBV */
                uint64_t va = is_compute ? (s < 14 ? st->cs_cb_va[s] : 0) : (s < 14 ? st->cb_va[s] : 0);
                NSUInteger off = 0;
                id<MTLBuffer> mb = d12_lookup_buf(dev, va, &off);
                if (mb) {
                    uint64_t gva = mb.gpuAddress + off;
                    if (loc->size_bytes >= sizeof(D12IrDescEntry)) {
                        D12IrDescEntry e = { gva, 0, (uint64_t)(mb.length - off) & 0xFFFFFFFFULL };
                        memcpy(dst, &e, sizeof(e));
                    } else if (loc->size_bytes >= 8) {
                        memcpy(dst, &gva, 8);
                    }
                    if (ce) [ce useResource:mb usage:MTLResourceUsageRead];
                    if (re) [re useResource:mb usage:MTLResourceUsageRead stages:MTLRenderStageVertex | MTLRenderStageFragment];
                } else {
                    const uint32_t *vals = is_compute ? (s < 14 ? st->cs_consts[s] : NULL) : (s < 14 ? st->root_consts[s] : NULL);
                    uint32_t cnt = is_compute ? (s < 14 ? st->cs_const_len[s] : 0) : (s < 14 ? st->root_const_len[s] : 0);
                    if (vals && cnt) {
                        id<MTLBuffer> tmp = [dev->mtl_dev newBufferWithBytes:vals length:(NSUInteger)((cnt * 4 + 255) & ~255U) options:MTLResourceStorageModeShared];
                        if (tmp) {
                            if (keep_bufs) [keep_bufs addObject:tmp];
                            D12_RELEASE(tmp);
                            uint64_t gva = tmp.gpuAddress;
                            if (loc->size_bytes >= sizeof(D12IrDescEntry)) {
                                D12IrDescEntry e = { gva, 0, (uint64_t)tmp.length & 0xFFFFFFFFULL };
                                memcpy(dst, &e, sizeof(e));
                            } else if (loc->size_bytes >= 8) {
                                memcpy(dst, &gva, 8);
                            }
                            if (ce) [ce useResource:tmp usage:MTLResourceUsageRead];
                            if (re) [re useResource:tmp usage:MTLResourceUsageRead stages:MTLRenderStageVertex | MTLRenderStageFragment];
                        }
                    }
                }
                break;
            }
            case 3: { /* IRResourceTypeSRV */
                D12ResourceObj *texr = is_compute ? (s < 8 ? st->cs_srv_tex[s] : NULL) : (s < 16 ? st->srvs[s] : NULL);
                uint64_t va = is_compute ? (s < 8 ? st->cs_srv_va[s] : 0) : 0;
                id<MTLAccelerationStructure> as = d12_lookup_rtas(dev, va);
                if (as && loc->size_bytes >= 8) {
                    uint64_t aid = as.gpuResourceID._impl;
                    memcpy(dst, &aid, 8);
                    if (ce) [ce useResource:as usage:MTLResourceUsageRead];
                } else if (texr && texr->mtl_tex && loc->size_bytes >= sizeof(D12IrDescEntry)) {
                    D12IrDescEntry e = { 0, texr->mtl_tex.gpuResourceID._impl, 0 };
                    memcpy(dst, &e, sizeof(e));
                    if (ce) [ce useResource:texr->mtl_tex usage:MTLResourceUsageRead];
                    if (re) [re useResource:texr->mtl_tex usage:MTLResourceUsageRead stages:MTLRenderStageVertex | MTLRenderStageFragment];
                } else if (va) {
                    NSUInteger off = 0;
                    id<MTLBuffer> mb = d12_lookup_buf(dev, va, &off);
                    if (mb) {
                        uint64_t gva = mb.gpuAddress + off;
                        if (loc->size_bytes >= sizeof(D12IrDescEntry)) {
                            D12IrDescEntry e = { gva, 0, (uint64_t)(mb.length - off) & 0xFFFFFFFFULL };
                            memcpy(dst, &e, sizeof(e));
                        } else if (loc->size_bytes >= 8) {
                            memcpy(dst, &gva, 8);
                        }
                        if (ce) [ce useResource:mb usage:MTLResourceUsageRead];
                        if (re) [re useResource:mb usage:MTLResourceUsageRead stages:MTLRenderStageVertex | MTLRenderStageFragment];
                    }
                }
                break;
            }
            case 4: { /* IRResourceTypeUAV */
                D12ResourceObj *texr = is_compute ? (s < 8 ? st->cs_uav_tex[s] : NULL) : NULL;
                uint64_t va = is_compute ? (s < 8 ? st->cs_uav_va[s] : 0) : 0;
                if (texr && texr->mtl_tex && loc->size_bytes >= sizeof(D12IrDescEntry)) {
                    D12IrDescEntry e = { 0, texr->mtl_tex.gpuResourceID._impl, 0 };
                    memcpy(dst, &e, sizeof(e));
                    if (ce) [ce useResource:texr->mtl_tex usage:MTLResourceUsageRead | MTLResourceUsageWrite];
                } else if (va) {
                    NSUInteger off = 0;
                    id<MTLBuffer> mb = d12_lookup_buf(dev, va, &off);
                    if (mb) {
                        uint64_t gva = mb.gpuAddress + off;
                        if (loc->size_bytes >= sizeof(D12IrDescEntry)) {
                            D12IrDescEntry e = { gva, 0, (uint64_t)(mb.length - off) & 0xFFFFFFFFULL };
                            memcpy(dst, &e, sizeof(e));
                        } else if (loc->size_bytes >= 8) {
                            memcpy(dst, &gva, 8);
                        }
                        if (ce) [ce useResource:mb usage:MTLResourceUsageRead | MTLResourceUsageWrite];
                    }
                }
                break;
            }
            case 5: { /* IRResourceTypeSampler */
                id<MTLSamplerState> smp = (!is_compute && s < 16 && st->samplers[s]) ? st->samplers[s] : dev->default_sampler;
                if (smp && loc->size_bytes >= sizeof(D12IrDescEntry)) {
                    D12IrDescEntry e = { smp.gpuResourceID._impl, 0, 0 };
                    memcpy(dst, &e, sizeof(e));
                }
                break;
            }
            case 0: { /* IRResourceTypeTable */
                D12DescSlot *slot = (s < 32) ? (is_compute ? st->cs_tables[s] : st->gfx_tables[s]) : NULL;
                if (slot) {
                    id<MTLBuffer> tbuf = [dev->mtl_dev newBufferWithLength:sizeof(D12IrDescEntry) * 4 options:MTLResourceStorageModeShared];
                    if (tbuf) {
                        if (keep_bufs) [keep_bufs addObject:tbuf];
                        D12_RELEASE(tbuf);
                        D12IrDescEntry *entries = (D12IrDescEntry *)[tbuf contents];
                        memset(entries, 0, sizeof(D12IrDescEntry) * 4);
                        if (slot->type == 6 && slot->mtl_sampler) {
                            entries[0].gpu_va = slot->mtl_sampler.gpuResourceID._impl;
                        } else if (slot->res && slot->res->mtl_tex) {
                            entries[0].tex_id = slot->res->mtl_tex.gpuResourceID._impl;
                            MTLResourceUsage u = (slot->type == 5) ? (MTLResourceUsageRead | MTLResourceUsageWrite) : MTLResourceUsageRead;
                            if (ce) [ce useResource:slot->res->mtl_tex usage:u];
                            if (re) [re useResource:slot->res->mtl_tex usage:u stages:MTLRenderStageVertex | MTLRenderStageFragment];
                        } else {
                            uint64_t va = slot->res ? slot->res->gpu_va : slot->gpu_va;
                            NSUInteger off = 0;
                            id<MTLBuffer> mb = d12_lookup_buf(dev, va, &off);
                            if (mb) {
                                entries[0].gpu_va = mb.gpuAddress + off;
                                entries[0].metadata = (uint64_t)(mb.length - off) & 0xFFFFFFFFULL;
                                MTLResourceUsage u = (slot->type == 5) ? (MTLResourceUsageRead | MTLResourceUsageWrite) : MTLResourceUsageRead;
                                if (ce) [ce useResource:mb usage:u];
                                if (re) [re useResource:mb usage:u stages:MTLRenderStageVertex | MTLRenderStageFragment];
                            }
                        }
                        uint64_t tva = tbuf.gpuAddress;
                        if (loc->size_bytes >= 8) memcpy(dst, &tva, 8);
                        if (ce) [ce useResource:tbuf usage:MTLResourceUsageRead];
                        if (re) [re useResource:tbuf usage:MTLResourceUsageRead stages:MTLRenderStageVertex | MTLRenderStageFragment];
                    }
                }
                break;
            }
        }
    }
    return ab_sz;
}

static void d12_bind_draw_state(D12DeviceObj *dev, D12ExecState *st, id<MTLRenderCommandEncoder> enc) {
    if (!st->pso || !st->pso->mtl_pso) return;
    [enc setRenderPipelineState:st->pso->mtl_pso];
    if (st->pso->mtl_dss) [enc setDepthStencilState:st->pso->mtl_dss];
    MTLCullMode cm = (st->pso->cull_mode == 2) ? MTLCullModeFront :
                     (st->pso->cull_mode == 3) ? MTLCullModeBack : MTLCullModeNone;
    [enc setCullMode:cm];
    [enc setFrontFacingWinding:st->pso->front_ccw ? MTLWindingCounterClockwise : MTLWindingClockwise];
    if (st->has_vp) [enc setViewport:st->vp];
    if (st->has_sc) [enc setScissorRect:st->sc];
    for (int i = 0; i < 8; i++) {
        if (st->vb_va[i]) {
            NSUInteger off = 0;
            id<MTLBuffer> mb = d12_lookup_buf(dev, st->vb_va[i], &off);
            if (mb) [enc setVertexBuffer:mb offset:off atIndex:(NSUInteger)i];
        }
    }
    for (int i = 0; i < 14; i++) {
        if (st->cb_va[i]) {
            NSUInteger off = 0;
            id<MTLBuffer> mb = d12_lookup_buf(dev, st->cb_va[i], &off);
            if (mb) {
                [enc setVertexBuffer:mb offset:off atIndex:(NSUInteger)(16 + i)];
                [enc setFragmentBuffer:mb offset:off atIndex:(NSUInteger)(16 + i)];
            }
        } else if (st->root_const_len[i] > 0) {
            [enc setVertexBytes:st->root_consts[i] length:(NSUInteger)(st->root_const_len[i] * 4) atIndex:(NSUInteger)(16 + i)];
            [enc setFragmentBytes:st->root_consts[i] length:(NSUInteger)(st->root_const_len[i] * 4) atIndex:(NSUInteger)(16 + i)];
        }
    }
    for (int i = 0; i < 16; i++) {
        if (st->srvs[i] && st->srvs[i]->mtl_tex) {
            [enc setFragmentTexture:st->srvs[i]->mtl_tex atIndex:(NSUInteger)i];
        }
        id<MTLSamplerState> smp = st->samplers[i] ? st->samplers[i] : dev->default_sampler;
        if (smp) [enc setFragmentSamplerState:smp atIndex:(NSUInteger)i];
    }
    if (st->pso->vs_ir.is_ir || st->pso->ps_ir.is_ir) {
        uint8_t ab[2048];
        NSMutableArray *keep = [NSMutableArray array];
        if (st->pso->vs_ir.is_ir) {
            size_t sz = d12_build_ir_argbuf(dev, &st->pso->vs_ir, st, 0, ab, sizeof(ab), nil, enc, keep);
            if (st->pso->is_mesh_pso) [enc setMeshBytes:ab length:(NSUInteger)sz atIndex:2];
            else                      [enc setVertexBytes:ab length:(NSUInteger)sz atIndex:2];
        }
        if (st->pso->ps_ir.is_ir) {
            size_t sz = d12_build_ir_argbuf(dev, &st->pso->ps_ir, st, 0, ab, sizeof(ab), nil, enc, keep);
            [enc setFragmentBytes:ab length:(NSUInteger)sz atIndex:2]; /* kIRArgumentBufferBindPoint */
        }
    }
}

static MTLPrimitiveType d12_prim_type(uint32_t topo) {
    switch (topo) {
        case 1: return MTLPrimitiveTypePoint;
        case 2: return MTLPrimitiveTypeLine;
        case 3: return MTLPrimitiveTypeLineStrip;
        case 5: return MTLPrimitiveTypeTriangleStrip;
        default: return MTLPrimitiveTypeTriangle;
    }
}

static void d12_execute_cmdlist(D12DeviceObj *dev, id<MTLCommandBuffer> cb, D12CommandListObj *cl) {
    D12ExecState st = {0};
    st.topology = 4; /* TRIANGLELIST */

    for (size_t i = 0; i < cl->ncmds; i++) {
        const D12Cmd *c = &cl->cmds[i];
        switch (c->type) {
            case CMD_SET_PSO:      st.pso = c->u.set_pso.pso; break;
            case CMD_SET_ROOTSIG:  st.rs = c->u.set_rs.rs; break;
            case CMD_SET_TOPOLOGY: st.topology = c->u.topo.topo; break;
            case CMD_SET_VIEWPORTS:
                st.vp.originX = c->u.vp.x; st.vp.originY = c->u.vp.y;
                st.vp.width = c->u.vp.w; st.vp.height = c->u.vp.h;
                st.vp.znear = c->u.vp.zmin; st.vp.zfar = c->u.vp.zmax;
                st.has_vp = 1;
                break;
            case CMD_SET_SCISSORS:
                st.sc.x = (c->u.sc.l > 0) ? (NSUInteger)c->u.sc.l : 0;
                st.sc.y = (c->u.sc.t > 0) ? (NSUInteger)c->u.sc.t : 0;
                st.sc.width = (c->u.sc.r > c->u.sc.l) ? (NSUInteger)(c->u.sc.r - c->u.sc.l) : 1;
                st.sc.height = (c->u.sc.b > c->u.sc.t) ? (NSUInteger)(c->u.sc.b - c->u.sc.t) : 1;
                st.has_sc = 1;
                break;
            case CMD_SET_VBS:
                for (uint32_t k = 0; k < c->u.vbs.num && c->u.vbs.start_slot + k < 8; k++) {
                    st.vb_va[c->u.vbs.start_slot + k] = c->u.vbs.va[k];
                    st.vb_stride[c->u.vbs.start_slot + k] = c->u.vbs.stride[k];
                }
                break;
            case CMD_SET_IB:
                st.ib_va = c->u.ib.va; st.ib_fmt = c->u.ib.fmt;
                break;
            case CMD_SET_RTS:
                st.num_rts = c->u.rts.num_rts;
                memcpy(st.rtv, c->u.rts.rtv, sizeof(st.rtv));
                st.dsv = c->u.rts.dsv;
                break;
            case CMD_SET_ROOT_CBV: {
                uint32_t reg = c->u.root_cbv.param_idx;
                if (st.rs && reg < st.rs->num_params) reg = st.rs->params[reg].shader_reg;
                if (reg < 14) st.cb_va[reg] = c->u.root_cbv.va;
                break;
            }
            case CMD_SET_ROOT_CONST: {
                uint32_t reg = c->u.root_const.param_idx;
                if (st.rs && reg < st.rs->num_params) reg = st.rs->params[reg].shader_reg;
                if (reg < 14) {
                    for (uint32_t k = 0; k < c->u.root_const.count32 && c->u.root_const.offset32 + k < 16; k++) {
                        st.root_consts[reg][c->u.root_const.offset32 + k] = c->u.root_const.vals[k];
                        if (c->u.root_const.offset32 + k + 1 > st.root_const_len[reg])
                            st.root_const_len[reg] = c->u.root_const.offset32 + k + 1;
                    }
                    st.cb_va[reg] = 0;
                }
                break;
            }
            case CMD_SET_ROOT_TABLE: {
                D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->u.root_table.gpu_handle;
                uint32_t pidx = c->u.root_table.param_idx;
                if (pidx < 32) st.gfx_tables[pidx] = slot;
                uint32_t reg = pidx;
                if (st.rs && reg < st.rs->num_params) reg = st.rs->params[reg].shader_reg;
                if (slot) {
                    if (slot->type == 3 && reg < 14) st.cb_va[reg] = slot->gpu_va;
                    else if (slot->type == 4 && reg < 16) st.srvs[reg] = slot->res;
                    else if (slot->type == 6 && reg < 16) st.samplers[reg] = slot->mtl_sampler;
                }
                break;
            }
            case CMD_CLEAR_RTV: {
                D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->u.clear_rtv.rtv_handle;
                if (slot && slot->res && slot->res->mtl_tex) {
                    MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                    rpd.colorAttachments[0].texture = slot->res->mtl_tex;
                    rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
                    rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
                    rpd.colorAttachments[0].clearColor = MTLClearColorMake(
                        c->u.clear_rtv.rgba[0], c->u.clear_rtv.rgba[1],
                        c->u.clear_rtv.rgba[2], c->u.clear_rtv.rgba[3]);
                    id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
                    [enc endEncoding];
                }
                break;
            }
            case CMD_CLEAR_DSV: {
                D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->u.clear_dsv.dsv_handle;
                if (slot && slot->res && slot->res->mtl_tex) {
                    MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                    rpd.depthAttachment.texture = slot->res->mtl_tex;
                    rpd.depthAttachment.loadAction = MTLLoadActionClear;
                    rpd.depthAttachment.storeAction = MTLStoreActionStore;
                    rpd.depthAttachment.clearDepth = c->u.clear_dsv.depth;
                    id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
                    [enc endEncoding];
                }
                break;
            }
            case CMD_DRAW:
            case CMD_DRAW_INDEXED: {
                MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                int has_target = 0;
                for (uint32_t k = 0; k < st.num_rts && k < 8; k++) {
                    D12DescSlot *slot = (D12DescSlot *)(uintptr_t)st.rtv[k];
                    if (slot && slot->res && slot->res->mtl_tex) {
                        rpd.colorAttachments[k].texture = slot->res->mtl_tex;
                        rpd.colorAttachments[k].loadAction = MTLLoadActionLoad;
                        rpd.colorAttachments[k].storeAction = MTLStoreActionStore;
                        has_target = 1;
                    }
                }
                if (st.dsv) {
                    D12DescSlot *dslot = (D12DescSlot *)(uintptr_t)st.dsv;
                    if (dslot && dslot->res && dslot->res->mtl_tex) {
                        rpd.depthAttachment.texture = dslot->res->mtl_tex;
                        rpd.depthAttachment.loadAction = MTLLoadActionLoad;
                        rpd.depthAttachment.storeAction = MTLStoreActionStore;
                        has_target = 1;
                    }
                }
                if (getenv("ELF64_D3D12_TRACE")) {
                    const float *vf = (const float *)(uintptr_t)st.vb_va[0];
                    fprintf(stderr, "[d3d12] DRAW has_target=%d pso=%p mtl_pso=%d vb0=0x%llx buf=%d vtx=%u vp=(%.0f,%.0f,%.0f,%.0f) sc=(%lu,%lu,%lu,%lu) cull=%u stride=%u v0=(%.2f,%.2f,%.2f,%.2f|%.2f,%.2f,%.2f,%.2f)\n",
                            has_target, (void *)st.pso, (int)(st.pso && st.pso->mtl_pso != nil),
                            (unsigned long long)st.vb_va[0], (int)(d12_lookup_buf(dev, st.vb_va[0], NULL) != nil),
                            c->u.draw.vtx_cnt, st.vp.originX, st.vp.originY, st.vp.width, st.vp.height,
                            (unsigned long)st.sc.x, (unsigned long)st.sc.y, (unsigned long)st.sc.width, (unsigned long)st.sc.height,
                            st.pso ? st.pso->cull_mode : 99, st.pso ? st.pso->vb_stride[0] : 0,
                            vf ? vf[0] : -9, vf ? vf[1] : -9, vf ? vf[2] : -9, vf ? vf[3] : -9,
                            vf ? vf[4] : -9, vf ? vf[5] : -9, vf ? vf[6] : -9, vf ? vf[7] : -9);
                }
                if (has_target && st.pso && st.pso->mtl_pso) {
                    id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
                    d12_bind_draw_state(dev, &st, enc);
                    MTLPrimitiveType pt = d12_prim_type(st.topology);
                    if (c->type == CMD_DRAW) {
                        [enc drawPrimitives:pt
                                vertexStart:c->u.draw.start_vtx
                                vertexCount:c->u.draw.vtx_cnt
                              instanceCount:(c->u.draw.inst_cnt ? c->u.draw.inst_cnt : 1)
                               baseInstance:c->u.draw.start_inst];
                    } else if (st.ib_va) {
                        NSUInteger ib_off = 0;
                        id<MTLBuffer> ib = d12_lookup_buf(dev, st.ib_va, &ib_off);
                        if (ib) {
                            MTLIndexType it = (st.ib_fmt == 57) ? MTLIndexTypeUInt16 : MTLIndexTypeUInt32;
                            NSUInteger esz = (it == MTLIndexTypeUInt16) ? 2 : 4;
                            [enc drawIndexedPrimitives:pt
                                            indexCount:c->u.draw_idx.idx_cnt
                                             indexType:it
                                           indexBuffer:ib
                                     indexBufferOffset:ib_off + c->u.draw_idx.start_idx * esz
                                         instanceCount:(c->u.draw_idx.inst_cnt ? c->u.draw_idx.inst_cnt : 1)
                                            baseVertex:c->u.draw_idx.base_vtx
                                          baseInstance:c->u.draw_idx.start_inst];
                        }
                    }
                    [enc endEncoding];
                }
                break;
            }
            case CMD_SET_CS_ROOTSIG: st.cs_rs = c->u.set_rs.rs; break;
            case CMD_SET_CS_ROOT_CBV: {
                uint32_t reg = c->u.root_cbv.param_idx;
                if (st.cs_rs && reg < st.cs_rs->num_params) reg = st.cs_rs->params[reg].shader_reg;
                if (reg < 14) st.cs_cb_va[reg] = c->u.root_cbv.va;
                break;
            }
            case CMD_SET_CS_ROOT_SRV: {
                uint32_t reg = c->u.root_cbv.param_idx;
                if (st.cs_rs && reg < st.cs_rs->num_params) reg = st.cs_rs->params[reg].shader_reg;
                if (reg < 8) st.cs_srv_va[reg] = c->u.root_cbv.va;
                break;
            }
            case CMD_SET_CS_ROOT_UAV: {
                uint32_t reg = c->u.root_cbv.param_idx;
                if (st.cs_rs && reg < st.cs_rs->num_params) reg = st.cs_rs->params[reg].shader_reg;
                if (reg < 8) st.cs_uav_va[reg] = c->u.root_cbv.va;
                break;
            }
            case CMD_SET_CS_ROOT_CONST: {
                uint32_t reg = c->u.root_const.param_idx;
                if (st.cs_rs && reg < st.cs_rs->num_params) reg = st.cs_rs->params[reg].shader_reg;
                if (reg < 14) {
                    for (uint32_t k = 0; k < c->u.root_const.count32 && c->u.root_const.offset32 + k < 16; k++) {
                        st.cs_consts[reg][c->u.root_const.offset32 + k] = c->u.root_const.vals[k];
                        if (c->u.root_const.offset32 + k + 1 > st.cs_const_len[reg])
                            st.cs_const_len[reg] = c->u.root_const.offset32 + k + 1;
                    }
                    st.cs_cb_va[reg] = 0;
                }
                break;
            }
            case CMD_SET_CS_ROOT_TABLE: {
                D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->u.root_table.gpu_handle;
                uint32_t pidx = c->u.root_table.param_idx;
                if (pidx < 32) st.cs_tables[pidx] = slot;
                uint32_t reg = pidx;
                if (st.cs_rs && reg < st.cs_rs->num_params) reg = st.cs_rs->params[reg].shader_reg;
                if (slot) {
                    if (slot->type == 5 && reg < 8) {
                        st.cs_uav_va[reg] = slot->res ? slot->res->gpu_va : slot->gpu_va;
                        st.cs_uav_tex[reg] = (slot->res && slot->res->mtl_tex) ? slot->res : NULL;
                    } else if (slot->type == 4 && reg < 8) {
                        st.cs_srv_va[reg] = slot->res ? slot->res->gpu_va : slot->gpu_va;
                        st.cs_srv_tex[reg] = (slot->res && slot->res->mtl_tex) ? slot->res : NULL;
                    } else if (slot->type == 3 && reg < 14) {
                        st.cs_cb_va[reg] = slot->gpu_va;
                    }
                }
                break;
            }
            case CMD_DISPATCH: {
                if (st.pso && st.pso->mtl_cpso && c->u.dispatch.gx && c->u.dispatch.gy && c->u.dispatch.gz) {
                    id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
                    [ce setComputePipelineState:st.pso->mtl_cpso];
                    if (st.pso->cs_ir.is_ir) {
                        uint8_t ab[2048];
                        NSMutableArray *keep = [NSMutableArray array];
                        size_t sz = d12_build_ir_argbuf(dev, &st.pso->cs_ir, &st, 1, ab, sizeof(ab), ce, nil, keep);
                        [ce setBytes:ab length:(NSUInteger)sz atIndex:2]; /* kIRArgumentBufferBindPoint */
                    } else {
                        for (int k = 0; k < 8; k++) {
                            if (st.cs_uav_va[k]) {
                                NSUInteger off = 0;
                                id<MTLBuffer> mb = d12_lookup_buf(dev, st.cs_uav_va[k], &off);
                                if (mb) [ce setBuffer:mb offset:off atIndex:(NSUInteger)k];
                            }
                            if (st.cs_srv_va[k]) {
                                NSUInteger off = 0;
                                id<MTLBuffer> mb = d12_lookup_buf(dev, st.cs_srv_va[k], &off);
                                if (mb) [ce setBuffer:mb offset:off atIndex:(NSUInteger)(8 + k)];
                            }
                        }
                        for (int k = 0; k < 14; k++) {
                            if (st.cs_cb_va[k]) {
                                NSUInteger off = 0;
                                id<MTLBuffer> mb = d12_lookup_buf(dev, st.cs_cb_va[k], &off);
                                if (mb) [ce setBuffer:mb offset:off atIndex:(NSUInteger)(16 + k)];
                            } else if (st.cs_const_len[k] > 0) {
                                [ce setBytes:st.cs_consts[k] length:(NSUInteger)(st.cs_const_len[k] * 4) atIndex:(NSUInteger)(16 + k)];
                            }
                        }
                    }
                    uint32_t tx = st.pso->cs_threads[0] ? st.pso->cs_threads[0] : 1;
                    uint32_t ty = st.pso->cs_threads[1] ? st.pso->cs_threads[1] : 1;
                    uint32_t tz = st.pso->cs_threads[2] ? st.pso->cs_threads[2] : 1;
                    [ce dispatchThreadgroups:MTLSizeMake(c->u.dispatch.gx, c->u.dispatch.gy, c->u.dispatch.gz)
                       threadsPerThreadgroup:MTLSizeMake(tx, ty, tz)];
                    [ce endEncoding];
                }
                break;
            }
            case CMD_SET_PSO1:
                st.so = c->u.set_pso1.so;
                break;
            case CMD_BUILD_RTAS: {
                if ([dev->mtl_dev supportsRaytracing] && c->u.build_rtas.inputs_type == 1 && c->u.build_rtas.vtx_va && c->u.build_rtas.vtx_cnt >= 3) {
                    NSUInteger voff = 0, ioff = 0, soff = 0;
                    id<MTLBuffer> vb = d12_lookup_buf(dev, c->u.build_rtas.vtx_va, &voff);
                    id<MTLBuffer> sb = d12_lookup_buf(dev, c->u.build_rtas.scratch_va, &soff);
                    if (vb) {
                        MTLAccelerationStructureTriangleGeometryDescriptor *gd = [MTLAccelerationStructureTriangleGeometryDescriptor descriptor];
                        gd.vertexBuffer = vb;
                        gd.vertexBufferOffset = voff;
                        gd.vertexStride = c->u.build_rtas.vtx_stride ? c->u.build_rtas.vtx_stride : 12;
                        if (c->u.build_rtas.idx_va && c->u.build_rtas.idx_cnt >= 3) {
                            id<MTLBuffer> ib = d12_lookup_buf(dev, c->u.build_rtas.idx_va, &ioff);
                            if (ib) {
                                gd.indexBuffer = ib;
                                gd.indexBufferOffset = ioff;
                                gd.indexType = (c->u.build_rtas.idx_fmt == 57) ? MTLIndexTypeUInt16 : MTLIndexTypeUInt32;
                                gd.triangleCount = c->u.build_rtas.idx_cnt / 3;
                            }
                        } else {
                            gd.triangleCount = c->u.build_rtas.vtx_cnt / 3;
                        }
                        MTLPrimitiveAccelerationStructureDescriptor *ad = [MTLPrimitiveAccelerationStructureDescriptor descriptor];
                        ad.geometryDescriptors = @[ gd ];
                        MTLAccelerationStructureSizes sz = [dev->mtl_dev accelerationStructureSizesWithDescriptor:ad];
                        id<MTLAccelerationStructure> as = [dev->mtl_dev newAccelerationStructureWithSize:sz.accelerationStructureSize];
                        if (!sb || sb.length < soff + sz.buildScratchBufferSize) {
                            sb = [dev->mtl_dev newBufferWithLength:(sz.buildScratchBufferSize ? sz.buildScratchBufferSize : 256)
                                                          options:MTLResourceStorageModePrivate];
                            soff = 0;
                        }
                        if (as && sb) {
                            id<MTLAccelerationStructureCommandEncoder> ace = [cb accelerationStructureCommandEncoder];
                            [ace buildAccelerationStructure:as descriptor:ad scratchBuffer:sb scratchBufferOffset:soff];
                            [ace endEncoding];
                            d12_store_rtas(dev, c->u.build_rtas.dst_va, as);
                        }
                    }
                }
                break;
            }
            case CMD_DISPATCH_RAYS: {
                if (st.so && st.so->raygen_cpso && c->u.dispatch_rays.w && c->u.dispatch_rays.h) {
                    id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
                    [ce setComputePipelineState:st.so->raygen_cpso];
                    if (st.so->rg_ir.is_ir) {
                        uint8_t ab[2048];
                        NSMutableArray *keep = [NSMutableArray array];
                        size_t sz = d12_build_ir_argbuf(dev, &st.so->rg_ir, &st, 1, ab, sizeof(ab), ce, nil, keep);
                        [ce setBytes:ab length:(NSUInteger)sz atIndex:2];
                    }
                    uint32_t d = c->u.dispatch_rays.d ? c->u.dispatch_rays.d : 1;
                    [ce dispatchThreads:MTLSizeMake(c->u.dispatch_rays.w, c->u.dispatch_rays.h, d)
                  threadsPerThreadgroup:MTLSizeMake(8, 8, 1)];
                    [ce endEncoding];
                }
                break;
            }
            case CMD_DISPATCH_MESH: {
                if (st.pso && st.pso->mtl_pso && st.pso->is_mesh_pso && c->u.dispatch_mesh.gx && c->u.dispatch_mesh.gy && c->u.dispatch_mesh.gz) {
                    MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                    int has_target = 0;
                    for (uint32_t k = 0; k < st.num_rts && k < 8; k++) {
                        D12DescSlot *slot = (D12DescSlot *)(uintptr_t)st.rtv[k];
                        if (slot && slot->res && slot->res->mtl_tex) {
                            rpd.colorAttachments[k].texture = slot->res->mtl_tex;
                            rpd.colorAttachments[k].loadAction = MTLLoadActionLoad;
                            rpd.colorAttachments[k].storeAction = MTLStoreActionStore;
                            has_target = 1;
                        }
                    }
                    if (st.pso->dsv_fmt != MTLPixelFormatInvalid && st.dsv) {
                        D12DescSlot *dslot = (D12DescSlot *)(uintptr_t)st.dsv;
                        if (dslot && dslot->res && dslot->res->mtl_tex) {
                            rpd.depthAttachment.texture = dslot->res->mtl_tex;
                            rpd.depthAttachment.loadAction = MTLLoadActionLoad;
                            rpd.depthAttachment.storeAction = MTLStoreActionStore;
                            has_target = 1;
                        }
                    }
                    if (has_target) {
                        id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
                        d12_bind_draw_state(dev, &st, enc);
                        MTLSize otg = MTLSizeMake(st.pso->as_threads[0] ? st.pso->as_threads[0] : 1,
                                                  st.pso->as_threads[1] ? st.pso->as_threads[1] : 1,
                                                  st.pso->as_threads[2] ? st.pso->as_threads[2] : 1);
                        MTLSize mtg = MTLSizeMake(st.pso->ms_threads[0] ? st.pso->ms_threads[0] : 32,
                                                  st.pso->ms_threads[1] ? st.pso->ms_threads[1] : 1,
                                                  st.pso->ms_threads[2] ? st.pso->ms_threads[2] : 1);
                        [enc drawMeshThreadgroups:MTLSizeMake(c->u.dispatch_mesh.gx, c->u.dispatch_mesh.gy, c->u.dispatch_mesh.gz)
                      threadsPerObjectThreadgroup:otg
                        threadsPerMeshThreadgroup:mtg];
                        [enc endEncoding];
                    }
                }
                break;
            }
            case CMD_COPY_BUFFER: {
                D12ResourceObj *dst = c->u.copy_buf.dst, *src = c->u.copy_buf.src;
                if (dst && src && dst->mtl_buf && src->mtl_buf && c->u.copy_buf.num_bytes) {
                    id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
                    [blit copyFromBuffer:src->mtl_buf sourceOffset:(NSUInteger)c->u.copy_buf.src_off
                                toBuffer:dst->mtl_buf destinationOffset:(NSUInteger)c->u.copy_buf.dst_off
                                    size:(NSUInteger)c->u.copy_buf.num_bytes];
                    [blit endEncoding];
                }
                break;
            }
            case CMD_COPY_TEXTURE: {
                D12ResourceObj *dst = c->u.copy_tex.dst, *src = c->u.copy_tex.src;
                if (!dst || !src) break;
                id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
                if (src->mtl_tex && dst->mtl_buf) {
                    uint32_t w = c->u.copy_tex.dst_w ? c->u.copy_tex.dst_w : (uint32_t)src->width;
                    uint32_t h = c->u.copy_tex.dst_h ? c->u.copy_tex.dst_h : src->height;
                    uint32_t pitch = c->u.copy_tex.dst_pitch ? c->u.copy_tex.dst_pitch : (w * d12_dxgi_bpp(src->dxgi_fmt));
                    [blit copyFromTexture:src->mtl_tex
                              sourceSlice:0
                              sourceLevel:c->u.copy_tex.src_sub
                             sourceOrigin:MTLOriginMake(0, 0, 0)
                               sourceSize:MTLSizeMake(w, h, 1)
                                 toBuffer:dst->mtl_buf
                        destinationOffset:(NSUInteger)c->u.copy_tex.dst_off
                   destinationBytesPerRow:pitch
                 destinationBytesPerImage:(NSUInteger)pitch * h];
                } else if (src->mtl_buf && dst->mtl_tex) {
                    uint32_t w = c->u.copy_tex.src_w ? c->u.copy_tex.src_w : (uint32_t)dst->width;
                    uint32_t h = c->u.copy_tex.src_h ? c->u.copy_tex.src_h : dst->height;
                    uint32_t pitch = c->u.copy_tex.src_pitch ? c->u.copy_tex.src_pitch : (w * d12_dxgi_bpp(dst->dxgi_fmt));
                    [blit copyFromBuffer:src->mtl_buf
                            sourceOffset:(NSUInteger)c->u.copy_tex.src_off
                       sourceBytesPerRow:pitch
                     sourceBytesPerImage:(NSUInteger)pitch * h
                              sourceSize:MTLSizeMake(w, h, 1)
                               toTexture:dst->mtl_tex
                        destinationSlice:0
                        destinationLevel:c->u.copy_tex.dst_sub
                       destinationOrigin:MTLOriginMake(c->u.copy_tex.dst_x, c->u.copy_tex.dst_y, c->u.copy_tex.dst_z)];
                } else if (src->mtl_tex && dst->mtl_tex) {
                    uint32_t w = (uint32_t)(src->width < dst->width ? src->width : dst->width);
                    uint32_t h = (src->height < dst->height ? src->height : dst->height);
                    [blit copyFromTexture:src->mtl_tex sourceSlice:0 sourceLevel:c->u.copy_tex.src_sub
                             sourceOrigin:MTLOriginMake(0, 0, 0) sourceSize:MTLSizeMake(w, h, 1)
                                toTexture:dst->mtl_tex destinationSlice:0 destinationLevel:c->u.copy_tex.dst_sub
                        destinationOrigin:MTLOriginMake(c->u.copy_tex.dst_x, c->u.copy_tex.dst_y, c->u.copy_tex.dst_z)];
                }
                [blit endEncoding];
                break;
            }
            case CMD_COPY_RESOURCE: {
                D12ResourceObj *dst = c->u.copy_res.dst, *src = c->u.copy_res.src;
                if (!dst || !src) break;
                id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
                if (src->mtl_tex && dst->mtl_tex) {
                    uint32_t w = (uint32_t)(src->width < dst->width ? src->width : dst->width);
                    uint32_t h = (src->height < dst->height ? src->height : dst->height);
                    [blit copyFromTexture:src->mtl_tex sourceSlice:0 sourceLevel:0
                             sourceOrigin:MTLOriginMake(0, 0, 0) sourceSize:MTLSizeMake(w, h, 1)
                                toTexture:dst->mtl_tex destinationSlice:0 destinationLevel:0
                        destinationOrigin:MTLOriginMake(0, 0, 0)];
                } else if (src->mtl_buf && dst->mtl_buf) {
                    uint64_t sz = (src->width < dst->width) ? src->width : dst->width;
                    [blit copyFromBuffer:src->mtl_buf sourceOffset:0 toBuffer:dst->mtl_buf destinationOffset:0 size:(NSUInteger)sz];
                }
                [blit endEncoding];
                break;
            }
        }
    }
}

/* ---- ID3D12CommandQueue ---- */
static void queue_ExecuteCommandLists(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandQueueObj *q = (D12CommandQueueObj *)(uintptr_t)c->rcx;
    uint32_t n = (uint32_t)c->rdx;
    uint64_t lists_va = c->r8;
    if (!q || !q->mtl_queue || !lists_va || n == 0) return;
    @autoreleasepool {
        id<MTLCommandBuffer> cb = [q->mtl_queue commandBuffer];
        for (uint32_t i = 0; i < n; i++) {
            D12CommandListObj *cl = (D12CommandListObj *)(uintptr_t)R64(lists_va + i * 8);
            if (cl) d12_execute_cmdlist(q->dev, cb, cl);
        }
        [cb commit];
        if (q->last_cmdbuf) D12_RELEASE(q->last_cmdbuf);
        q->last_cmdbuf = D12_RETAIN(cb);
    }
}
static void queue_Signal(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandQueueObj *q = (D12CommandQueueObj *)(uintptr_t)c->rcx;
    D12FenceObj *f = (D12FenceObj *)(uintptr_t)c->rdx;
    uint64_t val = c->r8;
    if (!q || !f) { c->rax = D12_E_INVALIDARG; return; }
    if (q->last_cmdbuf) {
        [q->last_cmdbuf waitUntilCompleted];
        D12_RELEASE(q->last_cmdbuf);
        q->last_cmdbuf = nil;
    }
    pthread_mutex_lock(&f->mu);
    if (val > f->completed) f->completed = val;
    pthread_cond_broadcast(&f->cv);
    pthread_mutex_unlock(&f->mu);
    c->rax = D12_S_OK;
}
static void queue_GetTimestampFrequency(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W64(c->rdx, 1000000000ULL);
    c->rax = D12_S_OK;
}
static void queue_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    D12CommandQueueObj *q = (D12CommandQueueObj *)(uintptr_t)c->rcx;
    uint64_t ret = c->rdx;
    if (q && ret) {
        memset((void *)(uintptr_t)ret, 0, 16);
        W32(ret + 0, q->type);
    }
    c->rax = ret;
}

/* ---- ID3D12Device methods ---- */
static void dev12_GetNodeCount(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }

static void dev12_CreateCommandQueue(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx, pp_q = c->r9;
    if (!dev || !pp_q) { c->rax = D12_E_INVALIDARG; return; }
    D12CommandQueueObj *q = (D12CommandQueueObj *)calloc(1, sizeof(D12CommandQueueObj));
    q->base.lpVtbl = g_vt_d12_queue;
    q->base.magic = D12_MAGIC_QUEUE;
    q->base.kind = D12_COM_QUEUE;
    q->base.refcount = 1;
    q->dev = dev;
    q->type = desc_va ? R32(desc_va + 0) : 0;
    q->mtl_queue = [dev->mtl_dev newCommandQueue];
    W64(pp_q, (uint64_t)(uintptr_t)q);
    c->rax = D12_S_OK;
}

static void dev12_CreateCommandAllocator(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pp_a = c->r9;
    if (!pp_a) { c->rax = D12_E_INVALIDARG; return; }
    D12CommandAllocatorObj *a = (D12CommandAllocatorObj *)calloc(1, sizeof(D12CommandAllocatorObj));
    a->base.lpVtbl = g_vt_d12_alloc; a->base.kind = D12_COM_ALLOCATOR; a->base.refcount = 1;
    a->type = (uint32_t)c->rdx;
    W64(pp_a, (uint64_t)(uintptr_t)a);
    c->rax = D12_S_OK;
}

/* Optional Apple Metal Shader Converter (libmetalirconverter.dylib) dynamic bridge for SM6 DXIL */
typedef struct {
    uint32_t RangeType, NumDescriptors, BaseShaderRegister, RegisterSpace, OffsetInDescriptorsFromTableStart;
} D12IrDescRange;
typedef struct {
    uint32_t ParameterType;
    union {
        struct { uint32_t NumDescriptorRanges; const D12IrDescRange *pDescriptorRanges; } DescriptorTable;
        struct { uint32_t ShaderRegister, RegisterSpace, Num32BitValues; } Constants;
        struct { uint32_t ShaderRegister, RegisterSpace; } Descriptor;
    };
    uint32_t ShaderVisibility;
} D12IrRootParam;
typedef struct {
    uint32_t version;
    struct {
        uint32_t NumParameters;
        const D12IrRootParam *pParameters;
        uint32_t NumStaticSamplers;
        const void *pStaticSamplers;
        uint32_t Flags;
    } desc_1_0;
} D12IrVersionedRSDesc;
typedef struct {
    uint32_t version;
    uint32_t tg_size[3];
} D12IrVersionedCSInfo;
typedef struct {
    uint32_t version;
    uint32_t max_verts;
    uint32_t max_prims;
    uint32_t prim_topo;
    uint32_t max_payload;
    uint32_t num_threads[3];
} D12IrVersionedMSInfo;
typedef struct {
    uint32_t version;
    uint32_t num_threads[3];
    uint32_t max_payload;
} D12IrVersionedASInfo;
typedef struct {
    uint32_t resourceType;
    uint32_t space;
    uint32_t slot;
    uint32_t topLevelOffset;
    uint64_t sizeBytes;
    const char *resourceName;
} D12IrResourceLocation;

typedef void *(*FnIRCompilerCreate)(void);
typedef void  (*FnIRCompilerDestroy)(void *);
typedef void *(*FnIRObjectCreateFromDXIL)(const uint8_t *, size_t, int);
typedef void  (*FnIRObjectDestroy)(void *);
typedef void *(*FnIRCompilerAllocCompileAndLink)(void *, const char *, void *, void **);
typedef void *(*FnIRMetalLibBinaryCreate)(void);
typedef void  (*FnIRMetalLibBinaryDestroy)(void *);
typedef bool  (*FnIRObjectGetMetalLibBinary)(void *, int, void *);
typedef size_t (*FnIRMetalLibGetBytecodeSize)(void *);
typedef size_t (*FnIRMetalLibGetBytecode)(void *, uint8_t *);
typedef void  (*FnIRErrorDestroy)(void *);
typedef void *(*FnIRRootSignatureCreateFromDescriptor)(const D12IrVersionedRSDesc *, void **);
typedef void  (*FnIRRootSignatureDestroy)(void *);
typedef void  (*FnIRCompilerSetGlobalRootSignature)(void *, const void *);
typedef void  (*FnIRCompilerSetStageInGenerationMode)(void *, int);
typedef void *(*FnIRShaderReflectionCreate)(void);
typedef void  (*FnIRShaderReflectionDestroy)(void *);
typedef bool  (*FnIRObjectGetReflection)(const void *, int, void *);
typedef bool  (*FnIRShaderReflectionCopyComputeInfo)(const void *, int, D12IrVersionedCSInfo *);
typedef bool  (*FnIRShaderReflectionReleaseComputeInfo)(D12IrVersionedCSInfo *);
typedef bool  (*FnIRShaderReflectionCopyMeshInfo)(const void *, int, D12IrVersionedMSInfo *);
typedef bool  (*FnIRShaderReflectionReleaseMeshInfo)(D12IrVersionedMSInfo *);
typedef bool  (*FnIRShaderReflectionCopyAmpInfo)(const void *, int, D12IrVersionedASInfo *);
typedef bool  (*FnIRShaderReflectionReleaseAmpInfo)(D12IrVersionedASInfo *);
typedef size_t (*FnIRShaderReflectionGetResourceCount)(const void *);
typedef void  (*FnIRShaderReflectionGetResourceLocations)(const void *, D12IrResourceLocation *);

/* stage: 0=vertex, 1=pixel, 2=compute, 3=mesh, 4=amplification */
static id<MTLFunction> d12_try_metal_ir_converter(id<MTLDevice> mdev, const void *bc, size_t len, int stage,
                                                  const D12RootSigObj *rs, D12IrStageLayout *out_layout,
                                                  uint32_t out_tg[3]) {
    static int probed = 0;
    static void *libh = NULL;
    static FnIRCompilerCreate f_cc = NULL;
    static FnIRCompilerDestroy f_cd = NULL;
    static FnIRObjectCreateFromDXIL f_oc = NULL;
    static FnIRObjectDestroy f_od = NULL;
    static FnIRCompilerAllocCompileAndLink f_cl = NULL;
    static FnIRMetalLibBinaryCreate f_mc = NULL;
    static FnIRMetalLibBinaryDestroy f_md = NULL;
    static FnIRObjectGetMetalLibBinary f_gm = NULL;
    static FnIRMetalLibGetBytecodeSize f_gs = NULL;
    static FnIRMetalLibGetBytecode f_gb = NULL;
    static FnIRErrorDestroy f_ed = NULL;
    static FnIRRootSignatureCreateFromDescriptor f_rsc = NULL;
    static FnIRRootSignatureDestroy f_rsd = NULL;
    static FnIRCompilerSetGlobalRootSignature f_sgrs = NULL;
    static FnIRCompilerSetStageInGenerationMode f_ssi = NULL;
    static FnIRShaderReflectionCreate f_rc = NULL;
    static FnIRShaderReflectionDestroy f_rd = NULL;
    static FnIRObjectGetReflection f_gr = NULL;
    static FnIRShaderReflectionCopyComputeInfo f_cci = NULL;
    static FnIRShaderReflectionReleaseComputeInfo f_rci = NULL;
    static FnIRShaderReflectionCopyMeshInfo f_cmi = NULL;
    static FnIRShaderReflectionReleaseMeshInfo f_rmi = NULL;
    static FnIRShaderReflectionCopyAmpInfo f_cai = NULL;
    static FnIRShaderReflectionReleaseAmpInfo f_rai = NULL;
    static FnIRShaderReflectionGetResourceCount f_grc = NULL;
    static FnIRShaderReflectionGetResourceLocations f_grl = NULL;
    if (!probed) {
        probed = 1;
        const char *paths[] = {
            getenv("ELF64_METAL_IR_CONVERTER"),
            "/usr/local/lib/libmetalirconverter.dylib",
            "/opt/homebrew/lib/libmetalirconverter.dylib",
            "libmetalirconverter.dylib",
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]) && !libh; i++) {
            if (paths[i] && paths[i][0]) libh = dlopen(paths[i], RTLD_LAZY);
        }
        if (libh) {
            f_cc   = (FnIRCompilerCreate)dlsym(libh, "IRCompilerCreate");
            f_cd   = (FnIRCompilerDestroy)dlsym(libh, "IRCompilerDestroy");
            f_oc   = (FnIRObjectCreateFromDXIL)dlsym(libh, "IRObjectCreateFromDXIL");
            f_od   = (FnIRObjectDestroy)dlsym(libh, "IRObjectDestroy");
            f_cl   = (FnIRCompilerAllocCompileAndLink)dlsym(libh, "IRCompilerAllocCompileAndLink");
            f_mc   = (FnIRMetalLibBinaryCreate)dlsym(libh, "IRMetalLibBinaryCreate");
            f_md   = (FnIRMetalLibBinaryDestroy)dlsym(libh, "IRMetalLibBinaryDestroy");
            f_gm   = (FnIRObjectGetMetalLibBinary)dlsym(libh, "IRObjectGetMetalLibBinary");
            f_gs   = (FnIRMetalLibGetBytecodeSize)dlsym(libh, "IRMetalLibGetBytecodeSize");
            f_gb   = (FnIRMetalLibGetBytecode)dlsym(libh, "IRMetalLibGetBytecode");
            f_ed   = (FnIRErrorDestroy)dlsym(libh, "IRErrorDestroy");
            f_rsc  = (FnIRRootSignatureCreateFromDescriptor)dlsym(libh, "IRRootSignatureCreateFromDescriptor");
            f_rsd  = (FnIRRootSignatureDestroy)dlsym(libh, "IRRootSignatureDestroy");
            f_sgrs = (FnIRCompilerSetGlobalRootSignature)dlsym(libh, "IRCompilerSetGlobalRootSignature");
            f_ssi  = (FnIRCompilerSetStageInGenerationMode)dlsym(libh, "IRCompilerSetStageInGenerationMode");
            f_rc   = (FnIRShaderReflectionCreate)dlsym(libh, "IRShaderReflectionCreate");
            f_rd   = (FnIRShaderReflectionDestroy)dlsym(libh, "IRShaderReflectionDestroy");
            f_gr   = (FnIRObjectGetReflection)dlsym(libh, "IRObjectGetReflection");
            f_cci  = (FnIRShaderReflectionCopyComputeInfo)dlsym(libh, "IRShaderReflectionCopyComputeInfo");
            f_rci  = (FnIRShaderReflectionReleaseComputeInfo)dlsym(libh, "IRShaderReflectionReleaseComputeInfo");
            f_cmi  = (FnIRShaderReflectionCopyMeshInfo)dlsym(libh, "IRShaderReflectionCopyMeshInfo");
            f_rmi  = (FnIRShaderReflectionReleaseMeshInfo)dlsym(libh, "IRShaderReflectionReleaseMeshInfo");
            f_cai  = (FnIRShaderReflectionCopyAmpInfo)dlsym(libh, "IRShaderReflectionCopyAmplificationInfo");
            f_rai  = (FnIRShaderReflectionReleaseAmpInfo)dlsym(libh, "IRShaderReflectionReleaseAmplificationInfo");
            f_grc  = (FnIRShaderReflectionGetResourceCount)dlsym(libh, "IRShaderReflectionGetResourceCount");
            f_grl  = (FnIRShaderReflectionGetResourceLocations)dlsym(libh, "IRShaderReflectionGetResourceLocations");
        }
    }
    if (!f_cc || !f_oc || !f_cl || !f_mc || !f_gm || !f_gs || !f_gb) return nil;
    /* IRShaderStage: 1=Vertex, 2=Fragment, 5=Mesh, 6=Amplification, 8=Compute */
    int ir_stage = (stage == 2) ? 8 : (stage == 1 ? 2 : (stage == 3 ? 5 : (stage == 4 ? 6 : 1)));
    void *comp = f_cc();
    void *dxobj = f_oc((const uint8_t *)bc, len, 0);
    if (!comp || !dxobj) { if (dxobj) f_od(dxobj); if (comp) f_cd(comp); return nil; }
    if (f_ssi && stage == 0) f_ssi(comp, 0); /* IRStageInCodeGenerationModeUseMetalVertexFetch */

    void *ir_rs = NULL;
    D12IrRootParam ir_params[32];
    D12IrDescRange ir_ranges[32];
    if (rs && rs->num_params > 0 && f_rsc && f_sgrs) {
        memset(ir_params, 0, sizeof(ir_params));
        memset(ir_ranges, 0, sizeof(ir_ranges));
        uint32_t np = rs->num_params > 32 ? 32 : rs->num_params;
        for (uint32_t i = 0; i < np; i++) {
            ir_params[i].ParameterType = rs->params[i].param_type;
            ir_params[i].ShaderVisibility = 0; /* ALL */
            if (rs->params[i].param_type == 0) {
                ir_ranges[i].RangeType = rs->params[i].range_type;
                ir_ranges[i].NumDescriptors = 1;
                ir_ranges[i].BaseShaderRegister = rs->params[i].shader_reg;
                ir_ranges[i].RegisterSpace = rs->params[i].reg_space;
                ir_ranges[i].OffsetInDescriptorsFromTableStart = 0;
                ir_params[i].DescriptorTable.NumDescriptorRanges = 1;
                ir_params[i].DescriptorTable.pDescriptorRanges = &ir_ranges[i];
            } else if (rs->params[i].param_type == 1) {
                ir_params[i].Constants.ShaderRegister = rs->params[i].shader_reg;
                ir_params[i].Constants.RegisterSpace = rs->params[i].reg_space;
                ir_params[i].Constants.Num32BitValues = rs->params[i].num_32bit ? rs->params[i].num_32bit : 1;
            } else {
                ir_params[i].Descriptor.ShaderRegister = rs->params[i].shader_reg;
                ir_params[i].Descriptor.RegisterSpace = rs->params[i].reg_space;
            }
        }
        D12IrVersionedRSDesc rsd;
        memset(&rsd, 0, sizeof(rsd));
        rsd.version = 1;
        rsd.desc_1_0.NumParameters = np;
        rsd.desc_1_0.pParameters = ir_params;
        void *rserr = NULL;
        ir_rs = f_rsc(&rsd, &rserr);
        if (rserr && f_ed) f_ed(rserr);
        if (ir_rs) f_sgrs(comp, ir_rs);
    }

    void *err = NULL;
    void *out_obj = f_cl(comp, NULL, dxobj, &err);
    if (!out_obj && ir_rs && f_sgrs) {
        /* Fallback to linear top-level argument buffer layout if root sig omitted a shader resource */
        if (err && f_ed) { f_ed(err); err = NULL; }
        f_sgrs(comp, NULL);
        out_obj = f_cl(comp, NULL, dxobj, &err);
    }
    if (err && f_ed) f_ed(err);

    id<MTLFunction> fn = nil;
    if (out_obj) {
        if (f_rc && f_rd && f_gr) {
            void *refl = f_rc();
            if (refl && f_gr(out_obj, ir_stage, refl)) {
                if (stage == 2 && out_tg && f_cci) {
                    D12IrVersionedCSInfo csi;
                    memset(&csi, 0, sizeof(csi));
                    if (f_cci(refl, 1, &csi)) {
                        out_tg[0] = csi.tg_size[0];
                        out_tg[1] = csi.tg_size[1];
                        out_tg[2] = csi.tg_size[2];
                        if (f_rci) f_rci(&csi);
                    }
                } else if (stage == 3 && out_tg && f_cmi) {
                    D12IrVersionedMSInfo msi;
                    memset(&msi, 0, sizeof(msi));
                    if (f_cmi(refl, 1, &msi)) {
                        out_tg[0] = msi.num_threads[0];
                        out_tg[1] = msi.num_threads[1];
                        out_tg[2] = msi.num_threads[2];
                        if (f_rmi) f_rmi(&msi);
                    }
                } else if (stage == 4 && out_tg && f_cai) {
                    D12IrVersionedASInfo asi;
                    memset(&asi, 0, sizeof(asi));
                    if (f_cai(refl, 1, &asi)) {
                        out_tg[0] = asi.num_threads[0];
                        out_tg[1] = asi.num_threads[1];
                        out_tg[2] = asi.num_threads[2];
                        if (f_rai) f_rai(&asi);
                    }
                }
                if (out_layout && f_grc && f_grl) {
                    memset(out_layout, 0, sizeof(*out_layout));
                    out_layout->is_ir = 1;
                    size_t nloc = f_grc(refl);
                    if (nloc > 0) {
                        D12IrResourceLocation *tmp = (D12IrResourceLocation *)calloc(nloc, sizeof(D12IrResourceLocation));
                        if (tmp) {
                            f_grl(refl, tmp);
                            uint32_t max_end = 0;
                            for (size_t i = 0; i < nloc && out_layout->num_locs < 32; i++) {
                                D12IrLoc *dl = &out_layout->locs[out_layout->num_locs++];
                                dl->resource_type = tmp[i].resourceType;
                                dl->space = tmp[i].space;
                                dl->slot = tmp[i].slot;
                                dl->top_offset = tmp[i].topLevelOffset;
                                dl->size_bytes = tmp[i].sizeBytes;
                                uint32_t end = dl->top_offset + (uint32_t)dl->size_bytes;
                                if (end > max_end) max_end = end;
                            }
                            out_layout->ab_size = (max_end + 15U) & ~15U;
                            free(tmp);
                        }
                    }
                }
            }
            if (refl) f_rd(refl);
        }
        void *mlb = f_mc();
        if (mlb && f_gm(out_obj, ir_stage, mlb)) {
            size_t sz = f_gs(mlb);
            if (sz > 0) {
                uint8_t *buf = (uint8_t *)malloc(sz);
                if (buf && f_gb(mlb, buf) == sz) {
                    dispatch_data_t dd = dispatch_data_create(buf, sz, NULL, DISPATCH_DATA_DESTRUCTOR_FREE);
                    NSError *merr = nil;
                    id<MTLLibrary> lib = [mdev newLibraryWithData:dd error:&merr];
                    if (lib && [[lib functionNames] count] > 0) {
                        fn = [lib newFunctionWithName:[[lib functionNames] objectAtIndex:0]];
                        if (fn && out_layout) out_layout->is_ir = 1;
                        if (fn && getenv("ELF64_D3D12_TRACE")) {
                            fprintf(stderr, "[d3d12] Metal Shader Converter OK (stage=%d, metallib=%zuB, fn=%s, locs=%u, ab=%uB)\n",
                                    stage, sz, [[fn name] UTF8String],
                                    out_layout ? out_layout->num_locs : 0,
                                    out_layout ? out_layout->ab_size : 0);
                        }
                    }
                } else {
                    free(buf);
                }
            }
        }
        if (mlb) f_md(mlb);
        f_od(out_obj);
    }
    f_od(dxobj);
    f_cd(comp);
    if (ir_rs && f_rsd) f_rsd(ir_rs);
    return fn;
}

/* stage: 0=vertex, 1=pixel, 2=compute */
static id<MTLFunction> d12_compile_shader(id<MTLDevice> mdev, const void *bc, size_t len, int stage,
                                          const D12RootSigObj *rs, DxbcTranslated *out_info,
                                          D12IrStageLayout *out_ir) {
    if (!bc || len < 32) return nil;
    int rc = dxbc_to_msl(bc, len, out_info);
    if (out_info->is_dxil) {
        uint32_t tg[3] = {0, 0, 0};
        id<MTLFunction> ir_fn = d12_try_metal_ir_converter(mdev, bc, len, stage, rs, out_ir, tg);
        if (ir_fn) {
            if (tg[0]) { out_info->cs_threads[0] = tg[0]; out_info->cs_threads[1] = tg[1]; out_info->cs_threads[2] = tg[2]; }
            return ir_fn;
        }
    }
    if (rc != 0 || !out_info->msl_source) {
        if (getenv("ELF64_D3D12_TRACE")) fprintf(stderr, "[d3d12] dxbc_to_msl failed rc=%d stage=%d\n", rc, stage);
        return nil;
    }
    if (getenv("ELF64_D3D12_TRACE")) fprintf(stderr, "[d3d12] MSL (stage=%d):\n%s\n", stage, out_info->msl_source);
    @autoreleasepool {
        NSString *src = [NSString stringWithUTF8String:out_info->msl_source];
        NSError *err = nil;
        id<MTLLibrary> lib = [mdev newLibraryWithSource:src options:nil error:&err];
        if (!lib) {
            if (getenv("ELF64_D3D12_TRACE")) {
                fprintf(stderr, "[d3d12] MSL compile error (stage=%d): %s\n", stage, [[err localizedDescription] UTF8String]);
            }
            return nil;
        }
        NSString *fn_name = (stage == 2) ? @"cs_main" : (stage == 1 ? @"fs_main" : @"vs_main");
        return [lib newFunctionWithName:fn_name];
    }
}

static void dev12_CreateGraphicsPipelineState(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx, pp_pso = c->r9;
    if (!dev || !d || !pp_pso) { c->rax = D12_E_INVALIDARG; return; }

    D12PsoObj *pso = (D12PsoObj *)calloc(1, sizeof(D12PsoObj));
    pso->base.lpVtbl = g_vt_d12_pso; pso->base.kind = D12_COM_PSO; pso->base.refcount = 1;
    pso->dev = dev;
    pso->root_sig = (D12RootSigObj *)(uintptr_t)R64(d + 0x000);

    const void *vs_bc = (const void *)(uintptr_t)R64(d + 0x008);
    size_t      vs_sz = (size_t)R64(d + 0x010);
    const void *ps_bc = (const void *)(uintptr_t)R64(d + 0x018);
    size_t      ps_sz = (size_t)R64(d + 0x020);

    DxbcTranslated vs_info, ps_info;
    memset(&vs_info, 0, sizeof(vs_info));
    memset(&ps_info, 0, sizeof(ps_info));
    id<MTLFunction> vs_fn = d12_compile_shader(dev->mtl_dev, vs_bc, vs_sz, 0, pso->root_sig, &vs_info, &pso->vs_ir);
    id<MTLFunction> ps_fn = d12_compile_shader(dev->mtl_dev, ps_bc, ps_sz, 1, pso->root_sig, &ps_info, &pso->ps_ir);

    pso->cull_mode = R32(d + 0x1C8);
    pso->front_ccw = (int)R32(d + 0x1CC);

    /* DepthStencilState at +0x1F0 */
    uint32_t depth_en = R32(d + 0x1F0);
    uint32_t depth_wm = R32(d + 0x1F4);
    uint32_t depth_fn = R32(d + 0x1F8);
    MTLDepthStencilDescriptor *dsd = [[MTLDepthStencilDescriptor alloc] init];
    dsd.depthCompareFunction = depth_en ? d12_cmp_func(depth_fn) : MTLCompareFunctionAlways;
    dsd.depthWriteEnabled = (depth_en && depth_wm != 0) ? YES : NO;
    pso->mtl_dss = [dev->mtl_dev newDepthStencilStateWithDescriptor:dsd];

    /* Build MTLRenderPipelineDescriptor */
    MTLRenderPipelineDescriptor *rpd = [[MTLRenderPipelineDescriptor alloc] init];
    rpd.vertexFunction = vs_fn;
    rpd.fragmentFunction = ps_fn;

    /* InputLayout at +0x228 (pInputElementDescs 8B, NumElements 4B) */
    uint64_t il_va = R64(d + 0x228);
    uint32_t il_n  = R32(d + 0x230);
    if (il_va && il_n > 0) {
        if (il_n > 16) il_n = 16;
        MTLVertexDescriptor *vd = [MTLVertexDescriptor vertexDescriptor];
        uint32_t slot_cursor[8] = {0};
        uint32_t slot_used = 0;
        for (uint32_t i = 0; i < il_n; i++) {
            uint64_t el = il_va + i * 32ULL;
            const char *sem = (const char *)(uintptr_t)R64(el + 0);
            uint32_t sem_idx = R32(el + 8);
            uint32_t fmt     = R32(el + 12);
            uint32_t slot    = R32(el + 16);
            uint32_t off     = R32(el + 20);
            if (slot >= 8) slot = 0;
            uint32_t esz = 16;
            MTLVertexFormat mf = d12_dxgi_to_vtx_fmt(fmt, &esz);
            if (off == 0xFFFFFFFFU) off = slot_cursor[slot];
            slot_cursor[slot] = off + esz;
            if (slot_cursor[slot] > pso->vb_stride[slot]) pso->vb_stride[slot] = slot_cursor[slot];
            slot_used |= (1U << slot);

            /* Match input element to VS input register */
            uint32_t attr_reg = i;
            if (sem && vs_info.num_inputs > 0) {
                for (int k = 0; k < vs_info.num_inputs; k++) {
                    if (strcasecmp(vs_info.inputs[k].semantic, sem) == 0 &&
                        vs_info.inputs[k].semantic_index == sem_idx) {
                        attr_reg = vs_info.inputs[k].reg;
                        break;
                    }
                }
            }
            if (attr_reg < 16) {
                vd.attributes[attr_reg].format = mf;
                vd.attributes[attr_reg].offset = off;
                vd.attributes[attr_reg].bufferIndex = slot;
            }
        }
        for (uint32_t s = 0; s < 8; s++) {
            if (slot_used & (1U << s)) {
                vd.layouts[s].stride = pso->vb_stride[s] ? pso->vb_stride[s] : 16;
                vd.layouts[s].stepFunction = MTLVertexStepFunctionPerVertex;
            }
        }
        rpd.vertexDescriptor = vd;
    }

    uint32_t num_rts = R32(d + 0x240);
    if (num_rts == 0) num_rts = 1;
    if (num_rts > 8) num_rts = 8;
    pso->num_rts = num_rts;
    for (uint32_t k = 0; k < num_rts; k++) {
        uint32_t rtfmt = R32(d + 0x244 + k * 4);
        MTLPixelFormat mf = d12_dxgi_to_mtl_fmt(rtfmt ? rtfmt : 28);
        pso->rtv_fmt[k] = mf;
        rpd.colorAttachments[k].pixelFormat = mf;
        /* BlendState.RenderTarget[k] at +0x080 + k*40 */
        uint64_t rb = d + 0x080 + (uint64_t)k * 40ULL;
        if (R32(rb + 0)) {
            rpd.colorAttachments[k].blendingEnabled = YES;
            rpd.colorAttachments[k].sourceRGBBlendFactor = d12_blend_factor(R32(rb + 8));
            rpd.colorAttachments[k].destinationRGBBlendFactor = d12_blend_factor(R32(rb + 12));
            rpd.colorAttachments[k].rgbBlendOperation = d12_blend_op(R32(rb + 16));
            rpd.colorAttachments[k].sourceAlphaBlendFactor = d12_blend_factor(R32(rb + 20));
            rpd.colorAttachments[k].destinationAlphaBlendFactor = d12_blend_factor(R32(rb + 24));
            rpd.colorAttachments[k].alphaBlendOperation = d12_blend_op(R32(rb + 28));
        }
    }
    uint32_t dsv_fmt = R32(d + 0x264);
    if (dsv_fmt) {
        pso->dsv_fmt = d12_dxgi_to_mtl_fmt(dsv_fmt);
        rpd.depthAttachmentPixelFormat = pso->dsv_fmt;
    }

    if (vs_fn) {
        NSError *err = nil;
        pso->mtl_pso = [dev->mtl_dev newRenderPipelineStateWithDescriptor:rpd error:&err];
        if (!pso->mtl_pso && getenv("ELF64_D3D12_TRACE")) {
            fprintf(stderr, "[d3d12] PSO error: %s\n", [[err localizedDescription] UTF8String]);
        }
    }
    free(vs_info.msl_source);
    free(ps_info.msl_source);

    W64(pp_pso, (uint64_t)(uintptr_t)pso);
    c->rax = D12_S_OK;
}

static void dev12_CreateComputePipelineState(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx, pp_pso = c->r9;
    if (!dev || !pp_pso) { c->rax = D12_E_INVALIDARG; return; }
    D12PsoObj *pso = (D12PsoObj *)calloc(1, sizeof(D12PsoObj));
    pso->base.lpVtbl = g_vt_d12_pso; pso->base.kind = D12_COM_PSO; pso->base.refcount = 1;
    pso->dev = dev;
    pso->cs_threads[0] = 1; pso->cs_threads[1] = 1; pso->cs_threads[2] = 1;
    if (d) {
        pso->root_sig = (D12RootSigObj *)(uintptr_t)R64(d + 0x00);
        const void *cs_bc = (const void *)(uintptr_t)R64(d + 0x08);
        size_t      cs_sz = (size_t)R64(d + 0x10);
        DxbcTranslated cs_info;
        memset(&cs_info, 0, sizeof(cs_info));
        id<MTLFunction> cs_fn = d12_compile_shader(dev->mtl_dev, cs_bc, cs_sz, 2, pso->root_sig, &cs_info, &pso->cs_ir);
        if (cs_info.cs_threads[0]) pso->cs_threads[0] = cs_info.cs_threads[0];
        if (cs_info.cs_threads[1]) pso->cs_threads[1] = cs_info.cs_threads[1];
        if (cs_info.cs_threads[2]) pso->cs_threads[2] = cs_info.cs_threads[2];
        if (cs_fn) {
            NSError *err = nil;
            pso->mtl_cpso = [dev->mtl_dev newComputePipelineStateWithFunction:cs_fn error:&err];
            if (!pso->mtl_cpso && getenv("ELF64_D3D12_TRACE")) {
                fprintf(stderr, "[d3d12] Compute PSO error: %s\n", [[err localizedDescription] UTF8String]);
            }
        }
        free(cs_info.msl_source);
    }
    W64(pp_pso, (uint64_t)(uintptr_t)pso);
    c->rax = D12_S_OK;
}

static void dev12_CreateCommandList(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    D12PsoObj *init_pso = (D12PsoObj *)(uintptr_t)win64_arg_i(c, 4);
    uint64_t pp_cl = win64_arg_i(c, 6);
    if (!dev || !pp_cl) { c->rax = D12_E_INVALIDARG; return; }
    D12CommandListObj *cl = (D12CommandListObj *)calloc(1, sizeof(D12CommandListObj));
    cl->base.lpVtbl = g_vt_d12_cmdlist; cl->base.kind = D12_COM_CMDLIST; cl->base.refcount = 1;
    cl->dev = dev;
    if (init_pso) {
        D12Cmd cmd; memset(&cmd, 0, sizeof(cmd));
        cmd.type = CMD_SET_PSO; cmd.u.set_pso.pso = init_pso;
        d12_cmd_push(cl, &cmd);
    }
    W64(pp_cl, (uint64_t)(uintptr_t)cl);
    c->rax = D12_S_OK;
}

static void dev12_CheckFeatureSupport(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t feat = (uint32_t)c->rdx;
    uint64_t data = c->r8;
    uint32_t sz   = (uint32_t)c->r9;
    if (!data || sz == 0) { c->rax = D12_E_INVALIDARG; return; }
    switch (feat) {
        case 0: /* D3D12_FEATURE_D3D12_OPTIONS */
            memset((void *)(uintptr_t)data, 0, sz);
            if (sz >= 12) W32(data + 8, 2); /* ResourceBindingTier = TIER_2 */
            break;
        case 1: /* D3D12_FEATURE_ARCHITECTURE */
        case 16: /* ARCHITECTURE1 */
            if (sz >= 16) {
                W32(data + 4, 1); /* TileBasedRenderer = TRUE (Apple Silicon) */
                W32(data + 8, 1); /* UMA = TRUE */
                W32(data + 12, 1);/* CacheCoherentUMA = TRUE */
            }
            break;
        case 2: /* D3D12_FEATURE_FEATURE_LEVELS */
            if (sz >= 24) W32(data + 16, 0xc100); /* D3D_FEATURE_LEVEL_12_1 */
            break;
        case 3: /* D3D12_FEATURE_FORMAT_SUPPORT */
            if (sz >= 12) { W32(data + 4, 0x3FFFFFFFU); W32(data + 8, 0x3FFFU); }
            break;
        case 7: /* D3D12_FEATURE_SHADER_MODEL */
            if (sz >= 4) {
                uint32_t req = R32(data);
                W32(data, (req > 0x60) ? 0x60 : req); /* up to SM 6.0 */
            }
            break;
        case 12: /* D3D12_FEATURE_ROOT_SIGNATURE */
            if (sz >= 4) W32(data, 0x2); /* D3D_ROOT_SIGNATURE_VERSION_1_1 */
            break;
        case 27: { /* D3D12_FEATURE_D3D12_OPTIONS5 (RaytracingTier) */
            D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
            memset((void *)(uintptr_t)data, 0, sz);
            if (sz >= 12) {
                W32(data + 4, 2); /* RenderPassesTier = TIER_2 */
                uint32_t rt_tier = (dev && dev->mtl_dev && [dev->mtl_dev supportsRaytracing]) ? 11U : 0U; /* TIER_1_1 */
                W32(data + 8, rt_tier);
            }
            break;
        }
        case 32: /* D3D12_FEATURE_D3D12_OPTIONS7 (MeshShaderTier) */
            memset((void *)(uintptr_t)data, 0, sz);
            if (sz >= 4) W32(data + 0, 10U); /* D3D12_MESH_SHADER_TIER_1 */
            break;
        default:
            memset((void *)(uintptr_t)data, 0, sz);
            break;
    }
    c->rax = D12_S_OK;
}

static void dev12_CreateDescriptorHeap(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t desc_va = c->rdx, pp_h = c->r9;
    if (!desc_va || !pp_h) { c->rax = D12_E_INVALIDARG; return; }
    D12DescHeapObj *h = (D12DescHeapObj *)calloc(1, sizeof(D12DescHeapObj));
    h->base.lpVtbl = g_vt_d12_descheap; h->base.kind = D12_COM_DESCHEAP; h->base.refcount = 1;
    h->heap_type = R32(desc_va + 0);
    h->num_descs = R32(desc_va + 4);
    h->flags     = R32(desc_va + 8);
    if (h->num_descs == 0) h->num_descs = 1;
    h->slots = (D12DescSlot *)calloc(h->num_descs, sizeof(D12DescSlot));
    W64(pp_h, (uint64_t)(uintptr_t)h);
    c->rax = D12_S_OK;
}

static void dev12_GetDescriptorHandleIncrementSize(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)sizeof(D12DescSlot);
}

static void dev12_CreateRootSignature(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t blob_va = c->r8, blob_sz = c->r9, pp_rs = win64_arg_i(c, 5);
    if (!pp_rs) { c->rax = D12_E_INVALIDARG; return; }
    D12RootSigObj *rs = (D12RootSigObj *)calloc(1, sizeof(D12RootSigObj));
    rs->base.lpVtbl = g_vt_d12_rootsig; rs->base.kind = D12_COM_ROOTSIG; rs->base.refcount = 1;
    if (blob_va && blob_sz >= 8 && R32(blob_va) == 0x52533132U /* 'RS12' */) {
        uint32_t np = R32(blob_va + 4);
        if (np > 32) np = 32;
        if (blob_sz >= 8 + (size_t)np * sizeof(D12RootParam)) {
            rs->num_params = np;
            memcpy(rs->params, (const uint8_t *)(uintptr_t)blob_va + 8, (size_t)np * sizeof(D12RootParam));
        }
    }
    W64(pp_rs, (uint64_t)(uintptr_t)rs);
    c->rax = D12_S_OK;
}

static void dev12_CreateCBV(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t desc_va = c->rdx;
    D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->r8;
    if (slot) {
        d12_slot_clear(slot);
        slot->type = 3;
        if (desc_va) { slot->gpu_va = R64(desc_va); slot->size_bytes = R32(desc_va + 8); }
    }
}
static void dev12_CreateSRV(CPU64 *c, void *ud) {
    (void)ud;
    D12ResourceObj *res = (D12ResourceObj *)(uintptr_t)c->rdx;
    D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->r9;
    if (slot) { d12_slot_clear(slot); slot->type = 4; slot->res = res; }
}
static void dev12_CreateUAV(CPU64 *c, void *ud) {
    (void)ud;
    D12ResourceObj *res = (D12ResourceObj *)(uintptr_t)c->rdx;
    D12DescSlot *slot = (D12DescSlot *)(uintptr_t)win64_arg_i(c, 4);
    if (slot) { d12_slot_clear(slot); slot->type = 5; slot->res = res; }
}
static void dev12_CreateRTV(CPU64 *c, void *ud) {
    (void)ud;
    D12ResourceObj *res = (D12ResourceObj *)(uintptr_t)c->rdx;
    D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->r9;
    if (slot) { d12_slot_clear(slot); slot->type = 1; slot->res = res; }
}
static void dev12_CreateDSV(CPU64 *c, void *ud) {
    (void)ud;
    D12ResourceObj *res = (D12ResourceObj *)(uintptr_t)c->rdx;
    D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->r9;
    if (slot) { d12_slot_clear(slot); slot->type = 2; slot->res = res; }
}
static void dev12_CreateSampler(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    D12DescSlot *slot = (D12DescSlot *)(uintptr_t)c->r8;
    if (slot && dev) {
        d12_slot_clear(slot);
        slot->type = 6;
        slot->mtl_sampler = dev->default_sampler;
    }
}
static void dev12_CopyDescriptorsSimple(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t n = (uint32_t)c->rdx;
    D12DescSlot *dst = (D12DescSlot *)(uintptr_t)c->r8;
    D12DescSlot *src = (D12DescSlot *)(uintptr_t)c->r9;
    if (dst && src && n) {
        if (dst > src && dst < src + n) {
            for (uint32_t i = n; i > 0; i--) dst[i - 1] = src[i - 1];
        } else {
            for (uint32_t i = 0; i < n; i++) dst[i] = src[i];
        }
    }
}

static D12ResourceObj *d12_create_res_internal(D12DeviceObj *dev, uint32_t heap_type,
                                               uint32_t dim, uint64_t w, uint32_t h,
                                               uint16_t depth, uint16_t mips, uint32_t fmt, uint32_t flags) {
    D12ResourceObj *r = (D12ResourceObj *)calloc(1, sizeof(D12ResourceObj));
    r->base.lpVtbl = g_vt_d12_res; r->base.kind = D12_COM_RESOURCE; r->base.refcount = 1;
    r->dev = dev; r->dim = dim; r->heap_type = heap_type;
    r->width = w ? w : 1; r->height = h ? h : 1;
    r->depth_or_array = depth ? depth : 1;
    r->mip_levels = mips ? mips : 1;
    r->dxgi_fmt = fmt; r->flags = flags;
    if (dim == 1 /* BUFFER */) {
        if (r->width > UINT64_MAX - 255ULL) { free(r); return NULL; }
        NSUInteger sz = (NSUInteger)((r->width + 255ULL) & ~255ULL);
        r->mtl_buf = [dev->mtl_dev newBufferWithLength:sz options:MTLResourceStorageModeShared];
        if (r->mtl_buf) {
            r->gpu_va = (uint64_t)(uintptr_t)[r->mtl_buf contents];
            pthread_mutex_lock(&dev->buf_mu);
            if (dev->nbufs == dev->bufs_cap) {
                size_t ncap = dev->bufs_cap ? dev->bufs_cap * 2 : 64;
                D12ResourceObj **nb = (D12ResourceObj **)realloc(dev->bufs, ncap * sizeof(*nb));
                if (nb) { dev->bufs = nb; dev->bufs_cap = ncap; }
            }
            if (dev->nbufs < dev->bufs_cap) dev->bufs[dev->nbufs++] = r;
            pthread_mutex_unlock(&dev->buf_mu);
        }
    } else {
        r->mtl_fmt = d12_dxgi_to_mtl_fmt(fmt ? fmt : 28);
        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:r->mtl_fmt
                                                                                      width:(NSUInteger)r->width
                                                                                     height:(NSUInteger)r->height
                                                                                  mipmapped:(r->mip_levels > 1)];
        td.mipmapLevelCount = r->mip_levels;
        td.storageMode = MTLStorageModePrivate;
        td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
        if (r->mtl_fmt == MTLPixelFormatDepth32Float || r->mtl_fmt == MTLPixelFormatDepth32Float_Stencil8) {
            td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
        } else if (flags & 4 /* ALLOW_UNORDERED_ACCESS */) {
            td.usage |= MTLTextureUsageShaderWrite;
        }
        r->mtl_tex = [dev->mtl_dev newTextureWithDescriptor:td];
    }
    return r;
}

static void dev12_CreateCommittedResource(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    uint64_t hp_va = c->rdx, desc_va = c->r9, pp_res = win64_arg_i(c, 7);
    if (!dev || !desc_va || !pp_res) { c->rax = D12_E_INVALIDARG; return; }
    uint32_t heap_type = hp_va ? R32(hp_va) : 1;
    uint32_t dim   = R32(desc_va + 0);
    uint64_t w     = R64(desc_va + 16);
    uint32_t h     = R32(desc_va + 24);
    uint16_t depth = R16(desc_va + 28);
    uint16_t mips  = R16(desc_va + 30);
    uint32_t fmt   = R32(desc_va + 32);
    uint32_t flags = R32(desc_va + 48);
    D12ResourceObj *r = d12_create_res_internal(dev, heap_type, dim, w, h, depth, mips, fmt, flags);
    W64(pp_res, (uint64_t)(uintptr_t)r);
    c->rax = D12_S_OK;
}

static void dev12_CreateFence(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t init_val = c->rdx, pp_f = win64_arg_i(c, 4);
    if (!pp_f) { c->rax = D12_E_INVALIDARG; return; }
    D12FenceObj *f = (D12FenceObj *)calloc(1, sizeof(D12FenceObj));
    f->base.lpVtbl = g_vt_d12_fence; f->base.kind = D12_COM_FENCE; f->base.refcount = 1;
    pthread_mutex_init(&f->mu, NULL);
    pthread_cond_init(&f->cv, NULL);
    f->completed = init_val;
    W64(pp_f, (uint64_t)(uintptr_t)f);
    c->rax = D12_S_OK;
}

static void dev12_GetCopyableFootprints(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t desc_va = c->rdx;
    uint32_t num_sub = (uint32_t)c->r9;
    uint64_t base_off = win64_arg_i(c, 4);
    uint64_t layouts_va = win64_arg_i(c, 5);
    uint64_t nrows_va = win64_arg_i(c, 6);
    uint64_t rowsz_va = win64_arg_i(c, 7);
    uint64_t total_va = win64_arg_i(c, 8);
    if (!desc_va) return;
    uint64_t w = R64(desc_va + 16);
    uint32_t h = R32(desc_va + 24);
    uint32_t fmt = R32(desc_va + 32);
    uint32_t bpp = d12_dxgi_bpp(fmt);
    uint64_t row_sz = w * bpp;
    uint32_t pitch = (uint32_t)((row_sz + 255ULL) & ~255ULL);
    uint64_t total = (uint64_t)pitch * h;
    if (layouts_va && num_sub > 0) {
        W64(layouts_va + 0, base_off);
        W32(layouts_va + 8, fmt);
        W32(layouts_va + 12, (uint32_t)w);
        W32(layouts_va + 16, h);
        W32(layouts_va + 20, 1);
        W32(layouts_va + 24, pitch);
    }
    if (nrows_va && num_sub > 0) W32(nrows_va, h);
    if (rowsz_va && num_sub > 0) W64(rowsz_va, row_sz);
    if (total_va) W64(total_va, total);
}

static void dev12_GetResourceAllocationInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ret = c->rdx;
    if (ret) { W64(ret + 0, 65536); W64(ret + 8, 65536); }
    c->rax = ret;
}

static void dev12_GetAdapterLuid(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ret = c->rdx;
    if (ret) { W32(ret + 0, 1); W32(ret + 4, 0); }
    c->rax = ret;
}

/* ---- ID3D12Device2::CreatePipelineState (Mesh Shader / Stream Desc) ---- */
static void dev12_CreatePipelineState(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    uint64_t sdesc_va = c->rdx, pp_pso = c->r9;
    if (!dev || !sdesc_va || !pp_pso) { c->rax = D12_E_INVALIDARG; return; }
    size_t total = (size_t)R64(sdesc_va + 0);
    uint64_t ptr = R64(sdesc_va + 8);
    D12PsoObj *pso = (D12PsoObj *)calloc(1, sizeof(D12PsoObj));
    pso->base.lpVtbl = g_vt_d12_pso; pso->base.kind = D12_COM_PSO; pso->base.refcount = 1;
    pso->dev = dev;
    pso->ms_threads[0] = 32; pso->ms_threads[1] = 1; pso->ms_threads[2] = 1;
    pso->as_threads[0] = 1;  pso->as_threads[1] = 1; pso->as_threads[2] = 1;

    const void *as_bc = NULL, *ms_bc = NULL, *ps_bc = NULL, *cs_bc = NULL;
    size_t as_sz = 0, ms_sz = 0, ps_sz = 0, cs_sz = 0;
    pso->num_rts = 1;
    pso->rtv_fmt[0] = MTLPixelFormatRGBA8Unorm;

    size_t off = 0;
    while (ptr && off + 8 <= total) {
        uint32_t stype = R32(ptr + off);
        off += 8; /* aligned to pointer size */
        switch (stype) {
            case 0: /* ROOT_SIGNATURE (8B) */
                if (off + 8 <= total) pso->root_sig = (D12RootSigObj *)(uintptr_t)R64(ptr + off);
                off += 8;
                break;
            case 1: case 3: case 4: case 5: /* VS/DS/HS/GS (16B) */
                off += 16;
                break;
            case 2: /* PS (16B) */
                if (off + 16 <= total) { ps_bc = (const void *)(uintptr_t)R64(ptr + off); ps_sz = (size_t)R64(ptr + off + 8); }
                off += 16;
                break;
            case 6: /* CS (16B) */
                if (off + 16 <= total) { cs_bc = (const void *)(uintptr_t)R64(ptr + off); cs_sz = (size_t)R64(ptr + off + 8); }
                off += 16;
                break;
            case 24: /* AS (16B) */
                if (off + 16 <= total) { as_bc = (const void *)(uintptr_t)R64(ptr + off); as_sz = (size_t)R64(ptr + off + 8); }
                off += 16;
                break;
            case 25: /* MS (16B) */
                if (off + 16 <= total) { ms_bc = (const void *)(uintptr_t)R64(ptr + off); ms_sz = (size_t)R64(ptr + off + 8); }
                off += 16;
                break;
            case 15: { /* RENDER_TARGET_FORMATS (36B -> align 8 = 40B) */
                if (off + 36 <= total) {
                    uint32_t nrt = R32(ptr + off + 32);
                    if (nrt == 0) nrt = 1;
                    if (nrt > 8) nrt = 8;
                    pso->num_rts = nrt;
                    for (uint32_t k = 0; k < nrt; k++) pso->rtv_fmt[k] = d12_dxgi_to_mtl_fmt(R32(ptr + off + k * 4));
                }
                off += 40;
                break;
            }
            case 16: /* DEPTH_STENCIL_FORMAT (4B -> align 8 = 8B) */
                if (off + 4 <= total) pso->dsv_fmt = d12_dxgi_to_mtl_fmt(R32(ptr + off));
                off += 8;
                break;
            case 17: /* SAMPLE_DESC (8B) */
                off += 8;
                break;
            default:
                off = total; /* stop cleanly on unknown stream subobject */
                break;
        }
    }

    if (ms_bc && ms_sz >= 32) {
        pso->is_mesh_pso = 1;
        uint32_t as_tg[3] = {0, 0, 0}, ms_tg[3] = {0, 0, 0};
        id<MTLFunction> as_fn = as_bc ? d12_try_metal_ir_converter(dev->mtl_dev, as_bc, as_sz, 4, pso->root_sig, NULL, as_tg) : nil;
        id<MTLFunction> ms_fn = d12_try_metal_ir_converter(dev->mtl_dev, ms_bc, ms_sz, 3, pso->root_sig, &pso->vs_ir, ms_tg);
        if (as_tg[0]) { pso->as_threads[0] = as_tg[0]; pso->as_threads[1] = as_tg[1]; pso->as_threads[2] = as_tg[2]; }
        if (ms_tg[0]) { pso->ms_threads[0] = ms_tg[0]; pso->ms_threads[1] = ms_tg[1]; pso->ms_threads[2] = ms_tg[2]; }
        DxbcTranslated ps_info; memset(&ps_info, 0, sizeof(ps_info));
        id<MTLFunction> ps_fn = ps_bc ? d12_compile_shader(dev->mtl_dev, ps_bc, ps_sz, 1, pso->root_sig, &ps_info, &pso->ps_ir) : nil;
        if (ms_fn) {
            MTLMeshRenderPipelineDescriptor *mpd = [[MTLMeshRenderPipelineDescriptor alloc] init];
            mpd.objectFunction = as_fn;
            mpd.meshFunction = ms_fn;
            mpd.fragmentFunction = ps_fn;
            for (uint32_t k = 0; k < pso->num_rts; k++) mpd.colorAttachments[k].pixelFormat = pso->rtv_fmt[k];
            if (pso->dsv_fmt) mpd.depthAttachmentPixelFormat = pso->dsv_fmt;
            NSError *err = nil;
            pso->mtl_pso = [dev->mtl_dev newRenderPipelineStateWithMeshDescriptor:mpd options:MTLPipelineOptionNone reflection:nil error:&err];
            if (!pso->mtl_pso && getenv("ELF64_D3D12_TRACE")) {
                fprintf(stderr, "[d3d12] Mesh PSO error: %s\n", [[err localizedDescription] UTF8String]);
            }
            D12_RELEASE(mpd);
        }
        free(ps_info.msl_source);
    } else if (cs_bc && cs_sz >= 32) {
        DxbcTranslated cs_info; memset(&cs_info, 0, sizeof(cs_info));
        id<MTLFunction> cs_fn = d12_compile_shader(dev->mtl_dev, cs_bc, cs_sz, 2, pso->root_sig, &cs_info, &pso->cs_ir);
        if (cs_info.cs_threads[0]) {
            pso->cs_threads[0] = cs_info.cs_threads[0];
            pso->cs_threads[1] = cs_info.cs_threads[1];
            pso->cs_threads[2] = cs_info.cs_threads[2];
        }
        if (cs_fn) {
            NSError *err = nil;
            pso->mtl_cpso = [dev->mtl_dev newComputePipelineStateWithFunction:cs_fn error:&err];
        }
        free(cs_info.msl_source);
    }
    W64(pp_pso, (uint64_t)(uintptr_t)pso);
    c->rax = D12_S_OK;
}

/* ---- ID3D12StateObject & ID3D12StateObjectProperties (DXR) ---- */
static void d12_utf16_to_ascii(uint64_t wptr, char *out, size_t cap) {
    size_t i = 0;
    if (wptr && cap > 1) {
        while (i + 1 < cap) {
            uint16_t ch = R16(wptr + i * 2);
            if (!ch) break;
            out[i++] = (ch < 128) ? (char)ch : '?';
        }
    }
    if (cap) out[i] = '\0';
}

static uint8_t *d12_stateobj_find_or_add_export(D12StateObj *so, const char *name) {
    if (!so || !name || !name[0]) return NULL;
    for (uint32_t i = 0; i < so->num_exports; i++) {
        if (strcmp(so->exports[i].name, name) == 0) return so->exports[i].ident;
    }
    if (so->num_exports >= 32) return so->exports[0].ident;
    D12ShaderIdEntry *e = &so->exports[so->num_exports];
    snprintf(e->name, sizeof(e->name), "%s", name);
    memset(e->ident, 0, sizeof(e->ident));
    uint32_t tag = 0x52544944U; /* 'RTID' */
    uint32_t idx = so->num_exports + 1;
    memcpy(e->ident + 0, &tag, 4);
    memcpy(e->ident + 4, &idx, 4);
    strncpy((char *)(e->ident + 8), name, 23);
    so->num_exports++;
    return e->ident;
}

static void stateobj_QueryInterface(CPU64 *c, void *ud) {
    (void)ud;
    D12StateObj *so = (D12StateObj *)(uintptr_t)c->rcx;
    uint64_t riid = c->rdx, ppv = c->r8;
    if (!so || !ppv) { c->rax = D12_E_INVALIDARG; return; }
    /* IID_ID3D12StateObjectProperties: de5fa827-9bf9-4f26-89ff-d7f56fde3860 */
    if (riid && R32(riid) == 0xde5fa827U) {
        D12StateObj *props = (D12StateObj *)calloc(1, sizeof(D12StateObj));
        props->base.lpVtbl = g_vt_d12_soprops;
        props->base.kind = D12_COM_STATEOBJ;
        props->base.refcount = 1;
        props->dev = so->dev;
        props->type = so->type;
        props->stack_size = so->stack_size;
        props->num_exports = so->num_exports;
        memcpy(props->exports, so->exports, sizeof(props->exports));
        props->raygen_cpso = so->raygen_cpso ? D12_RETAIN(so->raygen_cpso) : nil;
        props->rg_ir = so->rg_ir;
        W64(ppv, (uint64_t)(uintptr_t)props);
        c->rax = D12_S_OK;
        return;
    }
    so->base.refcount++;
    W64(ppv, (uint64_t)(uintptr_t)so);
    c->rax = D12_S_OK;
}

static void soprops_GetShaderIdentifier(CPU64 *c, void *ud) {
    (void)ud;
    D12StateObj *so = (D12StateObj *)(uintptr_t)c->rcx;
    char name[64];
    d12_utf16_to_ascii(c->rdx, name, sizeof(name));
    uint8_t *id = d12_stateobj_find_or_add_export(so, name);
    c->rax = (uint64_t)(uintptr_t)id;
}
static void soprops_GetShaderStackSize(CPU64 *c, void *ud)   { (void)ud; (void)c; c->rax = 256; }
static void soprops_GetPipelineStackSize(CPU64 *c, void *ud) {
    (void)ud;
    D12StateObj *so = (D12StateObj *)(uintptr_t)c->rcx;
    c->rax = so ? so->stack_size : 1024;
}
static void soprops_SetPipelineStackSize(CPU64 *c, void *ud) {
    (void)ud;
    D12StateObj *so = (D12StateObj *)(uintptr_t)c->rcx;
    if (so) so->stack_size = c->rdx;
}

static void dev12_CreateStateObject(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    uint64_t desc_va = c->rdx, pp_so = c->r9;
    if (!dev || !desc_va || !pp_so) { c->rax = D12_E_INVALIDARG; return; }
    D12StateObj *so = (D12StateObj *)calloc(1, sizeof(D12StateObj));
    so->base.lpVtbl = g_vt_d12_stateobj; so->base.kind = D12_COM_STATEOBJ; so->base.refcount = 1;
    so->dev = dev;
    so->type = R32(desc_va + 0);
    so->stack_size = 1024;
    uint32_t nsub = R32(desc_va + 4);
    uint64_t subs = R64(desc_va + 8);
    for (uint32_t i = 0; i < nsub && subs; i++) {
        uint64_t se = subs + (uint64_t)i * 16ULL;
        uint32_t stype = R32(se + 0);
        uint64_t sptr  = R64(se + 8);
        if (!sptr) continue;
        if (stype == 5 /* DXIL_LIBRARY */) {
            uint32_t nexp = R32(sptr + 16);
            uint64_t exps = R64(sptr + 24);
            for (uint32_t k = 0; k < nexp && exps; k++) {
                char nm[64];
                d12_utf16_to_ascii(R64(exps + (uint64_t)k * 24ULL), nm, sizeof(nm));
                d12_stateobj_find_or_add_export(so, nm);
            }
        } else if (stype == 11 /* HIT_GROUP */) {
            char nm[64];
            d12_utf16_to_ascii(R64(sptr + 0), nm, sizeof(nm));
            d12_stateobj_find_or_add_export(so, nm);
        }
    }
    W64(pp_so, (uint64_t)(uintptr_t)so);
    c->rax = D12_S_OK;
}

static void dev12_GetRTASPrebuildInfo(CPU64 *c, void *ud) {
    (void)ud;
    D12DeviceObj *dev = (D12DeviceObj *)(uintptr_t)c->rcx;
    uint64_t in_va = c->rdx, out_va = c->r8;
    if (!dev || !in_va || !out_va) return;
    uint32_t type = R32(in_va + 0); /* 0=TLAS, 1=BLAS */
    uint32_t num_descs = R32(in_va + 8);
    uint32_t layout = R32(in_va + 12);
    uint64_t p_descs = R64(in_va + 16);
    uint64_t res_sz = 65536, scratch_sz = 65536, update_sz = 16384;
    if ([dev->mtl_dev supportsRaytracing]) {
        if (type == 1 /* BLAS */) {
            MTLAccelerationStructureTriangleGeometryDescriptor *gd = [MTLAccelerationStructureTriangleGeometryDescriptor descriptor];
            uint32_t tris = 1;
            if (num_descs > 0 && p_descs) {
                uint64_t g0 = (layout == 1) ? R64(p_descs) : p_descs;
                if (g0 && R32(g0 + 0) == 0) {
                    uint32_t ic = R32(g0 + 24), vc = R32(g0 + 28);
                    tris = ic ? (ic / 3) : (vc / 3);
                    if (tris == 0) tris = 1;
                }
            }
            gd.triangleCount = tris;
            MTLPrimitiveAccelerationStructureDescriptor *ad = [MTLPrimitiveAccelerationStructureDescriptor descriptor];
            ad.geometryDescriptors = @[ gd ];
            MTLAccelerationStructureSizes sz = [dev->mtl_dev accelerationStructureSizesWithDescriptor:ad];
            res_sz     = (sz.accelerationStructureSize + 255ULL) & ~255ULL;
            scratch_sz = (sz.buildScratchBufferSize + 255ULL) & ~255ULL;
            update_sz  = (sz.refitScratchBufferSize + 255ULL) & ~255ULL;
        } else {
            MTLInstanceAccelerationStructureDescriptor *ad = [MTLInstanceAccelerationStructureDescriptor descriptor];
            ad.instanceCount = num_descs ? num_descs : 1;
            MTLAccelerationStructureSizes sz = [dev->mtl_dev accelerationStructureSizesWithDescriptor:ad];
            res_sz     = (sz.accelerationStructureSize + 255ULL) & ~255ULL;
            scratch_sz = (sz.buildScratchBufferSize + 255ULL) & ~255ULL;
            update_sz  = (sz.refitScratchBufferSize + 255ULL) & ~255ULL;
        }
    }
    if (res_sz < 256) res_sz = 256;
    if (scratch_sz < 256) scratch_sz = 256;
    if (update_sz < 256) update_sz = 256;
    W64(out_va + 0, res_sz);
    W64(out_va + 8, scratch_sz);
    W64(out_va + 16, update_sz);
}

/* ---- D3D12 IDXGISwapChain3 ---- */
static id<MTLRenderPipelineState> g_d12_blit_pso = nil;
static id<MTLSamplerState>        g_d12_blit_smp = nil;
static MTLPixelFormat             g_d12_blit_fmt = MTLPixelFormatInvalid;

static id<MTLRenderPipelineState> d12_get_present_blit_pso(id<MTLDevice> dev, MTLPixelFormat dst_fmt) {
    if (g_d12_blit_pso && g_d12_blit_fmt == dst_fmt) return g_d12_blit_pso;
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
    g_d12_blit_pso = [dev newRenderPipelineStateWithDescriptor:d error:&err];
    g_d12_blit_fmt = dst_fmt;
    if (!g_d12_blit_smp) {
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        sd.minFilter = MTLSamplerMinMagFilterLinear;
        sd.magFilter = MTLSamplerMinMagFilterLinear;
        g_d12_blit_smp = [dev newSamplerStateWithDescriptor:sd];
    }
    return g_d12_blit_pso;
}

static void d12_sc_Present(CPU64 *c, void *ud) {
    (void)ud;
    D12SwapChainObj *sc = (D12SwapChainObj *)(uintptr_t)c->rcx;
    if (!sc) { c->rax = D12_E_INVALIDARG; return; }
    D12ResourceObj *bb = sc->buffers[sc->cur_idx];
    if (sc->metal_layer && bb && bb->mtl_tex && sc->queue && sc->queue->mtl_queue) {
        @autoreleasepool {
            id<CAMetalDrawable> drw = [sc->metal_layer nextDrawable];
            if (drw) {
                id<MTLCommandBuffer> cb = [sc->queue->mtl_queue commandBuffer];
                if (bb->mtl_tex.pixelFormat == drw.texture.pixelFormat &&
                    bb->mtl_tex.width == drw.texture.width &&
                    bb->mtl_tex.height == drw.texture.height) {
                    id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
                    [blit copyFromTexture:bb->mtl_tex sourceSlice:0 sourceLevel:0
                             sourceOrigin:MTLOriginMake(0, 0, 0)
                               sourceSize:MTLSizeMake(bb->mtl_tex.width, bb->mtl_tex.height, 1)
                                toTexture:drw.texture destinationSlice:0 destinationLevel:0
                        destinationOrigin:MTLOriginMake(0, 0, 0)];
                    [blit endEncoding];
                } else {
                    id<MTLRenderPipelineState> bpso = d12_get_present_blit_pso(sc->queue->dev->mtl_dev, drw.texture.pixelFormat);
                    if (bpso) {
                        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                        rpd.colorAttachments[0].texture = drw.texture;
                        rpd.colorAttachments[0].loadAction = MTLLoadActionDontCare;
                        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
                        id<MTLRenderCommandEncoder> renc = [cb renderCommandEncoderWithDescriptor:rpd];
                        [renc setRenderPipelineState:bpso];
                        [renc setFragmentTexture:bb->mtl_tex atIndex:0];
                        [renc setFragmentSamplerState:g_d12_blit_smp atIndex:0];
                        [renc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
                        [renc endEncoding];
                    }
                }
                [cb presentDrawable:drw];
                [cb commit];
            }
        }
    }
    sc->cur_idx = (sc->cur_idx + 1) % (sc->buf_count ? sc->buf_count : 2);
    c->rax = D12_S_OK;
}
static void d12_sc_GetBuffer(CPU64 *c, void *ud) {
    (void)ud;
    D12SwapChainObj *sc = (D12SwapChainObj *)(uintptr_t)c->rcx;
    uint32_t idx = (uint32_t)c->rdx;
    uint64_t pp_res = c->r9;
    if (!sc || !pp_res || idx >= sc->buf_count) { c->rax = D12_E_INVALIDARG; return; }
    sc->buffers[idx]->base.refcount++;
    W64(pp_res, (uint64_t)(uintptr_t)sc->buffers[idx]);
    c->rax = D12_S_OK;
}
static void d12_sc_GetCurrentBackBufferIndex(CPU64 *c, void *ud) {
    (void)ud;
    D12SwapChainObj *sc = (D12SwapChainObj *)(uintptr_t)c->rcx;
    c->rax = sc ? (uint64_t)sc->cur_idx : 0;
}
static void d12_sc_ResizeBuffers(CPU64 *c, void *ud) {
    (void)ud;
    D12SwapChainObj *sc = (D12SwapChainObj *)(uintptr_t)c->rcx;
    uint32_t w = (uint32_t)c->r8, h = (uint32_t)c->r9;
    if (sc && w && h) {
        sc->width = w; sc->height = h;
        for (uint32_t i = 0; i < sc->buf_count; i++) {
            sc->buffers[i] = d12_create_res_internal(sc->queue->dev, 1, 3, w, h, 1, 1, sc->dxgi_fmt, 1);
        }
        if (sc->metal_layer) sc->metal_layer.drawableSize = CGSizeMake(w, h);
    }
    c->rax = D12_S_OK;
}

/* ---- Vtable init ---- */
static void init_d3d12_vtables(void) {
    if (g_d12_vt_ready) return;
    uint64_t t_qi   = rt_alloc_dynamic_thunk("D3D12::QueryInterface", d12_QueryInterface, NULL);
    uint64_t t_add  = rt_alloc_dynamic_thunk("D3D12::AddRef", d12_AddRef, NULL);
    uint64_t t_rel  = rt_alloc_dynamic_thunk("D3D12::Release", d12_Release, NULL);
    uint64_t t_ok   = rt_alloc_dynamic_thunk("D3D12::StubOK", d12_stub_ok, NULL);
    uint64_t t_void = rt_alloc_dynamic_thunk("D3D12::StubVoid", d12_stub_void, NULL);

    #define INIT_VT(vt, def) do { \
        for (size_t _i = 0; _i < sizeof(vt)/sizeof((vt)[0]); _i++) (vt)[_i] = (def); \
        (vt)[0] = t_qi; (vt)[1] = t_add; (vt)[2] = t_rel; \
    } while(0)

    INIT_VT(g_vt_d12_dev, t_ok);
    INIT_VT(g_vt_d12_queue, t_ok);
    INIT_VT(g_vt_d12_alloc, t_ok);
    INIT_VT(g_vt_d12_cmdlist, t_void);
    INIT_VT(g_vt_d12_pso, t_ok);
    INIT_VT(g_vt_d12_rootsig, t_ok);
    INIT_VT(g_vt_d12_descheap, t_ok);
    INIT_VT(g_vt_d12_res, t_ok);
    INIT_VT(g_vt_d12_fence, t_ok);
    INIT_VT(g_vt_d12_blob, t_ok);
    INIT_VT(g_vt_d12_debug, t_void);
    INIT_VT(g_vt_d12_sc3, t_ok);
    INIT_VT(g_vt_d12_stateobj, t_ok);
    INIT_VT(g_vt_d12_soprops, t_ok);
    #undef INIT_VT

    g_vt_d12_stateobj[0] = rt_alloc_dynamic_thunk("ID3D12StateObject::QueryInterface", stateobj_QueryInterface, NULL);
    g_vt_d12_soprops[3]  = rt_alloc_dynamic_thunk("ID3D12StateObjectProperties::GetShaderIdentifier", soprops_GetShaderIdentifier, NULL);
    g_vt_d12_soprops[4]  = rt_alloc_dynamic_thunk("ID3D12StateObjectProperties::GetShaderStackSize", soprops_GetShaderStackSize, NULL);
    g_vt_d12_soprops[5]  = rt_alloc_dynamic_thunk("ID3D12StateObjectProperties::GetPipelineStackSize", soprops_GetPipelineStackSize, NULL);
    g_vt_d12_soprops[6]  = rt_alloc_dynamic_thunk("ID3D12StateObjectProperties::SetPipelineStackSize", soprops_SetPipelineStackSize, NULL);

    /* ID3DBlob */
    g_vt_d12_blob[3] = rt_alloc_dynamic_thunk("ID3DBlob::GetBufferPointer", blob_GetBufferPointer, NULL);
    g_vt_d12_blob[4] = rt_alloc_dynamic_thunk("ID3DBlob::GetBufferSize", blob_GetBufferSize, NULL);

    /* ID3D12Device */
    g_vt_d12_dev[7]  = rt_alloc_dynamic_thunk("ID3D12Device::GetNodeCount", dev12_GetNodeCount, NULL);
    g_vt_d12_dev[8]  = rt_alloc_dynamic_thunk("ID3D12Device::CreateCommandQueue", dev12_CreateCommandQueue, NULL);
    g_vt_d12_dev[9]  = rt_alloc_dynamic_thunk("ID3D12Device::CreateCommandAllocator", dev12_CreateCommandAllocator, NULL);
    g_vt_d12_dev[10] = rt_alloc_dynamic_thunk("ID3D12Device::CreateGraphicsPipelineState", dev12_CreateGraphicsPipelineState, NULL);
    g_vt_d12_dev[11] = rt_alloc_dynamic_thunk("ID3D12Device::CreateComputePipelineState", dev12_CreateComputePipelineState, NULL);
    g_vt_d12_dev[12] = rt_alloc_dynamic_thunk("ID3D12Device::CreateCommandList", dev12_CreateCommandList, NULL);
    g_vt_d12_dev[13] = rt_alloc_dynamic_thunk("ID3D12Device::CheckFeatureSupport", dev12_CheckFeatureSupport, NULL);
    g_vt_d12_dev[14] = rt_alloc_dynamic_thunk("ID3D12Device::CreateDescriptorHeap", dev12_CreateDescriptorHeap, NULL);
    g_vt_d12_dev[15] = rt_alloc_dynamic_thunk("ID3D12Device::GetDescriptorHandleIncrementSize", dev12_GetDescriptorHandleIncrementSize, NULL);
    g_vt_d12_dev[16] = rt_alloc_dynamic_thunk("ID3D12Device::CreateRootSignature", dev12_CreateRootSignature, NULL);
    g_vt_d12_dev[17] = rt_alloc_dynamic_thunk("ID3D12Device::CreateConstantBufferView", dev12_CreateCBV, NULL);
    g_vt_d12_dev[18] = rt_alloc_dynamic_thunk("ID3D12Device::CreateShaderResourceView", dev12_CreateSRV, NULL);
    g_vt_d12_dev[19] = rt_alloc_dynamic_thunk("ID3D12Device::CreateUnorderedAccessView", dev12_CreateUAV, NULL);
    g_vt_d12_dev[20] = rt_alloc_dynamic_thunk("ID3D12Device::CreateRenderTargetView", dev12_CreateRTV, NULL);
    g_vt_d12_dev[21] = rt_alloc_dynamic_thunk("ID3D12Device::CreateDepthStencilView", dev12_CreateDSV, NULL);
    g_vt_d12_dev[22] = rt_alloc_dynamic_thunk("ID3D12Device::CreateSampler", dev12_CreateSampler, NULL);
    g_vt_d12_dev[24] = rt_alloc_dynamic_thunk("ID3D12Device::CopyDescriptorsSimple", dev12_CopyDescriptorsSimple, NULL);
    g_vt_d12_dev[25] = rt_alloc_dynamic_thunk("ID3D12Device::GetResourceAllocationInfo", dev12_GetResourceAllocationInfo, NULL);
    g_vt_d12_dev[27] = rt_alloc_dynamic_thunk("ID3D12Device::CreateCommittedResource", dev12_CreateCommittedResource, NULL);
    g_vt_d12_dev[36] = rt_alloc_dynamic_thunk("ID3D12Device::CreateFence", dev12_CreateFence, NULL);
    g_vt_d12_dev[38] = rt_alloc_dynamic_thunk("ID3D12Device::GetCopyableFootprints", dev12_GetCopyableFootprints, NULL);
    g_vt_d12_dev[43] = rt_alloc_dynamic_thunk("ID3D12Device::GetAdapterLuid", dev12_GetAdapterLuid, NULL);
    g_vt_d12_dev[47] = rt_alloc_dynamic_thunk("ID3D12Device2::CreatePipelineState", dev12_CreatePipelineState, NULL);
    g_vt_d12_dev[62] = rt_alloc_dynamic_thunk("ID3D12Device5::CreateStateObject", dev12_CreateStateObject, NULL);
    g_vt_d12_dev[63] = rt_alloc_dynamic_thunk("ID3D12Device5::GetRaytracingAccelerationStructurePrebuildInfo", dev12_GetRTASPrebuildInfo, NULL);

    /* ID3D12CommandQueue */
    g_vt_d12_queue[10] = rt_alloc_dynamic_thunk("ID3D12CommandQueue::ExecuteCommandLists", queue_ExecuteCommandLists, NULL);
    g_vt_d12_queue[14] = rt_alloc_dynamic_thunk("ID3D12CommandQueue::Signal", queue_Signal, NULL);
    g_vt_d12_queue[16] = rt_alloc_dynamic_thunk("ID3D12CommandQueue::GetTimestampFrequency", queue_GetTimestampFrequency, NULL);
    g_vt_d12_queue[18] = rt_alloc_dynamic_thunk("ID3D12CommandQueue::GetDesc", queue_GetDesc, NULL);

    /* ID3D12CommandAllocator */
    g_vt_d12_alloc[8] = rt_alloc_dynamic_thunk("ID3D12CommandAllocator::Reset", alloc_Reset, NULL);

    /* ID3D12DescriptorHeap */
    g_vt_d12_descheap[8]  = rt_alloc_dynamic_thunk("ID3D12DescriptorHeap::GetDesc", heap_GetDesc, NULL);
    g_vt_d12_descheap[9]  = rt_alloc_dynamic_thunk("ID3D12DescriptorHeap::GetCPUDescriptorHandleForHeapStart", heap_GetHandleStart, NULL);
    g_vt_d12_descheap[10] = rt_alloc_dynamic_thunk("ID3D12DescriptorHeap::GetGPUDescriptorHandleForHeapStart", heap_GetHandleStart, NULL);

    /* ID3D12Resource */
    g_vt_d12_res[8]  = rt_alloc_dynamic_thunk("ID3D12Resource::Map", res_Map, NULL);
    g_vt_d12_res[9]  = rt_alloc_dynamic_thunk("ID3D12Resource::Unmap", res_Unmap, NULL);
    g_vt_d12_res[10] = rt_alloc_dynamic_thunk("ID3D12Resource::GetDesc", res_GetDesc, NULL);
    g_vt_d12_res[11] = rt_alloc_dynamic_thunk("ID3D12Resource::GetGPUVirtualAddress", res_GetGPUVirtualAddress, NULL);

    /* ID3D12Fence */
    g_vt_d12_fence[8]  = rt_alloc_dynamic_thunk("ID3D12Fence::GetCompletedValue", fence_GetCompletedValue, NULL);
    g_vt_d12_fence[9]  = rt_alloc_dynamic_thunk("ID3D12Fence::SetEventOnCompletion", fence_SetEventOnCompletion, NULL);
    g_vt_d12_fence[10] = rt_alloc_dynamic_thunk("ID3D12Fence::Signal", fence_Signal, NULL);

    /* ID3D12GraphicsCommandList */
    g_vt_d12_cmdlist[9]  = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::Close", cl_Close, NULL);
    g_vt_d12_cmdlist[10] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::Reset", cl_Reset, NULL);
    g_vt_d12_cmdlist[12] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::DrawInstanced", cl_DrawInstanced, NULL);
    g_vt_d12_cmdlist[13] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::DrawIndexedInstanced", cl_DrawIndexedInstanced, NULL);
    g_vt_d12_cmdlist[14] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::Dispatch", cl_Dispatch, NULL);
    g_vt_d12_cmdlist[15] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::CopyBufferRegion", cl_CopyBufferRegion, NULL);
    g_vt_d12_cmdlist[16] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::CopyTextureRegion", cl_CopyTextureRegion, NULL);
    g_vt_d12_cmdlist[17] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::CopyResource", cl_CopyResource, NULL);
    g_vt_d12_cmdlist[20] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::IASetPrimitiveTopology", cl_IASetPrimitiveTopology, NULL);
    g_vt_d12_cmdlist[21] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::RSSetViewports", cl_RSSetViewports, NULL);
    g_vt_d12_cmdlist[22] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::RSSetScissorRects", cl_RSSetScissorRects, NULL);
    g_vt_d12_cmdlist[25] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetPipelineState", cl_SetPipelineState, NULL);
    g_vt_d12_cmdlist[29] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetComputeRootSignature", cl_SetComputeRootSignature, NULL);
    g_vt_d12_cmdlist[30] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetGraphicsRootSignature", cl_SetGraphicsRootSignature, NULL);
    g_vt_d12_cmdlist[31] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetComputeRootDescriptorTable", cl_SetComputeRootDescriptorTable, NULL);
    g_vt_d12_cmdlist[32] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetGraphicsRootDescriptorTable", cl_SetGraphicsRootDescriptorTable, NULL);
    g_vt_d12_cmdlist[33] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetComputeRoot32BitConstant", cl_SetComputeRoot32BitConstant, NULL);
    g_vt_d12_cmdlist[34] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetGraphicsRoot32BitConstant", cl_SetGraphicsRoot32BitConstant, NULL);
    g_vt_d12_cmdlist[35] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetComputeRoot32BitConstants", cl_SetComputeRoot32BitConstants, NULL);
    g_vt_d12_cmdlist[36] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetGraphicsRoot32BitConstants", cl_SetGraphicsRoot32BitConstants, NULL);
    g_vt_d12_cmdlist[37] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetComputeRootConstantBufferView", cl_SetComputeRootCBV, NULL);
    g_vt_d12_cmdlist[38] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetGraphicsRootConstantBufferView", cl_SetGraphicsRootConstantBufferView, NULL);
    g_vt_d12_cmdlist[39] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetComputeRootShaderResourceView", cl_SetComputeRootSRV, NULL);
    g_vt_d12_cmdlist[41] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::SetComputeRootUnorderedAccessView", cl_SetComputeRootUAV, NULL);
    g_vt_d12_cmdlist[43] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::IASetIndexBuffer", cl_IASetIndexBuffer, NULL);
    g_vt_d12_cmdlist[44] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::IASetVertexBuffers", cl_IASetVertexBuffers, NULL);
    g_vt_d12_cmdlist[46] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::OMSetRenderTargets", cl_OMSetRenderTargets, NULL);
    g_vt_d12_cmdlist[47] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::ClearDepthStencilView", cl_ClearDepthStencilView, NULL);
    g_vt_d12_cmdlist[48] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList::ClearRenderTargetView", cl_ClearRenderTargetView, NULL);
    g_vt_d12_cmdlist[72] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList4::BuildRaytracingAccelerationStructure", cl_BuildRaytracingAccelerationStructure, NULL);
    g_vt_d12_cmdlist[75] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList4::SetPipelineState1", cl_SetPipelineState1, NULL);
    g_vt_d12_cmdlist[76] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList4::DispatchRays", cl_DispatchRays, NULL);
    g_vt_d12_cmdlist[79] = rt_alloc_dynamic_thunk("ID3D12GraphicsCommandList6::DispatchMesh", cl_DispatchMesh, NULL);

    /* IDXGISwapChain3 for D3D12 */
    g_vt_d12_sc3[8]  = rt_alloc_dynamic_thunk("D3D12SwapChain::Present", d12_sc_Present, NULL);
    g_vt_d12_sc3[9]  = rt_alloc_dynamic_thunk("D3D12SwapChain::GetBuffer", d12_sc_GetBuffer, NULL);
    g_vt_d12_sc3[13] = rt_alloc_dynamic_thunk("D3D12SwapChain::ResizeBuffers", d12_sc_ResizeBuffers, NULL);
    g_vt_d12_sc3[36] = rt_alloc_dynamic_thunk("D3D12SwapChain::GetCurrentBackBufferIndex", d12_sc_GetCurrentBackBufferIndex, NULL);

    g_d12_vt_ready = 1;
}

/* Hook called from d3d11_metal.m DXGI factory if pDevice is a D3D12CommandQueueObj */
int d3d12_try_create_swapchain(uint64_t p_dev, uint64_t hwnd, uint32_t w, uint32_t h,
                               uint32_t fmt, uint32_t buf_cnt, uint64_t pp_sc) {
    if (!p_dev || !pp_sc) return 0;
    D12ComBase *cb = (D12ComBase *)(uintptr_t)p_dev;
    if (cb->magic != D12_MAGIC_QUEUE || cb->kind != D12_COM_QUEUE) return 0;
    init_d3d12_vtables();
    D12CommandQueueObj *q = (D12CommandQueueObj *)cb;
    D12SwapChainObj *sc = (D12SwapChainObj *)calloc(1, sizeof(D12SwapChainObj));
    sc->base.lpVtbl = g_vt_d12_sc3; sc->base.kind = D12_COM_SWAPCHAIN3; sc->base.refcount = 1;
    sc->queue = q;
    sc->width = w ? w : 1280; sc->height = h ? h : 720;
    sc->dxgi_fmt = fmt ? fmt : 28;
    sc->buf_count = (buf_cnt >= 2 && buf_cnt <= 4) ? buf_cnt : 2;
    for (uint32_t i = 0; i < sc->buf_count; i++) {
        sc->buffers[i] = d12_create_res_internal(q->dev, 1, 3, sc->width, sc->height, 1, 1, sc->dxgi_fmt, 1);
    }
    SDL_Window *win = win32_hwnd_to_sdl(hwnd);
    if (win) {
        sc->sdl_win = win;
        sc->metal_view = SDL_Metal_CreateView(win);
        if (sc->metal_view) {
            sc->metal_layer = (__bridge CAMetalLayer *)SDL_Metal_GetLayer(sc->metal_view);
            sc->metal_layer.device = q->dev->mtl_dev;
            sc->metal_layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
            sc->metal_layer.drawableSize = CGSizeMake(sc->width, sc->height);
        }
    }
    W64(pp_sc, (uint64_t)(uintptr_t)sc);
    return 1;
}

/* ---- Top-level d3d12.dll exports ---- */
static void w_D3D12CreateDevice(CPU64 *c, void *ud) {
    (void)ud;
    if (getenv("ELF64_DISABLE_D3D12")) { c->rax = D12_E_NOIF; return; }
    init_d3d12_vtables();
    uint64_t pp_dev = c->r9;
    id<MTLDevice> mdev = MTLCreateSystemDefaultDevice();
    if (!mdev) { c->rax = D12_E_FAIL; return; }
    if (!pp_dev) { c->rax = D12_S_OK; return; } /* D3D12CreateDevice(..., NULL) queries support */
    D12DeviceObj *dev = (D12DeviceObj *)calloc(1, sizeof(D12DeviceObj));
    dev->base.lpVtbl = g_vt_d12_dev; dev->base.kind = D12_COM_DEVICE; dev->base.refcount = 1;
    dev->mtl_dev = mdev;
    dev->default_queue = [mdev newCommandQueue];
    MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
    sd.minFilter = MTLSamplerMinMagFilterLinear; sd.magFilter = MTLSamplerMinMagFilterLinear;
    dev->default_sampler = [mdev newSamplerStateWithDescriptor:sd];
    MTLDepthStencilDescriptor *dd = [[MTLDepthStencilDescriptor alloc] init];
    dd.depthCompareFunction = MTLCompareFunctionLess; dd.depthWriteEnabled = YES;
    dev->default_dss = [mdev newDepthStencilStateWithDescriptor:dd];
    pthread_mutex_init(&dev->buf_mu, NULL);
    W64(pp_dev, (uint64_t)(uintptr_t)dev);
    c->rax = D12_S_OK;
}

static void w_D3D12GetDebugInterface(CPU64 *c, void *ud) {
    (void)ud;
    init_d3d12_vtables();
    uint64_t pp_dbg = c->rdx;
    if (!pp_dbg) { c->rax = D12_E_INVALIDARG; return; }
    D12ComBase *dbg = (D12ComBase *)calloc(1, sizeof(D12ComBase));
    dbg->lpVtbl = g_vt_d12_debug; dbg->kind = D12_COM_DEBUG; dbg->refcount = 1;
    W64(pp_dbg, (uint64_t)(uintptr_t)dbg);
    c->rax = D12_S_OK;
}

static D12BlobObj *serialize_rs_desc1(uint64_t desc_va) {
    D12RootParam params[32];
    memset(params, 0, sizeof(params));
    uint32_t np = 0;
    if (desc_va) {
        np = R32(desc_va + 0);
        uint64_t p_va = R64(desc_va + 8);
        if (np > 32) np = 32;
        for (uint32_t i = 0; i < np && p_va; i++) {
            /* D3D12_ROOT_PARAMETER (32B on Win64): Type(4), pad(4), union(16), ShaderVisibility(4), pad(4) */
            uint64_t pe = p_va + (uint64_t)i * 32ULL;
            params[i].param_type = R32(pe + 0);
            if (params[i].param_type == 0 /* DESC_TABLE */) {
                uint32_t nr = R32(pe + 8);
                uint64_t rng = R64(pe + 16);
                if (nr > 0 && rng) {
                    params[i].range_type = R32(rng + 0);
                    params[i].shader_reg = R32(rng + 8);
                    params[i].reg_space  = R32(rng + 12);
                }
            } else if (params[i].param_type == 1 /* 32BIT_CONST */) {
                params[i].shader_reg = R32(pe + 8);
                params[i].reg_space  = R32(pe + 12);
                params[i].num_32bit  = R32(pe + 16);
            } else { /* CBV / SRV / UAV */
                params[i].shader_reg = R32(pe + 8);
                params[i].reg_space  = R32(pe + 12);
            }
        }
    }
    D12BlobObj *blob = (D12BlobObj *)calloc(1, sizeof(D12BlobObj));
    blob->base.lpVtbl = g_vt_d12_blob; blob->base.kind = D12_COM_BLOB; blob->base.refcount = 1;
    blob->size = 8 + (size_t)np * sizeof(D12RootParam);
    blob->data = (uint8_t *)calloc(1, blob->size);
    uint32_t magic = 0x52533132U; /* 'RS12' */
    memcpy(blob->data + 0, &magic, 4);
    memcpy(blob->data + 4, &np, 4);
    if (np) memcpy(blob->data + 8, params, (size_t)np * sizeof(D12RootParam));
    return blob;
}

static void w_D3D12SerializeRootSignature(CPU64 *c, void *ud) {
    (void)ud;
    init_d3d12_vtables();
    uint64_t desc_va = c->rcx, pp_blob = c->r8, pp_err = c->r9;
    if (pp_err) W64(pp_err, 0);
    if (!pp_blob) { c->rax = D12_E_INVALIDARG; return; }
    D12BlobObj *blob = serialize_rs_desc1(desc_va);
    W64(pp_blob, (uint64_t)(uintptr_t)blob);
    c->rax = D12_S_OK;
}

static void w_D3D12SerializeVersionedRootSignature(CPU64 *c, void *ud) {
    (void)ud;
    init_d3d12_vtables();
    uint64_t vdesc_va = c->rcx, pp_blob = c->rdx, pp_err = c->r8;
    if (pp_err) W64(pp_err, 0);
    if (!pp_blob) { c->rax = D12_E_INVALIDARG; return; }
    /* D3D12_VERSIONED_ROOT_SIGNATURE_DESC: Version(4), pad(4), Desc_1_0 / Desc_1_1 at +8 */
    D12BlobObj *blob = serialize_rs_desc1(vdesc_va ? (vdesc_va + 8) : 0);
    W64(pp_blob, (uint64_t)(uintptr_t)blob);
    c->rax = D12_S_OK;
}

static void w_D3DCreateBlob(CPU64 *c, void *ud) {
    (void)ud;
    init_d3d12_vtables();
    size_t sz = (size_t)c->rcx;
    uint64_t pp_blob = c->rdx;
    if (!pp_blob) { c->rax = D12_E_INVALIDARG; return; }
    D12BlobObj *blob = (D12BlobObj *)calloc(1, sizeof(D12BlobObj));
    if (!blob) { c->rax = 0x8007000EULL; return; }
    blob->base.lpVtbl = g_vt_d12_blob; blob->base.kind = D12_COM_BLOB; blob->base.refcount = 1;
    blob->size = sz;
    blob->data = (uint8_t *)calloc(1, sz ? sz : 1);
    W64(pp_blob, (uint64_t)(uintptr_t)blob);
    c->rax = D12_S_OK;
}

static void w_d3dcompiler_enotimpl(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = 0x80004001ULL; /* E_NOTIMPL */
}

void rt_register_d3d12_64(void) {
    rt_register_shim("D3D12CreateDevice", w_D3D12CreateDevice, NULL);
    rt_register_shim("d3d12.dll!#101", w_D3D12CreateDevice, NULL);
    rt_register_shim("D3D12GetDebugInterface", w_D3D12GetDebugInterface, NULL);
    rt_register_shim("d3d12.dll!#102", w_D3D12GetDebugInterface, NULL);
    rt_register_shim("D3D12SerializeRootSignature", w_D3D12SerializeRootSignature, NULL);
    rt_register_shim("D3D12SerializeVersionedRootSignature", w_D3D12SerializeVersionedRootSignature, NULL);
    rt_register_shim("D3D12CreateRootSignatureDeserializer", w_d3dcompiler_enotimpl, NULL);
    rt_register_shim("D3D12CreateVersionedRootSignatureDeserializer", w_d3dcompiler_enotimpl, NULL);
    rt_register_shim("D3D12EnableExperimentalFeatures", d12_stub_ok, NULL);
    rt_register_shim("DXGIDeclareAdapterRemovalSupport", d12_stub_ok, NULL);
    rt_register_shim("D3DCreateBlob", w_D3DCreateBlob, NULL);
    rt_register_shim("D3DCompile", w_d3dcompiler_enotimpl, NULL);
    rt_register_shim("D3DCompile2", w_d3dcompiler_enotimpl, NULL);
    rt_register_shim("D3DReflect", w_D3DReflect, NULL); /* d3dcompiler_reflect.c */
    rt_register_shim("D3DDisassemble", w_d3dcompiler_enotimpl, NULL);
    rt_register_shim("D3DStripShader", w_d3dcompiler_enotimpl, NULL);
}
