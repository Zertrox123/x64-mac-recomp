#include "runtime64.h"
void w_D3DReflect(CPU64 *c, void *ud);

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Minimal mock runtime harness for D3DReflect Win64 ABI tests ---- */
typedef struct {
    const char *name;
    RTShimFn    fn;
    void       *ud;
} MockShim;

typedef struct {
    RTShimFn fn;
    void    *ud;
} MockThunk;

static MockShim  g_mock_shims[64];
static size_t    g_mock_shim_count = 0;
static MockThunk g_mock_thunks[256];
static size_t    g_mock_thunk_count = 0;

void rt_register_shim(const char *name, RTShimFn fn, void *userdata) {
    for (size_t i = 0; i < g_mock_shim_count; i++) {
        if (strcmp(g_mock_shims[i].name, name) == 0) {
            g_mock_shims[i].fn = fn;
            g_mock_shims[i].ud = userdata;
            return;
        }
    }
    assert(g_mock_shim_count < sizeof(g_mock_shims) / sizeof(g_mock_shims[0]));
    g_mock_shims[g_mock_shim_count++] = (MockShim){ name, fn, userdata };
}

RTShimFn rt_find_shim(const char *name, void **out_userdata) {
    for (size_t i = 0; i < g_mock_shim_count; i++) {
        if (strcmp(g_mock_shims[i].name, name) == 0) {
            if (out_userdata) *out_userdata = g_mock_shims[i].ud;
            return g_mock_shims[i].fn;
        }
    }
    return NULL;
}

uint64_t rt_alloc_dynamic_thunk(const char *name, RTShimFn fn, void *userdata) {
    (void)name;
    assert(g_mock_thunk_count < sizeof(g_mock_thunks) / sizeof(g_mock_thunks[0]));
    size_t idx = g_mock_thunk_count++;
    g_mock_thunks[idx] = (MockThunk){ fn, userdata };
    return 0xDE000000ULL + idx;
}

static uint64_t call_com(uint64_t obj, size_t slot,
                         uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    uint64_t *vtbl = *(uint64_t **)(uintptr_t)obj;
    uint64_t addr = vtbl[slot];
    assert(addr >= 0xDE000000ULL && addr < 0xDE000000ULL + g_mock_thunk_count);
    MockThunk *t = &g_mock_thunks[addr - 0xDE000000ULL];
    uint8_t stk[512];
    memset(stk, 0, sizeof(stk));
    CPU64 cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.rsp = (uint64_t)(uintptr_t)(stk + 256);
    cpu.rcx = obj;
    cpu.rdx = a1;
    cpu.r8  = a2;
    cpu.r9  = a3;
    *(uint64_t *)(uintptr_t)(cpu.rsp + 0x28) = a4;
    t->fn(&cpu, t->ud);
    return cpu.rax;
}

static uint64_t call_d3dreflect(RTShimFn fn, void *ud,
                                const void *src, size_t sz,
                                const uint8_t iid[16], uint64_t *pp_out) {
    uint8_t stk[512];
    memset(stk, 0, sizeof(stk));
    CPU64 cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.rsp = (uint64_t)(uintptr_t)(stk + 256);
    cpu.rcx = (uint64_t)(uintptr_t)src;
    cpu.rdx = (uint64_t)sz;
    cpu.r8  = (uint64_t)(uintptr_t)iid;
    cpu.r9  = (uint64_t)(uintptr_t)pp_out;
    fn(&cpu, ud);
    return cpu.rax;
}

/* GUIDs (little-endian Win64 layout) */
static const uint8_t kIID_IUnknown[16] = {
    0x00,0x00,0x00,0x00, 0x00,0x00, 0x00,0x00, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46
};
/* {5a58797d-a72c-478d-8ba2-efc6b0efe88e} */
static const uint8_t kIID_ID3D12ShaderReflection[16] = {
    0x7D,0x79,0x58,0x5A, 0x2C,0xA7, 0x8D,0x47, 0x8B,0xA2, 0xEF,0xC6,0xB0,0xEF,0xE8,0x8E
};
/* {8d536ca1-0cca-4956-a837-786963755584} */
static const uint8_t kIID_ID3D11ShaderReflection[16] = {
    0xA1,0x6C,0x53,0x8D, 0xCA,0x0C, 0x56,0x49, 0xA8,0x37, 0x78,0x69,0x63,0x75,0x55,0x84
};
static const uint8_t kIID_Bogus[16] = {
    0x11,0x22,0x33,0x44, 0x55,0x66, 0x77,0x88, 0x99,0xAA, 0xBB,0xCC,0xDD,0xEE,0xFF,0x00
};

/* ---- Tiny DXBC builder for synthetic SM5 / RD11 / SM5.1 tests ---- */
typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} Buf;

static void buf_reserve(Buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t ncap = b->cap ? b->cap * 2 : 512;
    while (ncap < b->len + extra) ncap *= 2;
    b->buf = realloc(b->buf, ncap);
    assert(b->buf != NULL);
    b->cap = ncap;
}
static size_t buf_append(Buf *b, const void *p, size_t n) {
    size_t off = b->len;
    buf_reserve(b, n);
    if (p) memcpy(b->buf + off, p, n);
    else   memset(b->buf + off, 0, n);
    b->len += n;
    return off;
}
static void buf_u32(Buf *b, uint32_t v) { buf_append(b, &v, 4); }
static void buf_u16(Buf *b, uint16_t v) { buf_append(b, &v, 2); }
static void buf_str(Buf *b, const char *s) { buf_append(b, s, strlen(s) + 1); }
static void buf_put_u32(Buf *b, size_t off, uint32_t v) { memcpy(b->buf + off, &v, 4); }
static void buf_align4(Buf *b) {
    while (b->len & 3) { uint8_t z = 0; buf_append(b, &z, 1); }
}

typedef struct {
    const char *tag;
    const void *data;
    uint32_t    size;
} ChunkDef;

static uint8_t *build_dxbc(const ChunkDef *chunks, uint32_t nchunks, size_t *out_sz) {
    Buf b = {0};
    buf_append(&b, "DXBC", 4);
    buf_append(&b, NULL, 16); /* checksum */
    buf_u32(&b, 1);           /* version */
    size_t sz_pos = b.len;
    buf_u32(&b, 0);           /* total size */
    buf_u32(&b, nchunks);
    size_t offs_pos = b.len;
    for (uint32_t i = 0; i < nchunks; i++) buf_u32(&b, 0);
    for (uint32_t i = 0; i < nchunks; i++) {
        buf_put_u32(&b, offs_pos + i * 4, (uint32_t)b.len);
        buf_append(&b, chunks[i].tag, 4);
        buf_u32(&b, chunks[i].size);
        buf_append(&b, chunks[i].data, chunks[i].size);
        buf_align4(&b);
    }
    buf_put_u32(&b, sz_pos, (uint32_t)b.len);
    *out_sz = b.len;
    return b.buf;
}

/* Build a rich SM5 RD11 RDEF chunk: 1 CB ("Globals", 128B) with 2 vars:
 *   - "Scale" (float4, default={1.0, 2.0, 3.0, 4.0})
 *   - "Light" (struct LightData { float4 Color; float Intensity; })
 * and 2 bound resources: "Globals" (cbuffer b0), "Albedo" (texture2d t3). */
static uint8_t *build_rdef_sm5(uint32_t target, int sm51_binding, size_t *out_sz) {
    Buf b = {0};
    uint32_t bind_rec_sz = sm51_binding ? 40 : 32;
    /* Header: 28B base + 32B RD11 = 60B */
    buf_u32(&b, 1);          /* cb count */
    size_t cbs_off_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 2);          /* bind count */
    size_t binds_off_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, target);
    buf_u32(&b, 0x100);      /* flags */
    size_t creator_pos = b.len; buf_u32(&b, 0);
    /* RD11 extended header */
    buf_append(&b, "RD11", 4);
    buf_u32(&b, 60);         /* header size */
    buf_u32(&b, 24);         /* cb size */
    buf_u32(&b, bind_rec_sz);/* bind size */
    buf_u32(&b, 40);         /* var size */
    buf_u32(&b, 36);         /* type size */
    buf_u32(&b, 12);         /* member size */
    buf_u32(&b, 0);          /* iface slot size */

    /* CB record (24B) */
    size_t cb_off = b.len;
    buf_put_u32(&b, cbs_off_pos, (uint32_t)cb_off);
    size_t cb_name_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 2);          /* 2 vars */
    size_t cb_vars_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 64);         /* size */
    buf_u32(&b, 0);          /* flags */
    buf_u32(&b, 0);          /* type = D3D_CT_CBUFFER */

    /* Binding records */
    size_t bind_off = b.len;
    buf_put_u32(&b, binds_off_pos, (uint32_t)bind_off);
    /* b0 space 0/2 */
    size_t b0_name_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 0);          /* D3D_SIT_CBUFFER */
    buf_u32(&b, 0);          /* return type */
    buf_u32(&b, 0);          /* dimension */
    buf_u32(&b, 0);          /* samples */
    buf_u32(&b, 0);          /* bind point */
    buf_u32(&b, 1);          /* bind count */
    buf_u32(&b, 0);          /* flags */
    if (sm51_binding) { buf_u32(&b, 2); buf_u32(&b, 7); } /* space=2, uID=7 */
    /* t3 space 0/5 */
    size_t b1_name_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 2);          /* D3D_SIT_TEXTURE */
    buf_u32(&b, 5);          /* D3D_RETURN_TYPE_FLOAT */
    buf_u32(&b, 4);          /* D3D_SRV_DIMENSION_TEXTURE2D */
    buf_u32(&b, 0);          /* samples */
    buf_u32(&b, 3);          /* bind point */
    buf_u32(&b, 2);          /* bind count (array of 2) */
    buf_u32(&b, 0x04);       /* D3D_SIF_TEXTURE_COMPONENT_0 */
    if (sm51_binding) { buf_u32(&b, 5); buf_u32(&b, 11); } /* space=5, uID=11 */

    /* 2 Variable records (40B each) */
    size_t vars_off = b.len;
    buf_put_u32(&b, cb_vars_pos, (uint32_t)vars_off);
    /* Var 0: Scale */
    size_t v0_name_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 0);          /* start_offset */
    buf_u32(&b, 16);         /* size */
    buf_u32(&b, 2);          /* D3D_SVF_USED */
    size_t v0_type_pos = b.len; buf_u32(&b, 0);
    size_t v0_def_pos  = b.len; buf_u32(&b, 0);
    buf_u32(&b, 0xFFFFFFFFu); buf_u32(&b, 0);
    buf_u32(&b, 0xFFFFFFFFu); buf_u32(&b, 0);
    /* Var 1: Light */
    size_t v1_name_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 16);         /* start_offset */
    buf_u32(&b, 32);         /* size */
    buf_u32(&b, 2);          /* D3D_SVF_USED */
    size_t v1_type_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 0);          /* no default */
    buf_u32(&b, 0xFFFFFFFFu); buf_u32(&b, 0);
    buf_u32(&b, 0xFFFFFFFFu); buf_u32(&b, 0);

    /* Type for Scale: float4 (36B) */
    size_t t0_off = b.len;
    buf_put_u32(&b, v0_type_pos, (uint32_t)t0_off);
    buf_u16(&b, 1); /* D3D_SVC_VECTOR */
    buf_u16(&b, 3); /* D3D_SVT_FLOAT */
    buf_u16(&b, 1); /* rows */
    buf_u16(&b, 4); /* cols */
    buf_u16(&b, 0); /* elements */
    buf_u16(&b, 0); /* member_count */
    buf_u32(&b, 0); /* members_off */
    buf_append(&b, NULL, 16); /* SM5 parent/sub/base/iface */
    size_t t0_name_pos = b.len; buf_u32(&b, 0);

    /* Type for Light: struct LightData (2 members) */
    size_t t1_off = b.len;
    buf_put_u32(&b, v1_type_pos, (uint32_t)t1_off);
    buf_u16(&b, 5); /* D3D_SVC_STRUCT */
    buf_u16(&b, 0); /* D3D_SVT_VOID */
    buf_u16(&b, 1); /* rows */
    buf_u16(&b, 5); /* cols */
    buf_u16(&b, 0); /* elements */
    buf_u16(&b, 2); /* member_count */
    size_t t1_members_pos = b.len; buf_u32(&b, 0);
    buf_append(&b, NULL, 16);
    size_t t1_name_pos = b.len; buf_u32(&b, 0);

    /* Member records (2 * 12B) */
    size_t mems_off = b.len;
    buf_put_u32(&b, t1_members_pos, (uint32_t)mems_off);
    size_t m0_name_pos = b.len; buf_u32(&b, 0);
    size_t m0_type_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 0); /* offset 0 */
    size_t m1_name_pos = b.len; buf_u32(&b, 0);
    size_t m1_type_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, 16); /* offset 16 */

    /* Member 0 type: float4 */
    size_t mt0_off = b.len;
    buf_put_u32(&b, m0_type_pos, (uint32_t)mt0_off);
    buf_u16(&b, 1); buf_u16(&b, 3); buf_u16(&b, 1); buf_u16(&b, 4); buf_u16(&b, 0); buf_u16(&b, 0);
    buf_u32(&b, 0); buf_append(&b, NULL, 16);
    size_t mt0_name_pos = b.len; buf_u32(&b, 0);

    /* Member 1 type: float */
    size_t mt1_off = b.len;
    buf_put_u32(&b, m1_type_pos, (uint32_t)mt1_off);
    buf_u16(&b, 0); buf_u16(&b, 3); buf_u16(&b, 1); buf_u16(&b, 1); buf_u16(&b, 0); buf_u16(&b, 0);
    buf_u32(&b, 0); buf_append(&b, NULL, 16);
    size_t mt1_name_pos = b.len; buf_u32(&b, 0);

    /* Default value for Scale */
    float def_vals[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    size_t def_off = buf_append(&b, def_vals, sizeof(def_vals));
    buf_put_u32(&b, v0_def_pos, (uint32_t)def_off);

    /* Strings */
    buf_put_u32(&b, creator_pos, (uint32_t)b.len); buf_str(&b, "Test-FXC");
    buf_put_u32(&b, cb_name_pos, (uint32_t)b.len); buf_str(&b, "Globals");
    buf_put_u32(&b, b0_name_pos, (uint32_t)b.len); buf_str(&b, "Globals");
    buf_put_u32(&b, b1_name_pos, (uint32_t)b.len); buf_str(&b, "Albedo");
    buf_put_u32(&b, v0_name_pos, (uint32_t)b.len); buf_str(&b, "Scale");
    buf_put_u32(&b, v1_name_pos, (uint32_t)b.len); buf_str(&b, "Light");
    buf_put_u32(&b, t0_name_pos, (uint32_t)b.len); buf_str(&b, "float4");
    buf_put_u32(&b, t1_name_pos, (uint32_t)b.len); buf_str(&b, "LightData");
    buf_put_u32(&b, m0_name_pos, (uint32_t)b.len); buf_str(&b, "Color");
    buf_put_u32(&b, m1_name_pos, (uint32_t)b.len); buf_str(&b, "Intensity");
    buf_put_u32(&b, mt0_name_pos, (uint32_t)b.len); buf_str(&b, "float4");
    buf_put_u32(&b, mt1_name_pos, (uint32_t)b.len); buf_str(&b, "float");

    *out_sz = b.len;
    return b.buf;
}

static uint8_t *build_sig(const char *sem, uint32_t idx, uint32_t sv, uint32_t comp, uint32_t reg, uint8_t mask, size_t *out_sz) {
    Buf b = {0};
    buf_u32(&b, 1); /* count */
    buf_u32(&b, 8); /* offset */
    size_t name_pos = b.len; buf_u32(&b, 0);
    buf_u32(&b, idx);
    buf_u32(&b, sv);
    buf_u32(&b, comp);
    buf_u32(&b, reg);
    uint8_t masks[4] = { mask, mask, 0, 0 };
    buf_append(&b, masks, 4);
    buf_put_u32(&b, name_pos, (uint32_t)b.len);
    buf_str(&b, sem);
    *out_sz = b.len;
    return b.buf;
}

static uint8_t *build_shex_cs(uint32_t tx, uint32_t ty, uint32_t tz, size_t *out_sz) {
    /* SHEX header: version token (cs_5_0 = 0x00050050), total dwords (7),
     * dcl_thread_group opcode 0x9b len=4 (4<<24 | 0x9b), tx, ty, tz, ret opcode 0x3e len=1 */
    uint32_t dws[7] = {
        0x00050050u, 7u,
        (4u << 24) | 0x9Bu, tx, ty, tz,
        (1u << 24) | 0x3Eu
    };
    uint8_t *out = malloc(sizeof(dws));
    memcpy(out, dws, sizeof(dws));
    *out_sz = sizeof(dws);
    return out;
}

static void test_invalid_args(RTShimFn fn, void *ud) {
    uint64_t out = 0x1234;
    assert(call_d3dreflect(fn, ud, NULL, 100, kIID_ID3D12ShaderReflection, &out) == 0x80070057ULL);
    assert(call_d3dreflect(fn, ud, "DXBC", 4, kIID_ID3D12ShaderReflection, &out) == 0x80004005ULL);
    assert(call_d3dreflect(fn, ud, "NOPE00000000000000000000000000000000", 36, kIID_ID3D12ShaderReflection, &out) == 0x80004005ULL);

    size_t rsz = 0, isz = 0, osz = 0, ssz = 0;
    uint8_t *rdef = build_rdef_sm5(0x43530500u, 0, &rsz);
    uint8_t *isgn = build_sig("POSITION", 0, 0, 3, 0, 0xF, &isz);
    uint8_t *osgn = build_sig("SV_TARGET", 0, 0, 3, 0, 0xF, &osz);
    uint8_t *shex = build_shex_cs(8, 4, 2, &ssz);
    ChunkDef ch[4] = {
        {"RDEF", rdef, (uint32_t)rsz},
        {"ISGN", isgn, (uint32_t)isz},
        {"OSGN", osgn, (uint32_t)osz},
        {"SHEX", shex, (uint32_t)ssz},
    };
    size_t dxsz = 0;
    uint8_t *dx = build_dxbc(ch, 4, &dxsz);
    assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_Bogus, &out) == 0x80004002ULL);
    assert(out == 0);
    assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_ID3D12ShaderReflection, NULL) == 0x80070057ULL);

    free(dx); free(rdef); free(isgn); free(osgn); free(shex);
    printf("  [PASS] invalid_args\n");
}

static void test_d3d12_reflection_full(RTShimFn fn, void *ud) {
    size_t rsz = 0, isz = 0, osz = 0, ssz = 0;
    uint8_t *rdef = build_rdef_sm5(0x43530500u, 1 /* SM5.1 Space+uID */, &rsz);
    uint8_t *isgn = build_sig("POSITION", 0, 0, 3, 0, 0xF, &isz);
    uint8_t *osgn = build_sig("SV_TARGET", 0, 0, 3, 0, 0x7, &osz);
    uint8_t *shex = build_shex_cs(16, 8, 2, &ssz);
    uint32_t stat[37];
    memset(stat, 0, sizeof(stat));
    stat[0]  = 42; /* InstructionCount */
    stat[1]  = 5;  /* TempRegisterCount */
    stat[2]  = 1;  /* DefCount */
    stat[3]  = 3;  /* DclCount */
    stat[4]  = 20; /* FloatInstructionCount */
    stat[5]  = 4;  /* IntInstructionCount */
    stat[6]  = 6;  /* UintInstructionCount */
    stat[14] = 2;  /* TextureNormalInstructions */
    stat[19] = 7;  /* MovInstructionCount */
    stat[20] = 3;  /* MovcInstructionCount */
    stat[21] = 2;  /* ConversionInstructionCount */
    stat[34] = 1;  /* cBarrierInstructions */
    stat[35] = 2;  /* cInterlockedInstructions */
    stat[36] = 5;  /* cTextureStoreInstructions */

    ChunkDef ch[5] = {
        {"RDEF", rdef, (uint32_t)rsz},
        {"ISGN", isgn, (uint32_t)isz},
        {"OSGN", osgn, (uint32_t)osz},
        {"SHEX", shex, (uint32_t)ssz},
        {"STAT", stat, sizeof(stat)},
    };
    size_t dxsz = 0;
    uint8_t *dx = build_dxbc(ch, 5, &dxsz);

    uint64_t refl = 0;
    assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_ID3D12ShaderReflection, &refl) == 0);
    assert(refl != 0);

    /* QueryInterface for IUnknown and ID3D12ShaderReflection succeed; ID3D11 fails */
    uint64_t qi = 0;
    assert(call_com(refl, 0, (uint64_t)(uintptr_t)kIID_ID3D12ShaderReflection, (uint64_t)(uintptr_t)&qi, 0, 0) == 0);
    assert(qi == refl);
    assert(call_com(refl, 2, 0, 0, 0, 0) == 1);
    assert(call_com(refl, 0, (uint64_t)(uintptr_t)kIID_IUnknown, (uint64_t)(uintptr_t)&qi, 0, 0) == 0);
    assert(call_com(refl, 2, 0, 0, 0, 0) == 1);
    assert(call_com(refl, 0, (uint64_t)(uintptr_t)kIID_ID3D11ShaderReflection, (uint64_t)(uintptr_t)&qi, 0, 0) == 0x80004002ULL);

    /* GetDesc (slot 3) */
    uint8_t desc[160];
    memset(desc, 0xAA, sizeof(desc));
    assert(call_com(refl, 3, (uint64_t)(uintptr_t)desc, 0, 0, 0) == 0);
    assert(*(uint32_t *)(desc + 0x00) == 0x00050050u);
    assert(strcmp(*(const char **)(desc + 0x08), "Test-FXC") == 0);
    assert(*(uint32_t *)(desc + 0x10) == 0x100u);
    assert(*(uint32_t *)(desc + 0x14) == 1u);   /* ConstantBuffers */
    assert(*(uint32_t *)(desc + 0x18) == 2u);   /* BoundResources */
    assert(*(uint32_t *)(desc + 0x1C) == 1u);   /* InputParameters */
    assert(*(uint32_t *)(desc + 0x20) == 1u);   /* OutputParameters */
    assert(*(uint32_t *)(desc + 0x24) == 42u);  /* InstructionCount */
    assert(*(uint32_t *)(desc + 0x28) == 5u);   /* TempRegisterCount */
    assert(*(uint32_t *)(desc + 0x30) == 1u);   /* DefCount */
    assert(*(uint32_t *)(desc + 0x34) == 3u);   /* DclCount */
    assert(*(uint32_t *)(desc + 0x38) == 2u);   /* TextureNormalInstructions */
    assert(*(uint32_t *)(desc + 0x4C) == 20u);  /* FloatInstructionCount */
    assert(*(uint32_t *)(desc + 0x50) == 4u);   /* IntInstructionCount */
    assert(*(uint32_t *)(desc + 0x54) == 6u);   /* UintInstructionCount */
    assert(*(uint32_t *)(desc + 0x94) == 1u);   /* cBarrierInstructions */
    assert(*(uint32_t *)(desc + 0x98) == 2u);   /* cInterlockedInstructions */
    assert(*(uint32_t *)(desc + 0x9C) == 5u);   /* cTextureStoreInstructions */

    /* Stat instruction counters (slots 12..14) */
    assert(call_com(refl, 12, 0, 0, 0, 0) == 7u);
    assert(call_com(refl, 13, 0, 0, 0, 0) == 3u);
    assert(call_com(refl, 14, 0, 0, 0, 0) == 2u);

    /* GetThreadGroupSize (slot 20) */
    uint32_t tx = 0, ty = 0, tz = 0;
    uint64_t total = call_com(refl, 20, (uint64_t)(uintptr_t)&tx, (uint64_t)(uintptr_t)&ty, (uint64_t)(uintptr_t)&tz, 0);
    assert(tx == 16 && ty == 8 && tz == 2 && total == 256);

    /* GetConstantBufferByIndex (slot 4) & ByName (slot 5) */
    uint64_t cb = call_com(refl, 4, 0, 0, 0, 0);
    assert(cb == call_com(refl, 5, (uint64_t)(uintptr_t)"Globals", 0, 0, 0));
    uint8_t cb_desc[24];
    memset(cb_desc, 0, sizeof(cb_desc));
    assert(call_com(cb, 0, (uint64_t)(uintptr_t)cb_desc, 0, 0, 0) == 0);
    assert(strcmp(*(const char **)(cb_desc + 0), "Globals") == 0);
    assert(*(uint32_t *)(cb_desc + 8) == 0);   /* D3D_CT_CBUFFER */
    assert(*(uint32_t *)(cb_desc + 12) == 2);  /* Variables */
    assert(*(uint32_t *)(cb_desc + 16) == 64); /* Size */

    /* Variable 0: Scale + default value */
    uint64_t v0 = call_com(cb, 1, 0, 0, 0, 0);
    uint8_t vdesc[48];
    memset(vdesc, 0xCC, sizeof(vdesc));
    assert(call_com(v0, 0, (uint64_t)(uintptr_t)vdesc, 0, 0, 0) == 0);
    for (size_t i = 0x14; i < 0x18; i++) assert(vdesc[i] == 0);
    assert(strcmp(*(const char **)(vdesc + 0), "Scale") == 0);
    assert(*(uint32_t *)(vdesc + 8) == 0);
    assert(*(uint32_t *)(vdesc + 12) == 16);
    assert(*(uint32_t *)(vdesc + 16) == 2);
    const float *def = *(const float **)(vdesc + 24);
    assert(def != NULL);
    assert(def[0] == 1.0f && def[1] == 2.0f && def[2] == 3.0f && def[3] == 4.0f);

    /* Variable 1: Light (struct LightData with 2 members) */
    uint64_t v1 = call_com(refl, 10, (uint64_t)(uintptr_t)"Light", 0, 0, 0);
    assert(v1 == call_com(cb, 2, (uint64_t)(uintptr_t)"Light", 0, 0, 0));
    uint64_t t1 = call_com(v1, 1, 0, 0, 0, 0);
    uint8_t tdesc[40];
    memset(tdesc, 0xCC, sizeof(tdesc));
    assert(call_com(t1, 0, (uint64_t)(uintptr_t)tdesc, 0, 0, 0) == 0);
    for (size_t i = 0x1C; i < 0x20; i++) assert(tdesc[i] == 0);
    assert(*(uint32_t *)(tdesc + 0) == 5);  /* D3D_SVC_STRUCT */
    assert(*(uint32_t *)(tdesc + 20) == 2); /* Members */
    assert(strcmp(*(const char **)(tdesc + 32), "LightData") == 0);
    assert(strcmp((const char *)(uintptr_t)call_com(t1, 3, 0, 0, 0, 0), "Color") == 0);
    assert(strcmp((const char *)(uintptr_t)call_com(t1, 3, 1, 0, 0, 0), "Intensity") == 0);
    uint64_t m1 = call_com(t1, 2, (uint64_t)(uintptr_t)"Intensity", 0, 0, 0);
    memset(tdesc, 0, sizeof(tdesc));
    assert(call_com(m1, 0, (uint64_t)(uintptr_t)tdesc, 0, 0, 0) == 0);
    assert(*(uint32_t *)(tdesc + 0) == 0);  /* SCALAR */
    assert(*(uint32_t *)(tdesc + 4) == 3);  /* FLOAT */
    assert(*(uint32_t *)(tdesc + 24) == 16);/* Offset */

    /* Out-of-range lookup returns invalid object whose GetDesc fails */
    uint64_t bad_cb = call_com(refl, 4, 99, 0, 0, 0);
    assert(call_com(bad_cb, 0, (uint64_t)(uintptr_t)cb_desc, 0, 0, 0) == 0x80004005ULL);

    /* GetResourceBindingDesc (slot 6) & ByName (slot 11): verify D3D12 Space + uID */
    uint8_t bdesc[48];
    memset(bdesc, 0xCC, sizeof(bdesc));
    assert(call_com(refl, 6, 1, (uint64_t)(uintptr_t)bdesc, 0, 0) == 0);
    assert(strcmp(*(const char **)(bdesc + 0x00), "Albedo") == 0);
    assert(*(uint32_t *)(bdesc + 0x08) == 2);  /* TEXTURE */
    assert(*(uint32_t *)(bdesc + 0x0C) == 3);  /* BindPoint */
    assert(*(uint32_t *)(bdesc + 0x10) == 2);  /* BindCount */
    assert(*(uint32_t *)(bdesc + 0x18) == 5);  /* ReturnType */
    assert(*(uint32_t *)(bdesc + 0x1C) == 4);  /* Dimension */
    assert(*(uint32_t *)(bdesc + 0x24) == 5);  /* Space */
    assert(*(uint32_t *)(bdesc + 0x28) == 11); /* uID */
    for (size_t i = 0x2C; i < 0x30; i++) assert(bdesc[i] == 0);
    memset(bdesc, 0, sizeof(bdesc));
    assert(call_com(refl, 11, (uint64_t)(uintptr_t)"Globals", (uint64_t)(uintptr_t)bdesc, 0, 0) == 0);
    assert(*(uint32_t *)(bdesc + 0x24) == 2);  /* Space */
    assert(*(uint32_t *)(bdesc + 0x28) == 7);  /* uID */

    /* Input & Output parameter desc */
    uint8_t pdesc[40];
    memset(pdesc, 0, sizeof(pdesc));
    assert(call_com(refl, 7, 0, (uint64_t)(uintptr_t)pdesc, 0, 0) == 0);
    assert(strcmp(*(const char **)(pdesc + 0), "POSITION") == 0);
    assert(*(uint8_t *)(pdesc + 24) == 0xF);
    memset(pdesc, 0, sizeof(pdesc));
    assert(call_com(refl, 8, 0, (uint64_t)(uintptr_t)pdesc, 0, 0) == 0);
    assert(strcmp(*(const char **)(pdesc + 0), "SV_TARGET") == 0);
    assert(*(uint8_t *)(pdesc + 24) == 0x7);

    /* Release */
    assert(call_com(refl, 2, 0, 0, 0, 0) == 0);

    free(dx); free(rdef); free(isgn); free(osgn); free(shex);
    printf("  [PASS] d3d12_reflection_full\n");
}

static void test_d3d11_binding_boundary(RTShimFn fn, void *ud) {
    size_t rsz = 0;
    uint8_t *rdef = build_rdef_sm5(0xffff0500u, 1, &rsz);
    ChunkDef ch[1] = { {"RDEF", rdef, (uint32_t)rsz} };
    size_t dxsz = 0;
    uint8_t *dx = build_dxbc(ch, 1, &dxsz);

    uint64_t refl = 0;
    assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_ID3D11ShaderReflection, &refl) == 0);
    /* Sentinel bytes beyond 36-byte D3D11_SHADER_INPUT_BIND_DESC must NOT be overwritten */
    uint8_t bdesc[48];
    memset(bdesc, 0x5A, sizeof(bdesc));
    assert(call_com(refl, 6, 0, (uint64_t)(uintptr_t)bdesc, 0, 0) == 0);
    assert(strcmp(*(const char **)(bdesc + 0), "Globals") == 0);
    for (size_t i = 36; i < 48; i++) assert(bdesc[i] == 0x5A);
    assert(call_com(refl, 2, 0, 0, 0, 0) == 0);

    free(dx); free(rdef);
    printf("  [PASS] d3d11_binding_boundary\n");
}

static void test_malformed_dxbc_hardening(RTShimFn fn, void *ud) {
    uint64_t refl = 0;

    /* 1. Huge part count in DXBC header must not overflow find_part */
    uint8_t huge_parts[40];
    memset(huge_parts, 0, sizeof(huge_parts));
    memcpy(huge_parts, "DXBC", 4);
    uint32_t sz = sizeof(huge_parts), nparts = 0x40000000u;
    memcpy(huge_parts + 24, &sz, 4);
    memcpy(huge_parts + 28, &nparts, 4);
    assert(call_d3dreflect(fn, ud, huge_parts, sizeof(huge_parts), kIID_ID3D12ShaderReflection, &refl) == 0);
    assert(call_com(refl, 2, 0, 0, 0, 0) == 0);

    /* 2. 32-bit multiplication overflow in parse_rdef (0x40000000 * 24 wraps to 0) */
    {
        Buf b = {0};
        buf_u32(&b, 0x40000000u); /* cb_count */
        buf_u32(&b, 60);          /* cb_off */
        buf_u32(&b, 0); buf_u32(&b, 0);
        buf_u32(&b, 0xffff0500u); buf_u32(&b, 0); buf_u32(&b, 0);
        buf_append(&b, "RD11", 4);
        buf_u32(&b, 60); buf_u32(&b, 24); buf_u32(&b, 32); buf_u32(&b, 40); buf_u32(&b, 36); buf_u32(&b, 12); buf_u32(&b, 0);
        ChunkDef ch[1] = { {"RDEF", b.buf, (uint32_t)b.len} };
        size_t dxsz = 0;
        uint8_t *dx = build_dxbc(ch, 1, &dxsz);
        assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_ID3D12ShaderReflection, &refl) == 0x80004005ULL);
        free(dx); free(b.buf);
    }

    /* 3. 32-bit multiplication overflow in parse_sig (0x0AAAAAAB * 24 wraps to 8) */
    {
        Buf b = {0};
        buf_u32(&b, 0x0AAAAAABu);
        buf_u32(&b, 8);
        buf_u32(&b, 0); buf_u32(&b, 0);
        ChunkDef ch[1] = { {"ISGN", b.buf, (uint32_t)b.len} };
        size_t dxsz = 0;
        uint8_t *dx = build_dxbc(ch, 1, &dxsz);
        assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_ID3D12ShaderReflection, &refl) == 0x80004005ULL);
        free(dx); free(b.buf);
    }

    /* 4. Huge CUSTOMDATA length in SHEX must break instead of wrapping forever */
    {
        Buf b = {0};
        buf_u32(&b, 0x00050050u); /* cs_5_0 */
        buf_u32(&b, 5);
        buf_u32(&b, 0x35u);       /* D3D10_SB_OPCODE_CUSTOMDATA */
        buf_u32(&b, 0xFFFFFFFFu); /* wraps uint32_t if unchecked */
        buf_u32(&b, 0);
        ChunkDef ch[1] = { {"SHEX", b.buf, (uint32_t)b.len} };
        size_t dxsz = 0;
        uint8_t *dx = build_dxbc(ch, 1, &dxsz);
        assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_ID3D12ShaderReflection, &refl) == 0);
        uint8_t desc[160];
        memset(desc, 0, sizeof(desc));
        assert(call_com(refl, 3, (uint64_t)(uintptr_t)desc, 0, 0, 0) == 0);
        assert(*(uint32_t *)(desc + 0) == 0x00050050u);
        assert(call_com(refl, 2, 0, 0, 0, 0) == 0);
        free(dx); free(b.buf);
    }

    /* 5. Exponential RDEF type DAG (18 levels, 2 members each -> 2^18 visits) must hit node budget */
    {
        const uint32_t levels = 18;
        Buf b = {0};
        buf_u32(&b, 1); buf_u32(&b, 28); buf_u32(&b, 0); buf_u32(&b, 0);
        buf_u32(&b, 0xffff0400u); buf_u32(&b, 0); buf_u32(&b, 0); /* SM4 */
        /* CB (24B at 28) */
        buf_u32(&b, 0); buf_u32(&b, 1); buf_u32(&b, 52); buf_u32(&b, 16); buf_u32(&b, 0); buf_u32(&b, 0);
        /* Var (24B at 52), type_off = 76 */
        buf_u32(&b, 0); buf_u32(&b, 0); buf_u32(&b, 16); buf_u32(&b, 0); buf_u32(&b, 76); buf_u32(&b, 0);
        uint32_t types_base = 76;
        uint32_t mems_base = types_base + levels * 16;
        for (uint32_t i = 0; i < levels; i++) {
            uint16_t mc = (i + 1 < levels) ? 2 : 0;
            uint32_t moff = (i + 1 < levels) ? (mems_base + i * 24) : 0;
            buf_u16(&b, 5); buf_u16(&b, 0); buf_u16(&b, 0); buf_u16(&b, 0);
            buf_u16(&b, 0); buf_u16(&b, mc); buf_u32(&b, moff);
        }
        for (uint32_t i = 0; i + 1 < levels; i++) {
            uint32_t next_type = types_base + (i + 1) * 16;
            buf_u32(&b, 0); buf_u32(&b, next_type); buf_u32(&b, 0);
            buf_u32(&b, 0); buf_u32(&b, next_type); buf_u32(&b, 4);
        }
        ChunkDef ch[1] = { {"RDEF", b.buf, (uint32_t)b.len} };
        size_t dxsz = 0;
        uint8_t *dx = build_dxbc(ch, 1, &dxsz);
        assert(call_d3dreflect(fn, ud, dx, dxsz, kIID_ID3D12ShaderReflection, &refl) == 0x80004005ULL);
        free(dx); free(b.buf);
    }

    printf("  [PASS] malformed_dxbc_hardening\n");
}

int main(void) {
    void *ud = NULL;
    RTShimFn fn = w_D3DReflect;

    printf("[d3dreflect_check]\n");
    test_invalid_args(fn, ud);
    test_d3d12_reflection_full(fn, ud);
    test_d3d11_binding_boundary(fn, ud);
    test_malformed_dxbc_hardening(fn, ud);
    printf("D3DREFLECT_CHECK PASS\n");
    return 0;
}
