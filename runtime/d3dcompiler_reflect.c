/*
 * d3dcompiler_reflect.c — DXBC shader reflection (D3DCOMPILER_47.dll!D3DReflect)
 *
 * Clean implementation for the Win64 ABI (informed by the MIT-licensed
 * Recomp-Framework/win64/runtime/optional/d3dcompiler_reflect.c).
 * Supports BOTH IID_ID3D12ShaderReflection and IID_ID3D11ShaderReflection:
 *   - RDEF (SM4, SM5.0, SM5.1 with RD11 extended record sizes incl. Space/uID)
 *   - ISGN/ISG1, OSGN/OSG5/OSG1, PCSG/PSG1 signatures
 *   - SHEX/SHDR version token + compute dcl_thread_group (GetThreadGroupSize)
 *   - STAT (116B SM4 / 148B SM5 shader instruction & register counts)
 */

#include "runtime64.h"
#include "win64_abi.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DR_S_OK           0x00000000u
#define DR_E_FAIL         0x80004005u
#define DR_E_NOINTERFACE  0x80004002u
#define DR_E_INVALIDARG   0x80070057u
#define DR_E_OUTOFMEMORY  0x8007000Eu

/* Win64 GUIDs (little-endian) */
static const uint8_t kIID_IUnknown[16] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
};
/* {5a58797d-a72c-478d-8ba2-efc6b0efe88e} */
static const uint8_t kIID_ID3D12ShaderReflection[16] = {
    0x7D, 0x79, 0x58, 0x5A, 0x2C, 0xA7, 0x8D, 0x47,
    0x8B, 0xA2, 0xEF, 0xC6, 0xB0, 0xEF, 0xE8, 0x8E
};
/* {8d536ca1-0cca-4956-a837-786963755584} */
static const uint8_t kIID_ID3D11ShaderReflection[16] = {
    0xA1, 0x6C, 0x53, 0x8D, 0xCA, 0x0C, 0x56, 0x49,
    0xA8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84
};

/* ---------------- Parsed DXBC Reflection Model ---------------- */

typedef struct ReflType {
    uint64_t         vtable;
    uint32_t         class_;
    uint32_t         type;
    uint32_t         rows;
    uint32_t         columns;
    uint32_t         elements;
    uint32_t         member_count;
    uint32_t         offset;
    const char      *name;
    struct ReflType *members;
    const char     **member_names;
} ReflType;

struct ReflCB;

typedef struct ReflVar {
    uint64_t       vtable;
    const char    *name;
    uint32_t       start_offset;
    uint32_t       size;
    uint32_t       flags;
    const void    *default_value;
    uint32_t       start_texture;
    uint32_t       texture_size;
    uint32_t       start_sampler;
    uint32_t       sampler_size;
    ReflType      *type;
    struct ReflCB *buffer;
} ReflVar;

typedef struct ReflCB {
    uint64_t    vtable;
    const char *name;
    uint32_t    type;
    uint32_t    size;
    uint32_t    flags;
    uint32_t    var_count;
    ReflVar    *vars;
} ReflCB;

typedef struct {
    const char *name;
    uint32_t    type;
    uint32_t    bind_point;
    uint32_t    bind_count;
    uint32_t    flags;
    uint32_t    return_type;
    uint32_t    dimension;
    uint32_t    num_samples;
    uint32_t    space;
    uint32_t    uid;
} ReflBinding;

typedef struct {
    const char *semantic_name;
    uint32_t    semantic_index;
    uint32_t    register_index;
    uint32_t    system_value;
    uint32_t    component_type;
    uint8_t     mask;
    uint8_t     rw_mask;
    uint32_t    stream;
    uint32_t    min_precision;
} ReflParam;

typedef struct {
    ReflParam *params;
    uint32_t   count;
} ReflSig;

typedef struct {
    uint32_t instruction_count;
    uint32_t temp_reg_count;
    uint32_t def_count;
    uint32_t dcl_count;
    uint32_t float_count;
    uint32_t int_count;
    uint32_t uint_count;
    uint32_t static_flow_count;
    uint32_t dynamic_flow_count;
    uint32_t macro_count;
    uint32_t temp_array_count;
    uint32_t array_count;
    uint32_t cut_count;
    uint32_t emit_count;
    uint32_t tex_normal_count;
    uint32_t tex_load_count;
    uint32_t tex_comp_count;
    uint32_t tex_bias_count;
    uint32_t tex_grad_count;
    uint32_t mov_count;
    uint32_t movc_count;
    uint32_t conv_count;
    uint32_t bitwise_count;
    uint32_t input_primitive;
    uint32_t gs_output_topology;
    uint32_t gs_max_output_vertices;
    uint32_t is_sample_freq;
    uint32_t gs_instance_count;
    uint32_t control_points;
    uint32_t hs_output_primitive;
    uint32_t hs_partitioning;
    uint32_t tess_domain;
    uint32_t barrier_count;
    uint32_t interlocked_count;
    uint32_t tex_store_count;
} ReflStats;

typedef struct {
    uint64_t    vtable;
    atomic_uint refs;
    int         is_d3d12;
    uint8_t    *container;
    uint32_t    version;
    uint32_t    rdef_target;
    const char *creator;
    uint32_t    flags;
    uint32_t    cb_count;
    ReflCB     *cbs;
    uint32_t    binding_count;
    ReflBinding *bindings;
    ReflSig     inputs;
    ReflSig     outputs;
    ReflSig     patch_constants;
    ReflStats   stats;
    uint32_t    tg_size[3];
} ReflObj;

/* ---------------- Safe Little-Endian DXBC Helpers ---------------- */

typedef struct {
    const uint8_t *data;
    uint32_t       size;
} DxbcPart;

static uint32_t rd_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static uint16_t rd_u16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}

static uint32_t fourcc(const char *s) {
    return rd_u32((const uint8_t *)s);
}

static int fits(const DxbcPart *part, uint32_t off, uint32_t len) {
    return off <= part->size && len <= part->size - off;
}

static int fits_array(const DxbcPart *part, uint32_t off, uint32_t count, uint32_t elem_size) {
    return elem_size > 0 && off <= part->size && count <= (part->size - off) / elem_size;
}

static const char *str_at(const DxbcPart *part, uint32_t off) {
    if (off >= part->size) return NULL;
    if (!memchr(part->data + off, 0, part->size - off)) return NULL;
    return (const char *)part->data + off;
}

static void wr_u8(uint64_t addr, uint8_t v)  { *(uint8_t *)(uintptr_t)addr = v; }
static void wr_u32(uint64_t addr, uint32_t v){ memcpy((void *)(uintptr_t)addr, &v, 4); }
static void wr_u64(uint64_t addr, uint64_t v){ memcpy((void *)(uintptr_t)addr, &v, 8); }
static uint64_t gptr(const void *p)          { return (uint64_t)(uintptr_t)p; }

static int find_part(const uint8_t *data, uint32_t size, const char *tag, DxbcPart *out) {
    if (size < 32 || rd_u32(data) != fourcc("DXBC")) return 0;
    uint32_t nparts = rd_u32(data + 28);
    uint32_t max_parts = (size - 32) / 4;
    if (nparts > max_parts) nparts = max_parts;
    uint32_t want = fourcc(tag);
    for (uint32_t i = 0; i < nparts; i++) {
        uint32_t pos = 32 + i * 4;
        uint32_t off = rd_u32(data + pos);
        if (off > size - 8) return 0;
        uint32_t psz = rd_u32(data + off + 4);
        if (psz > size - off - 8) return 0;
        if (rd_u32(data + off) == want) {
            out->data = data + off + 8;
            out->size = psz;
            return 1;
        }
    }
    return 0;
}

/* ---------------- RDEF Parsing (SM4 / SM5.0 / SM5.1 RD11) ---------------- */

typedef struct {
    int      sm5;
    uint32_t cb_size;
    uint32_t bind_size;
    uint32_t var_size;
    uint32_t type_size;
    uint32_t member_size;
} RdefLayout;

static int parse_type(const DxbcPart *rdef, const RdefLayout *lay,
                      uint32_t off, int depth, uint32_t *budget, ReflType *out);

static int parse_members(const DxbcPart *rdef, const RdefLayout *lay,
                         uint32_t off, int depth, uint32_t *budget, ReflType *out) {
    if (!out->member_count) return 1;
    if (!fits_array(rdef, off, out->member_count, lay->member_size)) return 0;
    out->members = (ReflType *)calloc(out->member_count, sizeof(ReflType));
    out->member_names = (const char **)calloc(out->member_count, sizeof(const char *));
    if (!out->members || !out->member_names) return 0;
    for (uint32_t i = 0; i < out->member_count; i++) {
        const uint8_t *rec = rdef->data + off + i * lay->member_size;
        out->member_names[i] = str_at(rdef, rd_u32(rec + 0));
        if (!parse_type(rdef, lay, rd_u32(rec + 4), depth + 1, budget, &out->members[i])) return 0;
        out->members[i].offset = rd_u32(rec + 8);
    }
    return 1;
}

static int parse_type(const DxbcPart *rdef, const RdefLayout *lay,
                      uint32_t off, int depth, uint32_t *budget, ReflType *out) {
    if (depth > 32 || !budget || *budget == 0 || !fits(rdef, off, lay->type_size)) return 0;
    (*budget)--;
    const uint8_t *rec = rdef->data + off;
    out->class_       = rd_u16(rec + 0);
    out->type         = rd_u16(rec + 2);
    out->rows         = rd_u16(rec + 4);
    out->columns      = rd_u16(rec + 6);
    out->elements     = rd_u16(rec + 8);
    out->member_count = rd_u16(rec + 10);
    uint32_t mem_off  = rd_u32(rec + 12);
    if (lay->sm5 && lay->type_size >= 36) {
        out->name = str_at(rdef, rd_u32(rec + 32));
    }
    return parse_members(rdef, lay, mem_off, depth, budget, out);
}

static int parse_var(const DxbcPart *rdef, const RdefLayout *lay,
                     const uint8_t *rec, uint32_t *budget, ReflVar *out) {
    out->name         = str_at(rdef, rd_u32(rec + 0));
    out->start_offset = rd_u32(rec + 4);
    out->size         = rd_u32(rec + 8);
    out->flags        = rd_u32(rec + 12);
    uint32_t type_off = rd_u32(rec + 16);
    uint32_t def_off  = rd_u32(rec + 20);
    if (def_off && fits(rdef, def_off, out->size)) {
        out->default_value = rdef->data + def_off;
    }
    if (lay->sm5 && lay->var_size >= 40) {
        out->start_texture = rd_u32(rec + 24);
        out->texture_size  = rd_u32(rec + 28);
        out->start_sampler = rd_u32(rec + 32);
        out->sampler_size  = rd_u32(rec + 36);
    } else {
        out->start_texture = 0xFFFFFFFFu;
        out->start_sampler = 0xFFFFFFFFu;
    }
    out->type = (ReflType *)calloc(1, sizeof(ReflType));
    return out->type && parse_type(rdef, lay, type_off, 0, budget, out->type);
}

static int parse_rdef(const DxbcPart *rdef, ReflObj *obj) {
    if (!fits(rdef, 0, 28)) return 0;
    uint32_t cb_count   = rd_u32(rdef->data + 0);
    uint32_t cb_off     = rd_u32(rdef->data + 4);
    uint32_t bind_count = rd_u32(rdef->data + 8);
    uint32_t bind_off   = rd_u32(rdef->data + 12);
    uint32_t target     = rd_u32(rdef->data + 16);
    obj->rdef_target    = target;
    obj->flags          = rd_u32(rdef->data + 20);
    obj->creator        = str_at(rdef, rd_u32(rdef->data + 24));

    int sm5 = ((target >> 8) & 0xFFu) >= 5;
    RdefLayout lay = {
        .sm5         = sm5,
        .cb_size     = 24,
        .bind_size   = 32,
        .var_size    = sm5 ? 40 : 24,
        .type_size   = sm5 ? 36 : 16,
        .member_size = 12,
    };
    if (sm5 && fits(rdef, 28, 32) && rd_u32(rdef->data + 28) == fourcc("RD11")) {
        uint32_t cbs = rd_u32(rdef->data + 36);
        uint32_t bds = rd_u32(rdef->data + 40);
        uint32_t vrs = rd_u32(rdef->data + 44);
        uint32_t tps = rd_u32(rdef->data + 48);
        uint32_t mbs = rd_u32(rdef->data + 52);
        if (cbs >= 24) lay.cb_size = cbs;
        if (bds >= 32) lay.bind_size = bds;
        if (vrs >= 24) lay.var_size = vrs;
        if (tps >= 16) lay.type_size = tps;
        if (mbs >= 12) lay.member_size = mbs;
    }

    uint32_t type_budget = 16384u;
    if (cb_count) {
        if (!fits_array(rdef, cb_off, cb_count, lay.cb_size)) return 0;
        obj->cbs = (ReflCB *)calloc(cb_count, sizeof(ReflCB));
        if (!obj->cbs) return 0;
        obj->cb_count = cb_count;
        for (uint32_t i = 0; i < cb_count; i++) {
            const uint8_t *rec = rdef->data + cb_off + i * lay.cb_size;
            ReflCB *cb = &obj->cbs[i];
            cb->name      = str_at(rdef, rd_u32(rec + 0));
            cb->var_count = rd_u32(rec + 4);
            uint32_t voff = rd_u32(rec + 8);
            cb->size      = rd_u32(rec + 12);
            cb->flags     = rd_u32(rec + 16);
            cb->type      = rd_u32(rec + 20);
            if (!cb->var_count) continue;
            if (!fits_array(rdef, voff, cb->var_count, lay.var_size)) return 0;
            cb->vars = (ReflVar *)calloc(cb->var_count, sizeof(ReflVar));
            if (!cb->vars) return 0;
            for (uint32_t k = 0; k < cb->var_count; k++) {
                cb->vars[k].buffer = cb;
                if (!parse_var(rdef, &lay, rdef->data + voff + k * lay.var_size, &type_budget, &cb->vars[k])) {
                    return 0;
                }
            }
        }
    }

    if (bind_count) {
        if (!fits_array(rdef, bind_off, bind_count, lay.bind_size)) return 0;
        obj->bindings = (ReflBinding *)calloc(bind_count, sizeof(ReflBinding));
        if (!obj->bindings) return 0;
        obj->binding_count = bind_count;
        for (uint32_t i = 0; i < bind_count; i++) {
            const uint8_t *rec = rdef->data + bind_off + i * lay.bind_size;
            ReflBinding *b = &obj->bindings[i];
            b->name        = str_at(rdef, rd_u32(rec + 0));
            b->type        = rd_u32(rec + 4);
            b->return_type = rd_u32(rec + 8);
            b->dimension   = rd_u32(rec + 12);
            b->num_samples = rd_u32(rec + 16);
            b->bind_point  = rd_u32(rec + 20);
            b->bind_count  = rd_u32(rec + 24);
            b->flags       = rd_u32(rec + 28);
            if (lay.bind_size >= 40) {
                b->space = rd_u32(rec + 32);
                b->uid   = rd_u32(rec + 36);
            } else {
                b->space = 0;
                b->uid   = b->bind_point;
            }
        }
    }
    return 1;
}

/* ---------------- Signature Parsing ---------------- */

typedef enum { SIG_PLAIN, SIG_STREAM, SIG_STREAM_PREC } SigForm;

static int parse_sig(const DxbcPart *part, SigForm form, ReflSig *out) {
    if (!fits(part, 0, 8)) return 0;
    uint32_t count = rd_u32(part->data + 0);
    uint32_t off   = rd_u32(part->data + 4);
    uint32_t esz   = (form == SIG_PLAIN) ? 24 : (form == SIG_STREAM ? 28 : 32);
    if (!count) return 1;
    if (!fits_array(part, off, count, esz)) return 0;
    out->params = (ReflParam *)calloc(count, sizeof(ReflParam));
    if (!out->params) return 0;
    out->count = count;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *el = part->data + off + i * esz;
        ReflParam *p = &out->params[i];
        if (form != SIG_PLAIN) {
            p->stream = rd_u32(el);
            el += 4;
        }
        p->semantic_name  = str_at(part, rd_u32(el + 0));
        p->semantic_index = rd_u32(el + 4);
        p->system_value   = rd_u32(el + 8);
        p->component_type = rd_u32(el + 12);
        p->register_index = rd_u32(el + 16);
        p->mask           = el[20];
        p->rw_mask        = el[21];
        if (form == SIG_STREAM_PREC) {
            p->min_precision = rd_u32(el + 24);
        }
    }
    return 1;
}

static int parse_any_sig(const uint8_t *data, uint32_t size,
                         const char *plain, const char *with_stream,
                         const char *with_prec, ReflSig *out) {
    DxbcPart part;
    if (with_prec && find_part(data, size, with_prec, &part))
        return parse_sig(&part, SIG_STREAM_PREC, out);
    if (with_stream && find_part(data, size, with_stream, &part))
        return parse_sig(&part, SIG_STREAM, out);
    if (find_part(data, size, plain, &part))
        return parse_sig(&part, SIG_PLAIN, out);
    return 1;
}

/* ---------------- SHEX/SHDR & STAT Parsing ---------------- */

static void parse_shex_info(const uint8_t *data, uint32_t size, ReflObj *obj) {
    DxbcPart part;
    if (!find_part(data, size, "SHEX", &part) && !find_part(data, size, "SHDR", &part)) {
        /* Fallback: map RDEF target to D3D shader version encoding. */
        uint32_t t = (obj->rdef_target >> 16) & 0xFFFFu;
        uint32_t maj = (obj->rdef_target >> 8) & 0xFFu;
        uint32_t min = obj->rdef_target & 0xFFu;
        uint32_t st = 0;
        if (t == 0xFFFFu) st = 0;      /* PS */
        else if (t == 0xFFFEu) st = 1; /* VS */
        else if (t == 0x4753u) st = 2; /* GS */
        else if (t == 0x4853u) st = 3; /* HS */
        else if (t == 0x4453u) st = 4; /* DS */
        else if (t == 0x4353u) st = 5; /* CS */
        if (obj->rdef_target) obj->version = (st << 16) | ((maj & 0xFu) << 4) | (min & 0xFu);
        return;
    }
    if (part.size < 4) return;
    obj->version = rd_u32(part.data);
    if (part.size < 8) return;
    uint32_t num_dw = rd_u32(part.data + 4);
    uint32_t avail_dw = part.size / 4;
    if (num_dw > avail_dw) num_dw = avail_dw;
    for (uint32_t i = 2; i < num_dw; ) {
        uint32_t tok = rd_u32(part.data + i * 4);
        uint32_t op  = tok & 0x7FFu;
        uint32_t len = (tok >> 24) & 0x7Fu;
        if (op == 0x35u) { /* D3D10_SB_OPCODE_CUSTOMDATA */
            if (i + 1 >= num_dw) break;
            uint32_t clen = rd_u32(part.data + (i + 1) * 4);
            if (clen == 0 || clen > num_dw - i) break;
            i += clen;
            continue;
        }
        if (len == 0 || len > num_dw - i) break;
        if (op == 0x9Bu && i + 3 < num_dw) { /* D3D11_SB_OPCODE_DCL_THREAD_GROUP */
            obj->tg_size[0] = rd_u32(part.data + (i + 1) * 4);
            obj->tg_size[1] = rd_u32(part.data + (i + 2) * 4);
            obj->tg_size[2] = rd_u32(part.data + (i + 3) * 4);
            break;
        }
        i += len;
    }
}

static void parse_stat(const uint8_t *data, uint32_t size, ReflStats *st) {
    DxbcPart part;
    if (!find_part(data, size, "STAT", &part) || part.size < 116) return;
    const uint8_t *p = part.data;
    st->instruction_count      = rd_u32(p + 0x00);
    st->temp_reg_count         = rd_u32(p + 0x04);
    st->def_count              = rd_u32(p + 0x08);
    st->dcl_count              = rd_u32(p + 0x0C);
    st->float_count            = rd_u32(p + 0x10);
    st->int_count              = rd_u32(p + 0x14);
    st->uint_count             = rd_u32(p + 0x18);
    st->static_flow_count      = rd_u32(p + 0x1C);
    st->dynamic_flow_count     = rd_u32(p + 0x20);
    st->macro_count            = rd_u32(p + 0x24);
    st->temp_array_count       = rd_u32(p + 0x28);
    st->array_count            = rd_u32(p + 0x2C);
    st->cut_count              = rd_u32(p + 0x30);
    st->emit_count             = rd_u32(p + 0x34);
    st->tex_normal_count       = rd_u32(p + 0x38);
    st->tex_load_count         = rd_u32(p + 0x3C);
    st->tex_comp_count         = rd_u32(p + 0x40);
    st->tex_bias_count         = rd_u32(p + 0x44);
    st->tex_grad_count         = rd_u32(p + 0x48);
    st->mov_count              = rd_u32(p + 0x4C);
    st->movc_count             = rd_u32(p + 0x50);
    st->conv_count             = rd_u32(p + 0x54);
    st->input_primitive        = rd_u32(p + 0x5C);
    st->gs_output_topology     = rd_u32(p + 0x60);
    st->gs_max_output_vertices = rd_u32(p + 0x64);
    st->is_sample_freq         = rd_u32(p + 0x70);
    if (part.size >= 148) {
        st->gs_instance_count   = rd_u32(p + 0x74);
        st->control_points      = rd_u32(p + 0x78);
        st->hs_output_primitive = rd_u32(p + 0x7C);
        st->hs_partitioning     = rd_u32(p + 0x80);
        st->tess_domain         = rd_u32(p + 0x84);
        st->barrier_count       = rd_u32(p + 0x88);
        st->interlocked_count   = rd_u32(p + 0x8C);
        st->tex_store_count     = rd_u32(p + 0x90);
    }
}

static void free_type(ReflType *t) {
    if (!t) return;
    for (uint32_t i = 0; t->members && i < t->member_count; i++) {
        free_type(&t->members[i]);
    }
    free(t->members);
    free(t->member_names);
}

static void free_refl(ReflObj *obj) {
    if (!obj) return;
    for (uint32_t i = 0; obj->cbs && i < obj->cb_count; i++) {
        ReflCB *cb = &obj->cbs[i];
        for (uint32_t k = 0; cb->vars && k < cb->var_count; k++) {
            free_type(cb->vars[k].type);
            free(cb->vars[k].type);
        }
        free(cb->vars);
    }
    free(obj->cbs);
    free(obj->bindings);
    free(obj->inputs.params);
    free(obj->outputs.params);
    free(obj->patch_constants.params);
    free(obj->container);
    free(obj);
}

static ReflObj *parse_dxbc_reflection(const uint8_t *data, uint32_t size, int is_d3d12) {
    if (size < 32 || rd_u32(data) != fourcc("DXBC")) return NULL;
    if (rd_u32(data + 24) > size) return NULL;
    ReflObj *obj = (ReflObj *)calloc(1, sizeof(ReflObj));
    if (!obj) return NULL;
    obj->is_d3d12 = is_d3d12;
    obj->container = (uint8_t *)malloc(size);
    if (!obj->container) { free(obj); return NULL; }
    memcpy(obj->container, data, size);

    DxbcPart rdef;
    int ok = 1;
    if (find_part(obj->container, size, "RDEF", &rdef)) {
        ok = parse_rdef(&rdef, obj);
    }
    ok = ok && parse_any_sig(obj->container, size, "ISGN", NULL,   "ISG1", &obj->inputs);
    ok = ok && parse_any_sig(obj->container, size, "OSGN", "OSG5", "OSG1", &obj->outputs);
    ok = ok && parse_any_sig(obj->container, size, "PCSG", NULL,   "PSG1", &obj->patch_constants);
    if (!ok) {
        free_refl(obj);
        return NULL;
    }
    parse_shex_info(obj->container, size, obj);
    parse_stat(obj->container, size, &obj->stats);
    return obj;
}

/* ---------------- COM Vtables (Lazy Post-Init) ---------------- */

static uint64_t g_vt_refl[22];
static uint64_t g_vt_cb[3];
static uint64_t g_vt_var[4];
static uint64_t g_vt_type[11];
static ReflCB   g_invalid_cb;
static ReflVar  g_invalid_var;
static ReflType g_invalid_type;
static pthread_once_t g_vt_once = PTHREAD_ONCE_INIT;

static int names_eq(const char *a, uint64_t b_va) {
    return a && b_va && strcmp(a, (const char *)(uintptr_t)b_va) == 0;
}

static void r_QueryInterface(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    uint64_t iid_va = c->rdx;
    uint64_t out_va = c->r8;
    if (!out_va) { c->rax = DR_E_INVALIDARG; return; }
    if (!iid_va) { wr_u64(out_va, 0); c->rax = DR_E_INVALIDARG; return; }
    const uint8_t *iid = (const uint8_t *)(uintptr_t)iid_va;
    const uint8_t *want = obj->is_d3d12 ? kIID_ID3D12ShaderReflection : kIID_ID3D11ShaderReflection;
    if (memcmp(iid, want, 16) == 0 || memcmp(iid, kIID_IUnknown, 16) == 0) {
        atomic_fetch_add(&obj->refs, 1);
        wr_u64(out_va, c->rcx);
        c->rax = DR_S_OK;
        return;
    }
    wr_u64(out_va, 0);
    c->rax = DR_E_NOINTERFACE;
}

static void r_AddRef(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    c->rax = atomic_fetch_add(&obj->refs, 1) + 1;
}

static void r_Release(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    uint32_t left = atomic_fetch_sub(&obj->refs, 1) - 1;
    if (!left) free_refl(obj);
    c->rax = left;
}

/* D3D12_SHADER_DESC / D3D11_SHADER_DESC (160 bytes) */
static void r_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx;
    if (!d) { c->rax = DR_E_FAIL; return; }
    memset((void *)(uintptr_t)d, 0, 160);
    const ReflStats *st = &obj->stats;
    wr_u32(d + 0x00, obj->version);
    wr_u64(d + 0x08, gptr(obj->creator));
    wr_u32(d + 0x10, obj->flags);
    wr_u32(d + 0x14, obj->cb_count);
    wr_u32(d + 0x18, obj->binding_count);
    wr_u32(d + 0x1C, obj->inputs.count);
    wr_u32(d + 0x20, obj->outputs.count);
    wr_u32(d + 0x24, st->instruction_count);
    wr_u32(d + 0x28, st->temp_reg_count);
    wr_u32(d + 0x2C, st->temp_array_count);
    wr_u32(d + 0x30, st->def_count);
    wr_u32(d + 0x34, st->dcl_count);
    wr_u32(d + 0x38, st->tex_normal_count);
    wr_u32(d + 0x3C, st->tex_load_count);
    wr_u32(d + 0x40, st->tex_comp_count);
    wr_u32(d + 0x44, st->tex_bias_count);
    wr_u32(d + 0x48, st->tex_grad_count);
    wr_u32(d + 0x4C, st->float_count);
    wr_u32(d + 0x50, st->int_count);
    wr_u32(d + 0x54, st->uint_count);
    wr_u32(d + 0x58, st->static_flow_count);
    wr_u32(d + 0x5C, st->dynamic_flow_count);
    wr_u32(d + 0x60, st->macro_count);
    wr_u32(d + 0x64, st->array_count);
    wr_u32(d + 0x68, st->cut_count);
    wr_u32(d + 0x6C, st->emit_count);
    wr_u32(d + 0x70, st->gs_output_topology);
    wr_u32(d + 0x74, st->gs_max_output_vertices);
    wr_u32(d + 0x78, st->input_primitive);
    wr_u32(d + 0x7C, obj->patch_constants.count);
    wr_u32(d + 0x80, st->gs_instance_count);
    wr_u32(d + 0x84, st->control_points);
    wr_u32(d + 0x88, st->hs_output_primitive);
    wr_u32(d + 0x8C, st->hs_partitioning);
    wr_u32(d + 0x90, st->tess_domain);
    wr_u32(d + 0x94, st->barrier_count);
    wr_u32(d + 0x98, st->interlocked_count);
    wr_u32(d + 0x9C, st->tex_store_count);
    c->rax = DR_S_OK;
}

static void r_GetCBByIndex(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    uint32_t idx = (uint32_t)c->rdx;
    c->rax = gptr(idx < obj->cb_count ? &obj->cbs[idx] : &g_invalid_cb);
}

static void r_GetCBByName(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    for (uint32_t i = 0; i < obj->cb_count; i++) {
        if (names_eq(obj->cbs[i].name, c->rdx)) {
            c->rax = gptr(&obj->cbs[i]);
            return;
        }
    }
    c->rax = gptr(&g_invalid_cb);
}

static void write_binding(uint64_t d, const ReflBinding *b, int is_d3d12) {
    memset((void *)(uintptr_t)d, 0, is_d3d12 ? 48 : 36);
    wr_u64(d + 0x00, gptr(b->name));
    wr_u32(d + 0x08, b->type);
    wr_u32(d + 0x0C, b->bind_point);
    wr_u32(d + 0x10, b->bind_count);
    wr_u32(d + 0x14, b->flags);
    wr_u32(d + 0x18, b->return_type);
    wr_u32(d + 0x1C, b->dimension);
    wr_u32(d + 0x20, b->num_samples);
    if (is_d3d12) {
        wr_u32(d + 0x24, b->space);
        wr_u32(d + 0x28, b->uid);
    }
}

static void r_GetBindingDesc(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    uint32_t idx = (uint32_t)c->rdx;
    if (!c->r8 || idx >= obj->binding_count) { c->rax = DR_E_INVALIDARG; return; }
    write_binding(c->r8, &obj->bindings[idx], obj->is_d3d12);
    c->rax = DR_S_OK;
}

static void r_GetBindingDescByName(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    if (!c->r8) { c->rax = DR_E_INVALIDARG; return; }
    for (uint32_t i = 0; i < obj->binding_count; i++) {
        if (names_eq(obj->bindings[i].name, c->rdx)) {
            write_binding(c->r8, &obj->bindings[i], obj->is_d3d12);
            c->rax = DR_S_OK;
            return;
        }
    }
    c->rax = DR_E_INVALIDARG;
}

static void write_param(CPU64 *c, const ReflSig *sig) {
    uint32_t idx = (uint32_t)c->rdx;
    uint64_t d = c->r8;
    if (!d || idx >= sig->count) { c->rax = DR_E_INVALIDARG; return; }
    const ReflParam *p = &sig->params[idx];
    memset((void *)(uintptr_t)d, 0, 40);
    wr_u64(d + 0x00, gptr(p->semantic_name));
    wr_u32(d + 0x08, p->semantic_index);
    wr_u32(d + 0x0C, p->register_index);
    wr_u32(d + 0x10, p->system_value);
    wr_u32(d + 0x14, p->component_type);
    wr_u8(d + 0x18,  p->mask);
    wr_u8(d + 0x19,  p->rw_mask);
    wr_u32(d + 0x1C, p->stream);
    wr_u32(d + 0x20, p->min_precision);
    c->rax = DR_S_OK;
}

static void r_GetInputParam(CPU64 *c, void *ud)  { (void)ud; write_param(c, &((ReflObj *)(uintptr_t)c->rcx)->inputs); }
static void r_GetOutputParam(CPU64 *c, void *ud) { (void)ud; write_param(c, &((ReflObj *)(uintptr_t)c->rcx)->outputs); }
static void r_GetPatchParam(CPU64 *c, void *ud)  { (void)ud; write_param(c, &((ReflObj *)(uintptr_t)c->rcx)->patch_constants); }

static void r_GetVarByName(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    for (uint32_t i = 0; i < obj->cb_count; i++) {
        ReflCB *cb = &obj->cbs[i];
        for (uint32_t k = 0; k < cb->var_count; k++) {
            if (names_eq(cb->vars[k].name, c->rdx)) {
                c->rax = gptr(&cb->vars[k]);
                return;
            }
        }
    }
    c->rax = gptr(&g_invalid_var);
}

static void r_GetMovCount(CPU64 *c, void *ud)    { (void)ud; c->rax = ((ReflObj *)(uintptr_t)c->rcx)->stats.mov_count; }
static void r_GetMovcCount(CPU64 *c, void *ud)   { (void)ud; c->rax = ((ReflObj *)(uintptr_t)c->rcx)->stats.movc_count; }
static void r_GetConvCount(CPU64 *c, void *ud)   { (void)ud; c->rax = ((ReflObj *)(uintptr_t)c->rcx)->stats.conv_count; }
static void r_GetBitwiseCount(CPU64 *c, void *ud){ (void)ud; c->rax = ((ReflObj *)(uintptr_t)c->rcx)->stats.bitwise_count; }
static void r_GetGSInputPrim(CPU64 *c, void *ud) { (void)ud; c->rax = ((ReflObj *)(uintptr_t)c->rcx)->stats.input_primitive; }
static void r_IsSampleFreq(CPU64 *c, void *ud)   { (void)ud; c->rax = ((ReflObj *)(uintptr_t)c->rcx)->stats.is_sample_freq; }
static void r_RetZero(CPU64 *c, void *ud)        { (void)ud; c->rax = 0; }

static void r_GetMinFeatureLevel(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    if (!c->rdx) { c->rax = DR_E_INVALIDARG; return; }
    uint32_t maj = (obj->version >> 4) & 0xFu;
    wr_u32(c->rdx, maj >= 5 ? 0xB000u : 0xA000u);
    c->rax = DR_S_OK;
}

static void r_GetThreadGroupSize(CPU64 *c, void *ud) {
    (void)ud;
    ReflObj *obj = (ReflObj *)(uintptr_t)c->rcx;
    if (c->rdx) wr_u32(c->rdx, obj->tg_size[0]);
    if (c->r8)  wr_u32(c->r8,  obj->tg_size[1]);
    if (c->r9)  wr_u32(c->r9,  obj->tg_size[2]);
    c->rax = (uint64_t)obj->tg_size[0] * obj->tg_size[1] * obj->tg_size[2];
}

/* ID3D1xShaderReflectionConstantBuffer */
static void cb_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    ReflCB *cb = (ReflCB *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx;
    if (cb == &g_invalid_cb || !d) { c->rax = DR_E_FAIL; return; }
    memset((void *)(uintptr_t)d, 0, 24);
    wr_u64(d + 0x00, gptr(cb->name));
    wr_u32(d + 0x08, cb->type);
    wr_u32(d + 0x0C, cb->var_count);
    wr_u32(d + 0x10, cb->size);
    wr_u32(d + 0x14, cb->flags);
    c->rax = DR_S_OK;
}

static void cb_GetVarByIndex(CPU64 *c, void *ud) {
    (void)ud;
    ReflCB *cb = (ReflCB *)(uintptr_t)c->rcx;
    uint32_t idx = (uint32_t)c->rdx;
    c->rax = gptr(idx < cb->var_count ? &cb->vars[idx] : &g_invalid_var);
}

static void cb_GetVarByName(CPU64 *c, void *ud) {
    (void)ud;
    ReflCB *cb = (ReflCB *)(uintptr_t)c->rcx;
    for (uint32_t k = 0; k < cb->var_count; k++) {
        if (names_eq(cb->vars[k].name, c->rdx)) {
            c->rax = gptr(&cb->vars[k]);
            return;
        }
    }
    c->rax = gptr(&g_invalid_var);
}

/* ID3D1xShaderReflectionVariable */
static void var_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    ReflVar *v = (ReflVar *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx;
    if (v == &g_invalid_var || !d) { c->rax = DR_E_FAIL; return; }
    memset((void *)(uintptr_t)d, 0, 48);
    wr_u64(d + 0x00, gptr(v->name));
    wr_u32(d + 0x08, v->start_offset);
    wr_u32(d + 0x0C, v->size);
    wr_u32(d + 0x10, v->flags);
    wr_u64(d + 0x18, gptr(v->default_value));
    wr_u32(d + 0x20, v->start_texture);
    wr_u32(d + 0x24, v->texture_size);
    wr_u32(d + 0x28, v->start_sampler);
    wr_u32(d + 0x2C, v->sampler_size);
    c->rax = DR_S_OK;
}

static void var_GetType(CPU64 *c, void *ud) {
    (void)ud;
    ReflVar *v = (ReflVar *)(uintptr_t)c->rcx;
    c->rax = gptr(v->type ? v->type : &g_invalid_type);
}

static void var_GetBuffer(CPU64 *c, void *ud) {
    (void)ud;
    ReflVar *v = (ReflVar *)(uintptr_t)c->rcx;
    c->rax = gptr(v->buffer ? v->buffer : &g_invalid_cb);
}

static void var_GetInterfaceSlot(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = 0xFFFFFFFFu;
}

/* ID3D1xShaderReflectionType */
static void type_GetDesc(CPU64 *c, void *ud) {
    (void)ud;
    ReflType *t = (ReflType *)(uintptr_t)c->rcx;
    uint64_t d = c->rdx;
    if (t == &g_invalid_type || !d) { c->rax = DR_E_FAIL; return; }
    memset((void *)(uintptr_t)d, 0, 40);
    wr_u32(d + 0x00, t->class_);
    wr_u32(d + 0x04, t->type);
    wr_u32(d + 0x08, t->rows);
    wr_u32(d + 0x0C, t->columns);
    wr_u32(d + 0x10, t->elements);
    wr_u32(d + 0x14, t->member_count);
    wr_u32(d + 0x18, t->offset);
    wr_u64(d + 0x20, gptr(t->name));
    c->rax = DR_S_OK;
}

static void type_GetMemberByIndex(CPU64 *c, void *ud) {
    (void)ud;
    ReflType *t = (ReflType *)(uintptr_t)c->rcx;
    uint32_t idx = (uint32_t)c->rdx;
    c->rax = gptr(idx < t->member_count ? &t->members[idx] : &g_invalid_type);
}

static void type_GetMemberByName(CPU64 *c, void *ud) {
    (void)ud;
    ReflType *t = (ReflType *)(uintptr_t)c->rcx;
    for (uint32_t i = 0; i < t->member_count; i++) {
        if (names_eq(t->member_names[i], c->rdx)) {
            c->rax = gptr(&t->members[i]);
            return;
        }
    }
    c->rax = gptr(&g_invalid_type);
}

static void type_GetMemberName(CPU64 *c, void *ud) {
    (void)ud;
    ReflType *t = (ReflType *)(uintptr_t)c->rcx;
    uint32_t idx = (uint32_t)c->rdx;
    c->rax = gptr(idx < t->member_count ? t->member_names[idx] : NULL);
}

static void type_GetNull(CPU64 *c, void *ud)   { (void)ud; c->rax = gptr(&g_invalid_type); }
static void type_NotImpl(CPU64 *c, void *ud)   { (void)ud; c->rax = DR_E_FAIL; }

static void init_vtables(void) {
    static const RTShimFn refl_fns[22] = {
        r_QueryInterface,
        r_AddRef,
        r_Release,
        r_GetDesc,
        r_GetCBByIndex,
        r_GetCBByName,
        r_GetBindingDesc,
        r_GetInputParam,
        r_GetOutputParam,
        r_GetPatchParam,
        r_GetVarByName,
        r_GetBindingDescByName,
        r_GetMovCount,
        r_GetMovcCount,
        r_GetConvCount,
        r_GetBitwiseCount,
        r_GetGSInputPrim,
        r_IsSampleFreq,
        r_RetZero,             /* GetNumInterfaceSlots */
        r_GetMinFeatureLevel,
        r_GetThreadGroupSize,
        r_RetZero,             /* GetRequiresFlags */
    };
    static const RTShimFn cb_fns[3] = { cb_GetDesc, cb_GetVarByIndex, cb_GetVarByName };
    static const RTShimFn var_fns[4] = { var_GetDesc, var_GetType, var_GetBuffer, var_GetInterfaceSlot };
    static const RTShimFn type_fns[11] = {
        type_GetDesc,
        type_GetMemberByIndex,
        type_GetMemberByName,
        type_GetMemberName,
        type_NotImpl,          /* IsEqual */
        type_GetNull,          /* GetSubType */
        type_GetNull,          /* GetBaseClass */
        r_RetZero,             /* GetNumInterfaces */
        type_GetNull,          /* GetInterfaceByIndex */
        type_NotImpl,          /* IsOfType */
        type_NotImpl,          /* ImplementsInterface */
    };
    for (int i = 0; i < 22; i++) g_vt_refl[i] = rt_alloc_dynamic_thunk("ID3DShaderReflection", refl_fns[i], NULL);
    for (int i = 0; i < 3; i++)  g_vt_cb[i]   = rt_alloc_dynamic_thunk("ID3DShaderReflectionCB", cb_fns[i], NULL);
    for (int i = 0; i < 4; i++)  g_vt_var[i]  = rt_alloc_dynamic_thunk("ID3DShaderReflectionVar", var_fns[i], NULL);
    for (int i = 0; i < 11; i++) g_vt_type[i] = rt_alloc_dynamic_thunk("ID3DShaderReflectionType", type_fns[i], NULL);
    g_invalid_cb.vtable   = gptr(g_vt_cb);
    g_invalid_var.vtable  = gptr(g_vt_var);
    g_invalid_type.vtable = gptr(g_vt_type);
}

static void bind_type_vtables(ReflType *t) {
    t->vtable = gptr(g_vt_type);
    for (uint32_t i = 0; t->members && i < t->member_count; i++) {
        bind_type_vtables(&t->members[i]);
    }
}

static void bind_all_vtables(ReflObj *obj) {
    obj->vtable = gptr(g_vt_refl);
    for (uint32_t i = 0; i < obj->cb_count; i++) {
        ReflCB *cb = &obj->cbs[i];
        cb->vtable = gptr(g_vt_cb);
        for (uint32_t k = 0; k < cb->var_count; k++) {
            cb->vars[k].vtable = gptr(g_vt_var);
            if (cb->vars[k].type) bind_type_vtables(cb->vars[k].type);
        }
    }
}

/* ---------------- Public Entrypoints ---------------- */

void w_D3DReflect(CPU64 *c, void *ud) {
    (void)ud;
    pthread_once(&g_vt_once, init_vtables);

    uint64_t src_va = c->rcx;
    size_t   src_sz = (size_t)c->rdx;
    uint64_t iid_va = c->r8;
    uint64_t out_va = c->r9;

    if (!out_va) { c->rax = DR_E_INVALIDARG; return; }
    wr_u64(out_va, 0);
    if (!src_va || !iid_va) { c->rax = DR_E_INVALIDARG; return; }
    if (src_sz < 32 || src_sz > 0x10000000u) { c->rax = DR_E_FAIL; return; }

    const uint8_t *iid = (const uint8_t *)(uintptr_t)iid_va;
    int is_d3d12 = -1;
    if (memcmp(iid, kIID_ID3D12ShaderReflection, 16) == 0) {
        is_d3d12 = 1;
    } else if (memcmp(iid, kIID_ID3D11ShaderReflection, 16) == 0 || memcmp(iid, kIID_IUnknown, 16) == 0) {
        is_d3d12 = 0;
    } else {
        c->rax = DR_E_NOINTERFACE;
        return;
    }

    ReflObj *obj = parse_dxbc_reflection((const uint8_t *)(uintptr_t)src_va, (uint32_t)src_sz, is_d3d12);
    if (getenv("ELF64_D3D12_TRACE")) {
        static int s_refl_n = 0;
        uint64_t ret = c->rsp > 0x10000ULL ? *(const uint64_t *)(uintptr_t)c->rsp : 0;
        if (s_refl_n++ < 15 || !obj) {
            fprintf(stderr, "[d3dreflect] D3DReflect(sz=%zu, d3d12=%d, ret=0x%llx) -> %s",
                    src_sz, is_d3d12, (unsigned long long)ret, obj ? "S_OK" : "E_FAIL");
            if (obj) {
                fprintf(stderr, " ver=0x%x cb=%u bind=%u tg=%ux%ux%u",
                        obj->version, obj->cb_count, obj->binding_count,
                        obj->tg_size[0], obj->tg_size[1], obj->tg_size[2]);
            }
            fprintf(stderr, "\n");
        }
    }
    if (!obj) { c->rax = DR_E_FAIL; return; }
    atomic_init(&obj->refs, 1);
    bind_all_vtables(obj);
    wr_u64(out_va, gptr(obj));
    c->rax = DR_S_OK;
}
