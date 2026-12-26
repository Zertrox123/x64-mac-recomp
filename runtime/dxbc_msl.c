#include "dxbc_msl.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_appendf(StrBuf *sb, const char *fmt, ...) {
    va_list ap, again;
    va_start(ap, fmt);
    va_copy(again, ap);
    int n = vsnprintf(sb->data ? sb->data + sb->len : NULL, sb->cap - sb->len, fmt, ap);
    va_end(ap);
    if (n > 0 && sb->len + (size_t)n + 1 > sb->cap) {
        size_t ncap = sb->cap ? sb->cap * 2 : 4096;
        while (ncap < sb->len + (size_t)n + 1) ncap *= 2;
        sb->data = (char *)realloc(sb->data, ncap);
        sb->cap = ncap;
        vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, again);
    }
    va_end(again);
    if (n > 0) sb->len += (size_t)n;
}

static uint32_t rd32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static void parse_sig(const uint8_t *payload, uint32_t sz, DxbcSigElem *arr, int *out_n, int v1) {
    *out_n = 0;
    if (sz < 8) return;
    uint32_t count = rd32(payload);
    if (count > 32) count = 32;
    uint32_t stride = v1 ? 32U : 24U;
    uint32_t base = v1 ? 4U : 0U; /* ISG1/OSG1 prefix each element with uint32 Stream */
    for (uint32_t i = 0; i < count; i++) {
        uint32_t off = 8 + i * stride;
        if (off + stride > sz) break;
        uint32_t name_off = rd32(payload + off + base + 0);
        arr[i].semantic_index = rd32(payload + off + base + 4);
        arr[i].sys_val = rd32(payload + off + base + 8);
        arr[i].comp_type = rd32(payload + off + base + 12);
        arr[i].reg = rd32(payload + off + base + 16);
        arr[i].mask = payload[off + base + 20];
        if (name_off < sz) {
            size_t nlen = strnlen((const char *)(payload + name_off), (size_t)(sz - name_off));
            snprintf(arr[i].semantic, sizeof(arr[i].semantic), "%.*s", (int)nlen, (const char *)(payload + name_off));
        } else {
            arr[i].semantic[0] = '\0';
        }
        (*out_n)++;
    }
}

typedef struct {
    uint32_t reg_type;
    uint32_t idx[2];
    uint32_t idx_dim;
    int      rel_dim[2];
    uint32_t rel_reg[2];
    uint32_t rel_comp[2];
    uint32_t sel_mode;
    uint32_t mask;
    uint32_t swizzle;
    uint32_t select1;
    uint32_t mod; /* 1=neg, 2=abs, 3=abs_neg */
    uint32_t imm_u[4];
    float    imm[4];
    int      imm_count;
} DxbcOp;

static size_t decode_operand(const uint32_t *toks, size_t pos, size_t end, DxbcOp *op) {
    memset(op, 0, sizeof(*op));
    if (pos >= end) return pos;
    uint32_t t = toks[pos++];
    uint32_t num_comps = t & 3U;
    op->sel_mode = (t >> 2) & 3U;
    if (op->sel_mode == 0)      op->mask = (t >> 4) & 0xFU;
    else if (op->sel_mode == 1) op->swizzle = (t >> 4) & 0xFFU;
    else if (op->sel_mode == 2) op->select1 = (t >> 4) & 3U;
    op->reg_type = (t >> 12) & 0xFFU;
    op->idx_dim = (t >> 20) & 3U;
    int extended = (int)((t >> 31) & 1U);
    while (extended && pos < end) {
        uint32_t ext = toks[pos++];
        if ((ext & 0x3FU) == 1U) op->mod = (ext >> 6) & 3U;
        extended = (int)((ext >> 31) & 1U);
    }
    for (uint32_t d = 0; d < op->idx_dim; d++) {
        uint32_t rep = (t >> (22 + d * 3)) & 7U;
        DxbcOp scratch_op;
        uint32_t *dst_idx = (d < 2) ? &op->idx[d] : &scratch_op.idx[0];
        if (rep == 0 && pos < end) {
            *dst_idx = toks[pos++];
        } else if (rep == 1 && pos + 1 < end) {
            *dst_idx = toks[pos++]; pos++;
        } else if (rep == 2 && pos < end) {
            DxbcOp sub;
            pos = decode_operand(toks, pos, end, &sub);
            if (d < 2) {
                op->rel_dim[d] = 1;
                op->rel_reg[d] = sub.idx[0];
                op->rel_comp[d] = (sub.sel_mode == 2) ? sub.select1 : (sub.swizzle & 3U);
            }
        } else if (rep == 3 && pos < end) {
            *dst_idx = toks[pos++];
            DxbcOp sub;
            pos = decode_operand(toks, pos, end, &sub);
            if (d < 2) {
                op->rel_dim[d] = 1;
                op->rel_reg[d] = sub.idx[0];
                op->rel_comp[d] = (sub.sel_mode == 2) ? sub.select1 : (sub.swizzle & 3U);
            }
        }
    }
    if (op->reg_type == 4) { /* IMM32 */
        op->imm_count = (num_comps == 2) ? 4 : 1;
        for (int i = 0; i < op->imm_count && pos < end; i++) {
            uint32_t u = toks[pos++];
            op->imm_u[i] = u;
            memcpy(&op->imm[i], &u, 4);
        }
    }
    return pos;
}

/* SV_RenderTargetArrayIndex written by a vertex shader picks the slice that the triangle lands in. */
static const DxbcSigElem *vs_layer_output(const DxbcTranslated *out) {
    for (int i = 0; i < out->num_outputs; i++)
        if (out->outputs[i].sys_val == 4 || strcasecmp(out->outputs[i].semantic, "SV_RENDERTARGETARRAYINDEX") == 0) return &out->outputs[i];
    return NULL;
}
static void emit_vs_layer(StrBuf *sb, const DxbcTranslated *out) {
    const DxbcSigElem *e = vs_layer_output(out);
    int k = 0;
    if (!e) return;
    while (k < 3 && !(e->mask & (1U << k))) k++;
    sb_appendf(sb, "    _out._layer = as_type<uint>(o%u.%c);\n", e->reg & 31U, "xyzw"[k]);
}
static void emit_ps_return(StrBuf *sb, int rt_count, int writes_depth) {
    if (rt_count == 1 && !writes_depth) { sb_appendf(sb, "    return o0;\n"); return; }
    sb_appendf(sb, "    PSOut _pout;\n");
    for (int i = 0; i < rt_count; i++) sb_appendf(sb, "    _pout.o%d = o%d;\n", i, i);
    if (writes_depth) sb_appendf(sb, "    _pout._depth = _odepth.x;\n");
    sb_appendf(sb, "    return _pout;\n");
}

static void fmt_swizzle(const DxbcOp *op, char out[8]) {
    static const char ch[4] = {'x', 'y', 'z', 'w'};
    if (op->sel_mode == 1) {
        out[0] = ch[(op->swizzle >> 0) & 3];
        out[1] = ch[(op->swizzle >> 2) & 3];
        out[2] = ch[(op->swizzle >> 4) & 3];
        out[3] = ch[(op->swizzle >> 6) & 3];
        out[4] = '\0';
    } else if (op->sel_mode == 2) {
        char c = ch[op->select1 & 3];
        out[0] = c; out[1] = c; out[2] = c; out[3] = c; out[4] = '\0';
    } else {
        strcpy(out, "xyzw");
    }
}

static void fmt_mask(uint32_t mask, char out[8]) {
    static const char ch[4] = {'x', 'y', 'z', 'w'};
    int n = 0;
    for (int i = 0; i < 4; i++) {
        if (mask & (1U << i)) out[n++] = ch[i];
    }
    if (n == 0) { strcpy(out, "xyzw"); return; }
    out[n] = '\0';
}

static const char *msl_tex_type(uint8_t d) {
    return d == 1 ? "texture_buffer" : (d == 3 ? "texture3d" : (d == 4 ? "texturecube" : (d == 5 ? "texture2d_array" : (d == 6 ? "texturecube_array" : "texture2d"))));
}

static void fmt_sem_attr(const DxbcSigElem *e, char *out, size_t cap) {
    char clean[32];
    size_t j = 0;
    for (size_t i = 0; e->semantic[i] && j + 1 < sizeof(clean); i++) {
        char c = e->semantic[i];
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') clean[j++] = c;
    }
    clean[j] = '\0';
    if (!clean[0]) snprintf(out, cap, "loc%u", e->reg & 31U);
    else           snprintf(out, cap, "sem_%s_%u", clean, e->semantic_index);
}

static void fmt_src(const DxbcOp *op, uint32_t dst_mask, char *out, size_t cap) {
    static const char ch[4] = {'x', 'y', 'z', 'w'};
    char base[192];
    if (op->reg_type == 0) {
        snprintf(base, sizeof(base), "r%u", op->idx[0]);
    } else if (op->reg_type == 3) {
        if (op->rel_dim[1]) {
            snprintf(base, sizeof(base), "x%u[(uint)(as_type<int>(r%u.%c) + %u)]",
                     op->idx[0], op->rel_reg[1], ch[op->rel_comp[1] & 3U], op->idx[1]);
        } else {
            snprintf(base, sizeof(base), "x%u[%u]", op->idx[0], op->idx[1]);
        }
    } else if (op->reg_type == 1) {
        snprintf(base, sizeof(base), "v%u", op->idx[0]);
    } else if (op->reg_type == 8) {
        if (op->rel_dim[1]) {
            snprintf(base, sizeof(base), "cb%u[(uint)(as_type<int>(r%u.%c) + %u)]",
                     op->idx[0], op->rel_reg[1], ch[op->rel_comp[1] & 3U], op->idx[1]);
        } else {
            snprintf(base, sizeof(base), "cb%u[%u]", op->idx[0], op->idx[1]);
        }
    } else if (op->reg_type == 9) {
        if (op->rel_dim[0]) {
            snprintf(base, sizeof(base), "_icb[(uint)(as_type<int>(r%u.%c) + %u)]",
                     op->rel_reg[0], ch[op->rel_comp[0] & 3U], op->idx[0]);
        } else {
            snprintf(base, sizeof(base), "_icb[%u]", op->idx[0]);
        }
    } else if (op->reg_type == 4) {
        if (op->imm_count == 1) {
            snprintf(base, sizeof(base), "float4(as_type<float>(0x%08Xu))", op->imm_u[0]);
        } else {
            snprintf(base, sizeof(base),
                     "float4(as_type<float>(0x%08Xu),as_type<float>(0x%08Xu),as_type<float>(0x%08Xu),as_type<float>(0x%08Xu))",
                     op->imm_u[0], op->imm_u[1], op->imm_u[2], op->imm_u[3]);
        }
    } else if (op->reg_type == 32) {
        snprintf(base, sizeof(base), "as_type<float4>(uint4(_tid, 0u))");
    } else if (op->reg_type == 33) {
        snprintf(base, sizeof(base), "as_type<float4>(uint4(_gid, 0u))");
    } else if (op->reg_type == 34) {
        snprintf(base, sizeof(base), "as_type<float4>(uint4(_gtid, 0u))");
    } else if (op->reg_type == 35) { /* SV_Coverage: shortcut returns all-covered mask to avoid MSAA sample-rate shading */
        snprintf(base, sizeof(base), "as_type<float4>(uint4(0xFFFFFFFFu, 0u, 0u, 0u))");
    } else if (op->reg_type == 36) {
        snprintf(base, sizeof(base), "as_type<float4>(uint4(_gidx, 0u, 0u, 0u))");
    } else {
        if (getenv("ELF64_D3D11_TRACE")) {
            static uint64_t seen_rt = 0;
            if (op->reg_type < 64 && !(seen_rt & (1ULL << op->reg_type))) {
                seen_rt |= (1ULL << op->reg_type);
                fprintf(stderr, "[dxbc] unhandled src reg_type=%u idx0=%u idx1=%u\n", op->reg_type, op->idx[0], op->idx[1]);
            }
        }
        snprintf(base, sizeof(base), "float4(0.0)");
    }

    char sw[8];
    fmt_swizzle(op, sw);
    /* Project swizzle onto active destination write mask lanes. */
    char proj[8];
    int n = 0;
    for (int i = 0; i < 4; i++) {
        if (dst_mask & (1U << i)) proj[n++] = sw[i];
    }
    if (n == 0) { strcpy(proj, sw); } else { proj[n] = '\0'; }

    char raw[160];
    snprintf(raw, sizeof(raw), "(%s).%s", base, proj);
    if (op->mod == 1)      snprintf(out, cap, "(-%s)", raw);
    else if (op->mod == 2) snprintf(out, cap, "abs(%s)", raw);
    else if (op->mod == 3) snprintf(out, cap, "(-abs(%s))", raw);
    else                   snprintf(out, cap, "%s", raw);
}

static int mask_lane_count(uint32_t m) {
    int c = 0;
    for (int i = 0; i < 4; i++) if (m & (1U << i)) c++;
    return c ? c : 4;
}

static void fmt_src_i(const DxbcOp *op, uint32_t dst_mask, char *out, size_t cap) {
    if (op->mod == 0) { fmt_src(op, dst_mask, out, cap); return; }
    DxbcOp clean = *op;
    clean.mod = 0;
    char raw[200];
    fmt_src(&clean, dst_mask, raw, sizeof(raw));
    int nc = mask_lane_count(dst_mask);
    char it[16], ft[16];
    if (nc == 1) { strcpy(it, "int"); strcpy(ft, "float"); }
    else         { snprintf(it, sizeof(it), "int%d", nc); snprintf(ft, sizeof(ft), "float%d", nc); }
    if (op->mod == 1)      snprintf(out, cap, "as_type<%s>(-as_type<%s>(%s))", ft, it, raw);
    else if (op->mod == 2) snprintf(out, cap, "as_type<%s>(abs(as_type<%s>(%s)))", ft, it, raw);
    else                   snprintf(out, cap, "as_type<%s>(-abs(as_type<%s>(%s)))", ft, it, raw);
}

static void fmt_dst(const DxbcOp *op, char *out, size_t cap, char mask_str[8]) {
    static const char ch[4] = {'x', 'y', 'z', 'w'};
    uint32_t m = op->mask ? op->mask : 0xF;
    fmt_mask(m, mask_str);
    if (op->reg_type == 0)      snprintf(out, cap, "r%u.%s", op->idx[0], mask_str);
    else if (op->reg_type == 2) snprintf(out, cap, "o%u.%s", op->idx[0], mask_str);
    else if (op->reg_type == 3) {
        if (op->rel_dim[1])
            snprintf(out, cap, "x%u[(uint)(as_type<int>(r%u.%c) + %u)].%s",
                     op->idx[0], op->rel_reg[1], ch[op->rel_comp[1] & 3U], op->idx[1], mask_str);
        else
            snprintf(out, cap, "x%u[%u].%s", op->idx[0], op->idx[1], mask_str);
    } else if (op->reg_type == 12 || op->reg_type == 38 || op->reg_type == 39) { /* oDepth, oDepthGE, oDepthLE */
        snprintf(out, cap, "_odepth.%s", mask_str);
    } else                      snprintf(out, cap, "_onull.%s", mask_str); /* null and unmodelled outputs */
}

static void fmt_dst_lane(const DxbcOp *op, int lane, char *out, size_t cap) {
    DxbcOp tmp = *op;
    char dm[8];
    tmp.mask = 1U << (lane & 3);
    fmt_dst(&tmp, out, cap, dm);
}

int dxbc_to_msl(const void *bytecode, size_t size, DxbcTranslated *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t *b = (const uint8_t *)bytecode;
    if (!b || size < 32 || memcmp(b, "DXBC", 4) != 0) return -1;

    uint32_t nchunks = rd32(b + 28);
    const uint8_t *shdr = NULL;
    uint32_t shdr_sz = 0;
    const uint8_t *dxil = NULL;
    uint32_t dxil_sz = 0;

    if (size < 32 || (size_t)nchunks > (size - 32) / 4) return -1;
    for (uint32_t i = 0; i < nchunks; i++) {
        uint32_t coff = rd32(b + 32 + i * 4);
        if ((size_t)coff > size || size - (size_t)coff < 8) return -1;
        uint32_t csz = rd32(b + coff + 4);
        if ((size_t)csz > size - (size_t)coff - 8) return -1;
        const uint8_t *payload = b + coff + 8;
        if (memcmp(b + coff, "ISGN", 4) == 0) {
            parse_sig(payload, csz, out->inputs, &out->num_inputs, 0);
        } else if (memcmp(b + coff, "ISG1", 4) == 0) {
            parse_sig(payload, csz, out->inputs, &out->num_inputs, 1);
        } else if (memcmp(b + coff, "OSGN", 4) == 0) {
            parse_sig(payload, csz, out->outputs, &out->num_outputs, 0);
        } else if (memcmp(b + coff, "OSG1", 4) == 0) {
            parse_sig(payload, csz, out->outputs, &out->num_outputs, 1);
        } else if (memcmp(b + coff, "SHDR", 4) == 0 || memcmp(b + coff, "SHEX", 4) == 0) {
            shdr = payload;
            shdr_sz = csz;
        } else if (memcmp(b + coff, "DXIL", 4) == 0) {
            dxil = payload;
            dxil_sz = csz;
        }
    }
    if ((!shdr || shdr_sz < 8) && dxil && dxil_sz >= 4) {
        out->is_dxil = 1;
        return dxil_to_msl(dxil, dxil_sz, out);
    }
    if (!shdr || shdr_sz < 8) return -2;

    size_t ntoks = shdr_sz / 4;
    const uint32_t *toks = (const uint32_t *)shdr;
    uint32_t stype = (toks[0] >> 16) & 0xFFFFU;
    out->is_pixel = (stype == 0) ? 1 : 0;
    out->is_compute = (stype == 5) ? 1 : 0;
    out->cs_threads[0] = 1; out->cs_threads[1] = 1; out->cs_threads[2] = 1;

    /* Pre-scan for DCL_TEMPS, constant buffers, textures (with dim), samplers, UAVs, and threadgroup size */
    uint32_t num_temps = 4;
    uint32_t cb_mask = 0, tex_mask = 0, samp_mask = 0, uav_mask = 0, uav_tex_mask = 0, uav_atomic_mask = 0, uav_typed_buf_mask = 0, srv_buf_mask = 0, tgsm_mask = 0, xtemp_mask = 0;
    uint32_t uav_stride[8] = {0}, srv_stride[32] = {0}, tgsm_words[32] = {0}, tgsm_stride[32] = {0}, xtemp_cnt[16] = {0};
    int uses_uav_ctr = 0, uses_cmp_samp = 0, uses_bufinfo = 0;
    uint8_t  tex_dim[32] = {0}, uav_dim[8] = {0}; /* 1=Buf, 2=2D, 3=3D, 4=Cube, 5=2DArray, 6=CubeArray */
    uint32_t tex_1d_mask = 0, uav_1d_mask = 0; /* 1D/1DArray use height-1 2D/2DArray Metal textures */
    uint8_t  tex_rtype[32] = {0}, uav_rtype[8] = {0}; /* 0=float, 1=uint, 2=int */
    const uint32_t *icb_toks = NULL;
    uint32_t icb_vecs = 0;
    for (size_t p = 2; p < ntoks; ) {
        uint32_t tok0 = toks[p];
        uint32_t tok = tok0;
        uint32_t op = tok0 & 0x7FFU;
        uint32_t len = (op == 53 && p + 1 < ntoks) ? toks[p + 1] : ((tok0 >> 24) & 0x7FU);
        if (len == 0 || p + len > ntoks) break;
        if (op == 53) {
            uint32_t cls = (tok0 >> 11) & 0x1FFFFFU;
            if (cls == 3 && len >= 6) {
                icb_toks = &toks[p + 2];
                icb_vecs = (len - 2U) / 4U;
            }
            p += len;
            continue;
        }
        size_t end = p + len, cur = p + 1;
        while ((tok & 0x80000000U) && cur < end) tok = toks[cur++];
        if (op == 104 && cur < end) {
            uint32_t nt = toks[cur] > 4096U ? 4096U : toks[cur];
            if (nt > num_temps) num_temps = nt;
        } else if (op == 105 && cur + 1 < end) { /* DCL_INDEXABLE_TEMP */
            uint32_t xi = toks[cur], xn = toks[cur + 1];
            if (xi < 16 && xn > 0) {
                xtemp_mask |= (1U << xi);
                xtemp_cnt[xi] = xn > 1024U ? 1024U : xn;
            }
        } else if (op == 178 || op == 179) {
            uses_uav_ctr = 1;
        } else if (op == 70 || op == 71 || op == 126 || op == 128) {
            uses_cmp_samp = 1;
        } else if (op == 121) { /* D3D11_SB_OPCODE_BUFINFO */
            uses_bufinfo = 1;
        } else if (op >= 169 && op <= 189 && cur < end) { /* ATOMIC / IMM_ATOMIC_* */
            DxbcOp tmp, u;
            size_t ac = cur;
            if (op >= 180) ac = decode_operand(toks, ac, end, &tmp);
            decode_operand(toks, ac, end, &u);
            if (u.reg_type == 30 && u.idx[0] < 8) uav_atomic_mask |= (1U << u.idx[0]);
        } else if (op == 155 && cur + 2 < end) { /* DCL_THREAD_GROUP */
            out->cs_threads[0] = toks[cur] ? toks[cur] : 1;
            out->cs_threads[1] = toks[cur + 1] ? toks[cur + 1] : 1;
            out->cs_threads[2] = toks[cur + 2] ? toks[cur + 2] : 1;
        } else if (op == 156 && cur < end) { /* DCL_UAV_TYPED */
            DxbcOp u;
            size_t nxt = decode_operand(toks, cur, end, &u);
            if (u.idx[0] < 8) {
                uav_tex_mask |= (1U << u.idx[0]);
                uint32_t dim = (tok0 >> 11) & 0x1FU;
                uav_dim[u.idx[0]] = (dim == 1) ? 1 : ((dim == 5) ? 3 : ((dim == 7 || dim == 8) ? 5 : 2));
                if (dim == 2 || dim == 7) uav_1d_mask |= (1U << u.idx[0]);
                uint32_t rtok = (nxt < end) ? (toks[nxt] & 0xFU) : 5U;
                uav_rtype[u.idx[0]] = (rtok == 4U) ? 1 : ((rtok == 3U) ? 2 : 0);
            }
        } else if ((op == 157 || op == 158) && cur < end) { /* DCL_UAV_RAW / STRUCTURED */
            DxbcOp u;
            size_t nxt = decode_operand(toks, cur, end, &u);
            if (u.idx[0] < 8) {
                uav_mask |= (1U << u.idx[0]);
                if (op == 158 && nxt < end) uav_stride[u.idx[0]] = toks[nxt];
            }
        } else if ((op == 159 || op == 160) && cur < end) { /* DCL_TGSM_RAW / STRUCTURED */
            DxbcOp g;
            size_t nxt = decode_operand(toks, cur, end, &g);
            if (g.idx[0] < 32 && nxt < end) {
                tgsm_mask |= (1U << g.idx[0]);
                if (op == 160 && nxt + 1 < end) {
                    uint32_t st = toks[nxt] ? toks[nxt] : 4;
                    uint32_t cnt = toks[nxt + 1] ? toks[nxt + 1] : 1;
                    uint64_t bytes = (uint64_t)st * (uint64_t)cnt;
                    tgsm_stride[g.idx[0]] = st;
                    tgsm_words[g.idx[0]] = bytes > 32768ULL ? 8192U : (uint32_t)((bytes + 3ULL) / 4ULL);
                } else {
                    tgsm_stride[g.idx[0]] = 4;
                    uint64_t bytes = (uint64_t)toks[nxt];
                    tgsm_words[g.idx[0]] = bytes > 32768ULL ? 8192U : (uint32_t)((bytes + 3ULL) / 4ULL);
                }
                if (tgsm_words[g.idx[0]] == 0) tgsm_words[g.idx[0]] = 1;
                if (tgsm_words[g.idx[0]] > 8192) tgsm_words[g.idx[0]] = 8192;
            }
        } else if ((op == 161 || op == 162) && cur < end) { /* DCL_RESOURCE_RAW / STRUCTURED */
            DxbcOp s;
            size_t nxt = decode_operand(toks, cur, end, &s);
            if (s.idx[0] < 32) {
                srv_buf_mask |= (1U << s.idx[0]);
                if (op == 162 && nxt < end) srv_stride[s.idx[0]] = toks[nxt];
            } else if (getenv("ELF64_D3D11_TRACE")) {
                fprintf(stderr, "[dxbc] DCL_RESOURCE_%s slot t%u >= 32 (cs=%d)\n", op == 161 ? "RAW" : "STRUCT", s.idx[0], out->is_compute);
            }
        } else if (op == 89 && cur < end) {
            DxbcOp cb;
            decode_operand(toks, cur, end, &cb);
            if (cb.idx[0] < 14) cb_mask |= (1U << cb.idx[0]);
        } else if (op == 88 && cur < end) {
            DxbcOp tx;
            size_t nxt = decode_operand(toks, cur, end, &tx);
            if (tx.idx[0] < 32) {
                tex_mask |= (1U << tx.idx[0]);
                /* D3D10_SB_RESOURCE_DIMENSION: 1=BUF, 2=TEX1D, 3=TEX2D, 5=TEX3D, 6=CUBE, 7=TEX1DARRAY, 8=TEX2DARRAY, 9=2DMSARRAY, 10=CUBEARRAY */
                uint32_t dim = (tok0 >> 11) & 0x1FU;
                if (getenv("ELF64_D3D11_TRACE") && dim != 1 && dim != 2 && dim != 3 && dim != 5 && dim != 6 && dim != 7 && dim != 8 && dim != 9 && dim != 10)
                    fprintf(stderr, "[dxbc] tex t%u unhandled dim=%u (cs=%d px=%d)\n", tx.idx[0], dim, out->is_compute, out->is_pixel);
                tex_dim[tx.idx[0]] = (dim == 1) ? 1 : ((dim == 6) ? 4 : ((dim == 5) ? 3 : ((dim == 7 || dim == 8 || dim == 9) ? 5 : ((dim == 10) ? 6 : 2))));
                if (dim == 2 || dim == 7) tex_1d_mask |= (1U << tx.idx[0]);
                uint32_t rtok = (nxt < end) ? (toks[nxt] & 0xFU) : 5U;
                tex_rtype[tx.idx[0]] = (rtok == 4U) ? 1 : ((rtok == 3U) ? 2 : 0);
            }
        } else if (op == 90 && cur < end) {
            DxbcOp sm;
            decode_operand(toks, cur, end, &sm);
            if (sm.idx[0] < 16) samp_mask |= (1U << sm.idx[0]);
        }
        p = end;
    }
    /* Promote typed RWBuffer UAVs targeted by atomics so MSL emits a device uint* slot. */
    for (uint32_t k = 0; k < 8; k++) {
        if ((uav_atomic_mask & (1U << k)) && (uav_tex_mask & (1U << k)) && uav_dim[k] == 1 && !(uav_mask & (1U << k))) {
            uav_mask |= (1U << k);
            uav_typed_buf_mask |= (1U << k);
        }
    }

    /* Allocate Metal buffer slots sequentially (VS reserves 0..15 for vertex buffers). */
    uint8_t next_buf = (out->is_pixel || out->is_compute) ? 0 : 16;
    out->uav_ctr_slot = 0xFF;
    out->cmp_samp_slot = 0xFF;
    out->bufinfo_slot = 0xFF;
    for (uint32_t k = 0; k < 8; k++) {
        if ((uav_mask & (1U << k)) && next_buf <= 30) {
            out->uav_buf_reg[out->uav_buf_n] = (uint8_t)k;
            out->uav_buf_slot[out->uav_buf_n++] = next_buf++;
        }
    }
    uint32_t srv_buf_emitted = 0;
    for (uint32_t k = 0; k < 32; k++) {
        if (!(srv_buf_mask & (1U << k))) continue;
        if (out->srv_buf_n < 16 && next_buf <= 30) {
            out->srv_buf_reg[out->srv_buf_n] = (uint8_t)k;
            out->srv_buf_slot[out->srv_buf_n++] = next_buf++;
            srv_buf_emitted |= (1U << k);
        } else if (getenv("ELF64_D3D11_TRACE")) {
            fprintf(stderr, "[dxbc] buffer slots full: dropping t%u (cs=%d)\n", k, out->is_compute);
        }
    }
    for (uint32_t k = 0; k < 14; k++) {
        if ((cb_mask & (1U << k)) && next_buf <= 30) {
            out->cb_buf_reg[out->cb_buf_n] = (uint8_t)k;
            out->cb_buf_slot[out->cb_buf_n++] = next_buf++;
        }
    }
    if (uses_uav_ctr && next_buf <= 30) out->uav_ctr_slot = next_buf++;
    out->uses_cmp_samp = uses_cmp_samp;
    if (uses_cmp_samp && next_buf <= 30) out->cmp_samp_slot = next_buf++;
    out->uses_bufinfo = uses_bufinfo;
    if (uses_bufinfo && next_buf <= 30) out->bufinfo_slot = next_buf++;

    memcpy(out->tex_dim, tex_dim, sizeof(tex_dim));
    memcpy(out->uav_dim, uav_dim, sizeof(uav_dim));
    StrBuf sb = {0};
    sb_appendf(&sb, "#include <metal_stdlib>\nusing namespace metal;\n\n");
    if (uses_cmp_samp) {
        sb_appendf(&sb, "static inline float _dxbc_cmp(uint fn, float r, float s) {\n"
                        "    switch (fn & 15u) {\n"
                        "        case 1u: return 0.0f;\n"
                        "        case 2u: return float(r < s);\n"
                        "        case 3u: return float(r == s);\n"
                        "        case 4u: return float(r <= s);\n"
                        "        case 5u: return float(r > s);\n"
                        "        case 6u: return float(r != s);\n"
                        "        case 7u: return float(r >= s);\n"
                        "        case 8u: return 1.0f;\n"
                        "        default: return float(r <= s);\n"
                        "    }\n"
                        "}\n"
                        "static inline float4 _dxbc_cmp4(uint fn, float r, float4 g) {\n"
                        "    return float4(_dxbc_cmp(fn, r, g.x), _dxbc_cmp(fn, r, g.y), _dxbc_cmp(fn, r, g.z), _dxbc_cmp(fn, r, g.w));\n"
                        "}\n"
                        /* A linear comparison sampler compares the four texels first and filters the results. */
                        "static inline float _dxbc_pcf_mix(uint fn, float r, float4 g, float2 w) {\n"
                        "    float4 c = _dxbc_cmp4(fn, r, g);\n"
                        "    return mix(mix(c.w, c.z, w.x), mix(c.x, c.y, w.x), w.y);\n"
                        "}\n"
                        "static inline float _dxbc_pcf(uint fn, float r, texture2d<float> t, sampler s, float2 uv, float2 o) {\n"
                        "    float2 sz = float2(t.get_width(), t.get_height()), p = uv * sz + o;\n"
                        "    if (!(fn & 256u)) return _dxbc_cmp(fn, r, t.sample(s, p / sz, level(0.0)).x);\n"
                        "    p -= 0.5; float2 b = floor(p);\n"
                        "    return _dxbc_pcf_mix(fn, r, t.gather(s, (b + 1.0) / sz), p - b);\n"
                        "}\n"
                        "static inline float _dxbc_pcf(uint fn, float r, texture2d_array<float> t, sampler s, float2 uv, uint a, float2 o) {\n"
                        "    float2 sz = float2(t.get_width(), t.get_height()), p = uv * sz + o;\n"
                        "    if (!(fn & 256u)) return _dxbc_cmp(fn, r, t.sample(s, p / sz, a, level(0.0)).x);\n"
                        "    p -= 0.5; float2 b = floor(p);\n"
                        "    return _dxbc_pcf_mix(fn, r, t.gather(s, (b + 1.0) / sz, a), p - b);\n"
                        "}\n\n");
    }
    if (icb_toks && icb_vecs > 0) {
        sb_appendf(&sb, "constant float4 _icb[%u] = {\n", icb_vecs);
        for (uint32_t i = 0; i < icb_vecs; i++) {
            sb_appendf(&sb, "    float4(as_type<float>(0x%08Xu),as_type<float>(0x%08Xu),as_type<float>(0x%08Xu),as_type<float>(0x%08Xu))%s\n",
                       icb_toks[i * 4 + 0], icb_toks[i * 4 + 1], icb_toks[i * 4 + 2], icb_toks[i * 4 + 3],
                       (i + 1 < icb_vecs) ? "," : "");
        }
        sb_appendf(&sb, "};\n\n");
    }

    int has_vid = 0, has_iid = 0, clip_reg = -1, has_ff = 0, has_rtai = 0, ps_rt_count = 0, vs_n_stage_in = 0;
    if (out->is_compute) {
        sb_appendf(&sb, "kernel void cs_main(");
        sb_appendf(&sb, "uint3 _tid [[thread_position_in_grid]], "
                        "uint3 _gid [[threadgroup_position_in_grid]], "
                        "uint3 _gtid [[thread_position_in_threadgroup]], "
                        "uint _gidx [[thread_index_in_threadgroup]]");
        for (uint32_t j = 0; j < out->uav_buf_n; j++) {
            sb_appendf(&sb, ", device uint *u%u [[buffer(%u)]]", out->uav_buf_reg[j], out->uav_buf_slot[j]);
        }
        for (uint32_t j = 0; j < out->srv_buf_n; j++) {
            sb_appendf(&sb, ", const device uint *tb%u [[buffer(%u)]]", out->srv_buf_reg[j], out->srv_buf_slot[j]);
        }
        for (uint32_t j = 0; j < out->cb_buf_n; j++) {
            sb_appendf(&sb, ", constant float4 *cb%u [[buffer(%u)]]", out->cb_buf_reg[j], out->cb_buf_slot[j]);
        }
        for (uint32_t k = 0; k < 32; k++) {
            if (tex_mask & (1U << k)) {
                const char *td = msl_tex_type(tex_dim[k]);
                const char *et = (tex_rtype[k] == 1) ? "uint" : (tex_rtype[k] == 2 ? "int" : "float");
                sb_appendf(&sb, ", %s<%s> t%u [[texture(%u)]]", td, et, k, k);
            }
        }
        for (uint32_t k = 0; k < 8; k++) {
            if (uav_tex_mask & (1U << k)) {
                const char *td = msl_tex_type(uav_dim[k]);
                const char *et = (uav_rtype[k] == 1) ? "uint" : (uav_rtype[k] == 2 ? "int" : "float");
                sb_appendf(&sb, ", %s<%s, access::read_write> ut%u [[texture(%u)]]", td, et, k, 32 + k);
            }
        }
        for (uint32_t k = 0; k < 16; k++) {
            if (samp_mask & (1U << k)) sb_appendf(&sb, ", sampler s%u [[sampler(%u)]]", k, k);
        }
        if (uses_uav_ctr && out->uav_ctr_slot != 0xFF) sb_appendf(&sb, ", device uint *_uctr [[buffer(%u)]]", out->uav_ctr_slot);
        if (uses_cmp_samp && out->cmp_samp_slot != 0xFF) sb_appendf(&sb, ", constant uint *_scmp [[buffer(%u)]]", out->cmp_samp_slot);
        if (uses_bufinfo && out->bufinfo_slot != 0xFF) sb_appendf(&sb, ", constant uint *_buf_sz [[buffer(%u)]]", out->bufinfo_slot);
        sb_appendf(&sb, ") {\n");
        for (uint32_t k = 0; k < 32; k++) {
            if (tgsm_mask & (1U << k)) sb_appendf(&sb, "    threadgroup uint g%u[%uu];\n", k, tgsm_words[k]);
        }
    } else if (!out->is_pixel) {
        int n_stage_in = 0;
        uint32_t seen_in = 0, seen_out = 0;
        for (int i = 0; i < out->num_inputs; i++) {
            if (out->inputs[i].sys_val == 6 || strcasecmp(out->inputs[i].semantic, "SV_VERTEXID") == 0) {
                has_vid = 1;
            } else if (out->inputs[i].sys_val == 8 || strcasecmp(out->inputs[i].semantic, "SV_INSTANCEID") == 0) {
                has_iid = 1;
            } else if (!(seen_in & (1U << (out->inputs[i].reg & 31U)))) {
                seen_in |= (1U << (out->inputs[i].reg & 31U));
                n_stage_in++;
            }
        }
        if (n_stage_in > 0) {
            seen_in = 0;
            sb_appendf(&sb, "struct VSIn {\n");
            for (int i = 0; i < out->num_inputs; i++) {
                if (out->inputs[i].sys_val == 6 || strcasecmp(out->inputs[i].semantic, "SV_VERTEXID") == 0 ||
                    out->inputs[i].sys_val == 8 || strcasecmp(out->inputs[i].semantic, "SV_INSTANCEID") == 0) continue;
                uint32_t r = out->inputs[i].reg & 31U;
                if (seen_in & (1U << r)) continue;
                seen_in |= (1U << r);
                const char *vt = (out->inputs[i].comp_type == 1) ? "uint4" : (out->inputs[i].comp_type == 2 ? "int4" : "float4");
                sb_appendf(&sb, "    %s v%u [[attribute(%u)]];\n", vt, r, r);
            }
            sb_appendf(&sb, "};\n\n");
        }
        sb_appendf(&sb, "struct VSOut {\n");
        int has_pos = 0;
        seen_out = 0;
        for (int i = 0; i < out->num_outputs; i++) {
            uint32_t r = out->outputs[i].reg & 31U;
            if (seen_out & (1U << r)) continue;
            seen_out |= (1U << r);
            if (out->outputs[i].sys_val == 1 || strcasecmp(out->outputs[i].semantic, "SV_POSITION") == 0) {
                sb_appendf(&sb, "    float4 o%u [[position, invariant]];\n", r);
                has_pos = 1;
            } else if (out->outputs[i].sys_val == 2 || strncasecmp(out->outputs[i].semantic, "SV_CLIPDISTANCE", 15) == 0) {
                if (clip_reg < 0) {
                    clip_reg = (int)r;
                    sb_appendf(&sb, "    float _clip [[clip_distance]];\n");
                }
                char sattr[48];
                fmt_sem_attr(&out->outputs[i], sattr, sizeof(sattr));
                sb_appendf(&sb, "    float4 o%u [[user(%s)]];\n", r, sattr);
            } else {
                char sattr[48];
                fmt_sem_attr(&out->outputs[i], sattr, sizeof(sattr));
                sb_appendf(&sb, "    float4 o%u [[user(%s)]];\n", r, sattr);
            }
        }
        if (!has_pos) sb_appendf(&sb, "    float4 _pos [[position, invariant]];\n");
        out->vs_writes_layer = vs_layer_output(out) != NULL;
        if (out->vs_writes_layer) sb_appendf(&sb, "    uint _layer [[render_target_array_index]];\n");
        sb_appendf(&sb, "};\n\n");
        if (has_iid) {
            sb_appendf(&sb, "struct VSOutL {\n");
            int has_pos2 = 0;
            seen_out = 0;
            for (int i = 0; i < out->num_outputs; i++) {
                uint32_t r = out->outputs[i].reg & 31U;
                if (seen_out & (1U << r)) continue;
                seen_out |= (1U << r);
                if (out->outputs[i].sys_val == 1 || strcasecmp(out->outputs[i].semantic, "SV_POSITION") == 0) {
                    sb_appendf(&sb, "    float4 o%u [[position, invariant]];\n", r);
                    has_pos2 = 1;
                } else {
                    char sattr[48];
                    fmt_sem_attr(&out->outputs[i], sattr, sizeof(sattr));
                    sb_appendf(&sb, "    float4 o%u [[user(%s)]];\n", r, sattr);
                }
            }
            if (!has_pos2) sb_appendf(&sb, "    float4 _pos [[position, invariant]];\n");
            sb_appendf(&sb, "    uint _rtai [[render_target_array_index]];\n};\n\n");
        }
        vs_n_stage_in = n_stage_in;
        if (has_iid) {
            sb_appendf(&sb, "static inline VSOut _vs_impl(");
            int fa = 1;
            if (n_stage_in > 0) { sb_appendf(&sb, "VSIn in"); fa = 0; }
            if (has_vid) { sb_appendf(&sb, "%suint _vid", fa ? "" : ", "); fa = 0; }
            sb_appendf(&sb, "%suint _iid", fa ? "" : ", "); fa = 0;
            for (uint32_t j = 0; j < out->srv_buf_n; j++)
                sb_appendf(&sb, ", const device uint *tb%u", out->srv_buf_reg[j]);
            for (uint32_t j = 0; j < out->cb_buf_n; j++)
                sb_appendf(&sb, ", constant float4 *cb%u", out->cb_buf_reg[j]);
            for (uint32_t k = 0; k < 32; k++) {
                if (tex_mask & (1U << k)) {
                    const char *td = msl_tex_type(tex_dim[k]);
                    const char *et = (tex_rtype[k] == 1) ? "uint" : (tex_rtype[k] == 2 ? "int" : "float");
                    sb_appendf(&sb, ", %s<%s> t%u", td, et, k);
                }
            }
            for (uint32_t k = 0; k < 16; k++)
                if (samp_mask & (1U << k)) { sb_appendf(&sb, ", sampler s%u", k); }
            if (uses_cmp_samp && out->cmp_samp_slot != 0xFF) sb_appendf(&sb, ", constant uint *_scmp");
            if (uses_bufinfo && out->bufinfo_slot != 0xFF) sb_appendf(&sb, ", constant uint *_buf_sz");
            sb_appendf(&sb, ") {\n");
        } else {
            sb_appendf(&sb, "vertex VSOut vs_main(");
            int first_arg = 1;
            if (n_stage_in > 0) { sb_appendf(&sb, "VSIn in [[stage_in]]"); first_arg = 0; }
            if (has_vid) { sb_appendf(&sb, "%suint _vid [[vertex_id]]", first_arg ? "" : ", "); first_arg = 0; }
            for (uint32_t j = 0; j < out->srv_buf_n; j++) {
                sb_appendf(&sb, "%sconst device uint *tb%u [[buffer(%u)]]", first_arg ? "" : ", ", out->srv_buf_reg[j], out->srv_buf_slot[j]);
                first_arg = 0;
            }
            for (uint32_t j = 0; j < out->cb_buf_n; j++) {
                sb_appendf(&sb, "%sconstant float4 *cb%u [[buffer(%u)]]", first_arg ? "" : ", ", out->cb_buf_reg[j], out->cb_buf_slot[j]);
                first_arg = 0;
            }
            for (uint32_t k = 0; k < 32; k++) {
                if (tex_mask & (1U << k)) {
                    const char *td = msl_tex_type(tex_dim[k]);
                    const char *et = (tex_rtype[k] == 1) ? "uint" : (tex_rtype[k] == 2 ? "int" : "float");
                    sb_appendf(&sb, "%s%s<%s> t%u [[texture(%u)]]", first_arg ? "" : ", ", td, et, k, k);
                    first_arg = 0;
                }
            }
            for (uint32_t k = 0; k < 16; k++) {
                if (samp_mask & (1U << k)) { sb_appendf(&sb, "%ssampler s%u [[sampler(%u)]]", first_arg ? "" : ", ", k, k); first_arg = 0; }
            }
            if (uses_cmp_samp && out->cmp_samp_slot != 0xFF) { sb_appendf(&sb, "%sconstant uint *_scmp [[buffer(%u)]]", first_arg ? "" : ", ", out->cmp_samp_slot); first_arg = 0; }
            if (uses_bufinfo && out->bufinfo_slot != 0xFF) { sb_appendf(&sb, "%sconstant uint *_buf_sz [[buffer(%u)]]", first_arg ? "" : ", ", out->bufinfo_slot); first_arg = 0; }
            sb_appendf(&sb, ") {\n");
        }
        seen_in = 0;
        for (int i = 0; i < out->num_inputs; i++) {
            uint32_t r = out->inputs[i].reg & 31U;
            if (seen_in & (1U << r)) continue;
            seen_in |= (1U << r);
            if (out->inputs[i].sys_val == 6 || strcasecmp(out->inputs[i].semantic, "SV_VERTEXID") == 0) {
                sb_appendf(&sb, "    float4 v%u = as_type<float4>(uint4(_vid, 0u, 0u, 0u));\n", r);
            } else if (out->inputs[i].sys_val == 8 || strcasecmp(out->inputs[i].semantic, "SV_INSTANCEID") == 0) {
                sb_appendf(&sb, "    float4 v%u = as_type<float4>(uint4(_iid, 0u, 0u, 0u));\n", r);
            } else if (out->inputs[i].comp_type == 1 || out->inputs[i].comp_type == 2) {
                sb_appendf(&sb, "    float4 v%u = as_type<float4>(in.v%u);\n", r, r);
            } else {
                sb_appendf(&sb, "    float4 v%u = in.v%u;\n", r, r);
            }
        }
        seen_out = 0;
        for (int i = 0; i < out->num_outputs; i++) {
            uint32_t r = out->outputs[i].reg & 31U;
            if (seen_out & (1U << r)) continue;
            seen_out |= (1U << r);
            sb_appendf(&sb, "    float4 o%u = float4(0.0);\n", r);
        }
    } else {
        uint32_t seen_in = 0, seen_out = 0;
        int n_ps_in = 0;
        for (int i = 0; i < out->num_inputs; i++) {
            if (out->inputs[i].sys_val == 9 || strcasecmp(out->inputs[i].semantic, "SV_ISFRONTFACE") == 0) {
                has_ff = 1;
                continue;
            }
            if (out->inputs[i].sys_val == 4 || strcasecmp(out->inputs[i].semantic, "SV_RENDERTARGETARRAYINDEX") == 0) {
                has_rtai = 1;
                continue;
            }
            uint32_t r = out->inputs[i].reg & 31U;
            if (!(seen_in & (1U << r))) { seen_in |= (1U << r); n_ps_in++; }
        }
        for (int i = 0; i < out->num_outputs; i++) {
            uint32_t r = out->outputs[i].reg & 31U;
            if (r < 8 && (int)(r + 1) > ps_rt_count) ps_rt_count = (int)(r + 1);
        }
        for (size_t q = 2; q < ntoks; ) { /* dcl_output of a depth register */
            uint32_t qop = toks[q] & 0x7FFU, qlen = (qop == 53 && q + 1 < ntoks) ? toks[q + 1] : ((toks[q] >> 24) & 0x7FU);
            if (qlen == 0 || q + qlen > ntoks) break;
            if (qop >= 101 && qop <= 103 && qlen >= 2) {
                uint32_t rt = (toks[q + 1] >> 12) & 0xFFU;
                if (rt == 12 || rt == 38 || rt == 39) out->ps_writes_depth = (int)rt;
            }
            q += qlen;
        }
        if (ps_rt_count <= 0 && !out->ps_writes_depth) ps_rt_count = 1;
        if (n_ps_in > 0) {
            seen_in = 0;
            sb_appendf(&sb, "struct PSIn {\n");
            for (int i = 0; i < out->num_inputs; i++) {
                if (out->inputs[i].sys_val == 9 || strcasecmp(out->inputs[i].semantic, "SV_ISFRONTFACE") == 0) continue;
                if (out->inputs[i].sys_val == 4 || strcasecmp(out->inputs[i].semantic, "SV_RENDERTARGETARRAYINDEX") == 0) continue;
                uint32_t r = out->inputs[i].reg & 31U;
                if (seen_in & (1U << r)) continue;
                seen_in |= (1U << r);
                if (out->inputs[i].sys_val == 1 || strcasecmp(out->inputs[i].semantic, "SV_POSITION") == 0) {
                    sb_appendf(&sb, "    float4 v%u [[position]];\n", r);
                } else {
                    char sattr[48];
                    fmt_sem_attr(&out->inputs[i], sattr, sizeof(sattr));
                    sb_appendf(&sb, "    float4 v%u [[user(%s)]];\n", r, sattr);
                }
            }
            sb_appendf(&sb, "};\n\n");
        }
        if (ps_rt_count > 1 || out->ps_writes_depth) {
            sb_appendf(&sb, "struct PSOut {\n");
            for (int i = 0; i < ps_rt_count; i++)
                sb_appendf(&sb, "    float4 o%d [[color(%d)]];\n", i, i);
            if (out->ps_writes_depth)
                sb_appendf(&sb, "    float _depth [[depth(%s)]];\n",
                           out->ps_writes_depth == 38 ? "greater" : (out->ps_writes_depth == 39 ? "less" : "any"));
            sb_appendf(&sb, "};\n\nfragment PSOut fs_main(");
        } else {
            sb_appendf(&sb, "fragment float4 fs_main(");
        }
        int first_arg = 1;
        if (n_ps_in > 0) { sb_appendf(&sb, "PSIn in [[stage_in]]"); first_arg = 0; }
        if (has_ff) { sb_appendf(&sb, "%sbool _ff [[front_facing]]", first_arg ? "" : ", "); first_arg = 0; }
        if (has_rtai) { sb_appendf(&sb, "%suint _rtai [[render_target_array_index]]", first_arg ? "" : ", "); first_arg = 0; }
        for (uint32_t j = 0; j < out->uav_buf_n; j++) {
            sb_appendf(&sb, "%sdevice uint *u%u [[buffer(%u)]]", first_arg ? "" : ", ", out->uav_buf_reg[j], out->uav_buf_slot[j]);
            first_arg = 0;
        }
        for (uint32_t j = 0; j < out->srv_buf_n; j++) {
            sb_appendf(&sb, "%sconst device uint *tb%u [[buffer(%u)]]", first_arg ? "" : ", ", out->srv_buf_reg[j], out->srv_buf_slot[j]);
            first_arg = 0;
        }
        for (uint32_t j = 0; j < out->cb_buf_n; j++) {
            sb_appendf(&sb, "%sconstant float4 *cb%u [[buffer(%u)]]", first_arg ? "" : ", ", out->cb_buf_reg[j], out->cb_buf_slot[j]);
            first_arg = 0;
        }
        for (uint32_t k = 0; k < 32; k++) {
            if (tex_mask & (1U << k)) {
                const char *td = msl_tex_type(tex_dim[k]);
                const char *et = (tex_rtype[k] == 1) ? "uint" : (tex_rtype[k] == 2 ? "int" : "float");
                sb_appendf(&sb, "%s%s<%s> t%u [[texture(%u)]]", first_arg ? "" : ", ", td, et, k, k);
                first_arg = 0;
            }
        }
        for (uint32_t k = 0; k < 8; k++) {
            if (uav_tex_mask & (1U << k)) {
                const char *td = msl_tex_type(uav_dim[k]);
                const char *et = (uav_rtype[k] == 1) ? "uint" : (uav_rtype[k] == 2 ? "int" : "float");
                sb_appendf(&sb, "%s%s<%s, access::read_write> ut%u [[texture(%u)]]", first_arg ? "" : ", ", td, et, k, 32 + k);
                first_arg = 0;
            }
        }
        for (uint32_t k = 0; k < 16; k++) {
            if (samp_mask & (1U << k)) { sb_appendf(&sb, "%ssampler s%u [[sampler(%u)]]", first_arg ? "" : ", ", k, k); first_arg = 0; }
        }
        if (uses_cmp_samp && out->cmp_samp_slot != 0xFF) { sb_appendf(&sb, "%sconstant uint *_scmp [[buffer(%u)]]", first_arg ? "" : ", ", out->cmp_samp_slot); first_arg = 0; }
        if (uses_bufinfo && out->bufinfo_slot != 0xFF) { sb_appendf(&sb, "%sconstant uint *_buf_sz [[buffer(%u)]]", first_arg ? "" : ", ", out->bufinfo_slot); first_arg = 0; }
        sb_appendf(&sb, ") {\n");
        seen_in = 0;
        for (int i = 0; i < out->num_inputs; i++) {
            uint32_t r = out->inputs[i].reg & 31U;
            if (seen_in & (1U << r)) continue;
            seen_in |= (1U << r);
            if (out->inputs[i].sys_val == 9 || strcasecmp(out->inputs[i].semantic, "SV_ISFRONTFACE") == 0) {
                sb_appendf(&sb, "    float4 v%u = as_type<float4>(uint4(_ff ? 0xFFFFFFFFu : 0u, 0u, 0u, 0u));\n", r);
            } else if (out->inputs[i].sys_val == 4 || strcasecmp(out->inputs[i].semantic, "SV_RENDERTARGETARRAYINDEX") == 0) {
                sb_appendf(&sb, "    float4 v%u = as_type<float4>(uint4(_rtai, 0u, 0u, 0u));\n", r);
            } else {
                sb_appendf(&sb, "    float4 v%u = in.v%u;\n", r, r);
            }
        }
        sb_appendf(&sb, "    float4 o0 = float4(0.0);\n");
        seen_out = 1U;
        for (int i = 0; i < out->num_outputs; i++) {
            uint32_t r = out->outputs[i].reg & 31U;
            if (seen_out & (1U << r)) continue;
            seen_out |= (1U << r);
            sb_appendf(&sb, "    float4 o%u = float4(0.0);\n", r);
        }
        for (int i = 0; i < ps_rt_count; i++) {
            if (seen_out & (1U << i)) continue;
            seen_out |= (1U << i);
            sb_appendf(&sb, "    float4 o%d = float4(0.0);\n", i);
        }
    }

    if (out->is_pixel && out->ps_writes_depth) sb_appendf(&sb, "    float4 _odepth = float4(0.0);\n");
    sb_appendf(&sb, "    float4 _onull = float4(0.0);\n");
    for (uint32_t t = 0; t < num_temps; t++) {
        sb_appendf(&sb, "    float4 r%u = float4(0.0);\n", t);
    }
    for (uint32_t xi = 0; xi < 16; xi++) {
        if (xtemp_mask & (1U << xi)) sb_appendf(&sb, "    float4 x%u[%uu] = {};\n", xi, xtemp_cnt[xi]);
    }
    out->uses_uav_ctr = uses_uav_ctr;

    /* Decode SM4/SM5 instruction stream */
    int emitted_ret = 0;
    int cf_depth = 0;
    int cs_skipped_op = 0;
    for (size_t p = 2; p < ntoks; ) {
        uint32_t tok0 = toks[p];
        uint32_t tok = tok0;
        uint32_t opc = tok0 & 0x7FFU;
        uint32_t sat = (tok0 >> 13) & 1U;
        uint32_t len = (opc == 53 && p + 1 < ntoks) ? toks[p + 1] : ((tok0 >> 24) & 0x7FU);
        if (len == 0 || p + len > ntoks) break;
        if (opc == 53) { p += len; continue; }
        size_t end = p + len;
        size_t cur = p + 1;
        int aoff_u = 0, aoff_v = 0, aoff_w = 0, has_aoff = 0;
        while ((tok & 0x80000000U) && cur < end) {
            tok = toks[cur++];
            if ((tok & 0x3FU) == 1U) { /* D3D10_SB_EXTENDED_OPCODE_SAMPLE_CONTROLS */
                int u = (int)((tok >> 9) & 0xFU);  if (u & 8) u -= 16;
                int v = (int)((tok >> 13) & 0xFU); if (v & 8) v -= 16;
                int w = (int)((tok >> 17) & 0xFU); if (w & 8) w -= 16;
                aoff_u = u; aoff_v = v; aoff_w = w; has_aoff = 1;
            }
        }

        if ((opc >= 88 && opc <= 106) || (opc >= 155 && opc <= 162) || opc == 113 || opc == 114 || opc == 115 || opc == 116) {
            p = end;
            continue;
        } /* Declarations */
        if (opc == 178 || opc == 179) { /* IMM_ATOMIC_ALLOC / CONSUME */
            DxbcOp dimm, duav;
            char ds[64], dm[8];
            cur = decode_operand(toks, cur, end, &dimm);
            cur = decode_operand(toks, cur, end, &duav);
            uint32_t ridx = duav.idx[0] & 7U;
            if (out->is_compute && uses_uav_ctr) {
                fmt_dst(&dimm, ds, sizeof(ds), dm);
                if (opc == 178)
                    sb_appendf(&sb, "    { uint _ov = atomic_fetch_add_explicit((device atomic_uint *)&_uctr[%u], 1u, memory_order_relaxed); %s = as_type<float>(_ov); }\n", ridx, ds);
                else
                    sb_appendf(&sb, "    { uint _ov = atomic_fetch_sub_explicit((device atomic_uint *)&_uctr[%u], 1u, memory_order_relaxed) - 1u; %s = as_type<float>(_ov); }\n", ridx, ds);
            } else if (out->is_compute) {
                cs_skipped_op = (int)opc;
            }
            p = end;
            continue;
        }
        if ((opc >= 169 && opc <= 177) || (opc >= 180 && opc <= 189)) {
            int is_imm = (opc >= 180);
            int is_cmp = (opc == 172 || opc == 185);
            DxbcOp dimm = {0}, duav, saddr, scmp = {0}, s0 = {0};
            char ds[64], dm[8], a0[256], a1[256], a2[256];
            if (is_imm) cur = decode_operand(toks, cur, end, &dimm);
            cur = decode_operand(toks, cur, end, &duav);
            cur = decode_operand(toks, cur, end, &saddr);
            if (is_cmp) cur = decode_operand(toks, cur, end, &scmp);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t ridx = (duav.reg_type == 31) ? (duav.idx[0] & 31U) : (duav.idx[0] & 7U);
            if (duav.reg_type == 30 && !(uav_mask & (1U << ridx))) {
                if (is_imm) { fmt_dst(&dimm, ds, sizeof(ds), dm); sb_appendf(&sb, "    %s = 0.0;\n", ds); }
                p = end;
                continue;
            }
            int is_tg = (duav.reg_type == 31);
            const char *bname = is_tg ? "g" : "u";
            const char *aspace = is_tg ? "threadgroup" : "device";
            uint32_t st = is_tg ? tgsm_stride[ridx] : uav_stride[ridx];
            if (!is_tg && (uav_typed_buf_mask & (1U << ridx))) {
                fmt_src(&saddr, 0x1, a0, sizeof(a0));
                sb_appendf(&sb, "    { uint _bo = as_type<uint>(%s); ", a0);
            } else if (st > 0) {
                fmt_src(&saddr, 0x1, a0, sizeof(a0));
                fmt_src(&saddr, 0x2, a1, sizeof(a1));
                sb_appendf(&sb, "    { uint _bo = (as_type<uint>(%s) * %uu + as_type<uint>(%s)) >> 2; ", a0, st, a1);
            } else {
                fmt_src(&saddr, 0x1, a0, sizeof(a0));
                sb_appendf(&sb, "    { uint _bo = as_type<uint>(%s) >> 2; ", a0);
            }
            const char *afn = "atomic_fetch_add_explicit";
            int is_signed = 0;
            switch (opc) {
                case 169: case 181: afn = "atomic_fetch_and_explicit"; break;
                case 170: case 182: afn = "atomic_fetch_or_explicit";  break;
                case 171: case 183: afn = "atomic_fetch_xor_explicit"; break;
                case 173: case 180: afn = "atomic_fetch_add_explicit"; break;
                case 174: case 186: afn = "atomic_fetch_max_explicit"; is_signed = 1; break;
                case 175: case 187: afn = "atomic_fetch_min_explicit"; is_signed = 1; break;
                case 176: case 188: afn = "atomic_fetch_max_explicit"; break;
                case 177: case 189: afn = "atomic_fetch_min_explicit"; break;
                case 184:           afn = "atomic_exchange_explicit";  break;
                default: break;
            }
            const char *atype = is_signed ? "atomic_int" : "atomic_uint";
            const char *vtype = is_signed ? "int" : "uint";
            fmt_src(&s0, 0x1, a2, sizeof(a2));
            if (is_cmp) {
                char cbuf[256];
                fmt_src(&scmp, 0x1, cbuf, sizeof(cbuf));
                sb_appendf(&sb, "uint _ce = as_type<uint>(%s); atomic_compare_exchange_weak_explicit((%s atomic_uint *)&%s%u[_bo], &_ce, as_type<uint>(%s), memory_order_relaxed, memory_order_relaxed);",
                           cbuf, aspace, bname, ridx, a2);
                if (is_imm) { fmt_dst(&dimm, ds, sizeof(ds), dm); sb_appendf(&sb, " %s = as_type<float>(_ce);", ds); }
            } else {
                sb_appendf(&sb, "%s _ov = %s((%s %s *)&%s%u[_bo], as_type<%s>(%s), memory_order_relaxed);",
                           vtype, afn, aspace, atype, bname, ridx, vtype, a2);
                if (is_imm) { fmt_dst(&dimm, ds, sizeof(ds), dm); sb_appendf(&sb, " %s = as_type<float>(_ov);", ds); }
            }
            sb_appendf(&sb, " }\n");
            p = end;
            continue;
        }
        if (opc == 62 || opc == 63) { /* RET / RETC */
            if (opc == 63) {
                DxbcOp cond;
                char ac[256];
                decode_operand(toks, cur, end, &cond);
                fmt_src(&cond, 0x1, ac, sizeof(ac));
                sb_appendf(&sb, "    if (as_type<uint>(%s) %s 0u) {\n", ac, ((tok0 >> 18) & 1) ? "!=" : "==");
            } else if (cf_depth == 0) {
                emitted_ret = 1;
            }
            if (out->is_compute) {
                sb_appendf(&sb, "    return;\n");
            } else if (!out->is_pixel) {
                uint32_t seen_out = 0;
                sb_appendf(&sb, "    VSOut _out;\n");
                for (int i = 0; i < out->num_outputs; i++) {
                    uint32_t r = out->outputs[i].reg & 31U;
                    if (seen_out & (1U << r)) continue;
                    seen_out |= (1U << r);
                    sb_appendf(&sb, "    _out.o%u = o%u;\n", r, r);
                }
                if (clip_reg >= 0) sb_appendf(&sb, "    _out._clip = o%d.x;\n", clip_reg);
                emit_vs_layer(&sb, out);
                sb_appendf(&sb, "    return _out;\n");
            } else {
                emit_ps_return(&sb, ps_rt_count, out->ps_writes_depth);
            }
            if (opc == 63) sb_appendf(&sb, "    }\n");
            p = end;
            continue;
        }

        DxbcOp d, s0, s1, s2;
        char ds[64], dm[8], a0[256], a1[256], a2[256];
        int wrote_dst = 0;
        if (opc == 54) { /* MOV */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            sb_appendf(&sb, "    %s = %s;\n", ds, a0);
            wrote_dst = 1;
        } else if (opc == 0 || opc == 56 || opc == 14) { /* ADD / MUL / DIV */
            const char *sym = (opc == 0) ? "+" : (opc == 56 ? "*" : "/");
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            fmt_src(&s1, m, a1, sizeof(a1));
            sb_appendf(&sb, "    %s = (%s) %s (%s);\n", ds, a0, sym, a1);
            wrote_dst = 1;
        } else if (opc == 50) { /* MAD */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            cur = decode_operand(toks, cur, end, &s2);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            fmt_src(&s1, m, a1, sizeof(a1));
            fmt_src(&s2, m, a2, sizeof(a2));
            sb_appendf(&sb, "    %s = fma(%s, %s, %s);\n", ds, a0, a1, a2);
            wrote_dst = 1;
        } else if (opc == 15 || opc == 16 || opc == 17) { /* DP2 / DP3 / DP4 */
            uint32_t dp_mask = (opc == 15) ? 0x3 : (opc == 16 ? 0x7 : 0xF);
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, dp_mask, a0, sizeof(a0));
            fmt_src(&s1, dp_mask, a1, sizeof(a1));
            int nc = mask_lane_count(m);
            if (nc == 1) sb_appendf(&sb, "    %s = dot(%s, %s);\n", ds, a0, a1);
            else         sb_appendf(&sb, "    %s = float%d(dot(%s, %s));\n", ds, nc, a0, a1);
            wrote_dst = 1;
        } else if (opc == 51 || opc == 52) { /* MIN / MAX */
            const char *fn = (opc == 51) ? "min" : "max";
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            fmt_src(&s1, m, a1, sizeof(a1));
            sb_appendf(&sb, "    %s = %s(%s, %s);\n", ds, fn, a0, a1);
            wrote_dst = 1;
        } else if (opc == 68 || opc == 75 || opc == 26 || opc == 25 || opc == 47 ||
                   opc == 64 || opc == 65 || opc == 66 || opc == 67 ||
                   opc == 11 || opc == 12 || (opc >= 122 && opc <= 125)) { /* RSQ/SQRT/FRC/EXP/LOG/ROUND/DERIV */
            const char *fn =
                (opc == 68) ? "rsqrt" : (opc == 75 ? "sqrt" : (opc == 26 ? "fract" :
                (opc == 25 ? "exp2" : (opc == 47 ? "log2" :
                (opc == 64 ? "rint" : (opc == 65 ? "floor" : (opc == 66 ? "ceil" :
                (opc == 67 ? "trunc" : ((opc == 11 || opc == 122 || opc == 123) ? "dfdx" : "dfdy")))))))));
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            sb_appendf(&sb, "    %s = %s(%s);\n", ds, fn, a0);
            wrote_dst = 1;
        } else if (opc == 129) { /* RCP */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            sb_appendf(&sb, "    %s = (1.0 / (%s));\n", ds, a0);
            wrote_dst = 1;
        } else if (opc == 109 || opc == 126 || opc == 127 || opc == 128) { /* GATHER4 / _C / _PO / _PO_C */
            DxbcOp stex, ssamp, soff, sref;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            if (opc == 127 || opc == 128) cur = decode_operand(toks, cur, end, &soff);
            cur = decode_operand(toks, cur, end, &stex);
            cur = decode_operand(toks, cur, end, &ssamp);
            if (opc == 126 || opc == 128) cur = decode_operand(toks, cur, end, &sref);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, 0x3, a0, sizeof(a0));
            static const char *const comp_names[4] = {"component::x", "component::y", "component::z", "component::w"};
            /* The sampler operand names the channel to gather; the resource swizzle reorders the four texels. */
            uint32_t ci = (opc == 126 || opc == 128) ? 0U : (ssamp.sel_mode == 2) ? (ssamp.select1 & 3U) : (ssamp.sel_mode == 1) ? (ssamp.swizzle & 3U) : 0U;
            char gsw[8], proj[8];
            int np = 0;
            fmt_swizzle(&stex, gsw);
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = gsw[i];
            proj[np] = '\0';
            char off_str[300];
            char uv_expr[512];
            if (opc == 127 || opc == 128) {
                /* MSL gather() requires a compile-time constant offset; fold runtime int2 offset into UV. */
                fmt_src(&soff, 0x3, a1, sizeof(a1));
                snprintf(uv_expr, sizeof(uv_expr), "((%s) + float2(as_type<int2>(%s)) / float2(max(t%u.get_width(), 1u), max(t%u.get_height(), 1u)))", a0, a1, stex.idx[0], stex.idx[0]);
                off_str[0] = '\0';
            } else {
                snprintf(uv_expr, sizeof(uv_expr), "%s", a0);
                snprintf(off_str, sizeof(off_str), ", int2(%d, %d)", aoff_u, aoff_v);
            }
            if (stex.idx[0] < 32 && ssamp.idx[0] < 16 && (tex_mask & (1U << stex.idx[0])) && (samp_mask & (1U << ssamp.idx[0])) && (tex_dim[stex.idx[0]] == 2 || (tex_dim[stex.idx[0]] >= 4 && tex_dim[stex.idx[0]] <= 6))) {
                uint8_t gdim = tex_dim[stex.idx[0]];
                char arr_arg[160] = "";
                if (gdim == 4 || gdim == 6) { /* cube: direction vector, no texel offset */
                    fmt_src(&s0, 0x7, a0, sizeof(a0));
                    snprintf(uv_expr, sizeof(uv_expr), "%s", a0);
                    off_str[0] = '\0';
                }
                if (gdim == 5 || gdim == 6) {
                    char az[128];
                    fmt_src(&s0, gdim == 5 ? 0x4 : 0x8, az, sizeof(az));
                    snprintf(arr_arg, sizeof(arr_arg), ", uint(max(rint(%s), 0.0))", az);
                }
                if (opc == 126 || opc == 128) {
                    fmt_src(&sref, 0x1, a2, sizeof(a2));
                    if (out->cmp_samp_slot != 0xFF)
                        sb_appendf(&sb, "    %s = (_dxbc_cmp4(_scmp[%u], (%s), t%u.gather(s%u, %s%s%s, %s))).%s;\n",
                                   ds, ssamp.idx[0], a2, stex.idx[0], ssamp.idx[0], uv_expr, arr_arg, off_str, comp_names[ci], proj);
                    else
                        sb_appendf(&sb, "    %s = (float4(float4(%s) <= t%u.gather(s%u, %s%s%s, %s))).%s;\n",
                                   ds, a2, stex.idx[0], ssamp.idx[0], uv_expr, arr_arg, off_str, comp_names[ci], proj);
                } else {
                    const char *wp = (tex_rtype[stex.idx[0]] != 0) ? "as_type<float4>(" : "(";
                    sb_appendf(&sb, "    %s = %st%u.gather(s%u, %s%s%s, %s)).%s;\n",
                               ds, wp, stex.idx[0], ssamp.idx[0], uv_expr, arr_arg, off_str, comp_names[ci], proj);
                }
            } else {
                sb_appendf(&sb, "    %s = (float4(0.0)).%s;\n", ds, dm);
            }
            wrote_dst = 1;
        } else if (opc == 130) { /* F32TOF16 */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(uint(as_type<ushort>(half(%s))));\n", ds, a0);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(uint%d(as_type<ushort%d>(half%d(%s))));\n", ds, nc, nc, nc, nc, a0);
        } else if (opc == 131) { /* F16TOF32 */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            if (nc == 1) sb_appendf(&sb, "    %s = float(as_type<half>(ushort(as_type<uint>(%s))));\n", ds, a0);
            else         sb_appendf(&sb, "    %s = float%d(as_type<half%d>(ushort%d(as_type<uint%d>(%s))));\n", ds, nc, nc, nc, nc, a0);
            wrote_dst = 1;
        } else if (opc == 134 || opc == 135 || opc == 136 || opc == 141) { /* COUNTBITS/FIRSTBIT_HI/LO/BFREV */
            const char *fn = (opc == 134) ? "popcount" : (opc == 135 ? "clz" : (opc == 136 ? "ctz" : "reverse_bits"));
            int z_neg1 = (opc == 135 || opc == 136); /* DXBC FIRSTBIT_HI/LO return 0xFFFFFFFF for 0 */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            if (z_neg1) {
                if (nc == 1) sb_appendf(&sb, "    { uint _fb = as_type<uint>(%s); %s = as_type<float>(_fb == 0u ? 0xFFFFFFFFu : %s(_fb)); }\n", a0, ds, fn);
                else         sb_appendf(&sb, "    { uint%d _fb = as_type<uint%d>(%s); %s = as_type<float%d>(select(%s(_fb), uint%d(0xFFFFFFFFu), _fb == 0u)); }\n", nc, nc, a0, ds, nc, fn, nc);
            } else {
                if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(%s(as_type<uint>(%s)));\n", ds, fn, a0);
                else         sb_appendf(&sb, "    %s = as_type<float%d>(%s(as_type<uint%d>(%s)));\n", ds, nc, fn, nc, a0);
            }
        } else if (opc == 137) { /* FIRSTBIT_SHI */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            static const char ch4[4] = {'x', 'y', 'z', 'w'};
            const char *dpfx = (d.reg_type == 2) ? "o" : "r";
            sb_appendf(&sb, "    { uint4 _t;\n");
            for (int i = 0; i < 4; i++) {
                if (!(m & (1U << i))) continue;
                fmt_src(&s0, 1U << i, a0, sizeof(a0));
                sb_appendf(&sb, "    { uint _u = as_type<uint>(%s); uint _m = (as_type<int>(_u) < 0) ? ~_u : _u; _t.%c = _m == 0u ? 0xFFFFFFFFu : clz(_m); }\n",
                           a0, ch4[i]);
            }
            for (int i = 0; i < 4; i++)
                if (m & (1U << i)) sb_appendf(&sb, "    %s%u.%c = as_type<float>(_t.%c);\n", dpfx, d.idx[0], ch4[i], ch4[i]);
            sb_appendf(&sb, "    }\n");
        } else if (opc == 142) { /* SWAPC (dst0, dst1, cond, src1, src2) */
            DxbcOp d1;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &d1);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            cur = decode_operand(toks, cur, end, &s2);
            uint32_t m0 = (d.reg_type != 13) ? (d.mask ? d.mask : 0xF) : 0;
            uint32_t m1 = (d1.reg_type != 13) ? (d1.mask ? d1.mask : 0xF) : 0;
            uint32_t mu = m0 | m1;
            static const char ch4[4] = {'x', 'y', 'z', 'w'};
            sb_appendf(&sb, "    {\n");
            for (int i = 0; i < 4; i++) {
                if (!(mu & (1U << i))) continue;
                fmt_src(&s0, 1U << i, a0, sizeof(a0));
                fmt_src(&s1, 1U << i, a1, sizeof(a1));
                fmt_src(&s2, 1U << i, a2, sizeof(a2));
                sb_appendf(&sb, "        uint _sc%d = as_type<uint>(%s); float _sa%d = %s; float _sb%d = %s;\n", i, a0, i, a1, i, a2);
            }
            for (int i = 0; i < 4; i++) {
                char dl[128];
                if (m0 & (1U << i)) { fmt_dst_lane(&d, i, dl, sizeof(dl)); sb_appendf(&sb, "        %s = _sc%d ? _sb%d : _sa%d;\n", dl, i, i, i); }
                if (m1 & (1U << i)) { fmt_dst_lane(&d1, i, dl, sizeof(dl)); sb_appendf(&sb, "        %s = _sc%d ? _sa%d : _sb%d;\n", dl, i, i, i); }
            }
            sb_appendf(&sb, "    }\n");
        } else if (opc == 138 || opc == 139) { /* UBFE / IBFE (dst, width, offset, src) */
            const char *it = (opc == 138) ? "uint" : "int";
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            cur = decode_operand(toks, cur, end, &s2);
            uint32_t m = d.mask ? d.mask : 0xF;
            static const char ch4[4] = {'x', 'y', 'z', 'w'};
            sb_appendf(&sb, "    { float4 _t; /* a source may also be the destination */\n");
            for (int i = 0; i < 4; i++) {
                if (!(m & (1U << i))) continue;
                fmt_src(&s0, 1U << i, a0, sizeof(a0));
                fmt_src(&s1, 1U << i, a1, sizeof(a1));
                fmt_src(&s2, 1U << i, a2, sizeof(a2));
                sb_appendf(&sb, "    _t.%c = as_type<float>(extract_bits(as_type<%s>(%s), as_type<uint>(%s) & 31u, as_type<uint>(%s) & 31u));\n",
                           ch4[i], it, a2, a1, a0);
            }
            for (int i = 0; i < 4; i++) {
                if (m & (1U << i)) {
                    char dl[128];
                    fmt_dst_lane(&d, i, dl, sizeof(dl));
                    sb_appendf(&sb, "    %s = _t.%c;\n", dl, ch4[i]);
                }
            }
            sb_appendf(&sb, "    }\n");
        } else if (opc == 140) { /* BFI (dst, width, offset, insert, base) */
            DxbcOp s3;
            char a3[256];
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            cur = decode_operand(toks, cur, end, &s2);
            cur = decode_operand(toks, cur, end, &s3);
            uint32_t m = d.mask ? d.mask : 0xF;
            static const char ch4[4] = {'x', 'y', 'z', 'w'};
            sb_appendf(&sb, "    { float4 _t;\n");
            for (int i = 0; i < 4; i++) {
                if (!(m & (1U << i))) continue;
                fmt_src(&s0, 1U << i, a0, sizeof(a0));
                fmt_src(&s1, 1U << i, a1, sizeof(a1));
                fmt_src(&s2, 1U << i, a2, sizeof(a2));
                fmt_src(&s3, 1U << i, a3, sizeof(a3));
                sb_appendf(&sb, "    _t.%c = as_type<float>(insert_bits(as_type<uint>(%s), as_type<uint>(%s), as_type<uint>(%s) & 31u, as_type<uint>(%s) & 31u));\n",
                           ch4[i], a3, a2, a1, a0);
            }
            for (int i = 0; i < 4; i++) {
                if (m & (1U << i)) {
                    char dl[128];
                    fmt_dst_lane(&d, i, dl, sizeof(dl));
                    sb_appendf(&sb, "    %s = _t.%c;\n", dl, ch4[i]);
                }
            }
            sb_appendf(&sb, "    }\n");
        } else if (opc == 77) { /* SINCOS */
            DxbcOp dcos;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &dcos);
            cur = decode_operand(toks, cur, end, &s0);
            fmt_src(&s0, 0xF, a1, sizeof(a1));
            sb_appendf(&sb, "    { float4 _s = float4(%s); /* read before either result is written */\n", a1);
            if (d.reg_type != 13) { /* not NULL */
                uint32_t m = d.mask ? d.mask : 0xF;
                fmt_dst(&d, ds, sizeof(ds), dm);
                char lanes[5]; int nl = 0;
                for (int i = 0; i < 4; i++) if (m & (1U << i)) lanes[nl++] = "xyzw"[i];
                lanes[nl] = '\0';
                sb_appendf(&sb, "    %s = sin(_s.%s);\n", ds, lanes);
            }
            if (dcos.reg_type != 13) {
                uint32_t m = dcos.mask ? dcos.mask : 0xF;
                fmt_dst(&dcos, ds, sizeof(ds), dm);
                char lanes[5]; int nl = 0;
                for (int i = 0; i < 4; i++) if (m & (1U << i)) lanes[nl++] = "xyzw"[i];
                lanes[nl] = '\0';
                sb_appendf(&sb, "    %s = cos(_s.%s);\n", ds, lanes);
            }
            sb_appendf(&sb, "    }\n");
        } else if (opc == 55) { /* MOVC */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            cur = decode_operand(toks, cur, end, &s2);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            fmt_src(&s1, m, a1, sizeof(a1));
            fmt_src(&s2, m, a2, sizeof(a2));
            if (nc == 1) sb_appendf(&sb, "    %s = (as_type<uint>(%s) != 0u) ? (%s) : (%s);\n", ds, a0, a1, a2);
            else         sb_appendf(&sb, "    %s = select(%s, %s, as_type<uint%d>(%s) != 0u);\n", ds, a2, a1, nc, a0);
            wrote_dst = 1;
        } else if (opc == 24 || opc == 57 || opc == 49 || opc == 29) { /* EQ / NE / LT / GE */
            const char *cmp = (opc == 24) ? "==" : (opc == 57 ? "!=" : (opc == 49 ? "<" : ">="));
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            fmt_src(&s1, m, a1, sizeof(a1));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(((%s) %s (%s)) ? 0xFFFFFFFFu : 0u);\n", ds, a0, cmp, a1);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(select(uint%d(0u), uint%d(0xFFFFFFFFu), (%s) %s (%s)));\n", ds, nc, nc, nc, a0, cmp, a1);
        } else if (opc == 32 || opc == 33 || opc == 34 || opc == 39 || opc == 79 || opc == 80) { /* IEQ/IGE/ILT/INE/ULT/UGE */
            const char *cmp = (opc == 32) ? "==" : (opc == 39 ? "!=" : ((opc == 34 || opc == 79) ? "<" : ">="));
            const char *it  = (opc == 79 || opc == 80) ? "uint" : "int";
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src_i(&s0, m, a0, sizeof(a0));
            fmt_src_i(&s1, m, a1, sizeof(a1));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>((as_type<%s>(%s) %s as_type<%s>(%s)) ? 0xFFFFFFFFu : 0u);\n", ds, it, a0, cmp, it, a1);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(select(uint%d(0u), uint%d(0xFFFFFFFFu), as_type<%s%d>(%s) %s as_type<%s%d>(%s)));\n", ds, nc, nc, nc, it, nc, a0, cmp, it, nc, a1);
        } else if (opc == 1 || opc == 60 || opc == 87 || opc == 30 || opc == 41 || opc == 42 || opc == 85) { /* AND/OR/XOR/IADD/ISHL/ISHR/USHR */
            const char *bop = (opc == 1) ? "&" : (opc == 60 ? "|" : (opc == 87 ? "^" : (opc == 30 ? "+" : (opc == 41 ? "<<" : ">>"))));
            const char *it = (opc == 42) ? "int" : "uint";
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src_i(&s0, m, a0, sizeof(a0));
            fmt_src_i(&s1, m, a1, sizeof(a1));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(as_type<%s>(%s) %s as_type<%s>(%s));\n", ds, it, a0, bop, it, a1);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(as_type<%s%d>(%s) %s as_type<%s%d>(%s));\n", ds, nc, it, nc, a0, bop, it, nc, a1);
        } else if (opc == 38 || opc == 81) { /* IMUL / UMUL (dhi, dlo, s0, s1) */
            DxbcOp dlo;
            const char *it = (opc == 38) ? "int" : "uint";
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &dlo);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            if (d.reg_type != 13) { /* high half: kept aside, its register may feed the low half */
                fmt_src_i(&s0, 0xF, a0, sizeof(a0));
                fmt_src_i(&s1, 0xF, a1, sizeof(a1));
                sb_appendf(&sb, "    { %s4 _hi = mulhi(as_type<%s4>(float4(%s)), as_type<%s4>(float4(%s)));\n", it, it, a0, it, a1);
            }
            if (dlo.reg_type != 13) {
                uint32_t m = dlo.mask ? dlo.mask : 0xF;
                int nc = mask_lane_count(m);
                fmt_dst(&dlo, ds, sizeof(ds), dm);
                fmt_src_i(&s0, m, a0, sizeof(a0));
                fmt_src_i(&s1, m, a1, sizeof(a1));
                if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(as_type<%s>(%s) * as_type<%s>(%s));\n", ds, it, a0, it, a1);
                else         sb_appendf(&sb, "    %s = as_type<float%d>(as_type<%s%d>(%s) * as_type<%s%d>(%s));\n", ds, nc, it, nc, a0, it, nc, a1);
            }
            if (d.reg_type != 13) {
                uint32_t m = d.mask ? d.mask : 0xF;
                for (int i = 0; i < 4; i++) {
                    if (m & (1U << i)) {
                        char dl[128];
                        fmt_dst_lane(&d, i, dl, sizeof(dl));
                        sb_appendf(&sb, "    %s = as_type<float>(_hi.%c);\n", dl, "xyzw"[i]);
                    }
                }
                sb_appendf(&sb, "    }\n");
            }
        } else if (opc == 35 || opc == 82) { /* IMAD / UMAD */
            const char *it = (opc == 35) ? "int" : "uint";
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            cur = decode_operand(toks, cur, end, &s2);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src_i(&s0, m, a0, sizeof(a0));
            fmt_src_i(&s1, m, a1, sizeof(a1));
            fmt_src_i(&s2, m, a2, sizeof(a2));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(as_type<%s>(%s) * as_type<%s>(%s) + as_type<%s>(%s));\n", ds, it, a0, it, a1, it, a2);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(as_type<%s%d>(%s) * as_type<%s%d>(%s) + as_type<%s%d>(%s));\n", ds, nc, it, nc, a0, it, nc, a1, it, nc, a2);
        } else if (opc == 36 || opc == 37 || opc == 83 || opc == 84) { /* IMIN/IMAX/UMAX/UMIN */
            const char *fn = (opc == 37 || opc == 84) ? "min" : "max";
            const char *it = (opc == 83 || opc == 84) ? "uint" : "int";
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src_i(&s0, m, a0, sizeof(a0));
            fmt_src_i(&s1, m, a1, sizeof(a1));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(%s(as_type<%s>(%s), as_type<%s>(%s)));\n", ds, fn, it, a0, it, a1);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(%s(as_type<%s%d>(%s), as_type<%s%d>(%s)));\n", ds, nc, fn, it, nc, a0, it, nc, a1);
        } else if (opc == 40) { /* INEG */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src_i(&s0, m, a0, sizeof(a0));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(-as_type<int>(%s));\n", ds, a0);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(-as_type<int%d>(%s));\n", ds, nc, nc, a0);
        } else if (opc == 78) { /* UDIV (dquot, drem, s0, s1) */
            DxbcOp drem;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &drem);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            fmt_src(&s0, 0xF, a0, sizeof(a0));
            fmt_src(&s1, 0xF, a1, sizeof(a1));
            sb_appendf(&sb, "    { uint4 _n = as_type<uint4>(float4(%s)), _d = as_type<uint4>(float4(%s)); /* read before either result is written */\n"
                            "    uint4 _q = select(_n / max(_d, 1u), uint4(0xFFFFFFFFu), _d == 0u), _r = select(_n %% max(_d, 1u), uint4(0xFFFFFFFFu), _d == 0u);\n",
                       a0, a1);
            if (d.reg_type != 13) {
                uint32_t m = d.mask ? d.mask : 0xF;
                fmt_dst(&d, ds, sizeof(ds), dm);
                char lanes[5]; int nl = 0;
                for (int i = 0; i < 4; i++) if (m & (1U << i)) lanes[nl++] = "xyzw"[i];
                lanes[nl] = '\0';
                sb_appendf(&sb, "    %s = as_type<float%s>(_q.%s);\n", ds, nl > 1 ? (nl == 2 ? "2" : nl == 3 ? "3" : "4") : "", lanes);
            }
            if (drem.reg_type != 13) {
                uint32_t m = drem.mask ? drem.mask : 0xF;
                fmt_dst(&drem, ds, sizeof(ds), dm);
                char lanes[5]; int nl = 0;
                for (int i = 0; i < 4; i++) if (m & (1U << i)) lanes[nl++] = "xyzw"[i];
                lanes[nl] = '\0';
                sb_appendf(&sb, "    %s = as_type<float%s>(_r.%s);\n", ds, nl > 1 ? (nl == 2 ? "2" : nl == 3 ? "3" : "4") : "", lanes);
            }
            sb_appendf(&sb, "    }\n");
        } else if (opc == 43 || opc == 86 || opc == 27 || opc == 28) { /* ITOF / UTOF / FTOI / FTOU */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            if (opc == 43 || opc == 86) {
                const char *it = (opc == 43) ? "int" : "uint";
                if (nc == 1) sb_appendf(&sb, "    %s = float(as_type<%s>(%s));\n", ds, it, a0);
                else         sb_appendf(&sb, "    %s = float%d(as_type<%s%d>(%s));\n", ds, nc, it, nc, a0);
            } else {
                const char *it = (opc == 27) ? "int" : "uint";
                if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(%s(%s));\n", ds, it, a0);
                else         sb_appendf(&sb, "    %s = as_type<float%d>(%s%d(%s));\n", ds, nc, it, nc, a0);
            }
        } else if (opc == 69 || opc == 70 || opc == 71 || opc == 72 || opc == 73 || opc == 74) { /* SAMPLE / SAMPLE_C / SAMPLE_C_LZ / SAMPLE_L / SAMPLE_D / SAMPLE_B */
            DxbcOp stex, ssamp;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &stex);
            cur = decode_operand(toks, cur, end, &ssamp);
            if (opc == 70 || opc == 71 || opc == 72 || opc == 74) cur = decode_operand(toks, cur, end, &s1);
            else if (opc == 73) { cur = decode_operand(toks, cur, end, &s1); cur = decode_operand(toks, cur, end, &s2); }
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            uint8_t sdim = (stex.idx[0] < 32) ? tex_dim[stex.idx[0]] : 2;
            int is_1d = (stex.idx[0] < 32 && (tex_1d_mask & (1U << stex.idx[0])) != 0);
            uint32_t coord_mask = is_1d ? 0x1 : ((sdim == 3 || sdim == 4 || sdim == 6) ? 0x7 : 0x3);
            fmt_src(&s0, coord_mask, a0, sizeof(a0));
            char coord_expr[272];
            if (is_1d) snprintf(coord_expr, sizeof(coord_expr), "float2(%s, 0.0)", a0);
            else       snprintf(coord_expr, sizeof(coord_expr), "%s", a0);
            char arr_arg[160] = "";
            if (sdim == 5 || sdim == 6) {
                char az[128];
                fmt_src(&s0, (sdim == 6) ? 0x8 : (is_1d ? 0x2 : 0x4), az, sizeof(az));
                snprintf(arr_arg, sizeof(arr_arg), ", uint(max(rint(%s), 0.0))", az);
            }
            /* Project stex swizzle onto destination write mask */
            char tsw[8], proj[8];
            fmt_swizzle(&stex, tsw);
            int np = 0;
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = tsw[i];
            if (np == 0) strcpy(proj, tsw); else proj[np] = '\0';
            if (stex.idx[0] < 32 && ssamp.idx[0] < 16 && (tex_mask & (1U << stex.idx[0])) && (samp_mask & (1U << ssamp.idx[0]))) {
                char aoff_arg[48] = "";
                if (has_aoff && (sdim == 2 || sdim == 5)) snprintf(aoff_arg, sizeof(aoff_arg), ", int2(%d, %d)", aoff_u, is_1d ? 0 : aoff_v);
                else if (has_aoff && sdim == 3) snprintf(aoff_arg, sizeof(aoff_arg), ", int3(%d, %d, %d)", aoff_u, aoff_v, aoff_w);
                if (opc == 70 || opc == 71) { /* SAMPLE_C / SAMPLE_C_LZ */
                    fmt_src(&s1, 0x1, a1, sizeof(a1));
                    const char *lvl = (opc == 71 || !out->is_pixel) ? ", level(0.0)" : "";
                    if (out->cmp_samp_slot != 0xFF && (sdim == 2 || sdim == 5) && tex_rtype[stex.idx[0]] == 0)
                        sb_appendf(&sb, "    %s = (float4(_dxbc_pcf(_scmp[%u], (%s), t%u, s%u, %s%s, float2(%d, %d)))).%s;\n",
                                   ds, ssamp.idx[0], a1, stex.idx[0], ssamp.idx[0], coord_expr, arr_arg,
                                   has_aoff ? aoff_u : 0, (has_aoff && !is_1d) ? aoff_v : 0, proj);
                    else if (out->cmp_samp_slot != 0xFF)
                        sb_appendf(&sb, "    %s = (float4(_dxbc_cmp(_scmp[%u], (%s), (t%u.sample(s%u, %s%s%s%s)).x))).%s;\n",
                                   ds, ssamp.idx[0], a1, stex.idx[0], ssamp.idx[0], coord_expr, arr_arg, lvl, aoff_arg, proj);
                    else
                        sb_appendf(&sb, "    %s = (float4(float((%s) <= (t%u.sample(s%u, %s%s%s%s)).x))).%s;\n",
                                   ds, a1, stex.idx[0], ssamp.idx[0], coord_expr, arr_arg, lvl, aoff_arg, proj);
                } else if (opc == 72) {
                    fmt_src(&s1, 0x1, a1, sizeof(a1));
                    sb_appendf(&sb, "    %s = (t%u.sample(s%u, %s%s, level(%s)%s)).%s;\n", ds, stex.idx[0], ssamp.idx[0], coord_expr, arr_arg, a1, aoff_arg, proj);
                } else if (opc == 74 && out->is_pixel && sdim >= 2 && sdim <= 6) { /* SAMPLE_B */
                    fmt_src(&s1, 0x1, a1, sizeof(a1));
                    sb_appendf(&sb, "    %s = (t%u.sample(s%u, %s%s, bias(%s)%s)).%s;\n", ds, stex.idx[0], ssamp.idx[0], coord_expr, arr_arg, a1, aoff_arg, proj);
                } else if (opc == 73 && sdim >= 2 && sdim <= 6) { /* SAMPLE_D */
                    fmt_src(&s1, coord_mask, a1, sizeof(a1));
                    fmt_src(&s2, coord_mask, a2, sizeof(a2));
                    char grad_x[272], grad_y[272];
                    if (is_1d) {
                        snprintf(grad_x, sizeof(grad_x), "float2(%s, 0.0)", a1);
                        snprintf(grad_y, sizeof(grad_y), "float2(%s, 0.0)", a2);
                    } else {
                        snprintf(grad_x, sizeof(grad_x), "%s", a1);
                        snprintf(grad_y, sizeof(grad_y), "%s", a2);
                    }
                    sb_appendf(&sb, "    %s = (t%u.sample(s%u, %s%s, %s(%s, %s)%s)).%s;\n", ds, stex.idx[0], ssamp.idx[0], coord_expr, arr_arg,
                               sdim == 3 ? "gradient3d" : ((sdim == 4 || sdim == 6) ? "gradientcube" : "gradient2d"), grad_x, grad_y, aoff_arg, proj);
                } else {
                    const char *lvl = out->is_pixel ? "" : ", level(0.0)";
                    sb_appendf(&sb, "    %s = (t%u.sample(s%u, %s%s%s%s)).%s;\n", ds, stex.idx[0], ssamp.idx[0], coord_expr, arr_arg, lvl, aoff_arg, proj);
                }
            } else {
                sb_appendf(&sb, "    %s = (float4(1.0)).%s;\n", ds, proj);
            }
            wrote_dst = 1;
        } else if (opc == 45 || opc == 46) { /* LD / LD_MS */
            DxbcOp stex;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &stex);
            if (opc == 46) cur = decode_operand(toks, cur, end, &s1);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            char tsw[8], proj[8];
            fmt_swizzle(&stex, tsw);
            int np = 0;
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = tsw[i];
            if (np == 0) strcpy(proj, tsw); else proj[np] = '\0';
            if (stex.idx[0] < 32 && (tex_mask & (1U << stex.idx[0]))) {
                uint8_t dim = tex_dim[stex.idx[0]];
                int is_1d = (tex_1d_mask & (1U << stex.idx[0])) != 0;
                int is_int = (tex_rtype[stex.idx[0]] != 0);
                const char *wp = is_int ? "as_type<float4>(" : "(";
                if (dim == 1) {
                    fmt_src(&s0, 0x1, a0, sizeof(a0));
                    sb_appendf(&sb, "    %s = %st%u.read(uint(as_type<int>(%s)))).%s;\n",
                               ds, wp, stex.idx[0], a0, proj);
                } else if (dim == 3) {
                    fmt_src(&s0, 0x7, a0, sizeof(a0));
                    fmt_src(&s0, 0x8, a1, sizeof(a1));
                    sb_appendf(&sb, "    %s = %st%u.read(uint3(as_type<int3>(%s)), uint(as_type<int>(%s)))).%s;\n",
                               ds, wp, stex.idx[0], a0, a1, proj);
                } else if (dim == 5 && is_1d) { /* TEXTURE1DARRAY: x=coord, y=slice, z=mip */
                    fmt_src(&s0, 0x1, a0, sizeof(a0));
                    fmt_src(&s0, 0x2, a1, sizeof(a1));
                    fmt_src(&s0, 0x4, a2, sizeof(a2));
                    sb_appendf(&sb, "    %s = %st%u.read(uint2(uint(as_type<int>(%s)), 0u), uint(as_type<int>(%s)), uint(as_type<int>(%s)))).%s;\n",
                               ds, wp, stex.idx[0], a0, a1, a2, proj);
                } else if (dim == 5) {
                    fmt_src(&s0, 0x3, a0, sizeof(a0));
                    fmt_src(&s0, 0x4, a1, sizeof(a1));
                    fmt_src(&s0, 0x8, a2, sizeof(a2));
                    sb_appendf(&sb, "    %s = %st%u.read(uint2(as_type<int2>(%s)), uint(as_type<int>(%s)), uint(as_type<int>(%s)))).%s;\n",
                               ds, wp, stex.idx[0], a0, a1, a2, proj);
                } else if (is_1d) { /* TEXTURE1D: x=coord, y=mip */
                    fmt_src(&s0, 0x1, a0, sizeof(a0));
                    fmt_src(&s0, 0x2, a1, sizeof(a1));
                    sb_appendf(&sb, "    %s = %st%u.read(uint2(uint(as_type<int>(%s)), 0u), uint(as_type<int>(%s)))).%s;\n",
                               ds, wp, stex.idx[0], a0, a1, proj);
                } else {
                    fmt_src(&s0, 0x3, a0, sizeof(a0));
                    if (opc == 46) {
                        sb_appendf(&sb, "    %s = %st%u.read(uint2(as_type<int2>(%s)), 0)).%s;\n", ds, wp, stex.idx[0], a0, proj);
                    } else {
                        fmt_src(&s0, 0x4, a1, sizeof(a1));
                        sb_appendf(&sb, "    %s = %st%u.read(uint2(as_type<int2>(%s)), uint(as_type<int>(%s)))).%s;\n",
                                   ds, wp, stex.idx[0], a0, a1, proj);
                    }
                }
            } else {
                sb_appendf(&sb, "    %s = (float4(0.0)).%s;\n", ds, proj);
            }
            wrote_dst = 1;
        } else if (opc == 13 && out->is_pixel) { /* DISCARD */
            cur = decode_operand(toks, cur, end, &s0);
            fmt_src(&s0, 0x1, a0, sizeof(a0));
            int nz = (tok0 >> 18) & 1;
            out->ps_discards = 1;
            sb_appendf(&sb, "    if (as_type<uint>(%s) %s 0u) discard_fragment();\n", a0, nz ? "!=" : "==");
        } else if (opc == 31) { /* IF */
            cf_depth++;
            cur = decode_operand(toks, cur, end, &s0);
            fmt_src(&s0, 0x1, a0, sizeof(a0));
            int nz = (tok0 >> 18) & 1;
            sb_appendf(&sb, "    if (as_type<uint>(%s) %s 0u) {\n", a0, nz ? "!=" : "==");
        } else if (opc == 18) { /* ELSE */
            sb_appendf(&sb, "    } else {\n");
        } else if (opc == 21) { /* ENDIF */
            if (cf_depth > 0) cf_depth--;
            sb_appendf(&sb, "    }\n");
        } else if (opc == 48) { /* LOOP */
            cf_depth++;
            sb_appendf(&sb, "    while (true) {\n");
        } else if (opc == 22) { /* ENDLOOP */
            if (cf_depth > 0) cf_depth--;
            sb_appendf(&sb, "    }\n");
        } else if (opc == 2) { /* BREAK */
            sb_appendf(&sb, "    break;\n");
        } else if (opc == 76) { /* SWITCH */
            cf_depth++;
            cur = decode_operand(toks, cur, end, &s0);
            fmt_src(&s0, 0x1, a0, sizeof(a0));
            sb_appendf(&sb, "    switch (as_type<int>(%s)) {\n", a0);
        } else if (opc == 6) { /* CASE */
            cur = decode_operand(toks, cur, end, &s0);
            sb_appendf(&sb, "    case %d:\n", (int32_t)s0.imm_u[0]);
        } else if (opc == 10) { /* DEFAULT */
            sb_appendf(&sb, "    default:\n");
        } else if (opc == 23) { /* ENDSWITCH */
            if (cf_depth > 0) cf_depth--;
            sb_appendf(&sb, "    }\n");
        } else if (opc == 190) { /* D3D11_SB_OPCODE_SYNC */
            uint32_t sf = (tok0 >> 11) & 0xFU;
            if (sf & 0xCU) sb_appendf(&sb, "    threadgroup_barrier(mem_flags::mem_threadgroup | mem_flags::mem_device);\n");
            else           sb_appendf(&sb, "    threadgroup_barrier(mem_flags::mem_threadgroup);\n");
        } else if (opc == 58) { /* NOP */
            (void)0;
        } else if (opc == 110) { /* SAMPLE_POS (single-sample: center offset is 0,0) */
            DxbcOp sres;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &sres);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            int nc = mask_lane_count(m);
            sb_appendf(&sb, nc == 1 ? "    %s = 0.0;\n" : "    %s = float%d(0.0);\n", ds, nc);
            wrote_dst = 1;
        } else if (opc == 111) { /* SAMPLE_INFO (single-sample: count is 1) */
            DxbcOp sres;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &sres);
            uint32_t m = d.mask ? d.mask : 0xF;
            uint32_t rmod = (tok0 >> 11) & 3U; /* D3D10_SB_INSTRUCTION_RETURN_TYPE: 0=float, 1=uint */
            fmt_dst(&d, ds, sizeof(ds), dm);
            char tsw[8], proj[8];
            fmt_swizzle(&sres, tsw);
            int np = 0;
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = tsw[i];
            if (np == 0) strcpy(proj, tsw); else proj[np] = '\0';
            if (rmod == 1U) sb_appendf(&sb, "    %s = (as_type<float4>(uint4(1u, 0u, 0u, 0u))).%s;\n", ds, proj);
            else            sb_appendf(&sb, "    %s = (float4(1.0, 0.0, 0.0, 0.0)).%s;\n", ds, proj);
            wrote_dst = 1;
        } else if (opc == 121) { /* D3D11_SB_OPCODE_BUFINFO */
            DxbcOp sres;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &sres);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            char tsw[8], proj[8];
            fmt_swizzle(&sres, tsw);
            int np = 0;
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = tsw[i];
            if (np == 0) strcpy(proj, tsw); else proj[np] = '\0';
            char expr[128] = "0u";
            if (sres.reg_type == 30) {
                uint32_t ridx = sres.idx[0] & 7U;
                if (uav_tex_mask & (1U << ridx)) snprintf(expr, sizeof(expr), "uint(ut%u.get_width())", ridx);
                else if (out->bufinfo_slot != 0xFF) snprintf(expr, sizeof(expr), "_buf_sz[%uu]", 32U + ridx);
            } else {
                uint32_t ridx = sres.idx[0] & 31U;
                if (tex_mask & (1U << ridx)) snprintf(expr, sizeof(expr), "uint(t%u.get_width())", ridx);
                else if (out->bufinfo_slot != 0xFF) snprintf(expr, sizeof(expr), "_buf_sz[%uu]", ridx);
            }
            sb_appendf(&sb, "    %s = (as_type<float4>(uint4(%s))).%s;\n", ds, expr, proj);
            wrote_dst = 1;
        } else if (opc == 61) { /* RESINFO */
            DxbcOp sres;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &sres);
            uint32_t m = d.mask ? d.mask : 0xF;
            uint32_t rmod = (tok0 >> 11) & 3U; /* 0=float, 1=rcpfloat, 2=uint */
            fmt_dst(&d, ds, sizeof(ds), dm);
            char tsw[8], proj[8];
            fmt_swizzle(&sres, tsw);
            int np = 0;
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = tsw[i];
            if (np == 0) strcpy(proj, tsw); else proj[np] = '\0';
            fmt_src(&s0, 0x1, a0, sizeof(a0));
            char expr[256] = "uint4(1u, 1u, 1u, 1u)";
            if (sres.reg_type == 30) {
                uint32_t ridx = sres.idx[0] & 7U;
                if (uav_tex_mask & (1U << ridx)) {
                    int is_u1d = (uav_1d_mask & (1U << ridx)) != 0;
                    if (uav_dim[ridx] == 1) snprintf(expr, sizeof(expr), "uint4(ut%u.get_width(), 0u, 0u, 1u)", ridx);
                    else if (uav_dim[ridx] == 3) snprintf(expr, sizeof(expr), "uint4(ut%u.get_width(), ut%u.get_height(), ut%u.get_depth(), 1u)", ridx, ridx, ridx);
                    else if (uav_dim[ridx] == 5 && is_u1d) snprintf(expr, sizeof(expr), "uint4(ut%u.get_width(), ut%u.get_array_size(), 0u, 1u)", ridx, ridx);
                    else if (uav_dim[ridx] == 5) snprintf(expr, sizeof(expr), "uint4(ut%u.get_width(), ut%u.get_height(), ut%u.get_array_size(), 1u)", ridx, ridx, ridx);
                    else if (is_u1d) snprintf(expr, sizeof(expr), "uint4(ut%u.get_width(), 0u, 0u, 1u)", ridx);
                    else snprintf(expr, sizeof(expr), "uint4(ut%u.get_width(), ut%u.get_height(), 1u, 1u)", ridx, ridx);
                }
            } else {
                uint32_t ridx = sres.idx[0] & 31U;
                if (tex_mask & (1U << ridx)) {
                    int is_1d = (tex_1d_mask & (1U << ridx)) != 0;
                    if (tex_dim[ridx] == 1) snprintf(expr, sizeof(expr), "uint4(t%u.get_width(), 0u, 0u, 1u)", ridx);
                    else if (tex_dim[ridx] == 3) snprintf(expr, sizeof(expr), "uint4(t%u.get_width(uint(as_type<int>(%s))), t%u.get_height(uint(as_type<int>(%s))), t%u.get_depth(uint(as_type<int>(%s))), t%u.get_num_mip_levels())", ridx, a0, ridx, a0, ridx, a0, ridx);
                    else if (tex_dim[ridx] == 5 && is_1d) snprintf(expr, sizeof(expr), "uint4(t%u.get_width(uint(as_type<int>(%s))), t%u.get_array_size(), 0u, t%u.get_num_mip_levels())", ridx, a0, ridx, ridx);
                    else if (tex_dim[ridx] == 5 || tex_dim[ridx] == 6) snprintf(expr, sizeof(expr), "uint4(t%u.get_width(uint(as_type<int>(%s))), t%u.get_height(uint(as_type<int>(%s))), t%u.get_array_size(), t%u.get_num_mip_levels())", ridx, a0, ridx, a0, ridx, ridx);
                    else if (is_1d) snprintf(expr, sizeof(expr), "uint4(t%u.get_width(uint(as_type<int>(%s))), 0u, 0u, t%u.get_num_mip_levels())", ridx, a0, ridx);
                    else snprintf(expr, sizeof(expr), "uint4(t%u.get_width(uint(as_type<int>(%s))), t%u.get_height(uint(as_type<int>(%s))), 1u, t%u.get_num_mip_levels())", ridx, a0, ridx, a0, ridx);
                }
            }
            if (rmod == 2U) sb_appendf(&sb, "    %s = (as_type<float4>(%s)).%s;\n", ds, expr, proj);
            else if (rmod == 1U) sb_appendf(&sb, "    %s = (float4(1.0) / float4(max(%s, uint4(1u)))).%s;\n", ds, expr, proj);
            else sb_appendf(&sb, "    %s = (float4(%s)).%s;\n", ds, expr, proj);
            wrote_dst = 1;
        } else if (opc == 163) { /* LD_UAV_TYPED */
            DxbcOp suav;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &suav);
            uint32_t m = d.mask ? d.mask : 0xF;
            fmt_dst(&d, ds, sizeof(ds), dm);
            char tsw[8], proj[8];
            fmt_swizzle(&suav, tsw);
            int np = 0;
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = tsw[i];
            if (np == 0) strcpy(proj, tsw); else proj[np] = '\0';
            uint32_t ridx = suav.idx[0] & 7U;
            if (uav_tex_mask & (1U << ridx)) {
                int is_u1d = (uav_1d_mask & (1U << ridx)) != 0;
                const char *wp = (uav_rtype[ridx] != 0) ? "as_type<float4>(" : "(";
                if (uav_dim[ridx] == 1) {
                    fmt_src(&s0, 0x1, a0, sizeof(a0));
                    sb_appendf(&sb, "    %s = %sut%u.read(uint(as_type<int>(%s)))).%s;\n", ds, wp, ridx, a0, proj);
                } else if (uav_dim[ridx] == 3) {
                    fmt_src(&s0, 0x7, a0, sizeof(a0));
                    sb_appendf(&sb, "    %s = %sut%u.read(uint3(as_type<int3>(%s)))).%s;\n", ds, wp, ridx, a0, proj);
                } else if (uav_dim[ridx] == 5 && is_u1d) {
                    fmt_src(&s0, 0x1, a0, sizeof(a0));
                    fmt_src(&s0, 0x2, a1, sizeof(a1));
                    sb_appendf(&sb, "    %s = %sut%u.read(uint2(uint(as_type<int>(%s)), 0u), uint(as_type<int>(%s)))).%s;\n", ds, wp, ridx, a0, a1, proj);
                } else if (uav_dim[ridx] == 5) {
                    fmt_src(&s0, 0x3, a0, sizeof(a0));
                    fmt_src(&s0, 0x4, a1, sizeof(a1));
                    sb_appendf(&sb, "    %s = %sut%u.read(uint2(as_type<int2>(%s)), uint(as_type<int>(%s)))).%s;\n", ds, wp, ridx, a0, a1, proj);
                } else if (is_u1d) {
                    fmt_src(&s0, 0x1, a0, sizeof(a0));
                    sb_appendf(&sb, "    %s = %sut%u.read(uint2(uint(as_type<int>(%s)), 0u))).%s;\n", ds, wp, ridx, a0, proj);
                } else {
                    fmt_src(&s0, 0x3, a0, sizeof(a0));
                    sb_appendf(&sb, "    %s = %sut%u.read(uint2(as_type<int2>(%s)))).%s;\n", ds, wp, ridx, a0, proj);
                }
            } else {
                sb_appendf(&sb, "    %s = (float4(0.0)).%s;\n", ds, proj);
            }
            wrote_dst = 1;
        } else if (opc == 164) { /* STORE_UAV_TYPED */
            DxbcOp duav, saddr;
            cur = decode_operand(toks, cur, end, &duav);
            cur = decode_operand(toks, cur, end, &saddr);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t ridx = duav.idx[0] & 7U;
            if (uav_tex_mask & (1U << ridx)) {
                int is_u1d = (uav_1d_mask & (1U << ridx)) != 0;
                fmt_src(&s0, 0xF, a1, sizeof(a1));
                char val[256];
                if (uav_rtype[ridx] == 1) snprintf(val, sizeof(val), "as_type<uint4>(%s)", a1);
                else if (uav_rtype[ridx] == 2) snprintf(val, sizeof(val), "as_type<int4>(%s)", a1);
                else snprintf(val, sizeof(val), "%s", a1);
                if (uav_dim[ridx] == 1) {
                    fmt_src(&saddr, 0x1, a0, sizeof(a0));
                    sb_appendf(&sb, "    ut%u.write(%s, uint(as_type<int>(%s)));\n", ridx, val, a0);
                } else if (uav_dim[ridx] == 3) {
                    fmt_src(&saddr, 0x7, a0, sizeof(a0));
                    sb_appendf(&sb, "    ut%u.write(%s, uint3(as_type<int3>(%s)));\n", ridx, val, a0);
                } else if (uav_dim[ridx] == 5 && is_u1d) {
                    fmt_src(&saddr, 0x1, a0, sizeof(a0));
                    fmt_src(&saddr, 0x2, a2, sizeof(a2));
                    sb_appendf(&sb, "    ut%u.write(%s, uint2(uint(as_type<int>(%s)), 0u), uint(as_type<int>(%s)));\n", ridx, val, a0, a2);
                } else if (uav_dim[ridx] == 5) {
                    fmt_src(&saddr, 0x3, a0, sizeof(a0));
                    fmt_src(&saddr, 0x4, a2, sizeof(a2));
                    sb_appendf(&sb, "    ut%u.write(%s, uint2(as_type<int2>(%s)), uint(as_type<int>(%s)));\n", ridx, val, a0, a2);
                } else if (is_u1d) {
                    fmt_src(&saddr, 0x1, a0, sizeof(a0));
                    sb_appendf(&sb, "    ut%u.write(%s, uint2(uint(as_type<int>(%s)), 0u));\n", ridx, val, a0);
                } else {
                    fmt_src(&saddr, 0x3, a0, sizeof(a0));
                    sb_appendf(&sb, "    ut%u.write(%s, uint2(as_type<int2>(%s)));\n", ridx, val, a0);
                }
            }
        } else if (opc == 165 || opc == 167) { /* LD_RAW / LD_STRUCTURED */
            DxbcOp saddr, soff, sres;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &saddr);
            if (opc == 167) cur = decode_operand(toks, cur, end, &soff);
            cur = decode_operand(toks, cur, end, &sres);
            uint32_t m = d.mask ? d.mask : 0xF;
            uint32_t ridx = (sres.reg_type == 30) ? (sres.idx[0] & 7U) : (sres.reg_type == 31 ? (sres.idx[0] & 31U) : sres.idx[0]);
            const char *bname = (sres.reg_type == 30) ? "u" : (sres.reg_type == 31 ? "g" : "tb");
            if ((bname[0] == 't' && (ridx >= 32 || !(srv_buf_emitted & (1U << ridx)))) ||
                (bname[0] == 'u' && !(uav_mask & (1U << ridx))) ||
                (bname[0] == 'g' && !(tgsm_mask & (1U << ridx)))) {
                if (getenv("ELF64_D3D11_TRACE"))
                    fprintf(stderr, "[dxbc] undeclared %s%u (reg_type=%u idx0=%u srv_buf_mask=0x%x tex_mask=0x%x cs=%d)\n",
                            bname, ridx, sres.reg_type, sres.idx[0], srv_buf_mask, tex_mask, out->is_compute);
                for (int i = 0; i < 4; i++) {
                    if (m & (1U << i)) {
                        char dl[128];
                        fmt_dst_lane(&d, i, dl, sizeof(dl));
                        sb_appendf(&sb, "    %s = 0.0;\n", dl);
                    }
                }
                p = end;
                continue;
            }
            fmt_src(&saddr, 0x1, a0, sizeof(a0));
            if (opc == 167) {
                fmt_src(&soff, 0x1, a1, sizeof(a1));
                uint32_t st = (sres.reg_type == 30 ? uav_stride[ridx] : (sres.reg_type == 31 ? tgsm_stride[ridx] : srv_stride[ridx]));
                if (st == 0) st = 4;
                sb_appendf(&sb, "    { uint _bo = (as_type<uint>(%s) * %uu + as_type<uint>(%s)) >> 2;", a0, st, a1);
            } else {
                sb_appendf(&sb, "    { uint _bo = as_type<uint>(%s) >> 2;", a0);
            }
            int lane = 0;
            for (int i = 0; i < 4; i++) {
                if (m & (1U << i)) {
                    uint32_t sw = (sres.sel_mode == 1) ? ((sres.swizzle >> (i * 2)) & 3U)
                                : (sres.sel_mode == 2) ? (sres.select1 & 3U)
                                : (uint32_t)lane;
                    char dl[128];
                    fmt_dst_lane(&d, i, dl, sizeof(dl));
                    sb_appendf(&sb, " %s = as_type<float>(%s%u[_bo + %uu]);", dl, bname, ridx, sw);
                    lane++;
                }
            }
            sb_appendf(&sb, " }\n");
        } else if (opc == 166 || opc == 168) { /* STORE_RAW / STORE_STRUCTURED */
            DxbcOp duav, saddr, soff;
            cur = decode_operand(toks, cur, end, &duav);
            cur = decode_operand(toks, cur, end, &saddr);
            if (opc == 168) cur = decode_operand(toks, cur, end, &soff);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = duav.mask ? duav.mask : 0xF;
            uint32_t ridx = (duav.reg_type == 31) ? (duav.idx[0] & 31U) : (duav.idx[0] & 7U);
            const char *bname = (duav.reg_type == 31) ? "g" : "u";
            if ((bname[0] == 'u' && !(uav_mask & (1U << ridx))) || (bname[0] == 'g' && !(tgsm_mask & (1U << ridx)))) {
                p = end;
                continue;
            }
            fmt_src(&saddr, 0x1, a0, sizeof(a0));
            if (opc == 168) {
                fmt_src(&soff, 0x1, a1, sizeof(a1));
                uint32_t st = (duav.reg_type == 31 ? tgsm_stride[ridx] : uav_stride[ridx]);
                if (st == 0) st = 4;
                sb_appendf(&sb, "    { uint _bo = (as_type<uint>(%s) * %uu + as_type<uint>(%s)) >> 2;", a0, st, a1);
            } else {
                sb_appendf(&sb, "    { uint _bo = as_type<uint>(%s) >> 2;", a0);
            }
            int lane = 0;
            for (int i = 0; i < 4; i++) {
                if (m & (1U << i)) {
                    fmt_src(&s0, 1U << i, a2, sizeof(a2));
                    sb_appendf(&sb, " %s%u[_bo + %du] = as_type<uint>(%s);", bname, ridx, lane, a2);
                    lane++;
                }
            }
            sb_appendf(&sb, " }\n");
        } else if (opc == 59) { /* NOT */
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            uint32_t m = d.mask ? d.mask : 0xF;
            int nc = mask_lane_count(m);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, m, a0, sizeof(a0));
            if (nc == 1) sb_appendf(&sb, "    %s = as_type<float>(~as_type<uint>(%s));\n", ds, a0);
            else         sb_appendf(&sb, "    %s = as_type<float%d>(~as_type<uint%d>(%s));\n", ds, nc, nc, a0);
        } else if (opc == 108) { /* LOD: x = clamped level, y = unclamped */
            DxbcOp stex, ssamp;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &stex);
            cur = decode_operand(toks, cur, end, &ssamp);
            uint32_t m = d.mask ? d.mask : 0xF;
            uint8_t sdim = (stex.idx[0] < 32) ? tex_dim[stex.idx[0]] : 0;
            int is_1d = (stex.idx[0] < 32 && (tex_1d_mask & (1U << stex.idx[0])) != 0);
            fmt_dst(&d, ds, sizeof(ds), dm);
            fmt_src(&s0, is_1d ? 0x1 : ((sdim == 3 || sdim == 4 || sdim == 6) ? 0x7 : 0x3), a0, sizeof(a0));
            char coord_expr[272];
            if (is_1d) snprintf(coord_expr, sizeof(coord_expr), "float2(%s, 0.0)", a0);
            else       snprintf(coord_expr, sizeof(coord_expr), "%s", a0);
            char tsw[8], proj[8];
            fmt_swizzle(&stex, tsw);
            int np = 0;
            for (int i = 0; i < 4; i++) if (m & (1U << i)) proj[np++] = tsw[i];
            if (np == 0) strcpy(proj, tsw); else proj[np] = '\0';
            if (out->is_pixel && sdim >= 2 && sdim <= 6 && ssamp.idx[0] < 16 &&
                (tex_mask & (1U << stex.idx[0])) && (samp_mask & (1U << ssamp.idx[0])))
                sb_appendf(&sb, "    %s = (float4(t%u.calculate_clamped_lod(s%u, %s), t%u.calculate_unclamped_lod(s%u, %s), 0.0, 0.0)).%s;\n",
                           ds, stex.idx[0], ssamp.idx[0], coord_expr, stex.idx[0], ssamp.idx[0], coord_expr, proj);
            else
                sb_appendf(&sb, "    %s = (float4(0.0)).%s;\n", ds, proj);
        } else if (opc == 132 || opc == 133) { /* UADDC / USUBB (dst, carry, s0, s1) */
            DxbcOp dc;
            cur = decode_operand(toks, cur, end, &d);
            cur = decode_operand(toks, cur, end, &dc);
            cur = decode_operand(toks, cur, end, &s0);
            cur = decode_operand(toks, cur, end, &s1);
            sb_appendf(&sb, "    {\n");
            for (int pass = 0; pass < 2; pass++) {
                for (int i = 0; i < 4; i++) {
                    if (!(((d.reg_type == 13 ? 0 : d.mask) | (dc.reg_type == 13 ? 0 : dc.mask)) & (1U << i))) continue;
                    if (pass == 0) {
                        fmt_src(&s0, 1U << i, a0, sizeof(a0));
                        fmt_src(&s1, 1U << i, a1, sizeof(a1));
                        sb_appendf(&sb, "    uint _a%d = as_type<uint>(%s), _b%d = as_type<uint>(%s);\n", i, a0, i, a1);
                        continue;
                    }
                    if (d.reg_type != 13 && (d.mask & (1U << i))) {
                        DxbcOp one = d; one.mask = 1U << i;
                        fmt_dst(&one, ds, sizeof(ds), dm);
                        sb_appendf(&sb, "    %s = as_type<float>(_a%d %c _b%d);\n", ds, i, opc == 132 ? '+' : '-', i);
                    }
                    if (dc.reg_type != 13 && (dc.mask & (1U << i))) {
                        DxbcOp one = dc; one.mask = 1U << i;
                        fmt_dst(&one, ds, sizeof(ds), dm);
                        if (opc == 132) sb_appendf(&sb, "    %s = as_type<float>(uint(_a%d + _b%d < _a%d));\n", ds, i, i, i);
                        else            sb_appendf(&sb, "    %s = as_type<float>(uint(_a%d < _b%d));\n", ds, i, i);
                    }
                }
            }
            sb_appendf(&sb, "    }\n");
        } else if (opc == 8) { /* CONTINUEC */
            cur = decode_operand(toks, cur, end, &s0);
            fmt_src(&s0, 0x1, a0, sizeof(a0));
            sb_appendf(&sb, "    if (as_type<uint>(%s) %s 0u) continue;\n", a0, ((tok0 >> 18) & 1) ? "!=" : "==");
        } else if (opc == 7) { /* CONTINUE */
            sb_appendf(&sb, "    continue;\n");
        } else if (opc == 3) { /* BREAKC */
            cur = decode_operand(toks, cur, end, &s0);
            fmt_src(&s0, 0x1, a0, sizeof(a0));
            int nz = (tok0 >> 18) & 1;
            sb_appendf(&sb, "    if (as_type<uint>(%s) %s 0u) break;\n", a0, nz ? "!=" : "==");
        } else {
            if (out->is_compute) cs_skipped_op = (int)opc;
            if (getenv("ELF64_D3D11_TRACE")) {
                static uint8_t seen_op[256];
                if (opc < 256 && !seen_op[opc]) {
                    seen_op[opc] = 1;
                    fprintf(stderr, "[dxbc] skipped opcode %u (pixel=%d cs=%d)\n", opc, out->is_pixel, out->is_compute);
                }
            }
        }
        if (sat && wrote_dst) {
            sb_appendf(&sb, "    %s = saturate(%s);\n", ds, ds);
        }
        p = end;
    }

    if (!emitted_ret && !out->is_compute) {
        if (!out->is_pixel) {
            uint32_t seen_out2 = 0;
            sb_appendf(&sb, "    VSOut _out;\n");
            for (int i = 0; i < out->num_outputs; i++) {
                uint32_t r = out->outputs[i].reg & 31U;
                if (seen_out2 & (1U << r)) continue;
                seen_out2 |= (1U << r);
                sb_appendf(&sb, "    _out.o%u = o%u;\n", r, r);
            }
            if (clip_reg >= 0) sb_appendf(&sb, "    _out._clip = o%d.x;\n", clip_reg);
            emit_vs_layer(&sb, out);
            sb_appendf(&sb, "    return _out;\n");
        } else {
            emit_ps_return(&sb, ps_rt_count, out->ps_writes_depth);
        }
    }
    if (out->is_compute && cs_skipped_op) {
        if (getenv("ELF64_D3D11_TRACE")) fprintf(stderr, "[dxbc] CS aborted on skipped opcode %d\n", cs_skipped_op);
        free(sb.data);
        return -3;
    }
    sb_appendf(&sb, "}\n");
    if (!out->is_pixel && !out->is_compute && has_iid) {
        for (int layered = 0; layered < 2; layered++) {
            sb_appendf(&sb, "\nvertex %s %s(", layered ? "VSOutL" : "VSOut", layered ? "vs_main_layered" : "vs_main");
            int fa = 1;
            if (vs_n_stage_in > 0) { sb_appendf(&sb, "VSIn in [[stage_in]]"); fa = 0; }
            if (has_vid) { sb_appendf(&sb, "%suint _vid [[vertex_id]]", fa ? "" : ", "); fa = 0; }
            sb_appendf(&sb, "%suint _iid [[instance_id]]", fa ? "" : ", "); fa = 0;
            for (uint32_t j = 0; j < out->srv_buf_n; j++) {
                sb_appendf(&sb, ", const device uint *tb%u [[buffer(%u)]]", out->srv_buf_reg[j], out->srv_buf_slot[j]);
            }
            for (uint32_t j = 0; j < out->cb_buf_n; j++) {
                sb_appendf(&sb, ", constant float4 *cb%u [[buffer(%u)]]", out->cb_buf_reg[j], out->cb_buf_slot[j]);
            }
            for (uint32_t k = 0; k < 32; k++) {
                if (tex_mask & (1U << k)) {
                    const char *td = msl_tex_type(tex_dim[k]);
                    const char *et = (tex_rtype[k] == 1) ? "uint" : (tex_rtype[k] == 2 ? "int" : "float");
                    sb_appendf(&sb, ", %s<%s> t%u [[texture(%u)]]", td, et, k, k);
                }
            }
            for (uint32_t k = 0; k < 16; k++)
                if (samp_mask & (1U << k)) sb_appendf(&sb, ", sampler s%u [[sampler(%u)]]", k, k);
            if (uses_cmp_samp && out->cmp_samp_slot != 0xFF) sb_appendf(&sb, ", constant uint *_scmp [[buffer(%u)]]", out->cmp_samp_slot);
            if (uses_bufinfo && out->bufinfo_slot != 0xFF) sb_appendf(&sb, ", constant uint *_buf_sz [[buffer(%u)]]", out->bufinfo_slot);
            sb_appendf(&sb, ") {\n    VSOut _o = _vs_impl(");
            fa = 1;
            if (vs_n_stage_in > 0) { sb_appendf(&sb, "in"); fa = 0; }
            if (has_vid) { sb_appendf(&sb, "%s_vid", fa ? "" : ", "); fa = 0; }
            sb_appendf(&sb, "%s_iid", fa ? "" : ", ");
            for (uint32_t j = 0; j < out->srv_buf_n; j++) sb_appendf(&sb, ", tb%u", out->srv_buf_reg[j]);
            for (uint32_t j = 0; j < out->cb_buf_n; j++) sb_appendf(&sb, ", cb%u", out->cb_buf_reg[j]);
            for (uint32_t k = 0; k < 32; k++) if (tex_mask & (1U << k)) sb_appendf(&sb, ", t%u", k);
            for (uint32_t k = 0; k < 16; k++) if (samp_mask & (1U << k)) sb_appendf(&sb, ", s%u", k);
            if (uses_cmp_samp && out->cmp_samp_slot != 0xFF) sb_appendf(&sb, ", _scmp");
            if (uses_bufinfo && out->bufinfo_slot != 0xFF) sb_appendf(&sb, ", _buf_sz");
            if (!layered) {
                sb_appendf(&sb, ");\n    return _o;\n}\n");
            } else {
                sb_appendf(&sb, ");\n    VSOutL _l;\n");
                uint32_t seen_l = 0;
                for (int i = 0; i < out->num_outputs; i++) {
                    uint32_t r = out->outputs[i].reg & 31U;
                    if (seen_l & (1U << r)) continue;
                    seen_l |= (1U << r);
                    sb_appendf(&sb, "    _l.o%u = _o.o%u;\n", r, r);
                }
                sb_appendf(&sb, "    _l._rtai = _iid;\n    return _l;\n}\n");
            }
        }
    }
    out->msl_source = sb.data;
    return 0;
}
