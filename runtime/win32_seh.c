#include <execinfo.h>
#include <stdlib.h>
#include "win32_common.h"
#include "win64_abi.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

/* Windows x64 Structured Exception Handling (.pdata unwind tables), Vectored Exception
 * Handlers (VEH), __C_specific_handler, and Itanium C++ exception unwinding (GCC/LLVM
 * libunwind STATUS_GCC_UNWIND 0x21474343). */

#define SEH_CONTEXT_SIZE          1232U
#define SEH_MAX_VEH               32
#define SEH_MAX_RAISE_DEPTH       8
#define SEH_MAX_WALK_DEPTH        256
#define SEH_UNW_FLAG_EHANDLER     1U
#define SEH_UNW_FLAG_UHANDLER     2U
#define SEH_UNW_FLAG_CHAININFO    4U
#define SEH_EXC_UNWINDING         0x02U
#define SEH_EXC_TARGET_UNWIND     0x20U
#define SEH_STATUS_LONGJUMP       0x80000026U
#define SEH_STATUS_UNWIND         0xC0000027U
#define SEH_STATUS_GCC_UNWIND     0x21474343U
#define SEH_STATUS_MS_VC_NAME     0x406D1388U

static uint64_t        g_veh_list[SEH_MAX_VEH];
static int             g_veh_count = 0;
static pthread_mutex_t g_veh_mu = PTHREAD_MUTEX_INITIALIZER;

static _Thread_local uint8_t  g_seh_raise_ctx[SEH_MAX_RAISE_DEPTH][SEH_CONTEXT_SIZE];
static _Thread_local uint64_t g_seh_raise_exc[SEH_MAX_RAISE_DEPTH];
static _Thread_local int      g_seh_raise_depth = 0;
static _Thread_local uint64_t g_seh_target_ctx_va = 0;

static inline int seh_mod_range(const RTModuleSpec *m, uint64_t va, uint64_t len) {
    if (!m || va < m->map_addr) return 0;
    uint64_t off = va - m->map_addr;
    return off <= m->mem_size && len <= m->mem_size - off;
}

static const RTModuleSpec *seh_find_module(uint64_t pc) {
    for (size_t i = 0; i < g_rt_module_count; i++) {
        uint64_t lo = g_rt_modules[i].map_addr;
        uint64_t hi = lo + g_rt_modules[i].mem_size;
        if (pc >= lo && pc < hi) return &g_rt_modules[i];
    }
    return NULL;
}

static uint64_t seh_lookup_pdata(uint64_t pc, uint64_t *out_base) {
    const RTModuleSpec *m = seh_find_module(pc);
    if (!m || m->mem_size < 0x100) {
        if (out_base) *out_base = 0;
        return 0;
    }
    uint64_t base = m->map_addr;
    if (out_base) *out_base = base;
    if (R16(base) != 0x5A4DU) return 0; /* "MZ" */
    uint32_t pe = R32(base + 0x3C);
    if ((uint64_t)pe + 0x108 > m->mem_size) return 0;
    if (R32(base + pe) != 0x00004550U || R16(base + pe + 24) != 0x020BU) return 0;
    /* PE32+ OptionalHeader DataDirectory[3] = Exception Table (.pdata) */
    uint32_t pdata_rva = R32(base + pe + 24 + 112 + 3 * 8);
    uint32_t pdata_sz  = R32(base + pe + 24 + 112 + 3 * 8 + 4);
    if (!pdata_rva || pdata_sz < 12 || (uint64_t)pdata_rva + pdata_sz > m->mem_size) return 0;
    uint32_t rva = (uint32_t)(pc - base);
    size_t lo = 0, hi = pdata_sz / 12;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t ent = base + pdata_rva + mid * 12ULL;
        uint32_t beg = R32(ent + 0);
        uint32_t end = R32(ent + 4);
        if (rva < beg) hi = mid;
        else if (rva >= end) lo = mid + 1;
        else return ent;
    }
    return 0;
}

static void seh_capture_context(const CPU64 *c, uint64_t ctx_va) {
    if (!ctx_va) return;
    memset((void *)(uintptr_t)ctx_va, 0, SEH_CONTEXT_SIZE);
    W32(ctx_va + 0x30, 0x0010001FU); /* CONTEXT_AMD64 | CONTEXT_FULL */
    W32(ctx_va + 0x34, c->mxcsr);
    uint32_t ef = 0x202U | (c->cf & 1U) | ((c->pf & 1U) << 2) | ((c->af & 1U) << 4)
                | ((c->zf & 1U) << 6) | ((c->sf & 1U) << 7) | ((c->df & 1U) << 10) | ((c->of & 1U) << 11);
    W32(ctx_va + 0x44, ef);
    W64(ctx_va + 0x78, c->rax); W64(ctx_va + 0x80, c->rcx);
    W64(ctx_va + 0x88, c->rdx); W64(ctx_va + 0x90, c->rbx);
    W64(ctx_va + 0x98, c->rsp + 8ULL); W64(ctx_va + 0xA0, c->rbp);
    W64(ctx_va + 0xA8, c->rsi); W64(ctx_va + 0xB0, c->rdi);
    W64(ctx_va + 0xB8, c->r8);  W64(ctx_va + 0xC0, c->r9);
    W64(ctx_va + 0xC8, c->r10); W64(ctx_va + 0xD0, c->r11);
    W64(ctx_va + 0xD8, c->r12); W64(ctx_va + 0xE0, c->r13);
    W64(ctx_va + 0xE8, c->r14); W64(ctx_va + 0xF0, c->r15);
    W64(ctx_va + 0xF8, c->rsp ? R64(c->rsp) : c->rip);
    for (int i = 0; i < 16; i++) W128(ctx_va + 0x1A0ULL + (uint64_t)i * 16ULL, c->xmm[i]);
}

static void seh_apply_context(CPU64 *c, uint64_t ctx_va) {
    if (!ctx_va) return;
    c->mxcsr = R32(ctx_va + 0x34);
    uint32_t ef = R32(ctx_va + 0x44);
    c->cf = (uint8_t)(ef & 1U); c->pf = (uint8_t)((ef >> 2) & 1U); c->af = (uint8_t)((ef >> 4) & 1U);
    c->zf = (uint8_t)((ef >> 6) & 1U); c->sf = (uint8_t)((ef >> 7) & 1U);
    c->df = (uint8_t)((ef >> 10) & 1U); c->of = (uint8_t)((ef >> 11) & 1U);
    c->rax = R64(ctx_va + 0x78); c->rcx = R64(ctx_va + 0x80);
    c->rdx = R64(ctx_va + 0x88); c->rbx = R64(ctx_va + 0x90);
    c->rsp = R64(ctx_va + 0x98); c->rbp = R64(ctx_va + 0xA0);
    c->rsi = R64(ctx_va + 0xA8); c->rdi = R64(ctx_va + 0xB0);
    c->r8  = R64(ctx_va + 0xB8); c->r9  = R64(ctx_va + 0xC0);
    c->r10 = R64(ctx_va + 0xC8); c->r11 = R64(ctx_va + 0xD0);
    c->r12 = R64(ctx_va + 0xD8); c->r13 = R64(ctx_va + 0xE0);
    c->r14 = R64(ctx_va + 0xE8); c->r15 = R64(ctx_va + 0xF0);
    c->rip = R64(ctx_va + 0xF8);
    for (int i = 0; i < 16; i++) c->xmm[i] = R128(ctx_va + 0x1A0ULL + (uint64_t)i * 16ULL);
}

static uint64_t seh_root_fn_addr(const RTModuleSpec *m, uint64_t image_base, uint64_t fn_entry) {
    if (!m) m = seh_find_module(image_base);
    if (!m || m->map_addr != image_base) return 0ULL;
    for (int hop = 0; hop < 8 && fn_entry; hop++) {
        if (!seh_mod_range(m, fn_entry, 12)) return 0ULL;
        uint32_t uw_rva = R32(fn_entry + 8);
        if (uw_rva & 1U) {
            uint64_t rva = (uint64_t)(uw_rva & ~1U);
            if (rva > m->mem_size) return 0ULL;
            fn_entry = image_base + rva;
            continue;
        }
        if ((uint64_t)uw_rva > m->mem_size) return 0ULL;
        uint64_t uw = image_base + uw_rva;
        if (!seh_mod_range(m, uw, 4)) return 0ULL;
        uint8_t flags = R8(uw + 0) >> 3;
        if (flags & SEH_UNW_FLAG_CHAININFO) {
            uint8_t ncodes = R8(uw + 2);
            uint32_t aligned = (ncodes + 1U) & ~1U;
            uint64_t tail = uw + 4ULL + (uint64_t)aligned * 2ULL;
            if (!seh_mod_range(m, uw, 4ULL + (uint64_t)ncodes * 2ULL) || !seh_mod_range(m, tail, 12))
                return 0ULL;
            fn_entry = tail;
            continue;
        }
        return image_base + (uint64_t)R32(fn_entry + 0);
    }
    return (fn_entry && seh_mod_range(m, fn_entry, 4)) ? (image_base + (uint64_t)R32(fn_entry + 0)) : 0ULL;
}

static uint64_t seh_virtual_unwind_step(
    const RTModuleSpec *m, uint32_t handler_type, uint64_t image_base, uint64_t control_pc,
    uint64_t fn_entry, uint64_t ctx_va, uint64_t *out_hdata, uint64_t *out_est_frame
) {
    if (!m) m = seh_find_module(image_base);
    if (!ctx_va || !fn_entry || !image_base || !m || m->map_addr != image_base) return 0;
    uint64_t rsp = R64(ctx_va + 0x98);
    uint64_t est = 0;
    int est_set = 0;
    int mach_frame = 0;
    uint64_t handler_va = 0, hdata_va = 0;
    uint64_t cur_fn = fn_entry;

    for (int hop = 0; hop < 8 && cur_fn; hop++) {
        if (!seh_mod_range(m, cur_fn, 12)) { if (hop == 0) return 0; break; }
        uint32_t beg_rva = R32(cur_fn + 0);
        uint32_t uw_rva  = R32(cur_fn + 8);
        if (uw_rva & 1U) {
            uint64_t rva = (uint64_t)(uw_rva & ~1U);
            if (rva > m->mem_size) { if (hop == 0) return 0; break; }
            cur_fn = image_base + rva;
            if (!seh_mod_range(m, cur_fn, 12)) { if (hop == 0) return 0; break; }
            beg_rva = R32(cur_fn + 0);
            uw_rva  = R32(cur_fn + 8);
        }
        if ((uint64_t)uw_rva > m->mem_size) { if (hop == 0) return 0; break; }
        uint64_t uw = image_base + uw_rva;
        if (!seh_mod_range(m, uw, 4)) { if (hop == 0) return 0; break; }
        uint8_t flags = R8(uw + 0) >> 3;
        uint8_t ncodes = R8(uw + 2);
        if (!seh_mod_range(m, uw, 4ULL + (uint64_t)ncodes * 2ULL)) { if (hop == 0) return 0; break; }
        uint8_t fpreg_off = R8(uw + 3);
        uint8_t fpreg = fpreg_off & 0x0FU;
        uint8_t fpoff = fpreg_off >> 4;
        if (!est_set) {
            est = fpreg ? (R64(ctx_va + 0x78ULL + (uint64_t)fpreg * 8ULL) - (uint64_t)fpoff * 16ULL) : rsp;
            est_set = 1;
        }
        uint32_t prolog_off = (hop == 0 && control_pc >= image_base + beg_rva)
                              ? (uint32_t)(control_pc - (image_base + beg_rva)) : 0xFFFFU;
        for (uint32_t i = 0; i < ncodes; ) {
            uint8_t coff = R8(uw + 4 + i * 2ULL);
            uint8_t op_info = R8(uw + 4 + i * 2ULL + 1);
            uint8_t op = op_info & 0x0FU;
            uint8_t info = op_info >> 4;
            uint32_t step = 1;
            if (op == 1) step = (info == 0) ? 2 : 3;
            else if (op == 4 || op == 8) step = 2;
            else if (op == 5 || op == 9) step = 3;
            if (i + step > ncodes) break;
            if (coff <= prolog_off) {
                if (op == 0) {
                    W64(ctx_va + 0x78ULL + (uint64_t)info * 8ULL, R64(rsp));
                    rsp += 8;
                } else if (op == 1) {
                    uint64_t sz = (info == 0) ? ((uint64_t)R16(uw + 4 + (i + 1) * 2ULL) * 8ULL)
                                              : (uint64_t)R32(uw + 4 + (i + 1) * 2ULL);
                    rsp += sz;
                } else if (op == 2) {
                    rsp += ((uint64_t)info + 1ULL) * 8ULL;
                } else if (op == 3 && fpreg) {
                    rsp = R64(ctx_va + 0x78ULL + (uint64_t)fpreg * 8ULL) - (uint64_t)fpoff * 16ULL;
                } else if (op == 4) {
                    uint64_t off = (uint64_t)R16(uw + 4 + (i + 1) * 2ULL) * 8ULL;
                    W64(ctx_va + 0x78ULL + (uint64_t)info * 8ULL, R64(rsp + off));
                } else if (op == 5) {
                    uint64_t off = R32(uw + 4 + (i + 1) * 2ULL);
                    W64(ctx_va + 0x78ULL + (uint64_t)info * 8ULL, R64(rsp + off));
                } else if (op == 8) {
                    uint64_t off = (uint64_t)R16(uw + 4 + (i + 1) * 2ULL) * 16ULL;
                    W128(ctx_va + 0x1A0ULL + (uint64_t)info * 16ULL, R128(rsp + off));
                } else if (op == 9) {
                    uint64_t off = R32(uw + 4 + (i + 1) * 2ULL);
                    W128(ctx_va + 0x1A0ULL + (uint64_t)info * 16ULL, R128(rsp + off));
                } else if (op == 10) {
                    uint64_t mf = rsp + (info ? 8ULL : 0ULL);
                    W64(ctx_va + 0xF8, R64(mf));
                    rsp = R64(mf + 24ULL);
                    W64(ctx_va + 0x98, rsp);
                    mach_frame = 1;
                }
            }
            i += step;
        }
        uint32_t aligned_codes = (ncodes + 1U) & ~1U;
        uint64_t tail = uw + 4ULL + (uint64_t)aligned_codes * 2ULL;
        if (flags & SEH_UNW_FLAG_CHAININFO) {
            if (!seh_mod_range(m, tail, 12)) break;
            cur_fn = tail;
            continue;
        }
        if ((flags & handler_type) && (flags & 0x3U)) {
            if (!seh_mod_range(m, tail, 4)) break;
            uint32_t hrva = R32(tail);
            if (hrva) handler_va = image_base + hrva;
            hdata_va = tail + 4ULL;
        }
        break;
    }
    if (!mach_frame) {
        W64(ctx_va + 0xF8, R64(rsp));
        W64(ctx_va + 0x98, rsp + 8ULL);
    }
    if (out_est_frame) *out_est_frame = est;
    if (out_hdata)     *out_hdata = hdata_va;
    return handler_va;
}

static void seh_unwind_ex(CPU64 *c, uint64_t target_frame, uint64_t target_ip,
                          uint64_t exc_rec, uint64_t retval,
                          uint64_t orig_ctx_va, uint64_t hist_va) {
    if (exc_rec && R32(exc_rec) == SEH_STATUS_LONGJUMP) {
        rt_longjmp_unwind(c, R64(exc_rec + 0x20), retval);
    }

    uint8_t local_exc[152], uw_ctx[SEH_CONTEXT_SIZE], next_ctx[SEH_CONTEXT_SIZE];
    int had_exc_rec = (exc_rec != 0);
    if (!exc_rec) {
        memset(local_exc, 0, sizeof(local_exc));
        W32((uint64_t)(uintptr_t)local_exc, SEH_STATUS_UNWIND);
        exc_rec = (uint64_t)(uintptr_t)local_exc;
    }
    uint32_t orig_flags = R32(exc_rec + 4);

    /* Nested landing-pad jump from an EXCEPTION_TARGET_UNWIND handler (e.g. LLVM libunwind). */
    if ((orig_flags & SEH_EXC_TARGET_UNWIND) && target_ip && g_seh_target_ctx_va) {
        uint64_t tctx = g_seh_target_ctx_va;
        g_seh_target_ctx_va = 0;
        if (g_seh_raise_depth > 0 && (!had_exc_rec || g_seh_raise_exc[g_seh_raise_depth - 1] == exc_rec))
            g_seh_raise_depth--;
        seh_apply_context(c, tctx);
        if (retval) c->rax = retval;
        if (R32(exc_rec) == SEH_STATUS_GCC_UNWIND) {
            c->rdx = R64(exc_rec + 0x38); /* Itanium EH type selector */
        }
        uint64_t tf_base = 0;
        uint64_t tf_rf = seh_lookup_pdata(target_ip, &tf_base);
        if (tf_rf) rt_seh_resume(c, seh_root_fn_addr(seh_find_module(tf_base), tf_base, tf_rf), target_frame, target_ip);
        c->skip_ret_pop = 1;
        return;
    }
    W32(exc_rec + 4, orig_flags | SEH_EXC_UNWINDING);

    uint64_t ctx_va = orig_ctx_va ? orig_ctx_va : (uint64_t)(uintptr_t)uw_ctx;
    int popped_raise = 0;
    if (g_seh_raise_depth > 0 && (!had_exc_rec || g_seh_raise_exc[g_seh_raise_depth - 1] == exc_rec)) {
        memcpy((void *)(uintptr_t)ctx_va, g_seh_raise_ctx[g_seh_raise_depth - 1], SEH_CONTEXT_SIZE);
        popped_raise = 1;
    } else if (!orig_ctx_va) {
        seh_capture_context(c, ctx_va);
    }

    for (int depth = 0; depth < SEH_MAX_WALK_DEPTH; depth++) {
        uint64_t cur_rip = R64(ctx_va + 0xF8);
        if (cur_rip < 0x10000ULL) break;
        uint64_t img_base = 0, lookup_pc = (depth > 0) ? (cur_rip - 1ULL) : cur_rip;
        uint64_t rf = seh_lookup_pdata(lookup_pc, &img_base);
        if (!rf && depth == 0) { lookup_pc = cur_rip - 1ULL; rf = seh_lookup_pdata(lookup_pc, &img_base); }
        if (!rf) {
            uint64_t sp = R64(ctx_va + 0x98);
            if (sp < 0x10000ULL) break;
            W64(ctx_va + 0xF8, R64(sp));
            W64(ctx_va + 0x98, sp + 8ULL);
            continue;
        }
        const RTModuleSpec *m = seh_find_module(img_base);
        memcpy(next_ctx, (const void *)(uintptr_t)ctx_va, sizeof(next_ctx));
        uint64_t hdata = 0, est_frame = 0;
        uint64_t handler = seh_virtual_unwind_step(
            m, SEH_UNW_FLAG_UHANDLER, img_base, lookup_pc, rf,
            (uint64_t)(uintptr_t)next_ctx, &hdata, &est_frame
        );
        int is_target = (target_frame && est_frame == target_frame) ||
                        (!target_frame && target_ip &&
                         target_ip >= img_base + R32(rf) && target_ip < img_base + R32(rf + 4));
        if (is_target) {
            W32(exc_rec + 4, orig_flags | SEH_EXC_UNWINDING | SEH_EXC_TARGET_UNWIND);
            W64(ctx_va + 0x78, retval);
            if (popped_raise && g_seh_raise_depth > 0) { g_seh_raise_depth--; popped_raise = 0; }
            if (R32(exc_rec) == 0x80000029U /* STATUS_UNWIND_CONSOLIDATE */ && R32(exc_rec + 24) >= 1U) {
                uint64_t cb = R64(exc_rec + 32);
                if (cb && rt_is_lifted_code(cb)) {
                    target_ip = rt_invoke_win64(c, cb, exc_rec, 0, 0, 0, 0, 0);
                }
            } else if (handler && rt_is_lifted_code(handler)) {
                uint64_t disp_ctx[10] = {
                    lookup_pc, img_base, rf, est_frame, target_ip,
                    ctx_va, handler, hdata, hist_va, 0
                };
                uint64_t prev_tctx = g_seh_target_ctx_va;
                g_seh_target_ctx_va = ctx_va;
                rt_invoke_win64(c, handler, exc_rec, est_frame, ctx_va, (uint64_t)(uintptr_t)disp_ctx, 0, 0);
                g_seh_target_ctx_va = prev_tctx;
            }
            if (popped_raise && g_seh_raise_depth > 0) g_seh_raise_depth--;
            seh_apply_context(c, ctx_va);
            if (target_ip) {
                uint64_t tf_base = 0;
                uint64_t tf_rf = seh_lookup_pdata(target_ip, &tf_base);
                uint64_t fn_addr = tf_rf ? seh_root_fn_addr(seh_find_module(tf_base), tf_base, tf_rf)
                                         : seh_root_fn_addr(m, img_base, rf);
                rt_seh_resume(c, fn_addr, target_frame, target_ip);
            }
            c->rax = retval;
            c->skip_ret_pop = 1;
            return;
        }
        if (handler && rt_is_lifted_code(handler)) {
            uint64_t disp_ctx[10] = {
                lookup_pc, img_base, rf, est_frame, target_ip,
                ctx_va, handler, hdata, hist_va, 0
            };
            rt_invoke_win64(c, handler, exc_rec, est_frame, ctx_va, (uint64_t)(uintptr_t)disp_ctx, 0, 0);
        }
        memcpy((void *)(uintptr_t)ctx_va, next_ctx, sizeof(next_ctx));
    }
    if (popped_raise && g_seh_raise_depth > 0) g_seh_raise_depth--;
    if (target_ip) {
        uint64_t tf_base = 0;
        uint64_t tf_rf = seh_lookup_pdata(target_ip, &tf_base);
        if (tf_rf) {
            seh_apply_context(c, ctx_va);
            c->rax = retval;
            rt_seh_resume(c, seh_root_fn_addr(seh_find_module(tf_base), tf_base, tf_rf), target_frame, target_ip);
            c->skip_ret_pop = 1;
            return;
        }
    }
    c->rax = 0;
}

/* ---- Exported Win64 SEH / Unwind shims ---- */
static void w_RtlLookupFunctionEntry(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t base = 0;
    uint64_t ent = seh_lookup_pdata(c->rcx, &base);
    if (c->rdx) W64(c->rdx, base);
    c->rax = ent;
}

static void w_RtlCaptureContext(CPU64 *c, void *ud) {
    (void)ud;
    seh_capture_context(c, c->rcx);
}

static void w_RtlPcToFileHeader(CPU64 *c, void *ud) {
    (void)ud;
    const RTModuleSpec *m = seh_find_module(c->rcx);
    uint64_t base = m ? m->map_addr : 0;
    if (c->rdx) W64(c->rdx, base);
    c->rax = base;
}

static void w_RtlVirtualUnwind(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t hdata = 0, est = 0;
    uint64_t h = seh_virtual_unwind_step(
        seh_find_module(c->rdx), (uint32_t)c->rcx, c->rdx, c->r8, c->r9,
        win64_arg_i(c, 4), &hdata, &est
    );
    uint64_t p_hdata = win64_arg_i(c, 5);
    uint64_t p_est   = win64_arg_i(c, 6);
    if (p_hdata) W64(p_hdata, hdata);
    if (p_est)   W64(p_est, est);
    c->rax = h;
}

static void w_RtlUnwind(CPU64 *c, void *ud) {
    (void)ud;
    seh_unwind_ex(c, c->rcx, c->rdx, c->r8, c->r9, 0, 0);
}

static void w_RtlUnwindEx(CPU64 *c, void *ud) {
    (void)ud;
    seh_unwind_ex(c, c->rcx, c->rdx, c->r8, c->r9, win64_arg_i(c, 4), win64_arg_i(c, 5));
}

static void w_AddVectoredExceptionHandler(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t first = (uint32_t)c->rcx;
    uint64_t fn = c->rdx;
    if (!fn) { c->rax = 0; return; }
    pthread_mutex_lock(&g_veh_mu);
    if (g_veh_count >= SEH_MAX_VEH) {
        pthread_mutex_unlock(&g_veh_mu);
        c->rax = 0;
        return;
    }
    if (first && g_veh_count > 0) {
        memmove(&g_veh_list[1], &g_veh_list[0], (size_t)g_veh_count * sizeof(uint64_t));
        g_veh_list[0] = fn;
    } else {
        g_veh_list[g_veh_count] = fn;
    }
    g_veh_count++;
    pthread_mutex_unlock(&g_veh_mu);
    c->rax = fn;
}

static void w_RemoveVectoredExceptionHandler(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t h = c->rcx;
    int removed = 0;
    pthread_mutex_lock(&g_veh_mu);
    for (int i = 0; i < g_veh_count; i++) {
        if (g_veh_list[i] == h) {
            memmove(&g_veh_list[i], &g_veh_list[i + 1], (size_t)(g_veh_count - 1 - i) * sizeof(uint64_t));
            g_veh_count--;
            removed = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_veh_mu);
    c->rax = (uint64_t)removed;
}

static int seh_dispatch(CPU64 *c, uint8_t *exc_rec, const uint8_t *ctx_buf);

static void w_RaiseException(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t code = (uint32_t)c->rcx;
    uint32_t flags = (uint32_t)c->rdx;
    uint32_t nargs = (uint32_t)c->r8;
    uint64_t args_va = c->r9;
    if (code == SEH_STATUS_MS_VC_NAME) return;
    static int trace = -1;
    if (trace < 0) trace = getenv("ELF64_THROW_TRACE") != NULL;
    if (trace) { /* who raises it: the frames are named after the guest functions */
        void *bt[24];
        int n = backtrace(bt, 24);
        fprintf(stderr, "[seh] RaiseException 0x%x from:\n", code);
        backtrace_symbols_fd(bt + 1, n - 1, 2);
    }
    if (nargs > 15) nargs = 15;
    uint8_t exc_rec[152], ctx_buf[SEH_CONTEXT_SIZE];
    memset(exc_rec, 0, sizeof(exc_rec));
    W32((uint64_t)(uintptr_t)exc_rec + 0, code);
    W32((uint64_t)(uintptr_t)exc_rec + 4, flags);
    W64((uint64_t)(uintptr_t)exc_rec + 16, c->rsp ? R64(c->rsp) : c->rip);
    W32((uint64_t)(uintptr_t)exc_rec + 24, nargs);
    if (args_va && nargs) memcpy(exc_rec + 32, (const void *)(uintptr_t)args_va, (size_t)nargs * 8);
    seh_capture_context(c, (uint64_t)(uintptr_t)ctx_buf);
    uint64_t exc_ptrs[2] = { (uint64_t)(uintptr_t)exc_rec, (uint64_t)(uintptr_t)ctx_buf };

    uint64_t vehs[SEH_MAX_VEH];
    int nveh = 0;
    pthread_mutex_lock(&g_veh_mu);
    nveh = g_veh_count;
    for (int i = 0; i < nveh; i++) vehs[i] = g_veh_list[i];
    pthread_mutex_unlock(&g_veh_mu);
    for (int i = 0; i < nveh; i++) {
        int32_t disp = (int32_t)rt_invoke_win64(c, vehs[i], (uint64_t)(uintptr_t)exc_ptrs, 0, 0, 0, 0, 0);
        if (disp == -1 /* EXCEPTION_CONTINUE_EXECUTION */) {
            seh_apply_context(c, (uint64_t)(uintptr_t)ctx_buf);
            c->skip_ret_pop = 1;
            return;
        }
    }

    if (seh_dispatch(c, exc_rec, ctx_buf)) { c->skip_ret_pop = 1; return; }
    fprintf(stderr, "x64-mac-recomp: unhandled guest RaiseException code=0x%x flags=0x%x\n", code, flags);
}

/* Offer an exception to the handlers of every frame from ctx_buf outwards. A handler that takes it does not
 * return here (its frame is resumed); 1 means "continue execution", 0 that nobody wanted it. */
static int seh_dispatch(CPU64 *c, uint8_t *exc_rec, const uint8_t *ctx_buf) {
    int saved_depth = g_seh_raise_depth;
    if (g_seh_raise_depth < SEH_MAX_RAISE_DEPTH) {
        memcpy(g_seh_raise_ctx[g_seh_raise_depth], ctx_buf, SEH_CONTEXT_SIZE);
        g_seh_raise_exc[g_seh_raise_depth] = (uint64_t)(uintptr_t)exc_rec;
        g_seh_raise_depth++;
    }
    uint8_t walk_ctx[SEH_CONTEXT_SIZE], next_ctx[SEH_CONTEXT_SIZE];
    memcpy(walk_ctx, ctx_buf, sizeof(walk_ctx));
    uint64_t hist_tbl[26] = {0};
    for (int depth = 0; depth < SEH_MAX_WALK_DEPTH; depth++) {
        uint64_t cur_rip = R64((uint64_t)(uintptr_t)walk_ctx + 0xF8);
        if (cur_rip < 0x10000ULL) break;
        uint64_t img_base = 0, lookup_pc = (depth > 0) ? (cur_rip - 1ULL) : cur_rip;
        uint64_t rf = seh_lookup_pdata(lookup_pc, &img_base);
        if (!rf && depth == 0) { lookup_pc = cur_rip - 1ULL; rf = seh_lookup_pdata(lookup_pc, &img_base); }
        if (!rf) {
            uint64_t sp = R64((uint64_t)(uintptr_t)walk_ctx + 0x98);
            if (sp < 0x10000ULL) break;
            W64((uint64_t)(uintptr_t)walk_ctx + 0xF8, R64(sp));
            W64((uint64_t)(uintptr_t)walk_ctx + 0x98, sp + 8ULL);
            continue;
        }
        memcpy(next_ctx, walk_ctx, sizeof(next_ctx));
        uint64_t hdata = 0, est_frame = 0;
        uint64_t handler = seh_virtual_unwind_step(
            seh_find_module(img_base), SEH_UNW_FLAG_EHANDLER, img_base, lookup_pc, rf,
            (uint64_t)(uintptr_t)next_ctx, &hdata, &est_frame
        );
        if (handler && rt_is_lifted_code(handler)) {
            uint64_t disp_ctx[10] = {
                lookup_pc, img_base, rf, est_frame, 0,
                (uint64_t)(uintptr_t)walk_ctx, handler, hdata,
                (uint64_t)(uintptr_t)hist_tbl, 0
            };
            uint64_t d = rt_invoke_win64(
                c, handler,
                (uint64_t)(uintptr_t)exc_rec, est_frame,
                (uint64_t)(uintptr_t)walk_ctx, (uint64_t)(uintptr_t)disp_ctx,
                0, 0
            );
            if ((uint32_t)d == 0U /* ExceptionContinueExecution */) {
                g_seh_raise_depth = saved_depth;
                seh_apply_context(c, (uint64_t)(uintptr_t)walk_ctx);
                return 1;
            }
        }
        memcpy(walk_ctx, next_ctx, sizeof(walk_ctx));
    }
    g_seh_raise_depth = saved_depth;
    return 0;
}

/* ---- Memory faults in lifted code ---- */

/* Does ret_va follow a call that can have entered fn_va? */
static int seh_return_follows_call(uint64_t ret_va, uint64_t fn_va) {
    const RTModuleSpec *m = seh_find_module(ret_va);
    if (!m || ret_va - m->map_addr < 7) return 0;
    if (R8(ret_va - 5) == 0xE8U) {
        uint64_t t = ret_va + (uint64_t)(int64_t)(int32_t)R32(ret_va - 4);
        for (int hop = 0; hop < 4 && t != fn_va; hop++) { /* incremental-link and import thunks */
            const RTModuleSpec *tm = seh_find_module(t);
            if (!tm || !seh_mod_range(tm, t, 5) || R8(t) != 0xE9U) break;
            t += 5ULL + (uint64_t)(int64_t)(int32_t)R32(t + 1);
        }
        return t == fn_va;
    }
    /* call r/m64: FF /2 with 0, 1 or 4 bytes of displacement, optionally a SIB byte */
    for (uint64_t n = 2; n <= 7; n++)
        if (R8(ret_va - n) == 0xFFU && ((R8(ret_va - n + 1) >> 3) & 7U) == 2U) return 1;
    return 0;
}

/* Unwind the faulting function itself. The exact guest pc is unknown (lifted code does not track it), so each
 * .pdata range of the function is tried as if its prologue had run; the return address tells which one fits. */
static int seh_unwind_leaf(uint64_t fn_va, uint64_t ctx_va,
                           uint64_t *out_base, uint64_t *out_rf, uint64_t *out_ctrl_pc) {
    uint64_t base = 0;
    uint64_t rf = seh_lookup_pdata(fn_va, &base);
    if (out_base) *out_base = base;
    if (out_rf) *out_rf = 0;
    if (out_ctrl_pc) *out_ctrl_pc = 0;
    if (!rf) {
        uint64_t sp = R64(ctx_va + 0x98);
        if (!seh_return_follows_call(R64(sp), fn_va)) return 0;
        W64(ctx_va + 0xF8, R64(sp));
        W64(ctx_va + 0x98, sp + 8ULL);
        return 1;
    }
    const RTModuleSpec *m = seh_find_module(base);
    uint32_t pe = R32(base + 0x3C);
    uint64_t tbl = base + R32(base + pe + 24 + 112 + 3 * 8);
    uint64_t tbl_end = tbl + (R32(base + pe + 24 + 112 + 3 * 8 + 4) / 12U) * 12ULL;
    uint8_t saved[SEH_CONTEXT_SIZE];
    memcpy(saved, (const void *)(uintptr_t)ctx_va, sizeof(saved));
    for (uint64_t e = rf; e < tbl_end && e < rf + 32 * 12ULL; e += 12) {
        if (seh_root_fn_addr(m, base, e) != fn_va) continue;
        uint64_t ctrl_pc = base + R32(e + 4) - 1ULL;
        seh_virtual_unwind_step(m, 0, base, ctrl_pc, e, ctx_va, NULL, NULL);
        if (seh_return_follows_call(R64(ctx_va + 0xF8), fn_va)) {
            if (out_rf) *out_rf = e;
            if (out_ctrl_pc) *out_ctrl_pc = ctrl_pc;
            return 1;
        }
        memcpy((void *)(uintptr_t)ctx_va, saved, sizeof(saved));
    }
    return 0;
}

/* Called from the signal handler when lifted function fn_va touched memory it may not. On Windows that is an
 * exception the program can catch (Boehm's marker relies on it while threads and mappings come and go). Does
 * not return when a handler takes it; 1 = retry the access, 0 = not handled. */
int rt_seh_memory_fault(CPU64 *c, uint64_t fn_va, uint64_t fault_va, int is_write) {
    uint8_t exc_rec[152], ctx_buf[SEH_CONTEXT_SIZE], next_ctx[SEH_CONTEXT_SIZE];
    CPU64 saved = *c;
    uint64_t ctx_va = (uint64_t)(uintptr_t)ctx_buf;
    memset(exc_rec, 0, sizeof(exc_rec));
    W32((uint64_t)(uintptr_t)exc_rec + 0, 0xC0000005U);
    W64((uint64_t)(uintptr_t)exc_rec + 16, fn_va);
    W32((uint64_t)(uintptr_t)exc_rec + 24, 2);
    W64((uint64_t)(uintptr_t)exc_rec + 32, is_write ? 1U : 0U);
    W64((uint64_t)(uintptr_t)exc_rec + 40, fault_va);
    seh_capture_context(c, ctx_va);
    W64(ctx_va + 0x98, c->rsp); /* no return address has been pushed for this "call" */
    /* Offer hardware fault to registered Vectored Exception Handlers first, matching w_RaiseException. */
    uint64_t vehs[SEH_MAX_VEH];
    int nveh = 0;
    pthread_mutex_lock(&g_veh_mu);
    nveh = g_veh_count;
    for (int i = 0; i < nveh; i++) vehs[i] = g_veh_list[i];
    pthread_mutex_unlock(&g_veh_mu);
    if (nveh > 0) {
        uint64_t exc_ptrs[2] = { (uint64_t)(uintptr_t)exc_rec, ctx_va };
        for (int i = 0; i < nveh; i++) {
            int32_t disp = (int32_t)rt_invoke_win64(c, vehs[i], (uint64_t)(uintptr_t)exc_ptrs, 0, 0, 0, 0, 0);
            if (disp == -1 /* EXCEPTION_CONTINUE_EXECUTION */) {
                seh_apply_context(c, ctx_va);
                return 1;
            }
        }
    }
    memcpy(next_ctx, ctx_buf, sizeof(next_ctx));
    uint64_t leaf_base = 0, leaf_rf = 0, leaf_pc = 0;
    if (!seh_unwind_leaf(fn_va, (uint64_t)(uintptr_t)next_ctx, &leaf_base, &leaf_rf, &leaf_pc)) {
        *c = saved;
        return 0;
    }
    c->rsp = (c->rsp - 0x100ULL) & ~15ULL;
    if (leaf_rf) {
        uint64_t hdata = 0, est_frame = 0;
        memcpy(next_ctx, ctx_buf, sizeof(next_ctx));
        W64(ctx_va + 0xF8, leaf_pc);
        uint64_t handler = seh_virtual_unwind_step(
            seh_find_module(leaf_base), SEH_UNW_FLAG_EHANDLER, leaf_base, leaf_pc, leaf_rf,
            (uint64_t)(uintptr_t)next_ctx, &hdata, &est_frame
        );
        if (handler && rt_is_lifted_code(handler)) {
            int saved_depth = g_seh_raise_depth;
            if (g_seh_raise_depth < SEH_MAX_RAISE_DEPTH) {
                memcpy(g_seh_raise_ctx[g_seh_raise_depth], ctx_buf, SEH_CONTEXT_SIZE);
                g_seh_raise_exc[g_seh_raise_depth] = (uint64_t)(uintptr_t)exc_rec;
                g_seh_raise_depth++;
            }
            uint64_t hist_tbl[26] = {0};
            uint64_t disp_ctx[10] = {
                leaf_pc, leaf_base, leaf_rf, est_frame, 0,
                ctx_va, handler, hdata, (uint64_t)(uintptr_t)hist_tbl, 0
            };
            uint64_t d = rt_invoke_win64(
                c, handler, (uint64_t)(uintptr_t)exc_rec, est_frame,
                ctx_va, (uint64_t)(uintptr_t)disp_ctx, 0, 0
            );
            g_seh_raise_depth = saved_depth;
            if ((uint32_t)d == 0U /* ExceptionContinueExecution */) {
                seh_apply_context(c, ctx_va);
                return 1;
            }
        }
    }
    int retry = seh_dispatch(c, exc_rec, next_ctx);
    if (!retry) *c = saved;
    return retry;
}

static void w___C_specific_handler(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t er = c->rcx, est = c->rdx, ctx = c->r8, dc = c->r9;
    if (!er || !dc) { c->rax = 1; return; }
    uint64_t ctrl_pc   = R64(dc + 0x00);
    uint64_t img_base  = R64(dc + 0x08);
    uint64_t target_ip = R64(dc + 0x20);
    uint64_t scope_va  = R64(dc + 0x38);
    uint64_t hist_va   = R64(dc + 0x40);
    if (!scope_va || !img_base) { c->rax = 1; return; }
    uint32_t count = R32(scope_va);
    if (count > 4096) { c->rax = 1; return; }
    uint32_t rel_pc = (uint32_t)(ctrl_pc - img_base);
    uint32_t rel_tgt = target_ip ? (uint32_t)(target_ip - img_base) : 0;
    uint32_t flags = R32(er + 4);
    uint32_t start_idx = R32(dc + 0x48);
    if (!(flags & 0x66U)) {
        for (uint32_t i = start_idx; i < count; i++) {
            uint64_t rec = scope_va + 4ULL + (uint64_t)i * 16ULL;
            uint32_t beg = R32(rec + 0), end = R32(rec + 4);
            uint32_t hdl = R32(rec + 8), jmp = R32(rec + 12);
            if (rel_pc >= beg && rel_pc < end && jmp) {
                int32_t disp = 1;
                if (hdl != 1 && hdl != 0) {
                    uint64_t ep[2] = { er, ctx };
                    disp = (int32_t)rt_invoke_win64(c, img_base + hdl, (uint64_t)(uintptr_t)ep, est, 0, 0, 0, 0);
                }
                if (disp < 0) { c->rax = 0; return; }
                if (disp > 0) {
                    seh_unwind_ex(c, est, img_base + jmp, er, (uint64_t)R32(er), ctx, hist_va);
                    c->rax = 1;
                    return;
                }
            }
        }
    } else {
        for (uint32_t i = start_idx; i < count; i++) {
            uint64_t rec = scope_va + 4ULL + (uint64_t)i * 16ULL;
            uint32_t beg = R32(rec + 0), end = R32(rec + 4);
            uint32_t hdl = R32(rec + 8), jmp = R32(rec + 12);
            if (rel_pc >= beg && rel_pc < end) {
                if ((flags & SEH_EXC_TARGET_UNWIND) && rel_tgt >= beg && rel_tgt < end) break;
                if (jmp == 0 && hdl != 0) {
                    W32(dc + 0x48, i + 1);
                    rt_invoke_win64(c, img_base + hdl, 1ULL, est, 0, 0, 0, 0);
                }
            }
        }
    }
    c->rax = 1; /* ExceptionContinueSearch */
}

static void w_seh_ret0(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }

static const Win32ShimEntry k_win32_seh_shims[] = {
    { "SetUnhandledExceptionFilter",   w_seh_ret0 },
    { "UnhandledExceptionFilter",      w_seh_ret0 },
    { "RtlCaptureStackBackTrace",      w_seh_ret0 },
    { "RtlLookupFunctionEntry",        w_RtlLookupFunctionEntry },
    { "RtlCaptureContext",             w_RtlCaptureContext },
    { "RtlPcToFileHeader",             w_RtlPcToFileHeader },
    { "RtlVirtualUnwind",              w_RtlVirtualUnwind },
    { "RtlUnwind",                     w_RtlUnwind },
    { "RtlUnwindEx",                   w_RtlUnwindEx },
    { "AddVectoredExceptionHandler",   w_AddVectoredExceptionHandler },
    { "RemoveVectoredExceptionHandler",w_RemoveVectoredExceptionHandler },
    { "RaiseException",                w_RaiseException },
    { "__C_specific_handler",          w___C_specific_handler },
};

void rt_register_win32_seh(void) {
    win32_register_table(k_win32_seh_shims, sizeof(k_win32_seh_shims) / sizeof(k_win32_seh_shims[0]));
}
