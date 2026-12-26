/* Dynamic x86-64 fallback interpreter for runtime-generated / unlifted code
 * (JIT buffers from VirtualAlloc/mmap, runtime trampolines, LuaJIT/script stubs,
 * self-modifying/unpacked code). Operates directly on CPU64 and seamlessly
 * bridges CALL/JMP back into statically lifted ARM64 code and host shims.
 *
 * shortcut: interpreter (not an ARM64 emitter JIT); upgrade to a block-caching
 * ARM64 emitter only if hot JIT loops become a real CPU bottleneck. */

#ifndef ELF64_ARCH32

#include "cpu64.h"
#include "runtime64.h"

#include <mach/mach.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern int rt_has_dispatch(uint64_t addr);

static _Atomic uint64_t       g_dyn_map_epoch = 0;
static _Thread_local uint64_t tls_dyn_lo = 0;
static _Thread_local uint64_t tls_dyn_hi = 0;
static _Thread_local uint64_t tls_dyn_epoch = 0;
static _Thread_local int      tls_dyn_fetch_ok = 1;
static pthread_mutex_t        g_dyn_lock_mu = PTHREAD_MUTEX_INITIALIZER;

void dyn_x86_invalidate(void) {
    atomic_fetch_add_explicit(&g_dyn_map_epoch, 1ULL, memory_order_release);
}

static int dyn_addr_readable_n(uint64_t addr, uint64_t n) {
    if (addr < 0x10000ULL || n == 0) return 0;
    uint64_t ep = atomic_load_explicit(&g_dyn_map_epoch, memory_order_acquire);
    if (ep != tls_dyn_epoch) {
        tls_dyn_lo = 0;
        tls_dyn_hi = 0;
        tls_dyn_epoch = ep;
    }
    if (addr >= tls_dyn_lo && addr < tls_dyn_hi && tls_dyn_hi - addr >= n) return 1;
    uint64_t cur = addr, rem = n;
    while (rem > 0) {
        vm_address_t raddr = (vm_address_t)cur;
        vm_size_t rsize = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &raddr, &rsize,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &cnt, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || cur < (uint64_t)raddr || !(info.protection & VM_PROT_READ))
            return 0;
        uint64_t rhi = (uint64_t)raddr + (uint64_t)rsize;
        if (rhi < (uint64_t)raddr || cur >= rhi) return 0;
        tls_dyn_lo = (uint64_t)raddr;
        tls_dyn_hi = rhi;
        uint64_t avail = rhi - cur;
        if (avail >= rem) return 1;
        cur = rhi;
        rem -= avail;
    }
    return 1;
}

static int dyn_addr_readable(uint64_t addr) {
    return dyn_addr_readable_n(addr, 1);
}

static inline uint8_t dyn_f8(uint64_t a) {
    if (!dyn_addr_readable_n(a, 1)) { tls_dyn_fetch_ok = 0; return 0; }
    return R8(a);
}
static inline uint16_t dyn_f16(uint64_t a) {
    if (!dyn_addr_readable_n(a, 2)) { tls_dyn_fetch_ok = 0; return 0; }
    return R16(a);
}
static inline uint32_t dyn_f32(uint64_t a) {
    if (!dyn_addr_readable_n(a, 4)) { tls_dyn_fetch_ok = 0; return 0; }
    return R32(a);
}
static inline uint64_t dyn_f64(uint64_t a) {
    if (!dyn_addr_readable_n(a, 8)) { tls_dyn_fetch_ok = 0; return 0; }
    return R64(a);
}

enum { DYN_ATM_XCHG = 0, DYN_ATM_ADD, DYN_ATM_SUB, DYN_ATM_OR, DYN_ATM_AND, DYN_ATM_XOR, DYN_ATM_NEG };

static inline int dyn_ea_aligned(uint64_t ea, int bits) {
    return ((uintptr_t)ea & (uintptr_t)((bits >> 3) - 1)) == 0;
}

static inline uint64_t dyn_read_mem(uint64_t ea, int bits);
static inline void dyn_write_mem(uint64_t ea, uint64_t val, int bits);

static uint64_t dyn_atomic_op_mem(uint64_t ea, int bits, int op, uint64_t arg) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    arg &= mask;
    if (!dyn_ea_aligned(ea, bits)) {
        pthread_mutex_lock(&g_dyn_lock_mu);
        uint64_t old = dyn_read_mem(ea, bits);
        uint64_t nv = old;
        switch (op) {
            case DYN_ATM_XCHG: nv = arg; break;
            case DYN_ATM_ADD:  nv = old + arg; break;
            case DYN_ATM_SUB:  nv = old - arg; break;
            case DYN_ATM_OR:   nv = old | arg; break;
            case DYN_ATM_AND:  nv = old & arg; break;
            case DYN_ATM_XOR:  nv = old ^ arg; break;
            case DYN_ATM_NEG:  nv = 0ULL - old; break;
        }
        dyn_write_mem(ea, nv & mask, bits);
        pthread_mutex_unlock(&g_dyn_lock_mu);
        return old;
    }
    if (op == DYN_ATM_NEG) {
        uint64_t old = dyn_read_mem(ea, bits);
        for (;;) {
            uint64_t nv = (0ULL - old) & mask;
            uint64_t cur = old;
            int ok;
            if (bits == 8)       { uint8_t e = (uint8_t)cur;   ok = __atomic_compare_exchange_n((uint8_t *)(uintptr_t)ea, &e, (uint8_t)nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); old = e; }
            else if (bits == 16) { uint16_t e = (uint16_t)cur; ok = __atomic_compare_exchange_n((uint16_t *)(uintptr_t)ea, &e, (uint16_t)nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); old = e; }
            else if (bits == 32) { uint32_t e = (uint32_t)cur; ok = __atomic_compare_exchange_n((uint32_t *)(uintptr_t)ea, &e, (uint32_t)nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); old = e; }
            else                 { uint64_t e = cur;           ok = __atomic_compare_exchange_n((uint64_t *)(uintptr_t)ea, &e, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); old = e; }
            if (ok) return cur;
        }
    }
#define DYN_ATM_DISPATCH(T, p) do { \
    T *ptr = (T *)(uintptr_t)(p); T v = (T)arg; \
    switch (op) { \
        case DYN_ATM_XCHG: return (uint64_t)__atomic_exchange_n(ptr, v, __ATOMIC_SEQ_CST); \
        case DYN_ATM_ADD:  return (uint64_t)__atomic_fetch_add(ptr, v, __ATOMIC_SEQ_CST); \
        case DYN_ATM_SUB:  return (uint64_t)__atomic_fetch_sub(ptr, v, __ATOMIC_SEQ_CST); \
        case DYN_ATM_OR:   return (uint64_t)__atomic_fetch_or(ptr, v, __ATOMIC_SEQ_CST); \
        case DYN_ATM_AND:  return (uint64_t)__atomic_fetch_and(ptr, v, __ATOMIC_SEQ_CST); \
        default:           return (uint64_t)__atomic_fetch_xor(ptr, v, __ATOMIC_SEQ_CST); \
    } \
} while (0)
    if (bits == 8)       DYN_ATM_DISPATCH(uint8_t, ea);
    else if (bits == 16) DYN_ATM_DISPATCH(uint16_t, ea);
    else if (bits == 32) DYN_ATM_DISPATCH(uint32_t, ea);
    else                 DYN_ATM_DISPATCH(uint64_t, ea);
#undef DYN_ATM_DISPATCH
}

static uint64_t dyn_atomic_cmpxchg_mem(uint64_t ea, int bits, uint64_t expected, uint64_t desired) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    expected &= mask; desired &= mask;
    if (!dyn_ea_aligned(ea, bits)) {
        pthread_mutex_lock(&g_dyn_lock_mu);
        uint64_t old = dyn_read_mem(ea, bits);
        if (old == expected) dyn_write_mem(ea, desired, bits);
        pthread_mutex_unlock(&g_dyn_lock_mu);
        return old;
    }
    if (bits == 8)       { uint8_t e = (uint8_t)expected;   __atomic_compare_exchange_n((uint8_t *)(uintptr_t)ea, &e, (uint8_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return e; }
    if (bits == 16)      { uint16_t e = (uint16_t)expected; __atomic_compare_exchange_n((uint16_t *)(uintptr_t)ea, &e, (uint16_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return e; }
    if (bits == 32)      { uint32_t e = (uint32_t)expected; __atomic_compare_exchange_n((uint32_t *)(uintptr_t)ea, &e, (uint32_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return e; }
    uint64_t e = expected;
    __atomic_compare_exchange_n((uint64_t *)(uintptr_t)ea, &e, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return e;
}

static int dyn_atomic_alu(CPU64 *c, int alu_op, uint64_t ea, uint64_t b, int w) {
    int op;
    switch (alu_op & 7) {
        case 0: op = DYN_ATM_ADD; break;
        case 1: op = DYN_ATM_OR;  break;
        case 4: op = DYN_ATM_AND; break;
        case 5: op = DYN_ATM_SUB; break;
        case 6: op = DYN_ATM_XOR; break;
        default: return 0;
    }
    uint64_t old = dyn_atomic_op_mem(ea, w, op, b);
    if (op == DYN_ATM_ADD)      f_add(c, old, b, w);
    else if (op == DYN_ATM_SUB) f_sub(c, old, b, w);
    else if (op == DYN_ATM_OR)  f_logic(c, old | b, w);
    else if (op == DYN_ATM_AND) f_logic(c, old & b, w);
    else                        f_logic(c, old ^ b, w);
    return 1;
}

static inline uint64_t *dyn_gpr(CPU64 *c, int idx) {
    switch (idx & 15) {
        case 0: return &c->rax;  case 1: return &c->rcx;
        case 2: return &c->rdx;  case 3: return &c->rbx;
        case 4: return &c->rsp;  case 5: return &c->rbp;
        case 6: return &c->rsi;  case 7: return &c->rdi;
        case 8: return &c->r8;   case 9: return &c->r9;
        case 10: return &c->r10; case 11: return &c->r11;
        case 12: return &c->r12; case 13: return &c->r13;
        case 14: return &c->r14; default: return &c->r15;
    }
}

static inline uint64_t dyn_read_reg(CPU64 *c, int reg, int bits, int has_rex) {
    if (bits == 8) {
        if (!has_rex && reg >= 4 && reg <= 7) return GET8H(*dyn_gpr(c, reg - 4));
        return GET8L(*dyn_gpr(c, reg));
    }
    uint64_t v = *dyn_gpr(c, reg);
    if (bits == 16) return (uint64_t)(uint16_t)v;
    if (bits == 32) return (uint64_t)(uint32_t)v;
    return v;
}

static inline void dyn_write_reg(CPU64 *c, int reg, uint64_t val, int bits, int has_rex) {
    if (bits == 8) {
        if (!has_rex && reg >= 4 && reg <= 7) { SET8H(*dyn_gpr(c, reg - 4), val); return; }
        SET8L(*dyn_gpr(c, reg), val);
        return;
    }
    uint64_t *gp = dyn_gpr(c, reg);
    if (bits == 16) SET16(*gp, val);
    else if (bits == 32) SET32(*gp, val);
    else SET64(*gp, val);
}

static inline uint64_t dyn_read_mem(uint64_t ea, int bits) {
    if (bits == 8)  return (uint64_t)R8(ea);
    if (bits == 16) return (uint64_t)R16(ea);
    if (bits == 32) return (uint64_t)R32(ea);
    return R64(ea);
}

static inline void dyn_write_mem(uint64_t ea, uint64_t val, int bits) {
    if (bits == 8)       W8(ea, (uint8_t)val);
    else if (bits == 16) W16(ea, (uint16_t)val);
    else if (bits == 32) W32(ea, (uint32_t)val);
    else                 W64(ea, val);
}

static inline uint64_t dyn_read_rm(CPU64 *c, int is_reg, int rm_reg, uint64_t ea, int bits, int has_rex) {
    if (is_reg) return dyn_read_reg(c, rm_reg, bits, has_rex);
    return dyn_read_mem(ea, bits);
}

static inline void dyn_write_rm(CPU64 *c, int is_reg, int rm_reg, uint64_t ea, uint64_t val, int bits, int has_rex) {
    if (is_reg) dyn_write_reg(c, rm_reg, val, bits, has_rex);
    else dyn_write_mem(ea, val, bits);
}

static inline int dyn_cc(const CPU64 *c, uint8_t cc) {
    switch (cc & 0xFU) {
        case 0x0: return c->of;
        case 0x1: return !c->of;
        case 0x2: return c->cf;
        case 0x3: return !c->cf;
        case 0x4: return c->zf;
        case 0x5: return !c->zf;
        case 0x6: return c->cf || c->zf;
        case 0x7: return !c->cf && !c->zf;
        case 0x8: return c->sf;
        case 0x9: return !c->sf;
        case 0xA: return c->pf;
        case 0xB: return !c->pf;
        case 0xC: return c->sf != c->of;
        case 0xD: return c->sf == c->of;
        case 0xE: return c->zf || (c->sf != c->of);
        default:  return !c->zf && (c->sf == c->of);
    }
}

static uint64_t dyn_decode_rm(CPU64 *c, uint64_t pc_modrm, uint8_t rex, int addr32,
                              uint64_t seg_base, int imm_tail,
                              int *out_len, int *out_reg, int *out_is_reg, int *out_rm_reg) {
    uint8_t modrm = dyn_f8(pc_modrm);
    if (!tls_dyn_fetch_ok) { *out_len = 0; *out_reg = 0; *out_is_reg = 1; *out_rm_reg = 0; return 0; }
    uint8_t mod = modrm >> 6;
    int reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
    int rm  = (modrm & 7) | ((rex & 1) ? 8 : 0);
    int len = 1;
    *out_reg = reg;
    if (mod == 3) {
        *out_is_reg = 1;
        *out_rm_reg = rm;
        *out_len = len;
        return 0;
    }
    *out_is_reg = 0;
    *out_rm_reg = 0;
    uint64_t ea = 0;
    if ((modrm & 7) == 4) { /* SIB */
        uint8_t sib = dyn_f8(pc_modrm + (uint64_t)len);
        if (!tls_dyn_fetch_ok) { *out_len = 0; return 0; }
        len++;
        int scale = 1 << (sib >> 6);
        int idx = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
        int base = (sib & 7) | ((rex & 1) ? 8 : 0);
        if (idx != 4) {
            uint64_t iv = *dyn_gpr(c, idx);
            if (addr32) iv = (uint64_t)(uint32_t)iv;
            ea += iv * (uint64_t)scale;
        }
        if (mod == 0 && (sib & 7) == 5) {
            ea += (uint64_t)(int64_t)(int32_t)dyn_f32(pc_modrm + (uint64_t)len);
            if (!tls_dyn_fetch_ok) { *out_len = 0; return 0; }
            len += 4;
        } else {
            uint64_t bv = *dyn_gpr(c, base);
            if (addr32) bv = (uint64_t)(uint32_t)bv;
            ea += bv;
        }
    } else if (mod == 0 && (modrm & 7) == 5) { /* RIP-relative (or disp32 with addr32) */
        int32_t disp = (int32_t)dyn_f32(pc_modrm + (uint64_t)len);
        if (!tls_dyn_fetch_ok) { *out_len = 0; return 0; }
        len += 4;
        uint64_t next_rip = pc_modrm + (uint64_t)len + (uint64_t)imm_tail;
        ea = addr32 ? (uint64_t)(uint32_t)((uint32_t)next_rip + (uint32_t)disp)
                    : (next_rip + (uint64_t)(int64_t)disp);
        *out_len = len;
        return ea + seg_base;
    } else {
        uint64_t bv = *dyn_gpr(c, rm);
        if (addr32) bv = (uint64_t)(uint32_t)bv;
        ea = bv;
    }
    if (mod == 1) {
        ea += (uint64_t)(int64_t)(int8_t)dyn_f8(pc_modrm + (uint64_t)len);
        if (!tls_dyn_fetch_ok) { *out_len = 0; return 0; }
        len += 1;
    } else if (mod == 2) {
        ea += (uint64_t)(int64_t)(int32_t)dyn_f32(pc_modrm + (uint64_t)len);
        if (!tls_dyn_fetch_ok) { *out_len = 0; return 0; }
        len += 4;
    }
    if (addr32) ea = (uint64_t)(uint32_t)ea;
    *out_len = len;
    return ea + seg_base;
}

static inline uint64_t dyn_alu(CPU64 *c, int op, uint64_t a, uint64_t b, int bits, int *wb) {
    *wb = 1;
    switch (op & 7) {
        case 0: return f_add(c, a, b, bits);
        case 1: return f_logic(c, a | b, bits);
        case 2: return f_adc(c, a, b, bits);
        case 3: return f_sbb(c, a, b, bits);
        case 4: return f_logic(c, a & b, bits);
        case 5: return f_sub(c, a, b, bits);
        case 6: return f_logic(c, a ^ b, bits);
        case 7: *wb = 0; return f_sub(c, a, b, bits);
        default: *wb = 0; return a;
    }
}

static inline uint64_t dyn_shift(CPU64 *c, int sub, uint64_t a, uint64_t cnt, int bits) {
    switch (sub & 7) {
        case 0: return f_rol(c, a, cnt, bits);
        case 1: return f_ror(c, a, cnt, bits);
        case 4: case 6: return f_shl(c, a, cnt, bits);
        case 5: return f_shr(c, a, cnt, bits);
        case 7: return f_sar(c, a, cnt, bits);
        case 2: { /* RCL */
            uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
            cnt &= (bits == 64) ? 63U : 31U;
            uint64_t rc = cnt % (uint64_t)(bits + 1);
            a &= mask;
            for (uint64_t i = 0; i < rc; i++) {
                uint8_t top = (uint8_t)((a >> (bits - 1)) & 1ULL);
                a = ((a << 1) | (uint64_t)c->cf) & mask;
                c->cf = top;
            }
            return a;
        }
        case 3: { /* RCR */
            uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
            cnt &= (bits == 64) ? 63U : 31U;
            uint64_t rc = cnt % (uint64_t)(bits + 1);
            a &= mask;
            for (uint64_t i = 0; i < rc; i++) {
                uint8_t bot = (uint8_t)(a & 1ULL);
                a = (a >> 1) | ((uint64_t)c->cf << (bits - 1));
                c->cf = bot;
            }
            return a;
        }
        default: return a;
    }
}

static inline uint64_t dyn_sign_ext(uint64_t v, int bits) {
    if (bits == 8)  return (uint64_t)(int64_t)(int8_t)v;
    if (bits == 16) return (uint64_t)(int64_t)(int16_t)v;
    if (bits == 32) return (uint64_t)(int64_t)(int32_t)v;
    return v;
}

static inline uint64_t dyn_pack_rflags(const CPU64 *c) {
    uint64_t f = 0x202ULL; /* IF + reserved bit 1 */
    if (c->cf) f |= 1ULL << 0;
    if (c->pf) f |= 1ULL << 2;
    if (c->af) f |= 1ULL << 4;
    if (c->zf) f |= 1ULL << 6;
    if (c->sf) f |= 1ULL << 7;
    if (c->df) f |= 1ULL << 10;
    if (c->of) f |= 1ULL << 11;
    return f;
}

static inline void dyn_unpack_rflags(CPU64 *c, uint64_t f) {
    c->cf = (uint8_t)((f >> 0) & 1U);
    c->pf = (uint8_t)((f >> 2) & 1U);
    c->af = (uint8_t)((f >> 4) & 1U);
    c->zf = (uint8_t)((f >> 6) & 1U);
    c->sf = (uint8_t)((f >> 7) & 1U);
    c->df = (uint8_t)((f >> 10) & 1U);
    c->of = (uint8_t)((f >> 11) & 1U);
}

static inline int sse_cmp_f(float a, float b, uint8_t pred) {
    switch (pred & 7) {
        case 0: return a == b;
        case 1: return a < b;
        case 2: return a <= b;
        case 3: return isnan(a) || isnan(b);
        case 4: return !(a == b);
        case 5: return !(a < b);
        case 6: return !(a <= b);
        default: return !isnan(a) && !isnan(b);
    }
}

static inline int sse_cmp_d(double a, double b, uint8_t pred) {
    switch (pred & 7) {
        case 0: return a == b;
        case 1: return a < b;
        case 2: return a <= b;
        case 3: return isnan(a) || isnan(b);
        case 4: return !(a == b);
        case 5: return !(a < b);
        case 6: return !(a <= b);
        default: return !isnan(a) && !isnan(b);
    }
}

static int dyn_exec_0f(CPU64 *c, uint64_t *p_pc, uint64_t p, uint8_t rex, int has_rex,
                       int pfx66, int pfxF2, int pfxF3, int pfxF0, int addr32, uint64_t seg_base, int bits) {
    uint8_t op2 = dyn_f8(p++);
    if (!tls_dyn_fetch_ok) return -1;
    int mlen, reg, is_reg, rm_reg;

    if (op2 == 0x1F) { /* multi-byte NOP */
        (void)dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x1E) { /* NOP / ENDBR64 */
        (void)dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x31) { /* RDTSC */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t tsc = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        c->rax = (uint32_t)tsc;
        c->rdx = (uint32_t)(tsc >> 32);
        *p_pc = p; return 1;
    }
    if (op2 == 0xA2) { /* CPUID: advertise only features implemented by the fallback interpreter */
        uint32_t leaf = (uint32_t)c->rax;
        if (leaf == 0) { c->rax = 1; c->rbx = 0x756e6547U; c->rdx = 0x49656e69U; c->rcx = 0x6c65746eU; }
        else if (leaf == 1) { c->rax = 0x000306C3U; c->rbx = 0x00100800U; c->rcx = 0x00800001U; c->rdx = 0x078BFBFFU; }
        else { c->rax = 0; c->rbx = 0; c->rcx = 0; c->rdx = 0; }
        *p_pc = p; return 1;
    }
    if (op2 >= 0x80 && op2 <= 0x8F) { /* Jcc rel32 */
        int64_t rel = (int64_t)(int32_t)dyn_f32(p);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t next_pc = p + 4ULL;
        if (dyn_cc(c, op2)) {
            uint64_t dest = next_pc + (uint64_t)rel;
            if (rt_has_dispatch(dest)) { rt_tailcall(c, dest); return 2; }
            *p_pc = dest;
        } else {
            *p_pc = next_pc;
        }
        return 1;
    }
    if (op2 >= 0x40 && op2 <= 0x4F) { /* CMOVcc r, r/m */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t src = dyn_read_rm(c, is_reg, rm_reg, ea, bits, has_rex);
        if (dyn_cc(c, op2)) dyn_write_reg(c, reg, src, bits, has_rex);
        else if (bits == 32) SET32(*dyn_gpr(c, reg), *dyn_gpr(c, reg)); /* 32-bit CMOV still zeroes upper 32 */
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 >= 0x90 && op2 <= 0x9F) { /* SETcc r/m8 */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        dyn_write_rm(c, is_reg, rm_reg, ea, dyn_cc(c, op2) ? 1ULL : 0ULL, 8, has_rex);
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) { /* MOVZX / MOVSX */
        int src_bits = (op2 == 0xB6 || op2 == 0xBE) ? 8 : 16;
        int is_sx = (op2 == 0xBE || op2 == 0xBF);
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, src_bits, has_rex);
        if (is_sx) v = dyn_sign_ext(v, src_bits);
        dyn_write_reg(c, reg, v, bits, has_rex);
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xAF) { /* IMUL r, r/m */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        int64_t a = (int64_t)dyn_sign_ext(dyn_read_reg(c, reg, bits, has_rex), bits);
        int64_t b = (int64_t)dyn_sign_ext(dyn_read_rm(c, is_reg, rm_reg, ea, bits, has_rex), bits);
        __int128 prod = (__int128)a * (__int128)b;
        uint64_t res = (uint64_t)prod;
        dyn_write_reg(c, reg, res, bits, has_rex);
        int64_t trunc = (int64_t)dyn_sign_ext(res, bits);
        c->cf = c->of = (prod != (__int128)trunc) ? 1 : 0;
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xB0 || op2 == 0xB1) { /* CMPXCHG r/m, r */
        int w = (op2 == 0xB0) ? 8 : bits;
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t acc = dyn_read_reg(c, 0, w, has_rex);
        uint64_t src = dyn_read_reg(c, reg, w, has_rex);
        if (pfxF0 && !is_reg) {
            uint64_t dst = dyn_atomic_cmpxchg_mem(ea, w, acc, src);
            f_sub(c, acc, dst, w);
            if (!c->zf) dyn_write_reg(c, 0, dst, w, has_rex);
        } else {
            uint64_t dst = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
            f_sub(c, acc, dst, w);
            if (c->zf) dyn_write_rm(c, is_reg, rm_reg, ea, src, w, has_rex);
            else       dyn_write_reg(c, 0, dst, w, has_rex);
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xC0 || op2 == 0xC1) { /* XADD r/m, r */
        int w = (op2 == 0xC0) ? 8 : bits;
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t src = dyn_read_reg(c, reg, w, has_rex);
        if (pfxF0 && !is_reg) {
            uint64_t dst = dyn_atomic_op_mem(ea, w, DYN_ATM_ADD, src);
            f_add(c, dst, src, w);
            dyn_write_reg(c, reg, dst, w, has_rex);
        } else {
            uint64_t dst = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
            uint64_t sum = f_add(c, dst, src, w);
            dyn_write_reg(c, reg, dst, w, has_rex);
            dyn_write_rm(c, is_reg, rm_reg, ea, sum, w, has_rex);
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 >= 0xC8 && op2 <= 0xCF) { /* BSWAP r32/r64 */
        int r = (op2 - 0xC8) | ((rex & 1) ? 8 : 0);
        if (bits == 64) *dyn_gpr(c, r) = __builtin_bswap64(*dyn_gpr(c, r));
        else            SET32(*dyn_gpr(c, r), __builtin_bswap32((uint32_t)*dyn_gpr(c, r)));
        *p_pc = p; return 1;
    }
    if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB || op2 == 0xBA) { /* BT/BTS/BTR/BTC */
        int imm_sz = (op2 == 0xBA) ? 1 : 0;
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, imm_sz, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        int sub = (op2 == 0xBA) ? (reg & 7) : ((op2 == 0xA3) ? 4 : (op2 == 0xAB) ? 5 : (op2 == 0xB3) ? 6 : 7);
        int64_t bit = (op2 == 0xBA) ? (int64_t)dyn_f8(p + (uint64_t)mlen)
                                    : (int64_t)dyn_sign_ext(dyn_read_reg(c, reg, bits, has_rex), bits);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t ubit;
        if (!is_reg && op2 != 0xBA) {
            int64_t word_off = (bit >= 0) ? (bit / bits) : ((bit - bits + 1) / bits);
            ea += (uint64_t)(word_off * (bits / 8));
            ubit = (uint64_t)(bit - word_off * bits);
        } else {
            ubit = (uint64_t)bit & (uint64_t)(bits - 1);
        }
        uint64_t m = 1ULL << ubit;
        if (pfxF0 && !is_reg && (sub == 5 || sub == 6 || sub == 7)) {
            uint64_t v = (sub == 5) ? dyn_atomic_op_mem(ea, bits, DYN_ATM_OR, m)
                       : (sub == 6) ? dyn_atomic_op_mem(ea, bits, DYN_ATM_AND, ~m)
                                    : dyn_atomic_op_mem(ea, bits, DYN_ATM_XOR, m);
            c->cf = (v & m) ? 1 : 0;
        } else {
            uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, bits, has_rex);
            c->cf = (v & m) ? 1 : 0;
            if (sub == 5)      dyn_write_rm(c, is_reg, rm_reg, ea, v | m, bits, has_rex);
            else if (sub == 6) dyn_write_rm(c, is_reg, rm_reg, ea, v & ~m, bits, has_rex);
            else if (sub == 7) dyn_write_rm(c, is_reg, rm_reg, ea, v ^ m, bits, has_rex);
        }
        *p_pc = p + (uint64_t)mlen + (uint64_t)imm_sz; return 1;
    }
    if (op2 == 0xBC || op2 == 0xBD) { /* BSF/BSR and TZCNT/LZCNT */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, bits, has_rex);
        if (v == 0) {
            if (pfxF3) { c->cf = 1; c->zf = 0; dyn_write_reg(c, reg, (uint64_t)bits, bits, has_rex); }
            else c->zf = 1;
        } else {
            c->zf = 0;
            uint64_t r = (op2 == 0xBC) ? (uint64_t)__builtin_ctzll(v)
                                       : (pfxF3 ? (uint64_t)(__builtin_clzll(v) - (64 - bits))
                                                : (uint64_t)(63 - __builtin_clzll(v)));
            if (pfxF3) { c->cf = 0; c->zf = (r == 0); }
            dyn_write_reg(c, reg, r, bits, has_rex);
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xB8 && pfxF3) { /* POPCNT */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, bits, has_rex);
        uint64_t cnt = (uint64_t)__builtin_popcountll(v);
        c->zf = (v == 0); c->cf = c->of = c->sf = c->af = c->pf = 0;
        dyn_write_reg(c, reg, cnt, bits, has_rex);
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xA4 || op2 == 0xA5 || op2 == 0xAC || op2 == 0xAD) { /* SHLD / SHRD */
        int imm_sz = (op2 == 0xA4 || op2 == 0xAC) ? 1 : 0;
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, imm_sz, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint64_t cnt = imm_sz ? dyn_f8(p + (uint64_t)mlen) : (c->rcx & 0xFFU);
        if (!tls_dyn_fetch_ok) return -1;
        cnt &= (bits == 64) ? 63U : 31U;
        if (cnt > 0 && cnt < (uint64_t)bits) {
            uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
            uint64_t dst = dyn_read_rm(c, is_reg, rm_reg, ea, bits, has_rex) & mask;
            uint64_t src = dyn_read_reg(c, reg, bits, has_rex) & mask;
            uint64_t res = (op2 == 0xA4 || op2 == 0xA5)
                ? (((dst << cnt) | (src >> ((uint64_t)bits - cnt))) & mask)
                : (((dst >> cnt) | (src << ((uint64_t)bits - cnt))) & mask);
            c->cf = (op2 == 0xA4 || op2 == 0xA5)
                ? (uint8_t)((dst >> ((uint64_t)bits - cnt)) & 1ULL)
                : (uint8_t)((dst >> (cnt - 1U)) & 1ULL);
            c->zf = (res == 0);
            c->sf = ((res & (1ULL << (bits - 1))) != 0);
            c->pf = calc_pf(res);
            dyn_write_rm(c, is_reg, rm_reg, ea, res, bits, has_rex);
        }
        *p_pc = p + (uint64_t)mlen + (uint64_t)imm_sz; return 1;
    }

    /* ---- SSE / SSE2 scalar & packed instructions ---- */
    if (op2 == 0x10 || op2 == 0x11 || op2 == 0x28 || op2 == 0x29 ||
        op2 == 0x6F || op2 == 0x7F) { /* MOVUPS/UPD/SS/SD, MOVAPS/APD, MOVDQA/DQU */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        int to_rm = (op2 == 0x11 || op2 == 0x29 || op2 == 0x7F);
        if (op2 == 0x10 && pfxF3) { /* MOVSS xmm, xmm/m32 */
            if (is_reg) { c->xmm[reg].d[0] = c->xmm[rm_reg].d[0]; }
            else { memset(&c->xmm[reg], 0, 16); c->xmm[reg].d[0] = R32(ea); }
        } else if (op2 == 0x11 && pfxF3) { /* MOVSS xmm/m32, xmm */
            if (is_reg) c->xmm[rm_reg].d[0] = c->xmm[reg].d[0];
            else        W32(ea, c->xmm[reg].d[0]);
        } else if (op2 == 0x10 && pfxF2) { /* MOVSD xmm, xmm/m64 */
            if (is_reg) { c->xmm[reg].q[0] = c->xmm[rm_reg].q[0]; }
            else { c->xmm[reg].q[0] = R64(ea); c->xmm[reg].q[1] = 0; }
        } else if (op2 == 0x11 && pfxF2) { /* MOVSD xmm/m64, xmm */
            if (is_reg) c->xmm[rm_reg].q[0] = c->xmm[reg].q[0];
            else        W64(ea, c->xmm[reg].q[0]);
        } else if ((op2 == 0x6F || op2 == 0x7F) && !pfx66 && !pfxF3) { /* MMX MOVQ mm, mm/m64 */
            if (to_rm) {
                if (is_reg) c->mm[rm_reg & 7] = c->mm[reg & 7];
                else        W64(ea, c->mm[reg & 7]);
            } else {
                if (is_reg) c->mm[reg & 7] = c->mm[rm_reg & 7];
                else        c->mm[reg & 7] = R64(ea);
            }
        } else if (to_rm) {
            if (is_reg) c->xmm[rm_reg] = c->xmm[reg];
            else        W128(ea, c->xmm[reg]);
        } else {
            if (is_reg) c->xmm[reg] = c->xmm[rm_reg];
            else        c->xmm[reg] = R128(ea);
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x6E || op2 == 0x7E || op2 == 0xD6) { /* MOVD / MOVQ */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        if (op2 == 0x6E && !pfx66) { /* MMX MOVD/Q mm, r/m */
            int w = (rex & 8) ? 64 : 32;
            uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
            c->mm[reg & 7] = (w == 64) ? v : (uint64_t)(uint32_t)v;
        } else if (op2 == 0x6E) { /* MOVD/Q xmm, r/m */
            int w = (rex & 8) ? 64 : 32;
            uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
            c->xmm[reg].q[0] = (w == 64) ? v : (uint64_t)(uint32_t)v;
            c->xmm[reg].q[1] = 0;
        } else if (op2 == 0x7E && pfxF3) { /* MOVQ xmm, xmm/m64 */
            c->xmm[reg].q[0] = is_reg ? c->xmm[rm_reg].q[0] : R64(ea);
            c->xmm[reg].q[1] = 0;
        } else if (op2 == 0x7E && !pfx66) { /* MMX MOVD/Q r/m, mm */
            int w = (rex & 8) ? 64 : 32;
            dyn_write_rm(c, is_reg, rm_reg, ea, c->mm[reg & 7], w, has_rex);
        } else if (op2 == 0xD6 && pfx66) { /* MOVQ xmm/m64, xmm */
            if (is_reg) { c->xmm[rm_reg].q[0] = c->xmm[reg].q[0]; c->xmm[rm_reg].q[1] = 0; }
            else        W64(ea, c->xmm[reg].q[0]);
        } else if (op2 == 0x7E) { /* 66 0F 7E: MOVD/Q r/m, xmm */
            int w = (rex & 8) ? 64 : 32;
            dyn_write_rm(c, is_reg, rm_reg, ea, c->xmm[reg].q[0], w, has_rex);
        } else {
            return 0;
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x58 || op2 == 0x5C || op2 == 0x59 || op2 == 0x5E ||
        op2 == 0x51 || op2 == 0x5D || op2 == 0x5F) { /* ADD/SUB/MUL/DIV/SQRT/MIN/MAX */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        if (pfxF3) { /* scalar float */
            float a = c->xmm[reg].f[0];
            float b;
            if (is_reg) b = c->xmm[rm_reg].f[0];
            else { uint32_t u = R32(ea); memcpy(&b, &u, 4); }
            float r = (op2 == 0x58) ? (a + b) : (op2 == 0x5C) ? (a - b) : (op2 == 0x59) ? (a * b)
                    : (op2 == 0x5E) ? (a / b) : (op2 == 0x51) ? sqrtf(b)
                    : (op2 == 0x5D) ? (a < b ? a : b) : (a > b ? a : b);
            c->xmm[reg].f[0] = r;
        } else if (pfxF2) { /* scalar double */
            double a = c->xmm[reg].df[0];
            double b;
            if (is_reg) b = c->xmm[rm_reg].df[0];
            else { uint64_t u = R64(ea); memcpy(&b, &u, 8); }
            double r = (op2 == 0x58) ? (a + b) : (op2 == 0x5C) ? (a - b) : (op2 == 0x59) ? (a * b)
                     : (op2 == 0x5E) ? (a / b) : (op2 == 0x51) ? sqrt(b)
                     : (op2 == 0x5D) ? (a < b ? a : b) : (a > b ? a : b);
            c->xmm[reg].df[0] = r;
        } else if (pfx66) { /* packed double */
            Xmm128 bv = is_reg ? c->xmm[rm_reg] : R128(ea);
            for (int i = 0; i < 2; i++) {
                double a = c->xmm[reg].df[i], b = bv.df[i];
                c->xmm[reg].df[i] = (op2 == 0x58) ? (a + b) : (op2 == 0x5C) ? (a - b) : (op2 == 0x59) ? (a * b)
                                  : (op2 == 0x5E) ? (a / b) : (op2 == 0x51) ? sqrt(b)
                                  : (op2 == 0x5D) ? (a < b ? a : b) : (a > b ? a : b);
            }
        } else { /* packed float */
            Xmm128 bv = is_reg ? c->xmm[rm_reg] : R128(ea);
            for (int i = 0; i < 4; i++) {
                float a = c->xmm[reg].f[i], b = bv.f[i];
                c->xmm[reg].f[i] = (op2 == 0x58) ? (a + b) : (op2 == 0x5C) ? (a - b) : (op2 == 0x59) ? (a * b)
                                 : (op2 == 0x5E) ? (a / b) : (op2 == 0x51) ? sqrtf(b)
                                 : (op2 == 0x5D) ? (a < b ? a : b) : (a > b ? a : b);
            }
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x2E || op2 == 0x2F) { /* UCOMISS/UCOMISD/COMISS/COMISD */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        if (pfx66) {
            double b;
            if (is_reg) b = c->xmm[rm_reg].df[0];
            else { uint64_t u = R64(ea); memcpy(&b, &u, 8); }
            f_ucomi_d(c, c->xmm[reg].df[0], b);
        } else {
            float b;
            if (is_reg) b = c->xmm[rm_reg].f[0];
            else { uint32_t u = R32(ea); memcpy(&b, &u, 4); }
            f_ucomi_f(c, c->xmm[reg].f[0], b);
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x54 || op2 == 0x55 || op2 == 0x56 || op2 == 0x57 ||
        op2 == 0xDB || op2 == 0xDF || op2 == 0xEB || op2 == 0xEF) { /* bitwise XMM */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        Xmm128 bv = is_reg ? c->xmm[rm_reg] : R128(ea);
        for (int i = 0; i < 2; i++) {
            if (op2 == 0x54 || op2 == 0xDB)      c->xmm[reg].q[i] &= bv.q[i];
            else if (op2 == 0x55 || op2 == 0xDF) c->xmm[reg].q[i] = (~c->xmm[reg].q[i]) & bv.q[i];
            else if (op2 == 0x56 || op2 == 0xEB) c->xmm[reg].q[i] |= bv.q[i];
            else                                 c->xmm[reg].q[i] ^= bv.q[i];
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x2A) { /* CVTSI2SS / CVTSI2SD */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        int w = (rex & 8) ? 64 : 32;
        int64_t iv = (int64_t)dyn_sign_ext(dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex), w);
        if (pfxF3)      c->xmm[reg].f[0] = (float)iv;
        else if (pfxF2) c->xmm[reg].df[0] = (double)iv;
        else return 0;
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x2C || op2 == 0x2D) { /* CVTTSS2SI / CVTTSD2SI / CVTSS2SI / CVTSD2SI */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        int w = (rex & 8) ? 64 : 32;
        double dv;
        if (pfxF3) {
            float f;
            if (is_reg) f = c->xmm[rm_reg].f[0];
            else { uint32_t u = R32(ea); memcpy(&f, &u, 4); }
            dv = (double)f;
        } else if (pfxF2) {
            if (is_reg) dv = c->xmm[rm_reg].df[0];
            else { uint64_t u = R64(ea); memcpy(&dv, &u, 8); }
        } else return 0;
        int64_t iv = (w == 64) ? ((op2 == 0x2C) ? f_cvtt_i64(dv) : f_cvt_i64(dv))
                               : (int64_t)((op2 == 0x2C) ? f_cvtt_i32(dv) : f_cvt_i32(dv));
        dyn_write_reg(c, reg, (uint64_t)iv, w, has_rex);
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x5A) { /* CVTSS2SD / CVTSD2SS / CVTPS2PD / CVTPD2PS */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        if (pfxF3) {
            float f;
            if (is_reg) f = c->xmm[rm_reg].f[0];
            else { uint32_t u = R32(ea); memcpy(&f, &u, 4); }
            c->xmm[reg].df[0] = (double)f;
        } else if (pfxF2) {
            double d;
            if (is_reg) d = c->xmm[rm_reg].df[0];
            else { uint64_t u = R64(ea); memcpy(&d, &u, 8); }
            c->xmm[reg].f[0] = (float)d;
        } else if (pfx66) {
            Xmm128 b = is_reg ? c->xmm[rm_reg] : R128(ea);
            c->xmm[reg].f[0] = (float)b.df[0];
            c->xmm[reg].f[1] = (float)b.df[1];
            c->xmm[reg].q[1] = 0;
        } else {
            uint64_t q = is_reg ? c->xmm[rm_reg].q[0] : R64(ea);
            float f0, f1;
            memcpy(&f0, &q, 4);
            memcpy(&f1, (const uint8_t *)&q + 4, 4);
            c->xmm[reg].df[0] = (double)f0;
            c->xmm[reg].df[1] = (double)f1;
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0x50 && !pfxF2 && !pfxF3) { /* MOVMSKPS / MOVMSKPD */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        (void)ea;
        if (!tls_dyn_fetch_ok) return -1;
        if (!is_reg) return 0;
        uint32_t m = 0;
        if (pfx66) {
            m = (uint32_t)(((c->xmm[rm_reg].q[0] >> 63) & 1ULL) | (((c->xmm[rm_reg].q[1] >> 63) & 1ULL) << 1));
        } else {
            for (int i = 0; i < 4; i++) m |= ((c->xmm[rm_reg].d[i] >> 31) & 1U) << i;
        }
        dyn_write_reg(c, reg, m, (rex & 8) ? 64 : 32, has_rex);
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xD7 && !pfxF2 && !pfxF3) { /* PMOVMSKB */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        (void)ea;
        if (!tls_dyn_fetch_ok) return -1;
        if (!is_reg) return 0;
        uint32_t m = 0;
        if (pfx66) {
            for (int i = 0; i < 16; i++) m |= ((uint32_t)(c->xmm[rm_reg].b[i] >> 7)) << i;
        } else {
            for (int i = 0; i < 8; i++) m |= (uint32_t)(((c->mm[rm_reg & 7] >> (i * 8 + 7)) & 1ULL) << i);
        }
        dyn_write_reg(c, reg, m, (rex & 8) ? 64 : 32, has_rex);
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xC6 && !pfxF2 && !pfxF3) { /* SHUFPS / SHUFPD */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 1, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint8_t imm = dyn_f8(p + (uint64_t)mlen);
        if (!tls_dyn_fetch_ok) return -1;
        Xmm128 a = c->xmm[reg], b = is_reg ? c->xmm[rm_reg] : R128(ea);
        if (pfx66) {
            c->xmm[reg].q[0] = a.q[imm & 1];
            c->xmm[reg].q[1] = b.q[(imm >> 1) & 1];
        } else {
            c->xmm[reg].d[0] = a.d[imm & 3];
            c->xmm[reg].d[1] = a.d[(imm >> 2) & 3];
            c->xmm[reg].d[2] = b.d[(imm >> 4) & 3];
            c->xmm[reg].d[3] = b.d[(imm >> 6) & 3];
        }
        *p_pc = p + (uint64_t)mlen + 1ULL; return 1;
    }
    if (op2 == 0x70 && (pfx66 || pfxF2 || pfxF3)) { /* PSHUFD / PSHUFLW / PSHUFHW */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 1, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint8_t imm = dyn_f8(p + (uint64_t)mlen);
        if (!tls_dyn_fetch_ok) return -1;
        Xmm128 b = is_reg ? c->xmm[rm_reg] : R128(ea);
        if (pfx66) {
            for (int i = 0; i < 4; i++) c->xmm[reg].d[i] = b.d[(imm >> (i * 2)) & 3];
        } else if (pfxF2) {
            for (int i = 0; i < 4; i++) c->xmm[reg].w[i] = b.w[(imm >> (i * 2)) & 3];
            c->xmm[reg].q[1] = b.q[1];
        } else {
            c->xmm[reg].q[0] = b.q[0];
            for (int i = 0; i < 4; i++) c->xmm[reg].w[4 + i] = b.w[4 + ((imm >> (i * 2)) & 3)];
        }
        *p_pc = p + (uint64_t)mlen + 1ULL; return 1;
    }
    if (op2 == 0x13 || op2 == 0x17) { /* MOVLPS/MOVLPD, MOVHPS/MOVHPD stores */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        if (is_reg || pfxF2 || pfxF3) return 0;
        W64(ea, c->xmm[reg].q[(op2 == 0x17) ? 1 : 0]);
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xAE) { /* LFENCE/MFENCE/SFENCE, LDMXCSR/STMXCSR, CLFLUSH */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        int sub = reg & 7;
        if (is_reg) {
            if (sub == 5) __atomic_thread_fence(__ATOMIC_ACQUIRE);
            else if (sub == 6) __atomic_thread_fence(__ATOMIC_SEQ_CST);
            else if (sub == 7) __atomic_thread_fence(__ATOMIC_RELEASE);
            else return 0;
        } else {
            if (sub == 2) c->mxcsr = R32(ea);
            else if (sub == 3) W32(ea, c->mxcsr);
            else if (sub == 7) __atomic_thread_fence(__ATOMIC_RELEASE);
            else return 0;
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    if (op2 == 0xC2) { /* CMPSS/SD/PS/PD */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 1, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        uint8_t pred = dyn_f8(p + (uint64_t)mlen);
        if (!tls_dyn_fetch_ok) return -1;
        if (pfxF3) {
            float b;
            if (is_reg) b = c->xmm[rm_reg].f[0];
            else { uint32_t u = R32(ea); memcpy(&b, &u, 4); }
            c->xmm[reg].d[0] = sse_cmp_f(c->xmm[reg].f[0], b, pred) ? 0xFFFFFFFFU : 0U;
        } else if (pfxF2) {
            double b;
            if (is_reg) b = c->xmm[rm_reg].df[0];
            else { uint64_t u = R64(ea); memcpy(&b, &u, 8); }
            c->xmm[reg].q[0] = sse_cmp_d(c->xmm[reg].df[0], b, pred) ? ~0ULL : 0ULL;
        } else if (pfx66) {
            Xmm128 bv = is_reg ? c->xmm[rm_reg] : R128(ea);
            for (int i = 0; i < 2; i++) c->xmm[reg].q[i] = sse_cmp_d(c->xmm[reg].df[i], bv.df[i], pred) ? ~0ULL : 0ULL;
        } else {
            Xmm128 bv = is_reg ? c->xmm[rm_reg] : R128(ea);
            for (int i = 0; i < 4; i++) c->xmm[reg].d[i] = sse_cmp_f(c->xmm[reg].f[i], bv.f[i], pred) ? 0xFFFFFFFFU : 0U;
        }
        *p_pc = p + (uint64_t)mlen + 1ULL; return 1;
    }
    if (op2 == 0x12 || op2 == 0x14 || op2 == 0x15 || op2 == 0x16) { /* MOVHLPS/MOVLPS/MOVDDUP/MOVSLDUP/UNPCKL/UNPCKH/MOVLHPS/MOVSHDUP */
        uint64_t ea = dyn_decode_rm(c, p, rex, addr32, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
        if (!tls_dyn_fetch_ok) return -1;
        Xmm128 a = c->xmm[reg];
        if (op2 == 0x12 && pfxF2) { /* MOVDDUP */
            uint64_t q = is_reg ? c->xmm[rm_reg].q[0] : R64(ea);
            c->xmm[reg].q[0] = q; c->xmm[reg].q[1] = q;
        } else if (op2 == 0x12 && pfxF3) { /* MOVSLDUP */
            Xmm128 b = is_reg ? c->xmm[rm_reg] : R128(ea);
            c->xmm[reg].d[0] = b.d[0]; c->xmm[reg].d[1] = b.d[0]; c->xmm[reg].d[2] = b.d[2]; c->xmm[reg].d[3] = b.d[2];
        } else if (op2 == 0x16 && pfxF3) { /* MOVSHDUP */
            Xmm128 b = is_reg ? c->xmm[rm_reg] : R128(ea);
            c->xmm[reg].d[0] = b.d[1]; c->xmm[reg].d[1] = b.d[1]; c->xmm[reg].d[2] = b.d[3]; c->xmm[reg].d[3] = b.d[3];
        } else if (op2 == 0x12) {
            c->xmm[reg].q[0] = is_reg ? c->xmm[rm_reg].q[1] : R64(ea);
        } else if (op2 == 0x16) {
            c->xmm[reg].q[1] = is_reg ? c->xmm[rm_reg].q[0] : R64(ea);
        } else {
            Xmm128 b = is_reg ? c->xmm[rm_reg] : R128(ea);
            if (op2 == 0x14) {
                if (pfx66) { c->xmm[reg].q[0] = a.q[0]; c->xmm[reg].q[1] = b.q[0]; }
                else { c->xmm[reg].d[0] = a.d[0]; c->xmm[reg].d[1] = b.d[0]; c->xmm[reg].d[2] = a.d[1]; c->xmm[reg].d[3] = b.d[1]; }
            } else {
                if (pfx66) { c->xmm[reg].q[0] = a.q[1]; c->xmm[reg].q[1] = b.q[1]; }
                else { c->xmm[reg].d[0] = a.d[2]; c->xmm[reg].d[1] = b.d[2]; c->xmm[reg].d[2] = a.d[3]; c->xmm[reg].d[3] = b.d[3]; }
            }
        }
        *p_pc = p + (uint64_t)mlen; return 1;
    }
    return 0;
}

int rt_dyn_exec64(CPU64 *c, uint64_t target) {
    if (getenv("ELF64_NO_DYN_FALLBACK")) return 0;
    if (!dyn_addr_readable(target)) return 0;

    int trace = (getenv("ELF64_DYN_TRACE") != NULL);
    const char *max_env = getenv("ELF64_DYN_MAX_STEPS");
    uint64_t max_steps = max_env ? strtoull(max_env, NULL, 0) : 0ULL;
    if (trace) fprintf(stderr, "[dyn-x86_64] enter rip=0x%llx rsp=0x%llx\n",
                       (unsigned long long)target, (unsigned long long)c->rsp);

    uint64_t pc = target;
    for (uint64_t step = 0; max_steps == 0 || step < max_steps; step++) {
        if (c->halted) return 1;
        if (!dyn_addr_readable(pc)) {
unreadable:
            fprintf(stderr, "[dyn-x86_64] unreadable pc=0x%llx (entered at 0x%llx, steps=%llu)\n",
                    (unsigned long long)pc, (unsigned long long)target, (unsigned long long)step);
            return 0;
        }
        c->rip = pc;
        tls_dyn_fetch_ok = 1;

        uint8_t rex = 0;
        int has_rex = 0, pfx66 = 0, pfx67 = 0, pfxF0 = 0, pfxF2 = 0, pfxF3 = 0;
        uint64_t seg_base = 0;
        uint64_t p = pc;
        for (int k = 0; k < 12; k++) {
            uint8_t b = dyn_f8(p);
            if (!tls_dyn_fetch_ok) goto unreadable;
            if (b == 0x66) { pfx66 = 1; p++; }
            else if (b == 0x67) { pfx67 = 1; p++; }
            else if (b == 0xF0) { pfxF0 = 1; p++; }
            else if (b == 0xF2) { pfxF2 = 1; p++; }
            else if (b == 0xF3) { pfxF3 = 1; p++; }
            else if (b == 0x64) { seg_base = c->fs_base; p++; }
            else if (b == 0x65) { seg_base = c->gs_base; p++; }
            else if (b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36) { p++; }
            else if (b >= 0x40 && b <= 0x4F) { rex = b; has_rex = 1; p++; break; }
            else break;
        }
        uint8_t op = dyn_f8(p++);
        if (!tls_dyn_fetch_ok) goto unreadable;
        int bits = (rex & 8) ? 64 : (pfx66 ? 16 : 32);

        if (op == 0x90 && !(rex & 1)) { pc = p; continue; } /* NOP / PAUSE */
        if (op == 0xC3) { c->rip = pop64(c); return 1; } /* RET */
        if (op == 0xC2) { uint16_t imm = dyn_f16(p); if (!tls_dyn_fetch_ok) goto unreadable; c->rip = pop64(c); c->rsp += imm; return 1; }
        if (op == 0xC9) { c->rsp = c->rbp; c->rbp = pop64(c); pc = p; continue; } /* LEAVE */
        if (op == 0x9C) { push64(c, dyn_pack_rflags(c)); pc = p; continue; } /* PUSHFQ */
        if (op == 0x9D) { dyn_unpack_rflags(c, pop64(c)); pc = p; continue; } /* POPFQ */
        if (op == 0xF8) { c->cf = 0; pc = p; continue; }
        if (op == 0xF9) { c->cf = 1; pc = p; continue; }
        if (op == 0xF5) { c->cf = !c->cf; pc = p; continue; }
        if (op == 0xFC) { c->df = 0; pc = p; continue; }
        if (op == 0xFD) { c->df = 1; pc = p; continue; }
        if (op == 0x98) { /* CBW / CWDE / CDQE */
            if (bits == 64)      c->rax = (uint64_t)(int64_t)(int32_t)c->rax;
            else if (bits == 16) SET16(c->rax, (uint16_t)(int16_t)(int8_t)c->rax);
            else                 SET32(c->rax, (uint32_t)(int32_t)(int16_t)c->rax);
            pc = p; continue;
        }
        if (op == 0x99) { /* CWD / CDQ / CQO */
            if (bits == 64)      c->rdx = ((int64_t)c->rax < 0) ? ~0ULL : 0ULL;
            else if (bits == 16) SET16(c->rdx, ((int16_t)c->rax < 0) ? 0xFFFFU : 0U);
            else                 SET32(c->rdx, ((int32_t)c->rax < 0) ? 0xFFFFFFFFU : 0U);
            pc = p; continue;
        }
        if (op >= 0x50 && op <= 0x57) { /* PUSH r64 */
            int r = (op - 0x50) | ((rex & 1) ? 8 : 0);
            push64(c, *dyn_gpr(c, r));
            pc = p; continue;
        }
        if (op >= 0x58 && op <= 0x5F) { /* POP r64 */
            int r = (op - 0x58) | ((rex & 1) ? 8 : 0);
            *dyn_gpr(c, r) = pop64(c);
            pc = p; continue;
        }
        if (op == 0x6A) { int8_t imm = (int8_t)dyn_f8(p); if (!tls_dyn_fetch_ok) goto unreadable; push64(c, (uint64_t)(int64_t)imm); pc = p + 1ULL; continue; }
        if (op == 0x68) { int32_t imm = (int32_t)dyn_f32(p); if (!tls_dyn_fetch_ok) goto unreadable; push64(c, (uint64_t)(int64_t)imm); pc = p + 4ULL; continue; }
        if (op == 0x8F) { /* POP r/m64 */
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            if ((reg & 7) != 0) goto unimpl;
            uint64_t v = pop64(c);
            dyn_write_rm(c, is_reg, rm_reg, ea, v, 64, has_rex);
            pc = p + (uint64_t)mlen; continue;
        }
        if (op >= 0x90 && op <= 0x97) { /* XCHG rAX, r */
            int r = (op - 0x90) | ((rex & 1) ? 8 : 0);
            uint64_t a = dyn_read_reg(c, 0, bits, has_rex);
            uint64_t b = dyn_read_reg(c, r, bits, has_rex);
            dyn_write_reg(c, 0, b, bits, has_rex);
            dyn_write_reg(c, r, a, bits, has_rex);
            pc = p; continue;
        }
        if (op >= 0xB0 && op <= 0xB7) { /* MOV r8, imm8 */
            int r = (op - 0xB0) | ((rex & 1) ? 8 : 0);
            uint8_t imm = dyn_f8(p);
            if (!tls_dyn_fetch_ok) goto unreadable;
            dyn_write_reg(c, r, imm, 8, has_rex);
            pc = p + 1ULL; continue;
        }
        if (op >= 0xB8 && op <= 0xBF) { /* MOV r16/32/64, imm */
            int r = (op - 0xB8) | ((rex & 1) ? 8 : 0);
            if (bits == 64)      { uint64_t imm = dyn_f64(p); if (!tls_dyn_fetch_ok) goto unreadable; *dyn_gpr(c, r) = imm; pc = p + 8ULL; }
            else if (bits == 16) { uint16_t imm = dyn_f16(p); if (!tls_dyn_fetch_ok) goto unreadable; SET16(*dyn_gpr(c, r), imm); pc = p + 2ULL; }
            else                 { uint32_t imm = dyn_f32(p); if (!tls_dyn_fetch_ok) goto unreadable; SET32(*dyn_gpr(c, r), imm); pc = p + 4ULL; }
            continue;
        }
        if (op == 0xEB || op == 0xE9) { /* JMP rel8 / rel32 */
            int64_t rel = (op == 0xEB) ? (int64_t)(int8_t)dyn_f8(p) : (int64_t)(int32_t)dyn_f32(p);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t dest = p + (op == 0xEB ? 1ULL : 4ULL) + (uint64_t)rel;
            if (rt_has_dispatch(dest)) { rt_tailcall(c, dest); return 1; }
            pc = dest; continue;
        }
        if (op == 0xE8) { /* CALL rel32 */
            int64_t rel = (int64_t)(int32_t)dyn_f32(p);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t next_pc = p + 4ULL;
            uint64_t dest = next_pc + (uint64_t)rel;
            push64(c, next_pc);
            c->rip = next_pc;
            rt_call(c, dest);
            if (c->rip != next_pc) {
                if (rt_has_dispatch(c->rip)) { rt_tailcall(c, c->rip); return 1; }
                pc = c->rip; continue;
            }
            pc = next_pc; continue;
        }
        if (op >= 0x70 && op <= 0x7F) { /* Jcc rel8 */
            int64_t rel = (int64_t)(int8_t)dyn_f8(p);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t next_pc = p + 1ULL;
            if (dyn_cc(c, op)) {
                uint64_t dest = next_pc + (uint64_t)rel;
                if (rt_has_dispatch(dest)) { rt_tailcall(c, dest); return 1; }
                pc = dest;
            } else {
                pc = next_pc;
            }
            continue;
        }
        if (op >= 0xE0 && op <= 0xE3) { /* LOOPNE / LOOPE / LOOP / JRCXZ */
            int64_t rel = (int64_t)(int8_t)dyn_f8(p);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t next_pc = p + 1ULL;
            int take = 0;
            if (op == 0xE3) {
                take = (pfx67 ? ((uint32_t)c->rcx == 0) : (c->rcx == 0));
            } else {
                uint64_t cnt = pfx67 ? ((uint32_t)c->rcx - 1U) : (c->rcx - 1ULL);
                if (pfx67) SET32(c->rcx, cnt); else c->rcx = cnt;
                take = (cnt != 0) && (op == 0xE2 || (op == 0xE1 ? c->zf : !c->zf));
            }
            pc = take ? (next_pc + (uint64_t)rel) : next_pc;
            continue;
        }
        if (op == 0x0F) {
            int rc = dyn_exec_0f(c, &pc, p, rex, has_rex, pfx66, pfxF2, pfxF3, pfxF0, pfx67, seg_base, bits);
            if (rc == 2) return 1;
            if (rc == 1) continue;
            if (rc == -1) goto unreadable;
            goto unimpl;
        }
        if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B || op == 0x8D || op == 0x63) {
            int mlen, reg, is_reg, rm_reg;
            int w = (op == 0x88 || op == 0x8A) ? 8 : bits;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            if (op == 0x88 || op == 0x89) {
                dyn_write_rm(c, is_reg, rm_reg, ea, dyn_read_reg(c, reg, w, has_rex), w, has_rex);
            } else if (op == 0x8A || op == 0x8B) {
                dyn_write_reg(c, reg, dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex), w, has_rex);
            } else if (op == 0x63) { /* MOVSXD */
                uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, 32, has_rex);
                dyn_write_reg(c, reg, (uint64_t)(int64_t)(int32_t)v, bits, has_rex);
            } else { /* LEA */
                if (is_reg) goto unimpl;
                dyn_write_reg(c, reg, ea - seg_base, bits, has_rex);
            }
            pc = p + (uint64_t)mlen; continue;
        }
        if (op == 0x86 || op == 0x87) { /* XCHG r/m, r (implicitly locked on memory) */
            int w = (op == 0x86) ? 8 : bits;
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t a = dyn_read_reg(c, reg, w, has_rex);
            if (!is_reg) {
                uint64_t b = dyn_atomic_op_mem(ea, w, DYN_ATM_XCHG, a);
                dyn_write_reg(c, reg, b, w, has_rex);
            } else {
                uint64_t b = dyn_read_reg(c, rm_reg, w, has_rex);
                dyn_write_reg(c, reg, b, w, has_rex);
                dyn_write_reg(c, rm_reg, a, w, has_rex);
            }
            pc = p + (uint64_t)mlen; continue;
        }
        if (op == 0xC6 || op == 0xC7) { /* MOV r/m, imm */
            int w = (op == 0xC6) ? 8 : bits;
            int imm_sz = (w == 8) ? 1 : ((w == 16) ? 2 : 4);
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, imm_sz, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            if ((reg & 7) != 0) goto unimpl;
            uint64_t ip = p + (uint64_t)mlen;
            uint64_t imm = (imm_sz == 1) ? dyn_f8(ip) : (imm_sz == 2) ? dyn_f16(ip) : (uint64_t)(int64_t)(int32_t)dyn_f32(ip);
            if (!tls_dyn_fetch_ok) goto unreadable;
            dyn_write_rm(c, is_reg, rm_reg, ea, imm, w, has_rex);
            pc = ip + (uint64_t)imm_sz; continue;
        }
        if (op == 0x80 || op == 0x81 || op == 0x82 || op == 0x83) { /* ALU r/m, imm */
            int w = (op == 0x80 || op == 0x82) ? 8 : bits;
            int imm_sz = (op == 0x80 || op == 0x82 || op == 0x83) ? 1 : ((w == 16) ? 2 : 4);
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, imm_sz, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t ip = p + (uint64_t)mlen;
            uint64_t imm = (imm_sz == 1) ? (uint64_t)(int64_t)(int8_t)dyn_f8(ip)
                         : (imm_sz == 2) ? (uint64_t)(int64_t)(int16_t)dyn_f16(ip)
                         : (uint64_t)(int64_t)(int32_t)dyn_f32(ip);
            if (!tls_dyn_fetch_ok) goto unreadable;
            if (!pfxF0 || is_reg || !dyn_atomic_alu(c, reg & 7, ea, imm, w)) {
                uint64_t a = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
                int wb = 0;
                uint64_t r = dyn_alu(c, reg & 7, a, imm, w, &wb);
                if (wb) dyn_write_rm(c, is_reg, rm_reg, ea, r, w, has_rex);
            }
            pc = ip + (uint64_t)imm_sz; continue;
        }
        if ((op & 0xC4U) == 0x00U && (op & 7U) <= 5U) { /* 00..3D standard ALU r/m & AL/EAX imm */
            int alu_op = (op >> 3) & 7;
            int sub = op & 7;
            if (sub == 4 || sub == 5) { /* AL/AX/EAX/RAX, imm */
                int w = (sub == 4) ? 8 : bits;
                int imm_sz = (w == 8) ? 1 : ((w == 16) ? 2 : 4);
                uint64_t imm = (imm_sz == 1) ? dyn_f8(p) : (imm_sz == 2) ? dyn_f16(p) : (uint64_t)(int64_t)(int32_t)dyn_f32(p);
                if (!tls_dyn_fetch_ok) goto unreadable;
                int wb = 0;
                uint64_t r = dyn_alu(c, alu_op, dyn_read_reg(c, 0, w, has_rex), imm, w, &wb);
                if (wb) dyn_write_reg(c, 0, r, w, has_rex);
                pc = p + (uint64_t)imm_sz; continue;
            }
            int w = (sub & 1) ? bits : 8;
            int to_reg = (sub & 2) != 0;
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t rv  = dyn_read_reg(c, reg, w, has_rex);
            if (!pfxF0 || to_reg || is_reg || !dyn_atomic_alu(c, alu_op, ea, rv, w)) {
                uint64_t rmv = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
                int wb = 0;
                uint64_t r = dyn_alu(c, alu_op, to_reg ? rv : rmv, to_reg ? rmv : rv, w, &wb);
                if (wb) {
                    if (to_reg) dyn_write_reg(c, reg, r, w, has_rex);
                    else        dyn_write_rm(c, is_reg, rm_reg, ea, r, w, has_rex);
                }
            }
            pc = p + (uint64_t)mlen; continue;
        }
        if (op == 0x84 || op == 0x85) { /* TEST r/m, r */
            int w = (op == 0x84) ? 8 : bits;
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            f_logic(c, dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex) & dyn_read_reg(c, reg, w, has_rex), w);
            pc = p + (uint64_t)mlen; continue;
        }
        if (op == 0xA8 || op == 0xA9) { /* TEST AL/EAX/RAX, imm */
            int w = (op == 0xA8) ? 8 : bits;
            int imm_sz = (w == 8) ? 1 : ((w == 16) ? 2 : 4);
            uint64_t imm = (imm_sz == 1) ? dyn_f8(p) : (imm_sz == 2) ? dyn_f16(p) : (uint64_t)(int64_t)(int32_t)dyn_f32(p);
            if (!tls_dyn_fetch_ok) goto unreadable;
            f_logic(c, dyn_read_reg(c, 0, w, has_rex) & imm, w);
            pc = p + (uint64_t)imm_sz; continue;
        }
        if (op == 0x69 || op == 0x6B) { /* IMUL r, r/m, imm */
            int imm_sz = (op == 0x6B) ? 1 : ((bits == 16) ? 2 : 4);
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, imm_sz, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t ip = p + (uint64_t)mlen;
            int64_t b = (imm_sz == 1) ? (int64_t)(int8_t)dyn_f8(ip) : (imm_sz == 2) ? (int64_t)(int16_t)dyn_f16(ip) : (int64_t)(int32_t)dyn_f32(ip);
            if (!tls_dyn_fetch_ok) goto unreadable;
            int64_t a = (int64_t)dyn_sign_ext(dyn_read_rm(c, is_reg, rm_reg, ea, bits, has_rex), bits);
            __int128 prod = (__int128)a * (__int128)b;
            uint64_t res = (uint64_t)prod;
            dyn_write_reg(c, reg, res, bits, has_rex);
            c->cf = c->of = (prod != (__int128)(int64_t)dyn_sign_ext(res, bits)) ? 1 : 0;
            pc = ip + (uint64_t)imm_sz; continue;
        }
        if (op == 0xC0 || op == 0xC1 || op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3) {
            int w = (op & 1) ? bits : 8;
            int imm_sz = (op == 0xC0 || op == 0xC1) ? 1 : 0;
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, imm_sz, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t cnt = imm_sz ? dyn_f8(p + (uint64_t)mlen) : ((op == 0xD0 || op == 0xD1) ? 1ULL : (c->rcx & 0xFFU));
            if (!tls_dyn_fetch_ok) goto unreadable;
            uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
            uint64_t r = dyn_shift(c, reg & 7, v, cnt, w);
            dyn_write_rm(c, is_reg, rm_reg, ea, r, w, has_rex);
            pc = p + (uint64_t)mlen + (uint64_t)imm_sz; continue;
        }
        if (op == 0xF6 || op == 0xF7) { /* TEST/NOT/NEG/MUL/IMUL/DIV/IDIV */
            int w = (op == 0xF6) ? 8 : bits;
            uint8_t peek_sub = (dyn_f8(p) >> 3) & 7;
            if (!tls_dyn_fetch_ok) goto unreadable;
            int imm_sz = (peek_sub <= 1) ? ((w == 8) ? 1 : ((w == 16) ? 2 : 4)) : 0;
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, imm_sz, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            int sub = reg & 7;
            uint64_t ip = p + (uint64_t)mlen;
            if (sub == 2 && pfxF0 && !is_reg) {
                (void)dyn_atomic_op_mem(ea, w, DYN_ATM_XOR, ~0ULL);
                pc = ip; continue;
            }
            if (sub == 3 && pfxF0 && !is_reg) {
                uint64_t old = dyn_atomic_op_mem(ea, w, DYN_ATM_NEG, 0);
                f_sub(c, 0, old, w);
                c->cf = (old != 0);
                pc = ip; continue;
            }
            if (sub <= 1) {
                uint64_t imm = (imm_sz == 1) ? dyn_f8(ip) : (imm_sz == 2) ? dyn_f16(ip) : (uint64_t)(int64_t)(int32_t)dyn_f32(ip);
                if (!tls_dyn_fetch_ok) goto unreadable;
                uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
                f_logic(c, v & imm, w);
                pc = ip + (uint64_t)imm_sz; continue;
            }
            uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
            if (sub == 2) {
                dyn_write_rm(c, is_reg, rm_reg, ea, ~v, w, has_rex);
            } else if (sub == 3) {
                uint64_t r = f_sub(c, 0, v, w);
                c->cf = (v != 0);
                dyn_write_rm(c, is_reg, rm_reg, ea, r, w, has_rex);
            } else if (sub == 4) { /* MUL */
                __uint128_t prod = (__uint128_t)dyn_read_reg(c, 0, w, has_rex) * (__uint128_t)v;
                if (w == 8)       { SET16(c->rax, (uint16_t)prod); c->cf = c->of = ((prod >> 8) != 0); }
                else if (w == 16) { SET16(c->rax, (uint16_t)prod); SET16(c->rdx, (uint16_t)(prod >> 16)); c->cf = c->of = ((prod >> 16) != 0); }
                else if (w == 32) { SET32(c->rax, (uint32_t)prod); SET32(c->rdx, (uint32_t)(prod >> 32)); c->cf = c->of = ((prod >> 32) != 0); }
                else              { c->rax = (uint64_t)prod; c->rdx = (uint64_t)(prod >> 64); c->cf = c->of = (c->rdx != 0); }
            } else if (sub == 5) { /* IMUL */
                __int128 prod = (__int128)(int64_t)dyn_sign_ext(dyn_read_reg(c, 0, w, has_rex), w) * (__int128)(int64_t)dyn_sign_ext(v, w);
                if (w == 8)       { SET16(c->rax, (uint16_t)prod); c->cf = c->of = (prod != (__int128)(int8_t)prod); }
                else if (w == 16) { SET16(c->rax, (uint16_t)prod); SET16(c->rdx, (uint16_t)((__uint128_t)prod >> 16)); c->cf = c->of = (prod != (__int128)(int16_t)prod); }
                else if (w == 32) { SET32(c->rax, (uint32_t)prod); SET32(c->rdx, (uint32_t)((__uint128_t)prod >> 32)); c->cf = c->of = (prod != (__int128)(int32_t)prod); }
                else              { c->rax = (uint64_t)prod; c->rdx = (uint64_t)((__uint128_t)prod >> 64); c->cf = c->of = (prod != (__int128)(int64_t)prod); }
            } else if (sub == 6) { /* DIV */
                if (v == 0) goto unimpl;
                if (w == 8)       { uint16_t num = GET16(c->rax); SET8L(c->rax, num / (uint8_t)v); SET8H(c->rax, num % (uint8_t)v); }
                else if (w == 16) { uint32_t num = ((uint32_t)GET16(c->rdx) << 16) | GET16(c->rax); SET16(c->rax, num / (uint16_t)v); SET16(c->rdx, num % (uint16_t)v); }
                else if (w == 32) { uint64_t num = ((uint64_t)GET32(c->rdx) << 32) | GET32(c->rax); SET32(c->rax, num / (uint32_t)v); SET32(c->rdx, num % (uint32_t)v); }
                else              { __uint128_t num = ((__uint128_t)c->rdx << 64) | c->rax; c->rax = (uint64_t)(num / v); c->rdx = (uint64_t)(num % v); }
            } else { /* IDIV */
                if (v == 0) goto unimpl;
                if (w == 8)       { int16_t num = (int16_t)GET16(c->rax); int8_t d = (int8_t)v; SET8L(c->rax, (uint8_t)(num / d)); SET8H(c->rax, (uint8_t)(num % d)); }
                else if (w == 16) { int32_t num = (int32_t)(((uint32_t)GET16(c->rdx) << 16) | GET16(c->rax)); int16_t d = (int16_t)v; SET16(c->rax, (uint16_t)(num / d)); SET16(c->rdx, (uint16_t)(num % d)); }
                else if (w == 32) { int64_t num = (int64_t)(((uint64_t)GET32(c->rdx) << 32) | GET32(c->rax)); int32_t d = (int32_t)v; SET32(c->rax, (uint32_t)(num / d)); SET32(c->rdx, (uint32_t)(num % d)); }
                else              { __int128 num = (__int128)(((__uint128_t)c->rdx << 64) | c->rax); int64_t d = (int64_t)v; c->rax = (uint64_t)(num / d); c->rdx = (uint64_t)(num % d); }
            }
            pc = ip + (uint64_t)imm_sz; continue;
        }
        if (op == 0xFE || op == 0xFF) { /* INC/DEC/CALL/JMP/PUSH r/m */
            int mlen, reg, is_reg, rm_reg;
            uint64_t ea = dyn_decode_rm(c, p, rex, pfx67, seg_base, 0, &mlen, &reg, &is_reg, &rm_reg);
            if (!tls_dyn_fetch_ok) goto unreadable;
            int sub = reg & 7;
            uint64_t next_pc = p + (uint64_t)mlen;
            if (sub == 0 || sub == 1) {
                int w = (op == 0xFE) ? 8 : bits;
                if (pfxF0 && !is_reg) {
                    if (sub == 0) f_inc(c, dyn_atomic_op_mem(ea, w, DYN_ATM_ADD, 1), w);
                    else          f_dec(c, dyn_atomic_op_mem(ea, w, DYN_ATM_SUB, 1), w);
                } else {
                    uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, w, has_rex);
                    uint64_t r = (sub == 0) ? f_inc(c, v, w) : f_dec(c, v, w);
                    dyn_write_rm(c, is_reg, rm_reg, ea, r, w, has_rex);
                }
                pc = next_pc; continue;
            }
            if (op == 0xFF && (sub == 2 || sub == 4 || sub == 6)) {
                uint64_t v = dyn_read_rm(c, is_reg, rm_reg, ea, 64, has_rex);
                if (sub == 4) {
                    if (rt_has_dispatch(v)) { rt_tailcall(c, v); return 1; }
                    pc = v; continue;
                }
                if (sub == 2) {
                    push64(c, next_pc);
                    c->rip = next_pc;
                    rt_call(c, v);
                    if (c->rip != next_pc) {
                        if (rt_has_dispatch(c->rip)) { rt_tailcall(c, c->rip); return 1; }
                        pc = c->rip; continue;
                    }
                    pc = next_pc; continue;
                }
                push64(c, v);
                pc = next_pc; continue;
            }
            goto unimpl;
        }
        if (op == 0xA4 || op == 0xA5 || op == 0xAA || op == 0xAB ||
            op == 0xA6 || op == 0xA7 || op == 0xAE || op == 0xAF) { /* string ops */
            int w = (op & 1) ? bits : 8;
            int64_t step_b = (c->df ? -1 : 1) * (w / 8);
            uint64_t cnt = (pfxF3 || pfxF2) ? c->rcx : 1ULL;
            int is_cmp = (op == 0xA6 || op == 0xA7 || op == 0xAE || op == 0xAF);
            while (cnt > 0) {
                if (op == 0xA4 || op == 0xA5) {
                    dyn_write_mem(c->rdi, dyn_read_mem(c->rsi + seg_base, w), w);
                    c->rsi += (uint64_t)step_b; c->rdi += (uint64_t)step_b;
                } else if (op == 0xAA || op == 0xAB) {
                    dyn_write_mem(c->rdi, dyn_read_reg(c, 0, w, has_rex), w);
                    c->rdi += (uint64_t)step_b;
                } else if (op == 0xA6 || op == 0xA7) {
                    f_sub(c, dyn_read_mem(c->rsi + seg_base, w), dyn_read_mem(c->rdi, w), w);
                    c->rsi += (uint64_t)step_b; c->rdi += (uint64_t)step_b;
                } else {
                    f_sub(c, dyn_read_reg(c, 0, w, has_rex), dyn_read_mem(c->rdi, w), w);
                    c->rdi += (uint64_t)step_b;
                }
                cnt--;
                if (is_cmp && ((pfxF3 && !c->zf) || (pfxF2 && c->zf))) break;
            }
            if (pfxF3 || pfxF2) c->rcx = cnt;
            pc = p; continue;
        }
        if (op == 0xCC) { /* INT3 */
            fprintf(stderr, "[dyn-x86_64] int3 breakpoint at 0x%llx\n", (unsigned long long)pc);
            return 0;
        }
unimpl:
        fprintf(stderr, "[dyn-x86_64] unimplemented opcode at 0x%llx: %02x %02x %02x %02x (entered at 0x%llx, steps=%llu)\n",
                (unsigned long long)pc,
                dyn_addr_readable_n(pc, 1) ? R8(pc) : 0,
                dyn_addr_readable_n(pc + 1, 1) ? R8(pc + 1) : 0,
                dyn_addr_readable_n(pc + 2, 1) ? R8(pc + 2) : 0,
                dyn_addr_readable_n(pc + 3, 1) ? R8(pc + 3) : 0,
                (unsigned long long)target, (unsigned long long)step);
        return 0;
    }
    fprintf(stderr, "[dyn-x86_64] exceeded ELF64_DYN_MAX_STEPS at 0x%llx\n", (unsigned long long)pc);
    return 0;
}

#endif /* !ELF64_ARCH32 */
