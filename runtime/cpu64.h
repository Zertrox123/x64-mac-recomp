#ifndef ELF64_RECOMP_CPU64_H
#define ELF64_RECOMP_CPU64_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <math.h>

typedef union {
    uint8_t  b[16];
    int8_t   sb[16];
    uint16_t w[8];
    int16_t  sw[8];
    uint32_t d[4];
    int32_t  sd[4];
    uint64_t q[2];
    int64_t  sq[2];
    float    f[4];
    double   df[2];
} Xmm128;

typedef struct CPU64 {
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8,  r9,  r10, r11;
    uint64_t r12, r13, r14, r15;
    uint64_t rip;
    uint64_t fs_base;
    uint64_t gs_base;
    Xmm128   xmm[32];
    Xmm128   ymm_hi[32];
    Xmm128   zmm_hi2[32];
    Xmm128   zmm_hi3[32];
    uint64_t kreg[8];
    uint64_t mm[8];
    double   fpu[8];
    int      fpu_top;
    uint16_t fpu_sw;
    uint16_t fpu_cw;
    uint32_t mxcsr;
    uint8_t  cf, zf, sf, of, pf, af, df;
    int      halted;
    int      exit_code;
    void    *rt_thread_allocs;
    void    *rt_disp_l1;
    uint64_t seh_resume_rip;
    uint64_t entry_rip;
    uint8_t  skip_ret_pop;
} CPU64;

#ifdef ELF64_ARCH32
extern uint8_t *g_mem32_base;
#define RT_ADDR(a) ((uintptr_t)(g_mem32_base + (uint32_t)(a)))
#define RT_PTR(a)  ((void *)(g_mem32_base + (uint32_t)(a)))
#else
#define RT_ADDR(a) ((uintptr_t)(a))
#define RT_PTR(a)  ((void *)(uintptr_t)(a))
#endif

/* x87 FPU stack and 80-bit extended precision helpers */
static inline double *fpu_st(CPU64 *c, int i) { return &c->fpu[(c->fpu_top + i) & 7]; }
static inline void fpu_push(CPU64 *c, double v) { c->fpu_top = (c->fpu_top - 1) & 7; c->fpu[c->fpu_top] = v; }
static inline double fpu_pop(CPU64 *c) { double v = c->fpu[c->fpu_top]; c->fpu_top = (c->fpu_top + 1) & 7; return v; }

static inline double fpu_read80(uint64_t a) {
    uint64_t mant; uint16_t se;
    memcpy(&mant, (const void *)RT_ADDR(a), 8);
    memcpy(&se, (const void *)RT_ADDR(a + 8), 2);
    int sign = (se >> 15) & 1;
    int exp = se & 0x7FFF;
    if (exp == 0 && mant == 0) return sign ? -0.0 : 0.0;
    if (exp == 0x7FFF) return (mant & 0x7FFFFFFFFFFFFFFFULL) ? NAN : (sign ? -INFINITY : INFINITY);
    double v = ldexp((double)mant, exp - 16383 - 63);
    return sign ? -v : v;
}

static inline void fpu_write80(uint64_t a, double v) {
    uint64_t mant = 0; uint16_t se = 0;
    if (isnan(v)) {
        mant = 0xC000000000000000ULL; se = 0x7FFFU;
    } else {
        uint16_t sign = signbit(v) ? 0x8000U : 0U;
        if (isinf(v)) {
            mant = 0x8000000000000000ULL; se = sign | 0x7FFFU;
        } else if (v == 0.0) {
            mant = 0; se = sign;
        } else {
            int e = 0;
            double m = frexp(fabs(v), &e);
            int exp80 = e - 1 + 16383;
            if (exp80 <= 0) { mant = 0; se = sign; }
            else if (exp80 >= 0x7FFF) { mant = 0x8000000000000000ULL; se = sign | 0x7FFFU; }
            else { mant = (uint64_t)ldexp(m, 64); se = sign | (uint16_t)exp80; }
        }
    }
    memcpy((void *)RT_ADDR(a), &mant, 8);
    memcpy((void *)RT_ADDR(a + 8), &se, 2);
}

static inline void fpu_com(CPU64 *c, double a, double b) {
    c->fpu_sw &= ~0x4500U;
    if (isnan(a) || isnan(b)) c->fpu_sw |= 0x4500U;
    else if (a < b)           c->fpu_sw |= 0x0100U;
    else if (a == b)          c->fpu_sw |= 0x4000U;
}

static inline void fpu_comi(CPU64 *c, double a, double b) {
    c->of = 0; c->sf = 0; c->af = 0;
    if (isnan(a) || isnan(b)) { c->zf = 1; c->pf = 1; c->cf = 1; }
    else if (a < b)           { c->zf = 0; c->pf = 0; c->cf = 1; }
    else if (a == b)          { c->zf = 1; c->pf = 0; c->cf = 0; }
    else                      { c->zf = 0; c->pf = 0; c->cf = 0; }
}

static inline void fpu_fxam(CPU64 *c, double v) {
    c->fpu_sw &= ~0x4700U;
    if (signbit(v)) c->fpu_sw |= 0x0200U;
    if (isnan(v))        c->fpu_sw |= 0x0100U;
    else if (isinf(v))   c->fpu_sw |= 0x0500U;
    else if (v == 0.0)   c->fpu_sw |= 0x4000U;
    else                 c->fpu_sw |= 0x0400U;
}

static inline uint32_t rt_crc32c(uint32_t crc, uint64_t val, int nbytes) {
    for (int i = 0; i < nbytes; i++) {
        crc ^= (uint32_t)((val >> (i * 8)) & 0xFFU);
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0x82F63B78U & (uint32_t)(-(int32_t)(crc & 1U)));
    }
    return crc;
}

static inline float rt_f16_to_f32(uint16_t h) {
    __fp16 f16;
    memcpy(&f16, &h, 2);
    return (float)f16;
}
static inline uint16_t rt_f32_to_f16(float f) {
    __fp16 f16 = (__fp16)f;
    uint16_t h;
    memcpy(&h, &f16, 2);
    return h;
}

/* Unified 64-bit direct memory access (unaligned-safe).
 * On ARM64, x86-64 TSO requires acquire loads (LDAPR) and release stores (STLR)
 * so spinlocks, C++ std::atomic, and lock-free queues do not reorder across threads
 * or get hoisted out of spin loops. Unaligned accesses fall back to memcpy. */
#define RT_INLINE static __attribute__((always_inline)) inline

/* Stack-local ([rsp ± imm]) memory access: thread-private, no cross-thread barrier. */
RT_INLINE uint8_t  RS8(uint64_t a)  { uint8_t  v; memcpy(&v, (const void *)RT_ADDR(a), 1); return v; }
RT_INLINE uint16_t RS16(uint64_t a) { uint16_t v; memcpy(&v, (const void *)RT_ADDR(a), 2); return v; }
RT_INLINE uint32_t RS32(uint64_t a) { uint32_t v; memcpy(&v, (const void *)RT_ADDR(a), 4); return v; }
RT_INLINE uint64_t RS64(uint64_t a) { uint64_t v; memcpy(&v, (const void *)RT_ADDR(a), 8); return v; }
RT_INLINE void WS8(uint64_t a, uint8_t v)   { memcpy((void *)RT_ADDR(a), &v, 1); }
RT_INLINE void WS16(uint64_t a, uint16_t v) { memcpy((void *)RT_ADDR(a), &v, 2); }
RT_INLINE void WS32(uint64_t a, uint32_t v) { memcpy((void *)RT_ADDR(a), &v, 4); }
RT_INLINE void WS64(uint64_t a, uint64_t v) { memcpy((void *)RT_ADDR(a), &v, 8); }

#if defined(__aarch64__)
RT_INLINE uint8_t R8(uint64_t a) {
    return __atomic_load_n((const uint8_t *)RT_ADDR(a), __ATOMIC_ACQUIRE);
}
RT_INLINE uint16_t R16(uint64_t a) {
    uintptr_t p = RT_ADDR(a);
    if (__builtin_expect((p & 1U) == 0, 1))
        return __atomic_load_n((const uint16_t *)p, __ATOMIC_ACQUIRE);
    uint16_t v; memcpy(&v, (const void *)p, 2); return v;
}
RT_INLINE uint32_t R32(uint64_t a) {
    uintptr_t p = RT_ADDR(a);
    if (__builtin_expect((p & 3U) == 0, 1))
        return __atomic_load_n((const uint32_t *)p, __ATOMIC_ACQUIRE);
    uint32_t v; memcpy(&v, (const void *)p, 4); return v;
}
RT_INLINE uint64_t R64(uint64_t a) {
    uintptr_t p = RT_ADDR(a);
    if (__builtin_expect((p & 7U) == 0, 1))
        return __atomic_load_n((const uint64_t *)p, __ATOMIC_ACQUIRE);
    uint64_t v; memcpy(&v, (const void *)p, 8); return v;
}
RT_INLINE void W8(uint64_t a, uint8_t v) {
    __atomic_store_n((uint8_t *)RT_ADDR(a), v, __ATOMIC_RELEASE);
}
RT_INLINE void W16(uint64_t a, uint16_t v) {
    uintptr_t p = RT_ADDR(a);
    if (__builtin_expect((p & 1U) == 0, 1)) {
        __atomic_store_n((uint16_t *)p, v, __ATOMIC_RELEASE);
        return;
    }
    memcpy((void *)p, &v, 2);
}
RT_INLINE void W32(uint64_t a, uint32_t v) {
    uintptr_t p = RT_ADDR(a);
    if (__builtin_expect((p & 3U) == 0, 1)) {
        __atomic_store_n((uint32_t *)p, v, __ATOMIC_RELEASE);
        return;
    }
    memcpy((void *)p, &v, 4);
}
RT_INLINE void W64(uint64_t a, uint64_t v) {
    uintptr_t p = RT_ADDR(a);
    if (__builtin_expect((p & 7U) == 0, 1)) {
        __atomic_store_n((uint64_t *)p, v, __ATOMIC_RELEASE);
        return;
    }
    memcpy((void *)p, &v, 8);
}
#else
RT_INLINE uint8_t  R8(uint64_t a)  { uint8_t  v; memcpy(&v, (const void *)RT_ADDR(a), 1); return v; }
RT_INLINE uint16_t R16(uint64_t a) { uint16_t v; memcpy(&v, (const void *)RT_ADDR(a), 2); return v; }
RT_INLINE uint32_t R32(uint64_t a) { uint32_t v; memcpy(&v, (const void *)RT_ADDR(a), 4); return v; }
RT_INLINE uint64_t R64(uint64_t a) { uint64_t v; memcpy(&v, (const void *)RT_ADDR(a), 8); return v; }
RT_INLINE void W8(uint64_t a, uint8_t v)   { memcpy((void *)RT_ADDR(a), &v, 1); }
RT_INLINE void W16(uint64_t a, uint16_t v) { memcpy((void *)RT_ADDR(a), &v, 2); }
RT_INLINE void W32(uint64_t a, uint32_t v) { memcpy((void *)RT_ADDR(a), &v, 4); }
RT_INLINE void W64(uint64_t a, uint64_t v) { memcpy((void *)RT_ADDR(a), &v, 8); }
#endif
RT_INLINE Xmm128 R128(uint64_t a) { Xmm128 v; memcpy(&v, (const void *)RT_ADDR(a), 16); return v; }
RT_INLINE void W128(uint64_t a, Xmm128 v) { memcpy((void *)RT_ADDR(a), &v, 16); }

/* Sub-register writes: 32-bit zero-extends to 64-bit; 8/16-bit preserve upper bits. */
#define SET8L(r, v) ((r) = ((r) & ~0xFFULL) | (uint64_t)(uint8_t)(v))
#define SET8H(r, v) ((r) = ((r) & ~0xFF00ULL) | ((uint64_t)(uint8_t)(v) << 8))
#define SET16(r, v) ((r) = ((r) & ~0xFFFFULL) | (uint64_t)(uint16_t)(v))
#define SET32(r, v) ((r) = (uint64_t)(uint32_t)(v))
#define SET64(r, v) ((r) = (uint64_t)(v))

#define GET8L(r) ((uint8_t)((r) & 0xFFULL))
#define GET8H(r) ((uint8_t)(((r) >> 8) & 0xFFULL))
#define GET16(r) ((uint16_t)((r) & 0xFFFFULL))
#define GET32(r) ((uint32_t)((r) & 0xFFFFFFFFULL))
#define GET64(r) ((uint64_t)(r))

/* Stack helpers (thread-local stack slot: no cross-thread barrier needed). */
RT_INLINE void push64(CPU64 *c, uint64_t v) { c->rsp -= 8; memcpy((void *)RT_ADDR(c->rsp), &v, 8); }
RT_INLINE uint64_t pop64(CPU64 *c) { uint64_t v; memcpy(&v, (const void *)RT_ADDR(c->rsp), 8); c->rsp += 8; return v; }
RT_INLINE void push32(CPU64 *c, uint32_t v) { c->rsp = (uint32_t)(c->rsp - 4U); memcpy((void *)RT_ADDR(c->rsp), &v, 4); }
RT_INLINE uint32_t pop32(CPU64 *c) { uint32_t v; memcpy(&v, (const void *)RT_ADDR(c->rsp), 4); c->rsp = (uint32_t)(c->rsp + 4U); return v; }

/* System V AMD64 argument extraction (valid at shim entry, [rsp] = return addr). */
static inline uint64_t sysv_arg_i(const CPU64 *c, int idx) {
    switch (idx) {
        case 0: return c->rdi;
        case 1: return c->rsi;
        case 2: return c->rdx;
        case 3: return c->rcx;
        case 4: return c->r8;
        case 5: return c->r9;
        default: return R64(c->rsp + 8ULL + (uint64_t)(idx - 6) * 8ULL);
    }
}

static inline double sysv_arg_d(const CPU64 *c, int idx) {
    if (idx < 8) return c->xmm[idx].df[0];
    return 0.0;
}

static inline float sysv_arg_f(const CPU64 *c, int idx) {
    if (idx < 8) return c->xmm[idx].f[0];
    return 0.0f;
}

/* Parity of low 8 bits (1 if even number of 1 bits). */
static inline uint8_t calc_pf(uint64_t v) {
    uint8_t x = (uint8_t)v;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return (uint8_t)((~x) & 1);
}

/* Generic width-parameterized flag updates */
static inline uint64_t f_add(CPU64 *c, uint64_t a, uint64_t b, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask; b &= mask;
    uint64_t r = (a + b) & mask;
    c->cf = (r < a);
    c->of = (((~(a ^ b)) & (a ^ r) & sign) != 0);
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    c->af = (((a ^ b ^ r) & 0x10) != 0);
    return r;
}

static inline uint64_t f_adc(CPU64 *c, uint64_t a, uint64_t b, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    uint64_t cin = c->cf ? 1ULL : 0ULL;
    a &= mask; b &= mask;
    __uint128_t sum = (__uint128_t)a + (__uint128_t)b + (__uint128_t)cin;
    uint64_t r = (uint64_t)sum & mask;
    c->cf = (bits == 64) ? (sum > ~0ULL) : ((sum >> bits) != 0);
    c->of = (((~(a ^ b)) & (a ^ r) & sign) != 0);
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    c->af = (((a ^ b ^ r) & 0x10) != 0);
    return r;
}

static inline uint64_t f_sub(CPU64 *c, uint64_t a, uint64_t b, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask; b &= mask;
    uint64_t r = (a - b) & mask;
    c->cf = (a < b);
    c->of = ((((a ^ b) & (a ^ r)) & sign) != 0);
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    c->af = (((a ^ b ^ r) & 0x10) != 0);
    return r;
}

static inline uint64_t f_sbb(CPU64 *c, uint64_t a, uint64_t b, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    uint64_t cin = c->cf ? 1ULL : 0ULL;
    a &= mask; b &= mask;
    __uint128_t sub = (__uint128_t)b + (__uint128_t)cin;
    uint64_t r = (uint64_t)((__uint128_t)a - sub) & mask;
    c->cf = ((__uint128_t)a < sub);
    c->of = ((((a ^ b) & (a ^ r)) & sign) != 0);
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    c->af = (((a ^ b ^ r) & 0x10) != 0);
    return r;
}

static inline uint64_t f_inc(CPU64 *c, uint64_t a, int bits) {
    uint8_t old_cf = c->cf;
    uint64_t r = f_add(c, a, 1, bits);
    c->cf = old_cf;
    return r;
}

static inline uint64_t f_dec(CPU64 *c, uint64_t a, int bits) {
    uint8_t old_cf = c->cf;
    uint64_t r = f_sub(c, a, 1, bits);
    c->cf = old_cf;
    return r;
}

static inline uint64_t f_logic(CPU64 *c, uint64_t r, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    r &= mask;
    c->cf = 0;
    c->of = 0;
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    return r;
}

static inline uint64_t f_shl(CPU64 *c, uint64_t a, uint64_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask;
    cnt &= (bits == 64) ? 63U : 31U;
    if (cnt == 0) return a;
    uint64_t r = (cnt >= (uint64_t)bits) ? 0ULL : ((a << cnt) & mask);
    c->cf = (cnt <= (uint64_t)bits) ? (uint8_t)((a >> (bits - cnt)) & 1ULL) : 0;
    if (cnt == 1) c->of = (uint8_t)(((r & sign) != 0) ^ c->cf);
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    return r;
}

static inline uint64_t f_shr(CPU64 *c, uint64_t a, uint64_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask;
    cnt &= (bits == 64) ? 63U : 31U;
    if (cnt == 0) return a;
    uint64_t r = (cnt >= (uint64_t)bits) ? 0ULL : (a >> cnt);
    c->cf = (cnt <= (uint64_t)bits) ? (uint8_t)((a >> (cnt - 1)) & 1ULL) : 0;
    if (cnt == 1) c->of = (uint8_t)((a & sign) != 0);
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    return r;
}

static inline uint64_t f_sar(CPU64 *c, uint64_t a, uint64_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask;
    cnt &= (bits == 64) ? 63U : 31U;
    if (cnt == 0) return a;
    int64_t sa = (bits == 64) ? (int64_t)a : ((a & sign) ? (int64_t)(a | ~mask) : (int64_t)a);
    uint64_t r;
    if (cnt >= (uint64_t)bits) {
        r = (sa < 0) ? mask : 0ULL;
        c->cf = (sa < 0) ? 1 : 0;
    } else {
        r = (uint64_t)(sa >> cnt) & mask;
        c->cf = (uint8_t)((sa >> (cnt - 1)) & 1);
    }
    if (cnt == 1) c->of = 0;
    c->zf = (r == 0);
    c->sf = ((r & sign) != 0);
    c->pf = calc_pf(r);
    return r;
}

static inline uint64_t f_rol(CPU64 *c, uint64_t a, uint64_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask;
    cnt &= (bits == 64) ? 63U : 31U;
    if (cnt == 0) return a;
    uint64_t rc = cnt % (uint64_t)bits;
    uint64_t r = (rc == 0) ? a : (((a << rc) | (a >> ((uint64_t)bits - rc))) & mask);
    c->cf = (uint8_t)(r & 1ULL);
    if (cnt == 1) c->of = (uint8_t)(((r & sign) != 0) ^ c->cf);
    return r;
}

static inline uint64_t f_ror(CPU64 *c, uint64_t a, uint64_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask;
    cnt &= (bits == 64) ? 63U : 31U;
    if (cnt == 0) return a;
    uint64_t rc = cnt % (uint64_t)bits;
    uint64_t r = (rc == 0) ? a : (((a >> rc) | (a << ((uint64_t)bits - rc))) & mask);
    c->cf = (uint8_t)((r & sign) != 0);
    if (cnt == 1) c->of = (uint8_t)(((r & sign) != 0) ^ (((r << 1) & sign) != 0));
    return r;
}

static inline void f_ucomi_f(CPU64 *c, float a, float b) {
    c->of = 0; c->sf = 0; c->af = 0;
    if (isnan(a) || isnan(b)) { c->zf = 1; c->pf = 1; c->cf = 1; }
    else if (a > b)           { c->zf = 0; c->pf = 0; c->cf = 0; }
    else if (a < b)           { c->zf = 0; c->pf = 0; c->cf = 1; }
    else                      { c->zf = 1; c->pf = 0; c->cf = 0; }
}

static inline void f_ucomi_d(CPU64 *c, double a, double b) {
    c->of = 0; c->sf = 0; c->af = 0;
    if (isnan(a) || isnan(b)) { c->zf = 1; c->pf = 1; c->cf = 1; }
    else if (a > b)           { c->zf = 0; c->pf = 0; c->cf = 0; }
    else if (a < b)           { c->zf = 0; c->pf = 0; c->cf = 1; }
    else                      { c->zf = 1; c->pf = 0; c->cf = 0; }
}

/* SSE4.2 PCMP{I,E}STR{I,M} unified string compare helper. */
static inline void f_pcmpstr_core(CPU64 *c, Xmm128 a, Xmm128 b, uint8_t imm, int explicit_len, int is_mask) {
    int is_word = (imm & 1) != 0;
    int is_signed = (imm & 2) != 0;
    int agg = (imm >> 2) & 3;
    int pol = (imm >> 4) & 3;
    int ctrl = (imm >> 6) & 1;
    int nlanes = is_word ? 8 : 16;

    int alen = 0, blen = 0;
    if (explicit_len) {
        int64_t sa = (int64_t)(int32_t)(uint32_t)c->rax;
        int64_t sd = (int64_t)(int32_t)(uint32_t)c->rdx;
        if (sa < 0) sa = -sa;
        if (sd < 0) sd = -sd;
        alen = sa > nlanes ? nlanes : (int)sa;
        blen = sd > nlanes ? nlanes : (int)sd;
    } else {
        while (alen < nlanes && (is_word ? a.w[alen] : a.b[alen]) != 0) alen++;
        while (blen < nlanes && (is_word ? b.w[blen] : b.b[blen]) != 0) blen++;
    }

    int32_t av[16], bv[16];
    for (int i = 0; i < nlanes; i++) {
        av[i] = is_word ? (is_signed ? (int32_t)a.sw[i] : (int32_t)a.w[i])
                        : (is_signed ? (int32_t)a.sb[i] : (int32_t)a.b[i]);
        bv[i] = is_word ? (is_signed ? (int32_t)b.sw[i] : (int32_t)b.w[i])
                        : (is_signed ? (int32_t)b.sb[i] : (int32_t)b.b[i]);
    }

    uint32_t res = 0;
    if (agg == 0) { /* Equal any */
        for (int j = 0; j < blen; j++) {
            for (int i = 0; i < alen; i++) {
                if (av[i] == bv[j]) { res |= (1U << j); break; }
            }
        }
    } else if (agg == 1) { /* Ranges */
        for (int j = 0; j < blen; j++) {
            for (int i = 0; i + 1 < alen; i += 2) {
                if (bv[j] >= av[i] && bv[j] <= av[i + 1]) { res |= (1U << j); break; }
            }
        }
    } else if (agg == 2) { /* Equal each */
        for (int j = 0; j < nlanes; j++) {
            int in_a = j < alen, in_b = j < blen;
            if ((!in_a && !in_b) || (in_a && in_b && av[j] == bv[j])) res |= (1U << j);
        }
    } else { /* Equal ordered (substring match, imm=0x0c) */
        for (int j = 0; j < nlanes; j++) {
            int ok = 1;
            for (int i = 0; i < alen; i++) {
                int k = i + j;
                if (k >= nlanes) break;
                if (k >= blen || av[i] != bv[k]) { ok = 0; break; }
            }
            if (ok && (alen == 0 || j < blen)) res |= (1U << j);
        }
    }

    uint32_t full_mask = (1U << nlanes) - 1U;
    if (pol == 1) res = (~res) & full_mask;
    else if (pol == 3) {
        uint32_t valid_b = blen ? ((1U << blen) - 1U) : 0U;
        res = ((~res) & valid_b) | (res & ~valid_b);
    }

    c->cf = (res != 0);
    c->zf = (blen < nlanes);
    c->sf = (alen < nlanes);
    c->of = (uint8_t)(res & 1U);
    c->af = 0; c->pf = 0;

    if (is_mask) {
        memset(&c->xmm[0], 0, 16);
        if (!ctrl) {
            c->xmm[0].d[0] = res;
        } else if (is_word) {
            for (int i = 0; i < 8; i++) c->xmm[0].w[i] = ((res >> i) & 1U) ? 0xFFFFU : 0U;
        } else {
            for (int i = 0; i < 16; i++) c->xmm[0].b[i] = ((res >> i) & 1U) ? 0xFFU : 0U;
        }
    } else if (res == 0) {
        SET32(c->rcx, (uint32_t)nlanes);
    } else if (ctrl) {
        SET32(c->rcx, (uint32_t)(31 - __builtin_clz(res)));
    } else {
        SET32(c->rcx, (uint32_t)__builtin_ctz(res));
    }
}
static inline void f_pcmpistri(CPU64 *c, Xmm128 a, Xmm128 b, uint8_t imm) { f_pcmpstr_core(c, a, b, imm, 0, 0); }
static inline void f_pcmpistrm(CPU64 *c, Xmm128 a, Xmm128 b, uint8_t imm) { f_pcmpstr_core(c, a, b, imm, 0, 1); }
static inline void f_pcmpestri(CPU64 *c, Xmm128 a, Xmm128 b, uint8_t imm) { f_pcmpstr_core(c, a, b, imm, 1, 0); }
static inline void f_pcmpestrm(CPU64 *c, Xmm128 a, Xmm128 b, uint8_t imm) { f_pcmpstr_core(c, a, b, imm, 1, 1); }

/* BMI2 PDEP / PEXT */
static inline uint64_t f_pdep(uint64_t val, uint64_t mask) {
    uint64_t res = 0, bit = 1;
    for (uint64_t m = mask; m; m &= m - 1, bit <<= 1) {
        if (val & bit) res |= m & (0ULL - m);
    }
    return res;
}
static inline uint64_t f_pext(uint64_t val, uint64_t mask) {
    uint64_t res = 0, bit = 1;
    for (uint64_t m = mask; m; m &= m - 1, bit <<= 1) {
        if (val & (m & (0ULL - m))) res |= bit;
    }
    return res;
}

/* PCLMULQDQ: 64x64 -> 128 carry-less multiply over GF(2)[x] */
static inline Xmm128 f_pclmulqdq(Xmm128 a, Xmm128 b, uint8_t imm) {
    uint64_t x = a.q[imm & 1], y = b.q[(imm >> 4) & 1];
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 64; i++) {
        if ((y >> i) & 1ULL) {
            lo ^= (x << i);
            if (i > 0) hi ^= (x >> (64 - i));
        }
    }
    Xmm128 r; r.q[0] = lo; r.q[1] = hi;
    return r;
}

/* AES-NI portable FIPS-197 helpers */
static inline uint8_t _aes_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0)); }
static inline uint8_t _aes_gmul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) r ^= a;
        a = _aes_xtime(a);
        b >>= 1;
    }
    return r;
}
static inline const uint8_t *_aes_sbox(void) {
    static const uint8_t s[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };
    return s;
}
static inline const uint8_t *_aes_isbox(void) {
    static const uint8_t s[256] = {
        0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
        0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
        0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
        0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
        0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
        0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
        0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
        0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
        0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
        0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
        0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
        0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
        0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
        0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
        0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
        0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
    };
    return s;
}
static inline Xmm128 f_aesenc(Xmm128 st, Xmm128 rk, int last) {
    static const uint8_t sr[16] = { 0,5,10,15, 4,9,14,3, 8,13,2,7, 12,1,6,11 };
    const uint8_t *sb = _aes_sbox();
    Xmm128 t, r;
    for (int i = 0; i < 16; i++) t.b[i] = sb[st.b[sr[i]]];
    if (last) {
        r.q[0] = t.q[0] ^ rk.q[0]; r.q[1] = t.q[1] ^ rk.q[1];
        return r;
    }
    for (int c = 0; c < 4; c++) {
        uint8_t s0 = t.b[4*c+0], s1 = t.b[4*c+1], s2 = t.b[4*c+2], s3 = t.b[4*c+3];
        uint8_t x = s0 ^ s1 ^ s2 ^ s3;
        r.b[4*c+0] = s0 ^ x ^ _aes_xtime(s0 ^ s1);
        r.b[4*c+1] = s1 ^ x ^ _aes_xtime(s1 ^ s2);
        r.b[4*c+2] = s2 ^ x ^ _aes_xtime(s2 ^ s3);
        r.b[4*c+3] = s3 ^ x ^ _aes_xtime(s3 ^ s0);
    }
    r.q[0] ^= rk.q[0]; r.q[1] ^= rk.q[1];
    return r;
}
static inline Xmm128 f_aesimc(Xmm128 st) {
    Xmm128 r;
    for (int c = 0; c < 4; c++) {
        uint8_t s0 = st.b[4*c+0], s1 = st.b[4*c+1], s2 = st.b[4*c+2], s3 = st.b[4*c+3];
        r.b[4*c+0] = _aes_gmul(s0,14) ^ _aes_gmul(s1,11) ^ _aes_gmul(s2,13) ^ _aes_gmul(s3,9);
        r.b[4*c+1] = _aes_gmul(s0,9)  ^ _aes_gmul(s1,14) ^ _aes_gmul(s2,11) ^ _aes_gmul(s3,13);
        r.b[4*c+2] = _aes_gmul(s0,13) ^ _aes_gmul(s1,9)  ^ _aes_gmul(s2,14) ^ _aes_gmul(s3,11);
        r.b[4*c+3] = _aes_gmul(s0,11) ^ _aes_gmul(s1,13) ^ _aes_gmul(s2,9)  ^ _aes_gmul(s3,14);
    }
    return r;
}
static inline Xmm128 f_aesdec(Xmm128 st, Xmm128 rk, int last) {
    static const uint8_t isr[16] = { 0,13,10,7, 4,1,14,11, 8,5,2,15, 12,9,6,3 };
    const uint8_t *isb = _aes_isbox();
    Xmm128 t;
    for (int i = 0; i < 16; i++) t.b[i] = isb[st.b[isr[i]]];
    Xmm128 r = last ? t : f_aesimc(t);
    r.q[0] ^= rk.q[0]; r.q[1] ^= rk.q[1];
    return r;
}
static inline Xmm128 f_aeskeygenassist(Xmm128 src, uint8_t rcon) {
    const uint8_t *sb = _aes_sbox();
    uint32_t x1 = src.d[1], x3 = src.d[3];
    uint32_t s1 = ((uint32_t)sb[x1 & 0xFF]) | ((uint32_t)sb[(x1 >> 8) & 0xFF] << 8)
                | ((uint32_t)sb[(x1 >> 16) & 0xFF] << 16) | ((uint32_t)sb[x1 >> 24] << 24);
    uint32_t s3 = ((uint32_t)sb[x3 & 0xFF]) | ((uint32_t)sb[(x3 >> 8) & 0xFF] << 8)
                | ((uint32_t)sb[(x3 >> 16) & 0xFF] << 16) | ((uint32_t)sb[x3 >> 24] << 24);
    Xmm128 r;
    r.d[0] = s1;
    r.d[1] = ((s1 >> 8) | (s1 << 24)) ^ (uint32_t)rcon;
    r.d[2] = s3;
    r.d[3] = ((s3 >> 8) | (s3 << 24)) ^ (uint32_t)rcon;
    return r;
}

/* SHA-NI helpers (SHA-1 & SHA-256) */
static inline uint32_t _sha_rol32(uint32_t v, unsigned n) { return (v << n) | (v >> (32U - n)); }
static inline uint32_t _sha_ror32(uint32_t v, unsigned n) { return (v >> n) | (v << (32U - n)); }
static inline Xmm128 f_sha1rnds4(Xmm128 a, Xmm128 b, uint8_t imm) {
    static const uint32_t K[4] = { 0x5A827999U, 0x6ED9EBA1U, 0x8F1BBCDCU, 0xCA62C1D6U };
    uint32_t A = a.d[3], B = a.d[2], C = a.d[1], D = a.d[0];
    uint32_t k = K[imm & 3];
    uint32_t w[4] = { b.d[3], b.d[2], b.d[1], b.d[0] };
    for (int i = 0; i < 4; i++) {
        uint32_t f;
        switch (imm & 3) {
            case 0: f = (B & C) ^ (~B & D); break;
            case 2: f = (B & C) ^ (B & D) ^ (C & D); break;
            default: f = B ^ C ^ D; break;
        }
        uint32_t t = _sha_rol32(A, 5) + f + k + w[i];
        D = C; C = _sha_rol32(B, 30); B = A; A = t;
    }
    Xmm128 r; r.d[3] = A; r.d[2] = B; r.d[1] = C; r.d[0] = D;
    return r;
}
static inline Xmm128 f_sha1nexte(Xmm128 a, Xmm128 b) {
    Xmm128 r = b;
    r.d[3] += _sha_rol32(a.d[3], 30);
    return r;
}
static inline Xmm128 f_sha1msg1(Xmm128 a, Xmm128 b) {
    Xmm128 r;
    r.d[3] = a.d[3] ^ a.d[1];
    r.d[2] = a.d[2] ^ a.d[0];
    r.d[1] = a.d[1] ^ b.d[3];
    r.d[0] = a.d[0] ^ b.d[2];
    return r;
}
static inline Xmm128 f_sha1msg2(Xmm128 a, Xmm128 b) {
    Xmm128 r;
    r.d[3] = _sha_rol32(a.d[3] ^ b.d[2], 1);
    r.d[2] = _sha_rol32(a.d[2] ^ b.d[1], 1);
    r.d[1] = _sha_rol32(a.d[1] ^ b.d[0], 1);
    r.d[0] = _sha_rol32(a.d[0] ^ r.d[3], 1);
    return r;
}
static inline Xmm128 f_sha256rnds2(Xmm128 cdgh, Xmm128 abef, Xmm128 wk) {
    uint32_t A = abef.d[3], B = abef.d[2], E = abef.d[1], F = abef.d[0];
    uint32_t C = cdgh.d[3], D = cdgh.d[2], G = cdgh.d[1], H = cdgh.d[0];
    for (int i = 0; i < 2; i++) {
        uint32_t ch = (E & F) ^ (~E & G);
        uint32_t maj = (A & B) ^ (A & C) ^ (B & C);
        uint32_t s1 = _sha_ror32(E, 6) ^ _sha_ror32(E, 11) ^ _sha_ror32(E, 25);
        uint32_t s0 = _sha_ror32(A, 2) ^ _sha_ror32(A, 13) ^ _sha_ror32(A, 22);
        uint32_t t1 = H + s1 + ch + wk.d[i];
        uint32_t t2 = s0 + maj;
        H = G; G = F; F = E; E = D + t1;
        D = C; C = B; B = A; A = t1 + t2;
    }
    Xmm128 r; r.d[3] = A; r.d[2] = B; r.d[1] = E; r.d[0] = F;
    return r;
}
static inline Xmm128 f_sha256msg1(Xmm128 a, Xmm128 b) {
    uint32_t w[5] = { a.d[0], a.d[1], a.d[2], a.d[3], b.d[0] };
    Xmm128 r;
    for (int i = 0; i < 4; i++) {
        uint32_t x = w[i + 1];
        uint32_t s0 = _sha_ror32(x, 7) ^ _sha_ror32(x, 18) ^ (x >> 3);
        r.d[i] = w[i] + s0;
    }
    return r;
}
static inline Xmm128 f_sha256msg2(Xmm128 a, Xmm128 b) {
    Xmm128 r;
    uint32_t s1_0 = _sha_ror32(b.d[2], 17) ^ _sha_ror32(b.d[2], 19) ^ (b.d[2] >> 10);
    r.d[0] = a.d[0] + s1_0;
    uint32_t s1_1 = _sha_ror32(b.d[3], 17) ^ _sha_ror32(b.d[3], 19) ^ (b.d[3] >> 10);
    r.d[1] = a.d[1] + s1_1;
    uint32_t s1_2 = _sha_ror32(r.d[0], 17) ^ _sha_ror32(r.d[0], 19) ^ (r.d[0] >> 10);
    r.d[2] = a.d[2] + s1_2;
    uint32_t s1_3 = _sha_ror32(r.d[1], 17) ^ _sha_ror32(r.d[1], 19) ^ (r.d[1] >> 10);
    r.d[3] = a.d[3] + s1_3;
    return r;
}

/* x86 FP->int conversion helpers returning the integer indefinite value on NaN/Inf/out-of-range. */
static inline int32_t f_cvtt_i32(double v) {
    if (!(v >= -2147483648.0 && v < 2147483648.0)) return (int32_t)0x80000000U;
    return (int32_t)v;
}
static inline int32_t f_cvt_i32(double v) {
    double r = rint(v);
    if (!(r >= -2147483648.0 && r < 2147483648.0)) return (int32_t)0x80000000U;
    return (int32_t)r;
}
static inline int64_t f_cvtt_i64(double v) {
    if (!(v >= -9223372036854775808.0 && v < 9223372036854775808.0)) return (int64_t)0x8000000000000000ULL;
    return (int64_t)v;
}
static inline int64_t f_cvt_i64(double v) {
    double r = rint(v);
    if (!(r >= -9223372036854775808.0 && r < 9223372036854775808.0)) return (int64_t)0x8000000000000000ULL;
    return (int64_t)r;
}

#endif /* ELF64_RECOMP_CPU64_H */
