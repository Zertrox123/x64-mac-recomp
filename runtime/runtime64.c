#include <stdatomic.h>
#include "runtime64.h"

#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef ELF64_ARCH32
#define RT_DYN_THUNK_BASE  0x70780000ULL
#define RT_DYN_THUNK_END   0x70800000ULL
uint8_t *g_mem32_base = NULL;
#else
#define RT_DYN_THUNK_BASE  0x7078000000ULL
#define RT_DYN_THUNK_END   0x7080000000ULL
#endif
#define RT_RETURN_SENTINEL 0xDEADBEEFCAFEBABEULL
#define RT_STACK_CANARY    0x00A1B2C3D4E5F600ULL /* low byte 0 like glibc canary */

/* Canonical Application Support directory, falling back to legacy elf64-recomp if present. */
void rt_app_support_dir(const char *home, char *buf, size_t cap) {
    if (!buf || cap == 0) return;
    if (!home || !*home) home = "/tmp";
    snprintf(buf, cap, "%s/Library/Application Support/x64-mac-recomp", home);
    struct stat st;
    if (stat(buf, &st) == 0 && S_ISDIR(st.st_mode)) return;
    char legacy[1024];
    int n = snprintf(legacy, sizeof(legacy), "%s/Library/Application Support/elf64-recomp", home);
    if (n > 0 && (size_t)n < sizeof(legacy) && stat(legacy, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(buf, cap, "%s", legacy);
    }
}

_Thread_local CPU64 *g_tls_cpu = NULL;
int    g_rt_argc = 0;
char **g_rt_argv = NULL;
char **g_rt_envp = NULL;

typedef enum {
    SLOT_EMPTY = 0,
    SLOT_LIFTED = 1,
    SLOT_SHIM = 2,
    SLOT_UNRESOLVED = 3,
} SlotKind;

typedef struct {
    uint64_t    addr;
    SlotKind    kind;
    RTLiftedFn  lifted;
    RTShimFn    shim;
    void       *userdata;
    const char *name;
} DispatchSlot;

typedef struct {
    const char *name;
    RTShimFn    fn;
    void       *userdata;
} ShimEntry;

static DispatchSlot   *g_disp_table = NULL;
static size_t          g_disp_mask = 0;
static size_t          g_disp_used = 0;

typedef struct {
    RTShimFn fn;
    void    *userdata;
    uint64_t addr;
} DynThunkEntry;
static DynThunkEntry  *g_dyn_thunks = NULL;
static size_t          g_dyn_thunk_count = 0;
static size_t          g_dyn_thunk_cap = 0;

static ShimEntry      *g_shims = NULL;
static size_t          g_shim_count = 0;
static size_t          g_shim_cap = 0;

static pthread_mutex_t g_rt_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t        g_next_dyn_thunk = RT_DYN_THUNK_BASE;

typedef struct {
    uint64_t   lo;
    uint64_t   hi;
    RTLiftedFn fn;
} IndSpan;
static IndSpan *g_ind_spans = NULL;
static size_t   g_ind_span_count = 0;

static inline uint64_t hash_addr(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static void disp_init(size_t min_entries) {
    size_t cap = 1024;
    while (cap < min_entries * 2) cap <<= 1;
    g_disp_table = (DispatchSlot *)calloc(cap, sizeof(DispatchSlot));
    if (!g_disp_table) {
        fprintf(stderr, "x64-mac-recomp: OOM allocating dispatch table (%zu)\n", cap);
        abort();
    }
    g_disp_mask = cap - 1;
}

static void disp_insert(uint64_t addr, SlotKind kind, RTLiftedFn lifted,
                        RTShimFn shim, void *userdata, const char *name) {
    size_t idx = (size_t)(hash_addr(addr) & g_disp_mask);
    for (size_t probe = 0; probe <= g_disp_mask; probe++) {
        DispatchSlot *s = &g_disp_table[(idx + probe) & g_disp_mask];
        if (s->kind == SLOT_EMPTY || s->addr == addr) {
            int was_empty = (s->kind == SLOT_EMPTY);
            s->addr = addr;
            s->lifted = lifted;
            s->shim = shim;
            s->userdata = userdata;
            s->name = name;
            if (was_empty) g_disp_used++;
            /* Release store so concurrent readers see fully initialized slot. */
            __atomic_store_n(&s->kind, kind, __ATOMIC_RELEASE);
            return;
        }
    }
    fprintf(stderr, "x64-mac-recomp: dispatch table full!\n");
    abort();
}

#define DISP_L1_SIZE 4096U
#define DISP_L1_MASK (DISP_L1_SIZE - 1U)
typedef struct {
    uint64_t            addr;
    const DispatchSlot *slot;
} DispL1Ent;

static inline const DispatchSlot *disp_lookup(uint64_t addr) {
    size_t idx = (size_t)(hash_addr(addr) & g_disp_mask);
    for (size_t probe = 0; probe <= g_disp_mask; probe++) {
        const DispatchSlot *s = &g_disp_table[(idx + probe) & g_disp_mask];
        SlotKind k = __atomic_load_n(&s->kind, __ATOMIC_ACQUIRE);
        if (k == SLOT_EMPTY) return NULL;
        if (s->addr == addr) return s;
    }
    return NULL;
}

static inline const DispatchSlot *disp_lookup_cpu(CPU64 *c, uint64_t addr) {
    DispL1Ent *l1 = (DispL1Ent *)c->rt_disp_l1;
    if (__builtin_expect(l1 != NULL, 1)) {
        uint32_t l1_idx = (uint32_t)((addr >> 4) ^ (addr >> 16)) & DISP_L1_MASK;
        if (__builtin_expect(l1[l1_idx].addr == addr && l1[l1_idx].slot != NULL, 1)) {
            return l1[l1_idx].slot;
        }
        const DispatchSlot *s = disp_lookup(addr);
        if (s) {
            l1[l1_idx].addr = addr;
            l1[l1_idx].slot = s;
        }
        return s;
    }
    return disp_lookup(addr);
}

void rt_register_shim(const char *name, RTShimFn fn, void *userdata) {
    pthread_mutex_lock(&g_rt_mu);
    for (size_t i = 0; i < g_shim_count; i++) {
        if (strcmp(g_shims[i].name, name) == 0) {
            g_shims[i].fn = fn;
            g_shims[i].userdata = userdata;
            pthread_mutex_unlock(&g_rt_mu);
            return;
        }
    }
    if (g_shim_count == g_shim_cap) {
        size_t ncap = g_shim_cap ? g_shim_cap * 2 : 256;
        ShimEntry *ns = (ShimEntry *)realloc(g_shims, ncap * sizeof(ShimEntry));
        if (!ns) abort();
        g_shims = ns;
        g_shim_cap = ncap;
    }
    g_shims[g_shim_count].name = name;
    g_shims[g_shim_count].fn = fn;
    g_shims[g_shim_count].userdata = userdata;
    g_shim_count++;
    pthread_mutex_unlock(&g_rt_mu);
}

RTShimFn rt_find_shim(const char *name, void **out_userdata) {
    /* Strip optional glibc version suffix (e.g., sym@GLIBC_2.2.5) on ELF and stdcall @N on PE32;
     * MSVC C++ mangled Win64 symbols legitimately contain '@'. */
    const char *at = g_rt_is_win64 ? NULL : strchr(name, '@');
    size_t nlen = at ? (size_t)(at - name) : strlen(name);
    for (size_t i = 0; i < g_shim_count; i++) {
        if (strlen(g_shims[i].name) == nlen && memcmp(g_shims[i].name, name, nlen) == 0) {
            if (out_userdata) *out_userdata = g_shims[i].userdata;
            return g_shims[i].fn;
        }
    }
#ifndef ELF64_ARCH32
    if (g_rt_is_win64) {
        extern RTShimFn win32_eos_find_shim(const char *name, void **out_userdata);
        RTShimFn eos_fn = win32_eos_find_shim(name, out_userdata);
        if (eos_fn) return eos_fn;
        extern RTShimFn mono_bridge_find_shim(const char *name, void **out_userdata);
        RTShimFn mono_fn = mono_bridge_find_shim(name, out_userdata);
        if (mono_fn) return mono_fn;
    }
#endif
#ifdef ELF64_ARCH32
    /* Mach-O i386 and PE32 stdcall imports often carry a leading '_'. */
    if (nlen > 1 && name[0] == '_') {
        const char *alt = name + 1;
        size_t alen = nlen - 1;
        for (size_t i = 0; i < g_shim_count; i++) {
            if (strlen(g_shims[i].name) == alen && memcmp(g_shims[i].name, alt, alen) == 0) {
                if (out_userdata) *out_userdata = g_shims[i].userdata;
                return g_shims[i].fn;
            }
        }
    }
#endif
    return NULL;
}

uint64_t rt_alloc_dynamic_thunk(const char *name, RTShimFn fn, void *userdata) {
    pthread_mutex_lock(&g_rt_mu);
    for (size_t i = 0; i < g_dyn_thunk_count; i++) {
        if (g_dyn_thunks[i].fn == fn && g_dyn_thunks[i].userdata == userdata) {
            uint64_t existing = g_dyn_thunks[i].addr;
            pthread_mutex_unlock(&g_rt_mu);
            return existing;
        }
    }
    if (!g_disp_table || g_disp_used >= g_disp_mask || g_next_dyn_thunk > RT_DYN_THUNK_END - 8ULL) {
        pthread_mutex_unlock(&g_rt_mu);
        fprintf(stderr, "x64-mac-recomp: dynamic thunk pool exhausted\n");
        return 0;
    }
    uint64_t addr = g_next_dyn_thunk;
    g_next_dyn_thunk += 8;
    disp_insert(addr, SLOT_SHIM, NULL, fn, userdata, name);
    if (g_dyn_thunk_count == g_dyn_thunk_cap) {
        size_t ncap = g_dyn_thunk_cap ? g_dyn_thunk_cap * 2 : 128;
        DynThunkEntry *nt = (DynThunkEntry *)realloc(g_dyn_thunks, ncap * sizeof(DynThunkEntry));
        if (nt) { g_dyn_thunks = nt; g_dyn_thunk_cap = ncap; }
    }
    if (g_dyn_thunk_count < g_dyn_thunk_cap) {
        g_dyn_thunks[g_dyn_thunk_count++] = (DynThunkEntry){ fn, userdata, addr };
    }
    pthread_mutex_unlock(&g_rt_mu);
    return addr;
}

int rt_is_lifted_code(uint64_t addr) {
    if (!addr || !g_disp_table) return 0;
    const DispatchSlot *s = disp_lookup(addr);
    return (s && s->kind == SLOT_LIFTED) ? 1 : 0;
}

typedef struct {
    uint64_t    jmpbuf_va;
    sigjmp_buf *jb;
    uint64_t    rbx, rsp, rbp, rsi, rdi, r12, r13, r14, r15;
    uint32_t    mxcsr;
    int         seh_cnt; /* guest functions with a handler active at the setjmp */
    Xmm128      xmm[10]; /* xmm6..xmm15 */
} RTJmpSlot;

typedef struct {
    uint64_t    fn_addr;
    uint64_t    rsp_entry;
    sigjmp_buf *jb;
} RTSehFrame;
#define RT_MAX_SEH 256
static _Thread_local RTSehFrame tls_seh[RT_MAX_SEH];
static _Thread_local int        tls_seh_cnt = 0;

#define RT_MAX_JMPS 64
static __thread RTJmpSlot tls_jmps[RT_MAX_JMPS];
static __thread int       tls_jmp_cnt = 0;

void rt_setjmp_save(uint64_t jmpbuf_va, sigjmp_buf *jb, const CPU64 *c) {
    int slot = -1;
    for (int i = tls_jmp_cnt - 1; i >= 0; i--) {
        if (tls_jmps[i].jmpbuf_va == jmpbuf_va) { slot = i; break; }
    }
    if (slot < 0) {
        if (tls_jmp_cnt < RT_MAX_JMPS) slot = tls_jmp_cnt++;
        else { memmove(&tls_jmps[0], &tls_jmps[1], (RT_MAX_JMPS - 1) * sizeof(RTJmpSlot)); slot = RT_MAX_JMPS - 1; }
    }
    RTJmpSlot *s = &tls_jmps[slot];
    s->jmpbuf_va = jmpbuf_va;
    s->jb = jb;
    s->rbx = c->rbx; s->rsp = c->rsp; s->rbp = c->rbp;
    s->rsi = c->rsi; s->rdi = c->rdi;
    s->r12 = c->r12; s->r13 = c->r13; s->r14 = c->r14; s->r15 = c->r15;
    s->mxcsr = c->mxcsr;
    s->seh_cnt = tls_seh_cnt;
    for (int k = 0; k < 10; k++) s->xmm[k] = c->xmm[6 + k];
}

int rt_longjmp_unwind(CPU64 *c, uint64_t jmpbuf_va, uint64_t val) {
    for (int i = tls_jmp_cnt - 1; i >= 0; i--) {
        if (tls_jmps[i].jmpbuf_va == jmpbuf_va && tls_jmps[i].jb) {
            RTJmpSlot s = tls_jmps[i];
            c->rbx = s.rbx; c->rsp = s.rsp; c->rbp = s.rbp;
            c->rsi = s.rsi; c->rdi = s.rdi;
            c->r12 = s.r12; c->r13 = s.r13; c->r14 = s.r14; c->r15 = s.r15;
            c->mxcsr = s.mxcsr;
            if (s.seh_cnt < tls_seh_cnt) tls_seh_cnt = s.seh_cnt; /* the frames jumped over are gone */
            for (int k = 0; k < 10; k++) c->xmm[6 + k] = s.xmm[k];
            siglongjmp(*s.jb, val ? (int)val : 1);
        }
    }
    return 0;
}


int rt_seh_push(uint64_t fn_addr, uint64_t rsp_entry, sigjmp_buf *jb) {
    if (tls_seh_cnt >= RT_MAX_SEH) return -1;
    int slot = tls_seh_cnt++;
    tls_seh[slot].fn_addr = fn_addr;
    tls_seh[slot].rsp_entry = rsp_entry;
    tls_seh[slot].jb = jb;
    return slot;
}

void rt_seh_pop(int slot) {
    if (slot >= 0 && slot < tls_seh_cnt) tls_seh_cnt = slot;
}

int rt_seh_resume(CPU64 *c, uint64_t fn_addr, uint64_t target_frame, uint64_t target_ip) {
    int best = -1;
    for (int i = tls_seh_cnt - 1; i >= 0; i--) {
        if (tls_seh[i].fn_addr == fn_addr && tls_seh[i].jb) {
            best = i;
            /* Match exact frame activation when recursive: establisher frame <= rsp_entry */
            if (!target_frame || (tls_seh[i].rsp_entry >= target_frame && tls_seh[i].rsp_entry - target_frame < 0x100000ULL)) {
                break;
            }
        }
    }
    if (best < 0) return 0;
    tls_seh_cnt = best + 1;
    c->seh_resume_rip = target_ip;
    siglongjmp(*tls_seh[best].jb, 1);
}

uint64_t rt_lookup_export(const char *name) {
    for (size_t i = 0; i < g_rt_export_count; i++) {
        if (strcmp(g_rt_exports[i].name, name) == 0) {
            return g_rt_exports[i].addr;
        }
    }
    return 0;
}

uint64_t rt_lookup_export_in_module(uint64_t mod_base, const char *name) {
    if (!mod_base || !name) return 0;
    for (size_t i = 0; i < g_rt_export_count; i++) {
        if (g_rt_exports[i].mod_base == mod_base && strcmp(g_rt_exports[i].name, name) == 0) {
            return g_rt_exports[i].addr;
        }
    }
    return 0;
}

uint64_t rt_find_module_base(const char *name) {
    if (!name || !*name) {
        return g_rt_module_count > 0 ? g_rt_modules[0].map_addr : 0;
    }
    /* Match by basename so "bin\\win64\\launcher.dll" matches "launcher.dll". */
    const char *base = name;
    for (const char *p = name; *p; p++) {
        if (*p == '/' || *p == '\\') base = p + 1;
    }
    for (size_t i = 0; i < g_rt_module_count; i++) {
        if (strcasecmp(g_rt_modules[i].name, base) == 0) {
            return g_rt_modules[i].map_addr;
        }
        size_t nlen = strlen(base);
        if (strncasecmp(g_rt_modules[i].name, base, nlen) == 0 &&
            strcasecmp(g_rt_modules[i].name + nlen, ".dll") == 0) {
            return g_rt_modules[i].map_addr;
        }
    }
    return 0;
}

static void *map_exact_rw(uint64_t addr, size_t size, const char *label) {
    size_t aligned = (size + 0x3FFFULL) & ~0x3FFFULL;
    if (aligned == 0) aligned = 0x4000;
#ifdef ELF64_ARCH32
    uint32_t a32 = (uint32_t)addr;
    uint32_t page_a32 = a32 & ~0x3FFFU;
    size_t map_len = ((a32 - page_a32) + aligned + 0x3FFFU) & ~0x3FFFULL;
    if (!g_mem32_base) {
        fprintf(stderr, "x64-mac-recomp: 32-bit arena not initialized\n");
        abort();
    }
    if (mprotect(g_mem32_base + page_a32, map_len, PROT_READ | PROT_WRITE) != 0) {
        fprintf(stderr, "x64-mac-recomp: mprotect32(%s @ 0x%x, 0x%zx) failed: %s\n",
                label, page_a32, map_len, strerror(errno));
        abort();
    }
    return g_mem32_base + a32;
#else
    void *p = mmap((void *)(uintptr_t)addr, aligned,
                   PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) {
        fprintf(stderr, "x64-mac-recomp: mmap(%s @ 0x%llx, 0x%zx) failed: %s\n",
                label, (unsigned long long)addr, aligned, strerror(errno));
        abort();
    }
    if ((uint64_t)(uintptr_t)p != addr) {
        fprintf(stderr, "x64-mac-recomp: mmap(%s) wanted 0x%llx, got 0x%llx\n",
                label, (unsigned long long)addr, (unsigned long long)(uintptr_t)p);
        abort();
    }
    return p;
#endif
}

static void load_module_images(void) {
    for (size_t i = 0; i < g_rt_module_count; i++) {
        const RTModuleSpec *m = &g_rt_modules[i];
        void *mem = map_exact_rw(m->map_addr, (size_t)m->mem_size, m->name);
        const char *img_dir = getenv("ELF64_IMG_DIR");
        const char *base = strrchr(m->image_path, '/');
        base = base ? base + 1 : m->image_path;
        char alt_path[1024];
        const char *open_path = m->image_path;
        if (img_dir && *img_dir) {
            snprintf(alt_path, sizeof(alt_path), "%s/%s", img_dir, base);
            open_path = alt_path;
        }
        int fd = open(open_path, O_RDONLY);
        if (fd < 0 && open_path != m->image_path) fd = open(m->image_path, O_RDONLY);
        if (fd < 0) {
            Dl_info dli;
            if (dladdr((const void *)&load_module_images, &dli) && dli.dli_fname) {
                const char *slash = strrchr(dli.dli_fname, '/');
                if (slash) {
                    int dir_len = (int)(slash - dli.dli_fname);
                    snprintf(alt_path, sizeof(alt_path), "%.*s/../Resources/%s", dir_len, dli.dli_fname, base);
                    fd = open(alt_path, O_RDONLY);
                }
            }
        }
        if (fd < 0) {
            fprintf(stderr, "x64-mac-recomp: cannot open %s: %s\n",
                    open_path, strerror(errno));
            abort();
        }
        size_t remaining = (size_t)m->mem_size;
        uint8_t *dst = (uint8_t *)mem;
        while (remaining > 0) {
            ssize_t n = read(fd, dst, remaining);
            if (n <= 0) {
                fprintf(stderr, "x64-mac-recomp: short read on %s\n", m->image_path);
                abort();
            }
            dst += n;
            remaining -= (size_t)n;
        }
        close(fd);
    }

    for (size_t i = 0; i < g_rt_copy_reloc_count; i++) {
        const RTCopyReloc *cr = &g_rt_copy_relocs[i];
        if (cr->size > 0 && cr->src && cr->dst) {
            memcpy((void *)(uintptr_t)cr->dst, (const void *)(uintptr_t)cr->src, (size_t)cr->size);
        }
    }
}

#ifndef ELF64_ARCH32
static void init_data_imports(char **argv, char **envp) {
    if (g_rt_data_import_count == 0) return;
    size_t dimp_sz = (g_rt_data_import_count * sizeof(uint64_t) + 0x3FFFULL) & ~0x3FFFULL;
    if (dimp_sz < 0x4000) dimp_sz = 0x4000;
    map_exact_rw(g_rt_data_import_base, dimp_sz, "data_imports");
    for (size_t i = 0; i < g_rt_data_import_count; i++) {
        const char *name = g_rt_data_imports[i].name;
        uint64_t addr = g_rt_data_imports[i].addr;
        uint64_t val = 0;
        if (strcmp(name, "stdin") == 0 || strcmp(name, "__stdinp") == 0) val = (uint64_t)(uintptr_t)stdin;
        else if (strcmp(name, "stdout") == 0 || strcmp(name, "__stdoutp") == 0) val = (uint64_t)(uintptr_t)stdout;
        else if (strcmp(name, "stderr") == 0 || strcmp(name, "__stderrp") == 0) val = (uint64_t)(uintptr_t)stderr;
        else if (strcmp(name, "__stack_chk_guard") == 0) val = 0x595E9FBD94FDA766ULL;
        else if (strcmp(name, "environ") == 0 || strcmp(name, "__environ") == 0 ||
                 strcmp(name, "_environ") == 0) val = (uint64_t)(uintptr_t)envp;
        else if (strcmp(name, "__progname") == 0 || strcmp(name, "__progname_full") == 0)
            val = (uint64_t)(uintptr_t)(argv && argv[0] ? argv[0] : "guest");
        W64(addr, val);
    }
}
#endif

/* Guest stacks, so VirtualQuery can describe them. Lock-free: a garbage collector looks them up
 * while every other thread is suspended. */
#define GUEST_STACK_MAX 4096
static struct { _Atomic uint64_t lo; _Atomic uint64_t size; } g_guest_stacks[GUEST_STACK_MAX];
static void guest_stack_add(uint64_t lo, uint64_t size) {
    for (size_t i = 0; i < GUEST_STACK_MAX; i++) {
        uint64_t none = 0;
        if (atomic_compare_exchange_strong(&g_guest_stacks[i].lo, &none, lo)) {
            atomic_store(&g_guest_stacks[i].size, size);
            return;
        }
    }
}
/* Stacks that recently went away, to name them when something still reads one. */
static struct { uint64_t lo, size; } g_dead_stacks[64];
static _Atomic uint32_t g_dead_stack_n;
static void guest_stack_remove(uint64_t lo) {
    uint32_t dead = atomic_fetch_add(&g_dead_stack_n, 1) % 64U;
    uint64_t dead_size = 0;
    if (rt_find_guest_stack(lo, &g_dead_stacks[dead].lo, &dead_size)) g_dead_stacks[dead].size = dead_size - lo;
    for (size_t i = 0; lo && i < GUEST_STACK_MAX; i++) {
        if (atomic_load(&g_guest_stacks[i].lo) != lo) continue;
        atomic_store(&g_guest_stacks[i].size, 0);
        atomic_store(&g_guest_stacks[i].lo, 0);
        return;
    }
}
int rt_find_guest_stack(uint64_t addr, uint64_t *lo, uint64_t *hi) {
    for (size_t i = 0; i < GUEST_STACK_MAX; i++) {
        uint64_t b = atomic_load(&g_guest_stacks[i].lo), n = atomic_load(&g_guest_stacks[i].size);
        if (b && addr >= b && addr - b < n) { *lo = b; *hi = b + n; return 1; }
    }
    return 0;
}

typedef struct {
    void     *stack_base;
    size_t    stack_size;
    void     *tls_mem;
    void     *teb;
    void     *peb;
    void     *pparams;
    uint64_t *tls_arr;
    size_t    tls_arr_len;
} RTThreadAllocs;

void rt_init_thread_cpu(CPU64 *c, size_t stack_size) {
    memset(c, 0, sizeof(*c));
    c->mxcsr = 0x1F80;

    if (stack_size == 0) stack_size = 8 * 1024 * 1024;
#ifdef ELF64_ARCH32
    uint32_t stk_lo32 = 0x7E800000U;
    size_t stk_sz32 = (stack_size > 0x00800000U) ? 0x00800000U : stack_size;
    map_exact_rw(stk_lo32, stk_sz32, "stack32");
    c->rsp = (uint64_t)((stk_lo32 + (uint32_t)stk_sz32 - 64U) & ~15U);
    uint32_t teb32 = 0x7FF00000U;
    uint32_t peb32 = 0x7FF04000U;
    map_exact_rw(teb32, 0x8000U, "teb32");
    W32(teb32 + 0x00, 0xFFFFFFFFU);        /* SEH ExceptionList = END */
    W32(teb32 + 0x04, stk_lo32 + (uint32_t)stk_sz32); /* StackBase */
    W32(teb32 + 0x08, stk_lo32);           /* StackLimit */
    W32(teb32 + 0x18, teb32);              /* NT_TIB.Self (fs:[0x18]) */
    W32(teb32 + 0x30, peb32);              /* TEB.PEB (fs:[0x30]) */
    W32(peb32 + 0x08, g_rt_module_count > 0 ? (uint32_t)g_rt_modules[0].map_addr : 0U);
    c->fs_base = teb32;
    c->gs_base = teb32;
    c->rt_disp_l1 = calloc(DISP_L1_SIZE, sizeof(DispL1Ent));
    g_tls_cpu = c;
    return;
#endif
    void *stk = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON, -1, 0);
    if (stk == MAP_FAILED) abort();
    /* Leave 64 bytes of headroom and keep 16-byte alignment. */
    c->rsp = ((uint64_t)(uintptr_t)stk + stack_size - 64ULL) & ~15ULL;

    RTThreadAllocs *ta = (RTThreadAllocs *)calloc(1, sizeof(RTThreadAllocs));
    if (!ta) abort();
    ta->stack_base = stk;
    ta->stack_size = stack_size;
    guest_stack_add((uint64_t)(uintptr_t)stk, stack_size);

    /* Allocate Variant II TLS block: [static_tls_bytes][TCB (>= 0x100 bytes)]. */
    size_t tls_sz = (size_t)((g_rt_total_tls_size + 63ULL) & ~63ULL);
    size_t tcb_sz = 0x200;
    uint8_t *tls_mem = (uint8_t *)calloc(1, tls_sz + tcb_sz);
    if (!tls_mem) abort();
    ta->tls_mem = tls_mem;
    uint8_t *tcb = tls_mem + tls_sz;

    if (!g_rt_is_win64) {
        for (size_t i = 0; i < g_rt_module_count; i++) {
            const RTModuleSpec *m = &g_rt_modules[i];
            if (m->tls_memsz > 0 && m->tls_filesz > 0) {
                memcpy(tcb + m->tls_tpoff, (const void *)(uintptr_t)m->tls_vaddr, (size_t)m->tls_filesz);
            }
        }
    }

    uint64_t fs = (uint64_t)(uintptr_t)tcb;
    W64(fs + 0x00, fs);              /* %fs:0x00 self-pointer */
    W64(fs + 0x28, RT_STACK_CANARY); /* %fs:0x28 glibc stack guard */
    c->fs_base = fs;

    /* Allocate Windows x64 TEB + PEB + implicit TLS array on %gs_base when running PE64/Win64. */
    if (g_rt_is_win64) {
        uint8_t *teb = (uint8_t *)calloc(1, 0x2000);
        uint8_t *peb = (uint8_t *)calloc(1, 0x1000);
        uint8_t *pparams = (uint8_t *)calloc(1, 0x400);
        size_t tls_arr_len = g_rt_module_count + 16;
        uint64_t *tls_arr = (uint64_t *)calloc(tls_arr_len, sizeof(uint64_t));
        if (!teb || !peb || !pparams || !tls_arr) abort();
        ta->teb = teb;
        ta->peb = peb;
        ta->pparams = pparams;
        ta->tls_arr = tls_arr;
        ta->tls_arr_len = tls_arr_len;
        for (size_t i = 0; i < g_rt_module_count; i++) {
            const RTModuleSpec *m = &g_rt_modules[i];
            /* Only modules with a real PE TLS directory own a tls_arr slot;
               non-TLS DLLs report tls_tpoff=0 and must not clobber slot 0! */
            if (m->tls_memsz == 0 && m->tls_filesz == 0) continue;
            size_t bsz = (size_t)m->tls_memsz;
            uint8_t *blk = (uint8_t *)calloc(1, (bsz + 63) & ~63ULL);
            if (!blk) abort();
            if (m->tls_vaddr && m->tls_filesz > 0) {
                memcpy(blk, (const void *)(uintptr_t)m->tls_vaddr, (size_t)m->tls_filesz);
            }
            size_t slot = (size_t)m->tls_tpoff;
            if (slot < tls_arr_len) {
                free((void *)(uintptr_t)tls_arr[slot]);
                tls_arr[slot] = (uint64_t)(uintptr_t)blk;
            } else {
                free(blk);
            }
        }
        if (tls_arr[0] == 0) {
            tls_arr[0] = (uint64_t)(uintptr_t)calloc(1, 64);
        }
        uint64_t teb_va = (uint64_t)(uintptr_t)teb;
        uint64_t peb_va = (uint64_t)(uintptr_t)peb;
        uint64_t stk_lo = (uint64_t)(uintptr_t)stk;
        uint64_t stk_hi = stk_lo + stack_size;
        W64(teb_va + 0x08, stk_hi);                        /* NT_TIB.StackBase */
        W64(teb_va + 0x10, stk_lo);                        /* NT_TIB.StackLimit */
        W64(teb_va + 0x30, teb_va);                        /* TEB.Self (NtCurrentTeb) */
        W64(teb_va + 0x58, (uint64_t)(uintptr_t)tls_arr);  /* TEB.ThreadLocalStoragePointer */
        W64(teb_va + 0x60, peb_va);                        /* TEB.ProcessEnvironmentBlock */
        W64(peb_va + 0x10, g_rt_module_count > 0 ? g_rt_modules[0].map_addr : 0); /* PEB.ImageBaseAddress */
        W64(peb_va + 0x20, (uint64_t)(uintptr_t)pparams);  /* PEB.ProcessParameters */
        c->gs_base = teb_va;
    }
    c->rt_thread_allocs = ta;
    c->rt_disp_l1 = calloc(DISP_L1_SIZE, sizeof(DispL1Ent));
    g_tls_cpu = c;
}

void rt_destroy_thread_cpu(CPU64 *c) {
    if (!c) return;
    if (g_tls_cpu == c) g_tls_cpu = NULL;
    free(c->rt_disp_l1);
    c->rt_disp_l1 = NULL;
    RTThreadAllocs *ta = (RTThreadAllocs *)c->rt_thread_allocs;
    if (!ta) return;
    c->rt_thread_allocs = NULL;
    if (ta->tls_arr) {
        for (size_t i = 0; i < ta->tls_arr_len; i++) {
            if (ta->tls_arr[i]) free((void *)(uintptr_t)ta->tls_arr[i]);
        }
        free(ta->tls_arr);
    }
    free(ta->pparams);
    free(ta->peb);
    free(ta->teb);
    free(ta->tls_mem);
    guest_stack_remove((uint64_t)(uintptr_t)ta->stack_base);
    if (ta->stack_base && ta->stack_size) munmap(ta->stack_base, ta->stack_size);
    free(ta);
}

__attribute__((weak)) void rt_register_win32_64(void) {}
__attribute__((weak)) void rt_register_win32_extra(void) {}
__attribute__((weak)) void rt_register_d3d11_64(void) {}
__attribute__((weak)) void rt_register_mono_bridge64(void) {}

static int g_trace = 0;

_Atomic size_t g_rt_dlls_attached;

__attribute__((weak)) int rt_seh_memory_fault(CPU64 *c, uint64_t fn_va, uint64_t fault_va, int is_write) {
    (void)c; (void)fn_va; (void)fault_va; (void)is_write;
    return 0;
}

/* Guest address of the lifted function that contains a host pc, or 0 when the pc is in the runtime. */
static uint64_t lifted_fn_at_host_pc(uint64_t pc) {
    Dl_info di;
    if (!dladdr((void *)(uintptr_t)pc, &di) || !di.dli_saddr) return 0;
    for (size_t i = 0; i < g_rt_func_count; i++)
        if ((uint64_t)(uintptr_t)g_rt_funcs[i].fn == (uint64_t)(uintptr_t)di.dli_saddr) return g_rt_funcs[i].addr;
    return 0;
}

static int fault_to_guest_exception(int sig, const siginfo_t *info, const ucontext_t *uc) {
#if defined(__aarch64__) && defined(__APPLE__)
    CPU64 *c = g_tls_cpu;
    if ((sig != SIGSEGV && sig != SIGBUS) || !c || !info || !uc || !g_rt_is_win64) return 0;
    uint64_t fn_va = lifted_fn_at_host_pc((uint64_t)__darwin_arm_thread_state64_get_pc(uc->uc_mcontext->__ss));
    if (!fn_va) return 0;
    /* Probe guest stack before touching R64(c->rsp) with SIGSEGV/SIGBUS unblocked. */
    uint8_t probe[8];
    vm_size_t got = 0;
    if (!c->rsp || vm_read_overwrite(mach_task_self(), (vm_address_t)c->rsp, sizeof(probe), (vm_address_t)probe, &got) != KERN_SUCCESS || got < 8)
        return 0;
    /* A handler that takes the exception leaves by siglongjmp: the signal must not stay blocked. */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGSEGV);
    sigaddset(&set, SIGBUS);
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);
    static _Atomic int reported;
    if (atomic_fetch_add(&reported, 1) < 4) {
        uint64_t va = (uint64_t)(uintptr_t)info->si_addr;
        const char *what = "";
        for (int i = 0; i < 64; i++)
            if (va - g_dead_stacks[i].lo < g_dead_stacks[i].size) what = " (stack of a finished thread)";
        fprintf(stderr, "x64-mac-recomp: memory fault at 0x%llx in guest function 0x%llx%s, offered to its handlers\n",
                (unsigned long long)va, (unsigned long long)fn_va, what);
    }
    return rt_seh_memory_fault(c, fn_va, (uint64_t)(uintptr_t)info->si_addr, (uc->uc_mcontext->__es.__esr & 0x40U) != 0);
#else
    (void)sig; (void)info; (void)uc;
    return 0;
#endif
}

static void rt_crash_handler(int sig, siginfo_t *info, void *uctx) {
    if (fault_to_guest_exception(sig, info, (const ucontext_t *)uctx)) return;
    fprintf(stderr, "\n=== x64-mac-recomp CRASH sig=%d fault_addr=%p ===\n",
            sig, info ? info->si_addr : NULL);
    CPU64 *c = g_tls_cpu;
    if (c) {
        fprintf(stderr, "  guest rip=0x%llx rsp=0x%llx rbp=0x%llx\n",
                (unsigned long long)c->rip, (unsigned long long)c->rsp, (unsigned long long)c->rbp);
        fprintf(stderr, "  rax=0x%llx rbx=0x%llx rcx=0x%llx rdx=0x%llx\n",
                (unsigned long long)c->rax, (unsigned long long)c->rbx,
                (unsigned long long)c->rcx, (unsigned long long)c->rdx);
        fprintf(stderr, "  rsi=0x%llx rdi=0x%llx r8=0x%llx r9=0x%llx\n",
                (unsigned long long)c->rsi, (unsigned long long)c->rdi,
                (unsigned long long)c->r8,  (unsigned long long)c->r9);
    }
    void *bt[24];
    int n = backtrace(bt, 24);
    backtrace_symbols_fd(bt, n, STDERR_FILENO);
    _exit(128 + sig);
}

void rt_init(int argc, char **argv, char **envp) {
    g_rt_argc = argc;
    g_rt_argv = argv;
    g_rt_envp = envp;
    g_trace = (getenv("ELF64_TRACE") != NULL);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = rt_crash_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);

#ifdef ELF64_ARCH32
    g_mem32_base = (uint8_t *)mmap(NULL, 0x100000000ULL, PROT_NONE,
                                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (g_mem32_base == MAP_FAILED) {
        fprintf(stderr, "x64-mac-recomp: failed to reserve 4 GiB 32-bit virtual arena\n");
        abort();
    }
    rt_register_x86_32();
    load_module_images();
#else
    if (g_rt_is_win64) {
        rt_register_win32_64();
        rt_register_win32_extra();
        rt_register_d3d11_64();
        rt_register_vulkan64();
        rt_register_cairo_pango_64();
        rt_register_v8_jsc_64();
        rt_register_mono_bridge64();
    } else {
        rt_register_libc64();
        rt_register_sdl2_64();
        rt_register_vulkan64();
    }

    load_module_images();
    if (g_rt_is_win64) {
        extern void win32_patch_mingw_data_imports(void);
        win32_patch_mingw_data_imports();
    }
    init_data_imports(argv, envp);
#endif

    disp_init(g_rt_func_count + g_rt_import_count + 16384);
    size_t n_ind = 0;
    for (size_t i = 0; i < g_rt_func_count; i++) {
        disp_insert(g_rt_funcs[i].addr, SLOT_LIFTED, g_rt_funcs[i].fn, NULL, NULL, NULL);
        if (g_rt_funcs[i].end_addr > g_rt_funcs[i].addr) n_ind++;
    }
    if (n_ind) {
        g_ind_spans = (IndSpan *)malloc(n_ind * sizeof(IndSpan));
        g_ind_span_count = 0;
        for (size_t i = 0; i < g_rt_func_count; i++) {
            if (g_rt_funcs[i].end_addr > g_rt_funcs[i].addr) {
                g_ind_spans[g_ind_span_count++] = (IndSpan){
                    g_rt_funcs[i].addr, g_rt_funcs[i].end_addr, g_rt_funcs[i].fn
                };
            }
        }
    }
    /* Allow shims registered under "<dll>!<export>" to override lifted DLL exports (e.g. vstdlib Coroutine_*). */
    for (size_t i = 0; i < g_rt_export_count; i++) {
        if (!g_rt_exports[i].addr || !g_rt_exports[i].name) continue;
        const char *mname = NULL;
        for (size_t m = 0; m < g_rt_module_count; m++) {
            if (g_rt_modules[m].map_addr == g_rt_exports[i].mod_base) {
                mname = g_rt_modules[m].name;
                break;
            }
        }
        if (!mname) continue;
        char qual[256];
        snprintf(qual, sizeof(qual), "%s!%s", mname, g_rt_exports[i].name);
        void *ud = NULL;
        RTShimFn fn = rt_find_shim(qual, &ud);
        if (fn) {
            disp_insert(g_rt_exports[i].addr, SLOT_SHIM, NULL, fn, ud, g_rt_exports[i].name);
        }
    }
    for (size_t i = 0; i < g_rt_import_count; i++) {
        void *ud = NULL;
        RTShimFn fn = NULL;
        if (g_rt_imports[i].dll) {
            char qual[256];
            snprintf(qual, sizeof(qual), "%s!%s", g_rt_imports[i].dll, g_rt_imports[i].name);
            fn = rt_find_shim(qual, &ud);
        }
        if (!fn) {
            fn = rt_find_shim(g_rt_imports[i].name, &ud);
        }
        if (fn) {
            disp_insert(g_rt_imports[i].addr, SLOT_SHIM, NULL, fn, ud, g_rt_imports[i].name);
        } else {
            disp_insert(g_rt_imports[i].addr, SLOT_UNRESOLVED, NULL, NULL, NULL, g_rt_imports[i].name);
        }
    }
}

int rt_has_dispatch(uint64_t addr) {
    return disp_lookup(addr) != NULL;
}

__attribute__((weak)) int rt_dyn_exec64(CPU64 *c, uint64_t target) {
    (void)c; (void)target;
    return 0;
}

#ifndef ELF64_ARCH32
__attribute__((weak)) void dyn_x86_invalidate(void) {}
#endif

static int rt_try_ind_span(CPU64 *c, uint64_t target) {
    static _Thread_local uint64_t tls_miss_guard = 0;
    if (!g_ind_span_count || target == tls_miss_guard) return 0;
    const IndSpan *best = NULL;
    uint64_t best_len = UINT64_MAX;
    for (size_t i = 0; i < g_ind_span_count; i++) {
        if (target >= g_ind_spans[i].lo && target < g_ind_spans[i].hi) {
            uint64_t len = g_ind_spans[i].hi - g_ind_spans[i].lo;
            if (len < best_len) { best = &g_ind_spans[i]; best_len = len; }
        }
    }
    if (!best) return 0;
    uint64_t prev_guard = tls_miss_guard;
    tls_miss_guard = target;
    c->rip = target;
    c->entry_rip = target;
    best->fn(c);
    tls_miss_guard = prev_guard;
    return 1;
}

void rt_call(CPU64 *c, uint64_t target) {
    if (c->halted) return;
    const DispatchSlot *s = disp_lookup_cpu(c, target);
    if (!s) {
        if (rt_try_ind_span(c, target)) return;
        if (rt_dyn_exec64(c, target)) return;
        fprintf(stderr, "x64-mac-recomp: FATAL unmapped call target 0x%llx (rip=0x%llx rsp=0x%llx rax=0x%llx rcx=0x%llx rdx=0x%llx rdi=0x%llx)\n",
                (unsigned long long)target, (unsigned long long)c->rip, (unsigned long long)c->rsp,
                (unsigned long long)c->rax, (unsigned long long)c->rcx, (unsigned long long)c->rdx, (unsigned long long)c->rdi);
#ifndef ELF64_ARCH32
        for (int _i = 0; _i < 24; _i++) {
            uint64_t _v = *(const uint64_t *)(uintptr_t)(c->rsp + (uint64_t)_i * 8);
            if (_v >= 0x7000000000ULL && _v < 0x7100000000ULL)
                fprintf(stderr, "  stack[+0x%x] = 0x%llx\n", _i * 8, (unsigned long long)_v);
        }
#else
        if (c->rsp >= 0x10000U && c->rsp < 0x7F000000U) {
            for (int _i = 0; _i < 8; _i++)
                fprintf(stderr, "  stack32[+0x%x] = 0x%x\n", _i * 4, R32((uint32_t)c->rsp + (uint32_t)_i * 4U));
        }
#endif
        abort();
    }
    if (s->kind == SLOT_LIFTED) {
        c->rip = target;
        s->lifted(c);
    } else if (s->kind == SLOT_SHIM) {
        if (g_trace) {
            fprintf(stderr, "[shim] %s(rcx=0x%llx rdx=0x%llx r8=0x%llx r9=0x%llx)\n",
                    s->name ? s->name : "?",
                    (unsigned long long)c->rcx, (unsigned long long)c->rdx,
                    (unsigned long long)c->r8,  (unsigned long long)c->r9);
        }
        s->shim(c, s->userdata);
        if (!c->halted) {
            if (c->skip_ret_pop) {
                c->skip_ret_pop = 0;
            } else {
#ifdef ELF64_ARCH32
                c->rip = pop32(c);
#else
                c->rip = pop64(c);
#endif
            }
        }
    } else {
#ifdef ELF64_ARCH32
        fprintf(stderr, "x64-mac-recomp: FATAL missing 32-bit host shim '%s' (addr=0x%llx)\n",
                s->name ? s->name : "?", (unsigned long long)target);
        abort();
#else
        if (getenv("ELF64_STRICT_SHIMS")) {
            fprintf(stderr, "x64-mac-recomp: FATAL missing host shim '%s' (addr=0x%llx)\n",
                    s->name ? s->name : "?", (unsigned long long)target);
            abort();
        }
        /* Non-fatal 64-bit fallback: caller cleans stack on Win64/SysV, so
           returning 0 lets optional telemetry/vendor/OS APIs fail gracefully. */
        static uint64_t s_warned[256];
        static int s_warned_n = 0;
        int seen = 0;
        pthread_mutex_lock(&g_rt_mu);
        for (int i = 0; i < s_warned_n; i++) {
            if (s_warned[i] == target) { seen = 1; break; }
        }
        if (!seen && s_warned_n < 256) s_warned[s_warned_n++] = target;
        pthread_mutex_unlock(&g_rt_mu);
        if (!seen) {
            fprintf(stderr, "x64-mac-recomp: [warn] unimplemented 64-bit host shim '%s' -> returning 0\n",
                    s->name ? s->name : "?");
        }
        c->rax = 0;
        c->rip = pop64(c);
#endif
    }
}

void rt_tailcall(CPU64 *c, uint64_t target) {
    rt_call(c, target);
}

uint64_t rt_invoke64(CPU64 *c, uint64_t target,
                     uint64_t a0, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5) {
    uint64_t saved_rdi = c->rdi, saved_rsi = c->rsi, saved_rdx = c->rdx;
    uint64_t saved_rcx = c->rcx, saved_r8  = c->r8,  saved_r9  = c->r9;
    uint64_t saved_r10 = c->r10, saved_r11 = c->r11, saved_rax = c->rax;
    uint64_t saved_rip = c->rip, saved_rsp = c->rsp;
    Xmm128   saved_xmm[8];
    memcpy(saved_xmm, c->xmm, sizeof(saved_xmm));

    /* Maintain System V AMD64 stack alignment: 16-byte aligned before call, rsp%16==8 at entry. */
    c->rsp = (c->rsp - 16ULL) & ~15ULL;
    push64(c, RT_RETURN_SENTINEL);
    c->rdi = a0; c->rsi = a1; c->rdx = a2;
    c->rcx = a3; c->r8  = a4; c->r9  = a5;

    rt_call(c, target);
    uint64_t ret = c->rax;

    c->rdi = saved_rdi; c->rsi = saved_rsi; c->rdx = saved_rdx;
    c->rcx = saved_rcx; c->r8  = saved_r8;  c->r9  = saved_r9;
    c->r10 = saved_r10; c->r11 = saved_r11; c->rax = saved_rax;
    c->rip = saved_rip; c->rsp = saved_rsp;
    memcpy(c->xmm, saved_xmm, sizeof(saved_xmm));
    return ret;
}

uint64_t rt_invoke_win64(CPU64 *c, uint64_t target,
                         uint64_t a0, uint64_t a1, uint64_t a2,
                         uint64_t a3, uint64_t a4, uint64_t a5) {
    uint64_t saved_rcx = c->rcx, saved_rdx = c->rdx, saved_r8  = c->r8,  saved_r9  = c->r9;
    uint64_t saved_r10 = c->r10, saved_r11 = c->r11, saved_rax = c->rax;
    uint64_t saved_rip = c->rip, saved_rsp = c->rsp;
    Xmm128   saved_xmm[6];
    memcpy(saved_xmm, c->xmm, sizeof(saved_xmm));

    /* Win64 ABI: 16-byte aligned before call; 32B shadow space + 2 stack args = 48B. */
    c->rsp = (c->rsp - 64ULL) & ~15ULL;
    W64(c->rsp + 0x20, a4);
    W64(c->rsp + 0x28, a5);
    push64(c, RT_RETURN_SENTINEL); /* rsp % 16 == 8 at entry, shadow space at [rsp+8..rsp+39] */
    c->rcx = a0; c->rdx = a1; c->r8 = a2; c->r9 = a3;

    rt_call(c, target);
    uint64_t ret = c->rax;

    c->rcx = saved_rcx; c->rdx = saved_rdx; c->r8  = saved_r8;  c->r9  = saved_r9;
    c->r10 = saved_r10; c->r11 = saved_r11; c->rax = saved_rax;
    c->rip = saved_rip; c->rsp = saved_rsp;
    memcpy(c->xmm, saved_xmm, sizeof(saved_xmm));
    return ret;
}

#ifdef ELF64_ARCH32
static uint32_t g_heap32_cursor = 0x20000000U;
static uint32_t g_heap32_mapped = 0x20000000U;

uint32_t rt_alloc32(size_t size) {
    if (size == 0) size = 16;
    size_t aligned = (size + 15ULL) & ~15ULL;
    pthread_mutex_lock(&g_rt_mu);
    uint32_t ptr = g_heap32_cursor;
    uint64_t end = (uint64_t)ptr + aligned;
    if (end >= 0x6F000000ULL) {
        pthread_mutex_unlock(&g_rt_mu);
        return 0;
    }
    if (end > g_heap32_mapped) {
        uint32_t next_map = (uint32_t)((end + 0xFFFFFULL) & ~0xFFFFFULL);
        if (next_map > 0x6F000000U) next_map = 0x6F000000U;
        map_exact_rw(g_heap32_mapped, (size_t)(next_map - g_heap32_mapped), "heap32");
        g_heap32_mapped = next_map;
    }
    g_heap32_cursor = (uint32_t)end;
    pthread_mutex_unlock(&g_rt_mu);
    memset(RT_PTR(ptr), 0, aligned);
    return ptr;
}

uint32_t rt_invoke_x86(CPU64 *c, uint32_t target, int argc, const uint32_t *args) {
    uint64_t saved_rsp = c->rsp;
    uint64_t saved_rip = c->rip;
    c->rsp = (uint32_t)((c->rsp - 16U) & ~15U);
    for (int i = argc - 1; i >= 0; i--) push32(c, args[i]);
    push32(c, 0xDEADCAFEU);
    rt_call(c, (uint64_t)target);
    uint32_t ret = (uint32_t)c->rax;
    c->rsp = saved_rsp;
    c->rip = saved_rip;
    return ret;
}
#endif
