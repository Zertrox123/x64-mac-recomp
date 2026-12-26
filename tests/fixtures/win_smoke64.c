#include "win64_min.h"

int _fltused = 1;

__declspec(dllimport) int     win_dll_attached(void);
__declspec(dllimport) int     win_dll_threads(void);
__declspec(dllimport) int64_t win_sum6(int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f);
__declspec(dllimport) double  win_lerp(double a, double b, double t);

static int cmp_i32(const void *pa, const void *pb) {
    int32_t a = *(const int32_t *)pa;
    int32_t b = *(const int32_t *)pb;
    return (a > b) - (a < b);
}

typedef struct {
    CRITICAL_SECTION cs;
    int64_t          cs_sum;
    volatile int64_t atomic_sum;
    DWORD            tls_idx;
} WinThreadCtx;

static DWORD win_worker(void *param) {
    WinThreadCtx *ctx = (WinThreadCtx *)param;
    TlsSetValue(ctx->tls_idx, (void *)0xBEEF);
    for (int i = 0; i < 400; i++) {
        EnterCriticalSection(&ctx->cs);
        ctx->cs_sum += 5;
        LeaveCriticalSection(&ctx->cs);
        __sync_fetch_and_add(&ctx->atomic_sum, 1);
    }
    return (TlsGetValue(ctx->tls_idx) == (void *)0xBEEF) ? 0 : 1;
}

/* Fibers: a coroutine that yields back to whoever switched to it. GetCurrentFiber()
 * and GetFiberData() are inline TEB reads on Windows (gs:[0x20], then *fiber). */
static void *read_cur_fiber(void) {
    void *f;
    __asm__ volatile("mov %%gs:0x20, %0" : "=r"(f));
    return f;
}

typedef struct {
    void   *caller;     /* fiber to switch back to */
    void   *self;
    int64_t steps;      /* bumped once per resume */
    int64_t data_ok;    /* GetFiberData() matched every time */
    int64_t stack_ok;   /* a local survived every switch */
} FiberCtx;

static void fiber_body(void *param) {
    FiberCtx *fc = (FiberCtx *)param;
    volatile int64_t local = 0x5EED;
    for (;;) {
        fc->steps++;
        if (read_cur_fiber() == fc->self && *(void **)read_cur_fiber() == param) fc->data_ok++;
        if (local == 0x5EED) fc->stack_ok++;
        SwitchToFiber(fc->caller);
    }
}

/* Resume a fiber that was suspended on the main thread from a second thread. */
static DWORD fiber_thread(void *param) {
    FiberCtx *fc = (FiberCtx *)param;
    void *me = ConvertThreadToFiber((void *)0x77);
    if (!me) return 1;
    fc->caller = me;
    SwitchToFiber(fc->self);
    ConvertFiberToThread();
    return 0;
}

/* Regression tests for win32_notify_thread_exit and ConvertFiberToThread on created fibers. */
typedef struct {
    void *self;
    volatile int state;
} FiberExitCtx;

static void fiber_return_body(void *param) {
    ((FiberExitCtx *)param)->state = 1;
}
static DWORD fiber_return_thread(void *param) {
    FiberExitCtx *fx = (FiberExitCtx *)param;
    if (!ConvertThreadToFiber(NULL)) return 1;
    fx->self = CreateFiber(0, fiber_return_body, fx);
    if (!fx->self) return 2;
    SwitchToFiber(fx->self);
    return 3;
}

static void fiber_self_delete_body(void *param) {
    ((FiberExitCtx *)param)->state = 2;
    DeleteFiber(read_cur_fiber());
}
static DWORD fiber_self_delete_thread(void *param) {
    FiberExitCtx *fx = (FiberExitCtx *)param;
    if (!ConvertThreadToFiber(NULL)) return 1;
    fx->self = CreateFiber(0, fiber_self_delete_body, fx);
    if (!fx->self) return 2;
    SwitchToFiber(fx->self);
    return 3;
}

static void fiber_convert_created_body(void *param) {
    FiberExitCtx *fx = (FiberExitCtx *)param;
    void *stale = read_cur_fiber();
    if (!ConvertFiberToThread() || read_cur_fiber() != NULL) { fx->state = -1; return; }
    SwitchToFiber(stale); /* magic cleared, must be a safe no-op */
    fx->state = 3;
}
static DWORD fiber_convert_created_thread(void *param) {
    FiberExitCtx *fx = (FiberExitCtx *)param;
    if (!ConvertThreadToFiber(NULL)) return 1;
    fx->self = CreateFiber(0, fiber_convert_created_body, fx);
    if (!fx->self) return 2;
    SwitchToFiber(fx->self);
    return 3;
}

static DWORD slow_worker(void *param) {
    Sleep(150);
    *(volatile DWORD *)param = 1;
    return 0;
}

/* Read Windows TEB self-pointer via gs:[0x30]. */
static uint64_t read_teb_self(void) {
    uint64_t teb;
    __asm__ volatile("mov %%gs:0x30, %0" : "=r"(teb));
    return teb;
}

int main(void) {
    if (win_dll_attached() != 9001) {
        printf("FAIL: DllMain attached=%d\n", win_dll_attached());
        ExitProcess(1);
    }

    int64_t s6 = win_sum6(10, 20, 30, 40, 50, 60);
    /* 10 + 40 + 90 + 160 + 250 + 360 = 910 */
    if (s6 != 910) {
        printf("FAIL: win_sum6=%lld\n", s6);
        ExitProcess(2);
    }

    double lr = win_lerp(10.0, 20.0, 0.25); /* 12.5 */
    if (lr < 12.49 || lr > 12.51) {
        printf("FAIL: win_lerp=%.2f\n", lr);
        ExitProcess(3);
    }

    uint64_t teb = read_teb_self();
    if (teb == 0) {
        printf("FAIL: gs:[0x30] TEB is NULL\n");
        ExitProcess(4);
    }

    /* HeapAlloc + VirtualAlloc */
    HANDLE heap = GetProcessHeap();
    uint32_t *hbuf = (uint32_t *)HeapAlloc(heap, 0x08, 64);
    if (!hbuf || hbuf[0] != 0) { printf("FAIL: HeapAlloc\n"); ExitProcess(5); }
    hbuf[0] = 0x12345678u;
    HeapFree(heap, 0, hbuf);

    uint8_t *vbuf = (uint8_t *)VirtualAlloc(NULL, 65536, 0x3000, 0x04);
    if (!vbuf) { printf("FAIL: VirtualAlloc\n"); ExitProcess(6); }
    vbuf[4096] = 0xAA;
    VirtualFree(vbuf, 65536, 0x8000);

    /* QPC */
    int64_t freq = 0, t0 = 0, t1 = 0;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    QueryPerformanceCounter(&t1);
    if (freq <= 0 || t1 < t0) { printf("FAIL: QPC\n"); ExitProcess(7); }

    /* Dynamic GetModuleHandleA + GetProcAddress into guest DLL */
    HMODULE hcalc = GetModuleHandleA("win_calc.dll");
    typedef int64_t (*Sum6Fn)(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t);
    Sum6Fn pSum6 = (Sum6Fn)GetProcAddress(hcalc, "win_sum6");
    if (!pSum6 || pSum6(1, 1, 1, 1, 1, 1) != 21) {
        printf("FAIL: GetProcAddress win_sum6\n");
        ExitProcess(8);
    }

    /* qsort Win64 host->guest callback */
    int32_t arr[6] = {99, -4, 17, 0, 5, -20};
    qsort(arr, 6, sizeof(int32_t), cmp_i32);
    if (arr[0] != -20 || arr[5] != 99) {
        printf("FAIL: qsort\n");
        ExitProcess(9);
    }

    /* CreateThread + CRITICAL_SECTION + TlsAlloc across 4 threads */
    WinThreadCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    InitializeCriticalSection(&ctx.cs);
    ctx.tls_idx = TlsAlloc();
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        DWORD tid = 0;
        th[i] = CreateThread(NULL, 0, win_worker, &ctx, 0, &tid);
        if (!th[i]) { printf("FAIL: CreateThread\n"); ExitProcess(10); }
    }
    for (int i = 0; i < 4; i++) {
        WaitForSingleObject(th[i], INFINITE);
        CloseHandle(th[i]);
    }
    TlsFree(ctx.tls_idx);
    DeleteCriticalSection(&ctx.cs);
    if (ctx.cs_sum != 8000 || ctx.atomic_sum != 1600) {
        printf("FAIL: threads cs=%lld atomic=%lld\n", ctx.cs_sum, ctx.atomic_sum);
        ExitProcess(11);
    }
    if (win_dll_threads() != 404) {
        printf("FAIL: DllMain thread notifications=%d\n", win_dll_threads());
        ExitProcess(12);
    }

    /* Reopen a thread by id after its creation handle is closed, then wait for it */
    volatile DWORD slow_done = 0;
    DWORD slow_tid = 0;
    HANDLE slow = CreateThread(NULL, 0, slow_worker, (void *)&slow_done, 0, &slow_tid);
    CloseHandle(slow);
    slow = OpenThread(0x00100000 /* SYNCHRONIZE */, 0, slow_tid);
    if (!slow || WaitForSingleObject(slow, INFINITE) != 0 || !slow_done || GetThreadId(slow) != slow_tid) {
        printf("FAIL: OpenThread\n");
        ExitProcess(13);
    }
    CloseHandle(slow);
    if (OpenThread(0x00100000, 0, 0xFFFFFFF0u)) { printf("FAIL: OpenThread of no thread\n"); ExitProcess(14); }

    /* ConvertThreadToFiber + CreateFiber + SwitchToFiber ping-pong, then a resume on another thread */
    FiberCtx fc;
    memset(&fc, 0, sizeof(fc));
    fc.caller = ConvertThreadToFiber((void *)0x42);
    if (!fc.caller || read_cur_fiber() != fc.caller || *(void **)fc.caller != (void *)0x42) {
        printf("FAIL: ConvertThreadToFiber\n"); ExitProcess(15);
    }
    fc.self = CreateFiber(0, fiber_body, &fc);
    if (!fc.self) { printf("FAIL: CreateFiber\n"); ExitProcess(16); }
    for (int i = 0; i < 3; i++) SwitchToFiber(fc.self);
    if (read_cur_fiber() != fc.caller) { printf("FAIL: back on the main fiber\n"); ExitProcess(17); }
    void *main_fiber = fc.caller;
    HANDLE ft = CreateThread(NULL, 0, fiber_thread, &fc, 0, NULL);
    if (!ft || WaitForSingleObject(ft, INFINITE) != 0) { printf("FAIL: fiber thread\n"); ExitProcess(18); }
    CloseHandle(ft);
    fc.caller = main_fiber;
    SwitchToFiber(fc.self);
    DeleteFiber(fc.self);
    if (!ConvertFiberToThread() || read_cur_fiber() != NULL) { printf("FAIL: ConvertFiberToThread\n"); ExitProcess(19); }
    if (fc.steps != 5 || fc.data_ok != 5 || fc.stack_ok != 5) {
        printf("FAIL: fibers steps=%lld data=%lld stack=%lld\n", fc.steps, fc.data_ok, fc.stack_ok);
        ExitProcess(20);
    }

    /* WaitForSingleObject must wake when a fiber returns, deletes itself, or converts to thread */
    FiberExitCtx fx;
    memset(&fx, 0, sizeof(fx));
    HANDLE fth = CreateThread(NULL, 0, fiber_return_thread, &fx, 0, NULL);
    if (!fth || WaitForSingleObject(fth, 2000) != 0 || fx.state != 1) {
        printf("FAIL: fiber return wake state=%d\n", fx.state); ExitProcess(21);
    }
    CloseHandle(fth);
    memset(&fx, 0, sizeof(fx));
    fth = CreateThread(NULL, 0, fiber_self_delete_thread, &fx, 0, NULL);
    if (!fth || WaitForSingleObject(fth, 2000) != 0 || fx.state != 2) {
        printf("FAIL: fiber self-delete wake state=%d\n", fx.state); ExitProcess(22);
    }
    CloseHandle(fth);
    memset(&fx, 0, sizeof(fx));
    fth = CreateThread(NULL, 0, fiber_convert_created_thread, &fx, 0, NULL);
    if (!fth || WaitForSingleObject(fth, 2000) != 0 || fx.state != 3) {
        printf("FAIL: fiber convert-created state=%d\n", fx.state); ExitProcess(23);
    }
    CloseHandle(fth);

    printf("WIN_SMOKE64 PASS dll=%d sum6=%lld lerp=%.2f teb=0x%llx threads=%lld/%lld fibers=%lld\n",
           win_dll_attached(), s6, lr, (unsigned long long)teb, ctx.cs_sum, ctx.atomic_sum, fc.steps);
    ExitProcess(0);
    return 0;
}
