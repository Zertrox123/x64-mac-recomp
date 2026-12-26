/* Standalone UBSan-clean test for the MSVC x64 V8 -> JavaScriptCore bridge. */
#include "runtime64.h"
#include "win32_common.h"
#include "win64_abi.h"
#include "dxbc_msl.h"

#include <assert.h>
#include <dlfcn.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void guest_add_cb(CPU64 *c);
static void guest_steam_cb_run1(CPU64 *c);
static void guest_eos_login_cb(CPU64 *c);
static void guest_eos_ac_msg_cb(CPU64 *c);
static uint64_t g_steam_cb_game_id = 0;
static int32_t  g_steam_cb_eresult = 0;
static uint64_t g_eos_login_cd = 0;
static int32_t  g_eos_login_res = -1;
static uint64_t g_eos_login_uid = 0;
static uint64_t g_eos_ac_cd = 0;
static uint32_t g_eos_ac_hdr = 0;
static uint32_t g_eos_ac_len = 0;

/* Minimal manifest symbols required by runtime64.c */
const RTModuleSpec g_rt_modules[1] = { {0} };
const size_t       g_rt_module_count = 0;
const RTImportSpec g_rt_imports[1] = { {0} };
const size_t       g_rt_import_count = 0;
const RTImportSpec g_rt_data_imports[1] = { {0} };
const size_t       g_rt_data_import_count = 0;
const RTCopyReloc  g_rt_copy_relocs[1] = { {0} };
const size_t       g_rt_copy_reloc_count = 0;
const RTIrelative  g_rt_irelatives[1] = { {0} };
const size_t       g_rt_irelative_count = 0;
const uint64_t     g_rt_init_array[1] = { 0 };
const size_t       g_rt_init_array_count = 0;
const RTExportSpec g_rt_exports[1] = { {0} };
const size_t       g_rt_export_count = 0;
const RTFuncEntry  g_rt_funcs[4] = {
    {0x70001000ULL, guest_add_cb, 0},
    {0x70002000ULL, guest_steam_cb_run1, 0},
    {0x70003000ULL, guest_eos_login_cb, 0},
    {0x70004000ULL, guest_eos_ac_msg_cb, 0},
};
const size_t       g_rt_func_count = 4;
const RTDllInit    g_rt_dll_inits[1] = { {0} };
const size_t       g_rt_dll_init_count = 0;
const uint64_t     g_rt_entry_addr = 0;
const uint64_t     g_rt_main_addr = 0;
const uint64_t     g_rt_total_tls_size = 0;
const uint64_t     g_rt_data_import_base = 0;
const int          g_rt_is_win64 = 1;

static uint8_t g_stack[65536];
static CPU64   g_cpu;

static void call_shim(const char *sym, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    void *ud = NULL;
    RTShimFn fn = rt_find_shim(sym, &ud);
    assert(fn != NULL);
    uint64_t sp = ((uint64_t)(uintptr_t)(g_stack + sizeof(g_stack) - 128)) & ~15ULL;
    W64(sp + 0x28, a4);
    g_cpu.rsp = sp;
    g_cpu.rcx = a0; g_cpu.rdx = a1; g_cpu.r8 = a2; g_cpu.r9 = a3;
    fn(&g_cpu, ud);
}

/* Lifted-style guest FunctionCallback: returns info[0] + info[1] as v8::Integer */
static void guest_add_cb(CPU64 *c) {
    uint64_t info = c->rcx;
    uint64_t imp  = R64(info + 0);
    uint64_t vals = R64(info + 8);
    int32_t  len  = (int32_t)R32(info + 16);
    assert(len == 2);
    uint64_t iso  = R64(imp + 8);

    uint64_t sret_ctx = 0;
    call_shim("?GetCurrentContext@Isolate@v8@@QEAA?AV?$Local@VContext@v8@@@2@XZ", iso, (uint64_t)(uintptr_t)&sret_ctx, 0, 0, 0);

    uint64_t m0[2] = {0}, m1[2] = {0};
    call_shim("?Int32Value@Value@v8@@QEBA?AV?$Maybe@H@2@V?$Local@VContext@v8@@@2@@Z", vals + 0, (uint64_t)(uintptr_t)m0, sret_ctx, 0, 0);
    call_shim("?Int32Value@Value@v8@@QEBA?AV?$Maybe@H@2@V?$Local@VContext@v8@@@2@@Z", vals + 8, (uint64_t)(uintptr_t)m1, sret_ctx, 0, 0);
    assert((m0[0] & 0xFF) == 1 && (m1[0] & 0xFF) == 1);
    int32_t sum = (int32_t)(m0[0] >> 32) + (int32_t)(m1[0] >> 32);

    uint64_t sret_num = 0;
    call_shim("?New@Integer@v8@@SA?AV?$Local@VInteger@v8@@@2@PEAVIsolate@2@H@Z",
              (uint64_t)(uintptr_t)&sret_num, iso, (uint64_t)(uint32_t)sum, 0, 0);
    /* Write tagged Address into FunctionCallbackInfo ReturnValue slot (implicit_args[3]) */
    W64(imp + 0x18, R64(sret_num));
    c->rip = pop64(c);
}

/* Lifted-style guest CCallbackBase::Run(void *pvParam) for UserStatsReceived_t */
static void guest_steam_cb_run1(CPU64 *c) {
    uint64_t pv = c->rdx;
    if (pv) {
        g_steam_cb_game_id = R64(pv + 0);
        g_steam_cb_eresult = (int32_t)R32(pv + 8);
    }
    c->rip = pop64(c);
}

static void guest_eos_login_cb(CPU64 *c) {
    uint64_t info = c->rcx;
    if (info) {
        g_eos_login_res = (int32_t)R32(info + 0);
        g_eos_login_cd  = R64(info + 8);
        g_eos_login_uid = R64(info + 16);
    }
    c->rip = pop64(c);
}

static void guest_eos_ac_msg_cb(CPU64 *c) {
    uint64_t info = c->rcx;
    if (info) {
        g_eos_ac_cd  = R64(info + 0);
        uint64_t msg = R64(info + 8);
        g_eos_ac_len = R32(info + 16);
        if (msg && g_eos_ac_len >= 4) g_eos_ac_hdr = R32(msg);
    }
    c->rip = pop64(c);
}

static uint64_t wsk(const char *sym, const uint64_t *a, int n);
#define WSK(sym, ...) wsk(sym, (uint64_t[]){ __VA_ARGS__ }, (int)(sizeof((uint64_t[]){ __VA_ARGS__ }) / 8))
#define P(x) ((uint64_t)(uintptr_t)(x))
/* One-shot HTTP server used to exercise the WinHTTP shims without leaving loopback. */
static char g_http_req[2048];
static void *http_once(void *arg) {
    int ls = (int)(intptr_t)arg, fd = accept(ls, NULL, NULL);
    size_t n = 0;
    while (n < sizeof(g_http_req) - 1 && !strstr(g_http_req, "\r\n\r\nping")) {
        ssize_t r = recv(fd, g_http_req + n, sizeof(g_http_req) - 1 - n, 0);
        if (r <= 0) break;
        n += (size_t)r;
        g_http_req[n] = 0;
    }
    static const char rsp[] = "HTTP/1.1 201 Created\r\nContent-Length: 5\r\nX-Tag: v1\r\nConnection: close\r\n\r\nhello";
    send(fd, rsp, sizeof(rsp) - 1, 0);
    close(fd);
    return NULL;
}
static void test_winhttp_bcrypt(void) {
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_len = sizeof(sa), .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t sl = sizeof(sa);
    assert(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 1) == 0 && getsockname(ls, (struct sockaddr *)&sa, &sl) == 0);
    pthread_t th;
    pthread_create(&th, NULL, http_once, (void *)(intptr_t)ls);
    uint64_t s = WSK("WinHttpOpen", P(u"agent/1"), 1, 0, 0, 0);
    uint64_t k = WSK("WinHttpConnect", s, P(u"127.0.0.1"), ntohs(sa.sin_port), 0);
    uint64_t r = WSK("WinHttpOpenRequest", k, P(u"POST"), P(u"/a?b=1"), 0, 0, 0, 0);
    assert(s && k && r);
    assert(WSK("WinHttpSendRequest", r, P(u"X-In: yes\r\n"), 0xFFFFFFFFU, P("ping"), 4, 4, 0) == 1);
    assert(WSK("WinHttpReceiveResponse", r, 0) == 1);
    pthread_join(th, NULL);
    close(ls);
    assert(strncmp(g_http_req, "POST /a?b=1 HTTP/1.1\r\n", 22) == 0 && strstr(g_http_req, "X-In: yes") && strstr(g_http_req, "agent/1"));
    uint32_t st = 0, sz = 4, got = 0;
    assert(WSK("WinHttpQueryHeaders", r, 19 | 0x20000000U, 0, P(&st), P(&sz), 0) == 1 && st == 201);
    uint16_t tag[8]; sz = 2;
    assert(WSK("WinHttpQueryHeaders", r, 65535, P(u"X-Tag"), P(tag), P(&sz), 0) == 0 && sz == 6);
    assert(WSK("WinHttpQueryHeaders", r, 65535, P(u"X-Tag"), P(tag), P(&sz), 0) == 1 && tag[0] == 'v' && tag[1] == '1' && tag[2] == 0 && sz == 4);
    char body[16] = {0};
    assert(WSK("WinHttpReadData", r, P(body), 3, P(&got)) == 1 && got == 3);
    assert(WSK("WinHttpReadData", r, P(body + 3), 10, P(&got)) == 1 && got == 2 && strcmp(body, "hello") == 0);
    assert(WSK("WinHttpReadData", r, P(body), 10, P(&got)) == 1 && got == 0);
    WSK("WinHttpCloseHandle", r); WSK("WinHttpCloseHandle", k); WSK("WinHttpCloseHandle", s);

    uint64_t alg = 0, h = 0;
    uint32_t len = 0;
    uint8_t dg[32];
    static const uint8_t abc256[4] = { 0xBA, 0x78, 0x16, 0xBF };
    assert(WSK("BCryptOpenAlgorithmProvider", P(&alg), P(u"SHA256"), 0, 0) == 0 && alg);
    assert(WSK("BCryptGetProperty", alg, P(u"HashDigestLength"), P(&len), 4, P(&sz), 0) == 0 && len == 32);
    assert(WSK("BCryptCreateHash", alg, P(&h), 0, 0, 0, 0, 0) == 0);
    assert(WSK("BCryptHashData", h, P("abc"), 3, 0) == 0 && WSK("BCryptFinishHash", h, P(dg), 32, 0) == 0);
    assert(memcmp(dg, abc256, 4) == 0);
    WSK("BCryptDestroyHash", h); WSK("BCryptCloseAlgorithmProvider", alg, 0);
    /* RFC 4231 test case 2 */
    static const uint8_t hm[4] = { 0x5B, 0xDC, 0xC1, 0x46 };
    assert(WSK("BCryptOpenAlgorithmProvider", P(&alg), P(u"SHA256"), 0, 8) == 0);
    assert(WSK("BCryptCreateHash", alg, P(&h), 0, 0, P("Jefe"), 4, 0) == 0);
    assert(WSK("BCryptHashData", h, P("what do ya want for nothing?"), 28, 0) == 0 && WSK("BCryptFinishHash", h, P(dg), 32, 0) == 0);
    assert(memcmp(dg, hm, 4) == 0);
    WSK("BCryptDestroyHash", h); WSK("BCryptCloseAlgorithmProvider", alg, 0);

    /* A self-signed certificate must parse but never validate. */
    static const uint8_t der[] = {
        0x30, 0x82, 0x02, 0x14, 0x30, 0x82, 0x01, 0xBA, 0x02, 0x09, 0x00, 0xB8, 0xF3, 0xA9, 0xE1, 0x13, 0xAE, 0x54, 0x41, 0x30,
        0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0C, 0x0C, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x30, 0x20, 0x17, 0x0D,
        0x32, 0x36, 0x31, 0x32, 0x32, 0x33, 0x31, 0x35, 0x33, 0x34, 0x32, 0x33, 0x5A, 0x18, 0x0F, 0x32, 0x31, 0x32, 0x36, 0x31,
        0x31, 0x32, 0x39, 0x31, 0x35, 0x33, 0x34, 0x32, 0x33, 0x5A, 0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0C, 0x0C, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x30, 0x82, 0x01, 0x4B, 0x30,
        0x82, 0x01, 0x03, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x30, 0x81, 0xF7, 0x02, 0x01, 0x01, 0x30, 0x2C,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x01, 0x01, 0x02, 0x21, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0x30, 0x5B, 0x04, 0x20, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC,
        0x04, 0x20, 0x5A, 0xC6, 0x35, 0xD8, 0xAA, 0x3A, 0x93, 0xE7, 0xB3, 0xEB, 0xBD, 0x55, 0x76, 0x98, 0x86, 0xBC, 0x65, 0x1D,
        0x06, 0xB0, 0xCC, 0x53, 0xB0, 0xF6, 0x3B, 0xCE, 0x3C, 0x3E, 0x27, 0xD2, 0x60, 0x4B, 0x03, 0x15, 0x00, 0xC4, 0x9D, 0x36,
        0x08, 0x86, 0xE7, 0x04, 0x93, 0x6A, 0x66, 0x78, 0xE1, 0x13, 0x9D, 0x26, 0xB7, 0x81, 0x9F, 0x7E, 0x90, 0x04, 0x41, 0x04,
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81,
        0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B,
        0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68,
        0x37, 0xBF, 0x51, 0xF5, 0x02, 0x21, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51, 0x02,
        0x01, 0x01, 0x03, 0x42, 0x00, 0x04, 0xC1, 0x6E, 0x6A, 0x3C, 0xC1, 0xF4, 0x2B, 0x38, 0x8E, 0x74, 0xD8, 0xC2, 0x82, 0x61,
        0x46, 0x63, 0x3C, 0xD8, 0x65, 0x38, 0xE9, 0x0D, 0x6D, 0x10, 0x91, 0x6A, 0x73, 0x8D, 0x11, 0xE9, 0x6F, 0xFC, 0x33, 0x15,
        0x49, 0x02, 0xED, 0xE7, 0xFD, 0x6D, 0xA0, 0xA2, 0x69, 0x98, 0xDC, 0xFF, 0xD0, 0x72, 0x28, 0x09, 0x6E, 0x67, 0x41, 0x36,
        0x41, 0xF0, 0xD0, 0x13, 0x3E, 0x2D, 0xE7, 0x59, 0x2C, 0x21, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
        0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xCA, 0xF6, 0x48, 0xCF, 0x87, 0x53, 0xEC, 0x11, 0xE3, 0xE8,
        0xFC, 0xCB, 0x89, 0xC7, 0x33, 0x42, 0xBB, 0x8A, 0xCC, 0x03, 0xDA, 0x0C, 0x26, 0xC5, 0x3F, 0x9E, 0x0C, 0x09, 0xFB, 0x8A,
        0x24, 0x14, 0x02, 0x20, 0x72, 0x98, 0x1A, 0x4D, 0x2A, 0xF4, 0xF2, 0x6F, 0xEB, 0xA1, 0x73, 0x4D, 0x55, 0x8F, 0x7C, 0x3C,
        0xBF, 0x31, 0xF4, 0x5D, 0x83, 0x69, 0x8F, 0x7E, 0x09, 0xD0, 0x41, 0x99, 0x71, 0x77, 0x81, 0x84
    };
    uint64_t store = WSK("CertOpenStore", 2, 0, 0, 0, 0), ctx = 0, chain = 0;
    assert(store && WSK("CertAddEncodedCertificateToStore", store, 1, P(der), sizeof(der), 4, P(&ctx)) == 1 && ctx);
    assert(R32(ctx + 16) == sizeof(der) && WSK("CertAddEncodedCertificateToStore", store, 1, P("junk"), 4, 4, 0) == 0);
    assert(WSK("CertGetCertificateChain", 0, ctx, 0, store, 0, 0, 0, P(&chain)) == 1 && chain && R32(chain + 4) != 0);
    uint64_t ssl[3] = { 24, 0, P(u"example.test") }, para[2] = { 16, P(ssl) };
    uint32_t pst[6] = { 24, 0, 0, 0, 0, 0 };
    assert(WSK("CertVerifyCertificateChainPolicy", 4, chain, P(para), P(pst)) == 1 && pst[1] != 0);
    WSK("CertFreeCertificateChain", chain); WSK("CertFreeCertificateContext", ctx); WSK("CertCloseStore", store, 0);
    uint64_t md = 0;
    uint8_t mdv[16];
    uint32_t mdn = 16;
    assert(WSK("CryptCreateHash", 1, 0x8003, 0, 0, P(&md)) == 1 && WSK("CryptHashData", md, P("abc"), 3, 0) == 1);
    assert(WSK("CryptGetHashParam", md, 2, P(mdv), P(&mdn), 0) == 1 && mdn == 16 && mdv[0] == 0x90 && mdv[1] == 0x01);
    WSK("CryptDestroyHash", md);

    char pa[260];
    assert(WSK("PathCombineA", P(pa), P("C:\\a"), P("b.txt")) == P(pa) && strcmp(pa, "C:\\a\\b.txt") == 0);
    WSK("PathStripPathA", P(pa));
    assert(strcmp(pa, "b.txt") == 0);
    uint32_t need = 0;
    uint64_t ai = WSK("GetAdaptersInfo", 0, P(&need)); /* 232 when the host has no IPv4 link */
    assert(ai == 232 || (ai == 111 && need % 704 == 0));
}
/* Winsock semantics Unity's curl, il2cpp sockets and Photon depend on. */
static uint64_t wsk(const char *sym, const uint64_t *a, int n) {
    void *ud = NULL;
    RTShimFn fn = rt_find_shim(sym, &ud);
    assert(fn != NULL);
    uint8_t stk[256];
    memset(stk, 0, sizeof(stk));
    CPU64 c = g_cpu;
    c.rsp = (uint64_t)(uintptr_t)stk;
    c.rcx = n > 0 ? a[0] : 0; c.rdx = n > 1 ? a[1] : 0;
    c.r8  = n > 2 ? a[2] : 0; c.r9  = n > 3 ? a[3] : 0;
    for (int i = 4; i < n; i++) W64(c.rsp + 0x28 + (uint64_t)(i - 4) * 8ULL, a[i]);
    fn(&c, ud);
    return c.rax;
}
static void test_winsock(void) {
    /* 1) curl's loopback socketpair: SO_EXCLUSIVEADDRUSE is Windows-only and must succeed. */
    uint64_t ls = WSK("socket", 2, 1, 6);
    int one = 1;
    assert((int64_t)ls >= 0);
    assert(WSK("setsockopt", ls, 0xFFFF, (uint64_t)(uint32_t)~4, P(&one), 4) == 0);
    uint8_t sa[128] = { 2, 0, 0, 0, 127, 0, 0, 1 };
    assert(WSK("bind", ls, P(sa), sizeof(sa)) == 0); /* sockaddr_storage-sized namelen */
    int sl = sizeof(sa);
    assert(WSK("getsockname", ls, P(sa), P(&sl)) == 0 && sa[0] == 2 && sl == 16);
    assert(WSK("listen", ls, 0x7FFFFFFF) == 0); /* SOMAXCONN */
    uint64_t cs = WSK("socket", 2, 1, 6);
    uint32_t nb = 1;
    assert(WSK("ioctlsocket", cs, 0x8004667EU, P(&nb)) == 0);
    uint64_t cr = WSK("connect", cs, P(sa), 16);
    assert(cr == 0 || WSK("WSAGetLastError", 0) == 10035);
    uint64_t as = WSK("accept", ls, 0, 0);
    assert((int64_t)as >= 0);

    /* 2) select: writable now, not readable until data arrives */
    struct { uint32_t n, pad; uint64_t s[64]; } rd = { 1, 0, { cs } }, wr = { 1, 0, { cs } };
    int32_t tv[2] = { 0, 20000 };
    assert(WSK("select", 0, P(&rd), P(&wr), 0, P(tv)) == 1 && rd.n == 0 && wr.n == 1 && wr.s[0] == cs);
    int err = -1; sl = 4;
    assert(WSK("getsockopt", cs, 0xFFFF, 0x1007, P(&err), P(&sl)) == 0 && err == 0);

    /* 3) WSAEventSelect + wait + enum, and the pending->ready edge */
    uint64_t ev = WSK("WSACreateEvent", 0);
    assert(ev != 0 && WSK("WSAEventSelect", cs, ev, 0x21) == 0);
    assert(WSK("WSAWaitForMultipleEvents", 1, P(&ev), 0, 10) == 258);
    struct { uint32_t len, pad; uint64_t buf; } wb[2] = { { 3, 0, P("abc") }, { 4, 0, P("defg") } };
    uint32_t cnt = 0, fl = 0;
    assert(WSK("WSASend", as, P(wb), 2, P(&cnt), 0, 0, 0) == 0 && cnt == 7);
    assert(WSK("WSAWaitForMultipleEvents", 1, P(&ev), 0, 2000) == 0);
    int32_t ne[11];
    assert(WSK("WSAEnumNetworkEvents", cs, ev, P(ne)) == 0 && ne[0] == 1);
    char b1[4] = {0}, b2[8] = {0};
    wb[0].len = 3; wb[0].buf = P(b1); wb[1].len = 7; wb[1].buf = P(b2);
    assert(WSK("WSARecv", cs, P(wb), 2, P(&cnt), P(&fl), 0, 0) == 0 && cnt == 7);
    assert(strcmp(b1, "abc") == 0 && strcmp(b2, "defg") == 0);
    assert(WSK("WSARecv", cs, P(wb), 1, P(&cnt), P(&fl), 0, 0) == (uint64_t)-1LL && WSK("WSAGetLastError", 0) == 10035);
    assert(WSK("WSAEventSelect", cs, 0, 0) == 0);

    /* 4) overlapped receive that completes later */
    uint64_t ov[4] = { 0, 0, 0, ev };
    assert(WSK("WSAResetEvent", ev) != 0);
    assert(WSK("WSARecv", cs, P(wb), 1, 0, P(&fl), P(ov), 0) == (uint64_t)-1LL && WSK("WSAGetLastError", 0) == 997);
    assert(WSK("send", as, P("xyz"), 3, 0) == 3);
    assert(WSK("WSAWaitForMultipleEvents", 1, P(&ev), 0, 3000) == 0);
    assert(WSK("WSAGetOverlappedResult", cs, P(ov), P(&cnt), 0, P(&fl)) == 1 && cnt == 3 && memcmp(b1, "xyz", 3) == 0);
    WSK("WSACloseEvent", ev);

    /* 5) SO_RCVTIMEO is a DWORD in milliseconds; writing to a closed peer must not raise SIGPIPE */
    uint32_t to = 30, got = 0; sl = 4;
    assert(WSK("setsockopt", as, 0xFFFF, 0x1006, P(&to), 4) == 0);
    assert(WSK("getsockopt", as, 0xFFFF, 0x1006, P(&got), P(&sl)) == 0 && got >= 20 && got <= 40);
    assert(WSK("closesocket", cs) == 0);
    for (int i = 0; i < 4; i++) { WSK("send", as, P("x"), 1, 0); usleep(2000); }
    WSK("closesocket", as); WSK("closesocket", ls);

    /* 6) UDP scatter/gather, as used by Photon */
    uint64_t u1 = WSK("socket", 2, 2, 17), u2 = WSK("socket", 2, 2, 17);
    uint8_t ua[16] = { 2, 0, 0, 0, 127, 0, 0, 1 }, from[128];
    assert(WSK("bind", u1, P(ua), 16) == 0);
    sl = 16; assert(WSK("getsockname", u1, P(ua), P(&sl)) == 0);
    wb[0].len = 2; wb[0].buf = P("hi");
    assert(WSK("WSASendTo", u2, P(wb), 1, P(&cnt), 0, P(ua), 16, 0, 0) == 0 && cnt == 2);
    uint64_t pfd[2] = { u1, 0x0100 };
    assert(WSK("WSAPoll", P(pfd), 1, 2000) == 1);
    WSK("WSASetLastError", 10035); /* left by an earlier empty read: success clears it */
    wb[0].len = 3; wb[0].buf = P(b1); sl = sizeof(from); fl = 0;
    assert(WSK("WSARecvFrom", u1, P(wb), 1, P(&cnt), P(&fl), P(from), P(&sl), 0, 0) == 0);
    assert(WSK("WSAGetLastError", 0) == 0);
    assert(cnt == 2 && memcmp(b1, "hi", 2) == 0 && from[0] == 2 && from[1] == 0 && from[4] == 127 && sl == 16);
    WSK("closesocket", u1); WSK("closesocket", u2);

    /* 7) GetAdaptersAddresses: size query then a list that contains loopback */
    uint32_t need = 0;
    assert(WSK("GetAdaptersAddresses", 0, 0, 0, 0, P(&need)) == 111 && need > 448);
    uint8_t *aa = (uint8_t *)malloc(need);
    assert(WSK("GetAdaptersAddresses", 0, 0, 0, P(aa), P(&need)) == 0);
    int lo = 0;
    for (uint64_t a = P(aa); a; a = R64(a + 8)) {
        assert(R32(a) == 448 && R64(a + 24) != 0);
        for (uint64_t u = R64(a + 24); u; u = R64(u + 8)) {
            const uint8_t *s4 = (const uint8_t *)(uintptr_t)R64(u + 16);
            if (s4[0] == 2 && s4[4] == 127 && R32(a + 100) == 24 && R8(u + 56) == 8) lo = 1;
        }
    }
    assert(lo);
    free(aa);
}

static void *dup_handle_thread(void *out) {
    static CPU64 cpu;
    rt_init_thread_cpu(&cpu, 65536);
    cpu.rcx = (uint64_t)-1; cpu.rdx = (uint64_t)-2; cpu.r8 = (uint64_t)-1; cpu.r9 = (uint64_t)(uintptr_t)out;
    cpu.rsp -= 0x60;
    void *ud = NULL;
    RTShimFn fn = rt_find_shim("DuplicateHandle", &ud);
    fn(&cpu, ud);
    rt_destroy_thread_cpu(&cpu);
    return NULL;
}

/* A locked pointer stays at the centre whatever position is asked for */
/* ---- Schannel (SSPI) over in-memory TLS records ---- */
typedef struct { uint32_t cb, type; uint64_t p; } TSecBuf;
typedef struct { uint32_t ver, n; uint64_t p; } TSecDesc;
#define TLS_REQ 0x1C11C /* what Vivox asks for: stream, allocate memory, automatic certificate validation */

static uint32_t tls_step(uint64_t *cred, uint64_t *ctx, const char *host, uint32_t req, TSecBuf in[2], TSecBuf *out) {
    TSecDesc di = { 0, 2, P(in) }, od = { 0, 1, P(out) };
    uint32_t attr = 0;
    *out = (TSecBuf){ 0, 2, 0 };
    return (uint32_t)WSK("InitializeSecurityContextA", P(cred), ctx[0] ? P(ctx) : 0, P(host), req, 0, 0, in ? P(&di) : 0, 0,
                         P(ctx), P(od.n ? &od : NULL), P(&attr), 0);
}
static uint64_t tls_credentials(uint64_t cred[2]) {
    return WSK("AcquireCredentialsHandleA", 0, P("Microsoft Unified Security Protocol Provider"), 2, 0, 0, 0, 0, P(cred), 0);
}
static void test_schannel(void) {
    uint64_t cred[2] = { 0, 0 }, ctx[2] = { 0, 0 };
    TSecBuf out;
    assert(WSK("AcquireCredentialsHandleA", 0, P("Kerberos"), 2, 0, 0, 0, 0, P(cred), 0) == 0x80090305U);
    assert(tls_credentials(cred) == 0 && cred[0]);
    uint64_t *tab = (uint64_t *)(uintptr_t)WSK("InitSecurityInterfaceW", 0);
    assert(tab && tab[0] == 1 && tab[3] && tab[25] && tab[25] != tab[26] && tab[7] == tab[12]);
    uint64_t info = 0;
    assert(WSK("QuerySecurityPackageInfoA", P("Schannel"), P(&info)) == 0 && R32(info + 8) == 24576U);
    assert(strcmp((const char *)(uintptr_t)R64(info + 16), "Schannel") == 0 && WSK("FreeContextBuffer", info) == 0);

    /* the client speaks first, naming the server it wants */
    assert(tls_step(cred, ctx, "voice.example.test", TLS_REQ, NULL, &out) == 0x00090312U && ctx[0]);
    const uint8_t *h = (const uint8_t *)(uintptr_t)out.p;
    assert(out.cb > 60 && h[0] == 22 && h[1] == 3 && h[5] == 1 && out.cb == 5U + (h[3] << 8 | h[4]));
    assert(memmem(h, out.cb, "voice.example.test", 18) != NULL);
    WSK("FreeContextBuffer", out.p);
    uint32_t sz[5];
    assert(WSK("QueryContextAttributesA", P(ctx), 4, P(sz)) == 0 && sz[0] == 5 && sz[1] >= 80 && sz[2] == 16384 && sz[3] == 4);
    /* no data before the handshake is over */
    uint8_t rec[] = { 22, 3, 3, 0, 9, 1, 2 };
    TSecBuf in[4] = { { sizeof(rec), 2, P(rec) }, { 0, 0, 0 } };
    TSecDesc d = { 0, 4, P(in) };
    assert(WSK("EncryptMessage", P(ctx), 0, P(&d), 0) == 0x80090301U);
    /* a partial record asks for the rest; an alert ends it */
    assert(tls_step(cred, ctx, NULL, TLS_REQ, in, &out) == 0x80090318U && in[1].type == 4 && in[1].cb == 7);
    uint8_t alert[] = { 21, 3, 3, 0, 2, 2, 40 };
    in[0] = (TSecBuf){ sizeof(alert), 2, P(alert) }; in[1] = (TSecBuf){ 0, 0, 0 };
    assert((int32_t)tls_step(cred, ctx, NULL, TLS_REQ, in, &out) < 0);
    assert(WSK("DeleteSecurityContext", P(ctx)) == 0 && WSK("DeleteSecurityContext", P(ctx)) == 0x80090301U);
    assert(WSK("FreeCredentialsHandle", P(cred)) == 0);
}
/* Optional, needs the network: ELF64_TEST_TLS="connect-host port name-to-verify expected-status(hex)". */
static uint32_t tls_exchange(const char *host, int port, const char *name, uint32_t req, bool *trusted) {
    char ps[16];
    snprintf(ps, sizeof(ps), "%d", port);
    struct addrinfo hint = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *ai = NULL;
    assert(getaddrinfo(host, ps, &hint, &ai) == 0);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(connect(fd, ai->ai_addr, ai->ai_addrlen) == 0);
    freeaddrinfo(ai);
    uint64_t cred[2] = { 0, 0 }, ctx[2] = { 0, 0 };
    static uint8_t buf[65536];
    size_t have = 0;
    TSecBuf out, in[4];
    assert(tls_credentials(cred) == 0);
    uint32_t r = tls_step(cred, ctx, name, req, NULL, &out);
    for (;;) {
        if (out.cb) { assert(write(fd, (void *)(uintptr_t)out.p, out.cb) == (ssize_t)out.cb); WSK("FreeContextBuffer", out.p); }
        if (r != 0x00090312U && r != 0x80090318U) break;
        if (r == 0x80090318U || !have) {
            ssize_t n = read(fd, buf + have, 700); /* small reads: records arrive in pieces */
            assert(n > 0);
            have += (size_t)n;
        }
        in[0] = (TSecBuf){ (uint32_t)have, 2, P(buf) }; in[1] = (TSecBuf){ 0, 0, 0 };
        r = tls_step(cred, ctx, NULL, req, in, &out);
        if (r == 0x80090318U) continue;
        size_t left = in[1].type == 5 ? in[1].cb : 0;
        memmove(buf, buf + have - left, left);
        have = left;
    }
    if (r == 0) {
        if (trusted) { /* manual validation: the caller judges the certificate itself */
            uint64_t cert = 0, chain = 0;
            uint32_t para[4] = { 16, 0, 0, 0 };
            assert(WSK("QueryContextAttributesA", P(ctx), 0x53, P(&cert)) == 0 && cert && R32(cert + 16) > 100);
            assert(WSK("CertGetCertificateChain", 0, cert, 0, R64(cert + 32), P(para), 0, 0, P(&chain)) == 1);
            *trusted = R32(chain + 4) == 0;
            WSK("CertFreeCertificateChain", chain);
            WSK("CertFreeCertificateContext", cert);
        }
        uint8_t msg[5 + 512 + 128];
        int n = snprintf((char *)msg + 5, 512, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", name);
        in[0] = (TSecBuf){ 5, 7, P(msg) }; in[1] = (TSecBuf){ (uint32_t)n, 1, P(msg + 5) };
        in[2] = (TSecBuf){ 128, 6, P(msg + 5 + n) }; in[3] = (TSecBuf){ 0, 0, 0 };
        TSecDesc d = { 0, 4, P(in) };
        assert(WSK("EncryptMessage", P(ctx), 0, P(&d), 0) == 0);
        size_t tot = in[0].cb + in[1].cb + in[2].cb;
        assert(write(fd, msg, tot) == (ssize_t)tot);
        char text[16] = "";
        uint32_t dr = 0x80090318U;
        while (!text[0]) {
            if (dr == 0x80090318U || !have) { ssize_t k = read(fd, buf + have, 700); assert(k > 0); have += (size_t)k; }
            memset(in, 0, sizeof(in));
            in[0] = (TSecBuf){ (uint32_t)have, 1, P(buf) };
            dr = (uint32_t)WSK("DecryptMessage", P(ctx), P(&d), 0, 0);
            if (dr == 0x80090318U) continue;
            assert(dr == 0 && in[1].type == 1);
            memcpy(text, (void *)(uintptr_t)in[1].p, in[1].cb < 12 ? in[1].cb : 12);
            size_t left = in[3].type == 5 ? in[3].cb : 0;
            memmove(buf, buf + have - left, left);
            have = left;
        }
        assert(memcmp(text, "HTTP/1.", 7) == 0);
        printf("[tls] %s: %s\n", name, text);
    }
    close(fd);
    WSK("DeleteSecurityContext", P(ctx)); WSK("FreeCredentialsHandle", P(cred));
    return r;
}
static void test_schannel_online(void) {
    const char *spec = getenv("ELF64_TEST_TLS");
    char host[128], name[128];
    int port;
    unsigned want;
    if (!spec) return;
    assert(sscanf(spec, "%127s %d %127s %x", host, &port, name, &want) == 4);
    uint32_t r = tls_exchange(host, port, name, TLS_REQ, NULL);
    printf("[tls] %s as %s: 0x%08x\n", host, name, r);
    assert(r == want);
    bool trusted = false;
    if (want == 0) assert(tls_exchange(host, port, name, TLS_REQ | 0x80000, &trusted) == 0 && trusted);
    if (want == 0x80090325U) assert(tls_exchange(host, port, name, TLS_REQ | 0x80000, &trusted) == 0 && !trusted);
}

/* winmm waves run in real time without a device: buffers come back in order, one by one. */
static void test_wave_api(void) {
    char old[8] = "", path[] = "/tmp/elf64_mic_XXXXXX";
    if (getenv("ELF64_HEADLESS")) snprintf(old, sizeof(old), "%s", getenv("ELF64_HEADLESS"));
    int fd = mkstemp(path);
    assert(fd >= 0);
    uint8_t wav[44 + 1600]; /* 100 ms of a ramp, 8 kHz mono 16-bit */
    memcpy(wav, "RIFF....WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\x80\x3e\0\0\x02\0\x10\0data", 40);
    W32(P(wav + 4), sizeof(wav) - 8); W32(P(wav + 40), 1600);
    for (int i = 0; i < 800; i++) W16(P(wav + 44 + i * 2), (uint16_t)(i + 1));
    assert(write(fd, wav, sizeof(wav)) == (ssize_t)sizeof(wav));
    close(fd);
    setenv("ELF64_HEADLESS", "1", 1); setenv("ELF64_MIC_FILE", path, 1);

    uint8_t caps[84], fmt[18] = { 1, 0, 1, 0, 0x40, 0x1f, 0, 0, 0x80, 0x3e, 0, 0, 2, 0, 16, 0 };
    assert(WSK("waveInGetNumDevs", 0) == 1 && WSK("waveOutGetNumDevs", 0) == 1);
    assert(WSK("waveInGetDevCapsA", 0, P(caps), 48) == 0 && strcmp((char *)caps + 8, "Microphone (Apple Silicon Audio") == 0);
    assert(WSK("waveOutGetDevCapsA", 7, P(caps), 52) == 2);
    uint32_t dev = 9, fl = 9;
    assert(WSK("waveInMessage", ~0U, 0x2015, P(&dev), P(&fl)) == 0 && dev == 0 && fl == 0);
    for (int cap = 0; cap < 2; cap++) {
        static uint8_t data[2][800]; /* 50 ms each */
        uint64_t h = 0, ev = WSK("WSACreateEvent", 0), hdr[2][6];
        memset(hdr, 0, sizeof(hdr));
        assert(WSK(cap ? "waveInOpen" : "waveOutOpen", P(&h), 0xFFFFFFFFU, P(fmt), ev, 0, 0x50000) == 0 && h);
        for (int i = 0; i < 2; i++) {
            hdr[i][0] = P(data[i]); hdr[i][1] = 800;
            assert(WSK(cap ? "waveInAddBuffer" : "waveOutWrite", h, P(hdr[i]), 48) == 34); /* not prepared */
            assert(WSK(cap ? "waveInPrepareHeader" : "waveOutPrepareHeader", h, P(hdr[i]), 48) == 0);
            assert(WSK(cap ? "waveInAddBuffer" : "waveOutWrite", h, P(hdr[i]), 48) == 0);
        }
        if (cap) assert(WSK("waveInStart", h) == 0);
        assert((R32(P(hdr[0]) + 24) & 17) == 16 && WSK(cap ? "waveInClose" : "waveOutClose", h) == 33);
        for (int t = 0; t < 400 && !(R32(P(hdr[0]) + 24) & 1); t++) usleep(1000);
        assert((R32(P(hdr[0]) + 24) & 17) == 1);
        if (cap) assert(R32(P(hdr[0]) + 12) == 800 && R16(P(data[0])) == 1 && R16(P(data[0]) + 798) == 400);
        assert(WSK("WSAWaitForMultipleEvents", 1, P(&ev), 0, 100) == 0);
        assert(WSK(cap ? "waveInReset" : "waveOutReset", h) == 0 && (R32(P(hdr[1]) + 24) & 17) == 1);
        assert(WSK(cap ? "waveInUnprepareHeader" : "waveOutUnprepareHeader", h, P(hdr[1]), 48) == 0);
        assert(WSK(cap ? "waveInClose" : "waveOutClose", h) == 0);
        WSK("WSACloseEvent", ev);
    }
    unlink(path);
    unsetenv("ELF64_MIC_FILE");
    if (old[0]) setenv("ELF64_HEADLESS", old, 1); else unsetenv("ELF64_HEADLESS");
}

static void test_locked_cursor(void) {
    int32_t rect[4] = {400, 300, 401, 301}, pt[2] = {0, 0}, got[4] = {0};
    call_shim("ClipCursor", (uint64_t)(uintptr_t)rect, 0, 0, 0, 0);
    call_shim("SetCursorPos", 900, 700, 0, 0, 0);
    call_shim("GetCursorPos", (uint64_t)(uintptr_t)pt, 0, 0, 0, 0);
    assert(pt[0] == 400 && pt[1] == 300);
    call_shim("GetClipCursor", (uint64_t)(uintptr_t)got, 0, 0, 0, 0);
    assert(memcmp(got, rect, sizeof(rect)) == 0);
    call_shim("ClipCursor", 0, 0, 0, 0, 0);
    call_shim("SetCursorPos", 90, 70, 0, 0, 0);
    call_shim("GetCursorPos", (uint64_t)(uintptr_t)pt, 0, 0, 0, 0);
    assert(pt[0] == 90 && pt[1] == 70);
}
/* ps_5_0: gather4 r0.xyzw, v1.xyxx, t0.xzyw, s0.y; discard_nz r0.y; mov oDepth, r0.x */
static void test_dxbc_depth_and_gather(void) {
    static const uint32_t toks[] = {
        0x00000050U, 0,
        0x0300005AU, 0x00106000U, 0,
        0x04001858U, 0x00107000U, 0, 0x5555U,
        0x03001062U, 0x00101032U, 1,
        0x02000065U, 0x0000C001U,
        0x02000068U, 1,
        0x0900006DU, 0x001000F2U, 0, 0x00101046U, 1, 0x00107D86U, 0, 0x0010601AU, 0,
        0x0500003BU, 0x00100032U, 0, 0x00100046U, 0, /* not r0.xy, r0.xyxx */
        0x0B00004AU, 0x001000F2U, 0, 0x00101046U, 1, 0x00107E46U, 0, 0x00106000U, 0, 0x00004001U, 0xBF800000U, /* sample_b */
        0x0F00008BU, 0x00100032U, 0, 0x00004002U, 1, 1, 0, 0, 0x00004002U, 0, 1, 0, 0, 0x00100006U, 0, /* ibfe r0.xy, .., r0.xxxx */
        0x0304000DU, 0x0010001AU, 0,
        0x04000036U, 0x0000C001U, 0x0010000AU, 0,
        0x0100003EU,
    };
    uint8_t blob[44 + sizeof(toks)];
    memset(blob, 0, sizeof(blob));
    memcpy(blob, "DXBC", 4);
    uint32_t total = sizeof(blob), one = 1, off = 36, sz = sizeof(toks), ntok = sizeof(toks) / 4;
    memcpy(blob + 24, &total, 4); memcpy(blob + 28, &one, 4); memcpy(blob + 32, &off, 4);
    memcpy(blob + 36, "SHEX", 4); memcpy(blob + 40, &sz, 4);
    memcpy(blob + 44, toks, sizeof(toks)); memcpy(blob + 48, &ntok, 4);
    DxbcTranslated tr;
    memset(&tr, 0, sizeof(tr));
    assert(dxbc_to_msl(blob, sizeof(blob), &tr) == 0 && tr.msl_source);
    assert(tr.ps_writes_depth == 12 && tr.ps_discards == 1);
    assert(strstr(tr.msl_source, "component::y)).xzyw;"));
    assert(strstr(tr.msl_source, "r0.xy = as_type<float2>(~as_type<uint2>((r0).xy));"));
    assert(strstr(tr.msl_source, "bias((float4(as_type<float>(0xBF800000u))"));
    /* both lanes read r0.x before either is written */
    const char *bf = strstr(tr.msl_source, "_t.y = as_type<float>(extract_bits(as_type<int>((r0).x)");
    assert(bf && strstr(bf, "r0.x = _t.x;") && !strstr(tr.msl_source, "r0.x = as_type<float>(extract_bits"));
    assert(strstr(tr.msl_source, "[[depth(any)]]") && strstr(tr.msl_source, "_pout._depth = _odepth.x;"));
    free(tr.msl_source);
}
static void test_desktop_name(void) {
    uint32_t need = 0;
    char name[16] = "";
    call_shim("GetThreadDesktop", 0, 0, 0, 0, 0);
    uint64_t desk = g_cpu.rax;
    call_shim("GetUserObjectInformationA", desk, 2, 0, 0, (uint64_t)(uintptr_t)&need);
    assert(g_cpu.rax == 0 && need == 8);
    call_shim("GetUserObjectInformationA", desk, 2, (uint64_t)(uintptr_t)name, sizeof(name), (uint64_t)(uintptr_t)&need);
    assert(g_cpu.rax == 1 && strcmp(name, "Default") == 0);
}
/* Processor topology: one core record per Mac core, sizes negotiated the Windows way. */
static void test_processor_topology(void) {
    uint8_t buf[63 * 48];
    uint32_t len = 0, cores = (uint32_t)sysconf(_SC_NPROCESSORS_ONLN);
    call_shim("GetLogicalProcessorInformationEx", 0, 0, (uint64_t)(uintptr_t)&len, 0, 0);
    assert(g_cpu.rax == 0 && len == cores * 48);
    call_shim("GetLastError", 0, 0, 0, 0, 0);
    assert(g_cpu.rax == 122);
    call_shim("GetLogicalProcessorInformationEx", 0, (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)&len, 0, 0);
    assert(g_cpu.rax == 1);
    uint64_t mask = 0;
    for (uint32_t at = 0; at < len; at += *(uint32_t *)(buf + at + 4)) mask |= *(uint64_t *)(buf + at + 32);
    assert(mask == (1ULL << cores) - 1);
    len = 0;
    call_shim("GetLogicalProcessorInformation", 0, (uint64_t)(uintptr_t)&len, 0, 0, 0);
    assert(g_cpu.rax == 0 && len == cores * 32);
}
/* WaitOnAddress: a wake reaches one thread, or all of them, and only those parked on that address. */
static uint32_t g_woa_word[2];
static _Atomic int g_woa_awake;
static void *woa_waiter(void *arg) {
    CPU64 cpu;
    uint32_t old = 0;
    void *ud = NULL;
    rt_init_thread_cpu(&cpu, 65536);
    cpu.rcx = (uint64_t)(uintptr_t)arg; cpu.rdx = (uint64_t)(uintptr_t)&old; cpu.r8 = 4; cpu.r9 = 0xFFFFFFFFU;
    rt_find_shim("WaitOnAddress", &ud)(&cpu, ud);
    assert(cpu.rax == 1);
    g_woa_awake++;
    rt_destroy_thread_cpu(&cpu);
    return NULL;
}
static void test_wait_on_address(void) {
    pthread_t th[4];
    uint32_t zero = 0;
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, woa_waiter, &g_woa_word[i == 3]);
    usleep(100000);
    call_shim("WakeByAddressSingle", (uint64_t)(uintptr_t)&g_woa_word[0], 0, 0, 0, 0);
    usleep(50000);
    assert(g_woa_awake == 1);
    call_shim("WakeByAddressAll", (uint64_t)(uintptr_t)&g_woa_word[0], 0, 0, 0, 0);
    usleep(50000);
    assert(g_woa_awake == 3);
    call_shim("WakeByAddressSingle", (uint64_t)(uintptr_t)&g_woa_word[1], 0, 0, 0, 0);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    call_shim("WaitOnAddress", (uint64_t)(uintptr_t)&g_woa_word[0], (uint64_t)(uintptr_t)&zero, 4, 20, 0);
    assert(g_cpu.rax == 0); /* timeout */
    call_shim("GetLastError", 0, 0, 0, 0, 0);
    assert(g_cpu.rax == 1460);
    g_woa_word[0] = 1;
    call_shim("WaitOnAddress", (uint64_t)(uintptr_t)&g_woa_word[0], (uint64_t)(uintptr_t)&zero, 4, 0xFFFFFFFFU, 0);
    assert(g_cpu.rax == 1); /* already changed: returns at once */
}

int main(void) {
    char *argv[] = {"test_v8_jsc", NULL};
    rt_init(1, argv, NULL);

    /* 1. Initialize V8 + Isolate */
    call_shim("?Initialize@V8@v8@@CA_NH@Z", 0, 0, 0, 0, 0);
    assert(g_cpu.rax == 1);
    uint8_t params[128];
    call_shim("??0CreateParams@Isolate@v8@@QEAA@XZ", (uint64_t)(uintptr_t)params, 0, 0, 0, 0);
    call_shim("?New@Isolate@v8@@SAPEAV12@AEBUCreateParams@12@@Z", (uint64_t)(uintptr_t)params, 0, 0, 0, 0);
    uint64_t iso = g_cpu.rax;
    assert(iso != 0);
    call_shim("?Enter@Isolate@v8@@QEAAXXZ", iso, 0, 0, 0, 0);

    /* Verify inline V8 Isolate root offsets (+0x140 Undef, +0x150 Null, +0x158 True, +0x160 False) */
    uint64_t undef_addr = R64(iso + 0x140);
    uint64_t null_addr  = R64(iso + 0x150);
    uint64_t true_addr  = R64(iso + 0x158);
    uint64_t false_addr = R64(iso + 0x160);
    assert((undef_addr & 3) == 1 && (null_addr & 3) == 1 && (true_addr & 3) == 1 && (false_addr & 3) == 1);
    assert((R32(undef_addr + 0x17) >> 1) == 5);
    assert((R32(null_addr  + 0x17) >> 1) == 3);
    assert((R32(true_addr  + 0x17) >> 1) == 1);
    assert((R32(false_addr + 0x17) >> 1) == 0);

    /* 2. HandleScope + Context */
    uint64_t hscope[4] = {0};
    call_shim("??0HandleScope@v8@@QEAA@PEAVIsolate@1@@Z", (uint64_t)(uintptr_t)hscope, iso, 0, 0, 0);
    uint64_t ctx_h = 0;
    call_shim("?New@Context@v8@@SA?AV?$Local@VContext@v8@@@2@PEAVIsolate@2@PEAVExtensionConfiguration@2@V?$MaybeLocal@VObjectTemplate@v8@@@2@V?$MaybeLocal@VValue@v8@@@2@UDeserializeInternalFieldsCallback@2@PEAVMicrotaskQueue@2@@Z",
              (uint64_t)(uintptr_t)&ctx_h, iso, 0, 0, 0);
    assert(ctx_h != 0);
    call_shim("?Enter@Context@v8@@QEAAXXZ", ctx_h, 0, 0, 0, 0);

    /* 3. Verify String::NewFromUtf8 + inline IsString() (instance_type < 0x80) */
    const char *src = "(function(a,b){ return a * b + 2; })(5, 8)";
    uint64_t str_h = 0;
    call_shim("?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@2@H@Z",
              (uint64_t)(uintptr_t)&str_h, iso, (uint64_t)(uintptr_t)src, 0, (uint64_t)(int64_t)-1);
    assert(str_h != 0);
    uint64_t str_addr = R64(str_h);
    uint64_t cage = str_addr & 0xFFFFFFFF00000000ULL;
    uint32_t map_c = R32(str_addr - 1);
    assert(R16(cage + map_c + 7) < 0x80);

    /* 4. Script::Compile + Script::Run -> 42 */
    uint64_t scr_h = 0, res_h = 0;
    call_shim("?Compile@Script@v8@@SA?AV?$MaybeLocal@VScript@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VString@v8@@@2@PEAVScriptOrigin@2@@Z",
              (uint64_t)(uintptr_t)&scr_h, ctx_h, str_h, 0, 0);
    assert(scr_h != 0);
    call_shim("?Run@Script@v8@@QEAA?AV?$MaybeLocal@VValue@v8@@@2@V?$Local@VContext@v8@@@2@@Z",
              scr_h, (uint64_t)(uintptr_t)&res_h, ctx_h, 0, 0);
    assert(res_h != 0);
    uint64_t maybe_i[2] = {0};
    call_shim("?Int32Value@Value@v8@@QEBA?AV?$Maybe@H@2@V?$Local@VContext@v8@@@2@@Z",
              res_h, (uint64_t)(uintptr_t)maybe_i, ctx_h, 0, 0);
    assert((maybe_i[0] & 0xFF) == 1 && (int32_t)(maybe_i[0] >> 32) == 42);

    /* 5. ObjectTemplate + InternalField + External round-trip */
    uint64_t ot_h = 0, inst_h = 0, ext_h = 0, got_h = 0;
    call_shim("?New@ObjectTemplate@v8@@SA?AV?$Local@VObjectTemplate@v8@@@2@PEAVIsolate@2@V?$Local@VFunctionTemplate@v8@@@2@@Z",
              (uint64_t)(uintptr_t)&ot_h, iso, 0, 0, 0);
    call_shim("?SetInternalFieldCount@ObjectTemplate@v8@@QEAAXH@Z", ot_h, 1, 0, 0, 0);
    call_shim("?NewInstance@ObjectTemplate@v8@@QEAA?AV?$MaybeLocal@VObject@v8@@@2@V?$Local@VContext@v8@@@2@@Z",
              ot_h, (uint64_t)(uintptr_t)&inst_h, ctx_h, 0, 0);
    call_shim("?New@External@v8@@SA?AV?$Local@VExternal@v8@@@2@PEAVIsolate@2@PEAX@Z",
              (uint64_t)(uintptr_t)&ext_h, iso, 0xCAFEBABEULL, 0, 0);
    call_shim("?SetInternalField@Object@v8@@QEAAXHV?$Local@VValue@v8@@@2@@Z", inst_h, 0, ext_h, 0, 0);
    call_shim("?SlowGetInternalField@Object@v8@@AEAA?AV?$Local@VValue@v8@@@2@H@Z",
              inst_h, (uint64_t)(uintptr_t)&got_h, 0, 0, 0);
    call_shim("?Value@External@v8@@QEBAPEAXXZ", got_h, 0, 0, 0, 0);
    assert(g_cpu.rax == 0xCAFEBABEULL);

    /* 6. JSON::Parse + TryCatch on invalid JS */
    uint64_t jstr_h = 0, jobj_h = 0, jout_h = 0;
    const char *js_json = "{\"ok\":true,\"n\":7}";
    call_shim("?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@2@H@Z",
              (uint64_t)(uintptr_t)&jstr_h, iso, (uint64_t)(uintptr_t)js_json, 0, (uint64_t)(int64_t)-1);
    call_shim("?Parse@JSON@v8@@SA?AV?$MaybeLocal@VValue@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VString@v8@@@2@@Z",
              (uint64_t)(uintptr_t)&jobj_h, ctx_h, jstr_h, 0, 0);
    assert(jobj_h != 0);
    call_shim("?Stringify@JSON@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VValue@v8@@@2@V?$Local@VString@v8@@@2@@Z",
              (uint64_t)(uintptr_t)&jout_h, ctx_h, jobj_h, 0, 0);
    uint64_t u8[2] = {0};
    call_shim("??0Utf8Value@String@v8@@QEAA@PEAVIsolate@2@V?$Local@VValue@v8@@@2@@Z",
              (uint64_t)(uintptr_t)u8, iso, jout_h, 0, 0);
    assert(strstr((const char *)(uintptr_t)u8[0], "\"ok\":true") != NULL);
    call_shim("??1Utf8Value@String@v8@@QEAA@XZ", (uint64_t)(uintptr_t)u8, 0, 0, 0, 0);

    uint64_t tc[8] = {0};
    call_shim("??0TryCatch@v8@@QEAA@PEAVIsolate@1@@Z", (uint64_t)(uintptr_t)tc, iso, 0, 0, 0);
    uint64_t bad_h = 0, bad_scr = 0;
    const char *bad_js = "function( {";
    call_shim("?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@2@H@Z",
              (uint64_t)(uintptr_t)&bad_h, iso, (uint64_t)(uintptr_t)bad_js, 0, (uint64_t)(int64_t)-1);
    call_shim("?Compile@Script@v8@@SA?AV?$MaybeLocal@VScript@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VString@v8@@@2@PEAVScriptOrigin@2@@Z",
              (uint64_t)(uintptr_t)&bad_scr, ctx_h, bad_h, 0, 0);
    assert(bad_scr == 0);
    call_shim("?HasCaught@TryCatch@v8@@QEBA_NXZ", (uint64_t)(uintptr_t)tc, 0, 0, 0, 0);
    assert(g_cpu.rax == 1);
    call_shim("??1TryCatch@v8@@QEAA@XZ", (uint64_t)(uintptr_t)tc, 0, 0, 0, 0);

    /* 7. FunctionTemplate guest callback invoked from JS: hostAdd(20, 22) == 42 */
    uint64_t ft_h = 0, fn_h = 0, g_h = 0, k_h = 0, call_s_h = 0, call_scr = 0, call_res = 0;
    uint64_t mb_set[2] = {0};
    call_shim("?New@FunctionTemplate@v8@@SA?AV?$Local@VFunctionTemplate@v8@@@2@PEAVIsolate@2@P6AXAEBV?$FunctionCallbackInfo@VValue@v8@@@2@@ZV?$Local@VValue@v8@@@2@V?$Local@VSignature@v8@@@2@HW4ConstructorBehavior@2@W4SideEffectType@2@PEBVCFunction@2@GGG@Z",
              (uint64_t)(uintptr_t)&ft_h, iso, 0x70001000ULL, 0, 0);
    call_shim("?GetFunction@FunctionTemplate@v8@@QEAA?AV?$MaybeLocal@VFunction@v8@@@2@V?$Local@VContext@v8@@@2@@Z",
              ft_h, (uint64_t)(uintptr_t)&fn_h, ctx_h, 0, 0);
    call_shim("?Global@Context@v8@@QEAA?AV?$Local@VObject@v8@@@2@XZ",
              ctx_h, (uint64_t)(uintptr_t)&g_h, 0, 0, 0);
    const char *kname = "hostAdd";
    call_shim("?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@2@H@Z",
              (uint64_t)(uintptr_t)&k_h, iso, (uint64_t)(uintptr_t)kname, 0, (uint64_t)(int64_t)-1);
    call_shim("?Set@Object@v8@@QEAA?AV?$Maybe@_N@2@V?$Local@VContext@v8@@@2@V?$Local@VValue@v8@@@2@1@Z",
              g_h, (uint64_t)(uintptr_t)mb_set, ctx_h, k_h, fn_h);
    const char *call_js = "hostAdd(20, 22)";
    call_shim("?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@2@H@Z",
              (uint64_t)(uintptr_t)&call_s_h, iso, (uint64_t)(uintptr_t)call_js, 0, (uint64_t)(int64_t)-1);
    call_shim("?Compile@Script@v8@@SA?AV?$MaybeLocal@VScript@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VString@v8@@@2@PEAVScriptOrigin@2@@Z",
              (uint64_t)(uintptr_t)&call_scr, ctx_h, call_s_h, 0, 0);
    call_shim("?Run@Script@v8@@QEAA?AV?$MaybeLocal@VValue@v8@@@2@V?$Local@VContext@v8@@@2@@Z",
              call_scr, (uint64_t)(uintptr_t)&call_res, ctx_h, 0, 0);
    uint64_t maybe_cb[2] = {0};
    call_shim("?Int32Value@Value@v8@@QEBA?AV?$Maybe@H@2@V?$Local@VContext@v8@@@2@@Z",
              call_res, (uint64_t)(uintptr_t)maybe_cb, ctx_h, 0, 0);
    assert((maybe_cb[0] & 0xFF) == 1 && (int32_t)(maybe_cb[0] >> 32) == 42);

    call_shim("??1HandleScope@v8@@QEAA@XZ", (uint64_t)(uintptr_t)hscope, 0, 0, 0, 0);

    /* 8. Win32 keymap + IMMDeviceEnumerator + XAudio2Create (headless) */
    setenv("ELF64_HEADLESS", "1", 1);
    call_shim("MapVirtualKeyExA", 'W', 0, 0, 0, 0);
    assert(g_cpu.rax == 0x11);
    call_shim("MapVirtualKeyExA", 0x01, 1, 0, 0, 0);
    assert(g_cpu.rax == 0x1B);
    static const uint8_t k_mmdev[16] = {
        0x95,0x03,0xDE,0xBC, 0x2F,0xE5, 0x7C,0x46, 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E
    };
    uint64_t mm_enum = 0, xa2 = 0, mv = 0;
    call_shim("CoCreateInstance", (uint64_t)(uintptr_t)k_mmdev, 0, 1, 0, (uint64_t)(uintptr_t)&mm_enum);
    assert(g_cpu.rax == 0 && mm_enum != 0);
    call_shim("XAudio2Create", (uint64_t)(uintptr_t)&xa2, 0, 0, 0, 0);
    assert(g_cpu.rax == 0 && xa2 != 0);
    uint64_t xa2_vt = R64(xa2);
    assert(rt_invoke_win64(&g_cpu, R64(xa2_vt + 7 * 8), xa2, (uint64_t)(uintptr_t)&mv, 2, 44100, 0, 0) == 0);
    assert(mv != 0);
    uint32_t vdet[4] = {0};
    rt_invoke_win64(&g_cpu, R64(R64(mv)), mv, (uint64_t)(uintptr_t)vdet, 0, 0, 0, 0);
    assert(vdet[2] == 2 && vdet[3] == 44100);
    uint64_t plat = 0;
    call_shim("?NewDefaultPlatform@platform@v8@@YA?AV?$unique_ptr@VPlatform@v8@@U?$default_delete@VPlatform@v8@@@std@@@std@@HW4IdleTaskSupport@12@W4InProcessStackDumping@12@V?$unique_ptr@VTracingController@v8@@U?$default_delete@VTracingController@v8@@@std@@@4@@Z",
              (uint64_t)(uintptr_t)&plat, 0, 0, 0, 0);
    assert(plat != 0 && R64(R64(plat) + 16) != 0);
    rt_invoke_win64(&g_cpu, R64(R64(plat) + 16), plat, 0, 0, 0, 0, 0);

    /* 9. Video/display settings: EnumDisplaySettingsA, SwapChain ResizeBuffers(0,0), Fullscreen, MSAA */
    uint8_t dm[160] = {0};
    call_shim("EnumDisplaySettingsA", 0, 0, (uint64_t)(uintptr_t)dm, 0, 0);
    assert(g_cpu.rax == 1 && R32((uint64_t)(uintptr_t)dm + 108) == 800);
    uint64_t fac = 0, ad = 0, outp = 0, dev = 0, sc = 0;
    call_shim("CreateDXGIFactory", 0, (uint64_t)(uintptr_t)&fac, 0, 0, 0);
    assert(fac != 0);
    assert(rt_invoke_win64(&g_cpu, R64(R64(fac) + 7 * 8), fac, 0, (uint64_t)(uintptr_t)&ad, 0, 0, 0) == 0 && ad != 0);
    assert(rt_invoke_win64(&g_cpu, R64(R64(ad) + 7 * 8), ad, 0, (uint64_t)(uintptr_t)&outp, 0, 0, 0) == 0 && outp != 0);
    uint32_t nmodes = 0;
    assert(rt_invoke_win64(&g_cpu, R64(R64(outp) + 8 * 8), outp, 28, 0, (uint64_t)(uintptr_t)&nmodes, 0, 0) == 0);
    assert(nmodes >= 8);
    uint64_t sc_desc[10] = {0};
    W32((uint64_t)(uintptr_t)sc_desc + 0, 1280);
    W32((uint64_t)(uintptr_t)sc_desc + 4, 720);
    W32((uint64_t)(uintptr_t)sc_desc + 16, 28);
    void *d3d_ud = NULL;
    RTShimFn d3d_create = rt_find_shim("D3D11CreateDevice", &d3d_ud);
    assert(d3d_create != NULL);
    (void)dev;
    /* Direct CreateSwapChain + ResizeBuffers + SetFullscreenState/GetFullscreenState check */
    uint64_t dev_out = 0;
    uint64_t sp_save = g_cpu.rsp;
    uint64_t stk[16] = {0};
    stk[8] = (uint64_t)(uintptr_t)&dev_out;
    g_cpu.rsp = (uint64_t)(uintptr_t)stk;
    g_cpu.rcx = 0; g_cpu.rdx = 1; g_cpu.r8 = 0; g_cpu.r9 = 0;
    d3d_create(&g_cpu, d3d_ud);
    g_cpu.rsp = sp_save;
    assert(dev_out != 0);
    uint32_t q1 = 0, q4 = 99;
    rt_invoke_win64(&g_cpu, R64(R64(dev_out) + 30 * 8), dev_out, 28, 1, (uint64_t)(uintptr_t)&q1, 0, 0);
    rt_invoke_win64(&g_cpu, R64(R64(dev_out) + 30 * 8), dev_out, 28, 4, (uint64_t)(uintptr_t)&q4, 0, 0);
    assert(q1 == 1 && q4 == 0);
    assert(rt_invoke_win64(&g_cpu, R64(R64(fac) + 10 * 8), fac, dev_out, (uint64_t)(uintptr_t)sc_desc, (uint64_t)(uintptr_t)&sc, 0, 0) == 0 && sc != 0);
    assert(rt_invoke_win64(&g_cpu, R64(R64(sc) + 13 * 8), sc, 2, 1600, 900, 87, 0) == 0);
    uint8_t got_desc[72] = {0};
    assert(rt_invoke_win64(&g_cpu, R64(R64(sc) + 12 * 8), sc, (uint64_t)(uintptr_t)got_desc, 0, 0, 0, 0) == 0);
    assert(R32((uint64_t)(uintptr_t)got_desc + 0) == 1600 && R32((uint64_t)(uintptr_t)got_desc + 4) == 900);
    assert(rt_invoke_win64(&g_cpu, R64(R64(sc) + 10 * 8), sc, 1, 0, 0, 0, 0) == 0);
    uint32_t is_fs = 0; uint64_t fs_tgt = 0xDEAD;
    assert(rt_invoke_win64(&g_cpu, R64(R64(sc) + 11 * 8), sc, (uint64_t)(uintptr_t)&is_fs, (uint64_t)(uintptr_t)&fs_tgt, 0, 0, 0) == 0);
    assert(is_fs == 1 && fs_tgt == 0);

    /* 10. IDXGIOutput::FindClosestMatchingMode, OMGetRenderTargets, WriteFile on CreateFileA, DXBC int VSIn */
    uint32_t req_mode[7] = { 1280, 720, 60, 1, 28, 0, 0 }, got_mode[7] = {0};
    assert(rt_invoke_win64(&g_cpu, R64(R64(outp) + 9 * 8), outp, (uint64_t)(uintptr_t)req_mode, (uint64_t)(uintptr_t)got_mode, 0, 0, 0) == 0);
    assert(got_mode[0] == 1280 && got_mode[1] == 720 && got_mode[2] == 60);
    memset(req_mode, 0, sizeof(req_mode));
    memset(got_mode, 0, sizeof(got_mode));
    assert(rt_invoke_win64(&g_cpu, R64(R64(outp) + 9 * 8), outp, (uint64_t)(uintptr_t)req_mode, (uint64_t)(uintptr_t)got_mode, 0, 0, 0) == 0);
    assert(got_mode[0] >= 1280 && got_mode[1] >= 720);
    uint64_t imm_ctx = 0, bb_tex = 0, rtv = 0, got_rtv = 0;
    rt_invoke_win64(&g_cpu, R64(R64(dev_out) + 40 * 8), dev_out, (uint64_t)(uintptr_t)&imm_ctx, 0, 0, 0, 0);
    assert(imm_ctx != 0);
    assert(rt_invoke_win64(&g_cpu, R64(R64(sc) + 9 * 8), sc, 0, 0, (uint64_t)(uintptr_t)&bb_tex, 0, 0) == 0 && bb_tex != 0);
    assert(rt_invoke_win64(&g_cpu, R64(R64(dev_out) + 9 * 8), dev_out, bb_tex, 0, (uint64_t)(uintptr_t)&rtv, 0, 0) == 0 && rtv != 0);
    rt_invoke_win64(&g_cpu, R64(R64(imm_ctx) + 33 * 8), imm_ctx, 1, (uint64_t)(uintptr_t)&rtv, 0, 0, 0);
    rt_invoke_win64(&g_cpu, R64(R64(imm_ctx) + 89 * 8), imm_ctx, 1, (uint64_t)(uintptr_t)&got_rtv, 0, 0, 0);
    assert(got_rtv == rtv);

    const char *tmpf = "/tmp/x64_mac_recomp_writefile_test.txt";
    unlink(tmpf);
    void *cf_ud = NULL;
    RTShimFn cf_fn = rt_find_shim("CreateFileA", &cf_ud);
    assert(cf_fn != NULL);
    uint64_t cf_stk[16] = {0};
    cf_stk[5] = 2; /* CREATE_ALWAYS */
    cf_stk[6] = 0x80;
    sp_save = g_cpu.rsp;
    g_cpu.rsp = (uint64_t)(uintptr_t)cf_stk;
    g_cpu.rcx = (uint64_t)(uintptr_t)tmpf; g_cpu.rdx = 0x40000000U; g_cpu.r8 = 3; g_cpu.r9 = 0;
    cf_fn(&g_cpu, cf_ud);
    g_cpu.rsp = sp_save;
    uint64_t fh = g_cpu.rax;
    assert(fh != (uint64_t)-1 && fh >= 0x20000ULL);
    uint32_t nw = 0;
    call_shim("WriteFile", fh, (uint64_t)(uintptr_t)"ok=1\n", 5, (uint64_t)(uintptr_t)&nw, 0);
    assert(g_cpu.rax == 1 && nw == 5);
    call_shim("CloseHandle", fh, 0, 0, 0, 0);
    FILE *fp = fopen(tmpf, "rb");
    assert(fp != NULL);
    char rbuf[16] = {0};
    assert(fread(rbuf, 1, 5, fp) == 5 && memcmp(rbuf, "ok=1\n", 5) == 0);
    fclose(fp);
    unlink(tmpf);

    /* Minimal DXBC VS with SINT32 (v0), UINT32 (v1), FLOAT32 (v2) inputs */
    uint8_t dxbc[256] = {0};
    memcpy(dxbc, "DXBC", 4);
    W32((uint64_t)(uintptr_t)dxbc + 28, 3); /* 3 chunks: ISGN, OSGN, SHDR */
    uint32_t isgn_off = 44;
    uint32_t isgn_sz = 8 + 3 * 24 + 24; /* header + 3 elems + names */
    uint32_t osgn_off = isgn_off + 8 + isgn_sz;
    uint32_t osgn_sz = 8 + 24 + 12;
    uint32_t shdr_off = osgn_off + 8 + osgn_sz;
    uint32_t shdr_sz = 12;
    W32((uint64_t)(uintptr_t)dxbc + 32, isgn_off);
    W32((uint64_t)(uintptr_t)dxbc + 36, osgn_off);
    W32((uint64_t)(uintptr_t)dxbc + 40, shdr_off);
    memcpy(dxbc + isgn_off, "ISGN", 4); W32((uint64_t)(uintptr_t)dxbc + isgn_off + 4, isgn_sz);
    uint8_t *ip = dxbc + isgn_off + 8;
    W32((uint64_t)(uintptr_t)ip, 3); W32((uint64_t)(uintptr_t)ip + 4, 8);
    uint32_t name_base = 8 + 3 * 24;
    memcpy(ip + name_base, "BW\0BI\0POS\0", 10);
    W32((uint64_t)(uintptr_t)ip + 8 + 0,  name_base + 0); W32((uint64_t)(uintptr_t)ip + 8 + 12, 2); W32((uint64_t)(uintptr_t)ip + 8 + 16, 0);
    W32((uint64_t)(uintptr_t)ip + 32 + 0, name_base + 3); W32((uint64_t)(uintptr_t)ip + 32 + 12, 1); W32((uint64_t)(uintptr_t)ip + 32 + 16, 1);
    W32((uint64_t)(uintptr_t)ip + 56 + 0, name_base + 6); W32((uint64_t)(uintptr_t)ip + 56 + 12, 3); W32((uint64_t)(uintptr_t)ip + 56 + 16, 2);
    memcpy(dxbc + osgn_off, "OSGN", 4); W32((uint64_t)(uintptr_t)dxbc + osgn_off + 4, osgn_sz);
    uint8_t *op = dxbc + osgn_off + 8;
    W32((uint64_t)(uintptr_t)op, 1); W32((uint64_t)(uintptr_t)op + 4, 8);
    memcpy(op + 32, "SV_POSITION", 12);
    W32((uint64_t)(uintptr_t)op + 8, 32); W32((uint64_t)(uintptr_t)op + 16, 1); W32((uint64_t)(uintptr_t)op + 20, 3);
    memcpy(dxbc + shdr_off, "SHDR", 4); W32((uint64_t)(uintptr_t)dxbc + shdr_off + 4, shdr_sz);
    W32((uint64_t)(uintptr_t)dxbc + shdr_off + 8,  0x00010040U); /* VS 4.0 */
    W32((uint64_t)(uintptr_t)dxbc + shdr_off + 12, 3U);
    W32((uint64_t)(uintptr_t)dxbc + shdr_off + 16, (1U << 24) | 62U); /* RET */
    DxbcTranslated tr;
    assert(dxbc_to_msl(dxbc, shdr_off + 8 + shdr_sz, &tr) == 0 && tr.msl_source != NULL);
    assert(strstr(tr.msl_source, "int4 v0 [[attribute(0)]]") != NULL);
    assert(strstr(tr.msl_source, "uint4 v1 [[attribute(1)]]") != NULL);
    assert(strstr(tr.msl_source, "float4 v2 [[attribute(2)]]") != NULL);
    assert(strstr(tr.msl_source, "as_type<float4>(in.v0)") != NULL);
    assert(strstr(tr.msl_source, "as_type<float4>(in.v1)") != NULL);
    assert(strstr(tr.msl_source, "[[position, invariant]]") != NULL);
    free(tr.msl_source);

    /* 10b. DXBC SM5 regressions: CUSTOMDATA icb[], IADD integer-negation, RCP (129), texture_buffer + CS TGSM/SYNC (190)/_gidx (36) */
    uint32_t cs_toks[] = {
        0x00050050U, 0U, /* CS 5.0, len filled below */
        (3U << 24) | 88U | (1U << 11), 0x00107000U, 0U, /* DCL_RESOURCE t0 BUFFER (dim=1), rtype=float */
        (4U << 24) | 155U, 8U, 8U, 1U, /* DCL_THREAD_GROUP 8,8,1 */
        (4U << 24) | 159U, 0x0011F000U, 0U, 64U, /* DCL_TGSM_RAW g0, 64 bytes */
        (0U << 24) | 53U | (3U << 11), 6U, 0x3F800000U, 0U, 0U, 0U, /* CUSTOMDATA icb[1] */
        (7U << 24) | 30U, 0x00100012U, 0U, 0x8010000AU, 0x00000041U, 0U, 0x0002400AU, /* iadd r0.x, -r0.x, vThreadIDInGroupFlattened.x */
        (5U << 24) | 129U, 0x00100012U, 0U, 0x0010000AU, 0U, /* rcp r0.x, r0.x */
        (1U << 24) | 190U | (3U << 11), /* sync_g_t */
        (1U << 24) | 62U /* ret */
    };
    cs_toks[1] = (uint32_t)(sizeof(cs_toks) / 4);
    uint8_t cs_dxbc[256];
    memset(cs_dxbc, 0, sizeof(cs_dxbc));
    memcpy(cs_dxbc, "DXBC", 4);
    W32((uint64_t)(uintptr_t)cs_dxbc + 28, 1);
    W32((uint64_t)(uintptr_t)cs_dxbc + 32, 36);
    memcpy(cs_dxbc + 36, "SHEX", 4);
    W32((uint64_t)(uintptr_t)cs_dxbc + 40, (uint32_t)sizeof(cs_toks));
    memcpy(cs_dxbc + 44, cs_toks, sizeof(cs_toks));
    assert(dxbc_to_msl(cs_dxbc, 44 + sizeof(cs_toks), &tr) == 0 && tr.msl_source != NULL && tr.is_compute == 1);
    assert(strstr(tr.msl_source, "constant float4 _icb[1]") != NULL);
    assert(strstr(tr.msl_source, "texture_buffer<float> t0") != NULL);
    assert(strstr(tr.msl_source, "threadgroup uint g0[16u]") != NULL);
    assert(strstr(tr.msl_source, "as_type<float>(-as_type<int>(") != NULL);
    assert(strstr(tr.msl_source, "uint4(_gidx, 0u, 0u, 0u)") != NULL);
    assert(strstr(tr.msl_source, "(1.0 / (") != NULL);
    assert(strstr(tr.msl_source, "threadgroup_barrier") != NULL);
    free(tr.msl_source);

    /* 10c. DXBC SM5: 32 SRV slots, UAV tex at 32+k, TGSM g8, ld_structured swizzle,
     * typed RWBuffer atomic without >> 2, FIRSTBIT_HI/LO zero check, SAMPLE_C_LZ _dxbc_cmp. */
    uint32_t cs2_toks[] = {
        0x00050050U, 0U,
        (3U << 24) | 88U | (2U << 11), 0x00107000U, 20U, /* DCL_RESOURCE t20 2D */
        (4U << 24) | 162U, 0x00107000U, 19U, 16U, /* DCL_RESOURCE_STRUCTURED t19, stride=16 */
        (4U << 24) | 156U | (2U << 11), 0x0011E000U, 0U, 0x00005555U, /* DCL_UAV_TYPED u0 2D */
        (4U << 24) | 156U | (1U << 11), 0x0011E000U, 1U, 0x00004444U, /* DCL_UAV_TYPED u1 Buffer */
        (4U << 24) | 159U, 0x0011F000U, 8U, 64U, /* DCL_TGSM_RAW g8, 64 bytes */
        (3U << 24) | 90U, 0x00106000U, 0U, /* DCL_SAMPLER s0 */
        (4U << 24) | 155U, 8U, 8U, 1U, /* DCL_THREAD_GROUP 8,8,1 */
        (5U << 24) | 135U, 0x00100012U, 0U, 0x0010000AU, 0U, /* firstbit_hi r0.x, r0.x */
        (5U << 24) | 136U, 0x00100022U, 0U, 0x0010000AU, 0U, /* firstbit_lo r0.y, r0.x */
        (9U << 24) | 167U, 0x00100012U, 0U, 0x0010000AU, 0U, 0x0010001AU, 0U, 0x0010703AU, 19U, /* ld_structured r0.x, r0.x, r0.y, t19.w */
        (7U << 24) | 173U, 0x0011E000U, 1U, 0x0010000AU, 0U, 0x0010001AU, 0U, /* atomic_iadd u1, r0.x, r0.y */
        (10U << 24) | 71U, 0x00100012U, 0U, 0x00100046U, 0U, 0x0010700AU, 20U, 0x00106000U, 0U, 0x0010002AU, 0U, /* sample_c_lz r0.x, r0.xyxx, t20.x, s0, r0.z */
        (1U << 24) | 62U /* ret */
    };
    cs2_toks[1] = (uint32_t)(sizeof(cs2_toks) / 4);
    uint8_t cs2_dxbc[320];
    memset(cs2_dxbc, 0, sizeof(cs2_dxbc));
    memcpy(cs2_dxbc, "DXBC", 4);
    W32((uint64_t)(uintptr_t)cs2_dxbc + 28, 1);
    W32((uint64_t)(uintptr_t)cs2_dxbc + 32, 36);
    memcpy(cs2_dxbc + 36, "SHEX", 4);
    W32((uint64_t)(uintptr_t)cs2_dxbc + 40, (uint32_t)sizeof(cs2_toks));
    memcpy(cs2_dxbc + 44, cs2_toks, sizeof(cs2_toks));
    assert(dxbc_to_msl(cs2_dxbc, 44 + sizeof(cs2_toks), &tr) == 0 && tr.msl_source != NULL);
    assert(strstr(tr.msl_source, "t20 [[texture(20)]]") != NULL);
    assert(strstr(tr.msl_source, "ut0 [[texture(32)]]") != NULL);
    assert(strstr(tr.msl_source, "threadgroup uint g8[16u]") != NULL);
    assert(strstr(tr.msl_source, "0xFFFFFFFFu") != NULL);
    assert(strstr(tr.msl_source, "tb19[_bo + 3u]") != NULL);
    assert(strstr(tr.msl_source, "{ uint _bo = as_type<uint>((r0).x);") != NULL);
    assert(tr.uses_cmp_samp == 1 && tr.cmp_samp_slot != 0xFF);
    assert(strstr(tr.msl_source, "_dxbc_pcf(_scmp[0], ((r0).z), t20, s0, ") != NULL);
    free(tr.msl_source);

    /* 10d. DXBC fmt_dst_lane (indexable temp x0[0]) + 3-index operand skipping. */
    uint32_t cs3_toks[] = {
        0x00050050U, 0U,
        (4U << 24) | 105U, 0U, 2U, 4U, /* DCL_INDEXABLE_TEMP x0[2], 4 */
        (4U << 24) | 155U, 1U, 1U, 1U, /* DCL_THREAD_GROUP 1,1,1 */
        (12U << 24) | 138U,
            0x00203032U, 0U, 0U,        /* x0[0].xy */
            0x0030000AU, 0U, 99U, 77U,  /* 3-index r0.x (extra idx 77 must be consumed) */
            0x0010001AU, 2U,            /* r2.y */
            0x0010002AU, 3U,            /* r3.z */
        (1U << 24) | 62U /* ret */
    };
    cs3_toks[1] = (uint32_t)(sizeof(cs3_toks) / 4);
    uint8_t cs3_dxbc[256];
    memset(cs3_dxbc, 0, sizeof(cs3_dxbc));
    memcpy(cs3_dxbc, "DXBC", 4);
    W32((uint64_t)(uintptr_t)cs3_dxbc + 28, 1);
    W32((uint64_t)(uintptr_t)cs3_dxbc + 32, 36);
    memcpy(cs3_dxbc + 36, "SHEX", 4);
    W32((uint64_t)(uintptr_t)cs3_dxbc + 40, (uint32_t)sizeof(cs3_toks));
    memcpy(cs3_dxbc + 44, cs3_toks, sizeof(cs3_toks));
    assert(dxbc_to_msl(cs3_dxbc, 44 + sizeof(cs3_toks), &tr) == 0 && tr.msl_source != NULL);
    assert(strstr(tr.msl_source, "x0[0].x = _t.x;") != NULL);
    assert(strstr(tr.msl_source, "x0[0].y = _t.y;") != NULL);
    assert(strstr(tr.msl_source, "((r2).y)") != NULL);
    assert(strstr(tr.msl_source, "((r3).z)") != NULL);
    free(tr.msl_source);

    /* 10e. DXBC SM5: NOP, SAMPLE_POS, SAMPLE_INFO_uint, BUFINFO (_buf_sz), undeclared u5 raw ld/store guards. */
    uint32_t cs4_toks[] = {
        0x00050050U, 0U,
        (4U << 24) | 162U, 0x00107000U, 0U, 16U,                         /* DCL_RESOURCE_STRUCTURED t0, stride=16 */
        (3U << 24) | 157U, 0x0011E000U, 0U,                              /* DCL_UAV_RAW u0 */
        (4U << 24) | 155U, 1U, 1U, 1U,                                   /* DCL_THREAD_GROUP 1,1,1 */
        (1U << 24) | 58U,                                                /* nop */
        (7U << 24) | 110U, 0x00100032U, 0U, 0x00107E46U, 0U, 0x0010000AU, 0U, /* sample_pos r0.xy, t0.xyzw, r0.x */
        (5U << 24) | 111U | (1U << 11), 0x00100012U, 0U, 0x0010700AU, 0U,/* sample_info_uint r0.x, t0.x */
        (5U << 24) | 121U, 0x00100012U, 0U, 0x0010700AU, 0U,             /* bufinfo r0.x, t0.x (0x79) */
        (5U << 24) | 121U, 0x00100022U, 0U, 0x0011E00AU, 0U,             /* bufinfo r0.y, u0.x (0x79) */
        (7U << 24) | 165U, 0x00100012U, 0U, 0x0010000AU, 0U, 0x0011E00AU, 5U, /* ld_raw r0.x, r0.x, u5.x */
        (7U << 24) | 166U, 0x0011E012U, 5U, 0x0010000AU, 0U, 0x0010000AU, 0U, /* store_raw u5.x, r0.x, r0.x */
        (1U << 24) | 62U                                                 /* ret */
    };
    cs4_toks[1] = (uint32_t)(sizeof(cs4_toks) / 4);
    uint8_t cs4_dxbc[256];
    memset(cs4_dxbc, 0, sizeof(cs4_dxbc));
    memcpy(cs4_dxbc, "DXBC", 4);
    W32((uint64_t)(uintptr_t)cs4_dxbc + 28, 1);
    W32((uint64_t)(uintptr_t)cs4_dxbc + 32, 36);
    memcpy(cs4_dxbc + 36, "SHEX", 4);
    W32((uint64_t)(uintptr_t)cs4_dxbc + 40, (uint32_t)sizeof(cs4_toks));
    memcpy(cs4_dxbc + 44, cs4_toks, sizeof(cs4_toks));
    assert(dxbc_to_msl(cs4_dxbc, 44 + sizeof(cs4_toks), &tr) == 0 && tr.msl_source != NULL);
    assert(tr.uses_bufinfo == 1 && tr.bufinfo_slot != 0xFF);
    assert(strstr(tr.msl_source, "constant uint *_buf_sz") != NULL);
    assert(strstr(tr.msl_source, "_buf_sz[0u]") != NULL);
    assert(strstr(tr.msl_source, "_buf_sz[32u]") != NULL);
    assert(strstr(tr.msl_source, "uint4(1u, 0u, 0u, 0u)") != NULL);
    assert(strstr(tr.msl_source, "u5[") == NULL);
    free(tr.msl_source);

    /* 10f. Real waitable timers (CreateWaitableTimerExW / SetWaitableTimer / WaitForSingleObject / CancelWaitableTimer). */
    void *tm_ud = NULL;
    RTShimFn fn_cwt = rt_find_shim("CreateWaitableTimerExW", &tm_ud);
    RTShimFn fn_swt = rt_find_shim("SetWaitableTimer", &tm_ud);
    RTShimFn fn_can = rt_find_shim("CancelWaitableTimer", &tm_ud);
    RTShimFn fn_wfs = rt_find_shim("WaitForSingleObject", &tm_ud);
    RTShimFn fn_cls = rt_find_shim("CloseHandle", &tm_ud);
    assert(fn_cwt && fn_swt && fn_can && fn_wfs && fn_cls);
    g_cpu.rcx = 0; g_cpu.rdx = 0; g_cpu.r8 = 0; g_cpu.r9 = 0; /* auto-reset timer */
    fn_cwt(&g_cpu, NULL);
    uint64_t h_tm = g_cpu.rax;
    assert(h_tm != 0 && h_tm != 1 && h_tm != ~0ULL && (h_tm & 3ULL) == 0);
    int64_t rel_due = -200000LL; /* 20ms relative */
    g_cpu.rcx = h_tm; g_cpu.rdx = (uint64_t)(uintptr_t)&rel_due; g_cpu.r8 = 0;
    fn_swt(&g_cpu, NULL);
    assert(g_cpu.rax == 1);
    g_cpu.rcx = h_tm; g_cpu.rdx = 0; /* not due yet */
    fn_wfs(&g_cpu, NULL);
    assert(g_cpu.rax == 0x102);
    g_cpu.rcx = h_tm; g_cpu.rdx = 2000; /* wait until fired */
    fn_wfs(&g_cpu, NULL);
    assert(g_cpu.rax == 0);
    g_cpu.rcx = h_tm; g_cpu.rdx = 0; /* auto-reset cleared signal */
    fn_wfs(&g_cpu, NULL);
    assert(g_cpu.rax == 0x102);
    rel_due = -5000000LL; /* 500ms, cancel before firing */
    g_cpu.rcx = h_tm; g_cpu.rdx = (uint64_t)(uintptr_t)&rel_due; g_cpu.r8 = 0;
    fn_swt(&g_cpu, NULL);
    g_cpu.rcx = h_tm; fn_can(&g_cpu, NULL);
    assert(g_cpu.rax == 1);
    g_cpu.rcx = h_tm; g_cpu.rdx = 15; fn_wfs(&g_cpu, NULL);
    assert(g_cpu.rax == 0x102);
    g_cpu.rcx = h_tm; fn_cls(&g_cpu, NULL);

    /* 10g. Priority 1-3 regressions: VS buf slot >= 16, SV_Coverage != _gidx, SWITCH cf_depth,
     * recursive SRWLOCK shared, zero-init _Mtx/_Cnd_timedwait, CP1252, WinHttpCrackUrl, SignalObjectAndWait. */
    uint32_t vs_cb_toks[] = {
        0x00010050U, 0U,
        (4U << 24) | 89U, 0x00208000U, 0U, 1U, /* DCL_CONSTANT_BUFFER cb0[1] */
        (1U << 24) | 62U /* ret */
    };
    vs_cb_toks[1] = (uint32_t)(sizeof(vs_cb_toks) / 4);
    uint8_t vs_cb_dxbc[128];
    memset(vs_cb_dxbc, 0, sizeof(vs_cb_dxbc));
    memcpy(vs_cb_dxbc, "DXBC", 4);
    W32((uint64_t)(uintptr_t)vs_cb_dxbc + 28, 1);
    W32((uint64_t)(uintptr_t)vs_cb_dxbc + 32, 36);
    memcpy(vs_cb_dxbc + 36, "SHEX", 4);
    W32((uint64_t)(uintptr_t)vs_cb_dxbc + 40, (uint32_t)sizeof(vs_cb_toks));
    memcpy(vs_cb_dxbc + 44, vs_cb_toks, sizeof(vs_cb_toks));
    assert(dxbc_to_msl(vs_cb_dxbc, 44 + sizeof(vs_cb_toks), &tr) == 0 && tr.cb_buf_n == 1 && tr.cb_buf_slot[0] >= 16);
    free(tr.msl_source);

    uint32_t ps2_toks[] = {
        0x00000050U, 0U,
        (2U << 24) | 104U, 1U,                                       /* DCL_TEMPS 1 */
        (4U << 24) | 54U, 0x00100012U, 0U, 0x0002300AU,              /* mov r0.x, vCoverage (reg_type=35) */
        (3U << 24) | 76U, 0x0010000AU, 0U,                           /* switch r0.x */
        (1U << 24) | 62U,                                            /* ret (inside switch: must not suppress trailing return) */
        (1U << 24) | 23U,                                            /* endswitch */
        (1U << 24) | 62U                                             /* ret */
    };
    ps2_toks[1] = (uint32_t)(sizeof(ps2_toks) / 4);
    uint8_t ps2_dxbc[160];
    memset(ps2_dxbc, 0, sizeof(ps2_dxbc));
    memcpy(ps2_dxbc, "DXBC", 4);
    W32((uint64_t)(uintptr_t)ps2_dxbc + 28, 1);
    W32((uint64_t)(uintptr_t)ps2_dxbc + 32, 36);
    memcpy(ps2_dxbc + 36, "SHEX", 4);
    W32((uint64_t)(uintptr_t)ps2_dxbc + 40, (uint32_t)sizeof(ps2_toks));
    memcpy(ps2_dxbc + 44, ps2_toks, sizeof(ps2_toks));
    assert(dxbc_to_msl(ps2_dxbc, 44 + sizeof(ps2_toks), &tr) == 0 && tr.msl_source != NULL);
    assert(strstr(tr.msl_source, "_gidx") == NULL);
    assert(strstr(tr.msl_source, "0xFFFFFFFFu") != NULL);
    /* Two returns: one inside switch, one at top-level. */
    const char *r1 = strstr(tr.msl_source, "return o0;");
    assert(r1 != NULL && strstr(r1 + 10, "return o0;") != NULL);
    free(tr.msl_source);

    /* Recursive SRWLOCK shared acquisitions must not deadlock. */
    uint64_t srw = 0;
    RTShimFn fn_srw_init = rt_find_shim("InitializeSRWLock", &tm_ud);
    RTShimFn fn_srw_sh   = rt_find_shim("AcquireSRWLockShared", &tm_ud);
    RTShimFn fn_srw_tsh  = rt_find_shim("TryAcquireSRWLockShared", &tm_ud);
    RTShimFn fn_srw_rsh  = rt_find_shim("ReleaseSRWLockShared", &tm_ud);
    RTShimFn fn_srw_tex  = rt_find_shim("TryAcquireSRWLockExclusive", &tm_ud);
    RTShimFn fn_srw_rex  = rt_find_shim("ReleaseSRWLockExclusive", &tm_ud);
    assert(fn_srw_init && fn_srw_sh && fn_srw_tsh && fn_srw_rsh && fn_srw_tex && fn_srw_rex);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_init(&g_cpu, NULL);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_sh(&g_cpu, NULL);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_tsh(&g_cpu, NULL); assert(g_cpu.rax == 1);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_tex(&g_cpu, NULL); assert(g_cpu.rax == 0);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_rsh(&g_cpu, NULL);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_rsh(&g_cpu, NULL);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_tex(&g_cpu, NULL); assert(g_cpu.rax == 1);
    g_cpu.rcx = (uint64_t)(uintptr_t)&srw; fn_srw_rex(&g_cpu, NULL);

    /* Zero-init MSVC _Mtx_t / _Cnd_t + _Cnd_timedwait timeout. */
    uint64_t m_zero[10] = {0}, c_zero[10] = {0};
    RTShimFn fn_mlk = rt_find_shim("_Mtx_lock", &tm_ud);
    RTShimFn fn_mul = rt_find_shim("_Mtx_unlock", &tm_ud);
    RTShimFn fn_ctw = rt_find_shim("_Cnd_timedwait", &tm_ud);
    RTShimFn fn_mds = rt_find_shim("_Mtx_destroy_in_situ", &tm_ud);
    RTShimFn fn_cds = rt_find_shim("_Cnd_destroy_in_situ", &tm_ud);
    assert(fn_mlk && fn_mul && fn_ctw && fn_mds && fn_cds);
    g_cpu.rcx = (uint64_t)(uintptr_t)m_zero; fn_mlk(&g_cpu, NULL); assert(g_cpu.rax == 0);
    struct { int64_t sec; int32_t nsec; int32_t pad; } xt = { (int64_t)time(NULL), 0, 0 };
    g_cpu.rcx = (uint64_t)(uintptr_t)c_zero; g_cpu.rdx = (uint64_t)(uintptr_t)m_zero; g_cpu.r8 = (uint64_t)(uintptr_t)&xt;
    fn_ctw(&g_cpu, NULL); assert(g_cpu.rax == 2); /* _Thrd_timedout */
    g_cpu.rcx = (uint64_t)(uintptr_t)m_zero; fn_mul(&g_cpu, NULL); assert(g_cpu.rax == 0);
    g_cpu.rcx = (uint64_t)(uintptr_t)c_zero; fn_cds(&g_cpu, NULL);
    g_cpu.rcx = (uint64_t)(uintptr_t)m_zero; fn_mds(&g_cpu, NULL);

    /* CP1252 0x80 -> U+20AC (Euro sign). */
    RTShimFn fn_mbw = rt_find_shim("MultiByteToWideChar", &tm_ud);
    assert(fn_mbw);
    uint8_t mb_euro = 0x80; uint16_t wc_euro = 0;
    uint8_t mbw_stk[64] = {0};
    CPU64 mcpu = g_cpu;
    mcpu.rsp = (uint64_t)(uintptr_t)mbw_stk;
    mcpu.rcx = 1252; mcpu.rdx = 0; mcpu.r8 = (uint64_t)(uintptr_t)&mb_euro; mcpu.r9 = 1;
    W64(mcpu.rsp + 0x28, (uint64_t)(uintptr_t)&wc_euro); W64(mcpu.rsp + 0x30, 1);
    fn_mbw(&mcpu, NULL); assert(mcpu.rax == 1 && wc_euro == 0x20AC);

    /* WinHttpCrackUrl on HTTPS URL with port, path, and query. */
    RTShimFn fn_cu = rt_find_shim("WinHttpCrackUrl", &tm_ud);
    assert(fn_cu);
    const char *u_ascii = "https://example.com:8443/api/v1?x=1";
    uint16_t u_w[64] = {0}, u_host[32] = {0}, u_path[32] = {0}, u_ext[32] = {0};
    for (size_t i = 0; u_ascii[i]; i++) u_w[i] = (uint8_t)u_ascii[i];
    uint8_t uc[104] = {0};
    W32((uint64_t)(uintptr_t)uc + 0, 104);
    W64((uint64_t)(uintptr_t)uc + 24, (uint64_t)(uintptr_t)u_host); W32((uint64_t)(uintptr_t)uc + 32, 32);
    W64((uint64_t)(uintptr_t)uc + 72, (uint64_t)(uintptr_t)u_path); W32((uint64_t)(uintptr_t)uc + 80, 32);
    W64((uint64_t)(uintptr_t)uc + 88, (uint64_t)(uintptr_t)u_ext);  W32((uint64_t)(uintptr_t)uc + 96, 32);
    g_cpu.rcx = (uint64_t)(uintptr_t)u_w; g_cpu.rdx = 0; g_cpu.r8 = 0; g_cpu.r9 = (uint64_t)(uintptr_t)uc;
    fn_cu(&g_cpu, NULL);
    assert(g_cpu.rax == 1 && R32((uint64_t)(uintptr_t)uc + 20) == 2 && R16((uint64_t)(uintptr_t)uc + 36) == 8443);
    assert(u_host[0] == 'e' && u_path[0] == '/' && u_ext[0] == '?');

    /* SignalObjectAndWait on auto-reset event. */
    RTShimFn fn_cev = rt_find_shim("CreateEventA", &tm_ud);
    RTShimFn fn_sow = rt_find_shim("SignalObjectAndWait", &tm_ud);
    assert(fn_cev && fn_sow);
    g_cpu.rcx = 0; g_cpu.rdx = 0; g_cpu.r8 = 0; g_cpu.r9 = 0;
    fn_cev(&g_cpu, NULL);
    uint64_t h_ev = g_cpu.rax;
    g_cpu.rcx = h_ev; g_cpu.rdx = h_ev; g_cpu.r8 = 100; g_cpu.r9 = 0;
    fn_sow(&g_cpu, NULL); assert(g_cpu.rax == 0);
    g_cpu.rcx = h_ev; fn_cls(&g_cpu, NULL);

    /* 11. Dynamic x86_64 thunk fallback, VEH + RtlCaptureContext, POSIX DNS, thread cleanup, CRC32C */
    uint8_t thunk1[32] = {
        0x48, 0x83, 0xE9, 0x10, /* sub rcx, 0x10 */
        0x89, 0xC8,             /* mov eax, ecx  */
        0x01, 0xD0,             /* add eax, edx  */
        0xC3                    /* ret           */
    };
    uint64_t t1_res = rt_invoke_win64(&g_cpu, (uint64_t)(uintptr_t)thunk1, 50, 8, 0, 0, 0, 0);
    assert(t1_res == 42);

    /* Dynamic thunk jumping directly into a registered shim (mov rax, imm64; jmp rax) */
    uint64_t rdt_shim = rt_alloc_dynamic_thunk("test_thunk_target", rt_find_shim("RtlDllShutdownInProgress", &d3d_ud), NULL);
    uint8_t thunk2[32] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
    memcpy(thunk2 + 2, &rdt_shim, 8);
    assert(rt_invoke_win64(&g_cpu, (uint64_t)(uintptr_t)thunk2, 0, 0, 0, 0, 0, 0) == 0);

    /* VEH handler thunk: records exception code from [rcx]->ExceptionRecord->ExceptionCode and returns -1 */
    uint32_t veh_seen_code = 0;
    uint8_t veh_thunk[32] = {
        0x48, 0x8B, 0x01,                   /* mov rax, [rcx] (ExceptionRecord) */
        0x8B, 0x00,                         /* mov eax, [rax] (ExceptionCode)   */
        0x48, 0xBA, 0,0,0,0,0,0,0,0,        /* mov rdx, &veh_seen_code          */
        0x89, 0x02,                         /* mov [rdx], eax                   */
        0xB8, 0xFF, 0xFF, 0xFF, 0xFF,       /* mov eax, -1 (CONTINUE_EXECUTION) */
        0xC3                                /* ret                              */
    };
    uint64_t seen_va = (uint64_t)(uintptr_t)&veh_seen_code;
    memcpy(veh_thunk + 7, &seen_va, 8);
    call_shim("AddVectoredExceptionHandler", 1, (uint64_t)(uintptr_t)veh_thunk, 0, 0, 0);
    uint64_t veh_h = g_cpu.rax;
    assert(veh_h != 0);
    call_shim("RaiseException", 0xE06D7363U, 0, 0, 0, 0);
    assert(veh_seen_code == 0xE06D7363U);
    call_shim("RemoveVectoredExceptionHandler", veh_h, 0, 0, 0, 0);
    assert(g_cpu.rax == 1);

    uint8_t ctx_buf[1232] = {0};
    call_shim("RtlCaptureContext", (uint64_t)(uintptr_t)ctx_buf, 0, 0, 0, 0);
    assert(R32((uint64_t)(uintptr_t)ctx_buf + 0x30) == 0x0010001FU);

    test_winsock();
    test_winhttp_bcrypt();
    {   /* Failed file calls must set GetLastError: .NET's File.Exists depends on it. */
        uint8_t fad[36];
        WSK("SetLastError", 0);
        assert(WSK("GetFileAttributesExW", P(u"build\\no_such_file.txt"), 0, P(fad)) == 0 && WSK("GetLastError", 0) == 2);
        assert((uint32_t)WSK("GetFileAttributesW", P(u"no_such_dir\\x.txt"), 0) == 0xFFFFFFFFU && WSK("GetLastError", 0) == 3);
        assert(WSK("GetFileAttributesExW", P(u"Makefile"), 0, P(fad)) == 1 && R32(P(fad) + 32) > 0 && R64(P(fad) + 20) != 0);
    }

    /* Real POSIX DNS (getaddrinfo + freeaddrinfo + gethostbyname) */
    uint64_t ai_res = 0;
    call_shim("getaddrinfo", (uint64_t)(uintptr_t)"127.0.0.1", (uint64_t)(uintptr_t)"80", 0, (uint64_t)(uintptr_t)&ai_res, 0);
    assert(g_cpu.rax == 0 && ai_res != 0 && R32(ai_res + 4) == 2 /* AF_INET */);
    call_shim("freeaddrinfo", ai_res, 0, 0, 0, 0);
    call_shim("gethostbyname", (uint64_t)(uintptr_t)"localhost", 0, 0, 0, 0);
    assert(g_cpu.rax != 0 && R16(g_cpu.rax + 16) == 2 /* AF_INET */);

    /* Thread CPU init + destroy lifecycle & CRC32C check */
    CPU64 tmp_cpu;
    rt_init_thread_cpu(&tmp_cpu, 65536);
    assert(tmp_cpu.rsp != 0 && tmp_cpu.rt_thread_allocs != NULL);
    rt_destroy_thread_cpu(&tmp_cpu);
    assert(tmp_cpu.rt_thread_allocs == NULL);
    uint32_t crc = rt_crc32c(0xFFFFFFFFU, 0x3837363534333231ULL, 8);
    crc = rt_crc32c(crc, (uint64_t)'9', 1) ^ 0xFFFFFFFFU;
    assert(crc == 0xE3069283U); /* RFC 3720 CRC32C("123456789") */

    /* Win32 compat shims (LocalAlloc, lstrcmpiW, Rect, Path*W, GUID/CLSID, DWM, timeGetTime, inet_ntop, GetAddrInfoW, oleaut32#8) */
    call_shim("LocalAlloc", 0x40, 32, 0, 0, 0);
    assert(g_cpu.rax != 0);
    call_shim("LocalFree", g_cpu.rax, 0, 0, 0, 0);
    uint16_t wa[] = { 'H','e','l','l','o',0 }, wb[] = { 'h','E','L','L','O',0 };
    call_shim("lstrcmpiW", (uint64_t)(uintptr_t)wa, (uint64_t)(uintptr_t)wb, 0, 0, 0);
    assert(g_cpu.rax == 0);
    int32_t rc1[4] = { 10, 20, 50, 60 }, rc2[4] = { 30, 40, 80, 90 }, rco[4] = {0};
    call_shim("InflateRect", (uint64_t)(uintptr_t)rc1, 5, 5, 0, 0);
    assert(rc1[0] == 5 && rc1[1] == 15 && rc1[2] == 55 && rc1[3] == 65);
    call_shim("IntersectRect", (uint64_t)(uintptr_t)rco, (uint64_t)(uintptr_t)rc1, (uint64_t)(uintptr_t)rc2, 0, 0);
    assert(g_cpu.rax == 1 && rco[0] == 30 && rco[1] == 40 && rco[2] == 55 && rco[3] == 65);
    uint16_t wp[] = { 'C',':','\\','a','\\','f','o','o','.','t','x','t',0 };
    uint16_t wpat[] = { '*','.','T','X','T',0 };
    call_shim("PathFindFileNameW", (uint64_t)(uintptr_t)wp, 0, 0, 0, 0);
    assert((uint16_t *)(uintptr_t)g_cpu.rax == wp + 5);
    call_shim("PathFindExtensionW", (uint64_t)(uintptr_t)wp, 0, 0, 0, 0);
    assert((uint16_t *)(uintptr_t)g_cpu.rax == wp + 8);
    call_shim("PathMatchSpecW", (uint64_t)(uintptr_t)wp, (uint64_t)(uintptr_t)wpat, 0, 0, 0);
    assert(g_cpu.rax == 1);
    uint8_t guid[16] = {0};
    call_shim("CoCreateGuid", (uint64_t)(uintptr_t)guid, 0, 0, 0, 0);
    assert(g_cpu.rax == 0 && (guid[7] & 0xF0) == 0x40 && (guid[8] & 0xC0) == 0x80);
    uint16_t wclsid[] = { '{','1','2','3','4','5','6','7','8','-','9','a','b','c','-','d','e','f','0','-','1','1','2','2','-','3','3','4','4','5','5','6','6','7','7','8','8','}',0 };
    uint8_t clsid[16] = {0};
    call_shim("CLSIDFromString", (uint64_t)(uintptr_t)wclsid, (uint64_t)(uintptr_t)clsid, 0, 0, 0);
    assert(g_cpu.rax == 0 && R32((uint64_t)(uintptr_t)clsid) == 0x12345678U && clsid[15] == 0x88);
    uint32_t dwm_on = 0;
    call_shim("DwmIsCompositionEnabled", (uint64_t)(uintptr_t)&dwm_on, 0, 0, 0, 0);
    assert(g_cpu.rax == 0 && dwm_on == 1);
    uint8_t ip4[4] = { 127, 0, 0, 1 }; char ipbuf[32] = {0};
    call_shim("inet_ntop", 2, (uint64_t)(uintptr_t)ip4, (uint64_t)(uintptr_t)ipbuf, sizeof(ipbuf), 0);
    assert(g_cpu.rax != 0 && strcmp(ipbuf, "127.0.0.1") == 0);
    uint16_t wloc[] = { '1','2','7','.','0','.','0','.','1',0 };
    uint64_t aiw = 0;
    call_shim("GetAddrInfoW", (uint64_t)(uintptr_t)wloc, 0, 0, (uint64_t)(uintptr_t)&aiw, 0);
    assert(g_cpu.rax == 0 && aiw != 0 && R32(aiw + 4) == 2);
    call_shim("FreeAddrInfoW", aiw, 0, 0, 0, 0);
    uint8_t var24[24]; memset(var24, 0xAA, sizeof(var24));
    call_shim("oleaut32.dll!#8", (uint64_t)(uintptr_t)var24, 0, 0, 0, 0);
    assert(R16((uint64_t)(uintptr_t)var24) == 0); /* VariantInit sets VT_EMPTY */

    /* SM6 DXIL LLVM 3.7 bitcode parser + translator test (dx.op.loadInput + fadd 0.5 + dx.op.storeOutput) */
    {
        uint8_t bc[512]; memset(bc, 0, sizeof(bc));
        size_t bpos = 0;
        #define PB(val, nb) do { uint64_t _v=(val); for (unsigned _i=0; _i<(nb); _i++) { if ((_v>>_i)&1U) bc[bpos>>3] |= (uint8_t)(1U<<(bpos&7)); bpos++; } } while(0)
        #define PVBR(val, w) do { uint64_t _v=(val), _m=(1ULL<<((w)-1))-1ULL; do { uint64_t _c=_v&_m; _v>>=((w)-1); if (_v) _c|=(1ULL<<((w)-1)); PB(_c, w); } while(_v); } while(0)
        #define PALIGN32() do { while (bpos & 31) bpos++; } while(0)
        /* LLVM BC magic */
        bc[0]='B'; bc[1]='C'; bc[2]=0xC0; bc[3]=0xDE; bpos = 32;
        /* ENTER_SUBBLOCK MODULE_BLOCK (id=8, abbrev_len=2) */
        PB(1, 2); PVBR(8, 8); PVBR(2, 4); PALIGN32();
        size_t mod_len_pos = bpos; PB(0, 32);
        /* TYPE_BLOCK (17): type0=int(7), type1=float(3) */
        PB(1, 2); PVBR(17, 8); PVBR(2, 4); PALIGN32();
        size_t tb_len = bpos; PB(0, 32);
        PB(3, 2); PVBR(7, 6); PVBR(1, 6); PVBR(32, 6); /* INTEGER 32 */
        PB(3, 2); PVBR(3, 6); PVBR(0, 6);              /* FLOAT */
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + tb_len/8), (uint32_t)((bpos - tb_len - 32)/32));
        /* MODULE_CODE_FUNCTION (8) x2: vid 0 = loadInput, vid 1 = storeOutput */
        PB(3, 2); PVBR(8, 6); PVBR(0, 6);
        PB(3, 2); PVBR(8, 6); PVBR(0, 6);
        /* CONSTANTS_BLOCK (11): vid2=i32(4), vid3=i32(1), vid4=i32(0), vid5=i32(5), vid6=f32(0.5) */
        PB(1, 2); PVBR(11, 8); PVBR(2, 4); PALIGN32();
        size_t cb_len = bpos; PB(0, 32);
        PB(3, 2); PVBR(1, 6); PVBR(1, 6); PVBR(0, 6);  /* SETTYPE 0 (int) */
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(8, 6);  /* i32 4 (zigzag 8) */
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(2, 6);  /* i32 1 (zigzag 2) */
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(0, 6);  /* i32 0 (zigzag 0) */
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(10, 6); /* i32 5 (zigzag 10) */
        PB(3, 2); PVBR(1, 6); PVBR(1, 6); PVBR(1, 6);  /* SETTYPE 1 (float) */
        PB(3, 2); PVBR(6, 6); PVBR(1, 6); PVBR(0x3F000000U, 6); /* f32 0.5 */
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + cb_len/8), (uint32_t)((bpos - cb_len - 32)/32));
        /* FUNCTION_BLOCK (12): cur vid=7 -> loadInput(4, row=1, idx=0, col=0) => vid7; fadd(vid7, 0.5[vid6]) => vid8; storeOutput(5, row=0, idx=0, col=0, vid8) */
        PB(1, 2); PVBR(12, 8); PVBR(2, 4); PALIGN32();
        size_t fb_len = bpos; PB(0, 32);
        /* CALL loadInput: [0, 0, rel(fn0=7), rel(op4=5), rel(row1=4), rel(0=3), rel(col0=3)] */
        PB(3, 2); PVBR(34, 6); PVBR(7, 6); PVBR(0, 6); PVBR(0, 6); PVBR(7, 6); PVBR(5, 6); PVBR(4, 6); PVBR(3, 6); PVBR(3, 6);
        /* BINOP fadd (cur=8): [rel(vid7=1), rel(vid6=2), op=0(add)] => vid8 */
        PB(3, 2); PVBR(2, 6); PVBR(3, 6); PVBR(1, 6); PVBR(2, 6); PVBR(0, 6);
        /* CALL storeOutput (cur=9): [0, 0, rel(fn1=8), rel(op5=4), rel(row0=5), rel(0=5), rel(col0=5), rel(vid8=1)] */
        PB(3, 2); PVBR(34, 6); PVBR(8, 6); PVBR(0, 6); PVBR(0, 6); PVBR(8, 6); PVBR(4, 6); PVBR(5, 6); PVBR(5, 6); PVBR(5, 6); PVBR(1, 6);
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + fb_len/8), (uint32_t)((bpos - fb_len - 32)/32));
        /* END MODULE_BLOCK */
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + mod_len_pos/8), (uint32_t)((bpos - mod_len_pos - 32)/32));
        #undef PB
        #undef PVBR
        #undef PALIGN32

        size_t bc_bytes = bpos / 8;
        uint8_t dxil_chunk[600]; memset(dxil_chunk, 0, sizeof(dxil_chunk));
        W32((uint64_t)(uintptr_t)(dxil_chunk + 0), 0x00000060U); /* ps_6_0 */
        W32((uint64_t)(uintptr_t)(dxil_chunk + 8), 0x4C495844U); /* 'DXIL' */
        W32((uint64_t)(uintptr_t)(dxil_chunk + 16), 16U);        /* BitcodeOffset */
        W32((uint64_t)(uintptr_t)(dxil_chunk + 20), (uint32_t)bc_bytes);
        memcpy(dxil_chunk + 24, bc, bc_bytes);

        DxbcTranslated dt; memset(&dt, 0, sizeof(dt));
        dt.num_inputs = 2;
        strcpy(dt.inputs[0].semantic, "SV_POSITION"); dt.inputs[0].sys_val = 1; dt.inputs[0].reg = 0;
        strcpy(dt.inputs[1].semantic, "COLOR"); dt.inputs[1].reg = 1;
        dt.num_outputs = 1;
        strcpy(dt.outputs[0].semantic, "SV_TARGET"); dt.outputs[0].reg = 0;
        assert(dxil_to_msl(dxil_chunk, 24 + bc_bytes, &dt) == 0 && dt.msl_source != NULL);
        assert(dt.is_pixel == 1);
        assert(strstr(dt.msl_source, "in.v1.x") != NULL);
        assert(strstr(dt.msl_source, "0x3F000000u") != NULL);
        assert(strstr(dt.msl_source, "o0.x = t_8") != NULL);
        free(dt.msl_source);
    }

    /* SM6 DXIL control-flow test (CMP2 + conditional BR + PHI across 3 basic blocks) */
    {
        uint8_t bc[512]; memset(bc, 0, sizeof(bc));
        size_t bpos = 0;
        #define PB(val, nb) do { uint64_t _v=(val); for (unsigned _i=0; _i<(nb); _i++) { if ((_v>>_i)&1U) bc[bpos>>3] |= (uint8_t)(1U<<(bpos&7)); bpos++; } } while(0)
        #define PVBR(val, w) do { uint64_t _v=(val), _m=(1ULL<<((w)-1))-1ULL; do { uint64_t _c=_v&_m; _v>>=((w)-1); if (_v) _c|=(1ULL<<((w)-1)); PB(_c, w); } while(_v); } while(0)
        #define PALIGN32() do { while (bpos & 31) bpos++; } while(0)
        bc[0]='B'; bc[1]='C'; bc[2]=0xC0; bc[3]=0xDE; bpos = 32;
        PB(1, 2); PVBR(8, 8); PVBR(2, 4); PALIGN32();
        size_t mod_len_pos = bpos; PB(0, 32);
        PB(1, 2); PVBR(17, 8); PVBR(2, 4); PALIGN32();
        size_t tb_len = bpos; PB(0, 32);
        PB(3, 2); PVBR(7, 6); PVBR(1, 6); PVBR(32, 6); /* type0=i32 */
        PB(3, 2); PVBR(3, 6); PVBR(0, 6);              /* type1=float */
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + tb_len/8), (uint32_t)((bpos - tb_len - 32)/32));
        PB(3, 2); PVBR(8, 6); PVBR(0, 6); /* fn0 */
        PB(3, 2); PVBR(8, 6); PVBR(0, 6); /* fn1 */
        PB(1, 2); PVBR(11, 8); PVBR(2, 4); PALIGN32();
        size_t cb_len = bpos; PB(0, 32);
        PB(3, 2); PVBR(1, 6); PVBR(1, 6); PVBR(0, 6);
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(8, 6);  /* vid2=4 */
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(2, 6);  /* vid3=1 */
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(0, 6);  /* vid4=0 */
        PB(3, 2); PVBR(4, 6); PVBR(1, 6); PVBR(10, 6); /* vid5=5 */
        PB(3, 2); PVBR(1, 6); PVBR(1, 6); PVBR(1, 6);
        PB(3, 2); PVBR(6, 6); PVBR(1, 6); PVBR(0x3F000000U, 6); /* vid6=0.5f */
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + cb_len/8), (uint32_t)((bpos - cb_len - 32)/32));
        /* FUNCTION_BLOCK: BB0 -> CMP2 + BR(1, 2, cond); BB1 -> fadd + BR(2); BB2 -> PHI(t9/bb1, t7/bb0) + storeOutput + RET */
        PB(1, 2); PVBR(12, 8); PVBR(2, 4); PALIGN32();
        size_t fb_len = bpos; PB(0, 32);
        PB(3, 2); PVBR(1, 6); PVBR(1, 6); PVBR(3, 6); /* DECLAREBLOCKS 3 */
        /* vid7 = loadInput(4, 1, 0, 0) */
        PB(3, 2); PVBR(34, 6); PVBR(7, 6); PVBR(0, 6); PVBR(0, 6); PVBR(7, 6); PVBR(5, 6); PVBR(4, 6); PVBR(3, 6); PVBR(3, 6);
        /* vid8 = CMP2 (cur=8): [rel(vid7=1), rel(vid6=2), pred=2(ogt)] */
        PB(3, 2); PVBR(28, 6); PVBR(3, 6); PVBR(1, 6); PVBR(2, 6); PVBR(2, 6);
        /* BR (cur=9): [bb_true=1, bb_false=2, rel(vid8=1)] */
        PB(3, 2); PVBR(11, 6); PVBR(3, 6); PVBR(1, 6); PVBR(2, 6); PVBR(1, 6);
        /* BB1: vid9 = fadd (cur=9): [rel(vid7=2), rel(vid6=3), op=0] */
        PB(3, 2); PVBR(2, 6); PVBR(3, 6); PVBR(2, 6); PVBR(3, 6); PVBR(0, 6);
        /* BR unconditional to BB2 */
        PB(3, 2); PVBR(11, 6); PVBR(1, 6); PVBR(2, 6);
        /* BB2: vid10 = PHI (cur=10): [type=1(float), svbr(rel(vid9)=1 -> 2), bb1=1, svbr(rel(vid7)=3 -> 6), bb0=0] */
        PB(3, 2); PVBR(16, 6); PVBR(5, 6); PVBR(1, 6); PVBR(2, 6); PVBR(1, 6); PVBR(6, 6); PVBR(0, 6);
        /* storeOutput (cur=11): [0, 0, rel(fn1=10), rel(op5=6), rel(row0=7), rel(0=7), rel(col0=7), rel(vid10=1)] */
        PB(3, 2); PVBR(34, 6); PVBR(8, 6); PVBR(0, 6); PVBR(0, 6); PVBR(10, 6); PVBR(6, 6); PVBR(7, 6); PVBR(7, 6); PVBR(7, 6); PVBR(1, 6);
        /* RET */
        PB(3, 2); PVBR(10, 6); PVBR(0, 6);
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + fb_len/8), (uint32_t)((bpos - fb_len - 32)/32));
        PB(0, 2); PALIGN32();
        W32((uint64_t)(uintptr_t)(bc + mod_len_pos/8), (uint32_t)((bpos - mod_len_pos - 32)/32));
        #undef PB
        #undef PVBR
        #undef PALIGN32

        size_t bc_bytes = bpos / 8;
        uint8_t dxil_chunk[600]; memset(dxil_chunk, 0, sizeof(dxil_chunk));
        W32((uint64_t)(uintptr_t)(dxil_chunk + 0), 0x00000060U); /* ps_6_0 */
        W32((uint64_t)(uintptr_t)(dxil_chunk + 8), 0x4C495844U);
        W32((uint64_t)(uintptr_t)(dxil_chunk + 16), 16U);
        W32((uint64_t)(uintptr_t)(dxil_chunk + 20), (uint32_t)bc_bytes);
        memcpy(dxil_chunk + 24, bc, bc_bytes);

        DxbcTranslated dt; memset(&dt, 0, sizeof(dt));
        dt.num_inputs = 2;
        strcpy(dt.inputs[0].semantic, "SV_POSITION"); dt.inputs[0].sys_val = 1; dt.inputs[0].reg = 0;
        strcpy(dt.inputs[1].semantic, "COLOR"); dt.inputs[1].reg = 1;
        dt.num_outputs = 1;
        strcpy(dt.outputs[0].semantic, "SV_TARGET"); dt.outputs[0].reg = 0;
        assert(dxil_to_msl(dxil_chunk, 24 + bc_bytes, &dt) == 0 && dt.msl_source != NULL);
        assert(strstr(dt.msl_source, "switch (_bb)") != NULL);
        assert(strstr(dt.msl_source, "case 0u:") != NULL);
        assert(strstr(dt.msl_source, "case 1u:") != NULL);
        assert(strstr(dt.msl_source, "case 2u:") != NULL);
        assert(strstr(dt.msl_source, "_prev_bb == 1u") != NULL);
        assert(strstr(dt.msl_source, "o0.x = t_10") != NULL);
        free(dt.msl_source);
    }

    test_wait_on_address();
    test_processor_topology();
    test_desktop_name();
    test_dxbc_depth_and_gather();
    test_locked_cursor();
    test_schannel();
    test_wave_api();
    test_schannel_online();
    /* DirectInput8 + event-driven WASAPI (SetEventHandle + IAudioClock) + XAudio2.9 multi-voice test */
    {
        #define call_vt(fn, a0, a1, a2, a3, a4) (g_cpu.rax = rt_invoke_win64(&g_cpu, (fn), (a0), (a1), (a2), (a3), (a4), 0))
        uint64_t di8 = 0, kb = 0, pad = 0;
        uint8_t iid_di8w[16] = { 0x31, 0x80, 0x79, 0xBF };
        call_shim("DirectInput8Create", 0, 0x0800, (uint64_t)(uintptr_t)iid_di8w, (uint64_t)(uintptr_t)&di8, 0);
        assert(g_cpu.rax == 0 && di8 != 0);
        uint64_t vt = R64(di8);
        uint8_t g_kb[16] = { 0x61, 0x2B, 0x1D, 0x6F };
        uint8_t g_pad[16] = { 0x00, 0x00, 0x00, 0xD1 };
        call_vt(R64(vt + 3 * 8), di8, (uint64_t)(uintptr_t)g_kb, (uint64_t)(uintptr_t)&kb, 0, 0);
        assert(g_cpu.rax == 0 && kb != 0);
        call_vt(R64(vt + 3 * 8), di8, (uint64_t)(uintptr_t)g_pad, (uint64_t)(uintptr_t)&pad, 0, 0);
        assert(g_cpu.rax == 0 && pad != 0);
        uint64_t dvt = R64(pad);
        call_vt(R64(dvt + 7 * 8), pad, 0, 0, 0, 0); /* Acquire */
        assert(g_cpu.rax == 0);
        call_vt(R64(dvt + 25 * 8), pad, 0, 0, 0, 0); /* Poll */
        assert(g_cpu.rax == 0);
        uint8_t jst[80]; memset(jst, 0, sizeof(jst));
        call_vt(R64(dvt + 9 * 8), pad, sizeof(jst), (uint64_t)(uintptr_t)jst, 0, 0); /* GetDeviceState */
        assert(g_cpu.rax == 0 && R32((uint64_t)(uintptr_t)jst) == 32768U);

        /* Event-driven WASAPI: CoCreateInstance(MMDeviceEnumerator) -> IAudioClient -> SetEventHandle + IAudioClock */
        uint8_t clsid_mm[16] = { 0x95,0x03,0xDE,0xBC, 0x2F,0xE5,0x7C,0x46, 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E };
        uint8_t iid_ac[16]   = { 0x4C,0xAD,0xB9,0x1C, 0xFA,0xDB,0x32,0x4C, 0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2 };
        uint8_t iid_clk[16]  = { 0x4F,0x31,0x63,0xCD, 0xBA,0x3F,0x1B,0x4A, 0x81,0x2C,0xEF,0x96,0x35,0x87,0x28,0xE7 };
        uint64_t mme = 0, mmdev = 0, ac = 0, clk = 0;
        call_shim("CoCreateInstance", (uint64_t)(uintptr_t)clsid_mm, 0, 1, 0, (uint64_t)(uintptr_t)&mme);
        assert(g_cpu.rax == 0 && mme != 0);
        call_vt(R64(R64(mme) + 4 * 8), mme, 0, 0, (uint64_t)(uintptr_t)&mmdev, 0);
        assert(g_cpu.rax == 0 && mmdev != 0);
        call_vt(R64(R64(mmdev) + 3 * 8), mmdev, (uint64_t)(uintptr_t)iid_ac, 1, 0, (uint64_t)(uintptr_t)&ac);
        assert(g_cpu.rax == 0 && ac != 0);
        uint64_t ac_vt = R64(ac);
        call_vt(R64(ac_vt + 3 * 8), ac, 0, 0x40000, 100000, 0); /* Initialize */
        assert(g_cpu.rax == 0);
        uint64_t lat = 0;
        call_vt(R64(ac_vt + 5 * 8), ac, (uint64_t)(uintptr_t)&lat, 0, 0, 0); /* GetStreamLatency */
        assert(g_cpu.rax == 0 && lat == 100000ULL);
        call_shim("CreateEventW", 0, 0, 0, 0, 0);
        uint64_t hev = g_cpu.rax;
        assert(hev != 0);
        call_vt(R64(ac_vt + 13 * 8), ac, hev, 0, 0, 0); /* SetEventHandle */
        assert(g_cpu.rax == 0);
        call_vt(R64(ac_vt + 10 * 8), ac, 0, 0, 0, 0); /* Start */
        assert(g_cpu.rax == 0);
        call_shim("WaitForSingleObject", hev, 500, 0, 0, 0);
        assert(g_cpu.rax == 0); /* Event signaled by WASAPI! */
        call_vt(R64(ac_vt + 11 * 8), ac, 0, 0, 0, 0); /* Stop */
        call_vt(R64(ac_vt + 14 * 8), ac, (uint64_t)(uintptr_t)iid_clk, (uint64_t)(uintptr_t)&clk, 0, 0);
        assert(g_cpu.rax == 0 && clk != 0);
        uint64_t freq = 0;
        call_vt(R64(R64(clk) + 3 * 8), clk, (uint64_t)(uintptr_t)&freq, 0, 0, 0);
        assert(g_cpu.rax == 0 && freq == 48000ULL);
        call_shim("CloseHandle", hev, 0, 0, 0, 0);

        /* EnumAudioEndpoints(eAll) lists the speaker and the microphone, told apart by IMMEndpoint. FMOD reopens
         * the microphone from that list: with the speaker alone in it, recording went silent. */
        uint8_t iid_ep[16]  = { 0x88,0x97,0xE0,0x1B, 0x94,0x68,0x89,0x40, 0x85,0x86,0x9A,0x2A,0x6C,0x26,0x5A,0xC5 };
        uint8_t iid_cap[16] = { 0x64,0xBD,0xAD,0xC8, 0x1E,0xE7,0xA0,0x48, 0xA4,0xDE,0x18,0x5C,0x39,0x5C,0xD3,0x17 };
        uint64_t all = 0, mic = 0;
        uint32_t ndev = 0;
        call_vt(R64(R64(mme) + 3 * 8), mme, 2, 1, (uint64_t)(uintptr_t)&all, 0);
        assert(g_cpu.rax == 0 && all != 0);
        call_vt(R64(R64(all) + 3 * 8), all, (uint64_t)(uintptr_t)&ndev, 0, 0, 0);
        assert(ndev == 2);
        for (uint32_t i = 0; i < 2; i++) {
            uint64_t ep = 0;
            uint32_t flow = 9;
            call_vt(R64(R64(all) + 4 * 8), all, i, (uint64_t)(uintptr_t)&mic, 0, 0);
            call_vt(R64(R64(mic) + 0 * 8), mic, (uint64_t)(uintptr_t)iid_ep, (uint64_t)(uintptr_t)&ep, 0, 0);
            call_vt(R64(R64(ep) + 3 * 8), ep, (uint64_t)(uintptr_t)&flow, 0, 0, 0);
            assert(flow == i);
        }
        /* Vivox activates IAudioClient3 directly and tags the stream as communications before opening it. */
        uint8_t iid_ac3[16] = { 0x07,0xEE,0xD4,0x7E, 0x67,0x8E,0xD4,0x4C, 0x8C,0x1A,0x2B,0x7A,0x59,0x87,0xAD,0x42 };
        uint64_t ac3 = 0, ac3b = 0;
        call_vt(R64(R64(mic) + 3 * 8), mic, (uint64_t)(uintptr_t)iid_ac3, 0x17, 0, (uint64_t)(uintptr_t)&ac3);
        assert(g_cpu.rax == 0 && ac3 != 0);
        call_vt(R64(R64(ac3) + 0 * 8), ac3, (uint64_t)(uintptr_t)iid_ac3, (uint64_t)(uintptr_t)&ac3b, 0, 0);
        assert(g_cpu.rax == 0 && ac3b == ac3);
        uint32_t props[3] = { 12, 0, 3 };
        call_vt(R64(R64(ac3) + 16 * 8), ac3, (uint64_t)(uintptr_t)props, 0, 0, 0); /* SetClientProperties */
        assert(g_cpu.rax == 0);
        uint64_t mix = 0;
        uint32_t per[4] = { 0 };
        call_vt(R64(R64(ac3) + 19 * 8), ac3, (uint64_t)(uintptr_t)&mix, (uint64_t)(uintptr_t)&per[0], 0, 0);
        assert(g_cpu.rax == 0 && mix != 0 && per[0] == 480);
        call_vt(R64(R64(ac3) + 20 * 8), ac3, 0, 480, mix, 0); /* InitializeSharedAudioStream */
        assert(g_cpu.rax == 0);
        call_shim("CoTaskMemFree", mix, 0, 0, 0, 0);
        call_vt(R64(R64(ac3) + 0 * 8), ac3, (uint64_t)(uintptr_t)iid_ep, (uint64_t)(uintptr_t)&ac3b, 0, 0);
        assert((uint32_t)g_cpu.rax == 0x80004002U && ac3b == 0); /* not one of its interfaces */
        call_vt(R64(R64(ac3) + 2 * 8), ac3, 0, 0, 0, 0);
        call_vt(R64(R64(ac3) + 2 * 8), ac3, 0, 0, 0, 0);
        assert(g_cpu.rax == 0);
        /* Record from a WAV file standing in for the microphone, twice: a second open must work like the first. */
        char wav[1024];
        snprintf(wav, sizeof(wav), "%s/x64_recomp_mic_test_%d.wav", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", (int)getpid());
        FILE *wf = fopen(wav, "wb");
        assert(wf);
        uint32_t wh[11] = { 0x46464952U, 36 + 9600, 0x45564157U, 0x20746D66U, 16, 0x00010001U, 48000, 96000, 0x00100002U, 0x61746164U, 9600 };
        fwrite(wh, 1, sizeof(wh), wf);
        for (int i = 0; i < 4800; i++) { int16_t v = 8192; fwrite(&v, 2, 1, wf); }
        fclose(wf);
        setenv("ELF64_MIC_FILE", wav, 1);
        for (int pass = 0; pass < 2; pass++) {
            uint64_t mc = 0, cap = 0, data = 0;
            uint32_t frames = 0, total = 0, flags = 0;
            call_vt(R64(R64(mic) + 3 * 8), mic, (uint64_t)(uintptr_t)iid_ac, 1, 0, (uint64_t)(uintptr_t)&mc);
            assert(g_cpu.rax == 0 && mc != 0);
            call_vt(R64(R64(mc) + 3 * 8), mc, 0, 0, 100000, 0); /* Initialize: float, stereo, 48 kHz */
            call_vt(R64(R64(mc) + 14 * 8), mc, (uint64_t)(uintptr_t)iid_cap, (uint64_t)(uintptr_t)&cap, 0, 0);
            assert(g_cpu.rax == 0 && cap != 0);
            call_vt(R64(R64(mc) + 10 * 8), mc, 0, 0, 0, 0); /* Start */
            usleep(100000);
            for (;;) {
                call_vt(R64(R64(cap) + 3 * 8), cap, (uint64_t)(uintptr_t)&data, (uint64_t)(uintptr_t)&frames, (uint64_t)(uintptr_t)&flags, 0);
                if (g_cpu.rax != 0) break;
                const float *pcm = (const float *)(uintptr_t)data;
                assert(frames > 0 && pcm[0] > 0.24f && pcm[0] < 0.26f);
                total += frames;
                call_vt(R64(R64(cap) + 4 * 8), cap, frames, 0, 0, 0);
                if (total >= 4800) break;
            }
            assert(total >= 4800); /* 100 ms, in real time */
            call_vt(R64(R64(mc) + 11 * 8), mc, 0, 0, 0, 0);
            call_vt(R64(R64(cap) + 2 * 8), cap, 0, 0, 0, 0);
            call_vt(R64(R64(mc) + 2 * 8), mc, 0, 0, 0, 0);
            assert(g_cpu.rax == 0); /* the last reference frees the client */
        }
        unsetenv("ELF64_MIC_FILE");
        unlink(wav);

        /* XAudio2.9 alias + CreateSubmixVoice */
        uint64_t xa9 = 0, sub = 0;
        call_shim("xaudio2_9.dll!#1", (uint64_t)(uintptr_t)&xa9, 0, 1, 0, 0);
        assert(g_cpu.rax == 0 && xa9 != 0);
        call_vt(R64(R64(xa9) + 6 * 8), xa9, (uint64_t)(uintptr_t)&sub, 2, 48000, 0);
        assert(g_cpu.rax == 0 && sub != 0);
        #undef call_vt

        /* msvcp140.dll core C++ runtime shims: _Mtx_*, _Query_perf_*, tolower */
        uint64_t mtx[10] = {0};
        call_shim("_Mtx_init_in_situ", (uint64_t)(uintptr_t)mtx, 0x101, 0, 0, 0);
        assert(g_cpu.rax == 0 && mtx[0] != 0);
        call_shim("_Mtx_lock", (uint64_t)(uintptr_t)mtx, 0, 0, 0, 0);
        assert(g_cpu.rax == 0);
        call_shim("_Mtx_unlock", (uint64_t)(uintptr_t)mtx, 0, 0, 0, 0);
        assert(g_cpu.rax == 0);
        call_shim("_Mtx_destroy_in_situ", (uint64_t)(uintptr_t)mtx, 0, 0, 0, 0);
        assert(mtx[0] == 0);
        call_shim("_Query_perf_frequency", 0, 0, 0, 0, 0);
        assert(g_cpu.rax == 1000000000ULL);
        call_shim("?tolower@?$ctype@D@std@@QEBADD@Z", 0, 'Z', 0, 0, 0);
        assert(g_cpu.rax == 'z');

        /* Extended Win32 paths (\\?\ and \\?\UNC\), real CreateFileMappingW+MapViewOfFile, InitSecurityInterfaceA */
        extern void win32_path_to_posix(const char *in, char *out, size_t cap);
        char pbuf[128];
        win32_path_to_posix("\\\\?\\C:\\tmp\\foo\\bar.txt", pbuf, sizeof(pbuf));
        assert(strcmp(pbuf, "/tmp/foo/bar.txt") == 0);
        win32_path_to_posix("\\\\?\\UNC\\srv\\share\\f.bin", pbuf, sizeof(pbuf));
        assert(strcmp(pbuf, "//srv/share/f.bin") == 0);

        const char *mapf = "/tmp/x64_mac_recomp_mmap_test.bin";
        FILE *mfp = fopen(mapf, "wb");
        assert(mfp != NULL);
        fwrite("MAP_OK_12345678", 1, 15, mfp);
        fclose(mfp);
        uint16_t wmapf[128] = {0};
        const char *pfx = "\\\\?\\C:";
        size_t wi = 0;
        for (size_t k = 0; pfx[k]; k++) wmapf[wi++] = (uint8_t)pfx[k];
        for (size_t k = 0; mapf[k]; k++) wmapf[wi++] = (uint8_t)(mapf[k] == '/' ? '\\' : mapf[k]);
        wmapf[wi] = 0;
        uint64_t cfw_stk[16] = {0};
        cfw_stk[5] = 3; /* OPEN_EXISTING */
        cfw_stk[6] = 0x80;
        void *cfw_ud = NULL;
        RTShimFn cfw_fn = rt_find_shim("CreateFileW", &cfw_ud);
        assert(cfw_fn != NULL);
        uint64_t sp_sv = g_cpu.rsp;
        g_cpu.rsp = (uint64_t)(uintptr_t)cfw_stk;
        g_cpu.rcx = (uint64_t)(uintptr_t)wmapf; g_cpu.rdx = 0x80000000U; g_cpu.r8 = 1; g_cpu.r9 = 0;
        cfw_fn(&g_cpu, cfw_ud);
        g_cpu.rsp = sp_sv;
        uint64_t mfh = g_cpu.rax;
        assert(mfh != (uint64_t)-1 && mfh >= 0x20000ULL);
        call_shim("CreateFileMappingW", mfh, 0, 2 /* PAGE_READONLY */, 0, 0);
        uint64_t hmap = g_cpu.rax;
        assert(hmap >= 0x50000ULL);
        call_shim("MapViewOfFile", hmap, 4 /* FILE_MAP_READ */, 0, 0, 0);
        const char *view = (const char *)(uintptr_t)g_cpu.rax;
        assert(view != NULL && memcmp(view, "MAP_OK_12345678", 15) == 0);
        call_shim("UnmapViewOfFile", (uint64_t)(uintptr_t)view, 0, 0, 0, 0);
        call_shim("CloseHandle", hmap, 0, 0, 0, 0);
        call_shim("CloseHandle", mfh, 0, 0, 0, 0);
        unlink(mapf);

        call_shim("InitSecurityInterfaceA", 0, 0, 0, 0, 0);
        assert(g_cpu.rax != 0 && R64(g_cpu.rax + 8) != 0);

        /* UTF-8 <-> UTF-16LE codec (2/3/4-byte + surrogate pair) and NULL-guarded CRT shims */
        const char *u8_sample = "Caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x9A\x80"; /* "Café € 🚀" */
        uint16_t wbuf[32] = {0};
        char rbuf[64] = {0};
        size_t wlen = win32_u8_to_w16(u8_sample, wbuf, 32);
        assert(wlen == 9 && wbuf[3] == 0x00E9U && wbuf[5] == 0x20ACU &&
               wbuf[7] == 0xD83DU && wbuf[8] == 0xDE80U);
        size_t ulen = win32_w16_to_u8(wbuf, rbuf, sizeof(rbuf));
        assert(ulen == strlen(u8_sample) && strcmp(rbuf, u8_sample) == 0);

        uint16_t mbw_out[32] = {0};
        char wmb_out[64] = {0};
        uint64_t u_stk[16] = {0};
        void *u_ud = NULL;
        RTShimFn fn_m2w = rt_find_shim("MultiByteToWideChar", &u_ud);
        RTShimFn fn_w2m = rt_find_shim("WideCharToMultiByte", &u_ud);
        assert(fn_m2w != NULL && fn_w2m != NULL);
        sp_sv = g_cpu.rsp;
        u_stk[5] = 0; u_stk[6] = 0;
        g_cpu.rsp = (uint64_t)(uintptr_t)u_stk;
        g_cpu.rcx = 65001; g_cpu.rdx = 0; g_cpu.r8 = (uint64_t)(uintptr_t)u8_sample; g_cpu.r9 = (uint64_t)-1LL;
        fn_m2w(&g_cpu, NULL);
        assert(g_cpu.rax == 10); /* 9 UTF-16 code units + NUL */
        u_stk[5] = (uint64_t)(uintptr_t)mbw_out; u_stk[6] = 32;
        fn_m2w(&g_cpu, NULL);
        assert(g_cpu.rax == 10 && memcmp(mbw_out, wbuf, 10 * sizeof(uint16_t)) == 0);
        u_stk[5] = (uint64_t)(uintptr_t)wmb_out; u_stk[6] = sizeof(wmb_out);
        g_cpu.rcx = 65001; g_cpu.rdx = 0; g_cpu.r8 = (uint64_t)(uintptr_t)mbw_out; g_cpu.r9 = (uint64_t)-1LL;
        fn_w2m(&g_cpu, NULL);
        g_cpu.rsp = sp_sv;
        assert(g_cpu.rax == strlen(u8_sample) + 1 && strcmp(wmb_out, u8_sample) == 0);

        call_shim("memcpy", 0, 0, 0, 0, 0);
        assert(g_cpu.rax == 0);
        call_shim("strlen", 0, 0, 0, 0, 0);
        assert(g_cpu.rax == 0);

        /* Persistent native macOS .plist Registry + 64-bit Menu & Headless MessageBox */
        const char *reg_plist = "/tmp/x64_mac_recomp_reg_test.plist";
        unlink(reg_plist);
        setenv("ELF64_REG_PLIST", reg_plist, 1);
        setenv("ELF64_HEADLESS", "1", 1);
        uint64_t hk = 0, disp = 0;
        uint64_t r_stk[16] = {0};
        void *r_ud = NULL;
        sp_sv = g_cpu.rsp;
        g_cpu.rsp = (uint64_t)(uintptr_t)r_stk;
        RTShimFn fn_rcreate = rt_find_shim("RegCreateKeyExA", &r_ud);
        RTShimFn fn_rset    = rt_find_shim("RegSetValueExA", &r_ud);
        RTShimFn fn_ropenw  = rt_find_shim("RegOpenKeyExW", &r_ud);
        RTShimFn fn_rqueryw = rt_find_shim("RegQueryValueExW", &r_ud);
        RTShimFn fn_rclose  = rt_find_shim("RegCloseKey", &r_ud);
        assert(fn_rcreate && fn_rset && fn_ropenw && fn_rqueryw && fn_rclose);
        r_stk[8] = (uint64_t)(uintptr_t)&hk; r_stk[9] = (uint64_t)(uintptr_t)&disp;
        g_cpu.rcx = 0x80000001ULL /* HKCU */; g_cpu.rdx = (uint64_t)(uintptr_t)"Software\\TestGame";
        g_cpu.r8 = 0; g_cpu.r9 = 0;
        fn_rcreate(&g_cpu, NULL);
        assert(g_cpu.rax == 0 && hk != 0 && disp == 1);
        uint32_t dw_val = 1280;
        r_stk[5] = (uint64_t)(uintptr_t)&dw_val; r_stk[6] = 4;
        g_cpu.rcx = hk; g_cpu.rdx = (uint64_t)(uintptr_t)"Width"; g_cpu.r8 = 0; g_cpu.r9 = 4 /* REG_DWORD */;
        fn_rset(&g_cpu, NULL);
        assert(g_cpu.rax == 0);
        const char *str_val = "Metal64";
        r_stk[5] = (uint64_t)(uintptr_t)str_val; r_stk[6] = (uint64_t)(strlen(str_val) + 1);
        g_cpu.rcx = hk; g_cpu.rdx = (uint64_t)(uintptr_t)"Backend"; g_cpu.r8 = 0; g_cpu.r9 = 1 /* REG_SZ */;
        fn_rset(&g_cpu, NULL);
        assert(g_cpu.rax == 0);
        g_cpu.rcx = hk; fn_rclose(&g_cpu, NULL);
        assert(access(reg_plist, F_OK) == 0);

        uint16_t wsub[64], wval[64], wout[64] = {0};
        win32_u8_to_w16("Software\\TestGame", wsub, 64);
        win32_u8_to_w16("Backend", wval, 64);
        uint64_t hk2 = 0;
        r_stk[5] = (uint64_t)(uintptr_t)&hk2;
        g_cpu.rcx = 0x80000001ULL; g_cpu.rdx = (uint64_t)(uintptr_t)wsub; g_cpu.r8 = 0; g_cpu.r9 = 0x20019U;
        fn_ropenw(&g_cpu, NULL);
        assert(g_cpu.rax == 0 && hk2 != 0);
        uint32_t qtype = 0, qcb = sizeof(wout);
        r_stk[5] = (uint64_t)(uintptr_t)wout; r_stk[6] = (uint64_t)(uintptr_t)&qcb;
        g_cpu.rcx = hk2; g_cpu.rdx = (uint64_t)(uintptr_t)wval; g_cpu.r8 = 0; g_cpu.r9 = (uint64_t)(uintptr_t)&qtype;
        fn_rqueryw(&g_cpu, NULL);
        assert(g_cpu.rax == 0 && qtype == 1);
        char back_u8[64]; win32_w16_to_u8(wout, back_u8, sizeof(back_u8));
        assert(strcmp(back_u8, "Metal64") == 0);
        g_cpu.rcx = hk2; fn_rclose(&g_cpu, NULL);
        g_cpu.rsp = sp_sv;
        unlink(reg_plist);
        unsetenv("ELF64_REG_PLIST");

        call_shim("CreateMenu", 0, 0, 0, 0, 0);
        uint64_t m64 = g_cpu.rax;
        call_shim("CreatePopupMenu", 0, 0, 0, 0, 0);
        uint64_t sub64 = g_cpu.rax;
        call_shim("AppendMenuA", sub64, 0, 101, (uint64_t)(uintptr_t)"Quit", 0);
        call_shim("AppendMenuA", m64, 0x10U, sub64, (uint64_t)(uintptr_t)"File", 0);
        call_shim("GetSubMenu", m64, 0, 0, 0, 0);
        assert(g_cpu.rax == sub64);
        call_shim("GetMenuItemCount", sub64, 0, 0, 0, 0);
        assert(g_cpu.rax == 1);
        call_shim("MessageBoxA", 0, (uint64_t)(uintptr_t)"ok", (uint64_t)(uintptr_t)"cap", 0, 0);
        assert(g_cpu.rax == 1);

        /* Dual-mode Native SteamAPI: CCallbackBase bridge, Cloud saves, persistent Stats/Achievements, ManualDispatch, Flat C API */
        const char *st_dir = "/tmp/x64_mac_recomp_steam_test";
        setenv("ELF64_STEAM_OFFLINE", "1", 1);
        setenv("ELF64_STEAM_DIR", st_dir, 1);
        setenv("SteamAppId", "730", 1);
        call_shim("SteamAPI_InitFlat", 0, 0, 0, 0, 0);
        assert(g_cpu.rax == 0); /* k_ESteamAPIInitResult_OK */

        call_shim("SteamUser", 0, 0, 0, 0, 0);
        uint64_t s_user = g_cpu.rax;
        assert(s_user != 0);
        /* MSVC sret ISteamUser::GetSteamID (slot 2) */
        uint64_t sid_out = 0;
        rt_invoke_win64(&g_cpu, R64(R64(s_user) + 2 * 8), s_user, (uint64_t)(uintptr_t)&sid_out, 0, 0, 0, 0);
        assert(sid_out == 76561198000000001ULL);

        /* Persistent Cloud Save: FileWrite -> FileExists -> GetFileSize -> FileRead -> FileDelete */
        call_shim("SteamRemoteStorage", 0, 0, 0, 0, 0);
        uint64_t s_rs = g_cpu.rax;
        const char *save_payload = "SAVE_SLOT_1_HP=100";
        uint64_t rs_vt = R64(s_rs);
        assert(rt_invoke_win64(&g_cpu, R64(rs_vt + 0 * 8), s_rs, (uint64_t)(uintptr_t)"slot1.sav",
                               (uint64_t)(uintptr_t)save_payload, strlen(save_payload), 0, 0) == 1);
        assert(rt_invoke_win64(&g_cpu, R64(rs_vt + 9 * 8), s_rs, (uint64_t)(uintptr_t)"slot1.sav", 0, 0, 0, 0) == 1);
        assert(rt_invoke_win64(&g_cpu, R64(rs_vt + 11 * 8), s_rs, (uint64_t)(uintptr_t)"slot1.sav", 0, 0, 0, 0) == strlen(save_payload));
        char save_rd[64] = {0};
        assert(rt_invoke_win64(&g_cpu, R64(rs_vt + 1 * 8), s_rs, (uint64_t)(uintptr_t)"slot1.sav",
                               (uint64_t)(uintptr_t)save_rd, sizeof(save_rd), 0, 0) == strlen(save_payload));
        assert(strcmp(save_rd, save_payload) == 0);
        assert(rt_invoke_win64(&g_cpu, R64(rs_vt + 5 * 8), s_rs, (uint64_t)(uintptr_t)"slot1.sav", 0, 0, 0, 0) == 1);

        /* Async CCallbackBase bridge + Persistent Achievements & Stats */
        uint64_t guest_cb_vt[3] = { 0, 0x70002000ULL /* MSVC slot 1: Run(pvParam) */, 0 };
        struct { uint64_t lpVtbl; uint8_t flags; uint8_t pad[3]; int32_t iCb; } guest_cb = {
            (uint64_t)(uintptr_t)guest_cb_vt, 0, {0, 0, 0}, 0
        };
        call_shim("SteamAPI_RegisterCallback", (uint64_t)(uintptr_t)&guest_cb, 1101 /* UserStatsReceived_t */, 0, 0, 0);
        call_shim("SteamUserStats", 0, 0, 0, 0, 0);
        uint64_t s_us = g_cpu.rax;
        uint64_t us_vt = R64(s_us);
        assert(rt_invoke_win64(&g_cpu, R64(us_vt + 0 * 8), s_us, 0, 0, 0, 0, 0) == 1);
        call_shim("SteamAPI_RunCallbacks", 0, 0, 0, 0, 0);
        assert(g_steam_cb_game_id == 730ULL && g_steam_cb_eresult == 1);

        assert(rt_invoke_win64(&g_cpu, R64(us_vt + 7 * 8), s_us, (uint64_t)(uintptr_t)"ACH_FIRST_WIN", 0, 0, 0, 0) == 1);
        assert(rt_invoke_win64(&g_cpu, R64(us_vt + 4 * 8), s_us, (uint64_t)(uintptr_t)"KILLS", 42, 0, 0, 0) == 1);
        assert(rt_invoke_win64(&g_cpu, R64(us_vt + 10 * 8), s_us, 0, 0, 0, 0, 0) == 1);
        uint8_t ach_got = 0;
        int32_t kills_got = 0;
        assert(rt_invoke_win64(&g_cpu, R64(us_vt + 6 * 8), s_us, (uint64_t)(uintptr_t)"ACH_FIRST_WIN", (uint64_t)(uintptr_t)&ach_got, 0, 0, 0) == 1);
        assert(rt_invoke_win64(&g_cpu, R64(us_vt + 1 * 8), s_us, (uint64_t)(uintptr_t)"KILLS", (uint64_t)(uintptr_t)&kills_got, 0, 0, 0) == 1);
        assert(ach_got == 1 && kills_got == 42);

        /* SteamAPI_ManualDispatch picks up UserStatsStored_t (1102) queued by StoreStats */
        uint8_t cb_msg[24] = {0};
        call_shim("SteamAPI_ManualDispatch_GetNextCallback", 1, (uint64_t)(uintptr_t)cb_msg, 0, 0, 0);
        assert(g_cpu.rax == 1 && R32((uint64_t)(uintptr_t)cb_msg + 4) == 1102U);
        call_shim("SteamAPI_ManualDispatch_FreeLastCallback", 1, 0, 0, 0, 0);

        /* Flat C API (Unity Steamworks.NET / GodotSteam) */
        call_shim("SteamUtils", 0, 0, 0, 0, 0);
        call_shim("SteamAPI_ISteamUtils_GetAppID", g_cpu.rax, 0, 0, 0, 0);
        assert(g_cpu.rax == 730ULL);
        call_shim("SteamAPI_ISteamUser_GetSteamID", s_user, 0, 0, 0, 0);
        assert(g_cpu.rax == 76561198000000001ULL);
        call_shim("SteamAPI_UnregisterCallback", (uint64_t)(uintptr_t)&guest_cb, 0, 0, 0, 0);
        call_shim("SteamAPI_Shutdown", 0, 0, 0, 0, 0);
        unlink("/tmp/x64_mac_recomp_steam_test/730/stats.tsv");
        unsetenv("ELF64_STEAM_OFFLINE");
        unsetenv("ELF64_STEAM_DIR");
        unsetenv("SteamAppId");
    }

    /* 18. UE4/UE5, C++20 std::atomic::wait, X3DAudio, WinRT HSTRING, and D3DCreateBlob shims */
    {
        /* VirtualAlloc2 */
        call_shim("VirtualAlloc2", 0, 0, 8192, 0x3000, 0);
        uint64_t va2 = g_cpu.rax;
        assert(va2 != 0);
        W32(va2, 0xCAFE1234U);
        assert(R32(va2) == 0xCAFE1234U);

        /* GetSystemCpuSetInformation two-call sizing protocol */
        uint32_t retlen = 0;
        call_shim("GetSystemCpuSetInformation", 0, 0, (uint64_t)(uintptr_t)&retlen, 0, 0);
        assert(g_cpu.rax == 0 && retlen >= 32 && (retlen % 32) == 0);
        uint8_t *csbuf = (uint8_t *)calloc(1, retlen);
        call_shim("GetSystemCpuSetInformation", (uint64_t)(uintptr_t)csbuf, retlen, (uint64_t)(uintptr_t)&retlen, 0, 0);
        assert(g_cpu.rax == 1 && R32((uint64_t)(uintptr_t)csbuf + 0) == 32);
        free(csbuf);

        /* High-DPI */
        call_shim("GetDpiForWindow", 1, 0, 0, 0, 0);
        assert(g_cpu.rax == 96);

        /* C++20 __std_atomic_wait_direct (non-matching returns immediately, matching times out cleanly) */
        uint32_t aval = 7, cmp_diff = 8, cmp_same = 7;
        call_shim("__std_atomic_wait_direct", (uint64_t)(uintptr_t)&aval, (uint64_t)(uintptr_t)&cmp_diff, 4, 5, 0);
        assert(g_cpu.rax == 1);
        call_shim("__std_atomic_wait_direct", (uint64_t)(uintptr_t)&aval, (uint64_t)(uintptr_t)&cmp_same, 4, 2, 0);
        assert(g_cpu.rax == 0);
        call_shim("__std_atomic_notify_all_direct", (uint64_t)(uintptr_t)&aval, 0, 0, 0, 0);

        /* X3DAudioInitialize + X3DAudioCalculate (emitter at x=+3 -> right channel louder than left) */
        uint8_t x3d_inst[20] = {0};
        call_shim("X3DAudioInitialize", 3, 0, (uint64_t)(uintptr_t)x3d_inst, 0, 0);
        assert(g_cpu.rax == 0);
        uint8_t listener[64] = {0}, emitter[96] = {0}, dsp[64] = {0};
        float one = 1.0f, three = 3.0f;
        memcpy(listener + 8,  &one, 4);   /* OrientFront = (0,0,1) */
        memcpy(listener + 16, &one, 4);   /* OrientTop   = (0,1,0) */
        memcpy(emitter  + 24, &three, 4); /* Position    = (3,0,0) */
        memcpy(emitter  + 68, &one, 4);   /* CurveDistanceScaler = 1 */
        float mat[2] = {0.0f, 0.0f};
        W64((uint64_t)(uintptr_t)dsp + 0, (uint64_t)(uintptr_t)mat);
        W32((uint64_t)(uintptr_t)dsp + 16, 1);
        W32((uint64_t)(uintptr_t)dsp + 20, 2);
        call_shim("X3DAudioCalculate", (uint64_t)(uintptr_t)x3d_inst, (uint64_t)(uintptr_t)listener,
                  (uint64_t)(uintptr_t)emitter, 1, (uint64_t)(uintptr_t)dsp);
        float dist_out = 0.0f;
        memcpy(&dist_out, dsp + 44, 4);
        assert(dist_out > 2.99f && dist_out < 3.01f);
        assert(mat[1] > mat[0] && mat[1] > 0.2f);

        /* WinRT WindowsCreateStringReference + WindowsGetStringRawBuffer */
        uint16_t wtxt[4] = {'U', 'E', '5', 0};
        uint8_t hshdr[24] = {0};
        uint64_t hs = 0;
        uint32_t out_len = 0;
        call_shim("WindowsCreateStringReference", (uint64_t)(uintptr_t)wtxt, 3, (uint64_t)(uintptr_t)hshdr, (uint64_t)(uintptr_t)&hs, 0);
        assert(g_cpu.rax == 0 && hs != 0);
        call_shim("WindowsGetStringRawBuffer", hs, (uint64_t)(uintptr_t)&out_len, 0, 0, 0);
        assert(g_cpu.rax == (uint64_t)(uintptr_t)wtxt && out_len == 3);

        /* D3DCreateBlob */
        uint64_t blob = 0;
        call_shim("D3DCreateBlob", 64, (uint64_t)(uintptr_t)&blob, 0, 0, 0);
        assert(g_cpu.rax == 0 && blob != 0);
        uint64_t bvt = R64(blob);
        uint64_t bptr = rt_invoke_win64(&g_cpu, R64(bvt + 3 * 8), blob, 0, 0, 0, 0, 0);
        uint64_t bsz  = rt_invoke_win64(&g_cpu, R64(bvt + 4 * 8), blob, 0, 0, 0, 0, 0);
        assert(bptr != 0 && bsz == 64);

        /* Wide __stdio_common_vswprintf must treat %s as UTF-16 (UE4 FString::Printf) */
        uint16_t wfmt[8] = {'%', 's', '.', '%', 's', 0, 0, 0};
        uint16_t warg1[4] = {'O', 'A', 'C', 0};
        uint16_t warg2[9] = {'u', 'p', 'r', 'o', 'j', 'e', 'c', 't', 0};
        uint64_t wva[2] = { (uint64_t)(uintptr_t)warg1, (uint64_t)(uintptr_t)warg2 };
        uint16_t wout[32] = {0};
        {
            void *ud = NULL;
            RTShimFn fn = rt_find_shim("__stdio_common_vswprintf", &ud);
            assert(fn != NULL);
            uint64_t stk[16] = {0};
            stk[6] = (uint64_t)(uintptr_t)wva; /* arg 5 at [rsp+48] */
            uint64_t sp_save = g_cpu.rsp;
            g_cpu.rsp = (uint64_t)(uintptr_t)stk;
            g_cpu.rcx = 0; g_cpu.rdx = (uint64_t)(uintptr_t)wout;
            g_cpu.r8 = 32; g_cpu.r9 = (uint64_t)(uintptr_t)wfmt;
            fn(&g_cpu, ud);
            g_cpu.rsp = sp_save;
            assert(g_cpu.rax == 12 && wout[0] == 'O' && wout[1] == 'A' && wout[2] == 'C' && wout[3] == '.' && wout[4] == 'u' && wout[11] == 't');
        }

        /* WSAStartup fills WSADATA.wVersion = 0x0202 (required by UE4 libcurl) */
        uint8_t wsadata[408] = {0};
        call_shim("WSAStartup", 0x0202, (uint64_t)(uintptr_t)wsadata, 0, 0, 0);
        assert(g_cpu.rax == 0 && R16((uint64_t)(uintptr_t)wsadata) == 0x0202U);

        /* ID3D11Device::CreateTexture3D + GetDesc (exact 36 bytes, no canary clobber) + RTV::GetResource + Context::GetData */
        uint32_t t3desc[9] = { 4, 4, 4, 1, 28, 0, 0x28, 0, 0 };
        uint64_t tex3d = 0;
        assert(rt_invoke_win64(&g_cpu, R64(R64(dev_out) + 6 * 8), dev_out, (uint64_t)(uintptr_t)t3desc, 0, (uint64_t)(uintptr_t)&tex3d, 0, 0) == 0 && tex3d != 0);
        uint32_t got_t3[11];
        memset(got_t3, 0, sizeof(got_t3));
        got_t3[9] = 0xDEADBEEFU; got_t3[10] = 0xCAFEBABEU;
        rt_invoke_win64(&g_cpu, R64(R64(tex3d) + 10 * 8), tex3d, (uint64_t)(uintptr_t)got_t3, 0, 0, 0, 0);
        assert(got_t3[0] == 4 && got_t3[1] == 4 && got_t3[2] == 4 && got_t3[9] == 0xDEADBEEFU && got_t3[10] == 0xCAFEBABEU);
        uint64_t rtv3 = 0, got_res3 = 0;
        assert(rt_invoke_win64(&g_cpu, R64(R64(dev_out) + 9 * 8), dev_out, tex3d, 0, (uint64_t)(uintptr_t)&rtv3, 0, 0) == 0 && rtv3 != 0);
        rt_invoke_win64(&g_cpu, R64(R64(rtv3) + 7 * 8), rtv3, (uint64_t)(uintptr_t)&got_res3, 0, 0, 0, 0);
        assert(got_res3 == tex3d);
        uint32_t ev_ok = 0;
        assert(rt_invoke_win64(&g_cpu, R64(R64(imm_ctx) + 29 * 8), imm_ctx, 0, (uint64_t)(uintptr_t)&ev_ok, 4, 0, 0) == 0 && ev_ok == 1);

        /* Native ARM64 EOS + Anti-Cheat dynamic bridge test (with mock libEOSSDK-Mac-Shipping.dylib) */
        if (getenv("ELF64_EOS_DYLIB")) {
            uint8_t eos_init[72] = {0};
            W32((uint64_t)(uintptr_t)eos_init + 0, 4);
            W64((uint64_t)(uintptr_t)eos_init + 8, 0x70001000ULL);  /* guest alloc ptr -> must be cleared */
            W64((uint64_t)(uintptr_t)eos_init + 16, 0x70001000ULL);
            W64((uint64_t)(uintptr_t)eos_init + 24, 0x70001000ULL);
            call_shim("EOS_Initialize", (uint64_t)(uintptr_t)eos_init, 0, 0, 0, 0);
            assert(g_cpu.rax == 0);

            uint8_t rtc_opts[24] = {0};
            W32((uint64_t)(uintptr_t)rtc_opts + 0, 1);
            W64((uint64_t)(uintptr_t)rtc_opts + 8, 0x12345678ULL); /* Win XAudio29 opts -> must be cleared */
            const char *win_cache = "C:\\tmp\\x64_eos_test_cache";
            uint8_t plat_opts[144] = {0};
            W32((uint64_t)(uintptr_t)plat_opts + 0, 11);
            W64((uint64_t)(uintptr_t)plat_opts + 96, (uint64_t)(uintptr_t)win_cache);
            W64((uint64_t)(uintptr_t)plat_opts + 112, (uint64_t)(uintptr_t)rtc_opts);
            call_shim("EOS_Platform_Create", (uint64_t)(uintptr_t)plat_opts, 0, 0, 0, 0);
            uint64_t hplat = g_cpu.rax;
            assert(hplat != 0);

            call_shim("EOS_Platform_GetConnectInterface", hplat, 0, 0, 0, 0);
            uint64_t hconn = g_cpu.rax;
            assert(hconn != 0);
            call_shim("EOS_Connect_Login", hconn, 0, 0xCAFEBABE11223344ULL, 0x70003000ULL, 0);

            call_shim("EOS_Platform_GetAntiCheatClientInterface", hplat, 0, 0, 0, 0);
            uint64_t hac = g_cpu.rax;
            assert(hac != 0);
            call_shim("EOS_AntiCheatClient_AddNotifyMessageToServer", hac, 0, 0xA1171C4EA7ULL, 0x70004000ULL, 0);
            assert(g_cpu.rax == 77ULL);

            const char *win_cat = "EasyAntiCheat\\Certificates\\base.bin";
            uint8_t cat_opts[16] = {0};
            W32((uint64_t)(uintptr_t)cat_opts + 0, 1);
            W64((uint64_t)(uintptr_t)cat_opts + 8, (uint64_t)(uintptr_t)win_cat);
            call_shim("EOS_AntiCheatClient_AddExternalIntegrityCatalog", hac, (uint64_t)(uintptr_t)cat_opts, 0, 0, 0);
            assert(g_cpu.rax == 0);

            call_shim("EOS_AntiCheatClient_BeginSession", hac, 0, 0, 0, 0);
            assert(g_cpu.rax == 0);

            call_shim("EOS_Platform_Tick", hplat, 0, 0, 0, 0);
            assert(g_eos_login_res == 0 && g_eos_login_cd == 0xCAFEBABE11223344ULL && g_eos_login_uid != 0);
            assert(g_eos_ac_cd == 0xA1171C4EA7ULL && g_eos_ac_len == 4 && g_eos_ac_hdr == 0x2620C1EAU);

            /* Verify LoadLibraryA("EOSSDK-Win64-Shipping.dll") + GetProcAddress resolves dynamically */
            call_shim("LoadLibraryA", (uint64_t)(uintptr_t)"EOSSDK-Win64-Shipping.dll", 0, 0, 0, 0);
            uint64_t heos = g_cpu.rax;
            assert(heos != 0);
            call_shim("GetProcAddress", heos, (uint64_t)(uintptr_t)"EOS_AntiCheatClient_EndSession", 0, 0, 0);
            assert(g_cpu.rax != 0);
            assert(rt_invoke_win64(&g_cpu, g_cpu.rax, hac, 0, 0, 0, 0, 0) == 0);
        }
    }

    /* 12) Win32 GDI HRGN hit-testing, window screen coordinates, and mouse capture (UE4 Slate UI) */
    {
        call_shim("CreateRectRgn", 0, 0, 1280, 720, 0);
        uint64_t rgn = g_cpu.rax;
        assert(rgn != 0);
        call_shim("PtInRegion", rgn, 620, 30, 0, 0);
        assert(g_cpu.rax == 1);
        call_shim("PtInRegion", rgn, 1280, 30, 0, 0);
        assert(g_cpu.rax == 0);
        call_shim("PtInRegion", rgn, -1, 30, 0, 0);
        assert(g_cpu.rax == 0);
        int32_t box[4] = {0};
        call_shim("GetRgnBox", rgn, (uint64_t)(uintptr_t)box, 0, 0, 0);
        assert(g_cpu.rax == 2 && box[0] == 0 && box[1] == 0 && box[2] == 1280 && box[3] == 720);
        int32_t qr[4] = { 100, 100, 200, 200 };
        call_shim("RectInRegion", rgn, (uint64_t)(uintptr_t)qr, 0, 0, 0);
        assert(g_cpu.rax == 1);
        call_shim("SetRectRgn", rgn, 10, 20, 30, 40);
        call_shim("PtInRegion", rgn, 25, 35, 0, 0);
        assert(g_cpu.rax == 1);
        call_shim("PtInRegion", rgn, 5, 35, 0, 0);
        assert(g_cpu.rax == 0);
        call_shim("DeleteObject", rgn, 0, 0, 0, 0);
        call_shim("PtInRegion", rgn, 25, 35, 0, 0);
        assert(g_cpu.rax == 0);

        /* Screen-coordinate consistency and capture state */
        setenv("ELF64_HEADLESS", "1", 1);
        call_shim("CreateWindowExA", 0, (uint64_t)(uintptr_t)"TestCls", (uint64_t)(uintptr_t)"Test", 0, 260);
        uint64_t hw = g_cpu.rax;
        assert(hw >= 0x1000ULL);
        extern void win32_set_hwnd_pos(uint64_t hwnd, int x, int y);
        extern void win32_set_hwnd_size(uint64_t hwnd, int w, int h);
        extern void win32_set_mouse_xy(int x, int y);
        win32_set_hwnd_pos(hw, 260, 224);
        win32_set_hwnd_size(hw, 1280, 720);
        int32_t wr[4] = {0};
        call_shim("GetWindowRect", hw, (uint64_t)(uintptr_t)wr, 0, 0, 0);
        assert(wr[0] == 260 && wr[1] == 224 && wr[2] == 1540 && wr[3] == 944);
        uint8_t wi[60] = {0};
        call_shim("GetWindowInfo", hw, (uint64_t)(uintptr_t)wi, 0, 0, 0);
        assert(R32((uint64_t)(uintptr_t)wi + 20) == 260 && R32((uint64_t)(uintptr_t)wi + 24) == 224);
        assert(R32((uint64_t)(uintptr_t)wi + 28) == 1540 && R32((uint64_t)(uintptr_t)wi + 32) == 944);
        int32_t pt[2] = { 620, 30 };
        call_shim("ClientToScreen", hw, (uint64_t)(uintptr_t)pt, 0, 0, 0);
        assert(pt[0] == 880 && pt[1] == 254);
        call_shim("ScreenToClient", hw, (uint64_t)(uintptr_t)pt, 0, 0, 0);
        assert(pt[0] == 620 && pt[1] == 30);
        win32_set_mouse_xy(620, 30);
        call_shim("GetCursorPos", (uint64_t)(uintptr_t)pt, 0, 0, 0, 0);
        assert(pt[0] == 880 && pt[1] == 254);
        call_shim("SetCapture", hw, 0, 0, 0, 0);
        call_shim("GetCapture", 0, 0, 0, 0, 0);
        assert(g_cpu.rax == hw);
        call_shim("ReleaseCapture", 0, 0, 0, 0, 0);
        call_shim("GetCapture", 0, 0, 0, 0, 0);
        assert(g_cpu.rax == 0);

        /* ISteamFriends slot 46 (GetFriendRichPresenceKeyCount) must return int count, not CSteamID sret */
        setenv("ELF64_STEAM_OFFLINE", "1", 1);
        call_shim("SteamFriends", 0, 0, 0, 0, 0);
        uint64_t sf = g_cpu.rax;
        assert(sf != 0);
        uint64_t sf_vt = R64(sf);
        uint64_t fn46 = R64(sf_vt + 46ULL * 8ULL);
        uint64_t fid = 0x0110000143084CC6ULL;
        uint64_t cnt = rt_invoke_win64(&g_cpu, fn46, sf, fid, 0, 0, 0, 0);
        assert(cnt == 0);
        unsetenv("ELF64_STEAM_OFFLINE");

        /* UE4 hardening: SearchPathW + XAudio2_9Redist + packed XAUDIO2_BUFFER/VOICE_STATE */
        uint16_t wxa7[] = {'X','A','u','d','i','o','2','_','7','.','d','l','l',0};
        uint16_t wxa9[] = {'X','A','u','d','i','o','2','_','9','R','e','d','i','s','t','.','d','l','l',0};
        uint16_t sp_out[128] = {0};
        uint64_t sp_fp = 0;
        {
            uint64_t saved_rsp = g_cpu.rsp;
            void *ud = NULL;
            RTShimFn fn = rt_find_shim("SearchPathW", &ud);
            assert(fn != NULL);
            uint64_t stk[16] = {0};
            stk[0] = 0xCAFE;
            stk[5] = (uint64_t)(uintptr_t)sp_out;
            stk[6] = (uint64_t)(uintptr_t)&sp_fp;
            g_cpu.rsp = (uint64_t)(uintptr_t)stk;
            g_cpu.rcx = 0; g_cpu.rdx = (uint64_t)(uintptr_t)wxa7; g_cpu.r8 = 0; g_cpu.r9 = 128;
            fn(&g_cpu, ud);
            g_cpu.rsp = saved_rsp;
            assert(g_cpu.rax > 13 && sp_fp != 0);
        }
        call_shim("LoadLibraryW", (uint64_t)(uintptr_t)wxa9, 0, 0, 0, 0);
        assert(g_cpu.rax != 0);
        {
            uint64_t xa = 0, sv = 0;
            call_shim("XAudio2Create", (uint64_t)(uintptr_t)&xa, 0, 1, 0, 0);
            assert(g_cpu.rax == 0 && xa != 0);
            uint8_t wfx[18] = {0};
            W16((uint64_t)(uintptr_t)wfx + 0, 3); /* IEEE float */
            W16((uint64_t)(uintptr_t)wfx + 2, 2);
            W32((uint64_t)(uintptr_t)wfx + 4, 48000);
            W16((uint64_t)(uintptr_t)wfx + 14, 32);
            uint64_t xa_vt = R64(xa);
            rt_invoke_win64(&g_cpu, R64(xa_vt + 5ULL * 8ULL), xa, (uint64_t)(uintptr_t)&sv, (uint64_t)(uintptr_t)wfx, 0, 0, 0);
            assert(sv != 0);
            uint8_t xbuf[44] = {0};
            uint8_t pcm[64] = {0};
            W32((uint64_t)(uintptr_t)xbuf + 4, 64);
            W64((uint64_t)(uintptr_t)xbuf + 8, (uint64_t)(uintptr_t)pcm);
            W64((uint64_t)(uintptr_t)xbuf + 36, 0x11223344ULL);
            uint64_t sv_vt = R64(sv);
            rt_invoke_win64(&g_cpu, R64(sv_vt + 21ULL * 8ULL), sv, (uint64_t)(uintptr_t)xbuf, 0, 0, 0, 0);
            rt_invoke_win64(&g_cpu, R64(sv_vt + 21ULL * 8ULL), sv, (uint64_t)(uintptr_t)xbuf, 0, 0, 0, 0);
            uint8_t vst[24] = {0};
            rt_invoke_win64(&g_cpu, R64(sv_vt + 25ULL * 8ULL), sv, (uint64_t)(uintptr_t)vst, 0, 0, 0, 0);
            assert(R32((uint64_t)(uintptr_t)vst + 8) == 1);
            assert(R64((uint64_t)(uintptr_t)vst + 12) == 16ULL);
        }

        /* SleepConditionVariableCS must unlock/lock the CRITICAL_SECTION mutex and set ERROR_TIMEOUT */
        {
            uint64_t cs[6] = {0}, cv = 0;
            call_shim("InitializeCriticalSection", (uint64_t)(uintptr_t)cs, 0, 0, 0, 0);
            call_shim("InitializeConditionVariable", (uint64_t)(uintptr_t)&cv, 0, 0, 0, 0);
            call_shim("EnterCriticalSection", (uint64_t)(uintptr_t)cs, 0, 0, 0, 0);
            call_shim("SleepConditionVariableCS", (uint64_t)(uintptr_t)&cv, (uint64_t)(uintptr_t)cs, 5, 0, 0);
            assert(g_cpu.rax == 0);
            call_shim("GetLastError", 0, 0, 0, 0, 0);
            assert(g_cpu.rax == 1460ULL);
            call_shim("LeaveCriticalSection", (uint64_t)(uintptr_t)cs, 0, 0, 0, 0);
        }

        /* D3D11 Metal com_Release: buffer/texture/SRV/RTV must drop refcount to 0 and free cleanly */
        {
            uint64_t saved_rsp = g_cpu.rsp;
            void *ud = NULL;
            RTShimFn fn = rt_find_shim("D3D11CreateDevice", &ud);
            assert(fn != NULL);
            uint64_t dev = 0, ctx = 0;
            uint32_t fl = 0;
            uint64_t stk[16] = {0};
            stk[0] = 0xCAFE;
            stk[8] = (uint64_t)(uintptr_t)&dev;
            stk[9] = (uint64_t)(uintptr_t)&fl;
            stk[10] = (uint64_t)(uintptr_t)&ctx;
            g_cpu.rsp = (uint64_t)(uintptr_t)stk;
            g_cpu.rcx = 0; g_cpu.rdx = 1; g_cpu.r8 = 0; g_cpu.r9 = 0;
            fn(&g_cpu, ud);
            assert(g_cpu.rax == 0 && dev != 0 && ctx != 0);
            uint64_t dvt = R64(dev);
            uint64_t cvt = R64(ctx);
            for (int i = 0; i < 16; i++) {
                uint32_t bdesc[6] = { 65536, 2, 0x8, 0x10000, 0, 0 };
                uint64_t buf = 0, srv = 0;
                rt_invoke_win64(&g_cpu, R64(dvt + 3ULL * 8ULL), dev, (uint64_t)(uintptr_t)bdesc, 0, (uint64_t)(uintptr_t)&buf, 0, 0);
                assert(buf != 0);
                rt_invoke_win64(&g_cpu, R64(dvt + 7ULL * 8ULL), dev, buf, 0, (uint64_t)(uintptr_t)&srv, 0, 0);
                assert(srv != 0);
                uint64_t mapped[2] = {0};
                rt_invoke_win64(&g_cpu, R64(cvt + 14ULL * 8ULL), ctx, buf, 0, 4, 0, (uint64_t)(uintptr_t)mapped);
                assert(mapped[0] != 0);
                uint64_t r_srv = rt_invoke_win64(&g_cpu, R64(R64(srv) + 2ULL * 8ULL), srv, 0, 0, 0, 0, 0);
                uint64_t r_buf = rt_invoke_win64(&g_cpu, R64(R64(buf) + 2ULL * 8ULL), buf, 0, 0, 0, 0, 0);
                assert(r_srv == 0 && r_buf == 0);
            }
            for (int i = 0; i < 8; i++) {
                uint32_t tdesc[11] = { 64, 64, 1, 1, 28, 1, 0, 0, 0x28, 0, 0 };
                uint64_t tex = 0, rtv = 0;
                rt_invoke_win64(&g_cpu, R64(dvt + 5ULL * 8ULL), dev, (uint64_t)(uintptr_t)tdesc, 0, (uint64_t)(uintptr_t)&tex, 0, 0);
                assert(tex != 0);
                rt_invoke_win64(&g_cpu, R64(dvt + 9ULL * 8ULL), dev, tex, 0, (uint64_t)(uintptr_t)&rtv, 0, 0);
                assert(rtv != 0);
                uint64_t r_rtv = rt_invoke_win64(&g_cpu, R64(R64(rtv) + 2ULL * 8ULL), rtv, 0, 0, 0, 0, 0);
                uint64_t r_tex = rt_invoke_win64(&g_cpu, R64(R64(tex) + 2ULL * 8ULL), tex, 0, 0, 0, 0, 0);
                assert(r_rtv == 0 && r_tex == 0);
            }
            g_cpu.rsp = saved_rsp;
        }

        /* Dynamic x86-64 fallback (VirtualAlloc RWX JIT buffer: >5000-iter loop, ALU/mul/div/bit/CMOV/string/GS, SSE2, host-shim call) */
        {
            call_shim("VirtualAlloc", 0, 4096, 0x3000, 0x40 /* PAGE_EXECUTE_READWRITE */, 0);
            uint64_t jit = g_cpu.rax;
            assert(jit != 0);

            /* 1) Loop sum 1..rcx (5000 iters = 15000+ dynamic instructions, proving no 4096-step limit):
             *    xor eax, eax
             *  L: add rax, rcx
             *     dec rcx
             *     jnz L
             *     ret */
            static const uint8_t code_loop[] = {
                0x31, 0xC0,             /* xor eax, eax */
                0x48, 0x01, 0xC8,       /* add rax, rcx */
                0x48, 0xFF, 0xC9,       /* dec rcx */
                0x75, 0xF8,             /* jnz -8 */
                0xC3                    /* ret */
            };
            memcpy((void *)(uintptr_t)jit, code_loop, sizeof(code_loop));
            uint64_t sum = rt_invoke_win64(&g_cpu, jit, 5000, 0, 0, 0, 0, 0);
            assert(sum == 12502500ULL);

            /* 2) IMUL + IDIV + BSWAP + CMOVG + MOVZX + SHL:
             *    imul eax, ecx, 7  (rcx=10 -> 70)
             *    cdq
             *    mov r8d, 3
             *    idiv r8d          (eax=23, edx=1)
             *    shl eax, 2        (92)
             *    cmp edx, 0
             *    mov r9d, 100
             *    cmovg eax, r9d    (100)
             *    bswap eax
             *    bswap eax         (100)
             *    ret */
            static const uint8_t code_alu[] = {
                0x6B, 0xC1, 0x07,             /* imul eax, ecx, 7 */
                0x99,                         /* cdq */
                0x41, 0xB8, 0x03,0x00,0x00,0x00, /* mov r8d, 3 */
                0x41, 0xF7, 0xF8,             /* idiv r8d */
                0xC1, 0xE0, 0x02,             /* shl eax, 2 */
                0x83, 0xFA, 0x00,             /* cmp edx, 0 */
                0x41, 0xB9, 0x64,0x00,0x00,0x00, /* mov r9d, 100 */
                0x41, 0x0F, 0x4F, 0xC1,       /* cmovg eax, r9d */
                0x0F, 0xC8,                   /* bswap eax */
                0x0F, 0xC8,                   /* bswap eax */
                0xC3                          /* ret */
            };
            memcpy((void *)(uintptr_t)(jit + 64), code_alu, sizeof(code_alu));
            uint64_t ares = rt_invoke_win64(&g_cpu, jit + 64, 10, 0, 0, 0, 0, 0);
            assert(ares == 100ULL);

            /* 3) SSE2 scalar double: (double)rcx * [rdx] + sqrt([r8]) -> cvttsd2si rax, xmm0 */
            static const uint8_t code_sse[] = {
                0xF2, 0x48, 0x0F, 0x2A, 0xC1, /* cvtsi2sd xmm0, rcx */
                0xF2, 0x0F, 0x59, 0x02,       /* mulsd xmm0, [rdx] */
                0xF2, 0x41, 0x0F, 0x51, 0x08, /* sqrtsd xmm1, [r8] */
                0xF2, 0x0F, 0x58, 0xC1,       /* addsd xmm0, xmm1 */
                0xF2, 0x48, 0x0F, 0x2C, 0xC0, /* cvttsd2si rax, xmm0 */
                0xC3                          /* ret */
            };
            double mul_k = 2.5, sq_k = 16.0;
            memcpy((void *)(uintptr_t)(jit + 128), code_sse, sizeof(code_sse));
            uint64_t f_res = rt_invoke_win64(&g_cpu, jit + 128, 12,
                                             (uint64_t)(uintptr_t)&mul_k,
                                             (uint64_t)(uintptr_t)&sq_k, 0, 0, 0);
            assert(f_res == 34ULL); /* 12 * 2.5 + 4.0 = 34 */

            /* 4) Bidirectional Dynamic -> Static/Host shim call + GS:[0x30] TEB read + REP MOVSB:
             *    push rbx
             *    sub rsp, 0x20
             *    mov rbx, rcx       (host shim thunk VA)
             *    call rbx           (calls GetCurrentProcessId)
             *    add rax, 100
             *    add rsp, 0x20
             *    pop rbx
             *    ret */
            void *pid_ud = NULL;
            RTShimFn pid_fn = rt_find_shim("GetCurrentProcessId", &pid_ud);
            assert(pid_fn != NULL);
            uint64_t pid_thunk = rt_alloc_dynamic_thunk("dyn_test_getpid", pid_fn, pid_ud);
            static const uint8_t code_call[] = {
                0x53,                         /* push rbx */
                0x48, 0x83, 0xEC, 0x20,       /* sub rsp, 0x20 */
                0x48, 0x89, 0xCB,             /* mov rbx, rcx */
                0xFF, 0xD3,                   /* call rbx */
                0x48, 0x83, 0xC0, 0x64,       /* add rax, 100 */
                0x48, 0x83, 0xC4, 0x20,       /* add rsp, 0x20 */
                0x5B,                         /* pop rbx */
                0xC3                          /* ret */
            };
            memcpy((void *)(uintptr_t)(jit + 192), code_call, sizeof(code_call));
            uint64_t c_res = rt_invoke_win64(&g_cpu, jit + 192, pid_thunk, 0, 0, 0, 0, 0);
            assert(c_res == (uint64_t)(uint32_t)getpid() + 100ULL);

            /* 5) GS:[0x30] TEB read + REP MOVSB */
            g_cpu.gs_base = jit + 512;
            W64(jit + 512 + 0x30, 0xCAFE12345678ULL);
            static const uint8_t code_gs_rep[] = {
                0xFC,                         /* cld */
                0xF3, 0xA4,                   /* rep movsb */
                0x65, 0x48, 0x8B, 0x04, 0x25, 0x30,0x00,0x00,0x00, /* mov rax, gs:[0x30] */
                0xC3                          /* ret */
            };
            char src_s[8] = "JIT_OK!", dst_s[8] = {0};
            memcpy((void *)(uintptr_t)(jit + 256), code_gs_rep, sizeof(code_gs_rep));
            g_cpu.rsi = (uint64_t)(uintptr_t)src_s;
            g_cpu.rdi = (uint64_t)(uintptr_t)dst_s;
            uint64_t gs_res = rt_invoke_win64(&g_cpu, jit + 256, 8, 0, 0, 0, 0, 0);
            assert(gs_res == 0xCAFE12345678ULL && strcmp(dst_s, "JIT_OK!") == 0);

            call_shim("VirtualFree", jit, 0, 0x8000, 0, 0);
        }
    }

    {
        /* Memory calls a conservative garbage collector (IL2CPP's Boehm GC) depends on. */
        uint8_t mbi[48];
        uint64_t m = WSK("VirtualAlloc", 0, 0x20000, 0x3000, 4);
        assert(m && (m & 0xFFFF) == 0);
        memset((void *)(uintptr_t)m, 0xAB, 0x20000);
        assert(WSK("VirtualFree", m + 0x1000, 0x9000, 0x4000) == 1);
        assert(R8(m + 0xFFF) == 0xAB && R8(m + 0x1000) == 0 && R8(m + 0x5000) == 0 && R8(m + 0x9FFF) == 0 && R8(m + 0xA000) == 0xAB);
        assert(WSK("VirtualAlloc", m + 0x1000, 0x9000, 0x1000, 4) == m + 0x1000); /* 4 KiB, not 16 KiB */
        assert(WSK("VirtualQuery", m + 0x3123, P(mbi), 48) == 48);
        assert(R64(P(mbi)) == m + 0x3000 && R64(P(mbi) + 8) == m && R64(P(mbi) + 24) == 0x1D000 && R32(P(mbi) + 36) == 4);
        assert(WSK("VirtualFree", m, 0, 0x8000) == 1);
        CPU64 *saved_tls = g_tls_cpu, stk_cpu;
        rt_init_thread_cpu(&stk_cpu, 65536);
        uint64_t lo = 0, hi = 0;
        assert(rt_find_guest_stack(stk_cpu.rsp, &lo, &hi) && lo < stk_cpu.rsp && stk_cpu.rsp < hi);
        assert(WSK("VirtualQuery", stk_cpu.rsp, P(mbi), 48) == 48);
        /* BaseAddress is the queried page: a collector takes page + RegionSize as the top of the stack. */
        assert(R64(P(mbi)) == (stk_cpu.rsp & ~0xFFFULL) && R64(P(mbi) + 8) == lo);
        assert(R64(P(mbi)) + R64(P(mbi) + 24) == hi && R32(P(mbi) + 36) == 4);
        assert(WSK("VirtualQuery", lo + 0x4000, P(mbi), 48) == 48 && R32(P(mbi) + 36) == 4);
        assert(WSK("VirtualQuery", lo + 0x3FFF, P(mbi), 48) == 48 && (R32(P(mbi) + 36) & 0x100)); /* guard page */
        assert(R64(P(mbi)) == lo + 0x3000 && R64(P(mbi) + 24) == 0x1000);
        rt_destroy_thread_cpu(&stk_cpu);
        assert(!rt_find_guest_stack(hi - 64, &lo, &hi));
        g_tls_cpu = saved_tls;
    }
    {
        /* A duplicated thread handle must follow the thread: Boehm GC reads the stack of any thread it
         * believes alive. */
        uint64_t dup = 0, dup2 = 0;
        uint32_t code = 0;
        uint8_t ctx[1232];
        CPU64 *tls = g_tls_cpu;
        g_tls_cpu = &g_cpu;
        assert(WSK("DuplicateHandle", (uint64_t)-1, (uint64_t)-2, (uint64_t)-1, P(&dup), 0, 0, 2) == 1 && dup);
        assert(WSK("GetExitCodeThread", dup, P(&code)) == 1 && code == 259);
        assert(WSK("DuplicateHandle", (uint64_t)-1, dup, (uint64_t)-1, P(&dup2), 0, 0, 2) == 1 && dup2 && dup2 != dup);
        assert(WSK("CloseHandle", dup) == 1);
        assert(WSK("GetExitCodeThread", dup2, P(&code)) == 1 && code == 259); /* still open */
        assert(WSK("CloseHandle", dup2) == 1);
        g_tls_cpu = tls;
        pthread_t th;
        assert(pthread_create(&th, NULL, dup_handle_thread, &dup) == 0 && pthread_join(th, NULL) == 0);
        assert(dup && WSK("GetExitCodeThread", dup, P(&code)) == 1 && code == 0);
        assert(WSK("GetThreadContext", dup, P(ctx)) == 0);
        assert(WSK("CloseHandle", dup) == 1);
    }
    assert(WSK("GetModuleHandleA", P("mono-2.0-bdwgc.dll")) == 0 && WSK("GetModuleHandleA", P("kernel32.dll")) != 0);
    assert(WSK("LoadLibraryA", P("C:\\g\\mono-2.0-bdwgc.dll")) != 0 && WSK("GetModuleHandleA", P("mono-2.0-bdwgc.dll")) != 0);

    if (access("build/libmock_steam_api.dylib", R_OK) == 0) {
        /* Live Steam: flat methods reach Valve's library, callbacks go from pack(4) to pack(8). */
        unsetenv("ELF64_STEAM_OFFLINE");
        setenv("ELF64_STEAM_DYLIB", "build/libmock_steam_api.dylib", 1);
        assert(WSK("SteamAPI_Init", 0) == 1);
        uint64_t dlc = WSK("GetProcAddress", 0, P("SteamAPI_ISteamApps_BIsDlcInstalled"));
        uint64_t stat = WSK("GetProcAddress", 0, P("SteamAPI_ISteamUserStats_SetStatFloat"));
        assert(dlc && stat);
        assert(rt_invoke_win64(&g_cpu, dlc, 0x4242424242ULL, 5, 0, 0, 0, 0) == 1);
        assert(rt_invoke_win64(&g_cpu, dlc, 0x4242424242ULL, 6, 0, 0, 0, 0) == 0); /* Steam says no */
        g_cpu.xmm[2].f[0] = 2.5f;
        assert(rt_invoke_win64(&g_cpu, stat, 0x4242424242ULL, P("km"), 0, 0, 0, 0) == 1);
        void *mh = dlopen("build/libmock_steam_api.dylib", RTLD_NOW);
        assert(((float (*)(void))dlsym(mh, "mock_stat"))() == 2.5f);
        uint8_t msg[24], failed = 9, res[16];
        assert(WSK("SteamAPI_ManualDispatch_GetNextCallback", 1, P(msg)) == 1 && R32(P(msg) + 4) == 513 && R32(P(msg) + 16) == 16);
        assert(R32(R64(P(msg) + 8)) == 1 && R64(R64(P(msg) + 8) + 8) == 0x0186000012345678ULL);
        assert(WSK("SteamAPI_ManualDispatch_GetNextCallback", 1, P(msg)) == 1 && R32(P(msg) + 4) == 703);
        /* What managed Steam wrappers call instead of Valve's function: LobbyCreated_t in the Windows layout. */
        struct { int32_t result; uint64_t lobby; } created = { 0, 0 };
        bool io_failed = true;
        assert(rt_steam_host_call_result((void *)0x4242424242, 77, &created, sizeof(created), 513, &io_failed));
        assert(!io_failed && created.result == 1 && created.lobby == 0x0186000012345678ULL);
        assert(R32(R64(P(msg) + 8) + 12) == 16);
        assert(WSK("SteamAPI_ManualDispatch_GetAPICallResult", 1, 77, P(res), 16, 513, P(&failed)) == 1 && failed == 0);
        assert(R64(P(res) + 8) == 0x0186000012345678ULL);
    }

    printf("V8_JSC_TEST PASS (eval=42, ext=0xcafebabe, json=ok, trycatch=ok, cb=42, io+xa2+dxgi+dxbc+dxil+thunk+seh+dns+compat+eos=ok)\n");
    return 0;
}
