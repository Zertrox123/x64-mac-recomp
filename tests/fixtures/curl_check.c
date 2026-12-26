#define _DARWIN_C_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <curl/curl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cpu64.h"
#include "runtime64.h"
#include "win64_abi.h"

/* Implemented in runtime/win32_curl.c */
void rt_register_win32_curl(void);

/* Minimal manifest definitions required to link runtime64.c standalone */
const RTModuleSpec g_rt_modules[] = { {0} };
const size_t       g_rt_module_count = 0;
const RTImportSpec g_rt_imports[] = { {0} };
const size_t       g_rt_import_count = 0;
const RTImportSpec g_rt_data_imports[] = { {0} };
const size_t       g_rt_data_import_count = 0;
const RTCopyReloc  g_rt_copy_relocs[] = { {0} };
const size_t       g_rt_copy_reloc_count = 0;
const RTIrelative  g_rt_irelatives[] = { {0} };
const size_t       g_rt_irelative_count = 0;
const uint64_t     g_rt_init_array[] = { 0 };
const size_t       g_rt_init_array_count = 0;
const RTExportSpec g_rt_exports[] = { {0} };
const size_t       g_rt_export_count = 0;
const RTFuncEntry  g_rt_funcs[] = { {0} };
const size_t       g_rt_func_count = 0;
const RTDllInit    g_rt_dll_inits[] = { {0} };
const size_t       g_rt_dll_init_count = 0;
const uint64_t     g_rt_entry_addr = 0;
const uint64_t     g_rt_main_addr = 0;
const uint64_t     g_rt_total_tls_size = 0;
const uint64_t     g_rt_data_import_base = 0;
const int          g_rt_is_win64 = 1;

/* Weak stubs satisfied by runtime64.c normally; provide dummies for link */
void rt_register_win32_64(void) {}
void rt_register_win32_extra(void) {}
void rt_register_d3d11_64(void) {}
void rt_register_vulkan64(void) {}
void rt_register_cairo_pango_64(void) {}
void rt_register_v8_jsc_64(void) {}
void rt_register_libc64(void) {}
void rt_register_sdl2_64(void) {}
void win32_patch_mingw_data_imports(void) {}
RTShimFn win32_eos_find_shim(const char *name, void **out_userdata) {
    (void)name; (void)out_userdata;
    return NULL;
}
RTShimFn mono_bridge_find_shim(const char *name, void **out_userdata) {
    (void)name; (void)out_userdata;
    return NULL;
}

/* Test-only strong override verifying win32_curl routes FILE* options through win32_file_ptr. */
static FILE *g_fake_body_fp = NULL, *g_fake_hdr_fp = NULL, *g_fake_err_fp = NULL;
static int   g_file_ptr_calls = 0;
FILE *win32_file_ptr(uint64_t va) {
    g_file_ptr_calls++;
    if (va == 0xF11E0001ULL) return g_fake_body_fp;
    if (va == 0xF11E0002ULL) return g_fake_hdr_fp;
    if (va == 0xF11E0003ULL) return g_fake_err_fp;
    return (FILE *)(uintptr_t)va;
}

/* Test harness helper: call a registered Win64 shim with up to 6 integer args */
static uint64_t call_shim(CPU64 *c, const char *name,
                          uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5) {
    void *ud = NULL;
    RTShimFn fn = rt_find_shim(name, &ud);
    assert(fn != NULL);

    uint64_t saved_rsp = c->rsp;
    uint64_t saved_rcx = c->rcx, saved_rdx = c->rdx;
    uint64_t saved_r8  = c->r8,  saved_r9  = c->r9;

    c->rsp = (c->rsp - 64ULL) & ~15ULL;
    W64(c->rsp + 0x20, a4);
    W64(c->rsp + 0x28, a5);
    push64(c, 0xDEADBEEFCAFEBABEULL); /* fake return address */
    c->rcx = a0;
    c->rdx = a1;
    c->r8  = a2;
    c->r9  = a3;

    fn(c, ud);
    uint64_t ret = c->rax;

    c->rsp = saved_rsp;
    c->rcx = saved_rcx; c->rdx = saved_rdx;
    c->r8  = saved_r8;  c->r9  = saved_r9;
    return ret;
}

/* Win64 fd_set layout matching win32_net.c */
typedef struct {
    uint32_t fd_count;
    uint32_t _pad;
    uint64_t fd_array[64];
} WinFdSet64;

/* Win64 curl_slist layout */
typedef struct WinCurlSlist {
    uint64_t data;
    uint64_t next;
} WinCurlSlist;

/* Win64 CURLMsg layout */
typedef struct {
    int32_t  msg;
    int32_t  _pad;
    uint64_t easy_handle;
    union {
        uint64_t whatever;
        int32_t  result;
    } data;
} WinCurlMsg;

/* Tiny loopback HTTP/1.1 server */
static const char *kExpectedHeader = "X-Recomp-Test: helium-ok";
static const char *kResponseBody   = "hello-win64-curl-bridge!!";

typedef struct {
    int      listen_fd;
    uint16_t port;
    int      saw_custom_header;
    int      handled;
} LoopbackServer;

static void *server_thread(void *arg) {
    LoopbackServer *srv = (LoopbackServer *)arg;
    struct sockaddr_in cli;
    socklen_t clilen = sizeof(cli);
    int fd = accept(srv->listen_fd, (struct sockaddr *)&cli, &clilen);
    if (fd >= 0) {
        char req[4096];
        size_t total = 0;
        memset(req, 0, sizeof(req));
        while (total < sizeof(req) - 1) {
            ssize_t n = recv(fd, req + total, sizeof(req) - 1 - total, 0);
            if (n <= 0) break;
            total += (size_t)n;
            if (strstr(req, "\r\n\r\n") != NULL) break;
        }
        if (strstr(req, kExpectedHeader) != NULL) {
            srv->saw_custom_header = 1;
        }
        char resp[512];
        int rlen = snprintf(resp, sizeof(resp),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: %zu\r\n"
            "X-Server-Tag: loopback-ok\r\n"
            "Connection: close\r\n"
            "\r\n"
            "%s",
            strlen(kResponseBody), kResponseBody);
        size_t sent = 0;
        while (sent < (size_t)rlen) {
            ssize_t n = send(fd, resp + sent, (size_t)rlen - sent, 0);
            if (n <= 0) break;
            sent += (size_t)n;
        }
        srv->handled = 1;
        close(fd);
    }
    return NULL;
}

static int start_server(LoopbackServer *srv) {
    memset(srv, 0, sizeof(*srv));
    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv->listen_fd >= 0);
    int one = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t alen = sizeof(addr);
    assert(getsockname(srv->listen_fd, (struct sockaddr *)&addr, &alen) == 0);
    srv->port = ntohs(addr.sin_port);
    assert(listen(srv->listen_fd, 4) == 0);
    return 0;
}

/* Guest callback state */
typedef struct {
    char   body[1024];
    size_t body_len;
    char   headers[2048];
    size_t hdr_len;
    int    write_calls;
    int    header_calls;
    int    xferinfo_calls;
    int    progress_calls;
    int    debug_calls;
    int    share_locks;
    int    share_unlocks;
    double last_prog_dltotal;
    double last_prog_dlnow;
    double last_prog_ultotal;
    double last_prog_ulnow;
} CallbackState;

static void guest_write_cb(CPU64 *c, void *ud) {
    (void)ud;
    const char *ptr = (const char *)(uintptr_t)win64_arg_i(c, 0);
    size_t size = (size_t)win64_arg_i(c, 1);
    size_t nmemb = (size_t)win64_arg_i(c, 2);
    CallbackState *st = (CallbackState *)(uintptr_t)win64_arg_i(c, 3);
    size_t n = size * nmemb;
    assert(st != NULL);
    if (st->body_len + n < sizeof(st->body)) {
        memcpy(st->body + st->body_len, ptr, n);
        st->body_len += n;
        st->body[st->body_len] = '\0';
    }
    st->write_calls++;
    c->rax = n;
}

static void guest_header_cb(CPU64 *c, void *ud) {
    (void)ud;
    const char *ptr = (const char *)(uintptr_t)win64_arg_i(c, 0);
    size_t size = (size_t)win64_arg_i(c, 1);
    size_t nmemb = (size_t)win64_arg_i(c, 2);
    CallbackState *st = (CallbackState *)(uintptr_t)win64_arg_i(c, 3);
    size_t n = size * nmemb;
    assert(st != NULL);
    if (st->hdr_len + n < sizeof(st->headers)) {
        memcpy(st->headers + st->hdr_len, ptr, n);
        st->hdr_len += n;
        st->headers[st->hdr_len] = '\0';
    }
    st->header_calls++;
    c->rax = n;
}

static void guest_xferinfo_cb(CPU64 *c, void *ud) {
    (void)ud;
    CallbackState *st = (CallbackState *)(uintptr_t)win64_arg_i(c, 0);
    assert(st != NULL);
    (void)win64_arg_i(c, 1); /* dltotal */
    (void)win64_arg_i(c, 2); /* dlnow */
    (void)win64_arg_i(c, 3); /* ultotal */
    (void)win64_arg_i(c, 4); /* ulnow */
    st->xferinfo_calls++;
    c->rax = 0; /* continue */
}

static void guest_progress_cb(CPU64 *c, void *ud) {
    (void)ud;
    CallbackState *st = (CallbackState *)(uintptr_t)win64_arg_i(c, 0);
    assert(st != NULL);
    st->last_prog_dltotal = win64_arg_d(c, 1);
    st->last_prog_dlnow   = win64_arg_d(c, 2);
    st->last_prog_ultotal = win64_arg_d(c, 3);
    st->last_prog_ulnow   = win64_arg_d(c, 4);
    st->progress_calls++;
    c->rax = 0; /* continue */
}

static void guest_debug_cb(CPU64 *c, void *ud) {
    (void)ud;
    CallbackState *st = (CallbackState *)(uintptr_t)win64_arg_i(c, 4);
    assert(st != NULL);
    st->debug_calls++;
    c->rax = 0;
}

static void guest_share_lock_cb(CPU64 *c, void *ud) {
    (void)ud;
    CallbackState *st = (CallbackState *)(uintptr_t)win64_arg_i(c, 3);
    assert(st != NULL);
    st->share_locks++;
}

static void guest_share_unlock_cb(CPU64 *c, void *ud) {
    (void)ud;
    CallbackState *st = (CallbackState *)(uintptr_t)win64_arg_i(c, 2);
    assert(st != NULL);
    st->share_unlocks++;
}

static int g_pass = 0;
static void ok(const char *label) {
    g_pass++;
    printf("[PASS] %s\n", label);
}

int main(void) {
    char *argv[] = { "curl_check", NULL };
    char *envp[] = { NULL };
    rt_init(1, argv, envp);
    rt_register_win32_curl();

    CPU64 cpu;
    rt_init_thread_cpu(&cpu, 1024 * 1024);

    /* 1. Every bridged libcurl.dll entry point is registered */
    static const char *kRequiredImports[] = {
        "curl_global_init",
        "curl_global_cleanup",
        "curl_easy_init",
        "curl_easy_cleanup",
        "curl_easy_setopt",
        "curl_easy_perform",
        "curl_easy_getinfo",
        "curl_easy_strerror",
        "curl_multi_init",
        "curl_multi_cleanup",
        "curl_multi_add_handle",
        "curl_multi_remove_handle",
        "curl_multi_perform",
        "curl_multi_timeout",
        "curl_multi_fdset",
        "curl_multi_info_read",
        "curl_multi_setopt",
        "curl_multi_strerror",
        "curl_share_init",
        "curl_share_setopt",
        "curl_share_cleanup",
        "curl_slist_append",
        "curl_slist_free_all",
    };
    for (size_t i = 0; i < sizeof(kRequiredImports) / sizeof(kRequiredImports[0]); i++) {
        void *ud = NULL;
        RTShimFn fn = rt_find_shim(kRequiredImports[i], &ud);
        if (!fn) {
            fprintf(stderr, "MISSING SHIM: %s\n", kRequiredImports[i]);
            return 1;
        }
    }
    ok("libcurl.dll entry points registered");

    /* 2. curl_global_init with garbage upper 32 bits (LLP64 long truncation) */
    uint64_t grc = call_shim(&cpu, "curl_global_init",
                             0xCAFEBABE00000000ULL | (uint64_t)(uint32_t)CURL_GLOBAL_DEFAULT,
                             0, 0, 0, 0, 0);
    assert((int32_t)grc == CURLE_OK);
    ok("curl_global_init LLP64 truncation");

    /* 3. curl_easy_strerror / curl_multi_strerror */
    const char *es = (const char *)(uintptr_t)call_shim(&cpu, "curl_easy_strerror", CURLE_OK, 0, 0, 0, 0, 0);
    const char *ms = (const char *)(uintptr_t)call_shim(&cpu, "curl_multi_strerror", CURLM_OK, 0, 0, 0, 0, 0);
    assert(es != NULL && strlen(es) > 0);
    assert(ms != NULL && strlen(ms) > 0);
    ok("curl_easy_strerror & curl_multi_strerror");

    /* 4. curl_slist_append / traversal / curl_slist_free_all */
    uint64_t sl = 0;
    sl = call_shim(&cpu, "curl_slist_append", sl, (uint64_t)(uintptr_t)kExpectedHeader, 0, 0, 0, 0);
    sl = call_shim(&cpu, "curl_slist_append", sl, (uint64_t)(uintptr_t)"Accept: text/plain", 0, 0, 0, 0);
    assert(sl != 0);
    WinCurlSlist *n0 = (WinCurlSlist *)(uintptr_t)sl;
    assert(strcmp((const char *)(uintptr_t)n0->data, kExpectedHeader) == 0);
    assert(n0->next != 0);
    WinCurlSlist *n1 = (WinCurlSlist *)(uintptr_t)n0->next;
    assert(strcmp((const char *)(uintptr_t)n1->data, "Accept: text/plain") == 0);
    assert(n1->next == 0);
    ok("curl_slist_append & guest layout traversal");

    /* 5. Real HTTP GET via curl_multi_* + guest callback trampolines + LLP64 getinfo */
    LoopbackServer srv;
    start_server(&srv);
    pthread_t srv_tid;
    assert(pthread_create(&srv_tid, NULL, server_thread, &srv) == 0);

    uint64_t write_thunk    = rt_alloc_dynamic_thunk("guest_write_cb", guest_write_cb, NULL);
    uint64_t header_thunk   = rt_alloc_dynamic_thunk("guest_header_cb", guest_header_cb, NULL);
    uint64_t xfer_thunk     = rt_alloc_dynamic_thunk("guest_xferinfo_cb", guest_xferinfo_cb, NULL);
    uint64_t prog_thunk     = rt_alloc_dynamic_thunk("guest_progress_cb", guest_progress_cb, NULL);
    uint64_t debug_thunk    = rt_alloc_dynamic_thunk("guest_debug_cb", guest_debug_cb, NULL);
    uint64_t shlock_thunk   = rt_alloc_dynamic_thunk("guest_share_lock_cb", guest_share_lock_cb, NULL);
    uint64_t shunlock_thunk = rt_alloc_dynamic_thunk("guest_share_unlock_cb", guest_share_unlock_cb, NULL);
    assert(write_thunk && header_thunk && xfer_thunk && prog_thunk && debug_thunk && shlock_thunk && shunlock_thunk);

    CallbackState st;
    memset(&st, 0, sizeof(st));

    uint64_t share = call_shim(&cpu, "curl_share_init", 0, 0, 0, 0, 0, 0);
    assert(share != 0);
    assert((int32_t)call_shim(&cpu, "curl_share_setopt", share, CURLSHOPT_USERDATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLSHE_OK);
    assert((int32_t)call_shim(&cpu, "curl_share_setopt", share, CURLSHOPT_LOCKFUNC, shlock_thunk, 0, 0, 0) == CURLSHE_OK);
    assert((int32_t)call_shim(&cpu, "curl_share_setopt", share, CURLSHOPT_UNLOCKFUNC, shunlock_thunk, 0, 0, 0) == CURLSHE_OK);
    assert((int32_t)call_shim(&cpu, "curl_share_setopt", share, CURLSHOPT_SHARE, 0xABCD000000000000ULL | CURL_LOCK_DATA_DNS, 0, 0, 0) == CURLSHE_OK);

    uint64_t easy = call_shim(&cpu, "curl_easy_init", 0, 0, 0, 0, 0, 0);
    assert(easy != 0);

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/test", srv.port);
    uint64_t priv_sentinel = 0x0123456789ABCDEFULL;

    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_URL, (uint64_t)(uintptr_t)url, 0, 0, 0) == CURLE_OK);
    /* Pass garbage upper 32 bits for CURLOPT_PORT (0 = use URL port) to verify LLP64 truncation */
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_PORT, 0xDEAD000000000000ULL, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_HTTPHEADER, sl, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEDATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEFUNCTION, write_thunk, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_HEADERDATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_HEADERFUNCTION, header_thunk, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_XFERINFODATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_XFERINFOFUNCTION, xfer_thunk, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_NOPROGRESS, 0xBBBB000000000000ULL, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_DEBUGDATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_DEBUGFUNCTION, debug_thunk, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_VERBOSE, 0xCCCC000000000001ULL, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_PRIVATE, priv_sentinel, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_SHARE, share, 0, 0, 0) == CURLE_OK);

    uint64_t multi = call_shim(&cpu, "curl_multi_init", 0, 0, 0, 0, 0, 0);
    assert(multi != 0);
    assert((int32_t)call_shim(&cpu, "curl_multi_setopt", multi, CURLMOPT_MAXCONNECTS, 0xEEEE000000000008ULL, 0, 0, 0) == CURLM_OK);
    assert((int32_t)call_shim(&cpu, "curl_multi_add_handle", multi, easy, 0, 0, 0, 0) == CURLM_OK);

    /* Check curl_multi_timeout writes EXACTLY 4 bytes */
    uint64_t timeout_buf = 0x1122334455667788ULL;
    assert((int32_t)call_shim(&cpu, "curl_multi_timeout", multi, (uint64_t)(uintptr_t)&timeout_buf, 0, 0, 0, 0) == CURLM_OK);
    assert((timeout_buf >> 32) == 0x11223344U);
    ok("curl_multi_timeout exact 32-bit LLP64 write");

    int32_t running = 0;
    int saw_fd = 0;
    int iters = 0;
    do {
        CURLMcode mc = (CURLMcode)(int32_t)call_shim(&cpu, "curl_multi_perform",
                                                     multi, (uint64_t)(uintptr_t)&running, 0, 0, 0, 0);
        assert(mc == CURLM_OK);
        if (!running) break;

        WinFdSet64 rfd, wfd, efd;
        memset(&rfd, 0, sizeof(rfd));
        memset(&wfd, 0, sizeof(wfd));
        memset(&efd, 0, sizeof(efd));
        int32_t max_fd = -2;
        mc = (CURLMcode)(int32_t)call_shim(&cpu, "curl_multi_fdset", multi,
                                           (uint64_t)(uintptr_t)&rfd,
                                           (uint64_t)(uintptr_t)&wfd,
                                           (uint64_t)(uintptr_t)&efd,
                                           (uint64_t)(uintptr_t)&max_fd, 0);
        assert(mc == CURLM_OK);
        if (max_fd >= 0) {
            if (rfd.fd_count > 0 || wfd.fd_count > 0) saw_fd = 1;
            assert(rfd.fd_count <= 64 && wfd.fd_count <= 64 && efd.fd_count <= 64);
        }
        usleep(1000);
        iters++;
        assert(iters < 5000);
    } while (running > 0);

    pthread_join(srv_tid, NULL);
    close(srv.listen_fd);

    assert(srv.handled == 1);
    assert(srv.saw_custom_header == 1);
    assert(st.write_calls > 0);
    assert(st.header_calls > 0);
    assert(st.xferinfo_calls > 0);
    assert(st.debug_calls > 0);
    assert(st.share_locks > 0 && st.share_unlocks > 0);
    assert(strcmp(st.body, kResponseBody) == 0);
    assert(strstr(st.headers, "X-Server-Tag: loopback-ok") != NULL);
    assert(saw_fd == 1);
    ok("curl_multi_perform + fdset + HTTP GET + header/write/xferinfo/debug/share trampolines");

    /* 6. curl_multi_info_read */
    int32_t msgs_left = -1;
    uint64_t msg_va = call_shim(&cpu, "curl_multi_info_read", multi, (uint64_t)(uintptr_t)&msgs_left, 0, 0, 0, 0);
    assert(msg_va != 0);
    WinCurlMsg *msg = (WinCurlMsg *)(uintptr_t)msg_va;
    assert(msg->msg == CURLMSG_DONE);
    assert(msg->easy_handle == easy); /* MUST be guest wrapper pointer, not raw native CURL* */
    assert(msg->data.result == CURLE_OK);
    assert(msgs_left == 0);
    assert(call_shim(&cpu, "curl_multi_info_read", multi, (uint64_t)(uintptr_t)&msgs_left, 0, 0, 0, 0) == 0);
    ok("curl_multi_info_read guest handle translation");

    /* 7. curl_easy_getinfo LLP64 / double / string / off_t / private checks */
    uint64_t code_buf = 0xDEADBEEF11223344ULL;
    assert((int32_t)call_shim(&cpu, "curl_easy_getinfo", easy, CURLINFO_RESPONSE_CODE, (uint64_t)(uintptr_t)&code_buf, 0, 0, 0) == CURLE_OK);
    assert((uint32_t)(code_buf & 0xFFFFFFFFULL) == 200U);
    assert((uint32_t)(code_buf >> 32) == 0xDEADBEEFU); /* upper 32 bits MUST be untouched! */
    ok("curl_easy_getinfo(CURLINFO_RESPONSE_CODE) exact 32-bit LLP64 write");

    double total_time = -1.0;
    assert((int32_t)call_shim(&cpu, "curl_easy_getinfo", easy, CURLINFO_TOTAL_TIME, (uint64_t)(uintptr_t)&total_time, 0, 0, 0) == CURLE_OK);
    assert(total_time >= 0.0);

    uint64_t eff_url = 0;
    assert((int32_t)call_shim(&cpu, "curl_easy_getinfo", easy, CURLINFO_EFFECTIVE_URL, (uint64_t)(uintptr_t)&eff_url, 0, 0, 0) == CURLE_OK);
    assert(eff_url != 0 && strstr((const char *)(uintptr_t)eff_url, "127.0.0.1") != NULL);

    uint64_t ct = 0;
    assert((int32_t)call_shim(&cpu, "curl_easy_getinfo", easy, CURLINFO_CONTENT_TYPE, (uint64_t)(uintptr_t)&ct, 0, 0, 0) == CURLE_OK);
    assert(ct != 0 && strstr((const char *)(uintptr_t)ct, "text/plain") != NULL);

    uint64_t priv_out = 0;
    assert((int32_t)call_shim(&cpu, "curl_easy_getinfo", easy, CURLINFO_PRIVATE, (uint64_t)(uintptr_t)&priv_out, 0, 0, 0) == CURLE_OK);
    assert(priv_out == priv_sentinel);

    int64_t dl_sz = -1;
    assert((int32_t)call_shim(&cpu, "curl_easy_getinfo", easy, CURLINFO_SIZE_DOWNLOAD_T, (uint64_t)(uintptr_t)&dl_sz, 0, 0, 0) == CURLE_OK);
    assert(dl_sz == (int64_t)strlen(kResponseBody));
    ok("curl_easy_getinfo double/string/private/off_t");

    /* 8. Cleanup handle, multi, share, slist */
    assert((int32_t)call_shim(&cpu, "curl_multi_remove_handle", multi, easy, 0, 0, 0, 0) == CURLM_OK);
    call_shim(&cpu, "curl_easy_cleanup", easy, 0, 0, 0, 0, 0);
    assert((int32_t)call_shim(&cpu, "curl_multi_cleanup", multi, 0, 0, 0, 0, 0) == CURLM_OK);
    assert((int32_t)call_shim(&cpu, "curl_share_cleanup", share, 0, 0, 0, 0, 0) == CURLSHE_OK);
    call_shim(&cpu, "curl_slist_free_all", sl, 0, 0, 0, 0, 0);
    ok("cleanup easy/multi/share/slist");

    /* 9. Second request testing deprecated CURLOPT_PROGRESSFUNCTION (xmm1..xmm3 + stack double) */
    start_server(&srv);
    assert(pthread_create(&srv_tid, NULL, server_thread, &srv) == 0);
    memset(&st, 0, sizeof(st));
    st.last_prog_dltotal = -1.0;

    easy = call_shim(&cpu, "curl_easy_init", 0, 0, 0, 0, 0, 0);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/prog", srv.port);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_URL, (uint64_t)(uintptr_t)url, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEDATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEFUNCTION, write_thunk, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_PROGRESSDATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLE_OK);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_PROGRESSFUNCTION, prog_thunk, 0, 0, 0) == CURLE_OK);
#pragma clang diagnostic pop
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_NOPROGRESS, 0, 0, 0, 0) == CURLE_OK);

    multi = call_shim(&cpu, "curl_multi_init", 0, 0, 0, 0, 0, 0);
    assert((int32_t)call_shim(&cpu, "curl_multi_add_handle", multi, easy, 0, 0, 0, 0) == CURLM_OK);
    iters = 0;
    do {
        assert((int32_t)call_shim(&cpu, "curl_multi_perform", multi, (uint64_t)(uintptr_t)&running, 0, 0, 0, 0) == CURLM_OK);
        if (!running) break;
        usleep(1000);
        iters++;
        assert(iters < 5000);
    } while (running > 0);
    pthread_join(srv_tid, NULL);
    close(srv.listen_fd);
    assert(st.progress_calls > 0);
    assert(st.last_prog_dltotal >= 0.0 && st.last_prog_dlnow >= 0.0 && st.last_prog_ultotal >= 0.0 && st.last_prog_ulnow >= 0.0);
    assert((int32_t)call_shim(&cpu, "curl_multi_remove_handle", multi, easy, 0, 0, 0, 0) == CURLM_OK);
    call_shim(&cpu, "curl_easy_cleanup", easy, 0, 0, 0, 0, 0);
    assert((int32_t)call_shim(&cpu, "curl_multi_cleanup", multi, 0, 0, 0, 0, 0) == CURLM_OK);
    ok("CURLOPT_PROGRESSFUNCTION xmm1..xmm3 + stack double trampoline");

    /* 10a. Blocking curl_easy_perform: the write callback runs on the calling thread */
    start_server(&srv);
    assert(pthread_create(&srv_tid, NULL, server_thread, &srv) == 0);
    memset(&st, 0, sizeof(st));
    easy = call_shim(&cpu, "curl_easy_init", 0, 0, 0, 0, 0, 0);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/easy", srv.port);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_URL, (uint64_t)(uintptr_t)url, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEDATA, (uint64_t)(uintptr_t)&st, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEFUNCTION, write_thunk, 0, 0, 0) == CURLE_OK);
    assert((int32_t)call_shim(&cpu, "curl_easy_perform", easy, 0, 0, 0, 0, 0) == CURLE_OK);
    pthread_join(srv_tid, NULL);
    close(srv.listen_fd);
    assert(st.write_calls > 0 && st.body_len == strlen(kResponseBody));
    assert(memcmp(st.body, kResponseBody, st.body_len) == 0);
    call_shim(&cpu, "curl_easy_cleanup", easy, 0, 0, 0, 0, 0);
    assert((int32_t)call_shim(&cpu, "curl_easy_perform", 0, 0, 0, 0, 0, 0) == CURLE_BAD_FUNCTION_ARGUMENT);
    ok("curl_easy_perform blocking transfer + write trampoline");

    /* 10. Null handle safety checks */
    assert((int32_t)call_shim(&cpu, "curl_easy_setopt", 0, CURLOPT_URL, 0, 0, 0, 0) == CURLE_BAD_FUNCTION_ARGUMENT);
    assert((int32_t)call_shim(&cpu, "curl_easy_getinfo", 0, CURLINFO_RESPONSE_CODE, 0, 0, 0, 0) == CURLE_BAD_FUNCTION_ARGUMENT);
    assert((int32_t)call_shim(&cpu, "curl_multi_perform", 0, 0, 0, 0, 0, 0) == CURLM_BAD_HANDLE);
    assert((int32_t)call_shim(&cpu, "curl_multi_timeout", 0, 0, 0, 0, 0, 0) == CURLM_BAD_HANDLE);
    assert((int32_t)call_shim(&cpu, "curl_multi_fdset", 0, 0, 0, 0, 0, 0) == CURLM_BAD_HANDLE);
    assert(call_shim(&cpu, "curl_multi_info_read", 0, 0, 0, 0, 0, 0) == 0);
    assert((int32_t)call_shim(&cpu, "curl_share_setopt", 0, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS, 0, 0, 0) == CURLSHE_INVALID);
    call_shim(&cpu, "curl_easy_cleanup", 0, 0, 0, 0, 0, 0);
    call_shim(&cpu, "curl_slist_free_all", 0, 0, 0, 0, 0, 0);
    ok("null handle edge cases");

    /* 11. Guest FILE* options (WRITEDATA, HEADERDATA, STDERR, and resetting WRITEFUNCTION to NULL) */
    for (int pass = 0; pass < 2; pass++) {
        g_fake_body_fp = tmpfile();
        g_fake_hdr_fp = tmpfile();
        g_fake_err_fp = tmpfile();
        assert(g_fake_body_fp && g_fake_hdr_fp && g_fake_err_fp);
        g_file_ptr_calls = 0;
        start_server(&srv);
        assert(pthread_create(&srv_tid, NULL, server_thread, &srv) == 0);
        easy = call_shim(&cpu, "curl_easy_init", 0, 0, 0, 0, 0, 0);
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/file%d", srv.port, pass);
        assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_URL, (uint64_t)(uintptr_t)url, 0, 0, 0) == CURLE_OK);
        if (pass == 1) {
            assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEFUNCTION, write_thunk, 0, 0, 0) == CURLE_OK);
            assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEDATA, 0xF11E0001ULL, 0, 0, 0) == CURLE_OK);
            assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEFUNCTION, 0, 0, 0, 0) == CURLE_OK);
        } else {
            assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_WRITEDATA, 0xF11E0001ULL, 0, 0, 0) == CURLE_OK);
        }
        assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_HEADERDATA, 0xF11E0002ULL, 0, 0, 0) == CURLE_OK);
        assert((int32_t)call_shim(&cpu, "curl_easy_setopt", easy, CURLOPT_STDERR, 0xF11E0003ULL, 0, 0, 0) == CURLE_OK);
        assert((int32_t)call_shim(&cpu, "curl_easy_perform", easy, 0, 0, 0, 0, 0) == CURLE_OK);
        pthread_join(srv_tid, NULL);
        close(srv.listen_fd);
        call_shim(&cpu, "curl_easy_cleanup", easy, 0, 0, 0, 0, 0);

        char fbuf[4096];
        fflush(g_fake_body_fp); rewind(g_fake_body_fp);
        size_t bn = fread(fbuf, 1, sizeof(fbuf) - 1, g_fake_body_fp);
        fbuf[bn] = '\0';
        assert(bn == strlen(kResponseBody) && strcmp(fbuf, kResponseBody) == 0);
        fflush(g_fake_hdr_fp); rewind(g_fake_hdr_fp);
        size_t hn = fread(fbuf, 1, sizeof(fbuf) - 1, g_fake_hdr_fp);
        fbuf[hn] = '\0';
        assert(strstr(fbuf, "X-Server-Tag: loopback-ok") != NULL);
        assert(g_file_ptr_calls >= 3);
        fclose(g_fake_body_fp); fclose(g_fake_hdr_fp); fclose(g_fake_err_fp);
        g_fake_body_fp = g_fake_hdr_fp = g_fake_err_fp = NULL;
    }
    ok("guest FILE* routing through win32_file_ptr (WRITEDATA/HEADERDATA/STDERR/reset)");

    call_shim(&cpu, "curl_global_cleanup", 0, 0, 0, 0, 0, 0);
    rt_destroy_thread_cpu(&cpu);
    printf("\nALL %d curl shim tests passed!\n", g_pass);
    return 0;
}
