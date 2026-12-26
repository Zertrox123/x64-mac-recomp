/*
 * win32_curl.c — Win64 libcurl.dll -> native macOS libcurl (-lcurl) bridge.
 *
 * rt_register_win32_curl():
 *   - Bridges the global, easy, multi, share and slist entry points listed below
 *   - Handles LLP64 (Win64 32-bit long) vs LP64 (macOS ARM64 64-bit long)
 *   - Trampolines guest x86-64 callbacks via rt_invoke_win64 / Win64 FP ABI
 *   - Translates CURLMsg easy_handle pointers back to guest wrapper handles
 *   - Translates POSIX fd_set to Win64 WS2_32 fd_set in curl_multi_fdset
 *   - Translates BSD sockaddr/AF_INET6 to WinSock layout in opensocket callbacks
 */

#define _DARWIN_C_SOURCE
#include <curl/curl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>

#include "cpu64.h"
#include "runtime64.h"
#include "win64_abi.h"

/* Win64 layout definitions matching win32_net.c / Win64 LLP64 libcurl */
typedef struct {
    uint32_t fd_count;
    uint32_t _pad;
    uint64_t fd_array[64];
} WinFdSet64;

typedef struct {
    int32_t  msg;
    int32_t  _pad;
    uint64_t easy_handle;
    union {
        uint64_t whatever;
        int32_t  result;
    } data;
} W32CurlMsg;

_Static_assert(sizeof(struct curl_slist) == 16, "curl_slist must be 16 bytes");
_Static_assert(offsetof(struct curl_slist, data) == 0, "curl_slist.data offset");
_Static_assert(offsetof(struct curl_slist, next) == 8, "curl_slist.next offset");
_Static_assert(sizeof(W32CurlMsg) == 24, "CURLMsg must be 24 bytes");
_Static_assert(offsetof(W32CurlMsg, easy_handle) == 8, "CURLMsg.easy_handle offset");
_Static_assert(offsetof(W32CurlMsg, data) == 16, "CURLMsg.data offset");
_Static_assert(sizeof(WinFdSet64) == 520, "Win64 fd_set must be 520 bytes");
_Static_assert(offsetof(WinFdSet64, fd_array) == 8, "Win64 fd_set.fd_array offset");

#define W32_WIN_AF_INET6 23
#define W32_RT_RETURN_SENTINEL 0xDEADBEEFCAFEBABEULL

typedef struct W32CurlEasy {
    CURL                *native;
    CPU64               *owner_cpu;

    uint64_t             write_fn;
    uint64_t             write_data;
    uint64_t             read_fn;
    uint64_t             read_data;
    uint64_t             header_fn;
    uint64_t             header_data;
    uint64_t             xferinfo_fn;
    uint64_t             progress_fn;
    uint64_t             xferinfo_data; /* shared with CURLOPT_PROGRESSDATA */
    uint64_t             debug_fn;
    uint64_t             debug_data;
    uint64_t             sockopt_fn;
    uint64_t             sockopt_data;
    uint64_t             opensocket_fn;
    uint64_t             opensocket_data;
    uint64_t             closesocket_fn;
    uint64_t             closesocket_data;
    uint64_t             seek_fn;
    uint64_t             seek_data;

    struct W32CurlEasy *next;
} W32CurlEasy;

typedef struct W32CurlMulti {
    CURLM                *native;
    CPU64                *owner_cpu;

    uint64_t              socket_fn;
    uint64_t              socket_data;
    uint64_t              timer_fn;
    uint64_t              timer_data;

    struct W32CurlMulti *next;
} W32CurlMulti;

typedef struct W32CurlShare {
    CURLSH               *native;
    CPU64                *owner_cpu;

    uint64_t              lock_fn;
    uint64_t              unlock_fn;
    uint64_t              user_data;

    struct W32CurlShare *next;
} W32CurlShare;

static pthread_mutex_t g_curl_mu = PTHREAD_MUTEX_INITIALIZER;
static W32CurlEasy   *g_easy_head = NULL;
static W32CurlMulti  *g_multi_head = NULL;
static W32CurlShare  *g_share_head = NULL;
static int             g_ssl_ctx_warned = 0;

/* ---- Wrapper tracking ---- */

static void easy_track(W32CurlEasy *e) {
    pthread_mutex_lock(&g_curl_mu);
    e->next = g_easy_head;
    g_easy_head = e;
    pthread_mutex_unlock(&g_curl_mu);
}

static void easy_untrack(W32CurlEasy *e) {
    pthread_mutex_lock(&g_curl_mu);
    W32CurlEasy **pp = &g_easy_head;
    while (*pp) {
        if (*pp == e) {
            *pp = e->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_curl_mu);
}

static W32CurlEasy *easy_from_native(CURL *native) {
    if (!native) return NULL;
    W32CurlEasy *found = NULL;
    pthread_mutex_lock(&g_curl_mu);
    for (W32CurlEasy *it = g_easy_head; it; it = it->next) {
        if (it->native == native) {
            found = it;
            break;
        }
    }
    pthread_mutex_unlock(&g_curl_mu);
    return found;
}

static void multi_track(W32CurlMulti *m) {
    pthread_mutex_lock(&g_curl_mu);
    m->next = g_multi_head;
    g_multi_head = m;
    pthread_mutex_unlock(&g_curl_mu);
}

static void multi_untrack(W32CurlMulti *m) {
    pthread_mutex_lock(&g_curl_mu);
    W32CurlMulti **pp = &g_multi_head;
    while (*pp) {
        if (*pp == m) {
            *pp = m->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_curl_mu);
}

static void share_track(W32CurlShare *s) {
    pthread_mutex_lock(&g_curl_mu);
    s->next = g_share_head;
    g_share_head = s;
    pthread_mutex_unlock(&g_curl_mu);
}

static void share_untrack(W32CurlShare *s) {
    pthread_mutex_lock(&g_curl_mu);
    W32CurlShare **pp = &g_share_head;
    while (*pp) {
        if (*pp == s) {
            *pp = s->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_curl_mu);
}

static inline CPU64 *cb_cpu_for(CPU64 *owner) {
    return g_tls_cpu ? g_tls_cpu : owner;
}

__attribute__((weak)) FILE *win32_file_ptr(uint64_t va) {
    return (FILE *)(uintptr_t)va;
}

static inline void *curl_file_arg(uint64_t arg) {
    return arg ? (void *)win32_file_ptr(arg) : NULL;
}

/* Win64 FP callback helper for deprecated CURLOPT_PROGRESSFUNCTION:
 * int cb(void *clientp, double dltotal, double dlnow, double ultotal, double ulnow)
 *   arg0 -> rcx
 *   arg1 -> xmm1
 *   arg2 -> xmm2
 *   arg3 -> xmm3
 *   arg4 -> [rsp_entry + 0x28]
 */
static int invoke_win64_progress(CPU64 *c, uint64_t target,
                                 uint64_t clientp,
                                 double dltotal, double dlnow,
                                 double ultotal, double ulnow) {
    uint64_t saved_rcx = c->rcx, saved_rdx = c->rdx, saved_r8  = c->r8,  saved_r9  = c->r9;
    uint64_t saved_r10 = c->r10, saved_r11 = c->r11, saved_rax = c->rax;
    uint64_t saved_rip = c->rip, saved_rsp = c->rsp;
    Xmm128 saved_xmm[6];
    memcpy(saved_xmm, c->xmm, sizeof(saved_xmm));

    uint64_t u_dlt = 0, u_dln = 0, u_ult = 0, u_uln = 0;
    memcpy(&u_dlt, &dltotal, 8);
    memcpy(&u_dln, &dlnow, 8);
    memcpy(&u_ult, &ultotal, 8);
    memcpy(&u_uln, &ulnow, 8);

    c->rsp = (c->rsp - 64ULL) & ~15ULL;
    W64(c->rsp + 0x20, u_uln);
    W64(c->rsp + 0x28, 0);
    push64(c, W32_RT_RETURN_SENTINEL);
    c->rcx = clientp;
    c->rdx = u_dlt;
    c->r8  = u_dln;
    c->r9  = u_ult;
    c->xmm[1].df[0] = dltotal;
    c->xmm[2].df[0] = dlnow;
    c->xmm[3].df[0] = ultotal;

    rt_call(c, target);
    uint64_t ret = c->rax;

    c->rcx = saved_rcx; c->rdx = saved_rdx; c->r8  = saved_r8;  c->r9  = saved_r9;
    c->r10 = saved_r10; c->r11 = saved_r11; c->rax = saved_rax;
    c->rip = saved_rip; c->rsp = saved_rsp;
    memcpy(c->xmm, saved_xmm, sizeof(saved_xmm));
    return (int)(int32_t)ret;
}

/* ---- Easy handle host-to-guest callback trampolines ---- */

static size_t tramp_write(char *ptr, size_t size, size_t nmemb, void *userdata) {
    W32CurlEasy *e = (W32CurlEasy *)userdata;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->write_fn || !cpu) return 0;
    return (size_t)rt_invoke_win64(cpu, e->write_fn,
                                   (uint64_t)(uintptr_t)ptr,
                                   (uint64_t)size,
                                   (uint64_t)nmemb,
                                   e->write_data, 0, 0);
}

static size_t tramp_read(char *buffer, size_t size, size_t nitems, void *userdata) {
    W32CurlEasy *e = (W32CurlEasy *)userdata;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->read_fn || !cpu) return CURL_READFUNC_ABORT;
    return (size_t)rt_invoke_win64(cpu, e->read_fn,
                                   (uint64_t)(uintptr_t)buffer,
                                   (uint64_t)size,
                                   (uint64_t)nitems,
                                   e->read_data, 0, 0);
}

static size_t tramp_header(char *buffer, size_t size, size_t nitems, void *userdata) {
    W32CurlEasy *e = (W32CurlEasy *)userdata;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->header_fn || !cpu) return 0;
    return (size_t)rt_invoke_win64(cpu, e->header_fn,
                                   (uint64_t)(uintptr_t)buffer,
                                   (uint64_t)size,
                                   (uint64_t)nitems,
                                   e->header_data, 0, 0);
}

static int tramp_xferinfo(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                          curl_off_t ultotal, curl_off_t ulnow) {
    W32CurlEasy *e = (W32CurlEasy *)clientp;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->xferinfo_fn || !cpu) return 0;
    uint64_t r = rt_invoke_win64(cpu, e->xferinfo_fn,
                                 e->xferinfo_data,
                                 (uint64_t)dltotal,
                                 (uint64_t)dlnow,
                                 (uint64_t)ultotal,
                                 (uint64_t)ulnow, 0);
    return (int)(int32_t)r;
}

static int tramp_progress(void *clientp, double dltotal, double dlnow,
                          double ultotal, double ulnow) {
    W32CurlEasy *e = (W32CurlEasy *)clientp;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->progress_fn || !cpu) return 0;
    return invoke_win64_progress(cpu, e->progress_fn,
                                 e->xferinfo_data,
                                 dltotal, dlnow, ultotal, ulnow);
}

static int tramp_debug(CURL *handle, curl_infotype type, char *data, size_t size, void *clientp) {
    (void)handle;
    W32CurlEasy *e = (W32CurlEasy *)clientp;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->debug_fn || !cpu) return 0;
    uint64_t r = rt_invoke_win64(cpu, e->debug_fn,
                                 (uint64_t)(uintptr_t)e,
                                 (uint64_t)(uint32_t)type,
                                 (uint64_t)(uintptr_t)data,
                                 (uint64_t)size,
                                 e->debug_data, 0);
    return (int)(int32_t)r;
}

static int tramp_sockopt(void *clientp, curl_socket_t curlfd, curlsocktype purpose) {
    W32CurlEasy *e = (W32CurlEasy *)clientp;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->sockopt_fn || !cpu) return CURL_SOCKOPT_OK;
    uint64_t r = rt_invoke_win64(cpu, e->sockopt_fn,
                                 e->sockopt_data,
                                 (uint64_t)curlfd,
                                 (uint64_t)(uint32_t)purpose,
                                 0, 0, 0);
    return (int)(int32_t)r;
}

static curl_socket_t tramp_opensocket(void *clientp, curlsocktype purpose,
                                      struct curl_sockaddr *address) {
    W32CurlEasy *e = (W32CurlEasy *)clientp;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->opensocket_fn || !cpu) return CURL_SOCKET_BAD;

    uint8_t win_buf[offsetof(struct curl_sockaddr, addr) + sizeof(struct sockaddr_storage)];
    memset(win_buf, 0, sizeof(win_buf));
    if (address) {
        struct curl_sockaddr *wa = (struct curl_sockaddr *)win_buf;
        wa->family = (address->family == AF_INET6) ? W32_WIN_AF_INET6 : address->family;
        wa->socktype = address->socktype;
        wa->protocol = address->protocol;
        wa->addrlen = address->addrlen;
        size_t copy_len = address->addrlen;
        if (copy_len > sizeof(struct sockaddr_storage)) copy_len = sizeof(struct sockaddr_storage);
        if (copy_len > 0) {
            uint8_t *dst_sa = (uint8_t *)&wa->addr;
            memcpy(dst_sa, &address->addr, copy_len);
            if (copy_len >= 2) {
                uint16_t wfam = (address->addr.sa_family == AF_INET6)
                                    ? (uint16_t)W32_WIN_AF_INET6
                                    : (uint16_t)address->addr.sa_family;
                dst_sa[0] = (uint8_t)(wfam & 0xFFU);
                dst_sa[1] = (uint8_t)(wfam >> 8);
            }
        }
    }

    uint64_t r = rt_invoke_win64(cpu, e->opensocket_fn,
                                 e->opensocket_data,
                                 (uint64_t)(uint32_t)purpose,
                                 address ? (uint64_t)(uintptr_t)win_buf : 0,
                                 0, 0, 0);
    if (r == ~0ULL || (int64_t)r < 0) return CURL_SOCKET_BAD;
    return (curl_socket_t)r;
}

static int tramp_closesocket(void *clientp, curl_socket_t item) {
    W32CurlEasy *e = (W32CurlEasy *)clientp;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->closesocket_fn || !cpu) return 0;
    uint64_t r = rt_invoke_win64(cpu, e->closesocket_fn,
                                 e->closesocket_data,
                                 (uint64_t)item,
                                 0, 0, 0, 0);
    return (int)(int32_t)r;
}

static int tramp_seek(void *userp, curl_off_t offset, int origin) {
    W32CurlEasy *e = (W32CurlEasy *)userp;
    CPU64 *cpu = e ? cb_cpu_for(e->owner_cpu) : NULL;
    if (!e || !e->seek_fn || !cpu) return CURL_SEEKFUNC_CANTSEEK;
    uint64_t r = rt_invoke_win64(cpu, e->seek_fn,
                                 e->seek_data,
                                 (uint64_t)offset,
                                 (uint64_t)(uint32_t)origin,
                                 0, 0, 0);
    return (int)(int32_t)r;
}

/* ---- Multi handle host-to-guest callback trampolines ---- */

static int tramp_multi_socket(CURL *easy, curl_socket_t s, int what,
                              void *userp, void *socketp) {
    W32CurlMulti *m = (W32CurlMulti *)userp;
    CPU64 *cpu = m ? cb_cpu_for(m->owner_cpu) : NULL;
    if (!m || !m->socket_fn || !cpu) return 0;
    W32CurlEasy *ge = easy_from_native(easy);
    uint64_t r = rt_invoke_win64(cpu, m->socket_fn,
                                 (uint64_t)(uintptr_t)(ge ? (void *)ge : (void *)easy),
                                 (uint64_t)s,
                                 (uint64_t)(uint32_t)what,
                                 m->socket_data,
                                 (uint64_t)(uintptr_t)socketp, 0);
    return (int)(int32_t)r;
}

static int tramp_multi_timer(CURLM *multi, long timeout_ms, void *userp) {
    (void)multi;
    W32CurlMulti *m = (W32CurlMulti *)userp;
    CPU64 *cpu = m ? cb_cpu_for(m->owner_cpu) : NULL;
    if (!m || !m->timer_fn || !cpu) return 0;
    uint64_t r = rt_invoke_win64(cpu, m->timer_fn,
                                 (uint64_t)(uintptr_t)m,
                                 (uint64_t)(uint32_t)(int32_t)timeout_ms,
                                 m->timer_data, 0, 0, 0);
    return (int)(int32_t)r;
}

/* ---- Share handle host-to-guest callback trampolines ---- */

static void tramp_share_lock(CURL *handle, curl_lock_data data,
                             curl_lock_access access, void *userptr) {
    W32CurlShare *s = (W32CurlShare *)userptr;
    CPU64 *cpu = s ? cb_cpu_for(s->owner_cpu) : NULL;
    if (!s || !s->lock_fn || !cpu) return;
    W32CurlEasy *ge = easy_from_native(handle);
    (void)rt_invoke_win64(cpu, s->lock_fn,
                          (uint64_t)(uintptr_t)ge,
                          (uint64_t)(uint32_t)data,
                          (uint64_t)(uint32_t)access,
                          s->user_data, 0, 0);
}

static void tramp_share_unlock(CURL *handle, curl_lock_data data, void *userptr) {
    W32CurlShare *s = (W32CurlShare *)userptr;
    CPU64 *cpu = s ? cb_cpu_for(s->owner_cpu) : NULL;
    if (!s || !s->unlock_fn || !cpu) return;
    W32CurlEasy *ge = easy_from_native(handle);
    (void)rt_invoke_win64(cpu, s->unlock_fn,
                          (uint64_t)(uintptr_t)ge,
                          (uint64_t)(uint32_t)data,
                          s->user_data, 0, 0, 0);
}

/* ---- Win64 fd_set helper ---- */

static void win_fdset_add(WinFdSet64 *dst, int fd) {
    if (!dst || fd < 0) return;
    uint32_t cnt = dst->fd_count;
    if (cnt >= 64) return;
    uint64_t s = (uint64_t)(unsigned int)fd;
    for (uint32_t i = 0; i < cnt; i++) {
        if (dst->fd_array[i] == s) return;
    }
    dst->fd_array[cnt] = s;
    dst->fd_count = cnt + 1;
}

static void posix_to_win_fdset(const fd_set *src, int max_fd, WinFdSet64 *dst) {
    if (!src || !dst || max_fd < 0) return;
    if (max_fd >= FD_SETSIZE) max_fd = FD_SETSIZE - 1;
    for (int fd = 0; fd <= max_fd; fd++) {
        if (FD_ISSET(fd, src)) {
            win_fdset_add(dst, fd);
        }
    }
}

/* ---- Shims (all 21 libcurl.dll imports + bonus curl_share_cleanup) ---- */

static void w_curl_global_init(CPU64 *c, void *ud) {
    (void)ud;
    long flags = (long)(int32_t)c->rcx; /* LLP64 long is 32-bit */
    c->rax = (uint64_t)(uint32_t)curl_global_init(flags);
}

static void w_curl_global_cleanup(CPU64 *c, void *ud) {
    (void)ud;
    curl_global_cleanup();
    c->rax = 0;
}

static int curl_trace_enabled(void) {
    static int s = -1;
    if (s < 0) s = (getenv("ELF64_CURL_TRACE") != NULL) ? 1 : 0;
    return s;
}

static void w_curl_easy_init(CPU64 *c, void *ud) {
    (void)ud;
    CURL *native = curl_easy_init();
    if (!native) {
        c->rax = 0;
        return;
    }
    W32CurlEasy *e = (W32CurlEasy *)calloc(1, sizeof(W32CurlEasy));
    if (!e) {
        curl_easy_cleanup(native);
        c->rax = 0;
        return;
    }
    e->native = native;
    e->owner_cpu = c;
    easy_track(e);
    if (curl_trace_enabled()) fprintf(stderr, "[curl] easy_init -> %p\n", (void *)e);
    c->rax = (uint64_t)(uintptr_t)e;
}

static void w_curl_easy_cleanup(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlEasy *e = (W32CurlEasy *)(uintptr_t)c->rcx;
    if (!e) return;
    easy_untrack(e);
    if (e->native) curl_easy_cleanup(e->native);
    free(e);
    c->rax = 0;
}

static void w_curl_easy_setopt(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlEasy *e = (W32CurlEasy *)(uintptr_t)c->rcx;
    if (!e || !e->native) {
        c->rax = (uint64_t)(uint32_t)CURLE_BAD_FUNCTION_ARGUMENT;
        return;
    }
    e->owner_cpu = c;
    CURLoption opt = (CURLoption)(int32_t)c->rdx;
    uint64_t arg = c->r8;
    CURLcode rc = CURLE_OK;
    if (curl_trace_enabled() && (int)opt == CURLOPT_URL && arg) {
        fprintf(stderr, "[curl] setopt(URL=%s)\n", (const char *)(uintptr_t)arg);
    }

    switch ((int)opt) {
        case CURLOPT_WRITEFUNCTION:
            e->write_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_WRITEFUNCTION, tramp_write);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_WRITEDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_WRITEFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_WRITEDATA, curl_file_arg(e->write_data));
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_WRITEDATA:
            e->write_data = arg;
            if (!e->write_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_WRITEDATA, curl_file_arg(arg));
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_READFUNCTION:
            e->read_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_READFUNCTION, tramp_read);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_READDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_READFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_READDATA, curl_file_arg(e->read_data));
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_READDATA:
            e->read_data = arg;
            if (!e->read_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_READDATA, curl_file_arg(arg));
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_HEADERFUNCTION:
            e->header_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_HEADERFUNCTION, tramp_header);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_HEADERDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_HEADERFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_HEADERDATA, curl_file_arg(e->header_data));
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_HEADERDATA:
            e->header_data = arg;
            if (!e->header_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_HEADERDATA, curl_file_arg(arg));
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_STDERR:
            rc = (curl_easy_setopt)(e->native, CURLOPT_STDERR, curl_file_arg(arg));
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_XFERINFOFUNCTION:
            e->xferinfo_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_XFERINFOFUNCTION, tramp_xferinfo);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_XFERINFODATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_XFERINFOFUNCTION, NULL);
                if (rc == CURLE_OK && !e->progress_fn)
                    rc = (curl_easy_setopt)(e->native, CURLOPT_XFERINFODATA, (void *)(uintptr_t)e->xferinfo_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        case CURLOPT_PROGRESSFUNCTION:
            e->progress_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_PROGRESSFUNCTION, tramp_progress);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_PROGRESSDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_PROGRESSFUNCTION, NULL);
                if (rc == CURLE_OK && !e->xferinfo_fn)
                    rc = (curl_easy_setopt)(e->native, CURLOPT_PROGRESSDATA, (void *)(uintptr_t)e->xferinfo_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
#pragma clang diagnostic pop

        case CURLOPT_XFERINFODATA: /* == CURLOPT_PROGRESSDATA */
            e->xferinfo_data = arg;
            if (!e->xferinfo_fn && !e->progress_fn)
                rc = (curl_easy_setopt)(e->native, CURLOPT_XFERINFODATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_DEBUGFUNCTION:
            e->debug_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_DEBUGFUNCTION, tramp_debug);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_DEBUGDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_DEBUGFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_DEBUGDATA, (void *)(uintptr_t)e->debug_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_DEBUGDATA:
            e->debug_data = arg;
            if (!e->debug_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_DEBUGDATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_SOCKOPTFUNCTION:
            e->sockopt_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_SOCKOPTFUNCTION, tramp_sockopt);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_SOCKOPTDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_SOCKOPTFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_SOCKOPTDATA, (void *)(uintptr_t)e->sockopt_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_SOCKOPTDATA:
            e->sockopt_data = arg;
            if (!e->sockopt_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_SOCKOPTDATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_OPENSOCKETFUNCTION:
            e->opensocket_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_OPENSOCKETFUNCTION, tramp_opensocket);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_OPENSOCKETDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_OPENSOCKETFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_OPENSOCKETDATA, (void *)(uintptr_t)e->opensocket_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_OPENSOCKETDATA:
            e->opensocket_data = arg;
            if (!e->opensocket_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_OPENSOCKETDATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_CLOSESOCKETFUNCTION:
            e->closesocket_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_CLOSESOCKETFUNCTION, tramp_closesocket);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_CLOSESOCKETDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_CLOSESOCKETFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_CLOSESOCKETDATA, (void *)(uintptr_t)e->closesocket_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_CLOSESOCKETDATA:
            e->closesocket_data = arg;
            if (!e->closesocket_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_CLOSESOCKETDATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_SEEKFUNCTION:
            e->seek_fn = arg;
            if (arg) {
                rc = (curl_easy_setopt)(e->native, CURLOPT_SEEKFUNCTION, tramp_seek);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_SEEKDATA, e);
            } else {
                rc = (curl_easy_setopt)(e->native, CURLOPT_SEEKFUNCTION, NULL);
                if (rc == CURLE_OK) rc = (curl_easy_setopt)(e->native, CURLOPT_SEEKDATA, (void *)(uintptr_t)e->seek_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLOPT_SEEKDATA:
            e->seek_data = arg;
            if (!e->seek_fn) rc = (curl_easy_setopt)(e->native, CURLOPT_SEEKDATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLOPT_SHARE: {
            W32CurlShare *s = (W32CurlShare *)(uintptr_t)arg;
            rc = (curl_easy_setopt)(e->native, CURLOPT_SHARE, s ? s->native : NULL);
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        }

        case CURLOPT_SSL_CTX_FUNCTION:
        case CURLOPT_SSL_CTX_DATA:
            if (arg && !g_ssl_ctx_warned) {
                g_ssl_ctx_warned = 1;
                fprintf(stderr, "[win32_curl] warn: ignoring CURLOPT_SSL_CTX_%s (system libcurl uses LibreSSL/SecureTransport, not guest OpenSSL 3)\n",
                        ((int)opt == CURLOPT_SSL_CTX_FUNCTION) ? "FUNCTION" : "DATA");
            }
            c->rax = (uint64_t)(uint32_t)CURLE_OK;
            return;

        default:
            break;
    }

    int opt_val = (int)opt;
    if (opt_val >= CURLOPTTYPE_LONG && opt_val < CURLOPTTYPE_OBJECTPOINT) {
        /* Win64 LLP64 long is 32-bit signed */
        long lval = (long)(int32_t)arg;
        rc = (curl_easy_setopt)(e->native, opt, lval);
    } else if (opt_val >= CURLOPTTYPE_OFF_T && opt_val < CURLOPTTYPE_BLOB) {
        /* curl_off_t is 64-bit signed on both Win64 and macOS ARM64 */
        curl_off_t oval = (curl_off_t)(int64_t)arg;
        rc = (curl_easy_setopt)(e->native, opt, oval);
    } else if (opt_val >= CURLOPTTYPE_FUNCTIONPOINT && opt_val < CURLOPTTYPE_OFF_T) {
        if (arg != 0) {
            fprintf(stderr, "[win32_curl] warn: unsupported guest callback CURLoption %d\n", opt_val);
            rc = CURLE_NOT_BUILT_IN;
        } else {
            rc = (curl_easy_setopt)(e->native, opt, NULL);
        }
    } else {
        /* OBJECTPOINT / STRINGPOINT / SLISTPOINT / CBPOINT / BLOB */
        rc = (curl_easy_setopt)(e->native, opt, (void *)(uintptr_t)arg);
    }
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_easy_getinfo(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlEasy *e = (W32CurlEasy *)(uintptr_t)c->rcx;
    CURLINFO info = (CURLINFO)(uint32_t)c->rdx;
    uint64_t out_va = c->r8;
    if (!e || !e->native || !out_va) {
        c->rax = (uint64_t)(uint32_t)CURLE_BAD_FUNCTION_ARGUMENT;
        return;
    }

    CURLcode rc = CURLE_UNKNOWN_OPTION;
    switch ((uint32_t)info & CURLINFO_TYPEMASK) {
        case CURLINFO_LONG: {
            long tmp = 0;
            rc = (curl_easy_getinfo)(e->native, info, &tmp);
            if (rc == CURLE_OK) {
                /* CRITICAL: Win64 long is 4 bytes (LLP64), macOS ARM64 long is 8 bytes (LP64) */
                W32(out_va, (uint32_t)(int32_t)tmp);
            }
            break;
        }
        case CURLINFO_DOUBLE: {
            double tmp = 0.0;
            rc = (curl_easy_getinfo)(e->native, info, &tmp);
            if (rc == CURLE_OK) {
                memcpy(RT_PTR(out_va), &tmp, sizeof(tmp));
            }
            break;
        }
        case CURLINFO_STRING: {
            char *tmp = NULL;
            rc = (curl_easy_getinfo)(e->native, info, &tmp);
            if (rc == CURLE_OK) {
                W64(out_va, (uint64_t)(uintptr_t)tmp);
            }
            break;
        }
        case CURLINFO_SLIST: /* same mask as CURLINFO_PTR */ {
            void *tmp = NULL;
            rc = (curl_easy_getinfo)(e->native, info, &tmp);
            if (rc == CURLE_OK) {
                W64(out_va, (uint64_t)(uintptr_t)tmp);
            }
            break;
        }
        case CURLINFO_SOCKET: {
            curl_socket_t tmp = CURL_SOCKET_BAD;
            rc = (curl_easy_getinfo)(e->native, info, &tmp);
            if (rc == CURLE_OK) {
                W64(out_va, (tmp == CURL_SOCKET_BAD) ? ~0ULL : (uint64_t)tmp);
            }
            break;
        }
        case CURLINFO_OFF_T: {
            curl_off_t tmp = 0;
            rc = (curl_easy_getinfo)(e->native, info, &tmp);
            if (rc == CURLE_OK) {
                W64(out_va, (uint64_t)tmp);
            }
            break;
        }
        default:
            rc = CURLE_UNKNOWN_OPTION;
            break;
    }
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_easy_strerror(CPU64 *c, void *ud) {
    (void)ud;
    const char *msg = curl_easy_strerror((CURLcode)(int32_t)c->rcx);
    c->rax = (uint64_t)(uintptr_t)msg;
}

static void w_curl_multi_init(CPU64 *c, void *ud) {
    (void)ud;
    CURLM *native = curl_multi_init();
    if (!native) {
        c->rax = 0;
        return;
    }
    W32CurlMulti *m = (W32CurlMulti *)calloc(1, sizeof(W32CurlMulti));
    if (!m) {
        curl_multi_cleanup(native);
        c->rax = 0;
        return;
    }
    m->native = native;
    m->owner_cpu = c;
    multi_track(m);
    c->rax = (uint64_t)(uintptr_t)m;
}

static void w_curl_multi_cleanup(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    if (!m) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_HANDLE;
        return;
    }
    multi_untrack(m);
    CURLMcode rc = m->native ? curl_multi_cleanup(m->native) : CURLM_OK;
    free(m);
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_multi_add_handle(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    W32CurlEasy *e = (W32CurlEasy *)(uintptr_t)c->rdx;
    if (!m || !m->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_HANDLE;
        return;
    }
    if (!e || !e->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_EASY_HANDLE;
        return;
    }
    m->owner_cpu = c;
    e->owner_cpu = c;
    if (curl_trace_enabled()) fprintf(stderr, "[curl] multi_add_handle(m=%p, e=%p)\n", (void *)m, (void *)e);
    c->rax = (uint64_t)(uint32_t)curl_multi_add_handle(m->native, e->native);
}

static void w_curl_multi_remove_handle(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    W32CurlEasy *e = (W32CurlEasy *)(uintptr_t)c->rdx;
    if (!m || !m->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_HANDLE;
        return;
    }
    if (!e || !e->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_EASY_HANDLE;
        return;
    }
    m->owner_cpu = c;
    c->rax = (uint64_t)(uint32_t)curl_multi_remove_handle(m->native, e->native);
}

static void w_curl_easy_perform(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlEasy *e = (W32CurlEasy *)(uintptr_t)c->rcx;
    if (!e || !e->native) {
        c->rax = (uint64_t)(uint32_t)CURLE_BAD_FUNCTION_ARGUMENT;
        return;
    }
    e->owner_cpu = c; /* callbacks run on this thread, inside curl_easy_perform */
    c->rax = (uint64_t)(uint32_t)curl_easy_perform(e->native);
}

static void w_curl_multi_perform(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    uint64_t running_va = c->rdx;
    if (!m || !m->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_HANDLE;
        return;
    }
    m->owner_cpu = c;
    int running = 0;
    CURLMcode rc = curl_multi_perform(m->native, &running);
    if (running_va) W32(running_va, (uint32_t)running);
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_multi_timeout(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    uint64_t timeout_va = c->rdx;
    if (!m || !m->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_HANDLE;
        return;
    }
    long t = -1;
    CURLMcode rc = curl_multi_timeout(m->native, &t);
    if (timeout_va) {
        /* CRITICAL: Win64 long is 4 bytes (LLP64) */
        W32(timeout_va, (uint32_t)(int32_t)t);
    }
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_multi_fdset(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    uint64_t read_va  = c->rdx;
    uint64_t write_va = c->r8;
    uint64_t exc_va   = c->r9;
    uint64_t maxfd_va = win64_arg_i(c, 4);
    if (!m || !m->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_HANDLE;
        return;
    }

    fd_set rfd, wfd, efd;
    FD_ZERO(&rfd);
    FD_ZERO(&wfd);
    FD_ZERO(&efd);
    int max_fd = -1;
    CURLMcode rc = curl_multi_fdset(m->native,
                                    read_va ? &rfd : NULL,
                                    write_va ? &wfd : NULL,
                                    exc_va ? &efd : NULL,
                                    &max_fd);
    if (rc == CURLM_OK) {
        if (read_va)  posix_to_win_fdset(&rfd, max_fd, (WinFdSet64 *)RT_PTR(read_va));
        if (write_va) posix_to_win_fdset(&wfd, max_fd, (WinFdSet64 *)RT_PTR(write_va));
        if (exc_va)   posix_to_win_fdset(&efd, max_fd, (WinFdSet64 *)RT_PTR(exc_va));
    }
    if (maxfd_va) W32(maxfd_va, (uint32_t)(int32_t)max_fd);
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_multi_info_read(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    uint64_t msgs_va = c->rdx;
    if (!m || !m->native) {
        if (msgs_va) W32(msgs_va, 0);
        c->rax = 0;
        return;
    }
    int msgs_left = 0;
    CURLMsg *nmsg = curl_multi_info_read(m->native, &msgs_left);
    if (msgs_va) W32(msgs_va, (uint32_t)msgs_left);
    if (!nmsg) {
        c->rax = 0;
        return;
    }
    static _Thread_local W32CurlMsg tls_msg;
    memset(&tls_msg, 0, sizeof(tls_msg));
    tls_msg.msg = (int32_t)nmsg->msg;
    W32CurlEasy *ge = easy_from_native(nmsg->easy_handle);
    tls_msg.easy_handle = (uint64_t)(uintptr_t)(ge ? (void *)ge : (void *)nmsg->easy_handle);
    if (nmsg->msg == CURLMSG_DONE) {
        tls_msg.data.result = (int32_t)nmsg->data.result;
        if (curl_trace_enabled()) {
            long code = 0;
            curl_easy_getinfo(nmsg->easy_handle, CURLINFO_RESPONSE_CODE, &code);
            fprintf(stderr, "[curl] multi_info_read DONE result=%d (%s) http=%ld\n",
                    (int)nmsg->data.result, curl_easy_strerror(nmsg->data.result), code);
        }
    } else {
        tls_msg.data.whatever = (uint64_t)(uintptr_t)nmsg->data.whatever;
    }
    c->rax = (uint64_t)(uintptr_t)&tls_msg;
}

static void w_curl_multi_setopt(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlMulti *m = (W32CurlMulti *)(uintptr_t)c->rcx;
    if (!m || !m->native) {
        c->rax = (uint64_t)(uint32_t)CURLM_BAD_HANDLE;
        return;
    }
    m->owner_cpu = c;
    CURLMoption opt = (CURLMoption)(int32_t)c->rdx;
    uint64_t arg = c->r8;
    CURLMcode rc = CURLM_OK;

    switch ((int)opt) {
        case CURLMOPT_SOCKETFUNCTION:
            m->socket_fn = arg;
            if (arg) {
                rc = (curl_multi_setopt)(m->native, CURLMOPT_SOCKETFUNCTION, tramp_multi_socket);
                if (rc == CURLM_OK) rc = (curl_multi_setopt)(m->native, CURLMOPT_SOCKETDATA, m);
            } else {
                rc = (curl_multi_setopt)(m->native, CURLMOPT_SOCKETFUNCTION, NULL);
                if (rc == CURLM_OK) rc = (curl_multi_setopt)(m->native, CURLMOPT_SOCKETDATA, (void *)(uintptr_t)m->socket_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLMOPT_SOCKETDATA:
            m->socket_data = arg;
            if (!m->socket_fn) rc = (curl_multi_setopt)(m->native, CURLMOPT_SOCKETDATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        case CURLMOPT_TIMERFUNCTION:
            m->timer_fn = arg;
            if (arg) {
                rc = (curl_multi_setopt)(m->native, CURLMOPT_TIMERFUNCTION, tramp_multi_timer);
                if (rc == CURLM_OK) rc = (curl_multi_setopt)(m->native, CURLMOPT_TIMERDATA, m);
            } else {
                rc = (curl_multi_setopt)(m->native, CURLMOPT_TIMERFUNCTION, NULL);
                if (rc == CURLM_OK) rc = (curl_multi_setopt)(m->native, CURLMOPT_TIMERDATA, (void *)(uintptr_t)m->timer_data);
            }
            c->rax = (uint64_t)(uint32_t)rc;
            return;
        case CURLMOPT_TIMERDATA:
            m->timer_data = arg;
            if (!m->timer_fn) rc = (curl_multi_setopt)(m->native, CURLMOPT_TIMERDATA, (void *)(uintptr_t)arg);
            c->rax = (uint64_t)(uint32_t)rc;
            return;

        default:
            break;
    }

    int opt_val = (int)opt;
    if (opt_val >= CURLOPTTYPE_LONG && opt_val < CURLOPTTYPE_OBJECTPOINT) {
        rc = (curl_multi_setopt)(m->native, opt, (long)(int32_t)arg);
    } else if (opt_val >= CURLOPTTYPE_OFF_T && opt_val < CURLOPTTYPE_BLOB) {
        rc = (curl_multi_setopt)(m->native, opt, (curl_off_t)(int64_t)arg);
    } else if (opt_val >= CURLOPTTYPE_FUNCTIONPOINT && opt_val < CURLOPTTYPE_OFF_T) {
        if (arg != 0) {
            fprintf(stderr, "[win32_curl] warn: unsupported guest callback CURLMoption %d\n", opt_val);
            rc = CURLM_UNKNOWN_OPTION;
        } else {
            rc = (curl_multi_setopt)(m->native, opt, NULL);
        }
    } else {
        rc = (curl_multi_setopt)(m->native, opt, (void *)(uintptr_t)arg);
    }
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_multi_strerror(CPU64 *c, void *ud) {
    (void)ud;
    const char *msg = curl_multi_strerror((CURLMcode)(int32_t)c->rcx);
    c->rax = (uint64_t)(uintptr_t)msg;
}

static void w_curl_share_init(CPU64 *c, void *ud) {
    (void)ud;
    CURLSH *native = curl_share_init();
    if (!native) {
        c->rax = 0;
        return;
    }
    W32CurlShare *s = (W32CurlShare *)calloc(1, sizeof(W32CurlShare));
    if (!s) {
        curl_share_cleanup(native);
        c->rax = 0;
        return;
    }
    s->native = native;
    s->owner_cpu = c;
    share_track(s);
    c->rax = (uint64_t)(uintptr_t)s;
}

static void w_curl_share_cleanup(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlShare *s = (W32CurlShare *)(uintptr_t)c->rcx;
    if (!s) {
        c->rax = (uint64_t)(uint32_t)CURLSHE_INVALID;
        return;
    }
    share_untrack(s);
    CURLSHcode rc = s->native ? curl_share_cleanup(s->native) : CURLSHE_OK;
    free(s);
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_share_setopt(CPU64 *c, void *ud) {
    (void)ud;
    W32CurlShare *s = (W32CurlShare *)(uintptr_t)c->rcx;
    if (!s || !s->native) {
        c->rax = (uint64_t)(uint32_t)CURLSHE_INVALID;
        return;
    }
    s->owner_cpu = c;
    CURLSHoption opt = (CURLSHoption)(int32_t)c->rdx;
    uint64_t arg = c->r8;
    CURLSHcode rc = CURLSHE_OK;

    switch (opt) {
        case CURLSHOPT_SHARE:
        case CURLSHOPT_UNSHARE:
            rc = (curl_share_setopt)(s->native, opt, (long)(int32_t)arg);
            break;
        case CURLSHOPT_LOCKFUNC:
            s->lock_fn = arg;
            if (arg) {
                rc = (curl_share_setopt)(s->native, CURLSHOPT_LOCKFUNC, tramp_share_lock);
                if (rc == CURLSHE_OK) rc = (curl_share_setopt)(s->native, CURLSHOPT_USERDATA, s);
            } else {
                rc = (curl_share_setopt)(s->native, CURLSHOPT_LOCKFUNC, NULL);
                if (rc == CURLSHE_OK && !s->unlock_fn)
                    rc = (curl_share_setopt)(s->native, CURLSHOPT_USERDATA, (void *)(uintptr_t)s->user_data);
            }
            break;
        case CURLSHOPT_UNLOCKFUNC:
            s->unlock_fn = arg;
            if (arg) {
                rc = (curl_share_setopt)(s->native, CURLSHOPT_UNLOCKFUNC, tramp_share_unlock);
                if (rc == CURLSHE_OK) rc = (curl_share_setopt)(s->native, CURLSHOPT_USERDATA, s);
            } else {
                rc = (curl_share_setopt)(s->native, CURLSHOPT_UNLOCKFUNC, NULL);
                if (rc == CURLSHE_OK && !s->lock_fn)
                    rc = (curl_share_setopt)(s->native, CURLSHOPT_USERDATA, (void *)(uintptr_t)s->user_data);
            }
            break;
        case CURLSHOPT_USERDATA:
            s->user_data = arg;
            if (!s->lock_fn && !s->unlock_fn)
                rc = (curl_share_setopt)(s->native, CURLSHOPT_USERDATA, (void *)(uintptr_t)arg);
            break;
        default:
            rc = CURLSHE_BAD_OPTION;
            break;
    }
    c->rax = (uint64_t)(uint32_t)rc;
}

static void w_curl_slist_append(CPU64 *c, void *ud) {
    (void)ud;
    struct curl_slist *list = (struct curl_slist *)(uintptr_t)c->rcx;
    const char *str = (const char *)(uintptr_t)c->rdx;
    if (!str) {
        c->rax = (uint64_t)(uintptr_t)list;
        return;
    }
    c->rax = (uint64_t)(uintptr_t)curl_slist_append(list, str);
}

static void w_curl_slist_free_all(CPU64 *c, void *ud) {
    (void)ud;
    struct curl_slist *list = (struct curl_slist *)(uintptr_t)c->rcx;
    if (list) curl_slist_free_all(list);
    c->rax = 0;
}

void rt_register_win32_curl(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    /* Global lifecycle */
    REG("curl_global_init",         w_curl_global_init);
    REG("curl_global_cleanup",      w_curl_global_cleanup);
    /* Easy interface */
    REG("curl_easy_init",           w_curl_easy_init);
    REG("curl_easy_cleanup",        w_curl_easy_cleanup);
    REG("curl_easy_setopt",         w_curl_easy_setopt);
    REG("curl_easy_perform",        w_curl_easy_perform);
    REG("curl_easy_getinfo",        w_curl_easy_getinfo);
    REG("curl_easy_strerror",       w_curl_easy_strerror);
    /* Multi interface */
    REG("curl_multi_init",          w_curl_multi_init);
    REG("curl_multi_cleanup",       w_curl_multi_cleanup);
    REG("curl_multi_add_handle",    w_curl_multi_add_handle);
    REG("curl_multi_remove_handle", w_curl_multi_remove_handle);
    REG("curl_multi_perform",       w_curl_multi_perform);
    REG("curl_multi_timeout",       w_curl_multi_timeout);
    REG("curl_multi_fdset",         w_curl_multi_fdset);
    REG("curl_multi_info_read",     w_curl_multi_info_read);
    REG("curl_multi_setopt",        w_curl_multi_setopt);
    REG("curl_multi_strerror",      w_curl_multi_strerror);
    /* Share interface */
    REG("curl_share_init",          w_curl_share_init);
    REG("curl_share_setopt",        w_curl_share_setopt);
    REG("curl_share_cleanup",       w_curl_share_cleanup);
    /* Slist interface */
    REG("curl_slist_append",        w_curl_slist_append);
    REG("curl_slist_free_all",      w_curl_slist_free_all);
    #undef REG
}
