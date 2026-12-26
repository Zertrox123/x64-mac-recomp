#include "runtime64.h"
#include "win64_abi.h"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static void w_net_ret0(CPU64 *c, void *ud)    { (void)ud; c->rax = 0; }
static void w_net_ret1(CPU64 *c, void *ud)    { (void)ud; c->rax = 1; }
static void w_net_ret_inv(CPU64 *c, void *ud) { (void)ud; c->rax = ~0ULL; }
static void w_net_ret_err2(CPU64 *c, void *ud){ (void)ud; c->rax = 2; }

/* ---- Winsock2 (ws2_32.dll) POSIX socket bridge ---- */
extern void win32_set_last_error(uint32_t err);
static _Thread_local int g_wsa_err = 0;
static void win_to_bsd_sa(const uint8_t *wsa, int len, struct sockaddr_storage *out) {
    memset(out, 0, sizeof(*out));
    if (!wsa || len < 2) return;
    if (len > (int)sizeof(*out)) len = (int)sizeof(*out);
    memcpy(out, wsa, (size_t)len);
    uint16_t fam = (uint16_t)wsa[0] | ((uint16_t)wsa[1] << 8);
    ((struct sockaddr *)out)->sa_len = (uint8_t)len;
    ((struct sockaddr *)out)->sa_family = (sa_family_t)(fam == 23 ? AF_INET6 : fam);
}
static void bsd_to_win_sa(const struct sockaddr_storage *in, socklen_t len, socklen_t max_len, uint8_t *wsa) {
    if (!wsa || !len || !max_len) return;
    if (len > max_len) len = max_len;
    if (len > (socklen_t)sizeof(*in)) len = (socklen_t)sizeof(*in);
    memcpy(wsa, in, (size_t)len);
    if (len >= 2) {
        sa_family_t fam = ((const struct sockaddr *)in)->sa_family;
        uint16_t wfam = (fam == AF_INET6) ? 23 : (uint16_t)fam;
        wsa[0] = (uint8_t)(wfam & 0xFF);
        wsa[1] = (uint8_t)(wfam >> 8);
    }
}
static int posix_to_wsa_err(int e) {
    if (e == EAGAIN || e == EWOULDBLOCK) return 10035;
    if (e == EINPROGRESS) return 10036;
    if (e == EADDRINUSE) return 10048;
    if (e == ECONNREFUSED) return 10061;
    if (e == EINTR) return 10004;
    if (e == EPIPE) return 10053; /* WSAECONNABORTED */
    if (e == ENOBUFS || e == ENOMEM) return 10055;
    /* Winsock numbers its socket errors after 4.4BSD, so the rest map 1:1. */
    return 10000 + e;
}
/* Winsock accepts any namelen >= the family's size; BSD requires the exact one. */
static socklen_t sa_exact_len(const struct sockaddr_storage *ss, int len) {
    if (ss->ss_family == AF_INET && len > (int)sizeof(struct sockaddr_in)) return sizeof(struct sockaddr_in);
    if (ss->ss_family == AF_INET6 && len > (int)sizeof(struct sockaddr_in6)) return sizeof(struct sockaddr_in6);
    return (socklen_t)len;
}
static int win_msg_flags(int f) {
    int r = f & 0x7; /* MSG_OOB / MSG_PEEK / MSG_DONTROUTE share values */
    if (f & 0x8) r |= MSG_WAITALL;
    return r;
}
static int win_ai_flags(int f) {
    int r = f & (AI_PASSIVE | AI_CANONNAME | AI_NUMERICHOST);
    if (f & 0x8) r |= AI_NUMERICSERV;
    if (f & 0x100) r |= AI_ALL;
    if (f & 0x400) r |= AI_ADDRCONFIG;
    if (f & 0x800) r |= AI_V4MAPPED;
    return r;
}
static void sock_init_defaults(int fd, int af) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    if (af == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)); /* Windows default */
}
static void sock_signal_event(uint64_t hev, const char *shim) {
    void *ud = NULL;
    RTShimFn fn = hev ? rt_find_shim(shim, &ud) : NULL;
    if (!fn) return;
    CPU64 tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.rcx = hev;
    fn(&tmp, ud);
}
/* WSAEventSelect associations: socket -> (event handle, FD_* mask). */
typedef struct { int fd; uint64_t hev; uint32_t mask; } SockEvent;
#define SOCK_EVENT_MAX 512
static SockEvent       g_sock_ev[SOCK_EVENT_MAX];
static int             g_sock_ev_n = 0;
static pthread_mutex_t g_sock_ev_mu = PTHREAD_MUTEX_INITIALIZER;
static int sock_event_set(int fd, uint64_t hev, uint32_t mask) {
    int ok = 1, i;
    pthread_mutex_lock(&g_sock_ev_mu);
    for (i = 0; i < g_sock_ev_n; i++) if (g_sock_ev[i].fd == fd) break;
    if (!hev || !mask) {
        if (i < g_sock_ev_n) g_sock_ev[i] = g_sock_ev[--g_sock_ev_n];
    } else if (i < g_sock_ev_n || g_sock_ev_n < SOCK_EVENT_MAX) {
        if (i == g_sock_ev_n) g_sock_ev_n++;
        g_sock_ev[i] = (SockEvent){ fd, hev, mask };
    } else ok = 0;
    pthread_mutex_unlock(&g_sock_ev_mu);
    return ok;
}
static short fd_mask_to_poll(uint32_t m) {
    short ev = 0;
    if (m & (0x01U | 0x08U | 0x20U)) ev |= POLLIN;  /* FD_READ | FD_ACCEPT | FD_CLOSE */
    if (m & (0x02U | 0x10U)) ev |= POLLOUT;         /* FD_WRITE | FD_CONNECT */
    if (m & 0x04U) ev |= POLLPRI;                   /* FD_OOB */
    return ev;
}
static void w_wsa_socket(CPU64 *c, void *ud) {
    (void)ud;
    int af = ((int)c->rcx == 23) ? AF_INET6 : (int)c->rcx;
    int fd = socket(af, (int)c->rdx, (int)c->r8);
    if (fd < 0) { g_wsa_err = posix_to_wsa_err(errno); c->rax = (uint64_t)-1LL; return; }
    sock_init_defaults(fd, af);
    c->rax = (uint64_t)fd;
}
static void w_wsa_closesocket(CPU64 *c, void *ud) {
    (void)ud;
    sock_event_set((int)c->rcx, 0, 0);
    if (close((int)c->rcx) == 0) { c->rax = 0; return; }
    g_wsa_err = 10038; /* WSAENOTSOCK */
    c->rax = (uint64_t)-1LL;
}
/* As in Winsock, a call that succeeds clears the last error: Vivox reads it after every WSARecvFrom, and with
 * an old WSAEWOULDBLOCK still there it threw away each voice packet it had just received. */
static void w_wsa_bind(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    int len = (int)c->r8;
    win_to_bsd_sa((const uint8_t *)(uintptr_t)c->rdx, len, &ss);
    int r = bind((int)c->rcx, (struct sockaddr *)&ss, sa_exact_len(&ss, len));
    g_wsa_err = r < 0 ? posix_to_wsa_err(errno) : 0;
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_listen(CPU64 *c, void *ud) {
    (void)ud;
    int bl = (int)c->rdx;
    int r = listen((int)c->rcx, (bl < 0 || bl > SOMAXCONN) ? SOMAXCONN : bl);
    g_wsa_err = r < 0 ? posix_to_wsa_err(errno) : 0;
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_accept(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    socklen_t cap = 0, sl = 0;
    if (c->r8) {
        int32_t raw = (int32_t)R32(c->r8);
        if (raw > 0) { cap = (socklen_t)raw; sl = cap > (socklen_t)sizeof(ss) ? (socklen_t)sizeof(ss) : cap; }
    }
    int fd = accept((int)c->rcx, (c->rdx && sl) ? (struct sockaddr *)&ss : NULL, (c->rdx && sl) ? &sl : NULL);
    if (fd < 0) { g_wsa_err = posix_to_wsa_err(errno); c->rax = (uint64_t)-1LL; return; }
    g_wsa_err = 0;
    sock_init_defaults(fd, AF_UNSPEC);
    if (c->rdx && cap) bsd_to_win_sa(&ss, sl, cap, (uint8_t *)(uintptr_t)c->rdx);
    if (c->r8) W32(c->r8, (uint32_t)sl);
    c->rax = (uint64_t)fd;
}
static void w_wsa_recv(CPU64 *c, void *ud) {
    (void)ud;
    ssize_t n = recv((int)c->rcx, (void *)(uintptr_t)c->rdx, (size_t)(int)c->r8, win_msg_flags((int)c->r9));
    g_wsa_err = n < 0 ? posix_to_wsa_err(errno) : 0;
    c->rax = (uint64_t)(int64_t)n;
}
static void w_wsa_send(CPU64 *c, void *ud) {
    (void)ud;
    ssize_t n = send((int)c->rcx, (const void *)(uintptr_t)c->rdx, (size_t)(int)c->r8, win_msg_flags((int)c->r9));
    g_wsa_err = n < 0 ? posix_to_wsa_err(errno) : 0;
    c->rax = (uint64_t)(int64_t)n;
}
static void w_wsa_recvfrom(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    uint64_t from_p = win64_arg_i(c, 4), fromlen_p = win64_arg_i(c, 5);
    socklen_t cap = 0, sl = 0;
    if (fromlen_p) {
        int32_t raw = (int32_t)R32(fromlen_p);
        if (raw > 0) { cap = (socklen_t)raw; sl = cap > (socklen_t)sizeof(ss) ? (socklen_t)sizeof(ss) : cap; }
    }
    ssize_t n = recvfrom((int)c->rcx, (void *)(uintptr_t)c->rdx, (size_t)(int)c->r8, win_msg_flags((int)c->r9),
                         (from_p && sl) ? (struct sockaddr *)&ss : NULL, (from_p && sl) ? &sl : NULL);
    if (n < 0) { g_wsa_err = posix_to_wsa_err(errno); c->rax = (uint64_t)-1LL; return; }
    g_wsa_err = 0;
    if (from_p && cap) bsd_to_win_sa(&ss, sl, cap, (uint8_t *)(uintptr_t)from_p);
    if (fromlen_p) W32(fromlen_p, (uint32_t)sl);
    c->rax = (uint64_t)(int64_t)n;
}
static void w_wsa_sendto(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    uint64_t to_p = win64_arg_i(c, 4);
    int tolen = (int)win64_arg_i(c, 5);
    win_to_bsd_sa((const uint8_t *)(uintptr_t)to_p, tolen, &ss);
    ssize_t n = sendto((int)c->rcx, (const void *)(uintptr_t)c->rdx, (size_t)(int)c->r8, win_msg_flags((int)c->r9),
                       to_p ? (struct sockaddr *)&ss : NULL, to_p ? sa_exact_len(&ss, tolen) : 0);
    g_wsa_err = n < 0 ? posix_to_wsa_err(errno) : 0;
    c->rax = (uint64_t)(int64_t)n;
}
/* Translate a Winsock (level, option) pair. Returns 1 when BSD has an equivalent,
 * 0 when the option is Windows-only and can be accepted as a no-op. */
static int win_sockopt(int *lvl, int *opt) {
    if (*lvl == 0xFFFF) {
        *lvl = SOL_SOCKET;
        switch (*opt) {
        case 0x0001: *opt = SO_DEBUG; return 1;
        case 0x0002: *opt = SO_ACCEPTCONN; return 1;
        case 0x0004: *opt = SO_REUSEADDR; return 1;
        case 0x0008: *opt = SO_KEEPALIVE; return 1;
        case 0x0010: *opt = SO_DONTROUTE; return 1;
        case 0x0020: *opt = SO_BROADCAST; return 1;
        case 0x0080: *opt = SO_LINGER; return 1;
        case 0x0100: *opt = SO_OOBINLINE; return 1;
        case 0x1001: *opt = SO_SNDBUF; return 1;
        case 0x1002: *opt = SO_RCVBUF; return 1;
        case 0x1003: *opt = SO_SNDLOWAT; return 1;
        case 0x1004: *opt = SO_RCVLOWAT; return 1;
        case 0x1005: *opt = SO_SNDTIMEO; return 1;
        case 0x1006: *opt = SO_RCVTIMEO; return 1;
        case 0x1007: *opt = SO_ERROR; return 1;
        case 0x1008: *opt = SO_TYPE; return 1;
        default: return 0; /* SO_EXCLUSIVEADDRUSE, SO_UPDATE_CONNECT_CONTEXT, SO_RANDOMIZE_PORT, ... */
        }
    }
    if (*lvl == IPPROTO_IP) {
        if (*opt == 14) *opt = IP_DONTFRAG;
        else if (*opt == 19) *opt = IP_PKTINFO;
        else if (*opt < 1 || *opt > 13 || (*opt > 4 && *opt < 9)) return 0;
        return 1;
    }
    if (*lvl == IPPROTO_IPV6)
        return *opt == IPV6_V6ONLY || *opt == IPV6_UNICAST_HOPS || (*opt >= IPV6_MULTICAST_IF && *opt <= IPV6_LEAVE_GROUP);
    if (*lvl == IPPROTO_TCP) {
        if (*opt == 1) *opt = TCP_NODELAY;
        else if (*opt == 3) *opt = TCP_KEEPALIVE;
        else if (*opt == 16) *opt = TCP_KEEPCNT;
        else if (*opt == 17) *opt = TCP_KEEPINTVL;
        else return 0;
        return 1;
    }
    return 1;
}
static void w_wsa_setsockopt(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (int)c->rcx, lvl = (int)c->rdx, opt = (int)c->r8;
    const void *val = (const void *)(uintptr_t)c->r9;
    socklen_t len = (socklen_t)(int)win64_arg_i(c, 4);
    if (!win_sockopt(&lvl, &opt)) { c->rax = 0; return; }
    struct timeval tv;
    struct linger lg;
    int ival;
    if (lvl == SOL_SOCKET && (opt == SO_RCVTIMEO || opt == SO_SNDTIMEO) && val && len >= 4) {
        uint32_t ms = *(const uint32_t *)val; /* Winsock: DWORD milliseconds */
        tv.tv_sec = ms / 1000U; tv.tv_usec = (suseconds_t)((ms % 1000U) * 1000U);
        val = &tv; len = sizeof(tv);
    } else if (lvl == SOL_SOCKET && opt == SO_LINGER && val && len >= 4) {
        lg.l_onoff = ((const uint16_t *)val)[0]; lg.l_linger = ((const uint16_t *)val)[1];
        val = &lg; len = sizeof(lg);
    } else if (val && len == 1 && !(lvl == IPPROTO_IP && (opt == IP_MULTICAST_TTL || opt == IP_MULTICAST_LOOP))) {
        ival = *(const uint8_t *)val; /* BOOLEAN-sized values are legal on Windows */
        val = &ival; len = sizeof(ival);
    }
    int r = setsockopt(fd, lvl, opt, val, len);
    if (r < 0 && lvl == SOL_SOCKET && (opt == SO_SNDBUF || opt == SO_RCVBUF) && errno == ENOBUFS) {
        /* Above kern.ipc.maxsockbuf: Windows would accept it, so take the largest that fits. */
        for (ival = *(const int *)val; r < 0 && ival > 65536; ival /= 2) r = setsockopt(fd, lvl, opt, &ival, sizeof(ival));
    }
    if (r < 0) g_wsa_err = posix_to_wsa_err(errno);
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_htons(CPU64 *c, void *ud)     { (void)ud; c->rax = htons((uint16_t)c->rcx); }
static void w_wsa_ntohs(CPU64 *c, void *ud)     { (void)ud; c->rax = ntohs((uint16_t)c->rcx); }
static void w_wsa_inet_addr(CPU64 *c, void *ud) { (void)ud; c->rax = c->rcx ? (uint32_t)inet_addr((const char *)(uintptr_t)c->rcx) : 0xFFFFFFFFU; }
static void w_wsa_gethostname(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (c->rcx && gethostname((char *)(uintptr_t)c->rcx, (size_t)(int)c->rdx) == 0) ? 0 : (uint64_t)-1LL;
}
static void w_wsa_GetLastError(CPU64 *c, void *ud) { (void)ud; c->rax = (uint32_t)g_wsa_err; }
static void w_wsa_inet_pton(CPU64 *c, void *ud) {
    (void)ud;
    int af = ((int)c->rcx == 23) ? AF_INET6 : (int)c->rcx;
    c->rax = (uint64_t)(int64_t)inet_pton(af, (const char *)(uintptr_t)c->rdx, (void *)(uintptr_t)c->r8);
}
static void w_wsa_select(CPU64 *c, void *ud) {
    (void)ud;
    /* Winsock fd_set: u_int fd_count, pad, SOCKET fd_array[]; timeval holds two 32-bit longs. */
    const uint64_t sets[3] = { c->rdx, c->r8, c->r9 };
    const uint64_t tv = win64_arg_i(c, 4);
    struct pollfd pf[192];
    uint8_t which[192];
    nfds_t n = 0;
    for (int k = 0; k < 3; k++) {
        uint32_t cnt = sets[k] ? R32(sets[k]) : 0;
        for (uint32_t i = 0; i < cnt && i < 64; i++) {
            pf[n] = (struct pollfd){ (int)R64(sets[k] + 8 + i * 8ULL),
                                     (short)(k == 0 ? POLLIN : k == 1 ? POLLOUT : POLLPRI), 0 };
            which[n++] = (uint8_t)k;
        }
    }
    int ms = -1;
    if (tv) {
        int64_t t = (int64_t)(int32_t)R32(tv) * 1000 + ((int64_t)(int32_t)R32(tv + 4) + 999) / 1000;
        ms = t > INT32_MAX ? INT32_MAX : (int)t;
    }
    if (n == 0) { g_wsa_err = 10022; c->rax = (uint64_t)-1LL; return; }
    if (poll(pf, n, ms) < 0) { g_wsa_err = posix_to_wsa_err(errno); c->rax = (uint64_t)-1LL; return; }
    uint32_t out[3] = { 0, 0, 0 };
    for (nfds_t i = 0; i < n; i++) {
        short rv = pf[i].revents;
        int k = which[i];
        if (rv & POLLNVAL) { g_wsa_err = 10038; c->rax = (uint64_t)-1LL; return; }
        int hit = (k == 0) ? (rv & (POLLIN | POLLHUP | POLLERR)) != 0
                : (k == 1) ? (rv & POLLOUT) && !(rv & (POLLERR | POLLHUP))
                           : (rv & (POLLPRI | POLLERR)) != 0;
        if (hit) { W64(sets[k] + 8 + out[k] * 8ULL, (uint64_t)pf[i].fd); out[k]++; }
    }
    for (int k = 0; k < 3; k++) if (sets[k]) W32(sets[k], out[k]);
    c->rax = out[0] + out[1] + out[2];
}
typedef struct {
    int32_t  ai_flags;
    int32_t  ai_family;
    int32_t  ai_socktype;
    int32_t  ai_protocol;
    uint64_t ai_addrlen;
    uint64_t ai_canonname;
    uint64_t ai_addr;
    uint64_t ai_next;
} WinAddrInfo64;

static void w_wsa_getaddrinfo(CPU64 *c, void *ud) {
    (void)ud;
    const char *node = (const char *)(uintptr_t)c->rcx;
    const char *service = (const char *)(uintptr_t)c->rdx;
    const WinAddrInfo64 *wh = (const WinAddrInfo64 *)(uintptr_t)c->r8;
    uint64_t res_va = c->r9;
    if (res_va) W64(res_va, 0);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    if (wh) {
        hints.ai_flags = win_ai_flags(wh->ai_flags);
        hints.ai_family = (wh->ai_family == 23) ? AF_INET6 : wh->ai_family;
        hints.ai_socktype = wh->ai_socktype;
        hints.ai_protocol = wh->ai_protocol;
    }
    int rc = getaddrinfo(node, service, wh ? &hints : NULL, &res);
    if (rc != 0 || !res) {
        g_wsa_err = 11001;
        c->rax = 11001;
        return;
    }
    WinAddrInfo64 *head = NULL, *tail = NULL;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        if (it->ai_family != AF_INET && it->ai_family != AF_INET6) continue;
        WinAddrInfo64 *wn = (WinAddrInfo64 *)calloc(1, sizeof(WinAddrInfo64));
        if (!wn) continue;
        wn->ai_flags = it->ai_flags;
        wn->ai_family = (it->ai_family == AF_INET6) ? 23 : AF_INET;
        wn->ai_socktype = it->ai_socktype;
        wn->ai_protocol = it->ai_protocol;
        if (it->ai_family == AF_INET) {
            uint8_t *sa = (uint8_t *)calloc(1, 16);
            if (sa) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ai_addr;
                uint16_t fam = 2;
                memcpy(sa, &fam, 2);
                memcpy(sa + 2, &sin->sin_port, 2);
                memcpy(sa + 4, &sin->sin_addr, 4);
                wn->ai_addr = (uint64_t)(uintptr_t)sa;
                wn->ai_addrlen = 16;
            }
        } else {
            uint8_t *sa = (uint8_t *)calloc(1, 28);
            if (sa) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)it->ai_addr;
                uint16_t fam = 23;
                memcpy(sa, &fam, 2);
                memcpy(sa + 2, &sin6->sin6_port, 2);
                memcpy(sa + 4, &sin6->sin6_flowinfo, 4);
                memcpy(sa + 8, &sin6->sin6_addr, 16);
                memcpy(sa + 24, &sin6->sin6_scope_id, 4);
                wn->ai_addr = (uint64_t)(uintptr_t)sa;
                wn->ai_addrlen = 28;
            }
        }
        if (it->ai_canonname) wn->ai_canonname = (uint64_t)(uintptr_t)strdup(it->ai_canonname);
        if (!head) head = wn;
        else tail->ai_next = (uint64_t)(uintptr_t)wn;
        tail = wn;
    }
    freeaddrinfo(res);
    if (!head) {
        g_wsa_err = 11001;
        c->rax = 11001;
        return;
    }
    if (res_va) W64(res_va, (uint64_t)(uintptr_t)head);
    g_wsa_err = 0;
    c->rax = 0;
}
static void w_wsa_freeaddrinfo(CPU64 *c, void *ud) {
    (void)ud;
    WinAddrInfo64 *cur = (WinAddrInfo64 *)(uintptr_t)c->rcx;
    while (cur) {
        WinAddrInfo64 *next = (WinAddrInfo64 *)(uintptr_t)cur->ai_next;
        free((void *)(uintptr_t)cur->ai_addr);
        free((void *)(uintptr_t)cur->ai_canonname);
        free(cur);
        cur = next;
    }
}


static void w_wsa_htonl(CPU64 *c, void *ud) { (void)ud; c->rax = htonl((uint32_t)c->rcx); }
static void w_wsa_ntohl(CPU64 *c, void *ud) { (void)ud; c->rax = ntohl((uint32_t)c->rcx); }
static void w_wsa_SetLastError(CPU64 *c, void *ud) { (void)ud; g_wsa_err = (int)c->rcx; }
static void w_wsa_shutdown(CPU64 *c, void *ud) {
    (void)ud;
    int r = shutdown((int)c->rcx, (int)c->rdx);
    if (r < 0) g_wsa_err = posix_to_wsa_err(errno);
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_send_disconnect(CPU64 *c, void *ud) {
    (void)ud;
    int r = shutdown((int)c->rcx, SHUT_WR);
    if (r < 0) g_wsa_err = posix_to_wsa_err(errno);
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_getpeername(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    socklen_t cap = 0, sl = 0;
    if (c->r8) {
        int32_t raw = (int32_t)R32(c->r8);
        if (raw > 0) { cap = (socklen_t)raw; sl = cap > (socklen_t)sizeof(ss) ? (socklen_t)sizeof(ss) : cap; }
    }
    int r = getpeername((int)c->rcx, (struct sockaddr *)&ss, &sl);
    if (r == 0) {
        if (c->rdx && cap) bsd_to_win_sa(&ss, sl, cap, (uint8_t *)(uintptr_t)c->rdx);
        if (c->r8) W32(c->r8, (uint32_t)sl);
    } else g_wsa_err = posix_to_wsa_err(errno);
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_getsockopt(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (int)c->rcx, lvl = (int)c->rdx, opt = (int)c->r8;
    uint8_t *val = (uint8_t *)(uintptr_t)c->r9;
    uint64_t len_va = win64_arg_i(c, 4);
    if (!val || !len_va) { g_wsa_err = 10014; c->rax = (uint64_t)-1LL; return; }
    int32_t raw_cap = (int32_t)R32(len_va);
    if (raw_cap < 0) { g_wsa_err = 10014; c->rax = (uint64_t)-1LL; return; }
    uint32_t cap = (uint32_t)raw_cap;
    if (!win_sockopt(&lvl, &opt)) {
        memset(val, 0, cap);
        c->rax = 0;
        return;
    }
    union { int i; struct timeval tv; struct linger lg; uint8_t raw[128]; } u;
    memset(&u, 0, sizeof(u));
    socklen_t sl = sizeof(u);
    if (getsockopt(fd, lvl, opt, &u, &sl) < 0) {
        g_wsa_err = posix_to_wsa_err(errno);
        c->rax = (uint64_t)-1LL;
        return;
    }
    if (lvl == SOL_SOCKET && (opt == SO_RCVTIMEO || opt == SO_SNDTIMEO)) {
        u.i = (int)(u.tv.tv_sec * 1000 + u.tv.tv_usec / 1000); sl = 4;
    } else if (lvl == SOL_SOCKET && opt == SO_LINGER) {
        uint16_t w[2] = { (uint16_t)(u.lg.l_onoff != 0), (uint16_t)u.lg.l_linger };
        memcpy(u.raw, w, 4); sl = 4;
    } else if (lvl == SOL_SOCKET && opt == SO_ERROR && u.i) {
        u.i = posix_to_wsa_err(u.i);
    }
    if (sl > cap) sl = cap;
    memcpy(val, &u, sl);
    W32(len_va, (uint32_t)sl);
    c->rax = 0;
}

/* Winsock1 extras (connect, ioctlsocket, gethostbyname) */
static void w_wsa_connect(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    int len = (int)c->r8;
    win_to_bsd_sa((const uint8_t *)(uintptr_t)c->rdx, len, &ss);
    int r = connect((int)c->rcx, (struct sockaddr *)&ss, sa_exact_len(&ss, len));
    /* Winsock reports a pending non-blocking connect as WSAEWOULDBLOCK. */
    if (r < 0) g_wsa_err = (errno == EINPROGRESS) ? 10035 : posix_to_wsa_err(errno);
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_ioctlsocket(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (int)c->rcx;
    uint32_t cmd = (uint32_t)c->rdx;
    uint32_t arg = c->r8 ? R32(c->r8) : 0;
    if (cmd == 0x8004667EU /* FIONBIO */) {
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, arg ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
        c->rax = 0;
    } else if (cmd == 0x4004667FU /* FIONREAD */) {
        int n = 0;
        ioctl(fd, FIONREAD, &n);
        if (c->r8) W32(c->r8, (uint32_t)n);
        c->rax = 0;
    } else c->rax = 0;
}
typedef struct {
    uint64_t h_name;
    uint64_t h_aliases;
    int16_t  h_addrtype;
    int16_t  h_length;
    uint32_t _pad;
    uint64_t h_addr_list;
} WinHostent64;

static __thread WinHostent64 tls_hostent;
static __thread char         tls_hostent_name[256];
static __thread uint32_t     tls_hostent_addrs[16];
static __thread uint64_t     tls_hostent_ptrs[17];
static __thread uint64_t     tls_hostent_aliases[1];

static void w_wsa_gethostbyname(CPU64 *c, void *ud) {
    (void)ud;
    const char *name = (const char *)(uintptr_t)c->rcx;
    if (!name || !*name) name = "localhost";
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(name, NULL, &hints, &res) != 0 || !res) {
        g_wsa_err = 11001;
        c->rax = 0;
        return;
    }
    int cnt = 0;
    for (struct addrinfo *it = res; it && cnt < 16; it = it->ai_next) {
        if (it->ai_family == AF_INET && it->ai_addr) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ai_addr;
            memcpy(&tls_hostent_addrs[cnt], &sin->sin_addr, 4);
            tls_hostent_ptrs[cnt] = (uint64_t)(uintptr_t)&tls_hostent_addrs[cnt];
            cnt++;
        }
    }
    freeaddrinfo(res);
    if (cnt == 0) { g_wsa_err = 11001; c->rax = 0; return; }
    tls_hostent_ptrs[cnt] = 0;
    tls_hostent_aliases[0] = 0;
    snprintf(tls_hostent_name, sizeof(tls_hostent_name), "%s", name);
    tls_hostent.h_name = (uint64_t)(uintptr_t)tls_hostent_name;
    tls_hostent.h_aliases = (uint64_t)(uintptr_t)tls_hostent_aliases;
    tls_hostent.h_addrtype = 2; /* AF_INET */
    tls_hostent.h_length = 4;
    tls_hostent.h_addr_list = (uint64_t)(uintptr_t)tls_hostent_ptrs;
    g_wsa_err = 0;
    c->rax = (uint64_t)(uintptr_t)&tls_hostent;
}

static void w_wsa_getsockname(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    socklen_t cap = 0, sl = 0;
    if (c->r8) {
        int32_t raw = (int32_t)R32(c->r8);
        if (raw > 0) { cap = (socklen_t)raw; sl = cap > (socklen_t)sizeof(ss) ? (socklen_t)sizeof(ss) : cap; }
    }
    int r = getsockname((int)c->rcx, (struct sockaddr *)&ss, &sl);
    if (r == 0) {
        if (c->rdx && cap) bsd_to_win_sa(&ss, sl, cap, (uint8_t *)(uintptr_t)c->rdx);
        if (c->r8) W32(c->r8, (uint32_t)sl);
    } else g_wsa_err = posix_to_wsa_err(errno);
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_fdisset(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t s = c->rcx, set = c->rdx;
    if (!set) { c->rax = 0; return; }
    uint32_t cnt = R32(set);
    if (cnt > 64) cnt = 64;
    for (uint32_t i = 0; i < cnt; i++) {
        if (R64(set + 8 + i * 8ULL) == s) { c->rax = 1; return; }
    }
    c->rax = 0;
}
static void w_wsa_getnameinfo(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    int slen = (int)c->rdx;
    win_to_bsd_sa((const uint8_t *)(uintptr_t)c->rcx, slen, &ss);
    char *host = (char *)(uintptr_t)c->r8;
    uint32_t hlen = (uint32_t)c->r9;
    char *serv = (char *)(uintptr_t)win64_arg_i(c, 4);
    uint32_t svlen = (uint32_t)win64_arg_i(c, 5);
    int flags = (int)win64_arg_i(c, 6);
    int r = getnameinfo((const struct sockaddr *)&ss, sa_exact_len(&ss, slen),
                        host, (socklen_t)hlen, serv, (socklen_t)svlen, flags);
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_inet_ntoa(CPU64 *c, void *ud) {
    (void)ud;
    static _Thread_local char buf[32];
    struct in_addr a;
    a.s_addr = (uint32_t)c->rcx;
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    c->rax = (uint64_t)(uintptr_t)buf;
}
static void w_wsa_getprotobyname(CPU64 *c, void *ud) {
    (void)ud;
    const char *name = (const char *)(uintptr_t)c->rcx;
    struct protoent *pe = name ? getprotobyname(name) : NULL;
    if (!pe) { c->rax = 0; return; }
    static _Thread_local struct { uint64_t p_name; uint64_t p_aliases; int16_t p_proto; int16_t pad[3]; } wpe;
    static _Thread_local char pname[32];
    static _Thread_local uint64_t aliases[1] = {0};
    snprintf(pname, sizeof(pname), "%s", pe->p_name ? pe->p_name : "");
    wpe.p_name = (uint64_t)(uintptr_t)pname;
    wpe.p_aliases = (uint64_t)(uintptr_t)aliases;
    wpe.p_proto = (int16_t)pe->p_proto;
    c->rax = (uint64_t)(uintptr_t)&wpe;
}
static void w_wsa_poll(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t fds_va = c->rcx;
    uint32_t nfds = (uint32_t)c->rdx;
    int timeout = (int)(int32_t)c->r8;
    if (!fds_va || nfds == 0) { c->rax = 0; return; }
    if (nfds > 256) nfds = 256;
    /* Win32 WSAPOLLFD (16 bytes): SOCKET fd (8B), SHORT events (2B), SHORT revents (2B), pad (4B) */
    struct pollfd pfds[256];
    for (uint32_t i = 0; i < nfds; i++) {
        uint64_t b = fds_va + (uint64_t)i * 16ULL;
        pfds[i].fd = (int)R64(b);
        uint16_t we = R16(b + 8);
        short ev = 0;
        if (we & 0x0300) ev |= POLLIN;
        if (we & 0x0010) ev |= POLLOUT;
        if (we & 0x0200) ev |= POLLPRI;
        pfds[i].events = ev;
        pfds[i].revents = 0;
    }
    int r = poll(pfds, (nfds_t)nfds, timeout);
    if (r < 0) { g_wsa_err = posix_to_wsa_err(errno); c->rax = (uint64_t)-1LL; return; }
    for (uint32_t i = 0; i < nfds; i++) {
        uint64_t b = fds_va + (uint64_t)i * 16ULL;
        short rv = pfds[i].revents;
        uint16_t wr = 0;
        if (rv & POLLIN)  wr |= 0x0100;
        if (rv & POLLOUT) wr |= 0x0010;
        if (rv & POLLERR) wr |= 0x0001;
        if (rv & POLLHUP) wr |= 0x0002;
        if (rv & POLLNVAL) wr |= 0x0004;
        W16(b + 10, wr);
    }
    c->rax = (uint64_t)(int64_t)r;
}
static void w_wsa_ioctl(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (int)c->rcx;
    uint32_t code = (uint32_t)c->rdx;
    uint64_t in_va = c->r8, out_va = win64_arg_i(c, 4), cb_va = win64_arg_i(c, 6);
    if (code == 0x8004667E /* FIONBIO */ && in_va) {
        int nb = R32(in_va) ? 1 : 0;
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
        if (cb_va) W32(cb_va, 0);
        c->rax = 0; return;
    }
    if (code == 0x4004667F /* FIONREAD */ && out_va) {
        int avail = 0;
        ioctl(fd, FIONREAD, &avail);
        W32(out_va, (uint32_t)avail);
        if (cb_va) W32(cb_va, 4);
        c->rax = 0; return;
    }
    if (code == 0x9800000CU /* SIO_UDP_CONNRESET */ || code == 0x98000004U /* SIO_KEEPALIVE_VALS */) {
        if (code == 0x98000004U && in_va) {
            int on = R32(in_va) ? 1 : 0, idle = (int)(R32(in_va + 4) / 1000U), intvl = (int)(R32(in_va + 8) / 1000U);
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
            if (on && idle > 0) setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &idle, sizeof(idle));
            if (on && intvl > 0) setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
        }
        if (cb_va) W32(cb_va, 0);
        c->rax = 0; return;
    }
    g_wsa_err = 10045; /* WSAEOPNOTSUPP */
    c->rax = (uint64_t)-1LL;
}
static void w_wsa_string_to_addr_common(CPU64 *c, const char *str) {
    int af = ((int)c->rdx == 23) ? AF_INET6 : (int)c->rdx;
    uint64_t sa_va = win64_arg_i(c, 3);
    uint64_t len_va = win64_arg_i(c, 4);
    if (!str || !sa_va || !len_va) { g_wsa_err = 10022; c->rax = (uint64_t)-1LL; return; }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    if (af == AF_INET) {
        if ((int32_t)R32(len_va) < (int32_t)sizeof(struct sockaddr_in)) { g_wsa_err = 10014; c->rax = (uint64_t)-1LL; return; }
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        sin->sin_family = AF_INET;
        if (inet_pton(AF_INET, str, &sin->sin_addr) != 1) { g_wsa_err = 10022; c->rax = (uint64_t)-1LL; return; }
        bsd_to_win_sa(&ss, sizeof(struct sockaddr_in), sizeof(struct sockaddr_in), (uint8_t *)(uintptr_t)sa_va);
        W32(len_va, sizeof(struct sockaddr_in));
        c->rax = 0; return;
    }
    if (af == AF_INET6) {
        if ((int32_t)R32(len_va) < (int32_t)sizeof(struct sockaddr_in6)) { g_wsa_err = 10014; c->rax = (uint64_t)-1LL; return; }
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        sin6->sin6_family = AF_INET6;
        if (inet_pton(AF_INET6, str, &sin6->sin6_addr) != 1) { g_wsa_err = 10022; c->rax = (uint64_t)-1LL; return; }
        bsd_to_win_sa(&ss, sizeof(struct sockaddr_in6), sizeof(struct sockaddr_in6), (uint8_t *)(uintptr_t)sa_va);
        W32(len_va, sizeof(struct sockaddr_in6));
        c->rax = 0; return;
    }
    g_wsa_err = 10047;
    c->rax = (uint64_t)-1LL;
}
static void w_wsa_inet_ntop(CPU64 *c, void *ud) {
    (void)ud;
    int af = ((int)c->rcx == 23) ? AF_INET6 : (int)c->rcx;
    const void *src = (const void *)(uintptr_t)c->rdx;
    char *dst = (char *)(uintptr_t)c->r8;
    socklen_t sz = (socklen_t)c->r9;
    if (!src || !dst || sz == 0) { g_wsa_err = 10022; c->rax = 0; return; }
    const char *r = inet_ntop(af, src, dst, sz);
    if (!r) { g_wsa_err = posix_to_wsa_err(errno); c->rax = 0; return; }
    c->rax = (uint64_t)(uintptr_t)r;
}
static void w_wsa_getaddrinfo_w(CPU64 *c, void *ud) {
    (void)ud;
    char node_u8[512], svc_u8[128];
    const char *node = NULL, *svc = NULL;
    if (c->rcx) { win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, node_u8, sizeof(node_u8)); node = node_u8; }
    if (c->rdx) { win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rdx, svc_u8, sizeof(svc_u8)); svc = svc_u8; }
    const WinAddrInfo64 *wh = (const WinAddrInfo64 *)(uintptr_t)c->r8;
    uint64_t res_va = c->r9;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    if (wh) {
        hints.ai_flags = win_ai_flags(wh->ai_flags);
        hints.ai_family = (wh->ai_family == 23) ? AF_INET6 : wh->ai_family;
        hints.ai_socktype = wh->ai_socktype;
        hints.ai_protocol = wh->ai_protocol;
    }
    int rc = getaddrinfo(node, svc, wh ? &hints : NULL, &res);
    if (rc != 0 || !res) { g_wsa_err = 11001; c->rax = 11001; return; }
    WinAddrInfo64 *head = NULL, *tail = NULL;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        if (it->ai_family != AF_INET && it->ai_family != AF_INET6) continue;
        WinAddrInfo64 *wn = (WinAddrInfo64 *)calloc(1, sizeof(WinAddrInfo64));
        if (!wn) continue;
        wn->ai_flags = it->ai_flags;
        wn->ai_family = (it->ai_family == AF_INET6) ? 23 : AF_INET;
        wn->ai_socktype = it->ai_socktype;
        wn->ai_protocol = it->ai_protocol;
        if (it->ai_family == AF_INET) {
            uint8_t *sa = (uint8_t *)calloc(1, 16);
            if (sa) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ai_addr;
                uint16_t fam = 2;
                memcpy(sa, &fam, 2); memcpy(sa + 2, &sin->sin_port, 2); memcpy(sa + 4, &sin->sin_addr, 4);
                wn->ai_addr = (uint64_t)(uintptr_t)sa; wn->ai_addrlen = 16;
            }
        } else {
            uint8_t *sa = (uint8_t *)calloc(1, 28);
            if (sa) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)it->ai_addr;
                uint16_t fam = 23;
                memcpy(sa, &fam, 2); memcpy(sa + 2, &sin6->sin6_port, 2);
                memcpy(sa + 4, &sin6->sin6_flowinfo, 4); memcpy(sa + 8, &sin6->sin6_addr, 16);
                memcpy(sa + 24, &sin6->sin6_scope_id, 4);
                wn->ai_addr = (uint64_t)(uintptr_t)sa; wn->ai_addrlen = 28;
            }
        }
        if (it->ai_canonname) {
            size_t cap = strlen(it->ai_canonname) + 2;
            uint16_t *wcanon = (uint16_t *)calloc(cap, sizeof(uint16_t));
            if (wcanon) { win32_u8_to_w16(it->ai_canonname, wcanon, cap); wn->ai_canonname = (uint64_t)(uintptr_t)wcanon; }
        }
        if (!head) head = wn; else tail->ai_next = (uint64_t)(uintptr_t)wn;
        tail = wn;
    }
    freeaddrinfo(res);
    if (!head) { g_wsa_err = 11001; c->rax = 11001; return; }
    if (res_va) W64(res_va, (uint64_t)(uintptr_t)head);
    g_wsa_err = 0;
    c->rax = 0;
}
typedef struct {
    int32_t  ai_flags;
    int32_t  ai_family;
    int32_t  ai_socktype;
    int32_t  ai_protocol;
    uint64_t ai_addrlen;
    uint64_t ai_canonname;
    uint64_t ai_addr;
    uint64_t ai_blob;
    uint64_t ai_bloblen;
    uint64_t ai_provider;
    uint64_t ai_next;
} WinAddrInfoExW;

static void w_wsa_freeaddrinfo_ex_w(CPU64 *c, void *ud) {
    (void)ud;
    WinAddrInfoExW *it = (WinAddrInfoExW *)(uintptr_t)c->rcx;
    while (it) {
        WinAddrInfoExW *nx = (WinAddrInfoExW *)(uintptr_t)it->ai_next;
        free((void *)(uintptr_t)it->ai_addr);
        free((void *)(uintptr_t)it->ai_canonname);
        free(it);
        it = nx;
    }
}

static void w_wsa_getaddrinfo_ex_w(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t name_va = c->rcx, svc_va = c->rdx;
    const WinAddrInfoExW *wh = (const WinAddrInfoExW *)(uintptr_t)win64_arg_i(c, 4);
    uint64_t res_va = win64_arg_i(c, 5);
    uint64_t handle_va = win64_arg_i(c, 9);
    if (res_va) W64(res_va, 0);
    if (handle_va) W64(handle_va, 0);
    if (!res_va) { g_wsa_err = 10022; c->rax = 10022; return; }
    char node_u8[512], svc_u8[128];
    const char *node = NULL, *svc = NULL;
    if (name_va) { win32_w16_to_u8((const uint16_t *)(uintptr_t)name_va, node_u8, sizeof(node_u8)); node = node_u8; }
    if (svc_va) { win32_w16_to_u8((const uint16_t *)(uintptr_t)svc_va, svc_u8, sizeof(svc_u8)); svc = svc_u8; }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    if (wh) {
        hints.ai_flags = win_ai_flags(wh->ai_flags);
        hints.ai_family = (wh->ai_family == 23) ? AF_INET6 : wh->ai_family;
        hints.ai_socktype = wh->ai_socktype;
        hints.ai_protocol = wh->ai_protocol;
    }
    int rc = getaddrinfo(node, svc, wh ? &hints : NULL, &res);
    if (rc != 0 || !res) { g_wsa_err = 11001; c->rax = 11001; return; }
    WinAddrInfoExW *head = NULL, *tail = NULL;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        if (it->ai_family != AF_INET && it->ai_family != AF_INET6) continue;
        WinAddrInfoExW *wn = (WinAddrInfoExW *)calloc(1, sizeof(WinAddrInfoExW));
        if (!wn) continue;
        wn->ai_flags = it->ai_flags;
        wn->ai_family = (it->ai_family == AF_INET6) ? 23 : AF_INET;
        wn->ai_socktype = it->ai_socktype;
        wn->ai_protocol = it->ai_protocol;
        if (it->ai_family == AF_INET) {
            uint8_t *sa = (uint8_t *)calloc(1, 16);
            if (sa) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ai_addr;
                uint16_t fam = 2;
                memcpy(sa, &fam, 2); memcpy(sa + 2, &sin->sin_port, 2); memcpy(sa + 4, &sin->sin_addr, 4);
                wn->ai_addr = (uint64_t)(uintptr_t)sa; wn->ai_addrlen = 16;
            }
        } else {
            uint8_t *sa = (uint8_t *)calloc(1, 28);
            if (sa) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)it->ai_addr;
                uint16_t fam = 23;
                memcpy(sa, &fam, 2); memcpy(sa + 2, &sin6->sin6_port, 2);
                memcpy(sa + 4, &sin6->sin6_flowinfo, 4); memcpy(sa + 8, &sin6->sin6_addr, 16);
                memcpy(sa + 24, &sin6->sin6_scope_id, 4);
                wn->ai_addr = (uint64_t)(uintptr_t)sa; wn->ai_addrlen = 28;
            }
        }
        if (it->ai_canonname) {
            size_t cap = strlen(it->ai_canonname) + 2;
            uint16_t *wcanon = (uint16_t *)calloc(cap, sizeof(uint16_t));
            if (wcanon) { win32_u8_to_w16(it->ai_canonname, wcanon, cap); wn->ai_canonname = (uint64_t)(uintptr_t)wcanon; }
        }
        if (!head) head = wn; else tail->ai_next = (uint64_t)(uintptr_t)wn;
        tail = wn;
    }
    freeaddrinfo(res);
    if (!head) { g_wsa_err = 11001; c->rax = 11001; return; }
    W64(res_va, (uint64_t)(uintptr_t)head);
    g_wsa_err = 0;
    c->rax = 0;
}

static void w_wsa_getnameinfo_w(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_storage ss;
    int sl = (int)c->rdx;
    win_to_bsd_sa((const uint8_t *)(uintptr_t)c->rcx, sl, &ss);
    uint64_t host_va = c->r8, host_cap = c->r9;
    uint64_t serv_va = win64_arg_i(c, 4), serv_cap = win64_arg_i(c, 5);
    int flags = (int)win64_arg_i(c, 6);
    char host_u8[512], serv_u8[128];
    int r = getnameinfo((struct sockaddr *)&ss, sa_exact_len(&ss, sl),
                        host_va ? host_u8 : NULL, host_va ? sizeof(host_u8) : 0,
                        serv_va ? serv_u8 : NULL, serv_va ? sizeof(serv_u8) : 0, flags);
    if (r != 0) { g_wsa_err = 11001; c->rax = 11001; return; }
    if (host_va && host_cap) win32_u8_to_w16(host_u8, (uint16_t *)(uintptr_t)host_va, (size_t)host_cap);
    if (serv_va && serv_cap) win32_u8_to_w16(serv_u8, (uint16_t *)(uintptr_t)serv_va, (size_t)serv_cap);
    c->rax = 0;
}
/* WSASend / WSASendTo / WSARecv / WSARecvFrom over WSABUF arrays (ULONG len, pad, CHAR *buf). */
typedef struct {
    int      fd, is_send, flags;
    uint32_t niov;
    struct iovec iov[64];
    uint64_t peer_va, peerlen_va, ov_va, flags_va;
    struct sockaddr_storage peer;
    socklen_t peerlen;
} SockIo;
static ssize_t sock_io_once(SockIo *io, int *out_flags) {
    struct msghdr mh;
    struct sockaddr_storage from;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = io->iov;
    mh.msg_iovlen = (int)io->niov;
    if (io->is_send) {
        if (io->peerlen) { mh.msg_name = &io->peer; mh.msg_namelen = io->peerlen; }
        return sendmsg(io->fd, &mh, io->flags);
    }
    socklen_t cap = 0;
    if (io->peer_va && io->peerlen_va) {
        int32_t raw = (int32_t)R32(io->peerlen_va);
        if (raw > 0) {
            cap = (socklen_t)raw;
            mh.msg_name = &from;
            mh.msg_namelen = cap > (socklen_t)sizeof(from) ? (socklen_t)sizeof(from) : cap;
        }
    }
    ssize_t n = recvmsg(io->fd, &mh, io->flags);
    if (n < 0) return n;
    if (io->peer_va && cap && mh.msg_namelen) {
        bsd_to_win_sa(&from, mh.msg_namelen, cap, (uint8_t *)(uintptr_t)io->peer_va);
        if (io->peerlen_va) W32(io->peerlen_va, (uint32_t)mh.msg_namelen);
    }
    if (out_flags) *out_flags = mh.msg_flags;
    return n;
}
/* OVERLAPPED: Internal(+0) status, InternalHigh(+8) bytes, hEvent(+24). */
static void sock_ov_complete(uint64_t ov, int err, ssize_t n) {
    W64(ov + 8, n > 0 ? (uint64_t)n : 0);
    __atomic_store_n((uint64_t *)(uintptr_t)ov, (uint64_t)(uint32_t)err, __ATOMIC_RELEASE);
    sock_signal_event(R64(ov + 24) & ~1ULL, "SetEvent");
}
static void *sock_io_thread(void *arg) {
    SockIo *io = (SockIo *)arg;
    ssize_t n;
    for (;;) {
        n = sock_io_once(io, NULL);
        if (n >= 0 || (errno != EAGAIN && errno != EINTR)) break;
        struct pollfd pf = { io->fd, (short)(io->is_send ? POLLOUT : POLLIN), 0 };
        poll(&pf, 1, 1000);
    }
    sock_ov_complete(io->ov_va, n < 0 ? posix_to_wsa_err(errno) : 0, n);
    free(io);
    return NULL;
}
static void sock_io_run(CPU64 *c, SockIo *io, uint64_t count_va) {
    uint64_t bufs = c->rdx;
    uint32_t cnt = (uint32_t)c->r8;
    if (!bufs || cnt == 0) { g_wsa_err = 10022; c->rax = (uint64_t)-1LL; return; }
    if (cnt > 64) cnt = 64;
    for (uint32_t i = 0; i < cnt; i++) {
        io->iov[i].iov_len = R32(bufs + i * 16ULL);
        io->iov[i].iov_base = (void *)(uintptr_t)R64(bufs + i * 16ULL + 8);
    }
    io->niov = cnt;
    if (io->ov_va) {
        uint64_t hev = R64(io->ov_va + 24) & ~1ULL;
        __atomic_store_n((uint64_t *)(uintptr_t)io->ov_va, 0x103ULL /* STATUS_PENDING */, __ATOMIC_RELEASE);
        sock_signal_event(hev, "ResetEvent");
        struct pollfd pf = { io->fd, (short)(io->is_send ? POLLOUT : POLLIN), 0 };
        if (poll(&pf, 1, 0) == 0) {
            SockIo *job = (SockIo *)malloc(sizeof(*job));
            pthread_t t;
            if (job) {
                *job = *io;
                if (pthread_create(&t, NULL, sock_io_thread, job) == 0) {
                    pthread_detach(t);
                    g_wsa_err = 997; /* WSA_IO_PENDING */
                    c->rax = (uint64_t)-1LL;
                    return;
                }
                free(job);
            }
            sock_ov_complete(io->ov_va, 10055, -1);
            g_wsa_err = 10055;
            c->rax = (uint64_t)-1LL;
            return;
        }
    }
    int mf = 0;
    ssize_t n = sock_io_once(io, &mf);
    if (n < 0) {
        int err = posix_to_wsa_err(errno);
        if (io->ov_va) sock_ov_complete(io->ov_va, err, n);
        g_wsa_err = err;
        c->rax = (uint64_t)-1LL;
        return;
    }
    if (count_va) W32(count_va, (uint32_t)n);
    if (io->flags_va) W32(io->flags_va, 0);
    if (io->ov_va) sock_ov_complete(io->ov_va, 0, n);
    g_wsa_err = 0;
    if (!io->is_send && (mf & MSG_TRUNC)) { g_wsa_err = 10040; c->rax = (uint64_t)-1LL; return; } /* WSAEMSGSIZE */
    c->rax = 0;
}
static void w_wsa_sendto_ex(CPU64 *c, void *ud) {
    (void)ud;
    SockIo io;
    memset(&io, 0, sizeof(io));
    io.fd = (int)c->rcx; io.is_send = 1;
    io.flags = win_msg_flags((int)win64_arg_i(c, 4));
    uint64_t to_va = win64_arg_i(c, 5);
    int to_len = (int)win64_arg_i(c, 6);
    if (to_va && to_len > 0) {
        win_to_bsd_sa((const uint8_t *)(uintptr_t)to_va, to_len, &io.peer);
        io.peerlen = sa_exact_len(&io.peer, to_len);
    }
    io.ov_va = win64_arg_i(c, 7);
    sock_io_run(c, &io, c->r9);
}
static void w_wsa_send_ex(CPU64 *c, void *ud) {
    (void)ud;
    SockIo io;
    memset(&io, 0, sizeof(io));
    io.fd = (int)c->rcx; io.is_send = 1;
    io.flags = win_msg_flags((int)win64_arg_i(c, 4));
    io.ov_va = win64_arg_i(c, 5);
    sock_io_run(c, &io, c->r9);
}
static void w_wsa_recvfrom_ex(CPU64 *c, void *ud) {
    (void)ud;
    SockIo io;
    memset(&io, 0, sizeof(io));
    io.fd = (int)c->rcx;
    io.flags_va = win64_arg_i(c, 4);
    io.flags = io.flags_va ? win_msg_flags((int)R32(io.flags_va)) : 0;
    io.peer_va = win64_arg_i(c, 5);
    io.peerlen_va = win64_arg_i(c, 6);
    io.ov_va = win64_arg_i(c, 7);
    sock_io_run(c, &io, c->r9);
}
static void w_wsa_recv_ex(CPU64 *c, void *ud) {
    (void)ud;
    SockIo io;
    memset(&io, 0, sizeof(io));
    io.fd = (int)c->rcx;
    io.flags_va = win64_arg_i(c, 4);
    io.flags = io.flags_va ? win_msg_flags((int)R32(io.flags_va)) : 0;
    io.ov_va = win64_arg_i(c, 5);
    sock_io_run(c, &io, c->r9);
}
static void w_wsa_get_overlapped_result(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t ov = c->rdx, n_va = c->r8, fl_va = win64_arg_i(c, 4);
    int wait = (int)c->r9;
    if (!ov) { g_wsa_err = 10022; c->rax = 0; return; }
    uint64_t st;
    while ((st = __atomic_load_n((uint64_t *)(uintptr_t)ov, __ATOMIC_ACQUIRE)) == 0x103ULL) {
        if (!wait) { g_wsa_err = 996; c->rax = 0; return; } /* WSA_IO_INCOMPLETE */
        usleep(500);
    }
    if (n_va) W32(n_va, (uint32_t)R64(ov + 8));
    if (fl_va) W32(fl_va, 0);
    if (st) { g_wsa_err = (int)st; c->rax = 0; return; }
    c->rax = 1;
}

/* ---- WSA events ---- */
static void w_wsa_create_event(CPU64 *c, void *ud) {
    (void)ud;
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("CreateEventA", &sud);
    CPU64 tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.rdx = 1; /* manual reset, initially non-signaled */
    if (fn) fn(&tmp, sud);
    c->rax = tmp.rax;
}
static void w_wsa_event_fwd(CPU64 *c, void *ud) {
    void *sud = NULL;
    RTShimFn fn = rt_find_shim((const char *)ud, &sud);
    if (fn) fn(c, sud); else c->rax = 0;
}
static void w_wsa_event_select(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (int)c->rcx;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) { g_wsa_err = 10038; c->rax = (uint64_t)-1LL; return; }
    fcntl(fd, F_SETFL, fl | O_NONBLOCK); /* implied by WSAEventSelect */
    if (!sock_event_set(fd, c->rdx, (uint32_t)c->r8)) { g_wsa_err = 10055; c->rax = (uint64_t)-1LL; return; }
    c->rax = 0;
}
static void w_wsa_enum_network_events(CPU64 *c, void *ud) {
    (void)ud;
    int fd = (int)c->rcx;
    uint64_t hev = c->rdx, out = c->r8;
    uint32_t mask = 0, got = 0;
    if (!out) { g_wsa_err = 10014; c->rax = (uint64_t)-1LL; return; }
    memset((void *)(uintptr_t)out, 0, 44); /* long lNetworkEvents; int iErrorCode[10] */
    pthread_mutex_lock(&g_sock_ev_mu);
    for (int i = 0; i < g_sock_ev_n; i++) if (g_sock_ev[i].fd == fd) mask = g_sock_ev[i].mask;
    pthread_mutex_unlock(&g_sock_ev_mu);
    if (hev) sock_signal_event(hev, "ResetEvent");
    struct pollfd pf = { fd, fd_mask_to_poll(mask), 0 };
    if (mask && poll(&pf, 1, 0) > 0) {
        int listening = 0;
        socklen_t sl = sizeof(listening);
        getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &sl);
        int hup = (pf.revents & (POLLHUP | POLLERR)) != 0;
        if (pf.revents & POLLIN) {
            char b;
            if (listening) got |= 0x08U;
            else if (recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) == 0) hup = 1;
            else got |= 0x01U;
        }
        if (pf.revents & POLLOUT) got |= 0x02U | 0x10U;
        if (pf.revents & POLLPRI) got |= 0x04U;
        if (hup) got |= 0x20U;
        got &= mask;
    }
    W32(out, got);
    c->rax = 0;
}
static uint32_t sock_wait_handles(const uint64_t *h, uint32_t n, int all, uint32_t ms) {
    void *sud = NULL;
    RTShimFn fn = rt_find_shim("WaitForMultipleObjects", &sud);
    if (!fn) return 0xFFFFFFFFU;
    CPU64 tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.rcx = n; tmp.rdx = (uint64_t)(uintptr_t)h; tmp.r8 = (uint64_t)all; tmp.r9 = ms;
    fn(&tmp, sud);
    return (uint32_t)tmp.rax;
}
static void w_wsa_wait_events(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t n = (uint32_t)c->rcx, ms = (uint32_t)c->r9;
    int all = (int)c->r8;
    uint64_t hs[64];
    if (n == 0 || n > 64 || !c->rdx) { g_wsa_err = 10022; c->rax = 0xFFFFFFFFU; return; }
    for (uint32_t i = 0; i < n; i++) hs[i] = R64(c->rdx + i * 8ULL);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        struct pollfd pf[SOCK_EVENT_MAX];
        uint64_t evh[SOCK_EVENT_MAX];
        nfds_t np = 0;
        pthread_mutex_lock(&g_sock_ev_mu);
        for (int i = 0; i < g_sock_ev_n; i++)
            for (uint32_t k = 0; k < n; k++)
                if (g_sock_ev[i].hev == hs[k]) {
                    pf[np] = (struct pollfd){ g_sock_ev[i].fd, fd_mask_to_poll(g_sock_ev[i].mask), 0 };
                    evh[np++] = hs[k];
                    break;
                }
        pthread_mutex_unlock(&g_sock_ev_mu);
        if (np && poll(pf, np, 0) > 0)
            for (nfds_t i = 0; i < np; i++) if (pf[i].revents) sock_signal_event(evh[i], "SetEvent");
        clock_gettime(CLOCK_MONOTONIC, &t1);
        uint64_t el = (uint64_t)((t1.tv_sec - t0.tv_sec) * 1000LL + (t1.tv_nsec - t0.tv_nsec) / 1000000LL);
        uint32_t left = (ms == 0xFFFFFFFFU) ? 0xFFFFFFFFU : (el >= ms ? 0U : ms - (uint32_t)el);
        /* Sockets are polled, so cap each sleep on the event handles while any is attached. */
        uint32_t slice = (np && left > 2U) ? 2U : left;
        uint32_t r = sock_wait_handles(hs, n, all, slice);
        if (r != 258U /* WAIT_TIMEOUT */ || left == 0U || (!np && slice == left)) { c->rax = r; return; }
    }
}

/* ---- GetAdaptersAddresses (IP_ADAPTER_ADDRESSES_LH, x64 layout) ---- */
static uint8_t *aa_alloc(uint64_t buf, uint32_t cap, uint32_t *off, uint32_t sz) {
    uint32_t o = (*off + 7U) & ~7U;
    *off = o + sz;
    return (buf && *off <= cap) ? (uint8_t *)memset((void *)(uintptr_t)(buf + o), 0, sz) : NULL;
}
static void w_GetAdaptersAddresses(CPU64 *c, void *ud) {
    (void)ud;
    int want = (int)c->rcx;
    uint64_t buf = c->r9, len_va = win64_arg_i(c, 4);
    if (!len_va) { c->rax = 87; return; }
    uint32_t cap = buf ? R32(len_va) : 0, off = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) { c->rax = 232; return; } /* ERROR_NO_DATA */
    uint8_t *prev = NULL;
    for (struct ifaddrs *a = ifa; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_LINK || !(a->ifa_flags & IFF_UP)) continue;
        const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)a->ifa_addr;
        int has = 0;
        for (struct ifaddrs *u = ifa; u; u = u->ifa_next)
            if (u->ifa_addr && strcmp(u->ifa_name, a->ifa_name) == 0 &&
                (u->ifa_addr->sa_family == AF_INET || u->ifa_addr->sa_family == AF_INET6)) has = 1;
        if (!has) continue;
        uint8_t *aa = aa_alloc(buf, cap, &off, 448);
        size_t nl = strlen(a->ifa_name) + 1;
        uint8_t *nm = aa_alloc(buf, cap, &off, (uint32_t)nl);
        uint8_t *wn = aa_alloc(buf, cap, &off, (uint32_t)nl * 2U);
        uint8_t *dns = aa_alloc(buf, cap, &off, 2);
        if (aa && nm && wn && dns) {
            memcpy(nm, a->ifa_name, nl);
            win32_u8_to_w16(a->ifa_name, (uint16_t *)(void *)wn, nl);
            uint64_t ab = (uint64_t)(uintptr_t)aa;
            W32(ab + 0, 448); W32(ab + 4, dl->sdl_index);
            W64(ab + 16, (uint64_t)(uintptr_t)nm);
            W64(ab + 56, (uint64_t)(uintptr_t)dns);
            W64(ab + 64, (uint64_t)(uintptr_t)wn); W64(ab + 72, (uint64_t)(uintptr_t)wn);
            uint32_t ml = dl->sdl_alen > 8 ? 8 : dl->sdl_alen;
            memcpy(aa + 80, LLADDR(dl), ml);
            W32(ab + 88, ml);
            W32(ab + 92, 0x0180U); /* Ipv4Enabled | Ipv6Enabled */
            W32(ab + 96, 1500);
            W32(ab + 100, (a->ifa_flags & IFF_LOOPBACK) ? 24U : (dl->sdl_type == IFT_ETHER ? 6U : 131U));
            W32(ab + 104, (a->ifa_flags & IFF_RUNNING) ? 1U : 2U);
            W32(ab + 108, dl->sdl_index);
            W64(ab + 184, 1000000000ULL); W64(ab + 192, 1000000000ULL);
            if (prev) W64((uint64_t)(uintptr_t)prev + 8, ab);
            prev = aa;
        }
        uint64_t link = aa ? (uint64_t)(uintptr_t)aa + 24 : 0;
        for (struct ifaddrs *u = ifa; u; u = u->ifa_next) {
            if (!u->ifa_addr || strcmp(u->ifa_name, a->ifa_name) != 0) continue;
            int af = u->ifa_addr->sa_family;
            if (af != AF_INET && af != AF_INET6) continue;
            if ((want == 2 && af != AF_INET) || (want == 23 && af != AF_INET6)) continue;
            uint32_t sl = (af == AF_INET) ? 16U : 28U;
            uint8_t *ua = aa_alloc(buf, cap, &off, 64);
            uint8_t *sa = aa_alloc(buf, cap, &off, sl);
            if (!ua || !sa || !link) continue;
            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));
            memcpy(&ss, u->ifa_addr, sl);
            bsd_to_win_sa(&ss, sl, sl, sa);
            uint32_t bits = 0;
            if (u->ifa_netmask) {
                const uint8_t *m = (af == AF_INET)
                    ? (const uint8_t *)&((const struct sockaddr_in *)(const void *)u->ifa_netmask)->sin_addr
                    : (const uint8_t *)&((const struct sockaddr_in6 *)(const void *)u->ifa_netmask)->sin6_addr;
                for (uint32_t i = 0; i < (af == AF_INET ? 4U : 16U); i++) bits += (uint32_t)__builtin_popcount(m[i]);
            }
            uint64_t ub = (uint64_t)(uintptr_t)ua;
            W32(ub + 0, 64); W64(ub + 16, (uint64_t)(uintptr_t)sa); W32(ub + 24, sl);
            W32(ub + 32, 3); W32(ub + 36, 3); /* DHCP origins */
            W32(ub + 40, 4);                  /* IpDadStatePreferred */
            W32(ub + 44, 0xFFFFFFFFU); W32(ub + 48, 0xFFFFFFFFU); W32(ub + 52, 0xFFFFFFFFU);
            W8(ub + 56, (uint8_t)bits);
            W64(link, ub);
            link = ub + 8;
        }
    }
    freeifaddrs(ifa);
    W32(len_va, off);
    c->rax = off == 0 ? 232ULL : (off > cap ? 111ULL /* ERROR_BUFFER_OVERFLOW */ : 0ULL);
}
/* IP_ADAPTER_INFO (x64, 704 bytes), IPv4 adapters only and never loopback, as on Windows. */
static void w_GetAdaptersInfo(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t buf = c->rcx, len_va = c->rdx;
    if (!len_va) { c->rax = 87; return; }
    uint32_t cap = buf ? R32(len_va) : 0, need = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) { c->rax = 232; return; }
    uint64_t prev = 0;
    for (struct ifaddrs *a = ifa; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET || !(a->ifa_flags & IFF_UP) || (a->ifa_flags & IFF_LOOPBACK)) continue;
        uint32_t o = need;
        need += 704U;
        if (need > cap) continue;
        uint64_t e = buf + o;
        uint32_t idx = if_nametoindex(a->ifa_name);
        memset((void *)(uintptr_t)e, 0, 704);
        W32(e + 8, idx); W32(e + 416, idx);
        snprintf((char *)(uintptr_t)(e + 12), 260, "%s", a->ifa_name);
        snprintf((char *)(uintptr_t)(e + 272), 132, "%s", a->ifa_name);
        W32(e + 420, 6U); W32(e + 424, 1U);
        for (struct ifaddrs *l = ifa; l; l = l->ifa_next) {
            if (!l->ifa_addr || l->ifa_addr->sa_family != AF_LINK || strcmp(l->ifa_name, a->ifa_name) != 0) continue;
            const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)l->ifa_addr;
            uint32_t ml = dl->sdl_alen > 8 ? 8 : dl->sdl_alen;
            memcpy((void *)(uintptr_t)(e + 408), LLADDR(dl), ml);
            W32(e + 404, ml);
        }
        inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)a->ifa_addr)->sin_addr, (char *)(uintptr_t)(e + 448), 16);
        if (a->ifa_netmask)
            inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)a->ifa_netmask)->sin_addr, (char *)(uintptr_t)(e + 464), 16);
        memcpy((void *)(uintptr_t)(e + 496), "0.0.0.0", 8);
        if (prev) W64(prev, e);
        prev = e;
    }
    freeifaddrs(ifa);
    W32(len_va, need);
    c->rax = need == 0 ? 232ULL : (need > cap ? 111ULL : 0ULL);
}
/* The interface the kernel would route to: connect a UDP socket and look at its local address. */
static void w_GetBestInterface(CPU64 *c, void *ud) {
    (void)ud;
    struct sockaddr_in sa, me;
    socklen_t sl = sizeof(me);
    uint32_t idx = 0;
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa); sa.sin_family = AF_INET; sa.sin_port = htons(53);
    sa.sin_addr.s_addr = (uint32_t)c->rcx;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifaddrs *ifa = NULL;
    if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
        getsockname(fd, (struct sockaddr *)&me, &sl) == 0 && getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *a = ifa; a && !idx; a = a->ifa_next)
            if (a->ifa_addr && a->ifa_addr->sa_family == AF_INET &&
                ((const struct sockaddr_in *)(const void *)a->ifa_addr)->sin_addr.s_addr == me.sin_addr.s_addr)
                idx = if_nametoindex(a->ifa_name);
        freeifaddrs(ifa);
    }
    if (fd >= 0) close(fd);
    if (idx && c->rdx) W32(c->rdx, idx);
    c->rax = idx ? 0ULL : 1232ULL; /* ERROR_HOST_UNREACHABLE */
}

/* ---- WinHTTP, synchronous mode, over the system libcurl ---- */
#define WH_MAGIC 0x57485454U
enum { WH_SESSION = 1, WH_CONNECT, WH_REQUEST };
typedef struct WinHttp {
    uint32_t magic, kind;
    struct WinHttp *parent;
    char    *agent, *host, *verb, *path;
    uint16_t port;
    int      secure, done;
    long     timeout_ms, connect_ms, status;
    struct curl_slist *hdrs;
    uint8_t *body; size_t body_n, body_cap;     /* request payload */
    uint8_t *resp; size_t resp_n, resp_cap, resp_off;
    char    *rh;   size_t rh_n, rh_cap;         /* raw header block of the final response */
} WinHttp;
static struct {
    CURL *(*init)(void);
    CURLcode (*setopt)(CURL *, CURLoption, ...);
    CURLcode (*perform)(CURL *);
    CURLcode (*getinfo)(CURL *, CURLINFO, ...);
    void (*cleanup)(CURL *);
    struct curl_slist *(*append)(struct curl_slist *, const char *);
    void (*free_all)(struct curl_slist *);
} g_curl;
static pthread_once_t g_curl_once = PTHREAD_ONCE_INIT;
static void curl_load(void) {
    void *h = dlopen("/usr/lib/libcurl.4.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!h) return;
    *(void **)&g_curl.setopt = dlsym(h, "curl_easy_setopt");
    *(void **)&g_curl.perform = dlsym(h, "curl_easy_perform");
    *(void **)&g_curl.getinfo = dlsym(h, "curl_easy_getinfo");
    *(void **)&g_curl.cleanup = dlsym(h, "curl_easy_cleanup");
    *(void **)&g_curl.append = dlsym(h, "curl_slist_append");
    *(void **)&g_curl.free_all = dlsym(h, "curl_slist_free_all");
    *(void **)&g_curl.init = dlsym(h, "curl_easy_init");
}
static WinHttp *wh_get(uint64_t h, uint32_t kind) {
    WinHttp *w = (WinHttp *)(uintptr_t)h;
    if (w && w->magic == WH_MAGIC && w->kind == kind) return w;
    win32_set_last_error(12018U); /* ERROR_WINHTTP_INCORRECT_HANDLE_TYPE */
    return NULL;
}
static char *wh_wstr(uint64_t va, int64_t chars) {
    if (!va) return NULL;
    const uint16_t *w = (const uint16_t *)(uintptr_t)va;
    size_t n = 0;
    while ((chars < 0 || (int64_t)n < chars) && w[n]) n++;
    uint16_t *t = (uint16_t *)malloc((n + 1) * 2);
    char *s = (char *)malloc(n * 3 + 1);
    if (!t || !s) { free(t); free(s); return NULL; }
    memcpy(t, w, n * 2); t[n] = 0;
    win32_w16_to_u8(t, s, n * 3 + 1);
    free(t);
    return s;
}
static int wh_append(uint8_t **b, size_t *n, size_t *cap, const void *p, size_t add) {
    if (*n + add + 1 > *cap) {
        size_t nc = (*n + add + 1) * 2;
        uint8_t *nb = (uint8_t *)realloc(*b, nc);
        if (!nb) return 0;
        *b = nb; *cap = nc;
    }
    if (add) memcpy(*b + *n, p, add);
    *n += add;
    (*b)[*n] = 0;
    return 1;
}
static size_t wh_on_body(char *p, size_t sz, size_t nm, void *u) {
    WinHttp *w = (WinHttp *)u;
    return wh_append(&w->resp, &w->resp_n, &w->resp_cap, p, sz * nm) ? sz * nm : 0;
}
static size_t wh_on_header(char *p, size_t sz, size_t nm, void *u) {
    WinHttp *w = (WinHttp *)u;
    if (sz * nm >= 5 && memcmp(p, "HTTP/", 5) == 0) w->rh_n = 0; /* redirect or 1xx: keep the last block */
    return wh_append((uint8_t **)&w->rh, &w->rh_n, &w->rh_cap, p, sz * nm) ? sz * nm : 0;
}
static WinHttp *wh_new(uint32_t kind, WinHttp *parent) {
    WinHttp *w = (WinHttp *)calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->magic = WH_MAGIC; w->kind = kind; w->parent = parent;
    w->timeout_ms = parent ? parent->timeout_ms : 30000;
    w->connect_ms = parent ? parent->connect_ms : 60000;
    return w;
}
static void w_WinHttpOpen(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t flags = (uint32_t)win64_arg_i(c, 4);
    pthread_once(&g_curl_once, curl_load);
    /* Callers of async sessions wait for status callbacks we do not deliver, so refuse those. */
    if (!g_curl.init || (flags & 0x10000000U)) { win32_set_last_error(12004U); c->rax = 0; return; }
    WinHttp *w = wh_new(WH_SESSION, NULL);
    if (w) w->agent = wh_wstr(c->rcx, -1);
    c->rax = (uint64_t)(uintptr_t)w;
}
static void w_WinHttpConnect(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *s = wh_get(c->rcx, WH_SESSION), *w = s && c->rdx ? wh_new(WH_CONNECT, s) : NULL;
    if (w) { w->host = wh_wstr(c->rdx, -1); w->port = (uint16_t)c->r8; }
    c->rax = (uint64_t)(uintptr_t)w;
}
static void w_WinHttpOpenRequest(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *k = wh_get(c->rcx, WH_CONNECT), *w = k ? wh_new(WH_REQUEST, k) : NULL;
    if (w) {
        w->verb = c->rdx ? wh_wstr(c->rdx, -1) : strdup("GET");
        w->path = c->r8 ? wh_wstr(c->r8, -1) : strdup("/");
        w->secure = (win64_arg_i(c, 6) & 0x00800000U) != 0; /* WINHTTP_FLAG_SECURE */
    }
    c->rax = (uint64_t)(uintptr_t)w;
}
static void wh_add_headers(WinHttp *w, uint64_t va, uint32_t len) {
    char *h = wh_wstr(va, len == 0xFFFFFFFFU ? -1 : (int64_t)len), *sv = NULL;
    for (char *l = h ? strtok_r(h, "\r\n", &sv) : NULL; l; l = strtok_r(NULL, "\r\n", &sv)) {
        struct curl_slist *n = g_curl.append(w->hdrs, l);
        if (n) w->hdrs = n;
    }
    free(h);
}
static void w_WinHttpAddRequestHeaders(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = wh_get(c->rcx, WH_REQUEST);
    if (w && c->rdx) wh_add_headers(w, c->rdx, (uint32_t)c->r8);
    c->rax = w != NULL;
}
static void w_WinHttpSetOption(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = (WinHttp *)(uintptr_t)c->rcx;
    if (w && w->magic == WH_MAGIC && c->r8 && (uint32_t)c->r9 >= 4) {
        uint32_t v = R32(c->r8);
        long ms = (v == 0 || v > 0x7FFFFFFFU) ? 0 : (long)v; /* 0 or -1: no timeout */
        if ((uint32_t)c->rdx == 3) w->connect_ms = ms;       /* CONNECT_TIMEOUT */
        else if ((uint32_t)c->rdx == 6) w->timeout_ms = ms;  /* RECEIVE_TIMEOUT */
        /* WINHTTP_OPTION_SECURITY_FLAGS (31) is accepted, but certificates stay verified. */
    }
    c->rax = 1;
}
static void w_WinHttpSetTimeouts(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = (WinHttp *)(uintptr_t)c->rcx;
    if (w && w->magic == WH_MAGIC) {
        int32_t cn = (int32_t)c->r8, rc = (int32_t)win64_arg_i(c, 4);
        w->connect_ms = cn > 0 ? cn : 0;
        w->timeout_ms = rc > 0 ? rc : 0;
    }
    c->rax = 1;
}
static void w_WinHttpSendRequest(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = wh_get(c->rcx, WH_REQUEST);
    if (!w) { c->rax = 0; return; }
    if (c->rdx) wh_add_headers(w, c->rdx, (uint32_t)c->r8);
    uint32_t n = (uint32_t)win64_arg_i(c, 4);
    if (c->r9 && n) wh_append(&w->body, &w->body_n, &w->body_cap, (const void *)(uintptr_t)c->r9, n);
    c->rax = 1; /* the transfer runs in WinHttpReceiveResponse, once WinHttpWriteData is done */
}
static void w_WinHttpWriteData(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = wh_get(c->rcx, WH_REQUEST);
    int ok = w && wh_append(&w->body, &w->body_n, &w->body_cap, (const void *)(uintptr_t)c->rdx, (uint32_t)c->r8);
    if (c->r9) W32(c->r9, ok ? (uint32_t)c->r8 : 0);
    c->rax = (uint64_t)ok;
}
static void w_WinHttpReceiveResponse(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = wh_get(c->rcx, WH_REQUEST);
    if (!w) { c->rax = 0; return; }
    if (w->done) { c->rax = 1; return; }
    WinHttp *k = w->parent;
    char port[16] = "";
    if (k->port) snprintf(port, sizeof(port), ":%u", k->port);
    const char *path = w->path ? w->path : "/";
    size_t ul = strlen(k->host ? k->host : "") + strlen(path) + 32;
    char *url = (char *)malloc(ul);
    CURL *h = url ? g_curl.init() : NULL;
    if (!h) { free(url); win32_set_last_error(12004U); c->rax = 0; return; }
    snprintf(url, ul, "%s://%s%s%s%s", w->secure ? "https" : "http", k->host ? k->host : "", port, path[0] == '/' ? "" : "/", path);
    g_curl.setopt(h, CURLOPT_URL, url);
    g_curl.setopt(h, CURLOPT_NOSIGNAL, 1L);
    g_curl.setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
    g_curl.setopt(h, CURLOPT_CONNECTTIMEOUT_MS, w->connect_ms);
    /* WinHTTP's receive timeout is per read, so treat it as a stall limit, not a total one. */
    if (w->timeout_ms > 0) {
        g_curl.setopt(h, CURLOPT_LOW_SPEED_LIMIT, 1L);
        g_curl.setopt(h, CURLOPT_LOW_SPEED_TIME, (w->timeout_ms + 999L) / 1000L);
    }
    if (k->parent && k->parent->agent) g_curl.setopt(h, CURLOPT_USERAGENT, k->parent->agent);
    if (w->body_n || strcmp(w->verb, "POST") == 0) {
        g_curl.setopt(h, CURLOPT_POSTFIELDS, w->body ? (char *)w->body : "");
        g_curl.setopt(h, CURLOPT_POSTFIELDSIZE, (long)w->body_n);
    }
    if (strcmp(w->verb, "HEAD") == 0) g_curl.setopt(h, CURLOPT_NOBODY, 1L);
    else if (strcmp(w->verb, w->body_n ? "POST" : "GET") != 0) g_curl.setopt(h, CURLOPT_CUSTOMREQUEST, w->verb);
    if (w->hdrs) g_curl.setopt(h, CURLOPT_HTTPHEADER, w->hdrs);
    g_curl.setopt(h, CURLOPT_WRITEFUNCTION, wh_on_body);
    g_curl.setopt(h, CURLOPT_WRITEDATA, w);
    g_curl.setopt(h, CURLOPT_HEADERFUNCTION, wh_on_header);
    g_curl.setopt(h, CURLOPT_HEADERDATA, w);
    CURLcode r = g_curl.perform(h);
    if (r == CURLE_OK) g_curl.getinfo(h, CURLINFO_RESPONSE_CODE, &w->status);
    g_curl.cleanup(h);
    free(url);
    if (r != CURLE_OK) {
        win32_set_last_error(r == CURLE_COULDNT_RESOLVE_HOST ? 12007U : r == CURLE_COULDNT_CONNECT ? 12029U :
                             r == CURLE_OPERATION_TIMEDOUT ? 12002U :
                             (r == CURLE_PEER_FAILED_VERIFICATION || r == CURLE_SSL_CONNECT_ERROR) ? 12175U : 12030U);
        c->rax = 0;
        return;
    }
    w->done = 1;
    c->rax = 1;
}
static void w_WinHttpQueryDataAvailable(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = wh_get(c->rcx, WH_REQUEST);
    if (w && c->rdx) W32(c->rdx, (uint32_t)(w->resp_n - w->resp_off));
    c->rax = w != NULL;
}
static void w_WinHttpReadData(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = wh_get(c->rcx, WH_REQUEST);
    if (!w || !c->rdx) { c->rax = 0; return; }
    size_t n = w->resp_n - w->resp_off;
    if (n > (uint32_t)c->r8) n = (uint32_t)c->r8;
    if (n) memcpy((void *)(uintptr_t)c->rdx, w->resp + w->resp_off, n);
    w->resp_off += n;
    if (c->r9) W32(c->r9, (uint32_t)n);
    c->rax = 1;
}
static void w_WinHttpQueryHeaders(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = wh_get(c->rcx, WH_REQUEST);
    uint64_t out = c->r9, len_va = win64_arg_i(c, 4);
    uint32_t q = (uint32_t)c->rdx, id = q & 0xFFFFU;
    if (!w || !len_va) { c->rax = 0; return; }
    if (q & 0x20000000U) { /* WINHTTP_QUERY_FLAG_NUMBER */
        const char *v = NULL;
        char *cl = id == 5 && w->rh ? strcasestr(w->rh, "\ncontent-length:") : NULL;
        if (cl) v = cl + 16;
        if (id != 19 && !v) { win32_set_last_error(12150U); c->rax = 0; return; }
        if (!out || R32(len_va) < 4) { W32(len_va, 4); win32_set_last_error(122U); c->rax = 0; return; }
        W32(out, id == 19 ? (uint32_t)w->status : (uint32_t)strtoul(v, NULL, 10));
        W32(len_va, 4);
        c->rax = 1;
        return;
    }
    char *val = NULL;
    if (id == 19) { /* STATUS_CODE */
        val = (char *)malloc(16);
        if (val) snprintf(val, 16, "%ld", w->status);
    } else if (id == 21 || id == 22) { /* RAW_HEADERS, RAW_HEADERS_CRLF */
        val = strdup(w->rh ? w->rh : "");
    } else {
        static const struct { uint32_t id; const char *n; } names[] = {
            { 1, "content-type" }, { 5, "content-length" }, { 9, "date" }, { 11, "last-modified" },
            { 29, "content-encoding" }, { 33, "location" }, { 37, "server" }, { 43, "set-cookie" } };
        char *nm = id == 65535U ? wh_wstr(c->r8, -1) : NULL;
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]) && !nm; i++) if (names[i].id == id) nm = strdup(names[i].n);
        size_t nl = nm ? strlen(nm) : 0;
        for (const char *l = nl ? w->rh : NULL; l && !val; l = strchr(l, '\n')) {
            if (*l == '\n') l++;
            if (strncasecmp(l, nm, nl) == 0 && l[nl] == ':') {
                l += nl + 1;
                while (*l == ' ') l++;
                val = strndup(l, strcspn(l, "\r\n"));
            }
        }
        free(nm);
    }
    if (!val) { win32_set_last_error(12150U); c->rax = 0; return; } /* ERROR_WINHTTP_HEADER_NOT_FOUND */
    uint32_t need = (uint32_t)(strlen(val) + 1) * 2U;
    if (!out || R32(len_va) < need) { W32(len_va, need); win32_set_last_error(122U); c->rax = 0; }
    else {
        win32_u8_to_w16(val, (uint16_t *)(uintptr_t)out, need / 2U);
        W32(len_va, need - 2U);
        c->rax = 1;
    }
    free(val);
}
static int uc_set_wfield(uint64_t uc, size_t ptr_off, size_t len_off,
                         uint64_t url_va, const uint16_t *w, size_t start, size_t len) {
    uint64_t dst = R64(uc + ptr_off);
    uint32_t cap = R32(uc + len_off);
    if (!cap) return 1;
    if (!dst) {
        W64(uc + ptr_off, len ? (url_va + start * 2ULL) : 0);
        W32(uc + len_off, (uint32_t)len);
        return 1;
    }
    if (len >= cap) { win32_set_last_error(122U /* ERROR_INSUFFICIENT_BUFFER */); return 0; }
    if (len) memcpy((void *)(uintptr_t)dst, w + start, len * 2ULL);
    W16(dst + len * 2ULL, 0);
    W32(uc + len_off, (uint32_t)len);
    return 1;
}
static int uc_ieq_w(const uint16_t *w, size_t len, const char *lit) {
    size_t n = strlen(lit);
    if (len != n) return 0;
    for (size_t i = 0; i < n; i++) {
        uint16_t ch = w[i];
        if (ch >= 'A' && ch <= 'Z') ch = (uint16_t)(ch + 32);
        if (ch != (uint16_t)(uint8_t)lit[i]) return 0;
    }
    return 1;
}
/* Win64 URL_COMPONENTSW: size@0, scheme@8/16/nScheme@20, host@24/32/nPort@36,
 * user@40/48, pass@56/64, path@72/80, extra@88/96 (total 104 bytes). */
static void w_WinHttpCrackUrl(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t url_va = c->rcx, uc = c->r9;
    uint32_t url_len = (uint32_t)c->rdx;
    if (!url_va || !uc || R32(uc) < 104U) { win32_set_last_error(87U); c->rax = 0; return; }
    const uint16_t *w = (const uint16_t *)(uintptr_t)url_va;
    size_t ulen = url_len;
    if (ulen == 0) { while (w[ulen]) ulen++; }
    size_t sep = ulen;
    for (size_t i = 0; i + 2 < ulen; i++) {
        if (w[i] == ':' && w[i + 1] == '/' && w[i + 2] == '/') { sep = i; break; }
    }
    if (sep == 0 || sep == ulen) { win32_set_last_error(12006U /* UNRECOGNIZED_SCHEME */); c->rax = 0; return; }
    int32_t scheme = -1;
    uint16_t port = 0;
    if (uc_ieq_w(w, sep, "http"))       { scheme = 1; port = 80; }
    else if (uc_ieq_w(w, sep, "https")) { scheme = 2; port = 443; }
    else if (uc_ieq_w(w, sep, "ftp"))   { scheme = 3; port = 21; }
    size_t auth_s = sep + 3, auth_e = ulen;
    for (size_t i = auth_s; i < ulen; i++) {
        if (w[i] == '/' || w[i] == '?' || w[i] == '#') { auth_e = i; break; }
    }
    size_t at_pos = auth_e;
    for (size_t i = auth_s; i < auth_e; i++) {
        if (w[i] == '@') { at_pos = i; break; }
    }
    size_t user_s = 0, user_l = 0, pass_s = 0, pass_l = 0, host_s = auth_s;
    if (at_pos < auth_e) {
        size_t colon = at_pos;
        for (size_t i = auth_s; i < at_pos; i++) {
            if (w[i] == ':') { colon = i; break; }
        }
        user_s = auth_s; user_l = colon - auth_s;
        if (colon < at_pos) { pass_s = colon + 1; pass_l = at_pos - pass_s; }
        host_s = at_pos + 1;
    }
    size_t host_e = auth_e, port_s = auth_e;
    if (host_s < auth_e && w[host_s] == '[') {
        size_t rb = host_s + 1;
        while (rb < auth_e && w[rb] != ']') rb++;
        if (rb < auth_e) {
            host_e = rb + 1;
            if (host_e < auth_e && w[host_e] == ':') port_s = host_e + 1;
        }
    } else {
        for (size_t i = host_s; i < auth_e; i++) {
            if (w[i] == ':') { host_e = i; port_s = i + 1; break; }
        }
    }
    if (port_s < auth_e) {
        uint32_t pv = 0;
        int ok = 1;
        for (size_t i = port_s; i < auth_e; i++) {
            if (w[i] < '0' || w[i] > '9') { ok = 0; break; }
            pv = pv * 10U + (uint32_t)(w[i] - '0');
            if (pv > 65535U) { ok = 0; break; }
        }
        if (ok && pv > 0) port = (uint16_t)pv;
    }
    size_t path_s = auth_e, path_e = ulen;
    for (size_t i = path_s; i < ulen; i++) {
        if (w[i] == '?' || w[i] == '#') { path_e = i; break; }
    }
    W32(uc + 20, (uint32_t)scheme);
    W16(uc + 36, port);
    int ok = uc_set_wfield(uc, 8, 16, url_va, w, 0, sep)
          && uc_set_wfield(uc, 24, 32, url_va, w, host_s, host_e - host_s)
          && uc_set_wfield(uc, 40, 48, url_va, w, user_s, user_l)
          && uc_set_wfield(uc, 56, 64, url_va, w, pass_s, pass_l)
          && uc_set_wfield(uc, 72, 80, url_va, w, path_s, path_e - path_s)
          && uc_set_wfield(uc, 88, 96, url_va, w, path_e, ulen - path_e);
    if (ok) win32_set_last_error(0);
    c->rax = (uint64_t)ok;
}
static void w_WinHttpCloseHandle(CPU64 *c, void *ud) {
    (void)ud;
    WinHttp *w = (WinHttp *)(uintptr_t)c->rcx;
    if (!w || w->magic != WH_MAGIC) { c->rax = 0; return; }
    w->magic = 0;
    if (w->hdrs) g_curl.free_all(w->hdrs);
    free(w->agent); free(w->host); free(w->verb); free(w->path);
    free(w->body); free(w->resp); free(w->rh);
    free(w);
    c->rax = 1;
}
static void w_IsNetworkAlive(CPU64 *c, void *ud) { (void)ud; if (c->rcx) W32(c->rcx, 1); win32_set_last_error(0); c->rax = 1; }

static void w_wsa_string_to_addr_a(CPU64 *c, void *ud) {
    (void)ud;
    w_wsa_string_to_addr_common(c, (const char *)(uintptr_t)c->rcx);
}
static void w_wsa_string_to_addr_w(CPU64 *c, void *ud) {
    (void)ud;
    char buf[128];
    win32_w16_to_u8((const uint16_t *)(uintptr_t)c->rcx, buf, sizeof(buf));
    w_wsa_string_to_addr_common(c, buf);
}

static void w_wsa_startup(CPU64 *c, void *ud) {
    (void)ud;
    uint16_t req = (uint16_t)c->rcx;
    uint64_t dst = c->rdx;
    if (dst) {
        memset((void *)(uintptr_t)dst, 0, 408);
        W16(dst + 0, req ? req : 0x0202U); /* wVersion */
        W16(dst + 2, 0x0202U);             /* wHighVersion */
        memcpy((void *)(uintptr_t)(dst + 4), "WinSock 2.0", 12);
        memcpy((void *)(uintptr_t)(dst + 261), "Running", 8);
    }
    c->rax = 0;
}

void rt_register_win32_net(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    /* Winsock2 (ws2_32.dll) — full standard ordinal + name coverage */
    REG("ws2_32.dll!#1", w_wsa_accept); REG("accept", w_wsa_accept);
    REG("ws2_32.dll!#2", w_wsa_bind); REG("bind", w_wsa_bind);
    REG("ws2_32.dll!#3", w_wsa_closesocket); REG("closesocket", w_wsa_closesocket);
    REG("ws2_32.dll!#4", w_wsa_connect);
    REG("ws2_32.dll!#5", w_wsa_getpeername); REG("getpeername", w_wsa_getpeername);
    REG("ws2_32.dll!#6", w_wsa_getsockname);
    REG("ws2_32.dll!#7", w_wsa_getsockopt); REG("getsockopt", w_wsa_getsockopt);
    REG("ws2_32.dll!#8", w_wsa_htonl);
    REG("ws2_32.dll!#9", w_wsa_htons); REG("htons", w_wsa_htons);
    REG("ws2_32.dll!#10", w_wsa_ioctlsocket);
    REG("ws2_32.dll!#11", w_wsa_inet_addr); REG("inet_addr", w_wsa_inet_addr);
    REG("ws2_32.dll!#12", w_wsa_inet_ntoa); REG("inet_ntoa", w_wsa_inet_ntoa);
    REG("ws2_32.dll!#13", w_wsa_listen); REG("listen", w_wsa_listen);
    REG("ws2_32.dll!#14", w_wsa_ntohl);
    REG("ws2_32.dll!#15", w_wsa_ntohs); REG("ntohs", w_wsa_ntohs);
    REG("ws2_32.dll!#16", w_wsa_recv); REG("recv", w_wsa_recv);
    REG("ws2_32.dll!#17", w_wsa_recvfrom); REG("recvfrom", w_wsa_recvfrom);
    REG("ws2_32.dll!#18", w_wsa_select); REG("select", w_wsa_select);
    REG("ws2_32.dll!#19", w_wsa_send); REG("send", w_wsa_send);
    REG("ws2_32.dll!#20", w_wsa_sendto); REG("sendto", w_wsa_sendto);
    REG("ws2_32.dll!#21", w_wsa_setsockopt); REG("setsockopt", w_wsa_setsockopt);
    REG("ws2_32.dll!#22", w_wsa_shutdown); REG("shutdown", w_wsa_shutdown); REG("WSASendDisconnect", w_wsa_send_disconnect);
    REG("ws2_32.dll!#23", w_wsa_socket); REG("socket", w_wsa_socket); REG("WSASocketA", w_wsa_socket);
    REG("ws2_32.dll!#51", w_net_ret0); REG("gethostbyaddr", w_net_ret0);
    REG("ws2_32.dll!#52", w_wsa_gethostbyname);
    REG("ws2_32.dll!#53", w_wsa_getprotobyname); REG("getprotobyname", w_wsa_getprotobyname);
    REG("ws2_32.dll!#57", w_wsa_gethostname); REG("gethostname", w_wsa_gethostname);
    REG("ws2_32.dll!#103", w_net_ret0); REG("ws2_32.dll!#108", w_net_ret0);
    REG("ws2_32.dll!#111", w_wsa_GetLastError); REG("WSAGetLastError", w_wsa_GetLastError);
    REG("ws2_32.dll!#112", w_wsa_SetLastError); REG("WSASetLastError", w_wsa_SetLastError);
    REG("ws2_32.dll!#115", w_wsa_startup); REG("WSAStartup", w_wsa_startup);
    REG("ws2_32.dll!#116", w_net_ret0); REG("WSACleanup", w_net_ret0);
    REG("ws2_32.dll!#151", w_wsa_fdisset);
    REG("WSAPoll", w_wsa_poll); REG("WSAIoctl", w_wsa_ioctl);
    REG("WSAStringToAddressA", w_wsa_string_to_addr_a);
    REG("WSAStringToAddressW", w_wsa_string_to_addr_w);
    REG("WSACreateEvent", w_wsa_create_event); REG("WSAGetOverlappedResult", w_wsa_get_overlapped_result);
    rt_register_shim("WSACloseEvent", w_wsa_event_fwd, (void *)"CloseHandle");
    rt_register_shim("WSASetEvent", w_wsa_event_fwd, (void *)"SetEvent");
    rt_register_shim("WSAResetEvent", w_wsa_event_fwd, (void *)"ResetEvent");
    REG("WSADuplicateSocketW", w_net_ret_inv);
    REG("WSALookupServiceBeginW", w_net_ret_inv); REG("WSALookupServiceNextW", w_net_ret_inv);
    REG("WSALookupServiceEnd", w_net_ret0); REG("WSASetServiceW", w_net_ret_inv);
    REG("WSAEventSelect", w_wsa_event_select); REG("WSAEnumNetworkEvents", w_wsa_enum_network_events); REG("WSAWaitForMultipleEvents", w_wsa_wait_events);
    REG("WSASocketW", w_wsa_socket); REG("WSARecv", w_wsa_recv_ex); REG("WSASend", w_wsa_send_ex);
    REG("WSARecvFrom", w_wsa_recvfrom_ex); REG("WSASendTo", w_wsa_sendto_ex);
    REG("WSAAddressToStringW", w_net_ret_inv);
    REG("AcceptEx", w_net_ret0); REG("GetAcceptExSockaddrs", w_net_ret0);
    REG("getaddrinfo", w_wsa_getaddrinfo); REG("freeaddrinfo", w_wsa_freeaddrinfo); REG("inet_pton", w_wsa_inet_pton);
    REG("GetAddrInfoW", w_wsa_getaddrinfo_w); REG("FreeAddrInfoW", w_wsa_freeaddrinfo);
    REG("GetAddrInfoExW", w_wsa_getaddrinfo_ex_w); REG("FreeAddrInfoExW", w_wsa_freeaddrinfo_ex_w);
    REG("GetNameInfoW", w_wsa_getnameinfo_w); REG("inet_ntop", w_wsa_inet_ntop);
    /* Winsock1 (wsock32.dll) */
    REG("wsock32.dll!#1", w_wsa_accept); REG("wsock32.dll!#2", w_wsa_bind);
    REG("wsock32.dll!#3", w_wsa_closesocket); REG("wsock32.dll!#4", w_wsa_connect);
    REG("wsock32.dll!#6", w_wsa_getsockname);
    REG("wsock32.dll!#7", w_wsa_getsockopt); REG("wsock32.dll!#8", w_wsa_htonl);
    REG("wsock32.dll!#9", w_wsa_htons); REG("wsock32.dll!#10", w_wsa_ioctlsocket);
    REG("wsock32.dll!#11", w_wsa_inet_addr); REG("wsock32.dll!#12", w_wsa_inet_ntoa);
    REG("wsock32.dll!#13", w_wsa_listen);
    REG("wsock32.dll!#14", w_wsa_ntohl); REG("wsock32.dll!#15", w_wsa_ntohs);
    REG("wsock32.dll!#16", w_wsa_recv); REG("wsock32.dll!#17", w_wsa_recvfrom);
    REG("wsock32.dll!#18", w_wsa_select);
    REG("wsock32.dll!#19", w_wsa_send); REG("wsock32.dll!#20", w_wsa_sendto);
    REG("wsock32.dll!#21", w_wsa_setsockopt); REG("wsock32.dll!#23", w_wsa_socket);
    REG("wsock32.dll!#52", w_wsa_gethostbyname); REG("gethostbyname", w_wsa_gethostbyname);
    REG("wsock32.dll!#57", w_wsa_gethostname); REG("wsock32.dll!#111", w_wsa_GetLastError);
    REG("wsock32.dll!#115", w_net_ret0); REG("wsock32.dll!#116", w_net_ret0);
    REG("wsock32.dll!#151", w_wsa_fdisset);
    REG("connect", w_wsa_connect); REG("WSAConnect", w_wsa_connect);
    REG("getsockname", w_wsa_getsockname); REG("__WSAFDIsSet", w_wsa_fdisset);
    REG("htonl", w_wsa_htonl); REG("ntohl", w_wsa_ntohl);
    REG("ioctlsocket", w_wsa_ioctlsocket); REG("getnameinfo", w_wsa_getnameinfo);
    /* IPHlpApi / WinHTTP / WinINet / DHCP */
    REG("GetAdaptersInfo", w_GetAdaptersInfo); REG("GetBestInterface", w_GetBestInterface);
    REG("IsNetworkAlive", w_IsNetworkAlive);
    REG("GetAdaptersAddresses", w_GetAdaptersAddresses); REG("GetBestInterfaceEx", w_net_ret_err2);
    REG("GetInterfaceInfo", w_net_ret_err2); REG("CancelIPChangeNotify", w_net_ret0);
    REG("NotifyAddrChange", w_net_ret_err2); REG("IpReleaseAddress", w_net_ret_err2);
    REG("IpRenewAddress", w_net_ret_err2);
    REG("ConvertInterfaceIndexToLuid", w_net_ret_err2); REG("ConvertInterfaceLuidToNameW", w_net_ret_err2);
    REG("DhcpCApiInitialize", w_net_ret0); REG("DhcpRequestParams", w_net_ret_err2);
    REG("WinHttpOpen", w_WinHttpOpen); REG("WinHttpConnect", w_WinHttpConnect); REG("WinHttpOpenRequest", w_WinHttpOpenRequest);
    REG("WinHttpSendRequest", w_WinHttpSendRequest); REG("WinHttpReceiveResponse", w_WinHttpReceiveResponse);
    REG("WinHttpQueryHeaders", w_WinHttpQueryHeaders); REG("WinHttpCrackUrl", w_WinHttpCrackUrl); REG("WinHttpCloseHandle", w_WinHttpCloseHandle);
    REG("WinHttpAddRequestHeaders", w_WinHttpAddRequestHeaders); REG("WinHttpReadData", w_WinHttpReadData);
    REG("WinHttpQueryDataAvailable", w_WinHttpQueryDataAvailable); REG("WinHttpSetOption", w_WinHttpSetOption);
    REG("WinHttpWriteData", w_WinHttpWriteData); REG("WinHttpSetTimeouts", w_WinHttpSetTimeouts);
    REG("WinHttpGetIEProxyConfigForCurrentUser", w_net_ret0); REG("WinHttpGetProxyForUrl", w_net_ret0);
    REG("InternetOpenA", w_net_ret0); REG("InternetOpenUrlA", w_net_ret0); REG("InternetReadFile", w_net_ret0);
    REG("InternetCloseHandle", w_net_ret1); REG("InternetCrackUrlA", w_net_ret0);
    REG("HttpQueryInfoA", w_net_ret0); REG("InternetSetStatusCallback", w_net_ret0);
    #undef REG
}
