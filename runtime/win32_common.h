#ifndef ELF64_RECOMP_WIN32_COMMON_H
#define ELF64_RECOMP_WIN32_COMMON_H

#include <stdbool.h>
#include "runtime64.h"

#include <stddef.h>
#include <stdint.h>

/* Synthetic Win32 handle namespaces (non-overlapping with WH_* sync objects in win32_64.c). */
#define WIN32_INVALID_HANDLE       ((uint64_t)-1LL)
#define WIN32_HANDLE_HEAP_DEFAULT  0x10001ULL
#define WIN32_HANDLE_FD_BASE       0x20000ULL
#define WIN32_HANDLE_FD_LIMIT      0x30000ULL
#define WIN32_HANDLE_MUTEX_BASE    0x30000ULL
#define WIN32_HANDLE_MUTEX_LIMIT   0x40000ULL
#define WIN32_HANDLE_MUTEX_DUMMY   0x30001ULL
#define WIN32_HANDLE_FIND_BASE     0x40000ULL
#define WIN32_HANDLE_FIND_MAX      64U
#define WIN32_HANDLE_MAP_BASE      0x50000ULL
#define WIN32_HANDLE_MAP_MAX       128U
#define WIN32_HANDLE_SYNC_BASE     0x60000ULL /* 4-byte aligned WH_* slots (h & ~1 keeps handle intact) */

static inline int win32_handle_to_fd(uint64_t h) {
    if (h >= WIN32_HANDLE_FD_BASE && h < WIN32_HANDLE_FD_LIMIT) {
        return (int)(h - WIN32_HANDLE_FD_BASE);
    }
    return -1;
}

static inline uint64_t win32_fd_to_handle(int fd) {
    return (fd >= 0) ? (WIN32_HANDLE_FD_BASE + (uint64_t)fd) : WIN32_INVALID_HANDLE;
}

/* Shared Win32 runtime helpers defined across win32_64.c, win32_crt_extra.c, and win32_seh.c. */
void     win32_set_last_error(uint32_t err);
uint32_t win32_get_last_error(void);
size_t   win32_w16_to_u8(const uint16_t *src, char *dst, size_t cap);
size_t   win32_u8_to_w16(const char *src, uint16_t *dst, size_t cap);
void     win32_path_to_posix(const char *in, char *out, size_t cap);
int      win32_close_file_mapping(uint64_t h);
size_t   win32_guest_thread_attach(CPU64 *c);
void     win32_guest_thread_detach(CPU64 *c, size_t attached);
void     rt_register_win32_seh(void);
void     rt_register_win32_native_mac64(void);

typedef struct {
    const char *name;
    RTShimFn    fn;
} Win32ShimEntry;

static inline void win32_register_table(const Win32ShimEntry *tbl, size_t count) {
    for (size_t i = 0; i < count; i++) {
        rt_register_shim(tbl[i].name, tbl[i].fn, NULL);
    }
}

/* win32_steam.c: Valve's functions with callback payloads converted to the Windows layout. */
bool rt_steam_host_next_callback(int32_t pipe, void *msg);
bool rt_steam_host_call_result(void *utils, uint64_t call, void *out, int32_t win, int32_t id, bool *failed);

#endif /* ELF64_RECOMP_WIN32_COMMON_H */
