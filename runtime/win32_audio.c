#include "runtime64.h"
#include "win64_abi.h"
#include "win32_common.h"
#include <SDL.h>

#include <stdatomic.h>
#include <stdbool.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define AUDIO_IFACE_NAME "Apple Silicon Audio"

static void w_aud_ret0(CPU64 *c, void *ud)    { (void)ud; c->rax = 0; }
static void w_aud_ret1(CPU64 *c, void *ud)    { (void)ud; c->rax = 1; }
static void w_aud_ret_inv(CPU64 *c, void *ud) { (void)ud; c->rax = ~0ULL; }
static void w_aud_ret_err2(CPU64 *c, void *ud){ (void)ud; c->rax = 2; }

/* ---- MMDeviceEnumerator + XAudio2 2.9 -> SDL2 Audio Bridge ---- */
typedef struct { const uint64_t *lpVtbl; } AudioComObj;

typedef struct {
    const uint64_t *lpVtbl;
    uint32_t        channels;
    uint32_t        sample_rate;
} XA2MasterVoice;

typedef struct {
    uint64_t end_byte;
    uint64_t ctx_va;
} XA2PendingBuf;

typedef struct {
    const uint64_t   *lpVtbl;
    SDL_AudioDeviceID dev;
    uint32_t          channels;
    uint32_t          sample_rate;
    uint32_t          bits;
    int               is_float;
    float             volume;
    float             freq_ratio;
    uint64_t          cb_va;
    uint64_t          total_submitted;
    uint64_t          samples_played;
    XA2PendingBuf    *pend;
    int               pend_head;
    int               pend_tail;
    int               pend_count;
    int               pend_cap;
    int               draining;
    int               destroyed;
} XA2SourceVoice;

static uint64_t g_vt_mm_enum[8], g_vt_mm_coll[8], g_vt_mm_dev[8], g_vt_prop_store[8];
static uint64_t g_vt_wasapi_client[21] /* IAudioClient3 */, g_vt_wasapi_render[8], g_vt_wasapi_capture[8], g_vt_wasapi_clock[8];
static uint64_t g_vt_xa2[16], g_vt_xa2_27[16], g_vt_xa2_master[24], g_vt_xa2_27_master[24], g_vt_xa2_source[32];
static pthread_once_t g_audio_vt_once = PTHREAD_ONCE_INIT;
static AudioComObj g_mm_enum_obj, g_mm_coll_obj, g_mm_dev_obj, g_prop_store_obj;
static AudioComObj g_mm_cap_coll_obj, g_mm_cap_dev_obj, g_cap_prop_store_obj;
static AudioComObj g_mm_all_coll_obj, g_mm_endpoint_obj, g_mm_cap_endpoint_obj;
static uint64_t    g_vt_mm_endpoint[4];

typedef struct { uint8_t *pcm; uint32_t len; } MicFile;
typedef struct {
    const uint64_t   *lpVtbl;
    const uint64_t   *render_vtbl;
    atomic_int        refs;
    MicFile           mic;
    uint32_t          mic_pos;
    uint64_t          mic_start_ns;
    uint64_t          play_start_ns, play_written; /* playback clock when there is no output device */
    SDL_AudioDeviceID dev;
    int               is_capture;
    uint32_t          sample_rate;
    uint32_t          channels;
    uint32_t          bits;
    uint32_t          frame_bytes;
    uint32_t          buffer_frames;
    uint8_t          *scratch;
    size_t            scratch_cap;
    int               started;
    uint64_t          event_handle;
    uint64_t          frames_written;
    atomic_int        ev_thread_running;
    pthread_t         ev_thread;
} WasapiClient;
typedef struct { /* IAudioRenderClient, IAudioCaptureClient, IAudioClock: each holds a reference on its client */
    const uint64_t *lpVtbl;
    WasapiClient   *client;
    atomic_int      refs;
} WasapiRender;
typedef WasapiRender WasapiClock;
#define XA2_MAX_VOICES 256
static XA2SourceVoice *g_xa2_voices[XA2_MAX_VOICES];
static float           g_xa2_master_vol = 1.0f;
static pthread_mutex_t g_xa2_mu = PTHREAD_MUTEX_INITIALIZER;

static uint64_t alloc_utf16_ascii(const char *s) {
    size_t n = strlen(s);
    uint16_t *w = (uint16_t *)calloc(n + 1, sizeof(uint16_t));
    if (!w) return 0;
    for (size_t i = 0; i < n; i++) w[i] = (uint8_t)s[i];
    return (uint64_t)(uintptr_t)w;
}

static void ac_qi(CPU64 *c, void *ud)  { (void)ud; if (c->r8) W64(c->r8, c->rcx); c->rax = 0; }
static void ac_add(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
static void ac_rel(CPU64 *c, void *ud) { (void)ud; c->rax = 0; }
static void ac_ok(CPU64 *c, void *ud)  { (void)ud; c->rax = 0; }
static void ac_void(CPU64 *c, void *ud){ (void)ud; }

static void mme_EnumAudioEndpoints(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r9) {
        uint32_t flow = (uint32_t)c->rdx;
        AudioComObj *coll = flow == 2 /* eAll */ ? &g_mm_all_coll_obj : flow == 1 /* eCapture */ ? &g_mm_cap_coll_obj : &g_mm_coll_obj;
        W64(c->r9, (uint64_t)(uintptr_t)coll);
        if (getenv("ELF64_IO_LOG")) fprintf(stderr, "[audio] EnumAudioEndpoints(flow=%u)\n", flow);
    }
    c->rax = 0;
}
/* A device also answers for IMMEndpoint, which tells playback and recording devices apart. */
static void mmd_QI(CPU64 *c, void *ud) {
    (void)ud;
    /* IID_IMMEndpoint = {1BE09788-6894-4089-8586-9A2A6C265AC5} */
    static const uint8_t k_endpoint[16] = {
        0x88,0x97,0xE0,0x1B, 0x94,0x68, 0x89,0x40, 0x85,0x86, 0x9A,0x2A,0x6C,0x26,0x5A,0xC5
    };
    uint64_t obj = c->rcx;
    if (c->rdx && memcmp((const void *)(uintptr_t)c->rdx, k_endpoint, 16) == 0)
        obj = (uint64_t)(uintptr_t)(c->rcx == (uint64_t)(uintptr_t)&g_mm_cap_dev_obj ? &g_mm_cap_endpoint_obj : &g_mm_endpoint_obj);
    if (c->r8) W64(c->r8, obj);
    c->rax = 0;
}
static void mmep_GetDataFlow(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, c->rcx == (uint64_t)(uintptr_t)&g_mm_cap_endpoint_obj ? 1U : 0U);
    c->rax = 0;
}
static void mme_GetDefaultAudioEndpoint(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r9) {
        AudioComObj *dev = ((uint32_t)c->rdx == 1 /* eCapture */) ? &g_mm_cap_dev_obj : &g_mm_dev_obj;
        W64(c->r9, (uint64_t)(uintptr_t)dev);
    }
    c->rax = 0;
}
static void mme_GetDevice(CPU64 *c, void *ud) {
    (void)ud;
    int is_cap = 0;
    if (c->rdx) {
        const uint16_t *w = (const uint16_t *)(uintptr_t)c->rdx;
        /* Match "default_capture" suffix without needing a full UTF-16 decode. */
        size_t n = 0;
        while (n < 32 && w[n]) n++;
        if (n >= 7 && w[n - 7] == 'c' && w[n - 1] == 'e') is_cap = 1;
    }
    if (c->r8) W64(c->r8, (uint64_t)(uintptr_t)(is_cap ? &g_mm_cap_dev_obj : &g_mm_dev_obj));
    c->rax = 0;
}
static void mmc_GetCount(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, c->rcx == (uint64_t)(uintptr_t)&g_mm_all_coll_obj ? 2U : 1U);
    c->rax = 0;
}
static void mmc_Item(CPU64 *c, void *ud) {
    (void)ud;
    int all = c->rcx == (uint64_t)(uintptr_t)&g_mm_all_coll_obj;
    int cap = c->rcx == (uint64_t)(uintptr_t)&g_mm_cap_coll_obj || (all && (uint32_t)c->rdx == 1);
    AudioComObj *dev = cap ? &g_mm_cap_dev_obj : &g_mm_dev_obj;
    if ((uint32_t)c->rdx < (all ? 2U : 1U) && c->r8) { W64(c->r8, (uint64_t)(uintptr_t)dev); c->rax = 0; }
    else c->rax = 0x80070057ULL;
}

/* ---- WASAPI IAudioClient / IAudioRenderClient -> SDL2 Audio ---- */
static void wasapi_GetMixFormat(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->rdx) { c->rax = 0x80004003ULL; return; }
    uint8_t *wf = (uint8_t *)calloc(1, 40);
    /* WAVEFORMATEX: IEEE_FLOAT, 2ch, 48000 Hz, 32-bit */
    uint16_t tag = 3, ch = 2, align = 8, bits = 32, cb = 0;
    uint32_t hz = 48000, bps = 48000 * 8;
    memcpy(wf + 0,  &tag,   2); memcpy(wf + 2,  &ch,    2);
    memcpy(wf + 4,  &hz,    4); memcpy(wf + 8,  &bps,   4);
    memcpy(wf + 12, &align, 2); memcpy(wf + 14, &bits,  2);
    memcpy(wf + 16, &cb,    2);
    W64(c->rdx, (uint64_t)(uintptr_t)wf);
    c->rax = 0;
}
static void wasapi_IsFormatSupported(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r9) W64(c->r9, 0);
    c->rax = 0; /* S_OK */
}
/* Test hook: ELF64_MIC_FILE names a WAV file that replaces the microphone (looped, paced in real time),
 * so voice paths can be exercised without recording anyone. */
static MicFile mic_file_load(int hz, int channels, SDL_AudioFormat format) {
    MicFile out = { NULL, 0 };
    const char *path = getenv("ELF64_MIC_FILE");
    SDL_AudioSpec spec;
    Uint8 *wav = NULL;
    Uint32 wav_len = 0;
    SDL_AudioCVT cvt;
    if (!path || !*path) return out;
    if (!SDL_LoadWAV(path, &spec, &wav, &wav_len)) {
        fprintf(stderr, "[audio] ELF64_MIC_FILE: %s\n", SDL_GetError());
        return out;
    }
    if (SDL_BuildAudioCVT(&cvt, spec.format, spec.channels, spec.freq, format, (Uint8)channels, hz) >= 0) {
        cvt.len = (int)wav_len;
        cvt.len_cvt = cvt.len;
        cvt.buf = (Uint8 *)malloc((size_t)wav_len * (size_t)(cvt.len_mult > 0 ? cvt.len_mult : 1));
        if (cvt.buf) {
            memcpy(cvt.buf, wav, wav_len);
            if (!cvt.needed || SDL_ConvertAudio(&cvt) == 0) { out.pcm = cvt.buf; out.len = (uint32_t)cvt.len_cvt; }
            else free(cvt.buf);
        }
    }
    SDL_FreeWAV(wav);
    return out;
}
static uint64_t audio_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Frames written but not played yet. Without an output device (headless) the stream still has to play in
 * real time, or the mixer would run far ahead of the game. */
static pthread_mutex_t g_play_clock_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t wasapi_render_queue(WasapiClient *wc, uint32_t added) {
    if (!wc->frame_bytes) return 0;
    if (wc->dev) return SDL_GetQueuedAudioSize(wc->dev) / wc->frame_bytes;
    pthread_mutex_lock(&g_play_clock_mu);
    uint64_t now = audio_now_ns();
    if (!wc->started || !wc->play_start_ns) wc->play_start_ns = now;
    uint64_t due = (now - wc->play_start_ns) / 1000ULL * wc->sample_rate / 1000000ULL;
    if (due >= wc->play_written) { /* nothing left to play: the clock restarts with the next buffer */
        wc->play_start_ns = now;
        wc->play_written = due = 0;
    }
    wc->play_written += added;
    uint32_t left = (uint32_t)(wc->play_written - due);
    pthread_mutex_unlock(&g_play_clock_mu);
    return left;
}
static uint32_t wasapi_render_pending(WasapiClient *wc) { return wasapi_render_queue(wc, 0); }

/* Test hook: ELF64_AUDIO_DUMP names a file that receives the raw samples the game plays. */
static void audio_dump(const WasapiClient *wc, size_t bytes) {
    static FILE *f;
    static int init;
    if (!init) {
        const char *path = getenv("ELF64_AUDIO_DUMP");
        init = 1;
        if (path && *path) f = fopen(path, "wb");
    }
    if (f) fwrite(wc->scratch, 1, bytes, f);
}

/* Bytes of captured audio waiting to be read. */
static uint32_t wasapi_cap_pending(WasapiClient *wc) {
    if (wc->mic.pcm) {
        if (!wc->started) return 0;
        uint64_t due = (audio_now_ns() - wc->mic_start_ns) / 1000ULL * wc->sample_rate / 1000000ULL;
        uint64_t n = due > wc->frames_written ? due - wc->frames_written : 0;
        return (uint32_t)(n > wc->sample_rate ? wc->sample_rate : n) * wc->frame_bytes;
    }
    return wc->dev ? SDL_GetQueuedAudioSize(wc->dev) : 0;
}
static uint32_t wasapi_cap_read(WasapiClient *wc, uint8_t *dst, uint32_t bytes) {
    if (!wc->mic.pcm) return SDL_DequeueAudio(wc->dev, dst, bytes);
    for (uint32_t i = 0; i < bytes; i++) {
        dst[i] = wc->mic.pcm[wc->mic_pos];
        if (++wc->mic_pos >= wc->mic.len) wc->mic_pos = 0;
    }
    return bytes;
}
static void wasapi_log(const WasapiClient *wc, const char *what);
/* Sets the stream up for the WAVEFORMATEX at fmt_va and opens the device, or the test microphone. */
static void stream_open(WasapiClient *wc, uint64_t fmt_va) {
    wc->channels = 2; wc->sample_rate = 48000; wc->bits = 32;
    int is_float = 1;
    if (fmt_va) {
        uint16_t tag = R16(fmt_va + 0);
        uint16_t ch  = R16(fmt_va + 2);
        uint32_t hz  = R32(fmt_va + 4);
        uint16_t bits = R16(fmt_va + 14);
        if (ch >= 1 && ch <= 8) wc->channels = ch;
        if (hz >= 8000 && hz <= 192000) wc->sample_rate = hz;
        if (bits == 8 || bits == 16 || bits == 32) wc->bits = bits;
        is_float = (tag == 3) || (tag == 0xFFFE && wc->bits == 32);
    }
    wc->frame_bytes = wc->channels * (wc->bits / 8);
    wc->buffer_frames = 2048;
    wc->scratch_cap = (size_t)wc->buffer_frames * wc->frame_bytes;
    wc->scratch = (uint8_t *)calloc(1, wc->scratch_cap);
    SDL_AudioFormat fmt = (is_float && wc->bits == 32) ? AUDIO_F32SYS : (wc->bits == 32 ? AUDIO_S32LSB : wc->bits == 8 ? AUDIO_U8 : AUDIO_S16LSB);
    if (wc->is_capture) wc->mic = mic_file_load((int)wc->sample_rate, (int)wc->channels, fmt);
    if (!getenv("ELF64_HEADLESS") && !wc->mic.pcm) {
        if (!SDL_WasInit(SDL_INIT_AUDIO)) SDL_InitSubSystem(SDL_INIT_AUDIO);
        SDL_AudioSpec want;
        SDL_zero(want);
        want.freq = (int)wc->sample_rate;
        want.channels = (Uint8)wc->channels;
        want.format = fmt;
        want.samples = 1024;
        wc->dev = SDL_OpenAudioDevice(NULL, wc->is_capture ? 1 : 0, &want, NULL, 0);
        if (!wc->dev && wc->is_capture) fprintf(stderr, "[audio] microphone unavailable: %s\n", SDL_GetError());
    }
}
static void wasapi_Initialize(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    stream_open(wc, win64_arg_i(c, 5));
    wasapi_log(wc, "Initialize");
    c->rax = 0;
}
static void wasapi_GetBufferSize(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    if (c->rdx) W32(c->rdx, wc ? wc->buffer_frames : 2048);
    c->rax = 0;
}
static void wasapi_GetCurrentPadding(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    uint32_t pad = 0;
    if (wc && wc->frame_bytes) {
        uint32_t q = wc->is_capture ? wasapi_cap_pending(wc) / wc->frame_bytes : wasapi_render_pending(wc);
        pad = q > wc->buffer_frames ? wc->buffer_frames : q;
    }
    if (c->rdx) W32(c->rdx, pad);
    c->rax = 0;
}
static void wasapi_GetDevicePeriod(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W64(c->rdx, 100000ULL); /* 10 ms in 100ns units */
    if (c->r8)  W64(c->r8,  30000ULL);
    c->rax = 0;
}
static void wasapi_signal_event(uint64_t hev) {
    if (!hev) return;
    void *ud = NULL;
    RTShimFn set_ev = rt_find_shim("SetEvent", &ud);
    if (set_ev) {
        CPU64 tmp;
        memset(&tmp, 0, sizeof(tmp));
        tmp.rcx = hev;
        set_ev(&tmp, ud);
    }
}
static void *wasapi_event_pump(void *arg) {
    WasapiClient *wc = (WasapiClient *)arg;
    while (wc->ev_thread_running) {
        if (wc->started && wc->event_handle) {
            if (wc->is_capture) {
                if (wc->frame_bytes && wasapi_cap_pending(wc) > 0)
                    wasapi_signal_event(wc->event_handle);
            } else if (wasapi_render_pending(wc) < wc->buffer_frames) {
                wasapi_signal_event(wc->event_handle);
            }
        }
        usleep(10000); /* 10 ms period */
    }
    return NULL;
}
static void wasapi_stop_pump(WasapiClient *wc) {
    if (atomic_exchange(&wc->ev_thread_running, 0)) pthread_join(wc->ev_thread, NULL);
}
static void wasapi_log(const WasapiClient *wc, const char *what) {
    static int on = -1;
    if (on < 0) on = getenv("ELF64_IO_LOG") != NULL;
    if (on && wc)
        fprintf(stderr, "[audio] %s %s %p: %u Hz x%u %u-bit dev=%u file=%d frames=%llu event=%d\n", wc->is_capture ? "capture" : "render",
                what, (const void *)wc, wc->sample_rate, wc->channels, wc->bits, (unsigned)wc->dev, wc->mic.pcm != NULL,
                (unsigned long long)wc->frames_written, wc->event_handle != 0);
}
static void wasapi_GetStreamLatency(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W64(c->rdx, 100000ULL); /* 10 ms */
    c->rax = 0;
}
static void wasapi_start_pump(WasapiClient *wc) {
    if (!wc->event_handle || !wc->started) return;
    wasapi_signal_event(wc->event_handle);
    if (!atomic_exchange(&wc->ev_thread_running, 1) &&
        pthread_create(&wc->ev_thread, NULL, wasapi_event_pump, wc) != 0)
        atomic_store(&wc->ev_thread_running, 0);
}
static void wasapi_SetEventHandle(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    if (wc) {
        wc->event_handle = c->rdx;
        wasapi_start_pump(wc);
    }
    c->rax = 0;
}
static void wasapi_Start(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    if (wc) {
        wc->started = 1;
        if (wc->mic.pcm) wc->mic_start_ns = audio_now_ns() - wc->frames_written * 1000000000ULL / wc->sample_rate;
        if (wc->dev) SDL_PauseAudioDevice(wc->dev, 0);
        wasapi_start_pump(wc);
    }
    wasapi_log(wc, "Start");
    c->rax = 0;
}
static void wasapi_Stop(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    if (wc) {
        wc->started = 0;
        wasapi_stop_pump(wc);
        if (wc->dev) SDL_PauseAudioDevice(wc->dev, 1);
    }
    wasapi_log(wc, "Stop");
    c->rax = 0;
}
static void wasapi_client_unref(WasapiClient *wc) {
    if (atomic_fetch_sub(&wc->refs, 1) != 1) return;
    wasapi_log(wc, "Destroy");
    wc->started = 0;
    wasapi_stop_pump(wc);
    if (wc->dev) SDL_CloseAudioDevice(wc->dev);
    free(wc->mic.pcm);
    free(wc->scratch);
    free(wc);
}
static void wasapi_AddRef(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)atomic_fetch_add(&((WasapiClient *)(uintptr_t)c->rcx)->refs, 1) + 1;
}
/* IUnknown, IAudioClient, IAudioClient2 and IAudioClient3 share one object: each vtable extends the previous. */
static int is_audio_client_iid(uint64_t iid_va, int with_unknown) {
    static const uint8_t k_iids[4][16] = {
        { 0x00,0x00,0x00,0x00, 0x00,0x00, 0x00,0x00, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 }, /* IUnknown */
        { 0x4C,0xAD,0xB9,0x1C, 0xFA,0xDB, 0x32,0x4C, 0xB1,0x78, 0xC2,0xF5,0x68,0xA7,0x03,0xB2 }, /* IAudioClient {1CB9AD4C-DBFA-4C32-B178-C2F568A703B2} */
        { 0xCD,0x78,0x67,0x72, 0x0A,0xF6, 0xDA,0x4E, 0x82,0xDE, 0xE4,0x76,0x10,0xCD,0x78,0xAA }, /* IAudioClient2 {726778CD-F60A-4EDA-82DE-E47610CD78AA} */
        { 0x07,0xEE,0xD4,0x7E, 0x67,0x8E, 0xD4,0x4C, 0x8C,0x1A, 0x2B,0x7A,0x59,0x87,0xAD,0x42 }, /* IAudioClient3 {7ED4EE07-8E67-4CD4-8C1A-2B7A5987AD42} */
    };
    if (!iid_va) return 0;
    for (int i = with_unknown ? 0 : 1; i < 4; i++)
        if (memcmp((const void *)(uintptr_t)iid_va, k_iids[i], 16) == 0) return 1;
    return 0;
}
static void wasapi_QI(CPU64 *c, void *ud) {
    (void)ud;
    if (!c->r8) { c->rax = 0x80004003ULL; return; } /* E_POINTER */
    if (!is_audio_client_iid(c->rdx, 1)) { W64(c->r8, 0); c->rax = 0x80004002ULL; return; }
    atomic_fetch_add(&((WasapiClient *)(uintptr_t)c->rcx)->refs, 1);
    W64(c->r8, c->rcx);
    c->rax = 0;
}
static void wasapi_Release(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    int prev = atomic_fetch_sub(&wc->refs, 1);
    if (prev == 1) {
        wasapi_log(wc, "Destroy");
        wc->started = 0;
        wasapi_stop_pump(wc);
        if (wc->dev) SDL_CloseAudioDevice(wc->dev);
        free(wc->mic.pcm);
        free(wc->scratch);
        free(wc);
    }
    c->rax = (uint64_t)(prev - 1);
}
static void wasapi_svc_AddRef(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = (uint64_t)atomic_fetch_add(&((WasapiRender *)(uintptr_t)c->rcx)->refs, 1) + 1;
}
static void wasapi_svc_QI(CPU64 *c, void *ud) { ac_qi(c, ud); if (c->r8) atomic_fetch_add(&((WasapiRender *)(uintptr_t)c->rcx)->refs, 1); }
static void wasapi_svc_Release(CPU64 *c, void *ud) {
    (void)ud;
    WasapiRender *svc = (WasapiRender *)(uintptr_t)c->rcx;
    int left = atomic_fetch_sub(&svc->refs, 1) - 1;
    if (left == 0) { wasapi_client_unref(svc->client); free(svc); }
    c->rax = (uint64_t)left;
}
static void wasapi_Reset(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    if (wc) {
        wc->frames_written = 0;
        wc->mic_start_ns = audio_now_ns();
        wc->play_written = 0;
        if (wc->dev) SDL_ClearQueuedAudio(wc->dev);
    }
    c->rax = 0;
}
/* IAudioClient2: no hardware offload; the stream category is only a hint to the Windows mixer. */
static void wasapi_IsOffloadCapable(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8) W32(c->r8, 0);
    c->rax = 0;
}
static void wasapi_GetBufferSizeLimits(CPU64 *c, void *ud) {
    (void)ud;
    c->rax = 0x88890003ULL; /* AUDCLNT_E_WRONG_ENDPOINT_TYPE: not an offload stream */
}
/* IAudioClient3: one shared-mode period, 10 ms, as GetDevicePeriod says. */
static void wasapi_GetSharedModeEnginePeriod(CPU64 *c, void *ud) {
    (void)ud;
    uint32_t frames = c->rdx ? R32(c->rdx + 4) / 100 : 480;
    uint64_t min = win64_arg_i(c, 4), max = win64_arg_i(c, 5);
    if (c->r8) W32(c->r8, frames);
    if (c->r9) W32(c->r9, frames);
    if (min) W32(min, frames);
    if (max) W32(max, frames);
    c->rax = 0;
}
static void wasapi_GetCurrentSharedModeEnginePeriod(CPU64 *c, void *ud) {
    wasapi_GetMixFormat(c, ud);
    if (c->r8) W32(c->r8, 480);
}
static void wasapi_InitializeSharedAudioStream(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    stream_open(wc, c->r9);
    wasapi_log(wc, "Initialize");
    c->rax = 0;
}
static void wasapi_clock_GetFrequency(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClock *clk = (WasapiClock *)(uintptr_t)c->rcx;
    if (c->rdx) W64(c->rdx, (clk && clk->client && clk->client->sample_rate) ? clk->client->sample_rate : 48000ULL);
    c->rax = 0;
}
static void wasapi_clock_GetPosition(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClock *clk = (WasapiClock *)(uintptr_t)c->rcx;
    uint64_t played = 0;
    if (clk && clk->client) {
        uint32_t pending = wasapi_render_pending(clk->client);
        played = clk->client->frames_written > pending ? clk->client->frames_written - pending : 0;
    }
    if (c->rdx) W64(c->rdx, played);
    if (c->r8)  W64(c->r8, 0ULL);
    c->rax = 0;
}
static void wasapi_GetService(CPU64 *c, void *ud) {
    (void)ud;
    WasapiClient *wc = (WasapiClient *)(uintptr_t)c->rcx;
    /* IID_IAudioRenderClient = {F294ACFC-3146-4483-A7BF-ADDCA7C260E2} */
    static const uint8_t k_render[16] = {
        0xFC,0xAC,0x94,0xF2, 0x46,0x31, 0x83,0x44, 0xA7,0xBF, 0xAD,0xDC,0xA7,0xC2,0x60,0xE2
    };
    /* IID_IAudioClock = {CD63314F-3FBA-4A1B-812C-EF96358728E7} */
    static const uint8_t k_clock[16] = {
        0x4F,0x31,0x63,0xCD, 0xBA,0x3F, 0x1B,0x4A, 0x81,0x2C, 0xEF,0x96,0x35,0x87,0x28,0xE7
    };
    if (c->rdx && memcmp((const void *)(uintptr_t)c->rdx, k_render, 16) == 0 && c->r8) {
        WasapiRender *wr = (WasapiRender *)calloc(1, sizeof(WasapiRender));
        wr->lpVtbl = g_vt_wasapi_render;
        wr->client = wc;
        atomic_init(&wr->refs, 1);
        atomic_fetch_add(&wc->refs, 1);
        W64(c->r8, (uint64_t)(uintptr_t)wr);
        c->rax = 0;
        return;
    }
    if (c->rdx && memcmp((const void *)(uintptr_t)c->rdx, k_clock, 16) == 0 && c->r8) {
        WasapiClock *clk = (WasapiClock *)calloc(1, sizeof(WasapiClock));
        clk->lpVtbl = g_vt_wasapi_clock;
        clk->client = wc;
        atomic_init(&clk->refs, 1);
        atomic_fetch_add(&wc->refs, 1);
        W64(c->r8, (uint64_t)(uintptr_t)clk);
        c->rax = 0;
        return;
    }
    /* IID_IAudioCaptureClient = {C8ADBD64-E71E-48A0-A4DE-185C395CD317} */
    static const uint8_t k_capture[16] = {
        0x64,0xBD,0xAD,0xC8, 0x1E,0xE7, 0xA0,0x48, 0xA4,0xDE, 0x18,0x5C,0x39,0x5C,0xD3,0x17
    };
    if (c->rdx && memcmp((const void *)(uintptr_t)c->rdx, k_capture, 16) == 0 && c->r8) {
        WasapiRender *wr = (WasapiRender *)calloc(1, sizeof(WasapiRender));
        wr->lpVtbl = g_vt_wasapi_capture;
        wr->client = wc;
        atomic_init(&wr->refs, 1);
        atomic_fetch_add(&wc->refs, 1);
        W64(c->r8, (uint64_t)(uintptr_t)wr);
        c->rax = 0;
        return;
    }
    if (c->r8) W64(c->r8, 0);
    c->rax = 0x80004002ULL;
}
static void wasapi_cap_GetNextPacketSize(CPU64 *c, void *ud) {
    (void)ud;
    WasapiRender *wr = (WasapiRender *)(uintptr_t)c->rcx;
    WasapiClient *wc = wr ? wr->client : NULL;
    uint32_t nf = (wc && wc->frame_bytes) ? wasapi_cap_pending(wc) / wc->frame_bytes : 0U;
    if (c->rdx) W32(c->rdx, nf);
    c->rax = 0;
}
static void wasapi_cap_GetBuffer(CPU64 *c, void *ud) {
    (void)ud;
    WasapiRender *wr = (WasapiRender *)(uintptr_t)c->rcx;
    WasapiClient *wc = wr ? wr->client : NULL;
    uint64_t ppdata = c->rdx, pnframes = c->r8, pflags = c->r9;
    uint64_t pdevpos = win64_arg_i(c, 4), pqpc = win64_arg_i(c, 5);
    if (!wc || !ppdata || !pnframes) { c->rax = 0x80070057ULL; return; }
    uint32_t avail = wc->frame_bytes ? wasapi_cap_pending(wc) / wc->frame_bytes : 0U;
    if (avail == 0) {
        W64(ppdata, 0); W32(pnframes, 0);
        if (pflags) W32(pflags, 0);
        c->rax = 0x08890001ULL; /* AUDCLNT_S_BUFFER_EMPTY */
        return;
    }
    uint32_t n = (wc->buffer_frames && avail > wc->buffer_frames) ? wc->buffer_frames : avail;
    size_t need = (size_t)n * wc->frame_bytes;
    if (need > wc->scratch_cap) {
        uint8_t *nb = (uint8_t *)realloc(wc->scratch, need);
        if (!nb) {
            if (pflags) W32(pflags, 0);
            c->rax = 0x8007000EULL; /* E_OUTOFMEMORY */
            return;
        }
        wc->scratch = nb;
        wc->scratch_cap = need;
    }
    uint32_t got = wasapi_cap_read(wc, wc->scratch, (uint32_t)need) / wc->frame_bytes;
    if (pdevpos) W64(pdevpos, wc->frames_written);
    if (pqpc) W64(pqpc, 0);
    wc->frames_written += got;
    W64(ppdata, (uint64_t)(uintptr_t)wc->scratch);
    W32(pnframes, got);
    if (pflags) W32(pflags, 0);
    c->rax = got ? 0ULL : 0x08890001ULL;
}
static void wasapi_GetBuffer(CPU64 *c, void *ud) {
    (void)ud;
    WasapiRender *wr = (WasapiRender *)(uintptr_t)c->rcx;
    WasapiClient *wc = wr ? wr->client : NULL;
    uint32_t nframes = (uint32_t)c->rdx;
    if (!wc || !c->r8) { c->rax = 0x80070057ULL; return; }
    size_t need = (size_t)nframes * wc->frame_bytes;
    if (need > wc->scratch_cap) {
        uint8_t *nb = (uint8_t *)realloc(wc->scratch, need);
        if (!nb) { c->rax = 0x8007000EULL; return; }
        wc->scratch = nb;
        wc->scratch_cap = need;
    }
    memset(wc->scratch, 0, need);
    W64(c->r8, (uint64_t)(uintptr_t)wc->scratch);
    c->rax = 0;
}
static void wasapi_ReleaseBuffer(CPU64 *c, void *ud) {
    (void)ud;
    WasapiRender *wr = (WasapiRender *)(uintptr_t)c->rcx;
    WasapiClient *wc = wr ? wr->client : NULL;
    uint32_t nframes = (uint32_t)c->rdx;
    uint32_t flags   = (uint32_t)c->r8;
    if (wc && nframes > 0) {
        wc->frames_written += nframes;
        wasapi_render_queue(wc, wc->dev ? 0 : nframes);
        size_t bytes = (size_t)nframes * wc->frame_bytes;
        if (wc->scratch && bytes <= wc->scratch_cap) {
            if (flags & 2U /* AUDCLNT_BUFFERFLAGS_SILENT */) memset(wc->scratch, 0, bytes);
            audio_dump(wc, bytes);
            if (wc->dev && SDL_GetQueuedAudioSize(wc->dev) < (uint32_t)(wc->buffer_frames * wc->frame_bytes * 4U)) {
                SDL_QueueAudio(wc->dev, wc->scratch, (Uint32)bytes);
            }
        }
    }
    c->rax = 0;
}
/* ---- winmm waveIn / waveOut: queued buffers over the same streams as WASAPI, completed in real time ---- */
#define WAVE_MAGIC 0x45564157U
enum { WHDR_DONE = 1, WHDR_PREPARED = 2, WHDR_INQUEUE = 16 };
enum { WOM_OPEN = 0x3BB, WOM_CLOSE, WOM_DONE, WIM_OPEN, WIM_CLOSE, WIM_DATA };
enum { WAVERR_STILLPLAYING = 33, WAVERR_UNPREPARED = 34 };
typedef struct { uint64_t hdr, end; } WaveBuf; /* end: stream position, in frames, at which a played buffer is done */
typedef struct {
    uint32_t        magic;
    WasapiClient    io;
    pthread_mutex_t mu;
    WaveBuf        *q;
    size_t          n, cap;
    uint64_t        written;
    uint64_t        cb, inst;
    uint32_t        cb_type;
    atomic_int      running;
    pthread_t       thread;
} WaveDev;

static WaveDev *wave_of(uint64_t h) {
    WaveDev *w = h > 0x10000ULL && h != ~0ULL ? (WaveDev *)(uintptr_t)h : NULL;
    return w && w->magic == WAVE_MAGIC ? w : NULL;
}
static void wave_notify(CPU64 *c, WaveDev *w, uint32_t msg, uint64_t hdr) {
    uint64_t h = (uint64_t)(uintptr_t)w;
    if (!w->cb) return;
    if (w->cb_type == 0x30000U) { /* CALLBACK_FUNCTION(handle, message, instance, param1, param2) */
        rt_invoke_win64(c, w->cb, h, msg, w->inst, hdr, 0, 0);
    } else if (w->cb_type == 0x50000U) { /* CALLBACK_EVENT */
        wasapi_signal_event(w->cb);
    } else { /* CALLBACK_WINDOW, CALLBACK_THREAD */
        void *ud = NULL;
        RTShimFn post = rt_find_shim(w->cb_type == 0x10000U ? "PostMessageA" : "PostThreadMessageA", &ud);
        CPU64 t;
        memset(&t, 0, sizeof(t));
        t.rcx = w->cb; t.rdx = msg; t.r8 = h; t.r9 = hdr;
        if (post) post(&t, ud);
    }
}
static uint64_t wave_pop(WaveDev *w) { /* under the lock */
    uint64_t hdr = w->q[0].hdr;
    memmove(w->q, w->q + 1, --w->n * sizeof(*w->q));
    W32(hdr + 24, (R32(hdr + 24) & ~(uint32_t)WHDR_INQUEUE) | WHDR_DONE);
    return hdr;
}
/* The next buffer that is full (capture) or has been played, 0 when there is none yet. */
static uint64_t wave_next_done(WaveDev *w) {
    WasapiClient *io = &w->io;
    uint64_t done = 0;
    pthread_mutex_lock(&w->mu);
    if (io->is_capture && io->started) {
        uint32_t avail = wasapi_cap_pending(io) / io->frame_bytes * io->frame_bytes;
        if (w->n) {
            uint64_t hdr = w->q[0].hdr;
            uint32_t len = R32(hdr + 8) / io->frame_bytes * io->frame_bytes, rec = R32(hdr + 12);
            uint32_t take = len - rec < avail ? len - rec : avail;
            if (take) {
                wasapi_cap_read(io, (uint8_t *)(uintptr_t)R64(hdr) + rec, take);
                io->frames_written += take / io->frame_bytes;
                W32(hdr + 12, rec += take);
            }
            if (rec >= len) done = wave_pop(w);
        } else if (avail > io->sample_rate / 2 * io->frame_bytes) { /* nobody is taking the sound: it is lost */
            uint8_t skip[4096];
            uint32_t k = (uint32_t)sizeof(skip) / io->frame_bytes * io->frame_bytes;
            for (; avail >= k; avail -= k) { wasapi_cap_read(io, skip, k); io->frames_written += k / io->frame_bytes; }
        }
    } else if (!io->is_capture && w->n) {
        uint32_t left = wasapi_render_pending(io);
        if (w->q[0].end + left <= w->written) done = wave_pop(w);
    }
    pthread_mutex_unlock(&w->mu);
    return done;
}
static void *wave_worker(void *arg) {
    WaveDev *w = (WaveDev *)arg;
    CPU64 cpu;
    rt_init_thread_cpu(&cpu, 1024 * 1024);
    size_t attached = win32_guest_thread_attach(&cpu);
    while (atomic_load(&w->running)) {
        uint64_t hdr;
        while (atomic_load(&w->running) && (hdr = wave_next_done(w)) != 0)
            wave_notify(&cpu, w, w->io.is_capture ? WIM_DATA : WOM_DONE, hdr);
        usleep(4000);
    }
    win32_guest_thread_detach(&cpu, attached);
    rt_destroy_thread_cpu(&cpu);
    return NULL;
}
static void wave_free(WaveDev *w) {
    w->magic = 0;
    if (w->io.dev) SDL_CloseAudioDevice(w->io.dev);
    free(w->io.scratch); free(w->io.mic.pcm); free(w->q);
    pthread_mutex_destroy(&w->mu);
    free(w);
}
/* (phwo, uDeviceID, pwfx, dwCallback, dwInstance, fdwOpen); ud: non-NULL for capture */
static void w_waveOpen(CPU64 *c, void *ud) {
    uint32_t id = (uint32_t)c->rdx, flags = (uint32_t)win64_arg_i(c, 5);
    uint64_t out = c->rcx, fmt = c->r8;
    if (id != 0 && id != 0xFFFFFFFFU) { c->rax = 2; return; } /* MMSYSERR_BADDEVICEID */
    if (!fmt) { c->rax = 11; return; }                         /* MMSYSERR_INVALPARAM */
    uint16_t tag = R16(fmt), bits = R16(fmt + 14);
    if ((tag != 1 && tag != 3 && tag != 0xFFFE) || (bits != 8 && bits != 16 && bits != 32)) { c->rax = 32; return; } /* WAVERR_BADFORMAT */
    if (flags & 1U) { c->rax = 0; return; }                    /* WAVE_FORMAT_QUERY */
    if (!out) { c->rax = 11; return; }
    WaveDev *w = (WaveDev *)calloc(1, sizeof(*w));
    if (!w) { c->rax = 7; return; }                            /* MMSYSERR_NOMEM */
    w->magic = WAVE_MAGIC;
    w->io.is_capture = ud != NULL;
    pthread_mutex_init(&w->mu, NULL);
    stream_open(&w->io, fmt);
    wasapi_log(&w->io, "waveOpen");
    if (ud && !w->io.dev && !w->io.mic.pcm && !getenv("ELF64_HEADLESS")) { wave_free(w); c->rax = 3; return; } /* MMSYSERR_NOTENABLED */
    w->cb_type = flags & 0x70000U; w->cb = w->cb_type ? c->r9 : 0; w->inst = win64_arg_i(c, 4);
    if (!ud) { w->io.started = 1; if (w->io.dev) SDL_PauseAudioDevice(w->io.dev, 0); }
    atomic_init(&w->running, 1);
    W64(out, (uint64_t)(uintptr_t)w);
    if (pthread_create(&w->thread, NULL, wave_worker, w)) { W64(out, 0); wave_free(w); c->rax = 7; return; }
    wave_notify(c, w, ud ? WIM_OPEN : WOM_OPEN, 0);
    c->rax = 0;
}
static void w_wavePrepareHeader(CPU64 *c, void *ud) {
    (void)ud;
    if (!wave_of(c->rcx)) { c->rax = 5; return; } /* MMSYSERR_INVALHANDLE */
    if (!c->rdx) { c->rax = 11; return; }
    W32(c->rdx + 24, (R32(c->rdx + 24) & ~(uint32_t)WHDR_DONE) | WHDR_PREPARED);
    c->rax = 0;
}
static void w_waveUnprepareHeader(CPU64 *c, void *ud) {
    (void)ud;
    if (!wave_of(c->rcx)) { c->rax = 5; return; }
    if (!c->rdx) { c->rax = 11; return; }
    uint32_t f = R32(c->rdx + 24);
    if (f & WHDR_INQUEUE) { c->rax = WAVERR_STILLPLAYING; return; }
    W32(c->rdx + 24, f & ~(uint32_t)WHDR_PREPARED);
    c->rax = 0;
}
/* waveOutWrite, waveInAddBuffer */
static void w_waveQueue(CPU64 *c, void *ud) {
    (void)ud;
    WaveDev *w = wave_of(c->rcx);
    uint64_t hdr = c->rdx;
    if (!w) { c->rax = 5; return; }
    if (!hdr) { c->rax = 11; return; }
    uint32_t f = R32(hdr + 24), len = R32(hdr + 8);
    if (!(f & WHDR_PREPARED)) { c->rax = WAVERR_UNPREPARED; return; }
    if (f & WHDR_INQUEUE) { c->rax = WAVERR_STILLPLAYING; return; }
    pthread_mutex_lock(&w->mu);
    if (w->n == w->cap) {
        size_t cap = w->cap ? w->cap * 2 : 16;
        WaveBuf *q = (WaveBuf *)realloc(w->q, cap * sizeof(*q));
        if (!q) { pthread_mutex_unlock(&w->mu); c->rax = 7; return; }
        w->q = q; w->cap = cap;
    }
    W32(hdr + 24, (f & ~(uint32_t)WHDR_DONE) | WHDR_INQUEUE);
    if (w->io.is_capture) W32(hdr + 12, 0);
    else {
        uint32_t frames = len / w->io.frame_bytes;
        if (w->io.dev) SDL_QueueAudio(w->io.dev, (const void *)(uintptr_t)R64(hdr), frames * w->io.frame_bytes);
        else wasapi_render_queue(&w->io, frames);
        w->written += frames;
    }
    w->q[w->n++] = (WaveBuf){ hdr, w->written };
    pthread_mutex_unlock(&w->mu);
    c->rax = 0;
}
/* waveInStart, waveOutRestart */
static void w_waveStart(CPU64 *c, void *ud) {
    (void)ud;
    WaveDev *w = wave_of(c->rcx);
    if (!w) { c->rax = 5; return; }
    pthread_mutex_lock(&w->mu);
    if (!w->io.started) {
        if (w->io.mic.pcm) w->io.mic_start_ns = audio_now_ns() - w->io.frames_written * 1000000000ULL / w->io.sample_rate;
        w->io.started = 1;
        if (w->io.dev) SDL_PauseAudioDevice(w->io.dev, 0);
    }
    pthread_mutex_unlock(&w->mu);
    wasapi_log(&w->io, "waveStart");
    c->rax = 0;
}
static void w_wavePause(CPU64 *c, void *ud) {
    (void)ud;
    WaveDev *w = wave_of(c->rcx);
    if (!w) { c->rax = 5; return; }
    pthread_mutex_lock(&w->mu);
    w->io.started = 0;
    if (w->io.dev) SDL_PauseAudioDevice(w->io.dev, 1);
    pthread_mutex_unlock(&w->mu);
    c->rax = 0;
}
/* Gives back every queued buffer (waveInStop: only the one being filled). */
static void wave_flush(CPU64 *c, WaveDev *w, bool all) {
    for (bool more = true; more;) {
        uint64_t hdr = 0;
        pthread_mutex_lock(&w->mu);
        if (w->n && (all || R32(w->q[0].hdr + 12))) hdr = wave_pop(w);
        more = all && w->n;
        pthread_mutex_unlock(&w->mu);
        if (hdr) wave_notify(c, w, w->io.is_capture ? WIM_DATA : WOM_DONE, hdr);
    }
}
static void w_waveInStop(CPU64 *c, void *ud) {
    w_wavePause(c, ud);
    if (c->rax == 0) { wave_flush(c, wave_of(c->rcx), false); c->rax = 0; }
}
static void w_waveReset(CPU64 *c, void *ud) {
    (void)ud;
    WaveDev *w = wave_of(c->rcx);
    if (!w) { c->rax = 5; return; }
    pthread_mutex_lock(&w->mu);
    if (w->io.dev) SDL_ClearQueuedAudio(w->io.dev);
    w->io.play_start_ns = w->io.play_written = w->written = 0;
    for (size_t i = 0; i < w->n; i++) w->q[i].end = 0;
    if (w->io.is_capture) { w->io.started = 0; if (w->io.dev) SDL_PauseAudioDevice(w->io.dev, 1); }
    pthread_mutex_unlock(&w->mu);
    wave_flush(c, w, true);
    c->rax = 0;
}
static void w_waveClose(CPU64 *c, void *ud) {
    (void)ud;
    WaveDev *w = wave_of(c->rcx);
    if (!w) { c->rax = 5; return; }
    pthread_mutex_lock(&w->mu);
    size_t busy = w->n;
    pthread_mutex_unlock(&w->mu);
    if (busy) { c->rax = WAVERR_STILLPLAYING; return; }
    atomic_store(&w->running, 0);
    pthread_join(w->thread, NULL);
    wasapi_log(&w->io, "waveClose");
    wave_notify(c, w, w->io.is_capture ? WIM_CLOSE : WOM_CLOSE, 0);
    wave_free(w);
    c->rax = 0;
}
static void w_waveGetPosition(CPU64 *c, void *ud) {
    (void)ud;
    WaveDev *w = wave_of(c->rcx);
    if (!w) { c->rax = 5; return; }
    if (!c->rdx) { c->rax = 11; return; }
    pthread_mutex_lock(&w->mu);
    uint64_t pos = w->io.is_capture ? w->io.frames_written : w->written - wasapi_render_pending(&w->io);
    pthread_mutex_unlock(&w->mu);
    uint32_t type = R32(c->rdx); /* MMTIME: TIME_MS 1, TIME_SAMPLES 2, TIME_BYTES 4 */
    if (type == 1U) pos = pos * 1000ULL / w->io.sample_rate;
    else if (type != 2U) { pos *= w->io.frame_bytes; W32(c->rdx, 4U); }
    W32(c->rdx + 4, (uint32_t)pos);
    c->rax = 0;
}
static void w_waveGetNumDevs(CPU64 *c, void *ud) { (void)ud; c->rax = 1; }
/* ud: bit 0 wide characters, bit 1 capture */
static void w_waveGetDevCaps(CPU64 *c, void *ud) {
    uint32_t id = (uint32_t)c->rcx, cb = (uint32_t)c->r8;
    bool wide = (uintptr_t)ud & 1U, cap = (uintptr_t)ud & 2U;
    if (id != 0 && id != 0xFFFFFFFFU && !wave_of(c->rcx)) { c->rax = 2; return; }
    if (!c->rdx) { c->rax = 11; return; }
    const char *nm = cap ? "Microphone (" AUDIO_IFACE_NAME ")" : "Speakers (" AUDIO_IFACE_NAME ")";
    uint8_t b[84];
    uint64_t a = (uint64_t)(uintptr_t)b;
    memset(b, 0, sizeof(b));
    W16(a, 1); W16(a + 2, cap ? 65 : 100); W32(a + 4, 0x0A00U);
    for (int i = 0; i < 31 && nm[i]; i++) { /* szPname[MAXPNAMELEN] cuts long names, as on Windows */
        if (wide) W16(a + 8 + (uint64_t)i * 2, (uint8_t)nm[i]);
        else b[8 + i] = (uint8_t)nm[i];
    }
    uint64_t t = a + 8 + (wide ? 64 : 32);
    W32(t, 0x000FFFFFU); W16(t + 4, 2);
    if (!cap) W32(t + 8, 0x2CU); /* WAVECAPS_VOLUME | LRVOLUME | SAMPLEACCURATE */
    uint32_t full = (wide ? 80U : 48U) + (cap ? 0U : 4U);
    memcpy((void *)(uintptr_t)c->rdx, b, cb < full ? cb : full);
    c->rax = 0;
}
static void w_waveMessage(CPU64 *c, void *ud) { /* (device, message, param1, param2); ud: capture */
    const char *id = ud ? "default_capture" : "default";
    uint32_t bytes = (uint32_t)(strlen(id) + 1) * 2U;
    switch ((uint32_t)c->rdx) {
    case 0x2015U: case 0x2017U: /* DRVM_MAPPER_PREFERRED_GET, DRVM_MAPPER_CONSOLEVOICECOM_GET */
        if (c->r8) W32(c->r8, 0);
        if (c->r9) W32(c->r9, 0);
        c->rax = 0;
        return;
    case 0x811U: /* DRV_QUERYFUNCTIONINSTANCEIDSIZE: the matching IMMDevice id */
        if (c->r8) W32(c->r8, bytes);
        c->rax = 0;
        return;
    case 0x812U: /* DRV_QUERYFUNCTIONINSTANCEID */
        if (!c->r8 || (uint32_t)c->r9 < bytes) { c->rax = 11; return; }
        for (uint32_t i = 0; i < bytes / 2U; i++) W16(c->r8 + i * 2U, (uint8_t)id[i]);
        c->rax = 0;
        return;
    default:
        c->rax = 8; /* MMSYSERR_NOTSUPPORTED */
    }
}

static void mmd_Activate(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t iid_va = c->rdx;
    uint64_t ppv = win64_arg_i(c, 4);
    if (ppv && is_audio_client_iid(iid_va, 0)) {
        WasapiClient *wc = (WasapiClient *)calloc(1, sizeof(WasapiClient));
        wc->lpVtbl = g_vt_wasapi_client;
        atomic_init(&wc->refs, 1);
        wc->is_capture = (c->rcx == (uint64_t)(uintptr_t)&g_mm_cap_dev_obj) ? 1 : 0;
        W64(ppv, (uint64_t)(uintptr_t)wc);
        c->rax = 0;
        return;
    }
    if (ppv) W64(ppv, 0);
    c->rax = 0x80004002ULL; /* E_NOINTERFACE */
}
static void mmd_OpenPropertyStore(CPU64 *c, void *ud) {
    (void)ud;
    AudioComObj *ps = (c->rcx == (uint64_t)(uintptr_t)&g_mm_cap_dev_obj) ? &g_cap_prop_store_obj : &g_prop_store_obj;
    if (c->r8) W64(c->r8, (uint64_t)(uintptr_t)ps);
    c->rax = 0;
}
static void mmd_GetId(CPU64 *c, void *ud) {
    (void)ud;
    const char *id = (c->rcx == (uint64_t)(uintptr_t)&g_mm_cap_dev_obj) ? "default_capture" : "default";
    if (c->rdx) W64(c->rdx, alloc_utf16_ascii(id));
    c->rax = 0;
}
static void mmd_GetState(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 1); /* DEVICE_STATE_ACTIVE */
    c->rax = 0;
}
static void ps_GetCount(CPU64 *c, void *ud) { (void)ud; if (c->rdx) W32(c->rdx, 1); c->rax = 0; }
static void ps_GetValue(CPU64 *c, void *ud) {
    (void)ud;
    if (c->r8) {
        memset((void *)(uintptr_t)c->r8, 0, 24);
        uint32_t fmt0 = c->rdx ? R32(c->rdx) : 0U;
        /* PKEY_AudioEngine_DeviceFormat = {F19F064D-082C-4E27-BC73-6882A1BB8E4C}, pid=0 */
        if (fmt0 == 0xF19F064DU) {
            uint8_t *wfx = (uint8_t *)calloc(1, 40);
            /* WAVEFORMATEXTENSIBLE: 48000 Hz stereo float32 */
            W16((uint64_t)(uintptr_t)(wfx + 0), 0xFFFE);
            W16((uint64_t)(uintptr_t)(wfx + 2), 2);
            W32((uint64_t)(uintptr_t)(wfx + 4), 48000);
            W32((uint64_t)(uintptr_t)(wfx + 8), 48000 * 8);
            W16((uint64_t)(uintptr_t)(wfx + 12), 8);
            W16((uint64_t)(uintptr_t)(wfx + 14), 32);
            W16((uint64_t)(uintptr_t)(wfx + 16), 22);
            W16((uint64_t)(uintptr_t)(wfx + 18), 32);
            W32((uint64_t)(uintptr_t)(wfx + 20), 3); /* SPEAKER_FRONT_LEFT | RIGHT */
            static const uint8_t k_ieee[16] = {
                0x03,0x00,0x00,0x00, 0x00,0x00, 0x10,0x00, 0x80,0x00, 0x00,0xAA,0x00,0x38,0x9B,0x71
            };
            memcpy(wfx + 24, k_ieee, 16);
            W16(c->r8 + 0, 65 /* VT_BLOB */);
            W32(c->r8 + 8, 40);
            W64(c->r8 + 16, (uint64_t)(uintptr_t)wfx);
        } else {
            /* Callers compare names obtained in two ways: PKEY_Device_FriendlyName, or
             * "PKEY_Device_DeviceDesc (PKEY_DeviceInterface_FriendlyName)". Both must give the same text. */
            int cap = c->rcx == (uint64_t)(uintptr_t)&g_cap_prop_store_obj;
            uint32_t pid = c->rdx ? R32(c->rdx + 16) : 0U;
            const char *nm = NULL;
            if (fmt0 == 0xA45C254EU && pid == 14U) nm = cap ? "Microphone (" AUDIO_IFACE_NAME ")" : "Speakers (" AUDIO_IFACE_NAME ")";
            else if (fmt0 == 0xA45C254EU && pid == 2U) nm = cap ? "Microphone" : "Speakers";
            else if (fmt0 == 0x026E516EU && pid == 2U) nm = AUDIO_IFACE_NAME;
            else if (fmt0 == 0x1DA5D803U && pid == 4U) /* PKEY_AudioEndpoint_GUID */
                nm = cap ? "{6D696372-6F70-686F-6E65-000000000001}" : "{73706561-6B65-7273-0000-000000000001}";
            if (nm) {
                W16(c->r8 + 0, 31 /* VT_LPWSTR */);
                W64(c->r8 + 8, alloc_utf16_ascii(nm));
            } else if (fmt0 == 0x1DA5D803U && pid == 0U) { /* PKEY_AudioEndpoint_FormFactor: Microphone, Speakers */
                W16(c->r8 + 0, 19 /* VT_UI4 */);
                W32(c->r8 + 8, cap ? 4U : 1U);
            } /* anything else: VT_EMPTY, the property is absent */
        }
    }
    c->rax = 0;
}

static void xa2_fire_buf_end(CPU64 *c, XA2SourceVoice *v, uint64_t ctx_va) {
    if (!v || !v->cb_va) return;
    uint64_t vt = R64(v->cb_va);
    if (!vt) return;
    uint64_t fn = R64(vt + 0x20); /* IXAudio2VoiceCallback::OnBufferEnd */
    if (fn > 0x10000ULL) rt_invoke_win64(c, fn, v->cb_va, ctx_va, 0, 0, 0, 0);
}

static _Thread_local XA2SourceVoice *g_tls_draining_voice = NULL;
static void xa2_drain_voice_claimed(CPU64 *c, XA2SourceVoice *v, int force_all) {
    g_tls_draining_voice = v;
    int more;
    do {
        uint64_t done_ctx[32];
        int n_done = 0;
        more = 0;
        pthread_mutex_lock(&g_xa2_mu);
        if (v->pend_count > 0 && v->pend) {
            uint32_t queued = v->dev ? SDL_GetQueuedAudioSize(v->dev) : 0;
            uint64_t played = (v->total_submitted > queued) ? (v->total_submitted - queued) : 0;
            int limit = (!force_all && !v->dev) ? 1 : 32;
            while (v->pend_count > 0 && n_done < limit) {
                XA2PendingBuf top = v->pend[v->pend_head];
                /* Keep ~93ms (16 KiB) pre-buffered in CoreAudio to prevent underrun crackle. */
                if (!force_all && v->dev && top.end_byte > played + 16384ULL) break;
                v->pend_head = (v->pend_head + 1) % v->pend_cap;
                v->pend_count--;
                done_ctx[n_done++] = top.ctx_va;
            }
            if (force_all && v->pend_count > 0) more = 1;
            else if (n_done == 32 && v->pend_count > 0 && v->dev && v->pend[v->pend_head].end_byte <= played + 16384ULL) more = 1;
        }
        pthread_mutex_unlock(&g_xa2_mu);
        for (int i = 0; i < n_done; i++) xa2_fire_buf_end(c, v, done_ctx[i]);
    } while (more && !__atomic_load_n(&v->destroyed, __ATOMIC_ACQUIRE));
    g_tls_draining_voice = NULL;
    int destroyed = __atomic_load_n(&v->destroyed, __ATOMIC_ACQUIRE);
    __atomic_store_n(&v->draining, 0, __ATOMIC_RELEASE);
    if (destroyed) { free(v->pend); free(v); }
}

static void xa2_drain_voice(CPU64 *c, XA2SourceVoice *v, int force_all) {
    if (!v) return;
    if (__atomic_exchange_n(&v->draining, 1, __ATOMIC_ACQ_REL)) return;
    xa2_drain_voice_claimed(c, v, force_all);
}

void win32_poll_audio_callbacks(CPU64 *c) {
    for (int i = 0; i < XA2_MAX_VOICES; i++) {
        pthread_mutex_lock(&g_xa2_mu);
        XA2SourceVoice *v = g_xa2_voices[i];
        int claimed = (v && !__atomic_exchange_n(&v->draining, 1, __ATOMIC_ACQ_REL));
        pthread_mutex_unlock(&g_xa2_mu);
        if (claimed) xa2_drain_voice_claimed(c, v, 0);
    }
}

static void xa2_CreateSubmixVoice(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pp = c->rdx;
    uint32_t ch = (uint32_t)c->r8;
    uint32_t hz = (uint32_t)c->r9;
    XA2MasterVoice *sv = (XA2MasterVoice *)calloc(1, sizeof(XA2MasterVoice));
    sv->lpVtbl = g_vt_xa2_master;
    sv->channels = ch ? ch : 2;
    sv->sample_rate = hz ? hz : 48000;
    if (pp) W64(pp, (uint64_t)(uintptr_t)sv);
    c->rax = 0;
}

static void xa2_CreateMasteringVoice(CPU64 *c, void *ud) {
    int is_27 = (ud != NULL);
    uint64_t pp = c->rdx;
    uint32_t ch = (uint32_t)c->r8;
    uint32_t hz = (uint32_t)c->r9;
    XA2MasterVoice *mv = (XA2MasterVoice *)calloc(1, sizeof(XA2MasterVoice));
    mv->lpVtbl = is_27 ? g_vt_xa2_27_master : g_vt_xa2_master;
    mv->channels = ch ? ch : 2;
    mv->sample_rate = hz ? hz : 44100;
    if (pp) W64(pp, (uint64_t)(uintptr_t)mv);
    c->rax = 0;
}
static void xa27_GetDeviceCount(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 1);
    c->rax = 0;
}
static void xa27_GetDeviceDetails(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t out = c->r8;
    if (!out) { c->rax = 0x80070057ULL; return; }
    memset((void *)(uintptr_t)out, 0, 0x430);
    const char *id = "default";
    const char *nm = "Speakers (" AUDIO_IFACE_NAME ")";
    for (int i = 0; id[i]; i++) W16(out + (uint64_t)i * 2ULL, (uint8_t)id[i]);
    for (int i = 0; nm[i]; i++) W16(out + 0x200ULL + (uint64_t)i * 2ULL, (uint8_t)nm[i]);
    W32(out + 0x400, 0x0FU);   /* GlobalDefaultDevice */
    W16(out + 0x404, 1);       /* WAVE_FORMAT_PCM */
    W16(out + 0x406, 2);       /* nChannels = 2 */
    W32(out + 0x408, 44100);   /* nSamplesPerSec */
    W32(out + 0x40C, 176400);  /* nAvgBytesPerSec */
    W16(out + 0x410, 4);       /* nBlockAlign */
    W16(out + 0x412, 16);      /* wBitsPerSample */
    c->rax = 0;
}
static void xa27m_GetVoiceDetails(CPU64 *c, void *ud) {
    (void)ud;
    XA2MasterVoice *mv = (XA2MasterVoice *)(uintptr_t)c->rcx;
    if (c->rdx && mv) {
        W32(c->rdx + 0, 0);
        W32(c->rdx + 4, mv->channels);
        W32(c->rdx + 8, mv->sample_rate);
    }
}
static void xa2_CreateSourceVoice(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t pp = c->rdx;
    uint64_t wfx = c->r8;
    uint64_t cb_va = win64_arg_i(c, 5);
    XA2SourceVoice *sv = (XA2SourceVoice *)calloc(1, sizeof(XA2SourceVoice));
    sv->lpVtbl = g_vt_xa2_source;
    sv->volume = 1.0f;
    sv->freq_ratio = 1.0f;
    sv->cb_va = cb_va;
    uint16_t tag = wfx ? R16(wfx + 0) : 1;
    uint16_t ch  = wfx ? R16(wfx + 2) : 2;
    uint32_t hz  = wfx ? R32(wfx + 4) : 44100;
    uint16_t bits = wfx ? R16(wfx + 14) : 16;
    int is_flt = (tag == 3) || (tag == 0xFFFE && bits == 32 && wfx && R32(wfx + 24) == 3);
    sv->channels = (ch >= 1 && ch <= 8) ? ch : 2;
    sv->sample_rate = (hz >= 8000 && hz <= 192000) ? hz : 44100;
    sv->bits = (bits == 8 || bits == 16 || bits == 32) ? bits : 16;
    sv->is_float = is_flt;
    if (!getenv("ELF64_HEADLESS")) {
        if (!SDL_WasInit(SDL_INIT_AUDIO)) SDL_InitSubSystem(SDL_INIT_AUDIO);
        SDL_AudioSpec want;
        SDL_zero(want);
        want.freq = (int)sv->sample_rate;
        want.channels = (Uint8)sv->channels;
        want.format = is_flt ? AUDIO_F32LSB : ((sv->bits == 8) ? AUDIO_U8 : ((sv->bits == 32) ? AUDIO_S32LSB : AUDIO_S16LSB));
        want.samples = 512;
        sv->dev = SDL_OpenAudioDevice(NULL, 0, &want, NULL, 0);
        if (getenv("ELF64_IO_LOG"))
            fprintf(stderr, "[audio] XAudio2 CreateSourceVoice %uHz %uch %ubit flt=%d dev=%u cb=0x%llx\n",
                    sv->sample_rate, sv->channels, sv->bits, is_flt, (unsigned)sv->dev, (unsigned long long)cb_va);
    }
    pthread_mutex_lock(&g_xa2_mu);
    int slot = -1;
    for (int i = 0; i < XA2_MAX_VOICES; i++) {
        if (!g_xa2_voices[i]) { g_xa2_voices[i] = sv; slot = i; break; }
    }
    pthread_mutex_unlock(&g_xa2_mu);
    if (slot < 0 && getenv("ELF64_IO_LOG"))
        fprintf(stderr, "[audio] XAudio2 voice table full (%d): callbacks won't be polled\n", XA2_MAX_VOICES);
    if (pp) W64(pp, (uint64_t)(uintptr_t)sv);
    c->rax = 0;
}
static void xa2_GetPerfData(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) memset((void *)(uintptr_t)c->rdx, 0, 64);
}
static void xa2m_GetVoiceDetails(CPU64 *c, void *ud) {
    (void)ud;
    XA2MasterVoice *mv = (XA2MasterVoice *)(uintptr_t)c->rcx;
    if (c->rdx && mv) {
        W32(c->rdx + 0, 0); W32(c->rdx + 4, 0);
        W32(c->rdx + 8, mv->channels); W32(c->rdx + 12, mv->sample_rate);
    }
}
static void xa2m_GetChannelMask(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) W32(c->rdx, 3 /* SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT */);
    c->rax = 0;
}
static void xa2s_GetVoiceDetails(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (c->rdx && sv) {
        W32(c->rdx + 0, 0); W32(c->rdx + 4, 0);
        W32(c->rdx + 8, sv->channels); W32(c->rdx + 12, sv->sample_rate);
    }
}
static void xa2s_SetVolume(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (sv) { float v; memcpy(&v, &c->xmm[1], 4); sv->volume = v; }
    c->rax = 0;
}
static void xa2s_GetVolume(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (c->rdx && sv) { uint32_t u; memcpy(&u, &sv->volume, 4); W32(c->rdx, u); }
}
static void xa2m_SetVolume(CPU64 *c, void *ud) {
    (void)ud;
    float v; memcpy(&v, &c->xmm[1], 4);
    if (v >= 0.0f && v <= 4.0f) g_xa2_master_vol = v;
    c->rax = 0;
}
static void xa2m_GetVolume(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rdx) { uint32_t u; memcpy(&u, &g_xa2_master_vol, 4); W32(c->rdx, u); }
}
static void xa2s_SetFreqRatio(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (sv) { float r; memcpy(&r, &c->xmm[1], 4); if (r > 0.0f) sv->freq_ratio = r; }
    c->rax = 0;
}
static void xa2s_DestroyVoice(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (!sv) return;
    pthread_mutex_lock(&g_xa2_mu);
    for (int i = 0; i < XA2_MAX_VOICES; i++) {
        if (g_xa2_voices[i] == sv) g_xa2_voices[i] = NULL;
    }
    SDL_AudioDeviceID dev = sv->dev;
    sv->dev = 0;
    pthread_mutex_unlock(&g_xa2_mu);
    if (dev) SDL_CloseAudioDevice(dev);
    if (g_tls_draining_voice == sv) {
        __atomic_store_n(&sv->destroyed, 1, __ATOMIC_RELEASE);
        return;
    }
    while (__atomic_load_n(&sv->draining, __ATOMIC_ACQUIRE)) sched_yield();
    free(sv->pend);
    free(sv);
}
static void xa2s_Start(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (sv && sv->dev) SDL_PauseAudioDevice(sv->dev, 0);
    c->rax = 0;
}
static void xa2s_Stop(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (sv && sv->dev) SDL_PauseAudioDevice(sv->dev, 1);
    c->rax = 0;
}
static void xa2_queue_pcm(XA2SourceVoice *sv, uint64_t data, uint32_t bytes) {
    if (!sv->is_float && sv->bits == 16 && sv->volume >= 0.0f && sv->volume < 0.999f) {
        int16_t tmp[2048];
        uint32_t n = bytes / 2;
        const int16_t *src = (const int16_t *)(uintptr_t)data;
        uint32_t pos = 0;
        while (pos < n) {
            uint32_t chunk = (n - pos > 2048) ? 2048 : (n - pos);
            for (uint32_t i = 0; i < chunk; i++) tmp[i] = (int16_t)(src[pos + i] * sv->volume);
            SDL_QueueAudio(sv->dev, tmp, chunk * 2);
            pos += chunk;
        }
    } else {
        SDL_QueueAudio(sv->dev, (const void *)(uintptr_t)data, bytes);
    }
    sv->total_submitted += bytes;
}
static void xa2s_SubmitSourceBuffer(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    uint64_t buf_va = c->rdx;
    if (sv && buf_va) {
        uint32_t bytes       = R32(buf_va + 4);
        uint64_t data        = R64(buf_va + 8);
        uint32_t loop_begin  = R32(buf_va + 24);
        uint32_t loop_length = R32(buf_va + 28);
        uint32_t loop_count  = R32(buf_va + 32);
        /* xaudio2.h uses #pragma pack(push, 1), so pContext sits at +36 (0x24). */
        uint64_t ctx_va = R64(buf_va + 36);
        uint32_t bpf = (sv->channels ? sv->channels : 2) * ((sv->bits ? sv->bits : 16) / 8);
        uint64_t queued_bytes = 0;
        pthread_mutex_lock(&g_xa2_mu);
        if (sv->dev && data && bytes > 0) {
            xa2_queue_pcm(sv, data, bytes);
            queued_bytes += bytes;
            /* shortcut: XAUDIO2_LOOP_INFINITE (255) needs an audio pull callback, not SDL_QueueAudio */
            if (loop_count > 0 && loop_count < 255 && bpf > 0) {
                uint64_t loff = (uint64_t)loop_begin * bpf;
                uint64_t llen = loop_length ? (uint64_t)loop_length * bpf : (loff < bytes ? bytes - loff : 0);
                if (loff < bytes && llen > 0 && llen <= bytes - loff) {
                    for (uint32_t lp = 0; lp < loop_count && queued_bytes + llen <= (64ULL << 20); lp++) {
                        xa2_queue_pcm(sv, data + loff, (uint32_t)llen);
                        queued_bytes += llen;
                    }
                }
            }
        } else {
            queued_bytes = bytes;
        }
        if (bpf) sv->samples_played += queued_bytes / bpf;
        if (sv->pend_count == sv->pend_cap) {
            int ncap = sv->pend_cap ? sv->pend_cap * 2 : 32;
            XA2PendingBuf *np = (XA2PendingBuf *)malloc((size_t)ncap * sizeof(*np));
            if (np) {
                for (int i = 0; i < sv->pend_count; i++) np[i] = sv->pend[(sv->pend_head + i) % sv->pend_cap];
                free(sv->pend);
                sv->pend = np;
                sv->pend_head = 0;
                sv->pend_tail = sv->pend_count;
                sv->pend_cap = ncap;
            }
        }
        if (sv->pend_count < sv->pend_cap) {
            sv->pend[sv->pend_tail] = (XA2PendingBuf){ sv->total_submitted, ctx_va };
            sv->pend_tail = (sv->pend_tail + 1) % sv->pend_cap;
            sv->pend_count++;
        }
        pthread_mutex_unlock(&g_xa2_mu);
    }
    c->rax = 0;
}
static void xa2s_FlushSourceBuffers(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (sv) {
        if (sv->dev) SDL_ClearQueuedAudio(sv->dev);
        xa2_drain_voice(c, sv, 1);
    }
    c->rax = 0;
}
static void xa2s_GetState(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    if (sv) xa2_drain_voice(c, sv, 0);
    if (c->rdx && sv) {
        /* xaudio2.h uses #pragma pack(push, 1), so SamplesPlayed sits at +12. */
        W64(c->rdx + 0, 0);
        W32(c->rdx + 8, (uint32_t)sv->pend_count);
        W64(c->rdx + 12, sv->samples_played);
    }
}
static void xa2s_GetFreqRatio(CPU64 *c, void *ud) {
    (void)ud;
    XA2SourceVoice *sv = (XA2SourceVoice *)(uintptr_t)c->rcx;
    float r = (sv && sv->freq_ratio > 0.0f) ? sv->freq_ratio : 1.0f;
    if (c->rdx) { uint32_t u; memcpy(&u, &r, 4); W32(c->rdx, u); }
}

static void init_audio_vtables_impl(void) {
    uint64_t t_qi   = rt_alloc_dynamic_thunk("Audio::QI", ac_qi, NULL);
    uint64_t t_add  = rt_alloc_dynamic_thunk("Audio::AddRef", ac_add, NULL);
    uint64_t t_rel  = rt_alloc_dynamic_thunk("Audio::Release", ac_rel, NULL);
    uint64_t t_ok   = rt_alloc_dynamic_thunk("Audio::OK", ac_ok, NULL);
    uint64_t t_void = rt_alloc_dynamic_thunk("Audio::Void", ac_void, NULL);
    for (int i = 0; i < 8; i++)  { g_vt_mm_enum[i] = t_ok; g_vt_mm_coll[i] = t_ok; g_vt_mm_dev[i] = t_ok; g_vt_prop_store[i] = t_ok; g_vt_wasapi_render[i] = t_ok; g_vt_wasapi_capture[i] = t_ok; g_vt_wasapi_clock[i] = t_ok; }
    for (int i = 0; i < 16; i++) { g_vt_xa2[i] = t_ok; g_vt_xa2_27[i] = t_ok; }
    for (int i = 0; i < 24; i++) { g_vt_xa2_master[i] = t_ok; g_vt_xa2_27_master[i] = t_ok; }
    for (int i = 0; i < 32; i++) g_vt_xa2_source[i] = t_ok;
    #define IUNK(vt) do { (vt)[0]=t_qi; (vt)[1]=t_add; (vt)[2]=t_rel; } while(0)
    IUNK(g_vt_mm_enum); IUNK(g_vt_mm_coll); IUNK(g_vt_mm_dev); IUNK(g_vt_prop_store);
    IUNK(g_vt_wasapi_client); IUNK(g_vt_wasapi_render); IUNK(g_vt_wasapi_capture); IUNK(g_vt_wasapi_clock);
    IUNK(g_vt_xa2); IUNK(g_vt_xa2_27);
    #undef IUNK
    g_vt_wasapi_client[15] = rt_alloc_dynamic_thunk("IAudioClient2::IsOffloadCapable", wasapi_IsOffloadCapable, NULL);
    g_vt_wasapi_client[16] = rt_alloc_dynamic_thunk("IAudioClient2::SetClientProperties", ac_ok, NULL);
    g_vt_wasapi_client[17] = rt_alloc_dynamic_thunk("IAudioClient2::GetBufferSizeLimits", wasapi_GetBufferSizeLimits, NULL);
    g_vt_wasapi_client[18] = rt_alloc_dynamic_thunk("IAudioClient3::GetSharedModeEnginePeriod", wasapi_GetSharedModeEnginePeriod, NULL);
    g_vt_wasapi_client[19] = rt_alloc_dynamic_thunk("IAudioClient3::GetCurrentSharedModeEnginePeriod", wasapi_GetCurrentSharedModeEnginePeriod, NULL);
    g_vt_wasapi_client[20] = rt_alloc_dynamic_thunk("IAudioClient3::InitializeSharedAudioStream", wasapi_InitializeSharedAudioStream, NULL);
    g_vt_wasapi_client[0] = rt_alloc_dynamic_thunk("IAudioClient::QueryInterface", wasapi_QI, NULL);
    g_vt_wasapi_render[0] = g_vt_wasapi_capture[0] = g_vt_wasapi_clock[0] = rt_alloc_dynamic_thunk("IAudioService::QueryInterface", wasapi_svc_QI, NULL);
    g_vt_wasapi_client[1] = rt_alloc_dynamic_thunk("IAudioClient::AddRef", wasapi_AddRef, NULL);
    g_vt_wasapi_client[2] = rt_alloc_dynamic_thunk("IAudioClient::Release", wasapi_Release, NULL);
    g_vt_wasapi_render[1] = g_vt_wasapi_capture[1] = g_vt_wasapi_clock[1] = rt_alloc_dynamic_thunk("IAudioService::AddRef", wasapi_svc_AddRef, NULL);
    g_vt_wasapi_render[2] = g_vt_wasapi_capture[2] = g_vt_wasapi_clock[2] = rt_alloc_dynamic_thunk("IAudioService::Release", wasapi_svc_Release, NULL);
    g_vt_wasapi_client[3]  = rt_alloc_dynamic_thunk("IAudioClient::Initialize", wasapi_Initialize, NULL);
    g_vt_wasapi_client[4]  = rt_alloc_dynamic_thunk("IAudioClient::GetBufferSize", wasapi_GetBufferSize, NULL);
    g_vt_wasapi_client[5]  = rt_alloc_dynamic_thunk("IAudioClient::GetStreamLatency", wasapi_GetStreamLatency, NULL);
    g_vt_wasapi_client[6]  = rt_alloc_dynamic_thunk("IAudioClient::GetCurrentPadding", wasapi_GetCurrentPadding, NULL);
    g_vt_wasapi_client[7]  = rt_alloc_dynamic_thunk("IAudioClient::IsFormatSupported", wasapi_IsFormatSupported, NULL);
    g_vt_wasapi_client[8]  = rt_alloc_dynamic_thunk("IAudioClient::GetMixFormat", wasapi_GetMixFormat, NULL);
    g_vt_wasapi_client[9]  = rt_alloc_dynamic_thunk("IAudioClient::GetDevicePeriod", wasapi_GetDevicePeriod, NULL);
    g_vt_wasapi_client[10] = rt_alloc_dynamic_thunk("IAudioClient::Start", wasapi_Start, NULL);
    g_vt_wasapi_client[11] = rt_alloc_dynamic_thunk("IAudioClient::Stop", wasapi_Stop, NULL);
    g_vt_wasapi_client[12] = rt_alloc_dynamic_thunk("IAudioClient::Reset", wasapi_Reset, NULL);
    g_vt_wasapi_client[13] = rt_alloc_dynamic_thunk("IAudioClient::SetEventHandle", wasapi_SetEventHandle, NULL);
    g_vt_wasapi_client[14] = rt_alloc_dynamic_thunk("IAudioClient::GetService", wasapi_GetService, NULL);
    g_vt_wasapi_render[3]  = rt_alloc_dynamic_thunk("IAudioRenderClient::GetBuffer", wasapi_GetBuffer, NULL);
    g_vt_wasapi_render[4]  = rt_alloc_dynamic_thunk("IAudioRenderClient::ReleaseBuffer", wasapi_ReleaseBuffer, NULL);
    g_vt_wasapi_capture[3] = rt_alloc_dynamic_thunk("IAudioCaptureClient::GetBuffer", wasapi_cap_GetBuffer, NULL);
    g_vt_wasapi_capture[4] = t_ok;
    g_vt_wasapi_capture[5] = rt_alloc_dynamic_thunk("IAudioCaptureClient::GetNextPacketSize", wasapi_cap_GetNextPacketSize, NULL);
    g_vt_wasapi_clock[3]   = rt_alloc_dynamic_thunk("IAudioClock::GetFrequency", wasapi_clock_GetFrequency, NULL);
    g_vt_wasapi_clock[4]   = rt_alloc_dynamic_thunk("IAudioClock::GetPosition", wasapi_clock_GetPosition, NULL);
    g_vt_mm_enum[3] = rt_alloc_dynamic_thunk("IMMDeviceEnumerator::EnumAudioEndpoints", mme_EnumAudioEndpoints, NULL);
    g_vt_mm_enum[4] = rt_alloc_dynamic_thunk("IMMDeviceEnumerator::GetDefaultAudioEndpoint", mme_GetDefaultAudioEndpoint, NULL);
    g_vt_mm_enum[5] = rt_alloc_dynamic_thunk("IMMDeviceEnumerator::GetDevice", mme_GetDevice, NULL);
    g_vt_mm_coll[3] = rt_alloc_dynamic_thunk("IMMDeviceCollection::GetCount", mmc_GetCount, NULL);
    g_vt_mm_coll[4] = rt_alloc_dynamic_thunk("IMMDeviceCollection::Item", mmc_Item, NULL);
    g_vt_mm_dev[0]  = rt_alloc_dynamic_thunk("IMMDevice::QueryInterface", mmd_QI, NULL);
    g_vt_mm_endpoint[0] = t_qi; g_vt_mm_endpoint[1] = t_add; g_vt_mm_endpoint[2] = t_rel;
    g_vt_mm_endpoint[3] = rt_alloc_dynamic_thunk("IMMEndpoint::GetDataFlow", mmep_GetDataFlow, NULL);
    g_vt_mm_dev[3]  = rt_alloc_dynamic_thunk("IMMDevice::Activate", mmd_Activate, NULL);
    g_vt_mm_dev[4]  = rt_alloc_dynamic_thunk("IMMDevice::OpenPropertyStore", mmd_OpenPropertyStore, NULL);
    g_vt_mm_dev[5]  = rt_alloc_dynamic_thunk("IMMDevice::GetId", mmd_GetId, NULL);
    g_vt_mm_dev[6]  = rt_alloc_dynamic_thunk("IMMDevice::GetState", mmd_GetState, NULL);
    g_vt_prop_store[3] = rt_alloc_dynamic_thunk("IPropertyStore::GetCount", ps_GetCount, NULL);
    g_vt_prop_store[5] = rt_alloc_dynamic_thunk("IPropertyStore::GetValue", ps_GetValue, NULL);
    g_mm_enum_obj.lpVtbl = g_vt_mm_enum; g_mm_coll_obj.lpVtbl = g_vt_mm_coll;
    g_mm_dev_obj.lpVtbl  = g_vt_mm_dev;  g_prop_store_obj.lpVtbl = g_vt_prop_store;
    g_mm_cap_coll_obj.lpVtbl = g_mm_all_coll_obj.lpVtbl = g_vt_mm_coll;
    g_mm_endpoint_obj.lpVtbl = g_mm_cap_endpoint_obj.lpVtbl = g_vt_mm_endpoint;
    g_mm_cap_dev_obj.lpVtbl = g_vt_mm_dev;
    g_cap_prop_store_obj.lpVtbl = g_vt_prop_store;

    g_vt_xa2[4]  = t_ok;
    g_vt_xa2[5]  = rt_alloc_dynamic_thunk("IXAudio2::CreateSourceVoice", xa2_CreateSourceVoice, NULL);
    g_vt_xa2[6]  = rt_alloc_dynamic_thunk("IXAudio2::CreateSubmixVoice", xa2_CreateSubmixVoice, NULL);
    g_vt_xa2[7]  = rt_alloc_dynamic_thunk("IXAudio2::CreateMasteringVoice", xa2_CreateMasteringVoice, NULL);
    g_vt_xa2[9]  = t_ok;
    g_vt_xa2[11] = rt_alloc_dynamic_thunk("IXAudio2::GetPerformanceData", xa2_GetPerfData, NULL);
    g_vt_xa2[12] = t_void;

    g_vt_xa2_27[3]  = rt_alloc_dynamic_thunk("IXAudio2_27::GetDeviceCount", xa27_GetDeviceCount, NULL);
    g_vt_xa2_27[4]  = rt_alloc_dynamic_thunk("IXAudio2_27::GetDeviceDetails", xa27_GetDeviceDetails, NULL);
    g_vt_xa2_27[7]  = t_ok;
    g_vt_xa2_27[8]  = g_vt_xa2[5];
    g_vt_xa2_27[9]  = g_vt_xa2[6];
    g_vt_xa2_27[10] = rt_alloc_dynamic_thunk("IXAudio2_27::CreateMasteringVoice", xa2_CreateMasteringVoice, (void *)1);
    g_vt_xa2_27[12] = t_ok;
    g_vt_xa2_27[14] = g_vt_xa2[11];
    g_vt_xa2_27[15] = t_ok;

    g_vt_xa2_master[0]  = rt_alloc_dynamic_thunk("IXAudio2MasteringVoice::GetVoiceDetails", xa2m_GetVoiceDetails, NULL);
    g_vt_xa2_master[12] = rt_alloc_dynamic_thunk("IXAudio2MasteringVoice::SetVolume", xa2m_SetVolume, NULL);
    g_vt_xa2_master[13] = rt_alloc_dynamic_thunk("IXAudio2MasteringVoice::GetVolume", xa2m_GetVolume, NULL);
    g_vt_xa2_master[18] = t_void;
    g_vt_xa2_master[19] = rt_alloc_dynamic_thunk("IXAudio2MasteringVoice::GetChannelMask", xa2m_GetChannelMask, NULL);

    g_vt_xa2_27_master[0]  = rt_alloc_dynamic_thunk("IXAudio2MasteringVoice27::GetVoiceDetails", xa27m_GetVoiceDetails, NULL);
    g_vt_xa2_27_master[12] = g_vt_xa2_master[12];
    g_vt_xa2_27_master[13] = g_vt_xa2_master[13];
    g_vt_xa2_27_master[18] = t_void;

    g_vt_xa2_source[0]  = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::GetVoiceDetails", xa2s_GetVoiceDetails, NULL);
    g_vt_xa2_source[12] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::SetVolume", xa2s_SetVolume, NULL);
    g_vt_xa2_source[13] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::GetVolume", xa2s_GetVolume, NULL);
    g_vt_xa2_source[18] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::DestroyVoice", xa2s_DestroyVoice, NULL);
    g_vt_xa2_source[19] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::Start", xa2s_Start, NULL);
    g_vt_xa2_source[20] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::Stop", xa2s_Stop, NULL);
    g_vt_xa2_source[21] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::SubmitSourceBuffer", xa2s_SubmitSourceBuffer, NULL);
    g_vt_xa2_source[22] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::FlushSourceBuffers", xa2s_FlushSourceBuffers, NULL);
    g_vt_xa2_source[25] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::GetState", xa2s_GetState, NULL);
    g_vt_xa2_source[26] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::SetFrequencyRatio", xa2s_SetFreqRatio, NULL);
    g_vt_xa2_source[27] = rt_alloc_dynamic_thunk("IXAudio2SourceVoice::GetFrequencyRatio", xa2s_GetFreqRatio, NULL);
}
static void init_audio_vtables(void) {
    pthread_once(&g_audio_vt_once, init_audio_vtables_impl);
}

static void w_XAudio2Create(CPU64 *c, void *ud) {
    (void)ud;
    init_audio_vtables();
    AudioComObj *xa = (AudioComObj *)calloc(1, sizeof(AudioComObj));
    xa->lpVtbl = g_vt_xa2;
    if (c->rcx) W64(c->rcx, (uint64_t)(uintptr_t)xa);
    if (getenv("ELF64_IO_LOG")) fprintf(stderr, "[audio] XAudio2Create -> %p\n", (void *)xa);
    c->rax = 0;
}

static void w_PropVariantClear(CPU64 *c, void *ud) {
    (void)ud;
    if (c->rcx) {
        uint16_t vt = R16(c->rcx);
        if (vt == 31 /* VT_LPWSTR */) {
            uint64_t p = R64(c->rcx + 8);
            if (p) free((void *)(uintptr_t)p);
        } else if (vt == 65 /* VT_BLOB */) {
            uint64_t p = R64(c->rcx + 16);
            if (p) free((void *)(uintptr_t)p);
        }
        memset((void *)(uintptr_t)c->rcx, 0, 24);
    }
    c->rax = 0;
}

static void w_CoCreateInstance(CPU64 *c, void *ud) {
    (void)ud;
    uint64_t clsid_va = c->rcx;
    uint64_t ppv = win64_arg_i(c, 4);
    /* CLSID_MMDeviceEnumerator = {BCDE0395-E52F-467C-8E3D-C4579291692E} */
    static const uint8_t k_mmdev[16] = {
        0x95,0x03,0xDE,0xBC, 0x2F,0xE5, 0x7C,0x46, 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E
    };
    /* CLSID_XAudio2 (2.7) = {5A508685-A254-4FBA-9B82-9A24B00306AF} */
    static const uint8_t k_xa2_27[16] = {
        0x85,0x86,0x50,0x5A, 0x54,0xA2, 0xBA,0x4F, 0x9B,0x82,0x9A,0x24,0xB0,0x03,0x06,0xAF
    };
    if (clsid_va && memcmp((const void *)(uintptr_t)clsid_va, k_mmdev, 16) == 0) {
        init_audio_vtables();
        if (ppv) W64(ppv, (uint64_t)(uintptr_t)&g_mm_enum_obj);
        c->rax = 0; /* S_OK */
        return;
    }
    if (clsid_va && memcmp((const void *)(uintptr_t)clsid_va, k_xa2_27, 16) == 0) {
        init_audio_vtables();
        AudioComObj *xa = (AudioComObj *)calloc(1, sizeof(AudioComObj));
        xa->lpVtbl = g_vt_xa2_27;
        if (ppv) W64(ppv, (uint64_t)(uintptr_t)xa);
        if (getenv("ELF64_IO_LOG")) fprintf(stderr, "[audio] CoCreateInstance(CLSID_XAudio2_27) -> %p\n", (void *)xa);
        c->rax = 0; /* S_OK */
        return;
    }
    if (ppv) W64(ppv, 0);
    c->rax = 0x80004002ULL; /* E_NOINTERFACE */
}

void rt_register_win32_audio(void) {
    #define REG(name, fn) rt_register_shim(name, fn, NULL)
    static const struct { const char *name; RTShimFn fn; uintptr_t ud; } k_wave[] = {
        { "waveOutGetNumDevs", w_waveGetNumDevs, 0 },          { "waveInGetNumDevs", w_waveGetNumDevs, 0 },
        { "waveOutGetDevCapsA", w_waveGetDevCaps, 0 },         { "waveInGetDevCapsA", w_waveGetDevCaps, 2 },
        { "waveOutGetDevCapsW", w_waveGetDevCaps, 1 },         { "waveInGetDevCapsW", w_waveGetDevCaps, 3 },
        { "waveOutOpen", w_waveOpen, 0 },                      { "waveInOpen", w_waveOpen, 1 },
        { "waveOutPrepareHeader", w_wavePrepareHeader, 0 },    { "waveInPrepareHeader", w_wavePrepareHeader, 0 },
        { "waveOutUnprepareHeader", w_waveUnprepareHeader, 0 }, { "waveInUnprepareHeader", w_waveUnprepareHeader, 0 },
        { "waveOutWrite", w_waveQueue, 0 },                    { "waveInAddBuffer", w_waveQueue, 0 },
        { "waveOutRestart", w_waveStart, 0 },                  { "waveInStart", w_waveStart, 0 },
        { "waveOutPause", w_wavePause, 0 },                    { "waveInStop", w_waveInStop, 0 },
        { "waveOutReset", w_waveReset, 0 },                    { "waveInReset", w_waveReset, 0 },
        { "waveOutClose", w_waveClose, 0 },                    { "waveInClose", w_waveClose, 0 },
        { "waveOutGetPosition", w_waveGetPosition, 0 },        { "waveInGetPosition", w_waveGetPosition, 0 },
        { "waveOutMessage", w_waveMessage, 0 },                { "waveInMessage", w_waveMessage, 1 },
    };
    for (size_t i = 0; i < sizeof(k_wave) / sizeof(k_wave[0]); i++) rt_register_shim(k_wave[i].name, k_wave[i].fn, (void *)k_wave[i].ud);
    REG("waveOutGetErrorTextW", w_aud_ret0); REG("waveInGetErrorTextW", w_aud_ret0);
    REG("midiOutGetNumDevs", w_aud_ret0); REG("midiOutGetDevCapsA", w_aud_ret_err2); REG("midiOutGetDevCapsW", w_aud_ret_err2);
    REG("midiOutGetErrorTextW", w_aud_ret0); REG("midiInGetErrorTextW", w_aud_ret0);
    REG("midiOutSetVolume", w_aud_ret0); REG("midiStreamOpen", w_aud_ret_err2); REG("midiStreamClose", w_aud_ret0);
    REG("midiStreamOut", w_aud_ret0); REG("midiStreamPause", w_aud_ret0); REG("midiStreamProperty", w_aud_ret0);
    REG("midiStreamRestart", w_aud_ret0); REG("midiStreamStop", w_aud_ret0);
    REG("PlaySoundA", w_aud_ret1);
    REG("joyGetNumDevs", w_aud_ret0); REG("joyGetDevCapsA", w_aud_ret_err2); REG("joyGetPosEx", w_aud_ret_err2);
    REG("mixerGetNumDevs", w_aud_ret0); REG("mixerOpen", w_aud_ret_err2); REG("mixerClose", w_aud_ret0);
    REG("mixerGetDevCapsA", w_aud_ret_err2); REG("mixerGetLineInfoA", w_aud_ret_err2);
    REG("mixerGetLineControlsA", w_aud_ret_err2); REG("mixerGetControlDetailsA", w_aud_ret_err2);
    REG("mixerSetControlDetails", w_aud_ret_err2);
    REG("dsound.dll!#1", w_aud_ret_inv); REG("dsound.dll!#2", w_aud_ret0);
    REG("dsound.dll!#3", w_aud_ret0); REG("dsound.dll!#6", w_aud_ret_inv);
    REG("dsound.dll!#8", w_aud_ret0); REG("dsound.dll!#9", w_aud_ret0);
    REG("dsound.dll!#11", w_aud_ret_inv); REG("dsound.dll!#12", w_aud_ret_inv);
    REG("DirectSoundEnumerateA", w_aud_ret0); REG("DirectSoundCreate", w_aud_ret_inv);
    REG("DirectSoundCaptureCreate", w_aud_ret_inv);
    REG("xaudio2_9redist.dll!#1", w_XAudio2Create); REG("XAudio2Create", w_XAudio2Create);
    REG("xaudio2_9.dll!#1", w_XAudio2Create); REG("xaudio2_8.dll!#1", w_XAudio2Create);
    REG("XAudio2CreateWithVersionInfo", w_XAudio2Create);
    REG("CreateAudioVolumeMeter", w_aud_ret_inv); REG("CreateAudioReverb", w_aud_ret_inv);
    REG("CoCreateInstance", w_CoCreateInstance);
    REG("PropVariantClear", w_PropVariantClear);
    REG("iplContextCreate", w_aud_ret_err2); REG("iplHRTFCreate", w_aud_ret_err2);
    REG("iplBinauralEffectCreate", w_aud_ret_err2); REG("iplBinauralEffectApply", w_aud_ret0);
    REG("iplBinauralEffectRelease", w_aud_ret0); REG("iplDirectEffectCreate", w_aud_ret_err2);
    REG("iplDirectEffectApply", w_aud_ret0); REG("iplAudioBufferInterleave", w_aud_ret0);
    #undef REG
}
