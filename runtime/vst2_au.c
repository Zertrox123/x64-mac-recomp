/* Native Apple Silicon Audio Unit v2 (.component) host bridge for statically
 * recompiled x86_64 VST2 plugins (Windows PE64 .dll and macOS x86_64 .vst).
 *
 * Implements Apple's AudioComponentPlugInInterface (RecompVST2AUFactory) and
 * dispatches AudioUnitInitialize / GetParameter / SetParameter / Render calls
 * directly into the lifted x86_64 VST2 AEffect (dispatcher, setParameter,
 * getParameter, processReplacing) with zero JIT or Rosetta. */

#ifndef ELF64_ARCH32
#include "runtime64.h"

#include <AudioToolbox/AudioToolbox.h>
#include <CoreFoundation/CoreFoundation.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Standard VST2 AEffect 64-bit struct offsets (Steinberg VST 2.4 C ABI) */
#define RT_RETURN_SENTINEL      0xDEADBEEFCAFEBABEULL
#define VST_MAGIC               0x56737450U /* 'VstP' */
#define VST_OFF_MAGIC           0x00U
#define VST_OFF_DISPATCHER      0x08U
#define VST_OFF_SETPARAM        0x18U
#define VST_OFF_GETPARAM        0x20U
#define VST_OFF_NUM_PROGRAMS    0x28U
#define VST_OFF_NUM_PARAMS      0x2CU
#define VST_OFF_NUM_INPUTS      0x30U
#define VST_OFF_NUM_OUTPUTS     0x34U
#define VST_OFF_FLAGS           0x38U
#define VST_OFF_PROCESS_REPL    0x78U

#define VST_EFF_OPEN            0
#define VST_EFF_CLOSE           1
#define VST_EFF_GET_PARAM_NAME  8
#define VST_EFF_SET_SR          10
#define VST_EFF_SET_BLOCKSIZE   11
#define VST_EFF_MAINS_CHANGED   12
#define VST_EFF_GET_EFFECT_NAME 45

typedef struct {
    AudioComponentPlugInInterface iface;
    CPU64                         cpu;
    uint64_t                      effect_va;
    uint64_t                      dispatcher_va;
    uint64_t                      set_param_va;
    uint64_t                      get_param_va;
    uint64_t                      process_repl_va;
    int32_t                       num_params;
    int32_t                       num_inputs;
    int32_t                       num_outputs;
    double                        sample_rate;
    uint32_t                      max_frames;
    int                           initialized;
    AURenderCallbackStruct        render_cb;
    AudioStreamBasicDescription   stream_fmt;
#define VST2_MAX_CH 16
    float                        *in_bufs[VST2_MAX_CH];
    float                        *out_bufs[VST2_MAX_CH];
    float                        *in_ptrs[VST2_MAX_CH];
    float                        *out_ptrs[VST2_MAX_CH];
    size_t                        buf_cap;
    pthread_mutex_t               lock;
} Vst2AUInstance;

static pthread_once_t g_vst2_rt_once = PTHREAD_ONCE_INIT;
static uint64_t g_vst2_host_cb_thunk = 0;
static uint64_t g_vst2_entry_va = 0;
static double   g_vst2_cur_sr = 44100.0;
static uint32_t g_vst2_cur_bs = 512;

static void vst2_host_master_cb(CPU64 *c, void *ud) {
    (void)ud;
    int32_t opcode = g_rt_is_win64 ? (int32_t)c->rdx : (int32_t)c->rsi;
    switch (opcode) {
        case 1:  c->rax = 2400; break;                         /* audioMasterVersion */
        case 2:  c->rax = 0x52454350U; break;                  /* audioMasterCurrentId */
        case 16: c->rax = (uint64_t)(int64_t)g_vst2_cur_sr; break; /* audioMasterGetSampleRate */
        case 17: c->rax = (uint64_t)g_vst2_cur_bs; break;      /* audioMasterGetBlockSize */
        case 37: c->rax = 1; break;                            /* audioMasterCanDo */
        default: c->rax = 0; break;
    }
}

static void vst2_init_runtime_once(void) {
    char *fake_argv[2] = { (char *)"vst2_au", NULL };
    char *fake_envp[1] = { NULL };
    rt_init(1, fake_argv, fake_envp);
    g_vst2_host_cb_thunk = rt_alloc_dynamic_thunk("vst2_audioMasterCallback", vst2_host_master_cb, NULL);

    /* Run guest initializers / DllMain once before creating plugin instances */
    CPU64 init_cpu;
    rt_init_thread_cpu(&init_cpu, 4 * 1024 * 1024);
    if (g_rt_is_win64) {
        uint64_t hmod = g_rt_module_count > 0 ? g_rt_modules[0].map_addr : 0;
        for (size_t i = 0; i < g_rt_init_array_count; i++)
            rt_invoke_win64(&init_cpu, g_rt_init_array[i], hmod, 1, 0, 0, 0, 0);
        for (size_t i = 0; i < g_rt_dll_init_count; i++)
            rt_invoke_win64(&init_cpu, g_rt_dll_inits[i].entry, g_rt_dll_inits[i].hmodule, 1, 0, 0, 0, 0);
    } else {
        for (size_t i = 0; i < g_rt_init_array_count; i++)
            rt_invoke64(&init_cpu, g_rt_init_array[i], 0, 0, 0, 0, 0, 0);
    }

    /* Locate VSTPluginMain (or legacy main) export */
    static const char *const k_names[] = { "VSTPluginMain", "_VSTPluginMain", "main", "_main", "main_macho", "_main_macho" };
    for (size_t i = 0; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
        uint64_t va = rt_lookup_export(k_names[i]);
        if (va) { g_vst2_entry_va = va; break; }
    }
    if (!g_vst2_entry_va) g_vst2_entry_va = g_rt_main_addr ? g_rt_main_addr : g_rt_entry_addr;
    rt_destroy_thread_cpu(&init_cpu);
}

/* ABI-aware invocation helpers for VST2 AEffect callbacks */
static uint64_t vst2_call_dispatcher(Vst2AUInstance *inst, int32_t op, int32_t idx,
                                     int64_t val, void *ptr, float opt) {
    if (!inst->dispatcher_va || !inst->effect_va) return 0;
    CPU64 *c = &inst->cpu;
    uint64_t saved_rsp = c->rsp;
    if (g_rt_is_win64) {
        /* Win64: rcx=effect, edx=op, r8d=idx, r9=val, [rsp+0x28]=ptr, [rsp+0x30]=opt */
        c->rsp = (c->rsp & ~15ULL) - 0x48ULL;
        W64(c->rsp + 0x28ULL, (uint64_t)(uintptr_t)ptr);
        uint32_t fb = 0; memcpy(&fb, &opt, 4);
        W64(c->rsp + 0x30ULL, (uint64_t)fb);
        c->rcx = inst->effect_va;
        c->rdx = (uint64_t)(uint32_t)op;
        c->r8  = (uint64_t)(uint32_t)idx;
        c->r9  = (uint64_t)val;
        W64(c->rsp, RT_RETURN_SENTINEL);
    } else {
        /* SysV AMD64: rdi=effect, esi=op, edx=idx, rcx=val, r8=ptr, xmm0=opt */
        c->rsp = (c->rsp & ~15ULL) - 8ULL;
        c->rdi = inst->effect_va;
        c->rsi = (uint64_t)(uint32_t)op;
        c->rdx = (uint64_t)(uint32_t)idx;
        c->rcx = (uint64_t)val;
        c->r8  = (uint64_t)(uintptr_t)ptr;
        memset(&c->xmm[0], 0, 16);
        c->xmm[0].f[0] = opt;
        W64(c->rsp, RT_RETURN_SENTINEL);
    }
    rt_call(c, inst->dispatcher_va);
    c->rsp = saved_rsp;
    return c->rax;
}

static void vst2_call_set_param(Vst2AUInstance *inst, int32_t idx, float val) {
    if (!inst->set_param_va || !inst->effect_va) return;
    CPU64 *c = &inst->cpu;
    uint64_t saved_rsp = c->rsp;
    if (g_rt_is_win64) {
        c->rsp = (c->rsp & ~15ULL) - 0x28ULL;
        c->rcx = inst->effect_va;
        c->rdx = (uint64_t)(uint32_t)idx;
        memset(&c->xmm[2], 0, 16);
        c->xmm[2].f[0] = val;
        W64(c->rsp, RT_RETURN_SENTINEL);
    } else {
        c->rsp = (c->rsp & ~15ULL) - 8ULL;
        c->rdi = inst->effect_va;
        c->rsi = (uint64_t)(uint32_t)idx;
        memset(&c->xmm[0], 0, 16);
        c->xmm[0].f[0] = val;
        W64(c->rsp, RT_RETURN_SENTINEL);
    }
    rt_call(c, inst->set_param_va);
    c->rsp = saved_rsp;
}

static float vst2_call_get_param(Vst2AUInstance *inst, int32_t idx) {
    if (!inst->get_param_va || !inst->effect_va) return 0.0f;
    CPU64 *c = &inst->cpu;
    uint64_t saved_rsp = c->rsp;
    if (g_rt_is_win64) {
        c->rsp = (c->rsp & ~15ULL) - 0x28ULL;
        c->rcx = inst->effect_va;
        c->rdx = (uint64_t)(uint32_t)idx;
        W64(c->rsp, RT_RETURN_SENTINEL);
    } else {
        c->rsp = (c->rsp & ~15ULL) - 8ULL;
        c->rdi = inst->effect_va;
        c->rsi = (uint64_t)(uint32_t)idx;
        W64(c->rsp, RT_RETURN_SENTINEL);
    }
    rt_call(c, inst->get_param_va);
    c->rsp = saved_rsp;
    return c->xmm[0].f[0];
}

static void vst2_call_process_replacing(Vst2AUInstance *inst, float **ins, float **outs, int32_t frames) {
    if (!inst->process_repl_va || !inst->effect_va || frames <= 0) return;
    if (g_rt_is_win64) {
        rt_invoke_win64(&inst->cpu, inst->process_repl_va,
                        inst->effect_va, (uint64_t)(uintptr_t)ins,
                        (uint64_t)(uintptr_t)outs, (uint64_t)(uint32_t)frames, 0, 0);
    } else {
        rt_invoke64(&inst->cpu, inst->process_repl_va,
                    inst->effect_va, (uint64_t)(uintptr_t)ins,
                    (uint64_t)(uintptr_t)outs, (uint64_t)(uint32_t)frames, 0, 0);
    }
}

static int vst2_ensure_bufs(Vst2AUInstance *inst, size_t nframes) {
    if (nframes <= inst->buf_cap) return 1;
    size_t cap = nframes < 1024 ? 1024 : nframes;
    float *new_in[VST2_MAX_CH] = {0}, *new_out[VST2_MAX_CH] = {0};
    for (int ch = 0; ch < VST2_MAX_CH; ch++) {
        new_in[ch] = (float *)calloc(cap, sizeof(float));
        new_out[ch] = (float *)calloc(cap, sizeof(float));
        if (!new_in[ch] || !new_out[ch]) {
            for (int k = 0; k <= ch; k++) { free(new_in[k]); free(new_out[k]); }
            return 0;
        }
    }
    for (int ch = 0; ch < VST2_MAX_CH; ch++) {
        free(inst->in_bufs[ch]);
        free(inst->out_bufs[ch]);
        inst->in_bufs[ch] = new_in[ch];
        inst->out_bufs[ch] = new_out[ch];
        inst->in_ptrs[ch] = new_in[ch];
        inst->out_ptrs[ch] = new_out[ch];
    }
    inst->buf_cap = cap;
    return 1;
}

/* ---- Apple AudioUnit v2 method implementations ---- */
static OSStatus au_Initialize(void *self) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    pthread_mutex_lock(&inst->lock);
    g_vst2_cur_sr = inst->sample_rate;
    g_vst2_cur_bs = inst->max_frames;
    vst2_call_dispatcher(inst, VST_EFF_SET_SR, 0, 0, NULL, (float)inst->sample_rate);
    vst2_call_dispatcher(inst, VST_EFF_SET_BLOCKSIZE, 0, (int64_t)inst->max_frames, NULL, 0.0f);
    if (inst->max_frames > 0) vst2_ensure_bufs(inst, inst->max_frames);
    vst2_call_dispatcher(inst, VST_EFF_MAINS_CHANGED, 0, 1, NULL, 0.0f);
    inst->initialized = 1;
    pthread_mutex_unlock(&inst->lock);
    return noErr;
}

static OSStatus au_Uninitialize(void *self) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    pthread_mutex_lock(&inst->lock);
    vst2_call_dispatcher(inst, VST_EFF_MAINS_CHANGED, 0, 0, NULL, 0.0f);
    inst->initialized = 0;
    pthread_mutex_unlock(&inst->lock);
    return noErr;
}

static OSStatus au_GetPropertyInfo(void *self, AudioUnitPropertyID prop, AudioUnitScope scope,
                                   AudioUnitElement elem, UInt32 *outSize, Boolean *outWritable) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    (void)scope; (void)elem;
    UInt32 sz = 0;
    Boolean wr = false;
    switch (prop) {
        case kAudioUnitProperty_StreamFormat:       sz = sizeof(AudioStreamBasicDescription); wr = true; break;
        case kAudioUnitProperty_SampleRate:         sz = sizeof(Float64); wr = true; break;
        case kAudioUnitProperty_MaximumFramesPerSlice: sz = sizeof(UInt32); wr = true; break;
        case kAudioUnitProperty_SetRenderCallback:  sz = sizeof(AURenderCallbackStruct); wr = true; break;
        case kAudioUnitProperty_ParameterList:      sz = (UInt32)(inst->num_params > 0 ? inst->num_params : 0) * sizeof(AudioUnitParameterID); break;
        case kAudioUnitProperty_ParameterInfo:      sz = sizeof(AudioUnitParameterInfo); break;
        case kAudioUnitProperty_ElementCount:       sz = sizeof(UInt32); break;
        default: return kAudioUnitErr_InvalidProperty;
    }
    if (outSize) *outSize = sz;
    if (outWritable) *outWritable = wr;
    return noErr;
}

static OSStatus au_GetProperty(void *self, AudioUnitPropertyID prop, AudioUnitScope scope,
                               AudioUnitElement elem, void *outData, UInt32 *ioSize) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    (void)scope;
    if (!outData || !ioSize) return kAudio_ParamError;
    switch (prop) {
        case kAudioUnitProperty_StreamFormat:
            if (*ioSize < sizeof(AudioStreamBasicDescription)) return kAudio_ParamError;
            memcpy(outData, &inst->stream_fmt, sizeof(AudioStreamBasicDescription));
            *ioSize = sizeof(AudioStreamBasicDescription);
            return noErr;
        case kAudioUnitProperty_SampleRate:
            if (*ioSize < sizeof(Float64)) return kAudio_ParamError;
            *(Float64 *)outData = inst->sample_rate;
            *ioSize = sizeof(Float64);
            return noErr;
        case kAudioUnitProperty_MaximumFramesPerSlice:
            if (*ioSize < sizeof(UInt32)) return kAudio_ParamError;
            *(UInt32 *)outData = inst->max_frames;
            *ioSize = sizeof(UInt32);
            return noErr;
        case kAudioUnitProperty_ElementCount:
            if (*ioSize < sizeof(UInt32)) return kAudio_ParamError;
            *(UInt32 *)outData = 1;
            *ioSize = sizeof(UInt32);
            return noErr;
        case kAudioUnitProperty_ParameterList: {
            int n = inst->num_params > 0 ? inst->num_params : 0;
            AudioUnitParameterID *list = (AudioUnitParameterID *)outData;
            UInt32 written = 0;
            for (int i = 0; i < n && (size_t)(i + 1) * sizeof(AudioUnitParameterID) <= *ioSize; i++) {
                list[i] = (AudioUnitParameterID)i;
                written++;
            }
            *ioSize = written * sizeof(AudioUnitParameterID);
            return noErr;
        }
        case kAudioUnitProperty_ParameterInfo: {
            if (*ioSize < sizeof(AudioUnitParameterInfo)) return kAudio_ParamError;
            AudioUnitParameterInfo *pi = (AudioUnitParameterInfo *)outData;
            memset(pi, 0, sizeof(*pi));
            char name[64] = {0};
            pthread_mutex_lock(&inst->lock);
            vst2_call_dispatcher(inst, VST_EFF_GET_PARAM_NAME, (int32_t)elem, 0, name, 0.0f);
            float defv = vst2_call_get_param(inst, (int32_t)elem);
            pthread_mutex_unlock(&inst->lock);
            if (!name[0]) snprintf(name, sizeof(name), "Param %u", (unsigned)elem);
            strncpy(pi->name, name, sizeof(pi->name) - 1);
            pi->unit = kAudioUnitParameterUnit_Generic;
            pi->minValue = 0.0f;
            pi->maxValue = 1.0f;
            pi->defaultValue = defv;
            pi->flags = kAudioUnitParameterFlag_IsReadable | kAudioUnitParameterFlag_IsWritable;
            *ioSize = sizeof(*pi);
            return noErr;
        }
        default: return kAudioUnitErr_InvalidProperty;
    }
}

static OSStatus au_SetProperty(void *self, AudioUnitPropertyID prop, AudioUnitScope scope,
                               AudioUnitElement elem, const void *inData, UInt32 inSize) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    (void)scope; (void)elem;
    if (!inData) return kAudio_ParamError;
    switch (prop) {
        case kAudioUnitProperty_StreamFormat:
            if (inSize < sizeof(AudioStreamBasicDescription)) return kAudio_ParamError;
            pthread_mutex_lock(&inst->lock);
            memcpy(&inst->stream_fmt, inData, sizeof(AudioStreamBasicDescription));
            if (inst->stream_fmt.mSampleRate > 0.0) inst->sample_rate = inst->stream_fmt.mSampleRate;
            pthread_mutex_unlock(&inst->lock);
            return noErr;
        case kAudioUnitProperty_SampleRate:
            if (inSize < sizeof(Float64)) return kAudio_ParamError;
            pthread_mutex_lock(&inst->lock);
            inst->sample_rate = *(const Float64 *)inData;
            pthread_mutex_unlock(&inst->lock);
            return noErr;
        case kAudioUnitProperty_MaximumFramesPerSlice:
            if (inSize < sizeof(UInt32)) return kAudio_ParamError;
            pthread_mutex_lock(&inst->lock);
            inst->max_frames = *(const UInt32 *)inData;
            pthread_mutex_unlock(&inst->lock);
            return noErr;
        case kAudioUnitProperty_SetRenderCallback:
            if (inSize < sizeof(AURenderCallbackStruct)) return kAudio_ParamError;
            pthread_mutex_lock(&inst->lock);
            memcpy(&inst->render_cb, inData, sizeof(AURenderCallbackStruct));
            pthread_mutex_unlock(&inst->lock);
            return noErr;
        default: return kAudioUnitErr_InvalidProperty;
    }
}

static OSStatus au_GetParameter(void *self, AudioUnitParameterID param, AudioUnitScope scope,
                                AudioUnitElement elem, AudioUnitParameterValue *outValue) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    (void)scope; (void)elem;
    if (!outValue) return kAudio_ParamError;
    pthread_mutex_lock(&inst->lock);
    *outValue = vst2_call_get_param(inst, (int32_t)param);
    pthread_mutex_unlock(&inst->lock);
    return noErr;
}

static OSStatus au_SetParameter(void *self, AudioUnitParameterID param, AudioUnitScope scope,
                                AudioUnitElement elem, AudioUnitParameterValue inValue, UInt32 inOffset) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    (void)scope; (void)elem; (void)inOffset;
    pthread_mutex_lock(&inst->lock);
    vst2_call_set_param(inst, (int32_t)param, inValue);
    pthread_mutex_unlock(&inst->lock);
    return noErr;
}

static OSStatus au_Reset(void *self, AudioUnitScope scope, AudioUnitElement elem) {
    (void)self; (void)scope; (void)elem;
    return noErr;
}

static OSStatus au_Render(void *self, AudioUnitRenderActionFlags *ioFlags, const AudioTimeStamp *inTimeStamp,
                          UInt32 inBus, UInt32 inFrames, AudioBufferList *ioData) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    if (!ioData || inFrames == 0) return noErr;
    if (inFrames > (UInt32)INT32_MAX) return kAudio_ParamError;
    size_t need = (size_t)inFrames * sizeof(float);
    UInt32 nch = ioData->mNumberBuffers;
    for (UInt32 ch = 0; ch < nch && ch < 2; ch++) {
        if (ioData->mBuffers[ch].mData && ioData->mBuffers[ch].mDataByteSize < need)
            return kAudio_ParamError;
    }
    pthread_mutex_lock(&inst->lock);
    AURenderCallbackStruct cb = inst->render_cb;
    pthread_mutex_unlock(&inst->lock);
    if (cb.inputProc) {
        OSStatus st = cb.inputProc(cb.inputProcRefCon, ioFlags, inTimeStamp, inBus, inFrames, ioData);
        if (st != noErr) return st;
        nch = ioData->mNumberBuffers;
        for (UInt32 ch = 0; ch < nch && ch < 2; ch++) {
            if (ioData->mBuffers[ch].mData && ioData->mBuffers[ch].mDataByteSize < need)
                return kAudio_ParamError;
        }
    }
    pthread_mutex_lock(&inst->lock);
    if (!vst2_ensure_bufs(inst, inFrames)) {
        pthread_mutex_unlock(&inst->lock);
        return kAudio_MemFullError;
    }
    for (UInt32 ch = 0; ch < VST2_MAX_CH; ch++) {
        if (ch < nch && ioData->mBuffers[ch].mData) {
            memcpy(inst->in_bufs[ch], ioData->mBuffers[ch].mData, need);
        } else {
            memset(inst->in_bufs[ch], 0, need);
        }
        memset(inst->out_bufs[ch], 0, need);
    }
    vst2_call_process_replacing(inst, inst->in_ptrs, inst->out_ptrs, (int32_t)inFrames);
    for (UInt32 ch = 0; ch < nch && ch < 2; ch++) {
        if (ioData->mBuffers[ch].mData) {
            memcpy(ioData->mBuffers[ch].mData, inst->out_bufs[ch], need);
        }
    }
    pthread_mutex_unlock(&inst->lock);
    return noErr;
}

static AudioComponentMethod au_Lookup(SInt16 selector) {
    switch (selector) {
        case kAudioUnitInitializeSelect:      return (AudioComponentMethod)au_Initialize;
        case kAudioUnitUninitializeSelect:    return (AudioComponentMethod)au_Uninitialize;
        case kAudioUnitGetPropertyInfoSelect: return (AudioComponentMethod)au_GetPropertyInfo;
        case kAudioUnitGetPropertySelect:     return (AudioComponentMethod)au_GetProperty;
        case kAudioUnitSetPropertySelect:     return (AudioComponentMethod)au_SetProperty;
        case kAudioUnitGetParameterSelect:    return (AudioComponentMethod)au_GetParameter;
        case kAudioUnitSetParameterSelect:    return (AudioComponentMethod)au_SetParameter;
        case kAudioUnitResetSelect:           return (AudioComponentMethod)au_Reset;
        case kAudioUnitRenderSelect:          return (AudioComponentMethod)au_Render;
        default:                              return NULL;
    }
}

static OSStatus au_Open(void *self, AudioComponentInstance comp) {
    (void)comp;
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    pthread_once(&g_vst2_rt_once, vst2_init_runtime_once);
    if (!g_vst2_entry_va) return kAudioUnitErr_FailedInitialization;
    rt_init_thread_cpu(&inst->cpu, 4 * 1024 * 1024);
    uint64_t eff = g_rt_is_win64
        ? rt_invoke_win64(&inst->cpu, g_vst2_entry_va, g_vst2_host_cb_thunk, 0, 0, 0, 0, 0)
        : rt_invoke64(&inst->cpu, g_vst2_entry_va, g_vst2_host_cb_thunk, 0, 0, 0, 0, 0);
    if (!eff || R32(eff + VST_OFF_MAGIC) != VST_MAGIC) {
        rt_destroy_thread_cpu(&inst->cpu);
        return kAudioUnitErr_FailedInitialization;
    }
    inst->effect_va       = eff;
    inst->dispatcher_va   = R64(eff + VST_OFF_DISPATCHER);
    inst->set_param_va    = R64(eff + VST_OFF_SETPARAM);
    inst->get_param_va    = R64(eff + VST_OFF_GETPARAM);
    inst->process_repl_va = R64(eff + VST_OFF_PROCESS_REPL);
    inst->num_params      = (int32_t)R32(eff + VST_OFF_NUM_PARAMS);
    inst->num_inputs      = (int32_t)R32(eff + VST_OFF_NUM_INPUTS);
    inst->num_outputs     = (int32_t)R32(eff + VST_OFF_NUM_OUTPUTS);
    if (inst->num_inputs > VST2_MAX_CH || inst->num_outputs > VST2_MAX_CH) {
        rt_destroy_thread_cpu(&inst->cpu);
        return kAudioUnitErr_FailedInitialization;
    }
    inst->sample_rate     = 44100.0;
    inst->max_frames      = 512;
    inst->stream_fmt.mSampleRate       = 44100.0;
    inst->stream_fmt.mFormatID         = kAudioFormatLinearPCM;
    inst->stream_fmt.mFormatFlags      = kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked | kAudioFormatFlagIsNonInterleaved;
    inst->stream_fmt.mBytesPerPacket   = 4;
    inst->stream_fmt.mFramesPerPacket  = 1;
    inst->stream_fmt.mBytesPerFrame    = 4;
    inst->stream_fmt.mChannelsPerFrame = 2;
    inst->stream_fmt.mBitsPerChannel   = 32;
    vst2_call_dispatcher(inst, VST_EFF_OPEN, 0, 0, NULL, 0.0f);
    return noErr;
}

static OSStatus au_Close(void *self) {
    Vst2AUInstance *inst = (Vst2AUInstance *)self;
    if (inst->effect_va) {
        vst2_call_dispatcher(inst, VST_EFF_CLOSE, 0, 0, NULL, 0.0f);
        inst->effect_va = 0;
    }
    for (int ch = 0; ch < 2; ch++) {
        free(inst->in_bufs[ch]);
        free(inst->out_bufs[ch]);
    }
    rt_destroy_thread_cpu(&inst->cpu);
    pthread_mutex_destroy(&inst->lock);
    free(inst);
    return noErr;
}

__attribute__((visibility("default")))
void *RecompVST2AUFactory(const AudioComponentDescription *inDesc) {
    (void)inDesc;
    Vst2AUInstance *inst = (Vst2AUInstance *)calloc(1, sizeof(Vst2AUInstance));
    if (!inst) return NULL;
    pthread_mutex_init(&inst->lock, NULL);
    inst->iface.Open   = au_Open;
    inst->iface.Close  = au_Close;
    inst->iface.Lookup = au_Lookup;
    return &inst->iface;
}
#endif
