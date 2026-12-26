#ifndef ELF64_RECOMP_DXBC_MSL_H
#define ELF64_RECOMP_DXBC_MSL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char     semantic[32];
    uint32_t semantic_index;
    uint32_t sys_val;
    uint32_t comp_type; /* 1=uint32, 2=sint32, 3=float32 */
    uint32_t reg;
    uint8_t  mask;
} DxbcSigElem;

typedef struct {
    int         is_pixel;   /* 0 = vertex shader, 1 = pixel shader */
    int         is_compute; /* 1 = compute shader (cs_5_0/5_1/6_x) */
    int         is_dxil;    /* 1 if container holds SM6 DXIL chunk (no SHDR/SHEX) */
    int         uses_uav_ctr; /* 1 if compute shader uses IMM_ATOMIC_ALLOC/CONSUME */
    uint8_t     uav_ctr_slot; /* Metal buffer slot for _uctr, or 0xFF if unused */
    int         uses_cmp_samp; /* 1 if shader uses SAMPLE_C / SAMPLE_C_LZ / GATHER4_C */
    uint8_t     cmp_samp_slot; /* Metal buffer slot for _scmp[16], or 0xFF if unused */
    int         uses_bufinfo; /* 1 if shader uses BUFINFO */
    uint8_t     bufinfo_slot; /* Metal buffer slot for _buf_sz[40], or 0xFF if unused */
    int         vs_writes_layer; /* 1 if the vertex shader outputs SV_RenderTargetArrayIndex */
    int         ps_discards;    /* 1 if the pixel shader can discard: it matters even without a colour target */
    int         ps_writes_depth; /* operand type of the depth output (12 any, 38 >=, 39 <=), or 0 */
    uint8_t     uav_buf_n, srv_buf_n, cb_buf_n;
    uint8_t     uav_buf_reg[8],  uav_buf_slot[8];
    uint8_t     srv_buf_reg[16], srv_buf_slot[16];
    uint8_t     cb_buf_reg[14],  cb_buf_slot[14];
    uint8_t     tex_dim[32],     uav_dim[8]; /* 1=Buf, 2=2D, 3=3D, 4=Cube, 5=2DArray, 6=CubeArray */
    uint32_t    cs_threads[3]; /* threadgroup size (x, y, z) for compute shaders */
    DxbcSigElem inputs[32];
    int         num_inputs;
    DxbcSigElem outputs[32];
    int         num_outputs;
    char       *msl_source; /* heap-allocated MSL source string */
} DxbcTranslated;

/* Translate a DXBC container (SM4/SM5/SM5.1 VS/PS/CS or SM6 DXIL) into Apple Metal Shading Language.
 * Returns 0 on success (caller frees out->msl_source), non-zero on error. */
int dxbc_to_msl(const void *bytecode, size_t size, DxbcTranslated *out);

/* Translate a SM6 DXIL chunk (LLVM 3.7 bitcode) with parsed ISG1/OSG1 signatures into MSL. */
int dxil_to_msl(const uint8_t *dxil_chunk, size_t dxil_size, DxbcTranslated *out);

#endif /* ELF64_RECOMP_DXBC_MSL_H */
