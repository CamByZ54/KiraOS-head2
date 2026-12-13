#ifndef KIRA_TURBO_KV_H
#define KIRA_TURBO_KV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * T2 Kira-TurboKV (AI Cycle 13 #2, 86.0/100):
 * TurboQuant (ICLR 2026) + QJL inspired KV-cache compression kernel:
 * - In-place Fast Walsh-Hadamard Transform (FWHT) for head_dim in {64, 128}
 * - 3-bit symmetric Lloyd-Max Gaussian codebook (zero per-block scale overhead)
 * - 1-bit QJL sign residual + error-norm scalar for unbiased dot products
 * Pure ISO C11, zero static BSS, zero heap allocations, libm+libc only.
 */

#define KIRA_TURBO_KV_MAX_DIM 128u

typedef struct {
    uint16_t dim;            /* 64 or 128 */
    float    vec_norm;       /* L2 norm of input vector */
    float    err_norm;       /* L2 norm of 3-bit residual for QJL */
    uint8_t  codes_3bit[48]; /* packed 3-bit codes: up to 128*3/8 = 48 B */
    uint8_t  qjl_signs[16];  /* 1-bit QJL sign residual: up to 128/8 = 16 B */
} kira_turbo_kv_vec_t;

int kira_turbo_kv_quantize(const float *in, uint16_t dim, kira_turbo_kv_vec_t *out);
int kira_turbo_kv_dequantize(const kira_turbo_kv_vec_t *in, float *out);
float kira_turbo_kv_dot(const kira_turbo_kv_vec_t *q_rot_quant, const float *query_raw);
int kira_turbo_kv_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TURBO_KV_H */
