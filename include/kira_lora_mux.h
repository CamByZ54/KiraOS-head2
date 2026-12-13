#ifndef KIRA_LORA_MUX_H
#define KIRA_LORA_MUX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * T3 Kira-LoRAMux (AI Cycle 13 #3, 83.7/100):
 * Shared-Base Hot-Swappable LoRA Adapter Bank for KiraOS v0.1.0-alpha.
 *
 * Inspired by Apple WWDC 2026 Foundation Models: keeps one shared base model
 * metadata bound while managing up to 4 hot-swappable LoRA adapter slots
 * (e.g. "shell", "code", "hindi", "summary") without reloading the base model.
 *
 * Hardening & Systems Guarantees:
 *   - Pure ISO C11, 0 B static BSS, 0 heap allocations, libc + libm only.
 *   - Rank bounded to 1 <= rank <= 64 (stack-only low-rank scratch).
 *   - Strict tensor dimension compatibility check against base n_embd/n_layer.
 *   - Overflow-safe parameter byte math across all layers.
 *   - Pinned FIPS 180-4 SHA-256 digest verification (constant-time compare).
 *   - Turn-boundary swap barrier (rejects swaps/unloads while turn is active).
 *   - Volatile byte-wise wipe on slot unload and mux teardown.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_LORA_MUX_MAX_SLOTS    4u
#define KIRA_LORA_MUX_MAX_RANK     64u
#define KIRA_LORA_MUX_NAME_MAX     64u
#define KIRA_LORA_MUX_DOMAIN_MAX   32u
#define KIRA_LORA_MUX_SHA256_BYTES 32u

typedef enum {
    KIRA_LORA_MUX_OK            =  0,
    KIRA_LORA_MUX_ERR_ARGS      = -1,
    KIRA_LORA_MUX_ERR_NO_BASE   = -2,
    KIRA_LORA_MUX_ERR_RANK      = -3,
    KIRA_LORA_MUX_ERR_DIM       = -4,
    KIRA_LORA_MUX_ERR_ALPHA     = -5,
    KIRA_LORA_MUX_ERR_OVERFLOW  = -6,
    KIRA_LORA_MUX_ERR_SHA256    = -7,
    KIRA_LORA_MUX_ERR_FULL      = -8,
    KIRA_LORA_MUX_ERR_NOT_FOUND = -9,
    KIRA_LORA_MUX_ERR_BUSY      = -10,
    KIRA_LORA_MUX_ERR_NONFINITE = -11,
    KIRA_LORA_MUX_ERR_DUPLICATE = -12
} kira_lora_mux_err_t;

typedef struct {
    char     model_id[KIRA_LORA_MUX_NAME_MAX];
    uint32_t n_embd;
    uint32_t n_layer;
    uint8_t  base_sha256[KIRA_LORA_MUX_SHA256_BYTES];
    bool     bound;
} kira_lora_mux_base_t;

typedef struct {
    const char    *name;          /* Unique adapter name (< 64 B) */
    const char    *domain;        /* Domain tag, e.g. "shell", "code", "hindi", "summary" */
    uint32_t       n_embd;        /* Must match base->n_embd */
    uint32_t       n_layer;       /* Must match base->n_layer */
    uint32_t       rank;          /* 1 <= rank <= KIRA_LORA_MUX_MAX_RANK */
    float          alpha;         /* Finite scaling numerator; scale = alpha / rank */
    const float   *A;             /* Row-major [rank x n_embd] */
    const float   *B;             /* Row-major [n_embd x rank] */
    const uint8_t *pinned_sha256; /* Required 32-byte pinned SHA-256 digest */
} kira_lora_mux_adapter_desc_t;

typedef struct {
    char         name[KIRA_LORA_MUX_NAME_MAX];
    char         domain[KIRA_LORA_MUX_DOMAIN_MAX];
    uint32_t     n_embd;
    uint32_t     n_layer;
    uint32_t     rank;
    float        alpha;
    float        scale;       /* Precomputed alpha / (float)rank */
    uint64_t     param_bytes; /* Overflow-checked total parameter bytes across n_layer */
    uint8_t      sha256[KIRA_LORA_MUX_SHA256_BYTES];
    const float *A;
    const float *B;
    bool         occupied;
} kira_lora_mux_slot_t;

typedef struct {
    kira_lora_mux_base_t base;
    kira_lora_mux_slot_t slots[KIRA_LORA_MUX_MAX_SLOTS];
    uint32_t             loaded_count;
    int                  active_slot;     /* -1 = base-only, else 0..3 */
    bool                 turn_active;     /* Swap barrier: true while decode turn active */
    uint64_t             swap_count;
    uint64_t             turn_count;
    uint32_t             rejected_tamper;
    uint32_t             rejected_busy;
} kira_lora_mux_t;

/* Lifecycle */
void kira_lora_mux_init(kira_lora_mux_t *mux);
void kira_lora_mux_destroy(kira_lora_mux_t *mux);

/* Shared base model binding (wipes any previously loaded adapter slots) */
kira_lora_mux_err_t kira_lora_mux_bind_base(kira_lora_mux_t *mux,
                                            const char *model_id,
                                            uint32_t n_embd,
                                            uint32_t n_layer,
                                            const uint8_t base_sha256[KIRA_LORA_MUX_SHA256_BYTES]);

/* Overflow-safe parameter byte computation: 2 * rank * n_embd * sizeof(float) * n_layer */
kira_lora_mux_err_t kira_lora_mux_calc_param_bytes(uint32_t n_embd,
                                                   uint32_t n_layer,
                                                   uint32_t rank,
                                                   uint64_t *out_bytes);

/* Self-contained FIPS 180-4 SHA-256 helpers */
void kira_lora_mux_sha256(const uint8_t *data,
                          size_t len,
                          uint8_t out[KIRA_LORA_MUX_SHA256_BYTES]);

kira_lora_mux_err_t kira_lora_mux_compute_adapter_sha256(
    uint32_t n_embd,
    uint32_t n_layer,
    uint32_t rank,
    float alpha,
    const float *A,
    const float *B,
    uint8_t out[KIRA_LORA_MUX_SHA256_BYTES]);

/* Slot management (pinned SHA-256, dimension compatibility, volatile wipe on unload) */
kira_lora_mux_err_t kira_lora_mux_load_slot(kira_lora_mux_t *mux,
                                            const kira_lora_mux_adapter_desc_t *desc,
                                            int *out_slot_idx);

kira_lora_mux_err_t kira_lora_mux_unload_slot(kira_lora_mux_t *mux, int slot_idx);

/* Turn-boundary swap barrier */
kira_lora_mux_err_t kira_lora_mux_begin_turn(kira_lora_mux_t *mux);
kira_lora_mux_err_t kira_lora_mux_end_turn(kira_lora_mux_t *mux);

/* Hot-swap active slot (rejected with KIRA_LORA_MUX_ERR_BUSY if turn_active) */
kira_lora_mux_err_t kira_lora_mux_select_slot(kira_lora_mux_t *mux, int slot_idx);
kira_lora_mux_err_t kira_lora_mux_select_domain(kira_lora_mux_t *mux, const char *domain);
int                 kira_lora_mux_find_domain(const kira_lora_mux_t *mux, const char *domain);

/* Fast zero-heap low-rank forward residual: y_io += scale * (B * (A * x)) */
kira_lora_mux_err_t kira_lora_mux_forward_add(const kira_lora_mux_t *mux,
                                              const float *x,
                                              float *y_io);

/* Built-in self-test */
int kira_lora_mux_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LORA_MUX_H */
