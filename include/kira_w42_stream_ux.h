#ifndef KIRA_W42_STREAM_UX_H
#define KIRA_W42_STREAM_UX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS Wave 42 Module V6: Kira-StreamUX (kira_w42_stream_ux_*)
 * Zero-alloc streaming token & barge-in UX pacing engine.
 * Pure ISO C11, 0 B static .bss (caller-owned context), zero malloc/libm.
 * ========================================================================= */

#define KIRA_W42_STREAM_UX_BUF_CAP 512u

enum {
    KIRA_W42_STREAM_UX_OK            =  0,
    KIRA_W42_STREAM_UX_ERR_INVAL     = -1,
    KIRA_W42_STREAM_UX_ERR_CANCELLED = -2,
    KIRA_W42_STREAM_UX_ERR_OVERFLOW  = -3
};

/* Caller-owned streaming context (0 B static .bss). */
typedef struct {
    uint64_t start_us;
    uint64_t first_tok_us;
    uint64_t last_tok_us;
    uint64_t ttft_us;
    uint64_t total_tokens;
    uint64_t total_us;
    uint64_t barge_in_gen;
    uint16_t buf_len;
    uint8_t  utf8_tail_len;
    bool     cancelled;
    uint8_t  _pad[4];
    uint8_t  buf[KIRA_W42_STREAM_UX_BUF_CAP];
} kira_w42_stream_ctx_t;

_Static_assert(KIRA_W42_STREAM_UX_BUF_CAP == 512u,
               "staging buffer capacity must be 512 bytes");

/* Initializes a caller-owned streaming context at start_us with initial
 * monotonic generation fence barge_gen. */
void kira_w42_stream_ux_init(kira_w42_stream_ctx_t *ctx,
                             uint64_t start_us,
                             uint64_t barge_gen);

/* Pushes incoming token bytes into the staging buffer and flushes complete
 * UTF-8 codepoint sequences to out_flush (up to out_cap bytes).
 * Partial 2/3/4-byte UTF-8 sequences are held in ctx->buf and never split
 * across flushes. Aborts immediately with KIRA_W42_STREAM_UX_ERR_CANCELLED
 * if ctx->cancelled is set. */
int kira_w42_stream_ux_push(kira_w42_stream_ctx_t *ctx,
                            const uint8_t *bytes,
                            size_t len,
                            uint64_t now_us,
                            uint8_t *out_flush,
                            size_t out_cap,
                            size_t *out_written);

/* Monotonic generation fence: if new_gen > ctx->barge_in_gen, advances
 * barge_in_gen, cancels the active stream, clears staged bytes and UTF-8
 * tail, and returns true. Stale/duplicate generations return false. */
bool kira_w42_stream_ux_barge_in(kira_w42_stream_ctx_t *ctx,
                                 uint64_t new_gen);

/* Returns integer average time-per-output-token (TPOT) in microseconds,
 * computed over inter-token intervals (returns 0 when total_tokens < 2). */
uint64_t kira_w42_stream_ux_tpot_us(const kira_w42_stream_ctx_t *ctx);

/* Self-contained unit selftest (zero heap, zero .bss). Returns 0 on PASS. */
int kira_w42_stream_ux_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W42_STREAM_UX_H */
