/*
 * KiraOS v0.1.0-alpha — Wave 42 Module V6: Kira-StreamUX
 *
 * Zero-allocation streaming token & barge-in UX pacing engine.
 * Pure ISO C11, 0 B static .bss, zero malloc/free, zero libm.
 */

#include "kira_w42_stream_ux.h"

#include <string.h>

/* Returns the length (0..3) of an incomplete trailing UTF-8 multibyte sequence
 * at the end of data[0..len-1]. Complete sequences, ASCII, and ill-formed
 * prefixes that can never complete return 0 so invalid bytes are never stuck. */
static uint8_t kira_w42_stream_ux_utf8_tail_len(const uint8_t *data, size_t len) {
    if (!data || len == 0u) {
        return 0u;
    }

    if (data[len - 1u] < 0x80u) {
        return 0u;
    }

    size_t cont = 0u;
    while (cont < len && cont < 3u && (data[len - 1u - cont] & 0xC0u) == 0x80u) {
        cont++;
    }

    if (cont == len) {
        /* Only continuation bytes present with no lead byte. */
        return 0u;
    }

    size_t  lead_idx = len - 1u - cont;
    uint8_t lead     = data[lead_idx];
    size_t  avail    = cont + 1u;
    size_t  expected = 0u;

    if (lead >= 0xC2u && lead <= 0xDFu) {
        expected = 2u;
    } else if (lead >= 0xE0u && lead <= 0xEFu) {
        expected = 3u;
    } else if (lead >= 0xF0u && lead <= 0xF4u) {
        expected = 4u;
    } else {
        return 0u;
    }

    /* Validate second-byte RFC 3629 range constraints when available. */
    if (avail >= 2u) {
        uint8_t b1 = data[lead_idx + 1u];
        if (lead == 0xE0u && b1 < 0xA0u) {
            return 0u;
        }
        if (lead == 0xEDu && b1 > 0x9Fu) {
            return 0u;
        }
        if (lead == 0xF0u && b1 < 0x90u) {
            return 0u;
        }
        if (lead == 0xF4u && b1 > 0x8Fu) {
            return 0u;
        }
    }

    if (avail < expected) {
        return (uint8_t)avail;
    }
    return 0u;
}

void kira_w42_stream_ux_init(kira_w42_stream_ctx_t *ctx,
                             uint64_t start_us,
                             uint64_t barge_gen) {
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->start_us     = start_us;
    ctx->barge_in_gen = barge_gen;
}

int kira_w42_stream_ux_push(kira_w42_stream_ctx_t *ctx,
                            const uint8_t *bytes,
                            size_t len,
                            uint64_t now_us,
                            uint8_t *out_flush,
                            size_t out_cap,
                            size_t *out_written) {
    if (out_written) {
        *out_written = 0u;
    }
    if (!ctx || !out_written) {
        return KIRA_W42_STREAM_UX_ERR_INVAL;
    }
    if (ctx->cancelled) {
        return KIRA_W42_STREAM_UX_ERR_CANCELLED;
    }
    if (len > 0u && !bytes) {
        return KIRA_W42_STREAM_UX_ERR_INVAL;
    }
    if (ctx->buf_len > KIRA_W42_STREAM_UX_BUF_CAP ||
        len > (size_t)(KIRA_W42_STREAM_UX_BUF_CAP - ctx->buf_len)) {
        return KIRA_W42_STREAM_UX_ERR_OVERFLOW;
    }

    if (len > 0u) {
        memcpy(ctx->buf + ctx->buf_len, bytes, len);
        ctx->buf_len = (uint16_t)(ctx->buf_len + len);

        if (ctx->total_tokens == 0u) {
            ctx->first_tok_us = now_us;
            ctx->last_tok_us  = now_us;
            ctx->ttft_us      = (now_us >= ctx->start_us)
                                    ? (now_us - ctx->start_us)
                                    : 0u;
            ctx->total_us     = 0u;
        } else {
            if (now_us >= ctx->last_tok_us) {
                ctx->total_us += (now_us - ctx->last_tok_us);
                ctx->last_tok_us = now_us;
            }
        }
        ctx->total_tokens++;
    }

    uint8_t tail = kira_w42_stream_ux_utf8_tail_len(ctx->buf, (size_t)ctx->buf_len);
    size_t  complete_len = (size_t)ctx->buf_len - (size_t)tail;
    size_t  emit_len = 0u;

    if (out_flush && out_cap > 0u && complete_len > 0u) {
        if (complete_len <= out_cap) {
            emit_len = complete_len;
        } else {
            /* Clamp to out_cap without splitting a UTF-8 codepoint boundary. */
            uint8_t cut_tail = kira_w42_stream_ux_utf8_tail_len(ctx->buf, out_cap);
            emit_len = out_cap - (size_t)cut_tail;
        }

        if (emit_len > 0u) {
            memcpy(out_flush, ctx->buf, emit_len);
            size_t rem = (size_t)ctx->buf_len - emit_len;
            if (rem > 0u) {
                memmove(ctx->buf, ctx->buf + emit_len, rem);
            }
            ctx->buf_len = (uint16_t)rem;
            *out_written = emit_len;
        }
    }

    ctx->utf8_tail_len = kira_w42_stream_ux_utf8_tail_len(ctx->buf, (size_t)ctx->buf_len);
    return KIRA_W42_STREAM_UX_OK;
}

bool kira_w42_stream_ux_barge_in(kira_w42_stream_ctx_t *ctx,
                                 uint64_t new_gen) {
    if (!ctx || new_gen <= ctx->barge_in_gen) {
        return false;
    }
    ctx->barge_in_gen  = new_gen;
    ctx->cancelled     = true;
    ctx->buf_len       = 0u;
    ctx->utf8_tail_len = 0u;
    memset(ctx->buf, 0, sizeof(ctx->buf));
    return true;
}

uint64_t kira_w42_stream_ux_tpot_us(const kira_w42_stream_ctx_t *ctx) {
    if (!ctx || ctx->total_tokens < 2u) {
        return 0u;
    }
    return ctx->total_us / (ctx->total_tokens - 1u);
}

int kira_w42_stream_ux_selftest(void) {
    kira_w42_stream_ctx_t ctx;
    uint8_t out[64]; memset(out, 0, sizeof(out));
    uint8_t big_buf[KIRA_W42_STREAM_UX_BUF_CAP + 1u];
    size_t  written = 0u;
    int     rc;

    /* 1. Init invariants & null-safety */
    kira_w42_stream_ux_init(&ctx, 1000u, 10u);
    if (ctx.start_us != 1000u || ctx.barge_in_gen != 10u ||
        ctx.cancelled || ctx.buf_len != 0u || ctx.utf8_tail_len != 0u ||
        ctx.ttft_us != 0u || ctx.total_tokens != 0u || ctx.total_us != 0u) {
        return -1;
    }
    if (kira_w42_stream_ux_tpot_us(&ctx) != 0u ||
        kira_w42_stream_ux_tpot_us(NULL) != 0u) {
        return -2;
    }
    if (kira_w42_stream_ux_push(NULL, out, 1u, 1100u, out, sizeof(out), &written) !=
        KIRA_W42_STREAM_UX_ERR_INVAL) {
        return -3;
    }
    if (kira_w42_stream_ux_push(&ctx, NULL, 1u, 1100u, out, sizeof(out), &written) !=
        KIRA_W42_STREAM_UX_ERR_INVAL) {
        return -4;
    }

    /* 2. ASCII streaming, TTFT, and TPOT pacing math */
    const uint8_t tok1[] = { 'H', 'e', 'l', 'l', 'o', ' ' };
    const uint8_t tok2[] = { 'K', 'i', 'r', 'a' };
    const uint8_t tok3[] = { '!' };

    rc = kira_w42_stream_ux_push(&ctx, tok1, sizeof(tok1), 1250u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != sizeof(tok1) ||
        memcmp(out, tok1, sizeof(tok1)) != 0 ||
        ctx.ttft_us != 250u || ctx.total_tokens != 1u ||
        kira_w42_stream_ux_tpot_us(&ctx) != 0u) {
        return -5;
    }

    rc = kira_w42_stream_ux_push(&ctx, tok2, sizeof(tok2), 1280u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != sizeof(tok2) ||
        memcmp(out, tok2, sizeof(tok2)) != 0 ||
        ctx.total_tokens != 2u || ctx.total_us != 30u ||
        kira_w42_stream_ux_tpot_us(&ctx) != 30u) {
        return -6;
    }

    rc = kira_w42_stream_ux_push(&ctx, tok3, sizeof(tok3), 1350u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 1u || out[0] != '!' ||
        ctx.total_tokens != 3u || ctx.total_us != 100u ||
        kira_w42_stream_ux_tpot_us(&ctx) != 50u) {
        return -7;
    }

    /* 3. UTF-8 2-byte (U+00E9), 3-byte (U+20B9), 4-byte (U+1F680) split boundary */
    const uint8_t u2_a[] = { 0xC3u };
    const uint8_t u2_b[] = { 0xA9u };
    rc = kira_w42_stream_ux_push(&ctx, u2_a, 1u, 1400u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 0u || ctx.utf8_tail_len != 1u) {
        return -8;
    }
    rc = kira_w42_stream_ux_push(&ctx, u2_b, 1u, 1410u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 2u ||
        out[0] != 0xC3u || out[1] != 0xA9u || ctx.utf8_tail_len != 0u) {
        return -9;
    }

    const uint8_t u3_a[] = { 'O', 'K', 0xE2u };
    const uint8_t u3_b[] = { 0x82u };
    const uint8_t u3_c[] = { 0xB9u };
    rc = kira_w42_stream_ux_push(&ctx, u3_a, sizeof(u3_a), 1420u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 2u ||
        out[0] != 'O' || out[1] != 'K' || ctx.utf8_tail_len != 1u) {
        return -10;
    }
    rc = kira_w42_stream_ux_push(&ctx, u3_b, 1u, 1430u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 0u || ctx.utf8_tail_len != 2u) {
        return -11;
    }
    rc = kira_w42_stream_ux_push(&ctx, u3_c, 1u, 1440u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 3u ||
        out[0] != 0xE2u || out[1] != 0x82u || out[2] != 0xB9u ||
        ctx.utf8_tail_len != 0u) {
        return -12;
    }

    const uint8_t u4_a[] = { 0xF0u };
    const uint8_t u4_b[] = { 0x9Fu, 0x9Au };
    const uint8_t u4_c[] = { 0x80u };
    rc = kira_w42_stream_ux_push(&ctx, u4_a, 1u, 1450u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 0u || ctx.utf8_tail_len != 1u) {
        return -13;
    }
    rc = kira_w42_stream_ux_push(&ctx, u4_b, 2u, 1460u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 0u || ctx.utf8_tail_len != 3u) {
        return -14;
    }
    rc = kira_w42_stream_ux_push(&ctx, u4_c, 1u, 1470u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 4u ||
        out[0] != 0xF0u || out[1] != 0x9Fu || out[2] != 0x9Au || out[3] != 0x80u ||
        ctx.utf8_tail_len != 0u) {
        return -15;
    }

    /* 4. Small out_cap must not split a multibyte UTF-8 sequence */
    const uint8_t mixed[] = { 'A', 0xF0u, 0x9Fu, 0x9Au, 0x80u };
    rc = kira_w42_stream_ux_push(&ctx, mixed, sizeof(mixed), 1480u, out, 3u, &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 1u || out[0] != 'A' || ctx.buf_len != 4u) {
        return -16;
    }
    rc = kira_w42_stream_ux_push(&ctx, NULL, 0u, 1490u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || written != 4u ||
        out[0] != 0xF0u || out[3] != 0x80u || ctx.buf_len != 0u) {
        return -17;
    }

    /* 5. Overflow guard (> 512 B staging capacity) */
    memset(big_buf, 'x', sizeof(big_buf));
    if (kira_w42_stream_ux_push(&ctx, big_buf, sizeof(big_buf),
                                1500u, out, sizeof(out), &written) !=
        KIRA_W42_STREAM_UX_ERR_OVERFLOW) {
        return -18;
    }

    /* 6. Monotonic barge-in generation fence & tail clearing */
    rc = kira_w42_stream_ux_push(&ctx, u4_a, 1u, 1510u, out, sizeof(out), &written);
    if (rc != KIRA_W42_STREAM_UX_OK || ctx.buf_len != 1u || ctx.utf8_tail_len != 1u) {
        return -19;
    }
    if (kira_w42_stream_ux_barge_in(&ctx, 10u) ||
        kira_w42_stream_ux_barge_in(&ctx, 9u) ||
        ctx.cancelled) {
        return -20;
    }
    if (!kira_w42_stream_ux_barge_in(&ctx, 11u) ||
        !ctx.cancelled || ctx.barge_in_gen != 11u ||
        ctx.buf_len != 0u || ctx.utf8_tail_len != 0u || ctx.buf[0] != 0u) {
        return -21;
    }
    if (kira_w42_stream_ux_push(&ctx, tok3, 1u, 1520u, out, sizeof(out), &written) !=
            KIRA_W42_STREAM_UX_ERR_CANCELLED ||
        written != 0u) {
        return -22;
    }

    return 0;
}
