#include "kira_w42_bitpack158.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Multiplier-free base-3 unpack of a validated byte in [0, 242].
 * Produces 5 trits in {-1, 0, +1} using only threshold compares and subtracts.
 */
static void kira_w42_bitpack158_unpack5_unchecked(uint8_t packed,
                                                  int8_t out_trits[5]) {
    unsigned int v = (unsigned int)packed;

    if (v >= 162U) {
        out_trits[4] = 1;
        v -= 162U;
    } else if (v >= 81U) {
        out_trits[4] = 0;
        v -= 81U;
    } else {
        out_trits[4] = -1;
    }

    if (v >= 54U) {
        out_trits[3] = 1;
        v -= 54U;
    } else if (v >= 27U) {
        out_trits[3] = 0;
        v -= 27U;
    } else {
        out_trits[3] = -1;
    }

    if (v >= 18U) {
        out_trits[2] = 1;
        v -= 18U;
    } else if (v >= 9U) {
        out_trits[2] = 0;
        v -= 9U;
    } else {
        out_trits[2] = -1;
    }

    if (v >= 6U) {
        out_trits[1] = 1;
        v -= 6U;
    } else if (v >= 3U) {
        out_trits[1] = 0;
        v -= 3U;
    } else {
        out_trits[1] = -1;
    }

    if (v >= 2U) {
        out_trits[0] = 1;
    } else if (v >= 1U) {
        out_trits[0] = 0;
    } else {
        out_trits[0] = -1;
    }
}

int kira_w42_bitpack158_pack5(const int8_t trits[5], uint8_t *out_byte) {
    unsigned int acc = 0U;

    if (trits == NULL || out_byte == NULL) {
        return -1;
    }

    for (size_t idx = 5U; idx > 0U; --idx) {
        int8_t t = trits[idx - 1U];
        unsigned int digit;

        if (t < -1 || t > 1) {
            return -1;
        }
        digit = (unsigned int)((int)t + 1);
        acc = (acc << 1U) + acc + digit;
    }

    *out_byte = (uint8_t)acc;
    return 0;
}

int kira_w42_bitpack158_unpack5(uint8_t packed, int8_t out_trits[5]) {
    if (out_trits == NULL) {
        return -1;
    }
    if ((unsigned int)packed > KIRA_W42_BITPACK158_MAX_PACKED) {
        for (size_t i = 0U; i < KIRA_W42_BITPACK158_TRITS_PER_BYTE; ++i) {
            out_trits[i] = 0;
        }
        return -1;
    }

    kira_w42_bitpack158_unpack5_unchecked(packed, out_trits);
    return 0;
}

int kira_w42_bitpack158_dot_i8(const uint8_t *packed_weights,
                               const int8_t *act_i8,
                               size_t n_weights,
                               int64_t *out_acc) {
    int64_t acc = 0;
    size_t full_bytes;
    size_t rem;
    size_t w_idx = 0U;

    if (packed_weights == NULL || act_i8 == NULL || out_acc == NULL) {
        return -1;
    }

    /* Guard against signed int64_t accumulator overflow (max |act_i8| == 128). */
    if ((uint64_t)n_weights > (uint64_t)(INT64_MAX / 128)) {
        *out_acc = 0;
        return -1;
    }

    full_bytes = n_weights / KIRA_W42_BITPACK158_TRITS_PER_BYTE;
    rem = n_weights % KIRA_W42_BITPACK158_TRITS_PER_BYTE;

    for (size_t b = 0U; b < full_bytes; ++b) {
        uint8_t byte_val = packed_weights[b];
        int8_t trits[5];

        if ((unsigned int)byte_val > KIRA_W42_BITPACK158_MAX_PACKED) {
            *out_acc = 0;
            return -1;
        }

        kira_w42_bitpack158_unpack5_unchecked(byte_val, trits);

        for (size_t k = 0U; k < KIRA_W42_BITPACK158_TRITS_PER_BYTE; ++k) {
            int8_t t = trits[k];
            if (t > 0) {
                acc += (int64_t)act_i8[w_idx];
            } else if (t < 0) {
                acc -= (int64_t)act_i8[w_idx];
            }
            ++w_idx;
        }
    }

    if (rem > 0U) {
        uint8_t byte_val = packed_weights[full_bytes];
        int8_t trits[5];

        if ((unsigned int)byte_val > KIRA_W42_BITPACK158_MAX_PACKED) {
            *out_acc = 0;
            return -1;
        }

        kira_w42_bitpack158_unpack5_unchecked(byte_val, trits);

        for (size_t k = 0U; k < rem; ++k) {
            int8_t t = trits[k];
            if (t > 0) {
                acc += (int64_t)act_i8[w_idx];
            } else if (t < 0) {
                acc -= (int64_t)act_i8[w_idx];
            }
            ++w_idx;
        }
    }

    *out_acc = acc;
    return 0;
}

int kira_w42_bitpack158_verify_gguf_tensor(uint64_t n_elems,
                                           uint64_t byte_len,
                                           uint64_t alignment) {
    uint64_t raw_bytes;
    uint64_t mask;
    uint64_t aligned_bytes;

    if (n_elems == 0ULL) {
        return -1;
    }

    /* Alignment must be a non-zero power of 2. */
    if (alignment == 0ULL || (alignment & (alignment - 1ULL)) != 0ULL) {
        return -1;
    }

    /* Overflow-safe ceil(n_elems / 5). */
    raw_bytes = (n_elems / (uint64_t)KIRA_W42_BITPACK158_TRITS_PER_BYTE) +
                ((n_elems % (uint64_t)KIRA_W42_BITPACK158_TRITS_PER_BYTE) != 0ULL ? 1ULL : 0ULL);

    mask = alignment - 1ULL;
    if (raw_bytes > UINT64_MAX - mask) {
        return -1;
    }
    aligned_bytes = (raw_bytes + mask) & ~mask;

    if ((byte_len & mask) != 0ULL) {
        return -1;
    }
    if (byte_len < aligned_bytes) {
        return -1;
    }

    return 0;
}

int kira_w42_bitpack158_selftest(void) {
    int8_t trits[5];
    uint8_t packed = 0U;

    /* 1. Exhaustive bijection over all 243 valid states (0..242). */
    for (unsigned int b = 0U; b <= KIRA_W42_BITPACK158_MAX_PACKED; ++b) {
        uint8_t repacked = 0U;
        if (kira_w42_bitpack158_unpack5((uint8_t)b, trits) != 0) {
            return -1;
        }
        for (size_t i = 0U; i < KIRA_W42_BITPACK158_TRITS_PER_BYTE; ++i) {
            if (trits[i] < -1 || trits[i] > 1) {
                return -2;
            }
        }
        if (kira_w42_bitpack158_pack5(trits, &repacked) != 0) {
            return -3;
        }
        if ((unsigned int)repacked != b) {
            return -4;
        }
    }

    /* 2. Canonical boundary encodings. */
    {
        const int8_t all_neg[5] = { -1, -1, -1, -1, -1 };
        const int8_t all_zero[5] = { 0, 0, 0, 0, 0 };
        const int8_t all_pos[5] = { 1, 1, 1, 1, 1 };

        if (kira_w42_bitpack158_pack5(all_neg, &packed) != 0 || packed != 0U) {
            return -5;
        }
        if (kira_w42_bitpack158_pack5(all_zero, &packed) != 0 || packed != 121U) {
            return -6;
        }
        if (kira_w42_bitpack158_pack5(all_pos, &packed) != 0 || packed != 242U) {
            return -7;
        }
    }

    /* 3. Fail-closed invalid inputs for pack5 and unpack5. */
    for (unsigned int b = KIRA_W42_BITPACK158_MAX_PACKED + 1U; b <= 255U; ++b) {
        if (kira_w42_bitpack158_unpack5((uint8_t)b, trits) != -1) {
            return -8;
        }
    }
    {
        const int8_t bad_lo[5] = { 0, -2, 0, 0, 0 };
        const int8_t bad_hi[5] = { 0, 0, 2, 0, 0 };
        const int8_t bad_min[5] = { INT8_MIN, 0, 0, 0, 0 };
        const int8_t bad_max[5] = { 0, 0, 0, 0, INT8_MAX };

        if (kira_w42_bitpack158_pack5(bad_lo, &packed) != -1 ||
            kira_w42_bitpack158_pack5(bad_hi, &packed) != -1 ||
            kira_w42_bitpack158_pack5(bad_min, &packed) != -1 ||
            kira_w42_bitpack158_pack5(bad_max, &packed) != -1) {
            return -9;
        }
        if (kira_w42_bitpack158_pack5(NULL, &packed) != -1 ||
            kira_w42_bitpack158_pack5(bad_lo, NULL) != -1 ||
            kira_w42_bitpack158_unpack5(0U, NULL) != -1) {
            return -10;
        }
    }

    /* 4. Multiplier-free dot product (full blocks + partial tail + INT8_MIN). */
    {
        const int8_t w_blk0[5] = { 1, -1, 0, 1, -1 };
        const int8_t w_blk1[5] = { -1, 1, 1, 0, -1 };
        const int8_t w_blk2[5] = { 1, -1, 1, 1, 1 }; /* only first 2 used */
        const int8_t acts[12] = {
            10, -20, 127, -128, 5,
            -128, 127, 3, -99, 42,
            11, -128
        };
        uint8_t w_bytes[3];
        int64_t acc = 0;
        /*
         * Expected:
         * blk0: (+10) - (-20) + 0 + (-128) - (5) = 10 + 20 - 128 - 5 = -103
         * blk1: -(-128) + 127 + 3 + 0 - 42       = 128 + 127 + 3 - 42 = 216
         * blk2: (+11) - (-128)                   = 11 + 128 = 139
         * Total: -103 + 216 + 139 = 252
         */
        if (kira_w42_bitpack158_pack5(w_blk0, &w_bytes[0]) != 0 ||
            kira_w42_bitpack158_pack5(w_blk1, &w_bytes[1]) != 0 ||
            kira_w42_bitpack158_pack5(w_blk2, &w_bytes[2]) != 0) {
            return -11;
        }
        if (kira_w42_bitpack158_dot_i8(w_bytes, acts, 12U, &acc) != 0 || acc != 252) {
            return -12;
        }

        /* Zero weights with valid pointers. */
        if (kira_w42_bitpack158_dot_i8(w_bytes, acts, 0U, &acc) != 0 || acc != 0) {
            return -13;
        }

        /* Invalid packed byte in body and tail. */
        w_bytes[1] = 243U;
        if (kira_w42_bitpack158_dot_i8(w_bytes, acts, 12U, &acc) != -1) {
            return -14;
        }
        w_bytes[1] = 121U;
        w_bytes[2] = 255U;
        if (kira_w42_bitpack158_dot_i8(w_bytes, acts, 12U, &acc) != -1) {
            return -15;
        }

        /* NULL argument rejection. */
        if (kira_w42_bitpack158_dot_i8(NULL, acts, 12U, &acc) != -1 ||
            kira_w42_bitpack158_dot_i8(w_bytes, NULL, 12U, &acc) != -1 ||
            kira_w42_bitpack158_dot_i8(w_bytes, acts, 12U, NULL) != -1) {
            return -16;
        }
    }

    /* 5. Overflow-safe GGUF v3 tensor size & alignment verification. */
    if (kira_w42_bitpack158_verify_gguf_tensor(10ULL, 32ULL, 32ULL) != 0 ||
        kira_w42_bitpack158_verify_gguf_tensor(160ULL, 32ULL, 32ULL) != 0 ||
        kira_w42_bitpack158_verify_gguf_tensor(161ULL, 64ULL, 32ULL) != 0 ||
        kira_w42_bitpack158_verify_gguf_tensor(5ULL, 1ULL, 1ULL) != 0) {
        return -17;
    }
    if (kira_w42_bitpack158_verify_gguf_tensor(0ULL, 32ULL, 32ULL) != -1 ||
        kira_w42_bitpack158_verify_gguf_tensor(161ULL, 32ULL, 32ULL) != -1 ||
        kira_w42_bitpack158_verify_gguf_tensor(10ULL, 2ULL, 32ULL) != -1 ||
        kira_w42_bitpack158_verify_gguf_tensor(10ULL, 33ULL, 32ULL) != -1 ||
        kira_w42_bitpack158_verify_gguf_tensor(10ULL, 32ULL, 0ULL) != -1 ||
        kira_w42_bitpack158_verify_gguf_tensor(10ULL, 32ULL, 24ULL) != -1) {
        return -18;
    }
    /* Near-UINT64_MAX overflow check: ceil(UINT64_MAX / 5) = 3689348814741910323,
     * aligned up to 32 = 3689348814741910336. */
    if (kira_w42_bitpack158_verify_gguf_tensor(UINT64_MAX,
                                               3689348814741910336ULL,
                                               32ULL) != 0 ||
        kira_w42_bitpack158_verify_gguf_tensor(UINT64_MAX,
                                               3689348814741910304ULL,
                                               32ULL) != -1 ||
        kira_w42_bitpack158_verify_gguf_tensor(UINT64_MAX,
                                               UINT64_MAX,
                                               32ULL) != -1) {
        return -19;
    }

    return 0;
}
