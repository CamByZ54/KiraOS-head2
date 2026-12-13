#include "kira_lz4.h"

#include <string.h>

/*
 * KiraOS v0.9.0 Clean-Room LZ4 Block Compressor & Decompressor
 * Pure C11, 100% self-contained, zero external libraries.
 */

#define KIRA_LZ4_HASH_LOG    12U
#define KIRA_LZ4_HASH_SIZE   (1U << KIRA_LZ4_HASH_LOG)
#define KIRA_LZ4_SKIP_SHIFT  6U

static inline uint32_t lz4_read32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t lz4_hash4(uint32_t seq)
{
    return (seq * 2654435761U) >> (32U - KIRA_LZ4_HASH_LOG);
}

static int lz4_write_len_ext(uint8_t **op_ptr, const uint8_t *dst_end,
                             size_t len)
{
    uint8_t *op = *op_ptr;

    while (len >= 255U) {
        if (op >= dst_end) {
            return KIRA_LZ4_ERR_DST_TOO_SMALL;
        }
        *op++ = 255U;
        len -= 255U;
    }

    if (op >= dst_end) {
        return KIRA_LZ4_ERR_DST_TOO_SMALL;
    }
    *op++ = (uint8_t)len;
    *op_ptr = op;
    return KIRA_LZ4_OK;
}

static int lz4_read_len_ext(const uint8_t **ip_ptr, const uint8_t *src_end,
                            size_t *len_ptr)
{
    const uint8_t *ip = *ip_ptr;
    size_t len = *len_ptr;
    uint8_t byte;

    do {
        if (ip >= src_end) {
            return KIRA_LZ4_ERR_CORRUPT;
        }
        byte = *ip++;
        if (len > SIZE_MAX - (size_t)byte) {
            return KIRA_LZ4_ERR_CORRUPT;
        }
        len += (size_t)byte;
    } while (byte == 255U);

    *ip_ptr = ip;
    *len_ptr = len;
    return KIRA_LZ4_OK;
}

size_t kira_lz4_compress_bound(size_t src_len)
{
    if (src_len == 0U || src_len > KIRA_LZ4_MAX_INPUT_SIZE) {
        return 0U;
    }
    return src_len + (src_len / 255U) + 16U;
}

int kira_lz4_compress(const uint8_t *src, size_t src_len,
                      uint8_t *dst, size_t dst_cap,
                      size_t *out_len)
{
    if (out_len == NULL) {
        return KIRA_LZ4_ERR_ARGS;
    }
    *out_len = 0U;

    if (src_len == 0U) {
        return KIRA_LZ4_OK;
    }
    if (src == NULL || dst == NULL) {
        return KIRA_LZ4_ERR_ARGS;
    }
    if (src_len > KIRA_LZ4_MAX_INPUT_SIZE) {
        return KIRA_LZ4_ERR_OVERFLOW;
    }
    if (dst_cap == 0U) {
        return KIRA_LZ4_ERR_DST_TOO_SMALL;
    }

    const uint8_t *const src_end = src + src_len;
    const uint8_t *ip = src;
    const uint8_t *anchor = src;

    uint8_t *op = dst;
    const uint8_t *const dst_end = dst + dst_cap;

    if (src_len >= (size_t)KIRA_LZ4_MF_LIMIT + 1U) {
        /* 1-based input offsets so 0 unambiguously denotes an empty slot */
        uint32_t hash_table[KIRA_LZ4_HASH_SIZE];
        memset(hash_table, 0, sizeof(hash_table));

        const uint8_t *const mflimit = src_end - KIRA_LZ4_MF_LIMIT;
        const uint8_t *const matchlimit = src_end - KIRA_LZ4_LAST_LITERALS;

        hash_table[lz4_hash4(lz4_read32(ip))] = 1U;
        ++ip;

        while (ip < mflimit) {
            const uint8_t *match = NULL;
            size_t step = 1U;
            size_t search_match_nb = (size_t)1U << KIRA_LZ4_SKIP_SHIFT;

            while (ip < mflimit) {
                uint32_t seq = lz4_read32(ip);
                uint32_t h = lz4_hash4(seq);
                uint32_t ref_idx = hash_table[h];
                hash_table[h] = (uint32_t)(ip - src) + 1U;

                if (ref_idx != 0U) {
                    const uint8_t *cand = src + (size_t)(ref_idx - 1U);
                    size_t dist = (size_t)(ip - cand);
                    if (dist > 0U && dist <= KIRA_LZ4_MAX_OFFSET &&
                        lz4_read32(cand) == seq) {
                        match = cand;
                        break;
                    }
                }

                ip += step;
                step = (search_match_nb++) >> KIRA_LZ4_SKIP_SHIFT;
            }

            if (match == NULL) {
                break;
            }

            /* Extend match backwards toward anchor to maximize savings */
            while (ip > anchor && match > src && ip[-1] == match[-1]) {
                --ip;
                --match;
            }

            /* Extend match forwards up to matchlimit (supports overlap/RLE) */
            size_t match_len = KIRA_LZ4_MIN_MATCH;
            while (ip + match_len < matchlimit &&
                   match[match_len] == ip[match_len]) {
                ++match_len;
            }

            /* Reserve token byte */
            if (op >= dst_end) {
                return KIRA_LZ4_ERR_DST_TOO_SMALL;
            }
            uint8_t *token = op++;

            /* Encode literal length */
            size_t lit_len = (size_t)(ip - anchor);
            if (lit_len >= 15U) {
                *token = 0xF0U;
                int rc = lz4_write_len_ext(&op, dst_end, lit_len - 15U);
                if (rc != KIRA_LZ4_OK) {
                    return rc;
                }
            } else {
                *token = (uint8_t)(lit_len << 4);
            }

            /* Copy literals */
            if (lit_len > (size_t)(dst_end - op)) {
                return KIRA_LZ4_ERR_DST_TOO_SMALL;
            }
            if (lit_len > 0U) {
                memcpy(op, anchor, lit_len);
                op += lit_len;
            }

            /* Encode 16-bit little-endian back-reference offset */
            if ((size_t)(dst_end - op) < 2U) {
                return KIRA_LZ4_ERR_DST_TOO_SMALL;
            }
            uint16_t offset = (uint16_t)(ip - match);
            *op++ = (uint8_t)(offset & 0xFFU);
            *op++ = (uint8_t)((offset >> 8) & 0xFFU);

            /* Encode match length minus MIN_MATCH */
            size_t ml_code = match_len - KIRA_LZ4_MIN_MATCH;
            if (ml_code >= 15U) {
                *token |= 0x0FU;
                int rc = lz4_write_len_ext(&op, dst_end, ml_code - 15U);
                if (rc != KIRA_LZ4_OK) {
                    return rc;
                }
            } else {
                *token |= (uint8_t)ml_code;
            }

            /* Advance past matched bytes */
            ip += match_len;
            anchor = ip;

            if (ip >= mflimit) {
                break;
            }

            /* Seed hash table with position just before current ip */
            hash_table[lz4_hash4(lz4_read32(ip - 2))] =
                (uint32_t)((ip - 2) - src) + 1U;
        }
    }

    /* Emit mandatory final literal-only sequence */
    size_t last_lits = (size_t)(src_end - anchor);
    if (op >= dst_end) {
        return KIRA_LZ4_ERR_DST_TOO_SMALL;
    }
    if (last_lits >= 15U) {
        *op++ = 0xF0U;
        int rc = lz4_write_len_ext(&op, dst_end, last_lits - 15U);
        if (rc != KIRA_LZ4_OK) {
            return rc;
        }
    } else {
        *op++ = (uint8_t)(last_lits << 4);
    }

    if (last_lits > (size_t)(dst_end - op)) {
        return KIRA_LZ4_ERR_DST_TOO_SMALL;
    }
    memcpy(op, anchor, last_lits);
    op += last_lits;

    *out_len = (size_t)(op - dst);
    return KIRA_LZ4_OK;
}

int kira_lz4_decompress_bounded(const uint8_t *src, size_t src_len,
                                uint8_t *dst, size_t dst_cap,
                                size_t max_output_bytes,
                                uint32_t max_ratio,
                                size_t *out_len)
{
    if (out_len == NULL) {
        return KIRA_LZ4_ERR_ARGS;
    }
    *out_len = 0U;

    if (src_len == 0U) {
        return KIRA_LZ4_OK;
    }
    if (src == NULL || dst == NULL) {
        return KIRA_LZ4_ERR_ARGS;
    }

    /* Compute effective decompression-bomb ceiling (overflow-safe) */
    int has_bomb_limit = 0;
    size_t bomb_limit = SIZE_MAX;
    if (max_output_bytes > 0U) {
        bomb_limit = max_output_bytes;
        has_bomb_limit = 1;
    }
    if (max_ratio > 0U) {
        size_t ratio_limit = SIZE_MAX;
        if (src_len <= SIZE_MAX / (size_t)max_ratio) {
            ratio_limit = src_len * (size_t)max_ratio;
        }
        if (ratio_limit < bomb_limit) {
            bomb_limit = ratio_limit;
        }
        has_bomb_limit = 1;
    }

    const uint8_t *ip = src;
    const uint8_t *const src_end = src + src_len;
    uint8_t *op = dst;
    uint8_t *const dst_end = dst + dst_cap;

    for (;;) {
        /* A valid LZ4 block must end after literals, never right after a match */
        if (ip >= src_end) {
            return KIRA_LZ4_ERR_CORRUPT;
        }
        uint8_t token = *ip++;

        /* 1. Decode literal length */
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15U) {
            int rc = lz4_read_len_ext(&ip, src_end, &lit_len);
            if (rc != KIRA_LZ4_OK) {
                return rc;
            }
        }

        /* 2. Bounds-check and copy literals */
        if (lit_len > (size_t)(src_end - ip)) {
            return KIRA_LZ4_ERR_CORRUPT;
        }
        if (has_bomb_limit) {
            size_t written = (size_t)(op - dst);
            if (written > bomb_limit || lit_len > bomb_limit - written) {
                return KIRA_LZ4_ERR_BOMB;
            }
        }
        if (lit_len > (size_t)(dst_end - op)) {
            return KIRA_LZ4_ERR_DST_TOO_SMALL;
        }
        if (lit_len > 0U) {
            memcpy(op, ip, lit_len);
            ip += lit_len;
            op += lit_len;
        }

        /* 3. End-of-block check: final sequence stops immediately after literals */
        if (ip == src_end) {
            if ((token & 0x0FU) != 0U) {
                return KIRA_LZ4_ERR_CORRUPT;
            }
            break;
        }

        /* 4. Decode 16-bit little-endian offset */
        if ((size_t)(src_end - ip) < 2U) {
            return KIRA_LZ4_ERR_CORRUPT;
        }
        uint16_t offset = (uint16_t)((uint16_t)ip[0] | ((uint16_t)ip[1] << 8));
        ip += 2U;

        if (offset == 0U || (size_t)offset > (size_t)(op - dst)) {
            return KIRA_LZ4_ERR_CORRUPT;
        }

        /* 5. Decode match length */
        size_t match_len = (size_t)(token & 0x0FU) + KIRA_LZ4_MIN_MATCH;
        if ((token & 0x0FU) == 15U) {
            int rc = lz4_read_len_ext(&ip, src_end, &match_len);
            if (rc != KIRA_LZ4_OK) {
                return rc;
            }
        }

        /* 6. Enforce bomb limits before dst capacity, then copy match */
        if (has_bomb_limit) {
            size_t written = (size_t)(op - dst);
            if (written > bomb_limit || match_len > bomb_limit - written) {
                return KIRA_LZ4_ERR_BOMB;
            }
        }
        if (match_len > (size_t)(dst_end - op)) {
            return KIRA_LZ4_ERR_DST_TOO_SMALL;
        }

        const uint8_t *match = op - (size_t)offset;
        if ((size_t)offset >= match_len) {
            memcpy(op, match, match_len);
        } else {
            for (size_t i = 0U; i < match_len; ++i) {
                op[i] = match[i];
            }
        }
        op += match_len;
    }

    *out_len = (size_t)(op - dst);
    return KIRA_LZ4_OK;
}

int kira_lz4_decompress(const uint8_t *src, size_t src_len,
                        uint8_t *dst, size_t dst_cap,
                        size_t *out_len)
{
    return kira_lz4_decompress_bounded(src, src_len, dst, dst_cap,
                                       0U, 0U, out_len);
}
