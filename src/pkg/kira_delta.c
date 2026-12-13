/*
 * KiraOS v1.9.0 Binary Delta Patch Encoder & Applier (OTA Updates)
 * Pure C11, 100% self-contained, zero external dependencies, zero heap allocations.
 */

#include "kira_delta.h"

#include <string.h>

/* Encoder tuning constants */
#define KIRA_DELTA_MIN_MATCH      8U
#define KIRA_DELTA_HASH_BITS      12U
#define KIRA_DELTA_HASH_SIZE      (1U << KIRA_DELTA_HASH_BITS) /* 4096 buckets */
#define KIRA_DELTA_HASH_MASK      (KIRA_DELTA_HASH_SIZE - 1U)
#define KIRA_DELTA_HASH_EMPTY     0xFFFFFFFFU
#define KIRA_DELTA_MAX_INDEX_STEP 1048576U /* Stride 1 up to 1 MiB */

/* ---- Little-endian serialization helpers ---- */

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static void write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

/* ---- Unsigned LEB128 varint codec (32-bit values, 1..5 bytes) ---- */

static int write_uleb128(uint8_t *buf, size_t cap, size_t *pos, uint32_t val) {
    size_t p = *pos;
    do {
        if (p >= cap) {
            return KIRA_DELTA_ERR_BUFSIZE;
        }
        uint8_t byte = (uint8_t)(val & 0x7FU);
        val >>= 7U;
        if (val != 0U) {
            byte |= 0x80U;
        }
        buf[p++] = byte;
    } while (val != 0U);
    *pos = p;
    return KIRA_DELTA_OK;
}

static int read_uleb128(const uint8_t *buf, size_t end, size_t *pos, uint32_t *val_out) {
    uint32_t result = 0U;
    uint32_t shift  = 0U;
    size_t   p      = *pos;

    for (unsigned int i = 0U; i < 5U; ++i) {
        if (p >= end) {
            return KIRA_DELTA_ERR_CORRUPT;
        }
        uint8_t byte = buf[p++];
        /* On the 5th byte (shift == 28), only low 4 bits fit in uint32_t and MSB must be 0 */
        if (i == 4U && (byte & 0xF0U) != 0U) {
            return KIRA_DELTA_ERR_CORRUPT;
        }
        result |= ((uint32_t)(byte & 0x7FU)) << shift;
        if ((byte & 0x80U) == 0U) {
            *pos     = p;
            *val_out = result;
            return KIRA_DELTA_OK;
        }
        shift += 7U;
    }
    return KIRA_DELTA_ERR_CORRUPT;
}

/* ---- IEEE 802.3 CRC32 (tableless nibble/bit-free-loop or 256-entry table) ---- */

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    if (len == 0U || data == NULL) {
        return crc;
    }
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0xEDB88320U & mask);
        }
    }
    return crc;
}

uint32_t kira_delta_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = crc32_update(0xFFFFFFFFU, data, len);
    return ~crc;
}

/* ---- Rolling / 8-byte window hash ---- */

static uint32_t hash_window8(const uint8_t *p) {
    uint32_t lo = read_u32_le(p);
    uint32_t hi = read_u32_le(p + 4U);
    uint32_t h  = lo ^ (hi * 0x9E3779B1U);
    h ^= h >> 16U;
    h *= 0x85EBCA6BU;
    h ^= h >> 13U;
    return h & KIRA_DELTA_HASH_MASK;
}

static size_t match_length(const uint8_t *old_buf, size_t old_len, size_t old_off,
                           const uint8_t *new_buf, size_t new_len, size_t new_off) {
    if (old_off >= old_len || new_off >= new_len) {
        return 0U;
    }
    size_t max_len = old_len - old_off;
    size_t rem_new = new_len - new_off;
    if (rem_new < max_len) {
        max_len = rem_new;
    }
    size_t n = 0U;
    while (n < max_len && old_buf[old_off + n] == new_buf[new_off + n]) {
        ++n;
    }
    return n;
}

static int emit_literal(uint8_t *patch_buf, size_t patch_cap, size_t *pos,
                        const uint8_t *lit_data, size_t lit_len) {
    if (lit_len == 0U) {
        return KIRA_DELTA_OK;
    }
    if (*pos >= patch_cap) {
        return KIRA_DELTA_ERR_BUFSIZE;
    }
    patch_buf[(*pos)++] = KIRA_DELTA_OP_LITERAL;

    int rc = write_uleb128(patch_buf, patch_cap, pos, (uint32_t)lit_len);
    if (rc != KIRA_DELTA_OK) {
        return rc;
    }
    if (lit_len > patch_cap - *pos) {
        return KIRA_DELTA_ERR_BUFSIZE;
    }
    memcpy(patch_buf + *pos, lit_data, lit_len);
    *pos += lit_len;
    return KIRA_DELTA_OK;
}

static int emit_copy(uint8_t *patch_buf, size_t patch_cap, size_t *pos,
                     uint32_t old_off, uint32_t copy_len) {
    if (*pos >= patch_cap) {
        return KIRA_DELTA_ERR_BUFSIZE;
    }
    patch_buf[(*pos)++] = KIRA_DELTA_OP_COPY;

    int rc = write_uleb128(patch_buf, patch_cap, pos, old_off);
    if (rc != KIRA_DELTA_OK) {
        return rc;
    }
    return write_uleb128(patch_buf, patch_cap, pos, copy_len);
}

/* ---- Header parse & integrity check ---- */

static int parse_and_verify_header(const uint8_t *patch_buf, size_t patch_len,
                                   kira_delta_header_t *hdr) {
    if (patch_buf == NULL || hdr == NULL) {
        return KIRA_DELTA_ERR_ARGS;
    }
    if (patch_len < KIRA_DELTA_HEADER_SIZE) {
        return KIRA_DELTA_ERR_TRUNCATED;
    }

    memcpy(hdr->magic, patch_buf, 4U);
    if (hdr->magic[0] != KIRA_DELTA_MAGIC_0 ||
        hdr->magic[1] != KIRA_DELTA_MAGIC_1 ||
        hdr->magic[2] != KIRA_DELTA_MAGIC_2 ||
        hdr->magic[3] != KIRA_DELTA_MAGIC_3) {
        return KIRA_DELTA_ERR_MAGIC;
    }

    hdr->version     = read_u16_le(patch_buf + 4U);
    hdr->flags       = read_u16_le(patch_buf + 6U);
    hdr->old_len     = read_u32_le(patch_buf + 8U);
    hdr->new_len     = read_u32_le(patch_buf + 12U);
    hdr->old_crc32   = read_u32_le(patch_buf + 16U);
    hdr->new_crc32   = read_u32_le(patch_buf + 20U);
    hdr->payload_len = read_u32_le(patch_buf + 24U);
    hdr->patch_crc32 = read_u32_le(patch_buf + 28U);

    if (hdr->version != KIRA_DELTA_VERSION || hdr->flags != 0U) {
        return KIRA_DELTA_ERR_VERSION;
    }
    if (hdr->payload_len == 0U) {
        return KIRA_DELTA_ERR_CORRUPT;
    }
    if ((size_t)hdr->payload_len > patch_len - KIRA_DELTA_HEADER_SIZE) {
        return KIRA_DELTA_ERR_TRUNCATED;
    }
    /* Reject trailing garbage beyond declared header + payload */
    if ((size_t)hdr->payload_len != patch_len - KIRA_DELTA_HEADER_SIZE) {
        return KIRA_DELTA_ERR_CORRUPT;
    }

    /* Verify patch integrity CRC32 over header[0..27] + payload */
    uint32_t crc = 0xFFFFFFFFU;
    crc = crc32_update(crc, patch_buf, 28U);
    crc = crc32_update(crc, patch_buf + KIRA_DELTA_HEADER_SIZE, hdr->payload_len);
    crc = ~crc;

    if (crc != hdr->patch_crc32) {
        return KIRA_DELTA_ERR_PATCH_CRC;
    }

    return KIRA_DELTA_OK;
}

/* ---- Public API ---- */

ptrdiff_t kira_delta_diff(const uint8_t *old_buf, size_t old_len,
                          const uint8_t *new_buf, size_t new_len,
                          uint8_t *patch_buf, size_t patch_cap) {
    if (patch_buf == NULL) {
        return KIRA_DELTA_ERR_ARGS;
    }
    if ((old_len > 0U && old_buf == NULL) || (new_len > 0U && new_buf == NULL)) {
        return KIRA_DELTA_ERR_ARGS;
    }
    if (old_len > (size_t)UINT32_MAX || new_len > (size_t)UINT32_MAX) {
        return KIRA_DELTA_ERR_TOO_LARGE;
    }
    if (patch_cap < KIRA_DELTA_HEADER_SIZE + 1U) {
        return KIRA_DELTA_ERR_BUFSIZE;
    }

    /* 2-way associative hash table on stack (32 KiB, zero heap allocations) */
    uint32_t ht_slot0[KIRA_DELTA_HASH_SIZE];
    uint32_t ht_slot1[KIRA_DELTA_HASH_SIZE];

    bool use_index = (old_len >= KIRA_DELTA_MIN_MATCH);
    if (use_index) {
        for (uint32_t i = 0U; i < KIRA_DELTA_HASH_SIZE; ++i) {
            ht_slot0[i] = KIRA_DELTA_HASH_EMPTY;
            ht_slot1[i] = KIRA_DELTA_HASH_EMPTY;
        }
        size_t step = 1U;
        if (old_len > KIRA_DELTA_MAX_INDEX_STEP) {
            step = (old_len / KIRA_DELTA_MAX_INDEX_STEP) + 1U;
        }
        size_t limit = old_len - KIRA_DELTA_MIN_MATCH;
        for (size_t i = 0U; i <= limit; i += step) {
            uint32_t h = hash_window8(old_buf + i);
            ht_slot1[h] = ht_slot0[h];
            ht_slot0[h] = (uint32_t)i;
        }
    }

    size_t pos           = KIRA_DELTA_HEADER_SIZE;
    size_t new_pos       = 0U;
    size_t lit_start     = 0U;
    size_t last_copy_end = 0U;

    while (new_pos < new_len) {
        size_t best_len = 0U;
        size_t best_off = 0U;

        if (use_index && (new_len - new_pos) >= KIRA_DELTA_MIN_MATCH) {
            uint32_t candidates[4];
            unsigned int cand_count = 0U;

            /* Candidate 0: continuation right after last COPY in old_buf */
            if (last_copy_end + KIRA_DELTA_MIN_MATCH <= old_len) {
                candidates[cand_count++] = (uint32_t)last_copy_end;
            }
            /* Candidate 1: same offset in old_buf (ideal for in-place edits) */
            if (new_pos + KIRA_DELTA_MIN_MATCH <= old_len && new_pos != last_copy_end) {
                candidates[cand_count++] = (uint32_t)new_pos;
            }
            /* Candidates 2 & 3: 2-way hash table slots */
            uint32_t h = hash_window8(new_buf + new_pos);
            if (ht_slot0[h] != KIRA_DELTA_HASH_EMPTY) {
                candidates[cand_count++] = ht_slot0[h];
            }
            if (ht_slot1[h] != KIRA_DELTA_HASH_EMPTY) {
                candidates[cand_count++] = ht_slot1[h];
            }

            for (unsigned int c = 0U; c < cand_count; ++c) {
                size_t cand_off = (size_t)candidates[c];
                size_t mlen = match_length(old_buf, old_len, cand_off,
                                           new_buf, new_len, new_pos);
                if (mlen > best_len) {
                    best_len = mlen;
                    best_off = cand_off;
                }
            }
        }

        if (best_len >= KIRA_DELTA_MIN_MATCH) {
            /* Flush any pending literal bytes */
            if (new_pos > lit_start) {
                int rc = emit_literal(patch_buf, patch_cap, &pos,
                                      new_buf + lit_start, new_pos - lit_start);
                if (rc != KIRA_DELTA_OK) {
                    return rc;
                }
            }
            int rc = emit_copy(patch_buf, patch_cap, &pos,
                               (uint32_t)best_off, (uint32_t)best_len);
            if (rc != KIRA_DELTA_OK) {
                return rc;
            }
            new_pos      += best_len;
            lit_start     = new_pos;
            last_copy_end = best_off + best_len;
        } else {
            ++new_pos;
        }
    }

    /* Flush trailing literals */
    if (new_pos > lit_start) {
        int rc = emit_literal(patch_buf, patch_cap, &pos,
                              new_buf + lit_start, new_pos - lit_start);
        if (rc != KIRA_DELTA_OK) {
            return rc;
        }
    }

    /* Emit END opcode */
    if (pos >= patch_cap) {
        return KIRA_DELTA_ERR_BUFSIZE;
    }
    patch_buf[pos++] = KIRA_DELTA_OP_END;

    size_t payload_len = pos - KIRA_DELTA_HEADER_SIZE;
    if (payload_len > (size_t)UINT32_MAX) {
        return KIRA_DELTA_ERR_TOO_LARGE;
    }

    /* Populate 32-byte header */
    patch_buf[0] = KIRA_DELTA_MAGIC_0;
    patch_buf[1] = KIRA_DELTA_MAGIC_1;
    patch_buf[2] = KIRA_DELTA_MAGIC_2;
    patch_buf[3] = KIRA_DELTA_MAGIC_3;
    write_u16_le(patch_buf + 4U,  (uint16_t)KIRA_DELTA_VERSION);
    write_u16_le(patch_buf + 6U,  0U);
    write_u32_le(patch_buf + 8U,  (uint32_t)old_len);
    write_u32_le(patch_buf + 12U, (uint32_t)new_len);
    write_u32_le(patch_buf + 16U, kira_delta_crc32(old_buf, old_len));
    write_u32_le(patch_buf + 20U, kira_delta_crc32(new_buf, new_len));
    write_u32_le(patch_buf + 24U, (uint32_t)payload_len);

    uint32_t patch_crc = 0xFFFFFFFFU;
    patch_crc = crc32_update(patch_crc, patch_buf, 28U);
    patch_crc = crc32_update(patch_crc, patch_buf + KIRA_DELTA_HEADER_SIZE, payload_len);
    patch_crc = ~patch_crc;
    write_u32_le(patch_buf + 28U, patch_crc);

    return (ptrdiff_t)pos;
}

static int execute_stream(const uint8_t *old_buf, size_t old_len,
                          const uint8_t *patch_buf, const kira_delta_header_t *hdr,
                          uint8_t *out_buf, bool write_output,
                          kira_delta_stats_t *stats_out) {
    kira_delta_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    stats.total_patch_bytes = KIRA_DELTA_HEADER_SIZE + hdr->payload_len;

    size_t p       = KIRA_DELTA_HEADER_SIZE;
    size_t p_end   = KIRA_DELTA_HEADER_SIZE + (size_t)hdr->payload_len;
    size_t out_pos = 0U;
    bool   saw_end = false;

    while (p < p_end) {
        uint8_t op = patch_buf[p++];

        if (op == KIRA_DELTA_OP_END) {
            if (p != p_end) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            saw_end = true;
            break;
        } else if (op == KIRA_DELTA_OP_LITERAL) {
            uint32_t lit_len = 0U;
            int rc = read_uleb128(patch_buf, p_end, &p, &lit_len);
            if (rc != KIRA_DELTA_OK || lit_len == 0U) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            if ((size_t)lit_len > p_end - p) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            if ((size_t)lit_len > (size_t)hdr->new_len - out_pos) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            if (write_output) {
                memcpy(out_buf + out_pos, patch_buf + p, (size_t)lit_len);
            }
            p       += (size_t)lit_len;
            out_pos += (size_t)lit_len;
            stats.literal_ops++;
            stats.literal_bytes += lit_len;
        } else if (op == KIRA_DELTA_OP_COPY) {
            uint32_t old_off  = 0U;
            uint32_t copy_len = 0U;
            int rc = read_uleb128(patch_buf, p_end, &p, &old_off);
            if (rc != KIRA_DELTA_OK) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            rc = read_uleb128(patch_buf, p_end, &p, &copy_len);
            if (rc != KIRA_DELTA_OK || copy_len == 0U) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            /* Validate against declared old_len (and actual old_len when supplied) */
            if ((size_t)old_off > (size_t)hdr->old_len ||
                (size_t)copy_len > (size_t)hdr->old_len - (size_t)old_off) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            if (write_output) {
                if ((size_t)old_off > old_len || (size_t)copy_len > old_len - (size_t)old_off) {
                    return KIRA_DELTA_ERR_CORRUPT;
                }
            }
            if ((size_t)copy_len > (size_t)hdr->new_len - out_pos) {
                return KIRA_DELTA_ERR_CORRUPT;
            }
            if (write_output) {
                memcpy(out_buf + out_pos, old_buf + old_off, (size_t)copy_len);
            }
            out_pos += (size_t)copy_len;
            stats.copy_ops++;
            stats.copy_bytes += copy_len;
        } else {
            return KIRA_DELTA_ERR_CORRUPT;
        }
    }

    if (!saw_end || out_pos != (size_t)hdr->new_len) {
        return KIRA_DELTA_ERR_CORRUPT;
    }

    if (stats_out != NULL) {
        *stats_out = stats;
    }
    return KIRA_DELTA_OK;
}

ptrdiff_t kira_delta_apply(const uint8_t *old_buf, size_t old_len,
                           const uint8_t *patch_buf, size_t patch_len,
                           uint8_t *out_buf, size_t out_cap) {
    if (patch_buf == NULL) {
        return KIRA_DELTA_ERR_ARGS;
    }
    if (old_len > 0U && old_buf == NULL) {
        return KIRA_DELTA_ERR_ARGS;
    }

    kira_delta_header_t hdr;
    int rc = parse_and_verify_header(patch_buf, patch_len, &hdr);
    if (rc != KIRA_DELTA_OK) {
        return rc;
    }

    if (old_len != (size_t)hdr.old_len) {
        return KIRA_DELTA_ERR_SRC_MISMATCH;
    }
    if (kira_delta_crc32(old_buf, old_len) != hdr.old_crc32) {
        return KIRA_DELTA_ERR_SRC_MISMATCH;
    }
    if ((size_t)hdr.new_len > out_cap) {
        return KIRA_DELTA_ERR_BUFSIZE;
    }
    if (hdr.new_len > 0U && out_buf == NULL) {
        return KIRA_DELTA_ERR_ARGS;
    }

    rc = execute_stream(old_buf, old_len, patch_buf, &hdr, out_buf, true, NULL);
    if (rc != KIRA_DELTA_OK) {
        return rc;
    }

    if (kira_delta_crc32(out_buf, (size_t)hdr.new_len) != hdr.new_crc32) {
        return KIRA_DELTA_ERR_DST_CRC;
    }

    return (ptrdiff_t)hdr.new_len;
}

int kira_delta_inspect(const uint8_t *patch_buf, size_t patch_len,
                       kira_delta_header_t *hdr_out,
                       kira_delta_stats_t *stats_out) {
    kira_delta_header_t hdr;
    int rc = parse_and_verify_header(patch_buf, patch_len, &hdr);
    if (rc != KIRA_DELTA_OK) {
        return rc;
    }

    rc = execute_stream(NULL, 0U, patch_buf, &hdr, NULL, false, stats_out);
    if (rc != KIRA_DELTA_OK) {
        return rc;
    }

    if (hdr_out != NULL) {
        *hdr_out = hdr;
    }
    return KIRA_DELTA_OK;
}

int kira_delta_verify(const uint8_t *old_buf, size_t old_len,
                      const uint8_t *patch_buf, size_t patch_len) {
    if (old_len > 0U && old_buf == NULL) {
        return KIRA_DELTA_ERR_ARGS;
    }
    kira_delta_header_t hdr;
    int rc = kira_delta_inspect(patch_buf, patch_len, &hdr, NULL);
    if (rc != KIRA_DELTA_OK) {
        return rc;
    }
    if (old_len != (size_t)hdr.old_len) {
        return KIRA_DELTA_ERR_SRC_MISMATCH;
    }
    if (kira_delta_crc32(old_buf, old_len) != hdr.old_crc32) {
        return KIRA_DELTA_ERR_SRC_MISMATCH;
    }
    return KIRA_DELTA_OK;
}

const char *kira_delta_strerror(int err) {
    if (err >= 0) {
        return "OK";
    }
    switch (err) {
        case KIRA_DELTA_ERR_ARGS:         return "Invalid arguments";
        case KIRA_DELTA_ERR_BUFSIZE:      return "Buffer too small";
        case KIRA_DELTA_ERR_MAGIC:        return "Invalid patch magic";
        case KIRA_DELTA_ERR_VERSION:      return "Unsupported patch version or flags";
        case KIRA_DELTA_ERR_TRUNCATED:    return "Truncated patch";
        case KIRA_DELTA_ERR_PATCH_CRC:    return "Patch CRC32 mismatch";
        case KIRA_DELTA_ERR_SRC_MISMATCH: return "Source image length or CRC32 mismatch";
        case KIRA_DELTA_ERR_CORRUPT:      return "Corrupted patch opcode stream";
        case KIRA_DELTA_ERR_DST_CRC:      return "Reconstructed target CRC32 mismatch";
        case KIRA_DELTA_ERR_TOO_LARGE:    return "Image exceeds 32-bit format limit";
        default:                          return "Unknown error";
    }
}
