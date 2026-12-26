#include "kira_binder.h"

#include <string.h>

/*
 * Contract: kira_binder_module
 *   requires:   non-NULL parcel/transaction/service-manager descriptors and valid capacities.
 *   ensures:    enforces 4-byte aligned bounds-checked parcel codecs and transaction framing.
 *   terminates: linear pass over bounded parcel strings/bytes and fixed service table.
 *   effects:    updates caller-owned parcel, transaction, or service-manager state only.
 */

/* --------------------------------------------------------------------------
 * Endian-safe little-endian helpers (C11 strict-aliasing safe)
 * -------------------------------------------------------------------------- */
static void put_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static uint16_t get_le16(const uint8_t *src) {
    return (uint16_t)((uint16_t)src[0] | ((uint16_t)src[1] << 8));
}

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get_le32(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static void put_le64(uint8_t *dst, uint64_t v) {
    put_le32(dst, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(dst + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static uint64_t get_le64(const uint8_t *src) {
    uint64_t lo = (uint64_t)get_le32(src);
    uint64_t hi = (uint64_t)get_le32(src + 4);
    return lo | (hi << 32);
}

/* --------------------------------------------------------------------------
 * Parcel lifecycle helpers
 * -------------------------------------------------------------------------- */
void kira_binder_parcel_init(kira_binder_parcel_t *p, uint8_t *buf, size_t cap) {
    if (!p) {
        return;
    }
    p->data = buf;
    p->cap = buf ? cap : 0U;
    p->size = 0U;
    p->pos = 0U;
    p->read_only = false;
}

void kira_binder_parcel_init_ro(kira_binder_parcel_t *p, const uint8_t *buf, size_t size) {
    if (!p) {
        return;
    }
    /* Read-only view: write functions reject writes when read_only == true */
    p->data = (uint8_t *)(uintptr_t)buf;
    p->cap = buf ? size : 0U;
    p->size = buf ? size : 0U;
    p->pos = 0U;
    p->read_only = true;
}

void kira_binder_parcel_reset(kira_binder_parcel_t *p) {
    if (!p || p->read_only) {
        return;
    }
    p->size = 0U;
    p->pos = 0U;
}

void kira_binder_parcel_rewind(kira_binder_parcel_t *p) {
    if (!p) {
        return;
    }
    p->pos = 0U;
}

size_t kira_binder_parcel_size(const kira_binder_parcel_t *p) {
    return p ? p->size : 0U;
}

size_t kira_binder_parcel_pos(const kira_binder_parcel_t *p) {
    return p ? p->pos : 0U;
}

size_t kira_binder_parcel_remaining(const kira_binder_parcel_t *p) {
    if (!p || p->pos > p->size) {
        return 0U;
    }
    return p->size - p->pos;
}

static kira_binder_status_t parcel_check_write(const kira_binder_parcel_t *p, size_t needed) {
    if (!p || !p->data || p->read_only) {
        return KIRA_BINDER_ERR_INVAL;
    }
    if (p->pos > p->cap || needed > p->cap - p->pos) {
        return KIRA_BINDER_ERR_OVERFLOW;
    }
    return KIRA_BINDER_OK;
}

static kira_binder_status_t parcel_check_read(const kira_binder_parcel_t *p, size_t needed) {
    if (!p || !p->data) {
        return KIRA_BINDER_ERR_INVAL;
    }
    if (p->pos > p->size || needed > p->size - p->pos) {
        return KIRA_BINDER_ERR_BOUNDS;
    }
    return KIRA_BINDER_OK;
}

static void parcel_advance_write(kira_binder_parcel_t *p, size_t delta) {
    p->pos += delta;
    if (p->pos > p->size) {
        p->size = p->pos;
    }
}

/* --------------------------------------------------------------------------
 * Parcel primitive codecs (4-byte aligned little-endian)
 * -------------------------------------------------------------------------- */
kira_binder_status_t kira_binder_parcel_write_i32(kira_binder_parcel_t *p, int32_t value) {
    kira_binder_status_t st = parcel_check_write(p, 4U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    put_le32(p->data + p->pos, (uint32_t)value);
    parcel_advance_write(p, 4U);
    return KIRA_BINDER_OK;
}

kira_binder_status_t kira_binder_parcel_read_i32(kira_binder_parcel_t *p, int32_t *out) {
    if (!out) {
        return KIRA_BINDER_ERR_INVAL;
    }
    kira_binder_status_t st = parcel_check_read(p, 4U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    *out = (int32_t)get_le32(p->data + p->pos);
    p->pos += 4U;
    return KIRA_BINDER_OK;
}

kira_binder_status_t kira_binder_parcel_write_i64(kira_binder_parcel_t *p, int64_t value) {
    kira_binder_status_t st = parcel_check_write(p, 8U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    put_le64(p->data + p->pos, (uint64_t)value);
    parcel_advance_write(p, 8U);
    return KIRA_BINDER_OK;
}

kira_binder_status_t kira_binder_parcel_read_i64(kira_binder_parcel_t *p, int64_t *out) {
    if (!out) {
        return KIRA_BINDER_ERR_INVAL;
    }
    kira_binder_status_t st = parcel_check_read(p, 8U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    *out = (int64_t)get_le64(p->data + p->pos);
    p->pos += 8U;
    return KIRA_BINDER_OK;
}

kira_binder_status_t kira_binder_parcel_write_f32(kira_binder_parcel_t *p, float value) {
    kira_binder_status_t st = parcel_check_write(p, 4U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    uint32_t bits = 0U;
    memcpy(&bits, &value, sizeof(bits));
    put_le32(p->data + p->pos, bits);
    parcel_advance_write(p, 4U);
    return KIRA_BINDER_OK;
}

kira_binder_status_t kira_binder_parcel_read_f32(kira_binder_parcel_t *p, float *out) {
    if (!out) {
        return KIRA_BINDER_ERR_INVAL;
    }
    kira_binder_status_t st = parcel_check_read(p, 4U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    uint32_t bits = get_le32(p->data + p->pos);
    memcpy(out, &bits, sizeof(*out));
    p->pos += 4U;
    return KIRA_BINDER_OK;
}

/* --------------------------------------------------------------------------
 * UTF-8 <-> UTF-16LE helpers for Android string16
 * -------------------------------------------------------------------------- */
static kira_binder_status_t utf8_next_cp(const uint8_t *s, size_t len,
                                         size_t *idx, uint32_t *out_cp) {
    if (*idx >= len) {
        return KIRA_BINDER_ERR_MALFORMED;
    }
    size_t rem = len - *idx;
    uint8_t b0 = s[*idx];
    if (b0 < 0x80U) {
        *out_cp = (uint32_t)b0;
        *idx += 1U;
        return KIRA_BINDER_OK;
    }
    if ((b0 & 0xE0U) == 0xC0U) {
        if (rem < 2U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint8_t b1 = s[*idx + 1U];
        if ((b1 & 0xC0U) != 0x80U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint32_t cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(b1 & 0x3FU);
        if (cp < 0x80U) {
            return KIRA_BINDER_ERR_MALFORMED; /* overlong */
        }
        *out_cp = cp;
        *idx += 2U;
        return KIRA_BINDER_OK;
    }
    if ((b0 & 0xF0U) == 0xE0U) {
        if (rem < 3U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint8_t b1 = s[*idx + 1U];
        if ((b1 & 0xC0U) != 0x80U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint8_t b2 = s[*idx + 2U];
        if ((b2 & 0xC0U) != 0x80U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint32_t cp = ((uint32_t)(b0 & 0x0FU) << 12) |
                      ((uint32_t)(b1 & 0x3FU) << 6) |
                      (uint32_t)(b2 & 0x3FU);
        if (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU)) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        *out_cp = cp;
        *idx += 3U;
        return KIRA_BINDER_OK;
    }
    if ((b0 & 0xF8U) == 0xF0U) {
        if (rem < 4U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint8_t b1 = s[*idx + 1U];
        if ((b1 & 0xC0U) != 0x80U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint8_t b2 = s[*idx + 2U];
        if ((b2 & 0xC0U) != 0x80U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint8_t b3 = s[*idx + 3U];
        if ((b3 & 0xC0U) != 0x80U) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint32_t cp = ((uint32_t)(b0 & 0x07U) << 18) |
                      ((uint32_t)(b1 & 0x3FU) << 12) |
                      ((uint32_t)(b2 & 0x3FU) << 6) |
                      (uint32_t)(b3 & 0x3FU);
        if (cp < 0x10000U || cp > 0x10FFFFU) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        *out_cp = cp;
        *idx += 4U;
        return KIRA_BINDER_OK;
    }
    return KIRA_BINDER_ERR_MALFORMED;
}

static size_t cp_to_utf8(uint32_t cp, uint8_t out[4]) {
    if (cp < 0x80U) {
        out[0] = (uint8_t)cp;
        return 1U;
    }
    if (cp < 0x800U) {
        out[0] = (uint8_t)(0xC0U | (cp >> 6));
        out[1] = (uint8_t)(0x80U | (cp & 0x3FU));
        return 2U;
    }
    if (cp < 0x10000U) {
        out[0] = (uint8_t)(0xE0U | (cp >> 12));
        out[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        out[2] = (uint8_t)(0x80U | (cp & 0x3FU));
        return 3U;
    }
    out[0] = (uint8_t)(0xF0U | (cp >> 18));
    out[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
    out[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
    out[3] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 4U;
}

/*
 * Contract: kira_binder_parcel_write_string16
 *   requires:   p != NULL, p->data != NULL, !p->read_only; utf8 may be NULL (-1).
 *   ensures:    validates UTF-8, enforces KIRA_BINDER_MAX_STRING16_UNITS, writes
 *               UTF-16LE + NUL + 4-byte zero padding within p->cap.
 *   terminates: O(strlen(utf8)).
 *   effects:    writes p->data[p->pos..] and advances p->pos/p->size on KIRA_BINDER_OK.
 */
kira_binder_status_t kira_binder_parcel_write_string16(kira_binder_parcel_t *p,
                                                       const char *utf8) {
    if (!p || !p->data || p->read_only) {
        return KIRA_BINDER_ERR_INVAL;
    }
    if (!utf8) {
        return kira_binder_parcel_write_i32(p, -1);
    }

    /* Pass 1: validate UTF-8 and count UTF-16 code units */
    const uint8_t *src = (const uint8_t *)utf8;
    size_t src_len = strlen(utf8);
    size_t idx = 0U;
    size_t u16_units = 0U;
    while (idx < src_len) {
        uint32_t cp = 0U;
        kira_binder_status_t st = utf8_next_cp(src, src_len, &idx, &cp);
        if (st != KIRA_BINDER_OK) {
            return st;
        }
        u16_units += (cp > 0xFFFFU) ? 2U : 1U;
        if (u16_units > KIRA_BINDER_MAX_STRING16_UNITS) {
            return KIRA_BINDER_ERR_OVERFLOW;
        }
    }

    size_t raw_bytes = (u16_units + 1U) * 2U; /* includes UTF-16LE NUL */
    size_t padded_bytes = KIRA_BINDER_ALIGN4(raw_bytes);
    size_t total_needed = 4U + padded_bytes;

    kira_binder_status_t st = parcel_check_write(p, total_needed);
    if (st != KIRA_BINDER_OK) {
        return st;
    }

    /* Pass 2: write int32 length, UTF-16LE units, NUL terminator, and 4-byte zero padding */
    uint8_t *dst = p->data + p->pos;
    put_le32(dst, (uint32_t)u16_units);
    dst += 4U;

    idx = 0U;
    while (idx < src_len) {
        uint32_t cp = 0U;
        (void)utf8_next_cp(src, src_len, &idx, &cp);
        if (cp <= 0xFFFFU) {
            put_le16(dst, (uint16_t)cp);
            dst += 2U;
        } else {
            uint32_t v = cp - 0x10000U;
            uint16_t hi = (uint16_t)(0xD800U + (v >> 10));
            uint16_t lo = (uint16_t)(0xDC00U + (v & 0x3FFU));
            put_le16(dst, hi);
            put_le16(dst + 2U, lo);
            dst += 4U;
        }
    }
    /* UTF-16LE NUL terminator */
    put_le16(dst, 0U);
    dst += 2U;

    /* Zero-fill alignment padding (0 or 2 bytes) */
    for (size_t pad = raw_bytes; pad < padded_bytes; ++pad) {
        *dst++ = 0U;
    }

    parcel_advance_write(p, total_needed);
    return KIRA_BINDER_OK;
}

/*
 * Contract: kira_binder_parcel_read_string16
 *   requires:   p != NULL, p->data != NULL, out_utf8 != NULL, out_cap > 0.
 *   ensures:    validates len_i32 bounds, UTF-16LE NUL terminator, surrogate pairs,
 *               rejects embedded NUL smuggling, and leaves p->pos unchanged on error.
 *   terminates: O(u16_units).
 *   effects:    writes out_utf8, *out_utf8_len (if non-NULL), and advances p->pos on OK.
 */
kira_binder_status_t kira_binder_parcel_read_string16(kira_binder_parcel_t *p,
                                                      char *out_utf8, size_t out_cap,
                                                      size_t *out_utf8_len) {
    if (!p || !p->data || !out_utf8 || out_cap == 0U) {
        return KIRA_BINDER_ERR_INVAL;
    }

    kira_binder_status_t st = parcel_check_read(p, 4U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }

    int32_t len_i32 = (int32_t)get_le32(p->data + p->pos);
    if (len_i32 == -1) {
        out_utf8[0] = '\0';
        if (out_utf8_len) {
            *out_utf8_len = 0U;
        }
        p->pos += 4U;
        return KIRA_BINDER_ERR_NULL;
    }
    if (len_i32 < -1 || (uint32_t)len_i32 > KIRA_BINDER_MAX_STRING16_UNITS) {
        return KIRA_BINDER_ERR_MALFORMED;
    }

    size_t u16_units = (size_t)len_i32;
    size_t raw_bytes = (u16_units + 1U) * 2U;
    size_t padded_bytes = KIRA_BINDER_ALIGN4(raw_bytes);
    size_t total_needed = 4U + padded_bytes;

    st = parcel_check_read(p, total_needed);
    if (st != KIRA_BINDER_OK) {
        return st;
    }

    const uint8_t *u16_src = p->data + p->pos + 4U;
    /* Verify UTF-16LE NUL terminator */
    if (get_le16(u16_src + u16_units * 2U) != 0U) {
        return KIRA_BINDER_ERR_MALFORMED;
    }

    /* Pass 1: validate UTF-16LE and compute UTF-8 length before modifying out_utf8/pos */
    size_t utf8_len = 0U;
    for (size_t i = 0U; i < u16_units; ++i) {
        uint16_t u0 = get_le16(u16_src + i * 2U);
        if (u0 == 0U) {
            return KIRA_BINDER_ERR_MALFORMED; /* reject embedded NUL smuggling */
        }
        uint32_t cp = u0;
        if (u0 >= 0xD800U && u0 <= 0xDBFFU) {
            if (i + 1U >= u16_units) {
                return KIRA_BINDER_ERR_MALFORMED;
            }
            uint16_t u1 = get_le16(u16_src + (i + 1U) * 2U);
            if (u1 < 0xDC00U || u1 > 0xDFFFU) {
                return KIRA_BINDER_ERR_MALFORMED;
            }
            cp = 0x10000U + (((uint32_t)(u0 - 0xD800U) << 10) | (uint32_t)(u1 - 0xDC00U));
            ++i;
        } else if (u0 >= 0xDC00U && u0 <= 0xDFFFU) {
            return KIRA_BINDER_ERR_MALFORMED;
        }
        uint8_t tmp[4];
        utf8_len += cp_to_utf8(cp, tmp);
    }

    if (utf8_len >= out_cap) {
        return KIRA_BINDER_ERR_OVERFLOW;
    }

    /* Pass 2: decode into out_utf8 */
    size_t out_idx = 0U;
    for (size_t i = 0U; i < u16_units; ++i) {
        uint16_t u0 = get_le16(u16_src + i * 2U);
        uint32_t cp = u0;
        if (u0 >= 0xD800U && u0 <= 0xDBFFU) {
            uint16_t u1 = get_le16(u16_src + (i + 1U) * 2U);
            cp = 0x10000U + (((uint32_t)(u0 - 0xD800U) << 10) | (uint32_t)(u1 - 0xDC00U));
            ++i;
        }
        uint8_t tmp[4];
        size_t n = cp_to_utf8(cp, tmp);
        memcpy(out_utf8 + out_idx, tmp, n);
        out_idx += n;
    }
    out_utf8[out_idx] = '\0';

    if (out_utf8_len) {
        *out_utf8_len = out_idx;
    }
    p->pos += total_needed;
    return KIRA_BINDER_OK;
}

/* --------------------------------------------------------------------------
 * Length-prefixed 4-byte padded byte arrays
 * -------------------------------------------------------------------------- */
/*
 * Contract: kira_binder_parcel_write_bytes
 *   requires:   p != NULL, p->data != NULL, !p->read_only; data != NULL when len > 0.
 *   ensures:    enforces len <= KIRA_BINDER_MAX_BYTES_LEN and writes 4-byte padded payload.
 *   terminates: O(len).
 *   effects:    writes p->data[p->pos..] and advances p->pos/p->size on OK.
 */
kira_binder_status_t kira_binder_parcel_write_bytes(kira_binder_parcel_t *p,
                                                    const void *data, size_t len) {
    if (!p || !p->data || p->read_only) {
        return KIRA_BINDER_ERR_INVAL;
    }
    if (!data) {
        if (len != 0U) {
            return KIRA_BINDER_ERR_INVAL;
        }
        return kira_binder_parcel_write_i32(p, -1);
    }
    if (len > KIRA_BINDER_MAX_BYTES_LEN) {
        return KIRA_BINDER_ERR_OVERFLOW;
    }

    size_t padded_len = KIRA_BINDER_ALIGN4(len);
    size_t total_needed = 4U + padded_len;
    kira_binder_status_t st = parcel_check_write(p, total_needed);
    if (st != KIRA_BINDER_OK) {
        return st;
    }

    uint8_t *dst = p->data + p->pos;
    put_le32(dst, (uint32_t)len);
    dst += 4U;
    if (len > 0U) {
        memcpy(dst, data, len);
    }
    for (size_t pad = len; pad < padded_len; ++pad) {
        dst[pad] = 0U;
    }
    parcel_advance_write(p, total_needed);
    return KIRA_BINDER_OK;
}

/*
 * Contract: kira_binder_parcel_read_bytes
 *   requires:   p != NULL, p->data != NULL, out_len != NULL.
 *   ensures:    validates len_i32 <= KIRA_BINDER_MAX_BYTES_LEN, parcel bounds, and out_cap;
 *               leaves p->pos unchanged on error.
 *   terminates: O(len).
 *   effects:    writes out_buf, *out_len, and advances p->pos on OK.
 */
kira_binder_status_t kira_binder_parcel_read_bytes(kira_binder_parcel_t *p,
                                                   void *out_buf, size_t out_cap,
                                                   size_t *out_len) {
    if (!p || !p->data || !out_len) {
        return KIRA_BINDER_ERR_INVAL;
    }

    kira_binder_status_t st = parcel_check_read(p, 4U);
    if (st != KIRA_BINDER_OK) {
        return st;
    }

    int32_t len_i32 = (int32_t)get_le32(p->data + p->pos);
    if (len_i32 == -1) {
        *out_len = 0U;
        p->pos += 4U;
        return KIRA_BINDER_ERR_NULL;
    }
    if (len_i32 < -1 || (uint32_t)len_i32 > KIRA_BINDER_MAX_BYTES_LEN) {
        return KIRA_BINDER_ERR_MALFORMED;
    }

    size_t len = (size_t)len_i32;
    size_t padded_len = KIRA_BINDER_ALIGN4(len);
    size_t total_needed = 4U + padded_len;

    st = parcel_check_read(p, total_needed);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    if (len > 0U && (!out_buf || len > out_cap)) {
        return KIRA_BINDER_ERR_OVERFLOW;
    }

    if (len > 0U) {
        memcpy(out_buf, p->data + p->pos + 4U, len);
    }
    *out_len = len;
    p->pos += total_needed;
    return KIRA_BINDER_OK;
}

/* --------------------------------------------------------------------------
 * Android Interface Token (strict-mode policy int32 + string16 descriptor)
 * -------------------------------------------------------------------------- */
kira_binder_status_t kira_binder_parcel_write_interface_token(kira_binder_parcel_t *p,
                                                              const char *descriptor) {
    if (!p || !descriptor) {
        return KIRA_BINDER_ERR_INVAL;
    }
    size_t saved_pos = p->pos;
    size_t saved_size = p->size;
    kira_binder_status_t st = kira_binder_parcel_write_i32(p, 0); /* strict-mode policy */
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    st = kira_binder_parcel_write_string16(p, descriptor);
    if (st != KIRA_BINDER_OK) {
        p->pos = saved_pos;
        p->size = saved_size;
        return st;
    }
    return KIRA_BINDER_OK;
}

kira_binder_status_t kira_binder_parcel_read_interface_token(kira_binder_parcel_t *p,
                                                             char *out_descriptor,
                                                             size_t out_cap,
                                                             size_t *out_len) {
    if (!p || !out_descriptor || out_cap == 0U) {
        return KIRA_BINDER_ERR_INVAL;
    }
    size_t saved_pos = p->pos;
    int32_t strict_policy = 0;
    kira_binder_status_t st = kira_binder_parcel_read_i32(p, &strict_policy);
    if (st != KIRA_BINDER_OK) {
        return st;
    }
    (void)strict_policy;
    st = kira_binder_parcel_read_string16(p, out_descriptor, out_cap, out_len);
    if (st != KIRA_BINDER_OK) {
        p->pos = saved_pos;
        return st;
    }
    return KIRA_BINDER_OK;
}

/* --------------------------------------------------------------------------
 * Binder Transaction Framing
 * -------------------------------------------------------------------------- */
void kira_binder_txn_init(kira_binder_txn_t *txn, uint32_t target_handle,
                          uint32_t code, uint32_t flags,
                          uint32_t sender_uid, int32_t sender_pid,
                          uint8_t *payload_buf, size_t payload_cap) {
    if (!txn) {
        return;
    }
    txn->target_handle = target_handle;
    txn->code = code;
    txn->flags = flags;
    txn->sender_uid = sender_uid;
    txn->sender_pid = sender_pid;
    kira_binder_parcel_init(&txn->payload, payload_buf, payload_cap);
}

/*
 * Contract: kira_binder_txn_encode
 *   requires:   txn != NULL, out_frame != NULL, out_frame_len != NULL.
 *   ensures:    validates 4-byte aligned payload <= KIRA_BINDER_MAX_BYTES_LEN and out_cap
 *               before serializing KIRA_BINDER_TXN_HEADER_SIZE + data_size bytes.
 *   terminates: O(data_size).
 *   effects:    writes out_frame[0..total-1] and *out_frame_len on OK.
 */
kira_binder_status_t kira_binder_txn_encode(const kira_binder_txn_t *txn,
                                            uint8_t *out_frame, size_t out_cap,
                                            size_t *out_frame_len) {
    if (!txn || !out_frame || !out_frame_len) {
        return KIRA_BINDER_ERR_INVAL;
    }
    size_t data_size = txn->payload.size;
    if (data_size > txn->payload.cap ||
        (data_size & 3U) != 0U || data_size > KIRA_BINDER_MAX_BYTES_LEN) {
        return KIRA_BINDER_ERR_MALFORMED;
    }
    if (data_size > 0U && !txn->payload.data) {
        return KIRA_BINDER_ERR_INVAL;
    }
    size_t total = KIRA_BINDER_TXN_HEADER_SIZE + data_size;
    if (total > out_cap) {
        return KIRA_BINDER_ERR_OVERFLOW;
    }

    put_le32(out_frame +  0U, KIRA_BINDER_TXN_MAGIC);
    put_le32(out_frame +  4U, txn->target_handle);
    put_le32(out_frame +  8U, txn->code);
    put_le32(out_frame + 12U, txn->flags);
    put_le32(out_frame + 16U, txn->sender_uid);
    put_le32(out_frame + 20U, (uint32_t)txn->sender_pid);
    put_le32(out_frame + 24U, (uint32_t)data_size);
    if (data_size > 0U) {
        memcpy(out_frame + KIRA_BINDER_TXN_HEADER_SIZE, txn->payload.data, data_size);
    }

    *out_frame_len = total;
    return KIRA_BINDER_OK;
}

/*
 * Contract: kira_binder_txn_decode
 *   requires:   frame != NULL, out_txn != NULL.
 *   ensures:    rejects truncated (< KIRA_BINDER_TXN_HEADER_SIZE), bad magic, unaligned,
 *               or oversized payloads fail-closed and initializes read-only parcel view.
 *   terminates: O(1).
 *   effects:    writes *out_txn on OK.
 */
kira_binder_status_t kira_binder_txn_decode(const uint8_t *frame, size_t frame_len,
                                            kira_binder_txn_t *out_txn) {
    if (!frame || !out_txn) {
        return KIRA_BINDER_ERR_INVAL;
    }
    if (frame_len < KIRA_BINDER_TXN_HEADER_SIZE) {
        return KIRA_BINDER_ERR_BOUNDS;
    }

    uint32_t magic = get_le32(frame + 0U);
    if (magic != KIRA_BINDER_TXN_MAGIC) {
        return KIRA_BINDER_ERR_MALFORMED;
    }

    uint32_t data_size = get_le32(frame + 24U);
    if ((data_size & 3U) != 0U || (size_t)data_size > KIRA_BINDER_MAX_BYTES_LEN) {
        return KIRA_BINDER_ERR_MALFORMED;
    }
    if ((size_t)data_size > frame_len - KIRA_BINDER_TXN_HEADER_SIZE) {
        return KIRA_BINDER_ERR_BOUNDS;
    }

    out_txn->target_handle = get_le32(frame + 4U);
    out_txn->code          = get_le32(frame + 8U);
    out_txn->flags         = get_le32(frame + 12U);
    out_txn->sender_uid    = get_le32(frame + 16U);
    out_txn->sender_pid    = (int32_t)get_le32(frame + 20U);

    kira_binder_parcel_init_ro(&out_txn->payload,
                               frame + KIRA_BINDER_TXN_HEADER_SIZE,
                               (size_t)data_size);
    return KIRA_BINDER_OK;
}

/* --------------------------------------------------------------------------
 * In-Memory Service Manager Registry & Transaction Router
 * -------------------------------------------------------------------------- */
void kira_binder_sm_init(kira_binder_sm_t *sm) {
    if (!sm) {
        return;
    }
    memset(sm, 0, sizeof(*sm));
}

static int sm_find_by_name(const kira_binder_sm_t *sm, const char *name) {
    for (size_t i = 0U; i < KIRA_BINDER_SM_MAX_SERVICES; ++i) {
        if (sm->entries[i].in_use && strcmp(sm->entries[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int sm_find_by_handle(const kira_binder_sm_t *sm, uint32_t handle) {
    for (size_t i = 0U; i < KIRA_BINDER_SM_MAX_SERVICES; ++i) {
        if (sm->entries[i].in_use && sm->entries[i].handle == handle) {
            return (int)i;
        }
    }
    return -1;
}

kira_binder_status_t kira_binder_sm_add(kira_binder_sm_t *sm,
                                        const char *name, uint32_t handle) {
    if (!sm || !name || name[0] == '\0' || handle == KIRA_BINDER_SM_HANDLE) {
        return KIRA_BINDER_ERR_INVAL;
    }
    size_t name_len = strlen(name);
    if (name_len >= KIRA_BINDER_SERVICE_NAME_MAX) {
        return KIRA_BINDER_ERR_INVAL;
    }

    int existing = sm_find_by_name(sm, name);
    int handle_owner = sm_find_by_handle(sm, handle);
    if (handle_owner >= 0 && handle_owner != existing) {
        return KIRA_BINDER_ERR_CONFLICT;
    }

    if (existing >= 0) {
        sm->entries[existing].handle = handle;
        return KIRA_BINDER_OK;
    }

    for (size_t i = 0U; i < KIRA_BINDER_SM_MAX_SERVICES; ++i) {
        if (!sm->entries[i].in_use) {
            sm->entries[i].in_use = true;
            memcpy(sm->entries[i].name, name, name_len + 1U);
            sm->entries[i].handle = handle;
            sm->entries[i].handler = NULL;
            sm->entries[i].user_ctx = NULL;
            sm->count++;
            return KIRA_BINDER_OK;
        }
    }
    return KIRA_BINDER_ERR_FULL;
}

kira_binder_status_t kira_binder_sm_get(const kira_binder_sm_t *sm,
                                        const char *name, uint32_t *out_handle) {
    if (!sm || !name || !out_handle) {
        return KIRA_BINDER_ERR_INVAL;
    }
    int idx = sm_find_by_name(sm, name);
    if (idx < 0) {
        return KIRA_BINDER_ERR_NOT_FOUND;
    }
    *out_handle = sm->entries[idx].handle;
    return KIRA_BINDER_OK;
}

size_t kira_binder_sm_list(const kira_binder_sm_t *sm,
                           const char **out_names, size_t max_names) {
    if (!sm) {
        return 0U;
    }
    if (!out_names || max_names == 0U) {
        return sm->count;
    }
    size_t written = 0U;
    for (size_t i = 0U; i < KIRA_BINDER_SM_MAX_SERVICES && written < max_names; ++i) {
        if (sm->entries[i].in_use) {
            out_names[written++] = sm->entries[i].name;
        }
    }
    return written;
}

kira_binder_status_t kira_binder_sm_remove(kira_binder_sm_t *sm, const char *name) {
    if (!sm || !name) {
        return KIRA_BINDER_ERR_INVAL;
    }
    int idx = sm_find_by_name(sm, name);
    if (idx < 0) {
        return KIRA_BINDER_ERR_NOT_FOUND;
    }
    memset(&sm->entries[idx], 0, sizeof(sm->entries[idx]));
    if (sm->count > 0U) {
        sm->count--;
    }
    return KIRA_BINDER_OK;
}

kira_binder_status_t kira_binder_sm_bind_handler(kira_binder_sm_t *sm,
                                                 uint32_t handle,
                                                 kira_binder_txn_handler_fn handler,
                                                 void *user_ctx) {
    if (!sm || handle == KIRA_BINDER_SM_HANDLE) {
        return KIRA_BINDER_ERR_INVAL;
    }
    int idx = sm_find_by_handle(sm, handle);
    if (idx < 0) {
        return KIRA_BINDER_ERR_NOT_FOUND;
    }
    sm->entries[idx].handler = handler;
    sm->entries[idx].user_ctx = user_ctx;
    return KIRA_BINDER_OK;
}

static kira_binder_status_t sm_handle_builtin_txn(kira_binder_sm_t *sm,
                                                  const kira_binder_txn_t *txn,
                                                  kira_binder_parcel_t *reply) {
    if (txn->code == KIRA_BINDER_PING_TRANSACTION) {
        return KIRA_BINDER_OK;
    }
    if (txn->code == KIRA_BINDER_INTERFACE_TRANSACTION) {
        if (!reply) {
            return KIRA_BINDER_ERR_INVAL;
        }
        return kira_binder_parcel_write_string16(reply, KIRA_BINDER_SM_INTERFACE_NAME);
    }

    /* Decode read-only copy of payload so txn remains const */
    kira_binder_parcel_t req;
    kira_binder_parcel_init_ro(&req, txn->payload.data, txn->payload.size);

    char iface[KIRA_BINDER_SERVICE_NAME_MAX];
    kira_binder_status_t st = kira_binder_parcel_read_interface_token(&req, iface, sizeof(iface), NULL);
    if (st != KIRA_BINDER_OK || strcmp(iface, KIRA_BINDER_SM_INTERFACE_NAME) != 0) {
        return KIRA_BINDER_ERR_MALFORMED;
    }

    switch (txn->code) {
        case KIRA_BINDER_SM_ADD_SERVICE_TXN: {
            char name[KIRA_BINDER_SERVICE_NAME_MAX];
            int32_t handle_i32 = 0;
            st = kira_binder_parcel_read_string16(&req, name, sizeof(name), NULL);
            if (st != KIRA_BINDER_OK) {
                return st;
            }
            st = kira_binder_parcel_read_i32(&req, &handle_i32);
            if (st != KIRA_BINDER_OK) {
                return st;
            }
            if (handle_i32 <= 0) {
                return KIRA_BINDER_ERR_INVAL;
            }
            st = kira_binder_sm_add(sm, name, (uint32_t)handle_i32);
            if (reply && !(txn->flags & KIRA_BINDER_TF_ONE_WAY)) {
                (void)kira_binder_parcel_write_i32(reply, (int32_t)st);
            }
            return st;
        }
        case KIRA_BINDER_SM_GET_SERVICE_TXN:
        case KIRA_BINDER_SM_CHECK_SERVICE_TXN: {
            if (!reply) {
                return KIRA_BINDER_ERR_INVAL;
            }
            char name[KIRA_BINDER_SERVICE_NAME_MAX];
            st = kira_binder_parcel_read_string16(&req, name, sizeof(name), NULL);
            if (st != KIRA_BINDER_OK) {
                return st;
            }
            uint32_t handle = 0U;
            st = kira_binder_sm_get(sm, name, &handle);
            if (st != KIRA_BINDER_OK) {
                return st;
            }
            if (handle > (uint32_t)INT32_MAX) {
                return KIRA_BINDER_ERR_OVERFLOW;
            }
            return kira_binder_parcel_write_i32(reply, (int32_t)handle);
        }
        case KIRA_BINDER_SM_LIST_SERVICES_TXN: {
            if (!reply) {
                return KIRA_BINDER_ERR_INVAL;
            }
            const char *names[KIRA_BINDER_SM_MAX_SERVICES];
            size_t n = kira_binder_sm_list(sm, names, KIRA_BINDER_SM_MAX_SERVICES);
            st = kira_binder_parcel_write_i32(reply, (int32_t)n);
            if (st != KIRA_BINDER_OK) {
                return st;
            }
            for (size_t i = 0U; i < n; ++i) {
                st = kira_binder_parcel_write_string16(reply, names[i]);
                if (st != KIRA_BINDER_OK) {
                    return st;
                }
            }
            return KIRA_BINDER_OK;
        }
        default:
            return KIRA_BINDER_ERR_MALFORMED;
    }
}

kira_binder_status_t kira_binder_sm_route(kira_binder_sm_t *sm,
                                          const kira_binder_txn_t *txn,
                                          kira_binder_parcel_t *reply) {
    if (!sm || !txn) {
        return KIRA_BINDER_ERR_INVAL;
    }

    if (txn->target_handle == KIRA_BINDER_SM_HANDLE) {
        return sm_handle_builtin_txn(sm, txn, reply);
    }

    int idx = sm_find_by_handle(sm, txn->target_handle);
    if (idx < 0) {
        return KIRA_BINDER_ERR_NOT_FOUND;
    }
    if (!sm->entries[idx].handler) {
        return KIRA_BINDER_ERR_NO_HANDLER;
    }

    kira_binder_parcel_t *effective_reply =
        (txn->flags & KIRA_BINDER_TF_ONE_WAY) ? NULL : reply;
    return sm->entries[idx].handler(txn, effective_reply, sm->entries[idx].user_ctx);
}

const char *kira_binder_status_str(kira_binder_status_t status) {
    switch (status) {
        case KIRA_BINDER_OK:             return "OK";
        case KIRA_BINDER_ERR_INVAL:      return "EINVAL";
        case KIRA_BINDER_ERR_BOUNDS:     return "EBOUNDS";
        case KIRA_BINDER_ERR_OVERFLOW:   return "EOVERFLOW";
        case KIRA_BINDER_ERR_MALFORMED:  return "EMALFORMED";
        case KIRA_BINDER_ERR_NOT_FOUND:  return "ENOENT";
        case KIRA_BINDER_ERR_FULL:       return "ENOSPC";
        case KIRA_BINDER_ERR_NULL:       return "ENULL";
        case KIRA_BINDER_ERR_NO_HANDLER: return "ENOHANDLER";
        case KIRA_BINDER_ERR_CONFLICT:   return "ECONFLICT";
        default:                         return "EUNKNOWN";
    }
}
