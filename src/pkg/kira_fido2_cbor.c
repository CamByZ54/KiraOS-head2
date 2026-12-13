#include "kira_fido2_cbor.h"

#include <limits.h>
#include <string.h>

const char *kira_cbor_strerror(kira_cbor_err_t err) {
    switch (err) {
        case KIRA_CBOR_OK:
            return "ok";
        case KIRA_CBOR_ERR_INVALID_ARG:
            return "invalid argument";
        case KIRA_CBOR_ERR_BUFFER_TOO_SMALL:
            return "output buffer too small";
        case KIRA_CBOR_ERR_TRUNCATED:
            return "truncated input";
        case KIRA_CBOR_ERR_TYPE_MISMATCH:
            return "CBOR major type mismatch";
        case KIRA_CBOR_ERR_NON_CANONICAL:
            return "non-canonical integer encoding";
        case KIRA_CBOR_ERR_INDEFINITE:
            return "indefinite-length encoding not permitted";
        case KIRA_CBOR_ERR_MALFORMED:
            return "malformed CBOR item";
        case KIRA_CBOR_ERR_OVERFLOW:
            return "integer value out of range";
        case KIRA_CBOR_ERR_INVALID_UTF8:
            return "invalid UTF-8 text string";
        case KIRA_CBOR_ERR_DEPTH_EXCEEDED:
            return "CBOR nesting depth exceeded";
        case KIRA_CBOR_ERR_TRAILING_DATA:
            return "unexpected trailing data";
        default:
            return "unknown error";
    }
}

bool kira_cbor_validate_utf8(const uint8_t *data, size_t len) {
    if (data == NULL && len > 0) {
        return false;
    }

    size_t i = 0;
    while (i < len) {
        uint8_t b0 = data[i];
        if (b0 <= 0x7Fu) {
            i += 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (len - i < 2) {
                return false;
            }
            uint8_t b1 = data[i + 1];
            if ((b1 & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (len - i < 3) {
                return false;
            }
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
                return false;
            }
            /* Reject overlongs (E0 80..9F) and UTF-16 surrogates (ED A0..BF) */
            if (b0 == 0xE0u && b1 < 0xA0u) {
                return false;
            }
            if (b0 == 0xEDu && b1 >= 0xA0u) {
                return false;
            }
            i += 3;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (len - i < 4) {
                return false;
            }
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            uint8_t b3 = data[i + 3];
            if ((b1 & 0xC0u) != 0x80u ||
                (b2 & 0xC0u) != 0x80u ||
                (b3 & 0xC0u) != 0x80u) {
                return false;
            }
            /* Reject overlongs (F0 80..8F) and code points > U+10FFFF (F4 90..BF) */
            if (b0 == 0xF0u && b1 < 0x90u) {
                return false;
            }
            if (b0 == 0xF4u && b1 > 0x8Fu) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }

    return true;
}

/* ============================================================================
 * Internal helpers
 * ============================================================================ */

static size_t head_encoded_size(uint64_t val) {
    if (val <= 23u) {
        return 1u;
    } else if (val <= 0xFFu) {
        return 2u;
    } else if (val <= 0xFFFFu) {
        return 3u;
    } else if (val <= 0xFFFFFFFFu) {
        return 5u;
    } else {
        return 9u;
    }
}

static kira_cbor_err_t encode_head(kira_cbor_writer_t *w,
                                   kira_cbor_major_t major,
                                   uint64_t val) {
    if (w == NULL || (w->buf == NULL && w->cap > 0)) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }

    size_t needed = head_encoded_size(val);
    if (w->cap - w->len < needed) {
        return KIRA_CBOR_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t *p = w->buf + w->len;
    uint8_t mt = (uint8_t)((uint8_t)major << 5);

    if (val <= 23u) {
        p[0] = (uint8_t)(mt | (uint8_t)val);
    } else if (val <= 0xFFu) {
        p[0] = (uint8_t)(mt | 24u);
        p[1] = (uint8_t)val;
    } else if (val <= 0xFFFFu) {
        p[0] = (uint8_t)(mt | 25u);
        p[1] = (uint8_t)(val >> 8);
        p[2] = (uint8_t)(val & 0xFFu);
    } else if (val <= 0xFFFFFFFFu) {
        p[0] = (uint8_t)(mt | 26u);
        p[1] = (uint8_t)(val >> 24);
        p[2] = (uint8_t)((val >> 16) & 0xFFu);
        p[3] = (uint8_t)((val >> 8) & 0xFFu);
        p[4] = (uint8_t)(val & 0xFFu);
    } else {
        p[0] = (uint8_t)(mt | 27u);
        p[1] = (uint8_t)(val >> 56);
        p[2] = (uint8_t)((val >> 48) & 0xFFu);
        p[3] = (uint8_t)((val >> 40) & 0xFFu);
        p[4] = (uint8_t)((val >> 32) & 0xFFu);
        p[5] = (uint8_t)((val >> 24) & 0xFFu);
        p[6] = (uint8_t)((val >> 16) & 0xFFu);
        p[7] = (uint8_t)((val >> 8) & 0xFFu);
        p[8] = (uint8_t)(val & 0xFFu);
    }

    w->len += needed;
    return KIRA_CBOR_OK;
}

static kira_cbor_err_t decode_head(kira_cbor_reader_t *r,
                                   kira_cbor_major_t expected_major,
                                   uint64_t *out_val) {
    if (r == NULL || out_val == NULL || (r->buf == NULL && r->len > 0)) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    if (r->pos >= r->len) {
        return KIRA_CBOR_ERR_TRUNCATED;
    }

    uint8_t ib = r->buf[r->pos];
    kira_cbor_major_t major = (kira_cbor_major_t)(ib >> 5);
    uint8_t ai = (uint8_t)(ib & 0x1Fu);

    if (major != expected_major) {
        return KIRA_CBOR_ERR_TYPE_MISMATCH;
    }

    size_t rem = r->len - r->pos;
    uint64_t val = 0;
    size_t consumed = 0;

    if (ai < 24u) {
        val = ai;
        consumed = 1u;
    } else if (ai == 24u) {
        if (rem < 2u) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        val = r->buf[r->pos + 1u];
        if (r->strict_canonical && val < 24u) {
            return KIRA_CBOR_ERR_NON_CANONICAL;
        }
        consumed = 2u;
    } else if (ai == 25u) {
        if (rem < 3u) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        val = ((uint64_t)r->buf[r->pos + 1u] << 8) |
              (uint64_t)r->buf[r->pos + 2u];
        if (r->strict_canonical && val <= 0xFFu) {
            return KIRA_CBOR_ERR_NON_CANONICAL;
        }
        consumed = 3u;
    } else if (ai == 26u) {
        if (rem < 5u) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        val = ((uint64_t)r->buf[r->pos + 1u] << 24) |
              ((uint64_t)r->buf[r->pos + 2u] << 16) |
              ((uint64_t)r->buf[r->pos + 3u] << 8) |
              (uint64_t)r->buf[r->pos + 4u];
        if (r->strict_canonical && val <= 0xFFFFu) {
            return KIRA_CBOR_ERR_NON_CANONICAL;
        }
        consumed = 5u;
    } else if (ai == 27u) {
        if (rem < 9u) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        val = ((uint64_t)r->buf[r->pos + 1u] << 56) |
              ((uint64_t)r->buf[r->pos + 2u] << 48) |
              ((uint64_t)r->buf[r->pos + 3u] << 40) |
              ((uint64_t)r->buf[r->pos + 4u] << 32) |
              ((uint64_t)r->buf[r->pos + 5u] << 24) |
              ((uint64_t)r->buf[r->pos + 6u] << 16) |
              ((uint64_t)r->buf[r->pos + 7u] << 8) |
              (uint64_t)r->buf[r->pos + 8u];
        if (r->strict_canonical && val <= 0xFFFFFFFFu) {
            return KIRA_CBOR_ERR_NON_CANONICAL;
        }
        consumed = 9u;
    } else if (ai == 31u) {
        return KIRA_CBOR_ERR_INDEFINITE;
    } else {
        return KIRA_CBOR_ERR_MALFORMED;
    }

    r->pos += consumed;
    *out_val = val;
    return KIRA_CBOR_OK;
}

/* ============================================================================
 * Writer API
 * ============================================================================ */

kira_cbor_err_t kira_cbor_writer_init(kira_cbor_writer_t *w, uint8_t *buf, size_t cap) {
    if (w == NULL || (buf == NULL && cap > 0)) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    return KIRA_CBOR_OK;
}

size_t kira_cbor_writer_len(const kira_cbor_writer_t *w) {
    return (w != NULL) ? w->len : 0u;
}

size_t kira_cbor_writer_remaining(const kira_cbor_writer_t *w) {
    if (w == NULL || w->len > w->cap) {
        return 0u;
    }
    return w->cap - w->len;
}

kira_cbor_err_t kira_cbor_encode_uint(kira_cbor_writer_t *w, uint64_t val) {
    return encode_head(w, KIRA_CBOR_MAJOR_UINT, val);
}

kira_cbor_err_t kira_cbor_encode_nint(kira_cbor_writer_t *w, uint64_t mag) {
    return encode_head(w, KIRA_CBOR_MAJOR_NINT, mag);
}

kira_cbor_err_t kira_cbor_encode_int(kira_cbor_writer_t *w, int64_t val) {
    if (val >= 0) {
        return encode_head(w, KIRA_CBOR_MAJOR_UINT, (uint64_t)val);
    }
    /* Safe for INT64_MIN: -(INT64_MIN + 1) == INT64_MAX */
    uint64_t mag = (uint64_t)(-(val + 1));
    return encode_head(w, KIRA_CBOR_MAJOR_NINT, mag);
}

kira_cbor_err_t kira_cbor_encode_bstr(kira_cbor_writer_t *w,
                                      const uint8_t *data,
                                      size_t len) {
    if (w == NULL || (data == NULL && len > 0)) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }

    size_t head_len = head_encoded_size((uint64_t)len);
    size_t rem = kira_cbor_writer_remaining(w);
    if (len > rem || head_len > rem - len) {
        return KIRA_CBOR_ERR_BUFFER_TOO_SMALL;
    }

    kira_cbor_err_t err = encode_head(w, KIRA_CBOR_MAJOR_BSTR, (uint64_t)len);
    if (err != KIRA_CBOR_OK) {
        return err;
    }

    if (len > 0) {
        memcpy(w->buf + w->len, data, len);
        w->len += len;
    }
    return KIRA_CBOR_OK;
}

kira_cbor_err_t kira_cbor_encode_tstr(kira_cbor_writer_t *w,
                                      const char *str,
                                      size_t len) {
    if (w == NULL || (str == NULL && len > 0)) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    if (!kira_cbor_validate_utf8((const uint8_t *)str, len)) {
        return KIRA_CBOR_ERR_INVALID_UTF8;
    }

    size_t head_len = head_encoded_size((uint64_t)len);
    size_t rem = kira_cbor_writer_remaining(w);
    if (len > rem || head_len > rem - len) {
        return KIRA_CBOR_ERR_BUFFER_TOO_SMALL;
    }

    kira_cbor_err_t err = encode_head(w, KIRA_CBOR_MAJOR_TSTR, (uint64_t)len);
    if (err != KIRA_CBOR_OK) {
        return err;
    }

    if (len > 0) {
        memcpy(w->buf + w->len, str, len);
        w->len += len;
    }
    return KIRA_CBOR_OK;
}

kira_cbor_err_t kira_cbor_encode_cstr(kira_cbor_writer_t *w, const char *str) {
    if (str == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    return kira_cbor_encode_tstr(w, str, strlen(str));
}

kira_cbor_err_t kira_cbor_encode_array_header(kira_cbor_writer_t *w, uint64_t count) {
    return encode_head(w, KIRA_CBOR_MAJOR_ARRAY, count);
}

kira_cbor_err_t kira_cbor_encode_map_header(kira_cbor_writer_t *w, uint64_t pairs) {
    return encode_head(w, KIRA_CBOR_MAJOR_MAP, pairs);
}

kira_cbor_err_t kira_cbor_encode_bool(kira_cbor_writer_t *w, bool val) {
    return encode_head(w, KIRA_CBOR_MAJOR_SIMPLE,
                       val ? KIRA_CBOR_SIMPLE_TRUE : KIRA_CBOR_SIMPLE_FALSE);
}

kira_cbor_err_t kira_cbor_encode_null(kira_cbor_writer_t *w) {
    return encode_head(w, KIRA_CBOR_MAJOR_SIMPLE, KIRA_CBOR_SIMPLE_NULL);
}

/* ============================================================================
 * Reader API
 * ============================================================================ */

kira_cbor_err_t kira_cbor_reader_init(kira_cbor_reader_t *r,
                                      const uint8_t *buf,
                                      size_t len) {
    if (r == NULL || (buf == NULL && len > 0)) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    r->buf = buf;
    r->len = len;
    r->pos = 0;
    r->strict_canonical = true;
    return KIRA_CBOR_OK;
}

size_t kira_cbor_reader_remaining(const kira_cbor_reader_t *r) {
    if (r == NULL || r->pos > r->len) {
        return 0u;
    }
    return r->len - r->pos;
}

kira_cbor_err_t kira_cbor_peek_major(const kira_cbor_reader_t *r,
                                     kira_cbor_major_t *out_major) {
    if (r == NULL || out_major == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    if (r->pos >= r->len) {
        return KIRA_CBOR_ERR_TRUNCATED;
    }
    *out_major = (kira_cbor_major_t)(r->buf[r->pos] >> 5);
    return KIRA_CBOR_OK;
}

kira_cbor_err_t kira_cbor_decode_uint(kira_cbor_reader_t *r, uint64_t *out_val) {
    return decode_head(r, KIRA_CBOR_MAJOR_UINT, out_val);
}

kira_cbor_err_t kira_cbor_decode_nint(kira_cbor_reader_t *r, uint64_t *out_mag) {
    return decode_head(r, KIRA_CBOR_MAJOR_NINT, out_mag);
}

kira_cbor_err_t kira_cbor_decode_int(kira_cbor_reader_t *r, int64_t *out_val) {
    if (r == NULL || out_val == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }

    kira_cbor_major_t major;
    kira_cbor_err_t err = kira_cbor_peek_major(r, &major);
    if (err != KIRA_CBOR_OK) {
        return err;
    }

    size_t saved = r->pos;
    uint64_t raw = 0;

    if (major == KIRA_CBOR_MAJOR_UINT) {
        err = decode_head(r, KIRA_CBOR_MAJOR_UINT, &raw);
        if (err != KIRA_CBOR_OK) {
            return err;
        }
        if (raw > (uint64_t)INT64_MAX) {
            r->pos = saved;
            return KIRA_CBOR_ERR_OVERFLOW;
        }
        *out_val = (int64_t)raw;
        return KIRA_CBOR_OK;
    } else if (major == KIRA_CBOR_MAJOR_NINT) {
        err = decode_head(r, KIRA_CBOR_MAJOR_NINT, &raw);
        if (err != KIRA_CBOR_OK) {
            return err;
        }
        if (raw > (uint64_t)INT64_MAX) {
            r->pos = saved;
            return KIRA_CBOR_ERR_OVERFLOW;
        }
        *out_val = -1 - (int64_t)raw;
        return KIRA_CBOR_OK;
    }

    return KIRA_CBOR_ERR_TYPE_MISMATCH;
}

kira_cbor_err_t kira_cbor_decode_bstr(kira_cbor_reader_t *r,
                                      const uint8_t **out_ptr,
                                      size_t *out_len) {
    if (r == NULL || out_ptr == NULL || out_len == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }

    size_t saved = r->pos;
    uint64_t slen = 0;
    kira_cbor_err_t err = decode_head(r, KIRA_CBOR_MAJOR_BSTR, &slen);
    if (err != KIRA_CBOR_OK) {
        return err;
    }

    if (slen > (uint64_t)(r->len - r->pos)) {
        r->pos = saved;
        return KIRA_CBOR_ERR_TRUNCATED;
    }

    *out_ptr = (slen > 0) ? (r->buf + r->pos) : NULL;
    *out_len = (size_t)slen;
    r->pos += (size_t)slen;
    return KIRA_CBOR_OK;
}

kira_cbor_err_t kira_cbor_decode_tstr(kira_cbor_reader_t *r,
                                      const char **out_ptr,
                                      size_t *out_len) {
    if (r == NULL || out_ptr == NULL || out_len == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }

    size_t saved = r->pos;
    uint64_t slen = 0;
    kira_cbor_err_t err = decode_head(r, KIRA_CBOR_MAJOR_TSTR, &slen);
    if (err != KIRA_CBOR_OK) {
        return err;
    }

    if (slen > (uint64_t)(r->len - r->pos)) {
        r->pos = saved;
        return KIRA_CBOR_ERR_TRUNCATED;
    }

    const uint8_t *ptr = (slen > 0) ? (r->buf + r->pos) : NULL;
    if (!kira_cbor_validate_utf8(ptr, (size_t)slen)) {
        r->pos = saved;
        return KIRA_CBOR_ERR_INVALID_UTF8;
    }

    *out_ptr = (const char *)ptr;
    *out_len = (size_t)slen;
    r->pos += (size_t)slen;
    return KIRA_CBOR_OK;
}

kira_cbor_err_t kira_cbor_decode_array_header(kira_cbor_reader_t *r, uint64_t *out_count) {
    return decode_head(r, KIRA_CBOR_MAJOR_ARRAY, out_count);
}

kira_cbor_err_t kira_cbor_decode_map_header(kira_cbor_reader_t *r, uint64_t *out_pairs) {
    return decode_head(r, KIRA_CBOR_MAJOR_MAP, out_pairs);
}

kira_cbor_err_t kira_cbor_decode_bool(kira_cbor_reader_t *r, bool *out_val) {
    if (r == NULL || out_val == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    if (r->pos >= r->len) {
        return KIRA_CBOR_ERR_TRUNCATED;
    }

    uint8_t ib = r->buf[r->pos];
    if ((ib >> 5) != (uint8_t)KIRA_CBOR_MAJOR_SIMPLE) {
        return KIRA_CBOR_ERR_TYPE_MISMATCH;
    }

    uint8_t ai = (uint8_t)(ib & 0x1Fu);
    if (ai == KIRA_CBOR_SIMPLE_FALSE) {
        *out_val = false;
        r->pos += 1u;
        return KIRA_CBOR_OK;
    } else if (ai == KIRA_CBOR_SIMPLE_TRUE) {
        *out_val = true;
        r->pos += 1u;
        return KIRA_CBOR_OK;
    }

    return KIRA_CBOR_ERR_TYPE_MISMATCH;
}

kira_cbor_err_t kira_cbor_decode_null(kira_cbor_reader_t *r) {
    if (r == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    if (r->pos >= r->len) {
        return KIRA_CBOR_ERR_TRUNCATED;
    }

    uint8_t ib = r->buf[r->pos];
    if ((ib >> 5) != (uint8_t)KIRA_CBOR_MAJOR_SIMPLE) {
        return KIRA_CBOR_ERR_TYPE_MISMATCH;
    }
    if ((ib & 0x1Fu) != KIRA_CBOR_SIMPLE_NULL) {
        return KIRA_CBOR_ERR_TYPE_MISMATCH;
    }

    r->pos += 1u;
    return KIRA_CBOR_OK;
}

static kira_cbor_err_t skip_value_depth(kira_cbor_reader_t *r, uint32_t depth) {
    if (depth > KIRA_CBOR_MAX_DEPTH) {
        return KIRA_CBOR_ERR_DEPTH_EXCEEDED;
    }

    kira_cbor_major_t major;
    kira_cbor_err_t err = kira_cbor_peek_major(r, &major);
    if (err != KIRA_CBOR_OK) {
        return err;
    }

    switch (major) {
        case KIRA_CBOR_MAJOR_UINT:
        case KIRA_CBOR_MAJOR_NINT: {
            uint64_t dummy = 0;
            return decode_head(r, major, &dummy);
        }
        case KIRA_CBOR_MAJOR_BSTR: {
            const uint8_t *ptr = NULL;
            size_t slen = 0;
            return kira_cbor_decode_bstr(r, &ptr, &slen);
        }
        case KIRA_CBOR_MAJOR_TSTR: {
            const char *ptr = NULL;
            size_t slen = 0;
            return kira_cbor_decode_tstr(r, &ptr, &slen);
        }
        case KIRA_CBOR_MAJOR_ARRAY: {
            uint64_t count = 0;
            err = decode_head(r, KIRA_CBOR_MAJOR_ARRAY, &count);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            if (count > (uint64_t)kira_cbor_reader_remaining(r)) {
                return KIRA_CBOR_ERR_TRUNCATED;
            }
            for (uint64_t i = 0; i < count; i++) {
                err = skip_value_depth(r, depth + 1u);
                if (err != KIRA_CBOR_OK) {
                    return err;
                }
            }
            return KIRA_CBOR_OK;
        }
        case KIRA_CBOR_MAJOR_MAP: {
            uint64_t pairs = 0;
            err = decode_head(r, KIRA_CBOR_MAJOR_MAP, &pairs);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            if (pairs > (uint64_t)(kira_cbor_reader_remaining(r) / 2u)) {
                return KIRA_CBOR_ERR_TRUNCATED;
            }
            for (uint64_t i = 0; i < pairs; i++) {
                err = skip_value_depth(r, depth + 1u);
                if (err != KIRA_CBOR_OK) {
                    return err;
                }
                err = skip_value_depth(r, depth + 1u);
                if (err != KIRA_CBOR_OK) {
                    return err;
                }
            }
            return KIRA_CBOR_OK;
        }
        case KIRA_CBOR_MAJOR_TAG: {
            uint64_t tag = 0;
            err = decode_head(r, KIRA_CBOR_MAJOR_TAG, &tag);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            return skip_value_depth(r, depth + 1u);
        }
        case KIRA_CBOR_MAJOR_SIMPLE: {
            uint8_t ai = (uint8_t)(r->buf[r->pos] & 0x1Fu);
            size_t rem = r->len - r->pos;
            if (ai < 24u) {
                r->pos += 1u;
                return KIRA_CBOR_OK;
            } else if (ai == 24u) {
                if (rem < 2u) {
                    return KIRA_CBOR_ERR_TRUNCATED;
                }
                /* RFC 8949 Section 3.3: 1-byte simple value must be >= 32 */
                if (r->buf[r->pos + 1u] < 32u) {
                    return KIRA_CBOR_ERR_MALFORMED;
                }
                r->pos += 2u;
                return KIRA_CBOR_OK;
            } else if (ai == 25u) {
                if (rem < 3u) {
                    return KIRA_CBOR_ERR_TRUNCATED;
                }
                r->pos += 3u;
                return KIRA_CBOR_OK;
            } else if (ai == 26u) {
                if (rem < 5u) {
                    return KIRA_CBOR_ERR_TRUNCATED;
                }
                r->pos += 5u;
                return KIRA_CBOR_OK;
            } else if (ai == 27u) {
                if (rem < 9u) {
                    return KIRA_CBOR_ERR_TRUNCATED;
                }
                r->pos += 9u;
                return KIRA_CBOR_OK;
            } else if (ai == 31u) {
                return KIRA_CBOR_ERR_INDEFINITE;
            }
            return KIRA_CBOR_ERR_MALFORMED;
        }
        default:
            return KIRA_CBOR_ERR_MALFORMED;
    }
}

kira_cbor_err_t kira_cbor_skip_value(kira_cbor_reader_t *r) {
    if (r == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    size_t saved = r->pos;
    kira_cbor_err_t err = skip_value_depth(r, 0u);
    if (err != KIRA_CBOR_OK) {
        r->pos = saved;
    }
    return err;
}

/* ============================================================================
 * WebAuthn / FIDO2 CTAP2 AuthenticatorData & COSE_Key Parsers
 * ============================================================================ */

kira_cbor_err_t kira_cbor_parse_authdata(const uint8_t *buf,
                                         size_t len,
                                         kira_cbor_authdata_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }
    if (len < KIRA_CBOR_AUTHDATA_MIN_LEN) {
        return KIRA_CBOR_ERR_TRUNCATED;
    }

    memset(out, 0, sizeof(*out));

    /* Bytes 0..31: SHA-256 RP ID hash */
    memcpy(out->rp_id_hash, buf, KIRA_CBOR_RP_ID_HASH_LEN);

    /* Byte 32: flags bitmask */
    out->flags = buf[32];

    /* Bytes 33..36: big-endian 32-bit signature counter */
    out->sign_count = ((uint32_t)buf[33] << 24) |
                      ((uint32_t)buf[34] << 16) |
                      ((uint32_t)buf[35] << 8) |
                      (uint32_t)buf[36];

    size_t offset = KIRA_CBOR_AUTHDATA_MIN_LEN;

    /* Optional Attested Credential Data (AT flag = 0x40) */
    if ((out->flags & KIRA_CBOR_AUTHDATA_FLAG_AT) != 0u) {
        if (len - offset < KIRA_CBOR_AAGUID_LEN + 2u) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        memcpy(out->aaguid, buf + offset, KIRA_CBOR_AAGUID_LEN);
        offset += KIRA_CBOR_AAGUID_LEN;

        out->cred_id_len = (uint16_t)(((uint16_t)buf[offset] << 8) |
                                      (uint16_t)buf[offset + 1u]);
        offset += 2u;

        if (len - offset < (size_t)out->cred_id_len) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        out->cred_id = (out->cred_id_len > 0u) ? (buf + offset) : NULL;
        offset += (size_t)out->cred_id_len;
        out->has_attested_cred = true;

        /* Mandatory CBOR-encoded credentialPublicKey (COSE_Key map) when AT is set */
        if (offset >= len) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        {
            kira_cbor_reader_t r;
            kira_cbor_err_t err = kira_cbor_reader_init(&r, buf + offset, len - offset);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            kira_cbor_major_t major;
            err = kira_cbor_peek_major(&r, &major);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            if (major != KIRA_CBOR_MAJOR_MAP) {
                return KIRA_CBOR_ERR_TYPE_MISMATCH;
            }
            err = kira_cbor_skip_value(&r);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            kira_cbor_cose_key_t parsed_ck;
            err = kira_cbor_parse_cose_key(buf + offset, r.pos, &parsed_ck);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            out->cose_key = buf + offset;
            out->cose_key_len = r.pos;
            offset += r.pos;
        }
    }

    /* Optional Extension Data (ED flag = 0x80) */
    if ((out->flags & KIRA_CBOR_AUTHDATA_FLAG_ED) != 0u) {
        if (offset >= len) {
            return KIRA_CBOR_ERR_TRUNCATED;
        }
        kira_cbor_reader_t r;
        kira_cbor_err_t err = kira_cbor_reader_init(&r, buf + offset, len - offset);
        if (err != KIRA_CBOR_OK) {
            return err;
        }
        kira_cbor_major_t major;
        err = kira_cbor_peek_major(&r, &major);
        if (err != KIRA_CBOR_OK) {
            return err;
        }
        if (major != KIRA_CBOR_MAJOR_MAP) {
            return KIRA_CBOR_ERR_TYPE_MISMATCH;
        }
        err = kira_cbor_skip_value(&r);
        if (err != KIRA_CBOR_OK) {
            return err;
        }
        out->extensions = buf + offset;
        out->extensions_len = r.pos;
        out->has_extensions = true;
        offset += r.pos;
    }

    if (offset != len) {
        return KIRA_CBOR_ERR_TRAILING_DATA;
    }

    return KIRA_CBOR_OK;
}

kira_cbor_err_t kira_cbor_parse_cose_key(const uint8_t *buf,
                                         size_t len,
                                         kira_cbor_cose_key_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_CBOR_ERR_INVALID_ARG;
    }

    memset(out, 0, sizeof(*out));

    kira_cbor_reader_t r;
    kira_cbor_err_t err = kira_cbor_reader_init(&r, buf, len);
    if (err != KIRA_CBOR_OK) {
        return err;
    }

    uint64_t pairs = 0;
    err = kira_cbor_decode_map_header(&r, &pairs);
    if (err != KIRA_CBOR_OK) {
        return err;
    }
    if (pairs == 0u) {
        return KIRA_CBOR_ERR_MALFORMED;
    }
    if (pairs > (uint64_t)(kira_cbor_reader_remaining(&r) / 2u)) {
        return KIRA_CBOR_ERR_TRUNCATED;
    }

    enum {
        COSE_SEEN_KTY = (1u << 0),
        COSE_SEEN_ALG = (1u << 1),
        COSE_SEEN_CRV = (1u << 2),
        COSE_SEEN_X   = (1u << 3),
        COSE_SEEN_Y   = (1u << 4)
    };
    uint32_t seen_mask = 0u;
    int64_t seen_other[32];
    size_t seen_other_cnt = 0u;

    for (uint64_t i = 0; i < pairs; i++) {
        kira_cbor_major_t key_major;
        err = kira_cbor_peek_major(&r, &key_major);
        if (err != KIRA_CBOR_OK) {
            return err;
        }

        if (key_major == KIRA_CBOR_MAJOR_UINT || key_major == KIRA_CBOR_MAJOR_NINT) {
            int64_t label = 0;
            err = kira_cbor_decode_int(&r, &label);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            switch (label) {
                case 1: /* kty */
                    if ((seen_mask & COSE_SEEN_KTY) != 0u) {
                        return KIRA_CBOR_ERR_MALFORMED;
                    }
                    seen_mask |= COSE_SEEN_KTY;
                    err = kira_cbor_decode_int(&r, &out->kty);
                    break;
                case 3: /* alg */
                    if ((seen_mask & COSE_SEEN_ALG) != 0u) {
                        return KIRA_CBOR_ERR_MALFORMED;
                    }
                    seen_mask |= COSE_SEEN_ALG;
                    err = kira_cbor_decode_int(&r, &out->alg);
                    break;
                case -1: /* crv */
                    if ((seen_mask & COSE_SEEN_CRV) != 0u) {
                        return KIRA_CBOR_ERR_MALFORMED;
                    }
                    seen_mask |= COSE_SEEN_CRV;
                    err = kira_cbor_decode_int(&r, &out->crv);
                    break;
                case -2: /* x coordinate */
                    if ((seen_mask & COSE_SEEN_X) != 0u) {
                        return KIRA_CBOR_ERR_MALFORMED;
                    }
                    seen_mask |= COSE_SEEN_X;
                    err = kira_cbor_decode_bstr(&r, &out->x, &out->x_len);
                    break;
                case -3: /* y coordinate */
                    if ((seen_mask & COSE_SEEN_Y) != 0u) {
                        return KIRA_CBOR_ERR_MALFORMED;
                    }
                    seen_mask |= COSE_SEEN_Y;
                    err = kira_cbor_decode_bstr(&r, &out->y, &out->y_len);
                    break;
                default:
                    for (size_t j = 0u; j < seen_other_cnt; j++) {
                        if (seen_other[j] == label) {
                            return KIRA_CBOR_ERR_MALFORMED;
                        }
                    }
                    if (seen_other_cnt < (sizeof(seen_other) / sizeof(seen_other[0]))) {
                        seen_other[seen_other_cnt++] = label;
                    }
                    err = kira_cbor_skip_value(&r);
                    break;
            }
            if (err != KIRA_CBOR_OK) {
                return err;
            }
        } else {
            err = kira_cbor_skip_value(&r);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
            err = kira_cbor_skip_value(&r);
            if (err != KIRA_CBOR_OK) {
                return err;
            }
        }
    }

    if (kira_cbor_reader_remaining(&r) != 0u) {
        return KIRA_CBOR_ERR_TRAILING_DATA;
    }

    if ((seen_mask & (COSE_SEEN_KTY | COSE_SEEN_ALG)) != (COSE_SEEN_KTY | COSE_SEEN_ALG)) {
        return KIRA_CBOR_ERR_MALFORMED;
    }

    return KIRA_CBOR_OK;
}
