#include "kira_pki_trust.h"

#include <string.h>

/* --------------------------------------------------------------------------
 * Immutable .rodata OID tables (0 B static .bss, 0 B static .data)
 * -------------------------------------------------------------------------- */

/* Signature & public-key algorithm OIDs (DER value bytes only) */
static const uint8_t K_OID_ED25519[] = {
    0x2BU, 0x65U, 0x70U
}; /* 1.3.101.112 */

static const uint8_t K_OID_ECDSA_WITH_SHA256[] = {
    0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U
}; /* 1.2.840.10045.4.3.2 */

static const uint8_t K_OID_EC_PUBLIC_KEY[] = {
    0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U
}; /* 1.2.840.10045.2.1 */

static const uint8_t K_OID_SECP256R1[] = {
    0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U
}; /* 1.2.840.10045.3.1.7 */

static const uint8_t K_OID_ML_DSA_65[] = {
    0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x12U
}; /* 2.16.840.1.101.3.4.3.18 */

static const uint8_t K_OID_ML_DSA_87[] = {
    0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x13U
}; /* 2.16.840.1.101.3.4.3.19 */

static const uint8_t K_OID_SLH_DSA_SHA2_128S[] = {
    0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x14U
}; /* 2.16.840.1.101.3.4.3.20 */

static const uint8_t K_OID_HYBRID_P256_ML65[] = {
    0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x06U, 0x2DU
}; /* 1.3.6.1.5.5.7.6.45 */

static const uint8_t K_OID_HYBRID_ED25519_ML65[] = {
    0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x06U, 0x30U
}; /* 1.3.6.1.5.5.7.6.48 */

static const uint8_t K_OID_HYBRID_ED25519_ML87[] = {
    0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x06U, 0x33U
}; /* 1.3.6.1.5.5.7.6.51 */

/* Standard X.509v3 extension OIDs */
static const uint8_t K_OID_EXT_KEY_USAGE[] = {
    0x55U, 0x1DU, 0x0FU
}; /* 2.5.29.15 */

static const uint8_t K_OID_EXT_BASIC_CONSTRAINTS[] = {
    0x55U, 0x1DU, 0x13U
}; /* 2.5.29.19 */

static const uint8_t K_OID_EXT_SUBJECT_KEY_ID[] = {
    0x55U, 0x1DU, 0x0EU
}; /* 2.5.29.14 */

static const uint8_t K_OID_EXT_AUTH_KEY_ID[] = {
    0x55U, 0x1DU, 0x23U
}; /* 2.5.29.35 */

static const uint8_t K_OID_EXT_SAN[] = {
    0x55U, 0x1DU, 0x11U
}; /* 2.5.29.17 */

static const uint8_t K_OID_EXT_EKU[] = {
    0x55U, 0x1DU, 0x25U
}; /* 2.5.29.37 */

/* --------------------------------------------------------------------------
 * Slice & constant-time comparison helpers
 * -------------------------------------------------------------------------- */

static bool kira_slice_eq(kira_pki_slice_t a, kira_pki_slice_t b) {
    if (a.len != b.len) {
        return false;
    }
    if (a.len == 0U) {
        return true;
    }
    if (a.ptr == NULL || b.ptr == NULL) {
        return false;
    }
    uint8_t diff = 0U;
    for (size_t i = 0U; i < a.len; ++i) {
        diff |= (uint8_t)(a.ptr[i] ^ b.ptr[i]);
    }
    return diff == 0U;
}

static bool kira_oid_eq(kira_pki_slice_t oid,
                        const uint8_t *expected,
                        size_t expected_len) {
    kira_pki_slice_t ref = { expected, expected_len };
    return kira_slice_eq(oid, ref);
}

/* --------------------------------------------------------------------------
 * Caller-owned scratchpad & bump arena
 * -------------------------------------------------------------------------- */

int kira_pki_scratch_init(kira_pki_scratch_t *scratch,
                          uint8_t *arena_buf,
                          size_t arena_cap) {
    if (scratch == NULL) {
        return KIRA_PKI_ERR_ARGS;
    }
    if (arena_cap > 0U && arena_buf == NULL) {
        return KIRA_PKI_ERR_ARGS;
    }
    memset(scratch, 0, sizeof(*scratch));
    scratch->arena_buf = arena_buf;
    scratch->arena_cap = arena_cap;
    return KIRA_PKI_OK;
}

void kira_pki_scratch_reset_arena(kira_pki_scratch_t *scratch) {
    if (scratch == NULL) {
        return;
    }
    if (scratch->arena_used > scratch->arena_high_water) {
        scratch->arena_high_water = scratch->arena_used;
    }
    scratch->arena_used = 0U;
}

uint8_t *kira_pki_scratch_alloc(kira_pki_scratch_t *scratch,
                                size_t bytes,
                                size_t align) {
    if (scratch == NULL || scratch->arena_buf == NULL) {
        return NULL;
    }
    if (align == 0U) {
        align = 8U;
    }
    if ((align & (align - 1U)) != 0U) {
        return NULL;
    }
    size_t mask = align - 1U;
    if (scratch->arena_used > SIZE_MAX - mask) {
        return NULL;
    }
    size_t aligned = (scratch->arena_used + mask) & ~mask;
    if (bytes > scratch->arena_cap || aligned > scratch->arena_cap - bytes) {
        return NULL;
    }
    uint8_t *ptr = scratch->arena_buf + aligned;
    scratch->arena_used = aligned + bytes;
    if (scratch->arena_used > scratch->arena_high_water) {
        scratch->arena_high_water = scratch->arena_used;
    }
    return ptr;
}

/* --------------------------------------------------------------------------
 * Strict canonical ASN.1 DER TLV parser (iterative, zero recursion)
 * -------------------------------------------------------------------------- */

static bool kira_validate_utf8_strict(const uint8_t *s, size_t len) {
    size_t i = 0U;
    while (i < len) {
        uint8_t b0 = s[i];
        if (b0 <= 0x7FU) {
            i += 1U;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (len - i < 2U) {
                return false;
            }
            uint8_t b1 = s[i + 1U];
            if ((b1 & 0xC0U) != 0x80U) {
                return false;
            }
            i += 2U;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            if (len - i < 3U) {
                return false;
            }
            uint8_t b1 = s[i + 1U];
            uint8_t b2 = s[i + 2U];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
                return false;
            }
            /* Reject overlong encodings and UTF-16 surrogates (U+D800..U+DFFF) */
            if (b0 == 0xE0U && b1 < 0xA0U) {
                return false;
            }
            if (b0 == 0xEDU && b1 >= 0xA0U) {
                return false;
            }
            i += 3U;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            if (len - i < 4U) {
                return false;
            }
            uint8_t b1 = s[i + 1U];
            uint8_t b2 = s[i + 2U];
            uint8_t b3 = s[i + 3U];
            if ((b1 & 0xC0U) != 0x80U ||
                (b2 & 0xC0U) != 0x80U ||
                (b3 & 0xC0U) != 0x80U) {
                return false;
            }
            /* Reject overlong (< U+10000) and > U+10FFFF */
            if (b0 == 0xF0U && b1 < 0x90U) {
                return false;
            }
            if (b0 == 0xF4U && b1 > 0x8FU) {
                return false;
            }
            i += 4U;
        } else {
            return false;
        }
    }
    return true;
}

static bool kira_validate_printable_string(const uint8_t *s, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        uint8_t c = s[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == ' ' || c == '\'' || c == '(' || c == ')' ||
                  c == '+' || c == ',' || c == '-' || c == '.' ||
                  c == '/' || c == ':' || c == '=' || c == '?';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static bool kira_validate_ia5_string(const uint8_t *s, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] > 0x7FU) {
            return false;
        }
    }
    return true;
}

static int kira_validate_primitive_der(const kira_pki_der_tlv_t *tlv) {
    const uint8_t *v = tlv->value.ptr;
    size_t len = tlv->value.len;

    switch (tlv->tag) {
    case KIRA_PKI_TAG_BOOLEAN:
        if (len != 1U || (v[0] != 0x00U && v[0] != 0xFFU)) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        return KIRA_PKI_OK;

    case KIRA_PKI_TAG_INTEGER:
        if (len == 0U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        if (len >= 2U) {
            if (v[0] == 0x00U && (v[1] & 0x80U) == 0U) {
                return KIRA_PKI_ERR_DER_NON_CANONICAL;
            }
            if (v[0] == 0xFFU && (v[1] & 0x80U) != 0U) {
                return KIRA_PKI_ERR_DER_NON_CANONICAL;
            }
        }
        return KIRA_PKI_OK;

    case KIRA_PKI_TAG_BIT_STRING: {
        if (len == 0U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        uint8_t unused = v[0];
        if (unused > 7U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        if (len == 1U && unused != 0U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        if (unused > 0U) {
            uint8_t mask = (uint8_t)((1U << unused) - 1U);
            if ((v[len - 1U] & mask) != 0U) {
                return KIRA_PKI_ERR_DER_NON_CANONICAL;
            }
        }
        return KIRA_PKI_OK;
    }

    case KIRA_PKI_TAG_NULL:
        if (len != 0U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        return KIRA_PKI_OK;

    case KIRA_PKI_TAG_OID:
        if (len == 0U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        /* Last byte must not have continuation bit set; reject overlong arcs */
        if ((v[len - 1U] & 0x80U) != 0U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        for (size_t i = 1U; i < len; ++i) {
            bool arc_start = (i == 1U) || ((v[i - 1U] & 0x80U) == 0U);
            if (arc_start && v[i] == 0x80U) {
                return KIRA_PKI_ERR_DER_NON_CANONICAL;
            }
        }
        return KIRA_PKI_OK;

    case KIRA_PKI_TAG_UTF8_STRING:
        if (!kira_validate_utf8_strict(v, len)) {
            return KIRA_PKI_ERR_DER_BAD_STRING;
        }
        return KIRA_PKI_OK;

    case KIRA_PKI_TAG_PRINTABLE_STRING:
        if (!kira_validate_printable_string(v, len)) {
            return KIRA_PKI_ERR_DER_BAD_STRING;
        }
        return KIRA_PKI_OK;

    case KIRA_PKI_TAG_IA5_STRING:
        if (!kira_validate_ia5_string(v, len)) {
            return KIRA_PKI_ERR_DER_BAD_STRING;
        }
        return KIRA_PKI_OK;

    default:
        return KIRA_PKI_OK;
    }
}

int kira_pki_der_read_tlv(const uint8_t *buf,
                          size_t buf_len,
                          size_t *offset,
                          kira_pki_der_tlv_t *out) {
    if (buf == NULL || offset == NULL || out == NULL) {
        return KIRA_PKI_ERR_ARGS;
    }
    size_t start = *offset;
    if (start >= buf_len) {
        return KIRA_PKI_ERR_DER_TRUNCATED;
    }

    size_t pos = start;
    uint8_t tag = buf[pos++];
    /* Reject high-tag-number multi-octet tags in strict X.509 DER profile */
    if ((tag & 0x1FU) == 0x1FU) {
        return KIRA_PKI_ERR_DER_NON_CANONICAL;
    }

    if (pos >= buf_len) {
        return KIRA_PKI_ERR_DER_TRUNCATED;
    }

    uint8_t len_byte = buf[pos++];
    if (len_byte == 0x80U) {
        return KIRA_PKI_ERR_DER_INDEFINITE_LEN;
    }
    if (len_byte == 0xFFU) {
        return KIRA_PKI_ERR_DER_NON_CANONICAL;
    }

    size_t val_len = 0U;
    if ((len_byte & 0x80U) == 0U) {
        val_len = (size_t)len_byte;
    } else {
        size_t num_octets = (size_t)(len_byte & 0x7FU);
        if (num_octets == 0U || num_octets > 4U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        if (buf_len - pos < num_octets) {
            return KIRA_PKI_ERR_DER_TRUNCATED;
        }
        /* Reject non-minimal leading zero length octet */
        if (buf[pos] == 0x00U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
        for (size_t i = 0U; i < num_octets; ++i) {
            val_len = (val_len << 8) | (size_t)buf[pos++];
        }
        /* Reject long-form encoding for lengths < 128 */
        if (val_len < 128U) {
            return KIRA_PKI_ERR_DER_NON_CANONICAL;
        }
    }

    if (buf_len - pos < val_len) {
        return KIRA_PKI_ERR_DER_TRUNCATED;
    }

    out->tag = tag;
    out->constructed = (tag & 0x20U) != 0U;
    out->value.ptr = buf + pos;
    out->value.len = val_len;
    out->raw.ptr = buf + start;
    out->raw.len = (pos - start) + val_len;
    *offset = pos + val_len;
    return KIRA_PKI_OK;
}

typedef struct kira_der_walk_frame {
    const uint8_t *ptr;
    size_t         len;
    size_t         offset;
} kira_der_walk_frame_t;

int kira_pki_der_validate_tree(const uint8_t *buf,
                               size_t buf_len,
                               uint8_t max_depth) {
    if (buf == NULL || buf_len == 0U) {
        return KIRA_PKI_ERR_ARGS;
    }
    uint8_t limit = (max_depth == 0U || max_depth > KIRA_PKI_MAX_DER_DEPTH)
                        ? (uint8_t)KIRA_PKI_MAX_DER_DEPTH
                        : max_depth;

    size_t top_off = 0U;
    kira_pki_der_tlv_t root;
    int rc = kira_pki_der_read_tlv(buf, buf_len, &top_off, &root);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (top_off != buf_len) {
        return KIRA_PKI_ERR_DER_TRAILING;
    }

    if (!root.constructed) {
        return kira_validate_primitive_der(&root);
    }

    /* Depth 1 is the root constructed TLV; its children are at depth 2 */
    if (limit < 1U) {
        return KIRA_PKI_ERR_DER_DEPTH_EXCEEDED;
    }

    kira_der_walk_frame_t stack[KIRA_PKI_MAX_DER_DEPTH];
    size_t depth = 1U;
    stack[0].ptr = root.value.ptr;
    stack[0].len = root.value.len;
    stack[0].offset = 0U;

    while (depth > 0U) {
        kira_der_walk_frame_t *frame = &stack[depth - 1U];
        if (frame->offset == frame->len) {
            depth -= 1U;
            continue;
        }

        kira_pki_der_tlv_t child;
        rc = kira_pki_der_read_tlv(frame->ptr, frame->len, &frame->offset, &child);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }

        if (child.constructed) {
            if (depth >= (size_t)limit) {
                return KIRA_PKI_ERR_DER_DEPTH_EXCEEDED;
            }
            stack[depth].ptr = child.value.ptr;
            stack[depth].len = child.value.len;
            stack[depth].offset = 0U;
            depth += 1U;
        } else {
            rc = kira_validate_primitive_der(&child);
            if (rc != KIRA_PKI_OK) {
                return rc;
            }
        }
    }

    return KIRA_PKI_OK;
}

/* --------------------------------------------------------------------------
 * Pure-math RFC 5280 UTC / GeneralizedTime parser (zero TZ/locale state)
 * -------------------------------------------------------------------------- */

static bool kira_parse_digits(const uint8_t *p, size_t n, uint32_t *out) {
    uint32_t val = 0U;
    for (size_t i = 0U; i < n; ++i) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        val = (val * 10U) + (uint32_t)(p[i] - '0');
    }
    *out = val;
    return true;
}

static bool kira_is_leap_year(uint32_t y) {
    return ((y % 4U) == 0U && (y % 100U) != 0U) || ((y % 400U) == 0U);
}

static uint32_t kira_days_in_month(uint32_t y, uint32_t m) {
    static const uint8_t K_DAYS[12] = {
        31U, 28U, 31U, 30U, 31U, 30U, 31U, 31U, 30U, 31U, 30U, 31U
    };
    if (m < 1U || m > 12U) {
        return 0U;
    }
    uint32_t d = K_DAYS[m - 1U];
    if (m == 2U && kira_is_leap_year(y)) {
        d = 29U;
    }
    return d;
}

/* Civil date to days since 1970-01-01 (Gregorian calendar) */
static int64_t kira_days_from_civil(int64_t y, uint32_t m, uint32_t d) {
    y -= (m <= 2U) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint32_t yoe = (uint32_t)(y - era * 400);
    uint32_t doy = (153U * (m + (m > 2U ? (uint32_t)-3 : 9U)) + 2U) / 5U + d - 1U;
    uint32_t doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static int kira_parse_x509_time(const kira_pki_der_tlv_t *tlv, int64_t *out_unix) {
    const uint8_t *p = tlv->value.ptr;
    size_t len = tlv->value.len;
    uint32_t year = 0U, mon = 0U, day = 0U, hour = 0U, min = 0U, sec = 0U;

    if (tlv->tag == KIRA_PKI_TAG_UTC_TIME) {
        if (len != 13U || p[12] != 'Z') {
            return KIRA_PKI_ERR_DER_BAD_TIME;
        }
        uint32_t yy = 0U;
        if (!kira_parse_digits(p + 0U, 2U, &yy) ||
            !kira_parse_digits(p + 2U, 2U, &mon) ||
            !kira_parse_digits(p + 4U, 2U, &day) ||
            !kira_parse_digits(p + 6U, 2U, &hour) ||
            !kira_parse_digits(p + 8U, 2U, &min) ||
            !kira_parse_digits(p + 10U, 2U, &sec)) {
            return KIRA_PKI_ERR_DER_BAD_TIME;
        }
        year = (yy >= 50U) ? (1900U + yy) : (2000U + yy);
    } else if (tlv->tag == KIRA_PKI_TAG_GENERALIZED_TIME) {
        if (len != 15U || p[14] != 'Z') {
            return KIRA_PKI_ERR_DER_BAD_TIME;
        }
        if (!kira_parse_digits(p + 0U, 4U, &year) ||
            !kira_parse_digits(p + 4U, 2U, &mon) ||
            !kira_parse_digits(p + 6U, 2U, &day) ||
            !kira_parse_digits(p + 8U, 2U, &hour) ||
            !kira_parse_digits(p + 10U, 2U, &min) ||
            !kira_parse_digits(p + 12U, 2U, &sec)) {
            return KIRA_PKI_ERR_DER_BAD_TIME;
        }
        if (year < 1970U) {
            return KIRA_PKI_ERR_DER_BAD_TIME;
        }
    } else {
        return KIRA_PKI_ERR_DER_BAD_TIME;
    }

    uint32_t dim = kira_days_in_month(year, mon);
    if (dim == 0U || day < 1U || day > dim || hour > 23U || min > 59U || sec > 59U) {
        return KIRA_PKI_ERR_DER_BAD_TIME;
    }

    int64_t days = kira_days_from_civil((int64_t)year, mon, day);
    *out_unix = days * 86400LL + (int64_t)hour * 3600LL +
                (int64_t)min * 60LL + (int64_t)sec;
    return KIRA_PKI_OK;
}

/* --------------------------------------------------------------------------
 * Closed .rodata algorithm dispatch & fail-closed hybrid verification
 * -------------------------------------------------------------------------- */

static int kira_verify_single_alg(const kira_pki_alg_ops_t *self,
                                  const kira_pki_crypto_ops_t *crypto,
                                  kira_pki_slice_t pubkey,
                                  kira_pki_slice_t msg,
                                  kira_pki_slice_t sig,
                                  kira_pki_scratch_t *scratch) {
    if (self == NULL || crypto == NULL || crypto->verify_primitive == NULL ||
        scratch == NULL) {
        return KIRA_PKI_ERR_NO_CRYPTO_BACKEND;
    }
    if (pubkey.len < self->min_pubkey_len || sig.len < self->min_sig_len) {
        return KIRA_PKI_ERR_SIG_INVALID;
    }

    uint8_t *work_buf = NULL;
    if (self->scratch_required > 0U) {
        work_buf = kira_pki_scratch_alloc(scratch, self->scratch_required, 16U);
        if (work_buf == NULL) {
            return KIRA_PKI_ERR_SCRATCH_TOO_SMALL;
        }
    }

    int rc = crypto->verify_primitive(self->alg_id,
                                      pubkey.ptr, pubkey.len,
                                      msg.ptr, msg.len,
                                      sig.ptr, sig.len,
                                      work_buf, self->scratch_required,
                                      crypto->user_ctx);
    return (rc == KIRA_PKI_OK) ? KIRA_PKI_OK : KIRA_PKI_ERR_SIG_INVALID;
}

/*
 * Composite hybrid keys and signatures are encoded as canonical DER:
 *   SEQUENCE {
 *     classical OCTET STRING,
 *     pqc       OCTET STRING
 *   }
 */
static int kira_parse_composite_pair(kira_pki_slice_t blob,
                                     kira_pki_slice_t *out_classical,
                                     kira_pki_slice_t *out_pqc) {
    size_t off = 0U;
    kira_pki_der_tlv_t seq;
    int rc = kira_pki_der_read_tlv(blob.ptr, blob.len, &off, &seq);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (off != blob.len) {
        return KIRA_PKI_ERR_DER_TRAILING;
    }
    if (seq.tag != KIRA_PKI_TAG_SEQUENCE) {
        return KIRA_PKI_ERR_DER_TAG_MISMATCH;
    }

    size_t inner_off = 0U;
    kira_pki_der_tlv_t part_c;
    kira_pki_der_tlv_t part_q;
    rc = kira_pki_der_read_tlv(seq.value.ptr, seq.value.len, &inner_off, &part_c);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    rc = kira_pki_der_read_tlv(seq.value.ptr, seq.value.len, &inner_off, &part_q);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (inner_off != seq.value.len) {
        return KIRA_PKI_ERR_DER_TRAILING;
    }
    if (part_c.tag != KIRA_PKI_TAG_OCTET_STRING ||
        part_q.tag != KIRA_PKI_TAG_OCTET_STRING) {
        return KIRA_PKI_ERR_DER_TAG_MISMATCH;
    }

    *out_classical = part_c.value;
    *out_pqc = part_q.value;
    return KIRA_PKI_OK;
}

static int kira_verify_hybrid_alg(const kira_pki_alg_ops_t *self,
                                  const kira_pki_crypto_ops_t *crypto,
                                  kira_pki_slice_t pubkey,
                                  kira_pki_slice_t msg,
                                  kira_pki_slice_t sig,
                                  kira_pki_scratch_t *scratch) {
    if (self == NULL || crypto == NULL || crypto->verify_primitive == NULL ||
        scratch == NULL) {
        return KIRA_PKI_ERR_NO_CRYPTO_BACKEND;
    }

    const kira_pki_alg_ops_t *c_ops = kira_pki_alg_lookup_id(self->classical_alg);
    const kira_pki_alg_ops_t *q_ops = kira_pki_alg_lookup_id(self->pqc_alg);
    if (c_ops == NULL || q_ops == NULL || c_ops->verify == NULL ||
        q_ops->verify == NULL) {
        return KIRA_PKI_ERR_ALG_UNSUPPORTED;
    }

    kira_pki_slice_t pk_c = { NULL, 0U }, pk_q = { NULL, 0U };
    kira_pki_slice_t sig_c = { NULL, 0U }, sig_q = { NULL, 0U };
    int rc = kira_parse_composite_pair(pubkey, &pk_c, &pk_q);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    rc = kira_parse_composite_pair(sig, &sig_c, &sig_q);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }

    /* Fail-closed: run BOTH verifiers sequentially, resetting arena between them */
    kira_pki_scratch_reset_arena(scratch);
    int rc_c = c_ops->verify(c_ops, crypto, pk_c, msg, sig_c, scratch);
    kira_pki_scratch_reset_arena(scratch);
    int rc_q = q_ops->verify(q_ops, crypto, pk_q, msg, sig_q, scratch);
    kira_pki_scratch_reset_arena(scratch);

    if (rc_c == KIRA_PKI_OK && rc_q == KIRA_PKI_OK) {
        return KIRA_PKI_OK;
    }
    if (rc_c == KIRA_PKI_ERR_SCRATCH_TOO_SMALL ||
        rc_q == KIRA_PKI_ERR_SCRATCH_TOO_SMALL) {
        return KIRA_PKI_ERR_SCRATCH_TOO_SMALL;
    }
    if (rc_c == KIRA_PKI_OK || rc_q == KIRA_PKI_OK) {
        return KIRA_PKI_ERR_HYBRID_PARTIAL_FAIL;
    }
    return KIRA_PKI_ERR_SIG_INVALID;
}

/* Closed compile-time .rodata algorithm table (zero runtime plugin hooks) */
static const kira_pki_alg_ops_t K_ALG_TABLE[] = {
    {
        KIRA_PKI_ALG_ED25519,
        "ED25519",
        K_OID_ED25519,
        sizeof(K_OID_ED25519),
        false,
        false,
        KIRA_PKI_ALG_UNKNOWN,
        KIRA_PKI_ALG_UNKNOWN,
        32U,
        64U,
        256U,
        kira_verify_single_alg
    },
    {
        KIRA_PKI_ALG_ECDSA_P256,
        "ECDSA_P256",
        K_OID_ECDSA_WITH_SHA256,
        sizeof(K_OID_ECDSA_WITH_SHA256),
        false,
        false,
        KIRA_PKI_ALG_UNKNOWN,
        KIRA_PKI_ALG_UNKNOWN,
        33U,
        64U,
        512U,
        kira_verify_single_alg
    },
    {
        KIRA_PKI_ALG_ML_DSA_65,
        "ML_DSA_65",
        K_OID_ML_DSA_65,
        sizeof(K_OID_ML_DSA_65),
        true,
        false,
        KIRA_PKI_ALG_UNKNOWN,
        KIRA_PKI_ALG_UNKNOWN,
        32U,
        64U,
        4096U,
        kira_verify_single_alg
    },
    {
        KIRA_PKI_ALG_ML_DSA_87,
        "ML_DSA_87",
        K_OID_ML_DSA_87,
        sizeof(K_OID_ML_DSA_87),
        true,
        false,
        KIRA_PKI_ALG_UNKNOWN,
        KIRA_PKI_ALG_UNKNOWN,
        32U,
        64U,
        8192U,
        kira_verify_single_alg
    },
    {
        KIRA_PKI_ALG_SLH_DSA_SHA2_128S,
        "SLH_DSA_SHA2_128S",
        K_OID_SLH_DSA_SHA2_128S,
        sizeof(K_OID_SLH_DSA_SHA2_128S),
        true,
        false,
        KIRA_PKI_ALG_UNKNOWN,
        KIRA_PKI_ALG_UNKNOWN,
        32U,
        64U,
        4096U,
        kira_verify_single_alg
    },
    {
        KIRA_PKI_ALG_HYBRID_ED25519_ML65,
        "HYBRID_ED25519_ML65",
        K_OID_HYBRID_ED25519_ML65,
        sizeof(K_OID_HYBRID_ED25519_ML65),
        true,
        true,
        KIRA_PKI_ALG_ED25519,
        KIRA_PKI_ALG_ML_DSA_65,
        64U,
        128U,
        4096U,
        kira_verify_hybrid_alg
    },
    {
        KIRA_PKI_ALG_HYBRID_P256_ML65,
        "HYBRID_P256_ML65",
        K_OID_HYBRID_P256_ML65,
        sizeof(K_OID_HYBRID_P256_ML65),
        true,
        true,
        KIRA_PKI_ALG_ECDSA_P256,
        KIRA_PKI_ALG_ML_DSA_65,
        64U,
        128U,
        4096U,
        kira_verify_hybrid_alg
    },
    {
        KIRA_PKI_ALG_HYBRID_ED25519_ML87,
        "HYBRID_ED25519_ML87",
        K_OID_HYBRID_ED25519_ML87,
        sizeof(K_OID_HYBRID_ED25519_ML87),
        true,
        true,
        KIRA_PKI_ALG_ED25519,
        KIRA_PKI_ALG_ML_DSA_87,
        64U,
        128U,
        8192U,
        kira_verify_hybrid_alg
    }
};

static const size_t K_ALG_TABLE_COUNT = sizeof(K_ALG_TABLE) / sizeof(K_ALG_TABLE[0]);

const kira_pki_alg_ops_t *kira_pki_alg_lookup_id(kira_pki_alg_id_t alg_id) {
    for (size_t i = 0U; i < K_ALG_TABLE_COUNT; ++i) {
        if (K_ALG_TABLE[i].alg_id == alg_id) {
            return &K_ALG_TABLE[i];
        }
    }
    return NULL;
}

const kira_pki_alg_ops_t *kira_pki_alg_lookup_oid(const uint8_t *oid_der,
                                                  size_t oid_len) {
    if (oid_der == NULL || oid_len == 0U) {
        return NULL;
    }
    kira_pki_slice_t key = { oid_der, oid_len };
    for (size_t i = 0U; i < K_ALG_TABLE_COUNT; ++i) {
        kira_pki_slice_t candidate = {
            K_ALG_TABLE[i].oid_der,
            K_ALG_TABLE[i].oid_der_len
        };
        if (kira_slice_eq(key, candidate)) {
            return &K_ALG_TABLE[i];
        }
    }
    return NULL;
}

const char *kira_pki_alg_name(kira_pki_alg_id_t alg_id) {
    const kira_pki_alg_ops_t *ops = kira_pki_alg_lookup_id(alg_id);
    return (ops != NULL) ? ops->name : "UNKNOWN";
}

/* --------------------------------------------------------------------------
 * Zero-copy X.509v3 certificate parser
 * -------------------------------------------------------------------------- */

static int kira_parse_alg_id(const kira_pki_der_tlv_t *seq,
                             bool is_spki,
                             kira_pki_alg_id_t *out_alg) {
    if (seq->tag != KIRA_PKI_TAG_SEQUENCE) {
        return KIRA_PKI_ERR_DER_TAG_MISMATCH;
    }
    size_t off = 0U;
    kira_pki_der_tlv_t oid_tlv;
    int rc = kira_pki_der_read_tlv(seq->value.ptr, seq->value.len, &off, &oid_tlv);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (oid_tlv.tag != KIRA_PKI_TAG_OID) {
        return KIRA_PKI_ERR_DER_TAG_MISMATCH;
    }

    /* Handle id-ecPublicKey + secp256r1 curve parameter in SPKI */
    if (is_spki && kira_oid_eq(oid_tlv.value, K_OID_EC_PUBLIC_KEY,
                               sizeof(K_OID_EC_PUBLIC_KEY))) {
        if (off >= seq->value.len) {
            return KIRA_PKI_ERR_ALG_UNSUPPORTED;
        }
        kira_pki_der_tlv_t param_tlv;
        rc = kira_pki_der_read_tlv(seq->value.ptr, seq->value.len, &off, &param_tlv);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (off != seq->value.len || param_tlv.tag != KIRA_PKI_TAG_OID ||
            !kira_oid_eq(param_tlv.value, K_OID_SECP256R1, sizeof(K_OID_SECP256R1))) {
            return KIRA_PKI_ERR_ALG_UNSUPPORTED;
        }
        *out_alg = KIRA_PKI_ALG_ECDSA_P256;
        return KIRA_PKI_OK;
    }

    const kira_pki_alg_ops_t *ops = kira_pki_alg_lookup_oid(oid_tlv.value.ptr,
                                                            oid_tlv.value.len);
    if (ops == NULL) {
        return KIRA_PKI_ERR_ALG_UNSUPPORTED;
    }

    /* Optional NULL parameter check; reject arbitrary trailing garbage */
    if (off < seq->value.len) {
        kira_pki_der_tlv_t param_tlv;
        rc = kira_pki_der_read_tlv(seq->value.ptr, seq->value.len, &off, &param_tlv);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (off != seq->value.len || param_tlv.tag != KIRA_PKI_TAG_NULL) {
            return KIRA_PKI_ERR_CERT_STRUCTURE;
        }
    }

    *out_alg = ops->alg_id;
    return KIRA_PKI_OK;
}

static int kira_parse_basic_constraints(kira_pki_slice_t ext_val,
                                        kira_pki_cert_view_t *out) {
    size_t off = 0U;
    kira_pki_der_tlv_t seq;
    int rc = kira_pki_der_read_tlv(ext_val.ptr, ext_val.len, &off, &seq);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (off != ext_val.len || seq.tag != KIRA_PKI_TAG_SEQUENCE) {
        return KIRA_PKI_ERR_CERT_STRUCTURE;
    }

    out->has_basic_constraints = true;
    out->is_ca = false;
    out->has_path_len = false;
    out->path_len_constraint = 0U;

    size_t inner = 0U;
    if (inner < seq.value.len) {
        kira_pki_der_tlv_t tlv;
        rc = kira_pki_der_read_tlv(seq.value.ptr, seq.value.len, &inner, &tlv);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (tlv.tag == KIRA_PKI_TAG_BOOLEAN) {
            /* DER forbids encoding DEFAULT FALSE */
            if (tlv.value.len != 1U || tlv.value.ptr[0] != 0xFFU) {
                return KIRA_PKI_ERR_DER_NON_CANONICAL;
            }
            out->is_ca = true;
            if (inner < seq.value.len) {
                rc = kira_pki_der_read_tlv(seq.value.ptr, seq.value.len, &inner, &tlv);
                if (rc != KIRA_PKI_OK) {
                    return rc;
                }
                if (tlv.tag != KIRA_PKI_TAG_INTEGER || tlv.value.len != 1U ||
                    (tlv.value.ptr[0] & 0x80U) != 0U) {
                    return KIRA_PKI_ERR_CERT_STRUCTURE;
                }
                out->has_path_len = true;
                out->path_len_constraint = tlv.value.ptr[0];
            }
        } else if (tlv.tag == KIRA_PKI_TAG_INTEGER) {
            /* pathLenConstraint without cA=TRUE is invalid per RFC 5280 */
            return KIRA_PKI_ERR_CERT_STRUCTURE;
        } else {
            return KIRA_PKI_ERR_CERT_STRUCTURE;
        }
    }

    if (inner != seq.value.len) {
        return KIRA_PKI_ERR_DER_TRAILING;
    }
    return KIRA_PKI_OK;
}

static int kira_parse_key_usage(kira_pki_slice_t ext_val,
                                kira_pki_cert_view_t *out) {
    size_t off = 0U;
    kira_pki_der_tlv_t bs;
    int rc = kira_pki_der_read_tlv(ext_val.ptr, ext_val.len, &off, &bs);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (off != ext_val.len || bs.tag != KIRA_PKI_TAG_BIT_STRING ||
        bs.value.len < 2U || bs.value.len > 3U) {
        return KIRA_PKI_ERR_CERT_STRUCTURE;
    }

    uint16_t bits = 0U;
    uint8_t b0 = bs.value.ptr[1];
    for (uint32_t bit = 0U; bit < 8U; ++bit) {
        if ((b0 & (uint8_t)(0x80U >> bit)) != 0U) {
            bits |= (uint16_t)(1U << bit);
        }
    }
    if (bs.value.len == 3U && (bs.value.ptr[2] & 0x80U) != 0U) {
        bits |= (uint16_t)KIRA_PKI_KU_DECIPHER_ONLY;
    }

    out->has_key_usage = true;
    out->key_usage_bits = bits;
    return KIRA_PKI_OK;
}

static int kira_parse_extensions(const kira_pki_der_tlv_t *ext_wrapper,
                                 kira_pki_cert_view_t *out) {
    size_t woff = 0U;
    kira_pki_der_tlv_t ext_seq;
    int rc = kira_pki_der_read_tlv(ext_wrapper->value.ptr, ext_wrapper->value.len,
                                   &woff, &ext_seq);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (woff != ext_wrapper->value.len || ext_seq.tag != KIRA_PKI_TAG_SEQUENCE) {
        return KIRA_PKI_ERR_CERT_STRUCTURE;
    }

    kira_pki_slice_t seen_oids[KIRA_PKI_MAX_EXTENSIONS];
    size_t seen_count = 0U;

    size_t off = 0U;
    while (off < ext_seq.value.len) {
        if (seen_count >= KIRA_PKI_MAX_EXTENSIONS) {
            return KIRA_PKI_ERR_CERT_STRUCTURE;
        }
        kira_pki_der_tlv_t ext;
        rc = kira_pki_der_read_tlv(ext_seq.value.ptr, ext_seq.value.len, &off, &ext);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (ext.tag != KIRA_PKI_TAG_SEQUENCE) {
            return KIRA_PKI_ERR_CERT_STRUCTURE;
        }

        size_t eoff = 0U;
        kira_pki_der_tlv_t oid_tlv;
        rc = kira_pki_der_read_tlv(ext.value.ptr, ext.value.len, &eoff, &oid_tlv);
        if (rc != KIRA_PKI_OK || oid_tlv.tag != KIRA_PKI_TAG_OID) {
            return (rc != KIRA_PKI_OK) ? rc : KIRA_PKI_ERR_CERT_STRUCTURE;
        }

        /* Reject duplicate extension OIDs */
        for (size_t i = 0U; i < seen_count; ++i) {
            if (kira_slice_eq(seen_oids[i], oid_tlv.value)) {
                return KIRA_PKI_ERR_CERT_DUP_EXT;
            }
        }
        seen_oids[seen_count++] = oid_tlv.value;

        kira_pki_der_tlv_t next_tlv;
        rc = kira_pki_der_read_tlv(ext.value.ptr, ext.value.len, &eoff, &next_tlv);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }

        bool critical = false;
        kira_pki_der_tlv_t val_tlv;
        if (next_tlv.tag == KIRA_PKI_TAG_BOOLEAN) {
            /* DER forbids encoding DEFAULT FALSE */
            if (next_tlv.value.len != 1U || next_tlv.value.ptr[0] != 0xFFU) {
                return KIRA_PKI_ERR_DER_NON_CANONICAL;
            }
            critical = true;
            rc = kira_pki_der_read_tlv(ext.value.ptr, ext.value.len, &eoff, &val_tlv);
            if (rc != KIRA_PKI_OK) {
                return rc;
            }
        } else {
            val_tlv = next_tlv;
        }

        if (eoff != ext.value.len || val_tlv.tag != KIRA_PKI_TAG_OCTET_STRING) {
            return KIRA_PKI_ERR_CERT_STRUCTURE;
        }

        if (kira_oid_eq(oid_tlv.value, K_OID_EXT_BASIC_CONSTRAINTS,
                        sizeof(K_OID_EXT_BASIC_CONSTRAINTS))) {
            rc = kira_parse_basic_constraints(val_tlv.value, out);
            if (rc != KIRA_PKI_OK) {
                return rc;
            }
        } else if (kira_oid_eq(oid_tlv.value, K_OID_EXT_KEY_USAGE,
                               sizeof(K_OID_EXT_KEY_USAGE))) {
            rc = kira_parse_key_usage(val_tlv.value, out);
            if (rc != KIRA_PKI_OK) {
                return rc;
            }
        } else if (kira_oid_eq(oid_tlv.value, K_OID_EXT_SUBJECT_KEY_ID,
                               sizeof(K_OID_EXT_SUBJECT_KEY_ID)) ||
                   kira_oid_eq(oid_tlv.value, K_OID_EXT_AUTH_KEY_ID,
                               sizeof(K_OID_EXT_AUTH_KEY_ID)) ||
                   kira_oid_eq(oid_tlv.value, K_OID_EXT_SAN,
                               sizeof(K_OID_EXT_SAN)) ||
                   kira_oid_eq(oid_tlv.value, K_OID_EXT_EKU,
                               sizeof(K_OID_EXT_EKU))) {
            /* Recognized standard extension; validate inner DER tree */
            rc = kira_pki_der_validate_tree(val_tlv.value.ptr, val_tlv.value.len,
                                            KIRA_PKI_MAX_DER_DEPTH);
            if (rc != KIRA_PKI_OK) {
                return rc;
            }
        } else if (critical) {
            /* Fail closed on unrecognized critical extensions */
            return KIRA_PKI_ERR_CERT_UNKNOWN_CRIT_EXT;
        }
    }

    return KIRA_PKI_OK;
}

int kira_pki_parse_cert(const uint8_t *der,
                        size_t der_len,
                        kira_pki_cert_view_t *out) {
    if (der == NULL || der_len == 0U || der_len > KIRA_PKI_MAX_CERT_BYTES ||
        out == NULL) {
        return KIRA_PKI_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    /* Step 1: Full canonical DER tree & depth <= 16 validation */
    int rc = kira_pki_der_validate_tree(der, der_len, KIRA_PKI_MAX_DER_DEPTH);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }

    /* Step 2: Outer Certificate SEQUENCE */
    size_t top_off = 0U;
    kira_pki_der_tlv_t cert_seq;
    rc = kira_pki_der_read_tlv(der, der_len, &top_off, &cert_seq);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (top_off != der_len) {
        return KIRA_PKI_ERR_DER_TRAILING;
    }
    if (cert_seq.tag != KIRA_PKI_TAG_SEQUENCE) {
        return KIRA_PKI_ERR_DER_TAG_MISMATCH;
    }

    out->cert_raw.ptr = der;
    out->cert_raw.len = der_len;

    size_t coff = 0U;
    kira_pki_der_tlv_t tbs_seq, outer_sig_alg, sig_bits;
    rc = kira_pki_der_read_tlv(cert_seq.value.ptr, cert_seq.value.len,
                               &coff, &tbs_seq);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    rc = kira_pki_der_read_tlv(cert_seq.value.ptr, cert_seq.value.len,
                               &coff, &outer_sig_alg);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    rc = kira_pki_der_read_tlv(cert_seq.value.ptr, cert_seq.value.len,
                               &coff, &sig_bits);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (coff != cert_seq.value.len) {
        return KIRA_PKI_ERR_DER_TRAILING;
    }
    if (tbs_seq.tag != KIRA_PKI_TAG_SEQUENCE ||
        outer_sig_alg.tag != KIRA_PKI_TAG_SEQUENCE ||
        sig_bits.tag != KIRA_PKI_TAG_BIT_STRING) {
        return KIRA_PKI_ERR_CERT_STRUCTURE;
    }
    /* Signature BIT STRING must have 0 unused bits and non-empty payload */
    if (sig_bits.value.len < 2U || sig_bits.value.ptr[0] != 0x00U) {
        return KIRA_PKI_ERR_CERT_STRUCTURE;
    }

    out->tbs_raw = tbs_seq.raw;
    out->signature_raw.ptr = sig_bits.value.ptr + 1U;
    out->signature_raw.len = sig_bits.value.len - 1U;

    kira_pki_alg_id_t outer_alg = KIRA_PKI_ALG_UNKNOWN;
    rc = kira_parse_alg_id(&outer_sig_alg, false, &outer_alg);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    out->sig_alg_id = outer_alg;

    /* Step 3: Parse TBSCertificate */
    size_t toff = 0U;
    kira_pki_der_tlv_t ver_ctx;
    rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                               &toff, &ver_ctx);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (ver_ctx.tag != KIRA_PKI_TAG_CTX_0) {
        /* Require explicit X.509v3 */
        return KIRA_PKI_ERR_CERT_VERSION;
    }
    {
        size_t voff = 0U;
        kira_pki_der_tlv_t ver_int;
        rc = kira_pki_der_read_tlv(ver_ctx.value.ptr, ver_ctx.value.len,
                                   &voff, &ver_int);
        if (rc != KIRA_PKI_OK || voff != ver_ctx.value.len ||
            ver_int.tag != KIRA_PKI_TAG_INTEGER ||
            ver_int.value.len != 1U || ver_int.value.ptr[0] != 0x02U) {
            return KIRA_PKI_ERR_CERT_VERSION;
        }
        out->version = 3U;
    }

    /* serialNumber INTEGER (must be positive) */
    kira_pki_der_tlv_t serial_tlv;
    rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                               &toff, &serial_tlv);
    if (rc != KIRA_PKI_OK || serial_tlv.tag != KIRA_PKI_TAG_INTEGER) {
        return (rc != KIRA_PKI_OK) ? rc : KIRA_PKI_ERR_CERT_STRUCTURE;
    }
    if ((serial_tlv.value.ptr[0] & 0x80U) != 0U) {
        return KIRA_PKI_ERR_CERT_STRUCTURE;
    }
    out->serial_raw = serial_tlv.value;

    /* signature AlgorithmIdentifier (must match outer signatureAlgorithm) */
    kira_pki_der_tlv_t inner_sig_alg;
    rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                               &toff, &inner_sig_alg);
    if (rc != KIRA_PKI_OK) {
        return rc;
    }
    if (!kira_slice_eq(inner_sig_alg.raw, outer_sig_alg.raw)) {
        return KIRA_PKI_ERR_ALG_MISMATCH;
    }

    /* issuer Name */
    kira_pki_der_tlv_t issuer_tlv;
    rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                               &toff, &issuer_tlv);
    if (rc != KIRA_PKI_OK || issuer_tlv.tag != KIRA_PKI_TAG_SEQUENCE ||
        issuer_tlv.value.len == 0U) {
        return (rc != KIRA_PKI_OK) ? rc : KIRA_PKI_ERR_CERT_STRUCTURE;
    }
    out->issuer_raw = issuer_tlv.raw;

    /* validity SEQUENCE { notBefore, notAfter } */
    kira_pki_der_tlv_t val_seq;
    rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                               &toff, &val_seq);
    if (rc != KIRA_PKI_OK || val_seq.tag != KIRA_PKI_TAG_SEQUENCE) {
        return (rc != KIRA_PKI_OK) ? rc : KIRA_PKI_ERR_CERT_STRUCTURE;
    }
    {
        size_t val_off = 0U;
        kira_pki_der_tlv_t nb_tlv, na_tlv;
        rc = kira_pki_der_read_tlv(val_seq.value.ptr, val_seq.value.len,
                                   &val_off, &nb_tlv);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        rc = kira_pki_der_read_tlv(val_seq.value.ptr, val_seq.value.len,
                                   &val_off, &na_tlv);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (val_off != val_seq.value.len) {
            return KIRA_PKI_ERR_DER_TRAILING;
        }
        rc = kira_parse_x509_time(&nb_tlv, &out->not_before_unix);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        rc = kira_parse_x509_time(&na_tlv, &out->not_after_unix);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (out->not_after_unix < out->not_before_unix) {
            return KIRA_PKI_ERR_DER_BAD_TIME;
        }
    }

    /* subject Name */
    kira_pki_der_tlv_t subject_tlv;
    rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                               &toff, &subject_tlv);
    if (rc != KIRA_PKI_OK || subject_tlv.tag != KIRA_PKI_TAG_SEQUENCE ||
        subject_tlv.value.len == 0U) {
        return (rc != KIRA_PKI_OK) ? rc : KIRA_PKI_ERR_CERT_STRUCTURE;
    }
    out->subject_raw = subject_tlv.raw;

    /* subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey BIT STRING } */
    kira_pki_der_tlv_t spki_seq;
    rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                               &toff, &spki_seq);
    if (rc != KIRA_PKI_OK || spki_seq.tag != KIRA_PKI_TAG_SEQUENCE) {
        return (rc != KIRA_PKI_OK) ? rc : KIRA_PKI_ERR_CERT_STRUCTURE;
    }
    {
        size_t soff = 0U;
        kira_pki_der_tlv_t spki_alg, spki_bits;
        rc = kira_pki_der_read_tlv(spki_seq.value.ptr, spki_seq.value.len,
                                   &soff, &spki_alg);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        rc = kira_pki_der_read_tlv(spki_seq.value.ptr, spki_seq.value.len,
                                   &soff, &spki_bits);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (soff != spki_seq.value.len ||
            spki_bits.tag != KIRA_PKI_TAG_BIT_STRING ||
            spki_bits.value.len < 2U || spki_bits.value.ptr[0] != 0x00U) {
            return KIRA_PKI_ERR_CERT_STRUCTURE;
        }
        rc = kira_parse_alg_id(&spki_alg, true, &out->pubkey_alg_id);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        out->pubkey_raw.ptr = spki_bits.value.ptr + 1U;
        out->pubkey_raw.len = spki_bits.value.len - 1U;
    }

    /* Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions */
    bool seen_ext = false;
    while (toff < tbs_seq.value.len) {
        kira_pki_der_tlv_t opt;
        rc = kira_pki_der_read_tlv(tbs_seq.value.ptr, tbs_seq.value.len,
                                   &toff, &opt);
        if (rc != KIRA_PKI_OK) {
            return rc;
        }
        if (opt.tag == KIRA_PKI_TAG_CTX_1 || opt.tag == KIRA_PKI_TAG_CTX_2) {
            if (seen_ext) {
                return KIRA_PKI_ERR_CERT_STRUCTURE;
            }
            continue;
        }
        if (opt.tag == KIRA_PKI_TAG_CTX_3) {
            if (seen_ext) {
                return KIRA_PKI_ERR_CERT_STRUCTURE;
            }
            seen_ext = true;
            rc = kira_parse_extensions(&opt, out);
            if (rc != KIRA_PKI_OK) {
                return rc;
            }
            continue;
        }
        return KIRA_PKI_ERR_CERT_STRUCTURE;
    }

    return KIRA_PKI_OK;
}

/* --------------------------------------------------------------------------
 * Revocation & policy checks
 * -------------------------------------------------------------------------- */

static bool kira_is_cert_revoked(const kira_pki_revocation_filter_t *rev,
                                 const kira_pki_cert_view_t *cert,
                                 int64_t now_unix) {
    if (rev == NULL) {
        return false;
    }
    if (rev->entries != NULL) {
        for (size_t i = 0U; i < rev->entry_count; ++i) {
            const kira_pki_revocation_entry_t *e = &rev->entries[i];
            if (!kira_slice_eq(cert->serial_raw, e->serial_raw)) {
                continue;
            }
            if (e->issuer_der.len > 0U &&
                !kira_slice_eq(cert->issuer_raw, e->issuer_der)) {
                continue;
            }
            if (e->revoked_at_unix == 0 || now_unix >= e->revoked_at_unix) {
                return true;
            }
        }
    }
    if (rev->check_cb != NULL && rev->check_cb(cert, now_unix, rev->user_ctx)) {
        return true;
    }
    return false;
}

static int kira_check_cert_validity_and_policy(
    const kira_pki_cert_view_t *cert,
    const kira_pki_trust_store_t *store,
    const kira_pki_verify_opts_t *opts,
    bool *io_all_pqc_or_hybrid) {
    if (opts->now_unix < cert->not_before_unix) {
        return KIRA_PKI_ERR_CERT_NOT_YET_VALID;
    }
    if (opts->now_unix > cert->not_after_unix) {
        return KIRA_PKI_ERR_CERT_EXPIRED;
    }
    if (kira_is_cert_revoked(store->revocation, cert, opts->now_unix)) {
        return KIRA_PKI_ERR_CERT_REVOKED;
    }

    const kira_pki_alg_ops_t *sig_ops = kira_pki_alg_lookup_id(cert->sig_alg_id);
    const kira_pki_alg_ops_t *pk_ops = kira_pki_alg_lookup_id(cert->pubkey_alg_id);
    if (sig_ops == NULL || pk_ops == NULL) {
        return KIRA_PKI_ERR_ALG_UNSUPPORTED;
    }

    bool cert_is_pqc = (sig_ops->is_pqc || sig_ops->is_hybrid) &&
                       (pk_ops->is_pqc || pk_ops->is_hybrid);
    if (!cert_is_pqc) {
        *io_all_pqc_or_hybrid = false;
    }
    if (opts->require_hybrid && (!sig_ops->is_hybrid || !pk_ops->is_hybrid)) {
        return KIRA_PKI_ERR_POLICY_PQC_REQUIRED;
    }
    if (opts->require_pqc_or_hybrid && !cert_is_pqc) {
        return KIRA_PKI_ERR_POLICY_PQC_REQUIRED;
    }
    return KIRA_PKI_OK;
}

/* --------------------------------------------------------------------------
 * Immutable trust-store chain verification
 * -------------------------------------------------------------------------- */

int kira_pki_verify_chain(const kira_pki_trust_store_t *store,
                          const kira_pki_slice_t *chain_der,
                          size_t chain_len,
                          const kira_pki_verify_opts_t *opts,
                          kira_pki_scratch_t *scratch,
                          kira_pki_verify_result_t *out_result) {
    kira_pki_verify_result_t res;
    memset(&res, 0, sizeof(res));
    res.all_pqc_or_hybrid = true;

    if (store == NULL || store->anchors == NULL || store->anchor_count == 0U ||
        chain_der == NULL || chain_len == 0U || opts == NULL ||
        scratch == NULL) {
        res.status = KIRA_PKI_ERR_ARGS;
        if (out_result != NULL) {
            *out_result = res;
        }
        return res.status;
    }
    if (opts->crypto == NULL || opts->crypto->verify_primitive == NULL) {
        res.status = KIRA_PKI_ERR_NO_CRYPTO_BACKEND;
        if (out_result != NULL) {
            *out_result = res;
        }
        return res.status;
    }

    size_t max_depth = (opts->max_chain_depth == 0U ||
                        opts->max_chain_depth > KIRA_PKI_MAX_CHAIN_DEPTH)
                           ? (size_t)KIRA_PKI_MAX_CHAIN_DEPTH
                           : (size_t)opts->max_chain_depth;
    if (chain_len > max_depth) {
        res.status = KIRA_PKI_ERR_CHAIN_TOO_DEEP;
        if (out_result != NULL) {
            *out_result = res;
        }
        return res.status;
    }

    scratch->chain_len = chain_len;
    scratch->arena_used = 0U;
    scratch->arena_high_water = 0U;

    /* 1. Strict canonical DER parse of every certificate in the chain */
    for (size_t i = 0U; i < chain_len; ++i) {
        int rc = kira_pki_parse_cert(chain_der[i].ptr, chain_der[i].len,
                                     &scratch->parsed_chain[i]);
        if (rc != KIRA_PKI_OK) {
            res.status = rc;
            res.failing_cert_index = i;
            if (out_result != NULL) {
                *out_result = res;
            }
            return rc;
        }
    }

    res.leaf_alg = scratch->parsed_chain[0].sig_alg_id;

    /* 2. Locate matching trust anchor for the top certificate in chain */
    const kira_pki_cert_view_t *top = &scratch->parsed_chain[chain_len - 1U];
    bool found_anchor = false;

    for (size_t a = 0U; a < store->anchor_count; ++a) {
        const kira_pki_trust_anchor_t *anc = &store->anchors[a];
        if (opts->required_domain != KIRA_PKI_DOMAIN_ANY &&
            (anc->domain_flags & opts->required_domain) == 0U) {
            continue;
        }
        if (kira_pki_parse_cert(anc->cert_der.ptr, anc->cert_der.len,
                                &scratch->anchor_view) != KIRA_PKI_OK) {
            continue;
        }
        if (!kira_slice_eq(top->issuer_raw, scratch->anchor_view.subject_raw)) {
            continue;
        }
        if (top->sig_alg_id != scratch->anchor_view.pubkey_alg_id) {
            continue;
        }
        found_anchor = true;
        break;
    }

    if (!found_anchor) {
        res.status = KIRA_PKI_ERR_UNTRUSTED_ROOT;
        res.failing_cert_index = chain_len - 1U;
        if (out_result != NULL) {
            *out_result = res;
        }
        return res.status;
    }

    /* 3. Validate time, revocation, and PQC/hybrid policy on all certs + anchor */
    for (size_t i = 0U; i < chain_len; ++i) {
        int rc = kira_check_cert_validity_and_policy(&scratch->parsed_chain[i],
                                                     store, opts,
                                                     &res.all_pqc_or_hybrid);
        if (rc != KIRA_PKI_OK) {
            res.status = rc;
            res.failing_cert_index = i;
            if (out_result != NULL) {
                *out_result = res;
            }
            return rc;
        }
    }
    {
        int rc = kira_check_cert_validity_and_policy(&scratch->anchor_view,
                                                     store, opts,
                                                     &res.all_pqc_or_hybrid);
        if (rc != KIRA_PKI_OK) {
            res.status = rc;
            res.failing_cert_index = chain_len;
            if (out_result != NULL) {
                *out_result = res;
            }
            return rc;
        }
    }

    /* 4. Verify each link: subject[i] signed by issuer (chain[i+1] or anchor) */
    for (size_t i = 0U; i < chain_len; ++i) {
        const kira_pki_cert_view_t *subject = &scratch->parsed_chain[i];
        const kira_pki_cert_view_t *issuer =
            (i + 1U < chain_len) ? &scratch->parsed_chain[i + 1U]
                                 : &scratch->anchor_view;

        if (!kira_slice_eq(subject->issuer_raw, issuer->subject_raw)) {
            res.status = KIRA_PKI_ERR_ISSUER_MISMATCH;
            res.failing_cert_index = i;
            if (out_result != NULL) {
                *out_result = res;
            }
            return res.status;
        }

        if (!issuer->has_basic_constraints || !issuer->is_ca) {
            res.status = KIRA_PKI_ERR_NOT_A_CA;
            res.failing_cert_index = i + 1U;
            if (out_result != NULL) {
                *out_result = res;
            }
            return res.status;
        }

        if (issuer->has_key_usage &&
            (issuer->key_usage_bits & KIRA_PKI_KU_KEY_CERT_SIGN) == 0U) {
            res.status = KIRA_PKI_ERR_KEY_USAGE;
            res.failing_cert_index = i + 1U;
            if (out_result != NULL) {
                *out_result = res;
            }
            return res.status;
        }

        /* RFC 5280 pathLenConstraint: number of intermediate CAs below issuer */
        if (issuer->has_path_len && i > (size_t)issuer->path_len_constraint) {
            res.status = KIRA_PKI_ERR_PATH_LEN_EXCEEDED;
            res.failing_cert_index = i + 1U;
            if (out_result != NULL) {
                *out_result = res;
            }
            return res.status;
        }

        if (subject->sig_alg_id != issuer->pubkey_alg_id) {
            res.status = KIRA_PKI_ERR_ALG_MISMATCH;
            res.failing_cert_index = i;
            if (out_result != NULL) {
                *out_result = res;
            }
            return res.status;
        }

        const kira_pki_alg_ops_t *ops = kira_pki_alg_lookup_id(subject->sig_alg_id);
        if (ops == NULL || ops->verify == NULL) {
            res.status = KIRA_PKI_ERR_ALG_UNSUPPORTED;
            res.failing_cert_index = i;
            if (out_result != NULL) {
                *out_result = res;
            }
            return res.status;
        }

        /* Reset bump arena per link -> O(1) memory in chain depth */
        kira_pki_scratch_reset_arena(scratch);
        int rc = ops->verify(ops, opts->crypto, issuer->pubkey_raw,
                             subject->tbs_raw, subject->signature_raw, scratch);
        kira_pki_scratch_reset_arena(scratch);

        if (rc != KIRA_PKI_OK) {
            res.status = rc;
            res.failing_cert_index = i;
            res.arena_high_water = scratch->arena_high_water;
            if (out_result != NULL) {
                *out_result = res;
            }
            return rc;
        }
    }

    res.status = KIRA_PKI_OK;
    res.verified_depth = chain_len;
    res.arena_high_water = scratch->arena_high_water;
    if (out_result != NULL) {
        *out_result = res;
    }
    return KIRA_PKI_OK;
}

/* --------------------------------------------------------------------------
 * Error descriptions
 * -------------------------------------------------------------------------- */

const char *kira_pki_strerror(int err) {
    switch ((kira_pki_err_t)err) {
    case KIRA_PKI_OK:                       return "ok";
    case KIRA_PKI_ERR_ARGS:                 return "invalid arguments";
    case KIRA_PKI_ERR_DER_TRUNCATED:        return "DER truncated";
    case KIRA_PKI_ERR_DER_INDEFINITE_LEN:   return "indefinite-length BER rejected";
    case KIRA_PKI_ERR_DER_NON_CANONICAL:    return "non-canonical DER encoding";
    case KIRA_PKI_ERR_DER_TRAILING:         return "trailing bytes after DER element";
    case KIRA_PKI_ERR_DER_DEPTH_EXCEEDED:   return "DER nesting depth exceeded";
    case KIRA_PKI_ERR_DER_TAG_MISMATCH:     return "DER tag mismatch";
    case KIRA_PKI_ERR_DER_BAD_STRING:       return "invalid DER string encoding";
    case KIRA_PKI_ERR_DER_BAD_TIME:         return "invalid X.509 time encoding";
    case KIRA_PKI_ERR_CERT_VERSION:         return "unsupported certificate version";
    case KIRA_PKI_ERR_CERT_STRUCTURE:       return "malformed X.509 structure";
    case KIRA_PKI_ERR_CERT_DUP_EXT:         return "duplicate X.509 extension";
    case KIRA_PKI_ERR_CERT_UNKNOWN_CRIT_EXT:return "unrecognized critical extension";
    case KIRA_PKI_ERR_ALG_UNSUPPORTED:      return "unsupported algorithm";
    case KIRA_PKI_ERR_ALG_MISMATCH:         return "algorithm mismatch";
    case KIRA_PKI_ERR_NO_CRYPTO_BACKEND:    return "missing crypto verify backend";
    case KIRA_PKI_ERR_SCRATCH_TOO_SMALL:    return "caller scratch arena too small";
    case KIRA_PKI_ERR_CHAIN_TOO_DEEP:       return "certificate chain exceeds max depth";
    case KIRA_PKI_ERR_UNTRUSTED_ROOT:       return "untrusted root anchor";
    case KIRA_PKI_ERR_ISSUER_MISMATCH:      return "issuer/subject DN mismatch";
    case KIRA_PKI_ERR_NOT_A_CA:             return "issuer is not a CA";
    case KIRA_PKI_ERR_KEY_USAGE:            return "issuer missing keyCertSign usage";
    case KIRA_PKI_ERR_PATH_LEN_EXCEEDED:    return "CA pathLenConstraint exceeded";
    case KIRA_PKI_ERR_CERT_NOT_YET_VALID:   return "certificate not yet valid";
    case KIRA_PKI_ERR_CERT_EXPIRED:         return "certificate expired";
    case KIRA_PKI_ERR_CERT_REVOKED:         return "certificate revoked";
    case KIRA_PKI_ERR_POLICY_PQC_REQUIRED:  return "policy requires PQC or hybrid algorithm";
    case KIRA_PKI_ERR_SIG_INVALID:          return "signature verification failed";
    case KIRA_PKI_ERR_HYBRID_PARTIAL_FAIL:  return "hybrid composite partial failure";
    case KIRA_PKI_ERR_SELFTEST_FAILED:      return "self-test failed";
    default:                                return "unknown PKI error";
    }
}

/* --------------------------------------------------------------------------
 * Built-in clean-room self-test (0 B static .bss)
 * -------------------------------------------------------------------------- */

static uint64_t kira_st_fnv1a64(uint64_t seed, const uint8_t *data, size_t len) {
    uint64_t h = seed;
    for (size_t i = 0U; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void kira_st_compute_mac(kira_pki_alg_id_t alg,
                                const uint8_t *pubkey, size_t pubkey_len,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out_sig[64]) {
    uint64_t base = 14695981039346656037ULL ^ ((uint64_t)alg * 0x9E3779B97F4A7C15ULL);
    base = kira_st_fnv1a64(base, pubkey, pubkey_len);
    base = kira_st_fnv1a64(base, msg, msg_len);
    for (size_t blk = 0U; blk < 8U; ++blk) {
        uint8_t tag = (uint8_t)blk;
        uint64_t v = kira_st_fnv1a64(base ^ ((uint64_t)blk << 56), &tag, 1U);
        for (size_t b = 0U; b < 8U; ++b) {
            out_sig[blk * 8U + b] = (uint8_t)((v >> (b * 8U)) & 0xFFU);
        }
    }
}

static int kira_st_verify_cb(kira_pki_alg_id_t alg,
                             const uint8_t *pubkey, size_t pubkey_len,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *sig, size_t sig_len,
                             uint8_t *scratch_buf, size_t scratch_len,
                             void *user_ctx) {
    (void)user_ctx;
    if (sig_len != 64U || scratch_buf == NULL || scratch_len < 64U) {
        return KIRA_PKI_ERR_SIG_INVALID;
    }
    kira_st_compute_mac(alg, pubkey, pubkey_len, msg, msg_len, scratch_buf);
    uint8_t diff = 0U;
    for (size_t i = 0U; i < 64U; ++i) {
        diff |= (uint8_t)(scratch_buf[i] ^ sig[i]);
    }
    return (diff == 0U) ? KIRA_PKI_OK : KIRA_PKI_ERR_SIG_INVALID;
}

static size_t kira_st_emit_tlv(uint8_t *dst, size_t cap, uint8_t tag,
                               const uint8_t *val, size_t val_len) {
    size_t hdr = 2U;
    if (val_len >= 128U && val_len <= 255U) {
        hdr = 3U;
    } else if (val_len >= 256U && val_len <= 65535U) {
        hdr = 4U;
    } else if (val_len > 65535U) {
        return 0U;
    }
    if (hdr + val_len > cap) {
        return 0U;
    }
    dst[0] = tag;
    if (val_len < 128U) {
        dst[1] = (uint8_t)val_len;
    } else if (val_len <= 255U) {
        dst[1] = 0x81U;
        dst[2] = (uint8_t)val_len;
    } else {
        dst[1] = 0x82U;
        dst[2] = (uint8_t)((val_len >> 8) & 0xFFU);
        dst[3] = (uint8_t)(val_len & 0xFFU);
    }
    if (val_len > 0U) {
        memcpy(dst + hdr, val, val_len);
    }
    return hdr + val_len;
}

static size_t kira_st_build_hybrid_cert(uint8_t *out, size_t cap,
                                        uint8_t serial_byte,
                                        const char *issuer_cn,
                                        const char *subject_cn,
                                        const char *not_before,
                                        const char *not_after,
                                        const uint8_t pk_c[32],
                                        const uint8_t pk_q[32],
                                        const uint8_t sign_pk_c[32],
                                        const uint8_t sign_pk_q[32],
                                        bool is_ca,
                                        bool corrupt_pqc_sig) {
    uint8_t tmp1[256], tmp2[256], tbs_body[768], tbs[800], cert_body[1024];
    size_t tpos = 0U;

    /* [0] EXPLICIT Version v3 (2) */
    uint8_t v2 = 0x02U;
    size_t n = kira_st_emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_INTEGER, &v2, 1U);
    tpos += kira_st_emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                             KIRA_PKI_TAG_CTX_0, tmp1, n);

    /* serialNumber */
    tpos += kira_st_emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                             KIRA_PKI_TAG_INTEGER, &serial_byte, 1U);

    /* signature AlgorithmIdentifier (HYBRID_ED25519_ML65) */
    uint8_t alg_seq[32];
    size_t oid_n = kira_st_emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_OID,
                                    K_OID_HYBRID_ED25519_ML65,
                                    sizeof(K_OID_HYBRID_ED25519_ML65));
    size_t alg_n = kira_st_emit_tlv(alg_seq, sizeof(alg_seq),
                                    KIRA_PKI_TAG_SEQUENCE, tmp1, oid_n);
    memcpy(tbs_body + tpos, alg_seq, alg_n);
    tpos += alg_n;

    /* issuer Name */
    size_t icn_len = strlen(issuer_cn);
    n = kira_st_emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_UTF8_STRING,
                         (const uint8_t *)issuer_cn, icn_len);
    tpos += kira_st_emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                             KIRA_PKI_TAG_SEQUENCE, tmp1, n);

    /* validity */
    size_t vlen = 0U;
    vlen += kira_st_emit_tlv(tmp1 + vlen, sizeof(tmp1) - vlen,
                             KIRA_PKI_TAG_UTC_TIME,
                             (const uint8_t *)not_before, strlen(not_before));
    vlen += kira_st_emit_tlv(tmp1 + vlen, sizeof(tmp1) - vlen,
                             KIRA_PKI_TAG_UTC_TIME,
                             (const uint8_t *)not_after, strlen(not_after));
    tpos += kira_st_emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                             KIRA_PKI_TAG_SEQUENCE, tmp1, vlen);

    /* subject Name */
    size_t scn_len = strlen(subject_cn);
    n = kira_st_emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_UTF8_STRING,
                         (const uint8_t *)subject_cn, scn_len);
    tpos += kira_st_emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                             KIRA_PKI_TAG_SEQUENCE, tmp1, n);

    /* SPKI: composite key SEQUENCE { OCTET(pk_c), OCTET(pk_q) } in BIT STRING */
    size_t cpk_inner = 0U;
    cpk_inner += kira_st_emit_tlv(tmp1 + cpk_inner, sizeof(tmp1) - cpk_inner,
                                  KIRA_PKI_TAG_OCTET_STRING, pk_c, 32U);
    cpk_inner += kira_st_emit_tlv(tmp1 + cpk_inner, sizeof(tmp1) - cpk_inner,
                                  KIRA_PKI_TAG_OCTET_STRING, pk_q, 32U);
    uint8_t bs_buf[128];
    bs_buf[0] = 0x00U;
    size_t cpk_n = kira_st_emit_tlv(bs_buf + 1U, sizeof(bs_buf) - 1U,
                                    KIRA_PKI_TAG_SEQUENCE, tmp1, cpk_inner);
    size_t spki_in = 0U;
    memcpy(tmp2 + spki_in, alg_seq, alg_n);
    spki_in += alg_n;
    spki_in += kira_st_emit_tlv(tmp2 + spki_in, sizeof(tmp2) - spki_in,
                                KIRA_PKI_TAG_BIT_STRING, bs_buf, cpk_n + 1U);
    tpos += kira_st_emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                             KIRA_PKI_TAG_SEQUENCE, tmp2, spki_in);

    /* [3] EXPLICIT Extensions (BasicConstraints if CA) */
    if (is_ca) {
        uint8_t bc_bool = 0xFFU;
        uint8_t bc_path = 0x00U;
        size_t bc_in = 0U;
        bc_in += kira_st_emit_tlv(tmp1 + bc_in, sizeof(tmp1) - bc_in,
                                  KIRA_PKI_TAG_BOOLEAN, &bc_bool, 1U);
        bc_in += kira_st_emit_tlv(tmp1 + bc_in, sizeof(tmp1) - bc_in,
                                  KIRA_PKI_TAG_INTEGER, &bc_path, 1U);
        size_t bc_seq_n = kira_st_emit_tlv(tmp2, sizeof(tmp2),
                                           KIRA_PKI_TAG_SEQUENCE, tmp1, bc_in);
        size_t ext_in = 0U;
        ext_in += kira_st_emit_tlv(tmp1 + ext_in, sizeof(tmp1) - ext_in,
                                   KIRA_PKI_TAG_OID, K_OID_EXT_BASIC_CONSTRAINTS,
                                   sizeof(K_OID_EXT_BASIC_CONSTRAINTS));
        ext_in += kira_st_emit_tlv(tmp1 + ext_in, sizeof(tmp1) - ext_in,
                                   KIRA_PKI_TAG_BOOLEAN, &bc_bool, 1U);
        ext_in += kira_st_emit_tlv(tmp1 + ext_in, sizeof(tmp1) - ext_in,
                                   KIRA_PKI_TAG_OCTET_STRING, tmp2, bc_seq_n);
        size_t ext_one = kira_st_emit_tlv(tmp2, sizeof(tmp2),
                                          KIRA_PKI_TAG_SEQUENCE, tmp1, ext_in);
        size_t ext_list = kira_st_emit_tlv(tmp1, sizeof(tmp1),
                                           KIRA_PKI_TAG_SEQUENCE, tmp2, ext_one);
        tpos += kira_st_emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                                 KIRA_PKI_TAG_CTX_3, tmp1, ext_list);
    }

    size_t tbs_n = kira_st_emit_tlv(tbs, sizeof(tbs),
                                    KIRA_PKI_TAG_SEQUENCE, tbs_body, tpos);

    /* Sign tbs with both classical and PQC keys */
    uint8_t sig_c[64], sig_q[64];
    kira_st_compute_mac(KIRA_PKI_ALG_ED25519, sign_pk_c, 32U, tbs, tbs_n, sig_c);
    kira_st_compute_mac(KIRA_PKI_ALG_ML_DSA_65, sign_pk_q, 32U, tbs, tbs_n, sig_q);
    if (corrupt_pqc_sig) {
        sig_q[0] ^= 0xFFU;
    }

    size_t csig_in = 0U;
    csig_in += kira_st_emit_tlv(tmp1 + csig_in, sizeof(tmp1) - csig_in,
                                KIRA_PKI_TAG_OCTET_STRING, sig_c, 64U);
    csig_in += kira_st_emit_tlv(tmp1 + csig_in, sizeof(tmp1) - csig_in,
                                KIRA_PKI_TAG_OCTET_STRING, sig_q, 64U);
    uint8_t sig_bs[200];
    sig_bs[0] = 0x00U;
    size_t csig_n = kira_st_emit_tlv(sig_bs + 1U, sizeof(sig_bs) - 1U,
                                     KIRA_PKI_TAG_SEQUENCE, tmp1, csig_in);

    size_t cpos = 0U;
    memcpy(cert_body + cpos, tbs, tbs_n);
    cpos += tbs_n;
    memcpy(cert_body + cpos, alg_seq, alg_n);
    cpos += alg_n;
    cpos += kira_st_emit_tlv(cert_body + cpos, sizeof(cert_body) - cpos,
                             KIRA_PKI_TAG_BIT_STRING, sig_bs, csig_n + 1U);

    return kira_st_emit_tlv(out, cap, KIRA_PKI_TAG_SEQUENCE, cert_body, cpos);
}

int kira_pki_trust_selftest(void) {
    /* 1. Indefinite-length BER rejection */
    const uint8_t ber_indef[] = { 0x30U, 0x80U, 0x00U, 0x00U };
    if (kira_pki_der_validate_tree(ber_indef, sizeof(ber_indef),
                                   KIRA_PKI_MAX_DER_DEPTH) !=
        KIRA_PKI_ERR_DER_INDEFINITE_LEN) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    /* 2. Non-minimal DER length rejection (0x81 0x01 for len 1) */
    const uint8_t non_min[] = { 0x04U, 0x81U, 0x01U, 0xAAU };
    if (kira_pki_der_validate_tree(non_min, sizeof(non_min),
                                   KIRA_PKI_MAX_DER_DEPTH) !=
        KIRA_PKI_ERR_DER_NON_CANONICAL) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    /* 3. Nesting depth > 16 rejection (17 nested SEQUENCEs) */
    uint8_t deep[36];
    for (size_t i = 0U; i < 17U; ++i) {
        deep[i * 2U] = KIRA_PKI_TAG_SEQUENCE;
        deep[i * 2U + 1U] = (uint8_t)((16U - i) * 2U);
    }
    if (kira_pki_der_validate_tree(deep, 34U, KIRA_PKI_MAX_DER_DEPTH) !=
        KIRA_PKI_ERR_DER_DEPTH_EXCEEDED) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    /* 4. Valid hybrid root + leaf chain verification */
    uint8_t root_pk_c[32], root_pk_q[32], leaf_pk_c[32], leaf_pk_q[32];
    for (size_t i = 0U; i < 32U; ++i) {
        root_pk_c[i] = (uint8_t)(0x10U + i);
        root_pk_q[i] = (uint8_t)(0x40U + i);
        leaf_pk_c[i] = (uint8_t)(0x70U + i);
        leaf_pk_q[i] = (uint8_t)(0xA0U + i);
    }

    uint8_t root_der[1024], leaf_der[1024], bad_leaf_der[1024];
    size_t root_len = kira_st_build_hybrid_cert(
        root_der, sizeof(root_der), 0x01U,
        "KiraOS-Root", "KiraOS-Root", "260101000000Z", "301231235959Z",
        root_pk_c, root_pk_q, root_pk_c, root_pk_q, true, false);
    size_t leaf_len = kira_st_build_hybrid_cert(
        leaf_der, sizeof(leaf_der), 0x02U,
        "KiraOS-Root", "KiraOS-Leaf", "260101000000Z", "271231235959Z",
        leaf_pk_c, leaf_pk_q, root_pk_c, root_pk_q, false, false);
    size_t bad_leaf_len = kira_st_build_hybrid_cert(
        bad_leaf_der, sizeof(bad_leaf_der), 0x03U,
        "KiraOS-Root", "KiraOS-Leaf-Bad", "260101000000Z", "271231235959Z",
        leaf_pk_c, leaf_pk_q, root_pk_c, root_pk_q, false, true);
    if (root_len == 0U || leaf_len == 0U || bad_leaf_len == 0U) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    const kira_pki_trust_anchor_t anchors[1] = {
        { { root_der, root_len }, KIRA_PKI_DOMAIN_OS_IMAGE }
    };
    const kira_pki_trust_store_t store = { anchors, 1U, NULL };
    const kira_pki_crypto_ops_t crypto = { kira_st_verify_cb, NULL };
    const kira_pki_verify_opts_t opts = {
        1797120000LL, /* 2026-12-13T00:00:00Z */
        KIRA_PKI_DOMAIN_OS_IMAGE,
        true,
        true,
        KIRA_PKI_MAX_CHAIN_DEPTH,
        &crypto
    };

    uint8_t arena[8192];
    kira_pki_scratch_t scratch;
    if (kira_pki_scratch_init(&scratch, arena, sizeof(arena)) != KIRA_PKI_OK) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    const kira_pki_slice_t chain[1] = { { leaf_der, leaf_len } };
    kira_pki_verify_result_t res;
    if (kira_pki_verify_chain(&store, chain, 1U, &opts, &scratch, &res) !=
        KIRA_PKI_OK) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    /* 5. Hybrid partial failure rejection */
    const kira_pki_slice_t bad_chain[1] = { { bad_leaf_der, bad_leaf_len } };
    if (kira_pki_verify_chain(&store, bad_chain, 1U, &opts, &scratch, &res) !=
        KIRA_PKI_ERR_HYBRID_PARTIAL_FAIL) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    /* 6. Expired certificate rejection */
    kira_pki_verify_opts_t expired_opts = opts;
    expired_opts.now_unix = 1861920000LL; /* 2029-01-01T00:00:00Z */
    if (kira_pki_verify_chain(&store, chain, 1U, &expired_opts, &scratch, &res) !=
        KIRA_PKI_ERR_CERT_EXPIRED) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    /* 7. Revoked certificate rejection */
    const uint8_t revoked_serial[1] = { 0x02U };
    const kira_pki_revocation_entry_t rev_entries[1] = {
        { { NULL, 0U }, { revoked_serial, 1U }, 1790000000LL }
    };
    const kira_pki_revocation_filter_t rev_filter = {
        rev_entries, 1U, NULL, NULL
    };
    const kira_pki_trust_store_t rev_store = { anchors, 1U, &rev_filter };
    if (kira_pki_verify_chain(&rev_store, chain, 1U, &opts, &scratch, &res) !=
        KIRA_PKI_ERR_CERT_REVOKED) {
        return KIRA_PKI_ERR_SELFTEST_FAILED;
    }

    return KIRA_PKI_OK;
}
