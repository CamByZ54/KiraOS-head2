#include "kira_ssh_ed25519_cert.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Internal big-endian wire reader & writer helpers
 * ------------------------------------------------------------------------- */

typedef struct kira_sshcert_reader {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} kira_sshcert_reader_t;

typedef struct kira_sshcert_writer {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
} kira_sshcert_writer_t;

static size_t reader_rem(const kira_sshcert_reader_t *r) {
    return r->len - r->pos;
}

static kira_sshcert_err_t read_u32(kira_sshcert_reader_t *r, uint32_t *out) {
    if (reader_rem(r) < 4U) {
        return KIRA_SSHCERT_ERR_TRUNCATED;
    }
    const uint8_t *p = r->buf + r->pos;
    *out = ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] <<  8) |
           ((uint32_t)p[3]);
    r->pos += 4U;
    return KIRA_SSHCERT_OK;
}

static kira_sshcert_err_t read_u64(kira_sshcert_reader_t *r, uint64_t *out) {
    if (reader_rem(r) < 8U) {
        return KIRA_SSHCERT_ERR_TRUNCATED;
    }
    const uint8_t *p = r->buf + r->pos;
    *out = ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) |
           ((uint64_t)p[7]);
    r->pos += 8U;
    return KIRA_SSHCERT_OK;
}

static kira_sshcert_err_t read_ssh_slice(
    kira_sshcert_reader_t *r,
    const uint8_t **out_ptr,
    size_t *out_len)
{
    uint32_t slen = 0;
    kira_sshcert_err_t err = read_u32(r, &slen);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if ((size_t)slen > reader_rem(r)) {
        return KIRA_SSHCERT_ERR_TRUNCATED;
    }
    *out_ptr = r->buf + r->pos;
    *out_len = (size_t)slen;
    r->pos += (size_t)slen;
    return KIRA_SSHCERT_OK;
}

static bool has_embedded_nul(const uint8_t *p, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (p[i] == 0U) {
            return true;
        }
    }
    return false;
}

static kira_sshcert_err_t read_ssh_cstr(
    kira_sshcert_reader_t *r,
    char *out,
    size_t out_cap,
    bool allow_empty)
{
    const uint8_t *ptr = NULL;
    size_t len = 0;
    kira_sshcert_err_t err = read_ssh_slice(r, &ptr, &len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (!allow_empty && len == 0U) {
        return KIRA_SSHCERT_ERR_MALFORMED;
    }
    if (has_embedded_nul(ptr, len)) {
        return KIRA_SSHCERT_ERR_MALFORMED;
    }
    if (len >= out_cap) {
        return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
    }
    if (len > 0U) {
        memcpy(out, ptr, len);
    }
    out[len] = '\0';
    return KIRA_SSHCERT_OK;
}

static kira_sshcert_err_t write_u32(kira_sshcert_writer_t *w, uint32_t val) {
    if (w->cap - w->pos < 4U) {
        return KIRA_SSHCERT_ERR_BUFFER_TOO_SMALL;
    }
    uint8_t *p = w->buf + w->pos;
    p[0] = (uint8_t)((val >> 24) & 0xFFU);
    p[1] = (uint8_t)((val >> 16) & 0xFFU);
    p[2] = (uint8_t)((val >>  8) & 0xFFU);
    p[3] = (uint8_t)(val & 0xFFU);
    w->pos += 4U;
    return KIRA_SSHCERT_OK;
}

static kira_sshcert_err_t write_u64(kira_sshcert_writer_t *w, uint64_t val) {
    if (w->cap - w->pos < 8U) {
        return KIRA_SSHCERT_ERR_BUFFER_TOO_SMALL;
    }
    uint8_t *p = w->buf + w->pos;
    p[0] = (uint8_t)((val >> 56) & 0xFFU);
    p[1] = (uint8_t)((val >> 48) & 0xFFU);
    p[2] = (uint8_t)((val >> 40) & 0xFFU);
    p[3] = (uint8_t)((val >> 32) & 0xFFU);
    p[4] = (uint8_t)((val >> 24) & 0xFFU);
    p[5] = (uint8_t)((val >> 16) & 0xFFU);
    p[6] = (uint8_t)((val >>  8) & 0xFFU);
    p[7] = (uint8_t)(val & 0xFFU);
    w->pos += 8U;
    return KIRA_SSHCERT_OK;
}

static void patch_u32(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)((val >> 24) & 0xFFU);
    dst[1] = (uint8_t)((val >> 16) & 0xFFU);
    dst[2] = (uint8_t)((val >>  8) & 0xFFU);
    dst[3] = (uint8_t)(val & 0xFFU);
}

static kira_sshcert_err_t write_ssh_bytes(
    kira_sshcert_writer_t *w,
    const uint8_t *data,
    size_t len)
{
    if (len > UINT32_MAX) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }
    if (w->cap - w->pos < 4U || (w->cap - w->pos - 4U) < len) {
        return KIRA_SSHCERT_ERR_BUFFER_TOO_SMALL;
    }
    kira_sshcert_err_t err = write_u32(w, (uint32_t)len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (len > 0U) {
        memcpy(w->buf + w->pos, data, len);
        w->pos += len;
    }
    return KIRA_SSHCERT_OK;
}

static kira_sshcert_err_t write_ssh_cstr(
    kira_sshcert_writer_t *w,
    const char *str)
{
    size_t len = strlen(str);
    return write_ssh_bytes(w, (const uint8_t *)str, len);
}

/* -------------------------------------------------------------------------
 * Internal map & sub-blob parsers
 * ------------------------------------------------------------------------- */

static kira_sshcert_err_t parse_kv_map(
    const uint8_t *buf,
    size_t len,
    kira_sshcert_kv_t *entries,
    size_t max_entries,
    size_t *out_count)
{
    kira_sshcert_reader_t sub = { buf, len, 0U };
    size_t count = 0U;

    while (reader_rem(&sub) > 0U) {
        if (count >= max_entries) {
            return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
        }

        kira_sshcert_kv_t *kv = &entries[count];
        kira_sshcert_err_t err = read_ssh_cstr(
            &sub, kv->name, sizeof(kv->name), false);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }

        /* Enforce strict lexical ordering and uniqueness per PROTOCOL.certkeys */
        if (count > 0U) {
            int cmp = strcmp(entries[count - 1U].name, kv->name);
            if (cmp == 0) {
                return KIRA_SSHCERT_ERR_DUPLICATE_KEY;
            }
            if (cmp > 0) {
                return KIRA_SSHCERT_ERR_UNSORTED_MAP;
            }
        }

        const uint8_t *dptr = NULL;
        size_t dlen = 0U;
        err = read_ssh_slice(&sub, &dptr, &dlen);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }
        if (dlen > sizeof(kv->data)) {
            return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
        }
        if (dlen > 0U) {
            memcpy(kv->data, dptr, dlen);
        }
        kv->data_len = dlen;
        count++;
    }

    *out_count = count;
    return KIRA_SSHCERT_OK;
}

static kira_sshcert_err_t write_kv_map(
    kira_sshcert_writer_t *w,
    const kira_sshcert_kv_t *entries,
    size_t count)
{
    if (count > KIRA_SSHCERT_MAX_OPTIONS) {
        return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
    }

    size_t len_pos = w->pos;
    kira_sshcert_err_t err = write_u32(w, 0U);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    size_t body_start = w->pos;

    for (size_t i = 0; i < count; ++i) {
        const kira_sshcert_kv_t *kv = &entries[i];
        if (kv->name[0] == '\0' || kv->data_len > KIRA_SSHCERT_MAX_OPT_DATA_LEN) {
            return KIRA_SSHCERT_ERR_MALFORMED;
        }
        if (i > 0U) {
            int cmp = strcmp(entries[i - 1U].name, kv->name);
            if (cmp == 0) {
                return KIRA_SSHCERT_ERR_DUPLICATE_KEY;
            }
            if (cmp > 0) {
                return KIRA_SSHCERT_ERR_UNSORTED_MAP;
            }
        }
        err = write_ssh_cstr(w, kv->name);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }
        err = write_ssh_bytes(w, kv->data, kv->data_len);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }
    }

    size_t body_len = w->pos - body_start;
    if (body_len > UINT32_MAX) {
        return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
    }
    patch_u32(w->buf + len_pos, (uint32_t)body_len);
    return KIRA_SSHCERT_OK;
}

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

const char *kira_sshcert_err_str(kira_sshcert_err_t err) {
    switch (err) {
        case KIRA_SSHCERT_OK:                          return "ok";
        case KIRA_SSHCERT_ERR_INVALID_ARG:             return "invalid argument";
        case KIRA_SSHCERT_ERR_BUFFER_TOO_SMALL:        return "buffer too small";
        case KIRA_SSHCERT_ERR_TRUNCATED:               return "truncated wire data";
        case KIRA_SSHCERT_ERR_TRAILING_DATA:           return "trailing wire data";
        case KIRA_SSHCERT_ERR_BAD_KEY_TYPE:            return "unexpected certificate key type";
        case KIRA_SSHCERT_ERR_BAD_PUBKEY_LEN:          return "invalid Ed25519 public key length";
        case KIRA_SSHCERT_ERR_BAD_CERT_TYPE:           return "invalid certificate type";
        case KIRA_SSHCERT_ERR_MALFORMED:               return "malformed certificate field";
        case KIRA_SSHCERT_ERR_UNSORTED_MAP:            return "unsorted option or extension map";
        case KIRA_SSHCERT_ERR_DUPLICATE_KEY:           return "duplicate option or extension key";
        case KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED:       return "certificate field exceeds capacity";
        case KIRA_SSHCERT_ERR_TYPE_MISMATCH:           return "certificate type mismatch";
        case KIRA_SSHCERT_ERR_NOT_YET_VALID:           return "certificate not yet valid";
        case KIRA_SSHCERT_ERR_EXPIRED:                 return "certificate expired";
        case KIRA_SSHCERT_ERR_INVALID_WINDOW:          return "invalid validity time window";
        case KIRA_SSHCERT_ERR_PRINCIPAL_MISMATCH:      return "principal not authorized";
        case KIRA_SSHCERT_ERR_NO_PRINCIPALS:           return "certificate has no valid principals";
        case KIRA_SSHCERT_ERR_UNKNOWN_CRITICAL_OPTION: return "unknown critical option";
        default:                                       return "unknown error";
    }
}

void kira_sshcert_init(kira_sshcert_t *cert) {
    if (cert != NULL) {
        memset(cert, 0, sizeof(*cert));
    }
}

kira_sshcert_err_t kira_sshcert_parse(
    const uint8_t *wire,
    size_t wire_len,
    kira_sshcert_t *out)
{
    if (wire == NULL || out == NULL) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }

    kira_sshcert_init(out);
    kira_sshcert_reader_t r = { wire, wire_len, 0U };
    kira_sshcert_err_t err;

    /* 1. Key type string: must be "ssh-ed25519-cert-v01@openssh.com" */
    const uint8_t *kt_ptr = NULL;
    size_t kt_len = 0U;
    err = read_ssh_slice(&r, &kt_ptr, &kt_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    const size_t expected_kt_len = sizeof(KIRA_SSHCERT_KEY_TYPE) - 1U;
    if (kt_len != expected_kt_len ||
        memcmp(kt_ptr, KIRA_SSHCERT_KEY_TYPE, expected_kt_len) != 0) {
        return KIRA_SSHCERT_ERR_BAD_KEY_TYPE;
    }

    /* 2. Nonce (must be non-empty and within bounds) */
    const uint8_t *nonce_ptr = NULL;
    size_t nonce_len = 0U;
    err = read_ssh_slice(&r, &nonce_ptr, &nonce_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (nonce_len == 0U) {
        return KIRA_SSHCERT_ERR_MALFORMED;
    }
    if (nonce_len > KIRA_SSHCERT_MAX_NONCE_LEN) {
        return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
    }
    memcpy(out->nonce, nonce_ptr, nonce_len);
    out->nonce_len = nonce_len;

    /* 3. Ed25519 public key (must be exact 32 bytes) */
    const uint8_t *pk_ptr = NULL;
    size_t pk_len = 0U;
    err = read_ssh_slice(&r, &pk_ptr, &pk_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (pk_len != KIRA_SSHCERT_ED25519_PK_LEN) {
        return KIRA_SSHCERT_ERR_BAD_PUBKEY_LEN;
    }
    memcpy(out->pubkey, pk_ptr, KIRA_SSHCERT_ED25519_PK_LEN);

    /* 4. Serial (uint64) */
    err = read_u64(&r, &out->serial);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 5. Certificate type (uint32: USER=1, HOST=2) */
    err = read_u32(&r, &out->cert_type);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (out->cert_type != KIRA_SSHCERT_TYPE_USER &&
        out->cert_type != KIRA_SSHCERT_TYPE_HOST) {
        return KIRA_SSHCERT_ERR_BAD_CERT_TYPE;
    }

    /* 6. Key ID (string, empty allowed, no embedded NUL) */
    err = read_ssh_cstr(&r, out->key_id, sizeof(out->key_id), true);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 7. Valid principals (packed sequence of SSH strings) */
    const uint8_t *princ_ptr = NULL;
    size_t princ_len = 0U;
    err = read_ssh_slice(&r, &princ_ptr, &princ_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    {
        kira_sshcert_reader_t pr = { princ_ptr, princ_len, 0U };
        while (reader_rem(&pr) > 0U) {
            if (out->principal_count >= KIRA_SSHCERT_MAX_PRINCIPALS) {
                return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
            }
            err = read_ssh_cstr(
                &pr,
                out->principals[out->principal_count],
                KIRA_SSHCERT_MAX_PRINCIPAL_LEN,
                false);
            if (err != KIRA_SSHCERT_OK) {
                return err;
            }
            out->principal_count++;
        }
    }

    /* 8. Validity window (uint64 valid_after, uint64 valid_before) */
    err = read_u64(&r, &out->valid_after);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    err = read_u64(&r, &out->valid_before);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 9. Critical options (packed lexically-sorted (name, data) pairs) */
    const uint8_t *crit_ptr = NULL;
    size_t crit_len = 0U;
    err = read_ssh_slice(&r, &crit_ptr, &crit_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    err = parse_kv_map(
        crit_ptr, crit_len,
        out->critical_options, KIRA_SSHCERT_MAX_OPTIONS,
        &out->critical_option_count);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 10. Extensions (packed lexically-sorted (name, data) pairs) */
    const uint8_t *ext_ptr = NULL;
    size_t ext_len = 0U;
    err = read_ssh_slice(&r, &ext_ptr, &ext_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    err = parse_kv_map(
        ext_ptr, ext_len,
        out->extensions, KIRA_SSHCERT_MAX_OPTIONS,
        &out->extension_count);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 11. Reserved */
    const uint8_t *res_ptr = NULL;
    size_t res_len = 0U;
    err = read_ssh_slice(&r, &res_ptr, &res_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (res_len > KIRA_SSHCERT_MAX_RESERVED_LEN) {
        return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
    }
    if (res_len > 0U) {
        memcpy(out->reserved, res_ptr, res_len);
    }
    out->reserved_len = res_len;

    /* 12. Signature key (CA public key blob) */
    const uint8_t *sk_ptr = NULL;
    size_t sk_len = 0U;
    err = read_ssh_slice(&r, &sk_ptr, &sk_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (sk_len == 0U) {
        return KIRA_SSHCERT_ERR_MALFORMED;
    }
    if (sk_len > KIRA_SSHCERT_MAX_SIGKEY_LEN) {
        return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
    }
    memcpy(out->signature_key, sk_ptr, sk_len);
    out->signature_key_len = sk_len;

    {
        kira_sshcert_reader_t skr = { sk_ptr, sk_len, 0U };
        err = read_ssh_cstr(&skr, out->ca_key_type, sizeof(out->ca_key_type), false);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }
        if (strcmp(out->ca_key_type, "ssh-ed25519") == 0) {
            const uint8_t *ca_pk = NULL;
            size_t ca_pk_len = 0U;
            err = read_ssh_slice(&skr, &ca_pk, &ca_pk_len);
            if (err != KIRA_SSHCERT_OK) {
                return err;
            }
            if (ca_pk_len != KIRA_SSHCERT_ED25519_PK_LEN || reader_rem(&skr) != 0U) {
                return KIRA_SSHCERT_ERR_MALFORMED;
            }
            memcpy(out->ca_ed25519_pubkey, ca_pk, KIRA_SSHCERT_ED25519_PK_LEN);
            out->ca_is_ed25519 = true;
        }
    }

    /* Record exact length of signed TBS prefix */
    out->signed_len = r.pos;

    /* 13. Signature blob (SSH signature envelope: string alg + string blob) */
    const uint8_t *sig_ptr = NULL;
    size_t sig_len = 0U;
    err = read_ssh_slice(&r, &sig_ptr, &sig_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (sig_len == 0U) {
        return KIRA_SSHCERT_ERR_MALFORMED;
    }
    if (sig_len > KIRA_SSHCERT_MAX_SIG_LEN) {
        return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
    }
    memcpy(out->signature, sig_ptr, sig_len);
    out->signature_len = sig_len;

    {
        kira_sshcert_reader_t sr = { sig_ptr, sig_len, 0U };
        err = read_ssh_cstr(&sr, out->sig_alg, sizeof(out->sig_alg), false);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }
        const uint8_t *sb_ptr = NULL;
        size_t sb_len = 0U;
        err = read_ssh_slice(&sr, &sb_ptr, &sb_len);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }
        if (sb_len == 0U || reader_rem(&sr) != 0U) {
            return KIRA_SSHCERT_ERR_MALFORMED;
        }
        if (strcmp(out->sig_alg, "ssh-ed25519") == 0 &&
            sb_len != KIRA_SSHCERT_ED25519_SIG_LEN) {
            return KIRA_SSHCERT_ERR_MALFORMED;
        }
        if (sb_len > sizeof(out->sig_blob)) {
            return KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED;
        }
        memcpy(out->sig_blob, sb_ptr, sb_len);
        out->sig_blob_len = sb_len;
    }

    /* 14. Strict check: no trailing bytes allowed */
    if (reader_rem(&r) != 0U) {
        return KIRA_SSHCERT_ERR_TRAILING_DATA;
    }

    return KIRA_SSHCERT_OK;
}

kira_sshcert_err_t kira_sshcert_encode(
    const kira_sshcert_t *cert,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if (cert == NULL || out == NULL || out_len == NULL) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }
    if (cert->nonce_len == 0U || cert->nonce_len > KIRA_SSHCERT_MAX_NONCE_LEN) {
        return KIRA_SSHCERT_ERR_MALFORMED;
    }
    if (cert->cert_type != KIRA_SSHCERT_TYPE_USER &&
        cert->cert_type != KIRA_SSHCERT_TYPE_HOST) {
        return KIRA_SSHCERT_ERR_BAD_CERT_TYPE;
    }
    if (cert->principal_count > KIRA_SSHCERT_MAX_PRINCIPALS ||
        cert->reserved_len > KIRA_SSHCERT_MAX_RESERVED_LEN ||
        cert->signature_key_len == 0U || cert->signature_key_len > KIRA_SSHCERT_MAX_SIGKEY_LEN ||
        cert->signature_len == 0U || cert->signature_len > KIRA_SSHCERT_MAX_SIG_LEN) {
        return KIRA_SSHCERT_ERR_MALFORMED;
    }

    kira_sshcert_writer_t w = { out, out_cap, 0U };
    kira_sshcert_err_t err;

    /* 1. Key type */
    err = write_ssh_cstr(&w, KIRA_SSHCERT_KEY_TYPE);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 2. Nonce */
    err = write_ssh_bytes(&w, cert->nonce, cert->nonce_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 3. Ed25519 public key */
    err = write_ssh_bytes(&w, cert->pubkey, KIRA_SSHCERT_ED25519_PK_LEN);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 4. Serial */
    err = write_u64(&w, cert->serial);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 5. Type */
    err = write_u32(&w, cert->cert_type);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 6. Key ID */
    err = write_ssh_cstr(&w, cert->key_id);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 7. Valid principals */
    {
        size_t len_pos = w.pos;
        err = write_u32(&w, 0U);
        if (err != KIRA_SSHCERT_OK) {
            return err;
        }
        size_t body_start = w.pos;
        for (size_t i = 0; i < cert->principal_count; ++i) {
            if (cert->principals[i][0] == '\0') {
                return KIRA_SSHCERT_ERR_MALFORMED;
            }
            err = write_ssh_cstr(&w, cert->principals[i]);
            if (err != KIRA_SSHCERT_OK) {
                return err;
            }
        }
        patch_u32(w.buf + len_pos, (uint32_t)(w.pos - body_start));
    }

    /* 8. Validity window */
    err = write_u64(&w, cert->valid_after);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    err = write_u64(&w, cert->valid_before);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 9. Critical options */
    err = write_kv_map(&w, cert->critical_options, cert->critical_option_count);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 10. Extensions */
    err = write_kv_map(&w, cert->extensions, cert->extension_count);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 11. Reserved */
    err = write_ssh_bytes(&w, cert->reserved, cert->reserved_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 12. Signature key */
    err = write_ssh_bytes(&w, cert->signature_key, cert->signature_key_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    /* 13. Signature */
    err = write_ssh_bytes(&w, cert->signature, cert->signature_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }

    *out_len = w.pos;
    return KIRA_SSHCERT_OK;
}

bool kira_sshcert_has_principal(const kira_sshcert_t *cert, const char *principal) {
    if (cert == NULL || principal == NULL || principal[0] == '\0') {
        return false;
    }
    for (size_t i = 0; i < cert->principal_count; ++i) {
        if (strcmp(cert->principals[i], principal) == 0) {
            return true;
        }
    }
    return false;
}

bool kira_sshcert_is_known_critical_option(uint32_t cert_type, const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    if (cert_type == KIRA_SSHCERT_TYPE_USER) {
        if (strcmp(name, "force-command") == 0 ||
            strcmp(name, "source-address") == 0 ||
            strcmp(name, "verify-required") == 0) {
            return true;
        }
    }
    /* Per OpenSSH PROTOCOL.certkeys, no standard critical options exist for HOST certs */
    return false;
}

const kira_sshcert_kv_t *kira_sshcert_find_critical_option(
    const kira_sshcert_t *cert,
    const char *name)
{
    if (cert == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < cert->critical_option_count; ++i) {
        if (strcmp(cert->critical_options[i].name, name) == 0) {
            return &cert->critical_options[i];
        }
    }
    return NULL;
}

const kira_sshcert_kv_t *kira_sshcert_find_extension(
    const kira_sshcert_t *cert,
    const char *name)
{
    if (cert == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < cert->extension_count; ++i) {
        if (strcmp(cert->extensions[i].name, name) == 0) {
            return &cert->extensions[i];
        }
    }
    return NULL;
}

kira_sshcert_err_t kira_sshcert_verify_policy(
    const kira_sshcert_t *cert,
    uint32_t expected_type,
    const char *principal,
    uint64_t now_unix_sec)
{
    if (cert == NULL || principal == NULL || principal[0] == '\0') {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }
    if (expected_type != KIRA_SSHCERT_TYPE_USER &&
        expected_type != KIRA_SSHCERT_TYPE_HOST) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }

    /* 1. Certificate type enforcement */
    if (cert->cert_type != expected_type) {
        return KIRA_SSHCERT_ERR_TYPE_MISMATCH;
    }

    /* 2. Active time window [valid_after, valid_before] */
    if (cert->valid_after > cert->valid_before) {
        return KIRA_SSHCERT_ERR_INVALID_WINDOW;
    }
    if (now_unix_sec < cert->valid_after) {
        return KIRA_SSHCERT_ERR_NOT_YET_VALID;
    }
    if (now_unix_sec > cert->valid_before) {
        return KIRA_SSHCERT_ERR_EXPIRED;
    }

    /* 3. Exact principal membership */
    if (cert->principal_count == 0U) {
        return KIRA_SSHCERT_ERR_NO_PRINCIPALS;
    }
    if (!kira_sshcert_has_principal(cert, principal)) {
        return KIRA_SSHCERT_ERR_PRINCIPAL_MISMATCH;
    }

    /* 4. Reject any unknown critical options (unknown extensions are ignored) */
    for (size_t i = 0; i < cert->critical_option_count; ++i) {
        if (!kira_sshcert_is_known_critical_option(cert->cert_type,
                                                   cert->critical_options[i].name)) {
            return KIRA_SSHCERT_ERR_UNKNOWN_CRITICAL_OPTION;
        }
    }

    return KIRA_SSHCERT_OK;
}

kira_sshcert_err_t kira_sshcert_encode_option_string(
    const char *str,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if (str == NULL || out == NULL || out_len == NULL) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }
    kira_sshcert_writer_t w = { out, out_cap, 0U };
    kira_sshcert_err_t err = write_ssh_cstr(&w, str);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    *out_len = w.pos;
    return KIRA_SSHCERT_OK;
}

kira_sshcert_err_t kira_sshcert_decode_option_string(
    const kira_sshcert_kv_t *opt,
    char *out,
    size_t out_cap)
{
    if (opt == NULL || out == NULL || out_cap == 0U) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }
    kira_sshcert_reader_t r = { opt->data, opt->data_len, 0U };
    kira_sshcert_err_t err = read_ssh_cstr(&r, out, out_cap, true);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    if (reader_rem(&r) != 0U) {
        return KIRA_SSHCERT_ERR_TRAILING_DATA;
    }
    return KIRA_SSHCERT_OK;
}

kira_sshcert_err_t kira_sshcert_build_ed25519_sigkey(
    const uint8_t ca_pubkey[KIRA_SSHCERT_ED25519_PK_LEN],
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if (ca_pubkey == NULL || out == NULL || out_len == NULL) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }
    kira_sshcert_writer_t w = { out, out_cap, 0U };
    kira_sshcert_err_t err = write_ssh_cstr(&w, "ssh-ed25519");
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    err = write_ssh_bytes(&w, ca_pubkey, KIRA_SSHCERT_ED25519_PK_LEN);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    *out_len = w.pos;
    return KIRA_SSHCERT_OK;
}

kira_sshcert_err_t kira_sshcert_build_signature_blob(
    const char *sig_alg,
    const uint8_t *sig_bytes,
    size_t sig_bytes_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if (sig_alg == NULL || sig_alg[0] == '\0' ||
        sig_bytes == NULL || sig_bytes_len == 0U ||
        out == NULL || out_len == NULL) {
        return KIRA_SSHCERT_ERR_INVALID_ARG;
    }
    kira_sshcert_writer_t w = { out, out_cap, 0U };
    kira_sshcert_err_t err = write_ssh_cstr(&w, sig_alg);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    err = write_ssh_bytes(&w, sig_bytes, sig_bytes_len);
    if (err != KIRA_SSHCERT_OK) {
        return err;
    }
    *out_len = w.pos;
    return KIRA_SSHCERT_OK;
}
