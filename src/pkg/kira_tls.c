#include "kira_tls.h"

#include <string.h>

/* RFC 8446 Section 4.1.3: SHA-256("HelloRetryRequest") */
static const uint8_t KIRA_TLS_HRR_RANDOM[KIRA_TLS_RANDOM_LEN] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

static const uint16_t KIRA_TLS_DEFAULT_CIPHERS[] = {
    KIRA_TLS_AES_256_GCM_SHA384,
    KIRA_TLS_CHACHA20_POLY1305_SHA256
};

static const char *const KIRA_TLS_DEFAULT_ALPN[] = {
    "h2",
    "http/1.1"
};

static const uint16_t KIRA_TLS_DEFAULT_VERSIONS[] = {
    KIRA_TLS_VERSION_1_3
};

/* ---- Bounds-checked Big-Endian Reader & Writer ---- */

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} tls_reader_t;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
} tls_writer_t;

static size_t reader_rem(const tls_reader_t *r) {
    return r->len - r->pos;
}

static bool reader_u8(tls_reader_t *r, uint8_t *out) {
    if (reader_rem(r) < 1U) {
        return false;
    }
    *out = r->buf[r->pos++];
    return true;
}

static bool reader_u16(tls_reader_t *r, uint16_t *out) {
    if (reader_rem(r) < 2U) {
        return false;
    }
    *out = (uint16_t)(((uint16_t)r->buf[r->pos] << 8U) |
                      (uint16_t)r->buf[r->pos + 1U]);
    r->pos += 2U;
    return true;
}

static bool reader_u24(tls_reader_t *r, uint32_t *out) {
    if (reader_rem(r) < 3U) {
        return false;
    }
    *out = ((uint32_t)r->buf[r->pos] << 16U) |
           ((uint32_t)r->buf[r->pos + 1U] << 8U) |
           (uint32_t)r->buf[r->pos + 2U];
    r->pos += 3U;
    return true;
}

static bool reader_bytes(tls_reader_t *r, uint8_t *dst, size_t n) {
    if (reader_rem(r) < n) {
        return false;
    }
    if (n > 0U && dst != NULL) {
        memcpy(dst, r->buf + r->pos, n);
    }
    r->pos += n;
    return true;
}

static bool reader_slice(tls_reader_t *r, size_t n, tls_reader_t *sub) {
    if (reader_rem(r) < n) {
        return false;
    }
    sub->buf = r->buf + r->pos;
    sub->len = n;
    sub->pos = 0U;
    r->pos += n;
    return true;
}

static size_t writer_rem(const tls_writer_t *w) {
    return w->cap - w->pos;
}

static bool writer_u8(tls_writer_t *w, uint8_t v) {
    if (writer_rem(w) < 1U) {
        return false;
    }
    w->buf[w->pos++] = v;
    return true;
}

static bool writer_u16(tls_writer_t *w, uint16_t v) {
    if (writer_rem(w) < 2U) {
        return false;
    }
    w->buf[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->buf[w->pos++] = (uint8_t)(v & 0xFFU);
    return true;
}

static bool writer_u24(tls_writer_t *w, uint32_t v) {
    if (writer_rem(w) < 3U || v > 0xFFFFFFU) {
        return false;
    }
    w->buf[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    w->buf[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->buf[w->pos++] = (uint8_t)(v & 0xFFU);
    return true;
}

static bool writer_bytes(tls_writer_t *w, const uint8_t *src, size_t n) {
    if (writer_rem(w) < n) {
        return false;
    }
    if (n > 0U) {
        memcpy(w->buf + w->pos, src, n);
        w->pos += n;
    }
    return true;
}

static void patch_u16(uint8_t *buf, size_t offset, uint16_t v) {
    buf[offset]      = (uint8_t)((v >> 8U) & 0xFFU);
    buf[offset + 1U] = (uint8_t)(v & 0xFFU);
}

static void patch_u24(uint8_t *buf, size_t offset, uint32_t v) {
    buf[offset]      = (uint8_t)((v >> 16U) & 0xFFU);
    buf[offset + 1U] = (uint8_t)((v >> 8U) & 0xFFU);
    buf[offset + 2U] = (uint8_t)(v & 0xFFU);
}

/* ---- Validation Helpers ---- */

static bool is_valid_content_type(uint8_t ct) {
    return ct == KIRA_TLS_CONTENT_CHANGE_CIPHER_SPEC ||
           ct == KIRA_TLS_CONTENT_ALERT ||
           ct == KIRA_TLS_CONTENT_HANDSHAKE ||
           ct == KIRA_TLS_CONTENT_APPLICATION_DATA;
}

static bool is_valid_legacy_record_version(uint16_t v) {
    return v == KIRA_TLS_VERSION_1_0 ||
           v == KIRA_TLS_VERSION_1_1 ||
           v == KIRA_TLS_VERSION_1_2;
}

static bool is_valid_sni_hostname(const char *host, size_t len) {
    if (host == NULL || len == 0U || len > KIRA_TLS_MAX_SNI_LEN) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)host[i];
        /* RFC 6066 host_name: ASCII DNS hostname characters (no whitespace/control) */
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '-' || c == '.' || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static void fill_default_random(uint8_t out[KIRA_TLS_RANDOM_LEN], uint8_t seed) {
    for (size_t i = 0U; i < KIRA_TLS_RANDOM_LEN; ++i) {
        out[i] = (uint8_t)((seed + (uint8_t)(i * 13U)) ^ 0xA5U);
    }
}

static bool ext_already_seen(const kira_tls_ext_info_t *exts, size_t count, uint16_t ext_type) {
    for (size_t i = 0U; i < count; ++i) {
        if (exts[i].type == ext_type) {
            return true;
        }
    }
    return false;
}

/* ---- Record Layer (RFC 8446 Section 5) ---- */

kira_tls_err_t kira_tls_record_encode(
    uint8_t content_type,
    uint16_t legacy_record_version,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (out_buf == NULL || out_len == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    if (!is_valid_content_type(content_type)) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }
    if (!is_valid_legacy_record_version(legacy_record_version)) {
        return KIRA_TLS_ERR_UNSUPPORTED_VERSION;
    }
    if (payload_len > 0U && payload == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }

    /* RFC 8446 Section 5.1: zero-length Handshake/Alert/CCS records are forbidden */
    if (content_type != KIRA_TLS_CONTENT_APPLICATION_DATA && payload_len == 0U) {
        return KIRA_TLS_ERR_FORMAT;
    }

    size_t max_len = (content_type == KIRA_TLS_CONTENT_APPLICATION_DATA)
                         ? KIRA_TLS_MAX_CIPHERTEXT_LEN
                         : KIRA_TLS_MAX_PLAINTEXT_LEN;
    if (payload_len > max_len) {
        return KIRA_TLS_ERR_RECORD_OVERFLOW;
    }

    size_t total = KIRA_TLS_RECORD_HEADER_SIZE + payload_len;
    if (out_cap < total) {
        return KIRA_TLS_ERR_BUFFER;
    }

    tls_writer_t w = { out_buf, out_cap, 0U };
    (void)writer_u8(&w, content_type);
    (void)writer_u16(&w, legacy_record_version);
    (void)writer_u16(&w, (uint16_t)payload_len);
    if (payload_len > 0U) {
        (void)writer_bytes(&w, payload, payload_len);
    }

    *out_len = w.pos;
    return KIRA_TLS_OK;
}

kira_tls_err_t kira_tls_record_decode(
    const uint8_t *buf,
    size_t buf_len,
    kira_tls_record_t *out_record)
{
    if (buf == NULL || out_record == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    memset(out_record, 0, sizeof(*out_record));

    if (buf_len < KIRA_TLS_RECORD_HEADER_SIZE) {
        return KIRA_TLS_ERR_TRUNCATED;
    }

    tls_reader_t r = { buf, buf_len, 0U };
    uint8_t ct = 0U;
    uint16_t ver = 0U;
    uint16_t len = 0U;

    (void)reader_u8(&r, &ct);
    (void)reader_u16(&r, &ver);
    (void)reader_u16(&r, &len);

    if (!is_valid_content_type(ct)) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }
    if (!is_valid_legacy_record_version(ver)) {
        return KIRA_TLS_ERR_UNSUPPORTED_VERSION;
    }

    size_t max_len = (ct == KIRA_TLS_CONTENT_APPLICATION_DATA)
                         ? KIRA_TLS_MAX_CIPHERTEXT_LEN
                         : KIRA_TLS_MAX_PLAINTEXT_LEN;
    if ((size_t)len > max_len) {
        return KIRA_TLS_ERR_RECORD_OVERFLOW;
    }
    if (ct != KIRA_TLS_CONTENT_APPLICATION_DATA && len == 0U) {
        return KIRA_TLS_ERR_FORMAT;
    }
    if (reader_rem(&r) < (size_t)len) {
        return KIRA_TLS_ERR_TRUNCATED;
    }

    out_record->content_type          = ct;
    out_record->legacy_record_version = ver;
    out_record->length                = len;
    out_record->payload               = buf + KIRA_TLS_RECORD_HEADER_SIZE;
    out_record->record_size           = KIRA_TLS_RECORD_HEADER_SIZE + (size_t)len;
    return KIRA_TLS_OK;
}

/* ---- Alert & ApplicationData Record Helpers ---- */

kira_tls_err_t kira_tls_alert_encode_record(
    uint8_t level,
    uint8_t description,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (level != KIRA_TLS_ALERT_LEVEL_WARNING && level != KIRA_TLS_ALERT_LEVEL_FATAL) {
        return KIRA_TLS_ERR_INVAL;
    }
    uint8_t payload[2] = { level, description };
    return kira_tls_record_encode(
        KIRA_TLS_CONTENT_ALERT,
        KIRA_TLS_VERSION_1_2,
        payload,
        sizeof(payload),
        out_buf,
        out_cap,
        out_len);
}

kira_tls_err_t kira_tls_alert_decode_record(
    const uint8_t *buf,
    size_t buf_len,
    kira_tls_alert_t *out_alert,
    size_t *out_consumed)
{
    if (out_alert == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    memset(out_alert, 0, sizeof(*out_alert));

    kira_tls_record_t rec;
    kira_tls_err_t err = kira_tls_record_decode(buf, buf_len, &rec);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (rec.content_type != KIRA_TLS_CONTENT_ALERT) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }
    if (rec.length != 2U) {
        return KIRA_TLS_ERR_FORMAT;
    }
    uint8_t level = rec.payload[0];
    if (level != KIRA_TLS_ALERT_LEVEL_WARNING && level != KIRA_TLS_ALERT_LEVEL_FATAL) {
        return KIRA_TLS_ERR_FORMAT;
    }

    out_alert->level       = level;
    out_alert->description = rec.payload[1];
    if (out_consumed != NULL) {
        *out_consumed = rec.record_size;
    }
    return KIRA_TLS_OK;
}

kira_tls_err_t kira_tls_appdata_encode_record(
    const uint8_t *data,
    size_t data_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    return kira_tls_record_encode(
        KIRA_TLS_CONTENT_APPLICATION_DATA,
        KIRA_TLS_VERSION_1_2,
        data,
        data_len,
        out_buf,
        out_cap,
        out_len);
}

kira_tls_err_t kira_tls_appdata_decode_record(
    const uint8_t *buf,
    size_t buf_len,
    const uint8_t **out_data,
    size_t *out_data_len,
    size_t *out_consumed)
{
    if (out_data == NULL || out_data_len == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    *out_data     = NULL;
    *out_data_len = 0U;

    kira_tls_record_t rec;
    kira_tls_err_t err = kira_tls_record_decode(buf, buf_len, &rec);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (rec.content_type != KIRA_TLS_CONTENT_APPLICATION_DATA) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }

    *out_data     = rec.payload;
    *out_data_len = rec.length;
    if (out_consumed != NULL) {
        *out_consumed = rec.record_size;
    }
    return KIRA_TLS_OK;
}

/* ---- Handshake Header Framing ---- */

kira_tls_err_t kira_tls_handshake_decode_header(
    const uint8_t *buf,
    size_t buf_len,
    kira_tls_handshake_hdr_t *out_hdr)
{
    if (buf == NULL || out_hdr == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    memset(out_hdr, 0, sizeof(*out_hdr));

    if (buf_len < KIRA_TLS_HANDSHAKE_HDR_SIZE) {
        return KIRA_TLS_ERR_TRUNCATED;
    }

    tls_reader_t r = { buf, buf_len, 0U };
    uint8_t msg_type = 0U;
    uint32_t body_len = 0U;

    (void)reader_u8(&r, &msg_type);
    (void)reader_u24(&r, &body_len);

    if (reader_rem(&r) < (size_t)body_len) {
        return KIRA_TLS_ERR_TRUNCATED;
    }

    out_hdr->msg_type   = msg_type;
    out_hdr->length     = body_len;
    out_hdr->body       = buf + KIRA_TLS_HANDSHAKE_HDR_SIZE;
    out_hdr->total_size = KIRA_TLS_HANDSHAKE_HDR_SIZE + (size_t)body_len;
    return KIRA_TLS_OK;
}

/* ---- ClientHello Builder ---- */

void kira_tls_client_hello_cfg_init(kira_tls_client_hello_cfg_t *cfg, const char *sni_hostname) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->sni_hostname     = sni_hostname;
    cfg->use_default_alpn = true;
}

kira_tls_err_t kira_tls_client_hello_build(
    const kira_tls_client_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (cfg == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    if (cfg->legacy_session_id_len > KIRA_TLS_MAX_SESSION_ID_LEN) {
        return KIRA_TLS_ERR_INVAL;
    }

    /* Resolve cipher suites */
    const uint16_t *ciphers = cfg->cipher_suites;
    size_t cipher_count     = cfg->cipher_suite_count;
    if (ciphers == NULL) {
        ciphers      = KIRA_TLS_DEFAULT_CIPHERS;
        cipher_count = sizeof(KIRA_TLS_DEFAULT_CIPHERS) / sizeof(KIRA_TLS_DEFAULT_CIPHERS[0]);
    }
    if (cipher_count == 0U || cipher_count > KIRA_TLS_MAX_CIPHER_SUITES) {
        return KIRA_TLS_ERR_INVAL;
    }

    /* Resolve supported_versions */
    const uint16_t *versions = cfg->supported_versions;
    size_t version_count     = cfg->supported_version_count;
    if (versions == NULL) {
        versions      = KIRA_TLS_DEFAULT_VERSIONS;
        version_count = sizeof(KIRA_TLS_DEFAULT_VERSIONS) / sizeof(KIRA_TLS_DEFAULT_VERSIONS[0]);
    }
    if (version_count == 0U || version_count > KIRA_TLS_MAX_VERSIONS) {
        return KIRA_TLS_ERR_INVAL;
    }

    /* Resolve ALPN list */
    const char *const *alpns = cfg->alpn_protocols;
    size_t alpn_count        = cfg->alpn_count;
    if (alpns == NULL && cfg->use_default_alpn) {
        alpns      = KIRA_TLS_DEFAULT_ALPN;
        alpn_count = sizeof(KIRA_TLS_DEFAULT_ALPN) / sizeof(KIRA_TLS_DEFAULT_ALPN[0]);
    }
    if (alpn_count > KIRA_TLS_MAX_ALPN_PROTOS) {
        return KIRA_TLS_ERR_INVAL;
    }

    /* Validate optional SNI */
    size_t sni_len = 0U;
    if (cfg->sni_hostname != NULL) {
        sni_len = strlen(cfg->sni_hostname);
        if (!is_valid_sni_hostname(cfg->sni_hostname, sni_len)) {
            return KIRA_TLS_ERR_INVAL;
        }
    }

    /* Validate optional key_share */
    if (cfg->key_share_group != 0U) {
        if (cfg->key_share_data == NULL ||
            cfg->key_share_len == 0U ||
            cfg->key_share_len > KIRA_TLS_MAX_KEY_SHARE_LEN) {
            return KIRA_TLS_ERR_INVAL;
        }
    }

    tls_writer_t w = { out_buf, out_cap, 0U };

    /* 1. Handshake header (type = ClientHello, 24-bit length patched at end) */
    if (!writer_u8(&w, KIRA_TLS_HS_CLIENT_HELLO) || !writer_u24(&w, 0U)) {
        return KIRA_TLS_ERR_BUFFER;
    }
    size_t body_start = w.pos;

    /* 2. legacy_version = 0x0303 (TLS 1.2) */
    if (!writer_u16(&w, KIRA_TLS_VERSION_1_2)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 3. random (32 bytes) */
    uint8_t random_buf[KIRA_TLS_RANDOM_LEN];
    if (cfg->has_random) {
        memcpy(random_buf, cfg->random, KIRA_TLS_RANDOM_LEN);
    } else {
        fill_default_random(random_buf, 0x4BU);
    }
    if (!writer_bytes(&w, random_buf, KIRA_TLS_RANDOM_LEN)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 4. legacy_session_id */
    if (!writer_u8(&w, cfg->legacy_session_id_len) ||
        !writer_bytes(&w, cfg->legacy_session_id, cfg->legacy_session_id_len)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 5. cipher_suites */
    if (!writer_u16(&w, (uint16_t)(cipher_count * 2U))) {
        return KIRA_TLS_ERR_BUFFER;
    }
    for (size_t i = 0U; i < cipher_count; ++i) {
        if (!writer_u16(&w, ciphers[i])) {
            return KIRA_TLS_ERR_BUFFER;
        }
    }

    /* 6. legacy_compression_methods: MUST be { 0x01, 0x00 } in TLS 1.3 */
    if (!writer_u8(&w, 1U) || !writer_u8(&w, 0U)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 7. Extensions block */
    size_t exts_len_off = w.pos;
    if (!writer_u16(&w, 0U)) {
        return KIRA_TLS_ERR_BUFFER;
    }
    size_t exts_start = w.pos;

    /* 7a. server_name (SNI, 0x0000) */
    if (sni_len > 0U) {
        uint16_t list_len = (uint16_t)(3U + sni_len);
        uint16_t ext_len  = (uint16_t)(2U + list_len);
        if (!writer_u16(&w, KIRA_TLS_EXT_SERVER_NAME) ||
            !writer_u16(&w, ext_len) ||
            !writer_u16(&w, list_len) ||
            !writer_u8(&w, KIRA_TLS_SNI_HOST_NAME) ||
            !writer_u16(&w, (uint16_t)sni_len) ||
            !writer_bytes(&w, (const uint8_t *)cfg->sni_hostname, sni_len)) {
            return KIRA_TLS_ERR_BUFFER;
        }
    }

    /* 7b. application_layer_protocol_negotiation (ALPN, 0x0010) */
    if (alpn_count > 0U) {
        size_t alpn_list_len = 0U;
        for (size_t i = 0U; i < alpn_count; ++i) {
            if (alpns[i] == NULL) {
                return KIRA_TLS_ERR_INVAL;
            }
            size_t plen = strlen(alpns[i]);
            if (plen == 0U || plen >= KIRA_TLS_MAX_ALPN_PROTO_LEN) {
                return KIRA_TLS_ERR_INVAL;
            }
            alpn_list_len += 1U + plen;
        }
        if (alpn_list_len > 0xFFFDU) {
            return KIRA_TLS_ERR_OVERFLOW;
        }
        if (!writer_u16(&w, KIRA_TLS_EXT_ALPN) ||
            !writer_u16(&w, (uint16_t)(2U + alpn_list_len)) ||
            !writer_u16(&w, (uint16_t)alpn_list_len)) {
            return KIRA_TLS_ERR_BUFFER;
        }
        for (size_t i = 0U; i < alpn_count; ++i) {
            size_t plen = strlen(alpns[i]);
            if (!writer_u8(&w, (uint8_t)plen) ||
                !writer_bytes(&w, (const uint8_t *)alpns[i], plen)) {
                return KIRA_TLS_ERR_BUFFER;
            }
        }
    }

    /* 7c. supported_versions (0x002B) */
    {
        uint8_t ver_bytes = (uint8_t)(version_count * 2U);
        if (!writer_u16(&w, KIRA_TLS_EXT_SUPPORTED_VERSIONS) ||
            !writer_u16(&w, (uint16_t)(1U + ver_bytes)) ||
            !writer_u8(&w, ver_bytes)) {
            return KIRA_TLS_ERR_BUFFER;
        }
        for (size_t i = 0U; i < version_count; ++i) {
            if (!writer_u16(&w, versions[i])) {
                return KIRA_TLS_ERR_BUFFER;
            }
        }
    }

    /* 7d. Optional key_share (0x0033) */
    if (cfg->key_share_group != 0U) {
        uint16_t entries_len = (uint16_t)(4U + cfg->key_share_len);
        uint16_t ext_len     = (uint16_t)(2U + entries_len);
        if (!writer_u16(&w, KIRA_TLS_EXT_KEY_SHARE) ||
            !writer_u16(&w, ext_len) ||
            !writer_u16(&w, entries_len) ||
            !writer_u16(&w, cfg->key_share_group) ||
            !writer_u16(&w, cfg->key_share_len) ||
            !writer_bytes(&w, cfg->key_share_data, cfg->key_share_len)) {
            return KIRA_TLS_ERR_BUFFER;
        }
    }

    /* Back-patch extensions total length & handshake body length */
    size_t exts_len = w.pos - exts_start;
    if (exts_len > 0xFFFFU) {
        return KIRA_TLS_ERR_OVERFLOW;
    }
    patch_u16(out_buf, exts_len_off, (uint16_t)exts_len);

    size_t body_len = w.pos - body_start;
    if (body_len > 0xFFFFFFU) {
        return KIRA_TLS_ERR_OVERFLOW;
    }
    patch_u24(out_buf, 1U, (uint32_t)body_len);

    *out_len = w.pos;
    return KIRA_TLS_OK;
}

kira_tls_err_t kira_tls_client_hello_build_record(
    const kira_tls_client_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (cfg == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    if (out_cap <= KIRA_TLS_RECORD_HEADER_SIZE) {
        return KIRA_TLS_ERR_BUFFER;
    }

    size_t hs_len = 0U;
    kira_tls_err_t err = kira_tls_client_hello_build(
        cfg,
        out_buf + KIRA_TLS_RECORD_HEADER_SIZE,
        out_cap - KIRA_TLS_RECORD_HEADER_SIZE,
        &hs_len);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (hs_len > KIRA_TLS_MAX_PLAINTEXT_LEN) {
        return KIRA_TLS_ERR_RECORD_OVERFLOW;
    }

    out_buf[0] = KIRA_TLS_CONTENT_HANDSHAKE;
    patch_u16(out_buf, 1U, KIRA_TLS_VERSION_1_2);
    patch_u16(out_buf, 3U, (uint16_t)hs_len);

    *out_len = KIRA_TLS_RECORD_HEADER_SIZE + hs_len;
    return KIRA_TLS_OK;
}

/* ---- Extension Parsers (Bounds-Checked) ---- */

static kira_tls_err_t parse_ext_sni(tls_reader_t *er, kira_tls_client_hello_t *ch) {
    uint16_t list_len = 0U;
    if (!reader_u16(er, &list_len) || list_len == 0U || list_len != reader_rem(er)) {
        return KIRA_TLS_ERR_BAD_EXTENSION;
    }

    bool got_host_name = false;
    while (reader_rem(er) > 0U) {
        uint8_t name_type = 0U;
        uint16_t name_len = 0U;
        if (!reader_u8(er, &name_type) || !reader_u16(er, &name_len)) {
            return KIRA_TLS_ERR_BAD_EXTENSION;
        }
        if (name_len == 0U || reader_rem(er) < (size_t)name_len) {
            return KIRA_TLS_ERR_BAD_EXTENSION;
        }

        if (name_type == KIRA_TLS_SNI_HOST_NAME) {
            if (got_host_name || name_len > KIRA_TLS_MAX_SNI_LEN) {
                return KIRA_TLS_ERR_BAD_EXTENSION;
            }
            (void)reader_bytes(er, (uint8_t *)ch->sni_hostname, name_len);
            ch->sni_hostname[name_len] = '\0';
            if (!is_valid_sni_hostname(ch->sni_hostname, name_len)) {
                return KIRA_TLS_ERR_BAD_EXTENSION;
            }
            got_host_name = true;
            ch->has_sni   = true;
        } else {
            /* Skip unknown SNI name types safely */
            (void)reader_bytes(er, NULL, name_len);
        }
    }

    return KIRA_TLS_OK;
}

static kira_tls_err_t parse_ext_alpn(tls_reader_t *er, kira_tls_client_hello_t *ch) {
    uint16_t list_len = 0U;
    if (!reader_u16(er, &list_len) || list_len < 2U || list_len != reader_rem(er)) {
        return KIRA_TLS_ERR_BAD_EXTENSION;
    }

    size_t count = 0U;
    while (reader_rem(er) > 0U) {
        uint8_t plen = 0U;
        if (!reader_u8(er, &plen) || plen == 0U || reader_rem(er) < (size_t)plen) {
            return KIRA_TLS_ERR_BAD_EXTENSION;
        }
        if (count >= KIRA_TLS_MAX_ALPN_PROTOS) {
            return KIRA_TLS_ERR_OVERFLOW;
        }
        if ((size_t)plen >= KIRA_TLS_MAX_ALPN_PROTO_LEN) {
            return KIRA_TLS_ERR_OVERFLOW;
        }
        (void)reader_bytes(er, (uint8_t *)ch->alpn_protocols[count], plen);
        ch->alpn_protocols[count][plen] = '\0';
        count++;
    }

    ch->has_alpn   = true;
    ch->alpn_count = count;
    return KIRA_TLS_OK;
}

static kira_tls_err_t parse_ext_ch_supported_versions(tls_reader_t *er, kira_tls_client_hello_t *ch) {
    uint8_t list_len = 0U;
    if (!reader_u8(er, &list_len) || list_len < 2U || (list_len % 2U) != 0U ||
        (size_t)list_len != reader_rem(er)) {
        return KIRA_TLS_ERR_BAD_EXTENSION;
    }

    size_t count = (size_t)list_len / 2U;
    if (count > KIRA_TLS_MAX_VERSIONS) {
        return KIRA_TLS_ERR_OVERFLOW;
    }

    for (size_t i = 0U; i < count; ++i) {
        uint16_t v = 0U;
        (void)reader_u16(er, &v);
        ch->supported_versions[i] = v;
        if (v == KIRA_TLS_VERSION_1_3) {
            ch->supports_tls13 = true;
        }
    }

    ch->has_supported_versions  = true;
    ch->supported_version_count = count;
    return KIRA_TLS_OK;
}

static kira_tls_err_t parse_ext_ch_key_share(tls_reader_t *er, kira_tls_client_hello_t *ch) {
    uint16_t list_len = 0U;
    if (!reader_u16(er, &list_len) || (size_t)list_len != reader_rem(er)) {
        return KIRA_TLS_ERR_BAD_EXTENSION;
    }

    bool captured = false;
    while (reader_rem(er) > 0U) {
        uint16_t group = 0U;
        uint16_t klen  = 0U;
        if (!reader_u16(er, &group) || !reader_u16(er, &klen) ||
            klen == 0U || reader_rem(er) < (size_t)klen) {
            return KIRA_TLS_ERR_BAD_EXTENSION;
        }
        if (!captured) {
            if (klen > KIRA_TLS_MAX_KEY_SHARE_LEN) {
                return KIRA_TLS_ERR_OVERFLOW;
            }
            ch->has_key_share   = true;
            ch->key_share_group = group;
            ch->key_share_len   = klen;
            (void)reader_bytes(er, ch->key_share_data, klen);
            captured = true;
        } else {
            (void)reader_bytes(er, NULL, klen);
        }
    }

    return KIRA_TLS_OK;
}

/* ---- ClientHello Parser ---- */

kira_tls_err_t kira_tls_client_hello_parse(
    const uint8_t *hs_buf,
    size_t hs_len,
    kira_tls_client_hello_t *out_ch)
{
    if (hs_buf == NULL || out_ch == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    memset(out_ch, 0, sizeof(*out_ch));

    kira_tls_handshake_hdr_t hdr;
    kira_tls_err_t err = kira_tls_handshake_decode_header(hs_buf, hs_len, &hdr);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (hdr.msg_type != KIRA_TLS_HS_CLIENT_HELLO) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }
    if (hdr.total_size != hs_len) {
        return KIRA_TLS_ERR_FORMAT;
    }

    tls_reader_t r = { hdr.body, hdr.length, 0U };

    /* legacy_version */
    if (!reader_u16(&r, &out_ch->legacy_version)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if (out_ch->legacy_version != KIRA_TLS_VERSION_1_2) {
        return KIRA_TLS_ERR_UNSUPPORTED_VERSION;
    }

    /* random */
    if (!reader_bytes(&r, out_ch->random, KIRA_TLS_RANDOM_LEN)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }

    /* legacy_session_id */
    if (!reader_u8(&r, &out_ch->legacy_session_id_len)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if (out_ch->legacy_session_id_len > KIRA_TLS_MAX_SESSION_ID_LEN) {
        return KIRA_TLS_ERR_FORMAT;
    }
    if (!reader_bytes(&r, out_ch->legacy_session_id, out_ch->legacy_session_id_len)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }

    /* cipher_suites */
    uint16_t cs_bytes = 0U;
    if (!reader_u16(&r, &cs_bytes)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if (cs_bytes < 2U || (cs_bytes % 2U) != 0U) {
        return KIRA_TLS_ERR_FORMAT;
    }
    if (reader_rem(&r) < (size_t)cs_bytes) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    size_t cs_count = (size_t)cs_bytes / 2U;
    if (cs_count > KIRA_TLS_MAX_CIPHER_SUITES) {
        return KIRA_TLS_ERR_OVERFLOW;
    }
    for (size_t i = 0U; i < cs_count; ++i) {
        (void)reader_u16(&r, &out_ch->cipher_suites[i]);
    }
    out_ch->cipher_suite_count = cs_count;

    /* legacy_compression_methods: RFC 8446 Section 4.1.2 mandates { 1, 0 } */
    uint8_t comp_len = 0U;
    uint8_t comp_val = 0U;
    if (!reader_u8(&r, &comp_len)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if (comp_len != 1U || !reader_u8(&r, &comp_val) || comp_val != 0x00U) {
        return KIRA_TLS_ERR_FORMAT;
    }

    /* extensions (required in TLS 1.3; check bounds if present) */
    if (reader_rem(&r) == 0U) {
        return KIRA_TLS_OK;
    }

    uint16_t exts_len = 0U;
    if (!reader_u16(&r, &exts_len)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if ((size_t)exts_len != reader_rem(&r)) {
        return KIRA_TLS_ERR_FORMAT;
    }

    tls_reader_t exts_r;
    (void)reader_slice(&r, exts_len, &exts_r);

    while (reader_rem(&exts_r) > 0U) {
        uint16_t ext_type = 0U;
        uint16_t ext_len  = 0U;
        if (!reader_u16(&exts_r, &ext_type) || !reader_u16(&exts_r, &ext_len)) {
            return KIRA_TLS_ERR_TRUNCATED;
        }
        tls_reader_t ext_data;
        if (!reader_slice(&exts_r, ext_len, &ext_data)) {
            return KIRA_TLS_ERR_TRUNCATED;
        }

        if (ext_already_seen(out_ch->extensions, out_ch->extension_count, ext_type)) {
            return KIRA_TLS_ERR_DUPLICATE_EXT;
        }
        if (out_ch->extension_count >= KIRA_TLS_MAX_EXTENSIONS) {
            return KIRA_TLS_ERR_OVERFLOW;
        }
        out_ch->extensions[out_ch->extension_count].type   = ext_type;
        out_ch->extensions[out_ch->extension_count].length = ext_len;
        out_ch->extension_count++;

        switch (ext_type) {
            case KIRA_TLS_EXT_SERVER_NAME:
                err = parse_ext_sni(&ext_data, out_ch);
                if (err != KIRA_TLS_OK) {
                    return err;
                }
                break;
            case KIRA_TLS_EXT_ALPN:
                err = parse_ext_alpn(&ext_data, out_ch);
                if (err != KIRA_TLS_OK) {
                    return err;
                }
                break;
            case KIRA_TLS_EXT_SUPPORTED_VERSIONS:
                err = parse_ext_ch_supported_versions(&ext_data, out_ch);
                if (err != KIRA_TLS_OK) {
                    return err;
                }
                break;
            case KIRA_TLS_EXT_KEY_SHARE:
                err = parse_ext_ch_key_share(&ext_data, out_ch);
                if (err != KIRA_TLS_OK) {
                    return err;
                }
                break;
            default:
                /* Unknown extensions are bounds-checked and ignored */
                break;
        }
    }

    return KIRA_TLS_OK;
}

kira_tls_err_t kira_tls_client_hello_parse_record(
    const uint8_t *record_buf,
    size_t record_len,
    kira_tls_client_hello_t *out_ch,
    size_t *out_consumed)
{
    kira_tls_record_t rec;
    kira_tls_err_t err = kira_tls_record_decode(record_buf, record_len, &rec);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (rec.content_type != KIRA_TLS_CONTENT_HANDSHAKE) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }

    err = kira_tls_client_hello_parse(rec.payload, rec.length, out_ch);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (out_consumed != NULL) {
        *out_consumed = rec.record_size;
    }
    return KIRA_TLS_OK;
}

/* ---- ServerHello Builder & Parser (RFC 8446 Section 4.1.3) ---- */

void kira_tls_server_hello_cfg_init(kira_tls_server_hello_cfg_t *cfg, uint16_t cipher_suite) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->cipher_suite     = (cipher_suite != 0U) ? cipher_suite : KIRA_TLS_AES_256_GCM_SHA384;
    cfg->selected_version = KIRA_TLS_VERSION_1_3;
}

kira_tls_err_t kira_tls_server_hello_build(
    const kira_tls_server_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (cfg == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    if (cfg->legacy_session_id_len > KIRA_TLS_MAX_SESSION_ID_LEN) {
        return KIRA_TLS_ERR_INVAL;
    }
    if (cfg->cipher_suite == 0U) {
        return KIRA_TLS_ERR_INVAL;
    }

    uint16_t sel_ver = (cfg->selected_version != 0U) ? cfg->selected_version : KIRA_TLS_VERSION_1_3;

    if (cfg->key_share_group != 0U && !cfg->is_hello_retry_request) {
        if (cfg->key_share_data == NULL ||
            cfg->key_share_len == 0U ||
            cfg->key_share_len > KIRA_TLS_MAX_KEY_SHARE_LEN) {
            return KIRA_TLS_ERR_INVAL;
        }
    }

    tls_writer_t w = { out_buf, out_cap, 0U };

    /* 1. Handshake header */
    if (!writer_u8(&w, KIRA_TLS_HS_SERVER_HELLO) || !writer_u24(&w, 0U)) {
        return KIRA_TLS_ERR_BUFFER;
    }
    size_t body_start = w.pos;

    /* 2. legacy_version = 0x0303 */
    if (!writer_u16(&w, KIRA_TLS_VERSION_1_2)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 3. random (32 bytes, or HRR magic random) */
    uint8_t random_buf[KIRA_TLS_RANDOM_LEN];
    if (cfg->is_hello_retry_request) {
        memcpy(random_buf, KIRA_TLS_HRR_RANDOM, KIRA_TLS_RANDOM_LEN);
    } else if (cfg->has_random) {
        memcpy(random_buf, cfg->random, KIRA_TLS_RANDOM_LEN);
    } else {
        fill_default_random(random_buf, 0x53U);
    }
    if (!writer_bytes(&w, random_buf, KIRA_TLS_RANDOM_LEN)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 4. legacy_session_id_echo */
    if (!writer_u8(&w, cfg->legacy_session_id_len) ||
        !writer_bytes(&w, cfg->legacy_session_id_echo, cfg->legacy_session_id_len)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 5. cipher_suite & legacy_compression_method (0x00) */
    if (!writer_u16(&w, cfg->cipher_suite) || !writer_u8(&w, 0x00U)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 6. Extensions block */
    size_t exts_len_off = w.pos;
    if (!writer_u16(&w, 0U)) {
        return KIRA_TLS_ERR_BUFFER;
    }
    size_t exts_start = w.pos;

    /* 6a. supported_versions (0x002B): 2-byte selected_version */
    if (!writer_u16(&w, KIRA_TLS_EXT_SUPPORTED_VERSIONS) ||
        !writer_u16(&w, 2U) ||
        !writer_u16(&w, sel_ver)) {
        return KIRA_TLS_ERR_BUFFER;
    }

    /* 6b. Optional key_share (0x0033) */
    if (cfg->key_share_group != 0U) {
        if (cfg->is_hello_retry_request) {
            if (!writer_u16(&w, KIRA_TLS_EXT_KEY_SHARE) ||
                !writer_u16(&w, 2U) ||
                !writer_u16(&w, cfg->key_share_group)) {
                return KIRA_TLS_ERR_BUFFER;
            }
        } else {
            uint16_t ext_len = (uint16_t)(4U + cfg->key_share_len);
            if (!writer_u16(&w, KIRA_TLS_EXT_KEY_SHARE) ||
                !writer_u16(&w, ext_len) ||
                !writer_u16(&w, cfg->key_share_group) ||
                !writer_u16(&w, cfg->key_share_len) ||
                !writer_bytes(&w, cfg->key_share_data, cfg->key_share_len)) {
                return KIRA_TLS_ERR_BUFFER;
            }
        }
    }

    size_t exts_len = w.pos - exts_start;
    if (exts_len > 0xFFFFU) {
        return KIRA_TLS_ERR_OVERFLOW;
    }
    patch_u16(out_buf, exts_len_off, (uint16_t)exts_len);

    size_t body_len = w.pos - body_start;
    if (body_len > 0xFFFFFFU) {
        return KIRA_TLS_ERR_OVERFLOW;
    }
    patch_u24(out_buf, 1U, (uint32_t)body_len);

    *out_len = w.pos;
    return KIRA_TLS_OK;
}

kira_tls_err_t kira_tls_server_hello_build_record(
    const kira_tls_server_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (cfg == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    if (out_cap <= KIRA_TLS_RECORD_HEADER_SIZE) {
        return KIRA_TLS_ERR_BUFFER;
    }

    size_t hs_len = 0U;
    kira_tls_err_t err = kira_tls_server_hello_build(
        cfg,
        out_buf + KIRA_TLS_RECORD_HEADER_SIZE,
        out_cap - KIRA_TLS_RECORD_HEADER_SIZE,
        &hs_len);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (hs_len > KIRA_TLS_MAX_PLAINTEXT_LEN) {
        return KIRA_TLS_ERR_RECORD_OVERFLOW;
    }

    out_buf[0] = KIRA_TLS_CONTENT_HANDSHAKE;
    patch_u16(out_buf, 1U, KIRA_TLS_VERSION_1_2);
    patch_u16(out_buf, 3U, (uint16_t)hs_len);

    *out_len = KIRA_TLS_RECORD_HEADER_SIZE + hs_len;
    return KIRA_TLS_OK;
}

kira_tls_err_t kira_tls_server_hello_parse(
    const uint8_t *hs_buf,
    size_t hs_len,
    kira_tls_server_hello_t *out_sh)
{
    if (hs_buf == NULL || out_sh == NULL) {
        return KIRA_TLS_ERR_INVAL;
    }
    memset(out_sh, 0, sizeof(*out_sh));

    kira_tls_handshake_hdr_t hdr;
    kira_tls_err_t err = kira_tls_handshake_decode_header(hs_buf, hs_len, &hdr);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (hdr.msg_type != KIRA_TLS_HS_SERVER_HELLO) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }
    if (hdr.total_size != hs_len) {
        return KIRA_TLS_ERR_FORMAT;
    }

    tls_reader_t r = { hdr.body, hdr.length, 0U };

    /* legacy_version */
    if (!reader_u16(&r, &out_sh->legacy_version)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if (out_sh->legacy_version != KIRA_TLS_VERSION_1_2) {
        return KIRA_TLS_ERR_UNSUPPORTED_VERSION;
    }

    /* random + HelloRetryRequest detection */
    if (!reader_bytes(&r, out_sh->random, KIRA_TLS_RANDOM_LEN)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    out_sh->is_hello_retry_request =
        (memcmp(out_sh->random, KIRA_TLS_HRR_RANDOM, KIRA_TLS_RANDOM_LEN) == 0);

    /* legacy_session_id_echo */
    if (!reader_u8(&r, &out_sh->legacy_session_id_len)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if (out_sh->legacy_session_id_len > KIRA_TLS_MAX_SESSION_ID_LEN) {
        return KIRA_TLS_ERR_FORMAT;
    }
    if (!reader_bytes(&r, out_sh->legacy_session_id_echo, out_sh->legacy_session_id_len)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }

    /* cipher_suite & legacy_compression_method */
    if (!reader_u16(&r, &out_sh->cipher_suite) ||
        !reader_u8(&r, &out_sh->legacy_compression_method)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if (out_sh->legacy_compression_method != 0x00U) {
        return KIRA_TLS_ERR_FORMAT;
    }

    /* extensions */
    if (reader_rem(&r) == 0U) {
        return KIRA_TLS_OK;
    }

    uint16_t exts_len = 0U;
    if (!reader_u16(&r, &exts_len)) {
        return KIRA_TLS_ERR_TRUNCATED;
    }
    if ((size_t)exts_len != reader_rem(&r)) {
        return KIRA_TLS_ERR_FORMAT;
    }

    tls_reader_t exts_r;
    (void)reader_slice(&r, exts_len, &exts_r);

    while (reader_rem(&exts_r) > 0U) {
        uint16_t ext_type = 0U;
        uint16_t ext_len  = 0U;
        if (!reader_u16(&exts_r, &ext_type) || !reader_u16(&exts_r, &ext_len)) {
            return KIRA_TLS_ERR_TRUNCATED;
        }
        tls_reader_t ext_data;
        if (!reader_slice(&exts_r, ext_len, &ext_data)) {
            return KIRA_TLS_ERR_TRUNCATED;
        }

        if (ext_already_seen(out_sh->extensions, out_sh->extension_count, ext_type)) {
            return KIRA_TLS_ERR_DUPLICATE_EXT;
        }
        if (out_sh->extension_count >= KIRA_TLS_MAX_EXTENSIONS) {
            return KIRA_TLS_ERR_OVERFLOW;
        }
        out_sh->extensions[out_sh->extension_count].type   = ext_type;
        out_sh->extensions[out_sh->extension_count].length = ext_len;
        out_sh->extension_count++;

        switch (ext_type) {
            case KIRA_TLS_EXT_SUPPORTED_VERSIONS:
                if (ext_len != 2U) {
                    return KIRA_TLS_ERR_BAD_EXTENSION;
                }
                (void)reader_u16(&ext_data, &out_sh->selected_version);
                out_sh->has_supported_versions = true;
                out_sh->is_tls13               = (out_sh->selected_version == KIRA_TLS_VERSION_1_3);
                break;

            case KIRA_TLS_EXT_KEY_SHARE:
                if (out_sh->is_hello_retry_request) {
                    if (ext_len != 2U) {
                        return KIRA_TLS_ERR_BAD_EXTENSION;
                    }
                    (void)reader_u16(&ext_data, &out_sh->key_share_group);
                    out_sh->has_key_share = true;
                    out_sh->key_share_len = 0U;
                } else {
                    uint16_t group = 0U;
                    uint16_t klen  = 0U;
                    if (!reader_u16(&ext_data, &group) || !reader_u16(&ext_data, &klen) ||
                        klen == 0U || (size_t)klen != reader_rem(&ext_data)) {
                        return KIRA_TLS_ERR_BAD_EXTENSION;
                    }
                    if (klen > KIRA_TLS_MAX_KEY_SHARE_LEN) {
                        return KIRA_TLS_ERR_OVERFLOW;
                    }
                    out_sh->has_key_share   = true;
                    out_sh->key_share_group = group;
                    out_sh->key_share_len   = klen;
                    (void)reader_bytes(&ext_data, out_sh->key_share_data, klen);
                }
                break;

            default:
                /* Unknown extensions are bounds-checked and ignored */
                break;
        }
    }

    return KIRA_TLS_OK;
}

kira_tls_err_t kira_tls_server_hello_parse_record(
    const uint8_t *record_buf,
    size_t record_len,
    kira_tls_server_hello_t *out_sh,
    size_t *out_consumed)
{
    kira_tls_record_t rec;
    kira_tls_err_t err = kira_tls_record_decode(record_buf, record_len, &rec);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (rec.content_type != KIRA_TLS_CONTENT_HANDSHAKE) {
        return KIRA_TLS_ERR_INVALID_TYPE;
    }

    err = kira_tls_server_hello_parse(rec.payload, rec.length, out_sh);
    if (err != KIRA_TLS_OK) {
        return err;
    }
    if (out_consumed != NULL) {
        *out_consumed = rec.record_size;
    }
    return KIRA_TLS_OK;
}

/* ---- Diagnostic Helpers ---- */

const char *kira_tls_strerror(kira_tls_err_t err) {
    switch (err) {
        case KIRA_TLS_OK:                      return "ok";
        case KIRA_TLS_ERR_INVAL:               return "invalid argument";
        case KIRA_TLS_ERR_BUFFER:              return "output buffer too small";
        case KIRA_TLS_ERR_TRUNCATED:           return "truncated tls message";
        case KIRA_TLS_ERR_FORMAT:              return "malformed tls wire format";
        case KIRA_TLS_ERR_RECORD_OVERFLOW:     return "tls record length overflow";
        case KIRA_TLS_ERR_INVALID_TYPE:        return "invalid tls content or handshake type";
        case KIRA_TLS_ERR_UNSUPPORTED_VERSION: return "unsupported tls version";
        case KIRA_TLS_ERR_DUPLICATE_EXT:       return "duplicate tls extension";
        case KIRA_TLS_ERR_BAD_EXTENSION:       return "malformed tls extension";
        case KIRA_TLS_ERR_OVERFLOW:            return "structural capacity overflow";
        default:                               return "unknown tls error";
    }
}

const char *kira_tls_content_type_name(uint8_t content_type) {
    switch (content_type) {
        case KIRA_TLS_CONTENT_CHANGE_CIPHER_SPEC: return "change_cipher_spec";
        case KIRA_TLS_CONTENT_ALERT:              return "alert";
        case KIRA_TLS_CONTENT_HANDSHAKE:          return "handshake";
        case KIRA_TLS_CONTENT_APPLICATION_DATA:   return "application_data";
        default:                                  return "unknown";
    }
}

const char *kira_tls_cipher_suite_name(uint16_t cipher_suite) {
    switch (cipher_suite) {
        case KIRA_TLS_AES_128_GCM_SHA256:       return "TLS_AES_128_GCM_SHA256";
        case KIRA_TLS_AES_256_GCM_SHA384:       return "TLS_AES_256_GCM_SHA384";
        case KIRA_TLS_CHACHA20_POLY1305_SHA256: return "TLS_CHACHA20_POLY1305_SHA256";
        case KIRA_TLS_AES_128_CCM_SHA256:       return "TLS_AES_128_CCM_SHA256";
        case KIRA_TLS_AES_128_CCM_8_SHA256:     return "TLS_AES_128_CCM_8_SHA256";
        default:                                return "UNKNOWN_CIPHER_SUITE";
    }
}

const char *kira_tls_version_name(uint16_t version) {
    switch (version) {
        case KIRA_TLS_VERSION_1_0: return "TLS 1.0";
        case KIRA_TLS_VERSION_1_1: return "TLS 1.1";
        case KIRA_TLS_VERSION_1_2: return "TLS 1.2";
        case KIRA_TLS_VERSION_1_3: return "TLS 1.3";
        default:                   return "UNKNOWN";
    }
}

const char *kira_tls_alert_name(uint8_t description) {
    switch (description) {
        case KIRA_TLS_ALERT_CLOSE_NOTIFY:            return "close_notify";
        case KIRA_TLS_ALERT_UNEXPECTED_MESSAGE:      return "unexpected_message";
        case KIRA_TLS_ALERT_BAD_RECORD_MAC:          return "bad_record_mac";
        case KIRA_TLS_ALERT_RECORD_OVERFLOW:         return "record_overflow";
        case KIRA_TLS_ALERT_HANDSHAKE_FAILURE:       return "handshake_failure";
        case KIRA_TLS_ALERT_BAD_CERTIFICATE:         return "bad_certificate";
        case KIRA_TLS_ALERT_ILLEGAL_PARAMETER:       return "illegal_parameter";
        case KIRA_TLS_ALERT_DECODE_ERROR:            return "decode_error";
        case KIRA_TLS_ALERT_DECRYPT_ERROR:           return "decrypt_error";
        case KIRA_TLS_ALERT_PROTOCOL_VERSION:        return "protocol_version";
        case KIRA_TLS_ALERT_INTERNAL_ERROR:          return "internal_error";
        case KIRA_TLS_ALERT_MISSING_EXTENSION:       return "missing_extension";
        case KIRA_TLS_ALERT_UNSUPPORTED_EXTENSION:   return "unsupported_extension";
        case KIRA_TLS_ALERT_UNRECOGNIZED_NAME:       return "unrecognized_name";
        case KIRA_TLS_ALERT_NO_APPLICATION_PROTOCOL: return "no_application_protocol";
        default:                                     return "unknown_alert";
    }
}
