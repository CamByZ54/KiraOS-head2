#include "kira_ssh.h"

#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Internal Utilities
 * ========================================================================= */

static bool is_hspace(char c) {
    return (c == ' ' || c == '\t');
}

static bool ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8)  & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

/* =========================================================================
 * Embedded SHA-256 (FIPS 180-4)
 * ========================================================================= */

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];

    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = read_be32(block + (i * 4U));
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3);
        uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void kira_ssh_sha256(const uint8_t *data, size_t len,
                     uint8_t out_digest[KIRA_SSH_SHA256_DIGEST_SIZE]) {
    if (out_digest == NULL) {
        return;
    }

    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    size_t offset = 0U;
    if (data != NULL) {
        while (len - offset >= 64U) {
            sha256_transform(state, data + offset);
            offset += 64U;
        }
    } else {
        len = 0U;
    }

    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - offset;
    if (rem > 0U) {
        memcpy(tail, data + offset, rem);
    }
    tail[rem] = 0x80U;

    size_t total_tail = (rem < 56U) ? 64U : 128U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        tail[total_tail - 1U - i] = (uint8_t)((bit_len >> (i * 8U)) & 0xFFU);
    }

    sha256_transform(state, tail);
    if (total_tail == 128U) {
        sha256_transform(state, tail + 64U);
    }

    for (size_t i = 0U; i < 8U; ++i) {
        write_be32(out_digest + (i * 4U), state[i]);
    }
}

/* =========================================================================
 * Embedded Base64 (RFC 4648)
 * ========================================================================= */

static const char B64_ENC_TABLE[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_char_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c - 'A');
    }
    if (c >= 'a' && c <= 'z') {
        return (int)(c - 'a') + 26;
    }
    if (c >= '0' && c <= '9') {
        return (int)(c - '0') + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

kira_ssh_err_t kira_ssh_base64_encode(const uint8_t *in, size_t in_len,
                                      char *out, size_t out_size,
                                      bool pad, size_t *out_len) {
    if (out == NULL || (in_len > 0U && in == NULL)) {
        return KIRA_SSH_ERR_INVAL;
    }

    size_t full_groups = in_len / 3U;
    size_t rem = in_len % 3U;
    size_t needed = full_groups * 4U;
    if (rem > 0U) {
        needed += pad ? 4U : (rem + 1U);
    }

    if (out_size < needed + 1U) {
        return KIRA_SSH_ERR_BUFFER;
    }

    size_t j = 0U;
    for (size_t i = 0U; i < full_groups * 3U; i += 3U) {
        uint32_t triple = ((uint32_t)in[i] << 16) |
                          ((uint32_t)in[i + 1U] << 8) |
                          ((uint32_t)in[i + 2U]);
        out[j++] = B64_ENC_TABLE[(triple >> 18) & 0x3FU];
        out[j++] = B64_ENC_TABLE[(triple >> 12) & 0x3FU];
        out[j++] = B64_ENC_TABLE[(triple >> 6)  & 0x3FU];
        out[j++] = B64_ENC_TABLE[triple & 0x3FU];
    }

    if (rem == 1U) {
        uint32_t v = (uint32_t)in[full_groups * 3U];
        out[j++] = B64_ENC_TABLE[(v >> 2) & 0x3FU];
        out[j++] = B64_ENC_TABLE[(v << 4) & 0x3FU];
        if (pad) {
            out[j++] = '=';
            out[j++] = '=';
        }
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)in[full_groups * 3U] << 8) |
                     ((uint32_t)in[full_groups * 3U + 1U]);
        out[j++] = B64_ENC_TABLE[(v >> 10) & 0x3FU];
        out[j++] = B64_ENC_TABLE[(v >> 4)  & 0x3FU];
        out[j++] = B64_ENC_TABLE[(v << 2)  & 0x3FU];
        if (pad) {
            out[j++] = '=';
        }
    }

    out[j] = '\0';
    if (out_len != NULL) {
        *out_len = j;
    }
    return KIRA_SSH_OK;
}

kira_ssh_err_t kira_ssh_base64_decode(const char *in, size_t in_len,
                                      uint8_t *out, size_t out_size,
                                      size_t *out_len) {
    if (out_len == NULL || (in_len > 0U && in == NULL) || (out_size > 0U && out == NULL)) {
        return KIRA_SSH_ERR_INVAL;
    }

    if (in_len == 0U) {
        *out_len = 0U;
        return KIRA_SSH_OK;
    }

    size_t pad_chars = 0U;
    if (in[in_len - 1U] == '=') {
        if ((in_len % 4U) != 0U) {
            return KIRA_SSH_ERR_BASE64;
        }
        pad_chars = 1U;
        if (in_len >= 2U && in[in_len - 2U] == '=') {
            pad_chars = 2U;
        }
    }

    size_t eff_len = in_len - pad_chars;
    size_t rem = eff_len % 4U;
    if (rem == 1U) {
        return KIRA_SSH_ERR_BASE64;
    }
    if (pad_chars > 0U && ((eff_len + pad_chars) % 4U) != 0U) {
        return KIRA_SSH_ERR_BASE64;
    }

    size_t decoded_len = (eff_len / 4U) * 3U + (rem == 0U ? 0U : (rem - 1U));
    if (decoded_len > out_size) {
        return KIRA_SSH_ERR_BUFFER;
    }

    size_t j = 0U;
    size_t full_quads = eff_len / 4U;
    for (size_t i = 0U; i < full_quads * 4U; i += 4U) {
        int v0 = b64_char_val((unsigned char)in[i]);
        int v1 = b64_char_val((unsigned char)in[i + 1U]);
        int v2 = b64_char_val((unsigned char)in[i + 2U]);
        int v3 = b64_char_val((unsigned char)in[i + 3U]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            return KIRA_SSH_ERR_BASE64;
        }
        uint32_t triple = ((uint32_t)v0 << 18) |
                          ((uint32_t)v1 << 12) |
                          ((uint32_t)v2 << 6)  |
                          ((uint32_t)v3);
        out[j++] = (uint8_t)((triple >> 16) & 0xFFU);
        out[j++] = (uint8_t)((triple >> 8)  & 0xFFU);
        out[j++] = (uint8_t)(triple & 0xFFU);
    }

    size_t tail_idx = full_quads * 4U;
    if (rem == 2U) {
        int v0 = b64_char_val((unsigned char)in[tail_idx]);
        int v1 = b64_char_val((unsigned char)in[tail_idx + 1U]);
        if (v0 < 0 || v1 < 0) {
            return KIRA_SSH_ERR_BASE64;
        }
        /* Reject non-canonical trailing bits */
        if ((v1 & 0x0F) != 0) {
            return KIRA_SSH_ERR_BASE64;
        }
        out[j++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
    } else if (rem == 3U) {
        int v0 = b64_char_val((unsigned char)in[tail_idx]);
        int v1 = b64_char_val((unsigned char)in[tail_idx + 1U]);
        int v2 = b64_char_val((unsigned char)in[tail_idx + 2U]);
        if (v0 < 0 || v1 < 0 || v2 < 0) {
            return KIRA_SSH_ERR_BASE64;
        }
        /* Reject non-canonical trailing bits */
        if ((v2 & 0x03) != 0) {
            return KIRA_SSH_ERR_BASE64;
        }
        uint32_t val = ((uint32_t)v0 << 12) | ((uint32_t)v1 << 6) | (uint32_t)v2;
        out[j++] = (uint8_t)((val >> 10) & 0xFFU);
        out[j++] = (uint8_t)((val >> 2)  & 0xFFU);
    }

    *out_len = j;
    return KIRA_SSH_OK;
}

/* =========================================================================
 * Diagnostics & Fingerprint
 * ========================================================================= */

const char *kira_ssh_key_type_name(kira_ssh_key_type_t type) {
    switch (type) {
        case KIRA_SSH_KEY_ED25519:    return "ssh-ed25519";
        case KIRA_SSH_KEY_ECDSA_P256: return "ecdsa-sha2-nistp256";
        case KIRA_SSH_KEY_RSA:        return "ssh-rsa";
        default:                      return "unknown";
    }
}

const char *kira_ssh_err_str(kira_ssh_err_t err) {
    switch (err) {
        case KIRA_SSH_OK:              return "ok";
        case KIRA_SSH_ERR_INVAL:       return "invalid argument";
        case KIRA_SSH_ERR_FORMAT:      return "malformed authorized_keys line";
        case KIRA_SSH_ERR_UNSUPPORTED: return "unsupported key type";
        case KIRA_SSH_ERR_BASE64:      return "invalid base64 encoding";
        case KIRA_SSH_ERR_BLOB:        return "invalid SSH key wire blob";
        case KIRA_SSH_ERR_BUFFER:      return "output buffer too small";
        case KIRA_SSH_ERR_OVERFLOW:    return "keystore capacity exceeded";
        case KIRA_SSH_ERR_DUPLICATE:   return "duplicate key in keystore";
        case KIRA_SSH_ERR_EMPTY:       return "blank or comment line";
        case KIRA_SSH_ERR_IO:          return "file I/O error";
        default:                       return "unknown error";
    }
}

kira_ssh_err_t kira_ssh_compute_fingerprint(const uint8_t *blob, size_t blob_len,
                                            char *out_fp, size_t out_fp_size) {
    if (blob == NULL || blob_len == 0U || out_fp == NULL) {
        return KIRA_SSH_ERR_INVAL;
    }
    if (out_fp_size < KIRA_SSH_FINGERPRINT_LEN + 1U) {
        return KIRA_SSH_ERR_BUFFER;
    }

    uint8_t digest[KIRA_SSH_SHA256_DIGEST_SIZE];
    kira_ssh_sha256(blob, blob_len, digest);

    memcpy(out_fp, "SHA256:", 7U);
    size_t b64_len = 0U;
    kira_ssh_err_t rc = kira_ssh_base64_encode(digest, sizeof(digest),
                                               out_fp + 7U, out_fp_size - 7U,
                                               false, &b64_len);
    if (rc != KIRA_SSH_OK) {
        return rc;
    }
    return KIRA_SSH_OK;
}

/* =========================================================================
 * SSH Wire Format Parsing & Key Validation
 * ========================================================================= */

static kira_ssh_key_type_t parse_key_type_token(const char *tok, size_t len) {
    if (len == 11U && memcmp(tok, "ssh-ed25519", 11U) == 0) {
        return KIRA_SSH_KEY_ED25519;
    }
    if (len == 19U && memcmp(tok, "ecdsa-sha2-nistp256", 19U) == 0) {
        return KIRA_SSH_KEY_ECDSA_P256;
    }
    if (len == 7U && memcmp(tok, "ssh-rsa", 7U) == 0) {
        return KIRA_SSH_KEY_RSA;
    }
    return KIRA_SSH_KEY_UNKNOWN;
}

static bool read_ssh_string(const uint8_t *blob, size_t blob_len, size_t *pos,
                            const uint8_t **out_ptr, size_t *out_len) {
    if (*pos + 4U > blob_len) {
        return false;
    }
    uint32_t flen = read_be32(blob + *pos);
    *pos += 4U;
    if ((size_t)flen > blob_len - *pos) {
        return false;
    }
    *out_ptr = blob + *pos;
    *out_len = (size_t)flen;
    *pos += (size_t)flen;
    return true;
}

static bool validate_positive_mpint(const uint8_t *data, size_t len, uint32_t *out_bits) {
    if (len == 0U) {
        return false;
    }
    /* Must be positive (MSB sign bit 0) */
    if ((data[0] & 0x80U) != 0U) {
        return false;
    }
    /* RFC 4251 canonical encoding: leading 0x00 only allowed if next byte has MSB set */
    size_t start = 0U;
    if (data[0] == 0x00U) {
        if (len < 2U || (data[1] & 0x80U) == 0U) {
            return false;
        }
        start = 1U;
    }

    uint8_t top = data[start];
    uint32_t top_bits = 0U;
    while (top != 0U) {
        top >>= 1;
        top_bits++;
    }
    size_t rem_bytes = len - start - 1U;
    *out_bits = (uint32_t)(rem_bytes * 8U) + top_bits;
    return true;
}

static kira_ssh_err_t validate_and_extract_blob(kira_ssh_key_t *key) {
    size_t pos = 0U;
    const uint8_t *type_str = NULL;
    size_t type_len = 0U;

    if (!read_ssh_string(key->blob, key->blob_len, &pos, &type_str, &type_len)) {
        return KIRA_SSH_ERR_BLOB;
    }

    const char *expected_name = kira_ssh_key_type_name(key->type);
    size_t expected_len = strlen(expected_name);
    if (type_len != expected_len || memcmp(type_str, expected_name, expected_len) != 0) {
        return KIRA_SSH_ERR_BLOB;
    }

    if (key->type == KIRA_SSH_KEY_ED25519) {
        const uint8_t *pk = NULL;
        size_t pk_len = 0U;
        if (!read_ssh_string(key->blob, key->blob_len, &pos, &pk, &pk_len)) {
            return KIRA_SSH_ERR_BLOB;
        }
        if (pk_len != KIRA_SSH_ED25519_PUBKEY_LEN || pos != key->blob_len) {
            return KIRA_SSH_ERR_BLOB;
        }
        memcpy(key->material.ed25519.pubkey, pk, KIRA_SSH_ED25519_PUBKEY_LEN);
        key->bits = 256U;
        return KIRA_SSH_OK;
    }

    if (key->type == KIRA_SSH_KEY_ECDSA_P256) {
        const uint8_t *curve = NULL;
        size_t curve_len = 0U;
        const uint8_t *q = NULL;
        size_t q_len = 0U;
        if (!read_ssh_string(key->blob, key->blob_len, &pos, &curve, &curve_len)) {
            return KIRA_SSH_ERR_BLOB;
        }
        if (curve_len != 8U || memcmp(curve, "nistp256", 8U) != 0) {
            return KIRA_SSH_ERR_BLOB;
        }
        if (!read_ssh_string(key->blob, key->blob_len, &pos, &q, &q_len)) {
            return KIRA_SSH_ERR_BLOB;
        }
        /* Uncompressed SEC1 point on P-256: 0x04 || X (32) || Y (32) */
        if (q_len != KIRA_SSH_ECDSA_P256_POINT_LEN || q[0] != 0x04U || pos != key->blob_len) {
            return KIRA_SSH_ERR_BLOB;
        }
        memcpy(key->material.ecdsa_p256.point, q, KIRA_SSH_ECDSA_P256_POINT_LEN);
        key->bits = 256U;
        return KIRA_SSH_OK;
    }

    if (key->type == KIRA_SSH_KEY_RSA) {
        const uint8_t *e_ptr = NULL;
        size_t e_len = 0U;
        const uint8_t *n_ptr = NULL;
        size_t n_len = 0U;
        uint32_t e_bits = 0U;
        uint32_t n_bits = 0U;

        if (!read_ssh_string(key->blob, key->blob_len, &pos, &e_ptr, &e_len)) {
            return KIRA_SSH_ERR_BLOB;
        }
        if (!read_ssh_string(key->blob, key->blob_len, &pos, &n_ptr, &n_len)) {
            return KIRA_SSH_ERR_BLOB;
        }
        if (pos != key->blob_len) {
            return KIRA_SSH_ERR_BLOB;
        }
        if (!validate_positive_mpint(e_ptr, e_len, &e_bits) ||
            !validate_positive_mpint(n_ptr, n_len, &n_bits)) {
            return KIRA_SSH_ERR_BLOB;
        }
        /* RSA exponent must be >= 3 and odd; modulus within safe bounds */
        if (e_bits < 2U || (e_ptr[e_len - 1U] & 1U) == 0U) {
            return KIRA_SSH_ERR_BLOB;
        }
        if (n_bits < KIRA_SSH_RSA_MIN_BITS || n_bits > KIRA_SSH_RSA_MAX_BITS) {
            return KIRA_SSH_ERR_BLOB;
        }

        key->material.rsa.e_offset = (size_t)(e_ptr - key->blob);
        key->material.rsa.e_len    = e_len;
        key->material.rsa.n_offset = (size_t)(n_ptr - key->blob);
        key->material.rsa.n_len    = n_len;
        key->bits = n_bits;
        return KIRA_SSH_OK;
    }

    return KIRA_SSH_ERR_UNSUPPORTED;
}

/* =========================================================================
 * Line Tokenizer & authorized_keys Parser
 * ========================================================================= */

/* Advances over a single field, respecting double quotes with \" escapes */
static bool scan_option_or_token(const char *s, size_t len, size_t *pos,
                                 const char **tok_start, size_t *tok_len) {
    size_t i = *pos;
    while (i < len && is_hspace(s[i])) {
        i++;
    }
    if (i >= len) {
        return false;
    }
    size_t start = i;
    bool in_quotes = false;
    while (i < len) {
        char c = s[i];
        if (in_quotes) {
            if (c == '\\' && (i + 1U) < len) {
                i += 2U;
                continue;
            }
            if (c == '"') {
                in_quotes = false;
            }
            i++;
        } else {
            if (is_hspace(c)) {
                break;
            }
            if (c == '"') {
                in_quotes = true;
            }
            i++;
        }
    }
    if (in_quotes) {
        return false; /* Unclosed quote */
    }
    *tok_start = s + start;
    *tok_len = i - start;
    *pos = i;
    return true;
}

static bool scan_plain_token(const char *s, size_t len, size_t *pos,
                             const char **tok_start, size_t *tok_len) {
    size_t i = *pos;
    while (i < len && is_hspace(s[i])) {
        i++;
    }
    if (i >= len) {
        return false;
    }
    size_t start = i;
    while (i < len && !is_hspace(s[i])) {
        i++;
    }
    *tok_start = s + start;
    *tok_len = i - start;
    *pos = i;
    return true;
}

kira_ssh_err_t kira_ssh_parse_key_line(const char *line, kira_ssh_key_t *out_key) {
    if (line == NULL || out_key == NULL) {
        return KIRA_SSH_ERR_INVAL;
    }

    memset(out_key, 0, sizeof(*out_key));

    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) {
        len--;
    }

    size_t pos = 0U;
    while (pos < len && is_hspace(line[pos])) {
        pos++;
    }
    if (pos == len || line[pos] == '#') {
        return KIRA_SSH_ERR_EMPTY;
    }

    /* Token 1: either keytype or optional authorized_keys options */
    const char *tok1 = NULL;
    size_t tok1_len = 0U;
    if (!scan_option_or_token(line, len, &pos, &tok1, &tok1_len)) {
        return KIRA_SSH_ERR_FORMAT;
    }

    const char *opt_ptr = NULL;
    size_t opt_len = 0U;
    kira_ssh_key_type_t ktype = parse_key_type_token(tok1, tok1_len);

    if (ktype == KIRA_SSH_KEY_UNKNOWN) {
        /* Peek token 2: if token 2 is a known key type, token 1 was options */
        size_t saved_pos = pos;
        const char *tok2 = NULL;
        size_t tok2_len = 0U;
        if (!scan_plain_token(line, len, &pos, &tok2, &tok2_len)) {
            return KIRA_SSH_ERR_FORMAT;
        }
        ktype = parse_key_type_token(tok2, tok2_len);
        if (ktype != KIRA_SSH_KEY_UNKNOWN) {
            opt_ptr = tok1;
            opt_len = tok1_len;
        } else {
            /* Neither token 1 nor token 2 is a supported key type */
            (void)saved_pos;
            return KIRA_SSH_ERR_UNSUPPORTED;
        }
    }

    if (opt_ptr != NULL) {
        if (opt_len >= KIRA_SSH_MAX_OPTIONS_LEN) {
            return KIRA_SSH_ERR_BUFFER;
        }
        memcpy(out_key->options, opt_ptr, opt_len);
        out_key->options[opt_len] = '\0';
    }

    /* Next token must be the base64-encoded key blob */
    const char *b64_ptr = NULL;
    size_t b64_len = 0U;
    if (!scan_plain_token(line, len, &pos, &b64_ptr, &b64_len) || b64_len == 0U) {
        return KIRA_SSH_ERR_FORMAT;
    }

    /* Optional comment: remainder of line trimmed of leading/trailing horizontal whitespace */
    while (pos < len && is_hspace(line[pos])) {
        pos++;
    }
    size_t comment_end = len;
    while (comment_end > pos && is_hspace(line[comment_end - 1U])) {
        comment_end--;
    }
    size_t comment_len = comment_end - pos;
    if (comment_len >= KIRA_SSH_MAX_COMMENT_LEN) {
        return KIRA_SSH_ERR_BUFFER;
    }
    if (comment_len > 0U) {
        memcpy(out_key->comment, line + pos, comment_len);
        out_key->comment[comment_len] = '\0';
    }

    /* Decode base64 blob */
    size_t blob_len = 0U;
    kira_ssh_err_t rc = kira_ssh_base64_decode(b64_ptr, b64_len,
                                               out_key->blob, sizeof(out_key->blob),
                                               &blob_len);
    if (rc != KIRA_SSH_OK) {
        return rc;
    }
    if (blob_len == 0U) {
        return KIRA_SSH_ERR_BLOB;
    }

    out_key->type = ktype;
    out_key->blob_len = blob_len;

    /* Validate SSH wire structure and extract key metadata */
    rc = validate_and_extract_blob(out_key);
    if (rc != KIRA_SSH_OK) {
        memset(out_key, 0, sizeof(*out_key));
        return rc;
    }

    /* Compute raw SHA-256 digest and standard "SHA256:<base64>" fingerprint */
    kira_ssh_sha256(out_key->blob, out_key->blob_len, out_key->sha256);
    rc = kira_ssh_compute_fingerprint(out_key->blob, out_key->blob_len,
                                      out_key->fingerprint, sizeof(out_key->fingerprint));
    if (rc != KIRA_SSH_OK) {
        memset(out_key, 0, sizeof(*out_key));
        return rc;
    }

    return KIRA_SSH_OK;
}

kira_ssh_err_t kira_ssh_format_key_line(const kira_ssh_key_t *key,
                                        char *out, size_t out_size,
                                        size_t *out_len) {
    if (key == NULL || out == NULL || key->blob_len == 0U ||
        key->type == KIRA_SSH_KEY_UNKNOWN) {
        return KIRA_SSH_ERR_INVAL;
    }

    const char *type_name = kira_ssh_key_type_name(key->type);
    size_t type_len = strlen(type_name);
    size_t opt_len = strlen(key->options);
    size_t cmt_len = strlen(key->comment);
    size_t b64_needed = ((key->blob_len + 2U) / 3U) * 4U;

    size_t total = type_len + 1U + b64_needed;
    if (opt_len > 0U) {
        total += opt_len + 1U;
    }
    if (cmt_len > 0U) {
        total += 1U + cmt_len;
    }
    if (out_size < total + 1U) {
        return KIRA_SSH_ERR_BUFFER;
    }

    size_t pos = 0U;
    if (opt_len > 0U) {
        memcpy(out + pos, key->options, opt_len);
        pos += opt_len;
        out[pos++] = ' ';
    }

    memcpy(out + pos, type_name, type_len);
    pos += type_len;
    out[pos++] = ' ';

    size_t written_b64 = 0U;
    kira_ssh_err_t rc = kira_ssh_base64_encode(key->blob, key->blob_len,
                                               out + pos, out_size - pos,
                                               true, &written_b64);
    if (rc != KIRA_SSH_OK) {
        return rc;
    }
    pos += written_b64;

    if (cmt_len > 0U) {
        out[pos++] = ' ';
        memcpy(out + pos, key->comment, cmt_len);
        pos += cmt_len;
    }

    out[pos] = '\0';
    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_SSH_OK;
}

/* =========================================================================
 * Keystore Management & Constant-Time Lookup / Matching
 * ========================================================================= */

void kira_ssh_keystore_init(kira_ssh_keystore_t *store) {
    if (store == NULL) {
        return;
    }
    memset(store, 0, sizeof(*store));
}

bool kira_ssh_key_equals(const kira_ssh_key_t *a, const kira_ssh_key_t *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    if (a->type == KIRA_SSH_KEY_UNKNOWN || a->type != b->type) {
        return false;
    }
    if (a->blob_len == 0U || a->blob_len != b->blob_len) {
        return false;
    }
    return ct_memeq(a->blob, b->blob, a->blob_len);
}

kira_ssh_err_t kira_ssh_keystore_add(kira_ssh_keystore_t *store,
                                     const kira_ssh_key_t *key) {
    if (store == NULL || key == NULL || key->blob_len == 0U ||
        key->type == KIRA_SSH_KEY_UNKNOWN) {
        return KIRA_SSH_ERR_INVAL;
    }

    if (kira_ssh_keystore_find_by_blob(store, key->blob, key->blob_len) != NULL) {
        return KIRA_SSH_ERR_DUPLICATE;
    }
    if (store->count >= KIRA_SSH_MAX_KEYS) {
        return KIRA_SSH_ERR_OVERFLOW;
    }

    store->keys[store->count] = *key;
    store->count++;
    return KIRA_SSH_OK;
}

kira_ssh_err_t kira_ssh_parse_authorized_keys(const char *text, size_t text_len,
                                              kira_ssh_keystore_t *store) {
    if (store == NULL || (text_len > 0U && text == NULL)) {
        return KIRA_SSH_ERR_INVAL;
    }

    kira_ssh_keystore_init(store);

    char line_buf[KIRA_SSH_MAX_LINE_LEN];
    size_t pos = 0U;

    while (pos < text_len) {
        size_t line_start = pos;
        while (pos < text_len && text[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - line_start;
        if (pos < text_len && text[pos] == '\n') {
            pos++;
        }

        if (line_len >= sizeof(line_buf)) {
            store->lines_invalid++;
            continue;
        }

        memcpy(line_buf, text + line_start, line_len);
        line_buf[line_len] = '\0';

        kira_ssh_key_t parsed;
        kira_ssh_err_t rc = kira_ssh_parse_key_line(line_buf, &parsed);
        if (rc == KIRA_SSH_ERR_EMPTY) {
            store->lines_skipped++;
            continue;
        }
        if (rc != KIRA_SSH_OK) {
            store->lines_invalid++;
            continue;
        }

        rc = kira_ssh_keystore_add(store, &parsed);
        if (rc == KIRA_SSH_ERR_DUPLICATE) {
            store->lines_skipped++;
            continue;
        }
        if (rc != KIRA_SSH_OK) {
            return rc;
        }
        store->lines_parsed++;
    }

    return KIRA_SSH_OK;
}

kira_ssh_err_t kira_ssh_parse_authorized_keys_file(const char *path,
                                                   kira_ssh_keystore_t *store) {
    if (path == NULL || store == NULL) {
        return KIRA_SSH_ERR_INVAL;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return KIRA_SSH_ERR_IO;
    }

    kira_ssh_keystore_init(store);

    char line_buf[KIRA_SSH_MAX_LINE_LEN];
    while (fgets(line_buf, (int)sizeof(line_buf), fp) != NULL) {
        size_t len = strlen(line_buf);
        /* If line did not end with '\n' and we are not at EOF, discard oversized remainder */
        if (len == sizeof(line_buf) - 1U && line_buf[len - 1U] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
                /* discard */
            }
            store->lines_invalid++;
            continue;
        }

        kira_ssh_key_t parsed;
        kira_ssh_err_t rc = kira_ssh_parse_key_line(line_buf, &parsed);
        if (rc == KIRA_SSH_ERR_EMPTY) {
            store->lines_skipped++;
            continue;
        }
        if (rc != KIRA_SSH_OK) {
            store->lines_invalid++;
            continue;
        }

        rc = kira_ssh_keystore_add(store, &parsed);
        if (rc == KIRA_SSH_ERR_DUPLICATE) {
            store->lines_skipped++;
            continue;
        }
        if (rc != KIRA_SSH_OK) {
            fclose(fp);
            return rc;
        }
        store->lines_parsed++;
    }

    bool read_err = (ferror(fp) != 0);
    fclose(fp);
    return read_err ? KIRA_SSH_ERR_IO : KIRA_SSH_OK;
}

const kira_ssh_key_t *kira_ssh_keystore_find_by_blob(const kira_ssh_keystore_t *store,
                                                     const uint8_t *blob,
                                                     size_t blob_len) {
    if (store == NULL || blob == NULL || blob_len == 0U) {
        return NULL;
    }
    for (size_t i = 0U; i < store->count; ++i) {
        if (store->keys[i].blob_len == blob_len &&
            ct_memeq(store->keys[i].blob, blob, blob_len)) {
            return &store->keys[i];
        }
    }
    return NULL;
}

const kira_ssh_key_t *kira_ssh_keystore_find_by_fingerprint(const kira_ssh_keystore_t *store,
                                                            const char *fingerprint) {
    if (store == NULL || fingerprint == NULL) {
        return NULL;
    }
    size_t fp_len = strlen(fingerprint);
    if (fp_len != KIRA_SSH_FINGERPRINT_LEN) {
        return NULL;
    }
    for (size_t i = 0U; i < store->count; ++i) {
        if (ct_memeq((const uint8_t *)store->keys[i].fingerprint,
                     (const uint8_t *)fingerprint,
                     KIRA_SSH_FINGERPRINT_LEN)) {
            return &store->keys[i];
        }
    }
    return NULL;
}

const kira_ssh_key_t *kira_ssh_keystore_find_by_line(const kira_ssh_keystore_t *store,
                                                     const char *key_line) {
    if (store == NULL || key_line == NULL) {
        return NULL;
    }
    kira_ssh_key_t candidate;
    if (kira_ssh_parse_key_line(key_line, &candidate) != KIRA_SSH_OK) {
        return NULL;
    }
    return kira_ssh_keystore_find_by_blob(store, candidate.blob, candidate.blob_len);
}

bool kira_ssh_keystore_authorize_blob(const kira_ssh_keystore_t *store,
                                      const uint8_t *blob, size_t blob_len) {
    return kira_ssh_keystore_find_by_blob(store, blob, blob_len) != NULL;
}

bool kira_ssh_keystore_authorize_line(const kira_ssh_keystore_t *store,
                                      const char *key_line) {
    return kira_ssh_keystore_find_by_line(store, key_line) != NULL;
}
