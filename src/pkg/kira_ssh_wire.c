#include "kira_ssh_wire.h"

#include <string.h>

/* Big-endian uint32 helpers */
static void sshw_put_be32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)((v >> 24) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8)  & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static uint32_t sshw_get_be32(const uint8_t *src)
{
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8)  |
           ((uint32_t)src[3]);
}

/* Pure C11 bounded string length helper */
static size_t sshw_strnlen(const char *s, size_t max_len)
{
    const void *nul = memchr(s, '\0', max_len);
    return (nul != NULL) ? (size_t)((const char *)nul - s) : max_len;
}

/* SplitMix64 deterministic PRNG for padding & cookie generation */
static uint64_t sshw_splitmix64_next(uint64_t *state)
{
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void sshw_fill_prng_bytes(uint8_t *dst, size_t len, uint64_t seed)
{
    uint64_t state = (seed != 0ULL) ? seed : 0x4B49524153534857ULL; /* "KIRASSHW" */
    size_t i = 0U;
    while (i < len) {
        uint64_t v = sshw_splitmix64_next(&state);
        for (size_t b = 0U; b < 8U && i < len; ++b, ++i) {
            dst[i] = (uint8_t)((v >> (b * 8U)) & 0xFFU);
        }
    }
}

static bool sshw_effective_align(size_t block_size, size_t *out_align)
{
    size_t align;
    if (block_size == 0U) {
        align = KIRA_SSHW_MIN_BLOCK_SIZE;
    } else if (block_size > KIRA_SSHW_MAX_BLOCK_SIZE) {
        return false;
    } else {
        align = (block_size < KIRA_SSHW_MIN_BLOCK_SIZE)
                    ? KIRA_SSHW_MIN_BLOCK_SIZE
                    : block_size;
    }
    *out_align = align;
    return true;
}

const char *kira_sshw_err_str(kira_sshw_err_t err)
{
    switch (err) {
        case KIRA_SSHW_OK:                   return "ok";
        case KIRA_SSHW_ERR_INVALID_ARG:      return "invalid argument";
        case KIRA_SSHW_ERR_BUFFER_TOO_SMALL: return "buffer too small";
        case KIRA_SSHW_ERR_INCOMPLETE:       return "incomplete packet";
        case KIRA_SSHW_ERR_MALFORMED:        return "malformed wire data";
        case KIRA_SSHW_ERR_PACKET_TOO_LARGE: return "packet exceeds maximum size";
        case KIRA_SSHW_ERR_BAD_OPCODE:       return "unexpected ssh message opcode";
        case KIRA_SSHW_ERR_NO_MATCH:         return "no common algorithm";
        default:                             return "unknown error";
    }
}

size_t kira_sshw_packet_wire_size(size_t payload_len, size_t block_size)
{
    size_t align = 0U;
    if (!sshw_effective_align(block_size, &align)) {
        return 0U;
    }
    if (payload_len > KIRA_SSHW_MAX_PACKET_SIZE) {
        return 0U;
    }

    size_t unpadded = 4U + 1U + payload_len;
    size_t rem = unpadded % align;
    size_t pad_len = (rem == 0U) ? 0U : (align - rem);
    while (pad_len < KIRA_SSHW_MIN_PADDING_LEN) {
        pad_len += align;
    }
    if (pad_len > KIRA_SSHW_MAX_PADDING_LEN) {
        return 0U;
    }

    size_t total_len = unpadded + pad_len;
    if (total_len < KIRA_SSHW_MIN_PACKET_SIZE) {
        size_t need = KIRA_SSHW_MIN_PACKET_SIZE - total_len;
        size_t steps = (need + align - 1U) / align;
        pad_len += steps * align;
        if (pad_len > KIRA_SSHW_MAX_PADDING_LEN) {
            return 0U;
        }
        total_len = unpadded + pad_len;
    }

    if (total_len - 4U > KIRA_SSHW_MAX_PACKET_SIZE) {
        return 0U;
    }
    return total_len;
}

kira_sshw_err_t kira_sshw_pack_packet(
    const uint8_t *payload,
    size_t payload_len,
    size_t block_size,
    uint64_t pad_seed,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if ((payload == NULL && payload_len > 0U) || out == NULL || out_len == NULL) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    size_t align = 0U;
    if (!sshw_effective_align(block_size, &align)) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    size_t total_len = kira_sshw_packet_wire_size(payload_len, align);
    if (total_len == 0U) {
        return KIRA_SSHW_ERR_PACKET_TOO_LARGE;
    }
    if (out_cap < total_len) {
        return KIRA_SSHW_ERR_BUFFER_TOO_SMALL;
    }

    size_t packet_len = total_len - 4U;
    size_t pad_len = packet_len - 1U - payload_len;

    sshw_put_be32(out, (uint32_t)packet_len);
    out[4] = (uint8_t)pad_len;
    if (payload_len > 0U) {
        memcpy(out + 5U, payload, payload_len);
    }
    sshw_fill_prng_bytes(out + 5U + payload_len, pad_len, pad_seed);

    *out_len = total_len;
    return KIRA_SSHW_OK;
}

kira_sshw_err_t kira_sshw_unpack_packet(
    const uint8_t *wire,
    size_t wire_len,
    size_t block_size,
    const uint8_t **out_payload,
    size_t *out_payload_len,
    uint8_t *out_padding_len,
    size_t *out_consumed)
{
    if (wire == NULL || out_payload == NULL || out_payload_len == NULL) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    size_t align = 0U;
    if (!sshw_effective_align(block_size, &align)) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    if (wire_len < 4U) {
        return KIRA_SSHW_ERR_INCOMPLETE;
    }

    uint32_t packet_len = sshw_get_be32(wire);
    if (packet_len > KIRA_SSHW_MAX_PACKET_SIZE) {
        return KIRA_SSHW_ERR_PACKET_TOO_LARGE;
    }
    if (packet_len < (1U + KIRA_SSHW_MIN_PADDING_LEN)) {
        return KIRA_SSHW_ERR_MALFORMED;
    }

    size_t total_len = 4U + (size_t)packet_len;
    size_t min_total = (align > KIRA_SSHW_MIN_PACKET_SIZE) ? align : KIRA_SSHW_MIN_PACKET_SIZE;
    if (total_len < min_total || (total_len % align) != 0U) {
        return KIRA_SSHW_ERR_MALFORMED;
    }

    if (wire_len < total_len) {
        return KIRA_SSHW_ERR_INCOMPLETE;
    }

    uint8_t pad_len = wire[4];
    if (pad_len < KIRA_SSHW_MIN_PADDING_LEN) {
        return KIRA_SSHW_ERR_MALFORMED;
    }
    if ((size_t)pad_len + 1U > (size_t)packet_len) {
        return KIRA_SSHW_ERR_MALFORMED;
    }

    size_t payload_len = (size_t)packet_len - 1U - (size_t)pad_len;
    *out_payload = wire + 5U;
    *out_payload_len = payload_len;
    if (out_padding_len != NULL) {
        *out_padding_len = pad_len;
    }
    if (out_consumed != NULL) {
        *out_consumed = total_len;
    }
    return KIRA_SSHW_OK;
}

static void sshw_copy_str(char *dst, size_t dst_sz, const char *src)
{
    size_t len = strlen(src);
    if (len >= dst_sz) {
        len = dst_sz - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

kira_sshw_err_t kira_sshw_kexinit_init_defaults(
    kira_sshw_kexinit_t *msg,
    uint64_t cookie_seed)
{
    if (msg == NULL) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    memset(msg, 0, sizeof(*msg));
    sshw_fill_prng_bytes(msg->cookie, KIRA_SSHW_COOKIE_LEN, cookie_seed);

    sshw_copy_str(msg->kex_algorithms, sizeof(msg->kex_algorithms),
                  "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256");
    sshw_copy_str(msg->server_host_key_algorithms, sizeof(msg->server_host_key_algorithms),
                  "ssh-ed25519,rsa-sha2-512,rsa-sha2-256");
    sshw_copy_str(msg->encryption_c2s, sizeof(msg->encryption_c2s),
                  "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr");
    sshw_copy_str(msg->encryption_s2c, sizeof(msg->encryption_s2c),
                  "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr");
    sshw_copy_str(msg->mac_c2s, sizeof(msg->mac_c2s),
                  "hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512");
    sshw_copy_str(msg->mac_s2c, sizeof(msg->mac_s2c),
                  "hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512");
    sshw_copy_str(msg->compression_c2s, sizeof(msg->compression_c2s), "none");
    sshw_copy_str(msg->compression_s2c, sizeof(msg->compression_s2c), "none");
    msg->languages_c2s[0] = '\0';
    msg->languages_s2c[0] = '\0';
    msg->first_kex_packet_follows = false;
    msg->reserved = 0U;

    return KIRA_SSHW_OK;
}

static kira_sshw_err_t sshw_write_namelist(
    const char *list,
    uint8_t *out,
    size_t out_cap,
    size_t *off)
{
    size_t slen = sshw_strnlen(list, KIRA_SSHW_NAMELIST_MAX);
    if (slen >= KIRA_SSHW_NAMELIST_MAX) {
        return KIRA_SSHW_ERR_MALFORMED;
    }
    if (4U > out_cap - *off || slen > out_cap - *off - 4U) {
        return KIRA_SSHW_ERR_BUFFER_TOO_SMALL;
    }

    sshw_put_be32(out + *off, (uint32_t)slen);
    *off += 4U;
    if (slen > 0U) {
        memcpy(out + *off, list, slen);
        *off += slen;
    }
    return KIRA_SSHW_OK;
}

static kira_sshw_err_t sshw_read_namelist(
    const uint8_t *in,
    size_t in_len,
    size_t *off,
    char *dst,
    size_t dst_cap)
{
    if (4U > in_len - *off) {
        return KIRA_SSHW_ERR_MALFORMED;
    }
    uint32_t slen = sshw_get_be32(in + *off);
    *off += 4U;

    if ((size_t)slen > in_len - *off) {
        return KIRA_SSHW_ERR_MALFORMED;
    }
    if ((size_t)slen >= dst_cap) {
        return KIRA_SSHW_ERR_BUFFER_TOO_SMALL;
    }

    /* Validate printable US-ASCII without embedded NUL bytes (RFC 4251 Section 5) */
    for (uint32_t i = 0U; i < slen; ++i) {
        uint8_t c = in[*off + i];
        if (c < 0x21U || c > 0x7EU) {
            return KIRA_SSHW_ERR_MALFORMED;
        }
    }

    if (slen > 0U) {
        memcpy(dst, in + *off, slen);
    }
    dst[slen] = '\0';
    *off += slen;
    return KIRA_SSHW_OK;
}

kira_sshw_err_t kira_sshw_encode_kexinit(
    const kira_sshw_kexinit_t *msg,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if (msg == NULL || out == NULL || out_len == NULL) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    /* Minimum size: 1 (opcode) + 16 (cookie) + 10*4 (empty lists) + 1 (bool) + 4 (reserved) = 62 */
    if (out_cap < 1U + KIRA_SSHW_COOKIE_LEN) {
        return KIRA_SSHW_ERR_BUFFER_TOO_SMALL;
    }

    size_t off = 0U;
    out[off++] = (uint8_t)KIRA_SSHW_MSG_KEXINIT;
    memcpy(out + off, msg->cookie, KIRA_SSHW_COOKIE_LEN);
    off += KIRA_SSHW_COOKIE_LEN;

    const char *lists[10] = {
        msg->kex_algorithms,
        msg->server_host_key_algorithms,
        msg->encryption_c2s,
        msg->encryption_s2c,
        msg->mac_c2s,
        msg->mac_s2c,
        msg->compression_c2s,
        msg->compression_s2c,
        msg->languages_c2s,
        msg->languages_s2c
    };

    for (size_t i = 0U; i < 10U; ++i) {
        kira_sshw_err_t err = sshw_write_namelist(lists[i], out, out_cap, &off);
        if (err != KIRA_SSHW_OK) {
            return err;
        }
    }

    if (5U > out_cap - off) {
        return KIRA_SSHW_ERR_BUFFER_TOO_SMALL;
    }
    out[off++] = msg->first_kex_packet_follows ? 1U : 0U;
    sshw_put_be32(out + off, msg->reserved);
    off += 4U;

    *out_len = off;
    return KIRA_SSHW_OK;
}

kira_sshw_err_t kira_sshw_decode_kexinit(
    const uint8_t *payload,
    size_t payload_len,
    kira_sshw_kexinit_t *out_msg)
{
    if (payload == NULL || out_msg == NULL) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }
    if (payload_len < 1U + KIRA_SSHW_COOKIE_LEN) {
        return KIRA_SSHW_ERR_MALFORMED;
    }
    if (payload[0] != KIRA_SSHW_MSG_KEXINIT) {
        return KIRA_SSHW_ERR_BAD_OPCODE;
    }

    kira_sshw_kexinit_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    size_t off = 1U;
    memcpy(tmp.cookie, payload + off, KIRA_SSHW_COOKIE_LEN);
    off += KIRA_SSHW_COOKIE_LEN;

    char *lists[10] = {
        tmp.kex_algorithms,
        tmp.server_host_key_algorithms,
        tmp.encryption_c2s,
        tmp.encryption_s2c,
        tmp.mac_c2s,
        tmp.mac_s2c,
        tmp.compression_c2s,
        tmp.compression_s2c,
        tmp.languages_c2s,
        tmp.languages_s2c
    };

    for (size_t i = 0U; i < 10U; ++i) {
        kira_sshw_err_t err = sshw_read_namelist(payload, payload_len, &off,
                                                 lists[i], KIRA_SSHW_NAMELIST_MAX);
        if (err != KIRA_SSHW_OK) {
            return err;
        }
    }

    if (payload_len - off != 5U) {
        return KIRA_SSHW_ERR_MALFORMED;
    }

    tmp.first_kex_packet_follows = (payload[off] != 0U);
    off += 1U;
    tmp.reserved = sshw_get_be32(payload + off);

    *out_msg = tmp;
    return KIRA_SSHW_OK;
}

static bool sshw_csv_contains(const char *csv, const char *tok, size_t tok_len)
{
    const char *p = csv;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
        if (len == tok_len && memcmp(p, tok, tok_len) == 0) {
            return true;
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }
    return false;
}

static bool sshw_first_token_eq(const char *a, const char *b)
{
    const char *ca = strchr(a, ',');
    const char *cb = strchr(b, ',');
    size_t la = (ca != NULL) ? (size_t)(ca - a) : strlen(a);
    size_t lb = (cb != NULL) ? (size_t)(cb - b) : strlen(b);
    return (la > 0U && la == lb && memcmp(a, b, la) == 0);
}

kira_sshw_err_t kira_sshw_negotiate_list(
    const char *client_csv,
    const char *server_csv,
    char *out,
    size_t out_sz)
{
    if (client_csv == NULL || server_csv == NULL || out == NULL || out_sz == 0U) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    out[0] = '\0';

    const char *p = client_csv;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t tok_len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
        if (tok_len > 0U && sshw_csv_contains(server_csv, p, tok_len)) {
            if (tok_len + 1U > out_sz) {
                return KIRA_SSHW_ERR_BUFFER_TOO_SMALL;
            }
            memcpy(out, p, tok_len);
            out[tok_len] = '\0';
            return KIRA_SSHW_OK;
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }

    return KIRA_SSHW_ERR_NO_MATCH;
}

kira_sshw_err_t kira_sshw_negotiate_kexinit(
    const kira_sshw_kexinit_t *client,
    const kira_sshw_kexinit_t *server,
    kira_sshw_negotiated_t *out)
{
    if (client == NULL || server == NULL || out == NULL) {
        return KIRA_SSHW_ERR_INVALID_ARG;
    }

    kira_sshw_negotiated_t res;
    memset(&res, 0, sizeof(res));

    kira_sshw_err_t err;
    if ((err = kira_sshw_negotiate_list(client->kex_algorithms, server->kex_algorithms,
                                        res.kex, sizeof(res.kex))) != KIRA_SSHW_OK) {
        return err;
    }
    if ((err = kira_sshw_negotiate_list(client->server_host_key_algorithms,
                                        server->server_host_key_algorithms,
                                        res.host_key, sizeof(res.host_key))) != KIRA_SSHW_OK) {
        return err;
    }
    if ((err = kira_sshw_negotiate_list(client->encryption_c2s, server->encryption_c2s,
                                        res.encryption_c2s, sizeof(res.encryption_c2s))) != KIRA_SSHW_OK) {
        return err;
    }
    if ((err = kira_sshw_negotiate_list(client->encryption_s2c, server->encryption_s2c,
                                        res.encryption_s2c, sizeof(res.encryption_s2c))) != KIRA_SSHW_OK) {
        return err;
    }
    if ((err = kira_sshw_negotiate_list(client->mac_c2s, server->mac_c2s,
                                        res.mac_c2s, sizeof(res.mac_c2s))) != KIRA_SSHW_OK) {
        return err;
    }
    if ((err = kira_sshw_negotiate_list(client->mac_s2c, server->mac_s2c,
                                        res.mac_s2c, sizeof(res.mac_s2c))) != KIRA_SSHW_OK) {
        return err;
    }
    if ((err = kira_sshw_negotiate_list(client->compression_c2s, server->compression_c2s,
                                        res.compression_c2s, sizeof(res.compression_c2s))) != KIRA_SSHW_OK) {
        return err;
    }
    if ((err = kira_sshw_negotiate_list(client->compression_s2c, server->compression_s2c,
                                        res.compression_s2c, sizeof(res.compression_s2c))) != KIRA_SSHW_OK) {
        return err;
    }

    /* Languages are optional per RFC 4253 Section 7.1; empty string if no common tag */
    (void)kira_sshw_negotiate_list(client->languages_c2s, server->languages_c2s,
                                   res.languages_c2s, sizeof(res.languages_c2s));
    (void)kira_sshw_negotiate_list(client->languages_s2c, server->languages_s2c,
                                   res.languages_s2c, sizeof(res.languages_s2c));

    /* RFC 4253 Section 7.1 guessed KEX packet validity check */
    res.kex_guess_correct =
        sshw_first_token_eq(client->kex_algorithms, server->kex_algorithms) &&
        sshw_first_token_eq(client->server_host_key_algorithms, server->server_host_key_algorithms);

    *out = res;
    return KIRA_SSHW_OK;
}
