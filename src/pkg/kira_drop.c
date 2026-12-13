/*
 * KiraOS v1.3.0 — KiraDrop P2P LAN File Transfer Protocol Engine
 *
 * Pure C11, 100% self-contained implementation (zero external libraries).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_drop.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Big-Endian Wire Serialization Helpers
 * ========================================================================= */

static void put_be16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[1] = (uint8_t)(v & 0xFFU);
}

static void put_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static void put_be64(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)((v >> 56U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 48U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 40U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 32U) & 0xFFU);
    dst[4] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[5] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[6] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[7] = (uint8_t)(v & 0xFFU);
}

static uint16_t get_be16(const uint8_t *src) {
    return (uint16_t)(((uint16_t)src[0] << 8U) | (uint16_t)src[1]);
}

static uint32_t get_be32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24U) |
           ((uint32_t)src[1] << 16U) |
           ((uint32_t)src[2] << 8U)  |
           (uint32_t)src[3];
}

static uint64_t get_be64(const uint8_t *src) {
    return ((uint64_t)src[0] << 56U) |
           ((uint64_t)src[1] << 48U) |
           ((uint64_t)src[2] << 40U) |
           ((uint64_t)src[3] << 32U) |
           ((uint64_t)src[4] << 24U) |
           ((uint64_t)src[5] << 16U) |
           ((uint64_t)src[6] << 8U)  |
           (uint64_t)src[7];
}

/* =========================================================================
 * CRC-32 (IEEE 802.3 / ISO 3309, reflected polynomial 0xEDB88320)
 * ========================================================================= */

uint32_t kira_drop_crc32_init(void) {
    return 0xFFFFFFFFU;
}

uint32_t kira_drop_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    if (!data || len == 0U) {
        return crc;
    }
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1U) ^ (0xEDB88320U & mask);
        }
    }
    return crc;
}

uint32_t kira_drop_crc32_final(uint32_t crc) {
    return crc ^ 0xFFFFFFFFU;
}

uint32_t kira_drop_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = kira_drop_crc32_init();
    crc = kira_drop_crc32_update(crc, data, len);
    return kira_drop_crc32_final(crc);
}

/* =========================================================================
 * Filename Sanitization & Path Traversal Blocking
 * ========================================================================= */

static bool is_unsafe_fs_char(unsigned char c) {
    if (c < 0x20U || c == 0x7FU) {
        return true;
    }
    switch (c) {
        case ':':
        case '*':
        case '?':
        case '"':
        case '<':
        case '>':
        case '|':
            return true;
        default:
            return false;
    }
}

static bool is_ascii_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool eq_ci_n(const char *s, size_t len, const char *lit) {
    size_t lit_len = strlen(lit);
    if (len != lit_len) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char a = (unsigned char)toupper((unsigned char)s[i]);
        unsigned char b = (unsigned char)toupper((unsigned char)lit[i]);
        if (a != b) {
            return false;
        }
    }
    return true;
}

static bool is_reserved_device_name(const char *name, size_t len) {
    size_t stem_len = len;
    for (size_t i = 0U; i < len; ++i) {
        if (name[i] == '.') {
            stem_len = i;
            break;
        }
    }
    while (stem_len > 0U && is_ascii_space((unsigned char)name[stem_len - 1U])) {
        stem_len--;
    }
    if (stem_len == 3U) {
        if (eq_ci_n(name, 3U, "CON") ||
            eq_ci_n(name, 3U, "PRN") ||
            eq_ci_n(name, 3U, "AUX") ||
            eq_ci_n(name, 3U, "NUL")) {
            return true;
        }
    } else if (stem_len == 4U) {
        char c3 = name[3];
        if (c3 >= '1' && c3 <= '9') {
            if (eq_ci_n(name, 3U, "COM") || eq_ci_n(name, 3U, "LPT")) {
                return true;
            }
        }
    }
    return false;
}

static bool has_traversal_or_sep(const char *s, size_t len) {
    if (len >= 2U && isalpha((unsigned char)s[0]) && s[1] == ':') {
        return true;
    }
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] == '/' || s[i] == '\\') {
            return true;
        }
        if (s[i] == '.' && (i + 1U) < len && s[i + 1U] == '.') {
            return true;
        }
    }
    return false;
}

static bool has_bidi_override(const char *s, size_t len) {
    for (size_t i = 0U; i + 2U < len; ++i) {
        unsigned char b0 = (unsigned char)s[i];
        unsigned char b1 = (unsigned char)s[i + 1U];
        unsigned char b2 = (unsigned char)s[i + 2U];
        if (b0 == 0xE2U && b1 == 0x80U && b2 >= 0xAAU && b2 <= 0xAEU) {
            return true;
        }
        if (b0 == 0xE2U && b1 == 0x81U && b2 >= 0xA6U && b2 <= 0xA9U) {
            return true;
        }
    }
    return false;
}

bool kira_drop_is_filename_safe(const char *name) {
    if (!name) {
        return false;
    }
    size_t len = strlen(name);
    if (len == 0U || len > KIRA_DROP_MAX_FILENAME) {
        return false;
    }
    if (name[0] == '.') {
        return false;
    }
    if (has_traversal_or_sep(name, len) || has_bidi_override(name, len)) {
        return false;
    }
    if (is_ascii_space((unsigned char)name[0]) ||
        is_ascii_space((unsigned char)name[len - 1U]) ||
        name[len - 1U] == '.') {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        if (is_unsafe_fs_char((unsigned char)name[i])) {
            return false;
        }
    }
    if (is_reserved_device_name(name, len)) {
        return false;
    }
    return true;
}

int kira_drop_sanitize_filename(const char *raw_name,
                                char *out_buf,
                                size_t out_cap) {
    if (!raw_name || !out_buf) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (out_cap < 2U) {
        return KIRA_DROP_ERR_BUFFER_TOO_SMALL;
    }
    out_buf[0] = '\0';

    size_t raw_len = strlen(raw_name);
    if (raw_len == 0U) {
        return KIRA_DROP_ERR_UNSAFE_FILENAME;
    }

    /* Explicitly block path separators, ".." traversal, drive prefixes, and Bidi overrides. */
    if (has_traversal_or_sep(raw_name, raw_len) || has_bidi_override(raw_name, raw_len)) {
        return KIRA_DROP_ERR_UNSAFE_FILENAME;
    }

    /* Trim leading and trailing ASCII whitespace. */
    size_t start = 0U;
    while (start < raw_len && is_ascii_space((unsigned char)raw_name[start])) {
        start++;
    }
    size_t end = raw_len;
    while (end > start && is_ascii_space((unsigned char)raw_name[end - 1U])) {
        end--;
    }

    size_t trimmed_len = end - start;
    if (trimmed_len == 0U || raw_name[start] == '.') {
        return KIRA_DROP_ERR_UNSAFE_FILENAME;
    }

    char tmp[KIRA_DROP_MAX_FILENAME + 1U];
    size_t copy_len = trimmed_len;
    if (copy_len > KIRA_DROP_MAX_FILENAME) {
        copy_len = KIRA_DROP_MAX_FILENAME;
    }

    for (size_t i = 0U; i < copy_len; ++i) {
        unsigned char c = (unsigned char)raw_name[start + i];
        tmp[i] = is_unsafe_fs_char(c) ? '_' : (char)c;
    }
    tmp[copy_len] = '\0';

    /* Strip trailing dots and spaces introduced after cleaning. */
    while (copy_len > 0U &&
           (tmp[copy_len - 1U] == '.' || is_ascii_space((unsigned char)tmp[copy_len - 1U]))) {
        copy_len--;
    }
    tmp[copy_len] = '\0';

    if (copy_len == 0U || tmp[0] == '.') {
        return KIRA_DROP_ERR_UNSAFE_FILENAME;
    }

    /* Prefix Windows reserved device names with '_' so they cannot collide. */
    char final_name[KIRA_DROP_MAX_FILENAME + 2U];
    size_t final_len = 0U;
    if (is_reserved_device_name(tmp, copy_len)) {
        if (copy_len + 1U > KIRA_DROP_MAX_FILENAME) {
            return KIRA_DROP_ERR_UNSAFE_FILENAME;
        }
        final_name[0] = '_';
        memcpy(final_name + 1U, tmp, copy_len);
        final_len = copy_len + 1U;
        final_name[final_len] = '\0';
    } else {
        memcpy(final_name, tmp, copy_len + 1U);
        final_len = copy_len;
    }

    if (final_len + 1U > out_cap) {
        return KIRA_DROP_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(out_buf, final_name, final_len + 1U);
    return KIRA_DROP_OK;
}

int kira_drop_open_recv_file(int dirfd, const char *filename, int *out_fd) {
    if (out_fd) {
        *out_fd = -1;
    }
    if (!filename || !out_fd || (dirfd < 0 && dirfd != AT_FDCWD)) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (!kira_drop_is_filename_safe(filename)) {
        return KIRA_DROP_ERR_UNSAFE_FILENAME;
    }

    int fd = openat(dirfd, filename,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0600);
    if (fd < 0) {
        if (errno == ELOOP || errno == EEXIST) {
            return KIRA_DROP_ERR_UNSAFE_FILENAME;
        }
        return KIRA_DROP_ERR_ABORTED;
    }

    *out_fd = fd;
    return KIRA_DROP_OK;
}

/* =========================================================================
 * State Machine & Diagnostics Helpers
 * ========================================================================= */

static bool is_valid_frame_type(uint8_t type) {
    return type >= (uint8_t)KIRA_DROP_FRAME_OFFER &&
           type <= (uint8_t)KIRA_DROP_FRAME_ABORT;
}

bool kira_drop_state_can_transition(kira_drop_state_t from, kira_drop_state_t to) {
    switch (from) {
        case KIRA_DROP_STATE_IDLE:
            return to == KIRA_DROP_STATE_OFFER || to == KIRA_DROP_STATE_FAILED;
        case KIRA_DROP_STATE_OFFER:
            return to == KIRA_DROP_STATE_ACCEPTED ||
                   to == KIRA_DROP_STATE_REJECTED ||
                   to == KIRA_DROP_STATE_FAILED;
        case KIRA_DROP_STATE_ACCEPTED:
            return to == KIRA_DROP_STATE_TRANSFERRING ||
                   to == KIRA_DROP_STATE_COMPLETED ||
                   to == KIRA_DROP_STATE_FAILED;
        case KIRA_DROP_STATE_TRANSFERRING:
            return to == KIRA_DROP_STATE_TRANSFERRING ||
                   to == KIRA_DROP_STATE_COMPLETED ||
                   to == KIRA_DROP_STATE_FAILED;
        case KIRA_DROP_STATE_REJECTED:
        case KIRA_DROP_STATE_COMPLETED:
        case KIRA_DROP_STATE_FAILED:
        default:
            return false;
    }
}

const char *kira_drop_state_name(kira_drop_state_t state) {
    switch (state) {
        case KIRA_DROP_STATE_IDLE:         return "IDLE";
        case KIRA_DROP_STATE_OFFER:        return "OFFER";
        case KIRA_DROP_STATE_ACCEPTED:     return "ACCEPTED";
        case KIRA_DROP_STATE_REJECTED:     return "REJECTED";
        case KIRA_DROP_STATE_TRANSFERRING: return "TRANSFERRING";
        case KIRA_DROP_STATE_COMPLETED:    return "COMPLETED";
        case KIRA_DROP_STATE_FAILED:       return "FAILED";
        default:                           return "UNKNOWN";
    }
}

const char *kira_drop_frame_type_name(kira_drop_frame_type_t type) {
    switch (type) {
        case KIRA_DROP_FRAME_OFFER:    return "OFFER";
        case KIRA_DROP_FRAME_ACCEPT:   return "ACCEPT";
        case KIRA_DROP_FRAME_REJECT:   return "REJECT";
        case KIRA_DROP_FRAME_DATA:     return "DATA";
        case KIRA_DROP_FRAME_ACK:      return "ACK";
        case KIRA_DROP_FRAME_RESUME:   return "RESUME";
        case KIRA_DROP_FRAME_COMPLETE: return "COMPLETE";
        case KIRA_DROP_FRAME_ABORT:    return "ABORT";
        default:                       return "UNKNOWN";
    }
}

const char *kira_drop_err_name(kira_drop_err_t err) {
    switch (err) {
        case KIRA_DROP_OK:                       return "OK";
        case KIRA_DROP_ERR_INVALID_ARG:          return "INVALID_ARG";
        case KIRA_DROP_ERR_INVALID_STATE:        return "INVALID_STATE";
        case KIRA_DROP_ERR_BAD_MAGIC:            return "BAD_MAGIC";
        case KIRA_DROP_ERR_BAD_VERSION:          return "BAD_VERSION";
        case KIRA_DROP_ERR_BAD_TYPE:             return "BAD_TYPE";
        case KIRA_DROP_ERR_CRC_MISMATCH:         return "CRC_MISMATCH";
        case KIRA_DROP_ERR_BUFFER_TOO_SMALL:     return "BUFFER_TOO_SMALL";
        case KIRA_DROP_ERR_TRUNCATED:            return "TRUNCATED";
        case KIRA_DROP_ERR_CHUNK_TOO_LARGE:      return "CHUNK_TOO_LARGE";
        case KIRA_DROP_ERR_OFFSET_MISMATCH:      return "OFFSET_MISMATCH";
        case KIRA_DROP_ERR_TRANSFER_ID_MISMATCH: return "TRANSFER_ID_MISMATCH";
        case KIRA_DROP_ERR_UNSAFE_FILENAME:      return "UNSAFE_FILENAME";
        case KIRA_DROP_ERR_SIZE_OVERFLOW:        return "SIZE_OVERFLOW";
        case KIRA_DROP_ERR_REJECTED:             return "REJECTED";
        case KIRA_DROP_ERR_ABORTED:              return "ABORTED";
        default:                                 return "UNKNOWN_ERR";
    }
}

/* =========================================================================
 * Binary Wire Frame Encoder / Decoder
 * ========================================================================= */

int kira_drop_frame_encode(const kira_drop_frame_header_t *hdr,
                           const uint8_t *payload,
                           uint8_t *out_buf,
                           size_t out_cap,
                           size_t *out_written) {
    if (!hdr || !out_buf) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (!is_valid_frame_type(hdr->type)) {
        return KIRA_DROP_ERR_BAD_TYPE;
    }
    if (hdr->payload_len > KIRA_DROP_MAX_CHUNK_SIZE) {
        return KIRA_DROP_ERR_CHUNK_TOO_LARGE;
    }
    if (hdr->payload_len > 0U && !payload) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }

    size_t total_len = (size_t)KIRA_DROP_HEADER_SIZE + (size_t)hdr->payload_len;
    if (out_cap < total_len) {
        return KIRA_DROP_ERR_BUFFER_TOO_SMALL;
    }

    uint32_t crc = kira_drop_crc32(payload, (size_t)hdr->payload_len);

    put_be32(out_buf + 0U, KIRA_DROP_MAGIC);
    out_buf[4] = (uint8_t)KIRA_DROP_PROTO_VERSION;
    out_buf[5] = hdr->type;
    put_be16(out_buf + 6U, hdr->flags);
    put_be32(out_buf + 8U, hdr->transfer_id);
    put_be64(out_buf + 12U, hdr->offset);
    put_be32(out_buf + 20U, hdr->payload_len);
    put_be32(out_buf + 24U, crc);

    if (hdr->payload_len > 0U) {
        memcpy(out_buf + KIRA_DROP_HEADER_SIZE, payload, (size_t)hdr->payload_len);
    }

    if (out_written) {
        *out_written = total_len;
    }
    return KIRA_DROP_OK;
}

int kira_drop_frame_decode(const uint8_t *wire_buf,
                           size_t wire_len,
                           kira_drop_frame_header_t *out_hdr,
                           const uint8_t **out_payload,
                           size_t *out_consumed) {
    if (!wire_buf || !out_hdr) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (wire_len < KIRA_DROP_HEADER_SIZE) {
        return KIRA_DROP_ERR_TRUNCATED;
    }

    kira_drop_frame_header_t hdr;
    hdr.magic         = get_be32(wire_buf + 0U);
    hdr.version       = wire_buf[4];
    hdr.type          = wire_buf[5];
    hdr.flags         = get_be16(wire_buf + 6U);
    hdr.transfer_id   = get_be32(wire_buf + 8U);
    hdr.offset        = get_be64(wire_buf + 12U);
    hdr.payload_len   = get_be32(wire_buf + 20U);
    hdr.payload_crc32 = get_be32(wire_buf + 24U);

    if (hdr.magic != KIRA_DROP_MAGIC) {
        return KIRA_DROP_ERR_BAD_MAGIC;
    }
    if (hdr.version != KIRA_DROP_PROTO_VERSION) {
        return KIRA_DROP_ERR_BAD_VERSION;
    }
    if (!is_valid_frame_type(hdr.type)) {
        return KIRA_DROP_ERR_BAD_TYPE;
    }
    if (hdr.payload_len > KIRA_DROP_MAX_CHUNK_SIZE) {
        return KIRA_DROP_ERR_CHUNK_TOO_LARGE;
    }

    size_t total_len = (size_t)KIRA_DROP_HEADER_SIZE + (size_t)hdr.payload_len;
    if (wire_len < total_len) {
        return KIRA_DROP_ERR_TRUNCATED;
    }

    const uint8_t *payload = (hdr.payload_len > 0U)
                                 ? (wire_buf + KIRA_DROP_HEADER_SIZE)
                                 : NULL;
    uint32_t actual_crc = kira_drop_crc32(payload, (size_t)hdr.payload_len);
    if (actual_crc != hdr.payload_crc32) {
        return KIRA_DROP_ERR_CRC_MISMATCH;
    }

    *out_hdr = hdr;
    if (out_payload) {
        *out_payload = payload;
    }
    if (out_consumed) {
        *out_consumed = total_len;
    }
    return KIRA_DROP_OK;
}

/* =========================================================================
 * Internal Session Helpers
 * ========================================================================= */

static void copy_str_clamped(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void copy_bytes_as_str(char *dst,
                              size_t dst_cap,
                              const uint8_t *src,
                              size_t src_len) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    if (!src || src_len == 0U) {
        dst[0] = '\0';
        return;
    }
    size_t len = src_len;
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void sanitize_peer_name(char *dst,
                               size_t dst_cap,
                               const uint8_t *src,
                               size_t src_len) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    size_t out_len = 0U;
    if (src && src_len > 0U) {
        for (size_t i = 0U; i < src_len && out_len + 1U < dst_cap; ++i) {
            unsigned char c = src[i];
            if (c < 0x20U || c == 0x7FU) {
                continue;
            }
            dst[out_len++] = (char)c;
        }
    }
    dst[out_len] = '\0';
    if (out_len == 0U) {
        copy_str_clamped(dst, dst_cap, "KiraPeer");
    }
}

static int encode_control_frame(uint8_t type,
                                uint16_t flags,
                                uint32_t transfer_id,
                                uint64_t offset,
                                const uint8_t *payload,
                                uint32_t payload_len,
                                uint8_t *out_frame,
                                size_t out_cap,
                                size_t *out_len) {
    kira_drop_frame_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type        = type;
    hdr.flags       = flags;
    hdr.transfer_id = transfer_id;
    hdr.offset      = offset;
    hdr.payload_len = payload_len;
    return kira_drop_frame_encode(&hdr, payload, out_frame, out_cap, out_len);
}

static void set_session_failed(kira_drop_session_t *sess,
                               kira_drop_err_t err,
                               const char *reason) {
    sess->state = KIRA_DROP_STATE_FAILED;
    sess->last_error = err;
    copy_str_clamped(sess->fail_reason, sizeof(sess->fail_reason),
                     reason ? reason : kira_drop_err_name(err));
}

/* =========================================================================
 * Session Lifecycle & Protocol Engine
 * ========================================================================= */

int kira_drop_session_init(kira_drop_session_t *sess,
                           kira_drop_role_t role,
                           uint32_t transfer_id,
                           const char *peer_name) {
    if (!sess) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (role != KIRA_DROP_ROLE_SENDER && role != KIRA_DROP_ROLE_RECEIVER) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }

    memset(sess, 0, sizeof(*sess));
    sess->transfer_id       = transfer_id;
    sess->role              = role;
    sess->state             = KIRA_DROP_STATE_IDLE;
    sess->chunk_size        = KIRA_DROP_DEFAULT_CHUNK_SIZE;
    sess->max_retries       = KIRA_DROP_DEFAULT_MAX_RETRY;
    sess->running_crc_state = kira_drop_crc32_init();
    sess->last_error        = KIRA_DROP_OK;

    sanitize_peer_name(sess->peer_name, sizeof(sess->peer_name),
                       (const uint8_t *)peer_name,
                       peer_name ? strlen(peer_name) : 0U);
    return KIRA_DROP_OK;
}

/* OFFER payload wire layout (fixed 20-byte prefix + variable peer + filename):
 *   [0..7]   uint64_t total_size
 *   [8..11]  uint32_t expected_file_crc32
 *   [12..15] uint32_t chunk_size
 *   [16..17] uint16_t peer_len
 *   [18..19] uint16_t filename_len
 *   [20..]   peer_name bytes (not NUL-terminated)
 *   [...]    filename bytes (not NUL-terminated)
 */
#define KIRA_DROP_OFFER_PREFIX_SIZE 20U

int kira_drop_sender_create_offer(kira_drop_session_t *sess,
                                  const char *filename,
                                  uint64_t total_size,
                                  uint32_t chunk_size,
                                  bool has_file_crc,
                                  uint32_t file_crc32,
                                  uint8_t *out_frame,
                                  size_t out_cap,
                                  size_t *out_len) {
    if (!sess || !filename || !out_frame) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->role != KIRA_DROP_ROLE_SENDER ||
        !kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_OFFER)) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }

    char clean_name[KIRA_DROP_MAX_FILENAME + 1U];
    int rc = kira_drop_sanitize_filename(filename, clean_name, sizeof(clean_name));
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    if (chunk_size == 0U) {
        chunk_size = KIRA_DROP_DEFAULT_CHUNK_SIZE;
    }
    if (chunk_size > KIRA_DROP_MAX_CHUNK_SIZE) {
        return KIRA_DROP_ERR_CHUNK_TOO_LARGE;
    }

    size_t peer_len = strlen(sess->peer_name);
    size_t name_len = strlen(clean_name);
    size_t payload_len = KIRA_DROP_OFFER_PREFIX_SIZE + peer_len + name_len;

    uint8_t payload[KIRA_DROP_OFFER_PREFIX_SIZE + KIRA_DROP_MAX_PEER_NAME + KIRA_DROP_MAX_FILENAME];
    put_be64(payload + 0U, total_size);
    put_be32(payload + 8U, has_file_crc ? file_crc32 : 0U);
    put_be32(payload + 12U, chunk_size);
    put_be16(payload + 16U, (uint16_t)peer_len);
    put_be16(payload + 18U, (uint16_t)name_len);
    if (peer_len > 0U) {
        memcpy(payload + KIRA_DROP_OFFER_PREFIX_SIZE, sess->peer_name, peer_len);
    }
    memcpy(payload + KIRA_DROP_OFFER_PREFIX_SIZE + peer_len, clean_name, name_len);

    uint16_t flags = has_file_crc ? KIRA_DROP_FLAG_HAS_FILE_CRC : KIRA_DROP_FLAG_NONE;
    rc = encode_control_frame((uint8_t)KIRA_DROP_FRAME_OFFER,
                              flags,
                              sess->transfer_id,
                              total_size,
                              payload,
                              (uint32_t)payload_len,
                              out_frame,
                              out_cap,
                              out_len);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    copy_str_clamped(sess->filename, sizeof(sess->filename), clean_name);
    sess->total_size            = total_size;
    sess->chunk_size            = chunk_size;
    sess->resume_offset         = 0U;
    sess->bytes_transferred     = 0U;
    sess->bytes_acked           = 0U;
    sess->has_expected_file_crc = has_file_crc;
    sess->expected_file_crc32   = has_file_crc ? file_crc32 : 0U;
    sess->state                 = KIRA_DROP_STATE_OFFER;
    sess->last_error            = KIRA_DROP_OK;
    return KIRA_DROP_OK;
}

int kira_drop_sender_handle_frame(kira_drop_session_t *sess,
                                  const uint8_t *wire_buf,
                                  size_t wire_len,
                                  size_t *out_consumed) {
    if (!sess || !wire_buf) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->role != KIRA_DROP_ROLE_SENDER) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }

    kira_drop_frame_header_t hdr;
    const uint8_t *payload = NULL;
    size_t consumed = 0U;
    int rc = kira_drop_frame_decode(wire_buf, wire_len, &hdr, &payload, &consumed);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }
    if (out_consumed) {
        *out_consumed = consumed;
    }

    if (hdr.transfer_id != sess->transfer_id) {
        sess->last_error = KIRA_DROP_ERR_TRANSFER_ID_MISMATCH;
        return KIRA_DROP_ERR_TRANSFER_ID_MISMATCH;
    }

    switch ((kira_drop_frame_type_t)hdr.type) {
        case KIRA_DROP_FRAME_ACCEPT:
            if (!kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_ACCEPTED)) {
                return KIRA_DROP_ERR_INVALID_STATE;
            }
            if (hdr.offset > sess->total_size) {
                return KIRA_DROP_ERR_SIZE_OVERFLOW;
            }
            sess->resume_offset     = hdr.offset;
            sess->bytes_transferred = hdr.offset;
            sess->bytes_acked       = hdr.offset;
            sess->state             = KIRA_DROP_STATE_ACCEPTED;
            sess->last_error        = KIRA_DROP_OK;
            return KIRA_DROP_OK;

        case KIRA_DROP_FRAME_REJECT:
            if (!kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_REJECTED)) {
                return KIRA_DROP_ERR_INVALID_STATE;
            }
            sess->state      = KIRA_DROP_STATE_REJECTED;
            sess->last_error = KIRA_DROP_ERR_REJECTED;
            copy_bytes_as_str(sess->fail_reason, sizeof(sess->fail_reason),
                              payload, (size_t)hdr.payload_len);
            if (sess->fail_reason[0] == '\0') {
                copy_str_clamped(sess->fail_reason, sizeof(sess->fail_reason), "Rejected by peer");
            }
            return KIRA_DROP_OK;

        case KIRA_DROP_FRAME_ACK:
            if (sess->state != KIRA_DROP_STATE_TRANSFERRING &&
                sess->state != KIRA_DROP_STATE_ACCEPTED) {
                return KIRA_DROP_ERR_INVALID_STATE;
            }
            if (hdr.offset > sess->total_size) {
                return KIRA_DROP_ERR_SIZE_OVERFLOW;
            }
            if (hdr.offset > sess->bytes_acked) {
                sess->bytes_acked = hdr.offset;
            }
            sess->last_error = KIRA_DROP_OK;
            return KIRA_DROP_OK;

        case KIRA_DROP_FRAME_RESUME:
            if (sess->state != KIRA_DROP_STATE_TRANSFERRING &&
                sess->state != KIRA_DROP_STATE_ACCEPTED) {
                return KIRA_DROP_ERR_INVALID_STATE;
            }
            if (hdr.offset > sess->total_size) {
                return KIRA_DROP_ERR_SIZE_OVERFLOW;
            }
            sess->retries++;
            if (sess->retries >= sess->max_retries) {
                set_session_failed(sess, KIRA_DROP_ERR_ABORTED, "Max RESUME retries exceeded");
                return KIRA_DROP_ERR_ABORTED;
            }
            sess->resume_offset     = hdr.offset;
            sess->bytes_transferred = hdr.offset;
            sess->bytes_acked       = hdr.offset;
            sess->last_error        = KIRA_DROP_OK;
            return KIRA_DROP_OK;

        case KIRA_DROP_FRAME_COMPLETE:
            if (!kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_COMPLETED)) {
                return KIRA_DROP_ERR_INVALID_STATE;
            }
            if (hdr.offset != sess->total_size) {
                return KIRA_DROP_ERR_OFFSET_MISMATCH;
            }
            sess->bytes_transferred = sess->total_size;
            sess->bytes_acked       = sess->total_size;
            sess->state             = KIRA_DROP_STATE_COMPLETED;
            sess->last_error        = KIRA_DROP_OK;
            return KIRA_DROP_OK;

        case KIRA_DROP_FRAME_ABORT: {
            if (!kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_FAILED)) {
                return KIRA_DROP_ERR_INVALID_STATE;
            }
            char reason[KIRA_DROP_MAX_REASON_LEN + 1U];
            copy_bytes_as_str(reason, sizeof(reason), payload, (size_t)hdr.payload_len);
            set_session_failed(sess, KIRA_DROP_ERR_ABORTED,
                               reason[0] != '\0' ? reason : "Aborted by peer");
            return KIRA_DROP_OK;
        }

        default:
            return KIRA_DROP_ERR_BAD_TYPE;
    }
}

int kira_drop_sender_next_chunk(kira_drop_session_t *sess,
                                const uint8_t *chunk_data,
                                size_t chunk_len,
                                uint8_t *out_frame,
                                size_t out_cap,
                                size_t *out_len) {
    if (!sess || !out_frame) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->role != KIRA_DROP_ROLE_SENDER) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }
    if (sess->state != KIRA_DROP_STATE_ACCEPTED &&
        sess->state != KIRA_DROP_STATE_TRANSFERRING) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }
    if (chunk_len > sess->chunk_size || chunk_len > KIRA_DROP_MAX_CHUNK_SIZE) {
        return KIRA_DROP_ERR_CHUNK_TOO_LARGE;
    }
    if (chunk_len > 0U && !chunk_data) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }

    uint64_t remaining = sess->total_size - sess->bytes_transferred;
    if ((uint64_t)chunk_len > remaining) {
        return KIRA_DROP_ERR_SIZE_OVERFLOW;
    }
    /* Non-zero remaining bytes require non-zero chunk_len. */
    if (remaining > 0U && chunk_len == 0U) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }

    uint64_t offset = sess->bytes_transferred;
    uint16_t flags = KIRA_DROP_FLAG_NONE;
    if (offset + (uint64_t)chunk_len == sess->total_size) {
        flags |= KIRA_DROP_FLAG_LAST_CHUNK;
    }
    if (sess->resume_offset > 0U) {
        flags |= KIRA_DROP_FLAG_RESUME;
    }

    kira_drop_frame_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type        = (uint8_t)KIRA_DROP_FRAME_DATA;
    hdr.flags       = flags;
    hdr.transfer_id = sess->transfer_id;
    hdr.offset      = offset;
    hdr.payload_len = (uint32_t)chunk_len;

    int rc = kira_drop_frame_encode(&hdr, chunk_data, out_frame, out_cap, out_len);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    sess->state = KIRA_DROP_STATE_TRANSFERRING;
    sess->bytes_transferred += (uint64_t)chunk_len;
    sess->chunks_processed++;
    sess->last_error = KIRA_DROP_OK;
    return KIRA_DROP_OK;
}

int kira_drop_receiver_handle_offer(kira_drop_session_t *sess,
                                    const uint8_t *wire_buf,
                                    size_t wire_len,
                                    size_t *out_consumed) {
    if (!sess || !wire_buf) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->role != KIRA_DROP_ROLE_RECEIVER ||
        !kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_OFFER)) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }

    kira_drop_frame_header_t hdr;
    const uint8_t *payload = NULL;
    size_t consumed = 0U;
    int rc = kira_drop_frame_decode(wire_buf, wire_len, &hdr, &payload, &consumed);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }
    if (out_consumed) {
        *out_consumed = consumed;
    }

    if (hdr.type != (uint8_t)KIRA_DROP_FRAME_OFFER) {
        return KIRA_DROP_ERR_BAD_TYPE;
    }
    if (hdr.payload_len < KIRA_DROP_OFFER_PREFIX_SIZE || !payload) {
        return KIRA_DROP_ERR_TRUNCATED;
    }

    uint64_t total_size     = get_be64(payload + 0U);
    uint32_t file_crc32     = get_be32(payload + 8U);
    uint32_t chunk_size     = get_be32(payload + 12U);
    uint16_t peer_len       = get_be16(payload + 16U);
    uint16_t filename_len   = get_be16(payload + 18U);

    if ((size_t)KIRA_DROP_OFFER_PREFIX_SIZE + (size_t)peer_len + (size_t)filename_len !=
        (size_t)hdr.payload_len) {
        return KIRA_DROP_ERR_TRUNCATED;
    }
    if (chunk_size == 0U || chunk_size > KIRA_DROP_MAX_CHUNK_SIZE) {
        return KIRA_DROP_ERR_CHUNK_TOO_LARGE;
    }
    if (filename_len == 0U || filename_len > KIRA_DROP_MAX_FILENAME) {
        return KIRA_DROP_ERR_UNSAFE_FILENAME;
    }

    /* Extract raw filename and check for embedded NULs or path traversal. */
    const uint8_t *peer_ptr = payload + KIRA_DROP_OFFER_PREFIX_SIZE;
    const uint8_t *name_ptr = peer_ptr + peer_len;
    for (size_t i = 0U; i < (size_t)filename_len; ++i) {
        if (name_ptr[i] == 0U) {
            return KIRA_DROP_ERR_UNSAFE_FILENAME;
        }
    }

    char raw_name[KIRA_DROP_MAX_FILENAME + 1U];
    memcpy(raw_name, name_ptr, (size_t)filename_len);
    raw_name[filename_len] = '\0';

    char clean_name[KIRA_DROP_MAX_FILENAME + 1U];
    rc = kira_drop_sanitize_filename(raw_name, clean_name, sizeof(clean_name));
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    sess->transfer_id           = hdr.transfer_id;
    sess->total_size            = total_size;
    sess->chunk_size            = chunk_size;
    sess->resume_offset         = 0U;
    sess->bytes_transferred     = 0U;
    sess->bytes_acked           = 0U;
    sess->has_expected_file_crc = (hdr.flags & KIRA_DROP_FLAG_HAS_FILE_CRC) != 0U;
    sess->expected_file_crc32   = sess->has_expected_file_crc ? file_crc32 : 0U;
    sess->running_crc_state     = kira_drop_crc32_init();

    sanitize_peer_name(sess->peer_name, sizeof(sess->peer_name), peer_ptr, (size_t)peer_len);
    copy_str_clamped(sess->filename, sizeof(sess->filename), clean_name);

    sess->state      = KIRA_DROP_STATE_OFFER;
    sess->last_error = KIRA_DROP_OK;
    return KIRA_DROP_OK;
}

int kira_drop_receiver_accept(kira_drop_session_t *sess,
                              uint64_t resume_offset,
                              uint8_t *out_frame,
                              size_t out_cap,
                              size_t *out_len) {
    if (!sess || !out_frame) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->role != KIRA_DROP_ROLE_RECEIVER ||
        !kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_ACCEPTED)) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }
    if (resume_offset > sess->total_size) {
        return KIRA_DROP_ERR_SIZE_OVERFLOW;
    }

    uint16_t flags = (resume_offset > 0U) ? KIRA_DROP_FLAG_RESUME : KIRA_DROP_FLAG_NONE;
    int rc = encode_control_frame((uint8_t)KIRA_DROP_FRAME_ACCEPT,
                                  flags,
                                  sess->transfer_id,
                                  resume_offset,
                                  NULL,
                                  0U,
                                  out_frame,
                                  out_cap,
                                  out_len);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    sess->resume_offset     = resume_offset;
    sess->bytes_transferred = resume_offset;
    sess->bytes_acked       = resume_offset;
    sess->state             = KIRA_DROP_STATE_ACCEPTED;
    sess->last_error        = KIRA_DROP_OK;
    return KIRA_DROP_OK;
}

int kira_drop_receiver_reject(kira_drop_session_t *sess,
                              const char *reason,
                              uint8_t *out_frame,
                              size_t out_cap,
                              size_t *out_len) {
    if (!sess || !out_frame) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->role != KIRA_DROP_ROLE_RECEIVER ||
        !kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_REJECTED)) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }

    const char *msg = (reason && reason[0] != '\0') ? reason : "Declined by user";
    size_t msg_len = strlen(msg);
    if (msg_len > KIRA_DROP_MAX_REASON_LEN) {
        msg_len = KIRA_DROP_MAX_REASON_LEN;
    }

    int rc = encode_control_frame((uint8_t)KIRA_DROP_FRAME_REJECT,
                                  KIRA_DROP_FLAG_NONE,
                                  sess->transfer_id,
                                  0U,
                                  (const uint8_t *)msg,
                                  (uint32_t)msg_len,
                                  out_frame,
                                  out_cap,
                                  out_len);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    sess->state      = KIRA_DROP_STATE_REJECTED;
    sess->last_error = KIRA_DROP_ERR_REJECTED;
    copy_str_clamped(sess->fail_reason, sizeof(sess->fail_reason), msg);
    return KIRA_DROP_OK;
}

int kira_drop_receiver_handle_data(kira_drop_session_t *sess,
                                   const uint8_t *wire_buf,
                                   size_t wire_len,
                                   uint8_t *out_chunk_buf,
                                   size_t out_chunk_cap,
                                   uint64_t *out_offset,
                                   size_t *out_chunk_len,
                                   uint8_t *out_reply_frame,
                                   size_t out_reply_cap,
                                   size_t *out_reply_len) {
    if (out_chunk_len) {
        *out_chunk_len = 0U;
    }
    if (out_reply_len) {
        *out_reply_len = 0U;
    }
    if (!sess || !wire_buf) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->role != KIRA_DROP_ROLE_RECEIVER) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }
    if (sess->state != KIRA_DROP_STATE_ACCEPTED &&
        sess->state != KIRA_DROP_STATE_TRANSFERRING) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }

    kira_drop_frame_header_t hdr;
    const uint8_t *payload = NULL;
    size_t consumed = 0U;
    int rc = kira_drop_frame_decode(wire_buf, wire_len, &hdr, &payload, &consumed);

    if (rc == KIRA_DROP_ERR_CRC_MISMATCH) {
        uint32_t frame_tid = get_be32(wire_buf + 8U);
        if (frame_tid != sess->transfer_id) {
            sess->last_error = KIRA_DROP_ERR_TRANSFER_ID_MISMATCH;
            return KIRA_DROP_ERR_TRANSFER_ID_MISMATCH;
        }
        sess->crc_errors++;
        sess->last_error = KIRA_DROP_ERR_CRC_MISMATCH;
        if (sess->crc_errors >= sess->max_retries) {
            set_session_failed(sess, KIRA_DROP_ERR_CRC_MISMATCH, "Max CRC retries exceeded");
            if (out_reply_frame && out_reply_cap >= KIRA_DROP_HEADER_SIZE) {
                const char *msg = "Max CRC retries exceeded";
                (void)encode_control_frame((uint8_t)KIRA_DROP_FRAME_ABORT,
                                           KIRA_DROP_FLAG_NONE,
                                           sess->transfer_id,
                                           sess->bytes_transferred,
                                           (const uint8_t *)msg,
                                           (uint32_t)strlen(msg),
                                           out_reply_frame,
                                           out_reply_cap,
                                           out_reply_len);
            }
        } else if (out_reply_frame && out_reply_cap >= KIRA_DROP_HEADER_SIZE) {
            (void)encode_control_frame((uint8_t)KIRA_DROP_FRAME_RESUME,
                                       KIRA_DROP_FLAG_RESUME,
                                       sess->transfer_id,
                                       sess->bytes_transferred,
                                       NULL,
                                       0U,
                                       out_reply_frame,
                                       out_reply_cap,
                                       out_reply_len);
        }
        return KIRA_DROP_ERR_CRC_MISMATCH;
    }

    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    if (hdr.transfer_id != sess->transfer_id) {
        sess->last_error = KIRA_DROP_ERR_TRANSFER_ID_MISMATCH;
        return KIRA_DROP_ERR_TRANSFER_ID_MISMATCH;
    }

    if (hdr.type == (uint8_t)KIRA_DROP_FRAME_ABORT) {
        char reason[KIRA_DROP_MAX_REASON_LEN + 1U];
        copy_bytes_as_str(reason, sizeof(reason), payload, (size_t)hdr.payload_len);
        set_session_failed(sess, KIRA_DROP_ERR_ABORTED,
                           reason[0] != '\0' ? reason : "Aborted by sender");
        return KIRA_DROP_ERR_ABORTED;
    }

    if (hdr.type != (uint8_t)KIRA_DROP_FRAME_DATA) {
        return KIRA_DROP_ERR_BAD_TYPE;
    }

    if (hdr.offset != sess->bytes_transferred) {
        sess->retries++;
        sess->last_error = KIRA_DROP_ERR_OFFSET_MISMATCH;
        if (sess->retries >= sess->max_retries) {
            set_session_failed(sess, KIRA_DROP_ERR_OFFSET_MISMATCH, "Max offset retries exceeded");
            if (out_reply_frame && out_reply_cap >= KIRA_DROP_HEADER_SIZE) {
                const char *msg = "Max offset retries exceeded";
                (void)encode_control_frame((uint8_t)KIRA_DROP_FRAME_ABORT,
                                           KIRA_DROP_FLAG_NONE,
                                           sess->transfer_id,
                                           sess->bytes_transferred,
                                           (const uint8_t *)msg,
                                           (uint32_t)strlen(msg),
                                           out_reply_frame,
                                           out_reply_cap,
                                           out_reply_len);
            }
        } else if (out_reply_frame && out_reply_cap >= KIRA_DROP_HEADER_SIZE) {
            (void)encode_control_frame((uint8_t)KIRA_DROP_FRAME_RESUME,
                                       KIRA_DROP_FLAG_RESUME,
                                       sess->transfer_id,
                                       sess->bytes_transferred,
                                       NULL,
                                       0U,
                                       out_reply_frame,
                                       out_reply_cap,
                                       out_reply_len);
        }
        return KIRA_DROP_ERR_OFFSET_MISMATCH;
    }

    if (hdr.payload_len > sess->chunk_size) {
        sess->last_error = KIRA_DROP_ERR_CHUNK_TOO_LARGE;
        return KIRA_DROP_ERR_CHUNK_TOO_LARGE;
    }

    uint64_t remaining = sess->total_size - sess->bytes_transferred;
    if ((uint64_t)hdr.payload_len > remaining) {
        sess->last_error = KIRA_DROP_ERR_SIZE_OVERFLOW;
        return KIRA_DROP_ERR_SIZE_OVERFLOW;
    }
    if (remaining > 0U && hdr.payload_len == 0U) {
        sess->last_error = KIRA_DROP_ERR_INVALID_ARG;
        return KIRA_DROP_ERR_INVALID_ARG;
    }

    if (out_chunk_buf && hdr.payload_len > 0U) {
        if (out_chunk_cap < (size_t)hdr.payload_len) {
            return KIRA_DROP_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_chunk_buf, payload, (size_t)hdr.payload_len);
    }

    sess->state = KIRA_DROP_STATE_TRANSFERRING;

    if (sess->resume_offset == 0U && hdr.payload_len > 0U) {
        sess->running_crc_state =
            kira_drop_crc32_update(sess->running_crc_state, payload, (size_t)hdr.payload_len);
    }

    if (out_offset) {
        *out_offset = hdr.offset;
    }
    if (out_chunk_len) {
        *out_chunk_len = (size_t)hdr.payload_len;
    }

    sess->bytes_transferred += (uint64_t)hdr.payload_len;
    sess->bytes_acked        = sess->bytes_transferred;
    sess->chunks_processed++;

    if (sess->bytes_transferred == sess->total_size) {
        if (sess->has_expected_file_crc && sess->resume_offset == 0U) {
            uint32_t final_crc = kira_drop_crc32_final(sess->running_crc_state);
            if (final_crc != sess->expected_file_crc32) {
                set_session_failed(sess, KIRA_DROP_ERR_CRC_MISMATCH, "Whole-file CRC32 mismatch");
                if (out_reply_frame && out_reply_cap >= KIRA_DROP_HEADER_SIZE) {
                    const char *msg = "Whole-file CRC32 mismatch";
                    (void)encode_control_frame((uint8_t)KIRA_DROP_FRAME_ABORT,
                                               KIRA_DROP_FLAG_NONE,
                                               sess->transfer_id,
                                               sess->bytes_transferred,
                                               (const uint8_t *)msg,
                                               (uint32_t)strlen(msg),
                                               out_reply_frame,
                                               out_reply_cap,
                                               out_reply_len);
                }
                return KIRA_DROP_ERR_CRC_MISMATCH;
            }
        }

        sess->state      = KIRA_DROP_STATE_COMPLETED;
        sess->last_error = KIRA_DROP_OK;
        if (out_reply_frame) {
            rc = encode_control_frame((uint8_t)KIRA_DROP_FRAME_COMPLETE,
                                      KIRA_DROP_FLAG_NONE,
                                      sess->transfer_id,
                                      sess->total_size,
                                      NULL,
                                      0U,
                                      out_reply_frame,
                                      out_reply_cap,
                                      out_reply_len);
            if (rc != KIRA_DROP_OK) {
                return rc;
            }
        }
    } else {
        sess->last_error = KIRA_DROP_OK;
        if (out_reply_frame) {
            rc = encode_control_frame((uint8_t)KIRA_DROP_FRAME_ACK,
                                      KIRA_DROP_FLAG_NONE,
                                      sess->transfer_id,
                                      sess->bytes_transferred,
                                      NULL,
                                      0U,
                                      out_reply_frame,
                                      out_reply_cap,
                                      out_reply_len);
            if (rc != KIRA_DROP_OK) {
                return rc;
            }
        }
    }

    return KIRA_DROP_OK;
}

int kira_drop_session_request_resume(kira_drop_session_t *sess,
                                     uint64_t resume_offset,
                                     uint8_t *out_frame,
                                     size_t out_cap,
                                     size_t *out_len) {
    if (!sess || !out_frame) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (sess->state != KIRA_DROP_STATE_ACCEPTED &&
        sess->state != KIRA_DROP_STATE_TRANSFERRING) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }
    if (resume_offset > sess->total_size) {
        return KIRA_DROP_ERR_SIZE_OVERFLOW;
    }

    int rc = encode_control_frame((uint8_t)KIRA_DROP_FRAME_RESUME,
                                  KIRA_DROP_FLAG_RESUME,
                                  sess->transfer_id,
                                  resume_offset,
                                  NULL,
                                  0U,
                                  out_frame,
                                  out_cap,
                                  out_len);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    sess->resume_offset     = resume_offset;
    sess->bytes_transferred = resume_offset;
    sess->bytes_acked       = resume_offset;
    if (resume_offset == 0U) {
        sess->running_crc_state = kira_drop_crc32_init();
    }
    sess->retries++;
    sess->last_error        = KIRA_DROP_OK;
    return KIRA_DROP_OK;
}

int kira_drop_session_abort(kira_drop_session_t *sess,
                            const char *reason,
                            uint8_t *out_frame,
                            size_t out_cap,
                            size_t *out_len) {
    if (!sess || !out_frame) {
        return KIRA_DROP_ERR_INVALID_ARG;
    }
    if (!kira_drop_state_can_transition(sess->state, KIRA_DROP_STATE_FAILED)) {
        return KIRA_DROP_ERR_INVALID_STATE;
    }

    const char *msg = (reason && reason[0] != '\0') ? reason : "Transfer aborted";
    size_t msg_len = strlen(msg);
    if (msg_len > KIRA_DROP_MAX_REASON_LEN) {
        msg_len = KIRA_DROP_MAX_REASON_LEN;
    }

    int rc = encode_control_frame((uint8_t)KIRA_DROP_FRAME_ABORT,
                                  KIRA_DROP_FLAG_NONE,
                                  sess->transfer_id,
                                  sess->bytes_transferred,
                                  (const uint8_t *)msg,
                                  (uint32_t)msg_len,
                                  out_frame,
                                  out_cap,
                                  out_len);
    if (rc != KIRA_DROP_OK) {
        sess->last_error = (kira_drop_err_t)rc;
        return rc;
    }

    set_session_failed(sess, KIRA_DROP_ERR_ABORTED, msg);
    return KIRA_DROP_OK;
}

double kira_drop_session_progress(const kira_drop_session_t *sess) {
    if (!sess) {
        return 0.0;
    }
    if (sess->total_size == 0U) {
        return (sess->state == KIRA_DROP_STATE_COMPLETED) ? 100.0 : 0.0;
    }
    if (sess->bytes_transferred >= sess->total_size) {
        return 100.0;
    }
    return ((double)sess->bytes_transferred * 100.0) / (double)sess->total_size;
}

int kira_drop_format_status(const kira_drop_session_t *sess,
                            char *buf,
                            size_t buf_cap) {
    if (!sess || !buf || buf_cap == 0U) {
        return -1;
    }
    double pct = kira_drop_session_progress(sess);
    int n = snprintf(buf, buf_cap,
                     "KiraDrop[%s #%u %s] %s (%llu/%llu B, %.1f%%)",
                     (sess->role == KIRA_DROP_ROLE_SENDER) ? "TX" : "RX",
                     (unsigned)sess->transfer_id,
                     kira_drop_state_name(sess->state),
                     sess->filename[0] != '\0' ? sess->filename : "<none>",
                     (unsigned long long)sess->bytes_transferred,
                     (unsigned long long)sess->total_size,
                     pct);
    if (n < 0) {
        return -1;
    }
    return n;
}
