#include "kira_adb.h"

#include <string.h>

/*
 * Contract: kira_adb_module
 *   requires:   non-NULL frame/header/decoder pointers and bounded payload lengths.
 *   ensures:    validates ADB header magic, length bounds, and payload checksums fail-closed.
 *   terminates: linear scan of bounded payload or stream input.
 *   effects:    updates caller-provided header/message/decoder buffers only.
 */

/* -------------------------------------------------------------------------
 * Internal Little-Endian Wire Helpers & Input Validation
 * ------------------------------------------------------------------------- */

static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static bool is_shell_metachar(unsigned char c, bool allow_semicolon) {
    if (c == ';') {
        return !allow_semicolon;
    }
    switch (c) {
        case '|':
        case '&':
        case '`':
        case '$':
        case '(':
        case ')':
        case '<':
        case '>':
        case '\\':
        case '\'':
        case '"':
        case '!':
        case '*':
        case '?':
        case '[':
        case ']':
        case '{':
        case '}':
            return true;
        default:
            return false;
    }
}

/*
 * Contract: validate_adb_string
 *   requires:   s != NULL, max_len > 0.
 *   ensures:    rejects empty strings, control chars (<0x20, 0x7F), shell metachars,
 *               and strings exceeding max_len; writes *out_len on KIRA_ADB_OK.
 *   terminates: O(min(strlen(s), max_len)).
 *   effects:    writes *out_len if non-NULL.
 */
static int validate_adb_string(const char *s,
                               size_t max_len,
                               bool allow_semicolon,
                               size_t *out_len) {
    if (s == NULL || s[0] == '\0') {
        return KIRA_ADB_ERR_ARGS;
    }
    size_t len = 0U;
    while (s[len] != '\0') {
        if (len >= max_len) {
            return KIRA_ADB_ERR_PAYLOAD_TOO_LARGE;
        }
        unsigned char c = (unsigned char)s[len];
        if (c < 0x20U || c == 0x7FU || is_shell_metachar(c, allow_semicolon)) {
            return KIRA_ADB_ERR_ARGS;
        }
        len++;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return KIRA_ADB_OK;
}

/* -------------------------------------------------------------------------
 * Utility & Validation Functions
 * ------------------------------------------------------------------------- */

const char *kira_adb_strerror(int err) {
    switch (err) {
        case KIRA_ADB_OK:                    return "OK";
        case KIRA_ADB_ERR_ARGS:              return "Invalid arguments";
        case KIRA_ADB_ERR_BUF_TOO_SMALL:     return "Output buffer too small";
        case KIRA_ADB_ERR_INCOMPLETE:        return "Incomplete ADB frame";
        case KIRA_ADB_ERR_BAD_COMMAND:       return "Unknown ADB command";
        case KIRA_ADB_ERR_BAD_MAGIC:         return "Invalid ADB header magic";
        case KIRA_ADB_ERR_BAD_CHECKSUM:      return "Payload checksum mismatch";
        case KIRA_ADB_ERR_PAYLOAD_TOO_LARGE: return "Payload exceeds maximum limit";
        case KIRA_ADB_ERR_OVERFLOW:          return "Integer overflow in frame size";
        case KIRA_ADB_ERR_PROTOCOL:          return "ADB protocol constraint violated";
        default:                             return "Unknown error";
    }
}

bool kira_adb_command_is_valid(uint32_t command) {
    switch (command) {
        case KIRA_ADB_CMD_SYNC:
        case KIRA_ADB_CMD_CNXN:
        case KIRA_ADB_CMD_AUTH:
        case KIRA_ADB_CMD_OPEN:
        case KIRA_ADB_CMD_OKAY:
        case KIRA_ADB_CMD_CLSE:
        case KIRA_ADB_CMD_WRTE:
            return true;
        default:
            return false;
    }
}

const char *kira_adb_command_name(uint32_t command) {
    switch (command) {
        case KIRA_ADB_CMD_SYNC: return "SYNC";
        case KIRA_ADB_CMD_CNXN: return "CNXN";
        case KIRA_ADB_CMD_AUTH: return "AUTH";
        case KIRA_ADB_CMD_OPEN: return "OPEN";
        case KIRA_ADB_CMD_OKAY: return "OKAY";
        case KIRA_ADB_CMD_CLSE: return "CLSE";
        case KIRA_ADB_CMD_WRTE: return "WRTE";
        default:                return "UNKNOWN";
    }
}

uint32_t kira_adb_command_magic(uint32_t command) {
    return command ^ KIRA_ADB_MAGIC_MASK;
}

uint32_t kira_adb_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0U;
    if (data == NULL || len == 0U) {
        return 0U;
    }
    for (size_t i = 0U; i < len; ++i) {
        sum += (uint32_t)data[i];
    }
    return sum;
}

/*
 * Contract: kira_adb_header_init
 *   requires:   hdr != NULL; payload != NULL when payload_len > 0.
 *   ensures:    validates command and payload_len <= KIRA_ADB_MAXDATA_MAX without overflow.
 *   terminates: O(payload_len).
 *   effects:    writes *hdr on KIRA_ADB_OK.
 */
int kira_adb_header_init(kira_adb_header_t *hdr,
                         uint32_t command,
                         uint32_t arg0,
                         uint32_t arg1,
                         const uint8_t *payload,
                         size_t payload_len) {
    if (hdr == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (payload == NULL && payload_len > 0U) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (!kira_adb_command_is_valid(command)) {
        return KIRA_ADB_ERR_BAD_COMMAND;
    }
    if (payload_len > (size_t)UINT32_MAX ||
        payload_len > SIZE_MAX - KIRA_ADB_HEADER_SIZE) {
        return KIRA_ADB_ERR_OVERFLOW;
    }
    if (payload_len > (size_t)KIRA_ADB_MAXDATA_MAX) {
        return KIRA_ADB_ERR_PAYLOAD_TOO_LARGE;
    }

    hdr->command     = command;
    hdr->arg0        = arg0;
    hdr->arg1        = arg1;
    hdr->data_length = (uint32_t)payload_len;
    hdr->data_check  = kira_adb_checksum(payload, payload_len);
    hdr->magic       = kira_adb_command_magic(command);
    return KIRA_ADB_OK;
}

/*
 * Contract: kira_adb_header_validate
 *   requires:   hdr != NULL.
 *   ensures:    returns KIRA_ADB_OK iff command, magic (command ^ 0xFFFFFFFF), and
 *               data_length <= KIRA_ADB_MAXDATA_MAX are valid.
 *   terminates: O(1).
 *   effects:    none (read-only).
 */
int kira_adb_header_validate(const kira_adb_header_t *hdr) {
    if (hdr == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (!kira_adb_command_is_valid(hdr->command)) {
        return KIRA_ADB_ERR_BAD_COMMAND;
    }
    if (hdr->magic != kira_adb_command_magic(hdr->command)) {
        return KIRA_ADB_ERR_BAD_MAGIC;
    }
    if (hdr->data_length > KIRA_ADB_MAXDATA_MAX) {
        return KIRA_ADB_ERR_PAYLOAD_TOO_LARGE;
    }
    return KIRA_ADB_OK;
}

/*
 * Contract: kira_adb_verify_payload
 *   requires:   hdr != NULL; payload != NULL when payload_len > 0.
 *   ensures:    verifies payload_len == hdr->data_length <= KIRA_ADB_MAXDATA_MAX and checksum.
 *   terminates: O(payload_len).
 *   effects:    none (read-only).
 */
int kira_adb_verify_payload(const kira_adb_header_t *hdr,
                            const uint8_t *payload,
                            size_t payload_len) {
    if (hdr == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (payload == NULL && payload_len > 0U) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (hdr->data_length > KIRA_ADB_MAXDATA_MAX) {
        return KIRA_ADB_ERR_PAYLOAD_TOO_LARGE;
    }
    if (payload_len != (size_t)hdr->data_length) {
        return KIRA_ADB_ERR_INCOMPLETE;
    }
    uint32_t computed = kira_adb_checksum(payload, payload_len);
    if (computed != hdr->data_check) {
        return KIRA_ADB_ERR_BAD_CHECKSUM;
    }
    return KIRA_ADB_OK;
}

/* -------------------------------------------------------------------------
 * Header & Frame Codec
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_adb_encode_header
 *   requires:   hdr != NULL, out_buf != NULL (at least KIRA_ADB_HEADER_SIZE bytes).
 *   ensures:    validates *hdr and serializes 24-byte little-endian header into out_buf.
 *   terminates: O(1).
 *   effects:    writes out_buf[0..23].
 */
int kira_adb_encode_header(const kira_adb_header_t *hdr,
                           uint8_t out_buf[KIRA_ADB_HEADER_SIZE]) {
    if (hdr == NULL || out_buf == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    int rc = kira_adb_header_validate(hdr);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }

    write_le32(out_buf + 0U,  hdr->command);
    write_le32(out_buf + 4U,  hdr->arg0);
    write_le32(out_buf + 8U,  hdr->arg1);
    write_le32(out_buf + 12U, hdr->data_length);
    write_le32(out_buf + 16U, hdr->data_check);
    write_le32(out_buf + 20U, hdr->magic);
    return KIRA_ADB_OK;
}

/*
 * Contract: kira_adb_decode_header
 *   requires:   in_buf != NULL, out_hdr != NULL.
 *   ensures:    rejects truncated (< KIRA_ADB_HEADER_SIZE) or invalid headers fail-closed.
 *   terminates: O(1).
 *   effects:    writes *out_hdr on KIRA_ADB_OK.
 */
int kira_adb_decode_header(const uint8_t *in_buf,
                           size_t in_len,
                           kira_adb_header_t *out_hdr) {
    if (in_buf == NULL || out_hdr == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (in_len < KIRA_ADB_HEADER_SIZE) {
        return KIRA_ADB_ERR_INCOMPLETE;
    }

    kira_adb_header_t hdr;
    hdr.command     = read_le32(in_buf + 0U);
    hdr.arg0        = read_le32(in_buf + 4U);
    hdr.arg1        = read_le32(in_buf + 8U);
    hdr.data_length = read_le32(in_buf + 12U);
    hdr.data_check  = read_le32(in_buf + 16U);
    hdr.magic       = read_le32(in_buf + 20U);

    int rc = kira_adb_header_validate(&hdr);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }

    *out_hdr = hdr;
    return KIRA_ADB_OK;
}

/*
 * Contract: kira_adb_encode_frame
 *   requires:   out_buf != NULL; payload != NULL when payload_len > 0.
 *   ensures:    checks integer overflow, KIRA_ADB_MAXDATA_MAX, and out_cap before writing.
 *   terminates: O(payload_len).
 *   effects:    writes out_buf[0..total_len-1] and *out_written if non-NULL.
 */
int kira_adb_encode_frame(uint32_t command,
                          uint32_t arg0,
                          uint32_t arg1,
                          const uint8_t *payload,
                          size_t payload_len,
                          uint8_t *out_buf,
                          size_t out_cap,
                          size_t *out_written) {
    if (out_buf == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (payload == NULL && payload_len > 0U) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (payload_len > (size_t)UINT32_MAX ||
        payload_len > SIZE_MAX - KIRA_ADB_HEADER_SIZE) {
        return KIRA_ADB_ERR_OVERFLOW;
    }
    if (payload_len > (size_t)KIRA_ADB_MAXDATA_MAX) {
        return KIRA_ADB_ERR_PAYLOAD_TOO_LARGE;
    }

    size_t total_len = KIRA_ADB_HEADER_SIZE + payload_len;
    if (out_cap < total_len) {
        return KIRA_ADB_ERR_BUF_TOO_SMALL;
    }

    kira_adb_header_t hdr;
    int rc = kira_adb_header_init(&hdr, command, arg0, arg1, payload, payload_len);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }

    rc = kira_adb_encode_header(&hdr, out_buf);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }

    if (payload_len > 0U) {
        memcpy(out_buf + KIRA_ADB_HEADER_SIZE, payload, payload_len);
    }

    if (out_written != NULL) {
        *out_written = total_len;
    }
    return KIRA_ADB_OK;
}

/*
 * Contract: kira_adb_decode_frame
 *   requires:   in_buf != NULL, out_msg != NULL.
 *   ensures:    decodes header, enforces effective_max and in_len bounds without overflow,
 *               verifies payload checksum, and populates *out_msg.
 *   terminates: O(hdr.data_length).
 *   effects:    writes *out_msg and *out_consumed if non-NULL.
 */
int kira_adb_decode_frame(const uint8_t *in_buf,
                          size_t in_len,
                          size_t max_payload,
                          kira_adb_message_t *out_msg,
                          size_t *out_consumed) {
    if (in_buf == NULL || out_msg == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }

    kira_adb_header_t hdr;
    int rc = kira_adb_decode_header(in_buf, in_len, &hdr);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }

    size_t data_len = (size_t)hdr.data_length;
    size_t effective_max = (max_payload > 0U && max_payload < (size_t)KIRA_ADB_MAXDATA_MAX)
                               ? max_payload
                               : (size_t)KIRA_ADB_MAXDATA_MAX;
    if (data_len > effective_max) {
        return KIRA_ADB_ERR_PAYLOAD_TOO_LARGE;
    }
    if (data_len > SIZE_MAX - KIRA_ADB_HEADER_SIZE) {
        return KIRA_ADB_ERR_OVERFLOW;
    }

    size_t total_len = KIRA_ADB_HEADER_SIZE + data_len;
    if (in_len < total_len) {
        return KIRA_ADB_ERR_INCOMPLETE;
    }

    const uint8_t *payload = (data_len > 0U) ? (in_buf + KIRA_ADB_HEADER_SIZE) : NULL;
    rc = kira_adb_verify_payload(&hdr, payload, data_len);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }

    out_msg->header  = hdr;
    out_msg->payload = payload;
    if (out_consumed != NULL) {
        *out_consumed = total_len;
    }
    return KIRA_ADB_OK;
}

/* -------------------------------------------------------------------------
 * Standard ADB Command Frame Builders
 * ------------------------------------------------------------------------- */

int kira_adb_build_cnxn(uint32_t version,
                        uint32_t maxdata,
                        const char *system_identity,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    size_t id_len = 0U;
    int rc = validate_adb_string(system_identity, (size_t)KIRA_ADB_MAXDATA_V1, true, &id_len);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }
    if (maxdata == 0U || maxdata > KIRA_ADB_MAXDATA_MAX) {
        return KIRA_ADB_ERR_PROTOCOL;
    }
    return kira_adb_encode_frame(KIRA_ADB_CMD_CNXN, version, maxdata,
                                 (const uint8_t *)system_identity, id_len,
                                 out_buf, out_cap, out_written);
}

int kira_adb_build_auth(uint32_t auth_type,
                        const uint8_t *data,
                        size_t data_len,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    if (auth_type != KIRA_ADB_AUTH_TOKEN &&
        auth_type != KIRA_ADB_AUTH_SIGNATURE &&
        auth_type != KIRA_ADB_AUTH_RSAPUBLICKEY) {
        return KIRA_ADB_ERR_PROTOCOL;
    }
    return kira_adb_encode_frame(KIRA_ADB_CMD_AUTH, auth_type, 0U,
                                 data, data_len,
                                 out_buf, out_cap, out_written);
}

int kira_adb_build_open(uint32_t local_id,
                        const char *destination,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    if (local_id == 0U) {
        return KIRA_ADB_ERR_PROTOCOL;
    }
    size_t raw_len = 0U;
    int rc = validate_adb_string(destination, (size_t)KIRA_ADB_MAXDATA_V1 - 1U, false, &raw_len);
    if (rc != KIRA_ADB_OK) {
        return rc;
    }
    /* Per ADB protocol spec, OPEN payload is a NUL-terminated service string */
    size_t dest_len = raw_len + 1U;
    return kira_adb_encode_frame(KIRA_ADB_CMD_OPEN, local_id, 0U,
                                 (const uint8_t *)destination, dest_len,
                                 out_buf, out_cap, out_written);
}

int kira_adb_build_okay(uint32_t local_id,
                        uint32_t remote_id,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    if (local_id == 0U || remote_id == 0U) {
        return KIRA_ADB_ERR_PROTOCOL;
    }
    return kira_adb_encode_frame(KIRA_ADB_CMD_OKAY, local_id, remote_id,
                                 NULL, 0U,
                                 out_buf, out_cap, out_written);
}

int kira_adb_build_wrte(uint32_t local_id,
                        uint32_t remote_id,
                        const uint8_t *data,
                        size_t data_len,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    if (local_id == 0U || remote_id == 0U) {
        return KIRA_ADB_ERR_PROTOCOL;
    }
    return kira_adb_encode_frame(KIRA_ADB_CMD_WRTE, local_id, remote_id,
                                 data, data_len,
                                 out_buf, out_cap, out_written);
}

int kira_adb_build_clse(uint32_t local_id,
                        uint32_t remote_id,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    if (remote_id == 0U) {
        return KIRA_ADB_ERR_PROTOCOL;
    }
    return kira_adb_encode_frame(KIRA_ADB_CMD_CLSE, local_id, remote_id,
                                 NULL, 0U,
                                 out_buf, out_cap, out_written);
}

int kira_adb_build_sync(uint32_t online,
                        uint32_t sequence,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    return kira_adb_encode_frame(KIRA_ADB_CMD_SYNC, online, sequence,
                                 NULL, 0U,
                                 out_buf, out_cap, out_written);
}

/* -------------------------------------------------------------------------
 * Incremental Byte-Stream Decoder
 * ------------------------------------------------------------------------- */

int kira_adb_stream_init(kira_adb_stream_decoder_t *dec,
                         uint8_t *payload_buf,
                         size_t payload_cap) {
    if (dec == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (payload_buf == NULL && payload_cap > 0U) {
        return KIRA_ADB_ERR_ARGS;
    }

    memset(dec, 0, sizeof(*dec));
    dec->state       = KIRA_ADB_STREAM_HEADER;
    dec->payload_buf = payload_buf;
    dec->payload_cap = payload_cap;
    return KIRA_ADB_OK;
}

void kira_adb_stream_reset(kira_adb_stream_decoder_t *dec) {
    if (dec == NULL) {
        return;
    }
    dec->state       = KIRA_ADB_STREAM_HEADER;
    dec->hdr_pos     = 0U;
    dec->payload_pos = 0U;
    memset(&dec->cur_hdr, 0, sizeof(dec->cur_hdr));
}

/*
 * Contract: kira_adb_stream_feed
 *   requires:   dec != NULL, out_msg != NULL; data != NULL when len > 0.
 *   ensures:    incrementally parses at most one ADB frame, rejecting invalid states,
 *               oversized payloads, or bad checksums fail-closed with reset.
 *   terminates: O(len), strictly advancing offset or exiting on every iteration.
 *   effects:    updates *dec, *out_msg, and *consumed if non-NULL.
 */
int kira_adb_stream_feed(kira_adb_stream_decoder_t *dec,
                         const uint8_t *data,
                         size_t len,
                         size_t *consumed,
                         kira_adb_message_t *out_msg) {
    if (dec == NULL || out_msg == NULL) {
        return KIRA_ADB_ERR_ARGS;
    }
    if (data == NULL && len > 0U) {
        return KIRA_ADB_ERR_ARGS;
    }

    size_t offset = 0U;
    if (consumed != NULL) {
        *consumed = 0U;
    }
    if ((dec->state != KIRA_ADB_STREAM_HEADER &&
         dec->state != KIRA_ADB_STREAM_PAYLOAD) ||
        dec->hdr_pos > KIRA_ADB_HEADER_SIZE) {
        kira_adb_stream_reset(dec);
        return KIRA_ADB_ERR_PROTOCOL;
    }

    while (offset < len || (dec->state == KIRA_ADB_STREAM_PAYLOAD &&
                            dec->cur_hdr.data_length == 0U)) {
        if (dec->state == KIRA_ADB_STREAM_HEADER) {
            size_t need = KIRA_ADB_HEADER_SIZE - dec->hdr_pos;
            size_t take = (len - offset < need) ? (len - offset) : need;
            if (take > 0U) {
                memcpy(dec->hdr_buf + dec->hdr_pos, data + offset, take);
                dec->hdr_pos += take;
                offset       += take;
            }
            if (dec->hdr_pos < KIRA_ADB_HEADER_SIZE) {
                break;
            }

            int rc = kira_adb_decode_header(dec->hdr_buf, KIRA_ADB_HEADER_SIZE,
                                            &dec->cur_hdr);
            if (rc != KIRA_ADB_OK) {
                kira_adb_stream_reset(dec);
                if (consumed != NULL) {
                    *consumed = offset;
                }
                return rc;
            }

            if (dec->cur_hdr.data_length > KIRA_ADB_MAXDATA_MAX ||
                (size_t)dec->cur_hdr.data_length > dec->payload_cap) {
                kira_adb_stream_reset(dec);
                if (consumed != NULL) {
                    *consumed = offset;
                }
                return KIRA_ADB_ERR_PAYLOAD_TOO_LARGE;
            }

            dec->payload_pos = 0U;
            dec->state       = KIRA_ADB_STREAM_PAYLOAD;

            /* Zero-length payload completes immediately */
            if (dec->cur_hdr.data_length == 0U) {
                rc = kira_adb_verify_payload(&dec->cur_hdr, NULL, 0U);
                if (rc != KIRA_ADB_OK) {
                    kira_adb_stream_reset(dec);
                    if (consumed != NULL) {
                        *consumed = offset;
                    }
                    return rc;
                }
                out_msg->header  = dec->cur_hdr;
                out_msg->payload = NULL;
                kira_adb_stream_reset(dec);
                if (consumed != NULL) {
                    *consumed = offset;
                }
                return KIRA_ADB_OK;
            }
        }

        if (dec->state == KIRA_ADB_STREAM_PAYLOAD) {
            size_t target = (size_t)dec->cur_hdr.data_length;
            if (target > dec->payload_cap || dec->payload_pos > target ||
                (target > 0U && dec->payload_buf == NULL)) {
                kira_adb_stream_reset(dec);
                if (consumed != NULL) {
                    *consumed = offset;
                }
                return KIRA_ADB_ERR_PROTOCOL;
            }
            size_t need   = target - dec->payload_pos;
            size_t take   = (len - offset < need) ? (len - offset) : need;
            if (take > 0U) {
                memcpy(dec->payload_buf + dec->payload_pos, data + offset, take);
                dec->payload_pos += take;
                offset           += take;
            }
            if (dec->payload_pos < target) {
                break;
            }

            int rc = kira_adb_verify_payload(&dec->cur_hdr,
                                             dec->payload_buf,
                                             target);
            if (rc != KIRA_ADB_OK) {
                kira_adb_stream_reset(dec);
                if (consumed != NULL) {
                    *consumed = offset;
                }
                return rc;
            }

            out_msg->header  = dec->cur_hdr;
            out_msg->payload = dec->payload_buf;
            kira_adb_stream_reset(dec);
            if (consumed != NULL) {
                *consumed = offset;
            }
            return KIRA_ADB_OK;
        }
    }

    if (consumed != NULL) {
        *consumed = offset;
    }
    return KIRA_ADB_ERR_INCOMPLETE;
}
