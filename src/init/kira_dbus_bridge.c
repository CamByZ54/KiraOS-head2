#include "kira_dbus_bridge.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Internal Alignment & Endianness Helpers
 * ========================================================================= */

static size_t kira_dbusb_align_up(size_t offset, size_t align) {
    size_t rem = offset % align;
    return (rem == 0U) ? offset : (offset + (align - rem));
}

static uint32_t kira_dbusb_read_u32(const uint8_t *p, uint8_t endian) {
    if (endian == KIRA_DBUSB_ENDIAN_LITTLE) {
        return ((uint32_t)p[0]) |
               ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) |
               ((uint32_t)p[3] << 24);
    }
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

static void kira_dbusb_write_u32(uint8_t *p, uint32_t val, uint8_t endian) {
    if (endian == KIRA_DBUSB_ENDIAN_LITTLE) {
        p[0] = (uint8_t)(val & 0xFFU);
        p[1] = (uint8_t)((val >> 8) & 0xFFU);
        p[2] = (uint8_t)((val >> 16) & 0xFFU);
        p[3] = (uint8_t)((val >> 24) & 0xFFU);
    } else {
        p[0] = (uint8_t)((val >> 24) & 0xFFU);
        p[1] = (uint8_t)((val >> 16) & 0xFFU);
        p[2] = (uint8_t)((val >> 8) & 0xFFU);
        p[3] = (uint8_t)(val & 0xFFU);
    }
}

static kira_dbusb_status_t kira_dbusb_check_zero_pad(const uint8_t *buf,
                                                     size_t from,
                                                     size_t to,
                                                     size_t limit) {
    if (to > limit) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }
    for (size_t i = from; i < to; ++i) {
        if (buf[i] != 0U) {
            return KIRA_DBUSB_ERR_BAD_PADDING;
        }
    }
    return KIRA_DBUSB_OK;
}

static kira_dbusb_status_t kira_dbusb_read_dbus_string(const uint8_t *buf,
                                                       size_t *pos,
                                                       size_t limit,
                                                       uint8_t endian,
                                                       char *dst,
                                                       size_t dst_cap) {
    size_t aligned = kira_dbusb_align_up(*pos, 4U);
    kira_dbusb_status_t st = kira_dbusb_check_zero_pad(buf, *pos, aligned, limit);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }
    if (limit - aligned < 4U) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }
    uint32_t str_len = kira_dbusb_read_u32(buf + aligned, endian);
    size_t data_off = aligned + 4U;

    /* Need str_len bytes + 1 NUL terminator */
    if ((size_t)str_len >= limit - data_off) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }
    if (buf[data_off + str_len] != 0U) {
        return KIRA_DBUSB_ERR_BAD_STRING;
    }
    /* D-Bus strings must not contain embedded NUL bytes */
    for (uint32_t i = 0U; i < str_len; ++i) {
        if (buf[data_off + i] == 0U) {
            return KIRA_DBUSB_ERR_BAD_STRING;
        }
    }
    if (dst != NULL) {
        if ((size_t)str_len + 1U > dst_cap) {
            return KIRA_DBUSB_ERR_FIELD_TOO_LONG;
        }
        if (str_len > 0U) {
            memcpy(dst, buf + data_off, str_len);
        }
        dst[str_len] = '\0';
    }
    *pos = data_off + (size_t)str_len + 1U;
    return KIRA_DBUSB_OK;
}

static kira_dbusb_status_t kira_dbusb_read_dbus_sig(const uint8_t *buf,
                                                    size_t *pos,
                                                    size_t limit,
                                                    char *dst,
                                                    size_t dst_cap) {
    if (*pos >= limit) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }
    uint8_t sig_len = buf[*pos];
    size_t data_off = *pos + 1U;

    if ((size_t)sig_len >= limit - data_off) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }
    if (buf[data_off + sig_len] != 0U) {
        return KIRA_DBUSB_ERR_BAD_STRING;
    }
    for (uint8_t i = 0U; i < sig_len; ++i) {
        if (buf[data_off + i] == 0U) {
            return KIRA_DBUSB_ERR_BAD_STRING;
        }
    }
    if (dst != NULL) {
        if ((size_t)sig_len + 1U > dst_cap) {
            return KIRA_DBUSB_ERR_FIELD_TOO_LONG;
        }
        if (sig_len > 0U) {
            memcpy(dst, buf + data_off, sig_len);
        }
        dst[sig_len] = '\0';
    }
    *pos = data_off + (size_t)sig_len + 1U;
    return KIRA_DBUSB_OK;
}

static kira_dbusb_status_t kira_dbusb_read_dbus_u32_val(const uint8_t *buf,
                                                       size_t *pos,
                                                       size_t limit,
                                                       uint8_t endian,
                                                       uint32_t *out_val) {
    size_t aligned = kira_dbusb_align_up(*pos, 4U);
    kira_dbusb_status_t st = kira_dbusb_check_zero_pad(buf, *pos, aligned, limit);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }
    if (limit - aligned < 4U) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }
    if (out_val != NULL) {
        *out_val = kira_dbusb_read_u32(buf + aligned, endian);
    }
    *pos = aligned + 4U;
    return KIRA_DBUSB_OK;
}

/* Skip a basic-type variant payload for unknown future header field codes */
static kira_dbusb_status_t kira_dbusb_skip_basic_variant(const uint8_t *buf,
                                                         size_t *pos,
                                                         size_t limit,
                                                         uint8_t endian,
                                                         const char *sig) {
    if (sig[0] == '\0' || sig[1] != '\0') {
        return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
    }
    switch (sig[0]) {
        case 'y':
            if (*pos >= limit) {
                return KIRA_DBUSB_ERR_TRUNCATED;
            }
            *pos += 1U;
            return KIRA_DBUSB_OK;
        case 'n':
        case 'q': {
            size_t aligned = kira_dbusb_align_up(*pos, 2U);
            kira_dbusb_status_t st = kira_dbusb_check_zero_pad(buf, *pos, aligned, limit);
            if (st != KIRA_DBUSB_OK) {
                return st;
            }
            if (limit - aligned < 2U) {
                return KIRA_DBUSB_ERR_TRUNCATED;
            }
            *pos = aligned + 2U;
            return KIRA_DBUSB_OK;
        }
        case 'b':
        case 'i':
        case 'u':
        case 'h':
            return kira_dbusb_read_dbus_u32_val(buf, pos, limit, endian, NULL);
        case 'x':
        case 't':
        case 'd': {
            size_t aligned = kira_dbusb_align_up(*pos, 8U);
            kira_dbusb_status_t st = kira_dbusb_check_zero_pad(buf, *pos, aligned, limit);
            if (st != KIRA_DBUSB_OK) {
                return st;
            }
            if (limit - aligned < 8U) {
                return KIRA_DBUSB_ERR_TRUNCATED;
            }
            *pos = aligned + 8U;
            return KIRA_DBUSB_OK;
        }
        case 's':
        case 'o':
            return kira_dbusb_read_dbus_string(buf, pos, limit, endian, NULL, 0U);
        case 'g':
            return kira_dbusb_read_dbus_sig(buf, pos, limit, NULL, 0U);
        default:
            return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
    }
}

/* =========================================================================
 * RFC-W19-T3-A Validators & Authoritative SO_PEERCRED Sender Stamping
 * ========================================================================= */

static bool kira_dbusb_is_basic_type_code(char c) {
    switch (c) {
        case 'y':
        case 'b':
        case 'n':
        case 'q':
        case 'i':
        case 'u':
        case 'x':
        case 't':
        case 'd':
        case 's':
        case 'o':
        case 'g':
        case 'h':
            return true;
        default:
            return false;
    }
}

static bool kira_dbusb_parse_single_sig_type(const char **p,
                                             uint32_t depth,
                                             bool allow_dict_entry) {
    if (depth > KIRA_DBUSB_MAX_SIG_DEPTH) {
        return false;
    }
    char c = **p;
    if (c == '\0') {
        return false;
    }

    if (kira_dbusb_is_basic_type_code(c) || c == 'v') {
        (*p)++;
        return true;
    }

    if (c == 'a') {
        if (depth >= KIRA_DBUSB_MAX_SIG_DEPTH) {
            return false;
        }
        (*p)++;
        return kira_dbusb_parse_single_sig_type(p, depth + 1U, true);
    }

    if (c == '(') {
        if (depth >= KIRA_DBUSB_MAX_SIG_DEPTH) {
            return false;
        }
        (*p)++;
        if (**p == ')') {
            return false; /* Empty struct () is invalid per D-Bus spec */
        }
        while (**p != '\0' && **p != ')') {
            if (!kira_dbusb_parse_single_sig_type(p, depth + 1U, false)) {
                return false;
            }
        }
        if (**p != ')') {
            return false;
        }
        (*p)++;
        return true;
    }

    if (c == '{') {
        if (!allow_dict_entry || depth >= KIRA_DBUSB_MAX_SIG_DEPTH) {
            return false;
        }
        (*p)++;
        /* Dict key must be a basic type */
        if (!kira_dbusb_is_basic_type_code(**p)) {
            return false;
        }
        (*p)++;
        /* Dict value must be a single complete type */
        if (!kira_dbusb_parse_single_sig_type(p, depth + 1U, false)) {
            return false;
        }
        if (**p != '}') {
            return false;
        }
        (*p)++;
        return true;
    }

    return false;
}

bool kira_dbusb_validate_object_path(const char *path) {
    if (path == NULL || path[0] != '/') {
        return false;
    }
    size_t len = strlen(path);
    if (len == 0U || len >= KIRA_DBUSB_MAX_FIELD_LEN) {
        return false;
    }
    if (len == 1U) {
        return true; /* Root path "/" is valid */
    }
    if (path[len - 1U] == '/') {
        return false; /* Trailing '/' forbidden for non-root paths */
    }
    for (size_t i = 1U; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c == '/') {
            if (path[i - 1U] == '/') {
                return false; /* Consecutive "//" forbidden */
            }
        } else if (!((c >= 'A' && c <= 'Z') ||
                     (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9') ||
                     c == '_')) {
            return false;
        }
    }
    return true;
}

bool kira_dbusb_validate_signature(const char *sig) {
    if (sig == NULL) {
        return false;
    }
    size_t len = strlen(sig);
    if (len >= KIRA_DBUSB_MAX_SIG_LEN) {
        return false;
    }
    const char *p = sig;
    while (*p != '\0') {
        if (!kira_dbusb_parse_single_sig_type(&p, 0U, false)) {
            return false;
        }
    }
    return true;
}

void kira_dbusb_stamp_peer_sender(kira_dbusb_header_t *hdr,
                                  uint32_t pid,
                                  uint32_t uid) {
    if (hdr == NULL) {
        return;
    }
    snprintf(hdr->sender, sizeof(hdr->sender), ":1.%u.%u", uid, pid);
    hdr->present_mask |= KIRA_DBUSB_HAS_SENDER;
}

/* =========================================================================
 * Header Initialization & Wire Parser
 * ========================================================================= */

void kira_dbusb_header_init(kira_dbusb_header_t *hdr) {
    if (hdr == NULL) {
        return;
    }
    memset(hdr, 0, sizeof(*hdr));
    hdr->endian = KIRA_DBUSB_ENDIAN_LITTLE;
    hdr->protocol_version = KIRA_DBUSB_PROTOCOL_VERSION;
}

kira_dbusb_status_t kira_dbusb_parse_header(const uint8_t *buf,
                                            size_t buf_len,
                                            kira_dbusb_header_t *out_hdr) {
    if (buf == NULL || out_hdr == NULL) {
        return KIRA_DBUSB_ERR_INVALID_ARG;
    }
    if (buf_len < KIRA_DBUSB_MIN_HEADER_LEN) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }

    kira_dbusb_header_init(out_hdr);

    uint8_t endian = buf[0];
    if (endian != KIRA_DBUSB_ENDIAN_LITTLE && endian != KIRA_DBUSB_ENDIAN_BIG) {
        return KIRA_DBUSB_ERR_BAD_ENDIAN;
    }

    uint8_t msg_type = buf[1];
    if (msg_type < KIRA_DBUSB_MSG_METHOD_CALL || msg_type > KIRA_DBUSB_MSG_SIGNAL) {
        return KIRA_DBUSB_ERR_BAD_TYPE;
    }

    uint8_t flags = buf[2];
    if ((flags & ~KIRA_DBUSB_VALID_FLAGS_MASK) != 0U) {
        return KIRA_DBUSB_ERR_BAD_FLAGS;
    }

    uint8_t proto_ver = buf[3];
    if (proto_ver != KIRA_DBUSB_PROTOCOL_VERSION) {
        return KIRA_DBUSB_ERR_BAD_VERSION;
    }

    uint32_t body_len = kira_dbusb_read_u32(buf + 4U, endian);
    if (body_len > KIRA_DBUSB_MAX_BODY_BYTES) {
        return KIRA_DBUSB_ERR_BODY_TOO_LARGE;
    }

    uint32_t serial = kira_dbusb_read_u32(buf + 8U, endian);
    if (serial == 0U) {
        return KIRA_DBUSB_ERR_ZERO_SERIAL;
    }

    uint32_t fields_len = kira_dbusb_read_u32(buf + 12U, endian);
    if ((size_t)fields_len > KIRA_DBUSB_MAX_HEADER_BYTES - KIRA_DBUSB_MIN_HEADER_LEN) {
        return KIRA_DBUSB_ERR_BAD_FIELD;
    }

    size_t fields_start = KIRA_DBUSB_MIN_HEADER_LEN; /* 16, already 8-byte aligned */
    size_t fields_end = fields_start + (size_t)fields_len;
    size_t header_total = kira_dbusb_align_up(fields_end, 8U);

    if (header_total > buf_len) {
        return KIRA_DBUSB_ERR_TRUNCATED;
    }

    out_hdr->endian = endian;
    out_hdr->msg_type = msg_type;
    out_hdr->flags = flags;
    out_hdr->protocol_version = proto_ver;
    out_hdr->body_len = body_len;
    out_hdr->serial = serial;
    out_hdr->fields_array_len = fields_len;
    out_hdr->header_total_len = header_total;

    /* Parse a(yv) header fields array */
    size_t pos = fields_start;
    while (pos < fields_end) {
        /* Every struct (yv) element begins on an 8-byte boundary */
        size_t struct_pos = kira_dbusb_align_up(pos, 8U);
        kira_dbusb_status_t st = kira_dbusb_check_zero_pad(buf, pos, struct_pos, fields_end);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
        if (struct_pos >= fields_end) {
            return KIRA_DBUSB_ERR_BAD_FIELD;
        }
        pos = struct_pos;

        uint8_t field_code = buf[pos++];
        if (field_code == KIRA_DBUSB_FIELD_INVALID) {
            return KIRA_DBUSB_ERR_BAD_FIELD;
        }

        /* Reject duplicate known header fields (anti header-smuggling) */
        if (field_code >= KIRA_DBUSB_FIELD_PATH &&
            field_code <= KIRA_DBUSB_FIELD_UNIX_FDS) {
            uint32_t bit = (1U << field_code);
            if ((out_hdr->present_mask & bit) != 0U) {
                return KIRA_DBUSB_ERR_DUPLICATE_FIELD;
            }
        }

        /* Read variant type signature */
        char var_sig[16];
        st = kira_dbusb_read_dbus_sig(buf, &pos, fields_end, var_sig, sizeof(var_sig));
        if (st != KIRA_DBUSB_OK) {
            return st;
        }

        switch (field_code) {
            case KIRA_DBUSB_FIELD_PATH:
                if (strcmp(var_sig, "o") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_string(buf, &pos, fields_end, endian,
                                                 out_hdr->path, sizeof(out_hdr->path));
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                if (!kira_dbusb_validate_object_path(out_hdr->path)) {
                    return KIRA_DBUSB_ERR_BAD_PATH;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_PATH;
                break;

            case KIRA_DBUSB_FIELD_INTERFACE:
                if (strcmp(var_sig, "s") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_string(buf, &pos, fields_end, endian,
                                                 out_hdr->interface_name,
                                                 sizeof(out_hdr->interface_name));
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_INTERFACE;
                break;

            case KIRA_DBUSB_FIELD_MEMBER:
                if (strcmp(var_sig, "s") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_string(buf, &pos, fields_end, endian,
                                                 out_hdr->member, sizeof(out_hdr->member));
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_MEMBER;
                break;

            case KIRA_DBUSB_FIELD_ERROR_NAME:
                if (strcmp(var_sig, "s") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_string(buf, &pos, fields_end, endian,
                                                 out_hdr->error_name,
                                                 sizeof(out_hdr->error_name));
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_ERROR_NAME;
                break;

            case KIRA_DBUSB_FIELD_REPLY_SERIAL:
                if (strcmp(var_sig, "u") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_u32_val(buf, &pos, fields_end, endian,
                                                  &out_hdr->reply_serial);
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                if (out_hdr->reply_serial == 0U) {
                    return KIRA_DBUSB_ERR_ZERO_SERIAL;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_REPLY_SERIAL;
                break;

            case KIRA_DBUSB_FIELD_DESTINATION:
                if (strcmp(var_sig, "s") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_string(buf, &pos, fields_end, endian,
                                                 out_hdr->destination,
                                                 sizeof(out_hdr->destination));
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_DESTINATION;
                break;

            case KIRA_DBUSB_FIELD_SENDER:
                if (strcmp(var_sig, "s") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_string(buf, &pos, fields_end, endian,
                                                 out_hdr->sender, sizeof(out_hdr->sender));
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_SENDER;
                break;

            case KIRA_DBUSB_FIELD_SIGNATURE:
                if (strcmp(var_sig, "g") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_sig(buf, &pos, fields_end,
                                              out_hdr->signature,
                                              sizeof(out_hdr->signature));
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                if (!kira_dbusb_validate_signature(out_hdr->signature)) {
                    return KIRA_DBUSB_ERR_BAD_SIGNATURE;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_SIGNATURE;
                break;

            case KIRA_DBUSB_FIELD_UNIX_FDS:
                if (strcmp(var_sig, "u") != 0) {
                    return KIRA_DBUSB_ERR_BAD_VARIANT_SIG;
                }
                st = kira_dbusb_read_dbus_u32_val(buf, &pos, fields_end, endian,
                                                  &out_hdr->unix_fds);
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                if (out_hdr->unix_fds > KIRA_DBUSB_MAX_UNIX_FDS) {
                    return KIRA_DBUSB_ERR_TOO_MANY_FDS;
                }
                out_hdr->present_mask |= KIRA_DBUSB_HAS_UNIX_FDS;
                break;

            default:
                /* Per D-Bus spec, ignore unknown header fields */
                st = kira_dbusb_skip_basic_variant(buf, &pos, fields_end, endian, var_sig);
                if (st != KIRA_DBUSB_OK) {
                    return st;
                }
                break;
        }
    }

    /* Validate trailing header padding up to 8-byte boundary before body */
    kira_dbusb_status_t pad_st = kira_dbusb_check_zero_pad(buf, fields_end, header_total, buf_len);
    if (pad_st != KIRA_DBUSB_OK) {
        return pad_st;
    }

    /* Enforce required header fields per D-Bus message type */
    switch (msg_type) {
        case KIRA_DBUSB_MSG_METHOD_CALL:
            if ((out_hdr->present_mask & (KIRA_DBUSB_HAS_PATH | KIRA_DBUSB_HAS_MEMBER)) !=
                (KIRA_DBUSB_HAS_PATH | KIRA_DBUSB_HAS_MEMBER)) {
                return KIRA_DBUSB_ERR_MISSING_FIELD;
            }
            break;
        case KIRA_DBUSB_MSG_METHOD_RETURN:
            if ((out_hdr->present_mask & KIRA_DBUSB_HAS_REPLY_SERIAL) == 0U) {
                return KIRA_DBUSB_ERR_MISSING_FIELD;
            }
            break;
        case KIRA_DBUSB_MSG_ERROR:
            if ((out_hdr->present_mask & (KIRA_DBUSB_HAS_ERROR_NAME | KIRA_DBUSB_HAS_REPLY_SERIAL)) !=
                (KIRA_DBUSB_HAS_ERROR_NAME | KIRA_DBUSB_HAS_REPLY_SERIAL)) {
                return KIRA_DBUSB_ERR_MISSING_FIELD;
            }
            break;
        case KIRA_DBUSB_MSG_SIGNAL:
            if ((out_hdr->present_mask &
                 (KIRA_DBUSB_HAS_PATH | KIRA_DBUSB_HAS_INTERFACE | KIRA_DBUSB_HAS_MEMBER)) !=
                (KIRA_DBUSB_HAS_PATH | KIRA_DBUSB_HAS_INTERFACE | KIRA_DBUSB_HAS_MEMBER)) {
                return KIRA_DBUSB_ERR_MISSING_FIELD;
            }
            break;
        default:
            return KIRA_DBUSB_ERR_BAD_TYPE;
    }

    return KIRA_DBUSB_OK;
}

/* =========================================================================
 * Wire Header Builder (For Unit Tests & Native Shim Replies)
 * ========================================================================= */

static kira_dbusb_status_t kira_dbusb_append_zero_pad(uint8_t *out,
                                                      size_t *pos,
                                                      size_t cap,
                                                      size_t align) {
    size_t target = kira_dbusb_align_up(*pos, align);
    if (target > cap) {
        return KIRA_DBUSB_ERR_BUFFER_TOO_SMALL;
    }
    while (*pos < target) {
        out[(*pos)++] = 0U;
    }
    return KIRA_DBUSB_OK;
}

static kira_dbusb_status_t kira_dbusb_append_str_field(uint8_t *out,
                                                       size_t *pos,
                                                       size_t cap,
                                                       uint8_t endian,
                                                       uint8_t field_code,
                                                       char sig_char,
                                                       const char *value) {
    size_t slen = strlen(value);
    if (slen > UINT32_MAX - 1U) {
        return KIRA_DBUSB_ERR_FIELD_TOO_LONG;
    }

    /* Align struct (yv) to 8-byte boundary */
    kira_dbusb_status_t st = kira_dbusb_append_zero_pad(out, pos, cap, 8U);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }

    /* 1 byte field_code + 3 bytes variant signature (1, sig_char, '\0') */
    if (cap - *pos < 4U) {
        return KIRA_DBUSB_ERR_BUFFER_TOO_SMALL;
    }
    out[(*pos)++] = field_code;
    out[(*pos)++] = 1U;
    out[(*pos)++] = (uint8_t)sig_char;
    out[(*pos)++] = 0U;

    /* Align string/object_path length to 4-byte boundary */
    st = kira_dbusb_append_zero_pad(out, pos, cap, 4U);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }

    if (cap - *pos < 4U + slen + 1U) {
        return KIRA_DBUSB_ERR_BUFFER_TOO_SMALL;
    }
    kira_dbusb_write_u32(out + *pos, (uint32_t)slen, endian);
    *pos += 4U;
    if (slen > 0U) {
        memcpy(out + *pos, value, slen);
        *pos += slen;
    }
    out[(*pos)++] = 0U;
    return KIRA_DBUSB_OK;
}

static kira_dbusb_status_t kira_dbusb_append_sig_field(uint8_t *out,
                                                       size_t *pos,
                                                       size_t cap,
                                                       uint8_t field_code,
                                                       const char *sig_value) {
    size_t slen = strlen(sig_value);
    if (slen > 255U) {
        return KIRA_DBUSB_ERR_FIELD_TOO_LONG;
    }

    kira_dbusb_status_t st = kira_dbusb_append_zero_pad(out, pos, cap, 8U);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }

    if (cap - *pos < 4U + 1U + slen + 1U) {
        return KIRA_DBUSB_ERR_BUFFER_TOO_SMALL;
    }
    out[(*pos)++] = field_code;
    out[(*pos)++] = 1U;
    out[(*pos)++] = (uint8_t)'g';
    out[(*pos)++] = 0U;

    /* SIGNATURE value has 1-byte alignment: uint8 len + bytes + NUL */
    out[(*pos)++] = (uint8_t)slen;
    if (slen > 0U) {
        memcpy(out + *pos, sig_value, slen);
        *pos += slen;
    }
    out[(*pos)++] = 0U;
    return KIRA_DBUSB_OK;
}

static kira_dbusb_status_t kira_dbusb_append_u32_field(uint8_t *out,
                                                       size_t *pos,
                                                       size_t cap,
                                                       uint8_t endian,
                                                       uint8_t field_code,
                                                       uint32_t value) {
    kira_dbusb_status_t st = kira_dbusb_append_zero_pad(out, pos, cap, 8U);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }

    if (cap - *pos < 4U) {
        return KIRA_DBUSB_ERR_BUFFER_TOO_SMALL;
    }
    out[(*pos)++] = field_code;
    out[(*pos)++] = 1U;
    out[(*pos)++] = (uint8_t)'u';
    out[(*pos)++] = 0U;

    st = kira_dbusb_append_zero_pad(out, pos, cap, 4U);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }
    if (cap - *pos < 4U) {
        return KIRA_DBUSB_ERR_BUFFER_TOO_SMALL;
    }
    kira_dbusb_write_u32(out + *pos, value, endian);
    *pos += 4U;
    return KIRA_DBUSB_OK;
}

kira_dbusb_status_t kira_dbusb_build_header(const kira_dbusb_header_t *hdr,
                                            uint8_t *out_buf,
                                            size_t out_cap,
                                            size_t *out_len) {
    if (hdr == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_DBUSB_ERR_INVALID_ARG;
    }
    if (hdr->endian != KIRA_DBUSB_ENDIAN_LITTLE && hdr->endian != KIRA_DBUSB_ENDIAN_BIG) {
        return KIRA_DBUSB_ERR_BAD_ENDIAN;
    }
    if (hdr->msg_type < KIRA_DBUSB_MSG_METHOD_CALL || hdr->msg_type > KIRA_DBUSB_MSG_SIGNAL) {
        return KIRA_DBUSB_ERR_BAD_TYPE;
    }
    if ((hdr->flags & ~KIRA_DBUSB_VALID_FLAGS_MASK) != 0U) {
        return KIRA_DBUSB_ERR_BAD_FLAGS;
    }
    if (hdr->protocol_version != KIRA_DBUSB_PROTOCOL_VERSION) {
        return KIRA_DBUSB_ERR_BAD_VERSION;
    }
    if (hdr->body_len > KIRA_DBUSB_MAX_BODY_BYTES) {
        return KIRA_DBUSB_ERR_BODY_TOO_LARGE;
    }
    if (hdr->serial == 0U) {
        return KIRA_DBUSB_ERR_ZERO_SERIAL;
    }
    if (out_cap < KIRA_DBUSB_MIN_HEADER_LEN) {
        return KIRA_DBUSB_ERR_BUFFER_TOO_SMALL;
    }

    /* Fixed 12-byte header */
    out_buf[0] = hdr->endian;
    out_buf[1] = hdr->msg_type;
    out_buf[2] = hdr->flags;
    out_buf[3] = hdr->protocol_version;
    kira_dbusb_write_u32(out_buf + 4U, hdr->body_len, hdr->endian);
    kira_dbusb_write_u32(out_buf + 8U, hdr->serial, hdr->endian);
    /* Bytes 12..15 reserved for fields_array_len */
    kira_dbusb_write_u32(out_buf + 12U, 0U, hdr->endian);

    size_t pos = KIRA_DBUSB_MIN_HEADER_LEN;
    kira_dbusb_status_t st = KIRA_DBUSB_OK;

    if ((hdr->present_mask & KIRA_DBUSB_HAS_PATH) != 0U || hdr->path[0] != '\0') {
        if (!kira_dbusb_validate_object_path(hdr->path)) {
            return KIRA_DBUSB_ERR_BAD_PATH;
        }
        st = kira_dbusb_append_str_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_PATH, 'o', hdr->path);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_INTERFACE) != 0U || hdr->interface_name[0] != '\0') {
        st = kira_dbusb_append_str_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_INTERFACE, 's', hdr->interface_name);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_MEMBER) != 0U || hdr->member[0] != '\0') {
        st = kira_dbusb_append_str_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_MEMBER, 's', hdr->member);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_ERROR_NAME) != 0U || hdr->error_name[0] != '\0') {
        st = kira_dbusb_append_str_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_ERROR_NAME, 's', hdr->error_name);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_REPLY_SERIAL) != 0U) {
        st = kira_dbusb_append_u32_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_REPLY_SERIAL, hdr->reply_serial);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_DESTINATION) != 0U || hdr->destination[0] != '\0') {
        st = kira_dbusb_append_str_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_DESTINATION, 's', hdr->destination);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_SENDER) != 0U || hdr->sender[0] != '\0') {
        st = kira_dbusb_append_str_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_SENDER, 's', hdr->sender);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_SIGNATURE) != 0U || hdr->signature[0] != '\0') {
        if (!kira_dbusb_validate_signature(hdr->signature)) {
            return KIRA_DBUSB_ERR_BAD_SIGNATURE;
        }
        st = kira_dbusb_append_sig_field(out_buf, &pos, out_cap,
                                         KIRA_DBUSB_FIELD_SIGNATURE, hdr->signature);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }
    if ((hdr->present_mask & KIRA_DBUSB_HAS_UNIX_FDS) != 0U) {
        if (hdr->unix_fds > KIRA_DBUSB_MAX_UNIX_FDS) {
            return KIRA_DBUSB_ERR_TOO_MANY_FDS;
        }
        st = kira_dbusb_append_u32_field(out_buf, &pos, out_cap, hdr->endian,
                                         KIRA_DBUSB_FIELD_UNIX_FDS, hdr->unix_fds);
        if (st != KIRA_DBUSB_OK) {
            return st;
        }
    }

    uint32_t fields_len = (uint32_t)(pos - KIRA_DBUSB_MIN_HEADER_LEN);
    kira_dbusb_write_u32(out_buf + 12U, fields_len, hdr->endian);

    /* Pad entire header to an 8-byte boundary before the body */
    st = kira_dbusb_append_zero_pad(out_buf, &pos, out_cap, 8U);
    if (st != KIRA_DBUSB_OK) {
        return st;
    }

    *out_len = pos;
    return KIRA_DBUSB_OK;
}

/* =========================================================================
 * Native KiraBus Portal Translator (Zero-D-Bus Daemon Routing)
 * ========================================================================= */

typedef struct {
    const char *dbus_member;
    const char *kirabus_action;
} kira_dbusb_action_map_t;

static const kira_dbusb_action_map_t k_file_chooser_actions[] = {
    { "OpenFile",  "open_file"  },
    { "SaveFile",  "save_file"  },
    { "SaveFiles", "save_files" }
};

static const kira_dbusb_action_map_t k_notifications_actions[] = {
    { "Notify",               "notify"                 },
    { "CloseNotification",    "close_notification"     },
    { "GetCapabilities",      "get_capabilities"       },
    { "GetServerInformation", "get_server_information" },
    { "NotificationClosed",   "notification_closed"    },
    { "ActionInvoked",        "action_invoked"         },
    { "AddNotification",      "add_notification"       },
    { "RemoveNotification",   "remove_notification"    }
};

static const kira_dbusb_action_map_t k_screenshot_actions[] = {
    { "Screenshot", "screenshot" },
    { "PickColor",  "pick_color" }
};

static const kira_dbusb_action_map_t k_open_uri_actions[] = {
    { "OpenURI",       "open_uri"       },
    { "OpenFile",      "open_file"      },
    { "OpenDirectory", "open_directory" }
};

static const char *kira_dbusb_lookup_action(const kira_dbusb_action_map_t *table,
                                            size_t count,
                                            const char *member) {
    for (size_t i = 0U; i < count; ++i) {
        if (strcmp(table[i].dbus_member, member) == 0) {
            return table[i].kirabus_action;
        }
    }
    return NULL;
}

/* Fallback PascalCase -> snake_case converter for unmapped portal members */
static void kira_dbusb_member_to_snake(const char *member, char *dst, size_t dst_cap) {
    size_t out = 0U;
    for (size_t i = 0U; member[i] != '\0' && out + 1U < dst_cap; ++i) {
        unsigned char c = (unsigned char)member[i];
        if (isupper(c) != 0) {
            if (i > 0U && out + 2U < dst_cap) {
                unsigned char prev = (unsigned char)member[i - 1U];
                unsigned char next = (unsigned char)member[i + 1U];
                if (islower(prev) != 0 || (isupper(prev) != 0 && islower(next) != 0)) {
                    dst[out++] = '_';
                }
            }
            dst[out++] = (char)tolower(c);
        } else if (isalnum(c) != 0 || c == '_') {
            dst[out++] = (char)c;
        } else {
            dst[out++] = '_';
        }
    }
    dst[out] = '\0';
}

kira_dbusb_status_t kira_dbusb_translate_to_kirabus(const kira_dbusb_header_t *hdr,
                                                    kira_dbusb_kirabus_route_t *out_route) {
    if (hdr == NULL || out_route == NULL) {
        return KIRA_DBUSB_ERR_INVALID_ARG;
    }
    memset(out_route, 0, sizeof(*out_route));

    if (hdr->msg_type != KIRA_DBUSB_MSG_METHOD_CALL &&
        hdr->msg_type != KIRA_DBUSB_MSG_SIGNAL) {
        return KIRA_DBUSB_ERR_BAD_TYPE;
    }
    if (hdr->interface_name[0] == '\0' || hdr->member[0] == '\0') {
        return KIRA_DBUSB_ERR_MISSING_FIELD;
    }

    const char *topic = NULL;
    const char *mapped_action = NULL;
    kira_dbusb_portal_t portal = KIRA_DBUSB_PORTAL_UNKNOWN;

    if (strcmp(hdr->interface_name, "org.freedesktop.portal.FileChooser") == 0) {
        portal = KIRA_DBUSB_PORTAL_FILE_CHOOSER;
        topic = "portal.file_chooser";
        mapped_action = kira_dbusb_lookup_action(
            k_file_chooser_actions,
            sizeof(k_file_chooser_actions) / sizeof(k_file_chooser_actions[0]),
            hdr->member);
    } else if (strcmp(hdr->interface_name, "org.freedesktop.Notifications") == 0 ||
               strcmp(hdr->interface_name, "org.freedesktop.portal.Notification") == 0) {
        portal = KIRA_DBUSB_PORTAL_NOTIFICATIONS;
        topic = "portal.notifications";
        mapped_action = kira_dbusb_lookup_action(
            k_notifications_actions,
            sizeof(k_notifications_actions) / sizeof(k_notifications_actions[0]),
            hdr->member);
    } else if (strcmp(hdr->interface_name, "org.freedesktop.portal.Screenshot") == 0) {
        portal = KIRA_DBUSB_PORTAL_SCREENSHOT;
        topic = "portal.screenshot";
        mapped_action = kira_dbusb_lookup_action(
            k_screenshot_actions,
            sizeof(k_screenshot_actions) / sizeof(k_screenshot_actions[0]),
            hdr->member);
    } else if (strcmp(hdr->interface_name, "org.freedesktop.portal.OpenURI") == 0) {
        portal = KIRA_DBUSB_PORTAL_OPEN_URI;
        topic = "portal.open_uri";
        mapped_action = kira_dbusb_lookup_action(
            k_open_uri_actions,
            sizeof(k_open_uri_actions) / sizeof(k_open_uri_actions[0]),
            hdr->member);
    } else {
        return KIRA_DBUSB_ERR_UNSUPPORTED_PORTAL;
    }

    out_route->portal = portal;
    out_route->serial = hdr->serial;
    out_route->body_len = hdr->body_len;
    out_route->msg_type = hdr->msg_type;
    out_route->flags = hdr->flags;
    out_route->expects_reply =
        (hdr->msg_type == KIRA_DBUSB_MSG_METHOD_CALL) &&
        ((hdr->flags & KIRA_DBUSB_FLAG_NO_REPLY_EXPECTED) == 0U);

    snprintf(out_route->topic, sizeof(out_route->topic), "%s", topic);
    if (mapped_action != NULL) {
        snprintf(out_route->action, sizeof(out_route->action), "%s", mapped_action);
    } else {
        kira_dbusb_member_to_snake(hdr->member, out_route->action, sizeof(out_route->action));
    }

    int written = snprintf(out_route->full_topic, sizeof(out_route->full_topic),
                           "%s.%s", out_route->topic, out_route->action);
    if (written < 0 || (size_t)written >= sizeof(out_route->full_topic)) {
        return KIRA_DBUSB_ERR_FIELD_TOO_LONG;
    }

    return KIRA_DBUSB_OK;
}

/* =========================================================================
 * Diagnostic String Helpers
 * ========================================================================= */

const char *kira_dbusb_status_str(kira_dbusb_status_t status) {
    switch (status) {
        case KIRA_DBUSB_OK:                     return "OK";
        case KIRA_DBUSB_ERR_INVALID_ARG:        return "INVALID_ARG";
        case KIRA_DBUSB_ERR_TRUNCATED:          return "TRUNCATED";
        case KIRA_DBUSB_ERR_BAD_ENDIAN:         return "BAD_ENDIAN";
        case KIRA_DBUSB_ERR_BAD_TYPE:           return "BAD_TYPE";
        case KIRA_DBUSB_ERR_BAD_VERSION:        return "BAD_VERSION";
        case KIRA_DBUSB_ERR_ZERO_SERIAL:        return "ZERO_SERIAL";
        case KIRA_DBUSB_ERR_BAD_PADDING:        return "BAD_PADDING";
        case KIRA_DBUSB_ERR_BAD_FIELD:          return "BAD_FIELD";
        case KIRA_DBUSB_ERR_BAD_VARIANT_SIG:    return "BAD_VARIANT_SIG";
        case KIRA_DBUSB_ERR_BAD_STRING:         return "BAD_STRING";
        case KIRA_DBUSB_ERR_FIELD_TOO_LONG:     return "FIELD_TOO_LONG";
        case KIRA_DBUSB_ERR_BUFFER_TOO_SMALL:   return "BUFFER_TOO_SMALL";
        case KIRA_DBUSB_ERR_UNSUPPORTED_PORTAL: return "UNSUPPORTED_PORTAL";
        case KIRA_DBUSB_ERR_MISSING_FIELD:      return "MISSING_FIELD";
        case KIRA_DBUSB_ERR_BAD_FLAGS:          return "BAD_FLAGS";
        case KIRA_DBUSB_ERR_BODY_TOO_LARGE:     return "BODY_TOO_LARGE";
        case KIRA_DBUSB_ERR_DUPLICATE_FIELD:    return "DUPLICATE_FIELD";
        case KIRA_DBUSB_ERR_TOO_MANY_FDS:       return "TOO_MANY_FDS";
        case KIRA_DBUSB_ERR_BAD_PATH:           return "BAD_PATH";
        case KIRA_DBUSB_ERR_BAD_SIGNATURE:      return "BAD_SIGNATURE";
        default:                                return "UNKNOWN";
    }
}

const char *kira_dbusb_msg_type_str(uint8_t msg_type) {
    switch (msg_type) {
        case KIRA_DBUSB_MSG_METHOD_CALL:   return "METHOD_CALL";
        case KIRA_DBUSB_MSG_METHOD_RETURN: return "METHOD_RETURN";
        case KIRA_DBUSB_MSG_ERROR:         return "ERROR";
        case KIRA_DBUSB_MSG_SIGNAL:        return "SIGNAL";
        default:                           return "INVALID";
    }
}

const char *kira_dbusb_portal_str(kira_dbusb_portal_t portal) {
    switch (portal) {
        case KIRA_DBUSB_PORTAL_FILE_CHOOSER:  return "FileChooser";
        case KIRA_DBUSB_PORTAL_NOTIFICATIONS: return "Notifications";
        case KIRA_DBUSB_PORTAL_SCREENSHOT:    return "Screenshot";
        case KIRA_DBUSB_PORTAL_OPEN_URI:      return "OpenURI";
        default:                              return "Unknown";
    }
}
