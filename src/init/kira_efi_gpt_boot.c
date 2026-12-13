#include "kira_efi_gpt_boot.h"

#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Internal Little-Endian Wire Helpers
 * ========================================================================= */

static inline uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static inline void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void write_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_hex_byte(const char *s, uint8_t *out) {
    int hi = hex_nibble(s[0]);
    int lo = hex_nibble(s[1]);
    if (hi < 0 || lo < 0) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    *out = (uint8_t)((hi << 4) | lo);
    return KIRA_EFIBOOT_OK;
}

/* =========================================================================
 * Initialization & Formatting Helpers
 * ========================================================================= */

void kira_efiboot_load_option_init(kira_efiboot_load_option_t *opt) {
    if (!opt) {
        return;
    }
    memset(opt, 0, sizeof(*opt));
    opt->attributes = KIRA_EFIBOOT_LOAD_OPTION_ACTIVE;
    opt->hd.mbr_type = KIRA_EFIBOOT_MBR_TYPE_GPT;
    opt->hd.signature_type = KIRA_EFIBOOT_SIG_TYPE_GUID;
}

int kira_efiboot_format_varname(uint16_t boot_num, char out_name[KIRA_EFIBOOT_VARNAME_LEN]) {
    if (!out_name) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    int n = snprintf(out_name, KIRA_EFIBOOT_VARNAME_LEN, "Boot%04X", (unsigned)boot_num);
    if (n != 8) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_parse_varname(const char *name, uint16_t *out_boot_num) {
    if (!name || !out_boot_num) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (strlen(name) != 8 || strncmp(name, "Boot", 4) != 0) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    uint16_t val = 0;
    for (int i = 0; i < 4; ++i) {
        int nib = hex_nibble(name[4 + i]);
        if (nib < 0) {
            return KIRA_EFIBOOT_ERR_FORMAT;
        }
        val = (uint16_t)((val << 4) | (uint16_t)nib);
    }
    *out_boot_num = val;
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_guid_parse(const char *guid_str, uint8_t out_guid[16]) {
    if (!guid_str || !out_guid) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (strlen(guid_str) != 36 ||
        guid_str[8] != '-' || guid_str[13] != '-' ||
        guid_str[18] != '-' || guid_str[23] != '-') {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    uint8_t b[16];
    const size_t offsets[16] = {
        0, 2, 4, 6,
        9, 11,
        14, 16,
        19, 21,
        24, 26, 28, 30, 32, 34
    };
    for (size_t i = 0; i < 16; ++i) {
        if (parse_hex_byte(guid_str + offsets[i], &b[i]) != KIRA_EFIBOOT_OK) {
            return KIRA_EFIBOOT_ERR_FORMAT;
        }
    }

    /* UEFI mixed-endian GUID layout:
     * Data1 (4B LE), Data2 (2B LE), Data3 (2B LE), Data4 (8B BE) */
    out_guid[0] = b[3];
    out_guid[1] = b[2];
    out_guid[2] = b[1];
    out_guid[3] = b[0];

    out_guid[4] = b[5];
    out_guid[5] = b[4];

    out_guid[6] = b[7];
    out_guid[7] = b[6];

    memcpy(out_guid + 8, b + 8, 8);
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_guid_format(const uint8_t guid[16], char out_str[KIRA_EFIBOOT_GUID_STR_LEN]) {
    if (!guid || !out_str) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    uint32_t d1 = read_le32(guid + 0);
    uint16_t d2 = read_le16(guid + 4);
    uint16_t d3 = read_le16(guid + 6);
    int n = snprintf(out_str, KIRA_EFIBOOT_GUID_STR_LEN,
                     "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                     d1, (unsigned)d2, (unsigned)d3,
                     (unsigned)guid[8], (unsigned)guid[9],
                     (unsigned)guid[10], (unsigned)guid[11],
                     (unsigned)guid[12], (unsigned)guid[13],
                     (unsigned)guid[14], (unsigned)guid[15]);
    if (n != 36) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    return KIRA_EFIBOOT_OK;
}

/* =========================================================================
 * UTF-8 <-> UTF-16LE Codec
 * ========================================================================= */

int kira_efiboot_utf8_to_utf16le(const char *utf8,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_bytes) {
    if (!utf8 || !out_bytes) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (out_cap > 0 && !out_buf) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }

    const uint8_t *p = (const uint8_t *)utf8;
    size_t pos = 0;

    while (*p != '\0') {
        uint32_t cp = 0;
        uint8_t c0 = p[0];

        if (c0 < 0x80u) {
            cp = c0;
            p += 1;
        } else if ((c0 & 0xE0u) == 0xC0u) {
            uint8_t c1 = p[1];
            if ((c1 & 0xC0u) != 0x80u) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }
            cp = ((uint32_t)(c0 & 0x1Fu) << 6) | (uint32_t)(c1 & 0x3Fu);
            if (cp < 0x80u) {
                return KIRA_EFIBOOT_ERR_FORMAT; /* Overlong */
            }
            p += 2;
        } else if ((c0 & 0xF0u) == 0xE0u) {
            uint8_t c1 = p[1];
            uint8_t c2 = (c1 != 0) ? p[2] : 0;
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }
            cp = ((uint32_t)(c0 & 0x0Fu) << 12)
               | ((uint32_t)(c1 & 0x3Fu) << 6)
               | (uint32_t)(c2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) {
                return KIRA_EFIBOOT_ERR_FORMAT; /* Overlong or UTF-16 surrogate */
            }
            p += 3;
        } else if ((c0 & 0xF8u) == 0xF0u) {
            uint8_t c1 = p[1];
            uint8_t c2 = (c1 != 0) ? p[2] : 0;
            uint8_t c3 = (c2 != 0) ? p[3] : 0;
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }
            cp = ((uint32_t)(c0 & 0x07u) << 18)
               | ((uint32_t)(c1 & 0x3Fu) << 12)
               | ((uint32_t)(c2 & 0x3Fu) << 6)
               | (uint32_t)(c3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }
            p += 4;
        } else {
            return KIRA_EFIBOOT_ERR_FORMAT;
        }

        if (cp <= 0xFFFFu) {
            if (pos + 2 > out_cap) {
                return KIRA_EFIBOOT_ERR_OVERFLOW;
            }
            write_le16(out_buf + pos, (uint16_t)cp);
            pos += 2;
        } else {
            uint32_t v = cp - 0x10000u;
            uint16_t hi = (uint16_t)(0xD800u + (v >> 10));
            uint16_t lo = (uint16_t)(0xDC00u + (v & 0x3FFu));
            if (pos + 4 > out_cap) {
                return KIRA_EFIBOOT_ERR_OVERFLOW;
            }
            write_le16(out_buf + pos, hi);
            write_le16(out_buf + pos + 2, lo);
            pos += 4;
        }
    }

    /* NUL terminator (0x0000) */
    if (pos + 2 > out_cap) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    write_le16(out_buf + pos, 0u);
    pos += 2;

    *out_bytes = pos;
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_utf16le_to_utf8(const uint8_t *in_buf,
                                 size_t in_len,
                                 bool require_nul,
                                 char *out_utf8,
                                 size_t out_cap,
                                 size_t *out_consumed_bytes) {
    if (!in_buf || !out_utf8 || out_cap == 0) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }

    size_t in_pos = 0;
    size_t out_pos = 0;
    bool found_nul = false;

    while (in_pos + 2 <= in_len) {
        uint16_t u1 = read_le16(in_buf + in_pos);
        in_pos += 2;

        if (u1 == 0u) {
            found_nul = true;
            break;
        }

        uint32_t cp = 0;
        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
            /* High surrogate; must be followed by low surrogate */
            if (in_pos + 2 > in_len) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }
            uint16_t u2 = read_le16(in_buf + in_pos);
            if (u2 < 0xDC00u || u2 > 0xDFFFu) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }
            in_pos += 2;
            cp = 0x10000u + (((uint32_t)(u1 - 0xD800u) << 10) | (uint32_t)(u2 - 0xDC00u));
        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
            return KIRA_EFIBOOT_ERR_FORMAT; /* Unpaired low surrogate */
        } else {
            cp = u1;
        }

        if (cp < 0x80u) {
            if (out_pos + 2 > out_cap) {
                return KIRA_EFIBOOT_ERR_OVERFLOW;
            }
            out_utf8[out_pos++] = (char)cp;
        } else if (cp < 0x800u) {
            if (out_pos + 3 > out_cap) {
                return KIRA_EFIBOOT_ERR_OVERFLOW;
            }
            out_utf8[out_pos++] = (char)(0xC0u | (cp >> 6));
            out_utf8[out_pos++] = (char)(0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            if (out_pos + 4 > out_cap) {
                return KIRA_EFIBOOT_ERR_OVERFLOW;
            }
            out_utf8[out_pos++] = (char)(0xE0u | (cp >> 12));
            out_utf8[out_pos++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out_utf8[out_pos++] = (char)(0x80u | (cp & 0x3Fu));
        } else {
            if (out_pos + 5 > out_cap) {
                return KIRA_EFIBOOT_ERR_OVERFLOW;
            }
            out_utf8[out_pos++] = (char)(0xF0u | (cp >> 18));
            out_utf8[out_pos++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
            out_utf8[out_pos++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out_utf8[out_pos++] = (char)(0x80u | (cp & 0x3Fu));
        }
    }

    if (require_nul && !found_nul) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    if (!found_nul && (in_len % 2u) != 0u) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    out_utf8[out_pos] = '\0';
    if (out_consumed_bytes) {
        *out_consumed_bytes = in_pos;
    }
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_set_args_utf16(kira_efiboot_load_option_t *opt, const char *utf8_args) {
    if (!opt || !utf8_args) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (utf8_args[0] == '\0') {
        opt->optional_data_len = 0;
        return KIRA_EFIBOOT_OK;
    }
    size_t written = 0;
    int rc = kira_efiboot_utf8_to_utf16le(utf8_args,
                                          opt->optional_data,
                                          sizeof(opt->optional_data),
                                          &written);
    if (rc != KIRA_EFIBOOT_OK) {
        return rc;
    }
    opt->optional_data_len = written;
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_get_args_utf16(const kira_efiboot_load_option_t *opt,
                                char *out_utf8,
                                size_t out_cap) {
    if (!opt || !out_utf8 || out_cap == 0) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (opt->optional_data_len == 0) {
        out_utf8[0] = '\0';
        return KIRA_EFIBOOT_OK;
    }
    if (opt->optional_data_len > sizeof(opt->optional_data)) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    return kira_efiboot_utf16le_to_utf8(opt->optional_data,
                                        opt->optional_data_len,
                                        false,
                                        out_utf8,
                                        out_cap,
                                        NULL);
}

/* =========================================================================
 * EFI_LOAD_OPTION (Boot####) Binary Encoder & Decoder (UEFI Spec 3.1.3)
 * ========================================================================= */

int kira_efiboot_load_option_encode(const kira_efiboot_load_option_t *opt,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    size_t *out_len) {
    if (!opt || !out_buf || !out_len) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (opt->optional_data_len > KIRA_EFIBOOT_MAX_OPT_DATA) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (out_cap < KIRA_EFIBOOT_LOAD_OPT_HEADER_SIZE) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }

    size_t pos = KIRA_EFIBOOT_LOAD_OPT_HEADER_SIZE;

    /* 1. Description (NUL-terminated UTF-16LE) */
    size_t desc_bytes = 0;
    int rc = kira_efiboot_utf8_to_utf16le(opt->description,
                                          out_buf + pos,
                                          out_cap - pos,
                                          &desc_bytes);
    if (rc != KIRA_EFIBOOT_OK) {
        return rc;
    }
    pos += desc_bytes;

    /* 2. FilePathList (EFI_DEVICE_PATH_PROTOCOL node chain) */
    size_t dp_start = pos;

    /* 2a. Optional MEDIA_HARDDRIVE_DP (Type 4, SubType 1, Length 42) */
    if (opt->hd.present) {
        if (pos + KIRA_EFIBOOT_DP_HARDDRIVE_SIZE > out_cap) {
            return KIRA_EFIBOOT_ERR_OVERFLOW;
        }
        uint8_t *hd = out_buf + pos;
        hd[0] = KIRA_EFIBOOT_DP_TYPE_MEDIA;
        hd[1] = KIRA_EFIBOOT_DP_SUBTYPE_HARDDRIVE;
        write_le16(hd + 2, KIRA_EFIBOOT_DP_HARDDRIVE_SIZE);
        write_le32(hd + 4, opt->hd.partition_number);
        write_le64(hd + 8, opt->hd.partition_start_lba);
        write_le64(hd + 16, opt->hd.partition_size_lba);
        memcpy(hd + 24, opt->hd.signature, 16);
        hd[40] = opt->hd.mbr_type;
        hd[41] = opt->hd.signature_type;
        pos += KIRA_EFIBOOT_DP_HARDDRIVE_SIZE;
    }

    /* 2b. Optional MEDIA_FILEPATH_DP (Type 4, SubType 4, Length = 4 + utf16_bytes) */
    if (opt->file_path[0] != '\0') {
        if (pos + KIRA_EFIBOOT_DP_HEADER_SIZE > out_cap) {
            return KIRA_EFIBOOT_ERR_OVERFLOW;
        }
        uint8_t *fp_hdr = out_buf + pos;
        size_t fp_str_bytes = 0;
        rc = kira_efiboot_utf8_to_utf16le(opt->file_path,
                                          out_buf + pos + KIRA_EFIBOOT_DP_HEADER_SIZE,
                                          out_cap - (pos + KIRA_EFIBOOT_DP_HEADER_SIZE),
                                          &fp_str_bytes);
        if (rc != KIRA_EFIBOOT_OK) {
            return rc;
        }
        size_t fp_node_len = KIRA_EFIBOOT_DP_HEADER_SIZE + fp_str_bytes;
        if (fp_node_len > 0xFFFFu) {
            return KIRA_EFIBOOT_ERR_OVERFLOW;
        }
        fp_hdr[0] = KIRA_EFIBOOT_DP_TYPE_MEDIA;
        fp_hdr[1] = KIRA_EFIBOOT_DP_SUBTYPE_FILEPATH;
        write_le16(fp_hdr + 2, (uint16_t)fp_node_len);
        pos += fp_node_len;
    }

    /* 2c. END_ENTIRE_DP (Type 0x7F, SubType 0xFF, Length 4) */
    if (pos + KIRA_EFIBOOT_DP_END_SIZE > out_cap) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    out_buf[pos + 0] = KIRA_EFIBOOT_DP_TYPE_END;
    out_buf[pos + 1] = KIRA_EFIBOOT_DP_SUBTYPE_END_ENTIRE;
    write_le16(out_buf + pos + 2, KIRA_EFIBOOT_DP_END_SIZE);
    pos += KIRA_EFIBOOT_DP_END_SIZE;

    size_t dp_len = pos - dp_start;
    if (dp_len > 0xFFFFu) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }

    /* Write EFI_LOAD_OPTION fixed 6-byte header */
    write_le32(out_buf + 0, opt->attributes);
    write_le16(out_buf + 4, (uint16_t)dp_len);

    /* 3. OptionalData (trailing load arguments) */
    if (opt->optional_data_len > 0) {
        if (pos + opt->optional_data_len > out_cap) {
            return KIRA_EFIBOOT_ERR_OVERFLOW;
        }
        memcpy(out_buf + pos, opt->optional_data, opt->optional_data_len);
        pos += opt->optional_data_len;
    }

    *out_len = pos;
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_load_option_decode(const uint8_t *buf,
                                    size_t buf_len,
                                    kira_efiboot_load_option_t *out_opt) {
    if (!buf || !out_opt) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (buf_len < KIRA_EFIBOOT_LOAD_OPT_HEADER_SIZE + 2u) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    memset(out_opt, 0, sizeof(*out_opt));

    /* 1. Fixed 6-byte header */
    out_opt->attributes = read_le32(buf + 0);
    uint16_t dp_len = read_le16(buf + 4);
    out_opt->raw_file_path_list_len = dp_len;

    size_t pos = KIRA_EFIBOOT_LOAD_OPT_HEADER_SIZE;

    /* 2. Description (NUL-terminated UTF-16LE) */
    size_t desc_consumed = 0;
    int rc = kira_efiboot_utf16le_to_utf8(buf + pos,
                                          buf_len - pos,
                                          true,
                                          out_opt->description,
                                          sizeof(out_opt->description),
                                          &desc_consumed);
    if (rc != KIRA_EFIBOOT_OK) {
        return rc;
    }
    pos += desc_consumed;

    /* Validate FilePathList bounds */
    if (dp_len > buf_len - pos) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    /* 3. Parse EFI_DEVICE_PATH_PROTOCOL chain */
    size_t dp_end = pos + dp_len;
    bool saw_end_entire = false;

    while (pos < dp_end) {
        if (dp_end - pos < KIRA_EFIBOOT_DP_HEADER_SIZE) {
            return KIRA_EFIBOOT_ERR_FORMAT;
        }

        uint8_t dp_type = buf[pos + 0];
        uint8_t dp_sub  = buf[pos + 1];
        uint16_t node_len = read_le16(buf + pos + 2);

        if (node_len < KIRA_EFIBOOT_DP_HEADER_SIZE || node_len > dp_end - pos) {
            return KIRA_EFIBOOT_ERR_FORMAT;
        }

        if (dp_type == KIRA_EFIBOOT_DP_TYPE_END) {
            if (dp_sub == KIRA_EFIBOOT_DP_SUBTYPE_END_ENTIRE) {
                pos += node_len;
                saw_end_entire = true;
                break;
            }
            if (dp_sub == KIRA_EFIBOOT_DP_SUBTYPE_END_INST) {
                /* Multi-instance device path: stop after first instance,
                 * advance to dp_end so OptionalData offset remains exact. */
                pos = dp_end;
                saw_end_entire = true;
                break;
            }
            return KIRA_EFIBOOT_ERR_FORMAT;
        } else if (dp_type == KIRA_EFIBOOT_DP_TYPE_MEDIA &&
                   dp_sub == KIRA_EFIBOOT_DP_SUBTYPE_HARDDRIVE) {
            if (node_len != KIRA_EFIBOOT_DP_HARDDRIVE_SIZE) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }
            const uint8_t *hd = buf + pos;
            out_opt->hd.present             = true;
            out_opt->hd.partition_number    = read_le32(hd + 4);
            out_opt->hd.partition_start_lba = read_le64(hd + 8);
            out_opt->hd.partition_size_lba  = read_le64(hd + 16);
            memcpy(out_opt->hd.signature, hd + 24, 16);
            out_opt->hd.mbr_type            = hd[40];
            out_opt->hd.signature_type      = hd[41];
        } else if (dp_type == KIRA_EFIBOOT_DP_TYPE_MEDIA &&
                   dp_sub == KIRA_EFIBOOT_DP_SUBTYPE_FILEPATH) {
            const uint8_t *fp_payload = buf + pos + KIRA_EFIBOOT_DP_HEADER_SIZE;
            size_t fp_payload_len = (size_t)node_len - KIRA_EFIBOOT_DP_HEADER_SIZE;
            if (fp_payload_len < 2u || (fp_payload_len % 2u) != 0u) {
                return KIRA_EFIBOOT_ERR_FORMAT;
            }

            char segment[KIRA_EFIBOOT_MAX_PATH_BYTES];
            rc = kira_efiboot_utf16le_to_utf8(fp_payload,
                                              fp_payload_len,
                                              false,
                                              segment,
                                              sizeof(segment),
                                              NULL);
            if (rc != KIRA_EFIBOOT_OK) {
                return rc;
            }

            size_t cur_len = strlen(out_opt->file_path);
            size_t seg_len = strlen(segment);
            bool need_sep = (cur_len > 0 &&
                             out_opt->file_path[cur_len - 1] != '\\' &&
                             segment[0] != '\\');
            if (cur_len + (need_sep ? 1u : 0u) + seg_len + 1u > sizeof(out_opt->file_path)) {
                return KIRA_EFIBOOT_ERR_OVERFLOW;
            }
            if (need_sep) {
                out_opt->file_path[cur_len++] = '\\';
            }
            memcpy(out_opt->file_path + cur_len, segment, seg_len + 1u);
        } else {
            out_opt->unknown_dp_nodes++;
        }

        pos += node_len;
    }

    if (dp_len > 0 && !saw_end_entire) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    /* Advance to exact end of FilePathList before reading OptionalData */
    pos = dp_end;

    /* 4. OptionalData (trailing bytes) */
    size_t opt_len = buf_len - pos;
    if (opt_len > sizeof(out_opt->optional_data)) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    if (opt_len > 0) {
        memcpy(out_opt->optional_data, buf + pos, opt_len);
    }
    out_opt->optional_data_len = opt_len;

    return KIRA_EFIBOOT_OK;
}

/* =========================================================================
 * BootOrder (uint16_t[]) Binary Codec & Priority Manipulation
 * ========================================================================= */

int kira_efiboot_order_encode(const uint16_t *entries,
                              size_t count,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_len) {
    if (!out_len) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (count > 0 && (!entries || !out_buf)) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (count > SIZE_MAX / 2u) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    size_t needed = count * 2u;
    if (needed > out_cap) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    for (size_t i = 0; i < count; ++i) {
        write_le16(out_buf + i * 2u, entries[i]);
    }
    *out_len = needed;
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_order_decode(const uint8_t *buf,
                              size_t buf_len,
                              uint16_t *out_entries,
                              size_t max_entries,
                              size_t *out_count) {
    if (!out_count) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (buf_len > 0 && (!buf || !out_entries)) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if ((buf_len % 2u) != 0u) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    size_t count = buf_len / 2u;
    if (count > max_entries) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    for (size_t i = 0; i < count; ++i) {
        out_entries[i] = read_le16(buf + i * 2u);
    }
    *out_count = count;
    return KIRA_EFIBOOT_OK;
}

int kira_efiboot_order_find(const uint16_t *entries,
                            size_t count,
                            uint16_t boot_num) {
    if (!entries) {
        return -1;
    }
    for (size_t i = 0; i < count; ++i) {
        if (entries[i] == boot_num) {
            return (int)i;
        }
    }
    return -1;
}

int kira_efiboot_order_remove(uint16_t *entries,
                              size_t *io_count,
                              uint16_t boot_num) {
    if (!entries || !io_count) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    size_t count = *io_count;
    size_t write_idx = 0;
    bool removed = false;

    for (size_t i = 0; i < count; ++i) {
        if (entries[i] == boot_num) {
            removed = true;
            continue;
        }
        entries[write_idx++] = entries[i];
    }

    *io_count = write_idx;
    return removed ? KIRA_EFIBOOT_OK : KIRA_EFIBOOT_ERR_NOT_FOUND;
}

int kira_efiboot_order_promote(uint16_t *entries,
                               size_t *io_count,
                               size_t max_entries,
                               uint16_t boot_num) {
    if (!entries || !io_count || max_entries == 0) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (*io_count > max_entries) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }

    /* Compact out any existing occurrences of boot_num */
    size_t remaining = 0;
    for (size_t i = 0; i < *io_count; ++i) {
        if (entries[i] != boot_num) {
            entries[remaining++] = entries[i];
        }
    }

    if (remaining >= max_entries) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }

    /* Shift right by 1 and place boot_num at index 0 */
    if (remaining > 0) {
        memmove(entries + 1, entries, remaining * sizeof(uint16_t));
    }
    entries[0] = boot_num;
    *io_count = remaining + 1u;
    return KIRA_EFIBOOT_OK;
}

/* =========================================================================
 * GPT Partition Table Validation & LBA Bounds Hardening (UEFI Spec 5.3)
 * ========================================================================= */

bool kira_efigpt_part_is_empty(const kira_efigpt_part_entry_t *entry) {
    if (!entry) {
        return true;
    }
    uint8_t acc = 0u;
    for (size_t i = 0; i < 16u; ++i) {
        acc |= entry->type_guid[i];
    }
    return acc == 0u;
}

int kira_efigpt_validate_header(const kira_efigpt_header_t *hdr) {
    if (!hdr) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (memcmp(hdr->signature, KIRA_EFIGPT_SIGNATURE, KIRA_EFIGPT_SIGNATURE_LEN) != 0) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    if (hdr->header_size < KIRA_EFIGPT_HEADER_MIN_SIZE) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    /* Guard against undersized partition entries (< 128 bytes) and
     * entry-count overflow (> 128 entries) or table byte-length overflow. */
    if (hdr->part_entry_size < KIRA_EFIGPT_MIN_PART_ENTRY_SIZE) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    if (hdr->num_part_entries > KIRA_EFIGPT_MAX_PART_ENTRIES) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    if (hdr->num_part_entries > 0u &&
        (size_t)hdr->part_entry_size > SIZE_MAX / (size_t)hdr->num_part_entries) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    if (hdr->first_usable_lba > hdr->last_usable_lba) {
        return KIRA_EFIBOOT_ERR_BOUNDS;
    }
    return KIRA_EFIBOOT_OK;
}

int kira_efigpt_validate_no_overlaps(const kira_efigpt_part_entry_t *entries,
                                     size_t num_entries,
                                     uint64_t first_usable_lba,
                                     uint64_t last_usable_lba) {
    if (num_entries > KIRA_EFIGPT_MAX_PART_ENTRIES) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    if (num_entries > 0u && !entries) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (first_usable_lba > last_usable_lba) {
        return KIRA_EFIBOOT_ERR_BOUNDS;
    }

    /* 1. Validate individual non-empty partition LBA ranges */
    for (size_t i = 0; i < num_entries; ++i) {
        if (kira_efigpt_part_is_empty(&entries[i])) {
            continue;
        }
        /* Reject inverted LBA range */
        if (entries[i].first_lba > entries[i].last_lba) {
            return KIRA_EFIBOOT_ERR_BOUNDS;
        }
        /* Reject out-of-usable-range LBAs */
        if (entries[i].first_lba < first_usable_lba ||
            entries[i].last_lba > last_usable_lba) {
            return KIRA_EFIBOOT_ERR_BOUNDS;
        }
    }

    /* 2. Reject any overlapping non-empty GPT partition LBA ranges */
    for (size_t i = 0; i < num_entries; ++i) {
        if (kira_efigpt_part_is_empty(&entries[i])) {
            continue;
        }
        const kira_efigpt_part_entry_t *a = &entries[i];
        for (size_t j = i + 1u; j < num_entries; ++j) {
            if (kira_efigpt_part_is_empty(&entries[j])) {
                continue;
            }
            const kira_efigpt_part_entry_t *b = &entries[j];
            if (a->first_lba <= b->last_lba && b->first_lba <= a->last_lba) {
                return KIRA_EFIBOOT_ERR_OVERLAP;
            }
        }
    }

    return KIRA_EFIBOOT_OK;
}

int kira_efigpt_validate_table(const kira_efigpt_header_t *hdr,
                               const kira_efigpt_part_entry_t *entries,
                               size_t entries_count) {
    int rc = kira_efigpt_validate_header(hdr);
    if (rc != KIRA_EFIBOOT_OK) {
        return rc;
    }
    if (entries_count > KIRA_EFIGPT_MAX_PART_ENTRIES) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    if (entries_count < (size_t)hdr->num_part_entries) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    return kira_efigpt_validate_no_overlaps(entries,
                                            (size_t)hdr->num_part_entries,
                                            hdr->first_usable_lba,
                                            hdr->last_usable_lba);
}

int kira_efigpt_parse_and_validate_table(const uint8_t *header_buf,
                                         size_t header_len,
                                         const uint8_t *entries_buf,
                                         size_t entries_len,
                                         kira_efigpt_header_t *out_hdr,
                                         kira_efigpt_part_entry_t *out_entries,
                                         size_t out_entries_cap,
                                         size_t *out_active_count) {
    if (!header_buf || !out_hdr) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (header_len < KIRA_EFIGPT_HEADER_MIN_SIZE) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    kira_efigpt_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.signature, header_buf + 0, KIRA_EFIGPT_SIGNATURE_LEN);
    hdr.revision         = read_le32(header_buf + 8);
    hdr.header_size      = read_le32(header_buf + 12);
    hdr.my_lba           = read_le64(header_buf + 24);
    hdr.alternate_lba    = read_le64(header_buf + 32);
    hdr.first_usable_lba = read_le64(header_buf + 40);
    hdr.last_usable_lba  = read_le64(header_buf + 48);
    memcpy(hdr.disk_guid, header_buf + 56, 16u);
    hdr.part_entry_lba   = read_le64(header_buf + 72);
    hdr.num_part_entries = read_le32(header_buf + 80);
    hdr.part_entry_size  = read_le32(header_buf + 84);

    if (hdr.header_size > header_len) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    int rc = kira_efigpt_validate_header(&hdr);
    if (rc != KIRA_EFIBOOT_OK) {
        return rc;
    }

    size_t count = (size_t)hdr.num_part_entries;
    size_t stride = (size_t)hdr.part_entry_size;
    if (count > 0u) {
        if (!entries_buf || !out_entries) {
            return KIRA_EFIBOOT_ERR_INVALID;
        }
        if (count > out_entries_cap) {
            return KIRA_EFIBOOT_ERR_OVERFLOW;
        }
        size_t total_bytes = count * stride;
        if (total_bytes > entries_len) {
            return KIRA_EFIBOOT_ERR_FORMAT;
        }
    }

    size_t active = 0u;
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *raw = entries_buf + i * stride;
        kira_efigpt_part_entry_t *ent = &out_entries[i];
        memcpy(ent->type_guid, raw + 0, 16u);
        memcpy(ent->unique_guid, raw + 16, 16u);
        ent->first_lba  = read_le64(raw + 32);
        ent->last_lba   = read_le64(raw + 40);
        ent->attributes = read_le64(raw + 48);
        for (size_t k = 0; k < 36u; ++k) {
            ent->name_utf16[k] = read_le16(raw + 56u + k * 2u);
        }
        if (!kira_efigpt_part_is_empty(ent)) {
            active++;
        }
    }

    rc = kira_efigpt_validate_no_overlaps(out_entries,
                                          count,
                                          hdr.first_usable_lba,
                                          hdr.last_usable_lba);
    if (rc != KIRA_EFIBOOT_OK) {
        return rc;
    }

    *out_hdr = hdr;
    if (out_active_count) {
        *out_active_count = active;
    }
    return KIRA_EFIBOOT_OK;
}

static uint32_t efigpt_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned int bit = 0; bit < 8u; ++bit) {
            if ((crc & 1u) != 0u) {
                crc = (crc >> 1) ^ 0xEDB88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return crc;
}

int kira_efigpt_verify_table_crc32(const uint8_t *header_buf,
                                   size_t header_len,
                                   const uint8_t *entries_buf,
                                   size_t entries_len) {
    if (!header_buf) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (header_len < KIRA_EFIGPT_HEADER_MIN_SIZE) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    if (memcmp(header_buf, KIRA_EFIGPT_SIGNATURE, KIRA_EFIGPT_SIGNATURE_LEN) != 0) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    uint32_t header_size = read_le32(header_buf + 12);
    if (header_size < KIRA_EFIGPT_HEADER_MIN_SIZE || header_size > header_len) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    uint32_t num_entries = read_le32(header_buf + 80);
    uint32_t entry_size  = read_le32(header_buf + 84);
    if (entry_size < KIRA_EFIGPT_MIN_PART_ENTRY_SIZE) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }
    if (num_entries > KIRA_EFIGPT_MAX_PART_ENTRIES) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }
    if (num_entries > 0u &&
        (size_t)entry_size > SIZE_MAX / (size_t)num_entries) {
        return KIRA_EFIBOOT_ERR_OVERFLOW;
    }

    size_t array_bytes = (size_t)num_entries * (size_t)entry_size;
    if (array_bytes > 0u && !entries_buf) {
        return KIRA_EFIBOOT_ERR_INVALID;
    }
    if (array_bytes > entries_len) {
        return KIRA_EFIBOOT_ERR_FORMAT;
    }

    /* 1. Verify GPT HeaderCRC32 (offset 16..19) with HeaderCRC32 zeroed */
    uint32_t expected_hdr_crc = read_le32(header_buf + 16);
    static const uint8_t zero4[4] = { 0u, 0u, 0u, 0u };
    uint32_t hdr_crc = 0xFFFFFFFFu;
    hdr_crc = efigpt_crc32_update(hdr_crc, header_buf, 16u);
    hdr_crc = efigpt_crc32_update(hdr_crc, zero4, 4u);
    hdr_crc = efigpt_crc32_update(hdr_crc, header_buf + 20u, (size_t)header_size - 20u);
    hdr_crc = ~hdr_crc;
    if (hdr_crc != expected_hdr_crc) {
        return KIRA_EFIBOOT_ERR_CRC;
    }

    /* 2. Verify PartitionEntryArrayCRC32 (offset 88..91) */
    uint32_t expected_arr_crc = read_le32(header_buf + 88);
    uint32_t arr_crc = 0xFFFFFFFFu;
    if (array_bytes > 0u) {
        arr_crc = efigpt_crc32_update(arr_crc, entries_buf, array_bytes);
    }
    arr_crc = ~arr_crc;
    if (arr_crc != expected_arr_crc) {
        return KIRA_EFIBOOT_ERR_CRC;
    }

    return KIRA_EFIBOOT_OK;
}

/* =========================================================================
 * GPT A/B Boot-Try Counter Decrement & Peer-Slot Fallback (RFC-W23-T1 N24)
 * ========================================================================= */

int kira_gpt_ab_decrement_try(uint8_t tries[2],
                              uint8_t active_slot,
                              uint8_t *next_slot_out) {
    if (!tries || !next_slot_out || active_slot > 1u) {
        return -1;
    }

    if (tries[active_slot] > 0u) {
        tries[active_slot]--;
        if (tries[active_slot] > 0u) {
            *next_slot_out = active_slot;
            return KIRA_EFIBOOT_OK;
        }
    }

    uint8_t peer_slot = (uint8_t)(active_slot ^ 1u);
    if (tries[peer_slot] > 0u) {
        *next_slot_out = peer_slot;
        return KIRA_EFIBOOT_OK;
    }

    return -1;
}
