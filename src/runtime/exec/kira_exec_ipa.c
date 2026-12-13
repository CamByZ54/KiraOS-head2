#include "kira_exec_ipa.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* Internal byte readers and helpers                                          */
/* -------------------------------------------------------------------------- */

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint32_t popcount_u32(uint32_t v) {
    uint32_t c = 0u;
    while (v != 0u) {
        c += (v & 1u);
        v >>= 1;
    }
    return c;
}

static void copy_bounded_str(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL || src_len == 0u) {
        dst[0] = '\0';
        return;
    }
    size_t n = src_len;
    if (n >= dst_cap) {
        n = dst_cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* -------------------------------------------------------------------------- */
/* Zip-slip and archive path validation                                       */
/* -------------------------------------------------------------------------- */

kira_exec_ipa_status_t kira_ipa_validate_zip_path(const char *path, size_t path_len) {
    if (path == NULL || path_len == 0u) {
        return KIRA_EXEC_IPA_ERR_INVALID_ARG;
    }
    if (path_len >= KIRA_EXEC_IPA_MAX_PATH) {
        return KIRA_EXEC_IPA_ERR_PATH_OVERFLOW;
    }
    if (path[0] == '/' || path[0] == '\\') {
        return KIRA_EXEC_IPA_ERR_ZIP_SLIP;
    }

    size_t comp_start = 0u;
    size_t comp_index = 0u;

    for (size_t i = 0u; i <= path_len; ++i) {
        char c = (i < path_len) ? path[i] : '/';

        if (i < path_len) {
            unsigned char uc = (unsigned char)c;
            if (uc == 0u || c == '\\' || uc < 0x20u || uc == 0x7Fu) {
                return KIRA_EXEC_IPA_ERR_ZIP_SLIP;
            }
            if (comp_index == 0u && c == ':') {
                return KIRA_EXEC_IPA_ERR_ZIP_SLIP;
            }
        }

        if (c == '/') {
            size_t comp_len = i - comp_start;
            if (comp_len == 0u) {
                /* Allow a single trailing slash for directory entries, reject '//' */
                if (i < path_len) {
                    return KIRA_EXEC_IPA_ERR_ZIP_SLIP;
                }
            } else if (comp_len == 2u && path[comp_start] == '.' && path[comp_start + 1u] == '.') {
                return KIRA_EXEC_IPA_ERR_ZIP_SLIP;
            }
            comp_start = i + 1u;
            comp_index++;
        }
    }

    return KIRA_EXEC_IPA_OK;
}

/* -------------------------------------------------------------------------- */
/* Minimal bounded XML plist reader                                           */
/* -------------------------------------------------------------------------- */

typedef struct {
    const char *p;
    const char *end;
} xml_cursor_t;

typedef enum {
    XML_TOK_EOF = 0,
    XML_TOK_OPEN,
    XML_TOK_CLOSE,
    XML_TOK_SELF_CLOSE,
    XML_TOK_ERROR
} xml_tok_kind_t;

typedef struct {
    xml_tok_kind_t kind;
    char           name[64];
} xml_tag_t;

static void xml_skip_ws(xml_cursor_t *c) {
    while (c->p < c->end && isspace((unsigned char)*c->p)) {
        c->p++;
    }
}

static bool xml_starts_with(const xml_cursor_t *c, const char *lit) {
    size_t n = strlen(lit);
    if ((size_t)(c->end - c->p) < n) {
        return false;
    }
    return memcmp(c->p, lit, n) == 0;
}

static bool xml_skip_ignored(xml_cursor_t *c) {
    for (;;) {
        xml_skip_ws(c);
        if (c->p >= c->end) {
            return true;
        }
        if (xml_starts_with(c, "<!--")) {
            c->p += 4;
            bool closed = false;
            while (c->p + 2 < c->end) {
                if (c->p[0] == '-' && c->p[1] == '-' && c->p[2] == '>') {
                    c->p += 3;
                    closed = true;
                    break;
                }
                c->p++;
            }
            if (!closed) {
                return false;
            }
            continue;
        }
        if (xml_starts_with(c, "<?")) {
            c->p += 2;
            bool closed = false;
            while (c->p + 1 < c->end) {
                if (c->p[0] == '?' && c->p[1] == '>') {
                    c->p += 2;
                    closed = true;
                    break;
                }
                c->p++;
            }
            if (!closed) {
                return false;
            }
            continue;
        }
        if (xml_starts_with(c, "<!")) {
            c->p += 2;
            bool closed = false;
            while (c->p < c->end) {
                if (*c->p == '>') {
                    c->p++;
                    closed = true;
                    break;
                }
                c->p++;
            }
            if (!closed) {
                return false;
            }
            continue;
        }
        return true;
    }
}

static xml_tag_t xml_next_tag(xml_cursor_t *c) {
    xml_tag_t tag;
    memset(&tag, 0, sizeof(tag));

    if (!xml_skip_ignored(c)) {
        tag.kind = XML_TOK_ERROR;
        return tag;
    }
    if (c->p >= c->end) {
        tag.kind = XML_TOK_EOF;
        return tag;
    }
    if (*c->p != '<') {
        tag.kind = XML_TOK_ERROR;
        return tag;
    }
    c->p++; /* skip '<' */
    if (c->p >= c->end) {
        tag.kind = XML_TOK_ERROR;
        return tag;
    }

    bool is_close = false;
    if (*c->p == '/') {
        is_close = true;
        c->p++;
    }

    size_t name_len = 0u;
    while (c->p < c->end) {
        char ch = *c->p;
        if (isspace((unsigned char)ch) || ch == '>' || ch == '/') {
            break;
        }
        if (name_len + 1u < sizeof(tag.name)) {
            tag.name[name_len++] = ch;
        }
        c->p++;
    }
    tag.name[name_len] = '\0';

    if (name_len == 0u) {
        tag.kind = XML_TOK_ERROR;
        return tag;
    }

    /* Advance to closing '>' while tracking quotes and self-closing '/' */
    bool in_quote = false;
    char quote_ch = '\0';
    bool self_close = false;

    while (c->p < c->end) {
        char ch = *c->p++;
        if (in_quote) {
            if (ch == quote_ch) {
                in_quote = false;
            }
            continue;
        }
        if (ch == '"' || ch == '\'') {
            in_quote = true;
            quote_ch = ch;
            continue;
        }
        if (ch == '>') {
            if (is_close) {
                tag.kind = XML_TOK_CLOSE;
            } else if (self_close) {
                tag.kind = XML_TOK_SELF_CLOSE;
            } else {
                tag.kind = XML_TOK_OPEN;
            }
            return tag;
        }
        if (ch == '/') {
            self_close = true;
        } else if (!isspace((unsigned char)ch)) {
            self_close = false;
        }
    }

    tag.kind = XML_TOK_ERROR;
    return tag;
}

static bool xml_read_text_and_close(xml_cursor_t *c,
                                    const char *expected_tag,
                                    char *out_buf,
                                    size_t out_cap) {
    size_t out_len = 0u;
    if (out_buf != NULL && out_cap > 0u) {
        out_buf[0] = '\0';
    }

    while (c->p < c->end && *c->p != '<') {
        char ch = *c->p;
        if (ch == '&') {
            if (xml_starts_with(c, "&amp;")) {
                ch = '&';
                c->p += 5;
            } else if (xml_starts_with(c, "&lt;")) {
                ch = '<';
                c->p += 4;
            } else if (xml_starts_with(c, "&gt;")) {
                ch = '>';
                c->p += 4;
            } else if (xml_starts_with(c, "&quot;")) {
                ch = '"';
                c->p += 6;
            } else if (xml_starts_with(c, "&apos;")) {
                ch = '\'';
                c->p += 6;
            } else {
                c->p++;
            }
        } else {
            c->p++;
        }

        if (out_buf != NULL && out_cap > 0u && out_len + 1u < out_cap) {
            out_buf[out_len++] = ch;
        }
    }

    if (out_buf != NULL && out_cap > 0u) {
        out_buf[out_len] = '\0';
    }

    xml_tag_t close_tag = xml_next_tag(c);
    if (close_tag.kind != XML_TOK_CLOSE || strcmp(close_tag.name, expected_tag) != 0) {
        return false;
    }
    return true;
}

static bool xml_skip_value(xml_cursor_t *c, const xml_tag_t *open_tag) {
    if (open_tag->kind == XML_TOK_SELF_CLOSE) {
        return true;
    }
    if (open_tag->kind != XML_TOK_OPEN) {
        return false;
    }

    if (strcmp(open_tag->name, "dict") != 0 && strcmp(open_tag->name, "array") != 0) {
        return xml_read_text_and_close(c, open_tag->name, NULL, 0u);
    }

    uint32_t depth = 1u;
    while (depth > 0u) {
        if (!xml_skip_ignored(c)) {
            return false;
        }
        while (c->p < c->end && *c->p != '<') {
            c->p++;
        }
        xml_tag_t t = xml_next_tag(c);
        if (t.kind == XML_TOK_EOF || t.kind == XML_TOK_ERROR) {
            return false;
        }
        if (t.kind == XML_TOK_OPEN) {
            if (depth >= 64u) {
                return false;
            }
            depth++;
        } else if (t.kind == XML_TOK_CLOSE) {
            depth--;
        }
    }
    return true;
}

static bool xml_seek_root_dict(xml_cursor_t *c) {
    bool saw_plist = false;
    for (;;) {
        xml_tag_t t = xml_next_tag(c);
        if (t.kind == XML_TOK_EOF || t.kind == XML_TOK_ERROR) {
            return false;
        }
        if (t.kind == XML_TOK_OPEN && strcmp(t.name, "plist") == 0) {
            saw_plist = true;
            continue;
        }
        if (t.kind == XML_TOK_OPEN && strcmp(t.name, "dict") == 0) {
            return saw_plist;
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Info.plist parser                                                          */
/* -------------------------------------------------------------------------- */

static bool is_safe_executable_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    for (const char *p = name; *p != '\0'; ++p) {
        unsigned char uc = (unsigned char)*p;
        if (*p == '/' || *p == '\\' || uc < 0x20u || uc == 0x7Fu) {
            return false;
        }
    }
    return true;
}

kira_exec_ipa_status_t kira_ipa_parse_info_plist(const uint8_t *xml_data,
                                                 size_t xml_len,
                                                 kira_ipa_info_plist_t *out_plist) {
    if (xml_data == NULL || xml_len == 0u || out_plist == NULL) {
        return KIRA_EXEC_IPA_ERR_INVALID_ARG;
    }
    if (xml_len > KIRA_EXEC_IPA_MAX_PLIST_BYTES) {
        return KIRA_EXEC_IPA_ERR_BAD_PLIST;
    }

    memset(out_plist, 0, sizeof(*out_plist));

    xml_cursor_t cur;
    cur.p = (const char *)xml_data;
    cur.end = cur.p + xml_len;

    if (!xml_seek_root_dict(&cur)) {
        return KIRA_EXEC_IPA_ERR_BAD_PLIST;
    }

    for (;;) {
        xml_tag_t t = xml_next_tag(&cur);
        if (t.kind == XML_TOK_CLOSE && strcmp(t.name, "dict") == 0) {
            break;
        }
        if (t.kind != XML_TOK_OPEN || strcmp(t.name, "key") != 0) {
            return KIRA_EXEC_IPA_ERR_BAD_PLIST;
        }

        char key[128];
        if (!xml_read_text_and_close(&cur, "key", key, sizeof(key))) {
            return KIRA_EXEC_IPA_ERR_BAD_PLIST;
        }

        xml_tag_t val_tag = xml_next_tag(&cur);
        if (val_tag.kind == XML_TOK_EOF || val_tag.kind == XML_TOK_ERROR || val_tag.kind == XML_TOK_CLOSE) {
            return KIRA_EXEC_IPA_ERR_BAD_PLIST;
        }

        if (strcmp(key, "CFBundleIdentifier") == 0 && val_tag.kind == XML_TOK_OPEN &&
            strcmp(val_tag.name, "string") == 0) {
            if (!xml_read_text_and_close(&cur, "string", out_plist->bundle_identifier,
                                         sizeof(out_plist->bundle_identifier))) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }
            out_plist->has_bundle_identifier = (out_plist->bundle_identifier[0] != '\0');
        } else if (strcmp(key, "CFBundleExecutable") == 0 && val_tag.kind == XML_TOK_OPEN &&
                   strcmp(val_tag.name, "string") == 0) {
            if (!xml_read_text_and_close(&cur, "string", out_plist->bundle_executable,
                                         sizeof(out_plist->bundle_executable))) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }
            out_plist->has_bundle_executable = (out_plist->bundle_executable[0] != '\0');
        } else if (strcmp(key, "CFBundleShortVersionString") == 0 && val_tag.kind == XML_TOK_OPEN &&
                   strcmp(val_tag.name, "string") == 0) {
            if (!xml_read_text_and_close(&cur, "string", out_plist->short_version,
                                         sizeof(out_plist->short_version))) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }
            out_plist->has_short_version = (out_plist->short_version[0] != '\0');
        } else if (strcmp(key, "MinimumOSVersion") == 0 && val_tag.kind == XML_TOK_OPEN &&
                   strcmp(val_tag.name, "string") == 0) {
            if (!xml_read_text_and_close(&cur, "string", out_plist->minimum_os_version,
                                         sizeof(out_plist->minimum_os_version))) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }
            out_plist->has_minimum_os_version = (out_plist->minimum_os_version[0] != '\0');
        } else if (strcmp(key, "UIRequiredDeviceCapabilities") == 0 &&
                   val_tag.kind == XML_TOK_OPEN && strcmp(val_tag.name, "array") == 0) {
            out_plist->has_required_device_caps = true;
            for (;;) {
                xml_tag_t item = xml_next_tag(&cur);
                if (item.kind == XML_TOK_CLOSE && strcmp(item.name, "array") == 0) {
                    break;
                }
                if (item.kind == XML_TOK_OPEN && strcmp(item.name, "string") == 0) {
                    char cap_buf[KIRA_EXEC_IPA_MAX_REQ_CAP_LEN];
                    if (!xml_read_text_and_close(&cur, "string", cap_buf, sizeof(cap_buf))) {
                        return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                    }
                    if (cap_buf[0] != '\0' &&
                        out_plist->required_device_cap_count < KIRA_EXEC_IPA_MAX_REQ_CAPS) {
                        copy_bounded_str(
                            out_plist->required_device_caps[out_plist->required_device_cap_count],
                            KIRA_EXEC_IPA_MAX_REQ_CAP_LEN,
                            cap_buf,
                            strlen(cap_buf));
                        out_plist->required_device_cap_count++;
                    }
                } else if (!xml_skip_value(&cur, &item)) {
                    return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                }
            }
        } else if (strcmp(key, "UIRequiredDeviceCapabilities") == 0 &&
                   val_tag.kind == XML_TOK_OPEN && strcmp(val_tag.name, "dict") == 0) {
            out_plist->has_required_device_caps = true;
            for (;;) {
                xml_tag_t subk = xml_next_tag(&cur);
                if (subk.kind == XML_TOK_CLOSE && strcmp(subk.name, "dict") == 0) {
                    break;
                }
                if (subk.kind != XML_TOK_OPEN || strcmp(subk.name, "key") != 0) {
                    return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                }
                char cap_key[KIRA_EXEC_IPA_MAX_REQ_CAP_LEN];
                if (!xml_read_text_and_close(&cur, "key", cap_key, sizeof(cap_key))) {
                    return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                }
                xml_tag_t subv = xml_next_tag(&cur);
                if (subv.kind == XML_TOK_SELF_CLOSE && strcmp(subv.name, "true") == 0) {
                    if (cap_key[0] != '\0' &&
                        out_plist->required_device_cap_count < KIRA_EXEC_IPA_MAX_REQ_CAPS) {
                        copy_bounded_str(
                            out_plist->required_device_caps[out_plist->required_device_cap_count],
                            KIRA_EXEC_IPA_MAX_REQ_CAP_LEN,
                            cap_key,
                            strlen(cap_key));
                        out_plist->required_device_cap_count++;
                    }
                } else if (!xml_skip_value(&cur, &subv)) {
                    return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                }
            }
        } else {
            if (!xml_skip_value(&cur, &val_tag)) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }
        }
    }

    if (!out_plist->has_bundle_identifier || !out_plist->has_bundle_executable) {
        return KIRA_EXEC_IPA_ERR_BAD_PLIST;
    }
    if (!is_safe_executable_name(out_plist->bundle_executable)) {
        return KIRA_EXEC_IPA_ERR_ZIP_SLIP;
    }

    return KIRA_EXEC_IPA_OK;
}

/* -------------------------------------------------------------------------- */
/* ZIP / IPA inspector and sandboxed extractor                                */
/* -------------------------------------------------------------------------- */

static bool match_payload_info_plist(const char *path,
                                     size_t path_len,
                                     char *out_app_name,
                                     size_t out_app_name_cap,
                                     char *out_prefix,
                                     size_t out_prefix_cap) {
    static const char prefix[] = "Payload/";
    static const char suffix[] = ".app/Info.plist";
    const size_t prefix_len = sizeof(prefix) - 1u;
    const size_t suffix_len = sizeof(suffix) - 1u;

    if (path_len <= prefix_len + suffix_len) {
        return false;
    }
    if (memcmp(path, prefix, prefix_len) != 0) {
        return false;
    }
    if (memcmp(path + path_len - suffix_len, suffix, suffix_len) != 0) {
        return false;
    }

    const char *app_start = path + prefix_len;
    size_t app_len = path_len - prefix_len - suffix_len;
    if (app_len == 0u) {
        return false;
    }
    for (size_t i = 0u; i < app_len; ++i) {
        if (app_start[i] == '/') {
            return false;
        }
    }

    copy_bounded_str(out_app_name, out_app_name_cap, app_start, app_len);

    /* Prefix is "Payload/<App>.app/" */
    size_t dir_prefix_len = prefix_len + app_len + 5u; /* ".app/" */
    copy_bounded_str(out_prefix, out_prefix_cap, path, dir_prefix_len);
    return true;
}

static kira_exec_ipa_status_t validate_and_decode_entry(const uint8_t *zip_data,
                                                        size_t cd_pos,
                                                        size_t cd_end,
                                                        size_t cd_offset,
                                                        size_t *out_next_cd_pos,
                                                        kira_ipa_entry_meta_t *out_meta) {
    if (cd_end - cd_pos < 46u) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }
    const uint8_t *hdr = zip_data + cd_pos;
    if (read_u32_le(hdr) != KIRA_EXEC_IPA_ZIP_SIG_CDFH) {
        return KIRA_EXEC_IPA_ERR_BAD_ZIP;
    }

    uint16_t comp_method = read_u16_le(hdr + 10u);
    uint32_t crc32 = read_u32_le(hdr + 16u);
    uint32_t comp_size = read_u32_le(hdr + 20u);
    uint32_t uncomp_size = read_u32_le(hdr + 24u);
    uint16_t name_len = read_u16_le(hdr + 28u);
    uint16_t extra_len = read_u16_le(hdr + 30u);
    uint16_t comment_len = read_u16_le(hdr + 32u);
    uint32_t lfh_offset = read_u32_le(hdr + 42u);

    size_t entry_total = 46u + (size_t)name_len + (size_t)extra_len + (size_t)comment_len;
    if (entry_total > cd_end - cd_pos) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }

    const char *name_ptr = (const char *)(hdr + 46u);
    kira_exec_ipa_status_t st = kira_ipa_validate_zip_path(name_ptr, name_len);
    if (st != KIRA_EXEC_IPA_OK) {
        return st;
    }

    /* Verify matching Local File Header (LFH) */
    if ((size_t)lfh_offset > cd_offset || cd_offset - (size_t)lfh_offset < 30u) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }
    const uint8_t *lfh = zip_data + lfh_offset;
    if (read_u32_le(lfh) != KIRA_EXEC_IPA_ZIP_SIG_LFH) {
        return KIRA_EXEC_IPA_ERR_BAD_ZIP;
    }

    uint16_t lfh_comp = read_u16_le(lfh + 8u);
    uint16_t lfh_name_len = read_u16_le(lfh + 26u);
    uint16_t lfh_extra_len = read_u16_le(lfh + 28u);

    size_t lfh_hdr_size = 30u + (size_t)lfh_name_len + (size_t)lfh_extra_len;
    if (lfh_hdr_size > cd_offset - (size_t)lfh_offset) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }
    if (lfh_name_len != name_len || lfh_comp != comp_method ||
        memcmp(lfh + 30u, name_ptr, name_len) != 0) {
        return KIRA_EXEC_IPA_ERR_HEADER_MISMATCH;
    }

    size_t data_offset = (size_t)lfh_offset + lfh_hdr_size;
    if ((size_t)comp_size > cd_offset - data_offset) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }

    memset(out_meta, 0, sizeof(*out_meta));
    copy_bounded_str(out_meta->path, sizeof(out_meta->path), name_ptr, name_len);
    out_meta->local_header_offset = lfh_offset;
    out_meta->data_offset = (uint32_t)data_offset;
    out_meta->compressed_size = comp_size;
    out_meta->uncompressed_size = uncomp_size;
    out_meta->crc32 = crc32;
    out_meta->compression_method = comp_method;
    out_meta->present = true;

    *out_next_cd_pos = cd_pos + entry_total;
    return KIRA_EXEC_IPA_OK;
}

kira_exec_ipa_status_t kira_ipa_inspect_zip(const uint8_t *zip_data,
                                            size_t zip_len,
                                            kira_ipa_inspect_result_t *out_result) {
    if (zip_data == NULL || out_result == NULL) {
        return KIRA_EXEC_IPA_ERR_INVALID_ARG;
    }
    memset(out_result, 0, sizeof(*out_result));

    if (zip_len < 22u) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }

    /* Locate End of Central Directory (EOCD) scanning backward */
    size_t max_comment = 65535u;
    size_t min_eocd = (zip_len > 22u + max_comment) ? (zip_len - 22u - max_comment) : 0u;
    size_t eocd_pos = 0u;
    bool found_eocd = false;

    for (size_t pos = zip_len - 22u; ; --pos) {
        if (read_u32_le(zip_data + pos) == KIRA_EXEC_IPA_ZIP_SIG_EOCD) {
            uint16_t comment_len = read_u16_le(zip_data + pos + 20u);
            if (pos + 22u + (size_t)comment_len == zip_len) {
                eocd_pos = pos;
                found_eocd = true;
                break;
            }
        }
        if (pos == min_eocd) {
            break;
        }
    }

    if (!found_eocd) {
        if (read_u32_le(zip_data) == KIRA_EXEC_IPA_ZIP_SIG_LFH) {
            return KIRA_EXEC_IPA_ERR_TRUNCATED;
        }
        return KIRA_EXEC_IPA_ERR_BAD_ZIP;
    }

    uint16_t total_entries = read_u16_le(zip_data + eocd_pos + 10u);
    uint32_t cd_size = read_u32_le(zip_data + eocd_pos + 12u);
    uint32_t cd_offset = read_u32_le(zip_data + eocd_pos + 16u);

    if (total_entries == 0u || total_entries > KIRA_EXEC_IPA_MAX_ENTRIES) {
        return KIRA_EXEC_IPA_ERR_BAD_ZIP;
    }
    if ((size_t)cd_offset > eocd_pos || (size_t)cd_size > eocd_pos - (size_t)cd_offset) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }

    size_t cd_pos = cd_offset;
    size_t cd_end = (size_t)cd_offset + (size_t)cd_size;
    bool saw_payload = false;

    /* Pass 1: Validate every entry in the archive and find Payload/<App>.app/Info.plist */
    for (uint32_t i = 0u; i < total_entries; ++i) {
        kira_ipa_entry_meta_t entry;
        size_t next_pos = 0u;
        kira_exec_ipa_status_t st = validate_and_decode_entry(
            zip_data, cd_pos, cd_end, cd_offset, &next_pos, &entry);
        if (st != KIRA_EXEC_IPA_OK) {
            return st;
        }
        cd_pos = next_pos;

        if (strncmp(entry.path, "Payload/", 8u) == 0) {
            saw_payload = true;
        }

        if (!out_result->info_plist_entry.present) {
            size_t path_len = strlen(entry.path);
            if (match_payload_info_plist(entry.path, path_len,
                                         out_result->app_name, sizeof(out_result->app_name),
                                         out_result->app_dir_prefix, sizeof(out_result->app_dir_prefix))) {
                out_result->info_plist_entry = entry;
            }
        }
    }

    out_result->total_entries = total_entries;

    if (!saw_payload) {
        return KIRA_EXEC_IPA_ERR_NO_PAYLOAD;
    }
    if (!out_result->info_plist_entry.present) {
        return KIRA_EXEC_IPA_ERR_NO_INFO_PLIST;
    }
    if (out_result->info_plist_entry.compression_method != 0u) {
        return KIRA_EXEC_IPA_ERR_UNSUPPORTED_COMP;
    }
    if (out_result->info_plist_entry.compressed_size != out_result->info_plist_entry.uncompressed_size) {
        return KIRA_EXEC_IPA_ERR_BAD_ZIP;
    }

    /* Parse Info.plist */
    kira_exec_ipa_status_t plist_st = kira_ipa_parse_info_plist(
        zip_data + out_result->info_plist_entry.data_offset,
        out_result->info_plist_entry.uncompressed_size,
        &out_result->info_plist);
    if (plist_st != KIRA_EXEC_IPA_OK) {
        return plist_st;
    }

    /* Build expected executable and entitlements paths */
    char expected_exec_path[KIRA_EXEC_IPA_MAX_PATH];
    int exec_n = snprintf(expected_exec_path, sizeof(expected_exec_path), "%s%s",
                          out_result->app_dir_prefix, out_result->info_plist.bundle_executable);
    if (exec_n <= 0 || (size_t)exec_n >= sizeof(expected_exec_path)) {
        return KIRA_EXEC_IPA_ERR_PATH_OVERFLOW;
    }

    char expected_ent_path[KIRA_EXEC_IPA_MAX_PATH];
    int ent_n = snprintf(expected_ent_path, sizeof(expected_ent_path),
                         "%sarchived-expanded-entitlements.xcent", out_result->app_dir_prefix);
    bool check_ent = (ent_n > 0 && (size_t)ent_n < sizeof(expected_ent_path));

    /* Pass 2: Locate CFBundleExecutable and optional entitlements */
    cd_pos = cd_offset;
    for (uint32_t i = 0u; i < total_entries; ++i) {
        kira_ipa_entry_meta_t entry;
        size_t next_pos = 0u;
        kira_exec_ipa_status_t st = validate_and_decode_entry(
            zip_data, cd_pos, cd_end, cd_offset, &next_pos, &entry);
        if (st != KIRA_EXEC_IPA_OK) {
            return st;
        }
        cd_pos = next_pos;

        if (!out_result->executable_entry.present && strcmp(entry.path, expected_exec_path) == 0) {
            out_result->executable_entry = entry;
        } else if (check_ent && !out_result->entitlements_entry.present &&
                   strcmp(entry.path, expected_ent_path) == 0) {
            out_result->entitlements_entry = entry;
        }
    }

    if (!out_result->executable_entry.present) {
        return KIRA_EXEC_IPA_ERR_NO_EXECUTABLE;
    }
    if (out_result->executable_entry.compression_method != 0u) {
        return KIRA_EXEC_IPA_ERR_UNSUPPORTED_COMP;
    }
    if (out_result->executable_entry.uncompressed_size < 32u) {
        return KIRA_EXEC_IPA_ERR_BAD_MACHO;
    }

    /* Validate Mach-O 64-bit header */
    const uint8_t *macho = zip_data + out_result->executable_entry.data_offset;
    uint32_t magic = read_u32_le(macho);
    if (magic != KIRA_EXEC_IPA_MACHO_MH_MAGIC_64 && magic != KIRA_EXEC_IPA_MACHO_MH_CIGAM_64) {
        return KIRA_EXEC_IPA_ERR_BAD_MACHO;
    }

    out_result->macho_valid = true;
    out_result->macho_is_64bit = true;
    out_result->macho_magic = magic;
    out_result->macho_cputype = read_u32_le(macho + 4u);
    out_result->macho_cpusubtype = read_u32_le(macho + 8u);
    out_result->macho_filetype = read_u32_le(macho + 12u);

    return KIRA_EXEC_IPA_OK;
}

kira_exec_ipa_status_t kira_ipa_extract_entry(const uint8_t *zip_data,
                                              size_t zip_len,
                                              const kira_ipa_entry_meta_t *entry,
                                              uint8_t *out_buf,
                                              size_t out_buf_cap,
                                              size_t *out_bytes_written) {
    if (zip_data == NULL || entry == NULL || out_buf == NULL || out_bytes_written == NULL) {
        return KIRA_EXEC_IPA_ERR_INVALID_ARG;
    }
    *out_bytes_written = 0u;

    if (!entry->present) {
        return KIRA_EXEC_IPA_ERR_INVALID_ARG;
    }
    kira_exec_ipa_status_t path_st = kira_ipa_validate_zip_path(entry->path, strlen(entry->path));
    if (path_st != KIRA_EXEC_IPA_OK) {
        return path_st;
    }
    if (entry->compression_method != 0u) {
        return KIRA_EXEC_IPA_ERR_UNSUPPORTED_COMP;
    }
    if (entry->compressed_size != entry->uncompressed_size) {
        return KIRA_EXEC_IPA_ERR_BAD_ZIP;
    }
    if ((size_t)entry->data_offset > zip_len ||
        (size_t)entry->uncompressed_size > zip_len - (size_t)entry->data_offset) {
        return KIRA_EXEC_IPA_ERR_TRUNCATED;
    }
    if ((size_t)entry->uncompressed_size > out_buf_cap) {
        return KIRA_EXEC_IPA_ERR_BUFFER_TOO_SMALL;
    }

    if (entry->uncompressed_size > 0u) {
        memcpy(out_buf, zip_data + entry->data_offset, entry->uncompressed_size);
    }
    *out_bytes_written = entry->uncompressed_size;
    return KIRA_EXEC_IPA_OK;
}

/* -------------------------------------------------------------------------- */
/* Default-deny entitlement-to-sandbox capability policy builder              */
/* -------------------------------------------------------------------------- */

static uint32_t map_entitlement_key_to_cap(const char *key) {
    if (strcmp(key, "com.apple.security.network.client") == 0 ||
        strcmp(key, "com.apple.security.network.server") == 0) {
        return KIRA_IPA_CAP_NETWORK;
    }
    if (strncmp(key, "com.apple.security.files.", 25u) == 0) {
        return KIRA_IPA_CAP_FILES;
    }
    if (strcmp(key, "com.apple.security.device.camera") == 0) {
        return KIRA_IPA_CAP_CAMERA;
    }
    if (strcmp(key, "com.apple.security.device.audio-input") == 0 ||
        strcmp(key, "com.apple.security.device.microphone") == 0) {
        return KIRA_IPA_CAP_MICROPHONE;
    }
    if (strcmp(key, "com.apple.security.personal-information.location") == 0) {
        return KIRA_IPA_CAP_LOCATION;
    }
    if (strcmp(key, "com.apple.security.device.bluetooth") == 0) {
        return KIRA_IPA_CAP_BLUETOOTH;
    }
    if (strcmp(key, "keychain-access-groups") == 0) {
        return KIRA_IPA_CAP_KEYCHAIN;
    }
    return KIRA_IPA_CAP_NONE;
}

kira_exec_ipa_status_t kira_ipa_build_sandbox_policy(const char *bundle_identifier,
                                                     const uint8_t *entitlements_xml,
                                                     size_t entitlements_len,
                                                     uint32_t audit_allow_mask,
                                                     bool audited,
                                                     kira_ipa_sandbox_policy_t *out_policy) {
    if (out_policy == NULL) {
        return KIRA_EXEC_IPA_ERR_INVALID_ARG;
    }
    memset(out_policy, 0, sizeof(*out_policy));

    out_policy->default_deny = true;
    out_policy->read_only_bundle_root = true;
    out_policy->audited = audited;
    out_policy->audit_allow_mask = audit_allow_mask & KIRA_IPA_CAP_ALL_KNOWN;

    if (bundle_identifier != NULL) {
        copy_bounded_str(out_policy->bundle_identifier,
                         sizeof(out_policy->bundle_identifier),
                         bundle_identifier,
                         strlen(bundle_identifier));
    }

    if (entitlements_xml != NULL && entitlements_len > 0u) {
        if (entitlements_len > KIRA_EXEC_IPA_MAX_PLIST_BYTES) {
            return KIRA_EXEC_IPA_ERR_BAD_PLIST;
        }

        xml_cursor_t cur;
        cur.p = (const char *)entitlements_xml;
        cur.end = cur.p + entitlements_len;

        if (!xml_seek_root_dict(&cur)) {
            return KIRA_EXEC_IPA_ERR_BAD_PLIST;
        }

        for (;;) {
            xml_tag_t t = xml_next_tag(&cur);
            if (t.kind == XML_TOK_CLOSE && strcmp(t.name, "dict") == 0) {
                break;
            }
            if (t.kind != XML_TOK_OPEN || strcmp(t.name, "key") != 0) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }

            char key[128];
            if (!xml_read_text_and_close(&cur, "key", key, sizeof(key))) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }

            xml_tag_t val_tag = xml_next_tag(&cur);
            if (val_tag.kind == XML_TOK_EOF || val_tag.kind == XML_TOK_ERROR ||
                val_tag.kind == XML_TOK_CLOSE) {
                return KIRA_EXEC_IPA_ERR_BAD_PLIST;
            }

            uint32_t cap = map_entitlement_key_to_cap(key);

            if (val_tag.kind == XML_TOK_SELF_CLOSE && strcmp(val_tag.name, "true") == 0) {
                out_policy->requested_caps |= cap;
            } else if (cap == KIRA_IPA_CAP_KEYCHAIN && val_tag.kind == XML_TOK_OPEN &&
                       strcmp(val_tag.name, "array") == 0) {
                bool has_group = false;
                for (;;) {
                    xml_tag_t item = xml_next_tag(&cur);
                    if (item.kind == XML_TOK_CLOSE && strcmp(item.name, "array") == 0) {
                        break;
                    }
                    if (item.kind == XML_TOK_OPEN && strcmp(item.name, "string") == 0) {
                        char grp[64];
                        if (!xml_read_text_and_close(&cur, "string", grp, sizeof(grp))) {
                            return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                        }
                        if (grp[0] != '\0') {
                            has_group = true;
                        }
                    } else if (!xml_skip_value(&cur, &item)) {
                        return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                    }
                }
                if (has_group) {
                    out_policy->requested_caps |= KIRA_IPA_CAP_KEYCHAIN;
                }
            } else {
                if (!xml_skip_value(&cur, &val_tag)) {
                    return KIRA_EXEC_IPA_ERR_BAD_PLIST;
                }
            }
        }
    }

    /* Default-deny: grant only capabilities explicitly requested, audited, and allowlisted */
    if (out_policy->audited) {
        out_policy->effective_caps = out_policy->requested_caps & out_policy->audit_allow_mask;
    } else {
        out_policy->effective_caps = KIRA_IPA_CAP_NONE;
    }

    out_policy->denied_caps = out_policy->requested_caps & ~out_policy->effective_caps;
    out_policy->granted_count = popcount_u32(out_policy->effective_caps);
    out_policy->denied_count = popcount_u32(out_policy->denied_caps);

    return KIRA_EXEC_IPA_OK;
}

const char *kira_exec_ipa_status_str(kira_exec_ipa_status_t status) {
    switch (status) {
        case KIRA_EXEC_IPA_OK:                   return "OK";
        case KIRA_EXEC_IPA_ERR_INVALID_ARG:      return "INVALID_ARG";
        case KIRA_EXEC_IPA_ERR_TRUNCATED:        return "TRUNCATED";
        case KIRA_EXEC_IPA_ERR_BAD_ZIP:          return "BAD_ZIP";
        case KIRA_EXEC_IPA_ERR_ZIP_SLIP:         return "ZIP_SLIP";
        case KIRA_EXEC_IPA_ERR_PATH_OVERFLOW:    return "PATH_OVERFLOW";
        case KIRA_EXEC_IPA_ERR_NO_PAYLOAD:       return "NO_PAYLOAD";
        case KIRA_EXEC_IPA_ERR_NO_INFO_PLIST:    return "NO_INFO_PLIST";
        case KIRA_EXEC_IPA_ERR_BAD_PLIST:        return "BAD_PLIST";
        case KIRA_EXEC_IPA_ERR_NO_EXECUTABLE:    return "NO_EXECUTABLE";
        case KIRA_EXEC_IPA_ERR_BAD_MACHO:        return "BAD_MACHO";
        case KIRA_EXEC_IPA_ERR_UNSUPPORTED_COMP: return "UNSUPPORTED_COMP";
        case KIRA_EXEC_IPA_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case KIRA_EXEC_IPA_ERR_HEADER_MISMATCH:  return "HEADER_MISMATCH";
        default:                                 return "UNKNOWN";
    }
}
