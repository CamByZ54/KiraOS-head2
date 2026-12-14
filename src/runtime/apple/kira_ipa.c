/*
 * Contract: kira_ipa_module
 *   requires:   non-NULL IPA/ZIP buffer or validated path without traversal.
 *   ensures:    verifies Payload/<app>.app/Info.plist and Mach-O binary containment.
 *   terminates: bounded by ZIP entry count.
 *   effects:    writes IPA inspection result only.
 */
#include "kira_ipa.h"

#include <string.h>

#define KIRA_IPA_INFO_PLIST_MAX_BYTES (4U * 1024U * 1024U)
#define KIRA_IPA_CS_MAX_BLOBS         64U

/* Little-endian / big-endian integer readers */
static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint64_t rd_be64(const uint8_t *p) {
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static uint32_t rd_u32(const uint8_t *p, bool be) {
    return be ? rd_be32(p) : rd_le32(p);
}

static bool u64_ranges_overlap(uint64_t a_off, uint64_t a_len,
                               uint64_t b_off, uint64_t b_len) {
    if (a_len == 0U || b_len == 0U) {
        return false;
    }
    if (a_off < b_off) {
        return (b_off - a_off) < a_len;
    }
    return (a_off - b_off) < b_len;
}

static void copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int kira_ipa_is_safe_entry(const uint8_t *name, size_t len) {
    size_t i = 0;
    size_t comp_start = 0;

    if (!name || len == 0 || len >= KIRA_IPA_PATH_MAX) {
        return 0;
    }
    /* Reject leading slash or backslash */
    if (name[0] == '/' || name[0] == '\\') {
        return 0;
    }
    /* Reject Windows drive prefix like "C:" */
    if (len >= 2 && name[1] == ':' &&
        ((name[0] >= 'A' && name[0] <= 'Z') ||
         (name[0] >= 'a' && name[0] <= 'z'))) {
        return 0;
    }

    for (i = 0; i <= len; i++) {
        uint8_t c = (i < len) ? name[i] : (uint8_t)'/';
        if (i < len) {
            /* Reject NUL, backslash, colon, and ASCII control bytes */
            if (c == '\0' || c == '\\' || c == ':' || c < 0x20U || c == 0x7FU) {
                return 0;
            }
            /* Reject UTF-8 C1 control sequences (U+0080..U+009F) */
            if (c == 0xC2U && (i + 1U) < len &&
                name[i + 1U] >= 0x80U && name[i + 1U] <= 0x9FU) {
                return 0;
            }
        }
        if (c == '/') {
            size_t comp_len = i - comp_start;
            /* Reject empty internal path segments ("//") */
            if (i < len && comp_len == 0U) {
                return 0;
            }
            /* Reject "." and ".." path segments */
            if ((comp_len == 1U && name[comp_start] == '.') ||
                (comp_len == 2U && name[comp_start] == '.' && name[comp_start + 1] == '.')) {
                return 0;
            }
            comp_start = i + 1;
        }
    }
    return 1;
}

static bool has_suffix(const char *s, size_t slen, const char *sfx) {
    size_t xlen = strlen(sfx);
    if (slen < xlen) {
        return false;
    }
    return memcmp(s + (slen - xlen), sfx, xlen) == 0;
}

/*
 * Parse "Payload/<App>.app/<rest>" from a validated entry name.
 * Returns true if under Payload/<App>.app/ and outputs app_name and rest.
 */
static bool parse_payload_entry(const uint8_t *name, size_t len,
                                char *app_out, size_t app_cap,
                                const char **rest_out, size_t *rest_len_out) {
    const char *s = (const char *)name;
    const char *p;
    const char *slash;
    size_t dir_len;
    size_t app_len;

    if (len <= 8U || memcmp(s, "Payload/", 8U) != 0) {
        return false;
    }
    p = s + 8U;
    slash = (const char *)memchr(p, '/', len - 8U);
    if (!slash) {
        return false;
    }
    dir_len = (size_t)(slash - p);
    if (dir_len <= 4U || memcmp(p + dir_len - 4U, ".app", 4U) != 0) {
        return false;
    }
    app_len = dir_len - 4U;
    if (app_len == 0U || app_len >= app_cap) {
        return false;
    }
    /* Reject hidden/dot-prefixed or trailing dot/space bundle names (e.g. "..app", "...app") */
    if (p[0] == '.' || p[app_len - 1U] == '.' || p[app_len - 1U] == ' ' ||
        !kira_ipa_is_safe_entry((const uint8_t *)p, app_len)) {
        return false;
    }
    memcpy(app_out, p, app_len);
    app_out[app_len] = '\0';

    *rest_out = slash + 1;
    *rest_len_out = len - (size_t)((slash + 1) - s);
    return true;
}

int kira_ipa_scan_buffer(const uint8_t *buf, size_t len, kira_ipa_info_t *out) {
    size_t min_eocd_pos;
    size_t pos;
    bool found_eocd = false;
    uint16_t disk_num = 0;
    uint16_t cd_disk = 0;
    uint16_t disk_entries = 0;
    uint16_t total_entries = 0;
    uint32_t cd_size = 0;
    uint32_t cd_offset = 0;
    size_t cd_cursor;
    size_t cd_end;
    uint16_t i;
    bool found_payload = false;
    bool has_exact_exec = false;

    if (!buf || !out) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (len < 22U) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    min_eocd_pos = (len > (65535U + 22U)) ? (len - (65535U + 22U)) : 0U;
    pos = len - 22U;
    for (;;) {
        if (rd_le32(buf + pos) == KIRA_IPA_ZIP_SIG_EOCD) {
            uint16_t comment_len = rd_le16(buf + pos + 20U);
            if ((size_t)comment_len == (len - pos - 22U)) {
                disk_num      = rd_le16(buf + pos + 4U);
                cd_disk       = rd_le16(buf + pos + 6U);
                disk_entries  = rd_le16(buf + pos + 8U);
                total_entries = rd_le16(buf + pos + 10U);
                cd_size       = rd_le32(buf + pos + 12U);
                cd_offset     = rd_le32(buf + pos + 16U);
                found_eocd = true;
                break;
            }
        }
        if (pos == min_eocd_pos) {
            break;
        }
        pos--;
    }

    if (!found_eocd) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    /* Reject multi-disk archives, mismatched entry counts, and ZIP64 sentinels */
    if (disk_num != 0U || cd_disk != 0U || disk_entries != total_entries ||
        total_entries == 0xFFFFU || cd_size == 0xFFFFFFFFU || cd_offset == 0xFFFFFFFFU) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (total_entries > KIRA_IPA_MAX_CD_ENTRIES) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if ((size_t)cd_offset > pos || (size_t)cd_size > (pos - (size_t)cd_offset)) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    cd_cursor = (size_t)cd_offset;
    cd_end = (size_t)cd_offset + (size_t)cd_size;

    for (i = 0; i < total_entries; i++) {
        uint16_t ver_made;
        uint16_t gp_flags;
        uint16_t method;
        uint32_t comp_sz;
        uint32_t uncomp_sz;
        uint16_t fname_len;
        uint16_t extra_len;
        uint16_t cmt_len;
        uint16_t disk_start;
        uint32_t ext_attr;
        uint32_t lfh_off;
        uint8_t host_os;
        uint16_t posix_type = 0U;
        bool is_dir_entry;
        size_t next_cursor;
        const uint8_t *fname;
        char app_name[KIRA_IPA_APP_NAME_MAX];
        const char *rest = NULL;
        size_t rest_len = 0;

        if (cd_end - cd_cursor < 46U) {
            memset(out, 0, sizeof(*out));
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        if (rd_le32(buf + cd_cursor) != KIRA_IPA_ZIP_SIG_CDFH) {
            memset(out, 0, sizeof(*out));
            return KIRA_IPA_ERR_BAD_ZIP;
        }

        ver_made   = rd_le16(buf + cd_cursor + 4U);
        gp_flags   = rd_le16(buf + cd_cursor + 8U);
        method     = rd_le16(buf + cd_cursor + 10U);
        comp_sz    = rd_le32(buf + cd_cursor + 20U);
        uncomp_sz  = rd_le32(buf + cd_cursor + 24U);
        fname_len  = rd_le16(buf + cd_cursor + 28U);
        extra_len  = rd_le16(buf + cd_cursor + 30U);
        cmt_len    = rd_le16(buf + cd_cursor + 32U);
        disk_start = rd_le16(buf + cd_cursor + 34U);
        ext_attr   = rd_le32(buf + cd_cursor + 38U);
        lfh_off    = rd_le32(buf + cd_cursor + 42U);

        if (cd_end - cd_cursor - 46U < (size_t)fname_len + (size_t)extra_len + (size_t)cmt_len) {
            memset(out, 0, sizeof(*out));
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        next_cursor = cd_cursor + 46U + (size_t)fname_len + (size_t)extra_len + (size_t)cmt_len;
        fname = buf + cd_cursor + 46U;

        /* Strict fail-closed Zip-Slip rejection on EVERY entry (including Unix/Darwin symlinks & special files) */
        if (!kira_ipa_is_safe_entry(fname, fname_len)) {
            memset(out, 0, sizeof(*out));
            return KIRA_IPA_ERR_ZIP_SLIP;
        }
        host_os = (uint8_t)(ver_made >> 8);
        posix_type = (uint16_t)((ext_attr >> 16) & 0xF000U);
        if (posix_type == 0xA000U || posix_type == 0x1000U ||
            posix_type == 0x2000U || posix_type == 0x6000U ||
            posix_type == 0xC000U ||
            ((host_os == 3U || host_os == 19U) &&
             posix_type != 0U && posix_type != 0x8000U && posix_type != 0x4000U)) {
            memset(out, 0, sizeof(*out));
            return KIRA_IPA_ERR_ZIP_SLIP;
        }

        is_dir_entry = (fname[fname_len - 1U] == '/') || (posix_type == 0x4000U);
        if (disk_start != 0U ||
            (gp_flags & (0x0001U | 0x0040U | 0x2000U)) != 0U ||
            (method != 0U && method != 8U) ||
            comp_sz == 0xFFFFFFFFU || uncomp_sz == 0xFFFFFFFFU || lfh_off == 0xFFFFFFFFU ||
            (size_t)lfh_off >= len || (size_t)comp_sz > (len - (size_t)lfh_off) ||
            (method == 0U && comp_sz != uncomp_sz) ||
            (method == 8U && comp_sz == 0U && uncomp_sz > 0U) ||
            (is_dir_entry && (comp_sz != 0U || uncomp_sz != 0U))) {
            memset(out, 0, sizeof(*out));
            return KIRA_IPA_ERR_BAD_ZIP;
        }

        /* Cross-check LFH against CDFH when local file records precede the Central Directory */
        if (cd_offset > 0U) {
            uint16_t lfh_flags;
            uint16_t lfh_method;
            uint32_t lfh_comp_sz;
            uint32_t lfh_uncomp_sz;
            uint16_t lfh_fname_len;
            uint16_t lfh_extra_len;
            size_t lfh_data_off;
            size_t lfh_var_len;

            if ((size_t)lfh_off >= (size_t)cd_offset ||
                ((size_t)cd_offset - (size_t)lfh_off) < 30U ||
                rd_le32(buf + lfh_off) != KIRA_IPA_ZIP_SIG_LFH) {
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            lfh_flags     = rd_le16(buf + lfh_off + 6U);
            lfh_method    = rd_le16(buf + lfh_off + 8U);
            lfh_comp_sz   = rd_le32(buf + lfh_off + 18U);
            lfh_uncomp_sz = rd_le32(buf + lfh_off + 22U);
            lfh_fname_len = rd_le16(buf + lfh_off + 26U);
            lfh_extra_len = rd_le16(buf + lfh_off + 28U);
            lfh_data_off  = (size_t)lfh_off + 30U;
            lfh_var_len   = (size_t)lfh_fname_len + (size_t)lfh_extra_len;

            if (lfh_var_len > (size_t)cd_offset - lfh_data_off ||
                (size_t)comp_sz > (size_t)cd_offset - (lfh_data_off + lfh_var_len)) {
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            if (!kira_ipa_is_safe_entry(buf + lfh_data_off, lfh_fname_len)) {
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_ZIP_SLIP;
            }
            if ((lfh_flags & (0x0001U | 0x0040U | 0x2000U)) != 0U ||
                ((gp_flags ^ lfh_flags) & 0x0008U) != 0U ||
                lfh_method != method ||
                lfh_fname_len != fname_len ||
                memcmp(buf + lfh_data_off, fname, fname_len) != 0) {
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            if ((lfh_flags & 0x0008U) == 0U) {
                if (lfh_comp_sz != comp_sz || lfh_uncomp_sz != uncomp_sz) {
                    memset(out, 0, sizeof(*out));
                    return KIRA_IPA_ERR_BAD_ZIP;
                }
            } else if ((lfh_comp_sz != 0U && lfh_comp_sz != comp_sz) ||
                       (lfh_uncomp_sz != 0U && lfh_uncomp_sz != uncomp_sz)) {
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_BAD_ZIP;
            }
        } else if (lfh_off != 0U || comp_sz != 0U || uncomp_sz != 0U) {
            memset(out, 0, sizeof(*out));
            return KIRA_IPA_ERR_BAD_ZIP;
        }

        if (parse_payload_entry(fname, fname_len, app_name, sizeof(app_name), &rest, &rest_len)) {
            found_payload = true;
            if (out->app_name[0] == '\0') {
                copy_str(out->app_name, sizeof(out->app_name), app_name);
            } else if (strcmp(out->app_name, app_name) != 0) {
                /* Fail closed on ambiguous multiple .app bundles under Payload/ */
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            if (!is_dir_entry && rest_len > 0) {
                if (rest_len == 10U && memcmp(rest, "Info.plist", 10U) == 0) {
                    if (out->has_info_plist ||
                        uncomp_sz > KIRA_IPA_INFO_PLIST_MAX_BYTES ||
                        comp_sz > KIRA_IPA_INFO_PLIST_MAX_BYTES) {
                        memset(out, 0, sizeof(*out));
                        return KIRA_IPA_ERR_BAD_ZIP;
                    }
                    out->has_info_plist = true;
                    memcpy(out->info_plist_path, fname, fname_len);
                    out->info_plist_path[fname_len] = '\0';
                    out->info_plist_lfh_offset = lfh_off;
                    out->info_plist_comp_size = comp_sz;
                    out->info_plist_uncomp_size = uncomp_sz;
                    out->info_plist_method = method;
                } else if (memchr(rest, '/', rest_len) == NULL) {
                    size_t an_len = strlen(out->app_name);
                    bool exact_match = (rest_len == an_len && memcmp(rest, out->app_name, an_len) == 0);
                    bool non_asset = !has_suffix(rest, rest_len, ".plist") &&
                                     !has_suffix(rest, rest_len, ".png") &&
                                     !has_suffix(rest, rest_len, ".car") &&
                                     !has_suffix(rest, rest_len, ".nib") &&
                                     !has_suffix(rest, rest_len, ".mobileprovision");
                    if (exact_match && has_exact_exec) {
                        memset(out, 0, sizeof(*out));
                        return KIRA_IPA_ERR_BAD_ZIP;
                    }
                    if (exact_match || (!out->has_executable && non_asset)) {
                        if (exact_match) {
                            has_exact_exec = true;
                        }
                        out->has_executable = true;
                        memcpy(out->exec_path, fname, fname_len);
                        out->exec_path[fname_len] = '\0';
                        out->exec_lfh_offset = lfh_off;
                        out->exec_comp_size = comp_sz;
                        out->exec_uncomp_size = uncomp_sz;
                        out->exec_method = method;
                    }
                }
            }
        }

        cd_cursor = next_cursor;
    }

    if (cd_cursor != cd_end) {
        memset(out, 0, sizeof(*out));
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    out->valid_zip = true;
    out->entry_count = total_entries;
    out->cd_offset = cd_offset;
    out->cd_size = cd_size;

    if (!found_payload) {
        return KIRA_IPA_ERR_NO_PAYLOAD;
    }
    if (!out->has_info_plist) {
        return KIRA_IPA_ERR_NO_INFO_PLIST;
    }
    if (!out->has_executable) {
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }
    return KIRA_IPA_OK;
}

int kira_ipa_get_stored_payload(const uint8_t *buf, size_t len,
                                uint32_t lfh_offset, uint32_t expected_size,
                                const uint8_t **out_data, size_t *out_len) {
    uint16_t gp_flags;
    uint16_t method;
    uint32_t lfh_comp_sz;
    uint32_t lfh_uncomp_sz;
    uint16_t fname_len;
    uint16_t extra_len;
    size_t data_off;
    bool has_data_desc;

    if (!buf || !out_data || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    *out_data = NULL;
    *out_len = 0U;

    if ((size_t)lfh_offset > len || len - (size_t)lfh_offset < 30U) {
        return KIRA_IPA_ERR_TRUNCATED;
    }
    if (rd_le32(buf + lfh_offset) != KIRA_IPA_ZIP_SIG_LFH) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    gp_flags      = rd_le16(buf + lfh_offset + 6U);
    method        = rd_le16(buf + lfh_offset + 8U);
    lfh_comp_sz   = rd_le32(buf + lfh_offset + 18U);
    lfh_uncomp_sz = rd_le32(buf + lfh_offset + 22U);
    fname_len     = rd_le16(buf + lfh_offset + 26U);
    extra_len     = rd_le16(buf + lfh_offset + 28U);
    if ((gp_flags & (0x0001U | 0x0040U | 0x2000U)) != 0U || fname_len == 0U ||
        lfh_comp_sz == 0xFFFFFFFFU || lfh_uncomp_sz == 0xFFFFFFFFU ||
        expected_size == 0xFFFFFFFFU) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (method != 0U) {
        return KIRA_IPA_ERR_COMPRESSED;
    }
    has_data_desc = ((gp_flags & 0x0008U) != 0U);
    if (has_data_desc) {
        if ((lfh_comp_sz != 0U && lfh_comp_sz != expected_size) ||
            (lfh_uncomp_sz != 0U && lfh_uncomp_sz != expected_size)) {
            return KIRA_IPA_ERR_BAD_ZIP;
        }
    } else {
        if (lfh_comp_sz != expected_size || lfh_uncomp_sz != expected_size) {
            return KIRA_IPA_ERR_BAD_ZIP;
        }
    }

    data_off = (size_t)lfh_offset + 30U;
    if ((size_t)fname_len + (size_t)extra_len > len - data_off) {
        return KIRA_IPA_ERR_TRUNCATED;
    }
    if (!kira_ipa_is_safe_entry(buf + data_off, fname_len)) {
        return KIRA_IPA_ERR_ZIP_SLIP;
    }
    if (buf[data_off + (size_t)fname_len - 1U] == '/') {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    data_off += (size_t)fname_len + (size_t)extra_len;
    if ((size_t)expected_size > len - data_off) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    *out_data = buf + data_off;
    *out_len = (size_t)expected_size;
    return KIRA_IPA_OK;
}

int kira_ipa_extract_entry(const uint8_t *buf, size_t len,
                           uint32_t lfh_offset,
                           uint32_t expected_comp_size,
                           uint32_t expected_uncomp_size,
                           uint8_t *out_buf, size_t out_cap,
                           size_t *out_len,
                           kira_ipa_inflate_fn inflate_cb,
                           void *user_ctx) {
    uint16_t gp_flags;
    uint16_t method;
    uint32_t lfh_comp_sz;
    uint32_t lfh_uncomp_sz;
    uint16_t fname_len;
    uint16_t extra_len;
    size_t data_off;
    bool has_data_desc;

    if (out_len) {
        *out_len = 0U;
    }
    if (!buf || !out_buf || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (expected_comp_size == 0xFFFFFFFFU || expected_uncomp_size == 0xFFFFFFFFU ||
        expected_comp_size > KIRA_IPA_EXTRACT_MAX_BYTES ||
        expected_uncomp_size > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if ((size_t)expected_uncomp_size > out_cap) {
        return KIRA_IPA_ERR_ARGS;
    }

    if ((size_t)lfh_offset > len || len - (size_t)lfh_offset < 30U) {
        return KIRA_IPA_ERR_TRUNCATED;
    }
    if (rd_le32(buf + lfh_offset) != KIRA_IPA_ZIP_SIG_LFH) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    gp_flags      = rd_le16(buf + lfh_offset + 6U);
    method        = rd_le16(buf + lfh_offset + 8U);
    lfh_comp_sz   = rd_le32(buf + lfh_offset + 18U);
    lfh_uncomp_sz = rd_le32(buf + lfh_offset + 22U);
    fname_len     = rd_le16(buf + lfh_offset + 26U);
    extra_len     = rd_le16(buf + lfh_offset + 28U);
    if ((gp_flags & (0x0001U | 0x0040U | 0x2000U)) != 0U || fname_len == 0U ||
        lfh_comp_sz == 0xFFFFFFFFU || lfh_uncomp_sz == 0xFFFFFFFFU) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (method != 0U && method != 8U) {
        return KIRA_IPA_ERR_COMPRESSED;
    }
    if (method == 0U && expected_comp_size != expected_uncomp_size) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (method == 8U && expected_comp_size == 0U && expected_uncomp_size > 0U) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    has_data_desc = ((gp_flags & 0x0008U) != 0U);
    if (has_data_desc) {
        if ((lfh_comp_sz != 0U && lfh_comp_sz != expected_comp_size) ||
            (lfh_uncomp_sz != 0U && lfh_uncomp_sz != expected_uncomp_size)) {
            return KIRA_IPA_ERR_BAD_ZIP;
        }
    } else {
        if (lfh_comp_sz != expected_comp_size || lfh_uncomp_sz != expected_uncomp_size) {
            return KIRA_IPA_ERR_BAD_ZIP;
        }
    }

    data_off = (size_t)lfh_offset + 30U;
    if ((size_t)fname_len > len - data_off ||
        (size_t)extra_len > (len - data_off - (size_t)fname_len)) {
        return KIRA_IPA_ERR_TRUNCATED;
    }
    if (!kira_ipa_is_safe_entry(buf + data_off, fname_len)) {
        return KIRA_IPA_ERR_ZIP_SLIP;
    }
    if (buf[data_off + (size_t)fname_len - 1U] == '/') {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    data_off += (size_t)fname_len + (size_t)extra_len;
    if ((size_t)expected_comp_size > len - data_off) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    if (method == 0U) {
        if (expected_uncomp_size > 0U) {
            memcpy(out_buf, buf + data_off, (size_t)expected_uncomp_size);
        }
        *out_len = (size_t)expected_uncomp_size;
        return KIRA_IPA_OK;
    }

    if (!inflate_cb) {
        return KIRA_IPA_ERR_COMPRESSED;
    }
    {
        size_t written = 0U;
        int irc = inflate_cb(buf + data_off, (size_t)expected_comp_size,
                             out_buf, out_cap, &written, user_ctx);
        if (irc != KIRA_IPA_OK) {
            return (irc < 0) ? irc : KIRA_IPA_ERR_BAD_ZIP;
        }
        if (written > out_cap || written != (size_t)expected_uncomp_size) {
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        *out_len = written;
        return KIRA_IPA_OK;
    }
}

int kira_ipa_extract_info_plist(const uint8_t *ipa_buf, size_t ipa_len,
                                const kira_ipa_info_t *info,
                                uint8_t *out_buf, size_t out_cap,
                                size_t *out_len,
                                kira_ipa_inflate_fn inflate_cb,
                                void *user_ctx) {
    if (out_len) {
        *out_len = 0U;
    }
    if (!ipa_buf || !info || !out_buf || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (!info->valid_zip || !info->has_info_plist) {
        return KIRA_IPA_ERR_NO_INFO_PLIST;
    }
    if (info->info_plist_comp_size > KIRA_IPA_INFO_PLIST_MAX_BYTES ||
        info->info_plist_uncomp_size > KIRA_IPA_INFO_PLIST_MAX_BYTES) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    return kira_ipa_extract_entry(ipa_buf, ipa_len,
                                  info->info_plist_lfh_offset,
                                  info->info_plist_comp_size,
                                  info->info_plist_uncomp_size,
                                  out_buf, out_cap, out_len,
                                  inflate_cb, user_ctx);
}

static uint32_t cpu_to_arch_flag(uint32_t cputype) {
    switch (cputype) {
        case KIRA_IPA_CPU_TYPE_ARM64:  return KIRA_IPA_ARCH_ARM64;
        case KIRA_IPA_CPU_TYPE_X86_64: return KIRA_IPA_ARCH_X86_64;
        case KIRA_IPA_CPU_TYPE_ARM:    return KIRA_IPA_ARCH_ARM32;
        case KIRA_IPA_CPU_TYPE_X86:    return KIRA_IPA_ARCH_X86_32;
        default:                       return KIRA_IPA_ARCH_NONE;
    }
}

static int inspect_macho_slice(const uint8_t *buf, size_t len,
                               bool check_cputype, uint32_t expected_cputype,
                               kira_ipa_macho_info_t *out) {
    uint32_t magic;
    bool is_64 = false;
    bool be = false;
    size_t hdr_size;
    uint32_t cputype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    size_t off;
    uint32_t i;
    uint32_t aflag;
    uint32_t cmd_align;

    if (len < 28U) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    magic = rd_le32(buf);
    if (magic == KIRA_IPA_MACHO_MAGIC_64) {
        is_64 = true;
        be = false;
    } else if (magic == KIRA_IPA_MACHO_CIGAM_64) {
        is_64 = true;
        be = true;
    } else if (magic == KIRA_IPA_MACHO_MAGIC_32) {
        is_64 = false;
        be = false;
    } else if (magic == KIRA_IPA_MACHO_CIGAM_32) {
        is_64 = false;
        be = true;
    } else {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }

    hdr_size = is_64 ? 32U : 28U;
    if (len < hdr_size) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    cputype    = rd_u32(buf + 4U, be);
    ncmds      = rd_u32(buf + 16U, be);
    sizeofcmds = rd_u32(buf + 20U, be);

    if (check_cputype && cputype != expected_cputype) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }
    if (ncmds > KIRA_IPA_MAX_LOAD_CMDS || (size_t)sizeofcmds > len - hdr_size) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }

    aflag = cpu_to_arch_flag(cputype);
    out->arch_flags |= aflag;
    if (out->primary_arch == KIRA_IPA_ARCH_NONE) {
        out->primary_arch = aflag;
    }
    out->slice_count++;

    cmd_align = is_64 ? 8U : 4U;
    off = hdr_size;
    for (i = 0; i < ncmds; i++) {
        uint32_t cmd;
        uint32_t cmdsize;

        if ((hdr_size + (size_t)sizeofcmds) - off < 8U) {
            return KIRA_IPA_ERR_MACHO_INVALID;
        }
        cmd     = rd_u32(buf + off, be);
        cmdsize = rd_u32(buf + off + 4U, be);
        if (cmdsize < 8U || (cmdsize % cmd_align) != 0U ||
            (size_t)cmdsize > (hdr_size + (size_t)sizeofcmds) - off) {
            return KIRA_IPA_ERR_MACHO_INVALID;
        }

        if (cmd == KIRA_IPA_LC_ENCRYPTION_INFO || cmd == KIRA_IPA_LC_ENCRYPTION_INFO_64) {
            uint32_t min_sz = (cmd == KIRA_IPA_LC_ENCRYPTION_INFO_64) ? 24U : 20U;
            uint32_t cryptoff;
            uint32_t cryptsize;
            uint32_t cryptid;

            if (cmdsize < min_sz) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            cryptoff  = rd_u32(buf + off + 8U, be);
            cryptsize = rd_u32(buf + off + 12U, be);
            cryptid   = rd_u32(buf + off + 16U, be);
            if (cryptoff > UINT32_MAX - cryptsize) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }

            out->has_encryption_info = true;
            out->cryptoff  = cryptoff;
            out->cryptsize = cryptsize;
            out->cryptid   = cryptid;

            if (cryptid != 0U) {
                out->fairplay_encrypted = true;
                out->valid_macho = true;
                return KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED;
            }
        } else if (cmd == KIRA_IPA_LC_BUILD_VERSION) {
            uint32_t ntools;
            if (cmdsize < 24U) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            ntools = rd_u32(buf + off + 20U, be);
            if ((size_t)ntools > (size_t)(cmdsize - 24U) / 8U) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            out->has_build_version = true;
            out->build_platform = rd_u32(buf + off + 8U, be);
            out->build_minos    = rd_u32(buf + off + 12U, be);
            out->build_sdk      = rd_u32(buf + off + 16U, be);
        } else if (cmd == KIRA_IPA_LC_DYLD_CHAINED_FIXUPS) {
            uint32_t dataoff;
            uint32_t datasize;
            if (cmdsize < 16U) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            dataoff  = rd_u32(buf + off + 8U, be);
            datasize = rd_u32(buf + off + 12U, be);
            if (dataoff > UINT32_MAX - datasize) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            out->has_chained_fixups = true;
            out->chained_fixups_dataoff  = dataoff;
            out->chained_fixups_datasize = datasize;
        } else if (cmd == KIRA_IPA_LC_CODE_SIGNATURE) {
            uint32_t dataoff;
            uint32_t datasize;
            if (cmdsize < 16U) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            dataoff  = rd_u32(buf + off + 8U, be);
            datasize = rd_u32(buf + off + 12U, be);
            if (dataoff > UINT32_MAX - datasize) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            out->has_code_signature = true;
            out->codesig_dataoff  = dataoff;
            out->codesig_datasize = datasize;
        }

        off += (size_t)cmdsize;
    }

    out->valid_macho = true;
    return KIRA_IPA_OK;
}

int kira_ipa_inspect_macho(const uint8_t *buf, size_t len,
                           kira_ipa_macho_info_t *out) {
    uint32_t magic_be;
    int rc;

    if (!buf || !out) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (len < 8U) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    magic_be = rd_be32(buf);
    if (magic_be == KIRA_IPA_FAT_MAGIC_32 || magic_be == KIRA_IPA_FAT_MAGIC_64) {
        bool fat64 = (magic_be == KIRA_IPA_FAT_MAGIC_64);
        uint32_t nfat = rd_be32(buf + 4U);
        size_t entry_sz = fat64 ? 32U : 20U;
        uint64_t min_slice_off;
        uint64_t seen_off[KIRA_IPA_MAX_FAT_ARCHS];
        uint64_t seen_sz[KIRA_IPA_MAX_FAT_ARCHS];
        uint32_t i;
        uint32_t j;

        if (nfat == 0U || nfat > KIRA_IPA_MAX_FAT_ARCHS) {
            return KIRA_IPA_ERR_MACHO_INVALID;
        }
        if ((size_t)nfat * entry_sz > len - 8U) {
            return KIRA_IPA_ERR_TRUNCATED;
        }

        min_slice_off = 8U + (uint64_t)nfat * (uint64_t)entry_sz;
        out->is_fat = true;
        for (i = 0; i < nfat; i++) {
            const uint8_t *e = buf + 8U + (size_t)i * entry_sz;
            uint32_t fat_cpu   = rd_be32(e + 0U);
            uint64_t slice_off = fat64 ? rd_be64(e + 8U) : (uint64_t)rd_be32(e + 8U);
            uint64_t slice_sz  = fat64 ? rd_be64(e + 16U) : (uint64_t)rd_be32(e + 12U);

            if (slice_off < min_slice_off) {
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            if (slice_off > (uint64_t)len || slice_sz > (uint64_t)len - slice_off ||
                slice_sz < 28U) {
                memset(out, 0, sizeof(*out));
                return KIRA_IPA_ERR_TRUNCATED;
            }
            for (j = 0; j < i; j++) {
                if (u64_ranges_overlap(slice_off, slice_sz, seen_off[j], seen_sz[j])) {
                    memset(out, 0, sizeof(*out));
                    return KIRA_IPA_ERR_MACHO_INVALID;
                }
            }
            seen_off[i] = slice_off;
            seen_sz[i]  = slice_sz;

            rc = inspect_macho_slice(buf + (size_t)slice_off, (size_t)slice_sz,
                                     true, fat_cpu, out);
            if (rc != KIRA_IPA_OK) {
                if (rc != KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED) {
                    memset(out, 0, sizeof(*out));
                }
                return rc;
            }
        }
        return KIRA_IPA_OK;
    }

    rc = inspect_macho_slice(buf, len, false, 0U, out);
    if (rc != KIRA_IPA_OK && rc != KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED) {
        memset(out, 0, sizeof(*out));
    }
    return rc;
}

static int extract_entitlements_from_slice(const uint8_t *slice, size_t slice_len,
                                           bool check_cputype, uint32_t expected_cpu,
                                           const uint8_t **out_plist, size_t *out_len) {
    kira_ipa_macho_info_t mi;
    const uint8_t *sb;
    size_t sb_cap;
    uint32_t sb_magic;
    uint32_t sb_len;
    uint32_t count;
    uint32_t i;
    int rc;

    memset(&mi, 0, sizeof(mi));
    rc = inspect_macho_slice(slice, slice_len, check_cputype, expected_cpu, &mi);
    if (rc != KIRA_IPA_OK && rc != KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED) {
        return rc;
    }
    if (!mi.has_code_signature) {
        return KIRA_IPA_ERR_NO_ENTITLEMENTS;
    }
    if ((size_t)mi.codesig_dataoff > slice_len ||
        (size_t)mi.codesig_datasize > slice_len - (size_t)mi.codesig_dataoff) {
        return KIRA_IPA_ERR_TRUNCATED;
    }
    if (mi.codesig_datasize < 12U) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }

    sb = slice + (size_t)mi.codesig_dataoff;
    sb_cap = (size_t)mi.codesig_datasize;
    sb_magic = rd_be32(sb);
    sb_len   = rd_be32(sb + 4U);
    count    = rd_be32(sb + 8U);

    if (sb_magic != KIRA_IPA_CSMAGIC_EMBEDDED_SIGNATURE ||
        sb_len < 12U || (size_t)sb_len > sb_cap ||
        count > KIRA_IPA_CS_MAX_BLOBS ||
        (size_t)count > (size_t)(sb_len - 12U) / 8U) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }

    for (i = 0; i < count; i++) {
        const uint8_t *idx = sb + 12U + (size_t)i * 8U;
        uint32_t slot_type = rd_be32(idx);
        uint32_t slot_off  = rd_be32(idx + 4U);

        if (slot_type == KIRA_IPA_CSSLOT_ENTITLEMENTS) {
            const uint8_t *blob;
            uint32_t blob_magic;
            uint32_t blob_len;

            if (slot_off > sb_len || (sb_len - slot_off) < 8U) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            blob = sb + (size_t)slot_off;
            blob_magic = rd_be32(blob);
            blob_len   = rd_be32(blob + 4U);
            if (blob_magic != KIRA_IPA_CSMAGIC_EMBEDDED_ENTITLEMENTS ||
                blob_len < 8U || blob_len > (sb_len - slot_off)) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            *out_plist = blob + 8U;
            *out_len   = (size_t)(blob_len - 8U);
            return KIRA_IPA_OK;
        }
    }

    return KIRA_IPA_ERR_NO_ENTITLEMENTS;
}

int kira_ipa_extract_entitlements(const uint8_t *macho_buf, size_t macho_len,
                                  const uint8_t **out_plist, size_t *out_len) {
    uint32_t magic_be;

    if (out_plist) {
        *out_plist = NULL;
    }
    if (out_len) {
        *out_len = 0U;
    }
    if (!macho_buf || !out_plist || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (macho_len < 8U) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    magic_be = rd_be32(macho_buf);
    if (magic_be == KIRA_IPA_FAT_MAGIC_32 || magic_be == KIRA_IPA_FAT_MAGIC_64) {
        bool fat64 = (magic_be == KIRA_IPA_FAT_MAGIC_64);
        uint32_t nfat = rd_be32(macho_buf + 4U);
        size_t entry_sz = fat64 ? 32U : 20U;
        uint64_t min_slice_off;
        uint64_t seen_off[KIRA_IPA_MAX_FAT_ARCHS];
        uint64_t seen_sz[KIRA_IPA_MAX_FAT_ARCHS];
        uint32_t i;
        uint32_t j;

        if (nfat == 0U || nfat > KIRA_IPA_MAX_FAT_ARCHS) {
            return KIRA_IPA_ERR_MACHO_INVALID;
        }
        if ((size_t)nfat * entry_sz > macho_len - 8U) {
            return KIRA_IPA_ERR_TRUNCATED;
        }
        min_slice_off = 8U + (uint64_t)nfat * (uint64_t)entry_sz;

        for (i = 0; i < nfat; i++) {
            const uint8_t *e = macho_buf + 8U + (size_t)i * entry_sz;
            uint32_t fat_cpu   = rd_be32(e + 0U);
            uint64_t slice_off = fat64 ? rd_be64(e + 8U) : (uint64_t)rd_be32(e + 8U);
            uint64_t slice_sz  = fat64 ? rd_be64(e + 16U) : (uint64_t)rd_be32(e + 12U);
            int rc;

            if (slice_off < min_slice_off) {
                return KIRA_IPA_ERR_MACHO_INVALID;
            }
            if (slice_off > (uint64_t)macho_len || slice_sz > (uint64_t)macho_len - slice_off ||
                slice_sz < 28U) {
                return KIRA_IPA_ERR_TRUNCATED;
            }
            for (j = 0; j < i; j++) {
                if (u64_ranges_overlap(slice_off, slice_sz, seen_off[j], seen_sz[j])) {
                    return KIRA_IPA_ERR_MACHO_INVALID;
                }
            }
            seen_off[i] = slice_off;
            seen_sz[i]  = slice_sz;

            rc = extract_entitlements_from_slice(macho_buf + (size_t)slice_off,
                                                 (size_t)slice_sz, true, fat_cpu,
                                                 out_plist, out_len);
            if (rc == KIRA_IPA_OK) {
                return KIRA_IPA_OK;
            }
            if (rc != KIRA_IPA_ERR_NO_ENTITLEMENTS) {
                *out_plist = NULL;
                *out_len = 0U;
                return rc;
            }
        }
        return KIRA_IPA_ERR_NO_ENTITLEMENTS;
    }

    return extract_entitlements_from_slice(macho_buf, macho_len, false, 0U,
                                           out_plist, out_len);
}

int kira_ipa_build_translation_plan(const kira_ipa_macho_info_t *macho,
                                    kira_ipa_host_arch_t host_arch,
                                    bool prefer_fex,
                                    kira_ipa_translation_plan_t *out_plan) {
    if (!macho || !out_plan) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out_plan, 0, sizeof(*out_plan));
    out_plan->host_arch = host_arch;
    out_plan->needs_darwin_abi_shim = true;

    if (!macho->valid_macho) {
        out_plan->translator = KIRA_IPA_TRANS_UNSUPPORTED;
        out_plan->fail_closed = true;
        copy_str(out_plan->reason, sizeof(out_plan->reason), "invalid Mach-O binary");
        return KIRA_IPA_ERR_MACHO_INVALID;
    }

    if (macho->fairplay_encrypted || macho->cryptid != 0U) {
        out_plan->translator = KIRA_IPA_TRANS_UNSUPPORTED;
        out_plan->fail_closed = true;
        copy_str(out_plan->reason, sizeof(out_plan->reason),
                 "fail-closed: FairPlay DRM encrypted binary (cryptid != 0)");
        return KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED;
    }

    if (host_arch == KIRA_IPA_HOST_X86_64) {
        if ((macho->arch_flags & KIRA_IPA_ARCH_X86_64) != 0U) {
            out_plan->guest_arch = KIRA_IPA_ARCH_X86_64;
            out_plan->translator = KIRA_IPA_TRANS_NATIVE;
            out_plan->needs_translation = false;
            copy_str(out_plan->reason, sizeof(out_plan->reason),
                     "native x86_64 slice with Darwin ABI shim");
            return KIRA_IPA_OK;
        }
        if ((macho->arch_flags & KIRA_IPA_ARCH_ARM64) != 0U) {
            out_plan->guest_arch = KIRA_IPA_ARCH_ARM64;
            out_plan->translator = KIRA_IPA_TRANS_QEMU_USER;
            out_plan->needs_translation = true;
            copy_str(out_plan->interpreter, sizeof(out_plan->interpreter),
                     "qemu-aarch64-static");
            copy_str(out_plan->reason, sizeof(out_plan->reason),
                     "ARM64 guest on x86_64 host via QEMU user-mode");
            return KIRA_IPA_OK;
        }
    } else if (host_arch == KIRA_IPA_HOST_ARM64) {
        if ((macho->arch_flags & KIRA_IPA_ARCH_ARM64) != 0U) {
            out_plan->guest_arch = KIRA_IPA_ARCH_ARM64;
            out_plan->translator = KIRA_IPA_TRANS_NATIVE;
            out_plan->needs_translation = false;
            copy_str(out_plan->reason, sizeof(out_plan->reason),
                     "native ARM64 slice with Darwin ABI shim");
            return KIRA_IPA_OK;
        }
        if ((macho->arch_flags & KIRA_IPA_ARCH_X86_64) != 0U) {
            out_plan->guest_arch = KIRA_IPA_ARCH_X86_64;
            out_plan->translator = prefer_fex ? KIRA_IPA_TRANS_FEX : KIRA_IPA_TRANS_QEMU_USER;
            out_plan->needs_translation = true;
            copy_str(out_plan->interpreter, sizeof(out_plan->interpreter),
                     prefer_fex ? "FEXInterpreter" : "qemu-x86_64-static");
            copy_str(out_plan->reason, sizeof(out_plan->reason),
                     prefer_fex ? "x86_64 guest on ARM64 host via FEX-Emu"
                                : "x86_64 guest on ARM64 host via QEMU user-mode");
            return KIRA_IPA_OK;
        }
    }

    out_plan->translator = KIRA_IPA_TRANS_UNSUPPORTED;
    out_plan->fail_closed = true;
    copy_str(out_plan->reason, sizeof(out_plan->reason), "unsupported Mach-O CPU architecture");
    return KIRA_IPA_ERR_UNSUPPORTED_ARCH;
}

/* Compact helpers for selftest LE/BE writes */
static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static int selftest_mock_inflate(const uint8_t *comp_data, size_t comp_len,
                                 uint8_t *out_buf, size_t out_cap,
                                 size_t *out_written, void *user_ctx) {
    const uint8_t *expected = (const uint8_t *)user_ctx;
    (void)comp_data;
    (void)comp_len;
    if (!expected || out_cap < 5U) {
        return KIRA_IPA_ERR_ARGS;
    }
    memcpy(out_buf, expected, 5U);
    *out_written = 5U;
    return KIRA_IPA_OK;
}

int kira_ipa_selftest(void) {
    /* 1. Zip-Slip checks */
    const uint8_t nul_path[12] = {'P','a','y','/','a','\0','b','.','t','x','t','x'};
    if (kira_ipa_is_safe_entry((const uint8_t *)"Payload/Demo.app/Info.plist", 27) != 1) {
        return -1;
    }
    if (kira_ipa_is_safe_entry((const uint8_t *)"../etc/passwd", 13) != 0) {
        return -2;
    }
    if (kira_ipa_is_safe_entry((const uint8_t *)"/etc/passwd", 11) != 0) {
        return -3;
    }
    if (kira_ipa_is_safe_entry(nul_path, sizeof(nul_path)) != 0) {
        return -4;
    }
    if (kira_ipa_is_safe_entry((const uint8_t *)"Payload//Demo.app/Info.plist", 28) != 0) {
        return -13;
    }
    if (kira_ipa_is_safe_entry((const uint8_t *)"Payload/./Demo.app/Info.plist", 29) != 0) {
        return -15;
    }
    {
        const uint8_t c1_path[12] = {'P','a','y','/',0xC2U,0x85U,'a','.','t','x','t','x'};
        if (kira_ipa_is_safe_entry(c1_path, sizeof(c1_path)) != 0) {
            return -20;
        }
        if (kira_ipa_is_safe_entry((const uint8_t *)"Payload/Demo.app/a:stream", 25) != 0) {
            return -21;
        }
    }

    /* 2. FairPlay encrypted Mach-O 64-bit fail-closed & overflow checks */
    {
        uint8_t macho[56];
        kira_ipa_macho_info_t mi;
        kira_ipa_translation_plan_t plan;

        memset(macho, 0, sizeof(macho));
        wr_le32(macho + 0,  KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(macho + 4,  KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(macho + 16, 1U);  /* ncmds */
        wr_le32(macho + 20, 24U); /* sizeofcmds */
        wr_le32(macho + 32, KIRA_IPA_LC_ENCRYPTION_INFO_64);
        wr_le32(macho + 36, 24U);
        wr_le32(macho + 40, 0x4000U);
        wr_le32(macho + 44, 0x8000U);
        wr_le32(macho + 48, 1U);  /* cryptid = 1 (FairPlay) */

        if (kira_ipa_inspect_macho(macho, sizeof(macho), &mi) != KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED) {
            return -5;
        }
        if (!mi.fairplay_encrypted || mi.cryptid != 1U) {
            return -6;
        }
        if (kira_ipa_build_translation_plan(&mi, KIRA_IPA_HOST_X86_64, true, &plan) != KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED) {
            return -7;
        }
        if (!plan.fail_closed) {
            return -8;
        }

        /* Decrypted cryptid = 0 should succeed and route ARM64->QEMU on x86_64 */
        wr_le32(macho + 48, 0U);
        if (kira_ipa_inspect_macho(macho, sizeof(macho), &mi) != KIRA_IPA_OK) {
            return -9;
        }
        if (kira_ipa_build_translation_plan(&mi, KIRA_IPA_HOST_X86_64, true, &plan) != KIRA_IPA_OK ||
            plan.translator != KIRA_IPA_TRANS_QEMU_USER || !plan.needs_translation) {
            return -10;
        }

        /* Truncated Mach-O header (< 28 bytes) must fail closed */
        if (kira_ipa_inspect_macho(macho, 16U, &mi) != KIRA_IPA_ERR_TRUNCATED || mi.valid_macho) {
            return -16;
        }

        /* cryptoff + cryptsize 32-bit wraparound must fail closed with zeroed output */
        wr_le32(macho + 40, 0xFFFF0000U);
        wr_le32(macho + 44, 0x00020000U);
        if (kira_ipa_inspect_macho(macho, sizeof(macho), &mi) != KIRA_IPA_ERR_MACHO_INVALID ||
            mi.valid_macho || mi.slice_count != 0U) {
            return -17;
        }
    }

    /* 2b. Overlapping Fat Mach-O slices must be rejected */
    {
        uint8_t fat[160];
        kira_ipa_macho_info_t mi;
        memset(fat, 0, sizeof(fat));
        wr_be32(fat + 0,  KIRA_IPA_FAT_MAGIC_32);
        wr_be32(fat + 4,  2U);
        wr_be32(fat + 8,  KIRA_IPA_CPU_TYPE_ARM64);
        wr_be32(fat + 16, 64U);
        wr_be32(fat + 20, 48U);
        wr_be32(fat + 28, KIRA_IPA_CPU_TYPE_X86_64);
        wr_be32(fat + 36, 80U);
        wr_be32(fat + 40, 48U);
        wr_le32(fat + 64, KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(fat + 68, KIRA_IPA_CPU_TYPE_ARM64);
        if (kira_ipa_inspect_macho(fat, sizeof(fat), &mi) != KIRA_IPA_ERR_MACHO_INVALID) {
            return -18;
        }
    }

    /* 2c. LC_BUILD_VERSION, LC_DYLD_CHAINED_FIXUPS, LC_CODE_SIGNATURE & entitlements extraction */
    {
        static const char ent_xml[] = "<plist><dict><key>get-task-allow</key><false/></dict></plist>";
        const size_t ent_len = sizeof(ent_xml) - 1U;
        uint8_t macho[256];
        kira_ipa_macho_info_t mi;
        const uint8_t *out_plist = NULL;
        size_t out_len = 0U;
        size_t cs_off = 96U;
        size_t sb_len = 28U + ent_len;

        memset(macho, 0, sizeof(macho));
        wr_le32(macho + 0,  KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(macho + 4,  KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(macho + 16, 3U);   /* ncmds */
        wr_le32(macho + 20, 56U);  /* sizeofcmds: 24 + 16 + 16 */

        /* cmd 0: LC_BUILD_VERSION (24 bytes) */
        wr_le32(macho + 32, KIRA_IPA_LC_BUILD_VERSION);
        wr_le32(macho + 36, 24U);
        wr_le32(macho + 40, KIRA_IPA_PLATFORM_IOS);
        wr_le32(macho + 44, 0x00100000U);
        wr_le32(macho + 48, 0x00110000U);
        wr_le32(macho + 52, 0U);

        /* cmd 1: LC_DYLD_CHAINED_FIXUPS (16 bytes) */
        wr_le32(macho + 56, KIRA_IPA_LC_DYLD_CHAINED_FIXUPS);
        wr_le32(macho + 60, 16U);
        wr_le32(macho + 64, 0x1000U);
        wr_le32(macho + 68, 0x200U);

        /* cmd 2: LC_CODE_SIGNATURE (16 bytes) */
        wr_le32(macho + 72, KIRA_IPA_LC_CODE_SIGNATURE);
        wr_le32(macho + 76, 16U);
        wr_le32(macho + 80, (uint32_t)cs_off);
        wr_le32(macho + 84, (uint32_t)sb_len);

        /* CS_SuperBlob at cs_off: header (12) + 1 index (8) + CS_GenericBlob (8 + ent_len) */
        wr_be32(macho + cs_off + 0U,  KIRA_IPA_CSMAGIC_EMBEDDED_SIGNATURE);
        wr_be32(macho + cs_off + 4U,  (uint32_t)sb_len);
        wr_be32(macho + cs_off + 8U,  1U);
        wr_be32(macho + cs_off + 12U, KIRA_IPA_CSSLOT_ENTITLEMENTS);
        wr_be32(macho + cs_off + 16U, 20U);
        wr_be32(macho + cs_off + 20U, KIRA_IPA_CSMAGIC_EMBEDDED_ENTITLEMENTS);
        wr_be32(macho + cs_off + 24U, (uint32_t)(8U + ent_len));
        memcpy(macho + cs_off + 28U, ent_xml, ent_len);

        if (kira_ipa_inspect_macho(macho, sizeof(macho), &mi) != KIRA_IPA_OK) {
            return -26;
        }
        if (!mi.has_build_version || mi.build_platform != KIRA_IPA_PLATFORM_IOS ||
            mi.build_minos != 0x00100000U || mi.build_sdk != 0x00110000U ||
            !mi.has_chained_fixups || mi.chained_fixups_dataoff != 0x1000U ||
            !mi.has_code_signature || mi.codesig_dataoff != (uint32_t)cs_off) {
            return -27;
        }
        if (kira_ipa_extract_entitlements(macho, sizeof(macho), &out_plist, &out_len) != KIRA_IPA_OK ||
            out_len != ent_len || memcmp(out_plist, ent_xml, ent_len) != 0) {
            return -28;
        }
        /* Absent entitlements slot returns KIRA_IPA_ERR_NO_ENTITLEMENTS */
        wr_be32(macho + cs_off + 12U, 0x00000002U);
        if (kira_ipa_extract_entitlements(macho, sizeof(macho), &out_plist, &out_len) != KIRA_IPA_ERR_NO_ENTITLEMENTS) {
            return -29;
        }
    }

    /* 3. Minimal EOCD + CDFH scan check */
    {
        uint8_t zip[256];
        const char *n1 = "Payload/App.app/Info.plist";
        const char *n2 = "Payload/App.app/App";
        size_t l1 = strlen(n1);
        size_t l2 = strlen(n2);
        size_t off = 0;
        kira_ipa_info_t info;

        memset(zip, 0, sizeof(zip));
        /* CDFH 1 */
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip + off + 28, (uint16_t)l1);
        memcpy(zip + off + 46, n1, l1);
        off += 46U + l1;
        /* CDFH 2 */
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip + off + 28, (uint16_t)l2);
        memcpy(zip + off + 46, n2, l2);
        off += 46U + l2;
        /* EOCD */
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip + off + 8, 2U);
        wr_le16(zip + off + 10, 2U);
        wr_le32(zip + off + 12, (uint32_t)off);
        wr_le32(zip + off + 16, 0U);
        off += 22U;

        if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_OK) {
            return -11;
        }
        if (!info.has_info_plist || !info.has_executable || strcmp(info.app_name, "App") != 0) {
            return -12;
        }

        /* Unix symlink entry must fail closed with KIRA_IPA_ERR_ZIP_SLIP */
        wr_le16(zip + 4U, (3U << 8) | 20U);
        wr_le32(zip + 38U, 0xA1FF0000U);
        if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_ERR_ZIP_SLIP) {
            return -19;
        }
        wr_le16(zip + 4U, 0U);
        wr_le32(zip + 38U, 0U);

        /* Darwin/macOS symlink entry (host_os == 19) must fail closed with KIRA_IPA_ERR_ZIP_SLIP */
        wr_le16(zip + 4U, (19U << 8) | 20U);
        wr_le32(zip + 38U, 0xA1FF0000U);
        if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_ERR_ZIP_SLIP) {
            return -22;
        }
        wr_le16(zip + 4U, 0U);
        wr_le32(zip + 38U, 0U);

        /* Oversized Info.plist must fail closed with zeroed output */
        wr_le32(zip + 20U, KIRA_IPA_INFO_PLIST_MAX_BYTES + 1U);
        wr_le32(zip + 24U, KIRA_IPA_INFO_PLIST_MAX_BYTES + 1U);
        if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_ERR_BAD_ZIP || info.valid_zip) {
            return -14;
        }
    }

    /* 3b. kira_ipa_extract_entry (method-0 & method-8 inflate_cb) + kira_ipa_extract_info_plist */
    {
        uint8_t zip[256];
        const char *n1 = "Payload/App.app/Info.plist";
        const char *plist_body = "<plist/>";
        const char *deflated_dummy = "AB";
        const char *inflated_expected = "HELLO";
        size_t l1 = strlen(n1);
        size_t plen = strlen(plist_body);
        uint8_t out_buf[32];
        size_t out_len = 0U;
        kira_ipa_info_t info;
        size_t off = 0U;

        /* Stored method-0 LFH + CDFH + EOCD */
        memset(zip, 0, sizeof(zip));
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
        wr_le32(zip + off + 18U, (uint32_t)plen);
        wr_le32(zip + off + 22U, (uint32_t)plen);
        wr_le16(zip + off + 26U, (uint16_t)l1);
        memcpy(zip + off + 30U, n1, l1);
        memcpy(zip + off + 30U + l1, plist_body, plen);
        off += 30U + l1 + plen;

        if (kira_ipa_extract_entry(zip, off, 0U, (uint32_t)plen, (uint32_t)plen,
                                   out_buf, sizeof(out_buf), &out_len, NULL, NULL) != KIRA_IPA_OK ||
            out_len != plen || memcmp(out_buf, plist_body, plen) != 0) {
            return -30;
        }

        memset(&info, 0, sizeof(info));
        info.valid_zip = true;
        info.has_info_plist = true;
        info.info_plist_lfh_offset = 0U;
        info.info_plist_comp_size = (uint32_t)plen;
        info.info_plist_uncomp_size = (uint32_t)plen;
        if (kira_ipa_extract_info_plist(zip, off, &info, out_buf, sizeof(out_buf),
                                        &out_len, NULL, NULL) != KIRA_IPA_OK ||
            out_len != plen || memcmp(out_buf, plist_body, plen) != 0) {
            return -31;
        }

        /* Method-8 Deflate LFH with NULL inflate_cb vs valid inflate_cb */
        memset(zip, 0, sizeof(zip));
        off = 0U;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
        wr_le16(zip + off + 8U, 8U); /* Deflate */
        wr_le32(zip + off + 18U, 2U);
        wr_le32(zip + off + 22U, 5U);
        wr_le16(zip + off + 26U, (uint16_t)l1);
        memcpy(zip + off + 30U, n1, l1);
        memcpy(zip + off + 30U + l1, deflated_dummy, 2U);
        off += 30U + l1 + 2U;

        if (kira_ipa_extract_entry(zip, off, 0U, 2U, 5U,
                                   out_buf, sizeof(out_buf), &out_len, NULL, NULL) != KIRA_IPA_ERR_COMPRESSED) {
            return -32;
        }
        if (kira_ipa_extract_entry(zip, off, 0U, 2U, 5U,
                                   out_buf, sizeof(out_buf), &out_len,
                                   selftest_mock_inflate, (void *)inflated_expected) != KIRA_IPA_OK ||
            out_len != 5U || memcmp(out_buf, inflated_expected, 5U) != 0) {
            return -33;
        }
    }

    /* 4. Adversarial Payload/.app boundary & LFH/CDFH mismatch checks */
    {
        uint8_t zip[256];
        const char *bad_app = "Payload/...app/Info.plist";
        const char *app_a = "Payload/A.app/Info.plist";
        const char *app_b = "Payload/B.app/Info.plist";
        size_t l_bad = strlen(bad_app);
        size_t la = strlen(app_a);
        size_t lb = strlen(app_b);
        size_t off = 0;
        kira_ipa_info_t info;

        /* Traversal-shaped bundle name "...app" must not resolve as a Payload bundle */
        memset(zip, 0, sizeof(zip));
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip + off + 28, (uint16_t)l_bad);
        memcpy(zip + off + 46, bad_app, l_bad);
        off += 46U + l_bad;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip + off + 8, 1U);
        wr_le16(zip + off + 10, 1U);
        wr_le32(zip + off + 12, (uint32_t)off);
        wr_le32(zip + off + 16, 0U);
        off += 22U;
        if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_ERR_NO_PAYLOAD) {
            return -23;
        }

        /* Multiple distinct .app bundles under Payload/ must fail closed */
        memset(zip, 0, sizeof(zip));
        off = 0;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip + off + 28, (uint16_t)la);
        memcpy(zip + off + 46, app_a, la);
        off += 46U + la;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip + off + 28, (uint16_t)lb);
        memcpy(zip + off + 46, app_b, lb);
        off += 46U + lb;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip + off + 8, 2U);
        wr_le16(zip + off + 10, 2U);
        wr_le32(zip + off + 12, (uint32_t)off);
        wr_le32(zip + off + 16, 0U);
        off += 22U;
        if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_ERR_BAD_ZIP || info.valid_zip) {
            return -24;
        }

        /* CDFH/LFH filename mismatch (Janus parser differential) must fail closed */
        memset(zip, 0, sizeof(zip));
        off = 0;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
        wr_le16(zip + off + 26, (uint16_t)lb);
        memcpy(zip + off + 30, app_b, lb);
        off += 30U + lb;
        {
            size_t cd_start = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
            wr_le16(zip + off + 28, (uint16_t)la);
            wr_le32(zip + off + 42, 0U);
            memcpy(zip + off + 46, app_a, la);
            off += 46U + la;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
            wr_le16(zip + off + 8, 1U);
            wr_le16(zip + off + 10, 1U);
            wr_le32(zip + off + 12, (uint32_t)(off - cd_start));
            wr_le32(zip + off + 16, (uint32_t)cd_start);
            off += 22U;
        }
        if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_ERR_BAD_ZIP || info.valid_zip) {
            return -25;
        }
    }

    return 0;
}


int kira_ipa_validate_payload_entry(const uint8_t *name, size_t len, char *app_out, size_t app_cap) {
    char app_buf[KIRA_IPA_APP_NAME_MAX];
    const char *rest = NULL;
    size_t rest_len = 0U;
    if (!name || (app_out && app_cap == 0U)) { return KIRA_IPA_ERR_ARGS; }
    if (!kira_ipa_is_safe_entry(name, len)) { return KIRA_IPA_ERR_ZIP_SLIP; }
    if (!parse_payload_entry(name, len, app_buf, sizeof(app_buf), &rest, &rest_len)) { return KIRA_IPA_ERR_NO_PAYLOAD; }
    if (app_out) {
        if (strlen(app_buf) >= app_cap) { return KIRA_IPA_ERR_ARGS; }
        copy_str(app_out, app_cap, app_buf);
    }
    return KIRA_IPA_OK;
}

int kira_ipa_validate_arm64_ios_macho(const uint8_t *buf, size_t len, uint32_t min_ios,
                                      uint32_t max_ios, kira_ipa_macho_info_t *out) {
    kira_ipa_macho_info_t mi;
    int rc;
    if (!buf || (max_ios != 0U && min_ios > max_ios)) { return KIRA_IPA_ERR_ARGS; }
    rc = kira_ipa_inspect_macho(buf, len, &mi);
    if (rc != KIRA_IPA_OK) { return rc; }
    if ((mi.arch_flags & KIRA_IPA_ARCH_ARM64) == 0U) { return KIRA_IPA_ERR_UNSUPPORTED_ARCH; }
    if (!mi.has_build_version || mi.build_platform != KIRA_IPA_PLATFORM_IOS || mi.build_minos == 0U ||
        (min_ios != 0U && mi.build_minos < min_ios) || (max_ios != 0U && mi.build_minos > max_ios)) {
        return KIRA_IPA_ERR_UNSUPPORTED_IOS;
    }
    if (out) { *out = mi; }
    return KIRA_IPA_OK;
}

int kira_ipa_loader_selftest(void) {
    char app[32];
    uint8_t macho[56];
    kira_ipa_macho_info_t mi;
    const uint8_t ctrl_path[] = {'P','a','y','l','o','a','d','/','D','e','m','o','.','a','p','p','/','a',0x07U,'b'};

    if (kira_ipa_selftest() != 0) { return -1; }
    if (kira_ipa_validate_payload_entry((const uint8_t *)"Payload/Demo.app/Info.plist", 27U, app, sizeof(app)) != KIRA_IPA_OK ||
        strcmp(app, "Demo") != 0) { return -2; }
    if (kira_ipa_validate_payload_entry((const uint8_t *)"Payload/Demo.app/../x", 21U, NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
        kira_ipa_validate_payload_entry((const uint8_t *)"/Payload/Demo.app/x", 19U, NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
        kira_ipa_validate_payload_entry((const uint8_t *)"Payload\\Demo.app\\x", 18U, NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
        kira_ipa_validate_payload_entry(ctrl_path, sizeof(ctrl_path), NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
        kira_ipa_validate_payload_entry((const uint8_t *)"Other/Demo.app/Info.plist", 25U, NULL, 0U) != KIRA_IPA_ERR_NO_PAYLOAD) {
        return -3;
    }
    memset(macho, 0, sizeof(macho));
    wr_le32(macho + 0, KIRA_IPA_MACHO_MAGIC_64);
    wr_le32(macho + 4, KIRA_IPA_CPU_TYPE_ARM64);
    wr_le32(macho + 16, 1U);
    wr_le32(macho + 20, 24U);
    wr_le32(macho + 32, KIRA_IPA_LC_BUILD_VERSION);
    wr_le32(macho + 36, 24U);
    wr_le32(macho + 40, KIRA_IPA_PLATFORM_IOS);
    wr_le32(macho + 44, KIRA_IPA_IOS_VER(16, 0, 0));
    wr_le32(macho + 48, KIRA_IPA_IOS_VER(17, 0, 0));
    if (kira_ipa_validate_arm64_ios_macho(macho, sizeof(macho), KIRA_IPA_IOS_VER(14, 0, 0),
                                          KIRA_IPA_IOS_VER(18, 0, 0), &mi) != KIRA_IPA_OK) { return -4; }
    if (kira_ipa_validate_arm64_ios_macho(macho, sizeof(macho), KIRA_IPA_IOS_VER(17, 0, 0), 0U, NULL) != KIRA_IPA_ERR_UNSUPPORTED_IOS ||
        kira_ipa_validate_arm64_ios_macho(macho, sizeof(macho), 0U, KIRA_IPA_IOS_VER(15, 0, 0), NULL) != KIRA_IPA_ERR_UNSUPPORTED_IOS) {
        return -5;
    }
    wr_le32(macho + 40, KIRA_IPA_PLATFORM_MACOS);
    if (kira_ipa_validate_arm64_ios_macho(macho, sizeof(macho), KIRA_IPA_IOS_VER(14, 0, 0), 0U, NULL) != KIRA_IPA_ERR_UNSUPPORTED_IOS) {
        return -6;
    }
    wr_le32(macho + 40, KIRA_IPA_PLATFORM_IOS);
    wr_le32(macho + 4, KIRA_IPA_CPU_TYPE_X86_64);
    if (kira_ipa_validate_arm64_ios_macho(macho, sizeof(macho), KIRA_IPA_IOS_VER(14, 0, 0), 0U, NULL) != KIRA_IPA_ERR_UNSUPPORTED_ARCH) {
        return -7;
    }
    return 0;
}
