#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_android_zygote.h"
#include "kira_hugepage.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/*
 * Contract: kira_android_zygote_module
 *   requires:   non-NULL spawn command, allocator, or sandbox plan pointers.
 *   ensures:    enforces UID/GID isolation, dotdot path rejection, and zero-cap sandbox plans.
 *   terminates: bounded linear scan of spawn args and fixed UID/group bitmaps.
 *   effects:    updates caller-provided spawn request, allocator, or sandbox plan only.
 */

/* ---- Internal helpers ---- */

/*
 * Contract: kira_zygote_is_digit
 *   requires:   none.
 *   ensures:    returns true iff c is an ASCII decimal digit ['0'..'9'].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool kira_zygote_is_digit(char c) {
    return (c >= '0' && c <= '9');
}

/*
 * Contract: kira_zygote_has_ctrl_chars
 *   requires:   s != NULL when len > 0.
 *   ensures:    returns true iff s[0..len) contains ASCII control chars (< 0x20 or 0x7F).
 *   terminates: O(len).
 *   effects:    none (pure).
 */
static bool kira_zygote_has_ctrl_chars(const char *s, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_zygote_path_has_dotdot
 *   requires:   path != NULL when len > 0.
 *   ensures:    returns true iff any slash-delimited segment of path[0..len) is "..".
 *   terminates: O(len).
 *   effects:    none (pure).
 */
static bool kira_zygote_path_has_dotdot(const char *path, size_t len) {
    size_t pos = 0U;
    while (pos < len) {
        if (path[pos] == '\\') {
            return true;
        }
        while (pos < len && path[pos] == '/') {
            ++pos;
        }
        size_t start = pos;
        while (pos < len && path[pos] != '/') {
            if (path[pos] == '\\') {
                return true;
            }
            ++pos;
        }
        size_t seg_len = pos - start;
        if (seg_len == 2U && path[start] == '.' && path[start + 1U] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_zygote_has_path_sep_or_dotdot
 *   requires:   s != NULL when len > 0.
 *   ensures:    returns true iff s[0..len) contains '/', '\\', or "..".
 *   terminates: O(len).
 *   effects:    none (pure).
 */
static bool kira_zygote_has_path_sep_or_dotdot(const char *s, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] == '/' || s[i] == '\\') {
            return true;
        }
        if (s[i] == '.' && i + 1U < len && s[i + 1U] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_zygote_parse_u32_dec
 *   requires:   s != NULL, out != NULL, len > 0.
 *   ensures:    parses unsigned decimal into *out on KIRA_ZYGOTE_OK; rejects overflow/syntax.
 *   terminates: O(len).
 *   effects:    writes *out on KIRA_ZYGOTE_OK.
 */
static int kira_zygote_parse_u32_dec(const char *s, size_t len, uint32_t *out) {
    if (s == NULL || out == NULL || len == 0U) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }
    uint64_t acc = 0U;
    for (size_t i = 0; i < len; ++i) {
        if (!kira_zygote_is_digit(s[i])) {
            return KIRA_ZYGOTE_ERR_SYNTAX;
        }
        acc = acc * 10U + (uint64_t)(s[i] - '0');
        if (acc > UINT32_MAX) {
            return KIRA_ZYGOTE_ERR_RANGE;
        }
    }
    *out = (uint32_t)acc;
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_parse_u64_auto
 *   requires:   s != NULL, out != NULL, len > 0.
 *   ensures:    parses decimal or 0x hex uint64_t into *out on KIRA_ZYGOTE_OK.
 *   terminates: O(len).
 *   effects:    writes *out on KIRA_ZYGOTE_OK.
 */
static int kira_zygote_parse_u64_auto(const char *s, size_t len, uint64_t *out) {
    if (s == NULL || out == NULL || len == 0U) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }
    uint64_t acc = 0U;
    if (len > 2U && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        for (size_t i = 2U; i < len; ++i) {
            uint64_t d;
            char c = s[i];
            if (c >= '0' && c <= '9') {
                d = (uint64_t)(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                d = (uint64_t)(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                d = (uint64_t)(c - 'A' + 10);
            } else {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            if (acc > (UINT64_MAX - d) / 16U) {
                return KIRA_ZYGOTE_ERR_RANGE;
            }
            acc = (acc << 4U) | d;
        }
        *out = acc;
        return KIRA_ZYGOTE_OK;
    }

    for (size_t i = 0; i < len; ++i) {
        if (!kira_zygote_is_digit(s[i])) {
            return KIRA_ZYGOTE_ERR_SYNTAX;
        }
        uint64_t d = (uint64_t)(s[i] - '0');
        if (acc > (UINT64_MAX - d) / 10U) {
            return KIRA_ZYGOTE_ERR_RANGE;
        }
        acc = acc * 10U + d;
    }
    *out = acc;
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_parse_u32_auto
 *   requires:   s != NULL, out != NULL, len > 0.
 *   ensures:    parses decimal or 0x hex uint32_t into *out on KIRA_ZYGOTE_OK.
 *   terminates: O(len).
 *   effects:    writes *out on KIRA_ZYGOTE_OK.
 */
static int kira_zygote_parse_u32_auto(const char *s, size_t len, uint32_t *out) {
    uint64_t v = 0U;
    int rc = kira_zygote_parse_u64_auto(s, len, &v);
    if (rc != KIRA_ZYGOTE_OK) {
        return rc;
    }
    if (v > UINT32_MAX) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    *out = (uint32_t)v;
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_copy_str
 *   requires:   src != NULL, dst != NULL, dst_size > 0.
 *   ensures:    copies non-empty control-free string into dst with NUL termination.
 *   terminates: O(len).
 *   effects:    writes dst[0..len].
 */
static int kira_zygote_copy_str(const char *src, size_t len, char *dst, size_t dst_size) {
    if (src == NULL || dst == NULL || dst_size == 0U) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (len == 0U) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }
    if (kira_zygote_has_ctrl_chars(src, len)) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }
    if (len >= dst_size) {
        return KIRA_ZYGOTE_ERR_OVERFLOW;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_starts_with
 *   requires:   line != NULL when line_len > 0, prefix != NULL.
 *   ensures:    returns true iff line starts with prefix; sets *out_prefix_len if non-NULL.
 *   terminates: O(strlen(prefix)).
 *   effects:    writes *out_prefix_len on match when non-NULL.
 */
static bool kira_zygote_starts_with(const char *line, size_t line_len,
                                    const char *prefix, size_t *out_prefix_len) {
    size_t plen = strlen(prefix);
    if (line_len < plen) {
        return false;
    }
    if (memcmp(line, prefix, plen) == 0) {
        if (out_prefix_len != NULL) {
            *out_prefix_len = plen;
        }
        return true;
    }
    return false;
}

/*
 * Contract: kira_zygote_str_eq
 *   requires:   line != NULL when line_len > 0, lit != NULL.
 *   ensures:    returns true iff line[0..line_len) equals lit exactly.
 *   terminates: O(strlen(lit)).
 *   effects:    none (pure).
 */
static bool kira_zygote_str_eq(const char *line, size_t line_len, const char *lit) {
    size_t llen = strlen(lit);
    return (line_len == llen && memcmp(line, lit, llen) == 0);
}

/*
 * Contract: kira_zygote_parse_groups_list
 *   requires:   val != NULL when len > 0, req != NULL.
 *   ensures:    parses comma-separated GIDs (<= KIRA_ZYGOTE_MAX_GROUPS) into req->groups.
 *   terminates: O(len).
 *   effects:    mutates req->groups and req->group_count.
 */
static int kira_zygote_parse_groups_list(const char *val, size_t len,
                                         kira_zygote_spawn_req_t *req) {
    if (req == NULL || (val == NULL && len > 0U)) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    req->group_count = 0U;
    if (len == 0U) {
        return KIRA_ZYGOTE_OK;
    }

    size_t pos = 0U;
    while (pos <= len) {
        size_t start = pos;
        while (pos < len && val[pos] != ',') {
            ++pos;
        }
        size_t tok_len = pos - start;
        if (tok_len == 0U) {
            return KIRA_ZYGOTE_ERR_SYNTAX;
        }
        if (req->group_count >= KIRA_ZYGOTE_MAX_GROUPS) {
            return KIRA_ZYGOTE_ERR_OVERFLOW;
        }
        uint32_t gid = 0U;
        int rc = kira_zygote_parse_u32_dec(val + start, tok_len, &gid);
        if (rc != KIRA_ZYGOTE_OK) {
            return rc;
        }
        req->groups[req->group_count++] = gid;
        if (pos == len) {
            break;
        }
        ++pos; /* skip ',' */
        if (pos == len) {
            /* Trailing comma is invalid */
            return KIRA_ZYGOTE_ERR_SYNTAX;
        }
    }
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_parse_caps_pair
 *   requires:   val != NULL when len > 0, req != NULL.
 *   ensures:    parses eff,perm capability pair into req on KIRA_ZYGOTE_OK.
 *   terminates: O(len).
 *   effects:    mutates req->requested_cap_* and req->has_requested_caps.
 */
static int kira_zygote_parse_caps_pair(const char *val, size_t len,
                                       kira_zygote_spawn_req_t *req) {
    const char *comma = memchr(val, ',', len);
    if (comma == NULL) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }
    size_t first_len = (size_t)(comma - val);
    size_t second_len = len - first_len - 1U;
    uint64_t eff = 0U;
    uint64_t perm = 0U;
    int rc = kira_zygote_parse_u64_auto(val, first_len, &eff);
    if (rc != KIRA_ZYGOTE_OK) {
        return rc;
    }
    rc = kira_zygote_parse_u64_auto(comma + 1, second_len, &perm);
    if (rc != KIRA_ZYGOTE_OK) {
        return rc;
    }
    req->requested_cap_effective = eff;
    req->requested_cap_permitted = perm;
    req->has_requested_caps = true;
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_seinfo_has_token
 *   requires:   none (NULL returns false).
 *   ensures:    returns true iff colon-delimited seinfo contains exact token.
 *   terminates: O(strlen(seinfo)).
 *   effects:    none (pure).
 */
static bool kira_zygote_seinfo_has_token(const char *seinfo, const char *token) {
    if (seinfo == NULL || token == NULL || seinfo[0] == '\0') {
        return false;
    }
    if (memchr(seinfo, '\0', KIRA_ZYGOTE_MAX_SEINFO_LEN) == NULL) {
        return false;
    }
    size_t tok_len = strlen(token);
    const char *p = seinfo;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t seg_len = (colon != NULL) ? (size_t)(colon - p) : strlen(p);
        if (seg_len == tok_len && memcmp(p, token, tok_len) == 0) {
            return true;
        }
        if (colon == NULL) {
            break;
        }
        p = colon + 1;
    }
    return false;
}

/* ---- Zygote newline-delimited command parser ---- */

/*
 * Contract: kira_zygote_parse_spawn_args
 *   requires:   raw_cmd != NULL, out_req != NULL, raw_len > 0.
 *   ensures:    rejects embedded NULs, control chars, duplicate flags, and '..' traversal;
 *               populates *out_req with <= KIRA_ZYGOTE_MAX_ARGS parsed arguments.
 *   terminates: O(raw_len).
 *   effects:    writes *out_req only (0 B .bss).
 */
int kira_zygote_parse_spawn_args(const char *raw_cmd,
                                 size_t raw_len,
                                 kira_zygote_spawn_req_t *out_req) {
    if (raw_cmd == NULL || out_req == NULL || raw_len == 0U) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }

    /* Reject embedded NUL bytes inside the raw command frame */
    if (memchr(raw_cmd, '\0', raw_len) != NULL) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }

    memset(out_req, 0, sizeof(*out_req));

    bool has_argc_header = false;
    uint32_t expected_argc = 0U;
    bool first_line = true;
    bool has_groups = false;
    bool has_nice_name = false;
    bool has_package_name = false;
    bool has_seinfo = false;
    bool has_app_data_dir = false;
    bool has_instruction_set = false;
    bool has_mount_external = false;
    size_t pos = 0U;

    while (pos < raw_len) {
        size_t line_start = pos;
        while (pos < raw_len && raw_cmd[pos] != '\n') {
            ++pos;
        }
        size_t line_len = pos - line_start;
        if (pos < raw_len && raw_cmd[pos] == '\n') {
            ++pos;
        }
        /* Strip optional CR from CRLF */
        if (line_len > 0U && raw_cmd[line_start + line_len - 1U] == '\r') {
            --line_len;
        }

        const char *line = raw_cmd + line_start;

        /* Skip empty lines only when no argc header requires exact count */
        if (line_len == 0U) {
            if (has_argc_header && out_req->parsed_arg_count < expected_argc) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            continue;
        }

        /* Optional AOSP Zygote leading decimal argc header line */
        if (first_line) {
            first_line = false;
            bool all_digits = true;
            for (size_t i = 0; i < line_len; ++i) {
                if (!kira_zygote_is_digit(line[i])) {
                    all_digits = false;
                    break;
                }
            }
            if (all_digits) {
                uint32_t argc_val = 0U;
                int rc = kira_zygote_parse_u32_dec(line, line_len, &argc_val);
                if (rc != KIRA_ZYGOTE_OK) {
                    return rc;
                }
                if (argc_val == 0U || argc_val > KIRA_ZYGOTE_MAX_ARGS) {
                    return KIRA_ZYGOTE_ERR_RANGE;
                }
                has_argc_header = true;
                expected_argc = argc_val;
                continue;
            }
        }

        if (out_req->parsed_arg_count >= KIRA_ZYGOTE_MAX_ARGS) {
            return KIRA_ZYGOTE_ERR_OVERFLOW;
        }

        size_t plen = 0U;
        int rc = KIRA_ZYGOTE_OK;

        if (kira_zygote_starts_with(line, line_len, "--setuid=", &plen)) {
            if (out_req->has_uid) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_parse_u32_dec(line + plen, line_len - plen, &out_req->uid);
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            out_req->has_uid = true;
        } else if (kira_zygote_starts_with(line, line_len, "--setgid=", &plen)) {
            if (out_req->has_gid) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_parse_u32_dec(line + plen, line_len - plen, &out_req->gid);
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            out_req->has_gid = true;
        } else if (kira_zygote_starts_with(line, line_len, "--setgroups=", &plen)) {
            if (has_groups) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_parse_groups_list(line + plen, line_len - plen, out_req);
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            has_groups = true;
        } else if (kira_zygote_starts_with(line, line_len, "--nice-name=", &plen)) {
            if (has_nice_name) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_copy_str(line + plen, line_len - plen,
                                      out_req->nice_name, sizeof(out_req->nice_name));
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            has_nice_name = true;
        } else if (kira_zygote_starts_with(line, line_len, "--package-name=", &plen)) {
            if (has_package_name ||
                kira_zygote_has_path_sep_or_dotdot(line + plen, line_len - plen)) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_copy_str(line + plen, line_len - plen,
                                      out_req->package_name, sizeof(out_req->package_name));
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            has_package_name = true;
        } else if (kira_zygote_starts_with(line, line_len, "--target-sdk-version=", &plen)) {
            if (out_req->has_target_sdk) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            uint32_t sdk = 0U;
            rc = kira_zygote_parse_u32_dec(line + plen, line_len - plen, &sdk);
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            if (sdk == 0U || sdk > 10000U) {
                return KIRA_ZYGOTE_ERR_RANGE;
            }
            out_req->target_sdk_version = sdk;
            out_req->has_target_sdk = true;
        } else if (kira_zygote_starts_with(line, line_len, "--runtime-flags=", &plen)) {
            if (out_req->has_runtime_flags) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_parse_u32_auto(line + plen, line_len - plen,
                                            &out_req->runtime_flags);
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            out_req->has_runtime_flags = true;
        } else if (kira_zygote_starts_with(line, line_len, "--seinfo=", &plen)) {
            if (has_seinfo) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_copy_str(line + plen, line_len - plen,
                                      out_req->seinfo, sizeof(out_req->seinfo));
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            has_seinfo = true;
        } else if (kira_zygote_starts_with(line, line_len, "--app-data-dir=", &plen)) {
            if (has_app_data_dir) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            if (kira_zygote_path_has_dotdot(line + plen, line_len - plen)) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_copy_str(line + plen, line_len - plen,
                                      out_req->app_data_dir, sizeof(out_req->app_data_dir));
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            has_app_data_dir = true;
        } else if (kira_zygote_starts_with(line, line_len, "--instruction-set=", &plen)) {
            if (has_instruction_set ||
                kira_zygote_has_path_sep_or_dotdot(line + plen, line_len - plen)) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_copy_str(line + plen, line_len - plen,
                                      out_req->instruction_set, sizeof(out_req->instruction_set));
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
            has_instruction_set = true;
        } else if (kira_zygote_starts_with(line, line_len, "--capabilities=", &plen)) {
            if (out_req->has_requested_caps) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            rc = kira_zygote_parse_caps_pair(line + plen, line_len - plen, out_req);
            if (rc != KIRA_ZYGOTE_OK) {
                return rc;
            }
        } else if (kira_zygote_str_eq(line, line_len, "--mount-external-default")) {
            if (has_mount_external) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            out_req->mount_external = KIRA_ZYGOTE_MOUNT_EXTERNAL_DEFAULT;
            has_mount_external = true;
        } else if (kira_zygote_str_eq(line, line_len, "--mount-external-full")) {
            if (has_mount_external) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            out_req->mount_external = KIRA_ZYGOTE_MOUNT_EXTERNAL_FULL;
            has_mount_external = true;
        } else if (kira_zygote_str_eq(line, line_len, "--mount-external-android-writable")) {
            if (has_mount_external) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            out_req->mount_external = KIRA_ZYGOTE_MOUNT_EXTERNAL_ANDROID_WRITABLE;
            has_mount_external = true;
        } else if (kira_zygote_str_eq(line, line_len, "--is-top-app")) {
            out_req->is_top_app = true;
        } else if (kira_zygote_str_eq(line, line_len, "--start-system-server")) {
            if (out_req->is_system_server) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            out_req->is_system_server = true;
        } else if (kira_zygote_starts_with(line, line_len, "--", &plen)) {
            if (line_len == 2U || kira_zygote_has_ctrl_chars(line, line_len)) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            /* Accept unknown future AOSP Zygote flags gracefully */
        } else {
            if (kira_zygote_has_ctrl_chars(line, line_len)) {
                return KIRA_ZYGOTE_ERR_SYNTAX;
            }
            if (out_req->entry_class[0] == '\0') {
                rc = kira_zygote_copy_str(line, line_len,
                                          out_req->entry_class, sizeof(out_req->entry_class));
                if (rc != KIRA_ZYGOTE_OK) {
                    return rc;
                }
            }
        }

        out_req->parsed_arg_count++;
    }

    if (out_req->parsed_arg_count == 0U) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }
    if (has_argc_header && out_req->parsed_arg_count != expected_argc) {
        return KIRA_ZYGOTE_ERR_SYNTAX;
    }
    return KIRA_ZYGOTE_OK;
}

/* ---- Multi-user Android UID allocator & utilities ---- */

/*
 * Contract: kira_zygote_uid_compose
 *   requires:   out_uid != NULL, user_id <= KIRA_ZYGOTE_MAX_USER_ID, app_id <= KIRA_ZYGOTE_MAX_APP_ID.
 *   ensures:    writes user_id * 100000 + 10000 + app_id to *out_uid on KIRA_ZYGOTE_OK.
 *   terminates: O(1).
 *   effects:    writes *out_uid.
 */
int kira_zygote_uid_compose(uint32_t user_id, uint32_t app_id, uint32_t *out_uid) {
    if (out_uid == NULL) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (user_id > KIRA_ZYGOTE_MAX_USER_ID || app_id > KIRA_ZYGOTE_MAX_APP_ID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    *out_uid = user_id * KIRA_ZYGOTE_PER_USER_RANGE + KIRA_ZYGOTE_FIRST_APP_UID + app_id;
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_uid_decompose
 *   requires:   uid / KIRA_ZYGOTE_PER_USER_RANGE <= KIRA_ZYGOTE_MAX_USER_ID.
 *   ensures:    extracts user_id, app_id, and is_app into non-NULL out pointers.
 *   terminates: O(1).
 *   effects:    writes non-NULL out pointers.
 */
int kira_zygote_uid_decompose(uint32_t uid,
                              uint32_t *out_user_id,
                              uint32_t *out_app_id,
                              bool *out_is_app) {
    uint32_t user_id = uid / KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t local_uid = uid % KIRA_ZYGOTE_PER_USER_RANGE;
    if (user_id > KIRA_ZYGOTE_MAX_USER_ID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    bool is_app = (local_uid >= KIRA_ZYGOTE_FIRST_APP_UID &&
                   local_uid <= KIRA_ZYGOTE_LAST_APP_UID);
    if (out_user_id != NULL) {
        *out_user_id = user_id;
    }
    if (out_app_id != NULL) {
        *out_app_id = is_app ? (local_uid - KIRA_ZYGOTE_FIRST_APP_UID) : 0U;
    }
    if (out_is_app != NULL) {
        *out_is_app = is_app;
    }
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_uid_validate_untrusted
 *   requires:   none.
 *   ensures:    returns KIRA_ZYGOTE_OK iff uid belongs to unprivileged app range [10000..19999].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int kira_zygote_uid_validate_untrusted(uint32_t uid) {
    uint32_t user_id = uid / KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t local_uid = uid % KIRA_ZYGOTE_PER_USER_RANGE;
    if (user_id > KIRA_ZYGOTE_MAX_USER_ID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    if (local_uid < KIRA_ZYGOTE_FIRST_APP_UID) {
        return KIRA_ZYGOTE_ERR_PRIVILEGED_UID;
    }
    if (local_uid > KIRA_ZYGOTE_LAST_APP_UID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_format_uid_name
 *   requires:   buf != NULL, buf_size > 0.
 *   ensures:    formats canonical u<user>_a<app> or u<user>_i<iso> into buf without truncation.
 *   terminates: O(1).
 *   effects:    writes buf[0..buf_size).
 */
int kira_zygote_format_uid_name(uint32_t uid, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0U) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    uint32_t user_id = uid / KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t local_uid = uid % KIRA_ZYGOTE_PER_USER_RANGE;
    if (user_id > KIRA_ZYGOTE_MAX_USER_ID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    if (local_uid < KIRA_ZYGOTE_FIRST_APP_UID) {
        return KIRA_ZYGOTE_ERR_PRIVILEGED_UID;
    }

    int written = -1;
    if (local_uid <= KIRA_ZYGOTE_LAST_APP_UID) {
        uint32_t app_id = local_uid - KIRA_ZYGOTE_FIRST_APP_UID;
        written = snprintf(buf, buf_size, "u%u_a%u", user_id, app_id);
    } else if (local_uid >= KIRA_ZYGOTE_FIRST_ISOLATED_UID &&
               local_uid <= KIRA_ZYGOTE_LAST_ISOLATED_UID) {
        uint32_t iso_id = local_uid - KIRA_ZYGOTE_FIRST_ISOLATED_UID;
        written = snprintf(buf, buf_size, "u%u_i%u", user_id, iso_id);
    } else {
        return KIRA_ZYGOTE_ERR_RANGE;
    }

    if (written < 0 || (size_t)written >= buf_size) {
        return KIRA_ZYGOTE_ERR_OVERFLOW;
    }
    return written;
}

/*
 * Contract: kira_zygote_uid_alloc_init
 *   requires:   alloc != NULL, user_id <= KIRA_ZYGOTE_MAX_USER_ID.
 *   ensures:    zeros *alloc and binds alloc->user_id = user_id.
 *   terminates: O(1).
 *   effects:    zeros *alloc.
 */
int kira_zygote_uid_alloc_init(kira_zygote_uid_allocator_t *alloc, uint32_t user_id) {
    if (alloc == NULL) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (user_id > KIRA_ZYGOTE_MAX_USER_ID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    memset(alloc, 0, sizeof(*alloc));
    alloc->user_id = user_id;
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_uid_alloc
 *   requires:   alloc != NULL, out_uid != NULL.
 *   ensures:    allocates next free app UID in alloc->user_id bitmap or returns ERR_FULL.
 *   terminates: O(KIRA_ZYGOTE_MAX_APP_ID + 1).
 *   effects:    mutates *alloc and writes *out_uid.
 */
int kira_zygote_uid_alloc(kira_zygote_uid_allocator_t *alloc, uint32_t *out_uid) {
    if (alloc == NULL || out_uid == NULL) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (alloc->user_id > KIRA_ZYGOTE_MAX_USER_ID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }
    if (alloc->allocated_count > KIRA_ZYGOTE_MAX_APP_ID) {
        return KIRA_ZYGOTE_ERR_FULL;
    }

    const uint32_t total = KIRA_ZYGOTE_MAX_APP_ID + 1U;
    const uint32_t hint = alloc->next_hint % total;
    for (uint32_t offset = 0U; offset < total; ++offset) {
        uint32_t app_id = (hint + offset) % total;
        uint32_t word = app_id / 64U;
        uint32_t bit = app_id % 64U;
        uint64_t mask = UINT64_C(1) << bit;
        if ((alloc->bitmap[word] & mask) == 0U) {
            alloc->bitmap[word] |= mask;
            alloc->allocated_count++;
            alloc->next_hint = (app_id + 1U) % total;
            return kira_zygote_uid_compose(alloc->user_id, app_id, out_uid);
        }
    }
    return KIRA_ZYGOTE_ERR_FULL;
}

/*
 * Contract: kira_zygote_uid_reserve
 *   requires:   alloc != NULL.
 *   ensures:    marks uid reserved in alloc->bitmap iff untrusted, same user, and unallocated.
 *   terminates: O(1).
 *   effects:    mutates *alloc.
 */
int kira_zygote_uid_reserve(kira_zygote_uid_allocator_t *alloc, uint32_t uid) {
    if (alloc == NULL) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    int vrc = kira_zygote_uid_validate_untrusted(uid);
    if (vrc != KIRA_ZYGOTE_OK) {
        return vrc;
    }
    uint32_t user_id = 0U;
    uint32_t app_id = 0U;
    bool is_app = false;
    (void)kira_zygote_uid_decompose(uid, &user_id, &app_id, &is_app);
    if (!is_app || user_id != alloc->user_id) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }

    uint32_t word = app_id / 64U;
    uint32_t bit = app_id % 64U;
    uint64_t mask = UINT64_C(1) << bit;
    if ((alloc->bitmap[word] & mask) != 0U) {
        return KIRA_ZYGOTE_ERR_ALREADY_ALLOC;
    }
    alloc->bitmap[word] |= mask;
    alloc->allocated_count++;
    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_uid_free
 *   requires:   alloc != NULL.
 *   ensures:    clears uid bit in alloc->bitmap iff untrusted, same user, and allocated.
 *   terminates: O(1).
 *   effects:    mutates *alloc.
 */
int kira_zygote_uid_free(kira_zygote_uid_allocator_t *alloc, uint32_t uid) {
    if (alloc == NULL) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    int vrc = kira_zygote_uid_validate_untrusted(uid);
    if (vrc != KIRA_ZYGOTE_OK) {
        return vrc;
    }
    uint32_t user_id = 0U;
    uint32_t app_id = 0U;
    bool is_app = false;
    (void)kira_zygote_uid_decompose(uid, &user_id, &app_id, &is_app);
    if (!is_app || user_id != alloc->user_id) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }

    uint32_t word = app_id / 64U;
    uint32_t bit = app_id % 64U;
    uint64_t mask = UINT64_C(1) << bit;
    if ((alloc->bitmap[word] & mask) == 0U) {
        return KIRA_ZYGOTE_ERR_NOT_ALLOC;
    }
    alloc->bitmap[word] &= ~mask;
    if (alloc->allocated_count > 0U) {
        alloc->allocated_count--;
    }
    if (app_id < alloc->next_hint) {
        alloc->next_hint = app_id;
    }
    return KIRA_ZYGOTE_OK;
}

/* ---- Linux capability drop & sandbox planner ---- */

/*
 * Contract: kira_zygote_is_group_allowed
 *   requires:   none.
 *   ensures:    denies all groups for isolated apps and privileged GIDs; allows safe app groups.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool kira_zygote_is_group_allowed(uint32_t gid,
                                         uint32_t user_id,
                                         kira_zygote_proc_class_t proc_class) {
    /* Isolated apps get zero supplementary groups */
    if (proc_class == KIRA_ZYGOTE_PROC_ISOLATED_APP) {
        return false;
    }

    uint32_t g_user = gid / KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t g_local = gid % KIRA_ZYGOTE_PER_USER_RANGE;

    /* Explicitly deny privileged/kernel-sensitive GIDs */
    if (g_local == KIRA_ZYGOTE_AID_ROOT ||
        g_local == KIRA_ZYGOTE_AID_SYSTEM ||
        g_local == KIRA_ZYGOTE_AID_RADIO ||
        g_local == KIRA_ZYGOTE_AID_SHELL ||
        g_local == KIRA_ZYGOTE_AID_NET_RAW ||
        g_local == KIRA_ZYGOTE_AID_NET_ADMIN) {
        return false;
    }

    /* Global Android non-privileged groups */
    if (gid == KIRA_ZYGOTE_AID_INET ||
        gid == KIRA_ZYGOTE_AID_EVERYBODY ||
        gid == KIRA_ZYGOTE_AID_NET_BW_STATS) {
        return true;
    }
    if (gid == KIRA_ZYGOTE_AID_READPROC && proc_class == KIRA_ZYGOTE_PROC_PRIV_APP) {
        return true;
    }

    /* Shared app GIDs (50000..59999) in user 0 or same user */
    if (g_local >= KIRA_ZYGOTE_FIRST_SHARED_GID &&
        g_local <= KIRA_ZYGOTE_LAST_SHARED_GID &&
        (g_user == 0U || g_user == user_id)) {
        return true;
    }

    /* Same-user app GIDs (10000..19999) and external data GIDs (20000..29999) */
    if (g_user == user_id &&
        ((g_local >= KIRA_ZYGOTE_FIRST_APP_UID && g_local <= KIRA_ZYGOTE_LAST_APP_UID) ||
         (g_local >= KIRA_ZYGOTE_FIRST_EXT_DATA_GID && g_local <= KIRA_ZYGOTE_LAST_EXT_DATA_GID))) {
        return true;
    }

    return false;
}

/*
 * Contract: kira_zygote_group_present
 *   requires:   groups != NULL when count > 0.
 *   ensures:    returns true iff gid appears in groups[0..count).
 *   terminates: O(count).
 *   effects:    none (pure).
 */
static bool kira_zygote_group_present(const uint32_t *groups, size_t count, uint32_t gid) {
    for (size_t i = 0; i < count; ++i) {
        if (groups[i] == gid) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_zygote_plan_sandbox_policy
 *   requires:   req != NULL, out_plan != NULL.
 *   ensures:    drops all Linux capabilities for non-system_server apps, enforces no_new_privs
 *               and seccomp, filters supplementary GIDs, and rejects '..' app_data_dir traversal.
 *   terminates: O(min(req->group_count, KIRA_ZYGOTE_MAX_GROUPS)).
 *   effects:    writes *out_plan only (0 B .bss).
 */
int kira_zygote_plan_sandbox_policy(const kira_zygote_spawn_req_t *req,
                                    bool allow_priv_app,
                                    kira_zygote_sandbox_plan_t *out_plan) {
    if (req == NULL || out_plan == NULL) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (!req->has_uid || !req->has_gid) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (memchr(req->nice_name, '\0', KIRA_ZYGOTE_MAX_NAME_LEN) == NULL ||
        memchr(req->package_name, '\0', KIRA_ZYGOTE_MAX_NAME_LEN) == NULL ||
        memchr(req->seinfo, '\0', KIRA_ZYGOTE_MAX_SEINFO_LEN) == NULL ||
        memchr(req->app_data_dir, '\0', KIRA_ZYGOTE_MAX_PATH_LEN) == NULL) {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (!req->is_system_server &&
        req->nice_name[0] == '\0' &&
        req->package_name[0] == '\0') {
        return KIRA_ZYGOTE_ERR_INVAL;
    }
    if (req->app_data_dir[0] != '\0' &&
        kira_zygote_path_has_dotdot(req->app_data_dir, strlen(req->app_data_dir))) {
        return KIRA_ZYGOTE_ERR_POLICY_DENIED;
    }

    memset(out_plan, 0, sizeof(*out_plan));

    uint32_t user_id = req->uid / KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t local_uid = req->uid % KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t gid_user_id = req->gid / KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t local_gid = req->gid % KIRA_ZYGOTE_PER_USER_RANGE;

    if (user_id > KIRA_ZYGOTE_MAX_USER_ID || gid_user_id > KIRA_ZYGOTE_MAX_USER_ID) {
        return KIRA_ZYGOTE_ERR_RANGE;
    }

    /* Special case: explicit Android system_server spawn */
    if (req->is_system_server) {
        if (req->uid != KIRA_ZYGOTE_AID_SYSTEM || req->gid != KIRA_ZYGOTE_AID_SYSTEM) {
            return KIRA_ZYGOTE_ERR_POLICY_DENIED;
        }
        const uint64_t sys_server_allowed =
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_IPC_LOCK) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_KILL) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_NET_ADMIN) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_NET_BIND_SERVICE) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_NET_BROADCAST) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_BOOT) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_NICE) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_PTRACE) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_TIME) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_TTY_CONFIG) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_WAKE_ALARM) |
            KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_BLOCK_SUSPEND);

        uint64_t eff = req->has_requested_caps
            ? (req->requested_cap_effective & sys_server_allowed)
            : sys_server_allowed;
        uint64_t perm = req->has_requested_caps
            ? (req->requested_cap_permitted & sys_server_allowed)
            : sys_server_allowed;
        eff &= perm;

        out_plan->uid = req->uid;
        out_plan->gid = req->gid;
        out_plan->user_id = 0U;
        out_plan->app_id = 0U;
        (void)snprintf(out_plan->uid_name, sizeof(out_plan->uid_name), "system");
        out_plan->proc_class = KIRA_ZYGOTE_PROC_SYSTEM_SERVER;
        (void)snprintf(out_plan->selinux_domain, sizeof(out_plan->selinux_domain),
                       "system_server");
        out_plan->cap_effective = eff;
        out_plan->cap_permitted = perm;
        out_plan->cap_inheritable = 0U;
        out_plan->cap_ambient = 0U;
        out_plan->cap_bounding = perm;
        out_plan->cap_dropped_mask = KIRA_ZYGOTE_CAP_ALL_MASK & ~perm;
        out_plan->no_new_privs = true;
        out_plan->seccomp_enabled = true;
        out_plan->dumpable = false;
        out_plan->mount_ns_private = false;
        out_plan->mount_external = req->mount_external;
        return KIRA_ZYGOTE_OK;
    }

    /* Regular .apk & isolated processes: strictly reject privileged UIDs/GIDs < 10000 */
    if (local_uid < KIRA_ZYGOTE_FIRST_APP_UID) {
        return KIRA_ZYGOTE_ERR_PRIVILEGED_UID;
    }
    if (local_gid < KIRA_ZYGOTE_FIRST_APP_UID) {
        return KIRA_ZYGOTE_ERR_PRIVILEGED_GID;
    }
    if (user_id != gid_user_id) {
        return KIRA_ZYGOTE_ERR_POLICY_DENIED;
    }

    bool wants_privapp = kira_zygote_seinfo_has_token(req->seinfo, "privapp");
    if (wants_privapp && !allow_priv_app) {
        return KIRA_ZYGOTE_ERR_POLICY_DENIED;
    }

    kira_zygote_proc_class_t pclass;
    uint32_t app_id = 0U;
    if (local_uid >= KIRA_ZYGOTE_FIRST_APP_UID && local_uid <= KIRA_ZYGOTE_LAST_APP_UID) {
        app_id = local_uid - KIRA_ZYGOTE_FIRST_APP_UID;
        if (wants_privapp) {
            pclass = KIRA_ZYGOTE_PROC_PRIV_APP;
        } else {
            pclass = KIRA_ZYGOTE_PROC_UNTRUSTED_APP;
        }
    } else if (local_uid >= KIRA_ZYGOTE_FIRST_ISOLATED_UID &&
               local_uid <= KIRA_ZYGOTE_LAST_ISOLATED_UID) {
        if (wants_privapp || local_gid != local_uid) {
            return KIRA_ZYGOTE_ERR_POLICY_DENIED;
        }
        app_id = local_uid - KIRA_ZYGOTE_FIRST_ISOLATED_UID;
        pclass = KIRA_ZYGOTE_PROC_ISOLATED_APP;
    } else {
        return KIRA_ZYGOTE_ERR_RANGE;
    }

    int nrc = kira_zygote_format_uid_name(req->uid, out_plan->uid_name,
                                          sizeof(out_plan->uid_name));
    if (nrc < 0) {
        return nrc;
    }

    out_plan->uid = req->uid;
    out_plan->gid = req->gid;
    out_plan->user_id = user_id;
    out_plan->app_id = app_id;
    out_plan->proc_class = pclass;

    /* Select SELinux domain based on process class and targetSdkVersion */
    const char *domain = "untrusted_app";
    if (pclass == KIRA_ZYGOTE_PROC_ISOLATED_APP) {
        domain = "isolated_app";
    } else if (pclass == KIRA_ZYGOTE_PROC_PRIV_APP) {
        domain = "priv_app";
    } else if (req->has_target_sdk) {
        if (req->target_sdk_version <= 25U) {
            domain = "untrusted_app_25";
        } else if (req->target_sdk_version <= 27U) {
            domain = "untrusted_app_27";
        } else if (req->target_sdk_version <= 29U) {
            domain = "untrusted_app_29";
        } else if (req->target_sdk_version <= 32U) {
            domain = "untrusted_app_32";
        } else {
            domain = "untrusted_app";
        }
    }
    (void)snprintf(out_plan->selinux_domain, sizeof(out_plan->selinux_domain), "%s", domain);

    /* Filter supplementary GIDs (clamp group_count to array bound) */
    size_t group_limit = req->group_count;
    if (group_limit > KIRA_ZYGOTE_MAX_GROUPS) {
        group_limit = KIRA_ZYGOTE_MAX_GROUPS;
    }
    for (size_t i = 0; i < group_limit; ++i) {
        uint32_t g = req->groups[i];
        if (kira_zygote_is_group_allowed(g, user_id, pclass)) {
            if (out_plan->allowed_group_count < KIRA_ZYGOTE_MAX_GROUPS &&
                !kira_zygote_group_present(out_plan->allowed_groups,
                                           out_plan->allowed_group_count, g)) {
                out_plan->allowed_groups[out_plan->allowed_group_count++] = g;
            }
        } else {
            out_plan->dropped_group_count++;
        }
    }

    /*
     * Mandatory Linux capability drop for all regular .apk & isolated processes:
     * Guarantee zero effective, permitted, inheritable, ambient, and bounding
     * capabilities (specifically zero CAP_SYS_ADMIN, CAP_NET_RAW, CAP_DAC_OVERRIDE),
     * regardless of any --capabilities= requested in the spawn payload.
     */
    out_plan->cap_effective = 0U;
    out_plan->cap_permitted = 0U;
    out_plan->cap_inheritable = 0U;
    out_plan->cap_ambient = 0U;
    out_plan->cap_bounding = 0U;
    out_plan->cap_dropped_mask = KIRA_ZYGOTE_CAP_ALL_MASK;

    out_plan->no_new_privs = true;
    out_plan->seccomp_enabled = true;
    out_plan->dumpable = (pclass == KIRA_ZYGOTE_PROC_ISOLATED_APP)
        ? false
        : ((req->runtime_flags &
            (KIRA_ZYGOTE_RFLAG_DEBUG_ENABLE_JDWP |
             KIRA_ZYGOTE_RFLAG_DEBUG_JAVA_DEBUGGABLE |
             KIRA_ZYGOTE_RFLAG_DEBUG_NATIVE_DEBUGGABLE)) != 0U);
    out_plan->mount_ns_private = true;
    out_plan->mount_external = (pclass == KIRA_ZYGOTE_PROC_ISOLATED_APP)
        ? KIRA_ZYGOTE_MOUNT_EXTERNAL_NONE
        : req->mount_external;

    return KIRA_ZYGOTE_OK;
}

/*
 * Contract: kira_zygote_plan_sandbox
 *   requires:   req != NULL, out_plan != NULL.
 *   ensures:    delegates to kira_zygote_plan_sandbox_policy(req, false, out_plan).
 *   terminates: O(min(req->group_count, KIRA_ZYGOTE_MAX_GROUPS)).
 *   effects:    writes *out_plan only.
 */
int kira_zygote_plan_sandbox(const kira_zygote_spawn_req_t *req,
                             kira_zygote_sandbox_plan_t *out_plan) {
    return kira_zygote_plan_sandbox_policy(req, false, out_plan);
}

/*
 * Contract: kira_zygote_plan_verify_unprivileged
 *   requires:   none (NULL returns false).
 *   ensures:    returns true iff plan is non-system_server, UID/GID >= 10000, no_new_privs &&
 *               seccomp_enabled, and all Linux capability masks are zeroed.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_zygote_plan_verify_unprivileged(const kira_zygote_sandbox_plan_t *plan) {
    if (plan == NULL) {
        return false;
    }
    if (plan->proc_class == KIRA_ZYGOTE_PROC_SYSTEM_SERVER) {
        return false;
    }
    uint32_t local_uid = plan->uid % KIRA_ZYGOTE_PER_USER_RANGE;
    uint32_t local_gid = plan->gid % KIRA_ZYGOTE_PER_USER_RANGE;
    if (local_uid < KIRA_ZYGOTE_FIRST_APP_UID || local_gid < KIRA_ZYGOTE_FIRST_APP_UID) {
        return false;
    }
    if (!plan->no_new_privs || !plan->seccomp_enabled) {
        return false;
    }
    uint64_t combined_caps = plan->cap_effective |
                             plan->cap_permitted |
                             plan->cap_inheritable |
                             plan->cap_ambient |
                             plan->cap_bounding;
    if (combined_caps != 0U) {
        return false;
    }
    if ((combined_caps & KIRA_ZYGOTE_CAP_CRITICAL_FORBIDDEN_MASK) != 0U) {
        return false;
    }
    if ((plan->cap_dropped_mask & KIRA_ZYGOTE_CAP_CRITICAL_FORBIDDEN_MASK) !=
        KIRA_ZYGOTE_CAP_CRITICAL_FORBIDDEN_MASK) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_zygote_score_spawn_anomaly_i8
 *   requires:   none (NULL req fails closed with 127).
 *   ensures:    returns 0-float INT8 anomaly score in [0, 127] evaluating privilege
 *               escalation attempts, verifier disablement, debug flags, and mount scope.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
static int8_t kira_zygote_score_spawn_anomaly_i8(const kira_zygote_spawn_req_t *req,
                                                 bool allow_priv_app) {
    if (req == NULL) {
        return 127;
    }

    int32_t score = 0;
    if (!req->is_system_server && req->has_requested_caps &&
        (req->requested_cap_effective != 0U || req->requested_cap_permitted != 0U)) {
        score += 48;
    }
    if (!allow_priv_app && kira_zygote_seinfo_has_token(req->seinfo, "privapp")) {
        score += 48;
    }
    if ((req->runtime_flags & KIRA_ZYGOTE_RFLAG_DISABLE_VERIFIER) != 0U) {
        score += 24;
    }
    if ((req->runtime_flags &
         (KIRA_ZYGOTE_RFLAG_DEBUG_ENABLE_JDWP | KIRA_ZYGOTE_RFLAG_DEBUG_NATIVE_DEBUGGABLE)) != 0U) {
        score += 16;
    }
    if (req->mount_external == KIRA_ZYGOTE_MOUNT_EXTERNAL_FULL) {
        score += 16;
    }
    if (!req->is_system_server && (!req->has_uid || !req->has_gid)) {
        score += 16;
    }

    if (score < 0) {
        score = 0;
    } else if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_android_zygote_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff 0-float INT8 spawn anomaly guard and >4 MiB 2 MiB
 *               MADV_HUGEPAGE arena spawn parsing checks pass.
 *   terminates: O(1).
 *   effects:    temporary hugepage arena freed before return (0 B .bss).
 */
int kira_android_zygote_selftest(void) {
    if (kira_zygote_score_spawn_anomaly_i8(NULL, false) != 127) {
        return -1;
    }

    /* Allocate > 4 MiB (6 MiB) 2 MiB MADV_HUGEPAGE arena (no 4 MiB cap) */
    const size_t arena_bytes = (size_t)6U * 1024U * 1024U;
    kira_huge_buf_t arena;
    if (!kira_huge_alloc_tier(arena_bytes, KIRA_HUGE_TIER_2M, true, &arena)) {
        return -2;
    }
    if (!kira_huge_truss_buf_valid(&arena, arena_bytes) ||
        arena.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_huge_free(&arena);
        return -3;
    }

    static const char clean_cmd[] =
        "--setuid=10042\n"
        "--setgid=10042\n"
        "--nice-name=com.kira.app\n"
        "--seinfo=default\n"
        "android.app.ActivityThread\n";
    size_t cmd_len = sizeof(clean_cmd) - 1U;
    memcpy(arena.ptr, clean_cmd, cmd_len);

    kira_zygote_spawn_req_t req;
    if (kira_zygote_parse_spawn_args((const char *)arena.ptr, cmd_len, &req) != KIRA_ZYGOTE_OK) {
        kira_huge_free(&arena);
        return -4;
    }
    if (kira_zygote_score_spawn_anomaly_i8(&req, false) != 0) {
        kira_huge_free(&arena);
        return -5;
    }

    kira_zygote_sandbox_plan_t plan;
    if (kira_zygote_plan_sandbox(&req, &plan) != KIRA_ZYGOTE_OK ||
        !kira_zygote_plan_verify_unprivileged(&plan)) {
        kira_huge_free(&arena);
        return -6;
    }

    /* Hostile capability + privapp request must score >= 96 */
    req.has_requested_caps = true;
    req.requested_cap_effective = KIRA_ZYGOTE_CAP_CRITICAL_FORBIDDEN_MASK;
    memcpy(req.seinfo, "privapp:targetSdkVersion=35", sizeof("privapp:targetSdkVersion=35"));
    if (kira_zygote_score_spawn_anomaly_i8(&req, false) < 96) {
        kira_huge_free(&arena);
        return -7;
    }

    kira_huge_free(&arena);
    return 0;
}
