#define _POSIX_C_SOURCE 200809L

#include "kira_flatpak.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------- Internal string & security helpers ---------------- */

static bool is_ascii_alpha(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool is_ascii_alnum(char c) {
    return is_ascii_alpha(c) || (c >= '0' && c <= '9');
}

static bool is_space_char(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool is_control_char(char c) {
    unsigned char uc = (unsigned char)c;
    return uc < 0x20u || uc == 0x7Fu;
}

static bool has_control_chars(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (is_control_char(s[i])) {
            return true;
        }
    }
    return false;
}

static bool has_line_disallowed_control_chars(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char uc = (unsigned char)s[i];
        if ((uc < 0x20u && uc != '\t' && uc != '\r' && uc != '\n') || uc == 0x7Fu) {
            return true;
        }
    }
    return false;
}

static bool has_dotdot_traversal(const char *s, size_t len) {
    for (size_t i = 0; i + 1 < len; i++) {
        if (s[i] == '.' && s[i + 1] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Copy len bytes from src into NUL-terminated dst buffer of capacity dst_cap.
 *
 * Contract:
 *   requires:   dst == NULL || dst[0..dst_cap-1] writable; src == NULL || src[0..len-1] readable.
 *   ensures:    Returns KIRA_FLATPAK_OK and writes NUL-terminated copy iff args valid
 *               and len < dst_cap; otherwise returns KIRA_FLATPAK_ERR_ARGS/OVERFLOW.
 *   terminates: Always terminates in O(len) time.
 *   effects:    Writes dst[0..len]; no heap allocation or I/O.
 */
static int copy_slice(const char *src, size_t len, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0 || (!src && len > 0)) {
        return KIRA_FLATPAK_ERR_ARGS;
    }
    if (len >= dst_cap) {
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }
    if (len > 0) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
    return KIRA_FLATPAK_OK;
}

static void trim_slice(const char **start, size_t *len) {
    const char *s = *start;
    size_t n = *len;
    while (n > 0 && is_space_char(s[0])) {
        s++;
        n--;
    }
    while (n > 0 && is_space_char(s[n - 1])) {
        n--;
    }
    *start = s;
    *len = n;
}

static bool slice_equals(const char *s, size_t len, const char *lit) {
    size_t lit_len = strlen(lit);
    return len == lit_len && memcmp(s, lit, len) == 0;
}

static bool valid_arch_slice(const char *s, size_t len) {
    if (!s || len == 0 || len >= KIRA_FLATPAK_ARCH_MAX) {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_traversal(s, len)) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!(is_ascii_alnum(c) || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

static bool valid_branch_slice(const char *s, size_t len) {
    if (!s || len == 0 || len >= KIRA_FLATPAK_BRANCH_MAX) {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_traversal(s, len)) {
        return false;
    }
    if (s[0] == '.' || s[len - 1] == '.') {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!(is_ascii_alnum(c) || c == '.' || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: valid_runtime_ref_slice
 *   requires:   s == NULL || s[0..len-1] readable.
 *   ensures:    returns true iff s[0..len-1] is a valid 3- or 4-part Flatpak ref without '..', control chars, or '\'.
 *   terminates: always (O(len)).
 *   effects:    none (pure).
 */
static bool valid_runtime_ref_slice(const char *s, size_t len) {
    if (!s || len == 0 || len >= KIRA_FLATPAK_REF_MAX) {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_traversal(s, len)) {
        return false;
    }
    if (memchr(s, '\\', len) != NULL) {
        return false;
    }

    const char *parts[4] = {NULL, NULL, NULL, NULL};
    size_t lens[4] = {0, 0, 0, 0};
    size_t part_count = 0;

    size_t pos = 0;
    while (pos <= len) {
        if (part_count >= 4) {
            return false;
        }
        size_t start = pos;
        while (pos < len && s[pos] != '/') {
            pos++;
        }
        parts[part_count] = s + start;
        lens[part_count] = pos - start;
        if (lens[part_count] == 0) {
            return false;
        }
        part_count++;
        if (pos == len) {
            break;
        }
        pos++; /* skip '/' */
        if (pos == len) {
            return false; /* trailing '/' */
        }
    }

    size_t id_idx = 0;
    if (part_count == 4) {
        if (!(slice_equals(parts[0], lens[0], "runtime") ||
              slice_equals(parts[0], lens[0], "app"))) {
            return false;
        }
        id_idx = 1;
    } else if (part_count == 3) {
        id_idx = 0;
    } else {
        return false;
    }

    if (lens[id_idx] >= KIRA_FLATPAK_ID_MAX) {
        return false;
    }
    char id_buf[KIRA_FLATPAK_ID_MAX];
    memcpy(id_buf, parts[id_idx], lens[id_idx]);
    id_buf[lens[id_idx]] = '\0';

    if (!kira_flatpak_validate_app_id(id_buf, NULL)) {
        return false;
    }
    if (!valid_arch_slice(parts[id_idx + 1], lens[id_idx + 1])) {
        return false;
    }
    if (!valid_branch_slice(parts[id_idx + 2], lens[id_idx + 2])) {
        return false;
    }
    return true;
}

static bool valid_command_slice(const char *s, size_t len) {
    if (!s || len == 0 || len >= KIRA_FLATPAK_CMD_MAX) {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_traversal(s, len)) {
        return false;
    }
    return true;
}

static bool valid_context_token(const char *s, size_t len) {
    if (!s || len == 0 || len >= KIRA_FLATPAK_TOKEN_MAX) {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_traversal(s, len)) {
        return false;
    }
    size_t i = 0;
    if (s[0] == '!') {
        i = 1;
        if (len == 1) {
            return false;
        }
    }
    for (; i < len; i++) {
        char c = s[i];
        if (!(is_ascii_alnum(c) || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

static bool valid_fs_path_slice(const char *s, size_t len) {
    if (!s || len == 0 || len >= KIRA_FLATPAK_PATH_MAX) {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_traversal(s, len)) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '\\' || c == ':' || c == '!') {
            return false;
        }
    }
    return true;
}

/* ---------------- Public App-ID & Ref API ---------------- */

/*
 * Validate a reverse-DNS Flatpak application ID (>= 3 dot-separated segments).
 *
 * Contract:
 *   requires:   app_id == NULL || NUL-terminated; out_segments writable if non-NULL.
 *   ensures:    Rejects control chars, "..", empty/leading/trailing dots, and invalid
 *               segment characters; sets *out_segments and returns true iff valid.
 *   terminates: Always terminates bounded by KIRA_FLATPAK_ID_MAX.
 *   effects:    Writes *out_segments if non-NULL and valid; no heap allocation or I/O.
 */
bool kira_flatpak_validate_app_id(const char *app_id, uint32_t *out_segments) {
    if (!app_id || app_id[0] == '\0') {
        return false;
    }

    size_t len = strnlen(app_id, KIRA_FLATPAK_ID_MAX);
    if (len == 0 || len >= KIRA_FLATPAK_ID_MAX) {
        return false;
    }
    if (has_control_chars(app_id, len) || has_dotdot_traversal(app_id, len)) {
        return false;
    }

    uint32_t segments = 0;
    size_t pos = 0;
    while (pos <= len) {
        size_t seg_start = pos;
        while (pos < len && app_id[pos] != '.') {
            pos++;
        }
        size_t seg_len = pos - seg_start;
        if (seg_len == 0) {
            return false; /* Leading dot, trailing dot, or consecutive dots */
        }

        char first = app_id[seg_start];
        if (segments == 0) {
            if (!is_ascii_alpha(first)) {
                return false;
            }
        } else {
            if (!(is_ascii_alnum(first) || first == '_')) {
                return false;
            }
        }

        for (size_t i = seg_start; i < seg_start + seg_len; i++) {
            char c = app_id[i];
            if (!(is_ascii_alnum(c) || c == '_' || c == '-')) {
                return false;
            }
        }

        segments++;
        if (pos == len) {
            break;
        }
        pos++; /* skip '.' */
        if (pos == len) {
            return false; /* trailing '.' */
        }
    }

    if (segments < 3) {
        return false;
    }

    if (out_segments) {
        *out_segments = segments;
    }
    return true;
}

/*
 * Parse a 4-part Flatpak ref string ("app|runtime/<app_id>/<arch>/<branch>").
 *
 * Contract:
 *   requires:   ref == NULL || NUL-terminated; out == NULL || *out writable.
 *   ensures:    Rejects control chars, "..", and '\'; returns KIRA_FLATPAK_OK and
 *               populates *out iff all 4 components pass validation; else zeroes *out.
 *   terminates: Always terminates bounded by KIRA_FLATPAK_REF_MAX.
 *   effects:    Writes *out; no heap allocation or I/O.
 */
int kira_flatpak_parse_ref(const char *ref, kira_flatpak_ref_t *out) {
    if (!ref || !out) {
        return KIRA_FLATPAK_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    size_t ref_len = strnlen(ref, KIRA_FLATPAK_REF_MAX);
    if (ref_len >= KIRA_FLATPAK_REF_MAX) {
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }
    if (ref_len == 0 || has_control_chars(ref, ref_len) ||
        has_dotdot_traversal(ref, ref_len) || memchr(ref, '\\', ref_len) != NULL) {
        return KIRA_FLATPAK_ERR_FORMAT;
    }

    /* Split into exactly 4 '/'-separated components: kind/app_id/arch/branch */
    const char *parts[4] = {NULL, NULL, NULL, NULL};
    size_t lens[4] = {0, 0, 0, 0};

    const char *p = ref;
    for (int i = 0; i < 4; i++) {
        parts[i] = p;
        const char *slash = strchr(p, '/');
        if (i < 3) {
            if (!slash) {
                return KIRA_FLATPAK_ERR_FORMAT;
            }
            lens[i] = (size_t)(slash - p);
            p = slash + 1;
        } else {
            if (slash) {
                return KIRA_FLATPAK_ERR_FORMAT; /* Too many '/' segments */
            }
            lens[i] = strlen(p);
        }
        if (lens[i] == 0) {
            return KIRA_FLATPAK_ERR_FORMAT;
        }
    }

    /* Component 0: kind */
    if (slice_equals(parts[0], lens[0], "app")) {
        out->kind = KIRA_FLATPAK_REF_APP;
    } else if (slice_equals(parts[0], lens[0], "runtime")) {
        out->kind = KIRA_FLATPAK_REF_RUNTIME;
    } else {
        return KIRA_FLATPAK_ERR_FORMAT;
    }

    /* Component 1: reverse-DNS app_id (>= 3 dot segments) */
    int rc = copy_slice(parts[1], lens[1], out->app_id, sizeof(out->app_id));
    if (rc != KIRA_FLATPAK_OK) {
        memset(out, 0, sizeof(*out));
        return rc;
    }
    uint32_t segs = 0;
    if (!kira_flatpak_validate_app_id(out->app_id, &segs)) {
        memset(out, 0, sizeof(*out));
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    out->id_segments = segs;

    /* Component 2: arch */
    if (lens[2] >= sizeof(out->arch)) {
        memset(out, 0, sizeof(*out));
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }
    if (!valid_arch_slice(parts[2], lens[2])) {
        memset(out, 0, sizeof(*out));
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    rc = copy_slice(parts[2], lens[2], out->arch, sizeof(out->arch));
    if (rc != KIRA_FLATPAK_OK) {
        memset(out, 0, sizeof(*out));
        return rc;
    }

    /* Component 3: branch */
    if (lens[3] >= sizeof(out->branch)) {
        memset(out, 0, sizeof(*out));
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }
    if (!valid_branch_slice(parts[3], lens[3])) {
        memset(out, 0, sizeof(*out));
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    rc = copy_slice(parts[3], lens[3], out->branch, sizeof(out->branch));
    if (rc != KIRA_FLATPAK_OK) {
        memset(out, 0, sizeof(*out));
        return rc;
    }

    return KIRA_FLATPAK_OK;
}

/*
 * Format a validated kira_flatpak_ref_t into "kind/app_id/arch/branch".
 *
 * Contract:
 *   requires:   ref == NULL || *ref readable; out_buf == NULL || out_buf[0..out_cap-1] writable.
 *   ensures:    Returns KIRA_FLATPAK_OK and writes NUL-terminated ref iff fields are
 *               valid and out_cap suffices; otherwise KIRA_FLATPAK_ERR_*.
 *   terminates: Always terminates in O(1) bounded time.
 *   effects:    Writes out_buf; no heap allocation or I/O.
 */
int kira_flatpak_format_ref(const kira_flatpak_ref_t *ref, char *out_buf, size_t out_cap) {
    if (!ref || !out_buf || out_cap == 0) {
        return KIRA_FLATPAK_ERR_ARGS;
    }
    const char *kind_s = NULL;
    if (ref->kind == KIRA_FLATPAK_REF_APP) {
        kind_s = "app";
    } else if (ref->kind == KIRA_FLATPAK_REF_RUNTIME) {
        kind_s = "runtime";
    } else {
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    size_t id_len = strnlen(ref->app_id, sizeof(ref->app_id));
    size_t arch_len = strnlen(ref->arch, sizeof(ref->arch));
    size_t branch_len = strnlen(ref->branch, sizeof(ref->branch));
    if (id_len == 0 || id_len >= sizeof(ref->app_id) ||
        arch_len == 0 || arch_len >= sizeof(ref->arch) ||
        branch_len == 0 || branch_len >= sizeof(ref->branch)) {
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    if (!kira_flatpak_validate_app_id(ref->app_id, NULL) ||
        !valid_arch_slice(ref->arch, arch_len) ||
        !valid_branch_slice(ref->branch, branch_len)) {
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    int n = snprintf(out_buf, out_cap, "%s/%s/%s/%s",
                     kind_s, ref->app_id, ref->arch, ref->branch);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }
    return KIRA_FLATPAK_OK;
}

/* ---------------- Metadata INI Parser ---------------- */

typedef enum {
    SEC_NONE = 0,
    SEC_APPLICATION,
    SEC_RUNTIME,
    SEC_CONTEXT,
    SEC_SESSION_BUS,
    SEC_OTHER
} parse_section_t;

/*
 * Contract: parse_token_list
 *   requires:   dst != NULL && count != NULL; val == NULL || val[0..val_len-1] readable.
 *   ensures:    parses ';'-delimited context tokens into dst[*count..KIRA_FLATPAK_MAX_ITEMS-1].
 *   terminates: always (O(val_len)).
 *   effects:    writes dst and *count.
 */
static int parse_token_list(const char *val, size_t val_len,
                            char dst[][KIRA_FLATPAK_TOKEN_MAX],
                            size_t *count) {
    if (!dst || !count || (!val && val_len > 0)) {
        return KIRA_FLATPAK_ERR_ARGS;
    }
    size_t pos = 0;
    while (pos < val_len) {
        size_t start = pos;
        while (pos < val_len && val[pos] != ';') {
            pos++;
        }
        const char *tok = val + start;
        size_t tok_len = pos - start;
        trim_slice(&tok, &tok_len);

        if (tok_len > 0) {
            if (*count >= KIRA_FLATPAK_MAX_ITEMS) {
                return KIRA_FLATPAK_ERR_OVERFLOW;
            }
            if (tok_len >= KIRA_FLATPAK_TOKEN_MAX) {
                return KIRA_FLATPAK_ERR_OVERFLOW;
            }
            if (!valid_context_token(tok, tok_len)) {
                return KIRA_FLATPAK_ERR_FORMAT;
            }
            int rc = copy_slice(tok, tok_len, dst[*count], KIRA_FLATPAK_TOKEN_MAX);
            if (rc != KIRA_FLATPAK_OK) {
                return rc;
            }
            (*count)++;
        }

        if (pos < val_len && val[pos] == ';') {
            pos++;
        }
    }
    return KIRA_FLATPAK_OK;
}

/*
 * Contract: parse_filesystem_list
 *   requires:   dst != NULL && count != NULL; val == NULL || val[0..val_len-1] readable.
 *   ensures:    parses ';'-delimited filesystem entries with optional '!' and :ro/:rw/:create.
 *   terminates: always (O(val_len)).
 *   effects:    writes dst and *count.
 */
static int parse_filesystem_list(const char *val, size_t val_len,
                                 kira_flatpak_fs_entry_t *dst,
                                 size_t *count) {
    if (!dst || !count || (!val && val_len > 0)) {
        return KIRA_FLATPAK_ERR_ARGS;
    }
    size_t pos = 0;
    while (pos < val_len) {
        size_t start = pos;
        while (pos < val_len && val[pos] != ';') {
            pos++;
        }
        const char *tok = val + start;
        size_t tok_len = pos - start;
        trim_slice(&tok, &tok_len);

        if (tok_len > 0) {
            if (*count >= KIRA_FLATPAK_MAX_ITEMS) {
                return KIRA_FLATPAK_ERR_OVERFLOW;
            }
            if (has_control_chars(tok, tok_len)) {
                return KIRA_FLATPAK_ERR_FORMAT;
            }
            kira_flatpak_fs_entry_t *entry = &dst[*count];
            memset(entry, 0, sizeof(*entry));
            entry->mode = KIRA_FLATPAK_FS_MODE_RW;
            entry->negated = false;

            if (tok[0] == '!') {
                entry->negated = true;
                tok++;
                tok_len--;
                if (tok_len == 0) {
                    return KIRA_FLATPAK_ERR_FORMAT;
                }
            }

            /* Check optional :ro, :rw, :create suffix */
            if (tok_len > 3 && memcmp(tok + tok_len - 3, ":ro", 3) == 0) {
                entry->mode = KIRA_FLATPAK_FS_MODE_RO;
                tok_len -= 3;
            } else if (tok_len > 3 && memcmp(tok + tok_len - 3, ":rw", 3) == 0) {
                entry->mode = KIRA_FLATPAK_FS_MODE_RW;
                tok_len -= 3;
            } else if (tok_len > 7 && memcmp(tok + tok_len - 7, ":create", 7) == 0) {
                entry->mode = KIRA_FLATPAK_FS_MODE_CREATE;
                tok_len -= 7;
            }

            if (tok_len >= sizeof(entry->path)) {
                return KIRA_FLATPAK_ERR_OVERFLOW;
            }
            if (!valid_fs_path_slice(tok, tok_len)) {
                return KIRA_FLATPAK_ERR_FORMAT;
            }

            int rc = copy_slice(tok, tok_len, entry->path, sizeof(entry->path));
            if (rc != KIRA_FLATPAK_OK) {
                return rc;
            }
            (*count)++;
        }

        if (pos < val_len && val[pos] == ';') {
            pos++;
        }
    }
    return KIRA_FLATPAK_OK;
}

/*
 * Parse a Flatpak metadata INI string into kira_flatpak_meta_t.
 *
 * Contract:
 *   requires:   ini_text == NULL || NUL-terminated; out == NULL || *out writable.
 *   ensures:    Bounds input to KIRA_FLATPAK_METADATA_MAX_BYTES, rejects disallowed
 *               control chars and traversal tokens, and requires [Application]/[Runtime]
 *               or [Context]; returns KIRA_FLATPAK_OK or clears *out on error.
 *   terminates: Always terminates in O(min(strlen(ini_text), KIRA_FLATPAK_METADATA_MAX_BYTES)).
 *   effects:    Writes *out; no heap allocation or I/O.
 */
int kira_flatpak_parse_metadata(const char *ini_text, kira_flatpak_meta_t *out) {
    if (!ini_text || !out) {
        return KIRA_FLATPAK_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    size_t ini_len = strnlen(ini_text, KIRA_FLATPAK_METADATA_MAX_BYTES + 1u);
    if (ini_len > KIRA_FLATPAK_METADATA_MAX_BYTES) {
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }

    parse_section_t section = SEC_NONE;

    const char *p = ini_text;
    while (*p != '\0') {
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\n') {
            p++;
        }

        if (has_line_disallowed_control_chars(line_start, line_len)) {
            memset(out, 0, sizeof(*out));
            return KIRA_FLATPAK_ERR_FORMAT;
        }

        trim_slice(&line_start, &line_len);
        if (line_len == 0 || line_start[0] == '#' || line_start[0] == ';') {
            continue;
        }

        /* Section header */
        if (line_start[0] == '[') {
            if (line_len < 3 || line_start[line_len - 1] != ']') {
                memset(out, 0, sizeof(*out));
                return KIRA_FLATPAK_ERR_FORMAT;
            }
            const char *sec = line_start + 1;
            size_t sec_len = line_len - 2;
            trim_slice(&sec, &sec_len);
            if (sec_len == 0 || has_control_chars(sec, sec_len)) {
                memset(out, 0, sizeof(*out));
                return KIRA_FLATPAK_ERR_FORMAT;
            }

            if (slice_equals(sec, sec_len, "Application")) {
                section = SEC_APPLICATION;
                out->has_application_section = true;
                out->is_runtime = false;
            } else if (slice_equals(sec, sec_len, "Runtime")) {
                section = SEC_RUNTIME;
                out->has_application_section = true;
                out->is_runtime = true;
            } else if (slice_equals(sec, sec_len, "Context")) {
                section = SEC_CONTEXT;
                out->has_context_section = true;
            } else if (slice_equals(sec, sec_len, "Session Bus Policy")) {
                section = SEC_SESSION_BUS;
            } else {
                section = SEC_OTHER;
            }
            continue;
        }

        /* Key=Value line */
        if (section == SEC_NONE) {
            memset(out, 0, sizeof(*out));
            return KIRA_FLATPAK_ERR_FORMAT;
        }

        const char *eq = memchr(line_start, '=', line_len);
        if (!eq) {
            memset(out, 0, sizeof(*out));
            return KIRA_FLATPAK_ERR_FORMAT;
        }

        const char *key = line_start;
        size_t key_len = (size_t)(eq - line_start);
        trim_slice(&key, &key_len);

        const char *val = eq + 1;
        size_t val_len = line_len - (size_t)(eq - line_start) - 1;
        trim_slice(&val, &val_len);

        if (key_len == 0 || has_control_chars(key, key_len) ||
            has_control_chars(val, val_len)) {
            memset(out, 0, sizeof(*out));
            return KIRA_FLATPAK_ERR_FORMAT;
        }

        int rc = KIRA_FLATPAK_OK;
        if (section == SEC_APPLICATION || section == SEC_RUNTIME) {
            if (slice_equals(key, key_len, "name")) {
                rc = copy_slice(val, val_len, out->name, sizeof(out->name));
                if (rc == KIRA_FLATPAK_OK &&
                    !kira_flatpak_validate_app_id(out->name, NULL)) {
                    rc = KIRA_FLATPAK_ERR_FORMAT;
                }
            } else if (slice_equals(key, key_len, "runtime")) {
                if (val_len >= sizeof(out->runtime)) {
                    rc = KIRA_FLATPAK_ERR_OVERFLOW;
                } else if (!valid_runtime_ref_slice(val, val_len)) {
                    rc = KIRA_FLATPAK_ERR_FORMAT;
                } else {
                    rc = copy_slice(val, val_len, out->runtime, sizeof(out->runtime));
                }
            } else if (slice_equals(key, key_len, "sdk")) {
                if (val_len >= sizeof(out->sdk)) {
                    rc = KIRA_FLATPAK_ERR_OVERFLOW;
                } else if (!valid_runtime_ref_slice(val, val_len)) {
                    rc = KIRA_FLATPAK_ERR_FORMAT;
                } else {
                    rc = copy_slice(val, val_len, out->sdk, sizeof(out->sdk));
                }
            } else if (slice_equals(key, key_len, "command")) {
                if (val_len >= sizeof(out->command)) {
                    rc = KIRA_FLATPAK_ERR_OVERFLOW;
                } else if (!valid_command_slice(val, val_len)) {
                    rc = KIRA_FLATPAK_ERR_FORMAT;
                } else {
                    rc = copy_slice(val, val_len, out->command, sizeof(out->command));
                }
            }
        } else if (section == SEC_CONTEXT) {
            if (slice_equals(key, key_len, "shared")) {
                rc = parse_token_list(val, val_len, out->shared, &out->shared_count);
            } else if (slice_equals(key, key_len, "sockets")) {
                rc = parse_token_list(val, val_len, out->sockets, &out->sockets_count);
            } else if (slice_equals(key, key_len, "devices")) {
                rc = parse_token_list(val, val_len, out->devices, &out->devices_count);
            } else if (slice_equals(key, key_len, "filesystems")) {
                rc = parse_filesystem_list(val, val_len, out->filesystems, &out->filesystems_count);
            }
        } else if (section == SEC_SESSION_BUS) {
            if (slice_equals(key, key_len, "org.freedesktop.Flatpak") ||
                slice_equals(key, key_len, "org.freedesktop.Flatpak.*")) {
                if (slice_equals(val, val_len, "talk") || slice_equals(val, val_len, "own")) {
                    out->bus_talk_flatpak_portal = true;
                } else if (slice_equals(val, val_len, "none")) {
                    out->bus_talk_flatpak_portal = false;
                }
            }
        }

        if (rc != KIRA_FLATPAK_OK) {
            memset(out, 0, sizeof(*out));
            return rc;
        }
    }

    if (!out->has_application_section && !out->has_context_section) {
        memset(out, 0, sizeof(*out));
        return KIRA_FLATPAK_ERR_FORMAT;
    }

    return KIRA_FLATPAK_OK;
}

/*
 * Open and parse a Flatpak metadata INI file with symlink/traversal guards.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated; out == NULL || *out writable.
 *   ensures:    Rejects control chars and "..", opens with O_NOFOLLOW | O_CLOEXEC,
 *               verifies S_ISREG and no embedded NULs, and parses bounded content.
 *   terminates: Always terminates bounded by KIRA_FLATPAK_METADATA_MAX_BYTES.
 *   effects:    Opens/reads/closes path, allocates temporary heap buffer, writes *out.
 */
int kira_flatpak_parse_metadata_file(const char *path, kira_flatpak_meta_t *out) {
    if (!path || !out || path[0] == '\0') {
        return KIRA_FLATPAK_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    size_t path_len = strlen(path);
    if (has_control_chars(path, path_len) || has_dotdot_traversal(path, path_len)) {
        return KIRA_FLATPAK_ERR_FORMAT;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return KIRA_FLATPAK_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return KIRA_FLATPAK_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)KIRA_FLATPAK_METADATA_MAX_BYTES) {
        close(fd);
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }

    size_t alloc_cap = (st.st_size > 0 && (uint64_t)st.st_size < (uint64_t)KIRA_FLATPAK_METADATA_MAX_BYTES)
                           ? ((size_t)st.st_size + 2u)
                           : (KIRA_FLATPAK_METADATA_MAX_BYTES + 2u);
    char *buf = (char *)malloc(alloc_cap);
    if (!buf) {
        close(fd);
        return KIRA_FLATPAK_ERR_IO;
    }

    size_t total = 0;
    const size_t read_limit = alloc_cap - 1u;
    while (total < read_limit) {
        ssize_t n = read(fd, buf + total, read_limit - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return KIRA_FLATPAK_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    if (total > KIRA_FLATPAK_METADATA_MAX_BYTES) {
        free(buf);
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }
    if (memchr(buf, '\0', total) != NULL) {
        free(buf);
        return KIRA_FLATPAK_ERR_FORMAT;
    }
    buf[total] = '\0';

    int rc = kira_flatpak_parse_metadata(buf, out);
    free(buf);
    return rc;
}

/* ---------------- Sandbox Permission Evaluator ---------------- */

/*
 * Classify a validated filesystem permission entry into its privilege level.
 *
 * Contract:
 *   requires:   e != NULL && e->path is NUL-terminated within sizeof(e->path).
 *   ensures:    Classifies absolute paths ('/...') and host/host-os/host-etc (ignoring
 *               trailing slashes) as HOST_{RO,RW}, home/~ (ignoring trailing slashes)
 *               as HOME_{RO,RW}, and all other paths as XDG_{RO,RW}.
 *   terminates: Always terminates bounded by sizeof(e->path).
 *   effects:    Pure read-only classification; no memory mutations or I/O.
 */
static kira_flatpak_fs_level_t classify_fs_entry(const kira_flatpak_fs_entry_t *e) {
    bool is_ro = (e->mode == KIRA_FLATPAK_FS_MODE_RO);
    size_t len = strnlen(e->path, sizeof(e->path));

    if (len > 0 && e->path[0] == '/') {
        return is_ro ? KIRA_FLATPAK_FS_HOST_RO : KIRA_FLATPAK_FS_HOST_RW;
    }

    while (len > 0 && e->path[len - 1] == '/') {
        len--;
    }

    if (slice_equals(e->path, len, "host") ||
        slice_equals(e->path, len, "host-os") ||
        slice_equals(e->path, len, "host-etc")) {
        return is_ro ? KIRA_FLATPAK_FS_HOST_RO : KIRA_FLATPAK_FS_HOST_RW;
    }

    if (slice_equals(e->path, len, "home") ||
        slice_equals(e->path, len, "~")) {
        return is_ro ? KIRA_FLATPAK_FS_HOME_RO : KIRA_FLATPAK_FS_HOME_RW;
    }

    return is_ro ? KIRA_FLATPAK_FS_XDG_RO : KIRA_FLATPAK_FS_XDG_RW;
}

/*
 * Evaluate effective sandbox permissions and risk score from parsed metadata.
 *
 * Contract:
 *   requires:   meta == NULL || *meta readable; sb == NULL || *sb writable.
 *   ensures:    Validates item counts and tokens, resolves filesystem overrides in order,
 *               and populates *sb with risk_score in [0, 100] and risk_tier on OK.
 *   terminates: Always terminates in O(items^2) time (items <= KIRA_FLATPAK_MAX_ITEMS).
 *   effects:    Writes *sb; no heap allocation or I/O.
 */
int kira_flatpak_eval_sandbox(const kira_flatpak_meta_t *meta, kira_flatpak_sandbox_t *sb) {
    if (!meta || !sb) {
        return KIRA_FLATPAK_ERR_ARGS;
    }

    memset(sb, 0, sizeof(*sb));

    if (meta->shared_count > KIRA_FLATPAK_MAX_ITEMS ||
        meta->sockets_count > KIRA_FLATPAK_MAX_ITEMS ||
        meta->devices_count > KIRA_FLATPAK_MAX_ITEMS ||
        meta->filesystems_count > KIRA_FLATPAK_MAX_ITEMS) {
        return KIRA_FLATPAK_ERR_OVERFLOW;
    }

    if (meta->name[0] != '\0') {
        size_t name_len = strnlen(meta->name, sizeof(meta->name));
        if (name_len >= sizeof(meta->name) ||
            !kira_flatpak_validate_app_id(meta->name, NULL)) {
            return KIRA_FLATPAK_ERR_FORMAT;
        }
    }

    /* 1. Evaluate [Context] shared= */
    for (size_t i = 0; i < meta->shared_count; i++) {
        size_t tok_len = strnlen(meta->shared[i], KIRA_FLATPAK_TOKEN_MAX);
        if (tok_len >= KIRA_FLATPAK_TOKEN_MAX ||
            !valid_context_token(meta->shared[i], tok_len)) {
            memset(sb, 0, sizeof(*sb));
            return KIRA_FLATPAK_ERR_FORMAT;
        }
        const char *tok = meta->shared[i];
        bool allow = true;
        if (tok[0] == '!') {
            allow = false;
            tok++;
        }
        if (strcmp(tok, "network") == 0) {
            sb->allow_net = allow;
        } else if (strcmp(tok, "ipc") == 0) {
            sb->allow_ipc = allow;
        }
    }

    /* 2. Evaluate [Context] sockets= */
    bool direct_x11 = false;
    bool fallback_x11 = false;
    bool pulse = false;
    bool pipewire = false;

    for (size_t i = 0; i < meta->sockets_count; i++) {
        size_t tok_len = strnlen(meta->sockets[i], KIRA_FLATPAK_TOKEN_MAX);
        if (tok_len >= KIRA_FLATPAK_TOKEN_MAX ||
            !valid_context_token(meta->sockets[i], tok_len)) {
            memset(sb, 0, sizeof(*sb));
            return KIRA_FLATPAK_ERR_FORMAT;
        }
        const char *tok = meta->sockets[i];
        bool allow = true;
        if (tok[0] == '!') {
            allow = false;
            tok++;
        }
        if (strcmp(tok, "wayland") == 0) {
            sb->allow_wayland = allow;
        } else if (strcmp(tok, "x11") == 0) {
            direct_x11 = allow;
        } else if (strcmp(tok, "fallback-x11") == 0) {
            fallback_x11 = allow;
        } else if (strcmp(tok, "pulseaudio") == 0) {
            pulse = allow;
        } else if (strcmp(tok, "pipewire") == 0) {
            pipewire = allow;
        } else if (strcmp(tok, "session-bus") == 0) {
            sb->allow_session_bus = allow;
        } else if (strcmp(tok, "system-bus") == 0) {
            sb->allow_system_bus = allow;
        }
    }

    sb->allow_audio = pulse || pipewire;
    sb->allow_x11 = direct_x11 || fallback_x11;
    sb->allow_x11_fallback_only = (!direct_x11 && fallback_x11 && sb->allow_wayland);

    /* 3. Evaluate [Context] devices= */
    bool dev_dri = false;
    bool dev_all = false;
    for (size_t i = 0; i < meta->devices_count; i++) {
        size_t tok_len = strnlen(meta->devices[i], KIRA_FLATPAK_TOKEN_MAX);
        if (tok_len >= KIRA_FLATPAK_TOKEN_MAX ||
            !valid_context_token(meta->devices[i], tok_len)) {
            memset(sb, 0, sizeof(*sb));
            return KIRA_FLATPAK_ERR_FORMAT;
        }
        const char *tok = meta->devices[i];
        bool allow = true;
        if (tok[0] == '!') {
            allow = false;
            tok++;
        }
        if (strcmp(tok, "dri") == 0) {
            dev_dri = allow;
        } else if (strcmp(tok, "all") == 0) {
            dev_all = allow;
        }
    }
    sb->allow_all_devices = dev_all;
    sb->allow_gpu_dri = dev_dri || dev_all;

    /* 4. Evaluate [Context] filesystems= (applying overrides/negations in order) */
    kira_flatpak_fs_entry_t active[KIRA_FLATPAK_MAX_ITEMS];
    bool is_active[KIRA_FLATPAK_MAX_ITEMS];
    size_t active_count = 0;
    memset(is_active, 0, sizeof(is_active));

    for (size_t i = 0; i < meta->filesystems_count; i++) {
        const kira_flatpak_fs_entry_t *e = &meta->filesystems[i];
        size_t path_len = strnlen(e->path, sizeof(e->path));
        if (path_len >= sizeof(e->path) || !valid_fs_path_slice(e->path, path_len)) {
            memset(sb, 0, sizeof(*sb));
            return KIRA_FLATPAK_ERR_FORMAT;
        }
        if (e->negated) {
            for (size_t j = 0; j < active_count; j++) {
                if (is_active[j] && strcmp(active[j].path, e->path) == 0) {
                    is_active[j] = false;
                }
            }
        } else {
            bool updated = false;
            for (size_t j = 0; j < active_count; j++) {
                if (strcmp(active[j].path, e->path) == 0) {
                    active[j] = *e;
                    is_active[j] = true;
                    updated = true;
                    break;
                }
            }
            if (!updated && active_count < KIRA_FLATPAK_MAX_ITEMS) {
                active[active_count] = *e;
                is_active[active_count] = true;
                active_count++;
            }
        }
    }

    kira_flatpak_fs_level_t max_fs = KIRA_FLATPAK_FS_NONE;
    for (size_t j = 0; j < active_count; j++) {
        if (!is_active[j]) {
            continue;
        }
        kira_flatpak_fs_level_t lvl = classify_fs_entry(&active[j]);
        if (lvl > max_fs) {
            max_fs = lvl;
        }
    }
    sb->fs_access_level = max_fs;

    /* 5. D-Bus sandbox escape indicator */
    sb->allow_flatpak_spawn = meta->bus_talk_flatpak_portal;

    /* 6. Compute bounded security risk score (0..100) */
    uint32_t score = 0;
    if (sb->allow_net) {
        score += 10;
    }
    if (sb->allow_ipc) {
        score += 5;
    }
    if (sb->allow_wayland) {
        score += 3;
    }
    if (sb->allow_audio) {
        score += 3;
    }
    if (sb->allow_gpu_dri) {
        score += 5;
    }
    if (sb->allow_x11) {
        score += sb->allow_x11_fallback_only ? 8u : 20u;
    }
    if (sb->allow_all_devices) {
        score += 25;
    }
    if (sb->allow_session_bus) {
        score += 15;
    }
    if (sb->allow_system_bus) {
        score += 15;
    }
    if (sb->allow_flatpak_spawn) {
        score += 30;
    }

    switch (sb->fs_access_level) {
        case KIRA_FLATPAK_FS_NONE:    score += 0;  break;
        case KIRA_FLATPAK_FS_XDG_RO:  score += 5;  break;
        case KIRA_FLATPAK_FS_XDG_RW:  score += 10; break;
        case KIRA_FLATPAK_FS_HOME_RO: score += 15; break;
        case KIRA_FLATPAK_FS_HOME_RW: score += 25; break;
        case KIRA_FLATPAK_FS_HOST_RO: score += 30; break;
        case KIRA_FLATPAK_FS_HOST_RW: score += 45; break;
    }

    if (score > 100) {
        score = 100;
    }
    sb->risk_score = score;

    if (score < 25) {
        sb->risk_tier = KIRA_FLATPAK_RISK_LOW;
    } else if (score < 50) {
        sb->risk_tier = KIRA_FLATPAK_RISK_MODERATE;
    } else if (score < 75) {
        sb->risk_tier = KIRA_FLATPAK_RISK_HIGH;
    } else {
        sb->risk_tier = KIRA_FLATPAK_RISK_CRITICAL;
    }

    return KIRA_FLATPAK_OK;
}

/* ---------------- Sandbox Escape Audit & Strict Mode ---------------- */

/*
 * Compute the bitmask of high-risk sandbox escape flags from evaluated policy.
 *
 * Contract:
 *   requires:   sb != NULL.
 *   ensures:    Returns the bitwise OR of KIRA_FLATPAK_RISK_FLAG_* corresponding
 *               to enabled host-fs, session-bus, device-all, and flatpak-spawn flags.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only computation; no memory mutations or I/O.
 */
static uint32_t compute_escape_risk_flags(const kira_flatpak_sandbox_t *sb) {
    uint32_t flags = KIRA_FLATPAK_RISK_FLAG_NONE;
    if (sb->fs_access_level >= KIRA_FLATPAK_FS_HOST_RO) {
        flags |= KIRA_FLATPAK_RISK_FLAG_HOST_FS;
    }
    if (sb->allow_session_bus) {
        flags |= KIRA_FLATPAK_RISK_FLAG_SESSION_BUS;
    }
    if (sb->allow_all_devices) {
        flags |= KIRA_FLATPAK_RISK_FLAG_DEVICE_ALL;
    }
    if (sb->allow_flatpak_spawn) {
        flags |= KIRA_FLATPAK_RISK_FLAG_FLATPAK_TALK;
    }
    return flags;
}

/*
 * Audit Flatpak metadata for high-risk sandbox escape permission flags.
 *
 * Contract:
 *   requires:   meta == NULL || *meta readable; out_status writable if non-NULL.
 *   ensures:    Returns bitmask of KIRA_FLATPAK_RISK_FLAG_*; if out_status != NULL,
 *               sets KIRA_FLATPAK_ERR_POLICY when strict_mode && flags != 0.
 *   terminates: Always terminates in O(items^2) time.
 *   effects:    Writes *out_status if non-NULL; no heap allocation or I/O.
 */
uint32_t kira_flatpak_audit_permissions(const kira_flatpak_meta_t *meta,
                                        bool strict_mode,
                                        int *out_status) {
    if (!meta) {
        if (out_status) {
            *out_status = KIRA_FLATPAK_ERR_ARGS;
        }
        return KIRA_FLATPAK_RISK_FLAG_NONE;
    }

    kira_flatpak_sandbox_t sb;
    int rc = kira_flatpak_eval_sandbox(meta, &sb);
    if (rc != KIRA_FLATPAK_OK) {
        if (out_status) {
            *out_status = rc;
        }
        return KIRA_FLATPAK_RISK_FLAG_NONE;
    }

    uint32_t flags = compute_escape_risk_flags(&sb);
    if (out_status) {
        *out_status = (strict_mode && flags != KIRA_FLATPAK_RISK_FLAG_NONE)
                          ? KIRA_FLATPAK_ERR_POLICY
                          : KIRA_FLATPAK_OK;
    }
    return flags;
}

/*
 * Evaluate sandbox permissions and enforce strict-mode rejection on escape flags.
 *
 * Contract:
 *   requires:   meta == NULL || *meta readable; sb/out_risk_flags writable if non-NULL.
 *   ensures:    Populates *sb and *out_risk_flags; if strict_mode && flags != 0,
 *               zeroes *sb and returns KIRA_FLATPAK_ERR_POLICY.
 *   terminates: Always terminates in O(items^2) time.
 *   effects:    Writes *sb and optional *out_risk_flags; no heap allocation or I/O.
 */
int kira_flatpak_eval_sandbox_strict(const kira_flatpak_meta_t *meta,
                                     bool strict_mode,
                                     kira_flatpak_sandbox_t *sb,
                                     uint32_t *out_risk_flags) {
    if (out_risk_flags) {
        *out_risk_flags = KIRA_FLATPAK_RISK_FLAG_NONE;
    }
    if (!meta || !sb) {
        return KIRA_FLATPAK_ERR_ARGS;
    }

    int rc = kira_flatpak_eval_sandbox(meta, sb);
    if (rc != KIRA_FLATPAK_OK) {
        return rc;
    }

    uint32_t flags = compute_escape_risk_flags(sb);
    if (out_risk_flags) {
        *out_risk_flags = flags;
    }

    if (strict_mode && flags != KIRA_FLATPAK_RISK_FLAG_NONE) {
        memset(sb, 0, sizeof(*sb));
        return KIRA_FLATPAK_ERR_POLICY;
    }

    return KIRA_FLATPAK_OK;
}

/* ---------------- String helpers ---------------- */

/*
 * Return the human-readable string for a Flatpak ref kind.
 *
 * Contract:
 *   requires:   Any kira_flatpak_ref_kind_t enum value.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_flatpak_kind_str(kira_flatpak_ref_kind_t kind) {
    switch (kind) {
        case KIRA_FLATPAK_REF_APP:     return "app";
        case KIRA_FLATPAK_REF_RUNTIME: return "runtime";
        default:                       return "unknown";
    }
}

/*
 * Return the human-readable string for a Flatpak filesystem access level.
 *
 * Contract:
 *   requires:   Any kira_flatpak_fs_level_t enum value.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_flatpak_fs_level_str(kira_flatpak_fs_level_t level) {
    switch (level) {
        case KIRA_FLATPAK_FS_NONE:    return "none";
        case KIRA_FLATPAK_FS_XDG_RO:  return "xdg:ro";
        case KIRA_FLATPAK_FS_XDG_RW:  return "xdg:rw";
        case KIRA_FLATPAK_FS_HOME_RO: return "home:ro";
        case KIRA_FLATPAK_FS_HOME_RW: return "home:rw";
        case KIRA_FLATPAK_FS_HOST_RO: return "host:ro";
        case KIRA_FLATPAK_FS_HOST_RW: return "host:rw";
        default:                      return "unknown";
    }
}

/*
 * Return the human-readable string for a Flatpak sandbox risk tier.
 *
 * Contract:
 *   requires:   Any kira_flatpak_risk_tier_t enum value.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_flatpak_risk_tier_str(kira_flatpak_risk_tier_t tier) {
    switch (tier) {
        case KIRA_FLATPAK_RISK_LOW:      return "LOW";
        case KIRA_FLATPAK_RISK_MODERATE: return "MODERATE";
        case KIRA_FLATPAK_RISK_HIGH:     return "HIGH";
        case KIRA_FLATPAK_RISK_CRITICAL: return "CRITICAL";
        default:                         return "UNKNOWN";
    }
}
