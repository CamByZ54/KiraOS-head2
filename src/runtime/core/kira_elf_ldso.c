#if !defined(_DEFAULT_SOURCE) && defined(__linux__)
#define _DEFAULT_SOURCE 1
#endif
#include "kira_elf_ldso.h"
#include "kira_hugepage.h"

#include <string.h>

/*
 * Contract: kira_elf_ldso_module
 *   requires:   non-NULL ELF dynamic/DT_RELR tables and bounded sizes.
 *   ensures:    validates DT_RELR/PT_INTERP/rpath without traversal or overflow.
 *   terminates: bounded by dynamic entry count.
 *   effects:    writes loader plan struct only.
 */

/*
 * KiraOS v3.0.0 Dynamic Linker (ld-kira.so)
 * Shared-Library Search Path, SONAME DAG & Symbol Interposition Resolver.
 */

/*
 * Check whether c is an ASCII identifier character [A-Za-z0-9_].
 *
 * Contract:
 *   requires:   Any char value c.
 *   ensures:    Returns true iff c is in [A-Za-z0-9_].
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static bool kira_ldso_is_ident_char(char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           (c == '_');
}

/*
 * Check whether s[pos..len-1] begins with a $ORIGIN or ${ORIGIN} token.
 *
 * Contract:
 *   requires:   s != NULL or pos >= len; s[0..len-1] readable when pos < len.
 *   ensures:    Returns true iff a complete $ORIGIN or ${ORIGIN} token starts at pos.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static bool kira_ldso_is_origin_token_at(const char *s, size_t len, size_t pos) {
    if (s == NULL || pos >= len || s[pos] != '$') {
        return false;
    }
    if (len - pos >= 9U && memcmp(&s[pos], "${ORIGIN}", 9U) == 0) {
        return true;
    }
    if (len - pos >= 7U && memcmp(&s[pos], "$ORIGIN", 7U) == 0) {
        return (pos + 7U == len) || !kira_ldso_is_ident_char(s[pos + 7U]);
    }
    return false;
}

/*
 * Check whether any position in seg[0..seg_len-1] contains a $ORIGIN/${ORIGIN} token.
 *
 * Contract:
 *   requires:   seg == NULL || seg[0..seg_len-1] is readable.
 *   ensures:    Returns true iff at least one $ORIGIN/${ORIGIN} token appears in seg.
 *   terminates: Always terminates in O(seg_len) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static bool kira_ldso_segment_has_origin(const char *seg, size_t seg_len) {
    if (seg == NULL) {
        return false;
    }
    for (size_t i = 0; i < seg_len; i++) {
        if (kira_ldso_is_origin_token_at(seg, seg_len, i)) {
            return true;
        }
    }
    return false;
}

/*
 * Check whether seg[0..seg_len-1] contains a '..' parent-directory traversal segment.
 *
 * Contract:
 *   requires:   seg == NULL || seg[0..seg_len-1] is readable.
 *   ensures:    Returns true iff any '/'-delimited segment within seg[0..seg_len-1] equals "..".
 *   terminates: Always terminates in O(seg_len) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static bool kira_ldso_segment_has_dotdot(const char *seg, size_t seg_len) {
    if (seg == NULL) {
        return false;
    }
    size_t i = 0U;
    while (i < seg_len) {
        while (i < seg_len && seg[i] == '/') {
            i++;
        }
        size_t start = i;
        while (i < seg_len && seg[i] != '/') {
            i++;
        }
        if ((i - start) == 2U && seg[start] == '.' && seg[start + 1U] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Scan a colon-separated path list and record empty, relative, traversal, and $ORIGIN hazards.
 *
 * Contract:
 *   requires:   out is non-NULL and writable; path_list == NULL || NUL-terminated.
 *   ensures:    Updates hazard flags in *out for every colon-delimited segment;
 *               flags '..' traversal segments as relative/non-normalized paths.
 *   terminates: Always terminates in O(strlen(path_list)) time.
 *   effects:    Mutates only *out.
 */
static void kira_ldso_audit_path_list(const char *path_list,
                                      bool is_secure,
                                      kira_ldso_runpath_audit_t *out) {
    if (!path_list || !out) {
        return;
    }

    const char *p = path_list;
    for (;;) {
        const char *sep = strchr(p, ':');
        size_t seg_len = sep ? (size_t)(sep - p) : strlen(p);

        if (seg_len == 0U) {
            out->has_empty_segment = true;
        } else {
            bool starts_with_origin = kira_ldso_is_origin_token_at(p, seg_len, 0U);
            bool has_origin = starts_with_origin || kira_ldso_segment_has_origin(p, seg_len);

            if ((p[0] != '/' && !starts_with_origin) ||
                kira_ldso_segment_has_dotdot(p, seg_len)) {
                out->has_relative_path = true;
            }
            if (is_secure && has_origin) {
                out->has_untrusted_origin = true;
            }
        }

        if (!sep) {
            break;
        }
        p = sep + 1;
    }
}

/*
 * Score DT_RUNPATH / DT_RPATH hijack risk using 0-float INT8 arithmetic.
 *
 * Contract:
 *   requires:   audit == NULL || *audit is readable.
 *   ensures:    0-float deterministic INT8 anomaly guard returning [0, 127]
 *               (fail-closed 127 on NULL). Returns 0 iff audit->safe is true.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static inline int8_t ldso_runpath_anomaly_guard_i8(const kira_ldso_runpath_audit_t *audit,
                                                   bool is_secure) {
    if (audit == NULL) {
        return (int8_t)127;
    }
    int32_t score = 0;
    if (audit->has_untrusted_origin && is_secure) {
        score += 48;
    }
    if (audit->has_relative_path) {
        score += 32;
    }
    if (audit->has_empty_segment) {
        score += 24;
    }
    if (audit->has_rpath) {
        score += 23;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Audit DT_RUNPATH / DT_RPATH strings for security hazards (empty, relative, $ORIGIN).
 *
 * Contract:
 *   requires:   out == NULL || out is writable; dt_runpath/dt_rpath == NULL || NUL-terminated.
 *   ensures:    Returns KIRA_LDSO_ERR_ARGS if out == NULL; otherwise populates *out
 *               and sets out->safe iff no RPATH, empty segment, relative path, or
 *               untrusted $ORIGIN under AT_SECURE is present.
 *   terminates: Always terminates in O(strlen(dt_rpath) + strlen(dt_runpath)) time.
 *   effects:    Mutates only *out; no allocation or I/O.
 */
int kira_ldso_audit_runpath(const char *dt_runpath,
                            const char *dt_rpath,
                            bool is_secure,
                            kira_ldso_runpath_audit_t *out) {
    if (!out) {
        return KIRA_LDSO_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (dt_rpath != NULL) {
        out->has_rpath = true;
        kira_ldso_audit_path_list(dt_rpath, is_secure, out);
    }

    if (dt_runpath != NULL) {
        kira_ldso_audit_path_list(dt_runpath, is_secure, out);
    }

    out->safe = (ldso_runpath_anomaly_guard_i8(out, is_secure) == 0);

    return KIRA_LDSO_OK;
}

/*
 * Copy NUL-terminated string src into dst[0..dst_cap-1] with bounds check.
 *
 * Contract:
 *   requires:   dst/src == NULL || valid buffers of dst_cap / NUL-terminated.
 *   ensures:    Copies src including NUL on KIRA_LDSO_OK; returns ERR_ARGS or ERR_OVERFLOW otherwise.
 *   terminates: Always terminates in O(strlen(src)) time.
 *   effects:    Mutates only dst[0..dst_cap-1].
 */
static int kira_ldso_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || !src || dst_cap == 0) {
        return KIRA_LDSO_ERR_ARGS;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }
    memcpy(dst, src, len + 1U);
    return KIRA_LDSO_OK;
}

/*
 * Join directory `dir` and filename `name` with a single '/' into out_buf[0..out_cap-1].
 *
 * Contract:
 *   requires:   dir/name == NULL || NUL-terminated; out_buf == NULL || writable for out_cap.
 *   ensures:    Writes joined NUL-terminated path on KIRA_LDSO_OK; returns ERR_ARGS or ERR_OVERFLOW otherwise.
 *   terminates: Always terminates in O(strlen(dir) + strlen(name)) time.
 *   effects:    Mutates only out_buf[0..out_cap-1].
 */
static int kira_ldso_join_path(const char *dir,
                               const char *name,
                               char *out_buf,
                               size_t out_cap) {
    if (!dir || !name || !out_buf || out_cap == 0) {
        return KIRA_LDSO_ERR_ARGS;
    }
    size_t dir_len = strlen(dir);
    size_t name_len = strlen(name);
    bool need_slash = (dir_len > 0 && dir[dir_len - 1U] != '/');
    size_t slash_sz = need_slash ? 1U : 0U;
    if (dir_len >= out_cap || slash_sz >= out_cap - dir_len || name_len >= out_cap - dir_len - slash_sz) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }

    size_t pos = 0;
    if (dir_len > 0) {
        memcpy(out_buf + pos, dir, dir_len);
        pos += dir_len;
    }
    if (need_slash) {
        out_buf[pos++] = '/';
    }
    if (name_len > 0) {
        memcpy(out_buf + pos, name, name_len);
        pos += name_len;
    }
    out_buf[pos] = '\0';
    return KIRA_LDSO_OK;
}

/*
 * Extract directory component of a POSIX path into out_buf.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated; out_buf == NULL || writable for out_cap.
 *   ensures:    Writes NUL-terminated dirname to out_buf on KIRA_LDSO_OK; returns
 *               KIRA_LDSO_ERR_ARGS or KIRA_LDSO_ERR_OVERFLOW on invalid args/capacity.
 *   terminates: Always terminates in O(strlen(path)) time.
 *   effects:    Mutates only out_buf[0..out_cap-1].
 */
int kira_ldso_dirname(const char *path, char *out_buf, size_t out_cap) {
    if (!path || !out_buf || out_cap == 0) {
        return KIRA_LDSO_ERR_ARGS;
    }

    size_t len = strlen(path);
    if (len == 0) {
        return kira_ldso_copy_str(out_buf, out_cap, ".");
    }

    /* Strip trailing slashes unless the entire path is "/" */
    while (len > 1U && path[len - 1U] == '/') {
        len--;
    }

    /* Find the last slash */
    size_t slash_pos = len;
    while (slash_pos > 0 && path[slash_pos - 1U] != '/') {
        slash_pos--;
    }

    if (slash_pos == 0) {
        return kira_ldso_copy_str(out_buf, out_cap, ".");
    }

    /* Keep single "/" if slash is at index 0 */
    size_t dir_len = (slash_pos == 1U) ? 1U : (slash_pos - 1U);
    while (dir_len > 1U && path[dir_len - 1U] == '/') {
        dir_len--;
    }

    if (dir_len >= out_cap) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }
    memcpy(out_buf, path, dir_len);
    out_buf[dir_len] = '\0';
    return KIRA_LDSO_OK;
}

/*
 * Expand $ORIGIN and ${ORIGIN} tokens in pattern using origin_dir.
 *
 * Contract:
 *   requires:   pattern/origin_dir == NULL || NUL-terminated; out_buf writable for out_cap.
 *   ensures:    Expands tokens into out_buf without overflow on KIRA_LDSO_OK.
 *   terminates: Always terminates in O(strlen(pattern) * strlen(origin_dir)) bounded time.
 *   effects:    Mutates only out_buf[0..out_cap-1].
 */
int kira_ldso_expand_origin(const char *pattern,
                            const char *origin_dir,
                            char *out_buf,
                            size_t out_cap) {
    if (!pattern || !origin_dir || !out_buf || out_cap == 0) {
        return KIRA_LDSO_ERR_ARGS;
    }

    size_t origin_len = strlen(origin_dir);
    size_t out_pos = 0;
    size_t i = 0;

    while (pattern[i] != '\0') {
        bool matched = false;
        size_t token_len = 0;

        if (pattern[i] == '$') {
            if (strncmp(&pattern[i], "${ORIGIN}", 9U) == 0) {
                matched = true;
                token_len = 9U;
            } else if (strncmp(&pattern[i], "$ORIGIN", 7U) == 0 &&
                       !kira_ldso_is_ident_char(pattern[i + 7U])) {
                matched = true;
                token_len = 7U;
            }
        }

        if (matched) {
            if (out_pos >= out_cap || origin_len >= out_cap - out_pos) {
                return KIRA_LDSO_ERR_OVERFLOW;
            }
            if (origin_len > 0) {
                memcpy(out_buf + out_pos, origin_dir, origin_len);
                out_pos += origin_len;
            }
            i += token_len;
        } else {
            if (out_pos >= out_cap || (out_cap - out_pos) < 2U) {
                return KIRA_LDSO_ERR_OVERFLOW;
            }
            out_buf[out_pos++] = pattern[i++];
        }
    }

    out_buf[out_pos] = '\0';
    return KIRA_LDSO_OK;
}

/*
 * Parse colon-delimited directory list and append non-empty entries to out_list.
 *
 * Contract:
 *   requires:   out_list writable; colon_list/origin_dir == NULL || NUL-terminated.
 *   ensures:    Expands $ORIGIN when expand_origin && origin_dir != NULL; enforces
 *               KIRA_LDSO_MAX_SEARCH_DIRS and KIRA_LDSO_MAX_PATH_LEN bounds.
 *   terminates: Always terminates in O(strlen(colon_list)) time.
 *   effects:    Mutates only *out_list.
 */
static int kira_ldso_append_colon_paths(const char *colon_list,
                                        const char *origin_dir,
                                        bool expand_origin,
                                        kira_ldso_search_src_t source,
                                        kira_ldso_search_list_t *out_list) {
    if (!colon_list || colon_list[0] == '\0') {
        return KIRA_LDSO_OK;
    }

    const char *p = colon_list;
    while (*p != '\0') {
        const char *sep = strchr(p, ':');
        size_t seg_len = sep ? (size_t)(sep - p) : strlen(p);

        if (seg_len > 0) {
            if (out_list->count >= KIRA_LDSO_MAX_SEARCH_DIRS) {
                return KIRA_LDSO_ERR_TOO_MANY;
            }
            if (seg_len >= KIRA_LDSO_MAX_PATH_LEN) {
                return KIRA_LDSO_ERR_OVERFLOW;
            }

            char raw_seg[KIRA_LDSO_MAX_PATH_LEN];
            memcpy(raw_seg, p, seg_len);
            raw_seg[seg_len] = '\0';

            kira_ldso_search_dir_t *dst = &out_list->entries[out_list->count];
            int rc;
            if (expand_origin && origin_dir != NULL) {
                rc = kira_ldso_expand_origin(raw_seg, origin_dir,
                                             dst->dir, sizeof(dst->dir));
            } else {
                rc = kira_ldso_copy_str(dst->dir, sizeof(dst->dir), raw_seg);
            }
            if (rc != KIRA_LDSO_OK) {
                return rc;
            }
            dst->source = source;
            out_list->count++;
        }

        if (!sep) {
            break;
        }
        p = sep + 1;
    }

    return KIRA_LDSO_OK;
}

/*
 * Construct ordered ELF shared-library search path list (RUNPATH, LD_LIBRARY_PATH, default).
 *
 * Contract:
 *   requires:   out_list == NULL || writable; string args == NULL || NUL-terminated.
 *   ensures:    Enforces AT_SECURE rules (ignores LD_LIBRARY_PATH, restricts $ORIGIN);
 *               populates out_list without exceeding KIRA_LDSO_MAX_SEARCH_DIRS.
 *   terminates: Always terminates in O(total_path_len) time.
 *   effects:    Mutates only *out_list.
 */
int kira_ldso_build_search_paths(const char *dt_runpath,
                                 const char *ld_library_path,
                                 const char *origin_dir,
                                 bool is_secure,
                                 kira_ldso_search_list_t *out_list) {
    if (!out_list) {
        return KIRA_LDSO_ERR_ARGS;
    }

    memset(out_list, 0, sizeof(*out_list));

    /*
     * 1. DT_RUNPATH (with $ORIGIN / ${ORIGIN} expansion).
     * Under AT_SECURE (is_secure == true), refuse to expand $ORIGIN unless
     * origin_dir is a non-NULL absolute path starting with '/'.
     */
    bool expand_origin = !is_secure || (origin_dir != NULL && origin_dir[0] == '/');
    int rc = kira_ldso_append_colon_paths(dt_runpath,
                                          origin_dir,
                                          expand_origin,
                                          KIRA_LDSO_SRC_RUNPATH,
                                          out_list);
    if (rc != KIRA_LDSO_OK) {
        return rc;
    }

    /* 2. LD_LIBRARY_PATH (ignored in AT_SECURE mode) */
    if (!is_secure) {
        rc = kira_ldso_append_colon_paths(ld_library_path,
                                          origin_dir,
                                          false,
                                          KIRA_LDSO_SRC_LD_LIBRARY_PATH,
                                          out_list);
        if (rc != KIRA_LDSO_OK) {
            return rc;
        }
    }

    /* 3. Default system paths (/lib64:/usr/lib64) */
    rc = kira_ldso_append_colon_paths(KIRA_LDSO_DEFAULT_SEARCH_PATH,
                                      NULL,
                                      false,
                                      KIRA_LDSO_SRC_DEFAULT,
                                      out_list);
    return rc;
}

/*
 * Check whether a POSIX path contains a '..' parent-directory traversal segment.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated.
 *   ensures:    Returns true iff any '/'-delimited segment equals "..".
 *   terminates: Always terminates in O(strlen(path)) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static bool kira_ldso_has_dotdot_segment(const char *path) {
    if (path == NULL) {
        return false;
    }
    const char *sp = path;
    while (*sp != '\0') {
        while (*sp == '/') {
            sp++;
        }
        const char *seg = sp;
        while (*sp != '\0' && *sp != '/') {
            sp++;
        }
        if ((size_t)(sp - seg) == 2U && seg[0] == '.' && seg[1] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Resolve a DT_NEEDED soname using search paths and caller-supplied probe callback.
 *
 * Contract:
 *   requires:   soname/out_res/probe valid; string args == NULL || NUL-terminated.
 *   ensures:    Rejects '..' traversal segments in direct paths and candidates,
 *               and rejects $ORIGIN/${ORIGIN} with NULL/relative origin_dir under
 *               AT_SECURE; returns KIRA_LDSO_OK with *out_res populated on first
 *               match, else KIRA_LDSO_ERR_*.
 *   terminates: Always terminates in O(KIRA_LDSO_MAX_SEARCH_DIRS) probe calls.
 *   effects:    Invokes probe() callback and mutates *out_res.
 */
int kira_ldso_resolve_soname(const char *soname,
                             const char *dt_runpath,
                             const char *ld_library_path,
                             const char *origin_dir,
                             bool is_secure,
                             kira_ldso_probe_fn probe,
                             void *probe_ctx,
                             kira_ldso_path_result_t *out_res) {
    if (!soname || soname[0] == '\0' || !probe || !out_res) {
        return KIRA_LDSO_ERR_ARGS;
    }

    memset(out_res, 0, sizeof(*out_res));

    if ((soname[0] == '.' && soname[1] == '\0') ||
        (soname[0] == '.' && soname[1] == '.' && soname[2] == '\0')) {
        return KIRA_LDSO_ERR_ARGS;
    }

    bool origin_dir_abs = (origin_dir != NULL && origin_dir[0] == '/');

    /* If soname contains '/', probe directly (expanding $ORIGIN when permitted) */
    if (strchr(soname, '/') != NULL) {
        if (kira_ldso_has_dotdot_segment(soname)) {
            return KIRA_LDSO_ERR_ARGS;
        }
        if (is_secure && !origin_dir_abs &&
            kira_ldso_segment_has_origin(soname, strlen(soname))) {
            return KIRA_LDSO_ERR_ARGS;
        }
        char direct[KIRA_LDSO_MAX_PATH_LEN];
        int rc;
        bool allow_origin = !is_secure || origin_dir_abs;
        if (allow_origin && origin_dir != NULL) {
            rc = kira_ldso_expand_origin(soname, origin_dir, direct, sizeof(direct));
        } else {
            rc = kira_ldso_copy_str(direct, sizeof(direct), soname);
        }
        if (rc != KIRA_LDSO_OK) {
            return rc;
        }
        if (kira_ldso_has_dotdot_segment(direct)) {
            return KIRA_LDSO_ERR_ARGS;
        }
        if (probe(direct, probe_ctx)) {
            rc = kira_ldso_copy_str(out_res->resolved_path,
                                    sizeof(out_res->resolved_path),
                                    direct);
            if (rc != KIRA_LDSO_OK) {
                return rc;
            }
            out_res->source = KIRA_LDSO_SRC_DIRECT;
            out_res->dir_index = 0;
            return KIRA_LDSO_OK;
        }
        return KIRA_LDSO_ERR_NOT_FOUND;
    }

    /* Stream-probe search tiers directly (~1.1 KiB stack vs 33.6 KiB search_list_t) */
    bool expand_origin = !is_secure || origin_dir_abs;
    const char *tier_lists[3] = {
        dt_runpath,
        is_secure ? NULL : ld_library_path,
        KIRA_LDSO_DEFAULT_SEARCH_PATH
    };
    const kira_ldso_search_src_t tier_srcs[3] = {
        KIRA_LDSO_SRC_RUNPATH,
        KIRA_LDSO_SRC_LD_LIBRARY_PATH,
        KIRA_LDSO_SRC_DEFAULT
    };
    const bool tier_expand[3] = { expand_origin, false, false };

    size_t dir_index = 0U;
    for (size_t t = 0U; t < 3U; t++) {
        const char *p = tier_lists[t];
        if (!p || p[0] == '\0') {
            continue;
        }
        while (*p != '\0') {
            const char *sep = strchr(p, ':');
            size_t seg_len = sep ? (size_t)(sep - p) : strlen(p);
            if (seg_len > 0U) {
                if (dir_index >= KIRA_LDSO_MAX_SEARCH_DIRS) {
                    return KIRA_LDSO_ERR_TOO_MANY;
                }
                if (seg_len >= KIRA_LDSO_MAX_PATH_LEN) {
                    return KIRA_LDSO_ERR_OVERFLOW;
                }
                if (tier_srcs[t] == KIRA_LDSO_SRC_RUNPATH &&
                    is_secure && !origin_dir_abs &&
                    kira_ldso_segment_has_origin(p, seg_len)) {
                    return KIRA_LDSO_ERR_ARGS;
                }
                char raw_seg[KIRA_LDSO_MAX_PATH_LEN];
                char expanded_dir[KIRA_LDSO_MAX_PATH_LEN];
                char candidate[KIRA_LDSO_MAX_PATH_LEN];

                memcpy(raw_seg, p, seg_len);
                raw_seg[seg_len] = '\0';

                int rc;
                if (tier_expand[t] && origin_dir != NULL) {
                    rc = kira_ldso_expand_origin(raw_seg, origin_dir,
                                                 expanded_dir, sizeof(expanded_dir));
                } else {
                    rc = kira_ldso_copy_str(expanded_dir, sizeof(expanded_dir), raw_seg);
                }
                if (rc != KIRA_LDSO_OK) {
                    return rc;
                }
                rc = kira_ldso_join_path(expanded_dir, soname, candidate, sizeof(candidate));
                if (rc != KIRA_LDSO_OK) {
                    return rc;
                }
                if (kira_ldso_has_dotdot_segment(candidate)) {
                    dir_index++;
                    if (!sep) {
                        break;
                    }
                    p = sep + 1;
                    continue;
                }
                if (probe(candidate, probe_ctx)) {
                    rc = kira_ldso_copy_str(out_res->resolved_path,
                                            sizeof(out_res->resolved_path),
                                            candidate);
                    if (rc != KIRA_LDSO_OK) {
                        return rc;
                    }
                    out_res->source = tier_srcs[t];
                    out_res->dir_index = dir_index;
                    return KIRA_LDSO_OK;
                }
                dir_index++;
            }
            if (!sep) {
                break;
            }
            p = sep + 1;
        }
    }

    return KIRA_LDSO_ERR_NOT_FOUND;
}

/*
 * Initialize an empty dynamic-linker DSO dependency graph.
 *
 * Contract:
 *   requires:   graph == NULL || graph is writable.
 *   ensures:    Zeroes *graph and sets root_index = -1 when graph != NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates only *graph.
 */
void kira_ldso_graph_init(kira_ldso_graph_t *graph) {
    if (!graph) {
        return;
    }
    memset(graph, 0, sizeof(*graph));
    graph->root_index = -1;
}

/*
 * Find a DSO index in graph by exact SONAME match.
 *
 * Contract:
 *   requires:   graph == NULL || readable; soname == NULL || NUL-terminated.
 *   ensures:    Returns index in [0..graph->dso_count-1] on match, else -1.
 *   terminates: Always terminates in O(dso_count) time.
 *   effects:    Pure read-only inspection.
 */
int kira_ldso_graph_find_dso(const kira_ldso_graph_t *graph, const char *soname) {
    if (!graph || !soname || soname[0] == '\0' || graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return -1;
    }
    char first_ch = soname[0];
    for (size_t i = 0; i < graph->dso_count; i++) {
        if (graph->dsos[i].soname[0] == first_ch &&
            strcmp(graph->dsos[i].soname, soname) == 0) {
            return (int)i;
        }
    }
    return -1;
}

/*
 * Add a DSO node to the dependency graph.
 *
 * Contract:
 *   requires:   graph writable; soname NUL-terminated; out_index == NULL || writable.
 *   ensures:    Rejects duplicates and capacity overflow; appends DSO and sets *out_index.
 *   terminates: Always terminates in O(dso_count) time.
 *   effects:    Mutates *graph and optional *out_index.
 */
int kira_ldso_graph_add_dso(kira_ldso_graph_t *graph,
                            const char *soname,
                            const char *resolved_path,
                            uint64_t base_addr,
                            bool is_root,
                            int *out_index) {
    if (!graph || !soname || soname[0] == '\0') {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (kira_ldso_graph_find_dso(graph, soname) >= 0) {
        return KIRA_LDSO_ERR_DUP_DSO;
    }
    if (graph->dso_count >= KIRA_LDSO_MAX_DSOS) {
        return KIRA_LDSO_ERR_TOO_MANY;
    }

    size_t idx = graph->dso_count;
    kira_ldso_dso_t *dso = &graph->dsos[idx];
    memset(dso, 0, sizeof(*dso));

    int rc = kira_ldso_copy_str(dso->soname, sizeof(dso->soname), soname);
    if (rc != KIRA_LDSO_OK) {
        return rc;
    }

    if (resolved_path && resolved_path[0] != '\0') {
        rc = kira_ldso_copy_str(dso->resolved_path, sizeof(dso->resolved_path), resolved_path);
        if (rc != KIRA_LDSO_OK) {
            memset(dso, 0, sizeof(*dso));
            return rc;
        }
    }

    dso->base_addr = base_addr;
    dso->is_root = is_root;
    graph->dso_count++;

    if (is_root || graph->root_index < 0) {
        if (is_root) {
            graph->root_index = (int)idx;
        } else if (graph->root_index < 0) {
            graph->root_index = 0;
        }
    }

    if (out_index) {
        *out_index = (int)idx;
    }
    return KIRA_LDSO_OK;
}

/*
 * Record a DT_NEEDED edge on an existing DSO node in graph.
 *
 * Contract:
 *   requires:   graph writable; needed_soname == NULL || NUL-terminated.
 *   ensures:    Validates dso_idx and capacity, then appends needed_soname.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates graph->dsos[dso_idx].
 */
int kira_ldso_graph_add_needed(kira_ldso_graph_t *graph,
                               int dso_idx,
                               const char *needed_soname) {
    if (!graph || !needed_soname || needed_soname[0] == '\0') {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (dso_idx < 0 || (size_t)dso_idx >= graph->dso_count) {
        return KIRA_LDSO_ERR_BAD_INDEX;
    }

    kira_ldso_dso_t *dso = &graph->dsos[dso_idx];
    if (dso->needed_count >= KIRA_LDSO_MAX_NEEDED) {
        return KIRA_LDSO_ERR_TOO_MANY;
    }

    int rc = kira_ldso_copy_str(dso->needed[dso->needed_count],
                                sizeof(dso->needed[dso->needed_count]),
                                needed_soname);
    if (rc != KIRA_LDSO_OK) {
        return rc;
    }
    dso->needed_count++;
    return KIRA_LDSO_OK;
}

/*
 * Register a defined symbol on an existing DSO node in graph.
 *
 * Contract:
 *   requires:   graph writable; name == NULL || NUL-terminated.
 *   ensures:    Validates dso_idx and symbol capacity, then appends symbol metadata.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates graph->dsos[dso_idx].
 */
int kira_ldso_graph_add_symbol(kira_ldso_graph_t *graph,
                               int dso_idx,
                               const char *name,
                               uint64_t value,
                               uint64_t size,
                               kira_ldso_sym_bind_t bind) {
    if (!graph || !name || name[0] == '\0') {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (dso_idx < 0 || (size_t)dso_idx >= graph->dso_count) {
        return KIRA_LDSO_ERR_BAD_INDEX;
    }

    kira_ldso_dso_t *dso = &graph->dsos[dso_idx];
    if (dso->symbol_count >= KIRA_LDSO_MAX_SYMBOLS) {
        return KIRA_LDSO_ERR_TOO_MANY;
    }

    kira_ldso_symbol_t *sym = &dso->symbols[dso->symbol_count];
    memset(sym, 0, sizeof(*sym));

    int rc = kira_ldso_copy_str(sym->name, sizeof(sym->name), name);
    if (rc != KIRA_LDSO_OK) {
        return rc;
    }
    sym->value = value;
    sym->size = size;
    sym->bind = bind;
    sym->is_defined = true;
    dso->symbol_count++;
    return KIRA_LDSO_OK;
}

/* 3-color DFS states */
#define KIRA_LDSO_COLOR_WHITE 0U
#define KIRA_LDSO_COLOR_GRAY  1U
#define KIRA_LDSO_COLOR_BLACK 2U

/* Stack-local O(1) SONAME -> DSO index hash map (KIRA_LDSO_MAX_DSOS == 64) */
#define KIRA_LDSO_HASH_CAP 128U

typedef struct {
    uint32_t hashes[KIRA_LDSO_HASH_CAP];
    int8_t   slots[KIRA_LDSO_HASH_CAP];
} kira_ldso_dso_map_t;

/*
 * Compute 32-bit FNV-1a hash of a NUL-terminated SONAME string.
 *
 * Contract:
 *   requires:   s != NULL and NUL-terminated.
 *   ensures:    Returns deterministic 32-bit FNV-1a hash of s.
 *   terminates: Always terminates in O(strlen(s)) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint32_t kira_ldso_soname_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        h ^= (uint32_t)(*p);
        h *= 16777619u;
    }
    return h;
}

/*
 * Populate a stack-local open-addressing SONAME -> DSO index hash map.
 *
 * Contract:
 *   requires:   graph readable (dso_count <= KIRA_LDSO_MAX_DSOS); map writable.
 *   ensures:    Maps each DSO soname in graph->dsos[0..count-1] to its index.
 *   terminates: Always terminates in O(KIRA_LDSO_MAX_DSOS^2) worst-case time.
 *   effects:    Mutates only *map.
 */
static void kira_ldso_dso_map_build(const kira_ldso_graph_t *graph,
                                    kira_ldso_dso_map_t *map) {
    memset(map->slots, -1, sizeof(map->slots));
    size_t count = graph->dso_count;
    if (count > KIRA_LDSO_MAX_DSOS) {
        count = KIRA_LDSO_MAX_DSOS;
    }
    for (size_t i = 0; i < count; i++) {
        uint32_t h = kira_ldso_soname_hash(graph->dsos[i].soname);
        size_t pos = (size_t)(h & (KIRA_LDSO_HASH_CAP - 1U));
        while (map->slots[pos] >= 0) {
            pos = (pos + 1U) & (KIRA_LDSO_HASH_CAP - 1U);
        }
        map->hashes[pos] = h;
        map->slots[pos] = (int8_t)i;
    }
}

/*
 * Look up a SONAME in the prebuilt DSO hash map.
 *
 * Contract:
 *   requires:   graph and map readable; soname == NULL || NUL-terminated.
 *   ensures:    Returns DSO index in [0..KIRA_LDSO_MAX_DSOS-1] on match, else -1.
 *   terminates: Always terminates in <= KIRA_LDSO_HASH_CAP probes.
 *   effects:    Pure read-only inspection; no side effects.
 */
static int kira_ldso_dso_map_find(const kira_ldso_graph_t *graph,
                                  const kira_ldso_dso_map_t *map,
                                  const char *soname) {
    if (!soname || soname[0] == '\0') {
        return -1;
    }
    uint32_t h = kira_ldso_soname_hash(soname);
    size_t pos = (size_t)(h & (KIRA_LDSO_HASH_CAP - 1U));
    for (size_t probe = 0; probe < KIRA_LDSO_HASH_CAP; probe++) {
        int8_t idx = map->slots[pos];
        if (idx < 0) {
            return -1;
        }
        if (map->hashes[pos] == h &&
            strcmp(graph->dsos[idx].soname, soname) == 0) {
            return (int)idx;
        }
        pos = (pos + 1U) & (KIRA_LDSO_HASH_CAP - 1U);
    }
    return -1;
}

/*
 * Recursive 3-color DFS helper to detect directed cycles from node u.
 *
 * Contract:
 *   requires:   graph and dso_map valid; 0 <= u < graph->dso_count <= KIRA_LDSO_MAX_DSOS;
 *               color, stack, stack_len valid for KIRA_LDSO_MAX_DSOS entries.
 *   ensures:    Returns true iff a cycle is reachable from u, optionally copying
 *               cycle node indices into out_cycle_nodes[0..max_cycle_nodes-1].
 *   terminates: Always terminates (each node enters GRAY at most once, depth <= V).
 *   effects:    Mutates color, stack, *stack_len, and optional out_cycle_nodes and *out_cycle_len.
 */
static bool kira_ldso_dfs_find_cycle(const kira_ldso_graph_t *graph,
                                     const kira_ldso_dso_map_t *dso_map,
                                     int u,
                                     uint8_t *color,
                                     int *stack,
                                     size_t *stack_len,
                                     int *out_cycle_nodes,
                                     size_t max_cycle_nodes,
                                     size_t *out_cycle_len) {
    color[u] = KIRA_LDSO_COLOR_GRAY;
    stack[(*stack_len)++] = u;

    const kira_ldso_dso_t *dso = &graph->dsos[u];
    size_t needed_count = dso->needed_count;
    if (needed_count > KIRA_LDSO_MAX_NEEDED) {
        needed_count = KIRA_LDSO_MAX_NEEDED;
    }
    for (size_t k = 0; k < needed_count; k++) {
        int v = kira_ldso_dso_map_find(graph, dso_map, dso->needed[k]);
        if (v < 0) {
            continue;
        }
        if (color[v] == KIRA_LDSO_COLOR_GRAY) {
            /* Cycle detected: extract nodes from v..u on recursion stack */
            size_t start_pos = 0;
            while (start_pos < *stack_len && stack[start_pos] != v) {
                start_pos++;
            }
            size_t clen = *stack_len - start_pos;
            if (out_cycle_nodes && max_cycle_nodes > 0) {
                size_t to_copy = (clen < max_cycle_nodes) ? clen : max_cycle_nodes;
                for (size_t c = 0; c < to_copy; c++) {
                    out_cycle_nodes[c] = stack[start_pos + c];
                }
            }
            if (out_cycle_len) {
                *out_cycle_len = clen;
            }
            return true;
        }
        if (color[v] == KIRA_LDSO_COLOR_WHITE) {
            if (kira_ldso_dfs_find_cycle(graph, dso_map, v, color, stack, stack_len,
                                         out_cycle_nodes, max_cycle_nodes,
                                         out_cycle_len)) {
                return true;
            }
        }
    }

    (*stack_len)--;
    color[u] = KIRA_LDSO_COLOR_BLACK;
    return false;
}

/*
 * Detect whether the DSO DT_NEEDED graph contains a dependency cycle.
 *
 * Contract:
 *   requires:   graph == NULL || readable; out_cycle_nodes/out_cycle_len == NULL || writable.
 *   ensures:    Returns true iff a directed cycle exists, copying up to max_cycle_nodes
 *               node indices when requested.
 *   terminates: Always terminates in O(V * (V + E)) time (V <= KIRA_LDSO_MAX_DSOS).
 *   effects:    Mutates only optional out_cycle_nodes and *out_cycle_len.
 */
bool kira_ldso_graph_detect_cycle(const kira_ldso_graph_t *graph,
                                  int *out_cycle_nodes,
                                  size_t max_cycle_nodes,
                                  size_t *out_cycle_len) {
    if (out_cycle_len) {
        *out_cycle_len = 0;
    }
    if (!graph || graph->dso_count == 0 || graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return false;
    }

    kira_ldso_dso_map_t dso_map;
    kira_ldso_dso_map_build(graph, &dso_map);

    uint8_t color[KIRA_LDSO_MAX_DSOS];
    int stack[KIRA_LDSO_MAX_DSOS];
    size_t stack_len = 0;
    memset(color, 0, sizeof(color));

    if (graph->root_index >= 0 && (size_t)graph->root_index < graph->dso_count) {
        if (kira_ldso_dfs_find_cycle(graph, &dso_map, graph->root_index, color, stack, &stack_len,
                                     out_cycle_nodes, max_cycle_nodes, out_cycle_len)) {
            return true;
        }
    }

    for (size_t i = 0; i < graph->dso_count; i++) {
        if (color[i] == KIRA_LDSO_COLOR_WHITE) {
            if (kira_ldso_dfs_find_cycle(graph, &dso_map, (int)i, color, stack, &stack_len,
                                         out_cycle_nodes, max_cycle_nodes, out_cycle_len)) {
                return true;
            }
        }
    }

    return false;
}

/*
 * Breadth-first traversal from start_idx appending unvisited DSOs to out_order.
 *
 * Contract:
 *   requires:   graph and dso_map valid; 0 <= start_idx < graph->dso_count <= KIRA_LDSO_MAX_DSOS;
 *               visited and out_order have capacity >= graph->dso_count; out_count writable.
 *   ensures:    Marks all reachable DSOs in visited and appends them to out_order.
 *   terminates: Always terminates in O(V + E) time (V <= KIRA_LDSO_MAX_DSOS).
 *   effects:    Mutates visited, out_order, and *out_count.
 */
static void kira_ldso_bfs_from(const kira_ldso_graph_t *graph,
                               const kira_ldso_dso_map_t *dso_map,
                               int start_idx,
                               bool *visited,
                               int *out_order,
                               size_t *out_count) {
    int queue[KIRA_LDSO_MAX_DSOS];
    size_t head = 0;
    size_t tail = 0;

    visited[start_idx] = true;
    queue[tail++] = start_idx;

    while (head < tail) {
        int u = queue[head++];
        out_order[(*out_count)++] = u;

        const kira_ldso_dso_t *dso = &graph->dsos[u];
        size_t needed_count = dso->needed_count;
        if (needed_count > KIRA_LDSO_MAX_NEEDED) {
            needed_count = KIRA_LDSO_MAX_NEEDED;
        }
        for (size_t k = 0; k < needed_count; k++) {
            int v = kira_ldso_dso_map_find(graph, dso_map, dso->needed[k]);
            if (v >= 0 && !visited[v]) {
                visited[v] = true;
                queue[tail++] = v;
            }
        }
    }
}

/*
 * Compute breadth-first ELF symbol lookup order starting from root DSO.
 *
 * Contract:
 *   requires:   graph readable; out_order[0..max_out-1] and out_count writable.
 *   ensures:    Writes dso_count indices in BFS order into out_order on KIRA_LDSO_OK.
 *   terminates: Always terminates in O(V * (V + E)) time.
 *   effects:    Mutates out_order and *out_count.
 */
int kira_ldso_graph_compute_bfs_order(const kira_ldso_graph_t *graph,
                                      int *out_order,
                                      size_t max_out,
                                      size_t *out_count) {
    if (!graph || !out_order || !out_count || graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (graph->dso_count > max_out) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }

    *out_count = 0;
    if (graph->dso_count == 0) {
        return KIRA_LDSO_OK;
    }

    kira_ldso_dso_map_t dso_map;
    kira_ldso_dso_map_build(graph, &dso_map);

    bool visited[KIRA_LDSO_MAX_DSOS];
    memset(visited, 0, sizeof(visited));

    int start = (graph->root_index >= 0 && (size_t)graph->root_index < graph->dso_count)
                ? graph->root_index
                : 0;
    kira_ldso_bfs_from(graph, &dso_map, start, visited, out_order, out_count);

    for (size_t i = 0; i < graph->dso_count; i++) {
        if (!visited[i]) {
            kira_ldso_bfs_from(graph, &dso_map, (int)i, visited, out_order, out_count);
        }
    }

    return KIRA_LDSO_OK;
}

/*
 * Recursive post-order DFS producing topological DT_INIT_ARRAY order from u.
 *
 * Contract:
 *   requires:   graph and dso_map valid; 0 <= u < graph->dso_count <= KIRA_LDSO_MAX_DSOS;
 *               color, out_order, and out_count valid for graph->dso_count entries.
 *   ensures:    Returns ERR_MISSING_DEP or ERR_CYCLE on invalid DAG; otherwise appends
 *               u after all its dependencies.
 *   terminates: Always terminates (each node enters GRAY at most once, depth <= V).
 *   effects:    Mutates color, out_order, and *out_count.
 */
static int kira_ldso_dfs_postorder(const kira_ldso_graph_t *graph,
                                   const kira_ldso_dso_map_t *dso_map,
                                   int u,
                                   uint8_t *color,
                                   int *out_order,
                                   size_t *out_count) {
    color[u] = KIRA_LDSO_COLOR_GRAY;

    const kira_ldso_dso_t *dso = &graph->dsos[u];
    size_t needed_count = dso->needed_count;
    if (needed_count > KIRA_LDSO_MAX_NEEDED) {
        needed_count = KIRA_LDSO_MAX_NEEDED;
    }
    for (size_t k = 0; k < needed_count; k++) {
        int v = kira_ldso_dso_map_find(graph, dso_map, dso->needed[k]);
        if (v < 0) {
            return KIRA_LDSO_ERR_MISSING_DEP;
        }
        if (color[v] == KIRA_LDSO_COLOR_GRAY) {
            return KIRA_LDSO_ERR_CYCLE;
        }
        if (color[v] == KIRA_LDSO_COLOR_WHITE) {
            int rc = kira_ldso_dfs_postorder(graph, dso_map, v, color, out_order, out_count);
            if (rc != KIRA_LDSO_OK) {
                return rc;
            }
        }
    }

    color[u] = KIRA_LDSO_COLOR_BLACK;
    out_order[(*out_count)++] = u;
    return KIRA_LDSO_OK;
}

/*
 * Compute topological post-order initialization sequence (dependencies before dependents).
 *
 * Contract:
 *   requires:   graph readable; out_order[0..max_out-1] and out_count writable.
 *   ensures:    Returns KIRA_LDSO_ERR_CYCLE or KIRA_LDSO_ERR_MISSING_DEP on invalid DAG;
 *               otherwise populates out_order in init order.
 *   terminates: Always terminates in O(V * (V + E)) time.
 *   effects:    Mutates out_order and *out_count.
 */
int kira_ldso_graph_compute_init_order(const kira_ldso_graph_t *graph,
                                       int *out_order,
                                       size_t max_out,
                                       size_t *out_count) {
    if (!graph || !out_order || !out_count || graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (graph->dso_count > max_out) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }

    *out_count = 0;
    if (graph->dso_count == 0) {
        return KIRA_LDSO_OK;
    }

    kira_ldso_dso_map_t dso_map;
    kira_ldso_dso_map_build(graph, &dso_map);

    uint8_t color[KIRA_LDSO_MAX_DSOS];
    memset(color, 0, sizeof(color));

    int root = (graph->root_index >= 0 && (size_t)graph->root_index < graph->dso_count)
               ? graph->root_index
               : 0;

    /* Visit non-root components first if disconnected, then root last so root finishes last */
    int rc = kira_ldso_dfs_postorder(graph, &dso_map, root, color, out_order, out_count);
    if (rc != KIRA_LDSO_OK) {
        *out_count = 0;
        return rc;
    }

    for (size_t i = 0; i < graph->dso_count; i++) {
        if (color[i] == KIRA_LDSO_COLOR_WHITE) {
            rc = kira_ldso_dfs_postorder(graph, &dso_map, (int)i, color, out_order, out_count);
            if (rc != KIRA_LDSO_OK) {
                *out_count = 0;
                return rc;
            }
        }
    }

    return KIRA_LDSO_OK;
}

/*
 * Compute finalization sequence (exact reverse of initialization order).
 *
 * Contract:
 *   requires:   graph readable; out_order[0..max_out-1] and out_count writable.
 *   ensures:    Returns KIRA_LDSO_OK with out_order reversed from init order.
 *   terminates: Always terminates in O(V * (V + E)) time.
 *   effects:    Mutates out_order and *out_count.
 */
int kira_ldso_graph_compute_fini_order(const kira_ldso_graph_t *graph,
                                       int *out_order,
                                       size_t max_out,
                                       size_t *out_count) {
    int rc = kira_ldso_graph_compute_init_order(graph, out_order, max_out, out_count);
    if (rc != KIRA_LDSO_OK) {
        return rc;
    }

    size_t n = *out_count;
    for (size_t i = 0; i < n / 2U; i++) {
        int tmp = out_order[i];
        out_order[i] = out_order[n - 1U - i];
        out_order[n - 1U - i] = tmp;
    }
    return KIRA_LDSO_OK;
}

/*
 * Populate a kira_ldso_sym_result_t from a matched DSO symbol entry.
 *
 * Contract:
 *   requires:   dso, sym, and out_res are non-NULL and valid.
 *   ensures:    Zeroes and populates *out_res with resolved_addr = base_addr + sym->value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates only *out_res.
 */
static void kira_ldso_fill_sym_result(const kira_ldso_dso_t *dso,
                                      const kira_ldso_symbol_t *sym,
                                      int dso_idx,
                                      size_t bfs_rank,
                                      kira_ldso_sym_result_t *out_res) {
    memset(out_res, 0, sizeof(*out_res));
    out_res->dso_index = dso_idx;
    out_res->bfs_rank = bfs_rank;
    (void)kira_ldso_copy_str(out_res->soname, sizeof(out_res->soname), dso->soname);
    (void)kira_ldso_copy_str(out_res->symbol_name, sizeof(out_res->symbol_name), sym->name);
    out_res->sym_value = sym->value;
    out_res->resolved_addr = (dso->base_addr <= UINT64_MAX - sym->value)
                                 ? (dso->base_addr + sym->value)
                                 : 0ULL;
    out_res->size = sym->size;
    out_res->bind = sym->bind;
}

/*
 * Search BFS ranks [start_rank..bfs_count-1] for sym_name (strong beats weak).
 *
 * Contract:
 *   requires:   graph, bfs_order[0..bfs_count-1], sym_name, and out_res are valid.
 *   ensures:    Populates *out_res with first strong match or first weak match if no
 *               strong match exists; otherwise returns KIRA_LDSO_ERR_NOT_FOUND.
 *   terminates: Always terminates in O(bfs_count * KIRA_LDSO_MAX_SYMBOLS) time.
 *   effects:    Mutates only *out_res on KIRA_LDSO_OK.
 */
static int kira_ldso_resolve_symbol_from_rank(const kira_ldso_graph_t *graph,
                                              const int *bfs_order,
                                              size_t bfs_count,
                                              size_t start_rank,
                                              const char *sym_name,
                                              kira_ldso_sym_result_t *out_res) {
    size_t sym_len = strlen(sym_name);
    if (sym_len >= KIRA_LDSO_MAX_NAME_LEN) {
        return KIRA_LDSO_ERR_NOT_FOUND;
    }
    char first_ch = sym_name[0];

    bool found_weak = false;
    kira_ldso_sym_result_t weak_candidate;

    for (size_t rank = start_rank; rank < bfs_count; rank++) {
        int idx = bfs_order[rank];
        if (idx < 0 || (size_t)idx >= graph->dso_count || (size_t)idx >= KIRA_LDSO_MAX_DSOS) {
            continue;
        }
        const kira_ldso_dso_t *dso = &graph->dsos[idx];
        size_t symbol_count = dso->symbol_count;
        if (symbol_count > KIRA_LDSO_MAX_SYMBOLS) {
            symbol_count = KIRA_LDSO_MAX_SYMBOLS;
        }

        for (size_t s = 0; s < symbol_count; s++) {
            const kira_ldso_symbol_t *sym = &dso->symbols[s];
            if (!sym->is_defined ||
                sym->bind == KIRA_LDSO_BIND_LOCAL ||
                sym->name[0] != first_ch ||
                memcmp(sym->name, sym_name, sym_len + 1U) != 0) {
                continue;
            }

            if (sym->bind == KIRA_LDSO_BIND_STRONG) {
                kira_ldso_fill_sym_result(dso, sym, idx, rank, out_res);
                return KIRA_LDSO_OK;
            }
            if (sym->bind == KIRA_LDSO_BIND_WEAK && !found_weak) {
                kira_ldso_fill_sym_result(dso, sym, idx, rank, &weak_candidate);
                found_weak = true;
            }
        }
    }

    if (found_weak) {
        *out_res = weak_candidate;
        return KIRA_LDSO_OK;
    }
    return KIRA_LDSO_ERR_NOT_FOUND;
}

/*
 * Resolve a symbol across the DSO graph in BFS load order (strong beats weak).
 *
 * Contract:
 *   requires:   graph readable; sym_name NUL-terminated; out_res writable.
 *   ensures:    Returns KIRA_LDSO_OK with *out_res populated on first strong match or
 *               first weak match if no strong match exists; else KIRA_LDSO_ERR_NOT_FOUND.
 *   terminates: Always terminates in O(V * S) time.
 *   effects:    Mutates only *out_res.
 */
int kira_ldso_resolve_symbol(const kira_ldso_graph_t *graph,
                             const char *sym_name,
                             kira_ldso_sym_result_t *out_res) {
    if (!graph || !sym_name || sym_name[0] == '\0' || !out_res ||
        graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return KIRA_LDSO_ERR_ARGS;
    }

    size_t sym_len = strlen(sym_name);
    if (sym_len >= KIRA_LDSO_MAX_NAME_LEN) {
        return KIRA_LDSO_ERR_NOT_FOUND;
    }

    /* Fast path: check BFS rank 0 (root DSO) for a strong match without running BFS */
    if (graph->dso_count > 0) {
        int start = (graph->root_index >= 0 && (size_t)graph->root_index < graph->dso_count)
                    ? graph->root_index
                    : 0;
        const kira_ldso_dso_t *root_dso = &graph->dsos[start];
        size_t symbol_count = root_dso->symbol_count;
        if (symbol_count > KIRA_LDSO_MAX_SYMBOLS) {
            symbol_count = KIRA_LDSO_MAX_SYMBOLS;
        }
        char first_ch = sym_name[0];
        for (size_t s = 0; s < symbol_count; s++) {
            const kira_ldso_symbol_t *sym = &root_dso->symbols[s];
            if (sym->is_defined &&
                sym->bind == KIRA_LDSO_BIND_STRONG &&
                sym->name[0] == first_ch &&
                memcmp(sym->name, sym_name, sym_len + 1U) == 0) {
                kira_ldso_fill_sym_result(root_dso, sym, start, 0U, out_res);
                return KIRA_LDSO_OK;
            }
        }
    }

    int bfs_order[KIRA_LDSO_MAX_DSOS];
    size_t bfs_count = 0;
    int rc = kira_ldso_graph_compute_bfs_order(graph, bfs_order,
                                               KIRA_LDSO_MAX_DSOS, &bfs_count);
    if (rc != KIRA_LDSO_OK) {
        return rc;
    }

    return kira_ldso_resolve_symbol_from_rank(graph, bfs_order, bfs_count,
                                              0U, sym_name, out_res);
}

/*
 * Resolve a symbol using RTLD_NEXT semantics starting after caller_dso_idx in BFS order.
 *
 * Contract:
 *   requires:   graph readable; sym_name NUL-terminated; out_res writable.
 *   ensures:    Validates caller_dso_idx and searches BFS ranks > caller_rank.
 *   terminates: Always terminates in O(V * S) time.
 *   effects:    Mutates only *out_res.
 */
int kira_ldso_resolve_symbol_next(const kira_ldso_graph_t *graph,
                                  int caller_dso_idx,
                                  const char *sym_name,
                                  kira_ldso_sym_result_t *out_res) {
    if (!graph || !sym_name || sym_name[0] == '\0' || !out_res ||
        graph->dso_count > KIRA_LDSO_MAX_DSOS) {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (caller_dso_idx < 0 || (size_t)caller_dso_idx >= graph->dso_count) {
        return KIRA_LDSO_ERR_BAD_INDEX;
    }

    int bfs_order[KIRA_LDSO_MAX_DSOS];
    size_t bfs_count = 0;
    int rc = kira_ldso_graph_compute_bfs_order(graph, bfs_order,
                                               KIRA_LDSO_MAX_DSOS, &bfs_count);
    if (rc != KIRA_LDSO_OK) {
        return rc;
    }

    size_t caller_rank = bfs_count;
    for (size_t i = 0; i < bfs_count; i++) {
        if (bfs_order[i] == caller_dso_idx) {
            caller_rank = i;
            break;
        }
    }
    if (caller_rank + 1U >= bfs_count) {
        return KIRA_LDSO_ERR_NOT_FOUND;
    }

    return kira_ldso_resolve_symbol_from_rank(graph, bfs_order, bfs_count,
                                              caller_rank + 1U, sym_name, out_res);
}

/*
 * Read a 32-bit unsigned little-endian integer (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..3] is readable.
 *   ensures:    Returns decoded little-endian uint32_t without aliasing UB.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint32_t kira_ldso_relr_rd32_le(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Read a 64-bit unsigned little-endian integer (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..7] is readable.
 *   ensures:    Returns decoded little-endian uint64_t without aliasing UB.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint64_t kira_ldso_relr_rd64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/*
 * Write a 32-bit unsigned little-endian integer (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..3] is writable.
 *   ensures:    Encodes v in little-endian order at p[0..3].
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates only p[0..3].
 */
static inline void kira_ldso_relr_wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Write a 64-bit unsigned little-endian integer (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..7] is writable.
 *   ensures:    Encodes v in little-endian order at p[0..7].
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates only p[0..7].
 */
static inline void kira_ldso_relr_wr64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

/*
 * Overflow-safe bounds check for a relocation slot [offset, offset + width).
 *
 * Contract:
 *   requires:   Any uint64_t offset, size_t width, and uint64_t image_size.
 *   ensures:    Returns true iff offset <= image_size and width <= image_size - offset.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static inline bool kira_ldso_relr_in_bounds(uint64_t offset,
                                            size_t width,
                                            uint64_t image_size) {
    if (offset > image_size) {
        return false;
    }
    if ((uint64_t)width > (image_size - offset)) {
        return false;
    }
    return true;
}

/*
 * Validate DT_RELR / DT_RELRSZ / DT_RELRENT dynamic table metadata.
 *
 * Contract:
 *   requires:   Any uint64_t values for dt_relr, dt_relrsz, dt_relrent.
 *   ensures:    Returns KIRA_LDSO_OK iff dt_relrsz == 0, or dt_relr != 0 with
 *               dt_relrent in {4, 8} and dt_relrsz % dt_relrent == 0; else ERR_ARGS.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
int kira_ldso_validate_relr_dynamic(uint64_t dt_relr,
                                    uint64_t dt_relrsz,
                                    uint64_t dt_relrent) {
    if (dt_relrsz == 0ULL) {
        if (dt_relr != 0ULL && dt_relrent != 0ULL &&
            dt_relrent != 4ULL && dt_relrent != 8ULL) {
            return KIRA_LDSO_ERR_ARGS;
        }
        return KIRA_LDSO_OK;
    }
    if (dt_relr == 0ULL) {
        return KIRA_LDSO_ERR_ARGS;
    }
    if (dt_relrent != 4ULL && dt_relrent != 8ULL) {
        return KIRA_LDSO_ERR_ARGS;
    }
    if ((dt_relrsz % dt_relrent) != 0ULL) {
        return KIRA_LDSO_ERR_ARGS;
    }
    return KIRA_LDSO_OK;
}

/*
 * Decode an ELF DT_RELR bitmap-packed relative relocation table.
 *
 * Contract:
 *   requires:   relrsz == 0 || (relr_table readable for relrsz bytes and relrent in {4, 8});
 *               out_count == NULL || writable.
 *   ensures:    Decodes even base entries and odd 31/63-bit bitmap entries in order,
 *               rejecting orphan bitmaps, 64-bit cursor wraparound, and out-of-bounds
 *               offsets when image_size > 0; sets *out_count when non-NULL.
 *   terminates: Always terminates in O((relrsz / relrent) * 64) time.
 *   effects:    Invokes emit() callback and mutates optional *out_count.
 */
int kira_ldso_decode_relr(const void *relr_table,
                          size_t relrsz,
                          size_t relrent,
                          uint64_t image_size,
                          kira_ldso_relr_emit_fn emit,
                          void *emit_ctx,
                          size_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0U;
    }
    if (relrsz == 0U) {
        if (relrent != 0U && relrent != 4U && relrent != 8U) {
            return KIRA_LDSO_ERR_ARGS;
        }
        return KIRA_LDSO_OK;
    }
    if (relr_table == NULL || (relrent != 4U && relrent != 8U) || (relrsz % relrent) != 0U) {
        return KIRA_LDSO_ERR_ARGS;
    }

    const uint8_t *bytes = (const uint8_t *)relr_table;
    size_t entry_count = relrsz / relrent;
    size_t bitmap_bits = (relrent * 8U) - 1U;
    uint64_t stride = (uint64_t)bitmap_bits * (uint64_t)relrent;

    bool has_where = false;
    bool where_overflow = false;
    uint64_t where = 0ULL;
    size_t total = 0U;

    for (size_t idx = 0U; idx < entry_count; idx++) {
        uint64_t entry = (relrent == 8U)
                         ? kira_ldso_relr_rd64_le(bytes + (idx * 8U))
                         : (uint64_t)kira_ldso_relr_rd32_le(bytes + (idx * 4U));

        if ((entry & 1ULL) == 0ULL) {
            if (image_size > 0ULL && !kira_ldso_relr_in_bounds(entry, relrent, image_size)) {
                return KIRA_LDSO_ERR_OVERFLOW;
            }
            if (emit != NULL) {
                int rc = emit(entry, emit_ctx);
                if (rc != KIRA_LDSO_OK) {
                    return rc;
                }
            }
            if (total == SIZE_MAX) {
                return KIRA_LDSO_ERR_OVERFLOW;
            }
            total++;

            if (entry > (UINT64_MAX - (uint64_t)relrent)) {
                has_where = true;
                where_overflow = true;
            } else {
                where = entry + (uint64_t)relrent;
                has_where = true;
                where_overflow = false;
            }
        } else {
            if (!has_where) {
                return KIRA_LDSO_ERR_ARGS;
            }
            if (where_overflow) {
                return KIRA_LDSO_ERR_OVERFLOW;
            }

            uint64_t bitmap = entry >> 1U;
            for (size_t bit = 0U; bit < bitmap_bits && bitmap != 0ULL; bit++) {
                if ((bitmap & 1ULL) != 0ULL) {
                    uint64_t delta = (uint64_t)bit * (uint64_t)relrent;
                    if (where > (UINT64_MAX - delta)) {
                        return KIRA_LDSO_ERR_OVERFLOW;
                    }
                    uint64_t reloc_off = where + delta;
                    if (image_size > 0ULL &&
                        !kira_ldso_relr_in_bounds(reloc_off, relrent, image_size)) {
                        return KIRA_LDSO_ERR_OVERFLOW;
                    }
                    if (emit != NULL) {
                        int rc = emit(reloc_off, emit_ctx);
                        if (rc != KIRA_LDSO_OK) {
                            return rc;
                        }
                    }
                    if (total == SIZE_MAX) {
                        return KIRA_LDSO_ERR_OVERFLOW;
                    }
                    total++;
                }
                bitmap >>= 1U;
            }

            if (where > (UINT64_MAX - stride)) {
                where_overflow = true;
            } else {
                where += stride;
            }
        }
    }

    if (out_count != NULL) {
        *out_count = total;
    }
    return KIRA_LDSO_OK;
}

typedef struct {
    uint64_t *out_offsets;
    size_t    max_out;
    size_t    count;
} kira_ldso_relr_buf_ctx_t;

/*
 * Internal callback storing a decoded DT_RELR offset into a caller array.
 *
 * Contract:
 *   requires:   ctx points to valid kira_ldso_relr_buf_ctx_t.
 *   ensures:    Appends reloc_offset if count < max_out; else returns ERR_OVERFLOW.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates ctx->out_offsets[ctx->count] and ctx->count.
 */
static int kira_ldso_relr_buf_cb(uint64_t reloc_offset, void *ctx) {
    kira_ldso_relr_buf_ctx_t *bctx = (kira_ldso_relr_buf_ctx_t *)ctx;
    if (bctx->count >= bctx->max_out) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }
    bctx->out_offsets[bctx->count++] = reloc_offset;
    return KIRA_LDSO_OK;
}

/*
 * Decode an ELF DT_RELR table into a caller-supplied uint64_t offset array.
 *
 * Contract:
 *   requires:   out_count writable; out_offsets writable for max_out when max_out > 0.
 *   ensures:    Populates out_offsets[0..*out_count-1] on KIRA_LDSO_OK; returns
 *               KIRA_LDSO_ERR_OVERFLOW if decoded count exceeds max_out.
 *   terminates: Always terminates in O((relrsz / relrent) * 64) time.
 *   effects:    Mutates out_offsets and *out_count.
 */
int kira_ldso_decode_relr_offsets(const void *relr_table,
                                  size_t relrsz,
                                  size_t relrent,
                                  uint64_t image_size,
                                  uint64_t *out_offsets,
                                  size_t max_out,
                                  size_t *out_count) {
    if (out_count == NULL || (max_out > 0U && out_offsets == NULL)) {
        return KIRA_LDSO_ERR_ARGS;
    }
    *out_count = 0U;

    kira_ldso_relr_buf_ctx_t bctx = {
        .out_offsets = out_offsets,
        .max_out = max_out,
        .count = 0U
    };
    return kira_ldso_decode_relr(relr_table, relrsz, relrent, image_size,
                                 kira_ldso_relr_buf_cb, &bctx, out_count);
}

typedef struct {
    uint8_t *image_buf;
    size_t   image_size;
    size_t   relrent;
    uint64_t load_bias;
} kira_ldso_relr_apply_ctx_t;

/*
 * Internal callback applying load_bias to a single DT_RELR slot in image_buf.
 *
 * Contract:
 *   requires:   ctx valid; reloc_offset + ctx->relrent <= ctx->image_size.
 *   ensures:    Adds load_bias (mod 2^32 or 2^64) to the slot at reloc_offset.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates ctx->image_buf[reloc_offset..reloc_offset+relrent-1].
 */
static int kira_ldso_relr_apply_cb(uint64_t reloc_offset, void *ctx) {
    kira_ldso_relr_apply_ctx_t *actx = (kira_ldso_relr_apply_ctx_t *)ctx;
    if (!kira_ldso_relr_in_bounds(reloc_offset, actx->relrent, (uint64_t)actx->image_size)) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }
    uint8_t *slot = actx->image_buf + (size_t)reloc_offset;
    if (actx->relrent == 8U) {
        uint64_t val = kira_ldso_relr_rd64_le(slot);
        val += actx->load_bias;
        kira_ldso_relr_wr64_le(slot, val);
    } else {
        uint32_t val = kira_ldso_relr_rd32_le(slot);
        val += (uint32_t)actx->load_bias;
        kira_ldso_relr_wr32_le(slot, val);
    }
    return KIRA_LDSO_OK;
}

/*
 * Apply DT_RELR relative relocations to a writable ELF image buffer.
 *
 * Contract:
 *   requires:   image_buf writable for image_size > 0; relr_table readable for relrsz;
 *               out_applied == NULL || writable.
 *   ensures:    Validates all DT_RELR entries and adds load_bias to every relocated
 *               slot within [0, image_size); sets *out_applied when non-NULL.
 *   terminates: Always terminates in O((relrsz / relrent) * 64) time.
 *   effects:    Mutates image_buf and optional *out_applied.
 */
int kira_ldso_apply_relr(uint8_t *image_buf,
                         size_t image_size,
                         uint64_t load_bias,
                         const void *relr_table,
                         size_t relrsz,
                         size_t relrent,
                         size_t *out_applied) {
    if (out_applied != NULL) {
        *out_applied = 0U;
    }
    if (image_buf == NULL || image_size == 0U) {
        return KIRA_LDSO_ERR_ARGS;
    }

    int val_rc = kira_ldso_decode_relr(relr_table, relrsz, relrent,
                                       (uint64_t)image_size, NULL, NULL, NULL);
    if (val_rc != KIRA_LDSO_OK) {
        return val_rc;
    }

    if (relrsz > 0U && image_size >= KIRA_HUGEPAGE_SIZE) {
        (void)kira_huge_advise_region(image_buf, image_size);
    }

    kira_ldso_relr_apply_ctx_t actx = {
        .image_buf = image_buf,
        .image_size = image_size,
        .relrent = relrent,
        .load_bias = load_bias
    };
    return kira_ldso_decode_relr(relr_table, relrsz, relrent, (uint64_t)image_size,
                                 kira_ldso_relr_apply_cb, &actx, out_applied);
}

/*
 * Allocate a 2 MiB HugePage-backed dynamic-linker arena via kira_hugepage.h.
 *
 * Contract:
 *   requires:   out_arena != NULL is writable; min_bytes > 0.
 *   ensures:    On KIRA_LDSO_OK, *out_arena holds a valid allocation of at least
 *               max(min_bytes, KIRA_HUGEPAGE_SIZE) bytes (2 MiB MADV_HUGEPAGE
 *               tier when POSIX mmap succeeds, no 4 MiB cap) and satisfies
 *               kira_huge_truss_buf_valid(out_arena, min_bytes).
 *               On error, *out_arena is zeroed and no memory is leaked.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Allocates memory via kira_huge_alloc_tier and mutates *out_arena.
 */
int kira_ldso_huge_arena_alloc(size_t min_bytes,
                               bool zero_init,
                               kira_huge_buf_t *out_arena) {
    if (out_arena == NULL) {
        return KIRA_LDSO_ERR_ARGS;
    }
    out_arena->ptr = NULL;
    out_arena->mapped_len = 0U;
    out_arena->hugepage_hint = false;
    if (min_bytes == 0U) {
        return KIRA_LDSO_ERR_ARGS;
    }

    size_t req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, zero_init, out_arena)) {
        return KIRA_LDSO_ERR_OVERFLOW;
    }
    if (!kira_huge_truss_buf_valid(out_arena, min_bytes)) {
        kira_huge_free(out_arena);
        return KIRA_LDSO_ERR_OVERFLOW;
    }
    return KIRA_LDSO_OK;
}

/*
 * Release a 2 MiB HugePage-backed dynamic-linker arena.
 *
 * Contract:
 *   requires:   arena == NULL or points to a kira_huge_buf_t from kira_ldso_huge_arena_alloc.
 *   ensures:    Frees backing memory (munmap or free) and zeroes *arena when non-NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Releases memory and mutates *arena.
 */
void kira_ldso_huge_arena_free(kira_huge_buf_t *arena) {
    kira_huge_free(arena);
}

/*
 * Allocate a 2 MiB HugePage-backed ELF image arena and apply DT_RELR relocations.
 *
 * Contract:
 *   requires:   out_arena != NULL is writable; image_size > 0; relr_table readable
 *               for relrsz bytes when relrsz > 0; out_applied == NULL || writable.
 *   ensures:    On KIRA_LDSO_OK, *out_arena holds a zero-initialized 2 MiB-tiered
 *               arena with all DT_RELR slots relocated by load_bias and *out_applied
 *               set to the applied relocation count. On error, *out_arena is freed/zeroed.
 *   terminates: Always terminates in O((relrsz / relrent) * 64) time.
 *   effects:    Allocates a 2 MiB HugePage arena, applies DT_RELR, and mutates *out_arena.
 */
int kira_ldso_apply_relr_huge_arena(const void *relr_table,
                                    size_t relrsz,
                                    size_t relrent,
                                    size_t image_size,
                                    uint64_t load_bias,
                                    kira_huge_buf_t *out_arena,
                                    size_t *out_applied) {
    if (out_applied != NULL) {
        *out_applied = 0U;
    }
    if (out_arena == NULL || image_size == 0U) {
        return KIRA_LDSO_ERR_ARGS;
    }

    int alloc_rc = kira_ldso_huge_arena_alloc(image_size, true, out_arena);
    if (alloc_rc != KIRA_LDSO_OK) {
        return alloc_rc;
    }

    int rc = kira_ldso_apply_relr((uint8_t *)out_arena->ptr,
                                  image_size,
                                  load_bias,
                                  relr_table,
                                  relrsz,
                                  relrent,
                                  out_applied);
    if (rc != KIRA_LDSO_OK) {
        kira_ldso_huge_arena_free(out_arena);
        return rc;
    }
    if (out_arena->mapped_len >= KIRA_HUGEPAGE_SIZE) {
        (void)kira_huge_advise_collapse(out_arena->ptr, out_arena->mapped_len);
    }
    return KIRA_LDSO_OK;
}

/*
 * Map a KIRA_LDSO_* status code to a static human-readable string.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL NUL-terminated static string literal.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
const char *kira_ldso_strerror(int err) {
    switch (err) {
    case KIRA_LDSO_OK:              return "ok";
    case KIRA_LDSO_ERR_ARGS:        return "invalid arguments";
    case KIRA_LDSO_ERR_OVERFLOW:    return "buffer overflow";
    case KIRA_LDSO_ERR_NOT_FOUND:   return "not found";
    case KIRA_LDSO_ERR_TOO_MANY:    return "capacity exceeded";
    case KIRA_LDSO_ERR_DUP_DSO:     return "duplicate soname";
    case KIRA_LDSO_ERR_CYCLE:       return "circular dependency detected";
    case KIRA_LDSO_ERR_MISSING_DEP: return "missing DT_NEEDED dependency";
    case KIRA_LDSO_ERR_BAD_INDEX:   return "invalid DSO index";
    default:                        return "unknown error";
    }
}
