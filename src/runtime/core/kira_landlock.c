#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_landlock.h"
#include "kira_hugepage.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <limits.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef PATH_MAX
#define KIRA_LL_PATH_MAX 4096U
#else
#define KIRA_LL_PATH_MAX PATH_MAX
#endif
#endif

/* --------------------------------------------------------------------------
 * Internal portable C11 helpers (zero heap, zero non-C11 extensions)
 * -------------------------------------------------------------------------- */

static bool kira_ll_ieq_n(const char *a, size_t a_len, const char *b) {
    size_t b_len = strlen(b);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0; i < a_len; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (tolower(ca) != tolower(cb)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_ll_is_ancestor
 *   requires:   rule_path and target_path are non-NULL if rule_len/target_len > 0.
 *   ensures:    returns true iff rule_path is a normalized directory ancestor of
 *               (or identical to) target_path with zero embedded NUL bytes.
 *   terminates: O(min(rule_len, target_len)) bounded memory scan.
 *   effects:    none (pure).
 */
static bool kira_ll_is_ancestor(const char *rule_path, size_t rule_len,
                                const char *target_path, size_t target_len) {
    if (rule_path == NULL || target_path == NULL || rule_len == 0U || target_len == 0U) {
        return false;
    }
    if (rule_path[0] != '/' || target_path[0] != '/') {
        return false;
    }
    if (memchr(rule_path, '\0', rule_len) != NULL ||
        memchr(target_path, '\0', target_len) != NULL) {
        return false;
    }
    if (rule_len == 1U && rule_path[0] == '/') {
        return true;
    }
    if (target_len < rule_len) {
        return false;
    }
    if (memcmp(target_path, rule_path, rule_len) != 0) {
        return false;
    }
    return (target_len == rule_len) || (target_path[rule_len] == '/');
}

/*
 * Contract: kira_ll_is_symlink_path
 *   requires:   norm_path is a NUL-terminated normalized absolute path.
 *   ensures:    returns true iff norm_path exists on the host filesystem and
 *               lstat(2) reports S_ISLNK; returns false on ENOENT or non-Linux.
 *   terminates: single lstat(2) syscall.
 *   effects:    read-only filesystem metadata lookup on Linux.
 */
static bool kira_ll_is_symlink_path(const char *norm_path) {
    if (norm_path == NULL || norm_path[0] != '/') {
        return false;
    }
#ifdef __linux__
    struct stat st;
    if (lstat(norm_path, &st) == 0 && S_ISLNK(st.st_mode)) {
        return true;
    }
#endif
    return false;
}

/*
 * Contract: kira_ll_ruleset_is_well_formed
 *   requires:   rs may be NULL or point to a kira_ll_ruleset_t.
 *   ensures:    returns true iff rs != NULL, rs->valid is true, abi_version is
 *               within [KIRA_LL_ABI_MIN, KIRA_LL_ABI_MAX], rule counts are
 *               within static bounds, and handled/scoped masks fit the ABI.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static bool kira_ll_ruleset_is_well_formed_header(const kira_ll_ruleset_t *rs) {
    if (rs == NULL || !rs->valid) {
        return false;
    }
    if (rs->abi_version < KIRA_LL_ABI_MIN || rs->abi_version > KIRA_LL_ABI_MAX) {
        return false;
    }
    if ((rs->handled_fs & ~kira_ll_abi_fs_mask(rs->abi_version)) != 0ULL) {
        return false;
    }
    if ((rs->handled_net & ~kira_ll_abi_net_mask(rs->abi_version)) != 0ULL) {
        return false;
    }
    if ((rs->scoped & ~kira_ll_abi_scope_mask(rs->abi_version)) != 0ULL) {
        return false;
    }
    return true;
}

static bool kira_ll_ruleset_is_well_formed(const kira_ll_ruleset_t *rs) {
    if (!kira_ll_ruleset_is_well_formed_header(rs)) {
        return false;
    }
    if (rs->path_rule_count > KIRA_LL_MAX_PATH_RULES ||
        rs->net_rule_count > KIRA_LL_MAX_NET_RULES) {
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------
 * ABI Bitmasks (Linux Landlock ABI v1..v6)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_abi_fs_mask
 *   requires:   true.
 *   ensures:    returns supported Landlock filesystem access bitmask for abi_version, or 0 if unsupported.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
uint64_t kira_ll_abi_fs_mask(uint32_t abi_version) {
    switch (abi_version) {
        case KIRA_LL_ABI_V1:
            return KIRA_LL_ABI_V1_FS_MASK;
        case KIRA_LL_ABI_V2:
            return KIRA_LL_ABI_V2_FS_MASK;
        case KIRA_LL_ABI_V3:
            return KIRA_LL_ABI_V3_FS_MASK;
        case KIRA_LL_ABI_V4:
            return KIRA_LL_ABI_V4_FS_MASK;
        case KIRA_LL_ABI_V5:
            return KIRA_LL_ABI_V5_FS_MASK;
        case KIRA_LL_ABI_V6:
            return KIRA_LL_ABI_V6_FS_MASK;
        case KIRA_LL_ABI_V7:
            return KIRA_LL_ABI_V7_FS_MASK;
        case KIRA_LL_ABI_V8:
            return KIRA_LL_ABI_V8_FS_MASK;
        case KIRA_LL_ABI_V9:
            return KIRA_LL_ABI_V9_FS_MASK;
        default:
            return 0ULL;
    }
}

/*
 * Contract: kira_ll_abi_net_mask
 *   requires:   true.
 *   ensures:    returns supported Landlock network access bitmask for abi_version (0 for ABI < v4).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
uint64_t kira_ll_abi_net_mask(uint32_t abi_version) {
    switch (abi_version) {
        case KIRA_LL_ABI_V1:
        case KIRA_LL_ABI_V2:
        case KIRA_LL_ABI_V3:
            return 0ULL;
        case KIRA_LL_ABI_V4:
            return KIRA_LL_ABI_V4_NET_MASK;
        case KIRA_LL_ABI_V5:
            return KIRA_LL_ABI_V5_NET_MASK;
        case KIRA_LL_ABI_V6:
            return KIRA_LL_ABI_V6_NET_MASK;
        case KIRA_LL_ABI_V7:
            return KIRA_LL_ABI_V7_NET_MASK;
        case KIRA_LL_ABI_V8:
            return KIRA_LL_ABI_V8_NET_MASK;
        case KIRA_LL_ABI_V9:
            return KIRA_LL_ABI_V9_NET_MASK;
        default:
            return 0ULL;
    }
}

/*
 * Contract: kira_ll_abi_scope_mask
 *   requires:   true.
 *   ensures:    returns supported Landlock IPC scope bitmask for abi_version (0 for ABI < v6).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
uint64_t kira_ll_abi_scope_mask(uint32_t abi_version) {
    switch (abi_version) {
        case KIRA_LL_ABI_V1:
        case KIRA_LL_ABI_V2:
        case KIRA_LL_ABI_V3:
        case KIRA_LL_ABI_V4:
        case KIRA_LL_ABI_V5:
            return 0ULL;
        case KIRA_LL_ABI_V6:
            return KIRA_LL_ABI_V6_SCOPE_MASK;
        case KIRA_LL_ABI_V7:
            return KIRA_LL_ABI_V7_SCOPE_MASK;
        case KIRA_LL_ABI_V8:
            return KIRA_LL_ABI_V8_SCOPE_MASK;
        case KIRA_LL_ABI_V9:
            return KIRA_LL_ABI_V9_SCOPE_MASK;
        default:
            return 0ULL;
    }
}

/* --------------------------------------------------------------------------
 * Strict ABI Negotiation & Fail-Closed Enforcement (RFC-W13 & RFC-W20-T3-A)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_landlock_check_abi_strict
 *   requires:   abi is kernel Landlock ABI version (<=0 if unavailable);
 *               handled_net is requested TCP access mask.
 *   ensures:    returns KIRA_LL_ERR_UNSUPPORTED_ABI if abi < KIRA_LL_ABI_MIN or
 *               (require_landlock && handled_net != 0 && abi < KIRA_LL_ABI_V4);
 *               returns KIRA_LL_DEGRADED_NET if !require_landlock && handled_net != 0
 *               && abi < KIRA_LL_ABI_V4; otherwise KIRA_LL_OK.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
int kira_landlock_check_abi_strict(int abi, uint64_t handled_net, bool require_landlock) {
    if (abi < (int)KIRA_LL_ABI_MIN) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }

    if (handled_net != 0ULL && abi < (int)KIRA_LL_ABI_V4) {
        if (require_landlock) {
            return KIRA_LL_ERR_UNSUPPORTED_ABI;
        }
        return KIRA_LL_DEGRADED_NET;
    }

    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_check_ruleset_abi
 *   requires:   rs points to a ruleset (may be NULL).
 *   ensures:    returns KIRA_LL_ERR_ARGS if rs == NULL; otherwise validates rs
 *               and kernel_abi compatibility via kira_ll_prepare_enforcement.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
int kira_ll_check_ruleset_abi(const kira_ll_ruleset_t *rs,
                              int kernel_abi,
                              bool require_landlock) {
    if (rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    kira_ll_abi_plan_t plan;
    return kira_ll_prepare_enforcement(rs, kernel_abi, require_landlock, &plan);
}

/*
 * Contract: kira_ll_prepare_enforcement
 *   requires:   rs and out_plan are non-NULL pointers.
 *   ensures:    out_plan is zero-initialized on entry; if rs is malformed or
 *               kernel_abi < KIRA_LL_ABI_MIN or strict requirements fail,
 *               out_plan->status == KIRA_LL_ABI_STATUS_UNSUPPORTED and returns
 *               KIRA_LL_ERR_UNSUPPORTED_ABI; otherwise populates clamped
 *               effective masks and returns KIRA_LL_OK or KIRA_LL_DEGRADED_NET.
 *   terminates: constant time.
 *   effects:    writes *out_plan only.
 */
int kira_ll_prepare_enforcement(const kira_ll_ruleset_t *rs,
                                int kernel_abi,
                                bool require_landlock,
                                kira_ll_abi_plan_t *out_plan) {
    if (rs == NULL || out_plan == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(out_plan, 0, sizeof(*out_plan));

    if (!kira_ll_ruleset_is_well_formed(rs) || kernel_abi < (int)KIRA_LL_ABI_MIN) {
        out_plan->status = KIRA_LL_ABI_STATUS_UNSUPPORTED;
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }

    bool net_unsupported =
        (rs->handled_net != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V4);
    bool ioctl_unsupported =
        ((rs->handled_fs & KIRA_LL_FS_IOCTL_DEV) != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V5);
    bool scope_unsupported =
        (rs->scoped != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V6);

    if (require_landlock && (net_unsupported || ioctl_unsupported || scope_unsupported)) {
        out_plan->status = KIRA_LL_ABI_STATUS_UNSUPPORTED;
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }

    uint32_t clamped_abi = (kernel_abi > (int)KIRA_LL_ABI_MAX)
                               ? KIRA_LL_ABI_MAX
                               : (uint32_t)kernel_abi;
    out_plan->effective_abi = clamped_abi;
    out_plan->effective_fs = rs->handled_fs & kira_ll_abi_fs_mask(clamped_abi);
    out_plan->effective_net = rs->handled_net & kira_ll_abi_net_mask(clamped_abi);
    out_plan->effective_scope = rs->scoped & kira_ll_abi_scope_mask(clamped_abi);
    out_plan->net_degraded = net_unsupported;
    out_plan->ioctl_degraded = ioctl_unsupported;
    out_plan->scope_degraded = scope_unsupported;

    if (net_unsupported) {
        out_plan->status = KIRA_LL_ABI_STATUS_DEGRADED_NET;
        return KIRA_LL_DEGRADED_NET;
    }

    out_plan->status = KIRA_LL_ABI_STATUS_OK;
    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Path Normalization & '..' Traversal Rejection
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_normalize_path
 *   requires:   raw_path is a NUL-terminated string, out_buf != NULL, out_cap >= 2.
 *   ensures:    on KIRA_LL_OK, out_buf holds a canonical absolute path without
 *               trailing slash (except "/"), repeated slashes, ".", "..",
 *               backslashes, control bytes (0x01..0x1F, 0x7F), or "%00", and
 *               strlen(out_buf) == *out_len < out_cap; on error, out_buf[0] = '\0'
 *               (when out_buf != NULL && out_cap >= 1) and *out_len = 0.
 *   terminates: linear scan of raw_path up to first NUL byte.
 *   effects:    writes out_buf and optional *out_len; zero heap allocation.
 */
int kira_ll_normalize_path(const char *raw_path, char *out_buf, size_t out_cap, size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (out_buf != NULL && out_cap >= 1U) {
        out_buf[0] = '\0';
    }
    if (raw_path == NULL || out_buf == NULL || out_cap < 2U) {
        return KIRA_LL_ERR_ARGS;
    }
    if (raw_path[0] != '/') {
        return KIRA_LL_ERR_INVALID_PATH;
    }

    size_t write_pos = 0U;
    const char *p = raw_path;

    while (*p != '\0') {
        /* Skip repeated slashes */
        while (*p == '/') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }

        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            unsigned char uc = (unsigned char)*p;
            /* Reject control bytes, DEL, and backslash traversal smuggling */
            if (uc < 0x20U || uc == 0x7FU || uc == (unsigned char)'\\') {
                out_buf[0] = '\0';
                return KIRA_LL_ERR_INVALID_PATH;
            }
            /* Reject percent-encoded NUL byte ("%00") */
            if (uc == (unsigned char)'%' && p[1] == '0' && p[2] == '0') {
                out_buf[0] = '\0';
                return KIRA_LL_ERR_INVALID_PATH;
            }
            ++p;
        }
        size_t seg_len = (size_t)(p - seg_start);

        /* Reject parent-directory traversal component '..' */
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            out_buf[0] = '\0';
            return KIRA_LL_ERR_TRAVERSAL;
        }

        /* Skip no-op current-directory component '.' */
        if (seg_len == 1U && seg_start[0] == '.') {
            continue;
        }

        /* Append "/<segment>" with overflow-safe capacity check */
        if (seg_len >= out_cap || write_pos >= out_cap - seg_len - 1U) {
            out_buf[0] = '\0';
            return KIRA_LL_ERR_PATH_TOO_LONG;
        }
        out_buf[write_pos++] = '/';
        memcpy(out_buf + write_pos, seg_start, seg_len);
        write_pos += seg_len;
    }

    /* Root path "/" */
    if (write_pos == 0U) {
        out_buf[0] = '/';
        write_pos = 1U;
    }

    out_buf[write_pos] = '\0';
    if (strlen(out_buf) != write_pos) {
        out_buf[0] = '\0';
        return KIRA_LL_ERR_INVALID_PATH;
    }
    if (out_len != NULL) {
        *out_len = write_pos;
    }
    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Core Ruleset Lifecycle & Rule Registration
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_ruleset_init
 *   requires:   true.
 *   ensures:    returns initialized ruleset with valid=true iff abi_version in [KIRA_LL_ABI_MIN, KIRA_LL_ABI_MAX].
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
kira_ll_ruleset_t kira_ll_ruleset_init(uint32_t abi_version) {
    kira_ll_ruleset_t rs;
    memset(&rs, 0, sizeof(rs));

    if (abi_version < KIRA_LL_ABI_MIN || abi_version > KIRA_LL_ABI_MAX) {
        rs.valid = false;
        return rs;
    }

    rs.abi_version = abi_version;
    rs.valid = true;
    rs.handled_fs = kira_ll_abi_fs_mask(abi_version);
    rs.handled_net = kira_ll_abi_net_mask(abi_version);
    rs.scoped = kira_ll_abi_scope_mask(abi_version);
    return rs;
}

/*
 * Contract: kira_ll_ruleset_init_at
 *   requires:   rs points to caller-owned (e.g. 2 MiB HugePage) storage.
 *   ensures:    zeroes *rs and initializes ABI v1..v9 masks in place with < 4 KiB
 *               stack frame; returns KIRA_LL_OK or negative error.
 *   terminates: always (O(1)).
 *   effects:    writes *rs.
 */
int kira_ll_ruleset_init_at(kira_ll_ruleset_t *rs, uint32_t abi_version) {
    if (rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(rs, 0, sizeof(*rs));

    if (abi_version < KIRA_LL_ABI_MIN || abi_version > KIRA_LL_ABI_MAX) {
        rs->valid = false;
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }

    rs->abi_version = abi_version;
    rs->valid = true;
    rs->handled_fs = kira_ll_abi_fs_mask(abi_version);
    rs->handled_net = kira_ll_abi_net_mask(abi_version);
    rs->scoped = kira_ll_abi_scope_mask(abi_version);
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_ruleset_init_scoped
 *   requires:   rs != NULL, abi_version in [KIRA_LL_ABI_MIN, KIRA_LL_ABI_MAX], non-zero handled mask.
 *   ensures:    initializes *rs with validated handled_fs/handled_net; returns KIRA_LL_OK or error.
 *   terminates: always (O(1)).
 *   effects:    writes *rs.
 */
int kira_ll_ruleset_init_scoped(kira_ll_ruleset_t *rs,
                                uint32_t abi_version,
                                uint64_t handled_fs,
                                uint64_t handled_net) {
    if (rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(rs, 0, sizeof(*rs));

    if (abi_version < KIRA_LL_ABI_MIN || abi_version > KIRA_LL_ABI_MAX) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }

    uint64_t max_fs = kira_ll_abi_fs_mask(abi_version);
    uint64_t max_net = kira_ll_abi_net_mask(abi_version);

    if ((handled_fs & ~max_fs) != 0ULL || (handled_net & ~max_net) != 0ULL) {
        return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
    }
    if (handled_fs == 0ULL && handled_net == 0ULL) {
        return KIRA_LL_ERR_ARGS;
    }

    rs->abi_version = abi_version;
    rs->valid = true;
    rs->handled_fs = handled_fs;
    rs->handled_net = handled_net;
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_ruleset_set_scope
 *   requires:   rs != NULL.
 *   ensures:    validates rs and scope_mask against rs->abi_version; updates
 *               rs->scoped only on KIRA_LL_OK.
 *   terminates: constant time.
 *   effects:    mutates rs->scoped on success.
 */
int kira_ll_ruleset_set_scope(kira_ll_ruleset_t *rs, uint64_t scope_mask) {
    if (rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if (!kira_ll_ruleset_is_well_formed(rs)) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }
    if (scope_mask == 0ULL) {
        rs->scoped = 0ULL;
        return KIRA_LL_OK;
    }

    uint64_t max_scope = kira_ll_abi_scope_mask(rs->abi_version);
    if (max_scope == 0ULL) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }
    if ((scope_mask & ~max_scope) != 0ULL) {
        return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
    }

    rs->scoped = scope_mask;
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_add_path_rule_impl
 *   requires:   rs != NULL, path != NULL, rights != 0.
 *   ensures:    validates rs, rights subset of rs->handled_fs, normalizes path,
 *               rejects traversal/NUL/control/symlink targets, and merges or
 *               appends the path rule without exceeding KIRA_LL_MAX_PATH_RULES.
 *   terminates: at most KIRA_LL_MAX_PATH_RULES iterations + path normalization.
 *   effects:    mutates rs->path_rules / rs->path_rule_count on KIRA_LL_OK.
 */
static int kira_ll_add_path_rule_impl(kira_ll_ruleset_t *rs,
                                      const char *path,
                                      uint64_t rights,
                                      uint32_t rule_flags) {
    if (rs == NULL || path == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if (!kira_ll_ruleset_is_well_formed(rs)) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }
    if (rights == 0ULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if ((rights & ~rs->handled_fs) != 0ULL) {
        return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
    }

    char norm[KIRA_LL_MAX_PATH_LEN];
    size_t norm_len = 0U;
    int rc = kira_ll_normalize_path(path, norm, sizeof(norm), &norm_len);
    if (rc != KIRA_LL_OK) {
        return rc;
    }

    size_t rule_count = rs->path_rule_count;
    if (rule_count > KIRA_LL_MAX_PATH_RULES) {
        rule_count = KIRA_LL_MAX_PATH_RULES;
    }

    /* Merge rights and flags if a rule for the exact same normalized path already exists */
    for (size_t i = 0; i < rule_count; ++i) {
        if (rs->path_rules[i].path_len == norm_len &&
            memcmp(rs->path_rules[i].path, norm, norm_len + 1U) == 0) {
            rs->path_rules[i].allowed_access |= rights;
            rs->path_rules[i].rule_flags |= rule_flags;
            return KIRA_LL_OK;
        }
    }

    if (rs->path_rule_count >= KIRA_LL_MAX_PATH_RULES) {
        return KIRA_LL_ERR_FULL;
    }

    kira_ll_path_rule_t *slot = &rs->path_rules[rs->path_rule_count++];
    memcpy(slot->path, norm, norm_len + 1U);
    slot->path_len = norm_len;
    slot->allowed_access = rights;
    slot->rule_flags = rule_flags;
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_add_path_rule
 *   requires:   rs != NULL, path != NULL, rights != 0.
 *   ensures:    delegates to kira_ll_add_path_rule_impl with rule_flags == 0.
 *   terminates: always (bounded by KIRA_LL_MAX_PATH_RULES + path length).
 *   effects:    mutates *rs on KIRA_LL_OK.
 */
int kira_ll_add_path_rule(kira_ll_ruleset_t *rs, const char *path, uint64_t rights) {
    return kira_ll_add_path_rule_impl(rs, path, rights, 0U);
}

/*
 * Contract: kira_ll_add_net_rule
 *   requires:   rs != NULL, rights != 0.
 *   ensures:    validates rs and rights subset of rs->handled_net; merges or
 *               appends port rule without exceeding KIRA_LL_MAX_NET_RULES.
 *   terminates: at most KIRA_LL_MAX_NET_RULES iterations.
 *   effects:    mutates rs->net_rules / rs->net_rule_count on KIRA_LL_OK.
 */
int kira_ll_add_net_rule(kira_ll_ruleset_t *rs, uint16_t port, uint64_t rights) {
    if (rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if (!kira_ll_ruleset_is_well_formed(rs)) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }
    if (rs->handled_net == 0ULL) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }
    if (rights == 0ULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if ((rights & ~rs->handled_net) != 0ULL) {
        return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
    }

    size_t rule_count = rs->net_rule_count;
    if (rule_count > KIRA_LL_MAX_NET_RULES) {
        rule_count = KIRA_LL_MAX_NET_RULES;
    }

    /* Merge rights if a rule for the exact same TCP port already exists */
    for (size_t i = 0; i < rule_count; ++i) {
        if (rs->net_rules[i].port == port) {
            rs->net_rules[i].allowed_access |= rights;
            return KIRA_LL_OK;
        }
    }

    if (rs->net_rule_count >= KIRA_LL_MAX_NET_RULES) {
        return KIRA_LL_ERR_FULL;
    }

    kira_ll_net_rule_t *slot = &rs->net_rules[rs->net_rule_count++];
    slot->port = port;
    slot->allowed_access = rights;
    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Core Policy Evaluation (Ancestor Union Match & Port Match)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_check_path
 *   requires:   rs and target_path may be NULL (fail-closed).
 *   ensures:    returns KIRA_LL_DENY_INVALID for malformed rulesets/paths;
 *               returns KIRA_LL_DENY_TRAVERSAL for '..' traversal or symlink
 *               targets; returns KIRA_LL_ALLOW iff every handled requested
 *               right is covered by the union of matching ancestor rules.
 *   terminates: path normalization + at most KIRA_LL_MAX_PATH_RULES iterations.
 *   effects:    read-only lstat(2) check on normalized target path on Linux.
 */
kira_ll_decision_t kira_ll_check_path(const kira_ll_ruleset_t *rs,
                                      const char *target_path,
                                      uint64_t req_rights) {
    if (!kira_ll_ruleset_is_well_formed_header(rs) || target_path == NULL || req_rights == 0ULL) {
        return KIRA_LL_DENY_INVALID;
    }

    char norm[KIRA_LL_MAX_PATH_LEN];
    size_t norm_len = 0U;
    int rc = kira_ll_normalize_path(target_path, norm, sizeof(norm), &norm_len);
    if (rc == KIRA_LL_ERR_TRAVERSAL) {
        return KIRA_LL_DENY_TRAVERSAL;
    }
    if (rc != KIRA_LL_OK) {
        return KIRA_LL_DENY_INVALID;
    }

    /* Rights not handled by this ruleset's ABI/scope are unrestricted */
    uint64_t effective_req = req_rights & rs->handled_fs;
    if (effective_req == 0ULL) {
        return KIRA_LL_ALLOW;
    }

    size_t rule_count = rs->path_rule_count;
    if (rule_count > KIRA_LL_MAX_PATH_RULES) {
        rule_count = KIRA_LL_MAX_PATH_RULES;
    }

    /* Accumulate union of allowed_access across all matching ancestor rules
     * (Linux kernel Landlock LSM union semantics within a single ruleset). */
    uint64_t allowed = 0ULL;
    for (size_t i = 0; i < rule_count; ++i) {
        const kira_ll_path_rule_t *rule = &rs->path_rules[i];
        if (kira_ll_is_ancestor(rule->path, rule->path_len, norm, norm_len)) {
            allowed |= rule->allowed_access;
        }
    }

    return ((allowed & effective_req) == effective_req)
               ? KIRA_LL_ALLOW
               : KIRA_LL_DENY;
}

/*
 * Contract: kira_ll_check_net
 *   requires:   rs may be NULL (fail-closed).
 *   ensures:    returns KIRA_LL_DENY_INVALID if rs is malformed or req_rights == 0;
 *               returns KIRA_LL_ALLOW iff unhandled or matched by port rule.
 *   terminates: at most KIRA_LL_MAX_NET_RULES iterations.
 *   effects:    none (pure).
 */
kira_ll_decision_t kira_ll_check_net(const kira_ll_ruleset_t *rs,
                                     uint16_t port,
                                     uint64_t req_rights) {
    if (!kira_ll_ruleset_is_well_formed_header(rs) || req_rights == 0ULL) {
        return KIRA_LL_DENY_INVALID;
    }

    /* Network rights not handled by this ABI/scope (e.g., ABI v1-v3) are unrestricted */
    uint64_t effective_req = req_rights & rs->handled_net;
    if (effective_req == 0ULL) {
        return KIRA_LL_ALLOW;
    }

    size_t rule_count = rs->net_rule_count;
    if (rule_count > KIRA_LL_MAX_NET_RULES) {
        rule_count = KIRA_LL_MAX_NET_RULES;
    }

    for (size_t i = 0; i < rule_count; ++i) {
        if (rs->net_rules[i].port == port) {
            return ((rs->net_rules[i].allowed_access & effective_req) == effective_req)
                       ? KIRA_LL_ALLOW
                       : KIRA_LL_DENY;
        }
    }

    return KIRA_LL_DENY;
}

/* --------------------------------------------------------------------------
 * Stacked Landlock Domain (Monotonic Privilege Reduction)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_domain_init
 *   requires:   dom == NULL or writable kira_ll_domain_t.
 *   ensures:    zero-initializes *dom if non-NULL.
 *   terminates: always (O(1)).
 *   effects:    writes *dom.
 */
void kira_ll_domain_init(kira_ll_domain_t *dom) {
    if (dom == NULL) {
        return;
    }
    memset(dom, 0, sizeof(*dom));
}

/*
 * Contract: kira_ll_domain_push_ruleset
 *   requires:   dom != NULL, rs != NULL.
 *   ensures:    validates rs via kira_ll_ruleset_is_well_formed; appends *rs to
 *               dom->layers iff layer_count < KIRA_LL_MAX_DOMAIN_LAYERS.
 *   terminates: constant time.
 *   effects:    mutates dom->layers and dom->layer_count on KIRA_LL_OK.
 */
int kira_ll_domain_push_ruleset(kira_ll_domain_t *dom, const kira_ll_ruleset_t *rs) {
    if (dom == NULL || rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if (!kira_ll_ruleset_is_well_formed(rs)) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }
    if (dom->layer_count >= KIRA_LL_MAX_DOMAIN_LAYERS) {
        return KIRA_LL_ERR_FULL;
    }
    dom->layers[dom->layer_count++] = *rs;
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_domain_check_path
 *   requires:   dom and target_path may be NULL (fail-closed).
 *   ensures:    normalizes target_path (rejecting traversal/control/NUL bytes)
 *               and returns KIRA_LL_ALLOW iff every layer in dom allows it.
 *   terminates: path normalization + at most KIRA_LL_MAX_DOMAIN_LAYERS layers.
 *   effects:    read-only lstat(2) via kira_ll_check_path on Linux.
 */
kira_ll_decision_t kira_ll_domain_check_path(const kira_ll_domain_t *dom,
                                             const char *target_path,
                                             uint64_t req_rights) {
    if (dom == NULL || target_path == NULL || req_rights == 0ULL) {
        return KIRA_LL_DENY_INVALID;
    }

    char norm[KIRA_LL_MAX_PATH_LEN];
    int rc = kira_ll_normalize_path(target_path, norm, sizeof(norm), NULL);
    if (rc == KIRA_LL_ERR_TRAVERSAL) {
        return KIRA_LL_DENY_TRAVERSAL;
    }
    if (rc != KIRA_LL_OK) {
        return KIRA_LL_DENY_INVALID;
    }

    size_t layer_count = dom->layer_count;
    if (layer_count > KIRA_LL_MAX_DOMAIN_LAYERS) {
        layer_count = KIRA_LL_MAX_DOMAIN_LAYERS;
    }

    for (size_t i = 0; i < layer_count; ++i) {
        kira_ll_decision_t dec = kira_ll_check_path(&dom->layers[i], norm, req_rights);
        if (dec != KIRA_LL_ALLOW) {
            return dec;
        }
    }
    return KIRA_LL_ALLOW;
}

/*
 * Contract: kira_ll_domain_check_net
 *   requires:   dom != NULL && dom->depth <= KIRA_LL_MAX_DOMAIN_DEPTH.
 *   ensures:    evaluates stacked rulesets in dom; returns DENY_INVALID on malformed state,
 *               ALLOW iff every handling layer allows, else DENY.
 *   terminates: always (bounded by KIRA_LL_MAX_DOMAIN_DEPTH * KIRA_LL_MAX_NET_RULES).
 *   effects:    none (pure read-only).
 */
kira_ll_decision_t kira_ll_domain_check_net(const kira_ll_domain_t *dom,
                                            uint16_t port,
                                            uint64_t req_rights) {
    if (dom == NULL || req_rights == 0ULL) {
        return KIRA_LL_DENY_INVALID;
    }
    size_t layer_count = dom->layer_count;
    if (layer_count > KIRA_LL_MAX_DOMAIN_LAYERS) {
        layer_count = KIRA_LL_MAX_DOMAIN_LAYERS;
    }

    for (size_t i = 0; i < layer_count; ++i) {
        kira_ll_decision_t dec = kira_ll_check_net(&dom->layers[i], port, req_rights);
        if (dec != KIRA_LL_ALLOW) {
            return dec;
        }
    }
    return KIRA_LL_ALLOW;
}

/* --------------------------------------------------------------------------
 * Declarative Policy Compiler (DSL -> kira_ll_ruleset_t)
 * -------------------------------------------------------------------------- */

typedef struct {
    const char *name;
    uint64_t    mask;
} kira_ll_flag_entry_t;

static const kira_ll_flag_entry_t KIRA_LL_FS_FLAG_TABLE[] = {
    { "execute",     KIRA_LL_FS_EXECUTE     },
    { "write_file",  KIRA_LL_FS_WRITE_FILE  },
    { "read_file",   KIRA_LL_FS_READ_FILE   },
    { "read_dir",    KIRA_LL_FS_READ_DIR    },
    { "remove_dir",  KIRA_LL_FS_REMOVE_DIR  },
    { "remove_file", KIRA_LL_FS_REMOVE_FILE },
    { "make_char",   KIRA_LL_FS_MAKE_CHAR   },
    { "make_dir",    KIRA_LL_FS_MAKE_DIR    },
    { "make_reg",    KIRA_LL_FS_MAKE_REG    },
    { "make_sock",   KIRA_LL_FS_MAKE_SOCK   },
    { "make_fifo",   KIRA_LL_FS_MAKE_FIFO   },
    { "make_block",  KIRA_LL_FS_MAKE_BLOCK  },
    { "make_sym",    KIRA_LL_FS_MAKE_SYM    },
    { "refer",       KIRA_LL_FS_REFER       },
    { "truncate",    KIRA_LL_FS_TRUNCATE    },
    { "ioctl_dev",   KIRA_LL_FS_IOCTL_DEV   }
};

static const kira_ll_flag_entry_t KIRA_LL_NET_FLAG_TABLE[] = {
    { "bind_tcp",    KIRA_LL_NET_BIND_TCP    },
    { "connect_tcp", KIRA_LL_NET_CONNECT_TCP }
};

static const kira_ll_flag_entry_t KIRA_LL_SCOPE_FLAG_TABLE[] = {
    { "abstract_unix_socket", KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET },
    { "signal",               KIRA_LL_SCOPE_SIGNAL               }
};

static int kira_ll_parse_fs_rights_expr(const char *expr, size_t len, uint64_t *out_mask) {
    uint64_t mask = 0ULL;
    size_t i = 0U;

    while (i < len) {
        size_t start = i;
        while (i < len && expr[i] != '|' && expr[i] != ',') {
            ++i;
        }
        size_t tok_len = i - start;
        if (tok_len == 0U) {
            return KIRA_LL_ERR_PARSE;
        }

        if (kira_ll_ieq_n(expr + start, tok_len, "ro")) {
            mask |= KIRA_LL_FS_RO;
        } else if (kira_ll_ieq_n(expr + start, tok_len, "rw")) {
            mask |= KIRA_LL_FS_RW;
        } else {
            bool matched = false;
            size_t count = sizeof(KIRA_LL_FS_FLAG_TABLE) / sizeof(KIRA_LL_FS_FLAG_TABLE[0]);
            for (size_t k = 0; k < count; ++k) {
                if (kira_ll_ieq_n(expr + start, tok_len, KIRA_LL_FS_FLAG_TABLE[k].name)) {
                    mask |= KIRA_LL_FS_FLAG_TABLE[k].mask;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                return KIRA_LL_ERR_PARSE;
            }
        }

        if (i < len && (expr[i] == '|' || expr[i] == ',')) {
            ++i;
            if (i == len) {
                return KIRA_LL_ERR_PARSE;
            }
        }
    }

    if (mask == 0ULL) {
        return KIRA_LL_ERR_PARSE;
    }
    *out_mask = mask;
    return KIRA_LL_OK;
}

static int kira_ll_parse_net_rights_expr(const char *expr, size_t len, uint64_t *out_mask) {
    uint64_t mask = 0ULL;
    size_t i = 0U;

    while (i < len) {
        size_t start = i;
        while (i < len && expr[i] != '|' && expr[i] != ',') {
            ++i;
        }
        size_t tok_len = i - start;
        if (tok_len == 0U) {
            return KIRA_LL_ERR_PARSE;
        }

        if (kira_ll_ieq_n(expr + start, tok_len, "all")) {
            mask |= KIRA_LL_ABI_V4_NET_MASK;
        } else {
            bool matched = false;
            size_t count = sizeof(KIRA_LL_NET_FLAG_TABLE) / sizeof(KIRA_LL_NET_FLAG_TABLE[0]);
            for (size_t k = 0; k < count; ++k) {
                if (kira_ll_ieq_n(expr + start, tok_len, KIRA_LL_NET_FLAG_TABLE[k].name)) {
                    mask |= KIRA_LL_NET_FLAG_TABLE[k].mask;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                return KIRA_LL_ERR_PARSE;
            }
        }

        if (i < len && (expr[i] == '|' || expr[i] == ',')) {
            ++i;
            if (i == len) {
                return KIRA_LL_ERR_PARSE;
            }
        }
    }

    if (mask == 0ULL) {
        return KIRA_LL_ERR_PARSE;
    }
    *out_mask = mask;
    return KIRA_LL_OK;
}

static int kira_ll_parse_scope_expr(const char *expr, size_t len, uint64_t *out_mask) {
    uint64_t mask = 0ULL;
    size_t i = 0U;

    while (i < len) {
        size_t start = i;
        while (i < len && expr[i] != '|' && expr[i] != ',') {
            ++i;
        }
        size_t tok_len = i - start;
        if (tok_len == 0U) {
            return KIRA_LL_ERR_PARSE;
        }

        if (kira_ll_ieq_n(expr + start, tok_len, "all")) {
            mask |= KIRA_LL_ABI_V6_SCOPE_MASK;
        } else {
            bool matched = false;
            size_t count = sizeof(KIRA_LL_SCOPE_FLAG_TABLE) / sizeof(KIRA_LL_SCOPE_FLAG_TABLE[0]);
            for (size_t k = 0; k < count; ++k) {
                if (kira_ll_ieq_n(expr + start, tok_len, KIRA_LL_SCOPE_FLAG_TABLE[k].name)) {
                    mask |= KIRA_LL_SCOPE_FLAG_TABLE[k].mask;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                return KIRA_LL_ERR_PARSE;
            }
        }

        if (i < len && (expr[i] == '|' || expr[i] == ',')) {
            ++i;
            if (i == len) {
                return KIRA_LL_ERR_PARSE;
            }
        }
    }

    if (mask == 0ULL) {
        return KIRA_LL_ERR_PARSE;
    }
    *out_mask = mask;
    return KIRA_LL_OK;
}

static bool kira_ll_parse_u32(const char *s, size_t len, uint32_t *out_val) {
    if (len == 0U) {
        return false;
    }
    uint64_t acc = 0ULL;
    for (size_t i = 0; i < len; ++i) {
        if (!isdigit((unsigned char)s[i])) {
            return false;
        }
        acc = acc * 10ULL + (uint64_t)(s[i] - '0');
        if (acc > 0xFFFFFFFFULL) {
            return false;
        }
    }
    *out_val = (uint32_t)acc;
    return true;
}

static size_t kira_ll_next_token(const char *line, size_t line_len, size_t *cursor, const char **tok_out) {
    size_t i = *cursor;
    while (i < line_len && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) {
        ++i;
    }
    if (i >= line_len || line[i] == '#') {
        *cursor = line_len;
        *tok_out = NULL;
        return 0U;
    }
    size_t start = i;
    while (i < line_len && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && line[i] != '#') {
        ++i;
    }
    *cursor = i;
    *tok_out = line + start;
    return i - start;
}

/*
 * Contract: kira_ll_compile_policy
 *   requires:   policy_text and out_rs are non-NULL pointers.
 *   ensures:    parses DSL directives ("abi", "fs", "net", "scope") into *out_rs
 *               only on KIRA_LL_OK; rejects embedded NULs, traversal, and invalid
 *               masks, reporting the 1-based failing line in *out_error_line.
 *   terminates: linear scan of policy_text.
 *   effects:    writes *out_rs on KIRA_LL_OK and optional *out_error_line.
 */
int kira_ll_compile_policy(const char *policy_text,
                           kira_ll_ruleset_t *out_rs,
                           size_t *out_error_line) {
    if (policy_text == NULL || out_rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }

    kira_huge_buf_t arena;
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena)) {
        return KIRA_LL_ERR_BUFSIZE;
    }
    kira_ll_ruleset_t *rs = (kira_ll_ruleset_t *)arena.ptr;
    int rc_out = kira_ll_ruleset_init_at(rs, KIRA_LL_ABI_V6);
    if (rc_out != KIRA_LL_OK) {
        kira_huge_free(&arena);
        return rc_out;
    }
    rs->scoped = 0ULL; /* DSL scope directives are explicit opt-in */
    bool seen_rule = false;
    bool seen_abi = false;
    size_t line_no = 0U;

    const char *p = policy_text;
    while (*p != '\0') {
        ++line_no;
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            ++p;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\n') {
            ++p;
        }

        size_t cur = 0U;
        const char *t0 = NULL;
        size_t l0 = kira_ll_next_token(line_start, line_len, &cur, &t0);
        if (l0 == 0U) {
            continue; /* blank or comment-only line */
        }

        if (kira_ll_ieq_n(t0, l0, "abi")) {
            if (seen_rule || seen_abi) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_PARSE;
            }
            const char *t1 = NULL;
            size_t l1 = kira_ll_next_token(line_start, line_len, &cur, &t1);
            const char *extra = NULL;
            size_t lextra = kira_ll_next_token(line_start, line_len, &cur, &extra);
            uint32_t ver = 0U;
            if (l1 == 0U || lextra != 0U || !kira_ll_parse_u32(t1, l1, &ver)) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_PARSE;
            }
            if (kira_ll_ruleset_init_at(rs, ver) != KIRA_LL_OK || !rs->valid) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_UNSUPPORTED_ABI;
            }
            rs->scoped = 0ULL; /* DSL scope directives are explicit opt-in */
            seen_abi = true;
        } else if (kira_ll_ieq_n(t0, l0, "fs")) {
            seen_rule = true;
            const char *t_path = NULL;
            size_t l_path = kira_ll_next_token(line_start, line_len, &cur, &t_path);
            const char *t_rights = NULL;
            size_t l_rights = kira_ll_next_token(line_start, line_len, &cur, &t_rights);
            const char *extra = NULL;
            size_t lextra = kira_ll_next_token(line_start, line_len, &cur, &extra);

            if (l_path == 0U || l_rights == 0U || lextra != 0U || l_path >= KIRA_LL_MAX_PATH_LEN) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_PARSE;
            }

            if (memchr(t_path, '\0', l_path) != NULL) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_INVALID_PATH;
            }
            char path_buf[KIRA_LL_MAX_PATH_LEN];
            memcpy(path_buf, t_path, l_path);
            path_buf[l_path] = '\0';
            if (strlen(path_buf) != l_path) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_INVALID_PATH;
            }

            uint64_t rights = 0ULL;
            int rc = kira_ll_parse_fs_rights_expr(t_rights, l_rights, &rights);
            if (rc != KIRA_LL_OK) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return rc;
            }

            rc = kira_ll_add_path_rule(rs, path_buf, rights);
            if (rc != KIRA_LL_OK) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return rc;
            }
        } else if (kira_ll_ieq_n(t0, l0, "net")) {
            seen_rule = true;
            const char *t_port = NULL;
            size_t l_port = kira_ll_next_token(line_start, line_len, &cur, &t_port);
            const char *t_rights = NULL;
            size_t l_rights = kira_ll_next_token(line_start, line_len, &cur, &t_rights);
            const char *extra = NULL;
            size_t lextra = kira_ll_next_token(line_start, line_len, &cur, &extra);

            uint32_t port_u32 = 0U;
            if (l_port == 0U || l_rights == 0U || lextra != 0U ||
                !kira_ll_parse_u32(t_port, l_port, &port_u32) || port_u32 > 65535U) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_PARSE;
            }

            uint64_t rights = 0ULL;
            int rc = kira_ll_parse_net_rights_expr(t_rights, l_rights, &rights);
            if (rc != KIRA_LL_OK) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return rc;
            }

            rc = kira_ll_add_net_rule(rs, (uint16_t)port_u32, rights);
            if (rc != KIRA_LL_OK) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return rc;
            }
        } else if (kira_ll_ieq_n(t0, l0, "scope")) {
            seen_rule = true;
            const char *t_scope = NULL;
            size_t l_scope = kira_ll_next_token(line_start, line_len, &cur, &t_scope);
            const char *extra = NULL;
            size_t lextra = kira_ll_next_token(line_start, line_len, &cur, &extra);

            if (l_scope == 0U || lextra != 0U) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return KIRA_LL_ERR_PARSE;
            }

            uint64_t scope_mask = 0ULL;
            int rc = kira_ll_parse_scope_expr(t_scope, l_scope, &scope_mask);
            if (rc != KIRA_LL_OK) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return rc;
            }

            rc = kira_ll_ruleset_set_scope(rs, rs->scoped | scope_mask);
            if (rc != KIRA_LL_OK) {
                if (out_error_line != NULL) {
                    *out_error_line = line_no;
                }
                kira_huge_free(&arena);
                return rc;
            }
        } else {
            if (out_error_line != NULL) {
                *out_error_line = line_no;
            }
            kira_huge_free(&arena);
            return KIRA_LL_ERR_PARSE;
        }
    }

    memcpy(out_rs, rs, sizeof(*out_rs));
    kira_huge_free(&arena);
    if (out_error_line != NULL) {
        *out_error_line = 0U;
    }
    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Human-Readable Rights Formatters
 * -------------------------------------------------------------------------- */

static int kira_ll_format_flags(uint64_t rights,
                                const kira_ll_flag_entry_t *table,
                                size_t table_len,
                                char *buf,
                                size_t buf_cap) {
    if (buf == NULL || buf_cap == 0U) {
        return KIRA_LL_ERR_ARGS;
    }

    size_t pos = 0U;
    bool first = true;

    for (size_t i = 0; i < table_len; ++i) {
        if ((rights & table[i].mask) != 0ULL) {
            const char *name = table[i].name;
            size_t name_len = strlen(name);
            size_t need = name_len + (first ? 0U : 1U);
            if (pos + need >= buf_cap) {
                return KIRA_LL_ERR_BUFSIZE;
            }
            if (!first) {
                buf[pos++] = '|';
            }
            memcpy(buf + pos, name, name_len);
            pos += name_len;
            first = false;
        }
    }

    if (first) {
        const char *none = "none";
        size_t none_len = 4U;
        if (none_len >= buf_cap) {
            return KIRA_LL_ERR_BUFSIZE;
        }
        memcpy(buf, none, none_len + 1U);
        return KIRA_LL_OK;
    }

    buf[pos] = '\0';
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_format_fs_rights
 *   requires:   buf != NULL && buf_cap > 0.
 *   ensures:    formats FS rights bitmask into buf; returns KIRA_LL_OK or KIRA_LL_ERR_ARGS/BUFSIZE.
 *   terminates: always (bounded by KIRA_LL_FS_FLAG_TABLE size).
 *   effects:    writes buf.
 */
int kira_ll_format_fs_rights(uint64_t rights, char *buf, size_t buf_cap) {
    return kira_ll_format_flags(rights,
                                KIRA_LL_FS_FLAG_TABLE,
                                sizeof(KIRA_LL_FS_FLAG_TABLE) / sizeof(KIRA_LL_FS_FLAG_TABLE[0]),
                                buf,
                                buf_cap);
}

/*
 * Contract: kira_ll_format_net_rights
 *   requires:   buf != NULL && buf_cap > 0.
 *   ensures:    formats net rights bitmask into buf; returns KIRA_LL_OK or KIRA_LL_ERR_ARGS/BUFSIZE.
 *   terminates: always (bounded by KIRA_LL_NET_FLAG_TABLE size).
 *   effects:    writes buf.
 */
int kira_ll_format_net_rights(uint64_t rights, char *buf, size_t buf_cap) {
    return kira_ll_format_flags(rights,
                                KIRA_LL_NET_FLAG_TABLE,
                                sizeof(KIRA_LL_NET_FLAG_TABLE) / sizeof(KIRA_LL_NET_FLAG_TABLE[0]),
                                buf,
                                buf_cap);
}

/* --------------------------------------------------------------------------
 * KiraNetCapsule TCP Egress/Bind Port Scoping (Landlock ABI v4+)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_validate_tcp_rules
 *   requires:   count == 0 || rules != NULL; count <= KIRA_LL_MAX_CAPSULE_TCP_RULES.
 *   ensures:    returns KIRA_LL_OK iff every rule has port != 0 and allow_connect || allow_bind.
 *   terminates: always (bounded by KIRA_LL_MAX_CAPSULE_TCP_RULES).
 *   effects:    none (pure read-only).
 */
int kira_ll_validate_tcp_rules(const kira_ll_tcp_rule_t *rules, size_t count) {
    if (count > KIRA_LL_MAX_CAPSULE_TCP_RULES) {
        return KIRA_LL_ERR_FULL;
    }
    if (count == 0U) {
        return KIRA_LL_OK;
    }
    if (rules == NULL) {
        return KIRA_LL_ERR_ARGS;
    }

    for (size_t i = 0U; i < count; ++i) {
        if (rules[i].port == 0U) {
            return KIRA_LL_ERR_ARGS;
        }
        if (rules[i].allow_connect == 0U && rules[i].allow_bind == 0U) {
            return KIRA_LL_ERR_ARGS;
        }
    }
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_supports_tcp_scoping
 *   requires:   true.
 *   ensures:    returns 1 iff detected_abi_version >= KIRA_LL_ABI_V4, else 0.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
int kira_ll_supports_tcp_scoping(int detected_abi_version) {
    return (detected_abi_version >= (int)KIRA_LL_ABI_V4) ? 1 : 0;
}

int kira_ll_build_capsule_tcp_policy(const kira_ll_tcp_rule_t *rules,
                                     size_t count,
                                     int detected_abi_version,
                                     uint64_t *handled_access_net_out) {
    if (handled_access_net_out == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    *handled_access_net_out = 0ULL;

    int rc = kira_ll_validate_tcp_rules(rules, count);
    if (rc != KIRA_LL_OK) {
        return rc;
    }

    if (!kira_ll_supports_tcp_scoping(detected_abi_version)) {
        return KIRA_LL_OK;
    }

    uint64_t mask = 0ULL;
    for (size_t i = 0U; i < count; ++i) {
        if (rules[i].allow_bind != 0U) {
            mask |= KIRA_LL_NET_BIND_TCP;
        }
        if (rules[i].allow_connect != 0U) {
            mask |= KIRA_LL_NET_CONNECT_TCP;
        }
    }

    *handled_access_net_out = mask;
    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Landlock ABI v6 IPC Scope Flags & Portal Root Guard
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_landlock_v6_ipc_scope_flags
 *   requires:   true.
 *   ensures:    returns KIRA_LL_ABI_V6_SCOPE_MASK iff abi_version >= KIRA_LL_ABI_V6, else 0.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
uint64_t kira_landlock_v6_ipc_scope_flags(int abi_version) {
    if (abi_version >= (int)KIRA_LL_ABI_V6) {
        return KIRA_LL_ABI_V6_SCOPE_MASK; /* 0x3ULL: ABSTRACT_UNIX_SOCKET | SIGNAL */
    }
    return 0ULL;
}

/*
 * Contract: kira_landlock_validate_portal_root
 *   requires:   root_dir may be NULL (fail-closed).
 *   ensures:    returns -1 if root_dir fails path normalization, is a symlink
 *               (lstat S_ISLNK), or (when writable != 0) the normalized path or
 *               its deepest existing realpath ancestor is "/" or inside
 *               {"/proc", "/sys", "/etc", "/boot", "/dev"}; returns 0 otherwise.
 *   terminates: path normalization + bounded ancestor walk (<= KIRA_LL_MAX_PATH_LEN).
 *   effects:    read-only lstat(2) and realpath(3) calls on Linux.
 */
int kira_landlock_validate_portal_root(const char *root_dir, int writable) {
    if (root_dir == NULL) {
        return -1;
    }

    char norm[KIRA_LL_MAX_PATH_LEN];
    size_t norm_len = 0U;
    if (kira_ll_normalize_path(root_dir, norm, sizeof(norm), &norm_len) != KIRA_LL_OK) {
        return -1;
    }

    /* Portal root itself must never be a symlink */
    if (kira_ll_is_symlink_path(norm)) {
        return -1;
    }

    if (writable != 0) {
        if (norm_len == 1U && norm[0] == '/') {
            return -1;
        }

        static const char *const KIRA_LL_BLOCKED_WRITABLE_ROOTS[] = {
            "/proc",
            "/sys",
            "/etc",
            "/boot",
            "/dev"
        };
        const size_t blocked_count =
            sizeof(KIRA_LL_BLOCKED_WRITABLE_ROOTS) / sizeof(KIRA_LL_BLOCKED_WRITABLE_ROOTS[0]);

        for (size_t i = 0U; i < blocked_count; ++i) {
            const char *blocked = KIRA_LL_BLOCKED_WRITABLE_ROOTS[i];
            if (kira_ll_is_ancestor(blocked, strlen(blocked), norm, norm_len)) {
                return -1;
            }
        }

#ifdef __linux__
        /* Also resolve the deepest existing ancestor via realpath(3) to catch
         * symlinked parent directories pointing into blocked writable roots. */
        char probe[KIRA_LL_MAX_PATH_LEN];
        char *resolved = (char *)malloc(KIRA_LL_PATH_MAX);
        if (resolved == NULL) {
            return -1;
        }
        memcpy(probe, norm, norm_len + 1U);
        size_t probe_len = norm_len;

        while (probe_len > 0U) {
            if (realpath(probe, resolved) != NULL) {
                size_t res_len = strlen(resolved);
                if (probe_len > 1U && res_len == 1U && resolved[0] == '/') {
                    free(resolved);
                    return -1;
                }
                for (size_t i = 0U; i < blocked_count; ++i) {
                    const char *blocked = KIRA_LL_BLOCKED_WRITABLE_ROOTS[i];
                    if (kira_ll_is_ancestor(blocked, strlen(blocked), resolved, res_len)) {
                        free(resolved);
                        return -1;
                    }
                }
                break;
            }
            if (probe_len == 1U && probe[0] == '/') {
                break;
            }
            while (probe_len > 1U && probe[probe_len - 1U] != '/') {
                --probe_len;
            }
            if (probe_len > 1U && probe[probe_len - 1U] == '/') {
                --probe_len;
            }
            probe[probe_len] = '\0';
        }
        free(resolved);
#endif
    }

    return 0;
}

/* --------------------------------------------------------------------------
 * Landlock ABI v7-v9 Delta (RFC-W29-T1 M1)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_select_restrict_flags
 *   requires:   true.
 *   ensures:    returns KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON iff debug_audit && effective_abi >= KIRA_LL_ABI_V7, else 0.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
uint32_t kira_ll_select_restrict_flags(uint32_t effective_abi, bool debug_audit) {
    if (debug_audit && effective_abi >= KIRA_LL_ABI_V7) {
        return KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON;
    }
    return 0U;
}

/*
 * Contract: kira_ll_add_path_rule_ex
 *   requires:   rs != NULL && path != NULL && rights != 0.
 *   ensures:    masks KIRA_LL_RULE_FLAG_QUIET when rs->abi_version < KIRA_LL_ABI_V8 and adds path rule.
 *   terminates: always (bounded by KIRA_LL_MAX_PATH_RULES + path length).
 *   effects:    mutates *rs on KIRA_LL_OK.
 */
int kira_ll_add_path_rule_ex(kira_ll_ruleset_t *rs,
                             const char *path,
                             uint64_t rights,
                             uint32_t rule_flags) {
    if (rs == NULL || path == NULL) {
        return KIRA_LL_ERR_ARGS;
    }

    uint32_t effective_flags = rule_flags;
    if (rs->abi_version < KIRA_LL_ABI_V8) {
        effective_flags &= ~KIRA_LL_RULE_FLAG_QUIET;
    }

    return kira_ll_add_path_rule_impl(rs, path, rights, effective_flags);
}

/*
 * Contract: kira_ll_w29_selftest
 *   requires:   true.
 *   ensures:    returns KIRA_LL_OK iff ABI v6..v9 restrict flags, QUIET masking, and plan clamping checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    allocates and frees temporary ruleset pool.
 */
int kira_ll_w29_selftest(void) {
    if (KIRA_LL_ABI_MAX != KIRA_LL_ABI_V9) {
        return -1;
    }

    /* 1. Verify restrict_self flag negotiation across ABI v6..v9 */
    if (kira_ll_select_restrict_flags(KIRA_LL_ABI_V6, false) != 0U ||
        kira_ll_select_restrict_flags(KIRA_LL_ABI_V6, true) != 0U) {
        return -2;
    }
    if (kira_ll_select_restrict_flags(KIRA_LL_ABI_V7, false) != 0U ||
        kira_ll_select_restrict_flags(KIRA_LL_ABI_V7, true) != KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON) {
        return -3;
    }
    if (kira_ll_select_restrict_flags(KIRA_LL_ABI_V8, false) != 0U ||
        kira_ll_select_restrict_flags(KIRA_LL_ABI_V8, true) != KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON) {
        return -4;
    }
    if (kira_ll_select_restrict_flags(KIRA_LL_ABI_V9, false) != 0U ||
        kira_ll_select_restrict_flags(KIRA_LL_ABI_V9, true) != KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON) {
        return -5;
    }

    /* 2. Verify KIRA_LL_RULE_FLAG_QUIET masking on v6/v7 vs preservation on v8/v9 */
    kira_ll_ruleset_t *rs_pool = (kira_ll_ruleset_t *)calloc(4U, sizeof(*rs_pool));
    if (rs_pool == NULL) {
        return -99;
    }
    (void)kira_ll_ruleset_init_at(&rs_pool[0], KIRA_LL_ABI_V6);
    (void)kira_ll_ruleset_init_at(&rs_pool[1], KIRA_LL_ABI_V7);
    (void)kira_ll_ruleset_init_at(&rs_pool[2], KIRA_LL_ABI_V8);
    (void)kira_ll_ruleset_init_at(&rs_pool[3], KIRA_LL_ABI_V9);
#define rs_v6 (rs_pool[0])
#define rs_v7 (rs_pool[1])
#define rs_v8 (rs_pool[2])
#define rs_v9 (rs_pool[3])

    if (!rs_v6.valid || !rs_v7.valid || !rs_v8.valid || !rs_v9.valid) {
        { free(rs_pool); return -6; }
    }

    if (kira_ll_add_path_rule_ex(&rs_v6, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v6.path_rule_count != 1U ||
        (rs_v6.path_rules[0].rule_flags & KIRA_LL_RULE_FLAG_QUIET) != 0U) {
        { free(rs_pool); return -7; }
    }
    if (kira_ll_add_path_rule_ex(&rs_v7, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v7.path_rule_count != 1U ||
        (rs_v7.path_rules[0].rule_flags & KIRA_LL_RULE_FLAG_QUIET) != 0U) {
        { free(rs_pool); return -8; }
    }
    if (kira_ll_add_path_rule_ex(&rs_v8, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v8.path_rule_count != 1U ||
        rs_v8.path_rules[0].rule_flags != KIRA_LL_RULE_FLAG_QUIET) {
        { free(rs_pool); return -9; }
    }
    if (kira_ll_add_path_rule_ex(&rs_v9, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v9.path_rule_count != 1U ||
        rs_v9.path_rules[0].rule_flags != KIRA_LL_RULE_FLAG_QUIET) {
        { free(rs_pool); return -10; }
    }

    if (kira_ll_check_path(&rs_v8, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW ||
        kira_ll_check_path(&rs_v9, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW) {
        { free(rs_pool); return -11; }
    }

    /* 3. Verify enforcement plan negotiation across v6..v9 + future v10 clamp */
    kira_ll_abi_plan_t plan;
    if (kira_ll_prepare_enforcement(&rs_v9, 6, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V6 ||
        kira_ll_select_restrict_flags(plan.effective_abi, true) != 0U) {
        { free(rs_pool); return -12; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 7, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V7 ||
        kira_ll_select_restrict_flags(plan.effective_abi, true) != KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON) {
        { free(rs_pool); return -13; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 8, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V8) {
        { free(rs_pool); return -14; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 9, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V9) {
        { free(rs_pool); return -15; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 10, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V9) {
        { free(rs_pool); return -16; }
    }

    free(rs_pool);
    return KIRA_LL_OK;
}
#undef rs_v6
#undef rs_v7
#undef rs_v8
#undef rs_v9

/* --------------------------------------------------------------------------
 * RFC-W31-T3 N84 Kira-LanGate Part B:
 * Landlock ABI v4+ TCP Loopback-Port Pin & kira-ai Callback SSRF Guard
 * (Pure C11, 0 B static BSS, zero heap allocations)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_landlock_pin_loopback_tcp
 *   requires:   ruleset_fd >= 0, port != 0, (allow_bind || allow_connect).
 *   ensures:    invokes landlock_add_rule(NET_PORT) for port; degrades cleanly (0) if ABI < v4 or disabled.
 *   terminates: always (O(1) syscall).
 *   effects:    adds rule to ruleset_fd on Linux.
 */
int kira_landlock_pin_loopback_tcp(int ruleset_fd,
                                   uint16_t port,
                                   bool allow_bind,
                                   bool allow_connect) {
    if (ruleset_fd < 0 || port == 0U || (!allow_bind && !allow_connect)) {
        return -EINVAL;
    }

    struct kira_landlock_net_port_attr attr;
    memset(&attr, 0, sizeof(attr));
    if (allow_bind) {
        attr.allowed_access |= (uint64_t)LANDLOCK_ACCESS_NET_BIND_TCP;
    }
    if (allow_connect) {
        attr.allowed_access |= (uint64_t)LANDLOCK_ACCESS_NET_CONNECT_TCP;
    }
    attr.port = (uint64_t)port;

#if defined(__linux__) && defined(SYS_landlock_add_rule)
    long rc = syscall(SYS_landlock_add_rule,
                      ruleset_fd,
                      (uint32_t)LANDLOCK_RULE_NET_PORT,
                      &attr,
                      0U);
    if (rc == 0L) {
        return 0;
    }
    int err = errno;
    if (err == EINVAL || err == ENOSYS || err == EOPNOTSUPP) {
        /* Degraded-ok when kernel Landlock ABI < v4 or Landlock is disabled */
        return 0;
    }
    return (err > 0) ? -err : -EIO;
#else
    (void)attr;
    return 0;
#endif
}

/*
 * Contract: kira_landlock_ssrf_is_loopback_callback
 *   requires:   host == NULL or NUL-terminated host string.
 *   ensures:    returns true iff port != 0, port == allowed_ai_port, and host is strictly 127.0.0.1, ::1, [::1], or localhost.
 *   terminates: always (bounded by 16 chars).
 *   effects:    none (pure).
 */
bool kira_landlock_ssrf_is_loopback_callback(const char *host,
                                             uint16_t port,
                                             uint16_t allowed_ai_port) {
    if (host == NULL || port == 0U || port != allowed_ai_port) {
        return false;
    }

    size_t len = 0U;
    while (host[len] != '\0') {
        unsigned char c = (unsigned char)host[len];
        if (c <= 0x20U || c >= 0x7FU ||
            c == '@' || c == '/' || c == '?' || c == '#') {
            return false;
        }
        ++len;
        if (len > 16U) {
            return false;
        }
    }

    if (len == 0U) {
        return false;
    }

    if ((len == 9U && memcmp(host, "127.0.0.1", 9U) == 0) ||
        (len == 3U && memcmp(host, "::1", 3U) == 0) ||
        (len == 5U && memcmp(host, "[::1]", 5U) == 0) ||
        kira_ll_ieq_n(host, len, "localhost")) {
        return true;
    }

    return false;
}

/*
 * Contract: kira_landlock_w31_selftest
 *   requires:   true.
 *   ensures:    returns KIRA_LL_OK iff SSRF loopback allowlist/denylist and pin_loopback_tcp arg checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    none.
 */
int kira_landlock_w31_selftest(void) {
    const uint16_t ai_port = 8791U;

    /* 1. Accept strictly loopback hosts on matching port */
    if (!kira_landlock_ssrf_is_loopback_callback("127.0.0.1", ai_port, ai_port)) {
        return -1;
    }
    if (!kira_landlock_ssrf_is_loopback_callback("::1", ai_port, ai_port)) {
        return -2;
    }
    if (!kira_landlock_ssrf_is_loopback_callback("[::1]", ai_port, ai_port)) {
        return -3;
    }
    if (!kira_landlock_ssrf_is_loopback_callback("localhost", ai_port, ai_port)) {
        return -4;
    }

    /* 2. Reject wrong port, port 0, NULL, and empty host */
    if (kira_landlock_ssrf_is_loopback_callback("127.0.0.1", 8792U, ai_port) ||
        kira_landlock_ssrf_is_loopback_callback("127.0.0.1", 0U, 0U) ||
        kira_landlock_ssrf_is_loopback_callback(NULL, ai_port, ai_port) ||
        kira_landlock_ssrf_is_loopback_callback("", ai_port, ai_port)) {
        return -5;
    }

    /* 3. Reject non-loopback and authority-smuggling / delimiter / whitespace strings */
    static const char *const KIRA_LL_SSRF_REJECT_CASES[] = {
        "0.0.0.0",
        "127.0.0.2",
        "169.254.169.254",
        "10.0.0.1",
        "example.com",
        "127.0.0.1.evil.com",
        "localhost.evil.com",
        "127.0.0.1@evil.com",
        "evil.com@127.0.0.1",
        "127.0.0.1/v1/cb",
        "127.0.0.1?next=evil",
        "127.0.0.1#frag",
        " 127.0.0.1",
        "127.0.0.1 ",
        "localhost\t",
        "localhost\n",
        "::1/path",
        "[::1]:8791"
    };
    const size_t reject_count =
        sizeof(KIRA_LL_SSRF_REJECT_CASES) / sizeof(KIRA_LL_SSRF_REJECT_CASES[0]);
    for (size_t i = 0U; i < reject_count; ++i) {
        if (kira_landlock_ssrf_is_loopback_callback(KIRA_LL_SSRF_REJECT_CASES[i],
                                                    ai_port,
                                                    ai_port)) {
            return -6;
        }
    }

    /* 4. Reject invalid ruleset_fd < 0 */
    if (kira_landlock_pin_loopback_tcp(-1, ai_port, false, true) >= 0) {
        return -7;
    }

    return KIRA_LL_OK;
}

int kira_ll_hugepage_init_selftest(void) {
    if (kira_ll_ruleset_init_at(NULL, KIRA_LL_ABI_V8) != KIRA_LL_ERR_ARGS) {
        return -1;
    }

    kira_huge_buf_t arena;
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena)) {
        return -2;
    }
    kira_ll_ruleset_t *rs = (kira_ll_ruleset_t *)arena.ptr;
    if (kira_ll_ruleset_init_at(rs, 0U) != KIRA_LL_ERR_UNSUPPORTED_ABI || rs->valid) {
        kira_huge_free(&arena);
        return -3;
    }
    if (kira_ll_ruleset_init_at(rs, KIRA_LL_ABI_V8) != KIRA_LL_OK || !rs->valid) {
        kira_huge_free(&arena);
        return -4;
    }
    if (kira_ll_add_path_rule_ex(rs, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        kira_ll_check_path(rs, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW) {
        kira_huge_free(&arena);
        return -5;
    }
    kira_huge_free(&arena);
    return KIRA_LL_OK;
}
