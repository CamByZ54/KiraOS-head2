#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_landlock.h"
#include "kira_hugepage.h"

_Static_assert(KIRA_HUGEPAGE_SIZE == ((size_t)2U * 1024U * 1024U),
               "KIRA_HUGEPAGE_SIZE must be 2 MiB");
_Static_assert(sizeof(kira_ll_ruleset_t) < 65536U,
               "kira_ll_ruleset_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_ll_abi_plan_t) < 65536U,
               "kira_ll_abi_plan_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_ll_risk_report_t) < 65536U,
               "kira_ll_risk_report_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_ll_syscall_event_t) < 65536U,
               "kira_ll_syscall_event_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_ll_anomaly_verdict_t) < 65536U,
               "kira_ll_anomaly_verdict_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_ll_audit_entry_t) < 65536U,
               "kira_ll_audit_entry_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(struct kira_landlock_net_port_attr) == 16U,
               "kira_landlock_net_port_attr must match Linux UAPI 16-byte layout");
_Static_assert(sizeof(kira_ll_domain_t) >= 65536U,
               "kira_ll_domain_t (~304 KiB) exceeds 64 KiB stack limit; use kira_ll_domain_arena_*");
_Static_assert(sizeof(kira_ll_domain_t) <= KIRA_HUGEPAGE_SIZE,
               "kira_ll_domain_t must fit inside a 2 MiB MADV_HUGEPAGE arena");

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <fcntl.h>
#include <limits.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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

/*
 * Contract: kira_ll_ascii_tolower
 *   requires:   true.
 *   ensures:    returns ASCII lowercase byte for 'A'..'Z', otherwise returns c unchanged.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline unsigned char kira_ll_ascii_tolower(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z')
               ? (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'))
               : c;
}

/*
 * Contract: kira_ll_ieq_n
 *   requires:   a != NULL (when a_len > 0) and b is NUL-terminated.
 *   ensures:    returns true iff a[0..a_len) equals b ASCII case-insensitively.
 *   terminates: always (O(min(a_len, strlen(b)))).
 *   effects:    none (pure).
 */
static bool kira_ll_ieq_n(const char *a, size_t a_len, const char *b) {
    if (b == NULL || (a == NULL && a_len > 0U)) {
        return false;
    }
    size_t i = 0U;
    while (i < a_len && b[i] != '\0') {
        if (kira_ll_ascii_tolower((unsigned char)a[i]) !=
            kira_ll_ascii_tolower((unsigned char)b[i])) {
            return false;
        }
        ++i;
    }
    return (i == a_len) && (b[i] == '\0');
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
 * Contract: kira_ll_ruleset_is_well_formed_header
 *   requires:   rs may be NULL or point to a kira_ll_ruleset_t.
 *   ensures:    returns true iff rs != NULL, rs->valid is true, abi_version is
 *               within [KIRA_LL_ABI_MIN, KIRA_LL_ABI_MAX], and handled/scoped
 *               masks fit the ABI.
 *   terminates: always (O(1)).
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

/*
 * Contract: kira_ll_ruleset_is_well_formed
 *   requires:   rs may be NULL or point to a kira_ll_ruleset_t.
 *   ensures:    returns true iff header is well-formed and rule counts are
 *               within [0, KIRA_LL_MAX_PATH_RULES / KIRA_LL_MAX_NET_RULES].
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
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
 * ABI Bitmasks (Linux Landlock ABI v1..v9)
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
 * Strict ABI Negotiation & Fail-Closed Enforcement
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

    if (kira_ll_validate_ruleset(rs) != KIRA_LL_OK || kernel_abi < (int)KIRA_LL_ABI_MIN) {
        out_plan->status = KIRA_LL_ABI_STATUS_UNSUPPORTED;
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }

    bool refer_unsupported =
        ((rs->handled_fs & KIRA_LL_FS_REFER) != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V2);
    bool truncate_unsupported =
        ((rs->handled_fs & KIRA_LL_FS_TRUNCATE) != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V3);
    bool net_unsupported =
        (rs->handled_net != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V4);
    bool ioctl_unsupported =
        ((rs->handled_fs & KIRA_LL_FS_IOCTL_DEV) != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V5);
    bool scope_unsupported =
        (rs->scoped != 0ULL) && (kernel_abi < (int)KIRA_LL_ABI_V6);

    if (require_landlock && (refer_unsupported || truncate_unsupported ||
                             net_unsupported || ioctl_unsupported || scope_unsupported)) {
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
 *               backslashes, control bytes (0x01..0x1F, 0x7F), or percent-encoded
 *               NUL/separator/dot bytes ("%00", "%2e", "%2f", "%5c", case-insensitive),
 *               and strlen(out_buf) == *out_len < out_cap; on error, out_buf[0] = '\0'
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
            /* Reject percent-encoded NUL ("%00"), dot ("%2e"), slash ("%2f"),
             * and backslash ("%5c") smuggling bytes (case-insensitive). */
            if (uc == (unsigned char)'%' && p[1] != '\0' && p[2] != '\0') {
                unsigned char h1 = kira_ll_ascii_tolower((unsigned char)p[1]);
                unsigned char h2 = kira_ll_ascii_tolower((unsigned char)p[2]);
                if ((h1 == '0' && h2 == '0') ||
                    (h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                    (h1 == '5' && h2 == 'c')) {
                    out_buf[0] = '\0';
                    return KIRA_LL_ERR_INVALID_PATH;
                }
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
 *   ensures:    validates rs and scope_mask against rs->abi_version; rejects
 *               clearing scope_mask when handled_fs == 0 && handled_net == 0;
 *               updates rs->scoped only on KIRA_LL_OK.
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
        if (rs->handled_fs == 0ULL && rs->handled_net == 0ULL) {
            return KIRA_LL_ERR_ARGS;
        }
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
 *               rejects traversal/NUL/control bytes (symlink targets are rejected
 *               at enforcement time via kira_ll_open_confined_path), and merges or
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
    if ((rule_flags & ~KIRA_LL_RULE_FLAG_QUIET) != 0U) {
        return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
    }
    if (rs->abi_version < KIRA_LL_ABI_V8 &&
        (rule_flags & KIRA_LL_RULE_FLAG_QUIET) != 0U) {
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
    if (port == 0U || rights == 0ULL) {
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

/*
 * Contract: kira_ll_validate_ruleset
 *   requires:   rs may be NULL.
 *   ensures:    returns KIRA_LL_OK iff rs is non-NULL, valid, within ABI v1..v9,
 *               has at least one handled/scoped mask, has bounded rule counts,
 *               and every path/net rule passes normalization, port, flag, and
 *               right-mask checks; otherwise returns a negative KIRA_LL_ERR_*.
 *   terminates: always (bounded by KIRA_LL_MAX_PATH_RULES * KIRA_LL_MAX_PATH_LEN + KIRA_LL_MAX_NET_RULES).
 *   effects:    none (pure read-only).
 */
int kira_ll_validate_ruleset(const kira_ll_ruleset_t *rs) {
    if (rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if (!kira_ll_ruleset_is_well_formed_header(rs)) {
        return KIRA_LL_ERR_UNSUPPORTED_ABI;
    }
    if (rs->handled_fs == 0ULL && rs->handled_net == 0ULL && rs->scoped == 0ULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if (rs->path_rule_count > KIRA_LL_MAX_PATH_RULES ||
        rs->net_rule_count > KIRA_LL_MAX_NET_RULES) {
        return KIRA_LL_ERR_FULL;
    }

    char norm[KIRA_LL_MAX_PATH_LEN];
    for (size_t i = 0U; i < rs->path_rule_count; ++i) {
        const kira_ll_path_rule_t *pr = &rs->path_rules[i];
        if (pr->path_len == 0U || pr->path_len >= KIRA_LL_MAX_PATH_LEN) {
            return KIRA_LL_ERR_INVALID_PATH;
        }
        if (pr->path[0] != '/' || pr->path[pr->path_len] != '\0') {
            return KIRA_LL_ERR_INVALID_PATH;
        }
        if (memchr(pr->path, '\0', pr->path_len) != NULL) {
            return KIRA_LL_ERR_INVALID_PATH;
        }
        size_t norm_len = 0U;
        int rc = kira_ll_normalize_path(pr->path, norm, sizeof(norm), &norm_len);
        if (rc != KIRA_LL_OK) {
            return rc;
        }
        if (norm_len != pr->path_len || memcmp(norm, pr->path, norm_len + 1U) != 0) {
            return KIRA_LL_ERR_INVALID_PATH;
        }
        if (pr->allowed_access == 0ULL || (pr->allowed_access & ~rs->handled_fs) != 0ULL) {
            return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
        }
        if ((pr->rule_flags & ~KIRA_LL_RULE_FLAG_QUIET) != 0U) {
            return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
        }
        if (rs->abi_version < KIRA_LL_ABI_V8 &&
            (pr->rule_flags & KIRA_LL_RULE_FLAG_QUIET) != 0U) {
            return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
        }
    }

    for (size_t i = 0U; i < rs->net_rule_count; ++i) {
        const kira_ll_net_rule_t *nr = &rs->net_rules[i];
        if (nr->port == 0U) {
            return KIRA_LL_ERR_ARGS;
        }
        if (nr->allowed_access == 0ULL || (nr->allowed_access & ~rs->handled_net) != 0ULL) {
            return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
        }
    }

    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Core Policy Evaluation (Ancestor Union Match & Port Match)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_path_is_canonical_rule
 *   requires:   path != NULL if len > 0.
 *   ensures:    returns true iff path[0..len) is NUL-terminated at path[len],
 *               starts with '/', has no trailing slash (except "/"), no repeated
 *               slashes, no embedded NUL/control/DEL/backslash bytes, no
 *               percent-encoded "%00"/"%2e"/"%2f"/"%5c" bytes (case-insensitive),
 *               and no '.' or '..' path segments.
 *   terminates: always (linear scan of len bytes).
 *   effects:    none (pure).
 */
static bool kira_ll_path_is_canonical_rule(const char *path, size_t len) {
    if (path == NULL || len == 0U || len >= KIRA_LL_MAX_PATH_LEN) {
        return false;
    }
    if (path[0] != '/' || path[len] != '\0') {
        return false;
    }
    if (len > 1U && path[len - 1U] == '/') {
        return false;
    }
    if (memchr(path, '\0', len) != NULL) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char uc = (unsigned char)path[i];
        if (uc < 0x20U || uc == 0x7FU || uc == (unsigned char)'\\') {
            return false;
        }
        if (uc == (unsigned char)'%' && (i + 2U) < len) {
            unsigned char h1 = kira_ll_ascii_tolower((unsigned char)path[i + 1U]);
            unsigned char h2 = kira_ll_ascii_tolower((unsigned char)path[i + 2U]);
            if ((h1 == '0' && h2 == '0') ||
                (h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                (h1 == '5' && h2 == 'c')) {
                return false;
            }
        }
        if (uc == (unsigned char)'/') {
            if ((i + 1U) < len && path[i + 1U] == '/') {
                return false;
            }
            if ((i + 1U) < len &&
                path[i + 1U] == '.' &&
                ((i + 2U) == len || path[i + 2U] == '/')) {
                return false;
            }
            if ((i + 2U) < len &&
                path[i + 1U] == '.' &&
                path[i + 2U] == '.' &&
                ((i + 3U) == len || path[i + 3U] == '/')) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: kira_ll_check_path
 *   requires:   rs and target_path may be NULL (fail-closed).
 *   ensures:    returns KIRA_LL_DENY_INVALID for malformed rulesets/paths or
 *               corrupted path rules; returns KIRA_LL_DENY_TRAVERSAL for '..'
 *               traversal; returns KIRA_LL_ALLOW iff every handled requested
 *               right is covered by the union of matching ancestor rules.
 *   terminates: path normalization + at most KIRA_LL_MAX_PATH_RULES iterations.
 *   effects:    none (pure read-only).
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

    if (rs->path_rule_count > KIRA_LL_MAX_PATH_RULES) {
        return KIRA_LL_DENY_INVALID;
    }

    /* Accumulate union of allowed_access across all matching ancestor rules
     * (Linux kernel Landlock LSM union semantics within a single ruleset). */
    uint64_t allowed = 0ULL;
    for (size_t i = 0; i < rs->path_rule_count; ++i) {
        const kira_ll_path_rule_t *rule = &rs->path_rules[i];
        if (!kira_ll_path_is_canonical_rule(rule->path, rule->path_len)) {
            return KIRA_LL_DENY_INVALID;
        }
        if (kira_ll_is_ancestor(rule->path, rule->path_len, norm, norm_len)) {
            allowed |= (rule->allowed_access & rs->handled_fs);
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
    if (port == 0U || rs->net_rule_count > KIRA_LL_MAX_NET_RULES) {
        return KIRA_LL_DENY_INVALID;
    }

    for (size_t i = 0; i < rs->net_rule_count; ++i) {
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
    int val_rc = kira_ll_validate_ruleset(rs);
    if (val_rc != KIRA_LL_OK) {
        return val_rc;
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
 *   effects:    none (pure read-only).
 */
kira_ll_decision_t kira_ll_domain_check_path(const kira_ll_domain_t *dom,
                                             const char *target_path,
                                             uint64_t req_rights) {
    if (dom == NULL || target_path == NULL || req_rights == 0ULL ||
        dom->layer_count > KIRA_LL_MAX_DOMAIN_LAYERS) {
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

    for (size_t i = 0; i < dom->layer_count; ++i) {
        kira_ll_decision_t dec = kira_ll_check_path(&dom->layers[i], norm, req_rights);
        if (dec != KIRA_LL_ALLOW) {
            return dec;
        }
    }
    return KIRA_LL_ALLOW;
}

/*
 * Contract: kira_ll_domain_check_net
 *   requires:   dom != NULL && dom->layer_count <= KIRA_LL_MAX_DOMAIN_LAYERS.
 *   ensures:    evaluates stacked rulesets in dom; returns DENY_INVALID on malformed state,
 *               ALLOW iff every handling layer allows, else DENY.
 *   terminates: always (bounded by KIRA_LL_MAX_DOMAIN_LAYERS * KIRA_LL_MAX_NET_RULES).
 *   effects:    none (pure read-only).
 */
kira_ll_decision_t kira_ll_domain_check_net(const kira_ll_domain_t *dom,
                                            uint16_t port,
                                            uint64_t req_rights) {
    if (dom == NULL || req_rights == 0ULL ||
        dom->layer_count > KIRA_LL_MAX_DOMAIN_LAYERS) {
        return KIRA_LL_DENY_INVALID;
    }

    for (size_t i = 0; i < dom->layer_count; ++i) {
        kira_ll_decision_t dec = kira_ll_check_net(&dom->layers[i], port, req_rights);
        if (dec != KIRA_LL_ALLOW) {
            return dec;
        }
    }
    return KIRA_LL_ALLOW;
}

/*
 * Contract: kira_ll_domain_arena_init
 *   requires:   arena != NULL.
 *   ensures:    allocates a 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc_tier
 *               (KIRA_HUGE_TIER_2M), zero-initializes arena->dom (~304 KiB),
 *               and returns KIRA_LL_OK; on error zeroes *arena and returns
 *               KIRA_LL_ERR_ARGS or KIRA_LL_ERR_BUFSIZE.
 *   terminates: always (O(1) mmap + madvise).
 *   effects:    allocates 2 MiB HugePage-advised mapping and writes *arena.
 */
int kira_ll_domain_arena_init(kira_ll_domain_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));

    kira_huge_buf_t buf = { 0 };
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&buf);
        return KIRA_LL_ERR_BUFSIZE;
    }

    arena->arena_ptr = buf.ptr;
    arena->arena_mapped_len = buf.mapped_len;
    arena->arena_hugepage = buf.hugepage_hint;
    arena->dom = (kira_ll_domain_t *)buf.ptr;
    /* buf.ptr is already zero-initialized by kira_huge_alloc_tier(..., true, ...). */
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_domain_arena_free
 *   requires:   arena == NULL or initialized kira_ll_domain_arena_t.
 *   ensures:    unmaps/frees the 2 MiB MADV_HUGEPAGE arena and zeroes *arena.
 *   terminates: always (O(1)).
 *   effects:    releases arena mapping/memory and clears *arena.
 */
void kira_ll_domain_arena_free(kira_ll_domain_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_buf_t buf;
    buf.ptr = arena->arena_ptr;
    buf.mapped_len = arena->arena_mapped_len;
    buf.hugepage_hint = arena->arena_hugepage;
    kira_huge_free(&buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_ll_domain_arena_valid
 *   requires:   arena may be NULL.
 *   ensures:    returns true iff arena != NULL, dom != NULL, arena_ptr == dom,
 *               and mapped_len (when non-zero) satisfies kira_huge_truss_buf_valid
 *               for KIRA_HUGEPAGE_SIZE (2 MiB aligned and covers kira_ll_domain_t).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
bool kira_ll_domain_arena_valid(const kira_ll_domain_arena_t *arena) {
    if (arena == NULL || arena->dom == NULL || arena->arena_ptr == NULL) {
        return false;
    }
    if (arena->arena_ptr != (const void *)arena->dom) {
        return false;
    }
    if (arena->arena_mapped_len > 0U) {
        kira_huge_buf_t buf;
        buf.ptr = arena->arena_ptr;
        buf.mapped_len = arena->arena_mapped_len;
        buf.hugepage_hint = arena->arena_hugepage;
        if (!kira_huge_truss_buf_valid(&buf, KIRA_HUGEPAGE_SIZE) ||
            arena->arena_mapped_len < sizeof(kira_ll_domain_t)) {
            return false;
        }
    } else if (!kira_huge_truss_range_valid(arena->arena_ptr, sizeof(kira_ll_domain_t))) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_ll_domain_arena_get
 *   requires:   arena may be NULL.
 *   ensures:    returns arena->dom iff kira_ll_domain_arena_valid(arena), else NULL.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
kira_ll_domain_t *kira_ll_domain_arena_get(kira_ll_domain_arena_t *arena) {
    return kira_ll_domain_arena_valid(arena) ? arena->dom : NULL;
}

/*
 * Contract: kira_ll_domain_arena_reset
 *   requires:   arena != NULL.
 *   ensures:    re-zeroes *arena->dom in place without unmapping the 2 MiB arena;
 *               returns KIRA_LL_OK if valid, else KIRA_LL_ERR_ARGS.
 *   terminates: always (O(1)).
 *   effects:    zeroes *arena->dom on KIRA_LL_OK.
 */
int kira_ll_domain_arena_reset(kira_ll_domain_arena_t *arena) {
    if (!kira_ll_domain_arena_valid(arena)) {
        return KIRA_LL_ERR_ARGS;
    }
    kira_ll_domain_init(arena->dom);
    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Declarative Policy Compiler (DSL -> kira_ll_ruleset_t)
 * -------------------------------------------------------------------------- */

typedef struct {
    char     name[24];
    uint64_t mask;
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

/*
 * Contract: kira_ll_parse_fs_rights_expr
 *   requires:   expr != NULL (when len > 0) and out_mask != NULL.
 *   ensures:    parses '|'/',' separated FS right tokens into *out_mask on KIRA_LL_OK.
 *   terminates: always (linear scan of expr).
 *   effects:    writes *out_mask on KIRA_LL_OK.
 */
static int kira_ll_parse_fs_rights_expr(const char *expr, size_t len, uint64_t *out_mask) {
    if (out_mask == NULL || (expr == NULL && len > 0U)) {
        return KIRA_LL_ERR_ARGS;
    }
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

/*
 * Contract: kira_ll_parse_net_rights_expr
 *   requires:   expr != NULL (when len > 0) and out_mask != NULL.
 *   ensures:    parses '|'/',' separated network right tokens into *out_mask on KIRA_LL_OK.
 *   terminates: always (linear scan of expr).
 *   effects:    writes *out_mask on KIRA_LL_OK.
 */
static int kira_ll_parse_net_rights_expr(const char *expr, size_t len, uint64_t *out_mask) {
    if (out_mask == NULL || (expr == NULL && len > 0U)) {
        return KIRA_LL_ERR_ARGS;
    }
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

/*
 * Contract: kira_ll_parse_scope_expr
 *   requires:   expr != NULL (when len > 0) and out_mask != NULL.
 *   ensures:    parses '|'/',' separated IPC scope tokens into *out_mask on KIRA_LL_OK.
 *   terminates: always (linear scan of expr).
 *   effects:    writes *out_mask on KIRA_LL_OK.
 */
static int kira_ll_parse_scope_expr(const char *expr, size_t len, uint64_t *out_mask) {
    if (out_mask == NULL || (expr == NULL && len > 0U)) {
        return KIRA_LL_ERR_ARGS;
    }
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

/*
 * Contract: kira_ll_parse_u32
 *   requires:   s != NULL (when len > 0) and out_val != NULL.
 *   ensures:    returns true iff s[0..len) is a non-empty decimal uint32_t, storing it in *out_val.
 *   terminates: always (linear scan of len chars).
 *   effects:    writes *out_val on true.
 */
static bool kira_ll_parse_u32(const char *s, size_t len, uint32_t *out_val) {
    if (out_val == NULL || s == NULL || len == 0U) {
        return false;
    }
    uint64_t acc = 0ULL;
    for (size_t i = 0; i < len; ++i) {
        unsigned char uc = (unsigned char)s[i];
        if (uc < (unsigned char)'0' || uc > (unsigned char)'9') {
            return false;
        }
        uint64_t digit = (uint64_t)(uc - (unsigned char)'0');
        if (acc > (0xFFFFFFFFULL - digit) / 10ULL) {
            return false;
        }
        acc = acc * 10ULL + digit;
    }
    *out_val = (uint32_t)acc;
    return true;
}

/*
 * Contract: kira_ll_next_token
 *   requires:   line != NULL (when line_len > 0), cursor != NULL, tok_out != NULL.
 *   ensures:    advances *cursor past whitespace and returns next token length (0 at EOL/'#').
 *   terminates: always (bounded by line_len).
 *   effects:    updates *cursor and *tok_out.
 */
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
    if (out_error_line != NULL) {
        *out_error_line = 0U;
    }
    if (out_rs != NULL) {
        memset(out_rs, 0, sizeof(*out_rs));
    }
    if (policy_text == NULL || out_rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }

    kira_huge_buf_t arena = { 0 };
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena);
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
                !kira_ll_parse_u32(t_port, l_port, &port_u32) ||
                port_u32 == 0U || port_u32 > 65535U) {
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

/*
 * Contract: kira_ll_format_flags
 *   requires:   table != NULL (when table_len > 0), buf != NULL, buf_cap > 0.
 *   ensures:    writes '|'-delimited matching flag names or "none" into buf on KIRA_LL_OK.
 *   terminates: always (bounded by table_len).
 *   effects:    writes buf.
 */
static int kira_ll_format_flags(uint64_t rights,
                                const kira_ll_flag_entry_t *table,
                                size_t table_len,
                                char *buf,
                                size_t buf_cap) {
    if (buf == NULL || buf_cap == 0U || (table == NULL && table_len > 0U)) {
        return KIRA_LL_ERR_ARGS;
    }
    buf[0] = '\0';

    size_t pos = 0U;
    bool first = true;

    for (size_t i = 0; i < table_len; ++i) {
        if ((rights & table[i].mask) != 0ULL) {
            const char *name = table[i].name;
            size_t name_len = strlen(name);
            size_t sep = first ? 0U : 1U;
            if (pos >= buf_cap || name_len > SIZE_MAX - sep ||
                (name_len + sep) >= (buf_cap - pos)) {
                buf[0] = '\0';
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
            buf[0] = '\0';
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

/*
 * Contract: kira_ll_build_capsule_tcp_policy
 *   requires:   handled_access_net_out != NULL; count == 0 || rules != NULL.
 *   ensures:    validates TCP rules and populates *handled_access_net_out for ABI >= v4 (0 if < v4).
 *   terminates: always (bounded by KIRA_LL_MAX_CAPSULE_TCP_RULES).
 *   effects:    writes *handled_access_net_out.
 */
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

        static const char KIRA_LL_BLOCKED_WRITABLE_ROOTS[][8] = {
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
 * Landlock ABI v7-v9 Delta
 * -------------------------------------------------------------------------- */

#ifndef KIRA_LL_RESTRICT_LOG_SAME_EXEC_OFF
#define KIRA_LL_RESTRICT_LOG_SAME_EXEC_OFF  (1U << 0) /* ABI v7 */
#endif
#ifndef KIRA_LL_RESTRICT_LOG_SUBDOMAINS_OFF
#define KIRA_LL_RESTRICT_LOG_SUBDOMAINS_OFF (1U << 2) /* ABI v7 */
#endif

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
 * Contract: kira_ll_select_restrict_flags_ex
 *   requires:   true.
 *   ensures:    returns feature-gated landlock_restrict_self(2) flags:
 *               - ABI v7 logging flags (LOG_NEW_EXEC_ON, LOG_SAME_EXEC_OFF,
 *                 LOG_SUBDOMAINS_OFF) only when effective_abi >= KIRA_LL_ABI_V7
 *               - ABI v8 LANDLOCK_RESTRICT_SELF_TSYNC only when effective_abi >= KIRA_LL_ABI_V8.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
uint32_t kira_ll_select_restrict_flags_ex(uint32_t effective_abi,
                                          bool debug_audit,
                                          bool log_same_exec_off,
                                          bool log_subdomains_off,
                                          bool tsync) {
    uint32_t flags = 0U;
    if (effective_abi >= KIRA_LL_ABI_V7) {
        if (debug_audit) {
            flags |= KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON;
        }
        if (log_same_exec_off) {
            flags |= KIRA_LL_RESTRICT_LOG_SAME_EXEC_OFF;
        }
        if (log_subdomains_off) {
            flags |= KIRA_LL_RESTRICT_LOG_SUBDOMAINS_OFF;
        }
    }
    if (tsync && effective_abi >= KIRA_LL_ABI_V8) {
        flags |= LANDLOCK_RESTRICT_SELF_TSYNC;
    }
    return flags;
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
    if ((effective_flags & ~KIRA_LL_RULE_FLAG_QUIET) != 0U) {
        return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
    }

    return kira_ll_add_path_rule_impl(rs, path, rights, effective_flags);
}

/*
 * Contract: kira_ll_w29_selftest
 *   requires:   true.
 *   ensures:    returns KIRA_LL_OK iff ABI v6..v9 restrict flags, QUIET masking, and plan clamping checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    allocates and frees a 2 MiB MADV_HUGEPAGE arena.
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

    /* 2. Verify KIRA_LL_RULE_FLAG_QUIET masking on v6/v7 vs preservation on v8/v9 inside 2 MiB HugePage arena */
    kira_huge_buf_t arena = { 0 };
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena);
        return -99;
    }
    kira_ll_ruleset_t *rs_pool = (kira_ll_ruleset_t *)arena.ptr;
    (void)kira_ll_ruleset_init_at(&rs_pool[0], KIRA_LL_ABI_V6);
    (void)kira_ll_ruleset_init_at(&rs_pool[1], KIRA_LL_ABI_V7);
    (void)kira_ll_ruleset_init_at(&rs_pool[2], KIRA_LL_ABI_V8);
    (void)kira_ll_ruleset_init_at(&rs_pool[3], KIRA_LL_ABI_V9);
#define rs_v6 (rs_pool[0])
#define rs_v7 (rs_pool[1])
#define rs_v8 (rs_pool[2])
#define rs_v9 (rs_pool[3])

    if (!rs_v6.valid || !rs_v7.valid || !rs_v8.valid || !rs_v9.valid) {
        { kira_huge_free(&arena); return -6; }
    }

    if (kira_ll_add_path_rule_ex(&rs_v6, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v6.path_rule_count != 1U ||
        (rs_v6.path_rules[0].rule_flags & KIRA_LL_RULE_FLAG_QUIET) != 0U) {
        { kira_huge_free(&arena); return -7; }
    }
    if (kira_ll_add_path_rule_ex(&rs_v7, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v7.path_rule_count != 1U ||
        (rs_v7.path_rules[0].rule_flags & KIRA_LL_RULE_FLAG_QUIET) != 0U) {
        { kira_huge_free(&arena); return -8; }
    }
    if (kira_ll_add_path_rule_ex(&rs_v8, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v8.path_rule_count != 1U ||
        rs_v8.path_rules[0].rule_flags != KIRA_LL_RULE_FLAG_QUIET) {
        { kira_huge_free(&arena); return -9; }
    }
    if (kira_ll_add_path_rule_ex(&rs_v9, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        rs_v9.path_rule_count != 1U ||
        rs_v9.path_rules[0].rule_flags != KIRA_LL_RULE_FLAG_QUIET) {
        { kira_huge_free(&arena); return -10; }
    }

    if (kira_ll_check_path(&rs_v8, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW ||
        kira_ll_check_path(&rs_v9, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW) {
        { kira_huge_free(&arena); return -11; }
    }

    /* 3. Verify enforcement plan negotiation across v6..v9 + future v10 clamp */
    kira_ll_abi_plan_t plan;
    if (kira_ll_prepare_enforcement(&rs_v9, 6, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V6 ||
        kira_ll_select_restrict_flags(plan.effective_abi, true) != 0U) {
        { kira_huge_free(&arena); return -12; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 7, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V7 ||
        kira_ll_select_restrict_flags(plan.effective_abi, true) != KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON) {
        { kira_huge_free(&arena); return -13; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 8, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V8) {
        { kira_huge_free(&arena); return -14; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 9, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V9) {
        { kira_huge_free(&arena); return -15; }
    }
    if (kira_ll_prepare_enforcement(&rs_v9, 10, true, &plan) != KIRA_LL_OK ||
        plan.effective_abi != KIRA_LL_ABI_V9) {
        { kira_huge_free(&arena); return -16; }
    }

    kira_huge_free(&arena);
    return KIRA_LL_OK;
}
#undef rs_v6
#undef rs_v7
#undef rs_v8
#undef rs_v9

/* --------------------------------------------------------------------------
 * Kira-LanGate:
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
    static const char KIRA_LL_SSRF_REJECT_CASES[][24] = {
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

/* --------------------------------------------------------------------------
 * 0-Float INT8 Landlock LSM Policy Risk Scorer
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_risk_clamp_i8
 *   requires:   true.
 *   ensures:    returns val clamped to [0, 100] as int8_t.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static int8_t kira_ll_risk_clamp_i8(int32_t val) {
    if (val <= 0) {
        return 0;
    }
    if (val >= 100) {
        return 100;
    }
    return (int8_t)val;
}

/*
 * Contract: kira_ll_risk_band
 *   requires:   score in [0, 100].
 *   ensures:    maps integer score to LOW/MODERATE/HIGH/CRITICAL band.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_ll_risk_level_t kira_ll_risk_band(int8_t score) {
    if (score >= 75) {
        return KIRA_LL_RISK_CRITICAL;
    }
    if (score >= 50) {
        return KIRA_LL_RISK_HIGH;
    }
    if (score >= 25) {
        return KIRA_LL_RISK_MODERATE;
    }
    return KIRA_LL_RISK_LOW;
}

/*
 * Contract: kira_ll_score_ruleset_risk
 *   requires:   out_report != NULL.
 *   ensures:    evaluates rs using 0-float INT8 arithmetic; sets score in [0, 100],
 *               risk level, and finding flags; fails closed (score=100, CRITICAL)
 *               if rs is NULL or fails kira_ll_validate_ruleset.
 *   terminates: always (bounded by KIRA_LL_MAX_PATH_RULES + KIRA_LL_MAX_NET_RULES).
 *   effects:    writes *out_report.
 */
int kira_ll_score_ruleset_risk(const kira_ll_ruleset_t *rs,
                               kira_ll_risk_report_t *out_report) {
    if (out_report == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(out_report, 0, sizeof(*out_report));

    int val_rc = kira_ll_validate_ruleset(rs);
    if (val_rc != KIRA_LL_OK) {
        out_report->score = 100;
        out_report->level = KIRA_LL_RISK_CRITICAL;
        out_report->flags = KIRA_LL_RISK_FLAG_INVALID_RULESET;
        return val_rc;
    }

    static const struct {
        char    path[8];
        uint8_t len;
    } KIRA_LL_RISK_SENSITIVE_ROOTS[] = {
        { "/etc",  4U },
        { "/proc", 5U },
        { "/sys",  4U },
        { "/dev",  4U },
        { "/boot", 5U }
    };
    const size_t sensitive_count =
        sizeof(KIRA_LL_RISK_SENSITIVE_ROOTS) / sizeof(KIRA_LL_RISK_SENSITIVE_ROOTS[0]);

    const uint64_t write_mask =
        KIRA_LL_FS_WRITE_FILE | KIRA_LL_FS_REMOVE_DIR | KIRA_LL_FS_REMOVE_FILE |
        KIRA_LL_FS_MAKE_CHAR | KIRA_LL_FS_MAKE_DIR | KIRA_LL_FS_MAKE_REG |
        KIRA_LL_FS_MAKE_SOCK | KIRA_LL_FS_MAKE_FIFO | KIRA_LL_FS_MAKE_BLOCK |
        KIRA_LL_FS_MAKE_SYM | KIRA_LL_FS_REFER | KIRA_LL_FS_TRUNCATE |
        KIRA_LL_FS_IOCTL_DEV;

    int32_t acc = 0;

    for (size_t i = 0U; i < rs->path_rule_count; ++i) {
        const kira_ll_path_rule_t *pr = &rs->path_rules[i];
        uint64_t allowed = pr->allowed_access;

        if (pr->path_len == 1U && pr->path[0] == '/') {
            if (out_report->root_rule_count < UINT16_MAX) {
                ++out_report->root_rule_count;
            }
            if ((allowed & write_mask) != 0ULL) {
                out_report->flags |= KIRA_LL_RISK_FLAG_ROOT_WRITE;
                acc += 45;
            }
            if ((allowed & KIRA_LL_FS_EXECUTE) != 0ULL) {
                out_report->flags |= KIRA_LL_RISK_FLAG_ROOT_EXEC;
                acc += 25;
            } else if ((allowed & (KIRA_LL_FS_READ_FILE | KIRA_LL_FS_READ_DIR)) != 0ULL) {
                acc += 5;
            }
        }

        for (size_t s = 0U; s < sensitive_count; ++s) {
            if (kira_ll_is_ancestor(KIRA_LL_RISK_SENSITIVE_ROOTS[s].path,
                                    KIRA_LL_RISK_SENSITIVE_ROOTS[s].len,
                                    pr->path, pr->path_len) &&
                (allowed & write_mask) != 0ULL) {
                out_report->flags |= KIRA_LL_RISK_FLAG_SENSITIVE_WRITE;
                if (out_report->sensitive_path_count < UINT16_MAX) {
                    ++out_report->sensitive_path_count;
                }
                acc += 30;
                break;
            }
        }

        if ((allowed & KIRA_LL_FS_WRITE_FILE) != 0ULL &&
            (allowed & KIRA_LL_FS_EXECUTE) != 0ULL) {
            out_report->flags |= KIRA_LL_RISK_FLAG_RWX_RULE;
            if (out_report->rwx_rule_count < UINT16_MAX) {
                ++out_report->rwx_rule_count;
            }
            acc += 20;
        }

        if ((allowed & KIRA_LL_FS_IOCTL_DEV) != 0ULL) {
            out_report->flags |= KIRA_LL_RISK_FLAG_IOCTL_DEV;
            acc += 15;
        }
    }

    if (rs->abi_version < KIRA_LL_ABI_V4 || rs->handled_net == 0ULL) {
        out_report->flags |= KIRA_LL_RISK_FLAG_NET_UNSCOPED;
        acc += 15;
    } else {
        for (size_t i = 0U; i < rs->net_rule_count; ++i) {
            const kira_ll_net_rule_t *nr = &rs->net_rules[i];
            if ((nr->allowed_access & KIRA_LL_NET_BIND_TCP) != 0ULL && nr->port < 1024U) {
                out_report->flags |= KIRA_LL_RISK_FLAG_NET_PRIV_BIND;
                if (out_report->net_priv_bind_count < UINT16_MAX) {
                    ++out_report->net_priv_bind_count;
                }
                acc += 15;
            }
        }
        if (rs->net_rule_count > 8U) {
            out_report->flags |= KIRA_LL_RISK_FLAG_NET_WIDE_EGRESS;
            acc += 10;
        }
    }

    if (rs->abi_version < KIRA_LL_ABI_V6 || rs->scoped != KIRA_LL_ABI_V6_SCOPE_MASK) {
        out_report->flags |= KIRA_LL_RISK_FLAG_NO_IPC_SCOPE;
        acc += 10;
    }

    out_report->score = kira_ll_risk_clamp_i8(acc);
    out_report->level = kira_ll_risk_band(out_report->score);
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_score_domain_risk
 *   requires:   out_report != NULL.
 *   ensures:    scores each layer of dom via 0-float INT8 scorer and selects the
 *               minimum-risk layer (reflecting monotonic Landlock intersection);
 *               fails closed (score=100, CRITICAL) on NULL/empty/invalid domain.
 *   terminates: always (bounded by KIRA_LL_MAX_DOMAIN_LAYERS).
 *   effects:    writes *out_report.
 */
int kira_ll_score_domain_risk(const kira_ll_domain_t *dom,
                              kira_ll_risk_report_t *out_report) {
    if (out_report == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(out_report, 0, sizeof(*out_report));

    if (dom == NULL || dom->layer_count == 0U ||
        dom->layer_count > KIRA_LL_MAX_DOMAIN_LAYERS) {
        out_report->score = 100;
        out_report->level = KIRA_LL_RISK_CRITICAL;
        out_report->flags = KIRA_LL_RISK_FLAG_INVALID_RULESET;
        return (dom == NULL || dom->layer_count == 0U)
                   ? KIRA_LL_ERR_ARGS
                   : KIRA_LL_ERR_FULL;
    }

    kira_ll_risk_report_t best;
    memset(&best, 0, sizeof(best));
    best.score = 101;

    for (size_t i = 0U; i < dom->layer_count; ++i) {
        kira_ll_risk_report_t layer_rep;
        int rc = kira_ll_score_ruleset_risk(&dom->layers[i], &layer_rep);
        if (rc != KIRA_LL_OK) {
            *out_report = layer_rep;
            return rc;
        }
        if (layer_rep.score < best.score) {
            best = layer_rep;
        }
    }

    *out_report = best;
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_risk_selftest
 *   requires:   true.
 *   ensures:    returns KIRA_LL_OK iff 0-float INT8 risk scorer and deep ABI v1..v9
 *               validation checks pass inside a 2 MiB MADV_HUGEPAGE arena.
 *   terminates: always (fixed finite sequence).
 *   effects:    allocates and frees a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_ll_risk_selftest(void) {
    kira_huge_buf_t arena = { 0 };
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena);
        return -1;
    }

    kira_ll_ruleset_t *pool = (kira_ll_ruleset_t *)arena.ptr;
    kira_ll_risk_report_t rep;

    /* 1. Strict low-risk ABI v9 ruleset */
    if (kira_ll_ruleset_init_at(&pool[0], KIRA_LL_ABI_V9) != KIRA_LL_OK ||
        kira_ll_add_path_rule_ex(&pool[0], "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        kira_ll_add_path_rule(&pool[0], "/tmp/work", KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) != KIRA_LL_OK ||
        kira_ll_add_net_rule(&pool[0], 443U, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_OK) {
        kira_huge_free(&arena);
        return -2;
    }
    if (kira_ll_score_ruleset_risk(&pool[0], &rep) != KIRA_LL_OK ||
        rep.level != KIRA_LL_RISK_LOW || rep.score != 0 || rep.flags != 0U) {
        kira_huge_free(&arena);
        return -3;
    }

    /* 2. Overly permissive root RWX + sensitive write + privileged bind -> CRITICAL */
    if (kira_ll_ruleset_init_at(&pool[1], KIRA_LL_ABI_V6) != KIRA_LL_OK ||
        kira_ll_add_path_rule(&pool[1], "/", KIRA_LL_FS_RW) != KIRA_LL_OK ||
        kira_ll_add_path_rule(&pool[1], "/etc", KIRA_LL_FS_WRITE_FILE) != KIRA_LL_OK ||
        kira_ll_add_net_rule(&pool[1], 80U, KIRA_LL_NET_BIND_TCP) != KIRA_LL_OK) {
        kira_huge_free(&arena);
        return -4;
    }
    if (kira_ll_score_ruleset_risk(&pool[1], &rep) != KIRA_LL_OK ||
        rep.level != KIRA_LL_RISK_CRITICAL || rep.score != 100 ||
        (rep.flags & KIRA_LL_RISK_FLAG_ROOT_WRITE) == 0U ||
        (rep.flags & KIRA_LL_RISK_FLAG_ROOT_EXEC) == 0U ||
        (rep.flags & KIRA_LL_RISK_FLAG_RWX_RULE) == 0U ||
        (rep.flags & KIRA_LL_RISK_FLAG_SENSITIVE_WRITE) == 0U ||
        (rep.flags & KIRA_LL_RISK_FLAG_NET_PRIV_BIND) == 0U) {
        kira_huge_free(&arena);
        return -5;
    }

    /* 3. Unscoped ABI v3 ruleset with RWX rule */
    if (kira_ll_ruleset_init_at(&pool[2], KIRA_LL_ABI_V3) != KIRA_LL_OK ||
        kira_ll_add_path_rule(&pool[2], "/tmp/bin", KIRA_LL_FS_WRITE_FILE | KIRA_LL_FS_EXECUTE) != KIRA_LL_OK) {
        kira_huge_free(&arena);
        return -6;
    }
    if (kira_ll_score_ruleset_risk(&pool[2], &rep) != KIRA_LL_OK ||
        (rep.flags & KIRA_LL_RISK_FLAG_NET_UNSCOPED) == 0U ||
        (rep.flags & KIRA_LL_RISK_FLAG_NO_IPC_SCOPE) == 0U ||
        (rep.flags & KIRA_LL_RISK_FLAG_RWX_RULE) == 0U ||
        rep.rwx_rule_count != 1U) {
        kira_huge_free(&arena);
        return -7;
    }

    /* 4. Domain stacking reduces risk monotonically (via 2 MiB MADV_HUGEPAGE domain arena) */
    kira_ll_domain_arena_t dom_arena = { 0 };
    if (kira_ll_domain_arena_init(&dom_arena) != KIRA_LL_OK ||
        !kira_ll_domain_arena_valid(&dom_arena) ||
        kira_ll_domain_arena_get(&dom_arena) == NULL) {
        kira_ll_domain_arena_free(&dom_arena);
        kira_huge_free(&arena);
        return -8;
    }
    kira_ll_domain_t *dom = kira_ll_domain_arena_get(&dom_arena);
    if (kira_ll_domain_push_ruleset(dom, &pool[1]) != KIRA_LL_OK ||
        kira_ll_domain_push_ruleset(dom, &pool[0]) != KIRA_LL_OK ||
        kira_ll_score_domain_risk(dom, &rep) != KIRA_LL_OK ||
        rep.level != KIRA_LL_RISK_LOW || rep.score != 0 ||
        kira_ll_domain_arena_reset(&dom_arena) != KIRA_LL_OK ||
        dom->layer_count != 0U) {
        kira_ll_domain_arena_free(&dom_arena);
        kira_huge_free(&arena);
        return -8;
    }
    kira_ll_domain_arena_free(&dom_arena);
    if (kira_ll_domain_arena_valid(&dom_arena) ||
        kira_ll_domain_arena_get(&dom_arena) != NULL) {
        kira_huge_free(&arena);
        return -8;
    }

    /* 5. Corrupted ruleset fails closed in validation and risk scorer */
    pool[3] = pool[0];
    pool[3].path_rules[0].path[1] = '.';
    pool[3].path_rules[0].path[2] = '.';
    pool[3].path_rules[0].path[3] = '\0';
    pool[3].path_rules[0].path_len = 3U;
    if (kira_ll_validate_ruleset(&pool[3]) == KIRA_LL_OK ||
        kira_ll_score_ruleset_risk(&pool[3], &rep) == KIRA_LL_OK ||
        rep.score != 100 || rep.level != KIRA_LL_RISK_CRITICAL ||
        (rep.flags & KIRA_LL_RISK_FLAG_INVALID_RULESET) == 0U) {
        kira_huge_free(&arena);
        return -9;
    }

    kira_huge_free(&arena);
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_hugepage_init_selftest
 *   requires:   true.
 *   ensures:    returns KIRA_LL_OK iff 2 MiB MADV_HUGEPAGE ruleset init, ABI v1..v9
 *               validation, path normalization, policy parser, formatter,
 *               fail-closed evaluation, and INT8 risk scorer selftests pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    allocates and frees a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_ll_hugepage_init_selftest(void) {
    if (kira_ll_ruleset_init_at(NULL, KIRA_LL_ABI_V8) != KIRA_LL_ERR_ARGS) {
        return -1;
    }

    kira_huge_buf_t arena = { 0 };
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena);
        return -2;
    }
    kira_ll_ruleset_t *rs = (kira_ll_ruleset_t *)arena.ptr;
    if (kira_ll_ruleset_init_at(rs, 0U) != KIRA_LL_ERR_UNSUPPORTED_ABI || rs->valid) {
        kira_huge_free(&arena);
        return -3;
    }
    if (kira_ll_ruleset_init_at(rs, KIRA_LL_ABI_V9) != KIRA_LL_OK || !rs->valid) {
        kira_huge_free(&arena);
        return -4;
    }
    if (kira_ll_add_path_rule_ex(rs, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) != KIRA_LL_OK ||
        kira_ll_check_path(rs, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW) {
        kira_huge_free(&arena);
        return -5;
    }
    if (kira_ll_add_path_rule_ex(rs, "/tmp", KIRA_LL_FS_RO, 0x80000000U) != KIRA_LL_ERR_UNSUPPORTED_RIGHT) {
        kira_huge_free(&arena);
        return -6;
    }
    if (kira_ll_add_net_rule(rs, 0U, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_ERR_ARGS ||
        kira_ll_check_net(rs, 0U, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_DENY_INVALID) {
        kira_huge_free(&arena);
        return -7;
    }
    if (kira_ll_validate_ruleset(rs) != KIRA_LL_OK) {
        kira_huge_free(&arena);
        return -8;
    }

    /* Negative/regression checks: path normalization control bytes, traversal, empty/relative */
    char norm_buf[KIRA_LL_MAX_PATH_LEN];
    size_t norm_len = 0U;
    if (kira_ll_normalize_path("", norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_INVALID_PATH ||
        kira_ll_normalize_path("relative/path", norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_INVALID_PATH ||
        kira_ll_normalize_path("/tmp/\x01", norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_INVALID_PATH ||
        kira_ll_normalize_path("/tmp/\x7f", norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_INVALID_PATH ||
        kira_ll_normalize_path("/tmp\\etc", norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_INVALID_PATH ||
        kira_ll_normalize_path("/tmp/a%00b", norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_INVALID_PATH ||
        kira_ll_normalize_path("/tmp/../etc", norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_TRAVERSAL ||
        kira_ll_normalize_path(NULL, norm_buf, sizeof(norm_buf), &norm_len) != KIRA_LL_ERR_ARGS ||
        kira_ll_normalize_path("/", norm_buf, 1U, &norm_len) != KIRA_LL_ERR_ARGS) {
        kira_huge_free(&arena);
        return -10;
    }

    /* Negative/regression checks: fail-closed on corrupted rule/layer counts and path_len */
    kira_ll_ruleset_t *bad_rs = &rs[1];
    *bad_rs = *rs;
    bad_rs->path_rule_count = KIRA_LL_MAX_PATH_RULES + 1U;
    if (kira_ll_check_path(bad_rs, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY_INVALID) {
        kira_huge_free(&arena);
        return -11;
    }
    *bad_rs = *rs;
    bad_rs->path_rules[0].path_len = KIRA_LL_MAX_PATH_LEN;
    if (kira_ll_check_path(bad_rs, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY_INVALID) {
        kira_huge_free(&arena);
        return -12;
    }
    *bad_rs = *rs;
    memcpy(bad_rs->path_rules[0].path, "/usr/../etc", 12U);
    bad_rs->path_rules[0].path_len = 11U;
    if (kira_ll_check_path(bad_rs, "/etc/passwd", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY_INVALID) {
        kira_huge_free(&arena);
        return -12;
    }
    *bad_rs = *rs;
    bad_rs->path_rules[0].path[2] = '\0';
    if (kira_ll_check_path(bad_rs, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY_INVALID) {
        kira_huge_free(&arena);
        return -12;
    }
    *bad_rs = *rs;
    bad_rs->net_rule_count = KIRA_LL_MAX_NET_RULES + 1U;
    if (kira_ll_check_net(bad_rs, 443U, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_DENY_INVALID) {
        kira_huge_free(&arena);
        return -13;
    }

    /* Negative/regression checks: domain fail-closed on corrupted layer_count */
    kira_ll_domain_arena_t dom_arena = { 0 };
    if (kira_ll_domain_arena_init(&dom_arena) != KIRA_LL_OK ||
        !kira_ll_domain_arena_valid(&dom_arena)) {
        kira_ll_domain_arena_free(&dom_arena);
        kira_huge_free(&arena);
        return -14;
    }
    kira_ll_domain_t *dom = kira_ll_domain_arena_get(&dom_arena);
    dom->layer_count = KIRA_LL_MAX_DOMAIN_LAYERS + 1U;
    if (kira_ll_domain_check_path(dom, "/usr/bin/env", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY_INVALID ||
        kira_ll_domain_check_net(dom, 443U, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_DENY_INVALID) {
        kira_ll_domain_arena_free(&dom_arena);
        kira_huge_free(&arena);
        return -15;
    }
    kira_ll_domain_arena_free(&dom_arena);

    /* Negative/regression checks: policy compiler & formatter bounds */
    size_t err_line = 0U;
    if (kira_ll_compile_policy(NULL, bad_rs, &err_line) != KIRA_LL_ERR_ARGS ||
        kira_ll_compile_policy("abi 0\n", bad_rs, &err_line) != KIRA_LL_ERR_UNSUPPORTED_ABI ||
        err_line != 1U ||
        kira_ll_compile_policy("fs /usr ro\nabi 6\n", bad_rs, &err_line) != KIRA_LL_ERR_PARSE ||
        err_line != 2U ||
        kira_ll_compile_policy("fs /tmp/../etc ro\n", bad_rs, &err_line) != KIRA_LL_ERR_TRAVERSAL ||
        err_line != 1U ||
        kira_ll_compile_policy("net 65536 bind_tcp\n", bad_rs, &err_line) != KIRA_LL_ERR_PARSE ||
        err_line != 1U ||
        kira_ll_compile_policy("abi 5\nscope signal\n", bad_rs, &err_line) != KIRA_LL_ERR_UNSUPPORTED_ABI ||
        err_line != 2U) {
        kira_huge_free(&arena);
        return -16;
    }
    char fmt_buf[4];
    if (kira_ll_format_fs_rights(KIRA_LL_FS_RO, NULL, 4U) != KIRA_LL_ERR_ARGS ||
        kira_ll_format_fs_rights(KIRA_LL_FS_RO, fmt_buf, 0U) != KIRA_LL_ERR_ARGS ||
        kira_ll_format_fs_rights(KIRA_LL_FS_RO, fmt_buf, sizeof(fmt_buf)) != KIRA_LL_ERR_BUFSIZE ||
        fmt_buf[0] != '\0' ||
        kira_ll_format_net_rights(KIRA_LL_NET_BIND_TCP, fmt_buf, sizeof(fmt_buf)) != KIRA_LL_ERR_BUFSIZE ||
        fmt_buf[0] != '\0') {
        kira_huge_free(&arena);
        return -17;
    }

    kira_huge_free(&arena);

    if (kira_ll_risk_selftest() != KIRA_LL_OK) {
        return -9;
    }
    return KIRA_LL_OK;
}

/* --------------------------------------------------------------------------
 * Kernel Landlock ABI Probe, O_NOFOLLOW/O_PATH Confinement & Enforcement
 * -------------------------------------------------------------------------- */

struct kira_ll_kernel_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};
_Static_assert(sizeof(struct kira_ll_kernel_ruleset_attr) == 24U,
               "kira_ll_kernel_ruleset_attr must match Linux UAPI 24-byte layout");

/*
 * Contract: kira_ll_probe_kernel_abi
 *   requires:   true.
 *   ensures:    returns >= 1 if Linux Landlock LSM is active (the ABI version),
 *               0 if Landlock is disabled or unsupported (ENOSYS/EOPNOTSUPP),
 *               or a negative KIRA_LL_ERR_* code on unexpected failure.
 *   terminates: always (single syscall).
 *   effects:    read-only kernel ABI query via SYS_landlock_create_ruleset.
 */
int kira_ll_probe_kernel_abi(void) {
#if defined(__linux__) && defined(SYS_landlock_create_ruleset)
    errno = 0;
    long abi = syscall(SYS_landlock_create_ruleset,
                       NULL,
                       (size_t)0U,
                       (uint32_t)KIRA_LL_CREATE_RULESET_VERSION);
    if (abi >= 1L) {
        return (abi > 0x7FFFFFFFL) ? 0x7FFFFFFF : (int)abi;
    }
    int err = errno;
    if (err == ENOSYS || err == EOPNOTSUPP) {
        return 0;
    }
    return KIRA_LL_ERR_SYSCALL;
#else
    return 0;
#endif
}

/*
 * Contract: kira_ll_open_confined_path
 *   requires:   raw_path != NULL, out_fd != NULL.
 *   ensures:    normalizes raw_path, walks every path segment from "/" using
 *               O_PATH | O_NOFOLLOW | O_CLOEXEC (and O_DIRECTORY on parents),
 *               verifies via fstat(2) that the leaf is not a symlink when
 *               !allow_symlink_leaf (rejecting symlinks with KIRA_LL_ERR_TRAVERSAL),
 *               and on KIRA_LL_OK writes an open O_PATH descriptor to *out_fd.
 *   terminates: always (linear in path segments <= KIRA_LL_MAX_PATH_LEN).
 *   effects:    opens and closes intermediate directory fds; transfers *out_fd
 *               ownership to caller on KIRA_LL_OK (sets *out_fd = -1 on error).
 */
int kira_ll_open_confined_path(const char *raw_path,
                               bool allow_symlink_leaf,
                               int *out_fd) {
    if (out_fd != NULL) {
        *out_fd = -1;
    }
    if (raw_path == NULL || out_fd == NULL) {
        return KIRA_LL_ERR_ARGS;
    }

    char norm[KIRA_LL_MAX_PATH_LEN];
    size_t norm_len = 0U;
    int rc = kira_ll_normalize_path(raw_path, norm, sizeof(norm), &norm_len);
    if (rc != KIRA_LL_OK) {
        return rc;
    }

#ifdef __linux__
    int cur_fd = open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur_fd < 0) {
        return KIRA_LL_ERR_SYSCALL;
    }

    if (norm_len == 1U && norm[0] == '/') {
        *out_fd = cur_fd;
        return KIRA_LL_OK;
    }

    char seg[KIRA_LL_MAX_PATH_LEN];
    size_t pos = 1U;
    while (pos < norm_len) {
        size_t end = pos;
        while (end < norm_len && norm[end] != '/') {
            ++end;
        }
        size_t seg_len = end - pos;
        if (seg_len == 0U || seg_len >= sizeof(seg)) {
            close(cur_fd);
            return KIRA_LL_ERR_INVALID_PATH;
        }
        memcpy(seg, norm + pos, seg_len);
        seg[seg_len] = '\0';

        bool is_last = (end == norm_len);
        int flags = O_PATH | O_NOFOLLOW | O_CLOEXEC;
        if (!is_last) {
            flags |= O_DIRECTORY;
        }

        int next_fd = openat(cur_fd, seg, flags);
        if (next_fd < 0 && is_last && allow_symlink_leaf && errno == ELOOP) {
            next_fd = openat(cur_fd, seg, O_PATH | O_CLOEXEC);
        }
        if (next_fd < 0) {
            int err = errno;
            close(cur_fd);
            if (err == ELOOP) {
                return KIRA_LL_ERR_TRAVERSAL;
            }
            if (err == ENAMETOOLONG) {
                return KIRA_LL_ERR_PATH_TOO_LONG;
            }
            return KIRA_LL_ERR_INVALID_PATH;
        }
        if (is_last && !allow_symlink_leaf) {
            struct stat st;
            if (fstat(next_fd, &st) != 0) {
                close(next_fd);
                close(cur_fd);
                return KIRA_LL_ERR_SYSCALL;
            }
            if (S_ISLNK(st.st_mode)) {
                close(next_fd);
                close(cur_fd);
                return KIRA_LL_ERR_TRAVERSAL;
            }
        }
        close(cur_fd);
        cur_fd = next_fd;
        pos = end + 1U;
    }

    *out_fd = cur_fd;
    return KIRA_LL_OK;
#else
    (void)allow_symlink_leaf;
    return KIRA_LL_ERR_UNSUPPORTED_ABI;
#endif
}

/*
 * Contract: kira_ll_canonicalize_confined_path
 *   requires:   raw_path != NULL, out_buf != NULL, out_cap >= 2.
 *   ensures:    normalizes raw_path and, when the target exists on Linux,
 *               verifies O_PATH | O_NOFOLLOW confinement across all components;
 *               fails closed with KIRA_LL_ERR_TRAVERSAL if any symlink is found.
 *   terminates: always (bounded by KIRA_LL_MAX_PATH_LEN).
 *   effects:    writes out_buf and optional *out_len; performs read-only O_PATH
 *               traversal on Linux.
 */
int kira_ll_canonicalize_confined_path(const char *raw_path,
                                       char *out_buf,
                                       size_t out_cap,
                                       size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (out_buf != NULL && out_cap >= 1U) {
        out_buf[0] = '\0';
    }
    if (raw_path == NULL || out_buf == NULL || out_cap < 2U) {
        return KIRA_LL_ERR_ARGS;
    }

    size_t norm_len = 0U;
    int rc = kira_ll_normalize_path(raw_path, out_buf, out_cap, &norm_len);
    if (rc != KIRA_LL_OK) {
        return rc;
    }

#ifdef __linux__
    int fd = -1;
    int open_rc = kira_ll_open_confined_path(out_buf, false, &fd);
    if (fd >= 0) {
        close(fd);
    }
    if (open_rc != KIRA_LL_OK) {
        out_buf[0] = '\0';
        return open_rc;
    }
#endif

    if (out_len != NULL) {
        *out_len = norm_len;
    }
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_enforce_ruleset
 *   requires:   rs != NULL (out_plan may be NULL).
 *   ensures:    validates rs, probes live kernel Landlock ABI, negotiates
 *               enforcement plan (failing closed if require_landlock && ABI
 *               insufficient), creates kernel ruleset, attaches O_NOFOLLOW/O_PATH
 *               filesystem rules and TCP bind/connect port rules, sets
 *               PR_SET_NO_NEW_PRIVS, and calls landlock_restrict_self().
 *   terminates: always (bounded by KIRA_LL_MAX_PATH_RULES + KIRA_LL_MAX_NET_RULES).
 *   effects:    writes optional *out_plan; restricts calling thread/process via
 *               Landlock LSM on Linux when KIRA_LL_OK or KIRA_LL_DEGRADED_NET.
 */
int kira_ll_enforce_ruleset(const kira_ll_ruleset_t *rs,
                            bool require_landlock,
                            bool debug_audit,
                            kira_ll_abi_plan_t *out_plan) {
    if (out_plan != NULL) {
        memset(out_plan, 0, sizeof(*out_plan));
    }
    if (rs == NULL) {
        return KIRA_LL_ERR_ARGS;
    }

    int val_rc = kira_ll_validate_ruleset(rs);
    if (val_rc != KIRA_LL_OK) {
        return val_rc;
    }

    int kernel_abi = kira_ll_probe_kernel_abi();
    kira_ll_abi_plan_t plan;
    int plan_rc = kira_ll_prepare_enforcement(rs, kernel_abi, require_landlock, &plan);
    if (plan_rc == KIRA_LL_ERR_UNSUPPORTED_ABI || plan_rc < 0) {
        if (out_plan != NULL) {
            *out_plan = plan;
        }
        return plan_rc;
    }
    if (plan.effective_fs == 0ULL && plan.effective_net == 0ULL && plan.effective_scope == 0ULL) {
        if (!require_landlock && out_plan != NULL) {
            *out_plan = plan;
        }
        return require_landlock ? KIRA_LL_ERR_UNSUPPORTED_ABI : plan_rc;
    }

    {
        kira_ll_syscall_event_t load_ev;
        memset(&load_ev, 0, sizeof(load_ev));
        load_ev.op = KIRA_LL_OP_RULESET_LOAD;
        load_ev.decision = KIRA_LL_ALLOW;
        load_ev.req_rights = plan.effective_fs;
        load_ev.abi_version = (int32_t)kernel_abi;
        load_ev.require_landlock = require_landlock;
        kira_ll_anomaly_verdict_t verdict;
        int anom_rc = kira_ll_eval_syscall_anomaly(&load_ev, 0U, &verdict);
        if (anom_rc == KIRA_LL_ERR_ANOMALY || verdict.block) {
            if (out_plan != NULL) {
                *out_plan = plan;
            }
            return KIRA_LL_ERR_ANOMALY;
        }
    }

#if defined(__linux__) && defined(SYS_landlock_create_ruleset) && \
    defined(SYS_landlock_add_rule) && defined(SYS_landlock_restrict_self)
    struct kira_ll_kernel_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = plan.effective_fs;
    attr.handled_access_net = plan.effective_net;
    attr.scoped = plan.effective_scope;

    size_t attr_size = sizeof(uint64_t);
    if (plan.effective_abi >= KIRA_LL_ABI_V6) {
        attr_size = sizeof(struct kira_ll_kernel_ruleset_attr);
    } else if (plan.effective_abi >= KIRA_LL_ABI_V4) {
        attr_size = sizeof(uint64_t) * 2U;
    }

    long ruleset_fd_l = syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0U);
    if (ruleset_fd_l < 0L || ruleset_fd_l > (long)INT_MAX) {
        return KIRA_LL_ERR_SYSCALL;
    }
    int ruleset_fd = (int)ruleset_fd_l;

    for (size_t i = 0U; i < rs->path_rule_count; ++i) {
        const kira_ll_path_rule_t *pr = &rs->path_rules[i];
        uint64_t allowed_fs = pr->allowed_access & plan.effective_fs;
        if (allowed_fs == 0ULL) {
            continue;
        }

        int path_fd = -1;
        int open_rc = kira_ll_open_confined_path(pr->path, false, &path_fd);
        if (open_rc != KIRA_LL_OK) {
            if (!require_landlock && open_rc == KIRA_LL_ERR_INVALID_PATH) {
                continue;
            }
            close(ruleset_fd);
            return open_rc;
        }
        if (path_fd < 0) {
            close(ruleset_fd);
            return KIRA_LL_ERR_SYSCALL;
        }

        /* Kernel struct landlock_path_beneath_attr is 12 bytes (u64 + s32, packed). */
        _Alignas(uint64_t) uint8_t path_beneath_raw[12];
        _Static_assert(sizeof(path_beneath_raw) == 12U,
                       "landlock_path_beneath_attr wire layout must be 12 bytes");
        int32_t parent_fd_i32 = (int32_t)path_fd;
        memcpy(path_beneath_raw, &allowed_fs, sizeof(uint64_t));
        memcpy(path_beneath_raw + sizeof(uint64_t), &parent_fd_i32, sizeof(int32_t));

        uint32_t rule_flags = 0U;
        if (plan.effective_abi >= KIRA_LL_ABI_V8) {
            rule_flags = pr->rule_flags & KIRA_LL_RULE_FLAG_QUIET;
        }

        long add_rc = syscall(SYS_landlock_add_rule,
                              ruleset_fd,
                              (uint32_t)KIRA_LL_RULE_PATH_BENEATH,
                              path_beneath_raw,
                              rule_flags);
        close(path_fd);
        if (add_rc < 0L) {
            close(ruleset_fd);
            return KIRA_LL_ERR_SYSCALL;
        }
    }

    if (plan.effective_net != 0ULL) {
        for (size_t i = 0U; i < rs->net_rule_count; ++i) {
            const kira_ll_net_rule_t *nr = &rs->net_rules[i];
            uint64_t allowed_net = nr->allowed_access & plan.effective_net;
            if (allowed_net == 0ULL) {
                continue;
            }

            struct kira_landlock_net_port_attr net_attr;
            memset(&net_attr, 0, sizeof(net_attr));
            net_attr.allowed_access = allowed_net;
            net_attr.port = (uint64_t)nr->port;

            long add_rc = syscall(SYS_landlock_add_rule,
                                  ruleset_fd,
                                  (uint32_t)KIRA_LL_RULE_NET_PORT,
                                  &net_attr,
                                  0U);
            if (add_rc < 0L) {
                close(ruleset_fd);
                return KIRA_LL_ERR_SYSCALL;
            }
        }
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
        close(ruleset_fd);
        return KIRA_LL_ERR_SYSCALL;
    }

    uint32_t restrict_flags = kira_ll_select_restrict_flags(plan.effective_abi, debug_audit);
    long restrict_rc = syscall(SYS_landlock_restrict_self, ruleset_fd, restrict_flags);
    if (restrict_rc < 0L && restrict_flags != 0U && errno == EINVAL) {
        restrict_rc = syscall(SYS_landlock_restrict_self, ruleset_fd, 0U);
    }
    close(ruleset_fd);
    if (restrict_rc < 0L) {
        return KIRA_LL_ERR_SYSCALL;
    }

    if (out_plan != NULL) {
        *out_plan = plan;
    }
    return plan_rc;
#else
    (void)debug_audit;
    if (!require_landlock && out_plan != NULL) {
        *out_plan = plan;
    }
    return require_landlock ? KIRA_LL_ERR_UNSUPPORTED_ABI : plan_rc;
#endif
}

/*
 * Contract: kira_ll_enforce_domain
 *   requires:   dom != NULL && dom->layer_count in [1, KIRA_LL_MAX_DOMAIN_LAYERS].
 *   ensures:    validates every layer and ABI plan in a fail-closed preflight
 *               before applying layer 0, then sequentially enforces every layer
 *               in dom via kira_ll_enforce_ruleset; fails closed with zero
 *               partial restriction if any layer fails preflight; records the
 *               failing or last layer plan in *out_plan.
 *   terminates: always (bounded by 2 * KIRA_LL_MAX_DOMAIN_LAYERS).
 *   effects:    writes optional *out_plan; stacks Landlock domains on calling thread/process.
 */
int kira_ll_enforce_domain(const kira_ll_domain_t *dom,
                           bool require_landlock,
                           bool debug_audit,
                           kira_ll_abi_plan_t *out_plan) {
    if (out_plan != NULL) {
        memset(out_plan, 0, sizeof(*out_plan));
    }
    if (dom == NULL || dom->layer_count == 0U ||
        dom->layer_count > KIRA_LL_MAX_DOMAIN_LAYERS) {
        return KIRA_LL_ERR_ARGS;
    }

    /* Fail-closed preflight: validate all layers and ABI compatibility before
     * invoking the first irreversible landlock_restrict_self() syscall. */
    int kernel_abi = kira_ll_probe_kernel_abi();
    for (size_t i = 0U; i < dom->layer_count; ++i) {
        int val_rc = kira_ll_validate_ruleset(&dom->layers[i]);
        if (val_rc != KIRA_LL_OK) {
            return val_rc;
        }
        kira_ll_abi_plan_t preflight_plan;
        int plan_rc = kira_ll_prepare_enforcement(
            &dom->layers[i], kernel_abi, require_landlock, &preflight_plan);
        if (plan_rc == KIRA_LL_ERR_UNSUPPORTED_ABI || plan_rc < 0) {
            if (out_plan != NULL) {
                *out_plan = preflight_plan;
            }
            return plan_rc;
        }
        if (require_landlock &&
            preflight_plan.effective_fs == 0ULL &&
            preflight_plan.effective_net == 0ULL &&
            preflight_plan.effective_scope == 0ULL) {
            if (out_plan != NULL) {
                *out_plan = preflight_plan;
            }
            return KIRA_LL_ERR_UNSUPPORTED_ABI;
        }
        {
            kira_ll_syscall_event_t load_ev;
            memset(&load_ev, 0, sizeof(load_ev));
            load_ev.op = KIRA_LL_OP_RULESET_LOAD;
            load_ev.decision = KIRA_LL_ALLOW;
            load_ev.req_rights = preflight_plan.effective_fs;
            load_ev.abi_version = (int32_t)kernel_abi;
            load_ev.require_landlock = require_landlock;
            kira_ll_anomaly_verdict_t verdict;
            int anom_rc = kira_ll_eval_syscall_anomaly(&load_ev, 0U, &verdict);
            if (anom_rc == KIRA_LL_ERR_ANOMALY || verdict.block) {
                if (out_plan != NULL) {
                    *out_plan = preflight_plan;
                }
                return KIRA_LL_ERR_ANOMALY;
            }
        }
    }

    int worst_rc = KIRA_LL_OK;
    for (size_t i = 0U; i < dom->layer_count; ++i) {
        kira_ll_abi_plan_t layer_plan;
        int rc = kira_ll_enforce_ruleset(&dom->layers[i], require_landlock, debug_audit, &layer_plan);
        if (out_plan != NULL) {
            *out_plan = layer_plan;
        }
        if (rc < 0) {
            return rc;
        }
        if (rc == KIRA_LL_DEGRADED_NET) {
            worst_rc = KIRA_LL_DEGRADED_NET;
        }
    }
    return worst_rc;
}

/* --------------------------------------------------------------------------
 * Restricted-Token Constant-Time Evaluator & CRC32C-Chained Proof Ring
 * -------------------------------------------------------------------------- */

#define KIRA_LL_RPROOF_MAGIC         0x4B4C5250U /* "KLRP" */
#define KIRA_LL_RPROOF_VERSION       1U
#define KIRA_LL_RPROOF_FLAG_ALLOW    (1U << 0)
#define KIRA_LL_RPROOF_FLAG_DENY_HIT (1U << 1)
#define KIRA_LL_RPROOF_FLAG_RMISS    (1U << 2)
#define KIRA_LL_RPROOF_FLAG_TMISS    (1U << 3)
#define KIRA_LL_RPROOF_FLAG_ANOMGATE (1U << 4)
#define KIRA_LL_RPROOF_ANOM_THRESH   50

typedef struct kira_ll_restricted_proof {
    uint32_t seq;
    uint32_t flags;
    uint64_t desired;
    uint64_t deny_mask;
    uint64_t primary_mask;
    uint64_t restricted_mask;
    uint32_t traverse_mask;
    uint32_t traverse_req;
    uint32_t magic;
    int8_t   anomaly_score;
    uint8_t  version;
    uint16_t reserved;
    uint32_t prev_crc32c;
    uint32_t crc32c;
} kira_ll_restricted_proof_t;

_Static_assert(sizeof(kira_ll_restricted_proof_t) == 64U,
               "kira_ll_restricted_proof_t must be exactly 64 bytes");
_Static_assert((KIRA_HUGEPAGE_SIZE % sizeof(kira_ll_restricted_proof_t)) == 0U,
               "2 MiB proof ring must hold an exact integer count of 64-byte records");

static kira_huge_buf_t g_kira_ll_rproof_arena = { 0 };
static size_t g_kira_ll_rproof_write_idx = 0U;
static uint32_t g_kira_ll_rproof_seq = 0U;
static uint32_t g_kira_ll_rproof_prev_crc = 0U;
static int8_t g_kira_ll_rproof_anom_acc = 0;

/*
 * Contract: kira_ll_crc32c
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns Castagnoli CRC32C (reflected poly 0x82F63B78) over
 *               data[0..len) chained from init_crc using branchless bit steps.
 *   terminates: always (8 * len iterations).
 *   effects:    none (pure).
 */
static uint32_t kira_ll_crc32c(uint32_t init_crc, const uint8_t *data, size_t len) {
    uint32_t crc = ~init_crc;
    if (data == NULL) {
        return ~crc;
    }
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (uint32_t b = 0U; b < 8U; ++b) {
            uint32_t mask = (uint32_t)0U - (crc & 1U);
            crc = (crc >> 1U) ^ (0x82F63B78U & mask);
        }
    }
    return ~crc;
}

/*
 * Contract: kira_ll_rproof_ring_release
 *   requires:   true.
 *   ensures:    releases the 2 MiB MADV_HUGEPAGE proof ring arena (if mapped)
 *               and resets sequence, chain CRC, and INT8 anomaly accumulator.
 *   terminates: always (O(1)).
 *   effects:    mutates module-local proof ring state and frees arena mapping.
 */
static void kira_ll_rproof_ring_release(void) {
    if (g_kira_ll_rproof_arena.ptr != NULL) {
        kira_huge_free(&g_kira_ll_rproof_arena);
    }
    memset(&g_kira_ll_rproof_arena, 0, sizeof(g_kira_ll_rproof_arena));
    g_kira_ll_rproof_write_idx = 0U;
    g_kira_ll_rproof_seq = 0U;
    g_kira_ll_rproof_prev_crc = 0U;
    g_kira_ll_rproof_anom_acc = 0;
}

/*
 * Contract: kira_ll_restricted_eval
 *   requires:   out_proof may be NULL or point to a writable 64-byte
 *               kira_ll_restricted_proof_t fallback/output buffer.
 *   ensures:    performs constant-time bitwise evaluation of
 *               (desired & deny_mask) == 0,
 *               (desired & ~deny_mask) subset of (primary_mask & restricted_mask),
 *               and (traverse_req & ~traverse_mask) == 0 (mirroring NT
 *               SepAccessCheck + TOKEN_IS_RESTRICTED + ObpCheckTraverseAccess);
 *               updates the 0-float INT8 anomaly accumulator (clamped to [0, 100])
 *               and fail-closes when score >= KIRA_LL_RPROOF_ANOM_THRESH;
 *               emits a 64-byte CRC32C-chained proof record into the 2 MiB
 *               kira_huge_alloc_tier ring (with fallback to *out_proof if the
 *               arena is unavailable) and copies it to *out_proof when non-NULL;
 *               returns KIRA_LL_OK when allowed or a negative KIRA_LL_ERR_* code.
 *   terminates: always (O(1), fixed 60-byte CRC32C pass).
 *   effects:    lazily maps a 2 MiB proof ring arena; updates ring index, seq,
 *               chain CRC, and INT8 anomaly accumulator; writes optional *out_proof.
 */
int kira_ll_restricted_eval(uint64_t desired,
                            uint64_t deny_mask,
                            uint64_t primary_mask,
                            uint64_t restricted_mask,
                            uint32_t traverse_mask,
                            uint32_t traverse_req,
                            kira_ll_restricted_proof_t *out_proof) {
    /* Constant-time bitwise evaluation: explicit deny, restricted intersection,
     * and per-component traverse check bits. */
    uint64_t deny_bits = desired & deny_mask;
    uint64_t net_desired = desired & ~deny_mask;
    uint64_t eff_allow = primary_mask & restricted_mask;
    uint64_t miss_bits = net_desired & ~eff_allow;
    uint32_t trav_miss_bits = traverse_req & ~traverse_mask;

    uint64_t deny_nz = (deny_bits | (0ULL - deny_bits)) >> 63;
    uint64_t miss_nz = (miss_bits | (0ULL - miss_bits)) >> 63;
    uint64_t trav_nz = ((uint64_t)trav_miss_bits | (0ULL - (uint64_t)trav_miss_bits)) >> 63;
    uint64_t any_bit_fail = deny_nz | miss_nz | trav_nz;

    /* 0-float INT8 anomaly accumulator (no floating point). */
    int32_t acc = (int32_t)g_kira_ll_rproof_anom_acc;
    acc += (int32_t)(deny_nz * 35ULL);
    acc += (int32_t)(miss_nz * 25ULL);
    acc += (int32_t)(trav_nz * 20ULL);
    if (any_bit_fail == 0ULL) {
        acc -= 5;
    }
    int8_t anom_score = kira_ll_risk_clamp_i8(acc);
    g_kira_ll_rproof_anom_acc = anom_score;

    uint64_t anom_gate = (anom_score >= KIRA_LL_RPROOF_ANOM_THRESH) ? 1ULL : 0ULL;
    uint64_t allow_bit = (1ULL - (any_bit_fail | anom_gate)) & 1ULL;

    uint32_t flags = 0U;
    flags |= (uint32_t)(allow_bit << 0);
    flags |= (uint32_t)(deny_nz << 1);
    flags |= (uint32_t)(miss_nz << 2);
    flags |= (uint32_t)(trav_nz << 3);
    flags |= (uint32_t)(anom_gate << 4);

    /* Ensure 2 MiB arena ring exists; fall back cleanly to *out_proof if unavailable. */
    bool ring_ready = (g_kira_ll_rproof_arena.ptr != NULL) &&
                      kira_huge_truss_buf_valid(&g_kira_ll_rproof_arena, KIRA_HUGEPAGE_SIZE);
    if (!ring_ready) {
        kira_huge_buf_t new_arena = { 0 };
        if (kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &new_arena) &&
            kira_huge_truss_buf_valid(&new_arena, KIRA_HUGEPAGE_SIZE)) {
            g_kira_ll_rproof_arena = new_arena;
            ring_ready = true;
        } else {
            kira_huge_free(&new_arena);
        }
    }

    kira_ll_restricted_proof_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.seq = ++g_kira_ll_rproof_seq;
    rec.flags = flags;
    rec.desired = desired;
    rec.deny_mask = deny_mask;
    rec.primary_mask = primary_mask;
    rec.restricted_mask = restricted_mask;
    rec.traverse_mask = traverse_mask;
    rec.traverse_req = traverse_req;
    rec.magic = KIRA_LL_RPROOF_MAGIC;
    rec.anomaly_score = anom_score;
    rec.version = KIRA_LL_RPROOF_VERSION;
    rec.reserved = 0U;
    rec.prev_crc32c = g_kira_ll_rproof_prev_crc;
    rec.crc32c = kira_ll_crc32c(rec.prev_crc32c,
                                (const uint8_t *)&rec,
                                sizeof(rec) - sizeof(rec.crc32c));
    g_kira_ll_rproof_prev_crc = rec.crc32c;

    if (ring_ready) {
        size_t ring_cap = KIRA_HUGEPAGE_SIZE / sizeof(kira_ll_restricted_proof_t);
        kira_ll_restricted_proof_t *ring =
            (kira_ll_restricted_proof_t *)g_kira_ll_rproof_arena.ptr;
        size_t idx = g_kira_ll_rproof_write_idx % ring_cap;
        ring[idx] = rec;
        g_kira_ll_rproof_write_idx = (idx + 1U) % ring_cap;
    }

    if (out_proof != NULL) {
        *out_proof = rec;
    }

    if (allow_bit != 0ULL) {
        return KIRA_LL_OK;
    }
    if (anom_gate != 0ULL) {
        return KIRA_LL_ERR_ANOMALY;
    }
    if (deny_nz != 0ULL || miss_nz != 0ULL) {
        return KIRA_LL_ERR_UNSUPPORTED_RIGHT;
    }
    return KIRA_LL_ERR_TRAVERSAL;
}

/* --------------------------------------------------------------------------
 * 0-Float INT8 LSM Syscall Anomaly Guard & 2 MiB MADV_HUGEPAGE Audit Table
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_ll_eval_syscall_anomaly
 *   requires:   out_verdict != NULL.
 *   ensures:    validates ev (op, decision, syscall_errno, port, req_rights, ABI),
 *               computes 0-float INT8 anomaly score in [0, 100], level, flags,
 *               and fail-closed block flag (true when score >= 50, ev == NULL,
 *               ev has invalid enum/errno/port, or require_landlock ABI downgrade);
 *               returns KIRA_LL_ERR_ANOMALY when blocked, else KIRA_LL_OK.
 *   terminates: always (O(1)).
 *   effects:    writes *out_verdict.
 */
int kira_ll_eval_syscall_anomaly(const kira_ll_syscall_event_t *ev,
                                 uint32_t recent_denials,
                                 kira_ll_anomaly_verdict_t *out_verdict) {
    if (out_verdict == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(out_verdict, 0, sizeof(*out_verdict));

    if (ev == NULL) {
        out_verdict->score = 100;
        out_verdict->level = KIRA_LL_RISK_CRITICAL;
        out_verdict->flags = KIRA_LL_ANOM_FLAG_INVALID_EVENT;
        out_verdict->block = true;
        return KIRA_LL_ERR_ANOMALY;
    }

    int32_t acc = 0;
    uint32_t flags = 0U;

    bool valid_op = ((int)ev->op >= (int)KIRA_LL_OP_PATH_ACCESS &&
                     (int)ev->op <= (int)KIRA_LL_OP_RULESET_LOAD);
    bool valid_decision = (ev->decision == KIRA_LL_ALLOW ||
                           ev->decision == KIRA_LL_DENY ||
                           ev->decision == KIRA_LL_DENY_TRAVERSAL ||
                           ev->decision == KIRA_LL_DENY_INVALID);
    bool valid_rights = true;
    if (ev->op == KIRA_LL_OP_PATH_ACCESS || ev->op == KIRA_LL_OP_IOCTL_DEV) {
        valid_rights = ((ev->req_rights & ~KIRA_LL_ABI_V9_FS_MASK) == 0ULL);
    } else if (ev->op == KIRA_LL_OP_NET_BIND || ev->op == KIRA_LL_OP_NET_CONNECT) {
        valid_rights = ((ev->req_rights & ~KIRA_LL_ABI_V9_NET_MASK) == 0ULL);
    } else if (ev->op == KIRA_LL_OP_IPC_SCOPE) {
        valid_rights = ((ev->req_rights & ~KIRA_LL_ABI_V9_SCOPE_MASK) == 0ULL);
    } else if (ev->op == KIRA_LL_OP_RULESET_LOAD) {
        valid_rights = ((ev->req_rights & ~KIRA_LL_ABI_V9_FS_MASK) == 0ULL);
    }
    if (!valid_op || !valid_decision || !valid_rights || ev->syscall_errno < 0) {
        flags |= KIRA_LL_ANOM_FLAG_INVALID_EVENT;
        acc += 50;
    }

    if (ev->traversal_detected || ev->decision == KIRA_LL_DENY_TRAVERSAL) {
        flags |= KIRA_LL_ANOM_FLAG_TRAVERSAL;
        acc += 35;
    }

    bool is_eloop = ev->symlink_eloop;
#ifdef ELOOP
    if (ev->syscall_errno == ELOOP) {
        is_eloop = true;
    }
#endif
    if (is_eloop) {
        flags |= KIRA_LL_ANOM_FLAG_SYMLINK_ELOOP;
        acc += 40;
    }

    if (ev->decision == KIRA_LL_DENY_INVALID) {
        flags |= KIRA_LL_ANOM_FLAG_INVALID_EVENT;
        acc += 30;
    }

    if ((ev->op == KIRA_LL_OP_NET_BIND || ev->op == KIRA_LL_OP_NET_CONNECT) && ev->port == 0U) {
        flags |= KIRA_LL_ANOM_FLAG_INVALID_EVENT;
        acc += 50;
    } else if (ev->op == KIRA_LL_OP_NET_BIND && ev->port < 1024U) {
        flags |= KIRA_LL_ANOM_FLAG_PRIV_PORT_BIND;
        acc += 20;
    }

    bool is_fs_op = (ev->op == KIRA_LL_OP_PATH_ACCESS ||
                     ev->op == KIRA_LL_OP_RULESET_LOAD);
    if (ev->op == KIRA_LL_OP_IOCTL_DEV ||
        (is_fs_op && (ev->req_rights & KIRA_LL_FS_IOCTL_DEV) != 0ULL)) {
        flags |= KIRA_LL_ANOM_FLAG_IOCTL_PROBE;
        acc += 25;
    }

    if (ev->op == KIRA_LL_OP_PATH_ACCESS) {
        if ((ev->req_rights & (KIRA_LL_FS_MAKE_CHAR | KIRA_LL_FS_MAKE_BLOCK)) != 0ULL) {
            acc += 20;
        }
        if ((ev->req_rights & KIRA_LL_FS_WRITE_FILE) != 0ULL &&
            (ev->req_rights & KIRA_LL_FS_EXECUTE) != 0ULL) {
            acc += 15;
        }
    }

    bool abi_downgrade = (ev->abi_version < (int32_t)KIRA_LL_ABI_MIN) ||
                         (ev->require_landlock &&
                          ((((ev->req_rights & KIRA_LL_FS_REFER) != 0ULL) &&
                            (ev->op == KIRA_LL_OP_PATH_ACCESS) &&
                            ev->abi_version < (int32_t)KIRA_LL_ABI_V2) ||
                           (((ev->req_rights & KIRA_LL_FS_TRUNCATE) != 0ULL) &&
                            (ev->op == KIRA_LL_OP_PATH_ACCESS) &&
                            ev->abi_version < (int32_t)KIRA_LL_ABI_V3) ||
                           ((ev->op == KIRA_LL_OP_NET_BIND || ev->op == KIRA_LL_OP_NET_CONNECT) &&
                            ev->abi_version < (int32_t)KIRA_LL_ABI_V4) ||
                           ((ev->op == KIRA_LL_OP_IOCTL_DEV ||
                             (ev->req_rights & KIRA_LL_FS_IOCTL_DEV) != 0ULL) &&
                            ev->abi_version < (int32_t)KIRA_LL_ABI_V5) ||
                           (ev->op == KIRA_LL_OP_IPC_SCOPE &&
                            ev->abi_version < (int32_t)KIRA_LL_ABI_V6)));
#if defined(ENOSYS) && defined(EOPNOTSUPP)
    if (ev->require_landlock &&
        (ev->syscall_errno == ENOSYS || ev->syscall_errno == EOPNOTSUPP)) {
        abi_downgrade = true;
    }
#endif
    if (abi_downgrade) {
        flags |= KIRA_LL_ANOM_FLAG_ABI_DOWNGRADE;
        acc += ev->require_landlock ? 50 : 30;
    }

    if (ev->op == KIRA_LL_OP_IPC_SCOPE && ev->abi_version < (int32_t)KIRA_LL_ABI_V6) {
        flags |= KIRA_LL_ANOM_FLAG_UNSCOPED_IPC;
        acc += 15;
    }

#if defined(EPERM) && defined(EACCES)
    if ((ev->syscall_errno == EPERM || ev->syscall_errno == EACCES) &&
        ev->decision == KIRA_LL_ALLOW) {
        flags |= KIRA_LL_ANOM_FLAG_INVALID_EVENT;
        acc += 30;
    }
#endif

    if (ev->decision == KIRA_LL_DENY) {
        acc += 15;
    }
    if (recent_denials >= 4U) {
        flags |= KIRA_LL_ANOM_FLAG_DENY_BURST;
        acc += (recent_denials >= 8U) ? 50 : 25;
    }

    out_verdict->score = kira_ll_risk_clamp_i8(acc);
    out_verdict->level = kira_ll_risk_band(out_verdict->score);
    out_verdict->flags = flags;
    out_verdict->block = (out_verdict->score >= 50);

    return out_verdict->block ? KIRA_LL_ERR_ANOMALY : KIRA_LL_OK;
}

/*
 * Contract: kira_ll_audit_table_init
 *   requires:   tbl != NULL.
 *   ensures:    allocates a >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc_tier
 *               sized for max(min_bytes, KIRA_HUGEPAGE_SIZE) with unbounded
 *               multi-hugepage capacity; initializes
 *               capacity = mapped_len / sizeof(kira_ll_audit_entry_t).
 *   terminates: always (O(1) mmap + madvise).
 *   effects:    allocates memory/mapping in *tbl.
 */
int kira_ll_audit_table_init(kira_ll_audit_table_t *tbl, size_t min_bytes) {
    if (tbl == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(tbl, 0, sizeof(*tbl));

    size_t req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    kira_huge_buf_t arena = { 0 };
    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, req_bytes)) {
        kira_huge_free(&arena);
        return KIRA_LL_ERR_BUFSIZE;
    }

    size_t effective_bytes = (arena.mapped_len > 0U) ? arena.mapped_len : req_bytes;
    if (!kira_huge_truss_range_valid(arena.ptr, effective_bytes)) {
        kira_huge_free(&arena);
        return KIRA_LL_ERR_BUFSIZE;
    }
    size_t cap = effective_bytes / sizeof(kira_ll_audit_entry_t);
    if (cap == 0U) {
        kira_huge_free(&arena);
        return KIRA_LL_ERR_BUFSIZE;
    }

    tbl->arena_ptr = arena.ptr;
    tbl->arena_mapped_len = arena.mapped_len;
    tbl->arena_hugepage = arena.hugepage_hint;
    tbl->capacity = cap;
    tbl->write_idx = 0U;
    tbl->total_events = 0U;
    tbl->recent_denials = 0U;
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_audit_table_free
 *   requires:   tbl == NULL or initialized kira_ll_audit_table_t.
 *   ensures:    releases the 2 MiB MADV_HUGEPAGE arena and zeroes *tbl.
 *   terminates: always (O(1)).
 *   effects:    unmaps/frees arena and clears *tbl.
 */
void kira_ll_audit_table_free(kira_ll_audit_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    kira_huge_buf_t arena;
    arena.ptr = tbl->arena_ptr;
    arena.mapped_len = tbl->arena_mapped_len;
    arena.hugepage_hint = tbl->arena_hugepage;
    kira_huge_free(&arena);
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: kira_ll_audit_table_record
 *   requires:   tbl != NULL, tbl->arena_ptr != NULL, tbl->capacity > 0,
 *               tbl->capacity <= tbl->arena_mapped_len / sizeof(kira_ll_audit_entry_t)
 *               (when arena_mapped_len > 0), ev != NULL.
 *   ensures:    evaluates syscall anomaly via 0-float INT8 guard, appends entry
 *               into the circular 2 MiB MADV_HUGEPAGE audit ring, updates denial
 *               counter, and returns KIRA_LL_ERR_ANOMALY if blocked else KIRA_LL_OK.
 *   terminates: always (O(1)).
 *   effects:    writes entry in tbl->arena_ptr and updates tbl counters + optional *out_verdict.
 */
int kira_ll_audit_table_record(kira_ll_audit_table_t *tbl,
                               const kira_ll_syscall_event_t *ev,
                               kira_ll_anomaly_verdict_t *out_verdict) {
    if (out_verdict != NULL) {
        memset(out_verdict, 0, sizeof(*out_verdict));
    }
    if (tbl == NULL || tbl->arena_ptr == NULL || tbl->capacity == 0U || ev == NULL) {
        return KIRA_LL_ERR_ARGS;
    }
    if (tbl->arena_mapped_len > 0U &&
        (!kira_huge_truss_range_valid(tbl->arena_ptr, tbl->arena_mapped_len) ||
         tbl->capacity > (tbl->arena_mapped_len / sizeof(kira_ll_audit_entry_t)))) {
        return KIRA_LL_ERR_ARGS;
    }

    kira_ll_anomaly_verdict_t verdict;
    int eval_rc = kira_ll_eval_syscall_anomaly(ev, tbl->recent_denials, &verdict);
    if (out_verdict != NULL) {
        *out_verdict = verdict;
    }

    kira_ll_audit_entry_t *entries = (kira_ll_audit_entry_t *)tbl->arena_ptr;
    size_t idx = tbl->write_idx % tbl->capacity;
    uint64_t next_seq = (tbl->total_events < UINT64_MAX) ? (tbl->total_events + 1U) : UINT64_MAX;
    entries[idx].seq = next_seq;
    entries[idx].op = ev->op;
    entries[idx].decision = ev->decision;
    entries[idx].port = ev->port;
    entries[idx].score = verdict.score;
    entries[idx].level = (uint8_t)verdict.level;
    entries[idx].flags = verdict.flags;
    entries[idx].req_rights = ev->req_rights;

    tbl->write_idx = (idx + 1U) % tbl->capacity;
    tbl->total_events = next_seq;
    if (ev->decision != KIRA_LL_ALLOW || verdict.block) {
        if (tbl->recent_denials < UINT32_MAX) {
            ++tbl->recent_denials;
        }
    } else if (tbl->recent_denials > 0U) {
        --tbl->recent_denials;
    }

    return eval_rc;
}

/*
 * Contract: kira_ll_rule_stage_alloc_huge
 *   requires:   out_buf != NULL, rule_count > 0, rule_stride > 0.
 *   ensures:    on KIRA_LL_OK, allocates a >= 2 MiB MADV_HUGEPAGE staging buffer
 *               via kira_huge_alloc_tier sized for rule_count * rule_stride
 *               (with overflow check and no artificial 4 MiB cap) and optionally
 *               stores the aligned byte span in *out_bytes; on error, returns
 *               negative KIRA_LL_ERR_* and leaves *out_buf zeroed.
 *   terminates: always (O(1) overflow check + mmap/madvise).
 *   effects:    allocates memory/mapping in *out_buf and writes optional *out_bytes.
 */
static int kira_ll_rule_stage_alloc_huge(size_t rule_count,
                                         size_t rule_stride,
                                         kira_huge_buf_t *out_buf,
                                         size_t *out_bytes) {
    if (out_bytes != NULL) {
        *out_bytes = 0U;
    }
    if (out_buf == NULL || rule_count == 0U || rule_stride == 0U) {
        return KIRA_LL_ERR_ARGS;
    }
    memset(out_buf, 0, sizeof(*out_buf));

    if (rule_count > SIZE_MAX / rule_stride) {
        return KIRA_LL_ERR_BUFSIZE;
    }
    size_t needed = rule_count * rule_stride;
    size_t req_bytes = (needed < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : needed;

    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, out_buf) ||
        !kira_huge_truss_buf_valid(out_buf, req_bytes)) {
        kira_huge_free(out_buf);
        return KIRA_LL_ERR_BUFSIZE;
    }

    size_t effective_bytes = (out_buf->mapped_len > 0U) ? out_buf->mapped_len : req_bytes;
    if (!kira_huge_truss_range_valid(out_buf->ptr, effective_bytes)) {
        kira_huge_free(out_buf);
        return KIRA_LL_ERR_BUFSIZE;
    }
    if (out_bytes != NULL) {
        *out_bytes = effective_bytes;
    }
    return KIRA_LL_OK;
}

/*
 * Contract: kira_ll_rule_stage_free_huge
 *   requires:   buf == NULL or valid kira_huge_buf_t initialized by staging helper.
 *   ensures:    releases backing 2 MiB MADV_HUGEPAGE mapping/heap buffer and zeroes *buf.
 *   terminates: always (O(1)).
 *   effects:    unmaps/frees *buf.
 */
static void kira_ll_rule_stage_free_huge(kira_huge_buf_t *buf) {
    if (buf == NULL) {
        return;
    }
    kira_huge_free(buf);
}

/*
 * Contract: kira_ll_access_anomaly_guard_i8
 *   requires:   ev may be NULL; ruleset_rule_count is the active rule count;
 *               max_allowed_rules > 0 sets the upper bound (0 defaults to KIRA_LL_MAX_PATH_RULES);
 *               exec_allowed indicates whether KIRA_LL_FS_EXECUTE is allowlisted.
 *   ensures:    zero-float INT8 guard returning [0..126] for scored events or 127
 *               fail-closed on NULL/malformed event, ABI mismatch when strict,
 *               unbounded ruleset, denied traversal, or exec-outside-allowlist.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static int8_t kira_ll_access_anomaly_guard_i8(const kira_ll_syscall_event_t *ev,
                                              size_t ruleset_rule_count,
                                              size_t max_allowed_rules,
                                              bool exec_allowed) {
    if (ev == NULL) {
        return (int8_t)127;
    }

    size_t rule_limit = (max_allowed_rules > 0U) ? max_allowed_rules : (size_t)KIRA_LL_MAX_PATH_RULES;
    if (ruleset_rule_count > rule_limit) {
        return (int8_t)127;
    }

    bool valid_op = ((int)ev->op >= (int)KIRA_LL_OP_PATH_ACCESS &&
                     (int)ev->op <= (int)KIRA_LL_OP_RULESET_LOAD);
    bool valid_decision = (ev->decision == KIRA_LL_ALLOW ||
                           ev->decision == KIRA_LL_DENY ||
                           ev->decision == KIRA_LL_DENY_TRAVERSAL ||
                           ev->decision == KIRA_LL_DENY_INVALID);
    bool valid_rights = true;
    if (ev->op == KIRA_LL_OP_PATH_ACCESS ||
        ev->op == KIRA_LL_OP_IOCTL_DEV ||
        ev->op == KIRA_LL_OP_RULESET_LOAD) {
        valid_rights = ((ev->req_rights & ~KIRA_LL_ABI_V9_FS_MASK) == 0ULL);
    } else if (ev->op == KIRA_LL_OP_NET_BIND || ev->op == KIRA_LL_OP_NET_CONNECT) {
        valid_rights = ((ev->req_rights & ~KIRA_LL_ABI_V9_NET_MASK) == 0ULL);
    } else if (ev->op == KIRA_LL_OP_IPC_SCOPE) {
        valid_rights = ((ev->req_rights & ~KIRA_LL_ABI_V9_SCOPE_MASK) == 0ULL);
    }
    if (!valid_op || !valid_decision || !valid_rights || ev->syscall_errno < 0) {
        return (int8_t)127;
    }

    /* Fail closed on denied traversal or exec-outside-allowlist. */
    if (ev->traversal_detected || ev->decision == KIRA_LL_DENY_TRAVERSAL) {
        return (int8_t)127;
    }
    if ((ev->op == KIRA_LL_OP_PATH_ACCESS || ev->op == KIRA_LL_OP_RULESET_LOAD) &&
        (ev->req_rights & KIRA_LL_FS_EXECUTE) != 0ULL && !exec_allowed) {
        return (int8_t)127;
    }

    /* Fail closed on out-of-range or mismatched ABI when required. */
    int32_t score = 0;
    bool abi_oob = (ev->abi_version < (int32_t)KIRA_LL_ABI_MIN ||
                    ev->abi_version > (int32_t)KIRA_LL_ABI_MAX);
    bool abi_mismatch = abi_oob ||
                        (((ev->op == KIRA_LL_OP_NET_BIND || ev->op == KIRA_LL_OP_NET_CONNECT) &&
                          ev->abi_version < (int32_t)KIRA_LL_ABI_V4)) ||
                        (((ev->op == KIRA_LL_OP_IOCTL_DEV ||
                           (ev->req_rights & KIRA_LL_FS_IOCTL_DEV) != 0ULL) &&
                          ev->abi_version < (int32_t)KIRA_LL_ABI_V5)) ||
                        ((ev->op == KIRA_LL_OP_IPC_SCOPE &&
                          ev->abi_version < (int32_t)KIRA_LL_ABI_V6));
    if (abi_mismatch) {
        if (ev->require_landlock || abi_oob) {
            return (int8_t)127;
        }
        score += 48;
    }

    bool is_eloop = ev->symlink_eloop;
#ifdef ELOOP
    if (ev->syscall_errno == ELOOP) {
        is_eloop = true;
    }
#endif
    if (is_eloop) {
        score += 40;
    }
    if (ev->decision == KIRA_LL_DENY_INVALID) {
        score += 45;
    } else if (ev->decision == KIRA_LL_DENY) {
        score += 20;
    }
    if ((ev->op == KIRA_LL_OP_NET_BIND || ev->op == KIRA_LL_OP_NET_CONNECT) && ev->port == 0U) {
        return (int8_t)127;
    }
    if (ev->op == KIRA_LL_OP_NET_BIND && ev->port < 1024U) {
        score += 20;
    }
    if (score < 0) {
        return (int8_t)0;
    }
    if (score > 126) {
        return (int8_t)126;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_ll_enforcement_selftest
 *   requires:   true.
 *   ensures:    verifies kernel ABI probe, O_NOFOLLOW/O_PATH confinement,
 *               0-float INT8 LSM syscall anomaly guard (including invalid op,
 *               port 0, ELOOP, and strict ABI downgrade), and multi-hugepage
 *               (6 MiB) 2 MiB-aligned MADV_HUGEPAGE audit table allocation and
 *               recording with < 1 KiB stack frame; returns KIRA_LL_OK iff all
 *               checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    allocates and frees a 6 MiB MADV_HUGEPAGE audit arena and a
 *               2 MiB ruleset arena; performs read-only O_PATH opens and
 *               optional forked child enforcement check.
 */
int kira_ll_enforcement_selftest(void) {
    /* 1. Verify kernel ABI probe returns non-error (>= 0) */
    int kernel_abi = kira_ll_probe_kernel_abi();
    if (kernel_abi < 0) {
        return -1;
    }

    /* 2. Verify O_NOFOLLOW / O_PATH confinement on root and traversal rejection */
    char canon[KIRA_LL_MAX_PATH_LEN];
    size_t canon_len = 0U;
    if (kira_ll_canonicalize_confined_path("/", canon, sizeof(canon), &canon_len) != KIRA_LL_OK ||
        canon_len != 1U || canon[0] != '/') {
        return -2;
    }
    if (kira_ll_canonicalize_confined_path("/../etc", canon, sizeof(canon), &canon_len) != KIRA_LL_ERR_TRAVERSAL) {
        return -3;
    }

    /* 3. Verify 2 MiB MADV_HUGEPAGE audit table with 6 MiB multi-hugepage arena */
    kira_ll_audit_table_t tbl = { 0 };
    if (kira_ll_audit_table_init(&tbl, (size_t)6U * 1024U * 1024U) != KIRA_LL_OK ||
        tbl.capacity == 0U ||
        tbl.arena_mapped_len < (size_t)6U * 1024U * 1024U) {
        kira_ll_audit_table_free(&tbl);
        return -4;
    }

    /* Benign path allow event -> not blocked */
    kira_ll_syscall_event_t ev_ok;
    memset(&ev_ok, 0, sizeof(ev_ok));
    ev_ok.op = KIRA_LL_OP_PATH_ACCESS;
    ev_ok.decision = KIRA_LL_ALLOW;
    ev_ok.req_rights = KIRA_LL_FS_READ_FILE;
    ev_ok.abi_version = (int32_t)KIRA_LL_ABI_V6;

    kira_ll_anomaly_verdict_t v_ok;
    if (kira_ll_audit_table_record(&tbl, &ev_ok, &v_ok) != KIRA_LL_OK ||
        v_ok.block || v_ok.score >= 50) {
        kira_ll_audit_table_free(&tbl);
        return -5;
    }

    /* Symlink ELOOP + traversal event -> blocked (CRITICAL) */
    kira_ll_syscall_event_t ev_bad;
    memset(&ev_bad, 0, sizeof(ev_bad));
    ev_bad.op = KIRA_LL_OP_PATH_ACCESS;
    ev_bad.decision = KIRA_LL_DENY_TRAVERSAL;
    ev_bad.abi_version = (int32_t)KIRA_LL_ABI_V6;
    ev_bad.symlink_eloop = true;
    ev_bad.traversal_detected = true;

    kira_ll_anomaly_verdict_t v_bad;
    if (kira_ll_audit_table_record(&tbl, &ev_bad, &v_bad) != KIRA_LL_ERR_ANOMALY ||
        !v_bad.block || v_bad.level != KIRA_LL_RISK_CRITICAL ||
        (v_bad.flags & KIRA_LL_ANOM_FLAG_SYMLINK_ELOOP) == 0U ||
        (v_bad.flags & KIRA_LL_ANOM_FLAG_TRAVERSAL) == 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }

    /* Hardened invalid-op, NULL event, port-0, deny-burst & strict ABI downgrade fail-closed checks */
    kira_ll_anomaly_verdict_t v_null;
    if (kira_ll_eval_syscall_anomaly(NULL, 0U, &v_null) != KIRA_LL_ERR_ANOMALY ||
        !v_null.block || v_null.score != 100 || v_null.level != KIRA_LL_RISK_CRITICAL ||
        (v_null.flags & KIRA_LL_ANOM_FLAG_INVALID_EVENT) == 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }
    kira_ll_syscall_event_t ev_port0;
    memset(&ev_port0, 0, sizeof(ev_port0));
    ev_port0.op = KIRA_LL_OP_NET_BIND;
    ev_port0.decision = KIRA_LL_ALLOW;
    ev_port0.port = 0U;
    ev_port0.req_rights = KIRA_LL_NET_BIND_TCP;
    ev_port0.abi_version = (int32_t)KIRA_LL_ABI_V6;
    kira_ll_anomaly_verdict_t v_port0;
    if (kira_ll_eval_syscall_anomaly(&ev_port0, 0U, &v_port0) != KIRA_LL_ERR_ANOMALY ||
        !v_port0.block || (v_port0.flags & KIRA_LL_ANOM_FLAG_INVALID_EVENT) == 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }
    kira_ll_anomaly_verdict_t v_burst;
    if (kira_ll_eval_syscall_anomaly(&ev_ok, 8U, &v_burst) != KIRA_LL_ERR_ANOMALY ||
        !v_burst.block || (v_burst.flags & KIRA_LL_ANOM_FLAG_DENY_BURST) == 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }
    kira_ll_syscall_event_t ev_inv;
    memset(&ev_inv, 0, sizeof(ev_inv));
    ev_inv.op = (kira_ll_syscall_op_t)99;
    ev_inv.decision = KIRA_LL_ALLOW;
    ev_inv.abi_version = (int32_t)KIRA_LL_ABI_V6;
    kira_ll_anomaly_verdict_t v_inv;
    if (kira_ll_eval_syscall_anomaly(&ev_inv, 0U, &v_inv) != KIRA_LL_ERR_ANOMALY ||
        !v_inv.block || (v_inv.flags & KIRA_LL_ANOM_FLAG_INVALID_EVENT) == 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }
    kira_ll_syscall_event_t ev_bad_load;
    memset(&ev_bad_load, 0, sizeof(ev_bad_load));
    ev_bad_load.op = KIRA_LL_OP_RULESET_LOAD;
    ev_bad_load.decision = KIRA_LL_ALLOW;
    ev_bad_load.req_rights = (1ULL << 63);
    ev_bad_load.abi_version = (int32_t)KIRA_LL_ABI_V9;
    kira_ll_anomaly_verdict_t v_bad_load;
    if (kira_ll_eval_syscall_anomaly(&ev_bad_load, 0U, &v_bad_load) != KIRA_LL_ERR_ANOMALY ||
        !v_bad_load.block || (v_bad_load.flags & KIRA_LL_ANOM_FLAG_INVALID_EVENT) == 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }
    kira_ll_syscall_event_t ev_net_ioctl;
    memset(&ev_net_ioctl, 0, sizeof(ev_net_ioctl));
    ev_net_ioctl.op = KIRA_LL_OP_NET_BIND;
    ev_net_ioctl.decision = KIRA_LL_ALLOW;
    ev_net_ioctl.port = 8080U;
    ev_net_ioctl.req_rights = KIRA_LL_FS_IOCTL_DEV;
    ev_net_ioctl.abi_version = (int32_t)KIRA_LL_ABI_V9;
    kira_ll_anomaly_verdict_t v_net_ioctl;
    if (kira_ll_eval_syscall_anomaly(&ev_net_ioctl, 0U, &v_net_ioctl) != KIRA_LL_ERR_ANOMALY ||
        !v_net_ioctl.block ||
        (v_net_ioctl.flags & KIRA_LL_ANOM_FLAG_INVALID_EVENT) == 0U ||
        (v_net_ioctl.flags & KIRA_LL_ANOM_FLAG_IOCTL_PROBE) != 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }
    kira_ll_syscall_event_t ev_downgrade;
    memset(&ev_downgrade, 0, sizeof(ev_downgrade));
    ev_downgrade.op = KIRA_LL_OP_NET_CONNECT;
    ev_downgrade.decision = KIRA_LL_ALLOW;
    ev_downgrade.port = 443U;
    ev_downgrade.req_rights = KIRA_LL_NET_CONNECT_TCP;
    ev_downgrade.abi_version = (int32_t)KIRA_LL_ABI_V3;
    ev_downgrade.require_landlock = true;
    kira_ll_anomaly_verdict_t v_downgrade;
    if (kira_ll_eval_syscall_anomaly(&ev_downgrade, 0U, &v_downgrade) != KIRA_LL_ERR_ANOMALY ||
        !v_downgrade.block || (v_downgrade.flags & KIRA_LL_ANOM_FLAG_ABI_DOWNGRADE) == 0U) {
        kira_ll_audit_table_free(&tbl);
        return -6;
    }

    /* Audit table fail-closed bounds checks */
    size_t saved_cap = tbl.capacity;
    tbl.capacity = (tbl.arena_mapped_len / sizeof(kira_ll_audit_entry_t)) + 1U;
    if (kira_ll_audit_table_record(&tbl, &ev_ok, NULL) != KIRA_LL_ERR_ARGS ||
        kira_ll_audit_table_record(&tbl, NULL, NULL) != KIRA_LL_ERR_ARGS ||
        kira_ll_audit_table_record(NULL, &ev_ok, NULL) != KIRA_LL_ERR_ARGS) {
        tbl.capacity = saved_cap;
        kira_ll_audit_table_free(&tbl);
        return -6;
    }
    tbl.capacity = saved_cap;
    kira_ll_audit_table_free(&tbl);

    /* 4. Verify fail-closed enforcement on NULL ruleset, malformed stacked layer,
     *    and in forked child if ABI >= 1 */
    if (kira_ll_enforce_ruleset(NULL, true, false, NULL) != KIRA_LL_ERR_ARGS) {
        return -7;
    }

    {
        kira_ll_domain_arena_t dom_arena = { 0 };
        if (kira_ll_domain_arena_init(&dom_arena) != KIRA_LL_OK) {
            return -7;
        }
        kira_ll_domain_t *dom = kira_ll_domain_arena_get(&dom_arena);
        if (dom == NULL ||
            kira_ll_ruleset_init_at(&dom->layers[0], KIRA_LL_ABI_V1) != KIRA_LL_OK ||
            kira_ll_add_path_rule(&dom->layers[0], "/usr", KIRA_LL_FS_RO) != KIRA_LL_OK) {
            kira_ll_domain_arena_free(&dom_arena);
            return -7;
        }
        /* Layer 1 is intentionally invalid; preflight must reject before layer 0 runs. */
        dom->layers[1].valid = false;
        dom->layer_count = 2U;
        if (kira_ll_enforce_domain(dom, false, false, NULL) != KIRA_LL_ERR_UNSUPPORTED_ABI) {
            kira_ll_domain_arena_free(&dom_arena);
            return -7;
        }
        kira_ll_domain_arena_free(&dom_arena);
    }

    /* 5. Verify constant-time restricted-token evaluation, traverse bit check,
     *    INT8 anomaly gating, and CRC32C-chained 64-byte proof records */
    {
        kira_ll_rproof_ring_release();
        kira_ll_restricted_proof_t p_ok, p_deny, p_rmiss, p_tmiss;

        int rc_ok = kira_ll_restricted_eval(
            KIRA_LL_FS_READ_FILE, 0ULL, KIRA_LL_FS_RO, KIRA_LL_FS_READ_FILE,
            0x3U, 0x3U, &p_ok);
        if (rc_ok != KIRA_LL_OK ||
            (p_ok.flags & KIRA_LL_RPROOF_FLAG_ALLOW) == 0U ||
            p_ok.prev_crc32c != 0U ||
            p_ok.crc32c != kira_ll_crc32c(0U, (const uint8_t *)&p_ok,
                                          sizeof(p_ok) - sizeof(p_ok.crc32c))) {
            kira_ll_rproof_ring_release();
            return -9;
        }

        int rc_deny = kira_ll_restricted_eval(
            KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE, KIRA_LL_FS_WRITE_FILE,
            KIRA_LL_FS_RW, KIRA_LL_FS_RW, 0x3U, 0x3U, &p_deny);
        if (rc_deny >= 0 ||
            (p_deny.flags & KIRA_LL_RPROOF_FLAG_DENY_HIT) == 0U ||
            (p_deny.flags & KIRA_LL_RPROOF_FLAG_ALLOW) != 0U ||
            p_deny.prev_crc32c != p_ok.crc32c ||
            p_deny.crc32c != kira_ll_crc32c(p_ok.crc32c, (const uint8_t *)&p_deny,
                                            sizeof(p_deny) - sizeof(p_deny.crc32c))) {
            kira_ll_rproof_ring_release();
            return -10;
        }

        int rc_rmiss = kira_ll_restricted_eval(
            KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE, 0ULL,
            KIRA_LL_FS_RW, KIRA_LL_FS_READ_FILE, 0x3U, 0x3U, &p_rmiss);
        if (rc_rmiss >= 0 ||
            (p_rmiss.flags & KIRA_LL_RPROOF_FLAG_RMISS) == 0U ||
            (p_rmiss.flags & KIRA_LL_RPROOF_FLAG_ALLOW) != 0U ||
            p_rmiss.prev_crc32c != p_deny.crc32c ||
            p_rmiss.crc32c != kira_ll_crc32c(p_deny.crc32c, (const uint8_t *)&p_rmiss,
                                             sizeof(p_rmiss) - sizeof(p_rmiss.crc32c))) {
            kira_ll_rproof_ring_release();
            return -11;
        }

        int rc_tmiss = kira_ll_restricted_eval(
            KIRA_LL_FS_READ_FILE, 0ULL, KIRA_LL_FS_RO, KIRA_LL_FS_RO,
            0x1U, 0x3U, &p_tmiss);
        if (rc_tmiss >= 0 ||
            (p_tmiss.flags & KIRA_LL_RPROOF_FLAG_TMISS) == 0U ||
            (p_tmiss.flags & KIRA_LL_RPROOF_FLAG_ALLOW) != 0U ||
            (p_tmiss.flags & KIRA_LL_RPROOF_FLAG_ANOMGATE) == 0U ||
            p_tmiss.prev_crc32c != p_rmiss.crc32c ||
            p_tmiss.crc32c != kira_ll_crc32c(p_rmiss.crc32c, (const uint8_t *)&p_tmiss,
                                             sizeof(p_tmiss) - sizeof(p_tmiss.crc32c))) {
            kira_ll_rproof_ring_release();
            return -12;
        }

        kira_ll_rproof_ring_release();
    }

    /* 6. Verify 2 MiB MADV_HUGEPAGE rule-table staging (> 4 MiB, no artificial cap)
     *    and zero-float INT8 access anomaly guard fail-closed paths */
    {
        kira_huge_buf_t stage_buf = { 0 };
        size_t stage_bytes = 0U;
        if (kira_ll_rule_stage_alloc_huge(0U, sizeof(kira_ll_path_rule_t), &stage_buf, &stage_bytes) != KIRA_LL_ERR_ARGS) {
            return -13;
        }
        /* Request > 4 MiB (e.g. 6 MiB) to confirm no artificial 4 MiB cap */
        if (kira_ll_rule_stage_alloc_huge(6U * 1024U, 1024U, &stage_buf, &stage_bytes) != KIRA_LL_OK ||
            stage_buf.ptr == NULL || stage_bytes < (size_t)6U * 1024U * 1024U) {
            kira_ll_rule_stage_free_huge(&stage_buf);
            return -14;
        }
        kira_ll_rule_stage_free_huge(&stage_buf);

        if (kira_ll_access_anomaly_guard_i8(NULL, 0U, 0U, true) != (int8_t)127) {
            return -15;
        }
        if (kira_ll_access_anomaly_guard_i8(&ev_ok, 0U, 0U, false) != (int8_t)0) {
            return -16;
        }
        /* Denied traversal -> 127 */
        if (kira_ll_access_anomaly_guard_i8(&ev_bad, 1U, 0U, true) != (int8_t)127) {
            return -17;
        }
        /* Unbounded ruleset -> 127 */
        if (kira_ll_access_anomaly_guard_i8(&ev_ok, (size_t)KIRA_LL_MAX_PATH_RULES + 1U, 0U, true) != (int8_t)127) {
            return -18;
        }
        /* Strict ABI mismatch -> 127 */
        if (kira_ll_access_anomaly_guard_i8(&ev_downgrade, 1U, 0U, true) != (int8_t)127) {
            return -19;
        }
        /* Exec outside allowlist -> 127 */
        kira_ll_syscall_event_t ev_exec;
        memset(&ev_exec, 0, sizeof(ev_exec));
        ev_exec.op = KIRA_LL_OP_PATH_ACCESS;
        ev_exec.decision = KIRA_LL_ALLOW;
        ev_exec.req_rights = KIRA_LL_FS_EXECUTE;
        ev_exec.abi_version = (int32_t)KIRA_LL_ABI_V6;
        if (kira_ll_access_anomaly_guard_i8(&ev_exec, 1U, 0U, false) != (int8_t)127 ||
            kira_ll_access_anomaly_guard_i8(&ev_exec, 1U, 0U, true) != (int8_t)0) {
            return -20;
        }
    }

#ifdef __linux__
    if (kernel_abi >= 1) {
        pid_t pid = fork();
        if (pid == 0) {
            kira_huge_buf_t rs_arena = { 0 };
            if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &rs_arena) ||
                !kira_huge_truss_buf_valid(&rs_arena, KIRA_HUGEPAGE_SIZE)) {
                kira_huge_free(&rs_arena);
                _exit(2);
            }
            kira_ll_ruleset_t *rs = (kira_ll_ruleset_t *)rs_arena.ptr;
            if (kira_ll_ruleset_init_at(rs, (uint32_t)kernel_abi) != KIRA_LL_OK) {
                kira_huge_free(&rs_arena);
                _exit(2);
            }
            rs->scoped = 0ULL;
            if (kira_ll_add_path_rule(rs, "/usr", KIRA_LL_FS_RO) != KIRA_LL_OK) {
                kira_huge_free(&rs_arena);
                _exit(2);
            }
            int rc = kira_ll_enforce_ruleset(rs, false, false, NULL);
            kira_huge_free(&rs_arena);
            _exit((rc == KIRA_LL_OK || rc == KIRA_LL_DEGRADED_NET) ? 0 : 3);
        }
        if (pid > 0) {
            int status = 0;
            if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                return -8;
            }
        }
    }
#endif

    return KIRA_LL_OK;
}
