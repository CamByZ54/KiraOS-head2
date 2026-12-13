#include "kira_w42_capgate.h"

#include <string.h>

static uint64_t kira_w42_capgate_mix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31);
    return (x == 0ULL) ? 1ULL : x;
}

static bool kira_w42_capgate_is_sep(char c) {
    return (c == '/') || (c == '\\');
}

static bool kira_w42_capgate_seg_eq(const char *seg,
                                    size_t seg_len,
                                    const char *lit) {
    size_t lit_len = strlen(lit);
    if (seg_len != lit_len) {
        return false;
    }
    return memcmp(seg, lit, lit_len) == 0;
}

int kira_w42_capgate_init(kira_w42_capgate_token_t *tok,
                          uint32_t scope_mask,
                          uint32_t max_calls,
                          uint64_t nonce_tag) {
    if (tok == NULL) {
        return KIRA_W42_CAPGATE_ERR_NULL;
    }
    if (nonce_tag == 0ULL) {
        return KIRA_W42_CAPGATE_ERR_NONCE;
    }
    if ((scope_mask & ~KIRA_W42_CAPGATE_SCOPE_ALL) != 0U) {
        return KIRA_W42_CAPGATE_ERR_SCOPE;
    }

    tok->scope_mask = scope_mask;
    tok->max_calls = max_calls;
    tok->calls_used = 0U;
    tok->confirmed_mask = 0U;
    tok->nonce_tag = nonce_tag;
    return KIRA_W42_CAPGATE_OK;
}

int kira_w42_capgate_attenuate(const kira_w42_capgate_token_t *parent,
                               uint32_t child_mask,
                               uint32_t max_calls,
                               kira_w42_capgate_token_t *out_child) {
    uint32_t parent_scope;
    uint32_t parent_max;
    uint32_t parent_used;
    uint32_t parent_confirmed;
    uint32_t remaining;
    uint64_t parent_nonce;
    uint64_t derived_nonce;

    if ((parent == NULL) || (out_child == NULL)) {
        return KIRA_W42_CAPGATE_ERR_NULL;
    }

    parent_scope = parent->scope_mask;
    parent_max = parent->max_calls;
    parent_used = parent->calls_used;
    parent_confirmed = parent->confirmed_mask;
    parent_nonce = parent->nonce_tag;

    if (out_child != parent) {
        memset(out_child, 0, sizeof(*out_child));
    }

    if (parent_nonce == 0ULL) {
        return KIRA_W42_CAPGATE_ERR_NONCE;
    }
    if ((parent_scope & ~KIRA_W42_CAPGATE_SCOPE_ALL) != 0U) {
        return KIRA_W42_CAPGATE_ERR_SCOPE;
    }
    if ((child_mask & ~KIRA_W42_CAPGATE_SCOPE_ALL) != 0U) {
        return KIRA_W42_CAPGATE_ERR_SCOPE;
    }
    if ((child_mask & ~parent_scope) != 0U) {
        return KIRA_W42_CAPGATE_ERR_SCOPE;
    }
    if (parent_used > parent_max) {
        return KIRA_W42_CAPGATE_ERR_QUOTA;
    }

    remaining = parent_max - parent_used;
    if (max_calls > remaining) {
        return KIRA_W42_CAPGATE_ERR_QUOTA;
    }

    derived_nonce = kira_w42_capgate_mix64(
        parent_nonce ^ (((uint64_t)child_mask << 32) | (uint64_t)max_calls));

    out_child->scope_mask = child_mask;
    out_child->max_calls = max_calls;
    out_child->calls_used = 0U;
    out_child->confirmed_mask = parent_confirmed & child_mask;
    out_child->nonce_tag = derived_nonce;
    return KIRA_W42_CAPGATE_OK;
}

int kira_w42_capgate_check_path_n(const char *path,
                                  size_t path_len,
                                  uint32_t open_flags) {
    size_t i;
    bool is_abs;
    const char *seg0 = NULL;
    size_t seg0_len = 0U;
    const char *seg1 = NULL;
    size_t seg1_len = 0U;
    uint32_t real_seg_count = 0U;

    if ((open_flags & KIRA_W42_CAP_O_NOFOLLOW) == 0U) {
        return KIRA_W42_CAPGATE_ERR_NOFOLLOW;
    }
    if ((path == NULL) || (path_len == 0U) ||
        (path_len > KIRA_W42_CAPGATE_MAX_PATH_LEN)) {
        return KIRA_W42_CAPGATE_ERR_PATH_INVALID;
    }

    for (i = 0U; i < path_len; ++i) {
        unsigned char ch = (unsigned char)path[i];
        if ((ch == 0U) || (ch < 0x20U) || (ch == 0x7FU)) {
            return KIRA_W42_CAPGATE_ERR_PATH_INVALID;
        }
    }

    is_abs = kira_w42_capgate_is_sep(path[0]);

    i = 0U;
    while (i < path_len) {
        size_t seg_start;
        size_t seg_len;

        while ((i < path_len) && kira_w42_capgate_is_sep(path[i])) {
            ++i;
        }
        if (i >= path_len) {
            break;
        }

        seg_start = i;
        while ((i < path_len) && !kira_w42_capgate_is_sep(path[i])) {
            ++i;
        }
        seg_len = i - seg_start;

        if ((seg_len == 2U) && (path[seg_start] == '.') &&
            (path[seg_start + 1U] == '.')) {
            return KIRA_W42_CAPGATE_ERR_PATH_TRAVERSAL;
        }

        if ((seg_len == 1U) && (path[seg_start] == '.')) {
            continue;
        }

        if (real_seg_count == 0U) {
            seg0 = &path[seg_start];
            seg0_len = seg_len;
        } else if (real_seg_count == 1U) {
            seg1 = &path[seg_start];
            seg1_len = seg_len;
        }
        if (real_seg_count < 2U) {
            real_seg_count += 1U;
        }
    }

    if (is_abs && (seg0 != NULL)) {
        if (kira_w42_capgate_seg_eq(seg0, seg0_len, "proc") ||
            kira_w42_capgate_seg_eq(seg0, seg0_len, "sys")) {
            return KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN;
        }
        if (kira_w42_capgate_seg_eq(seg0, seg0_len, "etc") && (seg1 != NULL)) {
            if (kira_w42_capgate_seg_eq(seg1, seg1_len, "shadow") ||
                kira_w42_capgate_seg_eq(seg1, seg1_len, "shadow-") ||
                kira_w42_capgate_seg_eq(seg1, seg1_len, "gshadow") ||
                kira_w42_capgate_seg_eq(seg1, seg1_len, "gshadow-")) {
                return KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN;
            }
        }
    }

    return KIRA_W42_CAPGATE_OK;
}

int kira_w42_capgate_check_path(const char *path, uint32_t open_flags) {
    size_t len;

    if ((open_flags & KIRA_W42_CAP_O_NOFOLLOW) == 0U) {
        return KIRA_W42_CAPGATE_ERR_NOFOLLOW;
    }
    if ((path == NULL) || (path[0] == '\0')) {
        return KIRA_W42_CAPGATE_ERR_PATH_INVALID;
    }

    len = strlen(path);
    return kira_w42_capgate_check_path_n(path, len, open_flags);
}

int kira_w42_capgate_authorize(kira_w42_capgate_token_t *tok,
                               uint32_t req_mask,
                               bool user_confirmed) {
    if (tok == NULL) {
        return KIRA_W42_CAPGATE_ERR_NULL;
    }
    if (tok->nonce_tag == 0ULL) {
        return KIRA_W42_CAPGATE_ERR_NONCE;
    }
    if ((req_mask == 0U) ||
        ((req_mask & ~KIRA_W42_CAPGATE_SCOPE_ALL) != 0U) ||
        ((tok->scope_mask & ~KIRA_W42_CAPGATE_SCOPE_ALL) != 0U)) {
        return KIRA_W42_CAPGATE_ERR_SCOPE;
    }
    if ((req_mask & ~tok->scope_mask) != 0U) {
        return KIRA_W42_CAPGATE_ERR_SCOPE;
    }
    if (((req_mask & KIRA_W42_CAPGATE_SCOPE_DESTRUCTIVE) != 0U) &&
        !user_confirmed) {
        return KIRA_W42_CAPGATE_ERR_CONFIRM;
    }
    if (tok->calls_used >= tok->max_calls) {
        return KIRA_W42_CAPGATE_ERR_QUOTA;
    }

    tok->calls_used += 1U;
    if (user_confirmed) {
        tok->confirmed_mask |= req_mask;
    }
    return KIRA_W42_CAPGATE_OK;
}

int kira_w42_capgate_selftest(void) {
    kira_w42_capgate_token_t root;
    kira_w42_capgate_token_t child;
    kira_w42_capgate_token_t grandchild;
    kira_w42_capgate_token_t forged;
    const char embedded_nul[] = {'/', 't', 'm', 'p', '\0', 'a'};

    /* 1. Root token initialization checks */
    if (kira_w42_capgate_init(NULL, KIRA_W42_CAPGATE_SCOPE_READ, 4U, 1ULL) !=
        KIRA_W42_CAPGATE_ERR_NULL) {
        return -101;
    }
    if (kira_w42_capgate_init(&root, KIRA_W42_CAPGATE_SCOPE_READ, 4U, 0ULL) !=
        KIRA_W42_CAPGATE_ERR_NONCE) {
        return -102;
    }
    if (kira_w42_capgate_init(&root, 1U << 10, 4U, 0xCAFEBABEULL) !=
        KIRA_W42_CAPGATE_ERR_SCOPE) {
        return -103;
    }
    if (kira_w42_capgate_init(&root,
                              KIRA_W42_CAPGATE_SCOPE_READ |
                                  KIRA_W42_CAPGATE_SCOPE_WRITE |
                                  KIRA_W42_CAPGATE_SCOPE_DESTRUCTIVE,
                              5U,
                              0xA5A55A5A12345678ULL) != KIRA_W42_CAPGATE_OK) {
        return -104;
    }

    /* 2. Authorization: allow, scope denial, destructive fail-closed, quota */
    if (kira_w42_capgate_authorize(&root, KIRA_W42_CAPGATE_SCOPE_READ, false) !=
        KIRA_W42_CAPGATE_OK) {
        return -105;
    }
    if (root.calls_used != 1U) {
        return -106;
    }
    if (kira_w42_capgate_authorize(&root, KIRA_W42_CAPGATE_SCOPE_NET, false) !=
        KIRA_W42_CAPGATE_ERR_SCOPE) {
        return -107;
    }
    if (root.calls_used != 1U) {
        return -108;
    }
    if (kira_w42_capgate_authorize(&root,
                                   KIRA_W42_CAPGATE_SCOPE_DESTRUCTIVE,
                                   false) != KIRA_W42_CAPGATE_ERR_CONFIRM) {
        return -109;
    }
    if (root.calls_used != 1U) {
        return -110;
    }
    if (kira_w42_capgate_authorize(&root,
                                   KIRA_W42_CAPGATE_SCOPE_DESTRUCTIVE,
                                   true) != KIRA_W42_CAPGATE_OK) {
        return -111;
    }
    if ((root.calls_used != 2U) ||
        ((root.confirmed_mask & KIRA_W42_CAPGATE_SCOPE_DESTRUCTIVE) == 0U)) {
        return -112;
    }

    /* Zero-nonce forged token must fail closed */
    memset(&forged, 0, sizeof(forged));
    forged.scope_mask = KIRA_W42_CAPGATE_SCOPE_READ;
    forged.max_calls = 10U;
    if (kira_w42_capgate_authorize(&forged,
                                   KIRA_W42_CAPGATE_SCOPE_READ,
                                   false) != KIRA_W42_CAPGATE_ERR_NONCE) {
        return -113;
    }

    /* 3. Strictly monotonic attenuation (root has 3 calls remaining) */
    if (kira_w42_capgate_attenuate(&root,
                                   KIRA_W42_CAPGATE_SCOPE_READ |
                                       KIRA_W42_CAPGATE_SCOPE_EXEC,
                                   2U,
                                   &child) != KIRA_W42_CAPGATE_ERR_SCOPE) {
        return -114;
    }
    if (kira_w42_capgate_attenuate(&root,
                                   KIRA_W42_CAPGATE_SCOPE_READ,
                                   4U,
                                   &child) != KIRA_W42_CAPGATE_ERR_QUOTA) {
        return -115;
    }
    if (kira_w42_capgate_attenuate(&root,
                                   KIRA_W42_CAPGATE_SCOPE_READ |
                                       KIRA_W42_CAPGATE_SCOPE_WRITE,
                                   2U,
                                   &child) != KIRA_W42_CAPGATE_OK) {
        return -116;
    }
    if ((child.calls_used != 0U) || (child.max_calls != 2U) ||
        (child.nonce_tag == 0ULL) || (child.nonce_tag == root.nonce_tag) ||
        (child.confirmed_mask != 0U)) {
        return -117;
    }

    /* Child quota exhaustion */
    if (kira_w42_capgate_authorize(&child, KIRA_W42_CAPGATE_SCOPE_READ, false) !=
        KIRA_W42_CAPGATE_OK) {
        return -118;
    }
    if (kira_w42_capgate_attenuate(&child,
                                   KIRA_W42_CAPGATE_SCOPE_READ,
                                   1U,
                                   &grandchild) != KIRA_W42_CAPGATE_OK) {
        return -119;
    }
    if (kira_w42_capgate_authorize(&child,
                                   KIRA_W42_CAPGATE_SCOPE_WRITE,
                                   false) != KIRA_W42_CAPGATE_OK) {
        return -120;
    }
    if (kira_w42_capgate_authorize(&child, KIRA_W42_CAPGATE_SCOPE_READ, false) !=
        KIRA_W42_CAPGATE_ERR_QUOTA) {
        return -121;
    }
    if (kira_w42_capgate_attenuate(&grandchild,
                                   KIRA_W42_CAPGATE_SCOPE_WRITE,
                                   1U,
                                   &forged) != KIRA_W42_CAPGATE_ERR_SCOPE) {
        return -122;
    }

    /* 4. Path security checks */
    if (kira_w42_capgate_check_path("/tmp/ok.txt", 0U) !=
        KIRA_W42_CAPGATE_ERR_NOFOLLOW) {
        return -123;
    }
    if (kira_w42_capgate_check_path(NULL, KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_INVALID) {
        return -124;
    }
    if (kira_w42_capgate_check_path("", KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_INVALID) {
        return -125;
    }
    if (kira_w42_capgate_check_path_n(embedded_nul,
                                      sizeof(embedded_nul),
                                      KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_INVALID) {
        return -126;
    }
    if (kira_w42_capgate_check_path("../etc/passwd", KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_TRAVERSAL) {
        return -127;
    }
    if (kira_w42_capgate_check_path("/var/tmp/../etc/passwd",
                                    KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_TRAVERSAL) {
        return -128;
    }
    if (kira_w42_capgate_check_path("/proc/self/mem",
                                    KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN) {
        return -129;
    }
    if (kira_w42_capgate_check_path("//./proc/1/environ",
                                    KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN) {
        return -130;
    }
    if (kira_w42_capgate_check_path("/sys/kernel/security",
                                    KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN) {
        return -131;
    }
    if (kira_w42_capgate_check_path("/etc/shadow", KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN) {
        return -132;
    }
    if (kira_w42_capgate_check_path("/etc//./shadow",
                                    KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN) {
        return -133;
    }
    if (kira_w42_capgate_check_path("/home/kira/notes..bak",
                                    KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_OK) {
        return -134;
    }
    if (kira_w42_capgate_check_path("/etc/hostname", KIRA_W42_CAP_O_NOFOLLOW) !=
        KIRA_W42_CAPGATE_OK) {
        return -135;
    }

    return KIRA_W42_CAPGATE_OK;
}
