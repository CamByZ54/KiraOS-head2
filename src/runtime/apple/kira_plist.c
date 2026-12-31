#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_plist.h"
#include "kira_hugepage.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

/*
 * Contract: kira_plist_module
 *   requires:   non-NULL bplist00/XML plist buffer and bounded len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    validates bplist00 trailer, offset-table bounds, DAG/cycle state,
 *               UTF-8/UTF-16BE NUL-free strings, and recursion depth.
 *   terminates: bounded by object count, input length, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes parsed plist summary; uses 2 MiB MADV_HUGEPAGE arenas for large plists.
 */

#define KIRA_PLIST_SMALL_STATE_BYTES 256u
#define KIRA_PLIST_SMALL_OBJ_THRESH  1024u

/*
 * Contract: plist_stage_arena_alloc
 *   requires:   out != NULL and min_bytes > 0.
 *   ensures:    allocates a >= max(min_bytes, KIRA_HUGEPAGE_SIZE) byte staging arena via
 *               kira_huge_alloc_tier_policy(KIRA_HUGE_TIER_2M, KIRA_HUGE_FORK_BEST_EFFORT)
 *               and verifies postconditions with kira_huge_truss_buf_valid and
 *               meta.trim_verified (for mapped regions); on failure, *out is freed and zeroed.
 *   terminates: O(1) syscall.
 *   effects:    allocates a 2 MiB MADV_HUGEPAGE arena into *out (caller frees via kira_huge_free).
 */
static int plist_stage_arena_alloc(size_t min_bytes, bool zero_init, kira_huge_buf_t *out) {
    if (out == NULL || min_bytes == 0u) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t alloc_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    kira_huge_alloc_meta_t meta;
    if (!kira_huge_alloc_tier_policy(alloc_bytes, KIRA_HUGE_TIER_2M, zero_init,
                                     KIRA_HUGE_FORK_BEST_EFFORT, out, &meta) ||
        !kira_huge_truss_buf_valid(out, alloc_bytes) ||
        (out->mapped_len > 0u && !meta.trim_verified)) {
        kira_huge_free(out);
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    return KIRA_PLIST_OK;
}

/* ---------------- Common helpers ---------------- */

/*
 * Contract: utf8_validate_step
 *   requires:   p != NULL.
 *   ensures:    validates one RFC 3629 UTF-8 codepoint at p[0..avail-1], rejecting
 *               raw NUL (0x00), overlong encodings, UTF-16 surrogates, and > U+10FFFF;
 *               writes byte length (1..4) to *seq_len_out on KIRA_PLIST_OK.
 *   terminates: O(1).
 *   effects:    writes *seq_len_out on success.
 */
static int utf8_validate_step(const uint8_t *p, size_t avail, size_t *seq_len_out) {
    if (p == NULL || seq_len_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (avail == 0u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint8_t b0 = p[0];
    if (b0 == 0x00u) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (b0 < 0x80u) {
        *seq_len_out = 1u;
        return KIRA_PLIST_OK;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (avail < 2u) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        if ((p[1] & 0xC0u) != 0x80u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        *seq_len_out = 2u;
        return KIRA_PLIST_OK;
    }
    if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (avail < 3u) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        uint8_t b1 = p[1];
        uint8_t b2 = p[2];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xE0u && b1 < 0xA0u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xEDu && b1 >= 0xA0u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        *seq_len_out = 3u;
        return KIRA_PLIST_OK;
    }
    if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (avail < 4u) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        uint8_t b1 = p[1];
        uint8_t b2 = p[2];
        uint8_t b3 = p[3];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xF0u && b1 < 0x90u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xF4u && b1 > 0x8Fu) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        *seq_len_out = 4u;
        return KIRA_PLIST_OK;
    }
    return KIRA_PLIST_ERR_FORMAT;
}

/*
 * Contract: utf8_validate_buf
 *   requires:   p != NULL or len == 0.
 *   ensures:    returns KIRA_PLIST_OK iff p[0..len-1] is valid NUL-free UTF-8.
 *   terminates: O(len), advances >= 1 byte per iteration.
 *   effects:    none (pure).
 */
static int utf8_validate_buf(const uint8_t *p, size_t len) {
    if (len == 0u) {
        return KIRA_PLIST_OK;
    }
    if (p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t pos = 0u;
    while (pos < len) {
        if (pos + 8u <= len) {
            uint64_t w = 0u;
            memcpy(&w, p + pos, 8u);
            if ((w & UINT64_C(0x8080808080808080)) == 0u &&
                ((w - UINT64_C(0x0101010101010101)) & ~w &
                 UINT64_C(0x8080808080808080)) == 0u) {
                pos += 8u;
                continue;
            }
        }
        size_t slen = 0u;
        int rc = utf8_validate_step(p + pos, len - pos, &slen);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        pos += slen;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: utf8_encode_cp
 *   requires:   cp <= 0x10FFFFu, not in [0xD800, 0xDFFF], cp != 0; out != NULL.
 *   ensures:    writes 1..4 UTF-8 bytes to out and sets *len_out.
 *   terminates: O(1).
 *   effects:    writes out[0..3] and *len_out.
 */
static void utf8_encode_cp(uint32_t cp, uint8_t out[4], size_t *len_out) {
    if (cp < 0x80u) {
        out[0] = (uint8_t)cp;
        *len_out = 1u;
    } else if (cp < 0x800u) {
        out[0] = (uint8_t)(0xC0u | (cp >> 6));
        out[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
        *len_out = 2u;
    } else if (cp < 0x10000u) {
        out[0] = (uint8_t)(0xE0u | (cp >> 12));
        out[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
        *len_out = 3u;
    } else {
        out[0] = (uint8_t)(0xF0u | (cp >> 18));
        out[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
        out[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        out[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
        *len_out = 4u;
    }
}

/*
 * Contract: plist_store_kv
 *   requires:   out, key, val may be NULL (no-op); if non-NULL, key/val are NUL-terminated.
 *   ensures:    copies recognized Info.plist key value into corresponding *out field,
 *               truncated to KIRA_PLIST_MAX_STR - 1 bytes and NUL-terminated.
 *   terminates: O(strlen(key) + min(strlen(val), KIRA_PLIST_MAX_STR)).
 *   effects:    mutates *out.
 */
static void plist_store_kv(kira_plist_info_t *out, const char *key, const char *val) {
    if (out == NULL || key == NULL || val == NULL) {
        return;
    }
    char *dst = NULL;
    if (strcmp(key, "CFBundleIdentifier") == 0) {
        dst = out->bundle_id;
    } else if (strcmp(key, "CFBundleExecutable") == 0) {
        dst = out->executable;
    } else if (strcmp(key, "CFBundleShortVersionString") == 0) {
        dst = out->short_version;
    } else if (strcmp(key, "LSMinimumSystemVersion") == 0 ||
               strcmp(key, "MinimumOSVersion") == 0) {
        dst = out->min_os_version;
    }
    if (dst != NULL) {
        size_t n = strlen(val);
        if (n >= KIRA_PLIST_MAX_STR) {
            n = KIRA_PLIST_MAX_STR - 1u;
        }
        if (n > 0u) {
            memcpy(dst, val, n);
        }
        dst[n] = '\0';
    }
}

typedef enum {
    ENT_KEY_UNKNOWN = 0,
    ENT_KEY_BOOL_APP_SANDBOX,
    ENT_KEY_BOOL_NET_CLIENT,
    ENT_KEY_BOOL_NET_SERVER,
    ENT_KEY_BOOL_DEV_CAMERA,
    ENT_KEY_BOOL_DEV_MIC,
    ENT_KEY_BOOL_FILES_USER_RO,
    ENT_KEY_STR_DEFAULT_DP,
    ENT_KEY_ARR_APP_GROUPS,
    ENT_KEY_ARR_KEYCHAIN_GROUPS
} ent_key_kind_t;

/*
 * Contract: ent_classify_key
 *   requires:   key may be NULL or NUL-terminated.
 *   ensures:    returns matching ent_key_kind_t enum or ENT_KEY_UNKNOWN.
 *   terminates: O(1) bounded string comparisons.
 *   effects:    none (pure).
 */
static ent_key_kind_t ent_classify_key(const char *key) {
    if (key == NULL) {
        return ENT_KEY_UNKNOWN;
    }
    if (strcmp(key, "com.apple.security.app-sandbox") == 0) {
        return ENT_KEY_BOOL_APP_SANDBOX;
    }
    if (strcmp(key, "com.apple.security.network.client") == 0) {
        return ENT_KEY_BOOL_NET_CLIENT;
    }
    if (strcmp(key, "com.apple.security.network.server") == 0) {
        return ENT_KEY_BOOL_NET_SERVER;
    }
    if (strcmp(key, "com.apple.security.device.camera") == 0) {
        return ENT_KEY_BOOL_DEV_CAMERA;
    }
    if (strcmp(key, "com.apple.security.device.microphone") == 0) {
        return ENT_KEY_BOOL_DEV_MIC;
    }
    if (strcmp(key, "com.apple.security.files.user-selected.read-only") == 0) {
        return ENT_KEY_BOOL_FILES_USER_RO;
    }
    if (strcmp(key, "com.apple.developer.default-data-protection") == 0) {
        return ENT_KEY_STR_DEFAULT_DP;
    }
    if (strcmp(key, "com.apple.security.application-groups") == 0) {
        return ENT_KEY_ARR_APP_GROUPS;
    }
    if (strcmp(key, "keychain-access-groups") == 0) {
        return ENT_KEY_ARR_KEYCHAIN_GROUPS;
    }
    return ENT_KEY_UNKNOWN;
}

/*
 * Contract: ent_key_is_bool
 *   requires:   none.
 *   ensures:    returns true iff kind represents a boolean entitlement key.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool ent_key_is_bool(ent_key_kind_t kind) {
    return (kind == ENT_KEY_BOOL_APP_SANDBOX ||
            kind == ENT_KEY_BOOL_NET_CLIENT ||
            kind == ENT_KEY_BOOL_NET_SERVER ||
            kind == ENT_KEY_BOOL_DEV_CAMERA ||
            kind == ENT_KEY_BOOL_DEV_MIC ||
            kind == ENT_KEY_BOOL_FILES_USER_RO);
}

/*
 * Contract: ent_store_bool
 *   requires:   out may be NULL (no-op).
 *   ensures:    updates the boolean field in *out corresponding to kind.
 *   terminates: O(1).
 *   effects:    mutates *out.
 */
static void ent_store_bool(kira_plist_entitlements_t *out, ent_key_kind_t kind, bool val) {
    if (out == NULL) {
        return;
    }
    switch (kind) {
        case ENT_KEY_BOOL_APP_SANDBOX:
            out->app_sandbox_present = true;
            out->app_sandbox = val;
            break;
        case ENT_KEY_BOOL_NET_CLIENT:
            out->net_client = val;
            break;
        case ENT_KEY_BOOL_NET_SERVER:
            out->net_server = val;
            break;
        case ENT_KEY_BOOL_DEV_CAMERA:
            out->device_camera = val;
            break;
        case ENT_KEY_BOOL_DEV_MIC:
            out->device_microphone = val;
            break;
        case ENT_KEY_BOOL_FILES_USER_RO:
            out->files_user_ro = val;
            break;
        default:
            break;
    }
}

/*
 * Contract: read_be_uint
 *   requires:   p != NULL and 1 <= nbytes <= 8 (otherwise returns 0).
 *   ensures:    decodes nbytes big-endian unsigned integer without UB or alignment assumptions.
 *   terminates: O(nbytes), max 8 iterations.
 *   effects:    none (pure).
 */
static uint64_t read_be_uint(const uint8_t *p, size_t nbytes) {
    if (p == NULL || nbytes == 0u || nbytes > 8u) {
        return 0u;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

/*
 * Contract: plist_fnv1a64_bytes
 *   requires:   data != NULL or len == 0.
 *   ensures:    returns deterministic 64-bit FNV-1a digest over data[0..len-1]
 *               using integer-only arithmetic (no floating-point operations).
 *   terminates: O(len), single linear pass.
 *   effects:    none (pure).
 */
static uint64_t plist_fnv1a64_bytes(const uint8_t *data, size_t len) {
    const uint64_t fnv_offset = UINT64_C(0xCBF29CE484222325);
    const uint64_t fnv_prime  = UINT64_C(0x00000100000001B3);
    uint64_t h = fnv_offset;
    if (data == NULL || len == 0u) {
        return h;
    }
    for (size_t i = 0u; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= fnv_prime;
    }
    return h;
}

/*
 * Contract: plist_fnv1a64_cstr
 *   requires:   s may be NULL (returns FNV-1a-64 offset basis) or NUL-terminated.
 *   ensures:    returns deterministic 64-bit FNV-1a digest of s using integer-only
 *               arithmetic (no floating-point operations).
 *   terminates: O(strlen(s)).
 *   effects:    none (pure).
 */
static uint64_t plist_fnv1a64_cstr(const char *s) {
    if (s == NULL) {
        return UINT64_C(0xCBF29CE484222325);
    }
    return plist_fnv1a64_bytes((const uint8_t *)s, strlen(s));
}

/* ---------------- 0-Float INT8 Complexity Guard & Proof Record ---------------- */

#define KIRA_PLIST_ANOMALY_SCORE_THRESH ((int8_t)100)
#define KIRA_PLIST_PROOF_FLAG_BINARY    ((uint8_t)0x01u)
#define KIRA_PLIST_PROOF_FLAG_ANOMALY   ((uint8_t)0x02u)
#define KIRA_PLIST_PROOF_FLAG_HUGEPAGE  ((uint8_t)0x04u)

typedef struct {
    uint64_t input_digest;     /* FNV-1a-64 digest of raw input bytes */
    uint64_t proof_digest;     /* FNV-1a-64 digest over canonical record fields */
    uint64_t byte_len;
    uint64_t node_count;
    uint64_t edge_count;
    uint32_t max_depth;
    uint8_t  offset_int_size;
    uint8_t  object_ref_size;
    int8_t   complexity_score; /* bounded [0, 127], integer-only (0-float) */
    uint8_t  flags;            /* KIRA_PLIST_PROOF_FLAG_* bitmask */
} plist_proof_record_t;

_Static_assert(sizeof(plist_proof_record_t) <= 64u,
               "plist_proof_record_t must remain compact (<= 64 B)");

/*
 * Contract: plist_put_be64
 *   requires:   p != NULL and points to at least 8 writable bytes.
 *   ensures:    encodes v as 8 big-endian bytes in p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void plist_put_be64(uint8_t p[8], uint64_t v) {
    for (size_t i = 0u; i < 8u; i++) {
        p[7u - i] = (uint8_t)(v & 0xFFu);
        v >>= 8u;
    }
}

/*
 * Contract: plist_put_be32
 *   requires:   p != NULL and points to at least 4 writable bytes.
 *   ensures:    encodes v as 4 big-endian bytes in p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void plist_put_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)((v >> 24u) & 0xFFu);
    p[1] = (uint8_t)((v >> 16u) & 0xFFu);
    p[2] = (uint8_t)((v >>  8u) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

/*
 * Contract: plist_complexity_guard_int8
 *   requires:   score_out != NULL, anomaly_out != NULL.
 *   ensures:    computes a deterministic integer-only (0-float) complexity score
 *               clamped to [0, 127] in *score_out from graph depth, edge-to-node
 *               fanout/aliasing ratio, byte density, trailer int-width anomalies,
 *               and hugepage-tier scale; sets *anomaly_out = true iff score >=
 *               KIRA_PLIST_ANOMALY_SCORE_THRESH or extreme depth/fanout amplification.
 *   terminates: O(1), overflow-safe integer arithmetic only.
 *   effects:    writes *score_out and *anomaly_out.
 */
static int plist_complexity_guard_int8(uint64_t node_count, uint64_t edge_count,
                                       uint32_t max_depth, size_t byte_len,
                                       uint8_t offset_int_size, uint8_t object_ref_size,
                                       bool is_binary, int8_t *score_out,
                                       bool *anomaly_out) {
    if (score_out == NULL || anomaly_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }

    uint32_t score = 0u;
    bool extreme_fanout = false;

    /* Feature 1: depth pressure (0..35 pts) */
    uint32_t depth_cap = (max_depth > KIRA_PLIST_MAX_DEPTH) ? KIRA_PLIST_MAX_DEPTH : max_depth;
    score += (depth_cap * 35u) / KIRA_PLIST_MAX_DEPTH;
    if (max_depth > KIRA_PLIST_MAX_DEPTH) {
        score += 35u;
    }

    /* Feature 2: edge-to-node fanout / DAG aliasing ratio (0..40 pts) */
    if (node_count > 0u && edge_count > node_count) {
        uint64_t extra_edges = edge_count - node_count;
        uint64_t ratio = extra_edges / node_count;
        uint32_t fanout_pts = (ratio >= 40u) ? 40u : (uint32_t)ratio;
        score += fanout_pts;
        if (ratio >= 64u && edge_count > 1024u) {
            extreme_fanout = true;
        }
    }

    /* Feature 3: node density relative to byte length (0..25 pts) */
    if (node_count > 0u) {
        if (byte_len == 0u || node_count > (uint64_t)byte_len) {
            score += 25u;
        } else {
            uint64_t bytes_per_node = (uint64_t)byte_len / node_count;
            if (bytes_per_node < 4u) {
                score += (uint32_t)((4u - bytes_per_node) * 5u);
            }
        }
    }

    /* Feature 4: binary trailer integer-width anomaly (0..20 pts) */
    if (is_binary) {
        if (object_ref_size == 8u && node_count <= UINT64_C(65536)) {
            score += 12u;
        }
        if (offset_int_size == 8u && byte_len < (size_t)KIRA_HUGEPAGE_SIZE) {
            score += 8u;
        }
    }

    /* Feature 5: hugepage-tier scale indicator (0..7 pts) */
    if (byte_len >= KIRA_HUGEPAGE_SIZE) {
        score += 7u;
    }

    if (score > 127u) {
        score = 127u;
    }
    int8_t s8 = (int8_t)score;
    *score_out = s8;
    *anomaly_out = (s8 >= KIRA_PLIST_ANOMALY_SCORE_THRESH ||
                    max_depth > KIRA_PLIST_MAX_DEPTH ||
                    extreme_fanout);
    return KIRA_PLIST_OK;
}

/*
 * Contract: plist_build_proof_record
 *   requires:   rec_out != NULL, (input_buf != NULL || input_len == 0).
 *   ensures:    populates *rec_out with FNV-1a-64 input_digest, integer-only INT8
 *               complexity_score, flags bitmask, and canonical big-endian FNV-1a-64
 *               proof_digest over all record fields (zero floating-point operations).
 *   terminates: O(input_len) when input_len > 0; O(1) for record hashing.
 *   effects:    writes *rec_out.
 */
static int plist_build_proof_record(const uint8_t *input_buf, size_t input_len,
                                    uint64_t node_count, uint64_t edge_count,
                                    uint32_t max_depth, uint8_t offset_int_size,
                                    uint8_t object_ref_size, bool is_binary,
                                    bool uses_hugepage, plist_proof_record_t *rec_out) {
    if (rec_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (input_buf == NULL && input_len > 0u) {
        return KIRA_PLIST_ERR_INVAL;
    }

    int8_t score = 0;
    bool anomaly = false;
    int rc = plist_complexity_guard_int8(node_count, edge_count, max_depth, input_len,
                                         offset_int_size, object_ref_size, is_binary,
                                         &score, &anomaly);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint8_t flags = 0u;
    if (is_binary) {
        flags |= KIRA_PLIST_PROOF_FLAG_BINARY;
    }
    if (anomaly) {
        flags |= KIRA_PLIST_PROOF_FLAG_ANOMALY;
    }
    if (uses_hugepage) {
        flags |= KIRA_PLIST_PROOF_FLAG_HUGEPAGE;
    }

    uint64_t input_digest = plist_fnv1a64_bytes(input_buf, input_len);

    uint8_t canon[40];
    plist_put_be64(canon +  0, input_digest);
    plist_put_be64(canon +  8, (uint64_t)input_len);
    plist_put_be64(canon + 16, node_count);
    plist_put_be64(canon + 24, edge_count);
    plist_put_be32(canon + 32, max_depth);
    canon[36] = offset_int_size;
    canon[37] = object_ref_size;
    canon[38] = (uint8_t)score;
    canon[39] = flags;

    uint64_t proof_digest = plist_fnv1a64_bytes(canon, sizeof(canon));

    rec_out->input_digest     = input_digest;
    rec_out->proof_digest     = proof_digest;
    rec_out->byte_len         = (uint64_t)input_len;
    rec_out->node_count       = node_count;
    rec_out->edge_count       = edge_count;
    rec_out->max_depth        = max_depth;
    rec_out->offset_int_size  = offset_int_size;
    rec_out->object_ref_size  = object_ref_size;
    rec_out->complexity_score = score;
    rec_out->flags            = flags;
    return KIRA_PLIST_OK;
}

/* ---------------- Binary Plist (bplist00) ---------------- */

typedef struct {
    uint8_t  offset_int_size;
    uint8_t  object_ref_size;
    uint64_t num_objects;
    uint64_t top_object;
    uint64_t offset_table_offset;
    uint64_t body_end;
} bplist_trailer_t;

typedef struct {
    uint8_t         *state;
    size_t           state_bytes;
    kira_huge_buf_t  arena;
    bool             uses_arena;
    uint64_t         visited_nodes;
    uint64_t         traversed_edges;
    uint32_t         max_depth;
} bplist_val_ctx_t;

/*
 * Contract: valid_int_width
 *   requires:   none.
 *   ensures:    returns true iff w is 1, 2, 4, or 8.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool valid_int_width(uint8_t w) {
    return (w == 1u || w == 2u || w == 4u || w == 8u);
}

/*
 * Contract: bplist_val_ctx_init
 *   requires:   ctx != NULL, small_buf != NULL, small_cap >= KIRA_PLIST_SMALL_STATE_BYTES,
 *               0 < num_objects <= KIRA_PLIST_MAX_OBJS.
 *   ensures:    initializes zeroed 2-bit-per-object state table in small_buf (for small plists)
 *               or in a 2 MiB MADV_HUGEPAGE arena via plist_stage_arena_alloc (for large plists).
 *   terminates: O(1) syscall or O(small_cap) memset.
 *   effects:    mutates *ctx and small_buf; may allocate 2 MiB MADV_HUGEPAGE arena.
 */
static int bplist_val_ctx_init(bplist_val_ctx_t *ctx, uint8_t *small_buf, size_t small_cap,
                               uint64_t num_objects, size_t input_len) {
    if (ctx == NULL || small_buf == NULL || num_objects == 0u ||
        num_objects > KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    size_t need_bytes = (size_t)((num_objects + 3u) / 4u);
    if (num_objects <= KIRA_PLIST_SMALL_OBJ_THRESH &&
        input_len < KIRA_HUGEPAGE_SIZE &&
        need_bytes <= small_cap) {
        memset(small_buf, 0, need_bytes);
        ctx->state = small_buf;
        ctx->state_bytes = need_bytes;
        ctx->uses_arena = false;
        return KIRA_PLIST_OK;
    }
    if (plist_stage_arena_alloc(need_bytes, true, &ctx->arena) != KIRA_PLIST_OK) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    ctx->state = (uint8_t *)ctx->arena.ptr;
    ctx->state_bytes = need_bytes;
    ctx->uses_arena = true;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_val_ctx_free
 *   requires:   ctx may be NULL (no-op).
 *   ensures:    releases any allocated MADV_HUGEPAGE arena and zeroes *ctx.
 *   terminates: O(1).
 *   effects:    frees arena memory if ctx->uses_arena is true.
 */
static void bplist_val_ctx_free(bplist_val_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->uses_arena) {
        kira_huge_free(&ctx->arena);
    }
    ctx->state = NULL;
    ctx->state_bytes = 0u;
    ctx->uses_arena = false;
}

/*
 * Contract: bplist_val_get_state
 *   requires:   ctx != NULL, ctx->state != NULL, (idx >> 2) < ctx->state_bytes.
 *   ensures:    returns 2-bit object state (0=unvisited, 1=visiting, 2=visited).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint8_t bplist_val_get_state(const bplist_val_ctx_t *ctx, uint64_t idx) {
    size_t byte_i = (size_t)(idx >> 2u);
    unsigned shift = (unsigned)((idx & 3u) << 1u);
    return (uint8_t)((ctx->state[byte_i] >> shift) & 0x03u);
}

/*
 * Contract: bplist_val_set_state
 *   requires:   ctx != NULL, ctx->state != NULL, (idx >> 2) < ctx->state_bytes, st <= 3.
 *   ensures:    sets 2-bit state for object idx to st.
 *   terminates: O(1).
 *   effects:    mutates ctx->state[idx >> 2].
 */
static void bplist_val_set_state(bplist_val_ctx_t *ctx, uint64_t idx, uint8_t st) {
    size_t byte_i = (size_t)(idx >> 2u);
    unsigned shift = (unsigned)((idx & 3u) << 1u);
    uint8_t mask = (uint8_t)(0x03u << shift);
    ctx->state[byte_i] = (uint8_t)((ctx->state[byte_i] & ~mask) | ((st & 0x03u) << shift));
}

/*
 * Contract: bplist_get_offset
 *   requires:   buf != NULL, tr != NULL, off_out != NULL.
 *   ensures:    validates idx < tr->num_objects and offset-table bounds without overflow;
 *               writes body offset in [8, tr->offset_table_offset) to *off_out.
 *   terminates: O(1).
 *   effects:    writes *off_out on KIRA_PLIST_OK.
 */
static int bplist_get_offset(const uint8_t *buf, const bplist_trailer_t *tr,
                             uint64_t idx, uint64_t *off_out) {
    if (buf == NULL || tr == NULL || off_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (idx >= tr->num_objects) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t step = (uint64_t)tr->offset_int_size;
    if (step == 0u || tr->offset_table_offset >= tr->body_end) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t table_avail = tr->body_end - tr->offset_table_offset;
    if (idx >= table_avail / step) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t pos = tr->offset_table_offset + idx * step;
    if (pos > tr->body_end - step) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint64_t off = read_be_uint(buf + pos, tr->offset_int_size);
    if (off < 8u || off >= tr->offset_table_offset) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    *off_out = off;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_count
 *   requires:   buf != NULL, count_out != NULL, next_pos != NULL.
 *   ensures:    decodes inline nibble count (< 0x0F) or extended bplist integer count;
 *               rejects negative 64-bit two's complement counts and out-of-bounds reads.
 *   terminates: O(1).
 *   effects:    writes *count_out and *next_pos on KIRA_PLIST_OK.
 */
static int bplist_read_count(const uint8_t *buf, uint64_t limit, uint64_t pos,
                             uint8_t low, uint64_t *count_out, uint64_t *next_pos) {
    if (buf == NULL || count_out == NULL || next_pos == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (pos > limit) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (low < 0x0Fu) {
        *count_out = (uint64_t)low;
        *next_pos = pos;
        return KIRA_PLIST_OK;
    }
    if (pos >= limit) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint8_t m = buf[pos];
    if ((m & 0xF0u) != 0x10u) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    uint8_t exp = (uint8_t)(m & 0x0Fu);
    if (exp > 3u) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t nbytes = (uint64_t)1u << exp;
    uint64_t after_marker = pos + 1u;
    if (after_marker > limit || nbytes > limit - after_marker) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint64_t cnt = read_be_uint(buf + after_marker, (size_t)nbytes);
    /* Apple bplist encodes 8-byte integer counts as signed two's complement */
    if (exp == 3u && (cnt & (UINT64_C(1) << 63)) != 0u) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    *count_out = cnt;
    *next_pos = after_marker + nbytes;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_validate_utf16be
 *   requires:   p != NULL or unit_count == 0.
 *   ensures:    returns KIRA_PLIST_OK iff p[0..2*unit_count-1] is valid NUL-free UTF-16BE
 *               with properly paired surrogates.
 *   terminates: O(unit_count).
 *   effects:    none (pure).
 */
static int bplist_validate_utf16be(const uint8_t *p, uint64_t unit_count) {
    if (unit_count == 0u) {
        return KIRA_PLIST_OK;
    }
    if (p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    for (uint64_t i = 0u; i < unit_count; i++) {
        uint16_t ch = (uint16_t)read_be_uint(p + i * 2u, 2u);
        if (ch == 0u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (ch >= 0xDC00u && ch <= 0xDFFFu) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (ch >= 0xD800u && ch <= 0xDBFFu) {
            if (i + 1u >= unit_count) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            uint16_t lo = (uint16_t)read_be_uint(p + (i + 1u) * 2u, 2u);
            if (lo < 0xDC00u || lo > 0xDFFFu) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            i++;
        }
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_str_impl
 *   requires:   buf != NULL, tr != NULL, dst != NULL, dst_cap > 0, is_str != NULL.
 *   ensures:    decodes ASCII/UTF-8 (0x50) or UTF-16BE (0x60) object into NUL-terminated dst,
 *               rejecting embedded NULs, invalid UTF-8, and unpaired UTF-16 surrogates;
 *               if reject_trunc is true, returns KIRA_PLIST_ERR_OVERFLOW on truncation.
 *   terminates: O(count).
 *   effects:    writes dst and *is_str.
 */
static int bplist_read_str_impl(const uint8_t *buf, const bplist_trailer_t *tr,
                                uint64_t obj_idx, char *dst, size_t dst_cap,
                                bool reject_trunc, bool *is_str) {
    if (buf == NULL || tr == NULL || dst == NULL || dst_cap == 0u || is_str == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint64_t off = 0;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t limit = tr->offset_table_offset;
    uint8_t marker = buf[off];
    uint8_t hi = (uint8_t)(marker & 0xF0u);
    uint8_t lo = (uint8_t)(marker & 0x0Fu);

    *is_str = false;
    dst[0] = '\0';

    if (hi != 0x50u && hi != 0x60u) {
        return KIRA_PLIST_OK;
    }

    uint64_t count = 0;
    uint64_t start = 0;
    rc = bplist_read_count(buf, limit, off + 1u, lo, &count, &start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    if (hi == 0x50u) {
        if (count > limit - start) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        rc = utf8_validate_buf(buf + start, (size_t)count);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (reject_trunc && count >= (uint64_t)dst_cap) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        size_t pos = 0u;
        size_t out_i = 0u;
        while (pos < (size_t)count) {
            size_t slen = 0u;
            rc = utf8_validate_step(buf + start + pos, (size_t)count - pos, &slen);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
            if (out_i + slen < dst_cap) {
                memcpy(dst + out_i, buf + start + pos, slen);
                out_i += slen;
            } else {
                break;
            }
            pos += slen;
        }
        dst[out_i] = '\0';
        *is_str = true;
        return KIRA_PLIST_OK;
    }

    /* UTF-16BE string */
    if (count > (limit - start) / 2u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    rc = bplist_validate_utf16be(buf + start, count);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    size_t out_i = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint16_t ch = (uint16_t)read_be_uint(buf + start + i * 2u, 2u);
        uint32_t cp = (uint32_t)ch;
        if (ch >= 0xD800u && ch <= 0xDBFFu) {
            uint16_t low_s = (uint16_t)read_be_uint(buf + start + (i + 1u) * 2u, 2u);
            cp = 0x10000u + ((((uint32_t)ch - 0xD800u) << 10) | ((uint32_t)low_s - 0xDC00u));
            i++;
        }
        uint8_t enc[4];
        size_t elen = 0u;
        utf8_encode_cp(cp, enc, &elen);
        if (out_i + elen < dst_cap) {
            memcpy(dst + out_i, enc, elen);
            out_i += elen;
        } else if (reject_trunc) {
            return KIRA_PLIST_ERR_OVERFLOW;
        } else {
            break;
        }
    }
    dst[out_i] = '\0';
    *is_str = true;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_str
 *   requires:   buf != NULL, tr != NULL, dst != NULL, dst_cap > 0, is_str != NULL.
 *   ensures:    reads bplist00 string allowing safe truncation into dst.
 *   terminates: O(count).
 *   effects:    writes dst and *is_str.
 */
static int bplist_read_str(const uint8_t *buf, const bplist_trailer_t *tr,
                           uint64_t obj_idx, char *dst, size_t dst_cap, bool *is_str) {
    return bplist_read_str_impl(buf, tr, obj_idx, dst, dst_cap, false, is_str);
}

/*
 * Contract: bplist_read_bool
 *   requires:   buf != NULL, tr != NULL, val_out != NULL, is_bool != NULL.
 *   ensures:    sets *is_bool = true and *val_out on 0x08/0x09 markers; otherwise *is_bool = false.
 *   terminates: O(1).
 *   effects:    writes *val_out and *is_bool.
 */
static int bplist_read_bool(const uint8_t *buf, const bplist_trailer_t *tr,
                            uint64_t obj_idx, bool *val_out, bool *is_bool) {
    if (buf == NULL || tr == NULL || val_out == NULL || is_bool == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint64_t off = 0;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint8_t marker = buf[off];
    if (marker == 0x08u) {
        *val_out = false;
        *is_bool = true;
        return KIRA_PLIST_OK;
    }
    if (marker == 0x09u) {
        *val_out = true;
        *is_bool = true;
        return KIRA_PLIST_OK;
    }
    *val_out = false;
    *is_bool = false;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_str_array
 *   requires:   buf != NULL, tr != NULL, items != NULL, count_out != NULL, is_arr != NULL.
 *   ensures:    reads bplist00 array of <= max_items non-truncated strings into items[][64].
 *   terminates: O(count * str_len).
 *   effects:    writes items, *count_out, and *is_arr.
 */
static int bplist_read_str_array(const uint8_t *buf, const bplist_trailer_t *tr,
                                 uint64_t obj_idx,
                                 char items[][KIRA_PLIST_ENT_GROUP_LEN],
                                 uint32_t max_items, uint32_t *count_out,
                                 bool *is_arr) {
    if (buf == NULL || tr == NULL || items == NULL || count_out == NULL || is_arr == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint64_t off = 0;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t limit = tr->offset_table_offset;
    uint8_t marker = buf[off];
    uint8_t hi = (uint8_t)(marker & 0xF0u);
    uint8_t lo = (uint8_t)(marker & 0x0Fu);

    *is_arr = false;
    if (hi != 0xA0u) {
        return KIRA_PLIST_OK;
    }

    uint64_t count = 0;
    uint64_t start = 0;
    rc = bplist_read_count(buf, limit, off + 1u, lo, &count, &start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t ref_sz = (uint64_t)tr->object_ref_size;
    if (count > tr->num_objects || count > (limit - start) / ref_sz) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (count > (uint64_t)max_items) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    memset(items, 0, (size_t)max_items * KIRA_PLIST_ENT_GROUP_LEN);
    *count_out = 0u;

    for (uint64_t i = 0; i < count; i++) {
        uint64_t elem_ref = read_be_uint(buf + start + i * ref_sz, tr->object_ref_size);
        bool elem_is_str = false;
        rc = bplist_read_str_impl(buf, tr, elem_ref, items[i], KIRA_PLIST_ENT_GROUP_LEN,
                                  true, &elem_is_str);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (!elem_is_str) {
            return KIRA_PLIST_ERR_FORMAT;
        }
    }

    *count_out = (uint32_t)count;
    *is_arr = true;
    return KIRA_PLIST_OK;
}

typedef struct {
    uint64_t obj_idx;
    uint64_t start;
    uint64_t vals_start;
    uint64_t count;
    uint64_t next_i;
    uint8_t  hi;
    uint8_t  phase; /* 0 = dict key / array or set elem, 1 = dict value */
} bplist_dfs_frame_t;

_Static_assert(sizeof(bplist_dfs_frame_t) * KIRA_PLIST_MAX_DEPTH < 4096u,
               "bplist iterative validation stack must stay well below 64 KiB");

/*
 * Contract: bplist_check_dup_refs
 *   requires:   buf != NULL, ref_sz in {1, 2, 4, 8},
 *               buf[start .. start + count * ref_sz - 1] is in bounds.
 *   ensures:    returns KIRA_PLIST_OK iff all count references are pairwise distinct
 *               and strictly < num_objects; returns KIRA_PLIST_ERR_OVERFLOW on OOB ref
 *               and KIRA_PLIST_ERR_FORMAT on duplicate ref.
 *   terminates: O(count^2) for count <= 64; O(count) expected with bounded linear
 *               probing in a power-of-two table (2 MiB MADV_HUGEPAGE arena for large
 *               tables, no 4 MiB cap) for count > 64.
 *   effects:    allocates and frees a temporary hash table iff count > 64.
 */
static int bplist_check_dup_refs(const uint8_t *buf, uint64_t start,
                                 uint64_t count, uint8_t ref_sz,
                                 uint64_t num_objects) {
    if (buf == NULL || !valid_int_width(ref_sz)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (count == 0u) {
        return KIRA_PLIST_OK;
    }
    if (count == 1u) {
        uint64_t r0 = read_be_uint(buf + start, ref_sz);
        return (r0 < num_objects) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_OVERFLOW;
    }
    if (count <= 64u) {
        for (uint64_t i = 0u; i < count; i++) {
            uint64_t ri = read_be_uint(buf + start + i * (uint64_t)ref_sz, ref_sz);
            if (ri >= num_objects) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            for (uint64_t j = i + 1u; j < count; j++) {
                uint64_t rj = read_be_uint(buf + start + j * (uint64_t)ref_sz, ref_sz);
                if (rj == ri) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
            }
        }
        return KIRA_PLIST_OK;
    }

    /* Power-of-two open-addressed table at <= 50% load factor */
    if (count > (UINT64_MAX >> 2u) || count > (uint64_t)(SIZE_MAX >> 1u)) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t cap = 128u;
    size_t target = (size_t)count * 2u;
    while (cap < target) {
        if (cap > (SIZE_MAX >> 1u)) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        cap <<= 1u;
    }
    if (cap > (SIZE_MAX / sizeof(uint64_t))) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t table_bytes = cap * sizeof(uint64_t);
    kira_huge_buf_t hbuf = { NULL, 0u, false };
    int rc = (table_bytes >= KIRA_HUGEPAGE_SIZE)
                 ? plist_stage_arena_alloc(table_bytes, true, &hbuf)
                 : (kira_huge_alloc(table_bytes, true, &hbuf)
                        ? KIRA_PLIST_OK
                        : KIRA_PLIST_ERR_OVERFLOW);
    if (rc != KIRA_PLIST_OK || hbuf.ptr == NULL) {
        kira_huge_free(&hbuf);
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    uint64_t *slots = (uint64_t *)hbuf.ptr;
    size_t mask = cap - 1u;
    /* Store (ref + 1) so 0 means empty slot; safe because ref < num_objects <= KIRA_PLIST_MAX_OBJS */
    for (uint64_t i = 0u; i < count; i++) {
        uint64_t r = read_be_uint(buf + start + i * (uint64_t)ref_sz, ref_sz);
        if (r >= num_objects) {
            kira_huge_free(&hbuf);
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        uint64_t key = r + 1u;
        size_t pos = (size_t)((r * UINT64_C(11400714819323198485)) >> 32u) & mask;
        for (size_t probe = 0u; probe < cap; probe++) {
            uint64_t cur = slots[pos];
            if (cur == 0u) {
                slots[pos] = key;
                break;
            }
            if (cur == key) {
                kira_huge_free(&hbuf);
                return KIRA_PLIST_ERR_FORMAT;
            }
            pos = (pos + 1u) & mask;
        }
    }
    kira_huge_free(&hbuf);
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_validate_obj
 *   requires:   buf != NULL, tr != NULL, vctx != NULL, vctx->state != NULL.
 *   ensures:    iteratively validates the object graph reachable from obj_idx in O(V + E)
 *               using an explicit bounded stack of size KIRA_PLIST_MAX_DEPTH and 2-bit
 *               gray/black cycle/DAG tracking; rejects cycles and depth >
 *               KIRA_PLIST_MAX_DEPTH with KIRA_PLIST_ERR_DEPTH, bounds/count errors with
 *               KIRA_PLIST_ERR_OVERFLOW/TRUNCATED, duplicate set/dict-key references and
 *               malformed markers/strings with KIRA_PLIST_ERR_FORMAT.
 *   terminates: bounded by tr->num_objects, total container edges, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    updates vctx->state, vctx->visited_nodes, vctx->traversed_edges, vctx->max_depth.
 */
static int bplist_validate_obj(const uint8_t *buf, const bplist_trailer_t *tr,
                               uint64_t obj_idx, uint32_t depth, bplist_val_ctx_t *vctx) {
    if (buf == NULL || tr == NULL || vctx == NULL || vctx->state == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }

    bplist_dfs_frame_t stack[KIRA_PLIST_MAX_DEPTH];
    uint32_t sp = 0u;
    uint64_t cur_idx = obj_idx;
    uint32_t cur_depth = depth;
    bool descending = true;

    for (;;) {
        if (descending) {
            if (cur_idx >= tr->num_objects) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            uint8_t st = bplist_val_get_state(vctx, cur_idx);
            if (st == 1u) {
                return KIRA_PLIST_ERR_DEPTH;
            }
            if (cur_depth > KIRA_PLIST_MAX_DEPTH) {
                return KIRA_PLIST_ERR_DEPTH;
            }
            if (st == 2u) {
                descending = false;
                continue;
            }

            if (cur_depth > vctx->max_depth) {
                vctx->max_depth = cur_depth;
            }
            if (vctx->visited_nodes < UINT64_MAX) {
                vctx->visited_nodes++;
            }
            bplist_val_set_state(vctx, cur_idx, 1u);

            uint64_t off = 0u;
            int rc = bplist_get_offset(buf, tr, cur_idx, &off);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
            uint64_t limit = tr->offset_table_offset;
            uint8_t marker = buf[off];
            uint8_t hi = (uint8_t)(marker & 0xF0u);
            uint8_t lo = (uint8_t)(marker & 0x0Fu);
            uint64_t pos = off + 1u;

            switch (hi) {
                case 0x00u:
                    if (lo != 0x00u && lo != 0x08u && lo != 0x09u && lo != 0x0Fu) {
                        return KIRA_PLIST_ERR_FORMAT;
                    }
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                case 0x10u: {
                    if (lo > 4u) {
                        return KIRA_PLIST_ERR_OVERFLOW;
                    }
                    uint64_t n = (uint64_t)1u << lo;
                    if (n > limit - pos) {
                        return KIRA_PLIST_ERR_TRUNCATED;
                    }
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                }
                case 0x20u: {
                    if (lo != 2u && lo != 3u) {
                        return KIRA_PLIST_ERR_FORMAT;
                    }
                    uint64_t n = (uint64_t)1u << lo;
                    if (n > limit - pos) {
                        return KIRA_PLIST_ERR_TRUNCATED;
                    }
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                }
                case 0x30u:
                    if (lo != 0x03u) {
                        return KIRA_PLIST_ERR_FORMAT;
                    }
                    if (8u > limit - pos) {
                        return KIRA_PLIST_ERR_TRUNCATED;
                    }
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                case 0x40u: {
                    uint64_t count = 0u, start = 0u;
                    rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
                    if (rc != KIRA_PLIST_OK) return rc;
                    if (count > limit - start) return KIRA_PLIST_ERR_TRUNCATED;
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                }
                case 0x50u: {
                    uint64_t count = 0u, start = 0u;
                    rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
                    if (rc != KIRA_PLIST_OK) return rc;
                    if (count > limit - start) return KIRA_PLIST_ERR_TRUNCATED;
                    rc = utf8_validate_buf(buf + start, (size_t)count);
                    if (rc != KIRA_PLIST_OK) return rc;
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                }
                case 0x60u: {
                    uint64_t count = 0u, start = 0u;
                    rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
                    if (rc != KIRA_PLIST_OK) return rc;
                    if (count > (limit - start) / 2u) return KIRA_PLIST_ERR_TRUNCATED;
                    rc = bplist_validate_utf16be(buf + start, count);
                    if (rc != KIRA_PLIST_OK) return rc;
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                }
                case 0x80u: {
                    uint64_t n = (uint64_t)lo + 1u;
                    if (n > limit - pos) return KIRA_PLIST_ERR_TRUNCATED;
                    bplist_val_set_state(vctx, cur_idx, 2u);
                    descending = false;
                    break;
                }
                case 0xA0u:
                case 0xC0u: {
                    uint64_t count = 0u, start = 0u;
                    rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
                    if (rc != KIRA_PLIST_OK) return rc;
                    uint64_t ref_sz = (uint64_t)tr->object_ref_size;
                    if (ref_sz == 0u || count > tr->num_objects ||
                        count > (limit - start) / ref_sz) {
                        return KIRA_PLIST_ERR_OVERFLOW;
                    }
                    if (hi == 0xC0u) {
                        rc = bplist_check_dup_refs(buf, start, count,
                                                   tr->object_ref_size, tr->num_objects);
                        if (rc != KIRA_PLIST_OK) return rc;
                    }
                    if (count == 0u) {
                        bplist_val_set_state(vctx, cur_idx, 2u);
                        descending = false;
                    } else if (sp >= KIRA_PLIST_MAX_DEPTH) {
                        return KIRA_PLIST_ERR_DEPTH;
                    } else {
                        stack[sp].obj_idx = cur_idx;
                        stack[sp].start = start;
                        stack[sp].vals_start = 0u;
                        stack[sp].count = count;
                        stack[sp].next_i = 0u;
                        stack[sp].hi = hi;
                        stack[sp].phase = 0u;
                        sp++;
                        descending = false;
                    }
                    break;
                }
                case 0xD0u: {
                    uint64_t count = 0u, start = 0u;
                    rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
                    if (rc != KIRA_PLIST_OK) return rc;
                    uint64_t ref_sz = (uint64_t)tr->object_ref_size;
                    if (ref_sz == 0u || count > tr->num_objects ||
                        count > (limit - start) / (2u * ref_sz)) {
                        return KIRA_PLIST_ERR_OVERFLOW;
                    }
                    rc = bplist_check_dup_refs(buf, start, count,
                                               tr->object_ref_size, tr->num_objects);
                    if (rc != KIRA_PLIST_OK) return rc;
                    if (count == 0u) {
                        bplist_val_set_state(vctx, cur_idx, 2u);
                        descending = false;
                    } else if (sp >= KIRA_PLIST_MAX_DEPTH) {
                        return KIRA_PLIST_ERR_DEPTH;
                    } else {
                        stack[sp].obj_idx = cur_idx;
                        stack[sp].start = start;
                        stack[sp].vals_start = start + count * ref_sz;
                        stack[sp].count = count;
                        stack[sp].next_i = 0u;
                        stack[sp].hi = hi;
                        stack[sp].phase = 0u;
                        sp++;
                        descending = false;
                    }
                    break;
                }
                default:
                    return KIRA_PLIST_ERR_FORMAT;
            }
            continue;
        }

        if (sp == 0u) {
            return KIRA_PLIST_OK;
        }

        bplist_dfs_frame_t *fr = &stack[sp - 1u];
        if (fr->next_i >= fr->count) {
            bplist_val_set_state(vctx, fr->obj_idx, 2u);
            sp--;
            continue;
        }

        uint64_t ref_sz = (uint64_t)tr->object_ref_size;
        uint64_t ref_off = 0u;
        if (fr->hi == 0xD0u) {
            if (fr->phase == 0u) {
                ref_off = fr->start + fr->next_i * ref_sz;
                fr->phase = 1u;
            } else {
                ref_off = fr->vals_start + fr->next_i * ref_sz;
                fr->phase = 0u;
                fr->next_i++;
            }
        } else {
            ref_off = fr->start + fr->next_i * ref_sz;
            fr->next_i++;
        }

        if (vctx->traversed_edges < UINT64_MAX) {
            vctx->traversed_edges++;
        }
        cur_idx = read_be_uint(buf + ref_off, tr->object_ref_size);
        if (sp > UINT32_MAX - depth) {
            return KIRA_PLIST_ERR_DEPTH;
        }
        cur_depth = depth + sp;
        descending = true;
    }
}

/*
 * Contract: bplist_validate_trailer
 *   requires:   trailer32 != NULL, tr != NULL, len >= 40u.
 *   ensures:    decodes the 32-byte bplist00 trailer into *tr and enforces:
 *                 - offset_int_size in {1, 2, 4, 8} (power-of-two width)
 *                 - object_ref_size in {1, 2, 4, 8} (power-of-two width)
 *                 - 0 < num_objects <= KIRA_PLIST_MAX_OBJS
 *                 - num_objects <= 2^(8 * object_ref_size) when object_ref_size < 8
 *                 - top_object < num_objects
 *                 - 8 < offset_table_offset < body_end (where body_end = len - 32)
 *                 - num_objects <= (body_end - offset_table_offset) / offset_int_size
 *               using subtraction-safe arithmetic with no 4 MiB artificial cap.
 *   terminates: O(1).
 *   effects:    writes *tr.
 */
static int bplist_validate_trailer(const uint8_t trailer32[32], size_t len,
                                   bplist_trailer_t *tr) {
    if (trailer32 == NULL || tr == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (len < 40u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    tr->offset_int_size     = trailer32[6];
    tr->object_ref_size     = trailer32[7];
    tr->num_objects         = read_be_uint(trailer32 + 8, 8);
    tr->top_object          = read_be_uint(trailer32 + 16, 8);
    tr->offset_table_offset = read_be_uint(trailer32 + 24, 8);
    tr->body_end            = (uint64_t)(len - 32u);

    if (!valid_int_width(tr->offset_int_size) || !valid_int_width(tr->object_ref_size)) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (tr->num_objects == 0u || tr->num_objects > KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (tr->object_ref_size < 8u) {
        uint64_t max_refs = UINT64_C(1) << (unsigned)(tr->object_ref_size * 8u);
        if (tr->num_objects > max_refs) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
    }
    if (tr->top_object >= tr->num_objects) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (tr->offset_table_offset <= 8u || tr->offset_table_offset >= tr->body_end) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t table_avail = tr->body_end - tr->offset_table_offset;
    if (tr->num_objects > table_avail / (uint64_t)tr->offset_int_size) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_stage_and_verify_offset_table
 *   requires:   buf != NULL, tr != NULL, offset_int_size in {1, 2, 4, 8},
 *               0 < num_objects <= KIRA_PLIST_MAX_OBJS,
 *               8 < offset_table_offset < body_end, body_end <= input_len.
 *   ensures:    overflow-safely validates that the entire offset table spans
 *               within [offset_table_offset, body_end) with no 4 MiB cap;
 *               stages a power-of-two open-addressed table (using a 2 MiB
 *               MADV_HUGEPAGE arena via kira_huge_alloc_tier when table size
 *               >= KIRA_HUGEPAGE_SIZE or input_len >= KIRA_HUGEPAGE_SIZE) and
 *               verifies every entry lies in [8, offset_table_offset) and is
 *               pairwise distinct (rejecting object-table aliasing attacks).
 *               Writes whether a hugepage arena was used to *used_arena_out
 *               when non-NULL.
 *   terminates: O(num_objects) expected with bounded probe loop (cap probes).
 *   effects:    allocates and frees a temporary staging table; writes
 *               *used_arena_out if non-NULL.
 */
static int bplist_stage_and_verify_offset_table(const uint8_t *buf,
                                                const bplist_trailer_t *tr,
                                                size_t input_len,
                                                bool *used_arena_out) {
    if (used_arena_out != NULL) {
        *used_arena_out = false;
    }
    if (buf == NULL || tr == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (!valid_int_width(tr->offset_int_size)) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (tr->num_objects == 0u || tr->num_objects > KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (tr->offset_table_offset <= 8u ||
        tr->offset_table_offset >= tr->body_end ||
        tr->body_end > (uint64_t)input_len) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t step = (uint64_t)tr->offset_int_size;
    uint64_t table_avail = tr->body_end - tr->offset_table_offset;
    if (tr->num_objects > table_avail / step) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    if (tr->num_objects > (UINT64_MAX >> 2u) ||
        tr->num_objects > (uint64_t)(SIZE_MAX >> 1u)) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t cap = 64u;
    size_t target = (size_t)tr->num_objects * 2u;
    while (cap < target) {
        if (cap > (SIZE_MAX >> 1u)) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        cap <<= 1u;
    }
    if (cap > (SIZE_MAX / sizeof(uint64_t))) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t table_bytes = cap * sizeof(uint64_t);

    kira_huge_buf_t stage = { NULL, 0u, false };
    bool use_arena = (table_bytes >= KIRA_HUGEPAGE_SIZE) ||
                     (input_len >= KIRA_HUGEPAGE_SIZE);
    int rc = use_arena
                 ? plist_stage_arena_alloc(table_bytes, true, &stage)
                 : (kira_huge_alloc(table_bytes, true, &stage) &&
                    kira_huge_truss_buf_valid(&stage, table_bytes)
                        ? KIRA_PLIST_OK
                        : KIRA_PLIST_ERR_OVERFLOW);
    if (rc != KIRA_PLIST_OK || stage.ptr == NULL) {
        kira_huge_free(&stage);
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    uint64_t *slots = (uint64_t *)stage.ptr;
    size_t mask = cap - 1u;
    uint64_t limit = tr->offset_table_offset;

    for (uint64_t i = 0u; i < tr->num_objects; i++) {
        uint64_t pos = tr->offset_table_offset + i * step;
        if (pos > tr->body_end - step) {
            kira_huge_free(&stage);
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        uint64_t off = read_be_uint(buf + pos, tr->offset_int_size);
        if (off < 8u || off >= limit) {
            kira_huge_free(&stage);
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        /* All valid offsets are >= 8, so 0 unambiguously marks an empty slot. */
        size_t idx = (size_t)((off * UINT64_C(11400714819323198485)) >> 32u) & mask;
        bool inserted = false;
        for (size_t probe = 0u; probe < cap; probe++) {
            uint64_t cur = slots[idx];
            if (cur == 0u) {
                slots[idx] = off;
                inserted = true;
                break;
            }
            if (cur == off) {
                kira_huge_free(&stage);
                return KIRA_PLIST_ERR_FORMAT;
            }
            idx = (idx + 1u) & mask;
        }
        if (!inserted) {
            kira_huge_free(&stage);
            return KIRA_PLIST_ERR_OVERFLOW;
        }
    }

    kira_huge_free(&stage);
    if (used_arena_out != NULL) {
        *used_arena_out = use_arena;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_parse_header_and_validate
 *   requires:   buf != NULL, tr != NULL.
 *   ensures:    validates bplist00 magic, 32-byte trailer, overflow-safe offset-table
 *               bounds and pairwise offset distinctness (via bplist_stage_and_verify_offset_table),
 *               and full reachable object graph (cycle/DAG-checked, depth <= KIRA_PLIST_MAX_DEPTH)
 *               using a 2 MiB MADV_HUGEPAGE arena for large plists (no 4 MiB cap).
 *   terminates: O(V + E).
 *   effects:    writes *tr; allocates/frees temporary validation and offset-staging arenas.
 */
static int bplist_parse_header_and_validate(const uint8_t *buf, size_t len,
                                            bplist_trailer_t *tr) {
    if (buf == NULL || tr == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (len < 40u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (memcmp(buf, "bplist00", 8u) != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    int rc = bplist_validate_trailer(buf + (len - 32u), len, tr);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    rc = bplist_stage_and_verify_offset_table(buf, tr, len, NULL);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint8_t small_state[KIRA_PLIST_SMALL_STATE_BYTES];
    bplist_val_ctx_t vctx;
    rc = bplist_val_ctx_init(&vctx, small_state, sizeof(small_state),
                             tr->num_objects, len);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    rc = bplist_validate_obj(buf, tr, tr->top_object, 1u, &vctx);
    if (rc == KIRA_PLIST_OK) {
        int8_t score = 0;
        bool anomaly = false;
        int grc = plist_complexity_guard_int8(vctx.visited_nodes, vctx.traversed_edges,
                                              vctx.max_depth, len,
                                              tr->offset_int_size, tr->object_ref_size,
                                              true, &score, &anomaly);
        if (grc != KIRA_PLIST_OK) {
            rc = grc;
        } else if (anomaly) {
            rc = KIRA_PLIST_ERR_OVERFLOW;
        }
    }
    bplist_val_ctx_free(&vctx);
    return rc;
}

/*
 * Contract: bplist_parse_top_dict
 *   requires:   buf != NULL, tr != NULL, count_out != NULL, keys_start_out != NULL, vals_start_out != NULL.
 *   ensures:    validates bplist00 header/trailer/DAG and top-level dictionary bounds; writes *count_out,
 *               *keys_start_out, and *vals_start_out on KIRA_PLIST_OK.
 *   terminates: O(V + E).
 *   effects:    mutates *tr, *count_out, *keys_start_out, *vals_start_out.
 */
static int bplist_parse_top_dict(const uint8_t *buf, size_t len, bplist_trailer_t *tr,
                                 uint64_t *count_out, uint64_t *keys_start_out,
                                 uint64_t *vals_start_out) {
    if (buf == NULL || tr == NULL || count_out == NULL ||
        keys_start_out == NULL || vals_start_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    int rc = bplist_parse_header_and_validate(buf, len, tr);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint64_t top_off = 0;
    rc = bplist_get_offset(buf, tr, tr->top_object, &top_off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint8_t marker = buf[top_off];
    if ((marker & 0xF0u) != 0xD0u) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    uint64_t count = 0, start = 0;
    rc = bplist_read_count(buf, tr->offset_table_offset, top_off + 1u,
                           (uint8_t)(marker & 0x0Fu), &count, &start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t ref_sz = (uint64_t)tr->object_ref_size;
    if (count > tr->num_objects ||
        count > (tr->offset_table_offset - start) / (2u * ref_sz)) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    *count_out      = count;
    *keys_start_out = start;
    *vals_start_out = start + count * ref_sz;
    return KIRA_PLIST_OK;
}

/*
 * Contract: parse_bplist
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    validates bplist00 Info.plist and populates *out with is_binary = true.
 *   terminates: O(V + E).
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE validation arena.
 */
static int parse_bplist(const uint8_t *buf, size_t len, kira_plist_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    bplist_trailer_t tr;
    uint64_t count = 0, start = 0, vals_start = 0;
    int rc = bplist_parse_top_dict(buf, len, &tr, &count, &start, &vals_start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint64_t ref_sz = (uint64_t)tr.object_ref_size;
    char key_buf[KIRA_PLIST_MAX_STR];
    char val_buf[KIRA_PLIST_MAX_STR];

    for (uint64_t i = 0; i < count; i++) {
        uint64_t kref = read_be_uint(buf + start + i * ref_sz, tr.object_ref_size);
        uint64_t vref = read_be_uint(buf + vals_start + i * ref_sz, tr.object_ref_size);
        bool k_is_str = false, v_is_str = false;
        rc = bplist_read_str(buf, &tr, kref, key_buf, sizeof(key_buf), &k_is_str);
        if (rc != KIRA_PLIST_OK) return rc;
        rc = bplist_read_str(buf, &tr, vref, val_buf, sizeof(val_buf), &v_is_str);
        if (rc != KIRA_PLIST_OK) return rc;
        if (k_is_str && v_is_str) {
            plist_store_kv(out, key_buf, val_buf);
        }
        if (out->entry_count == UINT32_MAX) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        out->entry_count++;
    }

    out->is_binary = true;
    return KIRA_PLIST_OK;
}

/*
 * Contract: parse_bplist_entitlements
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    validates bplist00 entitlements, rejects duplicate known keys and type
 *               mismatches, and populates *out with is_binary = true.
 *   terminates: O(V + E).
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE validation arena.
 */
static int parse_bplist_entitlements(const uint8_t *buf, size_t len,
                                     kira_plist_entitlements_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    bplist_trailer_t tr;
    uint64_t count = 0, start = 0, vals_start = 0;
    int rc = bplist_parse_top_dict(buf, len, &tr, &count, &start, &vals_start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint64_t ref_sz = (uint64_t)tr.object_ref_size;
    char key_buf[KIRA_PLIST_MAX_STR];
    uint32_t seen_mask = 0u;

    for (uint64_t i = 0; i < count; i++) {
        uint64_t kref = read_be_uint(buf + start + i * ref_sz, tr.object_ref_size);
        uint64_t vref = read_be_uint(buf + vals_start + i * ref_sz, tr.object_ref_size);
        bool k_is_str = false;
        rc = bplist_read_str_impl(buf, &tr, kref, key_buf, sizeof(key_buf), false, &k_is_str);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (k_is_str) {
            ent_key_kind_t kind = ent_classify_key(key_buf);
            if (kind != ENT_KEY_UNKNOWN) {
                uint32_t kbit = 1u << (unsigned)kind;
                if ((seen_mask & kbit) != 0u) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                seen_mask |= kbit;
            }
            if (ent_key_is_bool(kind)) {
                bool bval = false, is_bool = false;
                rc = bplist_read_bool(buf, &tr, vref, &bval, &is_bool);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_bool) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                ent_store_bool(out, kind, bval);
            } else if (kind == ENT_KEY_STR_DEFAULT_DP) {
                bool is_str = false;
                rc = bplist_read_str_impl(buf, &tr, vref,
                                          out->default_data_protection,
                                          sizeof(out->default_data_protection),
                                          true, &is_str);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_str) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
            } else if (kind == ENT_KEY_ARR_APP_GROUPS) {
                bool is_arr = false;
                rc = bplist_read_str_array(buf, &tr, vref,
                                           out->app_groups,
                                           KIRA_PLIST_MAX_ENT_GROUPS,
                                           &out->app_group_count,
                                           &is_arr);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_arr) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
            } else if (kind == ENT_KEY_ARR_KEYCHAIN_GROUPS) {
                bool is_arr = false;
                rc = bplist_read_str_array(buf, &tr, vref,
                                           out->keychain_groups,
                                           KIRA_PLIST_MAX_ENT_GROUPS,
                                           &out->keychain_group_count,
                                           &is_arr);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_arr) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
            }
        }
        if (out->entry_count == UINT32_MAX) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        out->entry_count++;
    }

    out->is_binary = true;
    return KIRA_PLIST_OK;
}

/* ---------------- XML Property List ---------------- */

typedef struct {
    const char *p;
    size_t      len;
    size_t      pos;
    uint32_t    node_count;
} xml_cursor_t;

/*
 * Contract: is_ws
 *   requires:   none.
 *   ensures:    returns true iff c is XML whitespace (space, tab, CR, LF).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_ws(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

/*
 * Contract: is_illegal_xml_ctrl
 *   requires:   none.
 *   ensures:    returns true iff c is an illegal XML 1.0 control byte (< 0x20 non-ws or 0x7F).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_illegal_xml_ctrl(char c) {
    unsigned char uc = (unsigned char)c;
    return (uc < 0x20u && !is_ws(c)) || uc == 0x7Fu;
}

/*
 * Contract: is_tag_name_char
 *   requires:   none.
 *   ensures:    returns true iff c is a valid XML plist tag name character.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_tag_name_char(char c) {
    return ((c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') ||
            c == '_' || c == '-' || c == ':');
}

/*
 * Contract: xml_skip_ws
 *   requires:   c != NULL, c->p != NULL.
 *   ensures:    advances c->pos past contiguous XML whitespace.
 *   terminates: O(c->len - c->pos).
 *   effects:    mutates c->pos.
 */
static void xml_skip_ws(xml_cursor_t *c) {
    while (c->pos < c->len && is_ws(c->p[c->pos])) {
        c->pos++;
    }
}

/*
 * Contract: xml_starts_with
 *   requires:   c != NULL, c->p != NULL, lit != NULL.
 *   ensures:    returns true iff c->p[c->pos..] begins with lit within c->len.
 *   terminates: O(strlen(lit)).
 *   effects:    none (pure).
 */
static bool xml_starts_with(const xml_cursor_t *c, const char *lit) {
    size_t n = strlen(lit);
    return (n <= c->len - c->pos) && (memcmp(c->p + c->pos, lit, n) == 0);
}

/*
 * Contract: xml_skip_ignored
 *   requires:   c != NULL, c->p != NULL.
 *   ensures:    skips whitespace, comments, PIs, and simple DOCTYPEs while rejecting
 *               internal DTD subsets, standalone <!ENTITY/<!ELEMENT/<!ATTLIST/<!NOTATION
 *               declarations, NUL/control bytes, and invalid UTF-8 sequences fail-closed.
 *   terminates: O(c->len - c->pos).
 *   effects:    mutates c->pos.
 */
static int xml_skip_ignored(xml_cursor_t *c) {
    if (c == NULL || c->p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    for (;;) {
        xml_skip_ws(c);
        if (c->pos < c->len && is_illegal_xml_ctrl(c->p[c->pos])) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (xml_starts_with(c, "<!ENTITY") ||
            xml_starts_with(c, "<!ELEMENT") ||
            xml_starts_with(c, "<!ATTLIST") ||
            xml_starts_with(c, "<!NOTATION")) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (xml_starts_with(c, "<!--")) {
            c->pos += 4u;
            bool found = false;
            while (c->pos + 3u <= c->len) {
                if (memcmp(c->p + c->pos, "-->", 3u) == 0) {
                    c->pos += 3u;
                    found = true;
                    break;
                }
                size_t slen = 0u;
                int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                            c->len - c->pos, &slen);
                if (rc != KIRA_PLIST_OK) return rc;
                if (slen == 1u && is_illegal_xml_ctrl(c->p[c->pos])) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                c->pos += slen;
            }
            if (!found) return KIRA_PLIST_ERR_TRUNCATED;
        } else if (xml_starts_with(c, "<?")) {
            c->pos += 2u;
            bool found = false;
            while (c->pos + 2u <= c->len) {
                if (memcmp(c->p + c->pos, "?>", 2u) == 0) {
                    c->pos += 2u;
                    found = true;
                    break;
                }
                size_t slen = 0u;
                int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                            c->len - c->pos, &slen);
                if (rc != KIRA_PLIST_OK) return rc;
                if (slen == 1u && is_illegal_xml_ctrl(c->p[c->pos])) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                c->pos += slen;
            }
            if (!found) return KIRA_PLIST_ERR_TRUNCATED;
        } else if (xml_starts_with(c, "<!DOCTYPE")) {
            c->pos += 9u;
            if (c->pos >= c->len || !is_ws(c->p[c->pos])) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            bool found = false;
            char quote = '\0';
            while (c->pos < c->len) {
                size_t slen = 0u;
                int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                            c->len - c->pos, &slen);
                if (rc != KIRA_PLIST_OK) return rc;
                if (slen > 1u) {
                    c->pos += slen;
                    continue;
                }
                char ch = c->p[c->pos++];
                if (is_illegal_xml_ctrl(ch)) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                if (quote != '\0') {
                    if (ch == quote) {
                        quote = '\0';
                    }
                    continue;
                }
                if (ch == '"' || ch == '\'') {
                    quote = ch;
                } else if (ch == '[' || ch == '<') {
                    /* Reject internal DTD subsets / entity declarations */
                    return KIRA_PLIST_ERR_FORMAT;
                } else if (ch == '>') {
                    found = true;
                    break;
                }
            }
            if (!found || quote != '\0') return KIRA_PLIST_ERR_TRUNCATED;
        } else {
            return KIRA_PLIST_OK;
        }
    }
}

/*
 * Contract: xml_read_tag
 *   requires:   c != NULL, c->p != NULL, name != NULL, cap >= 2,
 *               is_close != NULL, is_self_close != NULL.
 *   ensures:    parses next opening, closing, or self-closing XML tag into name,
 *               validating UTF-8 and rejecting illegal control/NUL bytes.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; writes name, *is_close, *is_self_close.
 */
static int xml_read_tag(xml_cursor_t *c, char *name, size_t cap,
                        bool *is_close, bool *is_self_close) {
    if (c == NULL || c->p == NULL || name == NULL || cap < 2u ||
        is_close == NULL || is_self_close == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    int rc = xml_skip_ignored(c);
    if (rc != KIRA_PLIST_OK) return rc;
    if (c->pos >= c->len) return KIRA_PLIST_ERR_TRUNCATED;
    if (c->p[c->pos] != '<') return KIRA_PLIST_ERR_FORMAT;
    c->pos++;

    *is_close = false;
    *is_self_close = false;
    if (c->pos < c->len && c->p[c->pos] == '/') {
        *is_close = true;
        c->pos++;
    }

    size_t n = 0;
    while (c->pos < c->len) {
        char ch = c->p[c->pos];
        if (is_ws(ch) || ch == '>' || ch == '/') break;
        if (!is_tag_name_char(ch)) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (n + 1u >= cap) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        name[n++] = ch;
        c->pos++;
    }
    name[n] = '\0';
    if (n == 0u) return KIRA_PLIST_ERR_FORMAT;

    if (*is_close) {
        xml_skip_ws(c);
        if (c->pos >= c->len) return KIRA_PLIST_ERR_TRUNCATED;
        if (c->p[c->pos] != '>') return KIRA_PLIST_ERR_FORMAT;
        c->pos++;
        return KIRA_PLIST_OK;
    }

    /* Parse optional attributes until '>' or '/>' */
    char quote = '\0';
    while (c->pos < c->len) {
        size_t slen = 0u;
        rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                c->len - c->pos, &slen);
        if (rc != KIRA_PLIST_OK) return rc;
        if (slen > 1u) {
            c->pos += slen;
            continue;
        }
        char ch = c->p[c->pos];
        if (is_illegal_xml_ctrl(ch) || ch == '<') {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (quote != '\0') {
            if (ch == quote) {
                quote = '\0';
            }
            c->pos++;
            continue;
        }
        if (ch == '"' || ch == '\'') {
            quote = ch;
            c->pos++;
            continue;
        }
        if (ch == '/') {
            if (c->pos + 1u >= c->len) {
                return KIRA_PLIST_ERR_TRUNCATED;
            }
            if (c->p[c->pos + 1u] != '>') {
                return KIRA_PLIST_ERR_FORMAT;
            }
            *is_self_close = true;
            c->pos += 2u;
            return KIRA_PLIST_OK;
        }
        if (ch == '>') {
            c->pos++;
            return KIRA_PLIST_OK;
        }
        c->pos++;
    }
    return KIRA_PLIST_ERR_TRUNCATED;
}

/*
 * Contract: xml_read_text_until_close_impl
 *   requires:   c != NULL, c->p != NULL, tag_name != NULL.
 *   ensures:    decodes XML text content (5 standard named entities only) until </tag_name>,
 *               validating UTF-8 and rejecting NUL/control bytes and unknown entities;
 *               copies valid UTF-8 into dst without mid-codepoint truncation.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; writes dst if dst != NULL.
 */
static int xml_read_text_until_close_impl(xml_cursor_t *c, const char *tag_name,
                                          char *dst, size_t dst_cap, bool reject_trunc) {
    if (c == NULL || c->p == NULL || tag_name == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t out_i = 0;
    bool truncated = false;
    while (c->pos < c->len && c->p[c->pos] != '<') {
        if (c->pos + 8u <= c->len) {
            uint64_t w = 0u;
            memcpy(&w, c->p + c->pos, 8u);
            if ((w & UINT64_C(0x8080808080808080)) == 0u &&
                ((w - UINT64_C(0x2020202020202020)) & UINT64_C(0x8080808080808080)) == 0u) {
                uint64_t x_lt = w ^ UINT64_C(0x3C3C3C3C3C3C3C3C);
                uint64_t x_amp = w ^ UINT64_C(0x2626262626262626);
                if (((x_lt - UINT64_C(0x0101010101010101)) & ~x_lt &
                     UINT64_C(0x8080808080808080)) == 0u &&
                    ((x_amp - UINT64_C(0x0101010101010101)) & ~x_amp &
                     UINT64_C(0x8080808080808080)) == 0u) {
                    if (dst == NULL || dst_cap == 0u || truncated) {
                        c->pos += 8u;
                        continue;
                    }
                    if (out_i + 8u < dst_cap) {
                        memcpy(dst + out_i, c->p + c->pos, 8u);
                        out_i += 8u;
                        c->pos += 8u;
                        continue;
                    }
                }
            }
        }
        size_t slen = 0u;
        int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                    c->len - c->pos, &slen);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (slen > 1u) {
            if (dst != NULL && dst_cap > 0u) {
                if (!truncated && out_i + slen < dst_cap) {
                    memcpy(dst + out_i, c->p + c->pos, slen);
                    out_i += slen;
                } else if (reject_trunc) {
                    return KIRA_PLIST_ERR_OVERFLOW;
                } else {
                    truncated = true;
                }
            }
            c->pos += slen;
            continue;
        }
        char ch = c->p[c->pos++];
        if (is_illegal_xml_ctrl(ch)) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (ch == '&') {
            if (4u <= c->len - c->pos && memcmp(c->p + c->pos, "amp;", 4u) == 0) {
                ch = '&'; c->pos += 4u;
            } else if (3u <= c->len - c->pos && memcmp(c->p + c->pos, "lt;", 3u) == 0) {
                ch = '<'; c->pos += 3u;
            } else if (3u <= c->len - c->pos && memcmp(c->p + c->pos, "gt;", 3u) == 0) {
                ch = '>'; c->pos += 3u;
            } else if (5u <= c->len - c->pos && memcmp(c->p + c->pos, "quot;", 5u) == 0) {
                ch = '"'; c->pos += 5u;
            } else if (5u <= c->len - c->pos && memcmp(c->p + c->pos, "apos;", 5u) == 0) {
                ch = '\''; c->pos += 5u;
            } else {
                /* Reject unknown/numeric XML entity references (prevents entity smuggling) */
                return KIRA_PLIST_ERR_FORMAT;
            }
        }
        if (dst != NULL && dst_cap > 0u) {
            if (!truncated && out_i + 1u < dst_cap) {
                dst[out_i++] = ch;
            } else if (reject_trunc) {
                return KIRA_PLIST_ERR_OVERFLOW;
            } else {
                truncated = true;
            }
        }
    }
    if (dst != NULL && dst_cap > 0u) {
        dst[out_i] = '\0';
    }

    char close_name[32];
    bool is_close = false, is_self = false;
    int rc = xml_read_tag(c, close_name, sizeof(close_name), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(close_name, tag_name) != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: xml_read_text_until_close
 *   requires:   c != NULL, c->p != NULL, tag_name != NULL.
 *   ensures:    reads XML text until </tag_name>, allowing safe truncation into dst.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; writes dst if dst != NULL.
 */
static int xml_read_text_until_close(xml_cursor_t *c, const char *tag_name,
                                     char *dst, size_t dst_cap) {
    return xml_read_text_until_close_impl(c, tag_name, dst, dst_cap, false);
}

/* ---------------- Scalar & Base64 Helpers ---------------- */

/*
 * Contract: xml_parse_int_str
 *   requires:   s != NULL, ival_out != NULL, uval_out != NULL, is_unsigned_out != NULL.
 *   ensures:    parses optional whitespace + optional sign + decimal or 0x hex integer
 *               into 64-bit signed/unsigned representation with overflow checks.
 *   terminates: O(len).
 *   effects:    writes *ival_out, *uval_out, *is_unsigned_out on KIRA_PLIST_OK.
 */
static int xml_parse_int_str(const char *s, size_t len, int64_t *ival_out,
                             uint64_t *uval_out, bool *is_unsigned_out) {
    if (s == NULL || ival_out == NULL || uval_out == NULL || is_unsigned_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t i = 0u;
    while (i < len && is_ws(s[i])) i++;
    while (len > i && is_ws(s[len - 1u])) len--;
    if (i >= len) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    bool neg = false;
    if (s[i] == '-') {
        neg = true;
        i++;
    } else if (s[i] == '+') {
        i++;
    }
    if (i >= len) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1u) : UINT64_MAX;
    uint64_t acc = 0u;
    if (i + 2u <= len && s[i] == '0' && (s[i + 1u] == 'x' || s[i + 1u] == 'X')) {
        i += 2u;
        if (i >= len) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        for (; i < len; i++) {
            char ch = s[i];
            uint64_t d;
            if (ch >= '0' && ch <= '9') d = (uint64_t)(ch - '0');
            else if (ch >= 'a' && ch <= 'f') d = (uint64_t)(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') d = (uint64_t)(ch - 'A' + 10);
            else return KIRA_PLIST_ERR_FORMAT;
            if (acc > (limit - d) / 16u) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            acc = acc * 16u + d;
        }
    } else {
        for (; i < len; i++) {
            char ch = s[i];
            if (ch < '0' || ch > '9') {
                return KIRA_PLIST_ERR_FORMAT;
            }
            uint64_t d = (uint64_t)(ch - '0');
            if (acc > (limit - d) / 10u) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            acc = acc * 10u + d;
        }
    }
    if (neg) {
        *is_unsigned_out = false;
        *ival_out = (acc == ((uint64_t)INT64_MAX + 1u)) ? INT64_MIN : -(int64_t)acc;
        *uval_out = (uint64_t)(*ival_out);
    } else if (acc > (uint64_t)INT64_MAX) {
        *is_unsigned_out = true;
        *ival_out = 0;
        *uval_out = acc;
    } else {
        *is_unsigned_out = false;
        *ival_out = (int64_t)acc;
        *uval_out = acc;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: xml_parse_real_str
 *   requires:   s != NULL, val_out != NULL.
 *   ensures:    parses finite/IEEE-754 floating-point literal with no trailing garbage.
 *   terminates: O(len).
 *   effects:    writes *val_out on KIRA_PLIST_OK.
 */
static int xml_parse_real_str(const char *s, size_t len, double *val_out) {
    if (s == NULL || val_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t i = 0u;
    while (i < len && is_ws(s[i])) i++;
    while (len > i && is_ws(s[len - 1u])) len--;
    size_t n = len - i;
    if (n == 0u || n >= 128u) {
        return (n == 0u) ? KIRA_PLIST_ERR_FORMAT : KIRA_PLIST_ERR_OVERFLOW;
    }
    char tmp[128];
    memcpy(tmp, s + i, n);
    tmp[n] = '\0';
    char *endp = NULL;
    double v = strtod(tmp, &endp);
    if (endp != tmp + n) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    *val_out = v;
    return KIRA_PLIST_OK;
}

/*
 * Contract: days_from_civil
 *   requires:   m in [1, 12], d in [1, 31].
 *   ensures:    returns days since 1970-01-01 using proleptic Gregorian calendar.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2u) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (m + (m > 2u ? (unsigned)-3 : 9u)) + 2u) / 5u + d - 1u;
    unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

/*
 * Contract: civil_from_days
 *   requires:   y_out != NULL, m_out != NULL, d_out != NULL.
 *   ensures:    converts days since 1970-01-01 to proleptic Gregorian (year, month, day).
 *   terminates: O(1).
 *   effects:    writes *y_out, *m_out, *d_out.
 */
static void civil_from_days(int64_t z, int64_t *y_out, unsigned *m_out, unsigned *d_out) {
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    unsigned mp = (5u * doy + 2u) / 153u;
    unsigned d = doy - (153u * mp + 2u) / 5u + 1u;
    unsigned m = mp + (mp < 10u ? 3u : (unsigned)-9);
    *y_out = y + ((m <= 2u) ? 1 : 0);
    *m_out = m;
    *d_out = d;
}

/*
 * Contract: parse_fixed_digits
 *   requires:   p != NULL, out != NULL, 1 <= ndigits <= 4.
 *   ensures:    parses exact ndigits ASCII digits into *out; returns false on non-digit.
 *   terminates: O(ndigits).
 *   effects:    writes *out.
 */
static bool parse_fixed_digits(const char *p, size_t ndigits, unsigned *out) {
    unsigned v = 0u;
    for (size_t i = 0u; i < ndigits; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        v = v * 10u + (unsigned)(p[i] - '0');
    }
    *out = v;
    return true;
}

/*
 * Contract: xml_parse_date_str
 *   requires:   s != NULL, cf_abs_out != NULL.
 *   ensures:    parses ISO-8601 UTC date YYYY-MM-DDTHH:MM:SS[.frac]Z into CoreFoundation
 *               absolute time (seconds since 2001-01-01T00:00:00Z), computing fractional
 *               seconds via overflow-safe integer numerator/denominator accumulation and
 *               a single division (avoiding cumulative scale *= 0.1 rounding drift).
 *   terminates: O(len).
 *   effects:    writes *cf_abs_out on KIRA_PLIST_OK.
 */
static int xml_parse_date_str(const char *s, size_t len, double *cf_abs_out) {
    if (s == NULL || cf_abs_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t i = 0u;
    while (i < len && is_ws(s[i])) i++;
    while (len > i && is_ws(s[len - 1u])) len--;
    size_t n = len - i;
    const char *p = s + i;
    if (n < 20u || p[4] != '-' || p[7] != '-' || p[10] != 'T' ||
        p[13] != ':' || p[16] != ':' || p[n - 1u] != 'Z') {
        return KIRA_PLIST_ERR_FORMAT;
    }
    unsigned yr = 0, mo = 0, dy = 0, hr = 0, mn = 0, sc = 0;
    if (!parse_fixed_digits(p, 4u, &yr) ||
        !parse_fixed_digits(p + 5u, 2u, &mo) ||
        !parse_fixed_digits(p + 8u, 2u, &dy) ||
        !parse_fixed_digits(p + 11u, 2u, &hr) ||
        !parse_fixed_digits(p + 14u, 2u, &mn) ||
        !parse_fixed_digits(p + 17u, 2u, &sc)) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (mo < 1u || mo > 12u || dy < 1u || hr > 23u || mn > 59u || sc > 59u) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    static const unsigned mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    bool leap = ((yr % 4u == 0u && yr % 100u != 0u) || (yr % 400u == 0u));
    unsigned max_d = mdays[mo - 1u] + ((mo == 2u && leap) ? 1u : 0u);
    if (dy > max_d) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    double frac = 0.0;
    if (n > 20u) {
        if (p[19] != '.' || n == 21u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        uint64_t frac_num = 0u;
        uint64_t frac_den = 1u;
        for (size_t k = 20u; k < n - 1u; k++) {
            if (p[k] < '0' || p[k] > '9') {
                return KIRA_PLIST_ERR_FORMAT;
            }
            /* Cap at 10^18 so frac_den * 10 cannot overflow uint64_t;
             * all subsequent digits are still validated above. */
            if (frac_den <= UINT64_C(100000000000000000)) {
                frac_num = frac_num * 10u + (uint64_t)(p[k] - '0');
                frac_den *= 10u;
            }
        }
        if (frac_den > 1u) {
            frac = (double)frac_num / (double)frac_den;
        }
    }
    /* 2001-01-01 is 11323 days after 1970-01-01 */
    int64_t cf_days = days_from_civil((int64_t)yr, mo, dy) - 11323;
    *cf_abs_out = (double)cf_days * 86400.0 +
                  (double)(hr * 3600u + mn * 60u + sc) + frac;
    return KIRA_PLIST_OK;
}

/*
 * Contract: b64_val
 *   requires:   none.
 *   ensures:    returns 0..63 for valid Base64 char, 64 for '=', -1 otherwise.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26u);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52u);
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=') return 64;
    return -1;
}

/*
 * Contract: xml_validate_data_until_close
 *   requires:   c != NULL, c->p != NULL.
 *   ensures:    streams Base64 validation until </data> in O(1) extra space,
 *               rejecting invalid Base64 chars, mid-stream padding, or bad lengths.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos past </data>.
 */
static int xml_validate_data_until_close(xml_cursor_t *c) {
    if (c == NULL || c->p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint32_t q_len = 0u;
    bool seen_pad = false;
    uint32_t pad_cnt = 0u;
    while (c->pos < c->len && c->p[c->pos] != '<') {
        unsigned char uc = (unsigned char)c->p[c->pos++];
        if (is_ws((char)uc)) {
            continue;
        }
        int v = b64_val(uc);
        if (v < 0) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (v == 64) {
            seen_pad = true;
            pad_cnt++;
            if (pad_cnt > 2u) {
                return KIRA_PLIST_ERR_FORMAT;
            }
        } else if (seen_pad) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        q_len++;
        if (q_len == 4u) {
            if (pad_cnt == 1u && seen_pad) {
                /* ok at end, next non-ws must be '<' */
            }
            q_len = 0u;
        }
    }
    if (q_len != 0u) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    char close_name[32];
    bool is_close = false, is_self = false;
    int rc = xml_read_tag(c, close_name, sizeof(close_name), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(close_name, "data") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    return KIRA_PLIST_OK;
}

static int xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                    const char *tag, bool is_self,
                                    char *str_out, size_t str_cap, bool *got_str);

static int xml_parse_value(xml_cursor_t *c, uint32_t depth,
                           char *str_out, size_t str_cap, bool *got_str);

/*
 * Contract: xml_parse_dict
 *   requires:   c != NULL, c->p != NULL, depth >= 1.
 *   ensures:    parses XML <dict>...</dict> up to KIRA_PLIST_MAX_DEPTH;
 *               if top_out != NULL, stores recognized Info.plist keys and increments entry_count.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; mutates *top_out, key_buf, val_buf if non-NULL.
 */
static int xml_parse_dict(xml_cursor_t *c, uint32_t depth, kira_plist_info_t *top_out,
                          char *key_buf, size_t key_cap, char *val_buf, size_t val_cap) {
    if (c == NULL || c->p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    char tag[32];

    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) return rc;
        if (is_close) {
            return (strcmp(tag, "dict") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        if (strcmp(tag, "key") != 0 || is_self) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        c->node_count++;

        rc = xml_read_text_until_close(c, "key",
                                       (top_out != NULL) ? key_buf : NULL,
                                       (top_out != NULL) ? key_cap : 0u);
        if (rc != KIRA_PLIST_OK) return rc;

        bool got_str = false;
        if (top_out != NULL && val_buf != NULL && val_cap > 0u) {
            val_buf[0] = '\0';
        }
        rc = xml_parse_value(c, depth + 1u,
                             (top_out != NULL) ? val_buf : NULL,
                             (top_out != NULL) ? val_cap : 0u,
                             &got_str);
        if (rc != KIRA_PLIST_OK) return rc;

        if (top_out != NULL) {
            if (got_str && key_buf != NULL && val_buf != NULL) {
                plist_store_kv(top_out, key_buf, val_buf);
            }
            if (top_out->entry_count == UINT32_MAX) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            top_out->entry_count++;
        }
    }
}

/*
 * Contract: xml_parse_array
 *   requires:   c != NULL, c->p != NULL, depth >= 1.
 *   ensures:    validates XML <array>...</array> recursively up to KIRA_PLIST_MAX_DEPTH.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos and c->node_count.
 */
static int xml_parse_array(xml_cursor_t *c, uint32_t depth) {
    if (c == NULL || c->p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    char tag[32];
    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) return rc;
        if (is_close) {
            return (strcmp(tag, "array") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        bool got_str = false;
        rc = xml_parse_value_from_tag(c, depth + 1u, tag, is_self, NULL, 0u, &got_str);
        if (rc != KIRA_PLIST_OK) return rc;
    }
}

/*
 * Contract: xml_parse_value_from_tag
 *   requires:   c != NULL, tag != NULL, got_str != NULL.
 *   ensures:    validates plist value element matching tag; sets *got_str = true and
 *               captures string into str_out when tag is "string".
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; writes str_out and *got_str.
 */
static int xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                    const char *tag, bool is_self,
                                    char *str_out, size_t str_cap, bool *got_str) {
    if (c == NULL || tag == NULL || got_str == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    c->node_count++;

    *got_str = false;

    if (strcmp(tag, "string") == 0) {
        if (is_self) {
            if (str_out != NULL && str_cap > 0u) str_out[0] = '\0';
            *got_str = true;
            return KIRA_PLIST_OK;
        }
        int rc = xml_read_text_until_close(c, "string", str_out, str_cap);
        if (rc == KIRA_PLIST_OK) *got_str = true;
        return rc;
    }
    if (strcmp(tag, "true") == 0 || strcmp(tag, "false") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        if (c->pos < c->len && c->p[c->pos] != '<') {
            return KIRA_PLIST_ERR_FORMAT;
        }
        return xml_read_text_until_close(c, tag, NULL, 0u);
    }
    if (strcmp(tag, "integer") == 0) {
        if (is_self) return KIRA_PLIST_ERR_FORMAT;
        char sbuf[128];
        int rc = xml_read_text_until_close_impl(c, "integer", sbuf, sizeof(sbuf), true);
        if (rc != KIRA_PLIST_OK) return rc;
        int64_t iv = 0;
        uint64_t uv = 0;
        bool is_u = false;
        return xml_parse_int_str(sbuf, strlen(sbuf), &iv, &uv, &is_u);
    }
    if (strcmp(tag, "real") == 0) {
        if (is_self) return KIRA_PLIST_ERR_FORMAT;
        char sbuf[128];
        int rc = xml_read_text_until_close_impl(c, "real", sbuf, sizeof(sbuf), true);
        if (rc != KIRA_PLIST_OK) return rc;
        double rv = 0.0;
        return xml_parse_real_str(sbuf, strlen(sbuf), &rv);
    }
    if (strcmp(tag, "date") == 0) {
        if (is_self) return KIRA_PLIST_ERR_FORMAT;
        char sbuf[128];
        int rc = xml_read_text_until_close_impl(c, "date", sbuf, sizeof(sbuf), true);
        if (rc != KIRA_PLIST_OK) return rc;
        double dv = 0.0;
        return xml_parse_date_str(sbuf, strlen(sbuf), &dv);
    }
    if (strcmp(tag, "data") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        return xml_validate_data_until_close(c);
    }
    if (strcmp(tag, "dict") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        return xml_parse_dict(c, depth, NULL, NULL, 0u, NULL, 0u);
    }
    if (strcmp(tag, "array") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        return xml_parse_array(c, depth);
    }
    return KIRA_PLIST_ERR_FORMAT;
}

/*
 * Contract: xml_parse_value
 *   requires:   c != NULL, got_str != NULL.
 *   ensures:    reads next opening/self-closing value tag and delegates to xml_parse_value_from_tag.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; writes str_out and *got_str.
 */
static int xml_parse_value(xml_cursor_t *c, uint32_t depth,
                           char *str_out, size_t str_cap, bool *got_str) {
    if (c == NULL || got_str == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    char tag[32];
    bool is_close = false, is_self = false;
    int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close) return KIRA_PLIST_ERR_FORMAT;
    return xml_parse_value_from_tag(c, depth, tag, is_self, str_out, str_cap, got_str);
}

/*
 * Contract: xml_parse_entitlement_str_array
 *   requires:   c != NULL, items != NULL, count_out != NULL.
 *   ensures:    parses XML <array> containing <= max_items <string> elements without truncation.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and max_items.
 *   effects:    advances c->pos, c->node_count; writes items and *count_out.
 */
static int xml_parse_entitlement_str_array(xml_cursor_t *c, uint32_t depth,
                                           char items[][KIRA_PLIST_ENT_GROUP_LEN],
                                           uint32_t max_items, uint32_t *count_out) {
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c == NULL || items == NULL || count_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    char tag[32];
    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (is_close) {
            return (strcmp(tag, "array") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        if (strcmp(tag, "string") != 0) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        c->node_count++;
        if (*count_out >= max_items) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        uint32_t idx = *count_out;
        if (is_self) {
            items[idx][0] = '\0';
        } else {
            rc = xml_read_text_until_close_impl(c, "string", items[idx],
                                                KIRA_PLIST_ENT_GROUP_LEN, true);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
        }
        (*count_out)++;
    }
}

/*
 * Contract: xml_parse_entitlement_dict
 *   requires:   c != NULL, out != NULL, key_buf != NULL, key_cap > 0.
 *   ensures:    parses XML entitlements <dict>, rejecting duplicate known keys and type mismatches.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; mutates *out and key_buf.
 */
static int xml_parse_entitlement_dict(xml_cursor_t *c, uint32_t depth,
                                      kira_plist_entitlements_t *out,
                                      char *key_buf, size_t key_cap) {
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c == NULL || out == NULL || key_buf == NULL || key_cap == 0u) {
        return KIRA_PLIST_ERR_INVAL;
    }
    char tag[32];
    uint32_t seen_mask = 0u;

    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (is_close) {
            return (strcmp(tag, "dict") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        if (strcmp(tag, "key") != 0 || is_self) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        c->node_count++;

        rc = xml_read_text_until_close(c, "key", key_buf, key_cap);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }

        ent_key_kind_t kind = ent_classify_key(key_buf);
        if (kind != ENT_KEY_UNKNOWN) {
            uint32_t kbit = 1u << (unsigned)kind;
            if ((seen_mask & kbit) != 0u) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            seen_mask |= kbit;
        }
        if (kind == ENT_KEY_UNKNOWN) {
            bool got_str = false;
            rc = xml_parse_value(c, depth + 1u, NULL, 0u, &got_str);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
            if (out->entry_count == UINT32_MAX) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            out->entry_count++;
            continue;
        }

        if (depth + 1u > KIRA_PLIST_MAX_DEPTH) {
            return KIRA_PLIST_ERR_DEPTH;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }

        bool val_close = false, val_self = false;
        rc = xml_read_tag(c, tag, sizeof(tag), &val_close, &val_self);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (val_close) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        c->node_count++;

        if (ent_key_is_bool(kind)) {
            bool bval = false;
            if (strcmp(tag, "true") == 0) {
                bval = true;
            } else if (strcmp(tag, "false") == 0) {
                bval = false;
            } else {
                return KIRA_PLIST_ERR_FORMAT;
            }
            if (!val_self) {
                if (c->pos < c->len && c->p[c->pos] != '<') {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                rc = xml_read_text_until_close(c, tag, NULL, 0u);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
            }
            ent_store_bool(out, kind, bval);
        } else if (kind == ENT_KEY_STR_DEFAULT_DP) {
            if (strcmp(tag, "string") != 0) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            if (val_self) {
                out->default_data_protection[0] = '\0';
            } else {
                rc = xml_read_text_until_close_impl(c, "string",
                                                    out->default_data_protection,
                                                    sizeof(out->default_data_protection),
                                                    true);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
            }
        } else if (kind == ENT_KEY_ARR_APP_GROUPS || kind == ENT_KEY_ARR_KEYCHAIN_GROUPS) {
            if (strcmp(tag, "array") != 0) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            char (*target_arr)[KIRA_PLIST_ENT_GROUP_LEN] =
                (kind == ENT_KEY_ARR_APP_GROUPS) ? out->app_groups : out->keychain_groups;
            uint32_t *target_cnt =
                (kind == ENT_KEY_ARR_APP_GROUPS) ? &out->app_group_count : &out->keychain_group_count;
            memset(target_arr, 0, (size_t)KIRA_PLIST_MAX_ENT_GROUPS * KIRA_PLIST_ENT_GROUP_LEN);
            *target_cnt = 0u;
            if (!val_self) {
                rc = xml_parse_entitlement_str_array(c, depth + 1u, target_arr,
                                                     KIRA_PLIST_MAX_ENT_GROUPS, target_cnt);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
            }
        }

        if (out->entry_count == UINT32_MAX) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        out->entry_count++;
    }
}

/*
 * Contract: parse_xml_plist
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    parses XML Info.plist, using a 2 MiB MADV_HUGEPAGE scratch arena when
 *               len >= KIRA_HUGEPAGE_SIZE, and populates *out with is_binary = false.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE arena.
 */
static int parse_xml_plist(const uint8_t *buf, size_t len, kira_plist_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    xml_cursor_t c = { (const char *)buf, len, 0u, 0u };
    char tag[32];
    bool is_close = false, is_self = false;

    int rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || strcmp(tag, "dict") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (!is_self) {
        char small_key[KIRA_PLIST_MAX_STR];
        char small_val[KIRA_PLIST_MAX_STR];
        rc = xml_parse_dict(&c, 1u, out, small_key, KIRA_PLIST_MAX_STR,
                            small_val, KIRA_PLIST_MAX_STR);
        if (rc != KIRA_PLIST_OK) return rc;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_skip_ignored(&c);
    if (rc != KIRA_PLIST_OK) return rc;
    if (c.pos != c.len) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    out->is_binary = false;
    return KIRA_PLIST_OK;
}

/*
 * Contract: parse_xml_entitlements
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    parses XML entitlements, using a 2 MiB MADV_HUGEPAGE scratch arena when
 *               len >= KIRA_HUGEPAGE_SIZE, and populates *out with is_binary = false.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE arena.
 */
static int parse_xml_entitlements(const uint8_t *buf, size_t len,
                                  kira_plist_entitlements_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    xml_cursor_t c = { (const char *)buf, len, 0u, 0u };
    char tag[32];
    bool is_close = false, is_self = false;

    int rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || strcmp(tag, "dict") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (!is_self) {
        char small_key[KIRA_PLIST_MAX_STR];
        rc = xml_parse_entitlement_dict(&c, 1u, out, small_key, KIRA_PLIST_MAX_STR);
        if (rc != KIRA_PLIST_OK) return rc;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_skip_ignored(&c);
    if (rc != KIRA_PLIST_OK) return rc;
    if (c.pos != c.len) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    out->is_binary = false;
    return KIRA_PLIST_OK;
}

/* ---------------- Public API ---------------- */

/*
 * Contract: kira_plist_parse_buf
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    returns KIRA_PLIST_OK and populates *out on valid XML or bplist00
 *               Info.plist; otherwise zero-initializes *out and returns < 0.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes *out; may allocate/free a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_plist_parse_buf(const uint8_t *buf, size_t len, kira_plist_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (len == 0u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (len > KIRA_PLIST_MAX_BYTES) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    int rc;
    if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
        rc = parse_bplist(buf, len, out);
    } else {
        rc = parse_xml_plist(buf, len, out);
    }
    if (rc != KIRA_PLIST_OK) {
        memset(out, 0, sizeof(*out));
    }
    return rc;
}

/*
 * Contract: kira_plist_parse_entitlements
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    returns KIRA_PLIST_OK and populates *out on valid XML or bplist00
 *               entitlements plist; otherwise zero-initializes *out and returns < 0.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes *out; may allocate/free a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_plist_parse_entitlements(const uint8_t *buf, size_t len,
                                  kira_plist_entitlements_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (len == 0u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (len > KIRA_PLIST_MAX_BYTES) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    int rc;
    if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
        rc = parse_bplist_entitlements(buf, len, out);
    } else {
        rc = parse_xml_entitlements(buf, len, out);
    }
    if (rc != KIRA_PLIST_OK) {
        memset(out, 0, sizeof(*out));
    }
    return rc;
}


/* ---------------- Typed Plist DOM & Arena Helpers ---------------- */

/*
 * Contract: doc_arena_grow
 *   requires:   ptr_ref != NULL, cap_ref != NULL, arena != NULL, elem_sz > 0,
 *               max_cap > 0, need <= max_cap.
 *   ensures:    grows arena to >= need elements (using 2 MiB MADV_HUGEPAGE via
 *               kira_huge_alloc when byte size >= KIRA_HUGEPAGE_SIZE), copies
 *               *count_used existing elements, and frees the previous arena.
 *   terminates: O(*count_used).
 *   effects:    allocates new arena, frees old arena, updates *ptr_ref, *cap_ref, *arena.
 */
static int doc_arena_grow(void **ptr_ref, uint32_t *cap_ref, kira_huge_buf_t *arena,
                          size_t elem_sz, uint32_t count_used, uint32_t need,
                          uint32_t init_cap, uint32_t max_cap) {
    if (ptr_ref == NULL || cap_ref == NULL || arena == NULL || elem_sz == 0u ||
        init_cap == 0u || max_cap == 0u || need > max_cap ||
        count_used > *cap_ref || count_used > need) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (need <= *cap_ref) {
        return KIRA_PLIST_OK;
    }
    uint32_t new_cap = (*cap_ref == 0u) ? init_cap : *cap_ref;
    while (new_cap < need) {
        if (new_cap > max_cap / 2u) {
            new_cap = max_cap;
            break;
        }
        new_cap *= 2u;
    }
    if ((size_t)new_cap > SIZE_MAX / elem_sz) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t new_bytes = (size_t)new_cap * elem_sz;
    kira_huge_buf_t next = { NULL, 0u, false };
    int alloc_rc = (new_bytes >= KIRA_HUGEPAGE_SIZE)
        ? plist_stage_arena_alloc(new_bytes, true, &next)
        : (kira_huge_alloc(new_bytes, true, &next) &&
           kira_huge_truss_buf_valid(&next, new_bytes)
               ? KIRA_PLIST_OK
               : KIRA_PLIST_ERR_OVERFLOW);
    if (alloc_rc != KIRA_PLIST_OK || next.ptr == NULL) {
        kira_huge_free(&next);
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (*ptr_ref != NULL && count_used > 0u) {
        memcpy(next.ptr, *ptr_ref, (size_t)count_used * elem_sz);
    }
    if (arena->ptr != NULL) {
        kira_huge_free(arena);
    }
    *arena = next;
    *ptr_ref = next.ptr;
    *cap_ref = new_cap;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_init
 *   requires:   doc may be NULL (no-op).
 *   ensures:    zero-initializes *doc with root_idx = UINT32_MAX.
 *   terminates: O(1).
 *   effects:    writes *doc.
 */
void kira_plist_doc_init(kira_plist_doc_t *doc) {
    if (doc == NULL) {
        return;
    }
    memset(doc, 0, sizeof(*doc));
    doc->root_idx = UINT32_MAX;
}

/*
 * Contract: kira_plist_doc_free
 *   requires:   doc may be NULL (no-op).
 *   ensures:    releases all arenas owned by *doc and resets *doc.
 *   terminates: O(1).
 *   effects:    frees nodes_arena, refs_arena, blob_arena; mutates *doc.
 */
void kira_plist_doc_free(kira_plist_doc_t *doc) {
    if (doc == NULL) {
        return;
    }
    kira_huge_free(&doc->nodes_arena);
    kira_huge_free(&doc->refs_arena);
    kira_huge_free(&doc->blob_arena);
    memset(doc, 0, sizeof(*doc));
    doc->root_idx = UINT32_MAX;
}

/*
 * Contract: doc_alloc_node
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    reserves one node slot in *doc (<= KIRA_PLIST_MAX_OBJS) and returns its index.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; increments doc->node_count; writes *idx_out.
 */
static int doc_alloc_node(kira_plist_doc_t *doc, uint32_t *idx_out) {
    if (doc == NULL || idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (doc->node_count >= KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint32_t need = doc->node_count + 1u;
    void *p = (void *)doc->nodes;
    int rc = doc_arena_grow(&p, &doc->node_cap, &doc->nodes_arena,
                            sizeof(kira_plist_node_t), doc->node_count, need,
                            64u, KIRA_PLIST_MAX_OBJS);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    doc->nodes = (kira_plist_node_t *)p;
    uint32_t idx = doc->node_count++;
    memset(&doc->nodes[idx], 0, sizeof(kira_plist_node_t));
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: doc_alloc_blob
 *   requires:   doc != NULL, off_out != NULL, len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    reserves len bytes in doc->blob_arena with overflow protection.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->blob_arena; advances doc->blob_size; writes *off_out.
 */
static int doc_alloc_blob(kira_plist_doc_t *doc, size_t len, uint32_t *off_out) {
    if (doc == NULL || off_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (len > KIRA_PLIST_MAX_BYTES ||
        len > (size_t)(UINT32_MAX - doc->blob_size) ||
        (size_t)doc->blob_size + len > KIRA_PLIST_MAX_BYTES) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint32_t need = doc->blob_size + (uint32_t)len;
    if (need > 0u) {
        void *p = (void *)doc->blob;
        int rc = doc_arena_grow(&p, &doc->blob_cap, &doc->blob_arena,
                                1u, doc->blob_size, need,
                                4096u, (uint32_t)KIRA_PLIST_MAX_BYTES);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        doc->blob = (uint8_t *)p;
    }
    *off_out = doc->blob_size;
    doc->blob_size = need;
    return KIRA_PLIST_OK;
}

/*
 * Contract: doc_alloc_refs
 *   requires:   doc != NULL, start_out != NULL.
 *   ensures:    reserves count uint32_t entries in doc->refs_arena without overflow.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->refs_arena; advances doc->ref_count; writes *start_out.
 */
static int doc_alloc_refs(kira_plist_doc_t *doc, uint32_t count, uint32_t *start_out) {
    if (doc == NULL || start_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint32_t max_refs = KIRA_PLIST_MAX_OBJS * 4u;
    if (count > max_refs - doc->ref_count) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint32_t need = doc->ref_count + count;
    if (need > 0u) {
        void *p = (void *)doc->refs;
        int rc = doc_arena_grow(&p, &doc->ref_cap, &doc->refs_arena,
                                sizeof(uint32_t), doc->ref_count, need,
                                128u, max_refs);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        doc->refs = (uint32_t *)p;
    }
    *start_out = doc->ref_count;
    doc->ref_count = need;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_null
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends KIRA_PLIST_TYPE_NULL node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_null(kira_plist_doc_t *doc, uint32_t *idx_out) {
    uint32_t idx = 0u;
    int rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_NULL;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_bool
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends KIRA_PLIST_TYPE_BOOL node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_bool(kira_plist_doc_t *doc, bool val, uint32_t *idx_out) {
    uint32_t idx = 0u;
    int rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_BOOL;
    doc->nodes[idx].u.bval = val;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_int
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends signed KIRA_PLIST_TYPE_INT node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_int(kira_plist_doc_t *doc, int64_t val, uint32_t *idx_out) {
    uint32_t idx = 0u;
    int rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_INT;
    doc->nodes[idx].flags = 0u;
    doc->nodes[idx].u.ival = val;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_uint
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends KIRA_PLIST_TYPE_INT node with KIRA_PLIST_INT_UNSIGNED when
 *               val > INT64_MAX; otherwise stores signed ival.
 *   terminates: O(1) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_uint(kira_plist_doc_t *doc, uint64_t val, uint32_t *idx_out) {
    uint32_t idx = 0u;
    int rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_INT;
    if (val > (uint64_t)INT64_MAX) {
        doc->nodes[idx].flags = KIRA_PLIST_INT_UNSIGNED;
        doc->nodes[idx].u.uval = val;
    } else {
        doc->nodes[idx].flags = 0u;
        doc->nodes[idx].u.ival = (int64_t)val;
    }
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_real
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends KIRA_PLIST_TYPE_REAL node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_real(kira_plist_doc_t *doc, double val, uint32_t *idx_out) {
    uint32_t idx = 0u;
    int rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_REAL;
    doc->nodes[idx].u.rval = val;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_date
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends KIRA_PLIST_TYPE_DATE node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_date(kira_plist_doc_t *doc, double cf_abs_time, uint32_t *idx_out) {
    uint32_t idx = 0u;
    int rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_DATE;
    doc->nodes[idx].u.rval = cf_abs_time;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_uid
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends KIRA_PLIST_TYPE_UID node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_uid(kira_plist_doc_t *doc, uint64_t uid, uint32_t *idx_out) {
    uint32_t idx = 0u;
    int rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_UID;
    doc->nodes[idx].u.uval = uid;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_data
 *   requires:   doc != NULL, idx_out != NULL, (data != NULL || len == 0),
 *               len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    copies data[0..len-1] into blob_arena and appends KIRA_PLIST_TYPE_DATA node.
 *   terminates: O(len) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_data(kira_plist_doc_t *doc, const uint8_t *data, size_t len,
                            uint32_t *idx_out) {
    if (doc == NULL || idx_out == NULL || (data == NULL && len > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint32_t off = 0u;
    int rc = doc_alloc_blob(doc, len, &off);
    if (rc != KIRA_PLIST_OK) return rc;
    if (len > 0u) {
        memcpy(doc->blob + off, data, len);
    }
    uint32_t idx = 0u;
    rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_DATA;
    doc->nodes[idx].u.bytes.offset = off;
    doc->nodes[idx].u.bytes.length = (uint32_t)len;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_string
 *   requires:   doc != NULL, idx_out != NULL, (str != NULL || len == 0),
 *               len < KIRA_PLIST_MAX_BYTES; str[0..len-1] is valid NUL-free UTF-8.
 *   ensures:    validates NUL-free UTF-8, stores NUL-terminated copy in blob_arena,
 *               and appends KIRA_PLIST_TYPE_STRING node.
 *   terminates: O(len) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_string(kira_plist_doc_t *doc, const char *str, size_t len,
                              uint32_t *idx_out) {
    if (doc == NULL || idx_out == NULL || (str == NULL && len > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (len >= KIRA_PLIST_MAX_BYTES) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    int rc = utf8_validate_buf((const uint8_t *)str, len);
    if (rc != KIRA_PLIST_OK) return rc;

    uint32_t off = 0u;
    rc = doc_alloc_blob(doc, len + 1u, &off);
    if (rc != KIRA_PLIST_OK) return rc;
    if (len > 0u) {
        memcpy(doc->blob + off, str, len);
    }
    doc->blob[off + len] = '\0';

    uint32_t idx = 0u;
    rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_STRING;
    doc->nodes[idx].u.bytes.offset = off;
    doc->nodes[idx].u.bytes.length = (uint32_t)len;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_array
 *   requires:   doc != NULL, idx_out != NULL, (elems != NULL || count == 0),
 *               every elems[i] < doc->node_count.
 *   ensures:    appends KIRA_PLIST_TYPE_ARRAY node referencing elems[0..count-1].
 *   terminates: O(count) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_array(kira_plist_doc_t *doc, const uint32_t *elems,
                             uint32_t count, uint32_t *idx_out) {
    if (doc == NULL || idx_out == NULL || (elems == NULL && count > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    for (uint32_t i = 0u; i < count; i++) {
        if (elems[i] >= doc->node_count) {
            return KIRA_PLIST_ERR_INVAL;
        }
    }
    uint32_t rstart = 0u;
    int rc = doc_alloc_refs(doc, count, &rstart);
    if (rc != KIRA_PLIST_OK) return rc;
    if (count > 0u) {
        memcpy(doc->refs + rstart, elems, (size_t)count * sizeof(uint32_t));
    }
    uint32_t idx = 0u;
    rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_ARRAY;
    doc->nodes[idx].u.container.ref_start = rstart;
    doc->nodes[idx].u.container.count = count;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_add_dict
 *   requires:   doc != NULL, idx_out != NULL, ((keys != NULL && vals != NULL) || count == 0),
 *               every keys[i] and vals[i] < doc->node_count.
 *   ensures:    appends KIRA_PLIST_TYPE_DICT node referencing key/value pairs.
 *   terminates: O(count) amortized.
 *   effects:    mutates *doc and *idx_out.
 */
int kira_plist_doc_add_dict(kira_plist_doc_t *doc, const uint32_t *keys,
                            const uint32_t *vals, uint32_t count, uint32_t *idx_out) {
    if (doc == NULL || idx_out == NULL ||
        ((keys == NULL || vals == NULL) && count > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (count > UINT32_MAX / 2u) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    for (uint32_t i = 0u; i < count; i++) {
        if (keys[i] >= doc->node_count || vals[i] >= doc->node_count) {
            return KIRA_PLIST_ERR_INVAL;
        }
    }
    uint32_t rstart = 0u;
    int rc = doc_alloc_refs(doc, count * 2u, &rstart);
    if (rc != KIRA_PLIST_OK) return rc;
    for (uint32_t i = 0u; i < count; i++) {
        doc->refs[rstart + i * 2u] = keys[i];
        doc->refs[rstart + i * 2u + 1u] = vals[i];
    }
    uint32_t idx = 0u;
    rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_DICT;
    doc->nodes[idx].u.container.ref_start = rstart;
    doc->nodes[idx].u.container.count = count;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_get
 *   requires:   none.
 *   ensures:    returns &doc->nodes[idx] iff doc != NULL && idx < doc->node_count; else NULL.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const kira_plist_node_t *kira_plist_doc_get(const kira_plist_doc_t *doc, uint32_t idx) {
    if (doc == NULL || doc->nodes == NULL || idx >= doc->node_count) {
        return NULL;
    }
    return &doc->nodes[idx];
}

/*
 * Contract: kira_plist_doc_get_string
 *   requires:   none.
 *   ensures:    returns NUL-terminated string pointer iff idx is KIRA_PLIST_TYPE_STRING
 *               within blob bounds; else NULL.
 *   terminates: O(1).
 *   effects:    writes *len_out if non-NULL.
 */
const char *kira_plist_doc_get_string(const kira_plist_doc_t *doc, uint32_t idx,
                                      size_t *len_out) {
    const kira_plist_node_t *n = kira_plist_doc_get(doc, idx);
    if (n == NULL || n->type != KIRA_PLIST_TYPE_STRING || doc->blob == NULL) {
        return NULL;
    }
    uint32_t off = n->u.bytes.offset;
    uint32_t len = n->u.bytes.length;
    if (off > doc->blob_size || len >= doc->blob_size - off) {
        return NULL;
    }
    if (len_out != NULL) {
        *len_out = (size_t)len;
    }
    return (const char *)(doc->blob + off);
}

/*
 * Contract: kira_plist_doc_get_data
 *   requires:   none.
 *   ensures:    returns byte pointer iff idx is KIRA_PLIST_TYPE_DATA within blob bounds.
 *   terminates: O(1).
 *   effects:    writes *len_out if non-NULL.
 */
const uint8_t *kira_plist_doc_get_data(const kira_plist_doc_t *doc, uint32_t idx,
                                       size_t *len_out) {
    const kira_plist_node_t *n = kira_plist_doc_get(doc, idx);
    if (n == NULL || n->type != KIRA_PLIST_TYPE_DATA) {
        return NULL;
    }
    uint32_t off = n->u.bytes.offset;
    uint32_t len = n->u.bytes.length;
    if (off > doc->blob_size || len > doc->blob_size - off) {
        return NULL;
    }
    if (len_out != NULL) {
        *len_out = (size_t)len;
    }
    if (len == 0u) {
        return (const uint8_t *)"";
    }
    return doc->blob + off;
}

/*
 * Contract: kira_plist_doc_dict_find
 *   requires:   doc != NULL, key != NULL, val_idx_out != NULL.
 *   ensures:    finds matching key in DICT dict_idx and writes *val_idx_out.
 *   terminates: O(dict->u.container.count).
 *   effects:    writes *val_idx_out on KIRA_PLIST_OK.
 */
int kira_plist_doc_dict_find(const kira_plist_doc_t *doc, uint32_t dict_idx,
                             const char *key, uint32_t *val_idx_out) {
    if (doc == NULL || key == NULL || val_idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    const kira_plist_node_t *d = kira_plist_doc_get(doc, dict_idx);
    if (d == NULL || d->type != KIRA_PLIST_TYPE_DICT) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    uint32_t cnt = d->u.container.count;
    uint32_t rstart = d->u.container.ref_start;
    if (rstart > doc->ref_count || cnt > (doc->ref_count - rstart) / 2u) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (cnt > 0u && doc->refs == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t klen = strlen(key);
    uint64_t target_hash = plist_fnv1a64_bytes((const uint8_t *)key, klen);
    for (uint32_t i = 0u; i < cnt; i++) {
        uint32_t k_idx = doc->refs[rstart + i * 2u];
        size_t slen = 0u;
        const char *ks = kira_plist_doc_get_string(doc, k_idx, &slen);
        if (ks != NULL && slen == klen &&
            plist_fnv1a64_bytes((const uint8_t *)ks, slen) == target_hash &&
            memcmp(ks, key, klen) == 0) {
            *val_idx_out = doc->refs[rstart + i * 2u + 1u];
            return KIRA_PLIST_OK;
        }
    }
    return KIRA_PLIST_ERR_INVAL;
}

/* ---------------- General bplist00 DOM Decoder ---------------- */

/*
 * Contract: bplist_decode_int_val
 *   requires:   p != NULL, nbytes in {1, 2, 4, 8, 16}, ival_out != NULL,
 *               uval_out != NULL, is_unsigned_out != NULL.
 *   ensures:    decodes bplist00 big-endian integer safely without signed-shift UB.
 *   terminates: O(nbytes).
 *   effects:    writes *ival_out, *uval_out, *is_unsigned_out.
 */
static int bplist_decode_int_val(const uint8_t *p, uint64_t nbytes,
                                 int64_t *ival_out, uint64_t *uval_out,
                                 bool *is_unsigned_out) {
    if (p == NULL || ival_out == NULL || uval_out == NULL || is_unsigned_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    *is_unsigned_out = false;
    if (nbytes == 1u || nbytes == 2u || nbytes == 4u) {
        uint64_t u = read_be_uint(p, (size_t)nbytes);
        *ival_out = (int64_t)u;
        *uval_out = u;
        return KIRA_PLIST_OK;
    }
    if (nbytes == 8u) {
        uint64_t u = read_be_uint(p, 8u);
        *uval_out = u;
        if (u <= (uint64_t)INT64_MAX) {
            *ival_out = (int64_t)u;
        } else {
            *ival_out = -(int64_t)(~u) - 1;
        }
        return KIRA_PLIST_OK;
    }
    if (nbytes == 16u) {
        uint64_t hi = read_be_uint(p, 8u);
        uint64_t lo = read_be_uint(p + 8u, 8u);
        if (hi == 0u) {
            *uval_out = lo;
            if (lo > (uint64_t)INT64_MAX) {
                *is_unsigned_out = true;
                *ival_out = 0;
            } else {
                *ival_out = (int64_t)lo;
            }
            return KIRA_PLIST_OK;
        }
        if (hi == UINT64_MAX && (lo & (UINT64_C(1) << 63)) != 0u) {
            *uval_out = lo;
            *ival_out = -(int64_t)(~lo) - 1;
            return KIRA_PLIST_OK;
        }
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    return KIRA_PLIST_ERR_FORMAT;
}

/*
 * Contract: bplist_decode_real_val
 *   requires:   p != NULL, nbytes in {4, 8}, val_out != NULL.
 *   ensures:    decodes big-endian IEEE-754 float/double into *val_out without aliasing UB.
 *   terminates: O(1).
 *   effects:    writes *val_out.
 */
static int bplist_decode_real_val(const uint8_t *p, uint64_t nbytes, double *val_out) {
    if (p == NULL || val_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (nbytes == 4u) {
        uint32_t raw = (uint32_t)read_be_uint(p, 4u);
        float f = 0.0f;
        memcpy(&f, &raw, sizeof(f));
        *val_out = (double)f;
        return KIRA_PLIST_OK;
    }
    if (nbytes == 8u) {
        uint64_t raw = read_be_uint(p, 8u);
        double d = 0.0;
        memcpy(&d, &raw, sizeof(d));
        *val_out = d;
        return KIRA_PLIST_OK;
    }
    return KIRA_PLIST_ERR_FORMAT;
}

/*
 * Contract: doc_bplist_decode_utf16_str
 *   requires:   doc != NULL, p != NULL or unit_count == 0, idx_out != NULL.
 *   ensures:    converts validated NUL-free UTF-16BE units into UTF-8 blob and appends
 *               KIRA_PLIST_TYPE_STRING node to *doc.
 *   terminates: O(unit_count).
 *   effects:    mutates *doc and *idx_out.
 */
static int doc_bplist_decode_utf16_str(kira_plist_doc_t *doc, const uint8_t *p,
                                       uint64_t unit_count, uint32_t *idx_out) {
    if (doc == NULL || idx_out == NULL || (p == NULL && unit_count > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (unit_count > (KIRA_PLIST_MAX_BYTES - 1u) / 3u) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t max_utf8 = (size_t)unit_count * 3u;
    uint32_t off = 0u;
    int rc = doc_alloc_blob(doc, max_utf8 + 1u, &off);
    if (rc != KIRA_PLIST_OK) return rc;

    size_t out_i = 0u;
    for (uint64_t i = 0u; i < unit_count; i++) {
        uint16_t ch = (uint16_t)read_be_uint(p + i * 2u, 2u);
        uint32_t cp = (uint32_t)ch;
        if (ch >= 0xD800u && ch <= 0xDBFFu) {
            uint16_t lo_s = (uint16_t)read_be_uint(p + (i + 1u) * 2u, 2u);
            cp = 0x10000u + ((((uint32_t)ch - 0xD800u) << 10) | ((uint32_t)lo_s - 0xDC00u));
            i++;
        }
        uint8_t enc[4];
        size_t elen = 0u;
        utf8_encode_cp(cp, enc, &elen);
        memcpy(doc->blob + off + out_i, enc, elen);
        out_i += elen;
    }
    doc->blob[off + out_i] = '\0';
    /* Reclaim unused UTF-8 over-reservation tail */
    doc->blob_size = off + (uint32_t)out_i + 1u;

    uint32_t idx = 0u;
    rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_STRING;
    doc->nodes[idx].u.bytes.offset = off;
    doc->nodes[idx].u.bytes.length = (uint32_t)out_i;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: doc_bplist_decode_obj
 *   requires:   buf != NULL, tr != NULL, doc != NULL, obj_map != NULL, idx_out != NULL,
 *               graph already validated acyclic with depth <= KIRA_PLIST_MAX_DEPTH.
 *   ensures:    decodes bplist00 object obj_idx (with O(1) DAG memoization via obj_map)
 *               into *doc and writes node index to *idx_out.
 *   terminates: O(V + E).
 *   effects:    mutates *doc, obj_map, and *idx_out.
 */
static int doc_bplist_decode_obj(const uint8_t *buf, const bplist_trailer_t *tr,
                                 kira_plist_doc_t *doc, uint32_t *obj_map,
                                 uint64_t obj_idx, uint32_t depth, uint32_t *idx_out) {
    if (buf == NULL || tr == NULL || doc == NULL || obj_map == NULL || idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (obj_idx >= tr->num_objects) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    const uint32_t obj_visiting = UINT32_MAX - 1u;
    if (obj_map[obj_idx] == obj_visiting) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (obj_map[obj_idx] != UINT32_MAX) {
        *idx_out = obj_map[obj_idx];
        return KIRA_PLIST_OK;
    }
    obj_map[obj_idx] = obj_visiting;

    uint64_t off = 0u;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) return rc;

    uint64_t limit = tr->offset_table_offset;
    uint8_t marker = buf[off];
    uint8_t hi = (uint8_t)(marker & 0xF0u);
    uint8_t lo = (uint8_t)(marker & 0x0Fu);
    uint64_t pos = off + 1u;
    uint32_t node_idx = UINT32_MAX;

    switch (hi) {
        case 0x00u:
            if (lo == 0x00u || lo == 0x0Fu) {
                rc = kira_plist_doc_add_null(doc, &node_idx);
            } else if (lo == 0x08u) {
                rc = kira_plist_doc_add_bool(doc, false, &node_idx);
            } else if (lo == 0x09u) {
                rc = kira_plist_doc_add_bool(doc, true, &node_idx);
            } else {
                return KIRA_PLIST_ERR_FORMAT;
            }
            break;
        case 0x10u: {
            if (lo > 4u) return KIRA_PLIST_ERR_OVERFLOW;
            uint64_t nbytes = (uint64_t)1u << lo;
            if (nbytes > limit - pos) return KIRA_PLIST_ERR_TRUNCATED;
            int64_t iv = 0;
            uint64_t uv = 0;
            bool is_u = false;
            rc = bplist_decode_int_val(buf + pos, nbytes, &iv, &uv, &is_u);
            if (rc != KIRA_PLIST_OK) return rc;
            rc = is_u ? kira_plist_doc_add_uint(doc, uv, &node_idx)
                      : kira_plist_doc_add_int(doc, iv, &node_idx);
            break;
        }
        case 0x20u: {
            if (lo != 2u && lo != 3u) return KIRA_PLIST_ERR_FORMAT;
            uint64_t nbytes = (uint64_t)1u << lo;
            if (nbytes > limit - pos) return KIRA_PLIST_ERR_TRUNCATED;
            double rv = 0.0;
            rc = bplist_decode_real_val(buf + pos, nbytes, &rv);
            if (rc != KIRA_PLIST_OK) return rc;
            rc = kira_plist_doc_add_real(doc, rv, &node_idx);
            break;
        }
        case 0x30u: {
            if (lo != 0x03u) return KIRA_PLIST_ERR_FORMAT;
            if (8u > limit - pos) return KIRA_PLIST_ERR_TRUNCATED;
            double dv = 0.0;
            rc = bplist_decode_real_val(buf + pos, 8u, &dv);
            if (rc != KIRA_PLIST_OK) return rc;
            rc = kira_plist_doc_add_date(doc, dv, &node_idx);
            break;
        }
        case 0x40u: {
            uint64_t count = 0u, start = 0u;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            if (count > limit - start) return KIRA_PLIST_ERR_TRUNCATED;
            rc = kira_plist_doc_add_data(doc, buf + start, (size_t)count, &node_idx);
            break;
        }
        case 0x50u: {
            uint64_t count = 0u, start = 0u;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            if (count > limit - start) return KIRA_PLIST_ERR_TRUNCATED;
            rc = kira_plist_doc_add_string(doc, (const char *)(buf + start),
                                           (size_t)count, &node_idx);
            break;
        }
        case 0x60u: {
            uint64_t count = 0u, start = 0u;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            if (count > (limit - start) / 2u) return KIRA_PLIST_ERR_TRUNCATED;
            rc = doc_bplist_decode_utf16_str(doc, buf + start, count, &node_idx);
            break;
        }
        case 0x80u: {
            uint64_t nbytes = (uint64_t)lo + 1u;
            if (nbytes > limit - pos) return KIRA_PLIST_ERR_TRUNCATED;
            uint64_t uid = 0u;
            if (nbytes <= 8u) {
                uid = read_be_uint(buf + pos, (size_t)nbytes);
            } else {
                uint64_t lead = read_be_uint(buf + pos, (size_t)(nbytes - 8u));
                if (lead != 0u) return KIRA_PLIST_ERR_OVERFLOW;
                uid = read_be_uint(buf + pos + (nbytes - 8u), 8u);
            }
            rc = kira_plist_doc_add_uid(doc, uid, &node_idx);
            break;
        }
        case 0xA0u:
        case 0xC0u: {
            uint64_t count = 0u, start = 0u;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            uint64_t ref_sz = (uint64_t)tr->object_ref_size;
            if (ref_sz == 0u || count > tr->num_objects ||
                count > (limit - start) / ref_sz) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            uint32_t rstart = 0u;
            rc = doc_alloc_refs(doc, (uint32_t)count, &rstart);
            if (rc != KIRA_PLIST_OK) return rc;
            for (uint64_t i = 0u; i < count; i++) {
                uint64_t cref = read_be_uint(buf + start + i * ref_sz, tr->object_ref_size);
                uint32_t c_idx = 0u;
                rc = doc_bplist_decode_obj(buf, tr, doc, obj_map, cref, depth + 1u, &c_idx);
                if (rc != KIRA_PLIST_OK) return rc;
                doc->refs[rstart + (uint32_t)i] = c_idx;
            }
            rc = doc_alloc_node(doc, &node_idx);
            if (rc != KIRA_PLIST_OK) return rc;
            doc->nodes[node_idx].type = (hi == 0xC0u) ? KIRA_PLIST_TYPE_SET : KIRA_PLIST_TYPE_ARRAY;
            doc->nodes[node_idx].u.container.ref_start = rstart;
            doc->nodes[node_idx].u.container.count = (uint32_t)count;
            break;
        }
        case 0xD0u: {
            uint64_t count = 0u, start = 0u;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            uint64_t ref_sz = (uint64_t)tr->object_ref_size;
            if (ref_sz == 0u || count > tr->num_objects || count > UINT32_MAX / 2u ||
                count > (limit - start) / (2u * ref_sz)) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            uint64_t vals_start = start + count * ref_sz;
            uint32_t rstart = 0u;
            rc = doc_alloc_refs(doc, (uint32_t)count * 2u, &rstart);
            if (rc != KIRA_PLIST_OK) return rc;
            for (uint64_t i = 0u; i < count; i++) {
                uint64_t kref = read_be_uint(buf + start + i * ref_sz, tr->object_ref_size);
                uint64_t vref = read_be_uint(buf + vals_start + i * ref_sz, tr->object_ref_size);
                uint32_t k_idx = 0u, v_idx = 0u;
                rc = doc_bplist_decode_obj(buf, tr, doc, obj_map, kref, depth + 1u, &k_idx);
                if (rc != KIRA_PLIST_OK) return rc;
                rc = doc_bplist_decode_obj(buf, tr, doc, obj_map, vref, depth + 1u, &v_idx);
                if (rc != KIRA_PLIST_OK) return rc;
                doc->refs[rstart + (uint32_t)i * 2u] = k_idx;
                doc->refs[rstart + (uint32_t)i * 2u + 1u] = v_idx;
            }
            rc = doc_alloc_node(doc, &node_idx);
            if (rc != KIRA_PLIST_OK) return rc;
            doc->nodes[node_idx].type = KIRA_PLIST_TYPE_DICT;
            doc->nodes[node_idx].u.container.ref_start = rstart;
            doc->nodes[node_idx].u.container.count = (uint32_t)count;
            break;
        }
        default:
            return KIRA_PLIST_ERR_FORMAT;
    }

    if (rc != KIRA_PLIST_OK) return rc;
    obj_map[obj_idx] = node_idx;
    *idx_out = node_idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: doc_parse_bplist
 *   requires:   buf != NULL, doc != NULL, len > 0.
 *   ensures:    validates bplist00 and decodes full object graph into *doc.
 *   terminates: O(V + E).
 *   effects:    mutates *doc; uses 2 MiB MADV_HUGEPAGE arena for large object maps.
 */
static int doc_parse_bplist(const uint8_t *buf, size_t len, kira_plist_doc_t *doc) {
    if (buf == NULL || doc == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    bplist_trailer_t tr;
    int rc = bplist_parse_header_and_validate(buf, len, &tr);
    if (rc != KIRA_PLIST_OK) return rc;

    uint32_t small_map[256];
    kira_huge_buf_t map_arena = { NULL, 0u, false };
    uint32_t *obj_map = small_map;
    if (tr.num_objects > 256u) {
        if ((uint64_t)tr.num_objects > (uint64_t)(SIZE_MAX / sizeof(uint32_t))) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        size_t map_bytes = (size_t)tr.num_objects * sizeof(uint32_t);
        if (map_bytes >= KIRA_HUGEPAGE_SIZE || len >= KIRA_HUGEPAGE_SIZE) {
            rc = plist_stage_arena_alloc(map_bytes, false, &map_arena);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
        } else if (!kira_huge_alloc(map_bytes, false, &map_arena) || map_arena.ptr == NULL) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        obj_map = (uint32_t *)map_arena.ptr;
    }
    for (uint64_t i = 0u; i < tr.num_objects; i++) {
        obj_map[i] = UINT32_MAX;
    }

    uint32_t root_idx = UINT32_MAX;
    rc = doc_bplist_decode_obj(buf, &tr, doc, obj_map, tr.top_object, 1u, &root_idx);
    if (map_arena.ptr != NULL) {
        kira_huge_free(&map_arena);
    }
    if (rc != KIRA_PLIST_OK) return rc;
    doc->root_idx = root_idx;
    doc->is_binary = true;
    return KIRA_PLIST_OK;
}

/* ---------------- General XML DOM Decoder ---------------- */

/*
 * Contract: doc_xml_read_string_node
 *   requires:   c != NULL, c->p != NULL, tag_name != NULL, doc != NULL, idx_out != NULL.
 *   ensures:    decodes arbitrary-length UTF-8 XML text (with 5 standard entities) until
 *               </tag_name> into doc->blob_arena and appends KIRA_PLIST_TYPE_STRING node.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; mutates *doc and *idx_out.
 */
static int doc_xml_read_string_node(xml_cursor_t *c, const char *tag_name,
                                    kira_plist_doc_t *doc, uint32_t *idx_out) {
    if (c == NULL || c->p == NULL || tag_name == NULL || doc == NULL || idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint32_t start_off = doc->blob_size;
    while (c->pos < c->len && c->p[c->pos] != '<') {
        size_t run_start = c->pos;
        while (c->pos + 8u <= c->len) {
            uint64_t w = 0u;
            memcpy(&w, c->p + c->pos, 8u);
            if ((w & UINT64_C(0x8080808080808080)) != 0u ||
                ((w - UINT64_C(0x2020202020202020)) & UINT64_C(0x8080808080808080)) != 0u) {
                break;
            }
            uint64_t x_lt = w ^ UINT64_C(0x3C3C3C3C3C3C3C3C);
            uint64_t x_amp = w ^ UINT64_C(0x2626262626262626);
            if (((x_lt - UINT64_C(0x0101010101010101)) & ~x_lt &
                 UINT64_C(0x8080808080808080)) != 0u ||
                ((x_amp - UINT64_C(0x0101010101010101)) & ~x_amp &
                 UINT64_C(0x8080808080808080)) != 0u) {
                break;
            }
            c->pos += 8u;
        }
        if (c->pos > run_start) {
            size_t run_len = c->pos - run_start;
            uint32_t woff = 0u;
            int rc = doc_alloc_blob(doc, run_len, &woff);
            if (rc != KIRA_PLIST_OK) return rc;
            memcpy(doc->blob + woff, c->p + run_start, run_len);
            continue;
        }
        size_t slen = 0u;
        int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                    c->len - c->pos, &slen);
        if (rc != KIRA_PLIST_OK) return rc;
        if (slen > 1u) {
            uint32_t woff = 0u;
            rc = doc_alloc_blob(doc, slen, &woff);
            if (rc != KIRA_PLIST_OK) return rc;
            memcpy(doc->blob + woff, c->p + c->pos, slen);
            c->pos += slen;
            continue;
        }
        char ch = c->p[c->pos++];
        if (is_illegal_xml_ctrl(ch)) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (ch == '&') {
            if (4u <= c->len - c->pos && memcmp(c->p + c->pos, "amp;", 4u) == 0) {
                ch = '&'; c->pos += 4u;
            } else if (3u <= c->len - c->pos && memcmp(c->p + c->pos, "lt;", 3u) == 0) {
                ch = '<'; c->pos += 3u;
            } else if (3u <= c->len - c->pos && memcmp(c->p + c->pos, "gt;", 3u) == 0) {
                ch = '>'; c->pos += 3u;
            } else if (5u <= c->len - c->pos && memcmp(c->p + c->pos, "quot;", 5u) == 0) {
                ch = '"'; c->pos += 5u;
            } else if (5u <= c->len - c->pos && memcmp(c->p + c->pos, "apos;", 5u) == 0) {
                ch = '\''; c->pos += 5u;
            } else {
                return KIRA_PLIST_ERR_FORMAT;
            }
        }
        uint32_t woff = 0u;
        rc = doc_alloc_blob(doc, 1u, &woff);
        if (rc != KIRA_PLIST_OK) return rc;
        doc->blob[woff] = (uint8_t)ch;
    }
    uint32_t str_len = doc->blob_size - start_off;
    uint32_t nul_off = 0u;
    int rc = doc_alloc_blob(doc, 1u, &nul_off);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->blob[nul_off] = '\0';

    char close_name[32];
    bool is_close = false, is_self = false;
    rc = xml_read_tag(c, close_name, sizeof(close_name), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(close_name, tag_name) != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    uint32_t idx = 0u;
    rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_STRING;
    doc->nodes[idx].u.bytes.offset = start_off;
    doc->nodes[idx].u.bytes.length = str_len;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

/*
 * Contract: doc_xml_read_data_node
 *   requires:   c != NULL, c->p != NULL, doc != NULL, idx_out != NULL.
 *   ensures:    decodes Base64 <data>...</data> directly into doc->blob_arena and
 *               appends KIRA_PLIST_TYPE_DATA node.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; mutates *doc and *idx_out.
 */
static int doc_xml_read_data_node(xml_cursor_t *c, kira_plist_doc_t *doc, uint32_t *idx_out) {
    if (c == NULL || c->p == NULL || doc == NULL || idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint32_t start_off = doc->blob_size;
    int q[4] = { 0, 0, 0, 0 };
    uint32_t q_len = 0u;
    bool seen_pad = false;

    while (c->pos < c->len && c->p[c->pos] != '<') {
        unsigned char uc = (unsigned char)c->p[c->pos++];
        if (is_ws((char)uc)) {
            continue;
        }
        int v = b64_val(uc);
        if (v < 0) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (v == 64) {
            seen_pad = true;
        } else if (seen_pad) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        q[q_len++] = v;
        if (q_len == 4u) {
            if (q[0] == 64 || q[1] == 64) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            if (q[2] == 64 && q[3] != 64) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            uint8_t out3[3];
            size_t emit = 1u;
            out3[0] = (uint8_t)((q[0] << 2) | (q[1] >> 4));
            if (q[2] != 64) {
                out3[1] = (uint8_t)(((q[1] & 0x0F) << 4) | (q[2] >> 2));
                emit = 2u;
                if (q[3] != 64) {
                    out3[2] = (uint8_t)(((q[2] & 0x03) << 6) | q[3]);
                    emit = 3u;
                }
            }
            uint32_t woff = 0u;
            int rc = doc_alloc_blob(doc, emit, &woff);
            if (rc != KIRA_PLIST_OK) return rc;
            memcpy(doc->blob + woff, out3, emit);
            q_len = 0u;
        }
    }
    if (q_len != 0u) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    char close_name[32];
    bool is_close = false, is_self = false;
    int rc = xml_read_tag(c, close_name, sizeof(close_name), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(close_name, "data") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    uint32_t idx = 0u;
    rc = doc_alloc_node(doc, &idx);
    if (rc != KIRA_PLIST_OK) return rc;
    doc->nodes[idx].type = KIRA_PLIST_TYPE_DATA;
    doc->nodes[idx].u.bytes.offset = start_off;
    doc->nodes[idx].u.bytes.length = doc->blob_size - start_off;
    *idx_out = idx;
    return KIRA_PLIST_OK;
}

typedef struct {
    uint32_t        small[64];
    uint32_t       *items;
    uint32_t        count;
    uint32_t        cap;
    kira_huge_buf_t arena;
} doc_ref_vec_t;

/*
 * Contract: doc_ref_vec_push
 *   requires:   v != NULL.
 *   ensures:    appends val to v, spilling from 64-entry stack buffer to
 *               2 MiB MADV_HUGEPAGE arena when needed.
 *   terminates: O(1) amortized.
 *   effects:    mutates *v.
 */
static int doc_ref_vec_push(doc_ref_vec_t *v, uint32_t val) {
    if (v == NULL) return KIRA_PLIST_ERR_INVAL;
    if (v->items == NULL) {
        v->items = v->small;
        v->cap = 64u;
    }
    if (v->count >= KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (v->count == v->cap) {
        uint32_t new_cap = (v->cap > KIRA_PLIST_MAX_OBJS / 2u)
                           ? KIRA_PLIST_MAX_OBJS : (v->cap * 2u);
        _Static_assert((uint64_t)KIRA_PLIST_MAX_OBJS <= (uint64_t)(SIZE_MAX / sizeof(uint32_t)),
                       "KIRA_PLIST_MAX_OBJS * sizeof(uint32_t) must fit in size_t");
        size_t bytes = (size_t)new_cap * sizeof(uint32_t);
        kira_huge_buf_t next = { NULL, 0u, false };
        int alloc_rc = (bytes >= KIRA_HUGEPAGE_SIZE)
            ? plist_stage_arena_alloc(bytes, false, &next)
            : (kira_huge_alloc(bytes, false, &next) &&
               kira_huge_truss_buf_valid(&next, bytes)
                   ? KIRA_PLIST_OK
                   : KIRA_PLIST_ERR_OVERFLOW);
        if (alloc_rc != KIRA_PLIST_OK || next.ptr == NULL) {
            kira_huge_free(&next);
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        memcpy(next.ptr, v->items, (size_t)v->count * sizeof(uint32_t));
        if (v->arena.ptr != NULL) {
            kira_huge_free(&v->arena);
        }
        v->arena = next;
        v->items = (uint32_t *)next.ptr;
        v->cap = new_cap;
    }
    v->items[v->count++] = val;
    return KIRA_PLIST_OK;
}

/*
 * Contract: doc_ref_vec_free
 *   requires:   v may be NULL (no-op).
 *   ensures:    releases any spilled arena owned by *v.
 *   terminates: O(1).
 *   effects:    frees v->arena if allocated.
 */
static void doc_ref_vec_free(doc_ref_vec_t *v) {
    if (v == NULL) return;
    if (v->arena.ptr != NULL) {
        kira_huge_free(&v->arena);
    }
    v->items = NULL;
    v->count = 0u;
    v->cap = 0u;
}

static int doc_xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                        const char *tag, bool is_self,
                                        kira_plist_doc_t *doc, uint32_t *idx_out);

/*
 * Contract: doc_xml_parse_dict
 *   requires:   c != NULL, doc != NULL, idx_out != NULL, depth >= 1.
 *   ensures:    parses XML <dict>...</dict> up to KIRA_PLIST_MAX_DEPTH and appends
 *               KIRA_PLIST_TYPE_DICT node to *doc.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; mutates *doc and *idx_out.
 */
static int doc_xml_parse_dict(xml_cursor_t *c, uint32_t depth,
                              kira_plist_doc_t *doc, uint32_t *idx_out) {
    if (c == NULL || doc == NULL || idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    doc_ref_vec_t keys;
    doc_ref_vec_t vals;
    memset(&keys, 0, sizeof(keys));
    memset(&vals, 0, sizeof(vals));

    char tag[32];
    int rc = KIRA_PLIST_OK;
    for (;;) {
        bool is_close = false, is_self = false;
        rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) break;
        if (is_close) {
            if (strcmp(tag, "dict") != 0) rc = KIRA_PLIST_ERR_FORMAT;
            break;
        }
        if (strcmp(tag, "key") != 0 || is_self) {
            rc = KIRA_PLIST_ERR_FORMAT;
            break;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            rc = KIRA_PLIST_ERR_OVERFLOW;
            break;
        }
        c->node_count++;

        uint32_t k_idx = 0u, v_idx = 0u;
        rc = doc_xml_read_string_node(c, "key", doc, &k_idx);
        if (rc != KIRA_PLIST_OK) break;

        bool v_close = false, v_self = false;
        rc = xml_read_tag(c, tag, sizeof(tag), &v_close, &v_self);
        if (rc != KIRA_PLIST_OK) break;
        if (v_close) {
            rc = KIRA_PLIST_ERR_FORMAT;
            break;
        }
        rc = doc_xml_parse_value_from_tag(c, depth + 1u, tag, v_self, doc, &v_idx);
        if (rc != KIRA_PLIST_OK) break;

        rc = doc_ref_vec_push(&keys, k_idx);
        if (rc != KIRA_PLIST_OK) break;
        rc = doc_ref_vec_push(&vals, v_idx);
        if (rc != KIRA_PLIST_OK) break;
    }

    if (rc == KIRA_PLIST_OK) {
        rc = kira_plist_doc_add_dict(doc, keys.items, vals.items, keys.count, idx_out);
    }
    doc_ref_vec_free(&keys);
    doc_ref_vec_free(&vals);
    return rc;
}

/*
 * Contract: doc_xml_parse_array
 *   requires:   c != NULL, doc != NULL, idx_out != NULL, depth >= 1.
 *   ensures:    parses XML <array>...</array> up to KIRA_PLIST_MAX_DEPTH and appends
 *               KIRA_PLIST_TYPE_ARRAY node to *doc.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; mutates *doc and *idx_out.
 */
static int doc_xml_parse_array(xml_cursor_t *c, uint32_t depth,
                               kira_plist_doc_t *doc, uint32_t *idx_out) {
    if (c == NULL || doc == NULL || idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    doc_ref_vec_t elems;
    memset(&elems, 0, sizeof(elems));

    char tag[32];
    int rc = KIRA_PLIST_OK;
    for (;;) {
        bool is_close = false, is_self = false;
        rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) break;
        if (is_close) {
            if (strcmp(tag, "array") != 0) rc = KIRA_PLIST_ERR_FORMAT;
            break;
        }
        uint32_t e_idx = 0u;
        rc = doc_xml_parse_value_from_tag(c, depth + 1u, tag, is_self, doc, &e_idx);
        if (rc != KIRA_PLIST_OK) break;
        rc = doc_ref_vec_push(&elems, e_idx);
        if (rc != KIRA_PLIST_OK) break;
    }

    if (rc == KIRA_PLIST_OK) {
        rc = kira_plist_doc_add_array(doc, elems.items, elems.count, idx_out);
    }
    doc_ref_vec_free(&elems);
    return rc;
}

/*
 * Contract: doc_xml_parse_value_from_tag
 *   requires:   c != NULL, tag != NULL, doc != NULL, idx_out != NULL.
 *   ensures:    parses XML plist value element matching tag into *doc and writes node index.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; mutates *doc and *idx_out.
 */
static int doc_xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                        const char *tag, bool is_self,
                                        kira_plist_doc_t *doc, uint32_t *idx_out) {
    if (c == NULL || tag == NULL || doc == NULL || idx_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    c->node_count++;

    if (strcmp(tag, "string") == 0) {
        if (is_self) {
            return kira_plist_doc_add_string(doc, "", 0u, idx_out);
        }
        return doc_xml_read_string_node(c, "string", doc, idx_out);
    }
    if (strcmp(tag, "true") == 0 || strcmp(tag, "false") == 0) {
        if (!is_self) {
            if (c->pos < c->len && c->p[c->pos] != '<') {
                return KIRA_PLIST_ERR_FORMAT;
            }
            int rc = xml_read_text_until_close(c, tag, NULL, 0u);
            if (rc != KIRA_PLIST_OK) return rc;
        }
        return kira_plist_doc_add_bool(doc, (strcmp(tag, "true") == 0), idx_out);
    }
    if (strcmp(tag, "integer") == 0) {
        if (is_self) return KIRA_PLIST_ERR_FORMAT;
        char sbuf[128];
        int rc = xml_read_text_until_close_impl(c, "integer", sbuf, sizeof(sbuf), true);
        if (rc != KIRA_PLIST_OK) return rc;
        int64_t iv = 0;
        uint64_t uv = 0;
        bool is_u = false;
        rc = xml_parse_int_str(sbuf, strlen(sbuf), &iv, &uv, &is_u);
        if (rc != KIRA_PLIST_OK) return rc;
        return is_u ? kira_plist_doc_add_uint(doc, uv, idx_out)
                    : kira_plist_doc_add_int(doc, iv, idx_out);
    }
    if (strcmp(tag, "real") == 0) {
        if (is_self) return KIRA_PLIST_ERR_FORMAT;
        char sbuf[128];
        int rc = xml_read_text_until_close_impl(c, "real", sbuf, sizeof(sbuf), true);
        if (rc != KIRA_PLIST_OK) return rc;
        double rv = 0.0;
        rc = xml_parse_real_str(sbuf, strlen(sbuf), &rv);
        if (rc != KIRA_PLIST_OK) return rc;
        return kira_plist_doc_add_real(doc, rv, idx_out);
    }
    if (strcmp(tag, "date") == 0) {
        if (is_self) return KIRA_PLIST_ERR_FORMAT;
        char sbuf[128];
        int rc = xml_read_text_until_close_impl(c, "date", sbuf, sizeof(sbuf), true);
        if (rc != KIRA_PLIST_OK) return rc;
        double dv = 0.0;
        rc = xml_parse_date_str(sbuf, strlen(sbuf), &dv);
        if (rc != KIRA_PLIST_OK) return rc;
        return kira_plist_doc_add_date(doc, dv, idx_out);
    }
    if (strcmp(tag, "data") == 0) {
        if (is_self) {
            return kira_plist_doc_add_data(doc, NULL, 0u, idx_out);
        }
        return doc_xml_read_data_node(c, doc, idx_out);
    }
    if (strcmp(tag, "dict") == 0) {
        if (is_self) {
            return kira_plist_doc_add_dict(doc, NULL, NULL, 0u, idx_out);
        }
        return doc_xml_parse_dict(c, depth, doc, idx_out);
    }
    if (strcmp(tag, "array") == 0) {
        if (is_self) {
            return kira_plist_doc_add_array(doc, NULL, 0u, idx_out);
        }
        return doc_xml_parse_array(c, depth, doc, idx_out);
    }
    return KIRA_PLIST_ERR_FORMAT;
}

/*
 * Contract: doc_parse_xml
 *   requires:   buf != NULL, doc != NULL, len > 0.
 *   ensures:    parses XML 1.0 plist root value into *doc with is_binary = false.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    mutates *doc.
 */
static int doc_parse_xml(const uint8_t *buf, size_t len, kira_plist_doc_t *doc) {
    if (buf == NULL || doc == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    xml_cursor_t c = { (const char *)buf, len, 0u, 0u };
    char tag[32];
    bool is_close = false, is_self = false;

    int rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close) return KIRA_PLIST_ERR_FORMAT;

    uint32_t root_idx = UINT32_MAX;
    rc = doc_xml_parse_value_from_tag(&c, 1u, tag, is_self, doc, &root_idx);
    if (rc != KIRA_PLIST_OK) return rc;

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_skip_ignored(&c);
    if (rc != KIRA_PLIST_OK) return rc;
    if (c.pos != c.len) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    doc->root_idx = root_idx;
    doc->is_binary = false;
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_doc_parse
 *   requires:   buf != NULL, doc != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    parses XML or bplist00 plist into *doc; resets *doc on error.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    allocates/populates *doc arenas; releases on error.
 */
int kira_plist_doc_parse(const uint8_t *buf, size_t len, kira_plist_doc_t *doc) {
    if (buf == NULL || doc == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    kira_plist_doc_init(doc);
    if (len == 0u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (len > KIRA_PLIST_MAX_BYTES) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    int rc;
    if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
        rc = doc_parse_bplist(buf, len, doc);
    } else {
        rc = doc_parse_xml(buf, len, doc);
    }
    if (rc != KIRA_PLIST_OK) {
        kira_plist_doc_free(doc);
    }
    return rc;
}

/* ---------------- DOM Validation & Serializers (bplist00 + XML) ---------------- */

/*
 * Contract: doc_validate_node_dfs
 *   requires:   doc != NULL, vctx != NULL, vctx->state != NULL.
 *   ensures:    validates acyclic reachability, bounds, and depth <= KIRA_PLIST_MAX_DEPTH
 *               for node idx in *doc.
 *   terminates: bounded by doc->node_count and KIRA_PLIST_MAX_DEPTH.
 *   effects:    updates vctx->state.
 */
static int doc_validate_node_dfs(const kira_plist_doc_t *doc, uint32_t idx,
                                 uint32_t depth, bplist_val_ctx_t *vctx) {
    if (doc == NULL || vctx == NULL || vctx->state == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (idx >= doc->node_count) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint8_t st = bplist_val_get_state(vctx, idx);
    if (st == 1u) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (st == 2u) {
        return KIRA_PLIST_OK;
    }

    bplist_val_set_state(vctx, idx, 1u);
    const kira_plist_node_t *n = &doc->nodes[idx];

    switch (n->type) {
        case KIRA_PLIST_TYPE_NULL:
        case KIRA_PLIST_TYPE_BOOL:
        case KIRA_PLIST_TYPE_INT:
        case KIRA_PLIST_TYPE_REAL:
        case KIRA_PLIST_TYPE_DATE:
        case KIRA_PLIST_TYPE_UID:
            break;
        case KIRA_PLIST_TYPE_DATA:
            if (n->u.bytes.offset > doc->blob_size ||
                n->u.bytes.length > doc->blob_size - n->u.bytes.offset) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            break;
        case KIRA_PLIST_TYPE_STRING: {
            if (n->u.bytes.offset > doc->blob_size ||
                n->u.bytes.length >= doc->blob_size - n->u.bytes.offset) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            int rc = utf8_validate_buf(doc->blob + n->u.bytes.offset, n->u.bytes.length);
            if (rc != KIRA_PLIST_OK) return rc;
            break;
        }
        case KIRA_PLIST_TYPE_ARRAY:
        case KIRA_PLIST_TYPE_SET: {
            uint32_t rs = n->u.container.ref_start;
            uint32_t cnt = n->u.container.count;
            if (rs > doc->ref_count || cnt > doc->ref_count - rs) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            for (uint32_t i = 0u; i < cnt; i++) {
                int rc = doc_validate_node_dfs(doc, doc->refs[rs + i], depth + 1u, vctx);
                if (rc != KIRA_PLIST_OK) return rc;
            }
            break;
        }
        case KIRA_PLIST_TYPE_DICT: {
            uint32_t rs = n->u.container.ref_start;
            uint32_t cnt = n->u.container.count;
            if (rs > doc->ref_count || cnt > (doc->ref_count - rs) / 2u) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            for (uint32_t i = 0u; i < cnt; i++) {
                int rc = doc_validate_node_dfs(doc, doc->refs[rs + i * 2u], depth + 1u, vctx);
                if (rc != KIRA_PLIST_OK) return rc;
                rc = doc_validate_node_dfs(doc, doc->refs[rs + i * 2u + 1u], depth + 1u, vctx);
                if (rc != KIRA_PLIST_OK) return rc;
            }
            break;
        }
        default:
            return KIRA_PLIST_ERR_FORMAT;
    }

    bplist_val_set_state(vctx, idx, 2u);
    return KIRA_PLIST_OK;
}

/*
 * Contract: doc_validate_dag
 *   requires:   doc != NULL.
 *   ensures:    validates doc->root_idx < doc->node_count and acyclic graph via
 *               2 MiB MADV_HUGEPAGE arena for large docs.
 *   terminates: O(V + E).
 *   effects:    allocates/frees temporary validation arena.
 */
static int doc_validate_dag(const kira_plist_doc_t *doc) {
    if (doc == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (doc->node_count == 0u || doc->node_count > KIRA_PLIST_MAX_OBJS ||
        doc->root_idx >= doc->node_count || doc->nodes == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint8_t small_state[KIRA_PLIST_SMALL_STATE_BYTES];
    bplist_val_ctx_t vctx;
    int rc = bplist_val_ctx_init(&vctx, small_state, sizeof(small_state),
                                 doc->node_count, (size_t)doc->blob_size);
    if (rc != KIRA_PLIST_OK) return rc;
    rc = doc_validate_node_dfs(doc, doc->root_idx, 1u, &vctx);
    bplist_val_ctx_free(&vctx);
    return rc;
}

typedef struct {
    kira_huge_buf_t arena;
    uint8_t        *buf;
    size_t          len;
    size_t          cap;
} ser_buf_t;

_Static_assert(KIRA_PLIST_MAX_DEPTH <= 32u,
               "KIRA_PLIST_MAX_DEPTH must stay <= 32 to bound recursive stack frames");
_Static_assert(KIRA_PLIST_SMALL_STATE_BYTES < 65536u,
               "KIRA_PLIST_SMALL_STATE_BYTES must stay < 64 KiB");
_Static_assert(sizeof(bplist_trailer_t) < 65536u,
               "bplist_trailer_t must stay < 64 KiB");
_Static_assert(sizeof(bplist_val_ctx_t) < 65536u,
               "bplist_val_ctx_t must stay < 64 KiB");
_Static_assert(sizeof(xml_cursor_t) < 65536u,
               "xml_cursor_t must stay < 64 KiB");
_Static_assert(sizeof(doc_ref_vec_t) < 65536u,
               "doc_ref_vec_t must stay < 64 KiB");
_Static_assert(sizeof(ser_buf_t) < 65536u,
               "ser_buf_t must stay < 64 KiB");

/*
 * Contract: ser_ensure
 *   requires:   s != NULL.
 *   ensures:    ensures capacity >= s->len + extra (<= KIRA_PLIST_MAX_BYTES), using
 *               2 MiB MADV_HUGEPAGE arenas via kira_huge_alloc for large buffers.
 *   terminates: O(s->len).
 *   effects:    may reallocate s->arena and update s->buf, s->cap.
 */
static int ser_ensure(ser_buf_t *s, size_t extra) {
    if (s == NULL) return KIRA_PLIST_ERR_INVAL;
    if (extra > KIRA_PLIST_MAX_BYTES || s->len > KIRA_PLIST_MAX_BYTES - extra) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t need = s->len + extra;
    if (need <= s->cap) {
        return KIRA_PLIST_OK;
    }
    size_t new_cap = (s->cap == 0u) ? 4096u : s->cap;
    while (new_cap < need) {
        if (new_cap > KIRA_PLIST_MAX_BYTES / 2u) {
            new_cap = KIRA_PLIST_MAX_BYTES;
            break;
        }
        new_cap *= 2u;
    }
    kira_huge_buf_t next = { NULL, 0u, false };
    int alloc_rc = (new_cap >= KIRA_HUGEPAGE_SIZE)
        ? plist_stage_arena_alloc(new_cap, false, &next)
        : (kira_huge_alloc(new_cap, false, &next) &&
           kira_huge_truss_buf_valid(&next, new_cap)
               ? KIRA_PLIST_OK
               : KIRA_PLIST_ERR_OVERFLOW);
    if (alloc_rc != KIRA_PLIST_OK || next.ptr == NULL) {
        kira_huge_free(&next);
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (s->buf != NULL && s->len > 0u) {
        memcpy(next.ptr, s->buf, s->len);
    }
    if (s->arena.ptr != NULL) {
        kira_huge_free(&s->arena);
    }
    s->arena = next;
    s->buf = (uint8_t *)next.ptr;
    s->cap = new_cap;
    return KIRA_PLIST_OK;
}

/*
 * Contract: ser_write_bytes
 *   requires:   s != NULL, (data != NULL || len == 0).
 *   ensures:    appends data[0..len-1] to *s.
 *   terminates: O(len) amortized.
 *   effects:    mutates *s.
 */
static int ser_write_bytes(ser_buf_t *s, const void *data, size_t len) {
    if (s == NULL || (data == NULL && len > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (len == 0u) return KIRA_PLIST_OK;
    int rc = ser_ensure(s, len);
    if (rc != KIRA_PLIST_OK) return rc;
    memcpy(s->buf + s->len, data, len);
    s->len += len;
    return KIRA_PLIST_OK;
}

/*
 * Contract: ser_write_be_uint
 *   requires:   s != NULL, 1 <= nbytes <= 8.
 *   ensures:    appends val in nbytes big-endian order to *s.
 *   terminates: O(nbytes).
 *   effects:    mutates *s.
 */
static int ser_write_be_uint(ser_buf_t *s, uint64_t val, size_t nbytes) {
    if (s == NULL || nbytes == 0u || nbytes > 8u) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint8_t tmp[8];
    for (size_t i = nbytes; i > 0u; i--) {
        tmp[i - 1u] = (uint8_t)(val & 0xFFu);
        val >>= 8;
    }
    return ser_write_bytes(s, tmp, nbytes);
}

/*
 * Contract: ser_bplist_write_header_count
 *   requires:   s != NULL, (hi & 0x0Fu) == 0.
 *   ensures:    appends bplist00 marker (hi | lo) and extended integer count if count >= 15.
 *   terminates: O(1).
 *   effects:    mutates *s.
 */
static int ser_bplist_write_header_count(ser_buf_t *s, uint8_t hi, uint64_t count) {
    if (s == NULL) return KIRA_PLIST_ERR_INVAL;
    if (count < 15u) {
        uint8_t m = (uint8_t)(hi | (uint8_t)count);
        return ser_write_bytes(s, &m, 1u);
    }
    uint8_t m[2];
    m[0] = (uint8_t)(hi | 0x0Fu);
    if (count <= 0xFFu) {
        m[1] = 0x10u;
        int rc = ser_write_bytes(s, m, 2u);
        return (rc != KIRA_PLIST_OK) ? rc : ser_write_be_uint(s, count, 1u);
    }
    if (count <= 0xFFFFu) {
        m[1] = 0x11u;
        int rc = ser_write_bytes(s, m, 2u);
        return (rc != KIRA_PLIST_OK) ? rc : ser_write_be_uint(s, count, 2u);
    }
    if (count <= 0xFFFFFFFFu) {
        m[1] = 0x12u;
        int rc = ser_write_bytes(s, m, 2u);
        return (rc != KIRA_PLIST_OK) ? rc : ser_write_be_uint(s, count, 4u);
    }
    m[1] = 0x13u;
    int rc = ser_write_bytes(s, m, 2u);
    return (rc != KIRA_PLIST_OK) ? rc : ser_write_be_uint(s, count, 8u);
}

/*
 * Contract: ser_bplist_write_string
 *   requires:   s != NULL, (str != NULL || len == 0).
 *   ensures:    writes 0x5n ASCII string if all bytes < 0x80, or 0x6n UTF-16BE string
 *               (with surrogate pairs for non-BMP codepoints) if non-ASCII UTF-8.
 *   terminates: O(len).
 *   effects:    mutates *s.
 */
static int ser_bplist_write_string(ser_buf_t *s, const uint8_t *str, size_t len) {
    if (s == NULL || (str == NULL && len > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    bool ascii = true;
    for (size_t i = 0u; i < len; i++) {
        if (str[i] >= 0x80u) {
            ascii = false;
            break;
        }
    }
    if (ascii) {
        int rc = ser_bplist_write_header_count(s, 0x50u, (uint64_t)len);
        if (rc != KIRA_PLIST_OK) return rc;
        return ser_write_bytes(s, str, len);
    }

    /* Count UTF-16 code units first */
    uint64_t u16_units = 0u;
    size_t pos = 0u;
    while (pos < len) {
        size_t slen = 0u;
        int rc = utf8_validate_step(str + pos, len - pos, &slen);
        if (rc != KIRA_PLIST_OK) return rc;
        u16_units += (slen == 4u) ? 2u : 1u;
        pos += slen;
    }
    int rc = ser_bplist_write_header_count(s, 0x60u, u16_units);
    if (rc != KIRA_PLIST_OK) return rc;

    pos = 0u;
    while (pos < len) {
        uint8_t b0 = str[pos];
        uint32_t cp = 0u;
        size_t slen = 1u;
        if (b0 < 0x80u) {
            cp = b0;
        } else if (b0 <= 0xDFu) {
            cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(str[pos + 1u] & 0x3Fu);
            slen = 2u;
        } else if (b0 <= 0xEFu) {
            cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                 ((uint32_t)(str[pos + 1u] & 0x3Fu) << 6) |
                 (uint32_t)(str[pos + 2u] & 0x3Fu);
            slen = 3u;
        } else {
            cp = ((uint32_t)(b0 & 0x07u) << 18) |
                 ((uint32_t)(str[pos + 1u] & 0x3Fu) << 12) |
                 ((uint32_t)(str[pos + 2u] & 0x3Fu) << 6) |
                 (uint32_t)(str[pos + 3u] & 0x3Fu);
            slen = 4u;
        }
        if (cp < 0x10000u) {
            rc = ser_write_be_uint(s, (uint64_t)cp, 2u);
            if (rc != KIRA_PLIST_OK) return rc;
        } else {
            uint32_t v = cp - 0x10000u;
            uint16_t hi_s = (uint16_t)(0xD800u + (v >> 10));
            uint16_t lo_s = (uint16_t)(0xDC00u + (v & 0x3FFu));
            rc = ser_write_be_uint(s, (uint64_t)hi_s, 2u);
            if (rc != KIRA_PLIST_OK) return rc;
            rc = ser_write_be_uint(s, (uint64_t)lo_s, 2u);
            if (rc != KIRA_PLIST_OK) return rc;
        }
        pos += slen;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: kira_plist_serialize_bplist
 *   requires:   doc != NULL, out != NULL, out_len != NULL, doc->node_count > 0,
 *               doc->root_idx < doc->node_count.
 *   ensures:    validates acyclic doc graph and serializes as bplist00 into *out
 *               (using 2 MiB MADV_HUGEPAGE arenas for large outputs).
 *   terminates: O(node_count + total_bytes).
 *   effects:    allocates *out; writes *out_len; allocates/frees temp offset arena.
 */
int kira_plist_serialize_bplist(const kira_plist_doc_t *doc, kira_huge_buf_t *out,
                                size_t *out_len) {
    if (doc == NULL || out == NULL || out_len == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    *out_len = 0u;

    int rc = doc_validate_dag(doc);
    if (rc != KIRA_PLIST_OK) return rc;

    uint8_t ref_sz = (doc->node_count <= 256u) ? 1u
                   : (doc->node_count <= 65536u) ? 2u : 4u;

    uint64_t small_offsets[128];
    kira_huge_buf_t off_arena = { NULL, 0u, false };
    uint64_t *offsets = small_offsets;
    if (doc->node_count > 128u) {
        _Static_assert((uint64_t)KIRA_PLIST_MAX_OBJS <= (uint64_t)(SIZE_MAX / sizeof(uint64_t)),
                       "KIRA_PLIST_MAX_OBJS * sizeof(uint64_t) must fit in size_t");
        if (doc->node_count > KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        size_t obytes = (size_t)doc->node_count * sizeof(uint64_t);
        int alloc_rc = (obytes >= KIRA_HUGEPAGE_SIZE ||
                        doc->blob_size >= KIRA_HUGEPAGE_SIZE)
            ? plist_stage_arena_alloc(obytes, false, &off_arena)
            : (kira_huge_alloc(obytes, false, &off_arena) &&
               kira_huge_truss_buf_valid(&off_arena, obytes)
                   ? KIRA_PLIST_OK
                   : KIRA_PLIST_ERR_OVERFLOW);
        if (alloc_rc != KIRA_PLIST_OK || off_arena.ptr == NULL) {
            kira_huge_free(&off_arena);
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        offsets = (uint64_t *)off_arena.ptr;
    }

    ser_buf_t s = { { NULL, 0u, false }, NULL, 0u, 0u };
    rc = ser_write_bytes(&s, "bplist00", 8u);
    if (rc != KIRA_PLIST_OK) goto fail;

    for (uint32_t i = 0u; i < doc->node_count; i++) {
        offsets[i] = (uint64_t)s.len;
        const kira_plist_node_t *n = &doc->nodes[i];
        switch (n->type) {
            case KIRA_PLIST_TYPE_NULL: {
                uint8_t m = 0x00u;
                rc = ser_write_bytes(&s, &m, 1u);
                break;
            }
            case KIRA_PLIST_TYPE_BOOL: {
                uint8_t m = n->u.bval ? 0x09u : 0x08u;
                rc = ser_write_bytes(&s, &m, 1u);
                break;
            }
            case KIRA_PLIST_TYPE_INT: {
                if ((n->flags & KIRA_PLIST_INT_UNSIGNED) != 0u &&
                    n->u.uval > (uint64_t)INT64_MAX) {
                    uint8_t m = 0x14u;
                    rc = ser_write_bytes(&s, &m, 1u);
                    if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, 0u, 8u);
                    if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, n->u.uval, 8u);
                } else {
                    int64_t iv = n->u.ival;
                    if (iv >= 0 && iv <= 0xFF) {
                        uint8_t m = 0x10u;
                        rc = ser_write_bytes(&s, &m, 1u);
                        if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, (uint64_t)iv, 1u);
                    } else if (iv >= 0 && iv <= 0xFFFF) {
                        uint8_t m = 0x11u;
                        rc = ser_write_bytes(&s, &m, 1u);
                        if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, (uint64_t)iv, 2u);
                    } else if (iv >= 0 && iv <= 0xFFFFFFFFLL) {
                        uint8_t m = 0x12u;
                        rc = ser_write_bytes(&s, &m, 1u);
                        if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, (uint64_t)iv, 4u);
                    } else {
                        uint8_t m = 0x13u;
                        uint64_t raw = (uint64_t)iv;
                        rc = ser_write_bytes(&s, &m, 1u);
                        if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, raw, 8u);
                    }
                }
                break;
            }
            case KIRA_PLIST_TYPE_REAL:
            case KIRA_PLIST_TYPE_DATE: {
                uint8_t m = (n->type == KIRA_PLIST_TYPE_DATE) ? 0x33u : 0x23u;
                uint64_t raw = 0u;
                memcpy(&raw, &n->u.rval, sizeof(raw));
                rc = ser_write_bytes(&s, &m, 1u);
                if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, raw, 8u);
                break;
            }
            case KIRA_PLIST_TYPE_DATA: {
                if (n->u.bytes.offset > doc->blob_size ||
                    n->u.bytes.length > doc->blob_size - n->u.bytes.offset) {
                    rc = KIRA_PLIST_ERR_OVERFLOW;
                    break;
                }
                rc = ser_bplist_write_header_count(&s, 0x40u, (uint64_t)n->u.bytes.length);
                if (rc == KIRA_PLIST_OK && n->u.bytes.length > 0u) {
                    rc = ser_write_bytes(&s, doc->blob + n->u.bytes.offset,
                                         n->u.bytes.length);
                }
                break;
            }
            case KIRA_PLIST_TYPE_STRING: {
                if (n->u.bytes.offset > doc->blob_size ||
                    n->u.bytes.length >= doc->blob_size - n->u.bytes.offset) {
                    rc = KIRA_PLIST_ERR_OVERFLOW;
                    break;
                }
                rc = ser_bplist_write_string(&s, doc->blob + n->u.bytes.offset,
                                             n->u.bytes.length);
                break;
            }
            case KIRA_PLIST_TYPE_UID: {
                uint64_t u = n->u.uval;
                size_t nb = (u <= 0xFFu) ? 1u
                          : (u <= 0xFFFFu) ? 2u
                          : (u <= 0xFFFFFFFFu) ? 4u : 8u;
                uint8_t m = (uint8_t)(0x80u | (uint8_t)(nb - 1u));
                rc = ser_write_bytes(&s, &m, 1u);
                if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, u, nb);
                break;
            }
            case KIRA_PLIST_TYPE_ARRAY:
            case KIRA_PLIST_TYPE_SET: {
                uint32_t rs = n->u.container.ref_start;
                uint32_t cnt = n->u.container.count;
                if (rs > doc->ref_count || cnt > doc->ref_count - rs) {
                    rc = KIRA_PLIST_ERR_OVERFLOW;
                    break;
                }
                uint8_t hi_m = (n->type == KIRA_PLIST_TYPE_SET) ? 0xC0u : 0xA0u;
                rc = ser_bplist_write_header_count(&s, hi_m, (uint64_t)cnt);
                for (uint32_t j = 0u; j < cnt && rc == KIRA_PLIST_OK; j++) {
                    uint32_t ref = doc->refs[rs + j];
                    if (ref >= doc->node_count) {
                        rc = KIRA_PLIST_ERR_OVERFLOW;
                        break;
                    }
                    rc = ser_write_be_uint(&s, ref, ref_sz);
                }
                break;
            }
            case KIRA_PLIST_TYPE_DICT: {
                uint32_t rs = n->u.container.ref_start;
                uint32_t cnt = n->u.container.count;
                if (rs > doc->ref_count || cnt > (doc->ref_count - rs) / 2u) {
                    rc = KIRA_PLIST_ERR_OVERFLOW;
                    break;
                }
                rc = ser_bplist_write_header_count(&s, 0xD0u, (uint64_t)cnt);
                for (uint32_t j = 0u; j < cnt && rc == KIRA_PLIST_OK; j++) {
                    uint32_t kref = doc->refs[rs + j * 2u];
                    if (kref >= doc->node_count) {
                        rc = KIRA_PLIST_ERR_OVERFLOW;
                        break;
                    }
                    rc = ser_write_be_uint(&s, kref, ref_sz);
                }
                for (uint32_t j = 0u; j < cnt && rc == KIRA_PLIST_OK; j++) {
                    uint32_t vref = doc->refs[rs + j * 2u + 1u];
                    if (vref >= doc->node_count) {
                        rc = KIRA_PLIST_ERR_OVERFLOW;
                        break;
                    }
                    rc = ser_write_be_uint(&s, vref, ref_sz);
                }
                break;
            }
            default:
                rc = KIRA_PLIST_ERR_FORMAT;
                break;
        }
        if (rc != KIRA_PLIST_OK) goto fail;
    }

    uint64_t off_tbl = (uint64_t)s.len;
    uint8_t off_sz = (off_tbl <= 0xFFu) ? 1u
                   : (off_tbl <= 0xFFFFu) ? 2u
                   : (off_tbl <= 0xFFFFFFFFu) ? 4u : 8u;

    for (uint32_t i = 0u; i < doc->node_count; i++) {
        rc = ser_write_be_uint(&s, offsets[i], off_sz);
        if (rc != KIRA_PLIST_OK) goto fail;
    }

    uint8_t trailer_hdr[8] = { 0, 0, 0, 0, 0, 0, off_sz, ref_sz };
    rc = ser_write_bytes(&s, trailer_hdr, sizeof(trailer_hdr));
    if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, (uint64_t)doc->node_count, 8u);
    if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, (uint64_t)doc->root_idx, 8u);
    if (rc == KIRA_PLIST_OK) rc = ser_write_be_uint(&s, off_tbl, 8u);
    if (rc != KIRA_PLIST_OK) goto fail;

    if (off_arena.ptr != NULL) kira_huge_free(&off_arena);
    *out = s.arena;
    *out_len = s.len;
    return KIRA_PLIST_OK;

fail:
    if (off_arena.ptr != NULL) kira_huge_free(&off_arena);
    if (s.arena.ptr != NULL) kira_huge_free(&s.arena);
    return rc;
}

/*
 * Contract: ser_xml_write_escaped
 *   requires:   s != NULL, (str != NULL || len == 0).
 *   ensures:    appends UTF-8 string to *s with &, <, >, ", ' escaped as XML entities.
 *   terminates: O(len).
 *   effects:    mutates *s.
 */
static int ser_xml_write_escaped(ser_buf_t *s, const char *str, size_t len) {
    if (s == NULL || (str == NULL && len > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t chunk_start = 0u;
    for (size_t i = 0u; i < len; i++) {
        const char *ent = NULL;
        size_t ent_len = 0u;
        switch (str[i]) {
            case '&':  ent = "&amp;";  ent_len = 5u; break;
            case '<':  ent = "&lt;";   ent_len = 4u; break;
            case '>':  ent = "&gt;";   ent_len = 4u; break;
            case '"':  ent = "&quot;"; ent_len = 6u; break;
            case '\'': ent = "&apos;"; ent_len = 6u; break;
            default: break;
        }
        if (ent != NULL) {
            if (i > chunk_start) {
                int rc = ser_write_bytes(s, str + chunk_start, i - chunk_start);
                if (rc != KIRA_PLIST_OK) return rc;
            }
            int rc = ser_write_bytes(s, ent, ent_len);
            if (rc != KIRA_PLIST_OK) return rc;
            chunk_start = i + 1u;
        }
    }
    if (len > chunk_start) {
        return ser_write_bytes(s, str + chunk_start, len - chunk_start);
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: ser_xml_write_base64
 *   requires:   s != NULL, (data != NULL || len == 0).
 *   ensures:    appends standard Base64 encoding of data[0..len-1] to *s.
 *   terminates: O(len).
 *   effects:    mutates *s.
 */
static int ser_xml_write_base64(ser_buf_t *s, const uint8_t *data, size_t len) {
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (s == NULL || (data == NULL && len > 0u)) {
        return KIRA_PLIST_ERR_INVAL;
    }
    for (size_t i = 0u; i < len; i += 3u) {
        uint32_t a = data[i];
        uint32_t b = (i + 1u < len) ? data[i + 1u] : 0u;
        uint32_t c = (i + 2u < len) ? data[i + 2u] : 0u;
        uint32_t triple = (a << 16) | (b << 8) | c;
        char q[4];
        q[0] = b64[(triple >> 18) & 0x3Fu];
        q[1] = b64[(triple >> 12) & 0x3Fu];
        q[2] = (i + 1u < len) ? b64[(triple >> 6) & 0x3Fu] : '=';
        q[3] = (i + 2u < len) ? b64[triple & 0x3Fu] : '=';
        int rc = ser_write_bytes(s, q, 4u);
        if (rc != KIRA_PLIST_OK) return rc;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: ser_xml_write_node
 *   requires:   doc != NULL, s != NULL, emitted_nodes != NULL.
 *   ensures:    recursively serializes node idx as Apple XML plist element,
 *               enforcing depth <= KIRA_PLIST_MAX_DEPTH and *emitted_nodes <= KIRA_PLIST_MAX_OBJS.
 *   terminates: bounded by KIRA_PLIST_MAX_OBJS and KIRA_PLIST_MAX_DEPTH.
 *   effects:    mutates *s and *emitted_nodes.
 */
static int ser_xml_write_node(const kira_plist_doc_t *doc, uint32_t idx, uint32_t depth,
                              uint32_t *emitted_nodes, ser_buf_t *s) {
    if (doc == NULL || s == NULL || emitted_nodes == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (idx >= doc->node_count || *emitted_nodes >= KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    (*emitted_nodes)++;
    const kira_plist_node_t *n = &doc->nodes[idx];

    switch (n->type) {
        case KIRA_PLIST_TYPE_NULL:
            return ser_write_bytes(s, "<string></string>", 17u);
        case KIRA_PLIST_TYPE_BOOL:
            return n->u.bval ? ser_write_bytes(s, "<true/>", 7u)
                             : ser_write_bytes(s, "<false/>", 8u);
        case KIRA_PLIST_TYPE_INT: {
            char tmp[64];
            int wn;
            if ((n->flags & KIRA_PLIST_INT_UNSIGNED) != 0u &&
                n->u.uval > (uint64_t)INT64_MAX) {
                wn = snprintf(tmp, sizeof(tmp), "<integer>%llu</integer>",
                              (unsigned long long)n->u.uval);
            } else {
                wn = snprintf(tmp, sizeof(tmp), "<integer>%lld</integer>",
                              (long long)n->u.ival);
            }
            if (wn < 0 || (size_t)wn >= sizeof(tmp)) return KIRA_PLIST_ERR_OVERFLOW;
            return ser_write_bytes(s, tmp, (size_t)wn);
        }
        case KIRA_PLIST_TYPE_REAL: {
            char tmp[96];
            int wn;
            if (isnan(n->u.rval)) {
                wn = snprintf(tmp, sizeof(tmp), "<real>nan</real>");
            } else if (isinf(n->u.rval)) {
                wn = snprintf(tmp, sizeof(tmp),
                              (n->u.rval < 0.0) ? "<real>-inf</real>" : "<real>inf</real>");
            } else {
                wn = snprintf(tmp, sizeof(tmp), "<real>%.17g</real>", n->u.rval);
            }
            if (wn < 0 || (size_t)wn >= sizeof(tmp)) return KIRA_PLIST_ERR_OVERFLOW;
            return ser_write_bytes(s, tmp, (size_t)wn);
        }
        case KIRA_PLIST_TYPE_DATE: {
            if (isnan(n->u.rval) || isinf(n->u.rval)) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            if (n->u.rval < -64000000000.0 || n->u.rval > 260000000000.0) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            /* Convert CF absolute time (2001-01-01) to Unix epoch seconds */
            int64_t cf_sec = (int64_t)n->u.rval;
            if ((double)cf_sec > n->u.rval) cf_sec--;
            int64_t days = (cf_sec >= 0) ? (cf_sec / 86400) : ((cf_sec - 86399) / 86400);
            int64_t rem = cf_sec - days * 86400;
            int64_t yr = 2001;
            unsigned mo = 1u, dy = 1u;
            civil_from_days(days + 11323, &yr, &mo, &dy);
            if (yr < 0 || yr > 9999) return KIRA_PLIST_ERR_OVERFLOW;
            unsigned hr = (unsigned)(rem / 3600);
            unsigned mn = (unsigned)((rem % 3600) / 60);
            unsigned sc = (unsigned)(rem % 60);
            char tmp[48];
            int wn = snprintf(tmp, sizeof(tmp), "<date>%04lld-%02u-%02uT%02u:%02u:%02uZ</date>",
                              (long long)yr, mo, dy, hr, mn, sc);
            if (wn < 0 || (size_t)wn >= sizeof(tmp)) return KIRA_PLIST_ERR_OVERFLOW;
            return ser_write_bytes(s, tmp, (size_t)wn);
        }
        case KIRA_PLIST_TYPE_DATA: {
            int rc = ser_write_bytes(s, "<data>", 6u);
            if (rc == KIRA_PLIST_OK && n->u.bytes.length > 0u) {
                rc = ser_xml_write_base64(s, doc->blob + n->u.bytes.offset, n->u.bytes.length);
            }
            if (rc == KIRA_PLIST_OK) rc = ser_write_bytes(s, "</data>", 7u);
            return rc;
        }
        case KIRA_PLIST_TYPE_STRING: {
            int rc = ser_write_bytes(s, "<string>", 8u);
            if (rc == KIRA_PLIST_OK && n->u.bytes.length > 0u) {
                rc = ser_xml_write_escaped(s, (const char *)(doc->blob + n->u.bytes.offset),
                                           n->u.bytes.length);
            }
            if (rc == KIRA_PLIST_OK) rc = ser_write_bytes(s, "</string>", 9u);
            return rc;
        }
        case KIRA_PLIST_TYPE_UID: {
            char tmp[96];
            int wn = snprintf(tmp, sizeof(tmp),
                              "<dict><key>CF$UID</key><integer>%llu</integer></dict>",
                              (unsigned long long)n->u.uval);
            if (wn < 0 || (size_t)wn >= sizeof(tmp)) return KIRA_PLIST_ERR_OVERFLOW;
            return ser_write_bytes(s, tmp, (size_t)wn);
        }
        case KIRA_PLIST_TYPE_ARRAY:
        case KIRA_PLIST_TYPE_SET: {
            int rc = ser_write_bytes(s, "<array>", 7u);
            for (uint32_t i = 0u; i < n->u.container.count && rc == KIRA_PLIST_OK; i++) {
                rc = ser_xml_write_node(doc, doc->refs[n->u.container.ref_start + i],
                                        depth + 1u, emitted_nodes, s);
            }
            if (rc == KIRA_PLIST_OK) rc = ser_write_bytes(s, "</array>", 8u);
            return rc;
        }
        case KIRA_PLIST_TYPE_DICT: {
            int rc = ser_write_bytes(s, "<dict>", 6u);
            for (uint32_t i = 0u; i < n->u.container.count && rc == KIRA_PLIST_OK; i++) {
                uint32_t k_idx = doc->refs[n->u.container.ref_start + i * 2u];
                uint32_t v_idx = doc->refs[n->u.container.ref_start + i * 2u + 1u];
                const kira_plist_node_t *kn = kira_plist_doc_get(doc, k_idx);
                if (kn == NULL || kn->type != KIRA_PLIST_TYPE_STRING) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                if (*emitted_nodes >= KIRA_PLIST_MAX_OBJS) return KIRA_PLIST_ERR_OVERFLOW;
                (*emitted_nodes)++;
                rc = ser_write_bytes(s, "<key>", 5u);
                if (rc == KIRA_PLIST_OK && kn->u.bytes.length > 0u) {
                    rc = ser_xml_write_escaped(s, (const char *)(doc->blob + kn->u.bytes.offset),
                                               kn->u.bytes.length);
                }
                if (rc == KIRA_PLIST_OK) rc = ser_write_bytes(s, "</key>", 6u);
                if (rc == KIRA_PLIST_OK) {
                    rc = ser_xml_write_node(doc, v_idx, depth + 1u, emitted_nodes, s);
                }
            }
            if (rc == KIRA_PLIST_OK) rc = ser_write_bytes(s, "</dict>", 7u);
            return rc;
        }
        default:
            return KIRA_PLIST_ERR_FORMAT;
    }
}

/*
 * Contract: kira_plist_serialize_xml
 *   requires:   doc != NULL, out != NULL, out_len != NULL, doc->node_count > 0,
 *               doc->root_idx < doc->node_count.
 *   ensures:    validates acyclic doc graph and serializes as UTF-8 Apple XML 1.0 plist
 *               into *out (using 2 MiB MADV_HUGEPAGE arenas for large outputs).
 *   terminates: O(V + E + total_bytes).
 *   effects:    allocates *out; writes *out_len; allocates/frees temp validation arena.
 */
int kira_plist_serialize_xml(const kira_plist_doc_t *doc, kira_huge_buf_t *out,
                             size_t *out_len) {
    if (doc == NULL || out == NULL || out_len == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    *out_len = 0u;

    int rc = doc_validate_dag(doc);
    if (rc != KIRA_PLIST_OK) return rc;

    static const char xml_hdr[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n";
    static const char xml_ftr[] = "\n</plist>\n";

    ser_buf_t s = { { NULL, 0u, false }, NULL, 0u, 0u };
    uint32_t emitted = 0u;

    rc = ser_write_bytes(&s, xml_hdr, sizeof(xml_hdr) - 1u);
    if (rc == KIRA_PLIST_OK) {
        rc = ser_xml_write_node(doc, doc->root_idx, 1u, &emitted, &s);
    }
    if (rc == KIRA_PLIST_OK) {
        rc = ser_write_bytes(&s, xml_ftr, sizeof(xml_ftr) - 1u);
    }
    if (rc != KIRA_PLIST_OK) {
        if (s.arena.ptr != NULL) kira_huge_free(&s.arena);
        return rc;
    }
    *out = s.arena;
    *out_len = s.len;
    return KIRA_PLIST_OK;
}

/* ---------------- Selftest Helpers ---------------- */

/*
 * Contract: selftest_put_be64
 *   requires:   p != NULL with >= 8 writable bytes.
 *   ensures:    writes v in big-endian byte order to p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void selftest_put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xFFu);
        v >>= 8;
    }
}

/*
 * Contract: selftest_put_be32
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    writes v in big-endian byte order to p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void selftest_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >>  8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

/*
 * Contract: kira_plist_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all XML, bplist00, >4 MiB hugepage arena, cycle, overflow,
 *               depth, and UTF-8/UTF-16BE NUL-byte hardening checks pass; < 0 otherwise.
 *   terminates: O(test_cases), bounded.
 *   effects:    allocates/frees temporary 2 MiB MADV_HUGEPAGE test arenas.
 */
int kira_plist_selftest(void) {
    static const char xml_sample[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.demo</string>"
        "<key>CFBundleExecutable</key><string>KiraDemo</string>"
        "<key>CFBundleShortVersionString</key><string>1.2.3</string>"
        "<key>LSMinimumSystemVersion</key><string>14.0</string>"
        "</dict></plist>";

    kira_plist_info_t info;
    if (kira_plist_parse_buf(NULL, 10u, &info) != KIRA_PLIST_ERR_INVAL ||
        kira_plist_parse_buf((const uint8_t *)xml_sample, sizeof(xml_sample) - 1u, NULL) != KIRA_PLIST_ERR_INVAL) {
        return -10;
    }
    if (kira_plist_parse_buf((const uint8_t *)xml_sample, sizeof(xml_sample) - 1u, &info) != KIRA_PLIST_OK) {
        return -1;
    }
    if (info.is_binary || info.entry_count != 4u ||
        strcmp(info.bundle_id, "org.kiraos.demo") != 0 ||
        strcmp(info.executable, "KiraDemo") != 0 ||
        strcmp(info.short_version, "1.2.3") != 0 ||
        strcmp(info.min_os_version, "14.0") != 0) {
        return -2;
    }

    /* Malformed XML tags, internal DTD subset, and trailing junk must fail closed */
    static const char xml_bad_tag[] =
        "<plist><dict <key>CFBundleIdentifier</key><string>x</string></dict></plist>";
    static const char xml_bad_close[] =
        "<plist><dict></dict/></plist>";
    static const char xml_bad_dtd[] =
        "<!DOCTYPE plist [<!ENTITY xxe \"a\">]><plist><dict/></plist>";
    static const char xml_bad_trail[] =
        "<plist><dict/></plist><extra/>";
    if (kira_plist_parse_buf((const uint8_t *)xml_bad_tag, sizeof(xml_bad_tag) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_close, sizeof(xml_bad_close) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_dtd, sizeof(xml_bad_dtd) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_trail, sizeof(xml_bad_trail) - 1u, &info) != KIRA_PLIST_ERR_FORMAT) {
        return -6;
    }

    /* UTF-8 NUL-byte, overlong UTF-8, surrogate, and truncated UTF-8 checks in XML */
    static const uint8_t xml_raw_nul[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>a\x00" "b</string></dict></plist>";
    static const uint8_t xml_overlong_nul[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>a\xC0\x80" "b</string></dict></plist>";
    static const uint8_t xml_utf8_surrogate[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>\xED\xA0\x80</string></dict></plist>";
    static const uint8_t xml_utf8_trunc[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>\xE2\x82</string></dict></plist>";
    if (kira_plist_parse_buf(xml_raw_nul, sizeof(xml_raw_nul) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(xml_overlong_nul, sizeof(xml_overlong_nul) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(xml_utf8_surrogate, sizeof(xml_utf8_surrogate) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(xml_utf8_trunc, sizeof(xml_utf8_trunc) - 1u, &info) != KIRA_PLIST_ERR_FORMAT) {
        return -18;
    }

    /* Minimal valid bplist00: 1 dict with 1 key "CFBundleIdentifier" -> "org.kiraos.bin" */
    static const uint8_t bplist_sample[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,                                           /* obj 0 @ 8: dict(1) */
        0x5F, 0x10, 0x12,                                           /* obj 1 @ 11: ascii(18) */
        'C','F','B','u','n','d','l','e','I','d','e','n','t','i','f','i','e','r',
        0x5E, 'o','r','g','.','k','i','r','a','o','s','.','b','i','n', /* obj 2 @ 32: ascii(14) */
        0x08, 0x0B, 0x20,                                           /* offset table @ 47 */
        /* 32-byte trailer */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,47
    };
    if (kira_plist_parse_buf(bplist_sample, sizeof(bplist_sample), &info) != KIRA_PLIST_OK) {
        return -3;
    }
    if (!info.is_binary || info.entry_count != 1u ||
        strcmp(info.bundle_id, "org.kiraos.bin") != 0) {
        return -4;
    }

    /* Truncated bplist must fail */
    if (kira_plist_parse_buf(bplist_sample, 20u, &info) == KIRA_PLIST_OK) {
        return -5;
    }

    /* Binary plist with offset_table_offset == 8 (zero object body) must fail */
    static const uint8_t bplist_zero_body[] = {
        'b','p','l','i','s','t','0','0',
        0x08,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,8
    };
    if (kira_plist_parse_buf(bplist_zero_body, sizeof(bplist_zero_body), &info) != KIRA_PLIST_ERR_OVERFLOW) {
        return -7;
    }

    /* Cyclic 2-node object reference in bplist00 (dict -> array -> dict) must fail with DEPTH */
    static const uint8_t bplist_cycle2[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02, /* obj 0 @ 8: dict(1) key=1, val=2 */
        0x51, 'k',        /* obj 1 @ 11: "k" */
        0xA1, 0x00,       /* obj 2 @ 13: array(1) -> obj 0 */
        0x08, 0x0B, 0x0D, /* offset table @ 15 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,15
    };
    if (kira_plist_parse_buf(bplist_cycle2, sizeof(bplist_cycle2), &info) != KIRA_PLIST_ERR_DEPTH) {
        return -19;
    }

    /* Binary plist with negative 64-bit count (0x13 0x80...) must fail with OVERFLOW */
    static const uint8_t bplist_neg_cnt[] = {
        'b','p','l','i','s','t','0','0',
        0xDF, 0x13, 0x80,0,0,0,0,0,0,1,
        0x08,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,18
    };
    if (kira_plist_parse_buf(bplist_neg_cnt, sizeof(bplist_neg_cnt), &info) != KIRA_PLIST_ERR_OVERFLOW) {
        return -20;
    }

    /* Binary plist UTF-8 NUL/overlong in 0x50 and unpaired surrogate in 0x60 must fail */
    static const uint8_t bplist_overlong_nul[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,
        0x51, 'k',
        0x53, 'a', 0xC0, 0x80,
        0x08, 0x0B, 0x0D,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,17
    };
    static const uint8_t bplist_lone_surr[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,
        0x51, 'k',
        0x61, 0xD8, 0x3D,
        0x08, 0x0B, 0x0D,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,16
    };
    if (kira_plist_parse_buf(bplist_overlong_nul, sizeof(bplist_overlong_nul), &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(bplist_lone_surr, sizeof(bplist_lone_surr), &info) != KIRA_PLIST_ERR_FORMAT) {
        return -21;
    }

    /* Valid UTF-16BE surrogate pair in bplist00 (U+1F600) */
    static const uint8_t bplist_utf16_ok[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,
        0x5F, 0x10, 0x12,
        'C','F','B','u','n','d','l','e','I','d','e','n','t','i','f','i','e','r',
        0x62, 0xD8, 0x3D, 0xDE, 0x00,
        0x08, 0x0B, 0x20,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,37
    };
    if (kira_plist_parse_buf(bplist_utf16_ok, sizeof(bplist_utf16_ok), &info) != KIRA_PLIST_OK ||
        strcmp(info.bundle_id, "\xF0\x9F\x98\x80") != 0) {
        return -22;
    }

    /* XML entitlements round-trip */
    static const char xml_ent_ok[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>"
        "<key>com.apple.security.app-sandbox</key><true/>"
        "<key>com.apple.security.network.client</key><true/>"
        "<key>com.apple.security.network.server</key><false/>"
        "<key>com.apple.security.device.camera</key><true/>"
        "<key>com.apple.security.device.microphone</key><false/>"
        "<key>com.apple.security.files.user-selected.read-only</key><true/>"
        "<key>com.apple.developer.default-data-protection</key>"
        "<string>NSFileProtectionComplete</string>"
        "<key>com.apple.security.application-groups</key>"
        "<array><string>TEAM123.group.kira.a</string>"
        "<string>TEAM123.group.kira.b</string></array>"
        "<key>keychain-access-groups</key>"
        "<array><string>TEAM123.org.kiraos.demo</string></array>"
        "<key>get-task-allow</key><false/>"
        "</dict></plist>";

    kira_plist_entitlements_t ent;
    if (kira_plist_parse_entitlements(NULL, 10u, &ent) != KIRA_PLIST_ERR_INVAL ||
        kira_plist_parse_entitlements((const uint8_t *)xml_ent_ok, sizeof(xml_ent_ok) - 1u, NULL) != KIRA_PLIST_ERR_INVAL) {
        return -11;
    }
    if (kira_plist_parse_entitlements((const uint8_t *)xml_ent_ok, sizeof(xml_ent_ok) - 1u, &ent) != KIRA_PLIST_OK) {
        return -12;
    }
    if (ent.is_binary || ent.entry_count != 10u ||
        !ent.app_sandbox_present || !ent.app_sandbox ||
        !ent.net_client || ent.net_server ||
        !ent.device_camera || ent.device_microphone || !ent.files_user_ro ||
        strcmp(ent.default_data_protection, "NSFileProtectionComplete") != 0 ||
        ent.app_group_count != 2u ||
        strcmp(ent.app_groups[0], "TEAM123.group.kira.a") != 0 ||
        strcmp(ent.app_groups[1], "TEAM123.group.kira.b") != 0 ||
        ent.keychain_group_count != 1u ||
        strcmp(ent.keychain_groups[0], "TEAM123.org.kiraos.demo") != 0) {
        return -13;
    }

    /* Malformed XML entitlement types and overflow must fail closed */
    static const char xml_ent_bad_arr[] =
        "<plist><dict><key>com.apple.security.application-groups</key>"
        "<array><integer>1</integer></array></dict></plist>";
    static const char xml_ent_bad_bool[] =
        "<plist><dict><key>com.apple.security.app-sandbox</key>"
        "<string>true</string></dict></plist>";
    static const char xml_ent_ovf_arr[] =
        "<plist><dict><key>com.apple.security.application-groups</key><array>"
        "<string>g1</string><string>g2</string><string>g3</string><string>g4</string>"
        "<string>g5</string><string>g6</string><string>g7</string><string>g8</string>"
        "<string>g9</string></array></dict></plist>";
    if (kira_plist_parse_entitlements((const uint8_t *)xml_ent_bad_arr, sizeof(xml_ent_bad_arr) - 1u, &ent) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_entitlements((const uint8_t *)xml_ent_bad_bool, sizeof(xml_ent_bad_bool) - 1u, &ent) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_entitlements((const uint8_t *)xml_ent_ovf_arr, sizeof(xml_ent_ovf_arr) - 1u, &ent) != KIRA_PLIST_ERR_OVERFLOW) {
        return -14;
    }

    /* Binary plist (bplist00) entitlements round-trip */
    static const uint8_t bplist_ent_ok[] = {
        0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, 0xD9, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0B, 0x0E, 0x0B, 0x0E, 0x0B, 0x0F, 0x5F, 0x10, 0x2B, 0x63, 0x6F,
        0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x64, 0x65, 0x76, 0x65, 0x6C, 0x6F, 0x70, 0x65,
        0x72, 0x2E, 0x64, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x2D, 0x64, 0x61, 0x74, 0x61, 0x2D, 0x70,
        0x72, 0x6F, 0x74, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x5F, 0x10, 0x1E, 0x63, 0x6F, 0x6D, 0x2E,
        0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x61,
        0x70, 0x70, 0x2D, 0x73, 0x61, 0x6E, 0x64, 0x62, 0x6F, 0x78, 0x5F, 0x10, 0x25, 0x63, 0x6F, 0x6D,
        0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E,
        0x61, 0x70, 0x70, 0x6C, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2D, 0x67, 0x72, 0x6F, 0x75,
        0x70, 0x73, 0x5F, 0x10, 0x20, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73,
        0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x64, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2E, 0x63,
        0x61, 0x6D, 0x65, 0x72, 0x61, 0x5F, 0x10, 0x24, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C,
        0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x64, 0x65, 0x76, 0x69, 0x63,
        0x65, 0x2E, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x70, 0x68, 0x6F, 0x6E, 0x65, 0x5F, 0x10, 0x30, 0x63,
        0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74,
        0x79, 0x2E, 0x66, 0x69, 0x6C, 0x65, 0x73, 0x2E, 0x75, 0x73, 0x65, 0x72, 0x2D, 0x73, 0x65, 0x6C,
        0x65, 0x63, 0x74, 0x65, 0x64, 0x2E, 0x72, 0x65, 0x61, 0x64, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x5F,
        0x10, 0x21, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75,
        0x72, 0x69, 0x74, 0x79, 0x2E, 0x6E, 0x65, 0x74, 0x77, 0x6F, 0x72, 0x6B, 0x2E, 0x63, 0x6C, 0x69,
        0x65, 0x6E, 0x74, 0x5F, 0x10, 0x21, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E,
        0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x6E, 0x65, 0x74, 0x77, 0x6F, 0x72, 0x6B,
        0x2E, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x5F, 0x10, 0x16, 0x6B, 0x65, 0x79, 0x63, 0x68, 0x61,
        0x69, 0x6E, 0x2D, 0x61, 0x63, 0x63, 0x65, 0x73, 0x73, 0x2D, 0x67, 0x72, 0x6F, 0x75, 0x70, 0x73,
        0x5F, 0x10, 0x34, 0x4E, 0x53, 0x46, 0x69, 0x6C, 0x65, 0x50, 0x72, 0x6F, 0x74, 0x65, 0x63, 0x74,
        0x69, 0x6F, 0x6E, 0x43, 0x6F, 0x6D, 0x70, 0x6C, 0x65, 0x74, 0x65, 0x55, 0x6E, 0x74, 0x69, 0x6C,
        0x46, 0x69, 0x72, 0x73, 0x74, 0x55, 0x73, 0x65, 0x72, 0x41, 0x75, 0x74, 0x68, 0x65, 0x6E, 0x74,
        0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x09, 0xA1, 0x0D, 0x5F, 0x10, 0x11, 0x54, 0x45, 0x41,
        0x4D, 0x31, 0x32, 0x33, 0x2E, 0x67, 0x72, 0x6F, 0x75, 0x70, 0x2E, 0x62, 0x69, 0x6E, 0x08, 0xA1,
        0x10, 0x5E, 0x54, 0x45, 0x41, 0x4D, 0x31, 0x32, 0x33, 0x2E, 0x6B, 0x63, 0x2E, 0x62, 0x69, 0x6E,
        0x00, 0x08, 0x00, 0x1B, 0x00, 0x49, 0x00, 0x6A, 0x00, 0x92, 0x00, 0xB5, 0x00, 0xDC, 0x01, 0x0F,
        0x01, 0x33, 0x01, 0x57, 0x01, 0x70, 0x01, 0xA7, 0x01, 0xA8, 0x01, 0xAA, 0x01, 0xBE, 0x01, 0xBF,
        0x01, 0xC1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0xD0
    };
    if (kira_plist_parse_entitlements(bplist_ent_ok, sizeof(bplist_ent_ok), &ent) != KIRA_PLIST_OK) {
        return -15;
    }
    if (!ent.is_binary || ent.entry_count != 9u ||
        !ent.app_sandbox_present || !ent.app_sandbox ||
        ent.net_client || !ent.net_server ||
        !ent.device_camera || ent.device_microphone || !ent.files_user_ro ||
        strcmp(ent.default_data_protection, "NSFileProtectionCompleteUntilFirstUserAuthentication") != 0 ||
        ent.app_group_count != 1u ||
        strcmp(ent.app_groups[0], "TEAM123.group.bin") != 0 ||
        ent.keychain_group_count != 1u ||
        strcmp(ent.keychain_groups[0], "TEAM123.kc.bin") != 0) {
        return -16;
    }

    /* Binary plist array with non-string element must fail closed */
    static const uint8_t bplist_ent_bad[] = {
        0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, 0xD1, 0x01, 0x02, 0x5F, 0x10, 0x25, 0x63, 0x6F,
        0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79,
        0x2E, 0x61, 0x70, 0x70, 0x6C, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2D, 0x67, 0x72, 0x6F,
        0x75, 0x70, 0x73, 0xA1, 0x03, 0x09, 0x08, 0x0B, 0x33, 0x35, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36
    };
    if (kira_plist_parse_entitlements(bplist_ent_bad, sizeof(bplist_ent_bad), &ent) != KIRA_PLIST_ERR_FORMAT) {
        return -17;
    }

    /* Large (> 4 MiB) XML Info.plist + XML Entitlements in 2 MiB MADV_HUGEPAGE arena */
    kira_huge_buf_t huge_test = { NULL, 0u, false };
    size_t big_cap = (size_t)5u * 1024u * 1024u;
    if (!kira_huge_alloc(big_cap, false, &huge_test) || huge_test.ptr == NULL) {
        return -23;
    }
    char *big_xml = (char *)huge_test.ptr;
    static const char big_hdr[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>org.kiraos.huge</string>"
        "<key>Pad</key><string>";
    static const char big_ftr[] = "</string></dict></plist>";
    size_t hdr_len = sizeof(big_hdr) - 1u;
    size_t ftr_len = sizeof(big_ftr) - 1u;
    size_t pad_len = (size_t)4600u * 1024u; /* > 4 MiB total */
    memcpy(big_xml, big_hdr, hdr_len);
    memset(big_xml + hdr_len, 'A', pad_len);
    memcpy(big_xml + hdr_len + pad_len, big_ftr, ftr_len);
    if (kira_plist_parse_buf((const uint8_t *)big_xml, hdr_len + pad_len + ftr_len, &info) != KIRA_PLIST_OK ||
        info.is_binary || info.entry_count != 2u ||
        strcmp(info.bundle_id, "org.kiraos.huge") != 0) {
        kira_huge_free(&huge_test);
        return -24;
    }

    static const char ent_hdr[] =
        "<plist><dict><key>com.apple.security.app-sandbox</key><true/>"
        "<key>com.apple.security.application-groups</key><array><string>TEAM.huge</string></array>"
        "<key>Pad</key><string>";
    size_t ehdr_len = sizeof(ent_hdr) - 1u;
    memcpy(big_xml, ent_hdr, ehdr_len);
    memset(big_xml + ehdr_len, 'B', pad_len);
    memcpy(big_xml + ehdr_len + pad_len, big_ftr, ftr_len);
    if (kira_plist_parse_entitlements((const uint8_t *)big_xml, ehdr_len + pad_len + ftr_len, &ent) != KIRA_PLIST_OK ||
        ent.is_binary || !ent.app_sandbox || ent.app_group_count != 1u ||
        strcmp(ent.app_groups[0], "TEAM.huge") != 0) {
        kira_huge_free(&huge_test);
        return -25;
    }

    /* Large (> 4 MiB, 5000-object) bplist00 test exercising 2 MiB MADV_HUGEPAGE DAG arena */
    uint8_t *big_bp = (uint8_t *)huge_test.ptr;
    uint32_t n_pairs = 2500u; /* 1 dict + 2500 keys + 2500 vals = 5001 objects (> 4096) */
    uint32_t n_objs = 1u + 2u * n_pairs;
    size_t pos = 0u;
    memcpy(big_bp, "bplist00", 8u);
    pos += 8u;

    /* obj 0: dict(2500) -> 0xDF 0x11 <be16 count> followed by 2500*2 2-byte obj refs */
    uint32_t off0 = (uint32_t)pos;
    big_bp[pos++] = 0xDFu;
    big_bp[pos++] = 0x11u;
    big_bp[pos++] = (uint8_t)((n_pairs >> 8) & 0xFFu);
    big_bp[pos++] = (uint8_t)(n_pairs & 0xFFu);
    for (uint32_t i = 0u; i < n_pairs; i++) {
        uint16_t kref = (uint16_t)(1u + i);
        big_bp[pos++] = (uint8_t)(kref >> 8);
        big_bp[pos++] = (uint8_t)(kref & 0xFFu);
    }
    for (uint32_t i = 0u; i < n_pairs; i++) {
        uint16_t vref = (uint16_t)(1u + n_pairs + i);
        big_bp[pos++] = (uint8_t)(vref >> 8);
        big_bp[pos++] = (uint8_t)(vref & 0xFFu);
    }

    /* obj 1: "CFBundleIdentifier" */
    uint32_t off_k0 = (uint32_t)pos;
    big_bp[pos++] = 0x5Fu;
    big_bp[pos++] = 0x10u;
    big_bp[pos++] = 18u;
    memcpy(big_bp + pos, "CFBundleIdentifier", 18u);
    pos += 18u;

    /* obj 2..2500: distinct "k" entries (pairwise distinct offsets required by verifier) */
    uint32_t off_k_rest_base = (uint32_t)pos;
    for (uint32_t i = 1u; i < n_pairs; i++) {
        big_bp[pos++] = 0x51u;
        big_bp[pos++] = 'k';
    }

    /* obj 2501: "org.kiraos.bigbin" */
    uint32_t off_v0 = (uint32_t)pos;
    big_bp[pos++] = 0x5Fu;
    big_bp[pos++] = 0x10u;
    big_bp[pos++] = 17u;
    memcpy(big_bp + pos, "org.kiraos.bigbin", 17u);
    pos += 17u;

    /* obj 2502..5000: large 4.5 MiB string on obj 2502, distinct "v" entries on rest */
    uint32_t off_v_big = (uint32_t)pos;
    uint32_t big_str_len = 4500000u;
    big_bp[pos++] = 0x5Fu;
    big_bp[pos++] = 0x12u;
    selftest_put_be32(big_bp + pos, big_str_len);
    pos += 4u;
    memset(big_bp + pos, 'Z', big_str_len);
    pos += big_str_len;

    uint32_t off_v_rest_base = (uint32_t)pos;
    for (uint32_t i = 2u; i < n_pairs; i++) {
        big_bp[pos++] = 0x51u;
        big_bp[pos++] = 'v';
    }

    /* 4-byte offset table */
    uint64_t off_tbl = (uint64_t)pos;
    selftest_put_be32(big_bp + pos, off0); pos += 4u;
    selftest_put_be32(big_bp + pos, off_k0); pos += 4u;
    for (uint32_t i = 1u; i < n_pairs; i++) {
        selftest_put_be32(big_bp + pos, off_k_rest_base + (i - 1u) * 2u); pos += 4u;
    }
    selftest_put_be32(big_bp + pos, off_v0); pos += 4u;
    selftest_put_be32(big_bp + pos, off_v_big); pos += 4u;
    for (uint32_t i = 2u; i < n_pairs; i++) {
        selftest_put_be32(big_bp + pos, off_v_rest_base + (i - 2u) * 2u); pos += 4u;
    }

    memset(big_bp + pos, 0, 32u);
    big_bp[pos + 6] = 4u;
    big_bp[pos + 7] = 2u;
    selftest_put_be64(big_bp + pos + 8, (uint64_t)n_objs);
    selftest_put_be64(big_bp + pos + 16, 0u);
    selftest_put_be64(big_bp + pos + 24, off_tbl);
    pos += 32u;

    if (kira_plist_parse_buf(big_bp, pos, &info) != KIRA_PLIST_OK ||
        !info.is_binary || info.entry_count != n_pairs ||
        strcmp(info.bundle_id, "org.kiraos.bigbin") != 0) {
        kira_huge_free(&huge_test);
        return -26;
    }
    kira_huge_free(&huge_test);

    /* Reject malformed XML scalar values & non-empty boolean elements */
    static const char xml_bad_int[] =
        "<plist><dict><key>k</key><integer>12abc</integer></dict></plist>";
    static const char xml_bad_real[] =
        "<plist><dict><key>k</key><real>1.2.3</real></dict></plist>";
    static const char xml_bad_date[] =
        "<plist><dict><key>k</key><date>2026-13-01T00:00:00Z</date></dict></plist>";
    static const char xml_bad_b64[] =
        "<plist><dict><key>k</key><data>A===</data></dict></plist>";
    static const char xml_bad_bool[] =
        "<plist><dict><key>k</key><true>junk</true></dict></plist>";
    if (kira_plist_parse_buf((const uint8_t *)xml_bad_int, sizeof(xml_bad_int) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_real, sizeof(xml_bad_real) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_date, sizeof(xml_bad_date) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_b64, sizeof(xml_bad_b64) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_bool, sizeof(xml_bad_bool) - 1u, &info) != KIRA_PLIST_ERR_FORMAT) {
        return -27;
    }

    /* Typed DOM build + bplist00 & XML round-trip (all types: bool, int, uint, real, date, data, utf8, uid, array, dict) */
    kira_plist_doc_t doc;
    kira_plist_doc_init(&doc);
    uint32_t k_arr[9], v_arr[9];
    uint32_t arr_elem[2];
    static const uint8_t raw_bytes[5] = { 0xDEu, 0xADu, 0xBEu, 0xEFu, 0x00u };
    if (kira_plist_doc_add_string(&doc, "b", 1u, &k_arr[0]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_bool(&doc, true, &v_arr[0]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "i", 1u, &k_arr[1]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_int(&doc, -424242, &v_arr[1]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "u", 1u, &k_arr[2]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_uint(&doc, UINT64_C(0xFFFFFFFFFFFFFFF1), &v_arr[2]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "r", 1u, &k_arr[3]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_real(&doc, 3.25, &v_arr[3]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "dt", 2u, &k_arr[4]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_date(&doc, 800000000.0, &v_arr[4]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "d", 1u, &k_arr[5]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_data(&doc, raw_bytes, sizeof(raw_bytes), &v_arr[5]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "s", 1u, &k_arr[6]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "a<b&\xF0\x9F\x98\x80", 8u, &v_arr[6]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "uid", 3u, &k_arr[7]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_uid(&doc, 0x123456u, &v_arr[7]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_string(&doc, "arr", 3u, &k_arr[8]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_int(&doc, 7, &arr_elem[0]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_bool(&doc, false, &arr_elem[1]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_array(&doc, arr_elem, 2u, &v_arr[8]) != KIRA_PLIST_OK ||
        kira_plist_doc_add_dict(&doc, k_arr, v_arr, 9u, &doc.root_idx) != KIRA_PLIST_OK) {
        kira_plist_doc_free(&doc);
        return -28;
    }

    kira_huge_buf_t bp_out = { NULL, 0u, false };
    size_t bp_len = 0u;
    if (kira_plist_serialize_bplist(&doc, &bp_out, &bp_len) != KIRA_PLIST_OK || bp_len < 40u) {
        kira_plist_doc_free(&doc);
        return -29;
    }

    kira_plist_doc_t doc2;
    if (kira_plist_doc_parse((const uint8_t *)bp_out.ptr, bp_len, &doc2) != KIRA_PLIST_OK) {
        kira_huge_free(&bp_out);
        kira_plist_doc_free(&doc);
        return -30;
    }
    kira_huge_free(&bp_out);

    uint32_t fv = 0u;
    size_t flen = 0u;
    if (kira_plist_doc_dict_find(&doc2, doc2.root_idx, "i", &fv) != KIRA_PLIST_OK ||
        kira_plist_doc_get(&doc2, fv)->u.ival != -424242 ||
        kira_plist_doc_dict_find(&doc2, doc2.root_idx, "u", &fv) != KIRA_PLIST_OK ||
        kira_plist_doc_get(&doc2, fv)->u.uval != UINT64_C(0xFFFFFFFFFFFFFFF1) ||
        kira_plist_doc_dict_find(&doc2, doc2.root_idx, "r", &fv) != KIRA_PLIST_OK ||
        kira_plist_doc_get(&doc2, fv)->u.rval != 3.25 ||
        kira_plist_doc_dict_find(&doc2, doc2.root_idx, "dt", &fv) != KIRA_PLIST_OK ||
        kira_plist_doc_get(&doc2, fv)->u.rval != 800000000.0 ||
        kira_plist_doc_dict_find(&doc2, doc2.root_idx, "uid", &fv) != KIRA_PLIST_OK ||
        kira_plist_doc_get(&doc2, fv)->u.uval != 0x123456u ||
        kira_plist_doc_dict_find(&doc2, doc2.root_idx, "d", &fv) != KIRA_PLIST_OK ||
        memcmp(kira_plist_doc_get_data(&doc2, fv, &flen), raw_bytes, 5u) != 0 || flen != 5u ||
        kira_plist_doc_dict_find(&doc2, doc2.root_idx, "s", &fv) != KIRA_PLIST_OK ||
        strcmp(kira_plist_doc_get_string(&doc2, fv, &flen), "a<b&\xF0\x9F\x98\x80") != 0) {
        kira_plist_doc_free(&doc2);
        kira_plist_doc_free(&doc);
        return -31;
    }

    /* XML serialize -> parse round-trip */
    kira_huge_buf_t xml_out = { NULL, 0u, false };
    size_t xml_len = 0u;
    if (kira_plist_serialize_xml(&doc2, &xml_out, &xml_len) != KIRA_PLIST_OK || xml_len == 0u) {
        kira_plist_doc_free(&doc2);
        kira_plist_doc_free(&doc);
        return -32;
    }
    kira_plist_doc_t doc3;
    if (kira_plist_doc_parse((const uint8_t *)xml_out.ptr, xml_len, &doc3) != KIRA_PLIST_OK) {
        kira_huge_free(&xml_out);
        kira_plist_doc_free(&doc2);
        kira_plist_doc_free(&doc);
        return -33;
    }
    kira_huge_free(&xml_out);
    if (kira_plist_doc_dict_find(&doc3, doc3.root_idx, "s", &fv) != KIRA_PLIST_OK ||
        strcmp(kira_plist_doc_get_string(&doc3, fv, &flen), "a<b&\xF0\x9F\x98\x80") != 0 ||
        kira_plist_doc_dict_find(&doc3, doc3.root_idx, "dt", &fv) != KIRA_PLIST_OK ||
        kira_plist_doc_get(&doc3, fv)->u.rval != 800000000.0) {
        kira_plist_doc_free(&doc3);
        kira_plist_doc_free(&doc2);
        kira_plist_doc_free(&doc);
        return -34;
    }
    kira_plist_doc_free(&doc3);
    kira_plist_doc_free(&doc2);

    /* Cycle detection on programmatic DOM before serialization */
    doc.refs[doc.nodes[doc.root_idx].u.container.ref_start + 1u] = doc.root_idx;
    if (kira_plist_serialize_bplist(&doc, &bp_out, &bp_len) != KIRA_PLIST_ERR_DEPTH ||
        kira_plist_serialize_xml(&doc, &xml_out, &xml_len) != KIRA_PLIST_ERR_DEPTH) {
        kira_plist_doc_free(&doc);
        return -35;
    }
    kira_plist_doc_free(&doc);

    /* Deterministic FNV-1a-64 digest helper checks (integer-only) */
    if (plist_fnv1a64_cstr("") != UINT64_C(0xCBF29CE484222325) ||
        plist_fnv1a64_cstr("foobar") != UINT64_C(0x85944171F73967E8) ||
        plist_fnv1a64_cstr("CFBundleIdentifier") == plist_fnv1a64_cstr("CFBundleExecutable") ||
        plist_fnv1a64_bytes(NULL, 0u) != UINT64_C(0xCBF29CE484222325)) {
        return -36;
    }

    /* Invalid bplist00 trailer integer widths (not in {1,2,4,8}) must fail closed */
    bplist_trailer_t tr_chk;
    uint8_t bad_tr[32];
    memset(bad_tr, 0, sizeof(bad_tr));
    bad_tr[6] = 3u;
    bad_tr[7] = 1u;
    selftest_put_be64(bad_tr + 8, 1u);
    selftest_put_be64(bad_tr + 16, 0u);
    selftest_put_be64(bad_tr + 24, 9u);
    if (bplist_validate_trailer(bad_tr, 48u, &tr_chk) != KIRA_PLIST_ERR_FORMAT) {
        return -37;
    }
    bad_tr[6] = 4u;
    bad_tr[7] = 0u;
    if (bplist_validate_trailer(bad_tr, 48u, &tr_chk) != KIRA_PLIST_ERR_FORMAT) {
        return -37;
    }
    bad_tr[7] = 5u;
    if (bplist_validate_trailer(bad_tr, 48u, &tr_chk) != KIRA_PLIST_ERR_FORMAT) {
        return -37;
    }

    /* >4 MiB bplist00 trailer offset must be accepted (no artificial 4 MiB cap) */
    uint8_t big_tr[32];
    size_t over_4mib_off = (size_t)5u * 1024u * 1024u + 64u;
    size_t over_4mib_len = over_4mib_off + 8u + 32u;
    memset(big_tr, 0, sizeof(big_tr));
    big_tr[6] = 4u;
    big_tr[7] = 2u;
    selftest_put_be64(big_tr + 8, 2u);
    selftest_put_be64(big_tr + 16, 0u);
    selftest_put_be64(big_tr + 24, (uint64_t)over_4mib_off);
    if (bplist_validate_trailer(big_tr, over_4mib_len, &tr_chk) != KIRA_PLIST_OK ||
        tr_chk.offset_table_offset != (uint64_t)over_4mib_off ||
        tr_chk.body_end != (uint64_t)(over_4mib_off + 8u)) {
        return -38;
    }

    /* Self-cyclic 1-node object reference (array -> self) must fail with DEPTH */
    static const uint8_t bplist_self_cycle[] = {
        'b','p','l','i','s','t','0','0',
        0xA1, 0x00,       /* obj 0 @ 8: array(1) -> obj 0 */
        0x08,             /* offset table @ 10 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,10
    };
    if (kira_plist_parse_buf(bplist_self_cycle, sizeof(bplist_self_cycle), &info) != KIRA_PLIST_ERR_DEPTH) {
        return -39;
    }

    /* Out-of-bounds object reference in bplist00 (array(1) -> ref 5, num_objects=1) must fail */
    static const uint8_t bplist_oob_ref[] = {
        'b','p','l','i','s','t','0','0',
        0xA1, 0x05,       /* obj 0 @ 8: array(1) -> OOB obj 5 */
        0x08,             /* offset table @ 10 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,10
    };
    if (kira_plist_parse_buf(bplist_oob_ref, sizeof(bplist_oob_ref), &info) != KIRA_PLIST_ERR_OVERFLOW) {
        return -40;
    }

    /* Out-of-bounds offset-table entry (>= offset_table_offset) must fail */
    static const uint8_t bplist_oob_off[] = {
        'b','p','l','i','s','t','0','0',
        0x09, 0x00,       /* obj 0 @ 8: true */
        0x20,             /* offset table @ 10: OOB offset 32 >= 10 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,10
    };
    if (kira_plist_parse_buf(bplist_oob_off, sizeof(bplist_oob_off), &info) != KIRA_PLIST_ERR_OVERFLOW) {
        return -41;
    }

    /* Duplicate key references in a bplist00 dict must fail closed with FORMAT */
    static const uint8_t bplist_dup_dict_key[] = {
        'b','p','l','i','s','t','0','0',
        0xD2, 0x01, 0x01, 0x02, 0x02, /* obj 0 @ 8: dict(2) with duplicate key ref 1 */
        0x51, 'k',                    /* obj 1 @ 13: "k" */
        0x51, 'v',                    /* obj 2 @ 15: "v" */
        8, 13, 15,                    /* offset table @ 17 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,17
    };
    if (kira_plist_parse_buf(bplist_dup_dict_key, sizeof(bplist_dup_dict_key), &info) != KIRA_PLIST_ERR_FORMAT) {
        return -47;
    }

    /* Duplicate element references in a bplist00 set must fail closed with FORMAT */
    static const uint8_t bplist_dup_set_ref[] = {
        'b','p','l','i','s','t','0','0',
        0xC2, 0x01, 0x01, /* obj 0 @ 8: set(2) with duplicate ref 1 */
        0x51, 'x',        /* obj 1 @ 11: "x" */
        8, 11,            /* offset table @ 13 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,2,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,13
    };
    if (kira_plist_parse_buf(bplist_dup_set_ref, sizeof(bplist_dup_set_ref), &info) != KIRA_PLIST_ERR_FORMAT) {
        return -48;
    }

    /* Trailer with num_objects > 2^(8 * object_ref_size) must fail closed with OVERFLOW */
    uint8_t unaddr_tr[32];
    memset(unaddr_tr, 0, sizeof(unaddr_tr));
    unaddr_tr[6] = 2u;
    unaddr_tr[7] = 1u; /* max 256 addressable refs */
    selftest_put_be64(unaddr_tr + 8, 300u);
    selftest_put_be64(unaddr_tr + 16, 0u);
    selftest_put_be64(unaddr_tr + 24, 16u);
    if (bplist_validate_trailer(unaddr_tr, 16u + 600u + 32u, &tr_chk) != KIRA_PLIST_ERR_OVERFLOW) {
        return -49;
    }

    /* Valid minimal bplist00 dict with unique key/value refs must parse cleanly */
    static const uint8_t bplist_valid_min[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02, /* obj 0 @ 8: dict(1): "k" -> "v" */
        0x51, 'k',        /* obj 1 @ 11: "k" */
        0x51, 'v',        /* obj 2 @ 13: "v" */
        8, 11, 13,        /* offset table @ 15 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,15
    };
    if (kira_plist_parse_buf(bplist_valid_min, sizeof(bplist_valid_min), &info) != KIRA_PLIST_OK ||
        !info.is_binary || info.entry_count != 1u) {
        return -50;
    }


    /* Verify kira_huge_alloc_tier (2 MiB MADV_HUGEPAGE) staging arena helper and clean free */
    kira_huge_buf_t stage = { NULL, 0u, false };
    if (plist_stage_arena_alloc(KIRA_MTHP_64K_SIZE, true, &stage) != KIRA_PLIST_OK ||
        !kira_huge_truss_buf_valid(&stage, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&stage);
        return -42;
    }
    uint8_t *sbytes = (uint8_t *)stage.ptr;
    sbytes[0] = 0x5Au;
    sbytes[KIRA_HUGEPAGE_SIZE - 1u] = 0xA5u;
    if (sbytes[0] != 0x5Au || sbytes[KIRA_HUGEPAGE_SIZE - 1u] != 0xA5u) {
        kira_huge_free(&stage);
        return -42;
    }
    kira_huge_free(&stage);
    if (stage.ptr != NULL) {
        return -42;
    }

    /* 0-float INT8 complexity/anomaly guard checks */
    int8_t g_score = -1;
    bool g_anomaly = true;
    if (plist_complexity_guard_int8(10u, 9u, 3u, 512u, 1u, 1u, true, NULL, &g_anomaly) != KIRA_PLIST_ERR_INVAL ||
        plist_complexity_guard_int8(10u, 9u, 3u, 512u, 1u, 1u, true, &g_score, NULL) != KIRA_PLIST_ERR_INVAL) {
        return -43;
    }
    if (plist_complexity_guard_int8(16u, 15u, 4u, 512u, 1u, 1u, true, &g_score, &g_anomaly) != KIRA_PLIST_OK ||
        g_score < 0 || g_score >= KIRA_PLIST_ANOMALY_SCORE_THRESH || g_anomaly) {
        return -43;
    }
    if (plist_complexity_guard_int8(10u, 2000u, 33u, 32u, 8u, 8u, true, &g_score, &g_anomaly) != KIRA_PLIST_OK ||
        g_score < KIRA_PLIST_ANOMALY_SCORE_THRESH || !g_anomaly) {
        return -44;
    }
    /* Extreme boundary values must saturate cleanly without overflow */
    if (plist_complexity_guard_int8(UINT64_MAX, UINT64_MAX, UINT32_MAX, SIZE_MAX, 8u, 8u, true, &g_score, &g_anomaly) != KIRA_PLIST_OK ||
        g_score < 0 || !g_anomaly) {
        return -44;
    }

    /* Deterministic digest proof record checks (0-float canonical FNV-1a-64) */
    plist_proof_record_t pr1, pr2, pr3;
    static const uint8_t proof_sample[] = "bplist00-proof-sample";
    if (plist_build_proof_record(proof_sample, sizeof(proof_sample) - 1u,
                                 12u, 11u, 3u, 1u, 1u, true, false, NULL) != KIRA_PLIST_ERR_INVAL ||
        plist_build_proof_record(NULL, 4u, 1u, 0u, 1u, 1u, 1u, false, false, &pr1) != KIRA_PLIST_ERR_INVAL) {
        return -45;
    }
    if (plist_build_proof_record(proof_sample, sizeof(proof_sample) - 1u,
                                 12u, 11u, 3u, 1u, 1u, true, true, &pr1) != KIRA_PLIST_OK ||
        plist_build_proof_record(proof_sample, sizeof(proof_sample) - 1u,
                                 12u, 11u, 3u, 1u, 1u, true, true, &pr2) != KIRA_PLIST_OK) {
        return -45;
    }
    if (pr1.input_digest != pr2.input_digest ||
        pr1.proof_digest != pr2.proof_digest ||
        pr1.complexity_score != pr2.complexity_score ||
        (pr1.flags & (KIRA_PLIST_PROOF_FLAG_BINARY | KIRA_PLIST_PROOF_FLAG_HUGEPAGE)) !=
            (KIRA_PLIST_PROOF_FLAG_BINARY | KIRA_PLIST_PROOF_FLAG_HUGEPAGE) ||
        (pr1.flags & KIRA_PLIST_PROOF_FLAG_ANOMALY) != 0u) {
        return -45;
    }
    /* Metadata change must alter proof_digest while preserving input_digest */
    if (plist_build_proof_record(proof_sample, sizeof(proof_sample) - 1u,
                                 13u, 11u, 3u, 1u, 1u, true, true, &pr3) != KIRA_PLIST_OK ||
        pr3.input_digest != pr1.input_digest ||
        pr3.proof_digest == pr1.proof_digest) {
        return -46;
    }

    /* Staged offset-table verifier checks: valid distinct offsets pass,
       duplicate aliased offsets fail FORMAT, and OOB offsets fail OVERFLOW. */
    bool staged_arena = true;
    bplist_trailer_t st_tr;
    if (bplist_validate_trailer(bplist_valid_min + (sizeof(bplist_valid_min) - 32u),
                                sizeof(bplist_valid_min), &st_tr) != KIRA_PLIST_OK ||
        bplist_stage_and_verify_offset_table(bplist_valid_min, &st_tr,
                                             sizeof(bplist_valid_min),
                                             &staged_arena) != KIRA_PLIST_OK ||
        staged_arena) {
        return -51;
    }
    static const uint8_t bplist_aliased_off[] = {
        'b','p','l','i','s','t','0','0',
        0x51, 'k',        /* obj 0 @ 8: "k" */
        0x51, 'v',        /* obj 1 @ 10: "v" */
        8, 8,             /* offset table @ 12: duplicate aliased offset 8 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,2,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,12
    };
    if (bplist_validate_trailer(bplist_aliased_off + (sizeof(bplist_aliased_off) - 32u),
                                sizeof(bplist_aliased_off), &st_tr) != KIRA_PLIST_OK ||
        bplist_stage_and_verify_offset_table(bplist_aliased_off, &st_tr,
                                             sizeof(bplist_aliased_off),
                                             NULL) != KIRA_PLIST_ERR_FORMAT) {
        return -52;
    }
    if (bplist_validate_trailer(bplist_oob_off + (sizeof(bplist_oob_off) - 32u),
                                sizeof(bplist_oob_off), &st_tr) != KIRA_PLIST_OK ||
        bplist_stage_and_verify_offset_table(bplist_oob_off, &st_tr,
                                             sizeof(bplist_oob_off),
                                             NULL) != KIRA_PLIST_ERR_OVERFLOW) {
        return -53;
    }
    /* End-to-end bplist00 parse must reject aliased offset table via staged verifier */
    if (kira_plist_parse_buf(bplist_aliased_off, sizeof(bplist_aliased_off), &info) != KIRA_PLIST_ERR_FORMAT) {
        return -54;
    }

    /* Valid nested XML and bplist00 property lists must parse cleanly */
    static const char xml_nested_ok[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.nested</string>"
        "<key>items</key><array><dict><key>nested</key><string>ok</string></dict></array>"
        "</dict></plist>";
    if (kira_plist_parse_buf((const uint8_t *)xml_nested_ok,
                             sizeof(xml_nested_ok) - 1u, &info) != KIRA_PLIST_OK ||
        info.is_binary || info.entry_count != 2u ||
        strcmp(info.bundle_id, "org.kiraos.nested") != 0) {
        return -55;
    }
    static const uint8_t bplist_nested_ok[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02, /* obj 0 @  8: dict(1): "k" -> array */
        0x51, 'k',        /* obj 1 @ 11: "k" */
        0xA1, 0x03,       /* obj 2 @ 13: array(1) -> dict */
        0xD1, 0x04, 0x05, /* obj 3 @ 15: dict(1): "n" -> "v" */
        0x51, 'n',        /* obj 4 @ 18: "n" */
        0x51, 'v',        /* obj 5 @ 20: "v" */
        8, 11, 13, 15, 18, 20, /* offset table @ 22 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,6,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,22
    };
    if (kira_plist_parse_buf(bplist_nested_ok, sizeof(bplist_nested_ok), &info) != KIRA_PLIST_OK ||
        !info.is_binary || info.entry_count != 1u) {
        return -56;
    }

    /* XML nesting-depth bomb (> KIRA_PLIST_MAX_DEPTH) must fail closed with DEPTH */
    {
        char xml_depth_bomb[768];
        size_t dpos = 0u;
        static const char xhdr[] = "<plist><dict><key>a</key>";
        static const char xopen[] = "<array>";
        static const char xclose[] = "</array>";
        static const char xftr[] = "</dict></plist>";
        memcpy(xml_depth_bomb + dpos, xhdr, sizeof(xhdr) - 1u);
        dpos += sizeof(xhdr) - 1u;
        for (uint32_t d = 0u; d < KIRA_PLIST_MAX_DEPTH + 2u; d++) {
            memcpy(xml_depth_bomb + dpos, xopen, sizeof(xopen) - 1u);
            dpos += sizeof(xopen) - 1u;
        }
        for (uint32_t d = 0u; d < KIRA_PLIST_MAX_DEPTH + 2u; d++) {
            memcpy(xml_depth_bomb + dpos, xclose, sizeof(xclose) - 1u);
            dpos += sizeof(xclose) - 1u;
        }
        memcpy(xml_depth_bomb + dpos, xftr, sizeof(xftr) - 1u);
        dpos += sizeof(xftr) - 1u;
        if (kira_plist_parse_buf((const uint8_t *)xml_depth_bomb, dpos, &info) != KIRA_PLIST_ERR_DEPTH) {
            return -57;
        }
    }

    /* Acyclic bplist00 nesting-depth bomb (> KIRA_PLIST_MAX_DEPTH) must fail with DEPTH */
    {
        const uint32_t depth_objs = KIRA_PLIST_MAX_DEPTH + 3u;
        uint8_t bp_depth[8u + (KIRA_PLIST_MAX_DEPTH + 3u) * 3u + 32u];
        size_t depth_off_tbl = 8u + (size_t)(depth_objs - 1u) * 2u + 1u;
        size_t total = depth_off_tbl + (size_t)depth_objs + 32u;
        memcpy(bp_depth, "bplist00", 8u);
        for (uint32_t i = 0u; i < depth_objs - 1u; i++) {
            bp_depth[8u + i * 2u] = 0xA1u;
            bp_depth[8u + i * 2u + 1u] = (uint8_t)(i + 1u);
            bp_depth[depth_off_tbl + i] = (uint8_t)(8u + i * 2u);
        }
        bp_depth[8u + (depth_objs - 1u) * 2u] = 0x09u; /* leaf: true */
        bp_depth[depth_off_tbl + (depth_objs - 1u)] = (uint8_t)(8u + (depth_objs - 1u) * 2u);
        uint8_t *tr = bp_depth + depth_off_tbl + depth_objs;
        memset(tr, 0, 32u);
        tr[6] = 1u;
        tr[7] = 1u;
        selftest_put_be64(tr + 8, (uint64_t)depth_objs);
        selftest_put_be64(tr + 16, 0u);
        selftest_put_be64(tr + 24, (uint64_t)depth_off_tbl);
        if (kira_plist_parse_buf(bp_depth, total, &info) != KIRA_PLIST_ERR_DEPTH) {
            return -58;
        }
    }

    /* Offset-table truncation (num_objects * offset_int_size exceeds available table bytes) */
    static const uint8_t bplist_off_trunc[] = {
        'b','p','l','i','s','t','0','0',
        0x09, 0x09, 0x09, 0x09, /* 4 body bytes @ 8..11 */
        0x00, 0x08, 0x00, 0x09, /* only 4 offset-table bytes, need 4 * 2 = 8 */
        0,0,0,0,0,0, 2, 1,
        0,0,0,0,0,0,0,4,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,12
    };
    if (kira_plist_parse_buf(bplist_off_trunc, sizeof(bplist_off_trunc), &info) != KIRA_PLIST_ERR_OVERFLOW) {
        return -59;
    }

    /* Standalone XML <!ENTITY declaration bomb must fail closed with FORMAT */
    static const char xml_standalone_entity[] =
        "<!ENTITY lol \"lol\"><plist><dict/></plist>";
    if (kira_plist_parse_buf((const uint8_t *)xml_standalone_entity,
                             sizeof(xml_standalone_entity) - 1u, &info) != KIRA_PLIST_ERR_FORMAT) {
        return -60;
    }

    return 0;
}
