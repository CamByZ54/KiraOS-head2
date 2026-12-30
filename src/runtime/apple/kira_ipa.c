#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

/*
 * Contract: kira_ipa_module
 *   requires:   non-NULL IPA/ZIP/Mach-O buffer or validated path without traversal.
 *   ensures:    verifies Payload/<app>.app/Info.plist, CFBundleExecutable, zip-bomb
 *               limits, and Mach-O binary containment using 2 MiB MADV_HUGEPAGE arenas.
 *   terminates: bounded by ZIP entry count, load-command count, and plist length.
 *   effects:    writes caller outputs or allocates/frees hugepage arenas on demand.
 */
#include "kira_ipa.h"

#include <string.h>

#define KIRA_IPA_CS_MAX_BLOBS         64U
#define KIRA_IPA_BPLIST_TRAILER_SIZE  32U

/*
 * Contract: rd_le16
 *   requires:   p != NULL with at least 2 readable bytes.
 *   ensures:    returns unsigned 16-bit little-endian value at p.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: rd_le32
 *   requires:   p != NULL with at least 4 readable bytes.
 *   ensures:    returns unsigned 32-bit little-endian value at p.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: rd_be16
 *   requires:   p != NULL with at least 2 readable bytes.
 *   ensures:    returns unsigned 16-bit big-endian value at p.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint16_t rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/*
 * Contract: rd_be32
 *   requires:   p != NULL with at least 4 readable bytes.
 *   ensures:    returns unsigned 32-bit big-endian value at p.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

/*
 * Contract: rd_be64
 *   requires:   p != NULL with at least 8 readable bytes.
 *   ensures:    returns unsigned 64-bit big-endian value at p.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t rd_be64(const uint8_t *p) {
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

/*
 * Contract: rd_u32
 *   requires:   p != NULL with at least 4 readable bytes.
 *   ensures:    returns big-endian uint32 if be is true, else little-endian uint32.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t rd_u32(const uint8_t *p, bool be) {
    return be ? rd_be32(p) : rd_le32(p);
}

/*
 * Contract: u64_ranges_overlap
 *   requires:   none.
 *   ensures:    returns true iff non-empty intervals [a_off, a_off+a_len) and
 *               [b_off, b_off+b_len) overlap without 64-bit overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: copy_str
 *   requires:   none (handles NULL dst/src or zero dst_cap safely).
 *   ensures:    dst is NUL-terminated and truncated to at most dst_cap - 1 bytes.
 *   terminates: O(min(strlen(src), dst_cap))
 *   effects:    writes dst[0..dst_cap-1].
 */
static void copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (!dst || dst_cap == 0U) {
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

/*
 * Contract: alloc_huge_stage_arena
 *   requires:   out != NULL, needed > 0, needed <= KIRA_IPA_EXTRACT_MAX_BYTES.
 *   ensures:    on true, out->ptr != NULL and allocated size >= max(needed, 2 MiB)
 *               backed by kira_huge_alloc_tier_policy (KIRA_HUGE_TIER_2M, MADV_HUGEPAGE
 *               on POSIX, no 4 MiB cap) with verified munmap trims recorded in
 *               kira_huge_alloc_meta_t; writes allocated capacity to *out_cap if non-NULL;
 *               on false, out is cleared via kira_huge_free.
 *   terminates: O(1) syscall
 *   effects:    allocates virtual memory into *out and writes *out_cap.
 */
static bool alloc_huge_stage_arena(size_t needed, kira_huge_buf_t *out, size_t *out_cap) {
    size_t alloc_sz;
    kira_huge_alloc_meta_t meta;
    if (out_cap) {
        *out_cap = 0U;
    }
    if (out) {
        memset(out, 0, sizeof(*out));
    }
    memset(&meta, 0, sizeof(meta));
    if (!out || needed == 0U || needed > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return false;
    }
    alloc_sz = (needed < KIRA_HUGEPAGE_SIZE)
             ? KIRA_HUGEPAGE_SIZE
             : kira_huge_align_up(needed, KIRA_HUGEPAGE_SIZE);
    if (alloc_sz == 0U || alloc_sz > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return false;
    }
    if (!kira_huge_alloc_tier_policy(alloc_sz, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, out, &meta) ||
        !kira_huge_truss_buf_valid(out, alloc_sz) ||
        (out->mapped_len > 0U && !meta.trim_verified)) {
        kira_huge_free(out);
        return false;
    }
    if (out_cap) {
        *out_cap = (out->mapped_len > 0U) ? out->mapped_len : alloc_sz;
    }
    return true;
}

/*
 * Contract: is_zip_bomb_entry
 *   requires:   none.
 *   ensures:    returns true iff entry sizes exceed KIRA_IPA_EXTRACT_MAX_BYTES,
 *               comp_sz exceeds archive_len, Deflate has comp_sz == 0 with uncomp_sz > 0,
 *               or Deflate ratio exceeds KIRA_IPA_MAX_DEFLATE_RATIO above 1 MiB
 *               (no 4 MiB cap).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_zip_bomb_entry(uint16_t method, uint32_t comp_sz,
                              uint32_t uncomp_sz, size_t archive_len) {
    if (comp_sz > KIRA_IPA_EXTRACT_MAX_BYTES ||
        uncomp_sz > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return true;
    }
    if ((uint64_t)comp_sz > (uint64_t)archive_len) {
        return true;
    }
    if (method == 8U && uncomp_sz > 0U && comp_sz == 0U) {
        return true;
    }
    if (method == 8U && uncomp_sz > (1024U * 1024U)) {
        if ((uint64_t)uncomp_sz > (uint64_t)comp_sz * (uint64_t)KIRA_IPA_MAX_DEFLATE_RATIO) {
            return true;
        }
    }
    return false;
}

#define KIRA_IPA_FNV1A64_OFFSET 14695981039346656037ULL
#define KIRA_IPA_FNV1A64_PRIME  1099511628211ULL

/*
 * Contract: ipa_fnv1a64_bytes
 *   requires:   data != NULL if len > 0.
 *   ensures:    returns deterministic 64-bit FNV-1a digest of data[0..len).
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static uint64_t ipa_fnv1a64_bytes(const uint8_t *data, size_t len) {
    uint64_t h = KIRA_IPA_FNV1A64_OFFSET;
    size_t i;
    if (!data && len > 0U) {
        return h;
    }
    for (i = 0U; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= KIRA_IPA_FNV1A64_PRIME;
    }
    return h;
}

/*
 * Contract: ipa_fnv1a64_update_u64
 *   requires:   none.
 *   ensures:    folds 8 little-endian bytes of value into FNV-1a-64 state h.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t ipa_fnv1a64_update_u64(uint64_t h, uint64_t value) {
    size_t i;
    for (i = 0U; i < 8U; i++) {
        h ^= (value >> (i * 8U)) & 0xFFULL;
        h *= KIRA_IPA_FNV1A64_PRIME;
    }
    return h;
}

/*
 * Contract: ipa_normalized_path_len
 *   requires:   name != NULL if len > 0.
 *   ensures:    returns length of name with any single trailing '/' removed so
 *               directory and file forms share a canonical comparison key.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static size_t ipa_normalized_path_len(const uint8_t *name, size_t len) {
    if (!name || len == 0U) {
        return 0U;
    }
    if (len > 1U && name[len - 1U] == (uint8_t)'/') {
        return len - 1U;
    }
    return len;
}

/*
 * Contract: ipa_path_equal_normalized
 *   requires:   a != NULL if a_len > 0; b != NULL if b_len > 0.
 *   ensures:    returns true iff normalized a[0..a_len) and b[0..b_len) are byte-equal.
 *   terminates: O(min(a_len, b_len))
 *   effects:    none (pure)
 */
static bool ipa_path_equal_normalized(const uint8_t *a, size_t a_len,
                                      const uint8_t *b, size_t b_len) {
    size_t na = ipa_normalized_path_len(a, a_len);
    size_t nb = ipa_normalized_path_len(b, b_len);
    if (!a || !b || na != nb) {
        return false;
    }
    return (na == 0U) ? true : (memcmp(a, b, na) == 0);
}

/*
 * Contract: ipa_accum_uncomp_size
 *   requires:   out_total != NULL.
 *   ensures:    adds entry_uncomp to current_total without 64-bit wrap and rejects
 *               aggregate sizes exceeding KIRA_IPA_MAX_DEFLATE_RATIO * archive_len
 *               above 64 MiB (NO 4 MiB artificial cap); writes *out_total on true.
 *   terminates: O(1)
 *   effects:    writes *out_total on true.
 */
static bool ipa_accum_uncomp_size(uint64_t current_total, uint64_t entry_uncomp,
                                  size_t archive_len, uint64_t *out_total) {
    uint64_t next_total;
    if (!out_total) {
        return false;
    }
    if (entry_uncomp > UINT64_MAX - current_total) {
        return false;
    }
    next_total = current_total + entry_uncomp;
    if (next_total > 64ULL * 1024ULL * 1024ULL &&
        next_total > (uint64_t)archive_len * (uint64_t)KIRA_IPA_MAX_DEFLATE_RATIO) {
        return false;
    }
    *out_total = next_total;
    return true;
}

/*
 * Contract: ipa_staging_is_hugepage_aligned
 *   requires:   none (handles NULL buf safely).
 *   ensures:    returns true iff buf satisfies kira_huge_truss_buf_valid for min_bytes
 *               and, when mmap-backed at >= KIRA_HUGEPAGE_SIZE, ptr is 2 MiB-aligned
 *               and mapped_len >= min_bytes.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool ipa_staging_is_hugepage_aligned(const kira_huge_buf_t *buf, size_t min_bytes) {
    if (!kira_huge_truss_buf_valid(buf, min_bytes)) {
        return false;
    }
    if (buf->mapped_len > 0U && buf->mapped_len >= KIRA_HUGEPAGE_SIZE) {
        if (!kira_huge_truss_is_aligned(buf->ptr, KIRA_HUGEPAGE_SIZE)) {
            return false;
        }
        if ((buf->mapped_len & (KIRA_HUGEPAGE_SIZE - 1U)) != 0U) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: ipa_bundle_manifest_digest
 *   requires:   ipa_buf != NULL, cd_index != NULL, out_digest != NULL.
 *   ensures:    computes a deterministic FNV-1a-64 digest over all indexed archive
 *               entries' normalized paths, sizes, compression methods, and flags;
 *               returns KIRA_IPA_OK on success or KIRA_IPA_ERR_* on invalid input.
 *   terminates: O(total normalized path bytes across cd_index->count entries).
 *   effects:    writes *out_digest (zeroed on error).
 */
static int ipa_bundle_manifest_digest(const uint8_t *ipa_buf, size_t ipa_len,
                                      const kira_ipa_cd_index_t *cd_index,
                                      uint64_t *out_digest) {
    uint64_t h = KIRA_IPA_FNV1A64_OFFSET;
    uint32_t i;

    if (out_digest) {
        *out_digest = 0ULL;
    }
    if (!ipa_buf || !cd_index || !out_digest) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (cd_index->count > 0U && !cd_index->entries) {
        return KIRA_IPA_ERR_ARGS;
    }
    h = ipa_fnv1a64_update_u64(h, (uint64_t)cd_index->count);
    for (i = 0U; i < cd_index->count; i++) {
        const kira_ipa_cd_entry_t *ce = &cd_index->entries[i];
        size_t nlen;
        size_t j;
        if ((size_t)ce->name_offset > ipa_len ||
            (size_t)ce->name_len > ipa_len - (size_t)ce->name_offset) {
            return KIRA_IPA_ERR_TRUNCATED;
        }
        nlen = ipa_normalized_path_len(ipa_buf + ce->name_offset, (size_t)ce->name_len);
        h = ipa_fnv1a64_update_u64(h, (uint64_t)nlen);
        for (j = 0U; j < nlen; j++) {
            h ^= (uint64_t)ipa_buf[(size_t)ce->name_offset + j];
            h *= KIRA_IPA_FNV1A64_PRIME;
        }
        h = ipa_fnv1a64_update_u64(h, (uint64_t)ce->comp_size);
        h = ipa_fnv1a64_update_u64(h, (uint64_t)ce->uncomp_size);
        h = ipa_fnv1a64_update_u64(h, (uint64_t)ce->method);
        h = ipa_fnv1a64_update_u64(h, (uint64_t)ce->gp_flags);
        h = ipa_fnv1a64_update_u64(h, ce->is_dir ? 1ULL : 0ULL);
    }
    *out_digest = h;
    return KIRA_IPA_OK;
}

#define KIRA_IPA_RISK_THRESHOLD_DEFAULT 63U
#define KIRA_IPA_PROOF_LOG_CAP          16U

enum {
    KIRA_IPA_PROOF_EVT_SCAN    = 1U,
    KIRA_IPA_PROOF_EVT_PLIST   = 2U,
    KIRA_IPA_PROOF_EVT_EXEC    = 3U,
    KIRA_IPA_PROOF_EVT_CODESIG = 4U,
    KIRA_IPA_PROOF_EVT_RISK    = 5U,
    KIRA_IPA_PROOF_EVT_PLAN    = 6U
};

typedef struct {
    uint64_t prev_hash;
    uint64_t chain_hash;
    uint64_t detail_hash;
    uint64_t byte_count;
    uint32_t event_kind;
    int32_t  status;
} ipa_proof_entry_t;

typedef struct {
    ipa_proof_entry_t entries[KIRA_IPA_PROOF_LOG_CAP];
    uint64_t          head_hash;
    uint32_t          count;
    bool              overflow;
} ipa_proof_log_t;

/*
 * Contract: ipa_int8_risk_guard_allows
 *   requires:   none.
 *   ensures:    returns true iff 0-float INT8 risk_score is in [0, 127] and
 *               does not exceed max_allowed.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool ipa_int8_risk_guard_allows(uint8_t risk_score, uint8_t max_allowed) {
    return (risk_score <= 127U) && (risk_score <= max_allowed);
}

/*
 * Contract: ipa_proof_hash_step
 *   requires:   none.
 *   ensures:    computes deterministic FNV-1a-64 chain link over prev_hash and
 *               the entry metadata fields.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t ipa_proof_hash_step(uint64_t prev_hash,
                                    uint32_t event_kind,
                                    int32_t status,
                                    uint64_t byte_count,
                                    uint64_t detail_hash) {
    uint64_t h = KIRA_IPA_FNV1A64_OFFSET;
    h = ipa_fnv1a64_update_u64(h, prev_hash);
    h = ipa_fnv1a64_update_u64(h, (uint64_t)event_kind);
    h = ipa_fnv1a64_update_u64(h, (uint64_t)(uint32_t)status);
    h = ipa_fnv1a64_update_u64(h, byte_count);
    h = ipa_fnv1a64_update_u64(h, detail_hash);
    return h;
}

/*
 * Contract: ipa_proof_log_init
 *   requires:   log != NULL.
 *   ensures:    zeroes *log and seeds head_hash with FNV-1a-64(seed_digest).
 *   terminates: O(1)
 *   effects:    writes *log.
 */
static void ipa_proof_log_init(ipa_proof_log_t *log, uint64_t seed_digest) {
    if (!log) {
        return;
    }
    memset(log, 0, sizeof(*log));
    log->head_hash = ipa_fnv1a64_update_u64(KIRA_IPA_FNV1A64_OFFSET, seed_digest);
}

/*
 * Contract: ipa_proof_log_append
 *   requires:   log != NULL.
 *   ensures:    appends one hash-chained staging event iff log is not overflowed
 *               and count < KIRA_IPA_PROOF_LOG_CAP; updates head_hash.
 *               Sets overflow = true and returns false if full.
 *   terminates: O(1)
 *   effects:    writes log->entries[count], log->head_hash, log->count, or log->overflow.
 */
static bool ipa_proof_log_append(ipa_proof_log_t *log,
                                 uint32_t event_kind,
                                 int32_t status,
                                 uint64_t byte_count,
                                 uint64_t detail_hash) {
    ipa_proof_entry_t *e;
    uint64_t next_hash;
    if (!log) {
        return false;
    }
    if (log->overflow || log->count >= KIRA_IPA_PROOF_LOG_CAP) {
        log->overflow = true;
        return false;
    }
    e = &log->entries[log->count];
    e->prev_hash   = log->head_hash;
    e->event_kind  = event_kind;
    e->status      = status;
    e->byte_count  = byte_count;
    e->detail_hash = detail_hash;
    next_hash = ipa_proof_hash_step(e->prev_hash, event_kind, status,
                                    byte_count, detail_hash);
    e->chain_hash  = next_hash;
    log->head_hash = next_hash;
    log->count++;
    return true;
}

/*
 * Contract: ipa_proof_log_verify
 *   requires:   log != NULL.
 *   ensures:    returns true iff log has not overflowed, count <= KIRA_IPA_PROOF_LOG_CAP,
 *               every entry's prev_hash and chain_hash match the recomputed FNV-1a-64
 *               chain from seed_digest, and head_hash matches the final link.
 *   terminates: O(log->count) bounded by KIRA_IPA_PROOF_LOG_CAP.
 *   effects:    none (pure)
 */
static bool ipa_proof_log_verify(const ipa_proof_log_t *log, uint64_t seed_digest) {
    uint64_t expected;
    uint32_t i;
    if (!log || log->overflow || log->count > KIRA_IPA_PROOF_LOG_CAP) {
        return false;
    }
    expected = ipa_fnv1a64_update_u64(KIRA_IPA_FNV1A64_OFFSET, seed_digest);
    for (i = 0U; i < log->count; i++) {
        const ipa_proof_entry_t *e = &log->entries[i];
        uint64_t step;
        if (e->prev_hash != expected) {
            return false;
        }
        step = ipa_proof_hash_step(e->prev_hash, e->event_kind, e->status,
                                   e->byte_count, e->detail_hash);
        if (e->chain_hash != step) {
            return false;
        }
        expected = step;
    }
    return log->head_hash == expected;
}

/*
 * Contract: ipa_has_bundle_codesign_dir
 *   requires:   ipa_buf != NULL, cd_index != NULL, app_name != NULL.
 *   ensures:    scans cd_index for Payload/<app_name>.app/_CodeSignature/ entries;
 *               sets *out_has_coderesources = true if CodeResources file is present;
 *               returns true iff any _CodeSignature/ entry exists inside the bundle.
 *   terminates: O(cd_index->count)
 *   effects:    writes *out_has_coderesources if non-NULL.
 */
static bool ipa_has_bundle_codesign_dir(const uint8_t *ipa_buf, size_t ipa_len,
                                        const kira_ipa_cd_index_t *cd_index,
                                        const char *app_name,
                                        bool *out_has_coderesources) {
    char prefix[KIRA_IPA_PATH_MAX];
    char code_res[KIRA_IPA_PATH_MAX];
    size_t app_len;
    size_t prefix_len;
    size_t code_res_len;
    bool found_dir = false;
    uint32_t i;

    if (out_has_coderesources) {
        *out_has_coderesources = false;
    }
    if (!ipa_buf || !cd_index || !app_name) {
        return false;
    }
    if (cd_index->count > 0U && !cd_index->entries) {
        return false;
    }
    app_len = strlen(app_name);
    if (app_len == 0U || app_len >= KIRA_IPA_APP_NAME_MAX) {
        return false;
    }
    /* "Payload/" (8) + app + ".app/_CodeSignature/" (20) */
    prefix_len = 8U + app_len + 20U;
    code_res_len = prefix_len + 13U; /* "CodeResources" */
    if (code_res_len >= sizeof(code_res)) {
        return false;
    }
    memcpy(prefix, "Payload/", 8U);
    memcpy(prefix + 8U, app_name, app_len);
    memcpy(prefix + 8U + app_len, ".app/_CodeSignature/", 20U);
    prefix[prefix_len] = '\0';

    memcpy(code_res, prefix, prefix_len);
    memcpy(code_res + prefix_len, "CodeResources", 13U);
    code_res[code_res_len] = '\0';

    for (i = 0U; i < cd_index->count; i++) {
        const kira_ipa_cd_entry_t *ce = &cd_index->entries[i];
        const uint8_t *name;
        if ((size_t)ce->name_offset > ipa_len ||
            (size_t)ce->name_len > ipa_len - (size_t)ce->name_offset) {
            return false;
        }
        name = ipa_buf + (size_t)ce->name_offset;
        if ((size_t)ce->name_len >= prefix_len &&
            memcmp(name, prefix, prefix_len) == 0) {
            found_dir = true;
            if (!ce->is_dir &&
                (size_t)ce->name_len == code_res_len &&
                memcmp(name, code_res, code_res_len) == 0) {
                if (out_has_coderesources) {
                    *out_has_coderesources = true;
                }
                return true;
            }
        }
    }
    return found_dir;
}

/*
 * Contract: ipa_verify_bundle_codesign_presence
 *   requires:   ipa_buf != NULL, cd_index != NULL, bundle != NULL.
 *   ensures:    verifies Info.plist, Mach-O executable (non-encrypted), and
 *               CodeSignature presence (embedded LC_CODE_SIGNATURE or
 *               _CodeSignature/CodeResources entry); returns KIRA_IPA_OK or
 *               negative KIRA_IPA_ERR_*.
 *   terminates: O(cd_index->count)
 *   effects:    none (pure)
 */
static int ipa_verify_bundle_codesign_presence(const uint8_t *ipa_buf, size_t ipa_len,
                                               const kira_ipa_cd_index_t *cd_index,
                                               const kira_ipa_staged_bundle_t *bundle) {
    bool has_code_resources = false;
    if (!ipa_buf || !cd_index || !bundle) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (!bundle->ipa_info.has_info_plist || bundle->plist_len == 0U) {
        return KIRA_IPA_ERR_NO_INFO_PLIST;
    }
    if (!bundle->ipa_info.has_executable || bundle->exec_len == 0U) {
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }
    if (!bundle->macho_info.valid_macho) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }
    if (bundle->macho_info.fairplay_encrypted || bundle->macho_info.cryptid != 0U) {
        return KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED;
    }
    if (bundle->macho_info.has_code_signature) {
        return KIRA_IPA_OK;
    }
    if (ipa_has_bundle_codesign_dir(ipa_buf, ipa_len, cd_index,
                                    bundle->ipa_info.app_name,
                                    &has_code_resources) &&
        has_code_resources) {
        return KIRA_IPA_OK;
    }
    return KIRA_IPA_ERR_BAD_CODESIG;
}

/*
 * Contract: ipa_is_forbidden_zip_attr
 *   requires:   none.
 *   ensures:    returns true iff ZIP Central Directory version-made-by and external
 *               attributes encode a symlink, FIFO, char/block device, socket,
 *               unrecognized POSIX special file type on Unix/Darwin hosts, or
 *               a Windows/NTFS reparse point (0x0400).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool ipa_is_forbidden_zip_attr(uint16_t ver_made, uint32_t ext_attr) {
    uint8_t host_os = (uint8_t)(ver_made >> 8);
    uint16_t posix_type = (uint16_t)((ext_attr >> 16) & 0xF000U);

    if (posix_type == 0xA000U || posix_type == 0x1000U ||
        posix_type == 0x2000U || posix_type == 0x6000U ||
        posix_type == 0xC000U) {
        return true;
    }
    if ((host_os == 3U || host_os == 19U) &&
        posix_type != 0U && posix_type != 0x8000U && posix_type != 0x4000U) {
        return true;
    }
    if ((host_os == 0U || host_os == 10U || host_os == 11U || host_os == 14U) &&
        (ext_attr & 0x0400U) != 0U) {
        return true;
    }
    return false;
}

/*
 * Contract: ipa_verify_payload_exec_binding
 *   requires:   info != NULL, cf_bundle_exec != NULL.
 *   ensures:    returns KIRA_IPA_OK iff info records both Info.plist and executable,
 *               info->app_name and cf_bundle_exec are safe single path components,
 *               info->info_plist_path equals "Payload/<app>.app/Info.plist",
 *               info->exec_path equals "Payload/<app>.app/<cf_bundle_exec>",
 *               and both full paths pass kira_ipa_is_safe_entry; otherwise returns
 *               a negative KIRA_IPA_ERR_* code.
 *   terminates: O(KIRA_IPA_PATH_MAX)
 *   effects:    none (pure)
 */
static int ipa_verify_payload_exec_binding(const kira_ipa_info_t *info,
                                           const char *cf_bundle_exec) {
    char expected_plist[KIRA_IPA_PATH_MAX];
    char expected_exec[KIRA_IPA_PATH_MAX];
    size_t app_len;
    size_t exec_len;
    size_t plist_len;
    size_t full_exec_len;
    size_t i;

    if (!info || !cf_bundle_exec) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (!info->has_info_plist) {
        return KIRA_IPA_ERR_NO_INFO_PLIST;
    }
    if (!info->has_executable) {
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }
    app_len = strnlen(info->app_name, KIRA_IPA_APP_NAME_MAX);
    exec_len = strnlen(cf_bundle_exec, KIRA_IPA_APP_NAME_MAX);
    if (app_len == 0U || app_len >= KIRA_IPA_APP_NAME_MAX ||
        exec_len == 0U || exec_len >= KIRA_IPA_APP_NAME_MAX) {
        return KIRA_IPA_ERR_ZIP_SLIP;
    }
    if (strcmp(cf_bundle_exec, ".") == 0 || strcmp(cf_bundle_exec, "..") == 0) {
        return KIRA_IPA_ERR_ZIP_SLIP;
    }
    for (i = 0U; i < exec_len; i++) {
        uint8_t c = (uint8_t)cf_bundle_exec[i];
        if (c == '/' || c == '\\' || c == ':' || c < 0x20U || c == 0x7FU) {
            return KIRA_IPA_ERR_ZIP_SLIP;
        }
    }
    /* "Payload/" (8) + app + ".app/Info.plist" (15) */
    plist_len = 8U + app_len + 15U;
    /* "Payload/" (8) + app + ".app/" (5) + exec */
    full_exec_len = 8U + app_len + 5U + exec_len;
    if (plist_len >= sizeof(expected_plist) || full_exec_len >= sizeof(expected_exec)) {
        return KIRA_IPA_ERR_ZIP_SLIP;
    }

    memcpy(expected_plist, "Payload/", 8U);
    memcpy(expected_plist + 8U, info->app_name, app_len);
    memcpy(expected_plist + 8U + app_len, ".app/Info.plist", 15U);
    expected_plist[plist_len] = '\0';

    memcpy(expected_exec, "Payload/", 8U);
    memcpy(expected_exec + 8U, info->app_name, app_len);
    memcpy(expected_exec + 8U + app_len, ".app/", 5U);
    memcpy(expected_exec + 8U + app_len + 5U, cf_bundle_exec, exec_len);
    expected_exec[full_exec_len] = '\0';

    if (!kira_ipa_is_safe_entry((const uint8_t *)expected_plist, plist_len) ||
        !kira_ipa_is_safe_entry((const uint8_t *)expected_exec, full_exec_len)) {
        return KIRA_IPA_ERR_ZIP_SLIP;
    }
    if (strncmp(info->info_plist_path, expected_plist, sizeof(expected_plist)) != 0) {
        return KIRA_IPA_ERR_NO_INFO_PLIST;
    }
    if (strncmp(info->exec_path, expected_exec, sizeof(expected_exec)) != 0) {
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }
    return KIRA_IPA_OK;
}

/*
 * Contract: ipa_stage_verify_huge_window
 *   requires:   src != NULL, len > 0, len <= KIRA_IPA_EXTRACT_MAX_BYTES, out_digest != NULL.
 *   ensures:    stages src[0..len) into a 2 MiB-aligned MADV_HUGEPAGE arena obtained
 *               via kira_huge_alloc_tier (no 4 MiB cap), verifies arena alignment,
 *               writes deterministic FNV-1a-64 digest of staged bytes to *out_digest,
 *               and releases the arena before returning.
 *   terminates: O(len)
 *   effects:    allocates and frees a temporary hugepage arena; writes *out_digest.
 */
static int ipa_stage_verify_huge_window(const uint8_t *src, size_t len,
                                        uint64_t *out_digest) {
    kira_huge_buf_t arena;
    size_t cap = 0U;

    if (out_digest) {
        *out_digest = 0ULL;
    }
    if (!src || !out_digest || len == 0U) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (len > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_ZIP_BOMB;
    }
    if (!alloc_huge_stage_arena(len, &arena, &cap) ||
        cap < len ||
        !ipa_staging_is_hugepage_aligned(&arena, len)) {
        kira_huge_free(&arena);
        return KIRA_IPA_ERR_OOM;
    }
    memcpy(arena.ptr, src, len);
    *out_digest = ipa_fnv1a64_bytes((const uint8_t *)arena.ptr, len);
    kira_huge_free(&arena);
    return KIRA_IPA_OK;
}

typedef struct {
    uint32_t lfh_offset;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t name_offset;
    uint16_t name_len;
    uint16_t method;
    bool     is_dir;
    bool     is_info_plist;
    bool     is_executable;
} ipa_extract_plan_item_t;

typedef struct {
    kira_huge_buf_t          arena;
    ipa_extract_plan_item_t *items;
    uint32_t                 count;
    uint32_t                 capacity;
    uint64_t                 total_uncomp_bytes;
    uint64_t                 total_comp_bytes;
    uint64_t                 plan_digest;
    char                     app_name[KIRA_IPA_APP_NAME_MAX];
    bool                     has_info_plist;
    bool                     has_executable;
    bool                     has_valid_macho;
} ipa_extract_plan_t;

/*
 * Contract: ipa_extract_plan_free
 *   requires:   none (handles NULL safely).
 *   ensures:    releases plan->arena via kira_huge_free and zeroes *plan so
 *               no partial staging state survives.
 *   terminates: O(1)
 *   effects:    unmaps/frees plan->arena and zeroes *plan.
 */
static void ipa_extract_plan_free(ipa_extract_plan_t *plan) {
    if (!plan) {
        return;
    }
    kira_huge_free(&plan->arena);
    memset(plan, 0, sizeof(*plan));
}

/*
 * Contract: ipa_entry_strict_path_ok
 *   requires:   name != NULL if len > 0.
 *   ensures:    returns true iff name is non-empty, passes kira_ipa_is_safe_entry,
 *               contains no NUL bytes or backslashes, does not begin with '/',
 *               and has no ".." traversal path component.
 *   terminates: O(len) bounded by KIRA_IPA_PATH_MAX.
 *   effects:    none (pure)
 */
static bool ipa_entry_strict_path_ok(const uint8_t *name, size_t len) {
    size_t i;
    size_t seg_start = 0U;

    if (!name || len == 0U || len >= KIRA_IPA_PATH_MAX) {
        return false;
    }
    if (name[0] == (uint8_t)'/' || name[0] == (uint8_t)'\\') {
        return false;
    }
    for (i = 0U; i < len; i++) {
        uint8_t c = name[i];
        if (c == 0U || c == (uint8_t)'\\') {
            return false;
        }
        if (c == (uint8_t)'/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 2U &&
                name[seg_start] == (uint8_t)'.' &&
                name[seg_start + 1U] == (uint8_t)'.') {
                return false;
            }
            seg_start = i + 1U;
        }
    }
    if ((len - seg_start) == 2U &&
        name[seg_start] == (uint8_t)'.' &&
        name[seg_start + 1U] == (uint8_t)'.') {
        return false;
    }
    return kira_ipa_is_safe_entry(name, len) != 0;
}

/*
 * Contract: parse_payload_entry
 *   requires:   name != NULL, app_out != NULL, app_cap > 0, rest_out != NULL, rest_len_out != NULL.
 *   ensures:    returns true iff name matches "Payload/<App>.app/<rest>" with a safe
 *               non-empty <App> name, writing NUL-terminated <App> to app_out.
 *   terminates: O(len)
 *   effects:    writes app_out, *rest_out, and *rest_len_out on true.
 */
static bool parse_payload_entry(const uint8_t *name, size_t len,
                                char *app_out, size_t app_cap,
                                const char **rest_out, size_t *rest_len_out);

/*
 * Contract: ipa_build_extract_plan
 *   requires:   buf != NULL, out_plan != NULL.
 *   ensures:    parses EOCD and Central Directory, rejects ZIP64 sentinels/locator,
 *               allocates the extraction-plan arena backed by kira_huge_alloc_tier_policy
 *               (KIRA_HUGE_TIER_2M, no 4 MiB cap, bounded by KIRA_IPA_EXTRACT_MAX_BYTES)
 *               with verified munmap trims in kira_huge_alloc_meta_t, rejects path
 *               traversal (.., leading /, NUL, \), symlink/special external attributes,
 *               mismatched/out-of-bounds LFH headers, and checked compression-ratio /
 *               zip-bomb totals; verifies Payload/<App>.app/ containment, Info.plist,
 *               and Mach-O executable presence. On any error, frees the arena and zeroes
 *               *out_plan (zero partial staging).
 *   terminates: bounded by len_eocd_scan + KIRA_IPA_MAX_CD_ENTRIES.
 *   effects:    allocates out_plan->arena and writes *out_plan (zeroed on error).
 */
static int ipa_build_extract_plan(const uint8_t *buf, size_t len,
                                  ipa_extract_plan_t *out_plan) {
    size_t min_eocd_pos;
    size_t pos;
    bool found_eocd = false;
    uint16_t disk_num = 0U;
    uint16_t cd_disk = 0U;
    uint16_t disk_entries = 0U;
    uint16_t total_entries = 0U;
    uint32_t cd_size = 0U;
    uint32_t cd_offset = 0U;
    size_t cd_cursor;
    size_t cd_end;
    size_t needed;
    size_t alloc_sz;
    kira_huge_alloc_meta_t alloc_meta;
    uint64_t digest = KIRA_IPA_FNV1A64_OFFSET;
    uint16_t i;

    if (!out_plan) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out_plan, 0, sizeof(*out_plan));
    memset(&alloc_meta, 0, sizeof(alloc_meta));
    if (!buf) {
        return KIRA_IPA_ERR_ARGS;
    }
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
    if (disk_num != 0U || cd_disk != 0U || disk_entries != total_entries ||
        total_entries == 0xFFFFU || cd_size == 0xFFFFFFFFU || cd_offset == 0xFFFFFFFFU ||
        total_entries > KIRA_IPA_MAX_CD_ENTRIES ||
        (pos >= 20U && rd_le32(buf + pos - 20U) == 0x07064B50U)) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if ((size_t)cd_offset > pos || (size_t)cd_size > (pos - (size_t)cd_offset)) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    needed = (total_entries > 0U)
           ? ((size_t)total_entries * sizeof(ipa_extract_plan_item_t))
           : sizeof(ipa_extract_plan_item_t);
    if (needed == 0U || needed > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_OOM;
    }
    alloc_sz = (needed < KIRA_HUGEPAGE_SIZE)
             ? KIRA_HUGEPAGE_SIZE
             : kira_huge_align_up(needed, KIRA_HUGEPAGE_SIZE);
    if (alloc_sz == 0U || alloc_sz > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_OOM;
    }
    if (!kira_huge_alloc_tier_policy(alloc_sz, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT,
                                     &out_plan->arena, &alloc_meta) ||
        !ipa_staging_is_hugepage_aligned(&out_plan->arena, alloc_sz) ||
        (out_plan->arena.mapped_len > 0U && !alloc_meta.trim_verified)) {
        ipa_extract_plan_free(out_plan);
        return KIRA_IPA_ERR_OOM;
    }

    out_plan->items = (ipa_extract_plan_item_t *)out_plan->arena.ptr;
    out_plan->capacity = (uint32_t)(((out_plan->arena.mapped_len > 0U)
                                     ? out_plan->arena.mapped_len
                                     : alloc_sz) / sizeof(ipa_extract_plan_item_t));

    cd_cursor = (size_t)cd_offset;
    cd_end = (size_t)cd_offset + (size_t)cd_size;

    for (i = 0U; i < total_entries; i++) {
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
        uint16_t posix_type;
        bool is_dir_entry;
        const uint8_t *fname;
        char app_name[KIRA_IPA_APP_NAME_MAX];
        const char *rest = NULL;
        size_t rest_len = 0U;
        uint64_t next_uncomp = 0ULL;
        uint64_t next_comp = 0ULL;
        ipa_extract_plan_item_t *item;
        size_t next_cursor;

        if (cd_end - cd_cursor < 46U ||
            rd_le32(buf + cd_cursor) != KIRA_IPA_ZIP_SIG_CDFH) {
            ipa_extract_plan_free(out_plan);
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
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        next_cursor = cd_cursor + 46U + (size_t)fname_len + (size_t)extra_len + (size_t)cmt_len;
        fname = buf + cd_cursor + 46U;

        if (!ipa_entry_strict_path_ok(fname, (size_t)fname_len)) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_ZIP_SLIP;
        }
        if (ipa_is_forbidden_zip_attr(ver_made, ext_attr)) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_ZIP_SLIP;
        }

        posix_type = (uint16_t)((ext_attr >> 16) & 0xF000U);
        is_dir_entry = (fname[fname_len - 1U] == (uint8_t)'/') || (posix_type == 0x4000U);

        if (disk_start != 0U ||
            (gp_flags & (0x0001U | 0x0040U | 0x2000U)) != 0U ||
            (method != 0U && method != 8U) ||
            comp_sz == 0xFFFFFFFFU || uncomp_sz == 0xFFFFFFFFU || lfh_off == 0xFFFFFFFFU ||
            (size_t)lfh_off >= len || (size_t)comp_sz > (len - (size_t)lfh_off) ||
            (method == 0U && comp_sz != uncomp_sz) ||
            (is_dir_entry && (comp_sz != 0U || uncomp_sz != 0U))) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        if (cd_offset > 0U) {
            uint16_t lfh_fname_len;
            uint16_t lfh_extra_len;
            size_t lfh_data_off;
            size_t lfh_var_len;

            if ((size_t)lfh_off >= (size_t)cd_offset ||
                ((size_t)cd_offset - (size_t)lfh_off) < 30U ||
                rd_le32(buf + lfh_off) != KIRA_IPA_ZIP_SIG_LFH) {
                ipa_extract_plan_free(out_plan);
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            lfh_fname_len = rd_le16(buf + lfh_off + 26U);
            lfh_extra_len = rd_le16(buf + lfh_off + 28U);
            lfh_data_off  = (size_t)lfh_off + 30U;
            lfh_var_len   = (size_t)lfh_fname_len + (size_t)lfh_extra_len;
            if (lfh_var_len > (size_t)cd_offset - lfh_data_off ||
                (size_t)comp_sz > (size_t)cd_offset - (lfh_data_off + lfh_var_len)) {
                ipa_extract_plan_free(out_plan);
                return KIRA_IPA_ERR_BAD_ZIP;
            }
        }

        if (is_zip_bomb_entry(method, comp_sz, uncomp_sz, len) ||
            !ipa_accum_uncomp_size(out_plan->total_uncomp_bytes, (uint64_t)uncomp_sz,
                                   len, &next_uncomp)) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_ZIP_BOMB;
        }
        if ((uint64_t)comp_sz > UINT64_MAX - out_plan->total_comp_bytes) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_ZIP_BOMB;
        }
        next_comp = out_plan->total_comp_bytes + (uint64_t)comp_sz;
        if (next_uncomp > (uint64_t)len * (uint64_t)KIRA_IPA_MAX_DEFLATE_RATIO &&
            next_uncomp > (1024ULL * 1024ULL)) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_ZIP_BOMB;
        }
        out_plan->total_uncomp_bytes = next_uncomp;
        out_plan->total_comp_bytes = next_comp;

        if (!parse_payload_entry(fname, (size_t)fname_len, app_name, sizeof(app_name),
                                 &rest, &rest_len)) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_NO_PAYLOAD;
        }
        if (out_plan->app_name[0] == '\0') {
            copy_str(out_plan->app_name, sizeof(out_plan->app_name), app_name);
        } else if (strcmp(out_plan->app_name, app_name) != 0) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_BAD_ZIP;
        }

        if (out_plan->count >= out_plan->capacity ||
            cd_cursor > (size_t)UINT32_MAX - 46U) {
            ipa_extract_plan_free(out_plan);
            return KIRA_IPA_ERR_OOM;
        }
        item = &out_plan->items[out_plan->count++];
        item->lfh_offset  = lfh_off;
        item->comp_size   = comp_sz;
        item->uncomp_size = uncomp_sz;
        item->name_offset = (uint32_t)(cd_cursor + 46U);
        item->name_len    = fname_len;
        item->method      = method;
        item->is_dir      = is_dir_entry;

        if (!is_dir_entry && rest_len > 0U) {
            if (rest_len == 10U && memcmp(rest, "Info.plist", 10U) == 0) {
                item->is_info_plist = true;
                out_plan->has_info_plist = true;
            } else if (memchr(rest, '/', rest_len) == NULL) {
                size_t an_len = strlen(out_plan->app_name);
                bool exact_match = (rest_len == an_len &&
                                    memcmp(rest, out_plan->app_name, an_len) == 0);
                if (exact_match) {
                    item->is_executable = true;
                    out_plan->has_executable = true;
                    if (method == 0U && uncomp_sz >= 32U) {
                        const uint8_t *exec_data = NULL;
                        size_t exec_len = 0U;
                        kira_ipa_macho_info_t mi;
                        if (kira_ipa_get_stored_payload(buf, len, lfh_off, uncomp_sz,
                                                        &exec_data, &exec_len) == KIRA_IPA_OK &&
                            kira_ipa_inspect_macho(exec_data, exec_len, &mi) == KIRA_IPA_OK &&
                            mi.valid_macho && !mi.fairplay_encrypted) {
                            out_plan->has_valid_macho = true;
                        }
                    }
                }
            }
        }

        digest = ipa_fnv1a64_update_u64(digest, (uint64_t)item->name_len);
        digest = ipa_fnv1a64_update_u64(digest, (uint64_t)item->lfh_offset);
        digest = ipa_fnv1a64_update_u64(digest, (uint64_t)item->uncomp_size);
        cd_cursor = next_cursor;
    }

    if (cd_cursor != cd_end) {
        ipa_extract_plan_free(out_plan);
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (out_plan->app_name[0] == '\0') {
        ipa_extract_plan_free(out_plan);
        return KIRA_IPA_ERR_NO_PAYLOAD;
    }
    if (!out_plan->has_info_plist) {
        ipa_extract_plan_free(out_plan);
        return KIRA_IPA_ERR_NO_INFO_PLIST;
    }
    if (!out_plan->has_executable || !out_plan->has_valid_macho) {
        ipa_extract_plan_free(out_plan);
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }

    out_plan->plan_digest = digest;
    return KIRA_IPA_OK;
}

typedef struct {
    uint32_t        *slots;           /* stores cdfh_off + 1 (0 = empty) */
    uint32_t         stack_slots[128U];
    kira_huge_buf_t  backing;
    size_t           cap;             /* power of two */
    bool             heap_owned;
} ipa_dup_table_t;

/*
 * Contract: ipa_dup_table_init
 *   requires:   tbl != NULL.
 *   ensures:    initializes open-addressed table for expected_entries using inline
 *               512-byte stack storage for small archives (<= 64 entries) or
 *               zeroed kira_huge_buf_t storage via kira_huge_alloc_tier_policy
 *               (64 KiB mTHP tier when >= 64 KiB) with verified munmap trims in
 *               kira_huge_alloc_meta_t.
 *   terminates: O(cap)
 *   effects:    zeroes stack_slots or allocates tbl->backing via kira_huge_alloc_tier_policy.
 */
static bool ipa_dup_table_init(ipa_dup_table_t *tbl, uint16_t expected_entries) {
    size_t cap = 128U;
    size_t bytes;
    kira_huge_tier_t min_tier;
    kira_huge_alloc_meta_t meta;
    if (!tbl) {
        return false;
    }
    memset(tbl, 0, sizeof(*tbl));
    memset(&meta, 0, sizeof(meta));
    if (expected_entries <= 64U) {
        tbl->slots = tbl->stack_slots;
        tbl->cap = 128U;
        tbl->heap_owned = false;
        return true;
    }
    while (cap < (size_t)expected_entries * 2U) {
        if (cap > SIZE_MAX / 2U) {
            return false;
        }
        cap *= 2U;
    }
    if (cap > SIZE_MAX / sizeof(uint32_t)) {
        return false;
    }
    bytes = cap * sizeof(uint32_t);
    min_tier = (bytes >= KIRA_MTHP_64K_SIZE) ? KIRA_HUGE_TIER_64K : KIRA_HUGE_TIER_NONE;
    if (!kira_huge_alloc_tier_policy(bytes, min_tier, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT,
                                     &tbl->backing, &meta) ||
        !kira_huge_truss_buf_valid(&tbl->backing, bytes) ||
        (tbl->backing.mapped_len > 0U && !meta.trim_verified)) {
        kira_huge_free(&tbl->backing);
        return false;
    }
    tbl->slots = (uint32_t *)tbl->backing.ptr;
    tbl->cap = cap;
    tbl->heap_owned = true;
    return true;
}

/*
 * Contract: ipa_dup_table_free
 *   requires:   none (handles NULL safely).
 *   ensures:    releases hugepage/heap-owned slot storage via kira_huge_free and zeroes *tbl.
 *   terminates: O(1)
 *   effects:    unmaps or frees tbl->backing if tbl->heap_owned is true.
 */
static void ipa_dup_table_free(ipa_dup_table_t *tbl) {
    if (!tbl) {
        return;
    }
    if (tbl->heap_owned) {
        kira_huge_free(&tbl->backing);
    }
    tbl->slots = NULL;
    tbl->cap = 0U;
    tbl->heap_owned = false;
}

/*
 * Contract: ipa_dup_table_check_insert
 *   requires:   tbl != NULL, tbl->slots != NULL, buf != NULL, fname != NULL,
 *               cdfh_off < UINT32_MAX, cdfh_off + 46 <= buf_len.
 *   ensures:    returns KIRA_IPA_OK and records cdfh_off iff normalized fname is not
 *               already present; returns KIRA_IPA_ERR_BAD_ZIP on duplicate path.
 *   terminates: O(tbl->cap) worst-case probes.
 *   effects:    writes one empty slot in tbl->slots on KIRA_IPA_OK.
 */
static int ipa_dup_table_check_insert(ipa_dup_table_t *tbl,
                                      const uint8_t *buf, size_t buf_len,
                                      size_t cdfh_off,
                                      const uint8_t *fname, size_t fname_len) {
    size_t nlen;
    uint64_t h;
    size_t mask;
    size_t step;

    if (!tbl || !tbl->slots || tbl->cap == 0U || !buf || !fname ||
        cdfh_off >= (size_t)UINT32_MAX || cdfh_off > buf_len ||
        buf_len - cdfh_off < 46U) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    nlen = ipa_normalized_path_len(fname, fname_len);
    h = ipa_fnv1a64_bytes(fname, nlen);
    mask = tbl->cap - 1U;

    for (step = 0U; step < tbl->cap; step++) {
        size_t idx = ((size_t)h + step) & mask;
        uint32_t slot = tbl->slots[idx];
        if (slot == 0U) {
            tbl->slots[idx] = (uint32_t)(cdfh_off + 1U);
            return KIRA_IPA_OK;
        }
        {
            size_t prev_off = (size_t)(slot - 1U);
            uint16_t prev_len;
            if (prev_off > buf_len || buf_len - prev_off < 46U) {
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            prev_len = rd_le16(buf + prev_off + 28U);
            if ((size_t)prev_len > buf_len - (prev_off + 46U)) {
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            if (ipa_path_equal_normalized(buf + prev_off + 46U, (size_t)prev_len,
                                          fname, fname_len)) {
                return KIRA_IPA_ERR_BAD_ZIP;
            }
        }
    }
    return KIRA_IPA_ERR_BAD_ZIP;
}

/*
 * Contract: kira_ipa_is_safe_entry
 *   requires:   name may be NULL or non-NUL-terminated of length len.
 *   ensures:    returns 1 iff name is a non-empty relative path (< KIRA_IPA_PATH_MAX)
 *               free of traversal, drive prefixes, control chars, NUL, and overlong UTF-8.
 *   terminates: O(len), bounded by KIRA_IPA_PATH_MAX.
 *   effects:    none (pure)
 */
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
            /* Reject stray UTF-8 continuation bytes (0x80..0xBF) */
            if (c >= 0x80U && c <= 0xBFU) {
                return 0;
            }
            /* Reject invalid/overlong UTF-8 lead bytes (0xC0, 0xC1, 0xF5..0xFF) */
            if (c == 0xC0U || c == 0xC1U || c >= 0xF5U) {
                return 0;
            }
            /* Reject UTF-8 C1 control sequences (U+0080..U+009F) */
            if (c == 0xC2U && (i + 1U) < len &&
                name[i + 1U] >= 0x80U && name[i + 1U] <= 0x9FU) {
                return 0;
            }
            /* Validate UTF-8 continuation bytes, length, surrogates, overlongs, and <=U+10FFFF */
            if (c >= 0xC2U && c <= 0xDFU) {
                if ((i + 1U) >= len || (name[i + 1U] & 0xC0U) != 0x80U) {
                    return 0;
                }
                i += 1U;
            } else if (c >= 0xE0U && c <= 0xEFU) {
                if ((i + 2U) >= len ||
                    (name[i + 1U] & 0xC0U) != 0x80U ||
                    (name[i + 2U] & 0xC0U) != 0x80U) {
                    return 0;
                }
                {
                    uint8_t c1 = name[i + 1U];
                    if ((c == 0xE0U && c1 < 0xA0U) ||
                        (c == 0xEDU && c1 >= 0xA0U)) {
                        return 0;
                    }
                }
                i += 2U;
            } else if (c >= 0xF0U && c <= 0xF4U) {
                if ((i + 3U) >= len ||
                    (name[i + 1U] & 0xC0U) != 0x80U ||
                    (name[i + 2U] & 0xC0U) != 0x80U ||
                    (name[i + 3U] & 0xC0U) != 0x80U) {
                    return 0;
                }
                {
                    uint8_t c1 = name[i + 1U];
                    if ((c == 0xF0U && c1 < 0x90U) ||
                        (c == 0xF4U && c1 >= 0x90U)) {
                        return 0;
                    }
                }
                i += 3U;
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

/*
 * Contract: has_suffix
 *   requires:   s != NULL, sfx != NULL (NUL-terminated).
 *   ensures:    returns true iff s[0..slen) ends with sfx.
 *   terminates: O(strlen(sfx))
 *   effects:    none (pure)
 */
static bool has_suffix(const char *s, size_t slen, const char *sfx) {
    size_t xlen;
    if (!s || !sfx) {
        return false;
    }
    xlen = strlen(sfx);
    if (slen < xlen) {
        return false;
    }
    return memcmp(s + (slen - xlen), sfx, xlen) == 0;
}

/*
 * Contract: parse_payload_entry
 *   requires:   name != NULL, app_out != NULL, app_cap > 0, rest_out != NULL, rest_len_out != NULL.
 *   ensures:    returns true iff name matches "Payload/<App>.app/<rest>" with a safe
 *               non-empty <App> name, writing NUL-terminated <App> to app_out.
 *   terminates: O(len)
 *   effects:    writes app_out, *rest_out, and *rest_len_out on true.
 */
static bool parse_payload_entry(const uint8_t *name, size_t len,
                                char *app_out, size_t app_cap,
                                const char **rest_out, size_t *rest_len_out) {
    const char *s = (const char *)name;
    const char *p;
    const char *slash;
    size_t dir_len;
    size_t app_len;

    if (!name || !app_out || app_cap == 0U || !rest_out || !rest_len_out) {
        return false;
    }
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
    /* Reject hidden/dot-prefixed or trailing dot/space bundle names */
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

/*
 * Contract: scan_buffer_impl
 *   requires:   buf != NULL, out != NULL; cd_index may be NULL.
 *   ensures:    validates EOCD, CDFH, LFH consistency, Zip-Slip, zip-bomb limits,
 *               and single Payload/<App>.app/ bundle; populates *out and optional
 *               2 MiB MADV_HUGEPAGE-backed *cd_index; zeroes outputs on error.
 *   terminates: O(len_eocd_scan + total_entries) bounded by KIRA_IPA_MAX_CD_ENTRIES.
 *   effects:    writes *out; allocates cd_index->arena via kira_huge_alloc_tier if non-NULL.
 */
static int scan_buffer_impl(const uint8_t *buf, size_t len,
                            kira_ipa_info_t *out,
                            kira_ipa_cd_index_t *cd_index) {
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
    uint64_t total_uncomp_bytes = 0U;
    ipa_dup_table_t dup_tbl;

    memset(&dup_tbl, 0, sizeof(dup_tbl));

    if (!buf || !out) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (cd_index) {
        memset(cd_index, 0, sizeof(*cd_index));
    }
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
    /* Reject multi-disk archives, mismatched entry counts, ZIP64 sentinels, and ZIP64 EOCD locator */
    if (disk_num != 0U || cd_disk != 0U || disk_entries != total_entries ||
        total_entries == 0xFFFFU || cd_size == 0xFFFFFFFFU || cd_offset == 0xFFFFFFFFU ||
        (pos >= 20U && rd_le32(buf + pos - 20U) == 0x07064B50U)) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (total_entries > KIRA_IPA_MAX_CD_ENTRIES) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if ((size_t)cd_offset > pos || (size_t)cd_size > (pos - (size_t)cd_offset)) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    if (cd_index) {
        size_t needed = (total_entries > 0U)
                      ? ((size_t)total_entries * sizeof(kira_ipa_cd_entry_t))
                      : sizeof(kira_ipa_cd_entry_t);
        size_t arena_cap = 0U;
        if (!alloc_huge_stage_arena(needed, &cd_index->arena, &arena_cap)) {
            return KIRA_IPA_ERR_OOM;
        }
        cd_index->entries = (kira_ipa_cd_entry_t *)cd_index->arena.ptr;
        cd_index->capacity = (uint32_t)(arena_cap / sizeof(kira_ipa_cd_entry_t));
        cd_index->count = 0U;
    }

    if (!ipa_dup_table_init(&dup_tbl, total_entries)) {
        kira_ipa_cd_index_free(cd_index);
        return KIRA_IPA_ERR_OOM;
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
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        if (rd_le32(buf + cd_cursor) != KIRA_IPA_ZIP_SIG_CDFH) {
            memset(out, 0, sizeof(*out));
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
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
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        next_cursor = cd_cursor + 46U + (size_t)fname_len + (size_t)extra_len + (size_t)cmt_len;
        fname = buf + cd_cursor + 46U;

        /* Strict fail-closed Zip-Slip rejection on EVERY entry */
        if (!kira_ipa_is_safe_entry(fname, fname_len)) {
            memset(out, 0, sizeof(*out));
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
            return KIRA_IPA_ERR_ZIP_SLIP;
        }
        /* Reject duplicate normalized entry paths across the archive */
        if (ipa_dup_table_check_insert(&dup_tbl, buf, len, cd_cursor,
                                       fname, (size_t)fname_len) != KIRA_IPA_OK) {
            memset(out, 0, sizeof(*out));
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
            return KIRA_IPA_ERR_BAD_ZIP;
        }
        host_os = (uint8_t)(ver_made >> 8);
        posix_type = (uint16_t)((ext_attr >> 16) & 0xF000U);
        (void)host_os;
        if (ipa_is_forbidden_zip_attr(ver_made, ext_attr)) {
            memset(out, 0, sizeof(*out));
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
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
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
            return KIRA_IPA_ERR_BAD_ZIP;
        }

        /* Zip-bomb ratio & subtraction-safe aggregate uncompressed byte guard (no 4 MiB cap) */
        if (is_zip_bomb_entry(method, comp_sz, uncomp_sz, len) ||
            !ipa_accum_uncomp_size(total_uncomp_bytes, (uint64_t)uncomp_sz,
                                   len, &total_uncomp_bytes)) {
            memset(out, 0, sizeof(*out));
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
            return KIRA_IPA_ERR_ZIP_BOMB;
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
                kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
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
                kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            if (!kira_ipa_is_safe_entry(buf + lfh_data_off, lfh_fname_len)) {
                memset(out, 0, sizeof(*out));
                kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                return KIRA_IPA_ERR_ZIP_SLIP;
            }
            if ((lfh_flags & (0x0001U | 0x0040U | 0x2000U)) != 0U ||
                ((gp_flags ^ lfh_flags) & 0x0008U) != 0U ||
                lfh_method != method ||
                lfh_fname_len != fname_len ||
                memcmp(buf + lfh_data_off, fname, fname_len) != 0) {
                memset(out, 0, sizeof(*out));
                kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            if ((lfh_flags & 0x0008U) == 0U) {
                if (lfh_comp_sz != comp_sz || lfh_uncomp_sz != uncomp_sz) {
                    memset(out, 0, sizeof(*out));
                    kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                    return KIRA_IPA_ERR_BAD_ZIP;
                }
            } else if ((lfh_comp_sz != 0U && lfh_comp_sz != comp_sz) ||
                       (lfh_uncomp_sz != 0U && lfh_uncomp_sz != uncomp_sz)) {
                memset(out, 0, sizeof(*out));
                kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                return KIRA_IPA_ERR_BAD_ZIP;
            }
        } else if (lfh_off != 0U || comp_sz != 0U || uncomp_sz != 0U) {
            memset(out, 0, sizeof(*out));
            kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
            return KIRA_IPA_ERR_BAD_ZIP;
        }

        if (cd_index && cd_index->count < cd_index->capacity) {
            if (cd_cursor > (size_t)UINT32_MAX - 46U) {
                memset(out, 0, sizeof(*out));
                kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            kira_ipa_cd_entry_t *ce = &cd_index->entries[cd_index->count++];
            ce->lfh_offset  = lfh_off;
            ce->comp_size   = comp_sz;
            ce->uncomp_size = uncomp_sz;
            ce->name_offset = (uint32_t)(cd_cursor + 46U);
            ce->name_len    = fname_len;
            ce->method      = method;
            ce->gp_flags    = gp_flags;
            ce->is_dir      = is_dir_entry;
        }

        if (parse_payload_entry(fname, fname_len, app_name, sizeof(app_name), &rest, &rest_len)) {
            found_payload = true;
            if (out->app_name[0] == '\0') {
                copy_str(out->app_name, sizeof(out->app_name), app_name);
            } else if (strcmp(out->app_name, app_name) != 0) {
                /* Fail closed on ambiguous multiple .app bundles under Payload/ */
                memset(out, 0, sizeof(*out));
                kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                return KIRA_IPA_ERR_BAD_ZIP;
            }
            if (!is_dir_entry && rest_len > 0) {
                if (rest_len == 10U && memcmp(rest, "Info.plist", 10U) == 0) {
                    if (out->has_info_plist ||
                        uncomp_sz > KIRA_IPA_EXTRACT_MAX_BYTES ||
                        comp_sz > KIRA_IPA_EXTRACT_MAX_BYTES) {
                        memset(out, 0, sizeof(*out));
                        kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                        return KIRA_IPA_ERR_BAD_ZIP;
                    }
                    out->has_info_plist = true;
                    memcpy(out->info_plist_path, fname, fname_len);
                    out->info_plist_path[fname_len] = '\0';
                    out->info_plist_lfh_offset = lfh_off;
                    out->info_plist_comp_size = comp_sz;
                    out->info_plist_uncomp_size = uncomp_sz;
                    out->info_plist_method = method;
                } else if (rest_len == 24U && memcmp(rest, "embedded.mobileprovision", 24U) == 0) {
                    if (out->has_mobileprovision ||
                        uncomp_sz > KIRA_IPA_EXTRACT_MAX_BYTES ||
                        comp_sz > KIRA_IPA_EXTRACT_MAX_BYTES) {
                        memset(out, 0, sizeof(*out));
                        kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
                        return KIRA_IPA_ERR_BAD_ZIP;
                    }
                    out->has_mobileprovision = true;
                    memcpy(out->mobileprovision_path, fname, fname_len);
                    out->mobileprovision_path[fname_len] = '\0';
                    out->mobileprovision_lfh_offset = lfh_off;
                    out->mobileprovision_comp_size = comp_sz;
                    out->mobileprovision_uncomp_size = uncomp_sz;
                    out->mobileprovision_method = method;
                } else if (memchr(rest, '/', rest_len) == NULL) {
                    size_t an_len = strlen(out->app_name);
                    bool exact_match = (rest_len == an_len && memcmp(rest, out->app_name, an_len) == 0);
                    bool non_asset = !has_suffix(rest, rest_len, ".plist") &&
                                     !has_suffix(rest, rest_len, ".png") &&
                                     !has_suffix(rest, rest_len, ".car") &&
                                     !has_suffix(rest, rest_len, ".nib") &&
                                     !has_suffix(rest, rest_len, ".strings") &&
                                     !has_suffix(rest, rest_len, ".json") &&
                                     !has_suffix(rest, rest_len, ".ttf") &&
                                     !has_suffix(rest, rest_len, ".otf") &&
                                     !has_suffix(rest, rest_len, ".cer") &&
                                     !has_suffix(rest, rest_len, ".der") &&
                                     !has_suffix(rest, rest_len, ".mobileprovision");
                    if (exact_match && has_exact_exec) {
                        memset(out, 0, sizeof(*out));
                        kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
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
        kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    out->valid_zip = true;
    out->entry_count = total_entries;
    out->cd_offset = cd_offset;
    out->cd_size = cd_size;

    if (!found_payload) {
        memset(out, 0, sizeof(*out));
        kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
        return KIRA_IPA_ERR_NO_PAYLOAD;
    }
    if (!out->has_info_plist) {
        memset(out, 0, sizeof(*out));
        kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
        return KIRA_IPA_ERR_NO_INFO_PLIST;
    }
    if (!out->has_executable) {
        memset(out, 0, sizeof(*out));
        kira_ipa_cd_index_free(cd_index); ipa_dup_table_free(&dup_tbl);
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }
    ipa_dup_table_free(&dup_tbl);
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_scan_buffer
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    scans .ipa ZIP buffer and writes bundle metadata to *out.
 *   terminates: O(len_eocd_scan + total_entries).
 *   effects:    writes *out.
 */
int kira_ipa_scan_buffer(const uint8_t *buf, size_t len, kira_ipa_info_t *out) {
    return scan_buffer_impl(buf, len, out, NULL);
}

/*
 * Contract: kira_ipa_scan_buffer_indexed
 *   requires:   buf != NULL, out != NULL, cd_index != NULL.
 *   ensures:    scans .ipa ZIP buffer into *out and populates *cd_index in a
 *               2 MiB MADV_HUGEPAGE arena; frees arena on failure.
 *   terminates: O(len_eocd_scan + total_entries).
 *   effects:    writes *out and allocates cd_index->arena.
 */
int kira_ipa_scan_buffer_indexed(const uint8_t *buf, size_t len,
                                 kira_ipa_info_t *out,
                                 kira_ipa_cd_index_t *cd_index) {
    if (!cd_index) {
        return KIRA_IPA_ERR_ARGS;
    }
    return scan_buffer_impl(buf, len, out, cd_index);
}

/*
 * Contract: kira_ipa_find_cd_entry
 *   requires:   ipa_buf != NULL, cd_index != NULL, rel_path != NULL, out_entry != NULL.
 *   ensures:    finds exact entry matching rel_path in cd_index and writes *out_entry.
 *   terminates: O(cd_index->count)
 *   effects:    writes *out_entry.
 */
int kira_ipa_find_cd_entry(const uint8_t *ipa_buf, size_t ipa_len,
                           const kira_ipa_cd_index_t *cd_index,
                           const char *rel_path,
                           const kira_ipa_cd_entry_t **out_entry) {
    size_t target_len;
    uint32_t i;

    if (out_entry) {
        *out_entry = NULL;
    }
    if (!ipa_buf || !cd_index || !rel_path || !out_entry) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (cd_index->count > 0U && !cd_index->entries) {
        return KIRA_IPA_ERR_ARGS;
    }
    target_len = strlen(rel_path);
    if (target_len == 0U || target_len >= KIRA_IPA_PATH_MAX) {
        return KIRA_IPA_ERR_ARGS;
    }

    for (i = 0; i < cd_index->count; i++) {
        const kira_ipa_cd_entry_t *ce = &cd_index->entries[i];
        if (!ce->is_dir &&
            (size_t)ce->name_len == target_len &&
            (size_t)ce->name_offset <= ipa_len &&
            (size_t)ce->name_len <= ipa_len - (size_t)ce->name_offset &&
            memcmp(ipa_buf + ce->name_offset, rel_path, target_len) == 0) {
            *out_entry = ce;
            return KIRA_IPA_OK;
        }
    }
    return KIRA_IPA_ERR_NO_EXECUTABLE;
}

/*
 * Contract: kira_ipa_cd_index_free
 *   requires:   none (handles NULL safely).
 *   ensures:    releases 2 MiB MADV_HUGEPAGE arena and zeroes cd_index.
 *   terminates: O(1)
 *   effects:    unmaps/frees cd_index->arena.
 */
void kira_ipa_cd_index_free(kira_ipa_cd_index_t *cd_index) {
    if (!cd_index) {
        return;
    }
    kira_huge_free(&cd_index->arena);
    cd_index->entries = NULL;
    cd_index->count = 0U;
    cd_index->capacity = 0U;
}

/*
 * Contract: kira_ipa_get_stored_payload
 *   requires:   buf != NULL, out_data != NULL, out_len != NULL.
 *   ensures:    validates LFH, Zip-Slip, KIRA_IPA_EXTRACT_MAX_BYTES, and bounds;
 *               returns zero-copy pointer and length to method-0 stored ZIP entry.
 *   terminates: O(fname_len)
 *   effects:    writes *out_data and *out_len.
 */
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

    if (expected_size == 0xFFFFFFFFU) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (expected_size > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_ZIP_BOMB;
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
    if ((size_t)expected_size > len - data_off) {
        return KIRA_IPA_ERR_TRUNCATED;
    }

    *out_data = buf + data_off;
    *out_len = (size_t)expected_size;
    return KIRA_IPA_OK;
}

/*
 * Contract: ipa_precheck_lfh_extract
 *   requires:   buf != NULL, out_data_off != NULL, out_method != NULL.
 *   ensures:    validates ZIP32 sentinel/max bounds, LFH signature, gp_flags,
 *               compression method, zip-bomb ratio, LFH size consistency,
 *               Zip-Slip safety, non-directory suffix, and payload byte bounds
 *               without allocating memory; writes *out_data_off and *out_method
 *               on KIRA_IPA_OK.
 *   terminates: O(fname_len), bounded by KIRA_IPA_PATH_MAX.
 *   effects:    writes *out_data_off and *out_method on KIRA_IPA_OK.
 */
static int ipa_precheck_lfh_extract(const uint8_t *buf, size_t len,
                                    uint32_t lfh_offset,
                                    uint32_t expected_comp_size,
                                    uint32_t expected_uncomp_size,
                                    size_t *out_data_off,
                                    uint16_t *out_method) {
    uint16_t gp_flags;
    uint16_t method;
    uint32_t lfh_comp_sz;
    uint32_t lfh_uncomp_sz;
    uint16_t fname_len;
    uint16_t extra_len;
    size_t data_off;
    bool has_data_desc;

    if (!buf || !out_data_off || !out_method) {
        return KIRA_IPA_ERR_ARGS;
    }
    *out_data_off = 0U;
    *out_method = 0U;

    if (expected_comp_size == 0xFFFFFFFFU || expected_uncomp_size == 0xFFFFFFFFU) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (expected_comp_size > KIRA_IPA_EXTRACT_MAX_BYTES ||
        expected_uncomp_size > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_ZIP_BOMB;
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
    if (is_zip_bomb_entry(method, expected_comp_size, expected_uncomp_size, len)) {
        return KIRA_IPA_ERR_ZIP_BOMB;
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

    *out_data_off = data_off;
    *out_method = method;
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_extract_entry
 *   requires:   buf != NULL, out_buf != NULL, out_len != NULL, out_cap >= expected_uncomp_size.
 *   ensures:    validates LFH, Zip-Slip, zip-bomb ratio, and copies/inflates entry into out_buf.
 *   terminates: bounded by expected_comp_size / expected_uncomp_size and inflate_cb.
 *   effects:    writes out_buf[0..*out_len-1] and *out_len.
 */
int kira_ipa_extract_entry(const uint8_t *buf, size_t len,
                           uint32_t lfh_offset,
                           uint32_t expected_comp_size,
                           uint32_t expected_uncomp_size,
                           uint8_t *out_buf, size_t out_cap,
                           size_t *out_len,
                           kira_ipa_inflate_fn inflate_cb,
                           void *user_ctx) {
    uint16_t method = 0U;
    size_t data_off = 0U;
    int rc;

    if (out_len) {
        *out_len = 0U;
    }
    if (!buf || !out_buf || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (expected_comp_size == 0xFFFFFFFFU || expected_uncomp_size == 0xFFFFFFFFU) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    if (expected_comp_size > KIRA_IPA_EXTRACT_MAX_BYTES ||
        expected_uncomp_size > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_ZIP_BOMB;
    }
    if ((size_t)expected_uncomp_size > out_cap) {
        return KIRA_IPA_ERR_ARGS;
    }

    rc = ipa_precheck_lfh_extract(buf, len, lfh_offset,
                                  expected_comp_size, expected_uncomp_size,
                                  &data_off, &method);
    if (rc != KIRA_IPA_OK) {
        return rc;
    }

    if (method == 0U) {
        if (expected_uncomp_size > 0U) {
            memmove(out_buf, buf + data_off, (size_t)expected_uncomp_size);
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

/*
 * Contract: kira_ipa_extract_entry_huge
 *   requires:   buf != NULL, out_arena != NULL, out_len != NULL.
 *   ensures:    pre-validates LFH, Zip-Slip, and zip-bomb bounds before allocating
 *               a >= 2 MiB MADV_HUGEPAGE arena (no 4 MiB cap), then extracts/inflates
 *               the ZIP entry into it; frees/clears arena on error.
 *   terminates: bounded by expected_comp_size / expected_uncomp_size and inflate_cb.
 *   effects:    allocates out_arena via kira_huge_alloc_tier and writes *out_len.
 */
int kira_ipa_extract_entry_huge(const uint8_t *buf, size_t len,
                                uint32_t lfh_offset,
                                uint32_t expected_comp_size,
                                uint32_t expected_uncomp_size,
                                kira_huge_buf_t *out_arena,
                                size_t *out_len,
                                kira_ipa_inflate_fn inflate_cb,
                                void *user_ctx) {
    size_t arena_cap = 0U;
    size_t data_off = 0U;
    uint16_t method = 0U;
    size_t needed;
    int rc;

    if (out_len) {
        *out_len = 0U;
    }
    if (!buf || !out_arena || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out_arena, 0, sizeof(*out_arena));
    rc = ipa_precheck_lfh_extract(buf, len, lfh_offset,
                                  expected_comp_size, expected_uncomp_size,
                                  &data_off, &method);
    if (rc != KIRA_IPA_OK) {
        return rc;
    }
    needed = (expected_uncomp_size > 0U) ? (size_t)expected_uncomp_size : 1U;
    if (!alloc_huge_stage_arena(needed, out_arena, &arena_cap)) {
        return KIRA_IPA_ERR_OOM;
    }
    rc = kira_ipa_extract_entry(buf, len, lfh_offset,
                                expected_comp_size, expected_uncomp_size,
                                (uint8_t *)out_arena->ptr, arena_cap,
                                out_len, inflate_cb, user_ctx);
    if (rc != KIRA_IPA_OK) {
        kira_huge_free(out_arena);
        *out_len = 0U;
    }
    return rc;
}

/*
 * Contract: kira_ipa_extract_info_plist
 *   requires:   ipa_buf != NULL, info != NULL, out_buf != NULL, out_len != NULL.
 *   ensures:    extracts Payload/<App>.app/Info.plist into out_buf[0..out_cap-1].
 *   terminates: bounded by info->info_plist_uncomp_size.
 *   effects:    writes out_buf and *out_len.
 */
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
    if (info->info_plist_comp_size > KIRA_IPA_EXTRACT_MAX_BYTES ||
        info->info_plist_uncomp_size > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    return kira_ipa_extract_entry(ipa_buf, ipa_len,
                                  info->info_plist_lfh_offset,
                                  info->info_plist_comp_size,
                                  info->info_plist_uncomp_size,
                                  out_buf, out_cap, out_len,
                                  inflate_cb, user_ctx);
}

/*
 * Contract: is_xml_ws
 *   requires:   none.
 *   ensures:    returns true iff c is ASCII XML whitespace.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_xml_ws(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/*
 * Contract: is_valid_bundle_exec_name
 *   requires:   name != NULL.
 *   ensures:    returns true iff name[0..len) is a single safe relative filename
 *               (no '/', no traversal, no control bytes, 0 < len < KIRA_IPA_APP_NAME_MAX).
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool is_valid_bundle_exec_name(const char *name, size_t len) {
    if (!name || len == 0U || len >= KIRA_IPA_APP_NAME_MAX) {
        return false;
    }
    if (memchr(name, '/', len) != NULL) {
        return false;
    }
    if (name[0] == '.' && (len == 1U || (len == 2U && name[1] == '.'))) {
        return false;
    }
    return kira_ipa_is_safe_entry((const uint8_t *)name, len) == 1;
}

/*
 * Contract: decode_xml_string
 *   requires:   src != NULL, dst != NULL, dst_cap > 0.
 *   ensures:    copies src[0..slen) into dst decoding basic XML entities and
 *               rejecting embedded NUL or truncation.
 *   terminates: O(slen)
 *   effects:    writes dst and *out_len.
 */
static bool decode_xml_string(const uint8_t *src, size_t slen,
                              char *dst, size_t dst_cap, size_t *out_len) {
    size_t i = 0U;
    size_t w = 0U;
    if (!src || !dst || dst_cap == 0U || !out_len) {
        return false;
    }

    while (i < slen) {
        uint8_t c = src[i];
        if (c == '\0' || w + 1U >= dst_cap) {
            return false;
        }
        if (c == '&') {
            if (slen - i >= 5U && memcmp(src + i, "&amp;", 5U) == 0) {
                dst[w++] = '&';
                i += 5U;
                continue;
            }
            if (slen - i >= 4U && memcmp(src + i, "&lt;", 4U) == 0) {
                dst[w++] = '<';
                i += 4U;
                continue;
            }
            if (slen - i >= 4U && memcmp(src + i, "&gt;", 4U) == 0) {
                dst[w++] = '>';
                i += 4U;
                continue;
            }
            if (slen - i >= 6U && memcmp(src + i, "&quot;", 6U) == 0) {
                dst[w++] = '"';
                i += 6U;
                continue;
            }
            if (slen - i >= 6U && memcmp(src + i, "&apos;", 6U) == 0) {
                dst[w++] = '\'';
                i += 6U;
                continue;
            }
            return false;
        }
        dst[w++] = (char)c;
        i++;
    }
    dst[w] = '\0';
    *out_len = w;
    return true;
}

/*
 * Contract: xml_find_key_string
 *   requires:   xml != NULL, key != NULL, out != NULL, out_cap > 0.
 *   ensures:    searches XML plist for <key>key</key> followed by <string>...</string>
 *               and writes decoded string into out; returns KIRA_IPA_OK or error.
 *   terminates: O(xml_len)
 *   effects:    writes out[0..out_cap-1].
 */
static int xml_find_key_string(const uint8_t *xml, size_t xml_len,
                               const char *key, char *out, size_t out_cap) {
    size_t key_len;
    size_t pos = 0U;
    size_t dict_depth = 0U;
    if (!xml || !key || !out || out_cap == 0U) {
        return KIRA_IPA_ERR_ARGS;
    }
    key_len = strlen(key);

    out[0] = '\0';
    while (pos + 5U < xml_len) {
        if (xml[pos] == '<' && xml[pos + 1U] == '!' &&
            pos + 4U <= xml_len && memcmp(xml + pos, "<!--", 4U) == 0) {
            size_t cend = pos + 4U;
            while (cend + 3U <= xml_len && memcmp(xml + cend, "-->", 3U) != 0) {
                cend++;
            }
            if (cend + 3U > xml_len) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            pos = cend + 3U;
            continue;
        }
        if (pos + 6U <= xml_len && memcmp(xml + pos, "<dict>", 6U) == 0) {
            dict_depth++;
            pos += 6U;
            continue;
        }
        if (pos + 7U <= xml_len && memcmp(xml + pos, "</dict>", 7U) == 0) {
            if (dict_depth > 0U) {
                dict_depth--;
            }
            pos += 7U;
            continue;
        }
        if (dict_depth <= 1U &&
            xml_len >= 11U && key_len > 0U && key_len <= xml_len - 11U &&
            pos <= xml_len - 11U - key_len &&
            memcmp(xml + pos, "<key>", 5U) == 0 &&
            memcmp(xml + pos + 5U, key, key_len) == 0 &&
            memcmp(xml + pos + 5U + key_len, "</key>", 6U) == 0) {
            size_t vpos = pos + 5U + key_len + 6U;
            size_t vstart;
            size_t vend;
            size_t decoded_len = 0U;

            while (vpos < xml_len) {
                if (is_xml_ws(xml[vpos])) {
                    vpos++;
                } else if (vpos + 4U <= xml_len && memcmp(xml + vpos, "<!--", 4U) == 0) {
                    size_t cend = vpos + 4U;
                    while (cend + 3U <= xml_len && memcmp(xml + cend, "-->", 3U) != 0) {
                        cend++;
                    }
                    if (cend + 3U > xml_len) {
                        return KIRA_IPA_ERR_INVALID_PLIST;
                    }
                    vpos = cend + 3U;
                } else {
                    break;
                }
            }
            if (vpos + 8U > xml_len || memcmp(xml + vpos, "<string>", 8U) != 0) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            vstart = vpos + 8U;
            vend = vstart;
            while (vend + 9U <= xml_len && memcmp(xml + vend, "</string>", 9U) != 0) {
                if (xml[vend] == '<') {
                    return KIRA_IPA_ERR_INVALID_PLIST;
                }
                vend++;
            }
            if (vend + 9U > xml_len) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            if (!decode_xml_string(xml + vstart, vend - vstart, out, out_cap, &decoded_len)) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            return KIRA_IPA_OK;
        }
        pos++;
    }
    return KIRA_IPA_ERR_INVALID_PLIST;
}

/*
 * Contract: bplist_read_uint_be
 *   requires:   p != NULL, width in {1, 2, 4, 8}, out != NULL.
 *   ensures:    reads big-endian integer of width bytes into *out.
 *   terminates: O(width)
 *   effects:    writes *out.
 */
static bool bplist_read_uint_be(const uint8_t *p, uint8_t width, uint64_t *out) {
    uint64_t v = 0U;
    uint8_t i;
    if (!p || !out || (width != 1U && width != 2U && width != 4U && width != 8U)) {
        return false;
    }
    for (i = 0U; i < width; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    *out = v;
    return true;
}

/*
 * Contract: bplist_read_obj_len
 *   requires:   buf != NULL, obj_off < off_tbl_off, out_len != NULL, out_hdr != NULL.
 *   ensures:    decodes bplist00 object length nibble and optional extended int length.
 *   terminates: O(1)
 *   effects:    writes *out_len and *out_hdr.
 */
static bool bplist_read_obj_len(const uint8_t *buf, size_t off_tbl_off,
                                size_t obj_off, uint64_t *out_len, size_t *out_hdr) {
    uint8_t info;
    if (!buf || !out_len || !out_hdr || obj_off >= off_tbl_off) {
        return false;
    }
    info = buf[obj_off] & 0x0FU;
    if (info < 0x0FU) {
        *out_len = (uint64_t)info;
        *out_hdr = 1U;
        return true;
    }
    if (obj_off + 2U > off_tbl_off) {
        return false;
    }
    {
        uint8_t int_marker = buf[obj_off + 1U];
        uint8_t pow2 = int_marker & 0x0FU;
        uint8_t int_bytes;
        uint64_t ext_len = 0U;
        if ((int_marker & 0xF0U) != 0x10U || pow2 > 3U) {
            return false;
        }
        int_bytes = (uint8_t)(1U << pow2);
        if ((size_t)int_bytes > off_tbl_off - (obj_off + 2U)) {
            return false;
        }
        if (!bplist_read_uint_be(buf + obj_off + 2U, int_bytes, &ext_len)) {
            return false;
        }
        *out_len = ext_len;
        *out_hdr = 2U + (size_t)int_bytes;
        return true;
    }
}

/*
 * Contract: bplist_read_string_obj
 *   requires:   buf != NULL, obj_idx < num_objs, out != NULL, out_cap > 0.
 *   ensures:    decodes ASCII (0x5x) or ASCII-subset UTF-16BE (0x6x) bplist string into out.
 *   terminates: O(min(str_len, out_cap))
 *   effects:    writes out[0..out_cap-1].
 */
static bool bplist_read_string_obj(const uint8_t *buf, size_t off_tbl_off,
                                   uint8_t off_sz, uint64_t num_objs,
                                   uint64_t obj_idx, char *out, size_t out_cap) {
    uint64_t obj_off64 = 0U;
    size_t obj_off;
    uint8_t tag;
    uint64_t slen64 = 0U;
    size_t hdr_sz = 0U;
    size_t slen;
    size_t i;

    if (!buf || !out || out_cap == 0U || obj_idx >= num_objs) {
        return false;
    }
    if (!bplist_read_uint_be(buf + off_tbl_off + (size_t)obj_idx * off_sz, off_sz, &obj_off64) ||
        obj_off64 < 8U || obj_off64 >= off_tbl_off) {
        return false;
    }
    obj_off = (size_t)obj_off64;
    tag = buf[obj_off] & 0xF0U;
    if (tag != 0x50U && tag != 0x60U) {
        return false;
    }
    if (!bplist_read_obj_len(buf, off_tbl_off, obj_off, &slen64, &hdr_sz)) {
        return false;
    }
    if (slen64 >= (uint64_t)out_cap) {
        return false;
    }
    slen = (size_t)slen64;
    if (tag == 0x50U) {
        if (slen > off_tbl_off - (obj_off + hdr_sz)) {
            return false;
        }
        for (i = 0U; i < slen; i++) {
            uint8_t c = buf[obj_off + hdr_sz + i];
            if (c < 0x20U || c == 0x7FU) {
                return false;
            }
            out[i] = (char)c;
        }
        out[slen] = '\0';
        return true;
    }
    /* UTF-16BE string (0x6x): 2 bytes per code unit */
    if (slen > (off_tbl_off - (obj_off + hdr_sz)) / 2U) {
        return false;
    }
    for (i = 0U; i < slen; i++) {
        uint16_t u = rd_be16(buf + obj_off + hdr_sz + i * 2U);
        if (u < 0x20U || u >= 0x7FU) {
            return false;
        }
        out[i] = (char)(u & 0x7FU);
    }
    out[slen] = '\0';
    return true;
}

/*
 * Contract: bplist_parse_keys
 *   requires:   buf != NULL, plist_len >= 40, exec_out != NULL, exec_cap > 0.
 *   ensures:    extracts CFBundleExecutable (required) and optional CFBundleIdentifier
 *               from an Apple bplist00 root dictionary with strict bounds checks.
 *   terminates: O(dict_count)
 *   effects:    writes exec_out and optional bundle_id_out.
 */
static int bplist_parse_keys(const uint8_t *buf, size_t plist_len,
                             char *exec_out, size_t exec_cap,
                             char *bundle_id_out, size_t bundle_id_cap) {
    const uint8_t *tr;
    uint8_t off_sz;
    uint8_t ref_sz;
    uint64_t num_objs;
    uint64_t top_obj;
    uint64_t off_tbl_off64;
    size_t off_tbl_off;
    size_t trailer_off;
    uint64_t root_off64 = 0U;
    size_t root_off;
    uint64_t dict_cnt64 = 0U;
    size_t hdr_sz = 0U;
    size_t refs_off;
    uint64_t i;
    bool got_exec = false;

    if (!buf || !exec_out || exec_cap == 0U) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (plist_len < 8U + KIRA_IPA_BPLIST_TRAILER_SIZE) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }
    trailer_off = plist_len - KIRA_IPA_BPLIST_TRAILER_SIZE;
    tr = buf + trailer_off;
    off_sz        = tr[6];
    ref_sz        = tr[7];
    num_objs      = rd_be64(tr + 8U);
    top_obj       = rd_be64(tr + 16U);
    off_tbl_off64 = rd_be64(tr + 24U);

    if ((off_sz != 1U && off_sz != 2U && off_sz != 4U && off_sz != 8U) ||
        (ref_sz != 1U && ref_sz != 2U && ref_sz != 4U && ref_sz != 8U) ||
        num_objs == 0U || top_obj >= num_objs ||
        off_tbl_off64 < 8U || off_tbl_off64 >= (uint64_t)trailer_off) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }
    off_tbl_off = (size_t)off_tbl_off64;
    if (num_objs > (uint64_t)(trailer_off - off_tbl_off) / (uint64_t)off_sz) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }

    if (!bplist_read_uint_be(buf + off_tbl_off + (size_t)top_obj * off_sz, off_sz, &root_off64) ||
        root_off64 < 8U || root_off64 >= off_tbl_off) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }
    root_off = (size_t)root_off64;
    if ((buf[root_off] & 0xF0U) != 0xD0U) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }
    if (!bplist_read_obj_len(buf, off_tbl_off, root_off, &dict_cnt64, &hdr_sz) ||
        dict_cnt64 > 4096U) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }
    refs_off = root_off + hdr_sz;
    if (dict_cnt64 > (uint64_t)(off_tbl_off - refs_off) / (2ULL * (uint64_t)ref_sz)) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }

    for (i = 0U; i < dict_cnt64; i++) {
        uint64_t k_ref = 0U;
        uint64_t v_ref = 0U;
        char kbuf[64];

        if (!bplist_read_uint_be(buf + refs_off + (size_t)i * ref_sz, ref_sz, &k_ref) ||
            !bplist_read_uint_be(buf + refs_off + (size_t)(dict_cnt64 + i) * ref_sz, ref_sz, &v_ref)) {
            return KIRA_IPA_ERR_INVALID_PLIST;
        }
        if (!bplist_read_string_obj(buf, off_tbl_off, off_sz, num_objs, k_ref, kbuf, sizeof(kbuf))) {
            continue;
        }
        if (strcmp(kbuf, "CFBundleExecutable") == 0) {
            if (got_exec ||
                !bplist_read_string_obj(buf, off_tbl_off, off_sz, num_objs, v_ref, exec_out, exec_cap)) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            got_exec = true;
        } else if (bundle_id_out && bundle_id_cap > 0U &&
                   strcmp(kbuf, "CFBundleIdentifier") == 0) {
            (void)bplist_read_string_obj(buf, off_tbl_off, off_sz, num_objs, v_ref,
                                         bundle_id_out, bundle_id_cap);
        }
    }

    return got_exec ? KIRA_IPA_OK : KIRA_IPA_ERR_INVALID_PLIST;
}

/*
 * Contract: kira_ipa_parse_info_plist_executable
 *   requires:   plist_buf != NULL, exec_out != NULL, exec_cap > 0.
 *   ensures:    extracts and validates CFBundleExecutable (no '/', no traversal)
 *               from XML or binary (bplist00) Info.plist; optionally writes CFBundleIdentifier.
 *   terminates: O(plist_len)
 *   effects:    writes exec_out and optional bundle_id_out.
 */
int kira_ipa_parse_info_plist_executable(const uint8_t *plist_buf, size_t plist_len,
                                         char *exec_out, size_t exec_cap,
                                         char *bundle_id_out, size_t bundle_id_cap) {
    int rc;

    if (exec_out && exec_cap > 0U) {
        exec_out[0] = '\0';
    }
    if (bundle_id_out && bundle_id_cap > 0U) {
        bundle_id_out[0] = '\0';
    }
    if (!plist_buf || plist_len == 0U || !exec_out || exec_cap == 0U) {
        return KIRA_IPA_ERR_ARGS;
    }

    if (plist_len >= 8U && memcmp(plist_buf, "bplist00", 8U) == 0) {
        rc = bplist_parse_keys(plist_buf, plist_len, exec_out, exec_cap,
                               bundle_id_out, bundle_id_cap);
    } else {
        rc = xml_find_key_string(plist_buf, plist_len, "CFBundleExecutable",
                                 exec_out, exec_cap);
        if (rc == KIRA_IPA_OK && bundle_id_out && bundle_id_cap > 0U) {
            (void)xml_find_key_string(plist_buf, plist_len, "CFBundleIdentifier",
                                      bundle_id_out, bundle_id_cap);
        }
    }

    if (rc != KIRA_IPA_OK) {
        exec_out[0] = '\0';
        return rc;
    }
    if (!is_valid_bundle_exec_name(exec_out, strlen(exec_out))) {
        exec_out[0] = '\0';
        return KIRA_IPA_ERR_ZIP_SLIP;
    }
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_extract_executable
 *   requires:   ipa_buf != NULL, info != NULL, out_buf != NULL, out_len != NULL.
 *   ensures:    extracts Payload/<App>.app/<exec> into out_buf and validates Mach-O
 *               (failing closed on FairPlay cryptid != 0 or malformed Mach-O).
 *   terminates: bounded by info->exec_uncomp_size and Mach-O load-command count.
 *   effects:    writes out_buf, *out_len, and optional *out_macho.
 */
int kira_ipa_extract_executable(const uint8_t *ipa_buf, size_t ipa_len,
                                const kira_ipa_info_t *info,
                                uint8_t *out_buf, size_t out_cap,
                                size_t *out_len,
                                kira_ipa_inflate_fn inflate_cb,
                                void *user_ctx,
                                kira_ipa_macho_info_t *out_macho) {
    kira_ipa_macho_info_t mi;
    int rc;

    if (out_len) {
        *out_len = 0U;
    }
    if (out_macho) {
        memset(out_macho, 0, sizeof(*out_macho));
    }
    if (!ipa_buf || !info || !out_buf || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (!info->valid_zip || !info->has_executable) {
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }
    rc = kira_ipa_extract_entry(ipa_buf, ipa_len,
                                info->exec_lfh_offset,
                                info->exec_comp_size,
                                info->exec_uncomp_size,
                                out_buf, out_cap, out_len,
                                inflate_cb, user_ctx);
    if (rc != KIRA_IPA_OK) {
        return rc;
    }
    memset(&mi, 0, sizeof(mi));
    rc = kira_ipa_inspect_macho(out_buf, *out_len, &mi);
    if (out_macho) {
        *out_macho = mi;
    }
    return rc;
}

/*
 * Contract: kira_ipa_prepare_launch
 *   requires:   ipa_buf != NULL, out_bundle != NULL.
 *   ensures:    stages Info.plist & CFBundleExecutable Mach-O binary into 2 MiB
 *               MADV_HUGEPAGE arenas, validates CFBundleExecutable match & Mach-O;
 *               cleans up all arenas on failure.
 *   terminates: bounded by ZIP entry count, plist length, and Mach-O load commands.
 *   effects:    writes *out_bundle and allocates plist_arena & exec_arena.
 */
int kira_ipa_prepare_launch(const uint8_t *ipa_buf, size_t ipa_len,
                            kira_ipa_inflate_fn inflate_cb, void *user_ctx,
                            kira_ipa_staged_bundle_t *out_bundle) {
    kira_ipa_cd_index_t cd_index;
    const kira_ipa_cd_entry_t *exec_entry = NULL;
    char expected_exec_path[KIRA_IPA_PATH_MAX];
    ipa_proof_log_t proof_log;
    uint64_t manifest_digest = 0ULL;
    bool has_cs_dir = false;
    bool has_code_res = false;
    size_t app_len;
    size_t exec_name_len;
    size_t plist_cap = 0U;
    size_t exec_cap = 0U;
    int rc;

    if (!ipa_buf || !out_bundle) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out_bundle, 0, sizeof(*out_bundle));
    memset(&cd_index, 0, sizeof(cd_index));
    memset(&proof_log, 0, sizeof(proof_log));

    rc = kira_ipa_scan_buffer_indexed(ipa_buf, ipa_len, &out_bundle->ipa_info, &cd_index);
    if (rc != KIRA_IPA_OK) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return rc;
    }

    if (ipa_bundle_manifest_digest(ipa_buf, ipa_len, &cd_index, &manifest_digest) != KIRA_IPA_OK) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return KIRA_IPA_ERR_BAD_ZIP;
    }
    ipa_proof_log_init(&proof_log, manifest_digest);
    (void)ipa_proof_log_append(&proof_log, KIRA_IPA_PROOF_EVT_SCAN, KIRA_IPA_OK,
                               (uint64_t)ipa_len, manifest_digest);

    has_cs_dir = ipa_has_bundle_codesign_dir(ipa_buf, ipa_len, &cd_index,
                                             out_bundle->ipa_info.app_name,
                                             &has_code_res);

    if (!alloc_huge_stage_arena(
            out_bundle->ipa_info.info_plist_uncomp_size > 0U
                ? (size_t)out_bundle->ipa_info.info_plist_uncomp_size
                : 1U,
            &out_bundle->plist_arena, &plist_cap)) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return KIRA_IPA_ERR_OOM;
    }

    rc = kira_ipa_extract_info_plist(ipa_buf, ipa_len, &out_bundle->ipa_info,
                                     (uint8_t *)out_bundle->plist_arena.ptr,
                                     plist_cap,
                                     &out_bundle->plist_len,
                                     inflate_cb, user_ctx);
    if (rc != KIRA_IPA_OK) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return rc;
    }

    rc = kira_ipa_parse_info_plist_executable(
             (const uint8_t *)out_bundle->plist_arena.ptr,
             out_bundle->plist_len,
             out_bundle->cf_bundle_executable,
             sizeof(out_bundle->cf_bundle_executable),
             out_bundle->cf_bundle_identifier,
             sizeof(out_bundle->cf_bundle_identifier));
    if (rc != KIRA_IPA_OK) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return rc;
    }
    (void)ipa_proof_log_append(&proof_log, KIRA_IPA_PROOF_EVT_PLIST, KIRA_IPA_OK,
                               (uint64_t)out_bundle->plist_len,
                               ipa_fnv1a64_bytes((const uint8_t *)out_bundle->plist_arena.ptr,
                                                 out_bundle->plist_len));

    /* Build Payload/<App>.app/<CFBundleExecutable> and resolve in CD index */
    app_len = strlen(out_bundle->ipa_info.app_name);
    exec_name_len = strlen(out_bundle->cf_bundle_executable);
    if (8U + app_len + 5U + exec_name_len >= sizeof(expected_exec_path)) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return KIRA_IPA_ERR_ZIP_SLIP;
    }
    memcpy(expected_exec_path, "Payload/", 8U);
    memcpy(expected_exec_path + 8U, out_bundle->ipa_info.app_name, app_len);
    memcpy(expected_exec_path + 8U + app_len, ".app/", 5U);
    memcpy(expected_exec_path + 8U + app_len + 5U,
           out_bundle->cf_bundle_executable, exec_name_len);
    expected_exec_path[8U + app_len + 5U + exec_name_len] = '\0';

    rc = kira_ipa_find_cd_entry(ipa_buf, ipa_len, &cd_index,
                                expected_exec_path, &exec_entry);
    if (rc != KIRA_IPA_OK || !exec_entry) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return KIRA_IPA_ERR_NO_EXECUTABLE;
    }

    /* Bind ipa_info.exec_* to the Info.plist CFBundleExecutable entry */
    copy_str(out_bundle->ipa_info.exec_path, sizeof(out_bundle->ipa_info.exec_path),
             expected_exec_path);
    out_bundle->ipa_info.exec_lfh_offset  = exec_entry->lfh_offset;
    out_bundle->ipa_info.exec_comp_size   = exec_entry->comp_size;
    out_bundle->ipa_info.exec_uncomp_size = exec_entry->uncomp_size;
    out_bundle->ipa_info.exec_method      = exec_entry->method;
    out_bundle->ipa_info.has_executable   = true;

    rc = ipa_verify_payload_exec_binding(&out_bundle->ipa_info,
                                         out_bundle->cf_bundle_executable);
    if (rc != KIRA_IPA_OK) {
        kira_ipa_cd_index_free(&cd_index);
        kira_ipa_staged_bundle_free(out_bundle);
        return rc;
    }

    kira_ipa_cd_index_free(&cd_index);

    if (!alloc_huge_stage_arena(
            out_bundle->ipa_info.exec_uncomp_size > 0U
                ? (size_t)out_bundle->ipa_info.exec_uncomp_size
                : 1U,
            &out_bundle->exec_arena, &exec_cap)) {
        kira_ipa_staged_bundle_free(out_bundle);
        return KIRA_IPA_ERR_OOM;
    }

    rc = kira_ipa_extract_executable(
             ipa_buf, ipa_len, &out_bundle->ipa_info,
             (uint8_t *)out_bundle->exec_arena.ptr,
             exec_cap,
             &out_bundle->exec_len,
             inflate_cb, user_ctx,
             &out_bundle->macho_info);
    if (rc != KIRA_IPA_OK) {
        kira_ipa_staged_bundle_free(out_bundle);
        return rc;
    }

    (void)ipa_proof_log_append(&proof_log, KIRA_IPA_PROOF_EVT_EXEC, KIRA_IPA_OK,
                               (uint64_t)out_bundle->exec_len,
                               ipa_fnv1a64_bytes((const uint8_t *)out_bundle->exec_arena.ptr,
                                                 out_bundle->exec_len));
    (void)ipa_proof_log_append(
        &proof_log, KIRA_IPA_PROOF_EVT_CODESIG,
        (out_bundle->macho_info.has_code_signature || has_code_res) ? KIRA_IPA_OK : 1,
        (uint64_t)out_bundle->macho_info.codesig_datasize,
        ((uint64_t)(out_bundle->macho_info.has_code_signature ? 1U : 0U) << 2) |
        ((uint64_t)(has_cs_dir ? 1U : 0U) << 1) |
        (uint64_t)(has_code_res ? 1U : 0U));

    if (!ipa_int8_risk_guard_allows(0U, KIRA_IPA_RISK_THRESHOLD_DEFAULT) ||
        !ipa_proof_log_append(&proof_log, KIRA_IPA_PROOF_EVT_RISK, KIRA_IPA_OK,
                              0ULL, (uint64_t)KIRA_IPA_RISK_THRESHOLD_DEFAULT) ||
        !ipa_proof_log_verify(&proof_log, manifest_digest)) {
        kira_ipa_staged_bundle_free(out_bundle);
        return KIRA_IPA_ERR_BAD_ZIP;
    }

    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_staged_bundle_free
 *   requires:   none (handles NULL safely).
 *   ensures:    releases plist_arena and exec_arena via kira_huge_free and zeroes bundle.
 *   terminates: O(1)
 *   effects:    unmaps/frees bundle arenas.
 */
void kira_ipa_staged_bundle_free(kira_ipa_staged_bundle_t *bundle) {
    if (!bundle) {
        return;
    }
    kira_huge_free(&bundle->plist_arena);
    kira_huge_free(&bundle->exec_arena);
    memset(bundle, 0, sizeof(*bundle));
}

/*
 * Contract: cpu_to_arch_flag
 *   requires:   none.
 *   ensures:    maps Mach-O CPU_TYPE_* to KIRA_IPA_ARCH_* bitflag.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t cpu_to_arch_flag(uint32_t cputype) {
    switch (cputype) {
        case KIRA_IPA_CPU_TYPE_ARM64:  return KIRA_IPA_ARCH_ARM64;
        case KIRA_IPA_CPU_TYPE_X86_64: return KIRA_IPA_ARCH_X86_64;
        case KIRA_IPA_CPU_TYPE_ARM:    return KIRA_IPA_ARCH_ARM32;
        case KIRA_IPA_CPU_TYPE_X86:    return KIRA_IPA_ARCH_X86_32;
        default:                       return KIRA_IPA_ARCH_NONE;
    }
}

/*
 * Contract: inspect_macho_slice
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    parses 32/64-bit Mach-O header and load commands up to ncmds,
 *               populating *out; fails closed on FairPlay cryptid != 0.
 *   terminates: bounded by ncmds <= KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    writes *out.
 */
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

    if (!buf || !out) {
        return KIRA_IPA_ERR_ARGS;
    }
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
    cmd_align = is_64 ? 8U : 4U;
    if (ncmds > KIRA_IPA_MAX_LOAD_CMDS || (size_t)sizeofcmds > len - hdr_size) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }
    if ((ncmds == 0U && sizeofcmds != 0U) ||
        (sizeofcmds % cmd_align) != 0U ||
        ((uint64_t)ncmds * 8ULL) > (uint64_t)sizeofcmds) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }

    aflag = cpu_to_arch_flag(cputype);
    out->arch_flags |= aflag;
    if (out->primary_arch == KIRA_IPA_ARCH_NONE) {
        out->primary_arch = aflag;
    }
    out->slice_count++;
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
    if (off != hdr_size + (size_t)sizeofcmds) {
        return KIRA_IPA_ERR_MACHO_INVALID;
    }

    out->valid_macho = true;
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_inspect_macho
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    inspects thin or Universal Fat Mach-O binary, rejecting overlapping
 *               slices and failing closed on FairPlay cryptid != 0.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    writes *out.
 */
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

/*
 * Contract: extract_entitlements_from_slice
 *   requires:   slice != NULL, out_plist != NULL, out_len != NULL.
 *   ensures:    locates CSSLOT_ENTITLEMENTS (0x5 / 0xFADE7171) inside LC_CODE_SIGNATURE
 *               SuperBlob and outputs zero-copy pointer/length.
 *   terminates: bounded by KIRA_IPA_CS_MAX_BLOBS.
 *   effects:    writes *out_plist and *out_len.
 */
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

    if (!slice || !out_plist || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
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

            if (slot_off < 12U + count * 8U || slot_off > sb_len || (sb_len - slot_off) < 8U) {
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

/*
 * Contract: kira_ipa_extract_entitlements
 *   requires:   macho_buf != NULL, out_plist != NULL, out_len != NULL.
 *   ensures:    extracts embedded entitlements plist from thin or Fat Mach-O.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_CS_MAX_BLOBS.
 *   effects:    writes *out_plist and *out_len.
 */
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

/*
 * Contract: kira_ipa_build_translation_plan
 *   requires:   macho != NULL, out_plan != NULL.
 *   ensures:    selects Native, FEX, or QEMU-user translator; fails closed on
 *               invalid Mach-O or FairPlay DRM (cryptid != 0).
 *   terminates: O(1)
 *   effects:    writes *out_plan.
 */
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

/*
 * Contract: inspect_codesig_from_slice
 *   requires:   slice != NULL, out_cs != NULL.
 *   ensures:    parses LC_CODE_SIGNATURE CS_SuperBlob, CS_CodeDirectory, entitlements,
 *               and CMS signature wrapper bounds; zeroes *out_cs on error.
 *   terminates: bounded by KIRA_IPA_MAX_LOAD_CMDS and KIRA_IPA_CS_MAX_BLOBS.
 *   effects:    writes *out_cs and optional *out_ent_plist / *out_ent_len.
 */
static int inspect_codesig_from_slice(const uint8_t *slice, size_t slice_len,
                                      bool check_cputype, uint32_t expected_cpu,
                                      kira_ipa_codesig_info_t *out_cs,
                                      const uint8_t **out_ent_plist,
                                      size_t *out_ent_len) {
    kira_ipa_macho_info_t mi;
    const uint8_t *sb;
    size_t sb_cap;
    uint32_t sb_magic;
    uint32_t sb_len;
    uint32_t count;
    uint32_t i;
    int rc;

    if (!slice || !out_cs) {
        return KIRA_IPA_ERR_ARGS;
    }
    memset(out_cs, 0, sizeof(*out_cs));
    if (out_ent_plist) {
        *out_ent_plist = NULL;
    }
    if (out_ent_len) {
        *out_ent_len = 0U;
    }

    memset(&mi, 0, sizeof(mi));
    rc = inspect_macho_slice(slice, slice_len, check_cputype, expected_cpu, &mi);
    if (rc != KIRA_IPA_OK && rc != KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED) {
        return rc;
    }
    if (!mi.has_code_signature) {
        return KIRA_IPA_ERR_BAD_CODESIG;
    }
    if ((size_t)mi.codesig_dataoff > slice_len ||
        (size_t)mi.codesig_datasize > slice_len - (size_t)mi.codesig_dataoff) {
        return KIRA_IPA_ERR_TRUNCATED;
    }
    if (mi.codesig_datasize < 12U) {
        return KIRA_IPA_ERR_BAD_CODESIG;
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
        return KIRA_IPA_ERR_BAD_CODESIG;
    }

    out_cs->has_superblob = true;
    out_cs->superblob_len = sb_len;
    out_cs->blob_count    = count;

    for (i = 0U; i < count; i++) {
        const uint8_t *idx = sb + 12U + (size_t)i * 8U;
        uint32_t slot_type = rd_be32(idx);
        uint32_t slot_off  = rd_be32(idx + 4U);
        const uint8_t *blob;
        uint32_t blob_magic;
        uint32_t blob_len;

        if (slot_off < 12U + count * 8U || slot_off > sb_len || (sb_len - slot_off) < 8U) {
            memset(out_cs, 0, sizeof(*out_cs));
            return KIRA_IPA_ERR_BAD_CODESIG;
        }
        blob = sb + (size_t)slot_off;
        blob_magic = rd_be32(blob);
        blob_len   = rd_be32(blob + 4U);
        if (blob_len < 8U || blob_len > (sb_len - slot_off)) {
            memset(out_cs, 0, sizeof(*out_cs));
            return KIRA_IPA_ERR_BAD_CODESIG;
        }

        if (slot_type == KIRA_IPA_CSSLOT_CODEDIRECTORY) {
            uint32_t ident_off;
            if (out_cs->has_code_directory ||
                blob_magic != KIRA_IPA_CSMAGIC_CODEDIRECTORY || blob_len < 44U) {
                memset(out_cs, 0, sizeof(*out_cs));
                return KIRA_IPA_ERR_BAD_CODESIG;
            }
            out_cs->has_code_directory = true;
            out_cs->cd_version    = rd_be32(blob + 8U);
            out_cs->cd_flags      = rd_be32(blob + 12U);
            ident_off             = rd_be32(blob + 20U);
            out_cs->cd_code_limit = rd_be32(blob + 32U);
            out_cs->cd_hash_size  = (uint32_t)blob[36U];
            out_cs->cd_hash_type  = (uint32_t)blob[37U];
            if (ident_off >= 44U && ident_off < blob_len) {
                size_t max_id = (size_t)(blob_len - ident_off);
                const uint8_t *nul = (const uint8_t *)memchr(blob + ident_off, '\0', max_id);
                size_t id_len = nul ? (size_t)(nul - (blob + ident_off)) : max_id;
                if (id_len >= sizeof(out_cs->signing_id)) {
                    id_len = sizeof(out_cs->signing_id) - 1U;
                }
                memcpy(out_cs->signing_id, blob + ident_off, id_len);
                out_cs->signing_id[id_len] = '\0';
            }
        } else if (slot_type == KIRA_IPA_CSSLOT_ENTITLEMENTS) {
            if (out_cs->has_entitlements ||
                blob_magic != KIRA_IPA_CSMAGIC_EMBEDDED_ENTITLEMENTS) {
                memset(out_cs, 0, sizeof(*out_cs));
                return KIRA_IPA_ERR_BAD_CODESIG;
            }
            out_cs->has_entitlements    = true;
            out_cs->entitlements_offset = mi.codesig_dataoff + slot_off + 8U;
            out_cs->entitlements_len    = blob_len - 8U;
            if (out_ent_plist) {
                *out_ent_plist = blob + 8U;
            }
            if (out_ent_len) {
                *out_ent_len = (size_t)(blob_len - 8U);
            }
        } else if (slot_type == KIRA_IPA_CSSLOT_SIGNATURESLOT) {
            if (out_cs->has_cms_signature ||
                blob_magic != KIRA_IPA_CSMAGIC_BLOBWRAPPER) {
                memset(out_cs, 0, sizeof(*out_cs));
                return KIRA_IPA_ERR_BAD_CODESIG;
            }
            out_cs->has_cms_signature = true;
        }
    }

    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_inspect_codesig
 *   requires:   macho_buf != NULL, out_cs != NULL.
 *   ensures:    parses LC_CODE_SIGNATURE SuperBlob from thin or Fat Mach-O;
 *               zeroes *out_cs on error.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_CS_MAX_BLOBS.
 *   effects:    writes *out_cs.
 */
int kira_ipa_inspect_codesig(const uint8_t *macho_buf, size_t macho_len,
                             kira_ipa_codesig_info_t *out_cs) {
    uint32_t magic_be;

    if (out_cs) {
        memset(out_cs, 0, sizeof(*out_cs));
    }
    if (!macho_buf || !out_cs) {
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

        for (i = 0U; i < nfat; i++) {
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
            for (j = 0U; j < i; j++) {
                if (u64_ranges_overlap(slice_off, slice_sz, seen_off[j], seen_sz[j])) {
                    return KIRA_IPA_ERR_MACHO_INVALID;
                }
            }
            seen_off[i] = slice_off;
            seen_sz[i]  = slice_sz;

            rc = inspect_codesig_from_slice(macho_buf + (size_t)slice_off,
                                            (size_t)slice_sz, true, fat_cpu,
                                            out_cs, NULL, NULL);
            if (rc == KIRA_IPA_OK) {
                return KIRA_IPA_OK;
            }
            if (rc != KIRA_IPA_ERR_BAD_CODESIG) {
                return rc;
            }
        }
        return KIRA_IPA_ERR_BAD_CODESIG;
    }

    return inspect_codesig_from_slice(macho_buf, macho_len, false, 0U,
                                      out_cs, NULL, NULL);
}

/*
 * Contract: kira_ipa_verify_codesig_with_hook
 *   requires:   macho_buf != NULL.
 *   ensures:    validates CodeSignature structure (if present) and invokes verify_cb
 *               with parsed metadata and optional entitlements plist.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_CS_MAX_BLOBS and verify_cb.
 *   effects:    writes *out_cs if non-NULL; invokes verify_cb if non-NULL.
 */
int kira_ipa_verify_codesig_with_hook(const uint8_t *macho_buf, size_t macho_len,
                                      kira_ipa_codesig_verify_fn verify_cb,
                                      void *user_ctx,
                                      kira_ipa_codesig_info_t *out_cs) {
    kira_ipa_codesig_info_t local_cs;
    const uint8_t *ent_plist = NULL;
    size_t ent_len = 0U;
    int rc;

    if (out_cs) {
        memset(out_cs, 0, sizeof(*out_cs));
    }
    if (!macho_buf) {
        return KIRA_IPA_ERR_ARGS;
    }

    rc = kira_ipa_inspect_codesig(macho_buf, macho_len, &local_cs);
    if (rc != KIRA_IPA_OK) {
        return rc;
    }
    if (local_cs.has_entitlements) {
        int ent_rc = kira_ipa_extract_entitlements(macho_buf, macho_len, &ent_plist, &ent_len);
        if (ent_rc != KIRA_IPA_OK) {
            return ent_rc;
        }
    }
    if (verify_cb) {
        int hook_rc = verify_cb(macho_buf, macho_len, &local_cs, ent_plist, ent_len, user_ctx);
        if (hook_rc != KIRA_IPA_OK) {
            return (hook_rc < 0) ? hook_rc : KIRA_IPA_ERR_BAD_CODESIG;
        }
    }
    if (out_cs) {
        *out_cs = local_cs;
    }
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_setup_execution
 *   requires:   ipa_buf != NULL, out_bundle != NULL, out_plan != NULL.
 *   ensures:    stages bundle in 2 MiB MADV_HUGEPAGE arenas, validates Mach-O/FairPlay,
 *               runs optional CodeSignature/entitlements hook, and builds translation plan;
 *               frees arenas on failure.
 *   terminates: bounded by KIRA_IPA_MAX_CD_ENTRIES and KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    allocates arenas in *out_bundle; writes *out_cs (if non-NULL) and *out_plan.
 */
int kira_ipa_setup_execution(const uint8_t *ipa_buf, size_t ipa_len,
                             kira_ipa_host_arch_t host_arch,
                             bool prefer_fex,
                             kira_ipa_inflate_fn inflate_cb, void *inflate_ctx,
                             kira_ipa_codesig_verify_fn verify_cb, void *verify_ctx,
                             kira_ipa_staged_bundle_t *out_bundle,
                             kira_ipa_codesig_info_t *out_cs,
                             kira_ipa_translation_plan_t *out_plan) {
    kira_ipa_codesig_info_t local_cs;
    int rc;

    if (out_cs) {
        memset(out_cs, 0, sizeof(*out_cs));
    }
    if (out_plan) {
        memset(out_plan, 0, sizeof(*out_plan));
    }
    if (!ipa_buf || !out_bundle || !out_plan) {
        return KIRA_IPA_ERR_ARGS;
    }

    rc = kira_ipa_prepare_launch(ipa_buf, ipa_len, inflate_cb, inflate_ctx, out_bundle);
    if (rc != KIRA_IPA_OK) {
        return rc;
    }

    memset(&local_cs, 0, sizeof(local_cs));
    if (out_bundle->macho_info.has_code_signature) {
        rc = kira_ipa_verify_codesig_with_hook((const uint8_t *)out_bundle->exec_arena.ptr,
                                               out_bundle->exec_len,
                                               verify_cb, verify_ctx, &local_cs);
        if (rc != KIRA_IPA_OK) {
            kira_ipa_staged_bundle_free(out_bundle);
            return rc;
        }
        if (out_cs) {
            *out_cs = local_cs;
        }
    } else if (verify_cb) {
        rc = verify_cb((const uint8_t *)out_bundle->exec_arena.ptr,
                       out_bundle->exec_len, &local_cs, NULL, 0U, verify_ctx);
        if (rc != KIRA_IPA_OK) {
            kira_ipa_staged_bundle_free(out_bundle);
            return (rc < 0) ? rc : KIRA_IPA_ERR_BAD_CODESIG;
        }
    }

    rc = kira_ipa_build_translation_plan(&out_bundle->macho_info, host_arch, prefer_fex, out_plan);
    if (rc != KIRA_IPA_OK) {
        if (out_cs) {
            memset(out_cs, 0, sizeof(*out_cs));
        }
        kira_ipa_staged_bundle_free(out_bundle);
        return rc;
    }
    return KIRA_IPA_OK;
}

/*
 * Contract: wr_le16
 *   requires:   p != NULL with at least 2 writable bytes.
 *   ensures:    writes 16-bit little-endian v at p.
 *   terminates: O(1)
 *   effects:    writes p[0..1].
 */
static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: wr_le32
 *   requires:   p != NULL with at least 4 writable bytes.
 *   ensures:    writes 32-bit little-endian v at p.
 *   terminates: O(1)
 *   effects:    writes p[0..3].
 */
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: wr_be32
 *   requires:   p != NULL with at least 4 writable bytes.
 *   ensures:    writes 32-bit big-endian v at p.
 *   terminates: O(1)
 *   effects:    writes p[0..3].
 */
static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/*
 * Contract: wr_be64
 *   requires:   p != NULL with at least 8 writable bytes.
 *   ensures:    writes 64-bit big-endian v at p.
 *   terminates: O(1)
 *   effects:    writes p[0..7].
 */
static void wr_be64(uint8_t *p, uint64_t v) {
    wr_be32(p, (uint32_t)(v >> 32));
    wr_be32(p + 4U, (uint32_t)(v & 0xFFFFFFFFU));
}

/*
 * Contract: selftest_mock_inflate
 *   requires:   out_buf != NULL, out_written != NULL.
 *   ensures:    copies 5-byte expected payload from user_ctx into out_buf for selftest.
 *   terminates: O(1)
 *   effects:    writes out_buf[0..4] and *out_written.
 */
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

/*
 * Contract: kira_ipa_int8_anomaly_score
 *   requires:   none.
 *   ensures:    returns 0-float INT8 quantized anomaly score clamped to [0, 127].
 *   terminates: O(1)
 *   effects:    none (pure).
 */
static uint8_t kira_ipa_int8_anomaly_score(uint32_t zip_slip_probes,
                                           uint32_t zip_bomb_probes,
                                           uint32_t invalid_macho_probes,
                                           uint32_t sig_rejects) {
    uint64_t s = (uint64_t)(zip_slip_probes > 4U ? 4U : zip_slip_probes) * 32ULL +
                 (uint64_t)(zip_bomb_probes > 4U ? 4U : zip_bomb_probes) * 32ULL +
                 (uint64_t)(invalid_macho_probes > 8U ? 8U : invalid_macho_probes) * 16ULL +
                 (uint64_t)(sig_rejects > 6U ? 6U : sig_rejects) * 24ULL;
    return (s > 127ULL) ? 127U : (uint8_t)s;
}

/*
 * Contract: selftest_codesig_hook
 *   requires:   cs_info != NULL.
 *   ensures:    verifies CodeDirectory & signing_id match expected test policy.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int selftest_codesig_hook(const uint8_t *macho_buf, size_t macho_len,
                                 const kira_ipa_codesig_info_t *cs_info,
                                 const uint8_t *entitlements_plist,
                                 size_t entitlements_len,
                                 void *user_ctx) {
    const char *expected_id = (const char *)user_ctx;
    (void)macho_buf;
    (void)macho_len;
    (void)entitlements_plist;
    (void)entitlements_len;
    if (!cs_info || !cs_info->has_code_directory) {
        return KIRA_IPA_ERR_BAD_CODESIG;
    }
    if (expected_id && strcmp(cs_info->signing_id, expected_id) != 0) {
        return KIRA_IPA_ERR_BAD_CODESIG;
    }
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_selftest
 *   requires:   none.
 *   ensures:    runs self-tests for Zip-Slip, zip-bomb, hugepage CD indexing,
 *               Info.plist CFBundleExecutable (XML & bplist00), Mach-O & FairPlay,
 *               entitlements, CodeSignature hooks, >4 MiB hugepage arenas,
 *               translation planning, and kira_ipa_setup_execution;
 *               returns 0 on pass, negative on failure.
 *   terminates: O(1)
 *   effects:    allocates and frees temporary 2 MiB MADV_HUGEPAGE test arenas.
 */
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
        const uint8_t overlong_path[12] = {'P','a','y','/',0xC0U,0xAFU,'a','.','t','x','t','x'};
        if (kira_ipa_is_safe_entry(c1_path, sizeof(c1_path)) != 0) {
            return -20;
        }
        if (kira_ipa_is_safe_entry(overlong_path, sizeof(overlong_path)) != 0) {
            return -34;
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

        /* CS_SuperBlob at cs_off */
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
        wr_le32(zip + 20U, KIRA_IPA_EXTRACT_MAX_BYTES + 1U);
        wr_le32(zip + 24U, KIRA_IPA_EXTRACT_MAX_BYTES + 1U);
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

        /* Stored method-0 LFH */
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

        /* Zip-bomb ratio guard (>1024:1 Deflate expansion) */
        wr_le32(zip + 18U, 10U);
        wr_le32(zip + 22U, 32U * 1024U * 1024U);
        {
            uint8_t dummy_dst[1];
            if (kira_ipa_extract_entry(zip, off, 0U, 10U, 32U * 1024U * 1024U,
                                       dummy_dst, 32U * 1024U * 1024U, &out_len,
                                       NULL, NULL) != KIRA_IPA_ERR_ZIP_BOMB) {
                return -35;
            }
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

    /* 5. Info.plist CFBundleExecutable parsing (XML + bplist00 + traversal rejection) */
    {
        static const char xml_ok[] =
            "<?xml version=\"1.0\"?><plist><dict>"
            "<key>CFBundleIdentifier</key><string>org.kiraos.Demo</string>"
            "<key>CFBundleExecutable</key><string>DemoBin</string>"
            "</dict></plist>";
        static const char xml_bad[] =
            "<plist><dict><key>CFBundleExecutable</key><string>../Evil</string></dict></plist>";
        char exec_name[KIRA_IPA_APP_NAME_MAX];
        char bundle_id[KIRA_IPA_APP_NAME_MAX];
        uint8_t bplist[160];
        size_t bp_off;

        if (kira_ipa_parse_info_plist_executable(
                (const uint8_t *)xml_ok, sizeof(xml_ok) - 1U,
                exec_name, sizeof(exec_name),
                bundle_id, sizeof(bundle_id)) != KIRA_IPA_OK ||
            strcmp(exec_name, "DemoBin") != 0 ||
            strcmp(bundle_id, "org.kiraos.Demo") != 0) {
            return -36;
        }
        if (kira_ipa_parse_info_plist_executable(
                (const uint8_t *)xml_bad, sizeof(xml_bad) - 1U,
                exec_name, sizeof(exec_name), NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP) {
            return -37;
        }

        /* Minimal bplist00: root dict (1 pair) -> "CFBundleExecutable" : "BinApp" */
        memset(bplist, 0, sizeof(bplist));
        memcpy(bplist, "bplist00", 8U);
        bp_off = 8U;
        /* obj 0 at 8: dict count=1, k_ref=1, v_ref=2 */
        bplist[bp_off++] = 0xD1U;
        bplist[bp_off++] = 0x01U;
        bplist[bp_off++] = 0x02U;
        /* obj 1 at 11: ASCII string "CFBundleExecutable" (len 18 = 0x5F 0x10 18) */
        bplist[bp_off++] = 0x5FU;
        bplist[bp_off++] = 0x10U;
        bplist[bp_off++] = 18U;
        memcpy(bplist + bp_off, "CFBundleExecutable", 18U);
        bp_off += 18U;
        /* obj 2 at 32: ASCII string "BinApp" (len 6 = 0x56) */
        bplist[bp_off++] = 0x56U;
        memcpy(bplist + bp_off, "BinApp", 6U);
        bp_off += 6U;
        /* offset table at bp_off (39): 3 x 1-byte offsets: 8, 11, 32 */
        {
            size_t ot_off = bp_off;
            bplist[bp_off++] = 8U;
            bplist[bp_off++] = 11U;
            bplist[bp_off++] = 32U;
            /* 32-byte trailer */
            bplist[bp_off + 6U] = 1U; /* offset_int_size */
            bplist[bp_off + 7U] = 1U; /* object_ref_size */
            wr_be64(bplist + bp_off + 8U,  3ULL);
            wr_be64(bplist + bp_off + 16U, 0ULL);
            wr_be64(bplist + bp_off + 24U, (uint64_t)ot_off);
            bp_off += KIRA_IPA_BPLIST_TRAILER_SIZE;
        }
        if (kira_ipa_parse_info_plist_executable(
                bplist, bp_off, exec_name, sizeof(exec_name), NULL, 0U) != KIRA_IPA_OK ||
            strcmp(exec_name, "BinApp") != 0) {
            return -38;
        }
    }

    /* 6. End-to-end kira_ipa_prepare_launch with 2 MiB MADV_HUGEPAGE arenas */
    {
        static const char plist_xml[] =
            "<plist><dict>"
            "<key>CFBundleIdentifier</key><string>org.kiraos.LaunchTest</string>"
            "<key>CFBundleExecutable</key><string>LaunchBin</string>"
            "</dict></plist>";
        const char *n_plist = "Payload/LaunchTest.app/Info.plist";
        const char *n_exec  = "Payload/LaunchTest.app/LaunchBin";
        size_t lp = strlen(n_plist);
        size_t le = strlen(n_exec);
        size_t plen = sizeof(plist_xml) - 1U;
        uint8_t macho[56];
        uint8_t zip[512];
        size_t off = 0U;
        size_t lfh1_off;
        size_t lfh2_off;
        size_t cd_off;
        kira_ipa_staged_bundle_t bundle;

        memset(macho, 0, sizeof(macho));
        wr_le32(macho + 0,  KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(macho + 4,  KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(macho + 16, 1U);
        wr_le32(macho + 20, 24U);
        wr_le32(macho + 32, KIRA_IPA_LC_BUILD_VERSION);
        wr_le32(macho + 36, 24U);
        wr_le32(macho + 40, KIRA_IPA_PLATFORM_IOS);
        wr_le32(macho + 44, KIRA_IPA_IOS_VER(16, 0, 0));
        wr_le32(macho + 48, KIRA_IPA_IOS_VER(17, 0, 0));

        memset(zip, 0, sizeof(zip));
        /* LFH 1: Info.plist */
        lfh1_off = off;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
        wr_le32(zip + off + 18U, (uint32_t)plen);
        wr_le32(zip + off + 22U, (uint32_t)plen);
        wr_le16(zip + off + 26U, (uint16_t)lp);
        memcpy(zip + off + 30U, n_plist, lp);
        memcpy(zip + off + 30U + lp, plist_xml, plen);
        off += 30U + lp + plen;

        /* LFH 2: LaunchBin Mach-O */
        lfh2_off = off;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
        wr_le32(zip + off + 18U, (uint32_t)sizeof(macho));
        wr_le32(zip + off + 22U, (uint32_t)sizeof(macho));
        wr_le16(zip + off + 26U, (uint16_t)le);
        memcpy(zip + off + 30U, n_exec, le);
        memcpy(zip + off + 30U + le, macho, sizeof(macho));
        off += 30U + le + sizeof(macho);

        cd_off = off;
        /* CDFH 1 */
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le32(zip + off + 20U, (uint32_t)plen);
        wr_le32(zip + off + 24U, (uint32_t)plen);
        wr_le16(zip + off + 28U, (uint16_t)lp);
        wr_le32(zip + off + 42U, (uint32_t)lfh1_off);
        memcpy(zip + off + 46U, n_plist, lp);
        off += 46U + lp;

        /* CDFH 2 */
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le32(zip + off + 20U, (uint32_t)sizeof(macho));
        wr_le32(zip + off + 24U, (uint32_t)sizeof(macho));
        wr_le16(zip + off + 28U, (uint16_t)le);
        wr_le32(zip + off + 42U, (uint32_t)lfh2_off);
        memcpy(zip + off + 46U, n_exec, le);
        off += 46U + le;

        /* EOCD */
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip + off + 8U,  2U);
        wr_le16(zip + off + 10U, 2U);
        wr_le32(zip + off + 12U, (uint32_t)(off - cd_off));
        wr_le32(zip + off + 16U, (uint32_t)cd_off);
        off += 22U;

        if (kira_ipa_prepare_launch(zip, off, NULL, NULL, &bundle) != KIRA_IPA_OK) {
            return -39;
        }
        if (strcmp(bundle.cf_bundle_executable, "LaunchBin") != 0 ||
            strcmp(bundle.cf_bundle_identifier, "org.kiraos.LaunchTest") != 0 ||
            bundle.plist_len != plen ||
            bundle.exec_len != sizeof(macho) ||
            !bundle.macho_info.valid_macho ||
            bundle.macho_info.build_platform != KIRA_IPA_PLATFORM_IOS ||
            bundle.exec_arena.mapped_len < KIRA_HUGEPAGE_SIZE) {
            kira_ipa_staged_bundle_free(&bundle);
            return -40;
        }
        kira_ipa_staged_bundle_free(&bundle);
    }

    /* 7. Overlong 3-byte UTF-8 path rejection & >4 MiB 2 MiB-aligned hugepage arena */
    {
        const uint8_t overlong3[10] = {'P','a','y','/',0xE0U,0x80U,0xAFU,'a','b','c'};
        kira_huge_buf_t arena5m;
        size_t cap5m = 0U;
        if (kira_ipa_is_safe_entry(overlong3, sizeof(overlong3)) != 0) {
            return -42;
        }
        if (!alloc_huge_stage_arena(5U * 1024U * 1024U, &arena5m, &cap5m) ||
            cap5m < 6U * 1024U * 1024U) {
            kira_huge_free(&arena5m);
            return -43;
        }
        kira_huge_free(&arena5m);
    }

    /* 8. CodeSignature CodeDirectory + verification hook + kira_ipa_setup_execution */
    {
        static const char plist_xml[] =
            "<plist><dict>"
            "<key>CFBundleIdentifier</key><string>org.kiraos.SignedApp</string>"
            "<key>CFBundleExecutable</key><string>SignedBin</string>"
            "</dict></plist>";
        static const char ent_xml[] = "<plist><dict><key>get-task-allow</key><false/></dict></plist>";
        static const char sign_id[] = "org.kiraos.SignedApp";
        const char *n_plist = "Payload/SignedApp.app/Info.plist";
        const char *n_exec  = "Payload/SignedApp.app/SignedBin";
        size_t lp = strlen(n_plist);
        size_t le = strlen(n_exec);
        size_t plen = sizeof(plist_xml) - 1U;
        size_t ent_len = sizeof(ent_xml) - 1U;
        size_t sid_len = sizeof(sign_id);
        uint8_t macho[256];
        uint8_t zip[1024];
        size_t cs_off = 72U;
        size_t cd_rel = 28U;
        size_t cd_len = 44U + sid_len;
        size_t ent_rel = cd_rel + cd_len;
        size_t ent_blob_len = 8U + ent_len;
        size_t sb_len = ent_rel + ent_blob_len;
        size_t macho_len = cs_off + sb_len;
        size_t off = 0U;
        size_t lfh1_off, lfh2_off, cd_off;
        kira_ipa_staged_bundle_t bundle;
        kira_ipa_codesig_info_t cs_info;
        kira_ipa_translation_plan_t plan;

        memset(macho, 0, sizeof(macho));
        wr_le32(macho + 0,  KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(macho + 4,  KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(macho + 16, 2U);
        wr_le32(macho + 20, 40U);
        wr_le32(macho + 32, KIRA_IPA_LC_BUILD_VERSION);
        wr_le32(macho + 36, 24U);
        wr_le32(macho + 40, KIRA_IPA_PLATFORM_IOS);
        wr_le32(macho + 44, KIRA_IPA_IOS_VER(16, 0, 0));
        wr_le32(macho + 48, KIRA_IPA_IOS_VER(17, 0, 0));
        wr_le32(macho + 56, KIRA_IPA_LC_CODE_SIGNATURE);
        wr_le32(macho + 60, 16U);
        wr_le32(macho + 64, (uint32_t)cs_off);
        wr_le32(macho + 68, (uint32_t)sb_len);
        wr_be32(macho + cs_off + 0U,  KIRA_IPA_CSMAGIC_EMBEDDED_SIGNATURE);
        wr_be32(macho + cs_off + 4U,  (uint32_t)sb_len);
        wr_be32(macho + cs_off + 8U,  2U);
        wr_be32(macho + cs_off + 12U, KIRA_IPA_CSSLOT_CODEDIRECTORY);
        wr_be32(macho + cs_off + 16U, (uint32_t)cd_rel);
        wr_be32(macho + cs_off + 20U, KIRA_IPA_CSSLOT_ENTITLEMENTS);
        wr_be32(macho + cs_off + 24U, (uint32_t)ent_rel);
        wr_be32(macho + cs_off + cd_rel + 0U,  KIRA_IPA_CSMAGIC_CODEDIRECTORY);
        wr_be32(macho + cs_off + cd_rel + 4U,  (uint32_t)cd_len);
        wr_be32(macho + cs_off + cd_rel + 8U,  0x00020400U);
        wr_be32(macho + cs_off + cd_rel + 20U, 44U);
        wr_be32(macho + cs_off + cd_rel + 32U, (uint32_t)cs_off);
        macho[cs_off + cd_rel + 36U] = 32U;
        macho[cs_off + cd_rel + 37U] = 2U;
        memcpy(macho + cs_off + cd_rel + 44U, sign_id, sid_len);
        wr_be32(macho + cs_off + ent_rel + 0U, KIRA_IPA_CSMAGIC_EMBEDDED_ENTITLEMENTS);
        wr_be32(macho + cs_off + ent_rel + 4U, (uint32_t)ent_blob_len);
        memcpy(macho + cs_off + ent_rel + 8U, ent_xml, ent_len);

        memset(zip, 0, sizeof(zip));
        lfh1_off = off;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
        wr_le32(zip + off + 18U, (uint32_t)plen);
        wr_le32(zip + off + 22U, (uint32_t)plen);
        wr_le16(zip + off + 26U, (uint16_t)lp);
        memcpy(zip + off + 30U, n_plist, lp);
        memcpy(zip + off + 30U + lp, plist_xml, plen);
        off += 30U + lp + plen;
        lfh2_off = off;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
        wr_le32(zip + off + 18U, (uint32_t)macho_len);
        wr_le32(zip + off + 22U, (uint32_t)macho_len);
        wr_le16(zip + off + 26U, (uint16_t)le);
        memcpy(zip + off + 30U, n_exec, le);
        memcpy(zip + off + 30U + le, macho, macho_len);
        off += 30U + le + macho_len;
        cd_off = off;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le32(zip + off + 20U, (uint32_t)plen);
        wr_le32(zip + off + 24U, (uint32_t)plen);
        wr_le16(zip + off + 28U, (uint16_t)lp);
        wr_le32(zip + off + 42U, (uint32_t)lfh1_off);
        memcpy(zip + off + 46U, n_plist, lp);
        off += 46U + lp;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le32(zip + off + 20U, (uint32_t)macho_len);
        wr_le32(zip + off + 24U, (uint32_t)macho_len);
        wr_le16(zip + off + 28U, (uint16_t)le);
        wr_le32(zip + off + 42U, (uint32_t)lfh2_off);
        memcpy(zip + off + 46U, n_exec, le);
        off += 46U + le;
        wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip + off + 8U,  2U);
        wr_le16(zip + off + 10U, 2U);
        wr_le32(zip + off + 12U, (uint32_t)(off - cd_off));
        wr_le32(zip + off + 16U, (uint32_t)cd_off);
        off += 22U;

        if (kira_ipa_setup_execution(zip, off, KIRA_IPA_HOST_X86_64, true,
                                     NULL, NULL,
                                     selftest_codesig_hook, (void *)sign_id,
                                     &bundle, &cs_info, &plan) != KIRA_IPA_OK) {
            return -44;
        }
        if (!cs_info.has_code_directory || !cs_info.has_entitlements ||
            strcmp(cs_info.signing_id, sign_id) != 0 ||
            plan.translator != KIRA_IPA_TRANS_QEMU_USER) {
            kira_ipa_staged_bundle_free(&bundle);
            return -45;
        }
        kira_ipa_staged_bundle_free(&bundle);

        if (kira_ipa_setup_execution(zip, off, KIRA_IPA_HOST_X86_64, true,
                                     NULL, NULL,
                                     selftest_codesig_hook, (void *)"org.kiraos.Wrong",
                                     &bundle, &cs_info, &plan) != KIRA_IPA_ERR_BAD_CODESIG) {
            kira_ipa_staged_bundle_free(&bundle);
            return -46;
        }
    }

    if (kira_ipa_int8_anomaly_score(0U, 0U, 0U, 0U) != 0U ||
        kira_ipa_int8_anomaly_score(1U, 1U, 1U, 1U) == 0U ||
        kira_ipa_int8_anomaly_score(50U, 50U, 50U, 50U) != 127U) {
        return -41;
    }

    /* 9. >4 MiB metadata accumulation, 2 MiB HugePage alignment, traversal,
     *    duplicate normalized path rejection, and deterministic FNV-1a-64 digest */
    {
        uint64_t total_sz = 0ULL;
        uint64_t digest_a = 0ULL;
        uint64_t digest_b = 0ULL;
        kira_huge_buf_t stage_buf;
        kira_huge_buf_t bad_align;
        size_t stage_cap = 0U;
        uint8_t dummy_byte = 0U;
        const uint8_t nul_path[18] = {'P','a','y','l','o','a','d','/','A','.','a','p','p','/','x','\0','y','z'};
        const uint8_t ctl_path[17] = {'P','a','y','l','o','a','d','/','A','.','a','p','p','/','x',0x1FU,'y'};

        /* >4 MiB payload metadata succeeds with no 4 MiB artificial cap */
        if (!ipa_accum_uncomp_size(0ULL, 6ULL * 1024ULL * 1024ULL, 1024U, &total_sz) ||
            total_sz != 6ULL * 1024ULL * 1024ULL) {
            return -47;
        }
        /* Subtraction-safe overflow rejection */
        if (ipa_accum_uncomp_size(UINT64_MAX - 10ULL, 20ULL, 1024U, &total_sz)) {
            return -48;
        }

        /* 2 MiB HugePage staging alignment positive & negative checks */
        if (!alloc_huge_stage_arena(5U * 1024U * 1024U, &stage_buf, &stage_cap) ||
            !ipa_staging_is_hugepage_aligned(&stage_buf, 5U * 1024U * 1024U)) {
            kira_huge_free(&stage_buf);
            return -49;
        }
        kira_huge_free(&stage_buf);
        memset(&bad_align, 0, sizeof(bad_align));
        bad_align.ptr = &dummy_byte;
        bad_align.mapped_len = KIRA_HUGEPAGE_SIZE;
        if (ipa_staging_is_hugepage_aligned(&bad_align, KIRA_HUGEPAGE_SIZE)) {
            return -50;
        }

        /* Traversal, leading '/', NUL, and control byte rejection */
        if (!kira_ipa_is_safe_entry((const uint8_t *)"Payload/Demo.app/Info.plist", 27U) ||
            kira_ipa_is_safe_entry((const uint8_t *)"Payload/Demo.app/../escape", 26U) ||
            kira_ipa_is_safe_entry((const uint8_t *)"/Payload/Demo.app/Info.plist", 28U) ||
            kira_ipa_is_safe_entry(nul_path, sizeof(nul_path)) ||
            kira_ipa_is_safe_entry(ctl_path, sizeof(ctl_path))) {
            return -51;
        }

        /* Normalized path equivalence ("dir/" == "dir") */
        if (!ipa_path_equal_normalized((const uint8_t *)"Payload/Demo.app/dir/", 21U,
                                       (const uint8_t *)"Payload/Demo.app/dir", 20U)) {
            return -52;
        }

        /* Duplicate normalized path rejection & deterministic FNV-1a-64 digest */
        {
            const char *n_plist = "Payload/Demo.app/Info.plist";
            const char *n_exec  = "Payload/Demo.app/Demo";
            const char *n_dup   = "Payload/Demo.app/res.dat";
            size_t lp = strlen(n_plist);
            size_t le = strlen(n_exec);
            size_t ld = strlen(n_dup);
            uint8_t zip[1024];
            size_t off = 0U;
            size_t lfh1, lfh2, lfh3, cd_off;
            kira_ipa_info_t info;
            kira_ipa_cd_index_t idx;

            /* Valid archive for deterministic digest */
            memset(zip, 0, sizeof(zip));
            lfh1 = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
            wr_le16(zip + off + 26U, (uint16_t)lp);
            memcpy(zip + off + 30U, n_plist, lp);
            off += 30U + lp;
            lfh2 = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
            wr_le16(zip + off + 26U, (uint16_t)le);
            memcpy(zip + off + 30U, n_exec, le);
            off += 30U + le;
            cd_off = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
            wr_le16(zip + off + 28U, (uint16_t)lp);
            wr_le32(zip + off + 42U, (uint32_t)lfh1);
            memcpy(zip + off + 46U, n_plist, lp);
            off += 46U + lp;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
            wr_le16(zip + off + 28U, (uint16_t)le);
            wr_le32(zip + off + 42U, (uint32_t)lfh2);
            memcpy(zip + off + 46U, n_exec, le);
            off += 46U + le;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
            wr_le16(zip + off + 8U,  2U);
            wr_le16(zip + off + 10U, 2U);
            wr_le32(zip + off + 12U, (uint32_t)(off - cd_off));
            wr_le32(zip + off + 16U, (uint32_t)cd_off);
            off += 22U;

            if (kira_ipa_scan_buffer_indexed(zip, off, &info, &idx) != KIRA_IPA_OK) {
                return -53;
            }
            if (ipa_bundle_manifest_digest(zip, off, &idx, &digest_a) != KIRA_IPA_OK ||
                ipa_bundle_manifest_digest(zip, off, &idx, &digest_b) != KIRA_IPA_OK ||
                digest_a == 0ULL || digest_a != digest_b ||
                ipa_bundle_manifest_digest(NULL, off, &idx, &digest_a) != KIRA_IPA_ERR_ARGS) {
                kira_ipa_cd_index_free(&idx);
                return -54;
            }
            {
                kira_ipa_cd_index_t bad_idx;
                const kira_ipa_cd_entry_t *found = NULL;
                memset(&bad_idx, 0, sizeof(bad_idx));
                bad_idx.count = 1U;
                if (kira_ipa_find_cd_entry(zip, off, &bad_idx, n_plist, &found) != KIRA_IPA_ERR_ARGS ||
                    found != NULL) {
                    kira_ipa_cd_index_free(&idx);
                    return -56;
                }
            }
            kira_ipa_cd_index_free(&idx);

            /* Archive with duplicate entry path must be rejected */
            memset(zip, 0, sizeof(zip));
            off = 0U;
            lfh1 = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
            wr_le16(zip + off + 26U, (uint16_t)lp);
            memcpy(zip + off + 30U, n_plist, lp);
            off += 30U + lp;
            lfh2 = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
            wr_le16(zip + off + 26U, (uint16_t)ld);
            memcpy(zip + off + 30U, n_dup, ld);
            off += 30U + ld;
            lfh3 = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_LFH);
            wr_le16(zip + off + 26U, (uint16_t)ld);
            memcpy(zip + off + 30U, n_dup, ld);
            off += 30U + ld;
            cd_off = off;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
            wr_le16(zip + off + 28U, (uint16_t)lp);
            wr_le32(zip + off + 42U, (uint32_t)lfh1);
            memcpy(zip + off + 46U, n_plist, lp);
            off += 46U + lp;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
            wr_le16(zip + off + 28U, (uint16_t)ld);
            wr_le32(zip + off + 42U, (uint32_t)lfh2);
            memcpy(zip + off + 46U, n_dup, ld);
            off += 46U + ld;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_CDFH);
            wr_le16(zip + off + 28U, (uint16_t)ld);
            wr_le32(zip + off + 42U, (uint32_t)lfh3);
            memcpy(zip + off + 46U, n_dup, ld);
            off += 46U + ld;
            wr_le32(zip + off, KIRA_IPA_ZIP_SIG_EOCD);
            wr_le16(zip + off + 8U,  3U);
            wr_le16(zip + off + 10U, 3U);
            wr_le32(zip + off + 12U, (uint32_t)(off - cd_off));
            wr_le32(zip + off + 16U, (uint32_t)cd_off);
            off += 22U;

            if (kira_ipa_scan_buffer(zip, off, &info) != KIRA_IPA_ERR_BAD_ZIP) {
                return -55;
            }
        }
    }

    /* 10. UTF-8 continuation hygiene, zero-comp Deflate guard, and 2 MiB tier teardown */
    {
        const uint8_t valid_utf8[] = {'P','a','y','l','o','a','d','/','A','.','a','p','p','/',0xC3U,0xA9U};
        const uint8_t stray_cont[] = {'P','a','y','l','o','a','d','/','A','.','a','p','p','/',0x80U,'x'};
        kira_huge_buf_t tier_buf;
        size_t tier_cap = 0U;

        if (kira_ipa_is_safe_entry(valid_utf8, sizeof(valid_utf8)) != 1 ||
            kira_ipa_is_safe_entry(stray_cont, sizeof(stray_cont)) != 0) {
            return -57;
        }
        if (!is_zip_bomb_entry(8U, 0U, 16U, 64U) ||
            is_zip_bomb_entry(8U, 0U, 0U, 64U)) {
            return -58;
        }
        if (!alloc_huge_stage_arena(KIRA_HUGEPAGE_SIZE, &tier_buf, &tier_cap) ||
            tier_cap < KIRA_HUGEPAGE_SIZE ||
            !ipa_staging_is_hugepage_aligned(&tier_buf, KIRA_HUGEPAGE_SIZE)) {
            kira_huge_free(&tier_buf);
            return -59;
        }
        kira_huge_free(&tier_buf);
        if (tier_buf.ptr != NULL || tier_buf.mapped_len != 0U) {
            return -60;
        }
    }

    /* 11. _CodeSignature/CodeResources presence, 0-float INT8 risk guard,
     *     and hash-chained staging proof log (tamper + overflow checks) */
    {
        static const char cs_path[] = "Payload/App.app/_CodeSignature/CodeResources";
        const size_t cs_len = sizeof(cs_path) - 1U;
        kira_ipa_cd_entry_t fake_ce;
        kira_ipa_cd_index_t fake_idx;
        kira_ipa_staged_bundle_t fake_bundle;
        bool has_cr = false;
        ipa_proof_log_t plog;
        const uint64_t seed = 0x123456789ABCDEF0ULL;
        uint32_t k;

        /* 0-float INT8 risk guard */
        if (!ipa_int8_risk_guard_allows(0U, KIRA_IPA_RISK_THRESHOLD_DEFAULT) ||
            !ipa_int8_risk_guard_allows(KIRA_IPA_RISK_THRESHOLD_DEFAULT, KIRA_IPA_RISK_THRESHOLD_DEFAULT) ||
            ipa_int8_risk_guard_allows((uint8_t)(KIRA_IPA_RISK_THRESHOLD_DEFAULT + 1U),
                                       KIRA_IPA_RISK_THRESHOLD_DEFAULT) ||
            ipa_int8_risk_guard_allows(128U, 128U)) {
            return -61;
        }

        /* _CodeSignature/CodeResources presence verification */
        memset(&fake_ce, 0, sizeof(fake_ce));
        fake_ce.name_offset = 0U;
        fake_ce.name_len = (uint16_t)cs_len;
        fake_ce.is_dir = false;
        memset(&fake_idx, 0, sizeof(fake_idx));
        fake_idx.entries = &fake_ce;
        fake_idx.count = 1U;
        fake_idx.capacity = 1U;

        memset(&fake_bundle, 0, sizeof(fake_bundle));
        copy_str(fake_bundle.ipa_info.app_name, sizeof(fake_bundle.ipa_info.app_name), "App");
        fake_bundle.ipa_info.has_info_plist = true;
        fake_bundle.ipa_info.has_executable = true;
        fake_bundle.plist_len = 16U;
        fake_bundle.exec_len = 64U;
        fake_bundle.macho_info.valid_macho = true;
        fake_bundle.macho_info.has_code_signature = false;

        if (!ipa_has_bundle_codesign_dir((const uint8_t *)cs_path, cs_len,
                                         &fake_idx, "App", &has_cr) || !has_cr) {
            return -62;
        }
        if (ipa_verify_bundle_codesign_presence((const uint8_t *)cs_path, cs_len,
                                                &fake_idx, &fake_bundle) != KIRA_IPA_OK) {
            return -63;
        }
        /* Absent CodeResources & absent LC_CODE_SIGNATURE must fail closed */
        fake_idx.count = 0U;
        if (ipa_verify_bundle_codesign_presence((const uint8_t *)cs_path, cs_len,
                                                &fake_idx, &fake_bundle) != KIRA_IPA_ERR_BAD_CODESIG) {
            return -64;
        }
        /* Embedded LC_CODE_SIGNATURE satisfies verification without dir entry */
        fake_bundle.macho_info.has_code_signature = true;
        if (ipa_verify_bundle_codesign_presence((const uint8_t *)cs_path, cs_len,
                                                &fake_idx, &fake_bundle) != KIRA_IPA_OK) {
            return -65;
        }

        /* Hash-chained staging proof log: valid chain, tamper, and overflow */
        ipa_proof_log_init(&plog, seed);
        if (!ipa_proof_log_verify(&plog, seed) ||
            !ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_SCAN, KIRA_IPA_OK, 512ULL, 1ULL) ||
            !ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_PLIST, KIRA_IPA_OK, 64ULL, 2ULL) ||
            !ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_EXEC, KIRA_IPA_OK, 256ULL, 3ULL) ||
            !ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_CODESIG, KIRA_IPA_OK, 128ULL, 4ULL) ||
            !ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_RISK, KIRA_IPA_OK, 0ULL, 5ULL) ||
            !ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_PLAN, KIRA_IPA_OK, 0ULL, 6ULL) ||
            !ipa_proof_log_verify(&plog, seed) ||
            ipa_proof_log_verify(&plog, seed ^ 1ULL)) {
            return -66;
        }
        /* Single-bit tamper must break verification */
        plog.entries[2].byte_count ^= 1ULL;
        if (ipa_proof_log_verify(&plog, seed)) {
            return -67;
        }
        plog.entries[2].byte_count ^= 1ULL;
        if (!ipa_proof_log_verify(&plog, seed)) {
            return -68;
        }
        /* Overflow past KIRA_IPA_PROOF_LOG_CAP must fail closed */
        for (k = plog.count; k < KIRA_IPA_PROOF_LOG_CAP; k++) {
            if (!ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_PLAN, KIRA_IPA_OK, 0ULL, (uint64_t)k)) {
                return -69;
            }
        }
        if (ipa_proof_log_append(&plog, KIRA_IPA_PROOF_EVT_PLAN, KIRA_IPA_OK, 0ULL, 99ULL) ||
            ipa_proof_log_verify(&plog, seed)) {
            return -70;
        }
    }

    /* 12. Hardened 2 MiB extraction-plan arena: valid layout, zip-slip, symlink,
     *     zip-bomb ratio, and missing app executable checks */
    {
        uint8_t zip_buf[1024];
        uint8_t macho_hdr[32];
        static const char plist_name[] = "Payload/Plan.app/Info.plist";
        static const char exec_name[]  = "Payload/Plan.app/Plan";
        static const char slip_name[]  = "Payload/Plan.app/../evil";
        static const char plist_body[] = "<plist><dict/></plist>";
        const size_t plist_nlen = sizeof(plist_name) - 1U;
        const size_t exec_nlen  = sizeof(exec_name) - 1U;
        const size_t slip_nlen  = sizeof(slip_name) - 1U;
        const size_t plist_blen = sizeof(plist_body) - 1U;
        size_t off;
        size_t cd_off;
        size_t cd_sz;
        size_t lfh_plist_off;
        size_t lfh_exec_off;
        size_t cd_exec_off;
        ipa_extract_plan_t plan;

        memset(macho_hdr, 0, sizeof(macho_hdr));
        wr_le32(macho_hdr + 0U, KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(macho_hdr + 4U, KIRA_IPA_CPU_TYPE_ARM64);

        /* Build valid 2-entry stored .ipa buffer */
        memset(zip_buf, 0, sizeof(zip_buf));
        off = 0U;
        lfh_plist_off = off;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_LFH);
        wr_le32(zip_buf + off + 18U, (uint32_t)plist_blen);
        wr_le32(zip_buf + off + 22U, (uint32_t)plist_blen);
        wr_le16(zip_buf + off + 26U, (uint16_t)plist_nlen);
        memcpy(zip_buf + off + 30U, plist_name, plist_nlen);
        memcpy(zip_buf + off + 30U + plist_nlen, plist_body, plist_blen);
        off += 30U + plist_nlen + plist_blen;

        lfh_exec_off = off;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_LFH);
        wr_le32(zip_buf + off + 18U, (uint32_t)sizeof(macho_hdr));
        wr_le32(zip_buf + off + 22U, (uint32_t)sizeof(macho_hdr));
        wr_le16(zip_buf + off + 26U, (uint16_t)exec_nlen);
        memcpy(zip_buf + off + 30U, exec_name, exec_nlen);
        memcpy(zip_buf + off + 30U + exec_nlen, macho_hdr, sizeof(macho_hdr));
        off += 30U + exec_nlen + sizeof(macho_hdr);

        cd_off = off;
        /* CDFH 0: Info.plist */
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip_buf + off + 4U, (uint16_t)(3U << 8));
        wr_le32(zip_buf + off + 20U, (uint32_t)plist_blen);
        wr_le32(zip_buf + off + 24U, (uint32_t)plist_blen);
        wr_le16(zip_buf + off + 28U, (uint16_t)plist_nlen);
        wr_le32(zip_buf + off + 38U, 0x81A40000U);
        wr_le32(zip_buf + off + 42U, (uint32_t)lfh_plist_off);
        memcpy(zip_buf + off + 46U, plist_name, plist_nlen);
        off += 46U + plist_nlen;

        /* CDFH 1: Mach-O executable */
        cd_exec_off = off;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip_buf + off + 4U, (uint16_t)(3U << 8));
        wr_le32(zip_buf + off + 20U, (uint32_t)sizeof(macho_hdr));
        wr_le32(zip_buf + off + 24U, (uint32_t)sizeof(macho_hdr));
        wr_le16(zip_buf + off + 28U, (uint16_t)exec_nlen);
        wr_le32(zip_buf + off + 38U, 0x81ED0000U);
        wr_le32(zip_buf + off + 42U, (uint32_t)lfh_exec_off);
        memcpy(zip_buf + off + 46U, exec_name, exec_nlen);
        off += 46U + exec_nlen;

        cd_sz = off - cd_off;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip_buf + off + 8U, 2U);
        wr_le16(zip_buf + off + 10U, 2U);
        wr_le32(zip_buf + off + 12U, (uint32_t)cd_sz);
        wr_le32(zip_buf + off + 16U, (uint32_t)cd_off);
        off += 22U;

        /* Positive case: valid layout plan backed by 2 MiB HugePage arena */
        if (ipa_build_extract_plan(zip_buf, off, &plan) != KIRA_IPA_OK ||
            plan.count != 2U || !plan.has_info_plist || !plan.has_executable ||
            !plan.has_valid_macho || plan.plan_digest == 0ULL ||
            strcmp(plan.app_name, "Plan") != 0 ||
            !ipa_staging_is_hugepage_aligned(&plan.arena, KIRA_HUGEPAGE_SIZE)) {
            ipa_extract_plan_free(&plan);
            return -71;
        }
        ipa_extract_plan_free(&plan);
        if (plan.arena.ptr != NULL || plan.count != 0U) {
            return -72;
        }

        /* Negative case: symlink external attribute (0xA000) must fail closed */
        wr_le32(zip_buf + cd_exec_off + 38U, 0xA1FF0000U);
        if (ipa_build_extract_plan(zip_buf, off, &plan) != KIRA_IPA_ERR_ZIP_SLIP ||
            plan.arena.ptr != NULL || plan.count != 0U) {
            ipa_extract_plan_free(&plan);
            return -73;
        }
        wr_le32(zip_buf + cd_exec_off + 38U, 0x81ED0000U);

        /* Negative case: zip-bomb compression ratio must fail closed */
        wr_le16(zip_buf + cd_exec_off + 10U, 8U);
        wr_le32(zip_buf + cd_exec_off + 20U, 32U);
        wr_le32(zip_buf + cd_exec_off + 24U, 16U * 1024U * 1024U);
        if (ipa_build_extract_plan(zip_buf, off, &plan) != KIRA_IPA_ERR_ZIP_BOMB ||
            plan.arena.ptr != NULL || plan.count != 0U) {
            ipa_extract_plan_free(&plan);
            return -74;
        }
        wr_le16(zip_buf + cd_exec_off + 10U, 0U);
        wr_le32(zip_buf + cd_exec_off + 20U, (uint32_t)sizeof(macho_hdr));
        wr_le32(zip_buf + cd_exec_off + 24U, (uint32_t)sizeof(macho_hdr));

        /* Negative case: zip-slip "../" traversal must fail closed */
        memset(zip_buf, 0, sizeof(zip_buf));
        off = 0U;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip_buf + off + 28U, (uint16_t)slip_nlen);
        memcpy(zip_buf + off + 46U, slip_name, slip_nlen);
        cd_sz = 46U + slip_nlen;
        off += cd_sz;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip_buf + off + 8U, 1U);
        wr_le16(zip_buf + off + 10U, 1U);
        wr_le32(zip_buf + off + 12U, (uint32_t)cd_sz);
        wr_le32(zip_buf + off + 16U, 0U);
        off += 22U;
        if (ipa_build_extract_plan(zip_buf, off, &plan) != KIRA_IPA_ERR_ZIP_SLIP ||
            plan.arena.ptr != NULL || plan.count != 0U) {
            ipa_extract_plan_free(&plan);
            return -75;
        }

        /* Negative case: missing app executable (only Info.plist) must fail closed */
        memset(zip_buf, 0, sizeof(zip_buf));
        off = 0U;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_CDFH);
        wr_le16(zip_buf + off + 28U, (uint16_t)plist_nlen);
        memcpy(zip_buf + off + 46U, plist_name, plist_nlen);
        cd_sz = 46U + plist_nlen;
        off += cd_sz;
        wr_le32(zip_buf + off + 0U, KIRA_IPA_ZIP_SIG_EOCD);
        wr_le16(zip_buf + off + 8U, 1U);
        wr_le16(zip_buf + off + 10U, 1U);
        wr_le32(zip_buf + off + 12U, (uint32_t)cd_sz);
        wr_le32(zip_buf + off + 16U, 0U);
        off += 22U;
        if (ipa_build_extract_plan(zip_buf, off, &plan) != KIRA_IPA_ERR_NO_EXECUTABLE ||
            plan.arena.ptr != NULL || plan.count != 0U) {
            ipa_extract_plan_free(&plan);
            return -76;
        }
    }

    return 0;
}

/*
 * Contract: kira_ipa_validate_payload_entry
 *   requires:   name != NULL; if app_out != NULL then app_cap > 0.
 *   ensures:    validates entry is safe and under Payload/<App>.app/, writing <App>
 *               to app_out if provided.
 *   terminates: O(len)
 *   effects:    writes app_out if non-NULL.
 */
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

/*
 * Contract: kira_ipa_validate_arm64_ios_macho
 *   requires:   buf != NULL; if max_ios != 0 then min_ios <= max_ios.
 *   ensures:    verifies Mach-O is non-encrypted ARM64 iOS binary within [min_ios, max_ios].
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    writes *out if non-NULL (zeroed on error).
 */
int kira_ipa_validate_arm64_ios_macho(const uint8_t *buf, size_t len, uint32_t min_ios,
                                      uint32_t max_ios, kira_ipa_macho_info_t *out) {
    kira_ipa_macho_info_t mi;
    kira_ipa_macho_info_t arm64_mi;
    int rc;
    if (out) { memset(out, 0, sizeof(*out)); }
    if (!buf || (max_ios != 0U && min_ios > max_ios)) { return KIRA_IPA_ERR_ARGS; }
    rc = kira_ipa_inspect_macho(buf, len, &mi);
    if (rc != KIRA_IPA_OK) { return rc; }
    if ((mi.arch_flags & KIRA_IPA_ARCH_ARM64) == 0U) { return KIRA_IPA_ERR_UNSUPPORTED_ARCH; }

    arm64_mi = mi;
    if (mi.is_fat && len >= 8U) {
        uint32_t magic_be = rd_be32(buf);
        bool fat64 = (magic_be == KIRA_IPA_FAT_MAGIC_64);
        uint32_t nfat = rd_be32(buf + 4U);
        size_t entry_sz = fat64 ? 32U : 20U;
        bool found_arm64 = false;
        uint32_t i;

        if (nfat == 0U || nfat > KIRA_IPA_MAX_FAT_ARCHS ||
            (size_t)nfat * entry_sz > len - 8U) {
            return KIRA_IPA_ERR_MACHO_INVALID;
        }

        for (i = 0U; i < nfat; i++) {
            const uint8_t *e = buf + 8U + (size_t)i * entry_sz;
            uint32_t fat_cpu = rd_be32(e + 0U);
            if (fat_cpu == KIRA_IPA_CPU_TYPE_ARM64) {
                uint64_t slice_off = fat64 ? rd_be64(e + 8U) : (uint64_t)rd_be32(e + 8U);
                uint64_t slice_sz  = fat64 ? rd_be64(e + 16U) : (uint64_t)rd_be32(e + 12U);
                if (slice_off > (uint64_t)len || slice_sz > (uint64_t)len - slice_off ||
                    slice_sz < 28U) {
                    return KIRA_IPA_ERR_TRUNCATED;
                }
                memset(&arm64_mi, 0, sizeof(arm64_mi));
                rc = inspect_macho_slice(buf + (size_t)slice_off, (size_t)slice_sz,
                                         true, KIRA_IPA_CPU_TYPE_ARM64, &arm64_mi);
                if (rc != KIRA_IPA_OK) { return rc; }
                found_arm64 = true;
                break;
            }
        }
        if (!found_arm64) { return KIRA_IPA_ERR_UNSUPPORTED_ARCH; }
    }

    if (!arm64_mi.has_build_version || arm64_mi.build_platform != KIRA_IPA_PLATFORM_IOS ||
        arm64_mi.build_minos == 0U ||
        (min_ios != 0U && arm64_mi.build_minos < min_ios) ||
        (max_ios != 0U && arm64_mi.build_minos > max_ios)) {
        return KIRA_IPA_ERR_UNSUPPORTED_IOS;
    }
    if (out) { *out = mi; }
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_extract_mobileprovision_plist
 *   requires:   mp_buf != NULL, out_plist != NULL, out_len != NULL.
 *   ensures:    validates CMS/DER or XML wrapper bounds and locates embedded
 *               <plist>...</plist> payload without out-of-bounds reads.
 *   terminates: O(mp_len)
 *   effects:    writes *out_plist and *out_len (NULL/0 on error).
 */
int kira_ipa_extract_mobileprovision_plist(const uint8_t *mp_buf, size_t mp_len,
                                           const uint8_t **out_plist, size_t *out_len) {
    size_t scan_limit;
    size_t i;
    size_t plist_start = 0U;
    size_t plist_end = 0U;
    bool found_start = false;
    bool found_end = false;

    if (out_plist) { *out_plist = NULL; }
    if (out_len) { *out_len = 0U; }
    if (!mp_buf || !out_plist || !out_len) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (mp_len < 15U) {
        return KIRA_IPA_ERR_TRUNCATED;
    }
    if (mp_len > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_ZIP_BOMB;
    }

    scan_limit = mp_len;
    if (mp_buf[0] == 0x30U) {
        /* Validate outer ASN.1 DER SEQUENCE length when CMS-wrapped */
        uint8_t len_b = mp_buf[1];
        size_t hdr_len = 2U;
        size_t der_len = 0U;
        if ((len_b & 0x80U) == 0U) {
            der_len = (size_t)len_b;
        } else {
            uint8_t nbytes = len_b & 0x7FU;
            uint8_t k;
            if (nbytes == 0U || nbytes > 4U || (size_t)(2U + nbytes) > mp_len) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            if (nbytes > 1U && mp_buf[2U] == 0x00U) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            for (k = 0U; k < nbytes; k++) {
                der_len = (der_len << 8) | (size_t)mp_buf[2U + k];
            }
            hdr_len = 2U + (size_t)nbytes;
        }
        if (der_len > mp_len - hdr_len) {
            return KIRA_IPA_ERR_TRUNCATED;
        }
        scan_limit = hdr_len + der_len;
    }

    for (i = 0U; i + 6U <= scan_limit; i++) {
        if (memcmp(mp_buf + i, "<plist", 6U) == 0 &&
            (i + 6U < scan_limit) &&
            (mp_buf[i + 6U] == '>' || is_xml_ws(mp_buf[i + 6U]))) {
            plist_start = i;
            found_start = true;
            break;
        }
    }
    if (!found_start) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }

    for (i = plist_start + 6U; i + 8U <= scan_limit; i++) {
        if (memcmp(mp_buf + i, "</plist>", 8U) == 0) {
            plist_end = i + 8U;
            found_end = true;
            break;
        }
    }
    if (!found_end || plist_end <= plist_start) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }
    if (memchr(mp_buf + plist_start, '\0', plist_end - plist_start) != NULL) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }

    *out_plist = mp_buf + plist_start;
    *out_len = plist_end - plist_start;
    return KIRA_IPA_OK;
}

/*
 * Contract: kira_ipa_check_entitlement_bool
 *   requires:   ent_plist != NULL, key != NULL, out_val != NULL.
 *   ensures:    rejects plists exceeding KIRA_IPA_EXTRACT_MAX_BYTES or containing
 *               embedded NUL bytes, parses XML entitlements plist for <key>key</key>
 *               followed by <true/> or <false/>, and writes *out_val.
 *   terminates: O(ent_len)
 *   effects:    writes *out_val (false on error).
 */
int kira_ipa_check_entitlement_bool(const uint8_t *ent_plist, size_t ent_len,
                                    const char *key, bool *out_val) {
    size_t key_len;
    size_t pos = 0U;
    size_t dict_depth = 0U;

    if (out_val) { *out_val = false; }
    if (!ent_plist || !key || !out_val) {
        return KIRA_IPA_ERR_ARGS;
    }
    key_len = strlen(key);
    if (key_len == 0U || ent_len == 0U) {
        return KIRA_IPA_ERR_ARGS;
    }
    if (ent_len > KIRA_IPA_EXTRACT_MAX_BYTES) {
        return KIRA_IPA_ERR_ZIP_BOMB;
    }
    if (memchr(ent_plist, '\0', ent_len) != NULL) {
        return KIRA_IPA_ERR_INVALID_PLIST;
    }

    while (pos + 5U < ent_len) {
        if (ent_plist[pos] == '<' && ent_plist[pos + 1U] == '!' &&
            pos + 4U <= ent_len && memcmp(ent_plist + pos, "<!--", 4U) == 0) {
            size_t cend = pos + 4U;
            while (cend + 3U <= ent_len && memcmp(ent_plist + cend, "-->", 3U) != 0) {
                cend++;
            }
            if (cend + 3U > ent_len) {
                return KIRA_IPA_ERR_INVALID_PLIST;
            }
            pos = cend + 3U;
            continue;
        }
        if (pos + 6U <= ent_len && memcmp(ent_plist + pos, "<dict>", 6U) == 0) {
            dict_depth++;
            pos += 6U;
            continue;
        }
        if (pos + 7U <= ent_len && memcmp(ent_plist + pos, "</dict>", 7U) == 0) {
            if (dict_depth > 0U) {
                dict_depth--;
            }
            pos += 7U;
            continue;
        }
        if (dict_depth <= 1U &&
            ent_len >= 11U && key_len <= ent_len - 11U &&
            pos <= ent_len - 11U - key_len &&
            memcmp(ent_plist + pos, "<key>", 5U) == 0 &&
            memcmp(ent_plist + pos + 5U, key, key_len) == 0 &&
            memcmp(ent_plist + pos + 5U + key_len, "</key>", 6U) == 0) {
            size_t vpos = pos + 5U + key_len + 6U;
            while (vpos < ent_len && is_xml_ws(ent_plist[vpos])) {
                vpos++;
            }
            if (vpos + 7U <= ent_len && memcmp(ent_plist + vpos, "<true/>", 7U) == 0) {
                *out_val = true;
                return KIRA_IPA_OK;
            }
            if (vpos + 8U <= ent_len && memcmp(ent_plist + vpos, "<false/>", 8U) == 0) {
                *out_val = false;
                return KIRA_IPA_OK;
            }
            return KIRA_IPA_ERR_INVALID_PLIST;
        }
        pos++;
    }
    return KIRA_IPA_ERR_NO_ENTITLEMENTS;
}

/*
 * Contract: kira_ipa_loader_selftest
 *   requires:   none.
 *   ensures:    runs kira_ipa_selftest() plus Payload/<App>.app/, ARM64 iOS
 *               Mach-O version/platform, Fat slice spoofing, and provisioning/
 *               entitlement validation checks; returns 0 on pass.
 *   terminates: O(1)
 *   effects:    none beyond kira_ipa_selftest().
 */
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

    /* Fat Mach-O cross-slice platform spoofing check: ARM64=macOS + x86_64=iOS must fail */
    {
        uint8_t fat[200];
        memset(fat, 0, sizeof(fat));
        wr_be32(fat + 0, KIRA_IPA_FAT_MAGIC_32);
        wr_be32(fat + 4, 2U);
        wr_be32(fat + 8,  KIRA_IPA_CPU_TYPE_ARM64);
        wr_be32(fat + 16, 64U);
        wr_be32(fat + 20, 56U);
        wr_be32(fat + 28, KIRA_IPA_CPU_TYPE_X86_64);
        wr_be32(fat + 36, 128U);
        wr_be32(fat + 40, 56U);
        /* ARM64 slice at 64: macOS */
        wr_le32(fat + 64, KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(fat + 68, KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(fat + 80, 1U);
        wr_le32(fat + 84, 24U);
        wr_le32(fat + 96, KIRA_IPA_LC_BUILD_VERSION);
        wr_le32(fat + 100, 24U);
        wr_le32(fat + 104, KIRA_IPA_PLATFORM_MACOS);
        wr_le32(fat + 108, KIRA_IPA_IOS_VER(16, 0, 0));
        /* x86_64 slice at 128: iOS */
        wr_le32(fat + 128, KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(fat + 132, KIRA_IPA_CPU_TYPE_X86_64);
        wr_le32(fat + 144, 1U);
        wr_le32(fat + 148, 24U);
        wr_le32(fat + 160, KIRA_IPA_LC_BUILD_VERSION);
        wr_le32(fat + 164, 24U);
        wr_le32(fat + 168, KIRA_IPA_PLATFORM_IOS);
        wr_le32(fat + 172, KIRA_IPA_IOS_VER(16, 0, 0));
        if (kira_ipa_validate_arm64_ios_macho(fat, sizeof(fat), KIRA_IPA_IOS_VER(14, 0, 0), 0U, NULL) != KIRA_IPA_ERR_UNSUPPORTED_IOS) {
            return -8;
        }
    }

    /* Provisioning CMS/DER plist extraction & entitlement boolean checks */
    {
        static const char mp_xml[] =
            "<plist version=\"1.0\"><dict>"
            "<key>get-task-allow</key><false/>"
            "<key>com.apple.security.app-sandbox</key><true/>"
            "</dict></plist>";
        const size_t xml_len = sizeof(mp_xml) - 1U;
        uint8_t cms_buf[192];
        const uint8_t *out_pl = NULL;
        size_t out_pl_len = 0U;
        bool ent_val = true;

        cms_buf[0] = 0x30U;
        cms_buf[1] = 0x81U;
        cms_buf[2] = (uint8_t)xml_len;
        memcpy(cms_buf + 3U, mp_xml, xml_len);
        if (kira_ipa_extract_mobileprovision_plist(cms_buf, 3U + xml_len, &out_pl, &out_pl_len) != KIRA_IPA_OK ||
            out_pl_len != xml_len || memcmp(out_pl, mp_xml, xml_len) != 0) {
            return -9;
        }
        /* Truncated DER length must fail closed */
        cms_buf[2] = (uint8_t)(xml_len + 10U);
        if (kira_ipa_extract_mobileprovision_plist(cms_buf, 3U + xml_len, &out_pl, &out_pl_len) != KIRA_IPA_ERR_TRUNCATED) {
            return -10;
        }
        if (kira_ipa_check_entitlement_bool((const uint8_t *)mp_xml, xml_len, "get-task-allow", &ent_val) != KIRA_IPA_OK ||
            ent_val != false) {
            return -11;
        }
        if (kira_ipa_check_entitlement_bool((const uint8_t *)mp_xml, xml_len, "com.apple.security.app-sandbox", &ent_val) != KIRA_IPA_OK ||
            ent_val != true) {
            return -12;
        }
        /* Embedded NUL inside mobileprovision <plist>...</plist> must fail closed */
        {
            uint8_t nul_mp[192];
            memcpy(nul_mp, mp_xml, xml_len);
            nul_mp[20U] = '\0';
            if (kira_ipa_extract_mobileprovision_plist(nul_mp, xml_len, &out_pl, &out_pl_len) != KIRA_IPA_ERR_INVALID_PLIST) {
                return -14;
            }
        }
        if (kira_ipa_check_entitlement_bool((const uint8_t *)mp_xml, xml_len, "missing-key", &ent_val) != KIRA_IPA_ERR_NO_ENTITLEMENTS) {
            return -13;
        }
    }

    /* Negative regression checks: malformed Mach-O load-command table headers */
    {
        uint8_t bad[96];
        kira_ipa_macho_info_t info;

        /* ncmds == 0 with non-zero sizeofcmds must be rejected */
        memset(bad, 0, sizeof(bad));
        wr_le32(bad + 0, KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(bad + 4, KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(bad + 16, 0U);
        wr_le32(bad + 20, 8U);
        if (kira_ipa_inspect_macho(bad, sizeof(bad), &info) != KIRA_IPA_ERR_MACHO_INVALID) {
            return -14;
        }

        /* Misaligned sizeofcmds (not a multiple of 8 for 64-bit Mach-O) must be rejected */
        memset(bad, 0, sizeof(bad));
        wr_le32(bad + 0, KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(bad + 4, KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(bad + 16, 1U);
        wr_le32(bad + 20, 12U);
        wr_le32(bad + 32, 0x1BU);
        wr_le32(bad + 36, 8U);
        if (kira_ipa_inspect_macho(bad, sizeof(bad), &info) != KIRA_IPA_ERR_MACHO_INVALID) {
            return -15;
        }

        /* Trailing unparsed bytes inside sizeofcmds (off != hdr_size + sizeofcmds) must be rejected */
        memset(bad, 0, sizeof(bad));
        wr_le32(bad + 0, KIRA_IPA_MACHO_MAGIC_64);
        wr_le32(bad + 4, KIRA_IPA_CPU_TYPE_ARM64);
        wr_le32(bad + 16, 1U);
        wr_le32(bad + 20, 32U);
        wr_le32(bad + 32, 0x1BU);
        wr_le32(bad + 36, 24U);
        if (kira_ipa_inspect_macho(bad, sizeof(bad), &info) != KIRA_IPA_ERR_MACHO_INVALID) {
            return -16;
        }
    }

    /* Hardening checks: traversal, absolute, NUL, overflow/zip-bomb, and pre-alloc guard */
    {
        const uint8_t nul_path[] = {
            'P','a','y','l','o','a','d','/','D','e','m','o','.','a','p','p','/','a','\0','b'
        };
        uint64_t next_total = 0U;
        uint8_t bad_lfh[64];
        const char *trav_name = "Payload/Demo.app/../evil";
        size_t trav_len = strlen(trav_name);
        kira_huge_buf_t arena;
        size_t out_len = 0U;

        /* Valid Payload/<App>.app/... entries must be accepted */
        if (kira_ipa_validate_payload_entry((const uint8_t *)"Payload/Demo.app/Demo", 21U, app, sizeof(app)) != KIRA_IPA_OK ||
            strcmp(app, "Demo") != 0 ||
            kira_ipa_validate_payload_entry((const uint8_t *)"Payload/Demo.app/Frameworks/Lib.framework/Lib", 45U, app, sizeof(app)) != KIRA_IPA_OK ||
            strcmp(app, "Demo") != 0) {
            return -17;
        }
        /* Traversal, absolute, NUL, empty segment, and drive prefix must be rejected */
        if (kira_ipa_validate_payload_entry((const uint8_t *)"Payload/Demo.app/sub/../../x", 28U, NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
            kira_ipa_validate_payload_entry((const uint8_t *)"/Payload/Demo.app/Demo", 22U, NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
            kira_ipa_validate_payload_entry(nul_path, sizeof(nul_path), NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
            kira_ipa_validate_payload_entry((const uint8_t *)"Payload/Demo.app//Info.plist", 28U, NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP ||
            kira_ipa_validate_payload_entry((const uint8_t *)"C:Payload/Demo.app/Demo", 23U, NULL, 0U) != KIRA_IPA_ERR_ZIP_SLIP) {
            return -18;
        }
        /* Overflow & zip-bomb guards (no 4 MiB cap on legitimate entries) */
        if (ipa_accum_uncomp_size(UINT64_MAX - 10U, 11U, 1024U, &next_total) ||
            !is_zip_bomb_entry(8U, 16U, KIRA_IPA_EXTRACT_MAX_BYTES + 1U, 1024U) ||
            !is_zip_bomb_entry(8U, 0U, 128U, 1024U) ||
            !is_zip_bomb_entry(8U, 1024U, 16U * 1024U * 1024U, 1024U) ||
            is_zip_bomb_entry(0U, 8U * 1024U * 1024U, 8U * 1024U * 1024U, 16U * 1024U * 1024U)) {
            return -19;
        }
        /* Pre-allocation guard: kira_ipa_extract_entry_huge must reject before arena alloc */
        memset(bad_lfh, 0, sizeof(bad_lfh));
        wr_le32(bad_lfh + 0U, KIRA_IPA_ZIP_SIG_LFH);
        wr_le16(bad_lfh + 8U, 0U);
        wr_le32(bad_lfh + 18U, 4U);
        wr_le32(bad_lfh + 22U, 4U);
        wr_le16(bad_lfh + 26U, (uint16_t)trav_len);
        memcpy(bad_lfh + 30U, trav_name, trav_len);
        memset(&arena, 0, sizeof(arena));
        if (kira_ipa_extract_entry_huge(bad_lfh, 30U + trav_len + 4U, 0U, 4U, 4U,
                                        &arena, &out_len, NULL, NULL) != KIRA_IPA_ERR_ZIP_SLIP ||
            arena.ptr != NULL || out_len != 0U) {
            return -20;
        }
        if (kira_ipa_extract_entry_huge(bad_lfh, 30U + trav_len + 4U, 0U,
                                        1U, KIRA_IPA_EXTRACT_MAX_BYTES + 1U,
                                        &arena, &out_len, NULL, NULL) != KIRA_IPA_ERR_ZIP_BOMB ||
            arena.ptr != NULL || out_len != 0U) {
            return -21;
        }
    }

    /* Symlink/special-file attr rejection, Payload/<App>.app binding, and 2 MiB staging digest */
    {
        kira_ipa_info_t bind_info;
        uint8_t sample_payload[64];
        uint64_t staged_digest = 0ULL;

        /* Unix symlink (0xA000), FIFO (0x1000), Windows reparse (0x0400) must fail closed;
         * regular file (0x8000) and directory (0x4000) must pass. */
        if (!ipa_is_forbidden_zip_attr((uint16_t)(3U << 8), 0xA000U << 16) ||
            !ipa_is_forbidden_zip_attr((uint16_t)(19U << 8), 0xA000U << 16) ||
            !ipa_is_forbidden_zip_attr((uint16_t)(3U << 8), 0x1000U << 16) ||
            !ipa_is_forbidden_zip_attr((uint16_t)(10U << 8), 0x0400U) ||
            ipa_is_forbidden_zip_attr((uint16_t)(3U << 8), 0x8000U << 16) ||
            ipa_is_forbidden_zip_attr((uint16_t)(3U << 8), 0x4000U << 16)) {
            return -22;
        }

        /* Payload/<App>.app executable <-> Info.plist binding verification */
        memset(&bind_info, 0, sizeof(bind_info));
        bind_info.has_info_plist = true;
        bind_info.has_executable = true;
        copy_str(bind_info.app_name, sizeof(bind_info.app_name), "Demo");
        copy_str(bind_info.info_plist_path, sizeof(bind_info.info_plist_path),
                 "Payload/Demo.app/Info.plist");
        copy_str(bind_info.exec_path, sizeof(bind_info.exec_path),
                 "Payload/Demo.app/DemoBin");
        if (ipa_verify_payload_exec_binding(&bind_info, "DemoBin") != KIRA_IPA_OK ||
            ipa_verify_payload_exec_binding(&bind_info, "OtherBin") != KIRA_IPA_ERR_NO_EXECUTABLE ||
            ipa_verify_payload_exec_binding(&bind_info, "../Evil") != KIRA_IPA_ERR_ZIP_SLIP ||
            ipa_verify_payload_exec_binding(&bind_info, "sub/DemoBin") != KIRA_IPA_ERR_ZIP_SLIP) {
            return -23;
        }
        copy_str(bind_info.info_plist_path, sizeof(bind_info.info_plist_path),
                 "Payload/Other.app/Info.plist");
        if (ipa_verify_payload_exec_binding(&bind_info, "DemoBin") != KIRA_IPA_ERR_NO_INFO_PLIST) {
            return -24;
        }

        /* 2 MiB MADV_HUGEPAGE staging verification & deterministic FNV-1a-64 digest */
        memset(sample_payload, 0x5AU, sizeof(sample_payload));
        if (ipa_stage_verify_huge_window(sample_payload, sizeof(sample_payload),
                                         &staged_digest) != KIRA_IPA_OK ||
            staged_digest != ipa_fnv1a64_bytes(sample_payload, sizeof(sample_payload)) ||
            ipa_stage_verify_huge_window(sample_payload, KIRA_IPA_EXTRACT_MAX_BYTES + 1U,
                                         &staged_digest) != KIRA_IPA_ERR_ZIP_BOMB ||
            ipa_stage_verify_huge_window(NULL, sizeof(sample_payload),
                                         &staged_digest) != KIRA_IPA_ERR_ARGS) {
            return -25;
        }
    }

    return 0;
}
