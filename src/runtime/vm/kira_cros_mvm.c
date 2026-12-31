#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_cros_mvm.h"
#include "kira_hugepage.h"

#include <string.h>

/*
 * Validate that [base, base + size) is non-empty, overflow-free, at least
 * KIRA_HUGEPAGE_SIZE (2 MiB), and aligned to 2 MiB hugepage boundaries.
 * requires: true
 * ensures:  returns true iff base and size are 2 MiB-aligned without overflow
 * terminates: O(1)
 * effects:  none (pure)
 */
static bool mvm_is_hugepage_aligned_region(uint64_t base, uint64_t size) {
    const uint64_t hp_size = (uint64_t)KIRA_HUGEPAGE_SIZE;
    const uint64_t hp_mask = hp_size - 1ULL;
    if (size < hp_size || base > UINT64_MAX - size) {
        return false;
    }
    return ((base & hp_mask) == 0ULL) && ((size & hp_mask) == 0ULL);
}

/*
 * requires: true
 * ensures:  returns min(a + b, UINT64_MAX) without unsigned wraparound
 * terminates: O(1)
 * effects:  none (pure)
 */
static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) {
        return UINT64_MAX;
    }
    return a + b;
}

/*
 * requires: val != NULL
 * ensures:  increments *val by 1, saturating at UINT64_MAX without wraparound
 * terminates: O(1)
 * effects:  mutates *val
 */
static inline void sat_inc_u64(uint64_t *val) {
    if (val != NULL && *val < UINT64_MAX) {
        (*val)++;
    }
}

/*
 * Allocate 2 MiB MADV_HUGEPAGE-backed guest RAM via kira_huge_alloc_tier
 * with no 4 MiB cap, enforcing 2 MiB alignment when mmap-backed and zero-initialization.
 * requires: out != NULL; bytes >= KIRA_HUGEPAGE_SIZE
 * ensures:  returns true iff *out is valid, >= bytes, and 2 MiB-aligned when
 *           mmap-backed (mapped_len > 0); leaves *out zeroed on failure
 * terminates: O(1)
 * effects:  maps anonymous memory into *out (or leaves *out zeroed on failure)
 */
static bool mvm_alloc_guest_ram_2m(size_t bytes, kira_huge_buf_t *out) {
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (bytes < KIRA_HUGEPAGE_SIZE) {
        return false;
    }
    size_t aligned = kira_huge_align_up(bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned == 0u) {
        return false;
    }
    if (!kira_huge_alloc_tier(aligned, KIRA_HUGE_TIER_2M, true, out)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    if (!kira_huge_truss_buf_valid(out, aligned)) {
        kira_huge_free(out);
        return false;
    }
    if (out->mapped_len > 0u &&
        (out->mapped_len < aligned ||
         !kira_huge_truss_is_aligned(out->ptr, KIRA_HUGEPAGE_SIZE))) {
        kira_huge_free(out);
        return false;
    }
    return true;
}

/*
 * Reclaim a page-aligned [offset, offset + len) slice of guest RAM via MADV_DONTNEED.
 * requires: buf != NULL && buf->ptr != NULL && buf->mapped_len > 0;
 *           len > 0, offset + len <= buf->mapped_len, page-aligned offset and len
 * ensures:  returns true iff MADV_DONTNEED succeeded for the validated slice
 * terminates: O(1)
 * effects:  discards physical pages in [buf->ptr + offset, buf->ptr + offset + len)
 */
static bool mvm_reclaim_guest_ram_2m(kira_huge_buf_t *buf, size_t offset, size_t len) {
    if (buf == NULL || buf->ptr == NULL || buf->mapped_len == 0u || len == 0u) {
        return false;
    }
    if (offset > buf->mapped_len || len > buf->mapped_len - offset) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(buf, offset + len)) {
        return false;
    }
    const size_t page_mask = (size_t)(KIRA_MVM_PAGE_SIZE - 1ULL);
    if ((offset & page_mask) != 0u || (len & page_mask) != 0u) {
        return false;
    }
    return kira_huge_dontneed((uint8_t *)buf->ptr + offset, len);
}

static bool mvm_virtiofs_is_forbidden_root_seg(const char *seg, size_t seg_len);

/*
 * requires: out_len != NULL; path is NUL-terminated or NULL
 * ensures:  returns KIRA_MVM_OK and sets *out_len < KIRA_MVM_PATH_MAX - 1
 *           iff path is absolute, non-root, free of control/backslash chars,
 *           free of '.' / '..' traversal segments, and does not start with a
 *           forbidden host root segment (etc, sys, dev, proc, root);
 *           otherwise returns error
 * terminates: O(min(strlen(path), KIRA_MVM_PATH_MAX))
 * effects:  writes *out_len on KIRA_MVM_OK
 */
static kira_mvm_err_t validate_rootfs_path(const char *path, size_t *out_len) {
    if (out_len == NULL) {
        return KIRA_MVM_ERR_INVALID;
    }
    *out_len = 0u;
    if (path == NULL || path[0] != '/') {
        return KIRA_MVM_ERR_INVALID_PATH;
    }

    size_t len = 0u;
    size_t seg_start = 1u;
    bool has_non_slash = false;
    bool found_first_seg = false;

    while (len < KIRA_MVM_PATH_MAX && path[len] != '\0') {
        unsigned char c = (unsigned char)path[len];
        if (len + 1u >= KIRA_MVM_PATH_MAX) {
            return KIRA_MVM_ERR_INVALID_PATH;
        }
        if (c < 0x20u || c == 0x7Fu || c == (unsigned char)'\\') {
            return KIRA_MVM_ERR_INVALID_PATH;
        }
        if (c != (unsigned char)'/') {
            has_non_slash = true;
        }

        if (c == (unsigned char)'/' && len > 0u) {
            size_t seg_len = len - seg_start;
            if ((seg_len == 1u && path[seg_start] == '.') ||
                (seg_len == 2u && path[seg_start] == '.' && path[seg_start + 1u] == '.')) {
                return KIRA_MVM_ERR_PATH_TRAVERSAL;
            }
            if (!found_first_seg && seg_len > 0u) {
                found_first_seg = true;
                if (mvm_virtiofs_is_forbidden_root_seg(&path[seg_start], seg_len)) {
                    return KIRA_MVM_ERR_INVALID_PATH;
                }
            }
            seg_start = len + 1u;
        }
        len++;
    }

    /* Reject bare root "/" and slash-only paths such as "///" */
    if (len <= 1u || !has_non_slash) {
        return KIRA_MVM_ERR_INVALID_PATH;
    }

    /* Check final path component for "." or ".." traversal */
    if (len >= seg_start) {
        size_t seg_len = len - seg_start;
        if ((seg_len == 1u && path[seg_start] == '.') ||
            (seg_len == 2u && path[seg_start] == '.' && path[seg_start + 1u] == '.')) {
            return KIRA_MVM_ERR_PATH_TRAVERSAL;
        }
        if (!found_first_seg && seg_len > 0u) {
            if (mvm_virtiofs_is_forbidden_root_seg(&path[seg_start], seg_len)) {
                return KIRA_MVM_ERR_INVALID_PATH;
            }
        }
    }

    *out_len = len;
    return KIRA_MVM_OK;
}

/*
 * requires: digest != NULL (KIRA_MVM_DIGEST_LEN bytes)
 * ensures:  returns true iff all KIRA_MVM_DIGEST_LEN bytes are 0
 * terminates: O(KIRA_MVM_DIGEST_LEN)
 * effects:  none (pure)
 */
static bool digest_is_all_zero(const uint8_t digest[KIRA_MVM_DIGEST_LEN]) {
    if (digest == NULL) {
        return true;
    }
    uint8_t acc = 0u;
    for (size_t i = 0u; i < KIRA_MVM_DIGEST_LEN; ++i) {
        acc |= digest[i];
    }
    return acc == 0u;
}

/*
 * requires: a != NULL && b != NULL (KIRA_MVM_DIGEST_LEN bytes each)
 * ensures:  constant-time equality check over KIRA_MVM_DIGEST_LEN bytes
 * terminates: O(KIRA_MVM_DIGEST_LEN)
 * effects:  none (pure)
 */
static bool digest_ct_equal(const uint8_t a[KIRA_MVM_DIGEST_LEN],
                            const uint8_t b[KIRA_MVM_DIGEST_LEN]) {
    if (a == NULL || b == NULL) {
        return false;
    }
    uint8_t diff = 0u;
    for (size_t i = 0u; i < KIRA_MVM_DIGEST_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

/*
 * requires: ctx != NULL; host_ram_mib >= KIRA_MVM_MIN_HOST_RAM_MIB
 * ensures:  returns KIRA_MVM_OK with initialized magic, host RAM tier cap,
 *           and KIRA_MVM_MAX_GUESTS default slots; KIRA_MVM_ERR_INVALID otherwise
 * terminates: O(KIRA_MVM_MAX_GUESTS)
 * effects:  zeros and initializes *ctx; zero heap allocation, zero static .bss
 */
kira_mvm_err_t kira_mvm_init(kira_mvm_ctx_t *ctx, uint32_t host_ram_mib) {
    if (ctx == NULL || host_ram_mib < KIRA_MVM_MIN_HOST_RAM_MIB) {
        return KIRA_MVM_ERR_INVALID;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->magic        = KIRA_MVM_CTX_MAGIC;
    ctx->host_ram_mib = host_ram_mib;

    if (host_ram_mib <= KIRA_MVM_HOST_LOW_RAM_MIB) {
        ctx->max_guest_ram_mib   = KIRA_MVM_CAP_2G_RAM_MIB;
        ctx->must_freeze_android = 1u;
    } else {
        ctx->max_guest_ram_mib   = KIRA_MVM_CAP_4G_RAM_MIB;
        ctx->must_freeze_android = 0u;
    }

    for (uint32_t i = 0u; i < KIRA_MVM_MAX_GUESTS; ++i) {
        ctx->guests[i].guest_id                  = i;
        ctx->guests[i].vboot.slot_index          = 0u;
        ctx->guests[i].vboot.tries_remaining     = KIRA_MVM_DEFAULT_TRIES;
        ctx->guests[i].balloon.min_guest_ram_bytes = KIRA_MVM_MIN_GUEST_RAM_BYTES;
    }

    return KIRA_MVM_OK;
}

/*
 * requires: ctx != NULL && ctx->magic == KIRA_MVM_CTX_MAGIC;
 *           req != NULL; out_decision != NULL
 * ensures:  on KIRA_MVM_OK, out_decision->allowed == 1, rootfs_path is confined
 *           without traversal, O_NOFOLLOW is enforced, guest RAM <= tier cap,
 *           and 2 MiB hugepage-aligned backing size is overflow-checked;
 *           on error, out_decision->allowed == 0 and ctx->cap_rejects increments
 * terminates: O(min(strlen(req->rootfs_path), KIRA_MVM_PATH_MAX))
 * effects:  updates *out_decision, ctx->guests[slot], and ctx counters
 */
kira_mvm_err_t kira_mvm_cap_gate(kira_mvm_ctx_t *ctx,
                                 uint32_t slot,
                                 const kira_mvm_cap_req_t *req,
                                 kira_mvm_cap_decision_t *out_decision) {
    if (out_decision != NULL) {
        memset(out_decision, 0, sizeof(*out_decision));
    }

    if (ctx == NULL || ctx->magic != KIRA_MVM_CTX_MAGIC ||
        ctx->host_ram_mib < KIRA_MVM_MIN_HOST_RAM_MIB ||
        ctx->active_guests > KIRA_MVM_MAX_GUESTS ||
        req == NULL || out_decision == NULL) {
        return KIRA_MVM_ERR_INVALID;
    }

    if (slot >= KIRA_MVM_MAX_GUESTS) {
        if (ctx->cap_rejects < UINT32_MAX) {
            ctx->cap_rejects++;
        }
        return KIRA_MVM_ERR_MAX_GUESTS;
    }

    const uint32_t cap_mib = (ctx->host_ram_mib <= KIRA_MVM_HOST_LOW_RAM_MIB)
                                 ? KIRA_MVM_CAP_2G_RAM_MIB
                                 : KIRA_MVM_CAP_4G_RAM_MIB;
    const uint8_t freeze_android =
        (ctx->host_ram_mib <= KIRA_MVM_HOST_LOW_RAM_MIB) ? 1u : 0u;

    ctx->max_guest_ram_mib           = cap_mib;
    ctx->must_freeze_android         = freeze_android;
    out_decision->max_allowed_ram_mib = cap_mib;
    out_decision->must_freeze_android = freeze_android;

    /* Reject unknown open flags or missing O_NOFOLLOW rootfs confinement */
    if ((req->open_flags & ~KIRA_MVM_OPEN_VALID_MASK) != 0u) {
        if (ctx->cap_rejects < UINT32_MAX) {
            ctx->cap_rejects++;
        }
        return KIRA_MVM_ERR_INVALID;
    }
    if ((req->open_flags & KIRA_MVM_OPEN_NOFOLLOW) == 0u) {
        if (ctx->cap_rejects < UINT32_MAX) {
            ctx->cap_rejects++;
        }
        return KIRA_MVM_ERR_NOFOLLOW;
    }

    /* Validate rootfs path confinement and reject '..' traversal */
    size_t path_len = 0u;
    kira_mvm_err_t path_rc = validate_rootfs_path(req->rootfs_path, &path_len);
    if (path_rc != KIRA_MVM_OK) {
        if (ctx->cap_rejects < UINT32_MAX) {
            ctx->cap_rejects++;
        }
        return path_rc;
    }

    /* Enforce per-host-tier guest RAM cap and 2 MiB hugepage backing bounds */
    if (req->requested_ram_mib == 0u || req->requested_ram_mib > cap_mib) {
        if (ctx->cap_rejects < UINT32_MAX) {
            ctx->cap_rejects++;
        }
        return KIRA_MVM_ERR_RAM_CAP;
    }
    const uint64_t guest_ram_bytes = (uint64_t)req->requested_ram_mib * KIRA_MVM_MIB;
    if (guest_ram_bytes > (uint64_t)SIZE_MAX ||
        kira_huge_align_up((size_t)guest_ram_bytes, KIRA_HUGEPAGE_SIZE) == 0u) {
        if (ctx->cap_rejects < UINT32_MAX) {
            ctx->cap_rejects++;
        }
        return KIRA_MVM_ERR_RAM_CAP;
    }

    kira_mvm_guest_t *guest = &ctx->guests[slot];
    if (guest->active == 0u) {
        if (ctx->active_guests >= KIRA_MVM_MAX_GUESTS) {
            if (ctx->cap_rejects < UINT32_MAX) {
                ctx->cap_rejects++;
            }
            return KIRA_MVM_ERR_MAX_GUESTS;
        }
        guest->active = 1u;
        ctx->active_guests++;
    } else {
        guest->active = 1u;
    }
    /* Invalidate any prior vBoot verification whenever slot is (re-)gated */
    guest->vboot.verified     = 0u;
    guest->vboot.dm_verity_ok = 0u;

    memset(guest->rootfs_path, 0, sizeof(guest->rootfs_path));
    memcpy(guest->rootfs_path, req->rootfs_path, path_len);
    guest->rootfs_path[path_len]         = '\0';
    guest->ram_mib                       = req->requested_ram_mib;
    guest->open_flags                    = req->open_flags;
    guest->cap_gated                     = 1u;
    guest->must_freeze_android           = freeze_android;
    guest->balloon.guest_ram_bytes       = guest_ram_bytes;
    guest->balloon.current_balloon_bytes = 0u;
    guest->balloon.target_balloon_bytes  = 0u;

    out_decision->granted_ram_mib   = req->requested_ram_mib;
    out_decision->nofollow_enforced = 1u;
    out_decision->allowed           = 1u;
    return KIRA_MVM_OK;
}

/*
 * requires: vboot != NULL; expected_digest and observed_digest are non-NULL
 *           buffers of KIRA_MVM_DIGEST_LEN bytes when dm_verity_ok == 1
 * ensures:  fail-closed: vboot->verified == 1 iff slot_index <= 1, dm_verity_ok == 1,
 *           non-zero constant-time digest match, and versions >= monotonic floors;
 *           otherwise clears vboot->verified and vboot->dm_verity_ok
 * terminates: O(KIRA_MVM_DIGEST_LEN)
 * effects:  updates *vboot verification flags and rollback_blocks counter
 */
kira_mvm_err_t kira_mvm_vboot_verify(kira_mvm_vboot_t *vboot,
                                     uint32_t key_ver,
                                     uint32_t kern_ver,
                                     const uint8_t expected_digest[KIRA_MVM_DIGEST_LEN],
                                     const uint8_t observed_digest[KIRA_MVM_DIGEST_LEN]) {
    if (vboot == NULL) {
        return KIRA_MVM_ERR_INVALID;
    }

    /* Fail-closed default until every check passes */
    vboot->verified = 0u;

    if (vboot->slot_index > 1u) {
        vboot->dm_verity_ok = 0u;
        return KIRA_MVM_ERR_INVALID;
    }

    /* Enforce dm-verity root verification flag */
    if (vboot->dm_verity_ok != 1u) {
        vboot->dm_verity_ok = 0u;
        return KIRA_MVM_ERR_VERITY;
    }

    /* Reject NULL, all-zero, or mismatched dm-verity root digests */
    if (expected_digest == NULL || observed_digest == NULL ||
        digest_is_all_zero(expected_digest) ||
        !digest_ct_equal(expected_digest, observed_digest)) {
        vboot->dm_verity_ok = 0u;
        return KIRA_MVM_ERR_BAD_DIGEST;
    }

    /* Enforce TPM 2.0 NV monotonic anti-rollback floors */
    if (key_ver < vboot->floor_key_ver || kern_ver < vboot->floor_kern_ver) {
        if (vboot->rollback_blocks < UINT32_MAX) {
            vboot->rollback_blocks++;
        }
        vboot->dm_verity_ok = 0u;
        return KIRA_MVM_ERR_ROLLBACK;
    }

    vboot->verified_key_ver  = key_ver;
    vboot->verified_kern_ver = kern_ver;
    vboot->verified          = 1u;
    return KIRA_MVM_OK;
}

/*
 * requires: vboot != NULL && vboot->slot_index <= 1 &&
 *           vboot->tries_remaining <= KIRA_MVM_MAX_TRIES;
 *           1 <= reset_tries <= KIRA_MVM_MAX_TRIES
 * ensures:  clears vboot->verified and vboot->dm_verity_ok fail-closed when
 *           vboot != NULL; decrements tries_remaining and toggles slot_index
 *           (0 <-> 1) with reset_tries when tries reach 0
 * terminates: O(1)
 * effects:  updates *vboot verification flags, slot, tries_remaining, and slot_switches
 */
kira_mvm_err_t kira_mvm_vboot_fallback_slot(kira_mvm_vboot_t *vboot,
                                            uint32_t reset_tries) {
    if (vboot == NULL) {
        return KIRA_MVM_ERR_INVALID;
    }

    /* Fail-closed: invalidate verification before validating descriptor fields */
    vboot->verified     = 0u;
    vboot->dm_verity_ok = 0u;

    if (vboot->slot_index > 1u ||
        vboot->tries_remaining > KIRA_MVM_MAX_TRIES ||
        reset_tries == 0u || reset_tries > KIRA_MVM_MAX_TRIES) {
        return KIRA_MVM_ERR_INVALID;
    }

    if (vboot->tries_remaining > 0u) {
        vboot->tries_remaining--;
    }

    if (vboot->tries_remaining == 0u) {
        vboot->slot_index ^= 1u;
        vboot->tries_remaining = reset_tries;
        if (vboot->slot_switches < UINT32_MAX) {
            vboot->slot_switches++;
        }
    }

    return KIRA_MVM_OK;
}

/*
 * requires: balloon != NULL && balloon->guest_ram_bytes > 0 (returns 0 otherwise)
 * ensures:  returned target is 4 KiB-aligned and <= guest_ram_bytes - min_ram;
 *           updates pressure_level, target_balloon_bytes, current_balloon_bytes
 * terminates: O(1)
 * effects:  mutates *balloon pressure and target/current balloon byte fields
 */
uint64_t kira_mvm_balloon_step(kira_mvm_balloon_t *balloon) {
    if (balloon == NULL || balloon->guest_ram_bytes == 0u) {
        return 0u;
    }

    uint32_t some_bps = balloon->some_avg10_bps;
    uint32_t full_bps = balloon->full_avg10_bps;
    if (some_bps > KIRA_MVM_PSI_MAX_BPS) {
        some_bps = KIRA_MVM_PSI_MAX_BPS;
    }
    if (full_bps > KIRA_MVM_PSI_MAX_BPS) {
        full_bps = KIRA_MVM_PSI_MAX_BPS;
    }

    kira_mvm_psi_level_t level = KIRA_MVM_PSI_NONE;
    if (full_bps >= 1000u || some_bps >= 5000u) {
        level = KIRA_MVM_PSI_CRITICAL;
    } else if (some_bps >= 1500u || full_bps >= 200u) {
        level = KIRA_MVM_PSI_ELEVATED;
    }

    uint64_t target = 0u;
    if (level == KIRA_MVM_PSI_CRITICAL) {
        /* Reclaim cold (bin 3) + cool (bin 2) + 50% of warm (bin 1); preserve hot (bin 0) */
        target = sat_add_u64(balloon->ws_bin_bytes[3], balloon->ws_bin_bytes[2]);
        target = sat_add_u64(target, balloon->ws_bin_bytes[1] / 2u);
    } else if (level == KIRA_MVM_PSI_ELEVATED) {
        /* Reclaim cold (bin 3) + 50% of cool (bin 2) */
        target = sat_add_u64(balloon->ws_bin_bytes[3], balloon->ws_bin_bytes[2] / 2u);
    } else {
        /* Host idle: gentle 25% cold trim only under mild pressure, else deflate to 0 */
        if (some_bps >= 500u) {
            target = balloon->ws_bin_bytes[3] / 4u;
        } else {
            target = 0u;
        }
    }

    uint64_t min_ram = (balloon->min_guest_ram_bytes > 0u)
                           ? balloon->min_guest_ram_bytes
                           : KIRA_MVM_MIN_GUEST_RAM_BYTES;
    if (min_ram > balloon->guest_ram_bytes) {
        min_ram = balloon->guest_ram_bytes;
    }
    uint64_t max_balloon = balloon->guest_ram_bytes - min_ram;
    if (target > max_balloon) {
        target = max_balloon;
    }

    /* Align down to 4 KiB virtio-balloon page granularity */
    target &= ~(KIRA_MVM_PAGE_SIZE - 1u);

    balloon->pressure_level        = (uint32_t)level;
    balloon->target_balloon_bytes  = target;
    balloon->current_balloon_bytes = target;
    return target;
}

/*
 * Zero-float INT8 guest RSS and balloon pressure guard.
 * requires:   none (NULL or inconsistent balloon state fails closed with 127).
 * ensures:    returns pressure score in [0, 126] for valid balloon state,
 *             or 127 fail-closed when balloon is NULL, guest_ram_bytes == 0,
 *             current_balloon_bytes > guest_ram_bytes, or pressure_level invalid.
 * terminates: O(1)
 * effects:    none (pure integer arithmetic; zero float, zero heap, zero .bss)
 */
static int8_t mvm_guest_rss_pressure_i8(const kira_mvm_balloon_t *balloon) {
    if (balloon == NULL ||
        balloon->guest_ram_bytes == 0u ||
        balloon->current_balloon_bytes > balloon->guest_ram_bytes ||
        balloon->pressure_level > (uint32_t)KIRA_MVM_PSI_CRITICAL) {
        return 127;
    }

    uint32_t some_bps = balloon->some_avg10_bps;
    uint32_t full_bps = balloon->full_avg10_bps;
    if (some_bps > KIRA_MVM_PSI_MAX_BPS) {
        some_bps = KIRA_MVM_PSI_MAX_BPS;
    }
    if (full_bps > KIRA_MVM_PSI_MAX_BPS) {
        full_bps = KIRA_MVM_PSI_MAX_BPS;
    }

    /* Scale PSI basis points [0..10000] into [0..60] for some and [0..40] for full */
    uint32_t some_pts = (some_bps * 60u) / KIRA_MVM_PSI_MAX_BPS;
    uint32_t full_pts = (full_bps * 40u) / KIRA_MVM_PSI_MAX_BPS;

    /* Scale reclaimed balloon ratio into [0..26] without 64-bit multiplication overflow */
    uint64_t ratio_bps = (balloon->current_balloon_bytes <= (UINT64_MAX / 10000u))
                             ? ((balloon->current_balloon_bytes * 10000u) / balloon->guest_ram_bytes)
                             : 10000u;
    if (ratio_bps > 10000u) {
        ratio_bps = 10000u;
    }
    uint32_t reclaim_pts = (uint32_t)((ratio_bps * 26u) / 10000u);

    uint32_t total = some_pts + full_pts + reclaim_pts;
    if (total > 126u) {
        total = 126u;
    }
    return (int8_t)total;
}

/*
 * Stage a zero-initialized guest-memory slot backed by 2 MiB MADV_HUGEPAGE
 * via kira_huge_alloc_tier with no 4 MiB cap. Sub-2 MiB requests round up to
 * one 2 MiB hugepage boundary so the slot always targets KIRA_HUGE_TIER_2M.
 * requires:   out != NULL; bytes > 0 (overflow-checked against SIZE_MAX).
 * ensures:    returns true iff *out is valid, >= aligned bytes, and 2 MiB-aligned
 *             when mmap-backed (mapped_len > 0); leaves *out zeroed on failure.
 * terminates: O(1)
 * effects:    maps anonymous memory into *out (or leaves *out zeroed on failure).
 */
static bool mvm_stage_guest_slot_2m(size_t bytes, kira_huge_buf_t *out) {
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (bytes == 0u) {
        return false;
    }
    size_t aligned = kira_huge_align_up(bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned == 0u) {
        return false;
    }
    if (!kira_huge_alloc_tier(aligned, KIRA_HUGE_TIER_2M, true, out)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    if (!kira_huge_truss_buf_valid(out, aligned) ||
        (out->mapped_len > 0u &&
         (out->mapped_len < aligned ||
          !kira_huge_truss_is_aligned(out->ptr, KIRA_HUGEPAGE_SIZE)))) {
        kira_huge_free(out);
        return false;
    }
    return true;
}

/*
 * requires: true
 * ensures:  returns 0 iff all microVM policy, vBoot, and balloon checks pass
 * terminates: O(1)
 * effects:  stack-local test state only; zero heap, zero static .bss
 */
int kira_mvm_selftest(void) {
    kira_mvm_ctx_t ctx;
    kira_mvm_cap_decision_t dec;

    /* 1. Init validation and host RAM tier policy */
    if (kira_mvm_init(NULL, 2048u) != KIRA_MVM_ERR_INVALID) {
        return -1;
    }
    if (kira_mvm_init(&ctx, 256u) != KIRA_MVM_ERR_INVALID) {
        return -2;
    }
    if (kira_mvm_init(&ctx, 2048u) != KIRA_MVM_OK) {
        return -3;
    }
    if (ctx.max_guest_ram_mib != 512u || ctx.must_freeze_android != 1u) {
        return -4;
    }

    /* 2. Cap gate: O_NOFOLLOW, '..' traversal, RAM cap, and max 2 guests */
    kira_mvm_cap_req_t req_no_nofollow = {
        "/var/lib/kira/mvm/cros-a/rootfs.img",
        KIRA_MVM_OPEN_RDONLY,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_no_nofollow, &dec) != KIRA_MVM_ERR_NOFOLLOW ||
        dec.allowed != 0u) {
        return -5;
    }

    kira_mvm_cap_req_t req_traversal_mid = {
        "/var/lib/kira/mvm/../etc/shadow",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_traversal_mid, &dec) != KIRA_MVM_ERR_PATH_TRAVERSAL) {
        return -6;
    }

    kira_mvm_cap_req_t req_traversal_end = {
        "/var/lib/kira/mvm/slot0/..",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_traversal_end, &dec) != KIRA_MVM_ERR_PATH_TRAVERSAL) {
        return -7;
    }

    kira_mvm_cap_req_t req_over_2g_cap = {
        "/var/lib/kira/mvm/cros-a/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        513u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_over_2g_cap, &dec) != KIRA_MVM_ERR_RAM_CAP ||
        dec.must_freeze_android != 1u) {
        return -8;
    }

    kira_mvm_cap_req_t req_ok_2g = {
        "/var/lib/kira/mvm/cros-a/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_CLOEXEC | KIRA_MVM_OPEN_RDONLY,
        512u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_ok_2g, &dec) != KIRA_MVM_OK ||
        dec.allowed != 1u || dec.granted_ram_mib != 512u ||
        dec.nofollow_enforced != 1u || dec.must_freeze_android != 1u) {
        return -9;
    }

    /* Second concurrent guest succeeds; 3rd guest (slot 2) is rejected */
    if (kira_mvm_cap_gate(&ctx, 1u, &req_ok_2g, &dec) != KIRA_MVM_OK ||
        ctx.active_guests != 2u) {
        return -10;
    }
    if (kira_mvm_cap_gate(&ctx, 2u, &req_ok_2g, &dec) != KIRA_MVM_ERR_MAX_GUESTS) {
        return -11;
    }

    /* 4 GiB host tier: 1024 MiB cap and must_freeze_android == 0 */
    if (kira_mvm_init(&ctx, 4096u) != KIRA_MVM_OK ||
        ctx.max_guest_ram_mib != 1024u || ctx.must_freeze_android != 0u) {
        return -12;
    }
    kira_mvm_cap_req_t req_ok_4g = {
        "/var/lib/kira/mvm/cros-b/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        1024u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_ok_4g, &dec) != KIRA_MVM_OK ||
        dec.granted_ram_mib != 1024u || dec.must_freeze_android != 0u) {
        return -13;
    }
    kira_mvm_cap_req_t req_over_4g = {
        "/var/lib/kira/mvm/cros-b/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        1025u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_over_4g, &dec) != KIRA_MVM_ERR_RAM_CAP) {
        return -14;
    }

    /* 3. vBoot TPM 2.0 monotonic anti-rollback + dm-verity digest checks */
    uint8_t good_digest[KIRA_MVM_DIGEST_LEN];
    uint8_t bad_digest[KIRA_MVM_DIGEST_LEN];
    uint8_t zero_digest[KIRA_MVM_DIGEST_LEN];
    for (size_t i = 0u; i < KIRA_MVM_DIGEST_LEN; ++i) {
        good_digest[i] = (uint8_t)(0xA5u ^ (uint8_t)i);
        bad_digest[i]  = good_digest[i];
        zero_digest[i] = 0u;
    }
    bad_digest[KIRA_MVM_DIGEST_LEN - 1u] ^= 0x01u;

    kira_mvm_vboot_t *vb = &ctx.guests[0].vboot;
    vb->floor_key_ver  = 4u;
    vb->floor_kern_ver = 7u;
    vb->dm_verity_ok   = 1u;

    if (kira_mvm_vboot_verify(vb, 4u, 8u, good_digest, good_digest) != KIRA_MVM_OK ||
        vb->verified != 1u) {
        return -15;
    }

    /* Key rollback must fail-closed */
    vb->dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(vb, 3u, 8u, good_digest, good_digest) != KIRA_MVM_ERR_ROLLBACK ||
        vb->verified != 0u || vb->dm_verity_ok != 0u || vb->rollback_blocks != 1u) {
        return -16;
    }

    /* Kernel rollback must fail-closed */
    vb->dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(vb, 4u, 6u, good_digest, good_digest) != KIRA_MVM_ERR_ROLLBACK ||
        vb->verified != 0u || vb->dm_verity_ok != 0u || vb->rollback_blocks != 2u) {
        return -17;
    }

    /* Bad digest and all-zero digest must fail-closed */
    vb->dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(vb, 5u, 9u, good_digest, bad_digest) != KIRA_MVM_ERR_BAD_DIGEST ||
        vb->verified != 0u || vb->dm_verity_ok != 0u) {
        return -18;
    }
    vb->dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(vb, 5u, 9u, zero_digest, zero_digest) != KIRA_MVM_ERR_BAD_DIGEST ||
        vb->verified != 0u) {
        return -19;
    }

    /* dm_verity_ok == 0 must fail-closed */
    vb->dm_verity_ok = 0u;
    if (kira_mvm_vboot_verify(vb, 5u, 9u, good_digest, good_digest) != KIRA_MVM_ERR_VERITY ||
        vb->verified != 0u) {
        return -20;
    }

    /* 4. A/B slot fallback when tries reach 0 */
    vb->slot_index      = 0u;
    vb->tries_remaining = 2u;
    vb->slot_switches   = 0u;
    if (kira_mvm_vboot_fallback_slot(vb, 3u) != KIRA_MVM_OK ||
        vb->slot_index != 0u || vb->tries_remaining != 1u || vb->slot_switches != 0u) {
        return -21;
    }
    if (kira_mvm_vboot_fallback_slot(vb, 3u) != KIRA_MVM_OK ||
        vb->slot_index != 1u || vb->tries_remaining != 3u || vb->slot_switches != 1u) {
        return -22;
    }
    vb->tries_remaining = 1u;
    if (kira_mvm_vboot_fallback_slot(vb, 3u) != KIRA_MVM_OK ||
        vb->slot_index != 0u || vb->tries_remaining != 3u || vb->slot_switches != 2u) {
        return -23;
    }

    /* 5. PSI + 4-bin working-set balloon reclaim */
    kira_mvm_balloon_t *bl = &ctx.guests[0].balloon;
    bl->guest_ram_bytes     = 512ULL * KIRA_MVM_MIB;
    bl->min_guest_ram_bytes = 128ULL * KIRA_MVM_MIB;
    bl->ws_bin_bytes[0]     = 128ULL * KIRA_MVM_MIB; /* hot */
    bl->ws_bin_bytes[1]     =  80ULL * KIRA_MVM_MIB; /* warm */
    bl->ws_bin_bytes[2]     =  64ULL * KIRA_MVM_MIB; /* cool */
    bl->ws_bin_bytes[3]     =  96ULL * KIRA_MVM_MIB; /* cold */

    bl->some_avg10_bps = 0u;
    bl->full_avg10_bps = 0u;
    uint64_t b_idle = kira_mvm_balloon_step(bl);
    if (b_idle != 0u || bl->pressure_level != (uint32_t)KIRA_MVM_PSI_NONE) {
        return -24;
    }

    bl->some_avg10_bps = 2000u;
    bl->full_avg10_bps = 0u;
    uint64_t b_elev = kira_mvm_balloon_step(bl);
    /* Expect cold (96 MiB) + 50% cool (32 MiB) = 128 MiB */
    if (b_elev != 128ULL * KIRA_MVM_MIB ||
        bl->pressure_level != (uint32_t)KIRA_MVM_PSI_ELEVATED) {
        return -25;
    }

    bl->some_avg10_bps = 6000u;
    bl->full_avg10_bps = 1500u;
    uint64_t b_crit = kira_mvm_balloon_step(bl);
    /* Expect cold (96) + cool (64) + 50% warm (40) = 200 MiB, 4 KiB aligned */
    if (b_crit != 200ULL * KIRA_MVM_MIB ||
        (b_crit & (KIRA_MVM_PAGE_SIZE - 1u)) != 0u ||
        bl->pressure_level != (uint32_t)KIRA_MVM_PSI_CRITICAL) {
        return -26;
    }

    /* Clamping check: never starve guest below min_guest_ram_bytes */
    bl->ws_bin_bytes[3] = 500ULL * KIRA_MVM_MIB;
    uint64_t b_clamped = kira_mvm_balloon_step(bl);
    if (b_clamped != (512ULL - 128ULL) * KIRA_MVM_MIB) {
        return -27;
    }

    /* 6. 2 MiB HugePage-aligned guest region validation */
    if (!mvm_is_hugepage_aligned_region(0ULL, 512ULL * KIRA_MVM_MIB) ||
        !mvm_is_hugepage_aligned_region((uint64_t)KIRA_HUGEPAGE_SIZE,
                                        (uint64_t)KIRA_HUGEPAGE_SIZE)) {
        return -28;
    }
    if (mvm_is_hugepage_aligned_region(0ULL, KIRA_MVM_PAGE_SIZE) ||
        mvm_is_hugepage_aligned_region(KIRA_MVM_PAGE_SIZE, (uint64_t)KIRA_HUGEPAGE_SIZE) ||
        mvm_is_hugepage_aligned_region(UINT64_MAX - 0xFFFULL, (uint64_t)KIRA_HUGEPAGE_SIZE)) {
        return -29;
    }

    /* 7. > 4 MiB (6 MiB) 2 MiB MADV_HUGEPAGE guest RAM arena + MADV_DONTNEED balloon reclaim */
    const size_t guest_arena_bytes = (size_t)6U * 1024U * 1024U;
    kira_huge_buf_t guest_arena = {0};
    if (!mvm_alloc_guest_ram_2m(guest_arena_bytes, &guest_arena)) {
        return -30;
    }
    if (guest_arena.mapped_len > 0u) {
        if (guest_arena.mapped_len < guest_arena_bytes ||
            !mvm_reclaim_guest_ram_2m(&guest_arena, KIRA_HUGEPAGE_SIZE, KIRA_HUGEPAGE_SIZE)) {
            kira_huge_free(&guest_arena);
            return -31;
        }
        /* Out-of-bounds or unaligned offset/len reclaim must fail closed */
        if (mvm_reclaim_guest_ram_2m(&guest_arena, guest_arena.mapped_len, KIRA_MVM_PAGE_SIZE) ||
            mvm_reclaim_guest_ram_2m(&guest_arena, 1u, KIRA_MVM_PAGE_SIZE) ||
            mvm_reclaim_guest_ram_2m(&guest_arena, 0u, 1u)) {
            kira_huge_free(&guest_arena);
            return -32;
        }
    }
    kira_huge_free(&guest_arena);

    /* 8. Negative regressions: zeroed failure out-buf, path/flag/vBoot/balloon fail-closed */
    kira_huge_buf_t dirty_buf;
    dirty_buf.ptr = (void *)(uintptr_t)0x1u;
    dirty_buf.mapped_len = 1234u;
    dirty_buf.hugepage_hint = true;
    if (mvm_alloc_guest_ram_2m(KIRA_MVM_PAGE_SIZE, &dirty_buf) ||
        dirty_buf.ptr != NULL || dirty_buf.mapped_len != 0u || dirty_buf.hugepage_hint) {
        return -33;
    }

    static const char bad_rootfs[][32] = {
        "var/lib/kira/mvm/rootfs.img",
        "/",
        "///",
        "/etc/shadow",
        "//etc/shadow",
        "/var/lib/kira/./rootfs.img",
        "/var/lib/kira\\rootfs.img",
        "/var/lib/\x01rootfs.img"
    };
    kira_mvm_cap_req_t null_path_req = {
        NULL,
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &null_path_req, &dec) == KIRA_MVM_OK || dec.allowed != 0u) {
        return -34;
    }
    for (size_t i = 0u; i < sizeof(bad_rootfs) / sizeof(bad_rootfs[0]); ++i) {
        kira_mvm_cap_req_t bad_req = {
            bad_rootfs[i],
            KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
            256u
        };
        if (kira_mvm_cap_gate(&ctx, 0u, &bad_req, &dec) == KIRA_MVM_OK || dec.allowed != 0u) {
            return -34;
        }
    }

    kira_mvm_cap_req_t bad_flags_req = {
        "/var/lib/kira/mvm/cros-b/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | 0x80u,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &bad_flags_req, &dec) != KIRA_MVM_ERR_INVALID) {
        return -35;
    }

    vb->dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(vb, 5u, 9u, NULL, good_digest) != KIRA_MVM_ERR_BAD_DIGEST ||
        vb->verified != 0u || vb->dm_verity_ok != 0u) {
        return -36;
    }
    vb->slot_index = 2u;
    vb->dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(vb, 5u, 9u, good_digest, good_digest) != KIRA_MVM_ERR_INVALID ||
        vb->verified != 0u || vb->dm_verity_ok != 0u) {
        return -37;
    }
    vb->slot_index = 0u;
    if (kira_mvm_vboot_fallback_slot(vb, 0u) != KIRA_MVM_ERR_INVALID ||
        kira_mvm_vboot_fallback_slot(vb, KIRA_MVM_MAX_TRIES + 1u) != KIRA_MVM_ERR_INVALID) {
        return -38;
    }
    if (kira_mvm_balloon_step(NULL) != 0u) {
        return -39;
    }
    vb->verified = 1u;
    vb->dm_verity_ok = 1u;
    vb->tries_remaining = KIRA_MVM_MAX_TRIES + 1u;
    if (kira_mvm_vboot_fallback_slot(vb, 3u) != KIRA_MVM_ERR_INVALID ||
        vb->verified != 0u || vb->dm_verity_ok != 0u) {
        return -40;
    }

    /* 9. Zero-float INT8 guest RSS/balloon pressure guard and 2 MiB slot staging */
    if (mvm_guest_rss_pressure_i8(NULL) != 127) {
        return -41;
    }
    bl->guest_ram_bytes = 512ULL * KIRA_MVM_MIB;
    bl->current_balloon_bytes = 0u;
    bl->some_avg10_bps = 0u;
    bl->full_avg10_bps = 0u;
    bl->pressure_level = (uint32_t)KIRA_MVM_PSI_NONE;
    if (mvm_guest_rss_pressure_i8(bl) != 0) {
        return -42;
    }
    bl->some_avg10_bps = 2500u;
    bl->full_avg10_bps = 500u;
    bl->current_balloon_bytes = 128ULL * KIRA_MVM_MIB;
    bl->pressure_level = (uint32_t)KIRA_MVM_PSI_ELEVATED;
    int8_t p_elev = mvm_guest_rss_pressure_i8(bl);
    if (p_elev <= 0 || p_elev > 126) {
        return -43;
    }
    bl->some_avg10_bps = 10000u;
    bl->full_avg10_bps = 10000u;
    bl->current_balloon_bytes = 512ULL * KIRA_MVM_MIB;
    bl->pressure_level = (uint32_t)KIRA_MVM_PSI_CRITICAL;
    int8_t p_crit = mvm_guest_rss_pressure_i8(bl);
    if (p_crit <= p_elev || p_crit != 126) {
        return -44;
    }
    bl->current_balloon_bytes = bl->guest_ram_bytes + 1u;
    if (mvm_guest_rss_pressure_i8(bl) != 127) {
        return -45;
    }
    bl->current_balloon_bytes = 0u;
    bl->guest_ram_bytes = 0u;
    if (mvm_guest_rss_pressure_i8(bl) != 127) {
        return -46;
    }

    if (mvm_stage_guest_slot_2m(KIRA_HUGEPAGE_SIZE, NULL) ||
        mvm_stage_guest_slot_2m(0u, &dirty_buf) ||
        dirty_buf.ptr != NULL || dirty_buf.mapped_len != 0u) {
        return -47;
    }
    if (!mvm_stage_guest_slot_2m(KIRA_MVM_MIB, &guest_arena)) {
        return -48;
    }
    if (guest_arena.mapped_len > 0u &&
        (guest_arena.mapped_len < KIRA_HUGEPAGE_SIZE ||
         !kira_huge_truss_is_aligned(guest_arena.ptr, KIRA_HUGEPAGE_SIZE))) {
        kira_huge_free(&guest_arena);
        return -49;
    }
    kira_huge_free(&guest_arena);
    if (!mvm_stage_guest_slot_2m((size_t)6U * 1024U * 1024U, &guest_arena)) {
        return -50;
    }
    if (guest_arena.mapped_len > 0u &&
        (guest_arena.mapped_len < (size_t)6U * 1024U * 1024U ||
         !kira_huge_truss_is_aligned(guest_arena.ptr, KIRA_HUGEPAGE_SIZE))) {
        kira_huge_free(&guest_arena);
        return -51;
    }
    kira_huge_free(&guest_arena);

    return 0;
}

/*
 * Kira-CrOS-VirtioFS-Sandbox
 */

/*
 * requires: map != NULL (or returns -1)
 * ensures:  returns 0 iff count > 0, host_id != 0, and no uint32_t wraparound
 * terminates: O(1)
 * effects:  none (pure)
 */
static int mvm_virtiofs_validate_idmap(const kira_w47_virtiofs_idmap_t *map) {
    if (map == NULL || map->count == 0u) {
        return -1;
    }
    /* Unprivileged virtiofsd rule: never map host root UID 0 / GID 0 into guest */
    if (map->host_id == 0u) {
        return -2;
    }
    /* Reject uint32_t overflow / wraparound on host_id + count or guest_id + count */
    if (map->host_id > UINT32_MAX - map->count) {
        return -3;
    }
    if (map->guest_id > UINT32_MAX - map->count) {
        return -4;
    }
    return 0;
}

/*
 * requires: true (NULL-safe, fail-closed)
 * ensures:  returns true if seg == NULL or first path segment is etc, sys, dev, proc, or root
 * terminates: O(1)
 * effects:  none (pure)
 */
static bool mvm_virtiofs_is_forbidden_root_seg(const char *seg, size_t seg_len) {
    if (seg == NULL) {
        return true;
    }
    if (seg_len == 3u && (memcmp(seg, "etc", 3u) == 0 ||
                          memcmp(seg, "sys", 3u) == 0 ||
                          memcmp(seg, "dev", 3u) == 0)) {
        return true;
    }
    if (seg_len == 4u && (memcmp(seg, "proc", 4u) == 0 ||
                          memcmp(seg, "root", 4u) == 0)) {
        return true;
    }
    return false;
}

/*
 * requires: shared_dir != NULL (256-byte buffer)
 * ensures:  returns 0 iff NUL-terminated within 256 bytes, absolute, non-root,
 *           no control/backslash chars, no '.' or '..' segments, no forbidden root dir
 * terminates: O(256)
 * effects:  none (pure)
 */
static int mvm_virtiofs_validate_shared_dir(const char shared_dir[256]) {
    if (shared_dir == NULL || shared_dir[0] != '/') {
        return -10;
    }

    size_t len = 0u;
    while (len < 256u && shared_dir[len] != '\0') {
        unsigned char c = (unsigned char)shared_dir[len];
        if (c < 0x20u || c == 0x7Fu || c == (unsigned char)'\\') {
            return -11;
        }
        len++;
    }
    /* Must be NUL-terminated within 256 bytes and not bare "/" */
    if (len == 256u || len <= 1u) {
        return -12;
    }

    size_t i = 0u;
    bool found_first_seg = false;
    while (i < len) {
        while (i < len && shared_dir[i] == '/') {
            i++;
        }
        if (i >= len) {
            break;
        }
        size_t seg_start = i;
        while (i < len && shared_dir[i] != '/') {
            i++;
        }
        size_t seg_len = i - seg_start;

        /* Reject any '.' or '..' path traversal component */
        if ((seg_len == 1u && shared_dir[seg_start] == '.') ||
            (seg_len == 2u && shared_dir[seg_start] == '.' &&
             shared_dir[seg_start + 1u] == '.')) {
            return -13;
        }

        if (!found_first_seg) {
            found_first_seg = true;
            if (mvm_virtiofs_is_forbidden_root_seg(&shared_dir[seg_start], seg_len)) {
                return -14;
            }
        }
    }

    /* Reject paths consisting solely of '/' characters */
    if (!found_first_seg) {
        return -15;
    }

    return 0;
}

/*
 * Contract: kira_w47_virtiofs_validate_cfg
 *   requires:   cfg != NULL (or NULL for -1 error return).
 *   ensures:    returns 0 iff shared_dir is confined without '..' or forbidden root
 *               segments, uid_map/gid_map exclude host root and uint32_t wraparound,
 *               and landlock_enforced == 1 && seccomp_enforced == 1.
 *   terminates: always, in O(256) bounded steps.
 *   effects:    none (pure read-only validation).
 */
int kira_w47_virtiofs_validate_cfg(const kira_w47_virtiofs_cfg_t *cfg) {
    if (cfg == NULL) {
        return -1;
    }

    int rc = mvm_virtiofs_validate_shared_dir(cfg->shared_dir);
    if (rc != 0) {
        return rc;
    }

    rc = mvm_virtiofs_validate_idmap(&cfg->uid_map);
    if (rc != 0) {
        return -20 + rc;
    }

    rc = mvm_virtiofs_validate_idmap(&cfg->gid_map);
    if (rc != 0) {
        return -30 + rc;
    }

    /* Landlock and Seccomp enforcement are mandatory */
    if (cfg->landlock_enforced != 1u || cfg->seccomp_enforced != 1u) {
        return -40;
    }

    if (cfg->read_only > 1u) {
        return -41;
    }

    return 0;
}

/*
 * requires: true
 * ensures:  returns 0 iff all virtiofs sandbox validation checks pass
 * terminates: O(1)
 * effects:  stack-local test state only; zero heap, zero static .bss
 */
int kira_w47_virtiofs_sandbox_selftest(void) {
    kira_w47_virtiofs_cfg_t cfg;

    if (kira_w47_virtiofs_validate_cfg(NULL) == 0) {
        return -1;
    }

    /* 1. Valid unprivileged config must PASS */
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.shared_dir, "/home/user/shared", sizeof("/home/user/shared"));
    cfg.uid_map.guest_id  = 0u;
    cfg.uid_map.host_id   = 1000u;
    cfg.uid_map.count     = 1u;
    cfg.gid_map.guest_id  = 0u;
    cfg.gid_map.host_id   = 1000u;
    cfg.gid_map.count     = 1u;
    cfg.landlock_enforced = 1u;
    cfg.seccomp_enforced  = 1u;
    cfg.read_only         = 0u;

    if (kira_w47_virtiofs_validate_cfg(&cfg) != 0) {
        return -2;
    }

    /* 2. Reject host root UID 0 and host root GID 0 */
    cfg.uid_map.host_id = 0u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -3;
    }
    cfg.uid_map.host_id = 1000u;

    cfg.gid_map.host_id = 0u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -4;
    }
    cfg.gid_map.host_id = 1000u;

    /* 3. Reject uint32_t wraparound on host_id + count and count == 0 */
    cfg.uid_map.host_id = UINT32_MAX - 4u;
    cfg.uid_map.count   = 10u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -5;
    }
    cfg.uid_map.host_id = UINT32_MAX;
    cfg.uid_map.count   = 1u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -6;
    }
    cfg.uid_map.host_id = 1000u;
    cfg.uid_map.count   = 0u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -7;
    }
    cfg.uid_map.count = 1u;

    cfg.gid_map.host_id = UINT32_MAX - 1u;
    cfg.gid_map.count   = 4u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -8;
    }
    cfg.gid_map.host_id = 1000u;
    cfg.gid_map.count   = 1u;

    /* 4. Reject forbidden host paths ('/', '/etc', '/proc', '/sys', '/dev', '/root') and '..' */
    static const char bad_paths[][20] = {
        "/",
        "/etc",
        "/etc/shadow",
        "/proc",
        "/sys",
        "/dev",
        "/root",
        "/./etc",
        "/home/user/../etc",
        "/home/user/..",
        "home/user/shared"
    };
    for (size_t i = 0u; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        memset(cfg.shared_dir, 0, sizeof(cfg.shared_dir));
        size_t plen = strlen(bad_paths[i]);
        memcpy(cfg.shared_dir, bad_paths[i], plen);
        if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
            return -10 - (int)i;
        }
    }

    /* Restore valid path */
    memset(cfg.shared_dir, 0, sizeof(cfg.shared_dir));
    memcpy(cfg.shared_dir, "/home/user/shared", sizeof("/home/user/shared"));

    /* 5. Reject disabled landlock or disabled seccomp */
    cfg.landlock_enforced = 0u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -30;
    }
    cfg.landlock_enforced = 1u;

    cfg.seccomp_enforced = 0u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -31;
    }
    cfg.seccomp_enforced = 1u;

    /* Final sanity check: restored valid config passes */
    if (kira_w47_virtiofs_validate_cfg(&cfg) != 0) {
        return -32;
    }

    return 0;
}

/*
 * Kira-TrapVMM: Adaptive Tier 1 / Tier 2 Virtualization & Trap-Dispatch Policy
 */

#include <errno.h>

/*
 * requires: true
 * ensures:  returns true iff vmm != NULL, magic == KIRA_TRAPVMM_MAGIC, and
 *           tier, active_profile, gpu_path, region_count, msr_allow_count are in bounds
 * terminates: O(1)
 * effects:  none (pure)
 */
static bool trapvmm_is_valid_ctx(const kira_trapvmm_t *vmm) {
    return (vmm != NULL &&
            vmm->magic == KIRA_TRAPVMM_MAGIC &&
            vmm->hw_caps.cpu_cores > 0u &&
            vmm->hw_caps.cpu_threads >= vmm->hw_caps.cpu_cores &&
            vmm->hw_caps.host_ram_mib >= KIRA_MVM_MIN_HOST_RAM_MIB &&
            vmm->in_kernel_irqchip <= 1u &&
            vmm->vfio_passthrough_allowed <= 1u &&
            (uint32_t)vmm->tier <= (uint32_t)KIRA_TRAPVMM_TIER2_FULL_VMM &&
            (uint32_t)vmm->active_profile <= (uint32_t)KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL &&
            (uint32_t)vmm->gpu_path <= (uint32_t)KIRA_TRAPVMM_GPU_VFIO_PASSTHROUGH &&
            vmm->region_count <= KIRA_TRAPVMM_MAX_REGIONS &&
            vmm->msr_allow_count <= KIRA_TRAPVMM_MAX_MSR_ALLOW);
}

/*
 * requires: a_base <= a_end and b_base <= b_end
 * ensures:  returns true iff half-open [a_base, a_end) and [b_base, b_end) overlap
 * terminates: O(1)
 * effects:  none (pure)
 */
static bool trapvmm_ranges_overlap(uint64_t a_base,
                                   uint64_t a_end,
                                   uint64_t b_base,
                                   uint64_t b_end) {
    if (a_base > a_end || b_base > b_end) {
        return false;
    }
    return (a_base < b_end && b_base < a_end);
}

/*
 * requires: base <= end
 * ensures:  returns true iff [base, end) overlaps legacy PIC/PIT/IDE/VGA PIO ports
 * terminates: O(1)
 * effects:  none (pure)
 */
static bool trapvmm_is_legacy_blocked_pio(uint64_t base, uint64_t end) {
    if (base > end) {
        return true;
    }
    /*
     * Block legacy 8259A PIC, 8254 PIT, legacy IDE, and legacy VGA PIO ports:
     * Kira-TrapVMM enforces strictly paravirtualized virtio devices and
     * in-kernel irqchip delivery to prevent exit storms on low-core hosts.
     */
    static const struct {
        uint64_t base;
        uint64_t end;
    } blocked_ranges[] = {
        { 0x0020ULL, 0x0022ULL }, /* Master 8259A PIC */
        { 0x0040ULL, 0x0044ULL }, /* 8254 PIT */
        { 0x00A0ULL, 0x00A2ULL }, /* Slave 8259A PIC */
        { 0x0170ULL, 0x0178ULL }, /* Secondary legacy IDE */
        { 0x01F0ULL, 0x01F8ULL }, /* Primary legacy IDE */
        { 0x0376ULL, 0x0377ULL }, /* Secondary IDE control */
        { 0x03B0ULL, 0x03E0ULL }, /* Legacy MDA/CGA/VGA */
        { 0x03F6ULL, 0x03F7ULL }  /* Primary IDE control */
    };

    for (size_t i = 0u; i < sizeof(blocked_ranges) / sizeof(blocked_ranges[0]); ++i) {
        if (trapvmm_ranges_overlap(base, end,
                                   blocked_ranges[i].base,
                                   blocked_ranges[i].end)) {
            return true;
        }
    }
    return false;
}

/*
 * requires: true
 * ensures:  returns true iff msr_index is a security-sensitive host MSR
 * terminates: O(1)
 * effects:  none (pure)
 */
static bool trapvmm_is_privileged_msr(uint32_t msr_index) {
    if (msr_index == 0x0000003Au) { /* IA32_FEATURE_CONTROL */
        return true;
    }
    if (msr_index >= 0x00000174u && msr_index <= 0x00000176u) { /* IA32_SYSENTER_* */
        return true;
    }
    if (msr_index >= 0x00000480u && msr_index <= 0x00000491u) { /* IA32_VMX_* */
        return true;
    }
    if (msr_index >= 0xC0000080u && msr_index <= 0xC0000084u) { /* EFER / SYSCALL */
        return true;
    }
    if (msr_index == 0xC0000101u || msr_index == 0xC0000102u) { /* GS_BASE / KERNEL_GS_BASE */
        return true;
    }
    if (msr_index == 0xC0010114u) { /* AMD VM_CR */
        return true;
    }
    return false;
}

/*
 * requires: true
 * ensures:  returns true iff hc_id is in the paravirtualized hypercall allowlist
 * terminates: O(1)
 * effects:  none (pure)
 */
static bool trapvmm_is_allowed_hypercall(uint64_t hc_id) {
    return (hc_id == KIRA_TRAPVMM_HC_YIELD ||
            hc_id == KIRA_TRAPVMM_HC_CLOCK_SYNC ||
            hc_id == KIRA_TRAPVMM_HC_VIRTIO_KICK);
}

/*
 * requires: vmm != NULL; caps != NULL; cpu_cores > 0; cpu_threads >= cpu_cores;
 *           host_ram_mib >= KIRA_MVM_MIN_HOST_RAM_MIB
 * ensures:  returns 0 with magic == KIRA_TRAPVMM_MAGIC and deterministic tier,
 *           gpu_path, max_vcpus, and vfio_passthrough_allowed; -EINVAL otherwise
 * terminates: O(1)
 * effects:  zeros and initializes *vmm; zero heap allocation, zero static .bss
 */
int kira_trapvmm_init(kira_trapvmm_t *vmm, const kira_trapvmm_hw_caps_t *caps) {
    if (vmm == NULL || caps == NULL) {
        return -EINVAL;
    }
    if (caps->cpu_cores == 0u || caps->cpu_threads == 0u ||
        caps->cpu_threads < caps->cpu_cores ||
        caps->host_ram_mib < KIRA_MVM_MIN_HOST_RAM_MIB) {
        return -EINVAL;
    }

    memset(vmm, 0, sizeof(*vmm));
    vmm->magic              = KIRA_TRAPVMM_MAGIC;
    vmm->hw_caps            = *caps;
    vmm->active_profile     = KIRA_TRAPVMM_PROFILE_NATIVE_TRANSLATE;
    vmm->coalesce_watermark = KIRA_TRAPVMM_DEFAULT_COALESCE;

    if (caps->has_vtx_or_svm == 0u) {
        vmm->tier                     = KIRA_TRAPVMM_TIER_NATIVE_ONLY;
        vmm->gpu_path                 = KIRA_TRAPVMM_GPU_NONE;
        vmm->max_vcpus                = 0u;
        vmm->halt_poll_ns             = 0u;
        vmm->in_kernel_irqchip        = 0u;
        vmm->vfio_passthrough_allowed = 0u;
        return 0;
    }

    if (caps->has_ept_or_npt != 0u &&
        caps->has_iommu_vtd != 0u &&
        caps->has_vulkan_12_dgpu != 0u &&
        caps->cpu_threads >= KIRA_TRAPVMM_TIER2_MIN_THREADS &&
        caps->vram_mib >= KIRA_TRAPVMM_TIER2_MIN_VRAM_MIB &&
        caps->host_ram_mib >= 4096u) {
        uint32_t quota = caps->cpu_threads / 2u;
        if (quota < 2u) {
            quota = 2u;
        }
        if (quota > KIRA_TRAPVMM_MAX_VCPUS) {
            quota = KIRA_TRAPVMM_MAX_VCPUS;
        }
        vmm->tier                     = KIRA_TRAPVMM_TIER2_FULL_VMM;
        vmm->gpu_path                 = KIRA_TRAPVMM_GPU_VENUS_DMABUF;
        vmm->max_vcpus                = quota;
        vmm->halt_poll_ns             = KIRA_TRAPVMM_TIER2_HALT_POLL_NS;
        vmm->in_kernel_irqchip        = 1u;
        vmm->vfio_passthrough_allowed = 1u;
        return 0;
    }

    /*
     * Tier 1 Adaptive (e.g., dual-core Haswell VT-x without VT-d/IOMMU):
     *   - Default to single-vCPU quota and zero halt_poll_ns on <= 2 threads
     *   - Route graphics to virtio-gpu 2D + virgl (never Venus or VFIO)
     *   - Hard-block VFIO/PCIe passthrough
     */
    vmm->tier                     = KIRA_TRAPVMM_TIER1_ADAPTIVE;
    vmm->gpu_path                 = KIRA_TRAPVMM_GPU_VIRTIO_2D_VIRGL;
    vmm->in_kernel_irqchip        = 1u;
    vmm->vfio_passthrough_allowed = 0u;
    if (caps->cpu_threads <= 2u) {
        vmm->max_vcpus    = 1u;
        vmm->halt_poll_ns = 0u;
    } else {
        uint32_t quota = caps->cpu_threads / 2u;
        if (quota > KIRA_TRAPVMM_MAX_VCPUS) {
            quota = KIRA_TRAPVMM_MAX_VCPUS;
        }
        vmm->max_vcpus    = quota;
        vmm->halt_poll_ns = 50000u;
    }

    return 0;
}

/*
 * requires: trapvmm_is_valid_ctx(vmm)
 * ensures:  returns 0 and updates active_profile/gpu_path iff hardware tier
 *           permits profile; otherwise leaves *vmm unchanged and returns -errno
 * terminates: O(1)
 * effects:  updates vmm->active_profile and vmm->gpu_path on success
 */
int kira_trapvmm_select_profile(kira_trapvmm_t *vmm,
                                kira_trapvmm_profile_t profile) {
    if (!trapvmm_is_valid_ctx(vmm)) {
        return -EINVAL;
    }

    switch (profile) {
    case KIRA_TRAPVMM_PROFILE_NATIVE_TRANSLATE:
        vmm->active_profile = KIRA_TRAPVMM_PROFILE_NATIVE_TRANSLATE;
        if (vmm->tier == KIRA_TRAPVMM_TIER2_FULL_VMM) {
            vmm->gpu_path = KIRA_TRAPVMM_GPU_VENUS_DMABUF;
        } else if (vmm->tier == KIRA_TRAPVMM_TIER1_ADAPTIVE) {
            vmm->gpu_path = KIRA_TRAPVMM_GPU_VIRTIO_2D_VIRGL;
        } else {
            vmm->gpu_path = KIRA_TRAPVMM_GPU_NONE;
        }
        return 0;

    case KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX:
        if (vmm->hw_caps.has_vtx_or_svm == 0u ||
            vmm->tier == KIRA_TRAPVMM_TIER_NATIVE_ONLY) {
            return -ENODEV;
        }
        if (vmm->tier == KIRA_TRAPVMM_TIER1_ADAPTIVE &&
            vmm->hw_caps.allow_vtx_micro_sandbox == 0u) {
            return -EPERM;
        }
        vmm->active_profile = KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX;
        if (vmm->tier == KIRA_TRAPVMM_TIER2_FULL_VMM) {
            vmm->gpu_path = KIRA_TRAPVMM_GPU_VENUS_DMABUF;
        } else {
            vmm->gpu_path = KIRA_TRAPVMM_GPU_VIRTIO_2D_VIRGL;
        }
        return 0;

    case KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL:
        /* Hard-block VFIO/PCIe passthrough when IOMMU/VT-d is absent */
        if (vmm->hw_caps.has_iommu_vtd == 0u || vmm->hw_caps.has_vtx_or_svm == 0u) {
            return -ENODEV;
        }
        if (vmm->tier != KIRA_TRAPVMM_TIER2_FULL_VMM ||
            vmm->vfio_passthrough_allowed == 0u) {
            return -EPERM;
        }
        vmm->active_profile = KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL;
        vmm->gpu_path       = KIRA_TRAPVMM_GPU_VFIO_PASSTHROUGH;
        return 0;

    default:
        return -EINVAL;
    }
}

/*
 * requires: trapvmm_is_valid_ctx(vmm); space in {MMIO, PIO}; size > 0;
 *           valid non-empty RW access_mask; base + size does not overflow uint64_t
 * ensures:  returns 0 and inserts non-overlapping, non-legacy-blocked region;
 *           returns -EINVAL/-EOVERFLOW/-EPERM/-EEXIST/-ENOSPC on rejection
 * terminates: O(KIRA_TRAPVMM_MAX_REGIONS)
 * effects:  populates one free slot in vmm->regions and increments region_count
 */
int kira_trapvmm_register_region(kira_trapvmm_t *vmm,
                                 kira_trapvmm_space_t space,
                                 uint64_t base,
                                 uint64_t size,
                                 uint32_t access_mask,
                                 uint32_t device_id) {
    if (!trapvmm_is_valid_ctx(vmm)) {
        return -EINVAL;
    }
    if (space != KIRA_TRAPVMM_SPACE_MMIO && space != KIRA_TRAPVMM_SPACE_PIO) {
        return -EINVAL;
    }
    if (size == 0u) {
        return -EINVAL;
    }
    if ((access_mask & ~KIRA_TRAPVMM_ACCESS_VALID_MASK) != 0u ||
        (access_mask & KIRA_TRAPVMM_ACCESS_RW) == 0u) {
        return -EINVAL;
    }
    if (base > UINT64_MAX - size) {
        return -EOVERFLOW;
    }

    const uint64_t end = base + size;

    if (space == KIRA_TRAPVMM_SPACE_PIO) {
        if (base >= KIRA_TRAPVMM_PIO_SPACE_LIMIT ||
            size > KIRA_TRAPVMM_PIO_SPACE_LIMIT - base) {
            return -EOVERFLOW;
        }
        if (trapvmm_is_legacy_blocked_pio(base, end)) {
            return -EPERM;
        }
    }

    int free_idx = -1;
    for (uint32_t i = 0u; i < KIRA_TRAPVMM_MAX_REGIONS; ++i) {
        const kira_trapvmm_region_t *r = &vmm->regions[i];
        if (r->active == 0u) {
            if (free_idx < 0) {
                free_idx = (int)i;
            }
            continue;
        }
        if (r->space == (uint32_t)space) {
            if (r->size == 0u || r->base > UINT64_MAX - r->size) {
                return -EOVERFLOW;
            }
            uint64_t r_end = r->base + r->size;
            if (trapvmm_ranges_overlap(base, end, r->base, r_end)) {
                return -EEXIST;
            }
        }
    }

    if (free_idx < 0 || vmm->region_count >= KIRA_TRAPVMM_MAX_REGIONS) {
        return -ENOSPC;
    }

    kira_trapvmm_region_t *slot = &vmm->regions[(uint32_t)free_idx];
    slot->base        = base;
    slot->size        = size;
    slot->space       = (uint32_t)space;
    slot->access_mask = access_mask;
    slot->device_id   = device_id;
    slot->active      = 1u;
    vmm->region_count++;
    return 0;
}

/*
 * requires: trapvmm_is_valid_ctx(vmm); space in {MMIO, PIO}
 * ensures:  returns 0 and clears matching active region; -ENOENT if absent
 * terminates: O(KIRA_TRAPVMM_MAX_REGIONS)
 * effects:  zeros matching vmm->regions[i] and decrements vmm->region_count
 */
int kira_trapvmm_unregister_region(kira_trapvmm_t *vmm,
                                   kira_trapvmm_space_t space,
                                   uint64_t base) {
    if (!trapvmm_is_valid_ctx(vmm)) {
        return -EINVAL;
    }
    if (space != KIRA_TRAPVMM_SPACE_MMIO && space != KIRA_TRAPVMM_SPACE_PIO) {
        return -EINVAL;
    }

    for (uint32_t i = 0u; i < KIRA_TRAPVMM_MAX_REGIONS; ++i) {
        kira_trapvmm_region_t *r = &vmm->regions[i];
        if (r->active != 0u && r->space == (uint32_t)space && r->base == base) {
            memset(r, 0, sizeof(*r));
            if (vmm->region_count > 0u) {
                vmm->region_count--;
            }
            return 0;
        }
    }
    return -ENOENT;
}

/*
 * requires: trapvmm_is_valid_ctx(vmm); non-empty access_mask subset of RW
 * ensures:  unconditionally rejects privileged MSRs with -EPERM; otherwise
 *           updates existing rule or inserts into vmm->msr_allowlist
 * terminates: O(KIRA_TRAPVMM_MAX_MSR_ALLOW)
 * effects:  mutates vmm->msr_allowlist and vmm->msr_allow_count on success
 */
int kira_trapvmm_allow_msr(kira_trapvmm_t *vmm,
                           uint32_t msr_index,
                           uint32_t access_mask) {
    if (!trapvmm_is_valid_ctx(vmm)) {
        return -EINVAL;
    }
    if ((access_mask & ~KIRA_TRAPVMM_ACCESS_RW) != 0u ||
        (access_mask & KIRA_TRAPVMM_ACCESS_RW) == 0u) {
        return -EINVAL;
    }
    if (trapvmm_is_privileged_msr(msr_index)) {
        return -EPERM;
    }

    int free_idx = -1;
    for (uint32_t i = 0u; i < KIRA_TRAPVMM_MAX_MSR_ALLOW; ++i) {
        kira_trapvmm_msr_rule_t *rule = &vmm->msr_allowlist[i];
        if (rule->active == 0u) {
            if (free_idx < 0) {
                free_idx = (int)i;
            }
            continue;
        }
        if (rule->msr_index == msr_index) {
            rule->access_mask = access_mask;
            return 0;
        }
    }

    if (free_idx < 0 || vmm->msr_allow_count >= KIRA_TRAPVMM_MAX_MSR_ALLOW) {
        return -ENOSPC;
    }

    kira_trapvmm_msr_rule_t *slot = &vmm->msr_allowlist[(uint32_t)free_idx];
    slot->msr_index   = msr_index;
    slot->access_mask = access_mask;
    slot->active      = 1u;
    vmm->msr_allow_count++;
    return 0;
}

/*
 * requires: trapvmm_is_valid_ctx(vmm); vmexit != NULL; out_res != NULL;
 *           space in {KIRA_TRAPVMM_SPACE_MMIO, KIRA_TRAPVMM_SPACE_PIO}
 * ensures:  fail-closed on invalid width/access, overflow, legacy PIO, or
 *           partial region straddling; returns 0 iff fully contained & permitted
 * terminates: O(KIRA_TRAPVMM_MAX_REGIONS)
 * effects:  updates *out_res, vmm->coalesce_pending, and vmm->stats
 */
static int trapvmm_dispatch_mmio_pio(kira_trapvmm_t *vmm,
                                     kira_trapvmm_space_t space,
                                     const kira_trapvmm_exit_t *vmexit,
                                     kira_trapvmm_dispatch_result_t *out_res) {
    const uint32_t rw = vmexit->access_flags;
    if (rw != KIRA_TRAPVMM_ACCESS_READ && rw != KIRA_TRAPVMM_ACCESS_WRITE) {
        sat_inc_u64(&vmm->stats.rejected_access_violation);
        out_res->status = -EINVAL;
        return -EINVAL;
    }

    const uint32_t w = vmexit->width;
    if (w != 1u && w != 2u && w != 4u &&
        !(space == KIRA_TRAPVMM_SPACE_MMIO && w == 8u)) {
        sat_inc_u64(&vmm->stats.rejected_access_violation);
        out_res->status = -EINVAL;
        return -EINVAL;
    }

    if (vmexit->address > UINT64_MAX - (uint64_t)w) {
        sat_inc_u64(&vmm->stats.rejected_unmapped);
        out_res->status = -EOVERFLOW;
        return -EOVERFLOW;
    }

    const uint64_t req_end = vmexit->address + (uint64_t)w;

    if (space == KIRA_TRAPVMM_SPACE_PIO) {
        if (vmexit->address >= KIRA_TRAPVMM_PIO_SPACE_LIMIT ||
            (uint64_t)w > KIRA_TRAPVMM_PIO_SPACE_LIMIT - vmexit->address) {
            sat_inc_u64(&vmm->stats.rejected_unmapped);
            out_res->status = -EPERM;
            return -EPERM;
        }
        if (trapvmm_is_legacy_blocked_pio(vmexit->address, req_end)) {
            sat_inc_u64(&vmm->stats.rejected_privileged);
            out_res->status = -EPERM;
            return -EPERM;
        }
    }

    for (uint32_t i = 0u; i < KIRA_TRAPVMM_MAX_REGIONS; ++i) {
        const kira_trapvmm_region_t *r = &vmm->regions[i];
        if (r->active == 0u || r->space != (uint32_t)space ||
            r->size == 0u || r->base > UINT64_MAX - r->size) {
            continue;
        }
        uint64_t r_end = r->base + r->size;
        /* Full containment required: partial boundary straddling fails closed */
        if (vmexit->address >= r->base && req_end <= r_end) {
            if ((r->access_mask & rw) == 0u) {
                sat_inc_u64(&vmm->stats.rejected_access_violation);
                out_res->matched_device_id = r->device_id;
                out_res->status            = -EPERM;
                return -EPERM;
            }

            if (space == KIRA_TRAPVMM_SPACE_MMIO) {
                sat_inc_u64(&vmm->stats.mmio_handled);
            } else {
                sat_inc_u64(&vmm->stats.pio_handled);
            }

            out_res->matched_device_id = r->device_id;
            out_res->status            = 0;

            if ((r->access_mask & KIRA_TRAPVMM_ACCESS_COALESCE) != 0u &&
                rw == KIRA_TRAPVMM_ACCESS_WRITE) {
                sat_inc_u64(&vmm->stats.coalesced_exits);
                if (vmm->coalesce_pending < UINT32_MAX) {
                    vmm->coalesce_pending++;
                }
                if (vmm->coalesce_watermark > 0u &&
                    vmm->coalesce_pending >= vmm->coalesce_watermark) {
                    vmm->coalesce_pending = 0u;
                    sat_inc_u64(&vmm->stats.coalesced_flushes);
                    out_res->action              = KIRA_TRAPVMM_ACT_ALLOW_HANDLE;
                    out_res->pending_batch_count = 0u;
                } else {
                    out_res->action              = KIRA_TRAPVMM_ACT_COALESCE_BATCH;
                    out_res->pending_batch_count = vmm->coalesce_pending;
                }
                return 0;
            }

            out_res->action              = KIRA_TRAPVMM_ACT_ALLOW_HANDLE;
            out_res->pending_batch_count = vmm->coalesce_pending;
            return 0;
        }
    }

    sat_inc_u64(&vmm->stats.rejected_unmapped);
    out_res->status = -EPERM;
    return -EPERM;
}

/*
 * requires: trapvmm_is_valid_ctx(vmm); vmexit != NULL; out_res != NULL
 * ensures:  initializes *out_res fail-closed (REJECT_FAULT, -EINVAL); returns 0
 *           iff exit is handled/coalesced/fastpath, else negative errno
 * terminates: O(max(KIRA_TRAPVMM_MAX_REGIONS, KIRA_TRAPVMM_MAX_MSR_ALLOW))
 * effects:  mutates *out_res, vmm->stats, and vmm->coalesce_pending
 */
int kira_trapvmm_dispatch_exit(kira_trapvmm_t *vmm,
                               const kira_trapvmm_exit_t *vmexit,
                               kira_trapvmm_dispatch_result_t *out_res) {
    if (out_res != NULL) {
        memset(out_res, 0, sizeof(*out_res));
        out_res->action = KIRA_TRAPVMM_ACT_REJECT_FAULT;
        out_res->status = -EINVAL;
    }

    if (!trapvmm_is_valid_ctx(vmm) || vmexit == NULL || out_res == NULL) {
        return -EINVAL;
    }

    sat_inc_u64(&vmm->stats.total_exits);

    switch (vmexit->exit_reason) {
    case KIRA_TRAPVMM_EXIT_MMIO:
        return trapvmm_dispatch_mmio_pio(vmm, KIRA_TRAPVMM_SPACE_MMIO, vmexit, out_res);

    case KIRA_TRAPVMM_EXIT_PIO:
        return trapvmm_dispatch_mmio_pio(vmm, KIRA_TRAPVMM_SPACE_PIO, vmexit, out_res);

    case KIRA_TRAPVMM_EXIT_MSR: {
        const uint32_t rw = vmexit->access_flags;
        if (rw != KIRA_TRAPVMM_ACCESS_READ && rw != KIRA_TRAPVMM_ACCESS_WRITE) {
            sat_inc_u64(&vmm->stats.rejected_access_violation);
            out_res->status = -EINVAL;
            return -EINVAL;
        }
        if (vmexit->address > UINT32_MAX) {
            sat_inc_u64(&vmm->stats.rejected_privileged);
            out_res->status = -EPERM;
            return -EPERM;
        }
        const uint32_t msr = (uint32_t)vmexit->address;
        if (trapvmm_is_privileged_msr(msr)) {
            sat_inc_u64(&vmm->stats.rejected_privileged);
            out_res->status = -EPERM;
            return -EPERM;
        }
        for (uint32_t i = 0u; i < KIRA_TRAPVMM_MAX_MSR_ALLOW; ++i) {
            const kira_trapvmm_msr_rule_t *rule = &vmm->msr_allowlist[i];
            if (rule->active != 0u && rule->msr_index == msr) {
                if ((rule->access_mask & rw) == 0u) {
                    sat_inc_u64(&vmm->stats.rejected_access_violation);
                    out_res->status = -EPERM;
                    return -EPERM;
                }
                sat_inc_u64(&vmm->stats.msr_handled);
                out_res->action              = KIRA_TRAPVMM_ACT_ALLOW_HANDLE;
                out_res->pending_batch_count = vmm->coalesce_pending;
                out_res->status              = 0;
                return 0;
            }
        }
        sat_inc_u64(&vmm->stats.rejected_privileged);
        out_res->status = -EPERM;
        return -EPERM;
    }

    case KIRA_TRAPVMM_EXIT_HYPERCALL:
        if (!trapvmm_is_allowed_hypercall(vmexit->address)) {
            sat_inc_u64(&vmm->stats.rejected_privileged);
            out_res->status = -EPERM;
            return -EPERM;
        }
        sat_inc_u64(&vmm->stats.hypercalls_handled);
        out_res->action              = KIRA_TRAPVMM_ACT_ALLOW_HANDLE;
        out_res->pending_batch_count = vmm->coalesce_pending;
        out_res->status              = 0;
        return 0;

    case KIRA_TRAPVMM_EXIT_IRQ_EOI:
        if (vmm->in_kernel_irqchip != 0u) {
            sat_inc_u64(&vmm->stats.irqchip_fastpath);
            out_res->action              = KIRA_TRAPVMM_ACT_IN_KERNEL_IRQCHIP;
            out_res->pending_batch_count = vmm->coalesce_pending;
            out_res->status              = 0;
            return 0;
        }
        sat_inc_u64(&vmm->stats.rejected_privileged);
        out_res->status = -EPERM;
        return -EPERM;

    case KIRA_TRAPVMM_EXIT_HLT:
        sat_inc_u64(&vmm->stats.hlt_handled);
        out_res->action              = KIRA_TRAPVMM_ACT_ALLOW_HANDLE;
        out_res->pending_batch_count = vmm->coalesce_pending;
        out_res->status              = 0;
        return 0;

    default:
        sat_inc_u64(&vmm->stats.rejected_privileged);
        out_res->status = -EPERM;
        return -EPERM;
    }
}

/*
 * requires: trapvmm_is_valid_ctx(vmm); out_flushed may be NULL
 * ensures:  vmm->coalesce_pending == 0 on return 0; *out_flushed receives prior
 *           pending count if non-NULL; -EINVAL if context invalid
 * terminates: O(1)
 * effects:  clears vmm->coalesce_pending, increments coalesced_flushes if > 0
 */
int kira_trapvmm_flush_coalesced(kira_trapvmm_t *vmm, uint32_t *out_flushed) {
    if (out_flushed != NULL) {
        *out_flushed = 0u;
    }
    if (!trapvmm_is_valid_ctx(vmm)) {
        return -EINVAL;
    }

    uint32_t flushed = vmm->coalesce_pending;
    if (flushed > 0u) {
        vmm->coalesce_pending = 0u;
        sat_inc_u64(&vmm->stats.coalesced_flushes);
    }
    if (out_flushed != NULL) {
        *out_flushed = flushed;
    }
    return 0;
}

/*
 * Contract: trapvmm_score_exit_anomaly_i8
 *   requires:   none (invalid/NULL vmm fails closed with 127).
 *   ensures:    returns 0-float INT8 VM-exit anomaly score in [0, 127].
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
static int8_t trapvmm_score_exit_anomaly_i8(const kira_trapvmm_t *vmm) {
    if (!trapvmm_is_valid_ctx(vmm)) {
        return 127;
    }
    int32_t score = 0;
    if (vmm->stats.rejected_privileged > 0ULL) {
        score += 48;
    }
    if (vmm->stats.rejected_access_violation > 0ULL) {
        score += 32;
    }
    if (vmm->stats.rejected_unmapped > 4ULL) {
        score += 24;
    }
    uint64_t rejected_sum = sat_add_u64(vmm->stats.rejected_privileged,
                                        vmm->stats.rejected_access_violation);
    if (vmm->stats.total_exits >= 16ULL &&
        (rejected_sum > (UINT64_MAX / 4ULL) ||
         (rejected_sum * 4ULL) >= vmm->stats.total_exits)) {
        score += 24;
    }
    if (score < 0) {
        score = 0;
    } else if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * requires: true
 * ensures:  returns 0 iff all Tier 1/Tier 2 policy and trap-dispatch checks pass
 * terminates: O(1)
 * effects:  stack-local test state only; zero heap, zero static .bss
 */
int kira_trapvmm_selftest(void) {
    kira_trapvmm_t vmm;
    kira_trapvmm_dispatch_result_t res;

    /* 1. Tier 1 Adaptive profile: Haswell 2C/2T, VT-x, no VT-d, 113 MiB VRAM */
    kira_trapvmm_hw_caps_t g3240_caps = {
        2u, 2u, 8192u, 113u,
        1u, 1u, 0u, 0u, 0u
    };
    if (kira_trapvmm_init(&vmm, &g3240_caps) != 0 ||
        vmm.tier != KIRA_TRAPVMM_TIER1_ADAPTIVE ||
        vmm.gpu_path != KIRA_TRAPVMM_GPU_VIRTIO_2D_VIRGL ||
        vmm.max_vcpus != 1u ||
        vmm.vfio_passthrough_allowed != 0u) {
        return -1;
    }
    if (kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) != -ENODEV) {
        return -2;
    }
    if (kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX) != -EPERM) {
        return -3;
    }

    /* Opt-in Tier 1 CPU-only VT-x micro-sandbox succeeds; VFIO still hard-blocked */
    g3240_caps.allow_vtx_micro_sandbox = 1u;
    if (kira_trapvmm_init(&vmm, &g3240_caps) != 0 ||
        kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX) != 0 ||
        kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) != -ENODEV) {
        return -4;
    }

    /* 2. Tier 2 Full VMM: 8C/16T, VT-x + EPT + VT-d + Vulkan 1.2 dGPU */
    kira_trapvmm_hw_caps_t tier2_caps = {
        8u, 16u, 32768u, 8192u,
        1u, 1u, 1u, 1u, 0u
    };
    if (kira_trapvmm_init(&vmm, &tier2_caps) != 0 ||
        vmm.tier != KIRA_TRAPVMM_TIER2_FULL_VMM ||
        vmm.vfio_passthrough_allowed != 1u ||
        kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) != 0 ||
        vmm.gpu_path != KIRA_TRAPVMM_GPU_VFIO_PASSTHROUGH) {
        return -5;
    }

    /* 3. MMIO/PIO registration: non-overlap, overflow-proof, legacy PIO deny */
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     0xFE000000ULL, 0x1000ULL,
                                     KIRA_TRAPVMM_ACCESS_RW | KIRA_TRAPVMM_ACCESS_COALESCE,
                                     10u) != 0) {
        return -6;
    }
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     0xFE000800ULL, 0x1000ULL,
                                     KIRA_TRAPVMM_ACCESS_READ, 11u) != -EEXIST) {
        return -7;
    }
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     UINT64_MAX - 0xFFULL, 0x200ULL,
                                     KIRA_TRAPVMM_ACCESS_READ, 12u) != -EOVERFLOW) {
        return -8;
    }
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                     0x0020ULL, 2ULL,
                                     KIRA_TRAPVMM_ACCESS_RW, 13u) != -EPERM) {
        return -9;
    }

    /* 4. Deterministic dispatch, coalescing, and fail-closed privileged MSR reject */
    kira_trapvmm_exit_t mmio_write = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_WRITE,
        0xFE000050ULL, 4u, 1ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &mmio_write, &res) != 0 ||
        res.action != KIRA_TRAPVMM_ACT_COALESCE_BATCH ||
        res.matched_device_id != 10u ||
        vmm.stats.coalesced_exits != 1u) {
        return -10;
    }

    kira_trapvmm_exit_t bad_msr = {
        KIRA_TRAPVMM_EXIT_MSR, KIRA_TRAPVMM_ACCESS_WRITE,
        0xC0000082ULL, 0u, 0ULL /* IA32_LSTAR */
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &bad_msr, &res) != -EPERM ||
        res.action != KIRA_TRAPVMM_ACT_REJECT_FAULT ||
        vmm.stats.rejected_privileged != 1u) {
        return -11;
    }

    uint32_t flushed = 0u;
    if (kira_trapvmm_flush_coalesced(&vmm, &flushed) != 0 || flushed != 1u) {
        return -12;
    }

    /* 5. 0-float INT8 TrapVMM exit anomaly scorer */
    if (trapvmm_score_exit_anomaly_i8(NULL) != 127) {
        return -13;
    }
    if (trapvmm_score_exit_anomaly_i8(&vmm) < 48) {
        return -14;
    }
    vmm.stats.rejected_privileged = 0u;
    vmm.stats.rejected_access_violation = 0u;
    vmm.stats.rejected_unmapped = 0u;
    if (trapvmm_score_exit_anomaly_i8(&vmm) != 0) {
        return -15;
    }

    /* 6. Negative regressions: invalid init, bounds, straddling, privileged MSR */
    kira_trapvmm_hw_caps_t bad_caps = { 4u, 2u, 4096u, 512u, 1u, 1u, 1u, 1u, 0u };
    if (kira_trapvmm_init(NULL, &g3240_caps) != -EINVAL ||
        kira_trapvmm_init(&vmm, &bad_caps) != -EINVAL) {
        return -16;
    }
    if (kira_trapvmm_init(&vmm, &tier2_caps) != 0 ||
        kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     0xFE000000ULL, 0ULL,
                                     KIRA_TRAPVMM_ACCESS_READ, 20u) != -EINVAL ||
        kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                     0xFFFFULL, 2ULL,
                                     KIRA_TRAPVMM_ACCESS_READ, 21u) != -EOVERFLOW ||
        kira_trapvmm_allow_msr(&vmm, 0xC0000080u, KIRA_TRAPVMM_ACCESS_READ) != -EPERM) {
        return -17;
    }
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     0xFE000000ULL, 0x1000ULL,
                                     KIRA_TRAPVMM_ACCESS_RW, 22u) != 0) {
        return -18;
    }
    kira_trapvmm_exit_t straddle_mmio = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_READ,
        0xFE000FFEU, 4u, 0ULL
    };
    kira_trapvmm_exit_t bad_width_mmio = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_READ,
        0xFE000000ULL, 3u, 0ULL
    };
    kira_trapvmm_exit_t bad_rw_mmio = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_RW,
        0xFE000000ULL, 4u, 0ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &straddle_mmio, &res) != -EPERM ||
        kira_trapvmm_dispatch_exit(&vmm, &bad_width_mmio, &res) != -EINVAL ||
        kira_trapvmm_dispatch_exit(&vmm, &bad_rw_mmio, &res) != -EINVAL ||
        kira_trapvmm_dispatch_exit(&vmm, NULL, &res) != -EINVAL ||
        res.action != KIRA_TRAPVMM_ACT_REJECT_FAULT) {
        return -19;
    }

    return 0;
}

/*
 * Contract: kira_mvm_syscall_anomaly_score_i8
 *   requires:   true (any uint32_t inputs and bool seccomp_active).
 *   ensures:    computes a 0-float INT8 anomaly score in [0, 127] (fail-closed
 *               127 on high-risk unguarded/anomalous syscall patterns).
 *   terminates: always (bounded 8-iteration bit-count loop).
 *   effects:    none (pure integer function).
 */
int8_t kira_mvm_syscall_anomaly_score_i8(uint32_t syscall_nr,
                                             uint32_t unknown_streak,
                                             uint32_t arg_anomaly_bits,
                                             bool seccomp_active) {
    int32_t score = 0;

    if (!seccomp_active) {
        score += 48;
    }

    uint32_t streak_clamped = (unknown_streak > 8u) ? 8u : unknown_streak;
    score += (int32_t)streak_clamped * 12;

    uint32_t bits = arg_anomaly_bits & 0xFFu;
    int32_t arg_hits = 0;
    for (uint32_t i = 0u; i < 8u; ++i) {
        if ((bits & (1u << i)) != 0u) {
            arg_hits++;
        }
    }
    score += arg_hits * 16;

    if (syscall_nr > 512u) {
        score += 24;
    }

    if (score < 0) {
        score = 0;
    } else if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * requires: true
 * ensures:  returns 0 iff all seccomp syscall anomaly scorer checks pass
 * terminates: O(1)
 * effects:  none (pure)
 */
int kira_seccomp_anomaly_selftest(void) {
    /* Baseline active seccomp with clean syscall -> 0 */
    if (kira_mvm_syscall_anomaly_score_i8(1u, 0u, 0u, true) != 0) {
        return -1;
    }
    /* Missing seccomp adds +48 */
    if (kira_mvm_syscall_anomaly_score_i8(1u, 0u, 0u, false) != 48) {
        return -2;
    }
    /* Unknown streak + arg anomalies + high syscall nr clamp at 127 */
    if (kira_mvm_syscall_anomaly_score_i8(999u, 6u, 0x0Fu, false) != 127) {
        return -3;
    }
    /* Active seccomp with 2 arg flags -> 32 */
    if (kira_mvm_syscall_anomaly_score_i8(9u, 0u, 0x03u, true) != 32) {
        return -4;
    }
    return 0;
}

/* =========================================================================
 * Deterministic Replayable Proof/Contract Record (kira_l3_proof_rec_t)
 * ========================================================================= */

#define KIRA_MVM_L3_PROOF_MAGIC   0x4B4C3350u /* "KL3P" */
#define KIRA_MVM_L3_PROOF_VERSION 1u
#define KIRA_MVM_L3_LANE_ID       1u

typedef struct kira_l3_proof_rec {
    uint32_t magic;
    uint16_t version;
    uint16_t lane_id;
    uint32_t op_count;
    uint32_t policy_flags;
    int32_t  last_status;
    int8_t   anomaly_score_i8;
    uint8_t  sealed;
    uint8_t  wx_enforced;
    uint8_t  hugepage_active;
    uint64_t state_digest;
    uint64_t prev_chain_digest;
    uint64_t proof_chain_digest;
} kira_l3_proof_rec_t;

_Static_assert(sizeof(kira_l3_proof_rec_t) == 48u,
               "kira_l3_proof_rec_t must be compact 48-byte proof record");

/*
 * Contract: kira_mvm_fnv1a64
 *   requires:   true (NULL-safe; returns seed/basis if data == NULL or len == 0).
 *   ensures:    returns deterministic 64-bit FNV-1a digest over [data, data + len)
 *               seeded from seed (or FNV offset basis when seed == 0).
 *   terminates: always, in len iterations.
 *   effects:    none (pure read-only hash).
 */
static uint64_t kira_mvm_fnv1a64(uint64_t seed, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = (seed == 0ULL) ? 0xcbf29ce484222325ULL : seed;
    if (p == NULL || len == 0u) {
        return h;
    }
    for (size_t i = 0u; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/*
 * Contract: kira_mvm_l3_proof_emit
 *   requires:   out_rec != NULL.
 *   ensures:    zero-initializes *out_rec, populates canonical MVM/TrapVMM
 *               state digest, anomaly_score_i8, and chained proof_chain_digest,
 *               returning KIRA_MVM_OK; returns KIRA_MVM_ERR_INVALID if out_rec == NULL.
 *   terminates: always (O(1)).
 *   effects:    mutates *out_rec only; zero heap allocation, zero syscalls.
 */
static int kira_mvm_l3_proof_emit(uint32_t op_count,
                                  uint32_t policy_flags,
                                  int32_t last_status,
                                  int8_t anomaly_score_i8,
                                  bool sealed,
                                  bool hugepage_active,
                                  uint64_t state_digest,
                                  uint64_t prev_chain_digest,
                                  kira_l3_proof_rec_t *out_rec) {
    if (out_rec == NULL) {
        return KIRA_MVM_ERR_INVALID;
    }
    memset(out_rec, 0, sizeof(*out_rec));
    out_rec->magic = KIRA_MVM_L3_PROOF_MAGIC;
    out_rec->version = KIRA_MVM_L3_PROOF_VERSION;
    out_rec->lane_id = KIRA_MVM_L3_LANE_ID;
    out_rec->op_count = op_count;
    out_rec->policy_flags = policy_flags;
    out_rec->last_status = last_status;
    out_rec->anomaly_score_i8 = anomaly_score_i8;
    out_rec->sealed = (uint8_t)(sealed ? 1u : 0u);
    out_rec->wx_enforced = 1u;
    out_rec->hugepage_active = (uint8_t)(hugepage_active ? 1u : 0u);
    out_rec->state_digest = state_digest;
    out_rec->prev_chain_digest = prev_chain_digest;
    out_rec->proof_chain_digest = kira_mvm_fnv1a64(
        0ULL, out_rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    return KIRA_MVM_OK;
}

/*
 * Contract: kira_mvm_l3_proof_verify
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff rec != NULL, magic/version/lane match,
 *               sealed <= 1, hugepage_active <= 1, wx_enforced == 1,
 *               0 <= anomaly_score_i8 < 64, and recomputed
 *               proof_chain_digest matches rec->proof_chain_digest.
 *   terminates: always (O(1) constant-time).
 *   effects:    none (pure read-only verification).
 */
static bool kira_mvm_l3_proof_verify(const kira_l3_proof_rec_t *rec) {
    if (rec == NULL ||
        rec->magic != KIRA_MVM_L3_PROOF_MAGIC ||
        rec->version != KIRA_MVM_L3_PROOF_VERSION ||
        rec->lane_id != KIRA_MVM_L3_LANE_ID ||
        rec->sealed > 1u ||
        rec->hugepage_active > 1u ||
        rec->wx_enforced != 1u ||
        rec->anomaly_score_i8 < 0 ||
        rec->anomaly_score_i8 >= 64) {
        return false;
    }
    uint64_t expected = kira_mvm_fnv1a64(
        0ULL, rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    return (expected ^ rec->proof_chain_digest) == 0ULL;
}

/*
 * Contract: kira_mvm_l3_proof_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff proof emission, chaining, verification, and
 *               tamper rejection all succeed.
 *   terminates: always (O(1)).
 *   effects:    none external (stack-local proof records only).
 */
static int kira_mvm_l3_proof_selftest(void) {
    kira_l3_proof_rec_t r1;
    kira_l3_proof_rec_t r2;
    if (kira_mvm_l3_proof_emit(1u, 0x03u, KIRA_MVM_OK, 0, true, true,
                               0x123456789ABCDEF0ULL, 0ULL, &r1) != KIRA_MVM_OK ||
        !kira_mvm_l3_proof_verify(&r1)) {
        return -1;
    }
    if (kira_mvm_l3_proof_emit(2u, 0x07u, KIRA_MVM_OK, 16, true, true,
                               0x0FEDCBA987654321ULL, r1.proof_chain_digest, &r2) != KIRA_MVM_OK ||
        !kira_mvm_l3_proof_verify(&r2) ||
        r2.prev_chain_digest != r1.proof_chain_digest) {
        return -2;
    }
    r2.state_digest ^= 1ULL;
    if (kira_mvm_l3_proof_verify(&r2) || kira_mvm_l3_proof_verify(NULL)) {
        return -3;
    }
    kira_l3_proof_rec_t r_neg;
    if (kira_mvm_l3_proof_emit(3u, 0x07u, KIRA_MVM_OK, -1, true, true,
                               0x0FEDCBA987654321ULL, 0ULL, &r_neg) != KIRA_MVM_OK ||
        kira_mvm_l3_proof_verify(&r_neg)) {
        return -4;
    }
    return 0;
}

/* =========================================================================
 * Out-of-Band Hugepage Region Descriptor Table (kira_mvm_rdt_t)
 * ========================================================================= */

#define KIRA_MVM_RDT_MAGIC          0x4B524454u /* "KRDT" */
#define KIRA_MVM_RDT_VERSION        1u
#define KIRA_MVM_RDT_MAX_EXT        64u
#define KIRA_MVM_RDT_EXT_ALLOC      (1u << 0)
#define KIRA_MVM_RDT_EXT_PINNED     (1u << 1)
#define KIRA_MVM_RDT_EXT_VALID_MASK (KIRA_MVM_RDT_EXT_ALLOC | KIRA_MVM_RDT_EXT_PINNED)
#define KIRA_MVM_RDT_AGE_SHIFT_MAX  3u

typedef struct kira_mvm_rdt_ext {
    uint64_t offset;      /* byte offset from backing base (4 KiB-aligned) */
    uint32_t length;      /* byte length of extent (4 KiB-aligned, > 0) */
    uint32_t owner_id;    /* owner tag (0 when free) */
    uint16_t flags;       /* KIRA_MVM_RDT_EXT_* */
    uint8_t  age_bin;     /* 0=hot, 1=warm, 2=cool, 3=cold */
    uint8_t  access_bits; /* clock-hand reference history */
    uint32_t reserved;    /* reserved, must be 0 */
} kira_mvm_rdt_ext_t;

_Static_assert(sizeof(kira_mvm_rdt_ext_t) == 24u,
               "kira_mvm_rdt_ext_t must be 24 bytes");

typedef struct kira_mvm_rdt {
    uint32_t           magic;
    uint32_t           version;
    uint64_t           total_bytes;
    uint64_t           used_bytes;
    uint64_t           free_bytes;
    uint32_t           ext_count;
    uint32_t           clock_hand;
    uint32_t           alloc_ops;
    uint32_t           free_ops;
    kira_mvm_rdt_ext_t exts[KIRA_MVM_RDT_MAX_EXT];
} kira_mvm_rdt_t;

_Static_assert(sizeof(kira_mvm_rdt_t) == 1584u,
               "kira_mvm_rdt_t must be 1584 bytes");

/*
 * Contract: kira_mvm_rdt_init
 *   requires:   rdt != NULL; backing != NULL && backing->ptr != NULL;
 *               effective span is page-aligned, >= KIRA_MVM_PAGE_SIZE,
 *               and <= UINT32_MAX (no 4 MiB cap)
 *   ensures:    returns KIRA_MVM_OK with one free extent covering [0, span),
 *               used_bytes == 0, free_bytes == total_bytes == span, ext_count == 1;
 *               returns KIRA_MVM_ERR_INVALID otherwise
 *   terminates: O(1)
 *   effects:    zeros and initializes *rdt; zero heap allocation, zero .bss
 */
kira_mvm_err_t kira_mvm_rdt_init(kira_mvm_rdt_t *rdt,
                                 const kira_huge_buf_t *backing,
                                 uint64_t backing_bytes) {
    if (rdt == NULL || backing == NULL || backing->ptr == NULL) {
        return KIRA_MVM_ERR_INVALID;
    }

    uint64_t span = (backing->mapped_len > 0u)
                        ? (uint64_t)backing->mapped_len
                        : backing_bytes;
    if (backing_bytes > 0u && backing->mapped_len > 0u &&
        backing_bytes > (uint64_t)backing->mapped_len) {
        return KIRA_MVM_ERR_INVALID;
    }
    if (span < KIRA_MVM_PAGE_SIZE ||
        (span & (KIRA_MVM_PAGE_SIZE - 1ULL)) != 0ULL ||
        span > (uint64_t)UINT32_MAX) {
        return KIRA_MVM_ERR_INVALID;
    }

    memset(rdt, 0, sizeof(*rdt));
    rdt->magic       = KIRA_MVM_RDT_MAGIC;
    rdt->version     = KIRA_MVM_RDT_VERSION;
    rdt->total_bytes = span;
    rdt->used_bytes  = 0u;
    rdt->free_bytes  = span;
    rdt->ext_count   = 1u;
    rdt->clock_hand  = 0u;

    rdt->exts[0].offset      = 0u;
    rdt->exts[0].length      = (uint32_t)span;
    rdt->exts[0].owner_id    = 0u;
    rdt->exts[0].flags       = 0u;
    rdt->exts[0].age_bin     = 3u;
    rdt->exts[0].access_bits = 0u;
    rdt->exts[0].reserved    = 0u;
    return KIRA_MVM_OK;
}

/*
 * Contract: kira_mvm_rdt_alloc_2m
 *   requires:   rdt initialized with valid magic/version; owner_id != 0;
 *               req_bytes > 0; flags subset of KIRA_MVM_RDT_EXT_VALID_MASK;
 *               out_offset != NULL
 *   ensures:    on KIRA_MVM_OK, allocates a 4 KiB-aligned owner-tagged extent
 *               (splitting a larger free extent when ext_count < KIRA_MVM_RDT_MAX_EXT),
 *               sets *out_offset, and preserves used_bytes + free_bytes == total_bytes;
 *               on error, leaves *rdt unchanged and *out_offset == 0
 *   terminates: bounded by KIRA_MVM_RDT_MAX_EXT
 *   effects:    mutates *rdt descriptor slots and accounting counters, and *out_offset
 */
kira_mvm_err_t kira_mvm_rdt_alloc_2m(kira_mvm_rdt_t *rdt,
                                     uint32_t owner_id,
                                     uint32_t req_bytes,
                                     uint16_t flags,
                                     uint64_t *out_offset) {
    if (out_offset != NULL) {
        *out_offset = 0u;
    }
    if (rdt == NULL || out_offset == NULL ||
        rdt->magic != KIRA_MVM_RDT_MAGIC ||
        rdt->version != KIRA_MVM_RDT_VERSION ||
        rdt->ext_count == 0u || rdt->ext_count > KIRA_MVM_RDT_MAX_EXT ||
        owner_id == 0u || req_bytes == 0u ||
        (flags & ~KIRA_MVM_RDT_EXT_VALID_MASK) != 0u) {
        return KIRA_MVM_ERR_INVALID;
    }
    if (rdt->used_bytes > rdt->total_bytes ||
        rdt->free_bytes != (rdt->total_bytes - rdt->used_bytes)) {
        return KIRA_MVM_ERR_INVALID;
    }

    const uint32_t page_mask = (uint32_t)(KIRA_MVM_PAGE_SIZE - 1ULL);
    if (req_bytes > UINT32_MAX - page_mask) {
        return KIRA_MVM_ERR_INVALID;
    }
    const uint32_t alloc_len = (req_bytes + page_mask) & ~page_mask;
    if (alloc_len == 0u || (uint64_t)alloc_len > rdt->free_bytes) {
        return KIRA_MVM_ERR_INVALID;
    }

    for (uint32_t i = 0u; i < rdt->ext_count; ++i) {
        kira_mvm_rdt_ext_t *e = &rdt->exts[i];
        if (e->offset > rdt->total_bytes ||
            (uint64_t)e->length > rdt->total_bytes - e->offset ||
            (e->offset & (KIRA_MVM_PAGE_SIZE - 1ULL)) != 0ULL ||
            (e->length & page_mask) != 0u ||
            (e->flags & ~KIRA_MVM_RDT_EXT_VALID_MASK) != 0u) {
            return KIRA_MVM_ERR_INVALID;
        }
        if ((e->flags & KIRA_MVM_RDT_EXT_ALLOC) != 0u || e->length < alloc_len) {
            continue;
        }
        if (e->length > alloc_len) {
            if (rdt->ext_count >= KIRA_MVM_RDT_MAX_EXT) {
                /* Cannot split; keep scanning for an exact-fit free extent */
                continue;
            }
            for (uint32_t j = rdt->ext_count; j > i + 1u; --j) {
                rdt->exts[j] = rdt->exts[j - 1u];
            }
            kira_mvm_rdt_ext_t *rem = &rdt->exts[i + 1u];
            rem->offset      = e->offset + (uint64_t)alloc_len;
            rem->length      = e->length - alloc_len;
            rem->owner_id    = 0u;
            rem->flags       = 0u;
            rem->age_bin     = 3u;
            rem->access_bits = 0u;
            rem->reserved    = 0u;
            rdt->ext_count++;
            e->length = alloc_len;
        }

        e->owner_id    = owner_id;
        e->flags       = (uint16_t)(KIRA_MVM_RDT_EXT_ALLOC |
                                    (flags & KIRA_MVM_RDT_EXT_PINNED));
        e->age_bin     = 0u;
        e->access_bits = 1u;
        e->reserved    = 0u;

        rdt->used_bytes += (uint64_t)alloc_len;
        rdt->free_bytes -= (uint64_t)alloc_len;
        if (rdt->alloc_ops < UINT32_MAX) {
            rdt->alloc_ops++;
        }
        *out_offset = e->offset;
        return KIRA_MVM_OK;
    }

    return KIRA_MVM_ERR_INVALID;
}

/*
 * Contract: kira_mvm_rdt_free_coalesce
 *   requires:   rdt initialized with valid magic/version; owner_id != 0;
 *               matching extent exists at offset, is allocated, unpinned,
 *               and matches owner_id exactly
 *   ensures:    on KIRA_MVM_OK, frees the extent, optionally issues MADV_DONTNEED
 *               on mapped backing, performs immediate bidirectional adjacent
 *               coalescing, and preserves used_bytes + free_bytes == total_bytes;
 *               on error (owner mismatch, pinned, missing), leaves *rdt unchanged
 *   terminates: bounded by KIRA_MVM_RDT_MAX_EXT
 *   effects:    mutates *rdt descriptor slots/counters; optional MADV_DONTNEED
 */
kira_mvm_err_t kira_mvm_rdt_free_coalesce(kira_mvm_rdt_t *rdt,
                                          kira_huge_buf_t *backing,
                                          uint64_t offset,
                                          uint32_t owner_id,
                                          bool dontneed) {
    if (rdt == NULL ||
        rdt->magic != KIRA_MVM_RDT_MAGIC ||
        rdt->version != KIRA_MVM_RDT_VERSION ||
        rdt->ext_count == 0u || rdt->ext_count > KIRA_MVM_RDT_MAX_EXT ||
        owner_id == 0u) {
        return KIRA_MVM_ERR_INVALID;
    }
    if (rdt->used_bytes > rdt->total_bytes ||
        rdt->free_bytes != (rdt->total_bytes - rdt->used_bytes)) {
        return KIRA_MVM_ERR_INVALID;
    }

    uint32_t idx = rdt->ext_count;
    for (uint32_t i = 0u; i < rdt->ext_count; ++i) {
        if (rdt->exts[i].offset == offset) {
            idx = i;
            break;
        }
    }
    if (idx >= rdt->ext_count) {
        return KIRA_MVM_ERR_INVALID;
    }

    kira_mvm_rdt_ext_t *e = &rdt->exts[idx];
    if ((e->flags & KIRA_MVM_RDT_EXT_ALLOC) == 0u ||
        e->owner_id != owner_id ||
        (e->flags & KIRA_MVM_RDT_EXT_PINNED) != 0u) {
        return KIRA_MVM_ERR_INVALID;
    }

    const uint32_t freed_len = e->length;
    if (freed_len == 0u ||
        (e->offset & (KIRA_MVM_PAGE_SIZE - 1ULL)) != 0ULL ||
        (freed_len & (uint32_t)(KIRA_MVM_PAGE_SIZE - 1ULL)) != 0u ||
        e->offset > rdt->total_bytes ||
        (uint64_t)freed_len > rdt->total_bytes - e->offset ||
        (uint64_t)freed_len > rdt->used_bytes) {
        return KIRA_MVM_ERR_INVALID;
    }

    if (dontneed && backing != NULL && backing->ptr != NULL &&
        backing->mapped_len > 0u &&
        offset <= (uint64_t)SIZE_MAX) {
        (void)mvm_reclaim_guest_ram_2m(backing, (size_t)offset, (size_t)freed_len);
    }

    e->owner_id    = 0u;
    e->flags       = 0u;
    e->age_bin     = 3u;
    e->access_bits = 0u;
    e->reserved    = 0u;

    rdt->used_bytes -= (uint64_t)freed_len;
    rdt->free_bytes += (uint64_t)freed_len;
    if (rdt->free_ops < UINT32_MAX) {
        rdt->free_ops++;
    }

    /* Immediate right-adjacent coalesce */
    while (idx + 1u < rdt->ext_count) {
        kira_mvm_rdt_ext_t *cur = &rdt->exts[idx];
        kira_mvm_rdt_ext_t *nxt = &rdt->exts[idx + 1u];
        if ((nxt->flags & KIRA_MVM_RDT_EXT_ALLOC) != 0u ||
            cur->offset + (uint64_t)cur->length != nxt->offset ||
            cur->length > UINT32_MAX - nxt->length) {
            break;
        }
        cur->length += nxt->length;
        for (uint32_t j = idx + 1u; j + 1u < rdt->ext_count; ++j) {
            rdt->exts[j] = rdt->exts[j + 1u];
        }
        rdt->ext_count--;
        memset(&rdt->exts[rdt->ext_count], 0, sizeof(rdt->exts[0]));
    }

    /* Immediate left-adjacent coalesce */
    if (idx > 0u) {
        kira_mvm_rdt_ext_t *prv = &rdt->exts[idx - 1u];
        kira_mvm_rdt_ext_t *cur = &rdt->exts[idx];
        if ((prv->flags & KIRA_MVM_RDT_EXT_ALLOC) == 0u &&
            prv->offset <= rdt->total_bytes &&
            (uint64_t)prv->length <= rdt->total_bytes - prv->offset &&
            prv->offset + (uint64_t)prv->length == cur->offset &&
            prv->length <= UINT32_MAX - cur->length) {
            prv->length += cur->length;
            for (uint32_t j = idx; j + 1u < rdt->ext_count; ++j) {
                rdt->exts[j] = rdt->exts[j + 1u];
            }
            rdt->ext_count--;
            memset(&rdt->exts[rdt->ext_count], 0, sizeof(rdt->exts[0]));
        }
    }

    if (rdt->clock_hand >= rdt->ext_count) {
        rdt->clock_hand = 0u;
    }
    return KIRA_MVM_OK;
}

/*
 * Contract: kira_mvm_rdt_age_and_bins
 *   requires:   rdt initialized with valid magic/version and conserved byte totals;
 *               balloon may be NULL
 *   ensures:    advances clock hand by min(scan_steps, ext_count) aging unpinned
 *               allocated extents toward cold bin 3, updates balloon->ws_bin_bytes[0..3]
 *               when balloon != NULL, and returns a 0-float INT8 pressure/fragmentation
 *               score in [0, 126], or 127 fail-closed on invalid/inconsistent state
 *   terminates: bounded by KIRA_MVM_RDT_MAX_EXT
 *   effects:    mutates rdt clock_hand/age_bin/access_bits and optional balloon->ws_bin_bytes
 */
int8_t kira_mvm_rdt_age_and_bins(kira_mvm_rdt_t *rdt,
                                 kira_mvm_balloon_t *balloon,
                                 uint32_t scan_steps) {
    if (rdt == NULL ||
        rdt->magic != KIRA_MVM_RDT_MAGIC ||
        rdt->version != KIRA_MVM_RDT_VERSION ||
        rdt->total_bytes == 0u ||
        rdt->ext_count == 0u || rdt->ext_count > KIRA_MVM_RDT_MAX_EXT ||
        rdt->used_bytes > rdt->total_bytes ||
        rdt->free_bytes != (rdt->total_bytes - rdt->used_bytes)) {
        return 127;
    }

    const uint32_t steps = (scan_steps > rdt->ext_count)
                               ? rdt->ext_count
                               : scan_steps;
    for (uint32_t s = 0u; s < steps; ++s) {
        uint32_t idx = rdt->clock_hand % rdt->ext_count;
        rdt->clock_hand = (idx + 1u) % rdt->ext_count;
        kira_mvm_rdt_ext_t *e = &rdt->exts[idx];
        if ((e->flags & KIRA_MVM_RDT_EXT_ALLOC) == 0u ||
            (e->flags & KIRA_MVM_RDT_EXT_PINNED) != 0u) {
            continue;
        }
        if (e->access_bits != 0u) {
            e->access_bits >>= 1u;
        } else if (e->age_bin < KIRA_MVM_RDT_AGE_SHIFT_MAX) {
            e->age_bin++;
        }
    }

    uint64_t bins[KIRA_MVM_WS_BINS] = {0u, 0u, 0u, 0u};
    uint64_t sum_used = 0u;
    uint64_t sum_free = 0u;
    for (uint32_t i = 0u; i < rdt->ext_count; ++i) {
        const kira_mvm_rdt_ext_t *e = &rdt->exts[i];
        if (e->offset > rdt->total_bytes ||
            (uint64_t)e->length > rdt->total_bytes - e->offset) {
            return 127;
        }
        if ((e->flags & KIRA_MVM_RDT_EXT_ALLOC) != 0u) {
            uint8_t b = (e->age_bin < KIRA_MVM_WS_BINS) ? e->age_bin : 3u;
            bins[b] = sat_add_u64(bins[b], (uint64_t)e->length);
            sum_used = sat_add_u64(sum_used, (uint64_t)e->length);
        } else {
            sum_free = sat_add_u64(sum_free, (uint64_t)e->length);
        }
    }

    if (sum_used != rdt->used_bytes || sum_free != rdt->free_bytes ||
        sat_add_u64(sum_used, sum_free) != rdt->total_bytes) {
        return 127;
    }

    if (balloon != NULL) {
        for (uint32_t b = 0u; b < KIRA_MVM_WS_BINS; ++b) {
            balloon->ws_bin_bytes[b] = bins[b];
        }
    }

    /* 0-float INT8 score in [0, 126]: used share + cold share + fragmentation */
    uint64_t used_bps = (rdt->used_bytes <= (UINT64_MAX / 10000u))
                            ? ((rdt->used_bytes * 10000u) / rdt->total_bytes)
                            : 10000u;
    uint32_t used_pts = (uint32_t)((used_bps * 70u) / 10000u);

    uint32_t cold_pts = 0u;
    if (rdt->used_bytes > 0u) {
        uint64_t cold_bps = (bins[3] <= (UINT64_MAX / 10000u))
                                ? ((bins[3] * 10000u) / rdt->used_bytes)
                                : 10000u;
        cold_pts = (uint32_t)((cold_bps * 30u) / 10000u);
    }

    uint32_t frag_pts = (rdt->ext_count * 26u) / KIRA_MVM_RDT_MAX_EXT;
    uint32_t score = used_pts + cold_pts + frag_pts;
    if (score > 126u) {
        score = 126u;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_mvm_rdt_selftest
 *   requires:   true
 *   ensures:    returns 0 iff alloc/split, owner-mismatch reject, pinned-free reject,
 *               bidirectional coalesce, clock-hand aging bins, and total byte
 *               conservation checks all pass
 *   terminates: O(1)
 *   effects:    stack-local test state and bounded 2 MiB test mmap/munmap only
 */
static int kira_mvm_rdt_selftest(void) {
    kira_huge_buf_t arena = {0};
    if (!mvm_alloc_guest_ram_2m(KIRA_HUGEPAGE_SIZE, &arena)) {
        return -1;
    }

    kira_mvm_rdt_t rdt;
    kira_mvm_balloon_t bl;
    memset(&bl, 0, sizeof(bl));
    const uint64_t span = (arena.mapped_len > 0u)
                              ? (uint64_t)arena.mapped_len
                              : (uint64_t)KIRA_HUGEPAGE_SIZE;

    /* 1. Init & conservation */
    if (kira_mvm_rdt_init(NULL, &arena, span) != KIRA_MVM_ERR_INVALID ||
        kira_mvm_rdt_init(&rdt, &arena, span) != KIRA_MVM_OK ||
        rdt.ext_count != 1u ||
        rdt.used_bytes != 0u ||
        rdt.free_bytes != span ||
        rdt.total_bytes != span) {
        kira_huge_free(&arena);
        return -2;
    }

    /* 2. Alloc & split (3 extents: A=256 KiB, B=512 KiB, C=256 KiB pinned) */
    uint64_t off_a = 0u, off_b = 0u, off_c = 0u;
    const uint32_t sz_a = 256u * 1024u;
    const uint32_t sz_b = 512u * 1024u;
    const uint32_t sz_c = 256u * 1024u;
    if (kira_mvm_rdt_alloc_2m(&rdt, 101u, sz_a, 0u, &off_a) != KIRA_MVM_OK ||
        kira_mvm_rdt_alloc_2m(&rdt, 202u, sz_b, 0u, &off_b) != KIRA_MVM_OK ||
        kira_mvm_rdt_alloc_2m(&rdt, 303u, sz_c, KIRA_MVM_RDT_EXT_PINNED, &off_c) != KIRA_MVM_OK) {
        kira_huge_free(&arena);
        return -3;
    }
    if (off_a != 0u || off_b != (uint64_t)sz_a || off_c != (uint64_t)(sz_a + sz_b) ||
        rdt.ext_count != 4u ||
        rdt.used_bytes + rdt.free_bytes != rdt.total_bytes) {
        kira_huge_free(&arena);
        return -4;
    }

    /* 3. Owner-mismatch reject & pinned-free reject (state must stay intact) */
    const uint64_t used_before = rdt.used_bytes;
    if (kira_mvm_rdt_free_coalesce(&rdt, &arena, off_a, 999u, false) != KIRA_MVM_ERR_INVALID ||
        kira_mvm_rdt_free_coalesce(&rdt, &arena, off_c, 303u, false) != KIRA_MVM_ERR_INVALID ||
        rdt.used_bytes != used_before || rdt.ext_count != 4u) {
        kira_huge_free(&arena);
        return -5;
    }

    /* 4. Clock-hand aging feeds ws_bin_bytes[0..3] with INT8 guard [0..126] */
    int8_t s0 = kira_mvm_rdt_age_and_bins(&rdt, &bl, rdt.ext_count);
    if (s0 < 0 || s0 >= 127 ||
        bl.ws_bin_bytes[0] != (uint64_t)(sz_a + sz_b + sz_c)) {
        kira_huge_free(&arena);
        return -6;
    }
    /* Three more full passes age unpinned A+B from hot(0)->cold(3); pinned C stays hot(0) */
    for (int pass = 0; pass < 3; ++pass) {
        int8_t sp = kira_mvm_rdt_age_and_bins(&rdt, &bl, rdt.ext_count);
        if (sp < 0 || sp >= 127) {
            kira_huge_free(&arena);
            return -7;
        }
    }
    if (bl.ws_bin_bytes[0] != (uint64_t)sz_c ||
        bl.ws_bin_bytes[3] != (uint64_t)(sz_a + sz_b)) {
        kira_huge_free(&arena);
        return -8;
    }

    /* Fail-closed 127 on NULL or corrupted byte accounting */
    if (kira_mvm_rdt_age_and_bins(NULL, &bl, 1u) != 127) {
        kira_huge_free(&arena);
        return -9;
    }
    rdt.free_bytes ^= 0x1000ULL;
    if (kira_mvm_rdt_age_and_bins(&rdt, &bl, 1u) != 127) {
        kira_huge_free(&arena);
        return -10;
    }
    rdt.free_bytes ^= 0x1000ULL;

    /* 5. Bidirectional adjacent coalescing + optional MADV_DONTNEED */
    /* Unpin C, free C (right-coalesce with tail free), free A, free B (bridges A + C) */
    rdt.exts[2].flags &= (uint16_t)(~KIRA_MVM_RDT_EXT_PINNED);
    if (kira_mvm_rdt_free_coalesce(&rdt, &arena, off_c, 303u, true) != KIRA_MVM_OK ||
        rdt.ext_count != 3u) {
        kira_huge_free(&arena);
        return -11;
    }
    if (kira_mvm_rdt_free_coalesce(&rdt, &arena, off_a, 101u, false) != KIRA_MVM_OK ||
        rdt.ext_count != 3u) {
        kira_huge_free(&arena);
        return -12;
    }
    if (kira_mvm_rdt_free_coalesce(&rdt, &arena, off_b, 202u, true) != KIRA_MVM_OK ||
        rdt.ext_count != 1u ||
        rdt.used_bytes != 0u ||
        rdt.free_bytes != rdt.total_bytes ||
        rdt.exts[0].offset != 0u ||
        rdt.exts[0].length != (uint32_t)rdt.total_bytes) {
        kira_huge_free(&arena);
        return -13;
    }

    kira_huge_free(&arena);
    return 0;
}

/*
 * requires: true
 * ensures:  returns 0 iff all seccomp syscall anomaly scorer, RDT, and proof ledger checks pass
 * terminates: O(1)
 * effects:  stack-local test state and bounded test mmap/munmap only
 */
int kira_seccomp_anomaly_selftest_with_proof(void) {
    if (kira_seccomp_anomaly_selftest() != 0) {
        return -1;
    }
    if (kira_mvm_rdt_selftest() != 0) {
        return -2;
    }
    return kira_mvm_l3_proof_selftest();
}
