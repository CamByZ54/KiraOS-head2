/*
 * KiraOS v0.1.0-alpha — N150 Kira-MiniBoot Implementation
 *
 * Clean-room pure C11 implementation:
 *   - ZERO static .bss globals (all state caller-owned; only const .rodata)
 *   - Deterministic PID-1 5-stage early boot dependency ordering
 *   - Sub-second per-stage & total microsecond latency budget enforcement
 *   - Constant-time dm-verity SHA-256 root-hash verification (fail-closed)
 *   - Strict 3-failure A/B slot rollback + Dual-MiniOS recovery fallback
 *   - CRC-32C (Castagnoli) dual-mirror BCR arbitration
 *   - Exact 31-byte TCG TPM2_CC_NV_Increment command builder
 *   - O(16) cross_domain DMA-BUF fence timeout watchdog
 *   - Bounded JSON status formatter & built-in selftest
 */

#include "kira_miniboot.h"

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ============================================================================
 * Internal Pure Helpers (0 B .bss, const .rodata only)
 * ============================================================================ */

static const uint32_t k_default_stage_budgets[KIRA_BOOT_STAGE_COUNT] = {
    KIRA_BUDGET_EARLY_FS_US,
    KIRA_BUDGET_VERITY_US,
    KIRA_BUDGET_CGROUPV2_US,
    KIRA_BUDGET_SECURITY_US,
    KIRA_BUDGET_PIVOT_US
};

static const char *const k_stage_names[KIRA_BOOT_STAGE_COUNT] = {
    "early_fs",
    "verity",
    "cgroupv2",
    "security",
    "pivot"
};

static uint32_t crc32c_bytes(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (unsigned bit = 0u; bit < 8u; bit++) {
            uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1u) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

static uint8_t ct_mem_diff32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff;
}

static int is_all_zero32(const uint8_t buf[32]) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        acc |= buf[i];
    }
    return (acc == 0u) ? 1 : 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

static void put_be16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[1] = (uint8_t)(v & 0xFFu);
}

static void put_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24u) & 0xFFu);
    dst[1] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[2] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[3] = (uint8_t)(v & 0xFFu);
}

static int slot_is_bootable(const kira_slot_meta_t *s) {
    if (s == NULL) {
        return 0;
    }
    if (s->prio == 0u) {
        return 0;
    }
    if (s->eio_strikes >= KIRA_MAX_EIO_STRIKES) {
        return 0;
    }
    if (s->successful == 0u && s->tries_left == 0u) {
        return 0;
    }
    return 1;
}

/* ============================================================================
 * Dual-Mirror BCR CRC-32C & Arbitration
 * ============================================================================ */

uint32_t kira_mb_bcr_crc32c(const kira_bcr_t *bcr) {
    if (bcr == NULL) {
        return 0u;
    }
    return crc32c_bytes((const uint8_t *)bcr, offsetof(kira_bcr_t, crc32c));
}

void kira_mb_bcr_seal(kira_bcr_t *bcr) {
    if (bcr == NULL) {
        return;
    }
    bcr->magic = KIRA_BCR_MAGIC;
    bcr->crc32c = kira_mb_bcr_crc32c(bcr);
}

int kira_mb_bcr_verify(const kira_bcr_t *bcr) {
    if (bcr == NULL) {
        return KIRA_MB_ERR_INVALID;
    }
    if (bcr->magic != KIRA_BCR_MAGIC) {
        return KIRA_MB_ERR_INVALID;
    }
    if (bcr->active_idx > 1u || bcr->minios_prio > 1u) {
        return KIRA_MB_ERR_INVALID;
    }
    if (kira_mb_bcr_crc32c(bcr) != bcr->crc32c) {
        return KIRA_MB_ERR_INVALID;
    }
    return KIRA_MB_OK;
}

int kira_mb_bcr_pick_mirror(const kira_bcr_t *mirror0,
                            const kira_bcr_t *mirror1,
                            kira_bcr_t *out_active) {
    if (out_active == NULL) {
        return KIRA_MB_ERR_INVALID;
    }

    int v0 = (mirror0 != NULL && kira_mb_bcr_verify(mirror0) == KIRA_MB_OK);
    int v1 = (mirror1 != NULL && kira_mb_bcr_verify(mirror1) == KIRA_MB_OK);

    if (v0 && v1) {
        if (mirror1->generation > mirror0->generation) {
            *out_active = *mirror1;
        } else {
            *out_active = *mirror0;
        }
        return KIRA_MB_OK;
    }
    if (v0) {
        *out_active = *mirror0;
        return KIRA_MB_OK;
    }
    if (v1) {
        *out_active = *mirror1;
        return KIRA_MB_OK;
    }
    return KIRA_MB_ERR_INVALID;
}

/* ============================================================================
 * dm-verity EIO Strike Recording & Verified A/B -> Dual-MiniOS Selection
 * ============================================================================ */

void kira_mb_record_verity_eio(kira_bcr_t *bcr) {
    if (bcr == NULL) {
        return;
    }
    uint8_t idx = (bcr->active_idx < 2u) ? bcr->active_idx : 0u;
    if (bcr->slots[idx].eio_strikes < 255u) {
        bcr->slots[idx].eio_strikes++;
    }
    if (bcr->slots[idx].eio_strikes >= KIRA_MAX_EIO_STRIKES) {
        bcr->slots[idx].prio = 0u;
        bcr->slots[idx].tries_left = 0u;
        bcr->slots[idx].successful = 0u;
        bcr->recovery_req = (uint8_t)KIRA_REC_INVALID_OS;

        uint8_t alt = (uint8_t)(idx ^ 1u);
        if (slot_is_bootable(&bcr->slots[alt])) {
            bcr->active_idx = alt;
        }
    }
    bcr->generation++;
    kira_mb_bcr_seal(bcr);
}

void kira_mb_stage_epoch_promotion(kira_bcr_t *bcr, uint64_t tpm_rollback_ver) {
    if (bcr == NULL) {
        return;
    }
    uint8_t idx = (bcr->active_idx < 2u) ? bcr->active_idx : 0u;
    if (bcr->slots[idx].successful != 0u &&
        (uint64_t)bcr->slots[idx].sec_version > tpm_rollback_ver) {
        bcr->promote_pending = 1u;
        bcr->generation++;
        kira_mb_bcr_seal(bcr);
    }
}

kira_boot_target_t kira_mb_select_target(kira_bcr_t *bcr,
                                         uint64_t tpm_rollback_ver,
                                         const kira_image_probe_t runtime_probes[2],
                                         const kira_image_probe_t minios_probes[2],
                                         uint8_t physical_presence) {
    if (bcr == NULL || runtime_probes == NULL || minios_probes == NULL) {
        return KIRA_TARGET_HALT;
    }

    if (physical_presence == 0u && bcr->recovery_req != (uint8_t)KIRA_REC_MANUAL) {
        uint8_t order[2];
        if (bcr->slots[1].prio > bcr->slots[0].prio) {
            order[0] = 1u;
            order[1] = 0u;
        } else if (bcr->slots[0].prio > bcr->slots[1].prio) {
            order[0] = 0u;
            order[1] = 1u;
        } else {
            uint8_t cur = (bcr->active_idx < 2u) ? bcr->active_idx : 0u;
            order[0] = cur;
            order[1] = (uint8_t)(cur ^ 1u);
        }

        for (size_t i = 0u; i < 2u; i++) {
            uint8_t s = order[i];
            const kira_slot_meta_t *meta = &bcr->slots[s];
            const kira_image_probe_t *probe = &runtime_probes[s];

            if (!slot_is_bootable(meta)) {
                continue;
            }
            if (probe->sig_valid == 0u) {
                continue;
            }
            if (probe->key_domain != KIRA_KEY_DOMAIN_RUNTIME) {
                continue;
            }
            if ((uint64_t)probe->sec_version < tpm_rollback_ver ||
                (uint64_t)meta->sec_version < tpm_rollback_ver) {
                continue;
            }

            if (bcr->slots[s].successful == 0u && bcr->slots[s].tries_left > 0u) {
                bcr->slots[s].tries_left--;
            }
            bcr->active_idx = s;
            bcr->recovery_req = (uint8_t)KIRA_REC_NONE;
            bcr->generation++;
            kira_mb_bcr_seal(bcr);
            return (s == 0u) ? KIRA_TARGET_SLOT_A : KIRA_TARGET_SLOT_B;
        }
    }

    /* Fallback to Dual-MiniOS recovery partitions */
    uint8_t first = (bcr->minios_prio == 1u) ? 1u : 0u;
    uint8_t minios_order[2] = { first, (uint8_t)(first ^ 1u) };
    for (size_t i = 0u; i < 2u; i++) {
        uint8_t m = minios_order[i];
        const kira_image_probe_t *probe = &minios_probes[m];
        if (probe->sig_valid == 0u) {
            continue;
        }
        if (probe->key_domain != KIRA_KEY_DOMAIN_MINIOS) {
            continue;
        }
        if ((uint64_t)probe->sec_version < tpm_rollback_ver) {
            continue;
        }
        if (bcr->recovery_req == (uint8_t)KIRA_REC_NONE) {
            bcr->recovery_req = (uint8_t)KIRA_REC_NO_KERNEL;
        }
        bcr->generation++;
        kira_mb_bcr_seal(bcr);
        return (m == 0u) ? KIRA_TARGET_MINIOS_A : KIRA_TARGET_MINIOS_B;
    }

    bcr->recovery_req = (uint8_t)KIRA_REC_NO_KERNEL;
    bcr->generation++;
    kira_mb_bcr_seal(bcr);
    return KIRA_TARGET_HALT;
}

/* ============================================================================
 * Exact 31-Byte TCG TPM2_CC_NV_Increment Command Builder
 * ============================================================================ */

int kira_mb_build_tpm2_nv_increment(uint32_t auth_handle,
                                    uint32_t nv_index,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    size_t *out_len) {
    if (out_buf == NULL) {
        return KIRA_MB_ERR_INVALID;
    }
    if (out_cap < KIRA_TPM2_NV_INCREMENT_CMD_SIZE) {
        return KIRA_MB_ERR_BUFFER_TOO_SMALL;
    }

    /* 10 B header: TPM2_ST_SESSIONS (0x8002), size (31), TPM2_CC_NV_Increment */
    put_be16(out_buf + 0u, 0x8002u);
    put_be32(out_buf + 2u, KIRA_TPM2_NV_INCREMENT_CMD_SIZE);
    put_be32(out_buf + 6u, KIRA_TPM2_CC_NV_INCREMENT);

    /* 8 B handles: authHandle + nvIndex */
    put_be32(out_buf + 10u, auth_handle);
    put_be32(out_buf + 14u, nv_index);

    /* 13 B PWAP auth area: authSize(9) + TPM_RS_PW + nonce(0) + attrs(0) + hmac(0) */
    put_be32(out_buf + 18u, 9u);
    put_be32(out_buf + 22u, 0x40000009u);
    put_be16(out_buf + 26u, 0x0000u);
    out_buf[28] = 0x00u;
    put_be16(out_buf + 29u, 0x0000u);

    if (out_len != NULL) {
        *out_len = KIRA_TPM2_NV_INCREMENT_CMD_SIZE;
    }
    return KIRA_MB_OK;
}

/* ============================================================================
 * cross_domain DMA-BUF Fence Timeout Watchdog (O(16) bounded, 0 B BSS)
 * ============================================================================ */

void kira_mb_fence_wd_init(kira_fence_wd_t *wd, uint32_t vm_ctx_id) {
    if (wd == NULL) {
        return;
    }
    memset(wd, 0, sizeof(*wd));
    wd->vm_ctx_id = vm_ctx_id;
    for (size_t i = 0u; i < KIRA_FENCE_WD_SLOTS; i++) {
        wd->entries[i].sync_fd = -1;
    }
}

int kira_mb_fence_wd_arm(kira_fence_wd_t *wd,
                         uint64_t fence_id,
                         int32_t sync_fd,
                         uint64_t now_ns) {
    if (wd == NULL || wd->quarantined != 0u) {
        return KIRA_MB_ERR_INVALID;
    }
    for (size_t i = 0u; i < KIRA_FENCE_WD_SLOTS; i++) {
        if (wd->entries[i].active == 0u) {
            wd->entries[i].fence_id = fence_id;
            wd->entries[i].submit_ns = now_ns;
            wd->entries[i].sync_fd = sync_fd;
            wd->entries[i].active = 1u;
            wd->entries[i].soft_tripped = 0u;
            return KIRA_MB_OK;
        }
    }
    return KIRA_MB_ERR_BUFFER_TOO_SMALL;
}

int kira_mb_fence_wd_complete(kira_fence_wd_t *wd, uint64_t fence_id) {
    if (wd == NULL) {
        return KIRA_MB_ERR_INVALID;
    }
    for (size_t i = 0u; i < KIRA_FENCE_WD_SLOTS; i++) {
        if (wd->entries[i].active != 0u && wd->entries[i].fence_id == fence_id) {
            wd->entries[i].active = 0u;
            wd->entries[i].soft_tripped = 0u;
            wd->entries[i].fence_id = 0ULL;
            wd->entries[i].submit_ns = 0ULL;
            wd->entries[i].sync_fd = -1;
            return KIRA_MB_OK;
        }
    }
    return KIRA_MB_ERR_INVALID;
}

kira_fence_action_t kira_mb_fence_wd_tick(kira_fence_wd_t *wd,
                                          uint64_t now_ns,
                                          uint64_t *out_evicted_fence_id) {
    if (wd == NULL) {
        return KIRA_FENCE_OK;
    }
    if (wd->quarantined != 0u) {
        return KIRA_FENCE_QUARANTINE;
    }

    int saw_soft = 0;
    for (size_t i = 0u; i < KIRA_FENCE_WD_SLOTS; i++) {
        kira_fence_entry_t *e = &wd->entries[i];
        if (e->active == 0u) {
            continue;
        }
        uint64_t age = (now_ns >= e->submit_ns) ? (now_ns - e->submit_ns) : 0ULL;
        if (age >= KIRA_FENCE_HARD_NS) {
            uint64_t evicted = e->fence_id;
            e->active = 0u;
            e->soft_tripped = 0u;
            e->fence_id = 0ULL;
            e->submit_ns = 0ULL;
            e->sync_fd = -1;
            if (out_evicted_fence_id != NULL) {
                *out_evicted_fence_id = evicted;
            }
            if (wd->hard_timeouts < UINT32_MAX) {
                wd->hard_timeouts++;
            }
            if (wd->hard_timeouts >= KIRA_FENCE_QUARANTINE_HITS) {
                wd->quarantined = 1u;
                return KIRA_FENCE_QUARANTINE;
            }
            return KIRA_FENCE_FORCE_SIGNAL;
        }
        if (age >= KIRA_FENCE_SOFT_NS) {
            e->soft_tripped = 1u;
            saw_soft = 1;
        }
    }

    return saw_soft ? KIRA_FENCE_SKIP_COMMIT : KIRA_FENCE_OK;
}

/* ============================================================================
 * PID-1 Early Boot Pipeline & Rollback Implementation
 * ============================================================================ */

int kira_miniboot_init(kira_miniboot_ctx_t *ctx,
                       uint8_t active_slot,
                       uint32_t total_budget_us) {
    if (ctx == NULL || active_slot > 1u) {
        return KIRA_MB_ERR_INVALID;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->magic = KIRA_BCR_MAGIC;
    ctx->active_slot = active_slot;
    ctx->total_budget_us =
        (total_budget_us > 0u) ? total_budget_us : KIRA_MINIBOOT_TOTAL_BUDGET_US;

    for (size_t i = 0u; i < KIRA_BOOT_STAGE_COUNT; i++) {
        ctx->stages[i].budget_us = k_default_stage_budgets[i];
        ctx->stages[i].status = KIRA_MB_OK;
    }

    ctx->bcr.magic = KIRA_BCR_MAGIC;
    ctx->bcr.generation = 1u;
    ctx->bcr.active_idx = active_slot;
    ctx->bcr.recovery_req = (uint8_t)KIRA_REC_NONE;

    uint8_t alt = (uint8_t)(active_slot ^ 1u);
    ctx->bcr.slots[active_slot].prio = 15u;
    ctx->bcr.slots[active_slot].tries_left = KIRA_MINIBOOT_MAX_BOOT_FAILURES;
    ctx->bcr.slots[active_slot].successful = 0u;
    ctx->bcr.slots[active_slot].sec_version = 1u;

    ctx->bcr.slots[alt].prio = 10u;
    ctx->bcr.slots[alt].tries_left = KIRA_MINIBOOT_MAX_BOOT_FAILURES;
    ctx->bcr.slots[alt].successful = 1u;
    ctx->bcr.slots[alt].sec_version = 1u;

    kira_mb_bcr_seal(&ctx->bcr);
    return KIRA_MB_OK;
}

int kira_miniboot_set_stage_budget(kira_miniboot_ctx_t *ctx,
                                   kira_boot_stage_t stage,
                                   uint32_t budget_us) {
    if (ctx == NULL || stage >= KIRA_BOOT_STAGE_COUNT || budget_us == 0u) {
        return KIRA_MB_ERR_INVALID;
    }
    ctx->stages[stage].budget_us = budget_us;
    return KIRA_MB_OK;
}

int kira_miniboot_bind_roothash(kira_miniboot_ctx_t *ctx,
                                const uint8_t expected_sha256[KIRA_MINIBOOT_ROOTHASH_BYTES]) {
    if (ctx == NULL || expected_sha256 == NULL) {
        return KIRA_MB_ERR_INVALID;
    }
    if (is_all_zero32(expected_sha256)) {
        return KIRA_MB_ERR_INVALID;
    }
    memcpy(ctx->expected_roothash, expected_sha256, KIRA_MINIBOOT_ROOTHASH_BYTES);
    ctx->roothash_bound = 1u;
    ctx->roothash_verified = 0u;
    return KIRA_MB_OK;
}

int kira_miniboot_bind_roothash_hex(kira_miniboot_ctx_t *ctx, const char *hex64) {
    if (ctx == NULL || hex64 == NULL) {
        return KIRA_MB_ERR_INVALID;
    }
    uint8_t digest[KIRA_MINIBOOT_ROOTHASH_BYTES];
    for (size_t i = 0u; i < KIRA_MINIBOOT_ROOTHASH_BYTES; i++) {
        int hi = hex_nibble(hex64[i * 2u]);
        int lo = hex_nibble(hex64[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return KIRA_MB_ERR_INVALID;
        }
        digest[i] = (uint8_t)((hi << 4) | lo);
    }
    if (hex64[KIRA_MINIBOOT_ROOTHASH_HEX] != '\0') {
        return KIRA_MB_ERR_INVALID;
    }
    return kira_miniboot_bind_roothash(ctx, digest);
}

int kira_miniboot_verify_roothash(kira_miniboot_ctx_t *ctx,
                                  const uint8_t measured_sha256[KIRA_MINIBOOT_ROOTHASH_BYTES]) {
    if (ctx == NULL || measured_sha256 == NULL || ctx->roothash_bound == 0u) {
        if (ctx != NULL) {
            ctx->aborted = 1u;
            ctx->last_error = KIRA_MB_ERR_ROOTHASH_MISMATCH;
        }
        return KIRA_MB_ERR_ROOTHASH_MISMATCH;
    }

    memcpy(ctx->measured_roothash, measured_sha256, KIRA_MINIBOOT_ROOTHASH_BYTES);
    if (ct_mem_diff32(ctx->expected_roothash, ctx->measured_roothash) != 0u) {
        ctx->roothash_verified = 0u;
        ctx->aborted = 1u;
        ctx->last_error = KIRA_MB_ERR_ROOTHASH_MISMATCH;
        ctx->bcr.recovery_req = (uint8_t)KIRA_REC_INVALID_OS;
        ctx->bcr.generation++;
        kira_mb_bcr_seal(&ctx->bcr);
        return KIRA_MB_ERR_ROOTHASH_MISMATCH;
    }

    ctx->roothash_verified = 1u;
    return KIRA_MB_OK;
}

int kira_miniboot_run_stage(kira_miniboot_ctx_t *ctx,
                            kira_boot_stage_t stage,
                            uint32_t elapsed_us,
                            int stage_rc) {
    if (ctx == NULL || stage >= KIRA_BOOT_STAGE_COUNT) {
        return KIRA_MB_ERR_INVALID;
    }
    if (ctx->aborted != 0u) {
        return KIRA_MB_ERR_ABORTED;
    }
    if ((uint32_t)stage != ctx->next_stage) {
        ctx->aborted = 1u;
        ctx->last_error = KIRA_MB_ERR_ORDER;
        return KIRA_MB_ERR_ORDER;
    }

    kira_boot_stage_rec_t *rec = &ctx->stages[stage];
    rec->elapsed_us = elapsed_us;

    if (UINT32_MAX - ctx->total_elapsed_us < elapsed_us) {
        ctx->total_elapsed_us = UINT32_MAX;
    } else {
        ctx->total_elapsed_us += elapsed_us;
    }

    if (stage == KIRA_BOOT_STAGE_VERITY &&
        (ctx->roothash_bound == 0u || ctx->roothash_verified == 0u)) {
        rec->status = KIRA_MB_ERR_ROOTHASH_MISMATCH;
        ctx->aborted = 1u;
        ctx->last_error = KIRA_MB_ERR_ROOTHASH_MISMATCH;
        return KIRA_MB_ERR_ROOTHASH_MISMATCH;
    }

    if (stage_rc != 0) {
        rec->status = stage_rc;
        ctx->aborted = 1u;
        ctx->last_error = stage_rc;
        return stage_rc;
    }

    if (elapsed_us > rec->budget_us || ctx->total_elapsed_us > ctx->total_budget_us) {
        rec->overrun = 1u;
        rec->status = KIRA_MB_ERR_BUDGET_OVERRUN;
        ctx->aborted = 1u;
        ctx->last_error = KIRA_MB_ERR_BUDGET_OVERRUN;
        return KIRA_MB_ERR_BUDGET_OVERRUN;
    }

    rec->completed = 1u;
    rec->status = KIRA_MB_OK;
    ctx->next_stage++;
    return KIRA_MB_OK;
}

int kira_miniboot_commit_boot(kira_miniboot_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_MB_ERR_INVALID;
    }
    if (ctx->aborted != 0u) {
        return KIRA_MB_ERR_ABORTED;
    }
    if (ctx->next_stage != KIRA_BOOT_STAGE_COUNT) {
        return KIRA_MB_ERR_ORDER;
    }
    if (ctx->roothash_bound == 0u || ctx->roothash_verified == 0u) {
        return KIRA_MB_ERR_ROOTHASH_MISMATCH;
    }

    uint8_t cur = (ctx->active_slot < 2u) ? ctx->active_slot : 0u;
    ctx->boot_committed = 1u;
    ctx->failed_boots[cur] = 0u;
    ctx->bcr.slots[cur].successful = 1u;
    ctx->bcr.slots[cur].eio_strikes = 0u;
    ctx->bcr.recovery_req = (uint8_t)KIRA_REC_NONE;
    ctx->bcr.generation++;
    kira_mb_bcr_seal(&ctx->bcr);
    return KIRA_MB_OK;
}

kira_boot_target_t kira_miniboot_record_boot_failure(kira_miniboot_ctx_t *ctx,
                                                     kira_rec_reason_t reason) {
    if (ctx == NULL) {
        return KIRA_TARGET_HALT;
    }

    uint8_t cur = (ctx->active_slot < 2u) ? ctx->active_slot : 0u;
    uint8_t alt = (uint8_t)(cur ^ 1u);

    ctx->aborted = 1u;
    if (ctx->failed_boots[cur] < 255u) {
        ctx->failed_boots[cur]++;
    }
    if (ctx->bcr.slots[cur].tries_left > 0u) {
        ctx->bcr.slots[cur].tries_left--;
    }
    ctx->bcr.recovery_req = (uint8_t)reason;

    if (ctx->failed_boots[cur] >= KIRA_MINIBOOT_MAX_BOOT_FAILURES) {
        /* Fail-closed demotion of active slot after 3 failed boots */
        ctx->bcr.slots[cur].prio = 0u;
        ctx->bcr.slots[cur].tries_left = 0u;
        ctx->bcr.slots[cur].successful = 0u;

        if (ctx->failed_boots[alt] < KIRA_MINIBOOT_MAX_BOOT_FAILURES &&
            slot_is_bootable(&ctx->bcr.slots[alt])) {
            ctx->active_slot = alt;
            ctx->bcr.active_idx = alt;
            ctx->rollback_triggered = 1u;
            ctx->last_error = KIRA_MB_ERR_ROLLBACK_REQUIRED;
            ctx->bcr.generation++;
            kira_mb_bcr_seal(&ctx->bcr);
            return (alt == 0u) ? KIRA_TARGET_SLOT_A : KIRA_TARGET_SLOT_B;
        }

        ctx->last_error = KIRA_MB_ERR_NO_BOOTABLE_SLOT;
        ctx->bcr.generation++;
        kira_mb_bcr_seal(&ctx->bcr);
        return KIRA_TARGET_HALT;
    }

    ctx->bcr.generation++;
    kira_mb_bcr_seal(&ctx->bcr);
    return (cur == 0u) ? KIRA_TARGET_SLOT_A : KIRA_TARGET_SLOT_B;
}

const char *kira_miniboot_stage_name(kira_boot_stage_t stage) {
    if (stage >= KIRA_BOOT_STAGE_COUNT) {
        return "unknown";
    }
    return k_stage_names[stage];
}

int kira_miniboot_format_json(const kira_miniboot_ctx_t *ctx,
                              char *out_buf,
                              size_t out_cap,
                              size_t *out_len) {
    if (ctx == NULL || out_buf == NULL || out_cap == 0u) {
        return KIRA_MB_ERR_INVALID;
    }

    size_t pos = 0u;
    int n = snprintf(
        out_buf + pos,
        out_cap - pos,
        "{\"active_slot\":\"%s\",\"aborted\":%s,\"committed\":%s,"
        "\"rollback\":%s,\"roothash_verified\":%s,"
        "\"total_elapsed_us\":%" PRIu32 ",\"total_budget_us\":%" PRIu32 ","
        "\"failed_boots\":[%u,%u],\"last_error\":%" PRId32 ",\"stages\":[",
        (ctx->active_slot == 0u) ? "A" : "B",
        (ctx->aborted != 0u) ? "true" : "false",
        (ctx->boot_committed != 0u) ? "true" : "false",
        (ctx->rollback_triggered != 0u) ? "true" : "false",
        (ctx->roothash_verified != 0u) ? "true" : "false",
        ctx->total_elapsed_us,
        ctx->total_budget_us,
        (unsigned)ctx->failed_boots[0],
        (unsigned)ctx->failed_boots[1],
        ctx->last_error);
    if (n < 0 || (size_t)n >= out_cap - pos) {
        return KIRA_MB_ERR_BUFFER_TOO_SMALL;
    }
    pos += (size_t)n;

    for (size_t i = 0u; i < KIRA_BOOT_STAGE_COUNT; i++) {
        const kira_boot_stage_rec_t *s = &ctx->stages[i];
        n = snprintf(
            out_buf + pos,
            out_cap - pos,
            "%s{\"name\":\"%s\",\"elapsed_us\":%" PRIu32 ",\"budget_us\":%" PRIu32
            ",\"completed\":%s,\"overrun\":%s,\"status\":%" PRId32 "}",
            (i > 0u) ? "," : "",
            k_stage_names[i],
            s->elapsed_us,
            s->budget_us,
            (s->completed != 0u) ? "true" : "false",
            (s->overrun != 0u) ? "true" : "false",
            s->status);
        if (n < 0 || (size_t)n >= out_cap - pos) {
            return KIRA_MB_ERR_BUFFER_TOO_SMALL;
        }
        pos += (size_t)n;
    }

    n = snprintf(out_buf + pos, out_cap - pos, "]}");
    if (n < 0 || (size_t)n >= out_cap - pos) {
        return KIRA_MB_ERR_BUFFER_TOO_SMALL;
    }
    pos += (size_t)n;

    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_MB_OK;
}

/* ============================================================================
 * Built-In Deterministic Selftest
 * ============================================================================ */

int kira_miniboot_selftest(void) {
    /* 1. Nominal sub-second 5-stage verified boot + JSON formatting */
    kira_miniboot_ctx_t ctx;
    uint8_t root_hash[KIRA_MINIBOOT_ROOTHASH_BYTES];
    for (size_t i = 0u; i < KIRA_MINIBOOT_ROOTHASH_BYTES; i++) {
        root_hash[i] = (uint8_t)(0xA0u + i);
    }

    if (kira_miniboot_init(&ctx, 0u, KIRA_MINIBOOT_TOTAL_BUDGET_US) != KIRA_MB_OK) {
        return -1;
    }
    if (kira_miniboot_bind_roothash(&ctx, root_hash) != KIRA_MB_OK) {
        return -2;
    }
    if (kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_EARLY_FS, 45000u, 0) != KIRA_MB_OK) {
        return -3;
    }
    if (kira_miniboot_verify_roothash(&ctx, root_hash) != KIRA_MB_OK) {
        return -4;
    }
    if (kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_VERITY, 90000u, 0) != KIRA_MB_OK) {
        return -5;
    }
    if (kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_CGROUPV2, 20000u, 0) != KIRA_MB_OK) {
        return -6;
    }
    if (kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_SECURITY, 50000u, 0) != KIRA_MB_OK) {
        return -7;
    }
    if (kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_PIVOT, 60000u, 0) != KIRA_MB_OK) {
        return -8;
    }
    if (kira_miniboot_commit_boot(&ctx) != KIRA_MB_OK) {
        return -9;
    }

    char json[1024];
    size_t json_len = 0u;
    if (kira_miniboot_format_json(&ctx, json, sizeof(json), &json_len) != KIRA_MB_OK ||
        json_len == 0u) {
        return -10;
    }

    /* 2. Corrupted root-hash fail-closed abort */
    kira_miniboot_ctx_t bad_ctx;
    uint8_t bad_hash[KIRA_MINIBOOT_ROOTHASH_BYTES];
    memcpy(bad_hash, root_hash, sizeof(bad_hash));
    bad_hash[31] ^= 0x01u;
    if (kira_miniboot_init(&bad_ctx, 0u, 0u) != KIRA_MB_OK ||
        kira_miniboot_bind_roothash(&bad_ctx, root_hash) != KIRA_MB_OK ||
        kira_miniboot_verify_roothash(&bad_ctx, bad_hash) != KIRA_MB_ERR_ROOTHASH_MISMATCH ||
        bad_ctx.aborted != 1u) {
        return -11;
    }

    /* 3. Stage budget overrun detection */
    kira_miniboot_ctx_t slow_ctx;
    if (kira_miniboot_init(&slow_ctx, 0u, 0u) != KIRA_MB_OK ||
        kira_miniboot_run_stage(&slow_ctx, KIRA_BOOT_STAGE_EARLY_FS,
                                KIRA_BUDGET_EARLY_FS_US + 1u, 0) != KIRA_MB_ERR_BUDGET_OVERRUN ||
        slow_ctx.stages[KIRA_BOOT_STAGE_EARLY_FS].overrun != 1u) {
        return -12;
    }

    /* 4. 3-failure A/B rollback */
    kira_miniboot_ctx_t rb_ctx;
    if (kira_miniboot_init(&rb_ctx, 0u, 0u) != KIRA_MB_OK) {
        return -13;
    }
    if (kira_miniboot_record_boot_failure(&rb_ctx, KIRA_REC_INVALID_OS) != KIRA_TARGET_SLOT_A ||
        kira_miniboot_record_boot_failure(&rb_ctx, KIRA_REC_INVALID_OS) != KIRA_TARGET_SLOT_A ||
        kira_miniboot_record_boot_failure(&rb_ctx, KIRA_REC_INVALID_OS) != KIRA_TARGET_SLOT_B ||
        rb_ctx.rollback_triggered != 1u) {
        return -14;
    }

    /* 5. TPM2 NV_Increment 31-byte wire check & DMA-BUF fence watchdog check */
    uint8_t cmd[KIRA_TPM2_NV_INCREMENT_CMD_SIZE];
    size_t cmd_len = 0u;
    if (kira_mb_build_tpm2_nv_increment(0x01400001u, 0x01400001u,
                                        cmd, sizeof(cmd), &cmd_len) != KIRA_MB_OK ||
        cmd_len != KIRA_TPM2_NV_INCREMENT_CMD_SIZE ||
        cmd[0] != 0x80u || cmd[1] != 0x02u || cmd[5] != 0x1Fu || cmd[9] != 0x34u) {
        return -15;
    }

    kira_fence_wd_t wd;
    kira_mb_fence_wd_init(&wd, 42u);
    if (kira_mb_fence_wd_arm(&wd, 100ULL, 7, 1000ULL) != KIRA_MB_OK ||
        kira_mb_fence_wd_tick(&wd, 1000ULL + KIRA_FENCE_SOFT_NS, NULL) != KIRA_FENCE_SKIP_COMMIT) {
        return -16;
    }

    return 0;
}
