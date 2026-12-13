/*
 * KiraOS v0.1.0-alpha — Standalone Unit Test Suite for N150 Kira-MiniBoot
 *
 * Covers:
 *   1. Nominal sub-second 5-stage verified fast-boot pass + JSON formatter
 *   2. Deterministic dependency ordering violation (fail-closed)
 *   3. Stage latency budget overrun detection
 *   4. Corrupted root-hash fail-closed abort
 *   5. Strict A/B slot rollback after 3 failed boots (+ dual-slot HALT)
 *   6. Dual-mirror BCR CRC-32C arbitration, 2-strike verity EIO failover,
 *      anti-rollback & keyblock domain separation, Dual-MiniOS fallback
 *   7. Exact 31-byte TPM2_CC_NV_Increment wire vector
 *   8. cross_domain DMA-BUF fence watchdog escalation to QUARANTINE
 *   9. kira_miniboot_selftest() == 0
 */

#include "kira_miniboot.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void test_nominal_fast_boot(void) {
    kira_miniboot_ctx_t ctx;
    const char *hex_hash =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    uint8_t measured[KIRA_MINIBOOT_ROOTHASH_BYTES] = {
        0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu,
        0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu,
        0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu,
        0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu
    };

    assert(kira_miniboot_init(&ctx, 0u, KIRA_MINIBOOT_TOTAL_BUDGET_US) == KIRA_MB_OK);
    assert(kira_miniboot_bind_roothash_hex(&ctx, hex_hash) == KIRA_MB_OK);

    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_EARLY_FS, 50000u, 0) == KIRA_MB_OK);
    assert(kira_miniboot_verify_roothash(&ctx, measured) == KIRA_MB_OK);
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_VERITY, 120000u, 0) == KIRA_MB_OK);
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_CGROUPV2, 30000u, 0) == KIRA_MB_OK);
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_SECURITY, 70000u, 0) == KIRA_MB_OK);
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_PIVOT, 90000u, 0) == KIRA_MB_OK);
    assert(kira_miniboot_commit_boot(&ctx) == KIRA_MB_OK);

    assert(ctx.boot_committed == 1u);
    assert(ctx.aborted == 0u);
    assert(ctx.total_elapsed_us == 360000u);
    assert(ctx.total_elapsed_us < KIRA_MINIBOOT_TOTAL_BUDGET_US);

    char json[1024];
    size_t len = 0u;
    assert(kira_miniboot_format_json(&ctx, json, sizeof(json), &len) == KIRA_MB_OK);
    assert(len > 0u);
    assert(strstr(json, "\"committed\":true") != NULL);
    assert(strstr(json, "\"roothash_verified\":true") != NULL);
    assert(strstr(json, "\"name\":\"pivot\"") != NULL);
}

static void test_dependency_order_enforcement(void) {
    kira_miniboot_ctx_t ctx;
    assert(kira_miniboot_init(&ctx, 0u, 0u) == KIRA_MB_OK);
    /* Skipping EARLY_FS directly to VERITY must fail closed */
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_VERITY, 1000u, 0) == KIRA_MB_ERR_ORDER);
    assert(ctx.aborted == 1u);
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_EARLY_FS, 1000u, 0) == KIRA_MB_ERR_ABORTED);
}

static void test_stage_budget_overrun(void) {
    kira_miniboot_ctx_t ctx;
    assert(kira_miniboot_init(&ctx, 0u, KIRA_MINIBOOT_TOTAL_BUDGET_US) == KIRA_MB_OK);
    assert(kira_miniboot_set_stage_budget(&ctx, KIRA_BOOT_STAGE_EARLY_FS, 50000u) == KIRA_MB_OK);

    int rc = kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_EARLY_FS, 50001u, 0);
    assert(rc == KIRA_MB_ERR_BUDGET_OVERRUN);
    assert(ctx.aborted == 1u);
    assert(ctx.stages[KIRA_BOOT_STAGE_EARLY_FS].overrun == 1u);
    assert(kira_miniboot_commit_boot(&ctx) == KIRA_MB_ERR_ABORTED);
}

static void test_corrupted_roothash_abort(void) {
    kira_miniboot_ctx_t ctx;
    uint8_t expected[KIRA_MINIBOOT_ROOTHASH_BYTES];
    uint8_t corrupted[KIRA_MINIBOOT_ROOTHASH_BYTES];

    memset(expected, 0x5Au, sizeof(expected));
    memcpy(corrupted, expected, sizeof(corrupted));
    corrupted[17] ^= 0x80u;

    assert(kira_miniboot_init(&ctx, 0u, 0u) == KIRA_MB_OK);
    assert(kira_miniboot_bind_roothash(&ctx, expected) == KIRA_MB_OK);
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_EARLY_FS, 10000u, 0) == KIRA_MB_OK);

    assert(kira_miniboot_verify_roothash(&ctx, corrupted) == KIRA_MB_ERR_ROOTHASH_MISMATCH);
    assert(ctx.aborted == 1u);
    assert(ctx.roothash_verified == 0u);
    assert(ctx.bcr.recovery_req == (uint8_t)KIRA_REC_INVALID_OS);
    assert(kira_miniboot_run_stage(&ctx, KIRA_BOOT_STAGE_VERITY, 10000u, 0) == KIRA_MB_ERR_ABORTED);
}

static void test_ab_rollback_after_three_failures(void) {
    kira_miniboot_ctx_t ctx;
    assert(kira_miniboot_init(&ctx, 0u, 0u) == KIRA_MB_OK);

    /* Failures 1 and 2 remain on Slot A */
    assert(kira_miniboot_record_boot_failure(&ctx, KIRA_REC_INVALID_OS) == KIRA_TARGET_SLOT_A);
    assert(ctx.failed_boots[0] == 1u);
    assert(ctx.rollback_triggered == 0u);

    assert(kira_miniboot_record_boot_failure(&ctx, KIRA_REC_INVALID_OS) == KIRA_TARGET_SLOT_A);
    assert(ctx.failed_boots[0] == 2u);
    assert(ctx.rollback_triggered == 0u);

    /* Failure 3 triggers strict fail-closed rollback to Slot B */
    assert(kira_miniboot_record_boot_failure(&ctx, KIRA_REC_INVALID_OS) == KIRA_TARGET_SLOT_B);
    assert(ctx.failed_boots[0] == 3u);
    assert(ctx.active_slot == 1u);
    assert(ctx.rollback_triggered == 1u);
    assert(ctx.bcr.slots[0].prio == 0u);

    /* Exhausting Slot B with 3 failures halts fail-closed */
    assert(kira_miniboot_record_boot_failure(&ctx, KIRA_REC_INVALID_OS) == KIRA_TARGET_SLOT_B);
    assert(kira_miniboot_record_boot_failure(&ctx, KIRA_REC_INVALID_OS) == KIRA_TARGET_SLOT_B);
    assert(kira_miniboot_record_boot_failure(&ctx, KIRA_REC_INVALID_OS) == KIRA_TARGET_HALT);
}

static void test_bcr_eio_and_minios_selection(void) {
    kira_bcr_t m0;
    kira_bcr_t m1;
    kira_bcr_t active;

    memset(&m0, 0, sizeof(m0));
    m0.generation = 5u;
    m0.active_idx = 0u;
    m0.slots[0].prio = 15u;
    m0.slots[0].successful = 1u;
    m0.slots[0].sec_version = 3u;
    m0.slots[1].prio = 10u;
    m0.slots[1].successful = 1u;
    m0.slots[1].sec_version = 3u;
    kira_mb_bcr_seal(&m0);

    m1 = m0;
    m1.generation = 6u;
    kira_mb_bcr_seal(&m1);
    m1.crc32c ^= 0x00000001u; /* Corrupt mirror 1 */

    assert(kira_mb_bcr_pick_mirror(&m0, &m1, &active) == KIRA_MB_OK);
    assert(active.generation == 5u);

    /* 2-strike dm-verity EIO failover from Slot A to Slot B */
    kira_image_probe_t rt[2] = {
        { KIRA_KEY_DOMAIN_RUNTIME, 3u, 1u, {0, 0, 0} },
        { KIRA_KEY_DOMAIN_RUNTIME, 3u, 1u, {0, 0, 0} }
    };
    kira_image_probe_t mo[2] = {
        { KIRA_KEY_DOMAIN_MINIOS, 3u, 0u, {0, 0, 0} }, /* MINIOS-A corrupt */
        { KIRA_KEY_DOMAIN_MINIOS, 3u, 1u, {0, 0, 0} }  /* MINIOS-B valid */
    };

    kira_mb_record_verity_eio(&active);
    assert(kira_mb_select_target(&active, 3u, rt, mo, 0u) == KIRA_TARGET_SLOT_A);
    kira_mb_record_verity_eio(&active);
    assert(active.slots[0].prio == 0u);
    assert(kira_mb_select_target(&active, 3u, rt, mo, 0u) == KIRA_TARGET_SLOT_B);

    /* Anti-rollback & keyblock domain separation -> Dual-MiniOS fallback */
    rt[1].key_domain = KIRA_KEY_DOMAIN_MINIOS; /* Wrong domain for runtime */
    assert(kira_mb_select_target(&active, 3u, rt, mo, 0u) == KIRA_TARGET_MINIOS_B);

    mo[1].sig_valid = 0u; /* Both MiniOS corrupt -> HALT */
    assert(kira_mb_select_target(&active, 3u, rt, mo, 0u) == KIRA_TARGET_HALT);
}

static void test_tpm2_nv_increment_and_fence_wd(void) {
    uint8_t buf[KIRA_TPM2_NV_INCREMENT_CMD_SIZE];
    size_t len = 0u;

    assert(kira_mb_build_tpm2_nv_increment(0x01400001u, 0x01400001u, buf, 30u, &len) ==
           KIRA_MB_ERR_BUFFER_TOO_SMALL);
    assert(kira_mb_build_tpm2_nv_increment(0x01400001u, 0x01400001u,
                                           buf, sizeof(buf), &len) == KIRA_MB_OK);
    assert(len == 31u);
    assert(buf[0] == 0x80u && buf[1] == 0x02u);
    assert(buf[5] == 0x1Fu);
    assert(buf[6] == 0x00u && buf[7] == 0x00u && buf[8] == 0x01u && buf[9] == 0x34u);
    assert(buf[21] == 0x09u);
    assert(buf[22] == 0x40u && buf[25] == 0x09u);

    kira_fence_wd_t wd;
    uint64_t evicted = 0ULL;
    kira_mb_fence_wd_init(&wd, 7u);

    assert(kira_mb_fence_wd_arm(&wd, 1ULL, 10, 0ULL) == KIRA_MB_OK);
    assert(kira_mb_fence_wd_tick(&wd, KIRA_FENCE_SOFT_NS, NULL) == KIRA_FENCE_SKIP_COMMIT);
    assert(kira_mb_fence_wd_tick(&wd, KIRA_FENCE_HARD_NS, &evicted) == KIRA_FENCE_FORCE_SIGNAL);
    assert(evicted == 1ULL);

    assert(kira_mb_fence_wd_arm(&wd, 2ULL, 11, 0ULL) == KIRA_MB_OK);
    assert(kira_mb_fence_wd_tick(&wd, KIRA_FENCE_HARD_NS, &evicted) == KIRA_FENCE_FORCE_SIGNAL);

    assert(kira_mb_fence_wd_arm(&wd, 3ULL, 12, 0ULL) == KIRA_MB_OK);
    assert(kira_mb_fence_wd_tick(&wd, KIRA_FENCE_HARD_NS, &evicted) == KIRA_FENCE_QUARANTINE);
    assert(wd.quarantined == 1u);
}

int main(void) {
    test_nominal_fast_boot();
    test_dependency_order_enforcement();
    test_stage_budget_overrun();
    test_corrupted_roothash_abort();
    test_ab_rollback_after_three_failures();
    test_bcr_eio_and_minios_selection();
    test_tpm2_nv_increment_and_fence_wd();
    assert(kira_miniboot_selftest() == 0);

    puts("test_kira_miniboot: ALL PASS");
    return 0;
}
