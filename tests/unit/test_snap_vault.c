/*
 * Standalone unit tests for Kira-SnapVault atomic CoW snapshot ring,
 * parent-chain integrity verification, pinned/WORM protection, watermark
 * quota governor, write-quiesce watchdog, and two-phase rollback planner.
 */

#define _POSIX_C_SOURCE 200809L

#include "kira_snap.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/init/kira_snap.c"
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            ++g_pass;                                                         \
        } else {                                                              \
            ++g_fail;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

#define CHECK_EQ(actual, expected, msg)                                       \
    do {                                                                      \
        long long _a = (long long)(actual);                                   \
        long long _e = (long long)(expected);                                 \
        if (_a == _e) {                                                       \
            ++g_pass;                                                         \
        } else {                                                              \
            ++g_fail;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (got %lld, expected %lld)\n",   \
                    __FILE__, __LINE__, (msg), _a, _e);                       \
        }                                                                     \
    } while (0)

static void test_config_and_validation(void) {
    kira_snapvault_config_t cfg;
    kira_snapvault_t vault;

    kira_snapvault_config_default(&cfg, 100ULL * 1024ULL * 1024ULL);
    CHECK_EQ(cfg.diff_pool_budget_bytes, 10ULL * 1024ULL * 1024ULL,
             "default diff pool budget is 10% of free space");
    CHECK_EQ(cfg.warn_watermark_pct, KIRA_SV_WARN_PCT_DEFAULT,
             "default warn watermark is 75%");
    CHECK_EQ(cfg.hard_watermark_pct, KIRA_SV_HARD_PCT_DEFAULT,
             "default hard watermark is 90%");
    CHECK_EQ(cfg.quiesce_timeout_ms, KIRA_SV_QUIESCE_MAX_MS,
             "default quiesce watchdog is 250 ms");
    CHECK(cfg.swap_exempt_quiesce, "default quiesce is swap-exempt");

    /* Small volume floors at one 16 KiB CoW block */
    kira_snapvault_config_default(&cfg, 1024ULL);
    CHECK_EQ(cfg.diff_pool_budget_bytes, KIRA_SV_BLOCK_SIZE,
             "tiny free space floors budget at 16 KiB block");

    CHECK_EQ(kira_snapvault_init(NULL, &cfg), KIRA_SNAP_ERR_ARGS,
             "init rejects NULL vault");
    CHECK_EQ(kira_snapvault_init(&vault, NULL), KIRA_SNAP_ERR_ARGS,
             "init rejects NULL cfg");

    cfg.diff_pool_budget_bytes = 0ULL;
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_ERR_ARGS,
             "init rejects zero budget");

    kira_snapvault_config_default(&cfg, 10ULL * 1024ULL * 1024ULL);
    cfg.warn_watermark_pct = 95U;
    cfg.hard_watermark_pct = 90U;
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_ERR_ARGS,
             "init rejects hard < warn watermark");

    cfg.warn_watermark_pct = 75U;
    cfg.hard_watermark_pct = 90U;
    cfg.quiesce_timeout_ms = 0U;
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_ERR_ARGS,
             "init rejects zero quiesce timeout");

    cfg.quiesce_timeout_ms = 250U;
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_OK,
             "valid init succeeds");

    CHECK(strcmp(kira_snapvault_tx_state_name(KIRA_SV_TX_IDLE), "IDLE") == 0,
          "tx state name IDLE");
    CHECK(strcmp(kira_snapvault_tx_state_name(KIRA_SV_TX_PREPARED), "PREPARED") == 0,
          "tx state name PREPARED");
    CHECK(strcmp(kira_snapvault_tx_state_name(KIRA_SV_TX_COMMITTED), "COMMITTED") == 0,
          "tx state name COMMITTED");
    CHECK(strcmp(kira_snapvault_tx_state_name(KIRA_SV_TX_ABORTED), "ABORTED") == 0,
          "tx state name ABORTED");
    CHECK(kira_snap_strerror(KIRA_SNAP_ERR_QUOTA) != NULL, "strerror QUOTA non-NULL");
    CHECK(kira_snap_strerror(KIRA_SNAP_ERR_CHAIN) != NULL, "strerror CHAIN non-NULL");
}

static void test_monotonic_ids_and_chain_integrity(void) {
    kira_snapvault_config_t cfg;
    kira_snapvault_t vault;
    kira_snapvault_config_default(&cfg, 100ULL * 1024ULL * 1024ULL);
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_OK, "init vault");

    /* Link checksum from a real manifest */
    kira_snap_manifest_t m;
    kira_snap_manifest_init(&m);
    uint64_t m_csum = kira_snap_manifest_checksum(&m);

    uint64_t g1 = 0, g2 = 0, g3 = 0, g4 = 0;
    CHECK_EQ(kira_snapvault_create(&vault, "boot-base", m_csum, 65536ULL,
                                   KIRA_SV_FLAG_BOOT_GOOD, 1000ULL, 0ULL, &g1),
             KIRA_SNAP_OK, "create gen 1");
    CHECK_EQ(kira_snapvault_create(&vault, "hourly-1", m_csum ^ 1ULL, 65536ULL,
                                   KIRA_SV_FLAG_NONE, 2000ULL, 0ULL, &g2),
             KIRA_SNAP_OK, "create gen 2");
    CHECK_EQ(kira_snapvault_create(&vault, "hourly-2", m_csum ^ 2ULL, 65536ULL,
                                   KIRA_SV_FLAG_NONE, 3000ULL, 0ULL, &g3),
             KIRA_SNAP_OK, "create gen 3");

    CHECK_EQ(g1, 1ULL, "gen 1 == 1");
    CHECK_EQ(g2, 2ULL, "gen 2 == 2");
    CHECK_EQ(g3, 3ULL, "gen 3 == 3");

    const kira_snapvault_record_t *r1 = kira_snapvault_find(&vault, g1);
    const kira_snapvault_record_t *r2 = kira_snapvault_find(&vault, g2);
    const kira_snapvault_record_t *r3 = kira_snapvault_find(&vault, g3);
    CHECK(r1 != NULL && r1->parent_gen_id == 0ULL, "gen 1 is root");
    CHECK(r1 != NULL && (r1->flags & KIRA_SV_FLAG_PINNED) != 0U,
          "BOOT_GOOD implies PINNED");
    CHECK(r2 != NULL && r2->parent_gen_id == g1, "gen 2 parent is gen 1");
    CHECK(r3 != NULL && r3->parent_gen_id == g2, "gen 3 parent is gen 2");
    CHECK_EQ(kira_snapvault_verify_chain(&vault), KIRA_SNAP_OK,
             "clean chain verifies OK");

    /* Deleting middle unpinned snapshot coalesces child parent and preserves chain */
    CHECK_EQ(kira_snapvault_delete(&vault, g2, 3500ULL, false), KIRA_SNAP_OK,
             "delete middle unpinned snapshot");
    CHECK(kira_snapvault_find(&vault, g2) == NULL, "deleted gen 2 not found");
    r3 = kira_snapvault_find(&vault, g3);
    CHECK(r3 != NULL && r3->parent_gen_id == g1,
          "gen 3 reparented cleanly to gen 1");
    CHECK_EQ(kira_snapvault_verify_chain(&vault), KIRA_SNAP_OK,
             "chain verifies OK after middle coalescing");

    /* Generation IDs stay strictly monotonic after deletion */
    CHECK_EQ(kira_snapvault_create(&vault, "hourly-3", m_csum ^ 3ULL, 65536ULL,
                                   KIRA_SV_FLAG_NONE, 4000ULL, 0ULL, &g4),
             KIRA_SNAP_OK, "create gen 4");
    CHECK_EQ(g4, 4ULL, "gen ID is strictly monotonic (never reused)");

    /* Tamper tests: checksum mutation, dangling parent, cow_bytes desync */
    kira_snapvault_t tampered = vault;
    tampered.slots[0].manifest_checksum ^= 0x1ULL;
    CHECK_EQ(kira_snapvault_verify_chain(&tampered), KIRA_SNAP_ERR_CHAIN,
             "detects tampered manifest_checksum");

    tampered = vault;
    tampered.slots[0].flags &= ~KIRA_SV_FLAG_PINNED;
    CHECK_EQ(kira_snapvault_verify_chain(&tampered), KIRA_SNAP_ERR_CHAIN,
             "detects tampered flags");

    tampered = vault;
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        if (tampered.slots[i].in_use && tampered.slots[i].gen_id == g4) {
            tampered.slots[i].parent_gen_id = 999ULL;
            break;
        }
    }
    CHECK_EQ(kira_snapvault_verify_chain(&tampered), KIRA_SNAP_ERR_CHAIN,
             "detects dangling/forward parent_gen_id");

    tampered = vault;
    tampered.used_cow_bytes += 128ULL;
    CHECK_EQ(kira_snapvault_verify_chain(&tampered), KIRA_SNAP_ERR_CHAIN,
             "detects used_cow_bytes accounting desync");
}

static void test_pinned_worm_and_quota_governor(void) {
    kira_snapvault_config_t cfg;
    kira_snapvault_t vault;
    cfg.diff_pool_budget_bytes = 1000ULL;
    cfg.warn_watermark_pct = 75U;  /* 750 B */
    cfg.hard_watermark_pct = 90U;  /* 900 B */
    cfg.quiesce_timeout_ms = 250U;
    cfg.swap_exempt_quiesce = true;
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_OK, "init quota vault");

    uint64_t g_boot = 0, g_worm = 0, g_u1 = 0, g_u2 = 0, g_u3 = 0;

    /* 300 B pinned boot-good snapshot */
    CHECK_EQ(kira_snapvault_create(&vault, "boot-known-good", 0x11ULL, 300ULL,
                                   KIRA_SV_FLAG_BOOT_GOOD, 1000ULL, 0ULL, &g_boot),
             KIRA_SNAP_OK, "create pinned boot snapshot (300/1000)");

    /* 300 B WORM-locked snapshot (24h lease) */
    CHECK_EQ(kira_snapvault_create(&vault, "pre-update-worm", 0x22ULL, 300ULL,
                                   KIRA_SV_FLAG_PRE_UPDATE, 2000ULL,
                                   KIRA_SV_WORM_HOURLY_MS, &g_worm),
             KIRA_SNAP_OK, "create WORM snapshot (600/1000)");

    /* Ransomware deletion attempts blocked */
    CHECK_EQ(kira_snapvault_delete(&vault, g_boot, 3000ULL, true),
             KIRA_SNAP_ERR_PROTECTED, "pinned boot snapshot resists delete");
    CHECK_EQ(kira_snapvault_delete(&vault, g_worm, 3000ULL, false),
             KIRA_SNAP_ERR_PROTECTED, "active WORM snapshot resists delete without SAK");

    /* Add two unpinned 100 B snapshots: 600 + 100 = 700 (<= 750 warn) */
    CHECK_EQ(kira_snapvault_create(&vault, "hourly-a", 0x33ULL, 100ULL,
                                   KIRA_SV_FLAG_NONE, 3000ULL, 0ULL, &g_u1),
             KIRA_SNAP_OK, "create unpinned hourly-a (700/1000)");

    /* Next 100 B snapshot pushes to 800 (> 750 warn): auto-prunes hourly-a, lands at 700 */
    CHECK_EQ(kira_snapvault_create(&vault, "hourly-b", 0x44ULL, 100ULL,
                                   KIRA_SV_FLAG_NONE, 4000ULL, 0ULL, &g_u2),
             KIRA_SNAP_OK, "create hourly-b triggers auto-prune of oldest unpinned");
    CHECK(kira_snapvault_find(&vault, g_u1) == NULL, "hourly-a auto-pruned");
    CHECK(kira_snapvault_find(&vault, g_boot) != NULL, "pinned boot preserved");
    CHECK(kira_snapvault_find(&vault, g_worm) != NULL, "WORM snapshot preserved");

    /* 200 B snapshot: prunes hourly-b (down to 600), 600 + 200 = 800 (warn zone, <= 900 hard) */
    CHECK_EQ(kira_snapvault_create(&vault, "hourly-c", 0x55ULL, 200ULL,
                                   KIRA_SV_FLAG_NONE, 5000ULL, 0ULL, &g_u3),
             KIRA_SNAP_OK, "create hourly-c succeeds in warn zone (800/1000)");

    kira_snapvault_stats_t st;
    CHECK_EQ(kira_snapvault_stats(&vault, 5000ULL, &st), KIRA_SNAP_OK, "read stats");
    CHECK_EQ(st.used_cow_bytes, 800ULL, "used_cow_bytes == 800");
    CHECK_EQ(st.pressure, KIRA_SV_PRESSURE_WARN, "pressure is WARN at 80%");
    CHECK_EQ(st.pinned_count, 1U, "1 pinned snapshot");
    CHECK_EQ(st.worm_active_count, 1U, "1 active WORM snapshot");

    /* 350 B snapshot: even after pruning hourly-c (200 B), 600 + 350 = 950 > 900 hard -> FAIL CLOSED */
    uint64_t g_fail = 0;
    CHECK_EQ(kira_snapvault_create(&vault, "huge-storm", 0x66ULL, 350ULL,
                                   KIRA_SV_FLAG_NONE, 6000ULL, 0ULL, &g_fail),
             KIRA_SNAP_ERR_QUOTA, "write storm fails closed above hard watermark");
    CHECK(kira_snapvault_find(&vault, g_u3) != NULL,
          "fail-closed quota error does not destroy existing snapshots");
    CHECK_EQ(vault.used_cow_bytes, 800ULL, "used_cow_bytes unchanged after fail-closed");

    /* After WORM lease expires, manual prune reclaims g_worm + g_u3 cleanly */
    uint64_t after_worm = 2000ULL + KIRA_SV_WORM_HOURLY_MS;
    uint32_t pruned = 0U;
    CHECK_EQ(kira_snapvault_prune(&vault, after_worm, &pruned), KIRA_SNAP_OK,
             "manual prune after WORM expiry");
    CHECK(pruned >= 1U, "expired WORM snapshot pruned under pressure");
    CHECK(kira_snapvault_find(&vault, g_boot) != NULL, "pinned boot still preserved");

    /* Physical-presence SAK override can delete active WORM snapshot */
    uint64_t g_worm2 = 0;
    CHECK_EQ(kira_snapvault_create(&vault, "worm-sak", 0x77ULL, 100ULL,
                                   KIRA_SV_FLAG_NONE, after_worm,
                                   KIRA_SV_WORM_UPDATE_MS, &g_worm2),
             KIRA_SNAP_OK, "create WORM-2");
    CHECK_EQ(kira_snapvault_delete(&vault, g_worm2, after_worm + 100ULL, true),
             KIRA_SNAP_OK, "physical presence override deletes active WORM snapshot");

    /* Full 32-slot pinned ring fails closed with KIRA_SNAP_ERR_FULL */
    kira_snapvault_t full_vault;
    cfg.diff_pool_budget_bytes = 100000ULL;
    CHECK_EQ(kira_snapvault_init(&full_vault, &cfg), KIRA_SNAP_OK, "init full ring test");
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        CHECK_EQ(kira_snapvault_create(&full_vault, "pinned-slot", (uint64_t)i, 100ULL,
                                       KIRA_SV_FLAG_PINNED, 1000ULL + i, 0ULL, NULL),
                 KIRA_SNAP_OK, "fill pinned slot");
    }
    CHECK_EQ(kira_snapvault_create(&full_vault, "overflow", 999ULL, 100ULL,
                                   KIRA_SV_FLAG_NONE, 2000ULL, 0ULL, NULL),
             KIRA_SNAP_ERR_FULL, "all-pinned full ring fails closed with ERR_FULL");
    CHECK_EQ(kira_snapvault_verify_chain(&full_vault), KIRA_SNAP_OK,
             "full 32-slot chain verifies OK");
}

static void test_quiesce_watchdog(void) {
    kira_snapvault_config_t cfg;
    kira_snapvault_t vault;
    kira_snapvault_config_default(&cfg, 10ULL * 1024ULL * 1024ULL);
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_OK, "init quiesce vault");

    CHECK_EQ(kira_snapvault_quiesce_check(&vault, 1000ULL), KIRA_SNAP_ERR_STATE,
             "check fails when quiesce not active");
    CHECK_EQ(kira_snapvault_quiesce_begin(&vault, 1000ULL), KIRA_SNAP_OK,
             "quiesce begin succeeds");
    CHECK_EQ(kira_snapvault_quiesce_begin(&vault, 1010ULL), KIRA_SNAP_ERR_STATE,
             "double quiesce begin rejected");
    CHECK_EQ(kira_snapvault_quiesce_check(&vault, 1200ULL), KIRA_SNAP_OK,
             "quiesce check within 250 ms OK");
    CHECK_EQ(kira_snapvault_quiesce_end(&vault, 1250ULL), KIRA_SNAP_OK,
             "quiesce end at exact 250 ms boundary OK");
    CHECK(!vault.quiesce_active, "quiesce inactive after end");

    /* Exceeding 250 ms watchdog auto-aborts */
    CHECK_EQ(kira_snapvault_quiesce_begin(&vault, 2000ULL), KIRA_SNAP_OK,
             "second quiesce begin");
    CHECK_EQ(kira_snapvault_quiesce_check(&vault, 2251ULL), KIRA_SNAP_ERR_TIMEOUT,
             "quiesce aborts after 251 ms");
    CHECK(!vault.quiesce_active, "quiesce cleared on timeout abort");
    CHECK_EQ(vault.quiesce_aborts_total, 1ULL, "quiesce_aborts_total incremented");
}

static void test_two_phase_atomic_rollback(void) {
    kira_snapvault_config_t cfg;
    kira_snapvault_t vault;
    kira_snapvault_config_default(&cfg, 100ULL * 1024ULL * 1024ULL);
    CHECK_EQ(kira_snapvault_init(&vault, &cfg), KIRA_SNAP_OK, "init rollback vault");

    uint64_t g1 = 0, g2 = 0, g3 = 0, g4 = 0;
    CHECK_EQ(kira_snapvault_create(&vault, "boot-1", 0x101ULL, 1000ULL,
                                   KIRA_SV_FLAG_BOOT_GOOD, 1000ULL, 0ULL, &g1),
             KIRA_SNAP_OK, "create boot-1");
    CHECK_EQ(kira_snapvault_create(&vault, "pre-upgrade", 0x102ULL, 2000ULL,
                                   KIRA_SV_FLAG_PINNED, 2000ULL, 0ULL, &g2),
             KIRA_SNAP_OK, "create pre-upgrade");
    CHECK_EQ(kira_snapvault_create(&vault, "bad-upgrade-1", 0x103ULL, 3000ULL,
                                   KIRA_SV_FLAG_NONE, 3000ULL, 0ULL, &g3),
             KIRA_SNAP_OK, "create bad-upgrade-1");
    CHECK_EQ(kira_snapvault_create(&vault, "bad-upgrade-2", 0x104ULL, 4000ULL,
                                   KIRA_SV_FLAG_NONE, 4000ULL, 0ULL, &g4),
             KIRA_SNAP_OK, "create bad-upgrade-2");

    /* Commit/abort before prepare rejected */
    CHECK_EQ(kira_snapvault_rollback_commit(&vault, 5000ULL), KIRA_SNAP_ERR_STATE,
             "commit without prepare rejected");
    CHECK_EQ(kira_snapvault_rollback_abort(&vault, 5000ULL), KIRA_SNAP_ERR_STATE,
             "abort without prepare rejected");

    /* Phase 1: Prepare rollback to g2, then test Abort */
    kira_snapvault_rollback_plan_t plan;
    CHECK_EQ(kira_snapvault_rollback_prepare(&vault, g2, 5000ULL, &plan),
             KIRA_SNAP_OK, "prepare rollback to g2");
    CHECK_EQ(vault.tx_state, KIRA_SV_TX_PREPARED, "vault in PREPARED state");
    CHECK_EQ(plan.target_gen_id, g2, "plan target is g2");
    CHECK_EQ(plan.from_gen_id, g4, "plan from_gen_id is g4");
    CHECK_EQ(plan.snapshots_superseded, 2U, "2 unpinned newer snapshots superseded");
    CHECK_EQ(plan.reclaimable_cow_bytes, 7000ULL, "7000 B reclaimable");
    CHECK_EQ(plan.target_superblock_slot, 1U, "target dual-superblock slot flips 0 -> 1");
    CHECK(plan.chain_verified, "plan chain verified");

    /* Mutating operations blocked during PREPARED transaction */
    CHECK_EQ(kira_snapvault_create(&vault, "blocked", 0x999ULL, 100ULL,
                                   KIRA_SV_FLAG_NONE, 5100ULL, 0ULL, NULL),
             KIRA_SNAP_ERR_STATE, "create blocked during PREPARED rollback");
    CHECK_EQ(kira_snapvault_delete(&vault, g4, 5100ULL, false),
             KIRA_SNAP_ERR_STATE, "delete blocked during PREPARED rollback");
    CHECK_EQ(kira_snapvault_set_pin(&vault, g3, true),
             KIRA_SNAP_ERR_STATE, "set_pin blocked during PREPARED rollback");

    /* Phase 2b: Abort leaves vault completely unchanged */
    CHECK_EQ(kira_snapvault_rollback_abort(&vault, 5200ULL), KIRA_SNAP_OK,
             "abort rollback succeeds");
    CHECK_EQ(vault.tx_state, KIRA_SV_TX_IDLE, "tx_state returns to IDLE");
    CHECK_EQ(vault.last_tx_result, KIRA_SV_TX_ABORTED, "last_tx_result == ABORTED");
    CHECK_EQ(vault.active_gen_id, g4, "active_gen_id unchanged after abort");
    CHECK_EQ(vault.superblock_epoch, 1ULL, "superblock_epoch unchanged after abort");
    CHECK_EQ(vault.active_sb_slot, 0U, "active_sb_slot unchanged after abort");
    CHECK_EQ(vault.count, 4U, "all 4 snapshots intact after abort");

    /* Phase 1 + 2a: Prepare and Commit rollback to g2 */
    CHECK_EQ(kira_snapvault_rollback_prepare(&vault, g2, 6000ULL, &plan),
             KIRA_SNAP_OK, "re-prepare rollback to g2");
    CHECK_EQ(kira_snapvault_rollback_commit(&vault, 6100ULL), KIRA_SNAP_OK,
             "commit rollback to g2");

    CHECK_EQ(vault.tx_state, KIRA_SV_TX_IDLE, "tx_state returns to IDLE after commit");
    CHECK_EQ(vault.last_tx_result, KIRA_SV_TX_COMMITTED, "last_tx_result == COMMITTED");
    CHECK_EQ(vault.active_gen_id, g2, "active_gen_id flipped to g2");
    CHECK_EQ(vault.superblock_epoch, 2ULL, "superblock_epoch incremented to 2");
    CHECK_EQ(vault.active_sb_slot, 1U, "active_sb_slot flipped to 1");
    CHECK_EQ(vault.count, 2U, "superseded unpinned g3/g4 reclaimed");
    CHECK_EQ(vault.used_cow_bytes, 3000ULL, "used_cow_bytes reduced to 3000");
    CHECK(kira_snapvault_find(&vault, g3) == NULL, "g3 reclaimed");
    CHECK(kira_snapvault_find(&vault, g4) == NULL, "g4 reclaimed");
    CHECK_EQ(kira_snapvault_verify_chain(&vault), KIRA_SNAP_OK,
             "chain verifies OK after rollback commit");

    /* New snapshot after rollback gets monotonic gen 5 parented to g2 */
    uint64_t g5 = 0;
    CHECK_EQ(kira_snapvault_create(&vault, "clean-recovery", 0x105ULL, 1500ULL,
                                   KIRA_SV_FLAG_NONE, 7000ULL, 0ULL, &g5),
             KIRA_SNAP_OK, "create snapshot after rollback");
    CHECK_EQ(g5, 5ULL, "post-rollback gen_id is 5 (monotonic)");
    const kira_snapvault_record_t *r5 = kira_snapvault_find(&vault, g5);
    CHECK(r5 != NULL && r5->parent_gen_id == g2,
          "post-rollback snapshot parented to rolled-back head g2");
    CHECK_EQ(kira_snapvault_verify_chain(&vault), KIRA_SNAP_OK,
             "post-rollback chain verifies OK");
}

int main(void) {
    test_config_and_validation();
    test_monotonic_ids_and_chain_integrity();
    test_pinned_worm_and_quota_governor();
    test_quiesce_watchdog();
    test_two_phase_atomic_rollback();

    printf("test_snap_vault: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
