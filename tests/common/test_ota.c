#define _POSIX_C_SOURCE 200809L

#include "kira_ota.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static const char *SHA_V060 =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char *SHA_V070_BAD =
    "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
static const char *SHA_V070_BAD_LOWER =
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
static const char *SHA_V070_GOOD =
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static const char *SHA_V080 =
    "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000";

static bool file_exists(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return false;
    }
    fclose(fp);
    return true;
}

static uint32_t test_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static bool write_signed_payload(const char *path, const char *payload, const char *trailing) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }
    size_t plen = strlen(payload);
    uint32_t crc = test_crc32((const uint8_t *)payload, plen);
    bool ok = (fwrite(payload, 1U, plen, fp) == plen) &&
              (fprintf(fp, "crc32=%08" PRIx32 "\n", crc) > 0);
    if (ok && trailing && trailing[0] != '\0') {
        size_t tlen = strlen(trailing);
        ok = (fwrite(trailing, 1U, tlen, fp) == tlen);
    }
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
}

static void remove_state_and_lock(const char *state_file) {
    char lock_path[600];
    (void)remove(state_file);
    if (snprintf(lock_path, sizeof(lock_path), "%s.lock", state_file) > 0) {
        (void)remove(lock_path);
    }
}

static void test_initial_state_and_validation(void) {
    kira_ota_state_t st;

    CHECK(kira_ota_init(NULL, "0.6.0", SHA_V060) == KIRA_OTA_ERR_ARGS, "init NULL state rejected");
    CHECK(kira_ota_init(&st, "", SHA_V060) == KIRA_OTA_ERR_ARGS, "init empty version rejected");
    CHECK(kira_ota_init(&st, "0.6=0", SHA_V060) == KIRA_OTA_ERR_ARGS, "init '=' in version rejected");
    CHECK(kira_ota_init(&st, "0.6.0", "deadbeef") == KIRA_OTA_ERR_INVALID_HASH, "init short hash rejected");
    CHECK(kira_ota_init(&st, "0.6.0",
                        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz") ==
              KIRA_OTA_ERR_INVALID_HASH,
          "init non-hex hash rejected");

    CHECK(kira_ota_init(&st, "0.6.0", SHA_V060) == KIRA_OTA_OK, "init valid v0.6.0");
    CHECK(st.active_slot == SLOT_A, "initial active slot is SLOT_A");
    CHECK(st.pending_slot == KIRA_OTA_SLOT_NONE, "initial pending slot is NONE");
    CHECK(st.status == KIRA_OTA_STATUS_COMMITTED, "initial status is COMMITTED");
    CHECK(st.last_recovery_code == KIRA_REC_OK, "initial last_recovery_code is KIRA_REC_OK");
    CHECK(st.min_security_epoch == 0U, "initial min_security_epoch is 0");
    CHECK(kira_ota_inactive_slot(&st) == SLOT_B, "inactive slot is SLOT_B");

    const kira_ota_slot_t *a = kira_ota_get_slot(&st, SLOT_A);
    const kira_ota_slot_t *b = kira_ota_get_slot(&st, SLOT_B);
    CHECK(a != NULL && b != NULL, "slot pointers valid");
    CHECK(a->priority == KIRA_OTA_MAX_PRIORITY, "SLOT_A priority is max");
    CHECK(a->successful_boot == true, "SLOT_A marked successful_boot");
    CHECK(a->tries_remaining == 0U, "SLOT_A tries_remaining is 0");
    CHECK(a->security_epoch == 0U, "SLOT_A security_epoch is 0");
    CHECK(strcmp(a->version, "0.6.0") == 0, "SLOT_A version matches");
    CHECK(strcmp(a->expected_sha256, SHA_V060) == 0, "SLOT_A sha256 matches");
    CHECK(kira_ota_slot_is_bootable(a), "SLOT_A is bootable");

    CHECK(b->priority == 0U, "SLOT_B priority is 0");
    CHECK(!b->successful_boot, "SLOT_B not successful_boot");
    CHECK(!kira_ota_slot_is_bootable(b), "SLOT_B not bootable initially");

    CHECK(kira_ota_verify_slot_hash(&st, SLOT_A, SHA_V060) == KIRA_OTA_OK, "verify SLOT_A hash ok");
    CHECK(kira_ota_verify_slot_hash(&st, SLOT_A, SHA_V070_GOOD) == KIRA_OTA_ERR_HASH_MISMATCH,
          "verify SLOT_A wrong hash fails");
}

static void test_full_lifecycle_update_fail_rollback_commit(void) {
    const char *state_file = "/tmp/kira_ota_lifecycle_test.state";
    const char *tmp_file = "/tmp/kira_ota_lifecycle_test.state.tmp";
    remove_state_and_lock(state_file);
    (void)remove(tmp_file);

    kira_ota_state_t st;
    CHECK(kira_ota_init(&st, "0.6.0", SHA_V060) == KIRA_OTA_OK, "lifecycle init v0.6.0");
    CHECK(kira_ota_bind_path(&st, state_file) == KIRA_OTA_OK, "bind state path");
    CHECK(kira_ota_save(&st, state_file) == KIRA_OTA_OK, "initial atomic save");
    CHECK(file_exists(state_file), "state file created");
    CHECK(!file_exists(tmp_file), "no leftover .tmp file after save");

    /* 1. Stage buggy v0.7.0-rc1 onto inactive SLOT_B with 3 boot tries */
    kira_ota_slot_id_t target = KIRA_OTA_SLOT_NONE;
    CHECK(kira_ota_stage_update(&st, "0.7.0-rc1", SHA_V070_BAD, 3U, &target) == KIRA_OTA_OK,
          "stage v0.7.0-rc1 onto SLOT_B");
    CHECK(target == SLOT_B, "target slot is SLOT_B");
    CHECK(st.active_slot == SLOT_A, "active slot remains SLOT_A while staged");
    CHECK(st.pending_slot == SLOT_B, "pending slot is SLOT_B");
    CHECK(st.status == KIRA_OTA_STATUS_STAGED, "status is STAGED");
    CHECK(st.slots[SLOT_B].priority == KIRA_OTA_MAX_PRIORITY, "SLOT_B priority raised to 15");
    CHECK(st.slots[SLOT_A].priority == KIRA_OTA_MAX_PRIORITY - 1U, "SLOT_A priority lowered to 14");
    CHECK(st.slots[SLOT_B].tries_remaining == 3U, "SLOT_B tries_remaining == 3");
    CHECK(!st.slots[SLOT_B].successful_boot, "SLOT_B successful_boot == false");
    CHECK(strcmp(st.slots[SLOT_B].expected_sha256, SHA_V070_BAD_LOWER) == 0,
          "SHA-256 normalized to lowercase");

    /* Simulate cold reboot: reload from disk */
    kira_ota_state_t boot_st;
    CHECK(kira_ota_load(&boot_st, state_file) == KIRA_OTA_OK, "reload state before boot 1");

    /* 2. Boot attempt #1: selects SLOT_B, tries 3 -> 2, crashes (no mark_boot_successful) */
    kira_ota_slot_id_t booted = KIRA_OTA_SLOT_NONE;
    CHECK(kira_ota_select_boot_slot(&boot_st, &booted) == KIRA_OTA_OK, "boot 1 select_boot_slot");
    CHECK(booted == SLOT_B, "boot 1 selects SLOT_B");
    CHECK(boot_st.slots[SLOT_B].tries_remaining == 2U, "boot 1 decrements tries to 2");
    CHECK(boot_st.status == KIRA_OTA_STATUS_BOOTING_UNVERIFIED, "boot 1 status BOOTING_UNVERIFIED");

    /* 3. Boot attempt #2 (reloaded from disk): selects SLOT_B, tries 2 -> 1, crashes */
    CHECK(kira_ota_load(&boot_st, state_file) == KIRA_OTA_OK, "reload state before boot 2");
    CHECK(kira_ota_select_boot_slot(&boot_st, &booted) == KIRA_OTA_OK, "boot 2 select_boot_slot");
    CHECK(booted == SLOT_B, "boot 2 selects SLOT_B");
    CHECK(boot_st.slots[SLOT_B].tries_remaining == 1U, "boot 2 decrements tries to 1");

    /* 4. Boot attempt #3 (final try): selects SLOT_B, tries 1 -> 0, crashes */
    CHECK(kira_ota_load(&boot_st, state_file) == KIRA_OTA_OK, "reload state before boot 3");
    CHECK(kira_ota_select_boot_slot(&boot_st, &booted) == KIRA_OTA_OK, "boot 3 select_boot_slot");
    CHECK(booted == SLOT_B, "boot 3 selects SLOT_B (final try)");
    CHECK(boot_st.slots[SLOT_B].tries_remaining == 0U, "boot 3 decrements tries to 0");
    CHECK(!boot_st.slots[SLOT_B].successful_boot, "SLOT_B still unverified after crash");

    /* 5. Boot attempt #4: tries_remaining == 0 -> AUTOMATIC ROLLBACK to SLOT_A! */
    CHECK(kira_ota_load(&boot_st, state_file) == KIRA_OTA_OK, "reload state before boot 4");
    CHECK(kira_ota_select_boot_slot(&boot_st, &booted) == KIRA_OTA_OK, "boot 4 select_boot_slot");
    CHECK(booted == SLOT_A, "boot 4 automatically rolls back to SLOT_A");
    CHECK(boot_st.active_slot == SLOT_A, "active slot restored to SLOT_A");
    CHECK(boot_st.pending_slot == KIRA_OTA_SLOT_NONE, "pending slot cleared on rollback");
    CHECK(boot_st.status == KIRA_OTA_STATUS_ROLLED_BACK, "status is ROLLED_BACK");
    CHECK(boot_st.last_recovery_code == KIRA_REC_BOOT_LIMIT_EXCEEDED,
          "automatic rollback records KIRA_REC_BOOT_LIMIT_EXCEEDED");
    CHECK(boot_st.rollback_count == 1U, "rollback_count incremented to 1");
    CHECK(boot_st.slots[SLOT_B].priority == 0U, "failed SLOT_B demoted to priority 0");
    CHECK(!kira_ota_slot_is_bootable(&boot_st.slots[SLOT_B]), "failed SLOT_B no longer bootable");
    CHECK(boot_st.slots[SLOT_A].priority == KIRA_OTA_MAX_PRIORITY, "SLOT_A priority restored to 15");
    CHECK(strcmp(boot_st.slots[SLOT_A].version, "0.6.0") == 0, "SLOT_A still intact at v0.6.0");

    /* 6. Stage fixed v0.7.0 onto SLOT_B, boot it, verify SHA-256, and commit! */
    CHECK(kira_ota_stage_update(&boot_st, "0.7.0", SHA_V070_GOOD, 3U, &target) == KIRA_OTA_OK,
          "stage fixed v0.7.0 onto SLOT_B");
    CHECK(target == SLOT_B, "fixed update targets SLOT_B");

    CHECK(kira_ota_load(&boot_st, state_file) == KIRA_OTA_OK, "reload state before good boot");
    CHECK(kira_ota_select_boot_slot(&boot_st, &booted) == KIRA_OTA_OK, "select fixed SLOT_B");
    CHECK(booted == SLOT_B, "good boot selects SLOT_B");
    CHECK(boot_st.slots[SLOT_B].tries_remaining == 2U, "good boot decrements tries to 2");

    CHECK(kira_ota_verify_slot_hash(&boot_st, SLOT_B, SHA_V070_GOOD) == KIRA_OTA_OK,
          "SLOT_B SHA-256 verified");
    CHECK(kira_ota_mark_boot_successful(&boot_st) == KIRA_OTA_OK,
          "mark_boot_successful commits SLOT_B");
    CHECK(boot_st.slots[SLOT_B].successful_boot == true, "SLOT_B marked successful_boot");
    CHECK(boot_st.slots[SLOT_B].tries_remaining == 0U, "SLOT_B tries cleared on commit");
    CHECK(boot_st.slots[SLOT_B].priority == KIRA_OTA_MAX_PRIORITY, "SLOT_B priority is 15");
    CHECK(boot_st.status == KIRA_OTA_STATUS_COMMITTED, "status is COMMITTED");
    CHECK(boot_st.last_recovery_code == KIRA_REC_OK, "commit clears last_recovery_code to OK");
    CHECK(boot_st.pending_slot == KIRA_OTA_SLOT_NONE, "pending slot cleared on commit");

    /* 7. Subsequent reboots stay pinned on committed SLOT_B (v0.7.0) */
    for (int i = 0; i < 3; ++i) {
        CHECK(kira_ota_load(&boot_st, state_file) == KIRA_OTA_OK, "reload committed state");
        CHECK(kira_ota_select_boot_slot(&boot_st, &booted) == KIRA_OTA_OK, "reboot on committed slot");
        CHECK(booted == SLOT_B, "stays on committed SLOT_B");
        CHECK(boot_st.status == KIRA_OTA_STATUS_COMMITTED, "status remains COMMITTED");
    }

    /* 8. Next OTA (v0.8.0) stages onto now-inactive SLOT_A */
    CHECK(kira_ota_stage_update(&boot_st, "0.8.0", SHA_V080, 0U, &target) == KIRA_OTA_OK,
          "stage v0.8.0 with default tries");
    CHECK(target == SLOT_A, "next OTA flips target to SLOT_A");
    CHECK(boot_st.slots[SLOT_A].tries_remaining == KIRA_OTA_DEFAULT_TRIES,
          "0 max_tries uses KIRA_OTA_DEFAULT_TRIES");
    CHECK(kira_ota_select_boot_slot(&boot_st, &booted) == KIRA_OTA_OK, "boot v0.8.0 on SLOT_A");
    CHECK(booted == SLOT_A, "booted SLOT_A for v0.8.0");
    CHECK(kira_ota_mark_boot_successful(&boot_st) == KIRA_OTA_OK, "commit v0.8.0 on SLOT_A");
    CHECK(boot_st.active_slot == SLOT_A && strcmp(boot_st.slots[SLOT_A].version, "0.8.0") == 0,
          "SLOT_A committed at v0.8.0");

    remove_state_and_lock(state_file);
    (void)remove(tmp_file);
}

static void test_corruption_detection_and_force_rollback(void) {
    const char *state_file = "/tmp/kira_ota_corrupt_test.state";
    remove_state_and_lock(state_file);

    kira_ota_state_t st;
    CHECK(kira_ota_init(&st, "0.7.0", SHA_V070_GOOD) == KIRA_OTA_OK, "init for corrupt test");
    CHECK(kira_ota_save(&st, state_file) == KIRA_OTA_OK, "save valid state");

    /* Tamper with one byte in the saved file */
    FILE *fp = fopen(state_file, "r+b");
    CHECK(fp != NULL, "open state file for tampering");
    if (fp) {
        CHECK(fseek(fp, 10L, SEEK_SET) == 0, "seek in state file");
        int ch = fgetc(fp);
        CHECK(fseek(fp, 10L, SEEK_SET) == 0, "seek back in state file");
        fputc((ch == 'X') ? 'Y' : 'X', fp);
        fclose(fp);
    }

    kira_ota_state_t loaded;
    CHECK(kira_ota_init(&loaded, "0.6.0", SHA_V060) == KIRA_OTA_OK, "init guard state");
    CHECK(kira_ota_load(&loaded, state_file) == KIRA_OTA_ERR_CORRUPT,
          "tampered state file rejected by CRC32");
    CHECK(strcmp(loaded.slots[SLOT_A].version, "0.6.0") == 0,
          "failed load does not clobber destination state");

    /* Test manual force_rollback */
    kira_ota_slot_id_t target = KIRA_OTA_SLOT_NONE;
    kira_ota_slot_id_t booted = KIRA_OTA_SLOT_NONE;
    CHECK(kira_ota_stage_update(&st, "0.7.1", SHA_V080, 3U, &target) == KIRA_OTA_OK,
          "stage v0.7.1 for force rollback");
    CHECK(kira_ota_select_boot_slot(&st, &booted) == KIRA_OTA_OK && booted == SLOT_B,
          "boot unverified SLOT_B");

    kira_ota_slot_id_t fallback = KIRA_OTA_SLOT_NONE;
    CHECK(kira_ota_force_rollback(&st, &fallback) == KIRA_OTA_OK, "force_rollback succeeds");
    CHECK(fallback == SLOT_A && st.active_slot == SLOT_A, "force_rollback returns to SLOT_A");
    CHECK(st.status == KIRA_OTA_STATUS_ROLLED_BACK, "force_rollback sets ROLLED_BACK status");
    CHECK(st.last_recovery_code == KIRA_REC_USER_TRIGGER,
          "force_rollback records KIRA_REC_USER_TRIGGER");
    CHECK(st.slots[SLOT_B].priority == 0U, "force_rollback demotes SLOT_B");
    CHECK(kira_ota_force_rollback(&st, &fallback) == KIRA_OTA_ERR_NO_BOOTABLE_SLOT,
          "second force_rollback rejected when other slot unbootable");

    remove_state_and_lock(state_file);
}

static void test_symlink_rejection(void) {
    const char *target_file = "/tmp/kira_ota_symlink_target.state";
    const char *link_file = "/tmp/kira_ota_symlink_link.state";
    (void)unlink(link_file);
    remove_state_and_lock(target_file);

    kira_ota_state_t st;
    CHECK(kira_ota_init(&st, "0.1.0-alpha", SHA_V060) == KIRA_OTA_OK, "init for symlink test");
    CHECK(kira_ota_save(&st, target_file) == KIRA_OTA_OK, "save target state file");
    CHECK(symlink(target_file, link_file) == 0, "create symlink to state file");

    kira_ota_state_t loaded;
    CHECK(kira_ota_init(&loaded, "0.6.0", SHA_V070_GOOD) == KIRA_OTA_OK, "init guard state for symlink");
    CHECK(kira_ota_load(&loaded, link_file) == KIRA_OTA_ERR_IO,
          "kira_ota_load rejects symlink via O_NOFOLLOW");
    CHECK(strcmp(loaded.slots[SLOT_A].version, "0.6.0") == 0,
          "rejected symlink load does not clobber destination state");

    CHECK(kira_ota_load(&loaded, target_file) == KIRA_OTA_OK,
          "regular target state file still loads cleanly");
    CHECK(strcmp(loaded.slots[SLOT_A].version, "0.1.0-alpha") == 0,
          "loaded regular state version matches");

    (void)unlink(link_file);
    remove_state_and_lock(target_file);
}

static void test_state_machine_hardening_regressions(void) {
    kira_ota_state_t st;
    kira_ota_slot_id_t target = KIRA_OTA_SLOT_NONE;
    kira_ota_slot_id_t booted = KIRA_OTA_SLOT_NONE;

    CHECK(kira_ota_init(&st, "0.1.0-alpha", SHA_V060) == KIRA_OTA_OK,
          "hardening init v0.1.0-alpha");
    CHECK(kira_ota_stage_update(&st, "0.1.0-alpha.2", SHA_V070_GOOD, 3U, &target) == KIRA_OTA_OK,
          "stage onto SLOT_B from verified SLOT_A");
    CHECK(kira_ota_select_boot_slot(&st, &booted) == KIRA_OTA_OK && booted == SLOT_B,
          "boot into unverified SLOT_B");
    CHECK(!st.slots[SLOT_B].successful_boot, "SLOT_B is unverified");

    /* Unverified active slot must refuse staging a new update */
    CHECK(kira_ota_stage_update(&st, "0.1.0-alpha.3", SHA_V080, 3U, &target) == KIRA_OTA_ERR_STATE,
          "stage_update rejected while active slot has successful_boot == false");
    CHECK(strcmp(st.slots[SLOT_A].version, "0.1.0-alpha") == 0,
          "verified fallback SLOT_A preserved after rejected stage");

    /* Demoted slot resurrection must be rejected even if status == BOOTING_UNVERIFIED */
    kira_ota_state_t demoted = st;
    demoted.slots[SLOT_B].priority = 0U;
    CHECK(kira_ota_mark_boot_successful(&demoted) == KIRA_OTA_ERR_STATE,
          "mark_boot_successful rejects demoted slot (priority == 0)");

    /* Empty expected_sha256 must be rejected */
    kira_ota_state_t no_hash = st;
    no_hash.slots[SLOT_B].expected_sha256[0] = '\0';
    CHECK(kira_ota_mark_boot_successful(&no_hash) == KIRA_OTA_ERR_STATE,
          "mark_boot_successful rejects empty expected_sha256");

    /* Non-BOOTING_UNVERIFIED states must be rejected */
    kira_ota_state_t wrong_status = st;
    wrong_status.status = KIRA_OTA_STATUS_STAGED;
    CHECK(kira_ota_mark_boot_successful(&wrong_status) == KIRA_OTA_ERR_STATE,
          "mark_boot_successful rejects STAGED status");
    wrong_status.status = KIRA_OTA_STATUS_ROLLED_BACK;
    CHECK(kira_ota_mark_boot_successful(&wrong_status) == KIRA_OTA_ERR_STATE,
          "mark_boot_successful rejects ROLLED_BACK status");

    /* Valid commit still succeeds, then second commit in COMMITTED state is rejected */
    CHECK(kira_ota_mark_boot_successful(&st) == KIRA_OTA_OK,
          "mark_boot_successful succeeds on valid BOOTING_UNVERIFIED slot");
    CHECK(kira_ota_mark_boot_successful(&st) == KIRA_OTA_ERR_STATE,
          "mark_boot_successful rejects already COMMITTED state");
}

static void test_parser_erange_dupkey_and_trailing_garbage(void) {
    const char *state_file = "/tmp/kira_ota_parser_hardening.state";
    remove_state_and_lock(state_file);

    char payload[2048];
    kira_ota_state_t loaded;

    /* 1. ERANGE overflow in parse_u64 (slot_a.boot_count > UINT64_MAX) */
    snprintf(payload, sizeof(payload),
             "magic=4B4F5441\n"
             "format_version=1\n"
             "active_slot=SLOT_A\n"
             "pending_slot=NONE\n"
             "status=3\n"
             "sequence=1\n"
             "rollback_count=0\n"
             "slot_a.priority=15\n"
             "slot_a.tries_remaining=0\n"
             "slot_a.successful_boot=1\n"
             "slot_a.version=0.1.0-alpha\n"
             "slot_a.expected_sha256=%s\n"
             "slot_a.boot_count=99999999999999999999999999999\n"
             "slot_a.staged_seq=1\n"
             "slot_b.priority=0\n"
             "slot_b.tries_remaining=0\n"
             "slot_b.successful_boot=0\n"
             "slot_b.version=\n"
             "slot_b.expected_sha256=\n"
             "slot_b.boot_count=0\n"
             "slot_b.staged_seq=0\n",
             SHA_V060);
    CHECK(write_signed_payload(state_file, payload, NULL), "write ERANGE test payload");
    CHECK(kira_ota_load(&loaded, state_file) == KIRA_OTA_ERR_PARSE,
          "kira_ota_load rejects ERANGE uint64 overflow");

    /* 2. Duplicate key (21 lines total, sequence duplicated instead of rollback_count) */
    snprintf(payload, sizeof(payload),
             "magic=4B4F5441\n"
             "format_version=1\n"
             "active_slot=SLOT_A\n"
             "pending_slot=NONE\n"
             "status=3\n"
             "sequence=1\n"
             "sequence=2\n"
             "slot_a.priority=15\n"
             "slot_a.tries_remaining=0\n"
             "slot_a.successful_boot=1\n"
             "slot_a.version=0.1.0-alpha\n"
             "slot_a.expected_sha256=%s\n"
             "slot_a.boot_count=1\n"
             "slot_a.staged_seq=1\n"
             "slot_b.priority=0\n"
             "slot_b.tries_remaining=0\n"
             "slot_b.successful_boot=0\n"
             "slot_b.version=\n"
             "slot_b.expected_sha256=\n"
             "slot_b.boot_count=0\n"
             "slot_b.staged_seq=0\n",
             SHA_V060);
    CHECK(write_signed_payload(state_file, payload, NULL), "write duplicate-key payload");
    CHECK(kira_ota_load(&loaded, state_file) == KIRA_OTA_ERR_PARSE,
          "kira_ota_load rejects duplicate key via seen_mask");

    /* 3. Trailing garbage after valid CRC32 footer */
    snprintf(payload, sizeof(payload),
             "magic=4B4F5441\n"
             "format_version=1\n"
             "active_slot=SLOT_A\n"
             "pending_slot=NONE\n"
             "status=3\n"
             "sequence=1\n"
             "rollback_count=0\n"
             "slot_a.priority=15\n"
             "slot_a.tries_remaining=0\n"
             "slot_a.successful_boot=1\n"
             "slot_a.version=0.1.0-alpha\n"
             "slot_a.expected_sha256=%s\n"
             "slot_a.boot_count=1\n"
             "slot_a.staged_seq=1\n"
             "slot_b.priority=0\n"
             "slot_b.tries_remaining=0\n"
             "slot_b.successful_boot=0\n"
             "slot_b.version=\n"
             "slot_b.expected_sha256=\n"
             "slot_b.boot_count=0\n"
             "slot_b.staged_seq=0\n",
             SHA_V060);
    CHECK(write_signed_payload(state_file, payload, "trailing_garbage=1\n"),
          "write trailing-garbage payload");
    CHECK(kira_ota_load(&loaded, state_file) == KIRA_OTA_ERR_CORRUPT,
          "kira_ota_load rejects trailing garbage after crc32 footer");

    /* 4. Unrecognized key line inside signed payload */
    snprintf(payload, sizeof(payload),
             "magic=4B4F5441\n"
             "format_version=1\n"
             "active_slot=SLOT_A\n"
             "pending_slot=NONE\n"
             "status=3\n"
             "sequence=1\n"
             "rollback_count=0\n"
             "slot_a.priority=15\n"
             "slot_a.tries_remaining=0\n"
             "slot_a.successful_boot=1\n"
             "slot_a.version=0.1.0-alpha\n"
             "slot_a.expected_sha256=%s\n"
             "slot_a.boot_count=1\n"
             "slot_a.staged_seq=1\n"
             "slot_b.priority=0\n"
             "slot_b.tries_remaining=0\n"
             "slot_b.successful_boot=0\n"
             "slot_b.version=\n"
             "slot_b.expected_sha256=\n"
             "slot_b.boot_count=0\n"
             "slot_b.staged_seq=0\n"
             "bogus_key=123\n",
             SHA_V060);
    CHECK(write_signed_payload(state_file, payload, NULL), "write unrecognized-line payload");
    CHECK(kira_ota_load(&loaded, state_file) == KIRA_OTA_ERR_PARSE,
          "kira_ota_load rejects unrecognized line in payload");

    /* 5. Legacy v1 21-field payload loads cleanly with default recovery/epoch metadata */
    snprintf(payload, sizeof(payload),
             "magic=4B4F5441\n"
             "format_version=1\n"
             "active_slot=SLOT_A\n"
             "pending_slot=NONE\n"
             "status=3\n"
             "sequence=1\n"
             "rollback_count=0\n"
             "slot_a.priority=15\n"
             "slot_a.tries_remaining=0\n"
             "slot_a.successful_boot=1\n"
             "slot_a.version=0.1.0-alpha\n"
             "slot_a.expected_sha256=%s\n"
             "slot_a.boot_count=1\n"
             "slot_a.staged_seq=1\n"
             "slot_b.priority=0\n"
             "slot_b.tries_remaining=0\n"
             "slot_b.successful_boot=0\n"
             "slot_b.version=\n"
             "slot_b.expected_sha256=\n"
             "slot_b.boot_count=0\n"
             "slot_b.staged_seq=0\n",
             SHA_V060);
    CHECK(write_signed_payload(state_file, payload, NULL), "write legacy v1 21-field payload");
    CHECK(kira_ota_load(&loaded, state_file) == KIRA_OTA_OK,
          "kira_ota_load remains backward-compatible with legacy v1 21-field state");
    CHECK(loaded.last_recovery_code == KIRA_REC_OK && loaded.min_security_epoch == 0U &&
              loaded.slots[SLOT_A].security_epoch == 0U &&
              loaded.slots[SLOT_B].security_epoch == 0U,
          "legacy v1 state defaults recovery code and epochs to 0");

    /* 6. Duplicate extension field rejected */
    snprintf(payload, sizeof(payload),
             "magic=4B4F5441\n"
             "format_version=1\n"
             "active_slot=SLOT_A\n"
             "pending_slot=NONE\n"
             "status=3\n"
             "sequence=1\n"
             "rollback_count=0\n"
             "min_security_epoch=5\n"
             "min_security_epoch=6\n"
             "slot_a.priority=15\n"
             "slot_a.tries_remaining=0\n"
             "slot_a.successful_boot=1\n"
             "slot_a.version=0.1.0-alpha\n"
             "slot_a.expected_sha256=%s\n"
             "slot_a.boot_count=1\n"
             "slot_a.staged_seq=1\n"
             "slot_b.priority=0\n"
             "slot_b.tries_remaining=0\n"
             "slot_b.successful_boot=0\n"
             "slot_b.version=\n"
             "slot_b.expected_sha256=\n"
             "slot_b.boot_count=0\n"
             "slot_b.staged_seq=0\n",
             SHA_V060);
    CHECK(write_signed_payload(state_file, payload, NULL), "write duplicate min_security_epoch payload");
    CHECK(kira_ota_load(&loaded, state_file) == KIRA_OTA_ERR_PARSE,
          "kira_ota_load rejects duplicate min_security_epoch key");

    remove_state_and_lock(state_file);
}

static void test_commit_if_stable(void) {
    const char *state_file = "/tmp/kira_ota_commit_stable.state";
    const char *missing_file = "/tmp/kira_ota_commit_missing.state";
    remove_state_and_lock(state_file);
    remove_state_and_lock(missing_file);

    /* Missing state file (ENOENT) -> 0 no-op */
    CHECK(kira_ota_commit_if_stable(missing_file, 120U, 60U) == 0,
          "commit_if_stable returns 0 when state file does not exist");

    /* Invalid args -> < 0 */
    CHECK(kira_ota_commit_if_stable(NULL, 120U, 60U) == KIRA_OTA_ERR_ARGS,
          "commit_if_stable rejects NULL path");
    CHECK(kira_ota_commit_if_stable("", 120U, 60U) == KIRA_OTA_ERR_ARGS,
          "commit_if_stable rejects empty path");

    /* Prepare unverified boot state on disk */
    kira_ota_state_t st;
    kira_ota_slot_id_t target = KIRA_OTA_SLOT_NONE;
    kira_ota_slot_id_t booted = KIRA_OTA_SLOT_NONE;
    CHECK(kira_ota_init(&st, "0.1.0-alpha", SHA_V060) == KIRA_OTA_OK, "commit_if_stable init");
    CHECK(kira_ota_bind_path(&st, state_file) == KIRA_OTA_OK, "commit_if_stable bind path");
    CHECK(kira_ota_stage_update(&st, "0.1.0-alpha.2", SHA_V070_GOOD, 3U, &target) == KIRA_OTA_OK,
          "commit_if_stable stage SLOT_B");
    CHECK(kira_ota_select_boot_slot(&st, &booted) == KIRA_OTA_OK && booted == SLOT_B,
          "commit_if_stable boot unverified SLOT_B");

    /* Below stability threshold -> 0 (no-op) */
    CHECK(kira_ota_commit_if_stable(state_file, 59U, 60U) == 0,
          "commit_if_stable returns 0 below min_stable_sec");

    kira_ota_state_t check_st;
    CHECK(kira_ota_load(&check_st, state_file) == KIRA_OTA_OK, "reload after below-threshold call");
    CHECK(check_st.status == KIRA_OTA_STATUS_BOOTING_UNVERIFIED &&
              !check_st.slots[SLOT_B].successful_boot,
          "state remains BOOTING_UNVERIFIED below threshold");

    /* At/above stability threshold -> 1 (commits and persists) */
    CHECK(kira_ota_commit_if_stable(state_file, 60U, 60U) == 1,
          "commit_if_stable returns 1 at/above min_stable_sec");

    CHECK(kira_ota_load(&check_st, state_file) == KIRA_OTA_OK, "reload after commit_if_stable");
    CHECK(check_st.status == KIRA_OTA_STATUS_COMMITTED &&
              check_st.slots[SLOT_B].successful_boot &&
              check_st.slots[SLOT_B].tries_remaining == 0U &&
              check_st.slots[SLOT_B].priority == KIRA_OTA_MAX_PRIORITY,
          "commit_if_stable persisted COMMITTED state");

    /* Second call after already committed -> 0 (idempotent no-op) */
    CHECK(kira_ota_commit_if_stable(state_file, 120U, 60U) == 0,
          "commit_if_stable second call returns 0 (already verified)");

    /* Corrupt state file -> < 0 */
    FILE *fp = fopen(state_file, "wb");
    CHECK(fp != NULL, "overwrite state file with corrupt data");
    if (fp) {
        fputs("corrupt_data\n", fp);
        fclose(fp);
    }
    CHECK(kira_ota_commit_if_stable(state_file, 120U, 60U) < 0,
          "commit_if_stable returns < 0 on corrupt state file");

    remove_state_and_lock(state_file);
    remove_state_and_lock(missing_file);
}

static void test_anti_rollback_and_c10_recovery_codes(void) {
    const char *state_file = "/tmp/kira_ota_anti_rollback.state";
    remove_state_and_lock(state_file);

    /* 1. Verify C10 (74.0) recovery code numeric values and diagnostic strings */
    CHECK(KIRA_REC_OK == 0x00U, "KIRA_REC_OK == 0x00");
    CHECK(KIRA_REC_USER_TRIGGER == 0x02U, "KIRA_REC_USER_TRIGGER == 0x02");
    CHECK(KIRA_REC_FW_HASH_MISMATCH == 0x22U, "KIRA_REC_FW_HASH_MISMATCH == 0x22");
    CHECK(KIRA_REC_ROLLBACK_DENIED == 0x24U, "KIRA_REC_ROLLBACK_DENIED == 0x24");
    CHECK(KIRA_REC_BOOT_LIMIT_EXCEEDED == 0x29U, "KIRA_REC_BOOT_LIMIT_EXCEEDED == 0x29");

    CHECK(strcmp(kira_ota_recovery_str(KIRA_REC_OK), "OK") == 0,
          "recovery_str(KIRA_REC_OK)");
    CHECK(strcmp(kira_ota_recovery_str(KIRA_REC_USER_TRIGGER), "USER_TRIGGER") == 0,
          "recovery_str(KIRA_REC_USER_TRIGGER)");
    CHECK(strcmp(kira_ota_recovery_str(KIRA_REC_FW_HASH_MISMATCH), "FW_HASH_MISMATCH") == 0,
          "recovery_str(KIRA_REC_FW_HASH_MISMATCH)");
    CHECK(strcmp(kira_ota_recovery_str(KIRA_REC_ROLLBACK_DENIED), "ROLLBACK_DENIED") == 0,
          "recovery_str(KIRA_REC_ROLLBACK_DENIED)");
    CHECK(strcmp(kira_ota_recovery_str(KIRA_REC_BOOT_LIMIT_EXCEEDED), "BOOT_LIMIT_EXCEEDED") == 0,
          "recovery_str(KIRA_REC_BOOT_LIMIT_EXCEEDED)");
    CHECK(strcmp(kira_ota_recovery_str(0xFFFFU), "UNKNOWN") == 0,
          "recovery_str(unknown) returns UNKNOWN");

    /* 2. Monotonic min_security_epoch floor and staging enforcement */
    kira_ota_state_t st;
    kira_ota_slot_id_t target = KIRA_OTA_SLOT_NONE;
    kira_ota_slot_id_t booted = KIRA_OTA_SLOT_NONE;

    CHECK(kira_ota_init(&st, "0.1.0-alpha", SHA_V060) == KIRA_OTA_OK, "anti-rollback init");
    CHECK(kira_ota_bind_path(&st, state_file) == KIRA_OTA_OK, "anti-rollback bind path");
    CHECK(kira_ota_save(&st, state_file) == KIRA_OTA_OK, "anti-rollback save initial");

    CHECK(kira_ota_set_min_security_epoch(&st, 10U) == KIRA_OTA_OK,
          "raise min_security_epoch to 10");
    CHECK(st.min_security_epoch == 10U, "min_security_epoch updated to 10");

    /* Decreasing min_security_epoch must be denied */
    CHECK(kira_ota_set_min_security_epoch(&st, 9U) == KIRA_OTA_ERR_ROLLBACK_DENIED,
          "lowering min_security_epoch rejected");
    CHECK(st.min_security_epoch == 10U, "min_security_epoch unchanged after denied lower");
    CHECK(st.last_recovery_code == KIRA_REC_ROLLBACK_DENIED,
          "lowering min_security_epoch records KIRA_REC_ROLLBACK_DENIED");

    /* Staging with new_epoch < min_security_epoch must be rejected and persisted */
    CHECK(kira_ota_record_recovery(&st, KIRA_REC_OK) == KIRA_OTA_OK, "reset recovery code to OK");
    CHECK(kira_ota_stage_update_with_epoch(&st, "0.1.0-alpha.old", SHA_V070_BAD, 3U, 9U, &target) ==
              KIRA_OTA_ERR_ROLLBACK_DENIED,
          "stage_update_with_epoch rejects new_epoch < min_security_epoch");
    CHECK(st.last_recovery_code == KIRA_REC_ROLLBACK_DENIED,
          "denied stage records KIRA_REC_ROLLBACK_DENIED");
    CHECK(st.pending_slot == KIRA_OTA_SLOT_NONE && st.status == KIRA_OTA_STATUS_COMMITTED,
          "denied stage leaves active/pending slots untouched");

    kira_ota_state_t reloaded;
    CHECK(kira_ota_load(&reloaded, state_file) == KIRA_OTA_OK, "reload persisted anti-rollback state");
    CHECK(reloaded.min_security_epoch == 10U, "min_security_epoch persisted across reload");
    CHECK(reloaded.last_recovery_code == KIRA_REC_ROLLBACK_DENIED,
          "last_recovery_code persisted across reload");

    /* 3. Staging with new_epoch >= min_security_epoch succeeds and ratchets floor on commit */
    CHECK(kira_ota_stage_update_with_epoch(&st, "0.1.0-alpha.sec", SHA_V070_GOOD, 3U, 12U, &target) ==
              KIRA_OTA_OK,
          "stage_update_with_epoch accepts epoch 12 >= 10");
    CHECK(target == SLOT_B && st.slots[SLOT_B].security_epoch == 12U,
          "SLOT_B security_epoch set to 12");

    /* Verify hash mismatch recording helper */
    CHECK(kira_ota_verify_slot_hash_and_record(&st, SLOT_B, SHA_V070_BAD) ==
              KIRA_OTA_ERR_HASH_MISMATCH,
          "verify_slot_hash_and_record rejects wrong hash");
    CHECK(st.last_recovery_code == KIRA_REC_FW_HASH_MISMATCH,
          "hash mismatch records KIRA_REC_FW_HASH_MISMATCH");

    /* Boot SLOT_B (epoch 12) and commit -> ratchets min_security_epoch from 10 to 12 */
    /* Note: SLOT_A still has epoch 0 < min_security_epoch 10, so select_boot_slot demotes SLOT_A */
    CHECK(kira_ota_select_boot_slot(&st, &booted) == KIRA_OTA_OK && booted == SLOT_B,
          "select_boot_slot boots compliant SLOT_B (epoch 12)");
    CHECK(st.slots[SLOT_A].priority == 0U,
          "stale SLOT_A (epoch 0 < 10) demoted during boot selection");
    CHECK(kira_ota_mark_boot_successful(&st) == KIRA_OTA_OK,
          "commit SLOT_B (epoch 12)");
    CHECK(st.min_security_epoch == 12U,
          "mark_boot_successful ratchets min_security_epoch to 12");
    CHECK(st.last_recovery_code == KIRA_REC_OK,
          "commit clears last_recovery_code to KIRA_REC_OK");

    /* Round-trip check after commit */
    CHECK(kira_ota_load(&reloaded, state_file) == KIRA_OTA_OK, "reload after epoch 12 commit");
    CHECK(reloaded.min_security_epoch == 12U && reloaded.slots[SLOT_B].security_epoch == 12U,
          "ratcheted min_security_epoch and slot epoch persisted");

    /* 4. Activation rejection when tampered pending slot has security_epoch < min_security_epoch */
    CHECK(kira_ota_stage_update_with_epoch(&st, "0.1.0-alpha.13", SHA_V080, 3U, 12U, &target) ==
              KIRA_OTA_OK,
          "stage compliant epoch 12 onto SLOT_A");
    CHECK(target == SLOT_A, "staged onto SLOT_A");
    /* Simulate tampered/downgraded slot metadata below min_security_epoch */
    st.slots[SLOT_A].security_epoch = 11U;
    CHECK(kira_ota_select_boot_slot(&st, &booted) == KIRA_OTA_OK && booted == SLOT_B,
          "select_boot_slot rejects downgraded SLOT_A (11 < 12) and falls back to SLOT_B");
    CHECK(st.last_recovery_code == KIRA_REC_ROLLBACK_DENIED,
          "activation rollback denial records KIRA_REC_ROLLBACK_DENIED");
    CHECK(st.slots[SLOT_A].priority == 0U, "downgraded SLOT_A demoted to priority 0");

    /* 5. Activation rejection when NO slot satisfies min_security_epoch */
    kira_ota_state_t all_stale = st;
    all_stale.state_path[0] = '\0';
    all_stale.slots[SLOT_B].security_epoch = 11U;
    all_stale.last_recovery_code = KIRA_REC_OK;
    CHECK(kira_ota_select_boot_slot(&all_stale, &booted) == KIRA_OTA_ERR_ROLLBACK_DENIED,
          "select_boot_slot returns KIRA_OTA_ERR_ROLLBACK_DENIED when all slots below floor");
    CHECK(all_stale.last_recovery_code == KIRA_REC_ROLLBACK_DENIED,
          "all-stale activation failure records KIRA_REC_ROLLBACK_DENIED");

    /* 6. Force rollback rejected if fallback slot epoch < min_security_epoch */
    kira_ota_state_t rb_st = st;
    rb_st.state_path[0] = '\0';
    rb_st.slots[SLOT_A].priority = 14U;
    rb_st.slots[SLOT_A].successful_boot = true;
    rb_st.slots[SLOT_A].security_epoch = 10U; /* below min_security_epoch 12 */
    rb_st.last_recovery_code = KIRA_REC_OK;
    kira_ota_slot_id_t fb = KIRA_OTA_SLOT_NONE;
    CHECK(kira_ota_force_rollback(&rb_st, &fb) == KIRA_OTA_ERR_ROLLBACK_DENIED,
          "force_rollback rejects fallback slot below min_security_epoch");
    CHECK(rb_st.last_recovery_code == KIRA_REC_ROLLBACK_DENIED,
          "denied force_rollback records KIRA_REC_ROLLBACK_DENIED");

    /* 7. mark_boot_successful rejected if active slot epoch < min_security_epoch */
    kira_ota_state_t commit_stale = st;
    commit_stale.state_path[0] = '\0';
    commit_stale.status = KIRA_OTA_STATUS_BOOTING_UNVERIFIED;
    commit_stale.slots[SLOT_B].successful_boot = false;
    commit_stale.slots[SLOT_B].security_epoch = 11U;
    commit_stale.last_recovery_code = KIRA_REC_OK;
    CHECK(kira_ota_mark_boot_successful(&commit_stale) == KIRA_OTA_ERR_ROLLBACK_DENIED,
          "mark_boot_successful rejects slot below min_security_epoch");
    CHECK(commit_stale.last_recovery_code == KIRA_REC_ROLLBACK_DENIED,
          "denied commit records KIRA_REC_ROLLBACK_DENIED");

    remove_state_and_lock(state_file);
}

static void test_nv_anti_rollback_floor(void) {
    /* RFC-W23-T1 N19/N24: Monotonic NV anti-rollback floor enforcement */
    CHECK(kira_ota_check_nv_floor(0U, 0U) == -1,
          "nv_floor rejects zero candidate_epoch even when floor is 0");
    CHECK(kira_ota_check_nv_floor(0U, 1U) == -1,
          "nv_floor rejects zero candidate_epoch below floor 1");
    CHECK(kira_ota_check_nv_floor(0U, UINT64_MAX) == -1,
          "nv_floor rejects zero candidate_epoch below UINT64_MAX");
    CHECK(kira_ota_check_nv_floor(1U, 0U) == 0,
          "nv_floor accepts candidate_epoch 1 when floor is 0");
    CHECK(kira_ota_check_nv_floor(1U, 1U) == 0,
          "nv_floor accepts equal positive epoch (1 == 1)");
    CHECK(kira_ota_check_nv_floor(42U, 42U) == 0,
          "nv_floor accepts equal positive epoch (42 == 42)");
    CHECK(kira_ota_check_nv_floor(43U, 42U) == 0,
          "nv_floor accepts strictly newer epoch (43 > 42)");
    CHECK(kira_ota_check_nv_floor(41U, 42U) == -1,
          "nv_floor blocks downgrade below floor (41 < 42)");
    CHECK(kira_ota_check_nv_floor(UINT64_MAX, UINT64_MAX) == 0,
          "nv_floor accepts UINT64_MAX at UINT64_MAX floor");
    CHECK(kira_ota_check_nv_floor(UINT64_MAX, 0U) == 0,
          "nv_floor accepts UINT64_MAX above floor 0");
    CHECK(kira_ota_check_nv_floor(UINT64_MAX - 1U, UINT64_MAX) == -1,
          "nv_floor blocks downgrade from UINT64_MAX");
}

static void test_anti_rollback_status_helper(void) {
    /* RFC-W26-T1 Q5: OTA anti-rollback status helper (all 3 states + bounds checks) */
    char buf[64];

    /* State 1: !tpm_present -> "degraded (no-tpm)", returns 0 (never spoofs "enforced") */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(false, 0U, 0U, buf, sizeof(buf)) == 0,
          "no-tpm (0, 0) returns 0");
    CHECK(strcmp(buf, "degraded (no-tpm)") == 0,
          "no-tpm (0, 0) writes degraded (no-tpm)");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(false, 10U, 20U, buf, sizeof(buf)) == 0,
          "no-tpm (10, 20) returns 0");
    CHECK(strcmp(buf, "degraded (no-tpm)") == 0,
          "no-tpm (10, 20) never spoofs enforced");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(false, 10U, 5U, buf, sizeof(buf)) == 0,
          "no-tpm (10, 5) returns 0 even when cur_epoch < nv_floor");
    CHECK(strcmp(buf, "degraded (no-tpm)") == 0,
          "no-tpm (10, 5) writes degraded (no-tpm)");

    /* State 2: tpm_present && cur_epoch < nv_floor -> "rollback_denied", returns -1 */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(true, 10U, 9U, buf, sizeof(buf)) == -1,
          "tpm cur_epoch < nv_floor (9 < 10) returns -1");
    CHECK(strcmp(buf, "rollback_denied") == 0,
          "tpm cur_epoch < nv_floor (9 < 10) writes rollback_denied");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(true, 1U, 0U, buf, sizeof(buf)) == -1,
          "tpm cur_epoch < nv_floor (0 < 1) returns -1");
    CHECK(strcmp(buf, "rollback_denied") == 0,
          "tpm cur_epoch < nv_floor (0 < 1) writes rollback_denied");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(true, UINT32_MAX, UINT32_MAX - 1U, buf, sizeof(buf)) == -1,
          "tpm cur_epoch < UINT32_MAX returns -1");
    CHECK(strcmp(buf, "rollback_denied") == 0,
          "tpm cur_epoch < UINT32_MAX writes rollback_denied");

    /* State 3: tpm_present && cur_epoch >= nv_floor -> "enforced", returns 0 */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(true, 0U, 0U, buf, sizeof(buf)) == 0,
          "tpm cur_epoch == nv_floor (0 == 0) returns 0");
    CHECK(strcmp(buf, "enforced") == 0,
          "tpm cur_epoch == nv_floor (0 == 0) writes enforced");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(true, 10U, 10U, buf, sizeof(buf)) == 0,
          "tpm cur_epoch == nv_floor (10 == 10) returns 0");
    CHECK(strcmp(buf, "enforced") == 0,
          "tpm cur_epoch == nv_floor (10 == 10) writes enforced");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(true, 10U, 25U, buf, sizeof(buf)) == 0,
          "tpm cur_epoch > nv_floor (25 > 10) returns 0");
    CHECK(strcmp(buf, "enforced") == 0,
          "tpm cur_epoch > nv_floor (25 > 10) writes enforced");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ota_anti_rollback_status(true, UINT32_MAX, UINT32_MAX, buf, sizeof(buf)) == 0,
          "tpm UINT32_MAX == UINT32_MAX returns 0");
    CHECK(strcmp(buf, "enforced") == 0,
          "tpm UINT32_MAX == UINT32_MAX writes enforced");

    /* Bounds checks: NULL out and 0 capacity */
    CHECK(kira_ota_anti_rollback_status(true, 1U, 1U, NULL, 64U) == -1,
          "NULL out buffer rejected");
    CHECK(kira_ota_anti_rollback_status(false, 1U, 1U, NULL, 0U) == -1,
          "NULL out buffer with 0 cap rejected");

    char sentinel[32];
    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(true, 1U, 1U, sentinel, 0U) == -1,
          "zero out_cap rejected");
    CHECK(sentinel[0] == 'Z', "zero out_cap does not touch out buffer");

    /* Exact-fit vs off-by-one capacity for "degraded (no-tpm)" (len 17, needs 18) */
    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(false, 1U, 1U, sentinel, 17U) == -1,
          "degraded (no-tpm) rejects out_cap == 17 (missing NUL room)");
    CHECK(sentinel[0] == '\0' && sentinel[17] == 'Z',
          "degraded (no-tpm) cap 17 sets empty string without overflow");

    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(false, 1U, 1U, sentinel, 18U) == 0,
          "degraded (no-tpm) accepts exact out_cap == 18");
    CHECK(strcmp(sentinel, "degraded (no-tpm)") == 0 && sentinel[18] == 'Z',
          "degraded (no-tpm) exact cap 18 writes full string without overflow");

    /* Exact-fit vs off-by-one capacity for "rollback_denied" (len 15, needs 16) */
    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(true, 5U, 4U, sentinel, 15U) == -1,
          "rollback_denied rejects out_cap == 15");
    CHECK(sentinel[0] == '\0' && sentinel[15] == 'Z',
          "rollback_denied cap 15 sets empty string without overflow");

    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(true, 5U, 4U, sentinel, 16U) == -1,
          "rollback_denied returns -1 at exact out_cap == 16");
    CHECK(strcmp(sentinel, "rollback_denied") == 0 && sentinel[16] == 'Z',
          "rollback_denied exact cap 16 writes full string without overflow");

    /* Exact-fit vs off-by-one capacity for "enforced" (len 8, needs 9) */
    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(true, 5U, 5U, sentinel, 8U) == -1,
          "enforced rejects out_cap == 8");
    CHECK(sentinel[0] == '\0' && sentinel[8] == 'Z',
          "enforced cap 8 sets empty string without overflow");

    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(true, 5U, 5U, sentinel, 9U) == 0,
          "enforced accepts exact out_cap == 9");
    CHECK(strcmp(sentinel, "enforced") == 0 && sentinel[9] == 'Z',
          "enforced exact cap 9 writes full string without overflow");

    /* Tiny capacity (1 byte) */
    memset(sentinel, 'Z', sizeof(sentinel));
    CHECK(kira_ota_anti_rollback_status(true, 1U, 1U, sentinel, 1U) == -1,
          "out_cap == 1 rejected");
    CHECK(sentinel[0] == '\0' && sentinel[1] == 'Z',
          "out_cap == 1 writes only NUL without overflow");
}

int main(void) {
    test_initial_state_and_validation();
    test_full_lifecycle_update_fail_rollback_commit();
    test_corruption_detection_and_force_rollback();
    test_symlink_rejection();
    test_state_machine_hardening_regressions();
    test_parser_erange_dupkey_and_trailing_garbage();
    test_commit_if_stable();
    test_anti_rollback_and_c10_recovery_codes();
    test_nv_anti_rollback_floor();
    test_anti_rollback_status_helper();

    printf("test_ota: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
