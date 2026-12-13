/*
 * KiraOS v0.1.0-alpha — N135 Kira-HiveWAL Unit & Crash-Recovery Test Suite
 *
 * Exhaustive C11 tests covering:
 *  - Castagnoli CRC32C RFC 3720 vector & domain-separated app_id hashing
 *  - Transactional begin_tx / put_kv / del_kv / commit_tx / rollback_tx
 *  - Dirty-slot bitmap tracking & minimal WAL log sizing
 *  - Cross-app domain isolation (in-memory, deserialize, WAL recovery)
 *  - Mid-write power-loss simulation (seq1 != seq2) & WAL torn-write recovery
 *  - Bit-flip corruption rejection (primary header/payload, WAL header/payload,
 *    untouched non-dirty slot during recovery, in-memory entry tamper)
 *  - Full-table boundary (64 entries), update-when-full, delete-and-reuse
 *  - 50 repeated commit/rollback cycles
 *  - O_NOFOLLOW file persistence, on-disk torn-write recovery, symlink &
 *    path-traversal rejection, and built-in selftest
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_hive_wal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static int popcount64_test(uint64_t x)
{
    int c = 0;
    while (x != 0ULL) {
        x &= (x - 1ULL);
        c++;
    }
    return c;
}

static uint32_t recompute_hdr_crc_test(const kira_hive_header_t *hdr)
{
    kira_hive_header_t tmp = *hdr;
    tmp.header_crc32c = 0U;
    return kira_hive_crc32c(&tmp, sizeof(tmp));
}

static int write_raw_file(const char *path, const uint8_t *buf, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                  (mode_t)0600);
    if (fd < 0) {
        return -1;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

/* =========================================================================
 * 1. CRC32C Standard Vector & Domain Hash Tests
 * ========================================================================= */
static void test_crc_and_domain_hash(void)
{
    /* RFC 3720 / iSCSI Castagnoli CRC32C check value for "123456789" */
    const char vec[] = "123456789";
    uint32_t crc = kira_hive_crc32c(vec, 9U);
    CHECK(crc == 0xE3069283U, "CRC32C(\"123456789\") == 0xE3069283");
    CHECK(kira_hive_crc32c(NULL, 10U) == 0U, "CRC32C(NULL) == 0");
    CHECK(kira_hive_crc32c(vec, 0U) == 0U, "CRC32C(len=0) == 0");

    CHECK(kira_hive_domain_hash(NULL) == 0ULL, "domain_hash(NULL) == 0");
    CHECK(kira_hive_domain_hash("") == 0ULL, "domain_hash(\"\") == 0");

    uint64_t h1 = kira_hive_domain_hash("com.kiraos.notes");
    uint64_t h2 = kira_hive_domain_hash("com.kiraos.notes");
    uint64_t h3 = kira_hive_domain_hash("com.kiraos.note");
    uint64_t h4 = kira_hive_domain_hash("com.kiraos.notes2");
    CHECK(h1 != 0ULL, "domain_hash non-zero");
    CHECK(h1 == h2, "domain_hash deterministic");
    CHECK(h1 != h3 && h1 != h4 && h3 != h4, "distinct app_ids yield distinct domain hashes");
}

/* =========================================================================
 * 2. Typed KV Operations, Dirty Bitmap & Transaction Discipline
 * ========================================================================= */
static void test_tx_lifecycle_and_dirty_bitmap(void)
{
    static const char app[] = "org.kiraos.editor";
    kira_hive_t h;

    CHECK(kira_hive_init(NULL, app) == KIRA_HIVE_ERR_INVALID, "init rejects NULL hive");
    CHECK(kira_hive_init(&h, "") == KIRA_HIVE_ERR_INVALID, "init rejects empty app_id");
    CHECK(kira_hive_init(&h, app) == KIRA_HIVE_OK, "init succeeds");
    CHECK(h.hdr.seq1 == 1U && h.hdr.seq2 == 1U, "initial seq1 == seq2 == 1");
    CHECK(h.hdr.dirty_bitmap == 0ULL && h.hdr.entry_count == 0U, "initial empty & clean");

    /* Operations outside tx must fail closed */
    CHECK(kira_hive_put_kv(&h, app, "k", KIRA_HIVE_VAL_STRING, "v", 1U) == KIRA_HIVE_ERR_NO_TX,
          "put_kv outside tx returns NO_TX");
    CHECK(kira_hive_del_kv(&h, app, "k") == KIRA_HIVE_ERR_NO_TX,
          "del_kv outside tx returns NO_TX");
    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_ERR_NO_TX,
          "commit_tx outside tx returns NO_TX");
    CHECK(kira_hive_rollback_tx(&h) == KIRA_HIVE_ERR_NO_TX,
          "rollback_tx outside tx returns NO_TX");

    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin_tx succeeds");
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_ERR_TX_ACTIVE, "nested begin_tx rejected");
    CHECK(h.tx_dirty_bitmap == 0ULL, "fresh tx has zero dirty_bitmap");

    int64_t font_sz = 14;
    uint8_t dark_mode = 1U;
    uint8_t raw_blob[4] = {0xDE, 0xAD, 0xBE, 0xEF};

    CHECK(kira_hive_put_kv(&h, app, "ui.theme", KIRA_HIVE_VAL_STRING, "nord", 4U) == KIRA_HIVE_OK,
          "put STRING");
    CHECK(kira_hive_put_kv(&h, app, "ui.font_size", KIRA_HIVE_VAL_INT64,
                           &font_sz, sizeof(font_sz)) == KIRA_HIVE_OK, "put INT64");
    CHECK(kira_hive_put_kv(&h, app, "ui.dark", KIRA_HIVE_VAL_BOOL,
                           &dark_mode, sizeof(dark_mode)) == KIRA_HIVE_OK, "put BOOL");
    CHECK(kira_hive_put_kv(&h, app, "window.geom", KIRA_HIVE_VAL_BYTES,
                           raw_blob, sizeof(raw_blob)) == KIRA_HIVE_OK, "put BYTES");

    CHECK(popcount64_test(h.tx_dirty_bitmap) == 4, "dirty_bitmap marks exactly 4 dirty slots");

    /* WAL log size must reflect only the 4 dirty slots */
    uint8_t log_buf[KIRA_HIVE_MAX_LOG_SIZE];
    size_t log_len = 0U;
    CHECK(kira_hive_serialize_log(&h, log_buf, sizeof(log_buf), &log_len) == KIRA_HIVE_OK,
          "serialize_log succeeds during tx");
    CHECK(log_len == sizeof(kira_hive_log_header_t) + 4U * sizeof(kira_hive_entry_t),
          "WAL log size == header + 4 dirty entries");

    /* Read-your-own-writes inside tx */
    char theme_out[16];
    size_t out_len = 0U;
    kira_hive_val_type_t vtype = KIRA_HIVE_VAL_NONE;
    CHECK(kira_hive_get_kv(&h, app, "ui.theme", &vtype, theme_out, sizeof(theme_out), &out_len) == KIRA_HIVE_OK &&
          vtype == KIRA_HIVE_VAL_STRING && out_len == 4U && strcmp(theme_out, "nord") == 0,
          "read-your-own-writes inside tx");

    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "commit_tx succeeds");
    CHECK(h.hdr.seq1 == 2U && h.hdr.seq2 == 2U, "commit increments seq1 == seq2 == 2");
    CHECK(h.hdr.entry_count == 4U && h.hdr.dirty_bitmap == 0ULL && h.tx_dirty_bitmap == 0ULL,
          "commit clears dirty_bitmap and sets entry_count == 4");

    /* Verify all 4 typed values after commit */
    int64_t got_sz = 0;
    uint8_t got_bool = 0U;
    uint8_t got_blob[4] = {0};
    CHECK(kira_hive_get_kv(&h, app, "ui.font_size", &vtype, &got_sz, sizeof(got_sz), &out_len) == KIRA_HIVE_OK &&
          vtype == KIRA_HIVE_VAL_INT64 && out_len == sizeof(int64_t) && got_sz == 14,
          "INT64 round-trip");
    CHECK(kira_hive_get_kv(&h, app, "ui.dark", &vtype, &got_bool, sizeof(got_bool), &out_len) == KIRA_HIVE_OK &&
          vtype == KIRA_HIVE_VAL_BOOL && out_len == 1U && got_bool == 1U,
          "BOOL round-trip");
    CHECK(kira_hive_get_kv(&h, app, "window.geom", &vtype, got_blob, sizeof(got_blob), &out_len) == KIRA_HIVE_OK &&
          vtype == KIRA_HIVE_VAL_BYTES && out_len == 4U && memcmp(got_blob, raw_blob, 4U) == 0,
          "BYTES round-trip");

    /* Buffer too small check */
    CHECK(kira_hive_get_kv(&h, app, "ui.theme", NULL, theme_out, 2U, &out_len) == KIRA_HIVE_ERR_BUF_SMALL &&
          out_len == 4U, "get_kv small buffer returns BUF_SMALL with required len");

    /* Update 1 key + delete 1 key -> only 2 bits dirty */
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin tx #2");
    CHECK(kira_hive_put_kv(&h, app, "ui.theme", KIRA_HIVE_VAL_STRING, "solar", 5U) == KIRA_HIVE_OK,
          "overwrite existing key");
    CHECK(kira_hive_del_kv(&h, app, "ui.dark") == KIRA_HIVE_OK, "delete existing key");
    CHECK(kira_hive_del_kv(&h, app, "nonexistent") == KIRA_HIVE_ERR_NOT_FOUND,
          "delete missing key returns NOT_FOUND");
    CHECK(popcount64_test(h.tx_dirty_bitmap) == 2, "only 2 slots dirty on update + delete");
    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "commit tx #2");
    CHECK(h.hdr.entry_count == 3U && h.hdr.seq1 == 3U && h.hdr.seq2 == 3U,
          "entry_count == 3 and seq == 3 after update + delete");
    CHECK(kira_hive_get_kv(&h, app, "ui.dark", NULL, NULL, 0U, NULL) == KIRA_HIVE_ERR_NOT_FOUND,
          "deleted key no longer present");
}

/* =========================================================================
 * 3. Cross-App Domain Isolation (No Preference Leaks)
 * ========================================================================= */
static void test_cross_app_isolation(void)
{
    static const char app_a[] = "com.bank.wallet";
    static const char app_b[] = "com.untrusted.game";

    kira_hive_t hive_a;
    CHECK(kira_hive_init(&hive_a, app_a) == KIRA_HIVE_OK, "init wallet hive");
    CHECK(kira_hive_begin_tx(&hive_a) == KIRA_HIVE_OK, "begin wallet tx");
    CHECK(kira_hive_put_kv(&hive_a, app_a, "auth.pin_hint", KIRA_HIVE_VAL_STRING,
                           "vault42", 7U) == KIRA_HIVE_OK, "put secret pref");

    /* Cross-app write/delete/read during active tx must fail closed */
    CHECK(kira_hive_put_kv(&hive_a, app_b, "evil", KIRA_HIVE_VAL_STRING, "x", 1U) ==
          KIRA_HIVE_ERR_DOMAIN_DENY, "cross-app put_kv denied");
    CHECK(kira_hive_del_kv(&hive_a, app_b, "auth.pin_hint") ==
          KIRA_HIVE_ERR_DOMAIN_DENY, "cross-app del_kv denied");
    char out[32];
    size_t len = 0U;
    CHECK(kira_hive_get_kv(&hive_a, app_b, "auth.pin_hint", NULL, out, sizeof(out), &len) ==
          KIRA_HIVE_ERR_DOMAIN_DENY, "cross-app get_kv denied during tx");

    CHECK(kira_hive_commit_tx(&hive_a) == KIRA_HIVE_OK, "commit wallet tx");
    CHECK(kira_hive_get_kv(&hive_a, app_b, "auth.pin_hint", NULL, out, sizeof(out), &len) ==
          KIRA_HIVE_ERR_DOMAIN_DENY, "cross-app get_kv denied after commit");

    /* Serialized image cannot be deserialized by another app_id */
    uint8_t img[KIRA_HIVE_IMAGE_SIZE];
    size_t img_len = 0U;
    CHECK(kira_hive_serialize(&hive_a, img, sizeof(img), &img_len) == KIRA_HIVE_OK,
          "serialize wallet hive");

    kira_hive_t loaded;
    CHECK(kira_hive_deserialize(&loaded, app_b, img, img_len) == KIRA_HIVE_ERR_DOMAIN_DENY,
          "cross-app deserialize denied");
    CHECK(kira_hive_deserialize(&loaded, app_a, img, img_len) == KIRA_HIVE_OK,
          "owner app deserialize succeeds");
    CHECK(kira_hive_get_kv(&loaded, app_a, "auth.pin_hint", NULL, out, sizeof(out), &len) == KIRA_HIVE_OK &&
          strcmp(out, "vault42") == 0, "owner reads deserialized pref");
}

/* =========================================================================
 * 4. Power-Loss Mid-Write Simulation (seq1 != seq2) & WAL Recovery
 * ========================================================================= */
static void test_torn_write_power_loss_recovery(void)
{
    static const char app[] = "org.kiraos.browser";
    kira_hive_t h;
    CHECK(kira_hive_init(&h, app) == KIRA_HIVE_OK, "init browser hive");

    /* Baseline commit v2: k1, k2, k3 */
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin baseline tx");
    CHECK(kira_hive_put_kv(&h, app, "k1", KIRA_HIVE_VAL_STRING, "alpha", 5U) == KIRA_HIVE_OK, "put k1");
    CHECK(kira_hive_put_kv(&h, app, "k2", KIRA_HIVE_VAL_STRING, "beta", 4U) == KIRA_HIVE_OK, "put k2");
    CHECK(kira_hive_put_kv(&h, app, "k3", KIRA_HIVE_VAL_STRING, "gamma", 5U) == KIRA_HIVE_OK, "put k3");
    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "commit baseline v2");

    uint8_t primary_v2[KIRA_HIVE_IMAGE_SIZE];
    size_t primary_len = 0U;
    CHECK(kira_hive_serialize(&h, primary_v2, sizeof(primary_v2), &primary_len) == KIRA_HIVE_OK,
          "serialize baseline v2");

    /* Start v3 transaction: update k2, delete k3, insert k4 (k1 untouched) */
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin v3 tx");
    CHECK(kira_hive_put_kv(&h, app, "k2", KIRA_HIVE_VAL_STRING, "beta_v3", 7U) == KIRA_HIVE_OK,
          "update k2");
    CHECK(kira_hive_del_kv(&h, app, "k3") == KIRA_HIVE_OK, "delete k3");
    CHECK(kira_hive_put_kv(&h, app, "k4", KIRA_HIVE_VAL_STRING, "delta_v3", 8U) == KIRA_HIVE_OK,
          "insert k4");

    /* Export WAL recovery log BEFORE primary flush */
    uint8_t wal_log[KIRA_HIVE_MAX_LOG_SIZE];
    size_t wal_len = 0U;
    CHECK(kira_hive_serialize_log(&h, wal_log, sizeof(wal_log), &wal_len) == KIRA_HIVE_OK,
          "export v3 WAL log");

    /* Simulate power loss mid-write on primary image:
     *  - Header updated with seq1 = 3, seq2 = 2 (torn-write marker)
     *  - Dirty slot 1 (k2) half-overwritten with garbage bytes
     *  - Untouched slot 0 (k1) remains intact
     */
    uint8_t torn_primary[KIRA_HIVE_IMAGE_SIZE];
    memcpy(torn_primary, primary_v2, sizeof(torn_primary));

    kira_hive_header_t phdr;
    memcpy(&phdr, torn_primary, sizeof(phdr));
    phdr.seq1 = 3U;
    phdr.seq2 = 2U;
    phdr.dirty_bitmap = h.tx_dirty_bitmap;
    phdr.header_crc32c = recompute_hdr_crc_test(&phdr);
    memcpy(torn_primary, &phdr, sizeof(phdr));

    /* Half-corrupt slot 1 (dirty slot k2) to simulate partial sector write */
    memset(torn_primary + sizeof(kira_hive_header_t) + sizeof(kira_hive_entry_t),
           0xA5, 64U);

    /* Without WAL log, deserialize MUST fail closed with TORN_WRITE */
    kira_hive_t recovered;
    CHECK(kira_hive_deserialize(&recovered, app, torn_primary, sizeof(torn_primary)) ==
          KIRA_HIVE_ERR_TORN_WRITE, "deserialize rejects torn primary without WAL");

    /* With wrong app_id, recovery MUST fail closed with DOMAIN_DENY */
    CHECK(kira_hive_recover_torn_write(&recovered, "org.kiraos.intruder",
                                       torn_primary, sizeof(torn_primary),
                                       wal_log, wal_len) == KIRA_HIVE_ERR_DOMAIN_DENY,
          "torn-write recovery denies wrong app_id");

    /* With valid WAL log, recovery MUST succeed and restore exact v3 state */
    CHECK(kira_hive_recover_torn_write(&recovered, app,
                                       torn_primary, sizeof(torn_primary),
                                       wal_log, wal_len) == KIRA_HIVE_RECOVERED,
          "torn-write recovery returns KIRA_HIVE_RECOVERED");
    CHECK(recovered.hdr.seq1 == 3U && recovered.hdr.seq2 == 3U,
          "recovered header reconciled seq1 == seq2 == 3");
    CHECK(recovered.hdr.entry_count == 3U && recovered.hdr.dirty_bitmap == 0ULL,
          "recovered entry_count == 3 and dirty_bitmap == 0");

    char val[32];
    size_t vlen = 0U;
    CHECK(kira_hive_get_kv(&recovered, app, "k1", NULL, val, sizeof(val), &vlen) == KIRA_HIVE_OK &&
          strcmp(val, "alpha") == 0, "untouched k1 preserved");
    CHECK(kira_hive_get_kv(&recovered, app, "k2", NULL, val, sizeof(val), &vlen) == KIRA_HIVE_OK &&
          strcmp(val, "beta_v3") == 0, "half-written k2 repaired to beta_v3");
    CHECK(kira_hive_get_kv(&recovered, app, "k3", NULL, val, sizeof(val), &vlen) == KIRA_HIVE_ERR_NOT_FOUND,
          "deleted k3 remains deleted after recovery");
    CHECK(kira_hive_get_kv(&recovered, app, "k4", NULL, val, sizeof(val), &vlen) == KIRA_HIVE_OK &&
          strcmp(val, "delta_v3") == 0, "newly inserted k4 restored from WAL");

    /* Verify mismatched sequence WAL log is rejected */
    uint8_t bad_seq_wal[KIRA_HIVE_MAX_LOG_SIZE];
    memcpy(bad_seq_wal, wal_log, wal_len);
    kira_hive_log_header_t lhdr;
    memcpy(&lhdr, bad_seq_wal, sizeof(lhdr));
    lhdr.target_seq = 99U;
    lhdr.log_header_crc = 0U;
    lhdr.log_header_crc = kira_hive_crc32c(&lhdr, sizeof(lhdr));
    memcpy(bad_seq_wal, &lhdr, sizeof(lhdr));
    CHECK(kira_hive_recover_torn_write(&recovered, app,
                                       torn_primary, sizeof(torn_primary),
                                       bad_seq_wal, wal_len) == KIRA_HIVE_ERR_TORN_WRITE,
          "mismatched WAL target_seq rejected");
}

/* =========================================================================
 * 5. Bit-Flip Corruption Rejection (CRC32C Fail-Closed)
 * ========================================================================= */
static void test_bitflip_corruption(void)
{
    static const char app[] = "org.kiraos.audio";
    kira_hive_t h;
    CHECK(kira_hive_init(&h, app) == KIRA_HIVE_OK, "init audio hive");
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin tx");
    CHECK(kira_hive_put_kv(&h, app, "volume", KIRA_HIVE_VAL_STRING, "85", 2U) == KIRA_HIVE_OK,
          "put volume");
    CHECK(kira_hive_put_kv(&h, app, "device", KIRA_HIVE_VAL_STRING, "hdmi0", 5U) == KIRA_HIVE_OK,
          "put device");
    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "commit audio hive");

    uint8_t clean_img[KIRA_HIVE_IMAGE_SIZE];
    size_t clean_len = 0U;
    CHECK(kira_hive_serialize(&h, clean_img, sizeof(clean_img), &clean_len) == KIRA_HIVE_OK,
          "serialize clean audio hive");

    kira_hive_t out_h;

    /* 5a. Single bit-flip in primary header (flags/seq area) */
    uint8_t bad_hdr[KIRA_HIVE_IMAGE_SIZE];
    memcpy(bad_hdr, clean_img, clean_len);
    bad_hdr[8] ^= 0x01U;
    CHECK(kira_hive_deserialize(&out_h, app, bad_hdr, clean_len) == KIRA_HIVE_ERR_CRC_MISMATCH,
          "primary header bit-flip rejected by CRC32C");

    /* 5b. Single bit-flip in primary payload (value byte) */
    uint8_t bad_pay[KIRA_HIVE_IMAGE_SIZE];
    memcpy(bad_pay, clean_img, clean_len);
    bad_pay[sizeof(kira_hive_header_t) + offsetof(kira_hive_entry_t, val)] ^= 0x04U;
    CHECK(kira_hive_deserialize(&out_h, app, bad_pay, clean_len) == KIRA_HIVE_ERR_CRC_MISMATCH,
          "primary payload bit-flip rejected by CRC32C");

    /* 5c. Bit-flip in WAL log header and WAL log payload */
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin v3 tx for WAL tamper");
    CHECK(kira_hive_put_kv(&h, app, "volume", KIRA_HIVE_VAL_STRING, "90", 2U) == KIRA_HIVE_OK,
          "update volume to 90");
    uint8_t wal[KIRA_HIVE_MAX_LOG_SIZE];
    size_t wal_len = 0U;
    CHECK(kira_hive_serialize_log(&h, wal, sizeof(wal), &wal_len) == KIRA_HIVE_OK,
          "serialize WAL");

    uint8_t torn[KIRA_HIVE_IMAGE_SIZE];
    memcpy(torn, clean_img, clean_len);
    kira_hive_header_t phdr;
    memcpy(&phdr, torn, sizeof(phdr));
    phdr.seq1 = 3U;
    phdr.seq2 = 2U;
    phdr.header_crc32c = recompute_hdr_crc_test(&phdr);
    memcpy(torn, &phdr, sizeof(phdr));

    uint8_t bad_wal[KIRA_HIVE_MAX_LOG_SIZE];
    memcpy(bad_wal, wal, wal_len);
    bad_wal[16] ^= 0x80U; /* flip bit in WAL header */
    CHECK(kira_hive_recover_torn_write(&out_h, app, torn, clean_len, bad_wal, wal_len) ==
          KIRA_HIVE_ERR_CRC_MISMATCH, "WAL header bit-flip rejected");

    memcpy(bad_wal, wal, wal_len);
    bad_wal[sizeof(kira_hive_log_header_t) + 20U] ^= 0x02U; /* flip bit in WAL payload */
    CHECK(kira_hive_recover_torn_write(&out_h, app, torn, clean_len, bad_wal, wal_len) ==
          KIRA_HIVE_ERR_CRC_MISMATCH, "WAL payload bit-flip rejected");

    /* 5d. Bit-flip in untouched non-dirty slot during torn-write recovery */
    uint8_t torn_corrupt_clean_slot[KIRA_HIVE_IMAGE_SIZE];
    memcpy(torn_corrupt_clean_slot, torn, clean_len);
    /* Slot 1 ("device") is NOT dirty in this tx; flip a bit in it */
    torn_corrupt_clean_slot[sizeof(kira_hive_header_t) + sizeof(kira_hive_entry_t) +
                            offsetof(kira_hive_entry_t, val)] ^= 0x10U;
    CHECK(kira_hive_recover_torn_write(&out_h, app, torn_corrupt_clean_slot, clean_len,
                                       wal, wal_len) == KIRA_HIVE_ERR_CRC_MISMATCH,
          "bit-flip in non-dirty slot caught during torn-write recovery");

    /* 5e. In-memory entry bit-flip caught by get_kv */
    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "commit v3");
    h.entries[0].val[0] ^= 0x01U;
    char vbuf[16];
    CHECK(kira_hive_get_kv(&h, app, "volume", NULL, vbuf, sizeof(vbuf), NULL) ==
          KIRA_HIVE_ERR_CRC_MISMATCH, "in-memory entry bit-flip caught by get_kv");
}

/* =========================================================================
 * 6. Full-Table Boundary (64 Slots) & Bounds Validation
 * ========================================================================= */
static void test_full_table_boundary(void)
{
    static const char app[] = "org.kiraos.fulltest";
    kira_hive_t h;
    CHECK(kira_hive_init(&h, app) == KIRA_HIVE_OK, "init fulltest hive");
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin full fill tx");

    char key[32];
    char val[32];
    int ok_count = 0;
    for (uint32_t i = 0U; i < KIRA_HIVE_MAX_ENTRIES; i++) {
        snprintf(key, sizeof(key), "key_%02u", i);
        snprintf(val, sizeof(val), "val_%02u", i);
        if (kira_hive_put_kv(&h, app, key, KIRA_HIVE_VAL_STRING, val, strlen(val)) == KIRA_HIVE_OK) {
            ok_count++;
        }
    }
    CHECK(ok_count == (int)KIRA_HIVE_MAX_ENTRIES, "inserted all 64 keys");
    CHECK(h.tx_dirty_bitmap == UINT64_MAX, "all 64 bits set in dirty_bitmap");

    /* 65th distinct key must fail with FULL */
    CHECK(kira_hive_put_kv(&h, app, "key_overflow", KIRA_HIVE_VAL_STRING, "x", 1U) ==
          KIRA_HIVE_ERR_FULL, "65th key returns KIRA_HIVE_ERR_FULL");

    /* Updating an existing key while full must succeed */
    CHECK(kira_hive_put_kv(&h, app, "key_32", KIRA_HIVE_VAL_STRING, "updated_32", 10U) ==
          KIRA_HIVE_OK, "update existing key when table full succeeds");

    /* Oversized key & value must fail with INVALID */
    char big_key[KIRA_HIVE_MAX_KEY_LEN + 4U];
    memset(big_key, 'k', sizeof(big_key) - 1U);
    big_key[sizeof(big_key) - 1U] = '\0';
    CHECK(kira_hive_put_kv(&h, app, big_key, KIRA_HIVE_VAL_STRING, "x", 1U) ==
          KIRA_HIVE_ERR_INVALID, "oversized key rejected");
    uint8_t big_val[KIRA_HIVE_MAX_VAL_LEN + 1U];
    memset(big_val, 0x55, sizeof(big_val));
    CHECK(kira_hive_put_kv(&h, app, "key_00", KIRA_HIVE_VAL_BYTES,
                           big_val, sizeof(big_val)) == KIRA_HIVE_ERR_INVALID,
          "oversized value rejected");

    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "commit 64-entry hive");
    CHECK(h.hdr.entry_count == KIRA_HIVE_MAX_ENTRIES, "entry_count == 64");

    /* Delete one slot and reuse it */
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin delete+reuse tx");
    CHECK(kira_hive_del_kv(&h, app, "key_17") == KIRA_HIVE_OK, "delete key_17");
    CHECK(kira_hive_put_kv(&h, app, "key_new17", KIRA_HIVE_VAL_STRING, "reused", 6U) ==
          KIRA_HIVE_OK, "insert into freed slot");
    CHECK(popcount64_test(h.tx_dirty_bitmap) == 1, "reuse marks only 1 slot dirty");
    CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "commit delete+reuse tx");

    char out[32];
    size_t len = 0U;
    CHECK(kira_hive_get_kv(&h, app, "key_new17", NULL, out, sizeof(out), &len) == KIRA_HIVE_OK &&
          strcmp(out, "reused") == 0, "reused slot reads back cleanly");
    CHECK(kira_hive_get_kv(&h, app, "key_32", NULL, out, sizeof(out), &len) == KIRA_HIVE_OK &&
          strcmp(out, "updated_32") == 0, "updated_32 persisted");
}

/* =========================================================================
 * 7. Repeated Commit & Rollback Cycles (50 Rounds)
 * ========================================================================= */
static void test_repeated_commit_rollback_cycles(void)
{
    static const char app[] = "org.kiraos.cycles";
    kira_hive_t h;
    CHECK(kira_hive_init(&h, app) == KIRA_HIVE_OK, "init cycles hive");

    uint32_t expected_seq = 1U;
    int64_t expected_counter = 0;

    for (int round = 1; round <= 50; round++) {
        CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "cycle begin_tx");
        int64_t next_val = (int64_t)round * 10;
        CHECK(kira_hive_put_kv(&h, app, "counter", KIRA_HIVE_VAL_INT64,
                               &next_val, sizeof(next_val)) == KIRA_HIVE_OK,
              "cycle put counter");

        if ((round % 2) == 0) {
            /* Even rounds commit */
            CHECK(kira_hive_commit_tx(&h) == KIRA_HIVE_OK, "cycle commit_tx");
            expected_seq++;
            expected_counter = next_val;
        } else {
            /* Odd rounds also add a transient key and then roll back */
            CHECK(kira_hive_put_kv(&h, app, "ephemeral", KIRA_HIVE_VAL_STRING,
                                   "discard_me", 10U) == KIRA_HIVE_OK,
                  "cycle put ephemeral");
            CHECK(kira_hive_rollback_tx(&h) == KIRA_HIVE_OK, "cycle rollback_tx");
        }

        CHECK(h.hdr.seq1 == expected_seq && h.hdr.seq2 == expected_seq,
              "cycle seq invariants hold");
        CHECK(!h.in_tx && h.tx_dirty_bitmap == 0ULL, "cycle clean post-tx state");
    }

    int64_t got_counter = -1;
    size_t len = 0U;
    CHECK(kira_hive_get_kv(&h, app, "counter", NULL, &got_counter, sizeof(got_counter), &len) == KIRA_HIVE_OK &&
          got_counter == expected_counter && expected_counter == 500,
          "final committed counter == 500");
    CHECK(kira_hive_get_kv(&h, app, "ephemeral", NULL, NULL, 0U, NULL) == KIRA_HIVE_ERR_NOT_FOUND,
          "rolled-back ephemeral key never leaked");
    CHECK(h.hdr.seq1 == 26U && h.hdr.seq2 == 26U, "25 commits advanced seq 1 -> 26");
}

/* =========================================================================
 * 8. O_NOFOLLOW File Persistence, Disk Recovery & Symlink Rejection
 * ========================================================================= */
static void test_file_persistence_and_nofollow(void)
{
    static const char app[] = "org.kiraos.filesync";
    char dir[256];
    char hive_path[320];
    char wal_path[340];
    char link_path[320];

    snprintf(dir, sizeof(dir), "/tmp/kira_hive_wal_test_%ld", (long)getpid());
    (void)mkdir(dir, (mode_t)0700);
    snprintf(hive_path, sizeof(hive_path), "%s/app.hive", dir);
    snprintf(wal_path, sizeof(wal_path), "%s/app.hive.wal", dir);
    snprintf(link_path, sizeof(link_path), "%s/symlink.hive", dir);

    /* Reject path traversal & trailing slash */
    kira_hive_t h;
    CHECK(kira_hive_init(&h, app) == KIRA_HIVE_OK, "init filesync hive");
    CHECK(kira_hive_save_file(&h, "/tmp/../etc/evil.hive") == KIRA_HIVE_ERR_INVALID,
          "save_file rejects .. traversal");
    CHECK(kira_hive_save_file(&h, "/tmp/dir/") == KIRA_HIVE_ERR_INVALID,
          "save_file rejects trailing slash");

    /* Save active tx directly to disk (writes WAL -> commits -> atomic rename -> unlinks WAL) */
    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin file tx");
    CHECK(kira_hive_put_kv(&h, app, "lang", KIRA_HIVE_VAL_STRING, "en_US", 5U) == KIRA_HIVE_OK,
          "put lang");
    CHECK(kira_hive_save_file(&h, hive_path) == KIRA_HIVE_OK, "save_file with active tx succeeds");
    CHECK(!h.in_tx && h.hdr.seq1 == 2U && h.hdr.seq2 == 2U, "save_file committed tx");

    struct stat st;
    CHECK(lstat(wal_path, &st) < 0 && errno == ENOENT, "WAL file unlinked after clean save");

    /* Load back cleanly */
    kira_hive_t loaded;
    CHECK(kira_hive_load_file(&loaded, app, hive_path) == KIRA_HIVE_OK, "load_file clean succeeds");
    char out[32];
    size_t len = 0U;
    CHECK(kira_hive_get_kv(&loaded, app, "lang", NULL, out, sizeof(out), &len) == KIRA_HIVE_OK &&
          strcmp(out, "en_US") == 0, "loaded lang == en_US");
    CHECK(kira_hive_load_file(&loaded, "org.kiraos.wrong", hive_path) == KIRA_HIVE_ERR_DOMAIN_DENY,
          "load_file rejects wrong app_id");

    /* Simulate on-disk power loss: torn primary + valid .wal sidecar */
    uint8_t base_img[KIRA_HIVE_IMAGE_SIZE];
    size_t base_len = 0U;
    CHECK(kira_hive_serialize(&h, base_img, sizeof(base_img), &base_len) == KIRA_HIVE_OK,
          "serialize base");

    CHECK(kira_hive_begin_tx(&h) == KIRA_HIVE_OK, "begin crash tx");
    CHECK(kira_hive_put_kv(&h, app, "lang", KIRA_HIVE_VAL_STRING, "hi_IN", 5U) == KIRA_HIVE_OK,
          "update lang -> hi_IN");
    uint8_t wal_buf[KIRA_HIVE_MAX_LOG_SIZE];
    size_t wal_len = 0U;
    CHECK(kira_hive_serialize_log(&h, wal_buf, sizeof(wal_buf), &wal_len) == KIRA_HIVE_OK,
          "serialize crash WAL");

    kira_hive_header_t phdr;
    memcpy(&phdr, base_img, sizeof(phdr));
    phdr.seq1 = 3U;
    phdr.seq2 = 2U;
    phdr.header_crc32c = recompute_hdr_crc_test(&phdr);
    memcpy(base_img, &phdr, sizeof(phdr));
    memset(base_img + sizeof(kira_hive_header_t), 0xCC, 32U); /* tear slot 0 */

    CHECK(write_raw_file(hive_path, base_img, base_len) == 0, "write torn primary to disk");
    CHECK(write_raw_file(wal_path, wal_buf, wal_len) == 0, "write WAL sidecar to disk");

    CHECK(kira_hive_load_file(&loaded, app, hive_path) == KIRA_HIVE_RECOVERED,
          "load_file auto-recovers torn primary from .wal sidecar");
    CHECK(kira_hive_get_kv(&loaded, app, "lang", NULL, out, sizeof(out), &len) == KIRA_HIVE_OK &&
          strcmp(out, "hi_IN") == 0, "on-disk WAL recovery restored lang == hi_IN");

    /* Symlink attack tests (O_NOFOLLOW) */
    (void)unlink(link_path);
    CHECK(symlink(hive_path, link_path) == 0, "create symlink target");
    CHECK(kira_hive_load_file(&loaded, app, link_path) == KIRA_HIVE_ERR_SYMLINK,
          "load_file rejects symlink with KIRA_HIVE_ERR_SYMLINK");
    CHECK(kira_hive_save_file(&loaded, link_path) == KIRA_HIVE_ERR_SYMLINK,
          "save_file rejects symlink with KIRA_HIVE_ERR_SYMLINK");

    /* Cleanup */
    (void)unlink(link_path);
    (void)unlink(wal_path);
    (void)unlink(hive_path);
    (void)rmdir(dir);
}

int main(void)
{
    test_crc_and_domain_hash();
    test_tx_lifecycle_and_dirty_bitmap();
    test_cross_app_isolation();
    test_torn_write_power_loss_recovery();
    test_bitflip_corruption();
    test_full_table_boundary();
    test_repeated_commit_rollback_cycles();
    test_file_persistence_and_nofollow();

    CHECK(kira_hive_wal_selftest() == 0, "kira_hive_wal_selftest() == 0");

    printf("test_hive_wal: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
