#define _POSIX_C_SOURCE 200809L

#include "kira_kv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static uint64_t get_file_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) {
        return 0U;
    }
    return (uint64_t)st.st_size;
}

static bool append_raw_bytes(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0) {
        return false;
    }
    ssize_t n = write(fd, data, len);
    int c = close(fd);
    return (n == (ssize_t)len) && (c == 0);
}

static bool corrupt_byte_at(const char *path, off_t offset, uint8_t xor_mask) {
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        return false;
    }
    uint8_t b = 0U;
    if (lseek(fd, offset, SEEK_SET) != offset || read(fd, &b, 1U) != 1) {
        close(fd);
        return false;
    }
    b ^= xor_mask;
    if (lseek(fd, offset, SEEK_SET) != offset || write(fd, &b, 1U) != 1) {
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

static int count_iter_cb(const void *key, size_t key_len,
                         const void *val, size_t val_len,
                         void *user_ctx) {
    (void)key;
    (void)val;
    (void)val_len;
    if (key_len > 0U) {
        size_t *cnt = (size_t *)user_ctx;
        (*cnt)++;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_crc32_known_vector(void) {
    /* Standard IEEE 802.3 CRC32 check value for "123456789" is 0xCBF43926 */
    uint32_t crc = kira_kv_crc32("123456789", 9U);
    CHECK(crc == 0xCBF43926U, "CRC32 matches IEEE 802.3 vector 0xCBF43926");
    CHECK(kira_kv_crc32("", 0U) == 0x00000000U, "CRC32 of empty buffer is 0");
}

static void test_basic_crud_and_reopen(const char *dir) {
    char db_path[512];
    snprintf(db_path, sizeof(db_path), "%s/basic.wal", dir);

    kira_kv_t *kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "open new WAL succeeds");
    CHECK(kv != NULL, "kv handle non-null");
    CHECK(kira_kv_count(kv) == 0U, "empty store has 0 keys");

    /* Put & get strings */
    CHECK(kira_kv_put_str(kv, "os.name", "KiraOS") == KIRA_KV_OK, "put os.name");
    CHECK(kira_kv_put_str(kv, "os.version", "0.9.0") == KIRA_KV_OK, "put os.version");
    CHECK(kira_kv_put_str(kv, "empty.val", "") == KIRA_KV_OK, "put empty value");

    char buf[128];
    CHECK(kira_kv_get_str(kv, "os.name", buf, sizeof(buf)) == KIRA_KV_OK, "get os.name");
    CHECK(strcmp(buf, "KiraOS") == 0, "os.name value matches");
    CHECK(kira_kv_get_str(kv, "empty.val", buf, sizeof(buf)) == KIRA_KV_OK, "get empty.val");
    CHECK(strcmp(buf, "") == 0, "empty.val is empty string");
    CHECK(kira_kv_exists(kv, "os.version", strlen("os.version")), "exists os.version");
    CHECK(!kira_kv_exists(kv, "missing", 7U), "missing key does not exist");

    /* Non-ASCII binary key (no control bytes) & binary value with embedded NULs */
    const uint8_t bin_key[5] = {0x80, 0xAB, 0x90, 0xCD, 0xFF};
    const uint8_t bin_val[6] = {0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x00};
    CHECK(kira_kv_put(kv, bin_key, sizeof(bin_key), bin_val, sizeof(bin_val)) == KIRA_KV_OK,
          "put binary key/val");

    uint8_t *alloc_val = NULL;
    size_t alloc_len = 0U;
    CHECK(kira_kv_get_alloc(kv, bin_key, sizeof(bin_key), &alloc_val, &alloc_len) == KIRA_KV_OK,
          "get_alloc binary key");
    CHECK(alloc_len == sizeof(bin_val) && memcmp(alloc_val, bin_val, sizeof(bin_val)) == 0,
          "binary value bytes match");
    free(alloc_val);

    /* Buffer-too-small handling */
    size_t req_len = 0U;
    CHECK(kira_kv_get(kv, "os.name", 7U, buf, 2U, &req_len) == KIRA_KV_ERR_BUF_SMALL,
          "small buffer returns KIRA_KV_ERR_BUF_SMALL");
    CHECK(req_len == 6U, "required length reported on small buffer");

    /* Overwrite */
    CHECK(kira_kv_put_str(kv, "os.version", "0.9.0-rc1") == KIRA_KV_OK, "overwrite os.version");
    CHECK(kira_kv_get_str(kv, "os.version", buf, sizeof(buf)) == KIRA_KV_OK, "get overwritten");
    CHECK(strcmp(buf, "0.9.0-rc1") == 0, "overwritten value matches");

    /* Delete */
    CHECK(kira_kv_del_str(kv, "empty.val") == KIRA_KV_OK, "delete empty.val");
    CHECK(kira_kv_del_str(kv, "empty.val") == KIRA_KV_ERR_NOT_FOUND,
          "deleting already deleted key returns NOT_FOUND");
    CHECK(kira_kv_count(kv) == 3U, "3 live keys remain");

    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close succeeds");

    /* Reopen and verify full WAL replay */
    kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "reopen succeeds");
    CHECK(kira_kv_count(kv) == 3U, "reopened store has 3 live keys");

    CHECK(kira_kv_get_str(kv, "os.name", buf, sizeof(buf)) == KIRA_KV_OK &&
              strcmp(buf, "KiraOS") == 0,
          "replayed os.name matches");
    CHECK(kira_kv_get_str(kv, "os.version", buf, sizeof(buf)) == KIRA_KV_OK &&
              strcmp(buf, "0.9.0-rc1") == 0,
          "replayed overwritten os.version matches");
    CHECK(kira_kv_get_str(kv, "empty.val", buf, sizeof(buf)) == KIRA_KV_ERR_NOT_FOUND,
          "replayed deleted key stays deleted");

    uint8_t bin_out[16];
    size_t bin_out_len = 0U;
    CHECK(kira_kv_get(kv, bin_key, sizeof(bin_key), bin_out, sizeof(bin_out), &bin_out_len) ==
              KIRA_KV_OK,
          "replayed binary key found");
    CHECK(bin_out_len == sizeof(bin_val) && memcmp(bin_out, bin_val, sizeof(bin_val)) == 0,
          "replayed binary value matches");

    size_t iter_count = 0U;
    CHECK(kira_kv_foreach(kv, count_iter_cb, &iter_count) == 0 && iter_count == 3U,
          "foreach visits all 3 live keys");

    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close after reopen succeeds");
}

static void test_corrupt_and_truncated_tail_recovery(const char *dir) {
    char db_path[512];
    snprintf(db_path, sizeof(db_path), "%s/crash_tail.wal", dir);

    kira_kv_t *kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "open crash_tail.wal");
    CHECK(kira_kv_put_str(kv, "k1", "alpha") == KIRA_KV_OK, "put k1");
    CHECK(kira_kv_put_str(kv, "k2", "beta") == KIRA_KV_OK, "put k2");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close before injecting tail corruption");

    uint64_t clean_size = get_file_size(db_path);
    CHECK(clean_size > KIRA_KV_HEADER_SIZE, "clean WAL has positive record bytes");

    /* Case 1: Append partial / garbage bytes simulating torn write at tail */
    const uint8_t garbage[19] = {0x31, 0x52, 0x56, 0x4B, 0xDE, 0xAD, 0xBE, 0xEF,
                                 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
                                 0xFF, 0xAA, 0x55};
    CHECK(append_raw_bytes(db_path, garbage, sizeof(garbage)), "append torn tail bytes");
    CHECK(get_file_size(db_path) == clean_size + sizeof(garbage), "file grew by garbage size");

    kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "open recovers torn tail");
    kira_kv_stats_t st;
    CHECK(kira_kv_stats(kv, &st) == KIRA_KV_OK, "get stats after torn tail recovery");
    CHECK(st.tail_recovered == true, "tail_recovered flag is true");
    CHECK(st.recovered_truncated_bytes == sizeof(garbage),
          "recovered_truncated_bytes matches garbage length");
    CHECK(st.wal_bytes == clean_size, "WAL truncated back to clean boundary");
    CHECK(get_file_size(db_path) == clean_size, "on-disk file size truncated to clean boundary");

    char buf[64];
    CHECK(kira_kv_get_str(kv, "k1", buf, sizeof(buf)) == KIRA_KV_OK && strcmp(buf, "alpha") == 0,
          "k1 intact after torn tail recovery");
    CHECK(kira_kv_get_str(kv, "k2", buf, sizeof(buf)) == KIRA_KV_OK && strcmp(buf, "beta") == 0,
          "k2 intact after torn tail recovery");

    /* Write a new valid record after recovery to prove WAL is writable again */
    CHECK(kira_kv_put_str(kv, "k3", "gamma") == KIRA_KV_OK, "put k3 after recovery");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close after k3");

    /* Case 2: Flip a single bit in the last record's payload (CRC32 mismatch) */
    uint64_t size_with_k3 = get_file_size(db_path);
    CHECK(corrupt_byte_at(db_path, (off_t)(size_with_k3 - 1U), 0x01U),
          "flip 1 bit in k3 payload");

    kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "open recovers CRC-corrupted tail");
    CHECK(kira_kv_stats(kv, &st) == KIRA_KV_OK, "get stats after CRC recovery");
    CHECK(st.tail_recovered == true, "tail_recovered true on CRC mismatch");
    CHECK(st.wal_bytes == clean_size, "WAL rolled back past corrupted k3 record");
    CHECK(kira_kv_get_str(kv, "k3", buf, sizeof(buf)) == KIRA_KV_ERR_NOT_FOUND,
          "corrupted k3 discarded");
    CHECK(kira_kv_get_str(kv, "k2", buf, sizeof(buf)) == KIRA_KV_OK && strcmp(buf, "beta") == 0,
          "prior k2 preserved");

    /* Case 3: Truncate mid-payload of a newly appended record */
    CHECK(kira_kv_put_str(kv, "k4", "delta_long_value_1234567890") == KIRA_KV_OK, "put k4");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close before mid-payload truncate");

    uint64_t size_with_k4 = get_file_size(db_path);
    CHECK(truncate(db_path, (off_t)(size_with_k4 - 7U)) == 0, "truncate last 7 bytes of k4");

    kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "open recovers mid-payload truncation");
    CHECK(kira_kv_stats(kv, &st) == KIRA_KV_OK, "get stats after mid-payload truncation");
    CHECK(st.tail_recovered == true, "tail_recovered true on mid-payload truncation");
    CHECK(st.wal_bytes == clean_size, "WAL truncated back to k2 boundary");
    CHECK(kira_kv_get_str(kv, "k4", buf, sizeof(buf)) == KIRA_KV_ERR_NOT_FOUND,
          "truncated k4 discarded");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close after mid-payload recovery");
}

static void test_atomic_compaction_and_scale(const char *dir) {
    char db_path[512];
    snprintf(db_path, sizeof(db_path), "%s/compact.wal", dir);

    kira_kv_opts_t opts = kira_kv_default_opts();
    opts.sync_on_write = false; /* Fast bulk writes; we sync/compact explicitly */
    opts.initial_buckets = 16U; /* Force multiple dynamic hash table resizes */

    kira_kv_t *kv = NULL;
    CHECK(kira_kv_open(db_path, &opts, &kv) == KIRA_KV_OK, "open compact.wal");

    /* Insert 200 keys, overwrite each 5 times, delete 100 of them */
    char kbuf[32];
    char vbuf[64];
    for (int round = 0; round < 5; round++) {
        for (int i = 0; i < 200; i++) {
            snprintf(kbuf, sizeof(kbuf), "key_%04d", i);
            snprintf(vbuf, sizeof(vbuf), "val_%04d_round_%d", i, round);
            if (kira_kv_put_str(kv, kbuf, vbuf) != KIRA_KV_OK) {
                CHECK(false, "bulk put failed");
                break;
            }
        }
    }
    for (int i = 0; i < 100; i++) {
        snprintf(kbuf, sizeof(kbuf), "key_%04d", i);
        if (kira_kv_del_str(kv, kbuf) != KIRA_KV_OK) {
            CHECK(false, "bulk del failed");
            break;
        }
    }
    CHECK(kira_kv_sync(kv) == KIRA_KV_OK, "explicit sync succeeds");

    kira_kv_stats_t before;
    CHECK(kira_kv_stats(kv, &before) == KIRA_KV_OK, "stats before compact");
    CHECK(before.key_count == 100U, "100 live keys before compact");
    CHECK(before.dead_records > 800U, "substantial dead records before compact");

    /* Run atomic compaction */
    CHECK(kira_kv_compact(kv) == KIRA_KV_OK, "atomic compaction succeeds");

    kira_kv_stats_t after;
    CHECK(kira_kv_stats(kv, &after) == KIRA_KV_OK, "stats after compact");
    CHECK(after.key_count == 100U, "100 live keys after compact");
    CHECK(after.dead_records == 0U, "0 dead records after compact");
    CHECK(after.total_records == 100U, "100 total records after compact");
    CHECK(after.compactions == 1U, "compactions counter incremented");
    CHECK(after.wal_bytes < before.wal_bytes / 4U, "WAL shrank significantly after compact");
    CHECK(get_file_size(db_path) == after.wal_bytes, "on-disk size matches compacted wal_bytes");

    /* Verify writes after compaction continue cleanly */
    CHECK(kira_kv_put_str(kv, "post_compact", "ok") == KIRA_KV_OK, "put after compact");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close after compact");

    /* Reopen compacted WAL and verify all 101 live keys and 100 deleted keys */
    kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "reopen compacted WAL");
    CHECK(kira_kv_count(kv) == 101U, "101 live keys after reopen");

    bool all_ok = true;
    for (int i = 0; i < 100; i++) {
        snprintf(kbuf, sizeof(kbuf), "key_%04d", i);
        if (kira_kv_exists(kv, kbuf, strlen(kbuf))) {
            all_ok = false;
            break;
        }
    }
    CHECK(all_ok, "all 100 deleted keys remain absent after compact+reopen");

    all_ok = true;
    for (int i = 100; i < 200; i++) {
        snprintf(kbuf, sizeof(kbuf), "key_%04d", i);
        char expected[64];
        snprintf(expected, sizeof(expected), "val_%04d_round_4", i);
        if (kira_kv_get_str(kv, kbuf, vbuf, sizeof(vbuf)) != KIRA_KV_OK ||
            strcmp(vbuf, expected) != 0) {
            all_ok = false;
            break;
        }
    }
    CHECK(all_ok, "all 100 surviving keys match round 4 values after compact+reopen");

    CHECK(kira_kv_get_str(kv, "post_compact", vbuf, sizeof(vbuf)) == KIRA_KV_OK &&
              strcmp(vbuf, "ok") == 0,
          "post_compact key persisted after compact+reopen");

    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "final close succeeds");
}

static void test_corrupt_header_rejection(const char *dir) {
    char db_path[512];
    snprintf(db_path, sizeof(db_path), "%s/bad_header.wal", dir);

    int fd = open(db_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0, "create bad_header.wal");
    const char *bad = "NOT_A_KIRA_WAL_HEADER_AT_ALL";
    CHECK(write(fd, bad, strlen(bad)) == (ssize_t)strlen(bad), "write bad magic");
    close(fd);

    kira_kv_t *kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_ERR_CORRUPT,
          "corrupt WAL header rejected with KIRA_KV_ERR_CORRUPT");
    CHECK(kv == NULL, "out_kv remains NULL on error");
    CHECK(strcmp(kira_kv_strerror(KIRA_KV_ERR_CORRUPT), "Unknown error") != 0,
          "strerror returns descriptive string");
}

static void test_key_sanitization_and_roundtrip(const char *dir) {
    char db_path[512];
    snprintf(db_path, sizeof(db_path), "%s/sanitize.wal", dir);

    kira_kv_t *kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "open sanitize.wal");

    /* Reject LF, CR, CRLF, TAB, other C0 control bytes (< 0x20), and DEL (0x7F) */
    const char *bad_str_keys[] = {
        "bad\nkey",
        "\nleading",
        "trailing\n",
        "bad\rkey",
        "bad\r\nkey",
        "bad\tkey",
        "bad\x01key",
        "bad\x1fkey",
        "bad\x7fkey"
    };
    char buf[64];
    for (size_t i = 0; i < sizeof(bad_str_keys) / sizeof(bad_str_keys[0]); i++) {
        const char *k = bad_str_keys[i];
        CHECK(kira_kv_put_str(kv, k, "injected=1") == KIRA_KV_ERR_ARGS,
              "put_str rejects control-character key");
        CHECK(kira_kv_get_str(kv, k, buf, sizeof(buf)) == KIRA_KV_ERR_ARGS,
              "get_str rejects control-character key");
        CHECK(kira_kv_del_str(kv, k) == KIRA_KV_ERR_ARGS,
              "del_str rejects control-character key");
        CHECK(!kira_kv_exists(kv, k, strlen(k)),
              "exists returns false for control-character key");
    }

    /* Reject embedded NUL byte in binary key */
    const uint8_t nul_key[5] = {0x00, 0xAB, 0x00, 0xCD, 0xFF};
    const uint8_t mid_nul_key[3] = {'a', 0x00, 'b'};
    uint8_t *alloc_val = NULL;
    size_t out_len = 0U;
    CHECK(kira_kv_put(kv, nul_key, sizeof(nul_key), "v", 1U) == KIRA_KV_ERR_ARGS,
          "put rejects NUL bytes in key");
    CHECK(kira_kv_put(kv, mid_nul_key, sizeof(mid_nul_key), "v", 1U) == KIRA_KV_ERR_ARGS,
          "put rejects embedded NUL byte in key");
    CHECK(kira_kv_get(kv, nul_key, sizeof(nul_key), buf, sizeof(buf), &out_len) == KIRA_KV_ERR_ARGS,
          "get rejects NUL bytes in key");
    CHECK(kira_kv_get_alloc(kv, mid_nul_key, sizeof(mid_nul_key), &alloc_val, &out_len) ==
              KIRA_KV_ERR_ARGS,
          "get_alloc rejects embedded NUL byte in key");
    CHECK(kira_kv_del(kv, nul_key, sizeof(nul_key)) == KIRA_KV_ERR_ARGS,
          "del rejects NUL bytes in key");
    CHECK(!kira_kv_exists(kv, nul_key, sizeof(nul_key)),
          "exists returns false for NUL key");
    CHECK(kira_kv_count(kv) == 0U, "no rejected keys were inserted");

    /* Valid keys (printable ASCII including space 0x20, punctuation, UTF-8)
     * and values containing CR/LF/NUL must round-trip cleanly across compact+reopen */
    const char *k_space = "section key 0x20";
    const char *v_multiline = "line1\r\nline2\nline3";
    const uint8_t v_bin[5] = {'x', 0x00, 0x0AU, 0x0DU, 'y'};
    CHECK(kira_kv_put_str(kv, k_space, v_multiline) == KIRA_KV_OK,
          "put valid key with space and multiline value");
    CHECK(kira_kv_put(kv, "bin.payload", 11U, v_bin, sizeof(v_bin)) == KIRA_KV_OK,
          "put valid key with binary value containing NUL/CR/LF");
    CHECK(kira_kv_compact(kv) == KIRA_KV_OK, "compact after valid puts succeeds");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close sanitize.wal");

    kv = NULL;
    CHECK(kira_kv_open(db_path, NULL, &kv) == KIRA_KV_OK, "reopen sanitize.wal");
    CHECK(kira_kv_count(kv) == 2U, "exactly 2 valid keys survive round-trip");
    CHECK(kira_kv_get_str(kv, k_space, buf, sizeof(buf)) == KIRA_KV_OK &&
              strcmp(buf, v_multiline) == 0,
          "multiline value round-trips intact");
    uint8_t bin_out[16];
    CHECK(kira_kv_get(kv, "bin.payload", 11U, bin_out, sizeof(bin_out), &out_len) == KIRA_KV_OK &&
              out_len == sizeof(v_bin) && memcmp(bin_out, v_bin, sizeof(v_bin)) == 0,
          "binary value with NUL/CR/LF round-trips intact");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close sanitize.wal after reopen");
}

static void test_symlink_nofollow_protection(const char *dir) {
    char target_path[512];
    char link_path[512];
    char sym_db_path[512];
    char sym_tmp_path[512];
    snprintf(target_path, sizeof(target_path), "%s/real_target.wal", dir);
    snprintf(link_path, sizeof(link_path), "%s/link.wal", dir);
    snprintf(sym_db_path, sizeof(sym_db_path), "%s/compact_sym.wal", dir);
    snprintf(sym_tmp_path, sizeof(sym_tmp_path), "%s/compact_sym.wal.compact.tmp", dir);

    /* Create sentinel target file */
    int tfd = open(target_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(tfd >= 0, "create real_target.wal");
    const char *sentinel = "SENTINEL_DO_NOT_OVERWRITE";
    CHECK(write(tfd, sentinel, strlen(sentinel)) == (ssize_t)strlen(sentinel),
          "write sentinel target");
    close(tfd);

    /* Symlink open must be refused via O_NOFOLLOW */
    CHECK(symlink(target_path, link_path) == 0, "create symlink link.wal");
    kira_kv_t *kv = NULL;
    CHECK(kira_kv_open(link_path, NULL, &kv) == KIRA_KV_ERR_IO,
          "kira_kv_open rejects symlink via O_NOFOLLOW");
    CHECK(kv == NULL, "out_kv remains NULL on symlink rejection");

    /* Pre-planted symlink at legacy .compact.tmp must be ignored by unique O_EXCL temp path */
    CHECK(kira_kv_open(sym_db_path, NULL, &kv) == KIRA_KV_OK, "open compact_sym.wal");
    CHECK(kira_kv_put_str(kv, "safe.key", "safe.val") == KIRA_KV_OK, "put safe.key");
    CHECK(symlink(target_path, sym_tmp_path) == 0, "plant symlink at .compact.tmp");
    CHECK(kira_kv_compact(kv) == KIRA_KV_OK,
          "kira_kv_compact uses unique O_EXCL temp path and bypasses .compact.tmp symlink");
    CHECK(get_file_size(target_path) == strlen(sentinel),
          "sentinel target untouched after compaction");
    CHECK(unlink(sym_tmp_path) == 0, "remove planted .compact.tmp symlink");
    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close compact_sym.wal");
}

static void test_compaction_permissions_and_threshold(const char *dir) {
    char db_path[512];
    snprintf(db_path, sizeof(db_path), "%s/compact_perm.wal", dir);

    CHECK(!kira_kv_needs_compaction(NULL, 1024U),
          "needs_compaction returns false on NULL kv");

    kira_kv_opts_t opts = kira_kv_default_opts();
    opts.sync_on_write = false;
    kira_kv_t *kv = NULL;
    CHECK(kira_kv_open(db_path, &opts, &kv) == KIRA_KV_OK, "open compact_perm.wal");
    CHECK(!kira_kv_needs_compaction(kv, 0U),
          "needs_compaction returns false when max_wal_bytes == 0");

    /* Generate overwrites so WAL grows well beyond compacted size */
    for (int i = 0; i < 40; i++) {
        char vbuf[64];
        snprintf(vbuf, sizeof(vbuf), "value_iteration_%04d_padding_data", i);
        CHECK(kira_kv_put_str(kv, "hot.key", vbuf) == KIRA_KV_OK, "overwrite hot.key");
    }

    kira_kv_stats_t before;
    CHECK(kira_kv_stats(kv, &before) == KIRA_KV_OK, "stats before threshold check");
    CHECK(before.wal_bytes > 512U, "WAL grew above 512 bytes");

    CHECK(!kira_kv_needs_compaction(kv, (size_t)before.wal_bytes),
          "needs_compaction false when wal_bytes == max_wal_bytes");
    CHECK(!kira_kv_needs_compaction(kv, (size_t)before.wal_bytes + 1U),
          "needs_compaction false when wal_bytes < max_wal_bytes");
    CHECK(kira_kv_needs_compaction(kv, (size_t)before.wal_bytes - 1U),
          "needs_compaction true when wal_bytes > max_wal_bytes");

    /* Compact and verify 0600 permissions and post-compaction threshold */
    CHECK(kira_kv_compact(kv) == KIRA_KV_OK, "first compact succeeds");

    struct stat st_perm;
    CHECK(stat(db_path, &st_perm) == 0, "stat compacted WAL succeeds");
    CHECK((st_perm.st_mode & 0777) == 0600, "compacted WAL has strict 0600 permissions");

    kira_kv_stats_t after;
    CHECK(kira_kv_stats(kv, &after) == KIRA_KV_OK, "stats after compact");
    CHECK(after.wal_bytes < before.wal_bytes, "WAL shrank after compact");
    CHECK(!kira_kv_needs_compaction(kv, (size_t)before.wal_bytes - 1U),
          "needs_compaction false after WAL shrank below threshold");

    /* Second consecutive compaction exercises monotonic unique temp seq */
    CHECK(kira_kv_compact(kv) == KIRA_KV_OK, "second compact succeeds with unique seq");
    CHECK(stat(db_path, &st_perm) == 0 && (st_perm.st_mode & 0777) == 0600,
          "second compacted WAL preserves 0600 permissions");

    CHECK(kira_kv_close(kv) == KIRA_KV_OK, "close compact_perm.wal");
}

int main(void) {
    char tmpl[] = "/tmp/kira_kv_test_XXXXXX";
    char *tmp_dir = mkdtemp(tmpl);
    if (!tmp_dir) {
        fprintf(stderr, "Failed to create temp directory: %s\n", strerror(errno));
        return 1;
    }

    test_crc32_known_vector();
    test_basic_crud_and_reopen(tmp_dir);
    test_corrupt_and_truncated_tail_recovery(tmp_dir);
    test_atomic_compaction_and_scale(tmp_dir);
    test_corrupt_header_rejection(tmp_dir);
    test_key_sanitization_and_roundtrip(tmp_dir);
    test_symlink_nofollow_protection(tmp_dir);
    test_compaction_permissions_and_threshold(tmp_dir);

    /* Clean up all temporary test files and directory */
    char path[512];
    const char *files[] = {
        "basic.wal", "crash_tail.wal", "compact.wal", "bad_header.wal",
        "sanitize.wal", "real_target.wal", "link.wal",
        "compact_sym.wal", "compact_sym.wal.compact.tmp", "compact_perm.wal"
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", tmp_dir, files[i]);
        (void)unlink(path);
    }
    CHECK(rmdir(tmp_dir) == 0, "cleaned up /tmp test directory");

    printf("kira_kv tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
