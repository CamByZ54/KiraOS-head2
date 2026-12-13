#include "kira_cpio.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                      \
    if (cond) {                                                    \
        g_pass++;                                                  \
    } else {                                                       \
        g_fail++;                                                  \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
    }                                                              \
} while (0)

/* Helper: craft a raw newc header manually to test parser edge/adversarial cases */
static size_t craft_raw_entry(uint8_t *dst,
                              const char *magic,
                              uint32_t ino,
                              uint32_t mode,
                              uint32_t filesize,
                              uint32_t check,
                              const char *name,
                              uint32_t namesize_override,
                              const uint8_t *data,
                              size_t data_len) {
    uint32_t namesize = namesize_override ? namesize_override : (uint32_t)(strlen(name) + 1U);
    char hdr[111];
    snprintf(hdr, sizeof(hdr),
             "%.6s%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
             magic,
             ino, mode, 0U, 0U, 1U, 0U,
             filesize, 0U, 0U, 0U, 0U,
             namesize, check);
    memcpy(dst, hdr, 110U);
    size_t pos = 110U;

    size_t copy_name = strlen(name) + 1U;
    if (copy_name > namesize) {
        copy_name = namesize;
    }
    memset(dst + pos, 0, namesize);
    memcpy(dst + pos, name, copy_name);
    pos += namesize;

    while ((pos & 3U) != 0U) {
        dst[pos++] = 0U;
    }

    if (data != NULL && data_len > 0U) {
        memcpy(dst + pos, data, data_len);
        pos += data_len;
        while ((pos & 3U) != 0U) {
            dst[pos++] = 0U;
        }
    }

    return pos;
}

static void test_build_and_parse_initramfs(void) {
    uint8_t archive[4096];
    kira_cpio_builder_t b;

    CHECK(kira_cpio_builder_init(&b, archive, sizeof(archive)) == KIRA_CPIO_OK,
          "builder init succeeds");
    b.default_mtime = 1796570000U; /* 2026-12-06 */

    const char *init_script = "#!/bin/sh\necho KiraOS v1.7.0 initramfs\nexec /sbin/switch_root\n";
    const uint8_t empty_data[1] = { 0 };

    CHECK(kira_cpio_builder_add_dir(&b, "bin", 0755U) == KIRA_CPIO_OK,
          "add dir bin");
    CHECK(kira_cpio_builder_add_dir(&b, "sbin", 0755U) == KIRA_CPIO_OK,
          "add dir sbin");
    CHECK(kira_cpio_builder_add_dir(&b, "etc", 0755U) == KIRA_CPIO_OK,
          "add dir etc");
    CHECK(kira_cpio_builder_add_file(&b, "init", 0755U,
                                     (const uint8_t *)init_script,
                                     (uint32_t)strlen(init_script)) == KIRA_CPIO_OK,
          "add regular file init");
    CHECK(kira_cpio_builder_add_file(&b, "etc/empty", 0644U,
                                     empty_data, 0U) == KIRA_CPIO_OK,
          "add 0-byte regular file");
    CHECK(kira_cpio_builder_add_symlink(&b, "bin/sh", "busybox") == KIRA_CPIO_OK,
          "add symlink bin/sh -> busybox");
    CHECK(kira_cpio_builder_add_symlink(&b, "sbin/init", "../init") == KIRA_CPIO_OK,
          "add relative symlink sbin/init -> ../init");
    CHECK(kira_cpio_builder_finalize(&b) == KIRA_CPIO_OK,
          "finalize archive with TRAILER!!!");
    CHECK(kira_cpio_builder_add_dir(&b, "late", 0755U) == KIRA_CPIO_ERR_FINALIZED,
          "reject add after finalize");

    size_t sz = kira_cpio_builder_size(&b);
    CHECK((sz & 3U) == 0U, "archive size is 4-byte aligned");
    CHECK(memcmp(archive, "070701", 6U) == 0, "archive starts with 070701 magic");

    /* Validate full archive */
    size_t count = 0U;
    size_t consumed = 0U;
    CHECK(kira_cpio_validate(archive, sz, &count, &consumed) == KIRA_CPIO_OK,
          "validate built archive");
    CHECK(count == 7U, "validate reports 7 entries");
    CHECK(consumed == sz, "validate consumed exact archive size");

    /* Parse all entries */
    kira_cpio_entry_t entries[16];
    size_t parsed_count = 0U;
    CHECK(kira_cpio_parse_all(archive, sz, entries, 16U, &parsed_count) == KIRA_CPIO_OK,
          "parse_all succeeds");
    CHECK(parsed_count == 7U, "parsed 7 entries");

    /* Verify dir entry */
    CHECK(strcmp(entries[0].path, "bin") == 0, "entry 0 path is bin");
    CHECK(entries[0].type == KIRA_CPIO_TYPE_DIR, "entry 0 is dir");
    CHECK((entries[0].hdr.mode & 0777U) == 0755U, "entry 0 perm is 0755");
    CHECK(entries[0].hdr.nlink == 2U, "dir nlink is 2");
    CHECK(entries[0].data == NULL && entries[0].data_len == 0U, "dir has no data");

    /* Verify regular file */
    CHECK(strcmp(entries[3].path, "init") == 0, "entry 3 path is init");
    CHECK(entries[3].type == KIRA_CPIO_TYPE_REG, "entry 3 is regular file");
    CHECK(entries[3].data_len == strlen(init_script), "init file length matches");
    CHECK(memcmp(entries[3].data, init_script, entries[3].data_len) == 0,
          "init file payload matches verbatim");
    CHECK(entries[3].hdr.mtime == 1796570000U, "mtime preserved");
    CHECK(entries[3].hdr.ino == 4U, "sequential inode numbers");

    /* Verify 0-byte file */
    CHECK(strcmp(entries[4].path, "etc/empty") == 0, "entry 4 is etc/empty");
    CHECK(entries[4].type == KIRA_CPIO_TYPE_REG, "etc/empty is regular file");
    CHECK(entries[4].data == NULL && entries[4].data_len == 0U, "0-byte file has NULL data");

    /* Verify symlinks */
    CHECK(strcmp(entries[5].path, "bin/sh") == 0, "entry 5 is bin/sh");
    CHECK(entries[5].type == KIRA_CPIO_TYPE_SYMLINK, "bin/sh is symlink");
    CHECK(entries[5].data_len == 7U && memcmp(entries[5].data, "busybox", 7U) == 0,
          "bin/sh target is busybox");
    CHECK(!kira_cpio_symlink_escapes_root("bin/sh", "busybox"),
          "bin/sh -> busybox stays inside root");
    CHECK(!kira_cpio_symlink_escapes_root("sbin/init", "../init"),
          "sbin/init -> ../init stays inside root");
    CHECK(kira_cpio_symlink_escapes_root("sbin/init", "../../etc/shadow"),
          "sbin/init -> ../../etc/shadow escapes root");
    CHECK(kira_cpio_symlink_escapes_root("bin/sh", "/bin/busybox"),
          "absolute symlink target escapes root");

    /* Verify lookup by path */
    kira_cpio_entry_t found;
    CHECK(kira_cpio_find(archive, sz, "sbin/init", &found) == KIRA_CPIO_OK,
          "find sbin/init succeeds");
    CHECK(found.type == KIRA_CPIO_TYPE_SYMLINK && found.data_len == 7U &&
          memcmp(found.data, "../init", 7U) == 0,
          "found symlink target matches");
    CHECK(kira_cpio_find(archive, sz, "does/not/exist", &found) == KIRA_CPIO_ERR_NOT_FOUND,
          "find missing entry returns NOT_FOUND");
}

static void test_padding_all_mod4_lengths(void) {
    /* Exercise path lengths and data lengths across all residues mod 4 (0, 1, 2, 3) */
    uint8_t archive[4096];
    kira_cpio_builder_t b;
    CHECK(kira_cpio_builder_init(&b, archive, sizeof(archive)) == KIRA_CPIO_OK,
          "pad test builder init");

    const char *names[4] = { "a", "ab", "abc", "abcd" };
    const uint8_t payloads[4][4] = {
        { 0x11 },
        { 0x22, 0x33 },
        { 0x44, 0x55, 0x66 },
        { 0x77, 0x88, 0x99, 0xAA }
    };

    size_t expected_total = 0U;
    for (int i = 0; i < 4; ++i) {
        uint32_t dlen = (uint32_t)(i + 1);
        CHECK(kira_cpio_builder_add_file(&b, names[i], 0644U, payloads[i], dlen) == KIRA_CPIO_OK,
              "add mod-4 test file");
        expected_total += kira_cpio_calc_entry_size(strlen(names[i]), dlen);
    }
    CHECK(kira_cpio_builder_finalize(&b) == KIRA_CPIO_OK, "finalize mod-4 archive");
    expected_total += kira_cpio_calc_trailer_size();

    CHECK(kira_cpio_calc_trailer_size() == 124U, "trailer size is exactly 124 bytes");
    CHECK(kira_cpio_builder_size(&b) == expected_total, "exact size matches calc helpers");

    kira_cpio_entry_t entries[8];
    size_t n = 0U;
    CHECK(kira_cpio_parse_all(archive, kira_cpio_builder_size(&b), entries, 8U, &n) == KIRA_CPIO_OK,
          "parse mod-4 archive");
    CHECK(n == 4U, "4 mod-4 entries parsed");
    for (int i = 0; i < 4; ++i) {
        CHECK(strcmp(entries[i].path, names[i]) == 0, "mod-4 path matches");
        CHECK(entries[i].data_len == (uint32_t)(i + 1), "mod-4 len matches");
        CHECK(memcmp(entries[i].data, payloads[i], (size_t)(i + 1)) == 0, "mod-4 payload matches");
        CHECK((entries[i].header_offset & 3U) == 0U, "header offset 4-byte aligned");
        CHECK((entries[i].next_offset & 3U) == 0U, "next offset 4-byte aligned");
    }
}

static void test_path_traversal_rejection(void) {
    const char *bad_paths[] = {
        "",
        "/",
        "/etc/passwd",
        "..",
        "../etc/passwd",
        "a/../b",
        "a/b/..",
        "a/b/../..",
        "etc\\passwd",
        "..\\windows\\system32",
        "bin/bad\nname",
        "bin/bad\x01name"
    };
    const size_t num_bad = sizeof(bad_paths) / sizeof(bad_paths[0]);

    uint8_t buf[1024];
    kira_cpio_builder_t b;
    CHECK(kira_cpio_builder_init(&b, buf, sizeof(buf)) == KIRA_CPIO_OK,
          "traversal builder init");

    for (size_t i = 0U; i < num_bad; ++i) {
        CHECK(kira_cpio_validate_path(bad_paths[i]) == KIRA_CPIO_ERR_PATH_TRAVERSAL,
              "validate_path rejects traversal/unsafe path");
        CHECK(kira_cpio_builder_add_file(&b, bad_paths[i], 0644U,
                                         (const uint8_t *)"x", 1U) == KIRA_CPIO_ERR_PATH_TRAVERSAL,
              "builder rejects traversal/unsafe path");
    }

    /* Valid paths with dots in filenames must be allowed */
    const char *good_paths[] = {
        ".",
        "etc/os-release",
        "lib/libc.so.6",
        "usr/share/.hidden",
        "var/file..name",
        "a/.../b"
    };
    for (size_t i = 0U; i < sizeof(good_paths) / sizeof(good_paths[0]); ++i) {
        CHECK(kira_cpio_validate_path(good_paths[i]) == KIRA_CPIO_OK,
              "validate_path accepts safe path with dots");
    }

    /* Parser must also reject crafted archives containing traversal paths */
    uint8_t evil[512];
    size_t pos = craft_raw_entry(evil, "070701", 1U, KIRA_CPIO_S_IFREG | 0644U,
                                 4U, 0U, "../etc/shadow", 0U,
                                 (const uint8_t *)"root", 4U);
    pos += craft_raw_entry(evil + pos, "070701", 0U, 0U, 0U, 0U,
                           "TRAILER!!!", 0U, NULL, 0U);
    CHECK(kira_cpio_validate(evil, pos, NULL, NULL) == KIRA_CPIO_ERR_PATH_TRAVERSAL,
          "parser rejects crafted ../etc/shadow archive");

    pos = craft_raw_entry(evil, "070701", 1U, KIRA_CPIO_S_IFREG | 0644U,
                          4U, 0U, "/etc/shadow", 0U,
                          (const uint8_t *)"root", 4U);
    pos += craft_raw_entry(evil + pos, "070701", 0U, 0U, 0U, 0U,
                           "TRAILER!!!", 0U, NULL, 0U);
    CHECK(kira_cpio_validate(evil, pos, NULL, NULL) == KIRA_CPIO_ERR_PATH_TRAVERSAL,
          "parser rejects crafted absolute /etc/shadow archive");
}

static void test_malformed_and_adversarial_inputs(void) {
    uint8_t raw[512];
    size_t pos;

    /* Bad magic (070702 CRC or garbage) */
    pos = craft_raw_entry(raw, "070702", 1U, KIRA_CPIO_S_IFREG | 0644U,
                          0U, 0U, "foo", 0U, NULL, 0U);
    CHECK(kira_cpio_validate(raw, pos, NULL, NULL) == KIRA_CPIO_ERR_MAGIC,
          "reject non-070701 magic");

    /* Invalid hex character in header */
    pos = craft_raw_entry(raw, "070701", 1U, KIRA_CPIO_S_IFREG | 0644U,
                          0U, 0U, "foo", 0U, NULL, 0U);
    raw[10] = 'G';
    CHECK(kira_cpio_validate(raw, pos, NULL, NULL) == KIRA_CPIO_ERR_HEX,
          "reject invalid hex digit");

    /* Non-zero checksum in 070701 */
    pos = craft_raw_entry(raw, "070701", 1U, KIRA_CPIO_S_IFREG | 0644U,
                          0U, 1U, "foo", 0U, NULL, 0U);
    CHECK(kira_cpio_validate(raw, pos, NULL, NULL) == KIRA_CPIO_ERR_BAD_DATA,
          "reject non-zero check field");

    /* Missing TRAILER!!! */
    pos = craft_raw_entry(raw, "070701", 1U, KIRA_CPIO_S_IFREG | 0644U,
                          2U, 0U, "ok", 0U, (const uint8_t *)"hi", 2U);
    CHECK(kira_cpio_validate(raw, pos, NULL, NULL) == KIRA_CPIO_ERR_NO_TRAILER,
          "reject archive missing TRAILER!!!");

    /* Truncated header */
    CHECK(kira_cpio_validate(raw, 50U, NULL, NULL) == KIRA_CPIO_ERR_TRUNCATED,
          "reject truncated header");

    /* Truncated data payload */
    CHECK(kira_cpio_validate(raw, pos - 2U, NULL, NULL) == KIRA_CPIO_ERR_TRUNCATED,
          "reject truncated payload");

    /* Non-NUL padding byte */
    pos = craft_raw_entry(raw, "070701", 1U, KIRA_CPIO_S_IFREG | 0644U,
                          1U, 0U, "a", 0U, (const uint8_t *)"X", 1U);
    pos += craft_raw_entry(raw + pos, "070701", 0U, 0U, 0U, 0U,
                           "TRAILER!!!", 0U, NULL, 0U);
    raw[113] = 0xFFU; /* corrupt data/name padding byte (110 + 2 = 112 -> pad at 112..113? Wait: 112 is 4-byte aligned, data is at 112, pad at 113..115) */
    CHECK(kira_cpio_validate(raw, pos, NULL, NULL) == KIRA_CPIO_ERR_PADDING,
          "reject non-NUL padding byte");

    /* Directory with non-zero filesize */
    pos = craft_raw_entry(raw, "070701", 1U, KIRA_CPIO_S_IFDIR | 0755U,
                          4U, 0U, "dir", 0U, (const uint8_t *)"ABCD", 4U);
    pos += craft_raw_entry(raw + pos, "070701", 0U, 0U, 0U, 0U,
                           "TRAILER!!!", 0U, NULL, 0U);
    CHECK(kira_cpio_validate(raw, pos, NULL, NULL) == KIRA_CPIO_ERR_BAD_DATA,
          "reject directory with non-zero filesize");

    /* Lowercase hex in header (valid per SVR4 newc spec) */
    pos = craft_raw_entry(raw, "070701", 0xABU, KIRA_CPIO_S_IFREG | 0644U,
                          0x0AU, 0U, "lower", 0U,
                          (const uint8_t *)"0123456789", 10U);
    pos += craft_raw_entry(raw + pos, "070701", 0U, 0U, 0U, 0U,
                           "TRAILER!!!", 0U, NULL, 0U);
    for (size_t i = 6U; i < 110U; ++i) {
        if (raw[i] >= 'A' && raw[i] <= 'F') {
            raw[i] = (uint8_t)(raw[i] - 'A' + 'a');
        }
    }
    kira_cpio_entry_t lower_entry;
    CHECK(kira_cpio_find(raw, pos, "lower", &lower_entry) == KIRA_CPIO_OK,
          "accept lowercase ASCII hex header fields");
    CHECK(lower_entry.hdr.ino == 0xABU && lower_entry.data_len == 10U,
          "lowercase hex values decoded accurately");

    /* Builder buffer too small */
    uint8_t tiny[124];
    kira_cpio_builder_t tb;
    CHECK(kira_cpio_builder_init(&tb, tiny, sizeof(tiny)) == KIRA_CPIO_OK,
          "builder init with exact trailer size succeeds");
    CHECK(kira_cpio_builder_add_dir(&tb, "x", 0755U) == KIRA_CPIO_ERR_BUFFER_SMALL,
          "builder rejects entry when buffer too small");
    CHECK(kira_cpio_builder_finalize(&tb) == KIRA_CPIO_OK,
          "empty archive (only TRAILER!!!) fits in 124 bytes");
    size_t empty_count = 99U;
    CHECK(kira_cpio_validate(tiny, kira_cpio_builder_size(&tb), &empty_count, NULL) == KIRA_CPIO_OK,
          "empty archive validates");
    CHECK(empty_count == 0U, "empty archive has 0 entries");

    /* Helpers */
    CHECK(strcmp(kira_cpio_type_name(KIRA_CPIO_TYPE_REG), "file") == 0, "type_name reg");
    CHECK(strcmp(kira_cpio_type_name(KIRA_CPIO_TYPE_DIR), "dir") == 0, "type_name dir");
    CHECK(strcmp(kira_cpio_type_name(KIRA_CPIO_TYPE_SYMLINK), "symlink") == 0, "type_name symlink");
    CHECK(kira_cpio_strerror(KIRA_CPIO_ERR_PATH_TRAVERSAL) != NULL, "strerror non-NULL");
}

int main(void) {
    test_build_and_parse_initramfs();
    test_padding_all_mod4_lengths();
    test_path_traversal_rejection();
    test_malformed_and_adversarial_inputs();

    printf("kira_cpio tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
