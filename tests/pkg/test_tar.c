#define _POSIX_C_SOURCE 200809L

#include "kira_tar.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define EXPECT_TRUE(cond) do {                                                \
    ++g_tests_run;                                                            \
    if (!(cond)) {                                                            \
        ++g_tests_failed;                                                     \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
    }                                                                         \
} while (0)

#define EXPECT_EQ(a, b) do {                                                  \
    ++g_tests_run;                                                            \
    if ((a) != (b)) {                                                         \
        ++g_tests_failed;                                                     \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n",               \
                __FILE__, __LINE__, #a, (long long)(a), #b, (long long)(b));  \
    }                                                                         \
} while (0)

typedef struct {
    char            paths[16][KIRA_TAR_MAX_PATH + 1];
    kira_tar_type_t types[16];
    uint64_t        sizes[16];
    size_t          count;
} list_capture_t;

static int capture_cb(const kira_tar_entry_t *entry, void *userdata) {
    list_capture_t *cap = (list_capture_t *)userdata;
    if (cap->count < 16U) {
        memcpy(cap->paths[cap->count], entry->path, sizeof(entry->path));
        cap->types[cap->count] = entry->type;
        cap->sizes[cap->count] = entry->size;
        ++cap->count;
    }
    return 0;
}

static void test_path_validation(void) {
    /* Valid relative paths */
    EXPECT_EQ(kira_tar_validate_path("hello.txt"), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_validate_path("dir/sub/file.bin"), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_validate_path("dir/sub/"), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_validate_path("foo..bar/baz..txt"), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_validate_path("./relative/ok.txt"), KIRA_TAR_OK);

    /* Path traversal & absolute path rejections */
    EXPECT_EQ(kira_tar_validate_path(NULL), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path(""), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path("/etc/passwd"), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path("/"), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path(".."), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path("../secret.txt"), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path("a/b/../../evil"), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path("a/b/.."), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path("win\\path\\file"), KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_validate_path("bad\nname"), KIRA_TAR_ERR_UNSAFE_PATH);
}

static void test_memory_roundtrip_and_ustar_header(void) {
    kira_tar_writer_t w;
    EXPECT_EQ(kira_tar_writer_open_mem(&w, 0), KIRA_TAR_OK);

    const char *msg1 = "Hello from KiraOS v1.3.0 USTAR!";
    uint8_t bin_data[1029]; /* Spans 3 blocks (512 + 512 + 5 bytes) */
    for (size_t i = 0; i < sizeof(bin_data); ++i) {
        bin_data[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
    }

    EXPECT_EQ(kira_tar_writer_add_dir(&w, "kira", 0755, 1796550000ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "kira/hello.txt",
                                       (const uint8_t *)msg1, strlen(msg1),
                                       0644, 1796550001ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "kira/empty.dat",
                                       NULL, 0, 0600, 1796550002ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "kira/blob.bin",
                                       bin_data, sizeof(bin_data),
                                       0750, 1796550003ULL), KIRA_TAR_OK);

    /* Writer must also reject unsafe paths */
    EXPECT_EQ(kira_tar_writer_add_file(&w, "../escape.txt",
                                       (const uint8_t *)"x", 1, 0644, 0),
              KIRA_TAR_ERR_UNSAFE_PATH);
    EXPECT_EQ(kira_tar_writer_add_dir(&w, "/abs/dir", 0755, 0),
              KIRA_TAR_ERR_UNSAFE_PATH);

    EXPECT_EQ(kira_tar_writer_finish(&w), KIRA_TAR_OK);

    size_t tar_len = 0;
    const uint8_t *tar_buf = kira_tar_writer_data(&w, &tar_len);
    EXPECT_TRUE(tar_buf != NULL);
    /*
     * Block accounting:
     *   dir header (1)
     *   hello.txt header (1) + data (1)
     *   empty.dat header (1) + data (0)
     *   blob.bin header (1) + data (3)
     *   EOF zero blocks (2)
     *   Total = 10 blocks = 5120 bytes
     */
    EXPECT_EQ(tar_len, 10U * KIRA_TAR_BLOCK_SIZE);

    /* Inspect raw USTAR header bytes on first block */
    EXPECT_EQ(memcmp(tar_buf + 257, "ustar\0", 6), 0);
    EXPECT_EQ(memcmp(tar_buf + 263, "00", 2), 0);
    EXPECT_EQ(tar_buf[156], (uint8_t)'5');

    /* List entries */
    list_capture_t cap;
    memset(&cap, 0, sizeof(cap));
    EXPECT_EQ(kira_tar_list_mem(tar_buf, tar_len, capture_cb, &cap), KIRA_TAR_OK);
    EXPECT_EQ(cap.count, 4U);
    EXPECT_EQ(strcmp(cap.paths[0], "kira/"), 0);
    EXPECT_EQ(cap.types[0], KIRA_TAR_TYPE_DIR);
    EXPECT_EQ(cap.sizes[0], 0ULL);
    EXPECT_EQ(strcmp(cap.paths[1], "kira/hello.txt"), 0);
    EXPECT_EQ(cap.types[1], KIRA_TAR_TYPE_FILE);
    EXPECT_EQ(cap.sizes[1], strlen(msg1));
    EXPECT_EQ(strcmp(cap.paths[2], "kira/empty.dat"), 0);
    EXPECT_EQ(cap.sizes[2], 0ULL);
    EXPECT_EQ(strcmp(cap.paths[3], "kira/blob.bin"), 0);
    EXPECT_EQ(cap.sizes[3], sizeof(bin_data));

    /* Read back and verify payloads + metadata */
    kira_tar_reader_t r;
    EXPECT_EQ(kira_tar_reader_open_mem(&r, tar_buf, tar_len), KIRA_TAR_OK);

    kira_tar_entry_t e;
    EXPECT_EQ(kira_tar_reader_next(&r, &e), 1);
    EXPECT_EQ(e.type, KIRA_TAR_TYPE_DIR);
    EXPECT_EQ(e.mode, 0755U);
    EXPECT_EQ(e.mtime, 1796550000ULL);

    EXPECT_EQ(kira_tar_reader_next(&r, &e), 1);
    EXPECT_EQ(e.type, KIRA_TAR_TYPE_FILE);
    EXPECT_EQ(e.mode, 0644U);
    EXPECT_EQ(e.size, strlen(msg1));
    uint8_t small_buf[4];
    EXPECT_EQ(kira_tar_reader_read_data(&r, &e, small_buf, sizeof(small_buf)),
              KIRA_TAR_ERR_BUF_TOO_SMALL);
    uint8_t text_buf[64];
    memset(text_buf, 0, sizeof(text_buf));
    EXPECT_EQ(kira_tar_reader_read_data(&r, &e, text_buf, sizeof(text_buf)),
              KIRA_TAR_OK);
    EXPECT_EQ(memcmp(text_buf, msg1, strlen(msg1)), 0);

    EXPECT_EQ(kira_tar_reader_next(&r, &e), 1);
    EXPECT_EQ(e.size, 0ULL);
    EXPECT_EQ(kira_tar_reader_read_data(&r, &e, NULL, 0), KIRA_TAR_OK);

    EXPECT_EQ(kira_tar_reader_next(&r, &e), 1);
    EXPECT_EQ(e.size, sizeof(bin_data));
    uint8_t out_bin[sizeof(bin_data)];
    EXPECT_EQ(kira_tar_reader_read_data(&r, &e, out_bin, sizeof(out_bin)),
              KIRA_TAR_OK);
    EXPECT_EQ(memcmp(out_bin, bin_data, sizeof(bin_data)), 0);

    /* Clean EOF */
    EXPECT_EQ(kira_tar_reader_next(&r, &e), 0);

    /* Rewind and re-read first entry */
    EXPECT_EQ(kira_tar_reader_rewind(&r), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_reader_next(&r, &e), 1);
    EXPECT_EQ(strcmp(e.path, "kira/"), 0);

    kira_tar_reader_close(&r);
    kira_tar_writer_close(&w);
}

static void test_long_ustar_prefix_path(void) {
    /* Construct a 140-byte path requiring USTAR prefix+name splitting */
    char long_path[200];
    snprintf(long_path, sizeof(long_path),
             "archive_root/level1_directory_name/level2_directory_name/"
             "level3_directory_name/level4_directory_name/deep_payload_file_v130.txt");
    EXPECT_TRUE(strlen(long_path) > 100U);
    EXPECT_TRUE(strlen(long_path) <= KIRA_TAR_MAX_PATH);

    const char *payload = "deep-ustar-prefix-ok";
    kira_tar_writer_t w;
    EXPECT_EQ(kira_tar_writer_open_mem(&w, 0), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, long_path,
                                       (const uint8_t *)payload, strlen(payload),
                                       0644, 1796550100ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w), KIRA_TAR_OK);

    size_t tar_len = 0;
    const uint8_t *tar_buf = kira_tar_writer_data(&w, &tar_len);

    kira_tar_reader_t r;
    EXPECT_EQ(kira_tar_reader_open_mem(&r, tar_buf, tar_len), KIRA_TAR_OK);
    kira_tar_entry_t e;
    EXPECT_EQ(kira_tar_reader_next(&r, &e), 1);
    EXPECT_EQ(strcmp(e.path, long_path), 0);

    uint8_t out[64];
    EXPECT_EQ(kira_tar_reader_read_data(&r, &e, out, sizeof(out)), KIRA_TAR_OK);
    EXPECT_EQ(memcmp(out, payload, strlen(payload)), 0);

    kira_tar_reader_close(&r);
    kira_tar_writer_close(&w);
}

static void test_corrupt_checksum_and_malicious_archive(void) {
    kira_tar_writer_t w;
    EXPECT_EQ(kira_tar_writer_open_mem(&w, 0), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "safe/file.txt",
                                       (const uint8_t *)"abc", 3, 0644, 1000),
              KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w), KIRA_TAR_OK);

    size_t tar_len = 0;
    const uint8_t *orig = kira_tar_writer_data(&w, &tar_len);
    uint8_t *tampered = (uint8_t *)malloc(tar_len);
    EXPECT_TRUE(tampered != NULL);
    memcpy(tampered, orig, tar_len);

    /* 1. Flip one byte in header -> checksum mismatch */
    tampered[0] = 'X';
    EXPECT_EQ(kira_tar_list_mem(tampered, tar_len, NULL, NULL),
              KIRA_TAR_ERR_CHECKSUM);

    /* 2. Forge a valid checksum for a path-traversal header ("../evil.txt") */
    memcpy(tampered, orig, tar_len);
    memset(tampered, 0, 100);
    memcpy(tampered, "../evil.txt", 11);
    uint32_t forged_sum = kira_tar_header_checksum(tampered);
    snprintf((char *)(tampered + 148), 7, "%06o", (unsigned)forged_sum);
    tampered[154] = '\0';
    tampered[155] = ' ';
    EXPECT_EQ(kira_tar_list_mem(tampered, tar_len, NULL, NULL),
              KIRA_TAR_ERR_UNSAFE_PATH);

    /* 3. Forge a valid checksum for an absolute path ("/tmp/pwn") */
    memcpy(tampered, orig, tar_len);
    memset(tampered, 0, 100);
    memcpy(tampered, "/tmp/pwn", 8);
    forged_sum = kira_tar_header_checksum(tampered);
    snprintf((char *)(tampered + 148), 7, "%06o", (unsigned)forged_sum);
    tampered[154] = '\0';
    tampered[155] = ' ';
    EXPECT_EQ(kira_tar_list_mem(tampered, tar_len, NULL, NULL),
              KIRA_TAR_ERR_UNSAFE_PATH);

    /* 4. Truncated archive */
    EXPECT_EQ(kira_tar_list_mem(orig, 200, NULL, NULL), KIRA_TAR_ERR_TRUNCATED);
    EXPECT_EQ(kira_tar_list_mem(orig, 600, NULL, NULL), KIRA_TAR_ERR_TRUNCATED);

    free(tampered);
    kira_tar_writer_close(&w);
}

static void test_tmp_filesystem_roundtrip(void) {
    char base_dir[128];
    snprintf(base_dir, sizeof(base_dir), "/tmp/kira_tar_test_%ld", (long)getpid());
    char tar_path[192];
    snprintf(tar_path, sizeof(tar_path), "%s/archive.tar", base_dir);
    char extract_dir[192];
    snprintf(extract_dir, sizeof(extract_dir), "%s/extracted", base_dir);

    EXPECT_EQ(mkdir(base_dir, 0755), 0);

    /* Create .tar file on disk */
    const char *readme_txt = "KiraOS v1.3.0 POSIX USTAR test archive\n";
    const char *nested_txt = "nested-data-1234567890";

    kira_tar_writer_t w;
    EXPECT_EQ(kira_tar_writer_open_file(&w, tar_path), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_dir(&w, "pkg", 0755, 1796551000ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_dir(&w, "pkg/sub", 0755, 1796551001ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "pkg/README.txt",
                                       (const uint8_t *)readme_txt, strlen(readme_txt),
                                       0644, 1796551002ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "pkg/sub/data.txt",
                                       (const uint8_t *)nested_txt, strlen(nested_txt),
                                       0640, 1796551003ULL), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w), KIRA_TAR_OK);
    kira_tar_writer_close(&w);

    /* List .tar file from disk */
    list_capture_t cap;
    memset(&cap, 0, sizeof(cap));
    EXPECT_EQ(kira_tar_list_file(tar_path, capture_cb, &cap), KIRA_TAR_OK);
    EXPECT_EQ(cap.count, 4U);

    /* Extract .tar file to /tmp/.../extracted */
    EXPECT_EQ(kira_tar_extract_file(tar_path, extract_dir), KIRA_TAR_OK);

    /* Verify extracted files on disk */
    char f1[256], f2[256], d1[256], d2[256];
    snprintf(d1, sizeof(d1), "%s/pkg", extract_dir);
    snprintf(d2, sizeof(d2), "%s/pkg/sub", extract_dir);
    snprintf(f1, sizeof(f1), "%s/pkg/README.txt", extract_dir);
    snprintf(f2, sizeof(f2), "%s/pkg/sub/data.txt", extract_dir);

    struct stat st;
    EXPECT_EQ(stat(d1, &st), 0);
    EXPECT_TRUE(S_ISDIR(st.st_mode));
    EXPECT_EQ(stat(d2, &st), 0);
    EXPECT_TRUE(S_ISDIR(st.st_mode));

    FILE *fp = fopen(f1, "rb");
    EXPECT_TRUE(fp != NULL);
    if (fp) {
        char buf[128];
        size_t n = fread(buf, 1, sizeof(buf), fp);
        fclose(fp);
        EXPECT_EQ(n, strlen(readme_txt));
        EXPECT_EQ(memcmp(buf, readme_txt, n), 0);
    }

    fp = fopen(f2, "rb");
    EXPECT_TRUE(fp != NULL);
    if (fp) {
        char buf[128];
        size_t n = fread(buf, 1, sizeof(buf), fp);
        fclose(fp);
        EXPECT_EQ(n, strlen(nested_txt));
        EXPECT_EQ(memcmp(buf, nested_txt, n), 0);
    }

    /* Clean up everything in /tmp */
    EXPECT_EQ(unlink(f2), 0);
    EXPECT_EQ(unlink(f1), 0);
    EXPECT_EQ(rmdir(d2), 0);
    EXPECT_EQ(rmdir(d1), 0);
    EXPECT_EQ(rmdir(extract_dir), 0);
    EXPECT_EQ(unlink(tar_path), 0);
    EXPECT_EQ(rmdir(base_dir), 0);
}

static void test_symlink_destination_rejection(void) {
    char base_dir[128];
    snprintf(base_dir, sizeof(base_dir), "/tmp/kira_tar_sym_%ld", (long)getpid());
    EXPECT_EQ(mkdir(base_dir, 0755), 0);

    char outside_dir[192];
    char link_dest[192];
    char link_dest_slash[196];
    char real_dest[192];
    char sub_link[224];
    char outside_file[224];
    char leaf_link[224];
    char escaped_file[224];
    char escaped_sub_file[224];

    snprintf(outside_dir, sizeof(outside_dir), "%s/outside", base_dir);
    snprintf(link_dest, sizeof(link_dest), "%s/dest_symlink", base_dir);
    snprintf(link_dest_slash, sizeof(link_dest_slash), "%s/dest_symlink/", base_dir);
    snprintf(real_dest, sizeof(real_dest), "%s/real_dest", base_dir);
    snprintf(sub_link, sizeof(sub_link), "%s/sub", real_dest);
    snprintf(outside_file, sizeof(outside_file), "%s/keep.txt", outside_dir);
    snprintf(leaf_link, sizeof(leaf_link), "%s/victim.txt", real_dest);
    snprintf(escaped_file, sizeof(escaped_file), "%s/pwn.txt", outside_dir);
    snprintf(escaped_sub_file, sizeof(escaped_sub_file), "%s/inside.txt", outside_dir);

    EXPECT_EQ(mkdir(outside_dir, 0755), 0);
    EXPECT_EQ(mkdir(real_dest, 0755), 0);
    EXPECT_EQ(symlink(outside_dir, link_dest), 0);
    EXPECT_EQ(symlink(outside_dir, sub_link), 0);

    /* Create sentinel file outside extraction root */
    const char *sentinel = "ORIGINAL-CONTENT";
    FILE *fp = fopen(outside_file, "wb");
    EXPECT_TRUE(fp != NULL);
    if (fp) {
        EXPECT_EQ(fwrite(sentinel, 1, strlen(sentinel), fp), strlen(sentinel));
        fclose(fp);
    }
    EXPECT_EQ(symlink(outside_file, leaf_link), 0);

    /* Build archive 1: simple file for symlink dest_dir test */
    kira_tar_writer_t w1;
    EXPECT_EQ(kira_tar_writer_open_mem(&w1, 0), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w1, "pwn.txt",
                                       (const uint8_t *)"bad", 3, 0644, 1000),
              KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w1), KIRA_TAR_OK);
    size_t len1 = 0;
    const uint8_t *buf1 = kira_tar_writer_data(&w1, &len1);

    /* Case 1a & 1b: dest_dir itself is a symlink (with and without trailing '/') */
    EXPECT_EQ(kira_tar_extract_mem(buf1, len1, link_dest), KIRA_TAR_ERR_SYMLINK);
    EXPECT_EQ(kira_tar_extract_mem(buf1, len1, link_dest_slash), KIRA_TAR_ERR_SYMLINK);
    struct stat st;
    EXPECT_TRUE(lstat(escaped_file, &st) != 0);

    /* Build archive 2: file under pre-existing symlink subdirectory "sub/inside.txt" */
    kira_tar_writer_t w2;
    EXPECT_EQ(kira_tar_writer_open_mem(&w2, 0), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w2, "sub/inside.txt",
                                       (const uint8_t *)"bad", 3, 0644, 1000),
              KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w2), KIRA_TAR_OK);
    size_t len2 = 0;
    const uint8_t *buf2 = kira_tar_writer_data(&w2, &len2);

    /* Case 2: intermediate component inside dest_dir is a symlink */
    EXPECT_EQ(kira_tar_extract_mem(buf2, len2, real_dest), KIRA_TAR_ERR_SYMLINK);
    EXPECT_TRUE(lstat(escaped_sub_file, &st) != 0);

    /* Build archive 3: file targeting pre-existing leaf symlink "victim.txt" */
    kira_tar_writer_t w3;
    EXPECT_EQ(kira_tar_writer_open_mem(&w3, 0), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w3, "victim.txt",
                                       (const uint8_t *)"OVERWRITTEN", 11, 0644, 1000),
              KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w3), KIRA_TAR_OK);
    size_t len3 = 0;
    const uint8_t *buf3 = kira_tar_writer_data(&w3, &len3);

    /* Case 3: leaf destination is a pre-existing symlink */
    EXPECT_EQ(kira_tar_extract_mem(buf3, len3, real_dest), KIRA_TAR_ERR_SYMLINK);

    /* Verify sentinel file outside root was NOT modified */
    fp = fopen(outside_file, "rb");
    EXPECT_TRUE(fp != NULL);
    if (fp) {
        char check[64];
        size_t n = fread(check, 1, sizeof(check), fp);
        fclose(fp);
        EXPECT_EQ(n, strlen(sentinel));
        EXPECT_EQ(memcmp(check, sentinel, n), 0);
    }

    /* Verify fchmod applies exact requested mode bits (0640) on valid extraction */
    kira_tar_writer_t w4;
    EXPECT_EQ(kira_tar_writer_open_mem(&w4, 0), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w4, "ok_mode.txt",
                                       (const uint8_t *)"hello", 5, 0640, 1000),
              KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w4), KIRA_TAR_OK);
    size_t len4 = 0;
    const uint8_t *buf4 = kira_tar_writer_data(&w4, &len4);
    EXPECT_EQ(kira_tar_extract_mem(buf4, len4, real_dest), KIRA_TAR_OK);

    char ok_file[224];
    snprintf(ok_file, sizeof(ok_file), "%s/ok_mode.txt", real_dest);
    EXPECT_EQ(lstat(ok_file, &st), 0);
    EXPECT_EQ((st.st_mode & 0777), 0640);

    /* Cleanup */
    kira_tar_writer_close(&w1);
    kira_tar_writer_close(&w2);
    kira_tar_writer_close(&w3);
    kira_tar_writer_close(&w4);
    EXPECT_EQ(unlink(ok_file), 0);
    EXPECT_EQ(unlink(leaf_link), 0);
    EXPECT_EQ(unlink(sub_link), 0);
    EXPECT_EQ(unlink(link_dest), 0);
    EXPECT_EQ(unlink(outside_file), 0);
    EXPECT_EQ(rmdir(real_dest), 0);
    EXPECT_EQ(rmdir(outside_dir), 0);
    EXPECT_EQ(rmdir(base_dir), 0);
}

static void test_bounded_extraction_limits(void) {
    uint8_t d1[100], d2[200], d3[300];
    memset(d1, 'A', sizeof(d1));
    memset(d2, 'B', sizeof(d2));
    memset(d3, 'C', sizeof(d3));

    kira_tar_writer_t w;
    EXPECT_EQ(kira_tar_writer_open_mem(&w, 0), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "a.bin", d1, sizeof(d1), 0644, 1000), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "b.bin", d2, sizeof(d2), 0644, 1001), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_add_file(&w, "c.bin", d3, sizeof(d3), 0644, 1002), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_writer_finish(&w), KIRA_TAR_OK);

    size_t tar_len = 0;
    const uint8_t *tar_buf = kira_tar_writer_data(&w, &tar_len);

    char base_dir[128];
    snprintf(base_dir, sizeof(base_dir), "/tmp/kira_tar_lim_%ld", (long)getpid());
    EXPECT_EQ(mkdir(base_dir, 0755), 0);

    char d_total[192], d_single[192], d_entries[192], d_exact[192];
    snprintf(d_total, sizeof(d_total), "%s/total", base_dir);
    snprintf(d_single, sizeof(d_single), "%s/single", base_dir);
    snprintf(d_entries, sizeof(d_entries), "%s/entries", base_dir);
    snprintf(d_exact, sizeof(d_exact), "%s/exact", base_dir);

    /* 1. Bounded total-byte cap enforcement (100 + 200 <= 350, +300 > 350) */
    kira_tar_extract_limits_t lim_total = { 10, 500, 350 };
    kira_tar_reader_t r;
    EXPECT_EQ(kira_tar_reader_open_mem(&r, tar_buf, tar_len), KIRA_TAR_OK);
    EXPECT_EQ(kira_tar_extract_bounded(&r, d_total, &lim_total), KIRA_TAR_ERR_LIMIT);
    kira_tar_reader_close(&r);

    char p_a[224], p_b[224], p_c[224];
    snprintf(p_a, sizeof(p_a), "%s/a.bin", d_total);
    snprintf(p_b, sizeof(p_b), "%s/b.bin", d_total);
    snprintf(p_c, sizeof(p_c), "%s/c.bin", d_total);
    struct stat st;
    EXPECT_EQ(lstat(p_a, &st), 0);
    EXPECT_EQ(lstat(p_b, &st), 0);
    EXPECT_TRUE(lstat(p_c, &st) != 0); /* c.bin must not be created */
    EXPECT_EQ(unlink(p_a), 0);
    EXPECT_EQ(unlink(p_b), 0);
    EXPECT_EQ(rmdir(d_total), 0);

    /* 2. Single-file byte cap enforcement (b.bin = 200 > 150) */
    kira_tar_extract_limits_t lim_single = { 10, 150, 1000 };
    EXPECT_EQ(kira_tar_extract_mem_bounded(tar_buf, tar_len, d_single, &lim_single),
              KIRA_TAR_ERR_LIMIT);
    snprintf(p_a, sizeof(p_a), "%s/a.bin", d_single);
    snprintf(p_b, sizeof(p_b), "%s/b.bin", d_single);
    EXPECT_EQ(lstat(p_a, &st), 0);
    EXPECT_TRUE(lstat(p_b, &st) != 0);
    EXPECT_EQ(unlink(p_a), 0);
    EXPECT_EQ(rmdir(d_single), 0);

    /* 3. Max entry count cap enforcement (max_entries = 2, archive has 3) */
    kira_tar_extract_limits_t lim_entries = { 2, 1000, 1000 };
    EXPECT_EQ(kira_tar_extract_mem_bounded(tar_buf, tar_len, d_entries, &lim_entries),
              KIRA_TAR_ERR_LIMIT);
    snprintf(p_a, sizeof(p_a), "%s/a.bin", d_entries);
    snprintf(p_b, sizeof(p_b), "%s/b.bin", d_entries);
    snprintf(p_c, sizeof(p_c), "%s/c.bin", d_entries);
    EXPECT_EQ(lstat(p_a, &st), 0);
    EXPECT_EQ(lstat(p_b, &st), 0);
    EXPECT_TRUE(lstat(p_c, &st) != 0);
    EXPECT_EQ(unlink(p_a), 0);
    EXPECT_EQ(unlink(p_b), 0);
    EXPECT_EQ(rmdir(d_entries), 0);

    /* 4. Exact boundary limits succeed (3 entries, 300 max file, 600 max total) */
    kira_tar_extract_limits_t lim_exact = { 3, 300, 600 };
    EXPECT_EQ(kira_tar_extract_mem_bounded(tar_buf, tar_len, d_exact, &lim_exact),
              KIRA_TAR_OK);
    snprintf(p_a, sizeof(p_a), "%s/a.bin", d_exact);
    snprintf(p_b, sizeof(p_b), "%s/b.bin", d_exact);
    snprintf(p_c, sizeof(p_c), "%s/c.bin", d_exact);
    EXPECT_EQ(lstat(p_a, &st), 0);
    EXPECT_EQ((size_t)st.st_size, sizeof(d1));
    EXPECT_EQ(lstat(p_b, &st), 0);
    EXPECT_EQ((size_t)st.st_size, sizeof(d2));
    EXPECT_EQ(lstat(p_c, &st), 0);
    EXPECT_EQ((size_t)st.st_size, sizeof(d3));
    EXPECT_EQ(unlink(p_a), 0);
    EXPECT_EQ(unlink(p_b), 0);
    EXPECT_EQ(unlink(p_c), 0);
    EXPECT_EQ(rmdir(d_exact), 0);

    /* Verify strerror messages for new error codes */
    EXPECT_TRUE(kira_tar_strerror(KIRA_TAR_ERR_LIMIT) != NULL);
    EXPECT_TRUE(kira_tar_strerror(KIRA_TAR_ERR_SYMLINK) != NULL);

    EXPECT_EQ(rmdir(base_dir), 0);
    kira_tar_writer_close(&w);
}

int main(void) {
    test_path_validation();
    test_memory_roundtrip_and_ustar_header();
    test_long_ustar_prefix_path();
    test_corrupt_checksum_and_malicious_archive();
    test_tmp_filesystem_roundtrip();
    test_symlink_destination_rejection();
    test_bounded_extraction_limits();

    if (g_tests_failed == 0) {
        printf("test_tar: ALL %d assertions PASSED\n", g_tests_run);
        return 0;
    } else {
        fprintf(stderr, "test_tar: %d/%d assertions FAILED\n",
                g_tests_failed, g_tests_run);
        return 1;
    }
}
