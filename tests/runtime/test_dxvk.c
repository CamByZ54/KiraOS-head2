#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_dxvk.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                          \
        }                                                                      \
        g_checks++;                                                            \
    } while (0)

static bool file_exists(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return false;
    }
    fclose(fp);
    return true;
}

static bool write_file_bytes(const char *path, const uint8_t *buf, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return false;
    }
    size_t written = (len > 0U) ? fwrite(buf, 1U, len, fp) : 0U;
    fclose(fp);
    return written == len;
}

static int test_sha1_vectors(void) {
    uint8_t digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
    char hex[KIRA_DXVK_SHA1_HEX_SIZE];

    /* Empty string */
    CHECK(kira_dxvk_sha1(NULL, 0U, digest) == KIRA_DXVK_OK);
    CHECK(kira_dxvk_sha1_to_hex(digest, hex) == KIRA_DXVK_OK);
    CHECK(strcmp(hex, "da39a3ee5e6b4b0d3255bfef95601890afd80709") == 0);

    /* "abc" */
    const uint8_t abc[] = "abc";
    CHECK(kira_dxvk_sha1(abc, 3U, digest) == KIRA_DXVK_OK);
    CHECK(kira_dxvk_sha1_to_hex(digest, hex) == KIRA_DXVK_OK);
    CHECK(strcmp(hex, "a9993e364706816aba3e25717850c26c9cd0d89d") == 0);

    /* 56-byte (448-bit) message requiring 2 padding blocks */
    const char *msg56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    CHECK(kira_dxvk_sha1((const uint8_t *)msg56, strlen(msg56), digest) == KIRA_DXVK_OK);
    CHECK(kira_dxvk_sha1_to_hex(digest, hex) == KIRA_DXVK_OK);
    CHECK(strcmp(hex, "84983e441c3bd26ebaae4aa1f95129e5e54670f1") == 0);

    return 0;
}

static int test_cache_header_build_and_parse(void) {
    kira_dxvk_cache_header_t in_hdr = {
        .magic = {'D', 'X', 'V', 'K'},
        .version = 12U,
        .entry_size = KIRA_DXVK_ENTRY_HEADER_SIZE
    };
    uint8_t raw[KIRA_DXVK_CACHE_HEADER_SIZE];
    size_t written = 0U;

    CHECK(kira_dxvk_cache_header_build(&in_hdr, raw, sizeof(raw), &written) == KIRA_DXVK_OK);
    CHECK(written == KIRA_DXVK_CACHE_HEADER_SIZE);
    CHECK(memcmp(raw, "DXVK", 4U) == 0);

    kira_dxvk_cache_header_t out_hdr;
    CHECK(kira_dxvk_cache_header_parse(raw, sizeof(raw), &out_hdr) == KIRA_DXVK_OK);
    CHECK(memcmp(out_hdr.magic, "DXVK", 4U) == 0);
    CHECK(out_hdr.version == 12U);
    CHECK(out_hdr.entry_size == KIRA_DXVK_ENTRY_HEADER_SIZE);

    /* Bad magic */
    uint8_t bad_magic[KIRA_DXVK_CACHE_HEADER_SIZE];
    memcpy(bad_magic, raw, sizeof(raw));
    bad_magic[0] = 'V';
    CHECK(kira_dxvk_cache_header_parse(bad_magic, sizeof(bad_magic), &out_hdr) ==
          KIRA_DXVK_ERR_BAD_MAGIC);

    /* Truncated header */
    CHECK(kira_dxvk_cache_header_parse(raw, KIRA_DXVK_CACHE_HEADER_SIZE - 1U, &out_hdr) ==
          KIRA_DXVK_ERR_TRUNCATED);

    /* Invalid version & entry_size */
    kira_dxvk_cache_header_t bad_hdr = in_hdr;
    bad_hdr.version = 0U;
    CHECK(kira_dxvk_cache_header_build(&bad_hdr, raw, sizeof(raw), NULL) ==
          KIRA_DXVK_ERR_INVALID_HEADER);

    bad_hdr = in_hdr;
    bad_hdr.entry_size = 16U;
    CHECK(kira_dxvk_cache_header_build(&bad_hdr, raw, sizeof(raw), NULL) ==
          KIRA_DXVK_ERR_INVALID_HEADER);

    /* Buffer too small */
    CHECK(kira_dxvk_cache_header_build(&in_hdr, raw, 8U, NULL) ==
          KIRA_DXVK_ERR_BUFFER_TOO_SMALL);

    return 0;
}

static int test_cache_stream_verify_and_truncation(void) {
    uint8_t blob[1024];
    kira_dxvk_cache_builder_t builder;

    /* Use extended 32-byte entry header to verify forward-compatible entry_size */
    CHECK(kira_dxvk_cache_builder_init(&builder, blob, sizeof(blob), 11U, 32U) == KIRA_DXVK_OK);

    const uint8_t pso_gfx_1[] = {0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t pso_cs_1[]  = {0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    const uint8_t pso_gfx_2[] = "VKD3D-PROTON-MESH-PIPELINE-STATE";

    uint8_t sha_first[KIRA_DXVK_SHA1_DIGEST_SIZE];
    CHECK(kira_dxvk_cache_builder_add_entry(
              &builder,
              (uint8_t)(KIRA_DXVK_STAGE_VS | KIRA_DXVK_STAGE_FS),
              0x01U,
              pso_gfx_1,
              sizeof(pso_gfx_1),
              sha_first) == KIRA_DXVK_OK);

    CHECK(kira_dxvk_cache_builder_add_entry(
              &builder,
              (uint8_t)KIRA_DXVK_STAGE_CS,
              0x00U,
              pso_cs_1,
              sizeof(pso_cs_1),
              NULL) == KIRA_DXVK_OK);

    CHECK(kira_dxvk_cache_builder_add_entry(
              &builder,
              (uint8_t)(KIRA_DXVK_STAGE_MESH | KIRA_DXVK_STAGE_FS),
              0x02U,
              pso_gfx_2,
              sizeof(pso_gfx_2) - 1U,
              NULL) == KIRA_DXVK_OK);

    CHECK(builder.entry_count == 3U);

    /* Full inspect with SHA-1 verification */
    kira_dxvk_cache_report_t report;
    CHECK(kira_dxvk_cache_inspect(blob, builder.len, true, &report) == KIRA_DXVK_OK);
    CHECK(report.header.version == 11U);
    CHECK(report.header.entry_size == 32U);
    CHECK(report.pipeline_entry_count == 3U);
    CHECK(report.graphics_pipeline_count == 2U);
    CHECK(report.compute_pipeline_count == 1U);
    CHECK(report.verified_entry_count == 3U);
    CHECK(report.hashes_verified == true);
    CHECK(report.total_payload_bytes ==
          sizeof(pso_gfx_1) + sizeof(pso_cs_1) + (sizeof(pso_gfx_2) - 1U));
    CHECK(memcmp(report.first_entry_sha1, sha_first, KIRA_DXVK_SHA1_DIGEST_SIZE) == 0);

    /* Truncation rejection: cut 1 byte off final payload */
    CHECK(kira_dxvk_cache_inspect(blob, builder.len - 1U, true, &report) ==
          KIRA_DXVK_ERR_TRUNCATED);
    CHECK(report.failed_entry_index == 2U);

    /* Truncation rejection: cut mid-entry header of entry 1 */
    size_t mid_entry1 = KIRA_DXVK_CACHE_HEADER_SIZE + 32U + sizeof(pso_gfx_1) + 12U;
    CHECK(kira_dxvk_cache_inspect(blob, mid_entry1, true, &report) ==
          KIRA_DXVK_ERR_TRUNCATED);
    CHECK(report.failed_entry_index == 1U);

    /* SHA-1 tamper detection on entry 1 payload */
    uint8_t tampered[1024];
    memcpy(tampered, blob, builder.len);
    size_t entry1_payload_off =
        KIRA_DXVK_CACHE_HEADER_SIZE + 32U + sizeof(pso_gfx_1) + 32U;
    tampered[entry1_payload_off + 2U] ^= 0x80U;

    CHECK(kira_dxvk_cache_inspect(tampered, builder.len, true, &report) ==
          KIRA_DXVK_ERR_HASH_MISMATCH);
    CHECK(report.failed_entry_index == 1U);
    CHECK(report.hashes_verified == false);

    /* Without hash verification, tampered payload still parses structurally */
    CHECK(kira_dxvk_cache_inspect(tampered, builder.len, false, &report) == KIRA_DXVK_OK);
    CHECK(report.pipeline_entry_count == 3U);

    return 0;
}

static int test_cache_preflight_file_and_quarantine(void) {
    uint8_t blob[1024];
    kira_dxvk_cache_builder_t builder;

    CHECK(kira_dxvk_cache_builder_init(&builder, blob, sizeof(blob), 12U,
                                       KIRA_DXVK_ENTRY_HEADER_SIZE) == KIRA_DXVK_OK);

    const uint8_t pso_a[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    const uint8_t pso_b[] = "KIRAOS-GPL-PRECOMPILED-PIPELINE-BLOB";

    CHECK(kira_dxvk_cache_builder_add_entry(
              &builder,
              (uint8_t)(KIRA_DXVK_STAGE_VS | KIRA_DXVK_STAGE_FS),
              0x01U,
              pso_a,
              sizeof(pso_a),
              NULL) == KIRA_DXVK_OK);
    CHECK(kira_dxvk_cache_builder_add_entry(
              &builder,
              (uint8_t)KIRA_DXVK_STAGE_CS,
              0x00U,
              pso_b,
              sizeof(pso_b) - 1U,
              NULL) == KIRA_DXVK_OK);

    const char *valid_path = "./build/test_valid.dxvk-cache";
    const char *corrupt_path = "./build/test_corrupt.dxvk-cache";
    const char *noq_path = "./build/test_noquarantine.dxvk-cache";

    /* Clean any leftovers */
    (void)remove(valid_path);
    (void)remove(corrupt_path);
    (void)remove(noq_path);

    /* 1. Valid file-backed .dxvk-cache passes preflight */
    CHECK(write_file_bytes(valid_path, blob, builder.len));

    kira_dxvk_preflight_t pf;
    CHECK(kira_dxvk_cache_preflight_file(valid_path, true, true, &pf) == KIRA_DXVK_OK);
    CHECK(pf.valid == true);
    CHECK(pf.quarantined == false);
    CHECK(pf.entries_checked == 2U);
    CHECK(pf.corrupt_offset == 0U);
    CHECK(pf.status == KIRA_DXVK_OK);
    CHECK(pf.quarantine_path[0] == '\0');
    CHECK(file_exists(valid_path));
    CHECK(remove(valid_path) == 0);

    /* 2. 1-byte bit-flipped .dxvk-cache fails validation and is quarantined */
    uint8_t flipped[1024];
    memcpy(flipped, blob, builder.len);
    size_t entry1_payload_off =
        KIRA_DXVK_CACHE_HEADER_SIZE + KIRA_DXVK_ENTRY_HEADER_SIZE + sizeof(pso_a) +
        KIRA_DXVK_ENTRY_HEADER_SIZE;
    flipped[entry1_payload_off + 3U] ^= 0x01U;

    CHECK(write_file_bytes(corrupt_path, flipped, builder.len));
    CHECK(kira_dxvk_cache_preflight_file(corrupt_path, true, true, &pf) ==
          KIRA_DXVK_ERR_HASH_MISMATCH);
    CHECK(pf.valid == false);
    CHECK(pf.quarantined == true);
    CHECK(pf.entries_checked == 1U);
    CHECK(pf.corrupt_offset == entry1_payload_off);
    CHECK(pf.status == KIRA_DXVK_ERR_HASH_MISMATCH);
    CHECK(strncmp(pf.quarantine_path, "./build/test_corrupt.dxvk-cache.corrupt.",
                  strlen("./build/test_corrupt.dxvk-cache.corrupt.")) == 0);
    CHECK(!file_exists(corrupt_path));
    CHECK(file_exists(pf.quarantine_path));
    CHECK(remove(pf.quarantine_path) == 0);

    /* 2b. RFC-W18-T3-B: Collision-free quarantine never overwrites existing file */
    const char *coll_path = "./build/test_collision.dxvk-cache";
    const uint8_t sentinel[] = "SENTINEL-DO-NOT-OVERWRITE";
    long long now_ts = (long long)time(NULL);
    char pre0[KIRA_DXVK_QUARANTINE_PATH_MAX];
    char pre1[KIRA_DXVK_QUARANTINE_PATH_MAX];
    snprintf(pre0, sizeof(pre0), "%s.corrupt.%lld", coll_path, now_ts);
    snprintf(pre1, sizeof(pre1), "%s.corrupt.%lld", coll_path, now_ts + 1LL);
    (void)remove(coll_path);
    (void)remove(pre0);
    (void)remove(pre1);

    CHECK(write_file_bytes(pre0, sentinel, sizeof(sentinel) - 1U));
    CHECK(write_file_bytes(pre1, sentinel, sizeof(sentinel) - 1U));
    CHECK(write_file_bytes(coll_path, flipped, builder.len));

    CHECK(kira_dxvk_cache_preflight_file(coll_path, true, true, &pf) ==
          KIRA_DXVK_ERR_HASH_MISMATCH);
    CHECK(pf.quarantined == true);
    CHECK(strcmp(pf.quarantine_path, pre0) != 0);
    CHECK(strcmp(pf.quarantine_path, pre1) != 0);
    CHECK(!file_exists(coll_path));
    CHECK(file_exists(pf.quarantine_path));

    /* Verify sentinel file pre0 was NOT overwritten */
    FILE *sfp = fopen(pre0, "rb");
    CHECK(sfp != NULL);
    char sbuf[64];
    size_t srd = fread(sbuf, 1U, sizeof(sbuf) - 1U, sfp);
    sbuf[srd] = '\0';
    fclose(sfp);
    CHECK(strcmp(sbuf, "SENTINEL-DO-NOT-OVERWRITE") == 0);

    CHECK(remove(pf.quarantine_path) == 0);
    CHECK(remove(pre0) == 0);
    CHECK(remove(pre1) == 0);

    /* 3. Corrupt file with quarantine_on_error=false is NOT renamed */
    CHECK(write_file_bytes(noq_path, flipped, builder.len));
    CHECK(kira_dxvk_cache_preflight_file(noq_path, true, false, &pf) ==
          KIRA_DXVK_ERR_HASH_MISMATCH);
    CHECK(pf.valid == false);
    CHECK(pf.quarantined == false);
    CHECK(pf.quarantine_path[0] == '\0');
    CHECK(file_exists(noq_path));
    CHECK(remove(noq_path) == 0);

    /* 4. Missing file and invalid args */
    CHECK(kira_dxvk_cache_preflight_file("./build/does_not_exist.dxvk-cache",
                                         true, true, &pf) == KIRA_DXVK_ERR_IO);
    CHECK(pf.valid == false);
    CHECK(pf.quarantined == false);
    CHECK(kira_dxvk_cache_preflight_file(NULL, true, true, &pf) ==
          KIRA_DXVK_ERR_INVALID_ARG);
    CHECK(kira_dxvk_cache_preflight_file("", true, true, &pf) ==
          KIRA_DXVK_ERR_INVALID_ARG);

    /* 5. RFC-W14 T3-W14-A: Symlink and non-regular file rejection (O_NOFOLLOW + S_ISREG) */
    const char *sym_target = "./build/test_symlink_target.dxvk-cache";
    const char *sym_link = "./build/test_symlink_link.dxvk-cache";
    (void)unlink(sym_link);
    (void)remove(sym_target);

    CHECK(write_file_bytes(sym_target, flipped, builder.len));
    CHECK(symlink("test_symlink_target.dxvk-cache", sym_link) == 0);

    CHECK(kira_dxvk_cache_preflight_file(sym_link, true, true, &pf) == KIRA_DXVK_ERR_IO);
    CHECK(pf.valid == false);
    CHECK(pf.quarantined == false);
    CHECK(pf.status == KIRA_DXVK_ERR_IO);
    CHECK(pf.quarantine_path[0] == '\0');

    /* Verify symlink was NOT renamed/quarantined and target remains intact */
    struct stat lst;
    CHECK(lstat(sym_link, &lst) == 0);
    CHECK(S_ISLNK(lst.st_mode));
    CHECK(file_exists(sym_target));

    CHECK(unlink(sym_link) == 0);
    CHECK(remove(sym_target) == 0);

    /* Non-regular file (directory) must also be rejected without renaming */
    CHECK(kira_dxvk_cache_preflight_file("./build", true, true, &pf) == KIRA_DXVK_ERR_IO);
    CHECK(pf.valid == false);
    CHECK(pf.quarantined == false);
    CHECK(pf.status == KIRA_DXVK_ERR_IO);
    CHECK(lstat("./build", &lst) == 0);
    CHECK(S_ISDIR(lst.st_mode));

    return 0;
}

static int test_dxvk_conf_parse_serialize_merge(void) {
    const char *base_text =
        "# KiraOS v2.3.0 global DXVK defaults\r\n"
        "   # indented comment\n"
        "\n"
        "dxgi.maxFrameRate = 120   # display cap\n"
        "dxgi.syncInterval = 1\r\n"
        "dxvk.enableAsync = True\n"
        "d3d11.maxFeatureLevel = 11_1\n"
        "dxvk.numCompilerThreads = 8\n"
        "dxvk.enableGraphicsPipelineLibrary = Auto\n"
        "dxgi.tearFree = True\n"
        "dxgi.enableHDR = False\n"
        "dxvk.hud = fps,frametimes # custom passthrough key\n";

    kira_dxvk_conf_t *base = calloc(1, sizeof(*base));
    kira_dxvk_conf_t *game = calloc(1, sizeof(*game));
    kira_dxvk_conf_t *merged = calloc(1, sizeof(*merged));
    CHECK(base != NULL && game != NULL && merged != NULL);

    CHECK(kira_dxvk_conf_parse(base_text, strlen(base_text), base) == KIRA_DXVK_OK);
    CHECK(base->has_max_frame_rate && base->max_frame_rate == 120);
    CHECK(base->has_sync_interval && base->sync_interval == 1);
    CHECK(base->has_enable_async && base->enable_async == true);
    CHECK(base->has_max_feature_level && strcmp(base->max_feature_level, "11_1") == 0);
    CHECK(base->has_num_compiler_threads && base->num_compiler_threads == 8);
    CHECK(base->has_enable_graphics_pipeline_library &&
          base->enable_graphics_pipeline_library == KIRA_DXVK_TRISTATE_AUTO);
    CHECK(base->has_tear_free && base->tear_free == KIRA_DXVK_TRISTATE_TRUE);
    CHECK(base->has_enable_hdr && base->enable_hdr == false);
    CHECK(strcmp(kira_dxvk_conf_get(base, "dxvk.hud"), "fps,frametimes") == 0);
    CHECK(base->entry_count == 9U);

    /* Per-game profile override (e.g. Cyberpunk 2077 / Elden Ring) */
    const char *game_text =
        "# Per-game override profile\n"
        "dxgi.maxFrameRate = 60\n"
        "dxgi.syncInterval = 0\n"
        "dxvk.enableAsync = False\n"
        "d3d11.maxFeatureLevel = 12_1\n"
        "dxvk.numCompilerThreads = 16\n"
        "dxvk.enableGraphicsPipelineLibrary = True\n"
        "dxgi.tearFree = False\n"
        "dxgi.enableHDR = True\n"
        "d3d11.relaxedBarriers = True\n";

    CHECK(kira_dxvk_conf_parse(game_text, strlen(game_text), game) == KIRA_DXVK_OK);
    CHECK(game->has_enable_graphics_pipeline_library &&
          game->enable_graphics_pipeline_library == KIRA_DXVK_TRISTATE_TRUE);
    CHECK(game->has_tear_free && game->tear_free == KIRA_DXVK_TRISTATE_FALSE);
    CHECK(game->has_enable_hdr && game->enable_hdr == true);

    CHECK(kira_dxvk_conf_merge(base, game, merged) == KIRA_DXVK_OK);
    CHECK(merged->max_frame_rate == 60);
    CHECK(merged->sync_interval == 0);
    CHECK(merged->enable_async == false);
    CHECK(strcmp(merged->max_feature_level, "12_1") == 0);
    CHECK(merged->num_compiler_threads == 16);
    CHECK(merged->has_enable_graphics_pipeline_library &&
          merged->enable_graphics_pipeline_library == KIRA_DXVK_TRISTATE_TRUE);
    CHECK(merged->has_tear_free && merged->tear_free == KIRA_DXVK_TRISTATE_FALSE);
    CHECK(merged->has_enable_hdr && merged->enable_hdr == true);
    /* Base custom key preserved, game custom key added */
    CHECK(strcmp(kira_dxvk_conf_get(merged, "dxvk.hud"), "fps,frametimes") == 0);
    CHECK(strcmp(kira_dxvk_conf_get(merged, "d3d11.relaxedBarriers"), "True") == 0);
    CHECK(merged->entry_count == 10U);

    /* In-place merge aliasing safety */
    *base = *base; /* keep base intact; reuse a temp heap slot */
    kira_dxvk_conf_t *in_place = calloc(1, sizeof(*in_place));
    CHECK(in_place != NULL);
    *in_place = *base;
    CHECK(kira_dxvk_conf_merge(in_place, game, in_place) == KIRA_DXVK_OK);
    CHECK(in_place->max_frame_rate == 60);
    CHECK(in_place->enable_graphics_pipeline_library == KIRA_DXVK_TRISTATE_TRUE);
    CHECK(in_place->tear_free == KIRA_DXVK_TRISTATE_FALSE);
    CHECK(in_place->enable_hdr == true);
    CHECK(in_place->entry_count == 10U);

    /* Serialize & round-trip */
    char serialized[1024];
    size_t ser_len = 0U;
    CHECK(kira_dxvk_conf_serialize(merged, serialized, sizeof(serialized), &ser_len) ==
          KIRA_DXVK_OK);
    CHECK(ser_len > 0U);
    CHECK(strstr(serialized, "dxgi.maxFrameRate = 60\n") != NULL);
    CHECK(strstr(serialized, "dxvk.numCompilerThreads = 16\n") != NULL);
    CHECK(strstr(serialized, "dxvk.enableGraphicsPipelineLibrary = True\n") != NULL);
    CHECK(strstr(serialized, "dxgi.tearFree = False\n") != NULL);
    CHECK(strstr(serialized, "dxgi.enableHDR = True\n") != NULL);
    CHECK(strstr(serialized, "d3d11.relaxedBarriers = True\n") != NULL);

    kira_dxvk_conf_t *reparsed = in_place;
    CHECK(kira_dxvk_conf_parse(serialized, ser_len, reparsed) == KIRA_DXVK_OK);
    CHECK(reparsed->entry_count == merged->entry_count);
    CHECK(reparsed->max_frame_rate == merged->max_frame_rate);
    CHECK(reparsed->sync_interval == merged->sync_interval);
    CHECK(reparsed->enable_async == merged->enable_async);
    CHECK(strcmp(reparsed->max_feature_level, merged->max_feature_level) == 0);
    CHECK(reparsed->num_compiler_threads == merged->num_compiler_threads);
    CHECK(reparsed->has_enable_graphics_pipeline_library &&
          reparsed->enable_graphics_pipeline_library == KIRA_DXVK_TRISTATE_TRUE);
    CHECK(reparsed->has_tear_free && reparsed->tear_free == KIRA_DXVK_TRISTATE_FALSE);
    CHECK(reparsed->has_enable_hdr && reparsed->enable_hdr == true);

    /* Small buffer rejection */
    char tiny[16];
    CHECK(kira_dxvk_conf_serialize(merged, tiny, sizeof(tiny), NULL) ==
          KIRA_DXVK_ERR_BUFFER_TOO_SMALL);

    /* Parse error & invalid typed value rejection */
    kira_dxvk_conf_t *bad = reparsed;
    const char *missing_eq = "dxgi.maxFrameRate 144\n";
    CHECK(kira_dxvk_conf_parse(missing_eq, strlen(missing_eq), bad) == KIRA_DXVK_ERR_PARSE);
    CHECK(bad->error_line == 1U);

    const char *bad_bool = "dxvk.enableAsync = maybe\n";
    CHECK(kira_dxvk_conf_parse(bad_bool, strlen(bad_bool), bad) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    const char *bad_fl = "d3d11.maxFeatureLevel = 12x1\n";
    CHECK(kira_dxvk_conf_parse(bad_fl, strlen(bad_fl), bad) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    const char *neg_fps = "dxgi.maxFrameRate = -5\n";
    CHECK(kira_dxvk_conf_parse(neg_fps, strlen(neg_fps), bad) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    const char *bad_gpl = "dxvk.enableGraphicsPipelineLibrary = turbo\n";
    CHECK(kira_dxvk_conf_parse(bad_gpl, strlen(bad_gpl), bad) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    const char *bad_tear = "dxgi.tearFree = yes\n";
    CHECK(kira_dxvk_conf_parse(bad_tear, strlen(bad_tear), bad) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    const char *bad_hdr = "dxgi.enableHDR = auto\n";
    CHECK(kira_dxvk_conf_parse(bad_hdr, strlen(bad_hdr), bad) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    /* RFC-W18-T3-B: Config-line injection rejection in kira_dxvk_conf_set() */
    kira_dxvk_conf_t *inj = bad;
    kira_dxvk_conf_init(inj);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud", "fps\ndxgi.maxFrameRate = 999") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud", "fps\rdxgi.maxFrameRate = 999") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud", "fps=1") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud", "fps#comment") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud", "fps\x07" "bell") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud\nfoo", "fps") ==
          KIRA_DXVK_ERR_INVALID_ARG);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud\rfoo", "fps") ==
          KIRA_DXVK_ERR_INVALID_ARG);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud=1", "fps") ==
          KIRA_DXVK_ERR_INVALID_ARG);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud#x", "fps") ==
          KIRA_DXVK_ERR_INVALID_ARG);
    CHECK(kira_dxvk_conf_set(inj, "dxvk.hud\x1b", "fps") ==
          KIRA_DXVK_ERR_INVALID_ARG);
    CHECK(inj->entry_count == 0U);

    free(in_place);
    free(merged);
    free(game);
    free(base);
    return 0;
}

static int test_env_hygiene_and_cache_budget(void) {
    /* 1. DXVK/VKD3D path and HUD string hygiene */
    CHECK(kira_dxvk_validate_env_str("/var/cache/kira/dxvk") == KIRA_DXVK_OK);
    CHECK(kira_dxvk_validate_env_str("./build/game_01.dxvk-cache") == KIRA_DXVK_OK);
    CHECK(kira_dxvk_validate_env_str("fps,frametimes,devinfo,scale=1.0") == KIRA_DXVK_OK);
    CHECK(kira_dxvk_validate_env_str(NULL) == KIRA_DXVK_ERR_INVALID_ARG);
    CHECK(kira_dxvk_validate_env_str("") == KIRA_DXVK_ERR_INVALID_ARG);

    /* Reject control characters, newlines, and shell metacharacters */
    const char *bad_env_strs[] = {
        "/cache/dxvk\nrm -rf /",
        "/cache/dxvk\rfoo",
        "fps\tframetimes",
        "fps\x07" "bell",
        "fps\x1b[31m",
        "fps\x7f" "del",
        "/cache/dxvk;id",
        "/cache/dxvk|cat",
        "/cache/dxvk&bg",
        "/cache/$HOME/dxvk",
        "/cache/`whoami`/dxvk",
        "fps;rm -rf /",
        "fps|sh",
        "fps&sh",
        "fps$(id)",
        "fps`id`"
    };
    for (size_t i = 0U; i < sizeof(bad_env_strs) / sizeof(bad_env_strs[0]); ++i) {
        CHECK(kira_dxvk_validate_env_str(bad_env_strs[i]) == KIRA_DXVK_ERR_INVALID_VALUE);
    }

    /* 2. Preflight rejects unsafe cache_path before touching filesystem */
    kira_dxvk_preflight_t pf;
    const char *bad_paths[] = {
        "./build/a;b.dxvk-cache",
        "./build/a|b.dxvk-cache",
        "./build/a&b.dxvk-cache",
        "./build/$USER.dxvk-cache",
        "./build/`id`.dxvk-cache",
        "./build/a\nb.dxvk-cache",
        "./build/a\x1b.dxvk-cache"
    };
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        CHECK(kira_dxvk_cache_preflight_file(bad_paths[i], true, true, &pf) ==
              KIRA_DXVK_ERR_INVALID_VALUE);
        CHECK(pf.valid == false);
        CHECK(pf.quarantined == false);
        CHECK(pf.status == KIRA_DXVK_ERR_INVALID_VALUE);
    }

    /* 3. dxvk.conf rejects shell metacharacters in path and HUD strings */
    kira_dxvk_conf_t conf;
    kira_dxvk_conf_init(&conf);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.stateCachePath", "/var/cache/kira/dxvk") ==
          KIRA_DXVK_OK);
    CHECK(kira_dxvk_conf_set(&conf, "vkd3d.shaderCachePath", "/var/cache/kira/vkd3d") ==
          KIRA_DXVK_OK);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.hud", "fps,frametimes") == KIRA_DXVK_OK);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.hud", "fps;id") == KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.hud", "fps|sh") == KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.hud", "fps&sh") == KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.hud", "fps$HOME") == KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.hud", "fps`id`") == KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&conf, "vkd3d.shaderCachePath", "/tmp/a;b") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&conf, "dxvk.hud;x", "fps") == KIRA_DXVK_ERR_INVALID_ARG);

    kira_dxvk_conf_t parsed;
    const char *bad_conf_hud = "dxvk.hud = fps;whoami\n";
    CHECK(kira_dxvk_conf_parse(bad_conf_hud, strlen(bad_conf_hud), &parsed) ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    const char *bad_conf_path = "vkd3d.shaderCachePath = /cache/$(id)\n";
    CHECK(kira_dxvk_conf_parse(bad_conf_path, strlen(bad_conf_path), &parsed) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    /* Serialize rejects tainted entry */
    kira_dxvk_conf_t tainted = conf;
    snprintf(tainted.entries[0].value, sizeof(tainted.entries[0].value), "/cache;id");
    char ser_buf[512];
    CHECK(kira_dxvk_conf_serialize(&tainted, ser_buf, sizeof(ser_buf), NULL) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    /* 4. 2 GiB (KIRA_DXVK_MAX_CACHE_BYTES) shader cache budget validation */
    CHECK(KIRA_DXVK_MAX_CACHE_BYTES == (2ULL * 1024ULL * 1024ULL * 1024ULL));
    CHECK(kira_dxvk_validate_cache_budget(0ULL) == KIRA_DXVK_OK);
    CHECK(kira_dxvk_validate_cache_budget(512ULL * 1024ULL * 1024ULL) == KIRA_DXVK_OK);
    CHECK(kira_dxvk_validate_cache_budget(KIRA_DXVK_MAX_CACHE_BYTES) == KIRA_DXVK_OK);
    CHECK(kira_dxvk_validate_cache_budget(KIRA_DXVK_MAX_CACHE_BYTES + 1ULL) ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_validate_cache_budget(UINT64_MAX) == KIRA_DXVK_ERR_INVALID_VALUE);

    kira_dxvk_conf_t budget;
    kira_dxvk_conf_init(&budget);
    CHECK(kira_dxvk_conf_set(&budget, "dxvk.maxCacheBytes", "2147483648") == KIRA_DXVK_OK);
    CHECK(budget.has_max_cache_bytes == true);
    CHECK(budget.max_cache_bytes == KIRA_DXVK_MAX_CACHE_BYTES);

    CHECK(kira_dxvk_conf_set(&budget, "vkd3d.maxCacheBytes", "536870912") == KIRA_DXVK_OK);
    CHECK(budget.max_cache_bytes == 536870912ULL);

    CHECK(kira_dxvk_conf_set(&budget, "dxvk.shaderCacheMaxBytes", "0") == KIRA_DXVK_OK);
    CHECK(budget.max_cache_bytes == 0ULL);

    /* Reject over-cap, negative, signed, overflow, and non-numeric cache budgets */
    CHECK(kira_dxvk_conf_set(&budget, "dxvk.maxCacheBytes", "2147483649") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&budget, "vkd3d.maxCacheBytes", "4294967296") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&budget, "vkd3d.shaderCacheMaxBytes", "-1") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&budget, "dxvk.maxCacheBytes", "+1024") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&budget, "dxvk.maxCacheBytes", "99999999999999999999999") ==
          KIRA_DXVK_ERR_INVALID_VALUE);
    CHECK(kira_dxvk_conf_set(&budget, "dxvk.maxCacheBytes", "2GiB") ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    const char *over_cap_conf = "vkd3d.maxCacheBytes = 2147483649\n";
    CHECK(kira_dxvk_conf_parse(over_cap_conf, strlen(over_cap_conf), &parsed) ==
          KIRA_DXVK_ERR_INVALID_VALUE);

    return 0;
}

static int test_build_launch_env(void) {
    char buf[512];

    /* 1. Base env (dxr11=0, ntsync=0) */
    const char *exp_base =
        "DXVK_STATE_CACHE_PATH=/var/cache/kira/dxvk\n"
        "MESA_SHADER_CACHE_MAX_SIZE=4G\n";
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 0, 0, buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, exp_base) == 0);

    /* 2. DXR11 only */
    const char *exp_dxr =
        "DXVK_STATE_CACHE_PATH=/var/cache/kira/dxvk\n"
        "MESA_SHADER_CACHE_MAX_SIZE=4G\n"
        "VKD3D_CONFIG=dxr11\n";
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 1, 0, buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, exp_dxr) == 0);

    /* 3. NTSYNC only */
    const char *exp_ntsync =
        "DXVK_STATE_CACHE_PATH=/var/cache/kira/dxvk\n"
        "MESA_SHADER_CACHE_MAX_SIZE=4G\n"
        "PROTON_USE_NTSYNC=1\n";
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 0, 1, buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, exp_ntsync) == 0);

    /* 4. Both DXR11 and NTSYNC (also non-1 truthy values) */
    const char *exp_both =
        "DXVK_STATE_CACHE_PATH=/var/cache/kira/dxvk\n"
        "MESA_SHADER_CACHE_MAX_SIZE=4G\n"
        "VKD3D_CONFIG=dxr11\n"
        "PROTON_USE_NTSYNC=1\n";
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 1, 1, buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, exp_both) == 0);
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 42, -1, buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, exp_both) == 0);

    /* 5. Exact-fit buffer capacity vs off-by-one overflow */
    size_t exact_len = strlen(exp_both);
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 1, 1, buf, exact_len + 1U) == 0);
    CHECK(strcmp(buf, exp_both) == 0);

    buf[0] = 'X';
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 1, 1, buf, exact_len) == -1);
    CHECK(buf[0] == '\0');
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 0, 0, buf, 1U) == -1);
    CHECK(buf[0] == '\0');
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 0, 0, buf, 0U) == -1);
    CHECK(kira_dxvk_build_launch_env("/var/cache/kira/dxvk", 0, 0, NULL, sizeof(buf)) == -1);

    /* 6. Reject NULL, empty, '..', and control / shell metacharacters */
    CHECK(kira_dxvk_build_launch_env(NULL, 0, 0, buf, sizeof(buf)) == -1);
    CHECK(buf[0] == '\0');
    CHECK(kira_dxvk_build_launch_env("", 0, 0, buf, sizeof(buf)) == -1);
    CHECK(buf[0] == '\0');

    const char *bad_dirs[] = {
        "..",
        "../dxvk",
        "/var/cache/../etc",
        "/var/cache/dxvk/..",
        "/var/cache/a..b",
        "/var/cache/dxvk;id",
        "/var/cache/dxvk|sh",
        "/var/cache/dxvk&bg",
        "/var/cache/$HOME/dxvk",
        "/var/cache/`id`/dxvk",
        "/var/cache/dxvk\nPROTON_LOG=1",
        "/var/cache/dxvk\rfoo",
        "/var/cache/dxvk\tfoo",
        "/var/cache/dxvk\x1b[31m",
        "/var/cache/dxvk\x7f"
    };
    for (size_t i = 0U; i < sizeof(bad_dirs) / sizeof(bad_dirs[0]); ++i) {
        buf[0] = 'Z';
        CHECK(kira_dxvk_build_launch_env(bad_dirs[i], 1, 1, buf, sizeof(buf)) == -1);
        CHECK(buf[0] == '\0');
    }

    return 0;
}

static int test_sync_mode_and_cache_dir_hardening(void) {
    /* 1. Enum values */
    CHECK((int)KIRA_DXVK_SYNC_NONE == 0);
    CHECK((int)KIRA_DXVK_SYNC_ESYNC == 1);
    CHECK((int)KIRA_DXVK_SYNC_FSYNC == 2);
    CHECK((int)KIRA_DXVK_SYNC_NTSYNC == 3);

    /* 2. Sync mode priority: NTSYNC > FSYNC > ESYNC (nofile >= 524288) > NONE */
    CHECK(kira_dxvk_detect_sync_mode(true, true, 1048576U) == KIRA_DXVK_SYNC_NTSYNC);
    CHECK(kira_dxvk_detect_sync_mode(true, true, 0U) == KIRA_DXVK_SYNC_NTSYNC);
    CHECK(kira_dxvk_detect_sync_mode(true, false, 1024U) == KIRA_DXVK_SYNC_NTSYNC);

    CHECK(kira_dxvk_detect_sync_mode(false, true, 1048576U) == KIRA_DXVK_SYNC_FSYNC);
    CHECK(kira_dxvk_detect_sync_mode(false, true, 0U) == KIRA_DXVK_SYNC_FSYNC);
    CHECK(kira_dxvk_detect_sync_mode(false, true, 524287U) == KIRA_DXVK_SYNC_FSYNC);

    CHECK(kira_dxvk_detect_sync_mode(false, false, 524288U) == KIRA_DXVK_SYNC_ESYNC);
    CHECK(kira_dxvk_detect_sync_mode(false, false, 1048576U) == KIRA_DXVK_SYNC_ESYNC);
    CHECK(kira_dxvk_detect_sync_mode(false, false, UINT32_MAX) == KIRA_DXVK_SYNC_ESYNC);

    CHECK(kira_dxvk_detect_sync_mode(false, false, 524287U) == KIRA_DXVK_SYNC_NONE);
    CHECK(kira_dxvk_detect_sync_mode(false, false, 4096U) == KIRA_DXVK_SYNC_NONE);
    CHECK(kira_dxvk_detect_sync_mode(false, false, 0U) == KIRA_DXVK_SYNC_NONE);

    /* 3. Sync mode human-readable names */
    CHECK(strcmp(kira_dxvk_sync_mode_name(KIRA_DXVK_SYNC_NONE), "none") == 0);
    CHECK(strcmp(kira_dxvk_sync_mode_name(KIRA_DXVK_SYNC_ESYNC), "esync") == 0);
    CHECK(strcmp(kira_dxvk_sync_mode_name(KIRA_DXVK_SYNC_FSYNC), "fsync") == 0);
    CHECK(strcmp(kira_dxvk_sync_mode_name(KIRA_DXVK_SYNC_NTSYNC), "ntsync") == 0);
    CHECK(strcmp(kira_dxvk_sync_mode_name((kira_dxvk_sync_mode_t)99), "unknown") == 0);
    CHECK(strcmp(kira_dxvk_sync_mode_name((kira_dxvk_sync_mode_t)-1), "unknown") == 0);

    /* 4. Valid shader-cache directories */
    CHECK(kira_dxvk_validate_cache_dir("/var/cache/kira/dxvk") == 0);
    CHECK(kira_dxvk_validate_cache_dir("/home/kira/.cache/dxvk") == 0);
    CHECK(kira_dxvk_validate_cache_dir("/run/user/1000/kira-dxvk") == 0);
    CHECK(kira_dxvk_validate_cache_dir("/tmpfs/kira/dxvk") == 0);
    CHECK(kira_dxvk_validate_cache_dir("/home/kira/tmp/dxvk") == 0);

    /* 5. Rejected shader-cache directories */
    CHECK(kira_dxvk_validate_cache_dir(NULL) == -1);
    CHECK(kira_dxvk_validate_cache_dir("") == -1);

    const char *rejected_dirs[] = {
        "relative/path",
        "./cache/dxvk",
        "dxvk-cache",
        "..",
        "../dxvk",
        "/var/cache/../etc",
        "/var/cache/dxvk/..",
        "/var/cache/a..b",
        "/tmp",
        "/tmp/",
        "/tmp/dxvk",
        "/tmp/kira/shader-cache",
        "//tmp",
        "///tmp/dxvk",
        "/var/cache/dxvk;id",
        "/var/cache/dxvk|sh",
        "/var/cache/dxvk&bg",
        "/var/cache/$HOME/dxvk",
        "/var/cache/`id`/dxvk",
        "/var/cache/dxvk\nfoo",
        "/var/cache/dxvk\tfoo",
        "/var/cache/dxvk\x7f"
    };
    for (size_t i = 0U; i < sizeof(rejected_dirs) / sizeof(rejected_dirs[0]); ++i) {
        CHECK(kira_dxvk_validate_cache_dir(rejected_dirs[i]) == -1);
    }

    return 0;
}

int main(void) {
    if (test_sha1_vectors() != 0) {
        return 1;
    }
    if (test_cache_header_build_and_parse() != 0) {
        return 1;
    }
    if (test_cache_stream_verify_and_truncation() != 0) {
        return 1;
    }
    if (test_cache_preflight_file_and_quarantine() != 0) {
        return 1;
    }
    if (test_dxvk_conf_parse_serialize_merge() != 0) {
        return 1;
    }
    if (test_env_hygiene_and_cache_budget() != 0) {
        return 1;
    }
    if (test_build_launch_env() != 0) {
        return 1;
    }
    if (test_sync_mode_and_cache_dir_hardening() != 0) {
        return 1;
    }

    printf("PASS: test_dxvk (%d checks verified: SHA-1, DXVK state-cache header/stream/preflight/quarantine, dxvk.conf parse/serialize/merge, env hygiene, 2 GiB cache cap, launch env builder, Linux 6.12+ sync mode & cache-dir hardening)\n",
           g_checks);
    return 0;
}
