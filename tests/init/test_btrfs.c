/*
 * KiraOS v2.1.0 Btrfs Superblock Inspector & Immutable A/B Rootfs Rollback Planner
 * Test Suite:
 *   1. Castagnoli CRC32C RFC 3720 test vector verification
 *   2. Real 4096-byte Btrfs superblock build/parse + exact field offsets + CRC32C
 *   3. Corrupted byte rejection (payload bitflip, magic corruption, trailing csum)
 *   4. Geometry & invariant validation (non-power-of-2 sectorsize/nodesize,
 *      nodesize < sectorsize, bytes_used > total_bytes, total_bytes == 0,
 *      unaligned total_bytes, num_devices == 0, root == 0, non-standard bytenr,
 *      and standard 64 MiB / 256 GiB backup superblock offsets)
 *   5. Full Immutable A/B Rootfs lifecycle:
 *      Slot A healthy -> plan upgrade to Slot B -> failed boots -> automatic rollback
 *      -> second upgrade to Slot B -> mark_boot_ok -> Slot B active -> upgrade to Slot A
 */

#include "kira_btrfs.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_failed = 0;

static void expect_true(const char *name, bool cond) {
    g_checks++;
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", name);
        g_failed++;
    }
}

static void patch_le64_and_rehash(uint8_t raw[KIRA_BTRFS_SUPERBLOCK_SIZE],
                                  size_t offset,
                                  uint64_t value) {
    raw[offset + 0U] = (uint8_t)(value & 0xFFU);
    raw[offset + 1U] = (uint8_t)((value >> 8) & 0xFFU);
    raw[offset + 2U] = (uint8_t)((value >> 16) & 0xFFU);
    raw[offset + 3U] = (uint8_t)((value >> 24) & 0xFFU);
    raw[offset + 4U] = (uint8_t)((value >> 32) & 0xFFU);
    raw[offset + 5U] = (uint8_t)((value >> 40) & 0xFFU);
    raw[offset + 6U] = (uint8_t)((value >> 48) & 0xFFU);
    raw[offset + 7U] = (uint8_t)((value >> 56) & 0xFFU);

    uint32_t crc = kira_btrfs_crc32c(raw + KIRA_BTRFS_OFF_FSID,
                                     KIRA_BTRFS_SUPERBLOCK_SIZE - KIRA_BTRFS_OFF_FSID);
    memset(raw + KIRA_BTRFS_OFF_CSUM, 0, KIRA_BTRFS_CSUM_SIZE);
    raw[KIRA_BTRFS_OFF_CSUM + 0U] = (uint8_t)(crc & 0xFFU);
    raw[KIRA_BTRFS_OFF_CSUM + 1U] = (uint8_t)((crc >> 8) & 0xFFU);
    raw[KIRA_BTRFS_OFF_CSUM + 2U] = (uint8_t)((crc >> 16) & 0xFFU);
    raw[KIRA_BTRFS_OFF_CSUM + 3U] = (uint8_t)((crc >> 24) & 0xFFU);
}

static void make_sample_sb(kira_btrfs_superblock_t *sb,
                           uint64_t generation,
                           uint64_t root,
                           const char *label) {
    memset(sb, 0, sizeof(*sb));
    static const uint8_t fsid[KIRA_BTRFS_FSID_SIZE] = {
        0x7a, 0x1c, 0x9b, 0x42, 0xe1, 0x05, 0x4c, 0x8f,
        0x92, 0x3a, 0x6d, 0x11, 0x80, 0xfe, 0x2b, 0x04
    };
    memcpy(sb->fsid, fsid, KIRA_BTRFS_FSID_SIZE);
    sb->bytenr            = KIRA_BTRFS_PRIMARY_OFFSET;
    sb->flags             = 1ULL;
    sb->generation        = generation;
    sb->root              = root;
    sb->chunk_root        = 0x01400000ULL;
    sb->log_root          = 0ULL;
    sb->total_bytes       = 64ULL * 1024ULL * 1024ULL * 1024ULL;
    sb->bytes_used        = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    sb->root_dir_objectid = 6ULL;
    sb->num_devices       = 1ULL;
    sb->sectorsize        = 4096U;
    sb->nodesize          = 16384U;
    sb->stripesize        = 4096U;
    sb->csum_type         = KIRA_BTRFS_CSUM_TYPE_CRC32C;
    snprintf(sb->label, KIRA_BTRFS_LABEL_SIZE, "%s", label);
}

static void test_crc32c_vectors(void) {
    const char *check = "123456789";
    uint32_t crc = kira_btrfs_crc32c(check, 9U);
    expect_true("crc32c RFC 3720 '123456789' == 0xE3069283", crc == 0xE3069283U);

    uint32_t empty_crc = kira_btrfs_crc32c("", 0U);
    expect_true("crc32c empty == 0x00000000", empty_crc == 0x00000000U);
}

static void test_superblock_build_and_parse(void) {
    kira_btrfs_superblock_t in_sb;
    kira_btrfs_superblock_t out_sb;
    uint8_t raw[KIRA_BTRFS_SUPERBLOCK_SIZE];

    make_sample_sb(&in_sb, 4201ULL, 0x01D00000ULL, "KiraOS-RootFS");

    int rc = kira_btrfs_build_superblock(&in_sb, raw);
    expect_true("build_superblock returns OK", rc == KIRA_BTRFS_OK);

    /* Verify exact on-disk magic offset 0x40 and label offset 0x12B */
    expect_true("magic at 0x40 is _BHRfS_M",
                memcmp(raw + 0x40U, "_BHRfS_M", 8U) == 0);
    expect_true("label at 0x12B matches",
                strcmp((const char *)(raw + 0x12BU), "KiraOS-RootFS") == 0);

    rc = kira_btrfs_parse_superblock(raw, &out_sb);
    expect_true("parse_superblock returns OK", rc == KIRA_BTRFS_OK);
    expect_true("parsed generation matches", out_sb.generation == 4201ULL);
    expect_true("parsed root matches", out_sb.root == 0x01D00000ULL);
    expect_true("parsed total_bytes matches", out_sb.total_bytes == in_sb.total_bytes);
    expect_true("parsed bytes_used matches", out_sb.bytes_used == in_sb.bytes_used);
    expect_true("parsed sectorsize matches", out_sb.sectorsize == 4096U);
    expect_true("parsed nodesize matches", out_sb.nodesize == 16384U);
    expect_true("parsed label matches", strcmp(out_sb.label, "KiraOS-RootFS") == 0);
    expect_true("parsed fsid matches",
                memcmp(out_sb.fsid, in_sb.fsid, KIRA_BTRFS_FSID_SIZE) == 0);

    uint32_t expected_crc = kira_btrfs_crc32c(raw + 0x20U,
                                              KIRA_BTRFS_SUPERBLOCK_SIZE - 0x20U);
    expect_true("computed_crc32c matches independent crc32c",
                out_sb.computed_crc32c == expected_crc);

    char uuid_str[37];
    expect_true("format_uuid returns OK",
                kira_btrfs_format_uuid(out_sb.fsid, uuid_str) == KIRA_BTRFS_OK);
    expect_true("formatted UUID matches",
                strcmp(uuid_str, "7a1c9b42-e105-4c8f-923a-6d1180fe2b04") == 0);

    /* Standard backup superblock offsets (64 MiB and 256 GiB) must be accepted */
    in_sb.bytenr = KIRA_BTRFS_SECONDARY_OFFSET;
    expect_true("build_superblock accepts 64 MiB backup offset",
                kira_btrfs_build_superblock(&in_sb, raw) == KIRA_BTRFS_OK);
    expect_true("parse_superblock accepts 64 MiB backup offset",
                kira_btrfs_parse_superblock(raw, &out_sb) == KIRA_BTRFS_OK &&
                out_sb.bytenr == 0x4000000ULL);

    in_sb.bytenr = KIRA_BTRFS_TERTIARY_OFFSET;
    expect_true("build_superblock accepts 256 GiB backup offset",
                kira_btrfs_build_superblock(&in_sb, raw) == KIRA_BTRFS_OK);
    expect_true("parse_superblock accepts 256 GiB backup offset",
                kira_btrfs_parse_superblock(raw, &out_sb) == KIRA_BTRFS_OK &&
                out_sb.bytenr == 0x4000000000ULL);
}

static void test_corruption_and_geometry_rejection(void) {
    kira_btrfs_superblock_t sb;
    kira_btrfs_superblock_t parsed;
    uint8_t raw[KIRA_BTRFS_SUPERBLOCK_SIZE];
    uint8_t corrupted[KIRA_BTRFS_SUPERBLOCK_SIZE];

    make_sample_sb(&sb, 100ULL, 0x02000000ULL, "KiraOS-Test");
    expect_true("build valid sb for corruption tests",
                kira_btrfs_build_superblock(&sb, raw) == KIRA_BTRFS_OK);

    /* 1. Single-bit flip in payload (label region) -> CRC32C mismatch */
    memcpy(corrupted, raw, sizeof(raw));
    corrupted[0x12BU] ^= 0x01U;
    expect_true("single-bit payload flip rejected with ERR_CSUM",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_CSUM);

    /* 2. Single-bit flip near end of 4096-byte superblock -> CRC32C mismatch */
    memcpy(corrupted, raw, sizeof(raw));
    corrupted[KIRA_BTRFS_SUPERBLOCK_SIZE - 1U] ^= 0x80U;
    expect_true("tail byte flip rejected with ERR_CSUM",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_CSUM);

    /* 3. Non-zero trailing byte in csum[4..31] -> ERR_CSUM */
    memcpy(corrupted, raw, sizeof(raw));
    corrupted[10] = 0xFFU;
    expect_true("dirty csum padding rejected with ERR_CSUM",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_CSUM);

    /* 4. Bad magic at 0x40 -> ERR_MAGIC */
    memcpy(corrupted, raw, sizeof(raw));
    corrupted[0x40U] = 'X';
    expect_true("corrupted magic rejected with ERR_MAGIC",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_MAGIC);

    /* 5. Geometry rejection on build: non-power-of-2 sectorsize */
    kira_btrfs_superblock_t bad_geo = sb;
    bad_geo.sectorsize = 6000U;
    expect_true("non-power-of-2 sectorsize rejected",
                kira_btrfs_build_superblock(&bad_geo, corrupted) == KIRA_BTRFS_ERR_GEOMETRY);

    /* 6. Geometry rejection on build: nodesize < sectorsize */
    bad_geo = sb;
    bad_geo.sectorsize = 16384U;
    bad_geo.nodesize   = 4096U;
    expect_true("nodesize < sectorsize rejected",
                kira_btrfs_build_superblock(&bad_geo, corrupted) == KIRA_BTRFS_ERR_GEOMETRY);

    /* 7. Geometry rejection on build: bytes_used > total_bytes */
    bad_geo = sb;
    bad_geo.bytes_used = bad_geo.total_bytes + 4096ULL;
    expect_true("bytes_used > total_bytes rejected",
                kira_btrfs_build_superblock(&bad_geo, corrupted) == KIRA_BTRFS_ERR_GEOMETRY);

    /* 8. RFC-W16-T1-A: total_bytes == 0 rejected on build and parse */
    bad_geo = sb;
    bad_geo.total_bytes = 0ULL;
    bad_geo.bytes_used  = 0ULL;
    expect_true("build rejects total_bytes == 0 with ERR_GEOMETRY",
                kira_btrfs_build_superblock(&bad_geo, corrupted) == KIRA_BTRFS_ERR_GEOMETRY);

    memcpy(corrupted, raw, sizeof(raw));
    patch_le64_and_rehash(corrupted, KIRA_BTRFS_OFF_BYTES_USED, 0ULL);
    patch_le64_and_rehash(corrupted, KIRA_BTRFS_OFF_TOTAL_BYTES, 0ULL);
    expect_true("parse rejects total_bytes == 0 with ERR_GEOMETRY",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_GEOMETRY);

    /* 9. RFC-W16-T1-A: unaligned total_bytes (total_bytes % sectorsize != 0) */
    bad_geo = sb;
    bad_geo.total_bytes = sb.total_bytes + 512ULL;
    expect_true("build rejects unaligned total_bytes with ERR_GEOMETRY",
                kira_btrfs_build_superblock(&bad_geo, corrupted) == KIRA_BTRFS_ERR_GEOMETRY);

    memcpy(corrupted, raw, sizeof(raw));
    patch_le64_and_rehash(corrupted, KIRA_BTRFS_OFF_TOTAL_BYTES, sb.total_bytes + 1ULL);
    expect_true("parse rejects unaligned total_bytes with ERR_GEOMETRY",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_GEOMETRY);

    /* 10. RFC-W16-T1-A: num_devices == 0 rejected on parse */
    memcpy(corrupted, raw, sizeof(raw));
    patch_le64_and_rehash(corrupted, KIRA_BTRFS_OFF_NUM_DEVICES, 0ULL);
    expect_true("parse rejects num_devices == 0 with ERR_GEOMETRY",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_GEOMETRY);

    /* 11. RFC-W16-T1-A: root == 0 rejected on build and parse */
    bad_geo = sb;
    bad_geo.root = 0ULL;
    expect_true("build rejects root == 0 with ERR_GEOMETRY",
                kira_btrfs_build_superblock(&bad_geo, corrupted) == KIRA_BTRFS_ERR_GEOMETRY);

    memcpy(corrupted, raw, sizeof(raw));
    patch_le64_and_rehash(corrupted, KIRA_BTRFS_OFF_ROOT, 0ULL);
    expect_true("parse rejects root == 0 with ERR_GEOMETRY",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_GEOMETRY);

    /* 12. RFC-W16-T1-A: non-standard bytenr rejected on build and parse */
    bad_geo = sb;
    bad_geo.bytenr = 0x20000ULL;
    expect_true("build rejects non-standard bytenr with ERR_GEOMETRY",
                kira_btrfs_build_superblock(&bad_geo, corrupted) == KIRA_BTRFS_ERR_GEOMETRY);

    memcpy(corrupted, raw, sizeof(raw));
    patch_le64_and_rehash(corrupted, KIRA_BTRFS_OFF_BYTENR, 0x20000ULL);
    expect_true("parse rejects non-standard bytenr 0x20000 with ERR_GEOMETRY",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_GEOMETRY);

    memcpy(corrupted, raw, sizeof(raw));
    patch_le64_and_rehash(corrupted, KIRA_BTRFS_OFF_BYTENR, 0ULL);
    expect_true("parse rejects zero bytenr with ERR_GEOMETRY",
                kira_btrfs_parse_superblock(corrupted, &parsed) == KIRA_BTRFS_ERR_GEOMETRY);
}

static void test_ab_upgrade_and_auto_rollback(void) {
    kira_btrfs_superblock_t sb_a;
    kira_btrfs_superblock_t sb_b_bad;
    kira_btrfs_superblock_t sb_b_good;
    kira_btrfs_ab_planner_t planner;
    kira_btrfs_slot_id_t target = KIRA_BTRFS_SLOT_A;
    bool rolled_back = false;

    make_sample_sb(&sb_a,      1000ULL, 0x01000000ULL, "KiraOS-A");
    make_sample_sb(&sb_b_bad,  1050ULL, 0x02000000ULL, "KiraOS-B-bad");
    make_sample_sb(&sb_b_good, 1080ULL, 0x02400000ULL, "KiraOS-B-good");

    expect_true("ab_init Slot A healthy",
                kira_btrfs_ab_init(&planner, KIRA_BTRFS_SLOT_A, &sb_a, "2.1.0", 3U) == KIRA_BTRFS_OK);
    expect_true("initial active slot is A", planner.active_slot == KIRA_BTRFS_SLOT_A);
    expect_true("initial next boot slot is A",
                kira_btrfs_ab_next_boot_slot(&planner) == KIRA_BTRFS_SLOT_A);
    expect_true("rollback with no pending upgrade returns ERR_NO_ROLLBACK",
                kira_btrfs_ab_auto_rollback(&planner, &rolled_back) == KIRA_BTRFS_ERR_NO_ROLLBACK);

    /* Stage bad upgrade into Slot B */
    expect_true("plan_upgrade stages Slot B",
                kira_btrfs_ab_plan_upgrade(&planner, &sb_b_bad, "2.1.1-rc1", &target) == KIRA_BTRFS_OK);
    expect_true("staged target is Slot B", target == KIRA_BTRFS_SLOT_B);
    expect_true("next boot slot is Slot B",
                kira_btrfs_ab_next_boot_slot(&planner) == KIRA_BTRFS_SLOT_B);
    expect_true("Slot B is PENDING and read-only",
                planner.slots[KIRA_BTRFS_SLOT_B].state == KIRA_BTRFS_SLOT_PENDING &&
                planner.slots[KIRA_BTRFS_SLOT_B].read_only);
    expect_true("double plan_upgrade while pending rejected",
                kira_btrfs_ab_plan_upgrade(&planner, &sb_b_good, "2.1.1", &target) == KIRA_BTRFS_ERR_STATE);

    /* Simulate 3 failed boots -> rollback on 3rd failure */
    expect_true("failed boot #1 OK (no rollback yet)",
                kira_btrfs_ab_auto_rollback(&planner, &rolled_back) == KIRA_BTRFS_OK &&
                !rolled_back && planner.boot_attempts == 1U && planner.upgrade_pending);
    expect_true("failed boot #2 OK (no rollback yet)",
                kira_btrfs_ab_auto_rollback(&planner, &rolled_back) == KIRA_BTRFS_OK &&
                !rolled_back && planner.boot_attempts == 2U && planner.upgrade_pending);
    expect_true("failed boot #3 triggers automatic rollback",
                kira_btrfs_ab_auto_rollback(&planner, &rolled_back) == KIRA_BTRFS_OK &&
                rolled_back);

    expect_true("after rollback active_slot remains Slot A",
                planner.active_slot == KIRA_BTRFS_SLOT_A);
    expect_true("after rollback next boot returns to Slot A",
                kira_btrfs_ab_next_boot_slot(&planner) == KIRA_BTRFS_SLOT_A);
    expect_true("after rollback Slot B marked FAILED",
                planner.slots[KIRA_BTRFS_SLOT_B].state == KIRA_BTRFS_SLOT_FAILED);
    expect_true("after rollback rollback_count == 1 and boot_attempts == 0",
                planner.rollback_count == 1U && planner.boot_attempts == 0U &&
                !planner.upgrade_pending);

    /* Stage fixed upgrade into Slot B -> 1 transient failure -> boot OK */
    expect_true("plan_upgrade stages fixed Slot B",
                kira_btrfs_ab_plan_upgrade(&planner, &sb_b_good, "2.1.1", &target) == KIRA_BTRFS_OK);
    expect_true("fixed target is Slot B", target == KIRA_BTRFS_SLOT_B);
    expect_true("1 transient boot failure does not rollback",
                kira_btrfs_ab_auto_rollback(&planner, &rolled_back) == KIRA_BTRFS_OK &&
                !rolled_back && planner.boot_attempts == 1U);
    expect_true("mark_boot_ok promotes Slot B",
                kira_btrfs_ab_mark_boot_ok(&planner) == KIRA_BTRFS_OK);
    expect_true("Slot B is now active and HEALTHY",
                planner.active_slot == KIRA_BTRFS_SLOT_B &&
                planner.slots[KIRA_BTRFS_SLOT_B].state == KIRA_BTRFS_SLOT_HEALTHY &&
                !planner.upgrade_pending && planner.boot_attempts == 0U);
    expect_true("Slot B version is 2.1.1",
                strcmp(planner.slots[KIRA_BTRFS_SLOT_B].version, "2.1.1") == 0);
}

int main(void) {
    test_crc32c_vectors();
    test_superblock_build_and_parse();
    test_corruption_and_geometry_rejection();
    test_ab_upgrade_and_auto_rollback();

    if (g_failed != 0) {
        fprintf(stderr, "FAIL: test_btrfs (%d/%d checks failed)\n", g_failed, g_checks);
        return 1;
    }

    printf("PASS: test_btrfs (%d/%d checks passed: CRC32C, 4096B superblock, corruption rejection, A/B rollback)\n",
           g_checks, g_checks);
    return 0;
}
