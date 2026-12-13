#include "kira_quorum_probe.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define ASSERT_TRUE(cond, label)                                              \
    do {                                                                      \
        if (cond) {                                                           \
            ++g_pass;                                                         \
            printf("PASS: %s\n", (label));                                    \
        } else {                                                              \
            ++g_fail;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__,         \
                    (label));                                                 \
        }                                                                     \
    } while (0)

static void put_le16(uint8_t *buf, size_t off, uint16_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *buf, size_t off, uint32_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2U] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3U] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t *buf, size_t off, uint64_t v) {
    put_le32(buf, off, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(buf, off + 4U, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static bool is_nonzero_hash(const uint8_t h[32]) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        acc |= h[i];
    }
    return acc != 0U;
}

static void fill_ext4_sb(uint8_t *snap) {
    const size_t sb = 1024U;
    put_le32(snap, sb + 0U, 16384U);        /* s_inodes_count */
    put_le32(snap, sb + 4U, 65536U);        /* s_blocks_count_lo */
    put_le32(snap, sb + 20U, 0U);           /* s_first_data_block */
    put_le32(snap, sb + 24U, 2U);           /* s_log_block_size -> 4096 B */
    put_le32(snap, sb + 32U, 32768U);       /* s_blocks_per_group */
    put_le32(snap, sb + 40U, 8192U);        /* s_inodes_per_group */
    put_le16(snap, sb + 56U, 0xEF53U);      /* s_magic */
    put_le16(snap, sb + 58U, 1U);           /* s_state = EXT4_VALID_FS */
    put_le32(snap, sb + 76U, 1U);           /* s_rev_level = EXT4_DYNAMIC_REV */
    put_le16(snap, sb + 88U, 256U);         /* s_inode_size */
    memcpy(snap + sb + 120U, "KIRA_EXT4", 9U);
}

static void fill_erofs_sb(uint8_t *snap) {
    const size_t sb = 1024U;
    put_le32(snap, sb + 0U, 0xE0F5E1E2U);   /* EROFS_SUPER_MAGIC_V1 */
    put_le32(snap, sb + 4U, 0U);            /* checksum */
    put_le32(snap, sb + 8U, 0U);            /* feature_compat */
    snap[sb + 12U] = 12U;                   /* blkszbits -> 4096 B */
    snap[sb + 13U] = 0U;                    /* sb_extslots */
    put_le16(snap, sb + 14U, 36U);          /* root_nid */
    put_le64(snap, sb + 16U, 128ULL);       /* inos */
    put_le32(snap, sb + 36U, 16384U);       /* blocks */
    memcpy(snap + sb + 48U, "KIRA_EROFS", 10U);
}

static void fill_fat32_bpb(uint8_t *snap, uint16_t sector_sz) {
    snap[0] = 0xEBU;                        /* BS_jmpBoot */
    snap[1] = 0x58U;
    snap[2] = 0x90U;
    memcpy(snap + 3U, "MSDOS5.0", 8U);      /* BS_OEMName */
    put_le16(snap, 11U, sector_sz);         /* BPB_BytsPerSec */
    snap[13] = 8U;                          /* BPB_SecPerClus (power of 2) */
    put_le16(snap, 14U, 32U);               /* BPB_RsvdSecCnt */
    snap[16] = 2U;                          /* BPB_NumFATs */
    put_le16(snap, 17U, 0U);                /* BPB_RootEntCnt (0 for FAT32) */
    put_le16(snap, 19U, 0U);                /* BPB_TotSec16 */
    snap[21] = 0xF8U;                       /* BPB_Media */
    put_le16(snap, 22U, 0U);                /* BPB_FATSz16 */
    put_le16(snap, 24U, 63U);               /* BPB_SecPerTrk */
    put_le16(snap, 26U, 255U);              /* BPB_NumHeads */
    put_le32(snap, 32U, 131072U);           /* BPB_TotSec32 (64 MiB / 512) */
    put_le32(snap, 36U, 1024U);             /* BPB_FATSz32 */
    put_le32(snap, 44U, 2U);                /* BPB_RootClus */
    snap[66] = 0x29U;                       /* BS_BootSig */
    memcpy(snap + 71U, "KIRA_FAT32 ", 11U); /* BS_VolLab */
    memcpy(snap + 82U, "FAT32   ", 8U);     /* BS_FilSysType */
    snap[510] = 0x55U;                      /* Boot signature */
    snap[511] = 0xAAU;
}

static void fill_ntfs_boot(uint8_t *snap, uint16_t sector_sz) {
    snap[0] = 0xEBU;
    snap[1] = 0x52U;
    snap[2] = 0x90U;
    memcpy(snap + 3U, "NTFS    ", 8U);      /* OEM ID */
    put_le16(snap, 11U, sector_sz);         /* BytesPerSector */
    snap[13] = 8U;                          /* SectorsPerCluster */
    put_le16(snap, 14U, 0U);                /* ReservedSectors */
    snap[16] = 0U;                          /* Must be 0 for NTFS */
    snap[21] = 0xF8U;                       /* MediaDescriptor */
    put_le64(snap, 40U, 131072ULL);         /* TotalSectors (64 MiB / 512) */
    put_le64(snap, 48U, 4ULL);              /* MftStartLcn */
    put_le64(snap, 56U, 8192ULL);           /* MftMirrStartLcn */
    snap[64] = (uint8_t)(int8_t)-10;        /* 1024B MFT record */
    snap[68] = 1U;                          /* ClustersPerIndexBlock */
    put_le64(snap, 72U, 0x1122334455667788ULL);
    snap[510] = 0x55U;
    snap[511] = 0xAAU;
}

static void fill_iso9660_pvd(uint8_t *snap) {
    const size_t pvd = 32768U;              /* Sector 16 * 2048 */
    snap[pvd + 0U] = 0x01U;                 /* Primary Volume Descriptor */
    memcpy(snap + pvd + 1U, "CD001", 5U);
    snap[pvd + 6U] = 0x01U;                 /* Version */
    memset(snap + pvd + 40U, ' ', 32U);
    memcpy(snap + pvd + 40U, "KIRA_ISO9660", 12U);
    put_le32(snap, pvd + 80U, 32768U);      /* Volume space size */
    put_le16(snap, pvd + 128U, 2048U);      /* Logical block size */
}

static void fill_udf_vrs(uint8_t *snap) {
    /* ECMA-167 / OSTA UDF Volume Recognition Sequence at 34816 (sector 17) */
    const size_t bea = 34816U;
    snap[bea + 0U] = 0x00U;
    memcpy(snap + bea + 1U, "BEA01", 5U);
    snap[bea + 6U] = 0x01U;

    const size_t nsr = 34816U + 2048U;
    snap[nsr + 0U] = 0x00U;
    memcpy(snap + nsr + 1U, "NSR02", 5U);
    snap[nsr + 6U] = 0x01U;

    const size_t tea = 34816U + 2U * 2048U;
    snap[tea + 0U] = 0x00U;
    memcpy(snap + tea + 1U, "TEA01", 5U);
    snap[tea + 6U] = 0x01U;
}

static void test_clean_ext4(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    memset(snap, 0, sizeof(snap));
    fill_ext4_sb(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    const uint64_t dev_bytes = 256ULL * 1024ULL * 1024ULL;
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 512U, dev_bytes, &v);

    ASSERT_TRUE(rc == KIRA_PROBE_OK && v.match_mask == KIRA_FS_EXT4 &&
                    v.sector_sz == 512U && v.dev_bytes == dev_bytes &&
                    is_nonzero_hash(v.sb_hash),
                "1. Clean ext4 superblock -> KIRA_PROBE_OK & KIRA_FS_EXT4");
}

static void test_clean_erofs(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    memset(snap, 0, sizeof(snap));
    fill_erofs_sb(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 512U,
                                                   64ULL * 1024ULL * 1024ULL, &v);

    ASSERT_TRUE(rc == KIRA_PROBE_OK && v.match_mask == KIRA_FS_EROFS,
                "2. Clean EROFS superblock -> KIRA_PROBE_OK & KIRA_FS_EROFS");
}

static void test_clean_fat(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    memset(snap, 0, sizeof(snap));
    fill_fat32_bpb(snap, 512U);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 512U,
                                                   64ULL * 1024ULL * 1024ULL, &v);

    ASSERT_TRUE(rc == KIRA_PROBE_OK && v.match_mask == KIRA_FS_FAT,
                "3. Clean FAT32 boot sector -> KIRA_PROBE_OK & KIRA_FS_FAT");
}

static void test_clean_ntfs(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    memset(snap, 0, sizeof(snap));
    fill_ntfs_boot(snap, 512U);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 512U,
                                                   64ULL * 1024ULL * 1024ULL, &v);

    ASSERT_TRUE(rc == KIRA_PROBE_OK && v.match_mask == KIRA_FS_NTFS,
                "4. Clean NTFS boot sector -> KIRA_PROBE_OK & KIRA_FS_NTFS");
}

static void test_clean_iso9660(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    memset(snap, 0, sizeof(snap));
    fill_iso9660_pvd(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 2048U,
                                                   64ULL * 1024ULL * 1024ULL, &v);

    ASSERT_TRUE(rc == KIRA_PROBE_OK && v.match_mask == KIRA_FS_ISO9660,
                "5. Clean ISO9660 PVD -> KIRA_PROBE_OK & KIRA_FS_ISO9660");
}

static void test_polyglot_fat_ext4_conflict(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    memset(snap, 0, sizeof(snap));
    fill_fat32_bpb(snap, 512U);
    fill_ext4_sb(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 512U,
                                                   256ULL * 1024ULL * 1024ULL, &v);

    ASSERT_TRUE(rc == KIRA_PROBE_POLYGLOT_CONFLICT &&
                    (v.match_mask & (KIRA_FS_FAT | KIRA_FS_EXT4)) ==
                        (KIRA_FS_FAT | KIRA_FS_EXT4),
                "6. Polyglot FAT + ext4 snapshot -> KIRA_PROBE_POLYGLOT_CONFLICT");
}

static void test_iso9660_udf_bridge_hybrid(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    static const uint8_t key[32] = {
        0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U,
        0x99U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU, 0x00U,
        0x01U, 0x12U, 0x23U, 0x34U, 0x45U, 0x56U, 0x67U, 0x78U,
        0x89U, 0x9AU, 0xABU, 0xBCU, 0xCDU, 0xDEU, 0xEFU, 0xF0U
    };
    memset(snap, 0, sizeof(snap));
    fill_iso9660_pvd(snap);
    fill_udf_vrs(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 2048U,
                                                   64ULL * 1024ULL * 1024ULL, &v);

    kira_mount_cap_t cap;
    memset(&cap, 0, sizeof(cap));
    kira_probe_rc_t mrc = kira_qprobe_mint_cap(&v, 0x0B00ULL, 1ULL, true, key, &cap);

    ASSERT_TRUE(rc == KIRA_PROBE_OK &&
                    v.match_mask == (KIRA_FS_ISO9660 | KIRA_FS_UDF) &&
                    mrc == KIRA_PROBE_OK &&
                    cap.fs_bit == KIRA_FS_UDF,
                "7. Legitimate ISO9660 + UDF Bridge hybrid -> allowed & resolves to KIRA_FS_UDF");
}

static void test_bad_geometry(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    memset(snap, 0, sizeof(snap));
    fill_ext4_sb(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc_zero = kira_qprobe_eval_snapshot(snap, sizeof(snap), 0U,
                                                        64ULL * 1024ULL * 1024ULL, &v);
    ASSERT_TRUE(rc_zero == KIRA_PROBE_BAD_GEOMETRY,
                "8a. Bad geometry sector_sz=0 -> KIRA_PROBE_BAD_GEOMETRY");

    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc_odd = kira_qprobe_eval_snapshot(snap, sizeof(snap), 513U,
                                                       64ULL * 1024ULL * 1024ULL, &v);
    ASSERT_TRUE(rc_odd == KIRA_PROBE_BAD_GEOMETRY,
                "8b. Bad geometry sector_sz=513 -> KIRA_PROBE_BAD_GEOMETRY");
}

static void test_mount_cap_toctou_and_mac(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    static uint8_t snap_flipped[KIRA_PROBE_SNAP_BYTES];
    static const uint8_t boot_key[32] = {
        0x4BU, 0x69U, 0x72U, 0x61U, 0x51U, 0x50U, 0x72U, 0x6FU,
        0x62U, 0x65U, 0x56U, 0x31U, 0xA5U, 0x5AU, 0xC3U, 0x3CU,
        0x10U, 0x21U, 0x32U, 0x43U, 0x54U, 0x65U, 0x76U, 0x87U,
        0x98U, 0xA9U, 0xBAU, 0xCBU, 0xDCU, 0xEDU, 0xFEU, 0x0FU
    };

    memset(snap, 0, sizeof(snap));
    fill_ext4_sb(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t eval_rc = kira_qprobe_eval_snapshot(snap, sizeof(snap), 512U,
                                                        256ULL * 1024ULL * 1024ULL, &v);
    ASSERT_TRUE(eval_rc == KIRA_PROBE_OK,
                "9a. Pre-mint snapshot evaluation succeeds");

    kira_mount_cap_t cap;
    memset(&cap, 0, sizeof(cap));
    kira_probe_rc_t mint_rc = kira_qprobe_mint_cap(&v, 0x0810ULL, 7ULL, true, boot_key, &cap);
    const uint32_t req_flags =
        KIRA_PROBE_MNT_NOSUID | KIRA_PROBE_MNT_NODEV | KIRA_PROBE_MNT_NOEXEC;
    ASSERT_TRUE(mint_rc == KIRA_PROBE_OK &&
                    (cap.locked_mount_flags & req_flags) == req_flags &&
                    cap.fs_bit == KIRA_FS_EXT4 &&
                    cap.dev_id == 0x0810ULL &&
                    cap.media_gen == 7ULL,
                "9b. Removable mint_cap enforces NOSUID|NODEV|NOEXEC");

    kira_probe_rc_t ver_ok = kira_qprobe_verify_cap(&cap, snap, sizeof(snap), boot_key);
    ASSERT_TRUE(ver_ok == KIRA_PROBE_OK,
                "9c. verify_cap passes on identical snapshot");

    memcpy(snap_flipped, snap, sizeof(snap));
    snap_flipped[1024U] ^= 0x01U;
    kira_probe_rc_t ver_toctou =
        kira_qprobe_verify_cap(&cap, snap_flipped, sizeof(snap_flipped), boot_key);
    ASSERT_TRUE(ver_toctou == KIRA_PROBE_TOCTOU_MISMATCH,
                "9d. verify_cap returns KIRA_PROBE_TOCTOU_MISMATCH on 1-byte flip");

    kira_mount_cap_t tampered = cap;
    tampered.hmac_tag[0] ^= 0xFFU;
    kira_probe_rc_t ver_mac =
        kira_qprobe_verify_cap(&tampered, snap, sizeof(snap), boot_key);
    ASSERT_TRUE(ver_mac == KIRA_PROBE_BAD_MAC,
                "9e. verify_cap returns KIRA_PROBE_BAD_MAC on tampered hmac_tag");
}

static void test_unrecognized_and_selftest(void) {
    static uint8_t zero_snap[KIRA_PROBE_SNAP_BYTES];
    memset(zero_snap, 0, sizeof(zero_snap));

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc = kira_qprobe_eval_snapshot(zero_snap, sizeof(zero_snap), 512U,
                                                   64ULL * 1024ULL * 1024ULL, &v);
    ASSERT_TRUE(rc == KIRA_PROBE_UNRECOGNIZED && v.match_mask == KIRA_FS_NONE,
                "10a. All-zero snapshot -> KIRA_PROBE_UNRECOGNIZED");

    ASSERT_TRUE(kira_qprobe_selftest() == 0,
                "10b. kira_qprobe_selftest() == 0");
}

static void test_truncated_snapshot_rejected(void) {
    static uint8_t snap[KIRA_PROBE_SNAP_BYTES];
    static const uint8_t boot_key[32] = {
        0x4BU, 0x69U, 0x72U, 0x61U, 0x51U, 0x50U, 0x72U, 0x6FU,
        0x62U, 0x65U, 0x56U, 0x31U, 0xA5U, 0x5AU, 0xC3U, 0x3CU,
        0x10U, 0x21U, 0x32U, 0x43U, 0x54U, 0x65U, 0x76U, 0x87U,
        0x98U, 0xA9U, 0xBAU, 0xCBU, 0xDCU, 0xEDU, 0xFEU, 0x0FU
    };

    memset(snap, 0, sizeof(snap));
    fill_ext4_sb(snap);

    kira_probe_verdict_t v;
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc_2k = kira_qprobe_eval_snapshot(snap, 2048U, 512U,
                                                      256ULL * 1024ULL * 1024ULL, &v);
    ASSERT_TRUE(rc_2k == KIRA_PROBE_BAD_GEOMETRY && v.match_mask == KIRA_FS_NONE,
                "11a. Truncated 2048B snapshot -> rejected with KIRA_PROBE_BAD_GEOMETRY");

    memset(&v, 0, sizeof(v));
    kira_probe_rc_t rc_off1 = kira_qprobe_eval_snapshot(snap, KIRA_PROBE_SNAP_BYTES - 1U, 512U,
                                                        256ULL * 1024ULL * 1024ULL, &v);
    ASSERT_TRUE(rc_off1 == KIRA_PROBE_BAD_GEOMETRY && v.match_mask == KIRA_FS_NONE,
                "11b. Truncated (KIRA_PROBE_SNAP_BYTES - 1) snapshot -> rejected with KIRA_PROBE_BAD_GEOMETRY");

    /* Mint a valid cap from a full snapshot, then verify truncated recheck snapshots are rejected */
    memset(&v, 0, sizeof(v));
    kira_probe_rc_t eval_ok = kira_qprobe_eval_snapshot(snap, sizeof(snap), 512U,
                                                        256ULL * 1024ULL * 1024ULL, &v);
    kira_mount_cap_t cap;
    memset(&cap, 0, sizeof(cap));
    kira_probe_rc_t mint_ok = kira_qprobe_mint_cap(&v, 0x0810ULL, 9ULL, true, boot_key, &cap);
    kira_probe_rc_t ver_short_2k = kira_qprobe_verify_cap(&cap, snap, 2048U, boot_key);
    kira_probe_rc_t ver_short_off1 =
        kira_qprobe_verify_cap(&cap, snap, KIRA_PROBE_SNAP_BYTES - 1U, boot_key);
    ASSERT_TRUE(eval_ok == KIRA_PROBE_OK && mint_ok == KIRA_PROBE_OK &&
                    ver_short_2k == KIRA_PROBE_BAD_GEOMETRY &&
                    ver_short_off1 == KIRA_PROBE_BAD_GEOMETRY,
                "11c. verify_cap rejects truncated snapshots (< KIRA_PROBE_SNAP_BYTES) with KIRA_PROBE_BAD_GEOMETRY");
}

int main(void) {
    test_clean_ext4();
    test_clean_erofs();
    test_clean_fat();
    test_clean_ntfs();
    test_clean_iso9660();
    test_polyglot_fat_ext4_conflict();
    test_iso9660_udf_bridge_hybrid();
    test_bad_geometry();
    test_mount_cap_toctou_and_mac();
    test_unrecognized_and_selftest();
    test_truncated_snapshot_rejected();

    printf("test_quorum_probe summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
