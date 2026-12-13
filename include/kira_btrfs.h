#ifndef KIRA_BTRFS_H
#define KIRA_BTRFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.1.0 Btrfs Superblock Inspector & Immutable A/B Rootfs Rollback Planner
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Real 4096-byte on-disk Btrfs superblock layout (magic "_BHRfS_M" at 0x40,
 *     csum[32] at 0x00, fsid[16] at 0x20, generation at 0x48, root at 0x50,
 *     total_bytes at 0x70, bytes_used at 0x78, sectorsize at 0x90,
 *     nodesize at 0x94, label[256] at 0x12B)
 *   - Pure-C11 Castagnoli CRC32C (polynomial 0x82F63B78) over [0x20 .. 0x1000)
 *   - Strict superblock builder and parser/validator
 *   - Immutable A/B Rootfs slot state machine with boot-attempt tracking and
 *     automatic rollback after consecutive failed boots
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Btrfs on-disk superblock constants */
#define KIRA_BTRFS_SUPERBLOCK_SIZE      4096U
#define KIRA_BTRFS_PRIMARY_OFFSET       0x10000ULL
#define KIRA_BTRFS_SECONDARY_OFFSET     0x4000000ULL
#define KIRA_BTRFS_TERTIARY_OFFSET      0x4000000000ULL
#define KIRA_BTRFS_MAGIC                "_BHRfS_M"
#define KIRA_BTRFS_MAGIC_LEN            8U
#define KIRA_BTRFS_CSUM_SIZE            32U
#define KIRA_BTRFS_FSID_SIZE            16U
#define KIRA_BTRFS_LABEL_SIZE           256U
#define KIRA_BTRFS_CSUM_TYPE_CRC32C     0U

/* Valid Btrfs geometry limits */
#define KIRA_BTRFS_MIN_SECTORSIZE       4096U
#define KIRA_BTRFS_MAX_SECTORSIZE       65536U
#define KIRA_BTRFS_MIN_NODESIZE         4096U
#define KIRA_BTRFS_MAX_NODESIZE         65536U

/* Exact on-disk Btrfs superblock field offsets (little-endian) */
#define KIRA_BTRFS_OFF_CSUM             0x000U
#define KIRA_BTRFS_OFF_FSID             0x020U
#define KIRA_BTRFS_OFF_BYTENR           0x030U
#define KIRA_BTRFS_OFF_FLAGS            0x038U
#define KIRA_BTRFS_OFF_MAGIC            0x040U
#define KIRA_BTRFS_OFF_GENERATION       0x048U
#define KIRA_BTRFS_OFF_ROOT             0x050U
#define KIRA_BTRFS_OFF_CHUNK_ROOT       0x058U
#define KIRA_BTRFS_OFF_LOG_ROOT         0x060U
#define KIRA_BTRFS_OFF_TOTAL_BYTES      0x070U
#define KIRA_BTRFS_OFF_BYTES_USED       0x078U
#define KIRA_BTRFS_OFF_ROOT_DIR_OBJID   0x080U
#define KIRA_BTRFS_OFF_NUM_DEVICES      0x088U
#define KIRA_BTRFS_OFF_SECTORSIZE       0x090U
#define KIRA_BTRFS_OFF_NODESIZE         0x094U
#define KIRA_BTRFS_OFF_LEAFSIZE         0x098U
#define KIRA_BTRFS_OFF_STRIPESIZE       0x09CU
#define KIRA_BTRFS_OFF_CSUM_TYPE        0x0C4U
#define KIRA_BTRFS_OFF_LABEL            0x12BU

/* A/B Rootfs planner constants */
#define KIRA_BTRFS_SUBVOL_NAME_MAX      64U
#define KIRA_BTRFS_VERSION_MAX          32U
#define KIRA_BTRFS_DEFAULT_MAX_ATTEMPTS 3U

/* Status / error codes */
typedef enum {
    KIRA_BTRFS_OK              =  0,
    KIRA_BTRFS_ERR_ARGS        = -1,
    KIRA_BTRFS_ERR_MAGIC       = -2,
    KIRA_BTRFS_ERR_CSUM        = -3,
    KIRA_BTRFS_ERR_CSUM_TYPE   = -4,
    KIRA_BTRFS_ERR_GEOMETRY    = -5,
    KIRA_BTRFS_ERR_STATE       = -6,
    KIRA_BTRFS_ERR_NO_ROLLBACK = -7
} kira_btrfs_status_t;

/* Parsed representation of a 4096-byte Btrfs superblock */
typedef struct {
    uint8_t  csum[KIRA_BTRFS_CSUM_SIZE];
    uint8_t  fsid[KIRA_BTRFS_FSID_SIZE];
    uint64_t bytenr;
    uint64_t flags;
    uint64_t generation;
    uint64_t root;
    uint64_t chunk_root;
    uint64_t log_root;
    uint64_t total_bytes;
    uint64_t bytes_used;
    uint64_t root_dir_objectid;
    uint64_t num_devices;
    uint32_t sectorsize;
    uint32_t nodesize;
    uint32_t stripesize;
    uint16_t csum_type;
    char     label[KIRA_BTRFS_LABEL_SIZE];
    uint32_t computed_crc32c;
} kira_btrfs_superblock_t;

/* Immutable A/B rootfs slot identifier */
typedef enum {
    KIRA_BTRFS_SLOT_A = 0,
    KIRA_BTRFS_SLOT_B = 1
} kira_btrfs_slot_id_t;

/* Immutable A/B rootfs slot lifecycle state */
typedef enum {
    KIRA_BTRFS_SLOT_EMPTY   = 0,
    KIRA_BTRFS_SLOT_HEALTHY = 1,
    KIRA_BTRFS_SLOT_PENDING = 2,
    KIRA_BTRFS_SLOT_FAILED  = 3
} kira_btrfs_slot_state_t;

/* Metadata for one immutable Btrfs rootfs slot */
typedef struct {
    kira_btrfs_slot_id_t    id;
    kira_btrfs_slot_state_t state;
    char                    subvol[KIRA_BTRFS_SUBVOL_NAME_MAX];
    char                    version[KIRA_BTRFS_VERSION_MAX];
    uint64_t                generation;
    uint64_t                root_bytenr;
    uint8_t                 fsid[KIRA_BTRFS_FSID_SIZE];
    bool                    read_only;
} kira_btrfs_slot_t;

/* Immutable A/B Rootfs rollback planner state machine */
typedef struct {
    kira_btrfs_slot_t    slots[2];
    kira_btrfs_slot_id_t active_slot;
    kira_btrfs_slot_id_t pending_slot;
    bool                 upgrade_pending;
    uint32_t             boot_attempts;
    uint32_t             max_boot_attempts;
    uint32_t             rollback_count;
} kira_btrfs_ab_planner_t;

/*
 * Compute Castagnoli CRC32C (reversed polynomial 0x82F63B78, init 0xFFFFFFFF,
 * final XOR 0xFFFFFFFF) over `data[0 .. len)`.
 * Matches Btrfs on-disk CRC32C checksums and RFC 3720 (iSCSI) test vectors.
 */
uint32_t kira_btrfs_crc32c(const void *data, size_t len);

/*
 * Serialize a validated Btrfs superblock into a 4096-byte on-disk image and
 * compute its Castagnoli CRC32C checksum over bytes [0x20 .. 0x1000).
 *
 * Returns KIRA_BTRFS_OK on success, or a negative kira_btrfs_status_t error.
 */
int kira_btrfs_build_superblock(const kira_btrfs_superblock_t *sb,
                                uint8_t out_buf[KIRA_BTRFS_SUPERBLOCK_SIZE]);

/*
 * Parse and strictly validate a 4096-byte on-disk Btrfs superblock image.
 * Verifies:
 *   - "_BHRfS_M" magic at offset 0x40
 *   - CRC32C checksum type at offset 0xC4 and CRC32C over [0x20 .. 0x1000)
 *   - Power-of-2 sectorsize and nodesize within Btrfs bounds (nodesize >= sectorsize)
 *   - total_bytes > 0, total_bytes % sectorsize == 0, bytes_used <= total_bytes
 *   - num_devices > 0, root != 0
 *   - bytenr matches a standard Btrfs superblock offset (64 KiB, 64 MiB, or 256 GiB)
 *
 * Returns KIRA_BTRFS_OK on success, or a negative kira_btrfs_status_t error.
 */
int kira_btrfs_parse_superblock(const uint8_t raw_buf[KIRA_BTRFS_SUPERBLOCK_SIZE],
                                kira_btrfs_superblock_t *out_sb);

/*
 * Format a 16-byte Btrfs fsid UUID into canonical lowercase hyphenated form
 * ("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", 36 chars + NUL).
 */
int kira_btrfs_format_uuid(const uint8_t fsid[KIRA_BTRFS_FSID_SIZE],
                           char out_str[37]);

/*
 * Initialize an immutable A/B rootfs planner with `initial_slot` marked healthy
 * and read-only. If `max_boot_attempts` is 0, defaults to
 * KIRA_BTRFS_DEFAULT_MAX_ATTEMPTS (3).
 */
int kira_btrfs_ab_init(kira_btrfs_ab_planner_t *planner,
                       kira_btrfs_slot_id_t initial_slot,
                       const kira_btrfs_superblock_t *sb,
                       const char *version,
                       uint32_t max_boot_attempts);

/*
 * Stage an immutable rootfs upgrade into the inactive slot (Slot B if Slot A
 * is active, or Slot A if Slot B is active). Sets the target slot to PENDING,
 * marks it read-only, resets boot_attempts to 0, and sets upgrade_pending = true.
 *
 * Returns KIRA_BTRFS_ERR_STATE if an upgrade is already pending.
 */
int kira_btrfs_ab_plan_upgrade(kira_btrfs_ab_planner_t *planner,
                               const kira_btrfs_superblock_t *target_sb,
                               const char *target_version,
                               kira_btrfs_slot_id_t *out_target_slot);

/*
 * Confirm that the currently booted slot succeeded health verification.
 * If an upgrade was pending, promotes `pending_slot` to `active_slot`, marks
 * it HEALTHY, clears `upgrade_pending`, and resets `boot_attempts` to 0.
 */
int kira_btrfs_ab_mark_boot_ok(kira_btrfs_ab_planner_t *planner);

/*
 * Record a failed boot attempt on a pending upgrade and automatically roll
 * back once `boot_attempts >= max_boot_attempts`.
 *
 * When rollback triggers:
 *   - Marks `pending_slot` as KIRA_BTRFS_SLOT_FAILED
 *   - Clears `upgrade_pending` so next boot returns to the healthy `active_slot`
 *   - Resets `boot_attempts` to 0 and increments `rollback_count`
 *   - Sets `*out_rolled_back = true` (if non-NULL)
 *
 * Returns KIRA_BTRFS_OK on recorded failure or rollback, or
 * KIRA_BTRFS_ERR_NO_ROLLBACK if no upgrade is pending.
 */
int kira_btrfs_ab_auto_rollback(kira_btrfs_ab_planner_t *planner,
                                bool *out_rolled_back);

/*
 * Return the slot that the bootloader should select on the next boot:
 * `pending_slot` while an upgrade is pending, otherwise `active_slot`.
 */
kira_btrfs_slot_id_t kira_btrfs_ab_next_boot_slot(const kira_btrfs_ab_planner_t *planner);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BTRFS_H */
