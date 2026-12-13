#ifndef KIRA_QUORUM_PROBE_H
#define KIRA_QUORUM_PROBE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_PROBE_SNAP_BYTES     65536U
#define KIRA_PROBE_MNT_NOSUID     (1u << 0)
#define KIRA_PROBE_MNT_NODEV      (1u << 1)
#define KIRA_PROBE_MNT_NOEXEC     (1u << 2)
#define KIRA_PROBE_MNT_RDONLY     (1u << 3)

typedef enum {
    KIRA_FS_NONE    = 0u,
    KIRA_FS_EXT4    = (1u << 0),
    KIRA_FS_FAT     = (1u << 1),
    KIRA_FS_NTFS    = (1u << 2),
    KIRA_FS_ISO9660 = (1u << 3),
    KIRA_FS_EROFS   = (1u << 4),
    KIRA_FS_UDF     = (1u << 5)
} kira_fs_bit_t;

typedef enum {
    KIRA_PROBE_OK = 0,
    KIRA_PROBE_UNRECOGNIZED = 1,
    KIRA_PROBE_POLYGLOT_CONFLICT = 2,
    KIRA_PROBE_BAD_GEOMETRY = 3,
    KIRA_PROBE_TOCTOU_MISMATCH = 4,
    KIRA_PROBE_BAD_MAC = 5
} kira_probe_rc_t;

typedef struct {
    uint32_t match_mask;
    uint32_t csum_ok_mask;
    uint32_t sector_sz;
    uint64_t dev_bytes;
    uint8_t  sb_hash[32];
    char     label[64];
} kira_probe_verdict_t;

typedef struct {
    uint64_t dev_id;
    uint64_t media_gen;
    uint32_t fs_bit;
    uint32_t locked_mount_flags;
    uint8_t  sb_hash[32];
    uint8_t  hmac_tag[32];
} kira_mount_cap_t;

kira_probe_rc_t kira_qprobe_eval_snapshot(const uint8_t *snap, size_t snap_len,
                                          uint32_t sector_sz, uint64_t dev_bytes,
                                          kira_probe_verdict_t *out);
kira_probe_rc_t kira_qprobe_mint_cap(const kira_probe_verdict_t *v, uint64_t dev_id,
                                     uint64_t media_gen, bool removable,
                                     const uint8_t boot_key[32], kira_mount_cap_t *out_cap);
kira_probe_rc_t kira_qprobe_verify_cap(const kira_mount_cap_t *cap,
                                       const uint8_t *lba0_recheck_snap, size_t snap_len,
                                       const uint8_t boot_key[32]);
int kira_qprobe_selftest(void);

/* N69 Kira-MountArk Lease Table (RFC-W30-T1) */
#define KIRA_MARK_MAX_SLOTS        16U
#define KIRA_MARK_QUAR_COOLDOWN_NS (3000000000ULL)

typedef enum {
    KIRA_MARK_FREE        = 0,
    KIRA_MARK_ACTIVE      = 1,
    KIRA_MARK_QUARANTINED = 2
} kira_mark_state_t;

typedef struct {
    uint64_t dev_id, media_gen, lease_epoch, mnt_ns_inode, expires_mono_ns;
    uint32_t locked_flags, fs_bit;
    int32_t mount_fd;
    uint8_t state, removable, pad[2];
    uint8_t sb_hash[32];
    char slot_name[40];
} kira_mount_lease_t;
_Static_assert(sizeof(kira_mount_lease_t) == 128U, "kira_mount_lease_t == 128B");

typedef struct {
    kira_mount_lease_t slots[KIRA_MARK_MAX_SLOTS];
    uint64_t next_epoch;
    int32_t tombstone_fd, media_root_fd;
    uint32_t active_count, quar_count;
} kira_mountark_table_t;

void kira_mark_table_init(kira_mountark_table_t *t, int32_t tombstone_fd, int32_t media_root_fd);
int kira_mark_acquire_lease(kira_mountark_table_t *t, const uint8_t key[32],
                            const kira_mount_cap_t *cap, uint64_t dev_id,
                            uint64_t media_gen, uint64_t mnt_ns,
                            uint64_t now_ns, uint64_t ttl_ns, uint32_t *out_slot);
int kira_mark_quarantine_dev(kira_mountark_table_t *t, uint64_t dev_id, uint64_t now_ns);
int kira_mark_release_lease(kira_mountark_table_t *t, uint32_t slot_idx);
int kira_mountark_w30_selftest(void);

#endif /* KIRA_QUORUM_PROBE_H */
