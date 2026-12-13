/*
 * KiraOS v0.1.0-alpha — N56 Kira-QuorumProbe (RFC-W28-T1) & N69 Kira-MountArk (RFC-W30-T1)
 * Zero-heap simultaneous multi-FS prober, polyglot gate, HMAC-SHA256 mount cap, and lease table.
 */

#include "kira_quorum_probe.h"
#include "kira_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_FS_ALL_MASK    (KIRA_FS_EXT4 | KIRA_FS_FAT | KIRA_FS_NTFS | \
                             KIRA_FS_ISO9660 | KIRA_FS_EROFS | KIRA_FS_UDF)
#define KIRA_FS_BRIDGE_MASK (KIRA_FS_ISO9660 | KIRA_FS_UDF)
#define KIRA_CAP_MAC_MSG_LEN 56U

static inline uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t popcount32(uint32_t x) {
    uint32_t c = 0u;
    while (x != 0u) { x &= (x - 1u); c++; }
    return c;
}

static bool valid_geometry(uint32_t sector_sz, uint64_t dev_bytes) {
    return sector_sz >= 512U && sector_sz <= 4096U &&
           (sector_sz & (sector_sz - 1U)) == 0U &&
           dev_bytes >= (uint64_t)KIRA_PROBE_SNAP_BYTES;
}

/* Castagnoli CRC32C (un-inverted final form matching Linux ext4/erofs crc32c(~0u, ...)) */
static uint32_t crc32c_raw(uint32_t crc, const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0x82F63B78U & mask);
        }
    }
    return crc;
}

static void copy_label(char dst[64], const uint8_t *src, size_t len) {
    if (dst[0] != '\0') return;
    size_t n = len < 63U ? len : 63U, out_len = 0U;
    for (size_t i = 0; i < n && src[i] != 0U; i++) {
        dst[out_len++] = (src[i] >= 0x20U && src[i] <= 0x7EU) ? (char)src[i] : '_';
    }
    while (out_len > 0U && dst[out_len - 1U] == ' ') out_len--;
    dst[out_len] = '\0';
}

static bool probe_ext4(const uint8_t *snap, size_t snap_len, bool *csum_ok, char label[64]) {
    if (snap_len < 1024U + 58U || rd_le16(snap + 1024U + 56U) != 0xEF53U) return false;
    if (snap_len >= 1024U + 136U) copy_label(label, snap + 1024U + 120U, 16U);
    if (snap_len >= 1024U + 1024U && (rd_le32(snap + 1024U + 100U) & 0x0400U) != 0U) {
        if (crc32c_raw(0xFFFFFFFFU, snap + 1024U, 1020U) == rd_le32(snap + 1024U + 1020U)) {
            *csum_ok = true;
        }
    }
    return true;
}

static bool probe_fat(const uint8_t *snap, size_t snap_len, uint32_t sector_sz, char label[64]) {
    if (snap_len < 512U) return false;
    if ((snap[0] != 0xEBU && snap[0] != 0xE9U) || snap[510] != 0x55U || snap[511] != 0xAAU) return false;
    if ((uint32_t)rd_le16(snap + 11U) != sector_sz) return false;
    if (rd_le16(snap + 19U) == 0U && rd_le32(snap + 32U) == 0U) return false;
    if (snap[66] == 0x29U) copy_label(label, snap + 71U, 11U);
    else if (snap[38] == 0x29U) copy_label(label, snap + 43U, 11U);
    return true;
}

static bool probe_ntfs(const uint8_t *snap, size_t snap_len, uint32_t sector_sz, uint64_t dev_bytes) {
    if (snap_len < 512U || memcmp(snap + 3U, "NTFS    ", 8U) != 0) return false;
    uint16_t bps = rd_le16(snap + 11U);
    uint8_t spc = snap[13];
    if ((uint32_t)bps != sector_sz || spc == 0U) return false;
    uint64_t cluster_bytes = (uint64_t)bps * (uint64_t)spc;
    uint64_t tot_sectors = rd_le64(snap + 40U);
    if (tot_sectors > 0U && tot_sectors > (UINT64_MAX / (uint64_t)bps)) return false;
    uint64_t mft_lcn = rd_le64(snap + 48U);
    if (mft_lcn > (UINT64_MAX / cluster_bytes)) return false;
    return (mft_lcn * cluster_bytes) < dev_bytes;
}

static bool probe_iso9660(const uint8_t *snap, size_t snap_len, char label[64]) {
    if (snap_len < 32768U + 6U || memcmp(snap + 32768U, "\x01" "CD001", 6U) != 0) return false;
    if (snap_len >= 32768U + 72U) copy_label(label, snap + 32768U + 40U, 32U);
    return true;
}

static bool probe_erofs(const uint8_t *snap, size_t snap_len, bool *csum_ok, char label[64]) {
    if (snap_len < 1024U + 4U || rd_le32(snap + 1024U) != 0xE0F5E1E2U) return false;
    if (snap_len >= 1024U + 64U) copy_label(label, snap + 1024U + 48U, 16U);
    if (snap_len >= 1024U + 128U && (rd_le32(snap + 1024U + 8U) & 0x1U) != 0U) {
        static const uint8_t zero4[4] = {0, 0, 0, 0};
        uint32_t crc = crc32c_raw(0xFFFFFFFFU, snap + 1024U, 4U);
        crc = crc32c_raw(crc, zero4, 4U);
        crc = crc32c_raw(crc, snap + 1024U + 8U, 120U);
        if (crc == rd_le32(snap + 1024U + 4U)) *csum_ok = true;
    }
    return true;
}

static bool match_udf_at(const uint8_t *snap, size_t snap_len, size_t off) {
    static const char *const sigs[3] = { "BEA01", "NSR02", "NSR03" };
    for (size_t i = 0; i < 3U; i++) {
        if (snap_len >= off + 5U && memcmp(snap + off, sigs[i], 5U) == 0) return true;
        if (snap_len >= off + 6U && snap[off] == 0x00U &&
            memcmp(snap + off + 1U, sigs[i], 5U) == 0) return true;
    }
    return false;
}

static bool probe_udf(const uint8_t *snap, size_t snap_len) {
    return match_udf_at(snap, snap_len, 32768U) || match_udf_at(snap, snap_len, 34816U);
}

static void serialize_cap_msg(const kira_mount_cap_t *cap, uint8_t msg[KIRA_CAP_MAC_MSG_LEN]) {
    wr_le64(msg + 0U, cap->dev_id);
    wr_le64(msg + 8U, cap->media_gen);
    wr_le32(msg + 16U, cap->fs_bit);
    wr_le32(msg + 20U, cap->locked_mount_flags);
    memcpy(msg + 24U, cap->sb_hash, 32U);
}

kira_probe_rc_t kira_qprobe_eval_snapshot(const uint8_t *snap, size_t snap_len,
                                          uint32_t sector_sz, uint64_t dev_bytes,
                                          kira_probe_verdict_t *out) {
    if (!snap || !out) return KIRA_PROBE_BAD_GEOMETRY;
    memset(out, 0, sizeof(*out));
    if (!valid_geometry(sector_sz, dev_bytes) || snap_len < KIRA_PROBE_SNAP_BYTES) return KIRA_PROBE_BAD_GEOMETRY;

    out->sector_sz = sector_sz;
    out->dev_bytes = dev_bytes;
    kira_sha256(snap, snap_len, out->sb_hash);

    bool ext4_csum = false, erofs_csum = false;
    if (probe_ext4(snap, snap_len, &ext4_csum, out->label)) {
        out->match_mask |= KIRA_FS_EXT4;
        if (ext4_csum) out->csum_ok_mask |= KIRA_FS_EXT4;
    }
    if (probe_fat(snap, snap_len, sector_sz, out->label)) out->match_mask |= KIRA_FS_FAT;
    if (probe_ntfs(snap, snap_len, sector_sz, dev_bytes)) out->match_mask |= KIRA_FS_NTFS;
    if (probe_iso9660(snap, snap_len, out->label)) out->match_mask |= KIRA_FS_ISO9660;
    if (probe_erofs(snap, snap_len, &erofs_csum, out->label)) {
        out->match_mask |= KIRA_FS_EROFS;
        if (erofs_csum) out->csum_ok_mask |= KIRA_FS_EROFS;
    }
    if (probe_udf(snap, snap_len)) out->match_mask |= KIRA_FS_UDF;

    uint32_t matches = popcount32(out->match_mask);
    if (matches == 0U) return KIRA_PROBE_UNRECOGNIZED;
    if (out->match_mask == KIRA_FS_BRIDGE_MASK) return KIRA_PROBE_OK;
    return (matches > 1U) ? KIRA_PROBE_POLYGLOT_CONFLICT : KIRA_PROBE_OK;
}

kira_probe_rc_t kira_qprobe_mint_cap(const kira_probe_verdict_t *v, uint64_t dev_id,
                                     uint64_t media_gen, bool removable,
                                     const uint8_t boot_key[32], kira_mount_cap_t *out_cap) {
    if (!v || !boot_key || !out_cap) return KIRA_PROBE_BAD_GEOMETRY;
    memset(out_cap, 0, sizeof(*out_cap));
    if (!valid_geometry(v->sector_sz, v->dev_bytes)) return KIRA_PROBE_BAD_GEOMETRY;

    uint32_t fs_bit = KIRA_FS_NONE;
    if (v->match_mask == 0U) return KIRA_PROBE_UNRECOGNIZED;
    if (v->match_mask == KIRA_FS_BRIDGE_MASK) {
        fs_bit = KIRA_FS_UDF;
    } else if (popcount32(v->match_mask) == 1U &&
               (v->match_mask & KIRA_FS_ALL_MASK) == v->match_mask) {
        fs_bit = v->match_mask;
    } else {
        return KIRA_PROBE_POLYGLOT_CONFLICT;
    }

    uint32_t flags = 0U;
    if (removable) {
        flags |= KIRA_PROBE_MNT_NOSUID | KIRA_PROBE_MNT_NODEV | KIRA_PROBE_MNT_NOEXEC;
        if ((v->csum_ok_mask & fs_bit) == 0U) flags |= KIRA_PROBE_MNT_RDONLY;
    }

    out_cap->dev_id = dev_id;
    out_cap->media_gen = media_gen;
    out_cap->fs_bit = fs_bit;
    out_cap->locked_mount_flags = flags;
    memcpy(out_cap->sb_hash, v->sb_hash, 32U);

    uint8_t msg[KIRA_CAP_MAC_MSG_LEN];
    serialize_cap_msg(out_cap, msg);
    kira_hmac_sha256(boot_key, 32U, msg, sizeof(msg), out_cap->hmac_tag);
    kira_secure_zero(msg, sizeof(msg));
    return KIRA_PROBE_OK;
}

kira_probe_rc_t kira_qprobe_verify_cap(const kira_mount_cap_t *cap,
                                       const uint8_t *lba0_recheck_snap, size_t snap_len,
                                       const uint8_t boot_key[32]) {
    if (!cap || !lba0_recheck_snap || !boot_key || snap_len < KIRA_PROBE_SNAP_BYTES) return KIRA_PROBE_BAD_GEOMETRY;

    uint8_t msg[KIRA_CAP_MAC_MSG_LEN];
    serialize_cap_msg(cap, msg);
    int mac_rc = kira_hmac_sha256_verify(boot_key, 32U, msg, sizeof(msg), cap->hmac_tag);
    kira_secure_zero(msg, sizeof(msg));
    if (mac_rc != 0) return KIRA_PROBE_BAD_MAC;

    uint8_t recheck_hash[32];
    kira_sha256(lba0_recheck_snap, snap_len, recheck_hash);
    int hash_diff = kira_ct_memcmp(recheck_hash, cap->sb_hash, 32U);
    kira_secure_zero(recheck_hash, sizeof(recheck_hash));
    return (hash_diff != 0) ? KIRA_PROBE_TOCTOU_MISMATCH : KIRA_PROBE_OK;
}

int kira_qprobe_selftest(void) {
    uint8_t *buf = (uint8_t *)calloc(1U, KIRA_PROBE_SNAP_BYTES);
    if (!buf) return -1;

    int rc = 0;
    uint8_t key[32];
    for (size_t i = 0; i < 32U; i++) key[i] = (uint8_t)(0xA5U ^ (uint8_t)i);

    kira_probe_verdict_t v;
    kira_mount_cap_t cap;

    /* 1. Geometry & unrecognized checks */
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 300U, 1048576ULL, &v) != KIRA_PROBE_BAD_GEOMETRY) { rc = -1; goto out; }
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 8192U, 1048576ULL, &v) != KIRA_PROBE_BAD_GEOMETRY) { rc = -2; goto out; }
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 512U, 4096ULL, &v) != KIRA_PROBE_BAD_GEOMETRY) { rc = -3; goto out; }
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 512U, 1048576ULL, &v) != KIRA_PROBE_UNRECOGNIZED) { rc = -4; goto out; }

    /* 2. Valid ext4 with verified CRC32C + removable cap + verify */
    buf[1024U + 56U] = 0x53U; buf[1024U + 57U] = 0xEFU;
    wr_le32(buf + 1024U + 100U, 0x0400U);
    memcpy(buf + 1024U + 120U, "KIRA_ROOT", 9U);
    wr_le32(buf + 1024U + 1020U, crc32c_raw(0xFFFFFFFFU, buf + 1024U, 1020U));
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 512U, 1048576ULL, &v) != KIRA_PROBE_OK) { rc = -5; goto out; }
    if (v.match_mask != KIRA_FS_EXT4 || (v.csum_ok_mask & KIRA_FS_EXT4) == 0U) { rc = -6; goto out; }
    if (kira_qprobe_mint_cap(&v, 7ULL, 1ULL, true, key, &cap) != KIRA_PROBE_OK) { rc = -7; goto out; }
    if (cap.locked_mount_flags != (KIRA_PROBE_MNT_NOSUID | KIRA_PROBE_MNT_NODEV | KIRA_PROBE_MNT_NOEXEC)) { rc = -8; goto out; }
    if (kira_qprobe_verify_cap(&cap, buf, KIRA_PROBE_SNAP_BYTES, key) != KIRA_PROBE_OK) { rc = -9; goto out; }

    /* 3. TOCTOU mismatch & MAC tamper */
    buf[0] ^= 0x01U;
    if (kira_qprobe_verify_cap(&cap, buf, KIRA_PROBE_SNAP_BYTES, key) != KIRA_PROBE_TOCTOU_MISMATCH) { rc = -10; goto out; }
    buf[0] ^= 0x01U;
    cap.locked_mount_flags ^= KIRA_PROBE_MNT_NOEXEC;
    if (kira_qprobe_verify_cap(&cap, buf, KIRA_PROBE_SNAP_BYTES, key) != KIRA_PROBE_BAD_MAC) { rc = -11; goto out; }

    /* 4. Polyglot conflict (ext4 + FAT) */
    buf[0] = 0xEBU; buf[11] = 0x00U; buf[12] = 0x02U;
    buf[19] = 0x00U; buf[20] = 0x08U; buf[510] = 0x55U; buf[511] = 0xAAU;
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 512U, 1048576ULL, &v) != KIRA_PROBE_POLYGLOT_CONFLICT) { rc = -12; goto out; }

    /* 5. ISO9660 + UDF Bridge allowlist -> resolves to UDF + removable RDONLY */
    memset(buf, 0, KIRA_PROBE_SNAP_BYTES);
    memcpy(buf + 32768U, "\x01" "CD001", 6U);
    memcpy(buf + 34816U + 1U, "NSR02", 5U);
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 2048U, 1048576ULL, &v) != KIRA_PROBE_OK) { rc = -13; goto out; }
    if (v.match_mask != KIRA_FS_BRIDGE_MASK) { rc = -14; goto out; }
    if (kira_qprobe_mint_cap(&v, 9ULL, 2ULL, true, key, &cap) != KIRA_PROBE_OK) { rc = -15; goto out; }
    if (cap.fs_bit != KIRA_FS_UDF || (cap.locked_mount_flags & KIRA_PROBE_MNT_RDONLY) == 0U) { rc = -16; goto out; }

    /* 6. NTFS valid & MFT LCN overflow rejection */
    memset(buf, 0, KIRA_PROBE_SNAP_BYTES);
    memcpy(buf + 3U, "NTFS    ", 8U);
    buf[11] = 0x00U; buf[12] = 0x02U; buf[13] = 8U;
    wr_le64(buf + 48U, 4ULL);
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 512U, 1048576ULL, &v) != KIRA_PROBE_OK) { rc = -17; goto out; }
    if (v.match_mask != KIRA_FS_NTFS) { rc = -18; goto out; }
    wr_le64(buf + 48U, UINT64_MAX);
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 512U, 1048576ULL, &v) != KIRA_PROBE_UNRECOGNIZED) { rc = -19; goto out; }

    /* 7. EROFS detection */
    memset(buf, 0, KIRA_PROBE_SNAP_BYTES);
    wr_le32(buf + 1024U, 0xE0F5E1E2U);
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 4096U, 1048576ULL, &v) != KIRA_PROBE_OK) { rc = -20; goto out; }
    if (v.match_mask != KIRA_FS_EROFS) { rc = -21; goto out; }

    /* 8. Truncated snapshot rejection (< KIRA_PROBE_SNAP_BYTES) */
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES - 1U, 4096U, 1048576ULL, &v) != KIRA_PROBE_BAD_GEOMETRY) { rc = -22; goto out; }
    if (kira_qprobe_verify_cap(&cap, buf, KIRA_PROBE_SNAP_BYTES - 1U, key) != KIRA_PROBE_BAD_GEOMETRY) { rc = -23; goto out; }

out:
    free(buf);
    return rc;
}

/* ======================== N69 Kira-MountArk Lease Table ======================== */

static const char *mark_fs_tag(uint32_t fs_bit) {
    switch (fs_bit) {
        case KIRA_FS_EXT4:    return "ext4";
        case KIRA_FS_FAT:     return "fat";
        case KIRA_FS_NTFS:    return "ntfs";
        case KIRA_FS_ISO9660: return "iso9660";
        case KIRA_FS_EROFS:   return "erofs";
        case KIRA_FS_UDF:     return "udf";
        default:              return NULL;
    }
}

static uint64_t mark_add_sat(uint64_t a, uint64_t b) {
    return (b > UINT64_MAX - a) ? UINT64_MAX : (a + b);
}

void kira_mark_table_init(kira_mountark_table_t *t, int32_t tombstone_fd, int32_t media_root_fd) {
    if (!t) return;
    memset(t, 0, sizeof(*t));
    t->next_epoch = 1ULL;
    t->tombstone_fd = tombstone_fd;
    t->media_root_fd = media_root_fd;
    for (uint32_t i = 0; i < KIRA_MARK_MAX_SLOTS; i++) {
        t->slots[i].mount_fd = -1;
        t->slots[i].state = KIRA_MARK_FREE;
    }
}

int kira_mark_acquire_lease(kira_mountark_table_t *t, const uint8_t key[32],
                            const kira_mount_cap_t *cap, uint64_t dev_id,
                            uint64_t media_gen, uint64_t mnt_ns,
                            uint64_t now_ns, uint64_t ttl_ns, uint32_t *out_slot) {
    if (!t || !key || !cap || !out_slot) return -1;
    if (cap->dev_id != dev_id || cap->media_gen != media_gen) return -2;

    /* Reject polyglot / multi-bit / unrecognized fs_bit */
    const char *fs_tag = mark_fs_tag(cap->fs_bit);
    if (!fs_tag || popcount32(cap->fs_bit) != 1U || (cap->fs_bit & KIRA_FS_ALL_MASK) != cap->fs_bit) {
        return -3;
    }

    /* Verify mount capability via quorum HMAC-SHA256 */
    uint8_t msg[KIRA_CAP_MAC_MSG_LEN];
    serialize_cap_msg(cap, msg);
    int mac_rc = kira_hmac_sha256_verify(key, 32U, msg, sizeof(msg), cap->hmac_tag);
    kira_secure_zero(msg, sizeof(msg));
    if (mac_rc != 0) return -4;

    /* Reap expired quarantines, enforce 3 s cooldown on recently ejected dev_id, find free slot */
    uint32_t free_idx = KIRA_MARK_MAX_SLOTS;
    for (uint32_t i = 0; i < KIRA_MARK_MAX_SLOTS; i++) {
        kira_mount_lease_t *s = &t->slots[i];
        if (s->state == KIRA_MARK_QUARANTINED) {
            if (now_ns >= s->expires_mono_ns) {
                memset(s, 0, sizeof(*s));
                s->mount_fd = -1;
                s->state = KIRA_MARK_FREE;
                if (t->quar_count > 0U) t->quar_count--;
            } else if (s->dev_id == dev_id) {
                return -5;
            }
        }
        if (s->state == KIRA_MARK_FREE && free_idx == KIRA_MARK_MAX_SLOTS) {
            free_idx = i;
        }
    }
    if (free_idx >= KIRA_MARK_MAX_SLOTS) return -6;

    uint64_t epoch = t->next_epoch++;
    if (t->next_epoch == 0ULL) t->next_epoch = 1ULL;

    kira_mount_lease_t *dst = &t->slots[free_idx];
    memset(dst, 0, sizeof(*dst));
    dst->dev_id = dev_id;
    dst->media_gen = media_gen;
    dst->lease_epoch = epoch;
    dst->mnt_ns_inode = mnt_ns;
    dst->expires_mono_ns = mark_add_sat(now_ns, ttl_ns);
    dst->locked_flags = cap->locked_mount_flags;
    dst->fs_bit = cap->fs_bit;
    dst->mount_fd = -1;
    dst->state = KIRA_MARK_ACTIVE;
    dst->removable = ((cap->locked_mount_flags &
                       (KIRA_PROBE_MNT_NOSUID | KIRA_PROBE_MNT_NODEV | KIRA_PROBE_MNT_NOEXEC)) != 0U)
                         ? 1U : 0U;
    memcpy(dst->sb_hash, cap->sb_hash, 32U);
    snprintf(dst->slot_name, sizeof(dst->slot_name), "%s-%02x%02x%02x%02x-%llu",
             fs_tag, cap->sb_hash[0], cap->sb_hash[1], cap->sb_hash[2], cap->sb_hash[3],
             (unsigned long long)epoch);

    t->active_count++;
    *out_slot = free_idx;
    return 0;
}

int kira_mark_quarantine_dev(kira_mountark_table_t *t, uint64_t dev_id, uint64_t now_ns) {
    if (!t) return -1;
    for (uint32_t i = 0; i < KIRA_MARK_MAX_SLOTS; i++) {
        kira_mount_lease_t *s = &t->slots[i];
        if (s->state == KIRA_MARK_ACTIVE && s->dev_id == dev_id) {
            s->state = KIRA_MARK_QUARANTINED;
            s->expires_mono_ns = mark_add_sat(now_ns, KIRA_MARK_QUAR_COOLDOWN_NS);
            s->mount_fd = -1;
            if (t->active_count > 0U) t->active_count--;
            t->quar_count++;
        }
    }
    return 0;
}

int kira_mark_release_lease(kira_mountark_table_t *t, uint32_t slot_idx) {
    if (!t || slot_idx >= KIRA_MARK_MAX_SLOTS) return -1;
    kira_mount_lease_t *s = &t->slots[slot_idx];
    if (s->state == KIRA_MARK_FREE) return -2;
    if (s->state == KIRA_MARK_ACTIVE && t->active_count > 0U) t->active_count--;
    else if (s->state == KIRA_MARK_QUARANTINED && t->quar_count > 0U) t->quar_count--;
    memset(s, 0, sizeof(*s));
    s->mount_fd = -1;
    s->state = KIRA_MARK_FREE;
    return 0;
}

int kira_mountark_w30_selftest(void) {
    uint8_t *buf = (uint8_t *)calloc(1U, KIRA_PROBE_SNAP_BYTES);
    if (!buf) return -1;

    int rc = 0;
    uint8_t key[32];
    for (size_t i = 0; i < 32U; i++) key[i] = (uint8_t)(0x5AU ^ (uint8_t)i);

    buf[1024U + 56U] = 0x53U; buf[1024U + 57U] = 0xEFU;
    wr_le32(buf + 1024U + 100U, 0x0400U);
    wr_le32(buf + 1024U + 1020U, crc32c_raw(0xFFFFFFFFU, buf + 1024U, 1020U));

    kira_probe_verdict_t v;
    kira_mount_cap_t cap1, cap2, bad_cap;
    if (kira_qprobe_eval_snapshot(buf, KIRA_PROBE_SNAP_BYTES, 512U, 1048576ULL, &v) != KIRA_PROBE_OK) { rc = -1; goto out; }
    if (kira_qprobe_mint_cap(&v, 7ULL, 1ULL, true, key, &cap1) != KIRA_PROBE_OK) { rc = -2; goto out; }
    if (kira_qprobe_mint_cap(&v, 8ULL, 1ULL, true, key, &cap2) != KIRA_PROBE_OK) { rc = -3; goto out; }

    kira_mountark_table_t tbl;
    kira_mark_table_init(&tbl, 10, 11);
    if (tbl.next_epoch != 1ULL || tbl.tombstone_fd != 10 || tbl.media_root_fd != 11) { rc = -4; goto out; }

    /* 1. Acquire two cloned-USB leases -> unique monotonic slot_names */
    uint32_t s0 = 99U, s1 = 99U, s2 = 99U;
    if (kira_mark_acquire_lease(&tbl, key, &cap1, 7ULL, 1ULL, 4026531840ULL, 1000ULL, 60000ULL, &s0) != 0) { rc = -5; goto out; }
    if (kira_mark_acquire_lease(&tbl, key, &cap2, 8ULL, 1ULL, 4026531840ULL, 1000ULL, 60000ULL, &s1) != 0) { rc = -6; goto out; }
    if (tbl.active_count != 2U || tbl.slots[s0].lease_epoch != 1ULL || tbl.slots[s1].lease_epoch != 2ULL) { rc = -7; goto out; }
    if (strncmp(tbl.slots[s0].slot_name, "ext4-", 5U) != 0 ||
        strcmp(tbl.slots[s0].slot_name, tbl.slots[s1].slot_name) == 0) { rc = -8; goto out; }

    /* 2. Reject forged HMAC and polyglot multi-bit fs_bit */
    bad_cap = cap1;
    bad_cap.hmac_tag[0] ^= 0xFFU;
    if (kira_mark_acquire_lease(&tbl, key, &bad_cap, 7ULL, 1ULL, 1ULL, 1000ULL, 1000ULL, &s2) >= 0) { rc = -9; goto out; }
    bad_cap = cap1;
    bad_cap.fs_bit = KIRA_FS_EXT4 | KIRA_FS_FAT;
    if (kira_mark_acquire_lease(&tbl, key, &bad_cap, 7ULL, 1ULL, 1ULL, 1000ULL, 1000ULL, &s2) >= 0) { rc = -10; goto out; }

    /* 3. Quarantine dev 7 + enforce 3 s cooldown + allow re-acquire after expiry */
    if (kira_mark_quarantine_dev(&tbl, 7ULL, 1000000000ULL) != 0) { rc = -11; goto out; }
    if (tbl.active_count != 1U || tbl.quar_count != 1U || tbl.slots[s0].state != KIRA_MARK_QUARANTINED) { rc = -12; goto out; }
    if (kira_mark_acquire_lease(&tbl, key, &cap1, 7ULL, 1ULL, 1ULL, 3999999999ULL, 60000ULL, &s2) >= 0) { rc = -13; goto out; }
    if (kira_mark_acquire_lease(&tbl, key, &cap1, 7ULL, 1ULL, 1ULL, 4000000000ULL, 60000ULL, &s2) != 0) { rc = -14; goto out; }
    if (tbl.quar_count != 0U || tbl.active_count != 2U || tbl.slots[s2].lease_epoch != 3ULL) { rc = -15; goto out; }

    /* 4. Release lease + reject double release / OOB */
    if (kira_mark_release_lease(&tbl, s1) != 0 || tbl.active_count != 1U) { rc = -16; goto out; }
    if (kira_mark_release_lease(&tbl, s1) >= 0 || kira_mark_release_lease(&tbl, KIRA_MARK_MAX_SLOTS) >= 0) { rc = -17; goto out; }

out:
    free(buf);
    return rc;
}
