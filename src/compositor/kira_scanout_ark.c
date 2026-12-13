#include "kira_scanout_ark.h"

#include <errno.h>
#include <string.h>

/* Castagnoli reflected CRC-32C polynomial */
#define KIRA_ARK_CRC32C_POLY 0x82F63B78U

uint64_t kira_ark_crc32c(const void *data, size_t len) {
    if (data == NULL && len > 0U) {
        return 0U;
    }

    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;

    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)bytes[i];
        for (unsigned int bit = 0U; bit < 8U; bit++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (KIRA_ARK_CRC32C_POLY & mask);
        }
    }

    return (uint64_t)(~crc);
}

int kira_ark_lkg_save(kira_ark_lkg_blueprint_t *bp,
                      uint32_t crtc,
                      uint32_t plane,
                      uint32_t conn,
                      uint32_t w,
                      uint32_t h,
                      uint32_t refresh_mhz,
                      uint32_t fmt,
                      uint64_t mod,
                      const uint8_t *blob,
                      size_t blob_len) {
    if (bp == NULL || w == 0U || h == 0U || refresh_mhz == 0U) {
        return -EINVAL;
    }
    if (blob_len > sizeof(bp->mode_blob) || (blob == NULL && blob_len > 0U)) {
        return -EINVAL;
    }

    memset(bp, 0, sizeof(*bp));
    bp->magic = KIRA_ARK_LKG_MAGIC;
    bp->crtc_id = crtc;
    bp->plane_id = plane;
    bp->connector_id = conn;
    bp->width = w;
    bp->height = h;
    bp->refresh_mhz = refresh_mhz;
    bp->fb_format = fmt;
    bp->fb_modifier = mod;
    if (blob != NULL && blob_len > 0U) {
        memcpy(bp->mode_blob, blob, blob_len);
    }
    bp->valid = 1U;
    bp->mode_crc32c = 0U;
    bp->mode_crc32c = kira_ark_crc32c(bp, sizeof(*bp));
    return 0;
}

bool kira_ark_lkg_verify(const kira_ark_lkg_blueprint_t *bp) {
    if (bp == NULL || bp->magic != KIRA_ARK_LKG_MAGIC || bp->valid != 1U) {
        return false;
    }
    if (bp->width == 0U || bp->height == 0U || bp->refresh_mhz == 0U) {
        return false;
    }

    kira_ark_lkg_blueprint_t tmp = *bp;
    tmp.mode_crc32c = 0U;
    return kira_ark_crc32c(&tmp, sizeof(tmp)) == bp->mode_crc32c;
}

int kira_ark_poll_fence_lease(kira_ark_fence_lease_t *lease,
                              bool signaled,
                              uint64_t now_ms) {
    if (lease == NULL) {
        return -EINVAL;
    }
    if (lease->quarantined) {
        return -ETIMEDOUT;
    }
    if (signaled) {
        lease->strikes = 0U;
        return 0;
    }
    if (now_ms >= lease->deadline_mono_ms) {
        if (lease->strikes < KIRA_ARK_MAX_STRIKES) {
            lease->strikes++;
        }
        if (lease->strikes >= KIRA_ARK_MAX_STRIKES) {
            lease->quarantined = true;
            return -ETIMEDOUT;
        }
    }
    return 0;
}

int kira_ark_enter_survival(kira_ark_mode_t *mode,
                            const kira_slock_ctx_t *slock,
                            bool *blank_only) {
    if (mode == NULL || blank_only == NULL) {
        return -EINVAL;
    }

    *mode = KIRA_ARK_CPU_SURVIVAL;
    *blank_only = (slock == NULL || slock->state != KIRA_SLOCK_UNLOCKED);
    return 0;
}

int kira_ark_record_wedge_event(uint64_t reset_ring[3],
                                uint8_t *ring_len,
                                uint64_t now_ms,
                                kira_ark_mode_t *mode) {
    if (reset_ring == NULL || ring_len == NULL || mode == NULL) {
        return -EINVAL;
    }

    uint8_t cur_len = *ring_len;
    if (cur_len > KIRA_ARK_MAX_RESETS_WINDOW) {
        cur_len = KIRA_ARK_MAX_RESETS_WINDOW;
    }

    uint8_t kept = 0U;
    for (uint8_t i = 0U; i < cur_len; i++) {
        uint64_t ts = reset_ring[i];
        bool in_window = (now_ms < ts) ||
                         ((now_ms - ts) <= (uint64_t)KIRA_ARK_WEDGE_WINDOW_MS);
        if (in_window) {
            reset_ring[kept++] = ts;
        }
    }

    if (kept >= KIRA_ARK_MAX_RESETS_WINDOW) {
        reset_ring[0] = reset_ring[1];
        reset_ring[1] = reset_ring[2];
        reset_ring[2] = now_ms;
        *ring_len = KIRA_ARK_MAX_RESETS_WINDOW;
        *mode = KIRA_ARK_PINNED_SW;
        return 1;
    }

    reset_ring[kept++] = now_ms;
    *ring_len = kept;
    return 0;
}

int kira_scanout_ark_selftest(void) {
    /* 1. CRC-32C canonical test vector ("123456789" -> 0xE3069283) */
    const uint8_t tv[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    if (kira_ark_crc32c(tv, sizeof(tv)) != 0xE3069283ULL) {
        return -1;
    }
    if (kira_ark_crc32c(NULL, 0U) != 0ULL) {
        return -2;
    }

    /* 2. LKG blueprint save, verify, and tamper detection */
    kira_ark_lkg_blueprint_t bp;
    const uint8_t blob[8] = {0x10U, 0x20U, 0x30U, 0x40U, 0x50U, 0x60U, 0x70U, 0x80U};
    if (kira_ark_lkg_save(&bp, 42U, 55U, 7U, 1920U, 1080U, 60000U,
                          0x34325258U, 0ULL, blob, sizeof(blob)) != 0) {
        return -3;
    }
    if (!kira_ark_lkg_verify(&bp)) {
        return -4;
    }
    bp.mode_blob[0] ^= 0x01U;
    if (kira_ark_lkg_verify(&bp)) {
        return -5;
    }
    bp.mode_blob[0] ^= 0x01U;
    bp.width = 1280U;
    if (kira_ark_lkg_verify(&bp)) {
        return -6;
    }

    /* 3. Fence lease polling & 3-strike quarantine */
    kira_ark_fence_lease_t lease = {
        .surface_id = 1U,
        .client_pidfd = -1,
        .syncobj_handle = 9U,
        .deadline_mono_ms = 1000ULL,
        .strikes = 0U,
        .is_gaming = false,
        .quarantined = false
    };
    if (kira_ark_poll_fence_lease(&lease, false, 999ULL) != 0 || lease.strikes != 0U) {
        return -7;
    }
    if (kira_ark_poll_fence_lease(&lease, false, 1000ULL) != 0 || lease.strikes != 1U) {
        return -8;
    }
    if (kira_ark_poll_fence_lease(&lease, true, 1050ULL) != 0 || lease.strikes != 0U) {
        return -9;
    }
    if (kira_ark_poll_fence_lease(&lease, false, 1000ULL) != 0 || lease.strikes != 1U) {
        return -10;
    }
    if (kira_ark_poll_fence_lease(&lease, false, 1250ULL) != 0 || lease.strikes != 2U) {
        return -11;
    }
    if (kira_ark_poll_fence_lease(&lease, false, 1500ULL) != -ETIMEDOUT ||
        !lease.quarantined || lease.strikes != KIRA_ARK_MAX_STRIKES) {
        return -12;
    }

    /* 4. Fail-closed survival transition */
    kira_ark_mode_t mode = KIRA_ARK_HW_ACTIVE;
    bool blank_only = false;
    if (kira_ark_enter_survival(&mode, NULL, &blank_only) != 0 ||
        mode != KIRA_ARK_CPU_SURVIVAL || !blank_only) {
        return -13;
    }
    kira_slock_ctx_t slock = {.state = KIRA_SLOCK_LOCKED};
    if (kira_ark_enter_survival(&mode, &slock, &blank_only) != 0 ||
        mode != KIRA_ARK_CPU_SURVIVAL || !blank_only) {
        return -14;
    }
    slock.state = KIRA_SLOCK_UNLOCKED;
    if (kira_ark_enter_survival(&mode, &slock, &blank_only) != 0 ||
        mode != KIRA_ARK_CPU_SURVIVAL || blank_only) {
        return -15;
    }

    /* 5. Wedge sliding window -> pinned SW on 4th wedge in 60s */
    uint64_t ring[3] = {0ULL, 0ULL, 0ULL};
    uint8_t ring_len = 0U;
    mode = KIRA_ARK_HW_ACTIVE;
    if (kira_ark_record_wedge_event(ring, &ring_len, 1000ULL, &mode) != 0 || ring_len != 1U) {
        return -16;
    }
    if (kira_ark_record_wedge_event(ring, &ring_len, 20000ULL, &mode) != 0 || ring_len != 2U) {
        return -17;
    }
    if (kira_ark_record_wedge_event(ring, &ring_len, 40000ULL, &mode) != 0 || ring_len != 3U) {
        return -18;
    }
    /* Expired 1000ms entry is pruned at 65000ms, so still 3rd active in window */
    if (kira_ark_record_wedge_event(ring, &ring_len, 65000ULL, &mode) != 0 ||
        ring_len != 3U || mode != KIRA_ARK_HW_ACTIVE) {
        return -19;
    }
    /* 4th wedge inside 60s window triggers KIRA_ARK_PINNED_SW */
    if (kira_ark_record_wedge_event(ring, &ring_len, 70000ULL, &mode) != 1 ||
        mode != KIRA_ARK_PINNED_SW) {
        return -20;
    }

    return 0;
}
