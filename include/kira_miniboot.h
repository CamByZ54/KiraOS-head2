/*
 * KiraOS v0.1.0-alpha — N150 Kira-MiniBoot
 * Sub-Second Verified PID-1 Early Boot, Dual-Mirror BCR, A/B + Dual-MiniOS
 * Rollback Pipeline, TPM2 NV Increment Builder, and DMA-BUF Fence Watchdog.
 *
 * Clean-room pure C11, zero static .bss globals, stack-safe (<= 4 KiB).
 */

#ifndef KIRA_MINIBOOT_H
#define KIRA_MINIBOOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Protocol, Budget, and Threshold Constants
 * ============================================================================ */

#define KIRA_BCR_MAGIC                  0x4B4D4231u /* "KMB1" */
#define KIRA_KEY_DOMAIN_RUNTIME         0x10u       /* Mirrors VB2_KEYBLOCK_FLAG_MINIOS_0 */
#define KIRA_KEY_DOMAIN_MINIOS          0x20u       /* Mirrors VB2_KEYBLOCK_FLAG_MINIOS_1 */
#define KIRA_MAX_EIO_STRIKES            2u
#define KIRA_TPM2_CC_NV_INCREMENT       0x00000134u
#define KIRA_TPM2_NV_INCREMENT_CMD_SIZE 31u         /* Exact TCG PWAP big-endian frame */

#define KIRA_FENCE_WD_SLOTS             16u
#define KIRA_FENCE_SOFT_NS              16000000ULL  /* 16 ms (60 Hz frame budget) */
#define KIRA_FENCE_HARD_NS              100000000ULL /* 100 ms hard stall threshold */
#define KIRA_FENCE_QUARANTINE_HITS      3u

/* Sub-second PID-1 early boot pipeline budgets (microseconds) */
#define KIRA_MINIBOOT_TOTAL_BUDGET_US   800000u /* 800 ms total sub-second ceiling */
#define KIRA_BUDGET_EARLY_FS_US         120000u /* 120 ms */
#define KIRA_BUDGET_VERITY_US           250000u /* 250 ms */
#define KIRA_BUDGET_CGROUPV2_US          80000u /*  80 ms */
#define KIRA_BUDGET_SECURITY_US         150000u /* 150 ms */
#define KIRA_BUDGET_PIVOT_US            200000u /* 200 ms */

/* Strict fail-closed A/B boot failure threshold & root-hash sizing */
#define KIRA_MINIBOOT_MAX_BOOT_FAILURES 3u
#define KIRA_MINIBOOT_ROOTHASH_BYTES    32u
#define KIRA_MINIBOOT_ROOTHASH_HEX      64u

/* ============================================================================
 * Enumerations
 * ============================================================================ */

typedef enum {
    KIRA_BOOT_STAGE_EARLY_FS = 0u,
    KIRA_BOOT_STAGE_VERITY   = 1u,
    KIRA_BOOT_STAGE_CGROUPV2 = 2u,
    KIRA_BOOT_STAGE_SECURITY = 3u,
    KIRA_BOOT_STAGE_PIVOT    = 4u,
    KIRA_BOOT_STAGE_COUNT    = 5u
} kira_boot_stage_t;

typedef enum {
    KIRA_MB_OK                    =  0,
    KIRA_MB_ERR_INVALID           = -1,
    KIRA_MB_ERR_ORDER             = -2, /* Deterministic stage dependency violated */
    KIRA_MB_ERR_BUDGET_OVERRUN    = -3, /* Stage or total latency budget exceeded */
    KIRA_MB_ERR_ROOTHASH_MISMATCH = -4, /* Corrupted or unbound root-hash abort */
    KIRA_MB_ERR_ROLLBACK_REQUIRED = -5, /* Active slot hit failure threshold */
    KIRA_MB_ERR_NO_BOOTABLE_SLOT  = -6, /* Both A/B slots exhausted -> halt */
    KIRA_MB_ERR_BUFFER_TOO_SMALL  = -7,
    KIRA_MB_ERR_ABORTED           = -8  /* Pipeline already in fail-closed abort */
} kira_miniboot_status_t;

typedef enum {
    KIRA_REC_NONE         = 0x00u,
    KIRA_REC_MANUAL       = 0x02u,
    KIRA_REC_INVALID_OS   = 0x43u, /* dm-verity EIO / signature / root-hash failure */
    KIRA_REC_NO_KERNEL    = 0x5Bu,
    KIRA_REC_TPM_ROLLBACK = 0x5Du
} kira_rec_reason_t;

typedef enum {
    KIRA_TARGET_SLOT_A   = 0u,
    KIRA_TARGET_SLOT_B   = 1u,
    KIRA_TARGET_MINIOS_A = 2u, /* GPT Part 9 (start of disk) */
    KIRA_TARGET_MINIOS_B = 3u, /* GPT Part 10 (end of disk) */
    KIRA_TARGET_HALT     = 4u
} kira_boot_target_t;

typedef enum {
    KIRA_FENCE_OK           = 0,
    KIRA_FENCE_SKIP_COMMIT  = 1, /* Soft timeout: retain last host front-buffer */
    KIRA_FENCE_FORCE_SIGNAL = 2, /* Hard timeout: synthesize -ETIMEDOUT */
    KIRA_FENCE_QUARANTINE   = 3  /* >= 3 hard timeouts: revoke cross_domain ring */
} kira_fence_action_t;

/* ============================================================================
 * Stack-Safe Data Structures (All <= 4 KiB)
 * ============================================================================ */

typedef struct {
    uint8_t  prio;        /* 0 = disabled, 1..15 = priority */
    uint8_t  tries_left;  /* decremented pre-boot if !successful */
    uint8_t  successful;  /* 1 after verified boot + health check */
    uint8_t  eio_strikes; /* incremented on dm-verity EIO */
    uint32_t sec_version; /* monotonic security epoch */
} kira_slot_meta_t;

_Static_assert(sizeof(kira_slot_meta_t) == 8, "kira_slot_meta_t must be 8 bytes");

typedef struct {
    uint32_t         magic;
    uint32_t         generation;
    uint8_t          active_idx;      /* 0 = A, 1 = B */
    uint8_t          recovery_req;    /* kira_rec_reason_t */
    uint8_t          promote_pending; /* 1 = TPM2_NV_Increment on next boot */
    uint8_t          minios_prio;     /* 0 = MINIOS-A first, 1 = MINIOS-B first */
    kira_slot_meta_t slots[2];
    uint8_t          reserved[32];
    uint32_t         crc32c;          /* CRC-32C (Castagnoli) over bytes [0..59] */
} kira_bcr_t;

_Static_assert(sizeof(kira_bcr_t) == 64, "kira_bcr_t must be 64 bytes");

typedef struct {
    uint32_t key_domain;
    uint32_t sec_version;
    uint8_t  sig_valid;
    uint8_t  _pad[3];
} kira_image_probe_t;

typedef struct {
    uint64_t fence_id;
    uint64_t submit_ns;
    int32_t  sync_fd;
    uint8_t  active;
    uint8_t  soft_tripped;
    uint16_t _pad;
} kira_fence_entry_t;

_Static_assert(sizeof(kira_fence_entry_t) == 24, "kira_fence_entry_t must be 24 bytes");

typedef struct {
    uint32_t           vm_ctx_id;
    uint32_t           hard_timeouts;
    uint8_t            quarantined;
    uint8_t            _pad[7]; /* Explicit alignment to 16 B header */
    kira_fence_entry_t entries[KIRA_FENCE_WD_SLOTS];
} kira_fence_wd_t;

_Static_assert(sizeof(kira_fence_wd_t) == 400, "kira_fence_wd_t must be 400 bytes");

typedef struct {
    uint32_t budget_us;
    uint32_t elapsed_us;
    int32_t  status;
    uint8_t  completed;
    uint8_t  overrun;
    uint8_t  _pad[2];
} kira_boot_stage_rec_t;

_Static_assert(sizeof(kira_boot_stage_rec_t) == 16, "kira_boot_stage_rec_t must be 16 bytes");

typedef struct {
    uint32_t              magic;
    uint32_t              total_budget_us;
    uint32_t              total_elapsed_us;
    uint32_t              next_stage;         /* Enforces 0 -> 1 -> 2 -> 3 -> 4 ordering */
    int32_t               last_error;
    uint8_t               active_slot;        /* 0 = Slot A, 1 = Slot B */
    uint8_t               aborted;            /* 1 = fail-closed abort active */
    uint8_t               roothash_bound;     /* 1 = expected root hash bound */
    uint8_t               roothash_verified;  /* 1 = measured root hash verified */
    uint8_t               rollback_triggered; /* 1 = A/B rollback occurred */
    uint8_t               boot_committed;     /* 1 = all stages passed & committed */
    uint8_t               failed_boots[2];    /* Per-slot consecutive failed boot count */
    uint8_t               expected_roothash[KIRA_MINIBOOT_ROOTHASH_BYTES];
    uint8_t               measured_roothash[KIRA_MINIBOOT_ROOTHASH_BYTES];
    kira_bcr_t            bcr;
    kira_boot_stage_rec_t stages[KIRA_BOOT_STAGE_COUNT];
} kira_miniboot_ctx_t;

_Static_assert(sizeof(kira_miniboot_ctx_t) <= 4096u,
               "kira_miniboot_ctx_t must remain stack-safe (<= 4 KiB)");

/* ============================================================================
 * PID-1 Early Boot Pipeline & Rollback API
 * ============================================================================ */

/* Initialize caller-owned PID-1 miniboot pipeline context (0 B BSS). */
int kira_miniboot_init(kira_miniboot_ctx_t *ctx,
                       uint8_t active_slot,
                       uint32_t total_budget_us);

/* Override a single stage latency budget in microseconds. */
int kira_miniboot_set_stage_budget(kira_miniboot_ctx_t *ctx,
                                   kira_boot_stage_t stage,
                                   uint32_t budget_us);

/* Bind a non-zero 32-byte expected dm-verity SHA-256 root hash. */
int kira_miniboot_bind_roothash(kira_miniboot_ctx_t *ctx,
                                const uint8_t expected_sha256[KIRA_MINIBOOT_ROOTHASH_BYTES]);

/* Bind a strictly 64-character hex expected dm-verity SHA-256 root hash. */
int kira_miniboot_bind_roothash_hex(kira_miniboot_ctx_t *ctx, const char *hex64);

/* Constant-time verification of measured root hash against bound root hash. */
int kira_miniboot_verify_roothash(kira_miniboot_ctx_t *ctx,
                                  const uint8_t measured_sha256[KIRA_MINIBOOT_ROOTHASH_BYTES]);

/* Execute a bounded boot stage in strict deterministic order with budget enforcement. */
int kira_miniboot_run_stage(kira_miniboot_ctx_t *ctx,
                            kira_boot_stage_t stage,
                            uint32_t elapsed_us,
                            int stage_rc);

/* Commit successful boot after all 5 stages and root-hash verification succeed. */
int kira_miniboot_commit_boot(kira_miniboot_ctx_t *ctx);

/* Record a boot failure on active slot; triggers fail-closed A/B rollback at 3 failures. */
kira_boot_target_t kira_miniboot_record_boot_failure(kira_miniboot_ctx_t *ctx,
                                                     kira_rec_reason_t reason);

/* Return static human-readable name for a boot stage. */
const char *kira_miniboot_stage_name(kira_boot_stage_t stage);

/* Format bounded JSON status report of the miniboot pipeline state. */
int kira_miniboot_format_json(const kira_miniboot_ctx_t *ctx,
                              char *out_buf,
                              size_t out_cap,
                              size_t *out_len);

/* ============================================================================
 * Dual-Mirror BCR, EIO Failover, TPM2 NV Increment & Fence Watchdog API
 * ============================================================================ */

/* CRC-32C (Castagnoli) sealing & dual-mirror BCR arbitration (0 B BSS). */
uint32_t kira_mb_bcr_crc32c(const kira_bcr_t *bcr);
void     kira_mb_bcr_seal(kira_bcr_t *bcr);
int      kira_mb_bcr_verify(const kira_bcr_t *bcr);
int      kira_mb_bcr_pick_mirror(const kira_bcr_t *mirror0,
                                 const kira_bcr_t *mirror1,
                                 kira_bcr_t *out_active);

/* dm-verity EIO strike recording & verified A/B -> Dual-MiniOS selection. */
void               kira_mb_record_verity_eio(kira_bcr_t *bcr);
void               kira_mb_stage_epoch_promotion(kira_bcr_t *bcr, uint64_t tpm_rollback_ver);
kira_boot_target_t kira_mb_select_target(kira_bcr_t *bcr,
                                         uint64_t tpm_rollback_ver,
                                         const kira_image_probe_t runtime_probes[2],
                                         const kira_image_probe_t minios_probes[2],
                                         uint8_t physical_presence);

/* Exact 31-byte TCG TPM2_CC_NV_Increment command builder (complements kira_tpm2.h). */
int kira_mb_build_tpm2_nv_increment(uint32_t auth_handle,
                                    uint32_t nv_index,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    size_t *out_len);

/* cross_domain DMA-BUF fence timeout watchdog (O(16) bounded, 0 B BSS). */
void                kira_mb_fence_wd_init(kira_fence_wd_t *wd, uint32_t vm_ctx_id);
int                 kira_mb_fence_wd_arm(kira_fence_wd_t *wd,
                                         uint64_t fence_id,
                                         int32_t sync_fd,
                                         uint64_t now_ns);
int                 kira_mb_fence_wd_complete(kira_fence_wd_t *wd, uint64_t fence_id);
kira_fence_action_t kira_mb_fence_wd_tick(kira_fence_wd_t *wd,
                                          uint64_t now_ns,
                                          uint64_t *out_evicted_fence_id);

/* Built-in deterministic selftest (returns 0 on pass). */
int kira_miniboot_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MINIBOOT_H */
