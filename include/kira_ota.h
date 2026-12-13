#ifndef KIRA_OTA_H
#define KIRA_OTA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.7.0 Immutable A/B OTA Update State Machine
 * Pure C11, zero external dependencies.
 *
 * Implements ChromeOS / SteamOS-style A/B rootfs slot management:
 *   - Dual slots (SLOT_A, SLOT_B) with priority, tries_remaining,
 *     successful_boot flag, version string, expected SHA-256 hex digest,
 *     and monotonic anti-rollback security_epoch
 *   - Atomic state persistence to disk (write <path>.tmp + fsync + rename)
 *     serialized via flock() and protected by an IEEE CRC32 integrity footer
 *   - Safe staging onto the inactive slot without mutating the running slot
 *   - Boot slot selection with automatic retry decrement, monotonic
 *     anti-rollback enforcement, and automatic rollback when tries_remaining
 *     reaches 0
 *   - Boot commit (mark_boot_successful / commit_if_stable),
 *     constant-time SHA-256 verification, and C10 (74.0) reason-coded
 *     recovery diagnostics for N8 kira-rescue
 */

#define KIRA_OTA_MAGIC            0x4B4F5441U /* "KOTA" */
#define KIRA_OTA_FORMAT_VERSION   1U

#define KIRA_OTA_SLOT_COUNT       2U
#define KIRA_OTA_MAX_PRIORITY     15U
#define KIRA_OTA_MAX_TRIES        15U
#define KIRA_OTA_DEFAULT_TRIES    3U

#define KIRA_OTA_VERSION_MAX      64U
#define KIRA_OTA_SHA256_HEX_LEN   64U
#define KIRA_OTA_PATH_MAX         512U

/* Status / error codes */
#define KIRA_OTA_OK                     0
#define KIRA_OTA_ERR_ARGS              -1
#define KIRA_OTA_ERR_INVALID_SLOT      -2
#define KIRA_OTA_ERR_INVALID_HASH      -3
#define KIRA_OTA_ERR_NO_BOOTABLE_SLOT  -4
#define KIRA_OTA_ERR_IO                -5
#define KIRA_OTA_ERR_CORRUPT           -6
#define KIRA_OTA_ERR_PARSE             -7
#define KIRA_OTA_ERR_HASH_MISMATCH     -8
#define KIRA_OTA_ERR_STATE             -9
#define KIRA_OTA_ERR_ROLLBACK_DENIED   -10

/* C10 (74.0) reason-coded recovery diagnostics */
typedef enum {
    KIRA_REC_OK                  = 0x00U,
    KIRA_REC_USER_TRIGGER        = 0x02U,
    KIRA_REC_FW_HASH_MISMATCH    = 0x22U,
    KIRA_REC_ROLLBACK_DENIED     = 0x24U,
    KIRA_REC_BOOT_LIMIT_EXCEEDED = 0x29U
} kira_ota_recovery_code_t;

typedef enum {
    KIRA_OTA_SLOT_NONE = -1,
    SLOT_A             = 0,
    SLOT_B             = 1
} kira_ota_slot_id_t;

typedef enum {
    KIRA_OTA_STATUS_IDLE               = 0,
    KIRA_OTA_STATUS_STAGED             = 1,
    KIRA_OTA_STATUS_BOOTING_UNVERIFIED = 2,
    KIRA_OTA_STATUS_COMMITTED          = 3,
    KIRA_OTA_STATUS_ROLLED_BACK        = 4
} kira_ota_status_t;

typedef struct {
    kira_ota_slot_id_t id;
    uint8_t            priority;
    uint8_t            tries_remaining;
    bool               successful_boot;
    char               version[KIRA_OTA_VERSION_MAX];
    char               expected_sha256[KIRA_OTA_SHA256_HEX_LEN + 1U];
    uint64_t           boot_count;
    uint64_t           staged_seq;
    uint64_t           security_epoch;
} kira_ota_slot_t;

typedef struct {
    uint32_t           magic;
    uint32_t           format_version;
    kira_ota_slot_t    slots[KIRA_OTA_SLOT_COUNT];
    kira_ota_slot_id_t active_slot;
    kira_ota_slot_id_t pending_slot;
    kira_ota_status_t  status;
    uint32_t           sequence;
    uint32_t           rollback_count;
    char               state_path[KIRA_OTA_PATH_MAX];
    uint16_t           last_recovery_code;
    uint64_t           min_security_epoch;
} kira_ota_state_t;

/* Initialization & path binding */
int kira_ota_init(kira_ota_state_t *state,
                  const char *initial_version,
                  const char *initial_sha256_hex);

int kira_ota_bind_path(kira_ota_state_t *state, const char *path);

/* Atomic state persistence */
int kira_ota_save(const kira_ota_state_t *state, const char *path);
int kira_ota_load(kira_ota_state_t *state, const char *path);

/* Core A/B OTA state machine operations */
int kira_ota_stage_update(kira_ota_state_t *state,
                          const char *version,
                          const char *expected_sha256_hex,
                          uint8_t max_tries,
                          kira_ota_slot_id_t *out_target_slot);

int kira_ota_stage_update_with_epoch(kira_ota_state_t *state,
                                     const char *version,
                                     const char *expected_sha256_hex,
                                     uint8_t max_tries,
                                     uint64_t new_epoch,
                                     kira_ota_slot_id_t *out_target_slot);

int kira_ota_select_boot_slot(kira_ota_state_t *state,
                              kira_ota_slot_id_t *out_slot);

int kira_ota_mark_boot_successful(kira_ota_state_t *state);

int kira_ota_commit_if_stable(const char *state_path,
                              uint64_t uptime_sec,
                              uint64_t min_stable_sec);

int kira_ota_force_rollback(kira_ota_state_t *state,
                            kira_ota_slot_id_t *out_slot);

/* Anti-rollback & C10 recovery reason helpers */
int kira_ota_set_min_security_epoch(kira_ota_state_t *state,
                                    uint64_t new_min_epoch);

/* RFC-W23-T1 N19/N24: Monotonic NV anti-rollback floor check.
 * Returns 0 ONLY if candidate_epoch > 0 && candidate_epoch >= nv_floor_epoch,
 * else -1 (blocks silent downgrade loops across A/B slots and config epochs). */
int kira_ota_check_nv_floor(uint64_t candidate_epoch, uint64_t nv_floor_epoch);

/* RFC-W26-T1 Q5: OTA anti-rollback enforcement status helper.
 * Writes "degraded (no-tpm)" (returns 0) when !tpm_present,
 * "rollback_denied" (returns -1) when tpm_present && cur_epoch < nv_floor,
 * and "enforced" (returns 0) when tpm_present && cur_epoch >= nv_floor.
 * Returns -1 on invalid arguments or insufficient out_cap. */
int kira_ota_anti_rollback_status(bool tpm_present,
                                  uint32_t nv_floor,
                                  uint32_t cur_epoch,
                                  char *out,
                                  size_t out_cap);

int kira_ota_record_recovery(kira_ota_state_t *state, uint16_t code);

/* Verification & inspection helpers */
int kira_ota_verify_slot_hash(const kira_ota_state_t *state,
                              kira_ota_slot_id_t slot,
                              const char *actual_sha256_hex);

int kira_ota_verify_slot_hash_and_record(kira_ota_state_t *state,
                                         kira_ota_slot_id_t slot,
                                         const char *actual_sha256_hex);

bool kira_ota_slot_is_bootable(const kira_ota_slot_t *slot);
kira_ota_slot_id_t kira_ota_inactive_slot(const kira_ota_state_t *state);
const kira_ota_slot_t *kira_ota_get_slot(const kira_ota_state_t *state,
                                         kira_ota_slot_id_t slot);
const char *kira_ota_slot_name(kira_ota_slot_id_t slot);
const char *kira_ota_status_name(kira_ota_status_t status);
const char *kira_ota_recovery_str(uint16_t code);

#endif /* KIRA_OTA_H */
