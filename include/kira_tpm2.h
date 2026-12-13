/*
 * KiraOS v2.6.0 — TPM 2.0 Command/Response Framing Codec &
 * SHA-256 PCR Bank / Measured-Boot Event-Log Replay Verifier
 *
 * Pure C11, zero external dependencies, all public symbols prefixed kira_tpm2_.
 */

#ifndef KIRA_TPM2_H
#define KIRA_TPM2_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * TPM 2.0 Wire Protocol Constants (TCG TPM 2.0 Library Spec Part 2)
 * ============================================================================ */

#define KIRA_TPM2_HEADER_SIZE   10u
#define KIRA_TPM2_PCR_COUNT     24u
#define KIRA_TPM2_SHA256_SIZE   32u
#define KIRA_TPM2_MAX_CMD_SIZE  4096u

/* Structure Tags (TPMI_ST_COMMAND_TAG) */
#define KIRA_TPM2_ST_NO_SESSIONS 0x8001u
#define KIRA_TPM2_ST_SESSIONS    0x8002u

/* Command Codes (TPM_CC) */
#define KIRA_TPM2_CC_SELF_TEST   0x00000143u
#define KIRA_TPM2_CC_STARTUP     0x00000144u
#define KIRA_TPM2_CC_SHUTDOWN    0x00000145u
#define KIRA_TPM2_CC_GET_RANDOM  0x0000017Bu
#define KIRA_TPM2_CC_PCR_READ    0x0000017Eu
#define KIRA_TPM2_CC_PCR_EXTEND  0x00000182u

/* Startup Types (TPM_SU) */
#define KIRA_TPM2_SU_CLEAR       0x0000u
#define KIRA_TPM2_SU_STATE       0x0001u

/* Hash Algorithm IDs (TPM_ALG_ID) */
#define KIRA_TPM2_ALG_SHA256     0x000Bu

/* Authorization Session Handle */
#define KIRA_TPM2_RS_PW          0x40000009u

/* Response Codes (TPM_RC) */
#define KIRA_TPM2_RC_SUCCESS      0x00000000u
#define KIRA_TPM2_RC_INITIALIZE   0x00000100u
#define KIRA_TPM2_RC_FAILURE      0x00000101u
#define KIRA_TPM2_RC_VALUE        0x00000084u
#define KIRA_TPM2_RC_COMMAND_SIZE 0x00000142u
#define KIRA_TPM2_RC_COMMAND_CODE 0x00000143u

/* Standard TPM2 macro aliases (guarded to avoid header collisions) */
#ifndef TPM2_ST_NO_SESSIONS
#define TPM2_ST_NO_SESSIONS KIRA_TPM2_ST_NO_SESSIONS
#endif
#ifndef TPM2_ST_SESSIONS
#define TPM2_ST_SESSIONS KIRA_TPM2_ST_SESSIONS
#endif
#ifndef TPM2_CC_Startup
#define TPM2_CC_Startup KIRA_TPM2_CC_STARTUP
#endif
#ifndef TPM2_CC_Shutdown
#define TPM2_CC_Shutdown KIRA_TPM2_CC_SHUTDOWN
#endif
#ifndef TPM2_CC_PCR_Extend
#define TPM2_CC_PCR_Extend KIRA_TPM2_CC_PCR_EXTEND
#endif
#ifndef TPM2_CC_PCR_Read
#define TPM2_CC_PCR_Read KIRA_TPM2_CC_PCR_READ
#endif
#ifndef TPM2_CC_GetRandom
#define TPM2_CC_GetRandom KIRA_TPM2_CC_GET_RANDOM
#endif
#ifndef TPM2_SU_CLEAR
#define TPM2_SU_CLEAR KIRA_TPM2_SU_CLEAR
#endif
#ifndef TPM2_SU_STATE
#define TPM2_SU_STATE KIRA_TPM2_SU_STATE
#endif
#ifndef TPM2_ALG_SHA256
#define TPM2_ALG_SHA256 KIRA_TPM2_ALG_SHA256
#endif
#ifndef TPM2_RC_SUCCESS
#define TPM2_RC_SUCCESS KIRA_TPM2_RC_SUCCESS
#endif
#ifndef TPM_ALG_SHA256
#define TPM_ALG_SHA256 KIRA_TPM2_ALG_SHA256
#endif
#ifndef TPM_RS_PW
#define TPM_RS_PW KIRA_TPM2_RS_PW
#endif

/* TCG PC Client Measured-Boot Event Types */
#define KIRA_TPM2_EV_POST_CODE                     0x00000001u
#define KIRA_TPM2_EV_SEPARATOR                     0x00000004u
#define KIRA_TPM2_EV_S_CRTM_VERSION                0x00000008u
#define KIRA_TPM2_EV_IPL                           0x0000000Du
#define KIRA_TPM2_EV_EFI_VARIABLE_BOOT             0x80000002u
#define KIRA_TPM2_EV_EFI_BOOT_SERVICES_APPLICATION 0x80000003u

/* ============================================================================
 * Return Status Codes
 * ============================================================================ */

typedef enum {
    KIRA_TPM2_OK                =  0,
    KIRA_TPM2_ERR_INVALID_ARG   = -1,
    KIRA_TPM2_ERR_BUF_TOO_SMALL = -2,
    KIRA_TPM2_ERR_BAD_HEADER    = -3,
    KIRA_TPM2_ERR_BAD_PCR       = -4,
    KIRA_TPM2_ERR_TRUNCATED     = -5,
    KIRA_TPM2_ERR_TAMPERED      = -6,
    KIRA_TPM2_ERR_UNSUPPORTED   = -7,
    KIRA_TPM2_ERR_IO            = -8,
    KIRA_TPM2_ERR_NOT_FOUND     = -9,
    KIRA_TPM2_ERR_PERM          = -10,
    KIRA_TPM2_ERR_TIMEOUT       = -11
} kira_tpm2_err_t;

/* ============================================================================
 * Data Structures
 * ============================================================================ */

/* 10-byte big-endian TPM 2.0 command/response header */
typedef struct {
    uint16_t tag;   /* TPM2_ST_NO_SESSIONS (0x8001) or TPM2_ST_SESSIONS (0x8002) */
    uint32_t size;  /* Total message length in bytes (including 10-byte header) */
    uint32_t code;  /* commandCode (request) or responseCode (response) */
} kira_tpm2_hdr_t;

/* 24-bank SHA-256 PCR register state */
typedef struct {
    uint8_t  pcrs[KIRA_TPM2_PCR_COUNT][KIRA_TPM2_SHA256_SIZE];
    uint32_t extend_count[KIRA_TPM2_PCR_COUNT];
    uint32_t update_counter;
    uint8_t  started;
} kira_tpm2_pcr_bank_t;

/* Measured-Boot event log entry */
typedef struct {
    uint32_t       pcr_index;                       /* Target PCR index (0..23) */
    uint32_t       event_type;                      /* TCG event type */
    uint8_t        digest[KIRA_TPM2_SHA256_SIZE];   /* Recorded SHA-256 digest */
    const uint8_t *event_data;                      /* Optional raw payload for digest verification */
    size_t         event_size;                      /* Payload byte length (0 if omitted) */
} kira_tpm2_event_t;

/* Result of Measured-Boot event log replay & verification */
typedef struct {
    kira_tpm2_pcr_bank_t replayed_bank;      /* Reconstructed PCR state after replay */
    uint32_t             events_processed;   /* Number of events replayed */
    uint32_t             pcr_mask_checked;   /* Bitmask of PCRs compared against expected */
    uint32_t             pcr_mask_mismatch;  /* Bitmask of PCRs that failed verification */
    int                  first_bad_event;    /* Index of first payload-digest mismatch, or -1 */
} kira_tpm2_replay_result_t;

/* ============================================================================
 * Internal-Prefixed SHA-256 Utility
 * ============================================================================ */

void kira_tpm2_sha256(const uint8_t *data, size_t len,
                      uint8_t out_digest[KIRA_TPM2_SHA256_SIZE]);

/* ============================================================================
 * Big-Endian TPM 2.0 Header & Command/Response Framing Codec
 * ============================================================================ */

/* Encode a 10-byte big-endian TPM 2.0 header. Returns 10 on success or < 0 on error. */
int kira_tpm2_hdr_encode(uint8_t *buf, size_t cap, const kira_tpm2_hdr_t *hdr);

/* Parse a 10-byte big-endian TPM 2.0 header and verify framing bounds. Returns 0 on success. */
int kira_tpm2_hdr_decode(const uint8_t *buf, size_t len, kira_tpm2_hdr_t *out_hdr);

/* Build TPM2_Startup command (12 bytes). Returns byte length or < 0 on error. */
int kira_tpm2_build_startup(uint8_t *buf, size_t cap, uint16_t startup_type);

/* Build TPM2_GetRandom command (12 bytes). Returns byte length or < 0 on error. */
int kira_tpm2_build_get_random(uint8_t *buf, size_t cap, uint16_t bytes_requested);

/* Build TPM2_PCR_Read command for a 24-bit SHA-256 PCR mask (20 bytes). Returns length or < 0. */
int kira_tpm2_build_pcr_read(uint8_t *buf, size_t cap, uint32_t pcr_mask);

/* Build TPM2_PCR_Extend command with empty PWAP session and SHA-256 digest (65 bytes). */
int kira_tpm2_build_pcr_extend(uint8_t *buf, size_t cap, uint32_t pcr_index,
                               const uint8_t digest32[KIRA_TPM2_SHA256_SIZE]);

/* Parse a TPM2_GetRandom response payload. Returns random byte count or < 0 on error. */
int kira_tpm2_parse_get_random_resp(const uint8_t *resp, size_t resp_len,
                                    uint8_t *out_random, size_t out_cap);

/* Parse a TPM2_PCR_Read response payload. Returns number of digests parsed or < 0 on error. */
int kira_tpm2_parse_pcr_read_resp(const uint8_t *resp, size_t resp_len,
                                  uint32_t *out_update_counter,
                                  uint32_t *out_pcr_mask,
                                  uint8_t out_digests[][KIRA_TPM2_SHA256_SIZE],
                                  size_t max_digests);

/*
 * Software TPM 2.0 command processor for Startup, PCR_Extend, PCR_Read, and GetRandom.
 * Returns total response byte length written to resp_buf, or < 0 on framing/buffer error.
 */
int kira_tpm2_exec_command(kira_tpm2_pcr_bank_t *bank,
                           const uint8_t *cmd_buf, size_t cmd_len,
                           uint8_t *resp_buf, size_t resp_cap);

/* ============================================================================
 * 24-Bank SHA-256 PCR State & Measured-Boot Event-Log Replay Verifier
 * ============================================================================ */

/* Zero all 24 SHA-256 PCR registers and reset extend/update counters. */
void kira_tpm2_pcr_reset(kira_tpm2_pcr_bank_t *bank);

/* Extend PCR[pcr_idx] = SHA256(old_pcr[32] || digest32[32]). Returns 0 on success. */
int kira_tpm2_pcr_extend(kira_tpm2_pcr_bank_t *bank, uint32_t pcr_idx,
                         const uint8_t digest32[KIRA_TPM2_SHA256_SIZE]);

/* Hash arbitrary data with SHA-256 and extend PCR[pcr_idx]. Returns 0 on success. */
int kira_tpm2_pcr_extend_data(kira_tpm2_pcr_bank_t *bank, uint32_t pcr_idx,
                              const uint8_t *data, size_t len);

/* Read current 32-byte digest of PCR[pcr_idx]. Returns 0 on success. */
int kira_tpm2_pcr_read(const kira_tpm2_pcr_bank_t *bank, uint32_t pcr_idx,
                       uint8_t out32[KIRA_TPM2_SHA256_SIZE]);

/*
 * Replay a Measured-Boot event log from a clean PCR reset and verify against expected_bank.
 * - If pcr_mask == 0, all 24 PCRs (0x00FFFFFF) are checked against expected_bank.
 * - If any event provides event_data (non-NULL, event_size > 0), SHA256(event_data) is also
 *   verified against event.digest to catch tampered event payloads.
 * - Returns KIRA_TPM2_OK (0) only if all events are valid and every checked PCR matches.
 * - Returns KIRA_TPM2_ERR_TAMPERED (-6) if any payload digest or expected PCR mismatches.
 */
int kira_tpm2_replay_eventlog(const kira_tpm2_event_t *events, size_t event_count,
                              const kira_tpm2_pcr_bank_t *expected_bank,
                              uint32_t pcr_mask,
                              kira_tpm2_replay_result_t *out_result);

/*
 * Offline / selftest Measured-Boot event-log replay without a hardware /dev/tpmrm0 PCR bank.
 * Validates PCR bounds, skips EV_NO_ACTION per TCG spec, verifies event_data digests when
 * provided, and populates out_result->replayed_bank (leaving pcr_mask_checked == 0).
 */
int kira_tpm2_replay_log_only(const kira_tpm2_event_t *events, size_t event_count,
                              kira_tpm2_replay_result_t *out_result);


/* ============================================================================
 * RFC-W13: Linux /dev/tpmrm0 Transport & TCG Binary Event-Log Parser
 * ============================================================================ */

#define KIRA_TPM2_EV_NO_ACTION  0x00000003u
#define KIRA_TPM2_ALG_SHA1      0x0004u
#define KIRA_TPM2_ALG_SHA384    0x000Cu
#define KIRA_TPM2_ALG_SHA512    0x000Du

typedef struct {
    int      fd;
    uint32_t timeout_ms;
} kira_tpm2_dev_t;

int  kira_tpm2_dev_open(kira_tpm2_dev_t *dev, const char *path);
int  kira_tpm2_dev_transceive(kira_tpm2_dev_t *dev,
                              const uint8_t *cmd, size_t cmd_len,
                              uint8_t *resp, size_t resp_cap,
                              size_t *resp_len);
void kira_tpm2_dev_close(kira_tpm2_dev_t *dev);

int  kira_tpm2_parse_tcg_eventlog(const uint8_t *blob, size_t blob_len,
                                  kira_tpm2_event_t *out_events,
                                  size_t max_events,
                                  size_t *out_count);

/* ============================================================================
 * PCR-11 Rescue-Cap Builder & Device Prober
 * ============================================================================ */

#define KIRA_TPM2_PCR11_INDEX            11u
#define KIRA_TPM2_PCR11_EXTEND_CMD_SIZE  65u

/*
 * Build a big-endian TPM2_CC_PCR_Extend (0x00000182) command packet targeting
 * PCR handle 11 (0x0000000B) with a TPM_ALG_SHA256 (0x000B) digest and an empty
 * password authorization session (TPM_RS_PW = 0x40000009).
 * Returns KIRA_TPM2_OK (0) on success and writes the packet length (65) to *out_len.
 */
int kira_tpm2_build_pcr11_extend_cmd(const uint8_t sha256_digest[32],
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len);

/*
 * Send a PCR-11 rescue-cap TPM2_CC_PCR_Extend command over an open TPM2 device.
 * If out_tpm_rc is non-NULL, stores the decoded TPM2 response code on wire response.
 * Returns KIRA_TPM2_OK (0) only when the device responds with KIRA_TPM2_RC_SUCCESS.
 */
int kira_tpm2_pcr11_extend_dev(kira_tpm2_dev_t *dev,
                               const uint8_t sha256_digest[32],
                               uint32_t *out_tpm_rc);

/*
 * Probe a TPM2 device path (default "/dev/tpmrm0" when dev_path is NULL/empty)
 * and extend PCR-11 with sha256_digest to cap rescue-phase secrets.
 * If out_tpm_rc is non-NULL, stores the decoded TPM2 response code when available.
 * Returns KIRA_TPM2_OK (0) on success, or a negative kira_tpm2_err_t code.
 */
int kira_tpm2_pcr11_probe_cap(const char *dev_path,
                              const uint8_t sha256_digest[32],
                              uint32_t *out_tpm_rc);

/* ============================================================================
 * RFC-W26-T1 (Q5): ChromeOS-Style TPM2 NV Anti-Rollback Floor & WriteLock
 * ============================================================================ */

#define KIRA_TPM2_NV_ANTIRB_IDX     0x01400401u
#define KIRA_TPM2_CC_NV_READ        0x0000014Eu
#define KIRA_TPM2_CC_NV_WRITE       0x00000137u
#define KIRA_TPM2_CC_NV_WRITELOCK   0x00000138u

#define KIRA_TPM2_RC_NV_LOCKED      0x00000148u

#define KIRA_TPM2_NV_READ_CMD_SIZE      35u
#define KIRA_TPM2_NV_WRITE_CMD_SIZE     39u
#define KIRA_TPM2_NV_WRITELOCK_CMD_SIZE 31u

#ifndef TPM2_CC_NV_READ
#define TPM2_CC_NV_READ KIRA_TPM2_CC_NV_READ
#endif
#ifndef TPM2_CC_NV_WRITE
#define TPM2_CC_NV_WRITE KIRA_TPM2_CC_NV_WRITE
#endif
#ifndef TPM2_CC_NV_WRITELOCK
#define TPM2_CC_NV_WRITELOCK KIRA_TPM2_CC_NV_WRITELOCK
#endif

/* Pack/unpack 16-bit kernel version (upper) and 16-bit package version (lower) */
#define KIRA_RB_PACK(k, p)  ((((uint32_t)(k) & 0xFFFFu) << 16) | ((uint32_t)(p) & 0xFFFFu))
#define KIRA_RB_KERNEL(v)   ((uint16_t)(((uint32_t)(v) >> 16) & 0xFFFFu))
#define KIRA_RB_PKG(v)      ((uint16_t)((uint32_t)(v) & 0xFFFFu))

/* Build TPM2_NV_Read command (35 bytes) with empty PWAP session. */
int kira_tpm2_build_nv_read(uint32_t nv_index, uint16_t size,
                            uint8_t *buf, size_t cap, size_t *out_len);

/* Build TPM2_NV_Write command (39 bytes) for a 4-byte packed floor with empty PWAP session. */
int kira_tpm2_build_nv_write(uint32_t nv_index, uint32_t packed_floor,
                             uint8_t *buf, size_t cap, size_t *out_len);

/* Build TPM2_NV_WriteLock command (31 bytes) with empty PWAP session. */
int kira_tpm2_build_nv_writelock(uint32_t nv_index,
                                 uint8_t *buf, size_t cap, size_t *out_len);

/*
 * Read the 32-bit packed anti-rollback floor from KIRA_TPM2_NV_ANTIRB_IDX.
 * If dev_path is unavailable/ENOENT, sets *out_tpm_present = false, *out_packed = 0,
 * and returns 0. Supports "mock://nv" for deterministic offline selftest.
 */
int kira_tpm2_nv_read_floor(const char *dev_path,
                            uint32_t *out_packed,
                            bool *out_tpm_present);

/*
 * Promote the TPM2 NV anti-rollback floor to new_packed and write-lock the index
 * via TPM2_CC_NV_WRITELOCK. Rejects downgrade (new_packed < current_floor) with -EPERM.
 * Enforces strict response-length bounds checks. If dev_path is unavailable/ENOENT,
 * sets *out_tpm_present = false and returns 0. Supports "mock://nv".
 */
int kira_tpm2_nv_promote_and_lock(const char *dev_path,
                                  uint32_t new_packed,
                                  bool *out_tpm_present);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TPM2_H */
