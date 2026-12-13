#ifndef KIRA_LUKS_H
#define KIRA_LUKS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha LUKS2 Disk-Encryption Binary Header Inspector & Keyslot Validator
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements the standard LUKS2 4096-byte big-endian binary header format:
 *   0x000 (  6B): magic       - "LUKS\xba\xbe" (primary) or "SKUL\xba\xbe" (secondary)
 *   0x006 (  2B): version     - uint16_t BE (must be 2)
 *   0x008 (  8B): hdr_size    - uint64_t BE (power of 2 in [16 KiB, 4 MiB])
 *   0x010 (  8B): seqid       - uint64_t BE (monotonic sequence ID >= 1)
 *   0x018 ( 48B): label       - ASCII NUL-terminated label
 *   0x048 ( 32B): csum_alg    - ASCII NUL-terminated checksum algorithm ("sha256")
 *   0x068 ( 64B): salt        - 64-byte header salt
 *   0x0A8 ( 40B): uuid        - ASCII NUL-terminated RFC 4122 UUID (36 chars)
 *   0x0D0 ( 48B): subsystem   - ASCII NUL-terminated subsystem label
 *   0x100 (  8B): hdr_offset  - uint64_t BE (0 for primary, >= hdr_size for secondary)
 *   0x108 (184B): _padding    - Reserved, must be zero
 *   0x1C0 ( 64B): csum        - Binary header (+ JSON area) checksum (32B SHA-256 + 32B zero)
 *   0x200 (3584B): _padding4096 - Reserved, must be zero
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes */
#define KIRA_LUKS_OK                   0
#define KIRA_LUKS_ERR_ARGS            -1
#define KIRA_LUKS_ERR_TRUNCATED       -2
#define KIRA_LUKS_ERR_MAGIC           -3
#define KIRA_LUKS_ERR_VERSION         -4
#define KIRA_LUKS_ERR_HDR_SIZE        -5
#define KIRA_LUKS_ERR_SEQID           -6
#define KIRA_LUKS_ERR_OFFSET          -7
#define KIRA_LUKS_ERR_STRING          -8
#define KIRA_LUKS_ERR_UUID            -9
#define KIRA_LUKS_ERR_UNSUPPORTED_ALG -10
#define KIRA_LUKS_ERR_PADDING         -11
#define KIRA_LUKS_ERR_CHECKSUM        -12
#define KIRA_LUKS_ERR_BUFFER_SMALL    -13
#define KIRA_LUKS_ERR_UUID_MISMATCH   -14
#define KIRA_LUKS_ERR_NO_VALID_HDR    -15
#define KIRA_LUKS_ERR_SALT            -16
#define KIRA_LUKS_ERR_KEY_SIZE        -17
#define KIRA_LUKS_ERR_ITERATIONS      -18
#define KIRA_LUKS_ERR_KEYSLOT_BOUNDS  -19

/* LUKS2 binary header layout constants */
#define KIRA_LUKS2_HDR_BIN_SIZE       4096U
#define KIRA_LUKS2_MAGIC_LEN          6U
#define KIRA_LUKS2_VERSION            2U
#define KIRA_LUKS2_HDR_SIZE_MIN       16384ULL     /* 16 KiB */
#define KIRA_LUKS2_HDR_SIZE_MAX       4194304ULL   /* 4 MiB  */

#define KIRA_LUKS2_LABEL_SIZE         48U
#define KIRA_LUKS2_CSUM_ALG_SIZE      32U
#define KIRA_LUKS2_SALT_SIZE          64U
#define KIRA_LUKS2_UUID_SIZE          40U
#define KIRA_LUKS2_UUID_STR_LEN       36U
#define KIRA_LUKS2_SUBSYSTEM_SIZE     48U
#define KIRA_LUKS2_CSUM_SIZE          64U
#define KIRA_LUKS2_SHA256_LEN         32U
#define KIRA_LUKS2_MAX_KEY_SIZE       512U

/* Byte offsets in the 4096-byte big-endian binary header */
#define KIRA_LUKS2_OFF_MAGIC          0x000U
#define KIRA_LUKS2_OFF_VERSION        0x006U
#define KIRA_LUKS2_OFF_HDR_SIZE       0x008U
#define KIRA_LUKS2_OFF_SEQID          0x010U
#define KIRA_LUKS2_OFF_LABEL          0x018U
#define KIRA_LUKS2_OFF_CSUM_ALG       0x048U
#define KIRA_LUKS2_OFF_SALT           0x068U
#define KIRA_LUKS2_OFF_UUID           0x0A8U
#define KIRA_LUKS2_OFF_SUBSYSTEM      0x0D0U
#define KIRA_LUKS2_OFF_HDR_OFFSET     0x100U
#define KIRA_LUKS2_OFF_PAD1           0x108U
#define KIRA_LUKS2_PAD1_LEN           184U
#define KIRA_LUKS2_OFF_CSUM           0x1C0U
#define KIRA_LUKS2_OFF_PAD2           0x200U
#define KIRA_LUKS2_PAD2_LEN           3584U

/* Header role determined from magic bytes */
typedef enum {
    KIRA_LUKS_ROLE_UNKNOWN   = 0,
    KIRA_LUKS_ROLE_PRIMARY   = 1, /* "LUKS\xba\xbe" */
    KIRA_LUKS_ROLE_SECONDARY = 2  /* "SKUL\xba\xbe" */
} kira_luks_role_t;

/* Dual-header pair inspection status */
typedef enum {
    KIRA_LUKS_PAIR_BOTH_VALID     = 0,
    KIRA_LUKS_PAIR_PRIMARY_ONLY   = 1,
    KIRA_LUKS_PAIR_SECONDARY_ONLY = 2,
    KIRA_LUKS_PAIR_NONE_VALID     = 3
} kira_luks_pair_status_t;

/* Decoded LUKS2 binary header metadata */
typedef struct {
    kira_luks_role_t role;
    uint8_t          magic[KIRA_LUKS2_MAGIC_LEN];
    uint16_t         version;
    uint64_t         hdr_size;
    uint64_t         seqid;
    char             label[KIRA_LUKS2_LABEL_SIZE];
    char             csum_alg[KIRA_LUKS2_CSUM_ALG_SIZE];
    uint8_t          salt[KIRA_LUKS2_SALT_SIZE];
    char             uuid[KIRA_LUKS2_UUID_SIZE];
    char             subsystem[KIRA_LUKS2_SUBSYSTEM_SIZE];
    uint64_t         hdr_offset;
    uint8_t          csum[KIRA_LUKS2_CSUM_SIZE];
    bool             checksum_verified;
    size_t           hashed_bytes; /* 4096 for binary-only, or hdr_size for full area */
} kira_luks_header_t;

/* Result of inspecting a primary + secondary LUKS2 header pair */
typedef struct {
    kira_luks_pair_status_t status;
    int                     primary_rc;
    int                     secondary_rc;
    kira_luks_header_t      primary;
    kira_luks_header_t      secondary;
    kira_luks_role_t        active_role; /* Header with highest valid seqid */
    bool                    seqid_match;
    bool                    uuid_match;
} kira_luks_pair_report_t;

/* LUKS2 keyslot area and KDF metadata */
typedef struct {
    uint32_t id;
    uint64_t area_offset;
    uint64_t area_size;
    uint32_t key_size;
    uint32_t kdf_iterations;
    uint32_t kdf_memory_kib;
    uint32_t kdf_parallelism;
    uint8_t  salt[KIRA_LUKS2_SALT_SIZE];
    size_t   salt_len;
} kira_luks_keyslot_t;

/* Standalone FIPS 180-4 SHA-256 context */
typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t  buffer[64];
    size_t   buf_len;
} kira_luks_sha256_ctx_t;

/* Volatile secret zeroization (never optimized away by -O2) */
void kira_luks_memzero(void *ptr, size_t len);

/* SHA-256 API */
void kira_luks_sha256_init(kira_luks_sha256_ctx_t *ctx);
void kira_luks_sha256_update(kira_luks_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void kira_luks_sha256_final(kira_luks_sha256_ctx_t *ctx, uint8_t digest[KIRA_LUKS2_SHA256_LEN]);
void kira_luks_sha256(const uint8_t *data, size_t len, uint8_t digest[KIRA_LUKS2_SHA256_LEN]);

/*
 * Derive a key using PBKDF2-HMAC-SHA256.
 * Rejects NULL/empty passphrase, zero/all-zero salt, zero iterations, or
 * zero/oversized key_len. Wipes all stack key/passphrase buffers via
 * kira_luks_memzero() before returning.
 */
int kira_luks_pbkdf2_sha256(const uint8_t *passphrase,
                            size_t pass_len,
                            const uint8_t *salt,
                            size_t salt_len,
                            uint32_t iterations,
                            uint8_t *out_key,
                            size_t key_len);

/*
 * Validate LUKS2 keyslot bounds and KDF parameters with overflow-safe checks:
 *   - hdr_size must be a valid LUKS2 header size
 *   - key_size must be in [1, KIRA_LUKS2_MAX_KEY_SIZE]
 *   - kdf_iterations must be >= 1
 *   - salt_len must be in [1, KIRA_LUKS2_SALT_SIZE] and salt bytes non-zero
 *   - area_offset >= 2 * hdr_size, area_size >= key_size,
 *     area_offset + area_size does not overflow uint64_t and <= device_size
 */
int kira_luks_validate_keyslot(const kira_luks_keyslot_t *slot,
                               uint64_t hdr_size,
                               uint64_t device_size);

/* Helper validation utilities */
bool kira_luks_is_valid_hdr_size(uint64_t hdr_size);
bool kira_luks_is_valid_uuid(const char *uuid);

/*
 * Initialize a header specification with safe LUKS2 defaults:
 *   role = PRIMARY, version = 2, hdr_size = 16384, seqid = 1,
 *   csum_alg = "sha256", hdr_offset = 0.
 */
void kira_luks_header_init_defaults(kira_luks_header_t *hdr);

/*
 * Construct a standard 4096-byte big-endian LUKS2 binary header and embed its
 * SHA-256 checksum (with the 64-byte csum field zeroed during hashing).
 *
 * If json_area is non-NULL (with json_len > 0), the checksum covers the 4096-byte
 * binary header followed by json_area[0..json_len-1] and zero-padding up to
 * spec->hdr_size (matching full on-disk LUKS2 header area hashing).
 * If json_area is NULL and json_len == 0, the checksum covers the 4096-byte
 * binary header alone.
 */
int kira_luks_build_header(const kira_luks_header_t *spec,
                           uint8_t out_hdr[KIRA_LUKS2_HDR_BIN_SIZE],
                           const uint8_t *json_area,
                           size_t json_len);

/*
 * Build a complete LUKS2 header area (4096-byte binary header + JSON area
 * padded with NUL bytes to spec->hdr_size) into out_area[0..out_cap-1].
 */
int kira_luks_build_area(const kira_luks_header_t *spec,
                         const char *json_str,
                         uint8_t *out_area,
                         size_t out_cap);

/*
 * Parse and strictly validate a LUKS2 binary header (4096 bytes) or a full
 * LUKS2 header area (len >= hdr_size).
 *
 * - If len == 4096: verifies the embedded SHA-256 checksum over the 4096-byte
 *   binary header (with csum zeroed).
 * - If len > 4096: requires len >= hdr_size and verifies the embedded SHA-256
 *   checksum over the full hdr_size bytes (binary header + JSON area).
 */
int kira_luks_parse_header(const uint8_t *buf, size_t len, kira_luks_header_t *out);

/*
 * Compute the expected SHA-256 checksum for a raw LUKS2 header buffer
 * (4096-byte binary header, or full hdr_size area) with the csum field zeroed.
 */
int kira_luks_compute_checksum(const uint8_t *buf,
                               size_t len,
                               uint8_t out_digest[KIRA_LUKS2_SHA256_LEN]);

/*
 * Inspect a primary and secondary LUKS2 header pair (e.g., from offset 0 and
 * offset hdr_size on disk), verifying UUID consistency and selecting the
 * active header with the highest valid seqid.
 */
int kira_luks_inspect_pair(const uint8_t *primary_buf,
                           size_t primary_len,
                           const uint8_t *secondary_buf,
                           size_t secondary_len,
                           kira_luks_pair_report_t *report);

/* Format a human-readable summary of a parsed LUKS2 header */
int kira_luks_format_summary(const kira_luks_header_t *hdr, char *out, size_t out_cap);

/* Convert a KIRA_LUKS_* status code to a static human-readable string */
const char *kira_luks_strerror(int rc);

/*
 * RFC-W23-T1 N22 KiraCryptSwap Part 2: Ephemeral Swap Cipher Gate &
 * Unauthenticated S4 Hibernation Block.
 *
 * Returns 0 ONLY when cipher is strictly "aes-xts-plain64", key_bits == 256,
 * and allow_unauth_s4 == 0; otherwise returns -1.
 */
int kira_luks_validate_ephemeral_swap(const char *cipher,
                                      uint32_t key_bits,
                                      int allow_unauth_s4);

/*
 * Wipe an ephemeral swap key buffer using volatile unsigned char writes
 * immune to compiler dead-store elimination. Safe no-op for NULL or len == 0.
 */
void kira_luks_wipe_ephemeral_key(void *key, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LUKS_H */
