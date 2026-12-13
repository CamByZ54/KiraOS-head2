#ifndef KIRA_OTA_VERITY_BUNDLE_H
#define KIRA_OTA_VERITY_BUNDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v3.0.0 Atomic A/B OTA Signed Update Bundle (KIRAOTA3)
 * Binary Codec, dm-verity Root Hash Manifest & Anti-Rollback SPL Verifier
 * ========================================================================= */

#define KIRA_OTAB_MAGIC             "KIRAOTA3"
#define KIRA_OTAB_MAGIC_LEN         8U
#define KIRA_OTAB_FORMAT_VERSION    3U

#define KIRA_OTAB_SHA256_LEN        32U
#define KIRA_OTAB_SIG_LEN           32U
#define KIRA_OTAB_MAX_SALT_LEN      32U
#define KIRA_OTAB_VERSION_MAX_LEN   32U
#define KIRA_OTAB_PART_NAME_MAX_LEN 32U
#define KIRA_OTAB_MAX_PARTITIONS    4U
#define KIRA_OTAB_DEFAULT_VERITY_BS 4096U

/* Wire layout sizes (little-endian, packed on wire) */
#define KIRA_OTAB_WIRE_HEADER_SIZE  128U
#define KIRA_OTAB_WIRE_ENTRY_SIZE   160U

/* Bundle-level flags */
#define KIRA_OTAB_FLAG_AB_ATOMIC         (1U << 0)
#define KIRA_OTAB_FLAG_DMVERITY_REQUIRED (1U << 1)
#define KIRA_OTAB_FLAG_SIGNED            (1U << 2)

/* Partition-level flags */
#define KIRA_OTAB_PFLAG_VERITY_PROTECTED (1U << 0)
#define KIRA_OTAB_PFLAG_CRITICAL         (1U << 1)

typedef enum {
    KIRA_OTAB_OK = 0,
    KIRA_OTAB_ERR_INVALID_ARG = -1,
    KIRA_OTAB_ERR_BUFFER_TOO_SMALL = -2,
    KIRA_OTAB_ERR_TRUNCATED = -3,
    KIRA_OTAB_ERR_BAD_MAGIC = -4,
    KIRA_OTAB_ERR_UNSUPPORTED_VER = -5,
    KIRA_OTAB_ERR_INVALID_SPL = -6,
    KIRA_OTAB_ERR_INVALID_PART_COUNT = -7,
    KIRA_OTAB_ERR_INVALID_PART_TYPE = -8,
    KIRA_OTAB_ERR_DUPLICATE_PART = -9,
    KIRA_OTAB_ERR_MANIFEST_DIGEST = -10,
    KIRA_OTAB_ERR_SIGNATURE_INVALID = -11,
    KIRA_OTAB_ERR_ROLLBACK_BLOCKED = -12,
    KIRA_OTAB_ERR_MIN_SPL_UNMET = -13,
    KIRA_OTAB_ERR_INVALID_SLOT = -14,
    KIRA_OTAB_ERR_PAYLOAD_SIZE = -15,
    KIRA_OTAB_ERR_PAYLOAD_DIGEST = -16,
    KIRA_OTAB_ERR_VERITY_MISMATCH = -17,
    KIRA_OTAB_ERR_NO_MEMORY = -18
} kira_otab_err_t;

typedef enum {
    KIRA_OTAB_PART_KERNEL = 0,
    KIRA_OTAB_PART_INITRAMFS = 1,
    KIRA_OTAB_PART_ROOTFS = 2,
    KIRA_OTAB_PART_BOOTLOADER = 3
} kira_otab_part_type_t;

typedef enum {
    KIRA_OTAB_SLOT_A = 0,
    KIRA_OTAB_SLOT_B = 1,
    KIRA_OTAB_SLOT_INVALID = 255
} kira_otab_slot_t;

typedef struct {
    kira_otab_part_type_t type;
    char                  name[KIRA_OTAB_PART_NAME_MAX_LEN];
    uint32_t              flags;
    uint32_t              verity_block_size;
    uint32_t              verity_salt_len;
    uint64_t              payload_offset;
    uint64_t              byte_size;
    uint8_t               payload_sha256[KIRA_OTAB_SHA256_LEN];
    uint8_t               verity_root_hash[KIRA_OTAB_SHA256_LEN];
    uint8_t               verity_salt[KIRA_OTAB_MAX_SALT_LEN];
} kira_otab_part_entry_t;

typedef struct {
    uint16_t               format_version;
    uint16_t               flags;
    char                   target_version[KIRA_OTAB_VERSION_MAX_LEN];
    uint32_t               security_patch_level; /* YYYYMMDD */
    uint32_t               min_compatible_spl;   /* YYYYMMDD */
    uint64_t               build_timestamp;      /* Unix epoch seconds */
    uint32_t               partition_count;
    kira_otab_part_entry_t partitions[KIRA_OTAB_MAX_PARTITIONS];
    uint8_t                manifest_sha256[KIRA_OTAB_SHA256_LEN];
    uint8_t                signature[KIRA_OTAB_SIG_LEN];
} kira_otab_bundle_t;

typedef struct {
    kira_otab_err_t  status;
    bool             eligible;
    kira_otab_slot_t current_slot;
    kira_otab_slot_t target_slot;
    uint32_t         current_spl;
    uint32_t         bundle_spl;
} kira_otab_eligibility_t;

/* Self-contained SHA-256 context (prefixed to prevent symbol collisions) */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buffer[64];
    size_t   buffer_len;
} kira_otab_sha256_ctx_t;

/* SHA-256 & HMAC-SHA256 primitives */
void kira_otab_sha256_init(kira_otab_sha256_ctx_t *ctx);
void kira_otab_sha256_update(kira_otab_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void kira_otab_sha256_final(kira_otab_sha256_ctx_t *ctx, uint8_t out[KIRA_OTAB_SHA256_LEN]);
void kira_otab_sha256(const uint8_t *data, size_t len, uint8_t out[KIRA_OTAB_SHA256_LEN]);
void kira_otab_hmac_sha256(const uint8_t *key, size_t key_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t out[KIRA_OTAB_SIG_LEN]);

/* Helpers & validation */
bool        kira_otab_spl_is_valid(uint32_t spl_yyyymmdd);
const char *kira_otab_part_type_name(kira_otab_part_type_t type);
const char *kira_otab_slot_name(kira_otab_slot_t slot);
const char *kira_otab_err_str(kira_otab_err_t err);

/* Bundle construction & lookup */
kira_otab_err_t kira_otab_bundle_init(kira_otab_bundle_t *bundle,
                                      const char *target_version,
                                      uint32_t security_patch_level,
                                      uint32_t min_compatible_spl,
                                      uint64_t build_timestamp);

kira_otab_err_t kira_otab_bundle_add_partition(kira_otab_bundle_t *bundle,
                                               const kira_otab_part_entry_t *entry);

const kira_otab_part_entry_t *kira_otab_find_partition(const kira_otab_bundle_t *bundle,
                                                       kira_otab_part_type_t type);

/* dm-verity Merkle root hash computation & per-partition verification */
kira_otab_err_t kira_otab_compute_verity_root(const uint8_t *data,
                                              size_t data_len,
                                              uint32_t block_size,
                                              const uint8_t *salt,
                                              size_t salt_len,
                                              uint8_t out_root[KIRA_OTAB_SHA256_LEN]);

kira_otab_err_t kira_otab_build_partition_entry(kira_otab_part_entry_t *out_entry,
                                                kira_otab_part_type_t type,
                                                uint32_t flags,
                                                uint64_t payload_offset,
                                                const uint8_t *payload,
                                                size_t payload_len,
                                                uint32_t verity_block_size,
                                                const uint8_t *verity_salt,
                                                size_t verity_salt_len);

kira_otab_err_t kira_otab_verify_partition_payload(const kira_otab_part_entry_t *entry,
                                                   const uint8_t *payload,
                                                   size_t payload_len);

/* Binary KIRAOTA3 codec */
size_t kira_otab_encoded_size(const kira_otab_bundle_t *bundle);

kira_otab_err_t kira_otab_encode(const kira_otab_bundle_t *bundle,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len);

kira_otab_err_t kira_otab_encode_signed(kira_otab_bundle_t *bundle,
                                        const uint8_t *signing_key,
                                        size_t key_len,
                                        uint8_t *out_buf,
                                        size_t out_cap,
                                        size_t *out_len);

kira_otab_err_t kira_otab_decode(const uint8_t *buf,
                                 size_t buf_len,
                                 kira_otab_bundle_t *out_bundle);

kira_otab_err_t kira_otab_verify_signature(const kira_otab_bundle_t *bundle,
                                           const uint8_t *signing_key,
                                           size_t key_len);

/* Anti-rollback security-patch verifier & inactive A/B target slot selector */
kira_otab_err_t kira_otavb_check_rollback(uint64_t current_sec_ver,
                                          uint64_t candidate_sec_ver);

kira_otab_eligibility_t kira_otab_check_eligibility(const kira_otab_bundle_t *bundle,
                                                    uint32_t current_spl,
                                                    kira_otab_slot_t current_slot);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_OTA_VERITY_BUNDLE_H */
