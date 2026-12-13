#ifndef KIRA_DELTA_H
#define KIRA_DELTA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.9.0 Binary Delta Patch Encoder & Applier (OTA Updates)
 * Pure C11, 100% self-contained, zero external dependencies, zero heap allocations.
 *
 * Implements:
 *   - Deterministic binary delta encoding (COPY + LITERAL + END opcodes with
 *     unsigned LEB128 varint operands and a 2-way associative rolling hash index)
 *   - 32-byte little-endian binary patch header ("KDLT" magic, version, flags,
 *     source/target lengths, IEEE 802.3 CRC32 for source, target, and patch integrity)
 *   - Strict bounds-checked delta application with exact byte-for-byte target
 *     CRC32 verification and rejection of truncated, malformed, mismatched, or
 *     bit-flipped patches
 *   - Patch inspection & pre-flight verification utilities for OTA staging
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes (negative on failure; >= 0 byte count on diff/apply) */
#define KIRA_DELTA_OK               0
#define KIRA_DELTA_ERR_ARGS        -1   /* Invalid NULL pointer or parameter */
#define KIRA_DELTA_ERR_BUFSIZE     -2   /* Output or patch buffer too small */
#define KIRA_DELTA_ERR_MAGIC       -3   /* Missing or invalid "KDLT" header magic */
#define KIRA_DELTA_ERR_VERSION     -4   /* Unsupported patch format version or flags */
#define KIRA_DELTA_ERR_TRUNCATED   -5   /* Patch shorter than header or declared payload */
#define KIRA_DELTA_ERR_PATCH_CRC   -6   /* Patch header/payload CRC32 mismatch */
#define KIRA_DELTA_ERR_SRC_MISMATCH -7  /* Source image length or CRC32 mismatch */
#define KIRA_DELTA_ERR_CORRUPT     -8   /* Malformed opcode, varint, or out-of-bounds copy */
#define KIRA_DELTA_ERR_DST_CRC     -9   /* Reconstructed target CRC32 mismatch */
#define KIRA_DELTA_ERR_TOO_LARGE   -10  /* Buffer exceeds 32-bit format limit */

/* Wire format constants */
#define KIRA_DELTA_MAGIC_0          0x4BU /* 'K' */
#define KIRA_DELTA_MAGIC_1          0x44U /* 'D' */
#define KIRA_DELTA_MAGIC_2          0x4CU /* 'L' */
#define KIRA_DELTA_MAGIC_3          0x54U /* 'T' */
#define KIRA_DELTA_VERSION          1U
#define KIRA_DELTA_HEADER_SIZE      32U

/* Patch stream opcodes */
#define KIRA_DELTA_OP_END           0x00U /* End of opcode stream */
#define KIRA_DELTA_OP_LITERAL       0x01U /* uleb128(len) + raw literal bytes */
#define KIRA_DELTA_OP_COPY          0x02U /* uleb128(old_offset) + uleb128(len) */

/* Parsed 32-byte binary patch header */
typedef struct {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t flags;
    uint32_t old_len;
    uint32_t new_len;
    uint32_t old_crc32;
    uint32_t new_crc32;
    uint32_t payload_len;
    uint32_t patch_crc32;
} kira_delta_header_t;

/* Decoded patch opcode statistics */
typedef struct {
    uint32_t copy_ops;
    uint32_t literal_ops;
    uint32_t copy_bytes;
    uint32_t literal_bytes;
    uint32_t total_patch_bytes;
} kira_delta_stats_t;

/*
 * Compute standard IEEE 802.3 CRC32 (polynomial 0xEDB88320, reflected).
 * Safe to call with data == NULL when len == 0.
 */
uint32_t kira_delta_crc32(const uint8_t *data, size_t len);

/*
 * Encode a binary delta patch transforming old_buf[0..old_len-1] into
 * new_buf[0..new_len-1], writing the patch into patch_buf[0..patch_cap-1].
 *
 * Returns:
 *   >= KIRA_DELTA_HEADER_SIZE : exact patch size in bytes written to patch_buf
 *   < 0                       : KIRA_DELTA_ERR_* code
 */
ptrdiff_t kira_delta_diff(const uint8_t *old_buf, size_t old_len,
                          const uint8_t *new_buf, size_t new_len,
                          uint8_t *patch_buf, size_t patch_cap);

/*
 * Apply a binary delta patch to old_buf[0..old_len-1], writing the
 * reconstructed target image into out_buf[0..out_cap-1].
 *
 * Verifies header magic, version/flags, patch CRC32, source length & CRC32,
 * opcode bounds, exact output length, and final target CRC32.
 * old_buf and out_buf must not overlap.
 *
 * Returns:
 *   >= 0 : exact reconstructed target size in bytes written to out_buf
 *   < 0  : KIRA_DELTA_ERR_* code
 */
ptrdiff_t kira_delta_apply(const uint8_t *old_buf, size_t old_len,
                           const uint8_t *patch_buf, size_t patch_len,
                           uint8_t *out_buf, size_t out_cap);

/*
 * Parse and validate a patch's header, integrity CRC32, and opcode stream
 * structure without requiring the source image.
 * hdr_out and stats_out are optional (may be NULL).
 *
 * Returns KIRA_DELTA_OK on success or a negative KIRA_DELTA_ERR_* code.
 */
int kira_delta_inspect(const uint8_t *patch_buf, size_t patch_len,
                       kira_delta_header_t *hdr_out,
                       kira_delta_stats_t *stats_out);

/*
 * Pre-flight verify that a patch is valid and cleanly applicable to
 * old_buf[0..old_len-1] (checks patch integrity, source length/CRC32,
 * and every COPY range against old_len).
 *
 * Returns KIRA_DELTA_OK on success or a negative KIRA_DELTA_ERR_* code.
 */
int kira_delta_verify(const uint8_t *old_buf, size_t old_len,
                      const uint8_t *patch_buf, size_t patch_len);

/*
 * Return a static human-readable description for a KIRA_DELTA_* status code.
 */
const char *kira_delta_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DELTA_H */
