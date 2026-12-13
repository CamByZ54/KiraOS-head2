#ifndef KIRA_DEX_H
#define KIRA_DEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Android DEX (Dalvik Executable) Binary Header & Checksum Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses standard 112-byte Android DEX headers ("dex\n035\0".."dex\n040\0") with
 * strict bounds and integer-overflow checking: verifies the Adler-32 checksum
 * over bytes [12..file_size), validates the endian tag (0x12345678), validates
 * header_size (0x70) and table bounds, provides bounds-checked ULEB128 decoding,
 * and extracts string_ids_size, type_ids_size, proto_ids_size, field_ids_size,
 * method_ids_size, class_defs_size, and data/link/map metadata.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_DEX_OK                  0
#define KIRA_DEX_ERR_ARGS           -1
#define KIRA_DEX_ERR_TRUNCATED      -2
#define KIRA_DEX_ERR_MAGIC          -3
#define KIRA_DEX_ERR_VERSION        -4
#define KIRA_DEX_ERR_HEADER_SIZE    -5
#define KIRA_DEX_ERR_ENDIAN         -6
#define KIRA_DEX_ERR_FILE_SIZE      -7
#define KIRA_DEX_ERR_CHECKSUM       -8
#define KIRA_DEX_ERR_SECTION_BOUNDS -9
#define KIRA_DEX_ERR_IO            -10
#define KIRA_DEX_ERR_TOO_LARGE     -11
#define KIRA_DEX_ERR_ULEB128       -12

/* Structural constants */
#define KIRA_DEX_MAGIC_SIZE          8U
#define KIRA_DEX_SHA1_SIZE          20U
#define KIRA_DEX_HEADER_SIZE       112U /* 0x70 */
#define KIRA_DEX_CHECKSUM_START     12U /* Adler-32 covers [12..file_size) */
#define KIRA_DEX_ULEB128_MAX_BYTES   5U /* Max encoded length of a 32-bit ULEB128 */

/* Endian tags */
#define KIRA_DEX_ENDIAN_CONSTANT         0x12345678U
#define KIRA_DEX_REVERSE_ENDIAN_CONSTANT 0x78563412U

/* Supported DEX version range ("dex\n035\0".."dex\n040\0") */
#define KIRA_DEX_VERSION_MIN        35U
#define KIRA_DEX_VERSION_MAX        40U

/* Per-entry sizes of DEX ID/def tables (in bytes) */
#define KIRA_DEX_STRING_ID_ITEM_SIZE  4U
#define KIRA_DEX_TYPE_ID_ITEM_SIZE    4U
#define KIRA_DEX_PROTO_ID_ITEM_SIZE  12U
#define KIRA_DEX_FIELD_ID_ITEM_SIZE   8U
#define KIRA_DEX_METHOD_ID_ITEM_SIZE  8U
#define KIRA_DEX_CLASS_DEF_ITEM_SIZE 32U

/* Limits */
#define KIRA_DEX_MAX_FILE_SIZE  (64U * 1024U * 1024U) /* 64 MiB */

typedef struct {
    /* Raw magic bytes ("dex\n035\0".."dex\n040\0") and parsed numeric version */
    uint8_t  magic[KIRA_DEX_MAGIC_SIZE];
    uint32_t version;

    /* Adler-32 checksum from header and computed over bytes [12..file_size) */
    uint32_t checksum;
    uint32_t computed_checksum;
    bool     checksum_valid;

    /* 20-byte SHA-1 signature stored in header (bytes [12..32)) */
    uint8_t  signature[KIRA_DEX_SHA1_SIZE];

    /* Core header metadata */
    uint32_t file_size;
    uint32_t header_size;
    uint32_t endian_tag;

    /* Link & map sections */
    uint32_t link_size;
    uint32_t link_off;
    uint32_t map_off;

    /* Primary DEX ID and definition tables */
    uint32_t string_ids_size;
    uint32_t string_ids_off;
    uint32_t type_ids_size;
    uint32_t type_ids_off;
    uint32_t proto_ids_size;
    uint32_t proto_ids_off;
    uint32_t field_ids_size;
    uint32_t field_ids_off;
    uint32_t method_ids_size;
    uint32_t method_ids_off;
    uint32_t class_defs_size;
    uint32_t class_defs_off;

    /* Data section */
    uint32_t data_size;
    uint32_t data_off;
} kira_dex_info_t;

/* Compute standard RFC 1950 Adler-32 checksum over a byte buffer */
uint32_t kira_dex_adler32(const uint8_t *buf, size_t len);

/* Quick magic + version check ("dex\n035\0".."dex\n040\0") */
bool kira_dex_detect(const uint8_t *buf, size_t len);

/*
 * Decode an unsigned 32-bit LEB128 (ULEB128) value from buf[off..len).
 * Rejects buffer-end overrun (KIRA_DEX_ERR_TRUNCATED) and malformed >5-byte
 * or 32-bit-overflowing sequences (KIRA_DEX_ERR_ULEB128).
 */
int kira_dex_decode_uleb128(const uint8_t *buf,
                            size_t len,
                            size_t off,
                            uint32_t *out_val,
                            size_t *out_consumed);

/*
 * Parse and validate a complete DEX binary in memory:
 * - Validates 112-byte header, magic/version (035..040), header_size (0x70),
 *   endian_tag (0x12345678), file_size bounds, section table bounds, and
 *   Adler-32 checksum over bytes [12..file_size).
 */
int kira_dex_parse(const uint8_t *buf, size_t len, kira_dex_info_t *out);

/*
 * Parse only the 112-byte DEX header without verifying Adler-32 or requiring
 * the full file payload to be present (sets checksum_valid = false), while
 * still validating header_size, endian_tag, and section table bounds.
 */
int kira_dex_parse_header_only(const uint8_t *buf, size_t len, kira_dex_info_t *out);

/* Read and parse a DEX binary from disk */
int kira_dex_parse_file(const char *path, kira_dex_info_t *out);

/* Return minimum Android API level associated with a DEX version (0 if unknown) */
uint32_t kira_dex_min_api_level(uint32_t version);

/* Format 20-byte SHA-1 signature as a 40-char lowercase hex string */
int kira_dex_format_signature(const uint8_t sig[KIRA_DEX_SHA1_SIZE],
                              char *buf,
                              size_t buf_size);

/* Format a human-readable one-line summary of the inspected DEX binary */
int kira_dex_format_summary(const kira_dex_info_t *info, char *buf, size_t buf_size);

/* Return human-readable error message for a KIRA_DEX_* status code */
const char *kira_dex_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DEX_H */
