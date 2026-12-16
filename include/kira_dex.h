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

/*
 * Contract: kira_dex_adler32
 *   requires:   buf != NULL || len == 0.
 *   ensures:    returns RFC 1950 Adler-32 checksum over buf[0..len-1].
 *   terminates: O(len).
 *   effects:    none (pure).
 */
uint32_t kira_dex_adler32(const uint8_t *buf, size_t len);

/*
 * Contract: kira_dex_detect
 *   requires:   none (returns false if buf == NULL or len < KIRA_DEX_MAGIC_SIZE).
 *   ensures:    returns true iff buf starts with "dex\n035\0".."dex\n040\0".
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_dex_detect(const uint8_t *buf, size_t len);

/*
 * Contract: kira_dex_decode_uleb128
 *   requires:   buf != NULL && out_val != NULL; off <= len.
 *   ensures:    decodes <= 5-byte ULEB128 into *out_val (and *out_consumed if non-NULL),
 *               rejecting truncation or 32-bit overflow.
 *   terminates: O(1) (at most KIRA_DEX_ULEB128_MAX_BYTES iterations).
 *   effects:    writes *out_val and optional *out_consumed.
 */
int kira_dex_decode_uleb128(const uint8_t *buf,
                            size_t len,
                            size_t off,
                            uint32_t *out_val,
                            size_t *out_consumed);

/*
 * Contract: kira_dex_parse
 *   requires:   buf != NULL && out != NULL.
 *   ensures:    validates 112-byte DEX header, section bounds, and Adler-32 checksum; writes *out.
 *   terminates: O(len).
 *   effects:    writes *out.
 */
int kira_dex_parse(const uint8_t *buf, size_t len, kira_dex_info_t *out);

/*
 * Contract: kira_dex_parse_header_only
 *   requires:   buf != NULL && out != NULL.
 *   ensures:    validates 112-byte DEX header and section bounds without full-payload Adler-32; writes *out.
 *   terminates: O(1).
 *   effects:    writes *out.
 */
int kira_dex_parse_header_only(const uint8_t *buf, size_t len, kira_dex_info_t *out);

/*
 * Contract: kira_dex_parse_file
 *   requires:   path != NULL && out != NULL.
 *   ensures:    safely reads DEX file up to KIRA_DEX_MAX_FILE_SIZE and validates via kira_dex_parse().
 *   terminates: O(file_size).
 *   effects:    reads file at path; temporary heap allocation; writes *out.
 */
int kira_dex_parse_file(const char *path, kira_dex_info_t *out);

/*
 * Contract: kira_dex_min_api_level
 *   requires:   none.
 *   ensures:    returns minimum Android API level for DEX version, or 0 if unknown.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
uint32_t kira_dex_min_api_level(uint32_t version);

/*
 * Contract: kira_dex_format_signature
 *   requires:   sig != NULL && buf != NULL && buf_size >= 41.
 *   ensures:    writes 40-char lowercase hex SHA-1 + NUL into buf.
 *   terminates: O(KIRA_DEX_SHA1_SIZE).
 *   effects:    writes buf[0..40].
 */
int kira_dex_format_signature(const uint8_t sig[KIRA_DEX_SHA1_SIZE],
                              char *buf,
                              size_t buf_size);

/*
 * Contract: kira_dex_format_summary
 *   requires:   info != NULL && buf != NULL && buf_size > 0.
 *   ensures:    writes NUL-terminated DEX summary into buf without truncation.
 *   terminates: O(1).
 *   effects:    writes buf[0..buf_size-1].
 */
int kira_dex_format_summary(const kira_dex_info_t *info, char *buf, size_t buf_size);

/*
 * Contract: kira_dex_strerror
 *   requires:   none.
 *   ensures:    returns non-NULL static string describing err.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_dex_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DEX_H */
