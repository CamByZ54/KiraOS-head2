#ifndef KIRA_APK_MANIFEST_H
#define KIRA_APK_MANIFEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.6.0 Android Binary XML (AXML / AndroidManifest.xml) Parser
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses real Android AXML binary chunks (ResChunk_header, RES_XML_TYPE,
 * RES_STRING_POOL_TYPE with both UTF-8 and UTF-16LE decoding, and
 * RES_XML_START_ELEMENT_TYPE attribute extraction) and provides a spec-compliant
 * synthetic AXML binary builder for testing.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_AXML_OK                  0
#define KIRA_AXML_ERR_ARGS           -1
#define KIRA_AXML_ERR_TRUNCATED      -2
#define KIRA_AXML_ERR_MAGIC          -3
#define KIRA_AXML_ERR_FORMAT         -4
#define KIRA_AXML_ERR_BOUNDS         -5
#define KIRA_AXML_ERR_NO_STRING_POOL -6
#define KIRA_AXML_ERR_NO_MANIFEST    -7
#define KIRA_AXML_ERR_NOMEM          -8
#define KIRA_AXML_ERR_BUF_TOO_SMALL  -9

/* Android ResChunk_header types (AOSP ResourceTypes.h) */
#define KIRA_AXML_RES_NULL_TYPE                0x0000U
#define KIRA_AXML_RES_STRING_POOL_TYPE         0x0001U
#define KIRA_AXML_RES_XML_TYPE                 0x0003U
#define KIRA_AXML_RES_XML_START_NAMESPACE_TYPE 0x0100U
#define KIRA_AXML_RES_XML_END_NAMESPACE_TYPE   0x0101U
#define KIRA_AXML_RES_XML_START_ELEMENT_TYPE   0x0102U
#define KIRA_AXML_RES_XML_END_ELEMENT_TYPE     0x0103U
#define KIRA_AXML_RES_XML_CDATA_TYPE           0x0104U
#define KIRA_AXML_RES_XML_RESOURCE_MAP_TYPE    0x0180U

/* ResStringPool_header flags */
#define KIRA_AXML_SORTED_FLAG (1U << 0)
#define KIRA_AXML_UTF8_FLAG   (1U << 8)

/* Res_value data types */
#define KIRA_AXML_TYPE_NULL        0x00U
#define KIRA_AXML_TYPE_REFERENCE   0x01U
#define KIRA_AXML_TYPE_STRING      0x03U
#define KIRA_AXML_TYPE_INT_DEC     0x10U
#define KIRA_AXML_TYPE_INT_HEX     0x11U
#define KIRA_AXML_TYPE_INT_BOOLEAN 0x12U

/* Standard Android framework attribute resource IDs */
#define KIRA_AXML_ATTR_ID_NAME               0x01010003U
#define KIRA_AXML_ATTR_ID_MIN_SDK_VERSION    0x0101020CU
#define KIRA_AXML_ATTR_ID_VERSION_CODE       0x0101021BU
#define KIRA_AXML_ATTR_ID_VERSION_NAME       0x0101021CU
#define KIRA_AXML_ATTR_ID_TARGET_SDK_VERSION 0x01010270U

/* Structural sizes & limits */
#define KIRA_AXML_CHUNK_HEADER_SIZE   8U
#define KIRA_AXML_STRING_POOL_HDR_SZ 28U
#define KIRA_AXML_XML_NODE_HDR_SZ    16U
#define KIRA_AXML_ATTR_EXT_SIZE      20U
#define KIRA_AXML_ATTR_ITEM_SIZE     20U

#define KIRA_AXML_PACKAGE_MAX       256U
#define KIRA_AXML_VERSION_NAME_MAX  128U
#define KIRA_AXML_PERM_MAX          128U
#define KIRA_AXML_MAX_PERMISSIONS    32U
#define KIRA_AXML_MAX_STRINGS     65536U

/* Parsed ResChunk_header */
typedef struct {
    uint16_t type;
    uint16_t header_size;
    uint32_t size;
} kira_axml_chunk_header_t;

/* Decoded Android StringPool (all strings normalized to NUL-terminated UTF-8) */
typedef struct {
    uint32_t string_count;
    uint32_t style_count;
    uint32_t flags;
    bool     is_utf8;
    char   **strings;
} kira_axml_string_pool_t;

/* Extracted AndroidManifest.xml metadata */
typedef struct {
    bool     has_manifest;
    bool     has_version_code;
    bool     has_uses_sdk;
    bool     has_min_sdk;
    bool     has_target_sdk;
    bool     string_pool_utf8;

    uint32_t string_pool_count;
    uint32_t element_count;

    char     package_name[KIRA_AXML_PACKAGE_MAX];
    int32_t  version_code;
    char     version_name[KIRA_AXML_VERSION_NAME_MAX];

    int32_t  min_sdk_version;
    int32_t  target_sdk_version;

    uint32_t permission_count;
    uint32_t total_permissions_seen;
    char     permissions[KIRA_AXML_MAX_PERMISSIONS][KIRA_AXML_PERM_MAX];
} kira_axml_manifest_t;

/*
 * Reads and validates a little-endian 8-byte ResChunk_header at buf + offset.
 * Validates header_size >= 8, size >= header_size, and offset + size <= len.
 */
int kira_axml_read_chunk_header(const uint8_t *buf, size_t len, size_t offset,
                                kira_axml_chunk_header_t *out_hdr);

/*
 * Parses a RES_STRING_POOL_TYPE (0x0001) chunk into UTF-8 strings, supporting
 * both UTF-8 (KIRA_AXML_UTF8_FLAG) and UTF-16LE (including surrogate pairs).
 * Caller must release *out_pool with kira_axml_string_pool_free().
 */
int kira_axml_parse_string_pool(const uint8_t *chunk, size_t chunk_len,
                                kira_axml_string_pool_t *out_pool);

/*
 * Frees all heap allocations inside a parsed StringPool and zeroes the struct.
 */
void kira_axml_string_pool_free(kira_axml_string_pool_t *pool);

/*
 * Returns the UTF-8 string at `index`, or NULL if out of range / negative.
 */
const char *kira_axml_string_pool_get(const kira_axml_string_pool_t *pool,
                                      int32_t index);

/*
 * Parses a complete Android Binary XML (RES_XML_TYPE) AndroidManifest.xml
 * buffer and extracts <manifest>, <uses-sdk>, and up to 32 <uses-permission>
 * elements.
 */
int kira_axml_parse_manifest(const uint8_t *buf, size_t len,
                             kira_axml_manifest_t *out_manifest);

/*
 * Builds a spec-compliant synthetic Android Binary XML (AXML) buffer from
 * `spec`, using either a UTF-8 (use_utf8_pool = true) or UTF-16LE
 * (use_utf8_pool = false) RES_STRING_POOL_TYPE chunk.
 *
 * Writes the encoded bytes to out_buf (up to out_cap) and sets *out_len.
 * If out_buf is NULL and out_cap is 0, computes the required size in *out_len
 * and returns KIRA_AXML_ERR_BUF_TOO_SMALL.
 */
int kira_axml_build_synthetic(const kira_axml_manifest_t *spec,
                              bool use_utf8_pool,
                              uint8_t *out_buf, size_t out_cap,
                              size_t *out_len);

/*
 * Returns true if `permission` is present in manifest->permissions.
 */
bool kira_axml_has_permission(const kira_axml_manifest_t *manifest,
                              const char *permission);

/*
 * Returns a human-readable string for a KIRA_AXML_* status code.
 */
const char *kira_axml_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_APK_MANIFEST_H */
