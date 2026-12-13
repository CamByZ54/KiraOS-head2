#ifndef KIRA_OCI_IMAGE_H
#define KIRA_OCI_IMAGE_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.5.0 OCI Image Specification v1.1 (index.json, manifest.json)
 * Parser & Platform/Layer Digest Verifier.
 *
 * Pure C11, 100% self-contained, zero external libraries.
 * All public symbols are prefixed with kira_oci_ / KIRA_OCI_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_OCI_OK                  0
#define KIRA_OCI_ERR_ARGS           -1
#define KIRA_OCI_ERR_SYNTAX         -2
#define KIRA_OCI_ERR_SCHEMA         -3
#define KIRA_OCI_ERR_MISSING_FIELD  -4
#define KIRA_OCI_ERR_BAD_DIGEST     -5
#define KIRA_OCI_ERR_BAD_SIZE       -6
#define KIRA_OCI_ERR_OVERFLOW       -7
#define KIRA_OCI_ERR_TOO_MANY       -8
#define KIRA_OCI_ERR_STR_TOO_LONG   -9
#define KIRA_OCI_ERR_DEPTH          -10
#define KIRA_OCI_ERR_DUP_LAYER      -11

/* Structural limits */
#define KIRA_OCI_MAX_LAYERS         32U
#define KIRA_OCI_MAX_MANIFESTS      32U
#define KIRA_OCI_MEDIA_TYPE_MAX     128U
#define KIRA_OCI_DIGEST_MAX         144U /* "sha512:" (7) + 128 hex + NUL = 136 */
#define KIRA_OCI_PLATFORM_STR_MAX   64U
#define KIRA_OCI_REF_NAME_MAX       128U
#define KIRA_OCI_MAX_LAYER_BYTES    4294967296ULL /* 4 GiB max per single layer */

/* Well-known OCI Image Spec v1.1 media types */
#define KIRA_OCI_MT_INDEX_V1        "application/vnd.oci.image.index.v1+json"
#define KIRA_OCI_MT_MANIFEST_V1     "application/vnd.oci.image.manifest.v1+json"
#define KIRA_OCI_MT_CONFIG_V1       "application/vnd.oci.image.config.v1+json"
#define KIRA_OCI_MT_LAYER_TAR_GZIP  "application/vnd.oci.image.layer.v1.tar+gzip"
#define KIRA_OCI_MT_LAYER_TAR_ZSTD  "application/vnd.oci.image.layer.v1.tar+zstd"
#define KIRA_OCI_MT_LAYER_TAR       "application/vnd.oci.image.layer.v1.tar"

typedef enum {
    KIRA_OCI_ALG_UNKNOWN = 0,
    KIRA_OCI_ALG_SHA256  = 1,
    KIRA_OCI_ALG_SHA512  = 2
} kira_oci_digest_alg_t;

/* OCI Image Index platform object */
typedef struct {
    char os[KIRA_OCI_PLATFORM_STR_MAX];
    char architecture[KIRA_OCI_PLATFORM_STR_MAX];
    char os_version[KIRA_OCI_PLATFORM_STR_MAX];
    char variant[KIRA_OCI_PLATFORM_STR_MAX];
} kira_oci_platform_t;

/* OCI Content Descriptor (used for config, layers, and index manifests) */
typedef struct {
    char                media_type[KIRA_OCI_MEDIA_TYPE_MAX];
    char                digest[KIRA_OCI_DIGEST_MAX];
    uint64_t            size;
    uint8_t             has_platform;
    kira_oci_platform_t platform;
    char                ref_name[KIRA_OCI_REF_NAME_MAX];
} kira_oci_descriptor_t;

/* Parsed OCI Image Manifest v1.1 (manifest.json) */
typedef struct {
    int                   schema_version;
    char                  media_type[KIRA_OCI_MEDIA_TYPE_MAX];
    char                  artifact_type[KIRA_OCI_MEDIA_TYPE_MAX];
    kira_oci_descriptor_t config;
    kira_oci_descriptor_t layers[KIRA_OCI_MAX_LAYERS];
    size_t                layer_count;
    uint64_t              total_layer_bytes;
} kira_oci_manifest_t;

/* Parsed OCI Image Index v1.1 (index.json) */
typedef struct {
    int                   schema_version;
    char                  media_type[KIRA_OCI_MEDIA_TYPE_MAX];
    char                  artifact_type[KIRA_OCI_MEDIA_TYPE_MAX];
    kira_oci_descriptor_t manifests[KIRA_OCI_MAX_MANIFESTS];
    size_t                manifest_count;
} kira_oci_index_t;

/*
 * Strictly validate an OCI digest string.
 * Accepts ONLY:
 *   - "sha256:<64 lowercase hex chars>"
 *   - "sha512:<128 lowercase hex chars>"
 * Returns 1 if valid, 0 otherwise.
 */
int kira_oci_validate_digest(const char *digest);

/*
 * Classify a validated OCI digest and optionally return a pointer to its
 * hex portion inside `digest`. Returns KIRA_OCI_ALG_UNKNOWN if invalid.
 */
kira_oci_digest_alg_t kira_oci_digest_algorithm(const char *digest,
                                                const char **hex_out);

/*
 * Format a safe OCI Image Layout relative blob path ("blobs/<alg>/<hex>")
 * from a strictly validated digest string.
 * Validates `digest` strictly via kira_oci_digest_algorithm() so no traversal
 * sequences or invalid algorithms can ever be emitted.
 * Returns KIRA_OCI_OK (0) on success, KIRA_OCI_ERR_ARGS on invalid buffers,
 * KIRA_OCI_ERR_BAD_DIGEST on invalid digest, or KIRA_OCI_ERR_STR_TOO_LONG
 * if `out_cap` is insufficient.
 */
int kira_oci_blob_relpath(const char *digest, char *out_buf, size_t out_cap);

/*
 * Parse an OCI Image Manifest v1.1 JSON document.
 * Validates schemaVersion == 2, config descriptor, and up to 32 unique layer
 * descriptors (rejecting duplicate layer digests, single layers > 4 GiB,
 * and total_layer_bytes overflow).
 * Returns KIRA_OCI_OK (0) on success or a negative KIRA_OCI_ERR_* code.
 */
int kira_oci_parse_manifest(const char *json, kira_oci_manifest_t *out);

/*
 * Parse an OCI Image Index v1.1 JSON document (index.json).
 * Validates schemaVersion == 2 and all manifest descriptors (including
 * optional platform metadata and org.opencontainers.image.ref.name).
 * Returns KIRA_OCI_OK (0) on success or a negative KIRA_OCI_ERR_* code.
 */
int kira_oci_parse_index(const char *json, kira_oci_index_t *out);

/*
 * Select the first manifest descriptor in `index` matching `os` and `arch`
 * (e.g., "linux"/"amd64" or "linux"/"arm64").
 * Returns pointer into `index->manifests`, or NULL if not found / bad args.
 */
const kira_oci_descriptor_t *kira_oci_select_platform(const kira_oci_index_t *index,
                                                      const char *os,
                                                      const char *arch);

/*
 * Select the first manifest descriptor in `index` matching `os`, `arch`,
 * and optional `variant` (when `variant` is NULL or empty, matches any variant).
 */
const kira_oci_descriptor_t *kira_oci_select_platform_variant(const kira_oci_index_t *index,
                                                              const char *os,
                                                              const char *arch,
                                                              const char *variant);

/* Human-readable error string for KIRA_OCI_* status codes. */
const char *kira_oci_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_OCI_IMAGE_H */
