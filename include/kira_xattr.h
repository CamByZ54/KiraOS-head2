#ifndef KIRA_XATTR_H
#define KIRA_XATTR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wire format magic & version for portable .kira xattr manifests */
#define KIRA_XATTR_MAGIC_0      'K'
#define KIRA_XATTR_MAGIC_1      'X'
#define KIRA_XATTR_MAGIC_2      'A'
#define KIRA_XATTR_MAGIC_3      'T'
#define KIRA_XATTR_VERSION      1U
#define KIRA_XATTR_HEADER_SIZE  20U
#define KIRA_XATTR_ENTRY_HDR    8U

/* Linux VFS / KiraOS limits */
#define KIRA_XATTR_NAME_MAX     255U
#define KIRA_XATTR_VALUE_MAX    65536U
#define KIRA_XATTR_MAX_ENTRIES  1024U

/* Standard KiraOS v2.3.0 immutable .kira package xattr keys */
#define KIRA_XATTR_KEY_SIG      "security.kira.sig"
#define KIRA_XATTR_KEY_SANDBOX  "security.kira.sandbox"
#define KIRA_XATTR_KEY_TAGS     "user.kira.tags"

/* Manifest header flags */
#define KIRA_XATTR_FLAG_NONE      0U
#define KIRA_XATTR_FLAG_IMMUTABLE (1U << 0)

/* Namespace allow bitmask flags for policy validation */
#define KIRA_XATTR_ALLOW_USER     (1U << 0)
#define KIRA_XATTR_ALLOW_SECURITY (1U << 1)
#define KIRA_XATTR_ALLOW_TRUSTED  (1U << 2)
#define KIRA_XATTR_ALLOW_SYSTEM   (1U << 3)
#define KIRA_XATTR_ALLOW_ALL      (KIRA_XATTR_ALLOW_USER | KIRA_XATTR_ALLOW_SECURITY | \
                                   KIRA_XATTR_ALLOW_TRUSTED | KIRA_XATTR_ALLOW_SYSTEM)

/* Error codes (0 = success; probe may also return -ENOTSUP / -ENOENT) */
#define KIRA_XATTR_OK             0
#define KIRA_XATTR_ERR_INVALID   -1
#define KIRA_XATTR_ERR_NS        -2
#define KIRA_XATTR_ERR_TOO_LARGE -3
#define KIRA_XATTR_ERR_POLICY    -4
#define KIRA_XATTR_ERR_FORMAT    -5
#define KIRA_XATTR_ERR_CRC       -6
#define KIRA_XATTR_ERR_NOBUF     -7
#define KIRA_XATTR_ERR_NOMEM     -8
#define KIRA_XATTR_ERR_DUPLICATE -9
#define KIRA_XATTR_ERR_IO        -10

/* Linux extended attribute namespace classification */
typedef enum {
    KIRA_XATTR_NS_INVALID  = 0,
    KIRA_XATTR_NS_USER     = 1, /* "user."     */
    KIRA_XATTR_NS_SECURITY = 2, /* "security." */
    KIRA_XATTR_NS_TRUSTED  = 3, /* "trusted."  */
    KIRA_XATTR_NS_SYSTEM   = 4  /* "system."   */
} kira_xattr_ns_t;

/* Policy configuration for validating xattr entries and package manifests */
typedef struct {
    uint32_t allowed_ns_mask;       /* Bitmask of KIRA_XATTR_ALLOW_* */
    size_t   max_value_len;         /* <= KIRA_XATTR_VALUE_MAX (65536) */
    size_t   max_entries;           /* <= KIRA_XATTR_MAX_ENTRIES */
    bool     require_kira_sig;      /* Require security.kira.sig in manifest */
    bool     require_kira_sandbox;  /* Require security.kira.sandbox in manifest */
    bool     restrict_security_pfx; /* If true, security.* keys must start with security.kira. */
} kira_xattr_policy_t;

/* Single extended attribute entry */
typedef struct {
    kira_xattr_ns_t ns;
    char           *name;
    uint8_t        *value;
    size_t          value_len;
} kira_xattr_entry_t;

/* Collection of extended attributes for a file or immutable .kira package */
typedef struct {
    uint16_t            flags;
    kira_xattr_entry_t *entries;
    size_t              count;
    size_t              capacity;
} kira_xattr_manifest_t;

/* Classify an xattr name into its Linux namespace.
 * Rejects NULL, empty names, unknown prefixes, empty suffixes, invalid chars,
 * and names exceeding KIRA_XATTR_NAME_MAX (255 bytes). */
kira_xattr_ns_t kira_xattr_classify_ns(const char *name);

/* Return human-readable namespace string ("user", "security", "trusted", "system", "invalid"). */
const char *kira_xattr_ns_name(kira_xattr_ns_t ns);

/* Populate policy with KiraOS v2.3.0 default immutable .kira package policy:
 * allows user.* and security.* (restricted to security.kira.*), rejects trusted./system.,
 * enforces <= 65536 byte values, and requires security.kira.sig + security.kira.sandbox. */
void kira_xattr_default_policy(kira_xattr_policy_t *policy);

/* Populate a permissive policy allowing all 4 Linux namespaces up to 65536 bytes. */
void kira_xattr_permissive_policy(kira_xattr_policy_t *policy);

/* Validate a single xattr name/value against basic Linux limits and optional policy.
 * If policy is NULL, only basic namespace/name/value_len (<= 65536) validation is performed. */
int kira_xattr_validate_entry(const char *name,
                              const uint8_t *value,
                              size_t value_len,
                              const kira_xattr_policy_t *policy);

/* Validate an entire manifest against a policy (NULL = basic structural & duplicate check). */
int kira_xattr_validate_manifest(const kira_xattr_manifest_t *manifest,
                                 const kira_xattr_policy_t *policy);

/* Manifest lifecycle helpers */
void kira_xattr_manifest_init(kira_xattr_manifest_t *manifest);
void kira_xattr_manifest_free(kira_xattr_manifest_t *manifest);

/* Insert or update an attribute in the manifest (validates name and value_len <= 65536). */
int kira_xattr_manifest_set(kira_xattr_manifest_t *manifest,
                            const char *name,
                            const uint8_t *value,
                            size_t value_len);

/* Convenience helper for NUL-terminated string values (stores bytes without trailing NUL). */
int kira_xattr_manifest_set_str(kira_xattr_manifest_t *manifest,
                                const char *name,
                                const char *value_str);

/* Look up an entry by exact name; returns NULL if not found. */
const kira_xattr_entry_t *kira_xattr_manifest_get(const kira_xattr_manifest_t *manifest,
                                                  const char *name);

/* Remove an entry by exact name; returns KIRA_XATTR_OK or KIRA_XATTR_ERR_INVALID if absent. */
int kira_xattr_manifest_remove(kira_xattr_manifest_t *manifest, const char *name);

/* Compute standard IEEE 802.3 CRC-32 checksum. */
uint32_t kira_xattr_crc32(const uint8_t *data, size_t len);

/* Encode a manifest into the portable binary "KXAT" wire format with CRC-32.
 * Pass out_buf == NULL to query the exact required byte length in *out_len. */
int kira_xattr_pack(const kira_xattr_manifest_t *manifest,
                    uint8_t *out_buf,
                    size_t out_cap,
                    size_t *out_len);

/* Decode and integrity-verify a portable binary "KXAT" manifest.
 * On success, out_manifest is populated (caller must call kira_xattr_manifest_free).
 * On error, out_manifest is left empty. */
int kira_xattr_unpack(const uint8_t *buf,
                      size_t len,
                      kira_xattr_manifest_t *out_manifest);

/* Safely probe extended attributes of a live filesystem path using POSIX/Linux
 * listxattr/getxattr (or llistxattr/lgetxattr when follow_symlinks is false).
 * Returns KIRA_XATTR_OK (0) on success, -ENOTSUP if the filesystem does not
 * support xattrs, or a negative error code on I/O / invalid arguments. */
int kira_xattr_probe_file(const char *path,
                          kira_xattr_manifest_t *out_manifest,
                          bool follow_symlinks);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_XATTR_H */
