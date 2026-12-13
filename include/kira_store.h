#ifndef KIRA_STORE_H
#define KIRA_STORE_H

/*
 * KiraOS v1.1.0 — Universal Multi-OS App Store Catalog & Durable Atomic Store
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 * Provides:
 *   - Multi-runtime app catalog covering NATIVE_KIRA, WINDOWS_PROTON,
 *     ANDROID_WAYDROID, LINUX_ELF, and CHROME_PWA packages
 *   - Version tracking, SHA-256 hex digest validation & verification,
 *     package size (MB), category metadata, and install lifecycle
 *     (AVAILABLE / INSTALLED / UPDATE_READY)
 *   - Monotonic security-epoch & sealed manifest root binding for
 *     committed transactional package generations
 *   - FD-pinned (O_NOFOLLOW | O_CLOEXEC) atomic staging, streaming
 *     file digest verification, and directory fsync durability
 *   - Case-insensitive category, runtime, status, and combined filtering
 *   - Multi-token case-insensitive ranked search with phrase, prefix,
 *     word-boundary, metadata, and fuzzy subsequence scoring
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_STORE_VERSION         "1.1.0"

#define KIRA_STORE_MAX_ENTRIES     256U
#define KIRA_STORE_ID_MAX           64U
#define KIRA_STORE_NAME_MAX         96U
#define KIRA_STORE_VERSION_MAX      32U
#define KIRA_STORE_SHA256_HEX_LEN   64U
#define KIRA_STORE_SHA256_BUF_SIZE  65U
#define KIRA_STORE_CATEGORY_MAX     48U
#define KIRA_STORE_PUBLISHER_MAX    64U
#define KIRA_STORE_DESC_MAX        192U
#define KIRA_STORE_TAGS_MAX        128U
#define KIRA_STORE_MAX_TOKENS       12U
#define KIRA_STORE_SNAPSHOT_MAGIC   0x5453524BU /* "KRST" */
#define KIRA_STORE_SNAPSHOT_VERSION 1U

typedef enum {
    NATIVE_KIRA      = 0, /* Native KiraOS .kira package */
    WINDOWS_PROTON   = 1, /* Windows PE32+ app via Proton/Wine layer */
    ANDROID_WAYDROID = 2, /* Android APK via Waydroid container */
    LINUX_ELF        = 3, /* Native Linux ELF64 package */
    CHROME_PWA       = 4  /* Progressive Web App via Chrome/Chromium runtime */
} kira_store_runtime_t;

#define KIRA_STORE_RUNTIME_COUNT 5U

typedef enum {
    AVAILABLE    = 0, /* Not installed; available to download & install */
    INSTALLED    = 1, /* Installed and up-to-date with catalog version */
    UPDATE_READY = 2  /* Installed, newer version available in catalog */
} kira_store_status_t;

#define KIRA_STORE_STATUS_COUNT 3U

typedef enum {
    KIRA_STORE_OK                 =  0,
    KIRA_STORE_ERR_INVALID_ARG    = -1,
    KIRA_STORE_ERR_FULL           = -2,
    KIRA_STORE_ERR_NOT_FOUND      = -3,
    KIRA_STORE_ERR_DUPLICATE      = -4,
    KIRA_STORE_ERR_INVALID_SHA256 = -5,
    KIRA_STORE_ERR_INVALID_STATE  = -6,
    KIRA_STORE_ERR_ROLLBACK       = -7,
    KIRA_STORE_ERR_IO             = -8,
    KIRA_STORE_ERR_INTEGRITY      = -9
} kira_store_err_t;

typedef struct {
    char                 id[KIRA_STORE_ID_MAX];
    char                 name[KIRA_STORE_NAME_MAX];
    char                 version[KIRA_STORE_VERSION_MAX];
    char                 installed_version[KIRA_STORE_VERSION_MAX];
    char                 sha256_hex[KIRA_STORE_SHA256_BUF_SIZE];
    uint32_t             size_mb;
    char                 category[KIRA_STORE_CATEGORY_MAX];
    char                 publisher[KIRA_STORE_PUBLISHER_MAX];
    char                 description[KIRA_STORE_DESC_MAX];
    char                 tags[KIRA_STORE_TAGS_MAX];
    kira_store_runtime_t runtime;
    kira_store_status_t  status;
    uint16_t             rating_x10; /* 0..50 (e.g. 48 == 4.8 stars) */
    uint32_t             downloads;
    char                 verity_digest[KIRA_STORE_SHA256_BUF_SIZE];
    bool                 verity_enforced;
    char                 manifest_root_hex[KIRA_STORE_SHA256_BUF_SIZE];
    uint64_t             security_epoch;
} kira_store_entry_t;

typedef struct {
    kira_store_entry_t entries[KIRA_STORE_MAX_ENTRIES];
    size_t             count;
} kira_store_catalog_t;

typedef struct {
    size_t                    index;
    const kira_store_entry_t *entry;
    int32_t                   score;
} kira_store_search_hit_t;

typedef struct {
    bool                 filter_runtime;
    kira_store_runtime_t runtime;
    bool                 filter_status;
    kira_store_status_t  status;
    const char          *category;    /* NULL or "" disables category filter */
    uint32_t             max_size_mb; /* 0 disables max size filter */
} kira_store_filter_t;

typedef struct {
    size_t   total_apps;
    size_t   by_runtime[KIRA_STORE_RUNTIME_COUNT];
    size_t   by_status[KIRA_STORE_STATUS_COUNT];
    uint64_t total_catalog_mb;
    uint64_t installed_mb;
} kira_store_stats_t;

/* Initializes or clears a catalog. */
void kira_store_init(kira_store_catalog_t *cat);

/* Initializes a single catalog entry to safe defaults. */
void kira_store_entry_init(kira_store_entry_t *entry);

/* Initializes a filter struct to permissive (unfiltered) defaults. */
void kira_store_filter_init(kira_store_filter_t *filter);

/* Validates that hex is a 64-character hexadecimal SHA-256 digest string. */
bool kira_store_validate_sha256_hex(const char *hex);

/* Adds a new entry to the catalog. Fails with KIRA_STORE_ERR_DUPLICATE if id exists.
 * Normalizes sha256_hex to lowercase. */
int kira_store_add(kira_store_catalog_t *cat, const kira_store_entry_t *entry);

/* Adds a new entry or replaces an existing entry with matching id. */
int kira_store_upsert(kira_store_catalog_t *cat, const kira_store_entry_t *entry);

/* Removes an entry by exact id. Returns KIRA_STORE_OK or KIRA_STORE_ERR_NOT_FOUND. */
int kira_store_remove(kira_store_catalog_t *cat, const char *id);

/* Populates the catalog with the built-in KiraOS v1.1.0 multi-OS app catalog
 * spanning NATIVE_KIRA, WINDOWS_PROTON, ANDROID_WAYDROID, LINUX_ELF, and CHROME_PWA. */
int kira_store_seed_defaults(kira_store_catalog_t *cat);

/* Looks up a catalog entry by exact id. Returns NULL if not found. */
const kira_store_entry_t *kira_store_find_by_id(const kira_store_catalog_t *cat,
                                                const char *id);

/* Mutable lookup by exact id. Returns NULL if not found. */
kira_store_entry_t *kira_store_find_mut(kira_store_catalog_t *cat,
                                        const char *id);

/* Transitions an app to INSTALLED and syncs installed_version to catalog version. */
int kira_store_mark_installed(kira_store_catalog_t *cat, const char *id);

/* Transitions an app to AVAILABLE and clears installed_version. */
int kira_store_mark_available(kira_store_catalog_t *cat, const char *id);

/* Publishes a new version/SHA-256/size for an existing catalog entry.
 * If the app is INSTALLED (or UPDATE_READY) and new_version differs from
 * installed_version, status becomes UPDATE_READY. */
int kira_store_publish_update(kira_store_catalog_t *cat,
                              const char *id,
                              const char *new_version,
                              const char *new_sha256_hex,
                              uint32_t new_size_mb);

/* Applies a pending update on an UPDATE_READY entry, transitioning it to INSTALLED.
 * Returns KIRA_STORE_ERR_INVALID_STATE if the entry is not UPDATE_READY. */
int kira_store_apply_update(kira_store_catalog_t *cat, const char *id);

/* Binds a committed transactional generation (64-hex manifest root and monotonic
 * security_epoch >= entry->security_epoch) before transitioning UPDATE_READY -> INSTALLED
 * (or updating an already INSTALLED entry's bound generation). */
int kira_store_bind_committed_gen(kira_store_catalog_t *cat,
                                  const char *id,
                                  const char manifest_root_hex[KIRA_STORE_SHA256_BUF_SIZE],
                                  uint64_t security_epoch);

/* Verifies a candidate SHA-256 hex digest (case-insensitive, constant-time)
 * against the stored catalog entry. Returns KIRA_STORE_OK on match,
 * KIRA_STORE_ERR_INVALID_SHA256 on mismatch or malformed input. */
int kira_store_verify_digest(const kira_store_catalog_t *cat,
                             const char *id,
                             const char *sha256_hex);

/* Verifies a candidate manifest root hex digest (case-insensitive, constant-time)
 * against the stored catalog entry's manifest_root_hex. */
int kira_store_verify_manifest_root(const kira_store_catalog_t *cat,
                                    const char *id,
                                    const char *manifest_root_hex);

/* Computes a canonical domain-separated SHA-256 hex digest over an entry's metadata. */
int kira_store_entry_digest_hex(const kira_store_entry_t *entry,
                                char out_hex[KIRA_STORE_SHA256_BUF_SIZE]);

/* Sets the fs-verity SHA-256 hex digest (normalized to lowercase) and
 * enforcement flag on a catalog entry. Validates 64-character hex digest. */
int kira_store_set_verity(kira_store_entry_t *e,
                          const char *hex_digest,
                          bool enforced);

/* Opens a directory pinned with O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
 * Returns non-negative dirfd on success, or negative kira_store_err_t on error. */
int kira_store_open_dir_pinned(const char *dir_path);

/* Persists directory entries to durable storage via fsync(dirfd) with EINTR retry. */
int kira_store_fsync_dir_fd(int dirfd);

/* Verifies a pinned regular file descriptor via bounded pread() streaming SHA-256
 * with before/after fstat() inode/size invariance checks and constant-time compare. */
int kira_store_verify_fd_sha256(int fd,
                                const char *expected_hex,
                                uint64_t *out_bytes);

/* Atomically stages data to a unique temporary file in dirfd using
 * O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, optionally verifies
 * expected_sha256_hex before writing, fsyncs the file, atomically renames it
 * to final_name via renameat(), and fsyncs dirfd for crash durability. */
int kira_store_stage_write_atomic(int dirfd,
                                  const char *final_name,
                                  const uint8_t *data,
                                  size_t data_len,
                                  uint32_t mode,
                                  const char *expected_sha256_hex);

/* Serializes and atomically persists a catalog snapshot into dirfd/filename
 * using O_NOFOLLOW | O_CLOEXEC staging, embedded SHA-256 trailer, and directory fsync.
 * If out_digest_hex is non-NULL, writes the full-snapshot SHA-256 hex digest. */
int kira_store_save_catalog_atomic(const kira_store_catalog_t *cat,
                                   int dirfd,
                                   const char *filename,
                                   char out_digest_hex[KIRA_STORE_SHA256_BUF_SIZE]);

/* Opens dirfd/filename with O_RDONLY | O_NOFOLLOW | O_CLOEXEC, verifies header,
 * embedded SHA-256 trailer, optional expected_digest_hex, and fstat() invariance
 * in a fail-closed two-pass read before populating cat. */
int kira_store_load_catalog_pinned(kira_store_catalog_t *cat,
                                   int dirfd,
                                   const char *filename,
                                   const char *expected_digest_hex);

/* Filters catalog entries by category (case-insensitive exact match).
 * Returns number of hits written (up to max_hits), or negative error code. */
int kira_store_filter_category(const kira_store_catalog_t *cat,
                               const char *category,
                               kira_store_search_hit_t *out_hits,
                               size_t max_hits);

/* Filters catalog entries by runtime target. */
int kira_store_filter_runtime(const kira_store_catalog_t *cat,
                              kira_store_runtime_t runtime,
                              kira_store_search_hit_t *out_hits,
                              size_t max_hits);

/* Filters catalog entries by install status. */
int kira_store_filter_status(const kira_store_catalog_t *cat,
                             kira_store_status_t status,
                             kira_store_search_hit_t *out_hits,
                             size_t max_hits);

/* Performs case-insensitive ranked search across name, id, category, runtime,
 * tags, publisher, and description, with optional combined filters.
 * An empty/NULL query returns all entries matching filter ordered by rating/downloads/name.
 * Returns number of hits written (up to max_hits), or negative error code. */
int kira_store_search(const kira_store_catalog_t *cat,
                      const char *query,
                      const kira_store_filter_t *filter,
                      kira_store_search_hit_t *out_hits,
                      size_t max_hits);

/* Computes aggregate statistics across the catalog. */
int kira_store_get_stats(const kira_store_catalog_t *cat,
                         kira_store_stats_t *out_stats);

/* Human-readable enum string conversions. */
const char *kira_store_runtime_str(kira_store_runtime_t rt);
const char *kira_store_status_str(kira_store_status_t st);

/* Case-insensitive enum parsers. Return KIRA_STORE_OK or KIRA_STORE_ERR_INVALID_ARG. */
int kira_store_parse_runtime(const char *str, kira_store_runtime_t *out_rt);
int kira_store_parse_status(const char *str, kira_store_status_t *out_st);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_STORE_H */
