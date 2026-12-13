#ifndef KIRA_COMPAT_CAPSULE_H
#define KIRA_COMPAT_CAPSULE_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — RFC-W26-T3 (N33b) & RFC-W27-T3 (N46)
 * Ed25519-signed KiraCompatCapsule + SECCOMP_IOCTL_NOTIF_ID_VALID addfd guard,
 * plus Zero-XML Ed25519-signed Kira-ActMap sealed memfd.
 * Pure C11, zero external dependencies.
 */

#define KIRA_COMPAT_MAX_RULES      16U
#define KIRA_COMPAT_APP_ID_MAX     64U
#define KIRA_COMPAT_KEY_MAX        64U
#define KIRA_COMPAT_VALUE_MAX      128U
#define KIRA_COMPAT_SIG_SIZE       64U
#define KIRA_COMPAT_PUBKEY_SIZE    32U
#define KIRA_COMPAT_DOMAIN_SEP     "KIRA-COMPAT-CAPSULE-V1"
#define KIRA_COMPAT_DOMAIN_SEP_LEN 23U /* includes trailing NUL byte */
#define KIRA_COMPAT_TRANSCRIPT_MAX 4096U

typedef enum {
    KIRA_COMPAT_ERRNO_STUB = 1,
    KIRA_COMPAT_ENV_LOCK   = 2,
    KIRA_COMPAT_ADDFD_RO   = 3
} kira_compat_rule_kind_t;

typedef struct {
    uint32_t kind;
    int32_t  err_code;
    char     key[64];
    char     value[128];
} kira_compat_rule_t;

typedef struct {
    char               app_id[64];
    uint32_t           version;
    uint32_t           rule_count;
    kira_compat_rule_t rules[16];
    uint8_t            sig[64];
} kira_compat_capsule_t;

/*
 * Notification validity predicate for SECCOMP_IOCTL_NOTIF_ID_VALID.
 * Returns 0 if `notif_id` is still valid on `notif_fd`, or negative errno
 * (e.g. -ENOENT) if invalidated/expired.
 */
typedef int (*kira_compat_notif_valid_fn)(int notif_fd, uint64_t notif_id);

/*
 * Build the domain-separated canonical signing transcript for `cap`:
 *   "KIRA-COMPAT-CAPSULE-V1\0" || canonical little-endian fields.
 *
 * If `out == NULL && out_cap == 0`, returns the required byte length without
 * writing. Otherwise writes the transcript into `out` and returns the number
 * of bytes written, or 0 on invalid input or insufficient `out_cap`.
 */
size_t kira_compat_build_transcript(const kira_compat_capsule_t *cap,
                                    uint8_t *out, size_t out_cap);

/*
 * Validate bounds/fields of `cap`, build the canonical transcript, and verify
 * `cap->sig` against `pubkey[32]` via `kira_ed25519_verify`.
 * Returns 0 on valid signature, -EINVAL on malformed capsule/arguments,
 * or -EBADMSG on signature verification failure.
 */
int kira_compat_verify_capsule(const kira_compat_capsule_t *cap,
                               const uint8_t pubkey[32]);

/*
 * TOCTOU-hardened read-only open beneath `root_dirfd` guarded by pre-open and
 * post-open SECCOMP_IOCTL_NOTIF_ID_VALID checks.
 *
 * - Rejects NULL/empty paths, absolute paths ('/'), or '..' traversal (-EACCES).
 * - Calls `valid_fn(notif_fd, notif_id)` BEFORE opening (defaults to
 *   `ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &notif_id)` if NULL).
 * - Opens `rel_path` beneath `root_dirfd` via SYS_openat2 with
 *   RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS and O_RDONLY | O_CLOEXEC, falling
 *   back to openat(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC) on ENOSYS.
 * - Re-checks `valid_fn(notif_fd, notif_id)` AFTER opening; if invalidated,
 *   closes the opened fd and returns -ENOENT.
 *
 * On success stores the opened fd in `*out_fd` and returns 0.
 */
int kira_compat_handle_addfd(int notif_fd, uint64_t notif_id,
                             int root_dirfd, const char *rel_path,
                             kira_compat_notif_valid_fn valid_fn,
                             int *out_fd);

/*
 * Built-in self-test verifying Ed25519 capsule signing/verification, tampered
 * rule rejection, valid handle_addfd, simulated TOCTOU post-open invalidation
 * (-ENOENT), and '..' traversal rejection (-EACCES).
 * Returns 0 on pass, negative errno on failure.
 */
int kira_compat_selftest(void);

/*
 * ---- RFC-W27-T3 (N46): Kira-ActMap Zero-XML Sealed memfd ----
 */

#define KIRA_ACTMAP_MAGIC          "KIRA-ACTMAP-V1"
#define KIRA_ACTMAP_MAX_ENTRIES    16U
#define KIRA_ACTMAP_SONAME_MAX     64U
#define KIRA_ACTMAP_PATH_MAX       128U
#define KIRA_ACTMAP_SHA256_SIZE    32U
#define KIRA_ACTMAP_DOMAIN_SEP     "KIRA-ACTMAP-V1"
#define KIRA_ACTMAP_DOMAIN_SEP_LEN 15U /* includes trailing NUL byte */
#define KIRA_ACTMAP_TRANSCRIPT_MAX 4096U

typedef enum {
    KIRA_ACTMAP_LINUX_ELF   = 1,
    KIRA_ACTMAP_PROTON_PE   = 2,
    KIRA_ACTMAP_ANDROID_PWA = 3
} kira_actmap_target_t;

typedef struct {
    char     soname[64];
    char     resolved_path[128];
    uint8_t  sha256[32];
    uint32_t flags;
} kira_actmap_entry_t;

typedef struct {
    char                magic[16];
    uint32_t            version;
    uint32_t            target_kind;
    uint64_t            epoch;
    uint32_t            entry_count;
    kira_actmap_entry_t entries[16];
    uint8_t             sig[64];
} kira_actmap_t;

/*
 * Build the domain-separated canonical signing transcript for `map`:
 *   "KIRA-ACTMAP-V1\0" || canonical little-endian fields.
 *
 * If `out == NULL && out_cap == 0`, returns the required byte length without
 * writing. Otherwise writes the transcript into `out` and returns the number
 * of bytes written, or 0 on invalid input or insufficient `out_cap`.
 */
size_t kira_actmap_build_transcript(const kira_actmap_t *map,
                                    uint8_t *out, size_t out_cap);

/*
 * Validate `map`, enforce `map->epoch >= min_epoch` and safe resolved paths,
 * verify the Ed25519 signature over the canonical transcript, and materialize
 * an immutable sealed memfd (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW |
 * F_SEAL_SEAL`) rewound to offset 0 in `*out_memfd`.
 *
 * Returns 0 on success, -EINVAL on structural/argument errors, -EACCES on
 * epoch rollback or unsafe path (`..` or control chars), -EBADMSG on bad
 * signature, or negative errno on memfd/fcntl failure.
 */
int kira_actmap_verify_and_seal_memfd(const kira_actmap_t *map,
                                      const uint8_t pubkey[32],
                                      uint64_t min_epoch,
                                      int *out_memfd);

/*
 * Built-in self-test for Kira-ActMap: signs a test map, verifies sealed memfd
 * rejects writes with EPERM, verifies tampered entry fails, verifies '..'
 * traversal fails with -EACCES, verifies epoch rollback fails with -EACCES,
 * and closes the memfd.
 * Returns 0 on pass, negative errno on failure.
 */
int kira_actmap_selftest(void);

#endif /* KIRA_COMPAT_CAPSULE_H */
