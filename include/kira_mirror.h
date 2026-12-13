#ifndef KIRA_MIRROR_H
#define KIRA_MIRROR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.0.0 OTA & KiraStore Mirror Ranker & Release Channel Manager
 * Pure C11, 100% self-contained, zero external dependencies, zero heap allocations.
 *
 * Implements:
 *   - CDN mirror pool management (url, region, rtt_ms, consecutive_failures,
 *     cooldown_until_ms, tls_required) with strict HTTPS/TLS enforcement
 *   - Latency-aware mirror ranking with EWMA RTT smoothing, regional affinity,
 *     exponential backoff cooldowns, half-open recovery, and automatic failover
 *   - Release channel manifest parser & validator (stable / beta / nightly)
 *     with SemVer 2.0.0 comparison, SHA-256 format checks, staged rollout
 *     gating, and resolved mirror+artifact URL synthesis
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_MIRROR_OK                  0
#define KIRA_MIRROR_ERR_ARGS           -1  /* NULL pointer or invalid argument */
#define KIRA_MIRROR_ERR_FULL           -2  /* Mirror pool capacity reached */
#define KIRA_MIRROR_ERR_NOT_FOUND      -3  /* Mirror or channel entry not found */
#define KIRA_MIRROR_ERR_DUPLICATE      -4  /* Mirror URL already exists in pool */
#define KIRA_MIRROR_ERR_INVALID_URL    -5  /* Malformed or unsupported mirror URL */
#define KIRA_MIRROR_ERR_TLS_REQUIRED   -6  /* Plain HTTP rejected when TLS is required */
#define KIRA_MIRROR_ERR_NO_HEALTHY     -7  /* No healthy/eligible mirror available */
#define KIRA_MIRROR_ERR_PARSE          -8  /* Malformed channel manifest syntax */
#define KIRA_MIRROR_ERR_INVALID_SEMVER -9  /* Malformed semantic version string */
#define KIRA_MIRROR_ERR_INVALID_HASH   -10 /* Invalid SHA-256 hex digest */
#define KIRA_MIRROR_ERR_BUFSIZE        -11 /* Destination buffer too small */

/* Capacity & string length limits */
#define KIRA_MIRROR_MAX_POOL            32U
#define KIRA_MIRROR_URL_MAX             256U
#define KIRA_MIRROR_REGION_MAX          32U
#define KIRA_MIRROR_PATH_MAX            256U
#define KIRA_MIRROR_VER_STR_MAX         64U
#define KIRA_MIRROR_BUILD_ID_MAX        48U
#define KIRA_MIRROR_TIMESTAMP_MAX       40U
#define KIRA_MIRROR_SHA256_HEX_LEN      64U

/* Sentinel RTT value for unmeasured mirrors */
#define KIRA_MIRROR_RTT_UNKNOWN         UINT32_MAX

/* Default failover & ranking policy constants */
#define KIRA_MIRROR_DEFAULT_FAIL_THRESHOLD    2U
#define KIRA_MIRROR_DEFAULT_BASE_COOLDOWN_MS  5000ULL
#define KIRA_MIRROR_DEFAULT_MAX_COOLDOWN_MS   300000ULL
#define KIRA_MIRROR_DEFAULT_REGION_BONUS_MS   15U

/* Release channels */
typedef enum {
    KIRA_CHANNEL_STABLE  = 0,
    KIRA_CHANNEL_BETA    = 1,
    KIRA_CHANNEL_NIGHTLY = 2,
    KIRA_CHANNEL_COUNT   = 3
} kira_release_channel_t;

/* Update check verdicts */
typedef enum {
    KIRA_UPDATE_UP_TO_DATE          = 0,
    KIRA_UPDATE_AVAILABLE           = 1,
    KIRA_UPDATE_DEFERRED_ROLLOUT    = 2,
    KIRA_UPDATE_BLOCKED_MIN_VERSION = 3,
    KIRA_UPDATE_CHANNEL_MISSING     = 4,
    KIRA_UPDATE_DOWNGRADE_AVAILABLE = 5
} kira_update_status_t;

/* Parsed SemVer 2.0.0 version (major.minor.patch[-prerelease]) */
typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t patch;
    bool     has_prerelease;
    char     prerelease[32];
} kira_mirror_semver_t;

/* Single CDN mirror entry */
typedef struct {
    char     url[KIRA_MIRROR_URL_MAX];
    char     region[KIRA_MIRROR_REGION_MAX];
    uint32_t rtt_ms;               /* Smoothed RTT in ms (KIRA_MIRROR_RTT_UNKNOWN if unmeasured) */
    uint32_t consecutive_failures; /* Consecutive failed requests */
    uint64_t cooldown_until_ms;    /* Monotonic timestamp (ms) until mirror exits cooldown */
    bool     tls_required;         /* Enforce https:// scheme for this mirror */
    bool     enabled;              /* Administrative enable/disable switch */
    uint32_t total_successes;      /* Lifetime successful requests */
    uint32_t total_failures;       /* Lifetime failed requests */
    uint64_t last_probe_ms;        /* Last success/failure timestamp (ms) */
} kira_mirror_entry_t;

/* Mirror pool configuration & policy */
typedef struct {
    bool     enforce_tls_global;        /* Reject non-HTTPS mirrors pool-wide */
    uint32_t fail_threshold;            /* Consecutive failures before entering cooldown (>= 1) */
    uint64_t base_cooldown_ms;          /* Initial cooldown duration on threshold breach */
    uint64_t max_cooldown_ms;           /* Upper cap for exponential backoff cooldown */
    uint32_t region_bonus_ms;           /* Effective RTT discount for preferred-region mirrors */
    char     preferred_region[KIRA_MIRROR_REGION_MAX];
} kira_mirror_policy_t;

/* CDN mirror pool */
typedef struct {
    kira_mirror_entry_t  entries[KIRA_MIRROR_MAX_POOL];
    size_t               count;
    kira_mirror_policy_t policy;
} kira_mirror_pool_t;

/* Parsed release entry for a single channel (stable / beta / nightly) */
typedef struct {
    bool                   present;
    kira_release_channel_t channel;
    char                   version_str[KIRA_MIRROR_VER_STR_MAX];
    kira_mirror_semver_t          version;
    char                   build_id[KIRA_MIRROR_BUILD_ID_MAX];
    char                   artifact_path[KIRA_MIRROR_PATH_MAX];
    char                   delta_path[KIRA_MIRROR_PATH_MAX];
    char                   sha256[KIRA_MIRROR_SHA256_HEX_LEN + 1U];
    uint64_t               size_bytes;
    bool                   has_min_from_version;
    kira_mirror_semver_t          min_from_version;
    uint8_t                rollout_percent; /* 0..100 */
    bool                   mandatory;
    char                   released_at[KIRA_MIRROR_TIMESTAMP_MAX];
} kira_channel_release_t;

/* Parsed multi-channel OTA / KiraStore manifest */
typedef struct {
    uint32_t               manifest_version;
    char                   generated_at[KIRA_MIRROR_TIMESTAMP_MAX];
    bool                   has_min_updater;
    kira_mirror_semver_t          min_updater_version;
    kira_channel_release_t channels[KIRA_CHANNEL_COUNT];
    kira_mirror_entry_t    manifest_mirrors[KIRA_MIRROR_MAX_POOL];
    size_t                 manifest_mirror_count;
} kira_channel_manifest_t;

/* Release channel manager state */
typedef struct {
    kira_release_channel_t active_channel;
    kira_mirror_semver_t          installed_version;
    bool                   allow_downgrade;
    uint8_t                rollout_bucket; /* Device deterministic bucket 0..99 */
    kira_channel_manifest_t manifest;
    bool                   manifest_loaded;
} kira_channel_manager_t;

/* Resolved update plan combining channel release + selected mirror */
typedef struct {
    kira_update_status_t   status;
    kira_release_channel_t channel;
    char                   target_version[KIRA_MIRROR_VER_STR_MAX];
    char                   download_url[KIRA_MIRROR_URL_MAX + KIRA_MIRROR_PATH_MAX];
    char                   delta_url[KIRA_MIRROR_URL_MAX + KIRA_MIRROR_PATH_MAX];
    char                   sha256[KIRA_MIRROR_SHA256_HEX_LEN + 1U];
    uint64_t               size_bytes;
    bool                   mandatory;
    size_t                 mirror_index;
} kira_update_plan_t;

/* ---- Mirror Pool & Ranker API ---- */

/* Initialize a mirror pool with sensible defaults (TLS enforced globally). */
void kira_mirror_pool_init(kira_mirror_pool_t *pool);

/* Update pool policy (validates non-NULL and clamps invalid zero thresholds). */
int kira_mirror_pool_set_policy(kira_mirror_pool_t *pool,
                                const kira_mirror_policy_t *policy);

/* Set preferred region for latency-bonus ranking (empty string clears preference). */
int kira_mirror_pool_set_preferred_region(kira_mirror_pool_t *pool,
                                          const char *region);

/*
 * Add a CDN mirror to the pool.
 * Validates URL scheme (http:// or https://), rejects http:// when tls_required
 * or pool->policy.enforce_tls_global is true, strips trailing '/', and rejects
 * duplicate URLs. Writes the new index to out_index if non-NULL.
 */
int kira_mirror_add(kira_mirror_pool_t *pool,
                    const char *url,
                    const char *region,
                    uint32_t initial_rtt_ms,
                    bool tls_required,
                    size_t *out_index);

/* Remove a mirror by index (preserves remaining entries). */
int kira_mirror_remove(kira_mirror_pool_t *pool, size_t index);

/* Enable or disable a mirror administratively. */
int kira_mirror_set_enabled(kira_mirror_pool_t *pool, size_t index, bool enabled);

/* Find a mirror index by exact URL (trailing slash normalized). */
int kira_mirror_find_by_url(const kira_mirror_pool_t *pool,
                            const char *url,
                            size_t *out_index);

/* Check whether a mirror is currently healthy & eligible at timestamp now_ms. */
bool kira_mirror_is_healthy(const kira_mirror_pool_t *pool,
                            size_t index,
                            uint64_t now_ms);

/*
 * Compute the effective ranking score (lower is better) for a mirror.
 * Returns UINT64_MAX if the mirror is invalid or unhealthy at now_ms.
 */
uint64_t kira_mirror_effective_score(const kira_mirror_pool_t *pool,
                                     size_t index,
                                     uint64_t now_ms);

/*
 * Select the fastest healthy mirror at timestamp now_ms.
 * Writes selected mirror index to out_index.
 * Returns KIRA_MIRROR_OK or KIRA_MIRROR_ERR_NO_HEALTHY.
 */
int kira_mirror_select(const kira_mirror_pool_t *pool,
                       uint64_t now_ms,
                       size_t *out_index);

/*
 * Rank all currently healthy mirrors from fastest to slowest at now_ms.
 * Writes up to max_out indices into out_indices and stores count in out_count.
 */
int kira_mirror_rank(const kira_mirror_pool_t *pool,
                     uint64_t now_ms,
                     size_t *out_indices,
                     size_t max_out,
                     size_t *out_count);

/*
 * Record a successful probe or download on mirror `index`.
 * Resets consecutive_failures and cooldown_until_ms, and updates rtt_ms using
 * integer EWMA (75% previous + 25% new, or direct assignment if previously unknown).
 */
int kira_mirror_report_success(kira_mirror_pool_t *pool,
                               size_t index,
                               uint32_t observed_rtt_ms,
                               uint64_t now_ms);

/*
 * Record a failure on mirror `index`.
 * Increments consecutive_failures and, once >= fail_threshold, sets
 * cooldown_until_ms using capped exponential backoff.
 */
int kira_mirror_report_failure(kira_mirror_pool_t *pool,
                               size_t index,
                               uint64_t now_ms);

/*
 * Record failure on `failed_index` and immediately select the next fastest
 * healthy mirror at `now_ms` (excluding `failed_index` even if below cooldown
 * threshold so callers fail over away from the just-failed mirror).
 */
int kira_mirror_failover(kira_mirror_pool_t *pool,
                         size_t failed_index,
                         uint64_t now_ms,
                         size_t *out_next_index);

/* Import mirrors parsed from a manifest into a pool (skips duplicates/invalid). */
size_t kira_mirror_import_from_manifest(kira_mirror_pool_t *pool,
                                        const kira_channel_manifest_t *manifest);

/* ---- SemVer & Channel Utilities ---- */

const char *kira_channel_to_str(kira_release_channel_t channel);
int kira_channel_parse(const char *name, kira_release_channel_t *out_channel);

int kira_mirror_semver_parse(const char *str, kira_mirror_semver_t *out_ver);
int kira_mirror_semver_compare(const kira_mirror_semver_t *a, const kira_mirror_semver_t *b);

/* ---- Channel Manifest Parser & Release Manager API ---- */

/*
 * Parse a KiraOS OTA/KiraStore channel manifest from a NUL-terminated or
 * length-bounded UTF-8/ASCII buffer.
 * Supports top-level metadata, [channel:stable], [channel:beta],
 * [channel:nightly], and optional [mirror] sections.
 */
int kira_manifest_parse(const char *text,
                        size_t text_len,
                        kira_channel_manifest_t *out_manifest);

/* Initialize the release channel manager with installed version & active channel. */
int kira_channel_manager_init(kira_channel_manager_t *mgr,
                              kira_release_channel_t channel,
                              const char *installed_version,
                              uint8_t rollout_bucket);

/* Switch active release channel (stable / beta / nightly). */
int kira_channel_manager_set_channel(kira_channel_manager_t *mgr,
                                     kira_release_channel_t channel);

/* Enable or disable downgrades when switching channels (e.g. nightly -> stable). */
int kira_channel_manager_set_allow_downgrade(kira_channel_manager_t *mgr,
                                             bool allow_downgrade);

/* Parse and load a manifest into the channel manager. */
int kira_channel_manager_load_manifest(kira_channel_manager_t *mgr,
                                       const char *manifest_text,
                                       size_t manifest_len);

/*
 * Evaluate whether an update is available on the active channel and resolve
 * full download/delta URLs using the fastest healthy mirror in `pool`.
 */
int kira_channel_plan_update(const kira_channel_manager_t *mgr,
                             const kira_mirror_pool_t *pool,
                             uint64_t now_ms,
                             kira_update_plan_t *out_plan);

/* Combine a mirror base URL and a relative artifact path safely into out_buf. */
int kira_mirror_build_url(const char *mirror_url,
                          const char *artifact_path,
                          char *out_buf,
                          size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MIRROR_H */
