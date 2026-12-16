#ifndef KIRA_ABINS_H
#define KIRA_ABINS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-AbiNamespace
 * Multi-ABI isolated library namespace graph, SipHash-2-4 keyed lookup table,
 * caller-owned external segment/library table support, fail-closed dynamic
 * library open policy gate, and 0-float INT8 anomaly scorer.
 *
 * Pure ISO C11, 0 B static .bss (all state in caller-owned kira_abins_ctx_t),
 * zero dynamic allocations, zero libm dependencies.
 */

#define KIRA_ABINS_MAGIC             0x534E414Bu /* "KANS" */
#define KIRA_ABINS_MAX_NS            32u
#define KIRA_ABINS_MAX_LIBS          64u
#define KIRA_ABINS_NAME_MAX          64u
#define KIRA_ABINS_SHA256_PREFIX_LEN 8u
#define KIRA_ABINS_MAX_ENV_SCAN      256u

/* Canonical ABI namespace identifiers (0..31) */
#define KIRA_ABINS_NS_DARWIN_DYLD    0u
#define KIRA_ABINS_NS_IOS_APPEX      1u
#define KIRA_ABINS_NS_WIN32_SXS      2u
#define KIRA_ABINS_NS_ANDROID_BIONIC 3u
#define KIRA_ABINS_NS_LINUX_ELF      4u

/* Namespace / library policy flags */
#define KIRA_ABINS_FLAG_NONE         0u
#define KIRA_ABINS_FLAG_NO_WEAK      (1u << 0) /* Tombstone: forbids weak interposition/fallback */
#define KIRA_ABINS_FLAG_ALL          (KIRA_ABINS_FLAG_NO_WEAK)

/* Portable open confinement & request flags (pure ISO C11) */
#define KIRA_ABINS_OPEN_O_NOFOLLOW   (1u << 0) /* Required O_NOFOLLOW confinement flag */
#define KIRA_ABINS_OPEN_WEAK         (1u << 1) /* Caller requests weak-import / weak-symbol resolution */

/* Status / verdict codes (0 = OK, negative = fail-closed denial/error) */
typedef enum {
    KIRA_ABINS_OK                =  0,
    KIRA_ABINS_ERR_INVAL         = -1,
    KIRA_ABINS_ERR_FULL          = -2,
    KIRA_ABINS_ERR_EXISTS        = -3,
    KIRA_ABINS_ERR_NS_UNKNOWN    = -4,
    KIRA_ABINS_ERR_NS_DENIED     = -5,
    KIRA_ABINS_ERR_NOT_FOUND     = -6,
    KIRA_ABINS_ERR_ENV_INJECT    = -7,
    KIRA_ABINS_ERR_MODE          = -8,
    KIRA_ABINS_ERR_NOFOLLOW      = -9,
    KIRA_ABINS_ERR_PATH          = -10,
    KIRA_ABINS_ERR_WEAK_DENIED   = -11,
    KIRA_ABINS_ERR_HASH_MISMATCH = -12,
    KIRA_ABINS_ERR_TEAM_MISMATCH = -13
} kira_abins_status_t;

/* Per-namespace policy descriptor (non-transitive allow_mask) */
typedef struct {
    uint32_t ns_id;
    uint32_t allow_mask; /* Direct 1-hop reachability bitmask (non-transitive) */
    uint32_t flags;      /* KIRA_ABINS_FLAG_* */
    uint32_t reserved;
} kira_abins_ns_t;

/* Registered library pin entry in caller-owned SipHash-2-4 table */
typedef struct {
    uint64_t name_hash;
    uint64_t team_id_hash;
    uint32_t ns_id;
    uint32_t flags; /* KIRA_ABINS_FLAG_* */
    uint8_t  sha256_prefix[KIRA_ABINS_SHA256_PREFIX_LEN];
    uint8_t  occupied;
    char     name[KIRA_ABINS_NAME_MAX];
} kira_abins_lib_t;

/* Caller-owned ABI namespace context (0 B static .bss) */
typedef struct {
    uint32_t          magic;
    uint32_t          ns_present_mask;
    uint32_t          lib_count;
    uint32_t          ext_lib_cap;
    uint32_t          ext_lib_count;
    uint32_t          reserved;
    uint8_t           sip_key[16];
    kira_abins_ns_t   namespaces[KIRA_ABINS_MAX_NS];
    kira_abins_lib_t  libs[KIRA_ABINS_MAX_LIBS];
    kira_abins_lib_t *ext_libs; /* Optional caller-owned external table (power-of-2 capacity) */
} kira_abins_ctx_t;

/* Library open policy validation request */
typedef struct {
    uint32_t           caller_ns;
    uint32_t           target_ns;
    const char        *lib_name;
    const char        *resolved_path;
    uint32_t           open_flags;    /* Must include KIRA_ABINS_OPEN_O_NOFOLLOW */
    uint32_t           st_mode;       /* Must satisfy (st_mode & 0022u) == 0u */
    const char *const *envp;          /* Optional envp; rejects LD_PRELOAD / DYLD_INSERT_LIBRARIES */
    size_t             env_count;     /* 0 = scan until NULL up to KIRA_ABINS_MAX_ENV_SCAN */
    uint8_t            sha256_prefix[KIRA_ABINS_SHA256_PREFIX_LEN];
    uint64_t           team_id_hash;
    uint32_t           req_flags;     /* KIRA_ABINS_OPEN_WEAK, etc. */
} kira_abins_open_req_t;

/*
 * Standard SipHash-2-4 64-bit keyed PRF.
 * Returns 0 on NULL key or NULL data with len > 0.
 */
uint64_t kira_abins_siphash24(const uint8_t *data, size_t len, const uint8_t key[16]);

/*
 * Initializes a caller-owned kira_abins_ctx_t with KIRA_ABINS_MAGIC and
 * a 128-bit SipHash-2-4 key.
 */
int kira_abins_ctx_init(kira_abins_ctx_t *ctx, const uint8_t key[16]);

/*
 * Attaches (or detaches when ext_libs == NULL and ext_lib_cap == 0) a caller-owned
 * external library table to remove the 64-entry inline table cap with no 4 MiB limit.
 * `ext_lib_cap` must be a non-zero power of two when `ext_libs != NULL`.
 */
int kira_abins_ctx_set_ext_libs(kira_abins_ctx_t *ctx,
                                kira_abins_lib_t *ext_libs,
                                uint32_t ext_lib_cap);

/*
 * Registers or updates an isolated namespace slot [0..31] with a non-transitive
 * direct reachability bitmask (`allow_mask`) and policy flags.
 */
int kira_abins_register_ns(kira_abins_ctx_t *ctx,
                           uint32_t ns_id,
                           uint32_t allow_mask,
                           uint32_t flags);

/*
 * Registers a pinned library entry in `ns_id` inside the caller-owned
 * SipHash-2-4 open-addressed table (uses `ext_libs` when attached, else inline 64-slot table).
 */
int kira_abins_register_lib(kira_abins_ctx_t *ctx,
                            uint32_t ns_id,
                            const char *name,
                            const uint8_t sha256_prefix[KIRA_ABINS_SHA256_PREFIX_LEN],
                            uint64_t team_id_hash,
                            uint32_t flags);

/*
 * Keyed SipHash-2-4 lookup of `(ns_id, name)` in the caller-owned table.
 * Returns NULL if not found or on invalid arguments.
 */
const kira_abins_lib_t *kira_abins_lookup_lib(const kira_abins_ctx_t *ctx,
                                              uint32_t ns_id,
                                              const char *name);

/*
 * Fail-closed library open policy gate:
 * - Rejects LD_PRELOAD, LD_AUDIT, and DYLD_INSERT_LIBRARIES in envp
 * - Requires KIRA_ABINS_OPEN_O_NOFOLLOW confinement flag
 * - Rejects group/world writable modes ((st_mode & 0022u) != 0u)
 * - Rejects relative paths and any ".." path traversal component
 * - Enforces non-transitive namespace reachability (no A->B->C transitivity)
 * - Enforces KIRA_ABINS_FLAG_NO_WEAK tombstone against weak-import requests
 * - Enforces constant-time pinned SHA-256 prefix & team_id_hash match
 */
int kira_abins_validate_open_policy(const kira_abins_ctx_t *ctx,
                                    const kira_abins_open_req_t *req);

/*
 * 0-float INT8 open-policy anomaly scorer returning [0, 127] (fail-closed 127 on invalid args).
 * 0 indicates a clean, pinned, 1-hop confined open; higher values quantify policy/integrity risk.
 */
int8_t kira_abins_score_open_anomaly_i8(const kira_abins_ctx_t *ctx,
                                        const kira_abins_open_req_t *req);

/*
 * Built-in unit self-test covering SipHash-2-4 test vectors, non-transitive
 * namespace isolation, KIRA_ABINS_FLAG_NO_WEAK tombstone, env injection,
 * permission/O_NOFOLLOW/traversal checks, SHA-256/team_id pinning,
 * external table (> 64 entries), and INT8 anomaly scoring.
 * Returns 0 on PASS, non-zero on failure.
 */
int kira_abins_selftest(void);

/*
 * Dedicated Layer-3 self-test covering >64-entry caller-owned `ext_libs`
 * registration/lookup and 0-float INT8 open-policy anomaly scoring.
 * Returns 0 on PASS, non-zero on failure.
 */
int kira_abins_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ABINS_H */
