/*
 * kira_auth.h — KiraOS v0.8.0 Zero-Systemd Multi-User Session & Auth Manager
 *
 * Pure C11, 100% self-contained authentication, account, session, and
 * lock-screen manager with zero external dependencies (embedded FIPS 180-4
 * SHA-256, salted iterated password hashing, constant-time comparison,
 * exponential failed-attempt lockout backoff, and multi-seat sessions).
 */
#ifndef KIRA_AUTH_H
#define KIRA_AUTH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_AUTH_MAX_USERS             32
#define KIRA_AUTH_MAX_SESSIONS          32

#define KIRA_AUTH_USERNAME_MAX          32
#define KIRA_AUTH_HOMEDIR_MAX           128
#define KIRA_AUTH_SEAT_MAX              32

#define KIRA_AUTH_SALT_LEN              16
#define KIRA_AUTH_HASH_LEN              32
#define KIRA_AUTH_TOKEN_BYTES           32
#define KIRA_AUTH_TOKEN_HEX_LEN         (KIRA_AUTH_TOKEN_BYTES * 2)

#define KIRA_AUTH_DEFAULT_ITERATIONS    4096u
#define KIRA_AUTH_DEFAULT_MAX_ATTEMPTS  3u
#define KIRA_AUTH_DEFAULT_LOCKOUT_MS    5000u
#define KIRA_AUTH_DEFAULT_MAX_LOCKOUT_MS 300000u
#define KIRA_AUTH_DEFAULT_SESSION_TTL_MS 3600000u

typedef enum {
    KIRA_AUTH_OK                =  0,
    KIRA_AUTH_ERR_INVALID       = -1,
    KIRA_AUTH_ERR_NOT_FOUND     = -2,
    KIRA_AUTH_ERR_EXISTS        = -3,
    KIRA_AUTH_ERR_FULL          = -4,
    KIRA_AUTH_ERR_BAD_CRED      = -5,
    KIRA_AUTH_ERR_LOCKED        = -6,
    KIRA_AUTH_ERR_DISABLED      = -7,
    KIRA_AUTH_ERR_EXPIRED       = -8,
    KIRA_AUTH_ERR_SCREEN_LOCKED = -9,
    KIRA_AUTH_ERR_STATE         = -10
} kira_auth_err_t;

typedef enum {
    KIRA_AUTH_ROLE_USER  = 0,
    KIRA_AUTH_ROLE_ADMIN = 1,
    KIRA_AUTH_ROLE_GUEST = 2
} kira_auth_role_t;

typedef enum {
    KIRA_SESSION_INACTIVE = 0,
    KIRA_SESSION_ACTIVE   = 1,
    KIRA_SESSION_LOCKED   = 2
} kira_session_state_t;

typedef struct {
    uint32_t hash_iterations;
    uint32_t max_failed_attempts;
    uint32_t lockout_base_ms;
    uint32_t lockout_max_ms;
    uint64_t session_ttl_ms; /* 0 means sessions do not expire */
} kira_auth_policy_t;

typedef struct {
    uint32_t         uid;
    char             username[KIRA_AUTH_USERNAME_MAX];
    char             home_dir[KIRA_AUTH_HOMEDIR_MAX];
    kira_auth_role_t role;
    bool             active;
    bool             enabled;

    uint8_t          salt[KIRA_AUTH_SALT_LEN];
    uint32_t         iterations;
    uint8_t          password_hash[KIRA_AUTH_HASH_LEN];

    uint32_t         failed_attempts;
    uint64_t         locked_until_ms;
    uint64_t         last_login_ms;
} kira_auth_user_t;

typedef struct {
    uint64_t             session_id;
    char                 token[KIRA_AUTH_TOKEN_HEX_LEN + 1];
    uint32_t             uid;
    char                 username[KIRA_AUTH_USERNAME_MAX];
    char                 seat[KIRA_AUTH_SEAT_MAX];
    kira_session_state_t state;
    uint64_t             created_ms;
    uint64_t             last_active_ms;
    uint64_t             expires_ms; /* 0 means no expiry */
    uint64_t             locked_ms;
    bool                 active;
} kira_auth_session_t;

typedef struct {
    kira_auth_policy_t  policy;
    kira_auth_user_t    users[KIRA_AUTH_MAX_USERS];
    kira_auth_session_t sessions[KIRA_AUTH_MAX_SESSIONS];
    uint64_t            next_session_id;
    uint64_t            rng_state;

    uint64_t            total_logins;
    uint64_t            total_failures;
    uint64_t            total_lockouts;
    uint64_t            total_logouts;
} kira_auth_mgr_t;

/* ── Cryptographic & Timing Utilities ─────────────────────────────────────── */

/* Computes FIPS 180-4 SHA-256 over `data[0..len-1]` into `out[32]`. */
void kira_auth_sha256(const uint8_t *data, size_t len, uint8_t out[KIRA_AUTH_HASH_LEN]);

/*
 * Computes salted, iterated SHA-256 password hash into `out[32]`.
 * Returns KIRA_AUTH_OK on success or KIRA_AUTH_ERR_INVALID on bad arguments.
 */
int kira_auth_hash_password(const char *password,
                            const uint8_t salt[KIRA_AUTH_SALT_LEN],
                            uint32_t iterations,
                            uint8_t out[KIRA_AUTH_HASH_LEN]);

/* Constant-time byte comparison. Returns true iff a[0..len-1] == b[0..len-1]. */
bool kira_auth_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* Securely zeroes sensitive memory without compiler dead-store elimination. */
void kira_auth_memzero(void *ptr, size_t len);

/* Returns current wall/monotonic timestamp in milliseconds (pure C11). */
uint64_t kira_auth_now_ms(void);

/* ── Manager Lifecycle ────────────────────────────────────────────────────── */

/* Initializes manager with default policy (or custom `policy` if non-NULL). */
void kira_auth_init(kira_auth_mgr_t *mgr, const kira_auth_policy_t *policy);

/* Scrubs all hashes, salts, and session tokens from the manager. */
void kira_auth_destroy(kira_auth_mgr_t *mgr);

/* Returns human-readable name for an error code. */
const char *kira_auth_err_str(int err);

/* ── User Account Management ──────────────────────────────────────────────── */

/*
 * Adds a new user account with a freshly generated random salt and salted
 * iterated SHA-256 password hash.
 */
int kira_auth_user_add(kira_auth_mgr_t *mgr,
                       uint32_t uid,
                       const char *username,
                       const char *home_dir,
                       const char *password,
                       kira_auth_role_t role);

/* Removes a user by UID, scrubbing credentials and revoking all sessions. */
int kira_auth_user_remove(kira_auth_mgr_t *mgr, uint32_t uid);

/* Looks up an active user by username or UID. Returns NULL if not found. */
const kira_auth_user_t *kira_auth_user_find_by_name(const kira_auth_mgr_t *mgr,
                                                    const char *username);
const kira_auth_user_t *kira_auth_user_find_by_uid(const kira_auth_mgr_t *mgr,
                                                   uint32_t uid);

/* Admin password reset: regenerates salt/hash and clears lockout counters. */
int kira_auth_user_set_password(kira_auth_mgr_t *mgr,
                                uint32_t uid,
                                const char *new_password);

/* Enables or disables a user account. Disabling revokes active sessions. */
int kira_auth_user_set_enabled(kira_auth_mgr_t *mgr, uint32_t uid, bool enabled);

/* Clears failed-attempt counter and lockout timer for a user. */
int kira_auth_user_clear_lockout(kira_auth_mgr_t *mgr, uint32_t uid);

/* Returns remaining lockout duration in ms at `now_ms` (0 if not locked). */
uint64_t kira_auth_lockout_remaining_ms(const kira_auth_mgr_t *mgr,
                                        const char *username,
                                        uint64_t now_ms);

/*
 * Computes exponential lockout backoff delay in ms for `failed_attempts`.
 * Returns 0 if `failed_attempts < policy->max_failed_attempts`.
 */
uint64_t kira_auth_compute_backoff_ms(const kira_auth_policy_t *policy,
                                      uint32_t failed_attempts);

/* Returns count of active user accounts. */
size_t kira_auth_user_count(const kira_auth_mgr_t *mgr);

/* ── Authentication & Session Management ──────────────────────────────────── */

/*
 * Authenticates `username`/`password` at timestamp `now_ms` (if 0, uses
 * kira_auth_now_ms()) and creates an active session on `seat` (defaults to
 * "seat0" if NULL or empty). On success, writes session details into
 * `out_session` (if non-NULL) and returns KIRA_AUTH_OK.
 */
int kira_auth_login(kira_auth_mgr_t *mgr,
                    const char *username,
                    const char *password,
                    const char *seat,
                    uint64_t now_ms,
                    kira_auth_session_t *out_session);

/*
 * Validates a session token at `now_ms`.
 * - Returns KIRA_AUTH_OK and updates `last_active_ms` if active & unlocked.
 * - Returns KIRA_AUTH_ERR_SCREEN_LOCKED if the session exists but is locked.
 * - Returns KIRA_AUTH_ERR_EXPIRED (and purges session) if past `expires_ms`.
 * - Returns KIRA_AUTH_ERR_NOT_FOUND if token does not match any session.
 */
int kira_auth_session_validate(kira_auth_mgr_t *mgr,
                               const char *token,
                               uint64_t now_ms,
                               kira_auth_session_t *out_session);

/* Finds a session by token (constant-time) without modifying state. */
const kira_auth_session_t *kira_auth_session_find(const kira_auth_mgr_t *mgr,
                                                  const char *token);

/* Logs out and scrubs a single session identified by `token`. */
int kira_auth_logout(kira_auth_mgr_t *mgr, const char *token);

/* Logs out and scrubs all sessions belonging to `uid`. Returns count removed. */
size_t kira_auth_logout_user(kira_auth_mgr_t *mgr, uint32_t uid);

/* Purges all expired sessions at `now_ms`. Returns count removed. */
size_t kira_auth_purge_expired(kira_auth_mgr_t *mgr, uint64_t now_ms);

/* Returns total active (including locked) sessions, or sessions for `uid`. */
size_t kira_auth_session_count(const kira_auth_mgr_t *mgr);
size_t kira_auth_user_session_count(const kira_auth_mgr_t *mgr, uint32_t uid);

/* ── Lock-Screen State Management ─────────────────────────────────────────── */

/* Locks an active session's screen at `now_ms`. */
int kira_auth_lock_screen(kira_auth_mgr_t *mgr, const char *token, uint64_t now_ms);

/*
 * Unlocks a locked session by verifying the session owner's password in
 * constant time (enforcing failed-attempt lockout backoff and expiry).
 */
int kira_auth_unlock_screen(kira_auth_mgr_t *mgr,
                            const char *token,
                            const char *password,
                            uint64_t now_ms);

/* Locks all currently active unlocked sessions (e.g. on suspend). Returns count. */
size_t kira_auth_lock_all_sessions(kira_auth_mgr_t *mgr, uint64_t now_ms);

/* Returns true iff `token` refers to an active session in KIRA_SESSION_LOCKED. */
bool kira_auth_is_screen_locked(const kira_auth_mgr_t *mgr, const char *token);

/* Formats a compact human-readable status summary into `buf`. */
int kira_auth_format_status(const kira_auth_mgr_t *mgr, char *buf, size_t buf_size);

#endif /* KIRA_AUTH_H */
