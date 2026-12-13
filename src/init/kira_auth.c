/*
 * kira_auth.c — KiraOS v0.8.0 Zero-Systemd Multi-User Session & Auth Manager
 *
 * Pure C11, 100% self-contained implementation with embedded FIPS 180-4
 * SHA-256, salted iterated password hashing, constant-time verification,
 * exponential failed-attempt lockout backoff, multi-user session lifecycle,
 * and per-session lock-screen state.
 */
#include "kira_auth.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/* ── Embedded FIPS 180-4 SHA-256 ──────────────────────────────────────────── */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} sha256_ctx_t;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;

    kira_auth_memzero(w, sizeof(w));
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512u;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t hash[KIRA_AUTH_HASH_LEN]) {
    size_t i = ctx->datalen;

    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[i++] = 0x80u;

    if (i > 56) {
        while (i < 64) {
            ctx->data[i++] = 0x00u;
        }
        sha256_transform(ctx, ctx->data);
        i = 0;
    }

    while (i < 56) {
        ctx->data[i++] = 0x00u;
    }

    for (int shift = 56; shift >= 0; shift -= 8) {
        ctx->data[i++] = (uint8_t)((ctx->bitlen >> shift) & 0xffu);
    }
    sha256_transform(ctx, ctx->data);

    for (int j = 0; j < 8; ++j) {
        hash[j * 4]     = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xffu);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xffu);
    }

    kira_auth_memzero(ctx, sizeof(*ctx));
}

void kira_auth_sha256(const uint8_t *data, size_t len, uint8_t out[KIRA_AUTH_HASH_LEN]) {
    if (!out) {
        return;
    }
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    if (data && len > 0) {
        sha256_update(&ctx, data, len);
    }
    sha256_final(&ctx, out);
    kira_auth_memzero(&ctx, sizeof(ctx));
}

/* ── Constant-Time & Memory Scrubbing Utilities ───────────────────────────── */

static inline uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static inline uint32_t sat_inc_u32(uint32_t v) {
    return (v < UINT32_MAX) ? (v + 1u) : UINT32_MAX;
}

static inline uint64_t sat_inc_u64(uint64_t v) {
    return (v < UINT64_MAX) ? (v + 1ULL) : UINT64_MAX;
}

bool kira_auth_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    if (!a || !b) {
        return false;
    }
    const volatile unsigned char *va = (const volatile unsigned char *)a;
    const volatile unsigned char *vb = (const volatile unsigned char *)b;
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff = (unsigned char)(diff | (unsigned char)(va[i] ^ vb[i]));
    }
    return diff == 0;
}

void kira_auth_memzero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

uint64_t kira_auth_now_ms(void) {
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) == TIME_UTC) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return (uint64_t)time(NULL) * 1000ULL;
}

static uint64_t resolve_now_ms(uint64_t now_ms) {
    return (now_ms != 0ULL) ? now_ms : kira_auth_now_ms();
}

static void encode_be32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)((v >> 24) & 0xffu);
    out[1] = (uint8_t)((v >> 16) & 0xffu);
    out[2] = (uint8_t)((v >> 8) & 0xffu);
    out[3] = (uint8_t)(v & 0xffu);
}

int kira_auth_hash_password(const char *password,
                            const uint8_t salt[KIRA_AUTH_SALT_LEN],
                            uint32_t iterations,
                            uint8_t out[KIRA_AUTH_HASH_LEN]) {
    if (!password || !salt || !out || iterations == 0) {
        return KIRA_AUTH_ERR_INVALID;
    }

    size_t pw_len = strlen(password);
    if (pw_len == 0) {
        return KIRA_AUTH_ERR_INVALID;
    }

    static const uint8_t domain[] = "KiraOS-Auth-v0.8";
    uint8_t len_be[4];
    encode_be32(len_be, (uint32_t)pw_len);

    sha256_ctx_t ctx;
    uint8_t digest[KIRA_AUTH_HASH_LEN];

    /* Round 0: SHA-256(domain || salt || be32(pw_len) || password) */
    sha256_init(&ctx);
    sha256_update(&ctx, domain, sizeof(domain) - 1);
    sha256_update(&ctx, salt, KIRA_AUTH_SALT_LEN);
    sha256_update(&ctx, len_be, sizeof(len_be));
    sha256_update(&ctx, (const uint8_t *)password, pw_len);
    sha256_final(&ctx, digest);

    /* Rounds 1..iterations-1: SHA-256(prev_digest || salt || be32(round)) */
    uint8_t round_be[4] = {0};
    for (uint32_t round = 1; round < iterations; ++round) {
        encode_be32(round_be, round);
        sha256_init(&ctx);
        sha256_update(&ctx, digest, KIRA_AUTH_HASH_LEN);
        sha256_update(&ctx, salt, KIRA_AUTH_SALT_LEN);
        sha256_update(&ctx, round_be, sizeof(round_be));
        sha256_final(&ctx, digest);
    }

    memcpy(out, digest, KIRA_AUTH_HASH_LEN);
    kira_auth_memzero(round_be, sizeof(round_be));
    kira_auth_memzero(len_be, sizeof(len_be));
    kira_auth_memzero(digest, sizeof(digest));
    kira_auth_memzero(&ctx, sizeof(ctx));
    return KIRA_AUTH_OK;
}

/* ── Random Byte Generation (OS CSPRNG with SHA-256 DRBG Fallback) ────────── */

static void fill_random_bytes(kira_auth_mgr_t *mgr, uint8_t *out, size_t len) {
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp) {
        size_t got = fread(out, 1, len, fp);
        fclose(fp);
        if (got == len) {
            return;
        }
    }

    /* Fallback: SHA-256 counter-mode DRBG seeded from clock + manager state */
    uint8_t seed[24];
    uint64_t t = kira_auth_now_ms();
    uint64_t addr = (uint64_t)(uintptr_t)mgr;
    size_t pos = 0;

    while (pos < len) {
        mgr->rng_state += 0x9e3779b97f4a7c15ULL;
        memcpy(seed, &mgr->rng_state, 8);
        memcpy(seed + 8, &t, 8);
        memcpy(seed + 16, &addr, 8);

        uint8_t block[KIRA_AUTH_HASH_LEN];
        kira_auth_sha256(seed, sizeof(seed), block);
        size_t chunk = (len - pos < sizeof(block)) ? (len - pos) : sizeof(block);
        memcpy(out + pos, block, chunk);
        pos += chunk;
        kira_auth_memzero(block, sizeof(block));
    }
    kira_auth_memzero(seed, sizeof(seed));
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out_hex) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out_hex[i * 2]     = hex[(in[i] >> 4) & 0x0fu];
        out_hex[i * 2 + 1] = hex[in[i] & 0x0fu];
    }
    out_hex[len * 2] = '\0';
}

/* ── Validation Helpers ───────────────────────────────────────────────────── */

static bool is_valid_username(const char *username) {
    if (!username) {
        return false;
    }
    size_t len = strlen(username);
    if (len == 0 || len >= KIRA_AUTH_USERNAME_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)username[i];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static bool is_valid_homedir(const char *home_dir) {
    if (!home_dir) {
        return false;
    }
    size_t len = strlen(home_dir);
    if (len == 0 || len >= KIRA_AUTH_HOMEDIR_MAX || home_dir[0] != '/') {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)home_dir[i];
        if (c < 0x20 || c == ':' || c == '\n' || c == '\r') {
            return false;
        }
    }
    return true;
}

static kira_auth_user_t *find_user_mut_by_name(kira_auth_mgr_t *mgr, const char *username) {
    if (!mgr || !username) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_AUTH_MAX_USERS; ++i) {
        if (mgr->users[i].active && strcmp(mgr->users[i].username, username) == 0) {
            return &mgr->users[i];
        }
    }
    return NULL;
}

static kira_auth_user_t *find_user_mut_by_uid(kira_auth_mgr_t *mgr, uint32_t uid) {
    if (!mgr) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_AUTH_MAX_USERS; ++i) {
        if (mgr->users[i].active && mgr->users[i].uid == uid) {
            return &mgr->users[i];
        }
    }
    return NULL;
}

static bool token_has_exact_len(const char *token) {
    if (!token) {
        return false;
    }
    for (size_t i = 0; i < KIRA_AUTH_TOKEN_HEX_LEN; ++i) {
        if (token[i] == '\0') {
            return false;
        }
    }
    return token[KIRA_AUTH_TOKEN_HEX_LEN] == '\0';
}

static kira_auth_session_t *find_session_mut_by_token(kira_auth_mgr_t *mgr, const char *token) {
    if (!mgr || !token_has_exact_len(token)) {
        return NULL;
    }
    kira_auth_session_t *matched = NULL;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        bool eq = kira_auth_ct_equal((const uint8_t *)mgr->sessions[i].token,
                                     (const uint8_t *)token,
                                     KIRA_AUTH_TOKEN_HEX_LEN);
        if (eq && mgr->sessions[i].active) {
            matched = &mgr->sessions[i];
        }
    }
    return matched;
}

/* ── Manager Lifecycle ────────────────────────────────────────────────────── */

void kira_auth_init(kira_auth_mgr_t *mgr, const kira_auth_policy_t *policy) {
    if (!mgr) {
        return;
    }
    kira_auth_memzero(mgr, sizeof(*mgr));

    if (policy) {
        mgr->policy = *policy;
    }
    if (mgr->policy.hash_iterations == 0) {
        mgr->policy.hash_iterations = KIRA_AUTH_DEFAULT_ITERATIONS;
    }
    if (mgr->policy.max_failed_attempts == 0) {
        mgr->policy.max_failed_attempts = KIRA_AUTH_DEFAULT_MAX_ATTEMPTS;
    }
    if (mgr->policy.lockout_base_ms == 0) {
        mgr->policy.lockout_base_ms = KIRA_AUTH_DEFAULT_LOCKOUT_MS;
    }
    if (mgr->policy.lockout_max_ms == 0) {
        mgr->policy.lockout_max_ms = KIRA_AUTH_DEFAULT_MAX_LOCKOUT_MS;
    }
    if (mgr->policy.lockout_max_ms < mgr->policy.lockout_base_ms) {
        mgr->policy.lockout_max_ms = mgr->policy.lockout_base_ms;
    }
    if (!policy) {
        mgr->policy.session_ttl_ms = KIRA_AUTH_DEFAULT_SESSION_TTL_MS;
    }

    mgr->next_session_id = 1;
    mgr->rng_state = kira_auth_now_ms() ^ (uint64_t)(uintptr_t)mgr;
}

void kira_auth_destroy(kira_auth_mgr_t *mgr) {
    if (!mgr) {
        return;
    }
    kira_auth_memzero(mgr, sizeof(*mgr));
}

const char *kira_auth_err_str(int err) {
    switch (err) {
    case KIRA_AUTH_OK:                return "OK";
    case KIRA_AUTH_ERR_INVALID:       return "INVALID_ARGUMENT";
    case KIRA_AUTH_ERR_NOT_FOUND:     return "NOT_FOUND";
    case KIRA_AUTH_ERR_EXISTS:        return "ALREADY_EXISTS";
    case KIRA_AUTH_ERR_FULL:          return "TABLE_FULL";
    case KIRA_AUTH_ERR_BAD_CRED:      return "BAD_CREDENTIALS";
    case KIRA_AUTH_ERR_LOCKED:        return "ACCOUNT_LOCKED";
    case KIRA_AUTH_ERR_DISABLED:      return "ACCOUNT_DISABLED";
    case KIRA_AUTH_ERR_EXPIRED:       return "SESSION_EXPIRED";
    case KIRA_AUTH_ERR_SCREEN_LOCKED: return "SCREEN_LOCKED";
    case KIRA_AUTH_ERR_STATE:         return "INVALID_STATE";
    default:                          return "UNKNOWN_ERROR";
    }
}

/* ── User Account Management ──────────────────────────────────────────────── */

int kira_auth_user_add(kira_auth_mgr_t *mgr,
                       uint32_t uid,
                       const char *username,
                       const char *home_dir,
                       const char *password,
                       kira_auth_role_t role) {
    if (!mgr || !is_valid_username(username) || !is_valid_homedir(home_dir) ||
        !password || password[0] == '\0') {
        return KIRA_AUTH_ERR_INVALID;
    }

    if (find_user_mut_by_name(mgr, username) != NULL ||
        find_user_mut_by_uid(mgr, uid) != NULL) {
        return KIRA_AUTH_ERR_EXISTS;
    }

    kira_auth_user_t *slot = NULL;
    for (size_t i = 0; i < KIRA_AUTH_MAX_USERS; ++i) {
        if (!mgr->users[i].active) {
            slot = &mgr->users[i];
            break;
        }
    }
    if (!slot) {
        return KIRA_AUTH_ERR_FULL;
    }

    kira_auth_memzero(slot, sizeof(*slot));
    slot->uid = uid;
    snprintf(slot->username, sizeof(slot->username), "%s", username);
    snprintf(slot->home_dir, sizeof(slot->home_dir), "%s", home_dir);
    slot->role = role;
    slot->enabled = true;
    slot->iterations = mgr->policy.hash_iterations;
    fill_random_bytes(mgr, slot->salt, sizeof(slot->salt));

    int rc = kira_auth_hash_password(password, slot->salt, slot->iterations, slot->password_hash);
    if (rc != KIRA_AUTH_OK) {
        kira_auth_memzero(slot, sizeof(*slot));
        return rc;
    }

    slot->active = true;
    return KIRA_AUTH_OK;
}

int kira_auth_user_remove(kira_auth_mgr_t *mgr, uint32_t uid) {
    if (!mgr) {
        return KIRA_AUTH_ERR_INVALID;
    }
    kira_auth_user_t *user = find_user_mut_by_uid(mgr, uid);
    if (!user) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }

    (void)kira_auth_logout_user(mgr, uid);
    kira_auth_memzero(user, sizeof(*user));
    return KIRA_AUTH_OK;
}

const kira_auth_user_t *kira_auth_user_find_by_name(const kira_auth_mgr_t *mgr,
                                                    const char *username) {
    if (!mgr || !username) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_AUTH_MAX_USERS; ++i) {
        if (mgr->users[i].active && strcmp(mgr->users[i].username, username) == 0) {
            return &mgr->users[i];
        }
    }
    return NULL;
}

const kira_auth_user_t *kira_auth_user_find_by_uid(const kira_auth_mgr_t *mgr,
                                                   uint32_t uid) {
    if (!mgr) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_AUTH_MAX_USERS; ++i) {
        if (mgr->users[i].active && mgr->users[i].uid == uid) {
            return &mgr->users[i];
        }
    }
    return NULL;
}

int kira_auth_user_set_password(kira_auth_mgr_t *mgr,
                                uint32_t uid,
                                const char *new_password) {
    if (!mgr || !new_password || new_password[0] == '\0') {
        return KIRA_AUTH_ERR_INVALID;
    }
    kira_auth_user_t *user = find_user_mut_by_uid(mgr, uid);
    if (!user) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }

    uint8_t new_salt[KIRA_AUTH_SALT_LEN];
    uint8_t new_hash[KIRA_AUTH_HASH_LEN];
    fill_random_bytes(mgr, new_salt, sizeof(new_salt));

    int rc = kira_auth_hash_password(new_password, new_salt,
                                     mgr->policy.hash_iterations, new_hash);
    if (rc != KIRA_AUTH_OK) {
        kira_auth_memzero(new_salt, sizeof(new_salt));
        kira_auth_memzero(new_hash, sizeof(new_hash));
        return rc;
    }

    kira_auth_memzero(user->salt, sizeof(user->salt));
    kira_auth_memzero(user->password_hash, sizeof(user->password_hash));
    memcpy(user->salt, new_salt, sizeof(new_salt));
    memcpy(user->password_hash, new_hash, sizeof(new_hash));
    user->iterations = mgr->policy.hash_iterations;
    user->failed_attempts = 0;
    user->locked_until_ms = 0;

    kira_auth_memzero(new_salt, sizeof(new_salt));
    kira_auth_memzero(new_hash, sizeof(new_hash));
    return KIRA_AUTH_OK;
}

int kira_auth_user_set_enabled(kira_auth_mgr_t *mgr, uint32_t uid, bool enabled) {
    if (!mgr) {
        return KIRA_AUTH_ERR_INVALID;
    }
    kira_auth_user_t *user = find_user_mut_by_uid(mgr, uid);
    if (!user) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }
    user->enabled = enabled;
    if (!enabled) {
        (void)kira_auth_logout_user(mgr, uid);
    }
    return KIRA_AUTH_OK;
}

int kira_auth_user_clear_lockout(kira_auth_mgr_t *mgr, uint32_t uid) {
    if (!mgr) {
        return KIRA_AUTH_ERR_INVALID;
    }
    kira_auth_user_t *user = find_user_mut_by_uid(mgr, uid);
    if (!user) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }
    user->failed_attempts = 0;
    user->locked_until_ms = 0;
    return KIRA_AUTH_OK;
}

uint64_t kira_auth_compute_backoff_ms(const kira_auth_policy_t *policy,
                                      uint32_t failed_attempts) {
    if (!policy ||
        policy->lockout_base_ms == 0u ||
        policy->lockout_max_ms == 0u ||
        failed_attempts < policy->max_failed_attempts) {
        return 0;
    }
    uint32_t shift = failed_attempts - policy->max_failed_attempts;
    if (shift > 30u) {
        shift = 30u;
    }
    uint64_t max_ms = (uint64_t)policy->lockout_max_ms;
    uint64_t delay = (uint64_t)policy->lockout_base_ms << shift;
    if (delay > max_ms) {
        delay = max_ms;
    }
    return delay;
}

uint64_t kira_auth_lockout_remaining_ms(const kira_auth_mgr_t *mgr,
                                        const char *username,
                                        uint64_t now_ms) {
    if (!mgr || !username) {
        return 0;
    }
    const kira_auth_user_t *user = kira_auth_user_find_by_name(mgr, username);
    if (!user || user->locked_until_ms == 0) {
        return 0;
    }
    uint64_t now = resolve_now_ms(now_ms);
    if (now >= user->locked_until_ms) {
        return 0;
    }
    return user->locked_until_ms - now;
}

size_t kira_auth_user_count(const kira_auth_mgr_t *mgr) {
    if (!mgr) {
        return 0;
    }
    size_t count = 0;
    for (size_t i = 0; i < KIRA_AUTH_MAX_USERS; ++i) {
        if (mgr->users[i].active) {
            ++count;
        }
    }
    return count;
}

/* ── Internal Credential Verification (with Lockout Backoff) ──────────────── */

static int verify_user_credential(kira_auth_mgr_t *mgr,
                                  kira_auth_user_t *user,
                                  const char *password,
                                  uint64_t now) {
    if (!user) {
        /* Constant-work dummy hash + ct compare to mitigate username timing enumeration */
        static const uint8_t dummy_salt[KIRA_AUTH_SALT_LEN] = {
            0x4b, 0x69, 0x72, 0x61, 0x4f, 0x53, 0x5f, 0x41,
            0x75, 0x74, 0x68, 0x5f, 0x44, 0x75, 0x6d, 0x79
        };
        static const uint8_t dummy_expected[KIRA_AUTH_HASH_LEN] = {
            0xa5, 0x5a, 0x3c, 0xc3, 0x69, 0x96, 0x0f, 0xf0,
            0x1e, 0xe1, 0x2d, 0xd2, 0x4b, 0xb4, 0x87, 0x78,
            0x55, 0xaa, 0x33, 0xcc, 0x11, 0xee, 0x77, 0x88,
            0x99, 0x66, 0xbb, 0x44, 0xdd, 0x22, 0xff, 0x00
        };
        uint8_t dummy_hash[KIRA_AUTH_HASH_LEN];
        (void)kira_auth_hash_password(password, dummy_salt,
                                      mgr->policy.hash_iterations, dummy_hash);
        (void)kira_auth_ct_equal(dummy_hash, dummy_expected, KIRA_AUTH_HASH_LEN);
        kira_auth_memzero(dummy_hash, sizeof(dummy_hash));
        mgr->total_failures = sat_inc_u64(mgr->total_failures);
        return KIRA_AUTH_ERR_BAD_CRED;
    }

    if (!user->enabled) {
        mgr->total_failures = sat_inc_u64(mgr->total_failures);
        return KIRA_AUTH_ERR_DISABLED;
    }

    if (user->locked_until_ms != 0 && now < user->locked_until_ms) {
        mgr->total_failures = sat_inc_u64(mgr->total_failures);
        return KIRA_AUTH_ERR_LOCKED;
    }

    uint8_t candidate[KIRA_AUTH_HASH_LEN];
    int rc = kira_auth_hash_password(password, user->salt, user->iterations, candidate);
    if (rc != KIRA_AUTH_OK) {
        kira_auth_memzero(candidate, sizeof(candidate));
        return rc;
    }

    bool match = kira_auth_ct_equal(candidate, user->password_hash, KIRA_AUTH_HASH_LEN);
    kira_auth_memzero(candidate, sizeof(candidate));

    if (!match) {
        user->failed_attempts = sat_inc_u32(user->failed_attempts);
        mgr->total_failures = sat_inc_u64(mgr->total_failures);

        uint64_t delay = kira_auth_compute_backoff_ms(&mgr->policy, user->failed_attempts);
        if (delay > 0) {
            user->locked_until_ms = sat_add_u64(now, delay);
            mgr->total_lockouts = sat_inc_u64(mgr->total_lockouts);
            return KIRA_AUTH_ERR_LOCKED;
        }
        return KIRA_AUTH_ERR_BAD_CRED;
    }

    user->failed_attempts = 0;
    user->locked_until_ms = 0;
    return KIRA_AUTH_OK;
}

/* ── Authentication & Session Management ──────────────────────────────────── */

int kira_auth_login(kira_auth_mgr_t *mgr,
                    const char *username,
                    const char *password,
                    const char *seat,
                    uint64_t now_ms,
                    kira_auth_session_t *out_session) {
    if (out_session) {
        kira_auth_memzero(out_session, sizeof(*out_session));
    }
    if (!mgr || !username || username[0] == '\0' || !password || password[0] == '\0') {
        return KIRA_AUTH_ERR_INVALID;
    }

    uint64_t now = resolve_now_ms(now_ms);
    (void)kira_auth_purge_expired(mgr, now);

    kira_auth_user_t *user = find_user_mut_by_name(mgr, username);
    int rc = verify_user_credential(mgr, user, password, now);
    if (rc != KIRA_AUTH_OK) {
        return rc;
    }

    kira_auth_session_t *slot = NULL;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        if (!mgr->sessions[i].active) {
            slot = &mgr->sessions[i];
            break;
        }
    }
    if (!slot) {
        return KIRA_AUTH_ERR_FULL;
    }

    uint8_t raw_token[KIRA_AUTH_TOKEN_BYTES];
    fill_random_bytes(mgr, raw_token, sizeof(raw_token));

    kira_auth_memzero(slot, sizeof(*slot));
    slot->session_id = mgr->next_session_id;
    mgr->next_session_id = (mgr->next_session_id == UINT64_MAX) ? 1ULL : (mgr->next_session_id + 1ULL);
    bytes_to_hex(raw_token, sizeof(raw_token), slot->token);
    kira_auth_memzero(raw_token, sizeof(raw_token));

    slot->uid = user->uid;
    snprintf(slot->username, sizeof(slot->username), "%s", user->username);
    snprintf(slot->seat, sizeof(slot->seat), "%s",
             (seat && seat[0] != '\0') ? seat : "seat0");
    slot->state = KIRA_SESSION_ACTIVE;
    slot->created_ms = now;
    slot->last_active_ms = now;
    slot->expires_ms = (mgr->policy.session_ttl_ms > 0)
                           ? sat_add_u64(now, mgr->policy.session_ttl_ms)
                           : 0ULL;
    slot->locked_ms = 0;
    slot->active = true;

    user->last_login_ms = now;
    mgr->total_logins = sat_inc_u64(mgr->total_logins);

    if (out_session) {
        *out_session = *slot;
    }
    return KIRA_AUTH_OK;
}

int kira_auth_session_validate(kira_auth_mgr_t *mgr,
                               const char *token,
                               uint64_t now_ms,
                               kira_auth_session_t *out_session) {
    if (out_session) {
        kira_auth_memzero(out_session, sizeof(*out_session));
    }
    if (!mgr || !token) {
        return KIRA_AUTH_ERR_INVALID;
    }

    kira_auth_session_t *sess = find_session_mut_by_token(mgr, token);
    if (!sess) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }

    uint64_t now = resolve_now_ms(now_ms);
    if (sess->expires_ms != 0 && now >= sess->expires_ms) {
        kira_auth_memzero(sess, sizeof(*sess));
        return KIRA_AUTH_ERR_EXPIRED;
    }

    if (sess->state == KIRA_SESSION_LOCKED) {
        if (out_session) {
            *out_session = *sess;
        }
        return KIRA_AUTH_ERR_SCREEN_LOCKED;
    }

    sess->last_active_ms = now;
    if (out_session) {
        *out_session = *sess;
    }
    return KIRA_AUTH_OK;
}

const kira_auth_session_t *kira_auth_session_find(const kira_auth_mgr_t *mgr,
                                                  const char *token) {
    if (!mgr || !token_has_exact_len(token)) {
        return NULL;
    }
    const kira_auth_session_t *matched = NULL;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        bool eq = kira_auth_ct_equal((const uint8_t *)mgr->sessions[i].token,
                                     (const uint8_t *)token,
                                     KIRA_AUTH_TOKEN_HEX_LEN);
        if (eq && mgr->sessions[i].active) {
            matched = &mgr->sessions[i];
        }
    }
    return matched;
}

int kira_auth_logout(kira_auth_mgr_t *mgr, const char *token) {
    if (!mgr || !token) {
        return KIRA_AUTH_ERR_INVALID;
    }
    kira_auth_session_t *sess = find_session_mut_by_token(mgr, token);
    if (!sess) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }
    kira_auth_memzero(sess, sizeof(*sess));
    mgr->total_logouts = sat_inc_u64(mgr->total_logouts);
    return KIRA_AUTH_OK;
}

size_t kira_auth_logout_user(kira_auth_mgr_t *mgr, uint32_t uid) {
    if (!mgr) {
        return 0;
    }
    size_t removed = 0;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        if (mgr->sessions[i].active && mgr->sessions[i].uid == uid) {
            kira_auth_memzero(&mgr->sessions[i], sizeof(mgr->sessions[i]));
            mgr->total_logouts = sat_inc_u64(mgr->total_logouts);
            ++removed;
        }
    }
    return removed;
}

size_t kira_auth_purge_expired(kira_auth_mgr_t *mgr, uint64_t now_ms) {
    if (!mgr) {
        return 0;
    }
    uint64_t now = resolve_now_ms(now_ms);
    size_t removed = 0;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        if (mgr->sessions[i].active &&
            mgr->sessions[i].expires_ms != 0 &&
            now >= mgr->sessions[i].expires_ms) {
            kira_auth_memzero(&mgr->sessions[i], sizeof(mgr->sessions[i]));
            ++removed;
        }
    }
    return removed;
}

size_t kira_auth_session_count(const kira_auth_mgr_t *mgr) {
    if (!mgr) {
        return 0;
    }
    size_t count = 0;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        if (mgr->sessions[i].active) {
            ++count;
        }
    }
    return count;
}

size_t kira_auth_user_session_count(const kira_auth_mgr_t *mgr, uint32_t uid) {
    if (!mgr) {
        return 0;
    }
    size_t count = 0;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        if (mgr->sessions[i].active && mgr->sessions[i].uid == uid) {
            ++count;
        }
    }
    return count;
}

/* ── Lock-Screen State Management ─────────────────────────────────────────── */

int kira_auth_lock_screen(kira_auth_mgr_t *mgr, const char *token, uint64_t now_ms) {
    if (!mgr || !token) {
        return KIRA_AUTH_ERR_INVALID;
    }
    kira_auth_session_t *sess = find_session_mut_by_token(mgr, token);
    if (!sess) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }

    uint64_t now = resolve_now_ms(now_ms);
    if (sess->expires_ms != 0 && now >= sess->expires_ms) {
        kira_auth_memzero(sess, sizeof(*sess));
        return KIRA_AUTH_ERR_EXPIRED;
    }

    if (sess->state == KIRA_SESSION_LOCKED) {
        return KIRA_AUTH_OK; /* idempotent */
    }

    sess->state = KIRA_SESSION_LOCKED;
    sess->locked_ms = now;
    return KIRA_AUTH_OK;
}

int kira_auth_unlock_screen(kira_auth_mgr_t *mgr,
                            const char *token,
                            const char *password,
                            uint64_t now_ms) {
    if (!mgr || !token || !password || password[0] == '\0') {
        return KIRA_AUTH_ERR_INVALID;
    }

    kira_auth_session_t *sess = find_session_mut_by_token(mgr, token);
    if (!sess) {
        return KIRA_AUTH_ERR_NOT_FOUND;
    }

    uint64_t now = resolve_now_ms(now_ms);
    if (sess->expires_ms != 0 && now >= sess->expires_ms) {
        kira_auth_memzero(sess, sizeof(*sess));
        return KIRA_AUTH_ERR_EXPIRED;
    }

    if (sess->state != KIRA_SESSION_LOCKED) {
        return KIRA_AUTH_ERR_STATE;
    }

    kira_auth_user_t *user = find_user_mut_by_uid(mgr, sess->uid);
    int rc = verify_user_credential(mgr, user, password, now);
    if (rc != KIRA_AUTH_OK) {
        return rc;
    }

    sess->state = KIRA_SESSION_ACTIVE;
    sess->locked_ms = 0;
    sess->last_active_ms = now;
    return KIRA_AUTH_OK;
}

size_t kira_auth_lock_all_sessions(kira_auth_mgr_t *mgr, uint64_t now_ms) {
    if (!mgr) {
        return 0;
    }
    uint64_t now = resolve_now_ms(now_ms);
    size_t locked = 0;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        if (mgr->sessions[i].active && mgr->sessions[i].state == KIRA_SESSION_ACTIVE) {
            if (mgr->sessions[i].expires_ms != 0 && now >= mgr->sessions[i].expires_ms) {
                kira_auth_memzero(&mgr->sessions[i], sizeof(mgr->sessions[i]));
                continue;
            }
            mgr->sessions[i].state = KIRA_SESSION_LOCKED;
            mgr->sessions[i].locked_ms = now;
            ++locked;
        }
    }
    return locked;
}

bool kira_auth_is_screen_locked(const kira_auth_mgr_t *mgr, const char *token) {
    const kira_auth_session_t *sess = kira_auth_session_find(mgr, token);
    return (sess != NULL && sess->state == KIRA_SESSION_LOCKED);
}

int kira_auth_format_status(const kira_auth_mgr_t *mgr, char *buf, size_t buf_size) {
    if (!mgr || !buf || buf_size == 0) {
        return KIRA_AUTH_ERR_INVALID;
    }
    size_t users = kira_auth_user_count(mgr);
    size_t active_sess = 0;
    size_t locked_sess = 0;
    for (size_t i = 0; i < KIRA_AUTH_MAX_SESSIONS; ++i) {
        if (mgr->sessions[i].active) {
            if (mgr->sessions[i].state == KIRA_SESSION_LOCKED) {
                ++locked_sess;
            } else {
                ++active_sess;
            }
        }
    }
    return snprintf(buf, buf_size,
                    "KiraAuth[zero-systemd] users=%zu sessions=%zu(active=%zu,locked=%zu) "
                    "logins=%llu failures=%llu lockouts=%llu logouts=%llu",
                    users, active_sess + locked_sess, active_sess, locked_sess,
                    (unsigned long long)mgr->total_logins,
                    (unsigned long long)mgr->total_failures,
                    (unsigned long long)mgr->total_lockouts,
                    (unsigned long long)mgr->total_logouts);
}
