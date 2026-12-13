#include "kira_abins.h"

#include <string.h>

/*
 * N160 Kira-AbiNamespace implementation.
 * Pure ISO C11, 0 B static .bss, zero heap allocation, zero libm, fail-closed.
 */

static inline uint64_t abins_rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64u - b));
}

static inline uint64_t abins_load64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

#define ABINS_SIPROUND(v0, v1, v2, v3)       \
    do {                                     \
        (v0) += (v1);                        \
        (v1) = abins_rotl64((v1), 13u);      \
        (v1) ^= (v0);                        \
        (v0) = abins_rotl64((v0), 32u);      \
        (v2) += (v3);                        \
        (v3) = abins_rotl64((v3), 16u);      \
        (v3) ^= (v2);                        \
        (v0) += (v3);                        \
        (v3) = abins_rotl64((v3), 21u);      \
        (v3) ^= (v0);                        \
        (v2) += (v1);                        \
        (v1) = abins_rotl64((v1), 17u);      \
        (v1) ^= (v2);                        \
        (v2) = abins_rotl64((v2), 32u);      \
    } while (0)

uint64_t kira_abins_siphash24(const uint8_t *data, size_t len, const uint8_t key[16]) {
    if (key == NULL) {
        return 0u;
    }
    if (data == NULL && len > 0u) {
        return 0u;
    }

    uint64_t k0 = abins_load64_le(key);
    uint64_t k1 = abins_load64_le(key + 8);

    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    size_t full_blocks = len / 8u;
    for (size_t i = 0u; i < full_blocks; ++i) {
        uint64_t m = abins_load64_le(data + (i * 8u));
        v3 ^= m;
        ABINS_SIPROUND(v0, v1, v2, v3);
        ABINS_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)(len & 0xffu)) << 56;
    size_t rem = len & 7u;
    const uint8_t *tail = (data != NULL) ? (data + (full_blocks * 8u)) : NULL;
    for (size_t i = 0u; i < rem; ++i) {
        b |= ((uint64_t)tail[i]) << (i * 8u);
    }

    v3 ^= b;
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

static size_t abins_bounded_strlen(const char *s, size_t max_len) {
    if (s == NULL) {
        return max_len;
    }
    size_t n = 0u;
    while (n < max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

static bool abins_env_matches_var(const char *entry, const char *var, size_t var_len) {
    if (entry == NULL) {
        return false;
    }
    for (size_t i = 0u; i < var_len; ++i) {
        if (entry[i] != var[i]) {
            return false;
        }
    }
    return (entry[var_len] == '=' || entry[var_len] == '\0');
}

static bool abins_env_is_clean(const char *const *envp, size_t env_count) {
    if (envp == NULL) {
        return true;
    }
    if (env_count > KIRA_ABINS_MAX_ENV_SCAN) {
        return false;
    }
    size_t limit = (env_count > 0u) ? env_count : KIRA_ABINS_MAX_ENV_SCAN;
    for (size_t i = 0u; i < limit; ++i) {
        const char *e = envp[i];
        if (e == NULL) {
            break;
        }
        if (abins_env_matches_var(e, "LD_PRELOAD", 10u) ||
            abins_env_matches_var(e, "DYLD_INSERT_LIBRARIES", 21u)) {
            return false;
        }
    }
    return true;
}

static bool abins_path_is_confined(const char *path) {
    if (path == NULL || path[0] != '/') {
        return false;
    }

    const char *p = path;
    while (*p != '\0') {
        if (*p == '\\') {
            return false;
        }
        if (*p == '/') {
            ++p;
            continue;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') {
            ++p;
        }
        if (*p == '\\') {
            return false;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 2u && seg_start[0] == '.' && seg_start[1] == '.') {
            return false;
        }
    }

    return true;
}

static uint8_t abins_ct_diff(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff;
}

int kira_abins_ctx_init(kira_abins_ctx_t *ctx, const uint8_t key[16]) {
    if (ctx == NULL || key == NULL) {
        return KIRA_ABINS_ERR_INVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->magic = KIRA_ABINS_MAGIC;
    memcpy(ctx->sip_key, key, sizeof(ctx->sip_key));
    return KIRA_ABINS_OK;
}

int kira_abins_register_ns(kira_abins_ctx_t *ctx,
                           uint32_t ns_id,
                           uint32_t allow_mask,
                           uint32_t flags) {
    if (ctx == NULL || ctx->magic != KIRA_ABINS_MAGIC) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (ns_id >= KIRA_ABINS_MAX_NS) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if ((flags & ~KIRA_ABINS_FLAG_ALL) != 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }

    ctx->namespaces[ns_id].ns_id = ns_id;
    ctx->namespaces[ns_id].allow_mask = allow_mask;
    ctx->namespaces[ns_id].flags = flags;
    ctx->namespaces[ns_id].reserved = 0u;
    ctx->ns_present_mask |= (1u << ns_id);
    return KIRA_ABINS_OK;
}

int kira_abins_register_lib(kira_abins_ctx_t *ctx,
                            uint32_t ns_id,
                            const char *name,
                            const uint8_t sha256_prefix[KIRA_ABINS_SHA256_PREFIX_LEN],
                            uint64_t team_id_hash,
                            uint32_t flags) {
    if (ctx == NULL || ctx->magic != KIRA_ABINS_MAGIC) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (ns_id >= KIRA_ABINS_MAX_NS) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if ((ctx->ns_present_mask & (1u << ns_id)) == 0u) {
        return KIRA_ABINS_ERR_NS_UNKNOWN;
    }
    if (name == NULL || name[0] == '\0' || sha256_prefix == NULL) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if ((flags & ~KIRA_ABINS_FLAG_ALL) != 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }

    size_t name_len = abins_bounded_strlen(name, KIRA_ABINS_NAME_MAX);
    if (name_len == 0u || name_len >= KIRA_ABINS_NAME_MAX) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (ctx->lib_count >= KIRA_ABINS_MAX_LIBS) {
        return KIRA_ABINS_ERR_FULL;
    }

    uint64_t name_hash = kira_abins_siphash24((const uint8_t *)name, name_len, ctx->sip_key);
    size_t start_slot = (size_t)(name_hash & (KIRA_ABINS_MAX_LIBS - 1u));

    for (size_t step = 0u; step < KIRA_ABINS_MAX_LIBS; ++step) {
        size_t idx = (start_slot + step) & (KIRA_ABINS_MAX_LIBS - 1u);
        kira_abins_lib_t *slot = &ctx->libs[idx];

        if (slot->occupied != 0u) {
            if (slot->ns_id == ns_id &&
                slot->name_hash == name_hash &&
                strcmp(slot->name, name) == 0) {
                return KIRA_ABINS_ERR_EXISTS;
            }
            continue;
        }

        slot->name_hash = name_hash;
        slot->team_id_hash = team_id_hash;
        slot->ns_id = ns_id;
        slot->flags = flags;
        memcpy(slot->sha256_prefix, sha256_prefix, KIRA_ABINS_SHA256_PREFIX_LEN);
        memcpy(slot->name, name, name_len);
        slot->name[name_len] = '\0';
        slot->occupied = 1u;
        ctx->lib_count++;
        return KIRA_ABINS_OK;
    }

    return KIRA_ABINS_ERR_FULL;
}

const kira_abins_lib_t *kira_abins_lookup_lib(const kira_abins_ctx_t *ctx,
                                              uint32_t ns_id,
                                              const char *name) {
    if (ctx == NULL || ctx->magic != KIRA_ABINS_MAGIC) {
        return NULL;
    }
    if (ns_id >= KIRA_ABINS_MAX_NS || name == NULL || name[0] == '\0') {
        return NULL;
    }

    size_t name_len = abins_bounded_strlen(name, KIRA_ABINS_NAME_MAX);
    if (name_len == 0u || name_len >= KIRA_ABINS_NAME_MAX) {
        return NULL;
    }

    uint64_t name_hash = kira_abins_siphash24((const uint8_t *)name, name_len, ctx->sip_key);
    size_t start_slot = (size_t)(name_hash & (KIRA_ABINS_MAX_LIBS - 1u));

    for (size_t step = 0u; step < KIRA_ABINS_MAX_LIBS; ++step) {
        size_t idx = (start_slot + step) & (KIRA_ABINS_MAX_LIBS - 1u);
        const kira_abins_lib_t *slot = &ctx->libs[idx];

        if (slot->occupied == 0u) {
            return NULL;
        }
        if (slot->ns_id == ns_id &&
            slot->name_hash == name_hash &&
            strcmp(slot->name, name) == 0) {
            return slot;
        }
    }

    return NULL;
}

int kira_abins_validate_open_policy(const kira_abins_ctx_t *ctx,
                                    const kira_abins_open_req_t *req) {
    if (ctx == NULL || req == NULL || ctx->magic != KIRA_ABINS_MAGIC) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (req->lib_name == NULL || req->lib_name[0] == '\0') {
        return KIRA_ABINS_ERR_INVAL;
    }

    /* 1. Reject loader injection environment variables */
    if (!abins_env_is_clean(req->envp, req->env_count)) {
        return KIRA_ABINS_ERR_ENV_INJECT;
    }

    /* 2. Require O_NOFOLLOW confinement flag */
    if ((req->open_flags & KIRA_ABINS_OPEN_O_NOFOLLOW) == 0u) {
        return KIRA_ABINS_ERR_NOFOLLOW;
    }

    /* 3. Reject group-writable or world-writable file modes */
    if ((req->st_mode & 0022u) != 0u) {
        return KIRA_ABINS_ERR_MODE;
    }

    /* 4. Reject relative paths and any ".." traversal component */
    if (!abins_path_is_confined(req->resolved_path)) {
        return KIRA_ABINS_ERR_PATH;
    }

    /* 5. Verify both namespaces exist and enforce strict non-transitive reachability */
    if (req->caller_ns >= KIRA_ABINS_MAX_NS || req->target_ns >= KIRA_ABINS_MAX_NS) {
        return KIRA_ABINS_ERR_NS_UNKNOWN;
    }
    if ((ctx->ns_present_mask & (1u << req->caller_ns)) == 0u ||
        (ctx->ns_present_mask & (1u << req->target_ns)) == 0u) {
        return KIRA_ABINS_ERR_NS_UNKNOWN;
    }

    const kira_abins_ns_t *caller = &ctx->namespaces[req->caller_ns];
    const kira_abins_ns_t *target = &ctx->namespaces[req->target_ns];
    if (req->caller_ns != req->target_ns &&
        (caller->allow_mask & (1u << req->target_ns)) == 0u) {
        return KIRA_ABINS_ERR_NS_DENIED;
    }

    /* 6. Lookup pinned library record via SipHash-2-4 */
    const kira_abins_lib_t *lib = kira_abins_lookup_lib(ctx, req->target_ns, req->lib_name);
    if (lib == NULL) {
        return KIRA_ABINS_ERR_NOT_FOUND;
    }

    /* 7. Enforce KIRA_ABINS_FLAG_NO_WEAK tombstone */
    if ((req->req_flags & KIRA_ABINS_OPEN_WEAK) != 0u) {
        if (((lib->flags | caller->flags | target->flags) & KIRA_ABINS_FLAG_NO_WEAK) != 0u) {
            return KIRA_ABINS_ERR_WEAK_DENIED;
        }
    }

    /* 8. Verify pinned SHA-256 prefix (constant-time) and team_id_hash */
    if (abins_ct_diff(req->sha256_prefix, lib->sha256_prefix, KIRA_ABINS_SHA256_PREFIX_LEN) != 0u) {
        return KIRA_ABINS_ERR_HASH_MISMATCH;
    }
    if (req->team_id_hash != lib->team_id_hash) {
        return KIRA_ABINS_ERR_TEAM_MISMATCH;
    }

    return KIRA_ABINS_OK;
}

int kira_abins_selftest(void) {
    /* 1. SipHash-2-4 official reference test vectors (len=0 and len=15) */
    const uint8_t tv_key[16] = {
        0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
        0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu
    };
    const uint8_t tv_msg15[15] = {
        0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
        0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu
    };
    if (kira_abins_siphash24(tv_msg15, 0u, tv_key) != 0x726fdb47dd0e0e31ULL) {
        return 1;
    }
    if (kira_abins_siphash24(tv_msg15, 15u, tv_key) != 0xa129ca6149be45e5ULL) {
        return 2;
    }
    if (kira_abins_siphash24(NULL, 0u, tv_key) != 0x726fdb47dd0e0e31ULL) {
        return 3;
    }

    /* 2. Context initialization & namespace graph setup (non-transitive chain) */
    kira_abins_ctx_t ctx;
    if (kira_abins_ctx_init(&ctx, tv_key) != KIRA_ABINS_OK) {
        return 4;
    }
    if (ctx.magic != KIRA_ABINS_MAGIC) {
        return 5;
    }

    /*
     * Graph:
     *   IOS_APPEX -> DARWIN_DYLD (allowed)
     *   DARWIN_DYLD -> LINUX_ELF (allowed)
     *   IOS_APPEX -> LINUX_ELF   (MUST be denied: non-transitive!)
     *   WIN32_SXS and ANDROID_BIONIC isolated.
     */
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_IOS_APPEX,
                               (1u << KIRA_ABINS_NS_DARWIN_DYLD),
                               KIRA_ABINS_FLAG_NO_WEAK) != KIRA_ABINS_OK) {
        return 6;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_DARWIN_DYLD,
                               (1u << KIRA_ABINS_NS_LINUX_ELF),
                               KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 7;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_LINUX_ELF,
                               0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 8;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_WIN32_SXS,
                               0u, KIRA_ABINS_FLAG_NO_WEAK) != KIRA_ABINS_OK) {
        return 9;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_ANDROID_BIONIC,
                               0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 10;
    }

    /* 3. Register pinned libraries */
    const uint8_t pin_darwin[KIRA_ABINS_SHA256_PREFIX_LEN] = {
        0xdeu, 0xadu, 0xbeu, 0xefu, 0x11u, 0x22u, 0x33u, 0x44u
    };
    const uint8_t pin_linux[KIRA_ABINS_SHA256_PREFIX_LEN] = {
        0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xaau, 0xbbu, 0xccu
    };
    const uint64_t team_apple = 0x4150504c45544541ULL;
    const uint64_t team_linux = 0x4c494e5558454c46ULL;

    if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_DARWIN_DYLD, "libSystem.B.dylib",
                                pin_darwin, team_apple, KIRA_ABINS_FLAG_NO_WEAK) != KIRA_ABINS_OK) {
        return 11;
    }
    if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "libc.so.6",
                                pin_linux, team_linux, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 12;
    }
    /* Duplicate registration must fail */
    if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "libc.so.6",
                                pin_linux, team_linux, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_ERR_EXISTS) {
        return 13;
    }

    /* 4. Valid direct cross-namespace open (IOS_APPEX -> DARWIN_DYLD) */
    const char *const clean_env[] = { "PATH=/usr/bin", "LANG=C.UTF-8", NULL };
    kira_abins_open_req_t req;
    memset(&req, 0, sizeof(req));
    req.caller_ns = KIRA_ABINS_NS_IOS_APPEX;
    req.target_ns = KIRA_ABINS_NS_DARWIN_DYLD;
    req.lib_name = "libSystem.B.dylib";
    req.resolved_path = "/usr/lib/libSystem.B.dylib";
    req.open_flags = KIRA_ABINS_OPEN_O_NOFOLLOW;
    req.st_mode = 00755u;
    req.envp = clean_env;
    memcpy(req.sha256_prefix, pin_darwin, KIRA_ABINS_SHA256_PREFIX_LEN);
    req.team_id_hash = team_apple;

    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_OK) {
        return 14;
    }

    /* 5. Reject LD_PRELOAD and DYLD_INSERT_LIBRARIES */
    const char *const bad_env_ld[] = { "PATH=/usr/bin", "LD_PRELOAD=/tmp/evil.so", NULL };
    req.envp = bad_env_ld;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_ENV_INJECT) {
        return 15;
    }
    const char *const bad_env_dyld[] = { "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib", NULL };
    req.envp = bad_env_dyld;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_ENV_INJECT) {
        return 16;
    }
    req.envp = clean_env;

    /* 6. Reject missing O_NOFOLLOW */
    req.open_flags = 0u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_NOFOLLOW) {
        return 17;
    }
    req.open_flags = KIRA_ABINS_OPEN_O_NOFOLLOW;

    /* 7. Reject group/world writable st_mode ((st_mode & 0022u) != 0u) */
    req.st_mode = 00775u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_MODE) {
        return 18;
    }
    req.st_mode = 00757u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_MODE) {
        return 19;
    }
    req.st_mode = 00644u;

    /* 8. Reject relative paths and ".." traversal */
    req.resolved_path = "/usr/lib/../tmp/libSystem.B.dylib";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 20;
    }
    req.resolved_path = "../libSystem.B.dylib";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 21;
    }
    req.resolved_path = "/usr/lib/libSystem.B.dylib";

    /* 9. Enforce KIRA_ABINS_FLAG_NO_WEAK tombstone */
    req.req_flags = KIRA_ABINS_OPEN_WEAK;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_WEAK_DENIED) {
        return 22;
    }
    req.req_flags = 0u;

    /* 10. Enforce non-transitive reachability (IOS_APPEX -> DARWIN_DYLD -> LINUX_ELF denied) */
    req.target_ns = KIRA_ABINS_NS_LINUX_ELF;
    req.lib_name = "libc.so.6";
    req.resolved_path = "/lib/x86_64-linux-gnu/libc.so.6";
    memcpy(req.sha256_prefix, pin_linux, KIRA_ABINS_SHA256_PREFIX_LEN);
    req.team_id_hash = team_linux;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_NS_DENIED) {
        return 23;
    }

    /* Direct 1-hop DARWIN_DYLD -> LINUX_ELF must succeed */
    req.caller_ns = KIRA_ABINS_NS_DARWIN_DYLD;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_OK) {
        return 24;
    }

    /* 11. Reject SHA-256 prefix mismatch and team_id_hash mismatch */
    req.sha256_prefix[0] ^= 0x01u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_HASH_MISMATCH) {
        return 25;
    }
    req.sha256_prefix[0] ^= 0x01u;

    req.team_id_hash ^= 1ULL;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_TEAM_MISMATCH) {
        return 26;
    }

    return 0;
}
