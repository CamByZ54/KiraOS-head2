/*
 * KiraOS v0.1.0-alpha — N168 Kira-SpringBoard
 *
 * Clean-room iOS SpringBoard / FrontBoardServices app lifecycle broker,
 * bounded 376 B ActivityKit Live Activity / Dynamic Island IPC validator,
 * cgroup v2 freeze policy (strictly exempting Desktop/POSIX & System apps),
 * and Secure Enclave -> TPM2 / Linux kernel keyring attestation verifier.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */
#include "kira_springboard.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Pure ISO C11 Constant-Time & SHA-256 / HMAC-SHA256 Helpers (0 B .bss)
 * -------------------------------------------------------------------------- */

static const uint32_t k_sha256_k[64] = {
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

static const uint8_t k_attest_domain[16] = {
    'K', 'I', 'R', 'A', '-', 'S', 'B', '-',
    'A', 'T', 'T', 'E', 'S', 'T', 'V', '1'
};

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buf_len;
} kira_sb_sha256_ctx_t;

static uint32_t kira_sb_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static uint32_t kira_sb_get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void kira_sb_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void kira_sb_put_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFu);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8)  & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

static void kira_sb_sha256_transform(kira_sb_sha256_ctx_t *ctx,
                                     const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = kira_sb_get_be32(block + (i * 4U));
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = kira_sb_rotr32(w[i - 15U], 7U) ^
                      kira_sb_rotr32(w[i - 15U], 18U) ^
                      (w[i - 15U] >> 3U);
        uint32_t s1 = kira_sb_rotr32(w[i - 2U], 17U) ^
                      kira_sb_rotr32(w[i - 2U], 19U) ^
                      (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t s1 = kira_sb_rotr32(e, 6U) ^
                      kira_sb_rotr32(e, 11U) ^
                      kira_sb_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + k_sha256_k[i] + w[i];
        uint32_t s0 = kira_sb_rotr32(a, 2U) ^
                      kira_sb_rotr32(a, 13U) ^
                      kira_sb_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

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
}

static void kira_sb_sha256_init(kira_sb_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0ULL;
    ctx->buf_len = 0U;
}

static void kira_sb_sha256_update(kira_sb_sha256_ctx_t *ctx,
                                  const uint8_t *data,
                                  size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        ctx->buf[ctx->buf_len++] = data[i];
        if (ctx->buf_len == 64U) {
            kira_sb_sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512ULL;
            ctx->buf_len = 0U;
        }
    }
}

static void kira_sb_sha256_final(kira_sb_sha256_ctx_t *ctx,
                                 uint8_t out[KIRA_SB_DIGEST_LEN]) {
    ctx->bitlen += (uint64_t)ctx->buf_len * 8ULL;

    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56U) {
        while (ctx->buf_len < 64U) {
            ctx->buf[ctx->buf_len++] = 0x00u;
        }
        kira_sb_sha256_transform(ctx, ctx->buf);
        ctx->buf_len = 0U;
    }
    while (ctx->buf_len < 56U) {
        ctx->buf[ctx->buf_len++] = 0x00u;
    }
    kira_sb_put_be64(ctx->buf + 56U, ctx->bitlen);
    kira_sb_sha256_transform(ctx, ctx->buf);

    for (size_t i = 0U; i < 8U; ++i) {
        kira_sb_put_be32(out + (i * 4U), ctx->state[i]);
    }
}

static void kira_sb_hmac_sha256(const uint8_t key[KIRA_SB_KEY_LEN],
                                const uint8_t *msg,
                                size_t msg_len,
                                uint8_t out[KIRA_SB_DIGEST_LEN]) {
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[KIRA_SB_DIGEST_LEN];
    kira_sb_sha256_ctx_t ctx;

    for (size_t i = 0U; i < 64U; ++i) {
        uint8_t k = (i < KIRA_SB_KEY_LEN) ? key[i] : 0x00u;
        ipad[i] = (uint8_t)(k ^ 0x36u);
        opad[i] = (uint8_t)(k ^ 0x5cu);
    }

    kira_sb_sha256_init(&ctx);
    kira_sb_sha256_update(&ctx, ipad, sizeof(ipad));
    kira_sb_sha256_update(&ctx, msg, msg_len);
    kira_sb_sha256_final(&ctx, inner_hash);

    kira_sb_sha256_init(&ctx);
    kira_sb_sha256_update(&ctx, opad, sizeof(opad));
    kira_sb_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    kira_sb_sha256_final(&ctx, out);
}

static bool kira_sb_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static size_t kira_sb_strnlen(const char *s, size_t max_len) {
    size_t n = 0U;
    while (n < max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

static bool kira_sb_is_init(const kira_springboard_t *sb) {
    return (sb != NULL && sb->magic == KIRA_SB_MAGIC);
}

static bool kira_sb_class_valid(kira_sb_app_class_t app_class) {
    return (app_class == KIRA_SB_CLASS_MOBILE_IOS ||
            app_class == KIRA_SB_CLASS_MOBILE_ANDROID ||
            app_class == KIRA_SB_CLASS_DESKTOP_POSIX ||
            app_class == KIRA_SB_CLASS_SYSTEM_DAEMON);
}

static bool kira_sb_state_valid(kira_sb_app_state_t state) {
    return (state == KIRA_SB_STATE_FOREGROUND ||
            state == KIRA_SB_STATE_BACKGROUND ||
            state == KIRA_SB_STATE_SUSPENDED_FROZEN ||
            state == KIRA_SB_STATE_TERMINATED);
}

static kira_sb_err_t kira_sb_lookup_slot(kira_springboard_t *sb,
                                         uint16_t slot_idx,
                                         uint32_t generation,
                                         kira_sb_app_slot_t **out_slot) {
    if (!kira_sb_is_init(sb)) {
        return KIRA_SB_ERR_NOT_INIT;
    }
    if (slot_idx >= KIRA_SB_MAX_APPS) {
        return KIRA_SB_ERR_NOT_FOUND;
    }
    kira_sb_app_slot_t *slot = &sb->apps[slot_idx];
    if (slot->active == 0U) {
        return KIRA_SB_ERR_NOT_FOUND;
    }
    if (slot->generation != generation) {
        return KIRA_SB_ERR_STALE_GEN;
    }
    *out_slot = slot;
    return KIRA_SB_OK;
}

static kira_sb_err_t kira_sb_lookup_slot_const(const kira_springboard_t *sb,
                                               uint16_t slot_idx,
                                               uint32_t generation,
                                               const kira_sb_app_slot_t **out_slot) {
    if (!kira_sb_is_init(sb)) {
        return KIRA_SB_ERR_NOT_INIT;
    }
    if (slot_idx >= KIRA_SB_MAX_APPS) {
        return KIRA_SB_ERR_NOT_FOUND;
    }
    const kira_sb_app_slot_t *slot = &sb->apps[slot_idx];
    if (slot->active == 0U) {
        return KIRA_SB_ERR_NOT_FOUND;
    }
    if (slot->generation != generation) {
        return KIRA_SB_ERR_STALE_GEN;
    }
    *out_slot = slot;
    return KIRA_SB_OK;
}

/* --------------------------------------------------------------------------
 * Strict NUL-Terminated UTF-8 Validator (Rejects Control / Surrogates / Overlong)
 * -------------------------------------------------------------------------- */

bool kira_sb_is_valid_utf8_string(const char *buf,
                                  size_t buf_size,
                                  bool allow_empty) {
    if (buf == NULL || buf_size == 0U) {
        return false;
    }

    size_t len = kira_sb_strnlen(buf, buf_size);
    if (len == buf_size) {
        /* Missing NUL terminator within bounded buffer */
        return false;
    }
    if (len == 0U) {
        return allow_empty;
    }

    size_t i = 0U;
    while (i < len) {
        uint8_t b0 = (uint8_t)buf[i];
        if (b0 < 0x80u) {
            /* Reject C0 control characters and DEL in UI/IPC strings */
            if (b0 < 0x20u || b0 == 0x7Fu) {
                return false;
            }
            i += 1U;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1U >= len) {
                return false;
            }
            uint8_t b1 = (uint8_t)buf[i + 1U];
            if ((b1 & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2U;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2U >= len) {
                return false;
            }
            uint8_t b1 = (uint8_t)buf[i + 1U];
            uint8_t b2 = (uint8_t)buf[i + 2U];
            if ((b2 & 0xC0u) != 0x80u) {
                return false;
            }
            if (b0 == 0xE0u) {
                if (b1 < 0xA0u || b1 > 0xBFu) {
                    return false;
                }
            } else if (b0 == 0xEDu) {
                /* Reject UTF-16 surrogates U+D800..U+DFFF */
                if (b1 < 0x80u || b1 > 0x9Fu) {
                    return false;
                }
            } else {
                if ((b1 & 0xC0u) != 0x80u) {
                    return false;
                }
            }
            i += 3U;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3U >= len) {
                return false;
            }
            uint8_t b1 = (uint8_t)buf[i + 1U];
            uint8_t b2 = (uint8_t)buf[i + 2U];
            uint8_t b3 = (uint8_t)buf[i + 3U];
            if ((b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                return false;
            }
            if (b0 == 0xF0u) {
                if (b1 < 0x90u || b1 > 0xBFu) {
                    return false;
                }
            } else if (b0 == 0xF4u) {
                /* Reject code points above U+10FFFF */
                if (b1 < 0x80u || b1 > 0x8Fu) {
                    return false;
                }
            } else {
                if ((b1 & 0xC0u) != 0x80u) {
                    return false;
                }
            }
            i += 4U;
        } else {
            return false;
        }
    }

    return true;
}

/* --------------------------------------------------------------------------
 * Broker Initialization & Configuration
 * -------------------------------------------------------------------------- */

kira_sb_err_t kira_springboard_init(kira_springboard_t *sb,
                                    bool tpm2_available,
                                    bool keyring_available,
                                    const uint8_t tpm2_key[KIRA_SB_KEY_LEN],
                                    const uint8_t keyring_key[KIRA_SB_KEY_LEN],
                                    const uint8_t expected_pcr[KIRA_SB_DIGEST_LEN]) {
    if (sb == NULL) {
        return KIRA_SB_ERR_INVALID_ARG;
    }
    if (tpm2_available && (tpm2_key == NULL || expected_pcr == NULL)) {
        return KIRA_SB_ERR_INVALID_ARG;
    }
    if (keyring_available && keyring_key == NULL) {
        return KIRA_SB_ERR_INVALID_ARG;
    }

    memset(sb, 0, sizeof(*sb));
    sb->magic = KIRA_SB_MAGIC;
    sb->next_generation = 1U;
    sb->tpm2_available = tpm2_available ? 1U : 0U;
    sb->keyring_available = keyring_available ? 1U : 0U;
    sb->required_pcr_mask = KIRA_SB_DEFAULT_PCR_MASK;
    sb->rate_max_updates = KIRA_SB_DEFAULT_RATE_MAX_UPDATES;
    sb->rate_window_ms = KIRA_SB_DEFAULT_RATE_WINDOW_MS;
    sb->freeze_grace_ms = KIRA_SB_DEFAULT_FREEZE_GRACE_MS;

    if (tpm2_key != NULL) {
        memcpy(sb->tpm2_attest_key, tpm2_key, KIRA_SB_KEY_LEN);
    }
    if (keyring_key != NULL) {
        memcpy(sb->keyring_attest_key, keyring_key, KIRA_SB_KEY_LEN);
    }
    if (expected_pcr != NULL) {
        memcpy(sb->expected_pcr_digest, expected_pcr, KIRA_SB_DIGEST_LEN);
    }

    return KIRA_SB_OK;
}

kira_sb_err_t kira_springboard_configure_limits(kira_springboard_t *sb,
                                                uint32_t rate_max_updates,
                                                uint64_t rate_window_ms,
                                                uint64_t freeze_grace_ms,
                                                uint32_t required_pcr_mask) {
    if (!kira_sb_is_init(sb)) {
        return KIRA_SB_ERR_NOT_INIT;
    }
    if (rate_max_updates == 0U || rate_max_updates > 1000U ||
        rate_window_ms == 0ULL || required_pcr_mask == 0U) {
        return KIRA_SB_ERR_INVALID_ARG;
    }

    sb->rate_max_updates = rate_max_updates;
    sb->rate_window_ms = rate_window_ms;
    sb->freeze_grace_ms = freeze_grace_ms;
    sb->required_pcr_mask = required_pcr_mask;
    return KIRA_SB_OK;
}

/* --------------------------------------------------------------------------
 * FrontBoardServices-Style App Lifecycle Broker
 * -------------------------------------------------------------------------- */

kira_sb_err_t kira_sb_register_app(kira_springboard_t *sb,
                                   const char *bundle_id,
                                   kira_sb_app_class_t app_class,
                                   uint32_t pid,
                                   uint32_t uid,
                                   uint32_t cgroup_id,
                                   uint64_t now_ms,
                                   kira_sb_app_handle_t *out_handle) {
    if (!kira_sb_is_init(sb)) {
        return KIRA_SB_ERR_NOT_INIT;
    }
    if (bundle_id == NULL || out_handle == NULL || pid == 0U ||
        !kira_sb_class_valid(app_class)) {
        return KIRA_SB_ERR_INVALID_ARG;
    }
    if (!kira_sb_is_valid_utf8_string(bundle_id, KIRA_SB_LA_BUNDLE_MAX, false)) {
        return KIRA_SB_ERR_BAD_UTF8;
    }

    size_t bundle_len = kira_sb_strnlen(bundle_id, KIRA_SB_LA_BUNDLE_MAX);
    uint16_t free_idx = (uint16_t)KIRA_SB_MAX_APPS;

    for (uint16_t i = 0U; i < (uint16_t)KIRA_SB_MAX_APPS; ++i) {
        if (sb->apps[i].active != 0U) {
            if (strcmp(sb->apps[i].bundle_id, bundle_id) == 0) {
                return KIRA_SB_ERR_DUPLICATE;
            }
        } else if (free_idx == (uint16_t)KIRA_SB_MAX_APPS) {
            free_idx = i;
        }
    }

    if (free_idx >= (uint16_t)KIRA_SB_MAX_APPS) {
        return KIRA_SB_ERR_TABLE_FULL;
    }

    kira_sb_app_slot_t *slot = &sb->apps[free_idx];
    memset(slot, 0, sizeof(*slot));

    uint32_t gen = sb->next_generation++;
    if (sb->next_generation == 0U) {
        sb->next_generation = 1U;
    }

    slot->generation = gen;
    slot->pid = pid;
    slot->uid = uid;
    slot->cgroup_id = cgroup_id;
    slot->active = 1U;
    slot->app_class = (uint8_t)app_class;
    slot->state = (uint8_t)KIRA_SB_STATE_FOREGROUND;
    slot->cgroup_frozen = 0U;
    slot->attest_status = (uint8_t)KIRA_SB_ATTEST_UNVERIFIED;
    slot->attest_backend = (uint8_t)KIRA_SB_ATTEST_BACKEND_NONE;
    slot->rate_window_start_ms = now_ms;
    memcpy(slot->bundle_id, bundle_id, bundle_len);
    slot->bundle_id[bundle_len] = '\0';

    sb->active_app_count++;

    out_handle->slot = free_idx;
    out_handle->reserved = 0U;
    out_handle->generation = gen;
    return KIRA_SB_OK;
}

kira_sb_err_t kira_sb_unregister_app(kira_springboard_t *sb,
                                     kira_sb_app_handle_t handle) {
    kira_sb_app_slot_t *slot = NULL;
    kira_sb_err_t err = kira_sb_lookup_slot(sb, handle.slot, handle.generation, &slot);
    if (err != KIRA_SB_OK) {
        return err;
    }

    if (slot->cgroup_frozen != 0U && sb->frozen_app_count > 0U) {
        sb->frozen_app_count--;
    }
    if (sb->active_app_count > 0U) {
        sb->active_app_count--;
    }

    memset(slot, 0, sizeof(*slot));
    return KIRA_SB_OK;
}

kira_sb_err_t kira_sb_set_app_state(kira_springboard_t *sb,
                                    kira_sb_app_handle_t handle,
                                    kira_sb_app_state_t new_state,
                                    uint64_t now_ms) {
    if (!kira_sb_state_valid(new_state)) {
        return KIRA_SB_ERR_INVALID_ARG;
    }

    kira_sb_app_slot_t *slot = NULL;
    kira_sb_err_t err = kira_sb_lookup_slot(sb, handle.slot, handle.generation, &slot);
    if (err != KIRA_SB_OK) {
        return err;
    }

    /* Desktop/POSIX and System daemons can NEVER enter SUSPENDED_FROZEN */
    if (new_state == KIRA_SB_STATE_SUSPENDED_FROZEN &&
        (slot->app_class == (uint8_t)KIRA_SB_CLASS_DESKTOP_POSIX ||
         slot->app_class == (uint8_t)KIRA_SB_CLASS_SYSTEM_DAEMON)) {
        return KIRA_SB_ERR_FREEZE_FORBIDDEN;
    }

    if (slot->state == (uint8_t)KIRA_SB_STATE_TERMINATED &&
        new_state != KIRA_SB_STATE_TERMINATED) {
        return KIRA_SB_ERR_BAD_STATE;
    }

    if (new_state == KIRA_SB_STATE_BACKGROUND) {
        if (slot->cgroup_frozen != 0U) {
            slot->cgroup_frozen = 0U;
            slot->thaw_count++;
            if (sb->frozen_app_count > 0U) {
                sb->frozen_app_count--;
            }
        }
        if (slot->state != (uint8_t)KIRA_SB_STATE_BACKGROUND) {
            slot->backgrounded_at_ms = now_ms;
        }
        slot->state = (uint8_t)KIRA_SB_STATE_BACKGROUND;
    } else if (new_state == KIRA_SB_STATE_FOREGROUND) {
        if (slot->cgroup_frozen != 0U) {
            slot->cgroup_frozen = 0U;
            slot->thaw_count++;
            if (sb->frozen_app_count > 0U) {
                sb->frozen_app_count--;
            }
        }
        slot->backgrounded_at_ms = 0ULL;
        slot->state = (uint8_t)KIRA_SB_STATE_FOREGROUND;
    } else if (new_state == KIRA_SB_STATE_SUSPENDED_FROZEN) {
        if (slot->cgroup_frozen == 0U) {
            slot->cgroup_frozen = 1U;
            slot->freeze_count++;
            sb->frozen_app_count++;
        }
        slot->state = (uint8_t)KIRA_SB_STATE_SUSPENDED_FROZEN;
    } else {
        if (slot->cgroup_frozen != 0U) {
            slot->cgroup_frozen = 0U;
            if (sb->frozen_app_count > 0U) {
                sb->frozen_app_count--;
            }
        }
        slot->state = (uint8_t)KIRA_SB_STATE_TERMINATED;
    }

    return KIRA_SB_OK;
}

kira_sb_err_t kira_sb_get_app_slot(const kira_springboard_t *sb,
                                   kira_sb_app_handle_t handle,
                                   kira_sb_app_slot_t *out_slot) {
    if (out_slot == NULL) {
        return KIRA_SB_ERR_INVALID_ARG;
    }
    const kira_sb_app_slot_t *slot = NULL;
    kira_sb_err_t err = kira_sb_lookup_slot_const(sb, handle.slot, handle.generation, &slot);
    if (err != KIRA_SB_OK) {
        return err;
    }
    *out_slot = *slot;
    return KIRA_SB_OK;
}

/* --------------------------------------------------------------------------
 * ActivityKit Live Activity / Dynamic Island Bounded 376 B IPC Validator
 * -------------------------------------------------------------------------- */

kira_sb_err_t kira_sb_validate_live_activity(kira_springboard_t *sb,
                                             const kira_live_activity_msg_t *msg,
                                             uint64_t now_ms) {
    if (!kira_sb_is_init(sb)) {
        return KIRA_SB_ERR_NOT_INIT;
    }
    if (msg == NULL) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_INVALID_ARG;
    }
    if (msg->magic != KIRA_SB_LA_MAGIC) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_BAD_MAGIC;
    }
    if (msg->reserved0 != 0U || msg->reserved1 != 0U) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_INVALID_ARG;
    }
    if (msg->activity_id == 0ULL ||
        msg->relevance_score > KIRA_SB_MAX_RELEVANCE ||
        msg->progress_permille > KIRA_SB_MAX_PROGRESS ||
        msg->presentation_mode > (uint8_t)KIRA_SB_LA_MODE_LOCK_SCREEN ||
        msg->action > (uint8_t)KIRA_SB_LA_ACTION_END ||
        msg->priority > KIRA_SB_MAX_PRIORITY) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_BOUNDS;
    }
    if (msg->stale_after_ms != 0ULL && msg->stale_after_ms < msg->timestamp_ms) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_BOUNDS;
    }

    if (!kira_sb_is_valid_utf8_string(msg->bundle_id, sizeof(msg->bundle_id), false) ||
        !kira_sb_is_valid_utf8_string(msg->title, sizeof(msg->title), false) ||
        !kira_sb_is_valid_utf8_string(msg->subtitle, sizeof(msg->subtitle), true) ||
        !kira_sb_is_valid_utf8_string(msg->compact_leading, sizeof(msg->compact_leading), true) ||
        !kira_sb_is_valid_utf8_string(msg->compact_trailing, sizeof(msg->compact_trailing), true) ||
        !kira_sb_is_valid_utf8_string(msg->icon_name, sizeof(msg->icon_name), true)) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_BAD_UTF8;
    }

    kira_sb_app_slot_t *slot = NULL;
    kira_sb_err_t err = kira_sb_lookup_slot(sb, msg->app_slot, msg->generation, &slot);
    if (err != KIRA_SB_OK) {
        sb->total_la_rejected++;
        return err;
    }
    if (slot->state == (uint8_t)KIRA_SB_STATE_TERMINATED) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_BAD_STATE;
    }
    if (strcmp(slot->bundle_id, msg->bundle_id) != 0) {
        sb->total_la_rejected++;
        return KIRA_SB_ERR_BUNDLE_MISMATCH;
    }

    /* Per-app-slot fixed-window rate limiter */
    if (slot->rate_window_start_ms == 0ULL ||
        now_ms < slot->rate_window_start_ms ||
        (now_ms - slot->rate_window_start_ms) >= sb->rate_window_ms) {
        slot->rate_window_start_ms = now_ms;
        slot->rate_window_count = 0U;
    }
    if ((uint32_t)slot->rate_window_count >= sb->rate_max_updates) {
        slot->rate_limited_drops++;
        sb->total_rate_limited++;
        sb->total_la_rejected++;
        return KIRA_SB_ERR_RATE_LIMITED;
    }

    slot->rate_window_count++;
    slot->la_accepted_count++;
    slot->last_activity_id = msg->activity_id;
    slot->last_relevance_score = msg->relevance_score;
    slot->last_progress_permille = msg->progress_permille;
    slot->last_activity_ms = now_ms;
    if (msg->action == (uint8_t)KIRA_SB_LA_ACTION_END) {
        slot->last_activity_stale_ms = 0ULL;
    } else {
        slot->last_activity_stale_ms = msg->stale_after_ms;
    }
    sb->total_la_accepted++;
    return KIRA_SB_OK;
}

/* --------------------------------------------------------------------------
 * cgroup v2 Freeze Policy (NEVER Auto-Freezes Desktop/POSIX or System Apps)
 * -------------------------------------------------------------------------- */

kira_sb_err_t kira_sb_evaluate_freeze_policy(const kira_springboard_t *sb,
                                             kira_sb_app_handle_t handle,
                                             uint64_t now_ms,
                                             kira_sb_freeze_decision_t *out_decision) {
    if (out_decision == NULL) {
        return KIRA_SB_ERR_INVALID_ARG;
    }

    const kira_sb_app_slot_t *slot = NULL;
    kira_sb_err_t err = kira_sb_lookup_slot_const(sb, handle.slot, handle.generation, &slot);
    if (err != KIRA_SB_OK) {
        return err;
    }

    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->slot = handle.slot;

    if (slot->app_class == (uint8_t)KIRA_SB_CLASS_DESKTOP_POSIX) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 0U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_EXEMPT_DESKTOP;
        return KIRA_SB_OK;
    }
    if (slot->app_class == (uint8_t)KIRA_SB_CLASS_SYSTEM_DAEMON) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 0U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_EXEMPT_SYSTEM;
        return KIRA_SB_OK;
    }
    if (slot->state == (uint8_t)KIRA_SB_STATE_TERMINATED) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 0U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_SKIP_TERMINATED;
        return KIRA_SB_OK;
    }
    if (slot->state == (uint8_t)KIRA_SB_STATE_FOREGROUND) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 0U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_KEEP_FOREGROUND;
        return KIRA_SB_OK;
    }
    if (slot->state == (uint8_t)KIRA_SB_STATE_SUSPENDED_FROZEN) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 1U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_ALREADY_FROZEN;
        return KIRA_SB_OK;
    }

    /* Backgrounded mobile app: check grace window and active Live Activity */
    if (now_ms < slot->backgrounded_at_ms) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 0U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_GRACE_ACTIVE;
        out_decision->remaining_grace_ms = sb->freeze_grace_ms;
        return KIRA_SB_OK;
    }

    uint64_t elapsed = now_ms - slot->backgrounded_at_ms;
    if (elapsed < sb->freeze_grace_ms) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 0U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_GRACE_ACTIVE;
        out_decision->remaining_grace_ms = sb->freeze_grace_ms - elapsed;
        return KIRA_SB_OK;
    }

    if (slot->last_activity_stale_ms > now_ms) {
        out_decision->should_freeze = 0U;
        out_decision->cgroup_freeze_value = 0U;
        out_decision->reason = (uint32_t)KIRA_SB_FREEZE_GRACE_ACTIVE;
        out_decision->remaining_grace_ms = slot->last_activity_stale_ms - now_ms;
        return KIRA_SB_OK;
    }

    out_decision->should_freeze = 1U;
    out_decision->cgroup_freeze_value = 1U;
    out_decision->reason = (uint32_t)KIRA_SB_FREEZE_APPLY;
    out_decision->remaining_grace_ms = 0ULL;
    return KIRA_SB_OK;
}

kira_sb_err_t kira_sb_apply_freeze(kira_springboard_t *sb,
                                   kira_sb_app_handle_t handle,
                                   uint64_t now_ms,
                                   kira_sb_freeze_decision_t *out_decision) {
    kira_sb_freeze_decision_t decision;
    kira_sb_err_t err = kira_sb_evaluate_freeze_policy(sb, handle, now_ms, &decision);
    if (err != KIRA_SB_OK) {
        return err;
    }

    if (out_decision != NULL) {
        *out_decision = decision;
    }

    if (decision.reason == (uint32_t)KIRA_SB_FREEZE_EXEMPT_DESKTOP ||
        decision.reason == (uint32_t)KIRA_SB_FREEZE_EXEMPT_SYSTEM) {
        return KIRA_SB_ERR_FREEZE_FORBIDDEN;
    }

    if (decision.should_freeze != 0U) {
        kira_sb_app_slot_t *slot = &sb->apps[handle.slot];
        slot->state = (uint8_t)KIRA_SB_STATE_SUSPENDED_FROZEN;
        slot->cgroup_frozen = 1U;
        slot->freeze_count++;
        sb->frozen_app_count++;
    }

    return KIRA_SB_OK;
}

kira_sb_err_t kira_sb_sweep_auto_freeze(kira_springboard_t *sb,
                                        uint64_t now_ms,
                                        uint32_t *out_newly_frozen) {
    if (!kira_sb_is_init(sb)) {
        return KIRA_SB_ERR_NOT_INIT;
    }

    uint32_t frozen_now = 0U;
    for (uint16_t i = 0U; i < (uint16_t)KIRA_SB_MAX_APPS; ++i) {
        if (sb->apps[i].active == 0U) {
            continue;
        }
        kira_sb_app_handle_t h;
        h.slot = i;
        h.reserved = 0U;
        h.generation = sb->apps[i].generation;

        kira_sb_freeze_decision_t dec;
        if (kira_sb_evaluate_freeze_policy(sb, h, now_ms, &dec) == KIRA_SB_OK &&
            dec.should_freeze != 0U) {
            sb->apps[i].state = (uint8_t)KIRA_SB_STATE_SUSPENDED_FROZEN;
            sb->apps[i].cgroup_frozen = 1U;
            sb->apps[i].freeze_count++;
            sb->frozen_app_count++;
            frozen_now++;
        }
    }

    if (out_newly_frozen != NULL) {
        *out_newly_frozen = frozen_now;
    }
    return KIRA_SB_OK;
}

/* --------------------------------------------------------------------------
 * Secure Enclave -> TPM2 / Linux Kernel Keyring Attestation Verifier
 * -------------------------------------------------------------------------- */

static void kira_sb_compute_attest_mac(const uint8_t key[KIRA_SB_KEY_LEN],
                                       const kira_sb_attest_claim_t *claim,
                                       uint8_t out_mac[KIRA_SB_DIGEST_LEN]) {
    /* Canonical big-endian serialization: 16 + 4 + 4 + 2 + 1 + 4 + 8 + 8 + 16 + 32 + 64 = 159 B */
    uint8_t buf[159];
    size_t off = 0U;

    memcpy(buf + off, k_attest_domain, sizeof(k_attest_domain));
    off += sizeof(k_attest_domain);
    kira_sb_put_be32(buf + off, claim->magic);
    off += 4U;
    kira_sb_put_be32(buf + off, claim->generation);
    off += 4U;
    buf[off++] = (uint8_t)((claim->app_slot >> 8) & 0xFFu);
    buf[off++] = (uint8_t)(claim->app_slot & 0xFFu);
    buf[off++] = claim->backend;
    kira_sb_put_be32(buf + off, claim->pcr_mask);
    off += 4U;
    kira_sb_put_be64(buf + off, claim->issued_at_ms);
    off += 8U;
    kira_sb_put_be64(buf + off, claim->expires_at_ms);
    off += 8U;
    memcpy(buf + off, claim->nonce, KIRA_SB_NONCE_LEN);
    off += KIRA_SB_NONCE_LEN;
    memcpy(buf + off, claim->pcr_digest, KIRA_SB_DIGEST_LEN);
    off += KIRA_SB_DIGEST_LEN;
    memcpy(buf + off, claim->bundle_id, KIRA_SB_LA_BUNDLE_MAX);
    off += KIRA_SB_LA_BUNDLE_MAX;

    kira_sb_hmac_sha256(key, buf, off, out_mac);
}

kira_sb_err_t kira_sb_sign_attestation(const kira_springboard_t *sb,
                                       kira_sb_app_handle_t handle,
                                       kira_sb_attest_backend_t backend,
                                       uint32_t pcr_mask,
                                       const uint8_t pcr_digest[KIRA_SB_DIGEST_LEN],
                                       const uint8_t nonce[KIRA_SB_NONCE_LEN],
                                       uint64_t issued_at_ms,
                                       uint64_t expires_at_ms,
                                       kira_sb_attest_claim_t *out_claim) {
    if (nonce == NULL || out_claim == NULL || expires_at_ms <= issued_at_ms) {
        return KIRA_SB_ERR_INVALID_ARG;
    }

    const kira_sb_app_slot_t *slot = NULL;
    kira_sb_err_t err = kira_sb_lookup_slot_const(sb, handle.slot, handle.generation, &slot);
    if (err != KIRA_SB_OK) {
        return err;
    }

    const uint8_t *key = NULL;
    if (backend == KIRA_SB_ATTEST_BACKEND_TPM2) {
        if (sb->tpm2_available == 0U) {
            return KIRA_SB_ERR_ATTEST_NO_BACKEND;
        }
        if (pcr_digest == NULL || pcr_mask == 0U) {
            return KIRA_SB_ERR_INVALID_ARG;
        }
        key = sb->tpm2_attest_key;
    } else if (backend == KIRA_SB_ATTEST_BACKEND_KERNEL_KEYRING) {
        if (sb->keyring_available == 0U) {
            return KIRA_SB_ERR_ATTEST_NO_BACKEND;
        }
        key = sb->keyring_attest_key;
    } else {
        return KIRA_SB_ERR_INVALID_ARG;
    }

    memset(out_claim, 0, sizeof(*out_claim));
    out_claim->magic = KIRA_SB_ATTEST_MAGIC;
    out_claim->generation = slot->generation;
    out_claim->app_slot = handle.slot;
    out_claim->backend = (uint8_t)backend;
    out_claim->reserved0 = 0U;
    out_claim->pcr_mask = (backend == KIRA_SB_ATTEST_BACKEND_TPM2) ? pcr_mask : 0U;
    out_claim->issued_at_ms = issued_at_ms;
    out_claim->expires_at_ms = expires_at_ms;
    memcpy(out_claim->nonce, nonce, KIRA_SB_NONCE_LEN);
    if (backend == KIRA_SB_ATTEST_BACKEND_TPM2 && pcr_digest != NULL) {
        memcpy(out_claim->pcr_digest, pcr_digest, KIRA_SB_DIGEST_LEN);
    }
    memcpy(out_claim->bundle_id, slot->bundle_id, KIRA_SB_LA_BUNDLE_MAX);

    kira_sb_compute_attest_mac(key, out_claim, out_claim->signature);
    return KIRA_SB_OK;
}

kira_sb_err_t kira_sb_verify_attestation(kira_springboard_t *sb,
                                         const kira_sb_attest_claim_t *claim,
                                         const uint8_t expected_nonce[KIRA_SB_NONCE_LEN],
                                         uint64_t now_ms,
                                         bool require_hardware_tpm2,
                                         kira_sb_attest_result_t *out_result) {
    if (!kira_sb_is_init(sb)) {
        return KIRA_SB_ERR_NOT_INIT;
    }
    if (claim == NULL || expected_nonce == NULL || out_result == NULL) {
        sb->total_attest_rejected++;
        return KIRA_SB_ERR_INVALID_ARG;
    }

    memset(out_result, 0, sizeof(*out_result));
    out_result->backend = claim->backend;
    out_result->status = (uint8_t)KIRA_SB_ATTEST_UNVERIFIED;

    if (claim->magic != KIRA_SB_ATTEST_MAGIC) {
        sb->total_attest_rejected++;
        return KIRA_SB_ERR_BAD_MAGIC;
    }
    if (claim->reserved0 != 0U) {
        sb->total_attest_rejected++;
        return KIRA_SB_ERR_INVALID_ARG;
    }
    if (!kira_sb_is_valid_utf8_string(claim->bundle_id, sizeof(claim->bundle_id), false)) {
        sb->total_attest_rejected++;
        return KIRA_SB_ERR_BAD_UTF8;
    }

    kira_sb_app_slot_t *slot = NULL;
    kira_sb_err_t err = kira_sb_lookup_slot(sb, claim->app_slot, claim->generation, &slot);
    if (err != KIRA_SB_OK) {
        sb->total_attest_rejected++;
        return err;
    }
    if (strcmp(slot->bundle_id, claim->bundle_id) != 0) {
        sb->total_attest_rejected++;
        return KIRA_SB_ERR_BUNDLE_MISMATCH;
    }

    /* 1. Challenge nonce freshness check */
    if (!kira_sb_ct_equal(claim->nonce, expected_nonce, KIRA_SB_NONCE_LEN)) {
        out_result->status = (uint8_t)KIRA_SB_ATTEST_REJECTED_CHALLENGE;
        slot->attest_status = out_result->status;
        sb->total_attest_rejected++;
        return KIRA_SB_ERR_ATTEST_CHALLENGE;
    }

    /* 2. Time validity window check */
    if (claim->expires_at_ms <= claim->issued_at_ms ||
        now_ms < claim->issued_at_ms ||
        now_ms > claim->expires_at_ms) {
        out_result->status = (uint8_t)KIRA_SB_ATTEST_REJECTED_EXPIRED;
        slot->attest_status = out_result->status;
        sb->total_attest_rejected++;
        return KIRA_SB_ERR_ATTEST_EXPIRED;
    }

    /* 3. Backend verification: TPM2 primary, Linux kernel keyring fallback */
    uint8_t expected_mac[KIRA_SB_DIGEST_LEN];
    if (claim->backend == (uint8_t)KIRA_SB_ATTEST_BACKEND_TPM2) {
        if (sb->tpm2_available == 0U) {
            sb->total_attest_rejected++;
            return KIRA_SB_ERR_ATTEST_NO_BACKEND;
        }
        if ((claim->pcr_mask & sb->required_pcr_mask) != sb->required_pcr_mask ||
            !kira_sb_ct_equal(claim->pcr_digest, sb->expected_pcr_digest, KIRA_SB_DIGEST_LEN)) {
            out_result->status = (uint8_t)KIRA_SB_ATTEST_REJECTED_PCR;
            slot->attest_status = out_result->status;
            sb->total_attest_rejected++;
            return KIRA_SB_ERR_ATTEST_PCR;
        }
        kira_sb_compute_attest_mac(sb->tpm2_attest_key, claim, expected_mac);
        if (!kira_sb_ct_equal(claim->signature, expected_mac, KIRA_SB_DIGEST_LEN)) {
            out_result->status = (uint8_t)KIRA_SB_ATTEST_REJECTED_SIGNATURE;
            slot->attest_status = out_result->status;
            sb->total_attest_rejected++;
            return KIRA_SB_ERR_ATTEST_SIGNATURE;
        }

        out_result->verified = 1U;
        out_result->used_fallback = 0U;
        out_result->backend = (uint8_t)KIRA_SB_ATTEST_BACKEND_TPM2;
        out_result->status = (uint8_t)KIRA_SB_ATTEST_VERIFIED_TPM2;
        slot->attest_status = out_result->status;
        slot->attest_backend = out_result->backend;
        slot->attest_verified_until_ms = claim->expires_at_ms;
        sb->total_attest_tpm2++;
        return KIRA_SB_OK;
    }

    if (claim->backend == (uint8_t)KIRA_SB_ATTEST_BACKEND_KERNEL_KEYRING) {
        if (require_hardware_tpm2) {
            out_result->status = (uint8_t)KIRA_SB_ATTEST_REJECTED_DOWNGRADE;
            slot->attest_status = out_result->status;
            sb->total_attest_rejected++;
            return KIRA_SB_ERR_ATTEST_DOWNGRADE;
        }
        if (sb->keyring_available == 0U) {
            sb->total_attest_rejected++;
            return KIRA_SB_ERR_ATTEST_NO_BACKEND;
        }
        kira_sb_compute_attest_mac(sb->keyring_attest_key, claim, expected_mac);
        if (!kira_sb_ct_equal(claim->signature, expected_mac, KIRA_SB_DIGEST_LEN)) {
            out_result->status = (uint8_t)KIRA_SB_ATTEST_REJECTED_SIGNATURE;
            slot->attest_status = out_result->status;
            sb->total_attest_rejected++;
            return KIRA_SB_ERR_ATTEST_SIGNATURE;
        }

        out_result->verified = 1U;
        out_result->used_fallback = 1U;
        out_result->backend = (uint8_t)KIRA_SB_ATTEST_BACKEND_KERNEL_KEYRING;
        out_result->status = (uint8_t)KIRA_SB_ATTEST_VERIFIED_KEYRING_FALLBACK;
        slot->attest_status = out_result->status;
        slot->attest_backend = out_result->backend;
        slot->attest_verified_until_ms = claim->expires_at_ms;
        sb->total_attest_keyring++;
        return KIRA_SB_OK;
    }

    sb->total_attest_rejected++;
    return KIRA_SB_ERR_INVALID_ARG;
}

/* --------------------------------------------------------------------------
 * Built-in Selftest (0 B static .bss, exported for kira-init wiring)
 * -------------------------------------------------------------------------- */

int kira_springboard_selftest(void) {
    kira_springboard_t sb;
    uint8_t tpm_key[KIRA_SB_KEY_LEN];
    uint8_t kr_key[KIRA_SB_KEY_LEN];
    uint8_t pcr_ref[KIRA_SB_DIGEST_LEN];
    uint8_t nonce[KIRA_SB_NONCE_LEN];

    for (size_t i = 0U; i < KIRA_SB_KEY_LEN; ++i) {
        tpm_key[i] = (uint8_t)(0xA5u ^ (uint8_t)i);
        kr_key[i] = (uint8_t)(0x5Au ^ (uint8_t)(i * 3U));
        pcr_ref[i] = (uint8_t)(0x3Cu + (uint8_t)i);
    }
    for (size_t i = 0U; i < KIRA_SB_NONCE_LEN; ++i) {
        nonce[i] = (uint8_t)(0x11u + (uint8_t)i);
    }

    if (kira_springboard_init(&sb, true, true, tpm_key, kr_key, pcr_ref) != KIRA_SB_OK) {
        return -1;
    }
    if (kira_springboard_configure_limits(&sb, 3U, 5000ULL, 10000ULL,
                                          KIRA_SB_DEFAULT_PCR_MASK) != KIRA_SB_OK) {
        return -2;
    }

    kira_sb_app_handle_t ios_app;
    kira_sb_app_handle_t posix_app;
    if (kira_sb_register_app(&sb, "com.kira.music", KIRA_SB_CLASS_MOBILE_IOS,
                             1001U, 1000U, 10U, 1000ULL, &ios_app) != KIRA_SB_OK) {
        return -3;
    }
    if (kira_sb_register_app(&sb, "org.kira.terminal", KIRA_SB_CLASS_DESKTOP_POSIX,
                             1002U, 1000U, 11U, 1000ULL, &posix_app) != KIRA_SB_OK) {
        return -4;
    }

    /* Validate 376 B Live Activity IPC + bounds + UTF-8 + rate limiting */
    kira_live_activity_msg_t la;
    memset(&la, 0, sizeof(la));
    la.activity_id = 42ULL;
    la.timestamp_ms = 1000ULL;
    la.stale_after_ms = 5000ULL;
    la.magic = KIRA_SB_LA_MAGIC;
    la.generation = ios_app.generation;
    la.app_slot = ios_app.slot;
    la.relevance_score = 850U;
    la.progress_permille = 500U;
    la.presentation_mode = (uint8_t)KIRA_SB_LA_MODE_COMPACT;
    la.action = (uint8_t)KIRA_SB_LA_ACTION_START;
    la.priority = 2U;
    memcpy(la.bundle_id, "com.kira.music", 15U);
    memcpy(la.title, "Now Playing", 12U);
    memcpy(la.subtitle, "KiraOS Ambient", 15U);
    memcpy(la.compact_leading, "Play", 5U);
    memcpy(la.compact_trailing, "02:15", 6U);
    memcpy(la.icon_name, "music.note", 11U);

    if (kira_sb_validate_live_activity(&sb, &la, 1100ULL) != KIRA_SB_OK) {
        return -5;
    }
    la.action = (uint8_t)KIRA_SB_LA_ACTION_UPDATE;
    la.progress_permille = 750U;
    if (kira_sb_validate_live_activity(&sb, &la, 1200ULL) != KIRA_SB_OK) {
        return -6;
    }
    la.progress_permille = 1000U;
    if (kira_sb_validate_live_activity(&sb, &la, 1300ULL) != KIRA_SB_OK) {
        return -7;
    }
    /* 4th update in 5s window must be rate-limited */
    if (kira_sb_validate_live_activity(&sb, &la, 1400ULL) != KIRA_SB_ERR_RATE_LIMITED) {
        return -8;
    }
    /* Out-of-bounds relevance_score (>1000) must fail */
    la.relevance_score = 1001U;
    if (kira_sb_validate_live_activity(&sb, &la, 7000ULL) != KIRA_SB_ERR_BOUNDS) {
        return -9;
    }

    /* cgroup v2 freeze policy: Desktop/POSIX NEVER freezes; iOS app freezes after grace */
    if (kira_sb_set_app_state(&sb, ios_app, KIRA_SB_STATE_BACKGROUND, 2000ULL) != KIRA_SB_OK ||
        kira_sb_set_app_state(&sb, posix_app, KIRA_SB_STATE_BACKGROUND, 2000ULL) != KIRA_SB_OK) {
        return -10;
    }
    kira_sb_freeze_decision_t dec;
    if (kira_sb_apply_freeze(&sb, posix_app, 50000ULL, &dec) != KIRA_SB_ERR_FREEZE_FORBIDDEN ||
        dec.should_freeze != 0U ||
        dec.reason != (uint32_t)KIRA_SB_FREEZE_EXEMPT_DESKTOP) {
        return -11;
    }
    uint32_t newly_frozen = 0U;
    if (kira_sb_sweep_auto_freeze(&sb, 50000ULL, &newly_frozen) != KIRA_SB_OK ||
        newly_frozen != 1U) {
        return -12;
    }

    /* Secure Enclave -> TPM2 primary + kernel keyring fallback attestation */
    kira_sb_attest_claim_t claim;
    kira_sb_attest_result_t res;
    if (kira_sb_sign_attestation(&sb, ios_app, KIRA_SB_ATTEST_BACKEND_TPM2,
                                 KIRA_SB_DEFAULT_PCR_MASK, pcr_ref, nonce,
                                 50000ULL, 90000ULL, &claim) != KIRA_SB_OK) {
        return -13;
    }
    if (kira_sb_verify_attestation(&sb, &claim, nonce, 60000ULL, true, &res) != KIRA_SB_OK ||
        res.verified != 1U || res.used_fallback != 0U ||
        res.status != (uint8_t)KIRA_SB_ATTEST_VERIFIED_TPM2) {
        return -14;
    }

    if (kira_sb_sign_attestation(&sb, posix_app, KIRA_SB_ATTEST_BACKEND_KERNEL_KEYRING,
                                 0U, NULL, nonce, 50000ULL, 90000ULL, &claim) != KIRA_SB_OK) {
        return -15;
    }
    if (kira_sb_verify_attestation(&sb, &claim, nonce, 60000ULL, true, &res) !=
            KIRA_SB_ERR_ATTEST_DOWNGRADE ||
        res.verified != 0U) {
        return -16;
    }
    if (kira_sb_verify_attestation(&sb, &claim, nonce, 60000ULL, false, &res) != KIRA_SB_OK ||
        res.verified != 1U || res.used_fallback != 1U ||
        res.status != (uint8_t)KIRA_SB_ATTEST_VERIFIED_KEYRING_FALLBACK) {
        return -17;
    }

    return 0;
}
