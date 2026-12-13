#include "kira_keyseal.h"

#include <string.h>

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static int ks_ct_memcmp(const void *a, const void *b, size_t len) {
    if (len == 0u) {
        return 0;
    }
    if (a == NULL || b == NULL) {
        return 1;
    }
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (int)diff;
}

static void sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; ++i) {
        w[i] = ((uint32_t)blk[i * 4u] << 24) | ((uint32_t)blk[i * 4u + 1u] << 16) |
               ((uint32_t)blk[i * 4u + 2u] << 8) | (uint32_t)blk[i * 4u + 3u];
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    kira_keyseal_memzero(w, sizeof(w));
}

static void ks_sha256(const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t blk[64];
    size_t off = 0u;
    while (len - off >= 64u) {
        sha256_transform(st, msg + off);
        off += 64u;
    }
    size_t rem = len - off;
    memset(blk, 0, sizeof(blk));
    if (rem > 0u) {
        memcpy(blk, msg + off, rem);
    }
    blk[rem] = 0x80u;
    if (rem >= 56u) {
        sha256_transform(st, blk);
        memset(blk, 0, sizeof(blk));
    }
    uint64_t bits = (uint64_t)len * 8u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        blk[63u - i] = (uint8_t)(bits >> (i * 8u));
    }
    sha256_transform(st, blk);
    for (uint32_t i = 0u; i < 8u; ++i) {
        out[i * 4u]      = (uint8_t)(st[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(st[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(st[i] >> 8);
        out[i * 4u + 3u] = (uint8_t)(st[i]);
    }
    kira_keyseal_memzero(st, sizeof(st));
    kira_keyseal_memzero(blk, sizeof(blk));
}

void kira_keyseal_memzero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : : "r"(ptr) : "memory");
#endif
}

uint32_t kira_keyseal_hash_app_id(const char *app_id) {
    if (app_id == NULL) {
        return 0u;
    }
    uint32_t h = 2166136261u;
    for (size_t i = 0u; app_id[i] != '\0'; ++i) {
        h ^= (uint8_t)app_id[i];
        h *= 16777619u;
    }
    return h;
}

static void derive_subkey(const uint8_t master[32],
                          uint32_t uid,
                          uint32_t app_hash,
                          const uint8_t salt[KIRA_KEYSEAL_SALT_LEN],
                          uint8_t domain,
                          uint8_t out[32]) {
    uint8_t buf[32 + 4 + 4 + KIRA_KEYSEAL_SALT_LEN + 1];
    memcpy(buf, master, 32u);
    buf[32] = (uint8_t)(uid >> 24); buf[33] = (uint8_t)(uid >> 16);
    buf[34] = (uint8_t)(uid >> 8);  buf[35] = (uint8_t)(uid);
    buf[36] = (uint8_t)(app_hash >> 24); buf[37] = (uint8_t)(app_hash >> 16);
    buf[38] = (uint8_t)(app_hash >> 8);  buf[39] = (uint8_t)(app_hash);
    memcpy(buf + 40, salt, KIRA_KEYSEAL_SALT_LEN);
    buf[56] = domain;
    ks_sha256(buf, sizeof(buf), out);
    kira_keyseal_memzero(buf, sizeof(buf));
}

static void compute_tag(const uint8_t mac_key[32],
                        const kira_keyseal_blob_t *blob,
                        uint8_t out_tag[32]) {
    uint8_t buf[32 + 16 + KIRA_KEYSEAL_SALT_LEN + KIRA_KEYSEAL_MAX_SECRET];
    size_t pos = 0u;
    size_t ct_len = blob->secret_len;
    if (ct_len > KIRA_KEYSEAL_MAX_SECRET) {
        ct_len = KIRA_KEYSEAL_MAX_SECRET;
    }
    memcpy(buf + pos, mac_key, 32u); pos += 32u;
    buf[pos++] = (uint8_t)(blob->magic >> 24);
    buf[pos++] = (uint8_t)(blob->magic >> 16);
    buf[pos++] = (uint8_t)(blob->magic >> 8);
    buf[pos++] = (uint8_t)(blob->magic);
    buf[pos++] = (uint8_t)(blob->uid >> 24);
    buf[pos++] = (uint8_t)(blob->uid >> 16);
    buf[pos++] = (uint8_t)(blob->uid >> 8);
    buf[pos++] = (uint8_t)(blob->uid);
    buf[pos++] = (uint8_t)(blob->app_hash >> 24);
    buf[pos++] = (uint8_t)(blob->app_hash >> 16);
    buf[pos++] = (uint8_t)(blob->app_hash >> 8);
    buf[pos++] = (uint8_t)(blob->app_hash);
    buf[pos++] = (uint8_t)(blob->secret_len >> 8);
    buf[pos++] = (uint8_t)(blob->secret_len);
    buf[pos++] = (uint8_t)(blob->flags >> 8);
    buf[pos++] = (uint8_t)(blob->flags);
    memcpy(buf + pos, blob->salt, KIRA_KEYSEAL_SALT_LEN); pos += KIRA_KEYSEAL_SALT_LEN;
    if (ct_len > 0u) {
        memcpy(buf + pos, blob->ciphertext, ct_len);
        pos += ct_len;
    }
    ks_sha256(buf, pos, out_tag);
    kira_keyseal_memzero(buf, sizeof(buf));
}

static void xor_keystream(const uint8_t enc_key[32],
                          const uint8_t *in,
                          uint8_t *out,
                          size_t len) {
    uint8_t ctr_in[33];
    uint8_t ks[32];
    memcpy(ctr_in, enc_key, 32u);
    size_t off = 0u;
    uint8_t blk_idx = 0u;
    while (off < len) {
        ctr_in[32] = blk_idx++;
        ks_sha256(ctr_in, sizeof(ctr_in), ks);
        size_t chunk = len - off;
        if (chunk > 32u) {
            chunk = 32u;
        }
        for (size_t i = 0u; i < chunk; ++i) {
            out[off + i] = in[off + i] ^ ks[i];
        }
        off += chunk;
    }
    kira_keyseal_memzero(ctr_in, sizeof(ctr_in));
    kira_keyseal_memzero(ks, sizeof(ks));
}

kira_keyseal_err_t kira_keyseal_seal(const uint8_t master_key[32],
                                     uint32_t uid,
                                     const char *app_id,
                                     const uint8_t salt[KIRA_KEYSEAL_SALT_LEN],
                                     const uint8_t *plaintext,
                                     size_t plaintext_len,
                                     kira_keyseal_blob_t *out_blob) {
    if (master_key == NULL || app_id == NULL || app_id[0] == '\0' ||
        salt == NULL || plaintext == NULL || out_blob == NULL ||
        plaintext_len == 0u || plaintext_len > KIRA_KEYSEAL_MAX_SECRET) {
        return KIRA_KEYSEAL_ERR_INVALID;
    }
    memset(out_blob, 0, sizeof(*out_blob));
    out_blob->magic = KIRA_KEYSEAL_MAGIC;
    out_blob->uid = uid;
    out_blob->app_hash = kira_keyseal_hash_app_id(app_id);
    out_blob->secret_len = (uint16_t)plaintext_len;
    memcpy(out_blob->salt, salt, KIRA_KEYSEAL_SALT_LEN);

    uint8_t enc_key[32];
    uint8_t mac_key[32];
    derive_subkey(master_key, uid, out_blob->app_hash, salt, 0x01u, enc_key);
    derive_subkey(master_key, uid, out_blob->app_hash, salt, 0x02u, mac_key);
    xor_keystream(enc_key, plaintext, out_blob->ciphertext, plaintext_len);
    compute_tag(mac_key, out_blob, out_blob->mac_tag);
    kira_keyseal_memzero(enc_key, sizeof(enc_key));
    kira_keyseal_memzero(mac_key, sizeof(mac_key));
    return KIRA_KEYSEAL_OK;
}

kira_keyseal_err_t kira_keyseal_unseal(const uint8_t master_key[32],
                                       uint32_t caller_uid,
                                       const char *caller_app_id,
                                       const kira_keyseal_blob_t *blob,
                                       uint8_t *out_plain,
                                       size_t out_cap,
                                       size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (master_key == NULL || caller_app_id == NULL || caller_app_id[0] == '\0' ||
        blob == NULL || out_plain == NULL || out_len == NULL) {
        return KIRA_KEYSEAL_ERR_INVALID;
    }
    if (blob->magic != KIRA_KEYSEAL_MAGIC ||
        blob->secret_len == 0u || blob->secret_len > KIRA_KEYSEAL_MAX_SECRET ||
        out_cap < blob->secret_len) {
        return KIRA_KEYSEAL_ERR_BAD_MAGIC;
    }
    uint32_t caller_hash = kira_keyseal_hash_app_id(caller_app_id);
    if (blob->uid != caller_uid || blob->app_hash != caller_hash) {
        return KIRA_KEYSEAL_ERR_SCOPE_DENY;
    }
    uint8_t enc_key[32];
    uint8_t mac_key[32];
    uint8_t expect_tag[32];
    derive_subkey(master_key, caller_uid, caller_hash, blob->salt, 0x01u, enc_key);
    derive_subkey(master_key, caller_uid, caller_hash, blob->salt, 0x02u, mac_key);
    compute_tag(mac_key, blob, expect_tag);
    int diff = ks_ct_memcmp(expect_tag, blob->mac_tag, KIRA_KEYSEAL_TAG_LEN);
    kira_keyseal_memzero(mac_key, sizeof(mac_key));
    kira_keyseal_memzero(expect_tag, sizeof(expect_tag));
    if (diff != 0) {
        kira_keyseal_memzero(enc_key, sizeof(enc_key));
        return KIRA_KEYSEAL_ERR_AUTH_FAIL;
    }
    xor_keystream(enc_key, blob->ciphertext, out_plain, blob->secret_len);
    kira_keyseal_memzero(enc_key, sizeof(enc_key));
    *out_len = blob->secret_len;
    return KIRA_KEYSEAL_OK;
}

int kira_keyseal_selftest(void) {
    uint8_t master[32];
    uint8_t salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t out[64];
    kira_keyseal_blob_t blob;
    size_t out_len = 0u;
    int rc = 0;

    memset(out, 0, sizeof(out));
    memset(&blob, 0, sizeof(blob));
    for (size_t i = 0u; i < 32u; ++i) { master[i] = (uint8_t)(0xA5u ^ i); }
    for (size_t i = 0u; i < KIRA_KEYSEAL_SALT_LEN; ++i) { salt[i] = (uint8_t)(0x3Cu + i); }
    const char *secret = "kira-enclave-token-v1";

    if (kira_keyseal_seal(master, 1000u, "org.kiraos.shell", salt,
                          (const uint8_t *)secret, strlen(secret), &blob) != KIRA_KEYSEAL_OK) {
        rc = -1;
        goto cleanup;
    }
    if (kira_keyseal_unseal(master, 1001u, "org.kiraos.shell", &blob, out, sizeof(out), &out_len) != KIRA_KEYSEAL_ERR_SCOPE_DENY) {
        rc = -2;
        goto cleanup;
    }
    if (kira_keyseal_unseal(master, 1000u, "org.evil.app", &blob, out, sizeof(out), &out_len) != KIRA_KEYSEAL_ERR_SCOPE_DENY) {
        rc = -3;
        goto cleanup;
    }
    if (kira_keyseal_unseal(master, 1000u, "org.kiraos.shell", &blob, out, sizeof(out), &out_len) != KIRA_KEYSEAL_OK ||
        out_len != strlen(secret) || ks_ct_memcmp(out, secret, out_len) != 0) {
        rc = -4;
        goto cleanup;
    }
    blob.ciphertext[0] ^= 0x01u;
    if (kira_keyseal_unseal(master, 1000u, "org.kiraos.shell", &blob, out, sizeof(out), &out_len) != KIRA_KEYSEAL_ERR_AUTH_FAIL) {
        rc = -5;
        goto cleanup;
    }

cleanup:
    kira_keyseal_memzero(master, sizeof(master));
    kira_keyseal_memzero(salt, sizeof(salt));
    kira_keyseal_memzero(out, sizeof(out));
    kira_keyseal_memzero(&blob, sizeof(blob));
    return rc;
}

/* =========================================================================
 * Kira-CredBroker: Zero-raw-secret scoped credential broker
 * ========================================================================= */

typedef struct {
    uint32_t st[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} ks_sha256_ctx_t;

static void ks_sha256_init(ks_sha256_ctx_t *ctx) {
    ctx->st[0] = 0x6a09e667u;
    ctx->st[1] = 0xbb67ae85u;
    ctx->st[2] = 0x3c6ef372u;
    ctx->st[3] = 0xa54ff53au;
    ctx->st[4] = 0x510e527fu;
    ctx->st[5] = 0x9b05688cu;
    ctx->st[6] = 0x1f83d9abu;
    ctx->st[7] = 0x5be0cd19u;
    ctx->total_len = 0u;
    ctx->buf_len = 0u;
}

static void ks_sha256_update(ks_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0u || data == NULL) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t off = 0u;
    if (ctx->buf_len > 0u) {
        size_t need = 64u - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64u) {
            sha256_transform(ctx->st, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (len - off >= 64u) {
        sha256_transform(ctx->st, data + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static void ks_sha256_final(ks_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->total_len * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_transform(ctx->st, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    for (uint32_t i = 0u; i < 8u; ++i) {
        ctx->buf[63u - i] = (uint8_t)(bits >> (i * 8u));
    }
    sha256_transform(ctx->st, ctx->buf);
    for (uint32_t i = 0u; i < 8u; ++i) {
        out[i * 4u]      = (uint8_t)(ctx->st[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(ctx->st[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(ctx->st[i] >> 8);
        out[i * 4u + 3u] = (uint8_t)(ctx->st[i]);
    }
    kira_keyseal_memzero(ctx, sizeof(*ctx));
}

static void ks_hmac_sha256(const uint8_t *key,
                           size_t key_len,
                           const uint8_t *msg,
                           size_t msg_len,
                           uint8_t out[32]) {
    uint8_t k_block[64];
    uint8_t i_pad[64];
    uint8_t o_pad[64];
    uint8_t inner_hash[32];
    ks_sha256_ctx_t ctx;

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64u) {
        ks_sha256(key, key_len, k_block);
    } else if (key_len > 0u && key != NULL) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0u; i < 64u; ++i) {
        i_pad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        o_pad[i] = (uint8_t)(k_block[i] ^ 0x5cu);
    }

    ks_sha256_init(&ctx);
    ks_sha256_update(&ctx, i_pad, sizeof(i_pad));
    ks_sha256_update(&ctx, msg, msg_len);
    ks_sha256_final(&ctx, inner_hash);

    ks_sha256_init(&ctx);
    ks_sha256_update(&ctx, o_pad, sizeof(o_pad));
    ks_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    ks_sha256_final(&ctx, out);

    kira_keyseal_memzero(k_block, sizeof(k_block));
    kira_keyseal_memzero(i_pad, sizeof(i_pad));
    kira_keyseal_memzero(o_pad, sizeof(o_pad));
    kira_keyseal_memzero(inner_hash, sizeof(inner_hash));
}

static void cb_put_u32_be(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v >> 24);
    dst[1] = (uint8_t)(v >> 16);
    dst[2] = (uint8_t)(v >> 8);
    dst[3] = (uint8_t)(v);
}

static void cb_put_u64_be(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v >> 56);
    dst[1] = (uint8_t)(v >> 48);
    dst[2] = (uint8_t)(v >> 40);
    dst[3] = (uint8_t)(v >> 32);
    dst[4] = (uint8_t)(v >> 24);
    dst[5] = (uint8_t)(v >> 16);
    dst[6] = (uint8_t)(v >> 8);
    dst[7] = (uint8_t)(v);
}

static bool cb_valid_caller(const kira_cred_caller_t *caller) {
    return caller != NULL && caller->app_id != NULL && caller->app_id[0] != '\0';
}

static void cb_wipe_slot_secret(kira_credbroker_slot_t *slot, bool mark_revoked) {
    kira_keyseal_memzero(&slot->sealed_secret, sizeof(slot->sealed_secret));
    kira_keyseal_memzero(slot->replay_nonces, sizeof(slot->replay_nonces));
    kira_keyseal_memzero(slot->replay_seqs, sizeof(slot->replay_seqs));
    slot->active = false;
    slot->revoked = mark_revoked;
    slot->replay_head = 0u;
    slot->replay_count = 0u;
}

static void cb_compute_handle_mac(const uint8_t handle_mac_key[32],
                                  uint32_t slot_index,
                                  const kira_credbroker_slot_t *slot,
                                  uint8_t out_mac[KIRA_CREDBROKER_HANDLE_TAG_LEN]) {
    static const char prefix[] = "kira.credbroker.handle.v1";
    uint8_t msg[(sizeof(prefix) - 1u) + 4u * 7u + 8u];
    uint8_t full_mac[32];
    size_t pos = 0u;

    memcpy(msg + pos, prefix, sizeof(prefix) - 1u); pos += sizeof(prefix) - 1u;
    cb_put_u32_be(msg + pos, slot_index);        pos += 4u;
    cb_put_u32_be(msg + pos, slot->generation);  pos += 4u;
    cb_put_u32_be(msg + pos, slot->uid);         pos += 4u;
    cb_put_u32_be(msg + pos, slot->pid);         pos += 4u;
    cb_put_u32_be(msg + pos, slot->app_hash);    pos += 4u;
    cb_put_u32_be(msg + pos, slot->domain_hash); pos += 4u;
    cb_put_u32_be(msg + pos, slot->scope_mask);  pos += 4u;
    cb_put_u64_be(msg + pos, slot->expiry_ms);   pos += 8u;

    ks_hmac_sha256(handle_mac_key, 32u, msg, pos, full_mac);
    memcpy(out_mac, full_mac, KIRA_CREDBROKER_HANDLE_TAG_LEN);

    kira_keyseal_memzero(msg, sizeof(msg));
    kira_keyseal_memzero(full_mac, sizeof(full_mac));
}

static void cb_compute_assertion_tag(const uint8_t *secret,
                                     size_t secret_len,
                                     uint32_t slot_index,
                                     const kira_credbroker_slot_t *slot,
                                     uint32_t scope_used,
                                     uint32_t nonce_seq,
                                     uint64_t issued_at_ms,
                                     const uint8_t challenge_nonce[KIRA_CREDBROKER_NONCE_LEN],
                                     const uint8_t payload_hash[32],
                                     uint8_t out_tag[KIRA_CREDBROKER_ASSERTION_LEN]) {
    static const char prefix[] = "kira.credbroker.assert.v1";
    uint8_t msg[(sizeof(prefix) - 1u) + 4u * 8u + 8u + KIRA_CREDBROKER_NONCE_LEN + 32u];
    size_t pos = 0u;

    memcpy(msg + pos, prefix, sizeof(prefix) - 1u); pos += sizeof(prefix) - 1u;
    cb_put_u32_be(msg + pos, slot_index);        pos += 4u;
    cb_put_u32_be(msg + pos, slot->generation);  pos += 4u;
    cb_put_u32_be(msg + pos, slot->uid);         pos += 4u;
    cb_put_u32_be(msg + pos, slot->pid);         pos += 4u;
    cb_put_u32_be(msg + pos, slot->app_hash);    pos += 4u;
    cb_put_u32_be(msg + pos, slot->domain_hash); pos += 4u;
    cb_put_u32_be(msg + pos, scope_used);        pos += 4u;
    cb_put_u32_be(msg + pos, nonce_seq);         pos += 4u;
    cb_put_u64_be(msg + pos, issued_at_ms);      pos += 8u;
    memcpy(msg + pos, challenge_nonce, KIRA_CREDBROKER_NONCE_LEN);
    pos += KIRA_CREDBROKER_NONCE_LEN;
    memcpy(msg + pos, payload_hash, 32u);
    pos += 32u;

    ks_hmac_sha256(secret, secret_len, msg, pos, out_tag);
    kira_keyseal_memzero(msg, sizeof(msg));
}

static kira_credbroker_err_t cb_advance_clock(kira_credbroker_t *broker, uint64_t now_ms) {
    if (now_ms < broker->last_now_ms) {
        return KIRA_CREDBROKER_ERR_CLOCK_SKEW;
    }
    broker->last_now_ms = now_ms;
    return KIRA_CREDBROKER_OK;
}

static kira_credbroker_err_t cb_validate_handle(kira_credbroker_t *broker,
                                                const kira_cred_caller_t *caller,
                                                const char *domain,
                                                const kira_cred_handle_t *handle,
                                                bool check_expiry,
                                                uint64_t now_ms,
                                                kira_credbroker_slot_t **out_slot) {
    if (handle == NULL || handle->slot_index >= KIRA_CREDBROKER_MAX_SLOTS ||
        handle->generation == 0u) {
        return KIRA_CREDBROKER_ERR_INVALID;
    }

    kira_credbroker_slot_t *slot = &broker->slots[handle->slot_index];
    if (!slot->active) {
        if (slot->revoked && slot->generation == handle->generation) {
            return KIRA_CREDBROKER_ERR_REVOKED;
        }
        return KIRA_CREDBROKER_ERR_NOT_FOUND;
    }
    if (slot->generation != handle->generation) {
        return KIRA_CREDBROKER_ERR_NOT_FOUND;
    }
    if (slot->scope_mask != handle->scope_mask || slot->expiry_ms != handle->expiry_ms) {
        return KIRA_CREDBROKER_ERR_AUTH_FAIL;
    }

    uint8_t expect_mac[KIRA_CREDBROKER_HANDLE_TAG_LEN];
    cb_compute_handle_mac(broker->handle_mac_key, handle->slot_index, slot, expect_mac);
    int mac_diff = ks_ct_memcmp(expect_mac, handle->handle_mac, KIRA_CREDBROKER_HANDLE_TAG_LEN);
    kira_keyseal_memzero(expect_mac, sizeof(expect_mac));
    if (mac_diff != 0) {
        return KIRA_CREDBROKER_ERR_AUTH_FAIL;
    }

    uint32_t caller_app_hash = kira_keyseal_hash_app_id(caller->app_id);
    if (slot->uid != caller->uid || slot->pid != caller->pid ||
        slot->app_hash != caller_app_hash) {
        return KIRA_CREDBROKER_ERR_SCOPE_DENY;
    }
    if (domain != NULL) {
        uint32_t domain_hash = kira_keyseal_hash_app_id(domain);
        if (slot->domain_hash != domain_hash) {
            return KIRA_CREDBROKER_ERR_SCOPE_DENY;
        }
    }

    if (check_expiry && now_ms >= slot->expiry_ms) {
        cb_wipe_slot_secret(slot, false);
        if (broker->active_count > 0u) {
            broker->active_count--;
        }
        return KIRA_CREDBROKER_ERR_EXPIRED;
    }

    *out_slot = slot;
    return KIRA_CREDBROKER_OK;
}

kira_credbroker_err_t kira_credbroker_init(kira_credbroker_t *broker,
                                           const uint8_t master_key[32],
                                           kira_credbroker_kek_tier_t kek_tier,
                                           uint64_t now_ms) {
    static const char vault_label[] = "kira.credbroker.vault.v1";
    static const char hmac_label[]  = "kira.credbroker.hmac.v1";

    if (broker == NULL || master_key == NULL ||
        kek_tier < KIRA_KEK_TIER_PASSPHRASE || kek_tier > KIRA_KEK_TIER_TPM2_PCR) {
        return KIRA_CREDBROKER_ERR_INVALID;
    }

    kira_keyseal_memzero(broker, sizeof(*broker));
    ks_hmac_sha256(master_key, 32u, (const uint8_t *)vault_label, sizeof(vault_label) - 1u, broker->vault_key);
    ks_hmac_sha256(master_key, 32u, (const uint8_t *)hmac_label, sizeof(hmac_label) - 1u, broker->handle_mac_key);

    broker->initialized = true;
    broker->locked = false;
    broker->kek_tier = (uint8_t)kek_tier;
    broker->active_count = 0u;
    broker->next_generation = 1u;
    broker->last_now_ms = now_ms;
    return KIRA_CREDBROKER_OK;
}

void kira_credbroker_lock(kira_credbroker_t *broker) {
    if (broker == NULL) {
        return;
    }
    kira_keyseal_memzero(broker->vault_key, sizeof(broker->vault_key));
    kira_keyseal_memzero(broker->handle_mac_key, sizeof(broker->handle_mac_key));
    kira_keyseal_memzero(broker->slots, sizeof(broker->slots));
    broker->active_count = 0u;
    broker->locked = true;
}

void kira_credbroker_destroy(kira_credbroker_t *broker) {
    if (broker == NULL) {
        return;
    }
    kira_keyseal_memzero(broker, sizeof(*broker));
}

uint32_t kira_credbroker_sweep_expired(kira_credbroker_t *broker, uint64_t now_ms) {
    if (broker == NULL || !broker->initialized || broker->locked) {
        return 0u;
    }
    if (now_ms < broker->last_now_ms) {
        return 0u;
    }
    broker->last_now_ms = now_ms;

    uint32_t swept = 0u;
    for (uint32_t i = 0u; i < KIRA_CREDBROKER_MAX_SLOTS; ++i) {
        kira_credbroker_slot_t *slot = &broker->slots[i];
        if (slot->active && now_ms >= slot->expiry_ms) {
            cb_wipe_slot_secret(slot, false);
            if (broker->active_count > 0u) {
                broker->active_count--;
            }
            swept++;
        }
    }
    return swept;
}

kira_credbroker_err_t kira_credbroker_issue(kira_credbroker_t *broker,
                                            const kira_cred_caller_t *caller,
                                            const char *domain,
                                            uint32_t scope_mask,
                                            uint32_t policy_flags,
                                            kira_credbroker_kek_tier_t min_kek_tier,
                                            uint64_t now_ms,
                                            uint64_t ttl_ms,
                                            const uint8_t salt[KIRA_KEYSEAL_SALT_LEN],
                                            const uint8_t *secret,
                                            size_t secret_len,
                                            kira_cred_handle_t *out_handle) {
    const uint32_t valid_flags = KIRA_CRED_FLAG_REQUIRE_PRESENCE | KIRA_CRED_FLAG_SINGLE_USE;

    if (broker == NULL || !broker->initialized || !cb_valid_caller(caller) ||
        domain == NULL || domain[0] == '\0' || salt == NULL || secret == NULL ||
        out_handle == NULL || secret_len == 0u || secret_len > KIRA_CREDBROKER_MAX_SECRET ||
        scope_mask == 0u || (scope_mask & ~KIRA_CRED_SCOPE_ALL) != 0u ||
        (policy_flags & ~valid_flags) != 0u ||
        min_kek_tier > KIRA_KEK_TIER_TPM2_PCR ||
        ttl_ms == 0u || ttl_ms > KIRA_CREDBROKER_MAX_TTL_MS ||
        now_ms > UINT64_MAX - ttl_ms) {
        return KIRA_CREDBROKER_ERR_INVALID;
    }
    if (broker->locked) {
        return KIRA_CREDBROKER_ERR_LOCKED;
    }
    kira_credbroker_err_t clk_err = cb_advance_clock(broker, now_ms);
    if (clk_err != KIRA_CREDBROKER_OK) {
        return clk_err;
    }
    if (broker->kek_tier < (uint8_t)min_kek_tier) {
        return KIRA_CREDBROKER_ERR_KEK_TIER_LOW;
    }

    (void)kira_credbroker_sweep_expired(broker, now_ms);

    uint32_t free_idx = KIRA_CREDBROKER_MAX_SLOTS;
    for (uint32_t i = 0u; i < KIRA_CREDBROKER_MAX_SLOTS; ++i) {
        if (!broker->slots[i].active) {
            free_idx = i;
            break;
        }
    }
    if (free_idx == KIRA_CREDBROKER_MAX_SLOTS) {
        return KIRA_CREDBROKER_ERR_FULL;
    }

    kira_credbroker_slot_t *slot = &broker->slots[free_idx];
    kira_keyseal_memzero(slot, sizeof(*slot));

    kira_keyseal_err_t seal_err = kira_keyseal_seal(broker->vault_key,
                                                    caller->uid,
                                                    caller->app_id,
                                                    salt,
                                                    secret,
                                                    secret_len,
                                                    &slot->sealed_secret);
    if (seal_err != KIRA_KEYSEAL_OK) {
        kira_keyseal_memzero(slot, sizeof(*slot));
        return KIRA_CREDBROKER_ERR_INVALID;
    }

    uint32_t gen = broker->next_generation++;
    if (gen == 0u) {
        gen = broker->next_generation++;
    }

    slot->active = true;
    slot->revoked = false;
    slot->min_kek_tier = (uint8_t)min_kek_tier;
    slot->generation = gen;
    slot->uid = caller->uid;
    slot->pid = caller->pid;
    slot->app_hash = kira_keyseal_hash_app_id(caller->app_id);
    slot->domain_hash = kira_keyseal_hash_app_id(domain);
    slot->scope_mask = scope_mask;
    slot->policy_flags = policy_flags;
    slot->issued_at_ms = now_ms;
    slot->expiry_ms = now_ms + ttl_ms;
    slot->next_nonce_seq = 1u;
    slot->replay_head = 0u;
    slot->replay_count = 0u;

    memset(out_handle, 0, sizeof(*out_handle));
    out_handle->slot_index = free_idx;
    out_handle->generation = gen;
    out_handle->scope_mask = scope_mask;
    out_handle->expiry_ms = slot->expiry_ms;
    cb_compute_handle_mac(broker->handle_mac_key, free_idx, slot, out_handle->handle_mac);

    broker->active_count++;
    return KIRA_CREDBROKER_OK;
}

kira_credbroker_err_t kira_credbroker_sign_assertion(
    kira_credbroker_t *broker,
    const kira_cred_caller_t *caller,
    const char *domain,
    const kira_cred_handle_t *handle,
    uint32_t required_scope,
    bool user_present,
    uint64_t now_ms,
    const uint8_t challenge_nonce[KIRA_CREDBROKER_NONCE_LEN],
    const uint8_t *payload,
    size_t payload_len,
    kira_cred_assertion_t *out_assertion) {
    if (broker == NULL || !broker->initialized || !cb_valid_caller(caller) ||
        domain == NULL || domain[0] == '\0' || handle == NULL ||
        challenge_nonce == NULL || out_assertion == NULL ||
        required_scope == 0u || (required_scope & ~KIRA_CRED_SCOPE_ALL) != 0u ||
        (payload == NULL && payload_len > 0u)) {
        return KIRA_CREDBROKER_ERR_INVALID;
    }
    if (broker->locked) {
        return KIRA_CREDBROKER_ERR_LOCKED;
    }
    kira_credbroker_err_t clk_err = cb_advance_clock(broker, now_ms);
    if (clk_err != KIRA_CREDBROKER_OK) {
        return clk_err;
    }

    kira_credbroker_slot_t *slot = NULL;
    kira_credbroker_err_t err = cb_validate_handle(broker, caller, domain, handle,
                                                   true, now_ms, &slot);
    if (err != KIRA_CREDBROKER_OK) {
        return err;
    }

    if ((required_scope & ~slot->scope_mask) != 0u) {
        return KIRA_CREDBROKER_ERR_SCOPE_DENY;
    }
    if (broker->kek_tier < slot->min_kek_tier) {
        return KIRA_CREDBROKER_ERR_KEK_TIER_LOW;
    }
    if ((slot->policy_flags & KIRA_CRED_FLAG_REQUIRE_PRESENCE) != 0u && !user_present) {
        return KIRA_CREDBROKER_ERR_CONSENT_REQUIRED;
    }

    bool replayed = false;
    for (uint32_t i = 0u; i < slot->replay_count; ++i) {
        if (ks_ct_memcmp(slot->replay_nonces[i], challenge_nonce,
                         KIRA_CREDBROKER_NONCE_LEN) == 0) {
            replayed = true;
        }
    }
    if (replayed) {
        return KIRA_CREDBROKER_ERR_REPLAY;
    }

    uint8_t secret_buf[KIRA_CREDBROKER_MAX_SECRET];
    size_t secret_len = 0u;
    kira_keyseal_err_t unseal_err = kira_keyseal_unseal(broker->vault_key,
                                                        caller->uid,
                                                        caller->app_id,
                                                        &slot->sealed_secret,
                                                        secret_buf,
                                                        sizeof(secret_buf),
                                                        &secret_len);
    if (unseal_err != KIRA_KEYSEAL_OK) {
        kira_keyseal_memzero(secret_buf, sizeof(secret_buf));
        return KIRA_CREDBROKER_ERR_AUTH_FAIL;
    }

    static const uint8_t empty_byte[1] = { 0u };
    uint8_t payload_hash[32];
    ks_sha256((payload_len > 0u) ? payload : empty_byte, payload_len, payload_hash);

    uint32_t seq = slot->next_nonce_seq++;
    if (seq == 0u) {
        seq = slot->next_nonce_seq++;
    }

    memset(out_assertion, 0, sizeof(*out_assertion));
    out_assertion->slot_index = handle->slot_index;
    out_assertion->generation = slot->generation;
    out_assertion->scope_used = required_scope;
    out_assertion->nonce_seq = seq;
    out_assertion->issued_at_ms = now_ms;
    memcpy(out_assertion->challenge_nonce, challenge_nonce, KIRA_CREDBROKER_NONCE_LEN);

    cb_compute_assertion_tag(secret_buf, secret_len,
                             handle->slot_index, slot,
                             required_scope, seq, now_ms,
                             challenge_nonce, payload_hash,
                             out_assertion->tag);

    kira_keyseal_memzero(secret_buf, sizeof(secret_buf));
    kira_keyseal_memzero(payload_hash, sizeof(payload_hash));

    memcpy(slot->replay_nonces[slot->replay_head], challenge_nonce, KIRA_CREDBROKER_NONCE_LEN);
    slot->replay_seqs[slot->replay_head] = seq;
    slot->replay_head = (slot->replay_head + 1u) % KIRA_CREDBROKER_REPLAY_WINDOW;
    if (slot->replay_count < KIRA_CREDBROKER_REPLAY_WINDOW) {
        slot->replay_count++;
    }

    if ((slot->policy_flags & KIRA_CRED_FLAG_SINGLE_USE) != 0u) {
        cb_wipe_slot_secret(slot, true);
        if (broker->active_count > 0u) {
            broker->active_count--;
        }
    }

    return KIRA_CREDBROKER_OK;
}

kira_credbroker_err_t kira_credbroker_verify_assertion(
    kira_credbroker_t *broker,
    const kira_cred_caller_t *caller,
    const char *domain,
    const kira_cred_handle_t *handle,
    uint64_t now_ms,
    const uint8_t *payload,
    size_t payload_len,
    const kira_cred_assertion_t *assertion) {
    if (broker == NULL || !broker->initialized || !cb_valid_caller(caller) ||
        domain == NULL || domain[0] == '\0' || handle == NULL ||
        assertion == NULL || (payload == NULL && payload_len > 0u)) {
        return KIRA_CREDBROKER_ERR_INVALID;
    }
    if (broker->locked) {
        return KIRA_CREDBROKER_ERR_LOCKED;
    }
    kira_credbroker_err_t clk_err = cb_advance_clock(broker, now_ms);
    if (clk_err != KIRA_CREDBROKER_OK) {
        return clk_err;
    }

    kira_credbroker_slot_t *slot = NULL;
    kira_credbroker_err_t err = cb_validate_handle(broker, caller, domain, handle,
                                                   true, now_ms, &slot);
    if (err != KIRA_CREDBROKER_OK) {
        return err;
    }

    if (assertion->slot_index != handle->slot_index ||
        assertion->generation != slot->generation ||
        assertion->nonce_seq == 0u ||
        assertion->issued_at_ms < slot->issued_at_ms ||
        assertion->issued_at_ms > now_ms ||
        assertion->issued_at_ms >= slot->expiry_ms) {
        return KIRA_CREDBROKER_ERR_AUTH_FAIL;
    }
    if (assertion->scope_used == 0u ||
        (assertion->scope_used & ~slot->scope_mask) != 0u) {
        return KIRA_CREDBROKER_ERR_SCOPE_DENY;
    }

    uint8_t secret_buf[KIRA_CREDBROKER_MAX_SECRET];
    size_t secret_len = 0u;
    kira_keyseal_err_t unseal_err = kira_keyseal_unseal(broker->vault_key,
                                                        caller->uid,
                                                        caller->app_id,
                                                        &slot->sealed_secret,
                                                        secret_buf,
                                                        sizeof(secret_buf),
                                                        &secret_len);
    if (unseal_err != KIRA_KEYSEAL_OK) {
        kira_keyseal_memzero(secret_buf, sizeof(secret_buf));
        return KIRA_CREDBROKER_ERR_AUTH_FAIL;
    }

    static const uint8_t empty_byte[1] = { 0u };
    uint8_t payload_hash[32];
    uint8_t expect_tag[KIRA_CREDBROKER_ASSERTION_LEN];
    ks_sha256((payload_len > 0u) ? payload : empty_byte, payload_len, payload_hash);

    cb_compute_assertion_tag(secret_buf, secret_len,
                             handle->slot_index, slot,
                             assertion->scope_used, assertion->nonce_seq,
                             assertion->issued_at_ms, assertion->challenge_nonce,
                             payload_hash, expect_tag);

    int diff = ks_ct_memcmp(expect_tag, assertion->tag, KIRA_CREDBROKER_ASSERTION_LEN);

    kira_keyseal_memzero(secret_buf, sizeof(secret_buf));
    kira_keyseal_memzero(payload_hash, sizeof(payload_hash));
    kira_keyseal_memzero(expect_tag, sizeof(expect_tag));

    return (diff == 0) ? KIRA_CREDBROKER_OK : KIRA_CREDBROKER_ERR_AUTH_FAIL;
}

kira_credbroker_err_t kira_credbroker_revoke(kira_credbroker_t *broker,
                                             const kira_cred_caller_t *caller,
                                             const kira_cred_handle_t *handle) {
    if (broker == NULL || !broker->initialized || !cb_valid_caller(caller) ||
        handle == NULL) {
        return KIRA_CREDBROKER_ERR_INVALID;
    }
    if (broker->locked) {
        return KIRA_CREDBROKER_ERR_LOCKED;
    }

    kira_credbroker_slot_t *slot = NULL;
    kira_credbroker_err_t err = cb_validate_handle(broker, caller, NULL, handle,
                                                   false, broker->last_now_ms, &slot);
    if (err != KIRA_CREDBROKER_OK) {
        return err;
    }

    cb_wipe_slot_secret(slot, true);
    if (broker->active_count > 0u) {
        broker->active_count--;
    }
    return KIRA_CREDBROKER_OK;
}

uint32_t kira_credbroker_revoke_app(kira_credbroker_t *broker,
                                    uint32_t uid,
                                    const char *app_id) {
    if (broker == NULL || !broker->initialized || broker->locked ||
        app_id == NULL || app_id[0] == '\0') {
        return 0u;
    }
    uint32_t app_hash = kira_keyseal_hash_app_id(app_id);
    uint32_t revoked = 0u;
    for (uint32_t i = 0u; i < KIRA_CREDBROKER_MAX_SLOTS; ++i) {
        kira_credbroker_slot_t *slot = &broker->slots[i];
        if (slot->active && slot->uid == uid && slot->app_hash == app_hash) {
            cb_wipe_slot_secret(slot, true);
            if (broker->active_count > 0u) {
                broker->active_count--;
            }
            revoked++;
        }
    }
    return revoked;
}

int kira_credbroker_selftest(void) {
    kira_credbroker_t broker;
    uint8_t master[32];
    uint8_t salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t nonce[KIRA_CREDBROKER_NONCE_LEN];
    kira_cred_handle_t handle;
    kira_cred_assertion_t assertion;
    int rc = 0;

    for (size_t i = 0u; i < 32u; ++i) { master[i] = (uint8_t)(0x5Au ^ (i * 7u)); }
    for (size_t i = 0u; i < KIRA_KEYSEAL_SALT_LEN; ++i) { salt[i] = (uint8_t)(0x11u + i); }
    for (size_t i = 0u; i < KIRA_CREDBROKER_NONCE_LEN; ++i) { nonce[i] = (uint8_t)(0x80u + i); }

    const kira_cred_caller_t caller = { 1000u, 4242u, "org.kiraos.browser" };
    const kira_cred_caller_t wrong_app = { 1000u, 4242u, "org.untrusted.app" };
    const char *secret = "fido2-passkey-private-seed-v1";
    const char *payload = "webauthn.get:example.com";

    if (kira_credbroker_init(&broker, master, KIRA_KEK_TIER_FIDO2_HMAC, 1000u) != KIRA_CREDBROKER_OK) {
        rc = -1;
        goto cleanup;
    }
    if (kira_credbroker_issue(&broker, &caller, "example.com",
                              KIRA_CRED_SCOPE_SIGN | KIRA_CRED_SCOPE_PASSKEY,
                              KIRA_CRED_FLAG_REQUIRE_PRESENCE,
                              KIRA_KEK_TIER_FIDO2_HMAC,
                              1000u, 5000u, salt,
                              (const uint8_t *)secret, strlen(secret),
                              &handle) != KIRA_CREDBROKER_OK) {
        rc = -2;
        goto cleanup;
    }
    if (kira_credbroker_sign_assertion(&broker, &caller, "example.com", &handle,
                                       KIRA_CRED_SCOPE_PASSKEY, false, 1500u, nonce,
                                       (const uint8_t *)payload, strlen(payload),
                                       &assertion) != KIRA_CREDBROKER_ERR_CONSENT_REQUIRED) {
        rc = -3;
        goto cleanup;
    }
    if (kira_credbroker_sign_assertion(&broker, &caller, "example.com", &handle,
                                       KIRA_CRED_SCOPE_PASSKEY, true, 1500u, nonce,
                                       (const uint8_t *)payload, strlen(payload),
                                       &assertion) != KIRA_CREDBROKER_OK) {
        rc = -4;
        goto cleanup;
    }
    if (kira_credbroker_sign_assertion(&broker, &caller, "example.com", &handle,
                                       KIRA_CRED_SCOPE_PASSKEY, true, 1600u, nonce,
                                       (const uint8_t *)payload, strlen(payload),
                                       &assertion) != KIRA_CREDBROKER_ERR_REPLAY) {
        rc = -5;
        goto cleanup;
    }
    if (kira_credbroker_verify_assertion(&broker, &caller, "example.com", &handle,
                                         1700u, (const uint8_t *)payload, strlen(payload),
                                         &assertion) != KIRA_CREDBROKER_OK) {
        rc = -6;
        goto cleanup;
    }
    if (kira_credbroker_verify_assertion(&broker, &wrong_app, "example.com", &handle,
                                         1700u, (const uint8_t *)payload, strlen(payload),
                                         &assertion) != KIRA_CREDBROKER_ERR_SCOPE_DENY) {
        rc = -7;
        goto cleanup;
    }
    if (kira_credbroker_revoke(&broker, &caller, &handle) != KIRA_CREDBROKER_OK) {
        rc = -8;
        goto cleanup;
    }
    if (kira_credbroker_verify_assertion(&broker, &caller, "example.com", &handle,
                                         1800u, (const uint8_t *)payload, strlen(payload),
                                         &assertion) != KIRA_CREDBROKER_ERR_REVOKED) {
        rc = -9;
        goto cleanup;
    }

cleanup:
    kira_credbroker_destroy(&broker);
    kira_keyseal_memzero(master, sizeof(master));
    kira_keyseal_memzero(salt, sizeof(salt));
    kira_keyseal_memzero(nonce, sizeof(nonce));
    return rc;
}
