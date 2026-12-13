/*
 * N159 Kira-TrustChain & N171 ChromeOS vboot-style TPM 2.0 Anti-Rollback Guard
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, zero external deps.
 */

#include "kira_trust_chain.h"

#include <string.h>

/* ============================================================================
 * Self-Contained FIPS 180-4 SHA-256 (.rodata constants only, 0 B .bss)
 * ============================================================================ */

static const uint32_t tc_sha256_k[64] = {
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
    0x90befffaU, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} tc_sha256_ctx_t;

static uint32_t tc_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t tc_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void tc_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void tc_store_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void tc_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void tc_store_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static void tc_sha256_compress(tc_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0u; i < 16u; i++) {
        w[i] = tc_load_be32(&block[i * 4u]);
    }
    for (size_t i = 16u; i < 64u; i++) {
        uint32_t s0 = tc_rotr32(w[i - 15u], 7u) ^
                      tc_rotr32(w[i - 15u], 18u) ^
                      (w[i - 15u] >> 3);
        uint32_t s1 = tc_rotr32(w[i - 2u], 17u) ^
                      tc_rotr32(w[i - 2u], 19u) ^
                      (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0u; i < 64u; i++) {
        uint32_t S1 = tc_rotr32(e, 6u) ^ tc_rotr32(e, 11u) ^ tc_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + tc_sha256_k[i] + w[i];
        uint32_t S0 = tc_rotr32(a, 2u) ^ tc_rotr32(a, 13u) ^ tc_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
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

static void tc_sha256_init(tc_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0u;
    ctx->buf_len = 0u;
}

static void tc_sha256_update(tc_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0u || data == NULL) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t off = 0u;
    if (ctx->buf_len > 0u) {
        size_t need = 64u - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(&ctx->buf[ctx->buf_len], data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64u) {
            tc_sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (off + 64u <= len) {
        tc_sha256_compress(ctx, &data[off]);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, &data[off], rem);
        ctx->buf_len = rem;
    }
}

static void tc_sha256_final(tc_sha256_ctx_t *ctx, uint8_t out_digest[KIRA_TRUST_DIGEST_SIZE]) {
    uint64_t bit_len = ctx->total_len * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(&ctx->buf[ctx->buf_len], 0, 64u - ctx->buf_len);
        tc_sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(&ctx->buf[ctx->buf_len], 0, 56u - ctx->buf_len);
    tc_store_be32(&ctx->buf[56], (uint32_t)(bit_len >> 32));
    tc_store_be32(&ctx->buf[60], (uint32_t)(bit_len & 0xFFFFFFFFu));
    tc_sha256_compress(ctx, ctx->buf);

    for (size_t i = 0u; i < 8u; i++) {
        tc_store_be32(&out_digest[i * 4u], ctx->state[i]);
    }
}

void kira_trust_sha256(const uint8_t *data, size_t len,
                       uint8_t out_digest[KIRA_TRUST_DIGEST_SIZE]) {
    if (out_digest == NULL) {
        return;
    }
    tc_sha256_ctx_t ctx;
    tc_sha256_init(&ctx);
    tc_sha256_update(&ctx, data, len);
    tc_sha256_final(&ctx, out_digest);
}

/* ============================================================================
 * Constant-Time Digest & Key Helpers (No Early Exit)
 * ============================================================================ */

int kira_trust_ct_digest_eq(const uint8_t a[KIRA_TRUST_DIGEST_SIZE],
                            const uint8_t b[KIRA_TRUST_DIGEST_SIZE]) {
    if (a == NULL || b == NULL) {
        return 0;
    }
    uint8_t diff = 0u;
    for (size_t i = 0u; i < KIRA_TRUST_DIGEST_SIZE; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    volatile uint8_t vdiff = diff;
    uint32_t d = (uint32_t)vdiff;
    return (int)((d - 1u) >> 31);
}

static int tc_ct_is_all_zero32(const uint8_t buf[KIRA_TRUST_DIGEST_SIZE]) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < KIRA_TRUST_DIGEST_SIZE; i++) {
        acc |= buf[i];
    }
    volatile uint8_t vacc = acc;
    uint32_t a = (uint32_t)vacc;
    return (int)((a - 1u) >> 31);
}

static int tc_pin_in_list(const uint8_t list[][KIRA_TRUST_DIGEST_SIZE],
                          uint32_t count,
                          const uint8_t target[KIRA_TRUST_DIGEST_SIZE]) {
    uint32_t found = 0u;
    for (uint32_t i = 0u; i < count; i++) {
        found |= (uint32_t)kira_trust_ct_digest_eq(list[i], target);
    }
    return (found != 0u) ? 1 : 0;
}

int kira_trust_compute_spki_pin(const uint8_t pubkey[KIRA_TRUST_DIGEST_SIZE],
                                uint8_t out_pin[KIRA_TRUST_DIGEST_SIZE]) {
    if (pubkey == NULL || out_pin == NULL) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    if (tc_ct_is_all_zero32(pubkey)) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    static const uint8_t tag[11] = {
        'K', 'i', 'r', 'a', 'S', 'P', 'K', 'I', '-', 'V', '1'
    };
    tc_sha256_ctx_t ctx;
    tc_sha256_init(&ctx);
    tc_sha256_update(&ctx, tag, sizeof(tag));
    tc_sha256_update(&ctx, pubkey, KIRA_TRUST_DIGEST_SIZE);
    tc_sha256_final(&ctx, out_pin);
    return KIRA_TRUST_OK;
}

int kira_trust_build_transcript(const kira_trust_cert_t *cert,
                                uint8_t out_msg[KIRA_TRUST_TRANSCRIPT_LEN]) {
    if (cert == NULL || out_msg == NULL) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    static const uint8_t tag[10] = {
        'K', 'i', 'r', 'a', 'C', 'e', 'r', 't', 'V', '1'
    };
    size_t pos = 0u;
    memcpy(&out_msg[pos], tag, sizeof(tag));
    pos += sizeof(tag);

    out_msg[pos++] = cert->version;
    out_msg[pos++] = cert->origin_os;
    out_msg[pos++] = cert->path_len_limit;
    tc_store_le16(&out_msg[pos], cert->roles);
    pos += 2u;
    tc_store_le32(&out_msg[pos], cert->revocation_epoch);
    pos += 4u;
    tc_store_le64(&out_msg[pos], cert->security_version);
    pos += 8u;
    tc_store_le64(&out_msg[pos], cert->not_before_unix);
    pos += 8u;
    tc_store_le64(&out_msg[pos], cert->not_after_unix);
    pos += 8u;
    memcpy(&out_msg[pos], cert->subject, KIRA_TRUST_SUBJECT_MAX);
    pos += KIRA_TRUST_SUBJECT_MAX;
    memcpy(&out_msg[pos], cert->pubkey, KIRA_TRUST_DIGEST_SIZE);
    pos += KIRA_TRUST_DIGEST_SIZE;
    memcpy(&out_msg[pos], cert->issuer_pin, KIRA_TRUST_DIGEST_SIZE);
    pos += KIRA_TRUST_DIGEST_SIZE;

    if (pos != KIRA_TRUST_TRANSCRIPT_LEN) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    return KIRA_TRUST_OK;
}

int kira_trust_builtin_sign(const uint8_t issuer_pk[KIRA_TRUST_DIGEST_SIZE],
                            const uint8_t *msg,
                            size_t msg_len,
                            uint8_t out_sig[KIRA_TRUST_SIG_SIZE]) {
    if (issuer_pk == NULL || out_sig == NULL || (msg == NULL && msg_len > 0u)) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    if (tc_ct_is_all_zero32(issuer_pk)) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    static const uint8_t tag0[11] = {
        'K', 'i', 'r', 'a', 'T', 'C', '-', 'S', 'i', 'g', '0'
    };
    static const uint8_t tag1[11] = {
        'K', 'i', 'r', 'a', 'T', 'C', '-', 'S', 'i', 'g', '1'
    };
    tc_sha256_ctx_t ctx;

    tc_sha256_init(&ctx);
    tc_sha256_update(&ctx, tag0, sizeof(tag0));
    tc_sha256_update(&ctx, issuer_pk, KIRA_TRUST_DIGEST_SIZE);
    tc_sha256_update(&ctx, msg, msg_len);
    tc_sha256_final(&ctx, &out_sig[0]);

    tc_sha256_init(&ctx);
    tc_sha256_update(&ctx, tag1, sizeof(tag1));
    tc_sha256_update(&ctx, issuer_pk, KIRA_TRUST_DIGEST_SIZE);
    tc_sha256_update(&ctx, msg, msg_len);
    tc_sha256_final(&ctx, &out_sig[KIRA_TRUST_DIGEST_SIZE]);
    return KIRA_TRUST_OK;
}

int kira_trust_builtin_verify(const uint8_t issuer_pk[KIRA_TRUST_DIGEST_SIZE],
                              const uint8_t *msg,
                              size_t msg_len,
                              const uint8_t sig[KIRA_TRUST_SIG_SIZE]) {
    if (issuer_pk == NULL || sig == NULL || (msg == NULL && msg_len > 0u)) {
        return 0;
    }
    uint8_t expected[KIRA_TRUST_SIG_SIZE];
    if (kira_trust_builtin_sign(issuer_pk, msg, msg_len, expected) != KIRA_TRUST_OK) {
        return 0;
    }
    int eq0 = kira_trust_ct_digest_eq(&expected[0], &sig[0]);
    int eq1 = kira_trust_ct_digest_eq(&expected[KIRA_TRUST_DIGEST_SIZE],
                                      &sig[KIRA_TRUST_DIGEST_SIZE]);
    return (eq0 & eq1);
}

/* ============================================================================
 * N171 ChromeOS vboot-style TPM 2.0 Monotonic Anti-Rollback NV Counter Guard
 * ============================================================================ */

static void tc_nv_compute_mac(const kira_trust_nv_counter_t *nv,
                              uint8_t out_mac[KIRA_TRUST_DIGEST_SIZE]) {
    static const uint8_t tag[10] = {
        'K', 'i', 'r', 'a', 'N', 'V', 'C', 't', 'V', '1'
    };
    uint8_t wire[21];
    tc_store_le32(&wire[0], nv->magic);
    tc_store_le32(&wire[4], nv->nv_index);
    tc_store_le64(&wire[8], nv->nv_min_ver);
    tc_store_le32(&wire[16], nv->write_count);
    wire[20] = nv->write_locked;

    tc_sha256_ctx_t ctx;
    tc_sha256_init(&ctx);
    tc_sha256_update(&ctx, tag, sizeof(tag));
    tc_sha256_update(&ctx, wire, sizeof(wire));
    tc_sha256_final(&ctx, out_mac);
}

int kira_trust_nv_init(kira_trust_nv_counter_t *nv,
                       uint32_t nv_index,
                       uint64_t initial_min_ver) {
    if (nv == NULL || nv_index == 0u) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    memset(nv, 0, sizeof(*nv));
    nv->magic = KIRA_TRUST_NV_MAGIC;
    nv->nv_index = nv_index;
    nv->nv_min_ver = initial_min_ver;
    nv->write_count = 0u;
    nv->write_locked = 0u;
    tc_nv_compute_mac(nv, nv->state_mac);
    return KIRA_TRUST_OK;
}

int kira_trust_nv_verify_integrity(const kira_trust_nv_counter_t *nv) {
    if (nv == NULL) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    if (nv->magic != KIRA_TRUST_NV_MAGIC || nv->nv_index == 0u || nv->write_locked > 1u) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    uint8_t expected[KIRA_TRUST_DIGEST_SIZE];
    tc_nv_compute_mac(nv, expected);
    if (!kira_trust_ct_digest_eq(expected, nv->state_mac)) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    return KIRA_TRUST_OK;
}

int kira_trust_nv_check(const kira_trust_nv_counter_t *nv, uint64_t candidate_ver) {
    int rc = kira_trust_nv_verify_integrity(nv);
    if (rc != KIRA_TRUST_OK) {
        return rc;
    }
    if (candidate_ver < nv->nv_min_ver) {
        return KIRA_TRUST_ERR_ROLLBACK;
    }
    return KIRA_TRUST_OK;
}

int kira_trust_nv_advance(kira_trust_nv_counter_t *nv, uint64_t new_ver) {
    int rc = kira_trust_nv_verify_integrity(nv);
    if (rc != KIRA_TRUST_OK) {
        return rc;
    }
    if (nv->write_locked != 0u) {
        return KIRA_TRUST_ERR_NV_LOCKED;
    }
    if (new_ver < nv->nv_min_ver) {
        return KIRA_TRUST_ERR_ROLLBACK;
    }
    if (new_ver > nv->nv_min_ver) {
        nv->nv_min_ver = new_ver;
        if (nv->write_count < UINT32_MAX) {
            nv->write_count += 1u;
        }
        tc_nv_compute_mac(nv, nv->state_mac);
    }
    return KIRA_TRUST_OK;
}

int kira_trust_nv_lock(kira_trust_nv_counter_t *nv) {
    int rc = kira_trust_nv_verify_integrity(nv);
    if (rc != KIRA_TRUST_OK) {
        return rc;
    }
    nv->write_locked = 1u;
    tc_nv_compute_mac(nv, nv->state_mac);
    return KIRA_TRUST_OK;
}

/* ============================================================================
 * Caller-Owned Trust Store Management
 * ============================================================================ */

int kira_trust_store_init(kira_trust_store_t *store,
                          uint32_t min_revocation_epoch,
                          uint32_t nv_index,
                          uint64_t nv_min_ver,
                          kira_trust_verify_fn verify_sig) {
    if (store == NULL) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    memset(store, 0, sizeof(*store));
    store->min_revocation_epoch = min_revocation_epoch;
    store->verify_sig = verify_sig;
    return kira_trust_nv_init(&store->nv_counter,
                              (nv_index != 0u) ? nv_index : KIRA_TRUST_NV_INDEX_DEFAULT,
                              nv_min_ver);
}

int kira_trust_store_add_root_pin(kira_trust_store_t *store,
                                  const uint8_t pin[KIRA_TRUST_DIGEST_SIZE]) {
    if (store == NULL || pin == NULL) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    if (tc_ct_is_all_zero32(pin)) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    if (store->root_pin_count > KIRA_TRUST_MAX_ROOT_PINS) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    if (tc_pin_in_list(store->root_pins, store->root_pin_count, pin)) {
        return KIRA_TRUST_OK;
    }
    if (store->root_pin_count >= KIRA_TRUST_MAX_ROOT_PINS) {
        return KIRA_TRUST_ERR_STORE_FULL;
    }
    memcpy(store->root_pins[store->root_pin_count], pin, KIRA_TRUST_DIGEST_SIZE);
    store->root_pin_count += 1u;
    return KIRA_TRUST_OK;
}

int kira_trust_store_revoke_pin(kira_trust_store_t *store,
                                const uint8_t pin[KIRA_TRUST_DIGEST_SIZE]) {
    if (store == NULL || pin == NULL) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    if (tc_ct_is_all_zero32(pin)) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    if (store->revoked_pin_count > KIRA_TRUST_MAX_REVOKED_PINS) {
        return KIRA_TRUST_ERR_MALFORMED;
    }
    if (tc_pin_in_list(store->revoked_pins, store->revoked_pin_count, pin)) {
        return KIRA_TRUST_OK;
    }
    if (store->revoked_pin_count >= KIRA_TRUST_MAX_REVOKED_PINS) {
        return KIRA_TRUST_ERR_STORE_FULL;
    }
    memcpy(store->revoked_pins[store->revoked_pin_count], pin, KIRA_TRUST_DIGEST_SIZE);
    store->revoked_pin_count += 1u;
    return KIRA_TRUST_OK;
}

int kira_trust_store_advance_epoch(kira_trust_store_t *store, uint32_t new_min_epoch) {
    if (store == NULL) {
        return KIRA_TRUST_ERR_INVALID_ARG;
    }
    if (new_min_epoch < store->min_revocation_epoch) {
        return KIRA_TRUST_ERR_ROLLBACK;
    }
    store->min_revocation_epoch = new_min_epoch;
    return KIRA_TRUST_OK;
}

/* ============================================================================
 * Certificate Pin Chain Verifier (chain[0] = leaf .. chain[len-1] = root)
 * ============================================================================ */

static int tc_subject_valid(const char subject[KIRA_TRUST_SUBJECT_MAX]) {
    if (subject[0] == '\0') {
        return 0;
    }
    for (size_t i = 0u; i < KIRA_TRUST_SUBJECT_MAX; i++) {
        if (subject[i] == '\0') {
            return 1;
        }
    }
    return 0;
}

static int tc_fail_verdict(kira_trust_verdict_t *out, int err, int failed_idx) {
    if (out != NULL) {
        out->err_code = (int32_t)err;
        out->failed_index = (int32_t)failed_idx;
    }
    return err;
}

int kira_trust_verify_chain(const kira_trust_store_t *store,
                            const kira_trust_cert_t *chain,
                            size_t chain_len,
                            uint16_t required_leaf_role,
                            uint64_t now_unix,
                            kira_trust_verdict_t *out_verdict) {
    if (out_verdict != NULL) {
        memset(out_verdict, 0, sizeof(*out_verdict));
        out_verdict->failed_index = -1;
    }
    if (store == NULL || chain == NULL) {
        return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_INVALID_ARG, -1);
    }
    if (store->root_pin_count > KIRA_TRUST_MAX_ROOT_PINS ||
        store->revoked_pin_count > KIRA_TRUST_MAX_REVOKED_PINS) {
        return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_MALFORMED, -1);
    }
    if (chain_len == 0u) {
        return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_CHAIN_EMPTY, -1);
    }
    if (chain_len > KIRA_TRUST_MAX_CHAIN_DEPTH) {
        return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_CHAIN_TOO_DEEP, -1);
    }

    int nv_rc = kira_trust_nv_verify_integrity(&store->nv_counter);
    if (nv_rc != KIRA_TRUST_OK) {
        return tc_fail_verdict(out_verdict, nv_rc, -1);
    }

    uint8_t spki_pins[KIRA_TRUST_MAX_CHAIN_DEPTH][KIRA_TRUST_DIGEST_SIZE];
    uint32_t min_epoch = UINT32_MAX;

    /* Pass 1: Structural checks, time window, revocation epoch, SPKI pins, loop check. */
    for (size_t i = 0u; i < chain_len; i++) {
        const kira_trust_cert_t *c = &chain[i];
        if (c->magic != KIRA_TRUST_CERT_MAGIC) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_BAD_MAGIC, (int)i);
        }
        if (c->version != KIRA_TRUST_CERT_VERSION) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_BAD_VERSION, (int)i);
        }
        if (!tc_subject_valid(c->subject) || c->not_before_unix > c->not_after_unix) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_MALFORMED, (int)i);
        }
        if (now_unix < c->not_before_unix) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_NOT_YET_VALID, (int)i);
        }
        if (now_unix > c->not_after_unix) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_EXPIRED, (int)i);
        }
        if (c->revocation_epoch < store->min_revocation_epoch) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_REVOKED_EPOCH, (int)i);
        }
        if (c->revocation_epoch < min_epoch) {
            min_epoch = c->revocation_epoch;
        }

        int pin_rc = kira_trust_compute_spki_pin(c->pubkey, spki_pins[i]);
        if (pin_rc != KIRA_TRUST_OK) {
            return tc_fail_verdict(out_verdict, pin_rc, (int)i);
        }
        if (tc_pin_in_list(store->revoked_pins, store->revoked_pin_count, spki_pins[i])) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_REVOKED_PIN, (int)i);
        }
        for (size_t j = 0u; j < i; j++) {
            if (kira_trust_ct_digest_eq(spki_pins[i], spki_pins[j])) {
                return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_LOOP_DETECTED, (int)i);
            }
        }
    }

    /* Pass 2: Strict monotonic security-version anti-rollback enforcement on leaf. */
    nv_rc = kira_trust_nv_check(&store->nv_counter, chain[0].security_version);
    if (nv_rc != KIRA_TRUST_OK) {
        return tc_fail_verdict(out_verdict, nv_rc, 0);
    }

    /* Pass 3: Role & path-length constraint enforcement. */
    if (required_leaf_role != KIRA_TRUST_ROLE_NONE &&
        (chain[0].roles & required_leaf_role) != required_leaf_role) {
        return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_ROLE_VIOLATION, 0);
    }
    if ((chain[chain_len - 1u].roles & KIRA_TRUST_ROLE_ROOT_CA) == 0u) {
        return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_ROLE_VIOLATION, (int)(chain_len - 1u));
    }
    for (size_t i = 1u; i < chain_len; i++) {
        if (i < chain_len - 1u && (chain[i].roles & KIRA_TRUST_ROLE_INTERMEDIATE) == 0u) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_ROLE_VIOLATION, (int)i);
        }
        size_t inter_below = i - 1u;
        if (inter_below > (size_t)chain[i].path_len_limit) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_ROLE_VIOLATION, (int)i);
        }
    }

    /* Pass 4: Root trust anchor pin check (constant-time scan). */
    if (!tc_pin_in_list(store->root_pins, store->root_pin_count, spki_pins[chain_len - 1u])) {
        return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_UNTRUSTED_ROOT, (int)(chain_len - 1u));
    }

    /* Pass 5: Issuer pin binding & cryptographic signature verification. */
    kira_trust_verify_fn verifier =
        (store->verify_sig != NULL) ? store->verify_sig : kira_trust_builtin_verify;

    for (size_t i = 0u; i < chain_len; i++) {
        size_t issuer_idx = (i + 1u < chain_len) ? (i + 1u) : i;
        if (!kira_trust_ct_digest_eq(chain[i].issuer_pin, spki_pins[issuer_idx])) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_PIN_MISMATCH, (int)i);
        }
        uint8_t transcript[KIRA_TRUST_TRANSCRIPT_LEN];
        int tr_rc = kira_trust_build_transcript(&chain[i], transcript);
        if (tr_rc != KIRA_TRUST_OK) {
            return tc_fail_verdict(out_verdict, tr_rc, (int)i);
        }
        if (verifier(chain[issuer_idx].pubkey, transcript, sizeof(transcript),
                     chain[i].signature) != 1) {
            return tc_fail_verdict(out_verdict, KIRA_TRUST_ERR_SIG_INVALID, (int)i);
        }
    }

    if (out_verdict != NULL) {
        out_verdict->err_code = KIRA_TRUST_OK;
        out_verdict->verified_depth = (uint32_t)chain_len;
        out_verdict->failed_index = -1;
        out_verdict->min_chain_epoch = min_epoch;
        out_verdict->leaf_security_version = chain[0].security_version;
        memcpy(out_verdict->leaf_spki_pin, spki_pins[0], KIRA_TRUST_DIGEST_SIZE);
        memcpy(out_verdict->root_spki_pin, spki_pins[chain_len - 1u], KIRA_TRUST_DIGEST_SIZE);
    }
    return KIRA_TRUST_OK;
}

int kira_trust_verify_and_promote(kira_trust_store_t *store,
                                  const kira_trust_cert_t *chain,
                                  size_t chain_len,
                                  uint16_t required_leaf_role,
                                  uint64_t now_unix,
                                  bool promote_nv,
                                  kira_trust_verdict_t *out_verdict) {
    int rc = kira_trust_verify_chain(store, chain, chain_len,
                                     required_leaf_role, now_unix, out_verdict);
    if (rc != KIRA_TRUST_OK) {
        return rc;
    }
    if (promote_nv) {
        int adv_rc = kira_trust_nv_advance(&store->nv_counter, chain[0].security_version);
        if (adv_rc != KIRA_TRUST_OK) {
            return tc_fail_verdict(out_verdict, adv_rc, 0);
        }
    }
    return KIRA_TRUST_OK;
}

/* ============================================================================
 * Self-Contained Deterministic Self-Test (0 B static .bss)
 * ============================================================================ */

static void tc_selftest_fill_cert(kira_trust_cert_t *cert,
                                  const char *subject,
                                  uint8_t key_seed,
                                  uint16_t roles,
                                  uint8_t path_len_limit,
                                  uint32_t rev_epoch,
                                  uint64_t sec_ver,
                                  uint64_t not_before,
                                  uint64_t not_after,
                                  const uint8_t issuer_pk[KIRA_TRUST_DIGEST_SIZE]) {
    memset(cert, 0, sizeof(*cert));
    cert->magic = KIRA_TRUST_CERT_MAGIC;
    cert->version = KIRA_TRUST_CERT_VERSION;
    cert->origin_os = KIRA_TRUST_ORIGIN_KIRAOS;
    cert->path_len_limit = path_len_limit;
    cert->roles = roles;
    cert->revocation_epoch = rev_epoch;
    cert->security_version = sec_ver;
    cert->not_before_unix = not_before;
    cert->not_after_unix = not_after;

    size_t slen = strlen(subject);
    if (slen >= KIRA_TRUST_SUBJECT_MAX) {
        slen = KIRA_TRUST_SUBJECT_MAX - 1u;
    }
    memcpy(cert->subject, subject, slen);
    cert->subject[slen] = '\0';

    for (size_t i = 0u; i < KIRA_TRUST_DIGEST_SIZE; i++) {
        cert->pubkey[i] = (uint8_t)(key_seed ^ (uint8_t)(i * 13u + 7u));
    }

    const uint8_t *signer_pk = (issuer_pk != NULL) ? issuer_pk : cert->pubkey;
    (void)kira_trust_compute_spki_pin(signer_pk, cert->issuer_pin);

    uint8_t tr[KIRA_TRUST_TRANSCRIPT_LEN];
    (void)kira_trust_build_transcript(cert, tr);
    (void)kira_trust_builtin_sign(signer_pk, tr, sizeof(tr), cert->signature);
}

int kira_trust_chain_selftest(void) {
    /* 1. Verify FIPS 180-4 SHA-256 against NIST "abc" vector. */
    static const uint8_t nist_abc[KIRA_TRUST_DIGEST_SIZE] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t digest[KIRA_TRUST_DIGEST_SIZE];
    kira_trust_sha256((const uint8_t *)"abc", 3u, digest);
    if (!kira_trust_ct_digest_eq(digest, nist_abc)) {
        return -1;
    }

    /* 2. Build a 3-node chain: leaf -> intermediate -> root. */
    kira_trust_cert_t chain[3];
    tc_selftest_fill_cert(&chain[2], "kira-root-ca", 0xA1u,
                          KIRA_TRUST_ROLE_ROOT_CA, 2u, 10u, 1u,
                          1700000000ULL, 1900000000ULL, NULL);
    tc_selftest_fill_cert(&chain[1], "kira-pkg-intermediate", 0xB2u,
                          KIRA_TRUST_ROLE_INTERMEDIATE, 0u, 10u, 1u,
                          1700000000ULL, 1900000000ULL, chain[2].pubkey);
    tc_selftest_fill_cert(&chain[0], "kira-pkg-release-leaf", 0xC3u,
                          KIRA_TRUST_ROLE_PKG_SIGNER, 0u, 12u,
                          KIRA_TRUST_VER_PACK(2u, 5u),
                          1700000000ULL, 1850000000ULL, chain[1].pubkey);

    uint8_t root_pin[KIRA_TRUST_DIGEST_SIZE];
    if (kira_trust_compute_spki_pin(chain[2].pubkey, root_pin) != KIRA_TRUST_OK) {
        return -2;
    }

    kira_trust_store_t store;
    if (kira_trust_store_init(&store, 10u, KIRA_TRUST_NV_INDEX_DEFAULT,
                              KIRA_TRUST_VER_PACK(2u, 4u), NULL) != KIRA_TRUST_OK) {
        return -3;
    }
    if (kira_trust_store_add_root_pin(&store, root_pin) != KIRA_TRUST_OK) {
        return -4;
    }

    /* 3. Valid chain verification & NV floor promotion. */
    kira_trust_verdict_t verdict;
    if (kira_trust_verify_and_promote(&store, chain, 3u,
                                      KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, true, &verdict) != KIRA_TRUST_OK) {
        return -5;
    }
    if (verdict.verified_depth != 3u ||
        store.nv_counter.nv_min_ver != KIRA_TRUST_VER_PACK(2u, 5u)) {
        return -6;
    }

    /* 4. Reject monotonic security-version rollback. */
    kira_trust_cert_t rolled_back[3];
    memcpy(rolled_back, chain, sizeof(chain));
    tc_selftest_fill_cert(&rolled_back[0], "kira-pkg-rollback", 0xC4u,
                          KIRA_TRUST_ROLE_PKG_SIGNER, 0u, 12u,
                          KIRA_TRUST_VER_PACK(2u, 4u),
                          1700000000ULL, 1850000000ULL, chain[1].pubkey);
    if (kira_trust_verify_chain(&store, rolled_back, 3u,
                                KIRA_TRUST_ROLE_PKG_SIGNER,
                                1750000000ULL, &verdict) != KIRA_TRUST_ERR_ROLLBACK) {
        return -7;
    }

    /* 5. Reject expired cert and revoked epoch. */
    if (kira_trust_verify_chain(&store, chain, 3u,
                                KIRA_TRUST_ROLE_PKG_SIGNER,
                                1860000000ULL, &verdict) != KIRA_TRUST_ERR_EXPIRED) {
        return -8;
    }
    if (kira_trust_store_advance_epoch(&store, 11u) != KIRA_TRUST_OK) {
        return -9;
    }
    if (kira_trust_verify_chain(&store, chain, 3u,
                                KIRA_TRUST_ROLE_PKG_SIGNER,
                                1750000000ULL, &verdict) != KIRA_TRUST_ERR_REVOKED_EPOCH) {
        return -10;
    }

    return 0;
}
