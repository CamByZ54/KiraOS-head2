#define _GNU_SOURCE

#include "kira_cap_delegate.h"

#include <limits.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>

/* ============================================================================
 * Self-contained FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256
 * ============================================================================ */

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t buf[64];
    size_t buf_len;
} kira_sha256_ctx_t;

static const uint32_t KIRA_SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

static void sha256_compress(kira_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = load_be32(block + (i * 4U));
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7U) ^ rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17U) ^ rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10);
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

    for (size_t i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + KIRA_SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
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

    secure_zero(w, sizeof(w));
}

static void sha256_init(kira_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->total_bytes = 0U;
    ctx->buf_len = 0U;
}

static void sha256_update(kira_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0U) {
        return;
    }
    if ((uint64_t)len > (UINT64_MAX - ctx->total_bytes)) {
        ctx->total_bytes = UINT64_MAX;
    } else {
        ctx->total_bytes += (uint64_t)len;
    }

    if (ctx->buf_len > 0U) {
        size_t need = 64U - ctx->buf_len;
        if (len < need) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, need);
        sha256_compress(ctx, ctx->buf);
        data += need;
        len -= need;
        ctx->buf_len = 0U;
    }

    while (len >= 64U) {
        sha256_compress(ctx, data);
        data += 64U;
        len -= 64U;
    }

    if (len > 0U) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static void sha256_final(kira_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t total_bits = ctx->total_bytes * 8U;

    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buf + ctx->buf_len, 0, 64U - ctx->buf_len);
        sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0U;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56U - ctx->buf_len);
    store_be64(ctx->buf + 56U, total_bits);
    sha256_compress(ctx, ctx->buf);

    for (size_t i = 0; i < 8U; ++i) {
        store_be32(out + (i * 4U), ctx->state[i]);
    }

    secure_zero(ctx, sizeof(*ctx));
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[32];
    kira_sha256_ctx_t ctx;

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64U) {
        sha256_init(&ctx);
        sha256_update(&ctx, key, key_len);
        sha256_final(&ctx, k_block);
    } else if (key_len > 0U) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0; i < 64U; ++i) {
        ipad[i] = k_block[i] ^ 0x36U;
        opad[i] = k_block[i] ^ 0x5cU;
    }

    sha256_init(&ctx);
    sha256_update(&ctx, ipad, sizeof(ipad));
    if (msg_len > 0U) {
        sha256_update(&ctx, msg, msg_len);
    }
    sha256_final(&ctx, inner_hash);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, sizeof(opad));
    sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    sha256_final(&ctx, out);

    secure_zero(k_block, sizeof(k_block));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    secure_zero(inner_hash, sizeof(inner_hash));
}

static int ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0U;
    for (size_t i = 0; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0U;
}

/* ============================================================================
 * Length-prefixed canonical token serialization
 *
 * Wire format (all integers big-endian, each field prefixed by uint32 length):
 *   [len=11] "KIRA-CAP-V1"
 *   [len=8]  session_epoch
 *   [len=8]  token_id
 *   [len=8]  exp_mono_ns
 *   [len=8]  tool_mask
 *   [len=4]  root_handle_id
 *   [len=4]  budget
 *   [len=1]  depth
 * Total = (4+11) + 4*(4+8) + 2*(4+4) + (4+1) = 15 + 48 + 16 + 5 = 84 bytes
 * ============================================================================ */

#define KIRA_CAP_DOMAIN_TAG "KIRA-CAP-V1"
#define KIRA_CAP_DOMAIN_LEN 11U
#define KIRA_CAP_SERIAL_LEN 84U

static size_t append_lp_bytes(uint8_t *dst, size_t cap, size_t off,
                              const uint8_t *src, uint32_t len) {
    if (off > cap || (cap - off) < 4U || (cap - off - 4U) < (size_t)len) {
        return cap;
    }
    store_be32(dst + off, len);
    off += 4U;
    memcpy(dst + off, src, len);
    return off + len;
}

static size_t append_lp_u64(uint8_t *dst, size_t cap, size_t off, uint64_t val) {
    uint8_t tmp[8];
    store_be64(tmp, val);
    return append_lp_bytes(dst, cap, off, tmp, 8U);
}

static size_t append_lp_u32(uint8_t *dst, size_t cap, size_t off, uint32_t val) {
    uint8_t tmp[4];
    store_be32(tmp, val);
    return append_lp_bytes(dst, cap, off, tmp, 4U);
}

static size_t append_lp_u8(uint8_t *dst, size_t cap, size_t off, uint8_t val) {
    return append_lp_bytes(dst, cap, off, &val, 1U);
}

static void compute_tok_mac(const kira_cap_tok_t *tok, const uint8_t key[32], uint8_t mac_out[32]) {
    uint8_t buf[KIRA_CAP_SERIAL_LEN];
    size_t off = 0U;

    off = append_lp_bytes(buf, sizeof(buf), off,
                          (const uint8_t *)KIRA_CAP_DOMAIN_TAG, KIRA_CAP_DOMAIN_LEN);
    off = append_lp_u64(buf, sizeof(buf), off, tok->session_epoch);
    off = append_lp_u64(buf, sizeof(buf), off, tok->token_id);
    off = append_lp_u64(buf, sizeof(buf), off, tok->exp_mono_ns);
    off = append_lp_u64(buf, sizeof(buf), off, tok->tool_mask);
    off = append_lp_u32(buf, sizeof(buf), off, tok->root_handle_id);
    off = append_lp_u32(buf, sizeof(buf), off, tok->budget);
    off = append_lp_u8(buf, sizeof(buf), off, tok->depth);

    hmac_sha256(key, 32U, buf, off, mac_out);
    secure_zero(buf, sizeof(buf));
}

static int cap_exp_is_valid(uint64_t exp_mono_ns) {
    return exp_mono_ns != 0U && exp_mono_ns != UINT64_MAX;
}

static int cap_add_ttl_checked(uint64_t now_mono_ns, uint64_t ttl_ns, uint64_t *exp_out) {
    if (!exp_out || ttl_ns == 0U) {
        return KIRA_CAP_ERR_EXPIRED;
    }
    if (ttl_ns >= (UINT64_MAX - now_mono_ns)) {
        return KIRA_CAP_ERR_ESCALATION;
    }
    *exp_out = now_mono_ns + ttl_ns;
    return KIRA_CAP_OK;
}

/* ============================================================================
 * Atomic ledger lock (pure C11 stdatomic, no external pthread link dependency)
 * ============================================================================ */

static atomic_flag g_ledger_lock = ATOMIC_FLAG_INIT;

static void ledger_lock(void) {
    while (atomic_flag_test_and_set_explicit(&g_ledger_lock, memory_order_acquire)) {
        /* spin */
    }
}

static void ledger_unlock(void) {
    atomic_flag_clear_explicit(&g_ledger_lock, memory_order_release);
}

/* ============================================================================
 * Public API
 * ============================================================================ */

void kira_cap_ledger_init(kira_cap_ledger_t *ledger) {
    if (!ledger) {
        return;
    }
    ledger_lock();
    memset(ledger, 0, sizeof(*ledger));
    ledger_unlock();
}

int kira_cap_sign(kira_cap_tok_t *tok, const uint8_t key[32]) {
    if (!tok || !key) {
        return KIRA_CAP_ERR_INVAL;
    }
    compute_tok_mac(tok, key, tok->mac);
    return KIRA_CAP_OK;
}

int kira_cap_delegate_child(kira_cap_ledger_t *ledger,
                            const kira_cap_tok_t *parent,
                            uint64_t child_token_id,
                            uint64_t child_tool_mask,
                            uint32_t child_budget,
                            uint64_t child_exp_ns,
                            const uint8_t key[32],
                            kira_cap_tok_t *child_out) {
    if (child_out && child_out != parent) {
        memset(child_out, 0, sizeof(*child_out));
    }
    if (!ledger || !parent || !key || !child_out) {
        return KIRA_CAP_ERR_INVAL;
    }
    if (parent->root_handle_id == 0U ||
        parent->token_id == 0U ||
        child_token_id == 0U ||
        child_token_id == parent->token_id) {
        return KIRA_CAP_ERR_INVAL;
    }

    /* Verify parent authenticity before delegating */
    uint8_t expected_mac[32];
    compute_tok_mac(parent, key, expected_mac);
    int mac_ok = ct_memeq(expected_mac, parent->mac, sizeof(expected_mac));
    secure_zero(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        return KIRA_CAP_ERR_MAC;
    }

    /* Enforce depth bound */
    if (parent->depth >= KIRA_CAP_MAX_DEPTH) {
        return KIRA_CAP_ERR_DEPTH;
    }

    /* Fail closed on expired or overflowed parent expiry */
    if (!cap_exp_is_valid(parent->exp_mono_ns)) {
        return KIRA_CAP_ERR_EXPIRED;
    }

    /* Enforce strict monotonic attenuation */
    if ((child_tool_mask & ~parent->tool_mask) != 0U) {
        return KIRA_CAP_ERR_ESCALATION;
    }
    if (child_budget > parent->budget) {
        return KIRA_CAP_ERR_ESCALATION;
    }
    if (child_exp_ns > parent->exp_mono_ns) {
        return KIRA_CAP_ERR_ESCALATION;
    }
    if (!cap_exp_is_valid(child_exp_ns)) {
        return KIRA_CAP_ERR_EXPIRED;
    }

    /* Zero-budget parent cannot delegate */
    if (parent->budget == 0U) {
        return KIRA_CAP_ERR_BUDGET;
    }

    /* Atomic parent ledger debit (anti-amplification) */
    int rc = KIRA_CAP_ERR_LEDGER_FULL;
    ledger_lock();

    int found_idx = -1;
    int free_idx = -1;
    int child_collision = 0;
    for (int i = 0; i < KIRA_CAP_LEDGER_SLOTS; ++i) {
        if (ledger->slots[i].active) {
            if (ledger->slots[i].session_epoch == parent->session_epoch) {
                if (ledger->slots[i].token_id == parent->token_id && found_idx < 0) {
                    found_idx = i;
                }
                if (ledger->slots[i].token_id == child_token_id) {
                    child_collision = 1;
                }
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }

    if (child_collision) {
        /* Reject reuse of an existing or exhausted child token_id in the same epoch */
        rc = KIRA_CAP_ERR_INVAL;
    } else if (found_idx >= 0) {
        if (ledger->slots[found_idx].remaining > parent->budget) {
            rc = KIRA_CAP_ERR_ESCALATION;
        } else if (ledger->slots[found_idx].remaining == 0U ||
                   ledger->slots[found_idx].remaining < child_budget) {
            rc = KIRA_CAP_ERR_BUDGET;
        } else {
            ledger->slots[found_idx].remaining -= child_budget;
            rc = KIRA_CAP_OK;
        }
    } else if (free_idx >= 0) {
        if (parent->budget < child_budget) {
            rc = KIRA_CAP_ERR_BUDGET;
        } else {
            ledger->slots[free_idx].session_epoch = parent->session_epoch;
            ledger->slots[free_idx].token_id = parent->token_id;
            ledger->slots[free_idx].remaining = parent->budget - child_budget;
            ledger->slots[free_idx].active = 1U;
            rc = KIRA_CAP_OK;
        }
    } else {
        /* Fail closed: never evict exhausted slots */
        rc = KIRA_CAP_ERR_LEDGER_FULL;
    }

    ledger_unlock();

    if (rc != KIRA_CAP_OK) {
        return rc;
    }

    /* Construct into temporary struct to remain safe if child_out == parent */
    kira_cap_tok_t child;
    memset(&child, 0, sizeof(child));
    child.session_epoch = parent->session_epoch;
    child.token_id = child_token_id;
    child.exp_mono_ns = child_exp_ns;
    child.tool_mask = child_tool_mask;
    child.root_handle_id = parent->root_handle_id;
    child.budget = child_budget;
    child.depth = (uint8_t)(parent->depth + 1U);

    compute_tok_mac(&child, key, child.mac);
    *child_out = child;
    secure_zero(&child, sizeof(child));
    return KIRA_CAP_OK;
}

int kira_cap_verify_consume(kira_cap_ledger_t *ledger,
                            const kira_cap_tok_t *tok,
                            uint64_t now_mono_ns,
                            uint64_t required_tool_bit,
                            const uint8_t key[32]) {
    if (!ledger || !tok || !key) {
        return KIRA_CAP_ERR_INVAL;
    }
    if (tok->root_handle_id == 0U || tok->token_id == 0U) {
        return KIRA_CAP_ERR_INVAL;
    }

    /* Constant-time MAC verification */
    uint8_t expected_mac[32];
    compute_tok_mac(tok, key, expected_mac);
    int mac_ok = ct_memeq(expected_mac, tok->mac, sizeof(expected_mac));
    secure_zero(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        return KIRA_CAP_ERR_MAC;
    }

    /* Depth bound check */
    if (tok->depth > KIRA_CAP_MAX_DEPTH) {
        return KIRA_CAP_ERR_DEPTH;
    }

    /* Expiry check (fail closed on zero/overflowed expiry or now >= exp_mono_ns) */
    if (!cap_exp_is_valid(tok->exp_mono_ns) || now_mono_ns >= tok->exp_mono_ns) {
        return KIRA_CAP_ERR_EXPIRED;
    }

    /* Tool capability bit check */
    if (required_tool_bit == 0U || (tok->tool_mask & required_tool_bit) != required_tool_bit) {
        return KIRA_CAP_ERR_TOOL;
    }

    /* Zero-budget tokens cannot be consumed */
    if (tok->budget == 0U) {
        return KIRA_CAP_ERR_BUDGET;
    }

    /* Atomic server-side (session_epoch, token_id) budget burn */
    int rc = KIRA_CAP_ERR_LEDGER_FULL;
    ledger_lock();

    int found_idx = -1;
    int free_idx = -1;
    for (int i = 0; i < KIRA_CAP_LEDGER_SLOTS; ++i) {
        if (ledger->slots[i].active) {
            if (ledger->slots[i].session_epoch == tok->session_epoch &&
                ledger->slots[i].token_id == tok->token_id) {
                found_idx = i;
                break;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }

    if (found_idx >= 0) {
        if (ledger->slots[found_idx].remaining > tok->budget) {
            rc = KIRA_CAP_ERR_ESCALATION;
        } else if (ledger->slots[found_idx].remaining == 0U) {
            rc = KIRA_CAP_ERR_BUDGET;
        } else {
            ledger->slots[found_idx].remaining -= 1U;
            rc = KIRA_CAP_OK;
        }
    } else if (free_idx >= 0) {
        ledger->slots[free_idx].session_epoch = tok->session_epoch;
        ledger->slots[free_idx].token_id = tok->token_id;
        ledger->slots[free_idx].remaining = tok->budget - 1U;
        ledger->slots[free_idx].active = 1U;
        rc = KIRA_CAP_OK;
    } else {
        /* Fail closed: never evict exhausted slots */
        rc = KIRA_CAP_ERR_LEDGER_FULL;
    }

    ledger_unlock();
    return rc;
}

int kira_cap_delegate_w29_selftest(void) {
    static const uint8_t key[32] = {
        0x29, 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76,
        0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe,
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x80, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7
    };
    const uint64_t tool_read = (1ULL << 0);
    const uint64_t tool_write = (1ULL << 1);

    /* Guard timestamp + TTL addition against uint64_t wraparound */
    uint64_t checked_exp = 0U;
    if (cap_add_ttl_checked(UINT64_MAX - 10ULL, 10ULL, &checked_exp) != KIRA_CAP_ERR_ESCALATION) {
        return -10;
    }
    if (cap_add_ttl_checked(500000ULL, 400000ULL, &checked_exp) != KIRA_CAP_OK ||
        checked_exp != 900000ULL) {
        return -11;
    }

    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    kira_cap_tok_t parent;
    memset(&parent, 0, sizeof(parent));
    parent.session_epoch = 29ULL;
    parent.token_id = 9000ULL;
    parent.exp_mono_ns = 1000000ULL;
    parent.tool_mask = tool_read | tool_write;
    parent.root_handle_id = 42U;
    parent.budget = 5U;
    parent.depth = 0U;
    if (kira_cap_sign(&parent, key) != KIRA_CAP_OK) {
        return -1;
    }

    kira_cap_tok_t child1;
    kira_cap_tok_t child2;
    memset(&child1, 0, sizeof(child1));
    memset(&child2, 0, sizeof(child2));

    /* NULL ledger rejected */
    if (kira_cap_delegate_child(NULL, &parent, 9001ULL, tool_read,
                                1U, checked_exp, key, &child1) != KIRA_CAP_ERR_INVAL) {
        return -2;
    }

    /* child_token_id == parent->token_id rejected */
    if (kira_cap_delegate_child(&ledger, &parent, parent.token_id, tool_read,
                                1U, checked_exp, key, &child1) != KIRA_CAP_ERR_INVAL) {
        return -3;
    }

    /* NULL root handle rejected */
    kira_cap_tok_t bad_handle = parent;
    bad_handle.root_handle_id = 0U;
    if (kira_cap_sign(&bad_handle, key) != KIRA_CAP_OK ||
        kira_cap_delegate_child(&ledger, &bad_handle, 9010ULL, tool_read,
                                1U, checked_exp, key, &child1) != KIRA_CAP_ERR_INVAL) {
        return -12;
    }

    /* Overflowed parent expiry rejected */
    kira_cap_tok_t bad_exp = parent;
    bad_exp.exp_mono_ns = UINT64_MAX;
    if (kira_cap_sign(&bad_exp, key) != KIRA_CAP_OK ||
        kira_cap_delegate_child(&ledger, &bad_exp, 9011ULL, tool_read,
                                1U, checked_exp, key, &child1) != KIRA_CAP_ERR_EXPIRED) {
        return -13;
    }

    /* Parent budget=5 delegates child1(budget=3) -> KIRA_CAP_OK */
    if (kira_cap_delegate_child(&ledger, &parent, 9001ULL, tool_read,
                                3U, checked_exp, key, &child1) != KIRA_CAP_OK) {
        return -4;
    }

    /* child2(budget=3) -> KIRA_CAP_ERR_BUDGET (anti-amplification) */
    if (kira_cap_delegate_child(&ledger, &parent, 9002ULL, tool_read,
                                3U, checked_exp, key, &child2) != KIRA_CAP_ERR_BUDGET) {
        return -5;
    }

    /* child2(budget=2) -> KIRA_CAP_OK */
    if (kira_cap_delegate_child(&ledger, &parent, 9002ULL, tool_read,
                                2U, checked_exp, key, &child2) != KIRA_CAP_OK) {
        return -6;
    }

    /* Exhausted parent cannot delegate even zero-budget children */
    if (kira_cap_delegate_child(&ledger, &parent, 9003ULL, tool_read,
                                0U, checked_exp, key, &child2) != KIRA_CAP_ERR_BUDGET) {
        return -14;
    }

    /* Subsequent parent verify_consume -> KIRA_CAP_ERR_BUDGET */
    if (kira_cap_verify_consume(&ledger, &parent, 500000ULL, tool_read, key) != KIRA_CAP_ERR_BUDGET) {
        return -7;
    }

    /* Consume child1 once to register its ledger slot, then reject duplicate child_token_id reuse */
    if (kira_cap_verify_consume(&ledger, &child1, 500000ULL, tool_read, key) != KIRA_CAP_OK) {
        return -15;
    }
    if (kira_cap_delegate_child(&ledger, &child2, child1.token_id, tool_read,
                                1U, checked_exp, key, &child2) != KIRA_CAP_ERR_INVAL) {
        return -16;
    }

    return KIRA_CAP_OK;
}

int kira_cap_delegate_attenuate_check(uint64_t parent_mask,
                                      uint64_t child_mask,
                                      uint64_t now_ms,
                                      uint64_t expiry_ms,
                                      int revoked) {
    if (revoked != 0) {
        return KIRA_CAP_ERR_REVOKED;
    }
    if (child_mask == 0U) {
        return KIRA_CAP_ERR_INVAL;
    }
    if ((child_mask & ~parent_mask) != 0U) {
        return KIRA_CAP_ERR_ESCALATION;
    }
    if (expiry_ms <= now_ms) {
        return KIRA_CAP_ERR_EXPIRED;
    }
    if ((expiry_ms - now_ms) > KIRA_CAP_MAX_DELEGATE_TTL_MS) {
        return KIRA_CAP_ERR_ESCALATION;
    }
    return KIRA_CAP_OK;
}

int kira_cap_delegate_attenuate_selftest(void) {
    const uint64_t parent_mask = (1ULL << 0) | (1ULL << 2) | (1ULL << 5);
    const uint64_t child_subset = (1ULL << 0) | (1ULL << 5);
    const uint64_t child_escalated = (1ULL << 0) | (1ULL << 1);
    const uint64_t now_ms = 1000000ULL;

    /* Valid strict subset within 24h cap */
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          now_ms, now_ms + 60000ULL, 0) != KIRA_CAP_OK) {
        return -1;
    }

    /* Valid exact-mask delegation at exact 24h TTL boundary */
    if (kira_cap_delegate_attenuate_check(parent_mask, parent_mask,
                                          now_ms, now_ms + KIRA_CAP_MAX_DELEGATE_TTL_MS, 0) != KIRA_CAP_OK) {
        return -2;
    }

    /* Valid 1ms TTL */
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          now_ms, now_ms + 1ULL, 0) != KIRA_CAP_OK) {
        return -3;
    }

    /* Revoked token rejected */
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          now_ms, now_ms + 60000ULL, 1) != KIRA_CAP_ERR_REVOKED) {
        return -4;
    }
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          now_ms, now_ms + 60000ULL, -1) != KIRA_CAP_ERR_REVOKED) {
        return -5;
    }

    /* Empty child mask rejected */
    if (kira_cap_delegate_attenuate_check(parent_mask, 0ULL,
                                          now_ms, now_ms + 60000ULL, 0) != KIRA_CAP_ERR_INVAL) {
        return -6;
    }

    /* Privilege escalation beyond parent mask rejected */
    if (kira_cap_delegate_attenuate_check(parent_mask, child_escalated,
                                          now_ms, now_ms + 60000ULL, 0) != KIRA_CAP_ERR_ESCALATION) {
        return -7;
    }
    if (kira_cap_delegate_attenuate_check(0ULL, child_subset,
                                          now_ms, now_ms + 60000ULL, 0) != KIRA_CAP_ERR_ESCALATION) {
        return -8;
    }

    /* Expired or non-future expiry rejected */
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          now_ms, now_ms, 0) != KIRA_CAP_ERR_EXPIRED) {
        return -9;
    }
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          now_ms, now_ms - 1ULL, 0) != KIRA_CAP_ERR_EXPIRED) {
        return -10;
    }

    /* TTL exceeding 24h cap rejected */
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          now_ms, now_ms + KIRA_CAP_MAX_DELEGATE_TTL_MS + 1ULL, 0) != KIRA_CAP_ERR_ESCALATION) {
        return -11;
    }

    /* High uint64_t timestamp boundary without wraparound */
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          UINT64_MAX - KIRA_CAP_MAX_DELEGATE_TTL_MS,
                                          UINT64_MAX, 0) != KIRA_CAP_OK) {
        return -12;
    }
    if (kira_cap_delegate_attenuate_check(parent_mask, child_subset,
                                          UINT64_MAX - KIRA_CAP_MAX_DELEGATE_TTL_MS - 1ULL,
                                          UINT64_MAX, 0) != KIRA_CAP_ERR_ESCALATION) {
        return -13;
    }

    return KIRA_CAP_OK;
}
