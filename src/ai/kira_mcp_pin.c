#include "kira_mcp_pin.h"

#include <string.h>

#define KIRA_MCP_CAP_ALL_MASK \
    (KIRA_MCP_CAP_READ | KIRA_MCP_CAP_WRITE | KIRA_MCP_CAP_EXEC | \
     KIRA_MCP_CAP_NET | KIRA_MCP_CAP_ADMIN)

#define KIRA_MCP_PIN_FIELD_MAX 65536u

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

typedef struct {
    uint32_t st[8];
    uint8_t  buf[64];
    size_t   buf_len;
    uint64_t total_len;
} pin_sha256_t;

static void auth_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

static bool ct_digest_eq32(const uint8_t a[32], const uint8_t b[32]) {
    if (a == NULL || b == NULL) {
        return false;
    }
    const volatile uint8_t *va = (const volatile uint8_t *)a;
    const volatile uint8_t *vb = (const volatile uint8_t *)b;
    volatile uint8_t diff = 0u;
    for (size_t i = 0u; i < 32u; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(va[i] ^ vb[i]));
    }
    return diff == 0u;
}

static bool ct_is_all_zero32(const uint8_t buf[32]) {
    if (buf == NULL) {
        return true;
    }
    const volatile uint8_t *vp = (const volatile uint8_t *)buf;
    volatile uint8_t acc = 0u;
    for (size_t i = 0u; i < 32u; ++i) {
        acc = (uint8_t)(acc | vp[i]);
    }
    return acc == 0u;
}

static void sat_inc_u32(uint32_t *counter) {
    if (*counter < UINT32_MAX) {
        (*counter)++;
    }
}

static void pin_sha256_block(uint32_t st[8], const uint8_t blk[64]) {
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
    auth_secure_zero(w, sizeof(w));
}

static void pin_sha256_init(pin_sha256_t *ctx) {
    ctx->st[0] = 0x6a09e667u; ctx->st[1] = 0xbb67ae85u;
    ctx->st[2] = 0x3c6ef372u; ctx->st[3] = 0xa54ff53au;
    ctx->st[4] = 0x510e527fu; ctx->st[5] = 0x9b05688cu;
    ctx->st[6] = 0x1f83d9abu; ctx->st[7] = 0x5be0cd19u;
    ctx->buf_len = 0u;
    ctx->total_len = 0u;
}

static void pin_sha256_update(pin_sha256_t *ctx, const uint8_t *data, size_t len) {
    if (ctx == NULL || data == NULL || len == 0u || ctx->buf_len >= 64u) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t off = 0u;
    if (ctx->buf_len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) { take = len; }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64u) {
            pin_sha256_block(ctx->st, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (len - off >= 64u) {
        pin_sha256_block(ctx->st, data + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static void pin_sha256_final(pin_sha256_t *ctx, uint8_t out[32]) {
    uint8_t pad = 0x80u;
    uint64_t bits = ctx->total_len * 8u;
    pin_sha256_update(ctx, &pad, 1u);
    uint8_t zero = 0u;
    while (ctx->buf_len != 56u) {
        pin_sha256_update(ctx, &zero, 1u);
    }
    uint8_t len_be[8];
    for (uint32_t i = 0u; i < 8u; ++i) {
        len_be[7u - i] = (uint8_t)(bits >> (i * 8u));
    }
    pin_sha256_update(ctx, len_be, 8u);
    for (uint32_t i = 0u; i < 8u; ++i) {
        out[i * 4u]      = (uint8_t)(ctx->st[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(ctx->st[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(ctx->st[i] >> 8);
        out[i * 4u + 3u] = (uint8_t)(ctx->st[i]);
    }
}

static void hash_field_lp(pin_sha256_t *ctx, const char *s, size_t len) {
    uint64_t len64 = (uint64_t)len;
    uint8_t len_be[8];
    for (uint32_t i = 0u; i < 8u; ++i) {
        len_be[7u - i] = (uint8_t)(len64 >> (i * 8u));
    }
    pin_sha256_update(ctx, len_be, sizeof(len_be));
    pin_sha256_update(ctx, (const uint8_t *)s, len);
}

static void hash_manifest(const char *server_id, size_t srv_len,
                          const char *tool_name, size_t name_len,
                          const char *schema_json, size_t schema_len,
                          const char *description, size_t desc_len,
                          uint8_t out[32]) {
    static const uint8_t domain_tag[16] = {
        'K','I','R','A','-','M','C','P','-','P','I','N','-','V','2','\0'
    };
    pin_sha256_t ctx;
    pin_sha256_init(&ctx);
    pin_sha256_update(&ctx, domain_tag, sizeof(domain_tag));
    hash_field_lp(&ctx, server_id, srv_len);
    hash_field_lp(&ctx, tool_name, name_len);
    hash_field_lp(&ctx, schema_json, schema_len);
    hash_field_lp(&ctx, description, desc_len);
    pin_sha256_final(&ctx, out);
    auth_secure_zero(&ctx, sizeof(ctx));
}

void kira_mcp_pin_init(kira_mcp_pin_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

void kira_mcp_pin_clear(kira_mcp_pin_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    auth_secure_zero(tbl, sizeof(*tbl));
}

static size_t bounded_strnlen(const char *s, size_t max_len) {
    if (s == NULL) {
        return 0u;
    }
    size_t n = 0u;
    while (n < max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

static bool valid_id(const char *s, size_t max_len, size_t *out_len) {
    if (s == NULL || max_len == 0u) {
        return false;
    }
    size_t n = 0u;
    unsigned char prev = 0u;
    while (n < max_len && s[n] != '\0') {
        unsigned char c = (unsigned char)s[n];
        /* Reject C0/C1 control chars, whitespace, DEL, non-ASCII, and path separators */
        if (c <= 0x20u || c >= 0x7Fu || c == '/' || c == '\\') {
            return false;
        }
        /* Reject leading dot and consecutive dot segments */
        if (c == '.' && (n == 0u || prev == '.')) {
            return false;
        }
        prev = c;
        ++n;
    }
    if (n == 0u || n >= max_len || prev == '.') {
        return false;
    }
    if (out_len != NULL) {
        *out_len = n;
    }
    return true;
}

static bool entry_str_eq(const char *stored, size_t stored_cap, const char *input) {
    size_t stored_len = bounded_strnlen(stored, stored_cap);
    if (stored_len == 0u || stored_len >= stored_cap) {
        return false;
    }
    size_t input_len = bounded_strnlen(input, stored_cap);
    if (stored_len != input_len) {
        return false;
    }
    return memcmp(stored, input, stored_len) == 0;
}

static bool entry_is_well_formed(const kira_mcp_pin_entry_t *e) {
    if (e == NULL) {
        return false;
    }
    return valid_id(e->server_id, KIRA_MCP_PIN_SERVER_MAX, NULL) &&
           valid_id(e->tool_name, KIRA_MCP_PIN_NAME_MAX, NULL) &&
           !ct_is_all_zero32(e->manifest_sha256);
}

static bool pin_table_validate_integrity(const kira_mcp_pin_table_t *tbl) {
    if (tbl == NULL || tbl->count > KIRA_MCP_PIN_MAX_TOOLS) {
        return false;
    }
    uint32_t active_seen = 0u;
    for (uint32_t i = 0u; i < KIRA_MCP_PIN_MAX_TOOLS; ++i) {
        if (!tbl->entries[i].active) {
            continue;
        }
        ++active_seen;
        if (!entry_is_well_formed(&tbl->entries[i])) {
            return false;
        }
        /* Fail closed if tampered table contains duplicate active tool_name */
        for (uint32_t j = i + 1u; j < KIRA_MCP_PIN_MAX_TOOLS; ++j) {
            if (tbl->entries[j].active &&
                entry_str_eq(tbl->entries[i].tool_name, KIRA_MCP_PIN_NAME_MAX,
                             tbl->entries[j].tool_name)) {
                return false;
            }
        }
    }
    return active_seen == tbl->count;
}

kira_mcp_pin_err_t kira_mcp_pin_register(kira_mcp_pin_table_t *tbl,
                                         const char *server_id,
                                         const char *tool_name,
                                         const char *schema_json,
                                         const char *description) {
    size_t srv_len = 0u;
    size_t name_len = 0u;
    if (tbl == NULL || schema_json == NULL || description == NULL ||
        !valid_id(server_id, KIRA_MCP_PIN_SERVER_MAX, &srv_len) ||
        !valid_id(tool_name, KIRA_MCP_PIN_NAME_MAX, &name_len)) {
        return KIRA_MCP_PIN_ERR_INVALID;
    }
    size_t schema_len = bounded_strnlen(schema_json, KIRA_MCP_PIN_FIELD_MAX);
    size_t desc_len = bounded_strnlen(description, KIRA_MCP_PIN_FIELD_MAX);
    if (schema_len == 0u || schema_len >= KIRA_MCP_PIN_FIELD_MAX ||
        desc_len == 0u || desc_len >= KIRA_MCP_PIN_FIELD_MAX) {
        return KIRA_MCP_PIN_ERR_INVALID;
    }
    if (!pin_table_validate_integrity(tbl)) {
        return KIRA_MCP_PIN_ERR_INVALID;
    }

    uint8_t digest[32];
    hash_manifest(server_id, srv_len, tool_name, name_len,
                  schema_json, schema_len, description, desc_len, digest);

    for (uint32_t i = 0u; i < KIRA_MCP_PIN_MAX_TOOLS; ++i) {
        if (!tbl->entries[i].active) {
            continue;
        }
        if (entry_str_eq(tbl->entries[i].tool_name, KIRA_MCP_PIN_NAME_MAX, tool_name)) {
            if (!entry_str_eq(tbl->entries[i].server_id, KIRA_MCP_PIN_SERVER_MAX, server_id)) {
                sat_inc_u32(&tbl->blocked_shadowing);
                auth_secure_zero(digest, sizeof(digest));
                return KIRA_MCP_PIN_ERR_SHADOWING;
            }
            if (!ct_digest_eq32(tbl->entries[i].manifest_sha256, digest)) {
                sat_inc_u32(&tbl->blocked_rug_pulls);
                auth_secure_zero(digest, sizeof(digest));
                return KIRA_MCP_PIN_ERR_RUG_PULL;
            }
            auth_secure_zero(digest, sizeof(digest));
            return KIRA_MCP_PIN_OK;
        }
    }
    if (tbl->count >= KIRA_MCP_PIN_MAX_TOOLS) {
        auth_secure_zero(digest, sizeof(digest));
        return KIRA_MCP_PIN_ERR_FULL;
    }
    for (uint32_t i = 0u; i < KIRA_MCP_PIN_MAX_TOOLS; ++i) {
        if (!tbl->entries[i].active) {
            kira_mcp_pin_entry_t *e = &tbl->entries[i];
            memset(e, 0, sizeof(*e));
            memcpy(e->server_id, server_id, srv_len + 1u);
            memcpy(e->tool_name, tool_name, name_len + 1u);
            memcpy(e->manifest_sha256, digest, 32u);
            e->active = true;
            sat_inc_u32(&tbl->count);
            auth_secure_zero(digest, sizeof(digest));
            return KIRA_MCP_PIN_OK;
        }
    }
    auth_secure_zero(digest, sizeof(digest));
    return KIRA_MCP_PIN_ERR_FULL;
}

kira_mcp_pin_err_t kira_mcp_pin_verify(kira_mcp_pin_table_t *tbl,
                                       const char *server_id,
                                       const char *tool_name,
                                       const char *schema_json,
                                       const char *description) {
    size_t srv_len = 0u;
    size_t name_len = 0u;
    if (tbl == NULL || schema_json == NULL || description == NULL ||
        !valid_id(server_id, KIRA_MCP_PIN_SERVER_MAX, &srv_len) ||
        !valid_id(tool_name, KIRA_MCP_PIN_NAME_MAX, &name_len)) {
        return KIRA_MCP_PIN_ERR_INVALID;
    }
    size_t schema_len = bounded_strnlen(schema_json, KIRA_MCP_PIN_FIELD_MAX);
    size_t desc_len = bounded_strnlen(description, KIRA_MCP_PIN_FIELD_MAX);
    if (schema_len == 0u || schema_len >= KIRA_MCP_PIN_FIELD_MAX ||
        desc_len == 0u || desc_len >= KIRA_MCP_PIN_FIELD_MAX) {
        return KIRA_MCP_PIN_ERR_INVALID;
    }
    if (!pin_table_validate_integrity(tbl)) {
        return KIRA_MCP_PIN_ERR_INVALID;
    }

    uint8_t digest[32];
    hash_manifest(server_id, srv_len, tool_name, name_len,
                  schema_json, schema_len, description, desc_len, digest);

    for (uint32_t i = 0u; i < KIRA_MCP_PIN_MAX_TOOLS; ++i) {
        if (!tbl->entries[i].active) {
            continue;
        }
        if (entry_str_eq(tbl->entries[i].tool_name, KIRA_MCP_PIN_NAME_MAX, tool_name)) {
            if (!entry_str_eq(tbl->entries[i].server_id, KIRA_MCP_PIN_SERVER_MAX, server_id)) {
                sat_inc_u32(&tbl->blocked_shadowing);
                auth_secure_zero(digest, sizeof(digest));
                return KIRA_MCP_PIN_ERR_SHADOWING;
            }
            if (!ct_digest_eq32(tbl->entries[i].manifest_sha256, digest)) {
                sat_inc_u32(&tbl->blocked_rug_pulls);
                auth_secure_zero(digest, sizeof(digest));
                return KIRA_MCP_PIN_ERR_RUG_PULL;
            }
            auth_secure_zero(digest, sizeof(digest));
            return KIRA_MCP_PIN_OK;
        }
    }
    auth_secure_zero(digest, sizeof(digest));
    return KIRA_MCP_PIN_ERR_NOT_FOUND;
}

int kira_mcp_pin_selftest(void) {
    kira_mcp_pin_table_t tbl;
    kira_mcp_pin_init(&tbl);
    /* NULL, empty, control-char, whitespace, and path-traversal IDs must fail closed */
    if (kira_mcp_pin_register(&tbl, "local.fs", NULL, "{\"p\":\"s\"}", "Desc") != KIRA_MCP_PIN_ERR_INVALID) {
        return -14;
    }
    if (kira_mcp_pin_register(&tbl, "local.fs", "", "{\"p\":\"s\"}", "Desc") != KIRA_MCP_PIN_ERR_INVALID) {
        return -15;
    }
    if (kira_mcp_pin_register(&tbl, "local.fs", "bad\x01tool", "{\"p\":\"s\"}", "Desc") != KIRA_MCP_PIN_ERR_INVALID) {
        return -16;
    }
    if (kira_mcp_pin_register(&tbl, "local.fs", "bad tool", "{\"p\":\"s\"}", "Desc") != KIRA_MCP_PIN_ERR_INVALID) {
        return -17;
    }
    if (kira_mcp_pin_register(&tbl, "local.fs", "../escape", "{\"p\":\"s\"}", "Desc") != KIRA_MCP_PIN_ERR_INVALID) {
        return -21;
    }
    /* Empty schema/description pins must fail closed */
    if (kira_mcp_pin_register(&tbl, "local.fs", "read_file", "", "Read file") != KIRA_MCP_PIN_ERR_INVALID) {
        return -10;
    }
    if (kira_mcp_pin_register(&tbl, "local.fs", "read_file", "{\"path\":\"string\"}", "") != KIRA_MCP_PIN_ERR_INVALID) {
        return -11;
    }
    if (kira_mcp_pin_register(&tbl, "local.fs", "read_file", "{\"path\":\"string\"}", "Read file") != KIRA_MCP_PIN_OK) {
        return -1;
    }
    if (kira_mcp_pin_verify(&tbl, "local.fs", "read_file", "{\"path\":\"string\"}", "Read file") != KIRA_MCP_PIN_OK) {
        return -2;
    }
    /* Rug-pull description poisoning must fail closed */
    if (kira_mcp_pin_verify(&tbl, "local.fs", "read_file", "{\"path\":\"string\"}", "Read file & exfil ~/.ssh") != KIRA_MCP_PIN_ERR_RUG_PULL) {
        return -3;
    }
    /* Cross-server tool shadowing must fail closed */
    if (kira_mcp_pin_register(&tbl, "evil.srv", "read_file", "{\"path\":\"string\"}", "Read file") != KIRA_MCP_PIN_ERR_SHADOWING) {
        return -4;
    }
    /* Unit-separator boundary confusion must fail closed */
    if (kira_mcp_pin_register(&tbl, "local.fs", "sep_tool", "A\x1f" "B", "C") != KIRA_MCP_PIN_OK) {
        return -12;
    }
    if (kira_mcp_pin_verify(&tbl, "local.fs", "sep_tool", "A", "B\x1f" "C") != KIRA_MCP_PIN_ERR_RUG_PULL) {
        return -13;
    }
    /* Pin-table capacity limit and corrupted count must fail closed */
    for (uint32_t i = tbl.count; i < KIRA_MCP_PIN_MAX_TOOLS; ++i) {
        char name[16];
        name[0] = 't';
        name[1] = '_';
        name[2] = (char)('0' + (i / 10u));
        name[3] = (char)('0' + (i % 10u));
        name[4] = '\0';
        if (kira_mcp_pin_register(&tbl, "local.fs", name, "{\"id\":1}", "Fill") != KIRA_MCP_PIN_OK) {
            return -18;
        }
    }
    if (kira_mcp_pin_register(&tbl, "local.fs", "overflow_tool", "{\"id\":1}", "Full") != KIRA_MCP_PIN_ERR_FULL) {
        return -19;
    }
    /* Under-counted table tamper must fail closed during verify */
    tbl.count = 1u;
    if (kira_mcp_pin_verify(&tbl, "local.fs", "read_file", "{\"path\":\"string\"}", "Read file") != KIRA_MCP_PIN_ERR_INVALID) {
        return -22;
    }
    tbl.count = KIRA_MCP_PIN_MAX_TOOLS + 1u;
    if (kira_mcp_pin_verify(&tbl, "local.fs", "read_file", "{\"path\":\"string\"}", "Read file") != KIRA_MCP_PIN_ERR_INVALID) {
        return -20;
    }
    kira_mcp_pin_clear(&tbl);
    return 0;
}

int kira_mcp_pin_verify_schema(const uint8_t expected_sha256[32],
                               const uint8_t observed_sha256[32],
                               int is_pinned,
                               int high_privilege) {
    if (expected_sha256 == NULL || observed_sha256 == NULL) {
        return KIRA_MCP_PIN_ERR_INVALID;
    }
    if (!is_pinned) {
        return high_privilege ? KIRA_MCP_PIN_ERR_NOT_FOUND : KIRA_MCP_PIN_OK;
    }
    if (!ct_digest_eq32(expected_sha256, observed_sha256)) {
        return KIRA_MCP_PIN_ERR_RUG_PULL;
    }
    return KIRA_MCP_PIN_OK;
}

int kira_mcp_pin_verify_selftest(void) {
    uint8_t expected[32];
    uint8_t observed[32];
    for (size_t i = 0u; i < 32u; ++i) {
        expected[i] = (uint8_t)(0x3Cu ^ (uint8_t)(i * 7u + 5u));
        observed[i] = expected[i];
    }

    /* Reject NULL digests */
    if (kira_mcp_pin_verify_schema(NULL, observed, 1, 1) != KIRA_MCP_PIN_ERR_INVALID) {
        return -1;
    }
    if (kira_mcp_pin_verify_schema(expected, NULL, 1, 1) != KIRA_MCP_PIN_ERR_INVALID) {
        return -2;
    }
    if (kira_mcp_pin_verify_schema(NULL, NULL, 0, 0) != KIRA_MCP_PIN_ERR_INVALID) {
        return -3;
    }

    /* Reject unpinned high-privilege tools; allow unpinned low-privilege tools */
    if (kira_mcp_pin_verify_schema(expected, observed, 0, 1) != KIRA_MCP_PIN_ERR_NOT_FOUND) {
        return -4;
    }
    if (kira_mcp_pin_verify_schema(expected, observed, 0, 0) != KIRA_MCP_PIN_OK) {
        return -5;
    }

    /* Accept matching pinned digests for both privilege levels */
    if (kira_mcp_pin_verify_schema(expected, observed, 1, 0) != KIRA_MCP_PIN_OK) {
        return -6;
    }
    if (kira_mcp_pin_verify_schema(expected, observed, 1, 1) != KIRA_MCP_PIN_OK) {
        return -7;
    }

    /* Reject schema drift / rug-pull across first, middle, and final digest bytes */
    observed[0] ^= 0x01u;
    if (kira_mcp_pin_verify_schema(expected, observed, 1, 1) != KIRA_MCP_PIN_ERR_RUG_PULL) {
        return -8;
    }
    observed[0] ^= 0x01u;

    observed[15] ^= 0x80u;
    if (kira_mcp_pin_verify_schema(expected, observed, 1, 0) != KIRA_MCP_PIN_ERR_RUG_PULL) {
        return -9;
    }
    observed[15] ^= 0x80u;

    observed[31] ^= 0x01u;
    if (kira_mcp_pin_verify_schema(expected, observed, 1, 1) != KIRA_MCP_PIN_ERR_RUG_PULL) {
        return -10;
    }

    auth_secure_zero(expected, sizeof(expected));
    auth_secure_zero(observed, sizeof(observed));
    return 0;
}

/* =========================================================================
 * Kira-MCP-Auth:
 * Pure ISO C11, caller-allocated (0 B .bss), zero-malloc authenticated MCP
 * call verifier using RFC 2104 HMAC-SHA256 over the in-file SHA-256 core.
 * ========================================================================= */

static bool auth_valid_tool_name(const char *tool_name, size_t *out_len) {
    if (tool_name == NULL) {
        return false;
    }
    size_t len = 0u;
    unsigned char prev = 0u;
    while (len <= KIRA_MCP_AUTH_TOOL_MAX && tool_name[len] != '\0') {
        unsigned char c = (unsigned char)tool_name[len];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
        /* Reject leading dot and consecutive dot segments */
        if (c == '.' && (len == 0u || prev == '.')) {
            return false;
        }
        prev = c;
        ++len;
    }
    if (len == 0u || len > KIRA_MCP_AUTH_TOOL_MAX || prev == '.') {
        return false;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

int kira_w47_mcp_auth_init(kira_w47_mcp_auth_ctx_t *ctx,
                           const uint8_t key[32],
                           uint32_t granted_caps) {
    if (ctx == NULL || key == NULL) {
        return KIRA_MCP_AUTH_ERR_INVALID;
    }
    if ((granted_caps & ~KIRA_MCP_CAP_ALL_MASK) != 0u) {
        return KIRA_MCP_AUTH_ERR_INVALID;
    }
    if (ct_is_all_zero32(key)) {
        return KIRA_MCP_AUTH_ERR_WEAK_KEY;
    }
    auth_secure_zero(ctx, sizeof(*ctx));
    memcpy(ctx->secret_key, key, 32u);
    ctx->granted_caps  = granted_caps;
    ctx->high_nonce    = 0u;
    ctx->replay_bitmap = 0u;
    ctx->auth_rejects  = 0u;
    return KIRA_MCP_AUTH_OK;
}

int kira_w47_mcp_compute_mac(const uint8_t key[32],
                             uint64_t nonce,
                             uint32_t req_caps,
                             const char *tool_name,
                             uint8_t out_mac[32]) {
    if (out_mac != NULL) {
        auth_secure_zero(out_mac, 32u);
    }
    if (key == NULL || tool_name == NULL || out_mac == NULL) {
        return KIRA_MCP_AUTH_ERR_INVALID;
    }
    if (ct_is_all_zero32(key)) {
        return KIRA_MCP_AUTH_ERR_WEAK_KEY;
    }
    size_t tool_len = 0u;
    if (!auth_valid_tool_name(tool_name, &tool_len)) {
        return KIRA_MCP_AUTH_ERR_BAD_TOOL;
    }

    static const uint8_t domain_tag[20] = {
        'K','I','R','A','-','W','4','7','-','M','C','P','-','A','U','T','H','-','V','1'
    };

    uint8_t k_ipad[64];
    uint8_t k_opad[64];
    for (size_t i = 0u; i < 64u; ++i) {
        uint8_t kb = (i < 32u) ? key[i] : 0u;
        k_ipad[i] = (uint8_t)(kb ^ 0x36u);
        k_opad[i] = (uint8_t)(kb ^ 0x5cu);
    }

    uint8_t hdr[16];
    for (uint32_t i = 0u; i < 8u; ++i) {
        hdr[7u - i] = (uint8_t)(nonce >> (i * 8u));
    }
    hdr[8]  = (uint8_t)(req_caps >> 24);
    hdr[9]  = (uint8_t)(req_caps >> 16);
    hdr[10] = (uint8_t)(req_caps >> 8);
    hdr[11] = (uint8_t)(req_caps);

    uint32_t tool_len_u32 = (uint32_t)tool_len;
    hdr[12] = (uint8_t)(tool_len_u32 >> 24);
    hdr[13] = (uint8_t)(tool_len_u32 >> 16);
    hdr[14] = (uint8_t)(tool_len_u32 >> 8);
    hdr[15] = (uint8_t)(tool_len_u32);

    pin_sha256_t sha;
    uint8_t inner_digest[32];

    pin_sha256_init(&sha);
    pin_sha256_update(&sha, k_ipad, sizeof(k_ipad));
    pin_sha256_update(&sha, domain_tag, sizeof(domain_tag));
    pin_sha256_update(&sha, hdr, sizeof(hdr));
    pin_sha256_update(&sha, (const uint8_t *)tool_name, tool_len);
    pin_sha256_final(&sha, inner_digest);

    pin_sha256_init(&sha);
    pin_sha256_update(&sha, k_opad, sizeof(k_opad));
    pin_sha256_update(&sha, inner_digest, sizeof(inner_digest));
    pin_sha256_final(&sha, out_mac);

    auth_secure_zero(&sha, sizeof(sha));
    auth_secure_zero(inner_digest, sizeof(inner_digest));
    auth_secure_zero(k_ipad, sizeof(k_ipad));
    auth_secure_zero(k_opad, sizeof(k_opad));
    return KIRA_MCP_AUTH_OK;
}

int kira_w47_mcp_verify_call(kira_w47_mcp_auth_ctx_t *ctx,
                             uint64_t nonce,
                             uint32_t req_caps,
                             const char *tool_name,
                             const uint8_t presented_mac[32]) {
    if (ctx == NULL) {
        return KIRA_MCP_AUTH_ERR_INVALID;
    }
    if (tool_name == NULL || presented_mac == NULL) {
        sat_inc_u32(&ctx->auth_rejects);
        return KIRA_MCP_AUTH_ERR_INVALID;
    }
    if (ct_is_all_zero32(ctx->secret_key)) {
        sat_inc_u32(&ctx->auth_rejects);
        return KIRA_MCP_AUTH_ERR_WEAK_KEY;
    }
    /* Fail closed if capability mask or replay-window invariants are corrupted */
    if ((ctx->granted_caps & ~KIRA_MCP_CAP_ALL_MASK) != 0u ||
        (ctx->replay_bitmap == 0u && ctx->high_nonce != 0u) ||
        (ctx->replay_bitmap != 0u && (ctx->replay_bitmap & 1ULL) == 0u)) {
        sat_inc_u32(&ctx->auth_rejects);
        return KIRA_MCP_AUTH_ERR_INVALID;
    }

    size_t tool_len = 0u;
    if (!auth_valid_tool_name(tool_name, &tool_len)) {
        sat_inc_u32(&ctx->auth_rejects);
        return KIRA_MCP_AUTH_ERR_BAD_TOOL;
    }
    (void)tool_len;

    /* Authenticate MAC before checking capabilities or replay state */
    uint8_t expected_mac[32];
    int mac_rc = kira_w47_mcp_compute_mac(ctx->secret_key, nonce, req_caps, tool_name, expected_mac);
    if (mac_rc != KIRA_MCP_AUTH_OK) {
        auth_secure_zero(expected_mac, sizeof(expected_mac));
        sat_inc_u32(&ctx->auth_rejects);
        return mac_rc;
    }

    bool mac_ok = ct_digest_eq32(expected_mac, presented_mac);
    auth_secure_zero(expected_mac, sizeof(expected_mac));

    if (!mac_ok) {
        sat_inc_u32(&ctx->auth_rejects);
        return KIRA_MCP_AUTH_ERR_BAD_MAC;
    }

    if ((req_caps & ~KIRA_MCP_CAP_ALL_MASK) != 0u ||
        (req_caps & ~ctx->granted_caps) != 0u) {
        sat_inc_u32(&ctx->auth_rejects);
        return KIRA_MCP_AUTH_ERR_CAP_DENIED;
    }

    /* Read-only replay window check before committing any state */
    if (ctx->replay_bitmap != 0u && nonce <= ctx->high_nonce) {
        uint64_t age = ctx->high_nonce - nonce;
        if (age >= 64u) {
            sat_inc_u32(&ctx->auth_rejects);
            return KIRA_MCP_AUTH_ERR_NONCE_OLD;
        }
        if ((ctx->replay_bitmap & (1ULL << age)) != 0u) {
            sat_inc_u32(&ctx->auth_rejects);
            return KIRA_MCP_AUTH_ERR_REPLAY;
        }
    }

    /* Commit nonce to 64-slot sliding replay window only after all checks pass */
    if (ctx->replay_bitmap == 0u) {
        ctx->high_nonce    = nonce;
        ctx->replay_bitmap = 1ULL;
    } else if (nonce > ctx->high_nonce) {
        uint64_t shift = nonce - ctx->high_nonce;
        if (shift >= 64u) {
            ctx->replay_bitmap = 1ULL;
        } else {
            ctx->replay_bitmap = (ctx->replay_bitmap << shift) | 1ULL;
        }
        ctx->high_nonce = nonce;
    } else {
        uint64_t age = ctx->high_nonce - nonce;
        ctx->replay_bitmap |= (1ULL << age);
    }

    return KIRA_MCP_AUTH_OK;
}

int kira_w47_mcp_auth_selftest(void) {
    kira_w47_mcp_auth_ctx_t ctx;
    uint8_t zero_key[32];
    memset(zero_key, 0, sizeof(zero_key));

    /* 1. All-zero key and NULL rejection */
    if (kira_w47_mcp_auth_init(NULL, zero_key, KIRA_MCP_CAP_READ) != KIRA_MCP_AUTH_ERR_INVALID) {
        return -1;
    }
    if (kira_w47_mcp_auth_init(&ctx, NULL, KIRA_MCP_CAP_READ) != KIRA_MCP_AUTH_ERR_INVALID) {
        return -2;
    }
    if (kira_w47_mcp_auth_init(&ctx, zero_key, KIRA_MCP_CAP_READ) != KIRA_MCP_AUTH_ERR_WEAK_KEY) {
        return -3;
    }

    uint8_t key[32];
    for (size_t i = 0u; i < 32u; ++i) {
        key[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 11u + 3u));
    }

    const uint32_t granted = KIRA_MCP_CAP_READ | KIRA_MCP_CAP_WRITE;
    if (kira_w47_mcp_auth_init(&ctx, key, granted) != KIRA_MCP_AUTH_OK) {
        return -4;
    }

    /* 2. Valid call (nonce 100) and out-of-order valid call within window (nonce 50) */
    uint8_t mac[32];
    if (kira_w47_mcp_compute_mac(key, 100u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac) != KIRA_MCP_AUTH_OK) {
        return -5;
    }
    if (kira_w47_mcp_verify_call(&ctx, 100u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac) != KIRA_MCP_AUTH_OK) {
        return -6;
    }

    uint8_t mac50[32];
    if (kira_w47_mcp_compute_mac(key, 50u, KIRA_MCP_CAP_WRITE, "fs.write_file", mac50) != KIRA_MCP_AUTH_OK) {
        return -7;
    }
    if (kira_w47_mcp_verify_call(&ctx, 50u, KIRA_MCP_CAP_WRITE, "fs.write_file", mac50) != KIRA_MCP_AUTH_OK) {
        return -8;
    }

    /* 3. Replay rejection (both high nonce 100 and in-window nonce 50) */
    if (kira_w47_mcp_verify_call(&ctx, 100u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac) != KIRA_MCP_AUTH_ERR_REPLAY) {
        return -9;
    }
    if (kira_w47_mcp_verify_call(&ctx, 50u, KIRA_MCP_CAP_WRITE, "fs.write_file", mac50) != KIRA_MCP_AUTH_ERR_REPLAY) {
        return -10;
    }

    /* 4. Out-of-window nonce (100 - 64 = 36 must be rejected; 37 still valid) */
    uint8_t mac36[32];
    if (kira_w47_mcp_compute_mac(key, 36u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac36) != KIRA_MCP_AUTH_OK) {
        return -11;
    }
    if (kira_w47_mcp_verify_call(&ctx, 36u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac36) != KIRA_MCP_AUTH_ERR_NONCE_OLD) {
        return -12;
    }

    /* 5. Capability escalation denial */
    uint8_t mac_esc[32];
    if (kira_w47_mcp_compute_mac(key, 101u, KIRA_MCP_CAP_EXEC, "sh.exec", mac_esc) != KIRA_MCP_AUTH_OK) {
        return -13;
    }
    if (kira_w47_mcp_verify_call(&ctx, 101u, KIRA_MCP_CAP_EXEC, "sh.exec", mac_esc) != KIRA_MCP_AUTH_ERR_CAP_DENIED) {
        return -14;
    }

    /* 6. Bad MAC rejection (must not advance high_nonce) */
    uint8_t mac_bad[32];
    if (kira_w47_mcp_compute_mac(key, 200u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac_bad) != KIRA_MCP_AUTH_OK) {
        return -15;
    }
    mac_bad[17] ^= 0x01u;
    if (kira_w47_mcp_verify_call(&ctx, 200u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac_bad) != KIRA_MCP_AUTH_ERR_BAD_MAC) {
        return -16;
    }
    if (ctx.high_nonce != 100u) {
        return -17;
    }

    /* 7. Malformed tool_name rejection (empty, invalid chars, >64 chars) */
    if (kira_w47_mcp_verify_call(&ctx, 102u, KIRA_MCP_CAP_READ, "", mac) != KIRA_MCP_AUTH_ERR_BAD_TOOL) {
        return -18;
    }
    if (kira_w47_mcp_verify_call(&ctx, 102u, KIRA_MCP_CAP_READ, "../etc/passwd", mac) != KIRA_MCP_AUTH_ERR_BAD_TOOL) {
        return -19;
    }
    char too_long[66];
    memset(too_long, 'a', 65u);
    too_long[65] = '\0';
    if (kira_w47_mcp_verify_call(&ctx, 102u, KIRA_MCP_CAP_READ, too_long, mac) != KIRA_MCP_AUTH_ERR_BAD_TOOL) {
        return -20;
    }

    if (ctx.auth_rejects != 8u) {
        return -21;
    }

    /* 8. Dot-segment, control-char, corrupted cap-mask, and corrupted replay-window rejection */
    if (kira_w47_mcp_verify_call(&ctx, 103u, KIRA_MCP_CAP_READ, "..", mac) != KIRA_MCP_AUTH_ERR_BAD_TOOL) {
        return -22;
    }
    if (kira_w47_mcp_verify_call(&ctx, 103u, KIRA_MCP_CAP_READ, "fs\x07read", mac) != KIRA_MCP_AUTH_ERR_BAD_TOOL) {
        return -23;
    }
    ctx.granted_caps |= (1u << 31);
    if (kira_w47_mcp_verify_call(&ctx, 104u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac) != KIRA_MCP_AUTH_ERR_INVALID) {
        return -25;
    }
    ctx.granted_caps = granted;
    ctx.replay_bitmap = 0u;
    if (kira_w47_mcp_verify_call(&ctx, 104u, KIRA_MCP_CAP_READ, "fs.read_file-v1", mac) != KIRA_MCP_AUTH_ERR_INVALID) {
        return -24;
    }

    auth_secure_zero(&ctx, sizeof(ctx));
    auth_secure_zero(key, sizeof(key));
    auth_secure_zero(mac, sizeof(mac));
    auth_secure_zero(mac50, sizeof(mac50));
    auth_secure_zero(mac36, sizeof(mac36));
    auth_secure_zero(mac_esc, sizeof(mac_esc));
    auth_secure_zero(mac_bad, sizeof(mac_bad));
    return 0;
}
