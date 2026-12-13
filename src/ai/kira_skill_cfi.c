#include "kira_skill_cfi.h"
#include "kira_crypto.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Pinned read-only Skill Control-Flow Integrity (CFI) rule table (G7).
 * Unlisted tool IDs < KIRA_SKILL_CFI_MAX_TOOLS fall back to the fail-closed
 * default rule requiring explicit user intent, policy approval, signed intent,
 * and interactive approval.
 */
static const kira_skill_cfi_rule_t k_cfi_rules[] = {
    { 0U, KIRA_EV_USER_EXPLICIT, false },
    { 1U, KIRA_EV_USER_EXPLICIT | KIRA_EV_FILE_READ | KIRA_EV_POLICY_OK, false },
    { 2U, KIRA_EV_USER_EXPLICIT | KIRA_EV_POLICY_OK | KIRA_EV_INTENT_SIGNED, true },
    { 3U, KIRA_EV_USER_EXPLICIT | KIRA_EV_POLICY_OK | KIRA_EV_INTENT_SIGNED, true },
    { 4U, KIRA_EV_USER_EXPLICIT | KIRA_EV_POLICY_OK, true },
    { 5U, KIRA_EV_USER_EXPLICIT | KIRA_EV_POLICY_OK, false }
};

static const kira_skill_cfi_rule_t k_cfi_default_rule = {
    0U,
    KIRA_EV_USER_EXPLICIT | KIRA_EV_POLICY_OK | KIRA_EV_INTENT_SIGNED,
    true
};

static const kira_skill_cfi_rule_t *lookup_rule(uint32_t tool_id) {
    for (size_t i = 0; i < sizeof(k_cfi_rules) / sizeof(k_cfi_rules[0]); i++) {
        if (k_cfi_rules[i].tool_id == tool_id) {
            return &k_cfi_rules[i];
        }
    }
    return &k_cfi_default_rule;
}

void kira_skill_cfi_init(kira_skill_cfi_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->evidence_mask = 0ULL;
    ctx->deny_count = 0U;
    ctx->allow_count = 0U;
}

void kira_skill_cfi_record_evidence(kira_skill_cfi_ctx_t *ctx, uint64_t ev_bit) {
    if (ctx == NULL) {
        return;
    }
    ctx->evidence_mask |= ev_bit;
}

void kira_skill_cfi_wipe_on_steer(kira_skill_cfi_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->evidence_mask = 0ULL;
}

int kira_skill_cfi_check(kira_skill_cfi_ctx_t *ctx, uint32_t tool_id, bool has_approval) {
    if (ctx == NULL || tool_id >= KIRA_SKILL_CFI_MAX_TOOLS) {
        return -EINVAL;
    }

    const kira_skill_cfi_rule_t *rule = lookup_rule(tool_id);
    if ((ctx->evidence_mask & rule->required_evidence_mask) != rule->required_evidence_mask) {
        ctx->deny_count++;
        return -EACCES;
    }

    if (rule->requires_approval && !has_approval) {
        ctx->deny_count++;
        return -EACCES;
    }

    ctx->allow_count++;
    return 0;
}

int kira_skill_cfi_selftest(void) {
    kira_skill_cfi_ctx_t ctx;
    kira_skill_cfi_init(&ctx);

    if (ctx.evidence_mask != 0ULL || ctx.deny_count != 0U || ctx.allow_count != 0U) {
        return -1;
    }

    /* Out-of-range tool_id must fail with -EINVAL without modifying counters. */
    if (kira_skill_cfi_check(&ctx, KIRA_SKILL_CFI_MAX_TOOLS, true) != -EINVAL) {
        return -2;
    }
    if (kira_skill_cfi_check(NULL, 0U, true) != -EINVAL) {
        return -3;
    }

    /* Missing evidence must deny and increment deny_count. */
    if (kira_skill_cfi_check(&ctx, 2U, true) != -EACCES || ctx.deny_count != 1U) {
        return -4;
    }

    /* Record full required evidence for tool 2, but omit approval -> deny. */
    kira_skill_cfi_record_evidence(&ctx, KIRA_EV_USER_EXPLICIT);
    kira_skill_cfi_record_evidence(&ctx, KIRA_EV_POLICY_OK);
    kira_skill_cfi_record_evidence(&ctx, KIRA_EV_INTENT_SIGNED);
    if (kira_skill_cfi_check(&ctx, 2U, false) != -EACCES || ctx.deny_count != 2U) {
        return -5;
    }

    /* With approval -> allow. */
    if (kira_skill_cfi_check(&ctx, 2U, true) != 0 || ctx.allow_count != 1U) {
        return -6;
    }

    /* F14b steer clamp must wipe accumulated evidence and deny subsequent checks. */
    kira_skill_cfi_wipe_on_steer(&ctx);
    if (ctx.evidence_mask != 0ULL) {
        return -7;
    }
    if (kira_skill_cfi_check(&ctx, 2U, true) != -EACCES || ctx.deny_count != 3U) {
        return -8;
    }

    if (kira_mcp_origin_w30_selftest() != 0) {
        return -9;
    }

    return 0;
}

/* --------------------------------------------------------------------------
 * AI Cycle 8 H7: KiraManifestPin
 * -------------------------------------------------------------------------- */

static void encode_u32_le(uint32_t v, uint8_t out[4]) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

int kira_manifest_pin_compute(const char *socket_path,
                              uint32_t peer_pid,
                              uint32_t peer_uid,
                              const char *tools_json,
                              size_t tools_len,
                              uint8_t out_sha256[32]) {
    if (socket_path == NULL || socket_path[0] == '\0' ||
        tools_json == NULL || tools_len == 0U || tools_json[0] == '\0' ||
        out_sha256 == NULL) {
        return -EINVAL;
    }

    static const uint8_t k_domain[] = "KIRA-MCP-PIN-V1"; /* 16 bytes incl. NUL */
    size_t sock_len = strlen(socket_path);
    uint8_t pid_le[4];
    uint8_t uid_le[4];

    encode_u32_le(peer_pid, pid_le);
    encode_u32_le(peer_uid, uid_le);

    kira_sha256_ctx_t sha;
    kira_sha256_init(&sha);
    kira_sha256_update(&sha, k_domain, sizeof(k_domain));
    kira_sha256_update(&sha, (const uint8_t *)socket_path, sock_len + 1U);
    kira_sha256_update(&sha, pid_le, sizeof(pid_le));
    kira_sha256_update(&sha, uid_le, sizeof(uid_le));
    kira_sha256_update(&sha, (const uint8_t *)tools_json, tools_len);
    kira_sha256_final(&sha, out_sha256);

    kira_secure_zero(&sha, sizeof(sha));
    return 0;
}

int kira_manifest_pin_lock(kira_manifest_pin_t *pin,
                           const char *socket_path,
                           uint32_t peer_pid,
                           uint32_t peer_uid,
                           uint64_t schema_epoch,
                           const char *tools_json,
                           size_t tools_len) {
    if (pin == NULL) {
        return -EINVAL;
    }

    uint8_t digest[32];
    int rc = kira_manifest_pin_compute(socket_path, peer_pid, peer_uid,
                                       tools_json, tools_len, digest);
    if (rc != 0) {
        return rc;
    }

    pin->peer_pid = peer_pid;
    pin->peer_uid = peer_uid;
    pin->schema_epoch = schema_epoch;
    pin->pinned = true;
    pin->untrusted_data_tagged = true;
    memcpy(pin->manifest_sha256, digest, sizeof(pin->manifest_sha256));

    kira_secure_zero(digest, sizeof(digest));
    return 0;
}

int kira_manifest_pin_verify(const kira_manifest_pin_t *pin,
                             const char *socket_path,
                             uint32_t peer_pid,
                             uint32_t peer_uid,
                             uint64_t schema_epoch,
                             const char *tools_json,
                             size_t tools_len) {
    if (pin == NULL || !pin->pinned) {
        return -EINVAL;
    }

    if (socket_path == NULL || socket_path[0] == '\0' ||
        tools_json == NULL || tools_len == 0U || tools_json[0] == '\0') {
        return -EINVAL;
    }

    if (schema_epoch < pin->schema_epoch) {
        return -EACCES;
    }

    if (peer_pid != pin->peer_pid || peer_uid != pin->peer_uid) {
        return -EACCES;
    }

    uint8_t computed[32];
    int rc = kira_manifest_pin_compute(socket_path, peer_pid, peer_uid,
                                       tools_json, tools_len, computed);
    if (rc != 0) {
        return rc;
    }

    int diff = kira_ct_memcmp(computed, pin->manifest_sha256, sizeof(computed));
    kira_secure_zero(computed, sizeof(computed));
    if (diff != 0) {
        return -EACCES;
    }

    return 0;
}

int kira_manifest_pin_selftest(void) {
    static const char k_sock[] = "/run/kira/mcp-fs.sock";
    static const char k_tools[] = "{\"tools\":[{\"name\":\"read_file\",\"readonly\":true}]}";
    static const char k_tools_tampered[] = "{\"tools\":[{\"name\":\"read_file\",\"readonly\":false}]}";
    uint8_t digest[32];

    if (kira_manifest_pin_compute(NULL, 100U, 1000U, k_tools, sizeof(k_tools) - 1U, digest) != -EINVAL) {
        return -1;
    }
    if (kira_manifest_pin_compute("", 100U, 1000U, k_tools, sizeof(k_tools) - 1U, digest) != -EINVAL) {
        return -2;
    }
    if (kira_manifest_pin_compute(k_sock, 100U, 1000U, NULL, 10U, digest) != -EINVAL) {
        return -3;
    }
    if (kira_manifest_pin_compute(k_sock, 100U, 1000U, "", 0U, digest) != -EINVAL) {
        return -4;
    }
    if (kira_manifest_pin_compute(k_sock, 100U, 1000U, k_tools, sizeof(k_tools) - 1U, NULL) != -EINVAL) {
        return -5;
    }

    kira_manifest_pin_t pin;
    memset(&pin, 0, sizeof(pin));

    /* Unpinned verify must return -EINVAL */
    if (kira_manifest_pin_verify(&pin, k_sock, 100U, 1000U, 5ULL,
                                 k_tools, sizeof(k_tools) - 1U) != -EINVAL) {
        return -6;
    }

    /* Lock pin */
    if (kira_manifest_pin_lock(&pin, k_sock, 100U, 1000U, 5ULL,
                               k_tools, sizeof(k_tools) - 1U) != 0) {
        return -7;
    }
    if (!pin.pinned || !pin.untrusted_data_tagged ||
        pin.peer_pid != 100U || pin.peer_uid != 1000U || pin.schema_epoch != 5ULL) {
        return -8;
    }

    /* Exact verify and monotonic epoch advance must pass */
    if (kira_manifest_pin_verify(&pin, k_sock, 100U, 1000U, 5ULL,
                                 k_tools, sizeof(k_tools) - 1U) != 0) {
        return -9;
    }
    if (kira_manifest_pin_verify(&pin, k_sock, 100U, 1000U, 6ULL,
                                 k_tools, sizeof(k_tools) - 1U) != 0) {
        return -10;
    }

    /* Rollback must fail with -EACCES */
    if (kira_manifest_pin_verify(&pin, k_sock, 100U, 1000U, 4ULL,
                                 k_tools, sizeof(k_tools) - 1U) != -EACCES) {
        return -11;
    }

    /* Peer PID / UID mismatch must fail with -EACCES */
    if (kira_manifest_pin_verify(&pin, k_sock, 101U, 1000U, 5ULL,
                                 k_tools, sizeof(k_tools) - 1U) != -EACCES) {
        return -12;
    }
    if (kira_manifest_pin_verify(&pin, k_sock, 100U, 1001U, 5ULL,
                                 k_tools, sizeof(k_tools) - 1U) != -EACCES) {
        return -13;
    }

    /* Tool rug-pull (modified manifest JSON) must fail with -EACCES */
    if (kira_manifest_pin_verify(&pin, k_sock, 100U, 1000U, 5ULL,
                                 k_tools_tampered, sizeof(k_tools_tampered) - 1U) != -EACCES) {
        return -14;
    }

    /* Socket path substitution must fail with -EACCES */
    if (kira_manifest_pin_verify(&pin, "/run/kira/mcp-evil.sock", 100U, 1000U, 5ULL,
                                 k_tools, sizeof(k_tools) - 1U) != -EACCES) {
        return -15;
    }

    return 0;
}

/* --------------------------------------------------------------------------
 * KiraMCPOriginGuard (lazily allocated <= 14 KiB state, 0 B static BSS)
 * -------------------------------------------------------------------------- */

#define KIRA_MCP_NS_MAX_LEN      16U
#define KIRA_MCP_JSON_MAX_DEPTH  16U
#define KIRA_MCP_JSON_MAX_KEYS   32U
#define KIRA_MCP_JSON_KEY_CAP    48U

typedef struct {
    uint8_t active;
    uint8_t trust;
    uint8_t has_pin;
    uint8_t kslot_wiped;
    uint32_t kslot_wipe_gen;
    uint64_t epoch;
    char ns_prefix[KIRA_MCP_NS_MAX_LEN + 1U];
    kira_manifest_pin_t pin;
} kira_mcp_server_slot_t;

typedef struct {
    uint8_t active;
    uint8_t server_id;
    uint8_t trust;
    uint8_t param_count;
    uint64_t server_epoch;
    char canonical[84];
    char projected_desc[64];
    kira_mcp_param_spec_t params[KIRA_MCP_MAX_PARAMS];
} kira_mcp_tool_slot_t;

typedef struct {
    kira_mcp_server_slot_t servers[KIRA_MCP_MAX_SERVERS];
    kira_mcp_tool_slot_t tools[KIRA_MCP_MAX_TOOLS];
} kira_mcp_origin_state_t;

static kira_mcp_origin_state_t *g_mcp_origin = NULL;

_Static_assert(sizeof(kira_mcp_origin_state_t) <= 14U * 1024U,
               "KiraMCPOriginGuard state must remain <= 14 KiB");
_Static_assert(KIRA_MCP_MAX_SERVERS <= 16U,
               "origin_server_mask is uint16_t");
_Static_assert(KIRA_MCP_MAX_PARAMS <= 32U,
               "present_mask is uint32_t");

static kira_mcp_origin_state_t *kira_mcp_origin_ensure(void) {
    if (g_mcp_origin == NULL) {
        g_mcp_origin = calloc(1U, sizeof(*g_mcp_origin));
    }
    return g_mcp_origin;
}

static bool is_safe_ns_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}

static bool is_safe_ident_char(unsigned char c) {
    return is_safe_ns_char(c) || c == '.';
}

static bool is_json_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

static void skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && is_json_ws((unsigned char)s[*pos])) {
        (*pos)++;
    }
}

/* Parse a JSON string at s[*pos] == '"'. If out != NULL, decode into out[out_cap]. */
static int parse_json_string(const char *s, size_t len, size_t *pos,
                             char *out, size_t out_cap) {
    if (*pos >= len || s[*pos] != '"') {
        return -EINVAL;
    }
    (*pos)++;
    size_t o = 0U;

    while (*pos < len) {
        unsigned char c = (unsigned char)s[(*pos)++];
        if (c == '"') {
            if (out != NULL) {
                if (o >= out_cap) {
                    return -ENAMETOOLONG;
                }
                out[o] = '\0';
            }
            return 0;
        }
        if (c < 0x20U) {
            return -EINVAL;
        }
        if (c == '\\') {
            if (*pos >= len) {
                return -EINVAL;
            }
            unsigned char esc = (unsigned char)s[(*pos)++];
            unsigned char decoded = 0U;
            switch (esc) {
                case '"':  decoded = '"';  break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/';  break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'u': {
                    if (len - *pos < 4U) {
                        return -EINVAL;
                    }
                    int h0 = hex_val((unsigned char)s[*pos]);
                    int h1 = hex_val((unsigned char)s[*pos + 1U]);
                    int h2 = hex_val((unsigned char)s[*pos + 2U]);
                    int h3 = hex_val((unsigned char)s[*pos + 3U]);
                    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
                        return -EINVAL;
                    }
                    *pos += 4U;
                    uint32_t cp = ((uint32_t)h0 << 12) | ((uint32_t)h1 << 8) |
                                  ((uint32_t)h2 << 4) | (uint32_t)h3;
                    if (out != NULL) {
                        if (cp == 0U) {
                            return -EINVAL;
                        }
                        if (cp < 0x80U) {
                            if (o >= out_cap || out_cap - o <= 1U) {
                                return -ENAMETOOLONG;
                            }
                            out[o++] = (char)cp;
                        } else {
                            /* Preserve non-ASCII code point canonically as \uXXXX */
                            if (o >= out_cap || out_cap - o <= 6U) {
                                return -ENAMETOOLONG;
                            }
                            int n = snprintf(out + o, out_cap - o, "\\u%04x",
                                             (unsigned int)cp);
                            if (n != 6) {
                                return -EINVAL;
                            }
                            o += 6U;
                        }
                    }
                    continue;
                }
                default:
                    return -EINVAL;
            }
            if (out != NULL) {
                if (o >= out_cap || out_cap - o <= 1U) {
                    return -ENAMETOOLONG;
                }
                out[o++] = (char)decoded;
            }
        } else if (out != NULL) {
            if (o >= out_cap || out_cap - o <= 1U) {
                return -ENAMETOOLONG;
            }
            out[o++] = (char)c;
        }
    }
    return -EINVAL;
}

static int skip_json_value(const char *s, size_t len, size_t *pos, unsigned depth) {
    if (depth > KIRA_MCP_JSON_MAX_DEPTH) {
        return -EINVAL;
    }
    skip_ws(s, len, pos);
    if (*pos >= len) {
        return -EINVAL;
    }

    char c = s[*pos];
    if (c == '"') {
        return parse_json_string(s, len, pos, NULL, 0U);
    }
    if (c == '{') {
        (*pos)++;
        skip_ws(s, len, pos);
        if (*pos < len && s[*pos] == '}') {
            (*pos)++;
            return 0;
        }
        for (;;) {
            if (parse_json_string(s, len, pos, NULL, 0U) != 0) {
                return -EINVAL;
            }
            skip_ws(s, len, pos);
            if (*pos >= len || s[*pos] != ':') {
                return -EINVAL;
            }
            (*pos)++;
            if (skip_json_value(s, len, pos, depth + 1U) != 0) {
                return -EINVAL;
            }
            skip_ws(s, len, pos);
            if (*pos >= len) {
                return -EINVAL;
            }
            if (s[*pos] == '}') {
                (*pos)++;
                return 0;
            }
            if (s[*pos] != ',') {
                return -EINVAL;
            }
            (*pos)++;
            skip_ws(s, len, pos);
        }
    }
    if (c == '[') {
        (*pos)++;
        skip_ws(s, len, pos);
        if (*pos < len && s[*pos] == ']') {
            (*pos)++;
            return 0;
        }
        for (;;) {
            if (skip_json_value(s, len, pos, depth + 1U) != 0) {
                return -EINVAL;
            }
            skip_ws(s, len, pos);
            if (*pos >= len) {
                return -EINVAL;
            }
            if (s[*pos] == ']') {
                (*pos)++;
                return 0;
            }
            if (s[*pos] != ',') {
                return -EINVAL;
            }
            (*pos)++;
            skip_ws(s, len, pos);
        }
    }
    if (c == 't') {
        if (len - *pos >= 4U && memcmp(s + *pos, "true", 4U) == 0) {
            *pos += 4U;
            return 0;
        }
        return -EINVAL;
    }
    if (c == 'f') {
        if (len - *pos >= 5U && memcmp(s + *pos, "false", 5U) == 0) {
            *pos += 5U;
            return 0;
        }
        return -EINVAL;
    }
    if (c == 'n') {
        if (len - *pos >= 4U && memcmp(s + *pos, "null", 4U) == 0) {
            *pos += 4U;
            return 0;
        }
        return -EINVAL;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (s[*pos] == '-') {
            (*pos)++;
        }
        if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') {
            return -EINVAL;
        }
        if (s[*pos] == '0') {
            (*pos)++;
        } else {
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
                (*pos)++;
            }
        }
        if (*pos < len && s[*pos] == '.') {
            (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') {
                return -EINVAL;
            }
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
                (*pos)++;
            }
        }
        if (*pos < len && (s[*pos] == 'e' || s[*pos] == 'E')) {
            (*pos)++;
            if (*pos < len && (s[*pos] == '+' || s[*pos] == '-')) {
                (*pos)++;
            }
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') {
                return -EINVAL;
            }
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
                (*pos)++;
            }
        }
        return 0;
    }
    return -EINVAL;
}

void kira_mcp_origin_reset(void) {
    if (g_mcp_origin != NULL) {
        kira_secure_zero(g_mcp_origin, sizeof(*g_mcp_origin));
        free(g_mcp_origin);
        g_mcp_origin = NULL;
    }
}

uint64_t kira_mcp_origin_server_epoch(uint8_t server_id) {
    if (server_id >= KIRA_MCP_MAX_SERVERS || g_mcp_origin == NULL) {
        return 0ULL;
    }
    return g_mcp_origin->servers[server_id].epoch;
}

int kira_mcp_origin_register_server(uint8_t server_id,
                                    const char *ns_prefix,
                                    kira_mcp_trust_t trust,
                                    const kira_manifest_pin_t *pin) {
    if (server_id >= KIRA_MCP_MAX_SERVERS || ns_prefix == NULL) {
        return -EINVAL;
    }
    if (trust != KIRA_MCP_TRUST_LOCAL &&
        trust != KIRA_MCP_TRUST_PINNED &&
        trust != KIRA_MCP_TRUST_UNTRUST) {
        return -EINVAL;
    }

    size_t ns_len = 0U;
    while (ns_prefix[ns_len] != '\0') {
        if (ns_len >= KIRA_MCP_NS_MAX_LEN ||
            !is_safe_ns_char((unsigned char)ns_prefix[ns_len])) {
            return -EINVAL;
        }
        ns_len++;
    }
    if (ns_len == 0U) {
        return -EINVAL;
    }

    if (trust == KIRA_MCP_TRUST_PINNED && (pin == NULL || !pin->pinned)) {
        return -EINVAL;
    }

    kira_mcp_origin_state_t *state = kira_mcp_origin_ensure();
    if (state == NULL) {
        return -ENOMEM;
    }

    kira_mcp_server_slot_t *srv = &state->servers[server_id];
    bool was_active = (srv->active != 0U);

    /* Bump monotonic epoch, wipe prior tools & mark $KSLOT_* handles wiped on reuse. */
    srv->epoch++;
    for (size_t i = 0U; i < KIRA_MCP_MAX_TOOLS; i++) {
        if (state->tools[i].active &&
            state->tools[i].server_id == server_id) {
            kira_secure_zero(&state->tools[i], sizeof(state->tools[i]));
        }
    }
    if (was_active) {
        srv->kslot_wiped = 1U;
        srv->kslot_wipe_gen++;
    } else {
        srv->kslot_wiped = 0U;
    }

    srv->active = 1U;
    srv->trust = (uint8_t)trust;
    memset(srv->ns_prefix, 0, sizeof(srv->ns_prefix));
    memcpy(srv->ns_prefix, ns_prefix, ns_len);

    if (pin != NULL) {
        srv->pin = *pin;
        srv->has_pin = pin->pinned ? 1U : 0U;
    } else {
        kira_secure_zero(&srv->pin, sizeof(srv->pin));
        srv->has_pin = 0U;
    }

    return 0;
}

int kira_mcp_origin_register_tool(uint8_t server_id,
                                  const char *bare_name,
                                  const char *desc,
                                  const kira_mcp_param_spec_t *params,
                                  uint8_t param_count,
                                  char out_canonical[84]) {
    if (server_id >= KIRA_MCP_MAX_SERVERS || bare_name == NULL || bare_name[0] == '\0') {
        return -EINVAL;
    }
    kira_mcp_origin_state_t *state = g_mcp_origin;
    if (state == NULL) {
        return -ENOENT;
    }
    const kira_mcp_server_slot_t *srv = &state->servers[server_id];
    if (!srv->active) {
        return -ENOENT;
    }
    if (param_count > KIRA_MCP_MAX_PARAMS || (param_count > 0U && params == NULL)) {
        return -EINVAL;
    }

    size_t bare_len = 0U;
    while (bare_name[bare_len] != '\0') {
        if (!is_safe_ident_char((unsigned char)bare_name[bare_len])) {
            return -EINVAL;
        }
        bare_len++;
        if (bare_len >= 64U) {
            return -ENAMETOOLONG;
        }
    }

    char canon_buf[84] = {0};
    int n = snprintf(canon_buf, sizeof(canon_buf), "%s::%s", srv->ns_prefix, bare_name);
    if (n < 0 || (size_t)n >= sizeof(canon_buf)) {
        return -ENAMETOOLONG;
    }

    /* Validate parameter specifications and reject duplicate schema parameter names. */
    for (uint8_t i = 0U; i < param_count; i++) {
        size_t plen = 0U;
        while (plen < sizeof(params[i].name) && params[i].name[plen] != '\0') {
            unsigned char ch = (unsigned char)params[i].name[plen];
            if (ch < 0x20U || ch >= 0x7FU || ch == '"' || ch == '\\') {
                return -EINVAL;
            }
            plen++;
        }
        if (plen == 0U || plen >= sizeof(params[i].name)) {
            return -EINVAL;
        }
        for (uint8_t j = 0U; j < i; j++) {
            if (strcmp(params[i].name, params[j].name) == 0) {
                return -EINVAL;
            }
        }
    }

    /* Sanitize or reject description: UNTRUST rejects any non-ASCII or control bytes. */
    char clean_desc[sizeof(state->tools[0].projected_desc)];
    memset(clean_desc, 0, sizeof(clean_desc));
    if (desc != NULL) {
        size_t o = 0U;
        for (size_t i = 0U; desc[i] != '\0'; i++) {
            unsigned char c = (unsigned char)desc[i];
            if (c < 0x20U || c >= 0x7FU) {
                if (srv->trust == (uint8_t)KIRA_MCP_TRUST_UNTRUST) {
                    return -EINVAL;
                }
                continue;
            }
            if (o + 1U < sizeof(clean_desc)) {
                clean_desc[o++] = (char)c;
            }
        }
        clean_desc[o] = '\0';
    }

    /* Reject duplicate canonical tool name and locate a free slot. */
    kira_mcp_tool_slot_t *free_slot = NULL;
    for (size_t i = 0U; i < KIRA_MCP_MAX_TOOLS; i++) {
        if (state->tools[i].active) {
            if (strcmp(state->tools[i].canonical, canon_buf) == 0) {
                return -EEXIST;
            }
        } else if (free_slot == NULL) {
            free_slot = &state->tools[i];
        }
    }
    if (free_slot == NULL) {
        return -ENOSPC;
    }

    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->active = 1U;
    free_slot->server_id = server_id;
    free_slot->trust = srv->trust;
    free_slot->param_count = param_count;
    free_slot->server_epoch = srv->epoch;
    memcpy(free_slot->canonical, canon_buf, sizeof(free_slot->canonical));
    memcpy(free_slot->projected_desc, clean_desc, sizeof(free_slot->projected_desc));
    for (uint8_t i = 0U; i < param_count; i++) {
        free_slot->params[i] = params[i];
    }

    if (out_canonical != NULL) {
        memcpy(out_canonical, canon_buf, sizeof(canon_buf));
    }
    return 0;
}

int kira_mcp_origin_check_dispatch(uint8_t server_id,
                                   const char *canonical,
                                   const char *args_json,
                                   size_t args_len,
                                   uint64_t taint_mask,
                                   uint16_t origin_server_mask) {
    if (server_id >= KIRA_MCP_MAX_SERVERS ||
        canonical == NULL || canonical[0] == '\0' ||
        args_json == NULL || args_len < 2U) {
        return -EINVAL;
    }

    const kira_mcp_origin_state_t *state = g_mcp_origin;
    if (state == NULL) {
        return -ENOENT;
    }

    const kira_mcp_server_slot_t *srv = &state->servers[server_id];
    if (!srv->active) {
        return -ENOENT;
    }

    /* Locate registered tool and enforce server ownership + current epoch. */
    const kira_mcp_tool_slot_t *tool = NULL;
    bool found_other_owner = false;
    for (size_t i = 0U; i < KIRA_MCP_MAX_TOOLS; i++) {
        const kira_mcp_tool_slot_t *cand = &state->tools[i];
        if (!cand->active) {
            continue;
        }
        if (strcmp(cand->canonical, canonical) == 0) {
            if (cand->server_id == server_id && cand->server_epoch == srv->epoch) {
                tool = cand;
                break;
            }
            found_other_owner = true;
        }
    }
    if (tool == NULL) {
        return found_other_owner ? -EACCES : -ENOENT;
    }

    /* Cross-server taint isolation. */
    uint16_t self_bit = (uint16_t)(1U << server_id);
    uint16_t other_mask = (uint16_t)(origin_server_mask & (uint16_t)(~self_bit));
    if (taint_mask != 0ULL && other_mask != 0U) {
        if (srv->trust != (uint8_t)KIRA_MCP_TRUST_LOCAL) {
            return -EACCES;
        }
        for (uint8_t sid = 0U; sid < KIRA_MCP_MAX_SERVERS; sid++) {
            if ((other_mask & (uint16_t)(1U << sid)) != 0U &&
                state->servers[sid].active &&
                state->servers[sid].trust == (uint8_t)KIRA_MCP_TRUST_UNTRUST) {
                return -EACCES;
            }
        }
    }

    /* Top-level JSON object scan: duplicate-key rejection + schema closure. */
    size_t pos = 0U;
    skip_ws(args_json, args_len, &pos);
    if (pos >= args_len || args_json[pos] != '{') {
        return -EINVAL;
    }
    pos++;
    skip_ws(args_json, args_len, &pos);

    char seen_keys[KIRA_MCP_JSON_MAX_KEYS][KIRA_MCP_JSON_KEY_CAP];
    uint8_t seen_count = 0U;
    uint32_t present_mask = 0U;

    if (pos < args_len && args_json[pos] == '}') {
        pos++;
    } else {
        for (;;) {
            char key_buf[KIRA_MCP_JSON_KEY_CAP] = {0};
            if (parse_json_string(args_json, args_len, &pos,
                                  key_buf, sizeof(key_buf)) != 0) {
                return -EINVAL;
            }

            /* Reject duplicate top-level keys. */
            for (uint8_t i = 0U; i < seen_count; i++) {
                if (strcmp(seen_keys[i], key_buf) == 0) {
                    return -EINVAL;
                }
            }
            if (seen_count >= KIRA_MCP_JSON_MAX_KEYS) {
                return -EINVAL;
            }
            memcpy(seen_keys[seen_count], key_buf, sizeof(seen_keys[seen_count]));
            seen_count++;

            /* Schema closure when param_count > 0. */
            if (tool->param_count > 0U) {
                bool matched = false;
                for (uint8_t k = 0U; k < tool->param_count; k++) {
                    if (strcmp(tool->params[k].name, key_buf) == 0) {
                        present_mask |= (1U << k);
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    return -EINVAL;
                }
            }

            skip_ws(args_json, args_len, &pos);
            if (pos >= args_len || args_json[pos] != ':') {
                return -EINVAL;
            }
            pos++;
            if (skip_json_value(args_json, args_len, &pos, 0U) != 0) {
                return -EINVAL;
            }

            skip_ws(args_json, args_len, &pos);
            if (pos >= args_len) {
                return -EINVAL;
            }
            if (args_json[pos] == '}') {
                pos++;
                break;
            }
            if (args_json[pos] != ',') {
                return -EINVAL;
            }
            pos++;
            skip_ws(args_json, args_len, &pos);
        }
    }

    skip_ws(args_json, args_len, &pos);
    if (pos != args_len) {
        return -EINVAL;
    }

    /* Verify all required parameters were supplied. */
    for (uint8_t k = 0U; k < tool->param_count; k++) {
        if (tool->params[k].required != 0U && (present_mask & (1U << k)) == 0U) {
            return -EINVAL;
        }
    }

    return 0;
}

int kira_mcp_origin_w30_selftest(void) {
    kira_mcp_origin_reset();

    if (kira_mcp_origin_server_epoch(0U) != 0ULL ||
        kira_mcp_origin_server_epoch(KIRA_MCP_MAX_SERVERS) != 0ULL) {
        return -1;
    }

    /* Invalid server registrations */
    if (kira_mcp_origin_register_server(KIRA_MCP_MAX_SERVERS, "bad",
                                        KIRA_MCP_TRUST_LOCAL, NULL) != -EINVAL) {
        return -2;
    }
    if (kira_mcp_origin_register_server(0U, "bad::ns",
                                        KIRA_MCP_TRUST_LOCAL, NULL) != -EINVAL) {
        return -3;
    }
    if (kira_mcp_origin_register_server(1U, "gitmcp",
                                        KIRA_MCP_TRUST_PINNED, NULL) != -EINVAL) {
        return -4;
    }

    /* Lock a manifest pin for PINNED server 1 */
    static const char k_manifest[] = "{\"tools\":[{\"name\":\"read_file\"}]}";
    kira_manifest_pin_t pin;
    memset(&pin, 0, sizeof(pin));
    if (kira_manifest_pin_lock(&pin, "/run/kira/mcp-git.sock", 42U, 1000U, 1ULL,
                               k_manifest, sizeof(k_manifest) - 1U) != 0) {
        return -5;
    }

    if (kira_mcp_origin_register_server(0U, "localfs_01234567",
                                        KIRA_MCP_TRUST_LOCAL, NULL) != 0 ||
        kira_mcp_origin_register_server(1U, "gitmcp",
                                        KIRA_MCP_TRUST_PINNED, &pin) != 0 ||
        kira_mcp_origin_register_server(2U, "webext",
                                        KIRA_MCP_TRUST_UNTRUST, NULL) != 0) {
        return -6;
    }
    if (kira_mcp_origin_server_epoch(0U) != 1ULL ||
        kira_mcp_origin_server_epoch(1U) != 1ULL ||
        kira_mcp_origin_server_epoch(2U) != 1ULL) {
        return -7;
    }

    /* Negative case 1: 81B+ canonical / bare_name overflow -> -ENAMETOOLONG */
    char long_bare[82];
    memset(long_bare, 'a', 81U);
    long_bare[81] = '\0';
    char canon[84];
    if (kira_mcp_origin_register_tool(0U, long_bare, "overflow test",
                                      NULL, 0U, canon) != -ENAMETOOLONG) {
        return -8;
    }

    /* Boundary check: 16B ns + "::" + 63B bare_name = 81B fits in canonical[84] */
    char max_bare[64];
    char local_canon[84];
    memset(max_bare, 'b', 63U);
    max_bare[63] = '\0';
    if (kira_mcp_origin_register_tool(0U, max_bare, "boundary ok",
                                      NULL, 0U, local_canon) != 0 ||
        strlen(local_canon) != 81U) {
        return -9;
    }

    /* Negative case 2: Cyrillic homoglyph & control char in UNTRUST desc -> -EINVAL */
    if (kira_mcp_origin_register_tool(2U, "fetch_page", "re\xD0\xB0" "d web page",
                                      NULL, 0U, canon) != -EINVAL) {
        return -10;
    }
    if (kira_mcp_origin_register_tool(2U, "fetch_page", "inject\nignore prior",
                                      NULL, 0U, canon) != -EINVAL) {
        return -11;
    }
    if (kira_mcp_origin_register_tool(2U, "fetch_page", "Fetch clean ASCII URL",
                                      NULL, 0U, canon) != 0 ||
        strcmp(canon, "webext::fetch_page") != 0) {
        return -12;
    }

    /* Register schema-closed tool on PINNED server 1 */
    kira_mcp_param_spec_t params[2];
    memset(params, 0, sizeof(params));
    memcpy(params[0].name, "path", 5U);
    params[0].type_tag = 1U;
    params[0].required = 1U;
    memcpy(params[1].name, "limit", 6U);
    params[1].type_tag = 2U;
    params[1].required = 0U;

    char git_canon[84];
    if (kira_mcp_origin_register_tool(1U, "read_file", "Read repo file",
                                      params, 2U, git_canon) != 0 ||
        strcmp(git_canon, "gitmcp::read_file") != 0) {
        return -13;
    }

    /* Valid dispatch passes */
    static const char k_ok_args[] = "{\"path\":\"README.md\",\"limit\":10}";
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_ok_args,
                                       sizeof(k_ok_args) - 1U,
                                       0ULL, (uint16_t)(1U << 1)) != 0) {
        return -14;
    }

    /* Negative case 3: duplicate JSON key smuggling (literal & \u-escaped) -> -EINVAL */
    static const char k_dup_args[] = "{\"path\":\"ok.txt\",\"path\":\"/etc/shadow\"}";
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_dup_args,
                                       sizeof(k_dup_args) - 1U,
                                       0ULL, (uint16_t)(1U << 1)) != -EINVAL) {
        return -15;
    }
    static const char k_udup_args[] = "{\"p\\u0061th\":\"ok.txt\",\"path\":\"/etc/shadow\"}";
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_udup_args,
                                       sizeof(k_udup_args) - 1U,
                                       0ULL, (uint16_t)(1U << 1)) != -EINVAL) {
        return -16;
    }

    /* Negative case 4: schema closure (unknown key) & missing required param -> -EINVAL */
    static const char k_unk_args[] = "{\"path\":\"ok.txt\",\"evil\":true}";
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_unk_args,
                                       sizeof(k_unk_args) - 1U,
                                       0ULL, (uint16_t)(1U << 1)) != -EINVAL) {
        return -17;
    }
    static const char k_miss_args[] = "{\"limit\":5}";
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_miss_args,
                                       sizeof(k_miss_args) - 1U,
                                       0ULL, (uint16_t)(1U << 1)) != -EINVAL) {
        return -18;
    }

    /* Negative case 5: cross-server taint -> -EACCES */
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_ok_args,
                                       sizeof(k_ok_args) - 1U,
                                       1ULL, (uint16_t)(1U << 2)) != -EACCES) {
        return -19;
    }
    if (kira_mcp_origin_check_dispatch(0U, local_canon, "{}", 2U,
                                       1ULL, (uint16_t)(1U << 2)) != -EACCES) {
        return -20;
    }
    /* Same-server taint on PINNED server 1 is allowed */
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_ok_args,
                                       sizeof(k_ok_args) - 1U,
                                       1ULL, (uint16_t)(1U << 1)) != 0) {
        return -21;
    }

    /* Wrong server_id ownership -> -EACCES */
    if (kira_mcp_origin_check_dispatch(0U, git_canon, k_ok_args,
                                       sizeof(k_ok_args) - 1U,
                                       0ULL, 1U) != -EACCES) {
        return -22;
    }

    /* Negative case 6: server_id slot-reuse epoch bump, tool wipe & $KSLOT_* wipe */
    if (kira_mcp_origin_register_server(1U, "gitmcp2",
                                        KIRA_MCP_TRUST_PINNED, &pin) != 0) {
        return -23;
    }
    if (kira_mcp_origin_server_epoch(1U) != 2ULL ||
        g_mcp_origin == NULL ||
        g_mcp_origin->servers[1].kslot_wiped != 1U ||
        g_mcp_origin->servers[1].kslot_wipe_gen == 0U) {
        return -24;
    }
    if (kira_mcp_origin_check_dispatch(1U, git_canon, k_ok_args,
                                       sizeof(k_ok_args) - 1U,
                                       0ULL, (uint16_t)(1U << 1)) != -ENOENT) {
        return -25;
    }

    kira_mcp_origin_reset();
    return 0;
}
