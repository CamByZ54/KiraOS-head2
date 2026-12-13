/*
 * KiraOS Wave 45 Team 4 (W4 Kira-CaMeLTaint)
 * CaMeL-inspired dual-LLM capability & data-flow taint tracker for KiraMCP v2.
 *
 * Pure ISO C11 (-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3)
 * Zero heap allocation, 0 B static mutable .bss (caller-owned state).
 */

#ifndef KIRA_W45_CAMEL_TAINT_H
#define KIRA_W45_CAMEL_TAINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_W45_CAMEL_MAX_VALUES      64U
#define KIRA_W45_CAMEL_CAP_SIG_LEN     32U
#define KIRA_W45_CAMEL_KEY_LEN         32U
#define KIRA_W45_CAMEL_INVALID_VAL_ID  0U

/* Value provenance taint labels (monotonic bitwise-OR bitmask). */
typedef enum kira_w45_taint_label {
    KIRA_TAINT_NONE           = 0U,
    KIRA_TAINT_USER_TRUSTED   = (1U << 0),
    KIRA_TAINT_TOOL_UNTRUSTED = (1U << 1),
    KIRA_TAINT_WEB_UNTRUSTED  = (1U << 2),
    KIRA_TAINT_SECRET_VAULT   = (1U << 3)
} kira_w45_taint_label_t;

#define KIRA_TAINT_VALID_MASK                                                \
    ((uint32_t)(KIRA_TAINT_USER_TRUSTED | KIRA_TAINT_TOOL_UNTRUSTED |        \
                KIRA_TAINT_WEB_UNTRUSTED | KIRA_TAINT_SECRET_VAULT))

#define KIRA_TAINT_UNTRUSTED_MASK                                            \
    ((uint32_t)(KIRA_TAINT_TOOL_UNTRUSTED | KIRA_TAINT_WEB_UNTRUSTED))

/* Tool execution sink classes. */
typedef enum kira_w45_sink_class {
    KIRA_SINK_READ_ONLY          = 0,
    KIRA_SINK_EXEC_SHELL         = 1,
    KIRA_SINK_NET_EGRESS         = 2,
    KIRA_SINK_APPLE_TCC_KEYCHAIN = 3
} kira_w45_sink_class_t;

/* Fail-closed policy & API status codes (0 = ALLOW/OK, negative = DENY/ERR). */
typedef enum kira_w45_camel_decision {
    KIRA_CAMEL_ALLOW                     =  0,
    KIRA_CAMEL_DENY_UNTRUSTED_SINK       = -1,
    KIRA_CAMEL_DENY_SECRET_EGRESS        = -2,
    KIRA_CAMEL_DENY_INVALID_CAP_TOKEN    = -3,
    KIRA_CAMEL_DENY_UNKNOWN_VALUE        = -4,
    KIRA_CAMEL_DENY_UNKNOWN_SINK         = -5,
    KIRA_CAMEL_DENY_INVALID_ARG          = -6,
    KIRA_CAMEL_DENY_TABLE_FULL           = -7,
    KIRA_CAMEL_DENY_UNINITIALIZED        = -8,
    KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE = -9
} kira_w45_camel_decision_t;

/* Signed user capability token authorizing a specific untrusted value at a sink. */
typedef struct kira_w45_camel_cap_token {
    uint32_t val_id;
    uint32_t sink;
    uint32_t approved_taint_mask;
    uint64_t nonce;
    uint64_t expires_tick;
    uint8_t  signature[KIRA_W45_CAMEL_CAP_SIG_LEN];
} kira_w45_camel_cap_token_t;

/* Tracked value entry with provenance taint and derivation lineage. */
typedef struct kira_w45_camel_val {
    uint32_t id;
    uint32_t taint_mask;
    uint32_t parent_a;
    uint32_t parent_b;
    uint8_t  in_use;
    uint8_t  reserved[3];
} kira_w45_camel_val_t;

/* Caller-owned CaMeL taint tracker context (zero heap, 0 B static .bss). */
typedef struct kira_w45_camel_ctx {
    uint32_t             magic;
    uint32_t             next_id;
    uint32_t             count;
    uint32_t             denied_count;
    uint32_t             allowed_count;
    uint64_t             current_tick;
    uint8_t              user_cap_key[KIRA_W45_CAMEL_KEY_LEN];
    uint8_t              has_cap_key;
    uint8_t              reserved[7];
    kira_w45_camel_val_t values[KIRA_W45_CAMEL_MAX_VALUES];
} kira_w45_camel_ctx_t;

/*
 * Initialize a caller-owned CaMeL taint tracker context.
 * If user_cap_key is NULL and key_len is 0, capability tokens are disabled
 * (strict fail-closed mode where untrusted sinks can never be approved).
 */
int kira_w45_camel_init(kira_w45_camel_ctx_t *ctx,
                        const uint8_t *user_cap_key,
                        size_t key_len);

/*
 * Register a new value with a non-empty valid provenance taint bitmask.
 * Writes the assigned non-zero value ID to *out_val_id on success.
 */
int kira_w45_camel_register_val(kira_w45_camel_ctx_t *ctx,
                                uint32_t taint_mask,
                                uint32_t *out_val_id);

/*
 * Monotonically propagate taint across two taint bitmasks (bitwise OR).
 */
uint32_t kira_w45_camel_merge_taint(uint32_t a, uint32_t b);

/*
 * Derive a new tracked value from two existing values using monotonic taint
 * propagation (kira_w45_camel_merge_taint) while recording parent lineage.
 */
int kira_w45_camel_derive_val(kira_w45_camel_ctx_t *ctx,
                              uint32_t val_a,
                              uint32_t val_b,
                              uint32_t *out_val_id);

/*
 * Query the current taint bitmask of a registered value.
 */
int kira_w45_camel_get_taint(const kira_w45_camel_ctx_t *ctx,
                             uint32_t val_id,
                             uint32_t *out_taint_mask);

/*
 * Mint a signed user capability token bound to (val_id, sink, approved_taint_mask,
 * nonce, expires_tick) using HMAC-SHA256 under ctx->user_cap_key.
 * Refuses to mint tokens approving SECRET_VAULT at NET_EGRESS.
 */
int kira_w45_camel_sign_cap_token(const kira_w45_camel_ctx_t *ctx,
                                  uint32_t val_id,
                                  kira_w45_sink_class_t sink,
                                  uint32_t approved_taint_mask,
                                  uint64_t nonce,
                                  uint64_t expires_tick,
                                  kira_w45_camel_cap_token_t *out_token);

/*
 * Evaluate the fail-closed CaMeL sink policy for a registered value.
 * - SECRET_VAULT at NET_EGRESS is ALWAYS denied, even with a capability token.
 * - TOOL_UNTRUSTED or WEB_UNTRUSTED at EXEC_SHELL, NET_EGRESS, or
 *   APPLE_TCC_KEYCHAIN is denied unless cap_token is non-NULL and cryptographically
 *   valid for this value, sink, and untrusted taint bits.
 * - Unknown values, unknown sinks, or invalid provenance fail closed.
 */
int kira_w45_camel_check_sink(kira_w45_camel_ctx_t *ctx,
                              uint32_t val_id,
                              kira_w45_sink_class_t sink,
                              const kira_w45_camel_cap_token_t *cap_token);

/*
 * Self-contained verification suite (returns 0 on PASS, negative on failure).
 */
int kira_w45_camel_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_CAMEL_TAINT_H */
