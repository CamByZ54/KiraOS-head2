/*
 * KiraOS v0.1.0-alpha — KiraSpotlightActions Typed Action Registry (RFC-W23-T2 Y8)
 *
 * Clean-room pure-C11 fixed-capacity registry mapping namespaced Quick-Keys
 * (<ns>.<verb>) to typed MCP tool descriptors and destructive-action flags.
 */

#ifndef KIRA_ACTION_REGISTRY_H
#define KIRA_ACTION_REGISTRY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_ACTION_MAX_ENTRIES 64U

#define KIRA_INTENT_TAINT_NONE         0u
#define KIRA_INTENT_TAINT_UNTRUSTED_FS (1u << 0)
#define KIRA_INTENT_TAINT_LLM          (1u << 1)

typedef enum {
    KIRA_PARAM_NONE = 0,
    KIRA_PARAM_STR  = 1,
    KIRA_PARAM_INT  = 2,
    KIRA_PARAM_PATH = 3,
    KIRA_PARAM_ENUM = 4
} kira_action_param_t;

typedef struct {
    char quick_key[16];
    char mcp_tool[48];
    char label[64];
    kira_action_param_t param_type;
    uint8_t requires_confirm;
} kira_action_entry_t;

typedef struct {
    char     action_id[16];
    uint32_t caller_uid;
    uint32_t taint_mask;
    uint64_t consent_nonce;
    uint8_t  hmac_tag[32];
} kira_appintent_req_t;

typedef struct {
    kira_action_entry_t items[KIRA_ACTION_MAX_ENTRIES];
    size_t count;
    uint64_t active_consent_nonce;
    uint32_t consent_caller_uid;
    uint32_t nonce_seq;
    char consent_action_id[16];
    uint8_t consent_active;
} kira_action_registry_t;

/*
 * Initializes an action registry to an empty, zeroed state.
 * Safe to call with NULL (no-op).
 */
void kira_action_registry_init(kira_action_registry_t *reg);

/*
 * Registers a typed Spotlight action into reg.
 *
 * Validation rules:
 *  - quick_key must be non-empty, fit in 15 chars + NUL, use only [a-z0-9_.-],
 *    be namespaced (<ns>.<verb>) with at least one '.' and no leading,
 *    trailing, or consecutive dots, and not already exist in reg.
 *  - mcp_tool must be non-empty, fit in 47 chars + NUL, with no control chars
 *    or whitespace.
 *  - label must be non-empty, fit in 63 chars + NUL, with no control chars and
 *    at least one non-space character.
 *  - ptype must be a valid kira_action_param_t enumerator.
 *
 * Returns 0 on success, or -1 on validation failure, duplicate key, or full
 * registry.
 */
int kira_action_register(kira_action_registry_t *reg,
                         const char *quick_key,
                         const char *mcp_tool,
                         const char *label,
                         kira_action_param_t ptype,
                         uint8_t requires_confirm);

/*
 * Looks up a registered action entry by exact quick_key.
 * Returns a pointer to the entry in reg, or NULL if not found or invalid input.
 */
const kira_action_entry_t *kira_action_find_key(const kira_action_registry_t *reg,
                                                const char *quick_key);

/* RFC-W48 N215 / M9: Single-use consent nonce gate & typed AppIntent dispatch. */
uint64_t kira_action_mint_consent_nonce(kira_action_registry_t *reg, const char *action_id,
                                        uint32_t caller_uid, uint8_t out_hmac_tag[32]);
int kira_action_dispatch_appintent(kira_action_registry_t *reg, const kira_appintent_req_t *req);
int kira_action_w48_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ACTION_REGISTRY_H */
