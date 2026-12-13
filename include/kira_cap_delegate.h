#ifndef KIRA_CAP_DELEGATE_H
#define KIRA_CAP_DELEGATE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CAP_MAX_DEPTH 8
#define KIRA_CAP_LEDGER_SLOTS 64
#define KIRA_CAP_MAX_DELEGATE_TTL_MS 86400000ULL

typedef enum {
    KIRA_CAP_OK = 0,
    KIRA_CAP_ERR_INVAL = -1,
    KIRA_CAP_ERR_MAC = -2,
    KIRA_CAP_ERR_EXPIRED = -3,
    KIRA_CAP_ERR_TOOL = -4,
    KIRA_CAP_ERR_ESCALATION = -5,
    KIRA_CAP_ERR_DEPTH = -6,
    KIRA_CAP_ERR_BUDGET = -7,
    KIRA_CAP_ERR_LEDGER_FULL = -8,
    KIRA_CAP_ERR_REVOKED = -9
} kira_cap_err_t;

typedef struct {
    uint64_t session_epoch;
    uint64_t token_id;
    uint64_t exp_mono_ns;
    uint64_t tool_mask;
    uint32_t root_handle_id;
    uint32_t budget;
    uint8_t depth;
    uint8_t mac[32];
} kira_cap_tok_t;

typedef struct {
    uint64_t session_epoch;
    uint64_t token_id;
    uint32_t remaining;
    uint8_t active;
} kira_cap_ledger_entry_t;

typedef struct {
    kira_cap_ledger_entry_t slots[KIRA_CAP_LEDGER_SLOTS];
} kira_cap_ledger_t;

void kira_cap_ledger_init(kira_cap_ledger_t *ledger);

int kira_cap_sign(kira_cap_tok_t *tok, const uint8_t key[32]);

int kira_cap_delegate_child(kira_cap_ledger_t *ledger,
                            const kira_cap_tok_t *parent,
                            uint64_t child_token_id,
                            uint64_t child_tool_mask,
                            uint32_t child_budget,
                            uint64_t child_exp_ns,
                            const uint8_t key[32],
                            kira_cap_tok_t *child_out);

int kira_cap_verify_consume(kira_cap_ledger_t *ledger,
                            const kira_cap_tok_t *tok,
                            uint64_t now_mono_ns,
                            uint64_t required_tool_bit,
                            const uint8_t key[32]);

int kira_cap_delegate_w29_selftest(void);

int kira_cap_delegate_attenuate_check(uint64_t parent_mask,
                                      uint64_t child_mask,
                                      uint64_t now_ms,
                                      uint64_t expiry_ms,
                                      int revoked);

int kira_cap_delegate_attenuate_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CAP_DELEGATE_H */
