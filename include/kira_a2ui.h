#ifndef KIRA_A2UI_H
#define KIRA_A2UI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_UDS_FRAME_A2UI  5U
#define KIRA_A2UI_MAX_SLOTS  64U
#define KIRA_A2UI_NONCE_LEN  16U
#define KIRA_A2UI_MAX_TTL_MS 300000U

typedef enum {
    KIRA_A2UI_CARD = 1,
    KIRA_A2UI_DIFF_HUNK = 2,
    KIRA_A2UI_ACTION_PILL = 3,
    KIRA_A2UI_DECLASS_PILL = 4
} kira_a2ui_kind_t;

typedef struct {
    uint32_t kind;
    uint32_t ttl_ms;
    uint64_t created_ns;
    uint8_t nonce[KIRA_A2UI_NONCE_LEN];
    char title[96];
    char body[384];
    char action_id[64];
} kira_a2ui_frame_t;

typedef struct {
    uint8_t nonce[KIRA_A2UI_NONCE_LEN];
    uint64_t created_ns;
    uint64_t expires_ns;
    char action_id[64];
    uint8_t in_use;
    uint8_t consumed;
} kira_a2ui_slot_t;

typedef struct {
    kira_a2ui_slot_t slots[KIRA_A2UI_MAX_SLOTS];
    uint32_t next_slot;
} kira_a2ui_gate_t;

void kira_a2ui_gate_init(kira_a2ui_gate_t *g);

int kira_a2ui_mint(kira_a2ui_gate_t *g,
                   kira_a2ui_kind_t kind,
                   const char *title,
                   const char *body,
                   const char *action_id,
                   uint32_t ttl_ms,
                   uint64_t now_ns,
                   kira_a2ui_frame_t *out_frame);

int kira_a2ui_consume_nonce(kira_a2ui_gate_t *g,
                            const uint8_t nonce[KIRA_A2UI_NONCE_LEN],
                            const char *expected_action_id,
                            uint64_t now_ns);

int kira_a2ui_frame_to_json(const kira_a2ui_frame_t *f,
                            char *buf,
                            size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_A2UI_H */
