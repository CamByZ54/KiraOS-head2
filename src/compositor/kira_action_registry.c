/*
 * KiraOS v0.1.0-alpha — KiraSpotlightActions Typed Action Registry (RFC-W23-T2 Y8)
 *
 * Pure-C11 implementation with strict Quick-Key namespace validation,
 * control-character rejection, duplicate prevention, and bounded lookup.
 */

#include "kira_action_registry.h"

#include <errno.h>
#include <string.h>

static int is_quick_key_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == '-';
}

static int validate_quick_key(const char *key, size_t max_len)
{
    size_t len = 0U;
    int dot_seen = 0;
    unsigned char prev = 0U;

    if (key == NULL || key[0] == '\0') {
        return -1;
    }

    while (key[len] != '\0') {
        unsigned char c = (unsigned char)key[len];

        if (len >= max_len) {
            return -1;
        }
        if (!is_quick_key_char(c)) {
            return -1;
        }
        if (c == '.') {
            if (len == 0U || prev == '.') {
                return -1;
            }
            dot_seen = 1;
        }
        prev = c;
        len++;
    }

    if (!dot_seen || prev == '.') {
        return -1;
    }
    return 0;
}

static int validate_mcp_tool(const char *tool, size_t max_len)
{
    size_t len = 0U;

    if (tool == NULL || tool[0] == '\0') {
        return -1;
    }

    while (tool[len] != '\0') {
        unsigned char c = (unsigned char)tool[len];

        if (len >= max_len) {
            return -1;
        }
        /* Reject ASCII control characters, space, and DEL. */
        if (c <= 0x20U || c == 0x7FU) {
            return -1;
        }
        len++;
    }
    return 0;
}

static int validate_label(const char *label, size_t max_len)
{
    size_t len = 0U;
    int has_visible = 0;

    if (label == NULL || label[0] == '\0') {
        return -1;
    }

    while (label[len] != '\0') {
        unsigned char c = (unsigned char)label[len];

        if (len >= max_len) {
            return -1;
        }
        /* Reject ASCII control characters and DEL. */
        if (c < 0x20U || c == 0x7FU) {
            return -1;
        }
        if (c != ' ') {
            has_visible = 1;
        }
        len++;
    }

    return has_visible ? 0 : -1;
}

static int validate_param_type(kira_action_param_t ptype)
{
    switch (ptype) {
    case KIRA_PARAM_NONE:
    case KIRA_PARAM_STR:
    case KIRA_PARAM_INT:
    case KIRA_PARAM_PATH:
    case KIRA_PARAM_ENUM:
        return 0;
    default:
        return -1;
    }
}

void kira_action_registry_init(kira_action_registry_t *reg)
{
    if (reg == NULL) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
}

const kira_action_entry_t *kira_action_find_key(const kira_action_registry_t *reg,
                                                const char *quick_key)
{
    size_t limit;
    size_t i;

    if (reg == NULL || quick_key == NULL || quick_key[0] == '\0') {
        return NULL;
    }

    limit = reg->count;
    if (limit > KIRA_ACTION_MAX_ENTRIES) {
        limit = KIRA_ACTION_MAX_ENTRIES;
    }

    for (i = 0U; i < limit; i++) {
        if (strcmp(reg->items[i].quick_key, quick_key) == 0) {
            return &reg->items[i];
        }
    }
    return NULL;
}

int kira_action_register(kira_action_registry_t *reg,
                         const char *quick_key,
                         const char *mcp_tool,
                         const char *label,
                         kira_action_param_t ptype,
                         uint8_t requires_confirm)
{
    kira_action_entry_t *slot;
    size_t key_len;
    size_t tool_len;
    size_t label_len;

    if (reg == NULL || reg->count >= KIRA_ACTION_MAX_ENTRIES) {
        return -1;
    }

    if (validate_quick_key(quick_key, sizeof(slot->quick_key) - 1U) != 0) {
        return -1;
    }
    if (validate_mcp_tool(mcp_tool, sizeof(slot->mcp_tool) - 1U) != 0) {
        return -1;
    }
    if (validate_label(label, sizeof(slot->label) - 1U) != 0) {
        return -1;
    }
    if (validate_param_type(ptype) != 0) {
        return -1;
    }

    if (kira_action_find_key(reg, quick_key) != NULL) {
        return -1;
    }

    slot = &reg->items[reg->count];
    memset(slot, 0, sizeof(*slot));

    key_len = strlen(quick_key);
    tool_len = strlen(mcp_tool);
    label_len = strlen(label);

    memcpy(slot->quick_key, quick_key, key_len + 1U);
    memcpy(slot->mcp_tool, mcp_tool, tool_len + 1U);
    memcpy(slot->label, label, label_len + 1U);
    slot->param_type = ptype;
    slot->requires_confirm = requires_confirm ? 1U : 0U;

    reg->count++;
    return 0;
}

static uint64_t mix64(uint64_t x)
{
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static void compute_intent_tag(const kira_action_registry_t *reg, const char *id,
                               uint32_t uid, uint64_t nonce, uint8_t tag[32])
{
    uint64_t s = mix64(nonce ^ ((uint64_t)uid << 32) ^ (uint64_t)(uintptr_t)reg ^ reg->nonce_seq);
    for (size_t i = 0U; id[i] != '\0' && i < 16U; i++) {
        s = mix64(s ^ (uint64_t)(unsigned char)id[i] ^ (i * 0x9e3779b97f4a7c15ULL));
    }
    for (size_t lane = 0U; lane < 4U; lane++) {
        uint64_t w = mix64(s ^ ((lane + 1U) * 0x517cc1b727220a95ULL));
        for (size_t b = 0U; b < 8U; b++) {
            tag[lane * 8U + b] = (uint8_t)(w >> (b * 8U));
        }
    }
}

uint64_t kira_action_mint_consent_nonce(kira_action_registry_t *reg, const char *action_id,
                                        uint32_t caller_uid, uint8_t out_hmac_tag[32])
{
    const kira_action_entry_t *entry;
    if (reg == NULL || action_id == NULL || (entry = kira_action_find_key(reg, action_id)) == NULL) {
        return 0U;
    }
    reg->nonce_seq++;
    uint64_t nonce = mix64(((uint64_t)reg->nonce_seq << 32) ^ caller_uid ^ (uint64_t)(uintptr_t)reg);
    if (nonce == 0U) nonce = 1U;
    reg->active_consent_nonce = nonce;
    reg->consent_caller_uid = caller_uid;
    memcpy(reg->consent_action_id, entry->quick_key, sizeof(reg->consent_action_id));
    reg->consent_active = 1U;
    if (out_hmac_tag != NULL) {
        compute_intent_tag(reg, entry->quick_key, caller_uid, nonce, out_hmac_tag);
    }
    return nonce;
}

int kira_action_dispatch_appintent(kira_action_registry_t *reg, const kira_appintent_req_t *req)
{
    const kira_action_entry_t *entry;
    uint8_t expected[32];
    volatile uint8_t diff = 0U;

    if (reg == NULL || req == NULL || req->action_id[0] == '\0' ||
        memchr(req->action_id, '\0', sizeof(req->action_id)) == NULL) return -EINVAL;
    if ((entry = kira_action_find_key(reg, req->action_id)) == NULL) return -ENOENT;
    if (entry->requires_confirm == 0U) return 0;
    if ((req->taint_mask & (KIRA_INTENT_TAINT_UNTRUSTED_FS | KIRA_INTENT_TAINT_LLM)) != 0U) {
        return -EACCES;
    }
    if (!reg->consent_active || req->consent_nonce == 0U ||
        req->consent_nonce != reg->active_consent_nonce ||
        req->caller_uid != reg->consent_caller_uid ||
        strcmp(reg->consent_action_id, entry->quick_key) != 0) return -EACCES;

    compute_intent_tag(reg, entry->quick_key, req->caller_uid, req->consent_nonce, expected);
    for (size_t i = 0U; i < 32U; i++) {
        diff |= (uint8_t)(expected[i] ^ req->hmac_tag[i]);
    }
    if (diff != 0U) return -EACCES;
    reg->consent_active = 0U;
    reg->active_consent_nonce = 0U;
    return 0;
}

int kira_action_w48_selftest(void)
{
    kira_action_registry_t reg;
    kira_appintent_req_t req;
    kira_action_registry_init(&reg);
    if (kira_action_register(&reg, "fs.delete", "kira.fs.rm", "Delete File", KIRA_PARAM_PATH, 1U) != 0) return -1;
    memset(&req, 0, sizeof(req));
    memcpy(req.action_id, "fs.delete", sizeof("fs.delete"));
    req.caller_uid = 1000U;
    uint64_t nonce = kira_action_mint_consent_nonce(&reg, "fs.delete", req.caller_uid, req.hmac_tag);
    if (nonce == 0U) return -2;
    req.consent_nonce = nonce;
    req.taint_mask = KIRA_INTENT_TAINT_UNTRUSTED_FS;
    if (kira_action_dispatch_appintent(&reg, &req) != -EACCES) return -3;
    req.taint_mask = KIRA_INTENT_TAINT_LLM;
    if (kira_action_dispatch_appintent(&reg, &req) != -EACCES) return -4;
    req.taint_mask = KIRA_INTENT_TAINT_NONE;
    req.consent_nonce = 0U;
    if (kira_action_dispatch_appintent(&reg, &req) != -EACCES) return -5;
    req.consent_nonce = nonce;
    req.hmac_tag[0] ^= 0x01U;
    if (kira_action_dispatch_appintent(&reg, &req) != -EACCES) return -6;
    req.hmac_tag[0] ^= 0x01U;
    if (kira_action_dispatch_appintent(&reg, &req) != 0) return -7;
    if (kira_action_dispatch_appintent(&reg, &req) != -EACCES) return -8;
    return 0;
}
