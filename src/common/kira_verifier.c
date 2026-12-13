#define _GNU_SOURCE

#include "kira_verifier.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int kira_verifier_is_active_fault(kira_fault_kind_t kind) {
    switch (kind) {
        case KIRA_FAULT_ENOMEM:
        case KIRA_FAULT_ENOSPC:
        case KIRA_FAULT_EINTR:
        case KIRA_FAULT_SHORT_READ:
            return 1;
        case KIRA_FAULT_NONE:
        default:
            return 0;
    }
}

kira_fault_kind_t kira_verifier_parse_fault(const char *name) {
    if (name == NULL) {
        return KIRA_FAULT_NONE;
    }
    if (strcmp(name, "enomem") == 0) {
        return KIRA_FAULT_ENOMEM;
    }
    if (strcmp(name, "enospc") == 0) {
        return KIRA_FAULT_ENOSPC;
    }
    if (strcmp(name, "eintr") == 0) {
        return KIRA_FAULT_EINTR;
    }
    if (strcmp(name, "short-read") == 0) {
        return KIRA_FAULT_SHORT_READ;
    }
    return KIRA_FAULT_NONE;
}

const char *kira_verifier_fault_name(kira_fault_kind_t kind) {
    switch (kind) {
        case KIRA_FAULT_ENOMEM:
            return "enomem";
        case KIRA_FAULT_ENOSPC:
            return "enospc";
        case KIRA_FAULT_EINTR:
            return "eintr";
        case KIRA_FAULT_SHORT_READ:
            return "short-read";
        case KIRA_FAULT_NONE:
        default:
            return "none";
    }
}

uint32_t kira_verifier_hash_callsite(uint64_t seed, const char *tag) {
    uint32_t h = 2166136261u;
    const uint32_t prime = 16777619u;

    for (unsigned int i = 0; i < 8u; i++) {
        h ^= (uint32_t)((seed >> (i * 8u)) & 0xffu);
        h *= prime;
    }

    if (tag != NULL) {
        for (const unsigned char *p = (const unsigned char *)tag; *p != '\0'; p++) {
            h ^= (uint32_t)(*p);
            h *= prime;
        }
    }

    if (h == 0u) {
        h = 1u;
    }
    return h;
}

int kira_verifier_should_inject(const kira_verifier_cfg_t *cfg,
                                uint32_t callsite_hash,
                                uint32_t call_index) {
    if (cfg == NULL) {
        return 0;
    }
    if (!kira_verifier_is_active_fault(cfg->kind)) {
        return 0;
    }
    if (cfg->nth_call == 0u || call_index != cfg->nth_call) {
        return 0;
    }
    if (cfg->callsite_hash != 0u && cfg->callsite_hash != callsite_hash) {
        return 0;
    }
    return 1;
}

int kira_verifier_format_json(const kira_verifier_cfg_t *cfg,
                              int injected,
                              char *out,
                              size_t cap) {
    if (cfg == NULL || out == NULL || cap == 0u) {
        return -1;
    }

    const char *fault_name = kira_verifier_fault_name(cfg->kind);
    int n = snprintf(
        out,
        cap,
        "{\"seed\":%" PRIu64 ",\"callsite_hash\":%" PRIu32
        ",\"nth_call\":%" PRIu32 ",\"fault\":\"%s\",\"injected\":%s}",
        cfg->seed,
        cfg->callsite_hash,
        cfg->nth_call,
        fault_name,
        injected ? "true" : "false");

    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return -1;
    }
    return n;
}
