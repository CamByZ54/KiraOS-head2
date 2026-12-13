#ifndef KIRA_ARG_PROVENANCE_H
#define KIRA_ARG_PROVENANCE_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KIRA_PROV_USER_DIRECT   = 0,
    KIRA_PROV_LOCAL_TRUSTED = 1,
    KIRA_PROV_TOOL_OUTPUT   = 2,
    KIRA_PROV_UNTRUSTED_WEB = 3
} kira_prov_source_t;

typedef struct {
    uint64_t           lease_id;
    uint64_t           issued_ms;
    uint64_t           ttl_ms;
    uint32_t           allowed_tool_mask;
    kira_prov_source_t max_source;
    bool               active;
} kira_arg_prov_lease_t;

static inline bool kira_arg_prov_is_tainted(kira_prov_source_t src) {
    return src >= KIRA_PROV_TOOL_OUTPUT;
}

static inline int kira_arg_prov_check(const kira_arg_prov_lease_t *lease,
                                      uint32_t tool_bit,
                                      kira_prov_source_t arg_src,
                                      uint64_t now_ms,
                                      const char *arg_val) {
    if (!lease || !lease->active || tool_bit == 0U ||
        (tool_bit & (tool_bit - 1U)) != 0U) {
        return -EINVAL;
    }

    if (lease->ttl_ms == 0U || now_ms < lease->issued_ms ||
        (now_ms - lease->issued_ms) > lease->ttl_ms) {
        return -ETIMEDOUT;
    }

    if ((lease->allowed_tool_mask & tool_bit) != tool_bit ||
        arg_src > lease->max_source) {
        return -EACCES;
    }

    if (arg_val != NULL && kira_arg_prov_is_tainted(arg_src)) {
        for (const char *p = arg_val; *p != '\0'; ++p) {
            char c = *p;
            if (c == ';' || c == '|' || c == '&' || c == '`' ||
                c == '$' || c == '\\' || c == '\n' || c == '\r') {
                return -EPERM;
            }
        }
        if (strstr(arg_val, "..") != NULL) {
            return -EPERM;
        }
    }

    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ARG_PROVENANCE_H */
