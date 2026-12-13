#ifndef KIRA_VERIFIER_H
#define KIRA_VERIFIER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KIRA_FAULT_NONE = 0,
    KIRA_FAULT_ENOMEM = 1,
    KIRA_FAULT_ENOSPC = 2,
    KIRA_FAULT_EINTR = 3,
    KIRA_FAULT_SHORT_READ = 4
} kira_fault_kind_t;

typedef struct {
    uint64_t seed;
    uint32_t callsite_hash;
    uint32_t nth_call;
    kira_fault_kind_t kind;
} kira_verifier_cfg_t;

/* Parse fault name ("enomem", "enospc", "eintr", "short-read") into enum;
 * returns KIRA_FAULT_NONE for NULL or unrecognized names. */
kira_fault_kind_t kira_verifier_parse_fault(const char *name);

/* Return canonical lowercase name for a fault kind ("none" for unknown). */
const char *kira_verifier_fault_name(kira_fault_kind_t kind);

/* Deterministic FNV-1a 32-bit hash of tag mixed with 64-bit seed.
 * Never returns 0 so real callsite hashes never collide with the 0 wildcard. */
uint32_t kira_verifier_hash_callsite(uint64_t seed, const char *tag);

/* Return 1 iff cfg is valid and active, nth_call > 0, call_index == nth_call,
 * and callsite_hash matches (or cfg->callsite_hash == 0 wildcard). */
int kira_verifier_should_inject(const kira_verifier_cfg_t *cfg,
                                uint32_t callsite_hash,
                                uint32_t call_index);

/* Format verifier configuration and injection state as a JSON object into out.
 * Returns number of bytes written (excluding NUL) on success, or -1 on invalid
 * arguments or insufficient buffer capacity. */
int kira_verifier_format_json(const kira_verifier_cfg_t *cfg,
                              int injected,
                              char *out,
                              size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VERIFIER_H */
