#ifndef KIRA_W42_CAPGATE_H
#define KIRA_W42_CAPGATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS V4 Kira-CapGate (KiraMCP v2 capability-attenuated tool execution gate)
 * Pure ISO C11, caller-owned state (0 B static .bss), zero heap, zero libm.
 */

/* Capability scope bitmask constants */
#define KIRA_W42_CAPGATE_SCOPE_NONE        (0U)
#define KIRA_W42_CAPGATE_SCOPE_READ        (1U << 0)
#define KIRA_W42_CAPGATE_SCOPE_WRITE       (1U << 1)
#define KIRA_W42_CAPGATE_SCOPE_EXEC        (1U << 2)
#define KIRA_W42_CAPGATE_SCOPE_NET         (1U << 3)
#define KIRA_W42_CAPGATE_SCOPE_DESTRUCTIVE (1U << 4)
#define KIRA_W42_CAPGATE_SCOPE_ALL         (0x1FU)

/* Required O_NOFOLLOW flag bit (Linux x86_64/arm64 0x20000) */
#define KIRA_W42_CAP_O_NOFOLLOW            (0x20000U)
#define KIRA_W42_CAPGATE_O_NOFOLLOW        KIRA_W42_CAP_O_NOFOLLOW

/* Maximum accepted path length (excluding NUL terminator) */
#define KIRA_W42_CAPGATE_MAX_PATH_LEN      (4095U)

/* Status codes (0 = allow/success, negative = fail-closed denial/error) */
#define KIRA_W42_CAPGATE_OK                 (0)
#define KIRA_W42_CAPGATE_ERR_NULL           (-1)
#define KIRA_W42_CAPGATE_ERR_SCOPE          (-2)
#define KIRA_W42_CAPGATE_ERR_QUOTA          (-3)
#define KIRA_W42_CAPGATE_ERR_CONFIRM        (-4)
#define KIRA_W42_CAPGATE_ERR_NOFOLLOW       (-5)
#define KIRA_W42_CAPGATE_ERR_PATH_INVALID   (-6)
#define KIRA_W42_CAPGATE_ERR_PATH_TRAVERSAL (-7)
#define KIRA_W42_CAPGATE_ERR_PATH_FORBIDDEN (-8)
#define KIRA_W42_CAPGATE_ERR_NONCE          (-9)

/* Caller-owned capability token */
typedef struct kira_w42_capgate_token {
    uint32_t scope_mask;
    uint32_t max_calls;
    uint32_t calls_used;
    uint32_t confirmed_mask;
    uint64_t nonce_tag;
} kira_w42_capgate_token_t;

/*
 * Initialize a root capability token.
 * Rejects NULL token, unknown scope bits, or zero nonce_tag.
 */
int kira_w42_capgate_init(kira_w42_capgate_token_t *tok,
                          uint32_t scope_mask,
                          uint32_t max_calls,
                          uint64_t nonce_tag);

/*
 * Strictly monotonic capability attenuation.
 * Fails closed if parent/out_child is NULL, parent nonce_tag is 0,
 * child_mask requests bits outside parent->scope_mask (or unknown bits),
 * or max_calls exceeds parent's remaining call budget.
 */
int kira_w42_capgate_attenuate(const kira_w42_capgate_token_t *parent,
                               uint32_t child_mask,
                               uint32_t max_calls,
                               kira_w42_capgate_token_t *out_child);

/*
 * Validate a NUL-terminated filesystem path and open_flags before tool I/O.
 * Requires KIRA_W42_CAP_O_NOFOLLOW (0x20000U) in open_flags.
 * Rejects NULL/empty/overlong/control-char paths, ".." traversal segments,
 * and /proc, /sys, or /etc/shadow escapes (including redundant slashes or /./).
 */
int kira_w42_capgate_check_path(const char *path, uint32_t open_flags);

/*
 * Length-bounded variant of kira_w42_capgate_check_path that also rejects
 * embedded NUL bytes within path[0..path_len-1].
 */
int kira_w42_capgate_check_path_n(const char *path,
                                  size_t path_len,
                                  uint32_t open_flags);

/*
 * Authorize a tool invocation against a capability token.
 * Fails closed if tok is NULL, nonce_tag is 0, req_mask is 0 or contains
 * ungranted/unknown bits, DESTRUCTIVE is requested without user_confirmed,
 * or calls_used >= max_calls. Increments calls_used only on allow.
 */
int kira_w42_capgate_authorize(kira_w42_capgate_token_t *tok,
                               uint32_t req_mask,
                               bool user_confirmed);

/*
 * Self-contained verification suite. Returns 0 on PASS, negative on FAIL.
 */
int kira_w42_capgate_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W42_CAPGATE_H */
