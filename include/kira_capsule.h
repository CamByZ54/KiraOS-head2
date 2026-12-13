#ifndef KIRA_CAPSULE_H
#define KIRA_CAPSULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_cgroupv2.h"
#include "kira_passkey_ecdsa.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v0.1.0-alpha — Unified ISRCC Capsule & IB-HACT Hardware-Attested
 * Intent Ticket (RFC-W21-T1-B Part 2) + Wave 12 N11/N16 Monotonic Resource
 * Attenuation (Network Mode & Memory Budget Tier).
 *
 * Provides:
 *   1. Atomic 3-way capsule revocation (monotonic intent_epoch bump +
 *      revoked latch, async io_uring cancellation callback, and cgroup v2
 *      cgroup.kill write).
 *   2. IB-HACT (Intent-Bound Hardware-Attested Capability Ticket) verification
 *      with RAM-only monotonic nonce anti-replay (zero TPM NV flash wear),
 *      constant-time tool SHA-256 pinning, forbidden taint-mask enforcement,
 *      and canonical 76-byte transcript signature verification.
 *   3. Monotonic network-mode and memory-tier/budget attenuation checks across
 *      delegated capsules to prevent privilege or budget escalation.
 */

#define KIRA_CAPSULE_HASH_LEN            32u
#define KIRA_CAPSULE_SIG_LEN             KIRA_PKECDSA_RAW_SIG_LEN /* 64u */
#define KIRA_HACT_TRANSCRIPT_LEN         76u

/* Error codes returned by kira_capsule_* and kira_hact_* functions (0 = OK) */
typedef enum {
    KIRA_CAPSULE_OK                  =  0,
    KIRA_CAPSULE_ERR_INVALID_ARG     = -1,
    KIRA_CAPSULE_ERR_REVOKED         = -2,
    KIRA_CAPSULE_ERR_CANCEL_FAILED   = -3,
    KIRA_CAPSULE_ERR_CGROUP_KILL     = -4,
    KIRA_CAPSULE_ERR_NONCE_REPLAY    = -5,
    KIRA_CAPSULE_ERR_TOOL_MISMATCH   = -6,
    KIRA_CAPSULE_ERR_TAINT_FORBIDDEN = -7,
    KIRA_CAPSULE_ERR_SIG_INVALID     = -8
} kira_capsule_err_t;

/* Capsule network egress mode (ordered from most restricted to least restricted) */
typedef enum {
    KIRA_CAP_NET_NONE      = 0,
    KIRA_CAP_NET_ALLOWLIST = 1
} kira_cap_net_mode_t;

/* Capsule memory budget tier (ordered from lowest priority/budget to highest) */
typedef enum {
    KIRA_CAP_MEM_WORKER     = 0,
    KIRA_CAP_MEM_BACKGROUND = 1,
    KIRA_CAP_MEM_FOREGROUND = 2
} kira_cap_mem_tier_t;

/* Unified ISRCC execution capsule handle */
typedef struct {
    uint64_t intent_epoch;
    int      cgroup_fd;
    int      pidfd;
    bool     revoked;
    uint64_t revoked_count;
} kira_capsule_t;

/* IB-HACT hardware-attested intent ticket */
typedef struct {
    uint8_t  intent_hash[32];
    uint8_t  tool_sha256[32];
    uint64_t boot_ram_nonce;
    uint32_t taint_mask;
    uint8_t  sig_raw64[64];
} kira_hact_ticket_t;

/* Per-boot RAM-only monotonic nonce tracker (zero TPM NV wear) */
typedef struct {
    uint64_t boot_id;
    uint64_t last_seen_nonce;
} kira_hact_nonce_state_t;

/* Human-readable description of a kira_capsule_err_t code */
const char *kira_capsule_strerror(int err);

/* Initialize an ISRCC capsule with initial epoch and optional cgroup_fd/pidfd (-1 if unused). */
int kira_capsule_init(kira_capsule_t *cap, uint64_t initial_epoch,
                      int cgroup_fd, int pidfd);

/* Returns true if cap is non-NULL and has not been revoked. */
bool kira_capsule_is_active(const kira_capsule_t *cap);

/*
 * Check whether an operation bound to expected_epoch is still authorized
 * under cap. Returns KIRA_CAPSULE_OK if active and epoch matches,
 * KIRA_CAPSULE_ERR_REVOKED if revoked or epoch has advanced.
 */
int kira_capsule_check_epoch(const kira_capsule_t *cap, uint64_t expected_epoch);

/*
 * Atomically revoke a capsule (3-way revocation):
 *   1. Atomically increments intent_epoch, sets revoked = true, and increments revoked_count.
 *   2. Invokes cancel_cb(new_epoch, ud) if non-NULL (for kira_iouring cancellation).
 *   3. Writes "1" to cgroup.kill if cgroup_fd >= 0 (gracefully handling non-cgroup mock FDs).
 */
int kira_capsule_revoke(kira_capsule_t *cap,
                        int (*cancel_cb)(uint64_t epoch, void *ud),
                        void *ud);

/*
 * Verify monotonic network-mode and memory-budget attenuation across delegated
 * capsules (Wave 12 N11+N16).
 *
 * Returns 0 ONLY if parent values are valid enum bounds and child strictly
 * narrows or equals parent:
 *   - child_net_mode <= parent_net_mode (within kira_cap_net_mode_t)
 *   - child_mem_tier <= parent_mem_tier (within kira_cap_mem_tier_t)
 *   - child_mem_max > 0 && child_mem_max <= parent_mem_max
 * Returns -1 on any privilege/budget escalation or invalid argument.
 */
int kira_capsule_attenuate_resources(
    uint32_t parent_net_mode,
    uint32_t parent_mem_tier,
    uint64_t parent_mem_max,
    uint32_t child_net_mode,
    uint32_t child_mem_tier,
    uint64_t child_mem_max);

/*
 * Serialize the canonical 76-byte IB-HACT signing transcript:
 *   intent_hash[32] || tool_sha256[32] || le64(boot_ram_nonce) || le32(taint_mask)
 */
int kira_hact_build_transcript(const kira_hact_ticket_t *t,
                               uint8_t out[KIRA_HACT_TRANSCRIPT_LEN]);

/*
 * Verify an IB-HACT intent ticket:
 *   1. Monotonic boot_ram_nonce > nonce_state->last_seen_nonce (anti-replay).
 *   2. Constant-time tool_sha256 == expected_tool_sha256.
 *   3. (t->taint_mask & forbidden_taint_mask) == 0.
 *   4. Signature verification over canonical 76-byte transcript via sig_verify_cb.
 *   5. Advances nonce_state->last_seen_nonce ONLY after signature verification passes.
 */
int kira_hact_verify(
    const kira_hact_ticket_t *t,
    const uint8_t expected_tool_sha256[32],
    uint32_t forbidden_taint_mask,
    kira_hact_nonce_state_t *nonce_state,
    int (*sig_verify_cb)(const uint8_t msg[76], size_t msg_len,
                         const uint8_t sig64[64], void *ud),
    void *ud);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CAPSULE_H */
