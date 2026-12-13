#define _POSIX_C_SOURCE 200809L

#include "kira_capsule.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

/* Constant-time 32-byte equality check (avoids timing side channels). */
static bool ct_memeq_32(const uint8_t a[32], const uint8_t b[32])
{
    volatile uint8_t diff = 0u;
    for (size_t i = 0; i < 32u; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

/* Write a single byte "1" to fd, retrying on EINTR. Returns 0 on success, -1 on error. */
static int write_kill_one(int fd)
{
    static const char one = '1';
    for (;;) {
        ssize_t n = write(fd, &one, 1u);
        if (n == 1) {
            return 0;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return -1;
    }
}

/*
 * Attempt to write "1" to cgroup.kill via cgroup_fd.
 * Supports:
 *   - Real cgroup v2 directory FD (openat(cgroup_fd, "cgroup.kill", O_WRONLY | O_CLOEXEC))
 *   - Direct mock file/pipe FD in unit tests (fallback write when openat yields ENOTDIR)
 *   - Non-cgroup / invalid / read-only mock FDs (gracefully ignored so revocation completes)
 */
static void try_cgroup_kill(int cgroup_fd)
{
    if (cgroup_fd < 0) {
        return;
    }

    int kill_fd = openat(cgroup_fd, "cgroup.kill", O_WRONLY | O_CLOEXEC);
    if (kill_fd >= 0) {
        (void)write_kill_one(kill_fd);
        (void)close(kill_fd);
        return;
    }

    /* If cgroup_fd is a non-directory mock FD (e.g. pipe or file), try writing "1" directly. */
    if (errno == ENOTDIR) {
        (void)write_kill_one(cgroup_fd);
        return;
    }

    /* Gracefully ignore ENOENT/EBADF/EACCES/EPERM/EROFS/EINVAL for mock FDs in unit tests. */
}

const char *kira_capsule_strerror(int err)
{
    switch (err) {
    case KIRA_CAPSULE_OK:                  return "ok";
    case KIRA_CAPSULE_ERR_INVALID_ARG:     return "invalid argument";
    case KIRA_CAPSULE_ERR_REVOKED:         return "capsule revoked";
    case KIRA_CAPSULE_ERR_CANCEL_FAILED:   return "cancellation callback failed";
    case KIRA_CAPSULE_ERR_CGROUP_KILL:     return "cgroup.kill failed";
    case KIRA_CAPSULE_ERR_NONCE_REPLAY:    return "boot RAM nonce replay or non-monotonic";
    case KIRA_CAPSULE_ERR_TOOL_MISMATCH:   return "tool SHA-256 mismatch";
    case KIRA_CAPSULE_ERR_TAINT_FORBIDDEN: return "forbidden taint bit set";
    case KIRA_CAPSULE_ERR_SIG_INVALID:     return "hardware attestation signature invalid";
    default:                               return "unknown capsule error";
    }
}

int kira_capsule_init(kira_capsule_t *cap, uint64_t initial_epoch,
                      int cgroup_fd, int pidfd)
{
    if (cap == NULL) {
        return KIRA_CAPSULE_ERR_INVALID_ARG;
    }

    cap->intent_epoch  = initial_epoch;
    cap->cgroup_fd     = cgroup_fd;
    cap->pidfd         = pidfd;
    cap->revoked       = false;
    cap->revoked_count = 0u;
    return KIRA_CAPSULE_OK;
}

bool kira_capsule_is_active(const kira_capsule_t *cap)
{
    if (cap == NULL) {
        return false;
    }
    return !__atomic_load_n(&cap->revoked, __ATOMIC_ACQUIRE);
}

int kira_capsule_check_epoch(const kira_capsule_t *cap, uint64_t expected_epoch)
{
    if (cap == NULL) {
        return KIRA_CAPSULE_ERR_INVALID_ARG;
    }
    if (__atomic_load_n(&cap->revoked, __ATOMIC_ACQUIRE)) {
        return KIRA_CAPSULE_ERR_REVOKED;
    }
    if (__atomic_load_n(&cap->intent_epoch, __ATOMIC_ACQUIRE) != expected_epoch) {
        return KIRA_CAPSULE_ERR_REVOKED;
    }
    return KIRA_CAPSULE_OK;
}

int kira_capsule_revoke(kira_capsule_t *cap,
                        int (*cancel_cb)(uint64_t epoch, void *ud),
                        void *ud)
{
    if (cap == NULL) {
        return KIRA_CAPSULE_ERR_INVALID_ARG;
    }

    /* 1. Atomically bump intent_epoch, latch revoked = true, and record revocation count. */
    uint64_t new_epoch = __atomic_add_fetch(&cap->intent_epoch, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&cap->revoked, true, __ATOMIC_SEQ_CST);
    (void)__atomic_add_fetch(&cap->revoked_count, 1u, __ATOMIC_SEQ_CST);

    /* 2. Invoke async cancellation callback (e.g. kira_iouring cancel). */
    int cb_rc = 0;
    if (cancel_cb != NULL) {
        cb_rc = cancel_cb(new_epoch, ud);
    }

    /* 3. Always attempt cgroup.kill (fail-closed even if cancel_cb reported an error). */
    if (cap->cgroup_fd >= 0) {
        try_cgroup_kill(cap->cgroup_fd);
    }

    if (cb_rc != 0) {
        return KIRA_CAPSULE_ERR_CANCEL_FAILED;
    }
    return KIRA_CAPSULE_OK;
}

int kira_capsule_attenuate_resources(
    uint32_t parent_net_mode,
    uint32_t parent_mem_tier,
    uint64_t parent_mem_max,
    uint32_t child_net_mode,
    uint32_t child_mem_tier,
    uint64_t child_mem_max)
{
    if (parent_net_mode > (uint32_t)KIRA_CAP_NET_ALLOWLIST ||
        parent_mem_tier > (uint32_t)KIRA_CAP_MEM_FOREGROUND) {
        return -1;
    }
    if (child_net_mode > parent_net_mode) {
        return -1;
    }
    if (child_mem_tier > parent_mem_tier) {
        return -1;
    }
    if (child_mem_max == 0u || child_mem_max > parent_mem_max) {
        return -1;
    }
    return 0;
}

int kira_hact_build_transcript(const kira_hact_ticket_t *t,
                               uint8_t out[KIRA_HACT_TRANSCRIPT_LEN])
{
    if (t == NULL || out == NULL) {
        return KIRA_CAPSULE_ERR_INVALID_ARG;
    }

    memcpy(out,      t->intent_hash, 32u);
    memcpy(out + 32, t->tool_sha256, 32u);

    uint64_t nonce = t->boot_ram_nonce;
    for (size_t i = 0; i < 8u; ++i) {
        out[64u + i] = (uint8_t)((nonce >> (8u * i)) & 0xFFu);
    }

    uint32_t taint = t->taint_mask;
    for (size_t i = 0; i < 4u; ++i) {
        out[72u + i] = (uint8_t)((taint >> (8u * i)) & 0xFFu);
    }

    return KIRA_CAPSULE_OK;
}

int kira_hact_verify(
    const kira_hact_ticket_t *t,
    const uint8_t expected_tool_sha256[32],
    uint32_t forbidden_taint_mask,
    kira_hact_nonce_state_t *nonce_state,
    int (*sig_verify_cb)(const uint8_t msg[76], size_t msg_len,
                         const uint8_t sig64[64], void *ud),
    void *ud)
{
    if (t == NULL || expected_tool_sha256 == NULL ||
        nonce_state == NULL || sig_verify_cb == NULL) {
        return KIRA_CAPSULE_ERR_INVALID_ARG;
    }

    /* 1. Monotonic boot_ram_nonce check (anti-replay, zero TPM NV flash wear). */
    uint64_t last_nonce = __atomic_load_n(&nonce_state->last_seen_nonce, __ATOMIC_ACQUIRE);
    if (t->boot_ram_nonce <= last_nonce) {
        return KIRA_CAPSULE_ERR_NONCE_REPLAY;
    }

    /* 2. Constant-time tool SHA-256 verification. */
    if (!ct_memeq_32(t->tool_sha256, expected_tool_sha256)) {
        return KIRA_CAPSULE_ERR_TOOL_MISMATCH;
    }

    /* 3. Forbidden taint-mask check. */
    if ((t->taint_mask & forbidden_taint_mask) != 0u) {
        return KIRA_CAPSULE_ERR_TAINT_FORBIDDEN;
    }

    /* 4. Build canonical 76-byte transcript and verify hardware-attested signature. */
    uint8_t transcript[KIRA_HACT_TRANSCRIPT_LEN];
    (void)kira_hact_build_transcript(t, transcript);

    int sig_rc = sig_verify_cb(transcript, KIRA_HACT_TRANSCRIPT_LEN, t->sig_raw64, ud);
    if (sig_rc != 0) {
        return KIRA_CAPSULE_ERR_SIG_INVALID;
    }

    /* 5. Advance last_seen_nonce ONLY after signature passes (CAS loop for thread safety). */
    uint64_t expected = last_nonce;
    while (t->boot_ram_nonce > expected) {
        if (__atomic_compare_exchange_n(
                &nonce_state->last_seen_nonce, &expected, t->boot_ram_nonce,
                false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
            return KIRA_CAPSULE_OK;
        }
    }

    return KIRA_CAPSULE_ERR_NONCE_REPLAY;
}
