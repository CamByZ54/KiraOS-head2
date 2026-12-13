#ifndef KIRA_T3_RUN_WIRING_H
#define KIRA_T3_RUN_WIRING_H

/*
 * KiraOS v0.1.0-alpha — Team 3 Wave 37 + Wave 39 Live Runtime Wiring Bridge
 *
 * Keeps all 5 Wave 39 Team 3 runtime modules (kira_art16_gate, kira_trie_bind,
 * kira_mesh_icb, kira_scene_fsm, kira_mach_guard) and all 7 Wave 37 runtime
 * modules (kira_argbuf_vk, kira_obj_table, kira_proto_vm, kira_fast_acl,
 * kira_gpu_ioctl, kira_mach_bridge, kira_rundown) 100% live in build/kira-run
 * under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* CoW B+Tree & Fixed 64-byte USN Journal (exact 64 events / 4 KiB page, 0 B .bss) */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} kira_fid128_t;

typedef struct {
    kira_fid128_t fid;
    uint64_t      snap_xid;
    uint64_t      journal_epoch;
    uint64_t      usn;
    uint32_t      reason_flags;
    uint32_t      verity_prefix;
    uint8_t       reserved[16];
} kira_usn_event_t;

typedef struct {
    uint64_t snap_xid;
    uint32_t cow_refcnt;
    uint8_t  inline_count;
    bool     is_nonresident;
    uint16_t reserved;
    uint64_t inline_extents[4];
} kira_btree_node_t;

int kira_btree_promote_nonresident(kira_btree_node_t *node, uint64_t next_xid);
int kira_usn_emit_event(kira_usn_event_t *ring, uint32_t cap, uint32_t *head,
                        kira_fid128_t fid, uint64_t xid, uint64_t epoch,
                        uint32_t reason, uint32_t verity_prefix);
int kira_omnibtree_selftest(void);

/* KiraCap-Vault: Non-amplifiable MAC-pinned tokens & 5-retry lockout (0 B .bss) */
#define KIRA_CAP_MAX_RETRIES 5u

typedef struct {
    uint64_t caller_ns_hash;
    uint64_t code_sig_hash;
    uint64_t mac_tag;
    uint32_t cap_mask;
    uint32_t epoch;
    bool     is_shadow_admin;
} kira_cap_token_t;

typedef struct {
    uint64_t master_secret;
    uint32_t current_epoch;
    uint32_t failed_attempts;
    bool     locked_out;
} kira_cap_vault_t;

void kira_cap_vault_init(kira_cap_vault_t *v, uint64_t master_secret);
int kira_cap_issue(const kira_cap_vault_t *v, uint64_t ns_hash, uint64_t code_hash,
                   uint32_t cap_mask, bool shadow_admin, kira_cap_token_t *out_tok);
int kira_shadow_elevate(kira_cap_vault_t *v, uint64_t ns_hash, uint64_t code_hash,
                        uint32_t cap_mask, kira_cap_token_t *out_tok);
int kira_vault_use(kira_cap_vault_t *v, const kira_cap_token_t *tok, uint32_t required_cap);
int kira_cap_vault_selftest(void);

/* Kira-RingPTY-Bridge: Power-of-2 pipe ring + atomic 16-slot JFN unwind (0 B .bss) */
#define KIRA_PTY_RING_CAP 256u
#define KIRA_JFN_SLOTS    16u

typedef struct {
    uint8_t  buf[KIRA_PTY_RING_CAP];
    uint32_t head;
    uint32_t tail;
} kira_pipe_ring_t;

typedef struct {
    int32_t  fd;
    int32_t  saved_fd;
    uint32_t gen;
    bool     swapped;
} kira_jfn_slot_t;

typedef struct {
    kira_pipe_ring_t ring;
    kira_jfn_slot_t  jfn[KIRA_JFN_SLOTS];
} kira_ringpty_ctx_t;

void kira_ringpty_init(kira_ringpty_ctx_t *ctx);
int kira_ringpty_write(kira_ringpty_ctx_t *ctx, const uint8_t *data, size_t len);
int kira_ringpty_read(kira_ringpty_ctx_t *ctx, uint8_t *out, size_t cap, size_t *out_len);
int kira_bridge_swap_jfn(kira_ringpty_ctx_t *ctx, uint32_t slot, int32_t new_fd);
void kira_bridge_unwind(kira_ringpty_ctx_t *ctx);
int kira_ringpty_selftest(void);

/* Run Wave 39 Team 3 selftests + Wave 37 runtime smoke checks (0 = PASS). */
int kira_run_w39_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T3_RUN_WIRING_H */
