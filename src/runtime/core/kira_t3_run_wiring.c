/*
 * KiraOS v0.1.0-alpha — Team 3 Wave 37 + Wave 39 Live Runtime Wiring Bridge
 *
 * Bridges all 5 Wave 39 Team 3 modules (kira_art16_gate, kira_trie_bind,
 * kira_mesh_icb, kira_scene_fsm, kira_mach_guard) and all 7 Wave 37 runtime
 * modules (kira_argbuf_vk, kira_obj_table, kira_proto_vm, kira_fast_acl,
 * kira_gpu_ioctl, kira_mach_bridge, kira_rundown) into build/kira-run so every
 * module is live-tested and retained under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean
 * (-Wall -Wextra -Werror).
 */

#include "kira_t3_run_wiring.h"

#include "kira_argbuf_vk.h"
#include "kira_fast_acl.h"
#include "kira_gpu_ioctl.h"
#include "kira_mach_bridge.h"
#include "kira_obj_table.h"
#include "kira_proto_vm.h"
#include "kira_rundown.h"
#include "kira_reg.h"

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Wave 39 Team 3 selftests declared extern to avoid parallel header races. */
extern int kira_art16_selftest(void);      /* include/kira_art16_gate.h */
extern int kira_trie_bind_selftest(void);  /* include/kira_trie_bind.h */
extern int kira_mesh_icb_selftest(void);   /* include/kira_mesh_icb.h */
extern int kira_scene_fsm_selftest(void);  /* include/kira_scene_fsm.h */
extern int kira_mach_guard_selftest(void); /* include/kira_mach_guard.h */

extern int kira_mac_bundle_loader_selftest(void);
extern int kira_dyld4_fixups_bounds_selftest(void);
extern int kira_metal_vk_pipeline_selftest(void);
extern int kira_ipa_loader_selftest(void);
extern int kira_ios_sandbox_policy_selftest(void);
extern int kira_dxvk_compat_selftest(void);
extern int kira_apk_verify_selftest(void);
extern int kira_elf_wx_selftest(void);
extern int kira_pwa_origin_selftest(void);

static int kira_w37_smoke_argbuf_vk(void) {
    if (kira_argbuf_vk_selftest() != 0) {
        return -10;
    }

    kira_argbuf_hw_profile_t prof;
    if (kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_AMD_RADV, &prof) != KIRA_ARGBUF_OK) {
        return -11;
    }
    if (kira_argbuf_validate_profile(&prof) != KIRA_ARGBUF_OK) {
        return -12;
    }

    kira_argbuf_spec_consts_t spec;
    if (kira_argbuf_compute_spec_consts(&prof, &spec) != KIRA_ARGBUF_OK ||
        spec.sampled_image_word_count == 0u) {
        return -13;
    }

    const kira_argbuf_metal_entry_t entry = {
        .stage = KIRA_ARGBUF_STAGE_FRAGMENT,
        .metal_arg_id = 0u,
        .res_type = KIRA_ARGBUF_RES_SAMPLED_IMAGE,
        .array_count = 1u,
        .metal_gpu_res_id = 0x100000ULL,
    };
    kira_argbuf_layout_t layout;
    if (kira_argbuf_build_layout(&prof, &entry, 1u,
                                 0x10000000ULL, 0x20000000ULL,
                                 &layout) != KIRA_ARGBUF_OK) {
        return -14;
    }

    kira_argbuf_resolved_t res;
    if (kira_argbuf_resolve_element(&layout, &prof,
                                    KIRA_ARGBUF_STAGE_FRAGMENT,
                                    0u, 0u, &res) != KIRA_ARGBUF_OK ||
        res.desc_bytes == 0u) {
        return -15;
    }
    return 0;
}

static int kira_w37_smoke_obj_table(void) {
    if (kira_obj_table_selftest() != 0) {
        return -20;
    }

    kira_obj_table_t tbl;
    kira_obj_init(&tbl);

    kira_handle_t h = KIRA_HANDLE_INVALID;
    kira_handle_t dup_h = KIRA_HANDLE_INVALID;
    kira_handle_t bad_h = KIRA_HANDLE_INVALID;
    const uint32_t rights = KIRA_OBJ_RIGHT_READ |
                            KIRA_OBJ_RIGHT_DUP |
                            KIRA_OBJ_RIGHT_CLOSE;

    if (kira_obj_alloc(&tbl, KIRA_OBJ_NT_HANDLE, 0x1001ULL, 42, 1000u,
                       rights, &h) != KIRA_OBJ_OK) {
        return -21;
    }
    if (kira_obj_check_access(&tbl, h, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_OK) {
        return -22;
    }
    if (kira_obj_duplicate(&tbl, h,
                           KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE,
                           KIRA_OBJ_DUP_NONE, &dup_h) != KIRA_OBJ_OK) {
        return -23;
    }
    if (kira_obj_duplicate(&tbl, h, KIRA_OBJ_RIGHT_WRITE,
                           KIRA_OBJ_DUP_NONE, &bad_h) != KIRA_OBJ_ERR_ESCALATION) {
        return -24;
    }
    (void)bad_h;

    if (kira_obj_count_by_object(&tbl, 0x1001ULL) != 2u) {
        return -25;
    }
    if (kira_obj_close(&tbl, dup_h) != KIRA_OBJ_OK ||
        kira_obj_close(&tbl, h) != KIRA_OBJ_OK) {
        return -26;
    }
    if (kira_obj_check_access(&tbl, h, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_OK) {
        return -27;
    }
    return 0;
}

static int kira_w37_smoke_proto_vm(void) {
    if (kira_proto_vm_selftest() != 0) {
        return -30;
    }

    kira_proto_vm_t vm;
    if (kira_pvm_init(&vm, KIRA_PVM_PAGE_4K) != KIRA_PVM_OK) {
        return -31;
    }
    if (kira_pvm_map(&vm, 0x10000000ULL, 0x10000ULL,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF,
                     1ULL) != KIRA_PVM_OK) {
        return -32;
    }
    if (kira_pvm_map(&vm, 0x20000000ULL, 0x10000ULL,
                     KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF,
                     2ULL) != KIRA_PVM_ERR_WX_VIOLATION) {
        return -33;
    }
    if (kira_pvm_find(&vm, 0x10001000ULL) == NULL) {
        return -34;
    }

    kira_pvm_stats_t stats;
    if (kira_pvm_get_stats(&vm, &stats) != KIRA_PVM_OK ||
        stats.active_regions != 1u) {
        return -35;
    }
    if (kira_pvm_unmap(&vm, 0x10000000ULL) != KIRA_PVM_OK) {
        return -36;
    }
    return 0;
}

static int kira_w37_smoke_fast_acl(void) {
    if (kira_fast_acl_selftest() != 0) {
        return -40;
    }

    kira_acl_token_t tok;
    kira_acl_token_init(&tok, 1000u,
                        KIRA_ACL_CAP_READ | KIRA_ACL_CAP_PREF_READ,
                        "org.kira.app");

    kira_acl_t acl;
    kira_acl_init(&acl, KIRA_ACL_DENY_FIRST);
    if (kira_acl_add_ace(&acl, KIRA_ACL_EFFECT_ALLOW,
                         KIRA_ACL_MATCH_PRINCIPAL, 1000u,
                         KIRA_ACL_CAP_READ | KIRA_ACL_CAP_PREF_READ) != KIRA_ACL_OK) {
        return -41;
    }

    uint32_t granted = 0u;
    if (kira_acl_evaluate(&acl, &tok, KIRA_ACL_CAP_READ, &granted) != KIRA_ACL_DECISION_ALLOW ||
        (granted & KIRA_ACL_CAP_READ) == 0u) {
        return -42;
    }
    if (kira_acl_check_pref_domain(&acl, &tok, "org.kira.other",
                                   KIRA_ACL_CAP_PREF_READ) != KIRA_ACL_DECISION_DENY_PREF_DOMAIN) {
        return -43;
    }

    kira_acl_unix_gate_t gate;
    kira_acl_unix_gate_init(&gate, KIRA_ACL_GATE_DEFAULT);
    if (kira_acl_check_unix_socket(&gate, &tok, "/var/run/docker.sock",
                                   KIRA_ACL_CAP_UNIX_CONNECT) >= KIRA_ACL_DECISION_ALLOW) {
        return -44;
    }
    return 0;
}

static int kira_w37_smoke_gpu_ioctl(void) {
    if (kira_gpu_ioctl_selftest() != 0) {
        return -50;
    }

    kira_gpu_policy_t pol;
    kira_gpu_policy_default(&pol, KIRA_GPU_NODE_DRM_RENDER);

    kira_gpu_filter_t filt;
    if (kira_gpu_filter_init(&filt, &pol) != 0) {
        return -51;
    }

    const uint32_t drm_cmd = KIRA_IOC_ENCODE(KIRA_IOC_RW,
                                             KIRA_GPU_IOC_TYPE_DRM,
                                             0x00u, 64u);
    kira_gpu_ioc_decoded_t dec;
    if (kira_gpu_ioctl_decode(drm_cmd, &dec) != 0 ||
        dec.type != KIRA_GPU_IOC_TYPE_DRM) {
        return -52;
    }

    const uint32_t bad_vendor_cmd = KIRA_IOC_ENCODE(KIRA_IOC_RW, 0xFFu, 0x01u, 16u);
    if (kira_gpu_ioctl_check(&filt, bad_vendor_cmd, 0x10000ULL) == KIRA_GPU_ALLOW) {
        return -53;
    }
    return 0;
}

static int kira_w37_smoke_mach_bridge(void) {
    if (kira_mach_bridge_selftest() != 0) {
        return -60;
    }

    kira_mach_table_t tbl;
    kira_mach_init(&tbl);

    uint32_t svc_port = 0u;
    uint32_t lookup_port = 0u;
    uint32_t tfp_port = 0u;
    if (kira_mach_bootstrap_check_in(&tbl, "com.kira.run.smoke",
                                     1000u, 4242, &svc_port) != KIRA_MACH_OK) {
        return -61;
    }
    if (kira_mach_bootstrap_look_up(&tbl, "com.kira.run.smoke",
                                    1000u, &lookup_port) != KIRA_MACH_OK ||
        lookup_port != svc_port) {
        return -62;
    }
    if (kira_mach_task_for_pid(&tbl, 1000u, 4242, 0u, 1,
                               &tfp_port) != KIRA_MACH_ERR_EPERM) {
        return -63;
    }
    (void)tfp_port;

    uint32_t exc_type = 0u;
    if (kira_mach_signal_to_exception(SIGSEGV, &exc_type) != KIRA_MACH_OK ||
        exc_type != KIRA_MACH_EXC_BAD_ACCESS) {
        return -64;
    }
    return 0;
}

static int kira_w37_smoke_rundown(void) {
    if (kira_rundown_selftest() != 0) {
        return -70;
    }

    kira_rundown_ref_t ref;
    kira_rundown_init(&ref);

    if (kira_rundown_is_active(&ref) ||
        kira_rundown_active_count(&ref) != (uintptr_t)0u) {
        return -71;
    }
    if (!kira_rundown_acquire(&ref)) {
        return -72;
    }
    if (kira_rundown_release(&ref) != KIRA_RUNDOWN_OK) {
        return -73;
    }
    if (kira_rundown_wait_for_release_timeout(&ref, 0ULL) != KIRA_RUNDOWN_OK) {
        return -74;
    }
    if (!kira_rundown_is_active(&ref) || kira_rundown_acquire(&ref)) {
        return -75;
    }
    if (kira_rundown_reinit(&ref) != KIRA_RUNDOWN_OK ||
        kira_rundown_is_active(&ref)) {
        return -76;
    }
    return 0;
}


_Static_assert(sizeof(kira_usn_event_t) == 64u, "kira_usn_event_t must be 64 bytes (64/page)");

/*
 * Contract: kira_btree_promote_nonresident
 *   requires:   node != NULL (NULL returns -1).
 *   ensures:    updates snap_xid, increments cow_refcnt, and marks node non-resident.
 *   terminates: always (O(1), no loops).
 *   effects:    mutates caller-owned *node only.
 */
int kira_btree_promote_nonresident(kira_btree_node_t *node, uint64_t next_xid) {
    if (!node) return -1;
    node->snap_xid = next_xid;
    node->cow_refcnt += 1u;
    node->is_nonresident = true;
    return 0;
}

/*
 * Contract: kira_usn_emit_event
 *   requires:   ring != NULL, head != NULL, cap > 0 and cap is a power of two.
 *   ensures:    writes one event at (*head) & (cap - 1u) with widened 64-bit usn and increments *head; returns 0 or -1 on invalid args.
 *   terminates: always (O(1), no loops).
 *   effects:    mutates caller-owned ring slot and *head.
 */
int kira_usn_emit_event(kira_usn_event_t *ring, uint32_t cap, uint32_t *head,
                        kira_fid128_t fid, uint64_t xid, uint64_t epoch,
                        uint32_t reason, uint32_t verity_prefix) {
    if (!ring || !head || cap == 0u || (cap & (cap - 1u)) != 0u) return -1;
    uint32_t idx = (*head) & (cap - 1u);
    ring[idx].fid = fid;
    ring[idx].snap_xid = xid;
    ring[idx].journal_epoch = epoch;
    ring[idx].usn = (uint64_t)(*head) + 1ULL;
    ring[idx].reason_flags = reason;
    ring[idx].verity_prefix = verity_prefix;
    memset(ring[idx].reserved, 0, sizeof(ring[idx].reserved));
    (*head)++;
    return 0;
}

/*
 * Contract: kira_omnibtree_selftest
 *   requires:   none.
 *   ensures:    validates btree promotion and USN ring emit invariants; returns 0 on pass or negative code on failure.
 *   terminates: always (O(1), stack-local fixed-size ring).
 *   effects:    stack-local state only; no heap or global mutations.
 */
int kira_omnibtree_selftest(void) {
    kira_btree_node_t node;
    memset(&node, 0, sizeof(node));
    node.inline_count = 4u;
    if (kira_btree_promote_nonresident(&node, 42ULL) != 0 || !node.is_nonresident || node.cow_refcnt != 1u) {
        return -1;
    }
    kira_usn_event_t ring[64];
    memset(ring, 0, sizeof(ring));
    uint32_t head = 0u;
    kira_fid128_t fid = { 0x1111ULL, 0x2222ULL };
    if (kira_usn_emit_event(ring, 64u, &head, fid, 42ULL, 1ULL, 0x10u, 0xDEADBEEFu) != 0 ||
        head != 1u || ring[0].usn != 1ULL || sizeof(ring) != 4096u) {
        return -2;
    }
    return 0;
}

static uint64_t kira_cap_compute_mac(uint64_t secret, uint64_t ns_hash, uint64_t code_hash,
                                     uint32_t cap_mask, uint32_t epoch, bool shadow) {
    uint64_t h = secret ^ (ns_hash * 0x9E3779B97F4A7C15ULL) ^ (code_hash * 0xBF58476D1CE4E5B9ULL);
    h ^= ((uint64_t)cap_mask << 32) | (uint64_t)epoch | (shadow ? (1ULL << 63) : 0ULL);
    h ^= (h >> 30);
    h *= 0x94D049BB133111EBULL;
    return h ^ (h >> 31);
}

/*
 * Contract: kira_cap_vault_init
 *   requires:   v != NULL (NULL is a no-op).
 *   ensures:    zero-initializes *v, sets non-zero master_secret, and initializes current_epoch to 1.
 *   terminates: always (O(1), no loops).
 *   effects:    mutates caller-owned *v only.
 */
void kira_cap_vault_init(kira_cap_vault_t *v, uint64_t master_secret) {
    if (!v) return;
    memset(v, 0, sizeof(*v));
    v->master_secret = master_secret ? master_secret : 0x5A5AA5A512345678ULL;
    v->current_epoch = 1u;
}

/*
 * Contract: kira_cap_issue
 *   requires:   v != NULL, out_tok != NULL, ns_hash != 0, code_hash != 0.
 *   ensures:    populates *out_tok with current epoch and MAC tag and returns 0, or returns -1 on invalid args.
 *   terminates: always (O(1), no loops).
 *   effects:    writes caller-owned *out_tok only.
 */
int kira_cap_issue(const kira_cap_vault_t *v, uint64_t ns_hash, uint64_t code_hash,
                   uint32_t cap_mask, bool shadow_admin, kira_cap_token_t *out_tok) {
    if (!v || !out_tok || ns_hash == 0u || code_hash == 0u) return -1;
    out_tok->caller_ns_hash = ns_hash;
    out_tok->code_sig_hash = code_hash;
    out_tok->cap_mask = cap_mask;
    out_tok->epoch = v->current_epoch;
    out_tok->is_shadow_admin = shadow_admin;
    out_tok->mac_tag = kira_cap_compute_mac(v->master_secret, ns_hash, code_hash,
                                            cap_mask, v->current_epoch, shadow_admin);
    return 0;
}

/*
 * Contract: kira_shadow_elevate
 *   requires:   v != NULL, out_tok != NULL, ns_hash != 0, code_hash != 0, !v->locked_out, v->current_epoch < UINT32_MAX.
 *   ensures:    advances epoch without wraparound and issues a shadow-admin token, or returns -1 without mutating *v.
 *   terminates: always (O(1), no loops).
 *   effects:    mutates v->current_epoch and *out_tok on success.
 */
int kira_shadow_elevate(kira_cap_vault_t *v, uint64_t ns_hash, uint64_t code_hash,
                        uint32_t cap_mask, kira_cap_token_t *out_tok) {
    if (!v || !out_tok || ns_hash == 0u || code_hash == 0u ||
        v->locked_out || v->current_epoch == UINT32_MAX) {
        return -1;
    }
    v->current_epoch++;
    return kira_cap_issue(v, ns_hash, code_hash, cap_mask, true, out_tok);
}

/*
 * Contract: kira_vault_use
 *   requires:   v != NULL, tok != NULL.
 *   ensures:    verifies MAC, epoch, and required_cap; resets failed_attempts on success (returns 0), or increments failed_attempts and locks out at KIRA_CAP_MAX_RETRIES (returns -2).
 *   terminates: always (O(1), no loops).
 *   effects:    mutates v->failed_attempts and v->locked_out only.
 */
int kira_vault_use(kira_cap_vault_t *v, const kira_cap_token_t *tok, uint32_t required_cap) {
    if (!v || !tok || v->locked_out) return -1;
    uint64_t expected = kira_cap_compute_mac(v->master_secret, tok->caller_ns_hash, tok->code_sig_hash,
                                             tok->cap_mask, tok->epoch, tok->is_shadow_admin);
    /* Constant-time MAC compare */
    uint64_t diff = expected ^ tok->mac_tag;
    if (diff != 0ULL || tok->epoch != v->current_epoch || (tok->cap_mask & required_cap) != required_cap) {
        v->failed_attempts++;
        if (v->failed_attempts >= KIRA_CAP_MAX_RETRIES) {
            v->locked_out = true;
        }
        return -2;
    }
    v->failed_attempts = 0u;
    return 0;
}

/*
 * Contract: kira_cap_vault_selftest
 *   requires:   none.
 *   ensures:    validates elevation, token verification, tamper rejection, and retry lockout; returns 0 on pass.
 *   terminates: always (bounded by KIRA_CAP_MAX_RETRIES).
 *   effects:    stack-local state only.
 */
int kira_cap_vault_selftest(void) {
    kira_cap_vault_t v;
    kira_cap_vault_init(&v, 0xCAFEBABE00112233ULL);
    kira_cap_token_t tok;
    if (kira_shadow_elevate(&v, 0x1001ULL, 0x2002ULL, 0x0Fu, &tok) != 0) return -1;
    if (kira_vault_use(&v, &tok, 0x03u) != 0) return -2;
    /* Tamper cap_mask (amplification attempt) and trigger 5-retry lockout */
    kira_cap_token_t forged = tok;
    forged.cap_mask = 0xFFu;
    for (uint32_t i = 0u; i < KIRA_CAP_MAX_RETRIES; ++i) {
        if (kira_vault_use(&v, &forged, 0x01u) == 0) return -3;
    }
    if (!v.locked_out || kira_vault_use(&v, &tok, 0x01u) == 0) return -4;
    return 0;
}

/*
 * Contract: kira_ringpty_init
 *   requires:   ctx != NULL (NULL is a no-op).
 *   ensures:    zero-initializes *ctx and initializes all KIRA_JFN_SLOTS descriptors with gen = 1.
 *   terminates: always (bounded by KIRA_JFN_SLOTS).
 *   effects:    mutates caller-owned *ctx only.
 */
void kira_ringpty_init(kira_ringpty_ctx_t *ctx) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    for (uint32_t i = 0u; i < KIRA_JFN_SLOTS; ++i) {
        ctx->jfn[i].fd = (int32_t)i;
        ctx->jfn[i].saved_fd = (int32_t)i;
        ctx->jfn[i].gen = 1u;
    }
}

/*
 * Contract: kira_ringpty_write
 *   requires:   ctx != NULL; data != NULL whenever len > 0.
 *   ensures:    rejects corrupted ring occupancy (used > KIRA_PTY_RING_CAP) and insufficient space without underflow; copies len bytes and advances head.
 *   terminates: always (bounded by len <= KIRA_PTY_RING_CAP).
 *   effects:    mutates caller-owned ctx->ring only.
 */
int kira_ringpty_write(kira_ringpty_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!ctx || (!data && len > 0u)) return -1;
    uint32_t used = ctx->ring.head - ctx->ring.tail;
    if (used > KIRA_PTY_RING_CAP) return -2;
    uint32_t avail = KIRA_PTY_RING_CAP - used;
    if (len > avail) return -2;
    for (size_t i = 0u; i < len; ++i) {
        ctx->ring.buf[(ctx->ring.head + (uint32_t)i) & (KIRA_PTY_RING_CAP - 1u)] = data[i];
    }
    ctx->ring.head += (uint32_t)len;
    return 0;
}

/*
 * Contract: kira_ringpty_read
 *   requires:   ctx != NULL, out != NULL, out_len != NULL.
 *   ensures:    reads min(used, cap) bytes into out, advances tail, writes count to *out_len, and returns 0 (or -1 on NULL args).
 *   terminates: always (bounded by min(used, cap)).
 *   effects:    mutates ctx->ring.tail, out, and *out_len.
 */
int kira_ringpty_read(kira_ringpty_ctx_t *ctx, uint8_t *out, size_t cap, size_t *out_len) {
    if (!ctx || !out || !out_len) return -1;
    uint32_t used = ctx->ring.head - ctx->ring.tail;
    size_t n = (used < cap) ? (size_t)used : cap;
    for (size_t i = 0u; i < n; ++i) {
        out[i] = ctx->ring.buf[(ctx->ring.tail + (uint32_t)i) & (KIRA_PTY_RING_CAP - 1u)];
    }
    ctx->ring.tail += (uint32_t)n;
    *out_len = n;
    return 0;
}

/*
 * Contract: kira_bridge_swap_jfn
 *   requires:   ctx != NULL, slot < KIRA_JFN_SLOTS, new_fd >= 0.
 *   ensures:    saves previous fd, installs new_fd, marks slot swapped, increments gen, and returns 0 (or -1 on invalid args).
 *   terminates: always (O(1), no loops).
 *   effects:    mutates caller-owned ctx->jfn[slot].
 */
int kira_bridge_swap_jfn(kira_ringpty_ctx_t *ctx, uint32_t slot, int32_t new_fd) {
    if (!ctx || slot >= KIRA_JFN_SLOTS || new_fd < 0) return -1;
    ctx->jfn[slot].saved_fd = ctx->jfn[slot].fd;
    ctx->jfn[slot].fd = new_fd;
    ctx->jfn[slot].swapped = true;
    ctx->jfn[slot].gen++;
    return 0;
}

/*
 * Contract: kira_bridge_unwind
 *   requires:   ctx != NULL (NULL is a no-op).
 *   ensures:    restores all swapped descriptor slots to saved_fd, clears swapped flag, and increments gen.
 *   terminates: always (bounded by KIRA_JFN_SLOTS).
 *   effects:    mutates caller-owned ctx->jfn entries.
 */
void kira_bridge_unwind(kira_ringpty_ctx_t *ctx) {
    if (!ctx) return;
    for (uint32_t i = 0u; i < KIRA_JFN_SLOTS; ++i) {
        if (ctx->jfn[i].swapped) {
            ctx->jfn[i].fd = ctx->jfn[i].saved_fd;
            ctx->jfn[i].swapped = false;
            ctx->jfn[i].gen++;
        }
    }
}

/*
 * Contract: kira_ringpty_selftest
 *   requires:   none.
 *   ensures:    validates ring buffer round-trip and descriptor swap/unwind; returns 0 on pass or negative code on failure.
 *   terminates: always (O(1)).
 *   effects:    stack-local state only.
 */
int kira_ringpty_selftest(void) {
    kira_ringpty_ctx_t ctx;
    kira_ringpty_init(&ctx);
    const uint8_t msg[4] = { 'K', 'I', 'R', 'A' };
    uint8_t out[4] = { 0 };
    size_t n = 0u;
    if (kira_ringpty_write(&ctx, msg, sizeof(msg)) != 0 ||
        kira_ringpty_read(&ctx, out, sizeof(out), &n) != 0 ||
        n != 4u || memcmp(out, msg, 4u) != 0) {
        return -1;
    }
    if (kira_bridge_swap_jfn(&ctx, 1u, 99) != 0 || ctx.jfn[1].fd != 99) return -2;
    kira_bridge_unwind(&ctx);
    if (ctx.jfn[1].fd != 1 || ctx.jfn[1].swapped) return -3;
    return 0;
}

/*
 * Contract: kira_run_w39_selftest
 *   requires:   runtime subsystems are linkable with valid static state.
 *   ensures:    executes all wired runtime module selftests and smoke tests; returns 0 if all pass or negative code on first failure.
 *   terminates: always (bounded sequence of deterministic selftest calls).
 *   effects:    emits pass/fail diagnostic lines to stdout/stderr; no heap allocation.
 */
int kira_run_w39_selftest(void) {
    int rc = kira_art16_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W39-T3 FAIL: kira_art16_selftest (rc=%d)\n", rc);
        return -1;
    }

    rc = kira_trie_bind_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W39-T3 FAIL: kira_trie_bind_selftest (rc=%d)\n", rc);
        return -2;
    }

    rc = kira_mesh_icb_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W39-T3 FAIL: kira_mesh_icb_selftest (rc=%d)\n", rc);
        return -3;
    }

    rc = kira_scene_fsm_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W39-T3 FAIL: kira_scene_fsm_selftest (rc=%d)\n", rc);
        return -4;
    }

    rc = kira_mach_guard_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W39-T3 FAIL: kira_mach_guard_selftest (rc=%d)\n", rc);
        return -5;
    }

    rc = kira_w37_smoke_argbuf_vk();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W37-T3 FAIL: kira_argbuf_vk smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w37_smoke_obj_table();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W37-T3 FAIL: kira_obj_table smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w37_smoke_proto_vm();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W37-T3 FAIL: kira_proto_vm smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w37_smoke_fast_acl();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W37-T3 FAIL: kira_fast_acl smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w37_smoke_gpu_ioctl();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W37-T3 FAIL: kira_gpu_ioctl smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w37_smoke_mach_bridge();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W37-T3 FAIL: kira_mach_bridge smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w37_smoke_rundown();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W37-T3 FAIL: kira_rundown smoke (rc=%d)\n", rc);
        return rc;
    }


    if (kira_mac_bundle_loader_selftest() != 0) { return -91; }
    if (kira_dyld4_fixups_bounds_selftest() != 0) { return -92; }
    if (kira_metal_vk_pipeline_selftest() != 0) { return -93; }
    if (kira_ipa_loader_selftest() != 0) { return -94; }
    if (kira_ios_sandbox_policy_selftest() != 0) { return -95; }
    if (kira_dxvk_compat_selftest() != 0) { return -96; }
    if (kira_apk_verify_selftest() != 0) { return -97; }
    if (kira_elf_wx_selftest() != 0) { return -98; }
    if (kira_pwa_origin_selftest() != 0) { return -99; }
    if (kira_sealed_hive_selftest() != 0) { return -106; }
    if (kira_omnibtree_selftest() != 0) { return -107; }
    if (kira_cap_vault_selftest() != 0) { return -108; }
    if (kira_ringpty_selftest() != 0) { return -109; }

    printf("[kira-run] W37+W39-T3 WIRING PASS "
           "(art16=ok trie_bind=ok mesh_icb=ok scene_fsm=ok mach_guard=ok "
           "argbuf_vk=ok obj_table=ok proto_vm=ok fast_acl=ok gpu_ioctl=ok "
           "mach_bridge=ok rundown=ok)\n");
    return 0;
}
