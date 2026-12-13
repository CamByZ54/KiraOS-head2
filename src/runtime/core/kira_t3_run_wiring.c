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
#include "kira_ns.h"
#include "kira_elf_reloc.h"
#include "kira_fault_bridge.h"
#include <string.h>

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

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


void kira_folio_cache_init(kira_folio_cache_t *fc) {
    if (!fc) return;
    memset(fc, 0, sizeof(*fc));
    for (uint32_t i = 0u; i < KIRA_FOLIO_MAX_SLOTS; ++i) {
        fc->slots[i].gen_seq = 1u;
    }
}

int kira_folio_acquire_lease(kira_folio_cache_t *fc,
                             uint32_t slot_idx,
                             uint64_t file_id,
                             uint64_t offset,
                             uint32_t size_bytes,
                             uint32_t perm_mask,
                             uint32_t *out_gen) {
    if (!fc || !out_gen || slot_idx >= KIRA_FOLIO_MAX_SLOTS) return -1;
    if (size_bytes < 4096u || size_bytes > 262144u || (size_bytes & (size_bytes - 1u)) != 0u) {
        return -2;
    }
    kira_folio_slot_t *s = &fc->slots[slot_idx];
    if (s->leased) return -3;
    s->file_id = file_id;
    s->offset = offset;
    s->size_bytes = size_bytes;
    s->perm_mask = perm_mask;
    s->leased = true;
    s->dirty = ((perm_mask & KIRA_FOLIO_PERM_WRITE) != 0u);
    fc->active_count++;
    *out_gen = s->gen_seq;
    return 0;
}

int kira_folio_verify_lease(const kira_folio_cache_t *fc,
                            uint32_t slot_idx,
                            uint32_t expected_gen,
                            uint32_t required_perm) {
    if (!fc || slot_idx >= KIRA_FOLIO_MAX_SLOTS) return -1;
    const kira_folio_slot_t *s = &fc->slots[slot_idx];
    if (!s->leased || s->gen_seq != expected_gen) return -2;
    if ((s->perm_mask & required_perm) != required_perm) return -3;
    return 0;
}

int kira_folio_release_lease(kira_folio_cache_t *fc, uint32_t slot_idx) {
    if (!fc || slot_idx >= KIRA_FOLIO_MAX_SLOTS) return -1;
    kira_folio_slot_t *s = &fc->slots[slot_idx];
    if (!s->leased) return -2;
    s->leased = false;
    s->dirty = false;
    s->gen_seq++;
    if (s->gen_seq == 0u) s->gen_seq = 1u;
    if (fc->active_count > 0u) fc->active_count--;
    return 0;
}

int kira_folio_cache_selftest(void) {
    kira_folio_cache_t fc;
    kira_folio_cache_init(&fc);
    uint32_t gen = 0u;
    if (kira_folio_acquire_lease(&fc, 0u, 0xA1B2ULL, 0u, 4096u,
                                 KIRA_FOLIO_PERM_READ | KIRA_FOLIO_PERM_WRITE, &gen) != 0) {
        return -1;
    }
    if (kira_folio_verify_lease(&fc, 0u, gen, KIRA_FOLIO_PERM_WRITE) != 0) {
        return -2;
    }
    if (kira_folio_release_lease(&fc, 0u) != 0) {
        return -3;
    }
    if (kira_folio_verify_lease(&fc, 0u, gen, KIRA_FOLIO_PERM_READ) == 0) {
        return -4;
    }
    return 0;
}

void kira_devgraph_init(kira_devgraph_ctx_t *ctx) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    for (uint32_t i = 0u; i < KIRA_DEVGRAPH_MAX_NODES; ++i) {
        ctx->nodes[i].gen = 1u;
        ctx->nodes[i].parent_idx = KIRA_DEVGRAPH_MAX_NODES;
    }
}

uint32_t kira_dev_bind(kira_devgraph_ctx_t *ctx, uint32_t parent_idx, uint64_t bus_id_hash) {
    if (!ctx || ctx->node_count >= KIRA_DEVGRAPH_MAX_NODES || bus_id_hash == 0u) {
        return 0u;
    }
    uint16_t idx = (uint16_t)ctx->node_count++;
    ctx->nodes[idx].parent_idx = parent_idx;
    ctx->nodes[idx].bus_id_hash = bus_id_hash;
    ctx->nodes[idx].state = (uint8_t)KIRA_DEV_ACTIVE;
    ctx->nodes[idx].lease_refs = 1u;
    return ((uint32_t)ctx->nodes[idx].gen << 16) | (uint32_t)idx;
}

bool kira_dev_handle_valid(const kira_devgraph_ctx_t *ctx, uint32_t handle) {
    uint16_t idx = (uint16_t)(handle & 0xFFFFu);
    uint16_t gen = (uint16_t)(handle >> 16);
    if (!ctx || idx >= KIRA_DEVGRAPH_MAX_NODES) return false;
    return ctx->nodes[idx].gen == gen &&
           ctx->nodes[idx].state != (uint8_t)KIRA_DEV_REVOKED &&
           ctx->nodes[idx].state != (uint8_t)KIRA_DEV_UNBOUND;
}

void kira_dev_surprise_revoke(kira_devgraph_ctx_t *ctx, uint32_t handle) {
    uint16_t root_idx = (uint16_t)(handle & 0xFFFFu);
    if (!kira_dev_handle_valid(ctx, handle)) return;
    ctx->nodes[root_idx].state = (uint8_t)KIRA_DEV_DRAINING;
    ctx->global_epoch++;
    for (uint32_t i = 0u; i < ctx->node_count && i < KIRA_DEVGRAPH_MAX_NODES; ++i) {
        if (i == root_idx || ctx->nodes[i].parent_idx == root_idx) {
            if (ctx->nodes[i].state != (uint8_t)KIRA_DEV_UNBOUND) {
                ctx->nodes[i].state = (uint8_t)KIRA_DEV_REVOKED;
                ctx->nodes[i].gen++;
                if (ctx->nodes[i].gen == 0u) ctx->nodes[i].gen = 1u;
                ctx->nodes[i].lease_refs = 0u;
            }
        }
    }
}

int kira_devgraph_selftest(void) {
    kira_devgraph_ctx_t ctx;
    kira_devgraph_init(&ctx);
    uint32_t root = kira_dev_bind(&ctx, KIRA_DEVGRAPH_MAX_NODES, 0x1000ULL);
    uint32_t child = kira_dev_bind(&ctx, (uint32_t)(root & 0xFFFFu), 0x2000ULL);
    if (!kira_dev_handle_valid(&ctx, root) || !kira_dev_handle_valid(&ctx, child)) {
        return -1;
    }
    kira_dev_surprise_revoke(&ctx, root);
    if (kira_dev_handle_valid(&ctx, root) || kira_dev_handle_valid(&ctx, child)) {
        return -2;
    }
    return 0;
}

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
    if (kira_ht_pushlock_selftest() != 0) { return -100; }
    if (kira_fb_vex_selftest() != 0) { return -101; }
    if (kira_ns_epoch_selftest() != 0) { return -102; }
    if (kira_reloc_dt_relr_selftest() != 0) { return -103; }
    if (kira_folio_cache_selftest() != 0) { return -104; }
    if (kira_devgraph_selftest() != 0) { return -105; }

    printf("[kira-run] W37+W39-T3 WIRING PASS "
           "(art16=ok trie_bind=ok mesh_icb=ok scene_fsm=ok mach_guard=ok "
           "argbuf_vk=ok obj_table=ok proto_vm=ok fast_acl=ok gpu_ioctl=ok "
           "mach_bridge=ok rundown=ok)\n");
    return 0;
}
