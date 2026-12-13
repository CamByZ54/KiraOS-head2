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

/* Zero-copy FolioCache with DIRECT_LEASE anti-remap guard (0 B static .bss) */
#define KIRA_FOLIO_MAX_SLOTS 64u
#define KIRA_FOLIO_PERM_READ  (1u << 0)
#define KIRA_FOLIO_PERM_WRITE (1u << 1)

typedef struct {
    uint64_t file_id;
    uint64_t offset;
    uint32_t size_bytes;
    uint32_t gen_seq;
    uint32_t perm_mask;
    bool     leased;
    bool     dirty;
} kira_folio_slot_t;

typedef struct {
    uint64_t last_offset;
    uint32_t stride_bytes;
    uint32_t hit_streak;
} kira_ra_window_t;

typedef struct {
    kira_folio_slot_t slots[KIRA_FOLIO_MAX_SLOTS];
    kira_ra_window_t  ra[2];
    uint32_t          active_count;
} kira_folio_cache_t;

void kira_folio_cache_init(kira_folio_cache_t *fc);
int kira_folio_acquire_lease(kira_folio_cache_t *fc,
                             uint32_t slot_idx,
                             uint64_t file_id,
                             uint64_t offset,
                             uint32_t size_bytes,
                             uint32_t perm_mask,
                             uint32_t *out_gen);
int kira_folio_verify_lease(const kira_folio_cache_t *fc,
                            uint32_t slot_idx,
                            uint32_t expected_gen,
                            uint32_t required_perm);
int kira_folio_release_lease(kira_folio_cache_t *fc, uint32_t slot_idx);
int kira_folio_cache_selftest(void);

/* Deterministic DevGraph: flat generation-stamped device DAG (0 B static .bss) */
#define KIRA_DEVGRAPH_MAX_NODES 256u
#define KIRA_DEVGRAPH_MAX_EDGES 512u

typedef enum {
    KIRA_DEV_UNBOUND = 0,
    KIRA_DEV_PROBING = 1,
    KIRA_DEV_ACTIVE = 2,
    KIRA_DEV_IDLE_DIRECTED = 3,
    KIRA_DEV_DRAINING = 4,
    KIRA_DEV_REVOKED = 5
} kira_dev_state_t;

typedef enum {
    KIRA_EDGE_BUS = 0,
    KIRA_EDGE_POWER = 1,
    KIRA_EDGE_IFACE = 2,
    KIRA_EDGE_SYNC_ONLY = 3
} kira_edge_kind_t;

typedef struct {
    uint32_t parent_idx;
    uint32_t flags;
    uint16_t gen;
    uint16_t lease_refs;
    uint8_t  state;
    uint8_t  power_dstate;
    uint16_t reserved;
    uint64_t bus_id_hash;
} kira_dev_node_t;

typedef struct {
    uint16_t supplier_idx;
    uint16_t consumer_idx;
    uint8_t  kind;
    uint8_t  active;
    uint16_t reserved;
} kira_dev_edge_t;

typedef struct {
    kira_dev_node_t nodes[KIRA_DEVGRAPH_MAX_NODES];
    kira_dev_edge_t edges[KIRA_DEVGRAPH_MAX_EDGES];
    uint32_t        node_count;
    uint32_t        edge_count;
    uint32_t        global_epoch;
} kira_devgraph_ctx_t;

void kira_devgraph_init(kira_devgraph_ctx_t *ctx);
uint32_t kira_dev_bind(kira_devgraph_ctx_t *ctx, uint32_t parent_idx, uint64_t bus_id_hash);
bool kira_dev_handle_valid(const kira_devgraph_ctx_t *ctx, uint32_t handle);
void kira_dev_surprise_revoke(kira_devgraph_ctx_t *ctx, uint32_t handle);
int kira_devgraph_selftest(void);

/* Run runtime selftests + smoke checks (0 = PASS). */
int kira_run_w39_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T3_RUN_WIRING_H */
