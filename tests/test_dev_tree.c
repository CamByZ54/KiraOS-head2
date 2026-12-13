#include "kira_dev_tree.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static void test_state_machine_transitions(void)
{
    kira_dev_tree_t tree;
    kira_dev_tree_init(&tree);

    kira_dev_handle_t dev = KIRA_DEV_HANDLE_INVALID;
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "nvme0", 0x10U, &dev) == 0);

    kira_dev_state_t st = KIRA_DEV_STATE_FREE;
    CHECK(kira_dev_get_state(&tree, dev, &st) == 0);
    CHECK(st == KIRA_DEV_STATE_DISCOVERED);

    /* Invalid jumps rejected by the const uint16_t bitmask table */
    CHECK(!kira_dev_state_transition_valid(KIRA_DEV_STATE_FREE, KIRA_DEV_STATE_ACTIVE));
    CHECK(!kira_dev_state_transition_valid(KIRA_DEV_STATE_DISCOVERED, KIRA_DEV_STATE_ACTIVE));
    CHECK(!kira_dev_state_transition_valid(KIRA_DEV_STATE_SURPRISE_GONE, KIRA_DEV_STATE_ACTIVE));
    CHECK(!kira_dev_state_transition_valid(KIRA_DEV_STATE_DRAINING, KIRA_DEV_STATE_STOPPED));
    CHECK(!kira_dev_state_transition_valid(KIRA_DEV_STATE_COUNT, KIRA_DEV_STATE_FREE));

    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_ACTIVE) == -EINVAL);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_STARTING) == -EINVAL);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_QUIESCING) == -EINVAL);

    /* Full nominal lifecycle + quiesce veto + fault recovery */
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_RESOURCES_HELD) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_STARTING) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_ACTIVE) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_QUIESCING) == 0);
    /* Vetoed query-remove resumes ACTIVE */
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_ACTIVE) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_QUIESCING) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_STOPPED) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_RESOURCES_HELD) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_FAULTED) == 0);
    /* Reset from FAULTED -> DISCOVERED */
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_DISCOVERED) == 0);
    CHECK(kira_dev_transition(&tree, dev, KIRA_DEV_STATE_FREE) == 0);
    CHECK(tree.node_count == 0U);

    /* Stale handle rejected after FREE */
    CHECK(kira_dev_get_state(&tree, dev, &st) == -ESTALE);
    printf("[PASS] test_state_machine_transitions\n");
}

static void test_dag_cycle_rejection(void)
{
    kira_dev_tree_t tree;
    kira_dev_tree_init(&tree);

    kira_dev_handle_t pwr = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t iommu = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t usb4 = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t gpu = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t gpu_audio = KIRA_DEV_HANDLE_INVALID;

    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "pwr_rail", 1U, &pwr) == 0);
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "iommu0", 2U, &iommu) == 0);
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "usb4_cm", 3U, &usb4) == 0);
    CHECK(kira_dev_add_node(&tree, usb4, "egpu_func0", 4U, &gpu) == 0);
    CHECK(kira_dev_add_node(&tree, gpu, "egpu_audio", 5U, &gpu_audio) == 0);

    /* Self-loop rejected */
    CHECK(kira_dev_add_edge(&tree, pwr, pwr, KIRA_DEV_EDGE_POWER_SUPPLIER) == -ELOOP);

    /* Valid chain: pwr -> iommu -> usb4 -> (tree) gpu -> (tree) gpu_audio */
    CHECK(kira_dev_add_edge(&tree, pwr, iommu, KIRA_DEV_EDGE_POWER_SUPPLIER) == 0);
    CHECK(kira_dev_add_edge(&tree, iommu, usb4, KIRA_DEV_EDGE_IOMMU_SUPPLIER) == 0);
    CHECK(kira_dev_add_edge(&tree, usb4, gpu, KIRA_DEV_EDGE_TUNNEL_HOST) == 0);

    /* Duplicate edge rejected */
    CHECK(kira_dev_add_edge(&tree, pwr, iommu, KIRA_DEV_EDGE_POWER_SUPPLIER) == -EEXIST);

    /* Direct 2-node cycle rejected */
    CHECK(kira_dev_add_edge(&tree, iommu, pwr, KIRA_DEV_EDGE_POWER_SUPPLIER) == -ELOOP);

    /* Multi-hop mixed tree + DAG cycle (gpu_audio -> pwr) rejected */
    CHECK(kira_dev_add_edge(&tree, gpu_audio, pwr, KIRA_DEV_EDGE_POWER_SUPPLIER) == -ELOOP);
    CHECK(kira_dev_add_edge(&tree, gpu, iommu, KIRA_DEV_EDGE_IOMMU_SUPPLIER) == -ELOOP);

    /* Removing iommu -> usb4 breaks reachability, allowing reverse edge */
    CHECK(kira_dev_remove_edge(&tree, iommu, usb4, KIRA_DEV_EDGE_IOMMU_SUPPLIER) == 0);
    CHECK(kira_dev_remove_edge(&tree, iommu, usb4, KIRA_DEV_EDGE_IOMMU_SUPPLIER) == -ENOENT);
    CHECK(kira_dev_add_edge(&tree, gpu, iommu, KIRA_DEV_EDGE_IOMMU_SUPPLIER) == 0);

    printf("[PASS] test_dag_cycle_rejection\n");
}

static void test_arbiter_overlap_shared_and_bounds(void)
{
    kira_dev_tree_t tree;
    kira_dev_tree_init(&tree);

    kira_dev_handle_t boot_fb = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t nic = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t audio = KIRA_DEV_HANDLE_INVALID;

    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "boot_fb", 1U, &boot_fb) == 0);
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "nic0", 2U, &nic) == 0);
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "hda0", 3U, &audio) == 0);

    /* Stage boot-allocated MMIO BAR + shared IRQ 11 */
    CHECK(kira_dev_arb_begin(&tree) == 0);
    kira_dev_res_req_t boot_reqs[2] = {
        {
            .owner = boot_fb,
            .min_base = 0xE0000000ULL,
            .max_end = 0xE1000000ULL,
            .length = 0x01000000ULL,
            .align = 0x01000000ULL,
            .type = KIRA_DEV_RES_MMIO,
            .flags = KIRA_DEV_RES_FLAG_BOOT_ALLOCATED,
            .fixed = 1U
        },
        {
            .owner = nic,
            .min_base = 11ULL,
            .max_end = 12ULL,
            .length = 1ULL,
            .align = 1ULL,
            .type = KIRA_DEV_RES_IRQ,
            .flags = KIRA_DEV_RES_FLAG_SHARED,
            .fixed = 1U
        }
    };
    CHECK(kira_dev_arb_test_alloc(&tree, boot_reqs, 2U, NULL) == 0);
    CHECK(kira_dev_arb_commit(&tree) == 0);
    CHECK(tree.live_range_count == 2U);

    /* Next tx: test overlap rejection, shared IRQ acceptance, exclusive IRQ conflict, overflow */
    CHECK(kira_dev_arb_begin(&tree) == 0);

    /* Overflow check: base > UINT64_MAX - length */
    kira_dev_res_req_t ovf_req = {
        .owner = nic,
        .min_base = UINT64_MAX - 0xFFFULL,
        .max_end = UINT64_MAX,
        .length = 0x2000ULL,
        .align = 0x1000ULL,
        .type = KIRA_DEV_RES_MMIO,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 1U
    };
    CHECK(kira_dev_arb_test_alloc(&tree, &ovf_req, 1U, NULL) == -EOVERFLOW);

    /* Non-power-of-two alignment rejected */
    kira_dev_res_req_t bad_align = {
        .owner = nic,
        .min_base = 0xE2000000ULL,
        .max_end = 0xE3000000ULL,
        .length = 0x1000ULL,
        .align = 0x3000ULL,
        .type = KIRA_DEV_RES_MMIO,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 0U
    };
    CHECK(kira_dev_arb_test_alloc(&tree, &bad_align, 1U, NULL) == -EINVAL);

    /* Overlapping fixed MMIO against boot_fb must fail with -EBUSY */
    kira_dev_res_req_t overlap_mmio = {
        .owner = nic,
        .min_base = 0xE0800000ULL,
        .max_end = 0xE1800000ULL,
        .length = 0x10000ULL,
        .align = 0x10000ULL,
        .type = KIRA_DEV_RES_MMIO,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 1U
    };
    CHECK(kira_dev_arb_test_alloc(&tree, &overlap_mmio, 1U, NULL) == -EBUSY);

    /* Exclusive IRQ on already-shared IRQ 11 must fail with -EBUSY */
    kira_dev_res_req_t excl_irq = {
        .owner = audio,
        .min_base = 11ULL,
        .max_end = 12ULL,
        .length = 1ULL,
        .align = 1ULL,
        .type = KIRA_DEV_RES_IRQ,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 1U
    };
    CHECK(kira_dev_arb_test_alloc(&tree, &excl_irq, 1U, NULL) == -EBUSY);

    /* Shared IRQ 11 + floating MMIO placed cleanly after boot_fb */
    kira_dev_res_req_t ok_reqs[3] = {
        {
            .owner = audio,
            .min_base = 11ULL,
            .max_end = 12ULL,
            .length = 1ULL,
            .align = 1ULL,
            .type = KIRA_DEV_RES_IRQ,
            .flags = KIRA_DEV_RES_FLAG_SHARED,
            .fixed = 1U
        },
        {
            .owner = nic,
            .min_base = 0xE0000000ULL,
            .max_end = 0xE4000000ULL,
            .length = 0x10000ULL,
            .align = 0x10000ULL,
            .type = KIRA_DEV_RES_MMIO,
            .flags = KIRA_DEV_RES_FLAG_NONE,
            .fixed = 0U
        },
        {
            .owner = audio,
            .min_base = 0xE0000000ULL,
            .max_end = 0xE4000000ULL,
            .length = 0x100000ULL,
            .align = 0x100000ULL,
            .type = KIRA_DEV_RES_MMIO,
            .flags = KIRA_DEV_RES_FLAG_NONE,
            .fixed = 0U
        }
    };
    kira_dev_res_range_t assigned[3];
    CHECK(kira_dev_arb_test_alloc(&tree, ok_reqs, 3U, assigned) == 0);
    /* Larger alignment (audio 1 MiB) placed first at 0xE1000000, nic placed at 0xE1100000 */
    CHECK(assigned[0].base == 11ULL);
    CHECK(assigned[2].base == 0xE1000000ULL);
    CHECK(assigned[1].base == 0xE1100000ULL);
    CHECK(kira_dev_arb_commit(&tree) == 0);
    CHECK(tree.live_range_count == 5U);

    /* Step budget enforcement */
    kira_dev_tree_set_arb_budget(&tree, 1U);
    CHECK(kira_dev_arb_begin(&tree) == 0);
    kira_dev_res_req_t budget_req = {
        .owner = nic,
        .min_base = 0xE0000000ULL,
        .max_end = 0xE4000000ULL,
        .length = 0x1000ULL,
        .align = 0x1000ULL,
        .type = KIRA_DEV_RES_MMIO,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 0U
    };
    /* Needs >1 probe step because 0xE0000000 collides with boot_fb */
    CHECK(kira_dev_arb_test_alloc(&tree, &budget_req, 1U, NULL) == -ETIMEDOUT);
    CHECK(kira_dev_arb_rollback(&tree) == 0);
    CHECK(tree.live_range_count == 5U);

    printf("[PASS] test_arbiter_overlap_shared_and_bounds\n");
}

static void test_2pc_rollback_preserves_live_state(void)
{
    kira_dev_tree_t tree;
    kira_dev_tree_init(&tree);

    kira_dev_handle_t d1 = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t d2 = KIRA_DEV_HANDLE_INVALID;
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "dev1", 1U, &d1) == 0);
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "dev2", 2U, &d2) == 0);

    /* Commit baseline range for d1 */
    CHECK(kira_dev_arb_begin(&tree) == 0);
    kira_dev_res_req_t base_req = {
        .owner = d1,
        .min_base = 0xF0000000ULL,
        .max_end = 0xF0010000ULL,
        .length = 0x10000ULL,
        .align = 0x10000ULL,
        .type = KIRA_DEV_RES_MMIO,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 1U
    };
    CHECK(kira_dev_arb_test_alloc(&tree, &base_req, 1U, NULL) == 0);
    CHECK(kira_dev_arb_commit(&tree) == 0);

    uint32_t c1 = 0U, c2 = 0U;
    CHECK(kira_dev_count_resources(&tree, d1, &c1) == 0 && c1 == 1U);
    CHECK(kira_dev_count_resources(&tree, d2, &c2) == 0 && c2 == 0U);

    /* Start tx, stage a valid range for d2, then fail on a second conflicting range and rollback */
    CHECK(kira_dev_arb_begin(&tree) == 0);
    kira_dev_res_req_t stage_ok = {
        .owner = d2,
        .min_base = 0xF0020000ULL,
        .max_end = 0xF0030000ULL,
        .length = 0x10000ULL,
        .align = 0x10000ULL,
        .type = KIRA_DEV_RES_MMIO,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 1U
    };
    CHECK(kira_dev_arb_test_alloc(&tree, &stage_ok, 1U, NULL) == 0);
    CHECK(tree.scratch_range_count == 2U);
    CHECK(tree.live_range_count == 1U);

    /* Explicit rollback leaves live_ranges untouched */
    CHECK(kira_dev_arb_rollback(&tree) == 0);
    CHECK(tree.tx_active == 0U);
    CHECK(tree.live_range_count == 1U);
    CHECK(tree.rollback_count == 1U);
    CHECK(kira_dev_count_resources(&tree, d1, &c1) == 0 && c1 == 1U);
    CHECK(kira_dev_count_resources(&tree, d2, &c2) == 0 && c2 == 0U);

    printf("[PASS] test_2pc_rollback_preserves_live_state\n");
}

static void test_surprise_removal_cascade_and_stale_handles(void)
{
    kira_dev_tree_t tree;
    kira_dev_tree_init(&tree);

    kira_dev_handle_t dock = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t bridge = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t nvme = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t ext_dsp = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t internal_sata = KIRA_DEV_HANDLE_INVALID;

    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "usb4_dock", 1U, &dock) == 0);
    CHECK(kira_dev_add_node(&tree, dock, "pcie_bridge", 2U, &bridge) == 0);
    CHECK(kira_dev_add_node(&tree, bridge, "nvme_ext", 3U, &nvme) == 0);
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "dsp_consumer", 4U, &ext_dsp) == 0);
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "internal_sata", 5U, &internal_sata) == 0);

    /* Cross-branch dependency: bridge --(IOMMU_SUPPLIER)--> ext_dsp */
    CHECK(kira_dev_add_edge(&tree, bridge, ext_dsp, KIRA_DEV_EDGE_IOMMU_SUPPLIER) == 0);

    /* Allocate MMIO/IOMMU ranges to nvme, ext_dsp, and unrelated internal_sata */
    CHECK(kira_dev_arb_begin(&tree) == 0);
    kira_dev_res_req_t reqs[3] = {
        {
            .owner = nvme,
            .min_base = 0xD0000000ULL,
            .max_end = 0xD0100000ULL,
            .length = 0x10000ULL,
            .align = 0x10000ULL,
            .type = KIRA_DEV_RES_MMIO,
            .flags = KIRA_DEV_RES_FLAG_NONE,
            .fixed = 1U
        },
        {
            .owner = ext_dsp,
            .min_base = 0x10000000ULL,
            .max_end = 0x10200000ULL,
            .length = 0x100000ULL,
            .align = 0x100000ULL,
            .type = KIRA_DEV_RES_IOMMU_IOVA,
            .flags = KIRA_DEV_RES_FLAG_NONE,
            .fixed = 1U
        },
        {
            .owner = internal_sata,
            .min_base = 0xC0000000ULL,
            .max_end = 0xC0100000ULL,
            .length = 0x10000ULL,
            .align = 0x10000ULL,
            .type = KIRA_DEV_RES_MMIO,
            .flags = KIRA_DEV_RES_FLAG_NONE,
            .fixed = 1U
        }
    };
    CHECK(kira_dev_arb_test_alloc(&tree, reqs, 3U, NULL) == 0);
    CHECK(kira_dev_arb_commit(&tree) == 0);

    /* Advance all devices to ACTIVE */
    kira_dev_handle_t all[5] = { dock, bridge, nvme, ext_dsp, internal_sata };
    for (size_t i = 0U; i < 5U; ++i) {
        CHECK(kira_dev_transition(&tree, all[i], KIRA_DEV_STATE_RESOURCES_HELD) == 0);
        CHECK(kira_dev_transition(&tree, all[i], KIRA_DEV_STATE_STARTING) == 0);
        CHECK(kira_dev_transition(&tree, all[i], KIRA_DEV_STATE_ACTIVE) == 0);
    }

    /* Simulate leaked userspace handles on nvme and ext_dsp */
    CHECK(kira_dev_acquire_user_handle(&tree, nvme) == 0);
    CHECK(kira_dev_acquire_user_handle(&tree, nvme) == 0);
    CHECK(kira_dev_acquire_user_handle(&tree, ext_dsp) == 0);

    /* Surprise-remove dock: must immediately cascade to dock, bridge, nvme, ext_dsp */
    kira_dev_revoke_stats_t stats;
    CHECK(kira_dev_surprise_remove(&tree, dock, &stats) == 0);
    CHECK(stats.cascaded_nodes == 4U);
    CHECK(stats.revoked_ranges == 2U);
    CHECK(stats.leaked_handle_nodes == 2U);

    /* Verify states and immediate mapping revocation despite leaked handles */
    kira_dev_state_t st = KIRA_DEV_STATE_FREE;
    uint32_t rcount = 99U;
    for (size_t i = 0U; i < 4U; ++i) {
        CHECK(kira_dev_get_state(&tree, all[i], &st) == 0);
        CHECK(st == KIRA_DEV_STATE_SURPRISE_GONE);
        CHECK(kira_dev_count_resources(&tree, all[i], &rcount) == 0);
        CHECK(rcount == 0U);
        const kira_dev_node_t *n = kira_dev_lookup(&tree, all[i]);
        CHECK((n != NULL) && (n->mappings_revoked == 1U));
    }

    /* Unrelated internal_sata must remain ACTIVE with its MMIO range intact */
    CHECK(kira_dev_get_state(&tree, internal_sata, &st) == 0);
    CHECK(st == KIRA_DEV_STATE_ACTIVE);
    CHECK(kira_dev_count_resources(&tree, internal_sata, &rcount) == 0 && rcount == 1U);
    CHECK(tree.live_range_count == 1U);

    /* Drain and reclaim nvme, then reuse the slot -> old handle must return -ESTALE */
    CHECK(kira_dev_transition(&tree, nvme, KIRA_DEV_STATE_DRAINING) == 0);
    CHECK(kira_dev_transition(&tree, nvme, KIRA_DEV_STATE_FREE) == 0);

    CHECK(kira_dev_get_state(&tree, nvme, &st) == -ESTALE);
    CHECK(kira_dev_transition(&tree, nvme, KIRA_DEV_STATE_DISCOVERED) == -ESTALE);
    CHECK(kira_dev_add_edge(&tree, nvme, internal_sata, KIRA_DEV_EDGE_POWER_SUPPLIER) == -ESTALE);
    CHECK(kira_dev_surprise_remove(&tree, nvme, NULL) == -ESTALE);
    CHECK(kira_dev_lookup(&tree, nvme) == NULL);

    /* Reallocate into freed slot: generation must differ so old handle still yields -ESTALE */
    kira_dev_handle_t new_dev = KIRA_DEV_HANDLE_INVALID;
    CHECK(kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "nvme_new", 9U, &new_dev) == 0);
    CHECK(kira_dev_handle_slot(new_dev) == kira_dev_handle_slot(nvme));
    CHECK(kira_dev_handle_gen(new_dev) != kira_dev_handle_gen(nvme));
    CHECK(kira_dev_get_state(&tree, nvme, &st) == -ESTALE);
    CHECK(kira_dev_get_state(&tree, new_dev, &st) == 0 && st == KIRA_DEV_STATE_DISCOVERED);

    printf("[PASS] test_surprise_removal_cascade_and_stale_handles\n");
}

int main(void)
{
    test_state_machine_transitions();
    test_dag_cycle_rejection();
    test_arbiter_overlap_shared_and_bounds();
    test_2pc_rollback_preserves_live_state();
    test_surprise_removal_cascade_and_stale_handles();
    CHECK(kira_dev_tree_selftest() == 0);
    printf("[PASS] kira_dev_tree_selftest\n");
    printf("ALL DEV_TREE TESTS PASSED (6/6)\n");
    return 0;
}
