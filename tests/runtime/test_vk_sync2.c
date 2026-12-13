/*
 * KiraOS v3.0.0 - Unit & Integration Tests for Vulkan Timeline Semaphore
 * & Render-Graph Barrier Dependency Scheduler (kira_vk_sync2)
 */

#include "kira_vk_sync2.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint32_t find_topo_index(const kira_vksync_schedule_t *sched, uint32_t pass_id) {
    for (uint32_t i = 0; i < sched->ordered_count; ++i) {
        if (sched->ordered_passes[i] == pass_id) {
            return i;
        }
    }
    return KIRA_VKSYNC_INVALID_ID;
}

static void test_timeline_semaphore_pool(void) {
    kira_vksync_sem_pool_t pool;
    kira_vksync_sem_pool_init(&pool);

    uint32_t sem_a = KIRA_VKSYNC_INVALID_ID;
    uint32_t sem_b = KIRA_VKSYNC_INVALID_ID;
    const uint64_t high_init = 0x100000000ULL; /* > 32-bit boundary */

    assert(kira_vksync_sem_create(&pool, 0u, "gfx_timeline", &sem_a) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_create(&pool, high_init, "compute_timeline", &sem_b) == KIRA_VKSYNC_OK);
    assert(pool.active_count == 2u);

    uint64_t val = 0u;
    assert(kira_vksync_sem_query(&pool, sem_a, &val) == KIRA_VKSYNC_OK);
    assert(val == 0u);
    assert(kira_vksync_sem_is_signaled(&pool, sem_a, 0u) == true);
    assert(kira_vksync_sem_is_signaled(&pool, sem_a, 1u) == false);

    /* Monotonic advance */
    assert(kira_vksync_sem_signal(&pool, sem_a, 5u) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_query(&pool, sem_a, &val) == KIRA_VKSYNC_OK);
    assert(val == 5u);
    assert(kira_vksync_sem_is_signaled(&pool, sem_a, 4u) == true);
    assert(kira_vksync_sem_is_signaled(&pool, sem_a, 5u) == true);
    assert(kira_vksync_sem_is_signaled(&pool, sem_a, 6u) == false);

    /* Reject non-monotonic decrease and non-advancing equal value */
    assert(kira_vksync_sem_signal(&pool, sem_a, 3u) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
    assert(kira_vksync_sem_signal(&pool, sem_a, 5u) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
    assert(kira_vksync_sem_query(&pool, sem_a, &val) == KIRA_VKSYNC_OK);
    assert(val == 5u);

    /* 64-bit monotonic progression */
    assert(kira_vksync_sem_signal(&pool, sem_b, high_init - 1u) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
    assert(kira_vksync_sem_signal(&pool, sem_b, high_init + 42u) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_is_signaled(&pool, sem_b, high_init + 42u) == true);

    /* wait_all / wait_any semantics */
    uint32_t ids[2] = { sem_a, sem_b };
    uint64_t waits_pass[2] = { 5u, high_init + 42u };
    uint64_t waits_partial[2] = { 10u, high_init + 42u };
    uint64_t waits_none[2] = { 10u, high_init + 100u };

    assert(kira_vksync_sem_wait_all(&pool, ids, waits_pass, 2u) == true);
    assert(kira_vksync_sem_wait_all(&pool, ids, waits_partial, 2u) == false);
    assert(kira_vksync_sem_wait_any(&pool, ids, waits_partial, 2u) == true);
    assert(kira_vksync_sem_wait_any(&pool, ids, waits_none, 2u) == false);

    /* Destroy & slot reuse */
    assert(kira_vksync_sem_destroy(&pool, sem_a) == KIRA_VKSYNC_OK);
    assert(pool.active_count == 1u);
    assert(kira_vksync_sem_query(&pool, sem_a, &val) == KIRA_VKSYNC_ERR_NOT_FOUND);
    assert(kira_vksync_sem_signal(&pool, sem_a, 99u) == KIRA_VKSYNC_ERR_NOT_FOUND);
    assert(kira_vksync_sem_is_signaled(&pool, sem_a, 0u) == false);

    uint32_t sem_c = KIRA_VKSYNC_INVALID_ID;
    assert(kira_vksync_sem_create(&pool, 10u, "reused_slot", &sem_c) == KIRA_VKSYNC_OK);
    assert(sem_c == sem_a);
    assert(pool.active_count == 2u);
}

static void test_hazards_and_minimal_barriers(void) {
    kira_vksync_graph_t g;
    kira_vksync_graph_init(&g);

    uint32_t buf = 0u;
    assert(kira_vksync_graph_add_resource(&g, "ssbo", KIRA_VKSYNC_RES_BUFFER,
                                          KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                          KIRA_VKSYNC_QUEUE_COMPUTE, &buf) == KIRA_VKSYNC_OK);

    uint32_t p_init = 0u, p_r1 = 0u, p_r2 = 0u, p_w2 = 0u, p_w3 = 0u;
    assert(kira_vksync_graph_add_pass(&g, "init_buf", KIRA_VKSYNC_QUEUE_COMPUTE, &p_init) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "read_1", KIRA_VKSYNC_QUEUE_COMPUTE, &p_r1) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "read_2", KIRA_VKSYNC_QUEUE_COMPUTE, &p_r2) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "overwrite", KIRA_VKSYNC_QUEUE_COMPUTE, &p_w2) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "final_write", KIRA_VKSYNC_QUEUE_COMPUTE, &p_w3) == KIRA_VKSYNC_OK);

    /* Pass 0 writes buf */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_init, buf, KIRA_VKSYNC_USAGE_WRITE,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
               KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE,
               KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);

    /* Pass 1 & Pass 2 both read buf (2 RAW hazards from Pass 0; 0 RAR barrier between Pass 1 & 2) */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_r1, buf, KIRA_VKSYNC_USAGE_READ,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
               KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_READ,
               KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_r2, buf, KIRA_VKSYNC_USAGE_READ,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
               KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_READ,
               KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);

    /* Pass 3 writes buf -> 2 WAR hazards (from p_r1 and p_r2), coalesced into 1 execution-only barrier */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_w2, buf, KIRA_VKSYNC_USAGE_WRITE,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
               KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE,
               KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);

    /* Pass 4 writes buf -> 1 WAW hazard (from p_w2) */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_w3, buf, KIRA_VKSYNC_USAGE_WRITE,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
               KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE,
               KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);

    kira_vksync_schedule_t sched;
    assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_OK);

    assert(sched.ordered_count == 5u);
    assert(sched.raw_count == 2u);
    assert(sched.war_count == 2u);
    assert(sched.waw_count == 1u);
    assert(sched.coalesced_count == 1u);
    /* 2 RAW (to p_r1, p_r2) + 1 coalesced WAR (to p_w2) + 1 WAW (to p_w3) = 4 barriers */
    assert(sched.barrier_count == 4u);

    /* Verify minimal WAR barrier is execution-only (zero access masks) */
    bool found_war = false;
    bool found_waw = false;
    for (uint32_t i = 0; i < sched.barrier_count; ++i) {
        const kira_vksync_barrier2_t *b = &sched.barriers[i];
        if (b->dst_pass == p_w2) {
            assert(b->hazard == KIRA_VKSYNC_HAZARD_WAR);
            assert(b->src_access_mask == KIRA_VKSYNC_ACCESS2_NONE);
            assert(b->dst_access_mask == KIRA_VKSYNC_ACCESS2_NONE);
            assert(b->src_stage_mask == KIRA_VKSYNC_STAGE2_COMPUTE_SHADER);
            assert(b->dst_stage_mask == KIRA_VKSYNC_STAGE2_COMPUTE_SHADER);
            found_war = true;
        } else if (b->dst_pass == p_w3) {
            assert(b->hazard == KIRA_VKSYNC_HAZARD_WAW);
            assert(b->src_access_mask == KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE);
            assert(b->dst_access_mask == KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE);
            found_waw = true;
        }
    }
    assert(found_war && found_waw);

    /* Verify topological ordering constraints */
    assert(find_topo_index(&sched, p_init) < find_topo_index(&sched, p_r1));
    assert(find_topo_index(&sched, p_init) < find_topo_index(&sched, p_r2));
    assert(find_topo_index(&sched, p_r1) < find_topo_index(&sched, p_w2));
    assert(find_topo_index(&sched, p_r2) < find_topo_index(&sched, p_w2));
    assert(find_topo_index(&sched, p_w2) < find_topo_index(&sched, p_w3));
}

static void test_multiqueue_render_graph_and_execute(void) {
    kira_vksync_sem_pool_t pool;
    kira_vksync_sem_pool_init(&pool);

    kira_vksync_graph_t g;
    kira_vksync_graph_init(&g);

    uint32_t tex_albedo = 0u, buf_indirect = 0u, img_hdr = 0u, img_final = 0u;
    assert(kira_vksync_graph_add_resource(&g, "albedo_tex", KIRA_VKSYNC_RES_IMAGE,
                                          KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                          KIRA_VKSYNC_QUEUE_TRANSFER, &tex_albedo) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_resource(&g, "indirect_buf", KIRA_VKSYNC_RES_BUFFER,
                                          KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                          KIRA_VKSYNC_QUEUE_COMPUTE, &buf_indirect) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_resource(&g, "hdr_color", KIRA_VKSYNC_RES_IMAGE,
                                          KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                          KIRA_VKSYNC_QUEUE_GRAPHICS, &img_hdr) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_resource(&g, "final_swap", KIRA_VKSYNC_RES_IMAGE,
                                          KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                          KIRA_VKSYNC_QUEUE_COMPUTE, &img_final) == KIRA_VKSYNC_OK);

    uint32_t p_upload = 0u, p_cull = 0u, p_gbuf = 0u, p_bloom = 0u, p_present = 0u;
    assert(kira_vksync_graph_add_pass(&g, "dma_upload", KIRA_VKSYNC_QUEUE_TRANSFER, &p_upload) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "async_cull", KIRA_VKSYNC_QUEUE_COMPUTE, &p_cull) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "gbuffer_draw", KIRA_VKSYNC_QUEUE_GRAPHICS, &p_gbuf) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "compute_bloom", KIRA_VKSYNC_QUEUE_COMPUTE, &p_bloom) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "ui_present", KIRA_VKSYNC_QUEUE_GRAPHICS, &p_present) == KIRA_VKSYNC_OK);

    /* Pass 0 (TRANSFER): Upload albedo texture */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_upload, tex_albedo, KIRA_VKSYNC_USAGE_WRITE,
               KIRA_VKSYNC_STAGE2_COPY, KIRA_VKSYNC_ACCESS2_TRANSFER_WRITE,
               KIRA_VKSYNC_LAYOUT_TRANSFER_DST) == KIRA_VKSYNC_OK);

    /* Pass 1 (COMPUTE): Generate indirect draw buffer */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_cull, buf_indirect, KIRA_VKSYNC_USAGE_WRITE,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE,
               KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);

    /* Pass 2 (GRAPHICS): Read albedo & indirect buffer, write HDR color */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_gbuf, tex_albedo, KIRA_VKSYNC_USAGE_READ,
               KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_SAMPLED_READ,
               KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_gbuf, buf_indirect, KIRA_VKSYNC_USAGE_READ,
               KIRA_VKSYNC_STAGE2_DRAW_INDIRECT, KIRA_VKSYNC_ACCESS2_INDIRECT_COMMAND_READ,
               KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_gbuf, img_hdr, KIRA_VKSYNC_USAGE_WRITE,
               KIRA_VKSYNC_STAGE2_COLOR_ATTACHMENT_OUTPUT, KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_WRITE,
               KIRA_VKSYNC_LAYOUT_COLOR_ATTACHMENT) == KIRA_VKSYNC_OK);

    /* Pass 3 (COMPUTE): Bloom reads HDR color, writes final image */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_bloom, img_hdr, KIRA_VKSYNC_USAGE_READ,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_SAMPLED_READ,
               KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_bloom, img_final, KIRA_VKSYNC_USAGE_WRITE,
               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE,
               KIRA_VKSYNC_LAYOUT_GENERAL) == KIRA_VKSYNC_OK);

    /* Pass 4 (GRAPHICS): Present reads final image */
    assert(kira_vksync_graph_pass_use_resource(
               &g, p_present, img_final, KIRA_VKSYNC_USAGE_READ,
               KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_SAMPLED_READ,
               KIRA_VKSYNC_LAYOUT_PRESENT_SRC) == KIRA_VKSYNC_OK);

    kira_vksync_schedule_t sched;
    assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_OK);

    assert(sched.ordered_count == 5u);
    assert(sched.queue_sync_count == 4u); /* TRANSFER->GFX, COMP->GFX, GFX->COMP, COMP->GFX */
    assert(sched.queue_sem_ids[KIRA_VKSYNC_QUEUE_TRANSFER] != KIRA_VKSYNC_INVALID_ID);
    assert(sched.queue_sem_ids[KIRA_VKSYNC_QUEUE_COMPUTE] != KIRA_VKSYNC_INVALID_ID);
    assert(sched.queue_sem_ids[KIRA_VKSYNC_QUEUE_GRAPHICS] != KIRA_VKSYNC_INVALID_ID);

    /* Verify strict topological order */
    assert(find_topo_index(&sched, p_upload) < find_topo_index(&sched, p_gbuf));
    assert(find_topo_index(&sched, p_cull) < find_topo_index(&sched, p_gbuf));
    assert(find_topo_index(&sched, p_gbuf) < find_topo_index(&sched, p_bloom));
    assert(find_topo_index(&sched, p_bloom) < find_topo_index(&sched, p_present));

    /* Execute schedule against real timeline semaphore pool */
    assert(kira_vksync_schedule_execute(&g, &sched, &pool) == KIRA_VKSYNC_OK);

    uint64_t val_t = 0u, val_c = 0u, val_g = 0u;
    assert(kira_vksync_sem_query(&pool, sched.queue_sem_ids[KIRA_VKSYNC_QUEUE_TRANSFER], &val_t) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_query(&pool, sched.queue_sem_ids[KIRA_VKSYNC_QUEUE_COMPUTE], &val_c) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_query(&pool, sched.queue_sem_ids[KIRA_VKSYNC_QUEUE_GRAPHICS], &val_g) == KIRA_VKSYNC_OK);
    assert(val_t == 1u);
    assert(val_c == 2u);
    assert(val_g == 1u);
}

static void test_out_of_order_topological_sort(void) {
    kira_vksync_sem_pool_t pool;
    kira_vksync_sem_pool_init(&pool);

    uint32_t sem = 0u;
    assert(kira_vksync_sem_create(&pool, 0u, "sync_sem", &sem) == KIRA_VKSYNC_OK);

    kira_vksync_graph_t g;
    kira_vksync_graph_init(&g);

    /* Declare consumer BEFORE producer */
    uint32_t p_consumer = 0u, p_mid = 0u, p_producer = 0u;
    assert(kira_vksync_graph_add_pass(&g, "consumer", KIRA_VKSYNC_QUEUE_GRAPHICS, &p_consumer) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "middle", KIRA_VKSYNC_QUEUE_COMPUTE, &p_mid) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_add_pass(&g, "producer", KIRA_VKSYNC_QUEUE_TRANSFER, &p_producer) == KIRA_VKSYNC_OK);

    /* producer signals sem=1 -> middle waits sem=1 & signals sem=2 -> consumer waits sem=2 */
    assert(kira_vksync_graph_pass_signal_sem(&g, p_producer, sem, 1u, KIRA_VKSYNC_STAGE2_COPY) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_pass_wait_sem(&g, p_mid, sem, 1u, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_pass_signal_sem(&g, p_mid, sem, 2u, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);
    assert(kira_vksync_graph_pass_wait_sem(&g, p_consumer, sem, 2u, KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER) == KIRA_VKSYNC_OK);

    kira_vksync_schedule_t sched;
    assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_OK);

    assert(sched.ordered_count == 3u);
    assert(sched.ordered_passes[0] == p_producer);
    assert(sched.ordered_passes[1] == p_mid);
    assert(sched.ordered_passes[2] == p_consumer);

    assert(kira_vksync_schedule_execute(&g, &sched, &pool) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_is_signaled(&pool, sem, 2u) == true);
}

static void test_cyclic_wait_deadlocks_and_errors(void) {
    kira_vksync_sem_pool_t pool;
    kira_vksync_sem_pool_init(&pool);

    uint32_t s1 = 0u, s2 = 0u, s3 = 0u;
    assert(kira_vksync_sem_create(&pool, 0u, "s1", &s1) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_create(&pool, 0u, "s2", &s2) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_create(&pool, 0u, "s3", &s3) == KIRA_VKSYNC_OK);

    /* Case 1: 3-pass timeline semaphore cyclic wait deadlock (A -> B -> C -> A) */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        uint32_t a = 0u, b = 0u, c = 0u;
        assert(kira_vksync_graph_add_pass(&g, "A", KIRA_VKSYNC_QUEUE_GRAPHICS, &a) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "B", KIRA_VKSYNC_QUEUE_COMPUTE, &b) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "C", KIRA_VKSYNC_QUEUE_TRANSFER, &c) == KIRA_VKSYNC_OK);

        assert(kira_vksync_graph_pass_wait_sem(&g, a, s3, 1u, KIRA_VKSYNC_STAGE2_ALL_GRAPHICS) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_signal_sem(&g, a, s1, 1u, KIRA_VKSYNC_STAGE2_ALL_GRAPHICS) == KIRA_VKSYNC_OK);

        assert(kira_vksync_graph_pass_wait_sem(&g, b, s1, 1u, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_signal_sem(&g, b, s2, 1u, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);

        assert(kira_vksync_graph_pass_wait_sem(&g, c, s2, 1u, KIRA_VKSYNC_STAGE2_COPY) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_signal_sem(&g, c, s3, 1u, KIRA_VKSYNC_STAGE2_COPY) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_ERR_CYCLE_DEADLOCK);
        assert(sched.cycle_pass_count == 3u);
    }

    /* Case 2: Genuine 2-pass explicit dependency cycle deadlock (p0 -> p1 -> p0) */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        uint32_t res = 0u, p0 = 0u, p1 = 0u;
        assert(kira_vksync_graph_add_resource(&g, "buf", KIRA_VKSYNC_RES_BUFFER,
                                              KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                              KIRA_VKSYNC_QUEUE_GRAPHICS, &res) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "writer", KIRA_VKSYNC_QUEUE_GRAPHICS, &p0) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "reader", KIRA_VKSYNC_QUEUE_GRAPHICS, &p1) == KIRA_VKSYNC_OK);

        assert(kira_vksync_graph_pass_use_resource(
                   &g, p0, res, KIRA_VKSYNC_USAGE_WRITE,
                   KIRA_VKSYNC_STAGE2_VERTEX_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_WRITE,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_use_resource(
                   &g, p1, res, KIRA_VKSYNC_USAGE_READ,
                   KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_READ,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_dependency(&g, p0, p1) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_dependency(&g, p1, p0) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_CYCLE_DEADLOCK);
        assert(sched.cycle_pass_count == 2u);
    }

    /* Case 3: Unsatisfied semaphore wait (never signaled) */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        uint32_t p = 0u;
        assert(kira_vksync_graph_add_pass(&g, "orphan_wait", KIRA_VKSYNC_QUEUE_COMPUTE, &p) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_wait_sem(&g, p, s1, 99u, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_ERR_UNSATISFIED_WAIT);
    }

    /* Case 4: Invalid pipeline stage for queue family */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        uint32_t res = 0u, p_xfer = 0u, p_comp = 0u;
        assert(kira_vksync_graph_add_resource(&g, "buf", KIRA_VKSYNC_RES_BUFFER,
                                              KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                              KIRA_VKSYNC_QUEUE_TRANSFER, &res) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "xfer", KIRA_VKSYNC_QUEUE_TRANSFER, &p_xfer) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "comp", KIRA_VKSYNC_QUEUE_COMPUTE, &p_comp) == KIRA_VKSYNC_OK);

        assert(kira_vksync_graph_pass_use_resource(
                   &g, p_xfer, res, KIRA_VKSYNC_USAGE_WRITE,
                   KIRA_VKSYNC_STAGE2_COMPUTE_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_WRITE,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_ERR_INVALID_STAGE);
        assert(kira_vksync_graph_pass_use_resource(
                   &g, p_comp, res, KIRA_VKSYNC_USAGE_WRITE,
                   KIRA_VKSYNC_STAGE2_COLOR_ATTACHMENT_OUTPUT, KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_WRITE,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_ERR_INVALID_STAGE);
    }
}

static void test_drm_syncobj_point_validation(void) {
    kira_vksync_sem_pool_t pool;
    kira_vksync_sem_pool_init(&pool);

    uint32_t sem_tl = KIRA_VKSYNC_INVALID_ID;
    uint32_t sem_bin = KIRA_VKSYNC_INVALID_ID;
    assert(kira_vksync_sem_create(&pool, 0u, "drm_timeline", &sem_tl) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_create(&pool, 0u, "drm_binary", &sem_bin) == KIRA_VKSYNC_OK);

    /* 1. Monotonic timeline signal points pass (including 64-bit progression) */
    kira_vksync_drm_point_t pt = {
        .syncobj_handle = 17u,
        .sem_id = sem_tl,
        .point = 1u,
        .flags = KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE,
        .is_signal = true
    };
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_signal(&pool, sem_tl, 1u) == KIRA_VKSYNC_OK);

    pt.point = 5u;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_signal(&pool, sem_tl, 5u) == KIRA_VKSYNC_OK);

    const uint64_t high_pt = 0x100000000ULL;
    pt.point = high_pt;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);
    assert(kira_vksync_sem_signal(&pool, sem_tl, high_pt) == KIRA_VKSYNC_OK);

    pt.point = high_pt + 1u;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);

    /* 2. Non-monotonic / regressing / duplicate timeline signal points are rejected */
    pt.point = high_pt; /* duplicate */
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_ERR_NON_MONOTONIC);

    pt.point = high_pt - 1u; /* regressing */
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_ERR_NON_MONOTONIC);

    pt.point = 1u; /* regressing */
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_ERR_NON_MONOTONIC);

    /* 3. Timeline signal with point == 0 rejected */
    pt.point = 0u;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_ERR_INVALID_ARG);

    /* 4. Timeline wait points (past, current, future, and WAIT_AVAIL) pass */
    pt.is_signal = false;
    pt.point = 1u;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);
    pt.point = high_pt;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);
    pt.point = high_pt + 10u;
    pt.flags = KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);

    /* WAIT_AVAIL on signal is rejected */
    pt.is_signal = true;
    assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_ERR_INVALID_ARG);

    /* 5. Binary semaphore semantics: point == 0 passes, non-zero point rejected */
    kira_vksync_drm_point_t bin_pt = {
        .syncobj_handle = 42u,
        .sem_id = sem_bin,
        .point = 0u,
        .flags = KIRA_VKSYNC_DRM_POINT_FLAG_BINARY,
        .is_signal = true
    };
    assert(kira_vksync_drm_point_validate(&pool, &bin_pt) == KIRA_VKSYNC_OK);

    bin_pt.is_signal = false;
    assert(kira_vksync_drm_point_validate(&pool, &bin_pt) == KIRA_VKSYNC_OK);

    bin_pt.point = 1u;
    assert(kira_vksync_drm_point_validate(&pool, &bin_pt) == KIRA_VKSYNC_ERR_INVALID_ARG);

    bin_pt.is_signal = true;
    assert(kira_vksync_drm_point_validate(&pool, &bin_pt) == KIRA_VKSYNC_ERR_INVALID_ARG);

    /* 6. NULL arguments, invalid handle (0), invalid flags, out-of-range & inactive sem_id */
    kira_vksync_drm_point_t valid_pt = {
        .syncobj_handle = 99u,
        .sem_id = sem_tl,
        .point = high_pt + 2u,
        .flags = KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE,
        .is_signal = true
    };
    assert(kira_vksync_drm_point_validate(NULL, &valid_pt) == KIRA_VKSYNC_ERR_INVALID_ARG);
    assert(kira_vksync_drm_point_validate(&pool, NULL) == KIRA_VKSYNC_ERR_INVALID_ARG);

    kira_vksync_drm_point_t bad_handle = valid_pt;
    bad_handle.syncobj_handle = 0u;
    assert(kira_vksync_drm_point_validate(&pool, &bad_handle) == KIRA_VKSYNC_ERR_INVALID_ARG);

    kira_vksync_drm_point_t bad_flags = valid_pt;
    bad_flags.flags = (1u << 8);
    assert(kira_vksync_drm_point_validate(&pool, &bad_flags) == KIRA_VKSYNC_ERR_INVALID_ARG);

    kira_vksync_drm_point_t bad_sem = valid_pt;
    bad_sem.sem_id = KIRA_VKSYNC_MAX_SEMAPHORES;
    assert(kira_vksync_drm_point_validate(&pool, &bad_sem) == KIRA_VKSYNC_ERR_NOT_FOUND);

    bad_sem.sem_id = KIRA_VKSYNC_INVALID_ID;
    assert(kira_vksync_drm_point_validate(&pool, &bad_sem) == KIRA_VKSYNC_ERR_NOT_FOUND);

    assert(kira_vksync_sem_destroy(&pool, sem_tl) == KIRA_VKSYNC_OK);
    assert(kira_vksync_drm_point_validate(&pool, &valid_pt) == KIRA_VKSYNC_ERR_NOT_FOUND);
}

static void test_reverse_registered_explicit_dependency(void) {
    /*
     * RFC-W14 regression: pass[0] (consumer) registered BEFORE pass[1] (producer)
     * touching the same resource with explicit dependency pass[1] -> pass[0].
     * Must compile cleanly with 0 deadlock and emit a RAW barrier producer -> consumer.
     */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        uint32_t buf = 0u, p_consumer = 0u, p_producer = 0u;
        assert(kira_vksync_graph_add_resource(&g, "shared_ssbo", KIRA_VKSYNC_RES_BUFFER,
                                              KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                              KIRA_VKSYNC_QUEUE_GRAPHICS, &buf) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "consumer", KIRA_VKSYNC_QUEUE_GRAPHICS, &p_consumer) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "producer", KIRA_VKSYNC_QUEUE_GRAPHICS, &p_producer) == KIRA_VKSYNC_OK);
        assert(p_consumer == 0u && p_producer == 1u);

        assert(kira_vksync_graph_pass_use_resource(
                   &g, p_consumer, buf, KIRA_VKSYNC_USAGE_READ,
                   KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_READ,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_use_resource(
                   &g, p_producer, buf, KIRA_VKSYNC_USAGE_WRITE,
                   KIRA_VKSYNC_STAGE2_VERTEX_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_WRITE,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);

        /* Explicit dependency: producer (pass[1]) -> consumer (pass[0]) */
        assert(kira_vksync_graph_add_dependency(&g, p_producer, p_consumer) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_OK);
        assert(sched.cycle_pass_count == 0u);
        assert(sched.ordered_count == 2u);
        assert(sched.ordered_passes[0] == p_producer);
        assert(sched.ordered_passes[1] == p_consumer);
        assert(sched.raw_count == 1u);
        assert(sched.war_count == 0u);
        assert(sched.barrier_count == 1u);
        assert(sched.barriers[0].hazard == KIRA_VKSYNC_HAZARD_RAW);
        assert(sched.barriers[0].src_pass == p_producer);
        assert(sched.barriers[0].dst_pass == p_consumer);
    }

    /*
     * Reverse-registered writer (pass[0]) before reader (pass[1]) with explicit
     * dependency pass[1] -> pass[0] is a valid WAR DAG (reader runs before writer).
     */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        uint32_t buf = 0u, p_writer = 0u, p_reader = 0u;
        assert(kira_vksync_graph_add_resource(&g, "war_ssbo", KIRA_VKSYNC_RES_BUFFER,
                                              KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                              KIRA_VKSYNC_QUEUE_GRAPHICS, &buf) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "writer", KIRA_VKSYNC_QUEUE_GRAPHICS, &p_writer) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "reader", KIRA_VKSYNC_QUEUE_GRAPHICS, &p_reader) == KIRA_VKSYNC_OK);

        assert(kira_vksync_graph_pass_use_resource(
                   &g, p_writer, buf, KIRA_VKSYNC_USAGE_WRITE,
                   KIRA_VKSYNC_STAGE2_VERTEX_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_WRITE,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_use_resource(
                   &g, p_reader, buf, KIRA_VKSYNC_USAGE_READ,
                   KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_READ,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_dependency(&g, p_reader, p_writer) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_OK);
        assert(sched.ordered_count == 2u);
        assert(sched.ordered_passes[0] == p_reader);
        assert(sched.ordered_passes[1] == p_writer);
        assert(sched.war_count == 1u);
        assert(sched.raw_count == 0u);
        assert(sched.barrier_count == 1u);
        assert(sched.barriers[0].hazard == KIRA_VKSYNC_HAZARD_WAR);
        assert(sched.barriers[0].src_pass == p_reader);
        assert(sched.barriers[0].dst_pass == p_writer);
    }

    /* Real 2-pass cycle must still return KIRA_VKSYNC_ERR_CYCLE_DEADLOCK */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        uint32_t buf = 0u, p0 = 0u, p1 = 0u;
        assert(kira_vksync_graph_add_resource(&g, "cyc_ssbo", KIRA_VKSYNC_RES_BUFFER,
                                              KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                              KIRA_VKSYNC_QUEUE_GRAPHICS, &buf) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "p0", KIRA_VKSYNC_QUEUE_GRAPHICS, &p0) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "p1", KIRA_VKSYNC_QUEUE_GRAPHICS, &p1) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_use_resource(
                   &g, p0, buf, KIRA_VKSYNC_USAGE_READ,
                   KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_READ,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_use_resource(
                   &g, p1, buf, KIRA_VKSYNC_USAGE_WRITE,
                   KIRA_VKSYNC_STAGE2_VERTEX_SHADER, KIRA_VKSYNC_ACCESS2_SHADER_WRITE,
                   KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_dependency(&g, p1, p0) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_dependency(&g, p0, p1) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_CYCLE_DEADLOCK);
        assert(sched.cycle_pass_count == 2u);
    }
}

static void test_timeline_monotonicity_and_uint64_max(void) {
    /* 1. Pool-level UINT64_MAX wait/signal saturation & non-monotonic rejection */
    {
        kira_vksync_sem_pool_t pool;
        kira_vksync_sem_pool_init(&pool);

        uint32_t sem_max = KIRA_VKSYNC_INVALID_ID;
        assert(kira_vksync_sem_create(&pool, UINT64_MAX - 1u, "max_sem", &sem_max) == KIRA_VKSYNC_OK);
        assert(kira_vksync_sem_is_signaled(&pool, sem_max, UINT64_MAX - 1u) == true);
        assert(kira_vksync_sem_is_signaled(&pool, sem_max, UINT64_MAX) == false);

        /* Regressing signals rejected */
        assert(kira_vksync_sem_signal(&pool, sem_max, 0u) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
        assert(kira_vksync_sem_signal(&pool, sem_max, UINT64_MAX - 1u) == KIRA_VKSYNC_ERR_NON_MONOTONIC);

        /* Advance to UINT64_MAX */
        assert(kira_vksync_sem_signal(&pool, sem_max, UINT64_MAX) == KIRA_VKSYNC_OK);
        assert(kira_vksync_sem_is_signaled(&pool, sem_max, UINT64_MAX) == true);

        uint32_t ids[1] = { sem_max };
        uint64_t vals[1] = { UINT64_MAX };
        assert(kira_vksync_sem_wait_all(&pool, ids, vals, 1u) == true);
        assert(kira_vksync_sem_wait_any(&pool, ids, vals, 1u) == true);

        /* Any further signal once saturated at UINT64_MAX must fail as non-monotonic */
        assert(kira_vksync_sem_signal(&pool, sem_max, UINT64_MAX) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
        assert(kira_vksync_sem_signal(&pool, sem_max, 0u) == KIRA_VKSYNC_ERR_NON_MONOTONIC);

        /* DRM syncobj point validation at UINT64_MAX: signal rejected, wait allowed */
        kira_vksync_drm_point_t pt = {
            .syncobj_handle = 7u,
            .sem_id = sem_max,
            .point = UINT64_MAX,
            .flags = KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE,
            .is_signal = true
        };
        assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
        pt.is_signal = false;
        assert(kira_vksync_drm_point_validate(&pool, &pt) == KIRA_VKSYNC_OK);
    }

    /* 2. Render-graph UINT64_MAX signal -> wait compiles and executes cleanly */
    {
        kira_vksync_sem_pool_t pool;
        kira_vksync_sem_pool_init(&pool);

        uint32_t sem = KIRA_VKSYNC_INVALID_ID;
        assert(kira_vksync_sem_create(&pool, UINT64_MAX - 1u, "edge_sem", &sem) == KIRA_VKSYNC_OK);

        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);
        uint32_t p0 = 0u, p1 = 0u;
        assert(kira_vksync_graph_add_pass(&g, "sig_max", KIRA_VKSYNC_QUEUE_COMPUTE, &p0) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "wait_max", KIRA_VKSYNC_QUEUE_GRAPHICS, &p1) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_signal_sem(&g, p0, sem, UINT64_MAX, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_wait_sem(&g, p1, sem, UINT64_MAX, KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_OK);
        assert(kira_vksync_schedule_execute(&g, &sched, &pool) == KIRA_VKSYNC_OK);
        assert(kira_vksync_sem_is_signaled(&pool, sem, UINT64_MAX) == true);

        /* Re-compiling same graph when sem is already UINT64_MAX rejects non-monotonic signal */
        assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
    }

    /* 3. Render-graph compile-time non-monotonic signal regression detection */
    {
        kira_vksync_sem_pool_t pool;
        kira_vksync_sem_pool_init(&pool);
        uint32_t sem = KIRA_VKSYNC_INVALID_ID;
        assert(kira_vksync_sem_create(&pool, 0u, "mono_sem", &sem) == KIRA_VKSYNC_OK);

        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);
        uint32_t p0 = 0u, p1 = 0u;
        assert(kira_vksync_graph_add_pass(&g, "p0", KIRA_VKSYNC_QUEUE_COMPUTE, &p0) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "p1", KIRA_VKSYNC_QUEUE_COMPUTE, &p1) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_dependency(&g, p0, p1) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_signal_sem(&g, p0, sem, 10u, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_signal_sem(&g, p1, sem, 5u, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
    }

    /* 4. Unsatisfied UINT64_MAX wait when no producer reaches UINT64_MAX */
    {
        kira_vksync_sem_pool_t pool;
        kira_vksync_sem_pool_init(&pool);
        uint32_t sem = KIRA_VKSYNC_INVALID_ID;
        assert(kira_vksync_sem_create(&pool, UINT64_MAX - 1u, "unsat_max", &sem) == KIRA_VKSYNC_OK);

        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);
        uint32_t p0 = 0u;
        assert(kira_vksync_graph_add_pass(&g, "waiter", KIRA_VKSYNC_QUEUE_COMPUTE, &p0) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_pass_wait_sem(&g, p0, sem, UINT64_MAX, KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_OK);

        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, &pool, &sched) == KIRA_VKSYNC_ERR_UNSATISFIED_WAIT);
    }
}

static void test_dependency_and_barrier_bounds(void) {
    /* 1. Explicit dependency array capacity bound */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);
        uint32_t p0 = 0u, p1 = 0u;
        assert(kira_vksync_graph_add_pass(&g, "p0", KIRA_VKSYNC_QUEUE_COMPUTE, &p0) == KIRA_VKSYNC_OK);
        assert(kira_vksync_graph_add_pass(&g, "p1", KIRA_VKSYNC_QUEUE_COMPUTE, &p1) == KIRA_VKSYNC_OK);
        for (uint32_t i = 0; i < KIRA_VKSYNC_MAX_EXPLICIT_DEPS; ++i) {
            assert(kira_vksync_graph_add_dependency(&g, p0, p1) == KIRA_VKSYNC_OK);
        }
        assert(kira_vksync_graph_add_dependency(&g, p0, p1) == KIRA_VKSYNC_ERR_CAPACITY);

        /* Reject KIRA_VKSYNC_INVALID_ID in semaphore wait/signal APIs */
        assert(kira_vksync_graph_pass_wait_sem(&g, p0, KIRA_VKSYNC_INVALID_ID, 1u,
                                               KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_ERR_INVALID_ARG);
        assert(kira_vksync_graph_pass_signal_sem(&g, p0, KIRA_VKSYNC_INVALID_ID, 1u,
                                                 KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == KIRA_VKSYNC_ERR_INVALID_ARG);
    }

    /* 2. Malformed/corrupted graph & schedule array bounds rejected without OOB */
    {
        kira_vksync_graph_t g;
        kira_vksync_schedule_t sched;
        kira_vksync_sem_pool_t pool;
        kira_vksync_sem_pool_init(&pool);

        kira_vksync_graph_init(&g);
        g.pass_count = KIRA_VKSYNC_MAX_PASSES + 1u;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_CAPACITY);

        kira_vksync_graph_init(&g);
        g.resource_count = KIRA_VKSYNC_MAX_RESOURCES + 1u;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_CAPACITY);

        kira_vksync_graph_init(&g);
        g.explicit_dep_count = KIRA_VKSYNC_MAX_EXPLICIT_DEPS + 1u;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_CAPACITY);

        kira_vksync_graph_init(&g);
        uint32_t p0 = 0u;
        assert(kira_vksync_graph_add_pass(&g, "p0", KIRA_VKSYNC_QUEUE_COMPUTE, &p0) == KIRA_VKSYNC_OK);
        g.passes[0].use_count = KIRA_VKSYNC_MAX_USAGES_PER_PASS + 1u;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_CAPACITY);

        g.passes[0].use_count = 0u;
        g.explicit_dep_count = 1u;
        g.explicit_deps[0].src_pass = 0u;
        g.explicit_deps[0].dst_pass = 99u;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_NOT_FOUND);

        /* Execute bounds checks on malformed schedule */
        kira_vksync_graph_init(&g);
        memset(&sched, 0, sizeof(sched));
        sched.ordered_count = KIRA_VKSYNC_MAX_PASSES + 1u;
        assert(kira_vksync_schedule_execute(&g, &sched, &pool) == KIRA_VKSYNC_ERR_CAPACITY);

        memset(&sched, 0, sizeof(sched));
        sched.barrier_count = KIRA_VKSYNC_MAX_BARRIERS + 1u;
        assert(kira_vksync_schedule_execute(&g, &sched, &pool) == KIRA_VKSYNC_ERR_CAPACITY);

        memset(&sched, 0, sizeof(sched));
        sched.queue_sync_count = KIRA_VKSYNC_MAX_SEM_TRANSFERS + 1u;
        assert(kira_vksync_schedule_execute(&g, &sched, &pool) == KIRA_VKSYNC_ERR_CAPACITY);
    }

    /* 3. Barrier capacity overflow (> KIRA_VKSYNC_MAX_BARRIERS) returns ERR_CAPACITY cleanly */
    {
        kira_vksync_graph_t g;
        kira_vksync_graph_init(&g);

        /* 16 resources x 18 passes (each writing all 16) => 17 * 16 = 272 > 256 WAW barriers */
        uint32_t res_ids[KIRA_VKSYNC_MAX_USAGES_PER_PASS];
        for (uint32_t r = 0; r < KIRA_VKSYNC_MAX_USAGES_PER_PASS; ++r) {
            assert(kira_vksync_graph_add_resource(&g, "r", KIRA_VKSYNC_RES_BUFFER,
                                                  KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                                  KIRA_VKSYNC_QUEUE_COMPUTE,
                                                  &res_ids[r]) == KIRA_VKSYNC_OK);
        }
        for (uint32_t p = 0; p < 18u; ++p) {
            uint32_t pid = 0u;
            assert(kira_vksync_graph_add_pass(&g, "p", KIRA_VKSYNC_QUEUE_COMPUTE, &pid) == KIRA_VKSYNC_OK);
            for (uint32_t r = 0; r < KIRA_VKSYNC_MAX_USAGES_PER_PASS; ++r) {
                assert(kira_vksync_graph_pass_use_resource(
                           &g, pid, res_ids[r], KIRA_VKSYNC_USAGE_WRITE,
                           KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
                           KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE,
                           KIRA_VKSYNC_LAYOUT_UNDEFINED) == KIRA_VKSYNC_OK);
            }
        }
        kira_vksync_schedule_t sched;
        assert(kira_vksync_graph_compile(&g, NULL, &sched) == KIRA_VKSYNC_ERR_CAPACITY);
    }
}

int main(void) {
    test_timeline_semaphore_pool();
    test_drm_syncobj_point_validation();
    test_hazards_and_minimal_barriers();
    test_multiqueue_render_graph_and_execute();
    test_out_of_order_topological_sort();
    test_reverse_registered_explicit_dependency();
    test_cyclic_wait_deadlocks_and_errors();
    test_timeline_monotonicity_and_uint64_max();
    test_dependency_and_barrier_bounds();

    printf("PASS: test_vk_sync2 (timeline_sem, drm_syncobj_point, raw/war/waw, minimal_sync2_barriers, multiqueue_topo, reverse_explicit_dag, deadlock_detect, uint64_max_monotonicity, dep_barrier_bounds)\n");
    return 0;
}
