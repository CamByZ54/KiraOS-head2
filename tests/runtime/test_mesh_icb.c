#include "kira_mesh_icb.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static kira_mesh_dispatch_desc_t make_valid_mesh_desc(void) {
    kira_mesh_dispatch_desc_t d;
    memset(&d, 0, sizeof(d));
    d.object_groups[0] = 0U;
    d.object_groups[1] = 0U;
    d.object_groups[2] = 0U;
    d.mesh_groups[0]   = 16U;
    d.mesh_groups[1]   = 8U;
    d.mesh_groups[2]   = 1U;
    d.max_verts        = 256U;
    d.max_prims        = 512U;
    d.tg_mem_bytes     = 32768U;
    d.pipeline_hash    = 0xCAFEBABE12345678ULL;
    return d;
}

static void test_selftest_and_valid_lowering(void) {
    kira_icb_cmd_t cmds[4];
    kira_vk_dgc_cmd_t out[4];
    size_t written = 0U;

    CHECK(kira_mesh_icb_selftest() == KIRA_MESH_ICB_OK,
          "mesh_icb: built-in selftest returns 0");

    memset(cmds, 0, sizeof(cmds));

    /* 0: Mesh-only direct dispatch */
    cmds[0].cmd_type    = KIRA_ICB_CMD_DRAW_MESH_THREADGROUPS;
    cmds[0].pipeline_id = 11U;
    cmds[0].argbuf_slot = 0U;
    cmds[0].mesh_desc   = make_valid_mesh_desc();

    /* 1: Object + Mesh two-stage dispatch */
    cmds[1].cmd_type                   = KIRA_ICB_CMD_DRAW_OBJECT_MESH_THREADGROUPS;
    cmds[1].pipeline_id                = 22U;
    cmds[1].argbuf_slot                = 7U;
    cmds[1].mesh_desc                  = make_valid_mesh_desc();
    cmds[1].mesh_desc.object_groups[0] = 4U;
    cmds[1].mesh_desc.object_groups[1] = 3U;
    cmds[1].mesh_desc.object_groups[2] = 2U;
    cmds[1].mesh_desc.tg_mem_bytes     = 8192U;

    /* 2: Indirect mesh dispatch */
    cmds[2].cmd_type              = KIRA_ICB_CMD_DRAW_MESH_INDIRECT;
    cmds[2].pipeline_id           = 33U;
    cmds[2].argbuf_slot           = 15U;
    cmds[2].mesh_desc             = make_valid_mesh_desc();
    cmds[2].mesh_desc.max_verts   = 64U;
    cmds[2].mesh_desc.max_prims   = 128U;
    cmds[2].mesh_desc.tg_mem_bytes = 0U;

    /* 3: NOP padding slot in ICB */
    cmds[3].cmd_type = KIRA_ICB_CMD_NOP;

    CHECK(kira_mesh_icb_lower_batch(cmds, 4U, 16U, out, 4U, &written) == KIRA_MESH_ICB_OK &&
          written == 4U,
          "mesh_icb: valid 4-command mixed batch lowers cleanly");

    CHECK(out[0].valid &&
          out[0].group_count_x == 16U &&
          out[0].group_count_y == 8U &&
          out[0].group_count_z == 1U &&
          out[0].pipeline_id == 11U &&
          out[0].argbuf_offset == 0ULL &&
          out[0].max_verts == KIRA_MESH_MAX_VERTS &&
          out[0].max_prims == KIRA_MESH_MAX_PRIMS &&
          out[0].tg_mem_bytes == KIRA_MESH_MAX_TG_MEM,
          "mesh_icb: mesh-only command lowers mesh_groups and exact argbuf_offset");

    CHECK(out[1].valid &&
          out[1].group_count_x == 4U &&
          out[1].group_count_y == 3U &&
          out[1].group_count_z == 2U &&
          out[1].pipeline_id == 22U &&
          out[1].argbuf_offset == 7ULL * KIRA_ARGBUF_METAL_SLOT_BYTES,
          "mesh_icb: object+mesh command lowers object_groups into VkDrawMeshTasksIndirectCommandEXT");

    CHECK(out[2].valid &&
          out[2].group_count_x == 16U &&
          out[2].pipeline_id == 33U &&
          out[2].argbuf_offset == 15ULL * KIRA_ARGBUF_METAL_SLOT_BYTES &&
          out[2].tg_mem_bytes == 0U,
          "mesh_icb: indirect mesh command lowers with 0 B threadgroup memory");

    CHECK(!out[3].valid &&
          out[3].cmd_type == KIRA_ICB_CMD_NOP &&
          out[3].group_count_x == 0U &&
          out[3].pipeline_id == 0U,
          "mesh_icb: NOP command lowers to valid=false zeroed record");

    /* Empty batch (count == 0) succeeds */
    written = 99U;
    CHECK(kira_mesh_icb_lower_batch(NULL, 0U, 16U, NULL, 0U, &written) == KIRA_MESH_ICB_OK &&
          written == 0U,
          "mesh_icb: empty batch (count=0) succeeds with out_written=0");
}

static void test_descriptor_limit_rejections(void) {
    kira_mesh_dispatch_desc_t d;

    /* NULL descriptor */
    CHECK(kira_mesh_validate_desc(NULL) == KIRA_MESH_ICB_ERR_ARGS,
          "mesh_icb: rejects NULL descriptor");

    /* Threadgroup memory > 32 KiB */
    d = make_valid_mesh_desc();
    d.tg_mem_bytes = KIRA_MESH_MAX_TG_MEM + 1U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_TG_MEM,
          "mesh_icb: rejects threadgroup memory > 32768 bytes (32 KiB)");

    d = make_valid_mesh_desc();
    d.tg_mem_bytes = 65536U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_TG_MEM,
          "mesh_icb: rejects 64 KiB threadgroup memory");

    /* Vertex cap violations (0 and > 256) */
    d = make_valid_mesh_desc();
    d.max_verts = 0U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_VERTS,
          "mesh_icb: rejects max_verts == 0");

    d = make_valid_mesh_desc();
    d.max_verts = KIRA_MESH_MAX_VERTS + 1U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_VERTS,
          "mesh_icb: rejects max_verts > 256");

    /* Primitive cap violations (0 and > 512) */
    d = make_valid_mesh_desc();
    d.max_prims = 0U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_PRIMS,
          "mesh_icb: rejects max_prims == 0");

    d = make_valid_mesh_desc();
    d.max_prims = KIRA_MESH_MAX_PRIMS + 1U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_PRIMS,
          "mesh_icb: rejects max_prims > 512");

    /* Zero pipeline hash */
    d = make_valid_mesh_desc();
    d.pipeline_hash = 0ULL;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_PIPELINE,
          "mesh_icb: rejects zero pipeline_hash");

    /* Invalid mesh_groups or partially-zero object_groups */
    d = make_valid_mesh_desc();
    d.mesh_groups[1] = 0U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_GROUPS,
          "mesh_icb: rejects zero mesh_groups dimension");

    d = make_valid_mesh_desc();
    d.object_groups[0] = 4U;
    d.object_groups[1] = 0U;
    d.object_groups[2] = 1U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_GROUPS,
          "mesh_icb: rejects partially-zero object_groups");

    /* 64-bit group product overflow */
    d = make_valid_mesh_desc();
    d.mesh_groups[0] = UINT32_MAX;
    d.mesh_groups[1] = UINT32_MAX;
    d.mesh_groups[2] = 2U;
    CHECK(kira_mesh_validate_desc(&d) == KIRA_MESH_ICB_ERR_OVERFLOW,
          "mesh_icb: catches uint64_t overflow in mesh_groups product");
}

static void test_argbuf_slot_and_batch_rejections(void) {
    kira_icb_cmd_t cmd;
    kira_vk_dgc_cmd_t out[2];
    size_t written = 123U;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cmd_type    = KIRA_ICB_CMD_DRAW_MESH_THREADGROUPS;
    cmd.pipeline_id = 7U;
    cmd.argbuf_slot = 4U;
    cmd.mesh_desc   = make_valid_mesh_desc();

    /* Out-of-range argbuf_slot (slot == max_argbuf_slots) */
    CHECK(kira_mesh_icb_lower_batch(&cmd, 1U, 4U, out, 2U, &written) == KIRA_MESH_ICB_ERR_ARGBUF_SLOT &&
          written == 0U,
          "mesh_icb: rejects argbuf_slot == max_argbuf_slots");

    /* Out-of-range argbuf_slot (max_argbuf_slots == 0) */
    cmd.argbuf_slot = 0U;
    CHECK(kira_mesh_icb_lower_batch(&cmd, 1U, 0U, out, 2U, &written) == KIRA_MESH_ICB_ERR_ARGBUF_SLOT &&
          written == 0U,
          "mesh_icb: rejects draw command when max_argbuf_slots == 0");

    /* Missing object_groups on DRAW_OBJECT_MESH_THREADGROUPS */
    cmd.cmd_type    = KIRA_ICB_CMD_DRAW_OBJECT_MESH_THREADGROUPS;
    cmd.argbuf_slot = 1U;
    CHECK(kira_mesh_icb_lower_batch(&cmd, 1U, 8U, out, 2U, &written) == KIRA_MESH_ICB_ERR_GROUPS &&
          written == 0U,
          "mesh_icb: rejects object+mesh command with zero object_groups");

    /* Unknown command type */
    cmd.cmd_type = 99U;
    CHECK(kira_mesh_icb_lower_batch(&cmd, 1U, 8U, out, 2U, &written) == KIRA_MESH_ICB_ERR_CMD_TYPE,
          "mesh_icb: rejects unknown ICB command opcode");

    /* Zero pipeline_id */
    cmd.cmd_type    = KIRA_ICB_CMD_DRAW_MESH_THREADGROUPS;
    cmd.pipeline_id = 0U;
    CHECK(kira_mesh_icb_lower_batch(&cmd, 1U, 8U, out, 2U, &written) == KIRA_MESH_ICB_ERR_PIPELINE,
          "mesh_icb: rejects zero pipeline_id on draw command");

    /* Exceeds KIRA_ICB_MAX_CMDS */
    cmd.pipeline_id = 7U;
    CHECK(kira_mesh_icb_lower_batch(&cmd, KIRA_ICB_MAX_CMDS + 1U, 8U, out, KIRA_ICB_MAX_CMDS + 1U, &written) ==
              KIRA_MESH_ICB_ERR_TOO_MANY,
          "mesh_icb: rejects batch count > KIRA_ICB_MAX_CMDS (64)");

    /* Output buffer capacity smaller than count */
    CHECK(kira_mesh_icb_lower_batch(&cmd, 2U, 8U, out, 1U, &written) == KIRA_MESH_ICB_ERR_CAPACITY,
          "mesh_icb: rejects out_cap < count");

    /* NULL out_written or NULL buffers */
    CHECK(kira_mesh_icb_lower_batch(&cmd, 1U, 8U, out, 2U, NULL) == KIRA_MESH_ICB_ERR_ARGS &&
          kira_mesh_icb_lower_batch(NULL, 1U, 8U, out, 2U, &written) == KIRA_MESH_ICB_ERR_ARGS &&
          kira_mesh_icb_lower_batch(&cmd, 1U, 8U, NULL, 2U, &written) == KIRA_MESH_ICB_ERR_ARGS,
          "mesh_icb: rejects NULL out_written, in_cmds, or out_cmds");
}

static void test_deterministic_stream_digest(void) {
    kira_icb_cmd_t batch[2];
    kira_vk_dgc_cmd_t out_a[2];
    kira_vk_dgc_cmd_t out_b[2];
    size_t wa = 0U;
    size_t wb = 0U;
    uint64_t digest_empty;
    uint64_t digest_a;
    uint64_t digest_b;
    uint64_t digest_mut_slot;
    uint64_t digest_mut_group;

    memset(batch, 0, sizeof(batch));
    batch[0].cmd_type    = KIRA_ICB_CMD_DRAW_MESH_THREADGROUPS;
    batch[0].pipeline_id = 50U;
    batch[0].argbuf_slot = 1U;
    batch[0].mesh_desc   = make_valid_mesh_desc();

    batch[1].cmd_type                   = KIRA_ICB_CMD_DRAW_OBJECT_MESH_THREADGROUPS;
    batch[1].pipeline_id                = 60U;
    batch[1].argbuf_slot                = 3U;
    batch[1].mesh_desc                  = make_valid_mesh_desc();
    batch[1].mesh_desc.object_groups[0] = 2U;
    batch[1].mesh_desc.object_groups[1] = 2U;
    batch[1].mesh_desc.object_groups[2] = 1U;

    /* Fill output buffers with different garbage bytes to prove padding independence */
    memset(out_a, 0xAA, sizeof(out_a));
    memset(out_b, 0x55, sizeof(out_b));

    CHECK(kira_mesh_icb_lower_batch(batch, 2U, 8U, out_a, 2U, &wa) == KIRA_MESH_ICB_OK &&
          kira_mesh_icb_lower_batch(batch, 2U, 8U, out_b, 2U, &wb) == KIRA_MESH_ICB_OK &&
          wa == 2U && wb == 2U,
          "mesh_icb: lower identical batches into differently initialized buffers");

    digest_empty = kira_mesh_icb_stream_digest(NULL, 0U);
    digest_a = kira_mesh_icb_stream_digest(out_a, wa);
    digest_b = kira_mesh_icb_stream_digest(out_b, wb);

    CHECK(digest_empty == 0xCBF29CE484222325ULL &&
          digest_a != digest_empty &&
          digest_a == digest_b,
          "mesh_icb: FNV-1a stream digest is deterministic and independent of prior buffer bytes");

    /* Mutate argbuf_offset -> digest must change */
    out_b[0].argbuf_offset += KIRA_ARGBUF_METAL_SLOT_BYTES;
    digest_mut_slot = kira_mesh_icb_stream_digest(out_b, wb);
    CHECK(digest_mut_slot != digest_a,
          "mesh_icb: FNV-1a stream digest changes when argbuf_offset changes");

    /* Mutate group_count_x -> digest must change */
    out_b[0].argbuf_offset = out_a[0].argbuf_offset;
    out_b[1].group_count_x += 1U;
    digest_mut_group = kira_mesh_icb_stream_digest(out_b, wb);
    CHECK(digest_mut_group != digest_a && digest_mut_group != digest_mut_slot,
          "mesh_icb: FNV-1a stream digest changes when group_count_x changes");
}

int main(void) {
    test_selftest_and_valid_lowering();
    test_descriptor_limit_rejections();
    test_argbuf_slot_and_batch_rejections();
    test_deterministic_stream_digest();

    printf("\n=== test_mesh_icb: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
