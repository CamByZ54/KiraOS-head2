#include "kira_mesh_icb.h"

#include <string.h>

/*
 * Contract: kira_mesh_icb_module
 *   requires:   non-NULL mesh dispatch descriptor or ICB command batch.
 *   ensures:    atomically validates vertex/primitive/threadgroup/argbuf bounds
 *               and lowers valid commands into Vulkan DGC records.
 *   terminates: bounded by count <= KIRA_ICB_MAX_CMDS.
 *   effects:    updates caller-provided output command buffer and count only.
 */

/* 64-bit FNV-1a constants */
#define KIRA_MESH_FNV1A_OFFSET_BASIS 0xCBF29CE484222325ULL
#define KIRA_MESH_FNV1A_PRIME        0x00000100000001B3ULL

/*
 * Contract: mesh_mul_u64_overflow
 *   requires:   out != NULL.
 *   ensures:    returns true iff a * b overflows uint64_t; otherwise writes a * b to *out.
 *   terminates: O(1)
 *   effects:    writes *out on non-overflow.
 */
static bool mesh_mul_u64_overflow(uint64_t a, uint64_t b, uint64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_mul_overflow(a, b, out);
#else
    if (a != 0ULL && b > UINT64_MAX / a) {
        return true;
    }
    *out = a * b;
    return false;
#endif
}

/*
 * Contract: mesh_grid_product_ok
 *   requires:   groups != NULL (3-element array).
 *   ensures:    returns true iff groups[0] * groups[1] * groups[2] > 0 without uint64_t overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mesh_grid_product_ok(const uint32_t groups[3]) {
    uint64_t xy = 0ULL;
    uint64_t xyz = 0ULL;
    if (mesh_mul_u64_overflow((uint64_t)groups[0], (uint64_t)groups[1], &xy)) {
        return false;
    }
    if (mesh_mul_u64_overflow(xy, (uint64_t)groups[2], &xyz)) {
        return false;
    }
    return xyz > 0ULL;
}

/*
 * Contract: fnv1a_mix_u8
 *   requires:   none.
 *   ensures:    returns one FNV-1a byte-mixing step over h and v.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t fnv1a_mix_u8(uint64_t h, uint8_t v) {
    h ^= (uint64_t)v;
    h *= KIRA_MESH_FNV1A_PRIME;
    return h;
}

/*
 * Contract: fnv1a_mix_u32_le
 *   requires:   none.
 *   ensures:    mixes little-endian uint32_t v into FNV-1a state h.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t fnv1a_mix_u32_le(uint64_t h, uint32_t v) {
    h = fnv1a_mix_u8(h, (uint8_t)(v & 0xFFU));
    h = fnv1a_mix_u8(h, (uint8_t)((v >> 8U) & 0xFFU));
    h = fnv1a_mix_u8(h, (uint8_t)((v >> 16U) & 0xFFU));
    h = fnv1a_mix_u8(h, (uint8_t)((v >> 24U) & 0xFFU));
    return h;
}

/*
 * Contract: fnv1a_mix_u64_le
 *   requires:   none.
 *   ensures:    mixes little-endian uint64_t v into FNV-1a state h.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t fnv1a_mix_u64_le(uint64_t h, uint64_t v) {
    h = fnv1a_mix_u32_le(h, (uint32_t)(v & 0xFFFFFFFFULL));
    h = fnv1a_mix_u32_le(h, (uint32_t)((v >> 32U) & 0xFFFFFFFFULL));
    return h;
}

/*
 * Contract: kira_mesh_validate_desc
 *   requires:   desc may be NULL (returns KIRA_MESH_ICB_ERR_ARGS).
 *   ensures:    returns KIRA_MESH_ICB_OK iff vertex/primitive/tg_mem/pipeline/grid bounds hold.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_mesh_validate_desc(const kira_mesh_dispatch_desc_t *desc) {
    bool obj_any;
    bool obj_all;

    if (desc == NULL) {
        return KIRA_MESH_ICB_ERR_ARGS;
    }

    if (desc->max_verts == 0U || desc->max_verts > KIRA_MESH_MAX_VERTS) {
        return KIRA_MESH_ICB_ERR_VERTS;
    }

    if (desc->max_prims == 0U || desc->max_prims > KIRA_MESH_MAX_PRIMS) {
        return KIRA_MESH_ICB_ERR_PRIMS;
    }

    if (desc->tg_mem_bytes > KIRA_MESH_MAX_TG_MEM) {
        return KIRA_MESH_ICB_ERR_TG_MEM;
    }

    if (desc->pipeline_hash == 0ULL) {
        return KIRA_MESH_ICB_ERR_PIPELINE;
    }

    if (desc->mesh_groups[0] == 0U ||
        desc->mesh_groups[1] == 0U ||
        desc->mesh_groups[2] == 0U) {
        return KIRA_MESH_ICB_ERR_GROUPS;
    }

    obj_any = (desc->object_groups[0] != 0U ||
               desc->object_groups[1] != 0U ||
               desc->object_groups[2] != 0U);
    obj_all = (desc->object_groups[0] != 0U &&
               desc->object_groups[1] != 0U &&
               desc->object_groups[2] != 0U);

    if (obj_any && !obj_all) {
        return KIRA_MESH_ICB_ERR_GROUPS;
    }

    if (!mesh_grid_product_ok(desc->mesh_groups)) {
        return KIRA_MESH_ICB_ERR_OVERFLOW;
    }

    if (obj_all && !mesh_grid_product_ok(desc->object_groups)) {
        return KIRA_MESH_ICB_ERR_OVERFLOW;
    }

    return KIRA_MESH_ICB_OK;
}

/*
 * Contract: validate_icb_cmd
 *   requires:   cmd != NULL.
 *   ensures:    validates cmd_type, pipeline_id, argbuf_slot < max_argbuf_slots, and mesh_desc.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int validate_icb_cmd(const kira_icb_cmd_t *cmd, uint32_t max_argbuf_slots) {
    int rc;

    if (cmd == NULL) {
        return KIRA_MESH_ICB_ERR_ARGS;
    }

    switch (cmd->cmd_type) {
        case KIRA_ICB_CMD_NOP:
            return KIRA_MESH_ICB_OK;

        case KIRA_ICB_CMD_DRAW_MESH_THREADGROUPS:
        case KIRA_ICB_CMD_DRAW_OBJECT_MESH_THREADGROUPS:
        case KIRA_ICB_CMD_DRAW_MESH_INDIRECT:
            break;

        default:
            return KIRA_MESH_ICB_ERR_CMD_TYPE;
    }

    if (cmd->pipeline_id == 0U) {
        return KIRA_MESH_ICB_ERR_PIPELINE;
    }

    if (max_argbuf_slots == 0U || cmd->argbuf_slot >= max_argbuf_slots) {
        return KIRA_MESH_ICB_ERR_ARGBUF_SLOT;
    }

    rc = kira_mesh_validate_desc(&cmd->mesh_desc);
    if (rc != KIRA_MESH_ICB_OK) {
        return rc;
    }

    if (cmd->cmd_type == KIRA_ICB_CMD_DRAW_OBJECT_MESH_THREADGROUPS) {
        if (cmd->mesh_desc.object_groups[0] == 0U ||
            cmd->mesh_desc.object_groups[1] == 0U ||
            cmd->mesh_desc.object_groups[2] == 0U) {
            return KIRA_MESH_ICB_ERR_GROUPS;
        }
    }

    return KIRA_MESH_ICB_OK;
}

/*
 * Contract: kira_mesh_icb_lower_batch
 *   requires:   out_written != NULL; if count > 0, in_cmds != NULL and out_cmds != NULL.
 *   ensures:    atomically validates all count <= KIRA_ICB_MAX_CMDS records before lowering;
 *               on error *out_written == 0 and out_cmds is untouched.
 *   terminates: O(count) bounded by KIRA_ICB_MAX_CMDS.
 *   effects:    writes out_cmds[0..count-1] and *out_written.
 */
int kira_mesh_icb_lower_batch(const kira_icb_cmd_t *in_cmds,
                              size_t count,
                              uint32_t max_argbuf_slots,
                              kira_vk_dgc_cmd_t *out_cmds,
                              size_t out_cap,
                              size_t *out_written) {
    int rc;

    if (out_written != NULL) {
        *out_written = 0U;
    } else {
        return KIRA_MESH_ICB_ERR_ARGS;
    }

    if (count > KIRA_ICB_MAX_CMDS) {
        return KIRA_MESH_ICB_ERR_TOO_MANY;
    }

    if (count > out_cap) {
        return KIRA_MESH_ICB_ERR_CAPACITY;
    }

    if (count == 0U) {
        return KIRA_MESH_ICB_OK;
    }

    if (in_cmds == NULL || out_cmds == NULL) {
        return KIRA_MESH_ICB_ERR_ARGS;
    }

    /* Pass 1: atomic validation of the entire ICB command batch */
    for (size_t i = 0U; i < count; i++) {
        rc = validate_icb_cmd(&in_cmds[i], max_argbuf_slots);
        if (rc != KIRA_MESH_ICB_OK) {
            return rc;
        }
    }

    /* Pass 2: lower each Metal ICB record into a Vulkan DGC command */
    for (size_t i = 0U; i < count; i++) {
        const kira_icb_cmd_t *src = &in_cmds[i];
        kira_vk_dgc_cmd_t *dst = &out_cmds[i];

        memset(dst, 0, sizeof(*dst));
        dst->cmd_type = src->cmd_type;

        if (src->cmd_type == KIRA_ICB_CMD_NOP) {
            dst->valid = false;
            continue;
        }

        /*
         * In VK_EXT_mesh_shader, VkDrawMeshTasksIndirectCommandEXT dispatches
         * the Task (Metal Object) workgroup grid when an Object stage is bound,
         * or the Mesh workgroup grid directly for mesh-only pipelines.
         */
        if (src->mesh_desc.object_groups[0] != 0U) {
            dst->group_count_x = src->mesh_desc.object_groups[0];
            dst->group_count_y = src->mesh_desc.object_groups[1];
            dst->group_count_z = src->mesh_desc.object_groups[2];
        } else {
            dst->group_count_x = src->mesh_desc.mesh_groups[0];
            dst->group_count_y = src->mesh_desc.mesh_groups[1];
            dst->group_count_z = src->mesh_desc.mesh_groups[2];
        }

        dst->pipeline_id   = src->pipeline_id;
        dst->argbuf_offset = (uint64_t)src->argbuf_slot * (uint64_t)KIRA_ARGBUF_METAL_SLOT_BYTES;
        dst->max_verts     = src->mesh_desc.max_verts;
        dst->max_prims     = src->mesh_desc.max_prims;
        dst->tg_mem_bytes  = src->mesh_desc.tg_mem_bytes;
        dst->pipeline_hash = src->mesh_desc.pipeline_hash;
        dst->valid         = true;
    }

    *out_written = count;
    return KIRA_MESH_ICB_OK;
}

/*
 * Contract: kira_mesh_icb_stream_digest
 *   requires:   cmds != NULL || count == 0.
 *   ensures:    returns deterministic 64-bit FNV-1a digest over cmds[0..count-1].
 *   terminates: O(count)
 *   effects:    none (pure)
 */
uint64_t kira_mesh_icb_stream_digest(const kira_vk_dgc_cmd_t *cmds, size_t count) {
    uint64_t hash = KIRA_MESH_FNV1A_OFFSET_BASIS;

    if (cmds == NULL || count == 0U) {
        return hash;
    }

    hash = fnv1a_mix_u64_le(hash, (uint64_t)count);

    for (size_t i = 0U; i < count; i++) {
        const kira_vk_dgc_cmd_t *c = &cmds[i];
        hash = fnv1a_mix_u32_le(hash, c->group_count_x);
        hash = fnv1a_mix_u32_le(hash, c->group_count_y);
        hash = fnv1a_mix_u32_le(hash, c->group_count_z);
        hash = fnv1a_mix_u32_le(hash, c->pipeline_id);
        hash = fnv1a_mix_u64_le(hash, c->argbuf_offset);
        hash = fnv1a_mix_u32_le(hash, c->cmd_type);
        hash = fnv1a_mix_u32_le(hash, c->max_verts);
        hash = fnv1a_mix_u32_le(hash, c->max_prims);
        hash = fnv1a_mix_u32_le(hash, c->tg_mem_bytes);
        hash = fnv1a_mix_u64_le(hash, c->pipeline_hash);
        hash = fnv1a_mix_u8(hash, c->valid ? 1U : 0U);
    }

    return hash;
}

/*
 * Contract: kira_mesh_icb_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_MESH_ICB_OK iff batch lowering, digest determinism, and
 *               adversarial bounds rejection tests all pass.
 *   terminates: O(1)
 *   effects:    none (stack-local tests only).
 */
int kira_mesh_icb_selftest(void) {
    const kira_icb_cmd_t batch[3] = {
        {
            .cmd_type    = KIRA_ICB_CMD_DRAW_MESH_THREADGROUPS,
            .pipeline_id = 101U,
            .argbuf_slot = 2U,
            .mesh_desc   = {
                .object_groups = { 0U, 0U, 0U },
                .mesh_groups   = { 16U, 4U, 1U },
                .max_verts     = 128U,
                .max_prims     = 256U,
                .tg_mem_bytes  = 16384U,
                .pipeline_hash = 0xA1B2C3D4E5F60718ULL
            }
        },
        {
            .cmd_type    = KIRA_ICB_CMD_DRAW_OBJECT_MESH_THREADGROUPS,
            .pipeline_id = 202U,
            .argbuf_slot = 5U,
            .mesh_desc   = {
                .object_groups = { 8U, 2U, 1U },
                .mesh_groups   = { 32U, 1U, 1U },
                .max_verts     = KIRA_MESH_MAX_VERTS,
                .max_prims     = KIRA_MESH_MAX_PRIMS,
                .tg_mem_bytes  = KIRA_MESH_MAX_TG_MEM,
                .pipeline_hash = 0x1122334455667788ULL
            }
        },
        {
            .cmd_type    = KIRA_ICB_CMD_NOP,
            .pipeline_id = 0U,
            .argbuf_slot = 0U,
            .mesh_desc   = {
                .object_groups = { 0U, 0U, 0U },
                .mesh_groups   = { 0U, 0U, 0U },
                .max_verts     = 0U,
                .max_prims     = 0U,
                .tg_mem_bytes  = 0U,
                .pipeline_hash = 0ULL
            }
        }
    };

    kira_vk_dgc_cmd_t out[3];
    size_t written = 0U;
    uint64_t d1;
    uint64_t d2;
    kira_icb_cmd_t bad_cmd;

    if (kira_mesh_icb_lower_batch(batch, 3U, 8U, out, 3U, &written) != KIRA_MESH_ICB_OK) {
        return -1;
    }
    if (written != 3U) {
        return -2;
    }
    if (!out[0].valid ||
        out[0].group_count_x != 16U ||
        out[0].group_count_y != 4U ||
        out[0].group_count_z != 1U ||
        out[0].pipeline_id != 101U ||
        out[0].argbuf_offset != 16ULL) {
        return -3;
    }
    if (!out[1].valid ||
        out[1].group_count_x != 8U ||
        out[1].group_count_y != 2U ||
        out[1].group_count_z != 1U ||
        out[1].pipeline_id != 202U ||
        out[1].argbuf_offset != 40ULL) {
        return -4;
    }
    if (out[2].valid || out[2].cmd_type != KIRA_ICB_CMD_NOP) {
        return -5;
    }

    /* Deterministic digest check */
    d1 = kira_mesh_icb_stream_digest(out, written);
    d2 = kira_mesh_icb_stream_digest(out, written);
    if (d1 == 0ULL || d1 != d2) {
        return -6;
    }

    /* Reject threadgroup memory > 32 KiB */
    bad_cmd = batch[0];
    bad_cmd.mesh_desc.tg_mem_bytes = KIRA_MESH_MAX_TG_MEM + 1U;
    if (kira_mesh_validate_desc(&bad_cmd.mesh_desc) != KIRA_MESH_ICB_ERR_TG_MEM) {
        return -7;
    }

    /* Reject vertex & primitive cap violations */
    bad_cmd = batch[0];
    bad_cmd.mesh_desc.max_verts = KIRA_MESH_MAX_VERTS + 1U;
    if (kira_mesh_validate_desc(&bad_cmd.mesh_desc) != KIRA_MESH_ICB_ERR_VERTS) {
        return -8;
    }
    bad_cmd = batch[0];
    bad_cmd.mesh_desc.max_prims = KIRA_MESH_MAX_PRIMS + 1U;
    if (kira_mesh_validate_desc(&bad_cmd.mesh_desc) != KIRA_MESH_ICB_ERR_PRIMS) {
        return -9;
    }

    /* Reject out-of-range argbuf slot */
    bad_cmd = batch[0];
    bad_cmd.argbuf_slot = 8U;
    if (kira_mesh_icb_lower_batch(&bad_cmd, 1U, 8U, out, 3U, &written) != KIRA_MESH_ICB_ERR_ARGBUF_SLOT ||
        written != 0U) {
        return -10;
    }

    return KIRA_MESH_ICB_OK;
}
