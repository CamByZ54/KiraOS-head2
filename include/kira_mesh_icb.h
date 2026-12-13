#ifndef KIRA_MESH_ICB_H
#define KIRA_MESH_ICB_H

#include "kira_argbuf_vk.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Wave 39 Team 3 (N144 Kira-MeshICB) - macOS/iOS Metal-to-Vulkan
 * Indirect Command Buffer (ICB) + Mesh Shader Pipeline Lowering.
 *
 * Validates Metal 3 Object/Mesh shader dispatch descriptors against hardware
 * limits (256 vertices, 512 primitives, 32 KiB threadgroup memory), lowers
 * Metal Indirect Command Buffer batches into Vulkan VK_EXT_mesh_shader /
 * VK_EXT_device_generated_commands (VkDrawMeshTasksIndirectCommandEXT-
 * compatible) records, and computes deterministic FNV-1a command-stream
 * digests for verification.
 *
 * Pure ISO C11, zero external libraries beyond libc, 0 B static BSS, zero heap.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_MESH_ICB_OK               0
#define KIRA_MESH_ICB_ERR_ARGS        -1
#define KIRA_MESH_ICB_ERR_VERTS       -2
#define KIRA_MESH_ICB_ERR_PRIMS       -3
#define KIRA_MESH_ICB_ERR_TG_MEM      -4
#define KIRA_MESH_ICB_ERR_GROUPS      -5
#define KIRA_MESH_ICB_ERR_CMD_TYPE    -6
#define KIRA_MESH_ICB_ERR_PIPELINE    -7
#define KIRA_MESH_ICB_ERR_ARGBUF_SLOT -8
#define KIRA_MESH_ICB_ERR_TOO_MANY    -9
#define KIRA_MESH_ICB_ERR_CAPACITY   -10
#define KIRA_MESH_ICB_ERR_OVERFLOW   -11

/* Metal 3 mesh shader & ICB hardware/safety limits */
#define KIRA_MESH_MAX_VERTS   256U
#define KIRA_MESH_MAX_PRIMS   512U
#define KIRA_MESH_MAX_TG_MEM  32768U
#define KIRA_ICB_MAX_CMDS     64U

/* Metal Indirect Command Buffer (ICB) command opcodes */
typedef enum {
    KIRA_ICB_CMD_NOP                            = 0U,
    KIRA_ICB_CMD_DRAW_MESH_THREADGROUPS         = 1U,
    KIRA_ICB_CMD_DRAW_OBJECT_MESH_THREADGROUPS  = 2U,
    KIRA_ICB_CMD_DRAW_MESH_INDIRECT             = 3U
} kira_icb_cmd_type_t;

/* Metal 3 Object + Mesh shader dispatch descriptor */
typedef struct {
    uint32_t object_groups[3]; /* Object (Task) threadgroup grid; all 0 if mesh-only */
    uint32_t mesh_groups[3];   /* Mesh threadgroup grid; all > 0 */
    uint32_t max_verts;        /* Max output vertices per mesh threadgroup (1..256) */
    uint32_t max_prims;        /* Max output primitives per mesh threadgroup (1..512) */
    uint32_t tg_mem_bytes;     /* Threadgroup shared memory bytes (0..32768) */
    uint64_t pipeline_hash;    /* Deterministic Metal/SPIR-V pipeline hash (non-zero) */
} kira_mesh_dispatch_desc_t;

/* Input Metal Indirect Command Buffer (ICB) command record */
typedef struct {
    uint32_t                  cmd_type;    /* kira_icb_cmd_type_t */
    uint32_t                  pipeline_id; /* Bound render/mesh pipeline ID (non-zero for draws) */
    uint32_t                  argbuf_slot; /* Metal 3 argument-buffer slot index */
    kira_mesh_dispatch_desc_t mesh_desc;   /* Mesh/Object dispatch parameters */
} kira_icb_cmd_t;

/*
 * Lowered Vulkan Device Generated Commands (DGC) record.
 * Leading 12 bytes (group_count_x, group_count_y, group_count_z) match
 * Vulkan VkDrawMeshTasksIndirectCommandEXT layout.
 */
typedef struct {
    uint32_t group_count_x;  /* VkDrawMeshTasksIndirectCommandEXT.groupCountX */
    uint32_t group_count_y;  /* VkDrawMeshTasksIndirectCommandEXT.groupCountY */
    uint32_t group_count_z;  /* VkDrawMeshTasksIndirectCommandEXT.groupCountZ */
    uint32_t pipeline_id;    /* Lowered Vulkan pipeline handle/index */
    uint64_t argbuf_offset;  /* Byte offset into Vulkan descriptor/argument buffer */
    uint32_t cmd_type;       /* Original kira_icb_cmd_type_t */
    uint32_t max_verts;      /* Validated vertex cap */
    uint32_t max_prims;      /* Validated primitive cap */
    uint32_t tg_mem_bytes;   /* Validated threadgroup shared memory bytes */
    uint64_t pipeline_hash;  /* Pipeline hash carried from descriptor */
    bool     valid;          /* True for active draw commands, false for NOPs */
} kira_vk_dgc_cmd_t;

/* Validate a Metal 3 mesh/object dispatch descriptor against hardware limits */
int kira_mesh_validate_desc(const kira_mesh_dispatch_desc_t *desc);

/* Lower a batch of Metal ICB commands into Vulkan DGC mesh-task indirect records */
int kira_mesh_icb_lower_batch(const kira_icb_cmd_t *in_cmds,
                              size_t count,
                              uint32_t max_argbuf_slots,
                              kira_vk_dgc_cmd_t *out_cmds,
                              size_t out_cap,
                              size_t *out_written);

/* Compute deterministic 64-bit FNV-1a digest over a lowered command stream */
uint64_t kira_mesh_icb_stream_digest(const kira_vk_dgc_cmd_t *cmds, size_t count);

/* Module self-test: returns 0 on pass, negative on failure */
int kira_mesh_icb_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MESH_ICB_H */
