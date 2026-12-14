#ifndef KIRA_ARGBUF_VK_H
#define KIRA_ARGBUF_VK_H

#include "kira_metal_vk.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Metal 3 64-bit Argument Buffers to Vulkan VK_EXT_descriptor_buffer
 * Specialization-Constant Layout Mapper with VK_EXT_descriptor_indexing Fallback.
 *
 * Pure ISO C11, zero external libraries beyond libc, 0 B static BSS, zero heap.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_ARGBUF_OK                0
#define KIRA_ARGBUF_ERR_ARGS         -1
#define KIRA_ARGBUF_ERR_OVERFLOW     -2
#define KIRA_ARGBUF_ERR_ALIGN        -3
#define KIRA_ARGBUF_ERR_BOUNDS       -4
#define KIRA_ARGBUF_ERR_TOO_MANY     -5
#define KIRA_ARGBUF_ERR_DUP_SLOT     -6
#define KIRA_ARGBUF_ERR_BAD_PROFILE  -7
#define KIRA_ARGBUF_ERR_NULL_RES     -8
#define KIRA_ARGBUF_ERR_NOT_FOUND    -9
#define KIRA_ARGBUF_ERR_NOT_RESIDENT -10

/* PCI vendor IDs for hardware descriptor-size profiles */
#define KIRA_GPU_VENDOR_AMD          0x1002U
#define KIRA_GPU_VENDOR_INTEL        0x8086U
#define KIRA_GPU_VENDOR_NVIDIA       0x10DEU
/* KIRA_GPU_VENDOR_LLVMPIPE (0x10005U) is defined in kira_metal_vk.h */

/* Layout & safety constants */
#define KIRA_ARGBUF_MAX_ENTRIES      64U
#define KIRA_ARGBUF_STAGE_COUNT      5U
#define KIRA_ARGBUF_WORD_BYTES       4U
#define KIRA_ARGBUF_METAL_SLOT_BYTES 8U   /* Metal 3 uniform 64-bit GPU VA/ID */
#define KIRA_ARGBUF_MAX_DESC_BYTES   256U
#define KIRA_ARGBUF_MIN_ALIGN        4U
#define KIRA_ARGBUF_MAX_ALIGN        4096U

/* SPIR-V Specialization Constant IDs for descriptor-buffer word strides */
#define KIRA_ARGBUF_SPEC_ID_SAMPLED_IMAGE_WORD_COUNT  0U
#define KIRA_ARGBUF_SPEC_ID_STORAGE_IMAGE_WORD_COUNT  1U
#define KIRA_ARGBUF_SPEC_ID_UNIFORM_BUFFER_WORD_COUNT 2U
#define KIRA_ARGBUF_SPEC_ID_SAMPLER_WORD_COUNT        3U
#define KIRA_ARGBUF_SPEC_ID_STORAGE_BUFFER_WORD_COUNT 4U

/* Built-in GPU vendor hardware descriptor-size profiles */
typedef enum {
    KIRA_ARGBUF_PROFILE_AMD_RADV         = 0, /* RDNA2/3/4 with VK_EXT_descriptor_buffer */
    KIRA_ARGBUF_PROFILE_AMD_RADV_LEGACY  = 1, /* Older GCN/iGPU lacking descriptor_buffer */
    KIRA_ARGBUF_PROFILE_INTEL_ANV_XE     = 2, /* Intel Xe/Arc/Gen12+ with descriptor_buffer */
    KIRA_ARGBUF_PROFILE_INTEL_ANV_LEGACY = 3, /* Older Intel Gen9/11 iGPU fallback */
    KIRA_ARGBUF_PROFILE_NVIDIA           = 4, /* NVIDIA Turing+ with descriptor_buffer */
    KIRA_ARGBUF_PROFILE_LAVAPIPE         = 5, /* Mesa Lavapipe software Vulkan */
    KIRA_ARGBUF_PROFILE_COUNT            = 6
} kira_argbuf_vendor_profile_id_t;

/* Active translation backend mode */
typedef enum {
    KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER   = 0, /* VK_EXT_descriptor_buffer */
    KIRA_ARGBUF_MODE_DESCRIPTOR_INDEXING = 1  /* VK_EXT_descriptor_indexing fallback */
} kira_argbuf_mode_t;

/* Metal 3 argument buffer resource descriptor classes */
typedef enum {
    KIRA_ARGBUF_RES_SAMPLED_IMAGE  = 0,
    KIRA_ARGBUF_RES_STORAGE_IMAGE  = 1,
    KIRA_ARGBUF_RES_UNIFORM_BUFFER = 2,
    KIRA_ARGBUF_RES_STORAGE_BUFFER = 3,
    KIRA_ARGBUF_RES_SAMPLER        = 4
} kira_argbuf_res_type_t;

/* Metal 3 pipeline stages supported by the 32-bit base-index stage table */
typedef enum {
    KIRA_ARGBUF_STAGE_VERTEX   = 0,
    KIRA_ARGBUF_STAGE_FRAGMENT = 1,
    KIRA_ARGBUF_STAGE_COMPUTE  = 2,
    KIRA_ARGBUF_STAGE_MESH     = 3,
    KIRA_ARGBUF_STAGE_OBJECT   = 4
} kira_argbuf_stage_t;

/* Vulkan VK_EXT_descriptor_buffer heap separation */
typedef enum {
    KIRA_ARGBUF_HEAP_RESOURCE = 0, /* VK_BUFFER_USAGE_RESOURCE_DESCRIPTOR_BUFFER_BIT_EXT */
    KIRA_ARGBUF_HEAP_SAMPLER  = 1  /* VK_BUFFER_USAGE_SAMPLER_DESCRIPTOR_BUFFER_BIT_EXT */
} kira_argbuf_heap_kind_t;

/* GPU vendor hardware descriptor-size and heap-limit profile */
typedef struct {
    uint32_t    vendor_id;
    const char *name;
    uint32_t    sampled_image_desc_bytes;
    uint32_t    storage_image_desc_bytes;
    uint32_t    uniform_buffer_desc_bytes;
    uint32_t    storage_buffer_desc_bytes;
    uint32_t    sampler_desc_bytes;
    uint32_t    offset_alignment;          /* descriptorBufferOffsetAlignment */
    uint32_t    max_resource_descriptors;  /* Bindless resource slot ceiling */
    uint32_t    max_sampler_descriptors;   /* Hardware sampler descriptor cap */
    uint64_t    max_resource_heap_bytes;   /* maxResourceDescriptorBufferRange */
    uint64_t    max_sampler_heap_bytes;    /* maxSamplerDescriptorBufferRange */
    bool        has_descriptor_buffer;     /* VK_EXT_descriptor_buffer available */
    bool        has_descriptor_indexing;   /* VK_EXT_descriptor_indexing available */
} kira_argbuf_hw_profile_t;

/* SPIR-V specialization constants parameterized by GPU hardware descriptor sizes */
typedef struct {
    uint32_t           sampled_image_word_count;  /* SAMPLED_IMAGE_WORD_COUNT */
    uint32_t           storage_image_word_count;  /* STORAGE_IMAGE_WORD_COUNT */
    uint32_t           uniform_buffer_word_count; /* UNIFORM_BUFFER_WORD_COUNT */
    uint32_t           sampler_word_count;        /* SAMPLER_WORD_COUNT */
    uint32_t           storage_buffer_word_count; /* STORAGE_BUFFER_WORD_COUNT */
    kira_argbuf_mode_t mode;
} kira_argbuf_spec_consts_t;

/* Input Metal 3 64-bit Argument Buffer entry declaration */
typedef struct {
    kira_argbuf_stage_t    stage;
    uint32_t               metal_arg_id;     /* Metal [[id(N)]] */
    kira_argbuf_res_type_t res_type;
    uint32_t               array_count;      /* >= 1 */
    uint64_t               metal_gpu_res_id; /* Metal 3 64-bit GPU resource ID / VA */
} kira_argbuf_metal_entry_t;

/* Mapped Vulkan descriptor-buffer or descriptor-indexing slot */
typedef struct {
    kira_argbuf_stage_t     stage;
    uint32_t                metal_arg_id;
    kira_argbuf_res_type_t  res_type;
    kira_argbuf_heap_kind_t heap_kind;
    uint32_t                array_count;
    uint32_t                desc_bytes;
    uint32_t                word_stride;
    uint64_t                heap_byte_offset;
    uint32_t                bindless_base_index;
    uint32_t                vk_set;
    uint32_t                vk_binding;
    uint64_t                metal_gpu_res_id; /* Preserved from kira_argbuf_metal_entry_t */
    uint64_t                heap_id;          /* 0 if standalone; set via kira_argbuf_bind_slot_heap() */
} kira_argbuf_mapped_slot_t;

/* Per-stage 32-bit base-index table into the contiguous descriptor heap */
typedef struct {
    uint32_t resource_base_index[KIRA_ARGBUF_STAGE_COUNT];
    uint32_t resource_slot_count[KIRA_ARGBUF_STAGE_COUNT];
    uint64_t resource_byte_offset[KIRA_ARGBUF_STAGE_COUNT];
    uint32_t sampler_base_index[KIRA_ARGBUF_STAGE_COUNT];
    uint32_t sampler_slot_count[KIRA_ARGBUF_STAGE_COUNT];
    uint64_t sampler_byte_offset[KIRA_ARGBUF_STAGE_COUNT];
    bool     stage_active[KIRA_ARGBUF_STAGE_COUNT];
} kira_argbuf_stage_table_t;

/* Complete mapped Metal 3 argument-buffer -> Vulkan layout */
typedef struct {
    kira_argbuf_mode_t        mode;
    kira_argbuf_spec_consts_t spec;
    kira_argbuf_stage_table_t stage_table;
    uint32_t                  slot_count;
    kira_argbuf_mapped_slot_t slots[KIRA_ARGBUF_MAX_ENTRIES];
    uint64_t                  resource_heap_bytes;
    uint64_t                  sampler_heap_bytes;
    uint32_t                  total_resource_slots;
    uint32_t                  total_sampler_slots;
    uint32_t                  offset_alignment;
    uint64_t                  resource_heap_base_va;
    uint64_t                  sampler_heap_base_va;
} kira_argbuf_layout_t;

/* Resolved descriptor location for a single (stage, metal_arg_id, array_elem) */
typedef struct {
    kira_argbuf_mode_t      mode;
    kira_argbuf_heap_kind_t heap_kind;
    kira_argbuf_res_type_t  res_type;
    uint64_t                gpu_va;
    uint64_t                heap_byte_offset;
    uint32_t                desc_bytes;
    uint32_t                bindless_index;
    uint32_t                vk_set;
    uint32_t                vk_binding;
} kira_argbuf_resolved_t;

/*
 * Contract: kira_argbuf_get_profile
 *   requires:   out_profile != NULL, id < KIRA_ARGBUF_PROFILE_COUNT.
 *   ensures:    copies built-in vendor hardware descriptor profile into *out_profile.
 *   terminates: O(1)
 *   effects:    writes *out_profile.
 */
int kira_argbuf_get_profile(kira_argbuf_vendor_profile_id_t id,
                            kira_argbuf_hw_profile_t *out_profile);

/*
 * Contract: kira_argbuf_select_profile
 *   requires:   out_profile != NULL (driver_name may be NULL).
 *   ensures:    selects matching hardware descriptor profile and applies ext_descriptor_buffer.
 *   terminates: O(strlen(driver_name))
 *   effects:    writes *out_profile.
 */
int kira_argbuf_select_profile(uint32_t vendor_id,
                               const char *driver_name,
                               bool ext_descriptor_buffer,
                               kira_argbuf_hw_profile_t *out_profile);

/*
 * Contract: kira_argbuf_validate_profile
 *   requires:   profile != NULL.
 *   ensures:    returns KIRA_ARGBUF_OK iff descriptor sizes, alignment, and heap caps are valid.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_argbuf_validate_profile(const kira_argbuf_hw_profile_t *profile);

/*
 * Contract: kira_argbuf_validate_alignment
 *   requires:   none.
 *   ensures:    returns KIRA_ARGBUF_OK iff alignment is power-of-two in [4, 4096] and divides addr_or_offset.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_argbuf_validate_alignment(uint64_t addr_or_offset, uint32_t alignment);

/*
 * Contract: kira_argbuf_compute_spec_consts
 *   requires:   profile != NULL, out_spec != NULL.
 *   ensures:    validates profile and computes SPIR-V specialization word counts.
 *   terminates: O(1)
 *   effects:    writes *out_spec.
 */
int kira_argbuf_compute_spec_consts(const kira_argbuf_hw_profile_t *profile,
                                    kira_argbuf_spec_consts_t *out_spec);

/*
 * Contract: kira_argbuf_calc_span
 *   requires:   out_raw_bytes != NULL, out_aligned_bytes != NULL.
 *   ensures:    computes raw and aligned descriptor byte spans with 64-bit overflow checks.
 *   terminates: O(1)
 *   effects:    writes *out_raw_bytes and *out_aligned_bytes.
 */
int kira_argbuf_calc_span(uint32_t desc_bytes,
                          uint32_t array_count,
                          uint32_t alignment,
                          uint64_t *out_raw_bytes,
                          uint64_t *out_aligned_bytes);

/*
 * Contract: kira_argbuf_check_heap_bounds
 *   requires:   profile != NULL.
 *   ensures:    returns KIRA_ARGBUF_OK iff byte range and slot range fit within profile limits without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_argbuf_check_heap_bounds(const kira_argbuf_hw_profile_t *profile,
                                  kira_argbuf_heap_kind_t heap_kind,
                                  uint64_t byte_offset,
                                  uint64_t byte_size,
                                  uint32_t slot_index,
                                  uint32_t slot_count);

/*
 * Contract: kira_argbuf_build_layout
 *   requires:   profile != NULL, out_layout != NULL, (entry_count == 0 || entries != NULL).
 *   ensures:    validates all entries, VA alignments, and heap bounds; builds *out_layout.
 *   terminates: O(entry_count^2) bounded by KIRA_ARGBUF_MAX_ENTRIES (64).
 *   effects:    writes *out_layout.
 */
int kira_argbuf_build_layout(const kira_argbuf_hw_profile_t *profile,
                             const kira_argbuf_metal_entry_t *entries,
                             size_t entry_count,
                             uint64_t resource_heap_base_va,
                             uint64_t sampler_heap_base_va,
                             kira_argbuf_layout_t *out_layout);

/*
 * Contract: kira_argbuf_resolve_element
 *   requires:   layout != NULL, profile != NULL, out_res != NULL.
 *   ensures:    resolves (stage, metal_arg_id, array_elem) with overflow and heap-bounds verification.
 *   terminates: O(layout->slot_count) bounded by KIRA_ARGBUF_MAX_ENTRIES.
 *   effects:    writes *out_res.
 */
int kira_argbuf_resolve_element(const kira_argbuf_layout_t *layout,
                                const kira_argbuf_hw_profile_t *profile,
                                kira_argbuf_stage_t stage,
                                uint32_t metal_arg_id,
                                uint32_t array_elem,
                                kira_argbuf_resolved_t *out_res);

/*
 * Contract: kira_argbuf_bind_slot_heap
 *   requires:   layout != NULL.
 *   ensures:    sets heap_id on matching (stage, metal_arg_id) slot or returns KIRA_ARGBUF_ERR_NOT_FOUND.
 *   terminates: O(layout->slot_count) bounded by KIRA_ARGBUF_MAX_ENTRIES.
 *   effects:    mutates matching slot's heap_id in *layout.
 */
int kira_argbuf_bind_slot_heap(kira_argbuf_layout_t *layout,
                               kira_argbuf_stage_t stage,
                               uint32_t metal_arg_id,
                               uint64_t heap_id);

/*
 * Contract: kira_argbuf_validate_residency
 *   requires:   layout != NULL, rset != NULL.
 *   ensures:    returns KIRA_ARGBUF_OK iff every non-sampler resource slot is resident in rset.
 *   terminates: O(layout->slot_count * rset->count)
 *   effects:    writes *out_fault_slot (if non-NULL) on failure.
 */
int kira_argbuf_validate_residency(const kira_argbuf_layout_t *layout,
                                   const kira_metal_residency_set_t *rset,
                                   uint32_t *out_fault_slot);

/*
 * Contract: kira_argbuf_vk_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all argument-buffer profile, layout, overflow, and residency checks pass.
 *   terminates: O(1)
 *   effects:    none (stack-only)
 */
int kira_argbuf_vk_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ARGBUF_VK_H */
