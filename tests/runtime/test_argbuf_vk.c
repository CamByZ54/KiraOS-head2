#include "kira_argbuf_vk.h"

#include <stdbool.h>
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

static void test_profiles_and_spec_consts(void) {
    kira_argbuf_hw_profile_t p;
    kira_argbuf_spec_consts_t sc;

    CHECK(kira_argbuf_vk_selftest() == KIRA_ARGBUF_OK,
          "argbuf_vk: built-in selftest passes");

    /* AMD RADV (RDNA2+) */
    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_AMD_RADV, &p) == KIRA_ARGBUF_OK &&
          kira_argbuf_compute_spec_consts(&p, &sc) == KIRA_ARGBUF_OK &&
          sc.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER &&
          sc.sampled_image_word_count == 8U &&
          sc.storage_image_word_count == 8U &&
          sc.uniform_buffer_word_count == 4U &&
          sc.storage_buffer_word_count == 4U &&
          sc.sampler_word_count == 4U &&
          p.offset_alignment == 64U,
          "argbuf_vk: AMD RADV spec constants (8/8/4/4/4 words, 64 B align)");

    /* Intel ANV Xe/Gen12+ */
    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_INTEL_ANV_XE, &p) == KIRA_ARGBUF_OK &&
          kira_argbuf_compute_spec_consts(&p, &sc) == KIRA_ARGBUF_OK &&
          sc.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER &&
          sc.sampled_image_word_count == 16U &&
          sc.storage_image_word_count == 16U &&
          sc.uniform_buffer_word_count == 16U &&
          sc.storage_buffer_word_count == 16U &&
          sc.sampler_word_count == 4U &&
          p.offset_alignment == 64U,
          "argbuf_vk: Intel ANV Xe spec constants (16/16/16/16/4 words, 64 B align)");

    /* NVIDIA Turing+ */
    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_NVIDIA, &p) == KIRA_ARGBUF_OK &&
          kira_argbuf_compute_spec_consts(&p, &sc) == KIRA_ARGBUF_OK &&
          sc.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER &&
          sc.sampled_image_word_count == 1U &&
          sc.storage_image_word_count == 1U &&
          sc.uniform_buffer_word_count == 4U &&
          sc.storage_buffer_word_count == 4U &&
          sc.sampler_word_count == 1U &&
          p.offset_alignment == 256U,
          "argbuf_vk: NVIDIA spec constants (1/1/4/4/1 words, 256 B align)");

    /* Mesa Lavapipe */
    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_LAVAPIPE, &p) == KIRA_ARGBUF_OK &&
          kira_argbuf_compute_spec_consts(&p, &sc) == KIRA_ARGBUF_OK &&
          sc.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER &&
          sc.sampled_image_word_count == 16U &&
          sc.storage_image_word_count == 16U &&
          sc.uniform_buffer_word_count == 4U &&
          sc.sampler_word_count == 16U,
          "argbuf_vk: Lavapipe spec constants (16/16/4/4/16 words)");

    /* Legacy Intel ANV iGPU -> descriptor-indexing fallback */
    CHECK(kira_argbuf_select_profile(KIRA_GPU_VENDOR_INTEL, "Intel HD 630 (ANV)", false, &p) == KIRA_ARGBUF_OK &&
          kira_argbuf_compute_spec_consts(&p, &sc) == KIRA_ARGBUF_OK &&
          sc.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_INDEXING &&
          sc.sampled_image_word_count == 1U &&
          sc.storage_image_word_count == 1U &&
          sc.uniform_buffer_word_count == 1U &&
          sc.sampler_word_count == 1U,
          "argbuf_vk: legacy Intel ANV falls back cleanly to descriptor_indexing");

    /* Legacy AMD RADV iGPU -> descriptor-indexing fallback */
    CHECK(kira_argbuf_select_profile(KIRA_GPU_VENDOR_AMD, "RADV POLARIS10", false, &p) == KIRA_ARGBUF_OK &&
          kira_argbuf_compute_spec_consts(&p, &sc) == KIRA_ARGBUF_OK &&
          sc.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_INDEXING,
          "argbuf_vk: legacy AMD RADV falls back cleanly to descriptor_indexing");

    /* Software renderer string detection regardless of vendor ID */
    CHECK(kira_argbuf_select_profile(0x9999U, "llvmpipe (LLVM 19)", true, &p) == KIRA_ARGBUF_OK &&
          p.vendor_id == KIRA_GPU_VENDOR_LLVMPIPE && p.has_descriptor_buffer,
          "argbuf_vk: software driver name selects Lavapipe profile");

    /* Invalid profile IDs & NULLs */
    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_COUNT, &p) == KIRA_ARGBUF_ERR_ARGS &&
          kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_AMD_RADV, NULL) == KIRA_ARGBUF_ERR_ARGS &&
          kira_argbuf_select_profile(KIRA_GPU_VENDOR_AMD, "RADV", true, NULL) == KIRA_ARGBUF_ERR_ARGS,
          "argbuf_vk: rejects invalid profile IDs and NULL outputs");
}

static void test_multistage_layout_and_nvidia_alignment(void) {
    kira_argbuf_hw_profile_t nv;
    kira_argbuf_layout_t lay;
    kira_argbuf_resolved_t r;

    /* Metal 3 pipeline using all 5 stages (Vertex, Fragment, Compute, Mesh, Object) */
    const kira_argbuf_metal_entry_t entries[7] = {
        { KIRA_ARGBUF_STAGE_OBJECT,   0U, KIRA_ARGBUF_RES_UNIFORM_BUFFER, 1U, 0xA001ULL },
        { KIRA_ARGBUF_STAGE_MESH,     0U, KIRA_ARGBUF_RES_STORAGE_BUFFER, 2U, 0xA002ULL },
        { KIRA_ARGBUF_STAGE_VERTEX,   0U, KIRA_ARGBUF_RES_UNIFORM_BUFFER, 1U, 0xA003ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 0U, KIRA_ARGBUF_RES_SAMPLED_IMAGE,  8U, 0xA004ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 8U, KIRA_ARGBUF_RES_SAMPLER,        4U, 0xA005ULL },
        { KIRA_ARGBUF_STAGE_COMPUTE,  0U, KIRA_ARGBUF_RES_STORAGE_IMAGE,  3U, 0xA006ULL },
        { KIRA_ARGBUF_STAGE_COMPUTE,  3U, KIRA_ARGBUF_RES_SAMPLER,        2U, 0xA007ULL }
    };

    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_NVIDIA, &nv) == KIRA_ARGBUF_OK,
          "argbuf_vk: load NVIDIA profile");
    CHECK(kira_argbuf_build_layout(&nv, entries, 7U, 0x80000000ULL, 0x90000000ULL, &lay) == KIRA_ARGBUF_OK,
          "argbuf_vk: build 5-stage Metal 3 layout on NVIDIA");

    /* Every active stage offset must be 256-byte aligned on NVIDIA */
    bool all_aligned = true;
    for (uint32_t s = 0U; s < KIRA_ARGBUF_STAGE_COUNT; s++) {
        if (!lay.stage_table.stage_active[s] ||
            (lay.stage_table.resource_byte_offset[s] % 256ULL) != 0ULL ||
            (lay.stage_table.sampler_byte_offset[s] % 256ULL) != 0ULL) {
            all_aligned = false;
        }
    }
    CHECK(all_aligned, "argbuf_vk: all 5 Metal 3 stages active and 256 B aligned on NVIDIA");

    /* Verify 32-bit stage base indices:
     * VERTEX:   res_base=0 (1 slot),  smp_base=0 (0 slots)
     * FRAGMENT: res_base=1 (8 slots), smp_base=0 (4 slots)
     * COMPUTE:  res_base=9 (3 slots), smp_base=4 (2 slots)
     * MESH:     res_base=12 (2 slots), smp_base=6 (0 slots)
     * OBJECT:   res_base=14 (1 slot),  smp_base=6 (0 slots)
     */
    CHECK(lay.stage_table.resource_base_index[KIRA_ARGBUF_STAGE_VERTEX] == 0U &&
          lay.stage_table.resource_slot_count[KIRA_ARGBUF_STAGE_VERTEX] == 1U &&
          lay.stage_table.resource_base_index[KIRA_ARGBUF_STAGE_FRAGMENT] == 1U &&
          lay.stage_table.resource_slot_count[KIRA_ARGBUF_STAGE_FRAGMENT] == 8U &&
          lay.stage_table.resource_base_index[KIRA_ARGBUF_STAGE_COMPUTE] == 9U &&
          lay.stage_table.resource_slot_count[KIRA_ARGBUF_STAGE_COMPUTE] == 3U &&
          lay.stage_table.resource_base_index[KIRA_ARGBUF_STAGE_MESH] == 12U &&
          lay.stage_table.resource_base_index[KIRA_ARGBUF_STAGE_OBJECT] == 14U &&
          lay.total_resource_slots == 15U &&
          lay.total_sampler_slots == 6U,
          "argbuf_vk: 32-bit base-index stage table matches exact slot counts");

    /* Resolve Fragment sampled image element 7 (4 B each on NVIDIA) */
    CHECK(kira_argbuf_resolve_element(&lay, &nv, KIRA_ARGBUF_STAGE_FRAGMENT, 0U, 7U, &r) == KIRA_ARGBUF_OK &&
          r.heap_kind == KIRA_ARGBUF_HEAP_RESOURCE &&
          r.desc_bytes == 4U &&
          r.heap_byte_offset == 256ULL + 7ULL * 4ULL &&
          r.gpu_va == 0x80000000ULL + 256ULL + 28ULL &&
          r.bindless_index == 8U,
          "argbuf_vk: resolve Fragment sampled_image[7] on NVIDIA");

    /* Resolve Compute sampler element 1 (4 B each, stage aligned to 256 B) */
    CHECK(kira_argbuf_resolve_element(&lay, &nv, KIRA_ARGBUF_STAGE_COMPUTE, 3U, 1U, &r) == KIRA_ARGBUF_OK &&
          r.heap_kind == KIRA_ARGBUF_HEAP_SAMPLER &&
          r.desc_bytes == 4U &&
          r.heap_byte_offset == 256ULL + 4ULL &&
          r.gpu_va == 0x90000000ULL + 260ULL &&
          r.bindless_index == 5U,
          "argbuf_vk: resolve Compute sampler[1] on NVIDIA");

    /* Empty layout is valid */
    CHECK(kira_argbuf_build_layout(&nv, NULL, 0U, 0ULL, 0ULL, &lay) == KIRA_ARGBUF_OK &&
          lay.slot_count == 0U && lay.resource_heap_bytes == 0ULL && lay.sampler_heap_bytes == 0ULL,
          "argbuf_vk: empty layout (0 entries) succeeds cleanly");
}

static void test_descriptor_indexing_fallback(void) {
    kira_argbuf_hw_profile_t intel_legacy;
    kira_argbuf_layout_t lay;
    kira_argbuf_resolved_t r;

    const kira_argbuf_metal_entry_t entries[5] = {
        { KIRA_ARGBUF_STAGE_VERTEX,   0U, KIRA_ARGBUF_RES_UNIFORM_BUFFER, 2U, 0x11ULL },
        { KIRA_ARGBUF_STAGE_VERTEX,   2U, KIRA_ARGBUF_RES_STORAGE_BUFFER, 3U, 0x22ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 0U, KIRA_ARGBUF_RES_SAMPLED_IMAGE,  4U, 0x33ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 4U, KIRA_ARGBUF_RES_STORAGE_IMAGE,  2U, 0x44ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 6U, KIRA_ARGBUF_RES_SAMPLER,        3U, 0x55ULL }
    };

    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_INTEL_ANV_LEGACY, &intel_legacy) == KIRA_ARGBUF_OK,
          "argbuf_vk: load Intel ANV Legacy profile");
    /* Unaligned VAs are ignored in indexing mode since no descriptor buffer VA is used */
    CHECK(kira_argbuf_build_layout(&intel_legacy, entries, 5U, 0x13ULL, 0x17ULL, &lay) == KIRA_ARGBUF_OK &&
          lay.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_INDEXING &&
          lay.resource_heap_bytes == 0ULL &&
          lay.sampler_heap_bytes == 0ULL &&
          lay.total_resource_slots == 11U &&
          lay.total_sampler_slots == 3U,
          "argbuf_vk: fallback indexing mode builds 0-byte descriptor heap with exact slot counts");

    CHECK(kira_argbuf_resolve_element(&lay, &intel_legacy, KIRA_ARGBUF_STAGE_VERTEX, 0U, 1U, &r) == KIRA_ARGBUF_OK &&
          r.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_INDEXING &&
          r.vk_set == KIRA_METAL_VK_SET_BUFFERS && r.vk_binding == 0U &&
          r.bindless_index == 1U && r.gpu_va == 0ULL,
          "argbuf_vk: fallback UBO maps to set 0 binding 0");

    CHECK(kira_argbuf_resolve_element(&lay, &intel_legacy, KIRA_ARGBUF_STAGE_VERTEX, 2U, 2U, &r) == KIRA_ARGBUF_OK &&
          r.vk_set == KIRA_METAL_VK_SET_BUFFERS && r.vk_binding == 1U &&
          r.bindless_index == 4U,
          "argbuf_vk: fallback SSBO maps to set 0 binding 1");

    CHECK(kira_argbuf_resolve_element(&lay, &intel_legacy, KIRA_ARGBUF_STAGE_FRAGMENT, 0U, 3U, &r) == KIRA_ARGBUF_OK &&
          r.vk_set == KIRA_METAL_VK_SET_TEXTURES && r.vk_binding == 0U &&
          r.bindless_index == 8U,
          "argbuf_vk: fallback sampled image maps to set 1 binding 0");

    CHECK(kira_argbuf_resolve_element(&lay, &intel_legacy, KIRA_ARGBUF_STAGE_FRAGMENT, 4U, 1U, &r) == KIRA_ARGBUF_OK &&
          r.vk_set == KIRA_METAL_VK_SET_TEXTURES && r.vk_binding == 1U &&
          r.bindless_index == 10U,
          "argbuf_vk: fallback storage image maps to set 1 binding 1");

    CHECK(kira_argbuf_resolve_element(&lay, &intel_legacy, KIRA_ARGBUF_STAGE_FRAGMENT, 6U, 2U, &r) == KIRA_ARGBUF_OK &&
          r.vk_set == KIRA_METAL_VK_SET_SAMPLERS && r.vk_binding == 0U &&
          r.bindless_index == 2U,
          "argbuf_vk: fallback sampler maps to set 2 binding 0");
}

static void test_overflow_alignment_and_bounds(void) {
    kira_argbuf_hw_profile_t radv;
    kira_argbuf_hw_profile_t bad_p;
    kira_argbuf_layout_t lay;
    kira_argbuf_resolved_t r;
    uint64_t raw = 0ULL, aligned = 0ULL;

    CHECK(kira_argbuf_get_profile(KIRA_ARGBUF_PROFILE_AMD_RADV, &radv) == KIRA_ARGBUF_OK,
          "argbuf_vk: load RADV for adversarial tests");

    /* Alignment validator */
    CHECK(kira_argbuf_validate_alignment(0x1000ULL, 64U) == KIRA_ARGBUF_OK &&
          kira_argbuf_validate_alignment(0x1040ULL, 64U) == KIRA_ARGBUF_OK &&
          kira_argbuf_validate_alignment(0x1020ULL, 64U) == KIRA_ARGBUF_ERR_ALIGN &&
          kira_argbuf_validate_alignment(0x1000ULL, 48U) == KIRA_ARGBUF_ERR_ALIGN &&
          kira_argbuf_validate_alignment(0x1000ULL, 0U) == KIRA_ARGBUF_ERR_ALIGN &&
          kira_argbuf_validate_alignment(0x1000ULL, 2U) == KIRA_ARGBUF_ERR_ALIGN &&
          kira_argbuf_validate_alignment(0x1000ULL, 8192U) == KIRA_ARGBUF_ERR_ALIGN,
          "argbuf_vk: alignment validation rejects misaligned offsets and non-pow2/OOB alignments");

    /* Span calculation & overflow */
    CHECK(kira_argbuf_calc_span(32U, 3U, 64U, &raw, &aligned) == KIRA_ARGBUF_OK &&
          raw == 96ULL && aligned == 128ULL,
          "argbuf_vk: calc_span 32*3 aligned to 64 -> raw=96, aligned=128");
    CHECK(kira_argbuf_calc_span(3U, 4U, 64U, &raw, &aligned) == KIRA_ARGBUF_ERR_ARGS &&
          kira_argbuf_calc_span(32U, 0U, 64U, &raw, &aligned) == KIRA_ARGBUF_ERR_ARGS &&
          kira_argbuf_calc_span(260U, 1U, 64U, &raw, &aligned) == KIRA_ARGBUF_ERR_ARGS &&
          kira_argbuf_calc_span(32U, 1U, 48U, &raw, &aligned) == KIRA_ARGBUF_ERR_ALIGN,
          "argbuf_vk: calc_span rejects invalid descriptor sizes, 0 count, and bad align");

    /* Heap bounds & 64-bit/32-bit overflow */
    CHECK(kira_argbuf_check_heap_bounds(&radv, KIRA_ARGBUF_HEAP_RESOURCE,
                                        UINT64_MAX - 16ULL, 32ULL, 0U, 1U) == KIRA_ARGBUF_ERR_OVERFLOW,
          "argbuf_vk: check_heap_bounds catches uint64_t byte_offset + byte_size overflow");
    CHECK(kira_argbuf_check_heap_bounds(&radv, KIRA_ARGBUF_HEAP_RESOURCE,
                                        0ULL, 32ULL, UINT32_MAX, 1U) == KIRA_ARGBUF_ERR_OVERFLOW,
          "argbuf_vk: check_heap_bounds catches uint32_t slot_index + slot_count overflow");
    CHECK(kira_argbuf_check_heap_bounds(&radv, KIRA_ARGBUF_HEAP_SAMPLER,
                                        0ULL, 16ULL, 4096U, 1U) == KIRA_ARGBUF_ERR_BOUNDS,
          "argbuf_vk: check_heap_bounds rejects sampler slot exceeding 4096 cap");
    CHECK(kira_argbuf_check_heap_bounds(&radv, KIRA_ARGBUF_HEAP_RESOURCE,
                                        radv.max_resource_heap_bytes, 32ULL, 0U, 1U) == KIRA_ARGBUF_ERR_BOUNDS,
          "argbuf_vk: check_heap_bounds rejects resource byte range exceeding max heap");

    /* Misaligned base VA rejected in descriptor-buffer mode */
    const kira_argbuf_metal_entry_t one = {
        KIRA_ARGBUF_STAGE_FRAGMENT, 0U, KIRA_ARGBUF_RES_SAMPLED_IMAGE, 1U, 0x5000ULL
    };
    CHECK(kira_argbuf_build_layout(&radv, &one, 1U, 0x1020ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_ALIGN &&
          kira_argbuf_build_layout(&radv, &one, 1U, 0x1000ULL, 0x2010ULL, &lay) == KIRA_ARGBUF_ERR_ALIGN,
          "argbuf_vk: build_layout rejects misaligned resource or sampler base VA");

    /* VA wrap-around overflow */
    CHECK(kira_argbuf_build_layout(&radv, &one, 1U, 0xFFFFFFFFFFFFFFC0ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_OVERFLOW,
          "argbuf_vk: build_layout catches resource_heap_base_va + heap_bytes overflow");

    /* Duplicate & overlapping array ranges */
    const kira_argbuf_metal_entry_t dup[2] = {
        { KIRA_ARGBUF_STAGE_FRAGMENT, 2U, KIRA_ARGBUF_RES_SAMPLED_IMAGE, 4U, 0x100ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 5U, KIRA_ARGBUF_RES_SAMPLED_IMAGE, 1U, 0x200ULL }
    };
    CHECK(kira_argbuf_build_layout(&radv, dup, 2U, 0x1000ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_DUP_SLOT,
          "argbuf_vk: build_layout rejects overlapping metal_arg_id array range on same stage");

    /* metal_arg_id + array_count overflow */
    const kira_argbuf_metal_entry_t wrap_id = {
        KIRA_ARGBUF_STAGE_COMPUTE, UINT32_MAX - 1U, KIRA_ARGBUF_RES_STORAGE_BUFFER, 4U, 0x300ULL
    };
    CHECK(kira_argbuf_build_layout(&radv, &wrap_id, 1U, 0x1000ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_OVERFLOW,
          "argbuf_vk: build_layout catches metal_arg_id + array_count uint32 overflow");

    /* Null Metal 64-bit resource ID rejected */
    const kira_argbuf_metal_entry_t null_res = {
        KIRA_ARGBUF_STAGE_VERTEX, 0U, KIRA_ARGBUF_RES_UNIFORM_BUFFER, 1U, 0ULL
    };
    CHECK(kira_argbuf_build_layout(&radv, &null_res, 1U, 0x1000ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_NULL_RES,
          "argbuf_vk: build_layout rejects zero Metal 64-bit gpu_resource_id");

    /* Exceeding sampler hardware cap */
    const kira_argbuf_metal_entry_t too_many_smp = {
        KIRA_ARGBUF_STAGE_FRAGMENT, 0U, KIRA_ARGBUF_RES_SAMPLER, 5000U, 0x900ULL
    };
    CHECK(kira_argbuf_build_layout(&radv, &too_many_smp, 1U, 0x1000ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_BOUNDS,
          "argbuf_vk: build_layout rejects sampler array exceeding hardware sampler cap");

    /* Invalid profile with neither extension supported */
    bad_p = radv;
    bad_p.has_descriptor_buffer = false;
    bad_p.has_descriptor_indexing = false;
    CHECK(kira_argbuf_validate_profile(&bad_p) == KIRA_ARGBUF_ERR_BAD_PROFILE &&
          kira_argbuf_build_layout(&bad_p, &one, 1U, 0x1000ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_BAD_PROFILE,
          "argbuf_vk: rejects profile lacking both descriptor_buffer and descriptor_indexing");

    /* Too many entries */
    CHECK(kira_argbuf_build_layout(&radv, &one, KIRA_ARGBUF_MAX_ENTRIES + 1U, 0x1000ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_ERR_TOO_MANY,
          "argbuf_vk: rejects entry_count > KIRA_ARGBUF_MAX_ENTRIES");

    /* Resolve OOB array_elem & missing ID */
    CHECK(kira_argbuf_build_layout(&radv, &one, 1U, 0x1000ULL, 0x2000ULL, &lay) == KIRA_ARGBUF_OK &&
          kira_argbuf_resolve_element(&lay, &radv, KIRA_ARGBUF_STAGE_FRAGMENT, 0U, 1U, &r) == KIRA_ARGBUF_ERR_BOUNDS &&
          kira_argbuf_resolve_element(&lay, &radv, KIRA_ARGBUF_STAGE_FRAGMENT, 99U, 0U, &r) == KIRA_ARGBUF_ERR_NOT_FOUND &&
          kira_argbuf_resolve_element(&lay, &radv, KIRA_ARGBUF_STAGE_VERTEX, 0U, 0U, &r) == KIRA_ARGBUF_ERR_NOT_FOUND,
          "argbuf_vk: resolve_element rejects OOB array_elem and missing (stage, id)");
}

static void test_error_zeroing_adversarial(void) {
    kira_argbuf_hw_profile_t prof;
    memset(&prof, 0, sizeof(prof));
    prof.name = "test-gpu";
    prof.sampled_image_desc_bytes  = 64U;
    prof.storage_image_desc_bytes  = 64U;
    prof.uniform_buffer_desc_bytes = 64U;
    prof.storage_buffer_desc_bytes = 64U;
    prof.sampler_desc_bytes        = 32U;
    prof.offset_alignment          = 64U;
    prof.max_resource_descriptors  = 1024U;
    prof.max_sampler_descriptors   = 128U;
    prof.max_resource_heap_bytes   = 256U;
    prof.max_sampler_heap_bytes    = 256U;
    prof.has_descriptor_buffer     = true;

    kira_argbuf_metal_entry_t entries[2];
    memset(entries, 0, sizeof(entries));
    entries[0].stage            = KIRA_ARGBUF_STAGE_VERTEX;
    entries[0].metal_arg_id     = 0U;
    entries[0].res_type         = KIRA_ARGBUF_RES_STORAGE_BUFFER;
    entries[0].array_count      = 2U; /* 128B: fits in 256B */
    entries[0].metal_gpu_res_id = 0x1000ULL;

    entries[1].stage            = KIRA_ARGBUF_STAGE_FRAGMENT;
    entries[1].metal_arg_id     = 1U;
    entries[1].res_type         = KIRA_ARGBUF_RES_STORAGE_BUFFER;
    entries[1].array_count      = 4U; /* +256B = 384B: overflows 256B */
    entries[1].metal_gpu_res_id = 0x2000ULL;

    kira_argbuf_layout_t lay;
    memset(&lay, 0xCC, sizeof(lay));
    int rc = kira_argbuf_build_layout(&prof, entries, 2U, 0x10000ULL, 0x20000ULL, &lay);
    CHECK(rc == KIRA_ARGBUF_ERR_BOUNDS &&
          lay.slot_count == 0U && lay.total_resource_slots == 0U &&
          lay.resource_heap_base_va == 0ULL &&
          !lay.stage_table.stage_active[KIRA_ARGBUF_STAGE_VERTEX] &&
          lay.slots[0].metal_gpu_res_id == 0ULL,
          "argbuf_vk: mid-loop bounds failure zeroes *out_layout");

    memset(&lay, 0xCC, sizeof(lay));
    rc = kira_argbuf_build_layout(&prof, entries, 1U, UINT64_MAX - 63ULL, 0ULL, &lay);
    CHECK(rc == KIRA_ARGBUF_ERR_OVERFLOW &&
          lay.slot_count == 0U && lay.resource_heap_base_va == 0ULL &&
          lay.slots[0].metal_gpu_res_id == 0ULL,
          "argbuf_vk: VA wraparound failure zeroes *out_layout");
}

int main(void) {
    test_profiles_and_spec_consts();
    test_multistage_layout_and_nvidia_alignment();
    test_descriptor_indexing_fallback();
    test_overflow_alignment_and_bounds();
    test_error_zeroing_adversarial();

    printf("\n=== test_argbuf_vk: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
