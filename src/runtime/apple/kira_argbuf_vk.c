#include "kira_argbuf_vk.h"

#include <string.h>

/*
 * Contract: kira_argbuf_vk_module
 *   requires:   non-NULL hardware profile, entry table, and output layout.
 *   ensures:    validates descriptor sizes, alignment, and heap bounds with
 *               overflow-checked offset/slot math and residency verification.
 *   terminates: bounded by entry_count <= KIRA_ARGBUF_MAX_ENTRIES.
 *   effects:    updates caller-provided layout/resolved structs only.
 */

/*
 * Contract: mul_u64_overflow
 *   requires:   out != NULL.
 *   ensures:    returns true iff a * b overflows uint64_t; otherwise writes a * b to *out.
 *   terminates: O(1)
 *   effects:    writes *out on non-overflow.
 */
static bool mul_u64_overflow(uint64_t a, uint64_t b, uint64_t *out) {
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
 * Contract: add_u64_overflow
 *   requires:   out != NULL.
 *   ensures:    returns true iff a + b overflows uint64_t; otherwise writes a + b to *out.
 *   terminates: O(1)
 *   effects:    writes *out on non-overflow.
 */
static bool add_u64_overflow(uint64_t a, uint64_t b, uint64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_add_overflow(a, b, out);
#else
    if (b > UINT64_MAX - a) {
        return true;
    }
    *out = a + b;
    return false;
#endif
}

/*
 * Contract: add_u32_overflow
 *   requires:   out != NULL.
 *   ensures:    returns true iff a + b overflows uint32_t; otherwise writes a + b to *out.
 *   terminates: O(1)
 *   effects:    writes *out on non-overflow.
 */
static bool add_u32_overflow(uint32_t a, uint32_t b, uint32_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_add_overflow(a, b, out);
#else
    if (b > UINT32_MAX - a) {
        return true;
    }
    *out = a + b;
    return false;
#endif
}

/*
 * Contract: is_pow2_u32
 *   requires:   none.
 *   ensures:    returns true iff v is a non-zero power of two.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_pow2_u32(uint32_t v) {
    return v != 0U && (v & (v - 1U)) == 0U;
}

/*
 * Contract: align_up_u64
 *   requires:   out != NULL.
 *   ensures:    returns true iff alignment is pow2 and value rounds up without uint64_t overflow.
 *   terminates: O(1)
 *   effects:    writes *out on true.
 */
static bool align_up_u64(uint64_t value, uint32_t alignment, uint64_t *out) {
    uint64_t mask;
    uint64_t added;
    if (!is_pow2_u32(alignment)) {
        return false;
    }
    mask = (uint64_t)alignment - 1ULL;
    if (add_u64_overflow(value, mask, &added)) {
        return false;
    }
    *out = added & ~mask;
    return true;
}

/*
 * Contract: desc_size_valid
 *   requires:   none.
 *   ensures:    returns true iff bytes is a 4-byte-aligned size in [KIRA_ARGBUF_WORD_BYTES, KIRA_ARGBUF_MAX_DESC_BYTES].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool desc_size_valid(uint32_t bytes) {
    return bytes >= KIRA_ARGBUF_WORD_BYTES &&
           bytes <= KIRA_ARGBUF_MAX_DESC_BYTES &&
           (bytes % KIRA_ARGBUF_WORD_BYTES) == 0U;
}

/*
 * Contract: to_lower_ascii
 *   requires:   none.
 *   ensures:    returns ASCII lowercase of c if 'A'..'Z', else c.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static char to_lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

/*
 * Contract: contains_ci
 *   requires:   needle is lowercase NUL-terminated ASCII if non-NULL.
 *   ensures:    returns true iff haystack contains needle case-insensitively.
 *   terminates: O(strlen(haystack) * strlen(needle))
 *   effects:    none (pure)
 */
static bool contains_ci(const char *haystack, const char *needle) {
    size_t hlen;
    size_t nlen;
    if (haystack == NULL || needle == NULL) {
        return false;
    }
    hlen = strlen(haystack);
    nlen = strlen(needle);
    if (nlen == 0U || nlen > hlen) {
        return false;
    }
    for (size_t i = 0U; i <= hlen - nlen; i++) {
        size_t j = 0U;
        while (j < nlen && to_lower_ascii(haystack[i + j]) == needle[j]) {
            j++;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

/* Built-in immutable GPU vendor hardware descriptor-size profiles (.rodata, 0 B BSS) */
static const kira_argbuf_hw_profile_t k_vendor_profiles[KIRA_ARGBUF_PROFILE_COUNT] = {
    [KIRA_ARGBUF_PROFILE_AMD_RADV] = {
        .vendor_id                 = KIRA_GPU_VENDOR_AMD,
        .name                      = "AMD RADV (RDNA2+)",
        .sampled_image_desc_bytes  = 32U,
        .storage_image_desc_bytes  = 32U,
        .uniform_buffer_desc_bytes = 16U,
        .storage_buffer_desc_bytes = 16U,
        .sampler_desc_bytes        = 16U,
        .offset_alignment          = 64U,
        .max_resource_descriptors  = 1000000U,
        .max_sampler_descriptors   = 4096U,
        .max_resource_heap_bytes   = 256ULL * 1024ULL * 1024ULL,
        .max_sampler_heap_bytes    = 4096ULL * 16ULL,
        .has_descriptor_buffer     = true,
        .has_descriptor_indexing   = true
    },
    [KIRA_ARGBUF_PROFILE_AMD_RADV_LEGACY] = {
        .vendor_id                 = KIRA_GPU_VENDOR_AMD,
        .name                      = "AMD RADV (Legacy iGPU)",
        .sampled_image_desc_bytes  = 32U,
        .storage_image_desc_bytes  = 32U,
        .uniform_buffer_desc_bytes = 16U,
        .storage_buffer_desc_bytes = 16U,
        .sampler_desc_bytes        = 16U,
        .offset_alignment          = 64U,
        .max_resource_descriptors  = 65536U,
        .max_sampler_descriptors   = 2048U,
        .max_resource_heap_bytes   = 64ULL * 1024ULL * 1024ULL,
        .max_sampler_heap_bytes    = 2048ULL * 16ULL,
        .has_descriptor_buffer     = false,
        .has_descriptor_indexing   = true
    },
    [KIRA_ARGBUF_PROFILE_INTEL_ANV_XE] = {
        .vendor_id                 = KIRA_GPU_VENDOR_INTEL,
        .name                      = "Intel ANV (Xe/Gen12+)",
        .sampled_image_desc_bytes  = 64U,
        .storage_image_desc_bytes  = 64U,
        .uniform_buffer_desc_bytes = 64U,
        .storage_buffer_desc_bytes = 64U,
        .sampler_desc_bytes        = 16U,
        .offset_alignment          = 64U,
        .max_resource_descriptors  = 500000U,
        .max_sampler_descriptors   = 2048U,
        .max_resource_heap_bytes   = 128ULL * 1024ULL * 1024ULL,
        .max_sampler_heap_bytes    = 2048ULL * 16ULL,
        .has_descriptor_buffer     = true,
        .has_descriptor_indexing   = true
    },
    [KIRA_ARGBUF_PROFILE_INTEL_ANV_LEGACY] = {
        .vendor_id                 = KIRA_GPU_VENDOR_INTEL,
        .name                      = "Intel ANV (Gen9/Gen11 iGPU)",
        .sampled_image_desc_bytes  = 64U,
        .storage_image_desc_bytes  = 64U,
        .uniform_buffer_desc_bytes = 64U,
        .storage_buffer_desc_bytes = 64U,
        .sampler_desc_bytes        = 16U,
        .offset_alignment          = 64U,
        .max_resource_descriptors  = 65536U,
        .max_sampler_descriptors   = 2048U,
        .max_resource_heap_bytes   = 64ULL * 1024ULL * 1024ULL,
        .max_sampler_heap_bytes    = 2048ULL * 16ULL,
        .has_descriptor_buffer     = false,
        .has_descriptor_indexing   = true
    },
    [KIRA_ARGBUF_PROFILE_NVIDIA] = {
        .vendor_id                 = KIRA_GPU_VENDOR_NVIDIA,
        .name                      = "NVIDIA (Turing+)",
        .sampled_image_desc_bytes  = 4U,
        .storage_image_desc_bytes  = 4U,
        .uniform_buffer_desc_bytes = 16U,
        .storage_buffer_desc_bytes = 16U,
        .sampler_desc_bytes        = 4U,
        .offset_alignment          = 256U,
        .max_resource_descriptors  = 1000000U,
        .max_sampler_descriptors   = 4000U,
        .max_resource_heap_bytes   = 256ULL * 1024ULL * 1024ULL,
        .max_sampler_heap_bytes    = 4000ULL * 4ULL,
        .has_descriptor_buffer     = true,
        .has_descriptor_indexing   = true
    },
    [KIRA_ARGBUF_PROFILE_LAVAPIPE] = {
        .vendor_id                 = KIRA_GPU_VENDOR_LLVMPIPE,
        .name                      = "Mesa Lavapipe",
        .sampled_image_desc_bytes  = 64U,
        .storage_image_desc_bytes  = 64U,
        .uniform_buffer_desc_bytes = 16U,
        .storage_buffer_desc_bytes = 16U,
        .sampler_desc_bytes        = 64U,
        .offset_alignment          = 64U,
        .max_resource_descriptors  = 65536U,
        .max_sampler_descriptors   = 2048U,
        .max_resource_heap_bytes   = 64ULL * 1024ULL * 1024ULL,
        .max_sampler_heap_bytes    = 2048ULL * 64ULL,
        .has_descriptor_buffer     = true,
        .has_descriptor_indexing   = true
    }
};

/*
 * Contract: kira_argbuf_get_profile
 *   requires:   out_profile != NULL, id < KIRA_ARGBUF_PROFILE_COUNT.
 *   ensures:    copies built-in hardware profile to *out_profile or returns KIRA_ARGBUF_ERR_ARGS.
 *   terminates: O(1)
 *   effects:    writes *out_profile.
 */
int kira_argbuf_get_profile(kira_argbuf_vendor_profile_id_t id,
                            kira_argbuf_hw_profile_t *out_profile) {
    if (out_profile == NULL || (uint32_t)id >= (uint32_t)KIRA_ARGBUF_PROFILE_COUNT) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    *out_profile = k_vendor_profiles[id];
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_select_profile
 *   requires:   out_profile != NULL.
 *   ensures:    selects vendor hardware profile (defaulting unknown to Lavapipe) and applies ext_descriptor_buffer.
 *   terminates: O(strlen(driver_name))
 *   effects:    writes *out_profile.
 */
int kira_argbuf_select_profile(uint32_t vendor_id,
                               const char *driver_name,
                               bool ext_descriptor_buffer,
                               kira_argbuf_hw_profile_t *out_profile) {
    kira_argbuf_vendor_profile_id_t pid;

    if (out_profile == NULL) {
        return KIRA_ARGBUF_ERR_ARGS;
    }

    if (vendor_id == KIRA_GPU_VENDOR_LLVMPIPE ||
        contains_ci(driver_name, "lavapipe") ||
        contains_ci(driver_name, "llvmpipe") ||
        contains_ci(driver_name, "swiftshader")) {
        pid = KIRA_ARGBUF_PROFILE_LAVAPIPE;
    } else if (vendor_id == KIRA_GPU_VENDOR_AMD) {
        pid = ext_descriptor_buffer ? KIRA_ARGBUF_PROFILE_AMD_RADV
                                    : KIRA_ARGBUF_PROFILE_AMD_RADV_LEGACY;
    } else if (vendor_id == KIRA_GPU_VENDOR_INTEL) {
        pid = ext_descriptor_buffer ? KIRA_ARGBUF_PROFILE_INTEL_ANV_XE
                                    : KIRA_ARGBUF_PROFILE_INTEL_ANV_LEGACY;
    } else if (vendor_id == KIRA_GPU_VENDOR_NVIDIA) {
        pid = KIRA_ARGBUF_PROFILE_NVIDIA;
    } else {
        /* Unknown GPU defaults conservatively to Lavapipe profile + caller ext flag */
        pid = KIRA_ARGBUF_PROFILE_LAVAPIPE;
    }

    *out_profile = k_vendor_profiles[pid];
    if (!ext_descriptor_buffer) {
        out_profile->has_descriptor_buffer = false;
    }
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_validate_alignment
 *   requires:   none.
 *   ensures:    returns KIRA_ARGBUF_OK iff alignment is pow2 in [MIN_ALIGN, MAX_ALIGN] and divides addr_or_offset.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_argbuf_validate_alignment(uint64_t addr_or_offset, uint32_t alignment) {
    if (!is_pow2_u32(alignment) ||
        alignment < KIRA_ARGBUF_MIN_ALIGN ||
        alignment > KIRA_ARGBUF_MAX_ALIGN) {
        return KIRA_ARGBUF_ERR_ALIGN;
    }
    if ((addr_or_offset & ((uint64_t)alignment - 1ULL)) != 0ULL) {
        return KIRA_ARGBUF_ERR_ALIGN;
    }
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_validate_profile
 *   requires:   profile != NULL.
 *   ensures:    returns KIRA_ARGBUF_OK iff descriptor sizes, alignment, and heap caps are valid.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_argbuf_validate_profile(const kira_argbuf_hw_profile_t *profile) {
    if (profile == NULL) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    if (!profile->has_descriptor_buffer && !profile->has_descriptor_indexing) {
        return KIRA_ARGBUF_ERR_BAD_PROFILE;
    }
    if (!desc_size_valid(profile->sampled_image_desc_bytes) ||
        !desc_size_valid(profile->storage_image_desc_bytes) ||
        !desc_size_valid(profile->uniform_buffer_desc_bytes) ||
        !desc_size_valid(profile->storage_buffer_desc_bytes) ||
        !desc_size_valid(profile->sampler_desc_bytes)) {
        return KIRA_ARGBUF_ERR_BAD_PROFILE;
    }
    if (kira_argbuf_validate_alignment(0ULL, profile->offset_alignment) != KIRA_ARGBUF_OK) {
        return KIRA_ARGBUF_ERR_ALIGN;
    }
    if (profile->max_resource_descriptors == 0U ||
        profile->max_sampler_descriptors == 0U ||
        profile->max_resource_heap_bytes == 0ULL ||
        profile->max_sampler_heap_bytes == 0ULL) {
        return KIRA_ARGBUF_ERR_BAD_PROFILE;
    }
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_compute_spec_consts
 *   requires:   profile != NULL, out_spec != NULL.
 *   ensures:    computes SPIR-V specialization constants for descriptor-buffer or indexing mode.
 *   terminates: O(1)
 *   effects:    writes *out_spec.
 */
int kira_argbuf_compute_spec_consts(const kira_argbuf_hw_profile_t *profile,
                                    kira_argbuf_spec_consts_t *out_spec) {
    int rc;

    if (profile == NULL || out_spec == NULL) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    rc = kira_argbuf_validate_profile(profile);
    if (rc != KIRA_ARGBUF_OK) {
        return rc;
    }

    memset(out_spec, 0, sizeof(*out_spec));
    if (profile->has_descriptor_buffer) {
        out_spec->mode                      = KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER;
        out_spec->sampled_image_word_count  = profile->sampled_image_desc_bytes / KIRA_ARGBUF_WORD_BYTES;
        out_spec->storage_image_word_count  = profile->storage_image_desc_bytes / KIRA_ARGBUF_WORD_BYTES;
        out_spec->uniform_buffer_word_count = profile->uniform_buffer_desc_bytes / KIRA_ARGBUF_WORD_BYTES;
        out_spec->sampler_word_count        = profile->sampler_desc_bytes / KIRA_ARGBUF_WORD_BYTES;
        out_spec->storage_buffer_word_count = profile->storage_buffer_desc_bytes / KIRA_ARGBUF_WORD_BYTES;
    } else {
        /* VK_EXT_descriptor_indexing fallback: each slot holds a 32-bit bindless index (1 word) */
        out_spec->mode                      = KIRA_ARGBUF_MODE_DESCRIPTOR_INDEXING;
        out_spec->sampled_image_word_count  = 1U;
        out_spec->storage_image_word_count  = 1U;
        out_spec->uniform_buffer_word_count = 1U;
        out_spec->sampler_word_count        = 1U;
        out_spec->storage_buffer_word_count = 1U;
    }
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_calc_span
 *   requires:   out_raw_bytes != NULL, out_aligned_bytes != NULL, array_count > 0.
 *   ensures:    computes overflow-checked raw and aligned byte spans for a descriptor array.
 *   terminates: O(1)
 *   effects:    writes *out_raw_bytes and *out_aligned_bytes on KIRA_ARGBUF_OK.
 */
int kira_argbuf_calc_span(uint32_t desc_bytes,
                          uint32_t array_count,
                          uint32_t alignment,
                          uint64_t *out_raw_bytes,
                          uint64_t *out_aligned_bytes) {
    uint64_t raw = 0ULL;
    uint64_t aligned = 0ULL;

    if (out_raw_bytes == NULL || out_aligned_bytes == NULL) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    if (!desc_size_valid(desc_bytes) || array_count == 0U) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    if (kira_argbuf_validate_alignment(0ULL, alignment) != KIRA_ARGBUF_OK) {
        return KIRA_ARGBUF_ERR_ALIGN;
    }
    if (mul_u64_overflow((uint64_t)desc_bytes, (uint64_t)array_count, &raw)) {
        return KIRA_ARGBUF_ERR_OVERFLOW;
    }
    if (!align_up_u64(raw, alignment, &aligned)) {
        return KIRA_ARGBUF_ERR_OVERFLOW;
    }
    *out_raw_bytes = raw;
    *out_aligned_bytes = aligned;
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_check_heap_bounds
 *   requires:   profile != NULL, valid heap_kind.
 *   ensures:    returns KIRA_ARGBUF_OK iff [byte_offset, byte_offset+byte_size) and
 *               [slot_index, slot_index+slot_count) fit within profile heap limits without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_argbuf_check_heap_bounds(const kira_argbuf_hw_profile_t *profile,
                                  kira_argbuf_heap_kind_t heap_kind,
                                  uint64_t byte_offset,
                                  uint64_t byte_size,
                                  uint32_t slot_index,
                                  uint32_t slot_count) {
    uint64_t byte_end = 0ULL;
    uint32_t slot_end = 0U;
    uint64_t max_bytes;
    uint32_t max_slots;
    int rc;

    rc = kira_argbuf_validate_profile(profile);
    if (rc != KIRA_ARGBUF_OK) {
        return rc;
    }

    if (heap_kind == KIRA_ARGBUF_HEAP_RESOURCE) {
        max_bytes = profile->max_resource_heap_bytes;
        max_slots = profile->max_resource_descriptors;
    } else if (heap_kind == KIRA_ARGBUF_HEAP_SAMPLER) {
        max_bytes = profile->max_sampler_heap_bytes;
        max_slots = profile->max_sampler_descriptors;
    } else {
        return KIRA_ARGBUF_ERR_ARGS;
    }

    if (add_u64_overflow(byte_offset, byte_size, &byte_end)) {
        return KIRA_ARGBUF_ERR_OVERFLOW;
    }
    if (add_u32_overflow(slot_index, slot_count, &slot_end)) {
        return KIRA_ARGBUF_ERR_OVERFLOW;
    }
    if (byte_end > max_bytes || slot_end > max_slots) {
        return KIRA_ARGBUF_ERR_BOUNDS;
    }
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: profile_desc_bytes
 *   requires:   p != NULL.
 *   ensures:    returns descriptor byte size for rt, or 0 if rt is invalid.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t profile_desc_bytes(const kira_argbuf_hw_profile_t *p,
                                   kira_argbuf_res_type_t rt) {
    switch (rt) {
        case KIRA_ARGBUF_RES_SAMPLED_IMAGE:  return p->sampled_image_desc_bytes;
        case KIRA_ARGBUF_RES_STORAGE_IMAGE:  return p->storage_image_desc_bytes;
        case KIRA_ARGBUF_RES_UNIFORM_BUFFER: return p->uniform_buffer_desc_bytes;
        case KIRA_ARGBUF_RES_STORAGE_BUFFER: return p->storage_buffer_desc_bytes;
        case KIRA_ARGBUF_RES_SAMPLER:        return p->sampler_desc_bytes;
        default:                             return 0U;
    }
}

/*
 * Contract: map_indexing_set_binding
 *   requires:   out_set != NULL, out_binding != NULL.
 *   ensures:    maps rt to canonical Vulkan descriptor-indexing (set, binding).
 *   terminates: O(1)
 *   effects:    writes *out_set and *out_binding.
 */
static void map_indexing_set_binding(kira_argbuf_res_type_t rt,
                                     uint32_t *out_set,
                                     uint32_t *out_binding) {
    switch (rt) {
        case KIRA_ARGBUF_RES_UNIFORM_BUFFER:
            *out_set = KIRA_METAL_VK_SET_BUFFERS;
            *out_binding = 0U;
            break;
        case KIRA_ARGBUF_RES_STORAGE_BUFFER:
            *out_set = KIRA_METAL_VK_SET_BUFFERS;
            *out_binding = 1U;
            break;
        case KIRA_ARGBUF_RES_SAMPLED_IMAGE:
            *out_set = KIRA_METAL_VK_SET_TEXTURES;
            *out_binding = 0U;
            break;
        case KIRA_ARGBUF_RES_STORAGE_IMAGE:
            *out_set = KIRA_METAL_VK_SET_TEXTURES;
            *out_binding = 1U;
            break;
        case KIRA_ARGBUF_RES_SAMPLER:
        default:
            *out_set = KIRA_METAL_VK_SET_SAMPLERS;
            *out_binding = 0U;
            break;
    }
}

/*
 * Contract: kira_argbuf_build_layout
 *   requires:   profile != NULL, out_layout != NULL; if entry_count > 0, entries != NULL.
 *   ensures:    validates entries, checks for overlapping (stage, metal_arg_id) ranges and heap bounds,
 *               and packs stage-aligned layout; zeroes *out_layout on error.
 *   terminates: O(entry_count^2) bounded by KIRA_ARGBUF_MAX_ENTRIES.
 *   effects:    writes *out_layout.
 */
int kira_argbuf_build_layout(const kira_argbuf_hw_profile_t *profile,
                             const kira_argbuf_metal_entry_t *entries,
                             size_t entry_count,
                             uint64_t resource_heap_base_va,
                             uint64_t sampler_heap_base_va,
                             kira_argbuf_layout_t *out_layout) {
    kira_argbuf_spec_consts_t spec;
    uint64_t res_cursor = 0ULL;
    uint64_t smp_cursor = 0ULL;
    uint32_t total_res_slots = 0U;
    uint32_t total_smp_slots = 0U;
    uint32_t out_idx = 0U;
    int rc;

    if (out_layout == NULL) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    memset(out_layout, 0, sizeof(*out_layout));
    if (entry_count > 0U && entries == NULL) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    if (entry_count > KIRA_ARGBUF_MAX_ENTRIES) {
        return KIRA_ARGBUF_ERR_TOO_MANY;
    }

    rc = kira_argbuf_compute_spec_consts(profile, &spec);
    if (rc != KIRA_ARGBUF_OK) {
        return rc;
    }

    /* Validate base GPU VA alignment in descriptor-buffer mode */
    if (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) {
        if (kira_argbuf_validate_alignment(resource_heap_base_va, profile->offset_alignment) != KIRA_ARGBUF_OK ||
            kira_argbuf_validate_alignment(sampler_heap_base_va, profile->offset_alignment) != KIRA_ARGBUF_OK) {
            return KIRA_ARGBUF_ERR_ALIGN;
        }
    }

    /* Validate all entries and check for duplicate/overlapping (stage, metal_arg_id) ranges */
    for (size_t i = 0U; i < entry_count; i++) {
        uint32_t end_i = 0U;
        if ((uint32_t)entries[i].stage >= KIRA_ARGBUF_STAGE_COUNT ||
            (uint32_t)entries[i].res_type > (uint32_t)KIRA_ARGBUF_RES_SAMPLER ||
            entries[i].array_count == 0U) {
            return KIRA_ARGBUF_ERR_ARGS;
        }
        if (entries[i].metal_gpu_res_id == 0ULL) {
            return KIRA_ARGBUF_ERR_NULL_RES;
        }
        if (add_u32_overflow(entries[i].metal_arg_id, entries[i].array_count, &end_i)) {
            return KIRA_ARGBUF_ERR_OVERFLOW;
        }
        for (size_t j = 0U; j < i; j++) {
            if (entries[j].stage == entries[i].stage) {
                uint32_t end_j = entries[j].metal_arg_id + entries[j].array_count;
                if (entries[i].metal_arg_id < end_j && entries[j].metal_arg_id < end_i) {
                    return KIRA_ARGBUF_ERR_DUP_SLOT;
                }
            }
        }
    }

    memset(out_layout, 0, sizeof(*out_layout));
    out_layout->mode                  = spec.mode;
    out_layout->spec                  = spec;
    out_layout->offset_alignment      = profile->offset_alignment;
    out_layout->resource_heap_base_va = resource_heap_base_va;
    out_layout->sampler_heap_base_va  = sampler_heap_base_va;

    /* Pack stage-by-stage so each stage owns a contiguous base-index and aligned offset slice */
    for (uint32_t s = 0U; s < KIRA_ARGBUF_STAGE_COUNT; s++) {
        bool has_stage = false;
        for (size_t i = 0U; i < entry_count; i++) {
            if ((uint32_t)entries[i].stage == s) {
                has_stage = true;
                break;
            }
        }
        if (!has_stage) {
            continue;
        }

        out_layout->stage_table.stage_active[s] = true;
        out_layout->stage_table.resource_base_index[s] = total_res_slots;
        out_layout->stage_table.sampler_base_index[s]  = total_smp_slots;

        if (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) {
            if (!align_up_u64(res_cursor, profile->offset_alignment, &res_cursor) ||
                !align_up_u64(smp_cursor, profile->offset_alignment, &smp_cursor)) {
                rc = KIRA_ARGBUF_ERR_OVERFLOW;
                goto fail;
            }
            out_layout->stage_table.resource_byte_offset[s] = res_cursor;
            out_layout->stage_table.sampler_byte_offset[s]  = smp_cursor;
        }

        for (size_t i = 0U; i < entry_count; i++) {
            const kira_argbuf_metal_entry_t *e = &entries[i];
            kira_argbuf_mapped_slot_t *slot;
            kira_argbuf_heap_kind_t heap_kind;
            uint32_t dbytes;
            uint64_t span_bytes = 0ULL;
            uint64_t next_cursor = 0ULL;
            uint32_t next_slots = 0U;
            uint32_t base_idx;

            if ((uint32_t)e->stage != s) {
                continue;
            }

            heap_kind = (e->res_type == KIRA_ARGBUF_RES_SAMPLER)
                            ? KIRA_ARGBUF_HEAP_SAMPLER
                            : KIRA_ARGBUF_HEAP_RESOURCE;

            if (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) {
                dbytes = profile_desc_bytes(profile, e->res_type);
            } else {
                dbytes = KIRA_ARGBUF_WORD_BYTES;
            }

            if (mul_u64_overflow((uint64_t)dbytes, (uint64_t)e->array_count, &span_bytes)) {
                rc = KIRA_ARGBUF_ERR_OVERFLOW;
                goto fail;
            }

            slot = &out_layout->slots[out_idx++];
            slot->stage        = e->stage;
            slot->metal_arg_id = e->metal_arg_id;
            slot->res_type     = e->res_type;
            slot->heap_kind    = heap_kind;
            slot->array_count  = e->array_count;
            slot->desc_bytes       = dbytes;
            slot->word_stride      = dbytes / KIRA_ARGBUF_WORD_BYTES;
            slot->metal_gpu_res_id = e->metal_gpu_res_id;
            slot->heap_id          = 0ULL;

            if (heap_kind == KIRA_ARGBUF_HEAP_SAMPLER) {
                base_idx = total_smp_slots;
                rc = kira_argbuf_check_heap_bounds(
                    profile, heap_kind,
                    (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) ? smp_cursor : 0ULL,
                    (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) ? span_bytes : 0ULL,
                    total_smp_slots, e->array_count);
                if (rc != KIRA_ARGBUF_OK) {
                    goto fail;
                }
                if (add_u32_overflow(total_smp_slots, e->array_count, &next_slots)) {
                    rc = KIRA_ARGBUF_ERR_OVERFLOW;
                    goto fail;
                }
                total_smp_slots = next_slots;
                out_layout->stage_table.sampler_slot_count[s] += e->array_count;

                if (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) {
                    if (add_u64_overflow(smp_cursor, span_bytes, &next_cursor)) {
                        rc = KIRA_ARGBUF_ERR_OVERFLOW;
                        goto fail;
                    }
                    slot->heap_byte_offset = smp_cursor;
                    smp_cursor = next_cursor;
                }
            } else {
                base_idx = total_res_slots;
                rc = kira_argbuf_check_heap_bounds(
                    profile, heap_kind,
                    (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) ? res_cursor : 0ULL,
                    (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) ? span_bytes : 0ULL,
                    total_res_slots, e->array_count);
                if (rc != KIRA_ARGBUF_OK) {
                    goto fail;
                }
                if (add_u32_overflow(total_res_slots, e->array_count, &next_slots)) {
                    rc = KIRA_ARGBUF_ERR_OVERFLOW;
                    goto fail;
                }
                total_res_slots = next_slots;
                out_layout->stage_table.resource_slot_count[s] += e->array_count;

                if (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) {
                    if (add_u64_overflow(res_cursor, span_bytes, &next_cursor)) {
                        rc = KIRA_ARGBUF_ERR_OVERFLOW;
                        goto fail;
                    }
                    slot->heap_byte_offset = res_cursor;
                    res_cursor = next_cursor;
                }
            }

            slot->bindless_base_index = base_idx;
            map_indexing_set_binding(e->res_type, &slot->vk_set, &slot->vk_binding);
        }
    }

    if (spec.mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) {
        uint64_t final_res_bytes = 0ULL;
        uint64_t final_smp_bytes = 0ULL;
        uint64_t va_end = 0ULL;

        if (res_cursor > 0ULL &&
            !align_up_u64(res_cursor, profile->offset_alignment, &final_res_bytes)) {
            rc = KIRA_ARGBUF_ERR_OVERFLOW;
            goto fail;
        }
        if (smp_cursor > 0ULL &&
            !align_up_u64(smp_cursor, profile->offset_alignment, &final_smp_bytes)) {
            rc = KIRA_ARGBUF_ERR_OVERFLOW;
            goto fail;
        }
        if (final_res_bytes > profile->max_resource_heap_bytes ||
            final_smp_bytes > profile->max_sampler_heap_bytes) {
            rc = KIRA_ARGBUF_ERR_BOUNDS;
            goto fail;
        }
        if ((resource_heap_base_va != 0ULL &&
             add_u64_overflow(resource_heap_base_va, final_res_bytes, &va_end)) ||
            (sampler_heap_base_va != 0ULL &&
             add_u64_overflow(sampler_heap_base_va, final_smp_bytes, &va_end))) {
            rc = KIRA_ARGBUF_ERR_OVERFLOW;
            goto fail;
        }
        out_layout->resource_heap_bytes = final_res_bytes;
        out_layout->sampler_heap_bytes  = final_smp_bytes;
    }

    out_layout->slot_count           = out_idx;
    out_layout->total_resource_slots = total_res_slots;
    out_layout->total_sampler_slots  = total_smp_slots;
    return KIRA_ARGBUF_OK;

fail:
    memset(out_layout, 0, sizeof(*out_layout));
    return rc;
}

/*
 * Contract: kira_argbuf_resolve_element
 *   requires:   layout != NULL, profile != NULL, out_res != NULL, stage < KIRA_ARGBUF_STAGE_COUNT.
 *   ensures:    resolves (stage, metal_arg_id, array_elem) to heap offset, GPU VA, and bindless index
 *               with overflow and heap-bounds verification.
 *   terminates: O(layout->slot_count) bounded by KIRA_ARGBUF_MAX_ENTRIES.
 *   effects:    writes *out_res on KIRA_ARGBUF_OK.
 */
int kira_argbuf_resolve_element(const kira_argbuf_layout_t *layout,
                                const kira_argbuf_hw_profile_t *profile,
                                kira_argbuf_stage_t stage,
                                uint32_t metal_arg_id,
                                uint32_t array_elem,
                                kira_argbuf_resolved_t *out_res) {
    const kira_argbuf_mapped_slot_t *found = NULL;
    uint32_t bindless_idx = 0U;
    uint64_t elem_off = 0ULL;
    uint64_t total_off = 0ULL;
    uint64_t base_va = 0ULL;
    uint64_t gpu_va = 0ULL;
    int rc;

    if (out_res != NULL) {
        memset(out_res, 0, sizeof(*out_res));
    }
    if (layout == NULL || profile == NULL || out_res == NULL ||
        (uint32_t)stage >= KIRA_ARGBUF_STAGE_COUNT ||
        layout->slot_count > KIRA_ARGBUF_MAX_ENTRIES) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    rc = kira_argbuf_validate_profile(profile);
    if (rc != KIRA_ARGBUF_OK) {
        return rc;
    }

    for (uint32_t i = 0U; i < layout->slot_count; i++) {
        if (layout->slots[i].stage == stage &&
            layout->slots[i].metal_arg_id == metal_arg_id) {
            found = &layout->slots[i];
            break;
        }
    }
    if (found == NULL) {
        return KIRA_ARGBUF_ERR_NOT_FOUND;
    }
    if (array_elem >= found->array_count) {
        return KIRA_ARGBUF_ERR_BOUNDS;
    }

    if (add_u32_overflow(found->bindless_base_index, array_elem, &bindless_idx)) {
        return KIRA_ARGBUF_ERR_OVERFLOW;
    }

    if (layout->mode == KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER) {
        if (mul_u64_overflow((uint64_t)array_elem, (uint64_t)found->desc_bytes, &elem_off) ||
            add_u64_overflow(found->heap_byte_offset, elem_off, &total_off)) {
            return KIRA_ARGBUF_ERR_OVERFLOW;
        }
        rc = kira_argbuf_check_heap_bounds(profile, found->heap_kind,
                                           total_off, (uint64_t)found->desc_bytes,
                                           bindless_idx, 1U);
        if (rc != KIRA_ARGBUF_OK) {
            return rc;
        }
        base_va = (found->heap_kind == KIRA_ARGBUF_HEAP_SAMPLER)
                      ? layout->sampler_heap_base_va
                      : layout->resource_heap_base_va;
        if (base_va != 0ULL && add_u64_overflow(base_va, total_off, &gpu_va)) {
            return KIRA_ARGBUF_ERR_OVERFLOW;
        }
    } else {
        rc = kira_argbuf_check_heap_bounds(profile, found->heap_kind,
                                           0ULL, 0ULL, bindless_idx, 1U);
        if (rc != KIRA_ARGBUF_OK) {
            return rc;
        }
    }

    memset(out_res, 0, sizeof(*out_res));
    out_res->mode             = layout->mode;
    out_res->heap_kind        = found->heap_kind;
    out_res->res_type         = found->res_type;
    out_res->gpu_va           = gpu_va;
    out_res->heap_byte_offset = total_off;
    out_res->desc_bytes       = found->desc_bytes;
    out_res->bindless_index   = bindless_idx;
    out_res->vk_set           = found->vk_set;
    out_res->vk_binding       = found->vk_binding;
    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_bind_slot_heap
 *   requires:   layout != NULL, stage < KIRA_ARGBUF_STAGE_COUNT, layout->slot_count <= KIRA_ARGBUF_MAX_ENTRIES.
 *   ensures:    binds heap_id to matching (stage, metal_arg_id) slot or returns KIRA_ARGBUF_ERR_NOT_FOUND.
 *   terminates: O(layout->slot_count) bounded by KIRA_ARGBUF_MAX_ENTRIES.
 *   effects:    mutates matching slot's heap_id in layout.
 */
int kira_argbuf_bind_slot_heap(kira_argbuf_layout_t *layout,
                               kira_argbuf_stage_t stage,
                               uint32_t metal_arg_id,
                               uint64_t heap_id) {
    if (layout == NULL ||
        (uint32_t)stage >= KIRA_ARGBUF_STAGE_COUNT ||
        layout->slot_count > KIRA_ARGBUF_MAX_ENTRIES) {
        return KIRA_ARGBUF_ERR_ARGS;
    }

    for (uint32_t i = 0U; i < layout->slot_count; i++) {
        if (layout->slots[i].stage == stage &&
            layout->slots[i].metal_arg_id == metal_arg_id) {
            layout->slots[i].heap_id = heap_id;
            return KIRA_ARGBUF_OK;
        }
    }

    return KIRA_ARGBUF_ERR_NOT_FOUND;
}

/*
 * Contract: kira_argbuf_validate_residency
 *   requires:   layout != NULL, rset != NULL, layout->slot_count <= KIRA_ARGBUF_MAX_ENTRIES.
 *   ensures:    verifies rset is committed/resident and every non-sampler slot is resident;
 *               on failure writes failing slot index to *out_fault_slot if non-NULL.
 *   terminates: O(layout->slot_count) bounded by KIRA_ARGBUF_MAX_ENTRIES.
 *   effects:    writes *out_fault_slot if non-NULL.
 */
int kira_argbuf_validate_residency(const kira_argbuf_layout_t *layout,
                                   const kira_metal_residency_set_t *rset,
                                   uint32_t *out_fault_slot) {
    if (out_fault_slot != NULL) {
        *out_fault_slot = UINT32_MAX;
    }
    if (layout == NULL || rset == NULL ||
        layout->slot_count > KIRA_ARGBUF_MAX_ENTRIES) {
        return KIRA_ARGBUF_ERR_ARGS;
    }
    if (!rset->resident || rset->commit_gen == 0ULL) {
        return KIRA_ARGBUF_ERR_NOT_RESIDENT;
    }

    for (uint32_t i = 0U; i < layout->slot_count; i++) {
        const kira_argbuf_mapped_slot_t *slot = &layout->slots[i];
        if (slot->heap_kind == KIRA_ARGBUF_HEAP_SAMPLER) {
            continue;
        }
        if (slot->heap_kind != KIRA_ARGBUF_HEAP_RESOURCE ||
            !kira_metal_residency_contains(rset,
                                           slot->metal_gpu_res_id,
                                           slot->heap_id)) {
            if (out_fault_slot != NULL) {
                *out_fault_slot = i;
            }
            return KIRA_ARGBUF_ERR_NOT_RESIDENT;
        }
    }

    return KIRA_ARGBUF_OK;
}

/*
 * Contract: kira_argbuf_vk_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_ARGBUF_OK iff descriptor-buffer, descriptor-indexing fallback,
 *               element resolution, and residency-set validation tests pass.
 *   terminates: O(1)
 *   effects:    none (stack-local tests only).
 */
int kira_argbuf_vk_selftest(void) {
    kira_argbuf_hw_profile_t radv;
    kira_argbuf_hw_profile_t intel_old;
    kira_argbuf_layout_t lay_radv;
    kira_argbuf_layout_t lay_fallback;
    kira_argbuf_resolved_t res;
    const kira_argbuf_metal_entry_t entries[4] = {
        { KIRA_ARGBUF_STAGE_VERTEX,   0U, KIRA_ARGBUF_RES_UNIFORM_BUFFER, 1U, 0x100000ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 0U, KIRA_ARGBUF_RES_SAMPLED_IMAGE,  4U, 0x200000ULL },
        { KIRA_ARGBUF_STAGE_FRAGMENT, 4U, KIRA_ARGBUF_RES_SAMPLER,        2U, 0x300000ULL },
        { KIRA_ARGBUF_STAGE_COMPUTE,  0U, KIRA_ARGBUF_RES_STORAGE_IMAGE,  1U, 0x400000ULL }
    };

    if (kira_argbuf_select_profile(KIRA_GPU_VENDOR_AMD, "RADV NAVI31", true, &radv) != KIRA_ARGBUF_OK) {
        return -1;
    }
    if (kira_argbuf_build_layout(&radv, entries, 4U, 0x10000000ULL, 0x20000000ULL, &lay_radv) != KIRA_ARGBUF_OK) {
        return -2;
    }
    if (lay_radv.mode != KIRA_ARGBUF_MODE_DESCRIPTOR_BUFFER ||
        lay_radv.spec.sampled_image_word_count != 8U ||
        lay_radv.spec.storage_image_word_count != 8U ||
        lay_radv.spec.uniform_buffer_word_count != 4U ||
        lay_radv.spec.sampler_word_count != 4U) {
        return -3;
    }
    if (kira_argbuf_resolve_element(&lay_radv, &radv, KIRA_ARGBUF_STAGE_FRAGMENT, 0U, 3U, &res) != KIRA_ARGBUF_OK ||
        res.heap_byte_offset != 64ULL + 3ULL * 32ULL ||
        res.gpu_va != 0x10000000ULL + 64ULL + 96ULL ||
        res.bindless_index != 4U) {
        return -4;
    }

    /* Older Intel ANV iGPU without VK_EXT_descriptor_buffer -> descriptor-indexing fallback */
    if (kira_argbuf_select_profile(KIRA_GPU_VENDOR_INTEL, "Intel UHD 620 (ANV)", false, &intel_old) != KIRA_ARGBUF_OK) {
        return -5;
    }
    if (kira_argbuf_build_layout(&intel_old, entries, 4U, 0ULL, 0ULL, &lay_fallback) != KIRA_ARGBUF_OK ||
        lay_fallback.mode != KIRA_ARGBUF_MODE_DESCRIPTOR_INDEXING ||
        lay_fallback.spec.sampled_image_word_count != 1U ||
        lay_fallback.resource_heap_bytes != 0ULL) {
        return -6;
    }
    if (kira_argbuf_resolve_element(&lay_fallback, &intel_old, KIRA_ARGBUF_STAGE_FRAGMENT, 4U, 1U, &res) != KIRA_ARGBUF_OK ||
        res.vk_set != KIRA_METAL_VK_SET_SAMPLERS ||
        res.bindless_index != 1U) {
        return -7;
    }

    {
        kira_metal_residency_set_t rset;
        uint32_t fault_slot = 0U;

        if (lay_radv.slots[0].metal_gpu_res_id != 0x100000ULL ||
            lay_radv.slots[0].heap_id != 0ULL) {
            return -8;
        }
        if (kira_argbuf_bind_slot_heap(&lay_radv, KIRA_ARGBUF_STAGE_FRAGMENT,
                                       0U, 0x900000ULL) != KIRA_ARGBUF_OK) {
            return -9;
        }
        if (kira_metal_residency_init(&rset) != KIRA_METAL_OK) {
            return -10;
        }
        if (kira_argbuf_validate_residency(&lay_radv, &rset, &fault_slot) != KIRA_ARGBUF_ERR_NOT_RESIDENT) {
            return -11;
        }
        if (kira_metal_residency_stage_add(&rset, 0x100000ULL, 0ULL, KIRA_METAL_ALLOC_BUFFER) != KIRA_METAL_OK ||
            kira_metal_residency_stage_add(&rset, 0x900000ULL, 0ULL, KIRA_METAL_ALLOC_HEAP) != KIRA_METAL_OK ||
            kira_metal_residency_stage_add(&rset, 0x400000ULL, 0ULL, KIRA_METAL_ALLOC_TEXTURE) != KIRA_METAL_OK ||
            kira_metal_residency_commit(&rset, true) != KIRA_METAL_OK) {
            return -12;
        }
        /* Sampler slot (0x300000ULL) is exempt; heap-backed fragment image (0x200000ULL) passes via 0x900000ULL */
        if (kira_argbuf_validate_residency(&lay_radv, &rset, &fault_slot) != KIRA_ARGBUF_OK ||
            fault_slot != UINT32_MAX) {
            return -13;
        }
        if (kira_metal_residency_stage_remove(&rset, 0x400000ULL) != KIRA_METAL_OK ||
            kira_metal_residency_commit(&rset, true) != KIRA_METAL_OK) {
            return -14;
        }
        if (kira_argbuf_validate_residency(&lay_radv, &rset, &fault_slot) != KIRA_ARGBUF_ERR_NOT_RESIDENT ||
            fault_slot != 3U) {
            return -15;
        }
    }
    return KIRA_ARGBUF_OK;
}
