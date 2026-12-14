#ifndef KIRA_METAL_VK_H
#define KIRA_METAL_VK_H

#include "kira_shader.h"
#include "kira_vk_sync2.h"
#include "kira_damage.h"
#include "kira_hugepage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Clean-Room Metal-to-Vulkan (KIRA_SHADER_API_METAL_VK)
 * Pipeline Demuxer, AIR-to-SPIR-V Descriptor Mapper, Sync2 Barrier Translator,
 * Staged Residency Set, Timeline Event Bridge, Dynamic Rendering & VRR Pace,
 * Deterministic L1/L2 Shader Cache Key Derivation, and 2 MiB HugePage
 * Unbounded Translation Table Arena.
 *
 * Pure C11, zero external libraries beyond libc, 0 B BSS.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_METAL_OK                   0
#define KIRA_METAL_ERR_ARGS            -1
#define KIRA_METAL_ERR_TRUNCATED       -2
#define KIRA_METAL_ERR_MAGIC           -3
#define KIRA_METAL_ERR_BOUNDS          -4
#define KIRA_METAL_ERR_OVERFLOW        -5
#define KIRA_METAL_ERR_BAD_RECORD      -6
#define KIRA_METAL_ERR_TOO_MANY        -7
#define KIRA_METAL_ERR_BAD_BINDING     -8
#define KIRA_METAL_ERR_DUP_BINDING     -9
#define KIRA_METAL_ERR_BAD_BARRIER    -10
#define KIRA_METAL_ERR_SPARSE_REJECTED -11
#define KIRA_METAL_ERR_NOT_RESIDENT    -12
#define KIRA_METAL_ERR_NON_MONOTONIC   -13
#define KIRA_METAL_ERR_BAD_LAYOUT      -14
#define KIRA_METAL_ERR_BAD_RENDER_PASS -15
#define KIRA_METAL_ERR_BAD_PACE        -16
#define KIRA_METAL_ERR_BDA_UNRESIDENT  -17
#define KIRA_METAL_ERR_BDA_BOUNDS      -18
#define KIRA_METAL_ERR_BDA_CYCLE       -19
#define KIRA_METAL_ERR_NOMEM           -20

/* .metallib container constants */
#define KIRA_METAL_MTLB_MAGIC          0x424C544DU /* "MTLB" little-endian */
#define KIRA_METAL_MTLB_HEADER_SIZE    88U
#define KIRA_METAL_MAX_FUNCTIONS       32U
#define KIRA_METAL_FN_NAME_MAX         64U

/* Metal function types (MTLB TYPE tag) */
typedef enum {
    KIRA_METAL_FN_VERTEX       = 0,
    KIRA_METAL_FN_FRAGMENT     = 1,
    KIRA_METAL_FN_KERNEL       = 2,
    KIRA_METAL_FN_VISIBLE      = 3,
    KIRA_METAL_FN_INTERSECTION = 4,
    KIRA_METAL_FN_MESH         = 5,
    KIRA_METAL_FN_OBJECT       = 6
} kira_metal_fn_type_t;

/* Parsed .metallib header */
typedef struct {
    uint16_t ver_major;
    uint16_t ver_minor;
    uint16_t flags;
    uint8_t  os_type;
    uint8_t  os_ver_major;
    uint64_t file_size;
    uint64_t fn_list_offset;
    uint64_t fn_list_size;
    uint64_t public_md_offset;
    uint64_t public_md_size;
    uint64_t private_md_offset;
    uint64_t private_md_size;
    uint64_t bitcode_offset;
    uint64_t bitcode_size;
} kira_metal_mtlb_header_t;

/* Parsed .metallib function entry */
typedef struct {
    char                 name[KIRA_METAL_FN_NAME_MAX];
    kira_metal_fn_type_t type;
    uint64_t             public_md_off;
    uint64_t             private_md_off;
    uint64_t             bitcode_off;
    uint64_t             bitcode_size;
    uint8_t              air_hash[32];
    bool                 has_hash;
} kira_metal_fn_entry_t;

/* Demuxed .metallib container summary */
typedef struct {
    kira_metal_mtlb_header_t header;
    uint32_t                 fn_count;
    kira_metal_fn_entry_t    functions[KIRA_METAL_MAX_FUNCTIONS];
} kira_metal_mtlb_t;

/* AIR-to-SPIR-V fixed Vulkan descriptor set assignments */
#define KIRA_METAL_VK_SET_BUFFERS      0U
#define KIRA_METAL_VK_SET_TEXTURES     1U
#define KIRA_METAL_VK_SET_SAMPLERS     2U
#define KIRA_METAL_VK_SET_ARG_BUFFERS  3U
#define KIRA_METAL_VK_SET_COUNT        4U

/* Metal per-stage resource index limits */
#define KIRA_METAL_MAX_BUFFERS         31U
#define KIRA_METAL_MAX_TEXTURES        128U
#define KIRA_METAL_MAX_SAMPLERS        16U
#define KIRA_METAL_MAX_ARG_BUFFERS     8U
#define KIRA_METAL_MAX_LAYOUT_BINDINGS 64U

/* AIR resource kinds */
typedef enum {
    KIRA_METAL_RES_BUFFER       = 0,
    KIRA_METAL_RES_TEXTURE      = 1,
    KIRA_METAL_RES_SAMPLER      = 2,
    KIRA_METAL_RES_ARG_BUFFER   = 3
} kira_metal_res_kind_t;

/* Vulkan descriptor type codes (clean-room numeric values) */
typedef enum {
    KIRA_METAL_VK_DESC_SAMPLER        = 0,
    KIRA_METAL_VK_DESC_SAMPLED_IMAGE  = 2,
    KIRA_METAL_VK_DESC_STORAGE_IMAGE  = 3,
    KIRA_METAL_VK_DESC_UNIFORM_BUFFER = 6,
    KIRA_METAL_VK_DESC_STORAGE_BUFFER = 7
} kira_metal_vk_desc_type_t;

/* Input AIR binding declaration */
typedef struct {
    kira_metal_res_kind_t kind;
    uint32_t              metal_index;
    uint32_t              stage_mask;  /* kira_shader_stage_t bitmask */
    uint32_t              array_count; /* >= 1 */
    bool                  read_write;
} kira_metal_binding_t;

/* Output SPIR-V / Vulkan descriptor binding */
typedef struct {
    uint32_t                  vk_set;
    uint32_t                  vk_binding;
    kira_metal_vk_desc_type_t vk_desc_type;
    uint32_t                  stage_mask;
    uint32_t                  descriptor_count;
} kira_metal_vk_binding_t;

/* Mapped SPIR-V / Vulkan pipeline descriptor layout */
typedef struct {
    kira_shader_api_t       api; /* Always KIRA_SHADER_API_METAL_VK */
    uint32_t                binding_count;
    uint32_t                set_counts[KIRA_METAL_VK_SET_COUNT];
    kira_metal_vk_binding_t bindings[KIRA_METAL_MAX_LAYOUT_BINDINGS];
} kira_metal_vk_layout_t;

/* Metal render/compute/blit stage bitmask for barrier translation */
#define KIRA_METAL_STAGE_VERTEX        (1U << 0)
#define KIRA_METAL_STAGE_FRAGMENT      (1U << 1)
#define KIRA_METAL_STAGE_COMPUTE       (1U << 2)
#define KIRA_METAL_STAGE_BLIT          (1U << 3)
#define KIRA_METAL_STAGE_ACCEL_STRUCT  (1U << 4)
#define KIRA_METAL_STAGE_ALL_MASK      0x1FU

/* Metal resource access bitmask */
#define KIRA_METAL_ACCESS_READ         (1U << 0)
#define KIRA_METAL_ACCESS_WRITE        (1U << 1)
#define KIRA_METAL_ACCESS_SAMPLED      (1U << 2)
#define KIRA_METAL_ACCESS_RENDER_TGT   (1U << 3)
#define KIRA_METAL_ACCESS_TRANSFER_RD  (1U << 4)
#define KIRA_METAL_ACCESS_TRANSFER_WR  (1U << 5)
#define KIRA_METAL_ACCESS_ALL_MASK     0x3FU

/* Vulkan VK_PIPELINE_STAGE_2_* bitmasks */
#define KIRA_VK_STAGE2_NONE            0ULL
#define KIRA_VK_STAGE2_VERTEX_SHADER   (1ULL << 3)
#define KIRA_VK_STAGE2_FRAGMENT_SHADER (1ULL << 7)
#define KIRA_VK_STAGE2_COLOR_ATTACH    (1ULL << 10)
#define KIRA_VK_STAGE2_COMPUTE_SHADER  (1ULL << 11)
#define KIRA_VK_STAGE2_COPY            (1ULL << 32)
#define KIRA_VK_STAGE2_ACCEL_BUILD     (1ULL << 25)

/* Vulkan VK_ACCESS_2_* bitmasks */
#define KIRA_VK_ACCESS2_NONE           0ULL
#define KIRA_VK_ACCESS2_SHADER_READ    (1ULL << 5)
#define KIRA_VK_ACCESS2_SHADER_WRITE   (1ULL << 6)
#define KIRA_VK_ACCESS2_COLOR_WRITE    (1ULL << 8)
#define KIRA_VK_ACCESS2_TRANSFER_READ  (1ULL << 11)
#define KIRA_VK_ACCESS2_TRANSFER_WRITE (1ULL << 12)
#define KIRA_VK_ACCESS2_SAMPLED_READ   (1ULL << 32)

/* Translated Vulkan sync2 memory barrier */
typedef struct {
    uint64_t src_stage_mask;
    uint64_t src_access_mask;
    uint64_t dst_stage_mask;
    uint64_t dst_access_mask;
} kira_metal_vk_barrier_t;

/* Mesa llvmpipe virtual PCI vendor ID */
#define KIRA_GPU_VENDOR_LLVMPIPE       0x10005U

/* Deterministic L1 (FNV-1a) / L2 (256-bit SHA-like) shader cache key */
typedef struct {
    kira_shader_api_t api;                  /* KIRA_SHADER_API_METAL_VK */
    uint64_t          l1_fnv1a;             /* Fast 64-bit FNV-1a L1 lookup key */
    uint64_t          l2_digest[4];         /* 256-bit deterministic L2 key */
    bool              llvmpipe_gl_fallback; /* True on software renderer (llvmpipe/lavapipe) */
} kira_metal_vk_cache_key_t;

/*
 * .metallib header & function-list demuxer.
 * requires:   buf != NULL, out_lib != NULL.
 * ensures:    validates magic, non-overlapping section bounds, and <= KIRA_METAL_MAX_FUNCTIONS
 *             records; on failure zeroes *out_lib and returns negative KIRA_METAL_ERR_*.
 * terminates: bounded by buf_len and fn_count <= KIRA_METAL_MAX_FUNCTIONS.
 * effects:    writes *out_lib only.
 */
int kira_metal_mtlb_parse(const uint8_t *buf,
                          size_t buf_len,
                          kira_metal_mtlb_t *out_lib);

/*
 * AIR-to-SPIR-V descriptor layout mapper (Sets 0..3).
 * requires:   out_layout != NULL; if count > 0, in_bindings != NULL.
 * ensures:    maps Metal buffer/texture/sampler/arg-buffer bindings into Vulkan Sets 0..3,
 *             rejecting overlapping ranges, writable samplers, and out-of-range indices;
 *             on failure zeroes *out_layout.
 * terminates: O(count^2), count <= KIRA_METAL_MAX_LAYOUT_BINDINGS.
 * effects:    writes *out_layout only.
 */
int kira_metal_vk_map_descriptors(const kira_metal_binding_t *in_bindings,
                                  size_t count,
                                  kira_metal_vk_layout_t *out_layout);

/*
 * Metal stage/access -> Vulkan sync2 barrier translator.
 * requires:   out_barrier != NULL; src/dst stage masks non-zero within KIRA_METAL_STAGE_ALL_MASK.
 * ensures:    translates compatible stage/access masks into sync2 barrier; zeroes *out_barrier on error.
 * terminates: O(1)
 * effects:    writes *out_barrier only.
 */
int kira_metal_vk_translate_barrier(uint32_t src_metal_stages,
                                    uint32_t src_metal_access,
                                    uint32_t dst_metal_stages,
                                    uint32_t dst_metal_access,
                                    kira_metal_vk_barrier_t *out_barrier);

/*
 * Software renderer detection (llvmpipe / lavapipe / softpipe / swiftshader).
 * requires:   none
 * ensures:    returns true iff vendor_id == KIRA_GPU_VENDOR_LLVMPIPE or driver_name matches
 *             a known software rasterizer case-insensitively.
 * terminates: O(strlen(driver_name))
 * effects:    none (pure)
 */
bool kira_metal_vk_is_software_renderer(uint32_t vendor_id, const char *driver_name);

/*
 * Deterministic FNV-1a (L1) + SHA-like 256-bit (L2) shader cache key derivation.
 * requires:   fn != NULL, layout != NULL, out_key != NULL; layout passes vk_layout_validate.
 * ensures:    derives deterministic L1/L2 keys and sets llvmpipe_gl_fallback; zeroes *out_key on error.
 * terminates: O(layout->binding_count + strlen(driver_name))
 * effects:    writes *out_key only.
 */
int kira_metal_vk_derive_cache_key(const kira_metal_fn_entry_t *fn,
                                   const kira_metal_vk_layout_t *layout,
                                   uint32_t vendor_id,
                                   uint32_t driver_version,
                                   const char *driver_name,
                                   kira_metal_vk_cache_key_t *out_key);

/* =========================================================================
 * Module A: Staged MTLResidencySet & Parent-Heap Propagation (0 B .bss)
 * ========================================================================= */
#define KIRA_METAL_MAX_RESIDENCY_ALLOCS 64U

typedef enum {
    KIRA_METAL_ALLOC_BUFFER  = 0,
    KIRA_METAL_ALLOC_TEXTURE = 1,
    KIRA_METAL_ALLOC_HEAP    = 2,
    KIRA_METAL_ALLOC_SPARSE  = 3
} kira_metal_alloc_kind_t;

typedef enum {
    KIRA_METAL_RES_OP_COMMITTED      = 0,
    KIRA_METAL_RES_OP_PENDING_ADD    = 1,
    KIRA_METAL_RES_OP_PENDING_REMOVE = 2
} kira_metal_res_op_t;

typedef struct {
    uint64_t                gpu_res_id;
    uint64_t                heap_id;
    kira_metal_alloc_kind_t kind;
    uint8_t                 staged_op;
} kira_metal_residency_entry_t;

typedef struct {
    uint64_t                     commit_gen;
    uint32_t                     entry_count;
    bool                         resident;
    kira_metal_residency_entry_t entries[KIRA_METAL_MAX_RESIDENCY_ALLOCS];
} kira_metal_residency_set_t;

/*
 * Residency set lifecycle & staged commit contracts.
 * requires:   set != NULL; gpu_res_id != 0 for add/remove; sparse allocations rejected.
 * ensures:    staged additions/removals remain invisible to contains() until commit();
 *             parent heap residency propagates to child resources.
 * terminates: O(entry_count), entry_count <= KIRA_METAL_MAX_RESIDENCY_ALLOCS.
 * effects:    mutates *set (except contains(), which is pure).
 */
int  kira_metal_residency_init(kira_metal_residency_set_t *set);
int  kira_metal_residency_stage_add(kira_metal_residency_set_t *set,
                                    uint64_t gpu_res_id,
                                    uint64_t heap_id,
                                    kira_metal_alloc_kind_t kind);
int  kira_metal_residency_stage_remove(kira_metal_residency_set_t *set,
                                       uint64_t gpu_res_id);
int  kira_metal_residency_commit(kira_metal_residency_set_t *set,
                                 bool request_resident);
bool kira_metal_residency_contains(const kira_metal_residency_set_t *set,
                                   uint64_t gpu_res_id,
                                   uint64_t heap_id);

/* =========================================================================
 * Module B: MTLEvent/MTLSharedEvent <-> VK_KHR_timeline_semaphore &
 *           Metal 4 Untracked Barrier Validator
 * ========================================================================= */
typedef struct {
    uint32_t sem_id;        /* Handle in kira_vksync_sem_pool_t */
    uint64_t value;         /* Monotonic 64-bit counter (> 0 for signal) */
    uint32_t metal_stages;  /* KIRA_METAL_STAGE_* */
    bool     is_shared_cpu; /* Host-visible shared event flag */
} kira_metal_event_op_t;

typedef struct {
    kira_metal_vk_barrier_t barrier;
    kira_vksync_layout_t    old_layout;
    kira_vksync_layout_t    new_layout;
    bool                    is_image;
} kira_metal_vk_untracked_barrier_t;

/*
 * Encode MTLEvent/MTLSharedEvent signal onto timeline semaphore pool.
 * requires:   pool != NULL, op != NULL, out_stage2 != NULL.
 * ensures:    rejects non-monotonic signal values; adds HOST stage if is_shared_cpu.
 * terminates: O(1)
 * effects:    advances semaphore state in *pool and writes *out_stage2.
 */
int kira_metal_vk_encode_event_signal(kira_vksync_sem_pool_t *pool,
                                      const kira_metal_event_op_t *op,
                                      kira_vksync_stage2_t *out_stage2);

/*
 * Encode MTLEvent/MTLSharedEvent wait against timeline semaphore pool.
 * requires:   pool != NULL, op != NULL, out_stage2 != NULL.
 * ensures:    queries current semaphore value and sets *out_already_signaled if non-NULL.
 * terminates: O(1)
 * effects:    writes *out_stage2 and optional *out_already_signaled.
 */
int kira_metal_vk_encode_event_wait(const kira_vksync_sem_pool_t *pool,
                                    const kira_metal_event_op_t *op,
                                    kira_vksync_stage2_t *out_stage2,
                                    bool *out_already_signaled);

/*
 * Translate Metal 4 untracked resource barrier with optional Vulkan image layout transition.
 * requires:   out_barrier != NULL.
 * ensures:    validates stage/access compatibility and image layout coherence; zeroes on error.
 * terminates: O(1)
 * effects:    writes *out_barrier only.
 */
int kira_metal_vk_translate_untracked_barrier(
        uint32_t src_metal_stages, uint32_t src_metal_access,
        uint32_t dst_metal_stages, uint32_t dst_metal_access,
        bool is_image,
        kira_vksync_layout_t old_layout,
        kira_vksync_layout_t new_layout,
        kira_metal_vk_untracked_barrier_t *out_barrier);

/* =========================================================================
 * Module C: VK_KHR_dynamic_rendering Validator & ProMotion VRR Present Pace
 * ========================================================================= */
#define KIRA_METAL_MAX_COLOR_ATTACHMENTS 8U
#define KIRA_METAL_MAX_PRESENT_DAMAGE    8U
#define KIRA_METAL_VRR_MIN_NS            8333333ULL   /* 120 Hz */
#define KIRA_METAL_VRR_MAX_NS            100000000ULL /* 10 Hz */

#define KIRA_METAL_DYN_RENDER_SUSPENDING (1U << 0) /* VK_RENDERING_SUSPENDING_BIT */
#define KIRA_METAL_DYN_RENDER_RESUMING   (1U << 1) /* VK_RENDERING_RESUMING_BIT */
#define KIRA_METAL_DYN_RENDER_FLAG_MASK  0x03U

typedef enum {
    KIRA_METAL_LOAD_DONT_CARE = 0,
    KIRA_METAL_LOAD_LOAD      = 1,
    KIRA_METAL_LOAD_CLEAR     = 2
} kira_metal_load_op_t;

typedef enum {
    KIRA_METAL_STORE_DONT_CARE = 0,
    KIRA_METAL_STORE_STORE     = 1
} kira_metal_store_op_t;

typedef struct {
    uint32_t              color_count; /* 0..8 */
    uint8_t               logical_to_physical[KIRA_METAL_MAX_COLOR_ATTACHMENTS];
    kira_metal_load_op_t  color_load_ops[KIRA_METAL_MAX_COLOR_ATTACHMENTS];
    kira_metal_store_op_t color_store_ops[KIRA_METAL_MAX_COLOR_ATTACHMENTS];
    bool                  has_depth;
    bool                  has_stencil;
    uint32_t              rendering_flags; /* KIRA_METAL_DYN_RENDER_* */
    uint32_t              render_width;
    uint32_t              render_height;
} kira_metal_dyn_render_t;

typedef struct {
    uint64_t           target_present_ns;
    uint64_t           min_frame_duration_ns;
    int32_t            viewport_w;
    int32_t            viewport_h;
    uint32_t           damage_count;
    kira_damage_rect_t damage_rects[KIRA_METAL_MAX_PRESENT_DAMAGE];
    bool               vrr_enabled;
    bool               full_surface_damage;
} kira_metal_present_pace_t;

int kira_metal_vk_validate_dyn_render(const kira_metal_dyn_render_t *rp);
int kira_metal_present_pace_init(kira_metal_present_pace_t *pace,
                                 int32_t viewport_w,
                                 int32_t viewport_h,
                                 uint64_t target_present_ns,
                                 uint64_t min_frame_duration_ns,
                                 bool vrr_enabled);
int kira_metal_present_pace_add_damage(kira_metal_present_pace_t *pace,
                                       kira_damage_rect_t rect);

/* Module self-test: returns 0 on pass, non-zero on failure */
int kira_metal_vk_selftest(void);

/*
 * Kira-Metal4-ShaderCache
 * Content-addressed precompiled SPIR-V / Fossilize pipeline cache with
 * atomic flock + O_NOFOLLOW .tmp + fsync + rename persistence (no 1 MiB / 4 MiB cap).
 */
#define KIRA_METAL4_CACHE_MAGIC     0x4B4D3443u /* "KM4C" */
#define KIRA_METAL4_CACHE_VERSION   1u
#define KIRA_METAL4_SPIRV_MAGIC     0x07230203u

typedef struct kira_metal4_cache_header {
    uint32_t magic;        /* KIRA_METAL4_CACHE_MAGIC ("KM4C") */
    uint32_t version;      /* KIRA_METAL4_CACHE_VERSION (1) */
    uint32_t spirv_len;    /* Byte length of SPIR-V payload */
    uint8_t  key_hash[32]; /* 256-bit content-addressed pipeline digest */
    uint32_t crc32;        /* IEEE 802.3 CRC-32 of SPIR-V payload */
} kira_metal4_cache_header_t;

typedef struct kira_metal4_cache_entry {
    uint32_t magic;
    uint32_t version;
    uint64_t pipeline_key;
    uint32_t spirv_words;
    uint32_t payload_crc;
} kira_metal4_cache_entry_t;

/* Deterministic 64-bit FNV-1a content address for MSL/SPIR-V + pipeline flags */
uint64_t kira_metal4_pipeline_key(const void *msl_or_spirv,
                                  size_t len,
                                  uint32_t pipeline_flags);

/*
 * Atomic flock + O_NOFOLLOW .tmp + fsync + rename SPIR-V cache store (no 4 MiB cap).
 * requires:   valid cache_dir without "..", spirv != NULL, word_count > 0, spirv[0] == SPIRV_MAGIC.
 * ensures:    atomically persists header + 256-bit digest + CRC-32 + SPIR-V words to disk.
 * terminates: O(word_count)
 * effects:    creates/replaces cache entry file under cache_dir with flock synchronization.
 */
int kira_metal4_cache_store(const char *cache_dir,
                            uint64_t key,
                            const uint32_t *spirv,
                            size_t word_count);

/*
 * Warm SPIR-V cache loader verifying magic, key, SPIR-V header, and CRC-32 (no 4 MiB cap).
 * requires:   valid cache_dir, out_spirv != NULL, max_words > 0, out_words != NULL.
 * ensures:    loads and verifies payload CRC-32 & 256-bit digest; zeroes out_spirv on failure.
 * terminates: O(spirv_words)
 * effects:    reads cache file and writes *out_spirv and *out_words.
 */
int kira_metal4_cache_load(const char *cache_dir,
                           uint64_t key,
                           uint32_t *out_spirv,
                           size_t max_words,
                           size_t *out_words);

/* Self-test: store -> warm load (> 4 MiB), corruption rejection, invalid SPIR-V rejection */
int kira_metal4_cache_selftest(void);

/* Metal-to-Vulkan pipeline descriptor & compute threadgroup validation */
#define KIRA_METAL_VK_MAX_PUSH_CONST_BYTES 128U
#define KIRA_METAL_VK_MAX_TG_INVOCATIONS   1024U
typedef struct {
    uint32_t                      stage_mask;
    uint32_t                      push_constant_bytes;
    uint32_t                      threadgroup_x, threadgroup_y, threadgroup_z;
    const kira_metal_vk_layout_t *layout;
} kira_metal_vk_pipeline_desc_t;

/*
 * Validate Metal-to-Vulkan pipeline descriptor & compute threadgroup bounds.
 * requires:   desc != NULL.
 * ensures:    verifies stage_mask, 4-byte-aligned push constants <= 128 B, compute threadgroup
 *             product <= 1024 without overflow, and optional descriptor layout validity.
 * terminates: O(1) + O(layout->binding_count^2) if layout != NULL.
 * effects:    writes optional *out_tg_invocations.
 */
int kira_metal_vk_validate_pipeline(const kira_metal_vk_pipeline_desc_t *desc,
                                    uint32_t *out_tg_invocations);
int kira_metal_vk_pipeline_selftest(void);

/* =========================================================================
 * Module D: Tier-2 Nested MTLBuffer BDA (Buffer Device Address) Residency
 * ========================================================================= */
#define KIRA_METAL_MAX_BDA_DEPTH 4U

typedef struct {
    uint64_t gpu_res_id;
    uint64_t heap_id;
    uint64_t bda_base;   /* 64-bit GPU virtual address (non-zero, 4-byte aligned) */
    uint64_t byte_size;  /* Allocation size in bytes (> 0) */
    uint32_t depth;      /* Nesting level (0 = root argbuf, 1..KIRA_METAL_MAX_BDA_DEPTH) */
    bool     is_arg_buf; /* True if this buffer may host nested BDA pointers */
} kira_metal_bda_region_t;

typedef struct {
    uint64_t parent_res_id; /* Containing Tier-2 argument buffer */
    uint64_t target_bda;    /* Dereferenced 64-bit BDA */
    uint64_t access_size;   /* Accessed byte range (> 0) */
    uint32_t depth;         /* Dereference nesting depth (1..KIRA_METAL_MAX_BDA_DEPTH) */
} kira_metal_bda_ref_t;

/*
 * Validate Tier-2 nested MTLBuffer BDA (Buffer Device Address) residency & DAG depth.
 * requires:   set != NULL; non-NULL regions/refs when respective counts > 0.
 * ensures:    verifies residency, 4-byte BDA alignment, non-overlapping regions, strict DAG
 *             nesting depth (parent->depth < ref->depth <= target->depth), and access bounds.
 * terminates: O(region_count^2 + ref_count * region_count)
 * effects:    writes optional *out_validated_refs.
 */
int kira_metal_vk_validate_bda_residency(
        const kira_metal_residency_set_t *set,
        const kira_metal_bda_region_t *regions,
        size_t region_count,
        const kira_metal_bda_ref_t *refs,
        size_t ref_count,
        uint32_t *out_validated_refs);
int kira_metal_vk_bda_selftest(void);

/* =========================================================================
 * Module E: 2 MiB MADV_HUGEPAGE Arena & Unbounded Translation Tables
 * ========================================================================= */
#define KIRA_METAL_ARENA_SLAB_MIN_BYTES KIRA_HUGEPAGE_SIZE /* 2 MiB */
#define KIRA_METAL_ARENA_MAX_SLABS      64U

typedef struct {
    kira_huge_buf_t slabs[KIRA_METAL_ARENA_MAX_SLABS];
    size_t          slab_caps[KIRA_METAL_ARENA_MAX_SLABS];
    size_t          slab_used[KIRA_METAL_ARENA_MAX_SLABS];
    uint32_t        slab_count;
    size_t          total_allocated;
    size_t          total_used;
} kira_metal_vk_arena_t;

typedef struct {
    kira_metal_vk_arena_t    arena;
    kira_metal_mtlb_header_t header;
    bool                     has_header;
    kira_metal_fn_entry_t   *functions;
    uint32_t                 fn_count;
    uint32_t                 fn_cap;
    kira_metal_vk_binding_t *bindings;
    uint32_t                 binding_count;
    uint32_t                 binding_cap;
    uint32_t                 set_counts[KIRA_METAL_VK_SET_COUNT];
    uint32_t                 set_slot_totals[KIRA_METAL_VK_SET_COUNT];
} kira_metal_vk_trans_table_t;

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed arena via kira_huge_alloc.
 * requires:   arena != NULL.
 * ensures:    allocates initial slab >= max(initial_bytes, 2 MiB) aligned to 2 MiB.
 * terminates: O(1)
 * effects:    allocates anonymous mmap / heap buffer and initializes *arena.
 */
int  kira_metal_vk_arena_init(kira_metal_vk_arena_t *arena, size_t initial_bytes);

/*
 * Allocate aligned, zero-initialized memory from the 2 MiB hugepage arena.
 * requires:   arena != NULL, out_ptr != NULL, bytes > 0, align == 0 or power-of-two <= 2 MiB.
 * ensures:    *out_ptr is aligned to align and zero-filled; grows by adding 2 MiB+ slabs on demand.
 * terminates: O(1)
 * effects:    mutates *arena and may allocate a new 2 MiB+ MADV_HUGEPAGE slab.
 */
int  kira_metal_vk_arena_alloc(kira_metal_vk_arena_t *arena,
                               size_t bytes,
                               size_t align,
                               void **out_ptr);

/*
 * Reset arena bump cursor while retaining the primary 2 MiB hugepage slab.
 * requires:   arena != NULL, arena->slab_count >= 1.
 * ensures:    frees secondary slabs and zeroes used bytes of primary slab.
 * terminates: O(slab_count)
 * effects:    mutates *arena and releases secondary slabs.
 */
int  kira_metal_vk_arena_reset(kira_metal_vk_arena_t *arena);

/*
 * Destroy arena and release all 2 MiB hugepage slabs.
 * requires:   none (safe on NULL).
 * ensures:    all slabs freed via kira_huge_free and *arena zeroed.
 * terminates: O(slab_count)
 * effects:    frees memory and zeroes *arena.
 */
void kira_metal_vk_arena_destroy(kira_metal_vk_arena_t *arena);

/*
 * Initialize an unbounded Metal shader / argument-buffer translation table.
 * requires:   tbl != NULL.
 * ensures:    initializes 2 MiB MADV_HUGEPAGE arena and pre-allocates initial function/binding tables.
 * terminates: O(1)
 * effects:    allocates arena memory and initializes *tbl.
 */
int  kira_metal_vk_trans_table_init(kira_metal_vk_trans_table_t *tbl,
                                    size_t initial_arena_bytes);

/*
 * Destroy translation table and free its 2 MiB MADV_HUGEPAGE arena.
 * requires:   none (safe on NULL).
 * ensures:    all arena slabs freed and *tbl zeroed.
 * terminates: O(slab_count)
 * effects:    frees memory and zeroes *tbl.
 */
void kira_metal_vk_trans_table_destroy(kira_metal_vk_trans_table_t *tbl);

/*
 * Unbounded .metallib parser into 2 MiB MADV_HUGEPAGE translation table (no 32-fn or 4 MiB cap).
 * requires:   tbl != NULL, buf != NULL, tbl->arena initialized.
 * ensures:    parses all functions in .metallib without fixed function cap, enforcing non-overlapping
 *             sections, valid names, and duplicate rejection.
 * terminates: bounded by buf_len and fn_count in header.
 * effects:    populates tbl->header, tbl->functions, and tbl->fn_count.
 */
int  kira_metal_vk_trans_table_parse_mtlb(kira_metal_vk_trans_table_t *tbl,
                                          const uint8_t *buf,
                                          size_t buf_len);

/*
 * Append and validate a Metal AIR / argument-buffer binding into the unbounded translation table.
 * requires:   tbl != NULL, in_binding != NULL.
 * ensures:    maps binding into Vulkan Sets 0..3, rejects overlapping ranges and writable samplers;
 *             when enforce_stage_limits is true, enforces Metal per-stage slot limits.
 * terminates: O(tbl->binding_count)
 * effects:    appends to tbl->bindings and updates set_counts/set_slot_totals.
 */
int  kira_metal_vk_trans_table_add_binding(kira_metal_vk_trans_table_t *tbl,
                                           const kira_metal_binding_t *in_binding,
                                           bool enforce_stage_limits);

/* Self-test for 2 MiB MADV_HUGEPAGE arena & unbounded Metal translation tables */
int  kira_metal_vk_trans_table_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_METAL_VK_H */
