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
 * Initialize a staged MTLResidencySet.
 * requires:   set != NULL.
 * ensures:    zeroes *set and initializes commit_gen = 0, resident = false.
 * terminates: O(1)
 * effects:    writes *set.
 */
int  kira_metal_residency_init(kira_metal_residency_set_t *set);

/*
 * Stage an allocation addition into an MTLResidencySet (invisible until commit).
 * requires:   set != NULL, gpu_res_id != 0, kind != KIRA_METAL_ALLOC_SPARSE.
 * ensures:    stages addition or rejects sparse/duplicate/full set.
 * terminates: O(entry_count), entry_count <= KIRA_METAL_MAX_RESIDENCY_ALLOCS.
 * effects:    mutates *set.
 */
int  kira_metal_residency_stage_add(kira_metal_residency_set_t *set,
                                    uint64_t gpu_res_id,
                                    uint64_t heap_id,
                                    kira_metal_alloc_kind_t kind);

/*
 * Stage an allocation removal from an MTLResidencySet (invisible until commit).
 * requires:   set != NULL, gpu_res_id != 0.
 * ensures:    marks matching entry pending-remove or returns KIRA_METAL_ERR_NOT_RESIDENT.
 * terminates: O(entry_count), entry_count <= KIRA_METAL_MAX_RESIDENCY_ALLOCS.
 * effects:    mutates *set.
 */
int  kira_metal_residency_stage_remove(kira_metal_residency_set_t *set,
                                       uint64_t gpu_res_id);

/*
 * Commit staged additions and removals and update residency state.
 * requires:   set != NULL.
 * ensures:    applies pending adds/removes, increments commit_gen, sets resident = request_resident.
 * terminates: O(entry_count), entry_count <= KIRA_METAL_MAX_RESIDENCY_ALLOCS.
 * effects:    mutates *set.
 */
int  kira_metal_residency_commit(kira_metal_residency_set_t *set,
                                 bool request_resident);

/*
 * Query committed residency for a resource or its parent heap.
 * requires:   set != NULL, gpu_res_id != 0.
 * ensures:    returns true iff committed and gpu_res_id (or heap_id) is resident.
 * terminates: O(entry_count), entry_count <= KIRA_METAL_MAX_RESIDENCY_ALLOCS.
 * effects:    none (pure)
 */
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

/*
 * Validate VK_KHR_dynamic_rendering pass descriptor.
 * requires:   rp != NULL.
 * ensures:    verifies non-zero dimensions, <= 8 non-aliasing color attachments, valid load/store ops.
 * terminates: O(color_count)
 * effects:    none (pure)
 */
int kira_metal_vk_validate_dyn_render(const kira_metal_dyn_render_t *rp);
/*
 * Initialize ProMotion VRR present pace descriptor.
 * requires:   pace != NULL, viewport_w > 0, viewport_h > 0, target_present_ns > 0.
 * ensures:    zeroes *pace and validates VRR frame duration bounds when vrr_enabled.
 * terminates: O(1)
 * effects:    writes *pace only.
 */
int kira_metal_present_pace_init(kira_metal_present_pace_t *pace,
                                 int32_t viewport_w,
                                 int32_t viewport_h,
                                 uint64_t target_present_ns,
                                 uint64_t min_frame_duration_ns,
                                 bool vrr_enabled);
/*
 * Clamp and append a damage rectangle to a present pace descriptor.
 * requires:   pace != NULL, pace->viewport_w > 0, pace->viewport_h > 0.
 * ensures:    clamps rect to viewport or promotes to full_surface_damage if > 8 rects.
 * terminates: O(1)
 * effects:    mutates *pace.
 */
int kira_metal_present_pace_add_damage(kira_metal_present_pace_t *pace,
                                       kira_damage_rect_t rect);

/*
 * Module self-test: returns 0 on pass, non-zero on failure.
 * requires:   none
 * ensures:    exercises all Metal-to-Vulkan translation, validation, and arena subsystems.
 * terminates: bounded
 * effects:    allocates and frees temporary test resources.
 */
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

/*
 * Deterministic 64-bit FNV-1a content address for MSL/SPIR-V + pipeline flags.
 * requires:   msl_or_spirv != NULL when len > 0.
 * ensures:    returns deterministic 64-bit FNV-1a key.
 * terminates: O(len)
 * effects:    none (pure)
 */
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

/*
 * Self-test: store -> warm load (> 4 MiB), corruption rejection, invalid SPIR-V rejection.
 * requires:   none
 * ensures:    returns 0 iff all shader cache tests pass.
 * terminates: bounded
 * effects:    uses temporary /tmp directory and 2 MiB hugepage buffers.
 */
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
/*
 * Pipeline validation self-test.
 * requires:   none
 * ensures:    returns 0 iff pipeline descriptor & threadgroup validation checks pass.
 * terminates: O(1)
 * effects:    none
 */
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
/*
 * Tier-2 BDA residency self-test.
 * requires:   none
 * ensures:    returns 0 iff BDA residency and DAG cycle checks pass.
 * terminates: O(1)
 * effects:    allocates and frees temporary residency set.
 */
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

/*
 * Self-test for 2 MiB MADV_HUGEPAGE arena & unbounded Metal translation tables.
 * requires:   none
 * ensures:    returns 0 iff > 4 MiB multi-slab arena and unbounded tables pass.
 * terminates: bounded
 * effects:    allocates and frees temporary 2 MiB hugepage arena.
 */
int  kira_metal_vk_trans_table_selftest(void);


/* =========================================================================
 * Module F: Metal-to-Vulkan Runtime Translation Layer (0 B .bss)
 *           MTLDevice / MTLCommandQueue / MTLCommandBuffer /
 *           MTLRenderCommandEncoder / MTLComputeCommandEncoder /
 *           MTLBuffer / MTLTexture / MTLLibrary / MTLComputePipelineState,
 *           AIR/SPIR-V IR Descriptor Validation, Bounds-Checked Resource
 *           Tables, and 2 MiB MADV_HUGEPAGE Command Ring Buffers
 * ========================================================================= */

#define KIRA_METAL_ERR_INVALID_HANDLE  -21
#define KIRA_METAL_ERR_BAD_STATE       -22
#define KIRA_METAL_ERR_BAD_IR          -23

typedef uint32_t kira_metal_handle_t;
#define KIRA_METAL_INVALID_HANDLE      0U

#define KIRA_METAL_AIR_BITCODE_MAGIC   0xDEC04342U /* 'B','C',0xC0,0xDE little-endian */
#define KIRA_METAL_DEFAULT_BUF_CAP     256U
#define KIRA_METAL_DEFAULT_TEX_CAP     256U
#define KIRA_METAL_DEFAULT_LIB_CAP     64U
#define KIRA_METAL_DEFAULT_PSO_CAP     128U
#define KIRA_METAL_DEFAULT_QUEUE_CAP   16U
#define KIRA_METAL_CMD_RING_MIN_BYTES  KIRA_HUGEPAGE_SIZE /* 2 MiB MADV_HUGEPAGE */
#define KIRA_METAL_LABEL_MAX           64U

/* Metal storage & usage modes */
typedef enum {
    KIRA_METAL_STORAGE_SHARED  = 0,
    KIRA_METAL_STORAGE_MANAGED = 1,
    KIRA_METAL_STORAGE_PRIVATE = 2
} kira_metal_storage_mode_t;

/* Clean-room Vulkan memory property flags */
#define KIRA_VK_MEM_DEVICE_LOCAL       (1U << 0)
#define KIRA_VK_MEM_HOST_VISIBLE       (1U << 1)
#define KIRA_VK_MEM_HOST_COHERENT      (1U << 2)
#define KIRA_VK_MEM_HOST_CACHED        (1U << 3)

/* Clean-room Vulkan buffer usage flags */
#define KIRA_VK_BUF_USAGE_TRANSFER_SRC (1U << 0)
#define KIRA_VK_BUF_USAGE_TRANSFER_DST (1U << 1)
#define KIRA_VK_BUF_USAGE_UNIFORM      (1U << 4)
#define KIRA_VK_BUF_USAGE_STORAGE      (1U << 5)
#define KIRA_VK_BUF_USAGE_INDEX        (1U << 6)
#define KIRA_VK_BUF_USAGE_VERTEX       (1U << 7)
#define KIRA_VK_BUF_USAGE_BDA          (1U << 17)

/* Metal texture types & pixel formats */
typedef enum {
    KIRA_METAL_TEX_1D       = 0,
    KIRA_METAL_TEX_2D       = 1,
    KIRA_METAL_TEX_3D       = 2,
    KIRA_METAL_TEX_CUBE     = 3,
    KIRA_METAL_TEX_2D_ARRAY = 4
} kira_metal_tex_type_t;

typedef enum {
    KIRA_METAL_PF_INVALID       = 0,
    KIRA_METAL_PF_RGBA8_UNORM   = 70,
    KIRA_METAL_PF_BGRA8_UNORM   = 80,
    KIRA_METAL_PF_RGBA16_FLOAT  = 115,
    KIRA_METAL_PF_R32_FLOAT     = 55,
    KIRA_METAL_PF_RGBA32_FLOAT  = 125,
    KIRA_METAL_PF_DEPTH32_FLOAT = 252,
    KIRA_METAL_PF_DEPTH24_STENCIL8 = 255
} kira_metal_pixel_format_t;

#define KIRA_METAL_TEX_USAGE_READ          (1U << 0)
#define KIRA_METAL_TEX_USAGE_WRITE         (1U << 1)
#define KIRA_METAL_TEX_USAGE_RENDER_TARGET (1U << 2)
#define KIRA_METAL_TEX_USAGE_ALL_MASK      0x07U

/* Clean-room Vulkan VkFormat numeric equivalents */
#define KIRA_VK_FORMAT_UNDEFINED           0U
#define KIRA_VK_FORMAT_R8G8B8A8_UNORM      37U
#define KIRA_VK_FORMAT_B8G8R8A8_UNORM      44U
#define KIRA_VK_FORMAT_R32_SFLOAT          100U
#define KIRA_VK_FORMAT_R16G16B16A16_SFLOAT 97U
#define KIRA_VK_FORMAT_R32G32B32A32_SFLOAT 109U
#define KIRA_VK_FORMAT_D32_SFLOAT          126U
#define KIRA_VK_FORMAT_D24_UNORM_S8_UINT   129U

/* Mapped MTLBuffer */
typedef struct {
    kira_metal_handle_t       handle;
    uint64_t                  gpu_res_id;
    uint64_t                  heap_id;
    uint64_t                  byte_length;
    uint64_t                  bda_address;
    kira_metal_storage_mode_t storage_mode;
    uint32_t                  vk_mem_flags;
    uint32_t                  vk_usage_flags;
    kira_huge_buf_t           host_backing;
    bool                      has_host_backing;
    bool                      in_use;
} kira_metal_buffer_t;

/* Mapped MTLTexture */
typedef struct {
    kira_metal_handle_t       handle;
    uint64_t                  gpu_res_id;
    uint64_t                  heap_id;
    kira_metal_tex_type_t     tex_type;
    kira_metal_pixel_format_t pixel_format;
    uint32_t                  vk_format;
    uint32_t                  width;
    uint32_t                  height;
    uint32_t                  depth;
    uint32_t                  mipmap_levels;
    uint32_t                  sample_count;
    uint32_t                  metal_usage;
    uint32_t                  vk_image_usage;
    kira_vksync_layout_t      current_layout;
    bool                      in_use;
} kira_metal_texture_t;

/* Shader IR / AIR-to-SPIR-V validation report */
typedef struct {
    bool     air_header_valid;
    bool     spirv_header_valid;
    bool     descriptors_valid;
    uint32_t spirv_version;
    uint32_t id_bound;
    uint32_t entry_point_count;
    uint32_t capability_count;
    uint32_t descriptor_set_mask;
    uint32_t max_binding_index;
    uint32_t validated_bindings;
} kira_metal_ir_validation_report_t;

/* Mapped MTLLibrary */
typedef struct {
    kira_metal_handle_t          handle;
    kira_metal_vk_trans_table_t  trans_table;
    bool                         air_verified;
    bool                         spirv_verified;
    uint32_t                     spirv_word_count;
    bool                         in_use;
} kira_metal_library_t;

/* Mapped MTLComputePipelineState */
typedef struct {
    kira_metal_handle_t            handle;
    kira_metal_handle_t            library_handle;
    kira_metal_fn_entry_t          fn_entry;
    kira_metal_vk_layout_t         layout;
    kira_metal_vk_pipeline_desc_t  pipeline_desc;
    kira_metal_vk_cache_key_t      cache_key;
    uint32_t                       max_total_threads;
    uint32_t                       thread_execution_width;
    bool                           in_use;
} kira_metal_compute_pso_t;

/* Mapped MTLRenderPipelineState */
typedef struct {
    kira_metal_handle_t       handle;
    kira_metal_handle_t       library_handle;
    char                      vertex_fn[KIRA_METAL_FN_NAME_MAX];
    char                      fragment_fn[KIRA_METAL_FN_NAME_MAX];
    kira_metal_vk_layout_t    layout;
    kira_metal_vk_cache_key_t cache_key;
    uint32_t                  color_count;
    uint32_t                  color_vk_formats[KIRA_METAL_MAX_COLOR_ATTACHMENTS];
    uint32_t                  depth_vk_format;
    uint32_t                  sample_count;
    bool                      in_use;
} kira_metal_render_pso_t;

/* Command ring buffer opcodes */
typedef enum {
    KIRA_METAL_CMD_NOP               = 0,
    KIRA_METAL_CMD_BEGIN_RENDERING   = 1,
    KIRA_METAL_CMD_SET_RENDER_PSO    = 2,
    KIRA_METAL_CMD_SET_VERTEX_BUF    = 3,
    KIRA_METAL_CMD_SET_FRAG_TEX      = 4,
    KIRA_METAL_CMD_DRAW_PRIMITIVES   = 5,
    KIRA_METAL_CMD_END_RENDERING     = 6,
    KIRA_METAL_CMD_BEGIN_COMPUTE     = 7,
    KIRA_METAL_CMD_SET_COMPUTE_PSO   = 8,
    KIRA_METAL_CMD_SET_COMPUTE_BUF   = 9,
    KIRA_METAL_CMD_DISPATCH_TG       = 10,
    KIRA_METAL_CMD_END_COMPUTE       = 11,
    KIRA_METAL_CMD_BARRIER           = 12,
    KIRA_METAL_CMD_WAIT_EVENT        = 13,
    KIRA_METAL_CMD_SIGNAL_EVENT      = 14
} kira_metal_cmd_opcode_t;

/* Fixed 64-byte Vulkan command packet */
typedef struct {
    uint32_t opcode;
    uint32_t flags;
    uint64_t args[7];
} kira_metal_cmd_packet_t;

/* 2 MiB MADV_HUGEPAGE-backed command ring buffer (no 4 MiB cap) */
typedef struct {
    kira_huge_buf_t          backing;
    kira_metal_cmd_packet_t *packets;
    size_t                   capacity;
    size_t                   head;
    size_t                   tail;
    size_t                   count;
    uint64_t                 total_pushed;
    uint64_t                 total_popped;
} kira_metal_cmd_ring_t;

typedef enum {
    KIRA_METAL_ENC_NONE    = 0,
    KIRA_METAL_ENC_RENDER  = 1,
    KIRA_METAL_ENC_COMPUTE = 2
} kira_metal_encoder_kind_t;

typedef enum {
    KIRA_METAL_CMDBUF_CREATED   = 0,
    KIRA_METAL_CMDBUF_ENCODING  = 1,
    KIRA_METAL_CMDBUF_COMMITTED = 2,
    KIRA_METAL_CMDBUF_COMPLETED = 3,
    KIRA_METAL_CMDBUF_ERROR     = 4
} kira_metal_cmdbuf_state_t;

/* Mapped MTLCommandQueue */
typedef struct {
    kira_metal_handle_t    handle;
    char                   label[KIRA_METAL_LABEL_MAX];
    kira_vksync_sem_pool_t sem_pool;
    uint64_t               submit_seq;
    uint64_t               completed_seq;
    bool                   in_use;
} kira_metal_cmd_queue_t;

/* Mapped MTLCommandBuffer */
typedef struct {
    kira_metal_handle_t       handle;
    kira_metal_handle_t       queue_handle;
    kira_metal_cmdbuf_state_t state;
    kira_metal_encoder_kind_t active_encoder;
    kira_metal_cmd_ring_t     ring;
    uint32_t                  wait_count;
    uint32_t                  signal_count;
    int                       error_code;
} kira_metal_cmd_buffer_t;

/* Mapped MTLRenderCommandEncoder */
typedef struct {
    kira_metal_cmd_buffer_t *cmd_buf;
    kira_metal_dyn_render_t  render_pass;
    kira_metal_handle_t      bound_pso;
    kira_metal_handle_t      bound_buffers[KIRA_METAL_MAX_BUFFERS];
    uint64_t                 bound_buffer_offsets[KIRA_METAL_MAX_BUFFERS];
    kira_metal_handle_t      bound_textures[KIRA_METAL_MAX_TEXTURES];
    uint32_t                 draw_count;
    bool                     ended;
} kira_metal_render_encoder_t;

/* Mapped MTLComputeCommandEncoder */
typedef struct {
    kira_metal_cmd_buffer_t *cmd_buf;
    kira_metal_handle_t      bound_pso;
    kira_metal_handle_t      bound_buffers[KIRA_METAL_MAX_BUFFERS];
    uint64_t                 bound_buffer_offsets[KIRA_METAL_MAX_BUFFERS];
    uint32_t                 dispatch_count;
    bool                     ended;
} kira_metal_compute_encoder_t;

/* Mapped MTLDevice with 2 MiB MADV_HUGEPAGE resource/command arenas */
typedef struct {
    uint32_t                   vendor_id;
    uint32_t                   device_id;
    uint32_t                   driver_version;
    char                       driver_name[KIRA_METAL_LABEL_MAX];
    bool                       is_software_renderer;
    bool                       unified_memory;
    uint64_t                   max_buffer_length;
    uint32_t                   max_threads_per_tg;
    uint32_t                   next_gen;
    uint64_t                   next_res_id;
    kira_metal_vk_arena_t      resource_arena;
    kira_metal_vk_arena_t      command_arena;
    kira_metal_residency_set_t residency_set;
    kira_metal_buffer_t       *buffers;
    uint32_t                   buffer_cap;
    kira_metal_texture_t      *textures;
    uint32_t                   texture_cap;
    kira_metal_library_t      *libraries;
    uint32_t                   library_cap;
    kira_metal_compute_pso_t  *compute_psos;
    uint32_t                   compute_pso_cap;
    kira_metal_render_pso_t   *render_psos;
    uint32_t                   render_pso_cap;
    kira_metal_cmd_queue_t    *queues;
    uint32_t                   queue_cap;
    bool                       initialized;
} kira_metal_device_t;

/*
 * Initialize an MTLDevice backed by 2 MiB MADV_HUGEPAGE resource and command arenas.
 * requires:   dev != NULL.
 * ensures:    allocates bounds-checked resource tables from 2 MiB hugepage arenas; zeroes *dev on error.
 * terminates: O(1)
 * effects:    allocates hugepage-backed arenas and initializes *dev.
 */
int kira_metal_device_init(kira_metal_device_t *dev,
                           uint32_t vendor_id,
                           uint32_t device_id,
                           uint32_t driver_version,
                           const char *driver_name,
                           bool unified_memory);

/*
 * Destroy MTLDevice, releasing all host-backed buffers, libraries, and 2 MiB hugepage arenas.
 * requires:   none (safe on NULL).
 * ensures:    frees all arenas and zeroes *dev.
 * terminates: O(buffer_cap + library_cap + slab_count)
 * effects:    frees memory and zeroes *dev.
 */
void kira_metal_device_destroy(kira_metal_device_t *dev);

/*
 * Create a bounds-checked MTLBuffer mapped to Vulkan memory/usage flags (no 4 MiB cap).
 * requires:   dev != NULL, dev->initialized, byte_length > 0, out_handle != NULL.
 * ensures:    allocates slot in bounds-checked buffer table; optionally allocates 2 MiB hugepage host backing.
 * terminates: O(buffer_cap)
 * effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_buffer(kira_metal_device_t *dev,
                                 uint64_t byte_length,
                                 kira_metal_storage_mode_t storage_mode,
                                 uint64_t heap_id,
                                 bool alloc_host_backing,
                                 kira_metal_handle_t *out_handle);

/*
 * Lookup a bounds-checked MTLBuffer by generation-tagged handle.
 * requires:   dev != NULL, dev->initialized.
 * ensures:    returns pointer to active buffer or NULL if invalid/stale/out-of-bounds.
 * terminates: O(1)
 * effects:    none (pure)
 */
const kira_metal_buffer_t *kira_metal_device_get_buffer(const kira_metal_device_t *dev,
                                                        kira_metal_handle_t handle);

/*
 * Destroy an MTLBuffer and release any host backing.
 * requires:   dev != NULL, dev->initialized.
 * ensures:    invalidates handle and frees host backing if present.
 * terminates: O(1)
 * effects:    mutates *dev.
 */
int kira_metal_device_destroy_buffer(kira_metal_device_t *dev,
                                     kira_metal_handle_t handle);

/*
 * Bounds-checked host write into an MTLBuffer.
 * requires:   dev != NULL, src != NULL when len > 0.
 * ensures:    verifies host-visible storage, host backing, and [offset, offset+len) <= byte_length.
 * terminates: O(len)
 * effects:    writes buffer host backing.
 */
int kira_metal_buffer_write(kira_metal_device_t *dev,
                            kira_metal_handle_t handle,
                            uint64_t offset,
                            const void *src,
                            size_t len);

/*
 * Bounds-checked host read from an MTLBuffer.
 * requires:   dev != NULL, dst != NULL when len > 0.
 * ensures:    verifies host-visible storage, host backing, and [offset, offset+len) <= byte_length.
 * terminates: O(len)
 * effects:    writes dst[0..len-1].
 */
int kira_metal_buffer_read(const kira_metal_device_t *dev,
                           kira_metal_handle_t handle,
                           uint64_t offset,
                           void *dst,
                           size_t len);

/*
 * Create a bounds-checked MTLTexture mapped to Vulkan VkFormat and VkImageUsageFlags.
 * requires:   dev != NULL, dev->initialized, width > 0, height > 0, depth > 0, out_handle != NULL.
 * ensures:    maps pixel_format to Vulkan format and initializes layout to UNDEFINED.
 * terminates: O(texture_cap)
 * effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_texture(kira_metal_device_t *dev,
                                  kira_metal_tex_type_t tex_type,
                                  kira_metal_pixel_format_t pixel_format,
                                  uint32_t width,
                                  uint32_t height,
                                  uint32_t depth,
                                  uint32_t mipmap_levels,
                                  uint32_t sample_count,
                                  uint32_t metal_usage,
                                  uint64_t heap_id,
                                  kira_metal_handle_t *out_handle);

/*
 * Lookup a bounds-checked MTLTexture by generation-tagged handle.
 * requires:   dev != NULL, dev->initialized.
 * ensures:    returns pointer to active texture or NULL if invalid/stale/out-of-bounds.
 * terminates: O(1)
 * effects:    none (pure)
 */
const kira_metal_texture_t *kira_metal_device_get_texture(const kira_metal_device_t *dev,
                                                          kira_metal_handle_t handle);

/*
 * Validate shader IR (LLVM/AIR bitcode header and/or SPIR-V instruction stream & descriptors).
 * requires:   out_report != NULL; at least one of air_bytes or spirv_words non-NULL.
 * ensures:    bounds-checks every SPIR-V opcode word_count, validates DescriptorSet/Binding
 *             decorations against optional layout, and zeroes *out_report on invalid input.
 * terminates: O(spirv_word_count * binding_count)
 * effects:    writes *out_report only.
 */
int kira_metal_ir_validate_air_and_spirv(const uint8_t *air_bytes,
                                         size_t air_len,
                                         const uint32_t *spirv_words,
                                         size_t spirv_word_count,
                                         const kira_metal_vk_layout_t *layout,
                                         kira_metal_ir_validation_report_t *out_report);

/*
 * Create an MTLLibrary from .metallib container bytes into a 2 MiB HugePage translation table.
 * requires:   dev != NULL, dev->initialized, mtlb_bytes != NULL, mtlb_len >= header, out_handle != NULL.
 * ensures:    demuxes unbounded .metallib functions into library's 2 MiB hugepage trans_table.
 * terminates: bounded by mtlb_len and fn_count.
 * effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_library_with_data(kira_metal_device_t *dev,
                                            const uint8_t *mtlb_bytes,
                                            size_t mtlb_len,
                                            kira_metal_handle_t *out_handle);

/*
 * Find a named function entry inside an MTLLibrary.
 * requires:   dev != NULL, fn_name != NULL, out_fn != NULL.
 * ensures:    copies matching kira_metal_fn_entry_t to *out_fn or returns KIRA_METAL_ERR_BAD_RECORD.
 * terminates: O(fn_count)
 * effects:    writes *out_fn.
 */
int kira_metal_library_find_function(const kira_metal_device_t *dev,
                                     kira_metal_handle_t lib_handle,
                                     const char *fn_name,
                                     kira_metal_fn_entry_t *out_fn);

/*
 * Create an MTLComputePipelineState from an MTLLibrary kernel function, AIR/SPIR-V IR, and bindings.
 * requires:   dev != NULL, fn_name != NULL, out_handle != NULL.
 * ensures:    validates kernel function, descriptor layout, optional SPIR-V IR, threadgroup bounds,
 *             and derives L1/L2 shader cache key.
 * terminates: bounded by fn_count + spirv_word_count + binding_count^2.
 * effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_compute_pipeline(kira_metal_device_t *dev,
                                           kira_metal_handle_t lib_handle,
                                           const char *fn_name,
                                           const kira_metal_binding_t *bindings,
                                           size_t binding_count,
                                           const uint32_t *spirv_words,
                                           size_t spirv_word_count,
                                           uint32_t push_constant_bytes,
                                           uint32_t tg_x,
                                           uint32_t tg_y,
                                           uint32_t tg_z,
                                           kira_metal_handle_t *out_handle);

/*
 * Create an MTLRenderPipelineState from an MTLLibrary vertex/fragment pair and attachments.
 * requires:   dev != NULL, vertex_fn != NULL, fragment_fn != NULL, out_handle != NULL.
 * ensures:    validates vertex/fragment entries, descriptor layout, color/depth VkFormats, and cache key.
 * terminates: bounded by fn_count + binding_count^2.
 * effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_render_pipeline(kira_metal_device_t *dev,
                                          kira_metal_handle_t lib_handle,
                                          const char *vertex_fn,
                                          const char *fragment_fn,
                                          const kira_metal_binding_t *bindings,
                                          size_t binding_count,
                                          uint32_t color_count,
                                          const kira_metal_pixel_format_t *color_formats,
                                          kira_metal_pixel_format_t depth_format,
                                          uint32_t sample_count,
                                          kira_metal_handle_t *out_handle);

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed command ring buffer (no 4 MiB cap).
 * requires:   ring != NULL.
 * ensures:    allocates >= max(min_bytes, 2 MiB) hugepage-backed packet ring buffer.
 * terminates: O(1)
 * effects:    allocates hugepage buffer and initializes *ring.
 */
int kira_metal_cmd_ring_init(kira_metal_cmd_ring_t *ring, size_t min_bytes);

/*
 * Push a 64-byte command packet into the bounds-checked command ring buffer.
 * requires:   ring != NULL, ring->packets != NULL, pkt != NULL.
 * ensures:    appends *pkt if count < capacity; returns KIRA_METAL_ERR_TOO_MANY if full.
 * terminates: O(1)
 * effects:    mutates *ring.
 */
int kira_metal_cmd_ring_push(kira_metal_cmd_ring_t *ring,
                             const kira_metal_cmd_packet_t *pkt);

/*
 * Pop the oldest 64-byte command packet from the command ring buffer.
 * requires:   ring != NULL, ring->packets != NULL, out_pkt != NULL.
 * ensures:    writes oldest packet to *out_pkt and advances head, or returns KIRA_METAL_ERR_TRUNCATED.
 * terminates: O(1)
 * effects:    mutates *ring and writes *out_pkt.
 */
int kira_metal_cmd_ring_pop(kira_metal_cmd_ring_t *ring,
                            kira_metal_cmd_packet_t *out_pkt);

/*
 * Destroy a command ring buffer and release its 2 MiB hugepage backing.
 * requires:   none (safe on NULL).
 * ensures:    frees hugepage backing and zeroes *ring.
 * terminates: O(1)
 * effects:    frees memory and zeroes *ring.
 */
void kira_metal_cmd_ring_destroy(kira_metal_cmd_ring_t *ring);

/*
 * Create an MTLCommandQueue on an MTLDevice.
 * requires:   dev != NULL, dev->initialized, out_handle != NULL.
 * ensures:    initializes timeline semaphore pool and returns queue handle.
 * terminates: O(queue_cap)
 * effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_command_queue(kira_metal_device_t *dev,
                                        const char *label,
                                        kira_metal_handle_t *out_handle);

/*
 * Create an MTLCommandBuffer with a 2 MiB MADV_HUGEPAGE command ring buffer.
 * requires:   dev != NULL, cmd_buf != NULL.
 * ensures:    validates queue_handle and initializes command ring buffer.
 * terminates: O(1)
 * effects:    allocates 2 MiB hugepage command ring and initializes *cmd_buf.
 */
int kira_metal_cmd_buffer_create(kira_metal_device_t *dev,
                                 kira_metal_handle_t queue_handle,
                                 size_t ring_bytes,
                                 kira_metal_cmd_buffer_t *cmd_buf);

/*
 * Destroy an MTLCommandBuffer and its 2 MiB hugepage command ring buffer.
 * requires:   none (safe on NULL).
 * ensures:    frees command ring and zeroes *cmd_buf.
 * terminates: O(1)
 * effects:    frees memory and zeroes *cmd_buf.
 */
void kira_metal_cmd_buffer_destroy(kira_metal_cmd_buffer_t *cmd_buf);

/*
 * Begin an MTLRenderCommandEncoder on an MTLCommandBuffer.
 * requires:   cmd_buf != NULL, rp != NULL, out_enc != NULL.
 * ensures:    validates dynamic rendering descriptor and emits BEGIN_RENDERING packet.
 * terminates: O(color_count)
 * effects:    mutates *cmd_buf and initializes *out_enc.
 */
int kira_metal_render_encoder_begin(kira_metal_cmd_buffer_t *cmd_buf,
                                    const kira_metal_dyn_render_t *rp,
                                    kira_metal_render_encoder_t *out_enc);

/*
 * Bind an MTLRenderPipelineState on an active render encoder.
 * requires:   enc != NULL, dev != NULL, !enc->ended.
 * ensures:    validates render_pso_handle and records SET_RENDER_PSO packet.
 * terminates: O(1)
 * effects:    mutates *enc and enc->cmd_buf->ring.
 */
int kira_metal_render_encoder_set_pipeline(kira_metal_render_encoder_t *enc,
                                           const kira_metal_device_t *dev,
                                           kira_metal_handle_t render_pso_handle);

/*
 * Bind a vertex MTLBuffer at slot index with byte offset on an active render encoder.
 * requires:   enc != NULL, dev != NULL, !enc->ended, index < KIRA_METAL_MAX_BUFFERS.
 * ensures:    bounds-checks buf_handle and offset < byte_length, then records SET_VERTEX_BUF.
 * terminates: O(1)
 * effects:    mutates *enc and enc->cmd_buf->ring.
 */
int kira_metal_render_encoder_set_vertex_buffer(kira_metal_render_encoder_t *enc,
                                                const kira_metal_device_t *dev,
                                                kira_metal_handle_t buf_handle,
                                                uint64_t offset,
                                                uint32_t index);

/*
 * Bind a fragment MTLTexture at slot index on an active render encoder.
 * requires:   enc != NULL, dev != NULL, !enc->ended, index < KIRA_METAL_MAX_TEXTURES.
 * ensures:    validates tex_handle and records SET_FRAG_TEX packet.
 * terminates: O(1)
 * effects:    mutates *enc and enc->cmd_buf->ring.
 */
int kira_metal_render_encoder_set_fragment_texture(kira_metal_render_encoder_t *enc,
                                                   const kira_metal_device_t *dev,
                                                   kira_metal_handle_t tex_handle,
                                                   uint32_t index);

/*
 * Record a draw primitives command on an active render encoder.
 * requires:   enc != NULL, !enc->ended, enc->bound_pso != KIRA_METAL_INVALID_HANDLE, vertex_count > 0, instance_count > 0.
 * ensures:    increments draw_count and records DRAW_PRIMITIVES packet.
 * terminates: O(1)
 * effects:    mutates *enc and enc->cmd_buf->ring.
 */
int kira_metal_render_encoder_draw_primitives(kira_metal_render_encoder_t *enc,
                                              uint32_t vertex_start,
                                              uint32_t vertex_count,
                                              uint32_t instance_count);
/*
 * End an MTLRenderCommandEncoder on its owning MTLCommandBuffer.
 * requires:   enc != NULL, enc->cmd_buf != NULL, !enc->ended.
 * ensures:    records END_RENDERING packet and clears active_encoder on cmd_buf.
 * terminates: O(1)
 * effects:    mutates *enc and *enc->cmd_buf.
 */
int kira_metal_render_encoder_end(kira_metal_render_encoder_t *enc);

/*
 * Begin an MTLComputeCommandEncoder on an MTLCommandBuffer.
 * requires:   cmd_buf != NULL, out_enc != NULL, cmd_buf->active_encoder == KIRA_METAL_ENC_NONE.
 * ensures:    records BEGIN_COMPUTE packet and initializes *out_enc.
 * terminates: O(1)
 * effects:    mutates *cmd_buf and writes *out_enc.
 */
int kira_metal_compute_encoder_begin(kira_metal_cmd_buffer_t *cmd_buf,
                                     kira_metal_compute_encoder_t *out_enc);

/*
 * Bind an MTLComputePipelineState on an active compute encoder.
 * requires:   enc != NULL, dev != NULL, !enc->ended.
 * ensures:    validates compute_pso_handle and records SET_COMPUTE_PSO packet.
 * terminates: O(1)
 * effects:    mutates *enc and enc->cmd_buf->ring.
 */
int kira_metal_compute_encoder_set_pipeline(kira_metal_compute_encoder_t *enc,
                                            const kira_metal_device_t *dev,
                                            kira_metal_handle_t compute_pso_handle);

/*
 * Bind a compute MTLBuffer at slot index with byte offset on an active compute encoder.
 * requires:   enc != NULL, dev != NULL, !enc->ended, index < KIRA_METAL_MAX_BUFFERS.
 * ensures:    bounds-checks buf_handle and offset < byte_length, then records SET_COMPUTE_BUF.
 * terminates: O(1)
 * effects:    mutates *enc and enc->cmd_buf->ring.
 */
int kira_metal_compute_encoder_set_buffer(kira_metal_compute_encoder_t *enc,
                                          const kira_metal_device_t *dev,
                                          kira_metal_handle_t buf_handle,
                                          uint64_t offset,
                                          uint32_t index);

/*
 * Dispatch compute threadgroups with bounds-checked dimensions <= 1024 invocations.
 * requires:   enc != NULL, dev != NULL, !enc->ended, enc->bound_pso != KIRA_METAL_INVALID_HANDLE.
 * ensures:    verifies non-zero grid/threadgroup dims and tg_x*tg_y*tg_z <= 1024 without overflow.
 * terminates: O(1)
 * effects:    mutates *enc and enc->cmd_buf->ring.
 */
int kira_metal_compute_encoder_dispatch(kira_metal_compute_encoder_t *enc,
                                        const kira_metal_device_t *dev,
                                        uint32_t grid_x,
                                        uint32_t grid_y,
                                        uint32_t grid_z,
                                        uint32_t tg_x,
                                        uint32_t tg_y,
                                        uint32_t tg_z);
/*
 * End an MTLComputeCommandEncoder on its owning MTLCommandBuffer.
 * requires:   enc != NULL, enc->cmd_buf != NULL, !enc->ended.
 * ensures:    records END_COMPUTE packet and clears active_encoder on cmd_buf.
 * terminates: O(1)
 * effects:    mutates *enc and *enc->cmd_buf.
 */
int kira_metal_compute_encoder_end(kira_metal_compute_encoder_t *enc);

/*
 * Commit and submit an MTLCommandBuffer to its MTLCommandQueue, draining its ring buffer.
 * requires:   dev != NULL, cmd_buf != NULL.
 * ensures:    rejects open encoders, drains all packets, advances queue submit_seq & completed_seq.
 * terminates: O(cmd_buf->ring.count)
 * effects:    mutates *dev and *cmd_buf.
 */
int kira_metal_cmd_queue_submit(kira_metal_device_t *dev,
                                kira_metal_cmd_buffer_t *cmd_buf);

/*
 * Self-test for Module F Metal-to-Vulkan runtime translation layer.
 * requires:   none
 * ensures:    returns 0 iff device, resource tables, IR validation, encoders, and >4 MiB ring pass.
 * terminates: bounded
 * effects:    allocates and frees temporary 2 MiB hugepage device/ring buffers.
 */
int kira_metal_vk_runtime_selftest(void);

/* MSL (Metal Shading Language) IR validation report & 0-float cost score */
typedef struct {
    bool     valid;
    bool     has_vertex_entry;
    bool     has_fragment_entry;
    bool     has_kernel_entry;
    uint32_t buffer_binding_mask;
    uint32_t texture_binding_mask[4];
    uint32_t sampler_binding_mask;
    uint32_t barrier_count;
    uint32_t alu_cost_score;
    uint32_t mem_cost_score;
    uint8_t  int8_risk_score; /* 0..127, integer-only */
} kira_metal_msl_report_t;

/*
 * Validate MSL shader source IR and compute integer-only 0-float cost/risk scores.
 * requires:   msl_src != NULL, msl_len > 0, out_report != NULL.
 * ensures:    rejects embedded NULs, non-printable control chars, and out-of-range
 *             [[buffer(N)]]/[[texture(N)]]/[[sampler(N)]] indices; zeroes *out_report on error.
 * terminates: O(msl_len)
 * effects:    writes *out_report only.
 */
int kira_metal_msl_validate_and_score(const char *msl_src,
                                      size_t msl_len,
                                      kira_metal_msl_report_t *out_report);

/*
 * Integer-only 0-float pipeline cost and INT8 risk scorer.
 * requires:   layout != NULL, out_cost != NULL, out_int8_risk != NULL.
 * ensures:    computes deterministic integer cost score and INT8 [0..127] risk score
 *             with zero floating-point operations.
 * terminates: O(layout->binding_count)
 * effects:    writes *out_cost and *out_int8_risk only.
 */
int kira_metal_vk_score_pipeline_cost(const kira_metal_vk_layout_t *layout,
                                      uint32_t tg_invocations,
                                      uint32_t push_constant_bytes,
                                      uint32_t *out_cost,
                                      uint8_t *out_int8_risk);

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_metal_cmd_packet_t) == 64U,
               "kira_metal_cmd_packet_t must be 64 bytes");
_Static_assert(sizeof(kira_metal_device_t) < 65536U,
               "kira_metal_device_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_cmd_queue_t) < 65536U,
               "kira_metal_cmd_queue_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_vk_trans_table_t) < 65536U,
               "kira_metal_vk_trans_table_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_vk_arena_t) < 65536U,
               "kira_metal_vk_arena_t must be < 64 KiB");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KIRA_METAL_VK_H */
