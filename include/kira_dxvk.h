#ifndef KIRA_DXVK_H
#define KIRA_DXVK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================== */
/* Constants & Limits                                                         */
/* ========================================================================== */

#define KIRA_DXVK_VERSION_STR              "2.3.0"

/* DXVK binary state-cache format constants */
#define KIRA_DXVK_CACHE_MAGIC_0            'D'
#define KIRA_DXVK_CACHE_MAGIC_1            'X'
#define KIRA_DXVK_CACHE_MAGIC_2            'V'
#define KIRA_DXVK_CACHE_MAGIC_3            'K'
#define KIRA_DXVK_CACHE_HEADER_SIZE        12U  /* 4B magic + 4B version + 4B entry_size */
#define KIRA_DXVK_ENTRY_HEADER_SIZE        28U  /* 1B stage + 1B flags + 2B rsv + 4B len + 20B sha1 */
#define KIRA_DXVK_CACHE_VERSION_DEFAULT    8U
#define KIRA_DXVK_CACHE_MAX_ENTRY_HDR_SIZE 256U
#define KIRA_DXVK_SHA1_DIGEST_SIZE         20U
#define KIRA_DXVK_SHA1_HEX_SIZE            41U
#define KIRA_DXVK_QUARANTINE_PATH_MAX      256U
#define KIRA_DXVK_CACHE_MAX_FILE_BYTES     (64U * 1024U * 1024U)
#define KIRA_DXVK_MAX_CACHE_BYTES          (2ULL * 1024ULL * 1024ULL * 1024ULL)

/* Pipeline stage mask bits (DXVK / VKD3D-Proton) */
#define KIRA_DXVK_STAGE_VS                 (1U << 0)
#define KIRA_DXVK_STAGE_TCS                (1U << 1)
#define KIRA_DXVK_STAGE_TES                (1U << 2)
#define KIRA_DXVK_STAGE_GS                 (1U << 3)
#define KIRA_DXVK_STAGE_FS                 (1U << 4)
#define KIRA_DXVK_STAGE_CS                 (1U << 5)
#define KIRA_DXVK_STAGE_MESH               (1U << 6)
#define KIRA_DXVK_STAGE_TASK               (1U << 7)

/* dxvk.conf limits */
#define KIRA_DXVK_CONF_MAX_ENTRIES         64U
#define KIRA_DXVK_CONF_KEY_MAX             64U
#define KIRA_DXVK_CONF_VAL_MAX             128U
#define KIRA_DXVK_FEATURE_LEVEL_MAX        16U

/* ========================================================================== */
/* Status Codes                                                               */
/* ========================================================================== */

typedef enum {
    KIRA_DXVK_OK                   =  0,
    KIRA_DXVK_ERR_INVALID_ARG      = -1,
    KIRA_DXVK_ERR_TRUNCATED        = -2,
    KIRA_DXVK_ERR_BAD_MAGIC        = -3,
    KIRA_DXVK_ERR_INVALID_HEADER   = -4,
    KIRA_DXVK_ERR_HASH_MISMATCH    = -5,
    KIRA_DXVK_ERR_BUFFER_TOO_SMALL = -6,
    KIRA_DXVK_ERR_PARSE            = -7,
    KIRA_DXVK_ERR_TABLE_FULL       = -8,
    KIRA_DXVK_ERR_INVALID_VALUE    = -9,
    KIRA_DXVK_ERR_IO               = -10
} kira_dxvk_status_t;

/* ========================================================================== */
/* Binary State-Cache Types                                                   */
/* ========================================================================== */

typedef struct {
    char     magic[4];
    uint32_t version;
    uint32_t entry_size;
} kira_dxvk_cache_header_t;

typedef struct {
    uint8_t  stage_mask;
    uint8_t  flags;
    uint16_t reserved;
    uint32_t data_size;
    uint8_t  sha1[KIRA_DXVK_SHA1_DIGEST_SIZE];
} kira_dxvk_cache_entry_header_t;

typedef struct {
    kira_dxvk_cache_header_t header;
    uint32_t                 pipeline_entry_count;
    uint32_t                 graphics_pipeline_count;
    uint32_t                 compute_pipeline_count;
    uint32_t                 verified_entry_count;
    uint32_t                 failed_entry_index;
    size_t                   total_payload_bytes;
    size_t                   total_file_bytes;
    bool                     hashes_verified;
    uint8_t                  first_entry_sha1[KIRA_DXVK_SHA1_DIGEST_SIZE];
} kira_dxvk_cache_report_t;

typedef struct {
    bool               valid;
    bool               quarantined;
    uint32_t           entries_checked;
    size_t             corrupt_offset;
    kira_dxvk_status_t status;
    char               quarantine_path[KIRA_DXVK_QUARANTINE_PATH_MAX];
} kira_dxvk_preflight_t;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    uint32_t version;
    uint32_t entry_size;
    uint32_t entry_count;
} kira_dxvk_cache_builder_t;

/* ========================================================================== */
/* dxvk.conf Override Manager Types                                           */
/* ========================================================================== */

typedef enum {
    KIRA_DXVK_TRISTATE_AUTO  = 0,
    KIRA_DXVK_TRISTATE_FALSE = 1,
    KIRA_DXVK_TRISTATE_TRUE  = 2
} kira_dxvk_tristate_t;

typedef struct {
    char key[KIRA_DXVK_CONF_KEY_MAX];
    char value[KIRA_DXVK_CONF_VAL_MAX];
} kira_dxvk_conf_entry_t;

typedef struct {
    /* Typed well-known AAA gaming overrides */
    bool                 has_max_frame_rate;
    int32_t              max_frame_rate;                               /* dxgi.maxFrameRate                  */

    bool                 has_sync_interval;
    int32_t              sync_interval;                                /* dxgi.syncInterval                  */

    bool                 has_enable_async;
    bool                 enable_async;                                 /* dxvk.enableAsync                   */

    bool                 has_max_feature_level;
    char                 max_feature_level[KIRA_DXVK_FEATURE_LEVEL_MAX]; /* d3d11.maxFeatureLevel            */

    bool                 has_num_compiler_threads;
    int32_t              num_compiler_threads;                         /* dxvk.numCompilerThreads            */

    /* Modern DXVK 2.x overrides */
    bool                 has_enable_graphics_pipeline_library;
    kira_dxvk_tristate_t enable_graphics_pipeline_library;             /* dxvk.enableGraphicsPipelineLibrary */

    bool                 has_tear_free;
    kira_dxvk_tristate_t tear_free;                                    /* dxgi.tearFree                      */

    bool                 has_enable_hdr;
    bool                 enable_hdr;                                   /* dxgi.enableHDR                     */

    /* Shader cache budget cap (<= KIRA_DXVK_MAX_CACHE_BYTES) */
    bool                 has_max_cache_bytes;
    uint64_t             max_cache_bytes;                              /* dxvk.maxCacheBytes / vkd3d.maxCacheBytes */

    /* Full ordered key-value table (includes typed + custom keys) */
    kira_dxvk_conf_entry_t entries[KIRA_DXVK_CONF_MAX_ENTRIES];
    size_t                 entry_count;
    size_t                 error_line;
} kira_dxvk_conf_t;

/* ========================================================================== */
/* Cryptographic SHA-1 Utilities                                              */
/* ========================================================================== */

/* Compute RFC 3174 SHA-1 digest over [data, data + len). */
/*
 * Contract: kira_dxvk_sha1 / kira_dxvk_sha1_to_hex / cache_header_* / cache_inspect / preflight / builder
 *   requires:   non-NULL buffer/struct/path pointers; output capacities sufficient for target format.
 *   ensures:    bounds-checked DXVK cache header/entry parsing, SHA-1 verification, streaming preflight
 *               with O_NOFOLLOW, and overflow-safe builder mutations.
 *   terminates: bounded by buf_len / file size (<= KIRA_DXVK_MAX_CACHE_BYTES).
 *   effects:    mutates output structs/buffers (preflight_file reads filesystem).
 */
kira_dxvk_status_t kira_dxvk_sha1(const uint8_t *data,
                                  size_t len,
                                  uint8_t out_hash[KIRA_DXVK_SHA1_DIGEST_SIZE]);

/* Format a 20-byte SHA-1 digest as lowercase 40-char NUL-terminated hex. */
kira_dxvk_status_t kira_dxvk_sha1_to_hex(const uint8_t hash[KIRA_DXVK_SHA1_DIGEST_SIZE],
                                         char out_hex[KIRA_DXVK_SHA1_HEX_SIZE]);

/* ========================================================================== */
/* DXVK / VKD3D-Proton State-Cache Header & Stream API                        */
/* ========================================================================== */

/* Parse and validate a 12-byte DXVK binary state-cache header. */
kira_dxvk_status_t kira_dxvk_cache_header_parse(const uint8_t *buf,
                                                size_t len,
                                                kira_dxvk_cache_header_t *out_hdr);

/* Serialize a 12-byte DXVK binary state-cache header into out_buf. */
kira_dxvk_status_t kira_dxvk_cache_header_build(const kira_dxvk_cache_header_t *hdr,
                                                uint8_t *out_buf,
                                                size_t out_cap,
                                                size_t *out_written);

/* Inspect a complete DXVK state-cache blob, counting pipeline entries,
 * rejecting any truncation or overflow, and optionally verifying every
 * entry's 20-byte SHA-1 hash. */
/*
 * Contract: kira_dxvk_cache_inspect
 *   requires:   buf != NULL && out_report != NULL.
 *   ensures:    counts pipeline entries, rejects truncation/overflow, and verifies SHA-1 if requested.
 *   terminates: bounded by len.
 *   effects:    mutates *out_report.
 */
kira_dxvk_status_t kira_dxvk_cache_inspect(const uint8_t *buf,
                                           size_t len,
                                           bool verify_hashes,
                                           kira_dxvk_cache_report_t *out_report);

/*
 * Contract: kira_dxvk_cache_preflight_file
 *   requires:   cache_path != NULL && out != NULL.
 *   ensures:    opens cache_path with O_NOFOLLOW, validates header/entries, and optionally quarantines on error.
 *   terminates: bounded by file size (<= KIRA_DXVK_CACHE_MAX_FILE_BYTES).
 *   effects:    reads filesystem, may rename corrupt file, mutates *out.
 */
kira_dxvk_status_t kira_dxvk_cache_preflight_file(const char *cache_path,
                                                  bool verify_hashes,
                                                  bool quarantine_on_error,
                                                  kira_dxvk_preflight_t *out);

/*
 * Contract: kira_dxvk_cache_builder_init
 *   requires:   builder != NULL && buf != NULL && cap >= KIRA_DXVK_CACHE_HEADER_SIZE.
 *   ensures:    writes 12-byte DXVK header and initializes builder state.
 *   terminates: O(1).
 *   effects:    mutates *builder and buf[0..11].
 */
kira_dxvk_status_t kira_dxvk_cache_builder_init(kira_dxvk_cache_builder_t *builder,
                                                uint8_t *buf,
                                                size_t cap,
                                                uint32_t version,
                                                uint32_t entry_size);

/*
 * Contract: kira_dxvk_cache_builder_add_entry
 *   requires:   builder != NULL && (payload != NULL || payload_len == 0).
 *   ensures:    bounds-checks remaining capacity, writes entry header + SHA-1 + payload, updates builder->len.
 *   terminates: bounded by payload_len.
 *   effects:    mutates *builder, builder->buf, and out_sha1 (if non-NULL).
 */
kira_dxvk_status_t kira_dxvk_cache_builder_add_entry(kira_dxvk_cache_builder_t *builder,
                                                     uint8_t stage_mask,
                                                     uint8_t flags,
                                                     const uint8_t *payload,
                                                     size_t payload_len,
                                                     uint8_t out_sha1[KIRA_DXVK_SHA1_DIGEST_SIZE]);

/* ========================================================================== */
/* dxvk.conf Parser, Serializer & Per-Game Profile Merge API                  */
/* ========================================================================== */

/* Reset a kira_dxvk_conf_t structure to empty defaults. */
/*
 * Contract: kira_dxvk_conf_*
 *   requires:   conf != NULL (plus valid key/value/text/out pointers as applicable).
 *   ensures:    bounded key-value storage (<= KIRA_DXVK_CONF_MAX_ENTRIES), NUL/control-char rejection,
 *               and overflow-safe serialization into caller buffer.
 *   terminates: bounded by text_len and KIRA_DXVK_CONF_MAX_ENTRIES.
 *   effects:    mutates *conf or *out_len / *buf.
 */
void kira_dxvk_conf_init(kira_dxvk_conf_t *conf);

/* Parse dxvk.conf text (ignoring '#' comments and surrounding whitespace). */
kira_dxvk_status_t kira_dxvk_conf_parse(const char *text,
                                        size_t text_len,
                                        kira_dxvk_conf_t *out_conf);

/* Set or update a single key-value pair and synchronize typed fields. */
kira_dxvk_status_t kira_dxvk_conf_set(kira_dxvk_conf_t *conf,
                                      const char *key,
                                      const char *value);

/* Look up a key's string value, or NULL if not present. */
const char *kira_dxvk_conf_get(const kira_dxvk_conf_t *conf, const char *key);

/* Merge a per-game override profile on top of a base configuration.
 * Safe when out_merged aliases base or override_profile. */
kira_dxvk_status_t kira_dxvk_conf_merge(const kira_dxvk_conf_t *base,
                                        const kira_dxvk_conf_t *override_profile,
                                        kira_dxvk_conf_t *out_merged);

/*
 * Contract: kira_dxvk_conf_serialize
 *   requires:   conf != NULL && (out_buf != NULL || out_cap == 0).
 *   ensures:    writes canonical 'key = value\n' lines within out_cap without overflow.
 *   terminates: bounded by conf->entry_count (<= KIRA_DXVK_CONF_MAX_ENTRIES).
 *   effects:    mutates out_buf and *out_len (if non-NULL).
 */
kira_dxvk_status_t kira_dxvk_conf_serialize(const kira_dxvk_conf_t *conf,
                                            char *out_buf,
                                            size_t out_cap,
                                            size_t *out_len);

/* ========================================================================== */
/* Shader/VKD3D Env Hygiene & Cache Budget Validation API                     */
/* ========================================================================== */

/* Validate a DXVK/VKD3D path or HUD string, rejecting control characters,
 * newlines, and shell metacharacters (';', '|', '&', '$', '`'). */
/*
 * Contract: kira_dxvk_validate_env_str / kira_dxvk_validate_cache_budget / kira_dxvk_build_launch_env
 *   requires:   cache_dir != NULL && out_env != NULL (for build_launch_env).
 *   ensures:    rejects '..' traversal, control chars, shell metacharacters, and excessive cache budgets.
 *   terminates: bounded by string length (<= KIRA_DXVK_ENV_STR_MAX).
 *   effects:    mutates *out_env on success.
 */
kira_dxvk_status_t kira_dxvk_validate_env_str(const char *s);

/* Validate a shader cache budget in bytes against KIRA_DXVK_MAX_CACHE_BYTES (2 GiB). */
kira_dxvk_status_t kira_dxvk_validate_cache_budget(uint64_t budget_bytes);

/* Build newline-separated Proton / DXVK / VKD3D-Proton launch environment
 * KEY=VALUE lines into out_buf. Rejects NULL, empty, '..', and control or
 * shell metacharacters in cache_dir. Returns 0 on success, -1 on invalid
 * input or insufficient buffer capacity. */
int kira_dxvk_build_launch_env(const char *cache_dir,
                               int enable_dxr11,
                               int enable_ntsync,
                               char *out_buf,
                               size_t out_cap);

/* ========================================================================== */
/* Linux 6.12+ Gaming Sync Mode & Shader-Cache Hardening API                */
/* ========================================================================== */

#define KIRA_DXVK_ESYNC_MIN_NOFILE         524288U

typedef enum kira_dxvk_sync_mode_t {
    KIRA_DXVK_SYNC_NONE   = 0,
    KIRA_DXVK_SYNC_ESYNC  = 1,
    KIRA_DXVK_SYNC_FSYNC  = 2,
    KIRA_DXVK_SYNC_NTSYNC = 3
} kira_dxvk_sync_mode_t;

/* Select the preferred Linux gaming synchronization primitive:
 * NTSYNC (/dev/ntsync) > FSYNC (futex_waitv) > ESYNC (nofile >= 524288) > NONE. */
/*
 * Contract: kira_dxvk_detect_sync_mode / validate_cache_dir / sync_mode_name / status_str / validate_compat
 *   requires:   dir != NULL for validate_cache_dir; req != NULL for validate_compat.
 *   ensures:    validates cache directory against '..' traversal and control/shell chars; pure helpers.
 *   terminates: O(1) / bounded by path length (<= 255).
 *   effects:    none (pure).
 */
kira_dxvk_sync_mode_t kira_dxvk_detect_sync_mode(bool has_ntsync_dev,
                                                 bool has_futex_waitv,
                                                 uint32_t nofile_limit);

/* Validate a shader-cache directory path. Rejects NULL, empty, relative paths,
 * '..', '/tmp' (preventing world-writable shader-cache symlink attacks), and
 * control or shell metacharacters. Returns 0 on success, -1 on rejection. */
int kira_dxvk_validate_cache_dir(const char *dir);

/* Human-readable string for a kira_dxvk_sync_mode_t value. */
const char *kira_dxvk_sync_mode_name(kira_dxvk_sync_mode_t m);

/* Human-readable string for a kira_dxvk_status_t code. */
const char *kira_dxvk_status_str(kira_dxvk_status_t status);

/* ========================================================================== */
/* DX11/DX12-to-Vulkan Capability & Shader-Cache Budget Guard                 */
/* ========================================================================== */

#define KIRA_DXVK_VK_MIN_MAJOR             1U
#define KIRA_DXVK_VK_MIN_MINOR             3U
#define KIRA_DXVK_CAP_DESCRIPTOR_INDEXING  (1U << 0)
#define KIRA_DXVK_CAP_TIMELINE_SEMAPHORE   (1U << 1)
#define KIRA_DXVK_CAP_DX12_REQUIRED        (KIRA_DXVK_CAP_DESCRIPTOR_INDEXING | KIRA_DXVK_CAP_TIMELINE_SEMAPHORE)

typedef enum {
    KIRA_DXVK_API_D3D11 = 11,
    KIRA_DXVK_API_D3D12 = 12
} kira_dxvk_api_t;

typedef struct {
    kira_dxvk_api_t api;
    uint32_t        vulkan_major;
    uint32_t        vulkan_minor;
    uint32_t        vk_caps;
    uint64_t        pipeline_cache_bytes;
    uint64_t        pipeline_cache_budget_bytes;
} kira_dxvk_compat_req_t;

/*
 * Contract: kira_dxvk_validate_compat
 *   requires:   req != NULL.
 *   ensures:    validates Vulkan 1.3+ and DX12 required extensions and pipeline cache budget.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_dxvk_status_t kira_dxvk_validate_compat(const kira_dxvk_compat_req_t *req);

/*
 * Contract: kira_dxvk_compat_selftest
 *   requires:   none.
 *   ensures:    exercises DX11/DX12 Vulkan capability and cache budget checks; returns 0 on pass.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int kira_dxvk_compat_selftest(void);

/* ========================================================================== */
/* Order-Independent PSO Key & HugePage-Backed Generation-Tagged State Table  */
/* ========================================================================== */

#define KIRA_DXVK_STATE_SLOTS_DEFAULT      16384U /* >= 2 MiB arena -> 2 MiB MADV_HUGEPAGE */
#define KIRA_DXVK_STATE_SLOTS              128U   /* Minimum / selftest slot count         */
#define KIRA_DXVK_HANDLE_VALID             (1U << 0)
#define KIRA_DXVK_HANDLE_DESTROY           (1U << 1)

typedef struct {
    uint64_t stage_hashes[8];
    uint32_t stage_mask;
    uint32_t state_count;
    uint64_t render_state_xor;
    uint64_t render_state_sum;
    uint64_t render_state_prod;
    uint32_t layout_crc32c;
    uint64_t digest_lo;
    uint64_t digest_hi;
    bool     finalized;
} kira_dxvk_pso_key_t;

typedef struct {
    uint32_t index;
    uint32_t generation;
} kira_dxvk_state_handle_t;

typedef struct {
    uint32_t            generation;
    uint32_t            flags;
    kira_dxvk_pso_key_t pso_key;
} kira_dxvk_state_slot_t;

typedef struct {
    kira_dxvk_state_slot_t *slots;
    uint32_t                capacity;
    uint32_t                active_count;
    kira_huge_buf_t         arena;
} kira_dxvk_state_table_t;

_Static_assert(sizeof(kira_dxvk_state_table_t) <= 256U,
               "kira_dxvk_state_table_t must stay compact; slots live in HugePage arena");
_Static_assert(sizeof(kira_dxvk_conf_t) < 65536U,
               "kira_dxvk_conf_t must stay below 64 KiB stack threshold");

/*
 * Contract: kira_dxvk_pso_key_init / add_stage / add_state / set_layout / finalize / equal
 *   requires:   non-NULL key pointers; stage_bit is a single-bit mask in [0..7] for add_stage;
 *               spirv_sha1 != NULL (20 bytes) for add_stage.
 *   ensures:    computes order-independent 128-bit PSO digest and validates finalized equality.
 *   terminates: O(1) / bounded by 8 stages and 20 SHA-1 bytes.
 *   effects:    mutates *key (equal is pure).
 */
void kira_dxvk_pso_key_init(kira_dxvk_pso_key_t *key);
kira_dxvk_status_t kira_dxvk_pso_key_add_stage(
    kira_dxvk_pso_key_t *key,
    uint8_t stage_bit,
    const uint8_t spirv_sha1[KIRA_DXVK_SHA1_DIGEST_SIZE]);
kira_dxvk_status_t kira_dxvk_pso_key_add_state(kira_dxvk_pso_key_t *key,
                                               uint32_t state_tag,
                                               uint32_t state_val);
void kira_dxvk_pso_key_set_layout(kira_dxvk_pso_key_t *key, uint32_t layout_crc);
void kira_dxvk_pso_key_finalize(kira_dxvk_pso_key_t *key);
bool kira_dxvk_pso_key_equal(const kira_dxvk_pso_key_t *a,
                             const kira_dxvk_pso_key_t *b);

/*
 * Contract: kira_dxvk_state_table_init / destroy / create / lookup / lookup_by_key / state_destroy
 *   requires:   tbl != NULL; capacity <= KIRA_DXVK_MAX_CACHE_BYTES / sizeof(kira_dxvk_state_slot_t)
 *               (capacity == 0 defaults to KIRA_DXVK_STATE_SLOTS_DEFAULT).
 *   ensures:    backs slot array with 2 MiB MADV_HUGEPAGE arena (no 4 MiB cap), enforces
 *               generation-tagged handles against ABA/stale access, and fails closed on invalid args.
 *   terminates: bounded by tbl->capacity.
 *   effects:    allocates/frees HugePage arena and mutates *tbl / *out_handle / *out_key.
 */
kira_dxvk_status_t kira_dxvk_state_table_init(kira_dxvk_state_table_t *tbl,
                                              uint32_t capacity);
void kira_dxvk_state_table_destroy(kira_dxvk_state_table_t *tbl);
kira_dxvk_status_t kira_dxvk_state_create(kira_dxvk_state_table_t *tbl,
                                          const kira_dxvk_pso_key_t *key,
                                          kira_dxvk_state_handle_t *out_handle);
bool kira_dxvk_state_lookup(const kira_dxvk_state_table_t *tbl,
                            kira_dxvk_state_handle_t handle,
                            kira_dxvk_pso_key_t *out_key);
bool kira_dxvk_state_lookup_by_key(const kira_dxvk_state_table_t *tbl,
                                   const kira_dxvk_pso_key_t *key,
                                   kira_dxvk_state_handle_t *out_handle);
kira_dxvk_status_t kira_dxvk_state_destroy(kira_dxvk_state_table_t *tbl,
                                           kira_dxvk_state_handle_t handle);

/*
 * Contract: kira_dxvk_state_table_load_cache
 *   requires:   tbl != NULL (initialized), buf != NULL, len <= KIRA_DXVK_MAX_CACHE_BYTES.
 *   ensures:    validates DXVK binary cache stream (header, bounds, optional SHA-1) and hydrates
 *               non-duplicate finalized PSO keys into *tbl; fails closed on malformed/truncated input.
 *   terminates: bounded by len and tbl->capacity.
 *   effects:    mutates *tbl and optional *out_loaded.
 */
kira_dxvk_status_t kira_dxvk_state_table_load_cache(kira_dxvk_state_table_t *tbl,
                                                    const uint8_t *buf,
                                                    size_t len,
                                                    bool verify_hashes,
                                                    uint32_t *out_loaded);

/*
 * Contract: kira_dxvk_cache_arena_init / kira_dxvk_cache_arena_destroy
 *   requires:   out_arena != NULL, out_builder != NULL,
 *               capacity_bytes in [KIRA_DXVK_CACHE_HEADER_SIZE, KIRA_DXVK_MAX_CACHE_BYTES].
 *   ensures:    allocates a 2 MiB MADV_HUGEPAGE-backed shader/state cache arena (no 4 MiB cap)
 *               and initializes *out_builder; fails closed and frees arena on any error.
 *   terminates: O(1) mmap/madvise.
 *   effects:    allocates/frees *out_arena and mutates *out_builder.
 */
kira_dxvk_status_t kira_dxvk_cache_arena_init(size_t capacity_bytes,
                                              uint32_t version,
                                              uint32_t entry_size,
                                              kira_huge_buf_t *out_arena,
                                              kira_dxvk_cache_builder_t *out_builder);
void kira_dxvk_cache_arena_destroy(kira_huge_buf_t *arena,
                                   kira_dxvk_cache_builder_t *builder);

/*
 * Contract: kira_dxvk_layer3_selftest
 *   requires:   none.
 *   ensures:    verifies incremental SHA-1, order-independent PSO key hashing,
 *               HugePage-backed state table, and cache stream hydration (0 = pass).
 *   terminates: bounded by fixed test iterations.
 *   effects:    allocates and frees HugePage-backed test arenas.
 */
int kira_dxvk_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DXVK_H */
