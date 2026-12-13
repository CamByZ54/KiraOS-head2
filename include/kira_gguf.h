#ifndef KIRA_GGUF_H
#define KIRA_GGUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS — KiraAI GGUF v2/v3 Binary Parser & Serializer
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements the little-endian GGUF v2/v3 model container format used by
 * local LLM runtimes (llama.cpp / ggml):
 *   - Header: magic "GGUF" (0x46554747), version (2 or 3), tensor_count, kv_count
 *   - Typed KV metadata entries (UINT8..FLOAT64, BOOL, STRING, ARRAY of primitives/strings)
 *   - Tensor info table: name, n_dims (1..4), dims[4], ggml_type, offset
 *   - Alignment-aware tensor data offset calculation (default 32 bytes or general.alignment)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_GGUF_OK                   0
#define KIRA_GGUF_ERR_ARGS            -1
#define KIRA_GGUF_ERR_TRUNCATED       -2
#define KIRA_GGUF_ERR_MAGIC           -3
#define KIRA_GGUF_ERR_VERSION         -4
#define KIRA_GGUF_ERR_TYPE            -5
#define KIRA_GGUF_ERR_DIMS            -6
#define KIRA_GGUF_ERR_BOOL            -7
#define KIRA_GGUF_ERR_ALIGNMENT       -8
#define KIRA_GGUF_ERR_OVERFLOW        -9
#define KIRA_GGUF_ERR_NOMEM          -10
#define KIRA_GGUF_ERR_BUFFER_TOO_SMALL -11
#define KIRA_GGUF_ERR_LIMIT          -12
#define KIRA_GGUF_ERR_IO             -13
#define KIRA_GGUF_ERR_NOT_REGULAR    -14
#define KIRA_GGUF_ERR_MMAP           -15

/* Format constants */
#define KIRA_GGUF_MAGIC              0x46554747U /* "GGUF" little-endian */
#define KIRA_GGUF_VERSION_V2         2U
#define KIRA_GGUF_VERSION_V3         3U
#define KIRA_GGUF_DEFAULT_ALIGNMENT  32U
#define KIRA_GGUF_MAX_DIMS           4U

/* Safety limits against malformed inputs */
#define KIRA_GGUF_MAX_KVS            65536U
#define KIRA_GGUF_MAX_KV             65536ULL
#define KIRA_GGUF_MAX_TENSORS        65536ULL
#define KIRA_GGUF_MAX_ALIGNMENT      (1024U * 1024U)
#define KIRA_GGUF_MAX_STRING_LEN     (16U * 1024U * 1024U)
#define KIRA_GGUF_MAX_ARRAY_LEN      (16U * 1024U * 1024U)
#define KIRA_GGUF_MAX_MMAP_BYTES     (64ULL * 1024ULL * 1024ULL)

/* GGUF metadata value types (official GGUF spec enum values) */
typedef enum kira_gguf_val_type {
    KIRA_GGUF_TYPE_UINT8   = 0,
    KIRA_GGUF_TYPE_INT8    = 1,
    KIRA_GGUF_TYPE_UINT16  = 2,
    KIRA_GGUF_TYPE_INT16   = 3,
    KIRA_GGUF_TYPE_UINT32  = 4,
    KIRA_GGUF_TYPE_INT32   = 5,
    KIRA_GGUF_TYPE_FLOAT32 = 6,
    KIRA_GGUF_TYPE_BOOL    = 7,
    KIRA_GGUF_TYPE_STRING  = 8,
    KIRA_GGUF_TYPE_ARRAY   = 9,
    KIRA_GGUF_TYPE_UINT64  = 10,
    KIRA_GGUF_TYPE_INT64   = 11,
    KIRA_GGUF_TYPE_FLOAT64 = 12
} kira_gguf_val_type_t;

/* GGML tensor quantization / element types (official ggml_type values) */
typedef enum kira_gguf_ggml_type {
    KIRA_GGUF_GGML_TYPE_F32     = 0,
    KIRA_GGUF_GGML_TYPE_F16     = 1,
    KIRA_GGUF_GGML_TYPE_Q4_0    = 2,
    KIRA_GGUF_GGML_TYPE_Q4_1    = 3,
    KIRA_GGUF_GGML_TYPE_Q5_0    = 6,
    KIRA_GGUF_GGML_TYPE_Q5_1    = 7,
    KIRA_GGUF_GGML_TYPE_Q8_0    = 8,
    KIRA_GGUF_GGML_TYPE_Q8_1    = 9,
    KIRA_GGUF_GGML_TYPE_Q2_K    = 10,
    KIRA_GGUF_GGML_TYPE_Q3_K    = 11,
    KIRA_GGUF_GGML_TYPE_Q4_K    = 12,
    KIRA_GGUF_GGML_TYPE_Q5_K    = 13,
    KIRA_GGUF_GGML_TYPE_Q6_K    = 14,
    KIRA_GGUF_GGML_TYPE_Q8_K    = 15,
    KIRA_GGUF_GGML_TYPE_IQ2_XXS = 16,
    KIRA_GGUF_GGML_TYPE_IQ2_XS  = 17,
    KIRA_GGUF_GGML_TYPE_IQ3_XXS = 18,
    KIRA_GGUF_GGML_TYPE_IQ1_S   = 19,
    KIRA_GGUF_GGML_TYPE_IQ4_NL  = 20,
    KIRA_GGUF_GGML_TYPE_IQ3_S   = 21,
    KIRA_GGUF_GGML_TYPE_IQ2_S   = 22,
    KIRA_GGUF_GGML_TYPE_IQ4_XS  = 23,
    KIRA_GGUF_GGML_TYPE_I8      = 24,
    KIRA_GGUF_GGML_TYPE_I16     = 25,
    KIRA_GGUF_GGML_TYPE_I32     = 26,
    KIRA_GGUF_GGML_TYPE_I64     = 27,
    KIRA_GGUF_GGML_TYPE_F64     = 28,
    KIRA_GGUF_GGML_TYPE_IQ1_M   = 29,
    KIRA_GGUF_GGML_TYPE_BF16    = 30,
    KIRA_GGUF_GGML_TYPE_I2_S    = 36,
    KIRA_GGUF_GGML_TYPE_MXFP4   = 39
} kira_gguf_ggml_type_t;

/* OCP MXFP4 (ggml_type 39) constant alias & block layout */
#define KIRA_GGUF_TYPE_MXFP4        KIRA_GGUF_GGML_TYPE_MXFP4
#define KIRA_GGUF_MXFP4_BLOCK_ELEMS 32ULL
#define KIRA_GGUF_MXFP4_BLOCK_BYTES 17ULL
#define KIRA_GGUF_MXFP4_E8M0_NAN    0xFFU

/* Owned NUL-terminated string with explicit byte length */
typedef struct kira_gguf_str {
    char  *data;
    size_t len;
} kira_gguf_str_t;

/* Array metadata payload (primitives or strings) */
typedef struct kira_gguf_array {
    kira_gguf_val_type_t elem_type;
    size_t               len;
    union {
        uint8_t         *u8;
        int8_t          *i8;
        uint16_t        *u16;
        int16_t         *i16;
        uint32_t        *u32;
        int32_t         *i32;
        float           *f32;
        bool            *b;
        kira_gguf_str_t *str;
        uint64_t        *u64;
        int64_t         *i64;
        double          *f64;
        void            *raw;
    } data;
} kira_gguf_array_t;

/* Typed KV metadata entry */
typedef struct kira_gguf_kv {
    kira_gguf_str_t      key;
    kira_gguf_val_type_t type;
    union {
        uint8_t           u8;
        int8_t            i8;
        uint16_t          u16;
        int16_t           i16;
        uint32_t          u32;
        int32_t           i32;
        float             f32;
        bool              b;
        kira_gguf_str_t   str;
        kira_gguf_array_t arr;
        uint64_t          u64;
        int64_t           i64;
        double            f64;
    } val;
} kira_gguf_kv_t;

/* Tensor descriptor in the GGUF tensor info table */
typedef struct kira_gguf_tensor_info {
    kira_gguf_str_t       name;
    uint32_t              n_dims;
    uint64_t              dims[KIRA_GGUF_MAX_DIMS];
    kira_gguf_ggml_type_t type;
    uint64_t              offset; /* Byte offset relative to tensor data section */
} kira_gguf_tensor_info_t;

/* Parsed or constructed GGUF model header */
typedef struct kira_gguf_file {
    uint32_t                 version;
    uint32_t                 alignment;    /* Resolved alignment (default 32) */
    uint64_t                 header_size;  /* Unpadded byte size of header+KV+tensors */
    uint64_t                 data_offset;  /* Aligned start offset of tensor data */
    size_t                   kv_count;
    size_t                   kv_cap;
    kira_gguf_kv_t          *kvs;
    size_t                   tensor_count;
    size_t                   tensor_cap;
    kira_gguf_tensor_info_t *tensors;
} kira_gguf_file_t;

/* Core lifecycle, parser, serializer, lookup, and offset API */
int  kira_gguf_init(kira_gguf_file_t *gguf, uint32_t version);
void kira_gguf_free(kira_gguf_file_t *gguf);

int  kira_gguf_parse(const uint8_t *buf, size_t buf_len, kira_gguf_file_t *out);
int  kira_gguf_serialize(const kira_gguf_file_t *gguf,
                         uint8_t *out_buf,
                         size_t out_cap,
                         size_t *out_written);

const kira_gguf_kv_t          *kira_gguf_find_kv(const kira_gguf_file_t *gguf, const char *key);
const kira_gguf_tensor_info_t *kira_gguf_find_tensor(const kira_gguf_file_t *gguf, const char *name);

uint32_t kira_gguf_get_alignment(const kira_gguf_file_t *gguf);
uint64_t kira_gguf_calc_data_offset(const kira_gguf_file_t *gguf);

/* Builder helpers for constructing GGUF headers in memory */
int kira_gguf_add_kv_u8(kira_gguf_file_t *gguf, const char *key, uint8_t val);
int kira_gguf_add_kv_i8(kira_gguf_file_t *gguf, const char *key, int8_t val);
int kira_gguf_add_kv_u16(kira_gguf_file_t *gguf, const char *key, uint16_t val);
int kira_gguf_add_kv_i16(kira_gguf_file_t *gguf, const char *key, int16_t val);
int kira_gguf_add_kv_u32(kira_gguf_file_t *gguf, const char *key, uint32_t val);
int kira_gguf_add_kv_i32(kira_gguf_file_t *gguf, const char *key, int32_t val);
int kira_gguf_add_kv_f32(kira_gguf_file_t *gguf, const char *key, float val);
int kira_gguf_add_kv_bool(kira_gguf_file_t *gguf, const char *key, bool val);
int kira_gguf_add_kv_str(kira_gguf_file_t *gguf, const char *key, const char *val);
int kira_gguf_add_kv_u64(kira_gguf_file_t *gguf, const char *key, uint64_t val);
int kira_gguf_add_kv_i64(kira_gguf_file_t *gguf, const char *key, int64_t val);
int kira_gguf_add_kv_f64(kira_gguf_file_t *gguf, const char *key, double val);

/*
 * Adds an ARRAY metadata entry.
 * For KIRA_GGUF_TYPE_STRING, `elements` must point to `const char *const [count]`.
 * For primitive types, `elements` must point to an array of the corresponding C type.
 */
int kira_gguf_add_kv_array(kira_gguf_file_t *gguf,
                           const char *key,
                           kira_gguf_val_type_t elem_type,
                           const void *elements,
                           size_t count);

int kira_gguf_add_tensor(kira_gguf_file_t *gguf,
                         const char *name,
                         uint32_t n_dims,
                         const uint64_t *dims,
                         kira_gguf_ggml_type_t type,
                         uint64_t offset);

/* GGUF mmap / madvise loader */
typedef enum {
    KIRA_GGUF_ADVISE_SEQUENTIAL = 0,
    KIRA_GGUF_ADVISE_WILLNEED   = 1,
    KIRA_GGUF_ADVISE_DONTNEED   = 2
} kira_gguf_advise_mode_t;

typedef struct {
    int              fd;
    const uint8_t   *map_base;
    size_t           map_size;
    bool             is_mmap;
    kira_gguf_file_t meta;
} kira_gguf_mmap_t;

int  kira_gguf_open_mmap(const char *path, kira_gguf_mmap_t *out);
int  kira_gguf_open_mmap_fd(int fd, kira_gguf_mmap_t *out);
int  kira_gguf_advise_range(const kira_gguf_mmap_t *m, uint64_t data_off,
                            uint64_t len, kira_gguf_advise_mode_t mode);
void kira_gguf_close_mmap(kira_gguf_mmap_t *m);

/* Fail-Closed GGUF Tensor Histogram & Ternary I2_S Gate */
#define KIRA_GGUF_HIST_MAX_TYPES 40U

typedef struct {
    uint32_t counts[40];
    uint32_t total_tensors;
    bool     has_i2_s;
    uint64_t unsupported_mask;
} kira_gguf_tensor_hist_t;

int kira_gguf_validate_histogram(const kira_gguf_file_t *f, kira_gguf_tensor_hist_t *out);

/* OCP MXFP4 E8M0 NaN Scale Rejection & Tensor Bounds */
bool kira_gguf_mxfp4_block_valid(uint8_t e8m0_scale);
int  kira_gguf_validate_mxfp4_tensor(uint64_t ne0,
                                     uint64_t rows,
                                     uint64_t file_offset,
                                     uint64_t file_size);

/* Header Bounds & Overflow-Safe Tensor Sizing */
int  kira_gguf_validate_header_bounds(uint32_t version,
                                      uint64_t tensor_count,
                                      uint64_t kv_count,
                                      uint64_t file_size);
int  kira_gguf_checked_tensor_bytes(const uint64_t *dims,
                                    uint32_t n_dims,
                                    uint32_t elem_bytes,
                                    uint64_t *out_bytes);

/* Multi-Shard Sliding-Window GGUF Loader */
#define KIRA_GGUF_MAX_SHARDS       8U
#define KIRA_GGUF_WIN_MIN_BYTES    (64ULL * 1024ULL * 1024ULL)
#define KIRA_GGUF_WIN_MAX_BYTES    (128ULL * 1024ULL * 1024ULL)

typedef struct {
    uint64_t total_bytes;
    uint64_t window_bytes;
    uint64_t active_offset;
    uint32_t shard_count;
    uint32_t active_shard;
    bool     low_ram_madvise;
    bool     pread_fallback;
    uint32_t evict_count;
} kira_gguf_shard_win_t;

int kira_gguf_shard_win_init(kira_gguf_shard_win_t *w,
                             uint64_t total_bytes,
                             uint32_t shard_count,
                             uint64_t host_ram_mib);
int kira_gguf_shard_win_slide(kira_gguf_shard_win_t *w,
                              uint64_t tensor_offset,
                              uint64_t tensor_len,
                              bool *out_need_pread);
int kira_gguf_shard_win_selftest(void);

/* Hardened Zero-Copy GGUF Context & Monotonic Span Validator */
#define KIRA_GGUF_ZC_MAX_FILE_SIZE (1ULL << 36)

typedef struct {
    uint64_t offset;
    uint32_t length;
    uint32_t flags;
} kira_gguf_vocab_slice_t;
_Static_assert(sizeof(kira_gguf_vocab_slice_t) == 16U, "vocab slice must be 16B");

typedef struct {
    int            fd;
    bool           mmap_sealed;
    const uint8_t *map_base;
    size_t         file_size;
    uint64_t       tensor_count;
} kira_gguf_zc_ctx_t;

int  kira_gguf_zc_open_fd(int fd, size_t file_size, kira_gguf_zc_ctx_t *out);
void kira_gguf_zc_close(kira_gguf_zc_ctx_t *ctx);
int  kira_gguf_zc_validate_spans_monotonic(const uint64_t *offsets,
                                           const uint64_t *sizes,
                                           size_t count,
                                           uint64_t data_section_size);
int  kira_gguf_zc_validate_vocab_slice(const kira_gguf_zc_ctx_t *ctx,
                                       const kira_gguf_vocab_slice_t *slice);
int  kira_gguf_zc_w29_selftest(void);

/* Strict GGUF v2/v3 Header, KV & Tensor Bounds Validator */
#define KIRA_GGUF_MAX_TENSORS_STRICT 65536ULL
#define KIRA_GGUF_MAX_KV_STRICT      65536ULL

int  kira_gguf_validate_header_strict(uint32_t magic,
                                      uint32_t version,
                                      uint64_t n_tensors,
                                      uint64_t n_kv,
                                      uint64_t file_size);
int  kira_gguf_w31_selftest(void);

/* Fixed-Arena Allocator & GGUF v3 Header Validator */
#define KIRA_W47_GGUF_V3_HDR_BYTES   24U
#define KIRA_W47_GGUF_MAX_TENSORS    65536ULL
#define KIRA_W47_GGUF_MAX_KVS        65536ULL

typedef struct kira_w47_ai_arena {
    uint8_t *base;
    size_t   cap;
    size_t   used;
    size_t   peak;
    uint32_t oom_count;
} kira_w47_ai_arena_t;

typedef struct kira_w47_gguf_v3_hdr {
    uint32_t version;
    uint64_t tensor_count;
    uint64_t kv_count;
    uint32_t alignment;
} kira_w47_gguf_v3_hdr_t;

int   kira_w47_ai_arena_init(kira_w47_ai_arena_t *a, uint8_t *buf, size_t cap);
void *kira_w47_ai_arena_alloc(kira_w47_ai_arena_t *a, size_t bytes, size_t align);
void  kira_w47_ai_arena_reset(kira_w47_ai_arena_t *a);

int   kira_w47_gguf_validate_v3_hdr(const uint8_t *buf,
                                    size_t len,
                                    kira_w47_gguf_v3_hdr_t *out);
int   kira_w47_gguf_zeroalloc_selftest(void);

/* GGUF v3 Header & Tensor Bounds Hardening */
#define KIRA_GGUF_V3_HEADER_BYTES     24ULL
#define KIRA_GGUF_V3_MIN_ALIGNMENT    16U
#define KIRA_GGUF_V3_MAX_ALIGNMENT    65536U
#define KIRA_GGUF_V3_MIN_KV_BYTES     13ULL
#define KIRA_GGUF_V3_MIN_TENSOR_BYTES 32ULL

int kira_gguf_v3_validate_header_bounds(uint32_t magic,
                                        uint32_t version,
                                        uint64_t tensor_count,
                                        uint64_t kv_count,
                                        uint32_t alignment,
                                        uint64_t file_size);
int kira_gguf_v3_bounds_selftest(void);

/* Diagnostic / string helpers */
const char *kira_gguf_val_type_name(kira_gguf_val_type_t type);
const char *kira_gguf_ggml_type_name(kira_gguf_ggml_type_t type);
const char *kira_gguf_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GGUF_H */
