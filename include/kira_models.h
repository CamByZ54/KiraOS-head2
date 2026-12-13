#ifndef KIRA_MODELS_H
#define KIRA_MODELS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_MODELS_MAX          64
#define KIRA_MODELS_NAME_MAX     128
#define KIRA_MODELS_PATH_MAX     512
#define KIRA_MODELS_DEFAULT_CTX  4096u

#define KIRA_GGUF_HEADER_SIZE    24u
#define KIRA_GGUF_VERSION_2      2u
#define KIRA_GGUF_VERSION_3      3u
#define KIRA_MODELS_MAX_GGUF_TENSORS    1000000ULL
#define KIRA_MODELS_MAX_GGUF_KV         1000000ULL

/* Supported GGUF quantization profiles inferred from model filenames. */
typedef enum {
    KIRA_QUANT_UNKNOWN = 0,
    KIRA_QUANT_Q4_K_M  = 1,
    KIRA_QUANT_Q5_K_M  = 2,
    KIRA_QUANT_Q8_0    = 3,
    KIRA_QUANT_F16     = 4
} kira_quant_t;

/* Parsed little-endian GGUF binary header (v2 / v3). */
typedef struct {
    char     magic[4];     /* Must be "GGUF" */
    uint32_t version;      /* Must be 2 or 3 */
    uint64_t tensor_count; /* Number of tensors in file (1..KIRA_MODELS_MAX_GGUF_TENSORS) */
    uint64_t kv_count;     /* Number of metadata key-value pairs (<= KIRA_MODELS_MAX_GGUF_KV) */
} kira_gguf_header_t;

/* Estimated runtime host RAM and GPU VRAM footprint in megabytes (MiB). */
typedef struct {
    uint64_t weights_mb;          /* Model weights footprint */
    uint64_t kv_cache_mb;         /* KV-cache footprint for target ctx_len */
    uint64_t runtime_overhead_mb; /* Graph, scratchpad & backend overhead */
    uint64_t total_ram_mb;        /* Total host RAM required */
    uint64_t vram_full_offload_mb;/* VRAM required for full GPU offload */
    uint32_t ctx_len;             /* Context length used for estimation */
} kira_mem_estimate_t;

/* Registry entry for a single validated GGUF model. */
typedef struct {
    char                name[KIRA_MODELS_NAME_MAX];
    char                path[KIRA_MODELS_PATH_MAX];
    uint32_t            gguf_version;
    uint64_t            tensor_count;
    uint64_t            kv_count;
    uint64_t            file_size_bytes;
    kira_quant_t        quant;
    double              est_params_b;
    kira_mem_estimate_t mem;
    bool                valid;
} kira_model_info_t;

/* Bounded local GGUF model registry. */
typedef struct {
    kira_model_info_t models[KIRA_MODELS_MAX];
    size_t            count;
    size_t            scanned_files;
    size_t            rejected_files;
    uint32_t          default_ctx_len;
} kira_model_registry_t;

/* Initializes a model registry. If default_ctx_len is 0, KIRA_MODELS_DEFAULT_CTX is used. */
void kira_models_init(kira_model_registry_t *reg, uint32_t default_ctx_len);

/* Infers quantization type case-insensitively from a filename or path. */
kira_quant_t kira_models_infer_quant(const char *filename);

/* Returns canonical string label for a quantization type (e.g. "Q4_K_M"). */
const char *kira_models_quant_str(kira_quant_t quant);

/* Returns effective bits-per-weight (BPW) for a quantization type. */
double kira_models_quant_bpw(kira_quant_t quant);

/* Parses and validates a raw GGUF header buffer (minimum 24 bytes).
 * Validates magic ("GGUF"), version (2 or 3), tensor_count (1..KIRA_MODELS_MAX_GGUF_TENSORS),
 * and kv_count (<= KIRA_MODELS_MAX_GGUF_KV).
 * Returns 0 on success, negative error code on failure. */
int kira_models_parse_gguf_header(const uint8_t *buf,
                                  size_t len,
                                  kira_gguf_header_t *out);

/* Estimates runtime RAM, KV-cache, and full-offload VRAM footprint in MB.
 * Uses overflow-safe saturating arithmetic.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_models_estimate_memory(uint64_t file_size_bytes,
                                kira_quant_t quant,
                                uint32_t ctx_len,
                                uint64_t tensor_count,
                                kira_mem_estimate_t *out);

/* Validates a GGUF tensor mmap extent and mlock byte budget without overflow.
 * Rejects zero-length tensors, uint64_t offset+nbytes wraparound, extents
 * exceeding file_size (blocking SIGBUS/OOB on truncated GGUFs), and mlock
 * requests exceeding mlock_budget_bytes.
 * Returns 0 on success, negative error code on failure. */
int kira_models_validate_mmap_extent(uint64_t file_size,
                                     uint64_t tensor_offset,
                                     uint64_t tensor_nbytes,
                                     uint64_t mlock_req_bytes,
                                     uint64_t mlock_budget_bytes);

/* Inspects a single .gguf file on disk, validates its GGUF header, infers
 * quantization, and computes runtime memory estimates.
 * Rejects symlinks, non-regular files, and paths with control characters.
 * Returns 0 on valid GGUF model, negative error code otherwise. */
int kira_models_inspect_file(const char *path,
                             uint32_t ctx_len,
                             kira_model_info_t *out);

/* Scans a directory for .gguf files, validates each file, and populates reg.
 * Invalid .gguf files (including symlinks, FIFOs, and control-char names) are
 * skipped and counted in reg->rejected_files.
 * Non-.gguf files and subdirectories are ignored.
 * Returns number of valid models added (>= 0), or -1 if dir_path cannot be opened. */
int kira_models_scan_dir(kira_model_registry_t *reg, const char *dir_path);

/* Selects the best fitting valid model whose total_ram_mb <= available_ram_mb.
 * Prefers highest runtime capacity/quality within budget.
 * Returns NULL if no model fits or registry is empty. */
const kira_model_info_t *kira_models_select_best(const kira_model_registry_t *reg,
                                                 uint64_t available_ram_mb);

/* Selects the best fitting valid model within both host RAM and VRAM budgets.
 * Returns NULL if no model fits or registry is empty. */
const kira_model_info_t *kira_models_select_best_vram(const kira_model_registry_t *reg,
                                                      uint64_t available_ram_mb,
                                                      uint64_t available_vram_mb);

/* Looks up a registered model by exact filename, or NULL if not found. */
const kira_model_info_t *kira_models_find_by_name(const kira_model_registry_t *reg,
                                                  const char *name);

#endif /* KIRA_MODELS_H */
