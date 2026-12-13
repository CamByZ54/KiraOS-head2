#define _POSIX_C_SOURCE 200809L

#include "kira_models.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_MIB_BYTES (1024ULL * 1024ULL)

static uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static uint64_t sat_mul_u64(uint64_t a, uint64_t b) {
    if (a == 0ULL || b == 0ULL) {
        return 0ULL;
    }
    if (a > UINT64_MAX / b) {
        return UINT64_MAX;
    }
    return a * b;
}

static uint64_t sat_double_to_u64(double v) {
    if (!(v == v) || v <= 0.0) {
        return 0ULL;
    }
    /* 2^64 is exactly representable in IEEE-754 double; any value >= 2^64
     * (including +Inf) would invoke UB if cast directly to uint64_t. */
    if (v >= 18446744073709551616.0) {
        return UINT64_MAX;
    }
    return (uint64_t)v;
}

static bool has_control_chars(const char *s) {
    if (!s) {
        return true;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        if (*p < 0x20u || *p == 0x7Fu) {
            return true;
        }
    }
    return false;
}

static int read_exact_fd(int fd, uint8_t *buf, size_t len) {
    size_t total = 0u;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        total += (size_t)n;
    }
    return 0;
}

static bool str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static bool has_gguf_extension(const char *name) {
    if (!name) {
        return false;
    }
    size_t len = strlen(name);
    if (len < 5u) {
        return false;
    }
    const char *ext = name + (len - 5u);
    return ext[0] == '.' &&
           tolower((unsigned char)ext[1]) == 'g' &&
           tolower((unsigned char)ext[2]) == 'g' &&
           tolower((unsigned char)ext[3]) == 'u' &&
           tolower((unsigned char)ext[4]) == 'f';
}

static const char *path_basename(const char *path) {
    if (!path) {
        return "";
    }
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

static int quant_quality_rank(kira_quant_t q) {
    switch (q) {
        case KIRA_QUANT_F16:     return 4;
        case KIRA_QUANT_Q8_0:    return 3;
        case KIRA_QUANT_Q5_K_M:  return 2;
        case KIRA_QUANT_Q4_K_M:  return 1;
        case KIRA_QUANT_UNKNOWN:
        default:                 return 0;
    }
}

static int compare_models_by_name(const void *a, const void *b) {
    const kira_model_info_t *ma = (const kira_model_info_t *)a;
    const kira_model_info_t *mb = (const kira_model_info_t *)b;
    return strcmp(ma->name, mb->name);
}

static double estimate_params_billions(uint64_t file_size_bytes, kira_quant_t quant) {
    double bpw = kira_models_quant_bpw(quant);
    double bytes_per_param = bpw / 8.0;
    if (bytes_per_param <= 0.0) {
        return 0.0;
    }
    return ((double)file_size_bytes / bytes_per_param) / 1000000000.0;
}

void kira_models_init(kira_model_registry_t *reg, uint32_t default_ctx_len) {
    if (!reg) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
    reg->default_ctx_len = (default_ctx_len > 0u) ? default_ctx_len : KIRA_MODELS_DEFAULT_CTX;
}

kira_quant_t kira_models_infer_quant(const char *filename) {
    if (!filename) {
        return KIRA_QUANT_UNKNOWN;
    }
    const char *base = path_basename(filename);

    if (str_contains_ci(base, "Q4_K_M") || str_contains_ci(base, "Q4-K-M")) {
        return KIRA_QUANT_Q4_K_M;
    }
    if (str_contains_ci(base, "Q5_K_M") || str_contains_ci(base, "Q5-K-M")) {
        return KIRA_QUANT_Q5_K_M;
    }
    if (str_contains_ci(base, "Q8_0") || str_contains_ci(base, "Q8-0")) {
        return KIRA_QUANT_Q8_0;
    }
    if (str_contains_ci(base, "F16") || str_contains_ci(base, "FP16")) {
        return KIRA_QUANT_F16;
    }
    return KIRA_QUANT_UNKNOWN;
}

const char *kira_models_quant_str(kira_quant_t quant) {
    switch (quant) {
        case KIRA_QUANT_Q4_K_M: return "Q4_K_M";
        case KIRA_QUANT_Q5_K_M: return "Q5_K_M";
        case KIRA_QUANT_Q8_0:   return "Q8_0";
        case KIRA_QUANT_F16:    return "F16";
        case KIRA_QUANT_UNKNOWN:
        default:                return "UNKNOWN";
    }
}

double kira_models_quant_bpw(kira_quant_t quant) {
    switch (quant) {
        case KIRA_QUANT_Q4_K_M: return 4.85;
        case KIRA_QUANT_Q5_K_M: return 5.69;
        case KIRA_QUANT_Q8_0:   return 8.50;
        case KIRA_QUANT_F16:    return 16.00;
        case KIRA_QUANT_UNKNOWN:
        default:                return 6.00;
    }
}

int kira_models_parse_gguf_header(const uint8_t *buf,
                                  size_t len,
                                  kira_gguf_header_t *out) {
    if (!buf || len < KIRA_GGUF_HEADER_SIZE) {
        return -1;
    }
    if (memcmp(buf, "GGUF", 4u) != 0) {
        return -2;
    }

    uint32_t version = read_u32_le(buf + 4u);
    if (version != KIRA_GGUF_VERSION_2 && version != KIRA_GGUF_VERSION_3) {
        return -3;
    }

    uint64_t tensor_count = read_u64_le(buf + 8u);
    uint64_t kv_count     = read_u64_le(buf + 16u);

    if (tensor_count == 0ULL || tensor_count > KIRA_MODELS_MAX_GGUF_TENSORS) {
        return -4;
    }
    if (kv_count > KIRA_MODELS_MAX_GGUF_KV) {
        return -5;
    }

    if (out) {
        memcpy(out->magic, buf, 4u);
        out->version      = version;
        out->tensor_count = tensor_count;
        out->kv_count     = kv_count;
    }
    return 0;
}

int kira_models_estimate_memory(uint64_t file_size_bytes,
                                kira_quant_t quant,
                                uint32_t ctx_len,
                                uint64_t tensor_count,
                                kira_mem_estimate_t *out) {
    if (!out || file_size_bytes == 0ULL) {
        return -1;
    }
    uint32_t eff_ctx = (ctx_len > 0u) ? ctx_len : KIRA_MODELS_DEFAULT_CTX;

    /* Overflow-safe ceiling division to whole MiB. */
    uint64_t weights_mb = (file_size_bytes / KIRA_MIB_BYTES) +
                          ((file_size_bytes % KIRA_MIB_BYTES) != 0ULL ? 1ULL : 0ULL);
    if (weights_mb == 0ULL) {
        weights_mb = 1ULL;
    }

    /* Estimate parameter scale (in billions) from file size and quantization BPW. */
    double params_b = estimate_params_billions(file_size_bytes, quant);

    /* Typical GQA FP16 KV-cache is ~64 MiB per 1B params at 4096 context tokens.
     * Scale linearly with context length; apply a small floor for tiny test models. */
    double kv_f = params_b * 64.0 * ((double)eff_ctx / 4096.0);
    uint64_t kv_cache_mb = sat_double_to_u64(kv_f + 0.5);
    if (kv_cache_mb < 16ULL) {
        /* Incorporate tensor_count gently when file_size is synthetic/tiny. */
        uint64_t tensor_hint = sat_mul_u64(tensor_count / 32ULL, (uint64_t)eff_ctx / 1024ULL);
        kv_cache_mb = (tensor_hint > 16ULL) ? tensor_hint : 16ULL;
    }

    /* Runtime overhead: ~12% activation/graph buffers + 64 MiB base backend overhead. */
    uint64_t pct_num             = sat_add_u64(sat_mul_u64(weights_mb, 12ULL), 99ULL);
    uint64_t runtime_overhead_mb = sat_add_u64(64ULL, pct_num / 100ULL);
    uint64_t total_ram_mb        = sat_add_u64(sat_add_u64(weights_mb, kv_cache_mb), runtime_overhead_mb);
    uint64_t vram_offload_mb     = sat_add_u64(sat_add_u64(weights_mb, kv_cache_mb), runtime_overhead_mb / 2ULL);

    out->weights_mb           = weights_mb;
    out->kv_cache_mb          = kv_cache_mb;
    out->runtime_overhead_mb  = runtime_overhead_mb;
    out->total_ram_mb         = total_ram_mb;
    out->vram_full_offload_mb = vram_offload_mb;
    out->ctx_len              = eff_ctx;
    return 0;
}

int kira_models_validate_mmap_extent(uint64_t file_size,
                                     uint64_t tensor_offset,
                                     uint64_t tensor_nbytes,
                                     uint64_t mlock_req_bytes,
                                     uint64_t mlock_budget_bytes) {
    if (tensor_nbytes == 0ULL) {
        return -1;
    }

    uint64_t end = 0ULL;
    if (__builtin_add_overflow(tensor_offset, tensor_nbytes, &end)) {
        return -2;
    }

    if (end > file_size) {
        return -3;
    }

    if (mlock_req_bytes > mlock_budget_bytes) {
        return -4;
    }

    return 0;
}

static int inspect_open_fd(int fd,
                           const char *display_name,
                           const char *display_path,
                           uint32_t ctx_len,
                           kira_model_info_t *out) {
    memset(out, 0, sizeof(*out));

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return -2;
    }
    if (st.st_size < (off_t)KIRA_GGUF_HEADER_SIZE) {
        return -3;
    }

    uint8_t hdr_buf[KIRA_GGUF_HEADER_SIZE];
    if (read_exact_fd(fd, hdr_buf, sizeof(hdr_buf)) != 0) {
        return -5;
    }

    kira_gguf_header_t hdr;
    int rc = kira_models_parse_gguf_header(hdr_buf, sizeof(hdr_buf), &hdr);
    if (rc != 0) {
        return rc - 10;
    }

    snprintf(out->name, sizeof(out->name), "%s", display_name);
    snprintf(out->path, sizeof(out->path), "%s", display_path);

    out->gguf_version    = hdr.version;
    out->tensor_count    = hdr.tensor_count;
    out->kv_count        = hdr.kv_count;
    out->file_size_bytes = (uint64_t)st.st_size;
    out->quant           = kira_models_infer_quant(display_name);
    out->est_params_b    = estimate_params_billions(out->file_size_bytes, out->quant);

    if (kira_models_estimate_memory(out->file_size_bytes,
                                    out->quant,
                                    ctx_len,
                                    out->tensor_count,
                                    &out->mem) != 0) {
        return -20;
    }

    out->valid = true;
    return 0;
}

int kira_models_inspect_file(const char *path,
                             uint32_t ctx_len,
                             kira_model_info_t *out) {
    if (!path || !out || path[0] == '\0' || has_control_chars(path)) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -2;
    }

    int rc = inspect_open_fd(fd, path_basename(path), path, ctx_len, out);
    close(fd);
    return rc;
}

int kira_models_scan_dir(kira_model_registry_t *reg, const char *dir_path) {
    if (!reg || !dir_path || dir_path[0] == '\0' || has_control_chars(dir_path)) {
        return -1;
    }
    DIR *dir = opendir(dir_path);
    if (!dir) {
        return -1;
    }
    int dfd = dirfd(dir);
    if (dfd < 0) {
        closedir(dir);
        return -1;
    }

    uint32_t ctx_len = (reg->default_ctx_len > 0u) ? reg->default_ctx_len : KIRA_MODELS_DEFAULT_CTX;
    int added = 0;

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (!has_gguf_extension(ent->d_name)) {
            continue;
        }

        reg->scanned_files++;

        if (has_control_chars(ent->d_name)) {
            reg->rejected_files++;
            continue;
        }

        char full_path[KIRA_MODELS_PATH_MAX];
        int written = snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, ent->d_name);
        if (written < 0 || (size_t)written >= sizeof(full_path)) {
            reg->rejected_files++;
            continue;
        }

        int fd = openat(dfd, ent->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            reg->rejected_files++;
            continue;
        }

        kira_model_info_t info;
        int rc = inspect_open_fd(fd, ent->d_name, full_path, ctx_len, &info);
        close(fd);
        if (rc != 0) {
            reg->rejected_files++;
            continue;
        }

        if (reg->count < KIRA_MODELS_MAX) {
            reg->models[reg->count++] = info;
            added++;
        }
    }

    closedir(dir);

    if (reg->count > 1u) {
        qsort(reg->models, reg->count, sizeof(reg->models[0]), compare_models_by_name);
    }
    return added;
}

static bool is_better_candidate(const kira_model_info_t *cand,
                                const kira_model_info_t *best) {
    if (!best) {
        return true;
    }

    /* Primary: prefer higher parameter-scale tier (10% relative tolerance treats
     * different quantizations of the same base model as the same parameter tier). */
    double max_p = (cand->est_params_b > best->est_params_b) ? cand->est_params_b : best->est_params_b;
    double tol   = (max_p * 0.10 > 0.05) ? (max_p * 0.10) : 0.05;
    double diff  = cand->est_params_b - best->est_params_b;
    if (diff > tol) {
        return true;
    }
    if (diff < -tol) {
        return false;
    }

    /* Secondary: prefer higher quantization fidelity (F16 > Q8_0 > Q5_K_M > Q4_K_M > UNKNOWN). */
    int q_cand = quant_quality_rank(cand->quant);
    int q_best = quant_quality_rank(best->quant);
    if (q_cand != q_best) {
        return q_cand > q_best;
    }

    /* Tertiary: prefer larger weight footprint (higher precision / capacity). */
    if (cand->mem.weights_mb != best->mem.weights_mb) {
        return cand->mem.weights_mb > best->mem.weights_mb;
    }

    /* Deterministic tie-break: lexicographical name ascending. */
    return strcmp(cand->name, best->name) < 0;
}

const kira_model_info_t *kira_models_select_best(const kira_model_registry_t *reg,
                                                 uint64_t available_ram_mb) {
    if (!reg || reg->count == 0u || available_ram_mb == 0ULL) {
        return NULL;
    }

    const kira_model_info_t *best = NULL;
    for (size_t i = 0u; i < reg->count; ++i) {
        const kira_model_info_t *m = &reg->models[i];
        if (!m->valid) {
            continue;
        }
        if (m->mem.total_ram_mb > available_ram_mb) {
            continue;
        }
        if (is_better_candidate(m, best)) {
            best = m;
        }
    }
    return best;
}

const kira_model_info_t *kira_models_select_best_vram(const kira_model_registry_t *reg,
                                                      uint64_t available_ram_mb,
                                                      uint64_t available_vram_mb) {
    if (!reg || reg->count == 0u || available_ram_mb == 0ULL || available_vram_mb == 0ULL) {
        return NULL;
    }

    const kira_model_info_t *best = NULL;
    for (size_t i = 0u; i < reg->count; ++i) {
        const kira_model_info_t *m = &reg->models[i];
        if (!m->valid) {
            continue;
        }
        if (m->mem.total_ram_mb > available_ram_mb ||
            m->mem.vram_full_offload_mb > available_vram_mb) {
            continue;
        }
        if (is_better_candidate(m, best)) {
            best = m;
        }
    }
    return best;
}

const kira_model_info_t *kira_models_find_by_name(const kira_model_registry_t *reg,
                                                  const char *name) {
    if (!reg || !name) {
        return NULL;
    }
    for (size_t i = 0u; i < reg->count; ++i) {
        if (strcmp(reg->models[i].name, name) == 0) {
            return &reg->models[i];
        }
    }
    return NULL;
}
