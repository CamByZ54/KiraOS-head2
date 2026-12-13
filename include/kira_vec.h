#ifndef KIRA_VEC_H
#define KIRA_VEC_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * KiraOS v0.1.0-alpha Offline KiraAI Vector Embedding & Cosine Top-K Search Engine
 * Pure C11, 100% self-contained, zero external dependencies (zero -lm).
 *
 * Implements:
 *   - Self-contained IEEE-754 float math primitives (fabsf, Newton-Raphson sqrtf)
 *   - Float32 dot product, L2 norm, L2 normalization, and cosine similarity
 *   - 1-bit binary 512-dim quantization & XOR+popcount Hamming scan
 *   - Bounded pread() int8 checksummed record rescoring (zero mmap / zero SIGBUS)
 *   - Fixed-dimension float32 vector store with precomputed norms for offline
 *     local RAG search in kira-ai:
 *       * kira_vec_store_init / free / clear
 *       * kira_vec_store_add (insert or upsert by uint64_t id + optional label)
 *       * kira_vec_store_remove (O(1) swap-with-last removal)
 *       * kira_vec_store_get (retrieve vector and/or label by id)
 *       * kira_vec_store_search_topk (descending cosine similarity, zero-alloc)
 *       * kira_vec_store_search_threshold (top-K filtered by minimum score)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Limits and configuration */
#define KIRA_VEC_MAX_DIM        16384U
#define KIRA_VEC_MAX_LABEL      128U
#define KIRA_VEC_BIN512_BITS    512U
#define KIRA_VEC_BIN512_WORDS   8U
#define KIRA_VEC_INT8_MAGIC     0x4B564938U /* "KVI8" */

/* Status / error codes */
#define KIRA_VEC_OK              0
#define KIRA_VEC_ERR_ARGS       -1
#define KIRA_VEC_ERR_NOMEM      -2
#define KIRA_VEC_ERR_NOT_FOUND  -3
#define KIRA_VEC_ERR_DIM        -4
#define KIRA_VEC_ERR_IO         -5
#define KIRA_VEC_ERR_CORRUPT    -6

/*
 * 1-bit binary quantized 512-dimensional vector representation for fast RAM scan.
 */
typedef struct {
    uint64_t bits[8];
} kira_vec_bin512_t;

/*
 * Single Top-K search hit returned by kira_vec_store_search_topk().
 */
typedef struct {
    uint64_t id;
    float    score;
    char     label[KIRA_VEC_MAX_LABEL];
} kira_vec_hit_t;

/*
 * Fixed-dimension float32 vector store for offline RAG embeddings.
 * Stores raw float32 embeddings contiguously alongside precomputed L2 norms
 * for fast cosine similarity queries without modifying original vectors.
 */
typedef struct {
    size_t    dim;
    size_t    count;
    size_t    capacity;
    uint64_t *ids;
    float    *data;
    float    *norms;
    char    (*labels)[KIRA_VEC_MAX_LABEL];
} kira_vec_store_t;

/* -------------------------------------------------------------------------
 * Self-contained math & vector primitives (zero -lm)
 * ------------------------------------------------------------------------- */

/* Absolute value of a single-precision float. */
float kira_vec_fabsf(float x);

/* Newton-Raphson single-precision square root (returns 0.0f for x <= 0 or NaN). */
float kira_vec_sqrtf(float x);

/* Dot product of two float32 vectors of length `dim`. Returns 0.0f on invalid args or non-finite inputs. */
float kira_vec_dot(const float *a, const float *b, size_t dim);

/* L2 (Euclidean) norm of a float32 vector of length `dim`. Returns 0.0f on invalid args or non-finite inputs. */
float kira_vec_l2_norm(const float *v, size_t dim);

/*
 * L2-normalize `src` into `dst` (in-place aliasing supported).
 * If `src` is a zero vector, `dst` is zero-filled and KIRA_VEC_OK is returned.
 */
int kira_vec_normalize(const float *src, float *dst, size_t dim);

/*
 * Cosine similarity between two float32 vectors of length `dim`, clamped to [-1.0f, 1.0f].
 * Returns 0.0f if either vector has zero norm, non-finite inputs, or invalid arguments.
 */
float kira_vec_cosine_similarity(const float *a, const float *b, size_t dim);

/*
 * Hardened cosine similarity between two float32 vectors of length `dim`.
 * Rejects NULL pointers, `dim == 0`, `dim > KIRA_VEC_MAX_DIM` (KIRA_VEC_ERR_DIM),
 * any NaN/Inf component in `a` or `b`, or zero-norm vectors (KIRA_VEC_ERR_ARGS).
 * On error, zeroes `*out_sim` (when non-NULL). On success, clamps the finite
 * cosine similarity to [-1.0f, 1.0f], writes `*out_sim`, and returns KIRA_VEC_OK.
 */
int kira_vec_safe_cosine(const float *a, const float *b, size_t dim, float *out_sim);

/* -------------------------------------------------------------------------
 * 1-Bit Binary RAM Scan & Bounded pread() int8 Rescoring (RFC-W19/W20-T4-B)
 * ------------------------------------------------------------------------- */

/*
 * Sign-bit quantize a float32 vector (1 <= dim <= 512) into a 512-bit binary code.
 * Bit i is set to 1 iff vec[i] > 0.0f; unused bits [dim..511] are zeroed.
 * Rejects NULL pointers or non-finite values with KIRA_VEC_ERR_ARGS,
 * and out-of-range `dim` with KIRA_VEC_ERR_DIM.
 */
int kira_vec_bin512_encode(const float *vec, size_t dim, kira_vec_bin512_t *out);

/*
 * Compute Hamming distance between two 512-bit binary codes (XOR + popcount).
 * Returns UINT32_MAX if either pointer is NULL.
 */
uint32_t kira_vec_bin512_hamming(const kira_vec_bin512_t *a, const kira_vec_bin512_t *b);

/* Standard IEEE 802.3 CRC-32 checksum over `len` bytes. */
uint32_t kira_vec_crc32(const void *data, size_t len);

/*
 * Read a checksummed int8 vector record at `record_offset` strictly via bounded pread()
 * (no mmap, zero SIGBUS on truncated files) and compute cosine similarity against `query`.
 *
 * Wire format: [uint32_t magic][uint32_t crc32][int8_t data[dim]]
 *   - `magic` must equal KIRA_VEC_INT8_MAGIC.
 *   - `crc32` must equal kira_vec_crc32(data, dim).
 *
 * Returns KIRA_VEC_OK on success, KIRA_VEC_ERR_IO on short read/EOF/pread error,
 * KIRA_VEC_ERR_CORRUPT on bad magic or CRC32 mismatch, KIRA_VEC_ERR_DIM on invalid dim,
 * or KIRA_VEC_ERR_ARGS on invalid arguments / non-finite query.
 */
int kira_vec_rescore_int8_pread(int fd,
                                off_t record_offset,
                                size_t dim,
                                const float *query,
                                float *out_score);

/* -------------------------------------------------------------------------
 * Fixed-dimension float32 vector store API
 * ------------------------------------------------------------------------- */

/*
 * Initialize a vector store for fixed dimension `dim` (1 .. KIRA_VEC_MAX_DIM).
 * `initial_capacity` may be 0 (allocates lazily on first add).
 */
int kira_vec_store_init(kira_vec_store_t *store, size_t dim, size_t initial_capacity);

/* Release all memory owned by `store` and zero its fields. Safe on NULL or zeroed struct. */
void kira_vec_store_free(kira_vec_store_t *store);

/* Remove all entries while keeping allocated capacity for reuse. */
void kira_vec_store_clear(kira_vec_store_t *store);

/* Return number of active vectors in `store` (0 if NULL). */
size_t kira_vec_store_count(const kira_vec_store_t *store);

/* Return fixed embedding dimension of `store` (0 if NULL). */
size_t kira_vec_store_dim(const kira_vec_store_t *store);

/*
 * Add a vector with unique `id` and optional `label` (may be NULL).
 * If `id` already exists, its vector, norm, and label are updated in-place (upsert).
 * Rejects vectors containing NaN or Inf with KIRA_VEC_ERR_ARGS.
 */
int kira_vec_store_add(kira_vec_store_t *store,
                       uint64_t id,
                       const float *vec,
                       const char *label);

/*
 * Remove the vector identified by `id` in O(1) via swap-with-last.
 * Returns KIRA_VEC_OK if removed, or KIRA_VEC_ERR_NOT_FOUND if absent.
 */
int kira_vec_store_remove(kira_vec_store_t *store, uint64_t id);

/*
 * Retrieve the stored vector and/or label for `id`.
 * Either `out_vec` (length `store->dim`) or `out_label` may be NULL if not needed.
 * Returns KIRA_VEC_ERR_NOT_FOUND if `id` is not present.
 */
int kira_vec_store_get(const kira_vec_store_t *store,
                       uint64_t id,
                       float *out_vec,
                       char *out_label,
                       size_t label_buf_size);

/*
 * Search for the top `k` most similar vectors to `query` by cosine similarity.
 * Writes up to min(k, store->count) results into `out_hits` sorted in descending
 * order of `score` (ties broken deterministically by ascending `id`).
 * Writes actual number of results to `*out_count`.
 */
int kira_vec_store_search_topk(const kira_vec_store_t *store,
                               const float *query,
                               size_t k,
                               kira_vec_hit_t *out_hits,
                               size_t *out_count);

/*
 * Same as kira_vec_store_search_topk(), but filters out hits with score < min_score.
 * Rejects non-finite `min_score` with KIRA_VEC_ERR_ARGS.
 */
int kira_vec_store_search_threshold(const kira_vec_store_t *store,
                                    const float *query,
                                    float min_score,
                                    size_t k,
                                    kira_vec_hit_t *out_hits,
                                    size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VEC_H */
