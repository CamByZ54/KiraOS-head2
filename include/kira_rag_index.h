#ifndef KIRA_RAG_INDEX_H
#define KIRA_RAG_INDEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha KiraAI Local RAG Hybrid Search Engine
 * Pure C11, self-contained (links only against -lm).
 *
 * Implements:
 *   - Fixed-capacity local document store (up to 64 documents), each storing
 *     a uint64_t doc_id, UTF-8/ASCII text snippet, sanitized header[128],
 *     quarantine taint_mask (default 1ULL), pre-tokenized term table,
 *     and dense float32 embedding vector (up to 32 dimensions).
 *   - Case-insensitive ASCII alphanumeric tokenizer.
 *   - Okapi BM25 lexical scorer:
 *       k1 = 1.5, b = 0.75, IDF = log((N - df + 0.5) / (df + 0.5) + 1.0).
 *   - Dense cosine similarity scorer: dot(a, b) / (||a|| * ||b||).
 *   - Reciprocal Rank Fusion (RRF) hybrid retrieval (default k = 10.0f) with
 *     zero-match gating:
 *       score = 1.0f / (10.0f + r_bm25) + 1.0f / (10.0f + r_vec)
 *     returning deterministically sorted top-K hits.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity and dimension limits */
#define KIRA_RAG_MAX_DOCS           64U
#define KIRA_RAG_MAX_DIM            32U
#define KIRA_RAG_MAX_TEXT           512U
#define KIRA_RAG_MAX_HEADER         128U
#define KIRA_RAG_MAX_TOKEN_LEN      32U
#define KIRA_RAG_MAX_DOC_TERMS      96U
#define KIRA_RAG_MAX_QUERY_TERMS    64U

/* Standard Okapi BM25, RRF, taint, and numerical guard constants */
#define KIRA_RAG_BM25_K1            1.5f
#define KIRA_RAG_BM25_B             0.75f
#define KIRA_RAG_RRF_K              10.0f
#define KIRA_RAG_NORM_EPS           1e-12f
#define KIRA_RAG_TAINT_QUARANTINED  1ULL

/* Status / error codes */
#define KIRA_RAG_OK                  0
#define KIRA_RAG_ERR_ARGS           -1
#define KIRA_RAG_ERR_FULL           -2
#define KIRA_RAG_ERR_DIM            -3
#define KIRA_RAG_ERR_NOT_FOUND      -4

/* Single unique term entry stored per document */
typedef struct {
    char     term[KIRA_RAG_MAX_TOKEN_LEN];
    uint32_t tf;
} kira_rag_term_t;

/* Single document entry in the local RAG store */
typedef struct {
    uint64_t        doc_id;
    char            header[KIRA_RAG_MAX_HEADER];
    uint64_t        taint_mask;
    char            text[KIRA_RAG_MAX_TEXT];
    float           embedding[KIRA_RAG_MAX_DIM];
    size_t          vec_dim;
    float           vec_norm;
    uint32_t        token_count;
    size_t          unique_terms;
    kira_rag_term_t terms[KIRA_RAG_MAX_DOC_TERMS];
} kira_rag_doc_t;

/* Local RAG hybrid index */
typedef struct {
    kira_rag_doc_t docs[KIRA_RAG_MAX_DOCS];
    size_t         count;
    uint64_t       total_tokens;
    float          bm25_k1;
    float          bm25_b;
    float          rrf_k;
} kira_rag_index_t;

/* Ranked search hit returned by BM25, Vector, or Hybrid RRF queries */
typedef struct {
    uint64_t doc_id;
    float    score;       /* Primary score (RRF for hybrid, BM25 or cosine for single-mode) */
    float    bm25_score;  /* Raw Okapi BM25 score */
    float    vec_score;   /* Raw dense cosine similarity score */
    uint32_t bm25_rank;   /* 1-based BM25 rank (0 if lexical query omitted or zero-match) */
    uint32_t vec_rank;    /* 1-based Vector rank (0 if vector query omitted or ineligible) */
} kira_rag_hit_t;

/* Lifecycle */
void   kira_rag_init(kira_rag_index_t *idx);
void   kira_rag_clear(kira_rag_index_t *idx);
size_t kira_rag_count(const kira_rag_index_t *idx);

/* Document store operations (add_doc upserts if doc_id already exists) */
int kira_rag_add_doc(kira_rag_index_t *idx,
                     uint64_t doc_id,
                     const char *text,
                     const float *embedding,
                     size_t vec_dim);

int kira_rag_remove_doc(kira_rag_index_t *idx, uint64_t doc_id);

const kira_rag_doc_t *kira_rag_get_doc(const kira_rag_index_t *idx,
                                       uint64_t doc_id);

/* Case-insensitive ASCII tokenizer: writes lowercased alphanumeric tokens */
size_t kira_rag_tokenize(const char *text,
                         char out_tokens[][KIRA_RAG_MAX_TOKEN_LEN],
                         size_t max_tokens);

/* Scoring primitives */
float kira_rag_bm25_idf(size_t total_docs, size_t doc_freq);

float kira_rag_bm25_score_doc(const kira_rag_index_t *idx,
                              size_t doc_index,
                              const char *query_text);

float kira_rag_cosine_similarity(const float *a,
                                 const float *b,
                                 size_t dim);

/* Single-modality and Hybrid RRF search */
size_t kira_rag_search_bm25(const kira_rag_index_t *idx,
                            const char *query_text,
                            size_t top_k,
                            kira_rag_hit_t *out_hits);

size_t kira_rag_search_vector(const kira_rag_index_t *idx,
                              const float *query_vec,
                              size_t vec_dim,
                              size_t top_k,
                              kira_rag_hit_t *out_hits);

size_t kira_rag_search_hybrid(const kira_rag_index_t *idx,
                              const char *query_text,
                              const float *query_vec,
                              size_t vec_dim,
                              size_t top_k,
                              kira_rag_hit_t *out_hits);

/* Breadcrumb sanitization, keyed SipHash-2-4, and Adaptive WRRF */
size_t kira_rag_sanitize_breadcrumb(const char *raw, char out[128]);

uint64_t kira_rag_siphash24_term(const uint8_t key[16],
                                 const char *term,
                                 size_t len);

/* Raw-byte keyed SipHash-2-4 (no ASCII case folding) */
uint64_t kira_rag_siphash24_bytes(const uint8_t key[16],
                                  const uint8_t *data,
                                  size_t len);

float kira_rag_adaptive_wrrf(const char *query,
                             uint32_t lex_rank,
                             uint32_t vec_rank,
                             float *out_w_lex,
                             float *out_w_vec);

/* k=10 Weighted Reciprocal Rank Fusion (WRRF) */
#define KIRA_WRRF_K_DEFAULT 10.0f

typedef struct {
    uint32_t doc_id;
    uint32_t bm25_rank;   /* 1-based rank (0 = absent from BM25 ranker) */
    uint32_t dense_rank;  /* 1-based rank (0 = absent from dense ranker) */
    float    fused_score;
} kira_wrrf_item_t;

float kira_rag_wrrf_score(uint32_t bm25_rank,
                          uint32_t dense_rank,
                          float w_bm25,
                          float w_dense,
                          float k_param);

size_t kira_rag_wrrf_fuse(kira_wrrf_item_t *items,
                          size_t count,
                          float w_bm25,
                          float w_dense,
                          float k_param);

int kira_rag_w31_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_RAG_INDEX_H */
