#ifndef KIRA_FILTERED_RAG_H
#define KIRA_FILTERED_RAG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * T4 Kira-FilteredRAG (AI Cycle 13 #4, 80.7/100):
 * ACORN-style predicate-aware pre-filtered hybrid retrieval engine:
 *  - Pre-scoring scope_mask capability dominance + secret-path deny filter
 *    blocking .env, id_rsa, .pem, .key, and credentials before any scoring
 *    or corpus IDF/avgdl statistics are computed.
 *  - 1-bit Rotational Quantization (Rademacher diagonal + 128-dim FWHT +
 *    sign packing into uint64_t[2], 32x compression vs FP32) with O(1)
 *    Hamming popcount similarity (__builtin_popcountll).
 *  - Exact Okapi BM25 lexical scoring (code-aware identifier tokenization)
 *    fused with 1-bit RQ via k=10 Weighted Reciprocal Rank Fusion (WRRF).
 *
 * Pure ISO C11, strictly 0 B static BSS, zero heap allocations,
 * links only against libm.so.6 + libc.so.6.
 */

#define KIRA_FRAG_DIM             128u
#define KIRA_FRAG_MAX_DOCS        100u
#define KIRA_FRAG_MAX_PATH         40u
#define KIRA_FRAG_MAX_DOC_TERMS    10u
#define KIRA_FRAG_MAX_QUERY_TERMS  32u

#define KIRA_FRAG_BM25_K1         1.5f
#define KIRA_FRAG_BM25_B          0.75f
#define KIRA_FRAG_WRRF_K         10.0f

typedef enum {
    KIRA_FRAG_OK            =  0,
    KIRA_FRAG_ERR_ARGS      = -1,
    KIRA_FRAG_ERR_FULL      = -2,
    KIRA_FRAG_ERR_NOT_FOUND = -3,
    KIRA_FRAG_ERR_DENIED    = -4,
    KIRA_FRAG_ERR_NONFINITE = -5
} kira_frag_err_t;

/* 128-bit 1-bit Rotational Quantization signature (16 bytes, 32x vs FP32) */
typedef struct {
    uint64_t bits[2];
} kira_frag_rq128_t;

/* Compact FNV-1a 64-bit hashed term-frequency entry */
typedef struct {
    uint64_t hash;
    uint32_t tf;
} kira_frag_term_t;

/* Indexed document metadata + 1-bit RQ code + pre-tokenized BM25 terms */
typedef struct {
    uint64_t          doc_id;
    uint64_t          scope_mask;
    kira_frag_rq128_t rq;
    kira_frag_term_t  terms[KIRA_FRAG_MAX_DOC_TERMS];
    uint32_t          token_count;
    uint16_t          unique_terms;
    bool              has_vec;
    char              path[KIRA_FRAG_MAX_PATH];
} kira_frag_doc_t;

/* Caller-owned zero-BSS, zero-heap FilteredRAG index */
typedef struct {
    kira_frag_doc_t docs[KIRA_FRAG_MAX_DOCS];
    uint32_t        count;
    uint32_t        blocked_secret_docs;
    float           bm25_k1;
    float           bm25_b;
    float           wrrf_k;
} kira_frag_index_t;

#ifndef __cplusplus
_Static_assert(sizeof(kira_frag_index_t) <= 24576u,
               "kira_frag_index_t must remain <= 24 KiB");
#endif

/* Ranked search hit */
typedef struct {
    uint64_t doc_id;
    uint64_t scope_mask;
    float    score;       /* Primary score (k=10 WRRF in hybrid, raw in single-mode) */
    float    bm25_score;  /* Raw Okapi BM25 score (over ACORN-eligible subset) */
    float    rq_score;    /* 1-bit RQ Hamming similarity in [-1.0, 1.0] */
    uint32_t bm25_rank;   /* 1-based BM25 rank (0 if unmatched or disabled) */
    uint32_t rq_rank;     /* 1-based 1-bit RQ rank (0 if disabled or no vector) */
} kira_frag_hit_t;

/* Lifecycle */
void   kira_frag_init(kira_frag_index_t *idx);
void   kira_frag_clear(kira_frag_index_t *idx);
size_t kira_frag_count(const kira_frag_index_t *idx);

/* ACORN security predicates */
bool kira_frag_path_is_denied(const char *path);
bool kira_frag_scope_allows(uint64_t doc_scope_mask, uint64_t allowed_scope_mask);

/* 1-bit Rotational Quantization (Rademacher + FWHT + sign packing) */
int      kira_frag_rq_encode(const float vec[KIRA_FRAG_DIM], kira_frag_rq128_t *out);
uint32_t kira_frag_rq_hamming(const kira_frag_rq128_t *a, const kira_frag_rq128_t *b);
float    kira_frag_rq_similarity(const kira_frag_rq128_t *a, const kira_frag_rq128_t *b);

/* Document management (rejects secret paths before ingest; upserts by doc_id) */
int kira_frag_add_doc(kira_frag_index_t *idx,
                      uint64_t doc_id,
                      uint64_t scope_mask,
                      const char *path,
                      const char *text,
                      const float *embedding_128);

int kira_frag_remove_doc(kira_frag_index_t *idx, uint64_t doc_id);

/*
 * ACORN pre-filtered hybrid search (BM25 + 1-bit RQ + k=10 WRRF).
 * - Filters out denied secret paths and out-of-scope docs BEFORE any
 *   BM25 IDF/avgdl or 1-bit RQ scoring.
 * - Pass query_text == NULL (or w_bm25 <= 0) for 1-bit RQ only.
 * - Pass query_vec_128 == NULL (or w_vec <= 0) for BM25 only.
 * - Pass both with positive weights for WRRF hybrid fusion.
 */
size_t kira_frag_search(const kira_frag_index_t *idx,
                        uint64_t allowed_scope_mask,
                        const char *query_text,
                        const float *query_vec_128,
                        float w_bm25,
                        float w_vec,
                        size_t top_k,
                        kira_frag_hit_t *out_hits);

/* Tenant and role-mask ACL pre-filter guard */
int kira_filtered_rag_acl_check(uint64_t caller_tenant_id,
                                uint64_t doc_tenant_id,
                                uint32_t caller_role_mask,
                                uint32_t doc_required_mask,
                                int doc_quarantined);

/* Built-in self-tests */
int kira_filtered_rag_acl_selftest(void);
int kira_frag_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FILTERED_RAG_H */
