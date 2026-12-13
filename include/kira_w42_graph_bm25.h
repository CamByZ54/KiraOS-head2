#ifndef KIRA_W42_GRAPH_BM25_H
#define KIRA_W42_GRAPH_BM25_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * V5 Kira-GraphBM25:
 * Hybrid integer Okapi BM25 + 2-hop entity-graph local RAG scorer.
 *
 * Design invariants:
 *  - Pure ISO C11, 0 B static .bss (caller-owned kira_w42_gbm25_index_t).
 *  - Zero heap allocations (no malloc/free), zero libm (pure integer Q16.16).
 *  - Okapi BM25 parameters in Q16.16 fixed-point: k1 = 1.5, b = 0.75.
 *  - Graph propagation over undirected entity links (adj_mask[32]):
 *      1-hop neighbor boost = +25% of neighbor base BM25 score.
 *      2-hop neighbor boost = +10% of neighbor base BM25 score (excluding self & 1-hop).
 *  - Deterministic ranking: descending Q16.16 score, ascending doc_id tie-break.
 */

#define KIRA_W42_GRAPH_BM25_MAX_DOCS        32u
#define KIRA_W42_GRAPH_BM25_MAX_DOC_TERMS   32u

#define KIRA_W42_GRAPH_BM25_Q16_SHIFT       16u
#define KIRA_W42_GRAPH_BM25_Q16_ONE         65536u
#define KIRA_W42_GRAPH_BM25_K1_Q16          98304u   /* 1.50 in Q16.16 */
#define KIRA_W42_GRAPH_BM25_B_Q16           49152u   /* 0.75 in Q16.16 */
#define KIRA_W42_GRAPH_BM25_HOP1_NUM        25u      /* +25% */
#define KIRA_W42_GRAPH_BM25_HOP2_NUM        10u      /* +10% */
#define KIRA_W42_GRAPH_BM25_HOP_DEN         100u

typedef enum {
    KIRA_W42_GRAPH_BM25_OK       =  0,
    KIRA_W42_GRAPH_BM25_ERR_ARGS = -1,
    KIRA_W42_GRAPH_BM25_ERR_FULL = -2
} kira_w42_graph_bm25_err_t;

typedef struct {
    uint32_t hash;
    uint32_t tf;
} kira_w42_graph_bm25_term_t;

typedef struct {
    uint32_t doc_count;
    uint32_t total_len;
    uint32_t avg_doc_len;                                   /* Q16.16 fixed-point */
    uint32_t adj_mask[KIRA_W42_GRAPH_BM25_MAX_DOCS];        /* Undirected entity-link bitmask */
    uint32_t doc_len[KIRA_W42_GRAPH_BM25_MAX_DOCS];         /* Total tokens per document */
    uint16_t term_count[KIRA_W42_GRAPH_BM25_MAX_DOCS];      /* Unique terms stored per document */
    kira_w42_graph_bm25_term_t
        terms[KIRA_W42_GRAPH_BM25_MAX_DOCS][KIRA_W42_GRAPH_BM25_MAX_DOC_TERMS];
} kira_w42_gbm25_index_t;

#ifndef __cplusplus
_Static_assert(sizeof(kira_w42_gbm25_index_t) <= 16384u,
               "kira_w42_gbm25_index_t must remain <= 16 KiB");
#endif

/* Initialize caller-owned index to an empty state (0 B static .bss). */
int kira_w42_graph_bm25_init(kira_w42_gbm25_index_t *idx);

/* Compute FNV-1a 32-bit hash for a term byte sequence. */
uint32_t kira_w42_graph_bm25_hash_term(const char *term, size_t len);

/*
 * Add a document represented by an array of term hashes.
 * Returns assigned doc_id [0..31] on success, or negative error code on failure.
 */
int kira_w42_graph_bm25_add_doc(kira_w42_gbm25_index_t *idx,
                                const uint32_t *term_hashes,
                                size_t n_terms);

/*
 * Create an undirected entity link between documents a and b (a != b).
 * Returns KIRA_W42_GRAPH_BM25_OK (0) on success, or negative error code.
 */
int kira_w42_graph_bm25_link(kira_w42_gbm25_index_t *idx,
                             uint32_t a,
                             uint32_t b);

/*
 * Score all indexed documents (up to max_docs) in Q16.16 fixed-point:
 *   final[d] = base_bm25[d] + 0.25 * sum_{u in hop1(d)} base_bm25[u]
 *                           + 0.10 * sum_{v in hop2(d)} base_bm25[v]
 * Returns KIRA_W42_GRAPH_BM25_OK (0) on success, or negative error code.
 */
int kira_w42_graph_bm25_score(const kira_w42_gbm25_index_t *idx,
                              const uint32_t *query_hashes,
                              size_t n_hashes,
                              uint32_t *out_scores_q16,
                              size_t max_docs);

/*
 * Deterministically rank document IDs [0..n_docs-1] into out_order[0..n_docs-1]
 * by descending scores_q16[doc_id], breaking ties by ascending doc_id.
 * Returns KIRA_W42_GRAPH_BM25_OK (0) on success, or negative error code.
 */
int kira_w42_graph_bm25_rank(const uint32_t *scores_q16,
                             size_t n_docs,
                             uint32_t *out_order);

/* Built-in self-test verifying BM25, 1-hop/2-hop boosts, and determinism. Returns 0 on PASS. */
int kira_w42_graph_bm25_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W42_GRAPH_BM25_H */
