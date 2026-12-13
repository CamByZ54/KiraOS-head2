#include "kira_w42_graph_bm25.h"

#include <stdbool.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal pure-integer Q16.16 / Q24.8 math helpers (zero libm, zero .bss)
 * ------------------------------------------------------------------------- */

static uint32_t gbm25_sat_add_u32(uint32_t a, uint32_t b) {
    uint64_t sum = (uint64_t)a + (uint64_t)b;
    return (sum > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)sum;
}

/*
 * Compute ln(num / den) in Q16.16 for integer num >= den >= 1 using Q24
 * range reduction into [1, 2) and the arctanh series:
 *   ln(m) = 2 * (z + z^3/3 + z^5/5 + z^7/7), z = (m - 1) / (m + 1)
 */
static uint32_t gbm25_ln_ratio_q16(uint32_t num, uint32_t den) {
    const uint64_t one_q24 = 1ULL << 24;
    const uint64_t two_q24 = 2ULL << 24;
    const uint64_t ln2_q24 = 11629080ULL; /* round(ln(2) * 2^24) */

    if (den == 0u || num <= den) {
        return 0u;
    }

    uint64_t m = ((uint64_t)num << 24) / (uint64_t)den;
    uint32_t k = 0u;
    while (m >= two_q24) {
        m >>= 1u;
        ++k;
    }

    uint64_t z = ((m - one_q24) << 24) / (m + one_q24);
    uint64_t z2 = (z * z) >> 24;
    uint64_t z3 = (z2 * z) >> 24;
    uint64_t z5 = (z3 * z2) >> 24;
    uint64_t z7 = (z5 * z2) >> 24;

    uint64_t ln_m_q24 = 2ULL * (z + (z3 / 3ULL) + (z5 / 5ULL) + (z7 / 7ULL));
    uint64_t ln_total_q24 = ((uint64_t)k * ln2_q24) + ln_m_q24;
    uint64_t q16 = (ln_total_q24 + 128ULL) >> 8u;

    return (q16 > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)q16;
}

static uint32_t gbm25_doc_tf(const kira_w42_gbm25_index_t *idx,
                             uint32_t doc_id,
                             uint32_t term_hash) {
    uint16_t n = idx->term_count[doc_id];
    for (uint16_t i = 0u; i < n; ++i) {
        if (idx->terms[doc_id][i].hash == term_hash) {
            return idx->terms[doc_id][i].tf;
        }
    }
    return 0u;
}

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

int kira_w42_graph_bm25_init(kira_w42_gbm25_index_t *idx) {
    if (idx == NULL) {
        return KIRA_W42_GRAPH_BM25_ERR_ARGS;
    }
    memset(idx, 0, sizeof(*idx));
    return KIRA_W42_GRAPH_BM25_OK;
}

uint32_t kira_w42_graph_bm25_hash_term(const char *term, size_t len) {
    uint32_t h = 2166136261u;
    if (term == NULL) {
        return 0u;
    }
    for (size_t i = 0u; i < len; ++i) {
        h ^= (uint32_t)(unsigned char)term[i];
        h *= 16777619u;
    }
    return h;
}

int kira_w42_graph_bm25_add_doc(kira_w42_gbm25_index_t *idx,
                                const uint32_t *term_hashes,
                                size_t n_terms) {
    if (idx == NULL || n_terms == 0u || term_hashes == NULL) {
        return KIRA_W42_GRAPH_BM25_ERR_ARGS;
    }
    if (idx->doc_count >= KIRA_W42_GRAPH_BM25_MAX_DOCS) {
        return KIRA_W42_GRAPH_BM25_ERR_FULL;
    }

    uint32_t doc_id = idx->doc_count;
    uint16_t unique_count = 0u;

    for (size_t i = 0u; i < n_terms; ++i) {
        uint32_t h = term_hashes[i];
        bool found = false;
        for (uint16_t j = 0u; j < unique_count; ++j) {
            if (idx->terms[doc_id][j].hash == h) {
                idx->terms[doc_id][j].tf = gbm25_sat_add_u32(idx->terms[doc_id][j].tf, 1u);
                found = true;
                break;
            }
        }
        if (!found && unique_count < KIRA_W42_GRAPH_BM25_MAX_DOC_TERMS) {
            idx->terms[doc_id][unique_count].hash = h;
            idx->terms[doc_id][unique_count].tf = 1u;
            ++unique_count;
        }
    }

    uint32_t len_u32 = (n_terms > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)n_terms;
    idx->doc_len[doc_id] = len_u32;
    idx->term_count[doc_id] = unique_count;
    idx->adj_mask[doc_id] = 0u;
    idx->doc_count = doc_id + 1u;
    idx->total_len = gbm25_sat_add_u32(idx->total_len, len_u32);

    uint64_t avg_q16 = ((uint64_t)idx->total_len << KIRA_W42_GRAPH_BM25_Q16_SHIFT) /
                       (uint64_t)idx->doc_count;
    idx->avg_doc_len = (avg_q16 > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)avg_q16;

    return (int)doc_id;
}

int kira_w42_graph_bm25_link(kira_w42_gbm25_index_t *idx,
                             uint32_t a,
                             uint32_t b) {
    if (idx == NULL || a == b || a >= idx->doc_count || b >= idx->doc_count) {
        return KIRA_W42_GRAPH_BM25_ERR_ARGS;
    }
    idx->adj_mask[a] |= (1u << b);
    idx->adj_mask[b] |= (1u << a);
    return KIRA_W42_GRAPH_BM25_OK;
}

int kira_w42_graph_bm25_score(const kira_w42_gbm25_index_t *idx,
                              const uint32_t *query_hashes,
                              size_t n_hashes,
                              uint32_t *out_scores_q16,
                              size_t max_docs) {
    if (idx == NULL || out_scores_q16 == NULL) {
        return KIRA_W42_GRAPH_BM25_ERR_ARGS;
    }
    if (n_hashes > 0u && query_hashes == NULL) {
        return KIRA_W42_GRAPH_BM25_ERR_ARGS;
    }
    if (idx->doc_count > KIRA_W42_GRAPH_BM25_MAX_DOCS) {
        return KIRA_W42_GRAPH_BM25_ERR_ARGS;
    }

    uint32_t n_docs = idx->doc_count;
    size_t out_n = ((size_t)n_docs < max_docs) ? (size_t)n_docs : max_docs;
    for (size_t i = 0u; i < out_n; ++i) {
        out_scores_q16[i] = 0u;
    }
    if (n_docs == 0u || n_hashes == 0u || max_docs == 0u) {
        return KIRA_W42_GRAPH_BM25_OK;
    }

    const uint64_t k1_q16 = KIRA_W42_GRAPH_BM25_K1_Q16;
    const uint64_t k1_plus_1_q16 = k1_q16 + KIRA_W42_GRAPH_BM25_Q16_ONE;
    const uint64_t b_q16 = KIRA_W42_GRAPH_BM25_B_Q16;
    const uint64_t one_minus_b_q16 = KIRA_W42_GRAPH_BM25_Q16_ONE - b_q16;
    const uint64_t avg_dl_q16 = (idx->avg_doc_len > 0u)
                                    ? (uint64_t)idx->avg_doc_len
                                    : (uint64_t)KIRA_W42_GRAPH_BM25_Q16_ONE;

    uint32_t base_scores[KIRA_W42_GRAPH_BM25_MAX_DOCS];
    memset(base_scores, 0, sizeof(base_scores));

    /* Step 1: Integer Q16.16 Okapi BM25 base scores across all indexed documents */
    for (size_t qi = 0u; qi < n_hashes; ++qi) {
        uint32_t qh = query_hashes[qi];

        /* Deduplicate repeated query hashes */
        bool dup = false;
        for (size_t prev = 0u; prev < qi; ++prev) {
            if (query_hashes[prev] == qh) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }

        uint32_t df = 0u;
        for (uint32_t d = 0u; d < n_docs; ++d) {
            if (gbm25_doc_tf(idx, d, qh) > 0u) {
                ++df;
            }
        }
        if (df == 0u) {
            continue;
        }

        /* Smoothed RSJ IDF: ln(1 + (N - df + 0.5) / (df + 0.5)) = ln((2N + 2) / (2df + 1)) */
        uint32_t idf_q16 = gbm25_ln_ratio_q16((2u * n_docs) + 2u, (2u * df) + 1u);

        for (uint32_t d = 0u; d < n_docs; ++d) {
            uint32_t tf = gbm25_doc_tf(idx, d, qh);
            if (tf == 0u) {
                continue;
            }

            uint64_t dl_ratio_q16 = ((uint64_t)idx->doc_len[d] << 32u) / avg_dl_q16;
            uint64_t norm_q16 = one_minus_b_q16 + ((b_q16 * dl_ratio_q16 + 32768ULL) >> 16u);
            uint64_t k1_norm_q16 = (k1_q16 * norm_q16 + 32768ULL) >> 16u;

            uint64_t tf_q16 = (uint64_t)tf << 16u;
            uint64_t num = (uint64_t)tf * k1_plus_1_q16;
            uint64_t den = tf_q16 + k1_norm_q16;
            if (den == 0ULL) {
                continue;
            }

            uint64_t term_q16 = (num * (uint64_t)idf_q16) / den;
            uint32_t term_u32 = (term_q16 > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)term_q16;
            base_scores[d] = gbm25_sat_add_u32(base_scores[d], term_u32);
        }
    }

    /* Step 2: 1-hop (+25%) and 2-hop (+10%) entity-graph boost propagation */
    uint32_t valid_mask = (n_docs >= KIRA_W42_GRAPH_BM25_MAX_DOCS)
                              ? 0xFFFFFFFFu
                              : ((1u << n_docs) - 1u);

    for (size_t d_sz = 0u; d_sz < out_n; ++d_sz) {
        uint32_t d = (uint32_t)d_sz;
        uint32_t self_bit = 1u << d;
        uint32_t hop1_mask = idx->adj_mask[d] & valid_mask & ~self_bit;
        uint32_t hop2_mask = 0u;

        for (uint32_t u = 0u; u < n_docs; ++u) {
            if ((hop1_mask & (1u << u)) != 0u) {
                hop2_mask |= idx->adj_mask[u];
            }
        }
        hop2_mask &= valid_mask;
        hop2_mask &= ~(hop1_mask | self_bit);

        uint32_t total = base_scores[d];
        for (uint32_t u = 0u; u < n_docs; ++u) {
            uint32_t bit = 1u << u;
            if ((hop1_mask & bit) != 0u) {
                uint32_t boost1 = (uint32_t)(((uint64_t)base_scores[u] *
                                              KIRA_W42_GRAPH_BM25_HOP1_NUM) /
                                             KIRA_W42_GRAPH_BM25_HOP_DEN);
                total = gbm25_sat_add_u32(total, boost1);
            } else if ((hop2_mask & bit) != 0u) {
                uint32_t boost2 = (uint32_t)(((uint64_t)base_scores[u] *
                                              KIRA_W42_GRAPH_BM25_HOP2_NUM) /
                                             KIRA_W42_GRAPH_BM25_HOP_DEN);
                total = gbm25_sat_add_u32(total, boost2);
            }
        }
        out_scores_q16[d_sz] = total;
    }

    return KIRA_W42_GRAPH_BM25_OK;
}

int kira_w42_graph_bm25_rank(const uint32_t *scores_q16,
                             size_t n_docs,
                             uint32_t *out_order) {
    if (scores_q16 == NULL || out_order == NULL || n_docs > KIRA_W42_GRAPH_BM25_MAX_DOCS) {
        return KIRA_W42_GRAPH_BM25_ERR_ARGS;
    }

    for (size_t i = 0u; i < n_docs; ++i) {
        out_order[i] = (uint32_t)i;
    }

    /* Stable insertion sort: descending score, ascending doc_id on ties */
    for (size_t i = 1u; i < n_docs; ++i) {
        uint32_t key_id = out_order[i];
        uint32_t key_score = scores_q16[key_id];
        size_t j = i;
        while (j > 0u) {
            uint32_t prev_id = out_order[j - 1u];
            uint32_t prev_score = scores_q16[prev_id];
            bool should_move = (key_score > prev_score) ||
                               (key_score == prev_score && key_id < prev_id);
            if (!should_move) {
                break;
            }
            out_order[j] = prev_id;
            --j;
        }
        out_order[j] = key_id;
    }

    return KIRA_W42_GRAPH_BM25_OK;
}

/* -------------------------------------------------------------------------
 * Self-test (0 B static .bss; caller-owned stack index)
 * ------------------------------------------------------------------------- */

int kira_w42_graph_bm25_selftest(void) {
    kira_w42_gbm25_index_t idx;
    uint32_t scores[KIRA_W42_GRAPH_BM25_MAX_DOCS];
    uint32_t order[KIRA_W42_GRAPH_BM25_MAX_DOCS];

    /* 1. Argument validation */
    if (kira_w42_graph_bm25_init(NULL) != KIRA_W42_GRAPH_BM25_ERR_ARGS) {
        return -1;
    }
    if (kira_w42_graph_bm25_init(&idx) != KIRA_W42_GRAPH_BM25_OK) {
        return -2;
    }
    if (kira_w42_graph_bm25_add_doc(&idx, NULL, 1u) != KIRA_W42_GRAPH_BM25_ERR_ARGS) {
        return -3;
    }

    /* 2. Build 4-doc chain: 0 -- 1 -- 2, and isolated doc 3 */
    const uint32_t h_kernel = kira_w42_graph_bm25_hash_term("kernel", 6u);
    const uint32_t h_sched  = kira_w42_graph_bm25_hash_term("sched", 5u);
    const uint32_t h_gpu    = kira_w42_graph_bm25_hash_term("gpu", 3u);
    const uint32_t h_audio  = kira_w42_graph_bm25_hash_term("audio", 5u);
    const uint32_t h_common = kira_w42_graph_bm25_hash_term("kira", 4u);

    const uint32_t d0[] = { h_kernel, h_kernel, h_common };
    const uint32_t d1[] = { h_sched, h_common, h_common };
    const uint32_t d2[] = { h_gpu, h_common, h_common };
    const uint32_t d3[] = { h_audio, h_common, h_common };

    if (kira_w42_graph_bm25_add_doc(&idx, d0, 3u) != 0) {
        return -4;
    }
    if (kira_w42_graph_bm25_add_doc(&idx, d1, 3u) != 1) {
        return -5;
    }
    if (kira_w42_graph_bm25_add_doc(&idx, d2, 3u) != 2) {
        return -6;
    }
    if (kira_w42_graph_bm25_add_doc(&idx, d3, 3u) != 3) {
        return -7;
    }

    /* Self-loop and out-of-range links must be rejected */
    if (kira_w42_graph_bm25_link(&idx, 0u, 0u) != KIRA_W42_GRAPH_BM25_ERR_ARGS) {
        return -8;
    }
    if (kira_w42_graph_bm25_link(&idx, 0u, 4u) != KIRA_W42_GRAPH_BM25_ERR_ARGS) {
        return -9;
    }
    if (kira_w42_graph_bm25_link(&idx, 0u, 1u) != KIRA_W42_GRAPH_BM25_OK) {
        return -10;
    }
    if (kira_w42_graph_bm25_link(&idx, 1u, 2u) != KIRA_W42_GRAPH_BM25_OK) {
        return -11;
    }

    /* 3. Verify exact 1-hop (+25%) and 2-hop (+10%) propagation */
    const uint32_t q1[] = { h_kernel, h_kernel }; /* duplicate hash deduplicated */
    if (kira_w42_graph_bm25_score(&idx, q1, 2u, scores, 4u) != KIRA_W42_GRAPH_BM25_OK) {
        return -12;
    }
    if (scores[0] == 0u) {
        return -13;
    }
    if (scores[1] != (scores[0] / 4u)) {
        return -14;
    }
    if (scores[2] != (scores[0] / 10u)) {
        return -15;
    }
    if (scores[3] != 0u) {
        return -16;
    }
    if (!(scores[0] > scores[1] && scores[1] > scores[2] && scores[2] > scores[3])) {
        return -17;
    }

    /* 4. Deterministic ranking check */
    if (kira_w42_graph_bm25_rank(scores, 4u, order) != KIRA_W42_GRAPH_BM25_OK) {
        return -18;
    }
    if (order[0] != 0u || order[1] != 1u || order[2] != 2u || order[3] != 3u) {
        return -19;
    }

    /* 5. Triangle must not double-count a 1-hop neighbor as 2-hop */
    if (kira_w42_graph_bm25_link(&idx, 0u, 2u) != KIRA_W42_GRAPH_BM25_OK) {
        return -20;
    }
    if (kira_w42_graph_bm25_score(&idx, q1, 1u, scores, 4u) != KIRA_W42_GRAPH_BM25_OK) {
        return -21;
    }
    if (scores[2] != (scores[0] / 4u)) {
        return -22;
    }

    /* 6. Length normalization (b=0.75): shorter doc outranks longer doc with same tf */
    if (kira_w42_graph_bm25_init(&idx) != KIRA_W42_GRAPH_BM25_OK) {
        return -23;
    }
    const uint32_t d_short[] = { h_kernel, h_common };
    const uint32_t d_long[]  = { h_kernel, h_common, h_common, h_common, h_common, h_common };
    if (kira_w42_graph_bm25_add_doc(&idx, d_short, 2u) != 0) {
        return -24;
    }
    if (kira_w42_graph_bm25_add_doc(&idx, d_long, 6u) != 1) {
        return -25;
    }
    if (kira_w42_graph_bm25_score(&idx, &h_kernel, 1u, scores, 2u) != KIRA_W42_GRAPH_BM25_OK) {
        return -26;
    }
    if (!(scores[0] > scores[1] && scores[1] > 0u)) {
        return -27;
    }

    /* 7. Capacity limit (32 docs max, 33rd returns ERR_FULL) */
    if (kira_w42_graph_bm25_init(&idx) != KIRA_W42_GRAPH_BM25_OK) {
        return -28;
    }
    for (uint32_t i = 0u; i < KIRA_W42_GRAPH_BM25_MAX_DOCS; ++i) {
        if (kira_w42_graph_bm25_add_doc(&idx, &h_common, 1u) != (int)i) {
            return -29;
        }
    }
    if (kira_w42_graph_bm25_add_doc(&idx, &h_common, 1u) != KIRA_W42_GRAPH_BM25_ERR_FULL) {
        return -30;
    }
    if (kira_w42_graph_bm25_score(&idx, &h_common, 1u, scores, KIRA_W42_GRAPH_BM25_MAX_DOCS) !=
        KIRA_W42_GRAPH_BM25_OK) {
        return -31;
    }
    if (kira_w42_graph_bm25_rank(scores, KIRA_W42_GRAPH_BM25_MAX_DOCS, order) !=
        KIRA_W42_GRAPH_BM25_OK) {
        return -32;
    }
    /* All 32 docs have identical score -> tie-break must preserve 0..31 ascending order */
    for (uint32_t i = 0u; i < KIRA_W42_GRAPH_BM25_MAX_DOCS; ++i) {
        if (order[i] != i) {
            return -33;
        }
    }

    return KIRA_W42_GRAPH_BM25_OK;
}
