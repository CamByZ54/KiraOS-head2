#include "kira_filtered_rag.h"

#include <float.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal ASCII & tokenization helpers (code-aware: [A-Za-z0-9_])
 * ------------------------------------------------------------------------- */

static unsigned char frag_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool frag_is_tok_char(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c == '_');
}

/* mode: 0 = substring, 1 = ext (delimited by \0 . / \), 2 = ext + (- _) */
static bool frag_match_ci(const char *hay, const char *needle, int mode) {
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; ++p) {
        size_t i = 0u;
        while (i < nlen && p[i] != '\0' &&
               frag_lower((unsigned char)p[i]) == (unsigned char)needle[i]) {
            ++i;
        }
        if (i == nlen) {
            if (mode == 0) {
                return true;
            }
            char nx = p[nlen];
            if (nx == '\0' || nx == '.' || nx == '/' || nx == '\\' ||
                (mode == 2 && (nx == '-' || nx == '_'))) {
                return true;
            }
        }
    }
    return false;
}

/* -------------------------------------------------------------------------
 * ACORN security predicates (secret-path deny + capability scope dominance)
 * ------------------------------------------------------------------------- */

static bool frag_path_has_traversal_or_ctrl(const char *path) {
    if (path[0] == '\0') {
        return true;
    }
    for (size_t i = 0u; path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7Fu) {
            return true;
        }
        if (c == '.' && path[i + 1u] == '.') {
            bool left_sep = (i == 0u || path[i - 1u] == '/' || path[i - 1u] == '\\');
            char right = path[i + 2u];
            bool right_sep = (right == '\0' || right == '/' || right == '\\');
            if (left_sep && right_sep) {
                return true;
            }
        }
    }
    return false;
}

bool kira_frag_path_is_denied(const char *path) {
    if (path == NULL || frag_path_has_traversal_or_ctrl(path)) {
        return true; /* Fail-closed on NULL, empty, control chars, or '..' traversal */
    }
    return frag_match_ci(path, ".env", 2) ||
           frag_match_ci(path, ".pem", 1) ||
           frag_match_ci(path, ".key", 1) ||
           frag_match_ci(path, "id_rsa", 0) ||
           frag_match_ci(path, "credentials", 0);
}

bool kira_frag_scope_allows(uint64_t doc_scope_mask, uint64_t allowed_scope_mask) {
    return doc_scope_mask != 0ULL &&
           allowed_scope_mask != 0ULL &&
           (doc_scope_mask & allowed_scope_mask) == doc_scope_mask;
}

/* -------------------------------------------------------------------------
 * 1-Bit Rotational Quantization (2-round Rademacher + FWHT + sign packing)
 * ------------------------------------------------------------------------- */

static void frag_rademacher_fwht_128(float v[KIRA_FRAG_DIM], uint32_t seed) {
    uint32_t s = seed;
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        if ((s & 1u) != 0u) {
            v[i] = -v[i];
        }
    }
    for (size_t len = 1u; len < KIRA_FRAG_DIM; len <<= 1u) {
        for (size_t i = 0u; i < KIRA_FRAG_DIM; i += (len << 1u)) {
            for (size_t j = 0u; j < len; ++j) {
                float a = v[i + j];
                float b = v[i + j + len];
                v[i + j] = a + b;
                v[i + j + len] = a - b;
            }
        }
    }
}

int kira_frag_rq_encode(const float vec[KIRA_FRAG_DIM], kira_frag_rq128_t *out) {
    if (vec == NULL || out == NULL) {
        return KIRA_FRAG_ERR_ARGS;
    }
    out->bits[0] = 0ULL;
    out->bits[1] = 0ULL;

    float max_abs = 0.0f;
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        if (!isfinite(vec[i])) {
            return KIRA_FRAG_ERR_NONFINITE;
        }
        float a = fabsf(vec[i]);
        if (a > max_abs) {
            max_abs = a;
        }
    }
    if (max_abs <= 1e-30f) {
        out->bits[0] = 0ULL;
        out->bits[1] = 0ULL;
        return KIRA_FRAG_ERR_ARGS;
    }

    float buf[KIRA_FRAG_DIM];
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        buf[i] = vec[i] / max_abs;
    }

    /* Two-round orthogonal Rademacher + FWHT spreads every basis vector
     * (including e_0) isotropically across all 128 sign coordinates. */
    frag_rademacher_fwht_128(buf, 0x9E3779B9u ^ KIRA_FRAG_DIM);
    frag_rademacher_fwht_128(buf, 0x85EBCA6Bu ^ KIRA_FRAG_DIM);

    uint64_t b0 = 0ULL;
    uint64_t b1 = 0ULL;
    for (size_t i = 0u; i < 64u; ++i) {
        if (buf[i] >= 0.0f) {
            b0 |= (1ULL << i);
        }
        if (buf[i + 64u] >= 0.0f) {
            b1 |= (1ULL << i);
        }
    }
    out->bits[0] = b0;
    out->bits[1] = b1;
    return KIRA_FRAG_OK;
}

uint32_t kira_frag_rq_hamming(const kira_frag_rq128_t *a, const kira_frag_rq128_t *b) {
    if (a == NULL || b == NULL) {
        return UINT32_MAX;
    }
    return (uint32_t)__builtin_popcountll((unsigned long long)(a->bits[0] ^ b->bits[0])) +
           (uint32_t)__builtin_popcountll((unsigned long long)(a->bits[1] ^ b->bits[1]));
}

float kira_frag_rq_similarity(const kira_frag_rq128_t *a, const kira_frag_rq128_t *b) {
    uint32_t h = kira_frag_rq_hamming(a, b);
    return (h > KIRA_FRAG_DIM) ? -1.0f : (1.0f - ((float)h * (2.0f / (float)KIRA_FRAG_DIM)));
}

/* -------------------------------------------------------------------------
 * Tokenization (FNV-1a 64-bit over lowercased [A-Za-z0-9_]) & BM25 helpers
 * ------------------------------------------------------------------------- */

static const unsigned char *frag_next_tok_hash(const unsigned char *p, uint64_t *out_h) {
    while (*p != '\0' && !frag_is_tok_char(*p)) {
        ++p;
    }
    if (*p == '\0') {
        return NULL;
    }
    uint64_t h = 14695981039346656037ULL;
    while (*p != '\0' && frag_is_tok_char(*p)) {
        h ^= (uint64_t)frag_lower(*p++);
        h *= 1099511628211ULL;
    }
    *out_h = h;
    return p;
}

static uint32_t frag_doc_tf(const kira_frag_doc_t *doc, uint64_t hash) {
    uint16_t n_terms = (doc->unique_terms <= KIRA_FRAG_MAX_DOC_TERMS)
                           ? doc->unique_terms
                           : (uint16_t)KIRA_FRAG_MAX_DOC_TERMS;
    for (uint16_t i = 0u; i < n_terms; ++i) {
        if (doc->terms[i].hash == hash) {
            return doc->terms[i].tf;
        }
    }
    return 0u;
}

/* -------------------------------------------------------------------------
 * Deterministic ranking comparators (strict weak ordering, NaN-safe)
 * ------------------------------------------------------------------------- */

typedef struct {
    uint16_t idx;
    uint64_t doc_id;
    float    score;
} frag_rank_item_t;

static int frag_cmp_double_desc(double a, double b) {
    bool na = isnan(a);
    bool nb = isnan(b);
    if (na || nb) {
        return (na == nb) ? 0 : (na ? 1 : -1);
    }
    if (a > b) {
        return -1;
    }
    if (a < b) {
        return 1;
    }
    return 0;
}

static int frag_cmp_rank_desc(const void *a, const void *b) {
    const frag_rank_item_t *ra = (const frag_rank_item_t *)a;
    const frag_rank_item_t *rb = (const frag_rank_item_t *)b;
    int cmp = frag_cmp_double_desc((double)ra->score, (double)rb->score);
    if (cmp != 0) {
        return cmp;
    }
    return (ra->doc_id < rb->doc_id) ? -1 : (ra->doc_id > rb->doc_id);
}

static int frag_cmp_hit_desc(const void *a, const void *b) {
    const kira_frag_hit_t *ha = (const kira_frag_hit_t *)a;
    const kira_frag_hit_t *hb = (const kira_frag_hit_t *)b;
    int cmp = frag_cmp_double_desc((double)ha->score, (double)hb->score);
    if (cmp != 0) {
        return cmp;
    }
    double sa = (double)ha->bm25_score + (double)ha->rq_score;
    double sb = (double)hb->bm25_score + (double)hb->rq_score;
    cmp = frag_cmp_double_desc(sa, sb);
    if (cmp != 0) {
        return cmp;
    }
    return (ha->doc_id < hb->doc_id) ? -1 : (ha->doc_id > hb->doc_id);
}

/* -------------------------------------------------------------------------
 * Public lifecycle & document management API
 * ------------------------------------------------------------------------- */

void kira_frag_init(kira_frag_index_t *idx) {
    if (idx == NULL) {
        return;
    }
    memset(idx, 0, sizeof(*idx));
    idx->bm25_k1 = KIRA_FRAG_BM25_K1;
    idx->bm25_b  = KIRA_FRAG_BM25_B;
    idx->wrrf_k  = KIRA_FRAG_WRRF_K;
}

void kira_frag_clear(kira_frag_index_t *idx) {
    if (idx == NULL) {
        return;
    }
    float k1 = idx->bm25_k1;
    float b  = idx->bm25_b;
    float rk = idx->wrrf_k;
    memset(idx->docs, 0, sizeof(idx->docs));
    idx->count = 0u;
    idx->blocked_secret_docs = 0u;
    idx->bm25_k1 = (isfinite(k1) && k1 > 0.0f) ? k1 : KIRA_FRAG_BM25_K1;
    idx->bm25_b  = (isfinite(b) && b >= 0.0f && b <= 1.0f) ? b : KIRA_FRAG_BM25_B;
    idx->wrrf_k  = (isfinite(rk) && rk > 0.0f) ? rk : KIRA_FRAG_WRRF_K;
}

size_t kira_frag_count(const kira_frag_index_t *idx) {
    if (idx == NULL) {
        return 0u;
    }
    return (idx->count <= KIRA_FRAG_MAX_DOCS) ? (size_t)idx->count : (size_t)KIRA_FRAG_MAX_DOCS;
}

int kira_frag_add_doc(kira_frag_index_t *idx,
                      uint64_t doc_id,
                      uint64_t scope_mask,
                      const char *path,
                      const char *text,
                      const float *embedding_128) {
    if (idx == NULL || path == NULL || text == NULL ||
        scope_mask == 0ULL || idx->count > KIRA_FRAG_MAX_DOCS) {
        return KIRA_FRAG_ERR_ARGS;
    }
    if (kira_frag_path_is_denied(path)) {
        if (idx->blocked_secret_docs < UINT32_MAX) {
            idx->blocked_secret_docs += 1u;
        }
        return KIRA_FRAG_ERR_DENIED;
    }

    kira_frag_rq128_t rq_code = {{0ULL, 0ULL}};
    bool has_vec = false;
    if (embedding_128 != NULL) {
        int rc = kira_frag_rq_encode(embedding_128, &rq_code);
        if (rc != KIRA_FRAG_OK) {
            return rc;
        }
        has_vec = true;
    }

    uint32_t slot = idx->count;
    for (uint32_t i = 0u; i < idx->count; ++i) {
        if (idx->docs[i].doc_id == doc_id) {
            slot = i;
            break;
        }
    }
    if (slot == idx->count && idx->count >= KIRA_FRAG_MAX_DOCS) {
        return KIRA_FRAG_ERR_FULL;
    }

    /* Stage into a local copy so upserts remain atomic and alias-safe */
    kira_frag_doc_t staged;
    memset(&staged, 0, sizeof(staged));
    staged.doc_id = doc_id;
    staged.scope_mask = scope_mask;
    staged.rq = rq_code;
    staged.has_vec = has_vec;

    size_t plen = 0u;
    while (plen + 1u < KIRA_FRAG_MAX_PATH && path[plen] != '\0') {
        ++plen;
    }
    if (plen > 0u) {
        memcpy(staged.path, path, plen);
    }
    staged.path[plen] = '\0';

    const unsigned char *p = (const unsigned char *)text;
    uint64_t h = 0ULL;
    while ((p = frag_next_tok_hash(p, &h)) != NULL) {
        if (staged.token_count < UINT32_MAX) {
            staged.token_count += 1u;
        }
        uint16_t i = 0u;
        for (; i < staged.unique_terms; ++i) {
            if (staged.terms[i].hash == h) {
                if (staged.terms[i].tf < UINT32_MAX) {
                    staged.terms[i].tf += 1u;
                }
                break;
            }
        }
        if (i == staged.unique_terms && staged.unique_terms < KIRA_FRAG_MAX_DOC_TERMS) {
            staged.terms[staged.unique_terms].hash = h;
            staged.terms[staged.unique_terms].tf = 1u;
            staged.unique_terms += 1u;
        }
    }

    idx->docs[slot] = staged;
    if (slot == idx->count) {
        idx->count += 1u;
    }
    return KIRA_FRAG_OK;
}

int kira_frag_remove_doc(kira_frag_index_t *idx, uint64_t doc_id) {
    if (idx == NULL || idx->count > KIRA_FRAG_MAX_DOCS) {
        return KIRA_FRAG_ERR_ARGS;
    }
    for (uint32_t i = 0u; i < idx->count; ++i) {
        if (idx->docs[i].doc_id == doc_id) {
            uint32_t last = idx->count - 1u;
            if (i != last) {
                idx->docs[i] = idx->docs[last];
            }
            memset(&idx->docs[last], 0, sizeof(idx->docs[last]));
            idx->count -= 1u;
            return KIRA_FRAG_OK;
        }
    }
    return KIRA_FRAG_ERR_NOT_FOUND;
}

/* -------------------------------------------------------------------------
 * ACORN Pre-Filtered Hybrid Search (BM25 + 1-Bit RQ + k=10 WRRF)
 * ------------------------------------------------------------------------- */

size_t kira_frag_search(const kira_frag_index_t *idx,
                        uint64_t allowed_scope_mask,
                        const char *query_text,
                        const float *query_vec_128,
                        float w_bm25,
                        float w_vec,
                        size_t top_k,
                        kira_frag_hit_t *out_hits) {
    if (idx == NULL || out_hits == NULL || top_k == 0u ||
        idx->count == 0u || idx->count > KIRA_FRAG_MAX_DOCS ||
        allowed_scope_mask == 0ULL) {
        return 0u;
    }

    bool use_bm25 = (query_text != NULL && query_text[0] != '\0' &&
                     isfinite(w_bm25) && w_bm25 > 0.0f);
    bool use_vec  = (query_vec_128 != NULL &&
                     isfinite(w_vec) && w_vec > 0.0f);
    if (!use_bm25 && !use_vec) {
        return 0u;
    }

    kira_frag_rq128_t q_rq = {{0ULL, 0ULL}};
    if (use_vec && kira_frag_rq_encode(query_vec_128, &q_rq) != KIRA_FRAG_OK) {
        return 0u;
    }

    /* Step 1: ACORN predicate pre-filter BEFORE any scoring or IDF stats */
    uint16_t elig[KIRA_FRAG_MAX_DOCS];
    kira_frag_hit_t cands[KIRA_FRAG_MAX_DOCS];
    size_t n_elig = 0u;
    uint64_t elig_tokens = 0ULL;

    for (uint32_t i = 0u; i < idx->count; ++i) {
        const kira_frag_doc_t *d = &idx->docs[i];
        if (memchr(d->path, '\0', KIRA_FRAG_MAX_PATH) != NULL &&
            !kira_frag_path_is_denied(d->path) &&
            kira_frag_scope_allows(d->scope_mask, allowed_scope_mask)) {
            elig[n_elig] = (uint16_t)i;
            cands[n_elig].doc_id     = d->doc_id;
            cands[n_elig].scope_mask = d->scope_mask;
            cands[n_elig].score      = 0.0f;
            cands[n_elig].bm25_score = 0.0f;
            cands[n_elig].rq_score   = 0.0f;
            cands[n_elig].bm25_rank  = 0u;
            cands[n_elig].rq_rank    = 0u;
            elig_tokens += (uint64_t)d->token_count;
            ++n_elig;
        }
    }
    if (n_elig == 0u) {
        return 0u;
    }

    frag_rank_item_t rank_buf[KIRA_FRAG_MAX_DOCS];

    /* Step 2: Exact Okapi BM25 strictly over eligible subset */
    if (use_bm25 && elig_tokens > 0ULL) {
        uint64_t q_hashes[KIRA_FRAG_MAX_QUERY_TERMS];
        size_t n_q = 0u;
        const unsigned char *p = (const unsigned char *)query_text;
        uint64_t h = 0ULL;
        while (n_q < KIRA_FRAG_MAX_QUERY_TERMS && (p = frag_next_tok_hash(p, &h)) != NULL) {
            size_t i = 0u;
            for (; i < n_q && q_hashes[i] != h; ++i) {}
            if (i == n_q) {
                q_hashes[n_q++] = h;
            }
        }

        if (n_q > 0u) {
            double n_d = (double)n_elig;
            double avgdl = (double)elig_tokens / n_d;
            double k1 = (isfinite(idx->bm25_k1) && idx->bm25_k1 > 0.0f)
                            ? (double)idx->bm25_k1 : (double)KIRA_FRAG_BM25_K1;
            double b  = (isfinite(idx->bm25_b) && idx->bm25_b >= 0.0f && idx->bm25_b <= 1.0f)
                            ? (double)idx->bm25_b : (double)KIRA_FRAG_BM25_B;

            double idfs[KIRA_FRAG_MAX_QUERY_TERMS];
            for (size_t t = 0u; t < n_q; ++t) {
                size_t df = 0u;
                for (size_t e = 0u; e < n_elig; ++e) {
                    if (frag_doc_tf(&idx->docs[elig[e]], q_hashes[t]) > 0u) {
                        ++df;
                    }
                }
                double inner = ((n_d - (double)df + 0.5) / ((double)df + 0.5)) + 1.0;
                idfs[t] = (inner > 0.0) ? log(inner) : 0.0;
            }

            size_t n_matched = 0u;
            for (size_t e = 0u; e < n_elig; ++e) {
                const kira_frag_doc_t *d = &idx->docs[elig[e]];
                if (d->token_count == 0u || !(avgdl > 0.0)) {
                    continue;
                }
                double norm = k1 * (1.0 - b + b * ((double)d->token_count / avgdl));
                double score_d = 0.0;
                for (size_t t = 0u; t < n_q; ++t) {
                    uint32_t tf = frag_doc_tf(d, q_hashes[t]);
                    if (tf > 0u) {
                        double tff = (double)tf;
                        double denom = tff + norm;
                        if (denom > 0.0 && isfinite(denom)) {
                            score_d += idfs[t] * ((tff * (k1 + 1.0)) / denom);
                        }
                    }
                }
                if (score_d > 0.0 && isfinite(score_d)) {
                    float score = (score_d > (double)FLT_MAX) ? FLT_MAX : (float)score_d;
                    cands[e].bm25_score = score;
                    rank_buf[n_matched].idx    = (uint16_t)e;
                    rank_buf[n_matched].doc_id = d->doc_id;
                    rank_buf[n_matched].score  = score;
                    ++n_matched;
                }
            }
            if (n_matched > 0u) {
                qsort(rank_buf, n_matched, sizeof(rank_buf[0]), frag_cmp_rank_desc);
                for (size_t r = 0u; r < n_matched; ++r) {
                    cands[rank_buf[r].idx].bm25_rank = (uint32_t)(r + 1u);
                }
            }
        }
    }

    /* Step 3: 1-Bit RQ Hamming Popcount similarity strictly over eligible subset */
    if (use_vec) {
        size_t n_vec = 0u;
        for (size_t e = 0u; e < n_elig; ++e) {
            const kira_frag_doc_t *d = &idx->docs[elig[e]];
            if (!d->has_vec) {
                continue;
            }
            float sim = kira_frag_rq_similarity(&d->rq, &q_rq);
            cands[e].rq_score = sim;
            rank_buf[n_vec].idx    = (uint16_t)e;
            rank_buf[n_vec].doc_id = d->doc_id;
            rank_buf[n_vec].score  = sim;
            ++n_vec;
        }
        if (n_vec > 0u) {
            qsort(rank_buf, n_vec, sizeof(rank_buf[0]), frag_cmp_rank_desc);
            for (size_t r = 0u; r < n_vec; ++r) {
                cands[rank_buf[r].idx].rq_rank = (uint32_t)(r + 1u);
            }
        }
    }

    /* Step 4: k=10 Weighted Reciprocal Rank Fusion (WRRF) in-place compaction */
    double rk = (isfinite(idx->wrrf_k) && idx->wrrf_k > 0.0f)
                    ? (double)idx->wrrf_k : (double)KIRA_FRAG_WRRF_K;
    size_t n_hits = 0u;
    for (size_t e = 0u; e < n_elig; ++e) {
        if (cands[e].bm25_rank == 0u && cands[e].rq_rank == 0u) {
            continue;
        }
        float score = 0.0f;
        if (use_bm25 && use_vec) {
            double score_d = 0.0;
            if (cands[e].bm25_rank > 0u) {
                score_d += (double)w_bm25 / (rk + (double)cands[e].bm25_rank);
            }
            if (cands[e].rq_rank > 0u) {
                score_d += (double)w_vec / (rk + (double)cands[e].rq_rank);
            }
            if (isfinite(score_d)) {
                score = (score_d > (double)FLT_MAX) ? FLT_MAX : (float)score_d;
            }
        } else {
            score = use_bm25 ? cands[e].bm25_score : cands[e].rq_score;
        }
        cands[e].score = score;
        if (n_hits != e) {
            cands[n_hits] = cands[e];
        }
        ++n_hits;
    }

    if (n_hits > 1u) {
        qsort(cands, n_hits, sizeof(cands[0]), frag_cmp_hit_desc);
    }

    size_t n_out = (top_k < n_hits) ? top_k : n_hits;
    if (n_out > 0u) {
        memcpy(out_hits, cands, n_out * sizeof(kira_frag_hit_t));
    }
    return n_out;
}

int kira_filtered_rag_acl_check(uint64_t caller_tenant_id,
                                uint64_t doc_tenant_id,
                                uint32_t caller_role_mask,
                                uint32_t doc_required_mask,
                                int doc_quarantined) {
    if (caller_tenant_id == 0ULL || doc_tenant_id == 0ULL) {
        return KIRA_FRAG_ERR_ARGS;
    }
    if (doc_quarantined != 0) {
        return KIRA_FRAG_ERR_DENIED;
    }
    if (caller_tenant_id != doc_tenant_id) {
        return KIRA_FRAG_ERR_DENIED;
    }
    if ((caller_role_mask & doc_required_mask) != doc_required_mask) {
        return KIRA_FRAG_ERR_DENIED;
    }
    return KIRA_FRAG_OK;
}

int kira_filtered_rag_acl_selftest(void) {
    if (kira_filtered_rag_acl_check(0ULL, 100ULL, 0x3u, 0x1u, 0) != KIRA_FRAG_ERR_ARGS ||
        kira_filtered_rag_acl_check(100ULL, 0ULL, 0x3u, 0x1u, 0) != KIRA_FRAG_ERR_ARGS ||
        kira_filtered_rag_acl_check(0ULL, 0ULL, 0x3u, 0x0u, 0) != KIRA_FRAG_ERR_ARGS) {
        return -1;
    }
    if (kira_filtered_rag_acl_check(100ULL, 100ULL, 0x3u, 0x1u, 1) != KIRA_FRAG_ERR_DENIED ||
        kira_filtered_rag_acl_check(100ULL, 100ULL, 0x3u, 0x0u, -1) != KIRA_FRAG_ERR_DENIED) {
        return -2;
    }
    if (kira_filtered_rag_acl_check(100ULL, 200ULL, 0xFFFFFFFFu, 0x0u, 0) != KIRA_FRAG_ERR_DENIED) {
        return -3;
    }
    if (kira_filtered_rag_acl_check(100ULL, 100ULL, 0x1u, 0x3u, 0) != KIRA_FRAG_ERR_DENIED ||
        kira_filtered_rag_acl_check(100ULL, 100ULL, 0x0u, 0x1u, 0) != KIRA_FRAG_ERR_DENIED) {
        return -4;
    }
    if (kira_filtered_rag_acl_check(100ULL, 100ULL, 0x3u, 0x3u, 0) != KIRA_FRAG_OK ||
        kira_filtered_rag_acl_check(100ULL, 100ULL, 0x7u, 0x3u, 0) != KIRA_FRAG_OK ||
        kira_filtered_rag_acl_check(100ULL, 100ULL, 0x0u, 0x0u, 0) != KIRA_FRAG_OK) {
        return -5;
    }
    return KIRA_FRAG_OK;
}

int kira_frag_selftest(void) {
    if (!kira_frag_path_is_denied("/app/.env") ||
        !kira_frag_path_is_denied("/home/u/.ssh/id_rsa") ||
        !kira_frag_path_is_denied("tls.pem") ||
        !kira_frag_path_is_denied("priv.key") ||
        !kira_frag_path_is_denied("aws/credentials") ||
        !kira_frag_path_is_denied("../etc/passwd") ||
        !kira_frag_path_is_denied("src/..\\secret") ||
        !kira_frag_path_is_denied("") ||
        !kira_frag_path_is_denied("src/bad\npath") ||
        kira_frag_path_is_denied("src/auth_config.c")) {
        return -1;
    }
    if (!kira_frag_scope_allows(0x1ULL, 0x3ULL) ||
        kira_frag_scope_allows(0x2ULL, 0x1ULL) ||
        kira_frag_scope_allows(0x0ULL, 0x1ULL)) {
        return -2;
    }
    float v[KIRA_FRAG_DIM];
    float neg[KIRA_FRAG_DIM];
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        v[i] = (float)((int)((i * 37u + 13u) % 29u) - 14);
        neg[i] = -v[i];
    }
    kira_frag_rq128_t a, b;
    if (kira_frag_rq_encode(v, &a) != KIRA_FRAG_OK ||
        kira_frag_rq_encode(neg, &b) != KIRA_FRAG_OK) {
        return -3;
    }
    if (kira_frag_rq_hamming(&a, &a) != 0u ||
        kira_frag_rq_hamming(&a, &b) != KIRA_FRAG_DIM) {
        return -4;
    }
    if (kira_filtered_rag_acl_selftest() != KIRA_FRAG_OK) {
        return -5;
    }
    return KIRA_FRAG_OK;
}
