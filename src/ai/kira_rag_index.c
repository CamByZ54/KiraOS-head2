#include "kira_rag_index.h"

#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Internal helpers */

static bool kira_rag_is_ascii_alnum(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z');
}

static char kira_rag_to_lower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return (char)c;
}

/* Bounded string length scan to avoid unbounded walks on oversized inputs */
static size_t kira_rag_strnlen_bounded(const char *s, size_t max_len) {
    if (s == NULL) {
        return 0U;
    }
    size_t n = 0U;
    while (n < max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

/*
 * Trim `len` bytes of `s` backward so truncation never splits a multi-byte UTF-8 sequence.
 */
static size_t kira_rag_utf8_trim_len(const char *s, size_t len) {
    if (s == NULL || len == 0U) {
        return 0U;
    }

    size_t pos = len - 1U;
    while (pos > 0U && (((unsigned char)s[pos] & 0xC0U) == 0x80U)) {
        --pos;
    }

    unsigned char lead = (unsigned char)s[pos];
    size_t expected = 0U;
    if ((lead & 0x80U) == 0x00U) {
        expected = 1U;
    } else if ((lead & 0xE0U) == 0xC0U) {
        expected = 2U;
    } else if ((lead & 0xF0U) == 0xE0U) {
        expected = 3U;
    } else if ((lead & 0xF8U) == 0xF0U) {
        expected = 4U;
    } else {
        /* Orphan continuation byte or invalid leading byte at truncation edge */
        return pos;
    }

    if ((len - pos) < expected) {
        return pos;
    }
    return len;
}

/*
 * Extract a sanitized single-line header (up to KIRA_RAG_MAX_HEADER - 1 bytes)
 * from document text: strips ASCII control characters, collapses tabs to spaces,
 * stops at newline, and preserves valid UTF-8 boundaries.
 */
static void kira_rag_build_sanitized_header(const char *src,
                                            char dst[KIRA_RAG_MAX_HEADER]) {
    if (dst == NULL) {
        return;
    }
    dst[0] = '\0';
    if (src == NULL) {
        return;
    }

    const unsigned char *p = (const unsigned char *)src;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }

    size_t out_len = 0U;
    while (*p != '\0' && *p != '\n' && *p != '\r' &&
           out_len + 1U < KIRA_RAG_MAX_HEADER) {
        unsigned char c = *p++;
        if (c == '\t') {
            c = ' ';
        } else if (c < 0x20U || c == 0x7FU) {
            continue;
        }
        dst[out_len++] = (char)c;
    }

    out_len = kira_rag_utf8_trim_len(dst, out_len);
    while (out_len > 0U && dst[out_len - 1U] == ' ') {
        --out_len;
    }
    dst[out_len] = '\0';
}

static bool kira_rag_vec_is_finite(const float *v, size_t dim) {
    if (dim == 0U) {
        return true;
    }
    if (v == NULL) {
        return false;
    }
    for (size_t i = 0U; i < dim; ++i) {
        if (!isfinite(v[i])) {
            return false;
        }
    }
    return true;
}

static float kira_rag_vec_l2_norm(const float *v, size_t dim) {
    if (v == NULL || dim == 0U) {
        return 0.0f;
    }
    double sum = 0.0;
    for (size_t i = 0U; i < dim; ++i) {
        if (!isfinite(v[i])) {
            return 0.0f;
        }
        double x = (double)v[i];
        sum += x * x;
    }
    if (!isfinite(sum) || sum <= 0.0) {
        return 0.0f;
    }
    double norm = sqrt(sum);
    if (!isfinite(norm) || norm <= (double)KIRA_RAG_NORM_EPS) {
        return 0.0f;
    }
    float fnorm = (float)norm;
    if (!isfinite(fnorm) || fnorm <= KIRA_RAG_NORM_EPS) {
        return 0.0f;
    }
    return fnorm;
}

static size_t kira_rag_index_terms_from_text(const char *text,
                                             kira_rag_term_t *terms,
                                             size_t max_terms,
                                             uint32_t *out_total_tokens) {
    size_t unique_count = 0U;
    uint32_t total_tokens = 0U;

    if (text == NULL || terms == NULL || max_terms == 0U) {
        if (out_total_tokens != NULL) {
            *out_total_tokens = 0U;
        }
        return 0U;
    }

    const unsigned char *p = (const unsigned char *)text;
    while (*p != '\0') {
        while (*p != '\0' && !kira_rag_is_ascii_alnum(*p)) {
            ++p;
        }
        if (*p == '\0') {
            break;
        }

        char tok[KIRA_RAG_MAX_TOKEN_LEN];
        size_t len = 0U;
        while (*p != '\0' && kira_rag_is_ascii_alnum(*p)) {
            if (len + 1U < KIRA_RAG_MAX_TOKEN_LEN) {
                tok[len++] = kira_rag_to_lower_ascii(*p);
            }
            ++p;
        }
        tok[len] = '\0';

        if (len == 0U) {
            continue;
        }

        bool found = false;
        for (size_t i = 0U; i < unique_count; ++i) {
            if (strncmp(terms[i].term, tok, KIRA_RAG_MAX_TOKEN_LEN) == 0) {
                if (terms[i].tf < UINT32_MAX) {
                    terms[i].tf += 1U;
                }
                if (total_tokens < UINT32_MAX) {
                    ++total_tokens;
                }
                found = true;
                break;
            }
        }

        if (!found && unique_count < max_terms) {
            memcpy(terms[unique_count].term, tok, len + 1U);
            terms[unique_count].tf = 1U;
            ++unique_count;
            if (total_tokens < UINT32_MAX) {
                ++total_tokens;
            }
        }
    }

    if (out_total_tokens != NULL) {
        *out_total_tokens = total_tokens;
    }
    return unique_count;
}

static uint32_t kira_rag_doc_term_freq(const kira_rag_doc_t *doc, const char *term) {
    if (doc == NULL || term == NULL) {
        return 0U;
    }
    size_t limit = doc->unique_terms;
    if (limit > KIRA_RAG_MAX_DOC_TERMS) {
        limit = KIRA_RAG_MAX_DOC_TERMS;
    }
    for (size_t i = 0U; i < limit; ++i) {
        if (strncmp(doc->terms[i].term, term, KIRA_RAG_MAX_TOKEN_LEN) == 0) {
            return doc->terms[i].tf;
        }
    }
    return 0U;
}

static size_t kira_rag_corpus_doc_freq(const kira_rag_index_t *idx, const char *term) {
    if (idx == NULL || term == NULL) {
        return 0U;
    }
    size_t limit = idx->count;
    if (limit > KIRA_RAG_MAX_DOCS) {
        limit = KIRA_RAG_MAX_DOCS;
    }
    size_t df = 0U;
    for (size_t i = 0U; i < limit; ++i) {
        if (kira_rag_doc_term_freq(&idx->docs[i], term) > 0U) {
            ++df;
        }
    }
    return df;
}

static size_t kira_rag_extract_unique_query_terms(
    const char *query_text,
    char out_terms[KIRA_RAG_MAX_QUERY_TERMS][KIRA_RAG_MAX_TOKEN_LEN]) {
    if (query_text == NULL || out_terms == NULL) {
        return 0U;
    }

    char raw_tokens[KIRA_RAG_MAX_QUERY_TERMS][KIRA_RAG_MAX_TOKEN_LEN];
    memset(raw_tokens, 0, sizeof(raw_tokens));
    size_t n_raw = kira_rag_tokenize(query_text, raw_tokens, KIRA_RAG_MAX_QUERY_TERMS);
    size_t n_unique = 0U;

    for (size_t i = 0U; i < n_raw; ++i) {
        bool dup = false;
        for (size_t j = 0U; j < n_unique; ++j) {
            if (strncmp(out_terms[j], raw_tokens[i], KIRA_RAG_MAX_TOKEN_LEN) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            memcpy(out_terms[n_unique], raw_tokens[i], KIRA_RAG_MAX_TOKEN_LEN);
            ++n_unique;
        }
    }
    return n_unique;
}

/* Sorting helpers for deterministic ranking */

typedef struct {
    size_t   doc_index;
    uint64_t doc_id;
    float    score;
} kira_rag_ranked_item_t;

static int kira_rag_cmp_ranked_desc(const void *a, const void *b) {
    const kira_rag_ranked_item_t *ra = (const kira_rag_ranked_item_t *)a;
    const kira_rag_ranked_item_t *rb = (const kira_rag_ranked_item_t *)b;

    bool fa = isfinite(ra->score);
    bool fb = isfinite(rb->score);
    if (fa != fb) {
        return fa ? -1 : 1;
    }
    if (fa && fb) {
        if (ra->score > rb->score) {
            return -1;
        }
        if (ra->score < rb->score) {
            return 1;
        }
    }
    if (ra->doc_id < rb->doc_id) {
        return -1;
    }
    if (ra->doc_id > rb->doc_id) {
        return 1;
    }
    if (ra->doc_index < rb->doc_index) {
        return -1;
    }
    if (ra->doc_index > rb->doc_index) {
        return 1;
    }
    return 0;
}

static int kira_rag_cmp_hit_desc(const void *a, const void *b) {
    const kira_rag_hit_t *ha = (const kira_rag_hit_t *)a;
    const kira_rag_hit_t *hb = (const kira_rag_hit_t *)b;

    bool fa = isfinite(ha->score);
    bool fb = isfinite(hb->score);
    if (fa != fb) {
        return fa ? -1 : 1;
    }
    if (fa && fb) {
        if (ha->score > hb->score) {
            return -1;
        }
        if (ha->score < hb->score) {
            return 1;
        }
    }
    /* Secondary deterministic tie-break on combined raw scores (in double), then doc_id */
    double sum_a = (double)ha->bm25_score + (double)ha->vec_score;
    double sum_b = (double)hb->bm25_score + (double)hb->vec_score;
    bool sa_fin = isfinite(sum_a);
    bool sb_fin = isfinite(sum_b);
    if (sa_fin != sb_fin) {
        return sa_fin ? -1 : 1;
    }
    if (sa_fin && sb_fin) {
        if (sum_a > sum_b) {
            return -1;
        }
        if (sum_a < sum_b) {
            return 1;
        }
    }
    if (ha->doc_id < hb->doc_id) {
        return -1;
    }
    if (ha->doc_id > hb->doc_id) {
        return 1;
    }
    if (ha->bm25_rank < hb->bm25_rank) {
        return -1;
    }
    if (ha->bm25_rank > hb->bm25_rank) {
        return 1;
    }
    if (ha->vec_rank < hb->vec_rank) {
        return -1;
    }
    if (ha->vec_rank > hb->vec_rank) {
        return 1;
    }
    return 0;
}

/* Public API */

void kira_rag_init(kira_rag_index_t *idx) {
    if (idx == NULL) {
        return;
    }
    memset(idx, 0, sizeof(*idx));
    idx->bm25_k1 = KIRA_RAG_BM25_K1;
    idx->bm25_b  = KIRA_RAG_BM25_B;
    idx->rrf_k   = KIRA_RAG_RRF_K;
}

void kira_rag_clear(kira_rag_index_t *idx) {
    if (idx == NULL) {
        return;
    }
    float k1 = idx->bm25_k1;
    float b  = idx->bm25_b;
    float rk = idx->rrf_k;
    memset(idx, 0, sizeof(*idx));
    idx->bm25_k1 = (isfinite(k1) && k1 > 0.0f) ? k1 : KIRA_RAG_BM25_K1;
    idx->bm25_b  = (isfinite(b) && b >= 0.0f && b <= 1.0f) ? b : KIRA_RAG_BM25_B;
    idx->rrf_k   = (isfinite(rk) && rk > 0.0f) ? rk : KIRA_RAG_RRF_K;
}

size_t kira_rag_count(const kira_rag_index_t *idx) {
    if (idx == NULL) {
        return 0U;
    }
    return (idx->count <= KIRA_RAG_MAX_DOCS) ? idx->count : KIRA_RAG_MAX_DOCS;
}

int kira_rag_add_doc(kira_rag_index_t *idx,
                     uint64_t doc_id,
                     const char *text,
                     const float *embedding,
                     size_t vec_dim) {
    if (idx == NULL || text == NULL || idx->count > KIRA_RAG_MAX_DOCS) {
        return KIRA_RAG_ERR_ARGS;
    }
    if (vec_dim > KIRA_RAG_MAX_DIM) {
        return KIRA_RAG_ERR_DIM;
    }
    if (vec_dim > 0U) {
        if (embedding == NULL || !kira_rag_vec_is_finite(embedding, vec_dim)) {
            return KIRA_RAG_ERR_ARGS;
        }
    }

    /* Check if doc_id already exists (upsert) */
    size_t slot = idx->count;
    bool is_update = false;
    for (size_t i = 0U; i < idx->count; ++i) {
        if (idx->docs[i].doc_id == doc_id) {
            slot = i;
            is_update = true;
            break;
        }
    }

    if (!is_update && idx->count >= KIRA_RAG_MAX_DOCS) {
        return KIRA_RAG_ERR_FULL;
    }

    /* Stage into a local copy so upserts are atomic and alias-safe */
    kira_rag_doc_t staged;
    memset(&staged, 0, sizeof(staged));
    staged.doc_id = doc_id;
    staged.taint_mask = KIRA_RAG_TAINT_QUARANTINED;

    size_t text_len = kira_rag_strnlen_bounded(text, KIRA_RAG_MAX_TEXT);
    if (text_len >= KIRA_RAG_MAX_TEXT) {
        text_len = kira_rag_utf8_trim_len(text, KIRA_RAG_MAX_TEXT - 1U);
    }
    if (text_len > 0U) {
        memcpy(staged.text, text, text_len);
    }
    staged.text[text_len] = '\0';

    kira_rag_build_sanitized_header(staged.text, staged.header);

    staged.vec_dim = vec_dim;
    if (vec_dim > 0U) {
        memcpy(staged.embedding, embedding, vec_dim * sizeof(float));
        staged.vec_norm = kira_rag_vec_l2_norm(staged.embedding, vec_dim);
    } else {
        staged.vec_norm = 0.0f;
    }

    staged.unique_terms = kira_rag_index_terms_from_text(
        staged.text, staged.terms, KIRA_RAG_MAX_DOC_TERMS, &staged.token_count);

    if (is_update) {
        uint64_t old_tokens = (uint64_t)idx->docs[slot].token_count;
        idx->total_tokens = (idx->total_tokens >= old_tokens)
                                ? (idx->total_tokens - old_tokens)
                                : 0ULL;
    }

    idx->docs[slot] = staged;

    uint64_t new_tokens = (uint64_t)staged.token_count;
    if (UINT64_MAX - idx->total_tokens < new_tokens) {
        idx->total_tokens = UINT64_MAX;
    } else {
        idx->total_tokens += new_tokens;
    }

    if (!is_update) {
        idx->count += 1U;
    }

    return KIRA_RAG_OK;
}

int kira_rag_remove_doc(kira_rag_index_t *idx, uint64_t doc_id) {
    if (idx == NULL || idx->count > KIRA_RAG_MAX_DOCS) {
        return KIRA_RAG_ERR_ARGS;
    }

    for (size_t i = 0U; i < idx->count; ++i) {
        if (idx->docs[i].doc_id == doc_id) {
            uint64_t old_tokens = (uint64_t)idx->docs[i].token_count;
            idx->total_tokens = (idx->total_tokens >= old_tokens)
                                    ? (idx->total_tokens - old_tokens)
                                    : 0ULL;
            size_t last = idx->count - 1U;
            if (i != last) {
                idx->docs[i] = idx->docs[last];
            }
            memset(&idx->docs[last], 0, sizeof(idx->docs[last]));
            idx->count -= 1U;
            return KIRA_RAG_OK;
        }
    }
    return KIRA_RAG_ERR_NOT_FOUND;
}

const kira_rag_doc_t *kira_rag_get_doc(const kira_rag_index_t *idx,
                                       uint64_t doc_id) {
    if (idx == NULL || idx->count > KIRA_RAG_MAX_DOCS) {
        return NULL;
    }
    for (size_t i = 0U; i < idx->count; ++i) {
        if (idx->docs[i].doc_id == doc_id) {
            return &idx->docs[i];
        }
    }
    return NULL;
}

size_t kira_rag_tokenize(const char *text,
                         char out_tokens[][KIRA_RAG_MAX_TOKEN_LEN],
                         size_t max_tokens) {
    if (text == NULL || out_tokens == NULL || max_tokens == 0U) {
        return 0U;
    }

    size_t count = 0U;
    const unsigned char *p = (const unsigned char *)text;

    while (*p != '\0' && count < max_tokens) {
        while (*p != '\0' && !kira_rag_is_ascii_alnum(*p)) {
            ++p;
        }
        if (*p == '\0') {
            break;
        }

        size_t len = 0U;
        while (*p != '\0' && kira_rag_is_ascii_alnum(*p)) {
            if (len + 1U < KIRA_RAG_MAX_TOKEN_LEN) {
                out_tokens[count][len++] = kira_rag_to_lower_ascii(*p);
            }
            ++p;
        }
        out_tokens[count][len] = '\0';
        if (len > 0U) {
            ++count;
        }
    }

    return count;
}

float kira_rag_bm25_idf(size_t total_docs, size_t doc_freq) {
    if (total_docs == 0U || doc_freq > total_docs) {
        return 0.0f;
    }
    double n = (double)total_docs;
    double df = (double)doc_freq;
    double inner = ((n - df + 0.5) / (df + 0.5)) + 1.0;
    if (!isfinite(inner) || inner <= 0.0) {
        return 0.0f;
    }
    double idf = log(inner);
    if (!isfinite(idf) || idf < 0.0) {
        return 0.0f;
    }
    float out = (float)idf;
    return (isfinite(out) && out >= 0.0f) ? out : 0.0f;
}

static float kira_rag_bm25_score_with_terms(
    const kira_rag_index_t *idx,
    size_t doc_index,
    const char query_terms[][KIRA_RAG_MAX_TOKEN_LEN],
    const float *idfs,
    size_t n_terms) {
    if (idx == NULL || idx->count == 0U || idx->count > KIRA_RAG_MAX_DOCS ||
        doc_index >= idx->count || query_terms == NULL || idfs == NULL ||
        n_terms == 0U) {
        return 0.0f;
    }
    if (idx->total_tokens == 0U) {
        return 0.0f;
    }

    const kira_rag_doc_t *doc = &idx->docs[doc_index];
    if (doc->token_count == 0U) {
        return 0.0f;
    }

    double avgdl = (double)idx->total_tokens / (double)idx->count;
    if (!isfinite(avgdl) || avgdl <= 0.0) {
        return 0.0f;
    }

    double k1 = (isfinite(idx->bm25_k1) && idx->bm25_k1 > 0.0f)
                    ? (double)idx->bm25_k1
                    : (double)KIRA_RAG_BM25_K1;
    double b  = (isfinite(idx->bm25_b) && idx->bm25_b >= 0.0f && idx->bm25_b <= 1.0f)
                    ? (double)idx->bm25_b
                    : (double)KIRA_RAG_BM25_B;
    double dl = (double)doc->token_count;
    double norm_factor = k1 * (1.0 - b + b * (dl / avgdl));
    if (!isfinite(norm_factor) || norm_factor < 0.0) {
        return 0.0f;
    }

    double score = 0.0;
    for (size_t i = 0U; i < n_terms; ++i) {
        if (!isfinite(idfs[i]) || idfs[i] <= 0.0f) {
            continue;
        }
        uint32_t tf_u32 = kira_rag_doc_term_freq(doc, query_terms[i]);
        if (tf_u32 == 0U) {
            continue;
        }
        double tf = (double)tf_u32;
        double denom = tf + norm_factor;
        if (isfinite(denom) && denom > 0.0) {
            score += (double)idfs[i] * ((tf * (k1 + 1.0)) / denom);
        }
    }

    if (!isfinite(score) || score <= 0.0) {
        return 0.0f;
    }
    float out = (float)score;
    return (isfinite(out) && out > 0.0f) ? out : 0.0f;
}

float kira_rag_bm25_score_doc(const kira_rag_index_t *idx,
                              size_t doc_index,
                              const char *query_text) {
    if (idx == NULL || idx->count == 0U || idx->count > KIRA_RAG_MAX_DOCS ||
        doc_index >= idx->count || query_text == NULL || query_text[0] == '\0') {
        return 0.0f;
    }

    char query_terms[KIRA_RAG_MAX_QUERY_TERMS][KIRA_RAG_MAX_TOKEN_LEN];
    size_t n_terms = kira_rag_extract_unique_query_terms(query_text, query_terms);
    if (n_terms == 0U) {
        return 0.0f;
    }

    float idfs[KIRA_RAG_MAX_QUERY_TERMS];
    for (size_t i = 0U; i < n_terms; ++i) {
        size_t df = kira_rag_corpus_doc_freq(idx, query_terms[i]);
        idfs[i] = kira_rag_bm25_idf(idx->count, df);
    }

    return kira_rag_bm25_score_with_terms(idx, doc_index, query_terms, idfs, n_terms);
}

float kira_rag_cosine_similarity(const float *a,
                                 const float *b,
                                 size_t dim) {
    if (a == NULL || b == NULL || dim == 0U) {
        return 0.0f;
    }

    double dot = 0.0;
    double norm_a_sq = 0.0;
    double norm_b_sq = 0.0;

    for (size_t i = 0U; i < dim; ++i) {
        if (!isfinite(a[i]) || !isfinite(b[i])) {
            return 0.0f;
        }
        double av = (double)a[i];
        double bv = (double)b[i];
        dot       += av * bv;
        norm_a_sq += av * av;
        norm_b_sq += bv * bv;
    }

    if (!isfinite(dot) || !isfinite(norm_a_sq) || !isfinite(norm_b_sq) ||
        norm_a_sq <= 0.0 || norm_b_sq <= 0.0) {
        return 0.0f;
    }

    double norm_a = sqrt(norm_a_sq);
    double norm_b = sqrt(norm_b_sq);
    if (!isfinite(norm_a) || !isfinite(norm_b) ||
        norm_a <= (double)KIRA_RAG_NORM_EPS ||
        norm_b <= (double)KIRA_RAG_NORM_EPS) {
        return 0.0f;
    }

    double denom = norm_a * norm_b;
    if (!isfinite(denom) || denom <= 0.0) {
        return 0.0f;
    }

    double sim = dot / denom;
    if (!isfinite(sim)) {
        return 0.0f;
    }
    if (sim > 1.0) {
        sim = 1.0;
    } else if (sim < -1.0) {
        sim = -1.0;
    } else if (sim == 0.0) {
        sim = 0.0;
    }
    return (float)sim;
}

static float kira_rag_doc_cosine(const kira_rag_doc_t *doc,
                                 const float *query_vec,
                                 size_t vec_dim,
                                 float query_norm) {
    if (doc == NULL || query_vec == NULL || vec_dim == 0U ||
        vec_dim > KIRA_RAG_MAX_DIM ||
        doc->vec_dim != vec_dim ||
        !isfinite(doc->vec_norm) || !isfinite(query_norm) ||
        doc->vec_norm <= KIRA_RAG_NORM_EPS ||
        query_norm <= KIRA_RAG_NORM_EPS) {
        return 0.0f;
    }

    double dot = 0.0;
    for (size_t i = 0U; i < vec_dim; ++i) {
        if (!isfinite(doc->embedding[i]) || !isfinite(query_vec[i])) {
            return 0.0f;
        }
        dot += (double)doc->embedding[i] * (double)query_vec[i];
    }

    if (!isfinite(dot)) {
        return 0.0f;
    }

    double denom = (double)doc->vec_norm * (double)query_norm;
    if (!isfinite(denom) || denom <= 0.0) {
        return 0.0f;
    }

    double sim = dot / denom;
    if (!isfinite(sim)) {
        return 0.0f;
    }
    if (sim > 1.0) {
        sim = 1.0;
    } else if (sim < -1.0) {
        sim = -1.0;
    } else if (sim == 0.0) {
        sim = 0.0;
    }
    return (float)sim;
}

size_t kira_rag_search_bm25(const kira_rag_index_t *idx,
                            const char *query_text,
                            size_t top_k,
                            kira_rag_hit_t *out_hits) {
    if (idx == NULL || idx->count == 0U || idx->count > KIRA_RAG_MAX_DOCS ||
        query_text == NULL || query_text[0] == '\0' ||
        top_k == 0U || out_hits == NULL) {
        return 0U;
    }

    char query_terms[KIRA_RAG_MAX_QUERY_TERMS][KIRA_RAG_MAX_TOKEN_LEN];
    size_t n_terms = kira_rag_extract_unique_query_terms(query_text, query_terms);
    if (n_terms == 0U) {
        return 0U;
    }

    float idfs[KIRA_RAG_MAX_QUERY_TERMS];
    for (size_t i = 0U; i < n_terms; ++i) {
        size_t df = kira_rag_corpus_doc_freq(idx, query_terms[i]);
        idfs[i] = kira_rag_bm25_idf(idx->count, df);
    }

    kira_rag_ranked_item_t ranked[KIRA_RAG_MAX_DOCS];
    for (size_t i = 0U; i < idx->count; ++i) {
        ranked[i].doc_index = i;
        ranked[i].doc_id = idx->docs[i].doc_id;
        ranked[i].score = kira_rag_bm25_score_with_terms(
            idx, i, query_terms, idfs, n_terms);
    }

    qsort(ranked, idx->count, sizeof(ranked[0]), kira_rag_cmp_ranked_desc);

    size_t n_out = (top_k < idx->count) ? top_k : idx->count;
    for (size_t i = 0U; i < n_out; ++i) {
        out_hits[i].doc_id     = ranked[i].doc_id;
        out_hits[i].score      = ranked[i].score;
        out_hits[i].bm25_score = ranked[i].score;
        out_hits[i].vec_score  = 0.0f;
        out_hits[i].bm25_rank  = (uint32_t)(i + 1U);
        out_hits[i].vec_rank   = 0U;
    }

    return n_out;
}

size_t kira_rag_search_vector(const kira_rag_index_t *idx,
                              const float *query_vec,
                              size_t vec_dim,
                              size_t top_k,
                              kira_rag_hit_t *out_hits) {
    if (idx == NULL || idx->count == 0U || idx->count > KIRA_RAG_MAX_DOCS ||
        query_vec == NULL || vec_dim == 0U || vec_dim > KIRA_RAG_MAX_DIM ||
        top_k == 0U || out_hits == NULL) {
        return 0U;
    }

    if (!kira_rag_vec_is_finite(query_vec, vec_dim)) {
        return 0U;
    }

    float query_norm = kira_rag_vec_l2_norm(query_vec, vec_dim);
    kira_rag_ranked_item_t ranked[KIRA_RAG_MAX_DOCS];

    for (size_t i = 0U; i < idx->count; ++i) {
        ranked[i].doc_index = i;
        ranked[i].doc_id = idx->docs[i].doc_id;
        ranked[i].score = kira_rag_doc_cosine(
            &idx->docs[i], query_vec, vec_dim, query_norm);
    }

    qsort(ranked, idx->count, sizeof(ranked[0]), kira_rag_cmp_ranked_desc);

    size_t n_out = (top_k < idx->count) ? top_k : idx->count;
    for (size_t i = 0U; i < n_out; ++i) {
        out_hits[i].doc_id     = ranked[i].doc_id;
        out_hits[i].score      = ranked[i].score;
        out_hits[i].bm25_score = 0.0f;
        out_hits[i].vec_score  = ranked[i].score;
        out_hits[i].bm25_rank  = 0U;
        out_hits[i].vec_rank   = (uint32_t)(i + 1U);
    }

    return n_out;
}

size_t kira_rag_search_hybrid(const kira_rag_index_t *idx,
                              const char *query_text,
                              const float *query_vec,
                              size_t vec_dim,
                              size_t top_k,
                              kira_rag_hit_t *out_hits) {
    if (idx == NULL || idx->count == 0U || idx->count > KIRA_RAG_MAX_DOCS ||
        top_k == 0U || out_hits == NULL) {
        return 0U;
    }
    if (vec_dim > KIRA_RAG_MAX_DIM) {
        return 0U;
    }
    if (vec_dim > 0U && query_vec == NULL) {
        return 0U;
    }

    bool use_bm25 = (query_text != NULL && query_text[0] != '\0');
    bool use_vec  = (query_vec != NULL && vec_dim > 0U);
    if (!use_bm25 && !use_vec) {
        return 0U;
    }

    if (use_vec && !kira_rag_vec_is_finite(query_vec, vec_dim)) {
        return 0U;
    }

    size_t n = idx->count;
    float bm25_scores[KIRA_RAG_MAX_DOCS];
    float vec_scores[KIRA_RAG_MAX_DOCS];
    uint32_t bm25_ranks[KIRA_RAG_MAX_DOCS];
    uint32_t vec_ranks[KIRA_RAG_MAX_DOCS];
    size_t n_terms = 0U;
    float query_norm = 0.0f;

    memset(bm25_scores, 0, sizeof(bm25_scores));
    memset(vec_scores, 0, sizeof(vec_scores));
    memset(bm25_ranks, 0, sizeof(bm25_ranks));
    memset(vec_ranks, 0, sizeof(vec_ranks));

    if (use_bm25) {
        char query_terms[KIRA_RAG_MAX_QUERY_TERMS][KIRA_RAG_MAX_TOKEN_LEN];
        n_terms = kira_rag_extract_unique_query_terms(query_text, query_terms);

        if (n_terms > 0U) {
            float idfs[KIRA_RAG_MAX_QUERY_TERMS];
            for (size_t i = 0U; i < n_terms; ++i) {
                size_t df = kira_rag_corpus_doc_freq(idx, query_terms[i]);
                idfs[i] = kira_rag_bm25_idf(n, df);
            }

            kira_rag_ranked_item_t bm25_list[KIRA_RAG_MAX_DOCS];
            size_t n_bm25_matched = 0U;
            for (size_t i = 0U; i < n; ++i) {
                float s = kira_rag_bm25_score_with_terms(
                    idx, i, query_terms, idfs, n_terms);
                bm25_scores[i] = isfinite(s) ? s : 0.0f;
                if (bm25_scores[i] > 0.0f) {
                    bm25_list[n_bm25_matched].doc_index = i;
                    bm25_list[n_bm25_matched].doc_id    = idx->docs[i].doc_id;
                    bm25_list[n_bm25_matched].score     = bm25_scores[i];
                    ++n_bm25_matched;
                }
            }

            if (n_bm25_matched > 0U) {
                qsort(bm25_list, n_bm25_matched, sizeof(bm25_list[0]), kira_rag_cmp_ranked_desc);
                for (size_t r = 0U; r < n_bm25_matched; ++r) {
                    bm25_ranks[bm25_list[r].doc_index] = (uint32_t)(r + 1U);
                }
            }
        }
    }

    if (use_vec) {
        query_norm = kira_rag_vec_l2_norm(query_vec, vec_dim);
        if (isfinite(query_norm) && query_norm > KIRA_RAG_NORM_EPS) {
            kira_rag_ranked_item_t vec_list[KIRA_RAG_MAX_DOCS];
            size_t n_vec_matched = 0U;
            for (size_t i = 0U; i < n; ++i) {
                if (idx->docs[i].vec_dim == vec_dim &&
                    isfinite(idx->docs[i].vec_norm) &&
                    idx->docs[i].vec_norm > KIRA_RAG_NORM_EPS) {
                    float s = kira_rag_doc_cosine(
                        &idx->docs[i], query_vec, vec_dim, query_norm);
                    vec_scores[i] = isfinite(s) ? s : 0.0f;
                    vec_list[n_vec_matched].doc_index = i;
                    vec_list[n_vec_matched].doc_id    = idx->docs[i].doc_id;
                    vec_list[n_vec_matched].score     = vec_scores[i];
                    ++n_vec_matched;
                }
            }

            if (n_vec_matched > 0U) {
                qsort(vec_list, n_vec_matched, sizeof(vec_list[0]), kira_rag_cmp_ranked_desc);
                for (size_t r = 0U; r < n_vec_matched; ++r) {
                    vec_ranks[vec_list[r].doc_index] = (uint32_t)(r + 1U);
                }
            }
        }
    }

    float rrf_k = (isfinite(idx->rrf_k) && idx->rrf_k > 0.0f)
                      ? idx->rrf_k
                      : KIRA_RAG_RRF_K;
    kira_rag_hit_t fused[KIRA_RAG_MAX_DOCS];

    for (size_t i = 0U; i < n; ++i) {
        float rrf_score = 0.0f;
        if (use_bm25 && n_terms > 0U && bm25_scores[i] > 0.0f && bm25_ranks[i] > 0U) {
            rrf_score += 1.0f / (rrf_k + (float)bm25_ranks[i]);
        }
        if (use_vec && isfinite(query_norm) && query_norm > KIRA_RAG_NORM_EPS &&
            idx->docs[i].vec_dim == vec_dim &&
            isfinite(idx->docs[i].vec_norm) &&
            idx->docs[i].vec_norm > KIRA_RAG_NORM_EPS &&
            vec_ranks[i] > 0U) {
            rrf_score += 1.0f / (rrf_k + (float)vec_ranks[i]);
        }
        if (!isfinite(rrf_score)) {
            rrf_score = 0.0f;
        }

        fused[i].doc_id     = idx->docs[i].doc_id;
        fused[i].score      = rrf_score;
        fused[i].bm25_score = bm25_scores[i];
        fused[i].vec_score  = vec_scores[i];
        fused[i].bm25_rank  = bm25_ranks[i];
        fused[i].vec_rank   = vec_ranks[i];
    }

    qsort(fused, n, sizeof(fused[0]), kira_rag_cmp_hit_desc);

    size_t n_out = (top_k < n) ? top_k : n;
    for (size_t i = 0U; i < n_out; ++i) {
        out_hits[i] = fused[i];
    }

    return n_out;
}

/* Breadcrumb sanitization, keyed SipHash-2-4, and Adaptive WRRF */

size_t kira_rag_sanitize_breadcrumb(const char *raw, char out[128]) {
    if (out == NULL) {
        return 0U;
    }
    if (raw == NULL) {
        out[0] = '\0';
        return 0U;
    }

    /* Stage in local buffer so in-place/overlapping raw and out remain safe */
    char tmp[KIRA_RAG_MAX_HEADER];
    const unsigned char *p = (const unsigned char *)raw;
    size_t out_len = 0U;
    while (*p != '\0' && out_len + 1U < KIRA_RAG_MAX_HEADER) {
        unsigned char c = *p++;
        if (c < 0x20U || c == 0x7FU || c == '<' || c == '>' || c == '"' || c == '\'') {
            continue;
        }
        tmp[out_len++] = (char)c;
    }

    out_len = kira_rag_utf8_trim_len(tmp, out_len);
    tmp[out_len] = '\0';
    memcpy(out, tmp, out_len + 1U);
    return out_len;
}

static uint64_t kira_rag_rotl64(uint64_t x, unsigned int b) {
    b &= 63U;
    if (b == 0U) {
        return x;
    }
    return (x << b) | (x >> (64U - b));
}

static uint64_t kira_rag_load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8U)  |
           ((uint64_t)p[2] << 16U) | ((uint64_t)p[3] << 24U) |
           ((uint64_t)p[4] << 32U) | ((uint64_t)p[5] << 40U) |
           ((uint64_t)p[6] << 48U) | ((uint64_t)p[7] << 56U);
}

#define KIRA_RAG_SIPROUND(v0, v1, v2, v3)       \
    do {                                        \
        (v0) += (v1);                           \
        (v1) = kira_rag_rotl64((v1), 13U);      \
        (v1) ^= (v0);                           \
        (v0) = kira_rag_rotl64((v0), 32U);      \
        (v2) += (v3);                           \
        (v3) = kira_rag_rotl64((v3), 16U);      \
        (v3) ^= (v2);                           \
        (v0) += (v3);                           \
        (v3) = kira_rag_rotl64((v3), 21U);      \
        (v3) ^= (v0);                           \
        (v2) += (v1);                           \
        (v1) = kira_rag_rotl64((v1), 17U);      \
        (v1) ^= (v2);                           \
        (v2) = kira_rag_rotl64((v2), 32U);      \
    } while (0)

uint64_t kira_rag_siphash24_term(const uint8_t key[16],
                                 const char *term,
                                 size_t len) {
    if (key == NULL || (term == NULL && len > 0U)) {
        return 0ULL;
    }

    uint64_t k0 = kira_rag_load_le64(key);
    uint64_t k1 = kira_rag_load_le64(key + 8U);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const unsigned char *in = (const unsigned char *)term;
    size_t full_blocks = len / 8U;
    for (size_t blk = 0U; blk < full_blocks; ++blk) {
        uint64_t m = 0ULL;
        for (size_t j = 0U; j < 8U; ++j) {
            unsigned char b = (unsigned char)kira_rag_to_lower_ascii(in[blk * 8U + j]);
            m |= ((uint64_t)b) << (8U * j);
        }
        v3 ^= m;
        KIRA_RAG_SIPROUND(v0, v1, v2, v3);
        KIRA_RAG_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t tail = ((uint64_t)(len & 0xffU)) << 56U;
    size_t rem = len & 7U;
    for (size_t j = 0U; j < rem; ++j) {
        unsigned char b = (unsigned char)kira_rag_to_lower_ascii(in[full_blocks * 8U + j]);
        tail |= ((uint64_t)b) << (8U * j);
    }

    v3 ^= tail;
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    v0 ^= tail;

    v2 ^= 0xffULL;
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

uint64_t kira_rag_siphash24_bytes(const uint8_t key[16],
                                  const uint8_t *data,
                                  size_t len) {
    if (key == NULL || (data == NULL && len > 0U)) {
        return 0ULL;
    }

    uint64_t k0 = kira_rag_load_le64(key);
    uint64_t k1 = kira_rag_load_le64(key + 8U);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    size_t full_blocks = len / 8U;
    for (size_t blk = 0U; blk < full_blocks; ++blk) {
        uint64_t m = kira_rag_load_le64(data + blk * 8U);
        v3 ^= m;
        KIRA_RAG_SIPROUND(v0, v1, v2, v3);
        KIRA_RAG_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t tail = ((uint64_t)(len & 0xffU)) << 56U;
    size_t rem = len & 7U;
    for (size_t j = 0U; j < rem; ++j) {
        tail |= ((uint64_t)data[full_blocks * 8U + j]) << (8U * j);
    }

    v3 ^= tail;
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    v0 ^= tail;

    v2 ^= 0xffULL;
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    KIRA_RAG_SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

float kira_rag_adaptive_wrrf(const char *query,
                             uint32_t lex_rank,
                             uint32_t vec_rank,
                             float *out_w_lex,
                             float *out_w_vec) {
    bool is_code_query = false;
    if (query != NULL) {
        for (const char *p = query; *p != '\0'; ++p) {
            unsigned char c = (unsigned char)*p;
            if (c == '_' || c == '/' || c == '.' || (c >= '0' && c <= '9') ||
                (c == ':' && p[1] == ':') ||
                (c == '(' && p[1] == ')') ||
                (c == '-' && p[1] == '-')) {
                is_code_query = true;
                break;
            }
        }
    }

    float w_lex = is_code_query ? 0.75f : 0.30f;
    if (w_lex < 0.2f) {
        w_lex = 0.2f;
    } else if (w_lex > 0.8f) {
        w_lex = 0.8f;
    }
    float w_vec = 1.0f - w_lex;

    if (out_w_lex != NULL) {
        *out_w_lex = w_lex;
    }
    if (out_w_vec != NULL) {
        *out_w_vec = w_vec;
    }

    double score = 0.0;
    if (lex_rank > 0U) {
        score += (double)w_lex / (60.0 + (double)lex_rank);
    }
    if (vec_rank > 0U) {
        score += (double)w_vec / (60.0 + (double)vec_rank);
    }
    float out = (float)score;
    return isfinite(out) ? out : 0.0f;
}

/* k=10 Weighted Reciprocal Rank Fusion (WRRF) */

float kira_rag_wrrf_score(uint32_t bm25_rank,
                          uint32_t dense_rank,
                          float w_bm25,
                          float w_dense,
                          float k_param) {
    double k  = (isfinite(k_param) && k_param > 0.0f) ? (double)k_param : (double)KIRA_WRRF_K_DEFAULT;
    double wb = (isfinite(w_bm25) && w_bm25 > 0.0f) ? (double)w_bm25 : 0.0;
    double wd = (isfinite(w_dense) && w_dense > 0.0f) ? (double)w_dense : 0.0;

    double score = 0.0;
    if (bm25_rank > 0U) {
        double denom = k + (double)bm25_rank;
        if (isfinite(denom) && denom > 0.0) {
            score += wb / denom;
        }
    }
    if (dense_rank > 0U) {
        double denom = k + (double)dense_rank;
        if (isfinite(denom) && denom > 0.0) {
            score += wd / denom;
        }
    }
    if (!isfinite(score)) {
        return 0.0f;
    }
    float out = (float)score;
    return isfinite(out) ? out : 0.0f;
}

static int kira_rag_cmp_wrrf_desc(const void *a, const void *b) {
    const kira_wrrf_item_t *ia = (const kira_wrrf_item_t *)a;
    const kira_wrrf_item_t *ib = (const kira_wrrf_item_t *)b;

    bool fa = isfinite(ia->fused_score);
    bool fb = isfinite(ib->fused_score);
    if (fa != fb) {
        return fa ? -1 : 1;
    }
    if (fa && fb) {
        if (ia->fused_score > ib->fused_score) {
            return -1;
        }
        if (ia->fused_score < ib->fused_score) {
            return 1;
        }
    }
    if (ia->doc_id < ib->doc_id) {
        return -1;
    }
    if (ia->doc_id > ib->doc_id) {
        return 1;
    }
    if (ia->bm25_rank < ib->bm25_rank) {
        return -1;
    }
    if (ia->bm25_rank > ib->bm25_rank) {
        return 1;
    }
    if (ia->dense_rank < ib->dense_rank) {
        return -1;
    }
    if (ia->dense_rank > ib->dense_rank) {
        return 1;
    }
    return 0;
}

size_t kira_rag_wrrf_fuse(kira_wrrf_item_t *items,
                          size_t count,
                          float w_bm25,
                          float w_dense,
                          float k_param) {
    if (items == NULL || count == 0U || count > (SIZE_MAX / sizeof(items[0]))) {
        return 0U;
    }

    for (size_t i = 0U; i < count; ++i) {
        items[i].fused_score = kira_rag_wrrf_score(
            items[i].bm25_rank,
            items[i].dense_rank,
            w_bm25,
            w_dense,
            k_param);
    }

    if (count > 1U) {
        qsort(items, count, sizeof(items[0]), kira_rag_cmp_wrrf_desc);
    }
    return count;
}

int kira_rag_w31_selftest(void) {
    /* 1. Verify k=10 score precision: 1.0/(10+1) + 1.0/(10+1) */
    float expected_dual_1 = (1.0f / 11.0f) + (1.0f / 11.0f);
    float s_dual_1 = kira_rag_wrrf_score(1U, 1U, 1.0f, 1.0f, KIRA_WRRF_K_DEFAULT);
    if (fabsf(s_dual_1 - expected_dual_1) > 1e-6f) {
        return -1;
    }
    /* Default k fallback when k_param <= 0.0f */
    float s_default_k = kira_rag_wrrf_score(1U, 1U, 1.0f, 1.0f, 0.0f);
    if (fabsf(s_default_k - expected_dual_1) > 1e-6f) {
        return -2;
    }
    /* Negative weight clamping to 0.0f */
    float s_neg_w = kira_rag_wrrf_score(1U, 1U, -2.0f, 1.0f, KIRA_WRRF_K_DEFAULT);
    if (fabsf(s_neg_w - (1.0f / 11.0f)) > 1e-6f) {
        return -3;
    }

    /* 2. Missing rank (0) contributes 0.0f */
    float s_none = kira_rag_wrrf_score(0U, 0U, 1.0f, 1.0f, KIRA_WRRF_K_DEFAULT);
    if (s_none != 0.0f) {
        return -4;
    }
    float s_bm25_only = kira_rag_wrrf_score(1U, 0U, 1.0f, 1.0f, KIRA_WRRF_K_DEFAULT);
    float s_dense_only = kira_rag_wrrf_score(0U, 1U, 1.0f, 1.0f, KIRA_WRRF_K_DEFAULT);
    if (fabsf(s_bm25_only - (1.0f / 11.0f)) > 1e-6f ||
        fabsf(s_dense_only - (1.0f / 11.0f)) > 1e-6f) {
        return -5;
    }

    /* 3. Dual-hit outranks single-hit, and 4. Deterministic ascending doc_id tie-break */
    kira_wrrf_item_t items[5] = {
        { 42U, 1U, 0U, 0.0f }, /* single-hit BM25 #1: 1/11 */
        {  7U, 0U, 1U, 0.0f }, /* single-hit dense #1: 1/11 (ties with 42, lower doc_id) */
        { 99U, 2U, 2U, 0.0f }, /* dual-hit #2/#2: 2/12 > 1/11 */
        { 15U, 0U, 0U, 0.0f }, /* absent from both: 0.0f */
        {  3U, 1U, 1U, 0.0f }, /* dual-hit #1/#1: 2/11 (highest) */
    };

    size_t fused_n = kira_rag_wrrf_fuse(items, 5U, 1.0f, 1.0f, KIRA_WRRF_K_DEFAULT);
    if (fused_n != 5U) {
        return -6;
    }
    /* Expected order: doc 3 (2/11), doc 99 (2/12), doc 7 (1/11), doc 42 (1/11), doc 15 (0.0) */
    if (items[0].doc_id != 3U ||
        items[1].doc_id != 99U ||
        items[2].doc_id != 7U ||
        items[3].doc_id != 42U ||
        items[4].doc_id != 15U) {
        return -7;
    }
    if (!(items[1].fused_score > items[2].fused_score) ||
        fabsf(items[2].fused_score - items[3].fused_score) > 1e-7f ||
        items[4].fused_score != 0.0f) {
        return -8;
    }

    return KIRA_RAG_OK;
}
