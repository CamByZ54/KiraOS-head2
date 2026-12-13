#include "kira_search.h"

#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Internal helpers                                                          */
/* ------------------------------------------------------------------------- */

#define KIRA_SEARCH_DEFAULT_CAP  32U
#define KIRA_SEARCH_NEG_INF      (-100000000)

static inline char kira_ascii_lower(char c) {
    unsigned char uc = (unsigned char)c;
    if (uc >= (unsigned char)'A' && uc <= (unsigned char)'Z') {
        return (char)(uc + ((unsigned char)'a' - (unsigned char)'A'));
    }
    return c;
}

static inline bool kira_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static inline bool kira_is_ctrl(char c) {
    unsigned char uc = (unsigned char)c;
    return uc < 0x20U || uc == 0x7FU;
}

static inline int32_t kira_sat_add_i32(int32_t a, int32_t b) {
    int64_t sum = (int64_t)a + (int64_t)b;
    if (sum > (int64_t)INT32_MAX) {
        return INT32_MAX;
    }
    if (sum < (int64_t)INT32_MIN) {
        return INT32_MIN;
    }
    return (int32_t)sum;
}

static inline int32_t kira_sat_sub_i32(int32_t a, int32_t b) {
    int64_t diff = (int64_t)a - (int64_t)b;
    if (diff > (int64_t)INT32_MAX) {
        return INT32_MAX;
    }
    if (diff < (int64_t)INT32_MIN) {
        return INT32_MIN;
    }
    return (int32_t)diff;
}

static inline bool kira_is_sep(char c) {
    return c == ' ' || c == '-' || c == '_' || c == '/' || c == '\\' ||
           c == '.' || c == ':' || c == ',' || c == ';' || c == '(' || c == ')';
}

static inline bool kira_is_upper(char c) {
    unsigned char uc = (unsigned char)c;
    return uc >= (unsigned char)'A' && uc <= (unsigned char)'Z';
}

static inline bool kira_is_lower(char c) {
    unsigned char uc = (unsigned char)c;
    return uc >= (unsigned char)'a' && uc <= (unsigned char)'z';
}

static bool kira_is_word_boundary(const char *orig, size_t idx) {
    if (idx == 0U) {
        return true;
    }
    char prev = orig[idx - 1U];
    char cur  = orig[idx];
    if (kira_is_sep(prev)) {
        return !kira_is_sep(cur);
    }
    if (kira_is_lower(prev) && kira_is_upper(cur)) {
        return true;
    }
    return false;
}

static void kira_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < dst_cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void kira_copy_lower(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < dst_cap && src[i] != '\0') {
        dst[i] = kira_ascii_lower(src[i]);
        i++;
    }
    dst[i] = '\0';
}

static uint32_t kira_char_bit(char lower_c) {
    unsigned char uc = (unsigned char)lower_c;
    if (uc >= (unsigned char)'a' && uc <= (unsigned char)'z') {
        return 1U << (uc - (unsigned char)'a');
    }
    if (uc >= (unsigned char)'0' && uc <= (unsigned char)'9') {
        /* Fold digits 0..9 into bits 26..31 */
        return 1U << (26U + ((uc - (unsigned char)'0') % 6U));
    }
    return 0U;
}

static uint32_t kira_compute_mask(const char *lower_s) {
    uint32_t mask = 0U;
    if (lower_s == NULL) {
        return 0U;
    }
    for (size_t i = 0U; lower_s[i] != '\0'; i++) {
        mask |= kira_char_bit(lower_s[i]);
    }
    return mask;
}

static bool kira_valid_kind(kira_search_kind_t kind) {
    return kind == KIRA_SEARCH_KIND_APP ||
           kind == KIRA_SEARCH_KIND_FILE ||
           kind == KIRA_SEARCH_KIND_SETTING ||
           kind == KIRA_SEARCH_KIND_COMMAND;
}

static int32_t kira_kind_priority_bonus(kira_search_kind_t kind) {
    switch (kind) {
        case KIRA_SEARCH_KIND_APP:     return 150;
        case KIRA_SEARCH_KIND_SETTING: return 100;
        case KIRA_SEARCH_KIND_COMMAND: return 80;
        case KIRA_SEARCH_KIND_FILE:    return 50;
        default:                       return 0;
    }
}

static int kira_kind_tie_rank(kira_search_kind_t kind) {
    switch (kind) {
        case KIRA_SEARCH_KIND_APP:     return 0;
        case KIRA_SEARCH_KIND_SETTING: return 1;
        case KIRA_SEARCH_KIND_COMMAND: return 2;
        case KIRA_SEARCH_KIND_FILE:    return 3;
        default:                       return 4;
    }
}

static int32_t kira_frequency_boost(uint32_t freq) {
    if (freq == 0U) {
        return 0;
    }
    /* Sublinear piecewise boost, bounded at 3500 to prevent score overflow */
    uint32_t tier1 = freq < 10U ? freq : 10U;
    uint32_t rem1  = freq > 10U ? (freq - 10U) : 0U;
    uint32_t tier2 = rem1 < 90U ? rem1 : 90U;
    uint32_t rem2  = rem1 > 90U ? (rem1 - 90U) : 0U;
    uint32_t tier3 = rem2 < 300U ? rem2 : 300U;

    uint32_t boost = tier1 * 80U + tier2 * 20U + tier3 * 3U;
    if (boost > 3500U) {
        boost = 3500U;
    }
    return (int32_t)boost;
}

static int32_t kira_clamp_boost(int32_t boost) {
    if (boost > 5000) {
        return 5000;
    }
    if (boost < -5000) {
        return -5000;
    }
    return boost;
}

static size_t kira_find_id_index(const kira_search_index_t *idx, const char *id) {
    if (idx == NULL || id == NULL || idx->items == NULL) {
        return SIZE_MAX;
    }
    for (size_t i = 0U; i < idx->count; i++) {
        if (strcmp(idx->items[i].id, id) == 0) {
            return i;
        }
    }
    return SIZE_MAX;
}

static void kira_populate_item(kira_search_item_t *item,
                               const char *id,
                               kira_search_kind_t kind,
                               const char *title,
                               const char *action,
                               const char *keywords,
                               uint32_t frequency,
                               uint64_t last_used_seq,
                               int32_t static_boost) {
    memset(item, 0, sizeof(*item));
    kira_copy_str(item->id, sizeof(item->id), id);
    item->kind = kind;
    kira_copy_str(item->title, sizeof(item->title), title);
    kira_copy_str(item->action, sizeof(item->action), action);
    kira_copy_str(item->keywords, sizeof(item->keywords), keywords);
    item->frequency = frequency;
    item->last_used_seq = last_used_seq;
    item->static_boost = kira_clamp_boost(static_boost);

    kira_copy_lower(item->title_lower, sizeof(item->title_lower), item->title);
    kira_copy_lower(item->action_lower, sizeof(item->action_lower), item->action);
    kira_copy_lower(item->keywords_lower, sizeof(item->keywords_lower), item->keywords);

    item->char_mask = kira_compute_mask(item->title_lower) |
                      kira_compute_mask(item->action_lower) |
                      kira_compute_mask(item->keywords_lower);
}

static int kira_ensure_capacity(kira_search_index_t *idx, size_t needed) {
    if (needed <= idx->capacity) {
        return KIRA_SEARCH_OK;
    }
    size_t new_cap = idx->capacity == 0U ? KIRA_SEARCH_DEFAULT_CAP : idx->capacity;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            return KIRA_SEARCH_ERR_OOM;
        }
        new_cap *= 2U;
    }
    if (new_cap > SIZE_MAX / sizeof(kira_search_item_t)) {
        return KIRA_SEARCH_ERR_OOM;
    }
    kira_search_item_t *grown =
        (kira_search_item_t *)realloc(idx->items, new_cap * sizeof(kira_search_item_t));
    if (grown == NULL) {
        return KIRA_SEARCH_ERR_OOM;
    }
    idx->items = grown;
    idx->capacity = new_cap;
    return KIRA_SEARCH_OK;
}

/* ------------------------------------------------------------------------- */
/* Fuzzy subsequence matcher (boundary-aware optimal DP)                     */
/* ------------------------------------------------------------------------- */

static bool kira_is_subsequence(const char *q_lower,
                                size_t q_len,
                                const char *t_lower,
                                size_t t_len) {
    if (q_len == 0U || q_len > t_len) {
        return false;
    }
    size_t qi = 0U;
    for (size_t ti = 0U; ti < t_len && qi < q_len; ti++) {
        if (t_lower[ti] == q_lower[qi]) {
            qi++;
        }
    }
    return qi == q_len;
}

static int32_t kira_fuzzy_dp_internal(const char *q_lower,
                                      size_t q_len,
                                      const char *t_orig,
                                      const char *t_lower,
                                      size_t t_len,
                                      uint16_t *out_positions,
                                      size_t max_positions,
                                      size_t *out_pos_count) {
    if (out_pos_count != NULL) {
        *out_pos_count = 0U;
    }
    if (q_lower == NULL || t_orig == NULL || t_lower == NULL) {
        return 0;
    }
    if (!kira_is_subsequence(q_lower, q_len, t_lower, t_len)) {
        return 0;
    }

    /* Fallback greedy scan if query/target exceed stack DP bounds */
    if (q_len > KIRA_SEARCH_MAX_HIGHLIGHTS || t_len > KIRA_SEARCH_ACTION_MAX) {
        int32_t score = 1500;
        size_t qi = 0U;
        size_t prev_match = SIZE_MAX;
        size_t recorded = 0U;
        for (size_t ti = 0U; ti < t_len && qi < q_len; ti++) {
            if (t_lower[ti] == q_lower[qi]) {
                if (ti == 0U) {
                    score = kira_sat_add_i32(score, 200);
                } else if (kira_is_word_boundary(t_orig, ti)) {
                    score = kira_sat_add_i32(score, 180);
                }
                if (prev_match != SIZE_MAX) {
                    if (ti == prev_match + 1U) {
                        score = kira_sat_add_i32(score, 150);
                    } else {
                        size_t gap = (ti - 1U) - prev_match;
                        int32_t gap_pen = (gap >= 30U) ? 360 : (int32_t)(gap * 12U);
                        score = kira_sat_sub_i32(score, gap_pen);
                    }
                }
                if (out_positions != NULL && recorded < max_positions && ti <= (size_t)UINT16_MAX) {
                    out_positions[recorded++] = (uint16_t)ti;
                }
                prev_match = ti;
                qi++;
            }
        }
        size_t extra = t_len - q_len;
        int32_t len_pen = (extra >= 100U) ? 400 : (int32_t)(extra * 4U);
        score = kira_sat_sub_i32(score, len_pen);
        if (score < 100) {
            score = 100;
        }
        if (out_pos_count != NULL) {
            *out_pos_count = recorded;
        }
        return score;
    }

    /* Stack-allocated optimal subsequence alignment DP */
    int32_t prev_m[KIRA_SEARCH_ACTION_MAX];
    int32_t cur_m[KIRA_SEARCH_ACTION_MAX];
    int32_t prev_d[KIRA_SEARCH_ACTION_MAX];
    int32_t cur_d[KIRA_SEARCH_ACTION_MAX];
    uint16_t prev_best_pos[KIRA_SEARCH_ACTION_MAX];
    uint16_t cur_best_pos[KIRA_SEARCH_ACTION_MAX];
    uint16_t backtrack[KIRA_SEARCH_MAX_HIGHLIGHTS][KIRA_SEARCH_ACTION_MAX];

    for (size_t i = 0U; i < q_len; i++) {
        int32_t running_best = KIRA_SEARCH_NEG_INF;
        uint16_t running_pos = 0U;

        for (size_t j = 0U; j < t_len; j++) {
            cur_m[j] = KIRA_SEARCH_NEG_INF;
            backtrack[i][j] = 0U;

            if (j >= i && t_lower[j] == q_lower[i]) {
                int32_t bonus = 0;
                if (j == 0U) {
                    bonus += 200;
                } else if (kira_is_word_boundary(t_orig, j)) {
                    bonus += 180;
                }

                if (i == 0U) {
                    int32_t start_pen = (j >= 30U) ? 300 : (int32_t)(j * 10U);
                    cur_m[j] = kira_sat_sub_i32(kira_sat_add_i32(1500, bonus), start_pen);
                    backtrack[i][j] = (uint16_t)j;
                } else if (j > 0U) {
                    int32_t best_cand = KIRA_SEARCH_NEG_INF;
                    uint16_t best_prev = 0U;

                    if (prev_m[j - 1U] > KIRA_SEARCH_NEG_INF) {
                        int32_t consec = kira_sat_add_i32(kira_sat_add_i32(prev_m[j - 1U], 150), bonus);
                        best_cand = consec;
                        best_prev = (uint16_t)(j - 1U);
                    }
                    if (prev_d[j - 1U] > KIRA_SEARCH_NEG_INF) {
                        uint16_t pj = prev_best_pos[j - 1U];
                        size_t gap = (j - 1U) - (size_t)pj;
                        int32_t gap_pen = (gap >= 30U) ? 360 : (int32_t)(gap * 12U);
                        int32_t gapped = kira_sat_sub_i32(kira_sat_add_i32(prev_d[j - 1U], bonus), gap_pen);
                        if (gapped > best_cand) {
                            best_cand = gapped;
                            best_prev = pj;
                        }
                    }

                    cur_m[j] = best_cand;
                    backtrack[i][j] = best_prev;
                }
            }

            if (cur_m[j] > running_best) {
                running_best = cur_m[j];
                running_pos = (uint16_t)j;
            }
            cur_d[j] = running_best;
            cur_best_pos[j] = running_pos;
        }

        memcpy(prev_m, cur_m, t_len * sizeof(int32_t));
        memcpy(prev_d, cur_d, t_len * sizeof(int32_t));
        memcpy(prev_best_pos, cur_best_pos, t_len * sizeof(uint16_t));
    }

    int32_t final_score = prev_d[t_len - 1U];
    if (final_score <= KIRA_SEARCH_NEG_INF) {
        return 0;
    }

    size_t extra = t_len - q_len;
    int32_t len_pen = (extra >= 100U) ? 400 : (int32_t)(extra * 4U);
    final_score = kira_sat_sub_i32(final_score, len_pen);
    if (final_score < 100) {
        final_score = 100;
    }

    if (out_positions != NULL && max_positions > 0U) {
        uint16_t tmp_pos[KIRA_SEARCH_MAX_HIGHLIGHTS];
        uint16_t cur_pos = prev_best_pos[t_len - 1U];
        for (size_t step = q_len; step > 0U; step--) {
            size_t row = step - 1U;
            tmp_pos[row] = cur_pos;
            cur_pos = backtrack[row][cur_pos];
        }
        size_t copy_n = q_len < max_positions ? q_len : max_positions;
        memcpy(out_positions, tmp_pos, copy_n * sizeof(uint16_t));
        if (out_pos_count != NULL) {
            *out_pos_count = copy_n;
        }
    } else if (out_pos_count != NULL) {
        *out_pos_count = 0U;
    }

    return final_score;
}

int32_t kira_search_score_fuzzy(const char *query,
                                const char *target,
                                uint16_t *out_positions,
                                size_t max_positions,
                                size_t *out_pos_count) {
    if (out_pos_count != NULL) {
        *out_pos_count = 0U;
    }
    if (query == NULL || target == NULL || query[0] == '\0' || target[0] == '\0') {
        return 0;
    }

    char q_lower[KIRA_SEARCH_QUERY_MAX];
    char t_lower[KIRA_SEARCH_ACTION_MAX];

    size_t q_len = 0U;
    while (query[q_len] != '\0') {
        if (kira_is_ctrl(query[q_len]) || q_len >= KIRA_SEARCH_QUERY_MAX - 1U) {
            return 0;
        }
        q_lower[q_len] = kira_ascii_lower(query[q_len]);
        q_len++;
    }
    q_lower[q_len] = '\0';

    size_t t_len = 0U;
    while (target[t_len] != '\0') {
        if (t_len >= KIRA_SEARCH_ACTION_MAX - 1U) {
            return 0;
        }
        t_lower[t_len] = kira_ascii_lower(target[t_len]);
        t_len++;
    }
    t_lower[t_len] = '\0';

    if (q_len == 0U || t_len == 0U || q_len > t_len) {
        return 0;
    }

    return kira_fuzzy_dp_internal(q_lower,
                                  q_len,
                                  target,
                                  t_lower,
                                  t_len,
                                  out_positions,
                                  max_positions,
                                  out_pos_count);
}

/* ------------------------------------------------------------------------- */
/* Field-level scoring (Exact / Prefix / Word Prefix / Substring / Fuzzy)    */
/* ------------------------------------------------------------------------- */

typedef struct {
    int32_t                  score;
    kira_search_match_type_t match_type;
    uint16_t                 highlights[KIRA_SEARCH_MAX_HIGHLIGHTS];
    size_t                   highlight_count;
} kira_field_eval_t;

static void kira_fill_contiguous_highlights(size_t start,
                                            size_t len,
                                            uint16_t *out_pos,
                                            size_t *out_count) {
    if (out_pos == NULL || out_count == NULL) {
        return;
    }
    size_t n = len < KIRA_SEARCH_MAX_HIGHLIGHTS ? len : KIRA_SEARCH_MAX_HIGHLIGHTS;
    size_t written = 0U;
    for (size_t i = 0U; i < n; i++) {
        if (start > (size_t)UINT16_MAX || i > (size_t)UINT16_MAX - start) {
            break;
        }
        out_pos[written++] = (uint16_t)(start + i);
    }
    *out_count = written;
}

static kira_field_eval_t kira_eval_field(const char *q_lower,
                                         size_t q_len,
                                         const char *t_orig,
                                         const char *t_lower,
                                         bool enable_fuzzy,
                                         bool is_path_field,
                                         int32_t scale_pct) {
    kira_field_eval_t ev;
    memset(&ev, 0, sizeof(ev));

    if (q_lower == NULL || t_orig == NULL || t_lower == NULL) {
        return ev;
    }

    size_t t_len = strlen(t_lower);
    if (t_len == 0U || q_len == 0U || q_len > t_len) {
        return ev;
    }

    int32_t raw_score = 0;

    /* 1. Exact match */
    if (q_len == t_len && memcmp(t_lower, q_lower, q_len) == 0) {
        raw_score = 10000;
        ev.match_type = KIRA_SEARCH_MATCH_EXACT;
        kira_fill_contiguous_highlights(0U, q_len, ev.highlights, &ev.highlight_count);
    }
    /* 2. Prefix match */
    else if (memcmp(t_lower, q_lower, q_len) == 0) {
        int32_t ratio_bonus = (int32_t)(((uint64_t)q_len * 500ULL) / (uint64_t)t_len);
        raw_score = 7000 + ratio_bonus;
        ev.match_type = KIRA_SEARCH_MATCH_PREFIX;
        kira_fill_contiguous_highlights(0U, q_len, ev.highlights, &ev.highlight_count);
    }
    /* 3. Contiguous substring (preferring word boundary or path basename) */
    else {
        const char *hit = strstr(t_lower, q_lower);
        if (hit != NULL) {
            /* Scan all occurrences to see if any lands on a word boundary or basename */
            const char *best_hit = hit;
            bool best_boundary = kira_is_word_boundary(t_orig, (size_t)(hit - t_lower));
            bool best_exact_token = false;

            const char *last_slash = is_path_field ? strrchr(t_lower, '/') : NULL;
            size_t basename_pos = last_slash != NULL ? (size_t)((last_slash - t_lower) + 1) : 0U;
            bool best_basename = is_path_field && ((size_t)(hit - t_lower) == basename_pos);

            const char *scan = hit;
            while (scan != NULL) {
                size_t pos = (size_t)(scan - t_lower);
                bool at_boundary = kira_is_word_boundary(t_orig, pos);
                bool at_end_sep = (pos + q_len == t_len) || kira_is_sep(t_orig[pos + q_len]);
                bool exact_tok = at_boundary && at_end_sep;
                bool at_base = is_path_field && (pos == basename_pos);

                if (exact_tok && !best_exact_token) {
                    best_hit = scan;
                    best_boundary = true;
                    best_exact_token = true;
                    best_basename = at_base;
                } else if (!best_exact_token && at_base && !best_basename) {
                    best_hit = scan;
                    best_boundary = at_boundary;
                    best_basename = true;
                } else if (!best_exact_token && !best_basename && at_boundary && !best_boundary) {
                    best_hit = scan;
                    best_boundary = true;
                }
                scan = strstr(scan + 1U, q_lower);
            }

            size_t pos = (size_t)(best_hit - t_lower);
            int32_t pos_pen = (pos >= 50U) ? 600 : (int32_t)(pos * 12U);
            int32_t ratio_bonus = (int32_t)(((uint64_t)q_len * 400ULL) / (uint64_t)t_len);

            if (best_exact_token) {
                raw_score = 6200 + ratio_bonus - pos_pen / 2;
                ev.match_type = KIRA_SEARCH_MATCH_WORD_PREFIX;
            } else if (best_basename) {
                raw_score = 6000 + ratio_bonus;
                ev.match_type = KIRA_SEARCH_MATCH_WORD_PREFIX;
            } else if (best_boundary) {
                raw_score = 5400 + ratio_bonus - pos_pen / 2;
                ev.match_type = KIRA_SEARCH_MATCH_WORD_PREFIX;
            } else {
                raw_score = 4000 + ratio_bonus - pos_pen;
                ev.match_type = KIRA_SEARCH_MATCH_SUBSTRING;
            }
            kira_fill_contiguous_highlights(pos, q_len, ev.highlights, &ev.highlight_count);
        }
        /* 4. Fuzzy subsequence match */
        else if (enable_fuzzy) {
            raw_score = kira_fuzzy_dp_internal(q_lower,
                                               q_len,
                                               t_orig,
                                               t_lower,
                                               t_len,
                                               ev.highlights,
                                               KIRA_SEARCH_MAX_HIGHLIGHTS,
                                               &ev.highlight_count);
            if (raw_score > 0) {
                ev.match_type = KIRA_SEARCH_MATCH_FUZZY;
            }
        }
    }

    if (raw_score > 0) {
        int64_t scaled = ((int64_t)raw_score * (int64_t)scale_pct) / 100LL;
        if (scaled < 1LL) {
            scaled = 1LL;
        } else if (scaled > (int64_t)INT32_MAX) {
            scaled = (int64_t)INT32_MAX;
        }
        ev.score = (int32_t)scaled;
    }
    return ev;
}

/* ------------------------------------------------------------------------- */
/* Result comparator & top-K insertion                                       */
/* ------------------------------------------------------------------------- */

static bool kira_result_better(const kira_search_result_t *a,
                               const kira_search_result_t *b) {
    if (a->score != b->score) {
        return a->score > b->score;
    }
    if (a->item->frequency != b->item->frequency) {
        return a->item->frequency > b->item->frequency;
    }
    if (a->item->last_used_seq != b->item->last_used_seq) {
        return a->item->last_used_seq > b->item->last_used_seq;
    }
    int ra = kira_kind_tie_rank(a->item->kind);
    int rb = kira_kind_tie_rank(b->item->kind);
    if (ra != rb) {
        return ra < rb;
    }
    int title_cmp = strcmp(a->item->title_lower, b->item->title_lower);
    if (title_cmp != 0) {
        return title_cmp < 0;
    }
    return strcmp(a->item->id, b->item->id) < 0;
}

static void kira_topk_insert(kira_search_result_t *out,
                             size_t *out_count,
                             size_t top_k,
                             const kira_search_result_t *cand) {
    if (out == NULL || out_count == NULL || cand == NULL || top_k == 0U) {
        return;
    }
    if (*out_count == top_k && !kira_result_better(cand, &out[top_k - 1U])) {
        return;
    }

    size_t pos = *out_count < top_k ? *out_count : (top_k - 1U);
    if (*out_count < top_k) {
        (*out_count)++;
    }

    while (pos > 0U && kira_result_better(cand, &out[pos - 1U])) {
        out[pos] = out[pos - 1U];
        pos--;
    }
    out[pos] = *cand;
}

/* ------------------------------------------------------------------------- */
/* Public API: Lifecycle                                                     */
/* ------------------------------------------------------------------------- */

int kira_search_init(kira_search_index_t *idx, size_t initial_capacity) {
    if (idx == NULL) {
        return KIRA_SEARCH_ERR_ARGS;
    }
    memset(idx, 0, sizeof(*idx));
    size_t cap = initial_capacity > 0U ? initial_capacity : KIRA_SEARCH_DEFAULT_CAP;
    if (cap > SIZE_MAX / sizeof(kira_search_item_t)) {
        return KIRA_SEARCH_ERR_OOM;
    }
    idx->items = (kira_search_item_t *)malloc(cap * sizeof(kira_search_item_t));
    if (idx->items == NULL) {
        return KIRA_SEARCH_ERR_OOM;
    }
    idx->capacity = cap;
    idx->count = 0U;
    idx->usage_clock = 0U;
    return KIRA_SEARCH_OK;
}

void kira_search_free(kira_search_index_t *idx) {
    if (idx == NULL) {
        return;
    }
    free(idx->items);
    memset(idx, 0, sizeof(*idx));
}

void kira_search_clear(kira_search_index_t *idx) {
    if (idx == NULL) {
        return;
    }
    idx->count = 0U;
    idx->usage_clock = 0U;
}

/* ------------------------------------------------------------------------- */
/* Public API: Index mutation & lookup                                       */
/* ------------------------------------------------------------------------- */

int kira_search_add(kira_search_index_t *idx,
                    const char *id,
                    kira_search_kind_t kind,
                    const char *title,
                    const char *action,
                    const char *keywords,
                    uint32_t initial_frequency) {
    if (idx == NULL || id == NULL || id[0] == '\0' ||
        title == NULL || title[0] == '\0' || !kira_valid_kind(kind)) {
        return KIRA_SEARCH_ERR_ARGS;
    }
    if (kira_find_id_index(idx, id) != SIZE_MAX) {
        return KIRA_SEARCH_ERR_EXISTS;
    }
    if (idx->count == SIZE_MAX) {
        return KIRA_SEARCH_ERR_OOM;
    }
    int rc = kira_ensure_capacity(idx, idx->count + 1U);
    if (rc != KIRA_SEARCH_OK) {
        return rc;
    }

    uint64_t seq = initial_frequency > 0U ? ++idx->usage_clock : 0U;
    kira_populate_item(&idx->items[idx->count],
                       id,
                       kind,
                       title,
                       action,
                       keywords,
                       initial_frequency,
                       seq,
                       0);
    idx->count++;
    return KIRA_SEARCH_OK;
}

int kira_search_upsert(kira_search_index_t *idx,
                       const char *id,
                       kira_search_kind_t kind,
                       const char *title,
                       const char *action,
                       const char *keywords,
                       uint32_t frequency) {
    if (idx == NULL || id == NULL || id[0] == '\0' ||
        title == NULL || title[0] == '\0' || !kira_valid_kind(kind)) {
        return KIRA_SEARCH_ERR_ARGS;
    }

    size_t existing = kira_find_id_index(idx, id);
    if (existing != SIZE_MAX) {
        uint64_t seq = idx->items[existing].last_used_seq;
        int32_t boost = idx->items[existing].static_boost;
        if (frequency > idx->items[existing].frequency) {
            seq = ++idx->usage_clock;
        }
        kira_populate_item(&idx->items[existing],
                           id,
                           kind,
                           title,
                           action,
                           keywords,
                           frequency,
                           seq,
                           boost);
        return KIRA_SEARCH_OK;
    }

    return kira_search_add(idx, id, kind, title, action, keywords, frequency);
}

int kira_search_remove(kira_search_index_t *idx, const char *id) {
    if (idx == NULL || id == NULL || id[0] == '\0') {
        return KIRA_SEARCH_ERR_ARGS;
    }
    size_t pos = kira_find_id_index(idx, id);
    if (pos == SIZE_MAX) {
        return KIRA_SEARCH_ERR_NOT_FOUND;
    }
    if (pos + 1U < idx->count) {
        idx->items[pos] = idx->items[idx->count - 1U];
    }
    idx->count--;
    return KIRA_SEARCH_OK;
}

const kira_search_item_t *kira_search_get(const kira_search_index_t *idx,
                                          const char *id) {
    size_t pos = kira_find_id_index(idx, id);
    if (pos == SIZE_MAX) {
        return NULL;
    }
    return &idx->items[pos];
}

size_t kira_search_count(const kira_search_index_t *idx) {
    return idx != NULL ? idx->count : 0U;
}

size_t kira_search_count_kind(const kira_search_index_t *idx,
                              kira_search_kind_t kind) {
    if (idx == NULL || idx->items == NULL || !kira_valid_kind(kind)) {
        return 0U;
    }
    size_t n = 0U;
    for (size_t i = 0U; i < idx->count; i++) {
        if (idx->items[i].kind == kind) {
            n++;
        }
    }
    return n;
}

/* ------------------------------------------------------------------------- */
/* Public API: Frequency & priority boosting                                 */
/* ------------------------------------------------------------------------- */

int kira_search_record_usage(kira_search_index_t *idx, const char *id) {
    if (idx == NULL || id == NULL || id[0] == '\0') {
        return KIRA_SEARCH_ERR_ARGS;
    }
    size_t pos = kira_find_id_index(idx, id);
    if (pos == SIZE_MAX) {
        return KIRA_SEARCH_ERR_NOT_FOUND;
    }
    if (idx->items[pos].frequency < UINT32_MAX) {
        idx->items[pos].frequency++;
    }
    idx->items[pos].last_used_seq = ++idx->usage_clock;
    return KIRA_SEARCH_OK;
}

int kira_search_set_frequency(kira_search_index_t *idx,
                              const char *id,
                              uint32_t frequency) {
    if (idx == NULL || id == NULL || id[0] == '\0') {
        return KIRA_SEARCH_ERR_ARGS;
    }
    size_t pos = kira_find_id_index(idx, id);
    if (pos == SIZE_MAX) {
        return KIRA_SEARCH_ERR_NOT_FOUND;
    }
    idx->items[pos].frequency = frequency;
    if (frequency > 0U) {
        idx->items[pos].last_used_seq = ++idx->usage_clock;
    }
    return KIRA_SEARCH_OK;
}

int kira_search_set_static_boost(kira_search_index_t *idx,
                                 const char *id,
                                 int32_t boost) {
    if (idx == NULL || id == NULL || id[0] == '\0') {
        return KIRA_SEARCH_ERR_ARGS;
    }
    size_t pos = kira_find_id_index(idx, id);
    if (pos == SIZE_MAX) {
        return KIRA_SEARCH_ERR_NOT_FOUND;
    }
    idx->items[pos].static_boost = kira_clamp_boost(boost);
    return KIRA_SEARCH_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API: Query & top-K ranking                                         */
/* ------------------------------------------------------------------------- */

void kira_search_query_opts_default(kira_search_query_opts_t *opts) {
    if (opts == NULL) {
        return;
    }
    opts->kind_mask = KIRA_SEARCH_MASK_ALL;
    opts->min_score = 0;
    opts->enable_fuzzy = true;
    opts->enable_frequency_boost = true;
}

size_t kira_search_query(const kira_search_index_t *idx,
                         const char *query,
                         size_t top_k,
                         kira_search_result_t *out_results) {
    kira_search_query_opts_t opts;
    kira_search_query_opts_default(&opts);
    return kira_search_query_ex(idx, query, &opts, top_k, out_results);
}

size_t kira_search_query_ex(const kira_search_index_t *idx,
                            const char *query,
                            const kira_search_query_opts_t *opts,
                            size_t top_k,
                            kira_search_result_t *out_results) {
    if (idx == NULL || idx->items == NULL || out_results == NULL ||
        top_k == 0U || idx->count == 0U) {
        return 0U;
    }

    kira_search_query_opts_t local_opts;
    if (opts != NULL) {
        local_opts = *opts;
    } else {
        kira_search_query_opts_default(&local_opts);
    }

    if ((local_opts.kind_mask & KIRA_SEARCH_MASK_ALL) == 0U) {
        return 0U;
    }

    /* Trim leading/trailing whitespace, reject embedded control chars & oversized queries */
    char q_lower[KIRA_SEARCH_QUERY_MAX];
    q_lower[0] = '\0';
    size_t q_len = 0U;

    if (query != NULL) {
        const char *start = query;
        while (*start != '\0' && kira_is_space(*start)) {
            start++;
        }

        size_t i = 0U;
        size_t trimmed_len = 0U;
        bool saw_ctrl_space = false;

        while (start[i] != '\0') {
            char c = start[i];
            if (kira_is_space(c)) {
                if (c != ' ') {
                    saw_ctrl_space = true;
                }
                i++;
                continue;
            }
            if (kira_is_ctrl(c) || saw_ctrl_space) {
                return 0U;
            }
            if (i >= sizeof(q_lower) - 1U) {
                return 0U;
            }
            while (trimmed_len < i) {
                q_lower[trimmed_len] = ' ';
                trimmed_len++;
            }
            q_lower[i] = kira_ascii_lower(c);
            trimmed_len = i + 1U;
            i++;
        }
        q_lower[trimmed_len] = '\0';
        q_len = trimmed_len;
    }

    size_t result_count = 0U;

    /* Empty query: return top-K by frequency, recency, static boost, and kind */
    if (q_len == 0U) {
        for (size_t i = 0U; i < idx->count; i++) {
            const kira_search_item_t *item = &idx->items[i];
            if (!kira_valid_kind(item->kind)) {
                continue;
            }
            uint32_t bit = 1U << (uint32_t)item->kind;
            if ((local_opts.kind_mask & bit) == 0U) {
                continue;
            }

            int32_t score = kira_sat_add_i32(kira_kind_priority_bonus(item->kind),
                                             item->static_boost);
            if (local_opts.enable_frequency_boost) {
                score = kira_sat_add_i32(score, kira_frequency_boost(item->frequency));
            }
            if (score < local_opts.min_score) {
                continue;
            }

            kira_search_result_t cand;
            memset(&cand, 0, sizeof(cand));
            cand.item_index = i;
            cand.item = item;
            cand.score = score;
            cand.match_type = KIRA_SEARCH_MATCH_NONE;
            cand.matched_field = KIRA_SEARCH_FIELD_NONE;
            kira_topk_insert(out_results, &result_count, top_k, &cand);
        }
        return result_count;
    }

    uint32_t q_mask = kira_compute_mask(q_lower);

    for (size_t i = 0U; i < idx->count; i++) {
        const kira_search_item_t *item = &idx->items[i];
        if (!kira_valid_kind(item->kind)) {
            continue;
        }
        uint32_t kind_bit = 1U << (uint32_t)item->kind;
        if ((local_opts.kind_mask & kind_bit) == 0U) {
            continue;
        }

        /* O(1) bitmask pre-filter: all query characters must exist in item */
        if ((item->char_mask & q_mask) != q_mask) {
            continue;
        }

        kira_field_eval_t ev_title = kira_eval_field(q_lower,
                                                     q_len,
                                                     item->title,
                                                     item->title_lower,
                                                     local_opts.enable_fuzzy,
                                                     false,
                                                     100);
        kira_field_eval_t ev_kw = kira_eval_field(q_lower,
                                                  q_len,
                                                  item->keywords,
                                                  item->keywords_lower,
                                                  local_opts.enable_fuzzy,
                                                  false,
                                                  75);
        kira_field_eval_t ev_act = kira_eval_field(q_lower,
                                                   q_len,
                                                   item->action,
                                                   item->action_lower,
                                                   local_opts.enable_fuzzy,
                                                   item->kind == KIRA_SEARCH_KIND_FILE,
                                                   60);

        const kira_field_eval_t *best = &ev_title;
        kira_search_field_t best_field = KIRA_SEARCH_FIELD_TITLE;

        if (ev_kw.score > best->score) {
            best = &ev_kw;
            best_field = KIRA_SEARCH_FIELD_KEYWORDS;
        }
        if (ev_act.score > best->score) {
            best = &ev_act;
            best_field = KIRA_SEARCH_FIELD_ACTION;
        }

        if (best->score <= 0) {
            continue;
        }

        /* Small multi-field synergy bonus when secondary fields also match */
        int32_t synergy = 0;
        if (best_field != KIRA_SEARCH_FIELD_TITLE && ev_title.score > 0) {
            synergy += 150;
        }
        if (best_field != KIRA_SEARCH_FIELD_KEYWORDS && ev_kw.score > 0) {
            synergy += 120;
        }
        if (best_field != KIRA_SEARCH_FIELD_ACTION && ev_act.score > 0) {
            synergy += 80;
        }

        int32_t total = kira_sat_add_i32(best->score, synergy);
        total = kira_sat_add_i32(total, kira_kind_priority_bonus(item->kind));
        total = kira_sat_add_i32(total, item->static_boost);
        if (local_opts.enable_frequency_boost) {
            total = kira_sat_add_i32(total, kira_frequency_boost(item->frequency));
        }

        if (total < local_opts.min_score) {
            continue;
        }

        size_t hl_count = best->highlight_count <= KIRA_SEARCH_MAX_HIGHLIGHTS
                              ? best->highlight_count
                              : KIRA_SEARCH_MAX_HIGHLIGHTS;

        kira_search_result_t cand;
        memset(&cand, 0, sizeof(cand));
        cand.item_index = i;
        cand.item = item;
        cand.score = total;
        cand.match_type = best->match_type;
        cand.matched_field = best_field;
        cand.highlight_count = hl_count;
        if (hl_count > 0U) {
            memcpy(cand.highlight_positions,
                   best->highlights,
                   hl_count * sizeof(uint16_t));
        }

        kira_topk_insert(out_results, &result_count, top_k, &cand);
    }

    return result_count;
}

/* ------------------------------------------------------------------------- */
/* Public API: Utilities                                                     */
/* ------------------------------------------------------------------------- */

const char *kira_search_kind_name(kira_search_kind_t kind) {
    switch (kind) {
        case KIRA_SEARCH_KIND_APP:     return "APP";
        case KIRA_SEARCH_KIND_FILE:    return "FILE";
        case KIRA_SEARCH_KIND_SETTING: return "SETTING";
        case KIRA_SEARCH_KIND_COMMAND: return "COMMAND";
        default:                       return "UNKNOWN";
    }
}

const char *kira_search_match_type_name(kira_search_match_type_t match_type) {
    switch (match_type) {
        case KIRA_SEARCH_MATCH_NONE:        return "NONE";
        case KIRA_SEARCH_MATCH_EXACT:       return "EXACT";
        case KIRA_SEARCH_MATCH_PREFIX:      return "PREFIX";
        case KIRA_SEARCH_MATCH_WORD_PREFIX: return "WORD_PREFIX";
        case KIRA_SEARCH_MATCH_SUBSTRING:   return "SUBSTRING";
        case KIRA_SEARCH_MATCH_FUZZY:       return "FUZZY";
        default:                            return "UNKNOWN";
    }
}

/* ------------------------------------------------------------------------- */
/* Public API: B9 MiniLM Reranker Budget Guard & Score Sanitization          */
/* ------------------------------------------------------------------------- */

int kira_search_validate_reranker_budget(uint64_t model_bytes,
                                         size_t cand_count,
                                         uint32_t timeout_ms) {
    if (model_bytes == 0ULL || model_bytes > KIRA_RERANK_MAX_TIER1_BYTES) {
        return KIRA_SEARCH_ERR_ARGS;
    }
    if (cand_count == 0U || cand_count > KIRA_RERANK_MAX_CANDIDATES) {
        return KIRA_SEARCH_ERR_ARGS;
    }
    if (timeout_ms == 0U || timeout_ms > KIRA_RERANK_MAX_TIMEOUT_MS) {
        return KIRA_SEARCH_ERR_ARGS;
    }
    return KIRA_SEARCH_OK;
}

float kira_search_sanitize_score(float score) {
    if (!isfinite(score)) {
        return 0.0f;
    }
    if (score > 1e6f) {
        return 1e6f;
    }
    if (score < -1e6f) {
        return -1e6f;
    }
    if (score == 0.0f) {
        return 0.0f;
    }
    return score;
}

/* ------------------------------------------------------------------------- */
/* Public API: D10 Lazy Delta RAG Record & CRC32C Verification               */
/* ------------------------------------------------------------------------- */

#define KIRA_CRC32C_POLY 0x82F63B78U

uint32_t kira_search_crc32c(const void *data, size_t len) {
    if (data == NULL || len == 0U) {
        return 0U;
    }
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)bytes[i];
        for (int bit = 0; bit < 8; bit++) {
            if ((crc & 1U) != 0U) {
                crc = (crc >> 1U) ^ KIRA_CRC32C_POLY;
            } else {
                crc >>= 1U;
            }
        }
    }
    return ~crc;
}

void kira_delta_seal_record(kira_delta_rec_t *rec) {
    if (rec == NULL) {
        return;
    }
    rec->crc32c = kira_search_crc32c(rec, offsetof(kira_delta_rec_t, crc32c));
}

int kira_delta_validate_record(const kira_delta_rec_t *rec) {
    if (rec == NULL) {
        return -1;
    }
    uint32_t expected = kira_search_crc32c(rec, offsetof(kira_delta_rec_t, crc32c));
    return (rec->crc32c == expected) ? 0 : -1;
}

int kira_delta_needs_reindex(const kira_delta_rec_t *indexed,
                             uint64_t dev,
                             uint64_t ino,
                             uint64_t mtime_ns,
                             uint64_t size) {
    if (kira_delta_validate_record(indexed) != 0) {
        return 1;
    }
    if (indexed->st_dev != dev ||
        indexed->st_ino != ino ||
        indexed->mtime_ns != mtime_ns ||
        indexed->file_size != size) {
        return 1;
    }
    return 0;
}
