#ifndef KIRA_SEARCH_H
#define KIRA_SEARCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.2.0 Fast Spotlight Search & Ranking Indexer
 * Pure C11, 100% self-contained, zero external libraries, zero -lm dependency.
 *
 * Capabilities:
 *   - Heterogeneous Spotlight index for APP, FILE, SETTING, and COMMAND items
 *     with title, path/action, keywords, static priority boost, and usage
 *     frequency/recency tracking
 *   - O(1) character-presence bitmask pre-filter for fast candidate rejection
 *   - Multi-tier case-insensitive scoring:
 *       Exact > Prefix > Word-Boundary Prefix > Substring > Fuzzy Subsequence
 *     across title, keywords, and path/action fields with boundary/consecutive
 *     bonuses and highlight position extraction
 *   - Sublinear frequency boost and deterministic top-K ranking
 */

#define KIRA_SEARCH_ID_MAX          64U
#define KIRA_SEARCH_TITLE_MAX       128U
#define KIRA_SEARCH_ACTION_MAX      256U
#define KIRA_SEARCH_KEYWORDS_MAX    256U
#define KIRA_SEARCH_QUERY_MAX       128U
#define KIRA_SEARCH_MAX_HIGHLIGHTS  32U

/* Status / error codes */
#define KIRA_SEARCH_OK              0
#define KIRA_SEARCH_ERR_ARGS       -1
#define KIRA_SEARCH_ERR_OOM        -2
#define KIRA_SEARCH_ERR_NOT_FOUND  -3
#define KIRA_SEARCH_ERR_EXISTS     -4

typedef enum {
    KIRA_SEARCH_KIND_APP     = 0,
    KIRA_SEARCH_KIND_FILE    = 1,
    KIRA_SEARCH_KIND_SETTING = 2,
    KIRA_SEARCH_KIND_COMMAND = 3
} kira_search_kind_t;

/* Bitmask flags for kind filtering */
#define KIRA_SEARCH_MASK_APP     (1U << KIRA_SEARCH_KIND_APP)
#define KIRA_SEARCH_MASK_FILE    (1U << KIRA_SEARCH_KIND_FILE)
#define KIRA_SEARCH_MASK_SETTING (1U << KIRA_SEARCH_KIND_SETTING)
#define KIRA_SEARCH_MASK_COMMAND (1U << KIRA_SEARCH_KIND_COMMAND)
#define KIRA_SEARCH_MASK_ALL     (KIRA_SEARCH_MASK_APP |     \
                                  KIRA_SEARCH_MASK_FILE |    \
                                  KIRA_SEARCH_MASK_SETTING | \
                                  KIRA_SEARCH_MASK_COMMAND)

typedef enum {
    KIRA_SEARCH_MATCH_NONE        = 0,
    KIRA_SEARCH_MATCH_EXACT       = 1,
    KIRA_SEARCH_MATCH_PREFIX      = 2,
    KIRA_SEARCH_MATCH_WORD_PREFIX = 3,
    KIRA_SEARCH_MATCH_SUBSTRING   = 4,
    KIRA_SEARCH_MATCH_FUZZY       = 5
} kira_search_match_type_t;

typedef enum {
    KIRA_SEARCH_FIELD_NONE     = 0,
    KIRA_SEARCH_FIELD_TITLE    = 1,
    KIRA_SEARCH_FIELD_KEYWORDS = 2,
    KIRA_SEARCH_FIELD_ACTION   = 3
} kira_search_field_t;

typedef struct {
    char               id[KIRA_SEARCH_ID_MAX];
    kira_search_kind_t kind;
    char               title[KIRA_SEARCH_TITLE_MAX];
    char               action[KIRA_SEARCH_ACTION_MAX];
    char               keywords[KIRA_SEARCH_KEYWORDS_MAX];
    uint32_t           frequency;
    uint64_t           last_used_seq;
    int32_t            static_boost;

    /* Internal pre-normalized index fields */
    char               title_lower[KIRA_SEARCH_TITLE_MAX];
    char               action_lower[KIRA_SEARCH_ACTION_MAX];
    char               keywords_lower[KIRA_SEARCH_KEYWORDS_MAX];
    uint32_t           char_mask;
} kira_search_item_t;

typedef struct {
    size_t                     item_index;
    const kira_search_item_t  *item;
    int32_t                    score;
    kira_search_match_type_t   match_type;
    kira_search_field_t        matched_field;
    uint16_t                   highlight_positions[KIRA_SEARCH_MAX_HIGHLIGHTS];
    size_t                     highlight_count;
} kira_search_result_t;

typedef struct {
    uint32_t kind_mask;
    int32_t  min_score;
    bool     enable_fuzzy;
    bool     enable_frequency_boost;
} kira_search_query_opts_t;

typedef struct {
    kira_search_item_t *items;
    size_t              count;
    size_t              capacity;
    uint64_t            usage_clock;
} kira_search_index_t;

/* Lifecycle */
int  kira_search_init(kira_search_index_t *idx, size_t initial_capacity);
void kira_search_free(kira_search_index_t *idx);
void kira_search_clear(kira_search_index_t *idx);

/* Index mutation & lookup */
int kira_search_add(kira_search_index_t *idx,
                    const char *id,
                    kira_search_kind_t kind,
                    const char *title,
                    const char *action,
                    const char *keywords,
                    uint32_t initial_frequency);

int kira_search_upsert(kira_search_index_t *idx,
                       const char *id,
                       kira_search_kind_t kind,
                       const char *title,
                       const char *action,
                       const char *keywords,
                       uint32_t frequency);

int kira_search_remove(kira_search_index_t *idx, const char *id);

const kira_search_item_t *kira_search_get(const kira_search_index_t *idx,
                                          const char *id);

size_t kira_search_count(const kira_search_index_t *idx);
size_t kira_search_count_kind(const kira_search_index_t *idx,
                              kira_search_kind_t kind);

/* Frequency & priority boosting */
int kira_search_record_usage(kira_search_index_t *idx, const char *id);
int kira_search_set_frequency(kira_search_index_t *idx,
                              const char *id,
                              uint32_t frequency);
int kira_search_set_static_boost(kira_search_index_t *idx,
                                 const char *id,
                                 int32_t boost);

/* Query & ranking */
void   kira_search_query_opts_default(kira_search_query_opts_t *opts);

size_t kira_search_query(const kira_search_index_t *idx,
                         const char *query,
                         size_t top_k,
                         kira_search_result_t *out_results);

size_t kira_search_query_ex(const kira_search_index_t *idx,
                            const char *query,
                            const kira_search_query_opts_t *opts,
                            size_t top_k,
                            kira_search_result_t *out_results);

/* Utilities */
const char *kira_search_kind_name(kira_search_kind_t kind);
const char *kira_search_match_type_name(kira_search_match_type_t match_type);

int32_t kira_search_score_fuzzy(const char *query,
                                const char *target,
                                uint16_t *out_positions,
                                size_t max_positions,
                                size_t *out_pos_count);

/* B9 MiniLM reranker tier-1 laptop budget limits */
#define KIRA_RERANK_MAX_TIER1_BYTES (64ULL * 1024ULL * 1024ULL)
#define KIRA_RERANK_MAX_CANDIDATES  32U
#define KIRA_RERANK_MAX_TIMEOUT_MS  200U

int   kira_search_validate_reranker_budget(uint64_t model_bytes,
                                           size_t cand_count,
                                           uint32_t timeout_ms);
float kira_search_sanitize_score(float score);


/* D10 Lazy Delta RAG Record & CRC32C Verification */
typedef struct {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t mtime_ns;
    uint64_t file_size;
    uint32_t chunk_count;
    uint32_t crc32c;
} kira_delta_rec_t;

uint32_t kira_search_crc32c(const void *data, size_t len);
void     kira_delta_seal_record(kira_delta_rec_t *rec);
int      kira_delta_validate_record(const kira_delta_rec_t *rec);
int      kira_delta_needs_reindex(const kira_delta_rec_t *indexed,
                                  uint64_t dev,
                                  uint64_t ino,
                                  uint64_t mtime_ns,
                                  uint64_t size);

#endif /* KIRA_SEARCH_H */
