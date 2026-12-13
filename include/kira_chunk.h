#ifndef KIRA_CHUNK_H
#define KIRA_CHUNK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.0.0 Local AI RAG Document Chunker & Overlap Splitter
 * Pure C11, 100% self-contained, zero external dependencies, zero heap allocations.
 *
 * Implements:
 *   - Bounded text & Markdown document chunking (max_chars, overlap_chars)
 *     for offline kira-ai RAG indexing
 *   - Priority-ordered boundary selection:
 *       Markdown heading (\n# ) -> Paragraph (\n\n / \r\n\r\n) ->
 *       Sentence (. ! ?) -> Line (\n) -> Word (space/tab) -> UTF-8 safe hard split
 *   - Exact [start_byte, end_byte) byte offsets, 0-based chunk indices,
 *     1-based line spans, UTF-8 codepoint counts, overlap byte counts,
 *     fence-aware active Markdown heading tracking, and FNV-1a 64-bit hashes
 *   - Streaming zero-allocation iterator and batch split/stats APIs
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_CHUNK_OK             0
#define KIRA_CHUNK_ERR_ARGS      -1  /* NULL pointer or invalid zero max_chars */
#define KIRA_CHUNK_ERR_OVERLAP   -2  /* overlap_chars >= max_chars */
#define KIRA_CHUNK_ERR_CAPACITY  -3  /* Caller output array too small */

/* Behavior flags (bitmask) */
#define KIRA_CHUNK_FLAG_NONE          0U
#define KIRA_CHUNK_FLAG_MARKDOWN      (1U << 0) /* Fence-aware ATX heading splits & tracking */
#define KIRA_CHUNK_FLAG_TRIM          (1U << 1) /* Trim outer ASCII whitespace & skip blanks */
#define KIRA_CHUNK_FLAG_SNAP_OVERLAP  (1U << 2) /* Snap overlap start forward to word boundary */

/* Default configuration constants */
#define KIRA_CHUNK_DEFAULT_MAX_CHARS      512U
#define KIRA_CHUNK_DEFAULT_OVERLAP_CHARS   64U

/* Boundary class that terminated a chunk */
typedef enum {
    KIRA_CHUNK_BOUNDARY_EOF       = 0, /* Reached end of document */
    KIRA_CHUNK_BOUNDARY_HEADING   = 1, /* Split before a Markdown ATX heading */
    KIRA_CHUNK_BOUNDARY_PARAGRAPH = 2, /* Split at paragraph break (\n\n / \r\n\r\n) */
    KIRA_CHUNK_BOUNDARY_SENTENCE  = 3, /* Split at sentence boundary (. ! ?) */
    KIRA_CHUNK_BOUNDARY_LINE      = 4, /* Split at single newline (\n) */
    KIRA_CHUNK_BOUNDARY_WORD      = 5, /* Split at whitespace word boundary */
    KIRA_CHUNK_BOUNDARY_HARD      = 6  /* UTF-8 safe hard character limit split */
} kira_chunk_boundary_t;

/* Chunker configuration */
typedef struct {
    size_t   max_chars;     /* Max UTF-8 characters per chunk (> 0) */
    size_t   overlap_chars; /* Target overlap in UTF-8 characters (< max_chars) */
    size_t   min_chars;     /* Min chars before accepting soft split (0 = auto) */
    uint32_t flags;         /* Bitmask of KIRA_CHUNK_FLAG_* */
} kira_chunk_config_t;

/* Single chunk descriptor referencing exact [start_byte, end_byte) in source doc */
typedef struct {
    uint32_t              index;         /* 0-based sequential chunk index */
    size_t                start_byte;    /* Inclusive byte offset into source doc */
    size_t                end_byte;      /* Exclusive byte offset into source doc */
    size_t                char_count;    /* UTF-8 codepoint count in [start_byte, end_byte) */
    size_t                overlap_bytes; /* Leading bytes overlapping previous chunk */
    uint32_t              start_line;    /* 1-based line number of start_byte */
    uint32_t              end_line;      /* 1-based line number of last byte in chunk */
    size_t                heading_start; /* Active Markdown heading start offset (0 if none) */
    size_t                heading_end;   /* Active Markdown heading end offset (0 if none) */
    kira_chunk_boundary_t boundary;      /* Boundary type that ended this chunk */
    uint64_t              content_hash;  /* FNV-1a 64-bit hash of doc[start_byte..end_byte) */
} kira_chunk_t;

/* Streaming iterator state (zero heap allocations) */
typedef struct {
    const char         *doc;
    size_t              doc_len;
    kira_chunk_config_t cfg;
    size_t              raw_pos;
    uint32_t            next_index;
    uint32_t            cur_line;
    size_t              prev_end_byte;
    bool                has_prev;
    bool                done;
    /* Fence-aware Markdown heading scanner state at raw_pos */
    bool                in_fence;
    char                fence_char;
    uint8_t             fence_len;
    size_t              active_heading_start;
    size_t              active_heading_end;
} kira_chunk_iter_t;

/* Aggregate statistics over a chunked document */
typedef struct {
    size_t total_chunks;
    size_t total_doc_bytes;
    size_t total_doc_chars;
    size_t min_chunk_chars;
    size_t max_chunk_chars;
    size_t total_overlap_bytes;
    size_t heading_splits;
    size_t paragraph_splits;
    size_t sentence_splits;
    size_t line_splits;
    size_t word_splits;
    size_t hard_splits;
} kira_chunk_stats_t;

/*
 * Return a sensible default RAG chunker configuration:
 * max_chars=512, overlap_chars=64, min_chars=0,
 * flags=KIRA_CHUNK_FLAG_MARKDOWN | KIRA_CHUNK_FLAG_SNAP_OVERLAP.
 */
kira_chunk_config_t kira_chunk_config_default(void);

/*
 * Validate configuration parameters.
 * Returns KIRA_CHUNK_OK on success or KIRA_CHUNK_ERR_* on invalid config.
 */
int kira_chunk_config_validate(const kira_chunk_config_t *cfg);

/*
 * Initialize a streaming chunk iterator over doc[0..doc_len-1].
 * doc may be NULL only when doc_len == 0.
 * If cfg is NULL, kira_chunk_config_default() is used.
 *
 * Returns KIRA_CHUNK_OK or KIRA_CHUNK_ERR_*.
 */
int kira_chunk_iter_init(kira_chunk_iter_t *iter,
                         const char *doc,
                         size_t doc_len,
                         const kira_chunk_config_t *cfg);

/*
 * Advance iterator to the next chunk.
 *
 * Returns:
 *   1  : chunk written to *out_chunk
 *   0  : no more chunks (document exhausted)
 *  <0  : KIRA_CHUNK_ERR_*
 */
int kira_chunk_iter_next(kira_chunk_iter_t *iter, kira_chunk_t *out_chunk);

/*
 * Split doc[0..doc_len-1] into out_chunks[0..out_cap-1].
 *
 * - If cfg is NULL, kira_chunk_config_default() is used.
 * - If out_chunks == NULL and out_cap == 0, counts total chunks into *out_count
 *   and returns KIRA_CHUNK_OK.
 * - If out_cap is smaller than the total number of chunks, fills the first
 *   out_cap chunks, writes the total required count to *out_count (if non-NULL),
 *   and returns KIRA_CHUNK_ERR_CAPACITY.
 * - On success, writes the produced chunk count to *out_count (if non-NULL)
 *   and returns KIRA_CHUNK_OK.
 */
int kira_chunk_split(const char *doc,
                     size_t doc_len,
                     const kira_chunk_config_t *cfg,
                     kira_chunk_t *out_chunks,
                     size_t out_cap,
                     size_t *out_count);

/*
 * Convenience wrapper for NUL-terminated C strings.
 */
int kira_chunk_split_cstr(const char *doc_cstr,
                          const kira_chunk_config_t *cfg,
                          kira_chunk_t *out_chunks,
                          size_t out_cap,
                          size_t *out_count);

/*
 * Compute summary statistics for chunking doc[0..doc_len-1] without requiring
 * a chunk array.
 */
int kira_chunk_stats(const char *doc,
                     size_t doc_len,
                     const kira_chunk_config_t *cfg,
                     kira_chunk_stats_t *out_stats);

/*
 * Copy the slice doc[chunk->start_byte .. chunk->end_byte) into dst[0..dst_cap-1]
 * with NUL termination (when dst != NULL && dst_cap > 0).
 * Returns the full byte length of the chunk (excluding NUL), or 0 on invalid args.
 */
size_t kira_chunk_copy_text(const char *doc,
                            size_t doc_len,
                            const kira_chunk_t *chunk,
                            char *dst,
                            size_t dst_cap);

/*
 * Compute deterministic 64-bit FNV-1a hash over data[0..len-1].
 */
uint64_t kira_chunk_hash64(const char *data, size_t len);

/*
 * Count UTF-8 codepoints in data[0..len-1] (treating stray continuation or
 * malformed bytes safely without over-reading).
 */
size_t kira_chunk_utf8_count(const char *data, size_t len);

/*
 * Return human-readable static string name for a boundary kind or error code.
 */
const char *kira_chunk_boundary_name(kira_chunk_boundary_t boundary);
const char *kira_chunk_strerror(int err);

/* -------------------------------------------------------------------------
 * Iterative Zero-Stack-Overflow Structural Brace/Heading Chunker (A10)
 * ------------------------------------------------------------------------- */

/* Hard brace-nesting depth cap (zero recursion, O(1) stack space) */
#define KIRA_CHUNK_STRUCTURAL_MAX_DEPTH   64U

/* Structural chunk span descriptor */
typedef struct {
    size_t   offset; /* Inclusive byte offset into text */
    size_t   len;    /* Byte length of span (> 0, <= max_chunk_bytes) */
    uint16_t depth;  /* Peak brace nesting depth in span (clamped <= 64) */
} kira_chunk_span_t;

/*
 * Split C/JS/Markdown text along top-level brace ('{' / '}') and Markdown
 * ATX heading ('#') boundaries using a strictly iterative state machine
 * (hard depth cap <= 64, zero recursion, zero heap allocations).
 *
 * - Writes up to max_spans spans into out_spans and returns the count written.
 * - If out_spans == NULL and max_spans == 0, returns the total span count
 *   without writing output.
 * - Returns 0 on invalid arguments (NULL text, text_len == 0,
 *   max_chunk_bytes == 0, or NULL out_spans with max_spans > 0).
 */
size_t kira_chunk_split_structural(const char *text,
                                   size_t text_len,
                                   size_t max_chunk_bytes,
                                   kira_chunk_span_t *out_spans,
                                   size_t max_spans);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CHUNK_H */
