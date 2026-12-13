#ifndef KIRA_CHAT_UI_H
#define KIRA_CHAT_UI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "kira_md.h"

/*
 * KiraOS v1.1.0 KiraAI Multi-Turn Chat & Tool-Call Transcript Engine
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Features:
 *   - Bounded FIFO ring-buffer multi-turn conversation store supporting
 *     ROLE_USER, ROLE_ASSISTANT, and ROLE_TOOL turns with monotonic IDs.
 *   - Tool-call metadata tracking (tool name, call ID, arguments, status).
 *   - Incremental streaming chunk append (`kira_chat_append_delta`) with
 *     explicit stream lifecycle (`kira_chat_begin_stream` / `kira_chat_end_stream`)
 *     and safe truncation reporting.
 *   - Chronological keyword search across turns with case-insensitive,
 *     role-filtered, and tool-metadata matching options.
 *   - Deterministic plain-text and Markdown transcript export with two-pass
 *     exact buffer sizing support.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_CHAT_OK                 0
#define KIRA_CHAT_ERR_ARGS          -1
#define KIRA_CHAT_ERR_NOT_FOUND     -2
#define KIRA_CHAT_ERR_NOT_STREAMING -3
#define KIRA_CHAT_ERR_TRUNCATED     -4
#define KIRA_CHAT_ERR_BUF_TOO_SMALL -5
#define KIRA_CHAT_ERR_STATE         -6

/* Bounded capacity limits */
#define KIRA_CHAT_MAX_TURNS         64U
#define KIRA_CHAT_MAX_CONTENT       2048U
#define KIRA_CHAT_MAX_TOOL_NAME     64U
#define KIRA_CHAT_MAX_TOOL_ID       64U
#define KIRA_CHAT_MAX_TOOL_ARGS     512U
#define KIRA_CHAT_MAX_TITLE         128U
#define KIRA_CHAT_MAX_MODEL         64U

/* Conversation turn roles */
typedef enum kira_chat_role {
    ROLE_USER      = 0,
    ROLE_ASSISTANT = 1,
    ROLE_TOOL      = 2
} kira_chat_role_t;

/* Transcript export formats */
typedef enum kira_chat_export_fmt {
    KIRA_CHAT_FMT_PLAIN    = 0,
    KIRA_CHAT_FMT_MARKDOWN = 1
} kira_chat_export_fmt_t;

/* Keyword search flags (bitmask) */
#define KIRA_CHAT_SEARCH_NONE              0U
#define KIRA_CHAT_SEARCH_CASE_INSENSITIVE  (1U << 0)
#define KIRA_CHAT_SEARCH_ROLE_USER         (1U << 1)
#define KIRA_CHAT_SEARCH_ROLE_ASSISTANT    (1U << 2)
#define KIRA_CHAT_SEARCH_ROLE_TOOL         (1U << 3)
#define KIRA_CHAT_SEARCH_INCLUDE_TOOL_META (1U << 4)

/* Single conversation turn */
typedef struct kira_chat_turn {
    uint64_t id;
    kira_chat_role_t role;
    uint64_t timestamp_ms;
    char content[KIRA_CHAT_MAX_CONTENT];
    size_t content_len;
    bool streaming;
    bool truncated;

    /* Optional tool-call metadata (populated for ROLE_TOOL turns) */
    bool has_tool_meta;
    char tool_name[KIRA_CHAT_MAX_TOOL_NAME];
    char tool_call_id[KIRA_CHAT_MAX_TOOL_ID];
    char tool_args[KIRA_CHAT_MAX_TOOL_ARGS];
    int32_t tool_status;
} kira_chat_turn_t;

/* Bounded multi-turn conversation store (no heap ownership) */
typedef struct kira_chat_session {
    char title[KIRA_CHAT_MAX_TITLE];
    char model[KIRA_CHAT_MAX_MODEL];
    size_t max_turns;
    size_t count;
    size_t head;
    uint64_t next_id;
    uint64_t evicted_turns;
    uint64_t total_chunks_appended;
    kira_chat_turn_t turns[KIRA_CHAT_MAX_TURNS];
    /* RFC-W30-T2 J13: Incremental Markdown & cross-chunk ANSI/OSC stream state */
    size_t cols;
    kira_md_stream_t md_stream;
    bool md_stream_active;
    uint64_t md_stream_turn_id;
    size_t md_turn_block_start;
} kira_chat_session_t;

/* Aggregate session statistics */
typedef struct kira_chat_stats {
    size_t stored_turns;
    size_t max_turns;
    size_t user_turns;
    size_t assistant_turns;
    size_t tool_turns;
    size_t active_streams;
    size_t total_content_bytes;
    uint64_t evicted_turns;
    uint64_t total_chunks_appended;
} kira_chat_stats_t;

/* Keyword search match descriptor */
typedef struct kira_chat_search_hit {
    size_t turn_index;          /* 0 = oldest retained, count - 1 = newest */
    uint64_t turn_id;           /* Monotonic turn ID */
    kira_chat_role_t role;
    size_t match_offset;        /* Byte offset inside content (0 if tool meta) */
    bool matched_in_tool_meta;  /* True when match was found only in tool metadata */
} kira_chat_search_hit_t;

/*
 * Return a human-readable lowercase role name ("user", "assistant", "tool",
 * or "unknown" for out-of-range values).
 */
const char *kira_chat_role_name(kira_chat_role_t role);

/*
 * Initialize a conversation session with default capacity (KIRA_CHAT_MAX_TURNS).
 * `title` and `model` may be NULL or empty.
 */
int kira_chat_init(kira_chat_session_t *session,
                   const char *title,
                   const char *model);

/*
 * Initialize a conversation session with an explicit bounded turn capacity
 * (`1 <= max_turns <= KIRA_CHAT_MAX_TURNS`). When full, appending a new turn
 * evicts the oldest retained turn in FIFO order.
 */
int kira_chat_init_bounded(kira_chat_session_t *session,
                           const char *title,
                           const char *model,
                           size_t max_turns);

/*
 * Clear all stored turns while preserving session title, model, and max_turns.
 */
void kira_chat_clear(kira_chat_session_t *session);

/*
 * Release any active stream resources (e.g., incremental Markdown stream) and
 * reset stored turns cleanly.
 */
void kira_chat_free(kira_chat_session_t *session);

/*
 * Append a completed turn (ROLE_USER, ROLE_ASSISTANT, or ROLE_TOOL).
 * `content` may be NULL (treated as empty string).
 * If `content` exceeds KIRA_CHAT_MAX_CONTENT - 1 bytes, it is safely truncated,
 * `turn->truncated` is set to true, and KIRA_CHAT_ERR_TRUNCATED is returned
 * (the turn is still stored and `*out_turn_id` is still populated).
 */
int kira_chat_add_turn(kira_chat_session_t *session,
                       kira_chat_role_t role,
                       const char *content,
                       uint64_t timestamp_ms,
                       uint64_t *out_turn_id);

/*
 * Append a ROLE_TOOL turn with structured tool-call metadata (name, call ID,
 * arguments, output payload, and exit/status code).
 * `tool_name` must be non-NULL and non-empty; other string parameters may be NULL.
 */
int kira_chat_add_tool_turn(kira_chat_session_t *session,
                            const char *tool_name,
                            const char *tool_call_id,
                            const char *tool_args,
                            const char *tool_output,
                            int32_t tool_status,
                            uint64_t timestamp_ms,
                            uint64_t *out_turn_id);

/*
 * Start a new empty streaming turn (`turn->streaming = true`).
 * Returns its assigned monotonic ID via `out_turn_id` (if non-NULL).
 */
int kira_chat_begin_stream(kira_chat_session_t *session,
                           kira_chat_role_t role,
                           uint64_t timestamp_ms,
                           uint64_t *out_turn_id);

/*
 * Incrementally append a streaming chunk (`delta`, `delta_len` bytes) to an
 * active streaming turn.
 *
 * If `turn_id == 0`, targets the most recent turn in `session`.
 * Embedded NUL bytes inside `delta` are rejected with KIRA_CHAT_ERR_ARGS.
 * If the chunk would exceed KIRA_CHAT_MAX_CONTENT - 1 bytes, appends as many
 * bytes as fit, marks `turn->truncated = true`, and returns KIRA_CHAT_ERR_TRUNCATED.
 */
int kira_chat_append_delta(kira_chat_session_t *session,
                           uint64_t turn_id,
                           const char *delta,
                           size_t delta_len);

/*
 * Finalize an active streaming turn (`turn->streaming = false`).
 * If `turn_id == 0`, targets the most recent turn in `session`.
 */
int kira_chat_end_stream(kira_chat_session_t *session, uint64_t turn_id);

/*
 * Return the number of currently retained turns, or 0 if `session` is NULL.
 */
size_t kira_chat_count(const kira_chat_session_t *session);

/*
 * Retrieve a retained turn by chronological index (`0 <= index < count`),
 * where 0 is the oldest retained turn and `count - 1` is the newest.
 * Returns NULL on invalid arguments or out-of-range index.
 */
const kira_chat_turn_t *kira_chat_get_turn(const kira_chat_session_t *session,
                                           size_t index);

/*
 * Look up a retained turn by its monotonic `turn_id`.
 * Returns NULL if not found or already evicted.
 */
const kira_chat_turn_t *kira_chat_find_by_id(const kira_chat_session_t *session,
                                             uint64_t turn_id);

/*
 * Populate aggregate statistics for `session`.
 */
int kira_chat_get_stats(const kira_chat_session_t *session,
                        kira_chat_stats_t *out_stats);

/*
 * Search retained turns chronologically for `keyword` (non-empty C string).
 *
 * Role filtering:
 *   - If none of KIRA_CHAT_SEARCH_ROLE_* bits are set, all roles are searched.
 *   - Otherwise, only turns matching at least one selected role bit are searched.
 *
 * Writes up to `max_hits` matches into `out_hits` (if non-NULL) and sets
 * `*out_total_matches` (if non-NULL) to the total number of matching turns.
 */
int kira_chat_search(const kira_chat_session_t *session,
                     const char *keyword,
                     uint32_t flags,
                     kira_chat_search_hit_t *out_hits,
                     size_t max_hits,
                     size_t *out_total_matches);

/*
 * Export the retained conversation transcript as plain text or Markdown.
 *
 * Sizing mode:
 *   Pass `out_buf == NULL` and `out_cap == 0` to compute the exact required
 *   byte length (excluding trailing NUL) in `*out_written`, returning KIRA_CHAT_OK.
 *
 * Write mode:
 *   If `out_cap` is large enough for the full transcript plus NUL terminator,
 *   writes the NUL-terminated output, sets `*out_written` (if non-NULL), and
 *   returns KIRA_CHAT_OK. Otherwise sets `*out_written` to the required byte
 *   length (excluding NUL) and returns KIRA_CHAT_ERR_BUF_TOO_SMALL.
 */
int kira_chat_export(const kira_chat_session_t *session,
                     kira_chat_export_fmt_t fmt,
                     char *out_buf,
                     size_t out_cap,
                     size_t *out_written);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CHAT_UI_H */
