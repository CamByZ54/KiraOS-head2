#include "kira_chat_ui.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/*
 * KiraOS v1.1.0 KiraAI Multi-Turn Chat & Tool-Call Transcript Engine
 * Pure C11, 100% self-contained, zero external libraries.
 */

static bool is_valid_role(kira_chat_role_t role)
{
    return role == ROLE_USER || role == ROLE_ASSISTANT || role == ROLE_TOOL;
}

static unsigned char ascii_tolower(unsigned char c)
{
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

/*
 * Clamp `max_bytes` downward to a valid UTF-8 codepoint boundary so a
 * multi-byte UTF-8 sequence is never split mid-character during truncation.
 */
static size_t utf8_clamp_len(const char *s, size_t max_bytes)
{
    if (s == NULL || max_bytes == 0U) {
        return 0U;
    }

    size_t pos = max_bytes - 1U;
    unsigned char last = (unsigned char)s[pos];
    if ((last & 0x80U) == 0U) {
        return max_bytes;
    }

    size_t steps = 0U;
    while (pos > 0U && ((unsigned char)s[pos] & 0xC0U) == 0x80U && steps < 3U) {
        --pos;
        ++steps;
    }

    unsigned char lead = (unsigned char)s[pos];
    size_t seq_len = 0U;
    if ((lead & 0xE0U) == 0xC0U) {
        seq_len = 2U;
    } else if ((lead & 0xF0U) == 0xE0U) {
        seq_len = 3U;
    } else if ((lead & 0xF8U) == 0xF0U) {
        seq_len = 4U;
    } else {
        return max_bytes;
    }

    size_t have = max_bytes - pos;
    if (have < seq_len) {
        return pos;
    }
    return max_bytes;
}

/*
 * Copy `src` (or "" if NULL) into fixed-size `dst[dst_cap]` with guaranteed
 * NUL termination and UTF-8 boundary-safe truncation. Returns true if
 * truncation occurred.
 */
static bool copy_str_bounded(char *dst,
                             size_t dst_cap,
                             const char *src,
                             size_t *out_len)
{
    if (dst == NULL || dst_cap == 0U) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return false;
    }

    if (src == NULL) {
        dst[0] = '\0';
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return false;
    }

    size_t src_len = strlen(src);
    size_t max_copy = dst_cap - 1U;
    bool truncated = false;
    size_t n = src_len;
    if (n > max_copy) {
        n = utf8_clamp_len(src, max_copy);
        truncated = true;
    }

    if (n > 0U) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';

    if (out_len != NULL) {
        *out_len = n;
    }
    return truncated;
}

/*
 * Substring search supporting optional ASCII case-insensitivity.
 * Returns true if `needle` is found in `haystack`, storing byte offset in
 * `*out_offset` (if non-NULL).
 */
static bool find_substring(const char *haystack,
                           size_t haystack_len,
                           const char *needle,
                           size_t needle_len,
                           bool case_insensitive,
                           size_t *out_offset)
{
    if (needle_len == 0U || needle_len > haystack_len) {
        return false;
    }

    size_t limit = haystack_len - needle_len;
    for (size_t i = 0U; i <= limit; ++i) {
        size_t j = 0U;
        while (j < needle_len) {
            unsigned char hc = (unsigned char)haystack[i + j];
            unsigned char nc = (unsigned char)needle[j];
            if (case_insensitive) {
                hc = ascii_tolower(hc);
                nc = ascii_tolower(nc);
            }
            if (hc != nc) {
                break;
            }
            ++j;
        }
        if (j == needle_len) {
            if (out_offset != NULL) {
                *out_offset = i;
            }
            return true;
        }
    }
    return false;
}

/*
 * Allocate the next slot in the bounded FIFO ring buffer, evicting the oldest
 * turn if the session is already at `max_turns`.
 */
static kira_chat_turn_t *alloc_turn_slot(kira_chat_session_t *session)
{
    size_t slot_idx = 0U;
    if (session->count < session->max_turns) {
        slot_idx = (session->head + session->count) % session->max_turns;
        ++session->count;
    } else {
        slot_idx = session->head;
        session->head = (session->head + 1U) % session->max_turns;
        ++session->evicted_turns;
    }

    kira_chat_turn_t *turn = &session->turns[slot_idx];
    memset(turn, 0, sizeof(*turn));
    turn->id = session->next_id++;
    return turn;
}

static kira_chat_turn_t *find_turn_mut(kira_chat_session_t *session,
                                       uint64_t turn_id)
{
    if (session == NULL || session->count == 0U || session->max_turns == 0U) {
        return NULL;
    }

    if (turn_id == 0U) {
        size_t newest_idx =
            (session->head + session->count - 1U) % session->max_turns;
        return &session->turns[newest_idx];
    }

    for (size_t i = 0U; i < session->count; ++i) {
        size_t slot = (session->head + i) % session->max_turns;
        if (session->turns[slot].id == turn_id) {
            return &session->turns[slot];
        }
    }
    return NULL;
}

const char *kira_chat_role_name(kira_chat_role_t role)
{
    switch (role) {
    case ROLE_USER:
        return "user";
    case ROLE_ASSISTANT:
        return "assistant";
    case ROLE_TOOL:
        return "tool";
    default:
        return "unknown";
    }
}

static const char *role_label_upper(kira_chat_role_t role)
{
    switch (role) {
    case ROLE_USER:
        return "USER";
    case ROLE_ASSISTANT:
        return "ASSISTANT";
    case ROLE_TOOL:
        return "TOOL";
    default:
        return "UNKNOWN";
    }
}

static const char *role_label_title(kira_chat_role_t role)
{
    switch (role) {
    case ROLE_USER:
        return "User";
    case ROLE_ASSISTANT:
        return "Assistant";
    case ROLE_TOOL:
        return "Tool";
    default:
        return "Unknown";
    }
}

int kira_chat_init_bounded(kira_chat_session_t *session,
                           const char *title,
                           const char *model,
                           size_t max_turns)
{
    if (session == NULL || max_turns == 0U || max_turns > KIRA_CHAT_MAX_TURNS) {
        return KIRA_CHAT_ERR_ARGS;
    }

    memset(session, 0, sizeof(*session));
    copy_str_bounded(session->title, sizeof(session->title),
                     (title != NULL && title[0] != '\0') ? title : "KiraAI Session",
                     NULL);
    copy_str_bounded(session->model, sizeof(session->model),
                     (model != NULL && model[0] != '\0') ? model : "kira-local",
                     NULL);
    session->max_turns = max_turns;
    session->next_id = 1U;
    session->cols = 80U;
    session->md_stream_active = false;
    session->md_stream_turn_id = 0U;
    session->md_turn_block_start = 0U;
    return KIRA_CHAT_OK;
}

int kira_chat_init(kira_chat_session_t *session,
                   const char *title,
                   const char *model)
{
    return kira_chat_init_bounded(session, title, model, KIRA_CHAT_MAX_TURNS);
}

void kira_chat_clear(kira_chat_session_t *session)
{
    if (session == NULL) {
        return;
    }
    if (session->md_stream_active) {
        kira_md_stream_free(&session->md_stream);
        session->md_stream_active = false;
    }
    session->md_stream_turn_id = 0U;
    session->md_turn_block_start = 0U;
    session->count = 0U;
    session->head = 0U;
    session->evicted_turns = 0U;
    session->total_chunks_appended = 0U;
    memset(session->turns, 0, sizeof(session->turns));
}

void kira_chat_free(kira_chat_session_t *session)
{
    if (session == NULL) {
        return;
    }
    kira_chat_clear(session);
}

int kira_chat_add_turn(kira_chat_session_t *session,
                       kira_chat_role_t role,
                       const char *content,
                       uint64_t timestamp_ms,
                       uint64_t *out_turn_id)
{
    if (session == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS || !is_valid_role(role)) {
        return KIRA_CHAT_ERR_ARGS;
    }

    kira_chat_turn_t *turn = alloc_turn_slot(session);
    turn->role = role;
    turn->timestamp_ms = timestamp_ms;
    turn->streaming = false;
    turn->truncated = copy_str_bounded(turn->content, sizeof(turn->content),
                                       content, &turn->content_len);

    if (out_turn_id != NULL) {
        *out_turn_id = turn->id;
    }
    return turn->truncated ? KIRA_CHAT_ERR_TRUNCATED : KIRA_CHAT_OK;
}

int kira_chat_add_tool_turn(kira_chat_session_t *session,
                            const char *tool_name,
                            const char *tool_call_id,
                            const char *tool_args,
                            const char *tool_output,
                            int32_t tool_status,
                            uint64_t timestamp_ms,
                            uint64_t *out_turn_id)
{
    if (session == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS ||
        tool_name == NULL || tool_name[0] == '\0') {
        return KIRA_CHAT_ERR_ARGS;
    }

    kira_chat_turn_t *turn = alloc_turn_slot(session);
    turn->role = ROLE_TOOL;
    turn->timestamp_ms = timestamp_ms;
    turn->streaming = false;
    turn->has_tool_meta = true;
    turn->tool_status = tool_status;

    bool t_name = copy_str_bounded(turn->tool_name, sizeof(turn->tool_name),
                                   tool_name, NULL);
    bool t_id = copy_str_bounded(turn->tool_call_id, sizeof(turn->tool_call_id),
                                 tool_call_id, NULL);
    bool t_args = copy_str_bounded(turn->tool_args, sizeof(turn->tool_args),
                                   tool_args, NULL);
    bool t_out = copy_str_bounded(turn->content, sizeof(turn->content),
                                  tool_output, &turn->content_len);

    turn->truncated = (t_name || t_id || t_args || t_out);

    if (out_turn_id != NULL) {
        *out_turn_id = turn->id;
    }
    return turn->truncated ? KIRA_CHAT_ERR_TRUNCATED : KIRA_CHAT_OK;
}

int kira_chat_begin_stream(kira_chat_session_t *session,
                           kira_chat_role_t role,
                           uint64_t timestamp_ms,
                           uint64_t *out_turn_id)
{
    if (session == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS || !is_valid_role(role)) {
        return KIRA_CHAT_ERR_ARGS;
    }

    kira_chat_turn_t *turn = alloc_turn_slot(session);
    turn->role = role;
    turn->timestamp_ms = timestamp_ms;
    turn->streaming = true;
    turn->truncated = false;
    turn->content[0] = '\0';
    turn->content_len = 0U;

    if (session->md_stream_active) {
        kira_md_stream_free(&session->md_stream);
        session->md_stream_active = false;
        session->md_stream_turn_id = 0U;
        session->md_turn_block_start = 0U;
    }
    if (role == ROLE_ASSISTANT) {
        size_t cols = (session->cols > 0U) ? session->cols : 80U;
        if (kira_md_stream_init(&session->md_stream, cols) == KIRA_MD_OK) {
            session->md_stream_active = true;
            session->md_stream_turn_id = turn->id;
            session->md_turn_block_start = 0U;
        }
    }

    if (out_turn_id != NULL) {
        *out_turn_id = turn->id;
    }
    return KIRA_CHAT_OK;
}

static bool append_turn_bytes_bounded(kira_chat_turn_t *turn,
                                      const char *src,
                                      size_t src_len)
{
    if (turn == NULL || src == NULL || src_len == 0U) {
        return false;
    }
    size_t max_len = sizeof(turn->content) - 1U;
    size_t avail = (turn->content_len < max_len) ? (max_len - turn->content_len) : 0U;
    bool truncated = (src_len > avail);
    size_t to_copy = truncated ? avail : src_len;

    if (to_copy > 0U) {
        memcpy(turn->content + turn->content_len, src, to_copy);
        turn->content_len += to_copy;
    }
    if (truncated) {
        turn->content_len = utf8_clamp_len(turn->content, turn->content_len);
    }
    turn->content[turn->content_len] = '\0';
    return truncated;
}

int kira_chat_append_delta(kira_chat_session_t *session,
                           uint64_t turn_id,
                           const char *delta,
                           size_t delta_len)
{
    if (session == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS) {
        return KIRA_CHAT_ERR_ARGS;
    }
    if (delta == NULL && delta_len > 0U) {
        return KIRA_CHAT_ERR_ARGS;
    }

    /* Reject embedded NUL bytes to keep transcript strings cleanly terminated */
    if (delta != NULL && delta_len > 0U && memchr(delta, '\0', delta_len) != NULL) {
        return KIRA_CHAT_ERR_ARGS;
    }

    kira_chat_turn_t *turn = find_turn_mut(session, turn_id);
    if (turn == NULL) {
        return KIRA_CHAT_ERR_NOT_FOUND;
    }
    if (!turn->streaming) {
        return KIRA_CHAT_ERR_NOT_STREAMING;
    }

    if (delta_len == 0U) {
        return KIRA_CHAT_OK;
    }

    bool truncated = false;
    if (session->md_stream_active && session->md_stream_turn_id == turn->id) {
        size_t prev_frozen = session->md_stream.frozen.block_count;
        size_t prev_tail_len = session->md_stream.tail_len;
        int md_rc = kira_md_stream_feed(&session->md_stream, delta, delta_len);
        if (md_rc == KIRA_MD_OK) {
            if (session->md_stream.frozen.block_count == prev_frozen &&
                session->md_stream.tail_len >= prev_tail_len) {
                size_t added = session->md_stream.tail_len - prev_tail_len;
                if (added > 0U && session->md_stream.tail != NULL) {
                    truncated = append_turn_bytes_bounded(
                        turn, session->md_stream.tail + prev_tail_len, added);
                }
            } else if (session->md_stream.frozen.block_count > prev_frozen) {
                if (session->md_turn_block_start <= turn->content_len) {
                    turn->content_len = session->md_turn_block_start;
                    turn->content[turn->content_len] = '\0';
                }
                for (size_t i = prev_frozen;
                     i < session->md_stream.frozen.block_count; ++i) {
                    const kira_md_block_t *blk = &session->md_stream.frozen.blocks[i];
                    if (blk->text != NULL && blk->text_len > 0U) {
                        if (append_turn_bytes_bounded(turn, blk->text, blk->text_len)) {
                            truncated = true;
                        }
                    }
                    if (append_turn_bytes_bounded(turn, "\n\n", 2U)) {
                        truncated = true;
                    }
                }
                session->md_turn_block_start = turn->content_len;
                if (session->md_stream.tail != NULL && session->md_stream.tail_len > 0U) {
                    if (append_turn_bytes_bounded(turn, session->md_stream.tail,
                                                  session->md_stream.tail_len)) {
                        truncated = true;
                    }
                }
            } else {
                if (session->md_turn_block_start <= turn->content_len) {
                    turn->content_len = session->md_turn_block_start;
                    turn->content[turn->content_len] = '\0';
                }
                if (session->md_stream.tail != NULL && session->md_stream.tail_len > 0U) {
                    truncated = append_turn_bytes_bounded(turn, session->md_stream.tail,
                                                          session->md_stream.tail_len);
                }
            }
        } else {
            truncated = append_turn_bytes_bounded(turn, delta, delta_len);
        }
    } else {
        truncated = append_turn_bytes_bounded(turn, delta, delta_len);
    }

    ++session->total_chunks_appended;

    if (truncated) {
        turn->truncated = true;
        return KIRA_CHAT_ERR_TRUNCATED;
    }
    return KIRA_CHAT_OK;
}

int kira_chat_end_stream(kira_chat_session_t *session, uint64_t turn_id)
{
    if (session == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS) {
        return KIRA_CHAT_ERR_ARGS;
    }

    kira_chat_turn_t *turn = find_turn_mut(session, turn_id);
    if (turn == NULL) {
        return KIRA_CHAT_ERR_NOT_FOUND;
    }
    if (!turn->streaming) {
        return KIRA_CHAT_ERR_NOT_STREAMING;
    }

    turn->streaming = false;
    if (session->md_stream_active && session->md_stream_turn_id == turn->id) {
        (void)kira_md_stream_finish(&session->md_stream);
        kira_md_stream_free(&session->md_stream);
        session->md_stream_active = false;
        session->md_stream_turn_id = 0U;
        session->md_turn_block_start = 0U;
    }
    return KIRA_CHAT_OK;
}

size_t kira_chat_count(const kira_chat_session_t *session)
{
    if (session == NULL) {
        return 0U;
    }
    return session->count;
}

const kira_chat_turn_t *kira_chat_get_turn(const kira_chat_session_t *session,
                                           size_t index)
{
    if (session == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS || index >= session->count) {
        return NULL;
    }

    size_t slot = (session->head + index) % session->max_turns;
    return &session->turns[slot];
}

const kira_chat_turn_t *kira_chat_find_by_id(const kira_chat_session_t *session,
                                             uint64_t turn_id)
{
    if (session == NULL || turn_id == 0U || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS) {
        return NULL;
    }

    for (size_t i = 0U; i < session->count; ++i) {
        size_t slot = (session->head + i) % session->max_turns;
        if (session->turns[slot].id == turn_id) {
            return &session->turns[slot];
        }
    }
    return NULL;
}

int kira_chat_get_stats(const kira_chat_session_t *session,
                        kira_chat_stats_t *out_stats)
{
    if (session == NULL || out_stats == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS) {
        return KIRA_CHAT_ERR_ARGS;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->stored_turns = session->count;
    out_stats->max_turns = session->max_turns;
    out_stats->evicted_turns = session->evicted_turns;
    out_stats->total_chunks_appended = session->total_chunks_appended;

    for (size_t i = 0U; i < session->count; ++i) {
        const kira_chat_turn_t *t = kira_chat_get_turn(session, i);
        if (t == NULL) {
            continue;
        }
        if (t->role == ROLE_USER) {
            ++out_stats->user_turns;
        } else if (t->role == ROLE_ASSISTANT) {
            ++out_stats->assistant_turns;
        } else if (t->role == ROLE_TOOL) {
            ++out_stats->tool_turns;
        }
        if (t->streaming) {
            ++out_stats->active_streams;
        }
        out_stats->total_content_bytes += t->content_len;
    }

    return KIRA_CHAT_OK;
}

static bool role_matches_filter(kira_chat_role_t role, uint32_t flags)
{
    uint32_t role_mask = flags & (KIRA_CHAT_SEARCH_ROLE_USER |
                                  KIRA_CHAT_SEARCH_ROLE_ASSISTANT |
                                  KIRA_CHAT_SEARCH_ROLE_TOOL);
    if (role_mask == 0U) {
        return true;
    }
    if (role == ROLE_USER && (role_mask & KIRA_CHAT_SEARCH_ROLE_USER)) {
        return true;
    }
    if (role == ROLE_ASSISTANT && (role_mask & KIRA_CHAT_SEARCH_ROLE_ASSISTANT)) {
        return true;
    }
    if (role == ROLE_TOOL && (role_mask & KIRA_CHAT_SEARCH_ROLE_TOOL)) {
        return true;
    }
    return false;
}

int kira_chat_search(const kira_chat_session_t *session,
                     const char *keyword,
                     uint32_t flags,
                     kira_chat_search_hit_t *out_hits,
                     size_t max_hits,
                     size_t *out_total_matches)
{
    if (session == NULL || keyword == NULL || keyword[0] == '\0' ||
        session->max_turns == 0U || session->max_turns > KIRA_CHAT_MAX_TURNS) {
        return KIRA_CHAT_ERR_ARGS;
    }

    size_t kw_len = strlen(keyword);
    bool ci = (flags & KIRA_CHAT_SEARCH_CASE_INSENSITIVE) != 0U;
    bool search_meta = (flags & KIRA_CHAT_SEARCH_INCLUDE_TOOL_META) != 0U;
    size_t total = 0U;

    for (size_t i = 0U; i < session->count; ++i) {
        const kira_chat_turn_t *t = kira_chat_get_turn(session, i);
        if (t == NULL || !role_matches_filter(t->role, flags)) {
            continue;
        }

        size_t offset = 0U;
        bool matched = find_substring(t->content, t->content_len,
                                      keyword, kw_len, ci, &offset);
        bool in_meta = false;

        if (!matched && search_meta && t->has_tool_meta) {
            if (find_substring(t->tool_name, strlen(t->tool_name),
                               keyword, kw_len, ci, NULL) ||
                find_substring(t->tool_call_id, strlen(t->tool_call_id),
                               keyword, kw_len, ci, NULL) ||
                find_substring(t->tool_args, strlen(t->tool_args),
                               keyword, kw_len, ci, NULL)) {
                matched = true;
                in_meta = true;
                offset = 0U;
            }
        }

        if (matched) {
            if (out_hits != NULL && total < max_hits) {
                out_hits[total].turn_index = i;
                out_hits[total].turn_id = t->id;
                out_hits[total].role = t->role;
                out_hits[total].match_offset = offset;
                out_hits[total].matched_in_tool_meta = in_meta;
            }
            ++total;
        }
    }

    if (out_total_matches != NULL) {
        *out_total_matches = total;
    }
    return KIRA_CHAT_OK;
}

/* Bounded output writer that also supports exact length calculation */
typedef struct fmt_writer {
    char *buf;
    size_t cap;
    size_t total;
    bool overflow;
} fmt_writer_t;

static void writer_putc(fmt_writer_t *w, char c)
{
    if (w->total == SIZE_MAX) {
        w->overflow = true;
        return;
    }
    if (w->buf != NULL) {
        if (!w->overflow && w->cap > 0U && w->total < w->cap - 1U) {
            w->buf[w->total] = c;
        } else {
            w->overflow = true;
        }
    }
    ++w->total;
}

static void writer_printf(fmt_writer_t *w, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);

    char *dst = NULL;
    size_t rem = 0U;
    if (w->buf != NULL && !w->overflow && w->total < w->cap) {
        dst = w->buf + w->total;
        rem = w->cap - w->total;
    }

    int n = vsnprintf(dst, rem, fmt, ap);
    va_end(ap);

    if (n < 0) {
        w->overflow = true;
        return;
    }

    size_t un = (size_t)n;
    if (un > SIZE_MAX - w->total) {
        w->overflow = true;
        w->total = SIZE_MAX;
        return;
    }
    if (w->buf != NULL && (w->total + un >= w->cap)) {
        w->overflow = true;
    }
    w->total += un;
}

/*
 * Emit `s` while stripping C0/ESC/DEL control bytes.
 * In `single_line` mode (headers/titles/identifiers), `\r`, `\n`, and `\t`
 * are flattened to a single space. In multi-line mode, `\n` and `\t` are
 * preserved while `\r` and all other C0/ESC/DEL bytes are stripped.
 */
static void writer_write_sanitized(fmt_writer_t *w,
                                   const char *s,
                                   bool single_line)
{
    if (s == NULL) {
        return;
    }

    for (size_t i = 0U; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (single_line) {
            if (c == '\r' || c == '\n' || c == '\t') {
                if (c == '\r' && s[i + 1U] == '\n') {
                    ++i;
                }
                writer_putc(w, ' ');
                continue;
            }
            if (c < 0x20U || c == 0x7FU) {
                continue;
            }
            writer_putc(w, (char)c);
        } else {
            if (c == '\n' || c == '\t') {
                writer_putc(w, (char)c);
                continue;
            }
            if (c < 0x20U || c == 0x7FU) {
                continue;
            }
            writer_putc(w, (char)c);
        }
    }
}

/*
 * Compute CommonMark backtick fence length: max(3, longest_backtick_run + 1),
 * ignoring C0/ESC/DEL bytes stripped during export so split runs cannot
 * coalesce into a fence-breaking sequence.
 */
static size_t markdown_fence_len(const char *s)
{
    size_t max_run = 0U;
    size_t cur_run = 0U;

    if (s != NULL) {
        for (size_t i = 0U; s[i] != '\0'; ++i) {
            unsigned char c = (unsigned char)s[i];
            if (c != '\n' && c != '\t' && (c < 0x20U || c == 0x7FU)) {
                continue;
            }
            if (c == '`') {
                ++cur_run;
                if (cur_run > max_run) {
                    max_run = cur_run;
                }
            } else {
                cur_run = 0U;
            }
        }
    }

    return (max_run >= 3U) ? (max_run + 1U) : 3U;
}

static void writer_write_fenced_block(fmt_writer_t *w,
                                      const char *lang,
                                      const char *content)
{
    size_t fence_len = markdown_fence_len(content);

    for (size_t i = 0U; i < fence_len; ++i) {
        writer_putc(w, '`');
    }
    if (lang != NULL && lang[0] != '\0') {
        writer_printf(w, "%s", lang);
    }
    writer_putc(w, '\n');
    writer_write_sanitized(w, content, false);
    writer_putc(w, '\n');
    for (size_t i = 0U; i < fence_len; ++i) {
        writer_putc(w, '`');
    }
    writer_putc(w, '\n');
}

static void export_plain(const kira_chat_session_t *session, fmt_writer_t *w)
{
    writer_printf(w, "=== ");
    writer_write_sanitized(w, session->title, true);
    writer_printf(w, " (model: ");
    writer_write_sanitized(w, session->model, true);
    writer_printf(w, ", turns: %zu) ===\n", session->count);

    for (size_t i = 0U; i < session->count; ++i) {
        const kira_chat_turn_t *t = kira_chat_get_turn(session, i);
        if (t == NULL) {
            continue;
        }

        writer_printf(w, "\n[%" PRIu64 "] %s", t->id, role_label_upper(t->role));
        if (t->has_tool_meta) {
            writer_printf(w, " [");
            writer_write_sanitized(w, t->tool_name, true);
            if (t->tool_call_id[0] != '\0') {
                writer_putc(w, '#');
                writer_write_sanitized(w, t->tool_call_id, true);
            }
            writer_printf(w, " status=%" PRId32 "]", t->tool_status);
        }
        if (t->timestamp_ms > 0U) {
            writer_printf(w, " (t=%" PRIu64 "ms)", t->timestamp_ms);
        }
        if (t->streaming) {
            writer_printf(w, " [streaming]");
        }
        if (t->truncated) {
            writer_printf(w, " [truncated]");
        }
        writer_printf(w, ":\n");

        if (t->has_tool_meta && t->tool_args[0] != '\0') {
            writer_printf(w, "args: ");
            writer_write_sanitized(w, t->tool_args, false);
            writer_putc(w, '\n');
        }
        if (t->content_len > 0U) {
            writer_write_sanitized(w, t->content, false);
            writer_putc(w, '\n');
        }
    }
}

static void export_markdown(const kira_chat_session_t *session, fmt_writer_t *w)
{
    writer_printf(w, "# ");
    writer_write_sanitized(w, session->title, true);
    writer_printf(w, "\n\n- **Model**: `");
    writer_write_sanitized(w, session->model, true);
    writer_printf(w, "`\n- **Turns**: %zu (evicted: %" PRIu64 ")\n",
                  session->count, session->evicted_turns);

    for (size_t i = 0U; i < session->count; ++i) {
        const kira_chat_turn_t *t = kira_chat_get_turn(session, i);
        if (t == NULL) {
            continue;
        }

        writer_printf(w, "\n## Turn %" PRIu64 " - %s",
                      t->id, role_label_title(t->role));
        if (t->has_tool_meta) {
            writer_printf(w, " (`");
            writer_write_sanitized(w, t->tool_name, true);
            writer_printf(w, "`)");
        }
        if (t->streaming) {
            writer_printf(w, " *(streaming)*");
        }
        writer_putc(w, '\n');

        if (t->timestamp_ms > 0U || t->has_tool_meta || t->truncated) {
            writer_putc(w, '\n');
            if (t->timestamp_ms > 0U) {
                writer_printf(w, "- Timestamp: `%" PRIu64 "ms`\n", t->timestamp_ms);
            }
            if (t->has_tool_meta) {
                if (t->tool_call_id[0] != '\0') {
                    writer_printf(w, "- Call ID: `");
                    writer_write_sanitized(w, t->tool_call_id, true);
                    writer_printf(w, "`\n");
                }
                writer_printf(w, "- Status: `%" PRId32 "`\n", t->tool_status);
                if (t->tool_args[0] != '\0') {
                    writer_putc(w, '\n');
                    writer_write_fenced_block(w, "json", t->tool_args);
                }
            }
            if (t->truncated) {
                writer_printf(w, "- Note: *content truncated at buffer limit*\n");
            }
        }

        if (t->content_len > 0U) {
            writer_putc(w, '\n');
            if (t->role == ROLE_TOOL) {
                writer_write_fenced_block(w, "text", t->content);
            } else {
                writer_write_sanitized(w, t->content, false);
                writer_putc(w, '\n');
            }
        }
    }
}

int kira_chat_export(const kira_chat_session_t *session,
                     kira_chat_export_fmt_t fmt,
                     char *out_buf,
                     size_t out_cap,
                     size_t *out_written)
{
    if (session == NULL || session->max_turns == 0U ||
        session->max_turns > KIRA_CHAT_MAX_TURNS) {
        return KIRA_CHAT_ERR_ARGS;
    }
    if (fmt != KIRA_CHAT_FMT_PLAIN && fmt != KIRA_CHAT_FMT_MARKDOWN) {
        return KIRA_CHAT_ERR_ARGS;
    }
    if (out_buf == NULL && out_cap > 0U) {
        return KIRA_CHAT_ERR_ARGS;
    }

    fmt_writer_t w;
    w.buf = out_buf;
    w.cap = out_cap;
    w.total = 0U;
    w.overflow = false;

    if (out_buf != NULL && out_cap > 0U) {
        out_buf[0] = '\0';
    }

    if (fmt == KIRA_CHAT_FMT_PLAIN) {
        export_plain(session, &w);
    } else {
        export_markdown(session, &w);
    }

    if (out_written != NULL) {
        *out_written = w.total;
    }

    if (out_buf == NULL) {
        return w.overflow ? KIRA_CHAT_ERR_BUF_TOO_SMALL : KIRA_CHAT_OK;
    }
    if (w.overflow || w.total >= out_cap) {
        if (out_cap > 0U) {
            out_buf[0] = '\0';
        }
        return KIRA_CHAT_ERR_BUF_TOO_SMALL;
    }

    out_buf[w.total] = '\0';
    return KIRA_CHAT_OK;
}
