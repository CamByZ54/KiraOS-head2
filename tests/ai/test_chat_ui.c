#include "kira_chat_ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v1.1.0 KiraAI Multi-Turn Chat & Tool-Call Transcript Engine Tests
 * Pure C11 standalone verification suite.
 */

static int g_checks_run = 0;
static int g_checks_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        ++g_checks_run;                                                       \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            ++g_checks_failed;                                                \
            return 0;                                                         \
        }                                                                     \
    } while (0)

static int test_init_and_roles(void)
{
    kira_chat_session_t sess;

    CHECK(kira_chat_init(NULL, "Chat", "kira-7b") == KIRA_CHAT_ERR_ARGS,
          "init(NULL) rejected");
    CHECK(kira_chat_init_bounded(&sess, "Chat", "kira-7b", 0U) == KIRA_CHAT_ERR_ARGS,
          "init_bounded(0) rejected");
    CHECK(kira_chat_init_bounded(&sess, "Chat", "kira-7b", KIRA_CHAT_MAX_TURNS + 1U) ==
          KIRA_CHAT_ERR_ARGS,
          "init_bounded(>MAX) rejected");

    CHECK(kira_chat_init(&sess, NULL, NULL) == KIRA_CHAT_OK,
          "init with default title/model succeeds");
    CHECK(strcmp(sess.title, "KiraAI Session") == 0, "default title applied");
    CHECK(strcmp(sess.model, "kira-local") == 0, "default model applied");
    CHECK(kira_chat_count(&sess) == 0U, "initial count is 0");
    CHECK(kira_chat_count(NULL) == 0U, "count(NULL) is 0");
    CHECK(kira_chat_get_turn(&sess, 0U) == NULL, "get_turn on empty returns NULL");
    CHECK(kira_chat_find_by_id(&sess, 1U) == NULL, "find_by_id on empty returns NULL");

    CHECK(strcmp(kira_chat_role_name(ROLE_USER), "user") == 0, "ROLE_USER name");
    CHECK(strcmp(kira_chat_role_name(ROLE_ASSISTANT), "assistant") == 0,
          "ROLE_ASSISTANT name");
    CHECK(strcmp(kira_chat_role_name(ROLE_TOOL), "tool") == 0, "ROLE_TOOL name");
    CHECK(strcmp(kira_chat_role_name((kira_chat_role_t)99), "unknown") == 0,
          "invalid role name");

    CHECK(kira_chat_add_turn(&sess, (kira_chat_role_t)42, "bad", 0U, NULL) ==
          KIRA_CHAT_ERR_ARGS,
          "invalid role rejected in add_turn");

    return 1;
}

static int test_bounded_eviction_and_lookup(void)
{
    kira_chat_session_t sess;
    CHECK(kira_chat_init_bounded(&sess, "Ring Test", "kira-mini", 3U) == KIRA_CHAT_OK,
          "init bounded(3)");

    uint64_t ids[5] = {0};
    const char *msgs[5] = {"turn-1", "turn-2", "turn-3", "turn-4", "turn-5"};
    const kira_chat_role_t roles[5] = {
        ROLE_USER, ROLE_ASSISTANT, ROLE_TOOL, ROLE_USER, ROLE_ASSISTANT
    };

    for (size_t i = 0U; i < 5U; ++i) {
        CHECK(kira_chat_add_turn(&sess, roles[i], msgs[i], (uint64_t)(1000U + i * 10U),
                                 &ids[i]) == KIRA_CHAT_OK,
              "add turn succeeded");
        CHECK(ids[i] == (uint64_t)(i + 1U), "monotonic turn IDs");
    }

    CHECK(kira_chat_count(&sess) == 3U, "count capped at max_turns=3");
    CHECK(kira_chat_find_by_id(&sess, ids[0]) == NULL, "turn 1 evicted");
    CHECK(kira_chat_find_by_id(&sess, ids[1]) == NULL, "turn 2 evicted");

    const kira_chat_turn_t *t0 = kira_chat_get_turn(&sess, 0U);
    const kira_chat_turn_t *t1 = kira_chat_get_turn(&sess, 1U);
    const kira_chat_turn_t *t2 = kira_chat_get_turn(&sess, 2U);
    CHECK(t0 != NULL && t1 != NULL && t2 != NULL, "all 3 retained turns accessible");
    CHECK(t0->id == 3U && strcmp(t0->content, "turn-3") == 0 && t0->role == ROLE_TOOL,
          "oldest retained is turn 3");
    CHECK(t1->id == 4U && strcmp(t1->content, "turn-4") == 0 && t1->role == ROLE_USER,
          "middle retained is turn 4");
    CHECK(t2->id == 5U && strcmp(t2->content, "turn-5") == 0 && t2->role == ROLE_ASSISTANT,
          "newest retained is turn 5");
    CHECK(kira_chat_find_by_id(&sess, 4U) == t1, "find_by_id returns exact turn");
    CHECK(kira_chat_get_turn(&sess, 3U) == NULL, "out-of-bounds index returns NULL");

    kira_chat_stats_t stats;
    CHECK(kira_chat_get_stats(&sess, &stats) == KIRA_CHAT_OK, "get_stats succeeded");
    CHECK(stats.stored_turns == 3U, "stats stored_turns == 3");
    CHECK(stats.max_turns == 3U, "stats max_turns == 3");
    CHECK(stats.evicted_turns == 2U, "stats evicted_turns == 2");
    CHECK(stats.user_turns == 1U && stats.assistant_turns == 1U && stats.tool_turns == 1U,
          "stats role breakdown matches");

    kira_chat_clear(&sess);
    CHECK(kira_chat_count(&sess) == 0U, "clear resets count to 0");
    CHECK(strcmp(sess.title, "Ring Test") == 0, "clear preserves title");
    CHECK(sess.max_turns == 3U, "clear preserves max_turns");

    return 1;
}

static int test_streaming_delta_and_truncation(void)
{
    kira_chat_session_t sess;
    CHECK(kira_chat_init(&sess, "Streaming", "kira-7b") == KIRA_CHAT_OK, "init");

    uint64_t tid = 0U;
    CHECK(kira_chat_begin_stream(&sess, ROLE_ASSISTANT, 2000U, &tid) == KIRA_CHAT_OK,
          "begin_stream succeeds");
    CHECK(tid == 1U, "stream turn id == 1");

    const kira_chat_turn_t *t = kira_chat_find_by_id(&sess, tid);
    CHECK(t != NULL && t->streaming && t->content_len == 0U, "stream starts empty");

    CHECK(kira_chat_append_delta(&sess, tid, "Hello", 5U) == KIRA_CHAT_OK,
          "append chunk 1");
    CHECK(kira_chat_append_delta(&sess, 0U, ", ", 2U) == KIRA_CHAT_OK,
          "append chunk 2 using turn_id=0 (latest)");
    CHECK(kira_chat_append_delta(&sess, tid, "KiraOS!", 7U) == KIRA_CHAT_OK,
          "append chunk 3");
    CHECK(kira_chat_append_delta(&sess, tid, "", 0U) == KIRA_CHAT_OK,
          "empty delta is no-op");

    /* Embedded NUL byte rejected */
    const char bad_chunk[4] = {'a', '\0', 'b', 'c'};
    CHECK(kira_chat_append_delta(&sess, tid, bad_chunk, 4U) == KIRA_CHAT_ERR_ARGS,
          "embedded NUL rejected");
    CHECK(kira_chat_append_delta(&sess, tid, NULL, 3U) == KIRA_CHAT_ERR_ARGS,
          "NULL delta with nonzero len rejected");

    CHECK(strcmp(t->content, "Hello, KiraOS!") == 0, "accumulated stream content matches");
    CHECK(t->content_len == 14U, "accumulated stream length matches");

    kira_chat_stats_t stats;
    CHECK(kira_chat_get_stats(&sess, &stats) == KIRA_CHAT_OK, "get_stats");
    CHECK(stats.active_streams == 1U, "1 active stream");
    CHECK(stats.total_chunks_appended == 3U, "3 chunks recorded");

    CHECK(kira_chat_end_stream(&sess, 0U) == KIRA_CHAT_OK, "end_stream(0) finalizes");
    CHECK(!t->streaming, "turn marked finalized");
    CHECK(kira_chat_append_delta(&sess, tid, "extra", 5U) == KIRA_CHAT_ERR_NOT_STREAMING,
          "append after end_stream rejected");
    CHECK(kira_chat_end_stream(&sess, tid) == KIRA_CHAT_ERR_NOT_STREAMING,
          "double end_stream rejected");
    CHECK(kira_chat_append_delta(&sess, 999U, "x", 1U) == KIRA_CHAT_ERR_NOT_FOUND,
          "append to unknown turn rejected");

    /* Test truncation boundary during streaming */
    uint64_t trunc_id = 0U;
    CHECK(kira_chat_begin_stream(&sess, ROLE_ASSISTANT, 3000U, &trunc_id) == KIRA_CHAT_OK,
          "begin second stream");
    char big[KIRA_CHAT_MAX_CONTENT + 32U];
    memset(big, 'Z', sizeof(big));
    CHECK(kira_chat_append_delta(&sess, trunc_id, big, sizeof(big)) ==
          KIRA_CHAT_ERR_TRUNCATED,
          "oversized delta reports truncation");
    const kira_chat_turn_t *tt = kira_chat_find_by_id(&sess, trunc_id);
    CHECK(tt != NULL && tt->truncated, "truncated flag set");
    CHECK(tt->content_len == KIRA_CHAT_MAX_CONTENT - 1U, "content filled to exact cap");
    CHECK(tt->content[KIRA_CHAT_MAX_CONTENT - 1U] == '\0', "NUL terminated after cap");
    CHECK(kira_chat_end_stream(&sess, trunc_id) == KIRA_CHAT_OK, "end truncated stream");

    return 1;
}

static int test_tool_calls_and_keyword_search(void)
{
    kira_chat_session_t sess;
    CHECK(kira_chat_init(&sess, "Tool Diagnostics", "kira-pro") == KIRA_CHAT_OK, "init");

    CHECK(kira_chat_add_tool_turn(&sess, NULL, "c1", "{}", "ok", 0, 10U, NULL) ==
          KIRA_CHAT_ERR_ARGS,
          "NULL tool_name rejected");
    CHECK(kira_chat_add_tool_turn(&sess, "", "c1", "{}", "ok", 0, 10U, NULL) ==
          KIRA_CHAT_ERR_ARGS,
          "empty tool_name rejected");

    uint64_t u1 = 0U, t1 = 0U, a1 = 0U, t2 = 0U;
    CHECK(kira_chat_add_turn(&sess, ROLE_USER,
                             "Check kernel thermal sensors on NVMe drive.", 100U, &u1) ==
          KIRA_CHAT_OK,
          "add user turn");
    CHECK(kira_chat_add_tool_turn(&sess, "read_hwmon", "call_01",
                                  "{\"device\":\"nvme0\"}",
                                  "temp=42C status=nominal", 0, 120U, &t1) ==
          KIRA_CHAT_OK,
          "add tool turn 1");
    CHECK(kira_chat_add_turn(&sess, ROLE_ASSISTANT,
                             "Your NVMe drive is running at 42C (nominal).", 150U, &a1) ==
          KIRA_CHAT_OK,
          "add assistant turn");
    CHECK(kira_chat_add_tool_turn(&sess, "flush_cache", "call_02",
                                  "{\"target\":\"slab\"}",
                                  "permission denied", -13, 200U, &t2) ==
          KIRA_CHAT_OK,
          "add tool turn 2");

    /* Case-sensitive search for "NVMe" -> matches user (u1) and assistant (a1) */
    kira_chat_search_hit_t hits[8];
    size_t total = 0U;
    CHECK(kira_chat_search(&sess, "NVMe", KIRA_CHAT_SEARCH_NONE,
                           hits, 8U, &total) == KIRA_CHAT_OK,
          "case-sensitive search succeeded");
    CHECK(total == 2U, "NVMe matched 2 turns case-sensitively");
    CHECK(hits[0].turn_id == u1 && hits[0].turn_index == 0U && !hits[0].matched_in_tool_meta,
          "hit 0 is user turn");
    CHECK(hits[1].turn_id == a1 && hits[1].turn_index == 2U && !hits[1].matched_in_tool_meta,
          "hit 1 is assistant turn");

    /* Case-insensitive + tool metadata search for "nvme" -> matches u1, t1 (args), a1 */
    CHECK(kira_chat_search(&sess, "nvme",
                           KIRA_CHAT_SEARCH_CASE_INSENSITIVE |
                           KIRA_CHAT_SEARCH_INCLUDE_TOOL_META,
                           hits, 8U, &total) == KIRA_CHAT_OK,
          "case-insensitive + tool meta search");
    CHECK(total == 3U, "nvme matched 3 turns including tool args");
    CHECK(hits[1].turn_id == t1 && hits[1].matched_in_tool_meta,
          "tool turn matched via tool_args metadata");

    /* Role-filtered search: only ROLE_TOOL containing "nominal" */
    CHECK(kira_chat_search(&sess, "nominal", KIRA_CHAT_SEARCH_ROLE_TOOL,
                           hits, 8U, &total) == KIRA_CHAT_OK,
          "role-filtered search");
    CHECK(total == 1U && hits[0].turn_id == t1, "only tool turn matched");

    /* Limited out_hits buffer still reports accurate total */
    CHECK(kira_chat_search(&sess, "nvme",
                           KIRA_CHAT_SEARCH_CASE_INSENSITIVE |
                           KIRA_CHAT_SEARCH_INCLUDE_TOOL_META,
                           hits, 1U, &total) == KIRA_CHAT_OK,
          "capped out_hits search");
    CHECK(total == 3U && hits[0].turn_id == u1, "total=3 even when max_hits=1");

    /* Invalid search args */
    CHECK(kira_chat_search(&sess, "", KIRA_CHAT_SEARCH_NONE, hits, 8U, &total) ==
          KIRA_CHAT_ERR_ARGS,
          "empty keyword rejected");
    CHECK(kira_chat_search(NULL, "nvme", KIRA_CHAT_SEARCH_NONE, hits, 8U, &total) ==
          KIRA_CHAT_ERR_ARGS,
          "NULL session rejected");

    return 1;
}

static int test_plain_and_markdown_export(void)
{
    kira_chat_session_t sess;
    CHECK(kira_chat_init(&sess, "KiraOS Release Chat", "kira-v1.1") == KIRA_CHAT_OK,
          "init export session");

    CHECK(kira_chat_add_turn(&sess, ROLE_USER, "List active daemons.", 1000U, NULL) ==
          KIRA_CHAT_OK,
          "add user turn");
    CHECK(kira_chat_add_tool_turn(&sess, "svc_list", "call_99",
                                  "{\"state\":\"active\"}",
                                  "kira-init\nkira-compositor\nkira-ai", 0, 1050U, NULL) ==
          KIRA_CHAT_OK,
          "add tool turn");

    uint64_t sid = 0U;
    CHECK(kira_chat_begin_stream(&sess, ROLE_ASSISTANT, 1100U, &sid) == KIRA_CHAT_OK,
          "begin streaming assistant turn");
    CHECK(kira_chat_append_delta(&sess, sid, "Three daemons are active.", 25U) ==
          KIRA_CHAT_OK,
          "append streaming text");

    /* Plain-text export: sizing pass + too-small check + exact buffer */
    size_t plain_len = 0U;
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_PLAIN, NULL, 0U, &plain_len) ==
          KIRA_CHAT_OK,
          "plain sizing pass succeeded");
    CHECK(plain_len > 0U, "plain length > 0");

    char tiny[8];
    size_t needed = 0U;
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_PLAIN, tiny, sizeof(tiny), &needed) ==
          KIRA_CHAT_ERR_BUF_TOO_SMALL,
          "plain rejects too-small buffer");
    CHECK(needed == plain_len, "reported needed length matches sizing pass");

    char *plain_buf = (char *)malloc(plain_len + 1U);
    CHECK(plain_buf != NULL, "allocate plain buffer");
    size_t written = 0U;
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_PLAIN, plain_buf, plain_len + 1U,
                           &written) == KIRA_CHAT_OK,
          "plain export succeeded");
    CHECK(written == plain_len && strlen(plain_buf) == plain_len,
          "plain written length exact");
    CHECK(strstr(plain_buf, "=== KiraOS Release Chat (model: kira-v1.1, turns: 3) ===") != NULL,
          "plain header present");
    CHECK(strstr(plain_buf, "[1] USER (t=1000ms):") != NULL, "plain user header present");
    CHECK(strstr(plain_buf, "[2] TOOL [svc_list#call_99 status=0]") != NULL,
          "plain tool metadata present");
    CHECK(strstr(plain_buf, "args: {\"state\":\"active\"}") != NULL,
          "plain tool args present");
    CHECK(strstr(plain_buf, "[3] ASSISTANT (t=1100ms) [streaming]:") != NULL,
          "plain streaming badge present");
    CHECK(strstr(plain_buf, "Three daemons are active.") != NULL,
          "plain assistant content present");
    free(plain_buf);

    /* Markdown export: sizing pass + exact buffer */
    size_t md_len = 0U;
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_MARKDOWN, NULL, 0U, &md_len) ==
          KIRA_CHAT_OK,
          "markdown sizing pass succeeded");
    CHECK(md_len > 0U, "markdown length > 0");

    char *md_buf = (char *)malloc(md_len + 1U);
    CHECK(md_buf != NULL, "allocate markdown buffer");
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_MARKDOWN, md_buf, md_len + 1U,
                           &written) == KIRA_CHAT_OK,
          "markdown export succeeded");
    CHECK(written == md_len && strlen(md_buf) == md_len,
          "markdown written length exact");
    CHECK(strstr(md_buf, "# KiraOS Release Chat") != NULL, "markdown title present");
    CHECK(strstr(md_buf, "- **Model**: `kira-v1.1`") != NULL, "markdown model present");
    CHECK(strstr(md_buf, "## Turn 2 - Tool (`svc_list`)") != NULL,
          "markdown tool heading present");
    CHECK(strstr(md_buf, "```json\n{\"state\":\"active\"}\n```") != NULL,
          "markdown tool args code block present");
    CHECK(strstr(md_buf, "```text\nkira-init\nkira-compositor\nkira-ai\n```") != NULL,
          "markdown tool output code block present");
    CHECK(strstr(md_buf, "## Turn 3 - Assistant *(streaming)*") != NULL,
          "markdown streaming heading present");
    free(md_buf);

    /* Invalid format rejected */
    CHECK(kira_chat_export(&sess, (kira_chat_export_fmt_t)99, NULL, 0U, &md_len) ==
          KIRA_CHAT_ERR_ARGS,
          "invalid export format rejected");

    return 1;
}

static int test_markdown_fence_breakout_and_control_sanitization(void)
{
    kira_chat_session_t sess;
    CHECK(kira_chat_init(&sess,
                         "Audit\r\nTitle\x1b[31m\x07\x7f",
                         "kira\nmodel\x1b") == KIRA_CHAT_OK,
          "init session with control chars in title/model");

    /* Tool args contain triple backticks; tool output contains 4 backticks and ESC */
    CHECK(kira_chat_add_tool_turn(
              &sess,
              "run\ncmd\x1b",
              "id\r\n01\x7f",
              "{\"snippet\":\"```sh\\nwhoami\\n```\"}",
              "before\n````\ninjected heading\n`\x1b``\n\x1b[31mred\x07\x7f",
              0,
              4200U,
              NULL) == KIRA_CHAT_OK,
          "add tool turn with backtick fences and control bytes");

    size_t md_len = 0U;
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_MARKDOWN, NULL, 0U, &md_len) ==
          KIRA_CHAT_OK,
          "markdown sizing pass for sanitized fence export");
    char *md_buf = (char *)malloc(md_len + 1U);
    CHECK(md_buf != NULL, "alloc markdown buffer");

    size_t written = 0U;
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_MARKDOWN, md_buf, md_len + 1U,
                           &written) == KIRA_CHAT_OK,
          "markdown write pass for sanitized fence export");
    CHECK(written == md_len && strlen(md_buf) == md_len,
          "markdown sanitized export length exact");

    /* No ESC, BEL, CR, or DEL bytes remain anywhere in exported Markdown */
    CHECK(memchr(md_buf, '\x1b', written) == NULL, "ESC stripped from markdown");
    CHECK(memchr(md_buf, '\x07', written) == NULL, "BEL stripped from markdown");
    CHECK(memchr(md_buf, '\r', written) == NULL, "CR stripped from markdown");
    CHECK(memchr(md_buf, '\x7f', written) == NULL, "DEL stripped from markdown");

    /* Single-line headers/titles flattened newlines into spaces */
    CHECK(strstr(md_buf, "# Audit Title[31m\n\n") != NULL,
          "markdown title flattened CRLF and stripped C0/DEL");
    CHECK(strstr(md_buf, "- **Model**: `kira model`\n") != NULL,
          "markdown model flattened LF and stripped ESC");
    CHECK(strstr(md_buf, "## Turn 1 - Tool (`run cmd`)\n") != NULL,
          "markdown tool_name flattened LF and stripped ESC");
    CHECK(strstr(md_buf, "- Call ID: `id 01`\n") != NULL,
          "markdown tool_call_id flattened CRLF and stripped DEL");

    /* Dynamic CommonMark fences: 3 backticks in args -> 4-backtick fence */
    CHECK(strstr(md_buf, "````json\n{\"snippet\":\"```sh\\nwhoami\\n```\"}\n````\n") != NULL,
          "tool_args triple backticks wrapped in 4-backtick fence");
    /* 4 backticks in output -> 5-backtick fence */
    CHECK(strstr(md_buf, "`````text\nbefore\n````\ninjected heading\n```\n[31mred\n`````\n") != NULL,
          "tool_output 4-backtick run wrapped in 5-backtick fence");
    free(md_buf);

    /* Plain export also strips ESC/BEL/CR/DEL and flattens header lines */
    size_t plain_len = 0U;
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_PLAIN, NULL, 0U, &plain_len) ==
          KIRA_CHAT_OK,
          "plain sizing pass for sanitized export");
    char *plain_buf = (char *)malloc(plain_len + 1U);
    CHECK(plain_buf != NULL, "alloc plain buffer");
    CHECK(kira_chat_export(&sess, KIRA_CHAT_FMT_PLAIN, plain_buf, plain_len + 1U,
                           &written) == KIRA_CHAT_OK,
          "plain write pass for sanitized export");
    CHECK(written == plain_len && strlen(plain_buf) == plain_len,
          "plain sanitized export length exact");
    CHECK(memchr(plain_buf, '\x1b', written) == NULL, "ESC stripped from plain");
    CHECK(memchr(plain_buf, '\x07', written) == NULL, "BEL stripped from plain");
    CHECK(memchr(plain_buf, '\x7f', written) == NULL, "DEL stripped from plain");
    CHECK(strstr(plain_buf, "=== Audit Title[31m (model: kira model, turns: 1) ===") != NULL,
          "plain header flattened CRLF and stripped control chars");
    free(plain_buf);

    /* Verify ESC-split triple backticks coalesce safely into 4-backtick fence */
    kira_chat_session_t sess2;
    CHECK(kira_chat_init(&sess2, "Split Fence", "kira-v1.1") == KIRA_CHAT_OK,
          "init split-fence session");
    CHECK(kira_chat_add_tool_turn(&sess2, "echo", NULL, NULL,
                                  "`\x1b``break", 0, 1U, NULL) == KIRA_CHAT_OK,
          "add tool turn with ESC-split backticks");
    CHECK(kira_chat_export(&sess2, KIRA_CHAT_FMT_MARKDOWN, NULL, 0U, &md_len) ==
          KIRA_CHAT_OK,
          "sizing pass for ESC-split backticks");
    md_buf = (char *)malloc(md_len + 1U);
    CHECK(md_buf != NULL, "alloc split-fence markdown buffer");
    CHECK(kira_chat_export(&sess2, KIRA_CHAT_FMT_MARKDOWN, md_buf, md_len + 1U,
                           &written) == KIRA_CHAT_OK,
          "write pass for ESC-split backticks");
    CHECK(strstr(md_buf, "````text\n```break\n````\n") != NULL,
          "ESC-split backticks promoted to 4-backtick fence");
    free(md_buf);

    return 1;
}

static int test_utf8_boundary_safe_truncation(void)
{
    kira_chat_session_t sess;
    CHECK(kira_chat_init(&sess, "UTF-8 Truncation", "kira-v1.1") == KIRA_CHAT_OK,
          "init utf8 session");

    /* 1. copy_str_bounded via kira_chat_add_turn with 4-byte emoji straddling cap */
    char payload[KIRA_CHAT_MAX_CONTENT + 16U];
    size_t prefix_len = KIRA_CHAT_MAX_CONTENT - 3U; /* leaves 2 bytes before cap (2047) */
    memset(payload, 'A', prefix_len);
    /* 4-byte UTF-8 U+1F680 (🚀): F0 9F 9A 80 */
    payload[prefix_len + 0U] = (char)0xF0;
    payload[prefix_len + 1U] = (char)0x9F;
    payload[prefix_len + 2U] = (char)0x9A;
    payload[prefix_len + 3U] = (char)0x80;
    payload[prefix_len + 4U] = '!';
    payload[prefix_len + 5U] = '\0';

    uint64_t tid1 = 0U;
    CHECK(kira_chat_add_turn(&sess, ROLE_USER, payload, 100U, &tid1) ==
          KIRA_CHAT_ERR_TRUNCATED,
          "add_turn reports truncation on straddling 4-byte UTF-8");
    const kira_chat_turn_t *t1 = kira_chat_find_by_id(&sess, tid1);
    CHECK(t1 != NULL && t1->truncated, "turn 1 marked truncated");
    CHECK(t1->content_len == prefix_len,
          "4-byte UTF-8 sequence dropped cleanly at boundary");
    CHECK(t1->content[prefix_len] == '\0', "turn 1 NUL terminated at boundary");

    /* 2. copy_str_bounded with 3-byte UTF-8 U+20AC (€: E2 82 AC) fitting exactly vs splitting */
    size_t prefix3 = KIRA_CHAT_MAX_CONTENT - 2U; /* leaves 1 byte before cap (2047) */
    memset(payload, 'B', prefix3);
    payload[prefix3 + 0U] = (char)0xE2;
    payload[prefix3 + 1U] = (char)0x82;
    payload[prefix3 + 2U] = (char)0xAC;
    payload[prefix3 + 3U] = '\0';

    uint64_t tid2 = 0U;
    CHECK(kira_chat_add_turn(&sess, ROLE_ASSISTANT, payload, 200U, &tid2) ==
          KIRA_CHAT_ERR_TRUNCATED,
          "add_turn reports truncation on straddling 3-byte UTF-8");
    const kira_chat_turn_t *t2 = kira_chat_find_by_id(&sess, tid2);
    CHECK(t2 != NULL && t2->content_len == prefix3,
          "3-byte UTF-8 lead byte dropped cleanly at boundary");

    /* 3. kira_chat_append_delta streaming truncation on 3-byte UTF-8 boundary */
    uint64_t sid = 0U;
    CHECK(kira_chat_begin_stream(&sess, ROLE_ASSISTANT, 300U, &sid) == KIRA_CHAT_OK,
          "begin utf8 stream");
    char fill[KIRA_CHAT_MAX_CONTENT];
    memset(fill, 'C', KIRA_CHAT_MAX_CONTENT - 3U);
    CHECK(kira_chat_append_delta(&sess, sid, fill, KIRA_CHAT_MAX_CONTENT - 3U) ==
          KIRA_CHAT_OK,
          "fill stream leaving 2 bytes remaining");

    /* Append 3-byte € + 'Z' (4 bytes > 2 avail): must clamp to 0 added bytes */
    const char euro_tail[4] = {(char)0xE2, (char)0x82, (char)0xAC, 'Z'};
    CHECK(kira_chat_append_delta(&sess, sid, euro_tail, sizeof(euro_tail)) ==
          KIRA_CHAT_ERR_TRUNCATED,
          "append_delta reports truncation on straddling 3-byte UTF-8");
    const kira_chat_turn_t *ts = kira_chat_find_by_id(&sess, sid);
    CHECK(ts != NULL && ts->truncated, "stream turn marked truncated");
    CHECK(ts->content_len == KIRA_CHAT_MAX_CONTENT - 3U,
          "append_delta clamped without splitting 3-byte UTF-8");
    CHECK(ts->content[ts->content_len] == '\0', "stream NUL terminated cleanly");
    CHECK(kira_chat_end_stream(&sess, sid) == KIRA_CHAT_OK, "end utf8 stream");

    /* 4. Exact-fit 2-byte UTF-8 U+00E9 (é: C3 A9) preserved when trailing ASCII overflows */
    uint64_t sid2 = 0U;
    CHECK(kira_chat_begin_stream(&sess, ROLE_ASSISTANT, 400U, &sid2) == KIRA_CHAT_OK,
          "begin second utf8 stream");
    CHECK(kira_chat_append_delta(&sess, sid2, fill, KIRA_CHAT_MAX_CONTENT - 3U) ==
          KIRA_CHAT_OK,
          "fill stream leaving 2 bytes remaining");
    const char eacute_tail[3] = {(char)0xC3, (char)0xA9, '!'};
    CHECK(kira_chat_append_delta(&sess, sid2, eacute_tail, sizeof(eacute_tail)) ==
          KIRA_CHAT_ERR_TRUNCATED,
          "append_delta truncates trailing '!' after complete 2-byte UTF-8");
    const kira_chat_turn_t *ts2 = kira_chat_find_by_id(&sess, sid2);
    CHECK(ts2 != NULL && ts2->content_len == KIRA_CHAT_MAX_CONTENT - 1U,
          "complete 2-byte UTF-8 preserved at exact cap");
    CHECK((unsigned char)ts2->content[ts2->content_len - 2U] == 0xC3U &&
          (unsigned char)ts2->content[ts2->content_len - 1U] == 0xA9U,
          "2-byte UTF-8 bytes intact at end of buffer");
    CHECK(kira_chat_end_stream(&sess, sid2) == KIRA_CHAT_OK, "end second utf8 stream");

    return 1;
}

int main(void)
{
    int ok = 1;
    ok &= test_init_and_roles();
    ok &= test_bounded_eviction_and_lookup();
    ok &= test_streaming_delta_and_truncation();
    ok &= test_tool_calls_and_keyword_search();
    ok &= test_plain_and_markdown_export();
    ok &= test_markdown_fence_breakout_and_control_sanitization();
    ok &= test_utf8_boundary_safe_truncation();

    if (!ok || g_checks_failed != 0) {
        fprintf(stderr, "test_chat_ui FAILED (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("test_chat_ui PASSED (%d/%d checks)\n", g_checks_run, g_checks_run);
    return 0;
}
