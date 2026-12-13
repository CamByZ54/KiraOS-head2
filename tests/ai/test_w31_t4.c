#define _GNU_SOURCE

#include "kira_arg_provenance.h"
#include "kira_ifc.h"
#include "kira_thermal_router.h"
#include "kira_rag_index.h"
#include "kira_gguf.h"
#include "kira_jsonrpc.h"

#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* =========================================================================
 * Suite 1: R4 KiraArgProvenanceLease
 * ========================================================================= */
static void test_r4_arg_provenance(void) {
    CHECK(!kira_arg_prov_is_tainted(KIRA_PROV_USER_DIRECT),
          "R4: USER_DIRECT is untainted");
    CHECK(!kira_arg_prov_is_tainted(KIRA_PROV_LOCAL_TRUSTED),
          "R4: LOCAL_TRUSTED is untainted");
    CHECK(kira_arg_prov_is_tainted(KIRA_PROV_TOOL_OUTPUT),
          "R4: TOOL_OUTPUT is tainted");
    CHECK(kira_arg_prov_is_tainted(KIRA_PROV_UNTRUSTED_WEB),
          "R4: UNTRUSTED_WEB is tainted");

    kira_arg_prov_lease_t lease = {
        .lease_id = 0x5733315434ULL,
        .issued_ms = 10000ULL,
        .ttl_ms = 5000ULL,
        .allowed_tool_mask = (1U << 0) | (1U << 2),
        .max_source = KIRA_PROV_TOOL_OUTPUT,
        .active = true
    };

    /* Direct user lease passes */
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_USER_DIRECT,
                              12000ULL, "/home/user/notes.txt") == 0,
          "R4: direct user lease passes");

    /* Exact TTL boundary passes */
    CHECK(kira_arg_prov_check(&lease, (1U << 2), KIRA_PROV_LOCAL_TRUSTED,
                              15000ULL, "safe_arg") == 0,
          "R4: exact TTL boundary passes");

    /* Expired TTL returns -ETIMEDOUT */
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_USER_DIRECT,
                              15001ULL, "safe_arg") == -ETIMEDOUT,
          "R4: expired TTL returns -ETIMEDOUT");

    /* Clock skew (now_ms < issued_ms) returns -ETIMEDOUT */
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_USER_DIRECT,
                              9999ULL, "safe_arg") == -ETIMEDOUT,
          "R4: now_ms < issued_ms returns -ETIMEDOUT");

    /* Zero TTL returns -ETIMEDOUT */
    kira_arg_prov_lease_t zero_ttl = lease;
    zero_ttl.ttl_ms = 0ULL;
    CHECK(kira_arg_prov_check(&zero_ttl, (1U << 0), KIRA_PROV_USER_DIRECT,
                              10000ULL, "safe_arg") == -ETIMEDOUT,
          "R4: zero ttl_ms returns -ETIMEDOUT");

    /* Invalid / inactive lease and zero tool_bit return -EINVAL */
    kira_arg_prov_lease_t inactive = lease;
    inactive.active = false;
    CHECK(kira_arg_prov_check(NULL, (1U << 0), KIRA_PROV_USER_DIRECT,
                              11000ULL, "safe_arg") == -EINVAL,
          "R4: NULL lease returns -EINVAL");
    CHECK(kira_arg_prov_check(&inactive, (1U << 0), KIRA_PROV_USER_DIRECT,
                              11000ULL, "safe_arg") == -EINVAL,
          "R4: inactive lease returns -EINVAL");
    CHECK(kira_arg_prov_check(&lease, 0U, KIRA_PROV_USER_DIRECT,
                              11000ULL, "safe_arg") == -EINVAL,
          "R4: zero tool_bit returns -EINVAL");

    /* Unpermitted tool bit returns -EACCES */
    CHECK(kira_arg_prov_check(&lease, (1U << 1), KIRA_PROV_USER_DIRECT,
                              11000ULL, "safe_arg") == -EACCES,
          "R4: unpermitted tool bit returns -EACCES");

    /* Untrusted web source blocked with -EACCES when exceeding max_source */
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_UNTRUSTED_WEB,
                              11000ULL, "https://example.com") == -EACCES,
          "R4: untrusted web source blocked with -EACCES");

    /* Clean tainted TOOL_OUTPUT arg passes when permitted */
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_TOOL_OUTPUT,
                              11000ULL, "report_2026.md") == 0,
          "R4: clean TOOL_OUTPUT arg passes");

    /* Tainted args with shell metacharacters or path traversal return -EPERM */
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_TOOL_OUTPUT,
                              11000ULL, "file.txt;rm -rf /") == -EPERM,
          "R4: tainted arg with ';rm -rf' returns -EPERM");
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_TOOL_OUTPUT,
                              11000ULL, "../etc/passwd") == -EPERM,
          "R4: tainted arg with '../etc/passwd' returns -EPERM");
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_TOOL_OUTPUT,
                              11000ULL, "a | cat /etc/shadow") == -EPERM,
          "R4: tainted arg with pipe returns -EPERM");
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_TOOL_OUTPUT,
                              11000ULL, "$(id)") == -EPERM,
          "R4: tainted arg with '$' returns -EPERM");
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_TOOL_OUTPUT,
                              11000ULL, "`whoami`") == -EPERM,
          "R4: tainted arg with backtick returns -EPERM");
    CHECK(kira_arg_prov_check(&lease, (1U << 0), KIRA_PROV_TOOL_OUTPUT,
                              11000ULL, "line1\nline2") == -EPERM,
          "R4: tainted arg with newline returns -EPERM");

    /* Built-in IFC W31 selftest */
    CHECK(kira_ifc_w31_selftest() == 0, "R4: kira_ifc_w31_selftest() == 0");
}

/* =========================================================================
 * Suite 2: Q8 Kira-AIQuota
 * ========================================================================= */
static void test_q8_ai_quota(void) {
    kira_ai_quota_t q;
    uint32_t granted = 0U;

    /* Default initialization */
    kira_ai_quota_init(&q, 0U, 0U, 0U);
    CHECK(q.max_tokens_per_session == KIRA_AI_QUOTA_DEFAULT_MAX_TOKENS,
          "Q8: default max_tokens_per_session == 4096");
    CHECK(q.max_temp_mc == KIRA_AI_QUOTA_DEFAULT_MAX_TEMP_MC,
          "Q8: default max_temp_mc == 85000");
    CHECK(q.max_psi_some_pct == KIRA_AI_QUOTA_DEFAULT_MAX_PSI_PCT,
          "Q8: default max_psi_some_pct == 60");
    CHECK(q.tokens_used == 0U && !q.battery_saver,
          "Q8: initial tokens_used == 0 and battery_saver == false");

    /* Invalid parameter checks */
    CHECK(kira_ai_quota_admit(NULL, 64U, &granted) == KIRA_QUOTA_INVALID &&
              granted == 0U,
          "Q8: NULL quota returns KIRA_QUOTA_INVALID");
    CHECK(kira_ai_quota_admit(&q, 0U, &granted) == KIRA_QUOTA_INVALID &&
              granted == 0U,
          "Q8: zero requested_tokens returns KIRA_QUOTA_INVALID");
    CHECK(kira_ai_quota_admit(&q, 64U, NULL) == KIRA_QUOTA_INVALID,
          "Q8: NULL granted_tokens_out returns KIRA_QUOTA_INVALID");

    /* Normal admission updates tokens_used */
    q.current_temp_mc = 55000U;
    q.current_psi_some_pct = 12U;
    CHECK(kira_ai_quota_admit(&q, 1000U, &granted) == KIRA_QUOTA_OK &&
              granted == 1000U && q.tokens_used == 1000U,
          "Q8: normal admission grants 1000 tokens and updates tokens_used");

    /* battery_saver=true enforces 50% cap (4096 / 2 = 2048) */
    q.battery_saver = true;
    CHECK(kira_ai_quota_admit(&q, 1049U, &granted) == KIRA_QUOTA_EXCEEDED_TOKENS &&
              granted == 0U && q.tokens_used == 1000U,
          "Q8: battery_saver=true rejects request exceeding 50% cap");
    CHECK(kira_ai_quota_admit(&q, 1048U, &granted) == KIRA_QUOTA_OK &&
              granted == 1048U && q.tokens_used == 2048U,
          "Q8: battery_saver=true admits exact 50% cap boundary (2048)");

    /* Token exhaustion on full cap */
    q.battery_saver = false;
    CHECK(kira_ai_quota_admit(&q, 2048U, &granted) == KIRA_QUOTA_OK &&
              granted == 2048U && q.tokens_used == 4096U,
          "Q8: full cap admission reaches 4096 tokens");
    CHECK(kira_ai_quota_admit(&q, 1U, &granted) == KIRA_QUOTA_EXCEEDED_TOKENS &&
              granted == 0U && q.tokens_used == 4096U,
          "Q8: token exhaustion returns KIRA_QUOTA_EXCEEDED_TOKENS");

    /* Thermal >= 85000 mC returns KIRA_QUOTA_THROTTLED_THERMAL */
    kira_ai_quota_init(&q, 4096U, 85000U, 60U);
    q.current_temp_mc = 85000U;
    q.current_psi_some_pct = 10U;
    CHECK(kira_ai_quota_admit(&q, 128U, &granted) == KIRA_QUOTA_THROTTLED_THERMAL &&
              granted == 0U && q.tokens_used == 0U,
          "Q8: thermal == 85000 mC returns KIRA_QUOTA_THROTTLED_THERMAL");
    q.current_temp_mc = 91000U;
    CHECK(kira_ai_quota_admit(&q, 128U, &granted) == KIRA_QUOTA_THROTTLED_THERMAL &&
              granted == 0U && q.tokens_used == 0U,
          "Q8: thermal > 85000 mC returns KIRA_QUOTA_THROTTLED_THERMAL");

    /* PSI >= 60% returns KIRA_QUOTA_THROTTLED_PSI */
    q.current_temp_mc = 60000U;
    q.current_psi_some_pct = 60U;
    CHECK(kira_ai_quota_admit(&q, 128U, &granted) == KIRA_QUOTA_THROTTLED_PSI &&
              granted == 0U && q.tokens_used == 0U,
          "Q8: PSI == 60% returns KIRA_QUOTA_THROTTLED_PSI");
    q.current_psi_some_pct = 85U;
    CHECK(kira_ai_quota_admit(&q, 128U, &granted) == KIRA_QUOTA_THROTTLED_PSI &&
              granted == 0U && q.tokens_used == 0U,
          "Q8: PSI > 60% returns KIRA_QUOTA_THROTTLED_PSI");

    /* Built-in thermal router W31 selftest */
    CHECK(kira_tr_w31_selftest() == 0, "Q8: kira_tr_w31_selftest() == 0");
}

/* =========================================================================
 * Suite 3: R5 WRRF k=10
 * ========================================================================= */
static void test_r5_wrrf_k10(void) {
    CHECK(fabsf(KIRA_WRRF_K_DEFAULT - 10.0f) < 1e-6f,
          "R5: KIRA_WRRF_K_DEFAULT == 10.0f");

    /* kira_rag_wrrf_score(1, 1, 1.0f, 1.0f, 10.0f) approx 2.0f/11.0f */
    float s11 = kira_rag_wrrf_score(1U, 1U, 1.0f, 1.0f, 10.0f);
    CHECK(fabsf(s11 - (2.0f / 11.0f)) < 1e-6f,
          "R5: kira_rag_wrrf_score(1, 1, 1.0f, 1.0f, 10.0f) approx 2.0f/11.0f");

    /* Dual-hit outranks single-hit */
    float s_dual = kira_rag_wrrf_score(2U, 2U, 1.0f, 1.0f, 10.0f);
    float s_single = kira_rag_wrrf_score(1U, 0U, 1.0f, 1.0f, 10.0f);
    CHECK(s_dual > s_single,
          "R5: dual-hit (rank 2,2) outranks single-hit (rank 1,0)");

    /* Missing rank 0 adds 0.0f */
    float s_bm25_only = kira_rag_wrrf_score(1U, 0U, 1.0f, 1.0f, 10.0f);
    float s_dense_only = kira_rag_wrrf_score(0U, 1U, 1.0f, 1.0f, 10.0f);
    float s_none = kira_rag_wrrf_score(0U, 0U, 1.0f, 1.0f, 10.0f);
    CHECK(fabsf(s_bm25_only - (1.0f / 11.0f)) < 1e-6f,
          "R5: missing dense rank 0 adds 0.0f");
    CHECK(fabsf(s_dense_only - (1.0f / 11.0f)) < 1e-6f,
          "R5: missing bm25 rank 0 adds 0.0f");
    CHECK(fabsf(s_none) < 1e-6f,
          "R5: both ranks 0 yields 0.0f");

    /* kira_rag_wrrf_fuse sorts descending by score and breaks ties by ascending doc_id */
    kira_wrrf_item_t items[4] = {
        { .doc_id = 50U, .bm25_rank = 1U, .dense_rank = 0U, .fused_score = 0.0f },
        { .doc_id = 99U, .bm25_rank = 0U, .dense_rank = 0U, .fused_score = 0.0f },
        { .doc_id = 10U, .bm25_rank = 0U, .dense_rank = 1U, .fused_score = 0.0f },
        { .doc_id = 30U, .bm25_rank = 2U, .dense_rank = 2U, .fused_score = 0.0f }
    };
    size_t fused_n = kira_rag_wrrf_fuse(items, 4U, 1.0f, 1.0f, 10.0f);
    CHECK(fused_n == 4U, "R5: kira_rag_wrrf_fuse returns count 4");
    CHECK(items[0].doc_id == 30U,
          "R5: dual-hit doc_id=30 ranks first after fusion");
    CHECK(items[1].doc_id == 10U && items[2].doc_id == 50U,
          "R5: tied scores break deterministically by ascending doc_id (10 before 50)");
    CHECK(items[3].doc_id == 99U && fabsf(items[3].fused_score) < 1e-6f,
          "R5: zero-rank doc_id=99 ranks last with score 0.0f");

    /* Built-in RAG W31 selftest */
    CHECK(kira_rag_w31_selftest() == 0, "R5: kira_rag_w31_selftest() == 0");
}

/* =========================================================================
 * Suite 4: GGUF v3 strict header validator
 * ========================================================================= */
static void test_gguf_v3_strict(void) {
    /* Valid GGUF v3 header passes */
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 3U, 128ULL, 64ULL,
                                           4096ULL) == 0,
          "GGUF: valid v3 header passes");

    /* Valid GGUF v2 minimum 24-byte header passes */
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 2U, 0ULL, 0ULL,
                                           24ULL) == 0,
          "GGUF: valid v2 24-byte empty header passes");

    /* Bad magic rejected */
    CHECK(kira_gguf_validate_header_strict(0xDEADBEEFU, 3U, 4ULL, 4ULL,
                                           4096ULL) == -EINVAL,
          "GGUF: bad magic rejected with -EINVAL");

    /* Bad version rejected */
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 1U, 1ULL, 1ULL,
                                           1024ULL) == -EINVAL,
          "GGUF: version 1 rejected with -EINVAL");
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 4U, 1ULL, 1ULL,
                                           1024ULL) == -EINVAL,
          "GGUF: version 4 rejected with -EINVAL");

    /* UINT64_MAX tensor / KV overflow rejected */
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 3U, UINT64_MAX,
                                           0ULL, 4096ULL) == -EOVERFLOW,
          "GGUF: UINT64_MAX tensor count rejected with -EOVERFLOW");
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 3U, 0ULL,
                                           UINT64_MAX, 4096ULL) == -EOVERFLOW,
          "GGUF: UINT64_MAX KV count rejected with -EOVERFLOW");
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 3U,
                                           KIRA_GGUF_MAX_TENSORS_STRICT + 1ULL,
                                           0ULL, 16ULL * 1024ULL * 1024ULL) == -EOVERFLOW,
          "GGUF: tensor count > KIRA_GGUF_MAX_TENSORS_STRICT rejected with -EOVERFLOW");

    /* Truncated file size rejected */
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                           16ULL) == -EINVAL,
          "GGUF: truncated file_size (16 < 24) rejected with -EINVAL");
    CHECK(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 3U, 10ULL, 10ULL,
                                           100ULL) == -EINVAL,
          "GGUF: file_size smaller than min metadata footprint rejected with -EINVAL");

    /* Built-in GGUF W31 selftest */
    CHECK(kira_gguf_w31_selftest() == 0, "GGUF: kira_gguf_w31_selftest() == 0");
}

/* =========================================================================
 * Suite 5: JSON-RPC v2 strict envelope validator
 * ========================================================================= */
static void test_jsonrpc_v2_strict(void) {
    /* Valid MCP call passes */
    const char *valid_mcp =
        "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"kira.read\","
        "\"arguments\":{\"path\":\"/tmp/a.txt\",\"note\":\"{escaped [braces]}\"}}}";
    CHECK(kira_jsonrpc_validate_request_strict(valid_mcp, strlen(valid_mcp)) == 0,
          "JSON-RPC: valid MCP call passes");

    /* Depth == 16 passes; depth > 16 returns -E2BIG */
    char depth16[256];
    char depth17[256];
    const char *prefix = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":";
    size_t plen = strlen(prefix);

    /* Root object is depth 1; adding 15 nested '[' reaches depth 16 */
    size_t pos16 = 0U;
    memcpy(depth16 + pos16, prefix, plen);
    pos16 += plen;
    for (size_t i = 0U; i < 15U; i++) {
        depth16[pos16++] = '[';
    }
    depth16[pos16++] = '1';
    for (size_t i = 0U; i < 15U; i++) {
        depth16[pos16++] = ']';
    }
    depth16[pos16++] = '}';
    depth16[pos16] = '\0';
    CHECK(kira_jsonrpc_validate_request_strict(depth16, pos16) == 0,
          "JSON-RPC: nesting depth == 16 passes");

    /* Adding 16 nested '[' inside root object reaches depth 17 (> 16) */
    size_t pos17 = 0U;
    memcpy(depth17 + pos17, prefix, plen);
    pos17 += plen;
    for (size_t i = 0U; i < 16U; i++) {
        depth17[pos17++] = '[';
    }
    depth17[pos17++] = '1';
    for (size_t i = 0U; i < 16U; i++) {
        depth17[pos17++] = ']';
    }
    depth17[pos17++] = '}';
    depth17[pos17] = '\0';
    CHECK(kira_jsonrpc_validate_request_strict(depth17, pos17) == -E2BIG,
          "JSON-RPC: nesting depth > 16 returns -E2BIG");

    /* Size > 65536 returns -EMSGSIZE */
    CHECK(kira_jsonrpc_validate_request_strict(
              valid_mcp, KIRA_JSONRPC_MAX_BYTES_STRICT + 1U) == -EMSGSIZE,
          "JSON-RPC: payload size > 65536 returns -EMSGSIZE");

    /* Unbalanced braces / mismatched brackets / unclosed string rejected */
    const char *extra_close = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}}";
    const char *missing_close = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"";
    const char *mismatch = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"]";
    const char *unclosed_str = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list}";
    CHECK(kira_jsonrpc_validate_request_strict(extra_close, strlen(extra_close)) == -EINVAL,
          "JSON-RPC: extra closing brace rejected with -EINVAL");
    CHECK(kira_jsonrpc_validate_request_strict(missing_close, strlen(missing_close)) == -EINVAL,
          "JSON-RPC: missing closing brace rejected with -EINVAL");
    CHECK(kira_jsonrpc_validate_request_strict(mismatch, strlen(mismatch)) == -EINVAL,
          "JSON-RPC: mismatched bracket rejected with -EINVAL");
    CHECK(kira_jsonrpc_validate_request_strict(unclosed_str, strlen(unclosed_str)) == -EINVAL,
          "JSON-RPC: unclosed string rejected with -EINVAL");

    /* Missing method or jsonrpc rejected */
    const char *missing_method = "{\"jsonrpc\":\"2.0\",\"id\":1,\"params\":{}}";
    const char *missing_jsonrpc = "{\"id\":1,\"method\":\"tools/list\"}";
    CHECK(kira_jsonrpc_validate_request_strict(missing_method, strlen(missing_method)) == -EINVAL,
          "JSON-RPC: missing method rejected with -EINVAL");
    CHECK(kira_jsonrpc_validate_request_strict(missing_jsonrpc, strlen(missing_jsonrpc)) == -EINVAL,
          "JSON-RPC: missing jsonrpc rejected with -EINVAL");

    /* NULL, empty, and embedded NUL rejected */
    const char nul_buf[] = "{\"jsonrpc\":\"2.0\",\0\"method\":\"tools/list\"}";
    CHECK(kira_jsonrpc_validate_request_strict(NULL, 16U) == -EINVAL,
          "JSON-RPC: NULL buffer rejected with -EINVAL");
    CHECK(kira_jsonrpc_validate_request_strict(valid_mcp, 0U) == -EINVAL,
          "JSON-RPC: empty buffer rejected with -EINVAL");
    CHECK(kira_jsonrpc_validate_request_strict(nul_buf, sizeof(nul_buf) - 1U) == -EINVAL,
          "JSON-RPC: embedded NUL byte rejected with -EINVAL");

    /* Built-in JSON-RPC W31 selftest */
    CHECK(kira_jsonrpc_w31_selftest() == 0, "JSON-RPC: kira_jsonrpc_w31_selftest() == 0");
}

int main(void) {
    test_r4_arg_provenance();
    test_q8_ai_quota();
    test_r5_wrrf_k10();
    test_gguf_v3_strict();
    test_jsonrpc_v2_strict();

    printf("\n=== test_w31_t4 Summary: %d PASSED, %d FAILED ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
