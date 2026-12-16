#include "kira_perm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (int)(actual); \
    int _e = (int)(expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_U64(actual, expected, msg) do { \
    uint64_t _a = (uint64_t)(actual); \
    uint64_t _e = (uint64_t)(expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %llu, expected %llu)\n", \
                __FILE__, __LINE__, (msg), \
                (unsigned long long)_a, (unsigned long long)_e); \
    } \
} while (0)

#define EXPECT_STR_EQ(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got \"%s\", expected \"%s\")\n", \
                __FILE__, __LINE__, (msg), _a ? _a : "(null)", _e ? _e : "(null)"); \
    } \
} while (0)

/* --------------------------------------------------------------------------
 * 1. Names & Parsing Helpers
 * -------------------------------------------------------------------------- */

static void test_names_and_parsing(void) {
    EXPECT_STR_EQ(KIRA_PERM_VERSION, "1.8.0", "version is 1.8.0");
    EXPECT_EQ_INT(KIRA_PERM_COUNT, 7, "exactly 7 runtime permissions");

    const char *expected_perms[KIRA_PERM_COUNT] = {
        "CAMERA", "MIC", "LOCATION", "FILES", "NETWORK", "GPU", "CLIPBOARD"
    };
    for (int p = 0; p < KIRA_PERM_COUNT; p++) {
        EXPECT_STR_EQ(kira_perm_name((kira_perm_t)p), expected_perms[p], "perm name match");
        kira_perm_t parsed = KIRA_PERM_COUNT;
        EXPECT_TRUE(kira_perm_from_name(expected_perms[p], &parsed), "parse uppercase perm");
        EXPECT_EQ_INT(parsed, p, "parsed perm matches enum");
    }

    kira_perm_t parsed_perm = KIRA_PERM_COUNT;
    EXPECT_TRUE(kira_perm_from_name("camera", &parsed_perm), "parse lowercase camera");
    EXPECT_EQ_INT(parsed_perm, KIRA_PERM_CAMERA, "lowercase camera enum");
    EXPECT_TRUE(kira_perm_from_name("ClipBoard", &parsed_perm), "parse mixed-case clipboard");
    EXPECT_EQ_INT(parsed_perm, KIRA_PERM_CLIPBOARD, "mixed-case clipboard enum");
    EXPECT_TRUE(!kira_perm_from_name("BLUETOOTH", &parsed_perm), "reject unknown perm");
    EXPECT_TRUE(!kira_perm_from_name(NULL, &parsed_perm), "reject NULL perm name");

    kira_perm_state_t parsed_state = KIRA_PERM_STATE_DENIED;
    EXPECT_TRUE(kira_perm_state_from_name("denied", &parsed_state), "parse denied");
    EXPECT_EQ_INT(parsed_state, KIRA_PERM_STATE_DENIED, "denied enum");
    EXPECT_TRUE(kira_perm_state_from_name("GRANTED", &parsed_state), "parse granted");
    EXPECT_EQ_INT(parsed_state, KIRA_PERM_STATE_GRANTED, "granted enum");
    EXPECT_TRUE(kira_perm_state_from_name("Once", &parsed_state), "parse once");
    EXPECT_EQ_INT(parsed_state, KIRA_PERM_STATE_ONCE, "once enum");
    EXPECT_TRUE(kira_perm_state_from_name("prompt", &parsed_state), "parse prompt");
    EXPECT_EQ_INT(parsed_state, KIRA_PERM_STATE_PROMPT, "prompt enum");
    EXPECT_TRUE(!kira_perm_state_from_name("ALLOW", &parsed_state), "reject invalid state");

    EXPECT_STR_EQ(kira_perm_decision_name(KIRA_PERM_DECISION_ALLOW), "ALLOW", "decision ALLOW");
    EXPECT_STR_EQ(kira_perm_decision_name(KIRA_PERM_DECISION_DENY), "DENY", "decision DENY");
    EXPECT_STR_EQ(kira_perm_decision_name(KIRA_PERM_DECISION_PROMPT_REQUIRED),
                  "PROMPT_REQUIRED", "decision PROMPT_REQUIRED");
    EXPECT_STR_EQ(kira_perm_err_name(KIRA_PERM_OK), "OK", "err OK");
    EXPECT_STR_EQ(kira_perm_err_name(KIRA_PERM_ERR_FULL), "ERR_FULL", "err FULL");
}

/* --------------------------------------------------------------------------
 * 2. Default-Deny Policy & App Lifecycle
 * -------------------------------------------------------------------------- */

static void test_default_deny_and_lifecycle(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    EXPECT_TRUE(broker != NULL, "alloc broker");
    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "broker init");
    EXPECT_EQ_U64(kira_perm_app_count(broker), 0, "initial app count 0");

    /* Unregistered app must be denied by default. */
    kira_perm_decision_t dec;
    EXPECT_EQ_INT(kira_perm_check(broker, "com.kira.unknown", KIRA_PERM_CAMERA, 1000, &dec),
                  KIRA_PERM_OK, "check unregistered succeeds");
    EXPECT_TRUE(!dec.allowed, "unregistered check denied");
    EXPECT_EQ_INT(dec.code, KIRA_PERM_DECISION_DENY, "unregistered check DENY");
    EXPECT_EQ_U64(kira_perm_audit_count(broker), 0, "check does not log audit");

    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.unknown", KIRA_PERM_CAMERA, 1001, &dec),
                  KIRA_PERM_OK, "request unregistered returns OK with DENY");
    EXPECT_TRUE(!dec.allowed, "unregistered request denied");
    EXPECT_EQ_INT(dec.code, KIRA_PERM_DECISION_DENY, "unregistered request DENY");
    EXPECT_EQ_U64(dec.audit_seq, 1, "audit seq 1 for unregistered deny");

    kira_perm_audit_entry_t entry;
    EXPECT_EQ_INT(kira_perm_audit_get(broker, 0, &entry), KIRA_PERM_OK, "read audit 0");
    EXPECT_EQ_INT(entry.action, KIRA_PERM_AUDIT_DENY_UNREGISTERED, "audit action DENY_UNREGISTERED");
    EXPECT_STR_EQ(entry.app_id, "com.kira.unknown", "audit app_id");

    /* Register app and confirm every permission starts DENIED. */
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.cam", 10001, 2000),
                  KIRA_PERM_OK, "register com.kira.cam");
    EXPECT_TRUE(kira_perm_has_app(broker, "com.kira.cam"), "has_app true");
    EXPECT_EQ_U64(kira_perm_app_count(broker), 1, "app count 1");
    EXPECT_EQ_U64(kira_perm_effective_mask(broker, "com.kira.cam", 2000), 0, "effective mask 0");

    for (int p = 0; p < KIRA_PERM_COUNT; p++) {
        kira_perm_state_t st = KIRA_PERM_STATE_GRANTED;
        EXPECT_EQ_INT(kira_perm_get_state(broker, "com.kira.cam", (kira_perm_t)p, &st),
                      KIRA_PERM_OK, "get_state default");
        EXPECT_EQ_INT(st, KIRA_PERM_STATE_DENIED, "default state is DENIED");

        EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.cam", (kira_perm_t)p, 2001, &dec),
                      KIRA_PERM_OK, "request default denied");
        EXPECT_TRUE(!dec.allowed, "default-deny blocks request");
        EXPECT_EQ_INT(dec.code, KIRA_PERM_DECISION_DENY, "default-deny decision DENY");
    }

    /* Duplicate registration rejected. */
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.cam", 10001, 2002),
                  KIRA_PERM_ERR_EXISTS, "duplicate register rejected");

    /* Invalid app IDs rejected. */
    EXPECT_EQ_INT(kira_perm_register_app(broker, "", 1, 2003),
                  KIRA_PERM_ERR_INVALID, "empty app_id rejected");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "bad app id", 1, 2003),
                  KIRA_PERM_ERR_INVALID, "space in app_id rejected");
    EXPECT_EQ_INT(kira_perm_register_app(broker, NULL, 1, 2003),
                  KIRA_PERM_ERR_INVALID, "NULL app_id rejected");

    /* Unregister app returns it to default-deny. */
    EXPECT_EQ_INT(kira_perm_grant(broker, "com.kira.cam", KIRA_PERM_CAMERA, 2100),
                  KIRA_PERM_OK, "grant camera");
    EXPECT_EQ_INT(kira_perm_unregister_app(broker, "com.kira.cam", 2200),
                  KIRA_PERM_OK, "unregister app");
    EXPECT_TRUE(!kira_perm_has_app(broker, "com.kira.cam"), "has_app false after unregister");
    EXPECT_EQ_U64(kira_perm_app_count(broker), 0, "app count 0 after unregister");
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.cam", KIRA_PERM_CAMERA, 2201, &dec),
                  KIRA_PERM_OK, "request after unregister");
    EXPECT_TRUE(!dec.allowed, "denied after unregister");
    free(broker);
}

/* --------------------------------------------------------------------------
 * 3. One-Time Token Consumption (ONCE -> PROMPT)
 * -------------------------------------------------------------------------- */

static void test_once_token_consumption(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    EXPECT_TRUE(broker != NULL, "alloc broker");
    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "init");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.maps", 10002, 1000),
                  KIRA_PERM_OK, "register maps");

    EXPECT_EQ_INT(kira_perm_grant_once(broker, "com.kira.maps", KIRA_PERM_LOCATION, 1100),
                  KIRA_PERM_OK, "grant_once location");

    kira_perm_state_t st = KIRA_PERM_STATE_DENIED;
    EXPECT_EQ_INT(kira_perm_get_state(broker, "com.kira.maps", KIRA_PERM_LOCATION, &st),
                  KIRA_PERM_OK, "get_state ONCE");
    EXPECT_EQ_INT(st, KIRA_PERM_STATE_ONCE, "state is ONCE");

    /* Effective mask includes ONCE. */
    EXPECT_EQ_U64(kira_perm_effective_mask(broker, "com.kira.maps", 1101),
                  KIRA_PERM_BIT(KIRA_PERM_LOCATION), "effective mask includes ONCE");

    /* Non-mutating check must NOT consume the ONCE token. */
    kira_perm_decision_t chk;
    EXPECT_EQ_INT(kira_perm_check(broker, "com.kira.maps", KIRA_PERM_LOCATION, 1102, &chk),
                  KIRA_PERM_OK, "check ONCE");
    EXPECT_TRUE(chk.allowed, "check ONCE allowed");
    EXPECT_EQ_INT(chk.prev_state, KIRA_PERM_STATE_ONCE, "check prev ONCE");
    EXPECT_EQ_INT(chk.next_state, KIRA_PERM_STATE_PROMPT, "check next PROMPT");
    EXPECT_TRUE(chk.token_id > 0, "ONCE has non-zero token_id");

    EXPECT_EQ_INT(kira_perm_get_state(broker, "com.kira.maps", KIRA_PERM_LOCATION, &st),
                  KIRA_PERM_OK, "state still ONCE after check");
    EXPECT_EQ_INT(st, KIRA_PERM_STATE_ONCE, "check did not consume ONCE");

    /* Enforcing request consumes ONCE -> PROMPT. */
    kira_perm_decision_t req1;
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.maps", KIRA_PERM_LOCATION, 1200, &req1),
                  KIRA_PERM_OK, "first request ONCE");
    EXPECT_TRUE(req1.allowed, "first request allowed");
    EXPECT_EQ_INT(req1.code, KIRA_PERM_DECISION_ALLOW, "first request ALLOW");
    EXPECT_EQ_INT(req1.prev_state, KIRA_PERM_STATE_ONCE, "prev ONCE");
    EXPECT_EQ_INT(req1.next_state, KIRA_PERM_STATE_PROMPT, "transitioned ONCE -> PROMPT");
    EXPECT_EQ_U64(req1.token_id, chk.token_id, "consumed token matches issued token");

    EXPECT_EQ_INT(kira_perm_get_state(broker, "com.kira.maps", KIRA_PERM_LOCATION, &st),
                  KIRA_PERM_OK, "get_state after consumption");
    EXPECT_EQ_INT(st, KIRA_PERM_STATE_PROMPT, "post-use state is PROMPT");
    EXPECT_EQ_U64(kira_perm_effective_mask(broker, "com.kira.maps", 1201),
                  0, "effective mask 0 after ONCE consumed");

    /* Second request is NOT allowed without interactive prompt approval. */
    kira_perm_decision_t req2;
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.maps", KIRA_PERM_LOCATION, 1202, &req2),
                  KIRA_PERM_OK, "second request after ONCE");
    EXPECT_TRUE(!req2.allowed, "second request denied/prompt required");
    EXPECT_EQ_INT(req2.code, KIRA_PERM_DECISION_PROMPT_REQUIRED, "PROMPT_REQUIRED");
    EXPECT_EQ_INT(req2.prev_state, KIRA_PERM_STATE_PROMPT, "prev PROMPT");
    EXPECT_EQ_INT(req2.next_state, KIRA_PERM_STATE_PROMPT, "stays PROMPT");

    /* Verify app record use_count and cleared token_id. */
    kira_perm_app_t rec;
    EXPECT_EQ_INT(kira_perm_get_app(broker, "com.kira.maps", &rec), KIRA_PERM_OK, "get_app");
    EXPECT_EQ_U64(rec.slots[KIRA_PERM_LOCATION].use_count, 1, "use_count == 1");
    EXPECT_EQ_U64(rec.slots[KIRA_PERM_LOCATION].token_id, 0, "token_id cleared after consume");
    EXPECT_EQ_U64(rec.slots[KIRA_PERM_LOCATION].last_used_ms, 1200, "last_used_ms updated");
    free(broker);
}

/* --------------------------------------------------------------------------
 * 4. Interactive Prompt Callback Flows
 * -------------------------------------------------------------------------- */

typedef struct {
    kira_perm_state_t next_choice;
    int               call_count;
    kira_perm_t       last_perm;
} mock_prompt_ctx_t;

static kira_perm_state_t mock_prompt_cb(
    const char *app_id,
    kira_perm_t perm,
    void *user_data
) {
    (void)app_id;
    mock_prompt_ctx_t *ctx = (mock_prompt_ctx_t *)user_data;
    ctx->call_count++;
    ctx->last_perm = perm;
    return ctx->next_choice;
}

static void test_prompt_callback_flows(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    EXPECT_TRUE(broker != NULL, "alloc broker");
    mock_prompt_ctx_t ctx = { KIRA_PERM_STATE_GRANTED, 0, KIRA_PERM_COUNT };

    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "init");
    EXPECT_EQ_INT(kira_perm_set_prompt_callback(broker, mock_prompt_cb, &ctx),
                  KIRA_PERM_OK, "set prompt cb");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.voice", 10003, 100),
                  KIRA_PERM_OK, "register voice");

    /* Case A: PROMPT -> user chooses GRANTED */
    EXPECT_EQ_INT(kira_perm_set_prompt(broker, "com.kira.voice", KIRA_PERM_MIC, 110),
                  KIRA_PERM_OK, "set MIC prompt");
    ctx.next_choice = KIRA_PERM_STATE_GRANTED;
    kira_perm_decision_t dec;
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.voice", KIRA_PERM_MIC, 120, &dec),
                  KIRA_PERM_OK, "request MIC prompt->GRANTED");
    EXPECT_TRUE(dec.allowed, "prompt->GRANTED allowed");
    EXPECT_EQ_INT(dec.next_state, KIRA_PERM_STATE_GRANTED, "persisted GRANTED");
    EXPECT_EQ_INT(ctx.call_count, 1, "callback invoked once");
    EXPECT_EQ_INT(ctx.last_perm, KIRA_PERM_MIC, "callback received MIC");

    /* Next request uses GRANTED directly without prompting again. */
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.voice", KIRA_PERM_MIC, 121, &dec),
                  KIRA_PERM_OK, "second MIC request");
    EXPECT_TRUE(dec.allowed, "second MIC request allowed");
    EXPECT_EQ_INT(ctx.call_count, 1, "callback NOT invoked again");

    /* Case B: PROMPT -> user chooses ONCE (consumed immediately -> PROMPT) */
    EXPECT_EQ_INT(kira_perm_set_prompt(broker, "com.kira.voice", KIRA_PERM_CLIPBOARD, 130),
                  KIRA_PERM_OK, "set CLIPBOARD prompt");
    ctx.next_choice = KIRA_PERM_STATE_ONCE;
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.voice", KIRA_PERM_CLIPBOARD, 140, &dec),
                  KIRA_PERM_OK, "request CLIPBOARD prompt->ONCE");
    EXPECT_TRUE(dec.allowed, "prompt->ONCE allowed");
    EXPECT_EQ_INT(dec.next_state, KIRA_PERM_STATE_PROMPT, "stays PROMPT after one-shot");
    EXPECT_TRUE(dec.token_id > 0, "one-shot token issued");

    /* Case C: PROMPT -> user chooses DENIED */
    EXPECT_EQ_INT(kira_perm_set_prompt(broker, "com.kira.voice", KIRA_PERM_FILES, 150),
                  KIRA_PERM_OK, "set FILES prompt");
    ctx.next_choice = KIRA_PERM_STATE_DENIED;
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.voice", KIRA_PERM_FILES, 160, &dec),
                  KIRA_PERM_OK, "request FILES prompt->DENIED");
    EXPECT_TRUE(!dec.allowed, "prompt->DENIED blocked");
    EXPECT_EQ_INT(dec.next_state, KIRA_PERM_STATE_DENIED, "persisted DENIED");

    /* Case D: PROMPT -> user dismisses (returns PROMPT) */
    EXPECT_EQ_INT(kira_perm_set_prompt(broker, "com.kira.voice", KIRA_PERM_GPU, 170),
                  KIRA_PERM_OK, "set GPU prompt");
    ctx.next_choice = KIRA_PERM_STATE_PROMPT;
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.voice", KIRA_PERM_GPU, 180, &dec),
                  KIRA_PERM_OK, "request GPU prompt->deferred");
    EXPECT_TRUE(!dec.allowed, "dismissed prompt not allowed");
    EXPECT_EQ_INT(dec.code, KIRA_PERM_DECISION_PROMPT_REQUIRED, "PROMPT_REQUIRED on dismiss");
    EXPECT_EQ_INT(dec.next_state, KIRA_PERM_STATE_PROMPT, "stays PROMPT on dismiss");
    free(broker);
}

/* --------------------------------------------------------------------------
 * 5. TTL Expiration, Revoke All & Capacity Limits
 * -------------------------------------------------------------------------- */

static void test_ttl_revoke_and_capacity(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    EXPECT_TRUE(broker != NULL, "alloc broker");
    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "init");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.net", 10004, 1000),
                  KIRA_PERM_OK, "register net");

    /* Grant NETWORK for 5000 ms (expires at t=6000). */
    EXPECT_EQ_INT(kira_perm_set_state(broker, "com.kira.net", KIRA_PERM_NETWORK,
                                      KIRA_PERM_STATE_GRANTED, 1000, 5000, "temp grant"),
                  KIRA_PERM_OK, "timed grant");

    kira_perm_decision_t dec;
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.net", KIRA_PERM_NETWORK, 5999, &dec),
                  KIRA_PERM_OK, "allowed before expiry");
    EXPECT_TRUE(dec.allowed, "allowed at 5999");

    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.net", KIRA_PERM_NETWORK, 6000, &dec),
                  KIRA_PERM_OK, "denied at exact expiry");
    EXPECT_TRUE(!dec.allowed, "denied at 6000");
    EXPECT_EQ_INT(dec.next_state, KIRA_PERM_STATE_DENIED, "expired transitions to DENIED");

    /* Prune expired grants across multiple permissions. */
    EXPECT_EQ_INT(kira_perm_set_state(broker, "com.kira.net", KIRA_PERM_GPU,
                                      KIRA_PERM_STATE_GRANTED, 7000, 100, "gpu ttl"),
                  KIRA_PERM_OK, "gpu timed grant");
    EXPECT_EQ_INT(kira_perm_set_state(broker, "com.kira.net", KIRA_PERM_FILES,
                                      KIRA_PERM_STATE_ONCE, 7000, 200, "files ttl"),
                  KIRA_PERM_OK, "files timed once");

    size_t expired = 0;
    EXPECT_EQ_INT(kira_perm_prune_expired(broker, 7150, &expired), KIRA_PERM_OK, "prune 7150");
    EXPECT_EQ_U64(expired, 1, "1 expired at 7150 (GPU)");
    EXPECT_EQ_INT(kira_perm_prune_expired(broker, 7250, &expired), KIRA_PERM_OK, "prune 7250");
    EXPECT_EQ_U64(expired, 1, "1 expired at 7250 (FILES)");

    /* Grant multiple and revoke all. */
    EXPECT_EQ_INT(kira_perm_grant(broker, "com.kira.net", KIRA_PERM_CAMERA, 8000), KIRA_PERM_OK, "grant cam");
    EXPECT_EQ_INT(kira_perm_grant(broker, "com.kira.net", KIRA_PERM_MIC, 8000), KIRA_PERM_OK, "grant mic");
    EXPECT_EQ_U64(kira_perm_effective_mask(broker, "com.kira.net", 8001),
                  KIRA_PERM_BIT(KIRA_PERM_CAMERA) | KIRA_PERM_BIT(KIRA_PERM_MIC),
                  "mask has camera+mic");
    EXPECT_EQ_INT(kira_perm_revoke_all(broker, "com.kira.net", 8100, "security lock"),
                  KIRA_PERM_OK, "revoke_all");
    EXPECT_EQ_U64(kira_perm_effective_mask(broker, "com.kira.net", 8101), 0, "mask 0 after revoke_all");

    /* Fill broker to KIRA_PERM_MAX_APPS and confirm KIRA_PERM_ERR_FULL. */
    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "reinit for capacity test");
    char name[32];
    for (size_t i = 0; i < KIRA_PERM_MAX_APPS; i++) {
        snprintf(name, sizeof(name), "app.%02u", (unsigned)i);
        EXPECT_EQ_INT(kira_perm_register_app(broker, name, (uint32_t)(20000 + i), 100),
                      KIRA_PERM_OK, "fill app slot");
    }
    EXPECT_EQ_U64(kira_perm_app_count(broker), KIRA_PERM_MAX_APPS, "at max capacity");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "app.overflow", 99999, 100),
                  KIRA_PERM_ERR_FULL, "overflow returns ERR_FULL");

    /* Freeing one slot allows new registration. */
    EXPECT_EQ_INT(kira_perm_unregister_app(broker, "app.10", 101), KIRA_PERM_OK, "unregister app.10");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "app.replacement", 99999, 102),
                  KIRA_PERM_OK, "replacement succeeds");
    free(broker);
}

/* --------------------------------------------------------------------------
 * 6. Bounded Audit Trail Ring Buffer, Filtering & Formatting
 * -------------------------------------------------------------------------- */

static void test_bounded_audit_trail(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    EXPECT_TRUE(broker != NULL, "alloc broker");
    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "init");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.alpha", 1, 10), KIRA_PERM_OK, "reg alpha");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.beta", 2, 11), KIRA_PERM_OK, "reg beta");
    EXPECT_EQ_INT(kira_perm_grant(broker, "com.kira.alpha", KIRA_PERM_GPU, 12), KIRA_PERM_OK, "grant alpha gpu");

    /* Generate enough events to wrap the 256-entry ring buffer. */
    const uint64_t extra_reqs = KIRA_PERM_AUDIT_CAPACITY + 44u;
    kira_perm_decision_t dec;
    for (uint64_t i = 0; i < extra_reqs; i++) {
        const char *app = (i % 5u == 0) ? "com.kira.beta" : "com.kira.alpha";
        EXPECT_EQ_INT(kira_perm_request(broker, app, KIRA_PERM_GPU, 1000 + i, &dec),
                      KIRA_PERM_OK, "ring wrap request");
    }

    /* Total events = 3 (reg alpha, reg beta, grant alpha) + 300 = 303. */
    uint64_t expected_total = 3u + extra_reqs;
    uint64_t expected_dropped = expected_total - KIRA_PERM_AUDIT_CAPACITY;

    EXPECT_EQ_U64(kira_perm_audit_count(broker), KIRA_PERM_AUDIT_CAPACITY, "audit bounded at 256");
    EXPECT_EQ_U64(kira_perm_audit_total(broker), expected_total, "audit total exact");
    EXPECT_EQ_U64(kira_perm_audit_dropped(broker), expected_dropped, "audit dropped exact");

    /* Chronological indexing: index 0 is oldest retained (seq = expected_dropped + 1). */
    kira_perm_audit_entry_t oldest, newest;
    EXPECT_EQ_INT(kira_perm_audit_get(broker, 0, &oldest), KIRA_PERM_OK, "get oldest");
    EXPECT_EQ_U64(oldest.seq, expected_dropped + 1u, "oldest seq matches");

    EXPECT_EQ_INT(kira_perm_audit_get(broker, KIRA_PERM_AUDIT_CAPACITY - 1u, &newest),
                  KIRA_PERM_OK, "get newest");
    EXPECT_EQ_U64(newest.seq, expected_total, "newest seq matches");
    EXPECT_EQ_INT(kira_perm_audit_get(broker, KIRA_PERM_AUDIT_CAPACITY, &newest),
                  KIRA_PERM_ERR_NOT_FOUND, "out-of-range index returns NOT_FOUND");

    /* Recent entries are newest-first. */
    kira_perm_audit_entry_t recent[4];
    size_t recent_n = 0;
    EXPECT_EQ_INT(kira_perm_audit_get_recent(broker, recent, 4, &recent_n),
                  KIRA_PERM_OK, "get_recent 4");
    EXPECT_EQ_U64(recent_n, 4, "recent count 4");
    EXPECT_EQ_U64(recent[0].seq, expected_total, "recent[0] is newest");
    EXPECT_EQ_U64(recent[1].seq, expected_total - 1u, "recent[1] is newest-1");
    EXPECT_EQ_U64(recent[3].seq, expected_total - 3u, "recent[3] is newest-3");

    /* Filter by app_id returns chronological entries for com.kira.beta only. */
    kira_perm_audit_entry_t beta_entries[16];
    size_t beta_n = 0;
    EXPECT_EQ_INT(kira_perm_audit_filter_app(broker, "com.kira.beta", beta_entries, 16, &beta_n),
                  KIRA_PERM_OK, "filter beta");
    EXPECT_EQ_U64(beta_n, 16, "capped at max_entries=16");
    for (size_t i = 0; i < beta_n; i++) {
        EXPECT_STR_EQ(beta_entries[i].app_id, "com.kira.beta", "filtered app is beta");
        if (i > 0) {
            EXPECT_TRUE(beta_entries[i].seq > beta_entries[i - 1].seq, "filtered chronological");
        }
    }

    /* Formatting audit entry & buffer-too-small handling. */
    char line[256];
    EXPECT_EQ_INT(kira_perm_format_audit_entry(&newest, line, sizeof(line)),
                  KIRA_PERM_OK, "format audit entry");
    EXPECT_TRUE(strstr(line, "com.kira.alpha") != NULL, "formatted line contains app_id");
    EXPECT_TRUE(strstr(line, "GPU") != NULL, "formatted line contains perm");

    char tiny[8];
    EXPECT_EQ_INT(kira_perm_format_audit_entry(&newest, tiny, sizeof(tiny)),
                  KIRA_PERM_ERR_BUF_TOO_SMALL, "tiny buffer rejected");

    /* Stats consistency. */
    kira_perm_stats_t stats;
    EXPECT_EQ_INT(kira_perm_get_stats(broker, &stats), KIRA_PERM_OK, "get_stats");
    EXPECT_EQ_U64(stats.registered_apps, 2, "stats apps == 2");
    EXPECT_EQ_U64(stats.total_allows + stats.total_denies, extra_reqs, "allows+denies == requests");
    EXPECT_EQ_U64(stats.audit_stored, KIRA_PERM_AUDIT_CAPACITY, "stats audit_stored");
    EXPECT_EQ_U64(stats.audit_dropped, expected_dropped, "stats audit_dropped");

    /* Clear audit trail. */
    EXPECT_EQ_INT(kira_perm_audit_clear(broker), KIRA_PERM_OK, "audit clear");
    EXPECT_EQ_U64(kira_perm_audit_count(broker), 0, "audit count 0 after clear");
    EXPECT_EQ_U64(kira_perm_audit_total(broker), 0, "audit total 0 after clear");
    free(broker);
}

/* --------------------------------------------------------------------------
 * 7. Null / Invalid Argument Robustness
 * -------------------------------------------------------------------------- */

static void test_invalid_arguments(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    EXPECT_TRUE(broker != NULL, "alloc broker");
    kira_perm_decision_t dec;
    kira_perm_state_t st;
    size_t n = 0;

    EXPECT_EQ_INT(kira_perm_broker_init(NULL), KIRA_PERM_ERR_INVALID, "init NULL");
    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "init valid");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.x", 1, 1), KIRA_PERM_OK, "reg x");

    EXPECT_EQ_INT(kira_perm_get_state(broker, "com.kira.x", KIRA_PERM_COUNT, &st),
                  KIRA_PERM_ERR_INVALID, "get_state invalid perm");
    EXPECT_EQ_INT(kira_perm_set_state(broker, "com.kira.x", KIRA_PERM_CAMERA,
                                      (kira_perm_state_t)99, 1, 0, NULL),
                  KIRA_PERM_ERR_INVALID, "set_state invalid state");
    EXPECT_EQ_INT(kira_perm_request(broker, "com.kira.x", KIRA_PERM_CAMERA, 1, NULL),
                  KIRA_PERM_ERR_INVALID, "request NULL decision");
    EXPECT_EQ_INT(kira_perm_check(broker, "com.kira.x", KIRA_PERM_CAMERA, 1, NULL),
                  KIRA_PERM_ERR_INVALID, "check NULL decision");
    EXPECT_EQ_INT(kira_perm_request(NULL, "com.kira.x", KIRA_PERM_CAMERA, 1, &dec),
                  KIRA_PERM_ERR_INVALID, "request NULL broker");
    EXPECT_EQ_INT(kira_perm_audit_get_recent(broker, NULL, 4, &n),
                  KIRA_PERM_ERR_INVALID, "get_recent NULL buffer with max>0");
    EXPECT_EQ_INT(kira_perm_get_stats(broker, NULL), KIRA_PERM_ERR_INVALID, "get_stats NULL");
    free(broker);
}

/* --------------------------------------------------------------------------
 * 8. Security Hardening: Fail-Closed Deny, Control Chars & Oversized Strings
 * -------------------------------------------------------------------------- */

static void test_security_hardening(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    EXPECT_TRUE(broker != NULL, "alloc broker");
    EXPECT_EQ_INT(kira_perm_broker_init(broker), KIRA_PERM_OK, "init sec broker");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira.sec", 10010, 10),
                  KIRA_PERM_OK, "register sec app");

    /* 1. Fail-closed permission name parsing (empty, unknown, control chars, oversized) */
    char huge_name[64];
    memset(huge_name, 'A', sizeof(huge_name) - 1u);
    huge_name[sizeof(huge_name) - 1u] = '\0';

    const char *bad_perms[] = { "", "UNKNOWN_PERM", "CAMERA\n", "CAMERA\r", "CAM\x01", huge_name };
    for (size_t i = 0; i < sizeof(bad_perms) / sizeof(bad_perms[0]); i++) {
        kira_perm_t out_p = KIRA_PERM_CAMERA;
        EXPECT_TRUE(!kira_perm_from_name(bad_perms[i], &out_p), "reject malformed perm name");
        EXPECT_EQ_INT(out_p, KIRA_PERM_COUNT, "fail-closed out_perm sentinel");
    }

    /* 2. Fail-closed state name parsing always resets out_state to DENIED */
    const char *bad_states[] = { "", "ALLOW_ALL", "GRANTED\n", "ONCE\x1b", huge_name };
    for (size_t i = 0; i < sizeof(bad_states) / sizeof(bad_states[0]); i++) {
        kira_perm_state_t out_s = KIRA_PERM_STATE_GRANTED;
        EXPECT_TRUE(!kira_perm_state_from_name(bad_states[i], &out_s), "reject malformed state name");
        EXPECT_EQ_INT(out_s, KIRA_PERM_STATE_DENIED, "fail-closed out_state DENIED");
    }

    /* 3. Fail-closed decision outputs on invalid check/request arguments */
    kira_perm_decision_t dec;
    dec.allowed = true;
    dec.code = KIRA_PERM_DECISION_ALLOW;
    EXPECT_EQ_INT(kira_perm_check(broker, "com.kira.sec", KIRA_PERM_COUNT, 100, &dec),
                  KIRA_PERM_ERR_INVALID, "check invalid perm fails");
    EXPECT_TRUE(!dec.allowed && dec.code == KIRA_PERM_DECISION_DENY, "check fail-closed DENY");

    dec.allowed = true;
    dec.code = KIRA_PERM_DECISION_ALLOW;
    EXPECT_EQ_INT(kira_perm_request(broker, "bad\napp", KIRA_PERM_CAMERA, 100, &dec),
                  KIRA_PERM_ERR_INVALID, "request control-char app_id fails");
    EXPECT_TRUE(!dec.allowed && dec.code == KIRA_PERM_DECISION_DENY, "request fail-closed DENY");

    /* 4. Control chars and oversized strings rejected in app_id and reason */
    char huge_app[KIRA_PERM_APP_ID_MAX + 8];
    memset(huge_app, 'x', sizeof(huge_app) - 1u);
    huge_app[sizeof(huge_app) - 1u] = '\0';
    EXPECT_EQ_INT(kira_perm_register_app(broker, huge_app, 1, 20),
                  KIRA_PERM_ERR_INVALID, "oversized app_id rejected");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira\x1b[31m", 1, 20),
                  KIRA_PERM_ERR_INVALID, "ESC control char in app_id rejected");
    EXPECT_EQ_INT(kira_perm_register_app(broker, "com.kira\x7f", 1, 20),
                  KIRA_PERM_ERR_INVALID, "DEL char in app_id rejected");

    char huge_reason[KIRA_PERM_DETAIL_MAX + 8];
    memset(huge_reason, 'r', sizeof(huge_reason) - 1u);
    huge_reason[sizeof(huge_reason) - 1u] = '\0';
    EXPECT_EQ_INT(kira_perm_set_state(broker, "com.kira.sec", KIRA_PERM_CAMERA,
                                      KIRA_PERM_STATE_GRANTED, 30, 0, "ok\nforged"),
                  KIRA_PERM_ERR_INVALID, "newline in reason rejected");
    EXPECT_EQ_INT(kira_perm_set_state(broker, "com.kira.sec", KIRA_PERM_CAMERA,
                                      KIRA_PERM_STATE_GRANTED, 30, 0, huge_reason),
                  KIRA_PERM_ERR_INVALID, "oversized reason rejected");
    EXPECT_EQ_INT(kira_perm_revoke_all(broker, "com.kira.sec", 31, "bad\rreason"),
                  KIRA_PERM_ERR_INVALID, "CR in revoke_all reason rejected");

    /* 5. Audit entry formatter rejects control chars in detail */
    kira_perm_audit_entry_t forged;
    memset(&forged, 0, sizeof(forged));
    memcpy(forged.app_id, "com.kira.sec", 13);
    memcpy(forged.detail, "line1\nline2", 12);
    char fmt_buf[256];
    EXPECT_EQ_INT(kira_perm_format_audit_entry(&forged, fmt_buf, sizeof(fmt_buf)),
                  KIRA_PERM_ERR_INVALID, "format_audit_entry rejects newline in detail");
    free(broker);
}

int main(void) {
    test_names_and_parsing();
    test_default_deny_and_lifecycle();
    test_once_token_consumption();
    test_prompt_callback_flows();
    test_ttl_revoke_and_capacity();
    test_bounded_audit_trail();
    test_invalid_arguments();
    test_security_hardening();

    printf("test_perm: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
