#include "kira_idle.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_tests_run++;                                                            \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
            g_tests_failed++;                                                     \
            return;                                                               \
        }                                                                         \
    } while (0)

typedef struct {
    kira_idle_state_t  from;
    kira_idle_state_t  to;
    kira_idle_reason_t reason;
    uint64_t           ts;
} transition_record_t;

typedef struct {
    transition_record_t items[32];
    size_t              count;
} transition_log_t;

static void record_transition(kira_idle_state_t from_state,
                              kira_idle_state_t to_state,
                              kira_idle_reason_t reason,
                              uint64_t timestamp_ms,
                              void *user_data) {
    transition_log_t *log = (transition_log_t *)user_data;
    if (log != NULL && log->count < 32U) {
        log->items[log->count].from   = from_state;
        log->items[log->count].to     = to_state;
        log->items[log->count].reason = reason;
        log->items[log->count].ts     = timestamp_ms;
        log->count++;
    }
}

static void test_default_progression(void) {
    kira_idle_manager_t mgr;
    transition_log_t log;
    memset(&log, 0, sizeof(log));

    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms     = 10000ULL;
    cfg.lock_timeout_ms    = 30000ULL;
    cfg.suspend_timeout_ms = 60000ULL;

    CHECK(kira_idle_init(&mgr, &cfg, 1000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_set_callback(&mgr, record_transition, &log) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);
    CHECK(kira_idle_get_brightness_pct(&mgr) == 100U);

    /* Before dim timeout */
    CHECK(kira_idle_tick(&mgr, 10999ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);
    CHECK(kira_idle_get_idle_ms(&mgr, 10999ULL) == 9999ULL);

    /* Hit dim timeout -> DIMMED */
    CHECK(kira_idle_tick(&mgr, 11000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_DIMMED);
    CHECK(kira_idle_get_brightness_pct(&mgr) == 20U);

    /* Hit lock timeout -> LOCKED */
    CHECK(kira_idle_tick(&mgr, 31000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);

    /* Hit suspend timeout -> SUSPENDED */
    CHECK(kira_idle_tick(&mgr, 61000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_SUSPENDED);
    CHECK(kira_idle_get_brightness_pct(&mgr) == 0U);

    /* Verify exact ordered transitions */
    CHECK(log.count == 3U);
    CHECK(log.items[0].from == KIRA_IDLE_ACTIVE && log.items[0].to == KIRA_IDLE_DIMMED);
    CHECK(log.items[1].from == KIRA_IDLE_DIMMED && log.items[1].to == KIRA_IDLE_LOCKED);
    CHECK(log.items[2].from == KIRA_IDLE_LOCKED && log.items[2].to == KIRA_IDLE_SUSPENDED);
    CHECK(log.items[0].reason == KIRA_IDLE_REASON_TIMEOUT);
    CHECK(log.items[1].reason == KIRA_IDLE_REASON_TIMEOUT);
    CHECK(log.items[2].reason == KIRA_IDLE_REASON_TIMEOUT);

    /* Verify state time accounting */
    kira_idle_stats_t stats;
    CHECK(kira_idle_get_stats(&mgr, &stats) == KIRA_IDLE_OK);
    CHECK(stats.time_in_state_ms[KIRA_IDLE_ACTIVE] == 10000ULL);
    CHECK(stats.time_in_state_ms[KIRA_IDLE_DIMMED] == 20000ULL);
    CHECK(stats.time_in_state_ms[KIRA_IDLE_LOCKED] == 30000ULL);
    CHECK(stats.dim_count == 1U && stats.lock_count == 1U && stats.suspend_count == 1U);
}

static void test_single_large_tick_steps_cleanly(void) {
    kira_idle_manager_t mgr;
    transition_log_t log;
    memset(&log, 0, sizeof(log));

    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms     = 5000ULL;
    cfg.lock_timeout_ms    = 15000ULL;
    cfg.suspend_timeout_ms = 30000ULL;

    CHECK(kira_idle_init(&mgr, &cfg, 0ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_set_callback(&mgr, record_transition, &log) == KIRA_IDLE_OK);

    /* Jump past all three timeouts in a single tick */
    CHECK(kira_idle_tick(&mgr, 40000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_SUSPENDED);

    /* Must still fire ACTIVE->DIMMED, DIMMED->LOCKED, LOCKED->SUSPENDED in order */
    CHECK(log.count == 3U);
    CHECK(log.items[0].from == KIRA_IDLE_ACTIVE && log.items[0].to == KIRA_IDLE_DIMMED);
    CHECK(log.items[1].from == KIRA_IDLE_DIMMED && log.items[1].to == KIRA_IDLE_LOCKED);
    CHECK(log.items[2].from == KIRA_IDLE_LOCKED && log.items[2].to == KIRA_IDLE_SUSPENDED);
}

static void test_activity_wakes_dimmed_but_not_locked(void) {
    kira_idle_manager_t mgr;
    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms     = 10000ULL;
    cfg.lock_timeout_ms    = 20000ULL;
    cfg.suspend_timeout_ms = 40000ULL;

    CHECK(kira_idle_init(&mgr, &cfg, 0ULL) == KIRA_IDLE_OK);

    /* Reach DIMMED */
    CHECK(kira_idle_tick(&mgr, 10000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_DIMMED);

    /* Pointer activity wakes back to ACTIVE and resets timer */
    CHECK(kira_idle_report_activity(&mgr, 12000ULL, KIRA_ACTIVITY_POINTER) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);
    CHECK(kira_idle_get_idle_ms(&mgr, 12000ULL) == 0ULL);

    /* Reach LOCKED (12000 + 20000 = 32000) */
    CHECK(kira_idle_tick(&mgr, 32000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);

    /* Keyboard activity on lock screen must NOT bypass lock, but resets suspend timer */
    CHECK(kira_idle_report_activity(&mgr, 35000ULL, KIRA_ACTIVITY_KEYBOARD) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);

    /* 35000 + 39999 = 74999: still LOCKED, not SUSPENDED */
    CHECK(kira_idle_tick(&mgr, 74999ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);

    /* Explicit unlock returns to ACTIVE */
    CHECK(kira_idle_unlock(&mgr, 75000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);

    /* Unlocking when already ACTIVE fails with ERR_STATE */
    CHECK(kira_idle_unlock(&mgr, 75001ULL) == KIRA_IDLE_ERR_STATE);
}

static void test_inhibit_tokens_and_refcounting(void) {
    kira_idle_manager_t mgr;
    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms     = 10000ULL;
    cfg.lock_timeout_ms    = 20000ULL;
    cfg.suspend_timeout_ms = 30000ULL;

    CHECK(kira_idle_init(&mgr, &cfg, 0ULL) == KIRA_IDLE_OK);

    uint32_t tok_game1 = 0U, tok_game2 = 0U, tok_media = 0U, tok_dl = 0U;

    /* Acquire gaming, media, and download tokens */
    CHECK(kira_idle_inhibit_acquire(&mgr, INHIBIT_GAMING, "kira-run", "Vulkan game", 1000ULL, &tok_game1) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_acquire(&mgr, INHIBIT_GAMING, "kira-run", "Controller active", 1500ULL, &tok_game2) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_acquire(&mgr, INHIBIT_MEDIA, "kira-media", "Video playback", 2000ULL, &tok_media) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_acquire(&mgr, INHIBIT_DOWNLOAD, "kira-pkg", "System update", 2500ULL, &tok_dl) == KIRA_IDLE_OK);

    /* Addref on tok_media -> refcount 2 */
    CHECK(kira_idle_inhibit_addref(&mgr, tok_media) == KIRA_IDLE_OK);

    CHECK(kira_idle_inhibit_count(&mgr, INHIBIT_GAMING) == 2U);
    CHECK(kira_idle_inhibit_count(&mgr, INHIBIT_MEDIA) == 2U);
    CHECK(kira_idle_inhibit_count(&mgr, INHIBIT_DOWNLOAD) == 1U);
    CHECK(kira_idle_inhibit_total_count(&mgr) == 5U);
    CHECK(kira_idle_is_inhibited(&mgr, KIRA_IDLE_DIMMED));
    CHECK(kira_idle_is_inhibited(&mgr, KIRA_IDLE_LOCKED));
    CHECK(kira_idle_is_inhibited(&mgr, KIRA_IDLE_SUSPENDED));

    /* Long idle while inhibited -> must remain ACTIVE */
    CHECK(kira_idle_tick(&mgr, 100000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);

    /* Release one ref on tok_media -> still 1 ref remaining */
    CHECK(kira_idle_inhibit_release(&mgr, tok_media, 101000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_count(&mgr, INHIBIT_MEDIA) == 1U);

    kira_inhibit_token_t info;
    CHECK(kira_idle_inhibit_get(&mgr, tok_media, &info) == KIRA_IDLE_OK);
    CHECK(info.ref_count == 1U);
    CHECK(strcmp(info.owner, "kira-media") == 0);
    CHECK(strcmp(info.reason, "Video playback") == 0);

    /* Release remaining refs */
    CHECK(kira_idle_inhibit_release(&mgr, tok_media, 102000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_release(&mgr, tok_game1, 102000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_release(&mgr, tok_game2, 102000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_count(&mgr, INHIBIT_GAMING) == 0U);
    CHECK(kira_idle_inhibit_count(&mgr, INHIBIT_MEDIA) == 0U);

    /* INHIBIT_DOWNLOAD is still active -> still blocked */
    CHECK(kira_idle_tick(&mgr, 103000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);

    /* Release last token -> next tick transitions cleanly */
    CHECK(kira_idle_inhibit_release(&mgr, tok_dl, 104000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_total_count(&mgr) == 0U);
    CHECK(!kira_idle_is_inhibited(&mgr, KIRA_IDLE_DIMMED));
    CHECK(!kira_idle_is_inhibited(&mgr, KIRA_IDLE_SUSPENDED));

    /* Double release returns NOT_FOUND */
    CHECK(kira_idle_inhibit_release(&mgr, tok_dl, 104000ULL) == KIRA_IDLE_ERR_NOT_FOUND);

    CHECK(kira_idle_tick(&mgr, 105000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_SUSPENDED);
}

static void test_granular_inhibit_and_ttl_expiry(void) {
    kira_idle_manager_t mgr;
    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms     = 5000ULL;
    cfg.lock_timeout_ms    = 10000ULL;
    cfg.suspend_timeout_ms = 20000ULL;

    CHECK(kira_idle_init(&mgr, &cfg, 0ULL) == KIRA_IDLE_OK);

    /* Download blocks ONLY suspend, with a 30s TTL */
    uint32_t tok_dl = 0U;
    CHECK(kira_idle_inhibit_acquire_ex(&mgr,
                                       INHIBIT_DOWNLOAD,
                                       KIRA_INHIBIT_BLOCK_SUSPEND,
                                       30000ULL,
                                       "kira-ota",
                                       "Downloading image",
                                       1000ULL,
                                       &tok_dl) == KIRA_IDLE_OK);

    CHECK(!kira_idle_is_inhibited(&mgr, KIRA_IDLE_DIMMED));
    CHECK(!kira_idle_is_inhibited(&mgr, KIRA_IDLE_LOCKED));
    CHECK(kira_idle_is_inhibited(&mgr, KIRA_IDLE_SUSPENDED));

    /* Should dim at 5s and lock at 10s, but NOT suspend at 25s */
    CHECK(kira_idle_tick(&mgr, 5000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_DIMMED);
    CHECK(kira_idle_tick(&mgr, 10000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);
    CHECK(kira_idle_tick(&mgr, 25000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);

    /* At 31000ms (1000 + 30000), TTL expires -> immediately suspends */
    CHECK(kira_idle_tick(&mgr, 31000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_SUSPENDED);
    CHECK(kira_idle_inhibit_total_count(&mgr) == 0U);

    kira_idle_stats_t stats;
    CHECK(kira_idle_get_stats(&mgr, &stats) == KIRA_IDLE_OK);
    CHECK(stats.inhibits_expired == 1U);
}

static void test_inhibit_wakes_dimmed_and_reset_on_uninhibit(void) {
    kira_idle_manager_t mgr;
    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms          = 5000ULL;
    cfg.lock_timeout_ms         = 15000ULL;
    cfg.suspend_timeout_ms      = 30000ULL;
    cfg.reset_idle_on_uninhibit = true;

    CHECK(kira_idle_init(&mgr, &cfg, 0ULL) == KIRA_IDLE_OK);

    /* Transition to DIMMED */
    CHECK(kira_idle_tick(&mgr, 5000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_DIMMED);

    /* Acquiring INHIBIT_MEDIA wakes DIMMED -> ACTIVE immediately */
    uint32_t tok = 0U;
    CHECK(kira_idle_inhibit_acquire(&mgr, INHIBIT_MEDIA, "mpv", "Movie", 6000ULL, &tok) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);

    /* Release after 60s -> idle timer resets to 66000ms */
    CHECK(kira_idle_inhibit_release(&mgr, tok, 66000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_tick(&mgr, 70999ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);
    CHECK(kira_idle_tick(&mgr, 71000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_DIMMED);
}

static void test_manual_lock_suspend_and_resume(void) {
    kira_idle_manager_t mgr;
    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.lock_on_resume = true;

    CHECK(kira_idle_init(&mgr, &cfg, 0ULL) == KIRA_IDLE_OK);

    uint32_t tok = 0U;
    CHECK(kira_idle_inhibit_acquire(&mgr, INHIBIT_GAMING, "game", "Playing", 100ULL, &tok) == KIRA_IDLE_OK);

    /* Non-forced suspend is blocked by inhibitor */
    CHECK(kira_idle_suspend_now(&mgr, 200ULL, false) == KIRA_IDLE_ERR_INHIBITED);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);

    /* Manual lock overrides inhibitor */
    CHECK(kira_idle_lock_now(&mgr, 300ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);

    /* Forced suspend succeeds even when inhibited */
    CHECK(kira_idle_suspend_now(&mgr, 400ULL, true) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_SUSPENDED);

    /* Resume enters LOCKED when lock_on_resume == true */
    CHECK(kira_idle_resume(&mgr, 5000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_LOCKED);

    /* Unlock transitions to ACTIVE */
    CHECK(kira_idle_unlock(&mgr, 6000ULL) == KIRA_IDLE_OK);
    CHECK(kira_idle_get_state(&mgr) == KIRA_IDLE_ACTIVE);
}

static void test_deadline_prediction_and_validation(void) {
    kira_idle_manager_t mgr;
    kira_idle_config_t bad;
    kira_idle_default_config(&bad);
    bad.dim_timeout_ms  = 20000ULL;
    bad.lock_timeout_ms = 10000ULL; /* invalid: lock < dim */
    CHECK(kira_idle_init(&mgr, &bad, 0ULL) == KIRA_IDLE_ERR_CONFIG);

    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms     = 0ULL;     /* dimming disabled */
    cfg.lock_timeout_ms    = 15000ULL;
    cfg.suspend_timeout_ms = 45000ULL;
    CHECK(kira_idle_init(&mgr, &cfg, 1000ULL) == KIRA_IDLE_OK);

    uint64_t wait_ms = 0ULL;
    kira_idle_state_t next = KIRA_IDLE_ACTIVE;
    CHECK(kira_idle_time_until_next_ms(&mgr, 6000ULL, &wait_ms, &next) == KIRA_IDLE_OK);
    CHECK(next == KIRA_IDLE_LOCKED);
    CHECK(wait_ms == 10000ULL);

    /* Monotonic time violation rejected */
    CHECK(kira_idle_tick(&mgr, 500ULL) == KIRA_IDLE_ERR_TIME);

    /* Name helpers */
    CHECK(strcmp(kira_idle_state_name(KIRA_IDLE_ACTIVE), "ACTIVE") == 0);
    CHECK(strcmp(kira_idle_state_name(KIRA_IDLE_DIMMED), "DIMMED") == 0);
    CHECK(strcmp(kira_idle_state_name(KIRA_IDLE_LOCKED), "LOCKED") == 0);
    CHECK(strcmp(kira_idle_state_name(KIRA_IDLE_SUSPENDED), "SUSPENDED") == 0);
    CHECK(strcmp(kira_inhibit_kind_name(INHIBIT_GAMING), "INHIBIT_GAMING") == 0);
    CHECK(strcmp(kira_inhibit_kind_name(INHIBIT_MEDIA), "INHIBIT_MEDIA") == 0);
    CHECK(strcmp(kira_inhibit_kind_name(INHIBIT_DOWNLOAD), "INHIBIT_DOWNLOAD") == 0);
    CHECK(strcmp(kira_idle_reason_name(KIRA_IDLE_REASON_TIMEOUT), "TIMEOUT") == 0);
}

static void test_inhibit_table_capacity(void) {
    kira_idle_manager_t mgr;
    CHECK(kira_idle_init(&mgr, NULL, 0ULL) == KIRA_IDLE_OK);

    uint32_t ids[KIRA_IDLE_MAX_INHIBITORS];
    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        kira_inhibit_kind_t kind = (kira_inhibit_kind_t)(i % INHIBIT_KIND_COUNT);
        CHECK(kira_idle_inhibit_acquire(&mgr, kind, "stress", "slot", (uint64_t)i, &ids[i]) == KIRA_IDLE_OK);
    }

    uint32_t overflow_id = 0U;
    CHECK(kira_idle_inhibit_acquire(&mgr, INHIBIT_GAMING, "stress", "full", 1000ULL, &overflow_id) == KIRA_IDLE_ERR_FULL);

    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        CHECK(kira_idle_inhibit_release(&mgr, ids[i], 2000ULL) == KIRA_IDLE_OK);
    }
    CHECK(kira_idle_inhibit_total_count(&mgr) == 0U);
}

static void test_overflow_and_ttl_deadline_hardening(void) {
    /* 1. Saturate now_ms + ttl_ms at UINT64_MAX */
    kira_idle_manager_t mgr;
    uint64_t near_max = UINT64_MAX - 100ULL;
    CHECK(kira_idle_init(&mgr, NULL, near_max) == KIRA_IDLE_OK);

    uint32_t tok_sat = 0U;
    CHECK(kira_idle_inhibit_acquire_ex(&mgr,
                                       INHIBIT_DOWNLOAD,
                                       KIRA_INHIBIT_BLOCK_SUSPEND,
                                       500ULL,
                                       "ota",
                                       "overflow-ttl",
                                       near_max,
                                       &tok_sat) == KIRA_IDLE_OK);
    kira_inhibit_token_t info;
    CHECK(kira_idle_inhibit_get(&mgr, tok_sat, &info) == KIRA_IDLE_OK);
    CHECK(info.expires_at_ms == UINT64_MAX);

    /* 2. Saturate kira_idle_inhibit_total_count() at UINT32_MAX */
    CHECK(kira_idle_init(&mgr, NULL, 0ULL) == KIRA_IDLE_OK);
    mgr.category_ref_count[INHIBIT_GAMING]   = UINT32_MAX - 5U;
    mgr.category_ref_count[INHIBIT_MEDIA]    = 10U;
    mgr.category_ref_count[INHIBIT_DOWNLOAD] = 100U;
    CHECK(kira_idle_inhibit_total_count(&mgr) == UINT32_MAX);

    /* 3. kira_idle_time_until_next_ms() honors earliest active finite expires_at_ms > now_ms */
    kira_idle_config_t cfg;
    kira_idle_default_config(&cfg);
    cfg.dim_timeout_ms     = 5000ULL;
    cfg.lock_timeout_ms    = 15000ULL;
    cfg.suspend_timeout_ms = 30000ULL;
    CHECK(kira_idle_init(&mgr, &cfg, 1000ULL) == KIRA_IDLE_OK);

    uint32_t tok_inf = 0U, tok_late = 0U, tok_early = 0U;
    CHECK(kira_idle_inhibit_acquire_ex(&mgr, INHIBIT_GAMING, KIRA_INHIBIT_BLOCK_ALL,
                                       0ULL, "game", "no-ttl", 1000ULL, &tok_inf) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_acquire_ex(&mgr, INHIBIT_MEDIA, KIRA_INHIBIT_BLOCK_ALL,
                                       12000ULL, "mpv", "late-ttl", 1000ULL, &tok_late) == KIRA_IDLE_OK);
    CHECK(kira_idle_inhibit_acquire_ex(&mgr, INHIBIT_DOWNLOAD, KIRA_INHIBIT_BLOCK_ALL,
                                       4000ULL, "pkg", "early-ttl", 1000ULL, &tok_early) == KIRA_IDLE_OK);

    uint64_t wait_ms = 0ULL;
    kira_idle_state_t next = KIRA_IDLE_SUSPENDED;
    /* All transitions blocked; earliest finite expiry is 1000 + 4000 = 5000 -> wait 4000 */
    CHECK(kira_idle_time_until_next_ms(&mgr, 1000ULL, &wait_ms, &next) == KIRA_IDLE_OK);
    CHECK(wait_ms == 4000ULL);
    CHECK(next == KIRA_IDLE_ACTIVE);

    /* Unblocked transition at 15000ms (LOCKED), but earlier finite token expires at +3000ms */
    CHECK(kira_idle_init(&mgr, &cfg, 1000ULL) == KIRA_IDLE_OK);
    uint32_t tok_dim = 0U;
    CHECK(kira_idle_inhibit_acquire_ex(&mgr, INHIBIT_MEDIA, KIRA_INHIBIT_BLOCK_DIM,
                                       3000ULL, "mpv", "short-dim-block", 1000ULL, &tok_dim) == KIRA_IDLE_OK);
    CHECK(kira_idle_time_until_next_ms(&mgr, 1000ULL, &wait_ms, &next) == KIRA_IDLE_OK);
    CHECK(wait_ms == 3000ULL);
    CHECK(next == KIRA_IDLE_ACTIVE);

    /* Unblocked transition earlier (DIMMED in 5000ms) beats later TTL expiry (20000ms) */
    CHECK(kira_idle_init(&mgr, &cfg, 1000ULL) == KIRA_IDLE_OK);
    uint32_t tok_susp = 0U;
    CHECK(kira_idle_inhibit_acquire_ex(&mgr, INHIBIT_DOWNLOAD, KIRA_INHIBIT_BLOCK_SUSPEND,
                                       20000ULL, "pkg", "long-susp-block", 1000ULL, &tok_susp) == KIRA_IDLE_OK);
    CHECK(kira_idle_time_until_next_ms(&mgr, 1000ULL, &wait_ms, &next) == KIRA_IDLE_OK);
    CHECK(wait_ms == 5000ULL);
    CHECK(next == KIRA_IDLE_DIMMED);
}

int main(void) {
    test_default_progression();
    test_single_large_tick_steps_cleanly();
    test_activity_wakes_dimmed_but_not_locked();
    test_inhibit_tokens_and_refcounting();
    test_granular_inhibit_and_ttl_expiry();
    test_inhibit_wakes_dimmed_and_reset_on_uninhibit();
    test_manual_lock_suspend_and_resume();
    test_deadline_prediction_and_validation();
    test_inhibit_table_capacity();
    test_overflow_and_ttl_deadline_hardening();

    if (g_tests_failed == 0) {
        printf("PASS: test_idle (%d checks passed, 0 failed)\n", g_tests_run);
        return 0;
    }
    fprintf(stderr, "FAIL: test_idle (%d/%d checks failed)\n", g_tests_failed, g_tests_run);
    return 1;
}
