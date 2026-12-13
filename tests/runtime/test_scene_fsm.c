#define _POSIX_C_SOURCE 200809L

#include "kira_scene_fsm.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define ASSERT_TRUE(cond, msg)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);          \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_table_init_and_register(void) {
    kira_scene_table_t tbl;
    kira_scene_table_init(NULL);
    kira_scene_table_init(&tbl);
    ASSERT_TRUE(tbl.count == 0U, "init sets count to 0");

    /* Invalid arguments */
    ASSERT_TRUE(kira_scene_register(NULL, 1U, 1000, 1U) == -EINVAL, "NULL table rejected");
    ASSERT_TRUE(kira_scene_register(&tbl, 0U, 1000, 1U) == -EINVAL, "scene_id 0 rejected");
    ASSERT_TRUE(kira_scene_register(&tbl, 1U, -5, 1U) == -EINVAL, "negative pid rejected");
    ASSERT_TRUE(kira_scene_register(&tbl, 1U, 0, 1U) == -EINVAL, "pid 0 rejected");
    ASSERT_TRUE(kira_scene_register(&tbl, 1U, 1, 1U) == -EINVAL, "pid 1 rejected");

    /* Fill all KIRA_SCENE_MAX_SLOTS */
    for (uint32_t i = 0U; i < KIRA_SCENE_MAX_SLOTS; ++i) {
        ASSERT_TRUE(kira_scene_register(&tbl, i + 1U, (int32_t)(2000U + i), (uint8_t)i) == 0,
                    "register slot succeeds");
    }
    ASSERT_TRUE(tbl.count == KIRA_SCENE_MAX_SLOTS, "count equals max slots");

    /* Duplicate and capacity overflow */
    ASSERT_TRUE(kira_scene_register(&tbl, 1U, 3000, 1U) == -EEXIST, "duplicate scene_id rejected");
    ASSERT_TRUE(kira_scene_register(&tbl, 999U, 3001, 1U) == -ENOSPC, "table full rejected");

    return 0;
}

static int test_fsm_transitions(void) {
    kira_scene_table_t tbl;
    kira_scene_table_init(&tbl);
    ASSERT_TRUE(kira_scene_register(&tbl, 10U, 4010, 5U) == 0, "register scene 10");
    ASSERT_TRUE(kira_scene_register(&tbl, 20U, 4020, 3U) == 0, "register scene 20");

    /* Invalid table / unknown scene / invalid enum */
    ASSERT_TRUE(kira_scene_transition(NULL, 10U, KIRA_SCENE_FG_INACTIVE, 100ULL) == -EINVAL,
                "NULL table rejected");
    ASSERT_TRUE(kira_scene_transition(&tbl, 999U, KIRA_SCENE_FG_INACTIVE, 100ULL) == -ENOENT,
                "unknown scene_id returns -ENOENT");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, (kira_scene_state_t)99, 100ULL) == -EINVAL,
                "invalid state enum rejected");

    /* Illegal from UNATTACHED */
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_UNATTACHED, 100ULL) == -EINVAL,
                "self-transition UNATTACHED rejected");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_ACTIVE, 100ULL) == -EINVAL,
                "UNATTACHED -> FG_ACTIVE rejected");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_SUSPENDED, 100ULL) == -EINVAL,
                "UNATTACHED -> SUSPENDED rejected");

    /* Legal foreground launch & full lifecycle */
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_INACTIVE, 100ULL) == 0,
                "UNATTACHED -> FG_INACTIVE");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_SUSPENDED, 150ULL) == -EINVAL,
                "FG_INACTIVE -> SUSPENDED rejected");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_ACTIVE, 200ULL) == 0,
                "FG_INACTIVE -> FG_ACTIVE");

    /* Illegal from FG_ACTIVE */
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_BACKGROUND, 250ULL) == -EINVAL,
                "FG_ACTIVE -> BACKGROUND rejected");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_SUSPENDED, 250ULL) == -EINVAL,
                "FG_ACTIVE -> SUSPENDED rejected");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_UNATTACHED, 250ULL) == -EINVAL,
                "FG_ACTIVE -> UNATTACHED rejected");

    /* FG_ACTIVE -> FG_INACTIVE -> BACKGROUND -> SUSPENDED */
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_INACTIVE, 300ULL) == 0,
                "FG_ACTIVE -> FG_INACTIVE");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_BACKGROUND, 1000ULL) == 0,
                "FG_INACTIVE -> BACKGROUND");
    ASSERT_TRUE(tbl.slots[0].bg_enter_ms == 1000ULL && tbl.slots[0].frozen == 0U,
                "bg_enter_ms recorded on BACKGROUND");

    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_ACTIVE, 1100ULL) == -EINVAL,
                "BACKGROUND -> FG_ACTIVE rejected");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_SUSPENDED, 1200ULL) == 0,
                "BACKGROUND -> SUSPENDED");
    ASSERT_TRUE(tbl.slots[0].frozen == 1U, "frozen set on SUSPENDED");

    /* Illegal from SUSPENDED */
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_ACTIVE, 1300ULL) == -EINVAL,
                "SUSPENDED -> FG_ACTIVE rejected");

    /* Thaw SUSPENDED -> BACKGROUND -> FG_INACTIVE -> UNATTACHED */
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_BACKGROUND, 2000ULL) == 0,
                "SUSPENDED -> BACKGROUND");
    ASSERT_TRUE(tbl.slots[0].frozen == 0U && tbl.slots[0].bg_enter_ms == 2000ULL,
                "thaw clears frozen and refreshes bg_enter_ms");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_INACTIVE, 2100ULL) == 0,
                "BACKGROUND -> FG_INACTIVE");
    ASSERT_TRUE(tbl.slots[0].bg_enter_ms == 0ULL, "bg_enter_ms cleared on FG_INACTIVE");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_UNATTACHED, 2200ULL) == 0,
                "FG_INACTIVE -> UNATTACHED");

    /* Background launch path: UNATTACHED -> BACKGROUND -> SUSPENDED -> UNATTACHED */
    ASSERT_TRUE(kira_scene_transition(&tbl, 20U, KIRA_SCENE_BACKGROUND, 500ULL) == 0,
                "UNATTACHED -> BACKGROUND");
    ASSERT_TRUE(kira_scene_transition(&tbl, 20U, KIRA_SCENE_SUSPENDED, 600ULL) == 0,
                "BACKGROUND -> SUSPENDED");
    ASSERT_TRUE(kira_scene_transition(&tbl, 20U, KIRA_SCENE_UNATTACHED, 700ULL) == 0,
                "SUSPENDED -> UNATTACHED");
    ASSERT_TRUE(tbl.slots[1].frozen == 0U, "UNATTACHED clears frozen");

    return 0;
}

static int test_bg_budget_expiration(void) {
    kira_scene_table_t tbl;
    kira_scene_table_init(&tbl);

    ASSERT_TRUE(kira_scene_register(&tbl, 1U, 5001, 10U) == 0, "register fg scene");
    ASSERT_TRUE(kira_scene_register(&tbl, 2U, 5002, 5U) == 0, "register bg scene A");
    ASSERT_TRUE(kira_scene_register(&tbl, 3U, 5003, 5U) == 0, "register bg scene B");

    ASSERT_TRUE(kira_scene_transition(&tbl, 1U, KIRA_SCENE_FG_INACTIVE, 1000ULL) == 0, "fg inactive");
    ASSERT_TRUE(kira_scene_transition(&tbl, 1U, KIRA_SCENE_FG_ACTIVE, 1050ULL) == 0, "fg active");
    ASSERT_TRUE(kira_scene_transition(&tbl, 2U, KIRA_SCENE_BACKGROUND, 1000ULL) == 0, "bg A at 1000");
    ASSERT_TRUE(kira_scene_transition(&tbl, 3U, KIRA_SCENE_BACKGROUND, 5000ULL) == 0, "bg B at 5000");

    uint32_t out_ids[4] = {0U, 0U, 0U, 0U};

    /* Clock skew (now_ms < bg_enter_ms) must not underflow or reap */
    ASSERT_TRUE(kira_scene_reap_expired_bg(&tbl, 500ULL, out_ids, 4U) == 0U,
                "clock skew does not reap");

    /* Exact 30000 ms boundary is still within budget (strict > 30s required) */
    ASSERT_TRUE(kira_scene_reap_expired_bg(&tbl, 31000ULL, out_ids, 4U) == 0U,
                "exact 30000ms not yet expired");
    ASSERT_TRUE(tbl.slots[1].state == KIRA_SCENE_BACKGROUND, "scene A still BACKGROUND");

    /* At 31001 ms, scene A expires (30001 ms > 30000 ms); scene B (26001 ms) stays BACKGROUND */
    ASSERT_TRUE(kira_scene_reap_expired_bg(&tbl, 31001ULL, out_ids, 4U) == 1U,
                "scene A reaped at 31001ms");
    ASSERT_TRUE(out_ids[0] == 2U, "out_ids[0] is scene A");
    ASSERT_TRUE(tbl.slots[1].state == KIRA_SCENE_SUSPENDED && tbl.slots[1].frozen == 1U,
                "scene A transitioned to SUSPENDED and frozen=1");
    ASSERT_TRUE(tbl.slots[2].state == KIRA_SCENE_BACKGROUND && tbl.slots[2].frozen == 0U,
                "scene B unaffected");
    ASSERT_TRUE(tbl.slots[0].state == KIRA_SCENE_FG_ACTIVE && tbl.slots[0].frozen == 0U,
                "FG_ACTIVE never reaped");

    /* At 40000 ms, scene B expires; test max_out == 0 / NULL out_suspended_ids */
    ASSERT_TRUE(kira_scene_reap_expired_bg(&tbl, 40000ULL, NULL, 0U) == 1U,
                "scene B reaped with NULL out buffer");
    ASSERT_TRUE(tbl.slots[2].state == KIRA_SCENE_SUSPENDED && tbl.slots[2].frozen == 1U,
                "scene B SUSPENDED and frozen=1");

    return 0;
}

static int test_jetsam_foreground_protection_and_selection(void) {
    kira_scene_table_t tbl;
    kira_scene_table_init(&tbl);
    uint32_t victim = 0U;

    ASSERT_TRUE(kira_scene_pick_jetsam_victim(NULL, 100ULL, &victim) == -EINVAL,
                "NULL tbl rejected");
    ASSERT_TRUE(kira_scene_pick_jetsam_victim(&tbl, 100ULL, NULL) == -EINVAL,
                "NULL out_scene_id rejected");

    /* Only FG_ACTIVE and FG_INACTIVE over limit -> MUST NOT evict foreground */
    ASSERT_TRUE(kira_scene_register(&tbl, 10U, 6010, 1U) == 0, "register fg active");
    ASSERT_TRUE(kira_scene_register(&tbl, 11U, 6011, 0U) == 0, "register fg inactive");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_INACTIVE, 10ULL) == 0, "10 fg inactive");
    ASSERT_TRUE(kira_scene_transition(&tbl, 10U, KIRA_SCENE_FG_ACTIVE, 20ULL) == 0, "10 fg active");
    ASSERT_TRUE(kira_scene_transition(&tbl, 11U, KIRA_SCENE_FG_INACTIVE, 30ULL) == 0, "11 fg inactive");
    tbl.slots[0].rss_kb = 900000ULL;
    tbl.slots[1].rss_kb = 500000ULL;

    ASSERT_TRUE(kira_scene_pick_jetsam_victim(&tbl, 100000ULL, &victim) == -ENOENT,
                "foreground scenes never evicted");

    /* Add BACKGROUND and SUSPENDED scenes */
    ASSERT_TRUE(kira_scene_register(&tbl, 20U, 6020, 4U) == 0, "register bg prio 4");
    ASSERT_TRUE(kira_scene_register(&tbl, 30U, 6030, 2U) == 0, "register bg prio 2");
    ASSERT_TRUE(kira_scene_register(&tbl, 40U, 6040, 2U) == 0, "register susp prio 2 small");
    ASSERT_TRUE(kira_scene_register(&tbl, 50U, 6050, 2U) == 0, "register susp prio 2 large");

    ASSERT_TRUE(kira_scene_transition(&tbl, 20U, KIRA_SCENE_BACKGROUND, 100ULL) == 0, "20 bg");
    ASSERT_TRUE(kira_scene_transition(&tbl, 30U, KIRA_SCENE_BACKGROUND, 100ULL) == 0, "30 bg");
    ASSERT_TRUE(kira_scene_transition(&tbl, 40U, KIRA_SCENE_BACKGROUND, 100ULL) == 0, "40 bg");
    ASSERT_TRUE(kira_scene_transition(&tbl, 40U, KIRA_SCENE_SUSPENDED, 200ULL) == 0, "40 susp");
    ASSERT_TRUE(kira_scene_transition(&tbl, 50U, KIRA_SCENE_BACKGROUND, 100ULL) == 0, "50 bg");
    ASSERT_TRUE(kira_scene_transition(&tbl, 50U, KIRA_SCENE_SUSPENDED, 200ULL) == 0, "50 susp");

    tbl.slots[2].rss_kb = 400000ULL; /* scene 20: BG, prio 4 */
    tbl.slots[3].rss_kb = 300000ULL; /* scene 30: BG, prio 2 */
    tbl.slots[4].rss_kb = 100000ULL; /* scene 40: SUSP, prio 2 */
    tbl.slots[5].rss_kb = 250000ULL; /* scene 50: SUSP, prio 2 */

    /* Within limit -> no victim */
    ASSERT_TRUE(kira_scene_pick_jetsam_victim(&tbl, 5000000ULL, &victim) == -ENOENT,
                "within mem limit returns -ENOENT");

    /* Over limit -> lowest priority (2), SUSPENDED over BG, highest RSS (scene 50) */
    ASSERT_TRUE(kira_scene_pick_jetsam_victim(&tbl, 500000ULL, &victim) == 0,
                "victim selected when over limit");
    ASSERT_TRUE(victim == 50U, "picks lowest-priority highest-RSS SUSPENDED scene 50");

    /* Disconnect scene 50 -> next victim is scene 40 (SUSP, prio 2) */
    ASSERT_TRUE(kira_scene_transition(&tbl, 50U, KIRA_SCENE_UNATTACHED, 300ULL) == 0, "detach 50");
    ASSERT_TRUE(kira_scene_pick_jetsam_victim(&tbl, 500000ULL, &victim) == 0 && victim == 40U,
                "picks remaining SUSPENDED prio 2 scene 40");

    /* Disconnect scene 40 -> next victim is scene 30 (BG, prio 2 < prio 4) */
    ASSERT_TRUE(kira_scene_transition(&tbl, 40U, KIRA_SCENE_UNATTACHED, 400ULL) == 0, "detach 40");
    ASSERT_TRUE(kira_scene_pick_jetsam_victim(&tbl, 500000ULL, &victim) == 0 && victim == 30U,
                "picks lowest-priority BACKGROUND scene 30");

    return 0;
}

static int test_pid_refusal_and_live_freeze_gate(void) {
    /* Strict PID <= 1 refusal */
    ASSERT_TRUE(kira_scene_apply_posix_freeze(-42, 1) == -EINVAL, "negative pid refused");
    ASSERT_TRUE(kira_scene_apply_posix_freeze(-1, 0) == -EINVAL, "pid -1 refused");
    ASSERT_TRUE(kira_scene_apply_posix_freeze(0, 1) == -EINVAL, "pid 0 refused");
    ASSERT_TRUE(kira_scene_apply_posix_freeze(1, 1) == -EINVAL, "pid 1 freeze refused");
    ASSERT_TRUE(kira_scene_apply_posix_freeze(1, 0) == -EINVAL, "pid 1 thaw refused");
    ASSERT_TRUE(kira_scene_apply_posix_freeze(99999, 2) == -EINVAL, "invalid freeze flag refused");

    /* Live fork() SIGSTOP/SIGCONT Hard Execution Gate */
    pid_t child = fork();
    ASSERT_TRUE(child >= 0, "fork succeeded");
    if (child == 0) {
        for (;;) {
            (void)pause();
        }
        _exit(0);
    }

    int status = 0;
    pid_t rc;

    ASSERT_TRUE(kira_scene_apply_posix_freeze((int32_t)child, 1) == 0, "SIGSTOP sent to child");

    do {
        rc = waitpid(child, &status, WUNTRACED);
    } while (rc < 0 && errno == EINTR);
    ASSERT_TRUE(rc == child && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP,
                "child observed stopped by SIGSTOP");

    ASSERT_TRUE(kira_scene_apply_posix_freeze((int32_t)child, 0) == 0, "SIGCONT sent to child");
    ASSERT_TRUE(kill(child, SIGKILL) == 0, "SIGKILL sent to child");

    do {
        rc = waitpid(child, &status, 0);
    } while (rc < 0 && errno == EINTR);
    ASSERT_TRUE(rc == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                "child reaped cleanly after SIGKILL");

    return 0;
}

int main(void) {
    if (test_table_init_and_register() != 0) {
        return 1;
    }
    if (test_fsm_transitions() != 0) {
        return 1;
    }
    if (test_bg_budget_expiration() != 0) {
        return 1;
    }
    if (test_jetsam_foreground_protection_and_selection() != 0) {
        return 1;
    }
    if (test_pid_refusal_and_live_freeze_gate() != 0) {
        return 1;
    }
    if (kira_scene_fsm_selftest() != 0) {
        fprintf(stderr, "FAIL: kira_scene_fsm_selftest returned non-zero\n");
        return 1;
    }

    printf("PASS: test_scene_fsm (N146 Kira-SceneFSM + live SIGSTOP/SIGCONT gate)\n");
    return 0;
}
