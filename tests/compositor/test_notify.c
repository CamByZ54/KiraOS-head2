#include "kira_notify.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_priority_queue_ordering(void) {
    kira_notify_center_t nc;
    kira_notify_init(&nc);

    uint32_t id_low = kira_notify_post(&nc, "updates", "Sync done", "Background sync",
                                       KIRA_NOTIFY_PRIO_LOW, 1000ULL, 5000ULL);
    uint32_t id_norm1 = kira_notify_post(&nc, "mail", "New email", "Hello from KiraOS",
                                         KIRA_NOTIFY_PRIO_NORMAL, 1100ULL, 5000ULL);
    uint32_t id_crit = kira_notify_post(&nc, "power", "Battery 5%", "Plug in charger",
                                        KIRA_NOTIFY_PRIO_CRITICAL, 1200ULL, 0ULL);
    uint32_t id_norm2 = kira_notify_post(&nc, "chat", "Direct message", "Build passed",
                                         KIRA_NOTIFY_PRIO_NORMAL, 1300ULL, 5000ULL);

    assert(id_low != KIRA_NOTIFY_INVALID_ID);
    assert(id_norm1 != KIRA_NOTIFY_INVALID_ID);
    assert(id_crit != KIRA_NOTIFY_INVALID_ID);
    assert(id_norm2 != KIRA_NOTIFY_INVALID_ID);

    assert(kira_notify_count(&nc) == 4U);
    assert(kira_notify_unread_count(&nc) == 4U);
    assert(kira_notify_visible_toast_count(&nc) == 4U);

    const kira_notification_t *top = kira_notify_peek_toast(&nc);
    assert(top != NULL);
    assert(top->id == id_crit);
    assert(top->prio == KIRA_NOTIFY_PRIO_CRITICAL);
    assert(strcmp(kira_notify_prio_name(top->prio), "CRITICAL") == 0);

    const kira_notification_t *toasts[8];
    size_t got = kira_notify_get_toasts(&nc, toasts, 8U);
    assert(got == 4U);
    assert(toasts[0]->id == id_crit);
    assert(toasts[1]->id == id_norm2);
    assert(toasts[2]->id == id_norm1);
    assert(toasts[3]->id == id_low);

    /* Respect max_visible_toasts cap while preserving highest-priority items. */
    kira_notify_set_max_toasts(&nc, 2U);
    assert(kira_notify_visible_toast_count(&nc) == 2U);
    got = kira_notify_get_toasts(&nc, toasts, 8U);
    assert(got == 2U);
    assert(toasts[0]->id == id_crit);
    assert(toasts[1]->id == id_norm2);

    printf("  [pass] priority queue ordering & toast cap\n");
}

static void test_ttl_expiration_and_sticky(void) {
    kira_notify_center_t nc;
    kira_notify_init(&nc);

    uint32_t id_short = kira_notify_post(&nc, "net", "Wi-Fi Connected", "KiraNet-5G",
                                         KIRA_NOTIFY_PRIO_NORMAL, 1000ULL, 2000ULL);
    uint32_t id_long = kira_notify_post(&nc, "audio", "Bluetooth", "Headset paired",
                                        KIRA_NOTIFY_PRIO_LOW, 1000ULL, 6000ULL);
    uint32_t id_sticky = kira_notify_post(&nc, "thermal", "Thermal Warning", "CPU 95C",
                                          KIRA_NOTIFY_PRIO_CRITICAL, 1000ULL,
                                          KIRA_NOTIFY_TTL_STICKY_MS);

    /* Before first expiration */
    assert(kira_notify_tick(&nc, 2999ULL) == 0U);
    assert(kira_notify_visible_toast_count(&nc) == 3U);

    /* Exact expiration boundary for id_short (1000 + 2000 = 3000) */
    assert(kira_notify_tick(&nc, 3000ULL) == 1U);
    const kira_notification_t *n_short = kira_notify_get(&nc, id_short);
    assert(n_short != NULL);
    assert(!n_short->toast_visible);
    assert(n_short->toast_expired);
    assert(n_short->unread); /* Still in unread history after toast expires */
    assert(kira_notify_visible_toast_count(&nc) == 2U);
    assert(kira_notify_unread_count(&nc) == 3U);

    /* Expire id_long; id_sticky must remain visible forever */
    assert(kira_notify_tick(&nc, 10000ULL) == 1U);
    const kira_notification_t *n_long = kira_notify_get(&nc, id_long);
    const kira_notification_t *n_sticky = kira_notify_get(&nc, id_sticky);
    assert(n_long != NULL && !n_long->toast_visible && n_long->toast_expired);
    assert(n_sticky != NULL && n_sticky->toast_visible && !n_sticky->toast_expired);
    assert(kira_notify_visible_toast_count(&nc) == 1U);
    assert(kira_notify_count(&nc) == 3U);
    assert(kira_notify_unread_count(&nc) == 3U);

    /* Repeated tick does not double-expire */
    assert(kira_notify_tick(&nc, 99999ULL) == 0U);

    printf("  [pass] TTL expiration & sticky notifications\n");
}

static void test_dnd_mode(void) {
    kira_notify_center_t nc;
    kira_notify_init(&nc);

    /* Post one NORMAL toast before DND is enabled */
    uint32_t id_pre = kira_notify_post(&nc, "calendar", "Standup", "In 5 minutes",
                                       KIRA_NOTIFY_PRIO_NORMAL, 500ULL, 5000ULL);
    assert(kira_notify_visible_toast_count(&nc) == 1U);
    assert(!kira_notify_is_dnd(&nc));

    /* Enable DND: existing non-critical toast must be suppressed, unread retained */
    kira_notify_set_dnd(&nc, true);
    assert(kira_notify_is_dnd(&nc));
    assert(kira_notify_visible_toast_count(&nc) == 0U);
    const kira_notification_t *n_pre = kira_notify_get(&nc, id_pre);
    assert(n_pre != NULL && !n_pre->toast_visible && n_pre->suppressed_dnd && n_pre->unread);

    /* New LOW and NORMAL notifications are suppressed as toasts but kept in unread history */
    uint32_t id_low = kira_notify_post(&nc, "store", "App updated", "KiraNotes v1.2",
                                       KIRA_NOTIFY_PRIO_LOW, 1000ULL, 5000ULL);
    uint32_t id_norm = kira_notify_post(&nc, "chat", "New message", "Are you free?",
                                        KIRA_NOTIFY_PRIO_NORMAL, 1100ULL, 5000ULL);
    assert(kira_notify_visible_toast_count(&nc) == 0U);
    assert(kira_notify_count(&nc) == 3U);
    assert(kira_notify_unread_count(&nc) == 3U);

    const kira_notification_t *n_low = kira_notify_get(&nc, id_low);
    const kira_notification_t *n_norm = kira_notify_get(&nc, id_norm);
    assert(n_low != NULL && !n_low->toast_visible && n_low->suppressed_dnd && n_low->unread);
    assert(n_norm != NULL && !n_norm->toast_visible && n_norm->suppressed_dnd && n_norm->unread);

    /* CRITICAL notification breaks through DND */
    uint32_t id_crit = kira_notify_post(&nc, "security", "Intrusion Alert", "Root login attempt",
                                        KIRA_NOTIFY_PRIO_CRITICAL, 1200ULL, 0ULL);
    const kira_notification_t *n_crit = kira_notify_get(&nc, id_crit);
    assert(n_crit != NULL && n_crit->toast_visible && !n_crit->suppressed_dnd && n_crit->unread);
    assert(kira_notify_visible_toast_count(&nc) == 1U);
    assert(kira_notify_peek_toast(&nc)->id == id_crit);
    assert(kira_notify_unread_count(&nc) == 4U);

    /* Disable DND: new NORMAL toast shows, old suppressed ones stay in history only */
    kira_notify_set_dnd(&nc, false);
    assert(!kira_notify_is_dnd(&nc));
    uint32_t id_after = kira_notify_post(&nc, "mail", "Digest", "Daily summary",
                                         KIRA_NOTIFY_PRIO_NORMAL, 1300ULL, 5000ULL);
    assert(kira_notify_visible_toast_count(&nc) == 2U);
    const kira_notification_t *n_after = kira_notify_get(&nc, id_after);
    assert(n_after != NULL && n_after->toast_visible && !n_after->suppressed_dnd);

    printf("  [pass] Do-Not-Disturb suppression & critical breakthrough\n");
}

static void test_dismiss_clear_and_unread_counter(void) {
    kira_notify_center_t nc;
    kira_notify_init(&nc);

    uint32_t id1 = kira_notify_post(&nc, "a", "One", "Body 1",
                                    KIRA_NOTIFY_PRIO_LOW, 100ULL, 5000ULL);
    uint32_t id2 = kira_notify_post(&nc, "b", "Two", "Body 2",
                                    KIRA_NOTIFY_PRIO_NORMAL, 200ULL, 5000ULL);
    uint32_t id3 = kira_notify_post(&nc, "c", "Three", "Body 3",
                                    KIRA_NOTIFY_PRIO_CRITICAL, 300ULL, 0ULL);

    assert(kira_notify_unread_count(&nc) == 3U);
    assert(kira_notify_unread_count_by_prio(&nc, KIRA_NOTIFY_PRIO_LOW) == 1U);
    assert(kira_notify_unread_count_by_prio(&nc, KIRA_NOTIFY_PRIO_NORMAL) == 1U);
    assert(kira_notify_unread_count_by_prio(&nc, KIRA_NOTIFY_PRIO_CRITICAL) == 1U);

    /* Dismiss toast only: stays in center & remains unread */
    assert(kira_notify_dismiss_toast(&nc, id1));
    assert(!kira_notify_dismiss_toast(&nc, id1)); /* already hidden */
    assert(kira_notify_count(&nc) == 3U);
    assert(kira_notify_unread_count(&nc) == 3U);
    assert(kira_notify_visible_toast_count(&nc) == 2U);

    /* Mark read: decrements unread count and hides toast */
    assert(kira_notify_mark_read(&nc, id2));
    assert(kira_notify_unread_count(&nc) == 2U);
    assert(kira_notify_visible_toast_count(&nc) == 1U);
    assert(kira_notify_mark_read(&nc, id2)); /* idempotent */
    assert(kira_notify_unread_count(&nc) == 2U);

    /* Dismiss single notification removes it completely */
    assert(kira_notify_dismiss(&nc, id1));
    assert(!kira_notify_dismiss(&nc, id1));
    assert(kira_notify_get(&nc, id1) == NULL);
    assert(kira_notify_count(&nc) == 2U);
    assert(kira_notify_unread_count(&nc) == 1U); /* only id3 unread */

    /* Clear non-critical only: removes id2, keeps id3 (CRITICAL) */
    size_t removed = kira_notify_clear_all(&nc, false);
    assert(removed == 1U);
    assert(kira_notify_count(&nc) == 1U);
    assert(kira_notify_get(&nc, id3) != NULL);
    assert(kira_notify_unread_count(&nc) == 1U);

    /* Mark all read */
    assert(kira_notify_mark_all_read(&nc) == 1U);
    assert(kira_notify_unread_count(&nc) == 0U);
    assert(kira_notify_mark_all_read(&nc) == 0U);

    /* Clear all including critical */
    removed = kira_notify_clear_all(&nc, true);
    assert(removed == 1U);
    assert(kira_notify_count(&nc) == 0U);
    assert(kira_notify_unread_count(&nc) == 0U);
    assert(kira_notify_peek_toast(&nc) == NULL);

    printf("  [pass] dismiss, clear-all & unread counter\n");
}

static void test_capacity_eviction_and_edge_cases(void) {
    kira_notify_center_t nc;
    kira_notify_init(&nc);

    /* Fill capacity with LOW notifications */
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        uint32_t id = kira_notify_post(&nc, "bg", "Background", "Item",
                                       KIRA_NOTIFY_PRIO_LOW, 1000ULL + i, 5000ULL);
        assert(id != KIRA_NOTIFY_INVALID_ID);
    }
    assert(kira_notify_count(&nc) == KIRA_NOTIFY_MAX_ITEMS);
    assert(kira_notify_unread_count(&nc) == KIRA_NOTIFY_MAX_ITEMS);

    /* Posting CRITICAL evicts the oldest LOW item */
    uint32_t crit_id = kira_notify_post(&nc, "kernel", "OOM", "Memory pressure",
                                        KIRA_NOTIFY_PRIO_CRITICAL, 9000ULL, 0ULL);
    assert(crit_id != KIRA_NOTIFY_INVALID_ID);
    assert(kira_notify_count(&nc) == KIRA_NOTIFY_MAX_ITEMS);
    assert(kira_notify_unread_count(&nc) == KIRA_NOTIFY_MAX_ITEMS);
    assert(kira_notify_peek_toast(&nc)->id == crit_id);

    /* Fill entire buffer with CRITICAL; LOW must be rejected rather than evicting CRITICAL */
    kira_notify_clear_all(&nc, true);
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        assert(kira_notify_post(&nc, "sec", "Alert", "Critical",
                                KIRA_NOTIFY_PRIO_CRITICAL, 2000ULL + i, 0ULL) !=
               KIRA_NOTIFY_INVALID_ID);
    }
    assert(kira_notify_post(&nc, "bg", "Spam", "Ignored",
                            KIRA_NOTIFY_PRIO_LOW, 3000ULL, 5000ULL) ==
           KIRA_NOTIFY_INVALID_ID);
    assert(kira_notify_count(&nc) == KIRA_NOTIFY_MAX_ITEMS);

    /* History query returns sorted list */
    const kira_notification_t *hist[8];
    assert(kira_notify_get_history(&nc, hist, 8U) == 8U);
    assert(hist[0]->seq > hist[1]->seq);

    /* NULL and invalid input safety */
    kira_notify_init(NULL);
    kira_notify_set_max_toasts(NULL, 2U);
    kira_notify_set_dnd(NULL, true);
    assert(!kira_notify_is_dnd(NULL));
    assert(kira_notify_post(NULL, "a", "b", "c", KIRA_NOTIFY_PRIO_NORMAL, 0ULL, 100ULL) ==
           KIRA_NOTIFY_INVALID_ID);
    assert(kira_notify_post(&nc, "a", "b", "c", (kira_notify_prio_t)99, 0ULL, 100ULL) ==
           KIRA_NOTIFY_INVALID_ID);
    assert(kira_notify_tick(NULL, 100ULL) == 0U);
    assert(kira_notify_unread_count(NULL) == 0U);
    assert(kira_notify_unread_count_by_prio(NULL, KIRA_NOTIFY_PRIO_LOW) == 0U);
    assert(!kira_notify_mark_read(NULL, 1U));
    assert(!kira_notify_mark_read(&nc, KIRA_NOTIFY_INVALID_ID));
    assert(kira_notify_mark_all_read(NULL) == 0U);
    assert(!kira_notify_dismiss_toast(NULL, 1U));
    assert(!kira_notify_dismiss(NULL, 1U));
    assert(kira_notify_clear_all(NULL, true) == 0U);
    assert(kira_notify_count(NULL) == 0U);
    assert(kira_notify_visible_toast_count(NULL) == 0U);
    assert(kira_notify_get(NULL, 1U) == NULL);
    assert(kira_notify_peek_toast(NULL) == NULL);
    assert(kira_notify_get_toasts(NULL, hist, 8U) == 0U);
    assert(kira_notify_get_history(NULL, hist, 8U) == 0U);
    assert(strcmp(kira_notify_prio_name((kira_notify_prio_t)99), "UNKNOWN") == 0);

    /* TTL overflow safety */
    kira_notify_clear_all(&nc, true);
    uint32_t ovf_id = kira_notify_post(&nc, NULL, NULL, NULL,
                                       KIRA_NOTIFY_PRIO_NORMAL,
                                       UINT64_MAX - 10ULL, 500ULL);
    assert(ovf_id != KIRA_NOTIFY_INVALID_ID);
    const kira_notification_t *ovf = kira_notify_get(&nc, ovf_id);
    assert(ovf != NULL && ovf->expires_ms == UINT64_MAX);
    assert(strcmp(ovf->app, "system") == 0);
    assert(kira_notify_tick(&nc, UINT64_MAX - 1ULL) == 0U);
    assert(kira_notify_tick(&nc, UINT64_MAX) == 1U);

    printf("  [pass] capacity eviction, overflow & NULL edge cases\n");
}

int main(void) {
    printf("Running KiraOS Notification & Toast Center tests...\n");
    test_priority_queue_ordering();
    test_ttl_expiration_and_sticky();
    test_dnd_mode();
    test_dismiss_clear_and_unread_counter();
    test_capacity_eviction_and_edge_cases();
    printf("All KiraOS Notification & Toast Center tests PASSED.\n");
    return 0;
}
