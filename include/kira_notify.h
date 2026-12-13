#ifndef KIRA_NOTIFY_H
#define KIRA_NOTIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_NOTIFY_INVALID_ID      0U
#define KIRA_NOTIFY_MAX_ITEMS       64U
#define KIRA_NOTIFY_DEFAULT_TOASTS  4U
#define KIRA_NOTIFY_APP_MAX         32U
#define KIRA_NOTIFY_TITLE_MAX       64U
#define KIRA_NOTIFY_BODY_MAX        192U
#define KIRA_NOTIFY_TTL_DEFAULT_MS  5000ULL
#define KIRA_NOTIFY_TTL_STICKY_MS   0ULL

typedef enum {
    KIRA_NOTIFY_PRIO_LOW      = 0,
    KIRA_NOTIFY_PRIO_NORMAL   = 1,
    KIRA_NOTIFY_PRIO_CRITICAL = 2
} kira_notify_prio_t;

typedef struct {
    uint32_t           id;
    char               app[KIRA_NOTIFY_APP_MAX];
    char               title[KIRA_NOTIFY_TITLE_MAX];
    char               body[KIRA_NOTIFY_BODY_MAX];
    kira_notify_prio_t prio;

    uint64_t           created_ms;
    uint64_t           ttl_ms;          /* 0 = sticky (no auto-expiry) */
    uint64_t           expires_ms;      /* 0 if sticky, else created_ms + ttl_ms */
    uint64_t           seq;             /* monotonic sequence number */

    bool               active;          /* slot occupied in center history */
    bool               unread;          /* contributes to unread counter */
    bool               toast_visible;   /* currently eligible for live toast display */
    bool               toast_expired;   /* live toast expired via TTL */
    bool               suppressed_dnd;  /* live toast suppressed by Do-Not-Disturb */
} kira_notification_t;

typedef struct {
    kira_notification_t items[KIRA_NOTIFY_MAX_ITEMS];
    size_t              count;
    size_t              unread_count;
    size_t              max_visible_toasts;
    uint32_t            next_id;
    uint64_t            next_seq;
    uint64_t            last_tick_ms;
    bool                dnd_enabled;
} kira_notify_center_t;

/* Lifecycle & configuration */
void   kira_notify_init(kira_notify_center_t *nc);
void   kira_notify_set_max_toasts(kira_notify_center_t *nc, size_t max_toasts);
void   kira_notify_set_dnd(kira_notify_center_t *nc, bool enabled);
bool   kira_notify_is_dnd(const kira_notify_center_t *nc);

/* Posting & TTL progression */
uint32_t kira_notify_post(kira_notify_center_t *nc,
                          const char *app,
                          const char *title,
                          const char *body,
                          kira_notify_prio_t prio,
                          uint64_t now_ms,
                          uint64_t ttl_ms);
size_t   kira_notify_tick(kira_notify_center_t *nc, uint64_t now_ms);

/* Read / unread state */
size_t kira_notify_unread_count(const kira_notify_center_t *nc);
size_t kira_notify_unread_count_by_prio(const kira_notify_center_t *nc,
                                        kira_notify_prio_t prio);
bool   kira_notify_mark_read(kira_notify_center_t *nc, uint32_t id);
size_t kira_notify_mark_all_read(kira_notify_center_t *nc);

/* Dismissal & clearing */
bool   kira_notify_dismiss_toast(kira_notify_center_t *nc, uint32_t id);
bool   kira_notify_dismiss(kira_notify_center_t *nc, uint32_t id);
size_t kira_notify_clear_all(kira_notify_center_t *nc, bool include_critical);

/* Lookup & priority-ordered queries (CRITICAL > NORMAL > LOW, newest first) */
size_t kira_notify_count(const kira_notify_center_t *nc);
size_t kira_notify_visible_toast_count(const kira_notify_center_t *nc);
const kira_notification_t *kira_notify_get(const kira_notify_center_t *nc, uint32_t id);
const kira_notification_t *kira_notify_peek_toast(const kira_notify_center_t *nc);
size_t kira_notify_get_toasts(const kira_notify_center_t *nc,
                              const kira_notification_t **out_list,
                              size_t max_out);
size_t kira_notify_get_history(const kira_notify_center_t *nc,
                               const kira_notification_t **out_list,
                               size_t max_out);

/* Helpers */
const char *kira_notify_prio_name(kira_notify_prio_t prio);

#endif
