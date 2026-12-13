#ifndef KIRA_BUS_H
#define KIRA_BUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum topic / subscription pattern buffer size including NUL terminator */
#define KIRA_BUS_MAX_TOPIC_LEN       64U

/* Maximum inline payload size per IPC message in bytes */
#define KIRA_BUS_MAX_PAYLOAD_LEN     256U

/* Maximum concurrent active subscribers on a single bus instance */
#define KIRA_BUS_MAX_SUBSCRIBERS     32U

/* Maximum ring-buffer depth per queued subscriber */
#define KIRA_BUS_MAX_QUEUE_DEPTH     16U

/* Maximum nested publish depth from inside synchronous callbacks */
#define KIRA_BUS_MAX_DISPATCH_DEPTH  8U

/* Invalid / uninitialized subscriber handle */
#define KIRA_BUS_INVALID_SUB_ID      0U

typedef uint32_t kira_bus_sub_id_t;

typedef enum {
    KIRA_BUS_OK                    = 0,
    KIRA_BUS_ERR_INVALID_ARG       = -1,
    KIRA_BUS_ERR_INVALID_TOPIC     = -2,
    KIRA_BUS_ERR_PAYLOAD_TOO_LARGE = -3,
    KIRA_BUS_ERR_FULL              = -4,
    KIRA_BUS_ERR_NOT_FOUND         = -5,
    KIRA_BUS_ERR_EMPTY             = -6,
    KIRA_BUS_ERR_RECURSION_LIMIT   = -7
} kira_bus_status_t;

typedef enum {
    KIRA_BUS_DELIVERY_CALLBACK = 0, /* Synchronous callback dispatch on publish */
    KIRA_BUS_DELIVERY_QUEUE    = 1, /* Bounded FIFO ring buffer polled by consumer */
    KIRA_BUS_DELIVERY_BOTH     = 2  /* Both synchronous callback and queued poll */
} kira_bus_delivery_mode_t;

typedef enum {
    KIRA_BUS_OVERFLOW_DROP_NEW = 0, /* Reject incoming message when queue is full */
    KIRA_BUS_OVERFLOW_DROP_OLD = 1  /* Evict oldest queued message to admit new one */
} kira_bus_overflow_policy_t;

/* Self-contained IPC event message */
typedef struct {
    uint64_t seq;                                  /* Monotonic 1-based bus sequence ID */
    uint64_t timestamp_us;                         /* Optional caller timestamp in us */
    uint32_t sender_id;                            /* Optional publisher/daemon ID */
    uint32_t flags;                                /* Optional caller-defined flags */
    char     topic[KIRA_BUS_MAX_TOPIC_LEN];        /* NUL-terminated dot-separated topic */
    uint8_t  payload[KIRA_BUS_MAX_PAYLOAD_LEN];    /* Inline binary or text payload */
    size_t   payload_len;                          /* Valid payload length in bytes */
} kira_bus_message_t;

/* Synchronous subscriber callback signature */
typedef void (*kira_bus_callback_t)(const kira_bus_message_t *msg, void *user_data);

/* Full subscriber configuration for kira_bus_subscribe_ex */
typedef struct {
    const char                 *pattern;         /* Exact or wildcard topic pattern */
    kira_bus_delivery_mode_t    mode;            /* CALLBACK, QUEUE, or BOTH */
    kira_bus_callback_t         callback;        /* Required for CALLBACK and BOTH */
    void                       *user_data;       /* Opaque pointer passed to callback */
    size_t                      queue_capacity;  /* 0 -> KIRA_BUS_MAX_QUEUE_DEPTH */
    kira_bus_overflow_policy_t  overflow_policy; /* DROP_NEW (default) or DROP_OLD */
} kira_bus_sub_config_t;

/* Bus-wide telemetry counters */
typedef struct {
    uint64_t published_count;          /* Total messages accepted by publish */
    uint64_t delivered_count;          /* Total deliveries (callbacks + enqueues) */
    uint64_t callback_delivered_count; /* Synchronous callback invocations */
    uint64_t queued_delivered_count;   /* Messages successfully enqueued */
    uint64_t polled_count;             /* Messages dequeued via poll/poll_batch */
    uint64_t dropped_count;            /* Messages dropped (queue overflow / limit) */
    uint64_t unmatched_count;          /* Published messages matching 0 subscribers */
    uint32_t active_subscribers;       /* Current active subscriber count */
    uint32_t peak_subscribers;         /* High-water mark of active subscribers */
    uint64_t total_subscriptions;      /* Cumulative subscribe calls succeeded */
    uint64_t total_unsubscriptions;    /* Cumulative unsubscribe calls succeeded */
} kira_bus_stats_t;

/* Per-subscriber telemetry counters */
typedef struct {
    kira_bus_sub_id_t        id;
    kira_bus_delivery_mode_t mode;
    uint64_t                 delivered_count;
    uint64_t                 dropped_count;
    uint64_t                 polled_count;
    size_t                   queued_count;
    size_t                   queue_capacity;
    size_t                   peak_queue_depth;
} kira_bus_sub_stats_t;

/* Internal subscriber slot */
typedef struct {
    bool                       in_use;
    bool                       pending_remove;
    kira_bus_sub_id_t          id;
    char                       pattern[KIRA_BUS_MAX_TOPIC_LEN];
    kira_bus_delivery_mode_t   mode;
    kira_bus_callback_t        callback;
    void                      *user_data;
    kira_bus_overflow_policy_t overflow_policy;

    /* Per-subscriber FIFO ring buffer */
    kira_bus_message_t         queue[KIRA_BUS_MAX_QUEUE_DEPTH];
    size_t                     queue_capacity;
    size_t                     queue_head;
    size_t                     queue_tail;
    size_t                     queue_count;
    size_t                     peak_queue_depth;

    /* Per-subscriber counters */
    uint64_t                   delivered_count;
    uint64_t                   dropped_count;
    uint64_t                   polled_count;
} kira_bus_sub_slot_t;

/* Zero-D-Bus Topic Pub/Sub IPC Event Bus instance (zero heap allocation) */
typedef struct {
    kira_bus_sub_slot_t subs[KIRA_BUS_MAX_SUBSCRIBERS];
    kira_bus_sub_id_t   next_sub_id;
    uint64_t            next_seq;
    uint32_t            dispatch_depth;
    kira_bus_stats_t    stats;
} kira_bus_t;

/* Lifecycle */
kira_bus_status_t kira_bus_init(kira_bus_t *bus);
kira_bus_status_t kira_bus_reset(kira_bus_t *bus);

/* Topic & wildcard pattern validation and matching */
bool kira_bus_topic_valid(const char *topic);
bool kira_bus_pattern_valid(const char *pattern);
bool kira_bus_topic_match(const char *pattern, const char *topic);

/* Subscription management */
kira_bus_status_t kira_bus_subscribe_ex(kira_bus_t *bus,
                                        const kira_bus_sub_config_t *cfg,
                                        kira_bus_sub_id_t *out_id);

kira_bus_status_t kira_bus_subscribe_callback(kira_bus_t *bus,
                                              const char *pattern,
                                              kira_bus_callback_t callback,
                                              void *user_data,
                                              kira_bus_sub_id_t *out_id);

kira_bus_status_t kira_bus_subscribe_queue(kira_bus_t *bus,
                                           const char *pattern,
                                           size_t queue_capacity,
                                           kira_bus_overflow_policy_t policy,
                                           kira_bus_sub_id_t *out_id);

kira_bus_status_t kira_bus_unsubscribe(kira_bus_t *bus, kira_bus_sub_id_t sub_id);

/* Publishing */
kira_bus_status_t kira_bus_publish(kira_bus_t *bus,
                                   const char *topic,
                                   const void *payload,
                                   size_t payload_len);

kira_bus_status_t kira_bus_publish_ex(kira_bus_t *bus,
                                      const char *topic,
                                      const void *payload,
                                      size_t payload_len,
                                      uint32_t sender_id,
                                      uint32_t flags,
                                      uint64_t timestamp_us,
                                      uint64_t *out_seq);

/* Queued poll delivery */
kira_bus_status_t kira_bus_poll(kira_bus_t *bus,
                                kira_bus_sub_id_t sub_id,
                                kira_bus_message_t *out_msg);

kira_bus_status_t kira_bus_poll_batch(kira_bus_t *bus,
                                      kira_bus_sub_id_t sub_id,
                                      kira_bus_message_t *out_msgs,
                                      size_t max_msgs,
                                      size_t *out_count);

kira_bus_status_t kira_bus_pending_count(const kira_bus_t *bus,
                                         kira_bus_sub_id_t sub_id,
                                         size_t *out_count);

kira_bus_status_t kira_bus_drain_queue(kira_bus_t *bus, kira_bus_sub_id_t sub_id);

/* Telemetry & diagnostics */
kira_bus_status_t kira_bus_get_stats(const kira_bus_t *bus,
                                     kira_bus_stats_t *out_stats);

kira_bus_status_t kira_bus_get_sub_stats(const kira_bus_t *bus,
                                         kira_bus_sub_id_t sub_id,
                                         kira_bus_sub_stats_t *out_stats);

kira_bus_status_t kira_bus_reset_stats(kira_bus_t *bus);

const char *kira_bus_status_str(kira_bus_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BUS_H */
