#ifndef KIRA_FS_INOTIFY_H
#define KIRA_FS_INOTIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_INOTIFY_MAX_WATCHES     64u
#define KIRA_INOTIFY_W48_MAX_DEPTH   12u
#define KIRA_INOTIFY_W48_MAX_WATCHES 2048u
#define KIRA_INOTIFY_PATH_MAX        512u
#define KIRA_INOTIFY_NAME_MAX        256u

enum kira_inotify_event_flags {
    KIRA_INOTIFY_EV_CREATE      = (1u << 0),
    KIRA_INOTIFY_EV_MODIFY      = (1u << 1),
    KIRA_INOTIFY_EV_DELETE      = (1u << 2),
    KIRA_INOTIFY_EV_MOVED_FROM  = (1u << 3),
    KIRA_INOTIFY_EV_MOVED_TO    = (1u << 4),
    KIRA_INOTIFY_EV_CLOSE_WRITE = (1u << 5),
    KIRA_INOTIFY_EV_ISDIR       = (1u << 6),
    KIRA_FS_TAINT_UNTRUSTED_FS  = (1u << 16)
};

#define KIRA_INOTIFY_EV_ALL \
    (KIRA_INOTIFY_EV_CREATE | KIRA_INOTIFY_EV_MODIFY | KIRA_INOTIFY_EV_DELETE | \
     KIRA_INOTIFY_EV_MOVED_FROM | KIRA_INOTIFY_EV_MOVED_TO | KIRA_INOTIFY_EV_CLOSE_WRITE)

typedef void (*kira_fs_inotify_evict_cb)(uint64_t dev, uint64_t ino);

typedef struct kira_inotify_watch {
    int      wd;
    uint32_t mask;
    bool     active;
    uint64_t dev, ino;
    char     path[KIRA_INOTIFY_PATH_MAX];
} kira_inotify_watch_t;

typedef struct kira_inotify_ev {
    int      wd;
    uint32_t mask, taint_flags, cookie;
    uint64_t timestamp_ms;
    uint32_t coalesced_count;
    char     watch_path[KIRA_INOTIFY_PATH_MAX];
    char     filename[KIRA_INOTIFY_NAME_MAX];
} kira_inotify_ev_t;

typedef struct kira_inotify_ctx {
    int                      fd;
    size_t                   watch_count;
    uint64_t                 total_events_read, total_overflows, total_evictions;
    kira_fs_inotify_evict_cb overflow_evict_cb;
    kira_inotify_watch_t     watches[KIRA_INOTIFY_MAX_WATCHES];
} kira_inotify_ctx_t;

int kira_inotify_init(kira_inotify_ctx_t *ctx);
void kira_inotify_destroy(kira_inotify_ctx_t *ctx);

int kira_inotify_add_watch(kira_inotify_ctx_t *ctx, const char *path, uint32_t mask);
int kira_inotify_rm_watch(kira_inotify_ctx_t *ctx, int wd);
const char *kira_inotify_watch_path(const kira_inotify_ctx_t *ctx, int wd);
size_t kira_inotify_watch_count(const kira_inotify_ctx_t *ctx);

int kira_inotify_poll(kira_inotify_ctx_t *ctx,
                      kira_inotify_ev_t *out_events,
                      size_t max_events,
                      int timeout_ms);

size_t kira_inotify_coalesce(const kira_inotify_ev_t *in_events,
                             size_t in_count,
                             uint64_t window_ms,
                             kira_inotify_ev_t *out_events,
                             size_t out_cap);

size_t kira_inotify_mask_to_str(uint32_t mask, char *buf, size_t buf_size);
uint64_t kira_inotify_now_ms(void);

bool kira_fs_inotify_w48_path_denied(const char *path);
int kira_fs_inotify_w48_add_watch_safe(kira_inotify_ctx_t *ctx, const char *path,
                                       uint32_t mask, uint32_t depth);
size_t kira_fs_inotify_w48_handle_overflow(kira_inotify_ctx_t *ctx,
                                           kira_fs_inotify_evict_cb evict_cb);
int kira_fs_inotify_w48_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FS_INOTIFY_H */
