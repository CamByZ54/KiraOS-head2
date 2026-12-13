#define _POSIX_C_SOURCE 200809L

#include "kira_fs_inotify.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdalign.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void kira_inotify_copy_str(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_size) {
        n = dst_size - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint32_t kira_inotify_to_linux_mask(uint32_t kira_mask) {
    uint32_t m = (kira_mask == 0u) ? KIRA_INOTIFY_EV_ALL : kira_mask;
    uint32_t linux_mask = 0u;

    if (m & KIRA_INOTIFY_EV_CREATE)      linux_mask |= IN_CREATE;
    if (m & KIRA_INOTIFY_EV_MODIFY)      linux_mask |= IN_MODIFY;
    if (m & KIRA_INOTIFY_EV_DELETE)      linux_mask |= IN_DELETE;
    if (m & KIRA_INOTIFY_EV_MOVED_FROM)  linux_mask |= IN_MOVED_FROM;
    if (m & KIRA_INOTIFY_EV_MOVED_TO)    linux_mask |= IN_MOVED_TO;
    if (m & KIRA_INOTIFY_EV_CLOSE_WRITE) linux_mask |= IN_CLOSE_WRITE;

    return linux_mask;
}

static uint32_t kira_inotify_from_linux_mask(uint32_t linux_mask) {
    uint32_t kira_mask = 0u;

    if (linux_mask & IN_CREATE)      kira_mask |= KIRA_INOTIFY_EV_CREATE;
    if (linux_mask & IN_MODIFY)      kira_mask |= KIRA_INOTIFY_EV_MODIFY;
    if (linux_mask & IN_DELETE)      kira_mask |= KIRA_INOTIFY_EV_DELETE;
    if (linux_mask & IN_MOVED_FROM)  kira_mask |= KIRA_INOTIFY_EV_MOVED_FROM;
    if (linux_mask & IN_MOVED_TO)    kira_mask |= KIRA_INOTIFY_EV_MOVED_TO;
    if (linux_mask & IN_CLOSE_WRITE) kira_mask |= KIRA_INOTIFY_EV_CLOSE_WRITE;
    if (linux_mask & IN_ISDIR)       kira_mask |= KIRA_INOTIFY_EV_ISDIR;

    return kira_mask;
}

static kira_inotify_watch_t *kira_inotify_find_slot(kira_inotify_ctx_t *ctx, int wd) {
    for (size_t i = 0; i < KIRA_INOTIFY_MAX_WATCHES; ++i) {
        if (ctx->watches[i].active && ctx->watches[i].wd == wd) {
            return &ctx->watches[i];
        }
    }
    return NULL;
}

bool kira_fs_inotify_w48_path_denied(const char *path) {
    if (path == NULL) return true;
    for (const char *p = path; *p != '\0'; ) {
        while (*p == '/') ++p;
        const char *seg = p;
        while (*p != '\0' && *p != '/') ++p;
        size_t len = (size_t)(p - seg);
        if ((len == 4u && memcmp(seg, ".git", 4u) == 0) ||
            (len == 12u && memcmp(seg, "node_modules", 12u) == 0) ||
            (len == 6u && memcmp(seg, ".cache", 6u) == 0)) return true;
    }
    return false;
}

uint64_t kira_inotify_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

int kira_inotify_init(kira_inotify_ctx_t *ctx) {
    if (ctx == NULL) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->fd = -1;

    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    ctx->fd = fd;
    return 0;
}

void kira_inotify_destroy(kira_inotify_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->fd >= 0) {
        for (size_t i = 0; i < KIRA_INOTIFY_MAX_WATCHES; ++i) {
            if (ctx->watches[i].active) {
                (void)inotify_rm_watch(ctx->fd, ctx->watches[i].wd);
                ctx->watches[i].active = false;
            }
        }
        (void)close(ctx->fd);
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->fd = -1;
}

int kira_fs_inotify_w48_add_watch_safe(kira_inotify_ctx_t *ctx, const char *path,
                                       uint32_t mask, uint32_t depth) {
    if (ctx == NULL || ctx->fd < 0 || path == NULL || path[0] == '\0') return -EINVAL;
    if (depth > KIRA_INOTIFY_W48_MAX_DEPTH) return -ERANGE;
    if (ctx->watch_count >= KIRA_INOTIFY_W48_MAX_WATCHES) return -ENOSPC;
    if (kira_fs_inotify_w48_path_denied(path)) return -EACCES;

    uint32_t effective_mask = (mask == 0u) ? KIRA_INOTIFY_EV_ALL : (mask & KIRA_INOTIFY_EV_ALL);
    uint32_t linux_mask = kira_inotify_to_linux_mask(effective_mask);
    if (linux_mask == 0u) return -EINVAL;

    struct stat lst, fst;
    if (lstat(path, &lst) != 0) return -errno;
    if (S_ISLNK(lst.st_mode)) return -ELOOP;
    int dfd = openat(AT_FDCWD, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -errno;
    int frc = fstat(dfd, &fst), saved_errno = errno;
    (void)close(dfd);
    if (frc != 0) return -saved_errno;
    if (fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino) return -ELOOP;

    int wd = inotify_add_watch(ctx->fd, path, linux_mask | IN_DONT_FOLLOW);
    if (wd < 0) {
        return -errno;
    }

    /* Update existing watch entry if kernel reused the same wd (same inode). */
    kira_inotify_watch_t *existing = kira_inotify_find_slot(ctx, wd);
    if (existing != NULL) {
        existing->mask = effective_mask;
        existing->dev = (uint64_t)fst.st_dev;
        existing->ino = (uint64_t)fst.st_ino;
        kira_inotify_copy_str(existing->path, sizeof(existing->path), path);
        return wd;
    }

    /* Allocate a new watch slot. */
    for (size_t i = 0; i < KIRA_INOTIFY_MAX_WATCHES; ++i) {
        if (!ctx->watches[i].active) {
            ctx->watches[i].wd = wd;
            ctx->watches[i].mask = effective_mask;
            ctx->watches[i].active = true;
            ctx->watches[i].dev = (uint64_t)fst.st_dev;
            ctx->watches[i].ino = (uint64_t)fst.st_ino;
            kira_inotify_copy_str(ctx->watches[i].path, sizeof(ctx->watches[i].path), path);
            ctx->watch_count++;
            return wd;
        }
    }

    /* Registry full: remove the newly added kernel watch and return -ENOSPC. */
    (void)inotify_rm_watch(ctx->fd, wd);
    return -ENOSPC;
}

int kira_inotify_add_watch(kira_inotify_ctx_t *ctx, const char *path, uint32_t mask) {
    return kira_fs_inotify_w48_add_watch_safe(ctx, path, mask, 0u);
}

int kira_inotify_rm_watch(kira_inotify_ctx_t *ctx, int wd) {
    if (ctx == NULL || ctx->fd < 0 || wd < 0) {
        return -EINVAL;
    }

    kira_inotify_watch_t *slot = kira_inotify_find_slot(ctx, wd);
    if (slot == NULL) {
        return -ENOENT;
    }

    int rc = inotify_rm_watch(ctx->fd, wd);
    int saved_errno = errno;

    slot->active = false;
    slot->wd = -1;
    slot->mask = 0u;
    slot->dev = 0u;
    slot->ino = 0u;
    slot->path[0] = '\0';
    if (ctx->watch_count > 0u) {
        ctx->watch_count--;
    }

    if (rc < 0 && saved_errno != EINVAL) {
        return -saved_errno;
    }
    return 0;
}

const char *kira_inotify_watch_path(const kira_inotify_ctx_t *ctx, int wd) {
    if (ctx == NULL || wd < 0) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_INOTIFY_MAX_WATCHES; ++i) {
        if (ctx->watches[i].active && ctx->watches[i].wd == wd) {
            return ctx->watches[i].path;
        }
    }
    return NULL;
}

size_t kira_inotify_watch_count(const kira_inotify_ctx_t *ctx) {
    if (ctx == NULL) {
        return 0u;
    }
    return ctx->watch_count;
}

size_t kira_fs_inotify_w48_handle_overflow(kira_inotify_ctx_t *ctx,
                                           kira_fs_inotify_evict_cb evict_cb) {
    if (ctx == NULL) return 0u;
    ctx->total_overflows++;
    kira_fs_inotify_evict_cb cb = (evict_cb != NULL) ? evict_cb : ctx->overflow_evict_cb;
    size_t evicted = 0u;
    for (size_t i = 0; i < KIRA_INOTIFY_MAX_WATCHES; ++i) {
        if (!ctx->watches[i].active) continue;
        if (cb != NULL) cb(ctx->watches[i].dev, ctx->watches[i].ino);
        evicted++;
    }
    ctx->total_evictions += (uint64_t)evicted;
    return evicted;
}

int kira_inotify_poll(kira_inotify_ctx_t *ctx,
                      kira_inotify_ev_t *out_events,
                      size_t max_events,
                      int timeout_ms) {
    if (ctx == NULL || ctx->fd < 0 || (out_events == NULL && max_events > 0u)) {
        return -EINVAL;
    }
    if (max_events == 0u) {
        return 0;
    }

    if (timeout_ms != 0) {
        struct pollfd pfd;
        pfd.fd = ctx->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int prc;
        do {
            prc = poll(&pfd, 1, timeout_ms);
        } while (prc < 0 && errno == EINTR);

        if (prc < 0) {
            return -errno;
        }
        if (prc == 0) {
            return 0;
        }
    }

    size_t produced = 0u;
    alignas(struct inotify_event) unsigned char buf[8192];

    while (produced < max_events) {
        ssize_t nread = read(ctx->fd, buf, sizeof(buf));
        if (nread < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            return (produced > 0u) ? (int)produced : -errno;
        }
        if (nread == 0) {
            break;
        }

        uint64_t now_ms = kira_inotify_now_ms();
        size_t offset = 0u;
        size_t total = (size_t)nread;

        while (offset + sizeof(struct inotify_event) <= total) {
            const struct inotify_event *raw =
                (const struct inotify_event *)(const void *)(buf + offset);
            size_t step = sizeof(struct inotify_event) + (size_t)raw->len;
            if (offset + step > total) {
                break;
            }
            offset += step;

            if (raw->mask & IN_Q_OVERFLOW) {
                (void)kira_fs_inotify_w48_handle_overflow(ctx, ctx->overflow_evict_cb);
            }
            if (raw->mask & IN_IGNORED) {
                kira_inotify_watch_t *slot = kira_inotify_find_slot(ctx, raw->wd);
                if (slot != NULL) {
                    slot->active = false;
                    slot->wd = -1;
                    slot->mask = 0u;
                    slot->dev = 0u;
                    slot->ino = 0u;
                    slot->path[0] = '\0';
                    if (ctx->watch_count > 0u) {
                        ctx->watch_count--;
                    }
                }
            }

            uint32_t decoded_mask = kira_inotify_from_linux_mask(raw->mask);
            if ((decoded_mask & KIRA_INOTIFY_EV_ALL) == 0u) {
                continue;
            }

            if (produced < max_events) {
                kira_inotify_ev_t *ev = &out_events[produced];
                memset(ev, 0, sizeof(*ev));
                ev->wd = raw->wd;
                ev->mask = decoded_mask | KIRA_FS_TAINT_UNTRUSTED_FS;
                ev->taint_flags = KIRA_FS_TAINT_UNTRUSTED_FS;
                ev->cookie = raw->cookie;
                ev->timestamp_ms = now_ms;
                ev->coalesced_count = 1u;

                const char *wpath = kira_inotify_watch_path(ctx, raw->wd);
                kira_inotify_copy_str(ev->watch_path, sizeof(ev->watch_path), wpath);

                if (raw->len > 0u) {
                    size_t max_name = (size_t)raw->len;
                    size_t name_len = 0u;
                    while (name_len < max_name && raw->name[name_len] != '\0') {
                        name_len++;
                    }
                    if (name_len >= sizeof(ev->filename)) {
                        name_len = sizeof(ev->filename) - 1u;
                    }
                    memcpy(ev->filename, raw->name, name_len);
                    ev->filename[name_len] = '\0';
                }

                produced++;
                ctx->total_events_read++;
            }
        }

        if (produced >= max_events) {
            break;
        }
    }

    return (int)produced;
}

size_t kira_inotify_coalesce(const kira_inotify_ev_t *in_events,
                             size_t in_count,
                             uint64_t window_ms,
                             kira_inotify_ev_t *out_events,
                             size_t out_cap) {
    if (in_events == NULL || out_events == NULL || in_count == 0u || out_cap == 0u) {
        return 0u;
    }

    size_t out_count = 0u;

    for (size_t i = 0; i < in_count; ++i) {
        kira_inotify_ev_t cur = in_events[i];
        uint32_t cur_cnt = (cur.coalesced_count == 0u) ? 1u : cur.coalesced_count;

        if (out_count > 0u) {
            kira_inotify_ev_t *prev = &out_events[out_count - 1u];
            bool same_target = (prev->wd == cur.wd) &&
                               (strcmp(prev->filename, cur.filename) == 0);
            bool within_window = false;
            if (same_target) {
                if (cur.timestamp_ms >= prev->timestamp_ms) {
                    within_window = ((cur.timestamp_ms - prev->timestamp_ms) <= window_ms);
                } else {
                    within_window = ((prev->timestamp_ms - cur.timestamp_ms) <= window_ms);
                }
            }

            if (same_target && within_window) {
                prev->mask |= cur.mask;
                prev->taint_flags |= cur.taint_flags;
                if (cur.cookie != 0u) {
                    prev->cookie = cur.cookie;
                }
                if (cur.timestamp_ms > prev->timestamp_ms) {
                    prev->timestamp_ms = cur.timestamp_ms;
                }
                if (prev->watch_path[0] == '\0' && cur.watch_path[0] != '\0') {
                    kira_inotify_copy_str(prev->watch_path, sizeof(prev->watch_path), cur.watch_path);
                }
                prev->coalesced_count += cur_cnt;
                continue;
            }
        }

        if (out_count >= out_cap) {
            break;
        }

        out_events[out_count] = cur;
        out_events[out_count].coalesced_count = cur_cnt;
        out_count++;
    }

    return out_count;
}

size_t kira_inotify_mask_to_str(uint32_t mask, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0u) {
        return 0u;
    }

    static const struct {
        uint32_t    flag;
        const char *name;
    } table[] = {
        { KIRA_INOTIFY_EV_CREATE,      "CREATE"       },
        { KIRA_INOTIFY_EV_MODIFY,      "MODIFY"       },
        { KIRA_INOTIFY_EV_DELETE,      "DELETE"       },
        { KIRA_INOTIFY_EV_MOVED_FROM,  "MOVED_FROM"   },
        { KIRA_INOTIFY_EV_MOVED_TO,    "MOVED_TO"     },
        { KIRA_INOTIFY_EV_CLOSE_WRITE, "CLOSE_WRITE"  },
        { KIRA_INOTIFY_EV_ISDIR,       "ISDIR"        },
        { KIRA_FS_TAINT_UNTRUSTED_FS,  "UNTRUSTED_FS" }
    };

    size_t pos = 0u;
    buf[0] = '\0';

    for (size_t i = 0; i < (sizeof(table) / sizeof(table[0])); ++i) {
        if ((mask & table[i].flag) == 0u) {
            continue;
        }
        int written = snprintf(buf + pos, buf_size - pos, "%s%s",
                               (pos > 0u) ? "|" : "", table[i].name);
        if (written < 0) {
            break;
        }
        size_t w = (size_t)written;
        if (pos + w >= buf_size) {
            pos = buf_size - 1u;
            break;
        }
        pos += w;
    }

    if (pos == 0u) {
        kira_inotify_copy_str(buf, buf_size, "NONE");
        return strlen(buf);
    }
    return pos;
}

static void kira_fs_inotify_w48_evict_sink(uint64_t dev, uint64_t ino) { (void)dev; (void)ino; }

int kira_fs_inotify_w48_selftest(void) {
    char tmp_dir[] = "/tmp/kira_w48_inotify_XXXXXX";
    if (mkdtemp(tmp_dir) == NULL) return -errno;
    char link_path[KIRA_INOTIFY_PATH_MAX], file_path[KIRA_INOTIFY_PATH_MAX], deny_path[KIRA_INOTIFY_PATH_MAX];
    (void)snprintf(link_path, sizeof(link_path), "%s/sym", tmp_dir);
    (void)snprintf(file_path, sizeof(file_path), "%s/taint.txt", tmp_dir);
    (void)snprintf(deny_path, sizeof(deny_path), "%s/node_modules", tmp_dir);

    int rc = 0;
    kira_inotify_ctx_t ctx;
    if (kira_inotify_init(&ctx) != 0) { (void)rmdir(tmp_dir); return -EIO; }
    if (symlink(tmp_dir, link_path) != 0 ||
        kira_fs_inotify_w48_add_watch_safe(&ctx, link_path, KIRA_INOTIFY_EV_ALL, 0u) != -ELOOP) rc = -1;
    else if (kira_fs_inotify_w48_add_watch_safe(&ctx, tmp_dir, KIRA_INOTIFY_EV_ALL, KIRA_INOTIFY_W48_MAX_DEPTH + 1u) != -ERANGE) rc = -2;
    else if (!kira_fs_inotify_w48_path_denied("/ws/.git/HEAD") || !kira_fs_inotify_w48_path_denied("/ws/.cache/idx") ||
             kira_fs_inotify_w48_add_watch_safe(&ctx, deny_path, KIRA_INOTIFY_EV_ALL, 0u) != -EACCES) rc = -3;
    else {
        ctx.watch_count = KIRA_INOTIFY_W48_MAX_WATCHES;
        if (kira_fs_inotify_w48_add_watch_safe(&ctx, tmp_dir, KIRA_INOTIFY_EV_ALL, 0u) != -ENOSPC) rc = -4;
        ctx.watch_count = 0u;
    }
    if (rc == 0) {
        int wd = kira_fs_inotify_w48_add_watch_safe(&ctx, tmp_dir, KIRA_INOTIFY_EV_ALL, 12u);
        int fd = (wd >= 0) ? open(file_path, O_CREAT | O_WRONLY | O_TRUNC, 0600) : -1;
        if (fd >= 0) (void)close(fd);
        kira_inotify_ev_t ev[4];
        int n = (wd >= 0 && fd >= 0) ? kira_inotify_poll(&ctx, ev, 4u, 200) : -1;
        if (n < 1 || (ev[0].taint_flags & KIRA_FS_TAINT_UNTRUSTED_FS) == 0u || (ev[0].mask & KIRA_FS_TAINT_UNTRUSTED_FS) == 0u) rc = -5;
        else if (kira_fs_inotify_w48_handle_overflow(&ctx, kira_fs_inotify_w48_evict_sink) != 1u ||
                 ctx.total_overflows != 1u || ctx.total_evictions != 1u) rc = -6;
    }
    kira_inotify_destroy(&ctx);
    (void)unlink(file_path);
    (void)unlink(link_path);
    (void)rmdir(tmp_dir);
    return rc;
}
