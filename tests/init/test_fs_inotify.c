#define _POSIX_C_SOURCE 200809L

#include "kira_fs_inotify.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_file_content(const char *path, const char *data) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    assert(fd >= 0);
    size_t len = strlen(data);
    ssize_t wr = write(fd, data, len);
    assert(wr == (ssize_t)len);
    assert(close(fd) == 0);
}

static void append_file_content(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_APPEND, 0600);
    assert(fd >= 0);
    size_t len = strlen(data);
    ssize_t wr = write(fd, data, len);
    assert(wr == (ssize_t)len);
    assert(close(fd) == 0);
}

int main(void) {
    char tmp_dir[] = "/tmp/kira_inotify_test_XXXXXX";
    char *created = mkdtemp(tmp_dir);
    assert(created != NULL);

    char file_a[KIRA_INOTIFY_PATH_MAX];
    char file_b[KIRA_INOTIFY_PATH_MAX];
    int n1 = snprintf(file_a, sizeof(file_a), "%s/alpha.txt", tmp_dir);
    int n2 = snprintf(file_b, sizeof(file_b), "%s/beta.txt", tmp_dir);
    assert(n1 > 0 && (size_t)n1 < sizeof(file_a));
    assert(n2 > 0 && (size_t)n2 < sizeof(file_b));

    kira_inotify_ctx_t ctx;
    assert(kira_inotify_init(&ctx) == 0);
    assert(ctx.fd >= 0);
    assert(kira_inotify_watch_count(&ctx) == 0u);

    int wd = kira_inotify_add_watch(&ctx, tmp_dir, KIRA_INOTIFY_EV_ALL);
    assert(wd >= 0);
    assert(kira_inotify_watch_count(&ctx) == 1u);
    assert(kira_inotify_watch_path(&ctx, wd) != NULL);
    assert(strcmp(kira_inotify_watch_path(&ctx, wd), tmp_dir) == 0);

    /* Adding the same path updates the existing watch without duplicating slots. */
    int wd_same = kira_inotify_add_watch(&ctx, tmp_dir, KIRA_INOTIFY_EV_ALL);
    assert(wd_same == wd);
    assert(kira_inotify_watch_count(&ctx) == 1u);

    /* Non-blocking poll on idle directory returns 0 immediately. */
    kira_inotify_ev_t idle_ev[4];
    assert(kira_inotify_poll(&ctx, idle_ev, 4u, 0) == 0);

    /* Perform real filesystem operations: create, write, append, rename, delete. */
    write_file_content(file_a, "hello kiraos\n");
    append_file_content(file_a, "second write\n");
    assert(rename(file_a, file_b) == 0);
    assert(unlink(file_b) == 0);

    /* Poll real kernel inotify events. */
    kira_inotify_ev_t raw_events[64];
    int n_raw = kira_inotify_poll(&ctx, raw_events, 64u, 200);
    assert(n_raw >= 5);

    uint32_t alpha_seen = 0u;
    uint32_t beta_seen = 0u;
    for (int i = 0; i < n_raw; ++i) {
        assert(raw_events[i].wd == wd);
        assert(strcmp(raw_events[i].watch_path, tmp_dir) == 0);
        assert(raw_events[i].timestamp_ms > 0u);
        assert(raw_events[i].coalesced_count == 1u);
        if (strcmp(raw_events[i].filename, "alpha.txt") == 0) {
            alpha_seen |= raw_events[i].mask;
        } else if (strcmp(raw_events[i].filename, "beta.txt") == 0) {
            beta_seen |= raw_events[i].mask;
        }
    }

    assert((alpha_seen & KIRA_INOTIFY_EV_CREATE) != 0u);
    assert((alpha_seen & KIRA_INOTIFY_EV_MODIFY) != 0u);
    assert((alpha_seen & KIRA_INOTIFY_EV_CLOSE_WRITE) != 0u);
    assert((alpha_seen & KIRA_INOTIFY_EV_MOVED_FROM) != 0u);
    assert((beta_seen & KIRA_INOTIFY_EV_MOVED_TO) != 0u);
    assert((beta_seen & KIRA_INOTIFY_EV_DELETE) != 0u);

    /* Coalesce the live polled events within a 500ms window. */
    kira_inotify_ev_t live_coalesced[64];
    size_t n_live_coal = kira_inotify_coalesce(raw_events, (size_t)n_raw, 500u,
                                               live_coalesced, 64u);
    assert(n_live_coal == 2u);
    assert(strcmp(live_coalesced[0].filename, "alpha.txt") == 0);
    assert((live_coalesced[0].mask &
            (KIRA_INOTIFY_EV_CREATE | KIRA_INOTIFY_EV_MODIFY |
             KIRA_INOTIFY_EV_CLOSE_WRITE | KIRA_INOTIFY_EV_MOVED_FROM)) ==
           (KIRA_INOTIFY_EV_CREATE | KIRA_INOTIFY_EV_MODIFY |
            KIRA_INOTIFY_EV_CLOSE_WRITE | KIRA_INOTIFY_EV_MOVED_FROM));
    assert(live_coalesced[0].coalesced_count >= 4u);

    assert(strcmp(live_coalesced[1].filename, "beta.txt") == 0);
    assert((live_coalesced[1].mask &
            (KIRA_INOTIFY_EV_MOVED_TO | KIRA_INOTIFY_EV_DELETE)) ==
           (KIRA_INOTIFY_EV_MOVED_TO | KIRA_INOTIFY_EV_DELETE));
    assert(live_coalesced[1].coalesced_count >= 2u);

    /* Deterministic coalescer window boundary test (within vs outside window_ms). */
    kira_inotify_ev_t synth[5];
    memset(synth, 0, sizeof(synth));

    synth[0].wd = 1;
    synth[0].mask = KIRA_INOTIFY_EV_CREATE;
    synth[0].timestamp_ms = 1000u;
    synth[0].coalesced_count = 1u;
    strcpy(synth[0].filename, "doc.md");

    synth[1].wd = 1;
    synth[1].mask = KIRA_INOTIFY_EV_MODIFY;
    synth[1].timestamp_ms = 1040u; /* +40ms <= 50ms -> merge */
    synth[1].coalesced_count = 1u;
    strcpy(synth[1].filename, "doc.md");

    synth[2].wd = 1;
    synth[2].mask = KIRA_INOTIFY_EV_CLOSE_WRITE;
    synth[2].timestamp_ms = 1085u; /* +45ms <= 50ms -> merge */
    synth[2].coalesced_count = 1u;
    strcpy(synth[2].filename, "doc.md");

    synth[3].wd = 1;
    synth[3].mask = KIRA_INOTIFY_EV_DELETE;
    synth[3].timestamp_ms = 1200u; /* +115ms > 50ms -> separate event */
    synth[3].coalesced_count = 1u;
    strcpy(synth[3].filename, "doc.md");

    synth[4].wd = 2;
    synth[4].mask = KIRA_INOTIFY_EV_DELETE;
    synth[4].timestamp_ms = 1205u; /* different wd -> separate event */
    synth[4].coalesced_count = 1u;
    strcpy(synth[4].filename, "doc.md");

    kira_inotify_ev_t out[5];
    size_t n_out = kira_inotify_coalesce(synth, 5u, 50u, out, 5u);
    assert(n_out == 3u);
    assert(out[0].mask == (KIRA_INOTIFY_EV_CREATE | KIRA_INOTIFY_EV_MODIFY | KIRA_INOTIFY_EV_CLOSE_WRITE));
    assert(out[0].coalesced_count == 3u);
    assert(out[0].timestamp_ms == 1085u);
    assert(out[1].mask == KIRA_INOTIFY_EV_DELETE);
    assert(out[1].coalesced_count == 1u);
    assert(out[1].wd == 1);
    assert(out[2].wd == 2);

    /* Mask string formatting sanity check. */
    char mask_str[128];
    assert(kira_inotify_mask_to_str(out[0].mask, mask_str, sizeof(mask_str)) > 0u);
    assert(strcmp(mask_str, "CREATE|MODIFY|CLOSE_WRITE") == 0);

    /* Clean up watch, context, and temp directory. */
    assert(kira_inotify_rm_watch(&ctx, wd) == 0);
    assert(kira_inotify_watch_count(&ctx) == 0u);
    assert(kira_inotify_watch_path(&ctx, wd) == NULL);

    kira_inotify_destroy(&ctx);
    assert(ctx.fd == -1);
    assert(rmdir(tmp_dir) == 0);

    printf("PASS: test_fs_inotify (raw=%d, coalesced=%zu, mask=%s)\n",
           n_raw, n_live_coal, mask_str);
    return 0;
}
