#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "kira_scx_watch.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void sanitize_token(char *dst, size_t dst_sz, const char *src) {
    size_t i = 0;
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    while (src[i] != '\0' && i + 1U < dst_sz) {
        unsigned char c = (unsigned char)src[i];
        dst[i++] = (c < 0x20U || c >= 0x7FU || c == '"' || c == '\\') ? '_' : (char)c;
    }
    dst[i] = '\0';
}

static int read_sysfs_token(const char *path, char *dst, size_t dst_sz) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n;
    do { n = read(fd, dst, dst_sz - 1U); } while (n < 0 && errno == EINTR);
    int err = (n < 0) ? errno : 0;
    close(fd);
    if (n < 0) return -err;
    while (n > 0 && (dst[n - 1] == '\n' || dst[n - 1] == '\r')) n--;
    dst[n] = '\0';
    sanitize_token(dst, dst_sz, dst);
    return 0;
}

int kira_scx_watch_read(const char *sys_root, kira_scx_status_t *out) {
    char path[256], st_buf[KIRA_SCX_STATE_MAX], ops_buf[KIRA_SCX_OPS_MAX];
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->available = false;
    snprintf(out->state, sizeof(out->state), "unavailable");
    snprintf(out->ops, sizeof(out->ops), "none");
    const char *root = (sys_root && sys_root[0] != '\0') ? sys_root : KIRA_SCX_DEFAULT_SYS_ROOT;
    int plen = snprintf(path, sizeof(path), "%s/kernel/sched_ext/state", root);
    if (plen < 0 || (size_t)plen >= sizeof(path)) return -1;
    if (read_sysfs_token(path, st_buf, sizeof(st_buf)) != 0 || st_buf[0] == '\0') return 0;
    out->available = true;
    snprintf(out->state, sizeof(out->state), "%s", st_buf);
    plen = snprintf(path, sizeof(path), "%s/kernel/sched_ext/root/ops", root);
    if (plen > 0 && (size_t)plen < sizeof(path) &&
        read_sysfs_token(path, ops_buf, sizeof(ops_buf)) == 0 && ops_buf[0] != '\0')
        snprintf(out->ops, sizeof(out->ops), "%s", ops_buf);
    return 0;
}

int kira_scx_watch_format_json(const kira_scx_status_t *st, char *buf, size_t buf_sz) {
    char s[KIRA_SCX_STATE_MAX], o[KIRA_SCX_OPS_MAX];
    if (!st || !buf || buf_sz == 0) return -1;
    sanitize_token(s, sizeof(s), st->state[0] ? st->state : "unavailable");
    sanitize_token(o, sizeof(o), st->ops[0] ? st->ops : "none");
    int n = snprintf(buf, buf_sz,
        "{\"sched_ext\":\"%s\",\"available\":%s,\"state\":\"%s\",\"ops\":\"%s\"}",
        st->available ? s : "unavailable", st->available ? "true" : "false", s, o);
    return (n < 0 || (size_t)n >= buf_sz) ? -1 : n;
}

int kira_scx_watch_selftest(void) {
    kira_scx_status_t st;
    char json[256], dir[] = "/tmp/kira_scx_test_XXXXXX", p[256];
    if (kira_scx_watch_read("/tmp/kira_scx_missing_root_00", &st) != 0 ||
        st.available || strcmp(st.state, "unavailable") != 0 || strcmp(st.ops, "none") != 0)
        return -1;
    if (!mkdtemp(dir)) return -1;
    int rc = -1, fd;
    const char *sub[] = {"/kernel", "/kernel/sched_ext", "/kernel/sched_ext/root"};
    for (size_t i = 0; i < 3; i++) {
        snprintf(p, sizeof(p), "%s%s", dir, sub[i]);
        if (mkdir(p, 0700) != 0) goto cleanup;
    }
    snprintf(p, sizeof(p), "%s/kernel/sched_ext/state", dir);
    if ((fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0) goto cleanup;
    ssize_t w1 = write(fd, "enabled\r\n", 9); close(fd);
    snprintf(p, sizeof(p), "%s/kernel/sched_ext/root/ops", dir);
    if ((fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0) goto cleanup;
    ssize_t w2 = write(fd, "scx_lavd\"x\x01\n", 12); close(fd);
    if (w1 == 9 && w2 == 12 && kira_scx_watch_read(dir, &st) == 0 && st.available &&
        strcmp(st.state, "enabled") == 0 && strcmp(st.ops, "scx_lavd_x_") == 0 &&
        kira_scx_watch_format_json(&st, json, sizeof(json)) > 0 &&
        strstr(json, "\"ops\":\"scx_lavd_x_\"") != NULL)
        rc = 0;
cleanup:
    snprintf(p, sizeof(p), "%s/kernel/sched_ext/root/ops", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/kernel/sched_ext/state", dir); unlink(p);
    for (int i = 2; i >= 0; i--) { snprintf(p, sizeof(p), "%s%s", dir, sub[i]); rmdir(p); }
    rmdir(dir);
    return rc;
}
