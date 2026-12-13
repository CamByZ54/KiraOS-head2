#ifndef KIRA_SCX_WATCH_H
#define KIRA_SCX_WATCH_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SCX_DEFAULT_SYS_ROOT "/sys"
#define KIRA_SCX_STATE_MAX 32U
#define KIRA_SCX_OPS_MAX   64U

typedef struct {
    bool available;
    char state[KIRA_SCX_STATE_MAX];
    char ops[KIRA_SCX_OPS_MAX];
} kira_scx_status_t;

int kira_scx_watch_read(const char *sys_root, kira_scx_status_t *out);
int kira_scx_watch_format_json(const kira_scx_status_t *st, char *buf, size_t buf_sz);
int kira_scx_watch_selftest(void);

#ifdef __cplusplus
}
#endif
#endif /* KIRA_SCX_WATCH_H */
