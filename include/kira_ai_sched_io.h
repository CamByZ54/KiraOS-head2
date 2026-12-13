#ifndef KIRA_AI_SCHED_IO_H
#define KIRA_AI_SCHED_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef KIRA_RWF_DONTCACHE
#define KIRA_RWF_DONTCACHE 0x00000080
#endif

typedef struct {
    uint32_t total_allowed_cpus;
    uint32_t pcore_count;
    bool pinned_ok;
} kira_ai_pcore_info_t;

int kira_ai_pin_pcores(kira_ai_pcore_info_t *out_info);

ssize_t kira_gguf_stream_read(int fd,
                              void *buf,
                              size_t len,
                              off_t offset,
                              bool *out_used_dontcache);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AI_SCHED_IO_H */
