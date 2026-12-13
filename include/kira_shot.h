#ifndef KIRA_SHOT_H
#define KIRA_SHOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_SHOT_MAGIC             0x544F4853U /* "SHOT" */
#define KIRA_SHOT_MAX_INSPECT_BYTES (4U * 1024U * 1024U)

typedef struct {
    uint32_t magic;
    char     format_label[32];
    char     runtime_label[48];
    char     abi_label[24];
    uint64_t file_size;
    bool     polyglot_detected;
    bool     path_traversal_detected;
    bool     recommended_microvm;
    uint32_t risk_score;
} kira_shot_card_t;

int kira_shot_inspect_buf(const uint8_t *buf, size_t len,
                          const char *filename_hint, kira_shot_card_t *out);

int kira_shot_inspect_fd(int fd, const char *filename_hint,
                         kira_shot_card_t *out);

int kira_shot_w32_selftest(void);

#endif /* KIRA_SHOT_H */
