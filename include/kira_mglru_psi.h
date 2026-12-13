#ifndef KIRA_MGLRU_PSI_H
#define KIRA_MGLRU_PSI_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_MGLRU_ENABLE_MASK 0x0007U
#define KIRA_MGLRU_MIN_TTL_MS  1000U

typedef enum {
    KIRA_MGLRU_PSI_NONE     = 0,
    KIRA_MGLRU_PSI_ELEVATED = 1,
    KIRA_MGLRU_PSI_CRITICAL = 2
} kira_psi_level_t;

typedef struct {
    uint32_t lru_gen_mask;
    uint32_t min_ttl_ms;
    uint32_t some_stall_us;
    uint32_t some_window_us;
    uint32_t full_stall_us;
    uint32_t full_window_us;
} kira_mglru_psi_cfg_t;

typedef struct {
    int    fd;
    void  *ptr;
    size_t len;
    bool   used_memfd_secret;
} kira_secret_buf_t;

void kira_mglru_psi_default_cfg(kira_mglru_psi_cfg_t *cfg);
int  kira_psi_format_trigger(bool is_full, uint32_t stall_us, uint32_t window_us,
                             char *out_buf, size_t out_cap);
kira_psi_level_t kira_psi_classify(double some_avg10, double full_avg10);

static inline kira_psi_level_t kira_psi_classify_bp(uint32_t some_bp, uint32_t full_bp) {
    if (full_bp >= 1000U || some_bp >= 5000U) {
        return KIRA_MGLRU_PSI_CRITICAL;
    }
    if (some_bp >= 1500U || full_bp >= 200U) {
        return KIRA_MGLRU_PSI_ELEVATED;
    }
    return KIRA_MGLRU_PSI_NONE;
}

int  kira_mglru_apply_live(const kira_mglru_psi_cfg_t *cfg, bool *out_applied);
int  kira_process_mrelease_pidfd(int pidfd);
int  kira_secret_alloc(size_t len, kira_secret_buf_t *out);
void kira_secret_burn(kira_secret_buf_t *buf);
int  kira_mglru_psi_selftest(void);
#endif
