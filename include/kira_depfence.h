#ifndef KIRA_DEPFENCE_H
#define KIRA_DEPFENCE_H

#include <stdbool.h>
#include <stdint.h>

#define KIRA_DF_MAX_SERVICES           16U
#define KIRA_DF_UPSTREAM_SHIELD_MS    500ULL
#define KIRA_DF_DEFAULT_SOAK_SEC      300ULL /* Aligned with KIRA_STABILITY_RESET_SEC */
#define KIRA_DF_DEFAULT_RESTART_BUDGET  5U

#define KIRA_DF_FLAG_CRITICAL        (1U << 0)
#define KIRA_DF_FLAG_LEGACY_SPAWN    (1U << 1) /* Non-pipe daemon: READY on spawn */
#define KIRA_DF_FLAG_SOCKET_HELD     (1U << 2)
#define KIRA_DF_FLAG_ONESHOT         (1U << 3)

typedef enum {
    KIRA_DF_BOOTING         = 0,
    KIRA_DF_READY           = 1,
    KIRA_DF_PARKED_UPSTREAM = 2,
    KIRA_DF_FAULTED         = 3
} kira_df_state_t;

typedef struct {
    uint64_t state_enter_ms;
    uint64_t last_fault_ms;
    uint64_t ready_since_ms;
    uint32_t dep_mask;
    uint32_t rdep_mask;
    uint32_t spawn_epoch;
    uint16_t restart_count;
    uint16_t restart_budget;
    uint16_t blame_cascades;
    uint8_t  state;
    uint8_t  flags;
    uint8_t  alive;
    uint8_t  in_use;
    uint8_t  has_fault_ts;
    uint8_t  _pad;
} kira_df_service_t;

typedef struct {
    kira_df_service_t services[KIRA_DF_MAX_SERVICES];
    uint64_t          boot_start_ms;
    uint64_t          quorum_since_ms;
    uint64_t          shield_window_ms;
    uint64_t          soak_sec;
    uint32_t          critical_mask;
    uint32_t          ready_mask;
    uint32_t          parked_mask;
    uint32_t          faulted_mask;
    uint32_t          total_shielded_faults;
    uint8_t           service_count;
    uint8_t           quorum_active;
    uint8_t           ota_committed;
    uint8_t           _pad;
} kira_depfence_t;

_Static_assert(sizeof(kira_depfence_t) <= 1336, "Kira-DepFence BSS cap");

void     kira_depfence_init(kira_depfence_t *df, uint64_t boot_ms, uint64_t soak_sec);
int      kira_depfence_register(kira_depfence_t *df, uint8_t flags,
                                uint32_t dep_mask, uint16_t restart_budget);
int      kira_depfence_validate_acyclic(const kira_depfence_t *df);
bool     kira_depfence_deps_ready(const kira_depfence_t *df, uint8_t id);
uint32_t kira_depfence_on_spawn(kira_depfence_t *df, uint8_t id, uint64_t now_ms);
int      kira_depfence_on_ready(kira_depfence_t *df, uint8_t id,
                                uint32_t epoch, uint64_t now_ms);
int      kira_depfence_on_fault(kira_depfence_t *df, uint8_t id, uint64_t now_ms);
bool     kira_depfence_can_commit_ota(const kira_depfence_t *df,
                                      uint64_t now_ms, uint64_t soak_sec);
int      kira_depfence_selftest(void);

#endif /* KIRA_DEPFENCE_H */
