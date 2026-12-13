#ifndef KIRA_THERMAL_ROUTER_H
#define KIRA_THERMAL_ROUTER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_THERM_CTX_FULL        8192U
#define KIRA_THERM_CTX_BALANCED    4096U
#define KIRA_THERM_CTX_EFFICIENT   2048U

#define KIRA_THERM_TEMP_FULL_MAX_MC 70000U
#define KIRA_THERM_TEMP_EFF_MIN_MC  75000U
#define KIRA_THERM_BATT_EFF_MAX_PCT 25U

#define KIRA_THERM_SUSTAIN_FAIR_MIN_MC     65000U
#define KIRA_THERM_SUSTAIN_SERIOUS_MIN_MC  78000U
#define KIRA_THERM_SUSTAIN_CRITICAL_MIN_MC 88000U

#define KIRA_AI_QUOTA_DEFAULT_MAX_TOKENS  4096U
#define KIRA_AI_QUOTA_DEFAULT_MAX_TEMP_MC 85000U
#define KIRA_AI_QUOTA_DEFAULT_MAX_PSI_PCT 60U

typedef enum {
    KIRA_THERM_TIER_FULL = 0,
    KIRA_THERM_TIER_BALANCED = 1,
    KIRA_THERM_TIER_EFFICIENT = 2
} kira_thermal_tier_t;

typedef enum {
    KIRA_THERMAL_NOMINAL = 0,
    KIRA_THERMAL_FAIR = 1,
    KIRA_THERMAL_SERIOUS = 2,
    KIRA_THERMAL_CRITICAL = 3
} kira_thermal_sustain_state_t;

typedef struct {
    uint32_t seq;
    uint32_t temp_mc;
    uint8_t on_ac;
    uint8_t battery_pct;
    uint8_t psi_tier;
    uint8_t sustain_state;
    uint32_t reserved[13];
} kira_thermal_shm_t;

_Static_assert(sizeof(kira_thermal_shm_t) == 64U,
               "kira_thermal_shm_t must be 64 bytes");

typedef struct {
    uint32_t max_tokens_per_session;
    uint32_t tokens_used;
    uint32_t max_temp_mc;
    uint32_t current_temp_mc;
    uint32_t max_psi_some_pct;
    uint32_t current_psi_some_pct;
    bool battery_saver;
} kira_ai_quota_t;

typedef enum {
    KIRA_QUOTA_OK = 0,
    KIRA_QUOTA_EXCEEDED_TOKENS = -1,
    KIRA_QUOTA_THROTTLED_THERMAL = -2,
    KIRA_QUOTA_THROTTLED_PSI = -3,
    KIRA_QUOTA_INVALID = -4
} kira_ai_quota_rc_t;

void kira_thermal_shm_write(kira_thermal_shm_t *shm,
                            uint32_t temp_mc,
                            uint8_t on_ac,
                            uint8_t battery_pct,
                            uint8_t psi_tier);

int kira_thermal_shm_read(const kira_thermal_shm_t *shm,
                          kira_thermal_shm_t *out);

kira_thermal_tier_t kira_thermal_route_turn(const kira_thermal_shm_t *st,
                                            uint32_t *out_max_ctx);

uint8_t kira_thermal_eval_sustain_state(uint32_t temp_mc);

bool kira_thermal_should_shed_blur(uint8_t sustain_state);

void kira_thermal_shm_update_sustain(kira_thermal_shm_t *shm, uint32_t temp_mc);

void kira_ai_quota_init(kira_ai_quota_t *q,
                        uint32_t max_tokens,
                        uint32_t max_temp_mc,
                        uint32_t max_psi_pct);

kira_ai_quota_rc_t kira_ai_quota_admit(kira_ai_quota_t *q,
                                       uint32_t requested_tokens,
                                       uint32_t *granted_tokens_out);

int kira_tr_w31_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_THERMAL_ROUTER_H */
