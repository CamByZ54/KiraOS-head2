#ifndef KIRA_IOS_EXT_HOST_H
#define KIRA_IOS_EXT_HOST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bounded limits for N186 Kira-iOSExtensionHost (zero heap, 0 B static .bss). */
#define KIRA_EXT_MAX_SLOTS           16u
#define KIRA_EXT_MEM_CAP_MIB         30u
#define KIRA_EXT_BUNDLE_ID_MAX       64u
#define KIRA_EXT_DEFAULT_TIMEOUT_MS  5000ULL

/* Capability-scoped entitlement bitmask flags. */
#define KIRA_EXT_ENT_WIDGET          (1u << 0)
#define KIRA_EXT_ENT_SHARE           (1u << 1)
#define KIRA_EXT_ENT_AUTOFILL        (1u << 2)
#define KIRA_EXT_ENT_NET_NONE        (1u << 3)
#define KIRA_EXT_ENT_READONLY_FS     (1u << 4)

#define KIRA_EXT_ENT_ALLOWED_MASK    (KIRA_EXT_ENT_WIDGET |      \
                                      KIRA_EXT_ENT_SHARE |       \
                                      KIRA_EXT_ENT_AUTOFILL |    \
                                      KIRA_EXT_ENT_NET_NONE |    \
                                      KIRA_EXT_ENT_READONLY_FS)

/* Extension slot lifecycle states. */
#define KIRA_EXT_STATE_FREE          0u
#define KIRA_EXT_STATE_ALIVE         1u
#define KIRA_EXT_STATE_DEAD          2u

/* Negative return codes (fail-closed). */
#define KIRA_EXT_OK                  0
#define KIRA_EXT_ERR_PERM            (-1)
#define KIRA_EXT_ERR_NOENT           (-2)
#define KIRA_EXT_ERR_NOMEM           (-12)
#define KIRA_EXT_ERR_INVAL           (-22)
#define KIRA_EXT_ERR_NOSPC           (-28)

typedef struct kira_ios_ext_slot {
    uint32_t gen;
    uint32_t ent_mask;
    uint32_t mem_cap_mib;
    uint32_t state;
    uint64_t spawn_ms;
    uint64_t timeout_ms;
    char     bundle_id[KIRA_EXT_BUNDLE_ID_MAX];
} kira_ios_ext_slot_t;

typedef struct kira_ios_ext_host {
    kira_ios_ext_slot_t slots[KIRA_EXT_MAX_SLOTS];
    uint32_t            active_count;
    uint32_t            total_spawned;
    uint32_t            total_killed;
    uint32_t            total_revoked;
    uint64_t            default_timeout_ms;
    uint32_t            initialized;
} kira_ios_ext_host_t;

int kira_ios_ext_host_init(kira_ios_ext_host_t *host);

int kira_ios_ext_host_spawn(kira_ios_ext_host_t *host,
                            const char *bundle_id,
                            uint32_t ent_mask,
                            uint32_t mem_cap_mib,
                            uint64_t now_ms,
                            uint32_t *out_slot);

int kira_ios_ext_host_tick_watchdog(kira_ios_ext_host_t *host,
                                    uint64_t now_ms,
                                    uint32_t *out_killed);

int kira_ios_ext_host_revoke(kira_ios_ext_host_t *host, uint32_t slot);

int kira_ios_ext_host_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IOS_EXT_HOST_H */
