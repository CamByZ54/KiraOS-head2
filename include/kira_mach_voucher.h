#ifndef KIRA_MACH_VOUCHER_H
#define KIRA_MACH_VOUCHER_H

#include <stddef.h>
#include <stdint.h>

/* Darwin/Mach IPC voucher rights bitmask */
#define KIRA_MACH_RIGHT_SEND      (1U << 0)
#define KIRA_MACH_RIGHT_RECV      (1U << 1)
#define KIRA_MACH_RIGHT_SEND_ONCE (1U << 2)
#define KIRA_MACH_RIGHT_BANK      (1U << 3)
#define KIRA_MACH_RIGHT_PI_BOOST  (1U << 4)
#define KIRA_MACH_RIGHT_ALL_MASK  (KIRA_MACH_RIGHT_SEND |      \
                                   KIRA_MACH_RIGHT_RECV |      \
                                   KIRA_MACH_RIGHT_SEND_ONCE | \
                                   KIRA_MACH_RIGHT_BANK |      \
                                   KIRA_MACH_RIGHT_PI_BOOST)

/* Bounded static-capacity table limits (zero heap, 0 B .bss) */
#define KIRA_MACH_MAX_VOUCHERS 32U
#define KIRA_MACH_MAX_PI_DEPTH 8U
#define KIRA_MACH_HANDLE_NONE  0U

/* Voucher lifecycle states */
#define KIRA_MACH_STATE_FREE  0U
#define KIRA_MACH_STATE_ALIVE 1U
#define KIRA_MACH_STATE_DEAD  2U

/* Return codes (0 on success, negative on fail-closed error) */
#define KIRA_MACH_OK         0
#define KIRA_MACH_ERR_INVAL  (-1)
#define KIRA_MACH_ERR_FULL   (-2)
#define KIRA_MACH_ERR_NOENT  (-3)
#define KIRA_MACH_ERR_DEAD   (-4)
#define KIRA_MACH_ERR_PERM   (-5)
#define KIRA_MACH_ERR_CYCLE  (-6)
#define KIRA_MACH_ERR_DEPTH  (-7)

typedef struct kira_mach_voucher {
    uint32_t handle;
    uint32_t parent_handle;
    uint32_t owner_pid;
    uint32_t rights;
    uint8_t base_prio;
    uint8_t eff_prio;
    uint8_t state;
    uint8_t depth;
} kira_mach_voucher_t;

typedef struct kira_mach_vtable {
    kira_mach_voucher_t entries[KIRA_MACH_MAX_VOUCHERS];
    uint32_t next_gen;
    uint32_t active_count;
    uint32_t dead_count;
} kira_mach_vtable_t;

int kira_mach_voucher_table_init(kira_mach_vtable_t *vt);

int kira_mach_voucher_create(kira_mach_vtable_t *vt,
                             uint32_t owner_pid,
                             uint32_t rights,
                             uint8_t base_prio,
                             uint32_t *out_handle);

int kira_mach_voucher_attenuate(kira_mach_vtable_t *vt,
                                uint32_t parent_handle,
                                uint32_t new_owner_pid,
                                uint32_t child_rights,
                                uint32_t *out_child);

int kira_mach_voucher_pi_boost(kira_mach_vtable_t *vt,
                               uint32_t handle,
                               uint8_t caller_prio,
                               uint8_t *out_eff_prio);

int kira_mach_voucher_mark_dead(kira_mach_vtable_t *vt,
                                uint32_t handle);

int kira_mach_voucher_selftest(void);

#endif /* KIRA_MACH_VOUCHER_H */
