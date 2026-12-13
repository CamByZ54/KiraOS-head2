#ifndef KIRA_RESCUE16K_H
#define KIRA_RESCUE16K_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_RESCUE_MAX_CODE_BYTES 16384U

typedef enum {
    KIRA_RESCUE_KEY_NONE     = 0,
    KIRA_RESCUE_KEY_FLIP_AB  = 'F',
    KIRA_RESCUE_KEY_REBOOT   = 'R',
    KIRA_RESCUE_KEY_POWEROFF = 'P'
} kira_rescue_action_t;

typedef struct {
    bool     mlocked;
    bool     tpm_present;
    bool     pcr11_extended;
    char     active_slot;      /* 'A' or 'B' */
    uint32_t flip_count;
    uint32_t rejected_keys;
} kira_rescue_state_t;

void kira_rescue16k_init(kira_rescue_state_t *st, char initial_slot);
int  kira_rescue16k_lock_memory(kira_rescue_state_t *st); /* mlockall(MCL_CURRENT), non-fatal EPERM */
int  kira_rescue16k_cap_pcr11(kira_rescue_state_t *st, const char *tpm_dev_path); /* probes /dev/tpmrm0, extends PCR-11 SHA-256 */
kira_rescue_action_t kira_rescue16k_dispatch_key(kira_rescue_state_t *st, int ch, bool dry_run);
int  kira_rescue16k_format_status_json(const kira_rescue_state_t *st, char *buf, size_t cap);
int  kira_rescue16k_selftest(void);
#endif
