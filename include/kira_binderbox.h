#ifndef KIRA_BINDERBOX_H
#define KIRA_BINDERBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-BinderBox (N120) — 16 KiB-Page-Aware Waydroid / binderfs Isolation Profile
 * Pure C11, zero BSS, validates ELF PT_LOAD 16 KiB alignment and Binder IPC transport policy.
 */

#define KIRA_BBOX_PAGE_4K          4096u
#define KIRA_BBOX_PAGE_16K         16384u
#define KIRA_BBOX_ZC_THRESHOLD     4096u
#define KIRA_BBOX_MAX_PARCEL_BYTES (1024u * 1024u)
#define KIRA_BBOX_TF_MEMFD_ZC      0x40u

typedef enum {
    KIRA_BBOX_OK = 0,
    KIRA_BBOX_ERR_ARG = -1,
    KIRA_BBOX_ERR_BAD_ELF = -2,
    KIRA_BBOX_ERR_ALIGN_4K_ONLY = -3,
    KIRA_BBOX_ERR_PATH_UNSAFE = -4,
    KIRA_BBOX_ERR_PARCEL_LIMIT = -5
} kira_bbox_rc_t;

typedef struct {
    uint32_t host_page_size;
    uint32_t min_load_align;
    uint32_t load_segments;
    bool     page16k_ready;
    bool     use_memfd_zc;
    bool     binderfs_confined;
} kira_bbox_profile_t;

/* Audit an in-memory ELF64 shared library (Android JNI .so) for 16 KiB PT_LOAD alignment. */
int kira_bbox_audit_elf64_align(const uint8_t *buf, size_t len,
                                uint32_t host_page_size,
                                kira_bbox_profile_t *out);

/* Validate a binderfs device node path (must stay strictly under /dev/binderfs/ or /dev/anbox-binder). */
int kira_bbox_validate_binderfs_path(const char *dev_path);

/* Decide Binder IPC transport mode (inline vs KIRA_BBOX_TF_MEMFD_ZC zero-copy memfd) for parcel size. */
int kira_bbox_select_transport(size_t parcel_bytes, uint32_t *out_flags);

/* Built-in selftest (0 on pass). */
int kira_binderbox_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BINDERBOX_H */
