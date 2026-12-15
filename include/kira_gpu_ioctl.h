#ifndef KIRA_GPU_IOCTL_H
#define KIRA_GPU_IOCTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Android 16 QPR2 GPU IOCTL Allowlist & Malformed-Command Filter
 * for DRM, KGSL (Adreno), and VirtIO-GPU render nodes.
 * Validates Linux _IOC(dir, type, nr, size) bitfields, blocks privileged
 * modesetting/master & deprecated/profiling IOCTLs from unprivileged app
 * capsules, rejects oversized payload pointers and unknown vendor IOCTLs
 * fail-closed. Pure ISO C11, zero static BSS, zero heap allocations.
 */

/* Standard Linux generic ioctl bitfield encoding (x86_64 & arm64 ABI). */
#define KIRA_IOC_NRBITS    8u
#define KIRA_IOC_TYPEBITS  8u
#define KIRA_IOC_SIZEBITS  14u
#define KIRA_IOC_DIRBITS   2u

#define KIRA_IOC_NRMASK    ((1u << KIRA_IOC_NRBITS) - 1u)
#define KIRA_IOC_TYPEMASK  ((1u << KIRA_IOC_TYPEBITS) - 1u)
#define KIRA_IOC_SIZEMASK  ((1u << KIRA_IOC_SIZEBITS) - 1u)
#define KIRA_IOC_DIRMASK   ((1u << KIRA_IOC_DIRBITS) - 1u)

#define KIRA_IOC_NRSHIFT   0u
#define KIRA_IOC_TYPESHIFT (KIRA_IOC_NRSHIFT + KIRA_IOC_NRBITS)
#define KIRA_IOC_SIZESHIFT (KIRA_IOC_TYPESHIFT + KIRA_IOC_TYPEBITS)
#define KIRA_IOC_DIRSHIFT  (KIRA_IOC_SIZESHIFT + KIRA_IOC_SIZEBITS)

#define KIRA_IOC_NONE      0u
#define KIRA_IOC_WRITE     1u
#define KIRA_IOC_READ      2u
#define KIRA_IOC_RW        3u

#define KIRA_IOC_ENCODE(dir, type, nr, size) \
    ((((uint32_t)(dir)  & KIRA_IOC_DIRMASK)  << KIRA_IOC_DIRSHIFT)  | \
     (((uint32_t)(type) & KIRA_IOC_TYPEMASK) << KIRA_IOC_TYPESHIFT) | \
     (((uint32_t)(nr)   & KIRA_IOC_NRMASK)   << KIRA_IOC_NRSHIFT)   | \
     (((uint32_t)(size) & KIRA_IOC_SIZEMASK) << KIRA_IOC_SIZESHIFT))

#define KIRA_IOC_DIR(cmd)  (((uint32_t)(cmd) >> KIRA_IOC_DIRSHIFT)  & KIRA_IOC_DIRMASK)
#define KIRA_IOC_TYPE(cmd) (((uint32_t)(cmd) >> KIRA_IOC_TYPESHIFT) & KIRA_IOC_TYPEMASK)
#define KIRA_IOC_NR(cmd)   (((uint32_t)(cmd) >> KIRA_IOC_NRSHIFT)   & KIRA_IOC_NRMASK)
#define KIRA_IOC_SIZE(cmd) (((uint32_t)(cmd) >> KIRA_IOC_SIZESHIFT) & KIRA_IOC_SIZEMASK)

#define KIRA_GPU_IOC_TYPE_DRM          0x64u /* 'd' */
#define KIRA_GPU_IOC_TYPE_KGSL         0x09u /* Qualcomm Adreno KGSL */
#define KIRA_GPU_DEFAULT_MAX_PAYLOAD   4096u
#define KIRA_GPU_MIN_USER_ADDR         0x1000ULL
#define KIRA_GPU_MAX_USER_ADDR         0x0000800000000000ULL /* 48-bit canonical user VA */

typedef enum {
    KIRA_GPU_NODE_DRM_RENDER = 0,
    KIRA_GPU_NODE_VIRTIO_GPU,
    KIRA_GPU_NODE_KGSL
} kira_gpu_node_t;

typedef enum {
    KIRA_GPU_ALLOW = 0,
    KIRA_GPU_DENY_ARG = -1,
    KIRA_GPU_DENY_MALFORMED_IOC = -2,
    KIRA_GPU_DENY_OVERSIZED_PAYLOAD = -3,
    KIRA_GPU_DENY_BAD_POINTER = -4,
    KIRA_GPU_DENY_PRIVILEGED = -5,
    KIRA_GPU_DENY_DEBUG_DEPRECATED = -6,
    KIRA_GPU_DENY_UNKNOWN_VENDOR = -7
} kira_gpu_verdict_t;

typedef struct {
    uint8_t  dir;
    uint8_t  type;
    uint8_t  nr;
    uint16_t size;
} kira_gpu_ioc_decoded_t;

typedef struct {
    kira_gpu_node_t node_type;
    bool            privileged_master; /* false for unprivileged Android app capsules */
    bool            debug_mode;        /* false in production (Android 16 QPR2) */
    uint16_t        max_payload_bytes; /* 0 -> KIRA_GPU_DEFAULT_MAX_PAYLOAD */
} kira_gpu_policy_t;

typedef struct {
    kira_gpu_policy_t policy;
    uint32_t          allowed_count;
    uint32_t          denied_count;
    uint32_t          denied_privileged;
    uint32_t          denied_malformed;
    uint32_t          denied_vendor;
    uint32_t          denied_pointer;
} kira_gpu_filter_t;

/*
 * Populate hardened production policy for an unprivileged Android app capsule.
 * requires:   pol != NULL (no-op if NULL).
 * ensures:    sets pol->node_type, disables privileged_master/debug_mode, and
 *             sets max_payload_bytes = KIRA_GPU_DEFAULT_MAX_PAYLOAD.
 * terminates: O(1).
 * effects:    writes *pol when pol != NULL.
 */
void kira_gpu_policy_default(kira_gpu_policy_t *pol, kira_gpu_node_t node);

/*
 * Initialize GPU IOCTL filter instance (NULL policy -> unprivileged DRM render).
 * requires:   f != NULL; if pol != NULL, pol->node_type is valid and
 *             pol->max_payload_bytes <= KIRA_IOC_SIZEMASK.
 * ensures:    zeros *f, copies/defaults policy, and returns KIRA_GPU_ALLOW on success.
 * terminates: O(1).
 * effects:    writes *f only (0 B .bss).
 */
int kira_gpu_filter_init(kira_gpu_filter_t *f, const kira_gpu_policy_t *pol);

/*
 * Decode raw 32-bit Linux IOCTL command into its 4 bitfields.
 * requires:   out != NULL.
 * ensures:    populates out->{dir,type,nr,size} and returns KIRA_GPU_ALLOW.
 * terminates: O(1).
 * effects:    writes *out only.
 */
int kira_gpu_ioctl_decode(uint32_t cmd, kira_gpu_ioc_decoded_t *out);

/*
 * Evaluate a GPU IOCTL command + user payload pointer against the active policy.
 * requires:   f != NULL.
 * ensures:    validates _IOC dir/size invariants, payload cap, canonical user VA
 *             bounds without wrap-around, vendor magic, and static ROM allowlist;
 *             fails closed on any violation and updates filter counters.
 * terminates: O(1) bounded scan of k_gpu_rules.
 * effects:    updates *f counters only (0 B .bss).
 */
kira_gpu_verdict_t kira_gpu_ioctl_check(kira_gpu_filter_t *f,
                                        uint32_t cmd,
                                        uint64_t arg_ptr);

/*
 * Built-in selftest (returns 0 on pass).
 * requires:   none.
 * ensures:    returns 0 iff allowlist, master-deny, malformed-ioc, and unknown-vendor checks pass.
 * terminates: O(1).
 * effects:    temporary stack filter only (0 B .bss).
 */
int kira_gpu_ioctl_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GPU_IOCTL_H */
