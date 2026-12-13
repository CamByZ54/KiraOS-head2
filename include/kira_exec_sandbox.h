#ifndef KIRA_EXEC_SANDBOX_H
#define KIRA_EXEC_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS Execution Sandbox & W^X Memory Hardening Layer
 *
 * Enforces live Linux process hardening (PR_SET_NO_NEW_PRIVS, PR_SET_DUMPABLE,
 * RLIMIT_CORE, RLIMIT_NOFILE, RLIMIT_CPU, RLIMIT_AS) alongside a page-aligned,
 * quota-bounded W^X (Write XOR Execute) memory allocator that strictly rejects
 * simultaneous PROT_WRITE | PROT_EXEC mappings and verifies live VMA state.
 */

#define KIRA_SBX_MAX_REGIONS        64U
#define KIRA_SBX_RLIMIT_UNSET       UINT64_MAX
#define KIRA_SBX_DEFAULT_MAX_BYTES  ((size_t)64U * 1024U * 1024U)
#define KIRA_SBX_DEFAULT_NOFILE     256U

typedef enum kira_sbx_err {
    KIRA_SBX_OK                =  0,
    KIRA_SBX_ERR_INVAL         = -1,
    KIRA_SBX_ERR_WX_VIOLATION  = -2,
    KIRA_SBX_ERR_UNALIGNED     = -3,
    KIRA_SBX_ERR_QUOTA         = -4,
    KIRA_SBX_ERR_NOT_FOUND     = -5,
    KIRA_SBX_ERR_SYSCALL       = -6,
    KIRA_SBX_ERR_VERIFY        = -7,
    KIRA_SBX_ERR_OVERFLOW      = -8,
    KIRA_SBX_ERR_STATE         = -9
} kira_sbx_err_t;

typedef struct kira_sbx_policy {
    bool     enforce_no_new_privs;
    bool     disable_dumpable;
    uint64_t rlimit_core;      /* 0 disables core dumps; KIRA_SBX_RLIMIT_UNSET skips */
    uint64_t rlimit_nofile;    /* Max open FDs; KIRA_SBX_RLIMIT_UNSET skips */
    uint64_t rlimit_cpu_sec;   /* CPU seconds cap; KIRA_SBX_RLIMIT_UNSET skips */
    uint64_t rlimit_as_bytes;  /* Address space cap; KIRA_SBX_RLIMIT_UNSET skips */
    size_t   max_wx_bytes;     /* Strict byte quota for tracked W^X mappings */
    uint32_t max_wx_regions;   /* Max simultaneous tracked regions (<= KIRA_SBX_MAX_REGIONS) */
} kira_sbx_policy_t;

typedef struct kira_sbx_region {
    void    *addr;
    size_t   len;
    int      prot;
    bool     in_use;
    bool     was_written;
    uint64_t transitions;
} kira_sbx_region_t;

typedef struct kira_sbx_ctx {
    kira_sbx_policy_t policy;
    size_t            page_size;
    bool              initialized;
    bool              applied;
    size_t            live_bytes;
    size_t            live_pages;
    uint32_t          live_regions;
    uint64_t          wx_rejections;
    uint64_t          quota_rejections;
    kira_sbx_region_t regions[KIRA_SBX_MAX_REGIONS];
} kira_sbx_ctx_t;

typedef struct kira_sbx_state_report {
    bool     no_new_privs_active;
    bool     dumpable_disabled;
    bool     core_dumps_disabled;
    uint64_t rlim_core_cur;
    uint64_t rlim_core_max;
    uint64_t rlim_nofile_cur;
    uint64_t rlim_cpu_cur;
    uint64_t rlim_as_cur;
    size_t   tracked_bytes;
    size_t   tracked_pages;
    uint32_t tracked_regions;
    uint32_t wx_violations_found;
    bool     wx_clean;
} kira_sbx_state_report_t;

/* Populate a hardened default sandbox policy. */
void kira_sandbox_policy_default(kira_sbx_policy_t *policy);

/* Initialize a caller-owned sandbox context with the given policy (NULL = default). */
kira_sbx_err_t kira_sandbox_init(kira_sbx_ctx_t *ctx,
                                 const kira_sbx_policy_t *policy);

/* Release all tracked W^X mappings and reset context state. */
kira_sbx_err_t kira_sandbox_destroy(kira_sbx_ctx_t *ctx);

/* Apply process-level hardening (prctl NO_NEW_PRIVS, PR_SET_DUMPABLE, setrlimit). */
kira_sbx_err_t kira_sandbox_apply(kira_sbx_ctx_t *ctx);

/*
 * Allocate a page-aligned anonymous mapping under strict W^X and quota controls.
 * Hard-rejects PROT_WRITE | PROT_EXEC with KIRA_SBX_ERR_WX_VIOLATION (errno=EPERM).
 */
kira_sbx_err_t kira_sandbox_mmap_wx(kira_sbx_ctx_t *ctx,
                                    size_t len,
                                    int prot,
                                    void **out_addr);

/*
 * Change protection on a tracked mapping under strict W^X controls (e.g. RW -> RX).
 * Hard-rejects PROT_WRITE | PROT_EXEC with KIRA_SBX_ERR_WX_VIOLATION (errno=EPERM).
 */
kira_sbx_err_t kira_sandbox_mprotect_wx(kira_sbx_ctx_t *ctx,
                                        void *addr,
                                        size_t len,
                                        int new_prot);

/* Unmap a tracked W^X mapping and return its pages to the quota. */
kira_sbx_err_t kira_sandbox_munmap_wx(kira_sbx_ctx_t *ctx,
                                      void *addr,
                                      size_t len);

/*
 * Verify live sandbox state: tracked accounting, zero simultaneous W+X mappings
 * (cross-checked against /proc/self/maps on Linux), and applied prctl/rlimit state.
 */
kira_sbx_err_t kira_sandbox_verify_state(const kira_sbx_ctx_t *ctx,
                                         kira_sbx_state_report_t *out_report);

/* Return a short human-readable string for a sandbox error code. */
const char *kira_sandbox_strerror(kira_sbx_err_t err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXEC_SANDBOX_H */
