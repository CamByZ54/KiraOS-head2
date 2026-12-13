#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_exec_sandbox.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

static bool is_power_of_two(size_t v)
{
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static bool prot_is_valid(int prot)
{
    const int allowed = PROT_READ | PROT_WRITE | PROT_EXEC;
    return (prot & ~allowed) == 0;
}

static bool prot_violates_wx(int prot)
{
    return ((prot & PROT_WRITE) != 0) && ((prot & PROT_EXEC) != 0);
}

static kira_sbx_err_t apply_rlimit_cap(int resource, uint64_t requested)
{
    if (requested == KIRA_SBX_RLIMIT_UNSET) {
        return KIRA_SBX_OK;
    }

    struct rlimit cur;
    if (getrlimit(resource, &cur) != 0) {
        return KIRA_SBX_ERR_SYSCALL;
    }

    rlim_t target = (rlim_t)requested;
    if (cur.rlim_max != RLIM_INFINITY && target > cur.rlim_max) {
        target = cur.rlim_max;
    }

    struct rlimit next;
    next.rlim_cur = target;
    next.rlim_max = target;
    if (setrlimit(resource, &next) != 0) {
        return KIRA_SBX_ERR_SYSCALL;
    }
    return KIRA_SBX_OK;
}

static kira_sbx_region_t *find_region(kira_sbx_ctx_t *ctx,
                                      const void *addr,
                                      size_t len)
{
    for (uint32_t i = 0U; i < KIRA_SBX_MAX_REGIONS; ++i) {
        if (ctx->regions[i].in_use &&
            ctx->regions[i].addr == addr &&
            ctx->regions[i].len == len) {
            return &ctx->regions[i];
        }
    }
    return NULL;
}

void kira_sandbox_policy_default(kira_sbx_policy_t *policy)
{
    if (policy == NULL) {
        return;
    }
    policy->enforce_no_new_privs = true;
    policy->disable_dumpable     = true;
    policy->rlimit_core          = 0U;
    policy->rlimit_nofile        = KIRA_SBX_DEFAULT_NOFILE;
    policy->rlimit_cpu_sec       = KIRA_SBX_RLIMIT_UNSET;
    policy->rlimit_as_bytes      = KIRA_SBX_RLIMIT_UNSET;
    policy->max_wx_bytes         = KIRA_SBX_DEFAULT_MAX_BYTES;
    policy->max_wx_regions       = KIRA_SBX_MAX_REGIONS;
}

kira_sbx_err_t kira_sandbox_init(kira_sbx_ctx_t *ctx,
                                 const kira_sbx_policy_t *policy)
{
    if (ctx == NULL) {
        errno = EINVAL;
        return KIRA_SBX_ERR_INVAL;
    }

    memset(ctx, 0, sizeof(*ctx));

    if (policy != NULL) {
        ctx->policy = *policy;
    } else {
        kira_sandbox_policy_default(&ctx->policy);
    }

    if (ctx->policy.max_wx_regions == 0U ||
        ctx->policy.max_wx_regions > KIRA_SBX_MAX_REGIONS) {
        ctx->policy.max_wx_regions = KIRA_SBX_MAX_REGIONS;
    }

    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0 || !is_power_of_two((size_t)ps)) {
        errno = EINVAL;
        return KIRA_SBX_ERR_SYSCALL;
    }

    ctx->page_size   = (size_t)ps;
    ctx->initialized = true;
    ctx->applied     = false;
    return KIRA_SBX_OK;
}

kira_sbx_err_t kira_sandbox_destroy(kira_sbx_ctx_t *ctx)
{
    if (ctx == NULL || !ctx->initialized) {
        errno = EINVAL;
        return KIRA_SBX_ERR_INVAL;
    }

    kira_sbx_err_t first_err = KIRA_SBX_OK;
    for (uint32_t i = 0U; i < KIRA_SBX_MAX_REGIONS; ++i) {
        if (ctx->regions[i].in_use) {
            if (munmap(ctx->regions[i].addr, ctx->regions[i].len) != 0 &&
                first_err == KIRA_SBX_OK) {
                first_err = KIRA_SBX_ERR_SYSCALL;
            }
            memset(&ctx->regions[i], 0, sizeof(ctx->regions[i]));
        }
    }

    ctx->live_bytes   = 0U;
    ctx->live_pages   = 0U;
    ctx->live_regions = 0U;
    ctx->initialized  = false;
    ctx->applied      = false;
    return first_err;
}

kira_sbx_err_t kira_sandbox_apply(kira_sbx_ctx_t *ctx)
{
    if (ctx == NULL || !ctx->initialized) {
        errno = EINVAL;
        return KIRA_SBX_ERR_STATE;
    }

    kira_sbx_err_t err;

    err = apply_rlimit_cap(RLIMIT_CORE, ctx->policy.rlimit_core);
    if (err != KIRA_SBX_OK) {
        return err;
    }

    err = apply_rlimit_cap(RLIMIT_NOFILE, ctx->policy.rlimit_nofile);
    if (err != KIRA_SBX_OK) {
        return err;
    }

    err = apply_rlimit_cap(RLIMIT_CPU, ctx->policy.rlimit_cpu_sec);
    if (err != KIRA_SBX_OK) {
        return err;
    }

    err = apply_rlimit_cap(RLIMIT_AS, ctx->policy.rlimit_as_bytes);
    if (err != KIRA_SBX_OK) {
        return err;
    }

#if defined(__linux__)
    if (ctx->policy.disable_dumpable) {
        if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
            return KIRA_SBX_ERR_SYSCALL;
        }
    }

    if (ctx->policy.enforce_no_new_privs) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            return KIRA_SBX_ERR_SYSCALL;
        }
    }
#endif

    ctx->applied = true;
    return KIRA_SBX_OK;
}

kira_sbx_err_t kira_sandbox_mmap_wx(kira_sbx_ctx_t *ctx,
                                    size_t len,
                                    int prot,
                                    void **out_addr)
{
    if (out_addr != NULL) {
        *out_addr = NULL;
    }
    if (ctx == NULL || !ctx->initialized || out_addr == NULL) {
        errno = EINVAL;
        return KIRA_SBX_ERR_INVAL;
    }

    if (!prot_is_valid(prot)) {
        errno = EINVAL;
        return KIRA_SBX_ERR_INVAL;
    }

    if (prot_violates_wx(prot)) {
        ctx->wx_rejections++;
        errno = EPERM;
        return KIRA_SBX_ERR_WX_VIOLATION;
    }

    if (len == 0U || (len & (ctx->page_size - 1U)) != 0U) {
        errno = EINVAL;
        return KIRA_SBX_ERR_UNALIGNED;
    }

    if (ctx->live_bytes > SIZE_MAX - len) {
        errno = EOVERFLOW;
        return KIRA_SBX_ERR_OVERFLOW;
    }

    if (ctx->policy.max_wx_bytes > 0U &&
        (ctx->live_bytes + len) > ctx->policy.max_wx_bytes) {
        ctx->quota_rejections++;
        errno = ENOMEM;
        return KIRA_SBX_ERR_QUOTA;
    }

    uint32_t max_reg = ctx->policy.max_wx_regions;
    if (max_reg > KIRA_SBX_MAX_REGIONS) {
        max_reg = KIRA_SBX_MAX_REGIONS;
    }
    if (ctx->live_regions >= max_reg) {
        ctx->quota_rejections++;
        errno = ENOMEM;
        return KIRA_SBX_ERR_QUOTA;
    }

    kira_sbx_region_t *slot = NULL;
    for (uint32_t i = 0U; i < KIRA_SBX_MAX_REGIONS; ++i) {
        if (!ctx->regions[i].in_use) {
            slot = &ctx->regions[i];
            break;
        }
    }
    if (slot == NULL) {
        ctx->quota_rejections++;
        errno = ENOMEM;
        return KIRA_SBX_ERR_QUOTA;
    }

    void *mapped = mmap(NULL, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        return KIRA_SBX_ERR_SYSCALL;
    }

    slot->addr        = mapped;
    slot->len         = len;
    slot->prot        = prot;
    slot->in_use      = true;
    slot->was_written = ((prot & PROT_WRITE) != 0);
    slot->transitions = 0U;

    ctx->live_bytes   += len;
    ctx->live_pages   += len / ctx->page_size;
    ctx->live_regions += 1U;

    *out_addr = mapped;
    return KIRA_SBX_OK;
}

kira_sbx_err_t kira_sandbox_mprotect_wx(kira_sbx_ctx_t *ctx,
                                        void *addr,
                                        size_t len,
                                        int new_prot)
{
    if (ctx == NULL || !ctx->initialized || addr == NULL) {
        errno = EINVAL;
        return KIRA_SBX_ERR_INVAL;
    }

    if (!prot_is_valid(new_prot)) {
        errno = EINVAL;
        return KIRA_SBX_ERR_INVAL;
    }

    if (prot_violates_wx(new_prot)) {
        ctx->wx_rejections++;
        errno = EPERM;
        return KIRA_SBX_ERR_WX_VIOLATION;
    }

    if (len == 0U ||
        (((uintptr_t)addr) & (ctx->page_size - 1U)) != 0U ||
        (len & (ctx->page_size - 1U)) != 0U) {
        errno = EINVAL;
        return KIRA_SBX_ERR_UNALIGNED;
    }

    kira_sbx_region_t *region = find_region(ctx, addr, len);
    if (region == NULL) {
        errno = ENOENT;
        return KIRA_SBX_ERR_NOT_FOUND;
    }

    if (mprotect(addr, len, new_prot) != 0) {
        return KIRA_SBX_ERR_SYSCALL;
    }

    region->prot = new_prot;
    region->transitions += 1U;
    if ((new_prot & PROT_WRITE) != 0) {
        region->was_written = true;
    }
    return KIRA_SBX_OK;
}

kira_sbx_err_t kira_sandbox_munmap_wx(kira_sbx_ctx_t *ctx,
                                      void *addr,
                                      size_t len)
{
    if (ctx == NULL || !ctx->initialized || addr == NULL) {
        errno = EINVAL;
        return KIRA_SBX_ERR_INVAL;
    }

    if (len == 0U ||
        (((uintptr_t)addr) & (ctx->page_size - 1U)) != 0U ||
        (len & (ctx->page_size - 1U)) != 0U) {
        errno = EINVAL;
        return KIRA_SBX_ERR_UNALIGNED;
    }

    kira_sbx_region_t *region = find_region(ctx, addr, len);
    if (region == NULL) {
        errno = ENOENT;
        return KIRA_SBX_ERR_NOT_FOUND;
    }

    if (munmap(addr, len) != 0) {
        return KIRA_SBX_ERR_SYSCALL;
    }

    size_t pages = len / ctx->page_size;
    memset(region, 0, sizeof(*region));

    ctx->live_bytes   -= len;
    ctx->live_pages   -= pages;
    ctx->live_regions -= 1U;
    return KIRA_SBX_OK;
}

#if defined(__linux__)
/*
 * Cross-check tracked regions against live /proc/self/maps kernel VMA entries
 * to detect any simultaneous write+execute mapping.
 */
static uint32_t audit_proc_maps_wx(const kira_sbx_ctx_t *ctx)
{
    if (ctx->live_regions == 0U) {
        return 0U;
    }

    FILE *fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) {
        return 0U;
    }

    uint32_t violations = 0U;
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *dash = strchr(line, '-');
        if (dash == NULL) {
            continue;
        }
        char *end1 = NULL;
        unsigned long long vma_start = strtoull(line, &end1, 16);
        if (end1 != dash) {
            continue;
        }
        char *end2 = NULL;
        unsigned long long vma_end = strtoull(dash + 1, &end2, 16);
        if (end2 == NULL || *end2 != ' ') {
            continue;
        }

        const char *perms = end2 + 1;
        if (perms[0] == '\0' || perms[1] == '\0' || perms[2] == '\0') {
            continue;
        }

        bool is_wx = (perms[1] == 'w' && perms[2] == 'x');
        if (!is_wx) {
            continue;
        }

        for (uint32_t i = 0U; i < KIRA_SBX_MAX_REGIONS; ++i) {
            if (!ctx->regions[i].in_use) {
                continue;
            }
            unsigned long long r_start = (unsigned long long)(uintptr_t)ctx->regions[i].addr;
            unsigned long long r_end   = r_start + (unsigned long long)ctx->regions[i].len;
            if (vma_start < r_end && vma_end > r_start) {
                violations += 1U;
            }
        }
    }

    (void)fclose(fp);
    return violations;
}
#endif

kira_sbx_err_t kira_sandbox_verify_state(const kira_sbx_ctx_t *ctx,
                                         kira_sbx_state_report_t *out_report)
{
    if (ctx == NULL || !ctx->initialized) {
        errno = EINVAL;
        return KIRA_SBX_ERR_STATE;
    }

    kira_sbx_state_report_t rep;
    memset(&rep, 0, sizeof(rep));

    size_t   sum_bytes = 0U;
    size_t   sum_pages = 0U;
    uint32_t count_reg = 0U;
    uint32_t wx_found  = 0U;

    for (uint32_t i = 0U; i < KIRA_SBX_MAX_REGIONS; ++i) {
        const kira_sbx_region_t *r = &ctx->regions[i];
        if (!r->in_use) {
            continue;
        }
        if (r->addr == NULL || r->len == 0U ||
            (((uintptr_t)r->addr) & (ctx->page_size - 1U)) != 0U ||
            (r->len & (ctx->page_size - 1U)) != 0U) {
            return KIRA_SBX_ERR_VERIFY;
        }
        if (prot_violates_wx(r->prot)) {
            wx_found += 1U;
        }
        if (sum_bytes > SIZE_MAX - r->len) {
            return KIRA_SBX_ERR_OVERFLOW;
        }
        sum_bytes += r->len;
        sum_pages += r->len / ctx->page_size;
        count_reg += 1U;
    }

#if defined(__linux__)
    wx_found += audit_proc_maps_wx(ctx);

    int nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    rep.no_new_privs_active = (nnp == 1);

    int dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    rep.dumpable_disabled = (dumpable == 0);
#endif

    struct rlimit rl;
    if (getrlimit(RLIMIT_CORE, &rl) == 0) {
        rep.rlim_core_cur = (uint64_t)rl.rlim_cur;
        rep.rlim_core_max = (uint64_t)rl.rlim_max;
        rep.core_dumps_disabled = (rl.rlim_cur == 0 && rl.rlim_max == 0);
    }
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rep.rlim_nofile_cur = (uint64_t)rl.rlim_cur;
    }
    if (getrlimit(RLIMIT_CPU, &rl) == 0) {
        rep.rlim_cpu_cur = (uint64_t)rl.rlim_cur;
    }
    if (getrlimit(RLIMIT_AS, &rl) == 0) {
        rep.rlim_as_cur = (uint64_t)rl.rlim_cur;
    }

    rep.tracked_bytes       = sum_bytes;
    rep.tracked_pages       = sum_pages;
    rep.tracked_regions     = count_reg;
    rep.wx_violations_found = wx_found;
    rep.wx_clean            = (wx_found == 0U);

    if (out_report != NULL) {
        *out_report = rep;
    }

    if (sum_bytes != ctx->live_bytes ||
        sum_pages != ctx->live_pages ||
        count_reg != ctx->live_regions) {
        return KIRA_SBX_ERR_VERIFY;
    }

    if (ctx->policy.max_wx_bytes > 0U && sum_bytes > ctx->policy.max_wx_bytes) {
        return KIRA_SBX_ERR_VERIFY;
    }

    if (!rep.wx_clean) {
        return KIRA_SBX_ERR_VERIFY;
    }

    if (ctx->applied) {
#if defined(__linux__)
        if (ctx->policy.enforce_no_new_privs && !rep.no_new_privs_active) {
            return KIRA_SBX_ERR_VERIFY;
        }
        if (ctx->policy.disable_dumpable && !rep.dumpable_disabled) {
            return KIRA_SBX_ERR_VERIFY;
        }
#endif
        if (ctx->policy.rlimit_core == 0U && !rep.core_dumps_disabled) {
            return KIRA_SBX_ERR_VERIFY;
        }
        if (ctx->policy.rlimit_nofile != KIRA_SBX_RLIMIT_UNSET &&
            rep.rlim_nofile_cur > ctx->policy.rlimit_nofile) {
            return KIRA_SBX_ERR_VERIFY;
        }
        if (ctx->policy.rlimit_cpu_sec != KIRA_SBX_RLIMIT_UNSET &&
            rep.rlim_cpu_cur > ctx->policy.rlimit_cpu_sec) {
            return KIRA_SBX_ERR_VERIFY;
        }
        if (ctx->policy.rlimit_as_bytes != KIRA_SBX_RLIMIT_UNSET &&
            rep.rlim_as_cur > ctx->policy.rlimit_as_bytes) {
            return KIRA_SBX_ERR_VERIFY;
        }
    }

    return KIRA_SBX_OK;
}

const char *kira_sandbox_strerror(kira_sbx_err_t err)
{
    switch (err) {
    case KIRA_SBX_OK:               return "ok";
    case KIRA_SBX_ERR_INVAL:        return "invalid argument";
    case KIRA_SBX_ERR_WX_VIOLATION: return "W^X policy violation (PROT_WRITE|PROT_EXEC forbidden)";
    case KIRA_SBX_ERR_UNALIGNED:    return "unaligned address or length";
    case KIRA_SBX_ERR_QUOTA:        return "W^X memory or region quota exceeded";
    case KIRA_SBX_ERR_NOT_FOUND:    return "tracked mapping not found";
    case KIRA_SBX_ERR_SYSCALL:      return "underlying OS syscall failed";
    case KIRA_SBX_ERR_VERIFY:       return "sandbox state verification failed";
    case KIRA_SBX_ERR_OVERFLOW:     return "integer overflow";
    case KIRA_SBX_ERR_STATE:        return "invalid sandbox context state";
    default:                        return "unknown sandbox error";
    }
}
