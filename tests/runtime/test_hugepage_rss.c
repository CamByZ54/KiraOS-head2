#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "kira_hugepage.h"

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static double ns_to_us(uint64_t start_ns, uint64_t end_ns)
{
    if (end_ns < start_ns) {
        return 0.0;
    }
    return (double)(end_ns - start_ns) / 1000.0;
}

static bool read_proc_rss_kib(size_t *out_vm_rss_kib, size_t *out_vm_hwm_kib)
{
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp == NULL) {
        return false;
    }

    size_t vm_rss = 0U;
    size_t vm_hwm = 0U;
    bool got_rss = false;
    bool got_hwm = false;
    char line[256];

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strncmp(line, "VmRSS:", 6U) == 0) {
            vm_rss = (size_t)strtoull(line + 6, NULL, 10);
            got_rss = true;
        } else if (strncmp(line, "VmHWM:", 6U) == 0) {
            vm_hwm = (size_t)strtoull(line + 6, NULL, 10);
            got_hwm = true;
        }
        if (got_rss && got_hwm) {
            break;
        }
    }

    (void)fclose(fp);
    if (out_vm_rss_kib != NULL) {
        *out_vm_rss_kib = vm_rss;
    }
    if (out_vm_hwm_kib != NULL) {
        *out_vm_hwm_kib = vm_hwm;
    }
    return got_rss && got_hwm;
}

static void touch_pages(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t off = 0U; off < len; off += 4096U) {
        p[off] = (uint8_t)((off >> 12U) ^ 0xA5U);
    }
    if (len > 0U) {
        p[len - 1U] = 0x5AU;
    }
}

static void run_tier_bench(
    const char *label,
    size_t size_bytes,
    kira_huge_tier_t min_tier,
    bool use_huge_alloc)
{
    size_t rss_before = 0U;
    size_t hwm_before = 0U;
    assert(read_proc_rss_kib(&rss_before, &hwm_before));

    kira_huge_buf_t buf;
    memset(&buf, 0, sizeof(buf));

    uint64_t t0 = monotonic_ns();
    bool ok = use_huge_alloc
        ? kira_huge_alloc(size_bytes, true, &buf)
        : kira_huge_alloc_tier(size_bytes, min_tier, true, &buf);
    uint64_t t1 = monotonic_ns();

    assert(ok);
    assert(kira_huge_truss_buf_valid(&buf, size_bytes));
    assert(buf.mapped_len >= size_bytes);
    assert(buf.mapped_len > 0U);

    size_t expected_align = kira_huge_tier_bytes(
        (min_tier > kira_huge_select_tier(size_bytes))
            ? min_tier
            : kira_huge_select_tier(size_bytes));
    assert(expected_align > 0U);
    assert(kira_huge_truss_is_aligned(buf.ptr, expected_align));

    uint64_t t2 = monotonic_ns();
    touch_pages(buf.ptr, buf.mapped_len);
    uint64_t t3 = monotonic_ns();

    size_t rss_after_touch = 0U;
    size_t hwm_after_touch = 0U;
    assert(read_proc_rss_kib(&rss_after_touch, &hwm_after_touch));
    assert(rss_after_touch >= rss_before);

    uint64_t t4 = monotonic_ns();
    bool dn_ok = kira_huge_dontneed(buf.ptr, buf.mapped_len);
    uint64_t t5 = monotonic_ns();
    assert(dn_ok);

    size_t rss_after_dontneed = 0U;
    size_t hwm_after_dontneed = 0U;
    assert(read_proc_rss_kib(&rss_after_dontneed, &hwm_after_dontneed));
    assert(rss_after_dontneed < rss_after_touch);

    /* Verify MADV_DONTNEED zero-fill contract on re-read */
    const volatile uint8_t *check = (const volatile uint8_t *)buf.ptr;
    assert(check[0] == 0U);

    size_t mapped_kib = buf.mapped_len / 1024U;
    int hint = buf.hugepage_hint ? 1 : 0;

    kira_huge_free(&buf);
    assert(buf.ptr == NULL);
    assert(buf.mapped_len == 0U);

    printf(
        "[%-16s] size=%zu KiB mapped=%zu KiB hint=%d | "
        "alloc=%.2f us touch=%.2f us dontneed=%.2f us | "
        "VmRSS: %zu -> %zu -> %zu KiB | VmHWM=%zu KiB\n",
        label,
        size_bytes / 1024U,
        mapped_kib,
        hint,
        ns_to_us(t0, t1),
        ns_to_us(t2, t3),
        ns_to_us(t4, t5),
        rss_before,
        rss_after_touch,
        rss_after_dontneed,
        hwm_after_dontneed);
}

int main(void)
{
    assert(kira_huge_selftest());
    assert(kira_huge_select_tier(4096U) == KIRA_HUGE_TIER_NONE);
    assert(kira_huge_select_tier(KIRA_MTHP_64K_SIZE) == KIRA_HUGE_TIER_64K);
    assert(kira_huge_select_tier(KIRA_MTHP_512K_SIZE) == KIRA_HUGE_TIER_512K);
    assert(kira_huge_select_tier(KIRA_MTHP_2M_SIZE) == KIRA_HUGE_TIER_2M);

    run_tier_bench("mTHP-64K",  KIRA_MTHP_64K_SIZE,        KIRA_HUGE_TIER_64K,  false);
    run_tier_bench("mTHP-512K", KIRA_MTHP_512K_SIZE,       KIRA_HUGE_TIER_512K, false);
    run_tier_bench("THP-2M",    KIRA_HUGEPAGE_SIZE,        KIRA_HUGE_TIER_2M,   true);
    run_tier_bench("THP-8M",    (size_t)8U * 1024U * 1024U, KIRA_HUGE_TIER_2M,  true);

    size_t final_rss = 0U;
    size_t peak_rss = 0U;
    assert(read_proc_rss_kib(&final_rss, &peak_rss));
    printf("PASS test_hugepage_rss: final VmRSS=%zu KiB, Peak RSS (VmHWM)=%zu KiB (%.2f MiB)\n",
           final_rss, peak_rss, (double)peak_rss / 1024.0);
    return 0;
}
