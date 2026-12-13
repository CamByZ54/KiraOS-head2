#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <time.h>

#include "kira_w45_mla_cache.h"
#include "kira_w45_mxfp4_kernels.h"
#include "kira_w45_camel_taint.h"
#include "kira_w45_apple_ai_mcp.h"

#define BENCH_ITERATIONS 500

typedef int (*bench_fn_t)(void);

static double elapsed_ns(const struct timespec *start, const struct timespec *end) {
    double sec = (double)(end->tv_sec - start->tv_sec);
    double nsec = (double)(end->tv_nsec - start->tv_nsec);
    double total = (sec * 1e9) + nsec;
    return (total < 0.0) ? 0.0 : total;
}

static int run_bench(const char *name, bench_fn_t fn, int iterations, double *out_ms) {
    struct timespec t0;
    struct timespec t1;

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        fprintf(stderr, "[FAIL] %s: clock_gettime(start) failed\n", name);
        return 1;
    }

    for (int i = 0; i < iterations; ++i) {
        int rc = fn();
        if (rc != 0) {
            fprintf(stderr, "[FAIL] %s: iteration %d returned %d (expected 0)\n", name, i, rc);
            return 1;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        fprintf(stderr, "[FAIL] %s: clock_gettime(end) failed\n", name);
        return 1;
    }

    double ns = elapsed_ns(&t0, &t1);
    double total_ms = ns / 1e6;
    double per_op_us = (ns / 1e3) / (double)iterations;

    printf("[BENCH] %-28s iters=%d per_op=%.3f us total=%.3f ms\n",
           name, iterations, per_op_us, total_ms);

    *out_ms = total_ms;
    return 0;
}

int main(void) {
    static const struct {
        const char *name;
        bench_fn_t fn;
    } suites[] = {
        { "kira_w45_mla_selftest", kira_w45_mla_selftest },
        { "kira_w45_mxfp4_selftest", kira_w45_mxfp4_selftest },
        { "kira_w45_camel_selftest", kira_w45_camel_selftest },
        { "kira_w45_apple_mcp_selftest", kira_w45_apple_mcp_selftest }
    };

    const size_t suite_count = sizeof(suites) / sizeof(suites[0]);
    double grand_total_ms = 0.0;

    for (size_t i = 0; i < suite_count; ++i) {
        double suite_ms = 0.0;
        if (run_bench(suites[i].name, suites[i].fn, BENCH_ITERATIONS, &suite_ms) != 0) {
            return 1;
        }
        grand_total_ms += suite_ms;
    }

    printf("[PASS] wave45_t4_ai_bench suites=%zu iters_per_suite=%d total_elapsed=%.3f ms\n",
           suite_count, BENCH_ITERATIONS, grand_total_ms);

    return 0;
}
