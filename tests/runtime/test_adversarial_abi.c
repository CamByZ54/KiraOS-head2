#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_abins.h"
#include "kira_fault_bridge.h"

/*
 * Deterministic, replayable adversarial and fuzz test suite for:
 *   - src/runtime/abi/kira_abins.c (include/kira_abins.h)
 *   - src/runtime/abi/kira_fault_bridge.c (include/kira_fault_bridge.h)
 *
 * Pure ISO C11, 0 B static .bss, <64 KiB stack frames per function.
 */

#define ASSERT_TRUE(cond)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static int test_abins_path_and_name_adversarial(void) {
    const uint8_t key[16] = {
        0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u, 0x28u,
        0x29u, 0x2au, 0x2bu, 0x2cu, 0x2du, 0x2eu, 0x2fu, 0x30u
    };
    const uint8_t pin[KIRA_ABINS_SHA256_PREFIX_LEN] = {
        0xa1u, 0xb2u, 0xc3u, 0xd4u, 0xe5u, 0xf6u, 0x07u, 0x18u
    };
    const char *const clean_env[] = { "PATH=/usr/bin", NULL };
    kira_abins_ctx_t ctx;
    kira_abins_open_req_t req;
    char long_path[4100];
    char long_name[KIRA_ABINS_NAME_MAX + 8u];
    const char *bad_paths[] = {
        NULL,
        "",
        "/",
        "relative/libfoo.so",
        "../libfoo.so",
        "/usr/lib/",
        "/usr/lib/..",
        "/usr/lib/.",
        "/usr/./libfoo.so",
        "/usr/lib/../tmp/libfoo.so",
        "//usr/lib/libfoo.so",
        "/usr/lib//libfoo.so",
        "/usr\\lib/libfoo.so",
        "/usr/lib/lib\nfoo.so",
        "/usr/lib/lib\x7f.so"
    };
    const char *bad_names[] = {
        NULL,
        "",
        ".",
        "..",
        "/etc/passwd",
        "libfoo.so/",
        "sub//libfoo.so",
        "../evil.so",
        "sub/../evil.so",
        "bad\\name.so",
        "bad\nname.so",
        "bad\x7f.so"
    };

    ASSERT_TRUE(kira_abins_ctx_init(&ctx, key) == KIRA_ABINS_OK);
    ASSERT_TRUE(kira_abins_register_ns(&ctx, KIRA_ABINS_NS_LINUX_ELF, 0u,
                                       KIRA_ABINS_FLAG_NONE) == KIRA_ABINS_OK);
    ASSERT_TRUE(kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "libfoo.so",
                                        pin, 0xCAFEBABEULL, KIRA_ABINS_FLAG_NONE) == KIRA_ABINS_OK);

    for (size_t i = 0u; i < sizeof(bad_names) / sizeof(bad_names[0]); ++i) {
        ASSERT_TRUE(kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, bad_names[i],
                                            pin, 0x1111ULL, KIRA_ABINS_FLAG_NONE) == KIRA_ABINS_ERR_INVAL);
        ASSERT_TRUE(kira_abins_lookup_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, bad_names[i]) == NULL);
    }

    memset(long_name, 'a', sizeof(long_name) - 1u);
    long_name[sizeof(long_name) - 1u] = '\0';
    ASSERT_TRUE(kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, long_name,
                                        pin, 0x1111ULL, KIRA_ABINS_FLAG_NONE) == KIRA_ABINS_ERR_INVAL);

    memset(&req, 0, sizeof(req));
    req.caller_ns = KIRA_ABINS_NS_LINUX_ELF;
    req.target_ns = KIRA_ABINS_NS_LINUX_ELF;
    req.lib_name = "libfoo.so";
    req.open_flags = KIRA_ABINS_OPEN_O_NOFOLLOW;
    req.st_mode = 00644u;
    req.envp = clean_env;
    memcpy(req.sha256_prefix, pin, KIRA_ABINS_SHA256_PREFIX_LEN);
    req.team_id_hash = 0xCAFEBABEULL;

    for (size_t i = 0u; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        req.resolved_path = bad_paths[i];
        ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_PATH);
        ASSERT_TRUE(kira_abins_score_open_anomaly_i8(&ctx, &req) >= 48);
    }

    memset(long_path, 'a', sizeof(long_path) - 1u);
    long_path[0] = '/';
    long_path[sizeof(long_path) - 1u] = '\0';
    req.resolved_path = long_path;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_PATH);

    /* Unterminated envp with env_count == 0 must fail-closed at KIRA_ABINS_MAX_ENV_SCAN */
    const char *unterminated_env[KIRA_ABINS_MAX_ENV_SCAN];
    for (size_t i = 0u; i < KIRA_ABINS_MAX_ENV_SCAN; ++i) {
        unterminated_env[i] = "SAFE=1";
    }
    req.resolved_path = "/usr/lib/libfoo.so";
    req.envp = unterminated_env;
    req.env_count = 0u;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_ENV_INJECT);

    /* env_count > KIRA_ABINS_MAX_ENV_SCAN must fail-closed */
    req.env_count = KIRA_ABINS_MAX_ENV_SCAN + 1u;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_ENV_INJECT);

    /* LD_PRELOAD without '=' must still be rejected */
    const char *const bare_preload[] = { "LD_PRELOAD", NULL };
    req.envp = bare_preload;
    req.env_count = 0u;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_ENV_INJECT);

    /* Symlink and non-regular st_mode must fail-closed; regular S_IFREG mode must pass */
    req.envp = clean_env;
    req.st_mode = 0120644u;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_NOFOLLOW);
    ASSERT_TRUE(kira_abins_score_open_anomaly_i8(&ctx, &req) >= 32);
    req.st_mode = 0040755u;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_MODE);
    ASSERT_TRUE(kira_abins_score_open_anomaly_i8(&ctx, &req) >= 32);
    req.st_mode = 0100644u;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_OK);
    ASSERT_TRUE(kira_abins_score_open_anomaly_i8(&ctx, &req) == 0);
    req.st_mode = 00644u;

    /* Corrupted context flags must fail-closed */
    req.envp = clean_env;
    ctx.namespaces[KIRA_ABINS_NS_LINUX_ELF].flags = 0x8000u;
    ASSERT_TRUE(kira_abins_validate_open_policy(&ctx, &req) == KIRA_ABINS_ERR_INVAL);
    ctx.namespaces[KIRA_ABINS_NS_LINUX_ELF].flags = KIRA_ABINS_FLAG_NONE;

    return 0;
}

static int test_abins_ext_table_and_fuzz(void) {
    const uint8_t key[16] = {
        0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u,
        0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu, 0x10u
    };
    kira_abins_ctx_t ctx;
    kira_abins_lib_t ext_libs[256];
    uint64_t rng = 0x9E3779B97F4A7C15ULL;

    ASSERT_TRUE(kira_abins_ctx_init(&ctx, key) == KIRA_ABINS_OK);
    ASSERT_TRUE(kira_abins_ctx_set_ext_libs(&ctx, NULL, 1u) == KIRA_ABINS_ERR_INVAL);
    ASSERT_TRUE(kira_abins_ctx_set_ext_libs(&ctx, ext_libs, 200u) == KIRA_ABINS_ERR_INVAL);
    ASSERT_TRUE(kira_abins_ctx_set_ext_libs(&ctx, ext_libs, 256u) == KIRA_ABINS_OK);

    ASSERT_TRUE(kira_abins_register_ns(&ctx, 0u, (1u << 1), KIRA_ABINS_FLAG_NONE) == KIRA_ABINS_OK);
    ASSERT_TRUE(kira_abins_register_ns(&ctx, 1u, (1u << 2), KIRA_ABINS_FLAG_NO_WEAK) == KIRA_ABINS_OK);
    ASSERT_TRUE(kira_abins_register_ns(&ctx, 2u, 0u, KIRA_ABINS_FLAG_NONE) == KIRA_ABINS_OK);

    for (uint32_t i = 0u; i < 200u; ++i) {
        char name[24];
        uint8_t pin[KIRA_ABINS_SHA256_PREFIX_LEN];
        memset(name, 0, sizeof(name));
        name[0] = 'm';
        name[1] = (char)('0' + (i / 100u) % 10u);
        name[2] = (char)('0' + (i / 10u) % 10u);
        name[3] = (char)('0' + (i % 10u));
        name[4] = '.';
        name[5] = 's';
        name[6] = 'o';
        for (size_t b = 0u; b < KIRA_ABINS_SHA256_PREFIX_LEN; ++b) {
            pin[b] = (uint8_t)((i * 7u + (uint32_t)b) & 0xffu);
        }
        ASSERT_TRUE(kira_abins_register_lib(&ctx, 1u, name, pin, 0x5000ULL + i,
                                            KIRA_ABINS_FLAG_NONE) == KIRA_ABINS_OK);
    }
    ASSERT_TRUE(ctx.ext_lib_count == 200u);

    const char *const env_clean[] = { "HOME=/root", NULL };
    const char *const env_dirty[] = { "DYLD_INSERT_LIBRARIES=/tmp/x.dylib", NULL };
    const char *const paths[] = {
        "/usr/lib/m000.so",
        "/usr/lib/../etc/passwd",
        "relative.so",
        "/usr/lib/m199.so"
    };

    for (uint32_t iter = 0u; iter < 512u; ++iter) {
        uint64_t r = xorshift64(&rng);
        kira_abins_open_req_t req;
        memset(&req, 0, sizeof(req));
        req.caller_ns = (uint32_t)(r % 4u);
        req.target_ns = (uint32_t)((r >> 4) % 4u);
        req.lib_name = ((r & 0x100u) != 0u) ? "m199.so" : "missing.so";
        req.resolved_path = paths[(r >> 10) % 4u];
        req.open_flags = ((r & 0x1000u) != 0u) ? KIRA_ABINS_OPEN_O_NOFOLLOW : 0u;
        req.st_mode = ((r & 0x2000u) != 0u) ? 00644u : 00666u;
        req.envp = ((r & 0x4000u) != 0u) ? env_clean : env_dirty;
        req.req_flags = ((r & 0x8000u) != 0u) ? KIRA_ABINS_OPEN_WEAK : 0u;
        for (size_t b = 0u; b < KIRA_ABINS_SHA256_PREFIX_LEN; ++b) {
            req.sha256_prefix[b] = (uint8_t)((199u * 7u + (uint32_t)b) & 0xffu);
        }
        req.team_id_hash = 0x5000ULL + 199ULL;

        int rc = kira_abins_validate_open_policy(&ctx, &req);
        int8_t score = kira_abins_score_open_anomaly_i8(&ctx, &req);
        ASSERT_TRUE(score >= 0);
        if (rc == KIRA_ABINS_OK && (req.req_flags & KIRA_ABINS_OPEN_WEAK) == 0u) {
            ASSERT_TRUE(score == 0);
        }
        if (rc != KIRA_ABINS_OK) {
            ASSERT_TRUE(score > 0);
        }
    }

    return 0;
}

static int test_fb_malformed_and_fuzz(void) {
    kira_fb_unwind_entry_t entries[128];
    kira_fb_arena_view_t view;
    kira_fb_unwind_entry_t bad_e;
    kira_fb_unwind_entry_t out_e;
    kira_fb_record_t rec;
    kira_fb_user_dispatch_req_t dreq;
    kira_fb_user_dispatch_plan_t dplan;
    kira_fb_unwind_ctx_t ctx;
    kira_fb_step_in_t step;
    uint64_t rng = 0xD1B54A32D192ED03ULL;

    ASSERT_TRUE(kira_fb_arena_view_init(&view, entries, 128u) == KIRA_FB_OK);

    /* Malformed unwind entries must be rejected */
    memset(&bad_e, 0, sizeof(bad_e));
    bad_e.text_start = 0x100000ULL;
    bad_e.text_end = 0x100000ULL; /* empty range */
    bad_e.unwind_table = 0x200000ULL;
    bad_e.unwind_size = 64u;
    bad_e.kind = KIRA_FB_UNWIND_ELF_EHFRAME;
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &bad_e) == KIRA_FB_ERR_INVALID);

    bad_e.text_end = 0x110000ULL;
    bad_e.kind = (kira_fb_unwind_kind_t)99;
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &bad_e) == KIRA_FB_ERR_INVALID);

    bad_e.kind = KIRA_FB_UNWIND_ELF_EHFRAME;
    bad_e.flags = 0x40u;
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &bad_e) == KIRA_FB_ERR_INVALID);

    bad_e.flags = KIRA_FB_ENTRY_FLAG_CET_SS;
    bad_e.unwind_table = UINT64_MAX - 10ULL;
    bad_e.unwind_size = 32u;
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &bad_e) == KIRA_FB_ERR_INVALID);

    /* Register valid entry and test corrupted view->count > capacity fail-closed */
    bad_e.unwind_table = 0x200000ULL;
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &bad_e) == KIRA_FB_OK);
    view.count = 999u;
    ASSERT_TRUE(kira_fb_arena_view_lookup(&view, 0x100100ULL, &out_e) == KIRA_FB_ERR_INVALID);
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &bad_e) == KIRA_FB_ERR_INVALID);
    view.count = 1u;

    /* Odd seqlock contention must fail-closed on lookup, register, and seal */
    kira_fb_unwind_entry_t e_contend = bad_e;
    e_contend.text_start = 0x140000ULL;
    e_contend.text_end = 0x150000ULL;
    atomic_store_explicit(&view.seqlock, 1ULL, memory_order_relaxed);
    ASSERT_TRUE(kira_fb_arena_view_lookup(&view, 0x100100ULL, &out_e) == KIRA_FB_ERR_CONTENDED);
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &e_contend) == KIRA_FB_ERR_CONTENDED);
    ASSERT_TRUE(kira_fb_arena_view_seal(&view) == KIRA_FB_ERR_CONTENDED);
    atomic_store_explicit(&view.seqlock, 2ULL, memory_order_relaxed);

    /* Unsorted/overlapping corrupted external table must fail-closed */
    kira_fb_unwind_entry_t e2 = bad_e;
    e2.text_start = 0x120000ULL;
    e2.text_end = 0x130000ULL;
    ASSERT_TRUE(kira_fb_arena_view_register(&view, &e2) == KIRA_FB_OK);
    entries[1].text_start = 0x105000ULL; /* overlaps entries[0] [0x100000, 0x110000) */
    ASSERT_TRUE(kira_fb_arena_view_lookup(&view, 0x106000ULL, &out_e) == KIRA_FB_ERR_INVALID);
    entries[1].text_start = 0x120000ULL;

    /* Dispatch probe overflow / underflow / invalid sp_align / malformed fault_rec */
    memset(&dreq, 0, sizeof(dreq));
    dreq.stack_low_limit = 0x600000ULL;
    dreq.stack_high_limit = 0x620000ULL;
    dreq.user_sp = 0x610000ULL;
    dreq.fault_pc = 0x100100ULL;
    dreq.handler_pc = 0x700100ULL;
    dreq.frame_size = UINT32_MAX;
    dreq.sp_align = 16u;
    ASSERT_TRUE(kira_fb_prepare_user_dispatch(&dreq, &dplan) == KIRA_FB_ERR_INVALID);

    dreq.frame_size = 128u;
    dreq.sp_align = 24u; /* non-power-of-two */
    ASSERT_TRUE(kira_fb_prepare_user_dispatch(&dreq, &dplan) == KIRA_FB_ERR_INVALID);
    dreq.sp_align = 8192u; /* > 4096 */
    ASSERT_TRUE(kira_fb_prepare_user_dispatch(&dreq, &dplan) == KIRA_FB_ERR_INVALID);
    dreq.sp_align = 16u;

    dreq.user_sp = 0x600040ULL; /* underflows stack_low_limit */
    ASSERT_TRUE(kira_fb_prepare_user_dispatch(&dreq, &dplan) == KIRA_FB_ERR_STACK_BOUNDS);

    memset(&rec, 0, sizeof(rec));
    rec.posix_sig = -5; /* malformed fault record */
    dreq.user_sp = 0x610000ULL;
    dreq.fault_rec = &rec;
    ASSERT_TRUE(kira_fb_prepare_user_dispatch(&dreq, &dplan) == KIRA_FB_ERR_INVALID);

    rec.posix_sig = KIRA_FB_SIG_SYS;
    rec.fault_flags = 0x8000u; /* unknown fault_flags bits */
    ASSERT_TRUE(kira_fb_prepare_user_dispatch(&dreq, &dplan) == KIRA_FB_ERR_INVALID);

    /* Uninitialized or corrupted unwind context must fail-closed */
    memset(&ctx, 0, sizeof(ctx));
    memset(&step, 0, sizeof(step));
    ASSERT_TRUE(kira_fb_unwind_ctx_set_shadow_stack(&ctx, 0x800000ULL, 0x810000ULL, 0x800100ULL) == KIRA_FB_ERR_INVALID);
    ASSERT_TRUE(kira_fb_unwind_ctx_set_sehop(&ctx, 0x70FFF8ULL) == KIRA_FB_ERR_INVALID);
    ASSERT_TRUE(kira_fb_step_unwind_view(&view, &ctx, &step, &out_e) == KIRA_FB_ERR_INVALID);
    ASSERT_TRUE(kira_fb_score_unwind_anomaly_i8(&ctx, &step) >= 64);

    ASSERT_TRUE(kira_fb_unwind_ctx_init(&ctx, 0x700000ULL, 0x720000ULL,
                                        0x100100ULL, 0x700100ULL, 0u,
                                        KIRA_FB_CTX_FLAG_NONE) == KIRA_FB_OK);
    step.next_pc = 0x120100ULL;
    step.next_sp = 0x700140ULL;
    ctx.sehop_verified = 2u;
    ASSERT_TRUE(kira_fb_step_unwind_view(&view, &ctx, &step, &out_e) == KIRA_FB_ERR_INVALID);
    ASSERT_TRUE(kira_fb_score_unwind_anomaly_i8(&ctx, &step) >= 64);
    ctx.sehop_verified = 0u;
    ctx.pc_history_count = KIRA_FB_PC_HISTORY_LEN + 1u;
    ASSERT_TRUE(kira_fb_step_unwind_view(&view, &ctx, &step, &out_e) == KIRA_FB_ERR_INVALID);
    ASSERT_TRUE(kira_fb_score_unwind_anomaly_i8(&ctx, &step) >= 64);

    /* Deterministic fuzz over signal mapping, dispatch probe, and unwind scorer */
    for (uint32_t iter = 0u; iter < 512u; ++iter) {
        uint64_t r = xorshift64(&rng);
        int sig = (int)((int32_t)(r & 0x3fu)) - 8;
        int code = (int)((r >> 8) & 0xfu);
        kira_fb_err_t map_rc = kira_fb_map_posix_signal(sig, code, 0x100100ULL, r, &rec);
        if (sig <= 0) {
            ASSERT_TRUE(map_rc == KIRA_FB_ERR_INVALID);
        }

        ASSERT_TRUE(kira_fb_unwind_ctx_init(&ctx, 0x700000ULL, 0x720000ULL,
                                            0x100100ULL, 0x700100ULL,
                                            (uint32_t)(r & 7u),
                                            KIRA_FB_CTX_FLAG_SHADOW_STACK) == KIRA_FB_OK ||
                    (r & 7u) > KIRA_FB_MAX_NESTED_FAULTS);
        if ((r & 7u) <= KIRA_FB_MAX_NESTED_FAULTS) {
            step.next_pc = ((r & 0x100u) != 0u) ? 0x100200ULL : 0x100100ULL;
            step.next_sp = 0x700100ULL + ((r & 0x200u) ? 0x40ULL : 0ULL);
            step.next_ssp = 0x800108ULL;
            step.shadow_return_pc = step.next_pc;
            step.step_flags = ((r & 0x400u) != 0u) ? 0x80u : 0u;
            int8_t s = kira_fb_score_unwind_anomaly_i8(&ctx, &step);
            ASSERT_TRUE(s >= 0);
        }
    }

    return 0;
}

int main(void) {
    if (kira_abins_selftest() != 0) {
        fprintf(stderr, "FAIL: kira_abins_selftest\n");
        return 1;
    }
    if (kira_fb_selftest() != 0) {
        fprintf(stderr, "FAIL: kira_fb_selftest\n");
        return 1;
    }
    if (test_abins_path_and_name_adversarial() != 0) {
        return 1;
    }
    if (test_abins_ext_table_and_fuzz() != 0) {
        return 1;
    }
    if (test_fb_malformed_and_fuzz() != 0) {
        return 1;
    }
    printf("PASS: test_adversarial_abi (all ABI selftests + adversarial/fuzz checks passed)\n");
    return 0;
}
