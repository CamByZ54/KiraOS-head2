#include "kira_linux7_landlock.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/init/kira_linux7_landlock.c"
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(kira_darwin_vfs_ctx_t) <= 4096U,
               "kira_darwin_vfs_ctx_t must not exceed 4096 bytes");

static int run_check(const char *name, bool condition, int *passed) {
    if (!condition) {
        (void)fprintf(stderr, "FAIL: %s\n", name);
        return -1;
    }
    (*passed)++;
    return 0;
}

static int test_legacy_abi_and_selftest(int *passed) {
    kira_ll7_ruleset_t rs;
    uint32_t abi;

    if (run_check("legacy selftest passes",
                  kira_linux7_landlock_selftest() == 0, passed) != 0) {
        return -1;
    }
    if (run_check("ruleset_init rejects ABI 0",
                  kira_ll7_ruleset_init(&rs, 0U, KIRA_LL_SCOPE_SIGNAL) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("ruleset_init rejects ABI 9",
                  kira_ll7_ruleset_init(&rs, 9U, KIRA_LL_SCOPE_SIGNAL) < 0, passed) != 0) {
        return -1;
    }

    for (abi = KIRA_LL7_ABI_MIN; abi <= KIRA_LL7_ABI_MAX; abi++) {
        if (run_check("ruleset_init accepts ABI 1..8",
                      kira_ll7_ruleset_init(&rs, abi,
                                            KIRA_LL_SCOPE_ABSTRACT_UNIX |
                                            KIRA_LL_SCOPE_SIGNAL |
                                            KIRA_LL_AUDIT_LOG |
                                            KIRA_LL_RESTRICT_TSYNC) == 0 &&
                          rs.abi_version == abi,
                      passed) != 0) {
            return -1;
        }
    }

    return 0;
}

static int test_darwin_vfs_abi_negotiation(int *passed) {
    kira_darwin_vfs_ctx_t ctx;

    if (run_check("init rejects NULL ctx",
                  kira_darwin_vfs_init(NULL, 8U, true) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("init fails closed on ABI 0",
                  kira_darwin_vfs_init(&ctx, 0U, true) < 0 && ctx.initialized == 0U,
                  passed) != 0) {
        return -1;
    }
    if (run_check("init fails closed on ABI 5",
                  kira_darwin_vfs_init(&ctx, 5U, true) < 0 && ctx.initialized == 0U,
                  passed) != 0) {
        return -1;
    }
    if (run_check("init fails closed on ABI 9",
                  kira_darwin_vfs_init(&ctx, 9U, true) < 0 && ctx.initialized == 0U,
                  passed) != 0) {
        return -1;
    }
    if (run_check("init fails closed when no_new_privs is false",
                  kira_darwin_vfs_init(&ctx, 8U, false) < 0 && ctx.initialized == 0U,
                  passed) != 0) {
        return -1;
    }

    if (run_check("init negotiates ABI v6 without audit or TSYNC",
                  kira_darwin_vfs_init(&ctx, 6U, true) == 0 &&
                      ctx.kernel_ll_abi == 6U &&
                      ctx.no_new_privs_set &&
                      !ctx.audit_enabled &&
                      !ctx.tsync_enabled &&
                      (ctx.active_flags & KIRA_LL_AUDIT_LOG) == 0U &&
                      (ctx.active_flags & KIRA_LL_RESTRICT_TSYNC) == 0U,
                  passed) != 0) {
        return -1;
    }

    if (run_check("init negotiates ABI v7 with audit and without TSYNC",
                  kira_darwin_vfs_init(&ctx, 7U, true) == 0 &&
                      ctx.kernel_ll_abi == 7U &&
                      ctx.audit_enabled &&
                      !ctx.tsync_enabled &&
                      (ctx.active_flags & KIRA_LL_AUDIT_LOG) != 0U &&
                      (ctx.active_flags & KIRA_LL_RESTRICT_TSYNC) == 0U,
                  passed) != 0) {
        return -1;
    }

    if (run_check("init negotiates ABI v8 with audit and TSYNC",
                  kira_darwin_vfs_init(&ctx, 8U, true) == 0 &&
                      ctx.kernel_ll_abi == 8U &&
                      ctx.audit_enabled &&
                      ctx.tsync_enabled &&
                      (ctx.active_flags & KIRA_LL_AUDIT_LOG) != 0U &&
                      (ctx.active_flags & KIRA_LL_RESTRICT_TSYNC) != 0U,
                  passed) != 0) {
        return -1;
    }

    return 0;
}

static int test_sbpl_rule_hardening(int *passed) {
    kira_darwin_vfs_ctx_t ctx;
    uint32_t idx;

    (void)memset(&ctx, 0, sizeof(ctx));
    if (run_check("add_sbpl_rule rejects uninitialized ctx",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 4, "/opt/app", KIRA_LL_FS_READ, false) < 0,
                  passed) != 0) {
        return -1;
    }

    if (run_check("init ABI v8 for SBPL rule checks",
                  kira_darwin_vfs_init(&ctx, 8U, true) == 0, passed) != 0) {
        return -1;
    }

    if (run_check("add_sbpl_rule rejects negative opath_fd",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, -1, "/opt/app", KIRA_LL_FS_READ, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects symlinks",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "/opt/app", KIRA_LL_FS_READ, true) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects relative path",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "Library/Caches", KIRA_LL_FS_READ, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects tilde Downloads path",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "~/Downloads/app",
                                                KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects parent traversal",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "/opt/app/../../etc/shadow",
                                                KIRA_LL_FS_READ, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects trailing parent traversal",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "/var/lib/..",
                                                KIRA_LL_FS_WRITE, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects /tmp write+exec",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "/tmp/payload.bin",
                                                KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects /var/tmp write+exec",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "/var/tmp/payload.bin",
                                                KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("add_sbpl_rule rejects /home/user/Downloads write+exec",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 5, "/home/user/Downloads/app",
                                                KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC, false) < 0,
                  passed) != 0) {
        return -1;
    }

    if (run_check("add_sbpl_rule strips EXEC|REFER on writable rule",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 7, "/var/lib/kiraos/container",
                                                KIRA_LL_FS_READ | KIRA_LL_FS_WRITE |
                                                KIRA_LL_FS_EXEC | KIRA_LL_FS_REFER,
                                                false) == 0 &&
                      ctx.rule_count == 1U &&
                      ctx.rules[0].opath_fd == 7 &&
                      ctx.rules[0].access_mask == (KIRA_LL_FS_READ | KIRA_LL_FS_WRITE),
                  passed) != 0) {
        return -1;
    }

    if (run_check("add_sbpl_rule preserves EXEC on read-only binary path",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 8, "/opt/kiraos/bundle/bin",
                                                KIRA_LL_FS_READ | KIRA_LL_FS_EXEC,
                                                false) == 0 &&
                      ctx.rule_count == 2U &&
                      ctx.rules[1].access_mask == (KIRA_LL_FS_READ | KIRA_LL_FS_EXEC),
                  passed) != 0) {
        return -1;
    }

    for (idx = 2U; idx < KIRA_DARWIN_VFS_MAX_RULES; idx++) {
        if (run_check("add_sbpl_rule fills up to capacity",
                      kira_darwin_vfs_add_sbpl_rule(&ctx, (int)(10U + idx),
                                                    "/opt/kiraos/shared",
                                                    KIRA_LL_FS_READ, false) == 0,
                      passed) != 0) {
            return -1;
        }
    }

    if (run_check("add_sbpl_rule rejects overflow past capacity",
                  kira_darwin_vfs_add_sbpl_rule(&ctx, 99, "/opt/kiraos/extra",
                                                KIRA_LL_FS_READ, false) < 0,
                  passed) != 0) {
        return -1;
    }

    return 0;
}

static int test_bundle_staging(int *passed) {
    kira_darwin_vfs_ctx_t ctx;
    const uint32_t req = KIRA_VFS_MNT_NOEXEC | KIRA_VFS_MNT_NOSUID | KIRA_VFS_MNT_NODEV;

    if (run_check("init ABI v8 for staging checks",
                  kira_darwin_vfs_init(&ctx, 8U, true) == 0, passed) != 0) {
        return -1;
    }

    if (run_check("stage_bundle rejects missing NOEXEC",
                  kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_NOSUID | KIRA_VFS_MNT_NODEV,
                                               32U, true) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("stage_bundle rejects missing NOSUID",
                  kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_NOEXEC | KIRA_VFS_MNT_NODEV,
                                               32U, true) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("stage_bundle rejects missing NODEV",
                  kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_NOEXEC | KIRA_VFS_MNT_NOSUID,
                                               32U, true) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("stage_bundle rejects tmpfs_mb == 0",
                  kira_darwin_vfs_stage_bundle(&ctx, req, 0U, true) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("stage_bundle rejects tmpfs_mb > 64",
                  kira_darwin_vfs_stage_bundle(&ctx, req, 65U, true) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("stage_bundle rejects missing security.kira.taint",
                  kira_darwin_vfs_stage_bundle(&ctx, req, 32U, false) < 0, passed) != 0) {
        return -1;
    }
    if (run_check("stage_bundle accepts hardened 64 MiB tmpfs with security.kira.taint",
                  kira_darwin_vfs_stage_bundle(&ctx, req, 64U, true) == 0 &&
                      ctx.bundle_staged &&
                      ctx.security_taint_present &&
                      ctx.tmpfs_mb == 64U &&
                      ctx.mount_flags == req,
                  passed) != 0) {
        return -1;
    }

    return 0;
}

static int test_quarantine_exec_gate(int *passed) {
    kira_darwin_vfs_ctx_t ctx;
    const uint32_t all_seals = KIRA_MEMFD_SEAL_WRITE |
                               KIRA_MEMFD_SEAL_SHRINK |
                               KIRA_MEMFD_SEAL_GROW |
                               KIRA_MEMFD_SEAL_SEAL;

    if (run_check("init ABI v8 for quarantine gate checks",
                  kira_darwin_vfs_init(&ctx, 8U, true) == 0, passed) != 0) {
        return -1;
    }

    if (run_check("quarantine_exec_gate rejects path-only event_fd < 0",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, -1, 11, all_seals, true) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("quarantine_exec_gate rejects invalid sealed_memfd < 0",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, 10, -1, all_seals, true) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("quarantine_exec_gate rejects missing WRITE seal",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, 10, 11,
                                                       all_seals & ~KIRA_MEMFD_SEAL_WRITE,
                                                       true) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("quarantine_exec_gate rejects missing SHRINK seal",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, 10, 11,
                                                       all_seals & ~KIRA_MEMFD_SEAL_SHRINK,
                                                       true) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("quarantine_exec_gate rejects missing GROW seal",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, 10, 11,
                                                       all_seals & ~KIRA_MEMFD_SEAL_GROW,
                                                       true) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("quarantine_exec_gate rejects missing SEAL seal",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, 10, 11,
                                                       all_seals & ~KIRA_MEMFD_SEAL_SEAL,
                                                       true) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("quarantine_exec_gate rejects unverified taint",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, 10, 11, all_seals, false) < 0,
                  passed) != 0) {
        return -1;
    }
    if (run_check("quarantine_exec_gate permits fd-pinned sealed memfd with verified taint",
                  kira_darwin_vfs_quarantine_exec_gate(&ctx, 10, 11, all_seals, true) == 0,
                  passed) != 0) {
        return -1;
    }

    return 0;
}

int main(void) {
    int passed = 0;

    if (test_legacy_abi_and_selftest(&passed) != 0) {
        return 1;
    }
    if (test_darwin_vfs_abi_negotiation(&passed) != 0) {
        return 1;
    }
    if (test_sbpl_rule_hardening(&passed) != 0) {
        return 1;
    }
    if (test_bundle_staging(&passed) != 0) {
        return 1;
    }
    if (test_quarantine_exec_gate(&passed) != 0) {
        return 1;
    }

    (void)printf("PASS: test_darwin_vfs_sandbox (%d/%d checks, ctx=%zu B)\n",
                 passed, passed, sizeof(kira_darwin_vfs_ctx_t));
    return 0;
}
