#include "kira_cros_mvm.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Deterministic xorshift64 PRNG for replayable adversarial fuzzing (0 B .bss) */
static uint64_t vm_fuzz_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static int test_mvm_cap_gate_adversarial(void) {
    kira_mvm_ctx_t ctx;
    kira_mvm_cap_decision_t dec;

    if (kira_mvm_init(&ctx, 2048u) != KIRA_MVM_OK) {
        return -1;
    }

    /* Slash-only and malformed rootfs paths must fail closed */
    static const char *const bad_paths[] = {
        "/",
        "//",
        "///",
        "relative/rootfs.img",
        "./rootfs.img",
        "../rootfs.img",
        "/../etc/passwd",
        "/var/lib/../etc/shadow",
        "/var/lib/..",
        "/.",
        "/./etc/shadow",
        "/var/lib/./rootfs.img",
        "/var/lib/.",
        "/var/lib\\..\\etc",
        "/var/lib/\x01rootfs",
        "/var/lib/\x7frootfs"
    };
    for (size_t i = 0u; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        kira_mvm_cap_req_t req = {
            bad_paths[i],
            KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
            256u
        };
        if (kira_mvm_cap_gate(&ctx, 0u, &req, &dec) == KIRA_MVM_OK || dec.allowed != 0u) {
            return -2 - (int)i;
        }
    }

    /* Overlong path >= KIRA_MVM_PATH_MAX must fail */
    char long_path[KIRA_MVM_PATH_MAX + 16u];
    memset(long_path, 'a', sizeof(long_path) - 1u);
    long_path[0] = '/';
    long_path[sizeof(long_path) - 1u] = '\0';
    kira_mvm_cap_req_t req_long = {
        long_path,
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_long, &dec) != KIRA_MVM_ERR_INVALID_PATH) {
        return -20;
    }

    /* Unknown open flags and zero RAM must fail */
    kira_mvm_cap_req_t req_bad_flags = {
        "/var/lib/kira/mvm/a/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | 0x80u,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_bad_flags, &dec) != KIRA_MVM_ERR_INVALID) {
        return -21;
    }
    kira_mvm_cap_req_t req_zero_ram = {
        "/var/lib/kira/mvm/a/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        0u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_zero_ram, &dec) != KIRA_MVM_ERR_RAM_CAP) {
        return -22;
    }

    /* Re-gating an already verified active slot must clear vBoot verification */
    kira_mvm_cap_req_t req_ok = {
        "/var/lib/kira/mvm/a/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        256u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_ok, &dec) != KIRA_MVM_OK) {
        return -23;
    }
    uint8_t digest[KIRA_MVM_DIGEST_LEN];
    memset(digest, 0x5Au, sizeof(digest));
    ctx.guests[0].vboot.dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(&ctx.guests[0].vboot, 1u, 1u, digest, digest) != KIRA_MVM_OK ||
        ctx.guests[0].vboot.verified != 1u) {
        return -24;
    }
    kira_mvm_cap_req_t req_regate = {
        "/var/lib/kira/mvm/b/rootfs.img",
        KIRA_MVM_OPEN_NOFOLLOW | KIRA_MVM_OPEN_RDONLY,
        512u
    };
    if (kira_mvm_cap_gate(&ctx, 0u, &req_regate, &dec) != KIRA_MVM_OK ||
        ctx.guests[0].vboot.verified != 0u ||
        ctx.guests[0].vboot.dm_verity_ok != 0u) {
        return -25;
    }

    /* Corrupted context magic / host_ram_mib must fail */
    ctx.host_ram_mib = 128u;
    if (kira_mvm_cap_gate(&ctx, 0u, &req_ok, &dec) != KIRA_MVM_ERR_INVALID) {
        return -26;
    }
    ctx.host_ram_mib = 2048u;
    ctx.magic = 0xDEADBEEFu;
    if (kira_mvm_cap_gate(&ctx, 0u, &req_ok, &dec) != KIRA_MVM_ERR_INVALID) {
        return -27;
    }

    return 0;
}

static int test_vboot_and_balloon_adversarial(void) {
    kira_mvm_vboot_t vb;
    memset(&vb, 0, sizeof(vb));
    vb.slot_index = 2u; /* Invalid slot */
    vb.dm_verity_ok = 1u;
    uint8_t d[KIRA_MVM_DIGEST_LEN];
    memset(d, 0x3Cu, sizeof(d));

    if (kira_mvm_vboot_verify(&vb, 1u, 1u, d, d) != KIRA_MVM_ERR_INVALID ||
        vb.dm_verity_ok != 0u || vb.verified != 0u) {
        return -1;
    }

    /* NULL digest pointers fail closed */
    vb.slot_index = 0u;
    vb.dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(&vb, 1u, 1u, NULL, d) != KIRA_MVM_ERR_BAD_DIGEST ||
        vb.dm_verity_ok != 0u) {
        return -2;
    }
    vb.dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(&vb, 1u, 1u, d, NULL) != KIRA_MVM_ERR_BAD_DIGEST ||
        vb.dm_verity_ok != 0u) {
        return -3;
    }

    /* Saturating rollback_blocks and slot_switches at UINT32_MAX */
    vb.floor_key_ver = 10u;
    vb.rollback_blocks = UINT32_MAX;
    vb.dm_verity_ok = 1u;
    if (kira_mvm_vboot_verify(&vb, 1u, 10u, d, d) != KIRA_MVM_ERR_ROLLBACK ||
        vb.rollback_blocks != UINT32_MAX) {
        return -4;
    }

    vb.tries_remaining = 1u;
    vb.slot_switches = UINT32_MAX;
    if (kira_mvm_vboot_fallback_slot(&vb, 3u) != KIRA_MVM_OK ||
        vb.slot_switches != UINT32_MAX) {
        return -5;
    }
    if (kira_mvm_vboot_fallback_slot(&vb, 0u) != KIRA_MVM_ERR_INVALID ||
        kira_mvm_vboot_fallback_slot(&vb, KIRA_MVM_MAX_TRIES + 1u) != KIRA_MVM_ERR_INVALID) {
        return -6;
    }

    /* Balloon overflow saturation and clamping */
    kira_mvm_balloon_t bl;
    memset(&bl, 0, sizeof(bl));
    bl.guest_ram_bytes     = 512ULL * KIRA_MVM_MIB;
    bl.min_guest_ram_bytes = 128ULL * KIRA_MVM_MIB;
    bl.ws_bin_bytes[1]     = UINT64_MAX;
    bl.ws_bin_bytes[2]     = UINT64_MAX;
    bl.ws_bin_bytes[3]     = UINT64_MAX;
    bl.some_avg10_bps      = 999999u;
    bl.full_avg10_bps      = 999999u;
    uint64_t target = kira_mvm_balloon_step(&bl);
    if (target != (512ULL - 128ULL) * KIRA_MVM_MIB ||
        (target & (KIRA_MVM_PAGE_SIZE - 1u)) != 0u) {
        return -7;
    }

    /* min_guest_ram_bytes >= guest_ram_bytes -> 0 balloon */
    bl.min_guest_ram_bytes = 1024ULL * KIRA_MVM_MIB;
    if (kira_mvm_balloon_step(&bl) != 0u) {
        return -8;
    }

    return 0;
}

static int test_virtiofs_adversarial(void) {
    kira_w47_virtiofs_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.uid_map.guest_id  = 0u;
    cfg.uid_map.host_id   = 1000u;
    cfg.uid_map.count     = 1u;
    cfg.gid_map.guest_id  = 0u;
    cfg.gid_map.host_id   = 1000u;
    cfg.gid_map.count     = 1u;
    cfg.landlock_enforced = 1u;
    cfg.seccomp_enforced  = 1u;

    /* Non-NUL-terminated 256-byte shared_dir must be rejected */
    memset(cfg.shared_dir, 'x', sizeof(cfg.shared_dir));
    cfg.shared_dir[0] = '/';
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -1;
    }

    /* Double-slash bypasses and traversal attempts must be rejected */
    static const char *const evil_dirs[] = {
        "///",
        "//etc/passwd",
        "//proc/self/mem",
        "//sys/kernel",
        "//dev/mem",
        "//root/.ssh",
        "/srv/share/../../etc"
    };
    for (size_t i = 0u; i < sizeof(evil_dirs) / sizeof(evil_dirs[0]); ++i) {
        memset(cfg.shared_dir, 0, sizeof(cfg.shared_dir));
        memcpy(cfg.shared_dir, evil_dirs[i], strlen(evil_dirs[i]));
        if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
            return -2 - (int)i;
        }
    }

    /* Valid dir + guest_id overflow check + invalid read_only */
    memset(cfg.shared_dir, 0, sizeof(cfg.shared_dir));
    memcpy(cfg.shared_dir, "/srv/virtiofs/guest0", sizeof("/srv/virtiofs/guest0"));
    cfg.uid_map.guest_id = UINT32_MAX - 2u;
    cfg.uid_map.count    = 5u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -20;
    }
    cfg.uid_map.guest_id = 0u;
    cfg.uid_map.count    = 1u;
    cfg.read_only        = 2u;
    if (kira_w47_virtiofs_validate_cfg(&cfg) == 0) {
        return -21;
    }

    return 0;
}

static int test_trapvmm_adversarial(void) {
    kira_trapvmm_t vmm;
    kira_trapvmm_hw_caps_t caps = {
        4u, 8u, 8192u, 2048u,
        1u, 1u, 1u, 1u, 1u
    };
    if (kira_trapvmm_init(&vmm, &caps) != 0) {
        return -1;
    }

    /* Register valid MMIO region */
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     0xFE000000ULL, 0x1000ULL,
                                     KIRA_TRAPVMM_ACCESS_RW | KIRA_TRAPVMM_ACCESS_COALESCE,
                                     42u) != 0) {
        return -2;
    }

    /* Boundary straddle at end of MMIO region must fail closed */
    kira_trapvmm_dispatch_result_t res;
    kira_trapvmm_exit_t straddle = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_READ,
        0xFE000FFEULL, 4u, 0ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &straddle, &res) != -EPERM ||
        res.action != KIRA_TRAPVMM_ACT_REJECT_FAULT) {
        return -3;
    }

    /* Width 8 on PIO, width 3 on MMIO, address + width overflow must fail */
    kira_trapvmm_exit_t bad_pio_w = {
        KIRA_TRAPVMM_EXIT_PIO, KIRA_TRAPVMM_ACCESS_READ, 0x1000ULL, 8u, 0ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &bad_pio_w, &res) != -EINVAL) {
        return -4;
    }
    kira_trapvmm_exit_t bad_mmio_w = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_READ, 0xFE000000ULL, 3u, 0ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &bad_mmio_w, &res) != -EINVAL) {
        return -5;
    }
    kira_trapvmm_exit_t ovf_exit = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_READ, UINT64_MAX - 1ULL, 4u, 0ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &ovf_exit, &res) != -EOVERFLOW) {
        return -6;
    }

    /* Saturate coalesce_pending when coalesce_watermark == 0 */
    vmm.coalesce_watermark = 0u;
    vmm.coalesce_pending   = UINT32_MAX;
    kira_trapvmm_exit_t coal_w = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_WRITE, 0xFE000010ULL, 4u, 1ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &coal_w, &res) != 0 ||
        vmm.coalesce_pending != UINT32_MAX) {
        return -7;
    }

    /* Corrupted region entry in table must not overflow during dispatch/register */
    vmm.regions[1].active      = 1u;
    vmm.regions[1].space       = KIRA_TRAPVMM_SPACE_MMIO;
    vmm.regions[1].base        = UINT64_MAX - 4ULL;
    vmm.regions[1].size        = 16ULL;
    vmm.regions[1].access_mask = KIRA_TRAPVMM_ACCESS_RW;
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     0x1000ULL, 0x1000ULL,
                                     KIRA_TRAPVMM_ACCESS_READ, 99u) != -EOVERFLOW) {
        return -8;
    }
    memset(&vmm.regions[1], 0, sizeof(vmm.regions[1]));

    /* Table count saturation must reject insertion even if a slot is empty */
    vmm.region_count = KIRA_TRAPVMM_MAX_REGIONS;
    if (kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                     0x1000ULL, 0x1000ULL,
                                     KIRA_TRAPVMM_ACCESS_READ, 99u) != -ENOSPC) {
        return -9;
    }
    vmm.region_count = 1u;

    vmm.msr_allow_count = KIRA_TRAPVMM_MAX_MSR_ALLOW;
    if (kira_trapvmm_allow_msr(&vmm, 0x4B564D01u, KIRA_TRAPVMM_ACCESS_READ) != -ENOSPC) {
        return -10;
    }
    vmm.msr_allow_count = 0u;

    /* Stats counters must saturate at UINT64_MAX without wraparound */
    vmm.stats.total_exits         = UINT64_MAX;
    vmm.stats.rejected_privileged = UINT64_MAX;
    kira_trapvmm_exit_t bad_hc = {
        KIRA_TRAPVMM_EXIT_HYPERCALL, 0u, 9999ULL, 0u, 0ULL
    };
    if (kira_trapvmm_dispatch_exit(&vmm, &bad_hc, &res) != -EPERM ||
        vmm.stats.total_exits != UINT64_MAX ||
        vmm.stats.rejected_privileged != UINT64_MAX) {
        return -11;
    }

    /* Corrupted active_profile or gpu_path enum values must fail closed */
    kira_trapvmm_profile_t saved_prof = vmm.active_profile;
    vmm.active_profile = (kira_trapvmm_profile_t)99u;
    if (kira_trapvmm_dispatch_exit(&vmm, &bad_hc, &res) != -EINVAL ||
        res.action != KIRA_TRAPVMM_ACT_REJECT_FAULT) {
        return -12;
    }
    vmm.active_profile = saved_prof;

    kira_trapvmm_gpu_path_t saved_gpu = vmm.gpu_path;
    vmm.gpu_path = (kira_trapvmm_gpu_path_t)99u;
    if (kira_trapvmm_flush_coalesced(&vmm, NULL) != -EINVAL) {
        return -13;
    }
    vmm.gpu_path = saved_gpu;

    return 0;
}

static int test_deterministic_fuzz_replay(void) {
    uint64_t seed = 0x5EEDBEEFCAFEBABEULL;
    kira_mvm_ctx_t ctx;
    kira_mvm_cap_decision_t dec;
    kira_trapvmm_t vmm;
    kira_trapvmm_hw_caps_t caps = { 4u, 8u, 4096u, 1024u, 1u, 1u, 1u, 1u, 1u };

    if (kira_mvm_init(&ctx, 4096u) != KIRA_MVM_OK ||
        kira_trapvmm_init(&vmm, &caps) != 0) {
        return -1;
    }

    for (uint32_t iter = 0u; iter < 5000u; ++iter) {
        uint64_t r0 = vm_fuzz_next(&seed);
        uint64_t r1 = vm_fuzz_next(&seed);

        /* Mutate path buffer deterministically */
        char path[KIRA_MVM_PATH_MAX];
        size_t plen = (size_t)(r0 % (KIRA_MVM_PATH_MAX - 1u));
        for (size_t j = 0u; j < plen; ++j) {
            uint64_t ch = vm_fuzz_next(&seed) & 0x7Fu;
            path[j] = (ch == 0u) ? '/' : (char)ch;
        }
        path[plen] = '\0';
        if ((r0 & 3u) == 0u && plen >= 4u) {
            path[0] = '/';
            path[1] = '.';
            path[2] = '.';
            path[3] = '/';
        }

        kira_mvm_cap_req_t req = {
            path,
            (uint32_t)(r0 >> 16),
            (uint32_t)((r1 % 2048u))
        };
        kira_mvm_err_t rc = kira_mvm_cap_gate(&ctx, (uint32_t)(r1 & 3u), &req, &dec);
        if (rc == KIRA_MVM_OK) {
            if (dec.allowed != 1u || dec.granted_ram_mib > ctx.max_guest_ram_mib ||
                dec.nofollow_enforced != 1u) {
                return -2;
            }
        } else if (dec.allowed != 0u) {
            return -3;
        }

        /* Mutate balloon inputs */
        kira_mvm_balloon_t bl;
        memset(&bl, 0, sizeof(bl));
        bl.guest_ram_bytes     = ((r0 % 1024u) + 128u) * KIRA_MVM_MIB;
        bl.min_guest_ram_bytes = KIRA_MVM_MIN_GUEST_RAM_BYTES;
        bl.ws_bin_bytes[0]     = r0;
        bl.ws_bin_bytes[1]     = r1;
        bl.ws_bin_bytes[2]     = r0 ^ r1;
        bl.ws_bin_bytes[3]     = ~r1;
        bl.some_avg10_bps      = (uint32_t)(r0 & 0xFFFFu);
        bl.full_avg10_bps      = (uint32_t)(r1 & 0xFFFFu);
        uint64_t b = kira_mvm_balloon_step(&bl);
        if ((b & (KIRA_MVM_PAGE_SIZE - 1u)) != 0u ||
            b > (bl.guest_ram_bytes - bl.min_guest_ram_bytes)) {
            return -4;
        }

        /* Mutate VM-exit dispatch */
        kira_trapvmm_exit_t ex = {
            (uint32_t)(r0 % 8u),
            (uint32_t)(r1 & 0x7u),
            r0 ^ (r1 << 3),
            (uint32_t)(1u << (r1 & 3u)),
            r1
        };
        kira_trapvmm_dispatch_result_t res;
        (void)kira_trapvmm_dispatch_exit(&vmm, &ex, &res);

        /* Mutate syscall anomaly scorer */
        int8_t score = kira_mvm_syscall_anomaly_score_i8(
            (uint32_t)r0, (uint32_t)(r1 & 0xFFu), (uint32_t)(r0 >> 32), (r1 & 1u) != 0u);
        if (score < 0) {
            return -5;
        }
    }

    return 0;
}


/*
 * Contract: test_mvm_tier_and_init_adversarial
 *   requires: none
 *   ensures: returns 0 iff invalid init args, forged magic, and mismatched
 *            trap-vmm tier fail closed
 *   terminates: bounded (constant work)
 *   effects: stack-only
 */
static int test_mvm_tier_and_init_adversarial(void) {
    kira_mvm_ctx_t ctx;
    if (kira_mvm_init(NULL, 4096u) == KIRA_MVM_OK) {
        return -1;
    }
    if (kira_mvm_init(&ctx, 0u) == KIRA_MVM_OK) {
        return -2;
    }
    if (kira_mvm_init(&ctx, 4096u) != KIRA_MVM_OK) {
        return -3;
    }

    kira_mvm_cap_req_t req;
    kira_mvm_cap_decision_t dec;
    memset(&req, 0, sizeof(req));
    memset(&dec, 0, sizeof(dec));
    ctx.magic ^= 0x1u;
    if (kira_mvm_cap_gate(&ctx, 0u, &req, &dec) == KIRA_MVM_OK || dec.allowed != 0u) {
        return -4;
    }

    kira_trapvmm_hw_caps_t caps = {
        4u, 8u, 8192u, 2048u,
        1u, 1u, 1u, 1u, 1u
    };
    kira_trapvmm_t vmm;
    if (kira_trapvmm_init(&vmm, &caps) != 0) {
        return -5;
    }
    vmm.tier = KIRA_TRAPVMM_TIER_NATIVE_ONLY;
    vmm.hw_caps.has_vtx_or_svm = true;
    if (kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX) != -ENODEV) {
        return -6;
    }
    return 0;
}

int main(void) {
    int rc = 0;

    rc = kira_mvm_selftest();
    if (rc != 0) {
        printf("FAIL kira_mvm_selftest: %d\n", rc);
        return 1;
    }

    rc = kira_w47_virtiofs_sandbox_selftest();
    if (rc != 0) {
        printf("FAIL kira_w47_virtiofs_sandbox_selftest: %d\n", rc);
        return 1;
    }

    rc = kira_trapvmm_selftest();
    if (rc != 0) {
        printf("FAIL kira_trapvmm_selftest: %d\n", rc);
        return 1;
    }

    rc = kira_seccomp_anomaly_selftest();
    if (rc != 0) {
        printf("FAIL kira_seccomp_anomaly_selftest: %d\n", rc);
        return 1;
    }

    rc = test_mvm_cap_gate_adversarial();
    if (rc != 0) {
        printf("FAIL test_mvm_cap_gate_adversarial: %d\n", rc);
        return 1;
    }

    rc = test_vboot_and_balloon_adversarial();
    if (rc != 0) {
        printf("FAIL test_vboot_and_balloon_adversarial: %d\n", rc);
        return 1;
    }

    rc = test_virtiofs_adversarial();
    if (rc != 0) {
        printf("FAIL test_virtiofs_adversarial: %d\n", rc);
        return 1;
    }

    rc = test_trapvmm_adversarial();
    if (rc != 0) {
        printf("FAIL test_trapvmm_adversarial: %d\n", rc);
        return 1;
    }

    rc = test_mvm_tier_and_init_adversarial();
    if (rc != 0) {
        printf("FAIL test_mvm_tier_and_init_adversarial: %d\n", rc);
        return 1;
    }

    rc = test_deterministic_fuzz_replay();
    if (rc != 0) {
        printf("FAIL test_deterministic_fuzz_replay: %d\n", rc);
        return 1;
    }

    printf("PASS test_adversarial_vm (all selftests + 5000-iter deterministic fuzz)\n");
    return 0;
}
