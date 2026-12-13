#define _GNU_SOURCE

#include "kira_lockdown_web.h"
#include "kira_pwa.h"
#include "kira_waydroid.h"
#include "kira_mdns.h"
#include "kira_landlock.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

_Static_assert(KIRA_PWA_ARGV_MAX == 24U,
               "KIRA_PWA_ARGV_MAX must be 24U for KiraLockdownWeb flags");
_Static_assert(sizeof(kira_lw_policy_t) <= 2188U,
               "kira_lw_policy_t must remain <= 2188 bytes");
_Static_assert(sizeof(struct kira_binder_freeze_info) == 12U,
               "kira_binder_freeze_info must be 12 bytes");

/* =========================================================================
 * Suite 1: Q4 KiraLockdownWeb (JITless + Wasm-off + MDWE gating + root cfg)
 * ========================================================================= */
static void test_q4_lockdown_web(void) {
    CHECK(KIRA_PWA_ARGV_MAX == 24U, "Q4: KIRA_PWA_ARGV_MAX == 24U");
    CHECK(sizeof(kira_lw_policy_t) <= 2188U, "Q4: sizeof(kira_lw_policy_t) <= 2188U");

    kira_lw_policy_t pol;
    kira_lw_policy_init(&pol, true, true);

    const char *flags[8];
    memset(flags, 0, sizeof(flags));
    size_t n = kira_lw_extra_flags(&pol, "https://app.example.com/inbox", flags, 8U);
    CHECK(n == 3U, "Q4: kira_lw_extra_flags emits 3 flags when disable_gpu=true");

    bool has_jitless = false;
    bool has_wasm_off = false;
    bool has_disable_gpu = false;
    bool has_remote_fonts = false;
    for (size_t i = 0U; i < n; i++) {
        if (strcmp(flags[i], "--js-flags=--jitless") == 0) {
            has_jitless = true;
        }
        if (strstr(flags[i], "WebAssembly") != NULL &&
            strncmp(flags[i], "--disable-features=", 19U) == 0) {
            has_wasm_off = true;
        }
        if (strcmp(flags[i], "--disable-gpu") == 0) {
            has_disable_gpu = true;
        }
        if (strstr(flags[i], "--disable-remote-fonts") != NULL) {
            has_remote_fonts = true;
        }
    }
    CHECK(has_jitless, "Q4: emits --js-flags=--jitless");
    CHECK(has_wasm_off, "Q4: emits WebAssembly disable feature flag");
    CHECK(has_disable_gpu, "Q4: emits --disable-gpu when disable_gpu=true");
    CHECK(!has_remote_fonts, "Q4: NEVER emits --disable-remote-fonts");

    /* MDWE gating: false when disable_gpu == false, true when disable_gpu == true */
    kira_lw_policy_t pol_gpu_on;
    kira_lw_policy_init(&pol_gpu_on, true, false);
    CHECK(!kira_lw_should_apply_mdwe(&pol_gpu_on, "https://app.example.com"),
          "Q4: kira_lw_should_apply_mdwe is false when disable_gpu == false");
    CHECK(kira_lw_should_apply_mdwe(&pol, "https://app.example.com"),
          "Q4: kira_lw_should_apply_mdwe is true when disable_gpu == true");

    /* Exclusion matching: excluded origin disables MDWE and extra flags, spoofed prefix does not */
    snprintf(pol.exclusions[0], sizeof(pol.exclusions[0]), "https://trusted.example.com");
    pol.exclusion_count = 1U;
    CHECK(!kira_lw_should_apply_mdwe(&pol, "https://trusted.example.com/app"),
          "Q4: kira_lw_should_apply_mdwe is false for excluded origin");
    CHECK(kira_lw_extra_flags(&pol, "https://trusted.example.com/app", flags, 8U) == 0U,
          "Q4: kira_lw_extra_flags emits 0 flags for excluded origin");
    CHECK(kira_lw_should_apply_mdwe(&pol, "https://trusted.example.com.evil.org/app"),
          "Q4: prefix-spoofed origin is NOT excluded from MDWE");

    /* Non-root /tmp config file must be rejected with -EACCES (when running unprivileged) */
    char tmp_cfg[] = "/tmp/kira_lw_nonroot_XXXXXX";
    int fd = mkstemp(tmp_cfg);
    CHECK(fd >= 0, "Q4: create temporary non-root config file");
    if (fd >= 0) {
        const char *line = "https://untrusted-override.example.com\n";
        ssize_t w = write(fd, line, strlen(line));
        (void)w;
        (void)fchmod(fd, 0644);
        close(fd);

        kira_lw_policy_t cfg_pol;
        kira_lw_policy_init(&cfg_pol, true, true);
        int rc = kira_lw_load_root_config(&cfg_pol, tmp_cfg);
        if (geteuid() != 0) {
            CHECK(rc == -EACCES, "Q4: kira_lw_load_root_config rejects non-root /tmp file with -EACCES");
            CHECK(cfg_pol.exclusion_count == 0U, "Q4: rejected config loads 0 exclusions");
        } else {
            /* If running as root, test world-writable rejection (mode & 0022) */
            (void)chmod(tmp_cfg, 0666);
            rc = kira_lw_load_root_config(&cfg_pol, tmp_cfg);
            CHECK(rc == -EACCES, "Q4: kira_lw_load_root_config rejects group/world-writable file with -EACCES");
        }
        (void)unlink(tmp_cfg);
    }

    /* End-to-end kira_pwa_build_argv integration with lockdown_jitless + disable_gpu */
    kira_pwa_manifest_t mf;
    kira_pwa_manifest_init(&mf);
    snprintf(mf.name, sizeof(mf.name), "KiraMail");
    mf.has_name = true;
    snprintf(mf.start_url, sizeof(mf.start_url), "https://mail.example.com/inbox");
    mf.has_start_url = true;

    kira_pwa_launch_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.profile_dir = "/tmp/kira_pwa_test_profile";
    opts.no_first_run = true;
    opts.isolate_class = true;
    opts.lockdown_jitless = true;
    opts.disable_gpu = true;

    kira_pwa_argv_t argv_out;
    int build_rc = kira_pwa_build_argv(&mf, &opts, &argv_out);
    CHECK(build_rc == KIRA_PWA_OK, "Q4: kira_pwa_build_argv succeeds with lockdown_jitless + disable_gpu");
    bool argv_jitless = false;
    bool argv_gpu = false;
    bool argv_remote_fonts = false;
    for (size_t i = 0U; i < argv_out.argc; i++) {
        if (strcmp(argv_out.argv[i], "--js-flags=--jitless") == 0) {
            argv_jitless = true;
        }
        if (strcmp(argv_out.argv[i], "--disable-gpu") == 0) {
            argv_gpu = true;
        }
        if (strstr(argv_out.argv[i], "--disable-remote-fonts") != NULL) {
            argv_remote_fonts = true;
        }
    }
    CHECK(argv_jitless && argv_gpu && !argv_remote_fonts,
          "Q4: kira_pwa_build_argv emits JITless + disable-gpu and never --disable-remote-fonts");
}

/* =========================================================================
 * Suite 2: Q5 Kira-BinderFreezeGuard (Two-phase binder + cgroup.freeze)
 * ========================================================================= */
static void test_q5_binder_freeze_guard(void) {
    CHECK(kira_wd_w31_selftest() == 0, "Q5: kira_wd_w31_selftest() == 0");

    kira_wd_freeze_result_t res;
    int fail_rc = kira_wd_binder_freeze_two_phase(-1, "/nonexistent/kira/cgroup.freeze",
                                                  1234U, 100U, &res);
    CHECK(fail_rc < 0, "Q5: freeze on nonexistent cgroup.freeze returns < 0");
    CHECK(res.rolled_back == true && res.frozen == false,
          "Q5: failed freeze sets res.rolled_back == true and res.frozen == false");

    char tmp_cg[] = "/tmp/kira_w31_t3_cg_XXXXXX";
    int fd = mkstemp(tmp_cg);
    CHECK(fd >= 0, "Q5: create temp cgroup.freeze stand-in");
    if (fd >= 0) {
        close(fd);

        int frz_rc = kira_wd_binder_freeze_two_phase(-1, tmp_cg, 1234U, 100U, &res);
        CHECK(frz_rc == 0 && res.frozen == true && res.rolled_back == false,
              "Q5: valid two-phase freeze succeeds with res.frozen == true");

        char ch = '\0';
        int rfd = open(tmp_cg, O_RDONLY | O_CLOEXEC);
        CHECK(rfd >= 0 && read(rfd, &ch, 1U) == 1 && ch == '1',
              "Q5: cgroup.freeze file contains '1' after freeze");
        if (rfd >= 0) {
            close(rfd);
        }

        int thaw_rc = kira_wd_binder_thaw(-1, tmp_cg, 1234U);
        CHECK(thaw_rc == 0, "Q5: kira_wd_binder_thaw returns 0");

        ch = '\0';
        rfd = open(tmp_cg, O_RDONLY | O_CLOEXEC);
        CHECK(rfd >= 0 && read(rfd, &ch, 1U) == 1 && ch == '0',
              "Q5: cgroup.freeze file contains '0' after thaw");
        if (rfd >= 0) {
            close(rfd);
        }

        (void)unlink(tmp_cg);
    }
}

/* =========================================================================
 * Suite 3: N84 Kira-LanGate (mDNS TTL==255 + Landlock TCP loopback SSRF)
 * ========================================================================= */
static void test_n84_lan_gate(void) {
    CHECK(kira_mdns_ttl_is_link_local(255) == true,
          "N84: kira_mdns_ttl_is_link_local(255) == true");
    CHECK(kira_mdns_ttl_is_link_local(64) == false,
          "N84: kira_mdns_ttl_is_link_local(64) == false");
    CHECK(kira_mdns_ttl_is_link_local(1) == false,
          "N84: kira_mdns_ttl_is_link_local(1) == false");
    CHECK(kira_mdns_ttl_is_link_local(254) == false,
          "N84: kira_mdns_ttl_is_link_local(254) == false");
    CHECK(kira_mdns_enable_ttl_guard(-1, AF_INET) == -EBADF,
          "N84: kira_mdns_enable_ttl_guard(-1, AF_INET) returns -EBADF");

    /* Verify cmsg TTL extraction for synthetic IPv4 IP_TTL=255 */
    union {
        struct cmsghdr align;
        unsigned char  buf[CMSG_SPACE(sizeof(int))];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = IPPROTO_IP;
    cm->cmsg_type = IP_TTL;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    int expected_ttl = 255;
    memcpy(CMSG_DATA(cm), &expected_ttl, sizeof(expected_ttl));
    int parsed_ttl = 0;
    CHECK(kira_mdns_extract_cmsg_ttl(&msg, &parsed_ttl) == 0 && parsed_ttl == 255,
          "N84: kira_mdns_extract_cmsg_ttl extracts IP_TTL=255");

    /* Landlock W31 selftest & SSRF loopback callback guard */
    CHECK(kira_landlock_w31_selftest() == 0, "N84: kira_landlock_w31_selftest() == 0");
    CHECK(kira_landlock_ssrf_is_loopback_callback("127.0.0.1", 8791U, 8791U) == true,
          "N84: accepts 127.0.0.1 on allowed port 8791");
    CHECK(kira_landlock_ssrf_is_loopback_callback("169.254.169.254", 8791U, 8791U) == false,
          "N84: rejects cloud metadata IP 169.254.169.254");
    CHECK(kira_landlock_ssrf_is_loopback_callback("127.0.0.1@evil.com", 8791U, 8791U) == false,
          "N84: rejects authority-smuggled 127.0.0.1@evil.com");
    CHECK(kira_landlock_ssrf_is_loopback_callback("127.0.0.1:8791", 8791U, 8791U) == false,
          "N84: rejects host-with-port 127.0.0.1:8791");
    CHECK(kira_landlock_ssrf_is_loopback_callback("127.0.0.1", 8792U, 8791U) == false,
          "N84: rejects wrong port 8792");
}

int main(void) {
    test_q4_lockdown_web();
    test_q5_binder_freeze_guard();
    test_n84_lan_gate();

    printf("\n=== test_w31_t3 summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
