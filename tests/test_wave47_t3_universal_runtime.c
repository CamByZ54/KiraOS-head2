/*
 * KiraOS v0.1.0-alpha — Wave 47 Team 3 Universal Multi-OS Runtime Test Suite
 *
 * Architecture & Scope:
 *   End-to-end verification of all Wave 47 Team 3 Universal Multi-OS Runtime
 *   pillars plus baseline Apple/PWA compatibility regression selftests:
 *     1. N203 Kira-MachIPC-XPC         (include/kira_mach_bridge.h)
 *        - kira_w47_mach_xpc_selftest(), kira_mach_bridge_selftest()
 *        - Direct kira_w47_xpc_check_caps() allow/deny & fail-closed boundaries
 *     2. N204 Kira-Metal4-ShaderCache  (include/kira_metal_vk.h)
 *        - kira_w47_metal4_cache_selftest(), kira_metal_vk_selftest()
 *        - Direct deterministic kira_w47_metal4_pipeline_key() invariants
 *     3. P0 Gatekeeper CodeResources   (include/kira_mac_bundle.h)
 *        - kira_mac_bundle_selftest()
 *     4. iOS Container Hardening       (include/kira_ios_sandbox.h)
 *        - kira_w47_ios_container_selftest(), kira_ios_sandbox_selftest()
 *        - Direct kira_w47_ios_validate_container_path() allow & traversal denial
 *        - Direct kira_w47_ios_check_entitlement() sandbox & privileged denial
 *     5. N208 Kira-NetworkExtension-VPN (include/kira_vpn.h)
 *        - kira_w47_netext_vpn_selftest()
 *        - Direct per-app NetNS tunnel allow, bypass rejection, and kill-switch lock
 *     6. N211 Kira-CrOS-VirtioFS-Sandbox (include/kira_cros_mvm.h)
 *        - kira_w47_virtiofs_sandbox_selftest()
 *        - Direct virtiofsd config validation (traversal, root ID map, Landlock/Seccomp)
 *     7. N210 Kira-Waydroid-GPUFence   (include/kira_waydroid.h)
 *        - kira_w47_waydroid_gpufence_selftest()
 *        - Direct explicit sync timeline clamping, monotonic submit/signal, and timeout drop
 *     8. Universal Runtime Regression  (Darwin ABI, IPA, UIKit, Plist, PWA)
 *        - kira_darwin_abi_selftest(), kira_ipa_selftest(),
 *          kira_ios_uikit_bridge_selftest(), kira_plist_selftest(),
 *          kira_pwa_w28_selftest()
 *
 * Build & Runtime Guarantees:
 *   - Pure ISO C11: -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
 *                   -Wall -Wextra -Werror -Wvla
 *   - 0 B .bss (all counters and fixtures allocated on stack)
 *   - Zero heap allocations
 *   - Exit code 0 on 100% PASS, 1 on any FAIL
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_mach_bridge.h"
#include "kira_metal_vk.h"
#include "kira_mac_bundle.h"
#include "kira_ios_sandbox.h"
#include "kira_vpn.h"
#include "kira_cros_mvm.h"
#include "kira_waydroid.h"
#include "kira_darwin_abi.h"
#include "kira_ipa.h"
#include "kira_ios_uikit_bridge.h"
#include "kira_plist.h"
#include "kira_pwa.h"

/* Explicit extern declarations for Wave 47 Team 3 selftest entrypoints */
extern int kira_w47_mach_xpc_selftest(void);
extern int kira_w47_metal4_cache_selftest(void);
extern int kira_mac_bundle_selftest(void);
extern int kira_w47_ios_container_selftest(void);
extern int kira_w47_netext_vpn_selftest(void);
extern int kira_w47_virtiofs_sandbox_selftest(void);
extern int kira_w47_waydroid_gpufence_selftest(void);

#define CHECK(cond, msg)                                    \
    do {                                                    \
        if (cond) {                                         \
            (*passed)++;                                    \
            printf("[PASS] %s\n", (msg));                   \
        } else {                                            \
            (*failed)++;                                    \
            fprintf(stderr, "[FAIL] %s\n", (msg));          \
        }                                                   \
    } while (0)

/* ---- 1. N203 Kira-MachIPC-XPC ---- */
static void test_n203_mach_xpc(int *passed, int *failed) {
    CHECK(kira_w47_mach_xpc_selftest() == 0,
          "N203 kira_w47_mach_xpc_selftest() passes");
    CHECK(kira_mach_bridge_selftest() == 0,
          "N123 kira_mach_bridge_selftest() regression passes");

    kira_w47_xpc_peer_t peer;
    memset(&peer, 0, sizeof(peer));
    peer.pidfd = -1;
    peer.pid = 4242;
    peer.starttime_ticks = 98765ULL;
    peer.caps = KIRA_W47_XPC_CAP_IPC | KIRA_W47_XPC_CAP_SHM;
    peer.verified_pidfs = 1u;

    CHECK(kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_IPC) == 0,
          "N203 xpc_check_caps allows granted IPC capability");
    CHECK(kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_IPC | KIRA_W47_XPC_CAP_SHM) == 0,
          "N203 xpc_check_caps allows granted IPC|SHM subset");
    CHECK(kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_GPU) == -EPERM,
          "N203 xpc_check_caps denies ungranted GPU capability (-EPERM)");
    CHECK(kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_IPC | KIRA_W47_XPC_CAP_SANDBOX) == -EPERM,
          "N203 xpc_check_caps denies partial-missing IPC|SANDBOX (-EPERM)");
    CHECK(kira_w47_xpc_check_caps(&peer, (1u << 31)) == -EINVAL,
          "N203 xpc_check_caps rejects unknown capability bit (-EINVAL)");

    kira_w47_xpc_peer_t bad_pid = peer;
    bad_pid.pid = 0;
    CHECK(kira_w47_xpc_check_caps(NULL, KIRA_W47_XPC_CAP_IPC) == -EINVAL &&
          kira_w47_xpc_check_caps(&bad_pid, KIRA_W47_XPC_CAP_IPC) == -EINVAL,
          "N203 xpc_check_caps fails closed on NULL peer or pid<=0 (-EINVAL)");
}

/* ---- 2. N204 Kira-Metal4-ShaderCache ---- */
static void test_n204_metal4_shader_cache(int *passed, int *failed) {
    CHECK(kira_w47_metal4_cache_selftest() == 0,
          "N204 kira_w47_metal4_cache_selftest() passes");
    CHECK(kira_metal_vk_selftest() == 0,
          "Metal-to-Vulkan kira_metal_vk_selftest() regression passes");

    static const uint32_t spirv_a[4] = {
        KIRA_W47_METAL4_SPIRV_MAGIC, 0x00010500u, 0x00000000u, 0x00000001u
    };
    static const uint32_t spirv_b[4] = {
        KIRA_W47_METAL4_SPIRV_MAGIC, 0x00010500u, 0x00000000u, 0x00000002u
    };

    const uint64_t k1 = kira_w47_metal4_pipeline_key(spirv_a, sizeof(spirv_a), 0x01u);
    const uint64_t k2 = kira_w47_metal4_pipeline_key(spirv_a, sizeof(spirv_a), 0x01u);
    const uint64_t k_diff_flags = kira_w47_metal4_pipeline_key(spirv_a, sizeof(spirv_a), 0x02u);
    const uint64_t k_diff_code = kira_w47_metal4_pipeline_key(spirv_b, sizeof(spirv_b), 0x01u);

    CHECK(k1 != 0ULL && k1 == k2,
          "N204 metal4_pipeline_key is deterministic and non-zero for identical input");
    CHECK(k1 != k_diff_flags,
          "N204 metal4_pipeline_key differentiates pipeline_flags");
    CHECK(k1 != k_diff_code,
          "N204 metal4_pipeline_key differentiates shader bytecode");
}

/* ---- 3. P0 Gatekeeper CodeResources Fix ---- */
static void test_p0_gatekeeper_code_resources(int *passed, int *failed) {
    CHECK(kira_mac_bundle_selftest() == 0,
          "P0 Gatekeeper kira_mac_bundle_selftest() passes");
}

/* ---- 4. iOS Container Hardening ---- */
static void test_ios_container_hardening(int *passed, int *failed) {
    CHECK(kira_w47_ios_container_selftest() == 0,
          "iOS Container kira_w47_ios_container_selftest() passes");
    CHECK(kira_ios_sandbox_selftest() == 0,
          "iOS Sandbox kira_ios_sandbox_selftest() regression passes");

    const char *root = "/var/mobile/Containers/Data/Application/uuid-47";

    CHECK(kira_w47_ios_validate_container_path(root, "Documents/notes.txt") == KIRA_IOS_SB_OK &&
          kira_w47_ios_validate_container_path(root, "Library/Preferences/app.plist") == KIRA_IOS_SB_OK &&
          kira_w47_ios_validate_container_path(root, "tmp/frame.bin") == KIRA_IOS_SB_OK,
          "iOS container path validator allows Documents/, Library/, and tmp/");

    CHECK(kira_w47_ios_validate_container_path(root, "../etc/passwd") < 0 &&
          kira_w47_ios_validate_container_path(root, "Documents/../../etc/shadow") < 0 &&
          kira_w47_ios_validate_container_path(root, "Library/Caches/../../../root/.ssh") < 0,
          "iOS container path validator rejects '..' path traversal");

    CHECK(kira_w47_ios_validate_container_path(root, "/etc/passwd") < 0 &&
          kira_w47_ios_validate_container_path(root, "System/Library/CoreServices") < 0 &&
          kira_w47_ios_validate_container_path(root, "Documents\\escape") < 0 &&
          kira_w47_ios_validate_container_path(root, "Documents/bad\x01name") < 0 &&
          kira_w47_ios_validate_container_path(root, "") < 0 &&
          kira_w47_ios_validate_container_path(NULL, "Documents/a") < 0 &&
          kira_w47_ios_validate_container_path(root, NULL) < 0,
          "iOS container path validator rejects absolute, outside-root, backslash, ctrl, and NULL");

    kira_w47_ios_container_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.granted_ents = KIRA_W47_IOS_ENT_SANDBOX | KIRA_W47_IOS_ENT_NET_CLIENT;
    pol.max_open_fds = 128u;
    pol.quota_bytes = 64ULL * 1024ULL * 1024ULL;
    pol.strict_nofollow = 1u;

    CHECK(kira_w47_ios_check_entitlement(&pol, KIRA_W47_IOS_ENT_NET_CLIENT) == 0 &&
          kira_w47_ios_check_entitlement(&pol, KIRA_W47_IOS_ENT_METAL_GPU) < 0,
          "iOS container entitlement check allows granted subset and denies ungranted");

    kira_w47_ios_container_policy_t priv_pol = pol;
    priv_pol.granted_ents |= KIRA_W47_IOS_ENT_PRIVILEGED;
    CHECK(kira_w47_ios_check_entitlement(&priv_pol, KIRA_W47_IOS_ENT_PRIVILEGED) < 0,
          "iOS container entitlement check unconditionally denies PRIVILEGED");
}

/* ---- 5. N208 Kira-NetworkExtension-VPN ---- */
static void test_n208_netext_vpn(int *passed, int *failed) {
    CHECK(kira_w47_netext_vpn_selftest() == 0,
          "N208 kira_w47_netext_vpn_selftest() passes");

    kira_w47_netext_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    CHECK(kira_w47_netext_init(&pol, "com.kira.vpnclient", "wg0", 1047u, 1u) == 0,
          "N208 netext_init accepts valid app_id, wg0 iface, and killswitch");
    CHECK(kira_w47_netext_on_tunnel_event(&pol, KIRA_W47_VPN_UP) == 0 &&
          kira_w47_netext_eval_egress(&pol, "wg0", 0u) == 0 &&
          kira_w47_netext_eval_egress(&pol, "eth0", 0u) == -EPERM,
          "N208 netext allows bound tunnel iface and blocks bypass iface (-EPERM)");
    CHECK(kira_w47_netext_on_tunnel_event(&pol, KIRA_W47_VPN_DOWN) == 0 &&
          pol.state == KIRA_W47_VPN_KILLSWITCH_LOCKED &&
          kira_w47_netext_eval_egress(&pol, "wg0", 0u) == -EPERM,
          "N208 netext locks kill-switch on UP->DOWN drop and denies egress");
}

/* ---- 6. N211 Kira-CrOS-VirtioFS-Sandbox ---- */
static void test_n211_virtiofs_sandbox(int *passed, int *failed) {
    CHECK(kira_w47_virtiofs_sandbox_selftest() == 0,
          "N211 kira_w47_virtiofs_sandbox_selftest() passes");

    kira_w47_virtiofs_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.shared_dir, "/var/lib/kira/mvm/share", sizeof("/var/lib/kira/mvm/share"));
    cfg.uid_map.guest_id = 1000u;
    cfg.uid_map.host_id = 100000u;
    cfg.uid_map.count = 65536u;
    cfg.gid_map.guest_id = 1000u;
    cfg.gid_map.host_id = 100000u;
    cfg.gid_map.count = 65536u;
    cfg.landlock_enforced = 1u;
    cfg.seccomp_enforced = 1u;
    cfg.read_only = 0u;

    CHECK(kira_w47_virtiofs_validate_cfg(&cfg) == 0,
          "N211 virtiofs_validate_cfg accepts hardened unprivileged config");

    kira_w47_virtiofs_cfg_t bad_root = cfg;
    bad_root.uid_map.host_id = 0u;
    CHECK(kira_w47_virtiofs_validate_cfg(&bad_root) < 0,
          "N211 virtiofs_validate_cfg rejects host root UID mapping (host_id==0)");

    kira_w47_virtiofs_cfg_t bad_trav = cfg;
    memcpy(bad_trav.shared_dir, "/var/lib/kira/../etc", sizeof("/var/lib/kira/../etc"));
    CHECK(kira_w47_virtiofs_validate_cfg(&bad_trav) < 0,
          "N211 virtiofs_validate_cfg rejects '..' traversal in shared_dir");
}

/* ---- 7. N210 Kira-Waydroid-GPUFence ---- */
static void test_n210_waydroid_gpufence(int *passed, int *failed) {
    CHECK(kira_w47_waydroid_gpufence_selftest() == 0,
          "N210 kira_w47_waydroid_gpufence_selftest() passes");

    kira_w47_gpufence_timeline_t tl;
    memset(&tl, 0, sizeof(tl));
    CHECK(kira_w47_gpufence_init(NULL, 16u) == -EINVAL &&
          kira_w47_gpufence_init(&tl, 0u) == 0 &&
          tl.max_timeout_ms == KIRA_W47_GPUFENCE_MIN_TIMEOUT_MS &&
          kira_w47_gpufence_init(&tl, KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS + 500u) == 0 &&
          tl.max_timeout_ms == KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS &&
          kira_w47_gpufence_init(&tl, 16u) == 0 &&
          tl.max_timeout_ms == 16u,
          "N210 gpufence_init rejects NULL and clamps timeout to [1..1000 ms]");
    CHECK(kira_w47_gpufence_submit(&tl, 1ULL, 3) == 0 &&
          kira_w47_gpufence_signal(&tl, 1ULL, 5u) == 0 &&
          tl.completed_frames == 1u &&
          kira_w47_gpufence_submit(&tl, 1ULL, 3) == -EINVAL &&
          kira_w47_gpufence_submit(&tl, 2ULL, -2) == -EINVAL &&
          kira_w47_gpufence_submit(&tl, 2ULL, -1) == 0 &&
          kira_w47_gpufence_signal(&tl, 2ULL, 25u) == -ETIMEDOUT &&
          tl.timeout_drops == 1u,
          "N210 gpufence enforces monotonic sync points, fd>=-1, and timeout drops");
}

/* ---- 8. Existing Apple & PWA Runtime Regression Selftests ---- */
static void test_universal_runtime_regressions(int *passed, int *failed) {
    CHECK(kira_darwin_abi_selftest() == 0,
          "Regression kira_darwin_abi_selftest() passes");
    CHECK(kira_ipa_selftest() == 0,
          "Regression kira_ipa_selftest() passes");
    CHECK(kira_ios_uikit_bridge_selftest() == 0,
          "Regression kira_ios_uikit_bridge_selftest() passes");
    CHECK(kira_plist_selftest() == 0,
          "Regression kira_plist_selftest() passes");
    CHECK(kira_pwa_w28_selftest() == 0,
          "Regression kira_pwa_w28_selftest() passes");
}

int main(void) {
    int passed = 0;
    int failed = 0;

    printf("=== KiraOS Wave 47 Team 3 Universal Multi-OS Runtime Test Suite ===\n");

    test_n203_mach_xpc(&passed, &failed);
    test_n204_metal4_shader_cache(&passed, &failed);
    test_p0_gatekeeper_code_resources(&passed, &failed);
    test_ios_container_hardening(&passed, &failed);
    test_n208_netext_vpn(&passed, &failed);
    test_n211_virtiofs_sandbox(&passed, &failed);
    test_n210_waydroid_gpufence(&passed, &failed);
    test_universal_runtime_regressions(&passed, &failed);

    printf("===================================================================\n");
    printf("Wave 47 Team 3 Summary: %d PASS, %d FAIL (%d total)\n",
           passed, failed, passed + failed);

    return (failed == 0) ? 0 : 1;
}
