/*
 * Unit tests for Kira-DriverKit userspace driver lifecycle & hardware-class binding controller.
 */

#include "kira_kmod.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/init/kira_kmod.c"
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK_TRUE(cond, msg)                                                           \
    do {                                                                                \
        if (cond) {                                                                     \
            ++g_pass;                                                                   \
        } else {                                                                        \
            ++g_fail;                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));             \
        }                                                                               \
    } while (0)

#define CHECK_EQ(actual, expected, msg)                                                 \
    do {                                                                                \
        long long _a = (long long)(actual);                                             \
        long long _e = (long long)(expected);                                           \
        if (_a == _e) {                                                                 \
            ++g_pass;                                                                   \
        } else {                                                                        \
            ++g_fail;                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s (got %lld, expected %lld)\n",               \
                    __FILE__, __LINE__, (msg), _a, _e);                                 \
        }                                                                               \
    } while (0)

#define CHECK_STR_EQ(actual, expected, msg)                                             \
    do {                                                                                \
        const char *_sa = (actual);                                                     \
        const char *_sb = (expected);                                                   \
        if (_sa != NULL && _sb != NULL && strcmp(_sa, _sb) == 0) {                      \
            ++g_pass;                                                                   \
        } else {                                                                        \
            ++g_fail;                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s (\"%s\" != \"%s\")\n",                      \
                    __FILE__, __LINE__, (msg),                                          \
                    _sa ? _sa : "(null)", _sb ? _sb : "(null)");                        \
        }                                                                               \
    } while (0)

static kira_dk_manifest_t make_signed_manifest(const char *name,
                                               const char *signer,
                                               uint8_t hash_seed,
                                               kira_dk_bus_t bus,
                                               uint16_t vendor_id,
                                               uint16_t device_id,
                                               kira_dk_hw_class_t hw_class,
                                               kira_dk_sandbox_tier_t tier,
                                               uint32_t privs) {
    kira_dk_manifest_t m;
    memset(&m, 0, sizeof(m));
    snprintf(m.name, sizeof(m.name), "%s", name);
    snprintf(m.signer, sizeof(m.signer), "%s", signer);
    m.version_major = 1U;
    m.version_minor = 0U;
    m.generation = 1U;
    m.match_rule.bus = bus;
    m.match_rule.vendor_id = vendor_id;
    m.match_rule.device_id = device_id;
    m.match_rule.hw_class = hw_class;
    m.sandbox_tier = tier;
    m.requested_privs = privs;
    m.restart_budget = 3U;
    m.watchdog_timeout_ms = 45000ULL;
    m.manifest_signed = true;
    m.has_fallback_gen = true;
    for (size_t i = 0; i < KIRA_DK_HASH_LEN; i++) {
        m.image_sha256[i] = (uint8_t)(hash_seed + (uint8_t)(i + 1U));
    }
    for (size_t i = 0; i < KIRA_DK_SIG_LEN; i++) {
        m.ed25519_sig[i] = (uint8_t)(0x50U + (uint8_t)(i & 0x3FU));
    }
    return m;
}

static void test_manifest_verification_and_fail_closed(void) {
    kira_driverkit_reg_t reg;
    kira_driverkit_init(&reg, KIRA_DK_POLICY_STRICT_DEFAULT);

    /* Valid signed strict-userspace USB HID driver */
    kira_dk_manifest_t ok = make_signed_manifest(
        "kira_usb_hid", "KiraOS Release Authority", 0x10U,
        KIRA_DK_BUS_USB, 0x046DU, 0xC52BU, KIRA_DK_CLASS_USB_HID,
        KIRA_DK_SANDBOX_STRICT_USERSPACE,
        KIRA_DK_PRIV_DEVICE_FD | KIRA_DK_PRIV_IRQ_EVENTFD);

    size_t idx = 999U;
    CHECK_EQ(kira_driverkit_register(&reg, &ok, &idx), KIRA_DK_OK,
             "valid signed userspace driver registers");
    CHECK_EQ(idx, 0, "first registered driver has index 0");
    CHECK_EQ(reg.drivers[0].state, KIRA_DK_STATE_UNBOUND, "initial state UNBOUND");

    /* Duplicate registration rejected */
    CHECK_EQ(kira_driverkit_register(&reg, &ok, NULL), KIRA_DK_ERR_DUPLICATE,
             "duplicate driver name rejected");

    /* Unsigned manifest rejected fail-closed */
    kira_dk_manifest_t unsig = ok;
    snprintf(unsig.name, sizeof(unsig.name), "%s", "unsigned_drv");
    unsig.manifest_signed = false;
    CHECK_EQ(kira_driverkit_register(&reg, &unsig, NULL), KIRA_DK_ERR_UNSIGNED,
             "unsigned manifest rejected");

    /* Zeroed signature rejected */
    kira_dk_manifest_t zero_sig = ok;
    snprintf(zero_sig.name, sizeof(zero_sig.name), "%s", "zero_sig_drv");
    memset(zero_sig.ed25519_sig, 0, sizeof(zero_sig.ed25519_sig));
    CHECK_EQ(kira_driverkit_register(&reg, &zero_sig, NULL), KIRA_DK_ERR_UNSIGNED,
             "zeroed Ed25519 signature rejected");

    /* Zeroed SHA-256 hash rejected */
    kira_dk_manifest_t zero_hash = ok;
    snprintf(zero_hash.name, sizeof(zero_hash.name), "%s", "zero_hash_drv");
    memset(zero_hash.image_sha256, 0, sizeof(zero_hash.image_sha256));
    CHECK_EQ(kira_driverkit_register(&reg, &zero_hash, NULL), KIRA_DK_ERR_UNSIGNED,
             "zeroed SHA-256 hash rejected");

    /* Forbidden host privileges rejected fail-closed */
    const uint32_t forbidden_list[] = {
        KIRA_DK_PRIV_RAW_IOPORT,
        KIRA_DK_PRIV_KERNEL_MEM,
        KIRA_DK_PRIV_HOST_FS_ROOT,
        KIRA_DK_PRIV_HOST_NET_RAW,
        KIRA_DK_PRIV_BYPASS_IOMMU
    };
    for (size_t i = 0; i < sizeof(forbidden_list) / sizeof(forbidden_list[0]); i++) {
        kira_dk_manifest_t bad_priv = ok;
        snprintf(bad_priv.name, sizeof(bad_priv.name), "bad_priv_%zu", i);
        bad_priv.requested_privs |= forbidden_list[i];
        CHECK_EQ(kira_driverkit_register(&reg, &bad_priv, NULL),
                 KIRA_DK_ERR_FORBIDDEN_PRIV, "forbidden host privilege rejected");
    }

    /* Strict userspace requesting IOMMU DMA rejected */
    kira_dk_manifest_t bad_dma = ok;
    snprintf(bad_dma.name, sizeof(bad_dma.name), "%s", "strict_dma_drv");
    bad_dma.requested_privs |= KIRA_DK_PRIV_IOMMU_DMA;
    CHECK_EQ(kira_driverkit_register(&reg, &bad_dma, NULL),
             KIRA_DK_ERR_FORBIDDEN_PRIV, "strict userspace cannot request IOMMU DMA");

    /* Mediated DMA tier allows IOMMU DMA */
    bad_dma.sandbox_tier = KIRA_DK_SANDBOX_MEDIATED_DMA;
    CHECK_EQ(kira_driverkit_register(&reg, &bad_dma, NULL), KIRA_DK_OK,
             "mediated DMA tier permits IOMMU DMA");

    /* Kernel privileged tier blocked under STRICT_DEFAULT */
    kira_dk_manifest_t kdrv = ok;
    snprintf(kdrv.name, sizeof(kdrv.name), "%s", "kernel_helper");
    kdrv.sandbox_tier = KIRA_DK_SANDBOX_KERNEL_PRIVILEGED;
    CHECK_EQ(kira_driverkit_register(&reg, &kdrv, NULL),
             KIRA_DK_ERR_FORBIDDEN_PRIV, "kernel tier blocked under strict policy");

    CHECK_EQ(reg.stats.rejected_unsigned, 3, "rejected_unsigned counter accurate");
    CHECK_EQ(reg.stats.rejected_priv, 7, "rejected_priv counter accurate");

    /* Kernel privileged tier allowed when explicitly opted-in */
    kira_driverkit_reg_t kreg;
    kira_driverkit_init(&kreg, KIRA_DK_POLICY_ALLOW_KERNEL_TIER);
    CHECK_EQ(kira_driverkit_register(&kreg, &kdrv, NULL), KIRA_DK_OK,
             "kernel tier permitted when registry policy allows");
}

static void test_hwid_matching_and_ranking(void) {
    kira_driverkit_reg_t reg;
    kira_driverkit_init(&reg, KIRA_DK_POLICY_STRICT_DEFAULT);

    /* Generic PCI NIC class driver */
    kira_dk_manifest_t m_generic = make_signed_manifest(
        "pci_nic_generic", "KiraOS Release Authority", 0x20U,
        KIRA_DK_BUS_PCI, 0U, 0U, KIRA_DK_CLASS_NIC,
        KIRA_DK_SANDBOX_STRICT_USERSPACE, KIRA_DK_PRIV_DEVICE_FD);
    m_generic.match_rule.class_code = 0x020000U;

    /* Vendor + class PCI NIC driver */
    kira_dk_manifest_t m_vendor = make_signed_manifest(
        "intel_nic_class", "Intel Corp", 0x21U,
        KIRA_DK_BUS_PCI, 0x8086U, 0U, KIRA_DK_CLASS_NIC,
        KIRA_DK_SANDBOX_STRICT_USERSPACE, KIRA_DK_PRIV_DEVICE_FD);
    m_vendor.match_rule.class_code = 0x020000U;

    /* Exact vendor:device driver */
    kira_dk_manifest_t m_vendev = make_signed_manifest(
        "intel_i225v", "Intel Corp", 0x22U,
        KIRA_DK_BUS_PCI, 0x8086U, 0x15F3U, KIRA_DK_CLASS_NIC,
        KIRA_DK_SANDBOX_STRICT_USERSPACE, KIRA_DK_PRIV_DEVICE_FD);

    /* Exact subsystem vendor:device driver */
    kira_dk_manifest_t m_subsys = make_signed_manifest(
        "intel_i225v_oem", "OEM Signed", 0x23U,
        KIRA_DK_BUS_PCI, 0x8086U, 0x15F3U, KIRA_DK_CLASS_NIC,
        KIRA_DK_SANDBOX_STRICT_USERSPACE, KIRA_DK_PRIV_DEVICE_FD);
    m_subsys.match_rule.subvendor_id = 0x1043U;
    m_subsys.match_rule.subdevice_id = 0x87D2U;

    size_t i_gen = 0, i_ven = 0, i_vd = 0, i_sub = 0;
    CHECK_EQ(kira_driverkit_register(&reg, &m_generic, &i_gen), KIRA_DK_OK, "reg generic");
    CHECK_EQ(kira_driverkit_register(&reg, &m_vendor, &i_ven), KIRA_DK_OK, "reg vendor");
    CHECK_EQ(kira_driverkit_register(&reg, &m_vendev, &i_vd), KIRA_DK_OK, "reg vendev");
    CHECK_EQ(kira_driverkit_register(&reg, &m_subsys, &i_sub), KIRA_DK_OK, "reg subsys");

    kira_dk_device_id_t dev;
    memset(&dev, 0, sizeof(dev));
    dev.bus = KIRA_DK_BUS_PCI;
    dev.vendor_id = 0x8086U;
    dev.device_id = 0x15F3U;
    dev.subvendor_id = 0x1043U;
    dev.subdevice_id = 0x87D2U;
    dev.class_code = 0x020000U;
    dev.hw_class = KIRA_DK_CLASS_NIC;

    size_t best_idx = 999U;
    uint32_t best_rank = 0U;
    CHECK_EQ(kira_driverkit_find_best_driver(&reg, &dev, &best_idx, &best_rank),
             KIRA_DK_OK, "best driver found for full subsystem device");
    CHECK_EQ(best_idx, i_sub, "exact subsystem driver wins");
    CHECK_EQ(best_rank, KIRA_DK_RANK_EXACT_SUBSYS, "rank is EXACT_SUBSYS");

    /* If subsystem driver is quarantined, exact vendev takes over */
    CHECK_EQ(kira_driverkit_revoke_hash(&reg, m_subsys.image_sha256), KIRA_DK_OK,
             "revoke subsys driver");
    CHECK_EQ(reg.drivers[i_sub].state, KIRA_DK_STATE_QUARANTINED,
             "revoked driver immediately quarantined");

    CHECK_EQ(kira_driverkit_find_best_driver(&reg, &dev, &best_idx, &best_rank),
             KIRA_DK_OK, "fallback to vendev driver");
    CHECK_EQ(best_idx, i_vd, "exact vendev driver wins after subsys quarantine");
    CHECK_EQ(best_rank, KIRA_DK_RANK_EXACT_VENDEV, "rank is EXACT_VENDEV");

    /* Unknown device ID from Intel falls back to vendor+class */
    dev.device_id = 0x9999U;
    CHECK_EQ(kira_driverkit_find_best_driver(&reg, &dev, &best_idx, &best_rank),
             KIRA_DK_OK, "vendor+class fallback");
    CHECK_EQ(best_idx, i_ven, "vendor+class driver wins");
    CHECK_EQ(best_rank, KIRA_DK_RANK_VENDOR_CLASS, "rank is VENDOR_CLASS");

    /* Different vendor falls back to generic PCI NIC */
    dev.vendor_id = 0x10ECU;
    CHECK_EQ(kira_driverkit_find_best_driver(&reg, &dev, &best_idx, &best_rank),
             KIRA_DK_OK, "generic class fallback");
    CHECK_EQ(best_idx, i_gen, "generic class driver wins");
    CHECK_EQ(best_rank, KIRA_DK_RANK_CLASS_GENERIC, "rank is CLASS_GENERIC");

    /* Cross-bus mismatch (USB device won't match PCI drivers) */
    dev.bus = KIRA_DK_BUS_USB;
    CHECK_EQ(kira_driverkit_find_best_driver(&reg, &dev, &best_idx, &best_rank),
             KIRA_DK_ERR_NOT_FOUND, "USB device does not match PCI drivers");
    CHECK_EQ(best_rank, KIRA_DK_RANK_NO_MATCH, "no-match rank returned");

    /* Wildcard-only rule fails closed */
    kira_dk_device_id_t wildcard;
    memset(&wildcard, 0, sizeof(wildcard));
    wildcard.bus = KIRA_DK_BUS_PCI;
    dev.bus = KIRA_DK_BUS_PCI;
    CHECK_EQ(kira_driverkit_match_rank(&wildcard, &dev), KIRA_DK_RANK_NO_MATCH,
             "wildcard-only rule fails closed");
}

static void test_lifecycle_circuit_breaker_and_watchdog(void) {
    kira_driverkit_reg_t reg;
    kira_driverkit_init(&reg, KIRA_DK_POLICY_STRICT_DEFAULT);

    kira_dk_manifest_t m = make_signed_manifest(
        "kira_usb_audio", "KiraOS Audio Team", 0x40U,
        KIRA_DK_BUS_USB, 0x1235U, 0x8210U, KIRA_DK_CLASS_AUDIO,
        KIRA_DK_SANDBOX_STRICT_USERSPACE, KIRA_DK_PRIV_DEVICE_FD);
    m.restart_budget = 2U;
    m.watchdog_timeout_ms = 45000ULL;

    size_t idx = 0U;
    CHECK_EQ(kira_driverkit_register(&reg, &m, &idx), KIRA_DK_OK, "register audio driver");

    kira_dk_device_id_t dev = m.match_rule;
    size_t bound_idx = 999U;
    uint32_t rank = 0U;

    /* Illegal transition directly UNBOUND -> RUNNING rejected */
    CHECK_EQ(kira_driverkit_transition(&reg, idx, KIRA_DK_STATE_RUNNING, 100ULL),
             KIRA_DK_ERR_BAD_STATE, "UNBOUND -> RUNNING illegal");

    /* Bind transitions UNBOUND -> MATCHED */
    CHECK_EQ(kira_driverkit_bind_device(&reg, &dev, &bound_idx, &rank), KIRA_DK_OK,
             "bind device succeeds");
    CHECK_EQ(bound_idx, idx, "bound index matches");
    CHECK_EQ(reg.drivers[idx].state, KIRA_DK_STATE_MATCHED, "state is MATCHED");

    /* Illegal transition MATCHED -> RUNNING rejected */
    CHECK_EQ(kira_driverkit_transition(&reg, idx, KIRA_DK_STATE_RUNNING, 200ULL),
             KIRA_DK_ERR_BAD_STATE, "MATCHED -> RUNNING illegal");

    /* MATCHED -> PROBING -> watchdog check before timeout stays PROBING */
    CHECK_EQ(kira_driverkit_transition(&reg, idx, KIRA_DK_STATE_PROBING, 1000ULL),
             KIRA_DK_OK, "MATCHED -> PROBING");
    CHECK_EQ(kira_driverkit_check_watchdog(&reg, idx, 45999ULL), KIRA_DK_OK,
             "watchdog before 45s does not fault");
    CHECK_EQ(reg.drivers[idx].state, KIRA_DK_STATE_PROBING, "still PROBING");

    /* Watchdog timeout at +45000 ms faults driver (fault #1) */
    CHECK_EQ(kira_driverkit_check_watchdog(&reg, idx, 46000ULL), KIRA_DK_OK,
             "watchdog timeout triggers fault #1");
    CHECK_EQ(reg.drivers[idx].state, KIRA_DK_STATE_FAULTED, "state is FAULTED");
    CHECK_EQ(reg.drivers[idx].total_faults, 1U, "total_faults == 1");

    /* Restart #1: FAULTED -> PROBING -> RUNNING */
    CHECK_EQ(kira_driverkit_attempt_restart(&reg, idx, 47000ULL), KIRA_DK_OK,
             "restart #1 allowed");
    CHECK_EQ(reg.drivers[idx].restart_count, 1U, "restart_count == 1");
    CHECK_EQ(kira_driverkit_transition(&reg, idx, KIRA_DK_STATE_RUNNING, 47500ULL),
             KIRA_DK_OK, "PROBING -> RUNNING");
    CHECK_EQ(reg.stats.running_count, 1, "running_count == 1");

    /* Runtime crash #2 -> FAULTED -> Restart #2 -> RUNNING */
    CHECK_EQ(kira_driverkit_report_fault(&reg, idx, -5, 50000ULL), KIRA_DK_OK,
             "runtime fault #2");
    CHECK_EQ(kira_driverkit_attempt_restart(&reg, idx, 51000ULL), KIRA_DK_OK,
             "restart #2 allowed");
    CHECK_EQ(reg.drivers[idx].restart_count, 2U, "restart_count == 2 (budget reached)");
    CHECK_EQ(kira_driverkit_transition(&reg, idx, KIRA_DK_STATE_RUNNING, 51500ULL),
             KIRA_DK_OK, "back to RUNNING");

    /* Crash #3 exhausts restart_budget (2) -> circuit breaker trips to QUARANTINED + rollback */
    CHECK_EQ(kira_driverkit_report_fault(&reg, idx, -11, 52000ULL),
             KIRA_DK_ERR_QUARANTINED, "crash-loop trips circuit breaker to QUARANTINED");
    CHECK_EQ(reg.drivers[idx].state, KIRA_DK_STATE_QUARANTINED, "state is QUARANTINED");
    CHECK_TRUE(reg.drivers[idx].rollback_active, "A/B fallback rollback activated");
    CHECK_EQ(reg.stats.quarantined_count, 1, "quarantined_count == 1");
    CHECK_EQ(reg.stats.rollbacks_triggered, 1, "rollbacks_triggered == 1");

    /* Quarantined driver refuses transitions and restarts */
    CHECK_EQ(kira_driverkit_attempt_restart(&reg, idx, 53000ULL),
             KIRA_DK_ERR_QUARANTINED, "quarantined driver refuses restart");
    CHECK_EQ(kira_driverkit_transition(&reg, idx, KIRA_DK_STATE_UNBOUND, 53000ULL),
             KIRA_DK_ERR_QUARANTINED, "quarantined driver refuses direct transition");

    /* Admin reset recovers non-revoked quarantined driver */
    CHECK_EQ(kira_driverkit_admin_reset(&reg, idx), KIRA_DK_OK,
             "admin reset recovers non-revoked driver");
    CHECK_EQ(reg.drivers[idx].state, KIRA_DK_STATE_UNBOUND, "reset state is UNBOUND");
    CHECK_EQ(reg.drivers[idx].restart_count, 0U, "restart_count reset to 0");

    /* Revoked signer cannot be reset or re-registered */
    CHECK_EQ(kira_driverkit_revoke_signer(&reg, "KiraOS Audio Team"), KIRA_DK_OK,
             "revoke signer succeeds");
    CHECK_EQ(reg.drivers[idx].state, KIRA_DK_STATE_QUARANTINED,
             "signer revocation quarantines matching driver");
    CHECK_EQ(kira_driverkit_admin_reset(&reg, idx), KIRA_DK_ERR_REVOKED,
             "admin reset refused for revoked signer");
}

static void test_legacy_fw_tofu_and_gpu_profiles(void) {
    kira_driverkit_reg_t strict_reg;
    kira_driverkit_init(&strict_reg, KIRA_DK_POLICY_STRICT_DEFAULT);

    kira_dk_device_id_t wifi_dev;
    memset(&wifi_dev, 0, sizeof(wifi_dev));
    wifi_dev.bus = KIRA_DK_BUS_PCI;
    wifi_dev.vendor_id = 0x8086U;
    wifi_dev.device_id = 0x08B1U;
    wifi_dev.hw_class = KIRA_DK_CLASS_WIFI;

    uint8_t fw_hash[KIRA_DK_HASH_LEN];
    for (size_t i = 0; i < KIRA_DK_HASH_LEN; i++) {
        fw_hash[i] = (uint8_t)(0xA0U + i);
    }

    /* Strict mode rejects TOFU pin and unsigned firmware */
    CHECK_EQ(kira_driverkit_pin_legacy_fw(&strict_reg, &wifi_dev, fw_hash),
             KIRA_DK_ERR_FORBIDDEN_PRIV, "TOFU pin blocked in strict mode");
    CHECK_TRUE(!kira_driverkit_verify_legacy_fw(&strict_reg, &wifi_dev, fw_hash, false),
               "unsigned legacy fw blocked in strict mode");
    CHECK_TRUE(kira_driverkit_verify_legacy_fw(&strict_reg, &wifi_dev, fw_hash, true),
               "signed firmware bundle accepted in strict mode");

    /* TOFU-enabled mode accepts pinned device+hash only */
    kira_driverkit_reg_t tofu_reg;
    kira_driverkit_init(&tofu_reg, KIRA_DK_POLICY_ALLOW_TOFU_FW);
    CHECK_EQ(kira_driverkit_pin_legacy_fw(&tofu_reg, &wifi_dev, fw_hash), KIRA_DK_OK,
             "TOFU pin succeeds when policy enabled");
    CHECK_TRUE(tofu_reg.tofu_pins[0].audit_logged, "TOFU pin is audit-logged");
    CHECK_TRUE(kira_driverkit_verify_legacy_fw(&tofu_reg, &wifi_dev, fw_hash, false),
               "pinned legacy fw verified");

    fw_hash[0] ^= 0xFFU;
    CHECK_TRUE(!kira_driverkit_verify_legacy_fw(&tofu_reg, &wifi_dev, fw_hash, false),
               "mismatched hash rejected even with TOFU pin");

    /* GPU Tier 1 (Modern) vs Tier 2 (Intel Haswell / Legacy) profile selection */
    kira_dk_gpu_profile_t prof;
    kira_dk_device_id_t gpu;
    memset(&gpu, 0, sizeof(gpu));
    gpu.bus = KIRA_DK_BUS_PCI;
    gpu.hw_class = KIRA_DK_CLASS_GPU;

    /* Intel Haswell HD 4600 (0x8086:0x0412) -> Tier 2 Legacy (i915 + crocus) */
    gpu.vendor_id = 0x8086U;
    gpu.device_id = 0x0412U;
    CHECK_EQ(kira_driverkit_select_gpu_profile(&gpu, &prof), KIRA_DK_OK,
             "Haswell HD 4600 profile selected");
    CHECK_EQ(prof.tier, KIRA_DK_GPU_TIER2_LEGACY, "Haswell is Tier 2 Legacy");
    CHECK_STR_EQ(prof.kernel_driver, "i915", "Haswell kernel driver is i915");
    CHECK_STR_EQ(prof.mesa_driver, "crocus", "Haswell Mesa driver is crocus");
    CHECK_TRUE(!prof.vulkan_supported, "Haswell vulkan_supported false");
    CHECK_TRUE(prof.prefer_gl_fallback, "Haswell prefers GL fallback");

    /* Intel Haswell ULT HD 4400 (0x8086:0x0A16) -> Tier 2 Legacy */
    gpu.device_id = 0x0A16U;
    CHECK_EQ(kira_driverkit_select_gpu_profile(&gpu, &prof), KIRA_DK_OK,
             "Haswell HD 4400 profile selected");
    CHECK_EQ(prof.tier, KIRA_DK_GPU_TIER2_LEGACY, "Haswell ULT is Tier 2 Legacy");
    CHECK_STR_EQ(prof.mesa_driver, "crocus", "Haswell ULT Mesa driver is crocus");

    /* Intel Arc A770 (0x8086:0x56A0) -> Tier 1 Modern (xe + iris) */
    gpu.device_id = 0x56A0U;
    CHECK_EQ(kira_driverkit_select_gpu_profile(&gpu, &prof), KIRA_DK_OK,
             "Intel Arc profile selected");
    CHECK_EQ(prof.tier, KIRA_DK_GPU_TIER1_MODERN, "Intel Arc is Tier 1 Modern");
    CHECK_STR_EQ(prof.kernel_driver, "xe", "Intel Arc kernel driver is xe");
    CHECK_TRUE(prof.vulkan_supported, "Intel Arc supports Vulkan");
    CHECK_TRUE(!prof.prefer_gl_fallback, "Intel Arc does not prefer GL fallback");

    /* AMD RDNA3 RX 7900 XTX (0x1002:0x744C) -> Tier 1 Modern (amdgpu + radv) */
    gpu.vendor_id = 0x1002U;
    gpu.device_id = 0x744CU;
    CHECK_EQ(kira_driverkit_select_gpu_profile(&gpu, &prof), KIRA_DK_OK,
             "AMD RDNA3 profile selected");
    CHECK_EQ(prof.tier, KIRA_DK_GPU_TIER1_MODERN, "AMD RDNA3 is Tier 1 Modern");
    CHECK_STR_EQ(prof.kernel_driver, "amdgpu", "AMD RDNA3 uses amdgpu");
    CHECK_STR_EQ(prof.mesa_driver, "radv", "AMD RDNA3 uses radv");
    CHECK_TRUE(prof.vulkan_supported, "AMD RDNA3 supports Vulkan");

    /* NVIDIA RTX 4090 (0x10DE:0x2684) -> Tier 1 Modern (nvidia-open + nvk) */
    gpu.vendor_id = 0x10DEU;
    gpu.device_id = 0x2684U;
    CHECK_EQ(kira_driverkit_select_gpu_profile(&gpu, &prof), KIRA_DK_OK,
             "NVIDIA RTX 4090 profile selected");
    CHECK_EQ(prof.tier, KIRA_DK_GPU_TIER1_MODERN, "NVIDIA Ada is Tier 1 Modern");
    CHECK_STR_EQ(prof.kernel_driver, "nvidia-open", "NVIDIA modern uses nvidia-open");
    CHECK_STR_EQ(prof.mesa_driver, "nvk", "NVIDIA modern uses nvk");

    /* VirtIO GPU (0x1AF4:0x1050) -> Tier 1 Modern strict userspace */
    gpu.vendor_id = 0x1AF4U;
    gpu.device_id = 0x1050U;
    CHECK_EQ(kira_driverkit_select_gpu_profile(&gpu, &prof), KIRA_DK_OK,
             "VirtIO GPU profile selected");
    CHECK_EQ(prof.tier, KIRA_DK_GPU_TIER1_MODERN, "VirtIO GPU is Tier 1 Modern");
    CHECK_EQ(prof.recommended_sandbox, KIRA_DK_SANDBOX_STRICT_USERSPACE,
             "VirtIO GPU uses strict userspace sandbox");

    /* String helpers and summary formatting */
    CHECK_STR_EQ(kira_driverkit_state_str(KIRA_DK_STATE_QUARANTINED), "QUARANTINED",
                 "state str QUARANTINED");
    CHECK_STR_EQ(kira_driverkit_bus_str(KIRA_DK_BUS_PCI), "pci", "bus str pci");
    CHECK_STR_EQ(kira_driverkit_sandbox_str(KIRA_DK_SANDBOX_STRICT_USERSPACE),
                 "strict-userspace", "sandbox str strict-userspace");
    CHECK_STR_EQ(kira_driverkit_gpu_tier_str(KIRA_DK_GPU_TIER2_LEGACY),
                 "tier2-legacy", "gpu tier str tier2-legacy");

    char summary[256];
    int n = kira_driverkit_format_summary(&strict_reg, summary, sizeof(summary));
    CHECK_TRUE(n > 0, "summary formatting returns positive length");
    CHECK_TRUE(strstr(summary, "drivers=0") != NULL, "summary includes drivers=0");
}

int main(void) {
    test_manifest_verification_and_fail_closed();
    test_hwid_matching_and_ranking();
    test_lifecycle_circuit_breaker_and_watchdog();
    test_legacy_fw_tofu_and_gpu_profiles();

    printf("test_driver_kit: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
