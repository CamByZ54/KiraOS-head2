#include "kira_cros_mvm.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/runtime/vm/kira_cros_mvm.c"
#endif

#include <errno.h>
#include <limits.h>
#include <stdio.h>

static int g_failures = 0;

#define EXPECT_TRUE(cond, msg)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);          \
            g_failures += 1;                                                   \
        }                                                                      \
    } while (0)

static void test_existing_mvm_apis_preserved(void) {
    EXPECT_TRUE(kira_mvm_selftest() == 0,
                "existing kira_mvm_selftest must continue to pass");
    EXPECT_TRUE(kira_w47_virtiofs_sandbox_selftest() == 0,
                "existing kira_w47_virtiofs_sandbox_selftest must continue to pass");
    EXPECT_TRUE(kira_trapvmm_selftest() == 0,
                "kira_trapvmm_selftest must pass");
}

static void test_hw_capability_gating_tier1_and_tier2(void) {
    kira_trapvmm_t vmm;

    /* Invalid inputs */
    EXPECT_TRUE(kira_trapvmm_init(NULL, NULL) == -EINVAL,
                "init rejects NULL context and caps");

    kira_trapvmm_hw_caps_t bad_caps = {
        4u, 2u, 8192u, 113u, 1u, 1u, 0u, 0u, 0u
    };
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &bad_caps) == -EINVAL,
                "init rejects cpu_threads < cpu_cores");

    /* Native-only host (no VT-x/SVM) */
    kira_trapvmm_hw_caps_t no_vtx = {
        2u, 2u, 4096u, 113u, 0u, 0u, 0u, 0u, 1u
    };
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &no_vtx) == 0,
                "init succeeds on no-VT-x host");
    EXPECT_TRUE(vmm.tier == KIRA_TRAPVMM_TIER_NATIVE_ONLY,
                "no-VT-x classifies as TIER_NATIVE_ONLY");
    EXPECT_TRUE(vmm.max_vcpus == 0u && vmm.vfio_passthrough_allowed == 0u,
                "no-VT-x disables vCPUs and VFIO");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_NATIVE_TRANSLATE) == 0,
                "native translation allowed without VT-x");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX) == -ENODEV,
                "VT-x micro-sandbox returns -ENODEV without VT-x");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) == -ENODEV,
                "VFIO returns -ENODEV without VT-x/IOMMU");

    /* Tier 1 Adaptive: Intel Pentium G3240 Haswell 2C/2T, VT-x, NO VT-d, 113 MiB VRAM */
    kira_trapvmm_hw_caps_t haswell_g3240 = {
        2u, 2u, 8192u, 113u,
        1u, /* has_vtx_or_svm */
        1u, /* has_ept_or_npt */
        0u, /* has_iommu_vtd = absent */
        0u, /* has_vulkan_12_dgpu = absent */
        0u  /* allow_vtx_micro_sandbox = default off */
    };
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &haswell_g3240) == 0,
                "init succeeds on Tier 1 Haswell G3240");
    EXPECT_TRUE(vmm.tier == KIRA_TRAPVMM_TIER1_ADAPTIVE,
                "G3240 classifies as TIER1_ADAPTIVE");
    EXPECT_TRUE(vmm.gpu_path == KIRA_TRAPVMM_GPU_VIRTIO_2D_VIRGL,
                "G3240 auto-routes to virtio-gpu 2D/virgl");
    EXPECT_TRUE(vmm.max_vcpus == 1u && vmm.halt_poll_ns == 0u,
                "2C/2T host pins single-vCPU default and disables halt_poll_ns");
    EXPECT_TRUE(vmm.in_kernel_irqchip == 1u && vmm.vfio_passthrough_allowed == 0u,
                "Tier 1 enables in-kernel irqchip and blocks VFIO");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_NATIVE_TRANSLATE) == 0,
                "Tier 1 allows native/userspace translation");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX) == -EPERM,
                "Tier 1 blocks CPU-only VT-x micro-sandbox unless explicitly enabled");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) == -ENODEV,
                "Tier 1 hard-blocks VFIO passthrough with -ENODEV when IOMMU/VT-d is absent");

    /* Tier 1 with explicit opt-in for CPU-only VT-x micro-sandbox */
    haswell_g3240.allow_vtx_micro_sandbox = 1u;
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &haswell_g3240) == 0,
                "init succeeds on Tier 1 with opt-in micro-sandbox");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX) == 0,
                "Tier 1 allows CPU-only VT-x micro-sandbox when explicitly enabled");
    EXPECT_TRUE(vmm.active_profile == KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX,
                "active profile updated to VTX_MICRO_SANDBOX");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) == -ENODEV,
                "VFIO still hard-blocked without VT-d even when micro-sandbox is opted in");

    /* Tier 1 with IOMMU present but lacking Vulkan 1.2/1.3 dGPU -> -EPERM for VFIO GPU */
    kira_trapvmm_hw_caps_t iommu_no_dgpu = {
        4u, 8u, 16384u, 256u,
        1u, 1u, 1u, 0u, 1u
    };
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &iommu_no_dgpu) == 0,
                "init succeeds on IOMMU-only host without Vulkan 1.2 dGPU");
    EXPECT_TRUE(vmm.tier == KIRA_TRAPVMM_TIER1_ADAPTIVE,
                "host without Vulkan 1.2 dGPU stays Tier 1");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) == -EPERM,
                "Tier 1 host with IOMMU but no Tier 2 dGPU returns -EPERM for VFIO full");

    /* Tier 2 Modern workstation: multi-core + VT-d/IOMMU + Vulkan 1.2/1.3 dGPU */
    kira_trapvmm_hw_caps_t tier2 = {
        8u, 16u, 32768u, 8192u,
        1u, 1u, 1u, 1u, 0u
    };
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &tier2) == 0,
                "init succeeds on Tier 2 modern workstation");
    EXPECT_TRUE(vmm.tier == KIRA_TRAPVMM_TIER2_FULL_VMM,
                "modern workstation classifies as TIER2_FULL_VMM");
    EXPECT_TRUE(vmm.gpu_path == KIRA_TRAPVMM_GPU_VENUS_DMABUF,
                "Tier 2 defaults to Venus DMA-BUF GPU bridge");
    EXPECT_TRUE(vmm.max_vcpus == 8u && vmm.halt_poll_ns == KIRA_TRAPVMM_TIER2_HALT_POLL_NS,
                "Tier 2 scales vCPU quota and halt_poll_ns");
    EXPECT_TRUE(vmm.vfio_passthrough_allowed == 1u,
                "Tier 2 permits VFIO passthrough");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL) == 0,
                "Tier 2 activates KVM/QEMU/VFIO passthrough profile");
    EXPECT_TRUE(vmm.gpu_path == KIRA_TRAPVMM_GPU_VFIO_PASSTHROUGH,
                "VFIO profile switches GPU path to VFIO passthrough");
}

static void test_region_registry_bounds_and_overlaps(void) {
    kira_trapvmm_t vmm;
    kira_trapvmm_hw_caps_t tier2 = {
        8u, 16u, 32768u, 8192u, 1u, 1u, 1u, 1u, 0u
    };
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &tier2) == 0, "init for region tests");

    /* Adjacent non-overlapping MMIO regions [0xFE000000, 0xFE001000) & [0xFE001000, 0xFE002000) */
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE000000ULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_RW, 1u) == 0,
                "register first MMIO region");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE001000ULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 2u) == 0,
                "register adjacent non-overlapping MMIO region");

    /* Overlap cases: exact, low-overlap, high-overlap, enclosing, enclosed */
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE000000ULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 3u) == -EEXIST,
                "reject exact duplicate MMIO region");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFDFFF800ULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 3u) == -EEXIST,
                "reject low-edge overlapping MMIO region");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE001FFFULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 3u) == -EEXIST,
                "reject high-edge overlapping MMIO region");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFDFF0000ULL, 0x30000ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 3u) == -EEXIST,
                "reject enclosing overlapping MMIO region");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE000200ULL, 0x100ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 3u) == -EEXIST,
                "reject enclosed overlapping MMIO region");

    /* Overflow-proof & zero-size checks */
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE100000ULL, 0ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 4u) == -EINVAL,
                "reject zero-size region");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             UINT64_MAX - 0xFFULL, 0x200ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 4u) == -EOVERFLOW,
                "reject uint64_t overflow in base + size");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                             0xFFF0ULL, 0x20ULL,
                                             KIRA_TRAPVMM_ACCESS_RW, 5u) == -EOVERFLOW,
                "reject PIO region exceeding 64 KiB port space");

    /* Legacy 8259A PIC, PIT, IDE, and VGA PIO ports must be blocked */
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                             0x0020ULL, 2ULL,
                                             KIRA_TRAPVMM_ACCESS_RW, 6u) == -EPERM,
                "reject legacy 8259A master PIC PIO");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                             0x0040ULL, 4ULL,
                                             KIRA_TRAPVMM_ACCESS_RW, 6u) == -EPERM,
                "reject legacy 8254 PIT PIO");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                             0x01F0ULL, 8ULL,
                                             KIRA_TRAPVMM_ACCESS_RW, 6u) == -EPERM,
                "reject legacy primary IDE PIO");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                             0x03D4ULL, 2ULL,
                                             KIRA_TRAPVMM_ACCESS_RW, 6u) == -EPERM,
                "reject legacy VGA CRTC PIO");

    /* Valid non-legacy paravirtual PIO range succeeds */
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                             0xC000ULL, 0x40ULL,
                                             KIRA_TRAPVMM_ACCESS_RW, 7u) == 0,
                "register valid high PIO region");

    /* Capacity exhaustion and unregister recovery */
    for (uint32_t i = vmm.region_count; i < KIRA_TRAPVMM_MAX_REGIONS; ++i) {
        uint64_t base = 0xE0000000ULL + (uint64_t)i * 0x10000ULL;
        EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                                 base, 0x1000ULL,
                                                 KIRA_TRAPVMM_ACCESS_READ, 100u + i) == 0,
                    "fill region table up to max capacity");
    }
    EXPECT_TRUE(vmm.region_count == KIRA_TRAPVMM_MAX_REGIONS,
                "region_count equals KIRA_TRAPVMM_MAX_REGIONS");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xD0000000ULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 999u) == -ENOSPC,
                "reject registration when bounded table is full");
    EXPECT_TRUE(kira_trapvmm_unregister_region(&vmm, KIRA_TRAPVMM_SPACE_PIO, 0xC000ULL) == 0,
                "unregister existing PIO region");
    EXPECT_TRUE(kira_trapvmm_unregister_region(&vmm, KIRA_TRAPVMM_SPACE_PIO, 0xC000ULL) == -ENOENT,
                "double unregister returns -ENOENT");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xD0000000ULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_READ, 999u) == 0,
                "register succeeds after freeing a slot");
}

static void test_trap_dispatch_accounting_and_fail_closed(void) {
    kira_trapvmm_t vmm;
    kira_trapvmm_dispatch_result_t res;
    kira_trapvmm_hw_caps_t g3240 = {
        2u, 2u, 8192u, 113u, 1u, 1u, 0u, 0u, 1u
    };
    EXPECT_TRUE(kira_trapvmm_init(&vmm, &g3240) == 0, "init for dispatch tests");
    EXPECT_TRUE(kira_trapvmm_select_profile(&vmm, KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX) == 0,
                "select micro-sandbox profile");

    /* Register virtio doorbell MMIO (coalesced), read-only config MMIO, and debug PIO */
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE000000ULL, 0x1000ULL,
                                             KIRA_TRAPVMM_ACCESS_RW | KIRA_TRAPVMM_ACCESS_COALESCE,
                                             42u) == 0,
                "register coalesced virtio doorbell MMIO");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_MMIO,
                                             0xFE002000ULL, 0x100ULL,
                                             KIRA_TRAPVMM_ACCESS_READ,
                                             43u) == 0,
                "register read-only config MMIO");
    EXPECT_TRUE(kira_trapvmm_register_region(&vmm, KIRA_TRAPVMM_SPACE_PIO,
                                             0xD000ULL, 0x10ULL,
                                             KIRA_TRAPVMM_ACCESS_RW,
                                             44u) == 0,
                "register paravirtual PIO range");

    /* 1. Coalesced MMIO doorbell write batches until flush */
    kira_trapvmm_exit_t doorbell = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_WRITE,
        0xFE000010ULL, 4u, 0x1ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &doorbell, &res) == 0 &&
                    res.action == KIRA_TRAPVMM_ACT_COALESCE_BATCH &&
                    res.matched_device_id == 42u &&
                    res.pending_batch_count == 1u,
                "first coalesced doorbell write batches cleanly");

    uint32_t flushed = 0u;
    EXPECT_TRUE(kira_trapvmm_flush_coalesced(&vmm, &flushed) == 0 && flushed == 1u,
                "manual flush drains 1 coalesced doorbell");
    EXPECT_TRUE(vmm.stats.coalesced_exits == 1u && vmm.stats.coalesced_flushes == 1u,
                "coalesced accounting increments accurately");

    /* 2. Read-only MMIO read passes; write fails closed */
    kira_trapvmm_exit_t ro_read = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_READ,
        0xFE002000ULL, 4u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &ro_read, &res) == 0 &&
                    res.action == KIRA_TRAPVMM_ACT_ALLOW_HANDLE &&
                    res.matched_device_id == 43u,
                "read-only MMIO read allowed");

    kira_trapvmm_exit_t ro_write = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_WRITE,
        0xFE002000ULL, 4u, 0xDEADBEEFULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &ro_write, &res) == -EPERM &&
                    res.action == KIRA_TRAPVMM_ACT_REJECT_FAULT &&
                    vmm.stats.rejected_access_violation == 1u,
                "write to read-only MMIO rejected fail-closed");

    /* 3. Partial boundary straddle fails closed as unmapped */
    kira_trapvmm_exit_t straddle = {
        KIRA_TRAPVMM_EXIT_MMIO, KIRA_TRAPVMM_ACCESS_READ,
        0xFE0020FEULL, 4u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &straddle, &res) == -EPERM &&
                    res.action == KIRA_TRAPVMM_ACT_REJECT_FAULT &&
                    vmm.stats.rejected_unmapped == 1u,
                "boundary-straddling MMIO read rejected fail-closed");

    /* 4. Valid PIO vs legacy blocked PIO vs unmapped PIO */
    kira_trapvmm_exit_t ok_pio = {
        KIRA_TRAPVMM_EXIT_PIO, KIRA_TRAPVMM_ACCESS_WRITE,
        0xD004ULL, 2u, 0x41ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &ok_pio, &res) == 0 &&
                    res.matched_device_id == 44u &&
                    vmm.stats.pio_handled == 1u,
                "allowlisted PIO write handled");

    kira_trapvmm_exit_t legacy_pio = {
        KIRA_TRAPVMM_EXIT_PIO, KIRA_TRAPVMM_ACCESS_WRITE,
        0x0020ULL, 1u, 0x20ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &legacy_pio, &res) == -EPERM &&
                    vmm.stats.rejected_privileged == 1u,
                "legacy 8259A PIC PIO exit rejected as privileged");

    /* 5. MSR allowlist and privileged MSR rejection */
    EXPECT_TRUE(kira_trapvmm_allow_msr(&vmm, 0xC0000080u, KIRA_TRAPVMM_ACCESS_RW) == -EPERM,
                "IA32_EFER cannot be allowlisted");
    EXPECT_TRUE(kira_trapvmm_allow_msr(&vmm, 0xC0000082u, KIRA_TRAPVMM_ACCESS_RW) == -EPERM,
                "IA32_LSTAR cannot be allowlisted");
    EXPECT_TRUE(kira_trapvmm_allow_msr(&vmm, 0x00000480u, KIRA_TRAPVMM_ACCESS_READ) == -EPERM,
                "IA32_VMX_BASIC cannot be allowlisted");
    EXPECT_TRUE(kira_trapvmm_allow_msr(&vmm, 0x4B564D01u, KIRA_TRAPVMM_ACCESS_READ) == 0,
                "paravirtual clock MSR can be allowlisted read-only");

    kira_trapvmm_exit_t msr_ok = {
        KIRA_TRAPVMM_EXIT_MSR, KIRA_TRAPVMM_ACCESS_READ,
        0x4B564D01ULL, 0u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &msr_ok, &res) == 0 &&
                    vmm.stats.msr_handled == 1u,
                "allowlisted MSR read handled");

    kira_trapvmm_exit_t msr_ro_write = {
        KIRA_TRAPVMM_EXIT_MSR, KIRA_TRAPVMM_ACCESS_WRITE,
        0x4B564D01ULL, 0u, 1ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &msr_ro_write, &res) == -EPERM &&
                    vmm.stats.rejected_access_violation == 2u,
                "write to read-only allowlisted MSR rejected");

    kira_trapvmm_exit_t msr_unlisted = {
        KIRA_TRAPVMM_EXIT_MSR, KIRA_TRAPVMM_ACCESS_READ,
        0x00000010ULL, 0u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &msr_unlisted, &res) == -EPERM &&
                    vmm.stats.rejected_privileged == 2u,
                "unlisted MSR rejected fail-closed");

    /* 6. IRQ EOI fastpath, HLT, and PV hypercalls */
    kira_trapvmm_exit_t eoi = {
        KIRA_TRAPVMM_EXIT_IRQ_EOI, 0u, 0ULL, 0u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &eoi, &res) == 0 &&
                    res.action == KIRA_TRAPVMM_ACT_IN_KERNEL_IRQCHIP &&
                    vmm.stats.irqchip_fastpath == 1u,
                "IRQ EOI routes to in-kernel irqchip fastpath");

    kira_trapvmm_exit_t hc_ok = {
        KIRA_TRAPVMM_EXIT_HYPERCALL, 0u, KIRA_TRAPVMM_HC_VIRTIO_KICK, 0u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &hc_ok, &res) == 0 &&
                    vmm.stats.hypercalls_handled == 1u,
                "allowlisted PV hypercall handled");

    kira_trapvmm_exit_t hc_bad = {
        KIRA_TRAPVMM_EXIT_HYPERCALL, 0u, 9999ULL, 0u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &hc_bad, &res) == -EPERM &&
                    vmm.stats.rejected_privileged == 3u,
                "unknown PV hypercall rejected fail-closed");

    kira_trapvmm_exit_t hlt = {
        KIRA_TRAPVMM_EXIT_HLT, 0u, 0ULL, 0u, 0ULL
    };
    EXPECT_TRUE(kira_trapvmm_dispatch_exit(&vmm, &hlt, &res) == 0 &&
                    vmm.stats.hlt_handled == 1u,
                "HLT exit handled cleanly");

    EXPECT_TRUE(vmm.stats.total_exits == 13u,
                "total_exits matches exact sum of dispatched exits");
}

int main(void) {
    test_existing_mvm_apis_preserved();
    test_hw_capability_gating_tier1_and_tier2();
    test_region_registry_bounds_and_overlaps();
    test_trap_dispatch_accounting_and_fail_closed();

    if (g_failures != 0) {
        fprintf(stderr, "test_trap_vmm: FAILED (%d failures)\n", g_failures);
        return 1;
    }

    printf("test_trap_vmm: ALL PASS\n");
    return 0;
}
