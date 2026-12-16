#ifndef KIRA_CROS_MVM_H
#define KIRA_CROS_MVM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-CrOSMicroVM: Verified MicroVM Policy, Cap Gate, vBoot & Balloon
 *
 * Pure ISO C11, 0 B static .bss (all state caller-owned in kira_mvm_ctx_t),
 * zero heap allocation, zero libm:
 *   - Max 2 concurrent microVM guests per host context
 *   - Capability gate enforcing O_NOFOLLOW rootfs confinement, rejecting '..'
 *     traversal, capping guest RAM at 512 MiB on <= 2 GiB hosts / 1024 MiB on
 *     4 GiB+ hosts, and setting must_freeze_android=1 on <= 2048 MiB hosts
 *   - Verified boot (vBoot) with TPM 2.0 NV monotonic anti-rollback floors
 *     (floor_key_ver, floor_kern_ver), dm-verity root digest verification
 *     (fail-closed), and A/B slot fallback when tries reach 0
 *   - Host PSI (basis points) + 4-bin working-set balloon reclaim controller
 */

#define KIRA_MVM_MAX_GUESTS          2u
#define KIRA_MVM_WS_BINS             4u
#define KIRA_MVM_DIGEST_LEN          32u
#define KIRA_MVM_PATH_MAX            256u
#define KIRA_MVM_CTX_MAGIC           0x4B4D564Du /* 'KMVM' */

#define KIRA_MVM_MIB                 (1024ULL * 1024ULL)
#define KIRA_MVM_PAGE_SIZE           4096ULL
#define KIRA_MVM_MIN_HOST_RAM_MIB    512u
#define KIRA_MVM_HOST_LOW_RAM_MIB    2048u
#define KIRA_MVM_CAP_2G_RAM_MIB      512u
#define KIRA_MVM_CAP_4G_RAM_MIB      1024u
#define KIRA_MVM_MIN_GUEST_RAM_BYTES (128ULL * KIRA_MVM_MIB)

#define KIRA_MVM_DEFAULT_TRIES       3u
#define KIRA_MVM_MAX_TRIES           15u
#define KIRA_MVM_PSI_MAX_BPS         10000u

/* Portable open confinement flags (bit 0 mandates O_NOFOLLOW semantics) */
#define KIRA_MVM_OPEN_NOFOLLOW       (1u << 0)
#define KIRA_MVM_OPEN_CLOEXEC        (1u << 1)
#define KIRA_MVM_OPEN_RDONLY         (1u << 2)
#define KIRA_MVM_OPEN_VALID_MASK     0x07u

typedef enum {
    KIRA_MVM_PSI_NONE     = 0u,
    KIRA_MVM_PSI_ELEVATED = 1u,
    KIRA_MVM_PSI_CRITICAL = 2u
} kira_mvm_psi_level_t;

typedef enum {
    KIRA_MVM_OK                 =  0,
    KIRA_MVM_ERR_INVALID        = -1,
    KIRA_MVM_ERR_MAX_GUESTS     = -2,
    KIRA_MVM_ERR_NOFOLLOW       = -3,
    KIRA_MVM_ERR_PATH_TRAVERSAL = -4,
    KIRA_MVM_ERR_INVALID_PATH   = -5,
    KIRA_MVM_ERR_RAM_CAP        = -6,
    KIRA_MVM_ERR_ROLLBACK       = -7,
    KIRA_MVM_ERR_BAD_DIGEST     = -8,
    KIRA_MVM_ERR_VERITY         = -9
} kira_mvm_err_t;

/*
 * Verified boot (vBoot) A/B slot & TPM 2.0 NV monotonic rollback state.
 */
typedef struct {
    uint32_t slot_index;       /* 0 = Slot A, 1 = Slot B */
    uint32_t tries_remaining;  /* Remaining boot attempts before A/B switch */
    uint32_t floor_key_ver;    /* TPM 2.0 NV monotonic key version floor */
    uint32_t floor_kern_ver;   /* TPM 2.0 NV monotonic kernel version floor */
    uint32_t dm_verity_ok;     /* 1 = dm-verity root verified, 0 = failed */
    uint32_t verified_key_ver; /* Last verified key version */
    uint32_t verified_kern_ver;/* Last verified kernel version */
    uint32_t rollback_blocks;  /* Count of blocked rollback attempts */
    uint32_t slot_switches;    /* Count of A/B slot fallbacks */
    uint8_t  verified;         /* 1 = currently verified, 0 = fail-closed */
} kira_mvm_vboot_t;

/*
 * 4-bin guest working-set & host PSI balloon controller state.
 * Working-set bin ordering (crosvm/MGLRU convention):
 *   ws_bin_bytes[0]: hot  (most recently active)
 *   ws_bin_bytes[1]: warm
 *   ws_bin_bytes[2]: cool
 *   ws_bin_bytes[3]: cold (oldest idle, highest reclaim priority)
 */
typedef struct {
    uint64_t ws_bin_bytes[KIRA_MVM_WS_BINS];
    uint32_t some_avg10_bps;       /* Host PSI memory some avg10 in bps [0..10000] */
    uint32_t full_avg10_bps;       /* Host PSI memory full avg10 in bps [0..10000] */
    uint64_t guest_ram_bytes;      /* Guest assigned RAM cap in bytes */
    uint64_t min_guest_ram_bytes;  /* Minimum protected guest RAM floor in bytes */
    uint64_t current_balloon_bytes;/* Current balloon inflation in bytes */
    uint64_t target_balloon_bytes; /* Last computed target balloon in bytes */
    uint32_t pressure_level;       /* kira_mvm_psi_level_t */
} kira_mvm_balloon_t;

/* Capability gate input request */
typedef struct {
    const char *rootfs_path;
    uint32_t    open_flags;        /* Must include KIRA_MVM_OPEN_NOFOLLOW */
    uint32_t    requested_ram_mib; /* Requested guest RAM in MiB */
} kira_mvm_cap_req_t;

/* Capability gate output decision */
typedef struct {
    uint32_t granted_ram_mib;
    uint32_t max_allowed_ram_mib;
    uint8_t  must_freeze_android;
    uint8_t  nofollow_enforced;
    uint8_t  allowed;
} kira_mvm_cap_decision_t;

/* Per-guest state slot */
typedef struct {
    uint32_t           guest_id;
    uint32_t           ram_mib;
    uint32_t           open_flags;
    uint8_t            active;
    uint8_t            cap_gated;
    uint8_t            must_freeze_android;
    char               rootfs_path[KIRA_MVM_PATH_MAX];
    kira_mvm_vboot_t   vboot;
    kira_mvm_balloon_t balloon;
} kira_mvm_guest_t;

/* Caller-owned top-level Kira-CrOSMicroVM context (0 B static .bss) */
typedef struct {
    uint32_t         magic;
    uint32_t         host_ram_mib;
    uint32_t         max_guest_ram_mib;
    uint32_t         active_guests;
    uint8_t          must_freeze_android;
    uint32_t         cap_rejects;
    uint32_t         vboot_rejects;
    uint32_t         balloon_steps;
    kira_mvm_guest_t guests[KIRA_MVM_MAX_GUESTS];
} kira_mvm_ctx_t;

/*
 * Initialize caller-owned microVM context for a host with host_ram_mib MiB.
 * Sets 512 MiB cap + must_freeze_android=1 on <= 2048 MiB hosts,
 * and 1024 MiB cap + must_freeze_android=0 on > 2048 MiB hosts.
 * requires:   ctx != NULL; host_ram_mib >= KIRA_MVM_MIN_HOST_RAM_MIB
 * ensures:    returns KIRA_MVM_OK with initialized magic, tier cap, and slots;
 *             returns KIRA_MVM_ERR_INVALID otherwise
 * terminates: O(KIRA_MVM_MAX_GUESTS)
 * effects:    zeros and initializes *ctx; zero heap allocation, zero .bss
 */
kira_mvm_err_t kira_mvm_init(kira_mvm_ctx_t *ctx, uint32_t host_ram_mib);

/*
 * Enforce capability gate for guest slot (0..KIRA_MVM_MAX_GUESTS-1):
 *   - Requires KIRA_MVM_OPEN_NOFOLLOW in req->open_flags
 *   - Validates absolute rootfs_path and rejects any '.' or '..' traversal segment
 *   - Enforces host-tier guest RAM cap (512 MiB on 2 GiB / 1024 MiB on 4 GiB)
 *   - Sets must_freeze_android=1 on <= 2048 MiB hosts
 * requires:   ctx != NULL && ctx->magic == KIRA_MVM_CTX_MAGIC;
 *             req != NULL; out_decision != NULL
 * ensures:    on KIRA_MVM_OK, out_decision->allowed == 1, rootfs_path confined,
 *             and 2 MiB hugepage backing bounds validated (no 4 MiB cap);
 *             on error, out_decision->allowed == 0
 * terminates: O(min(strlen(req->rootfs_path), KIRA_MVM_PATH_MAX))
 * effects:    updates *out_decision, ctx->guests[slot], and ctx counters
 */
kira_mvm_err_t kira_mvm_cap_gate(kira_mvm_ctx_t *ctx,
                                 uint32_t slot,
                                 const kira_mvm_cap_req_t *req,
                                 kira_mvm_cap_decision_t *out_decision);

/*
 * Verify vBoot state against TPM 2.0 NV monotonic floors and dm-verity digest.
 * Fail-closed: clears verified & dm_verity_ok on rollback, bad/zero digest,
 * or unverified dm-verity state.
 * requires:   vboot != NULL; non-NULL KIRA_MVM_DIGEST_LEN-byte digests
 * ensures:    vboot->verified == 1 iff slot_index <= 1, dm_verity_ok == 1,
 *             non-zero constant-time digest match, and versions >= floors
 * terminates: O(KIRA_MVM_DIGEST_LEN)
 * effects:    updates *vboot verification flags and rollback_blocks counter
 */
kira_mvm_err_t kira_mvm_vboot_verify(kira_mvm_vboot_t *vboot,
                                     uint32_t key_ver,
                                     uint32_t kern_ver,
                                     const uint8_t expected_digest[KIRA_MVM_DIGEST_LEN],
                                     const uint8_t observed_digest[KIRA_MVM_DIGEST_LEN]);

/*
 * Consume a boot try on the active slot and switch A/B slot (0 <-> 1)
 * when tries_remaining reaches 0, resetting tries to reset_tries.
 * requires:   vboot != NULL && vboot->slot_index <= 1;
 *             1 <= reset_tries <= KIRA_MVM_MAX_TRIES
 * ensures:    clears vboot->verified and vboot->dm_verity_ok; toggles slot_index
 *             when tries_remaining reaches 0
 * terminates: O(1)
 * effects:    updates *vboot verification flags, slot, tries, and slot_switches
 */
kira_mvm_err_t kira_mvm_vboot_fallback_slot(kira_mvm_vboot_t *vboot,
                                            uint32_t reset_tries);

/*
 * Compute target balloon size (in 4 KiB-aligned bytes) from host PSI
 * (some_avg10_bps, full_avg10_bps) and the 4-bin guest working set.
 * requires:   balloon != NULL && balloon->guest_ram_bytes > 0 (returns 0 else)
 * ensures:    returned target is 4 KiB-aligned and <= guest_ram_bytes - min_ram
 * terminates: O(1)
 * effects:    mutates *balloon pressure and target/current balloon byte fields
 */
uint64_t kira_mvm_balloon_step(kira_mvm_balloon_t *balloon);

/*
 * Self-contained unit test suite; returns 0 on PASS, negative on FAIL.
 * requires:   true
 * ensures:    returns 0 iff all microVM, vBoot, balloon, and 2 MiB arena checks pass
 * terminates: O(1)
 * effects:    stack-local test state and bounded test mmap/munmap only
 */
int kira_mvm_selftest(void);

/*
 * Kira-CrOS-VirtioFS-Sandbox
 *
 * Unprivileged virtiofsd sandbox configuration validator:
 *   - Enforces absolute shared_dir with no '..' traversal and blocks
 *     sensitive host roots ('/', '/etc', '/proc', '/sys', '/dev', '/root')
 *   - Enforces non-empty UID/GID maps without uint32_t wraparound and
 *     strictly rejects mapping host root (host_id == 0)
 *   - Mandates both Landlock and Seccomp enforcement
 */
typedef struct kira_w47_virtiofs_idmap {
    uint32_t guest_id;
    uint32_t host_id;
    uint32_t count;
} kira_w47_virtiofs_idmap_t;

typedef struct kira_w47_virtiofs_cfg {
    char shared_dir[256];
    kira_w47_virtiofs_idmap_t uid_map;
    kira_w47_virtiofs_idmap_t gid_map;
    uint8_t landlock_enforced;
    uint8_t seccomp_enforced;
    uint8_t read_only;
} kira_w47_virtiofs_cfg_t;

/*
 * Validate unprivileged virtiofs sandbox configuration; returns 0 on PASS, negative on error.
 * requires:   cfg != NULL (returns -1 otherwise)
 * ensures:    returns 0 iff shared_dir, uid/gid maps, and Landlock/Seccomp pass
 * terminates: O(256)
 * effects:    none (pure)
 */
int kira_w47_virtiofs_validate_cfg(const kira_w47_virtiofs_cfg_t *cfg);

/*
 * Self-test suite for virtiofs sandbox validation; returns 0 on PASS, negative on FAIL.
 * requires:   true
 * ensures:    returns 0 iff all virtiofs sandbox validation checks pass
 * terminates: O(1)
 * effects:    stack-local test state only
 */
int kira_w47_virtiofs_sandbox_selftest(void);

/*
 * Kira-TrapVMM: Adaptive Tier 1 / Tier 2 Virtualization & Trap-Dispatch Policy
 *
 * Pure ISO C11, 0 B static .bss (caller-owned kira_trapvmm_t), zero heap:
 *   - Hardware capability gating matching KiraOS's Unified Adaptive OS charter:
 *       Tier 1 (Default Native, e.g. 2C/2T Haswell VT-x without VT-d/IOMMU):
 *         allows native/userspace translation and opt-in CPU-only VT-x
 *         micro-sandbox; hard-blocks VFIO/PCIe passthrough (-ENODEV/-EPERM).
 *       Tier 2 (Modern multi-core + VT-d/IOMMU + Vulkan 1.2/1.3 dGPU):
 *         enables full KVM/QEMU/VFIO GPU passthrough with strict trap allowlist.
 *   - Bounded MMIO/PIO trap-region registry with overflow-proof non-overlapping
 *     [base, base + size) validation and legacy 8259/PIT/IDE/VGA PIO denial.
 *   - Deterministic VM-exit trap dispatch accounting, doorbell coalescing,
 *     and fail-closed rejection of unmapped or privileged MSR/PIO/MMIO traps.
 */

#define KIRA_TRAPVMM_MAGIC              0x4B54564Du /* 'KTVM' */
#define KIRA_TRAPVMM_MAX_REGIONS        32u
#define KIRA_TRAPVMM_MAX_MSR_ALLOW      16u
#define KIRA_TRAPVMM_MAX_VCPUS          16u
#define KIRA_TRAPVMM_PIO_SPACE_LIMIT    0x10000ULL
#define KIRA_TRAPVMM_DEFAULT_COALESCE   16u
#define KIRA_TRAPVMM_TIER2_MIN_THREADS  4u
#define KIRA_TRAPVMM_TIER2_MIN_VRAM_MIB 512u
#define KIRA_TRAPVMM_TIER2_HALT_POLL_NS 200000u

/* Trap region and exit access bitmasks */
#define KIRA_TRAPVMM_ACCESS_READ        (1u << 0)
#define KIRA_TRAPVMM_ACCESS_WRITE       (1u << 1)
#define KIRA_TRAPVMM_ACCESS_RW          (KIRA_TRAPVMM_ACCESS_READ | KIRA_TRAPVMM_ACCESS_WRITE)
#define KIRA_TRAPVMM_ACCESS_COALESCE    (1u << 2)
#define KIRA_TRAPVMM_ACCESS_VALID_MASK  0x07u

/* Allowlisted paravirtualized hypercall identifiers */
#define KIRA_TRAPVMM_HC_YIELD           1ULL
#define KIRA_TRAPVMM_HC_CLOCK_SYNC      2ULL
#define KIRA_TRAPVMM_HC_VIRTIO_KICK     3ULL

typedef enum {
    KIRA_TRAPVMM_TIER_NATIVE_ONLY = 0u,
    KIRA_TRAPVMM_TIER1_ADAPTIVE   = 1u,
    KIRA_TRAPVMM_TIER2_FULL_VMM   = 2u
} kira_trapvmm_tier_t;

typedef enum {
    KIRA_TRAPVMM_PROFILE_NATIVE_TRANSLATE  = 0u,
    KIRA_TRAPVMM_PROFILE_VTX_MICRO_SANDBOX = 1u,
    KIRA_TRAPVMM_PROFILE_KVM_VFIO_FULL     = 2u
} kira_trapvmm_profile_t;

typedef enum {
    KIRA_TRAPVMM_GPU_NONE             = 0u,
    KIRA_TRAPVMM_GPU_VIRTIO_2D_VIRGL  = 1u,
    KIRA_TRAPVMM_GPU_VENUS_DMABUF     = 2u,
    KIRA_TRAPVMM_GPU_VFIO_PASSTHROUGH = 3u
} kira_trapvmm_gpu_path_t;

typedef enum {
    KIRA_TRAPVMM_SPACE_MMIO = 1u,
    KIRA_TRAPVMM_SPACE_PIO  = 2u
} kira_trapvmm_space_t;

typedef enum {
    KIRA_TRAPVMM_EXIT_MMIO      = 1u,
    KIRA_TRAPVMM_EXIT_PIO       = 2u,
    KIRA_TRAPVMM_EXIT_MSR       = 3u,
    KIRA_TRAPVMM_EXIT_HYPERCALL = 4u,
    KIRA_TRAPVMM_EXIT_IRQ_EOI   = 5u,
    KIRA_TRAPVMM_EXIT_HLT       = 6u
} kira_trapvmm_exit_reason_t;

typedef enum {
    KIRA_TRAPVMM_ACT_REJECT_FAULT      = 0u,
    KIRA_TRAPVMM_ACT_ALLOW_HANDLE      = 1u,
    KIRA_TRAPVMM_ACT_COALESCE_BATCH    = 2u,
    KIRA_TRAPVMM_ACT_IN_KERNEL_IRQCHIP = 3u
} kira_trapvmm_action_t;

/* Host hardware capability descriptor for Tier 1 / Tier 2 gating */
typedef struct {
    uint32_t cpu_cores;
    uint32_t cpu_threads;
    uint32_t host_ram_mib;
    uint32_t vram_mib;
    uint8_t  has_vtx_or_svm;
    uint8_t  has_ept_or_npt;
    uint8_t  has_iommu_vtd;
    uint8_t  has_vulkan_12_dgpu;
    uint8_t  allow_vtx_micro_sandbox;
} kira_trapvmm_hw_caps_t;

/* Bounded MMIO/PIO trap-region entry */
typedef struct {
    uint64_t base;
    uint64_t size;
    uint32_t space;       /* kira_trapvmm_space_t */
    uint32_t access_mask; /* KIRA_TRAPVMM_ACCESS_* */
    uint32_t device_id;
    uint8_t  active;
} kira_trapvmm_region_t;

/* Bounded MSR allowlist entry */
typedef struct {
    uint32_t msr_index;
    uint32_t access_mask; /* KIRA_TRAPVMM_ACCESS_READ / WRITE */
    uint8_t  active;
} kira_trapvmm_msr_rule_t;

/* VM-exit trap dispatch request */
typedef struct {
    uint32_t exit_reason;  /* kira_trapvmm_exit_reason_t */
    uint32_t access_flags; /* KIRA_TRAPVMM_ACCESS_READ or WRITE */
    uint64_t address;      /* GPA, PIO port, MSR index, or hypercall ID */
    uint32_t width;        /* 1, 2, 4, or 8 bytes for MMIO/PIO */
    uint64_t value;        /* Write payload or hypercall argument */
} kira_trapvmm_exit_t;

/* Deterministic trap dispatch decision */
typedef struct {
    uint32_t action;              /* kira_trapvmm_action_t */
    uint32_t matched_device_id;
    uint32_t pending_batch_count;
    int32_t  status;              /* 0 on allow/coalesce, -errno on fail-closed reject */
} kira_trapvmm_dispatch_result_t;

/* Deterministic VM-exit accounting counters */
typedef struct {
    uint64_t total_exits;
    uint64_t mmio_handled;
    uint64_t pio_handled;
    uint64_t msr_handled;
    uint64_t hypercalls_handled;
    uint64_t coalesced_exits;
    uint64_t coalesced_flushes;
    uint64_t irqchip_fastpath;
    uint64_t hlt_handled;
    uint64_t rejected_unmapped;
    uint64_t rejected_privileged;
    uint64_t rejected_access_violation;
} kira_trapvmm_stats_t;

/* Caller-owned Kira-TrapVMM state (0 B static .bss, zero heap allocations) */
typedef struct {
    uint32_t                 magic;
    kira_trapvmm_hw_caps_t   hw_caps;
    kira_trapvmm_tier_t      tier;
    kira_trapvmm_profile_t   active_profile;
    kira_trapvmm_gpu_path_t  gpu_path;
    uint32_t                 max_vcpus;
    uint32_t                 halt_poll_ns;
    uint8_t                  in_kernel_irqchip;
    uint8_t                  vfio_passthrough_allowed;
    uint32_t                 region_count;
    uint32_t                 msr_allow_count;
    uint32_t                 coalesce_pending;
    uint32_t                 coalesce_watermark;
    kira_trapvmm_region_t    regions[KIRA_TRAPVMM_MAX_REGIONS];
    kira_trapvmm_msr_rule_t  msr_allowlist[KIRA_TRAPVMM_MAX_MSR_ALLOW];
    kira_trapvmm_stats_t     stats;
} kira_trapvmm_t;

/*
 * Initialize caller-owned Kira-TrapVMM state and classify host hardware into
 * Tier Native-Only, Tier 1 Adaptive, or Tier 2 Full VMM.
 * Returns 0 on success, -EINVAL on invalid arguments.
 * requires:   vmm != NULL; caps != NULL; cpu_cores > 0; cpu_threads >= cpu_cores;
 *             host_ram_mib >= KIRA_MVM_MIN_HOST_RAM_MIB
 * ensures:    returns 0 with magic == KIRA_TRAPVMM_MAGIC and deterministic tier,
 *             gpu_path, max_vcpus, and vfio_passthrough_allowed; -EINVAL else
 * terminates: O(1)
 * effects:    zeros and initializes *vmm; zero heap allocation, zero .bss
 */
int kira_trapvmm_init(kira_trapvmm_t *vmm, const kira_trapvmm_hw_caps_t *caps);

/*
 * Request activation of a virtualization execution profile under the detected
 * hardware tier policy.
 *   - Native translation is always permitted.
 *   - CPU-only VT-x micro-sandbox requires VT-x/SVM (-ENODEV if absent) and
 *     explicit opt-in on Tier 1 (-EPERM if disabled).
 *   - VFIO/PCIe passthrough requires IOMMU/VT-d (-ENODEV if absent) and Tier 2
 *     hardware qualification (-EPERM otherwise).
 * Returns 0 on success, or negative errno (-EINVAL, -ENODEV, -EPERM).
 * requires:   vmm != NULL && vmm->magic == KIRA_TRAPVMM_MAGIC
 * ensures:    returns 0 and updates active_profile/gpu_path iff tier permits;
 *             otherwise leaves *vmm unchanged and returns -errno
 * terminates: O(1)
 * effects:    updates vmm->active_profile and vmm->gpu_path on success
 */
int kira_trapvmm_select_profile(kira_trapvmm_t *vmm,
                                kira_trapvmm_profile_t profile);

/*
 * Register a non-overlapping MMIO or PIO trap region [base, base + size).
 * Rejects zero size, uint64_t overflow (-EOVERFLOW), out-of-range PIO ports,
 * legacy 8259/PIT/IDE/VGA PIO ports (-EPERM), overlaps (-EEXIST), and table
 * exhaustion (-ENOSPC).
 * requires:   vmm != NULL && vmm->magic == KIRA_TRAPVMM_MAGIC; space in {MMIO, PIO};
 *             size > 0; valid non-empty RW access_mask; no uint64_t overflow
 * ensures:    returns 0 and inserts non-overlapping, non-legacy-blocked region;
 *             returns -EINVAL/-EOVERFLOW/-EPERM/-EEXIST/-ENOSPC on rejection
 * terminates: O(KIRA_TRAPVMM_MAX_REGIONS)
 * effects:    populates one free slot in vmm->regions and increments region_count
 */
int kira_trapvmm_register_region(kira_trapvmm_t *vmm,
                                 kira_trapvmm_space_t space,
                                 uint64_t base,
                                 uint64_t size,
                                 uint32_t access_mask,
                                 uint32_t device_id);

/*
 * Unregister a previously registered MMIO or PIO trap region by (space, base).
 * Returns 0 on success, -ENOENT if not found, -EINVAL on invalid arguments.
 * requires:   vmm != NULL && vmm->magic == KIRA_TRAPVMM_MAGIC; space in {MMIO, PIO}
 * ensures:    returns 0 and clears matching active region; -ENOENT if absent
 * terminates: O(KIRA_TRAPVMM_MAX_REGIONS)
 * effects:    zeros matching vmm->regions[i] and decrements vmm->region_count
 */
int kira_trapvmm_unregister_region(kira_trapvmm_t *vmm,
                                   kira_trapvmm_space_t space,
                                   uint64_t base);

/*
 * Allowlist a non-privileged MSR index with explicit read/write permissions.
 * Security-sensitive host MSRs (EFER, LSTAR, SYSENTER, VMX, FEATURE_CONTROL)
 * are unconditionally rejected with -EPERM.
 * requires:   vmm != NULL && vmm->magic == KIRA_TRAPVMM_MAGIC;
 *             non-empty access_mask subset of KIRA_TRAPVMM_ACCESS_RW
 * ensures:    unconditionally rejects privileged MSRs with -EPERM; otherwise
 *             updates existing rule or inserts into vmm->msr_allowlist
 * terminates: O(KIRA_TRAPVMM_MAX_MSR_ALLOW)
 * effects:    mutates vmm->msr_allowlist and vmm->msr_allow_count on success
 */
int kira_trapvmm_allow_msr(kira_trapvmm_t *vmm,
                           uint32_t msr_index,
                           uint32_t access_mask);

/*
 * Dispatch a VM-exit trap deterministically against the allowlisted regions,
 * MSR table, in-kernel irqchip fastpath, and PV hypercall policy.
 * Unmapped or privileged traps fail closed with -EPERM.
 * Returns 0 if handled/coalesced, or negative errno on rejection/error.
 * requires:   vmm != NULL && vmm->magic == KIRA_TRAPVMM_MAGIC;
 *             vmexit != NULL; out_res != NULL
 * ensures:    initializes *out_res fail-closed (REJECT_FAULT, -EINVAL); returns 0
 *             iff exit is handled/coalesced/fastpath, else negative errno
 * terminates: O(max(KIRA_TRAPVMM_MAX_REGIONS, KIRA_TRAPVMM_MAX_MSR_ALLOW))
 * effects:    mutates *out_res, vmm->stats, and vmm->coalesce_pending
 */
int kira_trapvmm_dispatch_exit(kira_trapvmm_t *vmm,
                               const kira_trapvmm_exit_t *vmexit,
                               kira_trapvmm_dispatch_result_t *out_res);

/*
 * Flush any batched/coalesced doorbell exits and return the number of flushed
 * entries (or negative errno on invalid context).
 * requires:   vmm != NULL && vmm->magic == KIRA_TRAPVMM_MAGIC; out_flushed may be NULL
 * ensures:    vmm->coalesce_pending == 0 on return 0; *out_flushed receives prior
 *             pending count if non-NULL; -EINVAL if context invalid
 * terminates: O(1)
 * effects:    clears vmm->coalesce_pending, increments coalesced_flushes if > 0
 */
int kira_trapvmm_flush_coalesced(kira_trapvmm_t *vmm, uint32_t *out_flushed);

/*
 * Self-contained unit test suite for Kira-TrapVMM; returns 0 on PASS.
 * requires:   true
 * ensures:    returns 0 iff all Tier 1/Tier 2 policy and trap-dispatch checks pass
 * terminates: O(1)
 * effects:    stack-local test state only
 */
int kira_trapvmm_selftest(void);

/*
 * 0-float INT8 LSM/seccomp syscall anomaly scorer (returns [0, 127], fail-closed 127).
 * requires:   true (any uint32_t inputs and bool seccomp_active)
 * ensures:    returns 0-float INT8 anomaly score in [0, 127] (127 fail-closed)
 * terminates: O(1) (bounded 8-iteration bit-count loop)
 * effects:    none (pure integer function, 0 float, 0 .bss)
 */
int8_t kira_mvm_syscall_anomaly_score_i8(uint32_t syscall_nr,
                                             uint32_t unknown_streak,
                                             uint32_t arg_anomaly_bits,
                                             bool seccomp_active);

/*
 * Self-test suite for 0-float INT8 LSM/seccomp anomaly scoring; returns 0 on PASS.
 * requires:   true
 * ensures:    returns 0 iff all seccomp/LSM anomaly scorer checks pass
 * terminates: O(1)
 * effects:    none (pure)
 */
int kira_seccomp_anomaly_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CROS_MVM_H */
