#include "kira_gpu_ioctl.h"

#include <string.h>

/*
 * Contract: kira_gpu_ioctl_module
 *   requires:   non-NULL GPU filter/policy/decoded pointers and valid _IOC command word.
 *   ensures:    fail-closed IOCTL allowlisting with size, direction, and pointer-wrap checks.
 *   terminates: bounded linear scan of static ROM allowlist.
 *   effects:    updates filter allow/deny counters and decoded output struct only.
 */

/* Allowlist rule flags */
#define GPU_F_NONE    0x00u
#define GPU_F_PRIV    0x01u /* Requires privileged_master (modeset/master) */
#define GPU_F_DEBUG   0x02u /* Profiling/debug IOCTL (blocked unless debug_mode) */
#define GPU_F_VIRTIO  0x04u /* Valid only on KIRA_GPU_NODE_VIRTIO_GPU */

typedef struct {
    uint8_t  type;
    uint8_t  nr;
    uint8_t  dir;
    uint8_t  flags;
    uint16_t min_size;
    uint16_t max_size;
} gpu_ioc_rule_t;

/*
 * Static ROM allowlist (0 B BSS) covering safe DRM render-node, VirtIO-GPU,
 * and Qualcomm KGSL IOCTLs per Android 16 QPR2 production hardening.
 */
static const gpu_ioc_rule_t k_gpu_rules[] = {
    /* Core DRM render-node safe IOCTLs ('d' = 0x64) */
    { KIRA_GPU_IOC_TYPE_DRM, 0x00u, KIRA_IOC_RW,    GPU_F_NONE,   16u, 128u }, /* VERSION */
    { KIRA_GPU_IOC_TYPE_DRM, 0x09u, KIRA_IOC_WRITE, GPU_F_NONE,    8u,  16u }, /* GEM_CLOSE */
    { KIRA_GPU_IOC_TYPE_DRM, 0x0Cu, KIRA_IOC_RW,    GPU_F_NONE,   16u,  16u }, /* GET_CAP */
    { KIRA_GPU_IOC_TYPE_DRM, 0x2Du, KIRA_IOC_RW,    GPU_F_NONE,   12u,  16u }, /* PRIME_HANDLE_TO_FD */
    { KIRA_GPU_IOC_TYPE_DRM, 0x2Eu, KIRA_IOC_RW,    GPU_F_NONE,   12u,  16u }, /* PRIME_FD_TO_HANDLE */
    { KIRA_GPU_IOC_TYPE_DRM, 0xBFu, KIRA_IOC_RW,    GPU_F_NONE,    8u,  16u }, /* SYNCOBJ_CREATE */
    { KIRA_GPU_IOC_TYPE_DRM, 0xC0u, KIRA_IOC_WRITE, GPU_F_NONE,    8u,  16u }, /* SYNCOBJ_DESTROY */
    { KIRA_GPU_IOC_TYPE_DRM, 0xC1u, KIRA_IOC_RW,    GPU_F_NONE,   16u,  24u }, /* SYNCOBJ_HANDLE_TO_FD */
    { KIRA_GPU_IOC_TYPE_DRM, 0xC2u, KIRA_IOC_RW,    GPU_F_NONE,   16u,  24u }, /* SYNCOBJ_FD_TO_HANDLE */
    { KIRA_GPU_IOC_TYPE_DRM, 0xC3u, KIRA_IOC_RW,    GPU_F_NONE,   32u,  64u }, /* SYNCOBJ_WAIT */
    { KIRA_GPU_IOC_TYPE_DRM, 0xC4u, KIRA_IOC_RW,    GPU_F_NONE,   16u,  24u }, /* SYNCOBJ_RESET */
    { KIRA_GPU_IOC_TYPE_DRM, 0xC5u, KIRA_IOC_RW,    GPU_F_NONE,   16u,  24u }, /* SYNCOBJ_SIGNAL */
    { KIRA_GPU_IOC_TYPE_DRM, 0xCAu, KIRA_IOC_RW,    GPU_F_NONE,   40u,  64u }, /* SYNCOBJ_TIMELINE_WAIT */
    { KIRA_GPU_IOC_TYPE_DRM, 0xCBu, KIRA_IOC_RW,    GPU_F_NONE,   24u,  40u }, /* SYNCOBJ_QUERY */
    { KIRA_GPU_IOC_TYPE_DRM, 0xCCu, KIRA_IOC_RW,    GPU_F_NONE,   32u,  48u }, /* SYNCOBJ_TRANSFER */
    { KIRA_GPU_IOC_TYPE_DRM, 0xCDu, KIRA_IOC_RW,    GPU_F_NONE,   24u,  40u }, /* SYNCOBJ_TIMELINE_SIGNAL */

    /* Privileged DRM Master / Modesetting (blocked for unprivileged capsules) */
    { KIRA_GPU_IOC_TYPE_DRM, 0x1Eu, KIRA_IOC_NONE,  GPU_F_PRIV,    0u,   0u }, /* SET_MASTER */
    { KIRA_GPU_IOC_TYPE_DRM, 0x1Fu, KIRA_IOC_NONE,  GPU_F_PRIV,    0u,   0u }, /* DROP_MASTER */
    { KIRA_GPU_IOC_TYPE_DRM, 0x0Du, KIRA_IOC_WRITE, GPU_F_PRIV,   16u,  16u }, /* SET_CLIENT_CAP */
    { KIRA_GPU_IOC_TYPE_DRM, 0xA0u, KIRA_IOC_RW,    GPU_F_PRIV,   64u, 128u }, /* MODE_GETRESOURCES */
    { KIRA_GPU_IOC_TYPE_DRM, 0xA2u, KIRA_IOC_RW,    GPU_F_PRIV,   80u, 160u }, /* MODE_SETCRTC */
    { KIRA_GPU_IOC_TYPE_DRM, 0xB0u, KIRA_IOC_RW,    GPU_F_PRIV,   24u,  48u }, /* MODE_PAGE_FLIP */
    { KIRA_GPU_IOC_TYPE_DRM, 0xBCu, KIRA_IOC_RW,    GPU_F_PRIV,   48u,  80u }, /* MODE_ATOMIC */
    { KIRA_GPU_IOC_TYPE_DRM, 0xC6u, KIRA_IOC_RW,    GPU_F_PRIV,   24u,  48u }, /* MODE_CREATE_LEASE */

    /* VirtIO-GPU DRM command-specific IOCTLs (0x40..0x4A) */
    { KIRA_GPU_IOC_TYPE_DRM, 0x40u, KIRA_IOC_RW,    GPU_F_VIRTIO, 16u,  24u }, /* VIRTGPU_MAP */
    { KIRA_GPU_IOC_TYPE_DRM, 0x41u, KIRA_IOC_WRITE, GPU_F_VIRTIO, 48u,  96u }, /* VIRTGPU_EXECBUFFER */
    { KIRA_GPU_IOC_TYPE_DRM, 0x42u, KIRA_IOC_RW,    GPU_F_VIRTIO, 16u,  16u }, /* VIRTGPU_GETPARAM */
    { KIRA_GPU_IOC_TYPE_DRM, 0x43u, KIRA_IOC_RW,    GPU_F_VIRTIO, 56u,  80u }, /* VIRTGPU_RESOURCE_CREATE */
    { KIRA_GPU_IOC_TYPE_DRM, 0x44u, KIRA_IOC_RW,    GPU_F_VIRTIO, 16u,  32u }, /* VIRTGPU_RESOURCE_INFO */
    { KIRA_GPU_IOC_TYPE_DRM, 0x45u, KIRA_IOC_RW,    GPU_F_VIRTIO, 32u,  48u }, /* VIRTGPU_TRANSFER_FROM_HOST */
    { KIRA_GPU_IOC_TYPE_DRM, 0x46u, KIRA_IOC_RW,    GPU_F_VIRTIO, 32u,  48u }, /* VIRTGPU_TRANSFER_TO_HOST */
    { KIRA_GPU_IOC_TYPE_DRM, 0x47u, KIRA_IOC_RW,    GPU_F_VIRTIO,  8u,  16u }, /* VIRTGPU_WAIT */
    { KIRA_GPU_IOC_TYPE_DRM, 0x48u, KIRA_IOC_RW,    GPU_F_VIRTIO, 24u,  32u }, /* VIRTGPU_GET_CAPS */
    { KIRA_GPU_IOC_TYPE_DRM, 0x49u, KIRA_IOC_RW,    GPU_F_VIRTIO, 48u,  72u }, /* VIRTGPU_RESOURCE_CREATE_BLOB */
    { KIRA_GPU_IOC_TYPE_DRM, 0x4Au, KIRA_IOC_RW,    GPU_F_VIRTIO, 16u,  32u }, /* VIRTGPU_CONTEXT_INIT */

    /* Qualcomm Adreno KGSL render-node IOCTLs (type 0x09) */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x02u, KIRA_IOC_RW,    GPU_F_NONE,  16u,  32u }, /* DEVICE_GETPROPERTY */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x13u, KIRA_IOC_RW,    GPU_F_NONE,   8u,  16u }, /* DRAWCTXT_CREATE */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x14u, KIRA_IOC_WRITE, GPU_F_NONE,   4u,   8u }, /* DRAWCTXT_DESTROY */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x2Fu, KIRA_IOC_RW,    GPU_F_NONE,  32u,  64u }, /* GPUMEM_ALLOC_ID */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x30u, KIRA_IOC_RW,    GPU_F_NONE,   4u,   8u }, /* GPUMEM_FREE_ID */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x34u, KIRA_IOC_RW,    GPU_F_NONE,  32u,  64u }, /* GPUOBJ_ALLOC */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x35u, KIRA_IOC_WRITE, GPU_F_NONE,  24u,  48u }, /* GPUOBJ_FREE */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x36u, KIRA_IOC_RW,    GPU_F_NONE,  32u,  64u }, /* GPUOBJ_INFO */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x37u, KIRA_IOC_RW,    GPU_F_NONE,  32u,  64u }, /* GPUOBJ_IMPORT */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x3Du, KIRA_IOC_RW,    GPU_F_NONE,  48u, 128u }, /* GPU_COMMAND */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x45u, KIRA_IOC_RW,    GPU_F_NONE,  32u,  96u }, /* GPU_AUX_COMMAND */

    /* KGSL profiling/perfcounter IOCTLs (Android 16 QPR2: debug-mode only) */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x38u, KIRA_IOC_WRITE, GPU_F_DEBUG, 16u,  32u }, /* PERFCOUNTER_GET */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x39u, KIRA_IOC_WRITE, GPU_F_DEBUG, 16u,  32u }, /* PERFCOUNTER_PUT */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x3Au, KIRA_IOC_RW,    GPU_F_DEBUG, 16u,  32u }, /* PERFCOUNTER_QUERY */
    { KIRA_GPU_IOC_TYPE_KGSL, 0x3Bu, KIRA_IOC_RW,    GPU_F_DEBUG, 16u,  32u }  /* PERFCOUNTER_READ */
};

static uint32_t sat_inc(uint32_t v) {
    return (v < UINT32_MAX) ? (v + 1u) : UINT32_MAX;
}

static kira_gpu_verdict_t record_deny(kira_gpu_filter_t *f,
                                      kira_gpu_verdict_t v,
                                      uint32_t *bucket) {
    f->denied_count = sat_inc(f->denied_count);
    if (bucket) *bucket = sat_inc(*bucket);
    return v;
}

static bool is_drm_privileged_range(uint8_t nr) {
    /* DRM master/auth (0x02, 0x11, 0x1E, 0x1F) and KMS modesetting (0xA0..0xBE) */
    return nr == 0x02u || nr == 0x11u || nr == 0x1Eu || nr == 0x1Fu ||
           (nr >= 0xA0u && nr <= 0xBEu);
}

static bool is_deprecated_or_debug_nr(uint8_t type, uint8_t nr) {
    if (type == KIRA_GPU_IOC_TYPE_DRM) {
        /* Legacy GEM_FLINK (0x0A), GEM_OPEN (0x0B), ADD_MAP (0x14), ADD_BUFS (0x15) */
        return nr == 0x0Au || nr == 0x0Bu || nr == 0x14u || nr == 0x15u;
    }
    if (type == KIRA_GPU_IOC_TYPE_KGSL) {
        /* Deprecated WAITTIMESTAMP (0x06) */
        return nr == 0x06u;
    }
    return false;
}

/*
 * Contract: kira_gpu_policy_default
 *   requires:   pol may be NULL (no-op); otherwise writable.
 *   ensures:    populates *pol with fail-closed unprivileged defaults for node.
 *   terminates: O(1).
 *   effects:    writes *pol.
 */
void kira_gpu_policy_default(kira_gpu_policy_t *pol, kira_gpu_node_t node) {
    if (!pol) return;
    pol->node_type         = node;
    pol->privileged_master = false;
    pol->debug_mode        = false;
    pol->max_payload_bytes = KIRA_GPU_DEFAULT_MAX_PAYLOAD;
}

/*
 * Contract: kira_gpu_filter_init
 *   requires:   f != NULL; pol may be NULL (defaults to DRM render node).
 *   ensures:    validates node_type and max_payload_bytes <= KIRA_IOC_SIZEMASK,
 *               zeros *f, and stores active policy.
 *   terminates: O(1).
 *   effects:    writes *f.
 */
int kira_gpu_filter_init(kira_gpu_filter_t *f, const kira_gpu_policy_t *pol) {
    kira_gpu_policy_t local;
    if (!f) return KIRA_GPU_DENY_ARG;
    if (pol) {
        if (pol->node_type != KIRA_GPU_NODE_DRM_RENDER &&
            pol->node_type != KIRA_GPU_NODE_VIRTIO_GPU &&
            pol->node_type != KIRA_GPU_NODE_KGSL) {
            return KIRA_GPU_DENY_ARG;
        }
        local = *pol;
        if (local.max_payload_bytes == 0u) {
            local.max_payload_bytes = KIRA_GPU_DEFAULT_MAX_PAYLOAD;
        }
        if (local.max_payload_bytes > KIRA_IOC_SIZEMASK) {
            return KIRA_GPU_DENY_ARG;
        }
    } else {
        kira_gpu_policy_default(&local, KIRA_GPU_NODE_DRM_RENDER);
    }
    memset(f, 0, sizeof(*f));
    f->policy = local;
    return KIRA_GPU_ALLOW;
}

/*
 * Contract: kira_gpu_ioctl_decode
 *   requires:   out != NULL.
 *   ensures:    extracts dir, type, nr, and size bitfields from _IOC command word.
 *   terminates: O(1).
 *   effects:    writes *out.
 */
int kira_gpu_ioctl_decode(uint32_t cmd, kira_gpu_ioc_decoded_t *out) {
    if (!out) return KIRA_GPU_DENY_ARG;
    out->dir  = (uint8_t)KIRA_IOC_DIR(cmd);
    out->type = (uint8_t)KIRA_IOC_TYPE(cmd);
    out->nr   = (uint8_t)KIRA_IOC_NR(cmd);
    out->size = (uint16_t)KIRA_IOC_SIZE(cmd);
    return KIRA_GPU_ALLOW;
}

/*
 * Contract: kira_gpu_ioctl_check
 *   requires:   f != NULL.
 *   ensures:    enforces dir/size invariants, max_payload_bytes, user pointer wrap
 *               bounds, node-type magic, and ROM allowlist fail-closed.
 *   terminates: O(ARRAY_SIZE(k_gpu_rules)).
 *   effects:    increments saturating allow/deny counters in *f.
 */
kira_gpu_verdict_t kira_gpu_ioctl_check(kira_gpu_filter_t *f,
                                        uint32_t cmd,
                                        uint64_t arg_ptr) {
    if (!f) return KIRA_GPU_DENY_ARG;

    kira_gpu_ioc_decoded_t d;
    (void)kira_gpu_ioctl_decode(cmd, &d);

    /* 1. Validate _IOC direction/size bitfield invariants. */
    if ((d.dir == KIRA_IOC_NONE && d.size != 0u) ||
        (d.dir != KIRA_IOC_NONE && d.size == 0u)) {
        return record_deny(f, KIRA_GPU_DENY_MALFORMED_IOC, &f->denied_malformed);
    }

    /* 2. Reject oversized payloads before touching allowlist. */
    uint16_t max_sz = f->policy.max_payload_bytes;
    if (max_sz == 0u) max_sz = KIRA_GPU_DEFAULT_MAX_PAYLOAD;
    if (d.size > max_sz) {
        return record_deny(f, KIRA_GPU_DENY_OVERSIZED_PAYLOAD, &f->denied_malformed);
    }

    /* 3. Validate user payload pointer & check address-space wrap-around. */
    if (d.dir != KIRA_IOC_NONE) {
        if (arg_ptr < KIRA_GPU_MIN_USER_ADDR ||
            arg_ptr >= KIRA_GPU_MAX_USER_ADDR ||
            (uint64_t)d.size > (KIRA_GPU_MAX_USER_ADDR - arg_ptr)) {
            return record_deny(f, KIRA_GPU_DENY_BAD_POINTER, &f->denied_pointer);
        }
    } else if (arg_ptr != 0u) {
        return record_deny(f, KIRA_GPU_DENY_BAD_POINTER, &f->denied_pointer);
    }

    /* 4. Enforce driver-node IOCTL type magic match (fail-closed). */
    bool type_ok = false;
    if (f->policy.node_type == KIRA_GPU_NODE_KGSL) {
        type_ok = (d.type == KIRA_GPU_IOC_TYPE_KGSL);
    } else if (f->policy.node_type == KIRA_GPU_NODE_DRM_RENDER ||
               f->policy.node_type == KIRA_GPU_NODE_VIRTIO_GPU) {
        type_ok = (d.type == KIRA_GPU_IOC_TYPE_DRM);
    } else {
        return record_deny(f, KIRA_GPU_DENY_ARG, &f->denied_malformed);
    }
    if (!type_ok) {
        return record_deny(f, KIRA_GPU_DENY_UNKNOWN_VENDOR, &f->denied_vendor);
    }

    /* 5. Explicit deny for deprecated/insecure legacy IOCTLs. */
    if (is_deprecated_or_debug_nr(d.type, d.nr)) {
        return record_deny(f, KIRA_GPU_DENY_DEBUG_DEPRECATED, &f->denied_vendor);
    }

    /* 6. Lookup exact rule in static ROM allowlist. */
    for (size_t i = 0u; i < sizeof(k_gpu_rules) / sizeof(k_gpu_rules[0]); i++) {
        const gpu_ioc_rule_t *r = &k_gpu_rules[i];
        if (r->type != d.type || r->nr != d.nr) continue;

        if ((r->flags & GPU_F_VIRTIO) &&
            f->policy.node_type != KIRA_GPU_NODE_VIRTIO_GPU) {
            return record_deny(f, KIRA_GPU_DENY_UNKNOWN_VENDOR, &f->denied_vendor);
        }
        if (r->dir != d.dir) {
            return record_deny(f, KIRA_GPU_DENY_MALFORMED_IOC, &f->denied_malformed);
        }
        if (d.size < r->min_size || d.size > r->max_size) {
            return record_deny(f, KIRA_GPU_DENY_OVERSIZED_PAYLOAD, &f->denied_malformed);
        }
        if ((r->flags & GPU_F_PRIV) && !f->policy.privileged_master) {
            return record_deny(f, KIRA_GPU_DENY_PRIVILEGED, &f->denied_privileged);
        }
        if ((r->flags & GPU_F_DEBUG) && !f->policy.debug_mode) {
            return record_deny(f, KIRA_GPU_DENY_DEBUG_DEPRECATED, &f->denied_privileged);
        }
        f->allowed_count = sat_inc(f->allowed_count);
        return KIRA_GPU_ALLOW;
    }

    /* 7. Catch any unmapped DRM privileged/modeset command explicitly. */
    if (d.type == KIRA_GPU_IOC_TYPE_DRM && is_drm_privileged_range(d.nr) &&
        !f->policy.privileged_master) {
        return record_deny(f, KIRA_GPU_DENY_PRIVILEGED, &f->denied_privileged);
    }

    /* 8. Fail-closed on unknown vendor/driver IOCTLs. */
    return record_deny(f, KIRA_GPU_DENY_UNKNOWN_VENDOR, &f->denied_vendor);
}

/*
 * Contract: kira_gpu_ioctl_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff allow, privileged-deny, malformed-ioc, and unknown-vendor
 *               checks pass against default DRM render-node policy.
 *   terminates: O(1).
 *   effects:    stack-local only (0 B .bss).
 */
int kira_gpu_ioctl_selftest(void) {
    kira_gpu_filter_t f;
    if (kira_gpu_filter_init(&f, NULL) != KIRA_GPU_ALLOW) return -1;

    uint32_t cmd_ver = KIRA_IOC_ENCODE(KIRA_IOC_RW, KIRA_GPU_IOC_TYPE_DRM, 0x00u, 64u);
    if (kira_gpu_ioctl_check(&f, cmd_ver, 0x70000000ULL) != KIRA_GPU_ALLOW) return -1;

    uint32_t cmd_master = KIRA_IOC_ENCODE(KIRA_IOC_NONE, KIRA_GPU_IOC_TYPE_DRM, 0x1Eu, 0u);
    if (kira_gpu_ioctl_check(&f, cmd_master, 0u) != KIRA_GPU_DENY_PRIVILEGED) return -1;

    uint32_t cmd_bad = KIRA_IOC_ENCODE(KIRA_IOC_NONE, KIRA_GPU_IOC_TYPE_DRM, 0x00u, 16u);
    if (kira_gpu_ioctl_check(&f, cmd_bad, 0u) != KIRA_GPU_DENY_MALFORMED_IOC) return -1;

    uint32_t cmd_unk = KIRA_IOC_ENCODE(KIRA_IOC_RW, 0xFEu, 0x01u, 16u);
    if (kira_gpu_ioctl_check(&f, cmd_unk, 0x70000000ULL) != KIRA_GPU_DENY_UNKNOWN_VENDOR)
        return -1;

    return 0;
}
