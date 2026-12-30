#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — Kira-WaydroidART Implementation
 * 16 KiB-Page-Aware Waydroid + Android ART Runtime Guard
 *
 * Pure ISO C11, 0 B static .bss, zero malloc/free, zero libm.
 */

#include "kira_waydroid_art.h"
#include "kira_hugepage.h"

#include <string.h>

/*
 * Contract: kira_waydroid_art_module
 *   requires:   non-NULL ART/16 KiB image descriptor.
 *   ensures:    validates oat/vdex/16 KiB page alignment before Waydroid launch.
 *   terminates: bounded header check.
 *   effects:    writes validation result only.
 */

/* Clean-room ELF64 constants (no <elf.h> dependency) */
#define WART_ELF64_HDR_SIZE    64u
#define WART_ELF64_PHDR_MIN    56u
#define WART_ELF_CLASS_64      2u
#define WART_ELF_DATA_LSB      1u
#define WART_ELF_VER_CURRENT   1u
#define WART_PT_LOAD           1u
#define WART_PT_GNU_RELRO      0x6474E552u

/* Strict-aliasing-safe little-endian readers */
/*
 * Contract: wart_rd16le
 *   requires:   p != NULL with >= 2 readable bytes.
 *   ensures:    returns little-endian uint16_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint16_t wart_rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: wart_rd32le
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    returns little-endian uint32_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t wart_rd32le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: wart_rd64le
 *   requires:   p != NULL with >= 8 readable bytes.
 *   ensures:    returns little-endian uint64_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t wart_rd64le(const uint8_t *p) {
    return (uint64_t)wart_rd32le(p) | ((uint64_t)wart_rd32le(p + 4) << 32);
}

/* Little-endian writers for self-test ELF synthesis */
/*
 * Contract: wart_wr16le
 *   requires:   p != NULL with >= 2 writable bytes.
 *   ensures:    writes v in little-endian order to p[0..1].
 *   terminates: O(1).
 *   effects:    writes p[0..1].
 */
static void wart_wr16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

/*
 * Contract: wart_wr32le
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    writes v in little-endian order to p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void wart_wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Contract: wart_wr64le
 *   requires:   p != NULL with >= 8 writable bytes.
 *   ensures:    writes v in little-endian order to p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void wart_wr64le(uint8_t *p, uint64_t v) {
    wart_wr32le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wart_wr32le(p + 4, (uint32_t)(v >> 32));
}

/*
 * Contract: wart_is_pow2_u64
 *   requires:   none.
 *   ensures:    returns true iff v != 0 and v is a power of two.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool wart_is_pow2_u64(uint64_t v) {
    return v != 0ULL && (v & (v - 1ULL)) == 0ULL;
}

/*
 * Contract: wart_path_is_clean
 *   requires:   path != NULL (NULL returns false).
 *   ensures:    returns true iff path is absolute, NUL-terminated within
 *               KIRA_WART_MAX_PATH_LEN, free of control/backslash/./.. segments.
 *   terminates: O(min(strlen(path), KIRA_WART_MAX_PATH_LEN)).
 *   effects:    writes *out_len on true when non-NULL.
 */
static bool wart_path_is_clean(const char *path, size_t *out_len) {
    if (path == NULL) {
        return false;
    }
    size_t len = 0u;
    while (len < KIRA_WART_MAX_PATH_LEN && path[len] != '\0') {
        unsigned char c = (unsigned char)path[len];
        if (c <= 0x20u || c >= 0x7Fu || c == (unsigned char)'\\') {
            return false;
        }
        if (c == (unsigned char)'/' && len > 0u && path[len - 1u] == '/') {
            return false;
        }
        len++;
    }
    if (len == 0u || len >= KIRA_WART_MAX_PATH_LEN || path[len] != '\0') {
        return false;
    }
    if (path[0] != '/' || path[len - 1u] == '/') {
        return false;
    }
    /* Reject "." or ".." path segments */
    for (size_t i = 0u; i < len; ++i) {
        if (path[i] == '.') {
            bool prev_sep = (i == 0u || path[i - 1u] == '/');
            if (prev_sep) {
                if (i + 1u == len || path[i + 1u] == '/') {
                    return false;
                }
                if (path[i + 1u] == '.' &&
                    (i + 2u == len || path[i + 2u] == '/')) {
                    return false;
                }
            }
        }
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

/*
 * Contract: wart_node_matches_under_root
 *   requires:   root != NULL, expected_leaf != NULL, root_len < KIRA_WART_MAX_PATH_LEN.
 *   ensures:    returns true iff node equals "<root>/<expected_leaf>" cleanly.
 *   terminates: O(KIRA_WART_MAX_PATH_LEN).
 *   effects:    none (pure).
 */
static bool wart_node_matches_under_root(const char *root,
                                         size_t root_len,
                                         const char *node,
                                         const char *expected_leaf) {
    if (root == NULL || expected_leaf == NULL || root_len >= KIRA_WART_MAX_PATH_LEN) {
        return false;
    }
    size_t node_len = 0u;
    if (!wart_path_is_clean(node, &node_len)) {
        return false;
    }
    size_t leaf_len = strlen(expected_leaf);
    if (leaf_len >= KIRA_WART_MAX_PATH_LEN || node_len != root_len + 1u + leaf_len) {
        return false;
    }
    if (memcmp(node, root, root_len) != 0) {
        return false;
    }
    if (node[root_len] != '/') {
        return false;
    }
    if (memcmp(node + root_len + 1u, expected_leaf, leaf_len) != 0) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_wart_init
 *   requires:   ctx != NULL, host_ram_mib > 0.
 *   ensures:    initializes *ctx with cgroupv2 slice budgets or returns ERR_BUDGET (< 2048 MiB).
 *   terminates: O(1).
 *   effects:    zeros and initializes *ctx (0 B .bss).
 */
kira_wart_rc_t kira_wart_init(kira_wart_ctx_t *ctx, uint32_t host_ram_mib) {
    if (ctx == NULL || host_ram_mib == 0u) {
        return KIRA_WART_ERR_ARG;
    }

    memset(ctx, 0, sizeof(*ctx));

    if (host_ram_mib < KIRA_WART_MIN_HOST_RAM_MIB) {
        return KIRA_WART_ERR_BUDGET;
    }

    ctx->host_ram_mib = host_ram_mib;
    if (host_ram_mib < 4096u) {
        ctx->slice_mem_high_mib = KIRA_WART_SLICE_2G_HIGH_MIB;
        ctx->slice_mem_max_mib  = KIRA_WART_SLICE_2G_MAX_MIB;
    } else if (host_ram_mib < 8192u) {
        ctx->slice_mem_high_mib = KIRA_WART_SLICE_4G_HIGH_MIB;
        ctx->slice_mem_max_mib  = KIRA_WART_SLICE_4G_MAX_MIB;
    } else {
        ctx->slice_mem_high_mib = KIRA_WART_SLICE_8G_HIGH_MIB;
        ctx->slice_mem_max_mib  = KIRA_WART_SLICE_8G_MAX_MIB;
    }

    _Static_assert(sizeof(KIRA_WART_SLICE_NAME) <= sizeof(ctx->slice_name),
                   "slice name exceeds ctx->slice_name capacity");
    const size_t slice_len = sizeof(KIRA_WART_SLICE_NAME) - 1u;
    memcpy(ctx->slice_name, KIRA_WART_SLICE_NAME, slice_len);
    ctx->slice_name[slice_len] = '\0';
    ctx->initialized = true;

    return KIRA_WART_OK;
}

/*
 * Contract: kira_wart_verify_binderfs_isolation
 *   requires:   ctx != NULL, ctx->initialized, cfg != NULL.
 *   ensures:    sets ctx->binderfs_isolated iff private mount ns, parent binder-control
 *               unmounted before pivot_root, and binder/hwbinder/vndbinder confined.
 *   terminates: O(KIRA_WART_MAX_PATH_LEN).
 *   effects:    updates ctx->binderfs_isolated.
 */
kira_wart_rc_t kira_wart_verify_binderfs_isolation(
    kira_wart_ctx_t *ctx,
    const kira_wart_binderfs_cfg_t *cfg) {
    if (ctx == NULL || !ctx->initialized || cfg == NULL) {
        return KIRA_WART_ERR_ARG;
    }

    ctx->binderfs_isolated = false;

    /* Parent binder-control MUST be unmounted strictly before pivot_root to close UAF races */
    if (!cfg->parent_control_unmounted || !cfg->unmounted_before_pivot) {
        return KIRA_WART_ERR_BINDER_CTRL_LEAK;
    }

    if (!cfg->private_mount_ns) {
        return KIRA_WART_ERR_BINDER_NODE;
    }

    size_t root_len = 0u;
    if (!wart_path_is_clean(cfg->mount_root, &root_len)) {
        return KIRA_WART_ERR_BINDER_NODE;
    }

    /* Require a private container subdir strictly under /dev/binderfs/ */
    const char prefix[] = "/dev/binderfs/";
    const size_t prefix_len = sizeof(prefix) - 1u;
    if (root_len <= prefix_len || memcmp(cfg->mount_root, prefix, prefix_len) != 0) {
        return KIRA_WART_ERR_BINDER_NODE;
    }

    /* Verify dedicated binder, hwbinder, and vndbinder nodes under mount_root */
    if (!wart_node_matches_under_root(cfg->mount_root, root_len, cfg->binder_node, "binder") ||
        !wart_node_matches_under_root(cfg->mount_root, root_len, cfg->hwbinder_node, "hwbinder") ||
        !wart_node_matches_under_root(cfg->mount_root, root_len, cfg->vndbinder_node, "vndbinder")) {
        return KIRA_WART_ERR_BINDER_NODE;
    }

    ctx->binderfs_isolated = true;
    return KIRA_WART_OK;
}

/*
 * Contract: kira_wart_audit_elf16k
 *   requires:   elf_buf != NULL, elf_len >= WART_ELF64_HDR_SIZE.
 *   ensures:    validates ELF64 LE PT_LOAD 16 KiB alignment/congruence and PT_GNU_RELRO
 *               16 KiB end alignment; updates ctx audit counters if ctx != NULL.
 *   terminates: O(phnum), bounded by KIRA_WART_MAX_PHNUM.
 *   effects:    updates *ctx audit fields and *out_report if non-NULL.
 */
kira_wart_rc_t kira_wart_audit_elf16k(kira_wart_ctx_t *ctx,
                                      const uint8_t *elf_buf,
                                      size_t elf_len,
                                      kira_wart_elf16k_report_t *out_report) {
    kira_wart_elf16k_report_t rep;
    memset(&rep, 0, sizeof(rep));

    if (elf_buf == NULL || elf_len < WART_ELF64_HDR_SIZE) {
        if (ctx != NULL) {
            if (ctx->elf_audits_failed < UINT32_MAX) ctx->elf_audits_failed++;
            ctx->elf16k_audited = false;
        }
        if (out_report != NULL) {
            *out_report = rep;
        }
        return KIRA_WART_ERR_BAD_ELF;
    }

    if (elf_buf[0] != 0x7Fu || elf_buf[1] != (uint8_t)'E' ||
        elf_buf[2] != (uint8_t)'L' || elf_buf[3] != (uint8_t)'F' ||
        elf_buf[4] != WART_ELF_CLASS_64 || elf_buf[5] != WART_ELF_DATA_LSB ||
        elf_buf[6] != WART_ELF_VER_CURRENT) {
        if (ctx != NULL) {
            if (ctx->elf_audits_failed < UINT32_MAX) ctx->elf_audits_failed++;
            ctx->elf16k_audited = false;
        }
        if (out_report != NULL) {
            *out_report = rep;
        }
        return KIRA_WART_ERR_BAD_ELF;
    }

    uint64_t phoff   = wart_rd64le(elf_buf + 32u);
    uint16_t ehsize  = wart_rd16le(elf_buf + 52u);
    uint16_t phentsz = wart_rd16le(elf_buf + 54u);
    uint16_t phnum   = wart_rd16le(elf_buf + 56u);

    if ((ehsize != 0u && ehsize < WART_ELF64_HDR_SIZE) ||
        phentsz < WART_ELF64_PHDR_MIN || phnum == 0u || phnum > KIRA_WART_MAX_PHNUM ||
        phoff < (uint64_t)WART_ELF64_HDR_SIZE || phoff > (uint64_t)elf_len ||
        (uint64_t)phnum * (uint64_t)phentsz > (uint64_t)elf_len - phoff) {
        if (ctx != NULL) {
            if (ctx->elf_audits_failed < UINT32_MAX) ctx->elf_audits_failed++;
            ctx->elf16k_audited = false;
        }
        if (out_report != NULL) {
            *out_report = rep;
        }
        return KIRA_WART_ERR_BAD_ELF;
    }

    rep.pt_load_ok = true;
    rep.relro_ok   = true;

    for (uint16_t i = 0u; i < phnum; ++i) {
        const uint8_t *ph = elf_buf + (size_t)phoff + (size_t)i * (size_t)phentsz;
        uint32_t p_type   = wart_rd32le(ph + 0u);
        uint64_t p_offset = wart_rd64le(ph + 8u);
        uint64_t p_vaddr  = wart_rd64le(ph + 16u);
        uint64_t p_filesz = wart_rd64le(ph + 32u);
        uint64_t p_memsz  = wart_rd64le(ph + 40u);
        uint64_t p_align  = wart_rd64le(ph + 48u);

        if (p_type == WART_PT_LOAD) {
            if (p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz ||
                p_filesz > p_memsz) {
                if (ctx != NULL) {
                    if (ctx->elf_audits_failed < UINT32_MAX) ctx->elf_audits_failed++;
                    ctx->elf16k_audited = false;
                }
                if (out_report != NULL) {
                    *out_report = rep;
                }
                return KIRA_WART_ERR_BAD_ELF;
            }
            if (rep.pt_load_count == 0u || p_align < rep.min_load_align) {
                rep.min_load_align = p_align;
            }
            rep.pt_load_count++;

            if (p_align < (uint64_t)KIRA_WART_PAGE_16K ||
                !wart_is_pow2_u64(p_align) ||
                (p_offset % (uint64_t)KIRA_WART_PAGE_16K) !=
                    (p_vaddr % (uint64_t)KIRA_WART_PAGE_16K)) {
                rep.pt_load_ok = false;
            }
        } else if (p_type == WART_PT_GNU_RELRO) {
            if (rep.has_relro || p_memsz == 0ULL || p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz || p_filesz > p_memsz) {
                if (ctx != NULL) {
                    if (ctx->elf_audits_failed < UINT32_MAX) ctx->elf_audits_failed++;
                    ctx->elf16k_audited = false;
                }
                if (out_report != NULL) {
                    *out_report = rep;
                }
                return KIRA_WART_ERR_BAD_ELF;
            }
            rep.has_relro = true;
            rep.relro_end = p_vaddr + p_memsz;
            if ((rep.relro_end % (uint64_t)KIRA_WART_PAGE_16K) != 0ULL) {
                rep.relro_ok = false;
            }
        }
    }

    if (rep.pt_load_count == 0u) {
        if (ctx != NULL) {
            if (ctx->elf_audits_failed < UINT32_MAX) ctx->elf_audits_failed++;
            ctx->elf16k_audited = false;
        }
        if (out_report != NULL) {
            *out_report = rep;
        }
        return KIRA_WART_ERR_BAD_ELF;
    }

    kira_wart_rc_t rc = KIRA_WART_OK;
    if (!rep.pt_load_ok) {
        rc = KIRA_WART_ERR_ELF_LOAD_ALIGN;
    } else if (rep.has_relro && !rep.relro_ok) {
        rc = KIRA_WART_ERR_ELF_RELRO_ALIGN;
    } else {
        rep.dex2oat_ready = true;
    }

    if (ctx != NULL) {
        if (rc == KIRA_WART_OK) {
            if (ctx->elf_audits_passed < UINT32_MAX) ctx->elf_audits_passed++;
            ctx->elf16k_audited = true;
        } else {
            if (ctx->elf_audits_failed < UINT32_MAX) ctx->elf_audits_failed++;
            ctx->elf16k_audited = false;
        }
    }

    if (out_report != NULL) {
        *out_report = rep;
    }
    return rc;
}

/*
 * Contract: kira_wart_validate_dmabuf
 *   requires:   out != NULL, drm_format != 0, tranches != NULL when tranche_count > 0.
 *   ensures:    selects exact tranche match or recoverable XRGB8888 linear fallback
 *               with disconnect_wayland == false.
 *   terminates: O(tranche_count).
 *   effects:    writes *out and increments ctx->dmabuf_fallbacks on fallback.
 */
kira_wart_rc_t kira_wart_validate_dmabuf(
    kira_wart_ctx_t *ctx,
    const kira_wart_dmabuf_tranche_t *tranches,
    size_t tranche_count,
    uint32_t drm_format,
    uint64_t modifier,
    kira_wart_dmabuf_decision_t *out) {
    if (out == NULL || drm_format == 0u || (tranches == NULL && tranche_count > 0u)) {
        return KIRA_WART_ERR_ARG;
    }

    memset(out, 0, sizeof(*out));

    for (size_t i = 0u; i < tranche_count; ++i) {
        if (tranches[i].drm_format == drm_format &&
            tranches[i].modifier == modifier) {
            out->resolved_format      = drm_format;
            out->resolved_modifier    = modifier;
            out->exact_match          = true;
            out->used_linear_fallback = false;
            out->disconnect_wayland   = false;
            return KIRA_WART_OK;
        }
    }

    /* Recoverable linear XRGB8888 fallback instead of Wayland protocol disconnect */
    out->resolved_format      = KIRA_WART_DRM_FMT_XRGB8888;
    out->resolved_modifier    = KIRA_WART_DRM_MOD_LINEAR;
    out->exact_match          = false;
    out->used_linear_fallback = true;
    out->disconnect_wayland   = false;

    if (ctx != NULL) {
        if (ctx->dmabuf_fallbacks < UINT32_MAX) ctx->dmabuf_fallbacks++;
    }

    return KIRA_WART_FALLBACK_LINEAR;
}

/*
 * Contract: kira_wart_should_freeze
 *   requires:   none.
 *   ensures:    returns true iff idle_ms >= KIRA_WART_FREEZE_IDLE_MS or ai_inference_active.
 *   terminates: O(1).
 *   effects:    updates ctx->frozen if ctx != NULL.
 */
bool kira_wart_should_freeze(kira_wart_ctx_t *ctx,
                             uint64_t idle_ms,
                             bool ai_inference_active) {
    bool freeze = (idle_ms >= (uint64_t)KIRA_WART_FREEZE_IDLE_MS) || ai_inference_active;
    if (ctx != NULL) {
        ctx->frozen = freeze;
    }
    return freeze;
}

/* Helper: construct a minimal ELF64 image with 2 PT_LOAD + 1 PT_GNU_RELRO */
/*
 * Contract: wart_score_launch_anomaly_i8
 *   requires:   none (NULL or uninitialized ctx fails closed with 127).
 *   ensures:    returns 0-float INT8 Waydroid/ART launch anomaly score in [0, 127].
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
static int8_t wart_score_launch_anomaly_i8(const kira_wart_ctx_t *ctx,
                                           const kira_wart_elf16k_report_t *rep) {
    if (ctx == NULL || !ctx->initialized) {
        return 127;
    }
    int32_t score = 0;
    if (!ctx->binderfs_isolated) {
        score += 48;
    }
    if (rep != NULL) {
        if (!rep->pt_load_ok) {
            score += 32;
        }
        if (rep->has_relro && !rep->relro_ok) {
            score += 32;
        }
    }
    if (ctx->dmabuf_fallbacks > 4u) {
        score += 16;
    }
    if (ctx->elf_audits_failed > 0u) {
        score += 24;
    }
    if (score < 0) {
        score = 0;
    } else if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: wart_build_test_elf
 *   requires:   buf != NULL with >= 256 writable bytes.
 *   ensures:    synthesizes ELF64 LE test image with 2 PT_LOAD + 1 PT_GNU_RELRO.
 *   terminates: O(1).
 *   effects:    writes buf[0..255].
 */
static void wart_build_test_elf(uint8_t buf[256],
                                uint64_t load_align,
                                uint64_t relro_vaddr,
                                uint64_t relro_memsz) {
    memset(buf, 0, 256u);
    buf[0] = 0x7Fu;
    buf[1] = (uint8_t)'E';
    buf[2] = (uint8_t)'L';
    buf[3] = (uint8_t)'F';
    buf[4] = WART_ELF_CLASS_64;
    buf[5] = WART_ELF_DATA_LSB;
    buf[6] = WART_ELF_VER_CURRENT;
    wart_wr64le(buf + 32u, 64ULL);
    wart_wr16le(buf + 54u, 56u);
    wart_wr16le(buf + 56u, 3u);

    /* PHDR 0: RX PT_LOAD */
    uint8_t *ph0 = buf + 64u;
    wart_wr32le(ph0 + 0u,  WART_PT_LOAD);
    wart_wr32le(ph0 + 4u,  5u);
    wart_wr64le(ph0 + 8u,  0ULL);
    wart_wr64le(ph0 + 16u, 0ULL);
    wart_wr64le(ph0 + 32u, 0x4000ULL);
    wart_wr64le(ph0 + 40u, 0x4000ULL);
    wart_wr64le(ph0 + 48u, load_align);

    /* PHDR 1: RW PT_LOAD */
    uint8_t *ph1 = buf + 120u;
    wart_wr32le(ph1 + 0u,  WART_PT_LOAD);
    wart_wr32le(ph1 + 4u,  6u);
    wart_wr64le(ph1 + 8u,  0x4000ULL);
    wart_wr64le(ph1 + 16u, 0x8000ULL);
    wart_wr64le(ph1 + 32u, 0x6000ULL);
    wart_wr64le(ph1 + 40u, 0x8000ULL);
    wart_wr64le(ph1 + 48u, load_align);

    /* PHDR 2: PT_GNU_RELRO */
    uint8_t *ph2 = buf + 176u;
    wart_wr32le(ph2 + 0u,  WART_PT_GNU_RELRO);
    wart_wr32le(ph2 + 4u,  4u);
    wart_wr64le(ph2 + 8u,  0x4000ULL);
    wart_wr64le(ph2 + 16u, relro_vaddr);
    wart_wr64le(ph2 + 32u, relro_memsz);
    wart_wr64le(ph2 + 40u, relro_memsz);
    wart_wr64le(ph2 + 48u, 1ULL);
}

/*
 * Contract: kira_wart_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff RAM budget, binderfs, ELF 16 KiB, dmabuf, freeze,
 *               2 MiB HugePage (>4 MiB), and 0-float INT8 guard checks pass.
 *   terminates: O(1).
 *   effects:    temporary stack and hugepage allocations freed before return (0 B .bss).
 */
int kira_wart_selftest(void) {
    kira_wart_ctx_t ctx;

    /* 1. Host RAM budget tiers */
    if (kira_wart_init(&ctx, 1024u) != KIRA_WART_ERR_BUDGET) {
        return -1;
    }
    if (kira_wart_init(&ctx, 2048u) != KIRA_WART_OK ||
        ctx.slice_mem_high_mib != 896u ||
        ctx.slice_mem_max_mib != 1024u ||
        strcmp(ctx.slice_name, "kira-android.slice") != 0) {
        return -2;
    }
    if (kira_wart_init(&ctx, 4096u) != KIRA_WART_OK ||
        ctx.slice_mem_high_mib != 1792u ||
        ctx.slice_mem_max_mib != 2048u) {
        return -3;
    }

    /* 2. binderfs isolation & binder-control pre-pivot_root unmount */
    kira_wart_binderfs_cfg_t bcfg = {
        .mount_root               = "/dev/binderfs/waydroid",
        .binder_node              = "/dev/binderfs/waydroid/binder",
        .hwbinder_node            = "/dev/binderfs/waydroid/hwbinder",
        .vndbinder_node           = "/dev/binderfs/waydroid/vndbinder",
        .private_mount_ns         = true,
        .parent_control_unmounted = true,
        .unmounted_before_pivot   = true
    };
    if (kira_wart_verify_binderfs_isolation(&ctx, &bcfg) != KIRA_WART_OK ||
        !ctx.binderfs_isolated) {
        return -4;
    }

    bcfg.unmounted_before_pivot = false;
    if (kira_wart_verify_binderfs_isolation(&ctx, &bcfg) != KIRA_WART_ERR_BINDER_CTRL_LEAK ||
        ctx.binderfs_isolated) {
        return -5;
    }
    bcfg.unmounted_before_pivot = true;

    bcfg.binder_node = "/dev/binderfs/waydroid/../binder";
    if (kira_wart_verify_binderfs_isolation(&ctx, &bcfg) != KIRA_WART_ERR_BINDER_NODE) {
        return -6;
    }
    bcfg.binder_node = "/dev/binderfs/waydroid/binder";
    if (kira_wart_verify_binderfs_isolation(&ctx, &bcfg) != KIRA_WART_OK) {
        return -7;
    }

    /* 3. ELF64 16 KiB pre-dex2oat audit */
    uint8_t elf[256];
    kira_wart_elf16k_report_t rep;

    wart_build_test_elf(elf, (uint64_t)KIRA_WART_PAGE_16K, 0x8000ULL, 0x4000ULL);
    if (kira_wart_audit_elf16k(&ctx, elf, sizeof(elf), &rep) != KIRA_WART_OK ||
        !rep.dex2oat_ready || rep.pt_load_count != 2u || rep.relro_end != 0xC000ULL) {
        return -8;
    }

    wart_build_test_elf(elf, 4096ULL, 0x8000ULL, 0x4000ULL);
    if (kira_wart_audit_elf16k(&ctx, elf, sizeof(elf), &rep) != KIRA_WART_ERR_ELF_LOAD_ALIGN ||
        rep.dex2oat_ready) {
        return -9;
    }

    wart_build_test_elf(elf, (uint64_t)KIRA_WART_PAGE_16K, 0x8000ULL, 0x1000ULL);
    if (kira_wart_audit_elf16k(&ctx, elf, sizeof(elf), &rep) != KIRA_WART_ERR_ELF_RELRO_ALIGN ||
        rep.dex2oat_ready) {
        return -10;
    }

    /* 4. dmabuf tranche validation & recoverable linear XRGB8888 fallback */
    const kira_wart_dmabuf_tranche_t tranches[2] = {
        { 0x34325241u, 0x0100000000000001ULL, 1u },
        { KIRA_WART_DRM_FMT_XRGB8888, KIRA_WART_DRM_MOD_LINEAR, 1u }
    };
    kira_wart_dmabuf_decision_t dec;

    if (kira_wart_validate_dmabuf(&ctx, tranches, 2u,
                                  0x34325241u, 0x0100000000000001ULL, &dec) != KIRA_WART_OK ||
        !dec.exact_match || dec.used_linear_fallback || dec.disconnect_wayland) {
        return -11;
    }

    if (kira_wart_validate_dmabuf(&ctx, tranches, 2u,
                                  0x34325241u, 0x0200000000000009ULL, &dec) !=
            KIRA_WART_FALLBACK_LINEAR ||
        dec.exact_match || !dec.used_linear_fallback || dec.disconnect_wayland ||
        dec.resolved_format != KIRA_WART_DRM_FMT_XRGB8888 ||
        dec.resolved_modifier != KIRA_WART_DRM_MOD_LINEAR ||
        ctx.dmabuf_fallbacks != 1u) {
        return -12;
    }

    /* 5. cgroup.freeze policy */
    if (kira_wart_should_freeze(&ctx, 14999ULL, false) || ctx.frozen) {
        return -13;
    }
    if (!kira_wart_should_freeze(&ctx, 15000ULL, false) || !ctx.frozen) {
        return -14;
    }
    if (!kira_wart_should_freeze(&ctx, 0ULL, true) || !ctx.frozen) {
        return -15;
    }

    bcfg.binder_node = "/dev/binderfs/waydroid/bin der";
    if (kira_wart_verify_binderfs_isolation(&ctx, &bcfg) != KIRA_WART_ERR_BINDER_NODE) {
        return -16;
    }

    wart_build_test_elf(elf, (uint64_t)KIRA_WART_PAGE_16K, 0x8000ULL, 0x4000ULL);
    wart_wr64le(elf + 32u, 16ULL);
    if (kira_wart_audit_elf16k(&ctx, elf, sizeof(elf), &rep) != KIRA_WART_ERR_BAD_ELF) {
        return -17;
    }

    /* 6. > 4 MiB (6 MiB) 2 MiB MADV_HUGEPAGE arena + 0-float INT8 anomaly guard */
    const size_t huge_bytes = (size_t)6u * 1024u * 1024u;
    kira_huge_buf_t huge_elf;
    if (!kira_huge_alloc_tier(huge_bytes, KIRA_HUGE_TIER_2M, true, &huge_elf)) {
        return -18;
    }
    if (!kira_huge_truss_buf_valid(&huge_elf, huge_bytes) ||
        huge_elf.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_huge_free(&huge_elf);
        return -19;
    }
    wart_build_test_elf((uint8_t *)huge_elf.ptr, (uint64_t)KIRA_WART_PAGE_16K, 0x8000ULL, 0x4000ULL);
    if (kira_wart_audit_elf16k(&ctx, (const uint8_t *)huge_elf.ptr, huge_bytes, &rep) != KIRA_WART_OK ||
        !rep.dex2oat_ready) {
        kira_huge_free(&huge_elf);
        return -20;
    }
    kira_huge_free(&huge_elf);

    if (wart_score_launch_anomaly_i8(NULL, NULL) != 127) {
        return -21;
    }
    ctx.binderfs_isolated = true;
    ctx.elf_audits_failed = 0u;
    if (wart_score_launch_anomaly_i8(&ctx, &rep) != 0) {
        return -22;
    }
    ctx.binderfs_isolated = false;
    if (wart_score_launch_anomaly_i8(&ctx, &rep) < 48) {
        return -23;
    }

    return 0;
}
