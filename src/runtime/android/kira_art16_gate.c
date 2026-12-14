/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — Kira-ART16Gate Implementation
 * Android 15-17 16 KiB ELF/RELRO + .dm DexMetadata + gbm_gralloc Page-Alignment Gate
 *
 * Pure ISO C11, 0 B static .bss, 0 heap allocations, overflow-checked.
 */

#include "kira_art16_gate.h"

#include <string.h>

/*
 * Contract: kira_art16_gate_module
 *   requires:   non-NULL ELF/APK buffer and len >= ELF header size.
 *   ensures:    verifies 16 KiB page alignment (p_align >= 16384), full p_align congruence,
 *               cross-segment 16 KiB non-overlap, and RELRO bounds.
 *   terminates: bounded by program header count.
 *   effects:    writes output gate result only.
 */

/* Clean-room ELF64 constants (no <elf.h> dependency) */
#define KIRA_ELF64_HDR_SIZE    64U
#define KIRA_ELF64_PHDR_MIN    56U
#define KIRA_ELF_CLASS_64      2U
#define KIRA_ELF_DATA_LSB      1U
#define KIRA_ELF_VER_CURRENT   1U
#define KIRA_PT_LOAD           1U
#define KIRA_PT_GNU_RELRO      0x6474E552U
#define KIRA_PF_W              2U

/* Clean-room ZIP Local File Header constants */
#define KIRA_ZIP_LFH_MAGIC     0x04034B50U
#define KIRA_ZIP_LFH_SIZE      30U
#define KIRA_ZIP_METHOD_STORED 0U
#define KIRA_ZIP_METHOD_DEFLAT 8U

/* Little-endian unaligned readers (strict-aliasing safe) */
static uint16_t art16_rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t art16_rd32le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t art16_rd64le(const uint8_t *p) {
    return (uint64_t)art16_rd32le(p) | ((uint64_t)art16_rd32le(p + 4) << 32);
}

static void art16_wr16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void art16_wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void art16_wr64le(uint8_t *p, uint64_t v) {
    art16_wr32le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    art16_wr32le(p + 4, (uint32_t)(v >> 32));
}

static bool art16_is_pow2_u64(uint64_t v) {
    return v != 0ULL && (v & (v - 1ULL)) == 0ULL;
}

uint32_t kira_art16_crc32(const uint8_t *data, size_t len) {
    static const uint32_t crc32_nibble_tbl[16] = {
        0x00000000U, 0x1DB71064U, 0x3B6E20C8U, 0x26D930ACU,
        0x76DC4190U, 0x6B6B51F4U, 0x4DB26158U, 0x5005713CU,
        0xEDB88320U, 0xF00F9344U, 0xD6D6A3E8U, 0xCB61B38CU,
        0x9B64C2B0U, 0x86D3D2D4U, 0xA00AE278U, 0xBDBDF21CU
    };
    uint32_t crc = 0xFFFFFFFFU;
    if (data == NULL) {
        return 0U;
    }
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        crc = (crc >> 4) ^ crc32_nibble_tbl[crc & 0x0FU];
        crc = (crc >> 4) ^ crc32_nibble_tbl[crc & 0x0FU];
    }
    return ~crc;
}

static bool art16_is_safe_zip_name(const uint8_t *name, size_t name_len) {
    if (name == NULL || name_len == 0U || name_len > 256U) {
        return false;
    }
    if (name[0] == (uint8_t)'/' || name[0] == (uint8_t)'\\') {
        return false;
    }
    for (size_t i = 0U; i < name_len; ++i) {
        uint8_t c = name[i];
        if (c == 0U || c == (uint8_t)'\\' || c < 0x20U || c == 0x7FU) {
            return false;
        }
        if (c == (uint8_t)'.' && i + 1U < name_len && name[i + 1U] == (uint8_t)'.') {
            bool prev_sep = (i == 0U || name[i - 1U] == (uint8_t)'/');
            bool next_sep = (i + 2U == name_len || name[i + 2U] == (uint8_t)'/');
            if (prev_sep && next_sep) {
                return false;
            }
        }
    }
    return true;
}

static bool art16_suffix_eq(const uint8_t *s, size_t slen, const char *lit, size_t llen) {
    if (slen < llen) {
        return false;
    }
    const uint8_t *tail = s + (slen - llen);
    for (size_t i = 0U; i < llen; ++i) {
        if (tail[i] != (uint8_t)lit[i]) {
            return false;
        }
    }
    return true;
}

static bool art16_valid_prof_magic(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 8U) {
        return false;
    }
    if (buf[0] != (uint8_t)'p' || buf[1] != (uint8_t)'r' ||
        buf[2] != (uint8_t)'o' || buf[3] != 0U) {
        return false;
    }
    if (buf[7] != 0U) {
        return false;
    }
    /* Accept ART binary profile versions: 009 (O/P), 010 (P/Baseline), 015 (Android 12-17) */
    if (buf[4] == (uint8_t)'0' && buf[5] == (uint8_t)'1' && buf[6] == (uint8_t)'5') {
        return true;
    }
    if (buf[4] == (uint8_t)'0' && buf[5] == (uint8_t)'1' && buf[6] == (uint8_t)'0') {
        return true;
    }
    if (buf[4] == (uint8_t)'0' && buf[5] == (uint8_t)'0' && buf[6] == (uint8_t)'9') {
        return true;
    }
    return false;
}

kira_art16_status_t kira_art16_verify_elf64(const uint8_t *elf,
                                            size_t len,
                                            kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (elf == NULL || len < KIRA_ELF64_HDR_SIZE) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    /* ELF64 little-endian header validation */
    if (elf[0] != 0x7FU || elf[1] != (uint8_t)'E' ||
        elf[2] != (uint8_t)'L' || elf[3] != (uint8_t)'F' ||
        elf[4] != KIRA_ELF_CLASS_64 || elf[5] != KIRA_ELF_DATA_LSB ||
        elf[6] != KIRA_ELF_VER_CURRENT) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    uint64_t phoff   = art16_rd64le(elf + 32U);
    uint16_t phentsz = art16_rd16le(elf + 54U);
    uint16_t phnum   = art16_rd16le(elf + 56U);

    if (phentsz < KIRA_ELF64_PHDR_MIN || phnum == 0U || phnum > KIRA_ART16_MAX_PHNUM) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }
    if (phoff > (uint64_t)len || (uint64_t)phnum * (uint64_t)phentsz > (uint64_t)len - phoff) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    bool     load_align_ok = true;
    bool     has_relro     = false;
    uint64_t relro_start   = 0ULL;
    uint64_t relro_end     = 0ULL;
    uint64_t load_starts[KIRA_ART16_MAX_PHNUM];
    uint64_t load_ends[KIRA_ART16_MAX_PHNUM];
    uint32_t load_range_count = 0U;

    rep.p_align_congruent     = true;
    rep.cross_segment_overlap = false;

    /* Pass 1: inspect PT_LOAD segments (16 KiB + full p_align congruence + page overlap) and capture PT_GNU_RELRO */
    for (uint16_t i = 0U; i < phnum; ++i) {
        const uint8_t *ph = elf + (size_t)phoff + (size_t)i * (size_t)phentsz;
        uint32_t p_type   = art16_rd32le(ph + 0U);
        uint64_t p_offset = art16_rd64le(ph + 8U);
        uint64_t p_vaddr  = art16_rd64le(ph + 16U);
        uint64_t p_filesz = art16_rd64le(ph + 32U);
        uint64_t p_memsz  = art16_rd64le(ph + 40U);
        uint64_t p_align  = art16_rd64le(ph + 48U);

        if (p_type == KIRA_PT_LOAD) {
            if (p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz ||
                p_filesz > p_memsz) {
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_INVAL;
            }
            if (rep.pt_load_count == 0U || p_align < rep.min_load_align) {
                rep.min_load_align = p_align;
            }
            rep.pt_load_count++;

            bool pow2_16k = (p_align >= (uint64_t)KIRA_ART16_PAGE_SIZE) && art16_is_pow2_u64(p_align);
            if (!pow2_16k) {
                load_align_ok = false;
                rep.p_align_congruent = false;
            } else {
                if ((p_offset & (p_align - 1ULL)) != (p_vaddr & (p_align - 1ULL))) {
                    rep.p_align_congruent = false;
                }
            }
            if ((p_offset % (uint64_t)KIRA_ART16_PAGE_SIZE) !=
                (p_vaddr % (uint64_t)KIRA_ART16_PAGE_SIZE)) {
                rep.p_align_congruent = false;
                load_align_ok = false;
            }

            if (p_memsz > 0ULL) {
                uint64_t raw_end = p_vaddr + p_memsz;
                if (raw_end > UINT64_MAX - (uint64_t)KIRA_ART16_PAGE_MASK) {
                    if (out != NULL) {
                        *out = rep;
                    }
                    return KIRA_ART16_ERR_INVAL;
                }
                uint64_t va_start = p_vaddr & ~(uint64_t)KIRA_ART16_PAGE_MASK;
                uint64_t va_end   = (raw_end + (uint64_t)KIRA_ART16_PAGE_MASK) & ~(uint64_t)KIRA_ART16_PAGE_MASK;

                for (uint32_t k = 0U; k < load_range_count; ++k) {
                    if (va_start < load_ends[k] && load_starts[k] < va_end) {
                        rep.cross_segment_overlap = true;
                        load_align_ok = false;
                        break;
                    }
                }
                load_starts[load_range_count] = va_start;
                load_ends[load_range_count]   = va_end;
                load_range_count++;
            }
        } else if (p_type == KIRA_PT_GNU_RELRO) {
            if (has_relro || p_memsz == 0ULL || p_vaddr > UINT64_MAX - p_memsz) {
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_INVAL;
            }
            has_relro   = true;
            relro_start = p_vaddr;
            relro_end   = p_vaddr + p_memsz;
        }
    }

    if (rep.pt_load_count == 0U) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    /* Pass 2: verify PT_GNU_RELRO lies within a PT_LOAD and obeys 16 KiB boundary rule */
    rep.relro_aligned = true;
    if (has_relro) {
        bool contained = false;
        for (uint16_t i = 0U; i < phnum; ++i) {
            const uint8_t *ph = elf + (size_t)phoff + (size_t)i * (size_t)phentsz;
            uint32_t p_type   = art16_rd32le(ph + 0U);
            uint32_t p_flags  = art16_rd32le(ph + 4U);
            uint64_t p_vaddr  = art16_rd64le(ph + 16U);
            uint64_t p_memsz  = art16_rd64le(ph + 40U);

            if (p_type != KIRA_PT_LOAD) {
                continue;
            }
            uint64_t load_end = p_vaddr + p_memsz;
            if (relro_start >= p_vaddr && relro_end <= load_end) {
                contained = true;
                /*
                 * On 16 KiB kernels, Bionic rounds mprotect(PROT_READ) of RELRO up to
                 * a 16 KiB page boundary. If RELRO ends mid-page while writable data
                 * follows in the same RW PT_LOAD, live .data/.bss becomes read-only.
                 */
                if ((p_flags & KIRA_PF_W) != 0U &&
                    (relro_end & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL &&
                    relro_end < load_end) {
                    rep.relro_aligned = false;
                }
                break;
            }
        }
        if (!contained) {
            rep.relro_aligned = false;
        }
    }

    if (!load_align_ok) {
        rep.status = KIRA_ART16_ERR_ALIGN_LOAD;
    } else if (!rep.relro_aligned) {
        rep.status = KIRA_ART16_ERR_ALIGN_RELRO;
    } else {
        rep.status = KIRA_ART16_OK;
    }

    if (out != NULL) {
        *out = rep;
    }
    return rep.status;
}

kira_art16_status_t kira_art16_verify_elf64_strict(const uint8_t *elf,
                                                   size_t len,
                                                   kira_art16_report_t *out) {
    kira_art16_report_t rep;
    kira_art16_status_t rc = kira_art16_verify_elf64(elf, len, &rep);
    if (rc == KIRA_ART16_OK && !rep.p_align_congruent) {
        rep.status = KIRA_ART16_ERR_ALIGN_LOAD;
        rc = KIRA_ART16_ERR_ALIGN_LOAD;
    }
    if (out != NULL) {
        *out = rep;
    }
    return rc;
}

kira_art16_status_t kira_art16_verify_apk_so_offset(uint64_t zip_data_offset,
                                                    uint32_t compression_method,
                                                    uint32_t page_size) {
    if (page_size == 0U || (page_size & (page_size - 1U)) != 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (compression_method != KIRA_ZIP_METHOD_STORED) {
        return KIRA_ART16_ERR_ZIP_OFFSET;
    }
    if ((zip_data_offset % (uint64_t)page_size) != 0ULL) {
        return KIRA_ART16_ERR_ZIP_OFFSET;
    }
    return KIRA_ART16_OK;
}

kira_art16_status_t kira_art16_verify_dm_header(const uint8_t *dm,
                                                size_t len,
                                                uint32_t expected_dex_crc32) {
    if (dm == NULL || len == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (len < KIRA_ZIP_LFH_SIZE) {
        return KIRA_ART16_ERR_DM_CORRUPT;
    }
    if (art16_rd32le(dm) != KIRA_ZIP_LFH_MAGIC) {
        return KIRA_ART16_ERR_DM_CORRUPT;
    }

    size_t   pos             = 0U;
    bool     found_prof      = false;
    uint64_t total_uncomp    = 0ULL;

    for (uint32_t entry = 0U; entry < KIRA_ART16_DM_MAX_ENTRIES && pos + KIRA_ZIP_LFH_SIZE <= len; ++entry) {
        uint32_t sig = art16_rd32le(dm + pos);
        if (sig != KIRA_ZIP_LFH_MAGIC) {
            break;
        }

        uint16_t method    = art16_rd16le(dm + pos + 8U);
        uint32_t lfh_crc32 = art16_rd32le(dm + pos + 14U);
        uint32_t comp_sz   = art16_rd32le(dm + pos + 18U);
        uint32_t uncomp_sz = art16_rd32le(dm + pos + 22U);
        uint16_t name_len  = art16_rd16le(dm + pos + 26U);
        uint16_t extra_len = art16_rd16le(dm + pos + 28U);

        size_t meta_len = (size_t)name_len + (size_t)extra_len;
        if (meta_len > len - (pos + KIRA_ZIP_LFH_SIZE)) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }
        size_t data_off = pos + KIRA_ZIP_LFH_SIZE + meta_len;
        if ((size_t)comp_sz > len - data_off) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }

        const uint8_t *name = dm + pos + KIRA_ZIP_LFH_SIZE;
        if (!art16_is_safe_zip_name(name, (size_t)name_len)) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }

        /* Zip-bomb cap */
        if ((uint64_t)uncomp_sz > (uint64_t)KIRA_ART16_DM_MAX_UNCOMP ||
            total_uncomp > (uint64_t)KIRA_ART16_DM_MAX_UNCOMP - (uint64_t)uncomp_sz) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }
        total_uncomp += (uint64_t)uncomp_sz;

        if (art16_suffix_eq(name, (size_t)name_len, "primary.prof", 12U) ||
            art16_suffix_eq(name, (size_t)name_len, "baseline.prof", 13U)) {
            if (method == KIRA_ZIP_METHOD_STORED) {
                if (comp_sz != uncomp_sz || comp_sz < 8U) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                const uint8_t *payload = dm + data_off;
                if (!art16_valid_prof_magic(payload, (size_t)comp_sz)) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                uint32_t actual_crc = kira_art16_crc32(payload, (size_t)comp_sz);
                if (actual_crc != lfh_crc32) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                if (expected_dex_crc32 != 0U && actual_crc != expected_dex_crc32) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
            } else if (method == KIRA_ZIP_METHOD_DEFLAT) {
                if (comp_sz == 0U || uncomp_sz < 8U) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                if (expected_dex_crc32 != 0U && lfh_crc32 != expected_dex_crc32) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
            } else {
                return KIRA_ART16_ERR_DM_CORRUPT;
            }
            found_prof = true;
        }

        pos = data_off + (size_t)comp_sz;
    }

    return found_prof ? KIRA_ART16_OK : KIRA_ART16_ERR_DM_CORRUPT;
}

kira_art16_status_t kira_art16_verify_gralloc_stride(uint32_t width,
                                                     uint32_t height,
                                                     uint32_t bpp,
                                                     uint32_t stride_bytes,
                                                     uint64_t alloc_size) {
    if (width == 0U || height == 0U || bpp == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (stride_bytes == 0U || alloc_size == 0ULL) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }

    uint64_t min_row_bytes = (uint64_t)width * (uint64_t)bpp;
    if ((uint64_t)stride_bytes < min_row_bytes) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }
    if ((stride_bytes % bpp) != 0U) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }

    uint64_t required_bytes = (uint64_t)stride_bytes * (uint64_t)height;
    if (required_bytes > UINT64_MAX - (uint64_t)KIRA_ART16_PAGE_MASK) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }
    uint64_t aligned_required =
        (required_bytes + (uint64_t)KIRA_ART16_PAGE_MASK) & ~(uint64_t)KIRA_ART16_PAGE_MASK;

    if ((alloc_size & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }
    if (alloc_size < aligned_required) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }

    return KIRA_ART16_OK;
}

/* Helper for self-test: write a minimal synthetic ELF64 with 2 PT_LOAD + 1 PT_GNU_RELRO */
static void art16_build_selftest_elf(uint8_t buf[256],
                                     uint64_t load_align,
                                     uint64_t relro_memsz) {
    memset(buf, 0, 256U);
    buf[0] = 0x7FU;
    buf[1] = (uint8_t)'E';
    buf[2] = (uint8_t)'L';
    buf[3] = (uint8_t)'F';
    buf[4] = KIRA_ELF_CLASS_64;
    buf[5] = KIRA_ELF_DATA_LSB;
    buf[6] = KIRA_ELF_VER_CURRENT;
    art16_wr64le(buf + 32U, 64ULL); /* e_phoff */
    art16_wr16le(buf + 54U, 56U);   /* e_phentsize */
    art16_wr16le(buf + 56U, 3U);    /* e_phnum */

    /* PHDR 0: RX PT_LOAD */
    uint8_t *ph0 = buf + 64U;
    art16_wr32le(ph0 + 0U,  KIRA_PT_LOAD);
    art16_wr32le(ph0 + 4U,  5U);            /* PF_R | PF_X */
    art16_wr64le(ph0 + 8U,  0ULL);          /* p_offset */
    art16_wr64le(ph0 + 16U, 0ULL);          /* p_vaddr */
    art16_wr64le(ph0 + 32U, 0x4000ULL);     /* p_filesz */
    art16_wr64le(ph0 + 40U, 0x4000ULL);     /* p_memsz */
    art16_wr64le(ph0 + 48U, load_align);    /* p_align */

    /* PHDR 1: RW PT_LOAD */
    uint8_t *ph1 = buf + 120U;
    art16_wr32le(ph1 + 0U,  KIRA_PT_LOAD);
    art16_wr32le(ph1 + 4U,  6U);            /* PF_R | PF_W */
    art16_wr64le(ph1 + 8U,  0x4000ULL);     /* p_offset */
    art16_wr64le(ph1 + 16U, 0x8000ULL);     /* p_vaddr (congruent mod 16 KiB) */
    art16_wr64le(ph1 + 32U, 0x6000ULL);     /* p_filesz */
    art16_wr64le(ph1 + 40U, 0x8000ULL);     /* p_memsz */
    art16_wr64le(ph1 + 48U, load_align);    /* p_align */

    /* PHDR 2: PT_GNU_RELRO inside PHDR 1 */
    uint8_t *ph2 = buf + 176U;
    art16_wr32le(ph2 + 0U,  KIRA_PT_GNU_RELRO);
    art16_wr32le(ph2 + 4U,  4U);            /* PF_R */
    art16_wr64le(ph2 + 8U,  0x4000ULL);     /* p_offset */
    art16_wr64le(ph2 + 16U, 0x8000ULL);     /* p_vaddr */
    art16_wr64le(ph2 + 32U, relro_memsz);   /* p_filesz */
    art16_wr64le(ph2 + 40U, relro_memsz);   /* p_memsz */
    art16_wr64le(ph2 + 48U, 1ULL);
}

int kira_art16_layer3_selftest(void) {
    uint8_t elf[256];
    kira_art16_report_t rep;

    /* 1. Cross-segment 16 KiB page overlap: PHDR0 [0x0000, 0x2000), PHDR1 [0x3000, 0x7000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr64le(elf + 64U + 32U, 0x2000ULL);  /* ph0 p_filesz */
    art16_wr64le(elf + 64U + 40U, 0x2000ULL);  /* ph0 p_memsz */
    art16_wr64le(elf + 120U + 8U, 0x3000ULL);  /* ph1 p_offset */
    art16_wr64le(elf + 120U + 16U, 0x3000ULL); /* ph1 p_vaddr (same 16 KiB page [0, 0x4000)) */
    art16_wr64le(elf + 120U + 32U, 0x4000ULL);
    art16_wr64le(elf + 120U + 40U, 0x4000ULL);
    art16_wr64le(elf + 176U + 16U, 0x3000ULL); /* relro inside ph1 */
    art16_wr64le(elf + 176U + 40U, 0x4000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_LOAD ||
        !rep.cross_segment_overlap) {
        return -1;
    }

    /* 2. Full p_align congruence failure: p_align=64 KiB, p_offset=0x4000, p_vaddr=0x8000 */
    art16_build_selftest_elf(elf, 0x10000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64_strict(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_LOAD ||
        rep.p_align_congruent || rep.cross_segment_overlap) {
        return -2;
    }

    /* 3. Valid 64 KiB p_align congruence: p_offset=0x10000, p_vaddr=0x20000 */
    art16_build_selftest_elf(elf, 0x10000ULL, 0x8000ULL);
    art16_wr64le(elf + 120U + 8U, 0x10000ULL);
    art16_wr64le(elf + 120U + 16U, 0x20000ULL);
    art16_wr64le(elf + 176U + 8U, 0x10000ULL);
    art16_wr64le(elf + 176U + 16U, 0x20000ULL);
    if (kira_art16_verify_elf64_strict(elf, sizeof(elf), &rep) != KIRA_ART16_OK ||
        !rep.p_align_congruent || rep.cross_segment_overlap) {
        return -3;
    }

    return 0;
}

int kira_art16_selftest(void) {
    uint8_t elf[256];
    kira_art16_report_t rep;

    /* 1. Valid 16 KiB aligned ELF64 + aligned RELRO (0x8000 + 0x4000 = 0xC000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_OK ||
        rep.pt_load_count != 2U || rep.min_load_align != 0x4000ULL || !rep.relro_aligned ||
        !rep.p_align_congruent || rep.cross_segment_overlap) {
        return -1;
    }

    /* 2. Misaligned 4 KiB PT_LOAD */
    art16_build_selftest_elf(elf, 0x1000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_LOAD) {
        return -2;
    }

    /* 3. Misaligned RELRO end inside writable PT_LOAD (0x8000 + 0x1000 = 0x9000 < 0x10000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x1000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_RELRO ||
        rep.relro_aligned) {
        return -3;
    }

    /* 4. APK .so ZIP offset gate */
    if (kira_art16_verify_apk_so_offset(0x8000ULL, 0U, KIRA_ART16_PAGE_SIZE) != KIRA_ART16_OK ||
        kira_art16_verify_apk_so_offset(0x1000ULL, 0U, KIRA_ART16_PAGE_SIZE) != KIRA_ART16_ERR_ZIP_OFFSET ||
        kira_art16_verify_apk_so_offset(0x8000ULL, 8U, KIRA_ART16_PAGE_SIZE) != KIRA_ART16_ERR_ZIP_OFFSET) {
        return -4;
    }

    /* 5. Synthetic .dm ZIP with stored primary.prof */
    const uint8_t prof_payload[12] = { 'p', 'r', 'o', 0, '0', '1', '5', 0, 1, 2, 3, 4 };
    uint32_t prof_crc = kira_art16_crc32(prof_payload, sizeof(prof_payload));
    uint8_t dm[64];
    memset(dm, 0, sizeof(dm));
    art16_wr32le(dm + 0U,  KIRA_ZIP_LFH_MAGIC);
    art16_wr16le(dm + 4U,  20U);
    art16_wr16le(dm + 8U,  KIRA_ZIP_METHOD_STORED);
    art16_wr32le(dm + 14U, prof_crc);
    art16_wr32le(dm + 18U, (uint32_t)sizeof(prof_payload));
    art16_wr32le(dm + 22U, (uint32_t)sizeof(prof_payload));
    art16_wr16le(dm + 26U, 12U); /* strlen("primary.prof") */
    art16_wr16le(dm + 28U, 0U);
    memcpy(dm + 30U, "primary.prof", 12U);
    memcpy(dm + 42U, prof_payload, sizeof(prof_payload));

    if (kira_art16_verify_dm_header(dm, 54U, prof_crc) != KIRA_ART16_OK ||
        kira_art16_verify_dm_header(dm, 54U, prof_crc ^ 1U) != KIRA_ART16_ERR_DM_CORRUPT) {
        return -5;
    }

    /* 6. gbm_gralloc 16 KiB stride & buffer alignment check */
    /* 1920x1080 RGBA8888: 7680 * 1080 = 8294400 -> align_up_16k = 8306688 */
    if (kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7680U, 8306688ULL) != KIRA_ART16_OK ||
        kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7680U, 8294400ULL) != KIRA_ART16_ERR_GRALLOC_STRIDE ||
        kira_art16_verify_gralloc_stride(0xFFFFFFFFU, 0xFFFFFFFFU, 4U, 0xFFFFFFFFU, 16384ULL) != KIRA_ART16_ERR_GRALLOC_STRIDE) {
        return -6;
    }

    if (kira_art16_layer3_selftest() != 0) {
        return -7;
    }

    return 0;
}
