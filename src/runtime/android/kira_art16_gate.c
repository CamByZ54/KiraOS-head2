/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — Kira-ART16Gate Implementation
 * Android 15-17 16 KiB ELF/RELRO + .dm DexMetadata + gbm_gralloc Page-Alignment Gate
 *
 * Pure ISO C11, 0 B static .bss, 2 MiB MADV_HUGEPAGE backing for large payloads,
 * no 4 MiB cap, overflow-checked.
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_art16_gate.h"

#include <string.h>

/*
 * Contract: kira_art16_gate_module
 *   requires:   non-NULL ELF/APK/.dm buffer and valid bounds.
 *   ensures:    verifies 16 KiB page alignment (p_align >= 16384), full p_align congruence,
 *               cross-segment 16 KiB non-overlap, hardened RELRO bounds, and APK/DM integrity.
 *   terminates: bounded by program header count and ZIP entry/buffer length.
 *   effects:    writes output gate result only (0 B static .bss).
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
#define KIRA_ZIP_FLAG_DATA_DSC 0x0008U

/*
 * Contract: art16_rd16le
 *   requires:   p != NULL and at least 2 readable bytes at p.
 *   ensures:    returns little-endian uint16_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint16_t art16_rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: art16_rd32le
 *   requires:   p != NULL and at least 4 readable bytes at p.
 *   ensures:    returns little-endian uint32_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t art16_rd32le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: art16_rd64le
 *   requires:   p != NULL and at least 8 readable bytes at p.
 *   ensures:    returns little-endian uint64_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t art16_rd64le(const uint8_t *p) {
    return (uint64_t)art16_rd32le(p) | ((uint64_t)art16_rd32le(p + 4) << 32);
}

/*
 * Contract: art16_wr16le
 *   requires:   p != NULL and at least 2 writable bytes at p.
 *   ensures:    writes v in little-endian byte order to p[0..1].
 *   terminates: O(1).
 *   effects:    writes p[0..1].
 */
static void art16_wr16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: art16_wr32le
 *   requires:   p != NULL and at least 4 writable bytes at p.
 *   ensures:    writes v in little-endian byte order to p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void art16_wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: art16_wr64le
 *   requires:   p != NULL and at least 8 writable bytes at p.
 *   ensures:    writes v in little-endian byte order to p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void art16_wr64le(uint8_t *p, uint64_t v) {
    art16_wr32le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    art16_wr32le(p + 4, (uint32_t)(v >> 32));
}

/*
 * Contract: art16_is_pow2_u64
 *   requires:   none.
 *   ensures:    returns true iff v != 0 and v is an exact power of two.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool art16_is_pow2_u64(uint64_t v) {
    return v != 0ULL && (v & (v - 1ULL)) == 0ULL;
}

/*
 * Contract: kira_art16_crc32
 *   requires:   data != NULL when len > 0 (returns 0 if data == NULL).
 *   ensures:    returns standard IEEE 802.3 CRC32 over data[0..len).
 *   terminates: O(len).
 *   effects:    none (pure, 0 B .bss).
 */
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

/*
 * Contract: art16_is_safe_zip_name
 *   requires:   name != NULL when name_len > 0.
 *   ensures:    returns true iff name_len in [1, 256], non-absolute, no control
 *               chars or backslashes, and no ".." path traversal segments.
 *   terminates: O(name_len), bounded by 256.
 *   effects:    none (pure).
 */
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

/*
 * Contract: art16_suffix_eq
 *   requires:   s != NULL when slen > 0; lit != NULL with at least llen bytes.
 *   ensures:    returns true iff slen >= llen and tail of s matches lit[0..llen).
 *   terminates: O(llen).
 *   effects:    none (pure).
 */
static bool art16_suffix_eq(const uint8_t *s, size_t slen, const char *lit, size_t llen) {
    if (s == NULL || lit == NULL || slen < llen) {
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

/*
 * Contract: art16_valid_prof_magic
 *   requires:   buf != NULL when len > 0.
 *   ensures:    returns true iff len >= 8 and buf[0..7] matches ART profile
 *               magic "pro\0" + version "009\0" / "010\0" / "015\0".
 *   terminates: O(1).
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_art16_verify_elf64
 *   requires:   elf != NULL, len >= KIRA_ELF64_HDR_SIZE, out may be NULL.
 *   ensures:    validates ELF64 LE magic, phdr bounds (phoff >= 64), PT_LOAD
 *               16 KiB alignment/congruence/non-overlap, and hardened PT_GNU_RELRO
 *               containment/page-boundary/file-offset invariants.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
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
    uint16_t ehsize  = art16_rd16le(elf + 52U);
    uint16_t phentsz = art16_rd16le(elf + 54U);
    uint16_t phnum   = art16_rd16le(elf + 56U);

    if (ehsize != 0U && ehsize < KIRA_ELF64_HDR_SIZE) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }
    if (phentsz < KIRA_ELF64_PHDR_MIN || phnum == 0U || phnum > KIRA_ART16_MAX_PHNUM) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }
    if (phoff < (uint64_t)KIRA_ELF64_HDR_SIZE ||
        phoff > (uint64_t)len ||
        (uint64_t)phnum * (uint64_t)phentsz > (uint64_t)len - phoff) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    bool     load_align_ok = true;
    bool     has_relro     = false;
    uint64_t relro_offset  = 0ULL;
    uint64_t relro_start   = 0ULL;
    uint64_t relro_filesz  = 0ULL;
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
            if (has_relro || p_memsz == 0ULL ||
                p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz ||
                p_filesz > p_memsz) {
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_INVAL;
            }
            has_relro    = true;
            relro_offset = p_offset;
            relro_start  = p_vaddr;
            relro_filesz = p_filesz;
            relro_end    = p_vaddr + p_memsz;
        }
    }

    if (rep.pt_load_count == 0U) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    /* Pass 2: verify PT_GNU_RELRO lies within a PT_LOAD and obeys 16 KiB boundary & offset rules */
    rep.relro_aligned = true;
    if (has_relro) {
        bool contained = false;
        for (uint16_t i = 0U; i < phnum; ++i) {
            const uint8_t *ph = elf + (size_t)phoff + (size_t)i * (size_t)phentsz;
            uint32_t p_type   = art16_rd32le(ph + 0U);
            uint32_t p_flags  = art16_rd32le(ph + 4U);
            uint64_t p_offset = art16_rd64le(ph + 8U);
            uint64_t p_vaddr  = art16_rd64le(ph + 16U);
            uint64_t p_memsz  = art16_rd64le(ph + 40U);

            if (p_type != KIRA_PT_LOAD) {
                continue;
            }
            uint64_t load_end = p_vaddr + p_memsz;
            if (relro_start >= p_vaddr && relro_end <= load_end) {
                contained = true;
                if (relro_filesz > 0ULL) {
                    if (relro_offset < p_offset ||
                        (relro_offset - p_offset) != (relro_start - p_vaddr)) {
                        rep.relro_aligned = false;
                    }
                }
                /*
                 * On 16 KiB kernels, Bionic rounds mprotect(PROT_READ) of RELRO down at
                 * the start and up at the end to 16 KiB page boundaries. If RELRO begins
                 * or ends mid-page inside a writable PT_LOAD with adjacent writable data,
                 * live .data/.bss becomes read-only.
                 */
                if ((p_flags & KIRA_PF_W) != 0U) {
                    if (relro_start > p_vaddr &&
                        (relro_start & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) {
                        rep.relro_aligned = false;
                    }
                    if ((relro_end & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL &&
                        relro_end < load_end) {
                        rep.relro_aligned = false;
                    }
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

/*
 * Contract: kira_art16_verify_elf64_strict
 *   requires:   elf != NULL, len >= KIRA_ELF64_HDR_SIZE, out may be NULL.
 *   ensures:    runs kira_art16_verify_elf64 and rejects any segment where
 *               (p_offset % p_align) != (p_vaddr % p_align).
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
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

/*
 * Contract: kira_art16_verify_apk_so_offset
 *   requires:   page_size > 0 and exact power of two.
 *   ensures:    returns KIRA_ART16_OK iff compression_method == 0 (STORED) and
 *               (zip_data_offset % page_size) == 0.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_art16_verify_apk
 *   requires:   apk != NULL, len >= KIRA_ZIP_LFH_SIZE, out may be NULL.
 *   ensures:    walks ZIP Local File Headers with no 4 MiB cap, rejects unsafe
 *               paths/truncated/Zip64-streaming entries, and verifies every .so
 *               is STORED, 16 KiB-aligned, and passes kira_art16_verify_elf64_strict.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_apk(const uint8_t *apk,
                                          size_t len,
                                          kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (apk == NULL || len == 0U) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }
    if (len < KIRA_ZIP_LFH_SIZE || art16_rd32le(apk) != KIRA_ZIP_LFH_MAGIC) {
        rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_ZIP_OFFSET;
    }

    rep.relro_aligned      = true;
    rep.zip_offset_aligned = true;
    rep.p_align_congruent  = true;

    size_t pos = 0U;
    for (uint32_t entry = 0U;
         entry < KIRA_ART16_APK_MAX_ENTRIES && pos + KIRA_ZIP_LFH_SIZE <= len;
         ++entry) {
        uint32_t sig = art16_rd32le(apk + pos);
        if (sig != KIRA_ZIP_LFH_MAGIC) {
            break;
        }

        uint16_t gp_flags  = art16_rd16le(apk + pos + 6U);
        uint16_t method    = art16_rd16le(apk + pos + 8U);
        uint32_t comp_sz   = art16_rd32le(apk + pos + 18U);
        uint32_t uncomp_sz = art16_rd32le(apk + pos + 22U);
        uint16_t name_len  = art16_rd16le(apk + pos + 26U);
        uint16_t extra_len = art16_rd16le(apk + pos + 28U);

        if (comp_sz == 0xFFFFFFFFU || uncomp_sz == 0xFFFFFFFFU ||
            ((gp_flags & KIRA_ZIP_FLAG_DATA_DSC) != 0U && comp_sz == 0U)) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }

        size_t meta_len = (size_t)name_len + (size_t)extra_len;
        if (meta_len > len - (pos + KIRA_ZIP_LFH_SIZE)) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }
        size_t data_off = pos + KIRA_ZIP_LFH_SIZE + meta_len;
        if ((size_t)comp_sz > len - data_off) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }

        const uint8_t *name = apk + pos + KIRA_ZIP_LFH_SIZE;
        if (!art16_is_safe_zip_name(name, (size_t)name_len)) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }

        if (art16_suffix_eq(name, (size_t)name_len, ".so", 3U)) {
            rep.apk_so_count++;
            if (comp_sz != uncomp_sz ||
                kira_art16_verify_apk_so_offset((uint64_t)data_off,
                                                (uint32_t)method,
                                                KIRA_ART16_PAGE_SIZE) != KIRA_ART16_OK) {
                rep.zip_offset_aligned = false;
                rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_ZIP_OFFSET;
            }

            kira_art16_report_t so_rep;
            kira_art16_status_t so_rc = kira_art16_verify_elf64_strict(
                apk + data_off, (size_t)comp_sz, &so_rep);
            if (so_rep.pt_load_count <= UINT32_MAX - rep.pt_load_count) {
                rep.pt_load_count += so_rep.pt_load_count;
            } else {
                rep.pt_load_count = UINT32_MAX;
            }
            if (so_rep.min_load_align > 0ULL &&
                (rep.min_load_align == 0ULL || so_rep.min_load_align < rep.min_load_align)) {
                rep.min_load_align = so_rep.min_load_align;
            }
            rep.relro_aligned         = rep.relro_aligned && so_rep.relro_aligned;
            rep.p_align_congruent     = rep.p_align_congruent && so_rep.p_align_congruent;
            rep.cross_segment_overlap = rep.cross_segment_overlap || so_rep.cross_segment_overlap;

            if (so_rc != KIRA_ART16_OK) {
                rep.status = so_rc;
                if (out != NULL) {
                    *out = rep;
                }
                return so_rc;
            }
        }

        pos = data_off + (size_t)comp_sz;
    }

    rep.status = KIRA_ART16_OK;
    if (out != NULL) {
        *out = rep;
    }
    return KIRA_ART16_OK;
}

/*
 * Contract: kira_art16_verify_dm_header
 *   requires:   dm != NULL, len > 0.
 *   ensures:    bounds-checks ZIP Local File Headers, rejects path traversal and
 *               uncompressed totals > KIRA_ART16_DM_MAX_UNCOMP, validates ART
 *               profile magic ("pro\0" + 009/010/015) and IEEE 802.3 CRC32.
 *   terminates: bounded by KIRA_ART16_DM_MAX_ENTRIES and len.
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_art16_verify_gralloc_stride
 *   requires:   width > 0, height > 0, bpp > 0.
 *   ensures:    verifies overflow-safe stride >= width * bpp, stride % bpp == 0,
 *               and 16 KiB-aligned alloc_size >= align_up_16k(stride * height).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_art16_alloc_huge_buffer
 *   requires:   len > 0, out != NULL.
 *   ensures:    allocates backing via kira_huge_alloc (2 MiB MADV_HUGEPAGE mmap
 *               for len >= 2 MiB, no 4 MiB cap) and satisfies
 *               kira_huge_truss_buf_valid(out, len) on true return.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    populates *out.
 */
bool kira_art16_alloc_huge_buffer(size_t len,
                                  bool zero_init,
                                  kira_huge_buf_t *out) {
    if (len == 0U || out == NULL) {
        return false;
    }
    if (!kira_huge_alloc(len, zero_init, out)) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(out, len)) {
        kira_huge_free(out);
        return false;
    }
    return true;
}

/*
 * Contract: kira_art16_free_huge_buffer
 *   requires:   buf may be NULL or a valid kira_huge_buf_t.
 *   ensures:    releases mapping/heap backing and zeroes *buf.
 *   terminates: O(1).
 *   effects:    unmaps or frees buffer memory and resets *buf.
 */
void kira_art16_free_huge_buffer(kira_huge_buf_t *buf) {
    kira_huge_free(buf);
}

/*
 * Contract: kira_art16_verify_apk_huge
 *   requires:   buf != NULL, len > 0, kira_huge_truss_buf_valid(buf, len), out may be NULL.
 *   ensures:    verifies APK and embedded ELF64 .so entries inside hugepage-backed
 *               buffer and sets out->hugepage_backed when out != NULL.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    writes *out if out != NULL.
 */
kira_art16_status_t kira_art16_verify_apk_huge(const kira_huge_buf_t *buf,
                                               size_t len,
                                               kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (!kira_huge_truss_buf_valid(buf, len) || len == 0U) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    kira_art16_status_t rc = kira_art16_verify_apk((const uint8_t *)buf->ptr, len, &rep);
    rep.hugepage_backed = buf->hugepage_hint || (buf->mapped_len >= KIRA_HUGEPAGE_SIZE);
    if (out != NULL) {
        *out = rep;
    }
    return rc;
}

/*
 * Contract: kira_art16_verify_elf64_huge
 *   requires:   buf != NULL, len >= KIRA_ELF64_HDR_SIZE, kira_huge_truss_buf_valid(buf, len).
 *   ensures:    runs kira_art16_verify_elf64_strict on hugepage-backed buffer
 *               and sets out->hugepage_backed when out != NULL.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL.
 */
kira_art16_status_t kira_art16_verify_elf64_huge(const kira_huge_buf_t *buf,
                                                 size_t len,
                                                 kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (!kira_huge_truss_buf_valid(buf, len) || len < KIRA_ELF64_HDR_SIZE) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    kira_art16_status_t rc = kira_art16_verify_elf64_strict((const uint8_t *)buf->ptr, len, &rep);
    rep.hugepage_backed = buf->hugepage_hint || (buf->mapped_len >= KIRA_HUGEPAGE_SIZE);
    if (out != NULL) {
        *out = rep;
    }
    return rc;
}

/*
 * Contract: kira_art16_verify_dm_huge
 *   requires:   buf != NULL, len > 0, kira_huge_truss_buf_valid(buf, len).
 *   ensures:    runs kira_art16_verify_dm_header on hugepage-backed buffer.
 *   terminates: bounded by KIRA_ART16_DM_MAX_ENTRIES and len.
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_dm_huge(const kira_huge_buf_t *buf,
                                              size_t len,
                                              uint32_t expected_dex_crc32) {
    if (!kira_huge_truss_buf_valid(buf, len) || len == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    return kira_art16_verify_dm_header((const uint8_t *)buf->ptr, len, expected_dex_crc32);
}

/*
 * Contract: art16_build_selftest_elf
 *   requires:   buf != NULL with at least 256 writable bytes.
 *   ensures:    writes synthetic ELF64 LE header with 2 PT_LOAD + 1 PT_GNU_RELRO.
 *   terminates: O(1).
 *   effects:    writes buf[0..255].
 */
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

/*
 * Contract: art16_write_zip_lfh
 *   requires:   dst != NULL, name != NULL, payload != NULL when payload_len > 0.
 *   ensures:    writes a valid STORED ZIP Local File Header + name + extra + payload
 *               and returns total written bytes.
 *   terminates: O(name_len + payload_len).
 *   effects:    writes dst[0 .. 30 + name_len + extra_len + payload_len).
 */
static size_t art16_write_zip_lfh(uint8_t *dst,
                                  const char *name,
                                  uint16_t name_len,
                                  uint16_t extra_len,
                                  const uint8_t *payload,
                                  uint32_t payload_len) {
    uint32_t crc = (payload != NULL && payload_len > 0U)
                       ? kira_art16_crc32(payload, (size_t)payload_len)
                       : 0U;
    memset(dst, 0, KIRA_ZIP_LFH_SIZE);
    art16_wr32le(dst + 0U, KIRA_ZIP_LFH_MAGIC);
    art16_wr16le(dst + 4U, 20U);
    art16_wr16le(dst + 8U, KIRA_ZIP_METHOD_STORED);
    art16_wr32le(dst + 14U, crc);
    art16_wr32le(dst + 18U, payload_len);
    art16_wr32le(dst + 22U, payload_len);
    art16_wr16le(dst + 26U, name_len);
    art16_wr16le(dst + 28U, extra_len);
    memcpy(dst + KIRA_ZIP_LFH_SIZE, name, (size_t)name_len);
    if (extra_len > 0U) {
        memset(dst + KIRA_ZIP_LFH_SIZE + (size_t)name_len, 0, (size_t)extra_len);
    }
    if (payload != NULL && payload_len > 0U) {
        memcpy(dst + KIRA_ZIP_LFH_SIZE + (size_t)name_len + (size_t)extra_len,
               payload, (size_t)payload_len);
    }
    return KIRA_ZIP_LFH_SIZE + (size_t)name_len + (size_t)extra_len + (size_t)payload_len;
}

/*
 * Contract: kira_art16_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff cross-segment overlap, p_align congruence,
 *               hardened RELRO, and >4 MiB hugepage APK/ELF64 checks pass.
 *   terminates: O(1) fixed test suite.
 *   effects:    temporary stack and hugepage test allocations (freed before return).
 */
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

    /* 4. Hardened RELRO start mid-page inside writable PT_LOAD (0x9000..0x10000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr64le(elf + 176U + 8U, 0x5000ULL);
    art16_wr64le(elf + 176U + 16U, 0x9000ULL);
    art16_wr64le(elf + 176U + 32U, 0x5000ULL);
    art16_wr64le(elf + 176U + 40U, 0x7000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_RELRO ||
        rep.relro_aligned) {
        return -4;
    }

    /* 5. Hardened RELRO file-offset mismatch relative to containing PT_LOAD */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr64le(elf + 176U + 8U, 0x5000ULL); /* mismatched p_offset for p_vaddr 0x8000 */
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_RELRO ||
        rep.relro_aligned) {
        return -5;
    }

    /* 6. Large (> 4 MiB) 2 MiB MADV_HUGEPAGE-backed APK + ELF64-in-APK verification */
    const size_t apk_buf_size = 5U * 1024U * 1024U; /* 5 MiB (> 4 MiB, > 2 MiB THP) */
    kira_huge_buf_t huge;
    if (!kira_art16_alloc_huge_buffer(apk_buf_size, true, &huge)) {
        return -6;
    }
    if (huge.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_art16_free_huge_buffer(&huge);
        return -7;
    }

    uint8_t *apk = (uint8_t *)huge.ptr;
    const char *pad_name = "assets/blob.bin";
    const uint16_t pad_name_len = 15U;
    /* Place blob so next entry's .so payload lands at exactly 0x404000 (4 MiB + 16 KiB) */
    const char *so_name = "lib/arm64-v8a/libkira.so";
    const uint16_t so_name_len = 24U;
    const size_t so_hdr_size = KIRA_ZIP_LFH_SIZE + (size_t)so_name_len;
    const size_t target_so_data_off = 0x404000U;
    const size_t pad_payload_len = target_so_data_off - (KIRA_ZIP_LFH_SIZE + (size_t)pad_name_len) - so_hdr_size;

    size_t off = art16_write_zip_lfh(apk, pad_name, pad_name_len, 0U, NULL, (uint32_t)pad_payload_len);
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    off += art16_write_zip_lfh(apk + off, so_name, so_name_len, 0U, elf, (uint32_t)sizeof(elf));

    if (kira_art16_verify_apk_huge(&huge, off, &rep) != KIRA_ART16_OK ||
        rep.apk_so_count != 1U || !rep.zip_offset_aligned ||
        !rep.relro_aligned || !rep.p_align_congruent || !rep.hugepage_backed) {
        kira_art16_free_huge_buffer(&huge);
        return -8;
    }

    /* Misalign the .so payload inside the > 4 MiB APK by adding 4 bytes of extra_len */
    off = art16_write_zip_lfh(apk, pad_name, pad_name_len, 0U, NULL, (uint32_t)pad_payload_len);
    off += art16_write_zip_lfh(apk + off, so_name, so_name_len, 4U, elf, (uint32_t)sizeof(elf));
    if (kira_art16_verify_apk_huge(&huge, off, &rep) != KIRA_ART16_ERR_ZIP_OFFSET ||
        rep.zip_offset_aligned) {
        kira_art16_free_huge_buffer(&huge);
        return -9;
    }

    kira_art16_free_huge_buffer(&huge);
    return 0;
}

/*
 * Contract: kira_art16_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all ELF64, RELRO, APK .so, .dm, gralloc, hugepage,
 *               and Layer-3 self-tests pass.
 *   terminates: O(1) fixed test suite.
 *   effects:    temporary stack and hugepage test allocations (freed before return).
 */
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

    /* 7. Large (> 4 MiB) 2 MiB MADV_HUGEPAGE-backed .dm and ELF64 verification */
    const size_t huge_len = 5U * 1024U * 1024U;
    kira_huge_buf_t huge;
    if (!kira_art16_alloc_huge_buffer(huge_len, true, &huge)) {
        return -8;
    }
    uint8_t *huge_bytes = (uint8_t *)huge.ptr;
    size_t dm_off = art16_write_zip_lfh(huge_bytes, "primary.prof", 12U, 0U,
                                        prof_payload, (uint32_t)sizeof(prof_payload));
    if (kira_art16_verify_dm_huge(&huge, dm_off, prof_crc) != KIRA_ART16_OK ||
        kira_art16_verify_dm_huge(&huge, dm_off, prof_crc ^ 1U) != KIRA_ART16_ERR_DM_CORRUPT) {
        kira_art16_free_huge_buffer(&huge);
        return -9;
    }
    art16_build_selftest_elf(huge_bytes, 0x4000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64_huge(&huge, huge_len, &rep) != KIRA_ART16_OK ||
        !rep.hugepage_backed) {
        kira_art16_free_huge_buffer(&huge);
        return -10;
    }
    kira_art16_free_huge_buffer(&huge);

    if (kira_art16_layer3_selftest() != 0) {
        return -7;
    }

    return 0;
}
