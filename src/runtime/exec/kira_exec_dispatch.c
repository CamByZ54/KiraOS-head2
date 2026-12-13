#include "kira_exec_dispatch.h"

#include <string.h>

/* ELF64 constants */
#define KIRA_ELF_MIN_HDR_SIZE   64U
#define KIRA_ELFCLASS64         2U
#define KIRA_ELFDATA2LSB        1U
#define KIRA_ELFDATA2MSB        2U
#define KIRA_EV_CURRENT         1U
#define KIRA_ET_EXEC            2U
#define KIRA_ET_DYN             3U
#define KIRA_EM_X86_64          62U
#define KIRA_EM_AARCH64         183U

/* PE32+ constants */
#define KIRA_PE_DOS_MIN_SIZE    64U
#define KIRA_PE_SIG_SIZE        4U
#define KIRA_PE_COFF_HDR_SIZE   20U
#define KIRA_PE_OPT_MAGIC_PE32P 0x020BU
#define KIRA_PE_MACHINE_AMD64   0x8664U
#define KIRA_PE_MACHINE_ARM64   0xAA64U

/* Mach-O constants */
#define KIRA_MACHO64_MIN_SIZE   32U
#define KIRA_MH_MAGIC_64        0xFEEDFACFU
#define KIRA_FAT_MAGIC          0xCAFEBABEU
#define KIRA_FAT_MAGIC_64       0xCAFEBABFU
#define KIRA_FAT_MAX_ARCHES     32U
#define KIRA_CPU_TYPE_X86_64    0x01000007U
#define KIRA_CPU_TYPE_ARM64     0x0100000CU

/* Android DEX constants */
#define KIRA_DEX_MIN_HDR_SIZE   0x70U
#define KIRA_DEX_ENDIAN_CONST   0x12345678U
#define KIRA_DEX_REVERSE_ENDIAN 0x78563412U

/* ZIP / APK / IPA constants */
#define KIRA_ZIP_LFH_SIG        0x04034B50U
#define KIRA_ZIP_CDH_SIG        0x02014B50U
#define KIRA_ZIP_EOCD_SIG       0x06054B50U
#define KIRA_ZIP_LFH_MIN_SIZE   30U
#define KIRA_ZIP_CDH_MIN_SIZE   46U
#define KIRA_ZIP_EOCD_MIN_SIZE  22U
#define KIRA_ZIP_MAX_EOCD_SCAN  65557U
#define KIRA_ZIP_MAX_ENTRIES    4096U

static inline uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static inline uint16_t rd_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static inline uint32_t rd_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static inline uint32_t rd_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) |
           ((uint32_t)p[3]);
}

static inline bool has_range(size_t len, size_t offset, size_t needed) {
    return offset <= len && needed <= (len - offset);
}

static bool classify_elf64(const uint8_t *buf, size_t len, kira_exec_info_t *out) {
    if (len < KIRA_ELF_MIN_HDR_SIZE) {
        return false;
    }
    if (buf[0] != 0x7FU || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') {
        return false;
    }
    if (buf[4] != KIRA_ELFCLASS64 || buf[6] != KIRA_EV_CURRENT) {
        return false;
    }

    bool is_le = false;
    if (buf[5] == KIRA_ELFDATA2LSB) {
        is_le = true;
    } else if (buf[5] == KIRA_ELFDATA2MSB) {
        is_le = false;
    } else {
        return false;
    }

    uint16_t e_type = is_le ? rd_u16_le(buf + 16U) : rd_u16_be(buf + 16U);
    uint16_t e_machine = is_le ? rd_u16_le(buf + 18U) : rd_u16_be(buf + 18U);

    if (e_type != KIRA_ET_EXEC && e_type != KIRA_ET_DYN) {
        return false;
    }

    if (e_machine == KIRA_EM_X86_64) {
        out->format = KIRA_BIN_ELF64;
        out->arch = KIRA_ARCH_X86_64;
        out->route = KIRA_ROUTE_NATIVE_WX;
        out->host_native_x86_64 = true;
        out->requires_translation = false;
        out->requires_vm = false;
        out->requires_abi_shim = false;
        return true;
    }

    if (e_machine == KIRA_EM_AARCH64) {
        out->format = KIRA_BIN_ELF64;
        out->arch = KIRA_ARCH_AARCH64;
        out->route = KIRA_ROUTE_NATIVE_WX;
        out->host_native_x86_64 = false;
        out->requires_translation = true;
        out->requires_vm = false;
        out->requires_abi_shim = false;
        return true;
    }

    return false;
}

static bool classify_pe32_plus(const uint8_t *buf, size_t len, kira_exec_info_t *out) {
    if (len < KIRA_PE_DOS_MIN_SIZE) {
        return false;
    }
    if (buf[0] != 'M' || buf[1] != 'Z') {
        return false;
    }

    uint32_t e_lfanew = rd_u32_le(buf + 60U);
    if (e_lfanew < KIRA_PE_DOS_MIN_SIZE) {
        return false;
    }

    size_t pe_off = (size_t)e_lfanew;
    size_t min_pe_bytes = KIRA_PE_SIG_SIZE + KIRA_PE_COFF_HDR_SIZE + 2U;
    if (!has_range(len, pe_off, min_pe_bytes)) {
        return false;
    }

    if (buf[pe_off] != 'P' || buf[pe_off + 1U] != 'E' ||
        buf[pe_off + 2U] != 0x00U || buf[pe_off + 3U] != 0x00U) {
        return false;
    }

    size_t coff_off = pe_off + KIRA_PE_SIG_SIZE;
    uint16_t machine = rd_u16_le(buf + coff_off);
    uint16_t opt_hdr_size = rd_u16_le(buf + coff_off + 16U);
    if (opt_hdr_size < 2U) {
        return false;
    }

    size_t opt_off = coff_off + KIRA_PE_COFF_HDR_SIZE;
    if (!has_range(len, opt_off, (size_t)opt_hdr_size)) {
        return false;
    }

    uint16_t opt_magic = rd_u16_le(buf + opt_off);
    if (opt_magic != KIRA_PE_OPT_MAGIC_PE32P) {
        return false;
    }

    if (machine == KIRA_PE_MACHINE_AMD64) {
        out->format = KIRA_BIN_PE32_PLUS;
        out->arch = KIRA_ARCH_X86_64;
        out->route = KIRA_ROUTE_WIN64_SHIM;
        out->host_native_x86_64 = true;
        out->requires_translation = false;
        out->requires_vm = false;
        out->requires_abi_shim = true;
        return true;
    }

    if (machine == KIRA_PE_MACHINE_ARM64) {
        out->format = KIRA_BIN_PE32_PLUS;
        out->arch = KIRA_ARCH_AARCH64;
        out->route = KIRA_ROUTE_WIN64_SHIM;
        out->host_native_x86_64 = false;
        out->requires_translation = true;
        out->requires_vm = false;
        out->requires_abi_shim = true;
        return true;
    }

    return false;
}

static bool classify_macho64(const uint8_t *buf, size_t len, kira_exec_info_t *out) {
    if (len < KIRA_MACHO64_MIN_SIZE) {
        return false;
    }

    uint32_t magic_le = rd_u32_le(buf);
    uint32_t magic_be = rd_u32_be(buf);
    bool is_le = false;

    if (magic_le == KIRA_MH_MAGIC_64) {
        is_le = true;
    } else if (magic_be == KIRA_MH_MAGIC_64) {
        is_le = false;
    } else {
        return false;
    }

    uint32_t cputype = is_le ? rd_u32_le(buf + 4U) : rd_u32_be(buf + 4U);

    if (cputype == KIRA_CPU_TYPE_X86_64) {
        out->format = KIRA_BIN_MACHO64;
        out->arch = KIRA_ARCH_X86_64;
        out->route = KIRA_ROUTE_DARWIN_SHIM;
        out->host_native_x86_64 = true;
        out->requires_translation = false;
        out->requires_vm = false;
        out->requires_abi_shim = true;
        return true;
    }

    if (cputype == KIRA_CPU_TYPE_ARM64) {
        out->format = KIRA_BIN_MACHO64;
        out->arch = KIRA_ARCH_AARCH64;
        out->route = KIRA_ROUTE_DARWIN_SHIM;
        out->host_native_x86_64 = false;
        out->requires_translation = true;
        out->requires_vm = false;
        out->requires_abi_shim = true;
        return true;
    }

    return false;
}

static bool classify_macho_fat(const uint8_t *buf, size_t len, kira_exec_info_t *out) {
    if (len < 8U) {
        return false;
    }

    uint32_t magic_be = rd_u32_be(buf);
    size_t entry_size = 0U;

    if (magic_be == KIRA_FAT_MAGIC) {
        entry_size = 20U;
    } else if (magic_be == KIRA_FAT_MAGIC_64) {
        entry_size = 32U;
    } else {
        return false;
    }

    uint32_t nfat_arch = rd_u32_be(buf + 4U);
    if (nfat_arch == 0U || nfat_arch > KIRA_FAT_MAX_ARCHES) {
        return false;
    }

    size_t table_bytes = (size_t)nfat_arch * entry_size;
    if (!has_range(len, 8U, table_bytes)) {
        return false;
    }

    bool has_x86_64 = false;
    bool has_arm64 = false;

    for (uint32_t i = 0U; i < nfat_arch; ++i) {
        size_t off = 8U + (size_t)i * entry_size;
        uint32_t cputype = rd_u32_be(buf + off);
        if (cputype == KIRA_CPU_TYPE_X86_64) {
            has_x86_64 = true;
        } else if (cputype == KIRA_CPU_TYPE_ARM64) {
            has_arm64 = true;
        }
    }

    if (!has_x86_64 && !has_arm64) {
        return false;
    }

    out->format = KIRA_BIN_MACHO_FAT;
    out->route = KIRA_ROUTE_DARWIN_SHIM;
    out->fat_arch_count = nfat_arch;
    out->requires_vm = false;
    out->requires_abi_shim = true;

    if (has_x86_64 && has_arm64) {
        out->arch = KIRA_ARCH_UNIVERSAL;
        out->host_native_x86_64 = true;
        out->requires_translation = false;
    } else if (has_x86_64) {
        out->arch = KIRA_ARCH_X86_64;
        out->host_native_x86_64 = true;
        out->requires_translation = false;
    } else {
        out->arch = KIRA_ARCH_AARCH64;
        out->host_native_x86_64 = false;
        out->requires_translation = true;
    }

    return true;
}

static bool classify_dex(const uint8_t *buf, size_t len, kira_exec_info_t *out) {
    if (len < KIRA_DEX_MIN_HDR_SIZE) {
        return false;
    }
    if (buf[0] != 'd' || buf[1] != 'e' || buf[2] != 'x' || buf[3] != '\n') {
        return false;
    }
    if (buf[4] < '0' || buf[4] > '9' ||
        buf[5] < '0' || buf[5] > '9' ||
        buf[6] < '0' || buf[6] > '9' ||
        buf[7] != '\0') {
        return false;
    }

    uint32_t version = (uint32_t)(buf[4] - '0') * 100U +
                       (uint32_t)(buf[5] - '0') * 10U +
                       (uint32_t)(buf[6] - '0');
    if (version < 35U || version > 99U) {
        return false;
    }

    uint32_t endian_tag = rd_u32_le(buf + 40U);
    bool is_le = false;
    if (endian_tag == KIRA_DEX_ENDIAN_CONST) {
        is_le = true;
    } else if (endian_tag == KIRA_DEX_REVERSE_ENDIAN) {
        is_le = false;
    } else {
        return false;
    }

    uint32_t file_size = is_le ? rd_u32_le(buf + 32U) : rd_u32_be(buf + 32U);
    uint32_t header_size = is_le ? rd_u32_le(buf + 36U) : rd_u32_be(buf + 36U);

    if (header_size != KIRA_DEX_MIN_HDR_SIZE || file_size < KIRA_DEX_MIN_HDR_SIZE) {
        return false;
    }

    out->format = KIRA_BIN_ANDROID_DEX;
    out->arch = KIRA_ARCH_DALVIK_BYTECODE;
    out->route = KIRA_ROUTE_DALVIK_VM;
    out->host_native_x86_64 = false;
    out->requires_translation = false;
    out->requires_vm = true;
    out->requires_abi_shim = false;
    out->dex_version = version;
    return true;
}

static void inspect_zip_entry_name(const uint8_t *name, size_t name_len,
                                   bool *has_apk_marker, bool *has_ipa_marker) {
    if (name_len == 19U && memcmp(name, "AndroidManifest.xml", 19U) == 0) {
        *has_apk_marker = true;
    } else if (name_len == 11U && memcmp(name, "classes.dex", 11U) == 0) {
        *has_apk_marker = true;
    } else if (name_len >= 8U && memcmp(name, "Payload/", 8U) == 0) {
        *has_ipa_marker = true;
    }
}

static bool scan_zip_central_dir(const uint8_t *buf, size_t len,
                                 bool *has_apk_marker, bool *has_ipa_marker) {
    if (len < KIRA_ZIP_EOCD_MIN_SIZE) {
        return false;
    }

    size_t max_back = len < KIRA_ZIP_MAX_EOCD_SCAN ? len : KIRA_ZIP_MAX_EOCD_SCAN;
    size_t min_pos = len - max_back;
    size_t eocd_pos = len;

    for (size_t pos = len - KIRA_ZIP_EOCD_MIN_SIZE + 1U; pos > min_pos; --pos) {
        size_t idx = pos - 1U;
        if (rd_u32_le(buf + idx) == KIRA_ZIP_EOCD_SIG) {
            uint16_t comment_len = rd_u16_le(buf + idx + 20U);
            if (idx + KIRA_ZIP_EOCD_MIN_SIZE + (size_t)comment_len == len) {
                eocd_pos = idx;
                break;
            }
        }
    }

    if (eocd_pos == len) {
        return false;
    }

    uint32_t cd_size = rd_u32_le(buf + eocd_pos + 12U);
    uint32_t cd_offset = rd_u32_le(buf + eocd_pos + 16U);
    if (!has_range(len, (size_t)cd_offset, (size_t)cd_size)) {
        return false;
    }

    size_t pos = (size_t)cd_offset;
    size_t end = pos + (size_t)cd_size;
    uint32_t scanned = 0U;

    while (pos < end && scanned < KIRA_ZIP_MAX_ENTRIES) {
        if (!has_range(end, pos, KIRA_ZIP_CDH_MIN_SIZE)) {
            break;
        }
        if (rd_u32_le(buf + pos) != KIRA_ZIP_CDH_SIG) {
            break;
        }

        uint16_t name_len = rd_u16_le(buf + pos + 28U);
        uint16_t extra_len = rd_u16_le(buf + pos + 30U);
        uint16_t comment_len = rd_u16_le(buf + pos + 32U);
        size_t entry_total = KIRA_ZIP_CDH_MIN_SIZE + (size_t)name_len +
                             (size_t)extra_len + (size_t)comment_len;

        if (!has_range(end, pos, entry_total)) {
            break;
        }

        inspect_zip_entry_name(buf + pos + KIRA_ZIP_CDH_MIN_SIZE,
                               (size_t)name_len, has_apk_marker, has_ipa_marker);
        if (*has_apk_marker || *has_ipa_marker) {
            return true;
        }

        pos += entry_total;
        ++scanned;
    }

    return true;
}

static bool scan_zip_local_headers(const uint8_t *buf, size_t len,
                                   bool *has_apk_marker, bool *has_ipa_marker) {
    if (len < KIRA_ZIP_LFH_MIN_SIZE || rd_u32_le(buf) != KIRA_ZIP_LFH_SIG) {
        return false;
    }

    size_t pos = 0U;
    uint32_t scanned = 0U;

    while (pos < len && scanned < KIRA_ZIP_MAX_ENTRIES) {
        if (!has_range(len, pos, KIRA_ZIP_LFH_MIN_SIZE)) {
            break;
        }
        if (rd_u32_le(buf + pos) != KIRA_ZIP_LFH_SIG) {
            break;
        }

        uint16_t flags = rd_u16_le(buf + pos + 6U);
        uint32_t comp_size = rd_u32_le(buf + pos + 18U);
        uint16_t name_len = rd_u16_le(buf + pos + 26U);
        uint16_t extra_len = rd_u16_le(buf + pos + 28U);

        size_t hdr_total = KIRA_ZIP_LFH_MIN_SIZE + (size_t)name_len + (size_t)extra_len;
        if (!has_range(len, pos, hdr_total)) {
            break;
        }

        inspect_zip_entry_name(buf + pos + KIRA_ZIP_LFH_MIN_SIZE,
                               (size_t)name_len, has_apk_marker, has_ipa_marker);
        if (*has_apk_marker || *has_ipa_marker) {
            return true;
        }

        /* Cannot advance reliably past compressed payload if data descriptor bit is set. */
        if ((flags & 0x0008U) != 0U) {
            break;
        }

        if (!has_range(len, pos + hdr_total, (size_t)comp_size)) {
            break;
        }

        pos += hdr_total + (size_t)comp_size;
        ++scanned;
    }

    return true;
}

static bool classify_zip_bundle(const uint8_t *buf, size_t len, kira_exec_info_t *out) {
    if (len < KIRA_ZIP_LFH_MIN_SIZE || rd_u32_le(buf) != KIRA_ZIP_LFH_SIG) {
        return false;
    }

    bool has_apk_marker = false;
    bool has_ipa_marker = false;

    (void)scan_zip_central_dir(buf, len, &has_apk_marker, &has_ipa_marker);
    if (!has_apk_marker && !has_ipa_marker) {
        (void)scan_zip_local_headers(buf, len, &has_apk_marker, &has_ipa_marker);
    }

    if (has_apk_marker) {
        out->format = KIRA_BIN_ANDROID_APK;
        out->arch = KIRA_ARCH_DALVIK_BYTECODE;
        out->route = KIRA_ROUTE_DALVIK_VM;
        out->host_native_x86_64 = false;
        out->requires_translation = false;
        out->requires_vm = true;
        out->requires_abi_shim = false;
        return true;
    }

    if (has_ipa_marker) {
        out->format = KIRA_BIN_IOS_IPA;
        out->arch = KIRA_ARCH_AARCH64;
        out->route = KIRA_ROUTE_IPA_SANDBOX;
        out->host_native_x86_64 = false;
        out->requires_translation = true;
        out->requires_vm = false;
        out->requires_abi_shim = true;
        return true;
    }

    return false;
}

int kira_exec_classify(const uint8_t *buf, size_t len, kira_exec_info_t *out) {
    if (out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->format = KIRA_BIN_UNKNOWN;
    out->arch = KIRA_ARCH_UNKNOWN;
    out->route = KIRA_ROUTE_REJECT;

    if (buf == NULL || len < 4U) {
        return 0;
    }

    if (classify_elf64(buf, len, out)) {
        return 0;
    }
    if (classify_pe32_plus(buf, len, out)) {
        return 0;
    }
    if (classify_macho64(buf, len, out)) {
        return 0;
    }
    if (classify_macho_fat(buf, len, out)) {
        return 0;
    }
    if (classify_dex(buf, len, out)) {
        return 0;
    }
    if (classify_zip_bundle(buf, len, out)) {
        return 0;
    }

    return 0;
}

const char *kira_exec_format_name(kira_bin_format_t format) {
    switch (format) {
        case KIRA_BIN_ELF64:       return "ELF64";
        case KIRA_BIN_PE32_PLUS:   return "PE32+";
        case KIRA_BIN_MACHO64:     return "Mach-O 64";
        case KIRA_BIN_MACHO_FAT:   return "Mach-O Universal Fat";
        case KIRA_BIN_ANDROID_DEX: return "Android DEX";
        case KIRA_BIN_ANDROID_APK: return "Android APK";
        case KIRA_BIN_IOS_IPA:     return "iOS IPA";
        case KIRA_BIN_UNKNOWN:
        default:                   return "UNKNOWN";
    }
}

const char *kira_exec_route_name(kira_exec_route_t route) {
    switch (route) {
        case KIRA_ROUTE_NATIVE_WX:   return "KIRA_ROUTE_NATIVE_WX";
        case KIRA_ROUTE_WIN64_SHIM:  return "KIRA_ROUTE_WIN64_SHIM";
        case KIRA_ROUTE_DARWIN_SHIM: return "KIRA_ROUTE_DARWIN_SHIM";
        case KIRA_ROUTE_DALVIK_VM:   return "KIRA_ROUTE_DALVIK_VM";
        case KIRA_ROUTE_IPA_SANDBOX: return "KIRA_ROUTE_IPA_SANDBOX";
        case KIRA_ROUTE_REJECT:
        default:                     return "KIRA_ROUTE_REJECT";
    }
}

const char *kira_exec_arch_name(kira_bin_arch_t arch) {
    switch (arch) {
        case KIRA_ARCH_X86_64:          return "x86_64";
        case KIRA_ARCH_AARCH64:         return "aarch64";
        case KIRA_ARCH_UNIVERSAL:       return "universal(x86_64+aarch64)";
        case KIRA_ARCH_DALVIK_BYTECODE: return "dalvik-bytecode";
        case KIRA_ARCH_UNKNOWN:
        default:                        return "unknown";
    }
}
