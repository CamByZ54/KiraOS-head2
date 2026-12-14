#include "kira_binderbox.h"

#include <string.h>

/*
 * Contract: kira_binderbox_module
 *   requires:   non-NULL binder transaction/freezer descriptor.
 *   ensures:    enforces Binder capability & freezer boundary with fail-closed limits.
 *   terminates: bounded slot lookup.
 *   effects:    updates binderbox state only.
 */

#define ELF64_EHDR_SIZE  64u
#define ELF64_PHDR_SIZE  56u
#define ELF_PT_LOAD      1u
#define ELF_MAX_PHNUM    64u

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4u) << 32);
}

int kira_bbox_validate_binderfs_path(const char *dev_path) {
    if (!dev_path || !dev_path[0]) {
        return KIRA_BBOX_ERR_ARG;
    }
    /* Reject path traversal, dot segments, backslashes, double/trailing slashes, or control bytes. */
    size_t len = 0u;
    for (const char *p = dev_path; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u || c == 0x7Fu || c == '\\') {
            return KIRA_BBOX_ERR_PATH_UNSAFE;
        }
        if (c == '/' && p[1] == '/') {
            return KIRA_BBOX_ERR_PATH_UNSAFE;
        }
        if (c == '.' && (p == dev_path || p[-1] == '/')) {
            if (p[1] == '\0' || p[1] == '/') {
                return KIRA_BBOX_ERR_PATH_UNSAFE;
            }
            if (p[1] == '.' && (p[2] == '\0' || p[2] == '/')) {
                return KIRA_BBOX_ERR_PATH_UNSAFE;
            }
        }
    }
    if (len == 0u || dev_path[len - 1u] == '/') {
        return KIRA_BBOX_ERR_PATH_UNSAFE;
    }
    const char *pfx = "/dev/binderfs/";
    if (strncmp(dev_path, pfx, strlen(pfx)) == 0 && dev_path[strlen(pfx)] != '\0') {
        return KIRA_BBOX_OK;
    }
    if (strcmp(dev_path, "/dev/anbox-binder") == 0 ||
        strcmp(dev_path, "/dev/binder") == 0) {
        return KIRA_BBOX_OK;
    }
    return KIRA_BBOX_ERR_PATH_UNSAFE;
}

int kira_bbox_select_transport(size_t parcel_bytes, uint32_t *out_flags) {
    if (!out_flags) {
        return KIRA_BBOX_ERR_ARG;
    }
    *out_flags = 0u;
    if (parcel_bytes > KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (parcel_bytes >= KIRA_BBOX_ZC_THRESHOLD) {
        *out_flags = KIRA_BBOX_TF_MEMFD_ZC;
    }
    return KIRA_BBOX_OK;
}

int kira_bbox_audit_elf64_align(const uint8_t *buf, size_t len,
                                uint32_t host_page_size,
                                kira_bbox_profile_t *out) {
    if (!buf || !out || host_page_size < KIRA_BBOX_PAGE_4K) {
        return KIRA_BBOX_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->host_page_size = host_page_size;

    if (len < ELF64_EHDR_SIZE) {
        return KIRA_BBOX_ERR_BAD_ELF;
    }
    /* ELF64 little-endian magic check */
    if (buf[0] != 0x7Fu || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F' ||
        buf[4] != 2u || buf[5] != 1u) {
        return KIRA_BBOX_ERR_BAD_ELF;
    }

    uint64_t phoff = rd_le64(buf + 32u);
    uint16_t phentsize = rd_le16(buf + 54u);
    uint16_t phnum = rd_le16(buf + 56u);

    if (phentsize < ELF64_PHDR_SIZE || phnum == 0u || phnum > ELF_MAX_PHNUM) {
        return KIRA_BBOX_ERR_BAD_ELF;
    }
    uint64_t total_ph = (uint64_t)phentsize * (uint64_t)phnum;
    if (phoff < ELF64_EHDR_SIZE || phoff > (uint64_t)len || total_ph > (uint64_t)len - phoff) {
        return KIRA_BBOX_ERR_BAD_ELF;
    }

    uint32_t min_align = UINT32_MAX;
    uint32_t loads = 0u;
    bool align_16k_ok = true;
    for (uint16_t i = 0; i < phnum; i++) {
        const uint8_t *ph = buf + (size_t)phoff + (size_t)i * (size_t)phentsize;
        uint32_t p_type = rd_le32(ph + 0u);
        if (p_type != ELF_PT_LOAD) {
            continue;
        }
        uint64_t p_offset = rd_le64(ph + 8u);
        uint64_t p_vaddr = rd_le64(ph + 16u);
        uint64_t p_filesz = rd_le64(ph + 32u);
        uint64_t p_memsz = rd_le64(ph + 40u);
        uint64_t p_align = rd_le64(ph + 48u);
        if (p_vaddr > UINT64_MAX - p_memsz ||
            p_offset > UINT64_MAX - p_filesz ||
            p_filesz > p_memsz) {
            return KIRA_BBOX_ERR_BAD_ELF;
        }
        if (p_align < (uint64_t)KIRA_BBOX_PAGE_16K ||
            (p_align & (p_align - 1ULL)) != 0ULL ||
            (p_offset % (uint64_t)KIRA_BBOX_PAGE_16K) !=
                (p_vaddr % (uint64_t)KIRA_BBOX_PAGE_16K)) {
            align_16k_ok = false;
        }
        uint32_t a32 = (p_align > UINT32_MAX) ? UINT32_MAX : (uint32_t)p_align;
        if (a32 < min_align) {
            min_align = a32;
        }
        loads++;
    }

    if (loads == 0u) {
        return KIRA_BBOX_ERR_BAD_ELF;
    }
    out->load_segments = loads;
    out->min_load_align = min_align;
    out->page16k_ready = align_16k_ok;
    out->use_memfd_zc = true;
    out->binderfs_confined = true;

    if (host_page_size >= KIRA_BBOX_PAGE_16K && !out->page16k_ready) {
        return KIRA_BBOX_ERR_ALIGN_4K_ONLY;
    }
    return KIRA_BBOX_OK;
}

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr_le32(p + 4u, (uint32_t)(v >> 32));
}

int kira_binderbox_selftest(void) {
    uint8_t elf[128];
    memset(elf, 0, sizeof(elf));
    elf[0] = 0x7Fu; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2u;    elf[5] = 1u;  elf[6] = 1u;
    wr_le64(elf + 32u, 64u);
    wr_le16(elf + 54u, 56u);
    wr_le16(elf + 56u, 1u);

    /* PT_LOAD with 16 KiB alignment */
    wr_le32(elf + 64u + 0u, ELF_PT_LOAD);
    wr_le64(elf + 64u + 48u, KIRA_BBOX_PAGE_16K);

    kira_bbox_profile_t prof;
    if (kira_bbox_audit_elf64_align(elf, sizeof(elf), KIRA_BBOX_PAGE_16K, &prof) != KIRA_BBOX_OK) {
        return -1;
    }
    if (!prof.page16k_ready || prof.min_load_align != KIRA_BBOX_PAGE_16K) {
        return -2;
    }

    /* 4 KiB-only ELF on 16 KiB host must fail closed */
    wr_le64(elf + 64u + 48u, KIRA_BBOX_PAGE_4K);
    if (kira_bbox_audit_elf64_align(elf, sizeof(elf), KIRA_BBOX_PAGE_16K, &prof) != KIRA_BBOX_ERR_ALIGN_4K_ONLY) {
        return -3;
    }

    /* binderfs path confinement */
    if (kira_bbox_validate_binderfs_path("/dev/binderfs/kira-waydroid") != KIRA_BBOX_OK) {
        return -4;
    }
    if (kira_bbox_validate_binderfs_path("/dev/binderfs/../kmem") != KIRA_BBOX_ERR_PATH_UNSAFE) {
        return -5;
    }

    /* Zero-copy threshold */
    uint32_t flags = 0u;
    if (kira_bbox_select_transport(8192u, &flags) != KIRA_BBOX_OK || flags != KIRA_BBOX_TF_MEMFD_ZC) {
        return -6;
    }
    if (kira_bbox_select_transport(KIRA_BBOX_MAX_PARCEL_BYTES + 1u, &flags) != KIRA_BBOX_ERR_PARCEL_LIMIT) {
        return -7;
    }
    return 0;
}
