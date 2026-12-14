#define _POSIX_C_SOURCE 200809L

#include "kira_shot.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_SHOT_FD_WINDOW_BYTES  8192U
#define KIRA_SHOT_DMG_TRAILER_SIZE 512U

/*
 * Contract: ks_rd_u16_le
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static uint16_t ks_rd_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint16_t ks_rd_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t ks_rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

/*
 * Contract: ks_rd_u32_be
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static uint32_t ks_rd_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) |
           (uint32_t)p[3];
}

static char ks_tolower_ascii(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

/*
 * Contract: ks_copy_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void ks_copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t i = 0;
    if (dst_cap == 0U) {
        return;
    }
    while (src[i] != '\0' && i + 1U < dst_cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/*
 * Contract: ks_find_ext
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static const char *ks_find_ext(const char *path) {
    const char *last_dot = NULL;
    if (path == NULL) {
        return NULL;
    }
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            last_dot = NULL;
        } else if (*p == '.') {
            last_dot = p;
        }
    }
    return last_dot;
}

/*
 * Contract: ks_ext_eq
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ks_ext_eq(const char *ext, const char *lit) {
    size_t i = 0;
    if (ext == NULL || lit == NULL) {
        return false;
    }
    while (ext[i] != '\0' && lit[i] != '\0') {
        if (ks_tolower_ascii(ext[i]) != ks_tolower_ascii(lit[i])) {
            return false;
        }
        i++;
    }
    return ext[i] == '\0' && lit[i] == '\0';
}

/*
 * Contract: ks_bytes_contains
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ks_bytes_contains(const uint8_t *hay, size_t hay_len,
                              const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || hay_len < nlen) {
        return false;
    }
    for (size_t i = 0; i + nlen <= hay_len; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: ks_name_has_traversal
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ks_name_has_traversal(const uint8_t *name, size_t nlen) {
    if (nlen == 0U) {
        return false;
    }
    if (name[0] == '/' || name[0] == '\\') {
        return true;
    }
    for (size_t i = 0; i + 2U < nlen; i++) {
        if (name[i] == '.' && name[i + 1U] == '.' &&
            (name[i + 2U] == '/' || name[i + 2U] == '\\')) {
            return true;
        }
    }
    if (nlen >= 2U && name[nlen - 2U] == '.' && name[nlen - 1U] == '.') {
        if (nlen == 2U || name[nlen - 3U] == '/' || name[nlen - 3U] == '\\') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: ks_is_claimed_passive_ext
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ks_is_claimed_passive_ext(const char *ext) {
    return ks_ext_eq(ext, ".pdf") ||
           ks_ext_eq(ext, ".png") ||
           ks_ext_eq(ext, ".jpg") ||
           ks_ext_eq(ext, ".jpeg");
}

static bool ks_is_ole2(const uint8_t *buf, size_t len) {
    static const uint8_t k_ole2[8] = {
        0xD0U, 0xCFU, 0x11U, 0xE0U, 0xA1U, 0xB1U, 0x1AU, 0xE1U
    };
    return len >= sizeof(k_ole2) && memcmp(buf, k_ole2, sizeof(k_ole2)) == 0;
}

/*
 * Contract: ks_is_elf
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ks_is_elf(const uint8_t *buf, size_t len) {
    return len >= 4U &&
           buf[0] == 0x7FU && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F';
}

static bool ks_is_mz(const uint8_t *buf, size_t len) {
    return len >= 2U && buf[0] == 'M' && buf[1] == 'Z';
}

static bool ks_is_zip(const uint8_t *buf, size_t len) {
    if (len < 4U) {
        return false;
    }
    return (buf[0] == 'P' && buf[1] == 'K' &&
            ((buf[2] == 0x03U && buf[3] == 0x04U) ||
             (buf[2] == 0x05U && buf[3] == 0x06U)));
}

/*
 * Contract: ks_is_dmg
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ks_is_dmg(const uint8_t *buf, size_t len) {
    if (len >= KIRA_SHOT_DMG_TRAILER_SIZE &&
        memcmp(buf + (len - KIRA_SHOT_DMG_TRAILER_SIZE), "koly", 4U) == 0) {
        return true;
    }
    if (len >= 4U && memcmp(buf, "koly", 4U) == 0) {
        return true;
    }
    return false;
}

static bool ks_is_macho(const uint8_t *buf, size_t len) {
    uint32_t m;
    if (len < 4U) {
        return false;
    }
    m = ks_rd_u32_be(buf);
    return m == 0xFEEDFACEU || m == 0xFEEDFACFU ||
           m == 0xCEFAEDFEU || m == 0xCFFAEDFEU ||
           m == 0xCAFEBABEU || m == 0xBEBAFECAU;
}

/*
 * Contract: ks_is_pdf
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ks_is_pdf(const uint8_t *buf, size_t len) {
    return len >= 5U && memcmp(buf, "%PDF-", 5U) == 0;
}

static void ks_inspect_pe(const uint8_t *buf, size_t len,
                          kira_shot_card_t *out) {
    ks_copy_str(out->format_label, sizeof(out->format_label), "pe-exe");
    ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                "kira-win32-wine-capsule");
    ks_copy_str(out->abi_label, sizeof(out->abi_label), "pe32+");
    out->risk_score = 45U;

    if (len >= 0x40U) {
        uint32_t pe_off = ks_rd_u32_le(buf + 0x3CU);
        if (pe_off <= len - 24U &&
            buf[pe_off] == 'P' && buf[pe_off + 1U] == 'E' &&
            buf[pe_off + 2U] == 0U && buf[pe_off + 3U] == 0U) {
            uint16_t machine = ks_rd_u16_le(buf + pe_off + 4U);
            uint16_t chars = ks_rd_u16_le(buf + pe_off + 22U);
            if ((chars & 0x2000U) != 0U) {
                ks_copy_str(out->format_label, sizeof(out->format_label),
                            "pe-dll");
            }
            if (machine == 0xAA64U) {
                ks_copy_str(out->abi_label, sizeof(out->abi_label), "arm64");
            } else {
                ks_copy_str(out->abi_label, sizeof(out->abi_label), "pe32+");
            }
        }
    }
}

/*
 * Contract: ks_inspect_elf
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static void ks_inspect_elf(const uint8_t *buf, size_t len, const char *ext,
                           kira_shot_card_t *out) {
    bool is_appimage = ks_ext_eq(ext, ".appimage");
    if (!is_appimage && len >= 11U &&
        buf[8] == 'A' && buf[9] == 'I' &&
        (buf[10] == 0x01U || buf[10] == 0x02U)) {
        is_appimage = true;
    }

    if (is_appimage) {
        ks_copy_str(out->format_label, sizeof(out->format_label),
                    "appimage-elf");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-appimage-capsule");
        out->risk_score = 35U;
    } else {
        ks_copy_str(out->format_label, sizeof(out->format_label), "elf");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-linux-native");
        out->risk_score = 25U;
    }

    if (len >= 20U) {
        uint8_t ei_data = buf[5];
        uint16_t e_machine = (ei_data == 2U) ? ks_rd_u16_be(buf + 18U)
                                             : ks_rd_u16_le(buf + 18U);
        if (e_machine == 62U || e_machine == 3U) {
            ks_copy_str(out->abi_label, sizeof(out->abi_label), "x86_64");
        } else if (e_machine == 183U || e_machine == 40U) {
            ks_copy_str(out->abi_label, sizeof(out->abi_label), "arm64");
        } else {
            ks_copy_str(out->abi_label, sizeof(out->abi_label), "unknown");
        }
    }
}

/*
 * Contract: ks_inspect_zip
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static void ks_inspect_zip(const uint8_t *buf, size_t len, const char *ext,
                           kira_shot_card_t *out) {
    bool has_apk = ks_ext_eq(ext, ".apk");
    bool has_ipa = ks_ext_eq(ext, ".ipa");
    bool has_msix = ks_ext_eq(ext, ".msix") || ks_ext_eq(ext, ".appx");

    for (size_t pos = 0; pos + 4U <= len; ) {
        if (buf[pos] == 'P' && buf[pos + 1U] == 'K' &&
            buf[pos + 2U] == 0x03U && buf[pos + 3U] == 0x04U &&
            pos + 30U <= len) {
            uint16_t fname_len = ks_rd_u16_le(buf + pos + 26U);
            size_t avail = len - (pos + 30U);
            size_t flen = ((size_t)fname_len < avail) ? (size_t)fname_len : avail;
            const uint8_t *name = buf + pos + 30U;

            if (ks_name_has_traversal(name, flen)) {
                out->path_traversal_detected = true;
            }
            if (ks_bytes_contains(name, flen, "AndroidManifest.xml") ||
                ks_bytes_contains(name, flen, "classes.dex")) {
                has_apk = true;
            }
            if (ks_bytes_contains(name, flen, "Payload/") ||
                ks_bytes_contains(name, flen, "Info.plist")) {
                has_ipa = true;
            }
            if (ks_bytes_contains(name, flen, "AppxManifest.xml")) {
                has_msix = true;
            }
            pos += 30U + flen;
        } else if (buf[pos] == 'P' && buf[pos + 1U] == 'K' &&
                   buf[pos + 2U] == 0x01U && buf[pos + 3U] == 0x02U &&
                   pos + 46U <= len) {
            uint16_t fname_len = ks_rd_u16_le(buf + pos + 28U);
            size_t avail = len - (pos + 46U);
            size_t flen = ((size_t)fname_len < avail) ? (size_t)fname_len : avail;
            const uint8_t *name = buf + pos + 46U;

            if (ks_name_has_traversal(name, flen)) {
                out->path_traversal_detected = true;
            }
            if (ks_bytes_contains(name, flen, "AndroidManifest.xml") ||
                ks_bytes_contains(name, flen, "classes.dex")) {
                has_apk = true;
            }
            if (ks_bytes_contains(name, flen, "Payload/") ||
                ks_bytes_contains(name, flen, "Info.plist")) {
                has_ipa = true;
            }
            if (ks_bytes_contains(name, flen, "AppxManifest.xml")) {
                has_msix = true;
            }
            pos += 46U + flen;
        } else {
            pos++;
        }
    }

    if (has_apk) {
        ks_copy_str(out->format_label, sizeof(out->format_label), "apk");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-android-art-capsule");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "dalvik");
        out->risk_score = 40U;
    } else if (has_ipa) {
        ks_copy_str(out->format_label, sizeof(out->format_label), "ipa");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-darwin-ipa-capsule");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "macho");
        out->risk_score = 45U;
    } else if (has_msix) {
        ks_copy_str(out->format_label, sizeof(out->format_label), "msix");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-msix-wine-capsule");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "pe32+");
        out->risk_score = 40U;
    } else {
        ks_copy_str(out->format_label, sizeof(out->format_label), "zip");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-archive-sandbox");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "unknown");
        out->risk_score = 20U;
    }
}

/*
 * Contract: kira_shot_inspect_buf
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_shot_inspect_buf(const uint8_t *buf, size_t len,
                          const char *filename_hint, kira_shot_card_t *out) {
    const char *ext;
    bool is_mz_magic;
    bool is_elf_magic;
    bool is_zip_magic;

    if (buf == NULL || out == NULL || len == 0U) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));
    out->magic = KIRA_SHOT_MAGIC;
    out->file_size = (uint64_t)len;
    ks_copy_str(out->format_label, sizeof(out->format_label), "unknown");
    ks_copy_str(out->runtime_label, sizeof(out->runtime_label), "unclassified");
    ks_copy_str(out->abi_label, sizeof(out->abi_label), "unknown");
    out->risk_score = 10U;

    ext = ks_find_ext(filename_hint);
    is_mz_magic = ks_is_mz(buf, len);
    is_elf_magic = ks_is_elf(buf, len);
    is_zip_magic = ks_is_zip(buf, len);

    if (is_mz_magic) {
        ks_inspect_pe(buf, len, out);
    } else if (ks_is_ole2(buf, len)) {
        ks_copy_str(out->format_label, sizeof(out->format_label), "ole2-msi");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-msi-wine-capsule");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "pe32+");
        out->risk_score = 50U;
    } else if (is_elf_magic) {
        ks_inspect_elf(buf, len, ext, out);
    } else if (is_zip_magic) {
        ks_inspect_zip(buf, len, ext, out);
    } else if (ks_is_dmg(buf, len)) {
        ks_copy_str(out->format_label, sizeof(out->format_label), "dmg");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-darwin-dmg-capsule");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "macho");
        out->risk_score = 45U;
    } else if (ks_is_macho(buf, len)) {
        ks_copy_str(out->format_label, sizeof(out->format_label), "macho");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-darwin-capsule");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "macho");
        out->risk_score = 40U;
    } else if (ks_is_pdf(buf, len)) {
        ks_copy_str(out->format_label, sizeof(out->format_label), "pdf");
        ks_copy_str(out->runtime_label, sizeof(out->runtime_label),
                    "kira-pdf-viewer-sandbox");
        ks_copy_str(out->abi_label, sizeof(out->abi_label), "pdf");
        out->risk_score = 15U;
    }

    if (ks_is_claimed_passive_ext(ext) &&
        (is_mz_magic || is_elf_magic || is_zip_magic)) {
        out->polyglot_detected = true;
        if (out->risk_score < 90U) {
            out->risk_score = 90U;
        }
    }

    if (out->path_traversal_detected) {
        if (out->risk_score < 90U) {
            out->risk_score = 90U;
        }
        if (out->polyglot_detected) {
            out->risk_score = 100U;
        }
    }

    if (out->risk_score > 100U) {
        out->risk_score = 100U;
    }

    out->recommended_microvm = out->polyglot_detected ||
                               out->path_traversal_detected ||
                               (out->risk_score >= 60U);
    return 0;
}

/*
 * Contract: ks_pread_exact
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static int ks_pread_exact(int fd, uint8_t *dst, size_t n, off_t off) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = pread(fd, dst + done, n - done, off + (off_t)done);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (r == 0) {
            return -EIO;
        }
        done += (size_t)r;
    }
    return 0;
}

/*
 * Contract: kira_shot_inspect_fd
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_shot_inspect_fd(int fd, const char *filename_hint,
                         kira_shot_card_t *out) {
    struct stat st;
    uint8_t window[KIRA_SHOT_FD_WINDOW_BYTES];
    size_t inspect_len;
    int rc;

    if (fd < 0 || out == NULL) {
        return -EINVAL;
    }
    if (fstat(fd, &st) != 0) {
        return -errno;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0) {
        return -EINVAL;
    }

    if ((size_t)st.st_size <= sizeof(window)) {
        inspect_len = (size_t)st.st_size;
        rc = ks_pread_exact(fd, window, inspect_len, 0);
        if (rc != 0) {
            return rc;
        }
    } else {
        size_t head_len = sizeof(window) - KIRA_SHOT_DMG_TRAILER_SIZE;
        rc = ks_pread_exact(fd, window, head_len, 0);
        if (rc != 0) {
            return rc;
        }
        rc = ks_pread_exact(fd, window + head_len, KIRA_SHOT_DMG_TRAILER_SIZE,
                            st.st_size - (off_t)KIRA_SHOT_DMG_TRAILER_SIZE);
        if (rc != 0) {
            return rc;
        }
        inspect_len = sizeof(window);
    }

    rc = kira_shot_inspect_buf(window, inspect_len, filename_hint, out);
    if (rc == 0) {
        out->file_size = (uint64_t)st.st_size;
    }
    return rc;
}

/*
 * Contract: ks_build_zip_entry
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static size_t ks_build_zip_entry(uint8_t *dst, size_t cap, const char *name) {
    size_t nlen = strlen(name);
    if (cap < 30U + nlen) {
        return 0U;
    }
    memset(dst, 0, 30U);
    dst[0] = 'P';
    dst[1] = 'K';
    dst[2] = 0x03U;
    dst[3] = 0x04U;
    dst[26] = (uint8_t)(nlen & 0xFFU);
    dst[27] = (uint8_t)((nlen >> 8U) & 0xFFU);
    memcpy(dst + 30U, name, nlen);
    return 30U + nlen;
}

/*
 * Contract: kira_shot_w32_selftest
 *   requires:   true.
 *   ensures:    runs deterministic self-test suite; returns 0 on pass or negative error code.
 *   terminates: always (fixed finite test sequence).
 *   effects:    allocates/operates on temporary local test state.
 */
int kira_shot_w32_selftest(void) {
    kira_shot_card_t card;
    int rc;

    /* 1. PE (.exe) x86_64 -> pe32+ */
    {
        uint8_t pe[128];
        memset(pe, 0, sizeof(pe));
        pe[0] = 'M';
        pe[1] = 'Z';
        pe[0x3C] = 0x40U;
        pe[0x40] = 'P';
        pe[0x41] = 'E';
        pe[0x44] = 0x64U;
        pe[0x45] = 0x86U;
        rc = kira_shot_inspect_buf(pe, sizeof(pe), "setup.exe", &card);
        if (rc != 0 || card.magic != KIRA_SHOT_MAGIC ||
            strcmp(card.format_label, "pe-exe") != 0 ||
            strcmp(card.abi_label, "pe32+") != 0 ||
            card.polyglot_detected || card.path_traversal_detected) {
            return -1;
        }
    }

    /* 2. ELF x86_64 */
    {
        uint8_t elf[64];
        memset(elf, 0, sizeof(elf));
        elf[0] = 0x7FU;
        elf[1] = 'E';
        elf[2] = 'L';
        elf[3] = 'F';
        elf[5] = 1U;  /* little-endian */
        elf[18] = 62U; /* EM_X86_64 */
        rc = kira_shot_inspect_buf(elf, sizeof(elf), "tool.bin", &card);
        if (rc != 0 || strcmp(card.format_label, "elf") != 0 ||
            strcmp(card.abi_label, "x86_64") != 0 ||
            card.polyglot_detected || card.recommended_microvm) {
            return -2;
        }
    }

    /* 3. APK (ZIP with AndroidManifest.xml) */
    {
        uint8_t apk[128];
        size_t n = ks_build_zip_entry(apk, sizeof(apk), "AndroidManifest.xml");
        rc = kira_shot_inspect_buf(apk, n, "app.apk", &card);
        if (rc != 0 || strcmp(card.format_label, "apk") != 0 ||
            strcmp(card.abi_label, "dalvik") != 0 ||
            card.path_traversal_detected || card.polyglot_detected) {
            return -3;
        }
    }

    /* 4. DMG (512-byte koly trailer) */
    {
        uint8_t dmg[512];
        memset(dmg, 0, sizeof(dmg));
        memcpy(dmg, "koly", 4U);
        rc = kira_shot_inspect_buf(dmg, sizeof(dmg), "installer.dmg", &card);
        if (rc != 0 || strcmp(card.format_label, "dmg") != 0 ||
            strcmp(card.abi_label, "macho") != 0 ||
            card.polyglot_detected) {
            return -4;
        }
    }

    /* 5. PDF */
    {
        static const uint8_t k_pdf[] = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n";
        rc = kira_shot_inspect_buf(k_pdf, sizeof(k_pdf) - 1U, "doc.pdf", &card);
        if (rc != 0 || strcmp(card.format_label, "pdf") != 0 ||
            strcmp(card.abi_label, "pdf") != 0 ||
            card.polyglot_detected || card.recommended_microvm) {
            return -5;
        }
    }

    /* 6. Polyglot trap: .pdf extension with MZ magic */
    {
        uint8_t poly[64];
        memset(poly, 0, sizeof(poly));
        poly[0] = 'M';
        poly[1] = 'Z';
        rc = kira_shot_inspect_buf(poly, sizeof(poly), "invoice.pdf", &card);
        if (rc != 0 || !card.polyglot_detected ||
            card.risk_score < 85U || !card.recommended_microvm) {
            return -6;
        }
    }

    /* 7. Path traversal trap: ../ inside ZIP header */
    {
        uint8_t evil_zip[128];
        size_t n = ks_build_zip_entry(evil_zip, sizeof(evil_zip),
                                      "../../etc/cron.d/pwn");
        rc = kira_shot_inspect_buf(evil_zip, n, "bundle.apk", &card);
        if (rc != 0 || !card.path_traversal_detected ||
            card.risk_score < 85U || !card.recommended_microvm) {
            return -7;
        }
    }

    /* 8. Argument validation */
    {
        uint8_t dummy[4] = {0x7FU, 'E', 'L', 'F'};
        if (kira_shot_inspect_buf(NULL, 16U, "null.bin", &card) != -EINVAL ||
            kira_shot_inspect_buf(dummy, 0U, "empty.bin", &card) != -EINVAL ||
            kira_shot_inspect_fd(-1, "badfd.bin", &card) != -EINVAL) {
            return -9;
        }
    }

    return 0;
}
