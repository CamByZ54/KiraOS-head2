#define _POSIX_C_SOURCE 200809L

#include "kira_uad.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_UAD_HEAD_READ_LEN    4096U
#define KIRA_UAD_DMG_TRAILER_LEN  512U

#define KIRA_UAD_CAP_BASE_APP                                                \
    (KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_DISPLAY | KIRA_UAD_CAP_AUDIO |      \
     KIRA_UAD_CAP_GPU_VULKAN | KIRA_UAD_CAP_FS_SANDBOX |                     \
     KIRA_UAD_CAP_FS_PORTAL | KIRA_UAD_CAP_NET_OUTBOUND |                    \
     KIRA_UAD_CAP_IPC_PORTAL | KIRA_UAD_CAP_CLIPBOARD)

#define KIRA_UAD_CAP_CEIL_NATIVE                                             \
    (KIRA_UAD_CAP_BASE_APP | KIRA_UAD_CAP_NET_LISTEN |                       \
     KIRA_UAD_CAP_USB_HID | KIRA_UAD_CAP_CAMERA_MIC |                        \
     KIRA_UAD_CAP_EXEC_SUBPROC)

#define KIRA_UAD_CAP_CEIL_LINUX_PKG                                          \
    (KIRA_UAD_CAP_BASE_APP | KIRA_UAD_CAP_USB_HID |                          \
     KIRA_UAD_CAP_CAMERA_MIC | KIRA_UAD_CAP_EXEC_SUBPROC)

#define KIRA_UAD_CAP_CEIL_WINDOWS                                            \
    (KIRA_UAD_CAP_BASE_APP | KIRA_UAD_CAP_USB_HID |                          \
     KIRA_UAD_CAP_EXEC_SUBPROC)

#define KIRA_UAD_CAP_CEIL_ANDROID                                            \
    (KIRA_UAD_CAP_BASE_APP | KIRA_UAD_CAP_CAMERA_MIC)

#define KIRA_UAD_CAP_CEIL_MACOS                                              \
    (KIRA_UAD_CAP_BASE_APP | KIRA_UAD_CAP_USB_HID |                          \
     KIRA_UAD_CAP_CAMERA_MIC)

#define KIRA_UAD_CAP_CEIL_IOS                                                \
    (KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_DISPLAY | KIRA_UAD_CAP_AUDIO |      \
     KIRA_UAD_CAP_GPU_VULKAN | KIRA_UAD_CAP_FS_SANDBOX |                     \
     KIRA_UAD_CAP_NET_OUTBOUND | KIRA_UAD_CAP_CLIPBOARD)

#define KIRA_UAD_CAP_CEIL_METALLIB                                           \
    (KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_GPU_VULKAN)

#define KIRA_UAD_CAP_CEIL_PWA                                                \
    (KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_DISPLAY | KIRA_UAD_CAP_AUDIO |      \
     KIRA_UAD_CAP_GPU_VULKAN | KIRA_UAD_CAP_FS_SANDBOX |                     \
     KIRA_UAD_CAP_NET_OUTBOUND | KIRA_UAD_CAP_CLIPBOARD)

/*
 * Immutable first-class descriptor table in .rodata (0 B static BSS).
 * Indexed directly by kira_uad_format_t.
 */
static const kira_uad_format_desc_t k_uad_format_descs[] = {
    [KIRA_FMT_UNKNOWN] = {
        .fmt             = KIRA_FMT_UNKNOWN,
        .name            = "unknown",
        .ecosystem       = "unknown",
        .runtime_name    = "Unknown",
        .runtime_hint    = "unknown",
        .extensions      = "",
        .cap_ceiling     = 0ULL,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_KIRA] = {
        .fmt             = KIRA_FMT_KIRA,
        .name            = "kira",
        .ecosystem       = "kira",
        .runtime_name    = "Native Linux",
        .runtime_hint    = "linux-native+kira-capsule",
        .extensions      = ".kira",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_NATIVE,
        .is_apple        = false,
        .is_foreign      = false,
        .blocks_postinst = false
    },
    [KIRA_FMT_ELF64] = {
        .fmt             = KIRA_FMT_ELF64,
        .name            = "elf64",
        .ecosystem       = "linux",
        .runtime_name    = "Native Linux",
        .runtime_hint    = "linux-elf64+vulkan",
        .extensions      = ".elf",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_NATIVE,
        .is_apple        = false,
        .is_foreign      = false,
        .blocks_postinst = false
    },
    [KIRA_FMT_APPIMAGE] = {
        .fmt             = KIRA_FMT_APPIMAGE,
        .name            = "appimage",
        .ecosystem       = "linux",
        .runtime_name    = "Native Linux",
        .runtime_hint    = "linux-appimage+fuse-capsule",
        .extensions      = ".appimage",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_NATIVE,
        .is_apple        = false,
        .is_foreign      = false,
        .blocks_postinst = false
    },
    [KIRA_FMT_DEB] = {
        .fmt             = KIRA_FMT_DEB,
        .name            = "deb",
        .ecosystem       = "linux",
        .runtime_name    = "Native Linux",
        .runtime_hint    = "linux-deb+sandbox-extract",
        .extensions      = ".deb",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_LINUX_PKG,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = true
    },
    [KIRA_FMT_RPM] = {
        .fmt             = KIRA_FMT_RPM,
        .name            = "rpm",
        .ecosystem       = "linux",
        .runtime_name    = "Native Linux",
        .runtime_hint    = "linux-rpm+sandbox-extract",
        .extensions      = ".rpm",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_LINUX_PKG,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = true
    },
    [KIRA_FMT_WIN_EXE] = {
        .fmt             = KIRA_FMT_WIN_EXE,
        .name            = "win-exe",
        .ecosystem       = "windows",
        .runtime_name    = "Proton/Wine+DXVK/VKD3D",
        .runtime_hint    = "win-pe+proton-dxvk-vkd3d",
        .extensions      = ".exe",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_WINDOWS,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_WIN_MSI] = {
        .fmt             = KIRA_FMT_WIN_MSI,
        .name            = "win-msi",
        .ecosystem       = "windows",
        .runtime_name    = "Proton/Wine+DXVK/VKD3D",
        .runtime_hint    = "win-msi+proton-extract",
        .extensions      = ".msi",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_WINDOWS,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = true
    },
    [KIRA_FMT_WIN_MSIX] = {
        .fmt             = KIRA_FMT_WIN_MSIX,
        .name            = "win-msix",
        .ecosystem       = "windows",
        .runtime_name    = "Proton/Wine+DXVK/VKD3D",
        .runtime_hint    = "win-msix+proton-container",
        .extensions      = ".msix,.msixbundle",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_WINDOWS,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_ANDROID_APK] = {
        .fmt             = KIRA_FMT_ANDROID_APK,
        .name            = "android-apk",
        .ecosystem       = "android",
        .runtime_name    = "Waydroid/ART",
        .runtime_hint    = "android-apk+waydroid-art",
        .extensions      = ".apk",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_ANDROID,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_ANDROID_AAB] = {
        .fmt             = KIRA_FMT_ANDROID_AAB,
        .name            = "android-aab",
        .ecosystem       = "android",
        .runtime_name    = "Waydroid/ART",
        .runtime_hint    = "android-aab+waydroid-art",
        .extensions      = ".aab",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_ANDROID,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_ANDROID_XAPK] = {
        .fmt             = KIRA_FMT_ANDROID_XAPK,
        .name            = "android-xapk",
        .ecosystem       = "android",
        .runtime_name    = "Waydroid/ART",
        .runtime_hint    = "android-xapk+waydroid-art",
        .extensions      = ".xapk",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_ANDROID,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_MAC_DMG] = {
        .fmt             = KIRA_FMT_MAC_DMG,
        .name            = "mac-dmg",
        .ecosystem       = "macos",
        .runtime_name    = "Darling",
        .runtime_hint    = "darwin-macho+metal-vk",
        .extensions      = ".dmg",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_MACOS,
        .is_apple        = true,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_MAC_PKG] = {
        .fmt             = KIRA_FMT_MAC_PKG,
        .name            = "mac-pkg",
        .ecosystem       = "macos",
        .runtime_name    = "Darling",
        .runtime_hint    = "darwin-macho+metal-vk",
        .extensions      = ".pkg",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_MACOS,
        .is_apple        = true,
        .is_foreign      = true,
        .blocks_postinst = true
    },
    [KIRA_FMT_MAC_APP] = {
        .fmt             = KIRA_FMT_MAC_APP,
        .name            = "mac-app",
        .ecosystem       = "macos",
        .runtime_name    = "Darling",
        .runtime_hint    = "darwin-macho+metal-vk",
        .extensions      = ".app,.macho",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_MACOS,
        .is_apple        = true,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_IOS_IPA] = {
        .fmt             = KIRA_FMT_IOS_IPA,
        .name            = "ios-ipa",
        .ecosystem       = "ios",
        .runtime_name    = "touchHLE/qemu-sptm",
        .runtime_hint    = "ios-ipa+uikit-wayland",
        .extensions      = ".ipa",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_IOS,
        .is_apple        = true,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_MAC_METALLIB] = {
        .fmt             = KIRA_FMT_MAC_METALLIB,
        .name            = "mac-metallib",
        .ecosystem       = "macos",
        .runtime_name    = "Darling/Metal-VK",
        .runtime_hint    = "darwin-metallib+metal-vk",
        .extensions      = ".metallib",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_METALLIB,
        .is_apple        = true,
        .is_foreign      = true,
        .blocks_postinst = false
    },
    [KIRA_FMT_PWA] = {
        .fmt             = KIRA_FMT_PWA,
        .name            = "pwa",
        .ecosystem       = "web",
        .runtime_name    = "WebEngine/PWA",
        .runtime_hint    = "web-pwa+chromium-wayland",
        .extensions      = ".webmanifest,.pwa",
        .cap_ceiling     = KIRA_UAD_CAP_CEIL_PWA,
        .is_apple        = false,
        .is_foreign      = true,
        .blocks_postinst = false
    }
};

#define KIRA_UAD_DESC_COUNT \
    (sizeof(k_uad_format_descs) / sizeof(k_uad_format_descs[0]))

/*
 * Contract: uad_contains_bytes
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool uad_contains_bytes(const uint8_t *haystack, size_t hlen,
                               const char *needle) {
    size_t nlen;
    size_t i;

    if (!haystack || !needle) {
        return false;
    }
    nlen = strlen(needle);
    if (nlen == 0U || nlen > hlen) {
        return false;
    }
    for (i = 0U; i <= hlen - nlen; ++i) {
        if (haystack[i] == (uint8_t)needle[0] &&
            memcmp(haystack + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: uad_has_ext_ci
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool uad_has_ext_ci(const char *filename, const char *ext) {
    size_t flen;
    size_t elen;
    size_t i;
    const char *tail;

    if (!filename || !ext) {
        return false;
    }
    flen = strlen(filename);
    elen = strlen(ext);
    if (elen == 0U || flen < elen) {
        return false;
    }
    tail = filename + (flen - elen);
    for (i = 0U; i < elen; ++i) {
        unsigned char a = (unsigned char)tail[i];
        unsigned char b = (unsigned char)ext[i];
        if (tolower(a) != tolower(b)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: uad_is_macho_magic
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool uad_is_macho_magic(const uint8_t *buf, size_t len) {
    uint32_t be;

    if (len < 4U) {
        return false;
    }
    be = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
         ((uint32_t)buf[2] << 8)  | (uint32_t)buf[3];

    /* 0xFEEDFACF (Mach-O 64 BE), 0xCFFAEDFE (Mach-O 64 LE),
     * 0xFEEDFACE (Mach-O 32 BE), 0xCEFAEDFE (Mach-O 32 LE),
     * 0xCAFEBABE (Universal Fat BE), 0xBEBAFECA (Universal Fat LE),
     * 0xCAFEBABF (Universal Fat 64 BE), 0xBFBAFECA (Universal Fat 64 LE) */
    return be == 0xFEEDFACFU || be == 0xCFFAEDFEU ||
           be == 0xFEEDFACEU || be == 0xCEFAEDFEU ||
           be == 0xCAFEBABEU || be == 0xBEBAFECAU ||
           be == 0xCAFEBABFU || be == 0xBFBAFECAU;
}

/*
 * Contract: uad_is_dmg_koly
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool uad_is_dmg_koly(const uint8_t *buf, size_t len) {
    if (len >= KIRA_UAD_DMG_TRAILER_LEN &&
        memcmp(buf + (len - KIRA_UAD_DMG_TRAILER_LEN), "koly", 4U) == 0) {
        return true;
    }
    if (len >= 4U && memcmp(buf, "koly", 4U) == 0) {
        return true;
    }
    if (len >= 4U && memcmp(buf + (len - 4U), "koly", 4U) == 0) {
        return true;
    }
    return false;
}

/*
 * Contract: uad_is_pwa_manifest
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool uad_is_pwa_manifest(const uint8_t *buf, size_t len,
                                const char *filename_hint) {
    size_t i = 0U;

    while (i < len && (buf[i] == ' ' || buf[i] == '\t' ||
                       buf[i] == '\r' || buf[i] == '\n')) {
        ++i;
    }
    if (i >= len || buf[i] != '{') {
        return false;
    }
    if (!uad_contains_bytes(buf + i, len - i, "\"start_url\"")) {
        return false;
    }
    return uad_contains_bytes(buf + i, len - i, "\"display\"") ||
           uad_contains_bytes(buf + i, len - i, "\"name\"") ||
           uad_contains_bytes(buf + i, len - i, "\"short_name\"") ||
           uad_has_ext_ci(filename_hint, ".webmanifest") ||
           uad_has_ext_ci(filename_hint, ".pwa");
}

/*
 * Contract: uad_classify_zip
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static kira_uad_format_t uad_classify_zip(const uint8_t *buf, size_t len,
                                          const char *filename_hint) {
    /* Content markers first (immune to filename spoofing) */
    if (uad_contains_bytes(buf, len, "AppxManifest.xml")) {
        return KIRA_FMT_WIN_MSIX;
    }
    if (uad_contains_bytes(buf, len, "Payload/")) {
        return KIRA_FMT_IOS_IPA;
    }
    if (uad_contains_bytes(buf, len, "BundleConfig.pb") ||
        uad_contains_bytes(buf, len, "base/manifest/AndroidManifest.xml")) {
        return KIRA_FMT_ANDROID_AAB;
    }
    if (uad_contains_bytes(buf, len, "manifest.json") &&
        (uad_contains_bytes(buf, len, ".apk") ||
         uad_contains_bytes(buf, len, "xapk"))) {
        return KIRA_FMT_ANDROID_XAPK;
    }
    if (uad_contains_bytes(buf, len, "AndroidManifest.xml") ||
        uad_contains_bytes(buf, len, "classes.dex")) {
        return KIRA_FMT_ANDROID_APK;
    }
    if (uad_contains_bytes(buf, len, "Contents/MacOS/") ||
        uad_contains_bytes(buf, len, "Contents/Info.plist")) {
        return KIRA_FMT_MAC_APP;
    }

    /* Filename extension hint fallback for truncated ZIP headers */
    if (uad_has_ext_ci(filename_hint, ".msix") ||
        uad_has_ext_ci(filename_hint, ".msixbundle")) {
        return KIRA_FMT_WIN_MSIX;
    }
    if (uad_has_ext_ci(filename_hint, ".xapk")) {
        return KIRA_FMT_ANDROID_XAPK;
    }
    if (uad_has_ext_ci(filename_hint, ".aab")) {
        return KIRA_FMT_ANDROID_AAB;
    }
    if (uad_has_ext_ci(filename_hint, ".apk")) {
        return KIRA_FMT_ANDROID_APK;
    }
    if (uad_has_ext_ci(filename_hint, ".ipa")) {
        return KIRA_FMT_IOS_IPA;
    }
    if (uad_has_ext_ci(filename_hint, ".app.zip")) {
        return KIRA_FMT_MAC_APP;
    }

    return KIRA_FMT_UNKNOWN;
}

/*
 * Contract: kira_uad_classify_buf
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_uad_format_t kira_uad_classify_buf(const uint8_t *buf, size_t len,
                                        const char *filename_hint) {
    if (!buf || len == 0U) {
        return KIRA_FMT_UNKNOWN;
    }

    /* Native Kira bundle */
    if (len >= 4U && memcmp(buf, "KIRA", 4U) == 0) {
        return KIRA_FMT_KIRA;
    }

    /* ELF64 and AppImage Type 2 (ELF with AI\x02 at e_ident[8..10]) */
    if (len >= 4U && buf[0] == 0x7FU && buf[1] == 'E' &&
        buf[2] == 'L' && buf[3] == 'F') {
        if (len >= 11U && buf[8] == 'A' && buf[9] == 'I' && buf[10] == 0x02U) {
            return KIRA_FMT_APPIMAGE;
        }
        if (len == 4U || buf[4] == 2U || buf[4] == 0U) {
            return KIRA_FMT_ELF64;
        }
        return KIRA_FMT_UNKNOWN;
    }

    /* Minimal AppImage Type 2 magic buffer */
    if (len >= 3U && buf[0] == 'A' && buf[1] == 'I' && buf[2] == 0x02U) {
        return KIRA_FMT_APPIMAGE;
    }

    /* Debian .deb ar archive */
    if (len >= 8U && memcmp(buf, "!<arch>\n", 8U) == 0) {
        return KIRA_FMT_DEB;
    }

    /* RPM package */
    if (len >= 4U && buf[0] == 0xEDU && buf[1] == 0xABU &&
        buf[2] == 0xEEU && buf[3] == 0xDBU) {
        return KIRA_FMT_RPM;
    }

    /* Windows PE/MZ executable */
    if (len >= 2U && buf[0] == 'M' && buf[1] == 'Z') {
        return KIRA_FMT_WIN_EXE;
    }

    /* Windows MSI (OLE2 / Compound File Binary) */
    if (len >= 4U && buf[0] == 0xD0U && buf[1] == 0xCFU &&
        buf[2] == 0x11U && buf[3] == 0xE0U) {
        return KIRA_FMT_WIN_MSI;
    }

    /* ZIP-based app containers: MSIX, APK, AAB, XAPK, IPA, zipped macOS .app */
    if (len >= 4U && buf[0] == 'P' && buf[1] == 'K' &&
        buf[2] == 0x03U && buf[3] == 0x04U) {
        return uad_classify_zip(buf, len, filename_hint);
    }

    /* macOS XAR .pkg */
    if (len >= 4U && memcmp(buf, "xar!", 4U) == 0) {
        return KIRA_FMT_MAC_PKG;
    }

    /* Apple Metal shader library (.metallib) */
    if (len >= 4U && memcmp(buf, "MTLB", 4U) == 0) {
        return KIRA_FMT_MAC_METALLIB;
    }

    /* macOS Mach-O .app binary */
    if (uad_is_macho_magic(buf, len)) {
        return KIRA_FMT_MAC_APP;
    }

    /* macOS UDIF .dmg (koly trailer) */
    if (uad_is_dmg_koly(buf, len)) {
        return KIRA_FMT_MAC_DMG;
    }

    /* Progressive Web App manifest (.webmanifest / .pwa JSON) */
    if (uad_is_pwa_manifest(buf, len, filename_hint)) {
        return KIRA_FMT_PWA;
    }

    return KIRA_FMT_UNKNOWN;
}

/*
 * Contract: uad_pread_all
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static ssize_t uad_pread_all(int fd, uint8_t *buf, size_t max_len, off_t off) {
    size_t total = 0U;

    while (total < max_len) {
        ssize_t n = pread(fd, buf + total, max_len - total, off + (off_t)total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    return (ssize_t)total;
}

/*
 * Contract: kira_uad_classify_fd
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_uad_format_t kira_uad_classify_fd(int fd, const char *filename_hint) {
    uint8_t head[KIRA_UAD_HEAD_READ_LEN];
    ssize_t nread;
    kira_uad_format_t fmt;
    struct stat st;

    if (fd < 0) {
        return KIRA_FMT_UNKNOWN;
    }

    nread = uad_pread_all(fd, head, sizeof(head), 0);
    if (nread <= 0) {
        return KIRA_FMT_UNKNOWN;
    }

    fmt = kira_uad_classify_buf(head, (size_t)nread, filename_hint);
    if (fmt != KIRA_FMT_UNKNOWN) {
        return fmt;
    }

    /* Inspect 512-byte UDIF trailer at (file_size - 512) for .dmg images */
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= (off_t)KIRA_UAD_DMG_TRAILER_LEN) {
        uint8_t trailer[KIRA_UAD_DMG_TRAILER_LEN];
        ssize_t tread = uad_pread_all(fd, trailer, sizeof(trailer),
                                      st.st_size - (off_t)KIRA_UAD_DMG_TRAILER_LEN);
        if (tread == (ssize_t)KIRA_UAD_DMG_TRAILER_LEN &&
            memcmp(trailer, "koly", 4U) == 0) {
            return KIRA_FMT_MAC_DMG;
        }
    }

    return KIRA_FMT_UNKNOWN;
}

/*
 * Contract: kira_uad_describe
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const kira_uad_format_desc_t *kira_uad_describe(kira_uad_fmt_t fmt) {
    if (fmt < KIRA_FMT_UNKNOWN || (size_t)fmt >= KIRA_UAD_DESC_COUNT) {
        return &k_uad_format_descs[KIRA_FMT_UNKNOWN];
    }
    return &k_uad_format_descs[fmt];
}

const char *kira_uad_format_name(kira_uad_format_t fmt) {
    return kira_uad_describe(fmt)->name;
}

const char *kira_uad_runtime_name(kira_uad_format_t fmt) {
    return kira_uad_describe(fmt)->runtime_name;
}

/*
 * Contract: kira_uad_is_apple_format
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
bool kira_uad_is_apple_format(kira_uad_fmt_t fmt) {
    return kira_uad_describe(fmt)->is_apple;
}

const char *kira_uad_apple_runtime_hint(kira_uad_fmt_t fmt) {
    const kira_uad_format_desc_t *desc = kira_uad_describe(fmt);
    return desc->is_apple ? desc->runtime_hint : NULL;
}

int kira_uad_build_envelope(kira_uad_format_t fmt,
                            bool trusted_sig,
                            bool force_microvm,
                            uint64_t cap_profile,
                            uint64_t cap_manifest,
                            uint64_t cap_user_grant,
                            kira_exec_envelope_t *out) {
    const kira_uad_format_desc_t *desc;
    uint64_t ceiling;

    if (!out || fmt <= KIRA_FMT_UNKNOWN || (size_t)fmt >= KIRA_UAD_DESC_COUNT) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));
    desc    = &k_uad_format_descs[fmt];
    ceiling = desc->cap_ceiling;

    out->format                 = fmt;
    out->cap_profile            = cap_profile;
    out->cap_format_ceiling     = ceiling;
    out->cap_manifest           = cap_manifest;
    out->cap_user_grant         = cap_user_grant;
    out->cap_effective          = cap_profile & ceiling & cap_manifest & cap_user_grant;
    out->block_foreign_postinst = desc->blocks_postinst;

    if (force_microvm) {
        out->tier = KIRA_TIER_MICROVM_DISPOSABLE;
    } else if (!trusted_sig && desc->is_foreign) {
        out->tier = KIRA_TIER_MICROVM_DISPOSABLE;
    } else {
        out->tier = KIRA_TIER_CAPSULE_DISPOSABLE;
    }

    return 0;
}

/*
 * Contract: kira_uad_w32_selftest
 *   requires:   true.
 *   ensures:    runs deterministic self-test suite; returns 0 on pass or negative error code.
 *   terminates: always (fixed finite test sequence).
 *   effects:    allocates/operates on temporary local test state.
 */
int kira_uad_w32_selftest(void) {
    static const uint8_t m_kira[]     = { 'K', 'I', 'R', 'A', 0x01, 0x00 };
    static const uint8_t m_elf64[]    = { 0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t m_appimage[] = { 0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 'A', 'I', 0x02 };
    static const uint8_t m_deb[]      = { '!', '<', 'a', 'r', 'c', 'h', '>', '\n' };
    static const uint8_t m_rpm[]      = { 0xED, 0xAB, 0xEE, 0xDB, 0x03, 0x00 };
    static const uint8_t m_exe[]      = { 'M', 'Z', 0x90, 0x00 };
    static const uint8_t m_msi[]      = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    static const uint8_t m_zip_hdr[]  = { 'P', 'K', 0x03, 0x04, 0x14, 0x00 };
    static const uint8_t m_msix[]     = "PK\x03\x04\x14\x00" "AppxManifest.xml";
    static const uint8_t m_apk[]      = "PK\x03\x04\x14\x00" "AndroidManifest.xml";
    static const uint8_t m_aab[]      = "PK\x03\x04\x14\x00" "BundleConfig.pb";
    static const uint8_t m_xapk[]     = "PK\x03\x04\x14\x00" "manifest.json/base.apk";
    static const uint8_t m_ipa[]      = "PK\x03\x04\x14\x00" "Payload/Demo.app/";
    static const uint8_t m_macapp_z[] = "PK\x03\x04\x14\x00" "Demo.app/Contents/MacOS/Demo";
    static const uint8_t m_pkg[]      = { 'x', 'a', 'r', '!', 0x00, 0x1C };
    static const uint8_t m_metallib[] = { 'M', 'T', 'L', 'B', 0x01, 0x00, 0x02, 0x00 };
    static const uint8_t m_macho64[]  = { 0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00 };
    static const uint8_t m_machofat[] = { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00 };
    static const uint8_t m_pwa[]      = "{\"name\":\"KiraApp\",\"start_url\":\"/\",\"display\":\"standalone\"}";
    static const uint8_t m_junk[]     = { 0x00, 0x11, 0x22, 0x33 };

    uint8_t dmg_buf[512];
    kira_exec_envelope_t env;
    FILE *fp;
    int fd;

    memset(dmg_buf, 0, sizeof(dmg_buf));
    memcpy(dmg_buf, "koly", 4U);

    /* 1. Verify all named formats + unknown classification */
    if (kira_uad_classify_buf(m_kira, sizeof(m_kira), NULL) != KIRA_FMT_KIRA) return -1;
    if (kira_uad_classify_buf(m_elf64, sizeof(m_elf64), NULL) != KIRA_FMT_ELF64) return -2;
    if (kira_uad_classify_buf(m_appimage, sizeof(m_appimage), NULL) != KIRA_FMT_APPIMAGE) return -3;
    if (kira_uad_classify_buf(m_deb, sizeof(m_deb), NULL) != KIRA_FMT_DEB) return -4;
    if (kira_uad_classify_buf(m_rpm, sizeof(m_rpm), NULL) != KIRA_FMT_RPM) return -5;
    if (kira_uad_classify_buf(m_exe, sizeof(m_exe), NULL) != KIRA_FMT_WIN_EXE) return -6;
    if (kira_uad_classify_buf(m_msi, sizeof(m_msi), NULL) != KIRA_FMT_WIN_MSI) return -7;
    if (kira_uad_classify_buf(m_msix, sizeof(m_msix) - 1U, NULL) != KIRA_FMT_WIN_MSIX) return -8;
    if (kira_uad_classify_buf(m_apk, sizeof(m_apk) - 1U, NULL) != KIRA_FMT_ANDROID_APK) return -9;
    if (kira_uad_classify_buf(m_aab, sizeof(m_aab) - 1U, NULL) != KIRA_FMT_ANDROID_AAB) return -10;
    if (kira_uad_classify_buf(m_xapk, sizeof(m_xapk) - 1U, NULL) != KIRA_FMT_ANDROID_XAPK) return -11;
    if (kira_uad_classify_buf(dmg_buf, sizeof(dmg_buf), NULL) != KIRA_FMT_MAC_DMG) return -12;
    if (kira_uad_classify_buf(m_pkg, sizeof(m_pkg), NULL) != KIRA_FMT_MAC_PKG) return -13;
    if (kira_uad_classify_buf(m_macho64, sizeof(m_macho64), NULL) != KIRA_FMT_MAC_APP) return -14;
    if (kira_uad_classify_buf(m_machofat, sizeof(m_machofat), NULL) != KIRA_FMT_MAC_APP) return -15;
    if (kira_uad_classify_buf(m_ipa, sizeof(m_ipa) - 1U, NULL) != KIRA_FMT_IOS_IPA) return -16;

    /* Extension hint fallback for minimal ZIP headers */
    if (kira_uad_classify_buf(m_zip_hdr, sizeof(m_zip_hdr), "app.MSIX") != KIRA_FMT_WIN_MSIX) return -17;
    if (kira_uad_classify_buf(m_zip_hdr, sizeof(m_zip_hdr), "game.apk") != KIRA_FMT_ANDROID_APK) return -18;
    if (kira_uad_classify_buf(m_zip_hdr, sizeof(m_zip_hdr), "bundle.aab") != KIRA_FMT_ANDROID_AAB) return -19;
    if (kira_uad_classify_buf(m_zip_hdr, sizeof(m_zip_hdr), "pack.xapk") != KIRA_FMT_ANDROID_XAPK) return -20;
    if (kira_uad_classify_buf(m_zip_hdr, sizeof(m_zip_hdr), "mobile.ipa") != KIRA_FMT_IOS_IPA) return -21;

    /* Unknown/invalid inputs */
    if (kira_uad_classify_buf(NULL, 10U, "x.apk") != KIRA_FMT_UNKNOWN) return -22;
    if (kira_uad_classify_buf(m_junk, sizeof(m_junk), "x.exe") != KIRA_FMT_UNKNOWN) return -23;
    if (kira_uad_classify_fd(-1, "x.elf") != KIRA_FMT_UNKNOWN) return -24;

    /* 2. Verify zero-TOCTOU pread() FD classification on a 1024-byte DMG image */
    fp = tmpfile();
    if (!fp) {
        return -25;
    }
    {
        uint8_t zero_page[512];
        memset(zero_page, 0, sizeof(zero_page));
        if (fwrite(zero_page, 1U, sizeof(zero_page), fp) != sizeof(zero_page) ||
            fwrite(dmg_buf, 1U, sizeof(dmg_buf), fp) != sizeof(dmg_buf) ||
            fflush(fp) != 0) {
            fclose(fp);
            return -26;
        }
        fd = fileno(fp);
        if (kira_uad_classify_fd(fd, "disk.dmg") != KIRA_FMT_MAC_DMG) {
            fclose(fp);
            return -27;
        }
        fclose(fp);
    }

    /* 3. Verify format names & multi-ecosystem runtime mapping */
    if (strcmp(kira_uad_format_name(KIRA_FMT_IOS_IPA), "ios-ipa") != 0) return -28;
    if (strcmp(kira_uad_runtime_name(KIRA_FMT_ELF64), "Native Linux") != 0) return -29;
    if (strcmp(kira_uad_runtime_name(KIRA_FMT_WIN_EXE), "Proton/Wine+DXVK/VKD3D") != 0) return -30;
    if (strcmp(kira_uad_runtime_name(KIRA_FMT_ANDROID_APK), "Waydroid/ART") != 0) return -31;
    if (strcmp(kira_uad_runtime_name(KIRA_FMT_MAC_DMG), "Darling") != 0) return -32;
    if (strcmp(kira_uad_runtime_name(KIRA_FMT_IOS_IPA), "touchHLE/qemu-sptm") != 0) return -33;

    /* 4. Verify monotonic capability attenuation */
    if (kira_uad_build_envelope(KIRA_FMT_IOS_IPA, false, false,
                                UINT64_MAX,
                                KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_DISPLAY | KIRA_UAD_CAP_SYS_HOST_ADMIN,
                                KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_SYS_HOST_ADMIN,
                                &env) != 0) {
        return -34;
    }
    if (env.cap_effective != KIRA_UAD_CAP_COMPUTE) return -35;
    if ((env.cap_effective & KIRA_UAD_CAP_SYS_HOST_ADMIN) != 0ULL) return -36;
    if ((env.cap_effective & ~env.cap_format_ceiling) != 0ULL) return -37;
    if (env.tier != KIRA_TIER_MICROVM_DISPOSABLE) return -38;

    /* 5. Verify foreign postinst blocking for .deb, .rpm, .msi, .pkg */
    {
        static const kira_uad_format_t postinst_fmts[] = {
            KIRA_FMT_DEB, KIRA_FMT_RPM, KIRA_FMT_WIN_MSI, KIRA_FMT_MAC_PKG
        };
        size_t i;
        for (i = 0U; i < sizeof(postinst_fmts) / sizeof(postinst_fmts[0]); ++i) {
            if (kira_uad_build_envelope(postinst_fmts[i], true, false,
                                        UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                        &env) != 0) {
                return -39;
            }
            if (!env.block_foreign_postinst) {
                return -40;
            }
        }
    }

    /* 6. Verify Disposable Capsule vs MicroVM tiering */
    /* Native ELF64 -> Capsule by default, MicroVM when forced */
    if (kira_uad_build_envelope(KIRA_FMT_ELF64, false, false,
                                UINT64_MAX, UINT64_MAX, UINT64_MAX, &env) != 0 ||
        env.tier != KIRA_TIER_CAPSULE_DISPOSABLE ||
        env.block_foreign_postinst) {
        return -41;
    }
    if (kira_uad_build_envelope(KIRA_FMT_ELF64, true, true,
                                UINT64_MAX, UINT64_MAX, UINT64_MAX, &env) != 0 ||
        env.tier != KIRA_TIER_MICROVM_DISPOSABLE) {
        return -42;
    }

    /* Untrusted foreign .exe -> MicroVM; trusted/verified gaming .exe -> Capsule */
    if (kira_uad_build_envelope(KIRA_FMT_WIN_EXE, false, false,
                                UINT64_MAX, UINT64_MAX, UINT64_MAX, &env) != 0 ||
        env.tier != KIRA_TIER_MICROVM_DISPOSABLE) {
        return -43;
    }
    if (kira_uad_build_envelope(KIRA_FMT_WIN_EXE, true, false,
                                UINT64_MAX, UINT64_MAX, UINT64_MAX, &env) != 0 ||
        env.tier != KIRA_TIER_CAPSULE_DISPOSABLE) {
        return -44;
    }

    /* Error handling on invalid inputs */
    if (kira_uad_build_envelope(KIRA_FMT_UNKNOWN, true, false, 0ULL, 0ULL, 0ULL, &env) != -EINVAL) {
        return -45;
    }
    if (kira_uad_build_envelope(KIRA_FMT_KIRA, true, false, 0ULL, 0ULL, 0ULL, NULL) != -EINVAL) {
        return -46;
    }

    /* 7. Verify Apple (.app/.dmg/.pkg/.metallib/.ipa) + PWA descriptors & hints */
    if (kira_uad_classify_buf(m_metallib, sizeof(m_metallib), "default.metallib") != KIRA_FMT_MAC_METALLIB) {
        return -47;
    }
    if (kira_uad_classify_buf(m_macapp_z, sizeof(m_macapp_z) - 1U, "Demo.app.zip") != KIRA_FMT_MAC_APP) {
        return -48;
    }
    if (kira_uad_classify_buf(m_pwa, sizeof(m_pwa) - 1U, "manifest.webmanifest") != KIRA_FMT_PWA) {
        return -49;
    }
    if (!kira_uad_is_apple_format(KIRA_FMT_MAC_APP) ||
        !kira_uad_is_apple_format(KIRA_FMT_MAC_DMG) ||
        !kira_uad_is_apple_format(KIRA_FMT_MAC_PKG) ||
        !kira_uad_is_apple_format(KIRA_FMT_MAC_METALLIB) ||
        !kira_uad_is_apple_format(KIRA_FMT_IOS_IPA)) {
        return -50;
    }
    if (kira_uad_is_apple_format(KIRA_FMT_ELF64) ||
        kira_uad_is_apple_format(KIRA_FMT_WIN_EXE) ||
        kira_uad_is_apple_format(KIRA_FMT_ANDROID_APK) ||
        kira_uad_is_apple_format(KIRA_FMT_PWA) ||
        kira_uad_is_apple_format(KIRA_FMT_UNKNOWN)) {
        return -51;
    }
    if (strcmp(kira_uad_apple_runtime_hint(KIRA_FMT_MAC_APP), "darwin-macho+metal-vk") != 0 ||
        strcmp(kira_uad_apple_runtime_hint(KIRA_FMT_MAC_DMG), "darwin-macho+metal-vk") != 0 ||
        strcmp(kira_uad_apple_runtime_hint(KIRA_FMT_MAC_PKG), "darwin-macho+metal-vk") != 0 ||
        strcmp(kira_uad_apple_runtime_hint(KIRA_FMT_MAC_METALLIB), "darwin-metallib+metal-vk") != 0 ||
        strcmp(kira_uad_apple_runtime_hint(KIRA_FMT_IOS_IPA), "ios-ipa+uikit-wayland") != 0 ||
        kira_uad_apple_runtime_hint(KIRA_FMT_ELF64) != NULL ||
        kira_uad_apple_runtime_hint(KIRA_FMT_PWA) != NULL ||
        kira_uad_apple_runtime_hint(KIRA_FMT_UNKNOWN) != NULL) {
        return -52;
    }
    if (strcmp(kira_uad_format_name(KIRA_FMT_MAC_METALLIB), "mac-metallib") != 0 ||
        strcmp(kira_uad_format_name(KIRA_FMT_PWA), "pwa") != 0 ||
        strcmp(kira_uad_runtime_name(KIRA_FMT_MAC_METALLIB), "Darling/Metal-VK") != 0 ||
        strcmp(kira_uad_runtime_name(KIRA_FMT_PWA), "WebEngine/PWA") != 0) {
        return -53;
    }
    if (kira_uad_build_envelope(KIRA_FMT_MAC_METALLIB, true, false,
                                UINT64_MAX, UINT64_MAX, UINT64_MAX, &env) != 0 ||
        env.cap_effective != KIRA_UAD_CAP_CEIL_METALLIB ||
        env.tier != KIRA_TIER_CAPSULE_DISPOSABLE) {
        return -54;
    }
    if (kira_uad_build_envelope(KIRA_FMT_PWA, false, false,
                                UINT64_MAX, UINT64_MAX, UINT64_MAX, &env) != 0 ||
        env.cap_effective != KIRA_UAD_CAP_CEIL_PWA ||
        env.tier != KIRA_TIER_MICROVM_DISPOSABLE) {
        return -55;
    }

    return 0;
}
