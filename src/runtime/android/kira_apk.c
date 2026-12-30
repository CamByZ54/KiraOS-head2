#define _POSIX_C_SOURCE 200809L

#include "kira_apk.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Contract: kira_apk_module
 *   requires:   non-NULL APK buffer/path and valid bounds.
 *   ensures:    parses ZIP/APK manifest headers with overflow-safe central-dir checks.
 *   terminates: bounded by ZIP entry count.
 *   effects:    writes parsed APK info struct only.
 */

/* ZIP structure signatures (little-endian) */
#define ZIP_SIG_LFH  0x04034b50u
#define ZIP_SIG_CDFH 0x02014b50u
#define ZIP_SIG_EOCD 0x06054b50u

#define ZIP_LFH_FIXED_LEN  30u
#define ZIP_CDFH_FIXED_LEN 46u
#define ZIP_EOCD_FIXED_LEN 22u
#define ZIP_MAX_COMMENT    65535u
#define ZIP_MAX_ENTRY_NAME 4096u

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: has_prefix
 *   requires:   str != NULL, prefix != NULL.
 *   ensures:    returns true iff str[0..len-1] starts with prefix.
 *   terminates: O(strlen(prefix)).
 *   effects:    none (pure).
 */
static bool has_prefix(const char *str, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    return len >= plen && memcmp(str, prefix, plen) == 0;
}

/*
 * Contract: has_suffix
 *   requires:   str != NULL, suffix != NULL.
 *   ensures:    returns true iff str[0..len-1] ends with suffix.
 *   terminates: O(strlen(suffix)).
 *   effects:    none (pure).
 */
static bool has_suffix(const char *str, size_t len, const char *suffix) {
    size_t slen = strlen(suffix);
    return len >= slen && memcmp(str + (len - slen), suffix, slen) == 0;
}

/*
 * Contract: has_control_chars
 *   requires:   none (returns true if str == NULL).
 *   ensures:    returns true iff str contains any byte < 0x20 or == 0x7F.
 *   terminates: O(strlen(str)).
 *   effects:    none (pure).
 */
static bool has_control_chars(const char *str) {
    if (!str) {
        return true;
    }
    for (const char *p = str; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u || c == 0x7fu) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: has_dotdot_segment
 *   requires:   none (returns true if path == NULL).
 *   ensures:    returns true iff path contains a ".." segment bounded by '/'/'\\' or ends.
 *   terminates: O(strlen(path)).
 *   effects:    none (pure).
 */
static bool has_dotdot_segment(const char *path) {
    if (!path) {
        return true;
    }
    size_t len = strlen(path);
    for (size_t i = 0; i < len; ++i) {
        if (path[i] == '.' && i + 1 < len && path[i + 1] == '.') {
            bool prev_slash = (i == 0 || path[i - 1] == '/' || path[i - 1] == '\\');
            bool next_slash = (i + 2 == len || path[i + 2] == '/' || path[i + 2] == '\\');
            if (prev_slash && next_slash) {
                return true;
            }
        }
    }
    return false;
}

/*
 * Contract: hex_val
 *   requires:   none.
 *   ensures:    returns 0..15 for ASCII hex digits, -1 otherwise.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

/*
 * Contract: has_encoded_traversal
 *   requires:   none (returns true if name == NULL && len > 0).
 *   ensures:    returns true iff name[0..len-1] contains %00, %2e, %2f, or %5c (case-insensitive).
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
static bool has_encoded_traversal(const char *name, size_t len) {
    if (!name) {
        return len > 0;
    }
    if (len < 3) {
        return false;
    }
    size_t limit = len - 2;
    for (size_t i = 0; i < limit; ++i) {
        if (name[i] == '%') {
            int hi = hex_val((unsigned char)name[i + 1]);
            int lo = hex_val((unsigned char)name[i + 2]);
            if (hi >= 0 && lo >= 0) {
                unsigned int byte = (unsigned int)((hi << 4) | lo);
                if (byte == 0x00u || byte == 0x2eu || byte == 0x2fu || byte == 0x5cu) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * Contract: is_safe_entry_name
 *   requires:   none (returns false if name == NULL).
 *   ensures:    returns true iff name[0..len-1] is a safe relative ZIP entry path
 *               (no leading '/'/'\\', drive prefix, control chars, "//", "..", "." segments,
 *               or percent-encoded %00/%2e/%2f/%5c sequences, 1 <= len <= ZIP_MAX_ENTRY_NAME).
 *   terminates: bounded by ZIP_MAX_ENTRY_NAME.
 *   effects:    none (pure).
 */
static bool is_safe_entry_name(const char *name, size_t len) {
    if (!name || len == 0 || len > ZIP_MAX_ENTRY_NAME) {
        return false;
    }
    if (name[0] == '/' || name[0] == '\\') {
        return false;
    }
    /* Reject Windows drive-letter prefixed paths (e.g. C:foo or C:/foo) */
    if (len >= 2 &&
        (((unsigned char)name[0] >= 'A' && (unsigned char)name[0] <= 'Z') ||
         ((unsigned char)name[0] >= 'a' && (unsigned char)name[0] <= 'z')) &&
        name[1] == ':') {
        return false;
    }
    if (has_encoded_traversal(name, len)) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        /* Reject embedded NUL, control characters, DEL, and backslashes */
        if (c == '\0' || c < 0x20u || c == 0x7fu || c == '\\') {
            return false;
        }
        /* Reject empty path segments ("//") */
        if (c == '/' && i + 1 < len && name[i + 1] == '/') {
            return false;
        }
        /* Reject parent ("..") and dot (".") path segments */
        if (c == '.') {
            if (i + 1 < len && name[i + 1] == '.') {
                return false;
            }
            bool seg_start = (i == 0 || name[i - 1] == '/');
            bool seg_end = (i + 1 == len || name[i + 1] == '/');
            if (seg_start && seg_end) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: kira_apk_is_safe_zip_entry
 *   requires:   none (returns 0 if entry_name == NULL).
 *   ensures:    returns 1 iff entry_name is a safe relative ZIP path (no leading '/'/'\',
 *               drive prefix, control chars, "//", "..", "." segments, or encoded
 *               %00/%2e/%2f/%5c sequences, len <= 4096).
 *   terminates: bounded by ZIP_MAX_ENTRY_NAME + 1 iterations.
 *   effects:    none (pure).
 */
int kira_apk_is_safe_zip_entry(const char *entry_name) {
    if (!entry_name) {
        return 0;
    }
    size_t len = 0;
    while (entry_name[len] != '\0') {
        len++;
        if (len > ZIP_MAX_ENTRY_NAME) {
            return 0;
        }
    }
    return is_safe_entry_name(entry_name, len) ? 1 : 0;
}

/*
 * Contract: kira_apk_validate_package_id
 *   requires:   none (returns KIRA_APK_ERR_ARGS if pkg_id == NULL or empty).
 *   ensures:    returns KIRA_APK_OK iff pkg_id is valid reverse-DNS (<= 128 chars, >= 2 segments).
 *   terminates: bounded by KIRA_APK_PKG_ID_MAX + 1 iterations.
 *   effects:    none (pure).
 */
int kira_apk_validate_package_id(const char *pkg_id) {
    if (!pkg_id || pkg_id[0] == '\0') {
        return KIRA_APK_ERR_ARGS;
    }

    size_t len = 0;
    size_t segments = 0;
    bool at_seg_start = true;

    for (const char *p = pkg_id; *p != '\0'; ++p) {
        len++;
        if (len > KIRA_APK_PKG_ID_MAX) {
            return KIRA_APK_ERR_ARGS;
        }

        unsigned char c = (unsigned char)*p;
        if (c == '.') {
            if (at_seg_start) {
                return KIRA_APK_ERR_ARGS;
            }
            at_seg_start = true;
        } else if (at_seg_start) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
                return KIRA_APK_ERR_ARGS;
            }
            segments++;
            at_seg_start = false;
        } else {
            if (!((c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_')) {
                return KIRA_APK_ERR_ARGS;
            }
        }
    }

    if (at_seg_start || segments < 2) {
        return KIRA_APK_ERR_ARGS;
    }
    return KIRA_APK_OK;
}

static bool is_dex_entry(const char *name, size_t len) {
    /* Matches root-level classes.dex, classes2.dex, classes10.dex, etc. */
    if (!has_prefix(name, len, "classes") || !has_suffix(name, len, ".dex")) {
        return false;
    }
    size_t mid_start = 7; /* strlen("classes") */
    size_t mid_end = len - 4; /* strlen(".dex") */
    if (mid_end < mid_start) {
        return false;
    }
    for (size_t i = mid_start; i < mid_end; ++i) {
        if (name[i] < '0' || name[i] > '9') {
            return false;
        }
    }
    return true;
}

static int record_apk_entry(kira_apk_info_t *info,
                            const char *name,
                            size_t name_len,
                            uint32_t comp_size,
                            uint32_t uncomp_size) {
    if (info->entry_count == UINT32_MAX ||
        UINT64_MAX - info->total_compressed_bytes < (uint64_t)comp_size ||
        UINT64_MAX - info->total_uncompressed_bytes < (uint64_t)uncomp_size) {
        return KIRA_APK_ERR_OVERFLOW;
    }

    info->entry_count++;
    info->total_compressed_bytes += (uint64_t)comp_size;
    info->total_uncompressed_bytes += (uint64_t)uncomp_size;

    if (name_len == 19 && memcmp(name, "AndroidManifest.xml", 19) == 0) {
        info->has_manifest = true;
    } else if (is_dex_entry(name, name_len)) {
        info->has_dex = true;
        info->dex_count++;
    } else if (name_len == 14 && memcmp(name, "resources.arsc", 14) == 0) {
        info->has_resources = true;
    } else if (has_prefix(name, name_len, "META-INF/") &&
               (has_suffix(name, name_len, ".RSA") ||
                has_suffix(name, name_len, ".DSA") ||
                has_suffix(name, name_len, ".EC") ||
                has_suffix(name, name_len, ".SF"))) {
        info->has_signature = true;
    }

    if (has_prefix(name, name_len, "lib/x86_64/") && name_len > 11) {
        info->has_abi_x86_64 = true;
        info->abi_flags |= KIRA_ABI_X86_64;
        if (has_suffix(name, name_len, ".so")) {
            info->native_lib_count++;
        }
    } else if (has_prefix(name, name_len, "lib/arm64-v8a/") && name_len > 14) {
        info->has_abi_arm64_v8a = true;
        info->abi_flags |= KIRA_ABI_ARM64_V8A;
        if (has_suffix(name, name_len, ".so")) {
            info->native_lib_count++;
        }
    } else if (has_prefix(name, name_len, "lib/armeabi-v7a/") && name_len > 16) {
        info->has_abi_armeabi_v7a = true;
        info->abi_flags |= KIRA_ABI_ARMEABI_V7A;
        if (has_suffix(name, name_len, ".so")) {
            info->native_lib_count++;
        }
    } else if (has_prefix(name, name_len, "lib/x86/") && name_len > 8) {
        info->has_abi_x86 = true;
        info->abi_flags |= KIRA_ABI_X86;
        if (has_suffix(name, name_len, ".so")) {
            info->native_lib_count++;
        }
    }

    return KIRA_APK_OK;
}

static bool scan_eocd_window(const uint8_t *buf,
                             size_t window,
                             uint64_t start_off,
                             uint64_t file_size,
                             uint16_t *out_disk_num,
                             uint16_t *out_cd_disk,
                             uint16_t *out_entries_disk,
                             uint32_t *out_cd_offset,
                             uint32_t *out_cd_size,
                             uint16_t *out_cd_entries,
                             uint64_t *out_eocd_offset) {
    if (window < ZIP_EOCD_FIXED_LEN) {
        return false;
    }
    for (size_t pos = window - ZIP_EOCD_FIXED_LEN; ; --pos) {
        if (read_u32_le(buf + pos) == ZIP_SIG_EOCD) {
            uint16_t comment_len = read_u16_le(buf + pos + 20);
            uint64_t eocd_off = start_off + (uint64_t)pos;
            uint64_t tail = (uint64_t)ZIP_EOCD_FIXED_LEN + (uint64_t)comment_len;
            if (eocd_off <= file_size && file_size - eocd_off == tail) {
                *out_disk_num     = read_u16_le(buf + pos + 4);
                *out_cd_disk      = read_u16_le(buf + pos + 6);
                *out_entries_disk = read_u16_le(buf + pos + 8);
                *out_cd_entries   = read_u16_le(buf + pos + 10);
                *out_cd_size      = read_u32_le(buf + pos + 12);
                *out_cd_offset    = read_u32_le(buf + pos + 16);
                *out_eocd_offset  = eocd_off;
                return true;
            }
        }
        if (pos == 0) {
            break;
        }
    }
    return false;
}

/*
 * Contract: find_eocd
 *   requires:   fp != NULL and all out_* pointers non-NULL.
 *   ensures:    locates EOCD within the trailing 64 KiB + 22-byte window without integer overflow.
 *   terminates: bounded by ZIP_EOCD_FIXED_LEN + ZIP_MAX_COMMENT (65557 bytes).
 *   effects:    reads from fp; allocates/frees temporary heap buffer only when file_size > 4096.
 */
static bool find_eocd(FILE *fp,
                      uint64_t file_size,
                      uint16_t *out_disk_num,
                      uint16_t *out_cd_disk,
                      uint16_t *out_entries_disk,
                      uint32_t *out_cd_offset,
                      uint32_t *out_cd_size,
                      uint16_t *out_cd_entries,
                      uint64_t *out_eocd_offset) {
    if (file_size < ZIP_EOCD_FIXED_LEN) {
        return false;
    }

    uint8_t tail_buf[4096];
    uint64_t fast_win = file_size < sizeof(tail_buf) ? file_size : (uint64_t)sizeof(tail_buf);
    uint64_t fast_off = file_size - fast_win;
    if (fast_off <= (uint64_t)LONG_MAX &&
        fseek(fp, (long)fast_off, SEEK_SET) == 0 &&
        fread(tail_buf, 1, (size_t)fast_win, fp) == (size_t)fast_win) {
        if (scan_eocd_window(tail_buf, (size_t)fast_win, fast_off, file_size,
                             out_disk_num, out_cd_disk, out_entries_disk,
                             out_cd_offset, out_cd_size, out_cd_entries,
                             out_eocd_offset)) {
            return true;
        }
    }
    if (file_size <= sizeof(tail_buf)) {
        return false;
    }

    uint64_t max_window = (uint64_t)ZIP_EOCD_FIXED_LEN + (uint64_t)ZIP_MAX_COMMENT;
    uint64_t window = file_size < max_window ? file_size : max_window;
    uint64_t start_off = file_size - window;

    if (start_off > (uint64_t)LONG_MAX) {
        return false;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)window);
    if (!buf) {
        return false;
    }

    bool found = false;
    if (fseek(fp, (long)start_off, SEEK_SET) == 0 &&
        fread(buf, 1, (size_t)window, fp) == (size_t)window) {
        found = scan_eocd_window(buf, (size_t)window, start_off, file_size,
                                 out_disk_num, out_cd_disk, out_entries_disk,
                                 out_cd_offset, out_cd_size, out_cd_entries,
                                 out_eocd_offset);
    }

    free(buf);
    return found;
}

/*
 * Contract: verify_local_header_match
 *   requires:   fp != NULL, cd_name != NULL, cd_name_len <= ZIP_MAX_ENTRY_NAME,
 *               resume_off <= (uint64_t)LONG_MAX.
 *   ensures:    verifies LFH signature, bounds before cd_offset, and exact filename match
 *               using a bounded 256-byte stack chunk buffer; seeks fp back to resume_off.
 *   terminates: bounded by ceil(cd_name_len / 256) iterations (at most 16).
 *   effects:    reads from fp and restores file position to resume_off on success.
 */
static int verify_local_header_match(FILE *fp,
                                     uint32_t lfh_offset,
                                     uint32_t cd_offset,
                                     uint32_t comp_size,
                                     const char *cd_name,
                                     uint16_t cd_name_len,
                                     uint64_t resume_off) {
    if (lfh_offset >= cd_offset ||
        (uint64_t)cd_offset - (uint64_t)lfh_offset < ZIP_LFH_FIXED_LEN ||
        resume_off > (uint64_t)LONG_MAX) {
        return KIRA_APK_ERR_FORMAT;
    }

    uint8_t lfh_hdr[ZIP_LFH_FIXED_LEN];
    if (fseek(fp, (long)lfh_offset, SEEK_SET) != 0 ||
        fread(lfh_hdr, 1, ZIP_LFH_FIXED_LEN, fp) != ZIP_LFH_FIXED_LEN) {
        return KIRA_APK_ERR_FORMAT;
    }
    if (read_u32_le(lfh_hdr) != ZIP_SIG_LFH) {
        return KIRA_APK_ERR_FORMAT;
    }

    uint16_t lfh_name_len = read_u16_le(lfh_hdr + 26);
    uint16_t lfh_extra_len = read_u16_le(lfh_hdr + 28);
    if (lfh_name_len != cd_name_len) {
        return KIRA_APK_ERR_FORMAT;
    }

    uint64_t full_span = (uint64_t)ZIP_LFH_FIXED_LEN +
                         (uint64_t)lfh_name_len +
                         (uint64_t)lfh_extra_len +
                         (uint64_t)comp_size;
    if (full_span > (uint64_t)cd_offset - (uint64_t)lfh_offset) {
        return KIRA_APK_ERR_FORMAT;
    }

    char lfh_chunk[256];
    size_t remaining = (size_t)lfh_name_len;
    size_t compared = 0;
    while (remaining > 0) {
        size_t step = remaining < sizeof(lfh_chunk) ? remaining : sizeof(lfh_chunk);
        if (fread(lfh_chunk, 1, step, fp) != step) {
            return KIRA_APK_ERR_FORMAT;
        }
        if (memcmp(lfh_chunk, cd_name + compared, step) != 0) {
            return KIRA_APK_ERR_FORMAT;
        }
        compared += step;
        remaining -= step;
    }

    if (fseek(fp, (long)resume_off, SEEK_SET) != 0) {
        return KIRA_APK_ERR_IO;
    }
    return KIRA_APK_OK;
}

/*
 * Contract: scan_central_directory
 *   requires:   fp != NULL, info != NULL, eocd_offset <= file_size.
 *   ensures:    validates single-disk non-ZIP64 EOCD/CD bounds, entry names (Zip-Slip),
 *               symlinks, LFH cross-checks, and aggregate byte counters without overflow.
 *   terminates: bounded by cd_entries (<= 65534) and cd_size.
 *   effects:    reads from fp and updates *info.
 */
static int scan_central_directory(FILE *fp,
                                  uint64_t file_size,
                                  uint64_t eocd_offset,
                                  uint16_t disk_num,
                                  uint16_t cd_disk,
                                  uint16_t entries_disk,
                                  uint32_t cd_offset,
                                  uint32_t cd_size,
                                  uint16_t cd_entries,
                                  kira_apk_info_t *info) {
    /* Reject multi-disk archives, empty directories, and ZIP64 sentinel values */
    if (disk_num != 0u || cd_disk != 0u || entries_disk != cd_entries ||
        cd_entries == 0u || cd_entries == 0xFFFFu ||
        cd_size == 0xFFFFFFFFu || cd_offset == 0xFFFFFFFFu) {
        return KIRA_APK_ERR_FORMAT;
    }

    /* Guard against 32-bit wraparound on cd_offset + cd_size */
    if ((uint64_t)cd_offset > (uint64_t)UINT32_MAX - (uint64_t)cd_size) {
        return KIRA_APK_ERR_FORMAT;
    }

    /* Overflow-safe check that Central Directory lies completely before EOCD */
    if (eocd_offset > file_size ||
        (uint64_t)cd_offset > eocd_offset ||
        (uint64_t)cd_size > eocd_offset - (uint64_t)cd_offset) {
        return KIRA_APK_ERR_FORMAT;
    }

    /* Each entry requires at least the fixed header plus a 1-byte filename */
    if ((uint64_t)cd_entries * (uint64_t)(ZIP_CDFH_FIXED_LEN + 1u) > (uint64_t)cd_size) {
        return KIRA_APK_ERR_FORMAT;
    }

    uint64_t cd_off64 = (uint64_t)cd_offset;
    if (cd_off64 > (uint64_t)LONG_MAX) {
        return KIRA_APK_ERR_OVERFLOW;
    }
    if (fseek(fp, (long)cd_offset, SEEK_SET) != 0) {
        return KIRA_APK_ERR_IO;
    }

    uint64_t consumed = 0;
    uint32_t parsed = 0;
    char name_buf[ZIP_MAX_ENTRY_NAME];

    while (consumed < (uint64_t)cd_size && parsed < (uint32_t)cd_entries) {
        if ((uint64_t)cd_size - consumed < ZIP_CDFH_FIXED_LEN) {
            return KIRA_APK_ERR_FORMAT;
        }
        uint8_t hdr[ZIP_CDFH_FIXED_LEN];
        if (fread(hdr, 1, ZIP_CDFH_FIXED_LEN, fp) != ZIP_CDFH_FIXED_LEN) {
            return KIRA_APK_ERR_FORMAT;
        }
        if (read_u32_le(hdr) != ZIP_SIG_CDFH) {
            return KIRA_APK_ERR_FORMAT;
        }

        uint16_t ver_made_by = read_u16_le(hdr + 4);
        uint32_t comp_size   = read_u32_le(hdr + 20);
        uint32_t uncomp_size = read_u32_le(hdr + 24);
        uint16_t name_len    = read_u16_le(hdr + 28);
        uint16_t extra_len   = read_u16_le(hdr + 30);
        uint16_t comment_len = read_u16_le(hdr + 32);
        uint16_t disk_start  = read_u16_le(hdr + 34);
        uint32_t ext_attr    = read_u32_le(hdr + 38);
        uint32_t lfh_offset  = read_u32_le(hdr + 42);

        /* Reject multi-disk entries and ZIP64 sentinel field values */
        if (disk_start != 0u ||
            comp_size == 0xFFFFFFFFu ||
            uncomp_size == 0xFFFFFFFFu ||
            lfh_offset == 0xFFFFFFFFu) {
            return KIRA_APK_ERR_FORMAT;
        }

        /* Reject Unix/Darwin symlinks and special device entries (symlink Zip-Slip) */
        uint8_t os_made_by = (uint8_t)(ver_made_by >> 8);
        if (os_made_by == 3u || os_made_by == 19u) {
            uint32_t unix_type = (ext_attr >> 16) & 0170000u;
            if (unix_type != 0u && unix_type != 0100000u && unix_type != 0040000u) {
                return KIRA_APK_ERR_FORMAT;
            }
        }

        uint64_t entry_total = (uint64_t)ZIP_CDFH_FIXED_LEN +
                               (uint64_t)name_len +
                               (uint64_t)extra_len +
                               (uint64_t)comment_len;
        if (entry_total > (uint64_t)cd_size - consumed) {
            return KIRA_APK_ERR_FORMAT;
        }
        if (name_len == 0 || name_len > ZIP_MAX_ENTRY_NAME) {
            return KIRA_APK_ERR_FORMAT;
        }
        if ((uint64_t)lfh_offset >= (uint64_t)cd_offset) {
            return KIRA_APK_ERR_FORMAT;
        }
        uint64_t min_lfh_span = (uint64_t)ZIP_LFH_FIXED_LEN +
                                (uint64_t)name_len +
                                (uint64_t)comp_size;
        if (min_lfh_span > (uint64_t)cd_offset - (uint64_t)lfh_offset) {
            return KIRA_APK_ERR_FORMAT;
        }
        uint64_t lfh_off64 = (uint64_t)lfh_offset;
        if (lfh_off64 > (uint64_t)LONG_MAX) {
            return KIRA_APK_ERR_OVERFLOW;
        }

        if (fread(name_buf, 1, (size_t)name_len, fp) != (size_t)name_len) {
            return KIRA_APK_ERR_IO;
        }
        if (!is_safe_entry_name(name_buf, (size_t)name_len)) {
            return KIRA_APK_ERR_FORMAT;
        }

        if (extra_len > 0 || comment_len > 0) {
            uint64_t skip_tail = (uint64_t)extra_len + (uint64_t)comment_len;
            if (fseek(fp, (long)skip_tail, SEEK_CUR) != 0) {
                return KIRA_APK_ERR_IO;
            }
        }

        /* Cross-check local file header signature, bounds, and filename */
        uint64_t resume_off = cd_off64 + consumed + entry_total;
        int lfh_rc = verify_local_header_match(fp, lfh_offset, cd_offset,
                                               comp_size, name_buf, name_len,
                                               resume_off);
        if (lfh_rc != KIRA_APK_OK) {
            return lfh_rc;
        }

        int rc = record_apk_entry(info, name_buf, (size_t)name_len, comp_size, uncomp_size);
        if (rc != KIRA_APK_OK) {
            return rc;
        }
        if (info->total_compressed_bytes > (uint64_t)cd_offset) {
            return KIRA_APK_ERR_FORMAT;
        }

        consumed += entry_total;
        parsed++;
    }

    if (parsed != (uint32_t)cd_entries || consumed != (uint64_t)cd_size) {
        return KIRA_APK_ERR_FORMAT;
    }

    info->valid_zip = true;
    info->used_central_dir = true;
    return KIRA_APK_OK;
}

/*
 * Contract: scan_local_headers
 *   requires:   fp != NULL, info != NULL.
 *   ensures:    scans sequential Local File Headers with overflow, data-descriptor, ZIP64,
 *               and entry-name traversal guards.
 *   terminates: bounded by file_size / ZIP_LFH_FIXED_LEN iterations.
 *   effects:    reads from fp and updates *info.
 */
static int scan_local_headers(FILE *fp, uint64_t file_size, kira_apk_info_t *info) {
    if (fseek(fp, 0, SEEK_SET) != 0) {
        return KIRA_APK_ERR_IO;
    }

    uint64_t offset = 0;
    char name_buf[ZIP_MAX_ENTRY_NAME];

    while (offset <= file_size && file_size - offset >= ZIP_LFH_FIXED_LEN) {
        uint8_t hdr[ZIP_LFH_FIXED_LEN];
        if (fread(hdr, 1, ZIP_LFH_FIXED_LEN, fp) != ZIP_LFH_FIXED_LEN) {
            return KIRA_APK_ERR_IO;
        }

        uint32_t sig = read_u32_le(hdr);
        if (sig != ZIP_SIG_LFH) {
            break;
        }

        uint16_t flags       = read_u16_le(hdr + 6);
        uint32_t comp_size   = read_u32_le(hdr + 18);
        uint32_t uncomp_size = read_u32_le(hdr + 22);
        uint16_t name_len    = read_u16_le(hdr + 26);
        uint16_t extra_len   = read_u16_le(hdr + 28);

        /* Reject streaming data descriptors and ZIP64 sentinels without Central Directory */
        if ((flags & 0x0008u) != 0u ||
            comp_size == 0xFFFFFFFFu ||
            uncomp_size == 0xFFFFFFFFu) {
            return KIRA_APK_ERR_FORMAT;
        }

        uint64_t step = (uint64_t)ZIP_LFH_FIXED_LEN +
                        (uint64_t)name_len +
                        (uint64_t)extra_len +
                        (uint64_t)comp_size;
        if (step > file_size - offset) {
            return KIRA_APK_ERR_FORMAT;
        }
        if (name_len == 0 || name_len > ZIP_MAX_ENTRY_NAME) {
            return KIRA_APK_ERR_FORMAT;
        }

        if (fread(name_buf, 1, (size_t)name_len, fp) != (size_t)name_len) {
            return KIRA_APK_ERR_IO;
        }
        if (!is_safe_entry_name(name_buf, (size_t)name_len)) {
            return KIRA_APK_ERR_FORMAT;
        }

        int rc = record_apk_entry(info, name_buf, (size_t)name_len, comp_size, uncomp_size);
        if (rc != KIRA_APK_OK) {
            return rc;
        }

        uint64_t skip = (uint64_t)extra_len + (uint64_t)comp_size;
        if (skip > (uint64_t)LONG_MAX) {
            return KIRA_APK_ERR_OVERFLOW;
        }
        if (skip > 0 && fseek(fp, (long)skip, SEEK_CUR) != 0) {
            return KIRA_APK_ERR_IO;
        }
        offset += step;
    }

    if (info->entry_count == 0) {
        return KIRA_APK_ERR_FORMAT;
    }

    info->valid_zip = true;
    info->used_central_dir = false;
    return KIRA_APK_OK;
}

/*
 * Contract: kira_apk_inspect
 *   requires:   apk_path != NULL, non-empty, no control chars or '..' segments; out_info != NULL.
 *   ensures:    opens regular file (O_NOFOLLOW), scans Central Directory or LFH with
 *               Zip-Slip/symlink/overflow guards, and populates *out_info (zeroed on error).
 *   terminates: bounded by entry count / file size.
 *   effects:    reads file descriptor and writes *out_info.
 */
int kira_apk_inspect(const char *apk_path, kira_apk_info_t *out_info) {
    if (!out_info) {
        return KIRA_APK_ERR_ARGS;
    }
    memset(out_info, 0, sizeof(*out_info));
    if (!apk_path || apk_path[0] == '\0' || has_control_chars(apk_path) ||
        has_dotdot_segment(apk_path)) {
        return KIRA_APK_ERR_ARGS;
    }
    if (strlen(apk_path) >= sizeof(out_info->apk_path)) {
        return KIRA_APK_ERR_ARGS;
    }
    if (snprintf(out_info->apk_path, sizeof(out_info->apk_path), "%s", apk_path) < 0) {
        return KIRA_APK_ERR_ARGS;
    }

    int fd;
    do {
        fd = open(apk_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return KIRA_APK_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return KIRA_APK_ERR_IO;
    }
    if ((uint64_t)st.st_size > (uint64_t)LONG_MAX) {
        close(fd);
        return KIRA_APK_ERR_OVERFLOW;
    }

    FILE *fp = fdopen(fd, "rb");
    if (!fp) {
        close(fd);
        return KIRA_APK_ERR_IO;
    }

    out_info->file_size = (uint64_t)st.st_size;

    uint16_t disk_num = 0;
    uint16_t cd_disk = 0;
    uint16_t entries_disk = 0;
    uint32_t cd_offset = 0;
    uint32_t cd_size = 0;
    uint16_t cd_entries = 0;
    uint64_t eocd_offset = 0;
    int rc;

    if (find_eocd(fp, out_info->file_size, &disk_num, &cd_disk, &entries_disk,
                  &cd_offset, &cd_size, &cd_entries, &eocd_offset)) {
        rc = scan_central_directory(fp, out_info->file_size, eocd_offset,
                                    disk_num, cd_disk, entries_disk,
                                    cd_offset, cd_size, cd_entries, out_info);
    } else {
        rc = scan_local_headers(fp, out_info->file_size, out_info);
    }

    fclose(fp);

    if (rc != KIRA_APK_OK) {
        memset(out_info, 0, sizeof(*out_info));
        return rc;
    }

    out_info->valid_apk = out_info->valid_zip && out_info->has_manifest && out_info->has_dex;
    return KIRA_APK_OK;
}

/*
 * Contract: kira_apk_needs_houdini
 *   requires:   none (returns false if info == NULL).
 *   ensures:    returns true iff APK ships ARM/ARM64 native libs without x86_64.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_apk_needs_houdini(const kira_apk_info_t *info) {
    if (!info) {
        return false;
    }
    bool has_arm = info->has_abi_arm64_v8a || info->has_abi_armeabi_v7a;
    return has_arm && !info->has_abi_x86_64;
}

/*
 * Contract: kira_apk_abi_summary
 *   requires:   info != NULL, out_buf != NULL, out_cap > 0.
 *   ensures:    writes comma-separated ABI list (or "none") to out_buf; clears out_buf on overflow.
 *   terminates: bounded by 4 ABI flags.
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_apk_abi_summary(const kira_apk_info_t *info, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return KIRA_APK_ERR_ARGS;
    }
    out_buf[0] = '\0';
    if (!info) {
        return KIRA_APK_ERR_ARGS;
    }

    const char *names[4];
    size_t count = 0;
    if (info->has_abi_x86_64)      names[count++] = "x86_64";
    if (info->has_abi_arm64_v8a)   names[count++] = "arm64-v8a";
    if (info->has_abi_armeabi_v7a) names[count++] = "armeabi-v7a";
    if (info->has_abi_x86)         names[count++] = "x86";

    if (count == 0) {
        int n = snprintf(out_buf, out_cap, "none");
        if (n < 0 || (size_t)n >= out_cap) {
            out_buf[0] = '\0';
            return KIRA_APK_ERR_OVERFLOW;
        }
        return KIRA_APK_OK;
    }

    size_t pos = 0;
    out_buf[0] = '\0';
    for (size_t i = 0; i < count; ++i) {
        int n = snprintf(out_buf + pos, out_cap - pos, "%s%s", i > 0 ? ", " : "", names[i]);
        if (n < 0 || (size_t)n >= out_cap - pos) {
            out_buf[0] = '\0';
            return KIRA_APK_ERR_OVERFLOW;
        }
        pos += (size_t)n;
    }
    return KIRA_APK_OK;
}

/*
 * Contract: kira_waydroid_install_cmd
 *   requires:   apk_path != NULL, non-empty, no control chars, no leading '-', no "..";
 *               out_buf != NULL, out_cap > 0.
 *   ensures:    POSIX-single-quote escapes apk_path into "waydroid app install '...'";
 *               clears out_buf[0] on error.
 *   terminates: O(strlen(apk_path)).
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_waydroid_install_cmd(const char *apk_path, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return KIRA_APK_ERR_ARGS;
    }
    out_buf[0] = '\0';
    if (!apk_path || apk_path[0] == '\0') {
        return KIRA_APK_ERR_ARGS;
    }

    /* Reject control characters, CLI option prefix, parent traversal, and encoded traversal */
    if (has_control_chars(apk_path) || apk_path[0] == '-' ||
        has_dotdot_segment(apk_path) || has_encoded_traversal(apk_path, strlen(apk_path))) {
        out_buf[0] = '\0';
        return KIRA_APK_ERR_ARGS;
    }

    const char *prefix = "waydroid app install '";
    size_t pos = 0;
    size_t plen = strlen(prefix);
    if (plen >= out_cap) {
        out_buf[0] = '\0';
        return KIRA_APK_ERR_OVERFLOW;
    }
    memcpy(out_buf, prefix, plen);
    pos = plen;

    for (const char *p = apk_path; *p != '\0'; ++p) {
        if (*p == '\'') {
            /* POSIX single-quote escape: '\'' */
            if (out_cap - pos <= 4) {
                out_buf[0] = '\0';
                return KIRA_APK_ERR_OVERFLOW;
            }
            memcpy(out_buf + pos, "'\\''", 4);
            pos += 4;
        } else {
            if (out_cap - pos <= 1) {
                out_buf[0] = '\0';
                return KIRA_APK_ERR_OVERFLOW;
            }
            out_buf[pos++] = *p;
        }
    }

    if (out_cap - pos < 2) {
        out_buf[0] = '\0';
        return KIRA_APK_ERR_OVERFLOW;
    }
    out_buf[pos++] = '\'';
    out_buf[pos] = '\0';
    return KIRA_APK_OK;
}

/*
 * Contract: kira_waydroid_launch_cmd
 *   requires:   package_name valid per kira_apk_validate_package_id; out_buf != NULL, out_cap > 0.
 *   ensures:    formats "waydroid app launch <package_name>" into out_buf; clears out_buf[0] on error.
 *   terminates: O(strlen(package_name)).
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_waydroid_launch_cmd(const char *package_name, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return KIRA_APK_ERR_ARGS;
    }
    if (kira_apk_validate_package_id(package_name) != KIRA_APK_OK) {
        out_buf[0] = '\0';
        return KIRA_APK_ERR_ARGS;
    }
    int n = snprintf(out_buf, out_cap, "waydroid app launch %s", package_name);
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return KIRA_APK_ERR_OVERFLOW;
    }
    return KIRA_APK_OK;
}

/*
 * Contract: kira_waydroid_session_cmd
 *   requires:   action in {"start", "stop", "status"}; out_buf != NULL, out_cap > 0.
 *   ensures:    formats "waydroid session <action>" into out_buf; clears out_buf[0] on error.
 *   terminates: O(1).
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_waydroid_session_cmd(const char *action, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return KIRA_APK_ERR_ARGS;
    }
    if (!action ||
        (strcmp(action, "start") != 0 &&
         strcmp(action, "stop") != 0 &&
         strcmp(action, "status") != 0)) {
        out_buf[0] = '\0';
        return KIRA_APK_ERR_ARGS;
    }
    int n = snprintf(out_buf, out_cap, "waydroid session %s", action);
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return KIRA_APK_ERR_OVERFLOW;
    }
    return KIRA_APK_OK;
}


#define APK_SIG_BLOCK_MAGIC "APK Sig Block 42"
#define APK_SIG_ID_V2       0x7109871au
#define APK_SIG_ID_V3       0xf05368c0u
#define APK_SIG_MAX_PAIRS   64u

static uint64_t read_u64_le(const uint8_t *p) { return (uint64_t)read_u32_le(p) | ((uint64_t)read_u32_le(p + 4) << 32); }
static void put_u32_le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

/*
 * Contract: kira_apk_verify_signing_block
 *   requires:   buf != NULL.
 *   ensures:    verifies EOCD, Central Directory, APK Sig Block 42 magic/size symmetry,
 *               and bounded V2/V3 pair lengths without pointer/integer overflow.
 *   terminates: bounded by APK_SIG_MAX_PAIRS (64) and ZIP comment window.
 *   effects:    writes *out_sig_flags if non-NULL.
 */
int kira_apk_verify_signing_block(const uint8_t *buf, size_t len, uint32_t *out_sig_flags) {
    if (!buf) return KIRA_APK_ERR_ARGS;
    if (out_sig_flags) *out_sig_flags = KIRA_APK_SIG_NONE;
    if (len < ZIP_LFH_FIXED_LEN + ZIP_EOCD_FIXED_LEN || read_u32_le(buf) != ZIP_SIG_LFH) return KIRA_APK_ERR_FORMAT;
    size_t min_eocd = len > (size_t)ZIP_EOCD_FIXED_LEN + ZIP_MAX_COMMENT ? len - ((size_t)ZIP_EOCD_FIXED_LEN + ZIP_MAX_COMMENT) : 0u;
    size_t eocd_off = SIZE_MAX;
    for (size_t pos = len - ZIP_EOCD_FIXED_LEN; ; --pos) {
        if (read_u32_le(buf + pos) == ZIP_SIG_EOCD && len - pos == (size_t)ZIP_EOCD_FIXED_LEN + read_u16_le(buf + pos + 20)) { eocd_off = pos; break; }
        if (pos == min_eocd) break;
    }
    if (eocd_off == SIZE_MAX) return KIRA_APK_ERR_FORMAT;
    if (read_u16_le(buf + eocd_off + 4) != 0u || read_u16_le(buf + eocd_off + 6) != 0u) return KIRA_APK_ERR_FORMAT;
    uint16_t entries_disk = read_u16_le(buf + eocd_off + 8), cd_entries = read_u16_le(buf + eocd_off + 10);
    if (entries_disk != cd_entries || cd_entries == 0xFFFFu) return KIRA_APK_ERR_FORMAT;
    uint32_t cd_size = read_u32_le(buf + eocd_off + 12), cd_off = read_u32_le(buf + eocd_off + 16);
    if (cd_size == 0xFFFFFFFFu || cd_off == 0xFFFFFFFFu || cd_off > UINT32_MAX - cd_size ||
        (size_t)cd_off > eocd_off || (size_t)cd_size > eocd_off - (size_t)cd_off ||
        cd_size < ZIP_CDFH_FIXED_LEN || read_u32_le(buf + cd_off) != ZIP_SIG_CDFH || read_u32_le(buf + cd_off + 42) != 0u) return KIRA_APK_ERR_FORMAT;
    if (cd_entries > 0u && (uint64_t)cd_entries * (uint64_t)ZIP_CDFH_FIXED_LEN > (uint64_t)cd_size) return KIRA_APK_ERR_FORMAT;
    if (read_u16_le(buf + cd_off + 34) != 0u ||
        read_u32_le(buf + cd_off + 20) == 0xFFFFFFFFu ||
        read_u32_le(buf + cd_off + 24) == 0xFFFFFFFFu) return KIRA_APK_ERR_FORMAT;
    uint64_t cd_entry_span = (uint64_t)ZIP_CDFH_FIXED_LEN +
                             (uint64_t)read_u16_le(buf + cd_off + 28) +
                             (uint64_t)read_u16_le(buf + cd_off + 30) +
                             (uint64_t)read_u16_le(buf + cd_off + 32);
    if (cd_entry_span > (uint64_t)cd_size) return KIRA_APK_ERR_FORMAT;
    if (cd_off < ZIP_LFH_FIXED_LEN + 32u || memcmp(buf + cd_off - 16u, APK_SIG_BLOCK_MAGIC, 16u) != 0) return KIRA_APK_ERR_FORMAT;
    uint64_t blk_sz = read_u64_le(buf + cd_off - 24u);
    if (blk_sz < 24u || blk_sz > (uint64_t)cd_off - ZIP_LFH_FIXED_LEN - 8u) return KIRA_APK_ERR_FORMAT;
    size_t blk_start = (size_t)cd_off - (size_t)(blk_sz + 8u);
    if (read_u64_le(buf + blk_start) != blk_sz) return KIRA_APK_ERR_FORMAT;
    uint64_t lfh_span = (uint64_t)ZIP_LFH_FIXED_LEN +
                        (uint64_t)read_u16_le(buf + 26) +
                        (uint64_t)read_u16_le(buf + 28) +
                        (uint64_t)read_u32_le(buf + 18);
    if (lfh_span > (uint64_t)blk_start) return KIRA_APK_ERR_FORMAT;
    size_t pos = blk_start + 8u, end = (size_t)cd_off - 24u;
    uint32_t sig_flags = KIRA_APK_SIG_NONE;
    for (uint32_t n = 0u; pos < end && n < APK_SIG_MAX_PAIRS; ++n) {
        if (end - pos < 12u) return KIRA_APK_ERR_FORMAT;
        uint64_t plen = read_u64_le(buf + pos);
        if (plen < 4u || plen > (uint64_t)(end - pos - 8u)) return KIRA_APK_ERR_FORMAT;
        uint32_t id = read_u32_le(buf + pos + 8u);
        if (id == APK_SIG_ID_V2) sig_flags |= KIRA_APK_SIG_V2;
        else if (id == APK_SIG_ID_V3) sig_flags |= KIRA_APK_SIG_V3;
        pos += 8u + (size_t)plen;
    }
    if (pos != end || sig_flags == KIRA_APK_SIG_NONE) return KIRA_APK_ERR_FORMAT;
    if (out_sig_flags) *out_sig_flags = sig_flags;
    return KIRA_APK_OK;
}

/*
 * Contract: kira_apk_abi_compatible
 *   requires:   none.
 *   ensures:    returns true iff 64-bit host ABI matches apk_abi_flags (or ARM translation on x86_64).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_apk_abi_compatible(uint32_t apk_abi_flags, uint32_t host_abi_mask, bool allow_translation) {
    uint32_t host64 = host_abi_mask & (KIRA_ABI_X86_64 | KIRA_ABI_ARM64_V8A);
    if (host64 == KIRA_ABI_NONE) return false;
    if (apk_abi_flags == KIRA_ABI_NONE || (apk_abi_flags & host64) != 0u) return true;
    return allow_translation && (host64 & KIRA_ABI_X86_64) != 0u && (apk_abi_flags & (KIRA_ABI_ARM64_V8A | KIRA_ABI_ARMEABI_V7A)) != 0u;
}

/*
 * Contract: kira_apk_zip_pressure_i8
 *   requires:   none.
 *   ensures:    zero-float INT8 expansion-pressure score in [0, 127]:
 *               0 when uncomp_bytes <= comp_bytes; 127 when comp_bytes == 0 and
 *               uncomp_bytes > 0 or ratio >= 127; else integer floor(uncomp/comp).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_apk_zip_pressure_i8(uint64_t comp_bytes, uint64_t uncomp_bytes) {
    if (uncomp_bytes <= comp_bytes) {
        return 0;
    }
    if (comp_bytes == 0u) {
        return 127;
    }
    uint64_t ratio = uncomp_bytes / comp_bytes;
    return ratio >= 127u ? (int8_t)127 : (int8_t)ratio;
}

/*
 * Contract: kira_apk_rss_guard_i8
 *   requires:   none.
 *   ensures:    zero-float INT8 extraction/zip-bomb RSS guard returning [0..126]
 *               when uncomp_bytes fits within rss_budget_bytes and expansion ratio < 127;
 *               returns 127 (fail-closed) when uncomp_bytes > 0 and either
 *               rss_budget_bytes == 0, uncomp_bytes > rss_budget_bytes, comp_bytes == 0,
 *               or floor(uncomp_bytes / comp_bytes) >= 127.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_apk_rss_guard_i8(uint64_t comp_bytes,
                                    uint64_t uncomp_bytes,
                                    uint64_t rss_budget_bytes) {
    if (uncomp_bytes == 0u) {
        return 0;
    }
    if (rss_budget_bytes == 0u || uncomp_bytes > rss_budget_bytes) {
        return 127;
    }
    int8_t ratio_score = kira_apk_zip_pressure_i8(comp_bytes, uncomp_bytes);
    if (ratio_score >= 127) {
        return 127;
    }
    uint64_t budget_score;
    if (uncomp_bytes <= (UINT64_MAX / 126u)) {
        budget_score = (uncomp_bytes * 126u) / rss_budget_bytes;
    } else {
        uint64_t denom = rss_budget_bytes / 126u;
        budget_score = (denom == 0u) ? 126u : (uncomp_bytes / denom);
    }
    if (budget_score > 126u) {
        budget_score = 126u;
    }
    uint64_t r = (uint64_t)(ratio_score > 0 ? ratio_score : 0);
    return (int8_t)(r > budget_score ? r : budget_score);
}

/*
 * Contract: kira_apk_stage_window_alloc
 *   requires:   out != NULL && requested_bytes > 0.
 *   ensures:    allocates a 2 MiB-aligned staging/verification window via
 *               kira_huge_alloc_tier with MADV_HUGEPAGE and no artificial 4 MiB cap;
 *               uses lazy zero-fill (zero_init = false) to minimize Peak RSS.
 *               Returns true iff out satisfies kira_huge_truss_buf_valid for the
 *               2 MiB-aligned size.
 *   terminates: O(1) syscall.
 *   effects:    allocates anonymous mapping or heap fallback and writes *out.
 */
static bool kira_apk_stage_window_alloc(size_t requested_bytes, kira_huge_buf_t *out) {
    if (!out || requested_bytes == 0u) {
        return false;
    }
    size_t aligned_bytes = kira_huge_align_up(requested_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes == 0u) {
        return false;
    }
    if (!kira_huge_alloc_tier(aligned_bytes, KIRA_HUGE_TIER_2M, false, out)) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(out, aligned_bytes)) {
        kira_huge_free(out);
        return false;
    }
    return true;
}

/*
 * Contract: kira_apk_stage_window_free
 *   requires:   none (safe no-op if buf == NULL).
 *   ensures:    releases staging window backing memory and resets *buf to empty state.
 *   terminates: O(1) syscall.
 *   effects:    unmaps or frees buf->ptr and zeroes buf metadata.
 */
static void kira_apk_stage_window_free(kira_huge_buf_t *buf) {
    kira_huge_free(buf);
}

/*
 * Contract: kira_apk_verify_selftest
 *   requires:   none.
 *   ensures:    verifies APK Signing Block v2/v3, ABI compatibility, zip-pressure,
 *               INT8 RSS guard, and 2 MiB hugepage staging window invariants.
 *   terminates: O(1).
 *   effects:    uses bounded stack buffer and briefly allocates/frees one 2 MiB staging window.
 */
int kira_apk_verify_selftest(void) {
    uint8_t img[162]; uint32_t flags = KIRA_APK_SIG_NONE;
    memset(img, 0, sizeof(img));
    put_u32_le(img + 0, ZIP_SIG_LFH); put_u32_le(img + 30, 56u);
    put_u32_le(img + 38, 8u); put_u32_le(img + 46, APK_SIG_ID_V2);
    put_u32_le(img + 54, 8u); put_u32_le(img + 62, APK_SIG_ID_V3); put_u32_le(img + 70, 56u);
    memcpy(img + 78, APK_SIG_BLOCK_MAGIC, 16u);
    put_u32_le(img + 94, ZIP_SIG_CDFH); put_u32_le(img + 140, ZIP_SIG_EOCD);
    put_u32_le(img + 152, ZIP_CDFH_FIXED_LEN); put_u32_le(img + 156, 94u);
    if (kira_apk_verify_signing_block(img, sizeof(img), &flags) != KIRA_APK_OK || flags != (KIRA_APK_SIG_V2 | KIRA_APK_SIG_V3)) return -1;
    img[136] = 4u; if (kira_apk_verify_signing_block(img, sizeof(img), NULL) != KIRA_APK_ERR_FORMAT) return -2;
    img[136] = 0u; img[0] = 'd'; if (kira_apk_verify_signing_block(img, sizeof(img), NULL) != KIRA_APK_ERR_FORMAT) return -3;
    img[0] = 0x50u; img[93] = 'X'; if (kira_apk_verify_signing_block(img, sizeof(img), NULL) != KIRA_APK_ERR_FORMAT) return -4;
    img[93] = '2'; put_u32_le(img + 156, 0xFFFFFFF0u);
    if (kira_apk_verify_signing_block(img, sizeof(img), NULL) != KIRA_APK_ERR_FORMAT) return -5;
    if (!kira_apk_abi_compatible(KIRA_ABI_ARM64_V8A, KIRA_ABI_ARM64_V8A, false) || !kira_apk_abi_compatible(KIRA_ABI_X86_64, KIRA_ABI_X86_64, false) ||
        kira_apk_abi_compatible(KIRA_ABI_ARM64_V8A, KIRA_ABI_X86_64, false) || !kira_apk_abi_compatible(KIRA_ABI_ARM64_V8A, KIRA_ABI_X86_64, true) ||
        kira_apk_abi_compatible(KIRA_ABI_X86, KIRA_ABI_ARM64_V8A, true) || !kira_apk_abi_compatible(KIRA_ABI_NONE, KIRA_ABI_ARM64_V8A, false)) return -6;
    if (kira_apk_zip_pressure_i8(0u, 0u) != 0 ||
        kira_apk_zip_pressure_i8(1024u, 512u) != 0 ||
        kira_apk_zip_pressure_i8(0u, 64u) != 127 ||
        kira_apk_zip_pressure_i8(100u, 500u) != 5 ||
        kira_apk_zip_pressure_i8(1u, 200u) != 127) return -7;
    if (!kira_apk_is_safe_zip_entry("classes.dex") ||
        !kira_apk_is_safe_zip_entry("lib/arm64-v8a/libapp.so") ||
        kira_apk_is_safe_zip_entry("../evil.so") ||
        kira_apk_is_safe_zip_entry("./evil.so") ||
        kira_apk_is_safe_zip_entry("/etc/passwd") ||
        kira_apk_is_safe_zip_entry("lib\\evil.so") ||
        kira_apk_is_safe_zip_entry("C:evil.so") ||
        kira_apk_is_safe_zip_entry("lib//evil.so") ||
        kira_apk_is_safe_zip_entry("lib/evil\n.so") ||
        kira_apk_is_safe_zip_entry("%2e%2e/evil.so") ||
        kira_apk_is_safe_zip_entry("%2E%2E/evil.so") ||
        kira_apk_is_safe_zip_entry("lib%2fevil.so") ||
        kira_apk_is_safe_zip_entry("lib%5cevil.so") ||
        kira_apk_is_safe_zip_entry("lib%00evil.so")) return -8;
    img[144] = 1u; /* non-zero disk_num in EOCD */
    if (kira_apk_verify_signing_block(img, sizeof(img), NULL) != KIRA_APK_ERR_FORMAT) return -9;
    img[144] = 0u; put_u32_le(img + 156, 94u);
    img[94 + 34] = 1u; /* non-zero disk_start in CDFH */
    if (kira_apk_verify_signing_block(img, sizeof(img), NULL) != KIRA_APK_ERR_FORMAT) return -10;
    img[94 + 34] = 0u; img[26] = 1u; /* first LFH name_len overlaps APK Sig Block */
    if (kira_apk_verify_signing_block(img, sizeof(img), NULL) != KIRA_APK_ERR_FORMAT) return -11;
    if (kira_apk_rss_guard_i8(0u, 0u, 1024u) != 0 ||
        kira_apk_rss_guard_i8(100u, 100u, 1000u) != 12 ||
        kira_apk_rss_guard_i8(100u, 500u, 1000u) != 63 ||
        kira_apk_rss_guard_i8(100u, 500u, 200u) != 127 ||
        kira_apk_rss_guard_i8(100u, 500u, 0u) != 127 ||
        kira_apk_rss_guard_i8(0u, 64u, 1024u) != 127 ||
        kira_apk_rss_guard_i8(1u, 127u, 1024u) != 127 ||
        kira_apk_rss_guard_i8(10u, 1000u, 1000u) != 126) return -12;
    kira_huge_buf_t stage_win;
    if (kira_apk_stage_window_alloc(0u, &stage_win) ||
        kira_apk_stage_window_alloc(KIRA_HUGEPAGE_SIZE, NULL) ||
        !kira_apk_stage_window_alloc(KIRA_HUGEPAGE_SIZE, &stage_win)) return -13;
    bool stage_ok = kira_huge_truss_buf_valid(&stage_win, KIRA_HUGEPAGE_SIZE) &&
                    (stage_win.mapped_len == 0u ||
                     (stage_win.mapped_len >= KIRA_HUGEPAGE_SIZE &&
                      kira_huge_truss_is_aligned(stage_win.ptr, KIRA_HUGEPAGE_SIZE)));
    kira_apk_stage_window_free(&stage_win);
    if (!stage_ok || stage_win.ptr != NULL) return -13;
    return KIRA_APK_OK;
}
