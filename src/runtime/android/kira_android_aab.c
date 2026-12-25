#include "kira_android_aab.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/*
 * Contract: kira_android_aab_module
 *   requires:   non-NULL device/catalog/selection pointers and safe split filenames.
 *   ensures:    rejects path traversal/shell metacharacters and selects splits without size overflow.
 *   terminates: bounded by KIRA_AAB_MAX_SPLITS, KIRA_AAB_MAX_ABIS, and KIRA_AAB_MAX_LOCALES.
 *   effects:    writes split selection struct or formatted install command buffer only.
 */

static void kira_aab_strlcpy(char *dst, const char *src, size_t dst_size) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static int kira_aab_strcasecmp(const char *a, const char *b) {
    if (a == NULL && b == NULL) {
        return 0;
    }
    if (a == NULL) {
        return -1;
    }
    if (b == NULL) {
        return 1;
    }
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

/*
 * Normalize Android / BCP-47 locale tags to lowercase "lang" or "lang-region".
 * Examples:
 *   "hi"      -> "hi"
 *   "en_US"   -> "en-us"
 *   "en-rUS"  -> "en-us"
 *   "zh_rCN"  -> "zh-cn"
 *   "pt-BR"   -> "pt-br"
 */
static bool kira_aab_normalize_locale(const char *in, char *out, size_t out_size) {
    if (in == NULL || out == NULL || out_size < 4U) {
        return false;
    }

    size_t len = strlen(in);
    if (len < 2U || len >= out_size) {
        return false;
    }

    /* Primary language subtag: 2 or 3 ASCII letters */
    size_t i = 0U;
    size_t o = 0U;
    while (i < len && isalpha((unsigned char)in[i])) {
        if (o + 1U >= out_size) {
            return false;
        }
        out[o++] = (char)tolower((unsigned char)in[i++]);
    }
    if (o < 2U || o > 3U) {
        return false;
    }

    if (i == len) {
        out[o] = '\0';
        return true;
    }

    /* Optional separator '-' or '_' followed by optional Android 'r' prefix + region */
    if (in[i] != '-' && in[i] != '_') {
        return false;
    }
    i++;

    /* Handle Android resource qualifier style "en-rUS" / "zh_rCN" */
    if (i + 2U < len && (in[i] == 'r' || in[i] == 'R') &&
        isalpha((unsigned char)in[i + 1U])) {
        i++;
    }

    if (i >= len || o + 2U >= out_size) {
        return false;
    }
    out[o++] = '-';

    size_t reg_len = 0U;
    while (i < len && isalnum((unsigned char)in[i])) {
        if (o + 1U >= out_size) {
            return false;
        }
        out[o++] = (char)tolower((unsigned char)in[i++]);
        reg_len++;
    }

    if (i != len || reg_len < 2U || reg_len > 4U) {
        return false;
    }
    out[o] = '\0';
    return true;
}

static void kira_aab_locale_primary(const char *norm_locale, char *lang_out, size_t out_size) {
    if (norm_locale == NULL || lang_out == NULL || out_size == 0U) {
        return;
    }
    size_t i = 0U;
    while (norm_locale[i] != '\0' && norm_locale[i] != '-' && i + 1U < out_size) {
        lang_out[i] = norm_locale[i];
        i++;
    }
    lang_out[i] = '\0';
}

/*
 * Contract: kira_aab_strerror
 *   requires:   none.
 *   ensures:    returns static NUL-terminated diagnostic string for any err code.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_aab_strerror(int err) {
    switch (err) {
        case KIRA_AAB_OK:                 return "ok";
        case KIRA_AAB_ERR_ARGS:           return "invalid arguments";
        case KIRA_AAB_ERR_MIN_SDK:        return "device SDK below app min_sdk";
        case KIRA_AAB_ERR_MAX_SDK:        return "device SDK above app max_sdk";
        case KIRA_AAB_ERR_NO_BASE:        return "missing required base.apk";
        case KIRA_AAB_ERR_NO_ABI:         return "no compatible ABI split for device";
        case KIRA_AAB_ERR_CAPACITY:       return "capacity limit exceeded";
        case KIRA_AAB_ERR_FORMAT:         return "invalid split filename or format";
        case KIRA_AAB_ERR_BUF_TOO_SMALL:  return "output buffer too small";
        case KIRA_AAB_ERR_UNSAFE_INPUT:   return "unsafe path or shell metacharacter in input";
        default:                          return "unknown error";
    }
}

static int kira_aab_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

/* Reject percent-encoded NUL (%00), dot (%2e), slash (%2f), and backslash (%5c). */
static bool kira_aab_has_encoded_traversal(const char *s) {
    for (size_t i = 0U; s[i] != '\0' && s[i + 1U] != '\0' && s[i + 2U] != '\0'; i++) {
        if (s[i] == '%') {
            int hi = kira_aab_hex_val((unsigned char)s[i + 1U]);
            int lo = kira_aab_hex_val((unsigned char)s[i + 2U]);
            if (hi >= 0 && lo >= 0) {
                unsigned int byte = (unsigned int)((hi << 4) | lo);
                if (byte == 0x00U || byte == 0x2EU || byte == 0x2FU || byte == 0x5CU) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * Contract: kira_aab_path_is_safe
 *   requires:   none (returns false if path == NULL or empty).
 *   ensures:    rejects leading '-', '~', '#', "..", encoded %00/%2e/%2f/%5c,
 *               control bytes, and POSIX shell metacharacters.
 *   terminates: O(strlen(path)).
 *   effects:    none (pure).
 */
bool kira_aab_path_is_safe(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    if (path[0] == '-' || path[0] == '~' || path[0] == '#') {
        return false;
    }
    if (strstr(path, "..") != NULL || kira_aab_has_encoded_traversal(path)) {
        return false;
    }
    for (size_t i = 0U; path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
        switch (c) {
            case ';':
            case '|':
            case '&':
            case '$':
            case '`':
            case '(':
            case ')':
            case '<':
            case '>':
            case '\'':
            case '"':
            case '\\':
            case '!':
            case '*':
            case '?':
            case '[':
            case ']':
            case '{':
            case '}':
            case ' ':
            case '\n':
            case '\r':
                return false;
            default:
                break;
        }
    }
    return true;
}

/*
 * Contract: kira_aab_split_filename_is_safe
 *   requires:   none (returns false if name == NULL or empty).
 *   ensures:    enforces kira_aab_path_is_safe(name) and additionally rejects ZIP-slip
 *               vectors: leading '/', Windows drive prefix, "//", and "." segments.
 *   terminates: O(strlen(name)).
 *   effects:    none (pure).
 */
static bool kira_aab_split_filename_is_safe(const char *name) {
    if (!kira_aab_path_is_safe(name)) {
        return false;
    }
    if (name[0] == '/') {
        return false;
    }
    size_t len = strlen(name);
    if (len >= 2U &&
        (((unsigned char)name[0] >= 'A' && (unsigned char)name[0] <= 'Z') ||
         ((unsigned char)name[0] >= 'a' && (unsigned char)name[0] <= 'z')) &&
        name[1] == ':') {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        if (name[i] == '/' && (i + 1U) < len && name[i + 1U] == '/') {
            return false;
        }
        if (name[i] == '.') {
            bool seg_start = (i == 0U || name[i - 1U] == '/');
            bool seg_end = (i + 1U == len || name[i + 1U] == '/');
            if (seg_start && seg_end) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: kira_aab_abi_name
 *   requires:   none.
 *   ensures:    returns static NUL-terminated Android ABI name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_aab_abi_name(kira_aab_abi_t abi) {
    switch (abi) {
        case KIRA_AAB_ABI_X86_64:      return "x86_64";
        case KIRA_AAB_ABI_X86:         return "x86";
        case KIRA_AAB_ABI_ARM64_V8A:   return "arm64-v8a";
        case KIRA_AAB_ABI_ARMEABI_V7A: return "armeabi-v7a";
        case KIRA_AAB_ABI_RISCV64:     return "riscv64";
        case KIRA_AAB_ABI_NONE:
        default:                       return "none";
    }
}

/*
 * Contract: kira_aab_abi_from_str
 *   requires:   none (returns KIRA_AAB_ABI_NONE if str == NULL or unrecognized).
 *   ensures:    parses case-insensitive ABI string into kira_aab_abi_t.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_aab_abi_t kira_aab_abi_from_str(const char *str) {
    if (str == NULL) {
        return KIRA_AAB_ABI_NONE;
    }
    if (kira_aab_strcasecmp(str, "x86_64") == 0 ||
        kira_aab_strcasecmp(str, "x86-64") == 0) {
        return KIRA_AAB_ABI_X86_64;
    }
    if (kira_aab_strcasecmp(str, "x86") == 0) {
        return KIRA_AAB_ABI_X86;
    }
    if (kira_aab_strcasecmp(str, "arm64-v8a") == 0 ||
        kira_aab_strcasecmp(str, "arm64_v8a") == 0) {
        return KIRA_AAB_ABI_ARM64_V8A;
    }
    if (kira_aab_strcasecmp(str, "armeabi-v7a") == 0 ||
        kira_aab_strcasecmp(str, "armeabi_v7a") == 0) {
        return KIRA_AAB_ABI_ARMEABI_V7A;
    }
    if (kira_aab_strcasecmp(str, "riscv64") == 0) {
        return KIRA_AAB_ABI_RISCV64;
    }
    return KIRA_AAB_ABI_NONE;
}

/*
 * Contract: kira_aab_dpi_bucket_name
 *   requires:   none.
 *   ensures:    returns static NUL-terminated DPI bucket name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_aab_dpi_bucket_name(kira_aab_dpi_bucket_t bucket) {
    switch (bucket) {
        case KIRA_AAB_DPI_BUCKET_LDPI:    return "ldpi";
        case KIRA_AAB_DPI_BUCKET_MDPI:    return "mdpi";
        case KIRA_AAB_DPI_BUCKET_TVDPI:   return "tvdpi";
        case KIRA_AAB_DPI_BUCKET_HDPI:    return "hdpi";
        case KIRA_AAB_DPI_BUCKET_XHDPI:   return "xhdpi";
        case KIRA_AAB_DPI_BUCKET_XXHDPI:  return "xxhdpi";
        case KIRA_AAB_DPI_BUCKET_XXXHDPI: return "xxxhdpi";
        case KIRA_AAB_DPI_BUCKET_NONE:
        default:                          return "none";
    }
}

/*
 * Contract: kira_aab_dpi_bucket_value
 *   requires:   none.
 *   ensures:    returns numeric DPI value for bucket, or 0 for NONE/unknown.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
uint32_t kira_aab_dpi_bucket_value(kira_aab_dpi_bucket_t bucket) {
    switch (bucket) {
        case KIRA_AAB_DPI_BUCKET_LDPI:    return KIRA_AAB_DPI_LDPI;
        case KIRA_AAB_DPI_BUCKET_MDPI:    return KIRA_AAB_DPI_MDPI;
        case KIRA_AAB_DPI_BUCKET_TVDPI:   return KIRA_AAB_DPI_TVDPI;
        case KIRA_AAB_DPI_BUCKET_HDPI:    return KIRA_AAB_DPI_HDPI;
        case KIRA_AAB_DPI_BUCKET_XHDPI:   return KIRA_AAB_DPI_XHDPI;
        case KIRA_AAB_DPI_BUCKET_XXHDPI:  return KIRA_AAB_DPI_XXHDPI;
        case KIRA_AAB_DPI_BUCKET_XXXHDPI: return KIRA_AAB_DPI_XXXHDPI;
        case KIRA_AAB_DPI_BUCKET_NONE:
        default:                          return 0U;
    }
}

/*
 * Contract: kira_aab_dpi_bucket_from_str
 *   requires:   none (returns KIRA_AAB_DPI_BUCKET_NONE if str == NULL or unrecognized).
 *   ensures:    parses case-insensitive DPI bucket name into kira_aab_dpi_bucket_t.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_aab_dpi_bucket_t kira_aab_dpi_bucket_from_str(const char *str) {
    if (str == NULL) {
        return KIRA_AAB_DPI_BUCKET_NONE;
    }
    if (kira_aab_strcasecmp(str, "ldpi") == 0)    return KIRA_AAB_DPI_BUCKET_LDPI;
    if (kira_aab_strcasecmp(str, "mdpi") == 0)    return KIRA_AAB_DPI_BUCKET_MDPI;
    if (kira_aab_strcasecmp(str, "tvdpi") == 0)   return KIRA_AAB_DPI_BUCKET_TVDPI;
    if (kira_aab_strcasecmp(str, "hdpi") == 0)    return KIRA_AAB_DPI_BUCKET_HDPI;
    if (kira_aab_strcasecmp(str, "xhdpi") == 0)   return KIRA_AAB_DPI_BUCKET_XHDPI;
    if (kira_aab_strcasecmp(str, "xxhdpi") == 0)  return KIRA_AAB_DPI_BUCKET_XXHDPI;
    if (kira_aab_strcasecmp(str, "xxxhdpi") == 0) return KIRA_AAB_DPI_BUCKET_XXXHDPI;
    return KIRA_AAB_DPI_BUCKET_NONE;
}

static uint32_t kira_aab_abs_diff_u32(uint32_t a, uint32_t b) {
    return (a >= b) ? (a - b) : (b - a);
}

/*
 * Contract: kira_aab_dpi_closest_bucket
 *   requires:   none.
 *   ensures:    returns closest standard DPI bucket (higher density wins equidistant ties).
 *   terminates: bounded by 6 standard buckets.
 *   effects:    none (pure).
 */
kira_aab_dpi_bucket_t kira_aab_dpi_closest_bucket(uint32_t dpi) {
    static const kira_aab_dpi_bucket_t k_standard_buckets[] = {
        KIRA_AAB_DPI_BUCKET_LDPI,
        KIRA_AAB_DPI_BUCKET_MDPI,
        KIRA_AAB_DPI_BUCKET_HDPI,
        KIRA_AAB_DPI_BUCKET_XHDPI,
        KIRA_AAB_DPI_BUCKET_XXHDPI,
        KIRA_AAB_DPI_BUCKET_XXXHDPI
    };

    kira_aab_dpi_bucket_t best = KIRA_AAB_DPI_BUCKET_MDPI;
    uint32_t best_diff = UINT32_MAX;
    uint32_t best_val = 0U;

    for (size_t i = 0U; i < sizeof(k_standard_buckets) / sizeof(k_standard_buckets[0]); i++) {
        uint32_t val = kira_aab_dpi_bucket_value(k_standard_buckets[i]);
        uint32_t diff = kira_aab_abs_diff_u32(dpi, val);
        /* On equidistant tie, prefer higher density bucket (downscaling > upscaling) */
        if (diff < best_diff || (diff == best_diff && val > best_val)) {
            best = k_standard_buckets[i];
            best_diff = diff;
            best_val = val;
        }
    }
    return best;
}

/*
 * Contract: kira_aab_device_init
 *   requires:   dev != NULL, screen_dpi > 0, sdk_version > 0.
 *   ensures:    zeroes *dev and sets screen_dpi and sdk_version.
 *   terminates: O(1).
 *   effects:    writes *dev.
 */
int kira_aab_device_init(kira_aab_device_t *dev, uint32_t screen_dpi, uint32_t sdk_version) {
    if (dev == NULL || screen_dpi == 0U || sdk_version == 0U) {
        return KIRA_AAB_ERR_ARGS;
    }
    memset(dev, 0, sizeof(*dev));
    dev->screen_dpi = screen_dpi;
    dev->sdk_version = sdk_version;
    return KIRA_AAB_OK;
}

/*
 * Contract: kira_aab_device_add_abi
 *   requires:   dev != NULL, abi != KIRA_AAB_ABI_NONE.
 *   ensures:    registers or updates ABI in dev->abis within KIRA_AAB_MAX_ABIS.
 *   terminates: bounded by KIRA_AAB_MAX_ABIS.
 *   effects:    mutates *dev.
 */
int kira_aab_device_add_abi(kira_aab_device_t *dev, kira_aab_abi_t abi, bool binary_translated) {
    if (dev == NULL || abi == KIRA_AAB_ABI_NONE) {
        return KIRA_AAB_ERR_ARGS;
    }
    if (dev->abi_count > KIRA_AAB_MAX_ABIS) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    for (size_t i = 0U; i < dev->abi_count; i++) {
        if (dev->abis[i].abi == abi) {
            /* Update translation flag if re-registered */
            dev->abis[i].binary_translated = binary_translated;
            return KIRA_AAB_OK;
        }
    }
    if (dev->abi_count >= KIRA_AAB_MAX_ABIS) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    dev->abis[dev->abi_count].abi = abi;
    dev->abis[dev->abi_count].binary_translated = binary_translated;
    dev->abi_count++;
    return KIRA_AAB_OK;
}

/*
 * Contract: kira_aab_device_add_locale
 *   requires:   dev != NULL, locale != NULL.
 *   ensures:    normalizes and deduplicates locale in dev->locales within KIRA_AAB_MAX_LOCALES.
 *   terminates: bounded by KIRA_AAB_MAX_LOCALES and strlen(locale).
 *   effects:    mutates *dev.
 */
int kira_aab_device_add_locale(kira_aab_device_t *dev, const char *locale) {
    if (dev == NULL || locale == NULL) {
        return KIRA_AAB_ERR_ARGS;
    }
    char norm[KIRA_AAB_LOCALE_MAX];
    if (!kira_aab_normalize_locale(locale, norm, sizeof(norm))) {
        return KIRA_AAB_ERR_FORMAT;
    }
    if (dev->locale_count > KIRA_AAB_MAX_LOCALES) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    for (size_t i = 0U; i < dev->locale_count; i++) {
        if (strncmp(dev->locales[i], norm, KIRA_AAB_LOCALE_MAX) == 0) {
            return KIRA_AAB_OK;
        }
    }
    if (dev->locale_count >= KIRA_AAB_MAX_LOCALES) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    kira_aab_strlcpy(dev->locales[dev->locale_count], norm, KIRA_AAB_LOCALE_MAX);
    dev->locale_count++;
    return KIRA_AAB_OK;
}

/*
 * Contract: kira_aab_catalog_init
 *   requires:   cat != NULL, package_name != NULL, package_name[0] != '\0'.
 *   ensures:    zeroes *cat and initializes package_name, version_code, min_sdk, target_sdk.
 *   terminates: O(1).
 *   effects:    writes *cat.
 */
int kira_aab_catalog_init(kira_aab_catalog_t *cat,
                          const char         *package_name,
                          uint32_t            version_code,
                          uint32_t            min_sdk,
                          uint32_t            target_sdk) {
    if (cat == NULL || package_name == NULL || package_name[0] == '\0') {
        return KIRA_AAB_ERR_ARGS;
    }
    memset(cat, 0, sizeof(*cat));
    kira_aab_strlcpy(cat->package_name, package_name, sizeof(cat->package_name));
    cat->version_code = version_code;
    cat->min_sdk = min_sdk;
    cat->target_sdk = target_sdk;
    cat->max_sdk = 0U;
    return KIRA_AAB_OK;
}

static bool kira_aab_ends_with_ci(const char *str, const char *suffix) {
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    if (slen < suflen) {
        return false;
    }
    return kira_aab_strcasecmp(str + (slen - suflen), suffix) == 0;
}

/*
 * Contract: kira_aab_parse_split_filename
 *   requires:   filename != NULL, out != NULL, filename[0] != '\0'.
 *   ensures:    rejects ZIP-slip/unsafe filenames and overlong paths (>= KIRA_AAB_NAME_MAX)
 *               without silent truncation, classifying base/ABI/DPI/locale/feature splits.
 *   terminates: O(strlen(filename)).
 *   effects:    writes *out on KIRA_AAB_OK.
 */
int kira_aab_parse_split_filename(const char *filename, kira_aab_split_t *out) {
    if (filename == NULL || out == NULL || filename[0] == '\0') {
        return KIRA_AAB_ERR_ARGS;
    }
    if (!kira_aab_split_filename_is_safe(filename)) {
        return KIRA_AAB_ERR_UNSAFE_INPUT;
    }
    if (strlen(filename) >= KIRA_AAB_NAME_MAX) {
        return KIRA_AAB_ERR_FORMAT;
    }

    /* Strip any directory prefix when classifying, but preserve filename */
    const char *base = strrchr(filename, '/');
    base = (base != NULL) ? (base + 1) : filename;

    if (!kira_aab_ends_with_ci(base, ".apk")) {
        return KIRA_AAB_ERR_FORMAT;
    }

    size_t base_len = strlen(base);
    if (base_len <= 4U || base_len >= KIRA_AAB_NAME_MAX) {
        return KIRA_AAB_ERR_FORMAT;
    }

    memset(out, 0, sizeof(*out));
    kira_aab_strlcpy(out->filename, filename, sizeof(out->filename));

    /* Copy stem without ".apk" */
    char stem[KIRA_AAB_NAME_MAX];
    size_t stem_len = base_len - 4U;
    memcpy(stem, base, stem_len);
    stem[stem_len] = '\0';

    /* Base APK */
    if (kira_aab_strcasecmp(stem, "base") == 0 ||
        kira_aab_strcasecmp(stem, "base-master") == 0) {
        out->kind = KIRA_AAB_SPLIT_BASE;
        out->required = true;
        return KIRA_AAB_OK;
    }

    /* Extract qualifier token from "split_config.<qual>" or "base-<qual>" */
    const char *qual = NULL;
    if (strncmp(stem, "split_config.", 13U) == 0 && stem[13U] != '\0') {
        qual = stem + 13U;
    } else if (strncmp(stem, "base-", 5U) == 0 && stem[5U] != '\0') {
        qual = stem + 5U;
    } else {
        const char *cfg = strstr(stem, ".config.");
        if (cfg != NULL && cfg[8U] != '\0') {
            qual = cfg + 8U;
        }
    }

    if (qual != NULL) {
        /* 1. ABI split */
        kira_aab_abi_t abi = kira_aab_abi_from_str(qual);
        if (abi != KIRA_AAB_ABI_NONE) {
            out->kind = KIRA_AAB_SPLIT_ABI;
            out->abi = abi;
            return KIRA_AAB_OK;
        }

        /* 2. DPI density split */
        kira_aab_dpi_bucket_t bucket = kira_aab_dpi_bucket_from_str(qual);
        if (bucket != KIRA_AAB_DPI_BUCKET_NONE) {
            out->kind = KIRA_AAB_SPLIT_DPI;
            out->dpi_bucket = bucket;
            out->dpi_value = kira_aab_dpi_bucket_value(bucket);
            return KIRA_AAB_OK;
        }

        /* 3. Locale split */
        char norm_loc[KIRA_AAB_LOCALE_MAX];
        if (kira_aab_normalize_locale(qual, norm_loc, sizeof(norm_loc))) {
            out->kind = KIRA_AAB_SPLIT_LOCALE;
            kira_aab_strlcpy(out->locale, norm_loc, sizeof(out->locale));
            return KIRA_AAB_OK;
        }
    }

    /* Fallback: dynamic feature module APK */
    out->kind = KIRA_AAB_SPLIT_FEATURE;
    return KIRA_AAB_OK;
}

/*
 * Contract: kira_aab_catalog_add_split
 *   requires:   cat != NULL, split != NULL, split->filename NUL-terminated & safe.
 *   ensures:    appends split to cat->splits within KIRA_AAB_MAX_SPLITS.
 *   terminates: O(strlen(split->filename)).
 *   effects:    mutates *cat.
 */
int kira_aab_catalog_add_split(kira_aab_catalog_t *cat, const kira_aab_split_t *split) {
    if (cat == NULL || split == NULL || split->filename[0] == '\0') {
        return KIRA_AAB_ERR_ARGS;
    }
    if (memchr(split->filename, '\0', KIRA_AAB_NAME_MAX) == NULL ||
        !kira_aab_split_filename_is_safe(split->filename)) {
        return KIRA_AAB_ERR_UNSAFE_INPUT;
    }
    if (split->kind == KIRA_AAB_SPLIT_LOCALE &&
        memchr(split->locale, '\0', KIRA_AAB_LOCALE_MAX) == NULL) {
        return KIRA_AAB_ERR_FORMAT;
    }
    if (cat->split_count >= KIRA_AAB_MAX_SPLITS) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    cat->splits[cat->split_count] = *split;
    if (cat->splits[cat->split_count].kind == KIRA_AAB_SPLIT_DPI &&
        cat->splits[cat->split_count].dpi_value == 0U) {
        cat->splits[cat->split_count].dpi_value =
            kira_aab_dpi_bucket_value(cat->splits[cat->split_count].dpi_bucket);
    }
    cat->split_count++;
    return KIRA_AAB_OK;
}

/*
 * Contract: kira_aab_catalog_add_filename
 *   requires:   cat != NULL, filename != NULL.
 *   ensures:    parses filename via kira_aab_parse_split_filename and adds split to cat.
 *   terminates: O(strlen(filename)).
 *   effects:    mutates *cat.
 */
int kira_aab_catalog_add_filename(kira_aab_catalog_t *cat,
                                  const char         *filename,
                                  uint64_t            size_bytes) {
    if (cat == NULL || filename == NULL) {
        return KIRA_AAB_ERR_ARGS;
    }
    kira_aab_split_t split;
    int rc = kira_aab_parse_split_filename(filename, &split);
    if (rc != KIRA_AAB_OK) {
        return rc;
    }
    split.size_bytes = size_bytes;
    return kira_aab_catalog_add_split(cat, &split);
}

static bool kira_aab_selection_contains_idx(const size_t *picked, size_t count, size_t idx) {
    for (size_t i = 0U; i < count; i++) {
        if (picked[i] == idx) {
            return true;
        }
    }
    return false;
}

static int kira_aab_append_selected(kira_aab_selection_t     *out,
                                    const kira_aab_catalog_t *cat,
                                    size_t                   *picked_indices,
                                    size_t                    idx) {
    if (idx >= cat->split_count || idx >= KIRA_AAB_MAX_SPLITS) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    if (memchr(cat->splits[idx].filename, '\0', KIRA_AAB_NAME_MAX) == NULL ||
        !kira_aab_split_filename_is_safe(cat->splits[idx].filename)) {
        return KIRA_AAB_ERR_UNSAFE_INPUT;
    }
    if (kira_aab_selection_contains_idx(picked_indices, out->count, idx)) {
        return KIRA_AAB_OK;
    }
    if (out->count >= KIRA_AAB_MAX_SPLITS) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    uint64_t add_bytes = cat->splits[idx].size_bytes;
    if (add_bytes > UINT64_MAX - out->total_bytes) {
        return KIRA_AAB_ERR_CAPACITY;
    }
    picked_indices[out->count] = idx;
    out->splits[out->count] = cat->splits[idx];
    out->total_bytes += add_bytes;
    out->count++;
    return KIRA_AAB_OK;
}

/*
 * Contract: kira_aab_select_splits
 *   requires:   device != NULL, catalog != NULL, out != NULL; sdk_version > 0, screen_dpi > 0.
 *   ensures:    selects base + compatible ABI + closest DPI + matching locales with overflow-safe
 *               total_bytes accumulation.
 *   terminates: bounded by KIRA_AAB_MAX_SPLITS, KIRA_AAB_MAX_ABIS, KIRA_AAB_MAX_LOCALES.
 *   effects:    writes *out.
 */
int kira_aab_select_splits(const kira_aab_device_t  *device,
                           const kira_aab_catalog_t *catalog,
                           kira_aab_selection_t     *out) {
    if (device == NULL || catalog == NULL || out == NULL) {
        return KIRA_AAB_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (device->sdk_version == 0U || device->screen_dpi == 0U) {
        return KIRA_AAB_ERR_ARGS;
    }
    if (catalog->split_count > KIRA_AAB_MAX_SPLITS ||
        device->abi_count > KIRA_AAB_MAX_ABIS ||
        device->locale_count > KIRA_AAB_MAX_LOCALES) {
        return KIRA_AAB_ERR_CAPACITY;
    }

    /* 1. SDK version compatibility checks */
    if (catalog->min_sdk > device->sdk_version) {
        return KIRA_AAB_ERR_MIN_SDK;
    }
    if (catalog->max_sdk != 0U && device->sdk_version > catalog->max_sdk) {
        return KIRA_AAB_ERR_MAX_SDK;
    }

    size_t picked_indices[KIRA_AAB_MAX_SPLITS];

    /* 2. Locate and select required base.apk */
    bool found_base = false;
    for (size_t i = 0U; i < catalog->split_count; i++) {
        if (catalog->splits[i].kind == KIRA_AAB_SPLIT_BASE) {
            int rc = kira_aab_append_selected(out, catalog, picked_indices, i);
            if (rc != KIRA_AAB_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            found_base = true;
            break;
        }
    }
    if (!found_base) {
        memset(out, 0, sizeof(*out));
        return KIRA_AAB_ERR_NO_BASE;
    }

    /* 3. ABI selection: prefer native ABIs in device priority order, then binary-translated */
    bool catalog_has_abi = false;
    for (size_t i = 0U; i < catalog->split_count; i++) {
        if (catalog->splits[i].kind == KIRA_AAB_SPLIT_ABI) {
            catalog_has_abi = true;
            break;
        }
    }

    if (catalog_has_abi) {
        bool matched_abi = false;
        /* Pass 0: native ABIs only; Pass 1: binary-translated ABIs */
        for (int pass = 0; pass < 2 && !matched_abi; pass++) {
            bool want_translated = (pass == 1);
            for (size_t d = 0U; d < device->abi_count && !matched_abi; d++) {
                if (device->abis[d].binary_translated != want_translated) {
                    continue;
                }
                for (size_t s = 0U; s < catalog->split_count; s++) {
                    if (catalog->splits[s].kind == KIRA_AAB_SPLIT_ABI &&
                        catalog->splits[s].abi == device->abis[d].abi) {
                        int rc = kira_aab_append_selected(out, catalog, picked_indices, s);
                        if (rc != KIRA_AAB_OK) {
                            memset(out, 0, sizeof(*out));
                            return rc;
                        }
                        out->selected_abi = device->abis[d].abi;
                        out->used_binary_translation = want_translated;
                        matched_abi = true;
                        break;
                    }
                }
            }
        }
        if (!matched_abi) {
            memset(out, 0, sizeof(*out));
            return KIRA_AAB_ERR_NO_ABI;
        }
    }

    /* 4. Screen DPI selection: closest density bucket (higher density wins equidistant tie) */
    bool found_dpi = false;
    size_t best_dpi_idx = 0U;
    uint32_t best_dpi_diff = UINT32_MAX;
    uint32_t best_dpi_val = 0U;

    for (size_t s = 0U; s < catalog->split_count; s++) {
        if (catalog->splits[s].kind != KIRA_AAB_SPLIT_DPI) {
            continue;
        }
        uint32_t dpi_val = catalog->splits[s].dpi_value;
        if (dpi_val == 0U) {
            dpi_val = kira_aab_dpi_bucket_value(catalog->splits[s].dpi_bucket);
        }
        if (dpi_val == 0U) {
            continue;
        }
        uint32_t diff = kira_aab_abs_diff_u32(device->screen_dpi, dpi_val);
        if (!found_dpi || diff < best_dpi_diff ||
            (diff == best_dpi_diff && dpi_val > best_dpi_val)) {
            found_dpi = true;
            best_dpi_idx = s;
            best_dpi_diff = diff;
            best_dpi_val = dpi_val;
        }
    }

    if (found_dpi) {
        int rc = kira_aab_append_selected(out, catalog, picked_indices, best_dpi_idx);
        if (rc != KIRA_AAB_OK) {
            memset(out, 0, sizeof(*out));
            return rc;
        }
        out->selected_dpi_bucket = catalog->splits[best_dpi_idx].dpi_bucket;
        out->selected_dpi_value = best_dpi_val;
    }

    /* 5. Locale selection: match each preferred device locale (exact first, then primary language) */
    for (size_t l = 0U; l < device->locale_count; l++) {
        if (memchr(device->locales[l], '\0', KIRA_AAB_LOCALE_MAX) == NULL) {
            continue;
        }
        char dev_norm[KIRA_AAB_LOCALE_MAX];
        if (!kira_aab_normalize_locale(device->locales[l], dev_norm, sizeof(dev_norm))) {
            continue;
        }
        char dev_lang[KIRA_AAB_LOCALE_MAX];
        kira_aab_locale_primary(dev_norm, dev_lang, sizeof(dev_lang));

        bool found_exact = false;
        size_t exact_idx = 0U;
        bool found_lang = false;
        size_t lang_idx = 0U;

        for (size_t s = 0U; s < catalog->split_count; s++) {
            if (catalog->splits[s].kind != KIRA_AAB_SPLIT_LOCALE) {
                continue;
            }
            if (memchr(catalog->splits[s].locale, '\0', KIRA_AAB_LOCALE_MAX) == NULL) {
                continue;
            }
            char split_norm[KIRA_AAB_LOCALE_MAX];
            if (!kira_aab_normalize_locale(catalog->splits[s].locale,
                                           split_norm, sizeof(split_norm))) {
                continue;
            }
            if (strcmp(split_norm, dev_norm) == 0) {
                found_exact = true;
                exact_idx = s;
                break;
            }
            char split_lang[KIRA_AAB_LOCALE_MAX];
            kira_aab_locale_primary(split_norm, split_lang, sizeof(split_lang));
            if (!found_lang && strcmp(split_lang, dev_lang) == 0 &&
                strcmp(split_norm, split_lang) == 0) {
                found_lang = true;
                lang_idx = s;
            }
        }

        if (found_exact || found_lang) {
            size_t chosen = found_exact ? exact_idx : lang_idx;
            if (!kira_aab_selection_contains_idx(picked_indices, out->count, chosen)) {
                int rc = kira_aab_append_selected(out, catalog, picked_indices, chosen);
                if (rc != KIRA_AAB_OK) {
                    memset(out, 0, sizeof(*out));
                    return rc;
                }
                out->matched_locale_count++;
            }
        }
    }

    return KIRA_AAB_OK;
}

/*
 * Contract: kira_aab_format_waydroid_install_cmd
 *   requires:   sel != NULL, buf != NULL, buf_size > 0, sel->count in [1..KIRA_AAB_MAX_SPLITS].
 *   ensures:    validates dir_prefix and all split filenames against traversal/shell injection;
 *               clears buf[0] on error.
 *   terminates: bounded by sel->count <= KIRA_AAB_MAX_SPLITS.
 *   effects:    writes buf[0..buf_size-1].
 */
int kira_aab_format_waydroid_install_cmd(const kira_aab_selection_t *sel,
                                         const char                 *dir_prefix,
                                         char                       *buf,
                                         size_t                      buf_size) {
    if (buf == NULL || buf_size == 0U) {
        return KIRA_AAB_ERR_ARGS;
    }
    buf[0] = '\0';
    if (sel == NULL || sel->count == 0U) {
        return KIRA_AAB_ERR_ARGS;
    }
    if (sel->count > KIRA_AAB_MAX_SPLITS) {
        return KIRA_AAB_ERR_CAPACITY;
    }

    bool has_prefix = (dir_prefix != NULL && dir_prefix[0] != '\0');
    if (has_prefix && !kira_aab_path_is_safe(dir_prefix)) {
        return KIRA_AAB_ERR_UNSAFE_INPUT;
    }
    for (size_t i = 0U; i < sel->count; i++) {
        if (memchr(sel->splits[i].filename, '\0', KIRA_AAB_NAME_MAX) == NULL ||
            !kira_aab_split_filename_is_safe(sel->splits[i].filename)) {
            return KIRA_AAB_ERR_UNSAFE_INPUT;
        }
    }

    int written = snprintf(buf, buf_size, "waydroid app install");
    if (written < 0 || (size_t)written >= buf_size) {
        buf[0] = '\0';
        return KIRA_AAB_ERR_BUF_TOO_SMALL;
    }
    size_t pos = (size_t)written;

    bool prefix_has_slash = has_prefix && (dir_prefix[strlen(dir_prefix) - 1U] == '/');

    for (size_t i = 0U; i < sel->count; i++) {
        int n;
        if (has_prefix) {
            n = snprintf(buf + pos, buf_size - pos, " %s%s%s",
                         dir_prefix,
                         prefix_has_slash ? "" : "/",
                         sel->splits[i].filename);
        } else {
            n = snprintf(buf + pos, buf_size - pos, " %s", sel->splits[i].filename);
        }
        if (n < 0 || (size_t)n >= buf_size - pos) {
            buf[0] = '\0';
            return KIRA_AAB_ERR_BUF_TOO_SMALL;
        }
        pos += (size_t)n;
    }

    return KIRA_AAB_OK;
}
