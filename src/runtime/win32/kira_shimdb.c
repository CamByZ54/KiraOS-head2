#include "kira_shimdb.h"

#include <stdio.h>
#include <string.h>

/* Bounded parser and table limits (zero BSS, no 4 MiB cap). */
#define KIRA_SHIMDB_MAX_PATH_LEN      4096u
#define KIRA_SHIMDB_MAX_BASENAME_LEN  256u
#define KIRA_SHIMDB_MAX_NOTE_LEN      256u

/* Compile-time size & layout guarantees (ISO C11). */
_Static_assert(sizeof(kira_shim_pe_attr_t) <= 64u,
               "kira_shim_pe_attr_t must be <= 64 B");
_Static_assert(sizeof(kira_shim_ver_lie_t) == 16u,
               "kira_shim_ver_lie_t must be exactly 16 B");
_Static_assert(KIRA_SHIM_ENTRY_PATTERN_CAP <= KIRA_SHIMDB_MAX_BASENAME_LEN,
               "entry pattern cap must fit basename bound");
_Static_assert(KIRA_SHIM_ENTRY_NOTE_CAP <= KIRA_SHIMDB_MAX_NOTE_LEN,
               "entry note cap must fit note bound");

/* Exhaustive mask of valid NT/Win32 shim dispatch flags. */
#define KIRA_SHIM_KNOWN_MASK                                              \
    (KIRA_SHIM_NO_ESYNC | KIRA_SHIM_NO_FSYNC | KIRA_SHIM_FORCE_WINED3D |  \
     KIRA_SHIM_VKD3D_NO_HVV | KIRA_SHIM_DXVK_GPL_OFF |                    \
     KIRA_SHIM_LOW_RAM_4G_CAP | KIRA_SHIM_WIN10_VERSION_LIE |             \
     KIRA_SHIM_DISABLE_NVAPI)

/* Exhaustive mask of valid PE attribute pinning flags. */
#define KIRA_SHIM_PIN_KNOWN_MASK                                          \
    (KIRA_SHIM_PIN_SIZE | KIRA_SHIM_PIN_CHECKSUM |                        \
     KIRA_SHIM_PIN_TIMESTAMP | KIRA_SHIM_PIN_IMAGE_SIZE |                 \
     KIRA_SHIM_PIN_CRC32C | KIRA_SHIM_PIN_MACHINE |                       \
     KIRA_SHIM_PIN_SUBSYSTEM | KIRA_SHIM_PIN_SHA256_PREFIX)

/* Exhaustive mask of valid version-lie & \sys32x86 flags. */
#define KIRA_SHIM_VER_KNOWN_MASK                                          \
    (KIRA_SHIM_VER_FLAG_ACTIVE | KIRA_SHIM_VER_FLAG_SYS32X86 |            \
     KIRA_SHIM_VER_FLAG_WOW64_DIR | KIRA_SHIM_VER_FLAG_BUILD_LIE |        \
     KIRA_SHIM_VER_FLAG_CSD_LIE | KIRA_SHIM_VER_FLAG_RESET_BUDGET)

typedef struct {
    uint64_t key64;
    uint16_t entry_index;
} kira_shimdb_idx_slot_t;

/* Compact read-only per-PE compatibility shim database (zero BSS). */
static const kira_shim_entry_t k_shimdb_entries[] = {
    {
        "gta5.exe",
        KIRA_SHIM_DXVK_GPL_OFF | KIRA_SHIM_LOW_RAM_4G_CAP,
        "d3d11=n,b;dxgi=n",
        4096u,
        "Cap DXVK pipeline memory on 4-8 GiB dual-core hosts"
    },
    {
        "dx11_launcher_profile.exe",
        KIRA_SHIM_WIN10_VERSION_LIE | KIRA_SHIM_NO_ESYNC,
        "d3d11=n,b",
        2048u,
        "Avoid launcher esync FD exhaustion"
    },
    {
        "dx12_openworld_profile.exe",
        KIRA_SHIM_VKD3D_NO_HVV | KIRA_SHIM_DISABLE_NVAPI,
        "d3d12=n;d3d12core=n",
        6144u,
        "Disable HVV upload heap on integrated GPUs"
    },
    {
        "vk_shader_heavy_profile.exe",
        KIRA_SHIM_VKD3D_NO_HVV | KIRA_SHIM_LOW_RAM_4G_CAP,
        "d3d12=n;d3d12core=n",
        6144u,
        "Bound VKD3D-Proton shader heap"
    },
    {
        "kernel_ac_blocked.exe",
        KIRA_SHIM_NO_ESYNC | KIRA_SHIM_NO_FSYNC | KIRA_SHIM_WIN10_VERSION_LIE,
        "",
        0u,
        "Kernel anti-cheat incompatible; report policy honestly"
    },
    {
        "setup.exe",
        KIRA_SHIM_FORCE_WINED3D | KIRA_SHIM_WIN10_VERSION_LIE,
        "mscoree=d",
        1024u,
        "Legacy installer UI compatibility"
    }
};

/*
 * Optional PE attribute pins per built-in entry (zero BSS).
 * pin_mask == 0 means basename-only matching unless caller pins explicitly.
 */
static const kira_shim_pe_attr_t k_shimdb_entry_pins[] = {
    { 0u, 0u, 0u, 0u, 0u, 0x8664u, 2u, 0u, KIRA_SHIM_PIN_MACHINE, {0} },
    { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, KIRA_SHIM_PIN_NONE, {0} },
    { 0u, 0u, 0u, 0u, 0u, 0x8664u, 2u, 0u, KIRA_SHIM_PIN_MACHINE, {0} },
    { 0u, 0u, 0u, 0u, 0u, 0x8664u, 2u, 0u, KIRA_SHIM_PIN_MACHINE, {0} },
    { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, KIRA_SHIM_PIN_NONE, {0} },
    { 0u, 0u, 0u, 0u, 0u, 0u, 2u, 0u, KIRA_SHIM_PIN_SUBSYSTEM, {0} }
};

/*
 * Sorted 64-bit ((fnv1a << 32) | crc32c) index over k_shimdb_entries[] for
 * O(log N) binary-search lookup (zero BSS, strictly ascending key64).
 */
static const kira_shimdb_idx_slot_t k_shimdb_sorted_index[] = {
    { 0x0B692BDA6D6FCB45ULL, 3u }, /* vk_shader_heavy_profile.exe */
    { 0x3EFA9348D6E024DCULL, 5u }, /* setup.exe */
    { 0x5A0ADE0DB804DD9FULL, 2u }, /* dx12_openworld_profile.exe */
    { 0x6C2B2E3CAF513C43ULL, 4u }, /* kernel_ac_blocked.exe */
    { 0x8D81E49CE43F5C90ULL, 1u }, /* dx11_launcher_profile.exe */
    { 0xFEAF30EEB9D83985ULL, 0u }  /* gta5.exe */
};

/*
 * Contract: ascii_lower
 *   requires:   any char value c.
 *   ensures:    returns lowercase ASCII equivalent if c in ['A','Z'], else c.
 *   terminates: O(1) unconditional.
 *   effects:    none (pure).
 */
static char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

/*
 * Contract: is_ascii_ctrl
 *   requires:   any char value c.
 *   ensures:    returns true iff c is an ASCII control character (< 0x20 or 0x7f).
 *   terminates: O(1) unconditional.
 *   effects:    none (pure).
 */
static bool is_ascii_ctrl(char c) {
    unsigned char uc = (unsigned char)c;
    return (uc < 0x20u) || (uc == 0x7fu);
}

/*
 * Contract: is_valid_override_char
 *   requires:   any char value c.
 *   ensures:    returns true iff c is permitted in WINEDLLOVERRIDES tag strings.
 *   terminates: O(1) unconditional.
 *   effects:    none (pure).
 */
static bool is_valid_override_char(char c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9')) {
        return true;
    }
    return (c == '_' || c == '.' || c == ',' || c == '=' ||
            c == ';' || c == '-');
}

/*
 * Contract: crc32c_update_byte
 *   requires:   any running crc value and byte b.
 *   ensures:    returns Castagnoli (0x82F63B78) CRC32C step.
 *   terminates: O(1) (8 fixed iterations).
 *   effects:    none (pure, zero BSS).
 */
static uint32_t crc32c_update_byte(uint32_t crc, uint8_t b) {
    crc ^= (uint32_t)b;
    for (uint32_t bit = 0u; bit < 8u; bit++) {
        uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
        crc = (crc >> 1) ^ (0x82F63B78u & mask);
    }
    return crc;
}

/*
 * Contract: crc32c_bytes
 *   requires:   data != NULL if len > 0.
 *   ensures:    returns standard Castagnoli CRC32C over data[0..len-1].
 *   terminates: bounded by len.
 *   effects:    none (pure, zero BSS).
 */
static uint32_t crc32c_bytes(const void *data, size_t len) {
    if (!data && len > 0u) {
        return 0u;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; i++) {
        crc = crc32c_update_byte(crc, p[i]);
    }
    return ~crc;
}

/*
 * Contract: bounded_strnlen
 *   requires:   s != NULL, max_len > 0.
 *   ensures:    returns length <= max_len; returns max_len if NUL not found
 *               within max_len bytes.
 *   terminates: bounded by max_len iterations.
 *   effects:    reads s[0..min(len, max_len)-1] only.
 */
static size_t bounded_strnlen(const char *s, size_t max_len) {
    if (!s || max_len == 0u) {
        return 0u;
    }
    size_t i = 0u;
    while (i < max_len && s[i] != '\0') {
        i++;
    }
    return i;
}

/*
 * Contract: extract_bounded_basename
 *   requires:   path != NULL, out_len != NULL.
 *   ensures:    returns non-NULL pointer to valid non-empty basename with
 *               0 < *out_len < KIRA_SHIMDB_MAX_BASENAME_LEN and no control chars,
 *               or NULL (fail-closed) if path is overlong, empty, ends in a
 *               separator, or contains ASCII control characters.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN iterations.
 *   effects:    writes *out_len only.
 */
static const char *extract_bounded_basename(const char *path, size_t *out_len) {
    if (!path || !out_len) {
        return NULL;
    }
    *out_len = 0u;

    size_t path_len = bounded_strnlen(path, KIRA_SHIMDB_MAX_PATH_LEN);
    if (path_len == 0u || path_len >= KIRA_SHIMDB_MAX_PATH_LEN) {
        return NULL;
    }

    const char *base = path;
    const char *seg_start = path;
    for (size_t i = 0u; i < path_len; i++) {
        if (is_ascii_ctrl(path[i])) {
            return NULL;
        }
        if (path[i] == '/' || path[i] == '\\') {
            size_t seg_len = (size_t)(&path[i] - seg_start);
            if ((seg_len == 1u && seg_start[0] == '.') ||
                (seg_len == 2u && seg_start[0] == '.' && seg_start[1] == '.')) {
                return NULL;
            }
            base = &path[i + 1u];
            seg_start = base;
        }
    }

    size_t base_len = path_len - (size_t)(base - path);
    if (base_len == 0u || base_len >= KIRA_SHIMDB_MAX_BASENAME_LEN ||
        (base_len == 1u && base[0] == '.') ||
        (base_len == 2u && base[0] == '.' && base[1] == '.')) {
        return NULL;
    }

    *out_len = base_len;
    return base;
}

/*
 * Contract: ascii_streq_ci_bounded
 *   requires:   a != NULL, b != NULL, max_len > 0.
 *   ensures:    returns true iff a and b are NUL-terminated within max_len and
 *               equal under ASCII case-folding; false on mismatch or overlength.
 *   terminates: bounded by max_len iterations.
 *   effects:    none (pure).
 */
static bool ascii_streq_ci_bounded(const char *a, const char *b, size_t max_len) {
    if (!a || !b || max_len == 0u) {
        return false;
    }
    for (size_t i = 0u; i < max_len; i++) {
        char ca = a[i];
        char cb = b[i];
        if (ascii_lower(ca) != ascii_lower(cb)) {
            return false;
        }
        if (ca == '\0') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: validate_dll_overrides_str
 *   requires:   overrides != NULL, max_buf_size > 0.
 *   ensures:    returns true iff overrides is NUL-terminated strictly below
 *               max_buf_size and every character passes is_valid_override_char.
 *   terminates: bounded by max_buf_size iterations.
 *   effects:    none (pure).
 */
static bool validate_dll_overrides_str(const char *overrides, size_t max_buf_size) {
    if (!overrides || max_buf_size == 0u) {
        return false;
    }
    size_t len = bounded_strnlen(overrides, max_buf_size);
    if (len >= max_buf_size) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        if (!is_valid_override_char(overrides[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: validate_shim_entry
 *   requires:   entry != NULL.
 *   ensures:    returns true iff SDB/shim record has a valid bounded basename
 *               pattern (no separators/control chars), valid NT/Win32 quirk
 *               flags within KIRA_SHIM_KNOWN_MASK, bounded WINEDLLOVERRIDES
 *               tag string, and bounded printable rationale note.
 *   terminates: bounded by fixed field maxima.
 *   effects:    none (pure).
 */
static bool validate_shim_entry(const kira_shim_entry_t *entry) {
    if (!entry) {
        return false;
    }
    if ((entry->quirk_flags & ~KIRA_SHIM_KNOWN_MASK) != 0u) {
        return false;
    }

    size_t pat_len = bounded_strnlen(entry->exe_pattern, sizeof(entry->exe_pattern));
    if (pat_len == 0u || pat_len >= sizeof(entry->exe_pattern)) {
        return false;
    }
    for (size_t i = 0u; i < pat_len; i++) {
        char c = entry->exe_pattern[i];
        if (is_ascii_ctrl(c) || c == '/' || c == '\\') {
            return false;
        }
    }

    size_t ov_bound = sizeof(entry->dll_overrides) <
                      sizeof(((kira_shim_plan_t *)0)->dll_overrides)
                          ? sizeof(entry->dll_overrides)
                          : sizeof(((kira_shim_plan_t *)0)->dll_overrides);
    if (!validate_dll_overrides_str(entry->dll_overrides, ov_bound)) {
        return false;
    }

    size_t note_len = bounded_strnlen(entry->note, sizeof(entry->note));
    if (note_len >= sizeof(entry->note)) {
        return false;
    }
    for (size_t i = 0u; i < note_len; i++) {
        if (is_ascii_ctrl(entry->note[i])) {
            return false;
        }
    }

    return true;
}

/*
 * Contract: finalize_shim_plan
 *   requires:   out != NULL, (out->quirk_flags & ~KIRA_SHIM_KNOWN_MASK) == 0.
 *   ensures:    applies low-RAM guardrail (<= 4096 MiB), validates quirk mask,
 *               and formats env_summary; returns 0 on success, -1 fail-closed.
 *   terminates: O(1).
 *   effects:    mutates *out only.
 */
static int finalize_shim_plan(uint32_t host_ram_mib, uint32_t gfx_api_mask,
                              kira_shim_plan_t *out) {
    if (!out) {
        return -1;
    }

    /* Low-RAM dual-core automatic guardrail (<= 4096 MiB host RAM). */
    if (host_ram_mib > 0u && host_ram_mib <= 4096u) {
        out->quirk_flags |= KIRA_SHIM_LOW_RAM_4G_CAP;
        if (gfx_api_mask == 0u) {
            out->quirk_flags |= KIRA_SHIM_FORCE_WINED3D;
        }
    }

    if ((out->quirk_flags & ~KIRA_SHIM_KNOWN_MASK) != 0u) {
        memset(out, 0, sizeof(*out));
        return -1;
    }

    int n_sum = snprintf(out->env_summary, sizeof(out->env_summary),
                         "matched=%s flags=0x%x esync=%d wined3d=%d vkd3d_hvv=%d ram_cap_mib=%u",
                         out->matched ? "true" : "false",
                         out->quirk_flags,
                         (out->quirk_flags & KIRA_SHIM_NO_ESYNC) ? 0 : 1,
                         (out->quirk_flags & KIRA_SHIM_FORCE_WINED3D) ? 1 : 0,
                         (out->quirk_flags & KIRA_SHIM_VKD3D_NO_HVV) ? 0 : 1,
                         (unsigned)out->max_ram_mib);
    if (n_sum < 0 || (size_t)n_sum >= sizeof(out->env_summary)) {
        memset(out, 0, sizeof(*out));
        return -1;
    }

    return 0;
}

/*
 * Contract: kira_shimdb_hash_basename
 *   requires:   path_or_name may be NULL or an untrusted path/basename string.
 *   ensures:    returns case-insensitive FNV-1a 32-bit hash of the validated
 *               basename, or 0u (fail-closed) if input is NULL, empty, ends in
 *               a path separator, contains control chars, or exceeds bounds.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN + KIRA_SHIMDB_MAX_BASENAME_LEN.
 *   effects:    none (pure).
 */
uint32_t kira_shimdb_hash_basename(const char *path_or_name) {
    size_t base_len = 0u;
    const char *base = extract_bounded_basename(path_or_name, &base_len);
    if (!base || base_len == 0u) {
        return 0u;
    }
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < base_len; i++) {
        h ^= (uint8_t)ascii_lower(base[i]);
        h *= 16777619u;
    }
    return h;
}

/*
 * Contract: kira_shimdb_crc32c_basename
 *   requires:   path_or_name may be NULL or an untrusted path/basename string.
 *   ensures:    returns case-insensitive Castagnoli CRC32C of the validated
 *               basename, or 0u (fail-closed) on invalid/overlong input.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN + KIRA_SHIMDB_MAX_BASENAME_LEN.
 *   effects:    none (pure, zero BSS).
 */
uint32_t kira_shimdb_crc32c_basename(const char *path_or_name) {
    size_t base_len = 0u;
    const char *base = extract_bounded_basename(path_or_name, &base_len);
    if (!base || base_len == 0u) {
        return 0u;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < base_len; i++) {
        crc = crc32c_update_byte(crc, (uint8_t)ascii_lower(base[i]));
    }
    return ~crc;
}

/*
 * Contract: hash64_lower_span
 *   requires:   base != NULL when base_len > 0; base_len < KIRA_SHIMDB_MAX_BASENAME_LEN.
 *   ensures:    returns ((uint64_t)fnv1a << 32) | crc32c over ASCII-lowercased
 *               base[0..base_len-1].
 *   terminates: bounded by base_len iterations.
 *   effects:    none (pure, zero BSS).
 */
static uint64_t hash64_lower_span(const char *base, size_t base_len) {
    uint32_t fnv = 2166136261u;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < base_len; i++) {
        uint8_t ch = (uint8_t)ascii_lower(base[i]);
        fnv ^= ch;
        fnv *= 16777619u;
        crc = crc32c_update_byte(crc, ch);
    }
    return ((uint64_t)fnv << 32) | (uint64_t)(~crc);
}

/*
 * Contract: copy_bounded_str
 *   requires:   dst != NULL, dst_cap > 0, src != NULL.
 *   ensures:    copies NUL-terminated src into dst iff strlen(src) < dst_cap and
 *               returns true; returns false without partial write otherwise.
 *   terminates: bounded by dst_cap iterations.
 *   effects:    writes dst[0..len] on success.
 */
static bool copy_bounded_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0u || !src) {
        return false;
    }
    size_t len = bounded_strnlen(src, dst_cap);
    if (len >= dst_cap) {
        return false;
    }
    memcpy(dst, src, len + 1u);
    return true;
}

/*
 * Contract: kira_shimdb_hash64_basename
 *   requires:   path_or_name may be NULL or an untrusted path/basename string.
 *   ensures:    returns ((uint64_t)fnv1a << 32) | crc32c of the validated
 *               lowercase basename, or 0ULL (fail-closed) on invalid input.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN + KIRA_SHIMDB_MAX_BASENAME_LEN.
 *   effects:    none (pure, zero BSS).
 */
uint64_t kira_shimdb_hash64_basename(const char *path_or_name) {
    size_t base_len = 0u;
    const char *base = extract_bounded_basename(path_or_name, &base_len);
    if (!base || base_len == 0u) {
        return 0u;
    }
    return hash64_lower_span(base, base_len);
}

/*
 * Contract: kira_shimdb_match_pe_attr
 *   requires:   expected and actual may be NULL.
 *   ensures:    returns true iff expected != NULL, pin_mask is valid, and
 *               either pin_mask == 0 or actual != NULL and every pinned field
 *               matches; fail-closed (false) on unknown pin_mask bits.
 *   terminates: O(1) (fixed 16-byte SHA-256 prefix compare).
 *   effects:    none (pure).
 */
bool kira_shimdb_match_pe_attr(const kira_shim_pe_attr_t *expected,
                               const kira_shim_pe_attr_t *actual) {
    if (!expected) {
        return false;
    }
    if ((expected->pin_mask & ~KIRA_SHIM_PIN_KNOWN_MASK) != 0u) {
        return false;
    }
    if (expected->pin_mask == KIRA_SHIM_PIN_NONE) {
        return true;
    }
    if (!actual) {
        return false;
    }
    if ((expected->pin_mask & KIRA_SHIM_PIN_SIZE) &&
        expected->file_size != actual->file_size) {
        return false;
    }
    if ((expected->pin_mask & KIRA_SHIM_PIN_CHECKSUM) &&
        expected->checksum != actual->checksum) {
        return false;
    }
    if ((expected->pin_mask & KIRA_SHIM_PIN_TIMESTAMP) &&
        expected->time_date_stamp != actual->time_date_stamp) {
        return false;
    }
    if ((expected->pin_mask & KIRA_SHIM_PIN_IMAGE_SIZE) &&
        expected->size_of_image != actual->size_of_image) {
        return false;
    }
    if ((expected->pin_mask & KIRA_SHIM_PIN_CRC32C) &&
        expected->pe_crc32c != actual->pe_crc32c) {
        return false;
    }
    if ((expected->pin_mask & KIRA_SHIM_PIN_MACHINE) &&
        expected->machine != actual->machine) {
        return false;
    }
    if ((expected->pin_mask & KIRA_SHIM_PIN_SUBSYSTEM) &&
        expected->subsystem != actual->subsystem) {
        return false;
    }
    if (expected->pin_mask & KIRA_SHIM_PIN_SHA256_PREFIX) {
        uint8_t diff = 0u;
        for (size_t i = 0u; i < sizeof(expected->sha256_prefix); i++) {
            diff |= (uint8_t)(expected->sha256_prefix[i] ^
                              actual->sha256_prefix[i]);
        }
        if (diff != 0u) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: bsearch_static_index
 *   requires:   key64 != 0.
 *   ensures:    returns entry_index in [0, count) on O(log N) match, or -1.
 *   terminates: O(log N) over k_shimdb_sorted_index.
 *   effects:    none (pure).
 */
static int bsearch_static_index(uint64_t key64) {
    size_t lo = 0u;
    size_t hi = sizeof(k_shimdb_sorted_index) / sizeof(k_shimdb_sorted_index[0]);
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        uint64_t mk = k_shimdb_sorted_index[mid].key64;
        if (mk < key64) {
            lo = mid + 1u;
        } else if (mk > key64) {
            hi = mid;
        } else {
            return (int)k_shimdb_sorted_index[mid].entry_index;
        }
    }
    return -1;
}

/*
 * Contract: kira_shimdb_count
 *   requires:   none.
 *   ensures:    returns exact static count of in-tree shim database records.
 *   terminates: O(1) unconditional.
 *   effects:    none (pure).
 */
size_t kira_shimdb_count(void) {
    return sizeof(k_shimdb_entries) / sizeof(k_shimdb_entries[0]);
}

/*
 * Contract: kira_shimdb_lookup_pinned
 *   requires:   exe_path != NULL && out != NULL; pe_attr may be NULL.
 *   ensures:    O(log N) lookup via sorted 64-bit (fnv1a<<32)|crc32c index,
 *               exact basename verification, and optional PE attribute pinning.
 *               Returns 0 on valid plan (matched or unmatched), -1 fail-closed.
 *   terminates: O(log N) index search + bounded string checks.
 *   effects:    writes *out only; zero heap; zero BSS.
 */
int kira_shimdb_lookup_pinned(const char *exe_path,
                              const kira_shim_pe_attr_t *pe_attr,
                              uint32_t host_ram_mib, uint32_t gfx_api_mask,
                              kira_shim_plan_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (pe_attr && (pe_attr->pin_mask & ~KIRA_SHIM_PIN_KNOWN_MASK) != 0u) {
        return -1;
    }

    size_t base_len = 0u;
    const char *base = extract_bounded_basename(exe_path, &base_len);
    if (!base || base_len == 0u) {
        return -1;
    }

    uint64_t key64 = hash64_lower_span(base, base_len);
    if (key64 == 0u) {
        return -1;
    }

    int idx = bsearch_static_index(key64);
    if (idx >= 0) {
        size_t u_idx = (size_t)idx;
        if (u_idx >= kira_shimdb_count() ||
            !validate_shim_entry(&k_shimdb_entries[u_idx])) {
            memset(out, 0, sizeof(*out));
            return -1;
        }
        if (ascii_streq_ci_bounded(base, k_shimdb_entries[u_idx].exe_pattern,
                                   sizeof(k_shimdb_entries[u_idx].exe_pattern))) {
            bool pin_ok = true;
            if (pe_attr != NULL) {
                pin_ok = kira_shimdb_match_pe_attr(&k_shimdb_entry_pins[u_idx],
                                                   pe_attr);
            }
            if (pin_ok) {
                if (!copy_bounded_str(out->dll_overrides,
                                      sizeof(out->dll_overrides),
                                      k_shimdb_entries[u_idx].dll_overrides)) {
                    memset(out, 0, sizeof(*out));
                    return -1;
                }
                out->matched = true;
                out->quirk_flags = k_shimdb_entries[u_idx].quirk_flags;
                out->max_ram_mib = k_shimdb_entries[u_idx].max_ram_mib;
            }
        }
    }

    return finalize_shim_plan(host_ram_mib, gfx_api_mask, out);
}

/*
 * Contract: kira_shimdb_lookup
 *   requires:   exe_path != NULL && out != NULL; exe_path has bounded length
 *               and valid non-empty basename without control characters.
 *   ensures:    on return 0, *out holds a validated shim plan (matched flag,
 *               known NT/Win32 quirk flags, RAM cap hint, NUL-terminated
 *               dll_overrides and env_summary); on return -1 (fail-closed),
 *               *out is zeroed if out != NULL.
 *   terminates: O(log N) over static sorted index + fixed string maxima.
 *   effects:    writes *out only; zero heap allocation; zero BSS.
 */
int kira_shimdb_lookup(const char *exe_path, uint32_t host_ram_mib,
                       uint32_t gfx_api_mask, kira_shim_plan_t *out) {
    return kira_shimdb_lookup_pinned(exe_path, NULL, host_ram_mib,
                                     gfx_api_mask, out);
}

/*
 * Contract: read_blob_cstr
 *   requires:   strings_base != NULL, off < strings_size, max_len > 0.
 *   ensures:    returns pointer to NUL-terminated string strictly inside
 *               strings_base[off..strings_size-1] with len < max_len, or NULL.
 *   terminates: bounded by min(strings_size - off, max_len).
 *   effects:    none (pure).
 */
static const char *read_blob_cstr(const uint8_t *strings_base,
                                  uint64_t strings_size, uint64_t off,
                                  size_t max_len) {
    if (!strings_base || off >= strings_size || max_len == 0u) {
        return NULL;
    }
    uint64_t avail = strings_size - off;
    size_t bound = (avail < (uint64_t)max_len) ? (size_t)avail : max_len;
    const char *s = (const char *)(strings_base + off);
    size_t len = bounded_strnlen(s, bound);
    if (len >= bound) {
        return NULL;
    }
    return s;
}

/*
 * Contract: kira_shimdb_lookup_blob
 *   requires:   blob != NULL, blob_len >= sizeof(kira_shimdb_blob_hdr_t),
 *               exe_path != NULL, out != NULL. No 4 MiB size cap.
 *   ensures:    validates blob header CRC32C and full 64-bit offsets against
 *               blob_len, performs O(log N) binary search on sorted 64-bit
 *               (fnv1a<<32)|crc32c keys, verifies basename + PE attr pin, and
 *               populates *out; returns -1 (fail-closed) on any corruption.
 *   terminates: O(log record_count) + bounded string checks.
 *   effects:    writes *out only; zero heap allocation; zero BSS.
 */
int kira_shimdb_lookup_blob(const void *blob, size_t blob_len,
                            const char *exe_path,
                            const kira_shim_pe_attr_t *pe_attr,
                            uint32_t host_ram_mib, uint32_t gfx_api_mask,
                            kira_shim_plan_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (!blob || blob_len < sizeof(kira_shimdb_blob_hdr_t)) {
        return -1;
    }
    if (pe_attr && (pe_attr->pin_mask & ~KIRA_SHIM_PIN_KNOWN_MASK) != 0u) {
        return -1;
    }

    size_t base_len = 0u;
    const char *base = extract_bounded_basename(exe_path, &base_len);
    if (!base || base_len == 0u) {
        return -1;
    }
    uint64_t key64 = hash64_lower_span(base, base_len);
    if (key64 == 0u) {
        return -1;
    }

    kira_shimdb_blob_hdr_t hdr;
    memcpy(&hdr, blob, sizeof(hdr));
    if (hdr.magic != KIRA_SHIMDB_BLOB_MAGIC ||
        hdr.version != KIRA_SHIMDB_BLOB_VERSION || hdr.flags != 0u) {
        return -1;
    }

    uint32_t expected_crc = hdr.hdr_crc32c;
    hdr.hdr_crc32c = 0u;
    if (crc32c_bytes(&hdr, sizeof(hdr)) != expected_crc) {
        return -1;
    }

    if (hdr.records_offset < sizeof(kira_shimdb_blob_hdr_t) ||
        hdr.records_offset > (uint64_t)blob_len) {
        return -1;
    }
    uint64_t rec_count = (uint64_t)hdr.record_count;
    if (rec_count > ((uint64_t)blob_len - hdr.records_offset) /
                        sizeof(kira_shimdb_blob_rec_t)) {
        return -1;
    }
    if (hdr.strings_offset > (uint64_t)blob_len ||
        hdr.strings_size > (uint64_t)blob_len - hdr.strings_offset) {
        return -1;
    }

    const uint8_t *raw = (const uint8_t *)blob;
    const uint8_t *recs_base = raw + (size_t)hdr.records_offset;
    const uint8_t *strs_base = raw + (size_t)hdr.strings_offset;

    uint64_t lo = 0u;
    uint64_t hi = rec_count;
    while (lo < hi) {
        uint64_t mid = lo + ((hi - lo) >> 1);
        kira_shimdb_blob_rec_t rec;
        memcpy(&rec, recs_base + (size_t)mid * sizeof(rec), sizeof(rec));
        if (rec.key64 < key64) {
            lo = mid + 1u;
        } else if (rec.key64 > key64) {
            hi = mid;
        } else {
            if ((rec.quirk_flags & ~KIRA_SHIM_KNOWN_MASK) != 0u ||
                (rec.ver_flags & ~KIRA_SHIM_VER_KNOWN_MASK) != 0u) {
                memset(out, 0, sizeof(*out));
                return -1;
            }
            const char *rec_name = read_blob_cstr(
                strs_base, hdr.strings_size, rec.exe_name_off,
                KIRA_SHIMDB_MAX_BASENAME_LEN);
            const char *rec_ov = read_blob_cstr(
                strs_base, hdr.strings_size, rec.dll_overrides_off,
                sizeof(out->dll_overrides));
            if (!rec_name || !rec_ov ||
                !validate_dll_overrides_str(rec_ov, sizeof(out->dll_overrides))) {
                memset(out, 0, sizeof(*out));
                return -1;
            }
            if (ascii_streq_ci_bounded(base, rec_name,
                                       KIRA_SHIMDB_MAX_BASENAME_LEN)) {
                bool pin_ok = true;
                if (pe_attr != NULL || rec.pe_attr.pin_mask != 0u) {
                    pin_ok = kira_shimdb_match_pe_attr(&rec.pe_attr, pe_attr);
                }
                if (pin_ok) {
                    if (!copy_bounded_str(out->dll_overrides,
                                          sizeof(out->dll_overrides), rec_ov)) {
                        memset(out, 0, sizeof(*out));
                        return -1;
                    }
                    out->matched = true;
                    out->quirk_flags = rec.quirk_flags;
                    out->max_ram_mib = rec.max_ram_mib;
                }
            }
            break;
        }
    }

    return finalize_shim_plan(host_ram_mib, gfx_api_mask, out);
}

/*
 * Contract: kira_shimdb_init_ver_lie
 *   requires:   plan != NULL && out != NULL.
 *   ensures:    initializes 16 B kira_shim_ver_lie_t from plan->quirk_flags;
 *               enables Win10 22H2 (10.0.19045) + \sys32x86 + bounded
 *               fake_query_budget when KIRA_SHIM_WIN10_VERSION_LIE is set.
 *   terminates: O(1) unconditional.
 *   effects:    writes *out only.
 */
int kira_shimdb_init_ver_lie(const kira_shim_plan_t *plan,
                             kira_shim_ver_lie_t *out) {
    if (!plan || !out) {
        return -1;
    }
    if ((plan->quirk_flags & ~KIRA_SHIM_KNOWN_MASK) != 0u) {
        memset(out, 0, sizeof(*out));
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->platform_id = 2u; /* VER_PLATFORM_WIN32_NT */

    if (plan->quirk_flags & KIRA_SHIM_WIN10_VERSION_LIE) {
        out->major = 10u;
        out->minor = 0u;
        out->build = 19045u;
        out->fake_query_budget = 64u;
        out->flags = (uint16_t)(KIRA_SHIM_VER_FLAG_ACTIVE |
                                KIRA_SHIM_VER_FLAG_SYS32X86 |
                                KIRA_SHIM_VER_FLAG_WOW64_DIR |
                                KIRA_SHIM_VER_FLAG_BUILD_LIE);
    } else {
        out->major = 10u;
        out->minor = 0u;
        out->build = 26100u;
        out->fake_query_budget = 0u;
        out->flags = KIRA_SHIM_VER_FLAG_NONE;
    }
    return 0;
}

/*
 * Contract: kira_shimdb_step_ver_lie
 *   requires:   lie != NULL && out_effective != NULL.
 *   ensures:    if active and fake_query_budget > 0, decrements budget (unless
 *               KIRA_SHIM_VER_BUDGET_UNLIMITED), emits spoofed version in
 *               *out_effective, and returns 0. If inactive or budget == 0,
 *               emits real host NT version and returns 1. Returns -1 on invalid flags.
 *   terminates: O(1) unconditional.
 *   effects:    updates *lie (budget/flags) and writes *out_effective.
 */
int kira_shimdb_step_ver_lie(kira_shim_ver_lie_t *lie,
                             kira_shim_ver_lie_t *out_effective) {
    if (!lie || !out_effective) {
        return -1;
    }
    if ((lie->flags & ~KIRA_SHIM_VER_KNOWN_MASK) != 0u) {
        memset(out_effective, 0, sizeof(*out_effective));
        return -1;
    }

    if ((lie->flags & KIRA_SHIM_VER_FLAG_ACTIVE) == 0u ||
        lie->fake_query_budget == 0u) {
        if (lie->flags & KIRA_SHIM_VER_FLAG_ACTIVE) {
            lie->flags |= KIRA_SHIM_VER_FLAG_RESET_BUDGET;
        }
        memset(out_effective, 0, sizeof(*out_effective));
        out_effective->major = 10u;
        out_effective->minor = 0u;
        out_effective->build = 26100u;
        out_effective->platform_id = 2u;
        out_effective->flags = (uint16_t)(lie->flags & KIRA_SHIM_VER_FLAG_SYS32X86);
        return 1;
    }

    *out_effective = *lie;
    if (lie->fake_query_budget != KIRA_SHIM_VER_BUDGET_UNLIMITED) {
        lie->fake_query_budget--;
        if (lie->fake_query_budget == 0u) {
            lie->flags |= KIRA_SHIM_VER_FLAG_RESET_BUDGET;
        }
    }
    return 0;
}

/*
 * Contract: kira_shimdb_risk_score_i8
 *   requires:   plan != NULL (else fail-closed 127). pe_attr and ver_lie optional.
 *   ensures:    pure 0-float INT8 risk score in [0, 127]; returns 127 (fail-closed)
 *               on NULL plan, unknown flag masks, or invalid dll_overrides.
 *   terminates: bounded by fixed flag checks and override validation.
 *   effects:    none (pure, zero float, zero BSS).
 */
int8_t kira_shimdb_risk_score_i8(const kira_shim_plan_t *plan,
                                 const kira_shim_pe_attr_t *pe_attr,
                                 const kira_shim_ver_lie_t *ver_lie,
                                 uint32_t host_ram_mib) {
    if (!plan) {
        return 127;
    }
    if ((plan->quirk_flags & ~KIRA_SHIM_KNOWN_MASK) != 0u) {
        return 127;
    }
    if (!validate_dll_overrides_str(plan->dll_overrides,
                                    sizeof(plan->dll_overrides))) {
        return 127;
    }
    if (pe_attr && (pe_attr->pin_mask & ~KIRA_SHIM_PIN_KNOWN_MASK) != 0u) {
        return 127;
    }
    if (ver_lie && (ver_lie->flags & ~KIRA_SHIM_VER_KNOWN_MASK) != 0u) {
        return 127;
    }

    int32_t score = plan->matched ? 4 : 18;

    if (plan->quirk_flags & KIRA_SHIM_NO_ESYNC) {
        score += 8;
    }
    if (plan->quirk_flags & KIRA_SHIM_NO_FSYNC) {
        score += 8;
    }
    if (plan->quirk_flags & KIRA_SHIM_FORCE_WINED3D) {
        score += 10;
    }
    if (plan->quirk_flags & KIRA_SHIM_VKD3D_NO_HVV) {
        score += 6;
    }
    if (plan->quirk_flags & KIRA_SHIM_DXVK_GPL_OFF) {
        score += 6;
    }
    if (plan->quirk_flags & KIRA_SHIM_LOW_RAM_4G_CAP) {
        score += (host_ram_mib > 0u && host_ram_mib < 2048u) ? 18 : 12;
    }
    if (plan->quirk_flags & KIRA_SHIM_WIN10_VERSION_LIE) {
        score += 10;
    }
    if (plan->quirk_flags & KIRA_SHIM_DISABLE_NVAPI) {
        score += 4;
    }
    if (plan->dll_overrides[0] != '\0') {
        score += 8;
    }

    if (pe_attr) {
        if (pe_attr->pin_mask == KIRA_SHIM_PIN_NONE) {
            score += 14;
        } else if (pe_attr->pin_mask &
                   (KIRA_SHIM_PIN_SHA256_PREFIX | KIRA_SHIM_PIN_CRC32C)) {
            score -= 6;
        }
    } else {
        score += 8;
    }

    if (ver_lie) {
        if (ver_lie->flags & KIRA_SHIM_VER_FLAG_SYS32X86) {
            score += 8;
        }
        if ((ver_lie->flags & KIRA_SHIM_VER_FLAG_ACTIVE) &&
            ver_lie->fake_query_budget == 0u) {
            score += 6;
        }
    }

    if (score < 0) {
        score = 0;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_shimdb_layer3_selftest
 *   requires:   none.
 *   ensures:    verifies sorted 64-bit index invariants, PE attribute/hash
 *               pinning, unbounded SDB blob lookup, 16 B version-lie countdown
 *               with \sys32x86 flags, and 0-float INT8 risk scoring; returns 0
 *               on pass, < 0 on failure.
 *   terminates: bounded by static table size and fixed test cases.
 *   effects:    stack-local only (< 4 KiB frame, zero heap, zero BSS).
 */
int kira_shimdb_layer3_selftest(void) {
    size_t count = kira_shimdb_count();
    size_t idx_count =
        sizeof(k_shimdb_sorted_index) / sizeof(k_shimdb_sorted_index[0]);
    if (idx_count != count) {
        return -100;
    }

    for (size_t i = 0u; i < idx_count; i++) {
        uint16_t eidx = k_shimdb_sorted_index[i].entry_index;
        if ((size_t)eidx >= count) {
            return -101;
        }
        uint64_t expected_k64 =
            kira_shimdb_hash64_basename(k_shimdb_entries[eidx].exe_pattern);
        if (expected_k64 == 0u ||
            expected_k64 != k_shimdb_sorted_index[i].key64) {
            return -102;
        }
        if (i > 0u &&
            k_shimdb_sorted_index[i - 1u].key64 >= k_shimdb_sorted_index[i].key64) {
            return -103;
        }
    }

    /* PE attribute pinning checks. */
    kira_shim_pe_attr_t good_pe;
    memset(&good_pe, 0, sizeof(good_pe));
    good_pe.machine = 0x8664u;
    good_pe.subsystem = 2u;
    good_pe.pin_mask = KIRA_SHIM_PIN_MACHINE | KIRA_SHIM_PIN_SUBSYSTEM;

    kira_shim_plan_t plan;
    if (kira_shimdb_lookup_pinned("C:\\Games\\GTA5.exe", &good_pe,
                                  8192u, 1u, &plan) != 0 ||
        !plan.matched) {
        return -104;
    }

    kira_shim_pe_attr_t wrong_pe = good_pe;
    wrong_pe.machine = 0x014cu;
    if (kira_shimdb_lookup_pinned("C:\\Games\\GTA5.exe", &wrong_pe,
                                  8192u, 1u, &plan) != 0 ||
        plan.matched) {
        return -105;
    }

    kira_shim_pe_attr_t bad_pin = good_pe;
    bad_pin.pin_mask = 0x8000u;
    if (kira_shimdb_lookup_pinned("C:\\Games\\GTA5.exe", &bad_pin,
                                  8192u, 1u, &plan) == 0) {
        return -106;
    }

    /* Synthetic SDB blob lookup check (stack-local < 1 KiB). */
    typedef struct {
        kira_shimdb_blob_hdr_t hdr;
        kira_shimdb_blob_rec_t rec[1];
        char strs[48];
    } test_blob_t;
    test_blob_t blob;
    memset(&blob, 0, sizeof(blob));
    memcpy(blob.strs, "custom_app.exe\0d3d11=n\0", 24u);
    blob.rec[0].key64 = kira_shimdb_hash64_basename("custom_app.exe");
    blob.rec[0].exe_name_off = 0u;
    blob.rec[0].dll_overrides_off = 15u;
    blob.rec[0].quirk_flags = KIRA_SHIM_WIN10_VERSION_LIE | KIRA_SHIM_NO_ESYNC;
    blob.rec[0].max_ram_mib = 4096u;
    blob.rec[0].ver_flags = KIRA_SHIM_VER_FLAG_SYS32X86;
    blob.rec[0].pe_attr.machine = 0x8664u;
    blob.rec[0].pe_attr.pin_mask = KIRA_SHIM_PIN_MACHINE;

    blob.hdr.magic = KIRA_SHIMDB_BLOB_MAGIC;
    blob.hdr.version = KIRA_SHIMDB_BLOB_VERSION;
    blob.hdr.record_count = 1u;
    blob.hdr.records_offset = (uint64_t)offsetof(test_blob_t, rec);
    blob.hdr.strings_offset = (uint64_t)offsetof(test_blob_t, strs);
    blob.hdr.strings_size = sizeof(blob.strs);
    blob.hdr.hdr_crc32c = crc32c_bytes(&blob.hdr, sizeof(blob.hdr));

    if (kira_shimdb_lookup_blob(&blob, sizeof(blob),
                                "C:\\SysWOW64\\CUSTOM_APP.EXE", &good_pe,
                                8192u, 1u, &plan) != 0 ||
        !plan.matched || !(plan.quirk_flags & KIRA_SHIM_WIN10_VERSION_LIE)) {
        return -107;
    }

    /* Corrupt blob header CRC must fail closed. */
    blob.hdr.hdr_crc32c ^= 1u;
    kira_shim_plan_t bad_plan;
    if (kira_shimdb_lookup_blob(&blob, sizeof(blob), "custom_app.exe",
                                &good_pe, 8192u, 1u, &bad_plan) == 0) {
        return -108;
    }

    /* 16 B version-lie & fake_query_budget + \sys32x86 checks. */
    kira_shim_ver_lie_t lie;
    if (kira_shimdb_init_ver_lie(&plan, &lie) != 0) {
        return -109;
    }
    if (!(lie.flags & KIRA_SHIM_VER_FLAG_SYS32X86) ||
        lie.fake_query_budget != 64u) {
        return -110;
    }
    lie.fake_query_budget = 1u;
    kira_shim_ver_lie_t eff;
    if (kira_shimdb_step_ver_lie(&lie, &eff) != 0 || eff.build != 19045u) {
        return -111;
    }
    if (kira_shimdb_step_ver_lie(&lie, &eff) != 1 || eff.build != 26100u) {
        return -112;
    }

    /* 0-float INT8 risk scorer checks ([0, 127], fail-closed 127). */
    int8_t s_ok = kira_shimdb_risk_score_i8(&plan, &good_pe, &lie, 8192u);
    if (s_ok < 0 || s_ok >= 127) {
        return -113;
    }
    if (kira_shimdb_risk_score_i8(NULL, NULL, NULL, 0u) != 127) {
        return -114;
    }
    if (kira_shimdb_risk_score_i8(&plan, &bad_pin, &lie, 8192u) != 127) {
        return -115;
    }

    return 0;
}

/*
 * Contract: kira_shimdb_selftest
 *   requires:   none.
 *   ensures:    validates all static SDB records, uniqueness of pattern hashes,
 *               positive/negative lookups, fail-closed rejection of invalid
 *               or overlong inputs, and Layer-3 checks; returns 0 on pass.
 *   terminates: O(N^2) over small static table + fixed test cases.
 *   effects:    stack-local only (< 8 KiB frame, zero heap, zero BSS).
 */
int kira_shimdb_selftest(void) {
    size_t count = kira_shimdb_count();
    for (size_t i = 0u; i < count; i++) {
        if (!validate_shim_entry(&k_shimdb_entries[i])) {
            return -10;
        }
        uint32_t hi = kira_shimdb_hash_basename(k_shimdb_entries[i].exe_pattern);
        if (hi == 0u) {
            return -11;
        }
        for (size_t j = i + 1u; j < count; j++) {
            uint32_t hj = kira_shimdb_hash_basename(k_shimdb_entries[j].exe_pattern);
            if (hi == hj) {
                return -12;
            }
        }
    }

    kira_shim_plan_t plan;
    if (kira_shimdb_lookup("C:\\Games\\GTA5\\GTA5.EXE", 8192u, 1u, &plan) != 0) {
        return -1;
    }
    if (!plan.matched || !(plan.quirk_flags & KIRA_SHIM_DXVK_GPL_OFF)) {
        return -2;
    }
    if (kira_shimdb_lookup("/opt/games/unknown_app.exe", 4096u, 0u, &plan) != 0) {
        return -3;
    }
    if (plan.matched || !(plan.quirk_flags & KIRA_SHIM_LOW_RAM_4G_CAP) ||
        !(plan.quirk_flags & KIRA_SHIM_FORCE_WINED3D)) {
        return -4;
    }
    if (kira_shimdb_hash_basename("C:\\Dir\\GTA5.EXE") !=
        kira_shimdb_hash_basename("/tmp/gta5.exe")) {
        return -5;
    }

    /* Fail-closed negative checks. */
    if (kira_shimdb_lookup(NULL, 8192u, 1u, &plan) == 0) {
        return -6;
    }
    if (kira_shimdb_lookup("C:\\Games\\", 8192u, 1u, &plan) == 0) {
        return -7;
    }
    if (kira_shimdb_lookup("bad\nname.exe", 8192u, 1u, &plan) == 0) {
        return -8;
    }
    if (kira_shimdb_hash_basename("/") != 0u) {
        return -9;
    }

    char overlong[KIRA_SHIMDB_MAX_PATH_LEN + 2u];
    memset(overlong, 'a', KIRA_SHIMDB_MAX_PATH_LEN + 1u);
    overlong[KIRA_SHIMDB_MAX_PATH_LEN + 1u] = '\0';
    if (kira_shimdb_lookup(overlong, 8192u, 1u, &plan) == 0) {
        return -13;
    }

    int l3 = kira_shimdb_layer3_selftest();
    if (l3 != 0) {
        return l3;
    }

    return 0;
}
