#include "kira_shimdb.h"

#include <stdio.h>
#include <string.h>

/* Bounded parser and table limits (zero BSS, no 4 MiB cap). */
#define KIRA_SHIMDB_MAX_PATH_LEN      4096u
#define KIRA_SHIMDB_MAX_BASENAME_LEN  256u
#define KIRA_SHIMDB_MAX_NOTE_LEN      256u

/* Exhaustive mask of valid NT/Win32 shim dispatch flags. */
#define KIRA_SHIM_KNOWN_MASK                                              \
    (KIRA_SHIM_NO_ESYNC | KIRA_SHIM_NO_FSYNC | KIRA_SHIM_FORCE_WINED3D |  \
     KIRA_SHIM_VKD3D_NO_HVV | KIRA_SHIM_DXVK_GPL_OFF |                    \
     KIRA_SHIM_LOW_RAM_4G_CAP | KIRA_SHIM_WIN10_VERSION_LIE |             \
     KIRA_SHIM_DISABLE_NVAPI)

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
    for (size_t i = 0u; i < path_len; i++) {
        if (is_ascii_ctrl(path[i])) {
            return NULL;
        }
        if (path[i] == '/' || path[i] == '\\') {
            base = &path[i + 1u];
        }
    }

    size_t base_len = path_len - (size_t)(base - path);
    if (base_len == 0u || base_len >= KIRA_SHIMDB_MAX_BASENAME_LEN) {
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
    if (!entry || !entry->exe_pattern || !entry->dll_overrides || !entry->note) {
        return false;
    }
    if ((entry->quirk_flags & ~KIRA_SHIM_KNOWN_MASK) != 0u) {
        return false;
    }

    size_t pat_len = bounded_strnlen(entry->exe_pattern, KIRA_SHIMDB_MAX_BASENAME_LEN);
    if (pat_len == 0u || pat_len >= KIRA_SHIMDB_MAX_BASENAME_LEN) {
        return false;
    }
    for (size_t i = 0u; i < pat_len; i++) {
        char c = entry->exe_pattern[i];
        if (is_ascii_ctrl(c) || c == '/' || c == '\\') {
            return false;
        }
    }

    if (!validate_dll_overrides_str(entry->dll_overrides,
                                    sizeof(((kira_shim_plan_t *)0)->dll_overrides))) {
        return false;
    }

    size_t note_len = bounded_strnlen(entry->note, KIRA_SHIMDB_MAX_NOTE_LEN);
    if (note_len >= KIRA_SHIMDB_MAX_NOTE_LEN) {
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
 * Contract: kira_shimdb_lookup
 *   requires:   exe_path != NULL && out != NULL; exe_path has bounded length
 *               and valid non-empty basename without control characters.
 *   ensures:    on return 0, *out holds a validated shim plan (matched flag,
 *               known NT/Win32 quirk flags, RAM cap hint, NUL-terminated
 *               dll_overrides and env_summary); on return -1 (fail-closed),
 *               *out is zeroed if out != NULL.
 *   terminates: bounded by static shim entry count and fixed string maxima.
 *   effects:    writes *out only; zero heap allocation; zero BSS.
 */
int kira_shimdb_lookup(const char *exe_path, uint32_t host_ram_mib,
                       uint32_t gfx_api_mask, kira_shim_plan_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    size_t base_len = 0u;
    const char *base = extract_bounded_basename(exe_path, &base_len);
    if (!base || base_len == 0u) {
        return -1;
    }

    size_t count = kira_shimdb_count();
    for (size_t i = 0u; i < count; i++) {
        if (!validate_shim_entry(&k_shimdb_entries[i])) {
            memset(out, 0, sizeof(*out));
            return -1;
        }
        if (ascii_streq_ci_bounded(base, k_shimdb_entries[i].exe_pattern,
                                   KIRA_SHIMDB_MAX_BASENAME_LEN)) {
            int n_ov = snprintf(out->dll_overrides, sizeof(out->dll_overrides),
                                "%s", k_shimdb_entries[i].dll_overrides);
            if (n_ov < 0 || (size_t)n_ov >= sizeof(out->dll_overrides)) {
                memset(out, 0, sizeof(*out));
                return -1;
            }
            out->matched = true;
            out->quirk_flags = k_shimdb_entries[i].quirk_flags;
            out->max_ram_mib = k_shimdb_entries[i].max_ram_mib;
            break;
        }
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
 * Contract: kira_shimdb_selftest
 *   requires:   none.
 *   ensures:    validates all static SDB records, uniqueness of pattern hashes,
 *               positive/negative lookups, and fail-closed rejection of invalid
 *               or overlong inputs; returns 0 on pass, < 0 on failure.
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

    return 0;
}
