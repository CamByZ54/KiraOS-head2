#include "kira_shimdb.h"

#include <stdio.h>
#include <string.h>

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

static char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static const char *extract_basename(const char *path) {
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if (*p == '/' || *p == '\\') {
            base = p + 1;
        }
    }
    return base;
}

static bool ascii_streq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (ascii_lower(*a) != ascii_lower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

uint32_t kira_shimdb_hash_basename(const char *path_or_name) {
    if (!path_or_name || !path_or_name[0]) {
        return 0u;
    }
    const char *base = extract_basename(path_or_name);
    uint32_t h = 2166136261u;
    for (const char *p = base; *p; p++) {
        h ^= (uint8_t)ascii_lower(*p);
        h *= 16777619u;
    }
    return h;
}

size_t kira_shimdb_count(void) {
    return sizeof(k_shimdb_entries) / sizeof(k_shimdb_entries[0]);
}

/*
 * Contract: kira_shimdb_lookup
 *   requires:   exe_path != NULL && exe_path[0] != '\0' && out != NULL.
 *   ensures:    bounded case-insensitive shim match against static AppCompat table.
 *   terminates: bounded by static shim entry count.
 *   effects:    writes *out only; zero heap allocation.
 */
int kira_shimdb_lookup(const char *exe_path, uint32_t host_ram_mib,
                       uint32_t gfx_api_mask, kira_shim_plan_t *out) {
    if (!exe_path || !exe_path[0] || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    const char *base = extract_basename(exe_path);

    for (size_t i = 0; i < kira_shimdb_count(); i++) {
        if (ascii_streq_ci(base, k_shimdb_entries[i].exe_pattern)) {
            out->matched = true;
            out->quirk_flags = k_shimdb_entries[i].quirk_flags;
            out->max_ram_mib = k_shimdb_entries[i].max_ram_mib;
            snprintf(out->dll_overrides, sizeof(out->dll_overrides), "%s",
                     k_shimdb_entries[i].dll_overrides);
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

    snprintf(out->env_summary, sizeof(out->env_summary),
             "matched=%s flags=0x%x esync=%d wined3d=%d vkd3d_hvv=%d ram_cap_mib=%u",
             out->matched ? "true" : "false",
             out->quirk_flags,
             (out->quirk_flags & KIRA_SHIM_NO_ESYNC) ? 0 : 1,
             (out->quirk_flags & KIRA_SHIM_FORCE_WINED3D) ? 1 : 0,
             (out->quirk_flags & KIRA_SHIM_VKD3D_NO_HVV) ? 0 : 1,
             (unsigned)out->max_ram_mib);
    return 0;
}

int kira_shimdb_selftest(void) {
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
    if (kira_shimdb_hash_basename("C:\\Dir\\GTA5.EXE") != kira_shimdb_hash_basename("/tmp/gta5.exe")) {
        return -5;
    }
    return 0;
}
