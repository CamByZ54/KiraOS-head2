#ifndef KIRA_SHIMDB_H
#define KIRA_SHIMDB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-ShimDB (N103) — Compact Read-Only Per-PE Compatibility Shim Table
 * Pure C11, zero BSS, O(1) lookup, <= 4 KiB footprint.
 */

#define KIRA_SHIM_NONE               0u
#define KIRA_SHIM_NO_ESYNC           (1u << 0)
#define KIRA_SHIM_NO_FSYNC           (1u << 1)
#define KIRA_SHIM_FORCE_WINED3D      (1u << 2)
#define KIRA_SHIM_VKD3D_NO_HVV       (1u << 3)
#define KIRA_SHIM_DXVK_GPL_OFF       (1u << 4)
#define KIRA_SHIM_LOW_RAM_4G_CAP     (1u << 5)
#define KIRA_SHIM_WIN10_VERSION_LIE  (1u << 6)
#define KIRA_SHIM_DISABLE_NVAPI      (1u << 7)

typedef struct {
    const char *exe_pattern;     /* lowercase basename match (e.g., "gta5.exe") */
    uint32_t    quirk_flags;     /* KIRA_SHIM_* bitmask */
    const char *dll_overrides;   /* optional WINEDLLOVERRIDES fragment */
    uint16_t    max_ram_mib;     /* 0 = unlimited, else soft cap hint */
    const char *note;            /* concise rationale */
} kira_shim_entry_t;

typedef struct {
    bool        matched;
    uint32_t    quirk_flags;
    uint16_t    max_ram_mib;
    char        dll_overrides[128];
    char        env_summary[256];
} kira_shim_plan_t;

/* Compute case-insensitive FNV-1a 32-bit hash of a PE basename. */
uint32_t kira_shimdb_hash_basename(const char *path_or_name);

/* Look up compatibility shims for a Windows PE executable and host RAM (MiB). */
int kira_shimdb_lookup(const char *exe_path, uint32_t host_ram_mib,
                       uint32_t gfx_api_mask, kira_shim_plan_t *out);

/* Return number of built-in shim profiles. */
size_t kira_shimdb_count(void);

/* Built-in selftest (0 on pass). */
int kira_shimdb_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SHIMDB_H */
