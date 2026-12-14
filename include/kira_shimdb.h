#ifndef KIRA_SHIMDB_H
#define KIRA_SHIMDB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-ShimDB — Read-Only & Blob-Backed Per-PE Compatibility Shim Engine
 * Pure ISO C11, zero BSS, O(log N) 64-bit sorted index, 0-float INT8 scorer.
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

/* PE attribute / hash pinning flags (kira_shim_pe_attr_t.pin_mask). */
#define KIRA_SHIM_PIN_NONE           0u
#define KIRA_SHIM_PIN_SIZE           (1u << 0)
#define KIRA_SHIM_PIN_CHECKSUM       (1u << 1)
#define KIRA_SHIM_PIN_TIMESTAMP      (1u << 2)
#define KIRA_SHIM_PIN_IMAGE_SIZE     (1u << 3)
#define KIRA_SHIM_PIN_CRC32C         (1u << 4)
#define KIRA_SHIM_PIN_MACHINE        (1u << 5)
#define KIRA_SHIM_PIN_SUBSYSTEM      (1u << 6)
#define KIRA_SHIM_PIN_SHA256_PREFIX  (1u << 7)

/* Version-lie & \sys32x86 path-redirection flags (kira_shim_ver_lie_t.flags). */
#define KIRA_SHIM_VER_FLAG_NONE         0u
#define KIRA_SHIM_VER_FLAG_ACTIVE       (1u << 0)
#define KIRA_SHIM_VER_FLAG_SYS32X86     (1u << 1)
#define KIRA_SHIM_VER_FLAG_WOW64_DIR    (1u << 2)
#define KIRA_SHIM_VER_FLAG_BUILD_LIE    (1u << 3)
#define KIRA_SHIM_VER_FLAG_CSD_LIE      (1u << 4)
#define KIRA_SHIM_VER_FLAG_RESET_BUDGET (1u << 5)

#define KIRA_SHIM_VER_BUDGET_UNLIMITED  0xFFFFu

/* Unbounded external SDB binary blob header magic ("KSDB" little-endian). */
#define KIRA_SHIMDB_BLOB_MAGIC          0x4244534Bu
#define KIRA_SHIMDB_BLOB_VERSION        1u

typedef struct {
    uint64_t file_size;          /* PE file size in bytes */
    uint32_t checksum;           /* PE OptionalHeader.CheckSum */
    uint32_t time_date_stamp;    /* COFF FileHeader.TimeDateStamp */
    uint32_t size_of_image;      /* PE OptionalHeader.SizeOfImage */
    uint32_t pe_crc32c;          /* CRC32C over PE headers/image */
    uint16_t machine;            /* COFF Machine (0x014c, 0x8664, 0xaa64) */
    uint16_t subsystem;          /* PE OptionalHeader.Subsystem */
    uint16_t linker_major_minor; /* (MajorLinkerVersion << 8) | Minor */
    uint16_t pin_mask;           /* KIRA_SHIM_PIN_* bitmask */
    uint8_t  sha256_prefix[16];  /* 128-bit truncated SHA-256 digest */
} kira_shim_pe_attr_t;

typedef struct {
    uint16_t major;              /* Reported OS major version (e.g., 10) */
    uint16_t minor;              /* Reported OS minor version (e.g., 0) */
    uint32_t build;              /* Reported OS build number (e.g., 19045) */
    uint16_t fake_query_budget;  /* Countdown queries before fallback; 0xFFFF = inf */
    uint16_t flags;              /* KIRA_SHIM_VER_FLAG_* (\sys32x86, etc.) */
    uint8_t  platform_id;        /* VER_PLATFORM_WIN32_NT (2) */
    uint8_t  service_pack_major; /* Service pack major */
    uint8_t  service_pack_minor; /* Service pack minor */
    uint8_t  reserved;           /* Must be 0 */
} kira_shim_ver_lie_t;

typedef struct {
    uint32_t magic;              /* KIRA_SHIMDB_BLOB_MAGIC */
    uint16_t version;            /* KIRA_SHIMDB_BLOB_VERSION */
    uint16_t flags;              /* Reserved (0) */
    uint32_t record_count;       /* Number of sorted kira_shimdb_blob_rec_t */
    uint32_t hdr_crc32c;         /* CRC32C of header with this field zeroed */
    uint64_t records_offset;     /* Byte offset to sorted record array */
    uint64_t strings_offset;     /* Byte offset to NUL-terminated string table */
    uint64_t strings_size;       /* Byte size of string table */
} kira_shimdb_blob_hdr_t;

typedef struct {
    uint64_t key64;              /* (fnv1a << 32) | crc32c of lowercase basename */
    uint64_t exe_name_off;       /* Offset within string table */
    uint64_t dll_overrides_off;  /* Offset within string table */
    uint32_t quirk_flags;        /* KIRA_SHIM_* bitmask */
    uint16_t max_ram_mib;        /* 0 = unlimited, else soft cap hint */
    uint16_t ver_flags;          /* KIRA_SHIM_VER_FLAG_* */
    kira_shim_pe_attr_t pe_attr; /* Optional PE attribute/hash pin (48 B) */
} kira_shimdb_blob_rec_t;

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
/*
 * Contract: kira_shimdb_hash_basename / kira_shimdb_crc32c_basename / kira_shimdb_hash64_basename
 *   requires:   path_or_name != NULL and free of '..' traversal segments or control chars.
 *   ensures:    returns deterministic ASCII-lowercased basename hash, or 0 on invalid/traversal input.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN.
 *   effects:    none (pure).
 */
uint32_t kira_shimdb_hash_basename(const char *path_or_name);

/* Compute case-insensitive CRC32C (Castagnoli) of a PE basename. */
uint32_t kira_shimdb_crc32c_basename(const char *path_or_name);

/* Compute 64-bit composite key ((fnv1a << 32) | crc32c) of a PE basename. */
uint64_t kira_shimdb_hash64_basename(const char *path_or_name);

/* Match actual PE attributes against expected pin mask (true on match). */
bool kira_shimdb_match_pe_attr(const kira_shim_pe_attr_t *expected,
                               const kira_shim_pe_attr_t *actual);

/* Look up compatibility shims for a Windows PE executable and host RAM (MiB). */
/*
 * Contract: kira_shimdb_lookup / kira_shimdb_apply / kira_shimdb_count / selftests
 *   requires:   exe_path != NULL && out_plan != NULL (plus pe_info != NULL for apply).
 *   ensures:    fail-closed rejection of traversal/control chars/malformed headers; populates *out_plan.
 *   terminates: O(1) open-addressing probe / bounded table scan.
 *   effects:    mutates *out_plan (and *pe_info / env_buf when provided).
 */
int kira_shimdb_lookup(const char *exe_path, uint32_t host_ram_mib,
                       uint32_t gfx_api_mask, kira_shim_plan_t *out);

/* Look up compatibility shims with optional PE attribute/hash pinning. */
int kira_shimdb_lookup_pinned(const char *exe_path,
                              const kira_shim_pe_attr_t *pe_attr,
                              uint32_t host_ram_mib, uint32_t gfx_api_mask,
                              kira_shim_plan_t *out);

/* Unbounded O(log N) lookup against an external SDB binary blob (no 4 MiB cap). */
int kira_shimdb_lookup_blob(const void *blob, size_t blob_len,
                            const char *exe_path,
                            const kira_shim_pe_attr_t *pe_attr,
                            uint32_t host_ram_mib, uint32_t gfx_api_mask,
                            kira_shim_plan_t *out);

/* Initialize a 16 B version-lie state from a resolved shim plan. */
int kira_shimdb_init_ver_lie(const kira_shim_plan_t *plan,
                             kira_shim_ver_lie_t *out);

/* Advance fake_query_budget and emit effective version-lie (0=lie, 1=real, -1=err). */
int kira_shimdb_step_ver_lie(kira_shim_ver_lie_t *lie,
                             kira_shim_ver_lie_t *out_effective);

/* Pure 0-float INT8 AppCompat risk scorer in [0, 127] (fail-closed 127). */
int8_t kira_shimdb_risk_score_i8(const kira_shim_plan_t *plan,
                                 const kira_shim_pe_attr_t *pe_attr,
                                 const kira_shim_ver_lie_t *ver_lie,
                                 uint32_t host_ram_mib);

/* Return number of built-in shim profiles. */
size_t kira_shimdb_count(void);

/* Built-in selftest (0 on pass). */
int kira_shimdb_selftest(void);

/* Layer-3 selftest covering PE pinning, 64-bit O(log N) index, blob, ver-lie, INT8 scorer. */
int kira_shimdb_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SHIMDB_H */
