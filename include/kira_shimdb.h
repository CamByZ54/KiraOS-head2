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

/* Fixed inline capacities for static shim entries (zero pointer relocations). */
#define KIRA_SHIM_ENTRY_PATTERN_CAP     64u
#define KIRA_SHIM_ENTRY_OVERRIDE_CAP    128u
#define KIRA_SHIM_ENTRY_NOTE_CAP        128u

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
    const char exe_pattern[KIRA_SHIM_ENTRY_PATTERN_CAP];     /* lowercase basename match */
    uint32_t   quirk_flags;                                  /* KIRA_SHIM_* bitmask */
    const char dll_overrides[KIRA_SHIM_ENTRY_OVERRIDE_CAP];  /* optional WINEDLLOVERRIDES */
    uint16_t   max_ram_mib;                                  /* 0 = unlimited, else soft cap */
    const char note[KIRA_SHIM_ENTRY_NOTE_CAP];               /* concise rationale */
} kira_shim_entry_t;

typedef struct {
    bool        matched;
    uint32_t    quirk_flags;
    uint16_t    max_ram_mib;
    char        dll_overrides[128];
    char        env_summary[256];
} kira_shim_plan_t;

/* KTP3 receipt magic and flags for shim lookup proof exports. */
#define KIRA_SHIM_TRUSS_PROOF_MAGIC      0x4B545033u /* "KTP3" */
#define KIRA_SHIM_TRUSS_FLAG_NONE        0u
#define KIRA_SHIM_TRUSS_FLAG_BLOB        (1u << 0)
#define KIRA_SHIM_TRUSS_FLAG_MATCHED     (1u << 1)
#define KIRA_SHIM_TRUSS_FLAG_PE_PINNED   (1u << 2)
#define KIRA_SHIM_TRUSS_FLAG_KNOWN_MASK  \
    (KIRA_SHIM_TRUSS_FLAG_BLOB | KIRA_SHIM_TRUSS_FLAG_MATCHED | \
     KIRA_SHIM_TRUSS_FLAG_PE_PINNED)

typedef struct {
    uint32_t magic;            /* KIRA_SHIM_TRUSS_PROOF_MAGIC ("KTP3") */
    uint32_t flags;            /* KIRA_SHIM_TRUSS_FLAG_* bitmask */
    uint64_t exe_key64;        /* (fnv1a << 32) | crc32c of lowercase basename */
    uint32_t shim_plan_crc32c; /* Castagnoli CRC32C of kira_shim_plan_t */
    uint32_t blob_crc32c;      /* Castagnoli CRC32C of SDB blob, or 0 if static */
    int8_t   shim_risk_i8;     /* 0-float INT8 shim risk score [0, 63] */
    int8_t   blob_anomaly_i8;  /* 0-float INT8 blob anomaly score [0, 63] */
    uint8_t  reserved[2];      /* Must be 0 */
    uint32_t receipt_crc32c;   /* Castagnoli CRC32C over preceding bytes */
} kira_shim_truss_proof_t;

/*
 * Contract: kira_shimdb_hash_basename
 *   requires:   path_or_name may be NULL or an untrusted path/basename string.
 *   ensures:    returns deterministic ASCII-lowercased FNV-1a 32-bit hash of the
 *               validated basename, or 0u (fail-closed) on invalid/traversal input.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN + KIRA_SHIMDB_MAX_BASENAME_LEN.
 *   effects:    none (pure).
 */
uint32_t kira_shimdb_hash_basename(const char *path_or_name);

/*
 * Contract: kira_shimdb_crc32c_basename
 *   requires:   path_or_name may be NULL or an untrusted path/basename string.
 *   ensures:    returns deterministic ASCII-lowercased Castagnoli CRC32C of the
 *               validated basename, or 0u (fail-closed) on invalid/traversal input.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN + KIRA_SHIMDB_MAX_BASENAME_LEN.
 *   effects:    none (pure).
 */
uint32_t kira_shimdb_crc32c_basename(const char *path_or_name);

/*
 * Contract: kira_shimdb_hash64_basename
 *   requires:   path_or_name may be NULL or an untrusted path/basename string.
 *   ensures:    returns ((uint64_t)fnv1a << 32) | crc32c of the validated
 *               lowercase basename, or 0ULL (fail-closed) on invalid/traversal input.
 *   terminates: bounded by KIRA_SHIMDB_MAX_PATH_LEN + KIRA_SHIMDB_MAX_BASENAME_LEN.
 *   effects:    none (pure).
 */
uint64_t kira_shimdb_hash64_basename(const char *path_or_name);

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
                               const kira_shim_pe_attr_t *actual);

/*
 * Contract: kira_shimdb_lookup
 *   requires:   exe_path != NULL && out != NULL.
 *   ensures:    fail-closed rejection of traversal/control chars/overlong paths;
 *               returns 0 with populated *out on success, -1 with zeroed *out on error.
 *   terminates: O(log N) over static sorted index + fixed string maxima.
 *   effects:    mutates *out only; zero heap; zero BSS.
 */
int kira_shimdb_lookup(const char *exe_path, uint32_t host_ram_mib,
                       uint32_t gfx_api_mask, kira_shim_plan_t *out);

/*
 * Contract: kira_shimdb_lookup_pinned
 *   requires:   exe_path != NULL && out != NULL; pe_attr may be NULL.
 *   ensures:    O(log N) lookup via sorted 64-bit index, basename verification,
 *               and optional PE attribute pinning; returns 0 on valid plan, -1 fail-closed.
 *   terminates: O(log N) index search + bounded string checks.
 *   effects:    mutates *out only; zero heap; zero BSS.
 */
int kira_shimdb_lookup_pinned(const char *exe_path,
                              const kira_shim_pe_attr_t *pe_attr,
                              uint32_t host_ram_mib, uint32_t gfx_api_mask,
                              kira_shim_plan_t *out);

/*
 * Contract: kira_shimdb_lookup_blob
 *   requires:   blob != NULL, blob_len >= sizeof(kira_shimdb_blob_hdr_t),
 *               exe_path != NULL, out != NULL (unbounded blob size, no 4 MiB cap).
 *   ensures:    validates blob header CRC32C and 64-bit offsets, performs O(log N)
 *               lookup on sorted 64-bit keys, verifies basename + PE pin, and
 *               populates *out; returns -1 (fail-closed) on any corruption.
 *   terminates: O(log record_count) + bounded string checks.
 *   effects:    mutates *out only; zero heap; zero BSS.
 */
int kira_shimdb_lookup_blob(const void *blob, size_t blob_len,
                            const char *exe_path,
                            const kira_shim_pe_attr_t *pe_attr,
                            uint32_t host_ram_mib, uint32_t gfx_api_mask,
                            kira_shim_plan_t *out);

/*
 * Contract: kira_shimdb_init_ver_lie
 *   requires:   plan != NULL && out != NULL.
 *   ensures:    initializes 16 B kira_shim_ver_lie_t from plan->quirk_flags;
 *               returns 0 on valid plan, -1 (zeroing *out) on invalid inputs.
 *   terminates: O(1) unconditional.
 *   effects:    mutates *out only.
 */
int kira_shimdb_init_ver_lie(const kira_shim_plan_t *plan,
                             kira_shim_ver_lie_t *out);

/*
 * Contract: kira_shimdb_step_ver_lie
 *   requires:   lie != NULL && out_effective != NULL.
 *   ensures:    returns 0 with spoofed version when active and budget > 0,
 *               1 with real host NT version when inactive or exhausted, or -1 on error.
 *   terminates: O(1) unconditional.
 *   effects:    mutates *lie (budget/flags) and *out_effective.
 */
int kira_shimdb_step_ver_lie(kira_shim_ver_lie_t *lie,
                             kira_shim_ver_lie_t *out_effective);

/*
 * Contract: kira_shimdb_risk_score_i8
 *   requires:   plan != NULL (else fail-closed 127); pe_attr and ver_lie optional.
 *   ensures:    pure 0-float INT8 risk score clamped to [0, 127]; returns 127
 *               (fail-closed) on NULL plan, unknown masks, or invalid overrides.
 *   terminates: bounded by fixed flag checks and override validation.
 *   effects:    none (pure, zero float, zero BSS).
 */
int8_t kira_shimdb_risk_score_i8(const kira_shim_plan_t *plan,
                                 const kira_shim_pe_attr_t *pe_attr,
                                 const kira_shim_ver_lie_t *ver_lie,
                                 uint32_t host_ram_mib);

/*
 * Contract: kira_shimdb_lookup_with_proof
 *   requires:   exe_path != NULL && out_plan != NULL && out_proof != NULL;
 *               blob may be NULL (when blob_len == 0) for static lookup;
 *               pe_attr may be NULL.
 *   ensures:    performs static or blob-backed shim lookup, computes 0-float
 *               INT8 shim_risk_i8 and blob_anomaly_i8 scores, and fails closed
 *               (zeroing *out_plan and *out_proof, returning -1) if lookup fails
 *               or either INT8 score >= 64. On return 0, *out_proof holds a
 *               Castagnoli CRC32C-sealed KTP3 receipt binding exe_key64,
 *               shim_plan_crc32c, blob_crc32c, and INT8 scores.
 *   terminates: O(log N) static/KSDB lookup or bounded SDB tag-tree walk +
 *               linear CRC32C over blob (if non-NULL) and plan.
 *   effects:    mutates *out_plan and *out_proof only; zero heap; zero BSS.
 */
int kira_shimdb_lookup_with_proof(const void *blob, size_t blob_len,
                                  const char *exe_path,
                                  const kira_shim_pe_attr_t *pe_attr,
                                  uint32_t host_ram_mib, uint32_t gfx_api_mask,
                                  kira_shim_plan_t *out_plan,
                                  kira_shim_truss_proof_t *out_proof);

/*
 * Contract: kira_shim_truss_proof_verify
 *   requires:   proof != NULL && plan != NULL.
 *   ensures:    verifies KTP3 magic, known flags, zero reserved bytes, non-zero
 *               exe_key64, 0-float INT8 guard (< 64 for both shim_risk_i8 and
 *               blob_anomaly_i8), plan structural invariants, shim_plan_crc32c,
 *               and receipt_crc32c; returns 0 on valid replay, -1 fail-closed.
 *   terminates: bounded by sizeof(*plan) + sizeof(*proof) CRC32C checks.
 *   effects:    none (pure, zero heap, zero BSS).
 */
int kira_shim_truss_proof_verify(const kira_shim_truss_proof_t *proof,
                                 const kira_shim_plan_t *plan);

/*
 * Contract: kira_shimdb_count
 *   requires:   none.
 *   ensures:    returns exact static count of built-in shim profiles.
 *   terminates: O(1) unconditional.
 *   effects:    none (pure).
 */
size_t kira_shimdb_count(void);

/*
 * Contract: kira_shimdb_selftest
 *   requires:   none.
 *   ensures:    validates static SDB records, pattern hash uniqueness, lookups,
 *               fail-closed negative checks, and layer3 checks; returns 0 on pass.
 *   terminates: O(N^2) over static table + fixed test cases.
 *   effects:    stack-local only (< 8 KiB frame, zero heap, zero BSS).
 */
int kira_shimdb_selftest(void);

/*
 * Contract: kira_shimdb_layer3_selftest
 *   requires:   none.
 *   ensures:    validates sorted 64-bit index, PE pinning, unbounded SDB blob
 *               lookup, 16 B version-lie countdown, and 0-float INT8 scorer.
 *   terminates: bounded by static table size and fixed test cases.
 *   effects:    stack-local only (< 4 KiB frame, zero heap, zero BSS).
 */
int kira_shimdb_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SHIMDB_H */
