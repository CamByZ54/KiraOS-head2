#ifndef KIRA_ANDROID_ART_H
#define KIRA_ANDROID_ART_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.8.0 Android ART VDEX / OAT Binary Header & Verification Metadata Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Supports Waydroid / Android Runtime (ART) binary artifact inspection:
 *   - VDEX binary header & section directory parser + synthetic builder
 *     ("vdex" magic, 4-byte verifier version e.g. "027\0", number_of_sections,
 *      section directory entries with section_kind, offset, size, checksum extraction)
 *   - OAT binary header & key-value store parser + synthetic builder
 *     ("oat\n" magic, 4-byte OAT version e.g. "238\0", instruction set enum,
 *      dex_file_count, trampoline offsets, Adler-32 checksum, NUL-separated
 *      key\0val\0 metadata pairs such as compiler-filter=speed-profile, pic=true)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_ART_OK                  0
#define KIRA_ART_ERR_ARGS           -1
#define KIRA_ART_ERR_TRUNCATED      -2
#define KIRA_ART_ERR_BAD_MAGIC      -3
#define KIRA_ART_ERR_BAD_VERSION    -4
#define KIRA_ART_ERR_BAD_ISA        -5
#define KIRA_ART_ERR_OUT_OF_BOUNDS  -6
#define KIRA_ART_ERR_CAPACITY       -7
#define KIRA_ART_ERR_BAD_KV         -8
#define KIRA_ART_ERR_BUF_TOO_SMALL  -9
#define KIRA_ART_ERR_BAD_CHECKSUM   -10
#define KIRA_ART_ERR_OVERLAP        -11
#define KIRA_ART_ERR_IO             -12
#define KIRA_ART_ERR_BAD_ALIGN      -13

/* Binary format constants */
#define KIRA_ART_VDEX_MAGIC_LEN       4U
#define KIRA_ART_VDEX_VERSION_LEN     4U
#define KIRA_ART_VDEX_HEADER_SIZE     12U
#define KIRA_ART_VDEX_SECTION_SIZE    12U

#define KIRA_ART_OAT_MAGIC_LEN        4U
#define KIRA_ART_OAT_VERSION_LEN      4U
#define KIRA_ART_OAT_HEADER_SIZE      64U
#define KIRA_ART_OAT_EXEC_ALIGN       16384U

/* Limits */
#define KIRA_ART_VDEX_MAX_SECTIONS      16U
#define KIRA_ART_OAT_MAX_KV_PAIRS       64U
#define KIRA_ART_OAT_KV_KEY_MAX         64U
#define KIRA_ART_OAT_KV_VAL_MAX         256U
#define KIRA_ART_MAX_FILE_INSPECT_BYTES ((size_t)64U * 1024U * 1024U)

/* Detected ART binary artifact format */
typedef enum {
    KIRA_ART_FORMAT_UNKNOWN = 0,
    KIRA_ART_FORMAT_VDEX    = 1,
    KIRA_ART_FORMAT_OAT     = 2
} kira_art_format_t;

/* VDEX section kinds (matches ART VdexFile::VdexSection) */
typedef enum {
    KIRA_ART_VDEX_SECTION_CHECKSUM          = 0,
    KIRA_ART_VDEX_SECTION_DEX_FILE          = 1,
    KIRA_ART_VDEX_SECTION_VERIFIER_DEPS     = 2,
    KIRA_ART_VDEX_SECTION_TYPE_LOOKUP_TABLE = 3
} kira_art_vdex_section_kind_t;

/* ART Instruction Set Architecture enum (matches ART InstructionSet) */
typedef enum {
    KIRA_ART_ISA_NONE    = 0,
    KIRA_ART_ISA_ARM     = 1,
    KIRA_ART_ISA_ARM64   = 2,
    KIRA_ART_ISA_THUMB2  = 3,
    KIRA_ART_ISA_X86     = 4,
    KIRA_ART_ISA_X86_64  = 5,
    KIRA_ART_ISA_RISCV64 = 6
} kira_art_isa_t;

/* ART dex2oat compiler-filter classification */
typedef enum {
    KIRA_ART_FILTER_UNKNOWN = 0,
    KIRA_ART_FILTER_ASSUME_VERIFIED,
    KIRA_ART_FILTER_EXTRACT,
    KIRA_ART_FILTER_VERIFY,
    KIRA_ART_FILTER_QUICKEN,
    KIRA_ART_FILTER_SPACE_PROFILE,
    KIRA_ART_FILTER_SPACE,
    KIRA_ART_FILTER_SPEED_PROFILE,
    KIRA_ART_FILTER_SPEED,
    KIRA_ART_FILTER_EVERYTHING_PROFILE,
    KIRA_ART_FILTER_EVERYTHING
} kira_art_compiler_filter_t;

/* Single VDEX section directory entry */
typedef struct {
    uint32_t section_kind;
    uint32_t offset;
    uint32_t size;
} kira_art_vdex_section_t;

/* Parsed VDEX header + section directory */
typedef struct {
    char                    magic[5];
    char                    verifier_version[5];
    uint32_t                verifier_version_num;
    uint32_t                number_of_sections;
    kira_art_vdex_section_t sections[KIRA_ART_VDEX_MAX_SECTIONS];
    size_t                  total_size;
} kira_art_vdex_header_t;

/* Input descriptor for synthetic VDEX builder */
typedef struct {
    uint32_t       section_kind;
    const uint8_t *data;
    uint32_t       size;
} kira_art_vdex_section_input_t;

/* Single parsed OAT key-value store entry */
typedef struct {
    char key[KIRA_ART_OAT_KV_KEY_MAX];
    char value[KIRA_ART_OAT_KV_VAL_MAX];
} kira_art_oat_kv_t;

/* Parsed OAT header + key-value metadata */
typedef struct {
    char              magic[5];
    char              version[5];
    uint32_t          version_num;
    uint32_t          oat_checksum;
    kira_art_isa_t    instruction_set;
    uint32_t          instruction_set_features_bitmap;
    uint32_t          dex_file_count;
    uint32_t          oat_dex_files_offset;
    uint32_t          executable_offset;
    uint32_t          jni_dlsym_lookup_trampoline_offset;
    uint32_t          jni_dlsym_lookup_critical_trampoline_offset;
    uint32_t          quick_generic_jni_trampoline_offset;
    uint32_t          quick_imt_conflict_trampoline_offset;
    uint32_t          quick_resolution_trampoline_offset;
    uint32_t          quick_to_interpreter_bridge_offset;
    uint32_t          nterp_trampoline_offset;
    uint32_t          key_value_store_size;
    kira_art_oat_kv_t kv_pairs[KIRA_ART_OAT_MAX_KV_PAIRS];
    size_t            kv_count;
    size_t            header_total_size;
    bool              executable_offset_16k_aligned;
} kira_art_oat_header_t;

/* Input key-value pair for synthetic OAT builder */
typedef struct {
    const char *key;
    const char *value;
} kira_art_oat_kv_input_t;

/* Input configuration for synthetic OAT builder */
typedef struct {
    const char                    *version; /* 3-digit ASCII string e.g. "238" */
    kira_art_isa_t                 instruction_set;
    uint32_t                       instruction_set_features_bitmap;
    uint32_t                       dex_file_count;
    uint32_t                       oat_dex_files_offset;
    uint32_t                       executable_offset;
    uint32_t                       jni_dlsym_lookup_trampoline_offset;
    uint32_t                       jni_dlsym_lookup_critical_trampoline_offset;
    uint32_t                       quick_generic_jni_trampoline_offset;
    uint32_t                       quick_imt_conflict_trampoline_offset;
    uint32_t                       quick_resolution_trampoline_offset;
    uint32_t                       quick_to_interpreter_bridge_offset;
    uint32_t                       nterp_trampoline_offset;
    const kira_art_oat_kv_input_t *kv_pairs;
    size_t                         kv_count;
    bool                           compute_adler32; /* if true, auto-compute oat_checksum */
    uint32_t                       custom_checksum; /* used when compute_adler32 == false */
} kira_art_oat_build_spec_t;

/* Safe on-disk ART (.vdex / .oat) inspection result */
typedef struct {
    kira_art_format_t      format;
    size_t                 file_size;
    bool                   oat_checksum_valid;
    kira_art_vdex_header_t vdex;
    kira_art_oat_header_t  oat;
} kira_art_file_info_t;

/* --- VDEX API --- */

/*
 * Contract: kira_art_vdex_parse
 *   requires:   buf != NULL && out != NULL.
 *   ensures:    validates VDEX magic/version/section table with overflow-safe bounds; writes *out.
 *   terminates: O(section_count).
 *   effects:    writes *out.
 */
int kira_art_vdex_parse(const uint8_t *buf, size_t len, kira_art_vdex_header_t *out);

/*
 * Contract: kira_art_vdex_build
 *   requires:   verifier_version != NULL && out_buf != NULL && out_len != NULL.
 *   ensures:    serializes VDEX header and section payloads into out_buf without overflow.
 *   terminates: O(section_count + total_payload_size).
 *   effects:    writes out_buf and *out_len.
 */
int kira_art_vdex_build(const char                          *verifier_version,
                        const kira_art_vdex_section_input_t *sections,
                        size_t                               section_count,
                        uint8_t                             *out_buf,
                        size_t                               out_cap,
                        size_t                              *out_len);

/*
 * Contract: kira_art_vdex_find_section
 *   requires:   hdr != NULL (returns NULL if NULL).
 *   ensures:    returns pointer to matching section entry or NULL.
 *   terminates: O(hdr->number_of_sections).
 *   effects:    none (pure).
 */
const kira_art_vdex_section_t *kira_art_vdex_find_section(
    const kira_art_vdex_header_t *hdr,
    uint32_t                      section_kind);

/*
 * Contract: kira_art_vdex_read_checksums
 *   requires:   buf != NULL && hdr != NULL && out_checksums != NULL && out_count != NULL.
 *   ensures:    extracts DEX checksums from VDEX checksums section within len and max_checksums.
 *   terminates: O(max_checksums).
 *   effects:    writes out_checksums and *out_count.
 */
int kira_art_vdex_read_checksums(const uint8_t                *buf,
                                 size_t                        len,
                                 const kira_art_vdex_header_t *hdr,
                                 uint32_t                     *out_checksums,
                                 size_t                        max_checksums,
                                 size_t                       *out_count);

/* --- OAT API --- */

/*
 * Contract: kira_art_oat_parse / kira_art_oat_verify_16k_exec / kira_art_oat_parse_16k
 *   requires:   buf != NULL && out != NULL (hdr != NULL for verify_16k_exec).
 *   ensures:    validates OAT header, key-value store, and 16 KiB executable alignment.
 *   terminates: O(key_value_store_size).
 *   effects:    writes *out.
 */
int kira_art_oat_parse(const uint8_t *buf, size_t len, kira_art_oat_header_t *out);

int kira_art_oat_verify_16k_exec(const kira_art_oat_header_t *hdr);

int kira_art_oat_parse_16k(const uint8_t *buf, size_t len, kira_art_oat_header_t *out);

/*
 * Contract: kira_art_oat_build
 *   requires:   spec != NULL && out_buf != NULL && out_len != NULL.
 *   ensures:    serializes OAT header + key-value store + optional Adler-32 into out_buf.
 *   terminates: O(spec->kv_count + out_len).
 *   effects:    writes out_buf and *out_len.
 */
int kira_art_oat_build(const kira_art_oat_build_spec_t *spec,
                       uint8_t                         *out_buf,
                       size_t                           out_cap,
                       size_t                          *out_len);

/*
 * Contract: kira_art_oat_get_kv / adler32 / verify_checksum
 *   requires:   non-NULL pointers (safe NULL returns for get_kv/verify_checksum).
 *   ensures:    queries OAT KV map or computes/verifies Adler-32 over OAT header.
 *   terminates: O(kv_count) / O(len).
 *   effects:    none (pure).
 */
const char *kira_art_oat_get_kv(const kira_art_oat_header_t *hdr, const char *key);

uint32_t kira_art_oat_adler32(const uint8_t *data, size_t len);

bool kira_art_oat_verify_checksum(const uint8_t *buf, size_t len);

/* --- Safe File Inspection API --- */

/*
 * Contract: kira_art_parse_file
 *   requires:   path != NULL && out != NULL.
 *   ensures:    opens path with O_NOFOLLOW, reads up to KIRA_ART_MAX_INSPECT_BYTES, parses VDEX or OAT.
 *   terminates: O(file_size).
 *   effects:    reads file at path; temporary heap buffer; writes *out.
 */
int kira_art_parse_file(const char *path, kira_art_file_info_t *out);

/* --- Verification Metadata & Utility API --- */

/*
 * Contract: Utility & metadata helpers (parse_compiler_filter, filter_has_aot_code,
 *           oat_is_pic, oat_is_debuggable, isa_name, vdex_section_name,
 *           compiler_filter_name, strerror)
 *   requires:   none (NULL-safe).
 *   ensures:    returns parsed enum, boolean property, or static name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art_compiler_filter_t kira_art_parse_compiler_filter(const char *filter_str);

bool kira_art_filter_has_aot_code(kira_art_compiler_filter_t filter);

bool kira_art_oat_is_pic(const kira_art_oat_header_t *hdr);

bool kira_art_oat_is_debuggable(const kira_art_oat_header_t *hdr);

const char *kira_art_isa_name(kira_art_isa_t isa);

const char *kira_art_vdex_section_name(uint32_t section_kind);

const char *kira_art_compiler_filter_name(kira_art_compiler_filter_t filter);

const char *kira_art_strerror(int err);

/* --- ART .dm Baseline Profile ZIP-Bomb-Guarded Validator --- */

#define KIRA_ART_DM_MAX_UNCOMP_BYTES (16U * 1024U * 1024U)
#define KIRA_ART_DM_MAX_RATIO        32U

typedef struct {
    bool     valid;
    bool     has_primary_prof;
    bool     has_primary_vdex;
    bool     rejected_zip_bomb;
    bool     rejected_path_traversal;
    uint32_t entry_count;
    uint64_t total_uncomp_bytes;
} kira_art_dm_verdict_t;

/*
 * Contract: kira_art_validate_dm_profile
 *   requires:   zip_buf != NULL && out != NULL.
 *   ensures:    validates .dm ZIP entries against Zip-Slip, streaming/ZIP64 sentinels,
 *               compression ratio > KIRA_ART_DM_MAX_RATIO, and total > KIRA_ART_DM_MAX_UNCOMP_BYTES.
 *   terminates: O(zip_len).
 *   effects:    writes *out.
 */
int kira_art_validate_dm_profile(const uint8_t *zip_buf,
                                 size_t         zip_len,
                                 kira_art_dm_verdict_t *out);

/*
 * Contract: kira_art_w28_selftest / kira_art_layer3_selftest
 *   requires:   none.
 *   ensures:    runs deterministic ART self-tests; returns 0 on PASS.
 *   terminates: O(1).
 *   effects:    none (stack/heap-local tests).
 */
int kira_art_w28_selftest(void);
int kira_art_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_ART_H */
