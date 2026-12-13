#ifndef KIRA_EFIVAR_H
#define KIRA_EFIVAR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_EFIVAR_OK              0
#define KIRA_EFIVAR_ERR_INVALID    -1
#define KIRA_EFIVAR_ERR_IO         -2
#define KIRA_EFIVAR_ERR_NOT_FOUND  -3
#define KIRA_EFIVAR_ERR_FORMAT     -4
#define KIRA_EFIVAR_ERR_OVERFLOW   -5

/* Default Linux efivarfs mount point and UEFI Global Variable GUID */
#define KIRA_EFIVAR_DEFAULT_DIR    "/sys/firmware/efi/efivars"
#define KIRA_EFIVAR_GLOBAL_GUID    "8be4df61-93ca-11d2-aa0d-00e098032b8c"

/* Linux efivarfs 4-byte attribute header bitmask (UEFI Spec Section 8.2) */
#define KIRA_EFIVAR_ATTR_NON_VOLATILE                        0x00000001u
#define KIRA_EFIVAR_ATTR_BOOTSERVICE_ACCESS                  0x00000002u
#define KIRA_EFIVAR_ATTR_RUNTIME_ACCESS                      0x00000004u
#define KIRA_EFIVAR_ATTR_HARDWARE_ERROR_RECORD               0x00000008u
#define KIRA_EFIVAR_ATTR_AUTHENTICATED_WRITE_ACCESS          0x00000010u
#define KIRA_EFIVAR_ATTR_TIME_BASED_AUTH_WRITE_ACCESS        0x00000020u
#define KIRA_EFIVAR_ATTR_APPEND_WRITE                        0x00000040u
#define KIRA_EFIVAR_ATTR_ENHANCED_AUTHENTICATED_ACCESS       0x00000080u

/* EFI_LOAD_OPTION attribute flags (UEFI Spec Section 3.1.3) */
#define KIRA_EFIVAR_LOAD_OPT_ACTIVE          0x00000001u
#define KIRA_EFIVAR_LOAD_OPT_FORCE_RECONNECT 0x00000002u
#define KIRA_EFIVAR_LOAD_OPT_HIDDEN          0x00000008u

/* Fixed stack-friendly capacity limits */
#define KIRA_EFIVAR_HEADER_SIZE     4u
#define KIRA_EFIVAR_GUID_STR_LEN    37u   /* 36 chars + NUL */
#define KIRA_EFIVAR_NAME_MAX        128u
#define KIRA_EFIVAR_PATH_MAX        512u
#define KIRA_EFIVAR_DESC_MAX        128u
#define KIRA_EFIVAR_REASON_MAX      160u
#define KIRA_EFIVAR_MAX_PAYLOAD     4096u
#define KIRA_EFIVAR_MAX_BOOT_ORDER  64u
#define KIRA_EFIVAR_MAX_LIST        256u

/* Detected firmware environment */
typedef enum {
    KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM = 0,
    KIRA_EFIVAR_FW_UEFI              = 1
} kira_efivar_fw_mode_t;

/* Derived UEFI Secure Boot security posture */
typedef enum {
    KIRA_EFIVAR_SB_UNAVAILABLE  = 0, /* Non-UEFI / efivarfs absent / SecureBoot missing */
    KIRA_EFIVAR_SB_ENABLED      = 1, /* SecureBoot=1, User Mode (SetupMode=0 or absent) */
    KIRA_EFIVAR_SB_DISABLED     = 2, /* SecureBoot=0, User Mode (SetupMode=0 or absent) */
    KIRA_EFIVAR_SB_SETUP_MODE   = 3, /* SetupMode=1 (PK absent / enrollment open) */
    KIRA_EFIVAR_SB_AUDIT_MODE   = 4, /* AuditMode=1, SecureBoot=0 */
    KIRA_EFIVAR_SB_INCONSISTENT = 5  /* SecureBoot=1 while SetupMode=1 */
} kira_efivar_sb_state_t;

/* Raw parsed efivarfs variable (4-byte attributes header + payload) */
typedef struct {
    char     name[KIRA_EFIVAR_NAME_MAX];
    char     guid[KIRA_EFIVAR_GUID_STR_LEN];
    uint32_t attributes;
    uint8_t  payload[KIRA_EFIVAR_MAX_PAYLOAD];
    size_t   payload_len;
} kira_efivar_raw_t;

/* Parsed EFI_LOAD_OPTION metadata for a Boot#### variable */
typedef struct {
    uint16_t boot_num;
    bool     present;
    uint32_t attributes;
    bool     active;
    bool     hidden;
    uint16_t file_path_len;
    char     description[KIRA_EFIVAR_DESC_MAX];
} kira_efivar_boot_entry_t;

/* Directory listing entry for efivarfs enumeration */
typedef struct {
    char   name[KIRA_EFIVAR_NAME_MAX];
    char   guid[KIRA_EFIVAR_GUID_STR_LEN];
    size_t file_size;
} kira_efivar_list_entry_t;

typedef struct {
    kira_efivar_list_entry_t entries[KIRA_EFIVAR_MAX_LIST];
    size_t                   count;
    size_t                   total_seen;
} kira_efivar_list_t;

/* Aggregate UEFI Secure Boot & Boot Order inspection report */
typedef struct {
    char                  efivarfs_dir[KIRA_EFIVAR_PATH_MAX];
    kira_efivar_fw_mode_t firmware_mode;
    bool                  efivarfs_accessible;
    size_t                total_efivars;
    char                  fallback_reason[KIRA_EFIVAR_REASON_MAX];

    bool                  has_secure_boot;
    bool                  secure_boot;
    uint32_t              secure_boot_attrs;

    bool                  has_setup_mode;
    bool                  setup_mode;
    uint32_t              setup_mode_attrs;

    bool                  has_audit_mode;
    bool                  audit_mode;
    uint32_t              audit_mode_attrs;

    bool                  has_deployed_mode;
    bool                  deployed_mode;
    uint32_t              deployed_mode_attrs;

    kira_efivar_sb_state_t sb_state;

    bool                     has_boot_current;
    uint16_t                 boot_current;
    uint32_t                 boot_current_attrs;
    kira_efivar_boot_entry_t boot_current_entry;

    bool                     has_boot_order;
    uint16_t                 boot_order[KIRA_EFIVAR_MAX_BOOT_ORDER];
    size_t                   boot_order_count;
    uint32_t                 boot_order_attrs;
    kira_efivar_boot_entry_t boot_order_entries[KIRA_EFIVAR_MAX_BOOT_ORDER];
} kira_efivar_report_t;

/* --- Pure buffer & syntax parsers (zero filesystem dependency) --- */

/* Validate canonical 36-char hyphenated GUID string (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx). */
bool kira_efivar_is_valid_guid(const char *guid);

/* Split an efivarfs filename ("<Name>-<GUID>") into variable name and lowercase GUID. */
int kira_efivar_parse_filename(const char *filename,
                               char *out_name, size_t name_cap,
                               char *out_guid, size_t guid_cap);

/* Parse a raw efivarfs binary buffer into its 4-byte LE attribute header and payload. */
int kira_efivar_parse_buffer(const uint8_t *buf, size_t buf_len,
                             uint32_t *out_attrs,
                             uint8_t *out_payload, size_t payload_cap,
                             size_t *out_payload_len);

/* Parse a 1-byte UEFI boolean payload (0x00 or 0x01, e.g. SecureBoot, SetupMode). */
int kira_efivar_parse_bool_u8(const uint8_t *payload, size_t payload_len,
                              bool *out_val);

/* Parse a 2-byte little-endian uint16 payload (e.g. BootCurrent). */
int kira_efivar_parse_u16(const uint8_t *payload, size_t payload_len,
                          uint16_t *out_val);

/* Parse a BootOrder payload (array of little-endian uint16 boot option numbers). */
int kira_efivar_parse_boot_order(const uint8_t *payload, size_t payload_len,
                                 uint16_t *out_order, size_t max_entries,
                                 size_t *out_count);

/* Parse an EFI_LOAD_OPTION payload (Boot####) extracting flags and UTF-8 description. */
int kira_efivar_parse_load_option(uint16_t boot_num,
                                  const uint8_t *payload, size_t payload_len,
                                  kira_efivar_boot_entry_t *out_entry);

/* --- Filesystem & high-level inspection --- */

/* Return true if efivarfs_dir exists, is a directory, and contains at least one valid EFI var. */
bool kira_efivar_is_uefi_dir(const char *efivarfs_dir);

/* Read and parse a single variable "<name>-<guid>" from efivarfs_dir (NULL => default dir). */
int kira_efivar_read_raw(const char *efivarfs_dir,
                         const char *name,
                         const char *guid,
                         kira_efivar_raw_t *out_var);

/* Enumerate valid "<Name>-<GUID>" entries in efivarfs_dir (NULL => default dir). */
int kira_efivar_list_vars(const char *efivarfs_dir,
                          kira_efivar_list_t *out_list);

/*
 * Inspect UEFI Secure Boot & Boot Order variables from efivarfs_dir (NULL or "" =>
 * KIRA_EFIVAR_DEFAULT_DIR). When efivarfs is absent, inaccessible, or empty, returns
 * KIRA_EFIVAR_OK with firmware_mode = KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM and
 * sb_state = KIRA_EFIVAR_SB_UNAVAILABLE.
 */
int kira_efivar_inspect(const char *efivarfs_dir,
                        kira_efivar_report_t *out_report);

/* --- Human-readable formatting helpers --- */

const char *kira_efivar_fw_mode_str(kira_efivar_fw_mode_t mode);
const char *kira_efivar_sb_state_str(kira_efivar_sb_state_t state);

/* Format a UEFI attribute bitmask as compact flags (e.g. "NV|BS|RT"). */
int kira_efivar_format_attrs(uint32_t attrs, char *buf, size_t buf_cap);

/* Format a complete human-readable diagnostic report into buf. */
int kira_efivar_format_report(const kira_efivar_report_t *report,
                              char *buf, size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EFIVAR_H */
