#ifndef KIRA_VDF_H
#define KIRA_VDF_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.6.0 Steam / Valve VDF & AppManifest (.acf) Library Parser
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Valve KeyValues text format (.vdf / .acf) lexer & recursive-descent DOM parser
 *   - Escaped-quote (\"), backslash (\\), and control escape (\n, \r, \t) handling
 *   - Strict bounds checking, nesting depth limit, and integer overflow checks
 *   - Steam AppManifest (.acf) extraction (appid, name, installdir, SizeOnDisk, StateFlags)
 *   - Steam libraryfolders.vdf parser (modern object format and legacy string format)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Parser & container limits */
#define KIRA_VDF_MAX_DEPTH       32U
#define KIRA_VDF_MAX_TOKEN       4096U
#define KIRA_VDF_MAX_NAME        256U
#define KIRA_VDF_MAX_PATH        512U
#define KIRA_VDF_MAX_LIBRARIES   64U

/* Status / error codes */
#define KIRA_VDF_OK              0
#define KIRA_VDF_ERR_ARGS       -1
#define KIRA_VDF_ERR_NOMEM      -2
#define KIRA_VDF_ERR_SYNTAX     -3
#define KIRA_VDF_ERR_DEPTH      -4
#define KIRA_VDF_ERR_FORMAT     -5
#define KIRA_VDF_ERR_NOT_FOUND  -6
#define KIRA_VDF_ERR_BUFSIZE    -7
#define KIRA_VDF_ERR_LIMIT      -8

/* Steam AppState StateFlags bitmask values */
#define KIRA_STEAM_STATE_INVALID          0x000000U
#define KIRA_STEAM_STATE_UNINSTALLED      0x000001U
#define KIRA_STEAM_STATE_UPDATE_REQUIRED  0x000002U
#define KIRA_STEAM_STATE_FULLY_INSTALLED  0x000004U
#define KIRA_STEAM_STATE_ENCRYPTED        0x000008U
#define KIRA_STEAM_STATE_LOCKED           0x000010U
#define KIRA_STEAM_STATE_FILES_MISSING    0x000020U
#define KIRA_STEAM_STATE_APP_RUNNING      0x000040U
#define KIRA_STEAM_STATE_FILES_CORRUPT    0x000080U
#define KIRA_STEAM_STATE_UPDATE_RUNNING   0x000100U
#define KIRA_STEAM_STATE_UPDATE_PAUSED    0x000200U
#define KIRA_STEAM_STATE_UPDATE_STARTED   0x000400U
#define KIRA_STEAM_STATE_UNINSTALLING     0x000800U
#define KIRA_STEAM_STATE_BACKUP_RUNNING   0x001000U
#define KIRA_STEAM_STATE_RECONFIGURING    0x010000U
#define KIRA_STEAM_STATE_VALIDATING       0x020000U
#define KIRA_STEAM_STATE_ADDING_FILES     0x040000U
#define KIRA_STEAM_STATE_PREALLOCATING    0x080000U
#define KIRA_STEAM_STATE_DOWNLOADING      0x100000U
#define KIRA_STEAM_STATE_STAGING          0x200000U
#define KIRA_STEAM_STATE_COMMITTING       0x400000U
#define KIRA_STEAM_STATE_UPDATE_STOPPING  0x800000U

/* Generic VDF DOM node types */
typedef enum {
    KIRA_VDF_NODE_STRING = 0,
    KIRA_VDF_NODE_OBJECT = 1
} kira_vdf_node_type_t;

/* Generic VDF DOM node */
typedef struct kira_vdf_node {
    char                  *key;
    kira_vdf_node_type_t   type;
    char                  *value;       /* Non-NULL for KIRA_VDF_NODE_STRING */
    struct kira_vdf_node **children;    /* Child array for KIRA_VDF_NODE_OBJECT */
    size_t                 child_count;
    size_t                 child_cap;
} kira_vdf_node_t;

/* Parsed Steam AppManifest (.acf) game entry */
typedef struct {
    uint32_t appid;
    char     name[KIRA_VDF_MAX_NAME];
    char     installdir[KIRA_VDF_MAX_PATH];
    uint64_t size_on_disk;
    uint32_t state_flags;
    uint64_t last_updated;
    uint32_t buildid;
} kira_vdf_appmanifest_t;

/* Parsed Steam library folder entry from libraryfolders.vdf */
typedef struct {
    uint32_t index;
    char     path[KIRA_VDF_MAX_PATH];
    char     label[KIRA_VDF_MAX_NAME];
    uint64_t total_size;
    uint32_t app_count;
} kira_vdf_library_folder_t;

/* Collection of parsed Steam library folders */
typedef struct {
    kira_vdf_library_folder_t folders[KIRA_VDF_MAX_LIBRARIES];
    size_t                    count;
} kira_vdf_library_list_t;

/*
 * Parse Valve KeyValues (.vdf / .acf) text buffer into a synthetic root object
 * containing all top-level key-value / section entries.
 * Caller must release *out_root with kira_vdf_free().
 */
/*
 * Contract: kira_vdf_parse / kira_vdf_free
 *   requires:   out_root != NULL; data != NULL when len > 0.
 *   ensures:    parses bounded VDF text (depth <= KIRA_VDF_MAX_DEPTH, nodes <= KIRA_VDF_MAX_NODES,
 *               token <= KIRA_VDF_MAX_TOKEN) and rejects embedded NUL bytes; free is iterative.
 *   terminates: bounded by len and KIRA_VDF_MAX_NODES.
 *   effects:    allocates/frees AST heap memory; mutates *out_root.
 */
int kira_vdf_parse(const char *data, size_t len, kira_vdf_node_t **out_root);

/* Recursively free a VDF DOM node tree (safe on NULL). */
void kira_vdf_free(kira_vdf_node_t *root);

/* Case-insensitive child lookup within an object node. Returns NULL if absent. */
/*
 * Contract: kira_vdf_find / kira_vdf_get_string / kira_vdf_get_u64 / kira_vdf_get_u32
 *   requires:   out_val != NULL for numeric getters; obj and key non-NULL for match.
 *   ensures:    case-insensitive child lookup; base-10 integer parsing with overflow rejection.
 *   terminates: bounded by direct child count of obj.
 *   effects:    writes *out_val on success only.
 */
const kira_vdf_node_t *kira_vdf_find(const kira_vdf_node_t *obj, const char *key);

/* Case-insensitive string value lookup. Returns NULL if absent or not a string. */
const char *kira_vdf_get_string(const kira_vdf_node_t *obj, const char *key);

/* Case-insensitive unsigned 64-bit integer lookup. */
int kira_vdf_get_u64(const kira_vdf_node_t *obj, const char *key, uint64_t *out_val);

/* Case-insensitive unsigned 32-bit integer lookup. */
int kira_vdf_get_u32(const kira_vdf_node_t *obj, const char *key, uint32_t *out_val);

/*
 * Parse a Steam appmanifest_<appid>.acf text buffer into out_app.
 * Requires an "AppState" object with at least a valid numeric "appid".
 */
/*
 * Contract: kira_vdf_parse_appmanifest / kira_vdf_app_is_installed / kira_vdf_parse_libraryfolders / strerror
 *   requires:   data != NULL when len > 0; output struct != NULL.
 *   ensures:    rejects '..' path traversal in installdir/library paths; validates numeric IDs.
 *   terminates: bounded by len and KIRA_VDF_MAX_LIBRARIES.
 *   effects:    mutates output struct; returns static error string from strerror.
 */
int kira_vdf_parse_appmanifest(const char *data, size_t len,
                               kira_vdf_appmanifest_t *out_app);

/* Returns 1 if StateFlags indicates KIRA_STEAM_STATE_FULLY_INSTALLED, else 0. */
int kira_vdf_app_is_installed(const kira_vdf_appmanifest_t *app);

/*
 * Parse a Steam libraryfolders.vdf text buffer into out_libs.
 * Supports both modern object entries ("0" { "path" "..." }) and legacy
 * string entries ("1" "/path/to/library").
 */
int kira_vdf_parse_libraryfolders(const char *data, size_t len,
                                  kira_vdf_library_list_t *out_libs);

/* Human-readable error string for a KIRA_VDF_* status code. */
const char *kira_vdf_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VDF_H */
