#ifndef KIRA_PLIST_H
#define KIRA_PLIST_H

#include "kira_hugepage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_PLIST_MAX_STR        256u
#define KIRA_PLIST_MAX_DEPTH      32u
#define KIRA_PLIST_MAX_BYTES      ((size_t)256u * 1024u * 1024u)
#define KIRA_PLIST_MAX_OBJS       1048576u
#define KIRA_PLIST_MAX_ENT_GROUPS 8u
#define KIRA_PLIST_ENT_GROUP_LEN  64u

#define KIRA_PLIST_INT_UNSIGNED   1u

typedef enum {
    KIRA_PLIST_OK            =  0,
    KIRA_PLIST_ERR_INVAL     = -1,
    KIRA_PLIST_ERR_TRUNCATED = -2,
    KIRA_PLIST_ERR_FORMAT    = -3,
    KIRA_PLIST_ERR_OVERFLOW  = -4,
    KIRA_PLIST_ERR_DEPTH     = -5
} kira_plist_err_t;

typedef enum {
    KIRA_PLIST_TYPE_NONE = 0,
    KIRA_PLIST_TYPE_NULL,
    KIRA_PLIST_TYPE_BOOL,
    KIRA_PLIST_TYPE_INT,
    KIRA_PLIST_TYPE_REAL,
    KIRA_PLIST_TYPE_DATE,
    KIRA_PLIST_TYPE_DATA,
    KIRA_PLIST_TYPE_STRING,
    KIRA_PLIST_TYPE_UID,
    KIRA_PLIST_TYPE_ARRAY,
    KIRA_PLIST_TYPE_SET,
    KIRA_PLIST_TYPE_DICT
} kira_plist_type_t;

typedef struct {
    kira_plist_type_t type;
    uint32_t          flags;
    union {
        bool     bval;
        int64_t  ival;
        uint64_t uval;
        double   rval;
        struct {
            uint32_t offset;
            uint32_t length;
        } bytes;
        struct {
            uint32_t ref_start;
            uint32_t count;
        } container;
    } u;
} kira_plist_node_t;

typedef struct {
    kira_plist_node_t *nodes;
    uint32_t           node_count;
    uint32_t           node_cap;
    kira_huge_buf_t    nodes_arena;

    uint32_t          *refs;
    uint32_t           ref_count;
    uint32_t           ref_cap;
    kira_huge_buf_t    refs_arena;

    uint8_t           *blob;
    uint32_t           blob_size;
    uint32_t           blob_cap;
    kira_huge_buf_t    blob_arena;

    uint32_t           root_idx;
    bool               is_binary;
} kira_plist_doc_t;

typedef struct {
    char     bundle_id[KIRA_PLIST_MAX_STR];
    char     executable[KIRA_PLIST_MAX_STR];
    char     short_version[KIRA_PLIST_MAX_STR];
    char     min_os_version[KIRA_PLIST_MAX_STR];
    bool     is_binary;
    uint32_t entry_count;
} kira_plist_info_t;

typedef struct {
    bool     app_sandbox_present;
    bool     app_sandbox;
    bool     net_client;
    bool     net_server;
    bool     device_camera;
    bool     device_microphone;
    bool     files_user_ro;
    char     default_data_protection[64];
    uint32_t app_group_count;
    char     app_groups[KIRA_PLIST_MAX_ENT_GROUPS][KIRA_PLIST_ENT_GROUP_LEN];
    uint32_t keychain_group_count;
    char     keychain_groups[KIRA_PLIST_MAX_ENT_GROUPS][KIRA_PLIST_ENT_GROUP_LEN];
    bool     is_binary;
    uint32_t entry_count;
} kira_plist_entitlements_t;

#if !defined(__cplusplus)
_Static_assert(sizeof(kira_plist_node_t) <= 64u,
               "kira_plist_node_t must remain compact (<= 64 B)");
_Static_assert(sizeof(kira_plist_doc_t) < 65536u,
               "kira_plist_doc_t must stay below 64 KiB stack guard");
_Static_assert(sizeof(kira_plist_info_t) < 65536u,
               "kira_plist_info_t must stay below 64 KiB stack guard");
_Static_assert(sizeof(kira_plist_entitlements_t) < 65536u,
               "kira_plist_entitlements_t must stay below 64 KiB stack guard");
#endif

/*
 * Contract: kira_plist_parse_buf
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    returns KIRA_PLIST_OK and populates *out on valid XML or bplist00
 *               Info.plist; otherwise zero-initializes *out and returns < 0.
 *   terminates: bounded by input len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes *out; may allocate/free a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_plist_parse_buf(const uint8_t *buf, size_t len, kira_plist_info_t *out);

/*
 * Contract: kira_plist_parse_entitlements
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    returns KIRA_PLIST_OK and populates *out on valid XML or bplist00
 *               entitlements plist; otherwise zero-initializes *out and returns < 0.
 *   terminates: bounded by input len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes *out; may allocate/free a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_plist_parse_entitlements(const uint8_t *buf, size_t len,
                                  kira_plist_entitlements_t *out);

/*
 * Contract: kira_plist_doc_init
 *   requires:   doc may be NULL (no-op).
 *   ensures:    zero-initializes *doc with root_idx = UINT32_MAX.
 *   terminates: O(1).
 *   effects:    writes *doc.
 */
void kira_plist_doc_init(kira_plist_doc_t *doc);

/*
 * Contract: kira_plist_doc_free
 *   requires:   doc may be NULL (no-op).
 *   ensures:    frees all arenas owned by *doc and resets *doc to empty state.
 *   terminates: O(1).
 *   effects:    releases nodes_arena, refs_arena, blob_arena; mutates *doc.
 */
void kira_plist_doc_free(kira_plist_doc_t *doc);

/*
 * Contract: kira_plist_doc_parse
 *   requires:   buf != NULL, doc != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    parses any valid XML or bplist00 property list (all plist types,
 *               cycle/DAG-checked, depth <= KIRA_PLIST_MAX_DEPTH) into *doc;
 *               on failure frees partial arenas and resets *doc.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    allocates/populates *doc arenas (using 2 MiB MADV_HUGEPAGE for large plists).
 */
int kira_plist_doc_parse(const uint8_t *buf, size_t len, kira_plist_doc_t *doc);

/*
 * Contract: kira_plist_doc_add_null
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends a KIRA_PLIST_TYPE_NULL node to *doc and writes its index to *idx_out.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; writes *idx_out.
 */
int kira_plist_doc_add_null(kira_plist_doc_t *doc, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_bool
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends a KIRA_PLIST_TYPE_BOOL node to *doc and writes its index to *idx_out.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; writes *idx_out.
 */
int kira_plist_doc_add_bool(kira_plist_doc_t *doc, bool val, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_int
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends a signed KIRA_PLIST_TYPE_INT node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; writes *idx_out.
 */
int kira_plist_doc_add_int(kira_plist_doc_t *doc, int64_t val, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_uint
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends an unsigned KIRA_PLIST_TYPE_INT node to *doc (setting
 *               KIRA_PLIST_INT_UNSIGNED when val > INT64_MAX) and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; writes *idx_out.
 */
int kira_plist_doc_add_uint(kira_plist_doc_t *doc, uint64_t val, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_real
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends a KIRA_PLIST_TYPE_REAL node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; writes *idx_out.
 */
int kira_plist_doc_add_real(kira_plist_doc_t *doc, double val, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_date
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends a KIRA_PLIST_TYPE_DATE node (CF absolute time in seconds
 *               since 2001-01-01T00:00:00Z) to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; writes *idx_out.
 */
int kira_plist_doc_add_date(kira_plist_doc_t *doc, double cf_abs_time, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_uid
 *   requires:   doc != NULL, idx_out != NULL.
 *   ensures:    appends a KIRA_PLIST_TYPE_UID node to *doc and writes its index.
 *   terminates: O(1) amortized.
 *   effects:    may grow doc->nodes_arena; writes *idx_out.
 */
int kira_plist_doc_add_uid(kira_plist_doc_t *doc, uint64_t uid, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_data
 *   requires:   doc != NULL, idx_out != NULL, (data != NULL || len == 0),
 *               len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    copies len raw bytes into doc->blob_arena, appends KIRA_PLIST_TYPE_DATA
 *               node, and writes its index to *idx_out.
 *   terminates: O(len) amortized.
 *   effects:    may grow doc->nodes_arena and doc->blob_arena; writes *idx_out.
 */
int kira_plist_doc_add_data(kira_plist_doc_t *doc, const uint8_t *data, size_t len,
                            uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_string
 *   requires:   doc != NULL, idx_out != NULL, (str != NULL || len == 0),
 *               len < KIRA_PLIST_MAX_BYTES; str[0..len-1] is valid NUL-free UTF-8.
 *   ensures:    validates NUL-free UTF-8, stores NUL-terminated string in doc->blob_arena,
 *               appends KIRA_PLIST_TYPE_STRING node, and writes its index to *idx_out.
 *   terminates: O(len) amortized.
 *   effects:    may grow doc->nodes_arena and doc->blob_arena; writes *idx_out.
 */
int kira_plist_doc_add_string(kira_plist_doc_t *doc, const char *str, size_t len,
                              uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_array
 *   requires:   doc != NULL, idx_out != NULL, (elems != NULL || count == 0),
 *               every elems[i] < doc->node_count.
 *   ensures:    appends a KIRA_PLIST_TYPE_ARRAY node referencing elems[0..count-1]
 *               and writes its index to *idx_out.
 *   terminates: O(count) amortized.
 *   effects:    may grow doc->nodes_arena and doc->refs_arena; writes *idx_out.
 */
int kira_plist_doc_add_array(kira_plist_doc_t *doc, const uint32_t *elems,
                             uint32_t count, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_add_dict
 *   requires:   doc != NULL, idx_out != NULL, ((keys != NULL && vals != NULL) || count == 0),
 *               every keys[i] and vals[i] < doc->node_count.
 *   ensures:    appends a KIRA_PLIST_TYPE_DICT node referencing key/value pairs
 *               and writes its index to *idx_out.
 *   terminates: O(count) amortized.
 *   effects:    may grow doc->nodes_arena and doc->refs_arena; writes *idx_out.
 */
int kira_plist_doc_add_dict(kira_plist_doc_t *doc, const uint32_t *keys,
                            const uint32_t *vals, uint32_t count, uint32_t *idx_out);

/*
 * Contract: kira_plist_doc_get
 *   requires:   none.
 *   ensures:    returns &doc->nodes[idx] iff doc != NULL && idx < doc->node_count; else NULL.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const kira_plist_node_t *kira_plist_doc_get(const kira_plist_doc_t *doc, uint32_t idx);

/*
 * Contract: kira_plist_doc_get_string
 *   requires:   none.
 *   ensures:    returns NUL-terminated UTF-8 string pointer (and writes *len_out if non-NULL)
 *               iff node idx is KIRA_PLIST_TYPE_STRING within blob bounds; else NULL.
 *   terminates: O(1).
 *   effects:    writes *len_out if non-NULL.
 */
const char *kira_plist_doc_get_string(const kira_plist_doc_t *doc, uint32_t idx,
                                      size_t *len_out);

/*
 * Contract: kira_plist_doc_get_data
 *   requires:   none.
 *   ensures:    returns byte pointer (and writes *len_out if non-NULL) iff node idx is
 *               KIRA_PLIST_TYPE_DATA within blob bounds; else NULL.
 *   terminates: O(1).
 *   effects:    writes *len_out if non-NULL.
 */
const uint8_t *kira_plist_doc_get_data(const kira_plist_doc_t *doc, uint32_t idx,
                                       size_t *len_out);

/*
 * Contract: kira_plist_doc_dict_find
 *   requires:   doc != NULL, key != NULL, val_idx_out != NULL.
 *   ensures:    searches DICT node dict_idx for string key; returns KIRA_PLIST_OK and
 *               writes *val_idx_out if found, KIRA_PLIST_ERR_FORMAT if not a dict,
 *               or KIRA_PLIST_ERR_INVAL if missing/invalid.
 *   terminates: O(dict->u.container.count).
 *   effects:    writes *val_idx_out on KIRA_PLIST_OK.
 */
int kira_plist_doc_dict_find(const kira_plist_doc_t *doc, uint32_t dict_idx,
                             const char *key, uint32_t *val_idx_out);

/*
 * Contract: kira_plist_serialize_bplist
 *   requires:   doc != NULL, out != NULL, out_len != NULL, doc->node_count > 0,
 *               doc->root_idx < doc->node_count.
 *   ensures:    validates acyclic doc graph (depth <= KIRA_PLIST_MAX_DEPTH) and serializes
 *               doc as valid bplist00 into *out (using 2 MiB MADV_HUGEPAGE arena for large
 *               outputs) and writes byte length <= KIRA_PLIST_MAX_BYTES to *out_len.
 *   terminates: O(node_count + total_bytes).
 *   effects:    allocates *out; writes *out_len; may allocate/free temp offset arena.
 */
int kira_plist_serialize_bplist(const kira_plist_doc_t *doc, kira_huge_buf_t *out,
                                size_t *out_len);

/*
 * Contract: kira_plist_serialize_xml
 *   requires:   doc != NULL, out != NULL, out_len != NULL, doc->node_count > 0,
 *               doc->root_idx < doc->node_count.
 *   ensures:    validates acyclic doc graph (depth <= KIRA_PLIST_MAX_DEPTH) and serializes
 *               doc as UTF-8 Apple XML 1.0 plist into *out (using 2 MiB MADV_HUGEPAGE
 *               arena for large outputs) and writes byte length to *out_len.
 *   terminates: O(V + E + total_bytes).
 *   effects:    allocates *out; writes *out_len; may allocate/free temp validation arena.
 */
int kira_plist_serialize_xml(const kira_plist_doc_t *doc, kira_huge_buf_t *out,
                             size_t *out_len);

/*
 * Contract: kira_plist_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all XML, bplist00, DOM, serializer round-trip, hugepage arena,
 *               cycle, overflow, depth, and UTF-8/NUL-byte hardening checks pass; < 0 otherwise.
 *   terminates: O(test_cases), bounded.
 *   effects:    allocates/frees temporary 2 MiB MADV_HUGEPAGE test arenas.
 */
int kira_plist_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PLIST_H */
