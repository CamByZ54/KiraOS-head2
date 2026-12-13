#ifndef KIRA_DBUS_XML_H
#define KIRA_DBUS_XML_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.4.0 Wayland / D-Bus Portal XML Interface Introspection Parser
 * Zero-dependency streaming XML parser & compact signature extractor.
 * ========================================================================= */

#define KIRA_DXML_MAX_NAME_LEN      64U
#define KIRA_DXML_MAX_TYPE_LEN      32U
#define KIRA_DXML_MAX_SIG_LEN       128U
#define KIRA_DXML_MAX_ARGS          12U
#define KIRA_DXML_MAX_MEMBERS       24U
#define KIRA_DXML_MAX_INTERFACES    16U
#define KIRA_DXML_MAX_DEPTH         32U
#define KIRA_DXML_MAX_TAG_LEN       32U
#define KIRA_DXML_MAX_ATTR_NAME_LEN 32U
#define KIRA_DXML_MAX_ATTR_VAL_LEN  128U
#define KIRA_DXML_MAX_ERR_LEN       128U
#define KIRA_DXML_MAX_INPUT_BYTES   65536U

typedef enum {
    KIRA_DXML_OK = 0,
    KIRA_DXML_ERR_INVALID_ARG = -1,
    KIRA_DXML_ERR_SYNTAX = -2,
    KIRA_DXML_ERR_UNCLOSED_TAG = -3,
    KIRA_DXML_ERR_UNCLOSED_COMMENT = -4,
    KIRA_DXML_ERR_UNCLOSED_PI = -5,
    KIRA_DXML_ERR_MISMATCHED_TAG = -6,
    KIRA_DXML_ERR_LIMIT_EXCEEDED = -7,
    KIRA_DXML_ERR_TRUNCATED = -8
} kira_dxml_status_t;

typedef enum {
    KIRA_DXML_MEMBER_METHOD = 0,
    KIRA_DXML_MEMBER_SIGNAL = 1,
    KIRA_DXML_MEMBER_REQUEST = 2,
    KIRA_DXML_MEMBER_EVENT = 3
} kira_dxml_member_kind_t;

typedef enum {
    KIRA_DXML_DIR_IN = 0,
    KIRA_DXML_DIR_OUT = 1
} kira_dxml_arg_dir_t;

typedef struct {
    char name[KIRA_DXML_MAX_NAME_LEN];
    char type[KIRA_DXML_MAX_TYPE_LEN];
    char iface[KIRA_DXML_MAX_NAME_LEN];
    kira_dxml_arg_dir_t direction;
    bool allow_null;
} kira_dxml_arg_t;

typedef struct {
    char name[KIRA_DXML_MAX_NAME_LEN];
    kira_dxml_member_kind_t kind;
    uint32_t since;
    uint32_t opcode;
    kira_dxml_arg_t args[KIRA_DXML_MAX_ARGS];
    size_t arg_count;
    char sig_in[KIRA_DXML_MAX_SIG_LEN];
    char sig_out[KIRA_DXML_MAX_SIG_LEN];
} kira_dxml_member_t;

typedef struct {
    char name[KIRA_DXML_MAX_NAME_LEN];
    uint32_t version;
    kira_dxml_member_t members[KIRA_DXML_MAX_MEMBERS];
    size_t member_count;
    uint32_t method_count;
    uint32_t signal_count;
    uint32_t request_count;
    uint32_t event_count;
} kira_dxml_interface_t;

typedef struct {
    char protocol_name[KIRA_DXML_MAX_NAME_LEN];
    kira_dxml_interface_t interfaces[KIRA_DXML_MAX_INTERFACES];
    size_t interface_count;
    size_t comments_skipped;
    size_t pi_skipped;
} kira_dxml_doc_t;

typedef struct {
    kira_dxml_doc_t *doc;
    uint32_t state;
    uint32_t line;
    uint32_t col;
    size_t bytes_fed;

    /* Element nesting stack */
    char stack[KIRA_DXML_MAX_DEPTH][KIRA_DXML_MAX_TAG_LEN];
    size_t depth;

    /* Active container indices (-1 when outside) */
    int32_t cur_iface_idx;
    int32_t cur_member_idx;

    /* Current token buffers */
    char tag_name[KIRA_DXML_MAX_TAG_LEN];
    size_t tag_len;
    bool self_closing;

    char attr_name[KIRA_DXML_MAX_ATTR_NAME_LEN];
    size_t attr_name_len;
    char attr_val[KIRA_DXML_MAX_ATTR_VAL_LEN];
    size_t attr_val_len;
    char quote_char;

    /* Pending attributes for the tag currently being parsed */
    char pending_name[KIRA_DXML_MAX_NAME_LEN];
    char pending_type[KIRA_DXML_MAX_TYPE_LEN];
    char pending_dir[16];
    char pending_iface[KIRA_DXML_MAX_NAME_LEN];
    char pending_version[16];
    char pending_since[16];
    bool pending_allow_null;
    bool has_pending_dir;

    /* Comment / PI / DOCTYPE / CDATA / Entity sub-state */
    uint8_t dash_count;
    uint8_t cdata_match;
    uint8_t bracket_count;
    bool pi_seen_q;
    bool doctype_in_subset;
    char doctype_quote;
    bool in_entity;
    char entity_buf[12];
    size_t entity_len;

    kira_dxml_status_t status;
    char error_msg[KIRA_DXML_MAX_ERR_LEN];
} kira_dxml_parser_t;

/* Initialize streaming parser and reset target document. */
kira_dxml_status_t kira_dxml_parser_init(kira_dxml_parser_t *parser,
                                         kira_dxml_doc_t *doc);

/* Feed an arbitrary chunk of XML bytes into the streaming parser. */
kira_dxml_status_t kira_dxml_parser_feed(kira_dxml_parser_t *parser,
                                         const char *data,
                                         size_t len);

/* Finalize streaming parse and validate that all tags/comments are closed. */
kira_dxml_status_t kira_dxml_parser_finish(kira_dxml_parser_t *parser);

/* Convenience one-shot parser for a complete XML buffer. */
kira_dxml_status_t kira_dxml_parse(const char *xml,
                                   size_t len,
                                   kira_dxml_doc_t *doc);

/* Lookup an interface by exact name. Returns NULL if not found. */
const kira_dxml_interface_t *kira_dxml_find_interface(const kira_dxml_doc_t *doc,
                                                      const char *name);

/* Lookup a member (method/signal/request/event) by exact name. */
const kira_dxml_member_t *kira_dxml_find_member(const kira_dxml_interface_t *iface,
                                                const char *name);

/* Lookup a member by exact name and kind (useful when request & event share a name). */
const kira_dxml_member_t *kira_dxml_find_member_by_kind(const kira_dxml_interface_t *iface,
                                                        const char *name,
                                                        kira_dxml_member_kind_t kind);

/* Human-readable helpers. */
const char *kira_dxml_status_str(kira_dxml_status_t status);
const char *kira_dxml_member_kind_str(kira_dxml_member_kind_t kind);
const char *kira_dxml_parser_error(const kira_dxml_parser_t *parser);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DBUS_XML_H */
