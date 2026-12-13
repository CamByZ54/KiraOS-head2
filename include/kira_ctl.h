#ifndef KIRA_CTL_H
#define KIRA_CTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CTL_VERSION        "2.0.0"
#define KIRA_CTL_PROG_NAME      "kira-ctl"
#define KIRA_CTL_MAX_ARGS       32
#define KIRA_CTL_MAX_ARGC       128
#define KIRA_CTL_MAX_ARG_LEN    4096
#define KIRA_CTL_MAX_CMD_LEN    16384
#define KIRA_CTL_PROFILE_MAX    64
#define KIRA_CTL_TOKEN_MAX      64
#define KIRA_CTL_ERRMSG_MAX     160
#define KIRA_CTL_PROG_MAX       64

/* --------------------------------------------------------------------------
 * Error & Status Codes
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_CTL_OK                =  0,
    KIRA_CTL_ERR_INVALID       = -1,  /* NULL pointer or invalid API argument */
    KIRA_CTL_ERR_MISSING_CMD   = -2,  /* No subcommand provided */
    KIRA_CTL_ERR_UNKNOWN_CMD   = -3,  /* Unrecognized subcommand */
    KIRA_CTL_ERR_UNKNOWN_FLAG  = -4,  /* Unrecognized CLI flag */
    KIRA_CTL_ERR_MISSING_VALUE = -5,  /* Flag requires a value (e.g. --profile) */
    KIRA_CTL_ERR_INVALID_VALUE = -6,  /* Malformed flag value */
    KIRA_CTL_ERR_TOO_MANY_ARGS = -7,  /* Exceeded KIRA_CTL_MAX_ARGS */
    KIRA_CTL_ERR_OVERFLOW      = -8,  /* Output or field buffer too small */
    KIRA_CTL_ERR_NO_HANDLER    = -9   /* No router handler registered for subcommand */
} kira_ctl_err_t;

/* --------------------------------------------------------------------------
 * Subcommand Enumeration
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_CTL_CMD_NONE    = 0,
    KIRA_CTL_CMD_STATUS  = 1,
    KIRA_CTL_CMD_DOCTOR  = 2,
    KIRA_CTL_CMD_PKG     = 3,
    KIRA_CTL_CMD_SERVICE = 4,
    KIRA_CTL_CMD_OTA     = 5,
    KIRA_CTL_CMD_THEME   = 6,
    KIRA_CTL_CMD_AI      = 7,
    KIRA_CTL_CMD_COUNT   = 8
} kira_ctl_subcmd_t;

/* --------------------------------------------------------------------------
 * Flag Bitmask Constants
 * -------------------------------------------------------------------------- */

enum {
    KIRA_CTL_FLAG_NONE    = 0u,
    KIRA_CTL_FLAG_JSON    = (1u << 0),
    KIRA_CTL_FLAG_VERBOSE = (1u << 1),
    KIRA_CTL_FLAG_DRY_RUN = (1u << 2),
    KIRA_CTL_FLAG_PROFILE = (1u << 3),
    KIRA_CTL_FLAG_HELP    = (1u << 4),
    KIRA_CTL_FLAG_VERSION = (1u << 5)
};

/* --------------------------------------------------------------------------
 * Parsed Command Structure
 * -------------------------------------------------------------------------- */

typedef struct {
    char              prog_name[KIRA_CTL_PROG_MAX];
    kira_ctl_subcmd_t subcmd;
    uint32_t          flags;

    bool              json;
    bool              verbose;
    bool              dry_run;
    bool              help;
    bool              version;
    bool              has_profile;

    char              profile[KIRA_CTL_PROFILE_MAX];

    const char       *args[KIRA_CTL_MAX_ARGS];
    size_t            arg_count;

    kira_ctl_err_t    error_code;
    char              error_token[KIRA_CTL_TOKEN_MAX];
    char              error_msg[KIRA_CTL_ERRMSG_MAX];
} kira_ctl_cmd_t;

/* --------------------------------------------------------------------------
 * Command Router & Handler Dispatch
 * -------------------------------------------------------------------------- */

typedef int (*kira_ctl_handler_fn)(const kira_ctl_cmd_t *cmd, void *user_data);

typedef struct {
    kira_ctl_handler_fn handlers[KIRA_CTL_CMD_COUNT];
    void               *user_data[KIRA_CTL_CMD_COUNT];
    kira_ctl_handler_fn help_handler;
    void               *help_user_data;
    kira_ctl_handler_fn version_handler;
    void               *version_user_data;
} kira_ctl_router_t;

/* --------------------------------------------------------------------------
 * Parsing & Inspection API
 * -------------------------------------------------------------------------- */

/**
 * Zero-initialize a kira_ctl_cmd_t structure with default program name.
 */
void kira_ctl_cmd_init(kira_ctl_cmd_t *cmd);

/**
 * Parse argc/argv into a structured kira_ctl_cmd_t.
 * Supports flags before, between, or after the subcommand, `--` separator,
 * `--profile=<name>`, `--profile <name>`, `-p <name>`, `--json`/`-j`,
 * `--verbose`/`-v`, `--dry-run`/`-n`, `--help`/`-h`, `--version`/`-V`,
 * and `help [subcommand]`.
 *
 * Returns KIRA_CTL_OK on success or a negative kira_ctl_err_t code on error
 * (and records error_code, error_token, and error_msg inside *out).
 */
kira_ctl_err_t kira_ctl_parse(int argc, const char *const *argv, kira_ctl_cmd_t *out);

/**
 * Validate a populated kira_ctl_cmd_t (subcommand range, profile syntax, arg count,
 * length bounds, and absence of CRLF/control injection characters).
 */
kira_ctl_err_t kira_ctl_validate(const kira_ctl_cmd_t *cmd);

/**
 * Subcommand lookup and metadata helpers.
 */
kira_ctl_subcmd_t kira_ctl_subcommand_from_name(const char *name);
const char       *kira_ctl_subcommand_name(kira_ctl_subcmd_t subcmd);
const char       *kira_ctl_subcommand_desc(kira_ctl_subcmd_t subcmd);
const char       *kira_ctl_subcommand_usage(kira_ctl_subcmd_t subcmd);
const char       *kira_ctl_strerror(kira_ctl_err_t err);

/* --------------------------------------------------------------------------
 * Security Hardening Helpers (JSON Escaping, Request Validation, Safe Ints)
 * -------------------------------------------------------------------------- */

/**
 * Escape a length-bounded byte string according to RFC 8259 JSON string rules
 * (quotes, backslashes, standard escapes, U+0000..U+001F, and U+007F).
 * Writes the escaped content (without surrounding quotes) NUL-terminated into dst.
 * If out_len is non-NULL, stores the number of bytes written (or required on overflow).
 */
kira_ctl_err_t kira_ctl_json_escape(const char *src,
                                    size_t src_len,
                                    char *dst,
                                    size_t dst_size,
                                    size_t *out_len);

/**
 * Validate a raw length-bounded request/command buffer.
 * Enforces KIRA_CTL_MAX_CMD_LEN and rejects embedded NUL bytes, CR/LF,
 * and disallowed control characters.
 */
kira_ctl_err_t kira_ctl_validate_request(const char *data, size_t len);

/**
 * Strict base-10 signed 64-bit integer parser (strtoll + errno + range checks).
 * Rejects leading/trailing whitespace, trailing junk, overflow, and out-of-range values.
 */
kira_ctl_err_t kira_ctl_parse_int64(const char *str,
                                    int64_t min_val,
                                    int64_t max_val,
                                    int64_t *out);

/**
 * Strict base-10 unsigned 64-bit integer parser (strtoull + errno + range checks).
 * Rejects leading '-', leading/trailing whitespace, trailing junk, overflow,
 * and out-of-range values.
 */
kira_ctl_err_t kira_ctl_parse_uint64(const char *str,
                                     uint64_t min_val,
                                     uint64_t max_val,
                                     uint64_t *out);

/* --------------------------------------------------------------------------
 * Help, Version & JSON Formatting API
 * -------------------------------------------------------------------------- */

/**
 * Format global CLI help text into buf (up to buf_size bytes, NUL-terminated).
 * If out_len is non-NULL, stores the number of bytes written (or required on overflow).
 */
kira_ctl_err_t kira_ctl_format_help(const char *prog_name,
                                    char *buf,
                                    size_t buf_size,
                                    size_t *out_len);

/**
 * Format detailed help text for a specific subcommand.
 * If subcmd == KIRA_CTL_CMD_NONE, falls back to global help.
 */
kira_ctl_err_t kira_ctl_format_subcommand_help(const char *prog_name,
                                               kira_ctl_subcmd_t subcmd,
                                               char *buf,
                                               size_t buf_size,
                                               size_t *out_len);

/**
 * Format version banner string into buf.
 */
kira_ctl_err_t kira_ctl_format_version(const char *prog_name,
                                       char *buf,
                                       size_t buf_size,
                                       size_t *out_len);

/**
 * Serialize a parsed kira_ctl_cmd_t as a JSON object into buf.
 */
kira_ctl_err_t kira_ctl_format_json(const kira_ctl_cmd_t *cmd,
                                    char *buf,
                                    size_t buf_size,
                                    size_t *out_len);

/* --------------------------------------------------------------------------
 * Router Registration & Dispatch API
 * -------------------------------------------------------------------------- */

void           kira_ctl_router_init(kira_ctl_router_t *router);
kira_ctl_err_t kira_ctl_router_register(kira_ctl_router_t *router,
                                        kira_ctl_subcmd_t subcmd,
                                        kira_ctl_handler_fn handler,
                                        void *user_data);
kira_ctl_err_t kira_ctl_router_set_help_handler(kira_ctl_router_t *router,
                                                kira_ctl_handler_fn handler,
                                                void *user_data);
kira_ctl_err_t kira_ctl_router_set_version_handler(kira_ctl_router_t *router,
                                                   kira_ctl_handler_fn handler,
                                                   void *user_data);

/**
 * Dispatch an already-parsed command through the router.
 * Sets *handler_rc (if non-NULL) to the handler's return code.
 */
kira_ctl_err_t kira_ctl_router_dispatch(const kira_ctl_router_t *router,
                                        const kira_ctl_cmd_t *cmd,
                                        int *handler_rc);

/**
 * Convenience helper: parse argc/argv into *out_cmd and dispatch through router.
 */
kira_ctl_err_t kira_ctl_router_exec(const kira_ctl_router_t *router,
                                    int argc,
                                    const char *const *argv,
                                    kira_ctl_cmd_t *out_cmd,
                                    int *handler_rc);

/* --------------------------------------------------------------------------
 * KiraPrivacyTimeline (RFC-W23-T2 Y2: 256 KB Seqlocked Session Ring)
 * -------------------------------------------------------------------------- */

#define KIRA_PRIV_RING_SLOTS 4096U

typedef enum {
    KIRA_PRIV_SENSOR_MIC       = 1,
    KIRA_PRIV_SENSOR_CAM       = 2,
    KIRA_PRIV_SENSOR_CLIPBOARD = 3,
    KIRA_PRIV_SENSOR_PORTAL    = 4,
    KIRA_PRIV_SENSOR_EGRESS    = 5
} kira_priv_sensor_t;

typedef struct {
    uint32_t seq;
    uint32_t app_hash;
    uint64_t mono_ns;
    uint8_t  sensor;
    uint8_t  op;
    uint16_t port;
    uint32_t hits;
    char     etld1[40];
} kira_priv_slot_t;

#ifdef __cplusplus
static_assert(sizeof(kira_priv_slot_t) == 64, "kira_priv_slot_t must be 64 bytes");
#else
_Static_assert(sizeof(kira_priv_slot_t) == 64, "kira_priv_slot_t must be 64 bytes");
#endif

typedef struct {
    uint32_t         write_idx;
    uint32_t         total_events;
    kira_priv_slot_t slots[KIRA_PRIV_RING_SLOTS];
} kira_priv_ring_t;

/**
 * Zero-initialize a KiraPrivacyTimeline session ring.
 */
void kira_priv_ring_init(kira_priv_ring_t *r);

/**
 * Record a privacy sensor event into the seqlocked session ring.
 * Coalesces identical (app_hash, sensor, port, etld1) entries within 60 seconds
 * in-place (incrementing hits). Rejects invalid sensors or control characters
 * in etld1. Returns 0 (KIRA_CTL_OK) on success, or a negative kira_ctl_err_t.
 */
int kira_priv_ring_record(kira_priv_ring_t *r,
                          uint32_t app_hash,
                          uint64_t mono_ns,
                          kira_priv_sensor_t sensor,
                          uint8_t op,
                          uint16_t port,
                          const char *etld1);

/**
 * Securely zero the entire privacy timeline ring using volatile writes.
 */
void kira_priv_ring_wipe(kira_priv_ring_t *r);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CTL_H */
