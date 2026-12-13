#ifndef KIRA_SYSTEMD_UNIT_H
#define KIRA_SYSTEMD_UNIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.4.0 Zero-Systemd .service Unit File Parser & KiraInit Translator
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 *
 * Parses Linux systemd INI-style .service unit files ([Unit], [Service],
 * [Install]) and translates them into deterministic native kira-init service
 * descriptors with restart supervision policy, normalized dependency lists,
 * and hardened sandbox defaults so third-party Linux daemons run natively on
 * KiraOS without systemd.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity and buffer limits */
#define KIRA_SDUNIT_MAX_NAME_LEN      64U
#define KIRA_SDUNIT_MAX_DESC_LEN     256U
#define KIRA_SDUNIT_MAX_CMD_LEN      512U
#define KIRA_SDUNIT_MAX_PATH_LEN     256U
#define KIRA_SDUNIT_MAX_USER_LEN      64U
#define KIRA_SDUNIT_MAX_DEP_NAME      64U
#define KIRA_SDUNIT_MAX_DEPS          16U
#define KIRA_SDUNIT_MAX_ENV_KEY       64U
#define KIRA_SDUNIT_MAX_ENV_VAL      256U
#define KIRA_SDUNIT_MAX_ENVS          16U
#define KIRA_SDUNIT_MAX_WANTED_BY      8U

/* Status / error codes */
#define KIRA_SDUNIT_OK                 0
#define KIRA_SDUNIT_ERR_ARGS          -1
#define KIRA_SDUNIT_ERR_SYNTAX        -2
#define KIRA_SDUNIT_ERR_OVERFLOW      -3
#define KIRA_SDUNIT_ERR_INVALID_VALUE -4
#define KIRA_SDUNIT_ERR_MISSING_EXEC  -5
#define KIRA_SDUNIT_ERR_BUF_TOO_SMALL -6

/* [Service] Type= values */
typedef enum {
    KIRA_SDUNIT_TYPE_SIMPLE = 0,
    KIRA_SDUNIT_TYPE_ONESHOT,
    KIRA_SDUNIT_TYPE_FORKING,
    KIRA_SDUNIT_TYPE_NOTIFY
} kira_sdunit_type_t;

/* [Service] Restart= values */
typedef enum {
    KIRA_SDUNIT_RESTART_NO = 0,
    KIRA_SDUNIT_RESTART_ALWAYS,
    KIRA_SDUNIT_RESTART_ON_FAILURE
} kira_sdunit_restart_t;

/* [Service] Environment=KEY=VAL entry */
typedef struct {
    char key[KIRA_SDUNIT_MAX_ENV_KEY];
    char value[KIRA_SDUNIT_MAX_ENV_VAL];
} kira_sdunit_env_t;

/* Parsed .service unit representation */
typedef struct {
    /* [Unit] */
    char   description[KIRA_SDUNIT_MAX_DESC_LEN];
    char   after[KIRA_SDUNIT_MAX_DEPS][KIRA_SDUNIT_MAX_DEP_NAME];
    size_t after_count;
    char   requires[KIRA_SDUNIT_MAX_DEPS][KIRA_SDUNIT_MAX_DEP_NAME];
    size_t requires_count;
    char   wants[KIRA_SDUNIT_MAX_DEPS][KIRA_SDUNIT_MAX_DEP_NAME];
    size_t wants_count;

    /* [Service] */
    kira_sdunit_type_t    type;
    bool                  has_type;
    char                  exec_start[KIRA_SDUNIT_MAX_CMD_LEN];
    char                  exec_stop[KIRA_SDUNIT_MAX_CMD_LEN];
    kira_sdunit_restart_t restart;
    bool                  has_restart;
    char                  user[KIRA_SDUNIT_MAX_USER_LEN];
    char                  working_directory[KIRA_SDUNIT_MAX_PATH_LEN];
    kira_sdunit_env_t     envs[KIRA_SDUNIT_MAX_ENVS];
    size_t                env_count;

    /* [Install] */
    char   wanted_by[KIRA_SDUNIT_MAX_WANTED_BY][KIRA_SDUNIT_MAX_DEP_NAME];
    size_t wanted_by_count;

    /* Diagnostics */
    size_t   lines_parsed;
    size_t   comments_skipped;
    size_t   unknown_keys_ignored;
    uint32_t error_line;
} kira_sdunit_t;

/*
 * Initialize a unit structure to clean defaults
 * (Type=simple, Restart=no, empty lists and strings).
 */
void kira_sdunit_init(kira_sdunit_t *unit);

/*
 * Parse an INI-style systemd .service unit buffer into `out`.
 * Supports [Unit], [Service], [Install], '#' and ';' comments, CRLF/LF,
 * backslash line continuations, space-separated dependency lists, and
 * Environment=KEY=VAL (including quoted values and multiple pairs per line).
 *
 * Returns KIRA_SDUNIT_OK on success, or a negative KIRA_SDUNIT_ERR_* code
 * (with out->error_line set to the 1-based offending line on syntax/value errors).
 */
int kira_sdunit_parse(const char *text, size_t len, kira_sdunit_t *out);

/*
 * Return canonical string representations for unit Type and Restart enums.
 */
const char *kira_sdunit_type_str(kira_sdunit_type_t type);
const char *kira_sdunit_restart_str(kira_sdunit_restart_t restart);
const char *kira_sdunit_kirainit_restart_str(kira_sdunit_restart_t restart);

/*
 * Map a systemd target/service name (e.g. "network-online.target",
 * "multi-user.target", "dbus.service", "postgresql.service") to its native
 * KiraInit service/milestone name in `buf`. Returns `buf` on success or NULL
 * on invalid arguments.
 */
const char *kira_sdunit_normalize_target(const char *sd_name,
                                         char *buf,
                                         size_t buf_len);

/*
 * Translate a parsed systemd unit into a deterministic native kira-init
 * service descriptor configuration string written to `out_buf`.
 *
 * - `service_name`: logical service name (e.g. "nginx" or "redis-server").
 * - `out_len`: optional; receives byte length written (excluding NUL), or
 *   required byte length if KIRA_SDUNIT_ERR_BUF_TOO_SMALL is returned.
 *
 * Returns KIRA_SDUNIT_OK on success, KIRA_SDUNIT_ERR_MISSING_EXEC if
 * unit->exec_start is empty, KIRA_SDUNIT_ERR_BUF_TOO_SMALL if out_cap is too
 * small, or KIRA_SDUNIT_ERR_ARGS on invalid parameters.
 */
int kira_sdunit_to_kirainit_conf(const kira_sdunit_t *unit,
                                 const char *service_name,
                                 char *out_buf,
                                 size_t out_cap,
                                 size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SYSTEMD_UNIT_H */
