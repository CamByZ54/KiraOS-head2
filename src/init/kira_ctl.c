#include "kira_ctl.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Subcommand Metadata Table
 * -------------------------------------------------------------------------- */

typedef struct {
    kira_ctl_subcmd_t id;
    const char       *name;
    const char       *desc;
    const char       *usage;
} kira_ctl_subcmd_info_t;

static const kira_ctl_subcmd_info_t k_subcmds[KIRA_CTL_CMD_COUNT] = {
    {
        KIRA_CTL_CMD_NONE,
        "none",
        "No subcommand selected",
        "<subcommand> [flags] [args...]"
    },
    {
        KIRA_CTL_CMD_STATUS,
        "status",
        "Show KiraOS system, daemon, and hardware health summary",
        "status [component]"
    },
    {
        KIRA_CTL_CMD_DOCTOR,
        "doctor",
        "Run diagnostics and verify system integrity checks",
        "doctor [--fix | check-name]"
    },
    {
        KIRA_CTL_CMD_PKG,
        "pkg",
        "Manage packages, repositories, and transactional upgrades",
        "pkg <install|remove|update|search|list> [package...]"
    },
    {
        KIRA_CTL_CMD_SERVICE,
        "service",
        "Inspect and control KiraOS system services and daemons",
        "service <start|stop|restart|reload|status|list> [unit]"
    },
    {
        KIRA_CTL_CMD_OTA,
        "ota",
        "Manage A/B over-the-air updates, delta patches, and rollbacks",
        "ota <check|apply|rollback|status> [channel]"
    },
    {
        KIRA_CTL_CMD_THEME,
        "theme",
        "Configure compositor themes, color schemes, and display profiles",
        "theme <list|get|set|preview> [theme-name]"
    },
    {
        KIRA_CTL_CMD_AI,
        "ai",
        "Interact with local KiraOS AI runtime, models, and MCP agents",
        "ai <status|models|ask|run> [prompt-or-model...]"
    }
};

/* --------------------------------------------------------------------------
 * Internal String, Validation & Buffer Helpers
 * -------------------------------------------------------------------------- */

static size_t bounded_strlen(const char *s, size_t max_len) {
    size_t n = 0;
    if (!s) {
        return 0;
    }
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static bool has_forbidden_ctrl_bytes(const char *s, size_t len, bool allow_tab) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\0' || c == '\r' || c == '\n' || c == 0x7Fu) {
            return true;
        }
        if (c < 0x20u && !(allow_tab && c == '\t')) {
            return true;
        }
    }
    return false;
}

static kira_ctl_err_t validate_prog_name(const char *prog_name) {
    if (!prog_name || prog_name[0] == '\0') {
        return KIRA_CTL_OK;
    }
    size_t len = bounded_strlen(prog_name, KIRA_CTL_PROG_MAX);
    if (len >= KIRA_CTL_PROG_MAX) {
        return KIRA_CTL_ERR_OVERFLOW;
    }
    if (has_forbidden_ctrl_bytes(prog_name, len, false)) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    return KIRA_CTL_OK;
}

static void copy_str(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = bounded_strlen(src, dst_size - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static const char *extract_prog_basename(const char *argv0) {
    if (!argv0 || argv0[0] == '\0') {
        return KIRA_CTL_PROG_NAME;
    }
    const char *last_slash = strrchr(argv0, '/');
    const char *last_bslash = strrchr(argv0, '\\');
    const char *sep = last_slash;
    if (last_bslash && (!sep || last_bslash > sep)) {
        sep = last_bslash;
    }
    if (sep && sep[1] != '\0') {
        return sep + 1;
    }
    return argv0;
}

static void set_error(kira_ctl_cmd_t *cmd,
                      kira_ctl_err_t code,
                      const char *token,
                      const char *detail) {
    cmd->error_code = code;
    copy_str(cmd->error_token, sizeof(cmd->error_token), token ? token : "");
    if (detail && detail[0] != '\0') {
        copy_str(cmd->error_msg, sizeof(cmd->error_msg), detail);
    } else {
        copy_str(cmd->error_msg, sizeof(cmd->error_msg), kira_ctl_strerror(code));
    }
}

static void set_error_with_token(kira_ctl_cmd_t *cmd,
                                 kira_ctl_err_t code,
                                 const char *prefix,
                                 const char *token) {
    char msg[KIRA_CTL_ERRMSG_MAX];
    char tok_trunc[KIRA_CTL_TOKEN_MAX];

    copy_str(tok_trunc, sizeof(tok_trunc), token ? token : "");
    int n = snprintf(msg, sizeof(msg), "%s: '%s'", prefix, tok_trunc);
    if (n < 0) {
        copy_str(msg, sizeof(msg), prefix);
    }
    set_error(cmd, code, tok_trunc, msg);
}

static bool is_valid_profile_name(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    size_t len = bounded_strlen(name, KIRA_CTL_PROFILE_MAX);
    if (len >= KIRA_CTL_PROFILE_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!isalnum(c) && c != '-' && c != '_' && c != '.') {
            return false;
        }
    }
    return true;
}

static kira_ctl_err_t assign_profile(kira_ctl_cmd_t *cmd, const char *value) {
    if (!value || value[0] == '\0') {
        set_error(cmd,
                  KIRA_CTL_ERR_MISSING_VALUE,
                  "--profile",
                  "missing value for --profile");
        return KIRA_CTL_ERR_MISSING_VALUE;
    }
    size_t len = bounded_strlen(value, KIRA_CTL_PROFILE_MAX);
    if (len >= KIRA_CTL_PROFILE_MAX) {
        set_error_with_token(cmd,
                             KIRA_CTL_ERR_OVERFLOW,
                             "profile name exceeds maximum length",
                             value);
        return KIRA_CTL_ERR_OVERFLOW;
    }
    if (!is_valid_profile_name(value)) {
        set_error_with_token(cmd,
                             KIRA_CTL_ERR_INVALID_VALUE,
                             "invalid profile name",
                             value);
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    copy_str(cmd->profile, sizeof(cmd->profile), value);
    cmd->has_profile = true;
    cmd->flags |= KIRA_CTL_FLAG_PROFILE;
    return KIRA_CTL_OK;
}

/* Bounded append writer that tracks total required length even on overflow. */
typedef struct {
    char  *buf;
    size_t cap;
    size_t pos;
    bool   overflow;
} buf_writer_t;

static void bw_init(buf_writer_t *bw, char *buf, size_t cap) {
    bw->buf = buf;
    bw->cap = cap;
    bw->pos = 0;
    bw->overflow = false;
    if (buf && cap > 0) {
        buf[0] = '\0';
    }
}

static void bw_putc(buf_writer_t *bw, char c) {
    if (bw->buf && bw->cap > 0 && bw->pos + 1 < bw->cap) {
        bw->buf[bw->pos] = c;
        bw->buf[bw->pos + 1] = '\0';
    } else {
        bw->overflow = true;
    }
    bw->pos += 1;
}

static void bw_puts(buf_writer_t *bw, const char *s) {
    if (!s) {
        return;
    }
    while (*s != '\0') {
        bw_putc(bw, *s++);
    }
}

static void bw_printf(buf_writer_t *bw, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        bw->overflow = true;
        return;
    }
    size_t total = (size_t)n;
    size_t to_write = total;
    if (to_write >= sizeof(tmp)) {
        to_write = sizeof(tmp) - 1;
    }
    for (size_t i = 0; i < to_write; ++i) {
        bw_putc(bw, tmp[i]);
    }
    if (total > to_write) {
        bw->overflow = true;
        bw->pos += (total - to_write);
    }
}

static void bw_put_json_escaped_n(buf_writer_t *bw, const char *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    if (!s || len == 0) {
        return;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  bw_puts(bw, "\\\""); break;
            case '\\': bw_puts(bw, "\\\\"); break;
            case '\b': bw_puts(bw, "\\b");  break;
            case '\f': bw_puts(bw, "\\f");  break;
            case '\n': bw_puts(bw, "\\n");  break;
            case '\r': bw_puts(bw, "\\r");  break;
            case '\t': bw_puts(bw, "\\t");  break;
            default:
                if (c < 0x20u || c == 0x7Fu) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = hex[(c >> 4) & 0x0Fu];
                    esc[5] = hex[c & 0x0Fu];
                    for (size_t k = 0; k < sizeof(esc); ++k) {
                        bw_putc(bw, esc[k]);
                    }
                } else {
                    bw_putc(bw, (char)c);
                }
                break;
        }
    }
}

static void bw_put_json_str_n(buf_writer_t *bw, const char *s, size_t len) {
    bw_putc(bw, '"');
    bw_put_json_escaped_n(bw, s, len);
    bw_putc(bw, '"');
}

/* --------------------------------------------------------------------------
 * Security Hardening Helpers
 * -------------------------------------------------------------------------- */

kira_ctl_err_t kira_ctl_json_escape(const char *src,
                                    size_t src_len,
                                    char *dst,
                                    size_t dst_size,
                                    size_t *out_len) {
    if (!dst || dst_size == 0) {
        return KIRA_CTL_ERR_INVALID;
    }
    dst[0] = '\0';
    if (!src && src_len > 0) {
        return KIRA_CTL_ERR_INVALID;
    }
    if (src_len > KIRA_CTL_MAX_CMD_LEN) {
        return KIRA_CTL_ERR_OVERFLOW;
    }

    buf_writer_t bw;
    bw_init(&bw, dst, dst_size);
    bw_put_json_escaped_n(&bw, src, src_len);

    if (out_len) {
        *out_len = bw.pos;
    }
    return bw.overflow ? KIRA_CTL_ERR_OVERFLOW : KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_validate_request(const char *data, size_t len) {
    if (!data) {
        return KIRA_CTL_ERR_INVALID;
    }
    if (len == 0) {
        return KIRA_CTL_ERR_MISSING_CMD;
    }
    if (len > KIRA_CTL_MAX_CMD_LEN) {
        return KIRA_CTL_ERR_OVERFLOW;
    }
    if (has_forbidden_ctrl_bytes(data, len, true)) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    return KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_parse_int64(const char *str,
                                    int64_t min_val,
                                    int64_t max_val,
                                    int64_t *out) {
    if (!str || !out || min_val > max_val) {
        return KIRA_CTL_ERR_INVALID;
    }
    size_t len = bounded_strlen(str, 65);
    if (len == 0) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    if (len > 64) {
        return KIRA_CTL_ERR_OVERFLOW;
    }

    unsigned char first = (unsigned char)str[0];
    if (!(isdigit(first) || ((first == '+' || first == '-') && isdigit((unsigned char)str[1])))) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }

    errno = 0;
    char *end = NULL;
    long long val = strtoll(str, &end, 10);
    if (errno == ERANGE) {
        return KIRA_CTL_ERR_OVERFLOW;
    }
    if (!end || end == str || *end != '\0') {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    if (val < (long long)min_val || val > (long long)max_val) {
        return KIRA_CTL_ERR_OVERFLOW;
    }

    *out = (int64_t)val;
    return KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_parse_uint64(const char *str,
                                     uint64_t min_val,
                                     uint64_t max_val,
                                     uint64_t *out) {
    if (!str || !out || min_val > max_val) {
        return KIRA_CTL_ERR_INVALID;
    }
    size_t len = bounded_strlen(str, 65);
    if (len == 0) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    if (len > 64) {
        return KIRA_CTL_ERR_OVERFLOW;
    }

    unsigned char first = (unsigned char)str[0];
    if (!(isdigit(first) || (first == '+' && isdigit((unsigned char)str[1])))) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }

    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(str, &end, 10);
    if (errno == ERANGE) {
        return KIRA_CTL_ERR_OVERFLOW;
    }
    if (!end || end == str || *end != '\0') {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    if (val < (unsigned long long)min_val || val > (unsigned long long)max_val) {
        return KIRA_CTL_ERR_OVERFLOW;
    }

    *out = (uint64_t)val;
    return KIRA_CTL_OK;
}

/* --------------------------------------------------------------------------
 * Public Lookup & Metadata Helpers
 * -------------------------------------------------------------------------- */

void kira_ctl_cmd_init(kira_ctl_cmd_t *cmd) {
    if (!cmd) {
        return;
    }
    memset(cmd, 0, sizeof(*cmd));
    copy_str(cmd->prog_name, sizeof(cmd->prog_name), KIRA_CTL_PROG_NAME);
    cmd->subcmd = KIRA_CTL_CMD_NONE;
    cmd->error_code = KIRA_CTL_OK;
}

kira_ctl_subcmd_t kira_ctl_subcommand_from_name(const char *name) {
    if (!name || name[0] == '\0') {
        return KIRA_CTL_CMD_NONE;
    }
    for (int i = 1; i < (int)KIRA_CTL_CMD_COUNT; ++i) {
        if (strcmp(name, k_subcmds[i].name) == 0) {
            return k_subcmds[i].id;
        }
    }
    return KIRA_CTL_CMD_NONE;
}

const char *kira_ctl_subcommand_name(kira_ctl_subcmd_t subcmd) {
    if ((int)subcmd < 0 || (int)subcmd >= (int)KIRA_CTL_CMD_COUNT) {
        return "unknown";
    }
    return k_subcmds[subcmd].name;
}

const char *kira_ctl_subcommand_desc(kira_ctl_subcmd_t subcmd) {
    if ((int)subcmd < 0 || (int)subcmd >= (int)KIRA_CTL_CMD_COUNT) {
        return "Unknown subcommand";
    }
    return k_subcmds[subcmd].desc;
}

const char *kira_ctl_subcommand_usage(kira_ctl_subcmd_t subcmd) {
    if ((int)subcmd < 0 || (int)subcmd >= (int)KIRA_CTL_CMD_COUNT) {
        return "";
    }
    return k_subcmds[subcmd].usage;
}

const char *kira_ctl_strerror(kira_ctl_err_t err) {
    switch (err) {
        case KIRA_CTL_OK:                return "ok";
        case KIRA_CTL_ERR_INVALID:       return "invalid argument";
        case KIRA_CTL_ERR_MISSING_CMD:   return "missing subcommand";
        case KIRA_CTL_ERR_UNKNOWN_CMD:   return "unknown subcommand";
        case KIRA_CTL_ERR_UNKNOWN_FLAG:  return "unknown flag";
        case KIRA_CTL_ERR_MISSING_VALUE: return "missing flag value";
        case KIRA_CTL_ERR_INVALID_VALUE: return "invalid flag value";
        case KIRA_CTL_ERR_TOO_MANY_ARGS: return "too many positional arguments";
        case KIRA_CTL_ERR_OVERFLOW:      return "buffer overflow";
        case KIRA_CTL_ERR_NO_HANDLER:    return "no handler registered for subcommand";
        default:                         return "unknown error";
    }
}

/* --------------------------------------------------------------------------
 * Core CLI Argument Parser
 * -------------------------------------------------------------------------- */

static kira_ctl_err_t parse_short_flags(kira_ctl_cmd_t *out,
                                        const char *arg,
                                        int *index,
                                        int argc,
                                        const char *const *argv) {
    /* arg starts with '-' and arg[1] != '\0' and arg[1] != '-' */
    for (size_t j = 1; arg[j] != '\0'; ++j) {
        char c = arg[j];
        switch (c) {
            case 'j':
                out->json = true;
                out->flags |= KIRA_CTL_FLAG_JSON;
                break;
            case 'v':
                out->verbose = true;
                out->flags |= KIRA_CTL_FLAG_VERBOSE;
                break;
            case 'n':
                out->dry_run = true;
                out->flags |= KIRA_CTL_FLAG_DRY_RUN;
                break;
            case 'h':
                out->help = true;
                out->flags |= KIRA_CTL_FLAG_HELP;
                break;
            case 'V':
                out->version = true;
                out->flags |= KIRA_CTL_FLAG_VERSION;
                break;
            case 'p': {
                const char *val = NULL;
                if (arg[j + 1] == '=') {
                    val = &arg[j + 2];
                } else if (arg[j + 1] != '\0') {
                    val = &arg[j + 1];
                } else {
                    if (*index + 1 >= argc || !argv[*index + 1]) {
                        set_error(out,
                                  KIRA_CTL_ERR_MISSING_VALUE,
                                  "-p",
                                  "missing value for -p");
                        return KIRA_CTL_ERR_MISSING_VALUE;
                    }
                    *index += 1;
                    val = argv[*index];
                }
                return assign_profile(out, val);
            }
            default: {
                char flag_tok[3];
                flag_tok[0] = '-';
                flag_tok[1] = c;
                flag_tok[2] = '\0';
                set_error_with_token(out,
                                     KIRA_CTL_ERR_UNKNOWN_FLAG,
                                     "unknown flag",
                                     flag_tok);
                return KIRA_CTL_ERR_UNKNOWN_FLAG;
            }
        }
    }
    return KIRA_CTL_OK;
}

static kira_ctl_err_t parse_long_flag(kira_ctl_cmd_t *out,
                                      const char *arg,
                                      int *index,
                                      int argc,
                                      const char *const *argv) {
    if (strcmp(arg, "--json") == 0) {
        out->json = true;
        out->flags |= KIRA_CTL_FLAG_JSON;
        return KIRA_CTL_OK;
    }
    if (strcmp(arg, "--verbose") == 0) {
        out->verbose = true;
        out->flags |= KIRA_CTL_FLAG_VERBOSE;
        return KIRA_CTL_OK;
    }
    if (strcmp(arg, "--dry-run") == 0) {
        out->dry_run = true;
        out->flags |= KIRA_CTL_FLAG_DRY_RUN;
        return KIRA_CTL_OK;
    }
    if (strcmp(arg, "--help") == 0) {
        out->help = true;
        out->flags |= KIRA_CTL_FLAG_HELP;
        return KIRA_CTL_OK;
    }
    if (strcmp(arg, "--version") == 0) {
        out->version = true;
        out->flags |= KIRA_CTL_FLAG_VERSION;
        return KIRA_CTL_OK;
    }
    if (strncmp(arg, "--profile=", 10) == 0) {
        return assign_profile(out, arg + 10);
    }
    if (strcmp(arg, "--profile") == 0) {
        if (*index + 1 >= argc || !argv[*index + 1]) {
            set_error(out,
                      KIRA_CTL_ERR_MISSING_VALUE,
                      "--profile",
                      "missing value for --profile");
            return KIRA_CTL_ERR_MISSING_VALUE;
        }
        *index += 1;
        return assign_profile(out, argv[*index]);
    }

    set_error_with_token(out, KIRA_CTL_ERR_UNKNOWN_FLAG, "unknown flag", arg);
    return KIRA_CTL_ERR_UNKNOWN_FLAG;
}

kira_ctl_err_t kira_ctl_parse(int argc, const char *const *argv, kira_ctl_cmd_t *out) {
    if (!out) {
        return KIRA_CTL_ERR_INVALID;
    }
    kira_ctl_cmd_init(out);

    if (argc <= 0 || !argv) {
        set_error(out,
                  KIRA_CTL_ERR_INVALID,
                  "",
                  "argc must be >= 1 and argv must be non-NULL");
        return KIRA_CTL_ERR_INVALID;
    }
    if (argc > KIRA_CTL_MAX_ARGC) {
        set_error(out,
                  KIRA_CTL_ERR_TOO_MANY_ARGS,
                  "",
                  "argc exceeds KIRA_CTL_MAX_ARGC");
        return KIRA_CTL_ERR_TOO_MANY_ARGS;
    }

    size_t total_cmd_len = 0;

    if (argv[0] && argv[0][0] != '\0') {
        size_t a0_len = bounded_strlen(argv[0], KIRA_CTL_MAX_ARG_LEN + 1);
        if (a0_len > KIRA_CTL_MAX_ARG_LEN) {
            set_error(out,
                      KIRA_CTL_ERR_OVERFLOW,
                      "",
                      "argv[0] exceeds KIRA_CTL_MAX_ARG_LEN");
            return KIRA_CTL_ERR_OVERFLOW;
        }
        if (has_forbidden_ctrl_bytes(argv[0], a0_len, false)) {
            set_error(out,
                      KIRA_CTL_ERR_INVALID_VALUE,
                      "",
                      "argv[0] contains forbidden control or CRLF characters");
            return KIRA_CTL_ERR_INVALID_VALUE;
        }
        total_cmd_len += a0_len;
        copy_str(out->prog_name,
                 sizeof(out->prog_name),
                 extract_prog_basename(argv[0]));
    }

    /* Pre-validate all argv entries for length bounds and CRLF/control injection. */
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!arg) {
            set_error(out,
                      KIRA_CTL_ERR_INVALID,
                      "",
                      "argv contains NULL entry");
            return KIRA_CTL_ERR_INVALID;
        }
        size_t alen = bounded_strlen(arg, KIRA_CTL_MAX_ARG_LEN + 1);
        if (alen > KIRA_CTL_MAX_ARG_LEN) {
            set_error_with_token(out,
                                 KIRA_CTL_ERR_OVERFLOW,
                                 "argument exceeds maximum length",
                                 arg);
            return KIRA_CTL_ERR_OVERFLOW;
        }
        if (total_cmd_len + alen > KIRA_CTL_MAX_CMD_LEN) {
            set_error_with_token(out,
                                 KIRA_CTL_ERR_OVERFLOW,
                                 "total command length exceeds limit",
                                 arg);
            return KIRA_CTL_ERR_OVERFLOW;
        }
        total_cmd_len += alen;
        if (has_forbidden_ctrl_bytes(arg, alen, true)) {
            set_error_with_token(out,
                                 KIRA_CTL_ERR_INVALID_VALUE,
                                 "argument contains forbidden control or CRLF characters",
                                 arg);
            return KIRA_CTL_ERR_INVALID_VALUE;
        }
    }

    bool end_of_opts = false;
    bool help_subcmd_seen = false;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];

        if (!end_of_opts && strcmp(arg, "--") == 0) {
            end_of_opts = true;
            continue;
        }

        if (!end_of_opts && arg[0] == '-' && arg[1] != '\0') {
            kira_ctl_err_t ferr;
            if (arg[1] == '-') {
                ferr = parse_long_flag(out, arg, &i, argc, argv);
            } else {
                ferr = parse_short_flags(out, arg, &i, argc, argv);
            }
            if (ferr != KIRA_CTL_OK) {
                return ferr;
            }
            continue;
        }

        /* Positional token: subcommand or subcommand argument */
        if (out->subcmd == KIRA_CTL_CMD_NONE) {
            if (!help_subcmd_seen && strcmp(arg, "help") == 0) {
                help_subcmd_seen = true;
                out->help = true;
                out->flags |= KIRA_CTL_FLAG_HELP;
                continue;
            }

            kira_ctl_subcmd_t sc = kira_ctl_subcommand_from_name(arg);
            if (sc == KIRA_CTL_CMD_NONE) {
                set_error_with_token(out,
                                     KIRA_CTL_ERR_UNKNOWN_CMD,
                                     "unknown subcommand",
                                     arg);
                return KIRA_CTL_ERR_UNKNOWN_CMD;
            }
            out->subcmd = sc;
        } else {
            if (out->arg_count >= KIRA_CTL_MAX_ARGS) {
                set_error_with_token(out,
                                     KIRA_CTL_ERR_TOO_MANY_ARGS,
                                     "too many arguments near",
                                     arg);
                return KIRA_CTL_ERR_TOO_MANY_ARGS;
            }
            out->args[out->arg_count++] = arg;
        }
    }

    if (out->subcmd == KIRA_CTL_CMD_NONE && !out->help && !out->version) {
        set_error(out,
                  KIRA_CTL_ERR_MISSING_CMD,
                  "",
                  "no subcommand specified (run with --help for usage)");
        return KIRA_CTL_ERR_MISSING_CMD;
    }

    return KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_validate(const kira_ctl_cmd_t *cmd) {
    if (!cmd) {
        return KIRA_CTL_ERR_INVALID;
    }
    size_t prog_len = bounded_strlen(cmd->prog_name, sizeof(cmd->prog_name));
    if (prog_len >= sizeof(cmd->prog_name)) {
        return KIRA_CTL_ERR_OVERFLOW;
    }
    if (has_forbidden_ctrl_bytes(cmd->prog_name, prog_len, false)) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    if ((int)cmd->subcmd < 0 || (int)cmd->subcmd >= (int)KIRA_CTL_CMD_COUNT) {
        return KIRA_CTL_ERR_UNKNOWN_CMD;
    }
    if (cmd->arg_count > KIRA_CTL_MAX_ARGS) {
        return KIRA_CTL_ERR_TOO_MANY_ARGS;
    }
    if (cmd->has_profile && !is_valid_profile_name(cmd->profile)) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }
    size_t total_len = prog_len;
    for (size_t i = 0; i < cmd->arg_count; ++i) {
        if (!cmd->args[i]) {
            return KIRA_CTL_ERR_INVALID;
        }
        size_t alen = bounded_strlen(cmd->args[i], KIRA_CTL_MAX_ARG_LEN + 1);
        if (alen > KIRA_CTL_MAX_ARG_LEN || total_len + alen > KIRA_CTL_MAX_CMD_LEN) {
            return KIRA_CTL_ERR_OVERFLOW;
        }
        if (has_forbidden_ctrl_bytes(cmd->args[i], alen, true)) {
            return KIRA_CTL_ERR_INVALID_VALUE;
        }
        total_len += alen;
    }
    if (cmd->subcmd == KIRA_CTL_CMD_NONE && !cmd->help && !cmd->version) {
        return KIRA_CTL_ERR_MISSING_CMD;
    }
    return KIRA_CTL_OK;
}

/* --------------------------------------------------------------------------
 * Help, Version & JSON Formatters
 * -------------------------------------------------------------------------- */

kira_ctl_err_t kira_ctl_format_version(const char *prog_name,
                                       char *buf,
                                       size_t buf_size,
                                       size_t *out_len) {
    if (!buf || buf_size == 0) {
        return KIRA_CTL_ERR_INVALID;
    }
    kira_ctl_err_t perr = validate_prog_name(prog_name);
    if (perr != KIRA_CTL_OK) {
        buf[0] = '\0';
        return perr;
    }
    const char *prog = (prog_name && prog_name[0] != '\0') ? prog_name : KIRA_CTL_PROG_NAME;
    buf_writer_t bw;
    bw_init(&bw, buf, buf_size);

    bw_printf(&bw, "%s %s (KiraOS v%s Unified Control CLI)\n",
              prog, KIRA_CTL_VERSION, KIRA_CTL_VERSION);

    if (out_len) {
        *out_len = bw.pos;
    }
    return bw.overflow ? KIRA_CTL_ERR_OVERFLOW : KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_format_help(const char *prog_name,
                                    char *buf,
                                    size_t buf_size,
                                    size_t *out_len) {
    if (!buf || buf_size == 0) {
        return KIRA_CTL_ERR_INVALID;
    }
    kira_ctl_err_t perr = validate_prog_name(prog_name);
    if (perr != KIRA_CTL_OK) {
        buf[0] = '\0';
        return perr;
    }
    const char *prog = (prog_name && prog_name[0] != '\0') ? prog_name : KIRA_CTL_PROG_NAME;
    buf_writer_t bw;
    bw_init(&bw, buf, buf_size);

    bw_printf(&bw, "KiraOS v%s Unified CLI (%s)\n\n", KIRA_CTL_VERSION, prog);
    bw_printf(&bw, "Usage:\n  %s [flags] <subcommand> [args...]\n\n", prog);
    bw_puts(&bw, "Subcommands:\n");
    for (int i = 1; i < (int)KIRA_CTL_CMD_COUNT; ++i) {
        bw_printf(&bw, "  %-10s %s\n", k_subcmds[i].name, k_subcmds[i].desc);
    }
    bw_puts(&bw, "  help       Show global or per-subcommand help text\n\n");
    bw_puts(&bw, "Global Flags:\n");
    bw_puts(&bw, "  -j, --json             Emit machine-readable JSON output\n");
    bw_puts(&bw, "  -v, --verbose          Enable verbose diagnostic logging\n");
    bw_puts(&bw, "  -n, --dry-run          Preview actions without mutating system state\n");
    bw_puts(&bw, "  -p, --profile=<name>   Select configuration profile (e.g. default, gaming, dev)\n");
    bw_puts(&bw, "  -h, --help             Display this help message\n");
    bw_puts(&bw, "  -V, --version          Display version information\n");

    if (out_len) {
        *out_len = bw.pos;
    }
    return bw.overflow ? KIRA_CTL_ERR_OVERFLOW : KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_format_subcommand_help(const char *prog_name,
                                               kira_ctl_subcmd_t subcmd,
                                               char *buf,
                                               size_t buf_size,
                                               size_t *out_len) {
    if (!buf || buf_size == 0) {
        return KIRA_CTL_ERR_INVALID;
    }
    kira_ctl_err_t perr = validate_prog_name(prog_name);
    if (perr != KIRA_CTL_OK) {
        buf[0] = '\0';
        return perr;
    }
    if (subcmd == KIRA_CTL_CMD_NONE) {
        return kira_ctl_format_help(prog_name, buf, buf_size, out_len);
    }
    if ((int)subcmd < 0 || (int)subcmd >= (int)KIRA_CTL_CMD_COUNT) {
        return KIRA_CTL_ERR_UNKNOWN_CMD;
    }

    const char *prog = (prog_name && prog_name[0] != '\0') ? prog_name : KIRA_CTL_PROG_NAME;
    const kira_ctl_subcmd_info_t *info = &k_subcmds[subcmd];
    buf_writer_t bw;
    bw_init(&bw, buf, buf_size);

    bw_printf(&bw, "%s %s - %s\n\n", prog, info->name, info->desc);
    bw_printf(&bw, "Usage:\n  %s [flags] %s\n\n", prog, info->usage);
    bw_puts(&bw, "Supported Flags:\n");
    bw_puts(&bw, "  -j, --json             Emit JSON output\n");
    bw_puts(&bw, "  -v, --verbose          Enable verbose output\n");
    bw_puts(&bw, "  -n, --dry-run          Simulate without making changes\n");
    bw_puts(&bw, "  -p, --profile=<name>   Target configuration profile\n");
    bw_puts(&bw, "  -h, --help             Show help for this subcommand\n");

    if (out_len) {
        *out_len = bw.pos;
    }
    return bw.overflow ? KIRA_CTL_ERR_OVERFLOW : KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_format_json(const kira_ctl_cmd_t *cmd,
                                    char *buf,
                                    size_t buf_size,
                                    size_t *out_len) {
    if (!cmd || !buf || buf_size == 0) {
        return KIRA_CTL_ERR_INVALID;
    }
    if (cmd->arg_count > KIRA_CTL_MAX_ARGS) {
        buf[0] = '\0';
        return KIRA_CTL_ERR_TOO_MANY_ARGS;
    }

    buf_writer_t bw;
    bw_init(&bw, buf, buf_size);

    const char *sub_name = kira_ctl_subcommand_name(cmd->subcmd);
    size_t prog_len = bounded_strlen(cmd->prog_name, sizeof(cmd->prog_name));

    bw_puts(&bw, "{\"version\":");
    bw_put_json_str_n(&bw, KIRA_CTL_VERSION, strlen(KIRA_CTL_VERSION));
    bw_puts(&bw, ",\"prog\":");
    bw_put_json_str_n(&bw, cmd->prog_name, prog_len);
    bw_puts(&bw, ",\"subcommand\":");
    bw_put_json_str_n(&bw, sub_name, strlen(sub_name));
    bw_printf(&bw, ",\"flags\":{\"json\":%s,\"verbose\":%s,\"dry_run\":%s,\"help\":%s,\"version\":%s}",
              cmd->json ? "true" : "false",
              cmd->verbose ? "true" : "false",
              cmd->dry_run ? "true" : "false",
              cmd->help ? "true" : "false",
              cmd->version ? "true" : "false");
    bw_puts(&bw, ",\"profile\":");
    if (cmd->has_profile) {
        size_t prof_len = bounded_strlen(cmd->profile, sizeof(cmd->profile));
        bw_put_json_str_n(&bw, cmd->profile, prof_len);
    } else {
        bw_puts(&bw, "null");
    }
    bw_puts(&bw, ",\"args\":[");
    for (size_t i = 0; i < cmd->arg_count; ++i) {
        if (i > 0) {
            bw_putc(&bw, ',');
        }
        if (!cmd->args[i]) {
            bw_puts(&bw, "null");
        } else {
            size_t alen = bounded_strlen(cmd->args[i], KIRA_CTL_MAX_ARG_LEN + 1);
            if (alen > KIRA_CTL_MAX_ARG_LEN) {
                buf[0] = '\0';
                return KIRA_CTL_ERR_OVERFLOW;
            }
            bw_put_json_str_n(&bw, cmd->args[i], alen);
        }
    }
    bw_puts(&bw, "]}");

    if (out_len) {
        *out_len = bw.pos;
    }
    return bw.overflow ? KIRA_CTL_ERR_OVERFLOW : KIRA_CTL_OK;
}

/* --------------------------------------------------------------------------
 * Router Registration & Dispatch
 * -------------------------------------------------------------------------- */

void kira_ctl_router_init(kira_ctl_router_t *router) {
    if (!router) {
        return;
    }
    memset(router, 0, sizeof(*router));
}

kira_ctl_err_t kira_ctl_router_register(kira_ctl_router_t *router,
                                        kira_ctl_subcmd_t subcmd,
                                        kira_ctl_handler_fn handler,
                                        void *user_data) {
    if (!router || !handler) {
        return KIRA_CTL_ERR_INVALID;
    }
    if ((int)subcmd <= (int)KIRA_CTL_CMD_NONE || (int)subcmd >= (int)KIRA_CTL_CMD_COUNT) {
        return KIRA_CTL_ERR_UNKNOWN_CMD;
    }
    router->handlers[subcmd] = handler;
    router->user_data[subcmd] = user_data;
    return KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_router_set_help_handler(kira_ctl_router_t *router,
                                                kira_ctl_handler_fn handler,
                                                void *user_data) {
    if (!router) {
        return KIRA_CTL_ERR_INVALID;
    }
    router->help_handler = handler;
    router->help_user_data = user_data;
    return KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_router_set_version_handler(kira_ctl_router_t *router,
                                                   kira_ctl_handler_fn handler,
                                                   void *user_data) {
    if (!router) {
        return KIRA_CTL_ERR_INVALID;
    }
    router->version_handler = handler;
    router->version_user_data = user_data;
    return KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_router_dispatch(const kira_ctl_router_t *router,
                                        const kira_ctl_cmd_t *cmd,
                                        int *handler_rc) {
    if (!router || !cmd) {
        return KIRA_CTL_ERR_INVALID;
    }

    kira_ctl_err_t verr = kira_ctl_validate(cmd);
    if (verr != KIRA_CTL_OK) {
        return verr;
    }

    if (cmd->help) {
        if (router->help_handler) {
            int rc = router->help_handler(cmd, router->help_user_data);
            if (handler_rc) {
                *handler_rc = rc;
            }
            return KIRA_CTL_OK;
        }
        if (handler_rc) {
            *handler_rc = 0;
        }
        return KIRA_CTL_OK;
    }

    if (cmd->version) {
        if (router->version_handler) {
            int rc = router->version_handler(cmd, router->version_user_data);
            if (handler_rc) {
                *handler_rc = rc;
            }
            return KIRA_CTL_OK;
        }
        if (handler_rc) {
            *handler_rc = 0;
        }
        return KIRA_CTL_OK;
    }

    kira_ctl_handler_fn fn = router->handlers[cmd->subcmd];
    if (!fn) {
        return KIRA_CTL_ERR_NO_HANDLER;
    }

    int rc = fn(cmd, router->user_data[cmd->subcmd]);
    if (handler_rc) {
        *handler_rc = rc;
    }
    return KIRA_CTL_OK;
}

kira_ctl_err_t kira_ctl_router_exec(const kira_ctl_router_t *router,
                                    int argc,
                                    const char *const *argv,
                                    kira_ctl_cmd_t *out_cmd,
                                    int *handler_rc) {
    if (!router) {
        return KIRA_CTL_ERR_INVALID;
    }
    kira_ctl_cmd_t local_cmd;
    kira_ctl_cmd_t *cmd_ptr = out_cmd ? out_cmd : &local_cmd;

    kira_ctl_err_t perr = kira_ctl_parse(argc, argv, cmd_ptr);
    if (perr != KIRA_CTL_OK) {
        return perr;
    }

    return kira_ctl_router_dispatch(router, cmd_ptr, handler_rc);
}

/* --------------------------------------------------------------------------
 * KiraPrivacyTimeline (RFC-W23-T2 Y2: 256 KB Seqlocked Session Ring)
 * -------------------------------------------------------------------------- */

#define KIRA_PRIV_COALESCE_WINDOW_NS (60ULL * 1000000000ULL)

static bool priv_sensor_valid(kira_priv_sensor_t sensor) {
    return (sensor == KIRA_PRIV_SENSOR_MIC ||
            sensor == KIRA_PRIV_SENSOR_CAM ||
            sensor == KIRA_PRIV_SENSOR_CLIPBOARD ||
            sensor == KIRA_PRIV_SENSOR_PORTAL ||
            sensor == KIRA_PRIV_SENSOR_EGRESS);
}

void kira_priv_ring_init(kira_priv_ring_t *r) {
    if (!r) {
        return;
    }
    memset(r, 0, sizeof(*r));
}

int kira_priv_ring_record(kira_priv_ring_t *r,
                          uint32_t app_hash,
                          uint64_t mono_ns,
                          kira_priv_sensor_t sensor,
                          uint8_t op,
                          uint16_t port,
                          const char *etld1) {
    if (!r) {
        return KIRA_CTL_ERR_INVALID;
    }
    if (!priv_sensor_valid(sensor)) {
        return KIRA_CTL_ERR_INVALID_VALUE;
    }

    char clean_etld1[40];
    memset(clean_etld1, 0, sizeof(clean_etld1));

    if (etld1) {
        size_t len = 0;
        while (len < sizeof(clean_etld1) && etld1[len] != '\0') {
            unsigned char ch = (unsigned char)etld1[len];
            if (ch < 0x20u || ch == 0x7Fu) {
                return KIRA_CTL_ERR_INVALID_VALUE;
            }
            len++;
        }
        if (len >= sizeof(clean_etld1)) {
            return KIRA_CTL_ERR_OVERFLOW;
        }
        memcpy(clean_etld1, etld1, len);
        clean_etld1[len] = '\0';
    }

    /* Search backwards from most recently written slot for an identical
     * (app_hash, sensor, port, etld1) entry within the 60s coalescing window. */
    uint32_t start = r->write_idx % KIRA_PRIV_RING_SLOTS;
    for (uint32_t step = 1; step <= KIRA_PRIV_RING_SLOTS; ++step) {
        uint32_t idx = (start + KIRA_PRIV_RING_SLOTS - step) % KIRA_PRIV_RING_SLOTS;
        kira_priv_slot_t *slot = &r->slots[idx];

        if (slot->seq == 0U || slot->hits == 0U) {
            break;
        }
        if (mono_ns >= slot->mono_ns &&
            (mono_ns - slot->mono_ns) <= KIRA_PRIV_COALESCE_WINDOW_NS) {
            if (slot->app_hash == app_hash &&
                slot->sensor == (uint8_t)sensor &&
                slot->port == port &&
                strcmp(slot->etld1, clean_etld1) == 0) {
                /* Seqlock write begin (odd) */
                slot->seq += 1U;
                atomic_thread_fence(memory_order_release);

                if (slot->hits < UINT32_MAX) {
                    slot->hits += 1U;
                }
                slot->op = op;

                /* Seqlock write end (even) */
                atomic_thread_fence(memory_order_release);
                slot->seq += 1U;

                r->total_events += 1U;
                return KIRA_CTL_OK;
            }
        }
    }

    /* Allocate next ring slot and populate under seqlock. */
    kira_priv_slot_t *dst = &r->slots[start];
    dst->seq += 1U;
    atomic_thread_fence(memory_order_release);

    dst->app_hash = app_hash;
    dst->mono_ns  = mono_ns;
    dst->sensor   = (uint8_t)sensor;
    dst->op       = op;
    dst->port     = port;
    dst->hits     = 1U;
    memcpy(dst->etld1, clean_etld1, sizeof(dst->etld1));

    atomic_thread_fence(memory_order_release);
    dst->seq += 1U;

    r->write_idx = (start + 1U) % KIRA_PRIV_RING_SLOTS;
    r->total_events += 1U;
    return KIRA_CTL_OK;
}

void kira_priv_ring_wipe(kira_priv_ring_t *r) {
    if (!r) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)r;
    size_t n = sizeof(*r);
    while (n-- > 0) {
        *p++ = 0U;
    }
    atomic_thread_fence(memory_order_seq_cst);
}
