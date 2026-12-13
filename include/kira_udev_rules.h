#ifndef KIRA_UDEV_RULES_H
#define KIRA_UDEV_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.3.0 Zero-Systemd udev-Compatible Device Rule Parser & Matcher
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 *
 * Parses Linux udev-style hotplug rule files for gamepads (Valve Steam
 * Controller, Xbox, DualSense), DRM GPUs, USB-C interfaces, and Android ADB
 * devices. Supports '#' comments, match operators ('==', '!=' with '*' and '?'
 * wildcard globs), assignment operators ('=', '+=', ':='), parameterized keys
 * (ATTRS{...}, ATTR{...}, ENV{...}), and ordered multi-rule evaluation to
 * compute final octal MODE, OWNER, GROUP, TAG[], SYMLINK[], and ENV[].
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity and buffer limits */
#define KIRA_UDEV_MAX_KEY_LEN        64U
#define KIRA_UDEV_MAX_ATTR_LEN       64U
#define KIRA_UDEV_MAX_VAL_LEN       128U
#define KIRA_UDEV_MAX_TOKENS         16U
#define KIRA_UDEV_MAX_RULES         128U
#define KIRA_UDEV_MAX_PROPS          48U
#define KIRA_UDEV_MAX_TAGS           16U
#define KIRA_UDEV_MAX_SYMLINKS       16U
#define KIRA_UDEV_MAX_ENVS           24U

/* Status / error codes */
#define KIRA_UDEV_OK                  0
#define KIRA_UDEV_ERR_ARGS           -1
#define KIRA_UDEV_ERR_SYNTAX         -2
#define KIRA_UDEV_ERR_OVERFLOW       -3
#define KIRA_UDEV_ERR_INVALID_MODE   -4

/* udev rule token operators */
typedef enum {
    KIRA_UDEV_OP_NONE = 0,
    KIRA_UDEV_OP_MATCH,          /* == */
    KIRA_UDEV_OP_NOMATCH,        /* != */
    KIRA_UDEV_OP_ASSIGN,         /* =  */
    KIRA_UDEV_OP_ADD,            /* += */
    KIRA_UDEV_OP_ASSIGN_FINAL    /* := */
} kira_udev_op_t;

/* Single key{attr} <op> "value" clause within a rule */
typedef struct {
    char            key[KIRA_UDEV_MAX_KEY_LEN];
    char            attr[KIRA_UDEV_MAX_ATTR_LEN];
    bool            has_attr;
    kira_udev_op_t  op;
    char            value[KIRA_UDEV_MAX_VAL_LEN];
} kira_udev_token_t;

/* Parsed single udev rule */
typedef struct {
    kira_udev_token_t tokens[KIRA_UDEV_MAX_TOKENS];
    size_t            token_count;
    uint32_t          line_number;
} kira_udev_rule_t;

/* Collection of parsed udev rules evaluated in order */
typedef struct {
    kira_udev_rule_t rules[KIRA_UDEV_MAX_RULES];
    size_t           rule_count;
    size_t           lines_parsed;
    size_t           comments_skipped;
} kira_udev_ruleset_t;

/* Device property key/value pair (e.g., "SUBSYSTEM"->"usb", "ATTRS{idVendor}"->"28de") */
typedef struct {
    char key[KIRA_UDEV_MAX_KEY_LEN + KIRA_UDEV_MAX_ATTR_LEN + 4U];
    char value[KIRA_UDEV_MAX_VAL_LEN];
} kira_udev_prop_t;

/* Device property table fed into the rule evaluator */
typedef struct {
    kira_udev_prop_t props[KIRA_UDEV_MAX_PROPS];
    size_t           prop_count;
} kira_udev_dev_props_t;

/* Final computed udev action result after evaluating a ruleset */
typedef struct {
    uint32_t         mode;
    bool             has_mode;
    bool             mode_final;

    char             owner[KIRA_UDEV_MAX_VAL_LEN];
    bool             has_owner;
    bool             owner_final;

    char             group[KIRA_UDEV_MAX_VAL_LEN];
    bool             has_group;
    bool             group_final;

    char             tags[KIRA_UDEV_MAX_TAGS][KIRA_UDEV_MAX_VAL_LEN];
    size_t           tag_count;

    char             symlinks[KIRA_UDEV_MAX_SYMLINKS][KIRA_UDEV_MAX_VAL_LEN];
    size_t           symlink_count;

    kira_udev_prop_t envs[KIRA_UDEV_MAX_ENVS];
    size_t           env_count;

    size_t           matched_rules;
    bool             last_rule;
} kira_udev_result_t;

/*
 * Initialize an empty ruleset.
 */
void kira_udev_ruleset_init(kira_udev_ruleset_t *ruleset);

/*
 * Parse a single udev rule line and append it to ruleset (if non-empty and not
 * a comment). Returns KIRA_UDEV_OK on success (including blank/comment lines),
 * or a negative KIRA_UDEV_ERR_* code on syntax error or capacity overflow.
 */
int kira_udev_parse_line(kira_udev_ruleset_t *ruleset,
                         const char *line,
                         uint32_t line_number);

/*
 * Parse a multi-line NUL-terminated udev rules text buffer into ruleset.
 * Supports '#' comments, blank lines, and '\' line continuations.
 * If error_line is non-NULL, stores the 1-based line number on syntax error.
 */
int kira_udev_parse_rules(kira_udev_ruleset_t *ruleset,
                          const char *text,
                          uint32_t *error_line);

/*
 * Initialize an empty device property set.
 */
void kira_udev_dev_props_init(kira_udev_dev_props_t *props);

/*
 * Set (or overwrite) a device property (e.g., key="SUBSYSTEM", value="usb", or
 * key="ATTRS{idVendor}", value="28de").
 */
int kira_udev_dev_props_set(kira_udev_dev_props_t *props,
                            const char *key,
                            const char *value);

/*
 * Retrieve a device property value by exact key name, or NULL if absent.
 */
const char *kira_udev_dev_props_get(const kira_udev_dev_props_t *props,
                                    const char *key);

/*
 * Evaluate all rules in ruleset in order against dev_props, computing the
 * resulting mode (octal), group, owner, tags[], symlinks[], and envs[].
 */
int kira_udev_eval_rules(const kira_udev_ruleset_t *ruleset,
                         const kira_udev_dev_props_t *dev_props,
                         kira_udev_result_t *result);

/*
 * Match text against a udev glob pattern supporting '*' (zero or more chars)
 * and '?' (any single char).
 */
bool kira_udev_glob_match(const char *pattern, const char *text);

/*
 * Parse an octal file mode string (e.g., "0660", "666", "0644") into uint32_t,
 * capped at 0777U (rejecting SUID/SGID/sticky special permission bits).
 * Returns KIRA_UDEV_OK on success or KIRA_UDEV_ERR_INVALID_MODE on failure.
 */
int kira_udev_parse_octal_mode(const char *mode_str, uint32_t *out_mode);

/*
 * Query helpers on evaluation results.
 */
bool kira_udev_result_has_tag(const kira_udev_result_t *result,
                              const char *tag);
bool kira_udev_result_has_symlink(const kira_udev_result_t *result,
                                  const char *symlink);
const char *kira_udev_result_get_env(const kira_udev_result_t *result,
                                     const char *key);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_UDEV_RULES_H */
