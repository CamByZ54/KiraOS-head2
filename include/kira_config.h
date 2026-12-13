#ifndef KIRA_CONFIG_H
#define KIRA_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.6.0 Atomic Persistent Config Store
 * Pure C11, zero external dependencies.
 *
 * Provides an INI / key-value configuration store with:
 *   - Typed string, 64-bit integer, and boolean accessors
 *   - Section-aware INI parsing (sections map to "section.key")
 *   - Comment (# and ;) and whitespace tolerance, plus quoted value escaping
 *   - Atomic file persistence (write to <path>.tmp + fflush + rename)
 */

#define KIRA_CONFIG_KEY_MAX   128U
#define KIRA_CONFIG_VAL_MAX   512U
#define KIRA_CONFIG_PATH_MAX  1024U

/* Status / error codes */
#define KIRA_CONFIG_OK             0
#define KIRA_CONFIG_ERR_ARGS      -1
#define KIRA_CONFIG_ERR_NOT_FOUND -2
#define KIRA_CONFIG_ERR_PARSE     -3
#define KIRA_CONFIG_ERR_IO        -4
#define KIRA_CONFIG_ERR_NOMEM     -5
#define KIRA_CONFIG_ERR_TYPE      -6
#define KIRA_CONFIG_ERR_OVERFLOW  -7

typedef struct {
    char *key;
    char *value;
} kira_config_entry_t;

typedef struct {
    kira_config_entry_t *entries;
    size_t               count;
    size_t               capacity;
} kira_config_t;

/* Lifecycle */
void   kira_config_init(kira_config_t *cfg);
void   kira_config_free(kira_config_t *cfg);
void   kira_config_clear(kira_config_t *cfg);
size_t kira_config_count(const kira_config_t *cfg);
bool   kira_config_has_key(const kira_config_t *cfg, const char *key);

/* String operations */
int         kira_config_set_str(kira_config_t *cfg, const char *key, const char *value);
int         kira_config_get_str(const kira_config_t *cfg, const char *key,
                                char *out_buf, size_t out_size);
const char *kira_config_get_str_or(const kira_config_t *cfg, const char *key,
                                   const char *default_val);

/* Integer operations (64-bit signed) */
int     kira_config_set_int(kira_config_t *cfg, const char *key, int64_t value);
int     kira_config_get_int(const kira_config_t *cfg, const char *key, int64_t *out_value);
int64_t kira_config_get_int_or(const kira_config_t *cfg, const char *key, int64_t default_val);

/* Boolean operations (accepts true/false, 1/0, yes/no, on/off case-insensitively) */
int  kira_config_set_bool(kira_config_t *cfg, const char *key, bool value);
int  kira_config_get_bool(const kira_config_t *cfg, const char *key, bool *out_value);
bool kira_config_get_bool_or(const kira_config_t *cfg, const char *key, bool default_val);

/* Deletion */
int kira_config_delete_key(kira_config_t *cfg, const char *key);

/* Parsing & atomic persistence */
int kira_config_parse_string(kira_config_t *cfg, const char *text);
int kira_config_load(kira_config_t *cfg, const char *path);
int kira_config_save(const kira_config_t *cfg, const char *path);

/* Wave-48 N227: Crash-safe dirfd-pinned dual-seq CRC32C atomic persistence */
int kira_config_w48_atomic_save(const char *path, const void *payload, size_t len, uint64_t seq);
int kira_config_w48_recover_load(const char *path, void *out_buf, size_t out_cap,
                                 size_t *out_len, uint64_t *out_seq);
int kira_config_w48_selftest(void);

#endif /* KIRA_CONFIG_H */
