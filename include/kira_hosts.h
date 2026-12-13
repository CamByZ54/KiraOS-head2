#ifndef KIRA_HOSTS_H
#define KIRA_HOSTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_HOSTS_OK             0
#define KIRA_HOSTS_ERR_INVALID   -1
#define KIRA_HOSTS_ERR_IO        -2
#define KIRA_HOSTS_ERR_SYNTAX    -3
#define KIRA_HOSTS_ERR_OVERFLOW  -4
#define KIRA_HOSTS_ERR_NOT_FOUND -5
#define KIRA_HOSTS_ERR_BAD_ADDR  -6
#define KIRA_HOSTS_ERR_BAD_HOST  -7
#define KIRA_HOSTS_ERR_BUFFER    -8

/* Fixed capacity limits (100% static/stack-friendly, zero heap required) */
#define KIRA_HOSTS_ADDR_STR_MAX   80
#define KIRA_HOSTS_ZONE_MAX       32
#define KIRA_HOSTS_NAME_MAX       256
#define KIRA_HOSTS_MAX_ALIASES    8
#define KIRA_HOSTS_MAX_ENTRIES    256
#define KIRA_HOSTS_ERRMSG_MAX     160

#define KIRA_HOSTS_DEFAULT_PATH   "/etc/hosts"

typedef enum {
    KIRA_HOSTS_AF_UNSPEC = 0,
    KIRA_HOSTS_AF_IPV4   = 4,
    KIRA_HOSTS_AF_IPV6   = 6
} kira_hosts_af_t;

typedef enum {
    KIRA_HOSTS_SRC_FILE     = 0,
    KIRA_HOSTS_SRC_OVERRIDE = 1,
    KIRA_HOSTS_SRC_SINKHOLE = 2
} kira_hosts_source_t;

typedef struct {
    kira_hosts_af_t family;
    uint8_t         bytes[16];
    char            text[KIRA_HOSTS_ADDR_STR_MAX];
    char            zone[KIRA_HOSTS_ZONE_MAX];
} kira_hosts_addr_t;

typedef struct {
    kira_hosts_addr_t   addr;
    char                names[KIRA_HOSTS_MAX_ALIASES][KIRA_HOSTS_NAME_MAX];
    size_t              name_count;
    kira_hosts_source_t source;
    bool                is_sinkhole;
    bool                is_loopback;
    uint32_t            line_number;
} kira_hosts_entry_t;

typedef struct {
    kira_hosts_entry_t entries[KIRA_HOSTS_MAX_ENTRIES];
    size_t             count;
    size_t             sinkhole_count;
    size_t             override_count;
    size_t             ipv4_count;
    size_t             ipv6_count;
    uint32_t           error_line;
    char               error_msg[KIRA_HOSTS_ERRMSG_MAX];
} kira_hosts_table_t;

typedef struct {
    bool              found;
    bool              is_sinkholed;
    bool              is_override;
    kira_hosts_addr_t addr;
    char              canonical_name[KIRA_HOSTS_NAME_MAX];
    kira_hosts_addr_t all_addrs[KIRA_HOSTS_MAX_ALIASES];
    size_t            addr_count;
} kira_hosts_lookup_result_t;

/* Lifecycle */
void kira_hosts_init(kira_hosts_table_t *tbl);

/* Address parsing, validation, and classification (pure C11, RFC 4291/5952) */
int  kira_hosts_parse_addr(const char *str, kira_hosts_addr_t *out);
bool kira_hosts_addr_is_sinkhole(const kira_hosts_addr_t *addr);
bool kira_hosts_addr_is_loopback(const kira_hosts_addr_t *addr);
bool kira_hosts_addr_equals(const kira_hosts_addr_t *a, const kira_hosts_addr_t *b);
bool kira_hosts_is_valid_hostname(const char *hostname);

/* /etc/hosts parsing & serialization */
int kira_hosts_parse_string(const char *content, kira_hosts_table_t *tbl);
int kira_hosts_append_string(kira_hosts_table_t *tbl, const char *content);
int kira_hosts_parse_file(const char *path, kira_hosts_table_t *tbl);
int kira_hosts_format(const kira_hosts_table_t *tbl,
                      char *buf,
                      size_t buf_size,
                      size_t *out_len);

/* Case-insensitive hostname lookup & sinkhole detection */
int  kira_hosts_lookup(const kira_hosts_table_t *tbl,
                       const char *hostname,
                       kira_hosts_af_t af,
                       kira_hosts_lookup_result_t *out);
bool kira_hosts_is_sinkholed(const kira_hosts_table_t *tbl, const char *hostname);
int  kira_hosts_reverse_lookup(const kira_hosts_table_t *tbl,
                               const char *addr_str,
                               char *out_name,
                               size_t out_name_size);

/* Local override & DNS sinkhole management */
int  kira_hosts_add_override(kira_hosts_table_t *tbl,
                             const char *addr_str,
                             const char *hostname);
int  kira_hosts_add_override_aliases(kira_hosts_table_t *tbl,
                                     const char *addr_str,
                                     const char *const *hostnames,
                                     size_t count);
int  kira_hosts_add_sinkhole(kira_hosts_table_t *tbl,
                             const char *hostname,
                             kira_hosts_af_t af);
int  kira_hosts_remove_override(kira_hosts_table_t *tbl,
                                const char *hostname,
                                kira_hosts_af_t af);
void kira_hosts_clear_overrides(kira_hosts_table_t *tbl);
int  kira_hosts_remove_entry(kira_hosts_table_t *tbl,
                             const char *hostname,
                             kira_hosts_af_t af);

/* Diagnostics */
const char *kira_hosts_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HOSTS_H */
