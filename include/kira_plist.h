#ifndef KIRA_PLIST_H
#define KIRA_PLIST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_PLIST_MAX_STR        256u
#define KIRA_PLIST_MAX_DEPTH      32u
#define KIRA_PLIST_MAX_BYTES      (4u * 1024u * 1024u)
#define KIRA_PLIST_MAX_OBJS       65536u
#define KIRA_PLIST_MAX_ENT_GROUPS 8u
#define KIRA_PLIST_ENT_GROUP_LEN  64u

typedef enum {
    KIRA_PLIST_OK            =  0,
    KIRA_PLIST_ERR_INVAL     = -1,
    KIRA_PLIST_ERR_TRUNCATED = -2,
    KIRA_PLIST_ERR_FORMAT    = -3,
    KIRA_PLIST_ERR_OVERFLOW  = -4,
    KIRA_PLIST_ERR_DEPTH     = -5
} kira_plist_err_t;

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

int kira_plist_parse_buf(const uint8_t *buf, size_t len, kira_plist_info_t *out);
int kira_plist_parse_entitlements(const uint8_t *buf, size_t len,
                                  kira_plist_entitlements_t *out);
int kira_plist_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PLIST_H */
