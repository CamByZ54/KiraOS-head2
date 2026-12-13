#ifndef KIRA_MCP_PIN_H
#define KIRA_MCP_PIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-MCPPin:
 * Connect-time SHA-256 tool-manifest pinning for KiraMCP v2.
 * Defends against OWASP MCP03:2025 Tool Poisoning (post-approval rug-pulls,
 * schema drift, and cross-server tool shadowing) with zero static BSS.
 * Pure ISO C11, zero heap allocations.
 */

#define KIRA_MCP_PIN_MAX_TOOLS   32u
#define KIRA_MCP_PIN_NAME_MAX    40u
#define KIRA_MCP_PIN_SERVER_MAX  40u

typedef enum {
    KIRA_MCP_PIN_OK = 0,
    KIRA_MCP_PIN_ERR_INVALID = -1,
    KIRA_MCP_PIN_ERR_FULL = -2,
    KIRA_MCP_PIN_ERR_NOT_FOUND = -3,
    KIRA_MCP_PIN_ERR_SHADOWING = -4,
    KIRA_MCP_PIN_ERR_RUG_PULL = -5
} kira_mcp_pin_err_t;

typedef struct {
    char     server_id[KIRA_MCP_PIN_SERVER_MAX];
    char     tool_name[KIRA_MCP_PIN_NAME_MAX];
    uint8_t  manifest_sha256[32];
    bool     active;
} kira_mcp_pin_entry_t;

typedef struct {
    kira_mcp_pin_entry_t entries[KIRA_MCP_PIN_MAX_TOOLS];
    uint32_t             count;
    uint32_t             blocked_rug_pulls;
    uint32_t             blocked_shadowing;
} kira_mcp_pin_table_t;

void kira_mcp_pin_init(kira_mcp_pin_table_t *tbl);
void kira_mcp_pin_clear(kira_mcp_pin_table_t *tbl);

kira_mcp_pin_err_t kira_mcp_pin_register(kira_mcp_pin_table_t *tbl,
                                         const char *server_id,
                                         const char *tool_name,
                                         const char *schema_json,
                                         const char *description);

kira_mcp_pin_err_t kira_mcp_pin_verify(kira_mcp_pin_table_t *tbl,
                                       const char *server_id,
                                       const char *tool_name,
                                       const char *schema_json,
                                       const char *description);

int kira_mcp_pin_selftest(void);

int kira_mcp_pin_verify_schema(const uint8_t expected_sha256[32],
                               const uint8_t observed_sha256[32],
                               int is_pinned,
                               int high_privilege);

int kira_mcp_pin_verify_selftest(void);

/*
 * Kira-MCP-Auth:
 * Authenticated, capability-scoped, replay-protected MCP tool-call
 * verification using HMAC-SHA256 with a 64-slot sliding nonce window.
 * Caller-allocated context (0 B .bss), zero heap allocations, pure ISO C11.
 */

#define KIRA_MCP_CAP_READ   (1u << 0)
#define KIRA_MCP_CAP_WRITE  (1u << 1)
#define KIRA_MCP_CAP_EXEC   (1u << 2)
#define KIRA_MCP_CAP_NET    (1u << 3)
#define KIRA_MCP_CAP_ADMIN  (1u << 4)

#define KIRA_MCP_AUTH_TOOL_MAX 64u

typedef enum {
    KIRA_MCP_AUTH_OK             =  0,
    KIRA_MCP_AUTH_ERR_INVALID    = -1,
    KIRA_MCP_AUTH_ERR_WEAK_KEY   = -2,
    KIRA_MCP_AUTH_ERR_BAD_TOOL   = -3,
    KIRA_MCP_AUTH_ERR_CAP_DENIED = -4,
    KIRA_MCP_AUTH_ERR_REPLAY     = -5,
    KIRA_MCP_AUTH_ERR_NONCE_OLD  = -6,
    KIRA_MCP_AUTH_ERR_BAD_MAC    = -7
} kira_w47_mcp_auth_err_t;

typedef struct {
    uint8_t  secret_key[32];
    uint32_t granted_caps;
    uint64_t high_nonce;
    uint64_t replay_bitmap;
    uint32_t auth_rejects;
} kira_w47_mcp_auth_ctx_t;

int kira_w47_mcp_auth_init(kira_w47_mcp_auth_ctx_t *ctx,
                           const uint8_t key[32],
                           uint32_t granted_caps);

int kira_w47_mcp_compute_mac(const uint8_t key[32],
                             uint64_t nonce,
                             uint32_t req_caps,
                             const char *tool_name,
                             uint8_t out_mac[32]);

int kira_w47_mcp_verify_call(kira_w47_mcp_auth_ctx_t *ctx,
                             uint64_t nonce,
                             uint32_t req_caps,
                             const char *tool_name,
                             const uint8_t presented_mac[32]);

int kira_w47_mcp_auth_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MCP_PIN_H */
