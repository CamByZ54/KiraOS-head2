#ifndef KIRA_SKILL_CFI_H
#define KIRA_SKILL_CFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SKILL_CFI_MAX_TOOLS 64U

#define KIRA_EV_USER_EXPLICIT  (1ULL << 0)
#define KIRA_EV_FILE_READ      (1ULL << 1)
#define KIRA_EV_POLICY_OK      (1ULL << 2)
#define KIRA_EV_INTENT_SIGNED  (1ULL << 3)

typedef struct {
    uint32_t tool_id;
    uint64_t required_evidence_mask;
    bool requires_approval;
} kira_skill_cfi_rule_t;

typedef struct {
    uint64_t evidence_mask;
    uint32_t deny_count;
    uint32_t allow_count;
} kira_skill_cfi_ctx_t;

void kira_skill_cfi_init(kira_skill_cfi_ctx_t *ctx);
void kira_skill_cfi_record_evidence(kira_skill_cfi_ctx_t *ctx, uint64_t ev_bit);
void kira_skill_cfi_wipe_on_steer(kira_skill_cfi_ctx_t *ctx);
int kira_skill_cfi_check(kira_skill_cfi_ctx_t *ctx, uint32_t tool_id, bool has_approval);
int kira_skill_cfi_selftest(void);

/* AI Cycle 8 H7: KiraManifestPin — MCP tool manifest pinning & rug-pull defense */
typedef struct {
    uint32_t peer_pid;
    uint32_t peer_uid;
    uint64_t schema_epoch;
    bool pinned;
    bool untrusted_data_tagged;
    uint8_t manifest_sha256[32];
} kira_manifest_pin_t;

int kira_manifest_pin_compute(const char *socket_path,
                              uint32_t peer_pid,
                              uint32_t peer_uid,
                              const char *tools_json,
                              size_t tools_len,
                              uint8_t out_sha256[32]);

int kira_manifest_pin_lock(kira_manifest_pin_t *pin,
                           const char *socket_path,
                           uint32_t peer_pid,
                           uint32_t peer_uid,
                           uint64_t schema_epoch,
                           const char *tools_json,
                           size_t tools_len);

int kira_manifest_pin_verify(const kira_manifest_pin_t *pin,
                             const char *socket_path,
                             uint32_t peer_pid,
                             uint32_t peer_uid,
                             uint64_t schema_epoch,
                             const char *tools_json,
                             size_t tools_len);

int kira_manifest_pin_selftest(void);

/* RFC-W30-T4 J7: KiraMCPOriginGuard — MCP origin isolation, schema closure & taint guard */
#define KIRA_MCP_MAX_SERVERS 8U
#define KIRA_MCP_MAX_TOOLS   32U
#define KIRA_MCP_MAX_PARAMS  8U

typedef enum {
    KIRA_MCP_TRUST_LOCAL   = 0,
    KIRA_MCP_TRUST_PINNED  = 1,
    KIRA_MCP_TRUST_UNTRUST = 2
} kira_mcp_trust_t;

typedef struct {
    char name[24];
    uint8_t type_tag;
    uint8_t required;
    uint16_t flags;
} kira_mcp_param_spec_t;

typedef struct {
    uint8_t server_id;
    kira_mcp_trust_t trust;
    char canonical[84];
    char bare_name[64];
    char projected_desc[128];
    uint8_t param_count;
    kira_mcp_param_spec_t params[KIRA_MCP_MAX_PARAMS];
} kira_mcp_tool_origin_t;

void kira_mcp_origin_reset(void);

int kira_mcp_origin_register_server(uint8_t server_id,
                                    const char *ns_prefix,
                                    kira_mcp_trust_t trust,
                                    const kira_manifest_pin_t *pin);

int kira_mcp_origin_register_tool(uint8_t server_id,
                                  const char *bare_name,
                                  const char *desc,
                                  const kira_mcp_param_spec_t *params,
                                  uint8_t param_count,
                                  char out_canonical[84]);

int kira_mcp_origin_check_dispatch(uint8_t server_id,
                                   const char *canonical,
                                   const char *args_json,
                                   size_t args_len,
                                   uint64_t taint_mask,
                                   uint16_t origin_server_mask);

uint64_t kira_mcp_origin_server_epoch(uint8_t server_id);

int kira_mcp_origin_w30_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SKILL_CFI_H */
