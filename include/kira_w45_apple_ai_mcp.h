#ifndef KIRA_W45_APPLE_AI_MCP_H
#define KIRA_W45_APPLE_AI_MCP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* KiraMCP v2 Apple (macOS & iOS) Capability Router */
#define KIRA_W45_APPLE_MCP_API_VERSION   2u
#define KIRA_W45_APPLE_MCP_ROUTER_MAGIC  0x4B4D4350u /* 'KMCP' */
#define KIRA_W45_APPLE_BUNDLE_ID_MAX     127u

/* Mach-O binary magic constants (64-bit and Universal Fat) */
#define KIRA_W45_MACHO_MAGIC_64          0xFEEDFACFu
#define KIRA_W45_MACHO_FAT_MAGIC         0xCAFEBABEu

/* macOS & iOS Darwin entitlement bitmasks */
#define KIRA_W45_ENT_NONE                    0u
#define KIRA_W45_ENT_MACOS_INSPECT_BUNDLE    (1u << 0)
#define KIRA_W45_ENT_MACOS_COREML_META       (1u << 1)
#define KIRA_W45_ENT_MACOS_EXEC_PRIVILEGED   (1u << 2)
#define KIRA_W45_ENT_IOS_SANDBOX_READ        (1u << 3)
#define KIRA_W45_ENT_IOS_SANDBOX_EXEC        (1u << 4)
#define KIRA_W45_ENT_DARWIN_KEYCHAIN         (1u << 5)
#define KIRA_W45_ENT_APPLE_NEURAL_ENGINE     (1u << 6)
#define KIRA_W45_ENT_DARWIN_TCC_CAMERA       (1u << 7)
#define KIRA_W45_ENT_DARWIN_TCC_MIC          (1u << 8)
#define KIRA_W45_ENT_DARWIN_TCC_FULL_DISK    (1u << 9)
#define KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED (1u << 10)
#define KIRA_W45_ENT_ALL_VALID               0x000007FFu

/* Argument taint bitmasks (untrusted sources denied on privileged actions) */
#define KIRA_W45_TAINT_CLEAN             0u
#define KIRA_W45_TAINT_UNTRUSTED_WEB     (1u << 0)
#define KIRA_W45_TAINT_UNTRUSTED_IPC     (1u << 1)
#define KIRA_W45_TAINT_UNTRUSTED_FS      (1u << 2)
#define KIRA_W45_TAINT_UNTRUSTED_LLM     (1u << 3)
#define KIRA_W45_TAINT_UNSIGNED_BUNDLE   (1u << 4)
#define KIRA_W45_TAINT_UNTRUSTED_MASK    0x0000001Fu

/* Dispatch route classes */
#define KIRA_W45_ROUTE_DENIED            0u
#define KIRA_W45_ROUTE_READONLY_INSPECT  1u
#define KIRA_W45_ROUTE_PRIVILEGED_EXEC   2u

typedef enum {
    KIRA_W45_APPLE_PLAT_MACOS = 1,
    KIRA_W45_APPLE_PLAT_IOS   = 2
} kira_w45_apple_platform_t;

typedef enum {
    KIRA_W45_APPLE_ARTIFACT_MACOS_APP    = 1,
    KIRA_W45_APPLE_ARTIFACT_MACOS_DMG    = 2,
    KIRA_W45_APPLE_ARTIFACT_MACHO_BIN    = 3,
    KIRA_W45_APPLE_ARTIFACT_COREML_GGUF  = 4,
    KIRA_W45_APPLE_ARTIFACT_IOS_IPA      = 5
} kira_w45_apple_artifact_kind_t;

typedef enum {
    KIRA_W45_TOOL_MACOS_INSPECT_APP          = 1,
    KIRA_W45_TOOL_MACOS_INSPECT_COREML_GGUF  = 2,
    KIRA_W45_TOOL_IOS_INSPECT_IPA            = 3,
    KIRA_W45_TOOL_MACOS_MOUNT_DMG            = 4,
    KIRA_W45_TOOL_MACOS_DISPATCH_COREML_GGUF = 5,
    KIRA_W45_TOOL_IOS_SANDBOX_LAUNCH         = 6,
    KIRA_W45_TOOL_DARWIN_KEYCHAIN_QUERY      = 7,
    KIRA_W45_TOOL_DARWIN_TCC_CAMERA          = 8,
    KIRA_W45_TOOL_DARWIN_TCC_MIC             = 9,
    KIRA_W45_TOOL_DARWIN_TCC_FULL_DISK       = 10,
    KIRA_W45_TOOL_APPLE_APPINTENT_INVOKE     = 11
} kira_w45_apple_tool_action_t;

typedef enum {
    KIRA_W45_MCP_OK                      =  0,
    KIRA_W45_MCP_ERR_NULL_ARG            = -1,
    KIRA_W45_MCP_ERR_NOT_INITIALIZED     = -2,
    KIRA_W45_MCP_ERR_INVALID_BUNDLE_ID   = -3,
    KIRA_W45_MCP_ERR_INVALID_MACHO_MAGIC = -4,
    KIRA_W45_MCP_ERR_PLATFORM_MISMATCH   = -5,
    KIRA_W45_MCP_ERR_ARTIFACT_MISMATCH   = -6,
    KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT = -7,
    KIRA_W45_MCP_ERR_TAINT_DENIED        = -8,
    KIRA_W45_MCP_ERR_UNKNOWN_ACTION      = -9
} kira_w45_mcp_status_t;

/* Caller-owned router state (zero-heap, 0 B static mutable .bss) */
typedef struct {
    uint32_t magic;
    uint32_t api_version;
    uint32_t policy_entitlement_ceiling;
    uint32_t strict_darwin_sandbox;
    uint64_t total_authorized;
    uint64_t total_denied;
    uint64_t total_taint_blocks;
    uint64_t total_entitlement_blocks;
} kira_w45_apple_mcp_router_t;

typedef struct {
    const char *bundle_id;
    kira_w45_apple_platform_t platform;
    kira_w45_apple_artifact_kind_t artifact_kind;
    kira_w45_apple_tool_action_t action;
    uint32_t macho_magic;
    uint32_t granted_entitlements;
    uint32_t taint_mask;
} kira_w45_apple_mcp_request_t;

typedef struct {
    kira_w45_mcp_status_t status;
    bool allowed;
    bool is_privileged;
    uint32_t required_entitlements;
    uint32_t missing_entitlements;
    uint32_t effective_taint_mask;
    uint32_t route_class;
} kira_w45_apple_mcp_decision_t;

kira_w45_mcp_status_t kira_w45_apple_mcp_init(
    kira_w45_apple_mcp_router_t *router,
    uint32_t policy_entitlement_ceiling,
    bool strict_darwin_sandbox);

bool kira_w45_apple_mcp_validate_bundle_id(const char *bundle_id);

bool kira_w45_apple_mcp_validate_macho_magic(uint32_t magic);

kira_w45_mcp_status_t kira_w45_apple_mcp_authorize_call(
    kira_w45_apple_mcp_router_t *router,
    const kira_w45_apple_mcp_request_t *req,
    kira_w45_apple_mcp_decision_t *out_decision);

int kira_w45_apple_mcp_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_APPLE_AI_MCP_H */
