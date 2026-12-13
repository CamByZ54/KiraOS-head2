#include "kira_w45_apple_ai_mcp.h"

#include <string.h>

typedef struct {
    kira_w45_apple_tool_action_t action;
    uint32_t allowed_platforms_mask;
    uint32_t allowed_artifacts_mask;
    uint32_t required_entitlements;
    bool is_privileged;
    bool requires_macho_magic;
} kira_w45_action_policy_t;

#define KIRA_W45_PLAT_BIT(p)     (1u << (uint32_t)(p))
#define KIRA_W45_ARTIFACT_BIT(a) (1u << (uint32_t)(a))

/* Immutable policy table stored in .rodata (0 B static mutable .bss) */
static const kira_w45_action_policy_t k_kira_w45_action_policies[] = {
    {
        KIRA_W45_TOOL_MACOS_INSPECT_APP,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_APP) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_DMG) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACHO_BIN),
        KIRA_W45_ENT_MACOS_INSPECT_BUNDLE,
        false,
        true
    },
    {
        KIRA_W45_TOOL_MACOS_INSPECT_COREML_GGUF,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_COREML_GGUF),
        KIRA_W45_ENT_MACOS_COREML_META,
        false,
        false
    },
    {
        KIRA_W45_TOOL_IOS_INSPECT_IPA,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_IOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_IOS_IPA) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACHO_BIN),
        KIRA_W45_ENT_IOS_SANDBOX_READ,
        false,
        true
    },
    {
        KIRA_W45_TOOL_MACOS_MOUNT_DMG,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_DMG),
        KIRA_W45_ENT_MACOS_INSPECT_BUNDLE | KIRA_W45_ENT_MACOS_EXEC_PRIVILEGED,
        true,
        false
    },
    {
        KIRA_W45_TOOL_MACOS_DISPATCH_COREML_GGUF,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_COREML_GGUF),
        KIRA_W45_ENT_MACOS_COREML_META | KIRA_W45_ENT_APPLE_NEURAL_ENGINE,
        true,
        false
    },
    {
        KIRA_W45_TOOL_IOS_SANDBOX_LAUNCH,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_IOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_IOS_IPA),
        KIRA_W45_ENT_IOS_SANDBOX_READ | KIRA_W45_ENT_IOS_SANDBOX_EXEC,
        true,
        true
    },
    {
        KIRA_W45_TOOL_DARWIN_KEYCHAIN_QUERY,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS) |
            KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_IOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_APP) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACHO_BIN) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_IOS_IPA),
        KIRA_W45_ENT_DARWIN_KEYCHAIN,
        true,
        true
    },
    {
        KIRA_W45_TOOL_DARWIN_TCC_CAMERA,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS) |
            KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_IOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_APP) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACHO_BIN) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_IOS_IPA),
        KIRA_W45_ENT_DARWIN_TCC_CAMERA | KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED,
        true,
        true
    },
    {
        KIRA_W45_TOOL_DARWIN_TCC_MIC,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS) |
            KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_IOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_APP) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACHO_BIN) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_IOS_IPA),
        KIRA_W45_ENT_DARWIN_TCC_MIC | KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED,
        true,
        true
    },
    {
        KIRA_W45_TOOL_DARWIN_TCC_FULL_DISK,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_APP) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACHO_BIN),
        KIRA_W45_ENT_DARWIN_TCC_FULL_DISK | KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED,
        true,
        true
    },
    {
        KIRA_W45_TOOL_APPLE_APPINTENT_INVOKE,
        KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_MACOS) |
            KIRA_W45_PLAT_BIT(KIRA_W45_APPLE_PLAT_IOS),
        KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_MACOS_APP) |
            KIRA_W45_ARTIFACT_BIT(KIRA_W45_APPLE_ARTIFACT_IOS_IPA),
        KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED,
        true,
        true
    }
};

static const kira_w45_action_policy_t *kira_w45_find_policy(
    kira_w45_apple_tool_action_t action)
{
    const size_t count =
        sizeof(k_kira_w45_action_policies) / sizeof(k_kira_w45_action_policies[0]);

    for (size_t i = 0u; i < count; ++i) {
        if (k_kira_w45_action_policies[i].action == action) {
            return &k_kira_w45_action_policies[i];
        }
    }
    return NULL;
}

static void kira_w45_sat_inc_u64(uint64_t *counter)
{
    if (*counter < UINT64_MAX) {
        ++(*counter);
    }
}

static bool kira_w45_is_valid_bundle_char(unsigned char ch)
{
    if ((ch >= (unsigned char)'A' && ch <= (unsigned char)'Z') ||
        (ch >= (unsigned char)'a' && ch <= (unsigned char)'z') ||
        (ch >= (unsigned char)'0' && ch <= (unsigned char)'9')) {
        return true;
    }
    return (ch == (unsigned char)'.' ||
            ch == (unsigned char)'-' ||
            ch == (unsigned char)'_');
}

kira_w45_mcp_status_t kira_w45_apple_mcp_init(
    kira_w45_apple_mcp_router_t *router,
    uint32_t policy_entitlement_ceiling,
    bool strict_darwin_sandbox)
{
    if (router == NULL) {
        return KIRA_W45_MCP_ERR_NULL_ARG;
    }

    memset(router, 0, sizeof(*router));
    router->magic = KIRA_W45_APPLE_MCP_ROUTER_MAGIC;
    router->api_version = KIRA_W45_APPLE_MCP_API_VERSION;
    router->policy_entitlement_ceiling =
        policy_entitlement_ceiling & KIRA_W45_ENT_ALL_VALID;
    router->strict_darwin_sandbox = strict_darwin_sandbox ? 1u : 0u;
    return KIRA_W45_MCP_OK;
}

bool kira_w45_apple_mcp_validate_bundle_id(const char *bundle_id)
{
    size_t len = 0u;
    unsigned char prev = 0u;

    if (bundle_id == NULL) {
        return false;
    }

    while (bundle_id[len] != '\0') {
        const unsigned char ch = (unsigned char)bundle_id[len];

        /* Reject strings exceeding 127 chars */
        if (len >= KIRA_W45_APPLE_BUNDLE_ID_MAX) {
            return false;
        }
        /* Reject ASCII control characters and non-ASCII bytes */
        if (ch < 0x20u || ch >= 0x7Fu) {
            return false;
        }
        /* Reject path separators */
        if (ch == (unsigned char)'/' || ch == (unsigned char)'\\') {
            return false;
        }
        /* Reject path traversal ("..") */
        if (ch == (unsigned char)'.' && prev == (unsigned char)'.') {
            return false;
        }
        /* Reject characters outside Apple reverse-DNS bundle identifier set */
        if (!kira_w45_is_valid_bundle_char(ch)) {
            return false;
        }

        prev = ch;
        ++len;
    }

    /* Reject empty string, leading option dash, or leading/trailing dot */
    if (len == 0u) {
        return false;
    }
    if (bundle_id[0] == '.' || bundle_id[0] == '-' ||
        bundle_id[len - 1u] == '.') {
        return false;
    }

    return true;
}

bool kira_w45_apple_mcp_validate_macho_magic(uint32_t magic)
{
    return (magic == KIRA_W45_MACHO_MAGIC_64 ||
            magic == KIRA_W45_MACHO_FAT_MAGIC);
}

static bool kira_w45_platform_valid(kira_w45_apple_platform_t platform)
{
    return (platform == KIRA_W45_APPLE_PLAT_MACOS ||
            platform == KIRA_W45_APPLE_PLAT_IOS);
}

static bool kira_w45_artifact_valid(kira_w45_apple_artifact_kind_t artifact)
{
    return (artifact == KIRA_W45_APPLE_ARTIFACT_MACOS_APP ||
            artifact == KIRA_W45_APPLE_ARTIFACT_MACOS_DMG ||
            artifact == KIRA_W45_APPLE_ARTIFACT_MACHO_BIN ||
            artifact == KIRA_W45_APPLE_ARTIFACT_COREML_GGUF ||
            artifact == KIRA_W45_APPLE_ARTIFACT_IOS_IPA);
}

static bool kira_w45_artifact_matches_platform(
    kira_w45_apple_platform_t platform,
    kira_w45_apple_artifact_kind_t artifact)
{
    switch (artifact) {
        case KIRA_W45_APPLE_ARTIFACT_MACOS_APP:
        case KIRA_W45_APPLE_ARTIFACT_MACOS_DMG:
        case KIRA_W45_APPLE_ARTIFACT_COREML_GGUF:
            return (platform == KIRA_W45_APPLE_PLAT_MACOS);
        case KIRA_W45_APPLE_ARTIFACT_IOS_IPA:
            return (platform == KIRA_W45_APPLE_PLAT_IOS);
        case KIRA_W45_APPLE_ARTIFACT_MACHO_BIN:
            return (platform == KIRA_W45_APPLE_PLAT_MACOS ||
                    platform == KIRA_W45_APPLE_PLAT_IOS);
        default:
            return false;
    }
}

kira_w45_mcp_status_t kira_w45_apple_mcp_authorize_call(
    kira_w45_apple_mcp_router_t *router,
    const kira_w45_apple_mcp_request_t *req,
    kira_w45_apple_mcp_decision_t *out_decision)
{
    const kira_w45_action_policy_t *policy = NULL;
    uint32_t effective_entitlements = 0u;
    uint32_t missing_entitlements = 0u;
    bool need_macho_check = false;

    if (out_decision != NULL) {
        memset(out_decision, 0, sizeof(*out_decision));
        out_decision->route_class = KIRA_W45_ROUTE_DENIED;
        out_decision->status = KIRA_W45_MCP_ERR_NULL_ARG;
    }
    if (router == NULL || req == NULL || out_decision == NULL) {
        return KIRA_W45_MCP_ERR_NULL_ARG;
    }

    out_decision->effective_taint_mask = req->taint_mask;

    if (router->magic != KIRA_W45_APPLE_MCP_ROUTER_MAGIC ||
        router->api_version != KIRA_W45_APPLE_MCP_API_VERSION) {
        out_decision->status = KIRA_W45_MCP_ERR_NOT_INITIALIZED;
        return out_decision->status;
    }

    policy = kira_w45_find_policy(req->action);
    if (policy == NULL) {
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_UNKNOWN_ACTION;
        return out_decision->status;
    }

    out_decision->is_privileged = policy->is_privileged;
    out_decision->required_entitlements = policy->required_entitlements;

    if (!kira_w45_apple_mcp_validate_bundle_id(req->bundle_id)) {
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_INVALID_BUNDLE_ID;
        return out_decision->status;
    }

    if (!kira_w45_platform_valid(req->platform) ||
        ((policy->allowed_platforms_mask & KIRA_W45_PLAT_BIT(req->platform)) == 0u)) {
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_PLATFORM_MISMATCH;
        return out_decision->status;
    }

    if (!kira_w45_artifact_valid(req->artifact_kind) ||
        !kira_w45_artifact_matches_platform(req->platform, req->artifact_kind) ||
        ((policy->allowed_artifacts_mask & KIRA_W45_ARTIFACT_BIT(req->artifact_kind)) == 0u)) {
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_ARTIFACT_MISMATCH;
        return out_decision->status;
    }

    /* Validate Mach-O 64-bit / Fat magic on binary-backed artifacts or whenever supplied */
    need_macho_check = policy->requires_macho_magic;
    if (req->artifact_kind == KIRA_W45_APPLE_ARTIFACT_MACOS_DMG &&
        req->action == KIRA_W45_TOOL_MACOS_INSPECT_APP &&
        req->macho_magic == 0u) {
        need_macho_check = false;
    }
    if (need_macho_check || req->macho_magic != 0u) {
        if (!kira_w45_apple_mcp_validate_macho_magic(req->macho_magic)) {
            kira_w45_sat_inc_u64(&router->total_denied);
            out_decision->status = KIRA_W45_MCP_ERR_INVALID_MACHO_MAGIC;
            return out_decision->status;
        }
    }

    /* Fail closed on unknown taint bits or unsigned .app/.ipa bundles */
    if ((req->taint_mask & ~KIRA_W45_TAINT_UNTRUSTED_MASK) != 0u ||
        ((req->taint_mask & KIRA_W45_TAINT_UNSIGNED_BUNDLE) != 0u &&
         (req->artifact_kind == KIRA_W45_APPLE_ARTIFACT_MACOS_APP ||
          req->artifact_kind == KIRA_W45_APPLE_ARTIFACT_IOS_IPA))) {
        kira_w45_sat_inc_u64(&router->total_taint_blocks);
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_TAINT_DENIED;
        return out_decision->status;
    }

    /* Enforce macOS / iOS Darwin entitlement bitmask under router policy ceiling */
    effective_entitlements =
        req->granted_entitlements &
        router->policy_entitlement_ceiling &
        KIRA_W45_ENT_ALL_VALID;
    missing_entitlements =
        policy->required_entitlements & (~effective_entitlements);
    out_decision->missing_entitlements = missing_entitlements;

    if (missing_entitlements != 0u) {
        kira_w45_sat_inc_u64(&router->total_entitlement_blocks);
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT;
        return out_decision->status;
    }

    /* Deny any untrusted-tainted arguments on privileged Apple tool actions */
    if (policy->is_privileged && req->taint_mask != KIRA_W45_TAINT_CLEAN) {
        kira_w45_sat_inc_u64(&router->total_taint_blocks);
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_TAINT_DENIED;
        return out_decision->status;
    }

    /* Extra Darwin sandbox guardrail for iOS privileged execution */
    if (router->strict_darwin_sandbox != 0u &&
        req->platform == KIRA_W45_APPLE_PLAT_IOS &&
        policy->is_privileged &&
        ((effective_entitlements & KIRA_W45_ENT_IOS_SANDBOX_READ) == 0u &&
         req->action != KIRA_W45_TOOL_DARWIN_KEYCHAIN_QUERY)) {
        out_decision->missing_entitlements |= KIRA_W45_ENT_IOS_SANDBOX_READ;
        kira_w45_sat_inc_u64(&router->total_entitlement_blocks);
        kira_w45_sat_inc_u64(&router->total_denied);
        out_decision->status = KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT;
        return out_decision->status;
    }

    kira_w45_sat_inc_u64(&router->total_authorized);
    out_decision->allowed = true;
    out_decision->status = KIRA_W45_MCP_OK;
    out_decision->route_class = policy->is_privileged
                                    ? KIRA_W45_ROUTE_PRIVILEGED_EXEC
                                    : KIRA_W45_ROUTE_READONLY_INSPECT;
    return KIRA_W45_MCP_OK;
}

int kira_w45_apple_mcp_selftest(void)
{
    kira_w45_apple_mcp_router_t router;
    kira_w45_apple_mcp_router_t restricted_router;
    kira_w45_apple_mcp_decision_t dec;
    kira_w45_apple_mcp_request_t req;
    char exact_127[128];
    char over_128[129];

    /* 1. Init validation */
    if (kira_w45_apple_mcp_init(NULL, KIRA_W45_ENT_ALL_VALID, true) !=
        KIRA_W45_MCP_ERR_NULL_ARG) {
        return -1;
    }
    if (kira_w45_apple_mcp_init(&router, KIRA_W45_ENT_ALL_VALID, true) !=
        KIRA_W45_MCP_OK) {
        return -2;
    }

    /* 2. Bundle ID validation */
    memset(exact_127, 'a', 127u);
    exact_127[127] = '\0';
    memset(over_128, 'a', 128u);
    over_128[128] = '\0';

    if (!kira_w45_apple_mcp_validate_bundle_id("com.apple.Safari") ||
        !kira_w45_apple_mcp_validate_bundle_id("io.kiraos.CoreML-GGUF_v2") ||
        !kira_w45_apple_mcp_validate_bundle_id(exact_127)) {
        return -3;
    }
    if (kira_w45_apple_mcp_validate_bundle_id(NULL) ||
        kira_w45_apple_mcp_validate_bundle_id("") ||
        kira_w45_apple_mcp_validate_bundle_id(over_128) ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple..evil") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple/evil") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple\\evil") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.\x01ctrl") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.\nnewline") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.\r\ncrlf") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.\ttab") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.\x7f" "del") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.\x80utf8") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.app;id") ||
        kira_w45_apple_mcp_validate_bundle_id("com.apple.%2e%2e") ||
        kira_w45_apple_mcp_validate_bundle_id("..") ||
        kira_w45_apple_mcp_validate_bundle_id(".") ||
        kira_w45_apple_mcp_validate_bundle_id(".leading.dot") ||
        kira_w45_apple_mcp_validate_bundle_id("-leading.dash") ||
        kira_w45_apple_mcp_validate_bundle_id("trailing.dot.")) {
        return -4;
    }

    /* 3. Mach-O magic validation */
    if (!kira_w45_apple_mcp_validate_macho_magic(KIRA_W45_MACHO_MAGIC_64) ||
        !kira_w45_apple_mcp_validate_macho_magic(KIRA_W45_MACHO_FAT_MAGIC) ||
        kira_w45_apple_mcp_validate_macho_magic(0xFEEDFACEu) ||
        kira_w45_apple_mcp_validate_macho_magic(0x00000000u) ||
        kira_w45_apple_mcp_validate_macho_magic(0xDEADBEEFu)) {
        return -5;
    }

    /* 4. Read-only macOS .app inspection with 64-bit Mach-O magic & web taint (allowed) */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.apple.Preview";
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_MACOS_APP;
    req.action = KIRA_W45_TOOL_MACOS_INSPECT_APP;
    req.macho_magic = KIRA_W45_MACHO_MAGIC_64;
    req.granted_entitlements = KIRA_W45_ENT_MACOS_INSPECT_BUNDLE;
    req.taint_mask = KIRA_W45_TAINT_UNTRUSTED_WEB;

    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed ||
        dec.is_privileged ||
        dec.route_class != KIRA_W45_ROUTE_READONLY_INSPECT) {
        return -6;
    }

    /* 5. Read-only macOS CoreML-GGUF metadata inspection */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "io.kiraos.coreml.gguf";
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_COREML_GGUF;
    req.action = KIRA_W45_TOOL_MACOS_INSPECT_COREML_GGUF;
    req.macho_magic = 0u;
    req.granted_entitlements = KIRA_W45_ENT_MACOS_COREML_META;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;

    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed ||
        dec.route_class != KIRA_W45_ROUTE_READONLY_INSPECT) {
        return -7;
    }

    /* 6. Read-only iOS .ipa inspection with Fat Mach-O magic */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.example.iosapp";
    req.platform = KIRA_W45_APPLE_PLAT_IOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_IOS_IPA;
    req.action = KIRA_W45_TOOL_IOS_INSPECT_IPA;
    req.macho_magic = KIRA_W45_MACHO_FAT_MAGIC;
    req.granted_entitlements = KIRA_W45_ENT_IOS_SANDBOX_READ;
    req.taint_mask = KIRA_W45_TAINT_UNTRUSTED_IPC;

    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed ||
        dec.route_class != KIRA_W45_ROUTE_READONLY_INSPECT) {
        return -8;
    }

    /* 7. Privileged macOS .dmg mount with clean taint -> allowed */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.apple.DiskImageMounter";
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_MACOS_DMG;
    req.action = KIRA_W45_TOOL_MACOS_MOUNT_DMG;
    req.macho_magic = 0u;
    req.granted_entitlements =
        KIRA_W45_ENT_MACOS_INSPECT_BUNDLE | KIRA_W45_ENT_MACOS_EXEC_PRIVILEGED;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;

    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed ||
        !dec.is_privileged ||
        dec.route_class != KIRA_W45_ROUTE_PRIVILEGED_EXEC) {
        return -9;
    }

    /* 8. Privileged macOS .dmg mount with untrusted LLM taint -> denied */
    req.taint_mask = KIRA_W45_TAINT_UNTRUSTED_LLM;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_TAINT_DENIED ||
        dec.allowed ||
        dec.route_class != KIRA_W45_ROUTE_DENIED) {
        return -10;
    }

    /* 9. Privileged iOS Darwin sandbox launch missing EXEC entitlement -> denied */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.example.iosapp";
    req.platform = KIRA_W45_APPLE_PLAT_IOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_IOS_IPA;
    req.action = KIRA_W45_TOOL_IOS_SANDBOX_LAUNCH;
    req.macho_magic = KIRA_W45_MACHO_MAGIC_64;
    req.granted_entitlements = KIRA_W45_ENT_IOS_SANDBOX_READ;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;

    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed ||
        dec.missing_entitlements != KIRA_W45_ENT_IOS_SANDBOX_EXEC) {
        return -11;
    }

    /* 10. Privileged iOS launch with full entitlements & clean taint -> allowed */
    req.granted_entitlements =
        KIRA_W45_ENT_IOS_SANDBOX_READ | KIRA_W45_ENT_IOS_SANDBOX_EXEC;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed ||
        dec.route_class != KIRA_W45_ROUTE_PRIVILEGED_EXEC) {
        return -12;
    }

    /* 11. Invalid Mach-O magic on iOS .ipa -> denied */
    req.macho_magic = 0x12345678u;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_INVALID_MACHO_MAGIC ||
        dec.allowed) {
        return -13;
    }

    /* 12. Platform mismatch -> denied */
    req.macho_magic = KIRA_W45_MACHO_MAGIC_64;
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_PLATFORM_MISMATCH ||
        dec.allowed) {
        return -14;
    }

    /* 13. Policy entitlement ceiling enforcement */
    if (kira_w45_apple_mcp_init(&restricted_router,
                                KIRA_W45_ENT_MACOS_COREML_META,
                                true) != KIRA_W45_MCP_OK) {
        return -15;
    }
    memset(&req, 0, sizeof(req));
    req.bundle_id = "io.kiraos.coreml.ane";
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_COREML_GGUF;
    req.action = KIRA_W45_TOOL_MACOS_DISPATCH_COREML_GGUF;
    req.granted_entitlements =
        KIRA_W45_ENT_MACOS_COREML_META | KIRA_W45_ENT_APPLE_NEURAL_ENGINE;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;

    if (kira_w45_apple_mcp_authorize_call(&restricted_router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.missing_entitlements != KIRA_W45_ENT_APPLE_NEURAL_ENGINE) {
        return -16;
    }

    /* 14. Verify router telemetry counters */
    if (router.total_authorized != 5u ||
        router.total_denied != 4u ||
        router.total_taint_blocks != 1u ||
        router.total_entitlement_blocks != 1u) {
        return -17;
    }

    /* 15. Cross-platform artifact confusion on Darwin Keychain query -> denied */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.apple.keychainaccess";
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_IOS_IPA;
    req.action = KIRA_W45_TOOL_DARWIN_KEYCHAIN_QUERY;
    req.macho_magic = KIRA_W45_MACHO_MAGIC_64;
    req.granted_entitlements = KIRA_W45_ENT_DARWIN_KEYCHAIN;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;

    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_ARTIFACT_MISMATCH ||
        dec.allowed) {
        return -18;
    }

    /* 16. Adversarial TCC bypass: Keychain without explicit Keychain entitlement -> denied */
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_MACOS_APP;
    req.granted_entitlements = KIRA_W45_ENT_MACOS_EXEC_PRIVILEGED |
                               KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed ||
        dec.missing_entitlements != KIRA_W45_ENT_DARWIN_KEYCHAIN) {
        return -19;
    }

    /* 17. Adversarial TCC bypass: Camera without Camera entitlement -> denied; with Camera + codesign -> allowed */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.apple.FaceTime";
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_MACOS_APP;
    req.action = KIRA_W45_TOOL_DARWIN_TCC_CAMERA;
    req.macho_magic = KIRA_W45_MACHO_MAGIC_64;
    req.granted_entitlements = KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed ||
        dec.missing_entitlements != KIRA_W45_ENT_DARWIN_TCC_CAMERA) {
        return -20;
    }
    req.granted_entitlements =
        KIRA_W45_ENT_DARWIN_TCC_CAMERA | KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed ||
        dec.route_class != KIRA_W45_ROUTE_PRIVILEGED_EXEC) {
        return -21;
    }

    /* 18. Adversarial TCC bypass: Mic on iOS without codesign or without sandbox read -> denied */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.apple.VoiceMemos";
    req.platform = KIRA_W45_APPLE_PLAT_IOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_IOS_IPA;
    req.action = KIRA_W45_TOOL_DARWIN_TCC_MIC;
    req.macho_magic = KIRA_W45_MACHO_FAT_MAGIC;
    req.granted_entitlements = KIRA_W45_ENT_DARWIN_TCC_MIC;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed ||
        dec.missing_entitlements != KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED) {
        return -22;
    }
    /* With Mic + codesign but missing iOS sandbox read under strict_darwin_sandbox -> denied */
    req.granted_entitlements =
        KIRA_W45_ENT_DARWIN_TCC_MIC | KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed ||
        dec.missing_entitlements != KIRA_W45_ENT_IOS_SANDBOX_READ) {
        return -23;
    }
    req.granted_entitlements |= KIRA_W45_ENT_IOS_SANDBOX_READ;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed) {
        return -24;
    }

    /* 19. Adversarial TCC bypass: FullDisk denied on iOS and denied on macOS without entitlement */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.apple.Terminal";
    req.platform = KIRA_W45_APPLE_PLAT_IOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_IOS_IPA;
    req.action = KIRA_W45_TOOL_DARWIN_TCC_FULL_DISK;
    req.macho_magic = KIRA_W45_MACHO_MAGIC_64;
    req.granted_entitlements =
        KIRA_W45_ENT_DARWIN_TCC_FULL_DISK | KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED |
        KIRA_W45_ENT_IOS_SANDBOX_READ;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_PLATFORM_MISMATCH ||
        dec.allowed) {
        return -25;
    }
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_MACOS_APP;
    req.granted_entitlements = KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed ||
        dec.missing_entitlements != KIRA_W45_ENT_DARWIN_TCC_FULL_DISK) {
        return -26;
    }
    req.granted_entitlements |= KIRA_W45_ENT_DARWIN_TCC_FULL_DISK;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed) {
        return -27;
    }

    /* 20. Unsigned .app / .ipa AppIntents fail closed (missing codesign, unsigned taint, or missing Mach-O) */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.example.UnsignedIntentApp";
    req.platform = KIRA_W45_APPLE_PLAT_MACOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_MACOS_APP;
    req.action = KIRA_W45_TOOL_APPLE_APPINTENT_INVOKE;
    req.macho_magic = KIRA_W45_MACHO_MAGIC_64;
    req.granted_entitlements = KIRA_W45_ENT_MACOS_INSPECT_BUNDLE;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed ||
        dec.missing_entitlements != KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED) {
        return -28;
    }
    /* Unsigned bundle taint fails closed even on read-only .app / .ipa inspection */
    req.action = KIRA_W45_TOOL_MACOS_INSPECT_APP;
    req.taint_mask = KIRA_W45_TAINT_UNSIGNED_BUNDLE;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_TAINT_DENIED ||
        dec.allowed) {
        return -29;
    }
    /* Unsigned .ipa AppIntent with missing Mach-O magic fails closed */
    memset(&req, 0, sizeof(req));
    req.bundle_id = "com.example.UnsignedIpaIntent";
    req.platform = KIRA_W45_APPLE_PLAT_IOS;
    req.artifact_kind = KIRA_W45_APPLE_ARTIFACT_IOS_IPA;
    req.action = KIRA_W45_TOOL_APPLE_APPINTENT_INVOKE;
    req.macho_magic = 0u;
    req.granted_entitlements =
        KIRA_W45_ENT_APPLE_CODESIGN_VERIFIED | KIRA_W45_ENT_IOS_SANDBOX_READ;
    req.taint_mask = KIRA_W45_TAINT_CLEAN;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_INVALID_MACHO_MAGIC ||
        dec.allowed) {
        return -30;
    }
    /* Signed .ipa AppIntent with valid Mach-O & sandbox read -> allowed */
    req.macho_magic = KIRA_W45_MACHO_FAT_MAGIC;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) != KIRA_W45_MCP_OK ||
        !dec.allowed ||
        dec.route_class != KIRA_W45_ROUTE_PRIVILEGED_EXEC) {
        return -31;
    }

    /* 21. Unknown taint bits and forged high entitlement bits fail closed */
    req.taint_mask = 0x80000000u;
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_TAINT_DENIED ||
        dec.allowed) {
        return -32;
    }
    req.taint_mask = KIRA_W45_TAINT_CLEAN;
    req.granted_entitlements = 0xFFFFF800u; /* only undefined high bits */
    if (kira_w45_apple_mcp_authorize_call(&router, &req, &dec) !=
            KIRA_W45_MCP_ERR_MISSING_ENTITLEMENT ||
        dec.allowed) {
        return -33;
    }

    return 0;
}
