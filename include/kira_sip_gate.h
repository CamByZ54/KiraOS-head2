#ifndef KIRA_SIP_GATE_H
#define KIRA_SIP_GATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N166 Kira-SIPGate (Wave 41 Core & Security):
 * Clean-room macOS Sequoia/Tahoe 26 SIP csr_config_t policy bitmask,
 * AMFI entitlement & 32-byte fs-verity digest allowlist, and synchronous
 * fanotify pre-content/permission AUTH gate with fail-closed timeout and
 * dual-core self-recursion deadlock guard.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */

#define KIRA_SIP_MAGIC                  0x4B534950u /* "KSIP" */
#define KIRA_SIP_DIGEST_LEN             32u
#define KIRA_SIP_MAX_ALLOWLIST          32u
#define KIRA_SIP_MAX_PENDING            16u
#define KIRA_SIP_MAX_PATH_LEN           256u
#define KIRA_SIP_PATH_HINT_LEN          48u
#define KIRA_SIP_MAX_CORES              2u

#define KIRA_SIP_DEFAULT_TIMEOUT_MS     250u
#define KIRA_SIP_MAX_TIMEOUT_MS         5000u

/* Clean-room fanotify AUTH response codes (matches Linux FAN_ALLOW / FAN_DENY). */
#define KIRA_FAN_ALLOW                  0x01u
#define KIRA_FAN_DENY                   0x02u

/*
 * Clean-room macOS Sequoia/Tahoe 26 SIP CSR configuration bitmask.
 * Zero bits set = strictest enforcing policy (all protections active).
 */
typedef uint32_t kira_csr_config_t;

#define KIRA_CSR_ENFORCING_DEFAULT                 0x00000000u
#define KIRA_CSR_ALLOW_UNTRUSTED_KEXTS             (1u << 0)
#define KIRA_CSR_ALLOW_UNRESTRICTED_FS             (1u << 1)
#define KIRA_CSR_ALLOW_TASK_FOR_PID                (1u << 2)
#define KIRA_CSR_ALLOW_KERNEL_DEBUGGER             (1u << 3)
#define KIRA_CSR_ALLOW_APPLE_INTERNAL              (1u << 4)
#define KIRA_CSR_ALLOW_UNRESTRICTED_DTRACE         (1u << 5)
#define KIRA_CSR_ALLOW_UNRESTRICTED_NVRAM          (1u << 6)
#define KIRA_CSR_ALLOW_DEVICE_CONFIGURATION        (1u << 7)
#define KIRA_CSR_ALLOW_ANY_RECOVERY_OS             (1u << 8)
#define KIRA_CSR_ALLOW_UNAPPROVED_KEXTS            (1u << 9)
#define KIRA_CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE  (1u << 10)
#define KIRA_CSR_ALLOW_UNAUTHENTICATED_ROOT        (1u << 11)
#define KIRA_CSR_ALLOW_RESEARCH_GUESTS             (1u << 12)
#define KIRA_CSR_VALID_FLAGS                       0x00001FFFu

/* Clean-room AMFI entitlement bitmask. */
typedef uint64_t kira_amfi_entitlement_t;

#define KIRA_AMFI_ENT_NONE                         0ULL
#define KIRA_AMFI_ENT_EXEC_SIGNED                  (1ULL << 0)
#define KIRA_AMFI_ENT_ALLOW_JIT                    (1ULL << 1)
#define KIRA_AMFI_ENT_ALLOW_UNSIGNED_MEM           (1ULL << 2)
#define KIRA_AMFI_ENT_ALLOW_DYLD_ENV               (1ULL << 3)
#define KIRA_AMFI_ENT_DISABLE_LIB_VAL              (1ULL << 4)
#define KIRA_AMFI_ENT_GET_TASK_ALLOW               (1ULL << 5)
#define KIRA_AMFI_ENT_PLATFORM_BINARY              (1ULL << 6)
#define KIRA_AMFI_ENT_PROTECTED_FS_WRITE           (1ULL << 7)
#define KIRA_AMFI_ENT_SYSTEM_EXTENSION             (1ULL << 8)
#define KIRA_AMFI_ENT_VALID_MASK                   0x00000000000001FFULL

/* Allowlist entry flags. */
#define KIRA_SIP_ALLOW_FLAG_ACTIVE                 (1u << 0)
#define KIRA_SIP_ALLOW_FLAG_PLATFORM               (1u << 1)
#define KIRA_SIP_ALLOW_FLAG_REVOKED                (1u << 2)

/* CodeDirectory enforcement flags and limits. */
#define KIRA_CS_HARD                               0x00000100u
#define KIRA_CS_KILL                               0x00000200u
#define KIRA_CS_RESTRICT                           0x00000800u
#define KIRA_CS_VALID_FLAGS                        (KIRA_CS_HARD | KIRA_CS_KILL | KIRA_CS_RESTRICT)

#define KIRA_CODEDIR_MAGIC                         0x4B434452u /* "KCDR" */
#define KIRA_CODEDIR_PAGE_SIZE                     4096u
#define KIRA_CODEDIR_MAX_ENTITLEMENTS              8u

/* Memory protection flags (bit-compatible with POSIX PROT_READ/WRITE/EXEC). */
#define KIRA_PROT_READ                             0x1u
#define KIRA_PROT_WRITE                            0x2u
#define KIRA_PROT_EXEC                             0x4u
#define KIRA_PROT_VALID_MASK                       (KIRA_PROT_READ | KIRA_PROT_WRITE | KIRA_PROT_EXEC)

typedef enum {
    KIRA_SIP_OK = 0,
    KIRA_SIP_ERR_INVAL = -1,
    KIRA_SIP_ERR_LOCKED = -2,
    KIRA_SIP_ERR_FULL = -3,
    KIRA_SIP_ERR_EXISTS = -4,
    KIRA_SIP_ERR_NOT_FOUND = -5,
    KIRA_SIP_ERR_OVERFLOW = -6,
    KIRA_SIP_ERR_DENIED = -7
} kira_sip_status_t;

typedef enum {
    KIRA_SIP_OP_READ_PERM = 1,
    KIRA_SIP_OP_WRITE_PERM = 2,
    KIRA_SIP_OP_EXEC_PERM = 3,
    KIRA_SIP_OP_PRE_CONTENT = 4
} kira_sip_op_t;

typedef enum {
    KIRA_SIP_DECISION_DENY = 0,
    KIRA_SIP_DECISION_ALLOW = 1
} kira_sip_decision_t;

typedef enum {
    KIRA_SIP_REASON_INVALID_INPUT = 0,
    KIRA_SIP_REASON_ALLOWED = 1,
    KIRA_SIP_REASON_SELF_PID_BYPASS = 2,
    KIRA_SIP_REASON_RECURSION_BYPASS = 3,
    KIRA_SIP_REASON_VERITY_ALLOWLIST_MATCH = 4,
    KIRA_SIP_REASON_CSR_OVERRIDE_ALLOW = 5,
    KIRA_SIP_REASON_TIMEOUT_FAIL_CLOSED = 6,
    KIRA_SIP_REASON_OVERFLOW_FAIL_CLOSED = 7,
    KIRA_SIP_REASON_SIP_PROTECTED_PATH = 8,
    KIRA_SIP_REASON_AMFI_DIGEST_DENY = 9,
    KIRA_SIP_REASON_AMFI_ENTITLEMENT_DENY = 10,
    KIRA_SIP_REASON_INVALID_PATH = 11
} kira_sip_reason_t;

typedef struct {
    uint8_t                 digest[KIRA_SIP_DIGEST_LEN];
    kira_amfi_entitlement_t entitlements;
    uint32_t                flags;
    uint32_t                reserved;
    char                    path_hint[KIRA_SIP_PATH_HINT_LEN];
} kira_sip_allow_entry_t;

typedef struct {
    int32_t                 pid;
    uint32_t                uid;
    uint32_t                core_id;
    uint32_t                op;
    uint64_t                event_ts_ms;
    kira_amfi_entitlement_t required_entitlements;
    uint8_t                 verity_digest[KIRA_SIP_DIGEST_LEN];
    bool                    has_verity_digest;
    char                    path[KIRA_SIP_MAX_PATH_LEN];
} kira_sip_fanotify_event_t;

typedef struct {
    kira_sip_decision_t     decision;
    uint32_t                fan_response;
    kira_sip_reason_t       reason;
    bool                    is_protected_path;
    kira_amfi_entitlement_t granted_entitlements;
} kira_sip_response_t;

typedef struct {
    uint64_t total_evals;
    uint64_t total_allowed;
    uint64_t total_denied;
    uint64_t self_bypass_count;
    uint64_t recursion_bypass_count;
    uint64_t timeout_deny_count;
    uint64_t overflow_deny_count;
    uint64_t sip_path_deny_count;
    uint64_t amfi_deny_count;
    uint64_t verity_allow_count;
    uint64_t csr_override_allow_count;
} kira_sip_stats_t;

typedef struct {
    uint32_t                  magic;
    kira_csr_config_t         csr_config;
    bool                      csr_locked;
    int32_t                   self_pid;
    int32_t                   worker_pids[KIRA_SIP_MAX_CORES];
    uint32_t                  active_core_mask;
    uint32_t                  timeout_ms;
    uint32_t                  allow_count;
    uint32_t                  pending_head;
    uint32_t                  pending_count;
    kira_sip_stats_t          stats;
    kira_sip_allow_entry_t    allowlist[KIRA_SIP_MAX_ALLOWLIST];
    kira_sip_fanotify_event_t pending[KIRA_SIP_MAX_PENDING];
} kira_sip_gate_t;

typedef struct {
    uint32_t key_hash;
    uint8_t  bool_val;
    uint8_t  reserved[3];
} kira_codedir_ent_entry_t;

typedef struct {
    uint32_t                 magic;
    uint32_t                 cs_flags;
    uint32_t                 page_size;
    uint32_t                 entitlement_count;
    uint8_t                  cdhash[KIRA_SIP_DIGEST_LEN];
    bool                     der_parsed;
    uint8_t                  reserved[3];
    kira_codedir_ent_entry_t entitlements[KIRA_CODEDIR_MAX_ENTITLEMENTS];
} kira_codedir_ctx_t;

_Static_assert(sizeof(kira_sip_allow_entry_t) == 96u,
               "kira_sip_allow_entry_t must remain 96 B");
_Static_assert(sizeof(kira_sip_gate_t) <= 12288u,
               "kira_sip_gate_t caller-owned footprint cap");
_Static_assert(sizeof(kira_codedir_ctx_t) <= 512u,
               "kira_codedir_ctx_t caller-owned footprint cap");

/* Initialize caller-owned Kira-SIPGate state (0 B static .bss). */
int kira_sip_gate_init(kira_sip_gate_t *gate,
                       int32_t self_pid,
                       kira_csr_config_t initial_csr,
                       uint32_t timeout_ms);

/* Register a dual-core AUTH worker PID (core_id in [0, KIRA_SIP_MAX_CORES)). */
int kira_sip_register_worker_pid(kira_sip_gate_t *gate,
                                 uint32_t core_id,
                                 int32_t worker_pid);

/* Mark a core as actively inside a synchronous AUTH critical section. */
int kira_sip_core_enter(kira_sip_gate_t *gate, uint32_t core_id);
int kira_sip_core_leave(kira_sip_gate_t *gate, uint32_t core_id);

/* Update or one-way lock SIP csr_config_t policy bitmask. */
int kira_sip_set_csr_config(kira_sip_gate_t *gate, kira_csr_config_t csr_config);
int kira_sip_lock_csr(kira_sip_gate_t *gate);
bool kira_sip_csr_check(const kira_sip_gate_t *gate, kira_csr_config_t mask);

/* Constant-time 32-byte fs-verity digest equality check. */
bool kira_sip_ct_digest_eq(const uint8_t a[KIRA_SIP_DIGEST_LEN],
                           const uint8_t b[KIRA_SIP_DIGEST_LEN]);

/* Normalize an absolute path and check against SIP protected prefixes. */
int kira_sip_normalize_path(const char *raw_path, char *out_buf, size_t out_cap);
int kira_sip_validate_canonical_path(const char *raw_path,
                                     size_t raw_len,
                                     char *out_buf,
                                     size_t out_cap);
bool kira_sip_is_protected_path(const char *raw_path);

/* AMFI entitlement & 32-byte fs-verity digest allowlist management. */
int kira_sip_allowlist_add(kira_sip_gate_t *gate,
                           const uint8_t digest[KIRA_SIP_DIGEST_LEN],
                           kira_amfi_entitlement_t entitlements,
                           uint32_t flags,
                           const char *path_hint);

int kira_sip_allowlist_revoke(kira_sip_gate_t *gate,
                              const uint8_t digest[KIRA_SIP_DIGEST_LEN]);

int kira_sip_verify_digest(const kira_sip_gate_t *gate,
                           const uint8_t digest[KIRA_SIP_DIGEST_LEN],
                           kira_amfi_entitlement_t required_entitlements,
                           kira_amfi_entitlement_t *out_granted);

/* Synchronous fanotify pre-content / permission AUTH evaluation. */
int kira_sip_evaluate_event(kira_sip_gate_t *gate,
                            const kira_sip_fanotify_event_t *ev,
                            uint64_t now_ms,
                            kira_sip_response_t *out_resp);

/* Bounded pending AUTH queue with fail-closed overflow protection. */
int kira_sip_enqueue_pending(kira_sip_gate_t *gate,
                             const kira_sip_fanotify_event_t *ev);

int kira_sip_drain_pending(kira_sip_gate_t *gate,
                           uint64_t now_ms,
                           kira_sip_response_t *out_resps,
                           size_t max_resps,
                           size_t *out_count);

/* Deterministic FNV-1a 32-bit key hash for DER/XML entitlement parity. */
uint32_t kira_codedir_hash_key(const uint8_t *key, size_t key_len);

/* CodeDirectory context initialization, DER parsing, parity, page hash, and JIT W^X gate. */
int kira_codedir_init(kira_codedir_ctx_t *ctx,
                      const uint8_t cdhash[KIRA_SIP_DIGEST_LEN],
                      uint32_t cs_flags);

int kira_codedir_parse_der_entitlements(kira_codedir_ctx_t *ctx,
                                        const uint8_t *der,
                                        size_t der_len);

int kira_codedir_verify_xml_der_parity(const kira_codedir_ctx_t *ctx,
                                       const uint32_t *xml_key_hashes,
                                       const uint8_t *xml_bool_vals,
                                       size_t xml_count);

int kira_codedir_verify_page_fd(const kira_codedir_ctx_t *ctx,
                                int fd,
                                bool verity_measured,
                                const uint8_t *page_data,
                                size_t page_len,
                                const uint8_t expected_page_sha256[KIRA_SIP_DIGEST_LEN],
                                uint32_t *out_action);

int kira_codedir_jit_wx_gate(kira_amfi_entitlement_t ent,
                             uint32_t prot_flags,
                             bool dual_memfd_alias,
                             bool callback_allowlist_frozen,
                             bool is_third_party);

/* Self-contained unit & adversarial selftest; returns 0 on PASS. */
int kira_sip_gate_selftest(void);
int kira_seclave_sip_w48_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SIP_GATE_H */
