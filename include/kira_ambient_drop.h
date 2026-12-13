#ifndef KIRA_AMBIENT_DROP_H
#define KIRA_AMBIENT_DROP_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — K8 KiraAmbientDrop + KiraIntentGate (RFC-W27-T2)
 * Pure C11, zero external dependencies.
 */

#define KIRA_DROP_CAPSULE_MAGIC      0x4B445250U /* "KDRP" */
#define KIRA_DROP_CAPSULE_VERSION    1U
#define KIRA_DROP_MAX_PAYLOAD        262144U     /* 256 KiB cap */
#define KIRA_INTENT_ARMING_DELAY_NS  350000000ULL /* 350 ms anti-clickjacking */

typedef enum {
    KIRA_PROV_TRUSTED_LOCAL = 1,
    KIRA_PROV_UNTRUSTED_EXT = 2
} kira_prov_trust_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t session_epoch;
    uint64_t created_mono_ns;
    uint32_t origin_trust;
    uint32_t payload_len;
    char mime[64];
    uint8_t capsule_sha256[32];
    char label[104];
} kira_drop_capsule_hdr_t;

_Static_assert(sizeof(kira_drop_capsule_hdr_t) == 232U, "kira_drop_capsule_hdr_t must be 232B");

typedef struct {
    uint8_t capsule_sha256[32];
    uint32_t tool_id;
    uint64_t session_epoch;
    uint64_t shown_mono_ns;
    uint64_t approve_mono_ns;
    uint64_t exp_mono_ns;
    uint64_t input_serial;
    uint8_t args_sha256[32];
    uint8_t hmac_tag[32];
} kira_intent_approval_t;

/*
 * Validate Wayland DnD origin trust against offered MIME type.
 * Hard-rejects "text/uri-list" from KIRA_PROV_UNTRUSTED_EXT with -EACCES.
 * Allows "text/plain", "text/plain;charset=utf-8", "text/markdown" from any
 * valid origin, and "text/uri-list" only from KIRA_PROV_TRUSTED_LOCAL.
 */
int kira_wldnd_validate_origin_mime(uint32_t origin_trust, const char *mime);

/*
 * Ingest an ambient drop buffer into a sealed memfd (F_SEAL_WRITE |
 * F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL), rewound to offset 0, and
 * populate out_hdr with provenance metadata and SHA-256 digest.
 */
int kira_ambient_drop_ingest_buf(const uint8_t *data, size_t len,
                                 uint32_t origin_trust, const char *mime,
                                 uint64_t session_epoch, uint64_t now_ns,
                                 int *out_memfd,
                                 kira_drop_capsule_hdr_t *out_hdr);

/*
 * Sign an intent approval request using HMAC-SHA256 over canonical fields.
 * Enforces the 350 ms anti-clickjacking arming delay (-EAGAIN if too early)
 * and approval expiry (approve_mono_ns <= exp_mono_ns).
 */
int kira_intent_gate_sign(const uint8_t k_comp_ai[32],
                          kira_intent_approval_t *req);

/*
 * Verify an intent approval request against k_comp_ai, expected_epoch,
 * anti-clickjacking arming delay, expiry relative to now_ns, and HMAC tag.
 */
int kira_intent_gate_verify(const uint8_t k_comp_ai[32],
                            const kira_intent_approval_t *req,
                            uint64_t expected_epoch, uint64_t now_ns);

/* Self-test exercising MIME validation, sealed memfd ingestion, and IntentGate. */
int kira_ambient_drop_selftest(void);

#endif /* KIRA_AMBIENT_DROP_H */
