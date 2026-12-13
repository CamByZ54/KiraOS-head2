#ifndef KIRA_TCC_AUDIT_H
#define KIRA_TCC_AUDIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Unified privacy capability bits (macOS TCC + Android Runtime + Linux Landlock) */
#define KIRA_TCC_CAMERA     (1u << 0)
#define KIRA_TCC_MIC        (1u << 1)
#define KIRA_TCC_SCREEN     (1u << 2)
#define KIRA_TCC_FULL_DISK  (1u << 3)
#define KIRA_TCC_KEYCHAIN   (1u << 4)
#define KIRA_TCC_A11Y       (1u << 5)

#define KIRA_TCC_PERM_ALL   (KIRA_TCC_CAMERA | KIRA_TCC_MIC | KIRA_TCC_SCREEN | \
                             KIRA_TCC_FULL_DISK | KIRA_TCC_KEYCHAIN | KIRA_TCC_A11Y)

/* Bounded table and tamper-evident audit ring sizes (zero heap, 0 B .bss) */
#define KIRA_TCC_MAX_GRANTS 32u
#define KIRA_TCC_AUDIT_RING 32u
#define KIRA_TCC_APP_ID_MAX 64u

/* Audit event types & N230/M12 overflow policies */
#define KIRA_TCC_EVT_NONE                  0u
#define KIRA_TCC_EVT_GRANT                 1u
#define KIRA_TCC_EVT_REVOKE                2u
#define KIRA_TCC_EVT_DISCARD_SENTINEL      3u
#define KIRA_TCC_OVERFLOW_DISCARD_SENTINEL 0u
#define KIRA_TCC_OVERFLOW_FAIL_DENY        1u

/* Status / error codes */
#define KIRA_TCC_OK             0
#define KIRA_TCC_ERR_INVAL     -1
#define KIRA_TCC_ERR_FULL      -2
#define KIRA_TCC_ERR_NOENT     -3
#define KIRA_TCC_ERR_TAMPER    -4
#define KIRA_TCC_ERR_AUDIT_FULL -5

typedef struct kira_se_token {
    uint64_t priv_removed;
    uint64_t restricted_mask;
    uint32_t uid;
    uint32_t generation;
} kira_se_token_t;

typedef struct kira_tcc_grant {
    uint32_t uid;
    uint32_t perm_mask;
    uint64_t expires_ms; /* 0 = no expiry; otherwise valid while now_ms < expires_ms */
    uint64_t rev_gen;    /* monotonically increasing revocation generation */
    uint8_t  in_use;
    char     app_id[KIRA_TCC_APP_ID_MAX];
} kira_tcc_grant_t;

typedef struct kira_tcc_audit_rec {
    uint64_t seq;        /* 1-based monotonic sequence number */
    uint64_t prev_hash;  /* hash of previous record (or genesis seed for seq 1) */
    uint64_t hash;       /* FNV-1a + mix hash over all record fields */
    uint64_t rev_gen;
    uint64_t expires_ms;
    uint32_t uid;
    uint32_t perm_mask;
    uint32_t event_type;
    uint32_t overflow_policy;
    uint32_t discarded_count;
    char     app_id[KIRA_TCC_APP_ID_MAX];
} kira_tcc_audit_rec_t;

typedef struct kira_tcc_broker {
    kira_tcc_grant_t     grants[KIRA_TCC_MAX_GRANTS];
    kira_tcc_audit_rec_t audit[KIRA_TCC_AUDIT_RING];
    uint64_t             global_rev_gen;
    uint64_t             audit_seq;
    uint64_t             chain_head_hash;
    uint64_t             chain_base_hash;
    uint64_t             consumed_seq;
    uint32_t             audit_count;
    uint32_t             overflow_policy;
    uint32_t             discarded_count;
    uint32_t             initialized;
} kira_tcc_broker_t;

int kira_tcc_init(kira_tcc_broker_t *b);
int kira_tcc_set_overflow_policy(kira_tcc_broker_t *b, uint32_t policy);
int kira_tcc_audit_consume(kira_tcc_broker_t *b, uint64_t up_to_seq);
int kira_tcc_grant(kira_tcc_broker_t *b, uint32_t uid, const char *app_id,
                   uint32_t perm_mask, uint64_t expires_ms, uint64_t *out_rev_gen);
int kira_tcc_check(const kira_tcc_broker_t *b, uint32_t uid, const char *app_id,
                   uint32_t perm_bit, uint64_t now_ms, uint64_t client_rev_gen);
int kira_tcc_revoke(kira_tcc_broker_t *b, uint32_t uid, const char *app_id,
                    uint32_t perm_mask);
int kira_tcc_verify_audit_chain(const kira_tcc_broker_t *b);
void kira_se_token_init(kira_se_token_t *tok, uint32_t uid, uint64_t initial_mask);
int kira_se_token_drop_priv(kira_se_token_t *tok, uint64_t drop_mask);
int kira_se_token_has_priv(const kira_se_token_t *tok, uint64_t priv_bit);
int kira_tcc_audit_selftest(void);
int kira_tcc_audit_w48_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TCC_AUDIT_H */
