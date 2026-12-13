#ifndef KIRA_TLS13_KS_H
#define KIRA_TLS13_KS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_TLS13_HASH_LEN         32u
#define KIRA_TLS13_SHA256_BLOCK_LEN 64u
#define KIRA_TLS13_MAX_OKM_LEN      (255u * KIRA_TLS13_HASH_LEN)
#define KIRA_TLS13_MAX_LABEL_LEN    249u /* 255 - strlen("tls13 ") */
#define KIRA_TLS13_MAX_CONTEXT_LEN  255u

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buffer[KIRA_TLS13_SHA256_BLOCK_LEN];
    size_t   buf_len;
} kira_tls13_sha256_ctx_t;

/* RFC 8446 Section 7.1 TLS 1.3 Key Schedule State */
typedef struct {
    uint8_t early_secret[KIRA_TLS13_HASH_LEN];
    uint8_t handshake_secret[KIRA_TLS13_HASH_LEN];
    uint8_t master_secret[KIRA_TLS13_HASH_LEN];
    uint8_t client_hs_traffic_secret[KIRA_TLS13_HASH_LEN];
    uint8_t server_hs_traffic_secret[KIRA_TLS13_HASH_LEN];
    uint8_t client_app_traffic_secret[KIRA_TLS13_HASH_LEN];
    uint8_t server_app_traffic_secret[KIRA_TLS13_HASH_LEN];
    uint8_t client_finished_key[KIRA_TLS13_HASH_LEN];
    uint8_t server_finished_key[KIRA_TLS13_HASH_LEN];
    kira_tls13_sha256_ctx_t transcript;
} kira_tls13_ks_t;

/* Self-contained SHA-256 and HMAC-SHA256 primitives */
void kira_tls13_sha256_init(kira_tls13_sha256_ctx_t *ctx);
void kira_tls13_sha256_update(kira_tls13_sha256_ctx_t *ctx,
                              const uint8_t *data, size_t len);
void kira_tls13_sha256_final(kira_tls13_sha256_ctx_t *ctx,
                             uint8_t out[KIRA_TLS13_HASH_LEN]);
void kira_tls13_sha256(const uint8_t *data, size_t len,
                       uint8_t out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_hmac_sha256(const uint8_t *key, size_t key_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t out[KIRA_TLS13_HASH_LEN]);

/* RFC 5869 HKDF (HMAC-SHA256) */
int kira_tls13_hkdf_extract(const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len,
                            uint8_t prk_out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_hkdf_expand(const uint8_t *prk, size_t prk_len,
                           const uint8_t *info, size_t info_len,
                           uint8_t *okm_out, size_t okm_len);

/* RFC 8446 Section 7.1 HKDF-Expand-Label & Derive-Secret */
int kira_tls13_hkdf_expand_label(const uint8_t secret[KIRA_TLS13_HASH_LEN],
                                 const char *label,
                                 const uint8_t *context, size_t ctx_len,
                                 uint8_t *out, size_t out_len);

int kira_tls13_derive_secret(const uint8_t secret[KIRA_TLS13_HASH_LEN],
                             const char *label,
                             const uint8_t *messages, size_t messages_len,
                             uint8_t out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_derive_secret_from_hash(const uint8_t secret[KIRA_TLS13_HASH_LEN],
                                       const char *label,
                                       const uint8_t transcript_hash[KIRA_TLS13_HASH_LEN],
                                       uint8_t out[KIRA_TLS13_HASH_LEN]);

/* RFC 8446 Section 7.3 Traffic Key and IV Derivation */
int kira_tls13_derive_traffic_keys(const uint8_t traffic_secret[KIRA_TLS13_HASH_LEN],
                                   size_t key_len, size_t iv_len,
                                   uint8_t *key_out, uint8_t *iv_out);

/* RFC 8446 Section 7.1 / 7.2 / 4.4.4 Key Schedule Helpers */
int kira_tls13_early_secret(const uint8_t *psk, size_t psk_len,
                            uint8_t early_secret_out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_handshake_secret(const uint8_t early_secret[KIRA_TLS13_HASH_LEN],
                                const uint8_t *shared_secret, size_t shared_secret_len,
                                uint8_t handshake_secret_out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_master_secret(const uint8_t handshake_secret[KIRA_TLS13_HASH_LEN],
                             uint8_t master_secret_out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_finished_key(const uint8_t base_key[KIRA_TLS13_HASH_LEN],
                            uint8_t finished_key_out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_finished_mac(const uint8_t finished_key[KIRA_TLS13_HASH_LEN],
                            const uint8_t transcript_hash[KIRA_TLS13_HASH_LEN],
                            uint8_t verify_data_out[KIRA_TLS13_HASH_LEN]);

int kira_tls13_finished_verify(const uint8_t finished_key[KIRA_TLS13_HASH_LEN],
                               const uint8_t transcript_hash[KIRA_TLS13_HASH_LEN],
                               const uint8_t peer_verify_data[KIRA_TLS13_HASH_LEN]);

int kira_tls13_update_traffic_secret(const uint8_t traffic_secret[KIRA_TLS13_HASH_LEN],
                                     uint8_t next_secret_out[KIRA_TLS13_HASH_LEN]);

/* Securely wipe all secrets in a TLS 1.3 key-schedule struct */
void kira_tls13_ks_zeroize(kira_tls13_ks_t *ks);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TLS13_KS_H */
