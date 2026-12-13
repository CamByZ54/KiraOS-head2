#ifndef KIRA_WIREGUARD_NOISE_H
#define KIRA_WIREGUARD_NOISE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_WGN_OK          0
#define KIRA_WGN_ERR_INVALID -1

/* RFC 7693 BLAKE2s & WireGuard Noise_IKpsk2 sizing constants */
#define KIRA_WGN_BLAKE2S_BLOCK_LEN 64U
#define KIRA_WGN_BLAKE2S_OUT_LEN   32U
#define KIRA_WGN_BLAKE2S_KEY_LEN   32U
#define KIRA_WGN_HASH_LEN          32U
#define KIRA_WGN_KEY_LEN           32U

/* WireGuard whitepaper Section 5.4.1 protocol constants */
#define KIRA_WGN_CONSTRUCTION "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
#define KIRA_WGN_IDENTIFIER   "WireGuard v1 zx2c4 Jason@zx2c4.com"

/* Streaming RFC 7693 BLAKE2s context (zero heap) */
typedef struct {
    uint32_t h[8];
    uint32_t t[2];
    uint8_t  buf[KIRA_WGN_BLAKE2S_BLOCK_LEN];
    size_t   buflen;
    size_t   outlen;
} kira_wgn_blake2s_ctx_t;

/* Noise_IKpsk2 symmetric transcript and chaining-key state */
typedef struct {
    uint8_t chaining_key[KIRA_WGN_KEY_LEN];
    uint8_t hash[KIRA_WGN_HASH_LEN];
} kira_wgn_state_t;

/* Constant-time utilities */
void kira_wgn_memzero(void *ptr, size_t len);
bool kira_wgn_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* RFC 7693 BLAKE2s streaming and one-shot APIs */
int kira_wgn_blake2s_init(kira_wgn_blake2s_ctx_t *ctx,
                          const uint8_t *key, size_t key_len,
                          size_t out_len);
int kira_wgn_blake2s_update(kira_wgn_blake2s_ctx_t *ctx,
                            const uint8_t *in, size_t in_len);
int kira_wgn_blake2s_final(kira_wgn_blake2s_ctx_t *ctx,
                           uint8_t *out, size_t out_len);
int kira_wgn_blake2s(const uint8_t *key, size_t key_len,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_len);

/* WireGuard whitepaper Section 5.4: HMAC-BLAKE2s and HKDF-BLAKE2s (KDF1/2/3) */
int kira_wgn_hmac_blake2s(const uint8_t *key, size_t key_len,
                          const uint8_t *in, size_t in_len,
                          uint8_t out[KIRA_WGN_HASH_LEN]);

int kira_wgn_kdf1(const uint8_t key[KIRA_WGN_KEY_LEN],
                  const uint8_t *input, size_t input_len,
                  uint8_t out1[KIRA_WGN_KEY_LEN]);

int kira_wgn_kdf2(const uint8_t key[KIRA_WGN_KEY_LEN],
                  const uint8_t *input, size_t input_len,
                  uint8_t out1[KIRA_WGN_KEY_LEN],
                  uint8_t out2[KIRA_WGN_KEY_LEN]);

int kira_wgn_kdf3(const uint8_t key[KIRA_WGN_KEY_LEN],
                  const uint8_t *input, size_t input_len,
                  uint8_t out1[KIRA_WGN_KEY_LEN],
                  uint8_t out2[KIRA_WGN_KEY_LEN],
                  uint8_t out3[KIRA_WGN_KEY_LEN]);

/* Noise_IKpsk2 SymmetricState transitions */
int  kira_wgn_state_init(kira_wgn_state_t *state);
void kira_wgn_state_zero(kira_wgn_state_t *state);

int kira_wgn_mix_hash(kira_wgn_state_t *state,
                      const uint8_t *data, size_t data_len);

/*
 * MixKey:
 *   - If key_out == NULL: chaining_key = KDF1(chaining_key, ikm)
 *   - If key_out != NULL: (chaining_key, key_out) = KDF2(chaining_key, ikm)
 */
int kira_wgn_mix_key(kira_wgn_state_t *state,
                     const uint8_t *ikm, size_t ikm_len,
                     uint8_t *key_out);

/*
 * MixKeyAndHash (Noise_IKpsk2 preshared key step):
 *   (chaining_key, tau, key_out) = KDF3(chaining_key, psk)
 *   hash = Hash(hash || tau)
 */
int kira_wgn_mix_key_and_hash(kira_wgn_state_t *state,
                              const uint8_t *psk, size_t psk_len,
                              uint8_t key_out[KIRA_WGN_KEY_LEN]);

/*
 * Split (WireGuard Section 5.4.5 transport key derivation):
 *   (send_key_out, recv_key_out) = KDF2(chaining_key, empty)
 */
int kira_wgn_split(const kira_wgn_state_t *state,
                   uint8_t send_key_out[KIRA_WGN_KEY_LEN],
                   uint8_t recv_key_out[KIRA_WGN_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WIREGUARD_NOISE_H */
