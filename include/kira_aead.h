#ifndef KIRA_AEAD_H
#define KIRA_AEAD_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.0.0 RFC 8439 ChaCha20-Poly1305 AEAD Cipher
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - RFC 8439 Section 2.3/2.4 ChaCha20 block function & stream cipher
 *   - RFC 8439 Section 2.5 Poly1305 one-time authenticator (constant-time
 *     5x26-bit limb arithmetic, portable standard C11)
 *   - RFC 8439 Section 2.8 AEAD_CHACHA20_POLY1305 seal and open with
 *     constant-time tag verification and tamper rejection
 *   - Constant-time buffer comparison and volatile secure zeroization
 */

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 8439 ChaCha20-Poly1305 sizes (in bytes) */
#define KIRA_AEAD_KEY_SIZE    32U
#define KIRA_AEAD_NONCE_SIZE  12U
#define KIRA_AEAD_TAG_SIZE    16U
#define KIRA_AEAD_BLOCK_SIZE  64U

/* Status / error codes */
#define KIRA_AEAD_OK           0
#define KIRA_AEAD_ERR_ARGS    -1
#define KIRA_AEAD_ERR_AUTH    -2
#define KIRA_AEAD_ERR_LEN     -3

/* Streaming Poly1305 state (internal representation, zeroized on final) */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buffer[16];
    size_t   leftover;
} kira_poly1305_ctx_t;

/*
 * Generate a single 64-byte ChaCha20 keystream block per RFC 8439 Section 2.3.
 */
void kira_chacha20_block(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                         uint32_t counter,
                         const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                         uint8_t out[KIRA_AEAD_BLOCK_SIZE]);

/*
 * Encrypt or decrypt `len` bytes using RFC 8439 Section 2.4 ChaCha20.
 * Supports in-place operation (in == out).
 *
 * Returns KIRA_AEAD_OK on success, KIRA_AEAD_ERR_ARGS on invalid pointers,
 * or KIRA_AEAD_ERR_LEN if the 32-bit block counter would wrap.
 */
int kira_chacha20_xor(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                      uint32_t counter,
                      const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                      const uint8_t *in,
                      uint8_t *out,
                      size_t len);

/*
 * Streaming RFC 8439 Section 2.5 Poly1305 MAC interface.
 */
void kira_poly1305_init(kira_poly1305_ctx_t *ctx,
                        const uint8_t key[KIRA_AEAD_KEY_SIZE]);

void kira_poly1305_update(kira_poly1305_ctx_t *ctx,
                          const uint8_t *data,
                          size_t len);

void kira_poly1305_final(kira_poly1305_ctx_t *ctx,
                         uint8_t tag[KIRA_AEAD_TAG_SIZE]);

/*
 * One-shot RFC 8439 Section 2.5 Poly1305 MAC computation.
 */
int kira_poly1305_mac(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                      const uint8_t *msg,
                      size_t msg_len,
                      uint8_t tag[KIRA_AEAD_TAG_SIZE]);

/*
 * RFC 8439 Section 2.8 AEAD_CHACHA20_POLY1305 authenticated encryption (seal).
 *
 * Encrypts `plaintext` (length `plaintext_len`) into `ciphertext` and writes
 * the 16-byte authentication tag to `tag`. Authenticates `aad` (length
 * `aad_len`) and `ciphertext`. Supports in-place operation
 * (`ciphertext == plaintext`). `aad` may be NULL if `aad_len == 0`;
 * `plaintext` and `ciphertext` may be NULL if `plaintext_len == 0`.
 *
 * Returns KIRA_AEAD_OK on success, KIRA_AEAD_ERR_ARGS on invalid pointers,
 * or KIRA_AEAD_ERR_LEN if `plaintext_len` exceeds the RFC 8439 limit.
 */
int kira_aead_seal(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                   const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                   const uint8_t *aad,
                   size_t aad_len,
                   const uint8_t *plaintext,
                   size_t plaintext_len,
                   uint8_t *ciphertext,
                   uint8_t tag[KIRA_AEAD_TAG_SIZE]);

/*
 * RFC 8439 Section 2.8 AEAD_CHACHA20_POLY1305 authenticated decryption (open).
 *
 * Verifies the 16-byte `tag` in constant time BEFORE decrypting `ciphertext`
 * into `plaintext`. Supports in-place operation (`plaintext == ciphertext`).
 * On authentication failure, returns KIRA_AEAD_ERR_AUTH without releasing
 * decrypted data and zeroes `plaintext` via volatile kira_aead_memzero().
 *
 * Returns KIRA_AEAD_OK on success, KIRA_AEAD_ERR_AUTH on tag mismatch/tamper,
 * KIRA_AEAD_ERR_ARGS on invalid pointers, or KIRA_AEAD_ERR_LEN on length
 * overflow.
 */
int kira_aead_open(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                   const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                   const uint8_t *aad,
                   size_t aad_len,
                   const uint8_t *ciphertext,
                   size_t ciphertext_len,
                   const uint8_t tag[KIRA_AEAD_TAG_SIZE],
                   uint8_t *plaintext);

/*
 * Constant-time equality comparison for two byte buffers of length `len`.
 * Returns 1 if equal, 0 if unequal or if a/b is NULL when len > 0.
 */
int kira_aead_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len);

/*
 * Securely wipe `len` bytes at `ptr` using a volatile pointer so the compiler
 * cannot optimize away zeroization of sensitive key material or buffers.
 */
void kira_aead_memzero(void *ptr, size_t len);

/*
 * Backwards-compatible alias for kira_aead_memzero().
 */
void kira_aead_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AEAD_H */
