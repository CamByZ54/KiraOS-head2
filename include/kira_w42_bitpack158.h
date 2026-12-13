#ifndef KIRA_W42_BITPACK158_H
#define KIRA_W42_BITPACK158_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-BitPack158 V1
 * 1.58-bit ternary GGUF v3 weight packer/unpacker & multiplier-free integer
 * dot-product kernel (5 ternary weights in {-1, 0, +1} per packed byte).
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocation, zero libm.
 */

#define KIRA_W42_BITPACK158_TRITS_PER_BYTE       5U
#define KIRA_W42_BITPACK158_RADIX                3U
#define KIRA_W42_BITPACK158_MAX_PACKED           242U
#define KIRA_W42_BITPACK158_GGUF_DEFAULT_ALIGN   32ULL

/*
 * Packs 5 ternary weights in {-1, 0, +1} into 1 byte in [0, 242] using
 * little-endian base-3 encoding: sum_{i=0..4} (trits[i] + 1) * 3^i.
 * Returns 0 on success, -1 on NULL arguments or any trit outside {-1, 0, +1}.
 */
int kira_w42_bitpack158_pack5(const int8_t trits[5], uint8_t *out_byte);

/*
 * Unpacks 1 byte in [0, 242] into 5 ternary weights in {-1, 0, +1}.
 * Fail-closed: rejects any packed byte >= 243 or NULL out_trits with -1.
 */
int kira_w42_bitpack158_unpack5(uint8_t packed, int8_t out_trits[5]);

/*
 * Computes the exact ternary dot product between packed 1.58-bit weights and
 * int8 activations using only add/sub/skip (zero multiplication in inner loop).
 * Returns 0 on success, -1 on NULL arguments or any invalid packed byte >= 243.
 */
int kira_w42_bitpack158_dot_i8(const uint8_t *packed_weights,
                               const int8_t *act_i8,
                               size_t n_weights,
                               int64_t *out_acc);

/*
 * Overflow-safe GGUF v3 ternary tensor size and power-of-2 alignment check.
 * Verifies n_elems > 0, alignment is a non-zero power of 2, byte_len is a
 * multiple of alignment, and byte_len >= align_up(ceil(n_elems / 5), alignment).
 * Returns 0 if valid, -1 otherwise.
 */
int kira_w42_bitpack158_verify_gguf_tensor(uint64_t n_elems,
                                           uint64_t byte_len,
                                           uint64_t alignment);

/*
 * Runs built-in deterministic self-tests covering pack/unpack bijection,
 * fail-closed invalid-input rejection, multiplier-free dot product, and
 * overflow-safe GGUF v3 tensor verification.
 * Returns 0 on PASS, non-zero on failure.
 */
int kira_w42_bitpack158_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W42_BITPACK158_H */
