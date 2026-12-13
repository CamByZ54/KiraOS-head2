#ifndef KIRA_EMPOP_H
#define KIRA_EMPOP_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — N51 EMPOP (Epoch-Merkle Sealed memfd Policy Overlays)
 * Pure C11, zero external dependencies.
 *
 * Verifies Ed25519-signed, epoch-monotonic, Merkle-committed policy overlays
 * and materializes them into immutable, fully sealed Linux memfd descriptors.
 */

#define KIRA_EMPOP_MAX_RULES       64U
#define KIRA_EMPOP_RULES_BLOB_SIZE 512U

typedef struct {
    uint64_t epoch;
    uint32_t rule_count;
    uint8_t  merkle_root[32];
    uint8_t  sig[64];
    char     rules_blob[512];
} kira_empop_bundle_t;

/*
 * Compute the domain-separated SHA-256 Merkle root over:
 *   "KIRA-EMPOP-LEAF-V1\0" || rules_blob[0..len-1]
 * Returns 0 on success, or -EINVAL on NULL pointer arguments.
 */
int kira_empop_compute_merkle_root(const char *rules_blob, size_t len,
                                   uint8_t out_root[32]);

/*
 * Verify an EMPOP bundle against `pubkey[32]` and anti-rollback floor
 * `min_epoch`, then materialize `bundle->rules_blob` into a sealed read-only
 * memfd stored in `*out_memfd`.
 *
 * Returns:
 *   0         on success (*out_memfd holds a valid, sealed, rewound fd)
 *  -EINVAL    on NULL arguments, invalid rule_count (0 or >64), or
 *             non-NUL-terminated rules_blob
 *  -EACCES    on epoch rollback (bundle->epoch < min_epoch)
 *  -EBADMSG   on Merkle root mismatch or invalid Ed25519 signature
 *  -<errno>   on memfd creation, write, seek, or sealing failure
 */
int kira_empop_verify_and_seal_memfd(const kira_empop_bundle_t *bundle,
                                     const uint8_t pubkey[32],
                                     uint64_t min_epoch,
                                     int *out_memfd);

/*
 * Built-in self-test verifying Ed25519 signing, sealed memfd immutability
 * (write() returns -1 with errno == EPERM), tamper rejection, and anti-rollback.
 * Returns 0 on pass, negative errno on failure.
 */
int kira_empop_selftest(void);

#endif /* KIRA_EMPOP_H */
