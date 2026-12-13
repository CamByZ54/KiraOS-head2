#ifndef KIRA_TRIPWIRE_H
#define KIRA_TRIPWIRE_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha KiraAI G8 KiraTripwire (RFC-W27-T4)
 * Pure C11, zero heap allocations, <6 KiB RAM footprint.
 *
 * Delay-independent READ -> EGRESS exfiltration detector:
 *   - Ingests 8-byte-stride 16-byte shingles across up to 4 KiB head + 4 KiB
 *     tail (KIRA_TRIPWIRE_CAP_BYTES = 8192) into a 4096-byte (32768-bit)
 *     keyed SipHash-2-4 Bloom filter.
 *   - Checks egress payloads for >= 2 distinct shingle hits against the Bloom
 *     filter once read_count > 0, returning -EACCES and incrementing
 *     alert_count on exfiltration detection.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_TRIPWIRE_BLOOM_BYTES 4096U
#define KIRA_TRIPWIRE_CAP_BYTES   8192U

typedef struct {
    uint8_t  key[16];
    uint8_t  bloom[KIRA_TRIPWIRE_BLOOM_BYTES];
    uint32_t read_count;
    uint32_t alert_count;
} kira_tripwire_t;

void   kira_tripwire_init(kira_tripwire_t *tw, const uint8_t key[16]);
size_t kira_tripwire_ingest_read(kira_tripwire_t *tw, const uint8_t *buf, size_t len);
int    kira_tripwire_check_egress(kira_tripwire_t *tw, const uint8_t *payload, size_t len);
int    kira_tripwire_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TRIPWIRE_H */
