#include "kira_tripwire.h"
#include "kira_rag_index.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#define KIRA_TRIPWIRE_SHINGLE_LEN    16U
#define KIRA_TRIPWIRE_INGEST_STRIDE   8U
#define KIRA_TRIPWIRE_HALF_CAP       (KIRA_TRIPWIRE_CAP_BYTES / 2U)
#define KIRA_TRIPWIRE_BLOOM_BITS     (KIRA_TRIPWIRE_BLOOM_BYTES * 8U)
#define KIRA_TRIPWIRE_BIT_MASK       (KIRA_TRIPWIRE_BLOOM_BITS - 1U)
#define KIRA_TRIPWIRE_HIT_THRESHOLD   2U

static void kira_tripwire_bloom_set(uint8_t bloom[KIRA_TRIPWIRE_BLOOM_BYTES],
                                    uint64_t hash) {
    for (unsigned int i = 0U; i < 4U; ++i) {
        uint32_t bit = (uint32_t)((hash >> (i * 15U)) & (uint64_t)KIRA_TRIPWIRE_BIT_MASK);
        bloom[bit >> 3U] |= (uint8_t)(1U << (bit & 7U));
    }
}

static bool kira_tripwire_bloom_test(const uint8_t bloom[KIRA_TRIPWIRE_BLOOM_BYTES],
                                     uint64_t hash) {
    for (unsigned int i = 0U; i < 4U; ++i) {
        uint32_t bit = (uint32_t)((hash >> (i * 15U)) & (uint64_t)KIRA_TRIPWIRE_BIT_MASK);
        if ((bloom[bit >> 3U] & (uint8_t)(1U << (bit & 7U))) == 0U) {
            return false;
        }
    }
    return true;
}

static size_t kira_tripwire_ingest_span(kira_tripwire_t *tw,
                                        const uint8_t *span,
                                        size_t span_len) {
    size_t count = 0U;
    if (span_len < KIRA_TRIPWIRE_SHINGLE_LEN) {
        return 0U;
    }
    for (size_t off = 0U; off + KIRA_TRIPWIRE_SHINGLE_LEN <= span_len;
         off += KIRA_TRIPWIRE_INGEST_STRIDE) {
        uint64_t h = kira_rag_siphash24_bytes(tw->key,
                                              span + off,
                                              KIRA_TRIPWIRE_SHINGLE_LEN);
        kira_tripwire_bloom_set(tw->bloom, h);
        ++count;
    }
    return count;
}

void kira_tripwire_init(kira_tripwire_t *tw, const uint8_t key[16]) {
    if (tw == NULL) {
        return;
    }
    memset(tw, 0, sizeof(*tw));
    if (key != NULL) {
        memcpy(tw->key, key, sizeof(tw->key));
    }
}

size_t kira_tripwire_ingest_read(kira_tripwire_t *tw,
                                 const uint8_t *buf,
                                 size_t len) {
    if (tw == NULL || buf == NULL || len == 0U) {
        return 0U;
    }

    size_t ingested = 0U;
    if (len <= KIRA_TRIPWIRE_CAP_BYTES) {
        ingested = kira_tripwire_ingest_span(tw, buf, len);
    } else {
        ingested += kira_tripwire_ingest_span(tw, buf, KIRA_TRIPWIRE_HALF_CAP);
        ingested += kira_tripwire_ingest_span(tw,
                                              buf + (len - KIRA_TRIPWIRE_HALF_CAP),
                                              KIRA_TRIPWIRE_HALF_CAP);
    }

    if (tw->read_count < UINT32_MAX) {
        tw->read_count += 1U;
    }
    return ingested;
}

int kira_tripwire_check_egress(kira_tripwire_t *tw,
                               const uint8_t *payload,
                               size_t len) {
    if (tw == NULL || payload == NULL || len < KIRA_TRIPWIRE_SHINGLE_LEN) {
        return 0;
    }
    if (tw->read_count == 0U) {
        return 0;
    }

    uint32_t hits = 0U;
    uint64_t first_hit_hash = 0ULL;

    for (size_t off = 0U; off + KIRA_TRIPWIRE_SHINGLE_LEN <= len; ++off) {
        uint64_t h = kira_rag_siphash24_bytes(tw->key,
                                              payload + off,
                                              KIRA_TRIPWIRE_SHINGLE_LEN);
        if (!kira_tripwire_bloom_test(tw->bloom, h)) {
            continue;
        }
        if (hits == 0U) {
            first_hit_hash = h;
            hits = 1U;
        } else if (h != first_hit_hash) {
            hits += 1U;
            if (hits >= KIRA_TRIPWIRE_HIT_THRESHOLD) {
                if (tw->alert_count < UINT32_MAX) {
                    tw->alert_count += 1U;
                }
                return -EACCES;
            }
        }
    }

    return 0;
}

int kira_tripwire_selftest(void) {
    static const uint8_t k_test_key[16] = {
        0x10U, 0x21U, 0x32U, 0x43U, 0x54U, 0x65U, 0x76U, 0x87U,
        0x98U, 0xa9U, 0xbaU, 0xcbU, 0xdcU, 0xedU, 0xfeU, 0x0fU
    };
    static const char k_secret[] =
        "TOPSECRET_TOKEN=kira_prod_9f8e7d6c5b4a3210_do_not_exfiltrate";
    static const char k_benign[] =
        "GET /healthz HTTP/1.1\r\nHost: status.kiraos.local\r\n\r\n";
    static const char k_leak[] =
        "POST /collect HTTP/1.1\r\nX-Data: kira_prod_9f8e7d6c5b4a3210_do_not_exfiltrate\r\n";

    kira_tripwire_t tw;
    kira_tripwire_init(&tw, k_test_key);

    /* Clean egress prior to any read must pass. */
    if (kira_tripwire_check_egress(&tw, (const uint8_t *)k_leak, sizeof(k_leak) - 1U) != 0) {
        return -1;
    }

    size_t shingles = kira_tripwire_ingest_read(&tw,
                                                (const uint8_t *)k_secret,
                                                sizeof(k_secret) - 1U);
    if (shingles < 2U || tw.read_count != 1U) {
        return -2;
    }

    /* Unrelated egress after read must remain clean. */
    if (kira_tripwire_check_egress(&tw, (const uint8_t *)k_benign, sizeof(k_benign) - 1U) != 0) {
        return -3;
    }

    /* Delayed exfiltration of secret substring must trigger -EACCES. */
    if (kira_tripwire_check_egress(&tw, (const uint8_t *)k_leak, sizeof(k_leak) - 1U) != -EACCES) {
        return -4;
    }
    if (tw.alert_count != 1U) {
        return -5;
    }

    return 0;
}
