/*
 * KiraOS v0.1.0-alpha — N53 Kira-RelocCAS (RFC-W28-T1)
 * 64 KiB frame CAS delta using LZ4 + strictly bijective x86-64 E8/E9 BCJ
 * filter + 64x delta-bomb cap + incremental 4 KiB-leaf SHA-256 Merkle root.
 */

#include "kira_reloccas.h"
#include "kira_crypto.h"
#include "kira_lz4.h"

#include <stdlib.h>
#include <string.h>

#define KIRA_RCAS_VERSION    1U
#define KIRA_RCAS_LEAF_SZ    4096U

static uint32_t rcas_rd32_le(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void rcas_wr32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

void kira_rcas_bcj_x86_encode(uint8_t *buf, size_t len, uint32_t base_vaddr)
{
    if (!buf || len < 5U) {
        return;
    }
    size_t pos = 0U;
    while (pos + 5U <= len) {
        if (buf[pos] == 0xE8U || buf[pos] == 0xE9U) {
            uint32_t rel = rcas_rd32_le(buf + pos + 1U);
            uint32_t abs_v = rel + (base_vaddr + (uint32_t)pos + 5U);
            rcas_wr32_le(buf + pos + 1U, abs_v);
            pos += 5U;
        } else {
            pos += 1U;
        }
    }
}

void kira_rcas_bcj_x86_decode(uint8_t *buf, size_t len, uint32_t base_vaddr)
{
    if (!buf || len < 5U) {
        return;
    }
    size_t pos = 0U;
    while (pos + 5U <= len) {
        if (buf[pos] == 0xE8U || buf[pos] == 0xE9U) {
            uint32_t abs_v = rcas_rd32_le(buf + pos + 1U);
            uint32_t rel = abs_v - (base_vaddr + (uint32_t)pos + 5U);
            rcas_wr32_le(buf + pos + 1U, rel);
            pos += 5U;
        } else {
            pos += 1U;
        }
    }
}

static void rcas_hash_pair(const uint8_t left[32], const uint8_t right[32],
                           uint8_t out[32])
{
    uint8_t pair[64];
    memcpy(pair, left, 32U);
    memcpy(pair + 32U, right, 32U);
    kira_sha256(pair, sizeof(pair), out);
}

void kira_rcas_merkle_4k(const uint8_t *data, size_t len, uint8_t out_root[32])
{
    if (!out_root) {
        return;
    }
    if (len == 0U) {
        kira_sha256((const uint8_t *)"", 0U, out_root);
        return;
    }
    if (!data) {
        memset(out_root, 0, 32U);
        return;
    }

    uint8_t stack[64][32];
    size_t depth = 0U;
    uint64_t leaf_count = 0U;
    size_t off = 0U;

    while (off < len) {
        size_t chunk = len - off;
        if (chunk > KIRA_RCAS_LEAF_SZ) {
            chunk = KIRA_RCAS_LEAF_SZ;
        }
        uint8_t node[32];
        kira_sha256(data + off, chunk, node);
        off += chunk;

        uint64_t merge_mask = leaf_count;
        while ((merge_mask & 1ULL) != 0ULL && depth > 0U) {
            rcas_hash_pair(stack[depth - 1U], node, node);
            depth--;
            merge_mask >>= 1;
        }
        if (depth < 64U) {
            memcpy(stack[depth++], node, 32U);
        }
        leaf_count++;
    }

    while (depth > 1U) {
        rcas_hash_pair(stack[depth - 2U], stack[depth - 1U], stack[depth - 2U]);
        depth--;
    }
    memcpy(out_root, stack[0], 32U);
}

int kira_rcas_encode_frame(const uint8_t *base, size_t base_len,
                           const uint8_t *target, size_t target_len,
                           uint64_t target_epoch, bool enable_bcj,
                           kira_rcas_frame_hdr_t *out_hdr,
                           uint8_t *out_delta, size_t out_cap)
{
    if (!target || !out_hdr || !out_delta || out_cap == 0U) {
        return -1;
    }
    if (target_len == 0U || target_len > KIRA_RCAS_FRAME_SZ) {
        return -1;
    }
    if (base_len > KIRA_RCAS_FRAME_SZ || (base_len > 0U && !base)) {
        return -1;
    }

    uint8_t *base_work = (uint8_t *)calloc(1U, KIRA_RCAS_FRAME_SZ);
    uint8_t *target_work = (uint8_t *)calloc(1U, KIRA_RCAS_FRAME_SZ);
    if (!base_work || !target_work) {
        free(base_work);
        free(target_work);
        return -2;
    }

    if (base_len > 0U) {
        memcpy(base_work, base, base_len);
    }
    memcpy(target_work, target, target_len);

    memset(out_hdr, 0, sizeof(*out_hdr));
    kira_sha256(base_len > 0U ? base : (const uint8_t *)"",
                base_len, out_hdr->base_sha256);
    kira_rcas_merkle_4k(target, target_len, out_hdr->target_merkle);

    if (enable_bcj) {
        if (base_len > 0U) {
            kira_rcas_bcj_x86_encode(base_work, base_len, 0U);
        }
        kira_rcas_bcj_x86_encode(target_work, target_len, 0U);
    }

    for (size_t i = 0U; i < target_len; i++) {
        uint8_t b = (i < base_len) ? base_work[i] : 0U;
        target_work[i] ^= b;
    }

    size_t lz4_len = 0U;
    int rc = kira_lz4_compress(target_work, target_len,
                               out_delta, out_cap, &lz4_len);
    free(base_work);
    free(target_work);
    if (rc != KIRA_LZ4_OK || lz4_len == 0U || lz4_len > UINT32_MAX) {
        return (rc != KIRA_LZ4_OK) ? rc : -2;
    }

    out_hdr->magic = KIRA_RCAS_MAGIC;
    out_hdr->version = KIRA_RCAS_VERSION;
    out_hdr->flags = enable_bcj ? KIRA_RCAS_FLAG_BCJ_X86 : 0U;
    out_hdr->target_epoch = target_epoch;
    out_hdr->target_size = (uint32_t)target_len;
    out_hdr->delta_lz4_len = (uint32_t)lz4_len;
    return 0;
}

int kira_rcas_apply_frame(const uint8_t *base, size_t base_len,
                          const kira_rcas_frame_hdr_t *hdr,
                          const uint8_t *delta, size_t delta_len,
                          uint64_t min_epoch_floor,
                          uint8_t *out_target, size_t out_cap)
{
    if (!hdr || !delta || !out_target) {
        return -1;
    }
    if (base_len > KIRA_RCAS_FRAME_SZ || (base_len > 0U && !base)) {
        return -1;
    }
    if (hdr->magic != KIRA_RCAS_MAGIC || hdr->version != KIRA_RCAS_VERSION) {
        return -2;
    }
    if ((hdr->flags & (uint16_t)~KIRA_RCAS_FLAG_BCJ_X86) != 0U) {
        return -2;
    }
    if (hdr->target_epoch < min_epoch_floor) {
        return -3;
    }
    if (hdr->target_size == 0U || hdr->target_size > KIRA_RCAS_FRAME_SZ) {
        return -4;
    }
    if (out_cap < (size_t)hdr->target_size) {
        return -5;
    }
    if (delta_len == 0U || delta_len != (size_t)hdr->delta_lz4_len) {
        return -6;
    }

    uint8_t base_digest[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256(base_len > 0U ? base : (const uint8_t *)"",
                base_len, base_digest);
    if (kira_ct_memcmp(base_digest, hdr->base_sha256,
                       KIRA_SHA256_DIGEST_SIZE) != 0) {
        return -7;
    }

    uint8_t *work = (uint8_t *)calloc(1U, KIRA_RCAS_FRAME_SZ);
    uint8_t *base_work = (uint8_t *)calloc(1U, KIRA_RCAS_FRAME_SZ);
    if (!work || !base_work) {
        free(work);
        free(base_work);
        return -8;
    }
    size_t dec_len = 0U;
    int rc = kira_lz4_decompress_bounded(delta, delta_len,
                                         work, (size_t)hdr->target_size,
                                         KIRA_RCAS_FRAME_SZ,
                                         KIRA_RCAS_MAX_EXPANSION,
                                         &dec_len);
    if (rc != KIRA_LZ4_OK) {
        free(work);
        free(base_work);
        return rc;
    }
    if (dec_len != (size_t)hdr->target_size) {
        free(work);
        free(base_work);
        return -8;
    }

    if (base_len > 0U) {
        memcpy(base_work, base, base_len);
        if ((hdr->flags & KIRA_RCAS_FLAG_BCJ_X86) != 0U) {
            kira_rcas_bcj_x86_encode(base_work, base_len, 0U);
        }
    }

    for (size_t i = 0U; i < dec_len; i++) {
        uint8_t b = (i < base_len) ? base_work[i] : 0U;
        work[i] ^= b;
    }

    if ((hdr->flags & KIRA_RCAS_FLAG_BCJ_X86) != 0U) {
        kira_rcas_bcj_x86_decode(work, dec_len, 0U);
    }

    uint8_t actual_merkle[KIRA_SHA256_DIGEST_SIZE];
    kira_rcas_merkle_4k(work, dec_len, actual_merkle);
    if (kira_ct_memcmp(actual_merkle, hdr->target_merkle,
                       KIRA_SHA256_DIGEST_SIZE) != 0) {
        free(work);
        free(base_work);
        return -9;
    }

    memcpy(out_target, work, dec_len);
    free(work);
    free(base_work);
    return 0;
}

int kira_rcas_selftest(void)
{
    /* 1. Strictly bijective x86-64 BCJ test on arbitrary bytes incl. E8/E9 */
    uint8_t bcj_orig[1024];
    uint8_t bcj_buf[1024];
    uint32_t rng = 0x13579BDFU;
    for (size_t i = 0U; i < sizeof(bcj_orig); i++) {
        rng = rng * 1664525U + 1013904223U;
        bcj_orig[i] = (uint8_t)(rng >> 24);
    }
    bcj_orig[0] = 0xE8U;
    bcj_orig[1] = 0xE9U;
    bcj_orig[6] = 0xE9U;
    bcj_orig[sizeof(bcj_orig) - 5U] = 0xE8U;
    bcj_orig[sizeof(bcj_orig) - 4U] = 0xE9U;
    memcpy(bcj_buf, bcj_orig, sizeof(bcj_orig));
    kira_rcas_bcj_x86_encode(bcj_buf, sizeof(bcj_buf), 0x401000U);
    if (memcmp(bcj_buf, bcj_orig, sizeof(bcj_orig)) == 0) {
        return -10;
    }
    kira_rcas_bcj_x86_decode(bcj_buf, sizeof(bcj_buf), 0x401000U);
    if (memcmp(bcj_buf, bcj_orig, sizeof(bcj_orig)) != 0) {
        return -11;
    }

    /* 2. Merkle 4 KiB root test (empty, single-block, odd-leaf 3 blocks) */
    uint8_t m_empty[32], m_sha_empty[32], m_odd1[32], m_odd2[32];
    kira_rcas_merkle_4k(NULL, 0U, m_empty);
    kira_sha256((const uint8_t *)"", 0U, m_sha_empty);
    if (kira_ct_memcmp(m_empty, m_sha_empty, 32U) != 0) {
        return -12;
    }

    typedef struct {
        uint8_t base[12305];
        uint8_t target[12305];
        uint8_t recovered[12305];
        uint8_t delta[KIRA_RCAS_FRAME_SZ + 1024U];
        uint8_t bomb_frame[KIRA_RCAS_FRAME_SZ];
        uint8_t bomb_out[KIRA_RCAS_FRAME_SZ];
    } rcas_st_ws_t;
    rcas_st_ws_t *ws = (rcas_st_ws_t *)calloc(1U, sizeof(*ws));
    if (!ws) {
        return -99;
    }
    uint8_t *base = ws->base;
    uint8_t *target = ws->target;
    uint8_t *recovered = ws->recovered;
    uint8_t *delta = ws->delta;
    int rc = 0;
    for (size_t i = 0U; i < sizeof(ws->base); i++) {
        base[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
        target[i] = base[i];
    }
    /* Embed x86-64 CALL/JMP instructions and realistic diffs */
    for (size_t i = 0U; i + 5U <= sizeof(ws->base); i += 32U) {
        uint32_t abs_target = 0x00020000U + (uint32_t)((i / 32U) & 7U) * 64U;
        base[i] = (i & 32U) ? 0xE9U : 0xE8U;
        rcas_wr32_le(base + i + 1U, abs_target - (uint32_t)(i + 5U));
        target[i] = base[i];
        rcas_wr32_le(target + i + 1U, abs_target - (uint32_t)(i + 5U));
    }
    for (size_t i = 0U; i < 640U; i++) {
        target[1000U + i] ^= (uint8_t)(0xA5U ^ (uint8_t)i);
    }

    kira_rcas_merkle_4k(target, sizeof(ws->target), m_odd1);
    target[8193] ^= 0x01U;
    kira_rcas_merkle_4k(target, sizeof(ws->target), m_odd2);
    target[8193] ^= 0x01U;
    if (kira_ct_memcmp(m_odd1, m_odd2, 32U) == 0) {
        { rc = -13; goto out; }
    }

    /* 3. Frame encode + apply round-trip (BCJ enabled) */
    kira_rcas_frame_hdr_t hdr;
    if (kira_rcas_encode_frame(base, sizeof(ws->base), target, sizeof(ws->target),
                               42ULL, true, &hdr, delta, sizeof(ws->delta)) != 0) {
        { rc = -14; goto out; }
    }
    if (kira_rcas_apply_frame(base, sizeof(ws->base), &hdr, delta,
                              hdr.delta_lz4_len, 42ULL,
                              recovered, sizeof(ws->recovered)) != 0) {
        { rc = -15; goto out; }
    }
    if (memcmp(recovered, target, sizeof(ws->target)) != 0) {
        { rc = -16; goto out; }
    }

    /* 4. Anti-rollback, base-mismatch, and Merkle-tamper rejection */
    if (kira_rcas_apply_frame(base, sizeof(ws->base), &hdr, delta,
                              hdr.delta_lz4_len, 43ULL,
                              recovered, sizeof(ws->recovered)) == 0) {
        { rc = -17; goto out; }
    }
    base[0] ^= 0xFFU;
    if (kira_rcas_apply_frame(base, sizeof(ws->base), &hdr, delta,
                              hdr.delta_lz4_len, 42ULL,
                              recovered, sizeof(ws->recovered)) == 0) {
        { rc = -18; goto out; }
    }
    base[0] ^= 0xFFU;
    hdr.target_merkle[0] ^= 0x01U;
    if (kira_rcas_apply_frame(base, sizeof(ws->base), &hdr, delta,
                              hdr.delta_lz4_len, 42ULL,
                              recovered, sizeof(ws->recovered)) == 0) {
        { rc = -19; goto out; }
    }

    /* 5. Delta-bomb (>64x expansion) rejection */
    uint8_t *bomb_frame = ws->bomb_frame;
    uint8_t *bomb_out = ws->bomb_out;
    memset(bomb_frame, 0, sizeof(ws->bomb_frame));
    kira_rcas_frame_hdr_t bomb_hdr;
    if (kira_rcas_encode_frame(bomb_frame, sizeof(ws->bomb_frame),
                               bomb_frame, sizeof(ws->bomb_frame),
                               1ULL, false, &bomb_hdr,
                               delta, sizeof(ws->delta)) != 0) {
        { rc = -20; goto out; }
    }
    if (kira_rcas_apply_frame(bomb_frame, sizeof(ws->bomb_frame),
                              &bomb_hdr, delta, bomb_hdr.delta_lz4_len,
                              1ULL, bomb_out, sizeof(ws->bomb_out)) != KIRA_LZ4_ERR_BOMB) {
        { rc = -21; goto out; }
    }

out:
    free(ws);
    return rc;
}
