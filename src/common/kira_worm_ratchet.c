#include "kira_worm_ratchet.h"
#include "kira_crypto.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static void wr_put_u16_le(uint8_t *d, uint16_t v) {
    d[0] = (uint8_t)(v & 0xFFu);
    d[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_put_u32_le(uint8_t *d, uint32_t v) {
    d[0] = (uint8_t)(v & 0xFFu);
    d[1] = (uint8_t)((v >> 8) & 0xFFu);
    d[2] = (uint8_t)((v >> 16) & 0xFFu);
    d[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_put_u64_le(uint8_t *d, uint64_t v) {
    for (size_t i = 0; i < 8; ++i) {
        d[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

/* Canonical 100-byte record serialization: header (36B LE) || payload (64B) */
static void wr_serialize_rec_mac_input(const kira_wr_record_t *rec, uint8_t out[100]) {
    wr_put_u64_le(out + 0,  rec->seq);
    wr_put_u64_le(out + 8,  rec->mono_ns);
    wr_put_u32_le(out + 16, rec->uid);
    wr_put_u32_le(out + 20, rec->pid);
    wr_put_u16_le(out + 24, rec->flags);
    wr_put_u16_le(out + 26, rec->msg_len);
    memcpy(out + 28, rec->exe_sha8, 8);
    memcpy(out + 36, rec->payload, 64);
}

/* Canonical 56-byte checkpoint header serialization:
 * epoch_id (8B LE) || first_seq (8B LE) || last_seq (8B LE) || merkle_root (32B) */
static void wr_serialize_ckpt_mac_input(const kira_wr_checkpoint_t *ckpt, uint8_t out[56]) {
    wr_put_u64_le(out + 0,  ckpt->epoch_id);
    wr_put_u64_le(out + 8,  ckpt->first_seq);
    wr_put_u64_le(out + 16, ckpt->last_seq);
    memcpy(out + 24, ckpt->merkle_root, 32);
}

/* Leaf hash: SHA-256(0x00 || canonical_record(100B) || tag_mac(32B))
 * Covers every field of kira_wr_record_t in canonical fixed-width LE form. */
static void wr_compute_leaf(const kira_wr_record_t *rec, uint8_t out_leaf[32]) {
    uint8_t buf[133];
    buf[0] = 0x00u;
    wr_serialize_rec_mac_input(rec, buf + 1);
    memcpy(buf + 101, rec->tag_mac, 32);
    kira_sha256(buf, sizeof(buf), out_leaf);
}

/* Fold KIRA_WR_EPOCH_SPAN (64) SHA-256 leaves into a single domain-separated Merkle root */
static void wr_fold_merkle_root(const uint8_t leaves[KIRA_WR_EPOCH_SPAN][32],
                                uint8_t out_root[32]) {
    uint8_t nodes[KIRA_WR_EPOCH_SPAN][32];
    uint8_t pair[65];

    memcpy(nodes, leaves, sizeof(nodes));
    pair[0] = 0x01u;
    for (uint32_t w = KIRA_WR_EPOCH_SPAN; w > 1u; w >>= 1u) {
        for (uint32_t i = 0; i < (w >> 1u); ++i) {
            memcpy(pair + 1,  nodes[2u * i],      32);
            memcpy(pair + 33, nodes[2u * i + 1u], 32);
            kira_sha256(pair, sizeof(pair), nodes[i]);
        }
    }
    memcpy(out_root, nodes[0], 32);
}

void kira_wr_init(kira_wr_ctx_t *ctx, const uint8_t root_seed[32]) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    if (root_seed) memcpy(ctx->cur_key, root_seed, sizeof(ctx->cur_key));
}

void kira_wr_lru_put(kira_wr_ctx_t *ctx, uint32_t pid, uint64_t starttime,
                     const uint8_t exe_sha8[8]) {
    if (!ctx || !exe_sha8) return;
    uint64_t now = ++ctx->lru_clock;
    uint32_t victim = 0;
    uint64_t oldest = UINT64_MAX;

    for (uint32_t i = 0; i < KIRA_WR_LRU_ENTRIES; ++i) {
        kira_wr_lru_entry_t *e = &ctx->lru[i];
        if (e->last_hit != 0 && e->pid == pid && e->starttime == starttime) {
            memcpy(e->exe_sha8, exe_sha8, 8);
            e->last_hit = now;
            return;
        }
        if (e->last_hit < oldest) {
            oldest = e->last_hit;
            victim = i;
        }
    }
    ctx->lru[victim].pid = pid;
    ctx->lru[victim].starttime = starttime;
    memcpy(ctx->lru[victim].exe_sha8, exe_sha8, 8);
    ctx->lru[victim].last_hit = now;
}

bool kira_wr_lru_get(kira_wr_ctx_t *ctx, uint32_t pid, uint64_t starttime,
                     uint8_t out_sha8[8]) {
    if (!ctx) return false;
    for (uint32_t i = 0; i < KIRA_WR_LRU_ENTRIES; ++i) {
        kira_wr_lru_entry_t *e = &ctx->lru[i];
        if (e->last_hit != 0 && e->pid == pid && e->starttime == starttime) {
            e->last_hit = ++ctx->lru_clock;
            ctx->lru_hits++;
            if (out_sha8) memcpy(out_sha8, e->exe_sha8, 8);
            return true;
        }
    }
    ctx->lru_misses++;
    return false;
}

static void wr_seal_epoch(kira_wr_ctx_t *ctx, uint64_t last_seq, uint64_t mono_ns,
                          kira_wr_checkpoint_t *out_ckpt) {
    kira_wr_checkpoint_t ckpt;
    uint8_t mac_in[56], ratchet_in[72], next_key[32];

    memset(&ckpt, 0, sizeof(ckpt));
    ckpt.epoch_id  = ctx->epoch_id;
    ckpt.first_seq = ctx->epoch_first_seq;
    ckpt.last_seq  = last_seq;
    wr_fold_merkle_root(ctx->epoch_leaves, ckpt.merkle_root);

    /* chain_mac = HMAC(cur_key, epoch_id || first_seq || last_seq || merkle_root) */
    wr_serialize_ckpt_mac_input(&ckpt, mac_in);
    kira_hmac_sha256(ctx->cur_key, 32, mac_in, sizeof(mac_in), ckpt.chain_mac);

    /* next_key = SHA256(cur_key || merkle_root || mono_ns) */
    memcpy(ratchet_in,      ctx->cur_key,     32);
    memcpy(ratchet_in + 32, ckpt.merkle_root, 32);
    wr_put_u64_le(ratchet_in + 64, mono_ns);
    kira_sha256(ratchet_in, sizeof(ratchet_in), next_key);

    /* Forward-secure wipe of previous key and temporaries */
    kira_secure_zero(ratchet_in, sizeof(ratchet_in));
    kira_secure_zero(ctx->cur_key, sizeof(ctx->cur_key));
    memcpy(ctx->cur_key, next_key, sizeof(ctx->cur_key));
    kira_secure_zero(next_key, sizeof(next_key));

    ctx->epoch_id++;
    ctx->epoch_fill = 0;
    if (out_ckpt) *out_ckpt = ckpt;
}

int kira_wr_append(kira_wr_ctx_t *ctx, uint32_t uid, uint32_t pid, uint64_t mono_ns,
                   uint16_t flags, const uint8_t exe_sha8[8],
                   const void *msg, size_t msg_len,
                   kira_wr_checkpoint_t *out_ckpt, bool *out_sealed) {
    if (out_sealed) *out_sealed = false;
    if (!ctx || (msg_len > 0 && !msg)) return -EINVAL;

    bool is_sec = ((flags & KIRA_WR_FLAG_SECURITY) != 0u) || (uid == 0u);
    kira_wr_record_t *rec = NULL;

    if (is_sec) {
        if (ctx->lane_a_count >= KIRA_WR_LANE_A_SLOTS) return -ENOSPC;
        rec = &ctx->lane_a[ctx->lane_a_count++];
    } else {
        uint32_t b = uid % KIRA_WR_UID_BUCKETS;
        uint32_t slot = ctx->lane_b_counts[b] % KIRA_WR_BUCKET_SLOTS;
        ctx->lane_b_counts[b]++;
        rec = &ctx->lane_b[b][slot];
    }

    memset(rec, 0, sizeof(*rec));
    rec->seq     = ctx->next_seq++;
    rec->mono_ns = mono_ns;
    rec->uid     = uid;
    rec->pid     = pid;
    rec->flags   = flags;

    size_t copy_len = (msg_len > sizeof(rec->payload)) ? sizeof(rec->payload) : msg_len;
    rec->msg_len = (uint16_t)copy_len;
    if (exe_sha8) memcpy(rec->exe_sha8, exe_sha8, sizeof(rec->exe_sha8));
    if (copy_len > 0) memcpy(rec->payload, msg, copy_len);

    uint8_t mac_buf[100];
    wr_serialize_rec_mac_input(rec, mac_buf);
    kira_hmac_sha256(ctx->cur_key, 32, mac_buf, sizeof(mac_buf), rec->tag_mac);

    if (ctx->epoch_fill == 0u) ctx->epoch_first_seq = rec->seq;
    wr_compute_leaf(rec, ctx->epoch_leaves[ctx->epoch_fill++]);

    if (ctx->epoch_fill == KIRA_WR_EPOCH_SPAN) {
        wr_seal_epoch(ctx, rec->seq, mono_ns, out_ckpt);
        if (out_sealed) *out_sealed = true;
    }
    return 0;
}

int kira_wr_verify_record(const kira_wr_record_t *rec, const uint8_t epoch_key[32]) {
    if (!rec || !epoch_key) return -EINVAL;
    uint8_t mac_buf[100];
    wr_serialize_rec_mac_input(rec, mac_buf);
    if (kira_hmac_sha256_verify(epoch_key, 32, mac_buf, sizeof(mac_buf), rec->tag_mac) != 0) {
        return -EACCES;
    }
    return 0;
}

int kira_wr_verify_checkpoint(const kira_wr_checkpoint_t *ckpt, const uint8_t epoch_key[32]) {
    if (!ckpt || !epoch_key) return -EINVAL;
    if (ckpt->last_seq < ckpt->first_seq) return -EACCES;
    uint8_t mac_in[56];
    wr_serialize_ckpt_mac_input(ckpt, mac_in);
    if (kira_hmac_sha256_verify(epoch_key, 32, mac_in, sizeof(mac_in), ckpt->chain_mac) != 0) {
        return -EACCES;
    }
    return 0;
}

int kira_wr_selftest(void) {
    kira_wr_ctx_t *ctx = (kira_wr_ctx_t *)calloc(1U, sizeof(*ctx));
    if (!ctx) return -99;
    uint8_t seed[32], sha_out[8];
    uint8_t sha_a[8] = { 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8 };
    kira_wr_checkpoint_t ckpt;
    bool sealed = false;

    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)(0x30u + i);
    kira_wr_init(ctx, seed);

    /* 1. (pid, starttime) LRU hit, PID-reuse miss, and 64-entry eviction */
    kira_wr_lru_put(ctx, 42u, 1000u, sha_a);
    if (!kira_wr_lru_get(ctx, 42u, 1000u, sha_out) || memcmp(sha_out, sha_a, 8) != 0) { free(ctx); return -1; }
    if (kira_wr_lru_get(ctx, 42u, 1001u, sha_out)) { free(ctx); return -2; }
    for (uint32_t i = 0; i < KIRA_WR_LRU_ENTRIES + 4u; ++i) {
        uint8_t tmp[8] = { (uint8_t)i, 1, 2, 3, 4, 5, 6, 7 };
        kira_wr_lru_put(ctx, 100u + i, 2000u + i, tmp);
    }
    if (kira_wr_lru_get(ctx, 42u, 1000u, sha_out)) { free(ctx); return -3; }
    if (ctx->lru_hits != 1u || ctx->lru_misses != 2u) { free(ctx); return -4; }

    /* 2. Lane A security & root isolation + MAC verification & tamper check */
    if (kira_wr_append(ctx, 1000u, 10u, 100u, KIRA_WR_FLAG_SECURITY, sha_a,
                       "sec-evt", 7u, &ckpt, &sealed) != 0 || sealed) { free(ctx); return -5; }
    if (kira_wr_append(ctx, 0u, 11u, 101u, 0u, sha_a,
                       "root-evt", 8u, &ckpt, &sealed) != 0 || sealed) { free(ctx); return -6; }
    if (ctx->lane_a_count != 2u || kira_wr_verify_record(&ctx->lane_a[0], seed) != 0) { free(ctx); return -7; }
    ctx->lane_a[0].payload[0] ^= 0x01u;
    if (kira_wr_verify_record(&ctx->lane_a[0], seed) == 0) { free(ctx); return -8; }
    ctx->lane_a[0].payload[0] ^= 0x01u;

    /* 3. Per-UID Lane B ring isolation & 64-record Merkle micro-epoch ratchet */
    if (kira_wr_append(ctx, 1002u, 20u, 102u, 0u, sha_a, "quiet", 5u, &ckpt, &sealed) != 0) { free(ctx); return -9; }
    uint32_t sealed_count = 0;
    for (uint32_t i = 0; i < 65u; ++i) {
        if (kira_wr_append(ctx, 1001u, 30u, 200u + i, 0u, sha_a,
                           "flood", 5u, &ckpt, &sealed) != 0) { free(ctx); return -10; }
        if (sealed) {
            sealed_count++;
            if (ckpt.epoch_id != 0u || ckpt.first_seq != 0u || ckpt.last_seq != 63u) { free(ctx); return -11; }
            if (kira_wr_verify_checkpoint(&ckpt, seed) != 0) { free(ctx); return -18; }
            kira_wr_checkpoint_t bad = ckpt;
            bad.first_seq ^= 1u;
            if (kira_wr_verify_checkpoint(&bad, seed) != -EACCES) { free(ctx); return -19; }
            bad = ckpt;
            bad.last_seq ^= 1u;
            if (kira_wr_verify_checkpoint(&bad, seed) != -EACCES) { free(ctx); return -20; }
            bad = ckpt;
            bad.epoch_id ^= 1u;
            if (kira_wr_verify_checkpoint(&bad, seed) != -EACCES) { free(ctx); return -21; }
            bad = ckpt;
            bad.merkle_root[0] ^= 0x01u;
            if (kira_wr_verify_checkpoint(&bad, seed) != -EACCES) { free(ctx); return -22; }
        }
    }
    if (sealed_count != 1u || ctx->epoch_id != 1u || memcmp(ctx->cur_key, seed, 32) == 0) { free(ctx); return -12; }
    if (ctx->lane_a_count != 2u || memcmp(ctx->lane_a[0].payload, "sec-evt", 7) != 0) { free(ctx); return -13; }
    uint32_t quiet_b = 1002u % KIRA_WR_UID_BUCKETS;
    if (ctx->lane_b_counts[quiet_b] != 1u || memcmp(ctx->lane_b[quiet_b][0].payload, "quiet", 5) != 0) { free(ctx); return -14; }
    uint32_t flood_b = 1001u % KIRA_WR_UID_BUCKETS;
    uint32_t last_slot = (ctx->lane_b_counts[flood_b] - 1u) % KIRA_WR_BUCKET_SLOTS;
    if (kira_wr_verify_record(&ctx->lane_b[flood_b][last_slot], seed) == 0 ||
        kira_wr_verify_record(&ctx->lane_b[flood_b][last_slot], ctx->cur_key) != 0) { free(ctx); return -15; }

    /* 4. Lane A exhaustion returns -ENOSPC without freezing anything */
    while (ctx->lane_a_count < KIRA_WR_LANE_A_SLOTS) {
        if (kira_wr_append(ctx, 0u, 99u, 900u, KIRA_WR_FLAG_SECURITY, sha_a,
                           "fill", 4u, &ckpt, &sealed) != 0) { free(ctx); return -16; }
    }
    if (kira_wr_append(ctx, 0u, 99u, 901u, KIRA_WR_FLAG_SECURITY, sha_a,
                       "over", 4u, &ckpt, &sealed) != -ENOSPC) { free(ctx); return -17; }
    { free(ctx); return 0; }
}
