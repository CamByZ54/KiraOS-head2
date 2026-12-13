#ifndef KIRA_WORM_RATCHET_H
#define KIRA_WORM_RATCHET_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_WR_LANE_A_SLOTS   256U
#define KIRA_WR_UID_BUCKETS    24U
#define KIRA_WR_BUCKET_SLOTS   32U
#define KIRA_WR_EPOCH_SPAN     64U
#define KIRA_WR_LRU_ENTRIES    64U
#define KIRA_WR_FLAG_SECURITY  (1u << 0)

typedef struct {
    uint64_t seq;
    uint64_t mono_ns;
    uint32_t uid;
    uint32_t pid;
    uint16_t flags;
    uint16_t msg_len;
    uint8_t  exe_sha8[8];
    uint8_t  payload[64];
    uint8_t  tag_mac[32];
} kira_wr_record_t;

typedef struct {
    uint64_t epoch_id;
    uint64_t first_seq;
    uint64_t last_seq;
    uint8_t  merkle_root[32];
    uint8_t  chain_mac[32];
} kira_wr_checkpoint_t;

typedef struct {
    uint32_t pid;
    uint64_t starttime;
    uint8_t  exe_sha8[8];
    uint64_t last_hit;
} kira_wr_lru_entry_t;

typedef struct {
    uint64_t next_seq;
    uint64_t epoch_id;
    uint32_t lane_a_count;
    uint32_t lane_b_counts[KIRA_WR_UID_BUCKETS];
    uint32_t epoch_fill;
    uint8_t  cur_key[32];
    uint8_t  epoch_leaves[KIRA_WR_EPOCH_SPAN][32];
    uint64_t epoch_first_seq;
    kira_wr_record_t lane_a[KIRA_WR_LANE_A_SLOTS];
    kira_wr_record_t lane_b[KIRA_WR_UID_BUCKETS][KIRA_WR_BUCKET_SLOTS];
    kira_wr_lru_entry_t lru[KIRA_WR_LRU_ENTRIES];
    uint64_t lru_clock;
    uint64_t lru_hits;
    uint64_t lru_misses;
} kira_wr_ctx_t;

void kira_wr_init(kira_wr_ctx_t *ctx, const uint8_t root_seed[32]);
void kira_wr_lru_put(kira_wr_ctx_t *ctx, uint32_t pid, uint64_t starttime, const uint8_t exe_sha8[8]);
bool kira_wr_lru_get(kira_wr_ctx_t *ctx, uint32_t pid, uint64_t starttime, uint8_t out_sha8[8]);
int  kira_wr_append(kira_wr_ctx_t *ctx, uint32_t uid, uint32_t pid, uint64_t mono_ns,
                    uint16_t flags, const uint8_t exe_sha8[8],
                    const void *msg, size_t msg_len,
                    kira_wr_checkpoint_t *out_ckpt, bool *out_sealed);
int  kira_wr_verify_record(const kira_wr_record_t *rec, const uint8_t epoch_key[32]);
int  kira_wr_selftest(void);
#endif
