#ifndef KIRA_RELOCCAS_H
#define KIRA_RELOCCAS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_RCAS_MAGIC          0x53414352U /* "RCAS" */
#define KIRA_RCAS_FRAME_SZ       65536U
#define KIRA_RCAS_MAX_EXPANSION  64U
#define KIRA_RCAS_FLAG_BCJ_X86   (1u << 0)

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint64_t target_epoch;
    uint32_t target_size;
    uint32_t delta_lz4_len;
    uint8_t  base_sha256[32];
    uint8_t  target_merkle[32];
} kira_rcas_frame_hdr_t;

void kira_rcas_bcj_x86_encode(uint8_t *buf, size_t len, uint32_t base_vaddr);
void kira_rcas_bcj_x86_decode(uint8_t *buf, size_t len, uint32_t base_vaddr);
void kira_rcas_merkle_4k(const uint8_t *data, size_t len, uint8_t out_root[32]);
int  kira_rcas_encode_frame(const uint8_t *base, size_t base_len,
                            const uint8_t *target, size_t target_len,
                            uint64_t target_epoch, bool enable_bcj,
                            kira_rcas_frame_hdr_t *out_hdr,
                            uint8_t *out_delta, size_t out_cap);
int  kira_rcas_apply_frame(const uint8_t *base, size_t base_len,
                           const kira_rcas_frame_hdr_t *hdr,
                           const uint8_t *delta, size_t delta_len,
                           uint64_t min_epoch_floor,
                           uint8_t *out_target, size_t out_cap);
int  kira_rcas_selftest(void);
#endif
