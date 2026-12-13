#include "kira_blk_cache.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_BLK_BYTES 128U
#define TEST_DISK_BLKS 256U

typedef struct mock_blk_dev {
    uint8_t storage[TEST_DISK_BLKS][TEST_BLK_BYTES];
    uint64_t write_log[512];
    uint32_t write_flags_log[512];
    uint32_t write_log_len;
    uint32_t read_calls;
    uint32_t write_calls;
    uint32_t flush_calls;
    bool fail_writes;
    bool fail_flushes;
} mock_blk_dev_t;

static int mock_read_block(void *ctx, uint64_t lba, void *buf, size_t bytes)
{
    mock_blk_dev_t *dev = (mock_blk_dev_t *)ctx;
    if (lba >= TEST_DISK_BLKS || bytes != TEST_BLK_BYTES) {
        return -EINVAL;
    }
    memcpy(buf, dev->storage[lba], bytes);
    dev->read_calls++;
    return 0;
}

static int mock_write_block(void *ctx, uint64_t lba, const void *buf,
                            size_t bytes, uint32_t write_flags)
{
    mock_blk_dev_t *dev = (mock_blk_dev_t *)ctx;
    dev->write_calls++;
    if (dev->fail_writes) {
        return -EIO;
    }
    if (bytes == 0U || (bytes % TEST_BLK_BYTES) != 0U) {
        return -EINVAL;
    }
    uint64_t nblks = bytes / TEST_BLK_BYTES;
    if (lba + nblks > TEST_DISK_BLKS) {
        return -EINVAL;
    }

    const uint8_t *src = (const uint8_t *)buf;
    for (uint64_t i = 0U; i < nblks; ++i) {
        memcpy(dev->storage[lba + i], src + (i * TEST_BLK_BYTES), TEST_BLK_BYTES);
        if (dev->write_log_len < 512U) {
            dev->write_log[dev->write_log_len] = lba + i;
            dev->write_flags_log[dev->write_log_len] = write_flags;
            dev->write_log_len++;
        }
    }
    return 0;
}

static int mock_flush_device(void *ctx)
{
    mock_blk_dev_t *dev = (mock_blk_dev_t *)ctx;
    dev->flush_calls++;
    if (dev->fail_flushes) {
        return -EIO;
    }
    return 0;
}

static void init_mock_dev(mock_blk_dev_t *dev)
{
    memset(dev, 0, sizeof(*dev));
    for (uint32_t lba = 0U; lba < TEST_DISK_BLKS; ++lba) {
        for (size_t b = 0U; b < TEST_BLK_BYTES; ++b) {
            dev->storage[lba][b] = (uint8_t)((lba * 31U + b) & 0xFFU);
        }
    }
}

static void test_slru_hit_promotion_eviction_and_rehash(void)
{
    mock_blk_dev_t dev;
    init_mock_dev(&dev);

    kira_blk_desc_t descs[8];
    kira_blk_hash_slot_t htab[16];
    uint8_t slab[8U * TEST_BLK_BYTES];
    kira_blk_cache_t cache;

    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 8U;
    cfg.hash_table = htab;
    cfg.hash_cap = 16U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = TEST_BLK_BYTES;
    cfg.hot_cap = 4U;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = mock_read_block;
    cfg.ops.write_block = mock_write_block;
    cfg.ops.flush_device = mock_flush_device;
    cfg.ops.has_verified_flush = true;
    cfg.ops.awupf_blocks = 4U;

    assert(kira_blk_cache_init(&cache, &cfg) == 0);

    uint8_t buf[TEST_BLK_BYTES];
    kira_blk_desc_t desc;

    /* Load LBAs 0..3 into probation and promote them to hot on second read */
    for (uint64_t lba = 0U; lba < 4U; ++lba) {
        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_NONE) == 0);
        assert(memcmp(buf, dev.storage[lba], TEST_BLK_BYTES) == 0);
        assert(kira_blk_cache_lookup_desc(&cache, lba, &desc) == 0);
        assert(desc.queue == KIRA_BLK_Q_PROBATION);

        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_NONE) == 0);
        assert(kira_blk_cache_lookup_desc(&cache, lba, &desc) == 0);
        assert(desc.queue == KIRA_BLK_Q_HOT);
    }

    assert(cache.hot_count == 4U);
    assert(cache.stats.promotions == 4U);
    assert(cache.stats.read_hits == 4U);
    assert(cache.stats.read_misses == 4U);

    /* Load LBAs 10..29 once each -> should churn probation and trigger in-place rehash,
     * while preserving all 4 hot blocks (0..3). */
    for (uint64_t lba = 10U; lba < 30U; ++lba) {
        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_NONE) == 0);
        assert(memcmp(buf, dev.storage[lba], TEST_BLK_BYTES) == 0);
    }

    for (uint64_t lba = 0U; lba < 4U; ++lba) {
        assert(kira_blk_cache_lookup_desc(&cache, lba, &desc) == 0);
        assert(desc.queue == KIRA_BLK_Q_HOT);
    }
    assert(cache.stats.evictions >= 16U);
    assert(cache.stats.rehash_count >= 1U);

    /* Promote a 5th block (LBA 29) -> must demote oldest hot block (LBA 0) to probation */
    assert(kira_blk_cache_read(&cache, 29U, buf, KIRA_BLK_IO_NONE) == 0);
    assert(kira_blk_cache_lookup_desc(&cache, 29U, &desc) == 0);
    assert(desc.queue == KIRA_BLK_Q_HOT);
    assert(kira_blk_cache_lookup_desc(&cache, 0U, &desc) == 0);
    assert(desc.queue == KIRA_BLK_Q_PROBATION);
    assert(cache.stats.demotions == 1U);

    printf("[PASS] test_slru_hit_promotion_eviction_and_rehash (evictions=%llu, rehashes=%llu)\n",
           (unsigned long long)cache.stats.evictions,
           (unsigned long long)cache.stats.rehash_count);
}

static void test_scan_resistance_dropbehind_and_bypass(void)
{
    mock_blk_dev_t dev;
    init_mock_dev(&dev);

    kira_blk_desc_t descs[8];
    kira_blk_hash_slot_t htab[16];
    uint8_t slab[8U * TEST_BLK_BYTES];
    kira_blk_cache_t cache;

    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 8U;
    cfg.hash_table = htab;
    cfg.hash_cap = 16U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = TEST_BLK_BYTES;
    cfg.hot_cap = 4U;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = mock_read_block;
    cfg.ops.write_block = mock_write_block;
    cfg.ops.flush_device = mock_flush_device;
    cfg.ops.has_verified_flush = true;

    assert(kira_blk_cache_init(&cache, &cfg) == 0);

    uint8_t buf[TEST_BLK_BYTES];
    kira_blk_desc_t desc;

    /* Populate 4 hot blocks and 4 probation blocks */
    for (uint64_t lba = 0U; lba < 4U; ++lba) {
        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_NONE) == 0);
        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_NONE) == 0);
    }
    for (uint64_t lba = 4U; lba < 8U; ++lba) {
        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_NONE) == 0);
    }

    uint64_t evictions_before = cache.stats.evictions;

    /* Sequential scan of 64 blocks with DROPBEHIND must not evict working set */
    for (uint64_t lba = 50U; lba < 114U; ++lba) {
        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_DROPBEHIND) == 0);
        assert(memcmp(buf, dev.storage[lba], TEST_BLK_BYTES) == 0);
    }

    assert(cache.stats.evictions == evictions_before);
    assert(cache.stats.dropbehind_ops == 64U);
    for (uint64_t lba = 0U; lba < 8U; ++lba) {
        assert(kira_blk_cache_lookup_desc(&cache, lba, &desc) == 0);
    }

    /* BYPASS read and write must not pollute cache and must stay coherent */
    uint8_t bypass_data[TEST_BLK_BYTES];
    memset(bypass_data, 0xCC, sizeof(bypass_data));
    assert(kira_blk_cache_write(&cache, 120U, bypass_data, KIRA_BLK_IO_BYPASS) == 0);
    assert(kira_blk_cache_lookup_desc(&cache, 120U, &desc) == -ENOENT);
    assert(memcmp(dev.storage[120U], bypass_data, TEST_BLK_BYTES) == 0);

    assert(kira_blk_cache_read(&cache, 120U, buf, KIRA_BLK_IO_BYPASS) == 0);
    assert(memcmp(buf, bypass_data, TEST_BLK_BYTES) == 0);
    assert(cache.stats.bypass_ops == 2U);

    printf("[PASS] test_scan_resistance_dropbehind_and_bypass (dropbehind=%llu, bypass=%llu)\n",
           (unsigned long long)cache.stats.dropbehind_ops,
           (unsigned long long)cache.stats.bypass_ops);
}

static void test_write_through_auto_downgrade(void)
{
    mock_blk_dev_t dev;
    init_mock_dev(&dev);

    kira_blk_desc_t descs[8];
    kira_blk_hash_slot_t htab[16];
    uint8_t slab[8U * TEST_BLK_BYTES];
    kira_blk_cache_t cache;

    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 8U;
    cfg.hash_table = htab;
    cfg.hash_cap = 16U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = TEST_BLK_BYTES;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = mock_read_block;
    cfg.ops.write_block = mock_write_block;
    cfg.ops.flush_device = mock_flush_device;
    cfg.ops.has_verified_flush = false; /* Forces write-through downgrade */

    assert(kira_blk_cache_init(&cache, &cfg) == 0);
    assert(cache.mode == KIRA_BLK_MODE_WRITE_THROUGH);
    assert(cache.auto_downgraded_wt == true);

    uint8_t payload[TEST_BLK_BYTES];
    memset(payload, 0x42, sizeof(payload));
    assert(kira_blk_cache_write(&cache, 7U, payload, KIRA_BLK_IO_NONE) == 0);

    /* Must have written straight through to backing storage with FUA and 0 dirty blocks */
    assert(dev.write_calls == 1U);
    assert((dev.write_flags_log[0] & KIRA_BLK_WFLAG_FUA) != 0U);
    assert(memcmp(dev.storage[7U], payload, TEST_BLK_BYTES) == 0);
    assert(cache.dirty_count == 0U);

    printf("[PASS] test_write_through_auto_downgrade (auto_downgraded_wt=true, write_calls=%u)\n",
           dev.write_calls);
}

static void test_epoch_barrier_vs_full_flush(void)
{
    mock_blk_dev_t dev;
    init_mock_dev(&dev);

    kira_blk_desc_t descs[8];
    kira_blk_hash_slot_t htab[16];
    uint8_t slab[8U * TEST_BLK_BYTES];
    kira_blk_cache_t cache;

    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 8U;
    cfg.hash_table = htab;
    cfg.hash_cap = 16U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = TEST_BLK_BYTES;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = mock_read_block;
    cfg.ops.write_block = mock_write_block;
    cfg.ops.flush_device = mock_flush_device;
    cfg.ops.has_verified_flush = true;

    assert(kira_blk_cache_init(&cache, &cfg) == 0);
    assert(cache.mode == KIRA_BLK_MODE_WRITE_BACK);

    uint8_t blk_a[TEST_BLK_BYTES];
    uint8_t blk_b[TEST_BLK_BYTES];
    uint8_t blk_c[TEST_BLK_BYTES];
    memset(blk_a, 0x11, sizeof(blk_a));
    memset(blk_b, 0x22, sizeof(blk_b));
    memset(blk_c, 0x33, sizeof(blk_c));

    /* Epoch 1: write LBA 10 and LBA 11 */
    assert(kira_blk_cache_write(&cache, 10U, blk_a, KIRA_BLK_IO_NONE) == 0);
    assert(kira_blk_cache_write(&cache, 11U, blk_b, KIRA_BLK_IO_NONE) == 0);
    assert(dev.write_calls == 0U);
    assert(cache.dirty_count == 2U);

    /* BARRIER: drains epoch 1 to device without calling flush_device */
    assert(kira_blk_cache_sync(&cache, KIRA_SYNC_BARRIER) == 0);
    assert(cache.dirty_count == 0U);
    assert(dev.write_calls == 2U);
    assert(dev.flush_calls == 0U);
    assert(cache.flushed_epoch == 1U);
    assert(cache.durable_epoch == 0U);
    assert(cache.current_epoch == 2U);

    /* Epoch 2: write LBA 12, then FULL flush -> drains epoch 2 and calls flush_device */
    assert(kira_blk_cache_write(&cache, 12U, blk_c, KIRA_BLK_IO_NONE) == 0);
    assert(kira_blk_cache_sync(&cache, KIRA_SYNC_FULL) == 0);
    assert(cache.dirty_count == 0U);
    assert(dev.write_calls == 3U);
    assert(dev.flush_calls == 1U);
    assert(cache.durable_epoch == 2U);
    assert(cache.stats.barrier_syncs == 1U);
    assert(cache.stats.full_syncs == 1U);
    assert(cache.stats.device_flushes == 1U);

    /* Verify strict epoch writeback order: LBAs 10, 11 before LBA 12 */
    assert(dev.write_log_len == 3U);
    assert((dev.write_log[0] == 10U && dev.write_log[1] == 11U) ||
           (dev.write_log[0] == 11U && dev.write_log[1] == 10U));
    assert(dev.write_log[2] == 12U);

    printf("[PASS] test_epoch_barrier_vs_full_flush (barriers=%llu, full=%llu, flushes=%llu)\n",
           (unsigned long long)cache.stats.barrier_syncs,
           (unsigned long long)cache.stats.full_syncs,
           (unsigned long long)cache.stats.device_flushes);
}

static void test_nvme_awupf_and_pin_cap(void)
{
    mock_blk_dev_t dev;
    init_mock_dev(&dev);

    kira_blk_desc_t descs[8];
    kira_blk_hash_slot_t htab[16];
    uint8_t slab[8U * TEST_BLK_BYTES];
    kira_blk_cache_t cache;

    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 8U;
    cfg.hash_table = htab;
    cfg.hash_cap = 16U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = TEST_BLK_BYTES;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = mock_read_block;
    cfg.ops.write_block = mock_write_block;
    cfg.ops.flush_device = mock_flush_device;
    cfg.ops.has_verified_flush = true;
    cfg.ops.awupf_blocks = 4U;

    assert(kira_blk_cache_init(&cache, &cfg) == 0);

    uint8_t multi_buf[8U * TEST_BLK_BYTES];
    memset(multi_buf, 0x99, sizeof(multi_buf));

    /* Reject non-power-of-two (3), unaligned (start=2, count=4), and > AWUPF (8) */
    assert(kira_blk_cache_write_atomic(&cache, 0U, 3U, multi_buf, KIRA_BLK_ATOMIC_REQ) == -EINVAL);
    assert(kira_blk_cache_write_atomic(&cache, 2U, 4U, multi_buf, KIRA_BLK_ATOMIC_REQ) == -EINVAL);
    assert(kira_blk_cache_write_atomic(&cache, 0U, 8U, multi_buf, KIRA_BLK_ATOMIC_REQ) == -EINVAL);
    assert(cache.stats.atomic_rejects == 3U);

    /* Accept aligned power-of-two <= AWUPF (start=8, count=4) */
    assert(kira_blk_cache_write_atomic(&cache, 8U, 4U, multi_buf, KIRA_BLK_ATOMIC_REQ) == 0);
    assert(cache.stats.atomic_writes == 1U);
    assert((dev.write_flags_log[0] & KIRA_BLK_WFLAG_ATOMIC) != 0U);

    /* Pin cap: slot_count / 2 == 4 */
    uint8_t buf[TEST_BLK_BYTES];
    for (uint64_t lba = 0U; lba < 5U; ++lba) {
        assert(kira_blk_cache_read(&cache, lba, buf, KIRA_BLK_IO_NONE) == 0);
    }
    for (uint64_t lba = 0U; lba < 4U; ++lba) {
        void *frame = NULL;
        assert(kira_blk_cache_pin(&cache, lba, &frame) == 0);
        assert(frame != NULL);
    }
    assert(cache.pinned_slots == 4U);
    assert(kira_blk_cache_pin(&cache, 4U, NULL) == -EBUSY);

    /* Unpin one and verify next pin succeeds */
    assert(kira_blk_cache_unpin(&cache, 0U) == 0);
    assert(kira_blk_cache_pin(&cache, 4U, NULL) == 0);
    assert(cache.pinned_slots == 4U);

    printf("[PASS] test_nvme_awupf_and_pin_cap (atomic_ok=%llu, atomic_reject=%llu, pin_cap=%u)\n",
           (unsigned long long)cache.stats.atomic_writes,
           (unsigned long long)cache.stats.atomic_rejects,
           cache.pin_cap);
}

static void test_writeback_io_error_quarantine_no_silent_drop(void)
{
    mock_blk_dev_t dev;
    init_mock_dev(&dev);

    kira_blk_desc_t descs[8];
    kira_blk_hash_slot_t htab[16];
    uint8_t slab[8U * TEST_BLK_BYTES];
    kira_blk_cache_t cache;

    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 8U;
    cfg.hash_table = htab;
    cfg.hash_cap = 16U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = TEST_BLK_BYTES;
    cfg.max_write_retries = 3U;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = mock_read_block;
    cfg.ops.write_block = mock_write_block;
    cfg.ops.flush_device = mock_flush_device;
    cfg.ops.has_verified_flush = true;

    assert(kira_blk_cache_init(&cache, &cfg) == 0);

    uint8_t dirty_data[TEST_BLK_BYTES];
    memset(dirty_data, 0xDE, sizeof(dirty_data));
    assert(kira_blk_cache_write(&cache, 20U, dirty_data, KIRA_BLK_IO_NONE) == 0);
    assert(cache.dirty_count == 1U);

    /* Inject unrecoverable writeback I/O failure */
    dev.fail_writes = true;
    assert(kira_blk_cache_sync(&cache, KIRA_SYNC_FULL) == -EIO);

    /* Must have retried 3 times, entered read_only_quarantine, and NOT dropped dirty block */
    assert(dev.write_calls == 3U);
    assert(cache.read_only_quarantine == true);
    assert(cache.dirty_count == 1U);
    assert(cache.stats.io_errors == 1U);

    kira_blk_desc_t desc;
    assert(kira_blk_cache_lookup_desc(&cache, 20U, &desc) == 0);
    assert((desc.flags & KIRA_BLK_FLAG_DIRTY) != 0U);
    assert((desc.flags & KIRA_BLK_FLAG_IO_ERR) != 0U);
    assert(desc.write_retries == 3U);

    /* Further writes must be rejected with -EROFS */
    assert(kira_blk_cache_write(&cache, 21U, dirty_data, KIRA_BLK_IO_NONE) == -EROFS);

    /* Quarantined dirty block must still be readable intact for recovery */
    uint8_t readback[TEST_BLK_BYTES];
    assert(kira_blk_cache_read(&cache, 20U, readback, KIRA_BLK_IO_NONE) == 0);
    assert(memcmp(readback, dirty_data, TEST_BLK_BYTES) == 0);

    printf("[PASS] test_writeback_io_error_quarantine_no_silent_drop (retries=%u, dirty_preserved=%u)\n",
           desc.write_retries, cache.dirty_count);
}

static void test_crc32c_bitflip_detection(void)
{
    mock_blk_dev_t dev;
    init_mock_dev(&dev);

    kira_blk_desc_t descs[4];
    kira_blk_hash_slot_t htab[8];
    uint8_t slab[4U * TEST_BLK_BYTES];
    kira_blk_cache_t cache;

    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 4U;
    cfg.hash_table = htab;
    cfg.hash_cap = 8U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = TEST_BLK_BYTES;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = mock_read_block;
    cfg.ops.write_block = mock_write_block;
    cfg.ops.flush_device = mock_flush_device;
    cfg.ops.has_verified_flush = true;

    assert(kira_blk_cache_init(&cache, &cfg) == 0);

    /* Standard Castagnoli CRC32C check vector */
    assert(kira_blk_crc32c("123456789", 9U) == 0xE3069283U);

    uint8_t buf[TEST_BLK_BYTES];
    assert(kira_blk_cache_read(&cache, 5U, buf, KIRA_BLK_IO_NONE) == 0);

    /* Pin to obtain exact frame pointer, then simulate a 1-bit DRAM flip */
    void *frame_ptr = NULL;
    assert(kira_blk_cache_pin(&cache, 5U, &frame_ptr) == 0);
    assert(kira_blk_cache_unpin(&cache, 5U) == 0);
    ((uint8_t *)frame_ptr)[17] ^= 0x04U;

    /* Next read hit must detect the CRC32C mismatch */
    assert(kira_blk_cache_read(&cache, 5U, buf, KIRA_BLK_IO_NONE) == -EBADMSG);
    assert(cache.stats.crc_errors == 1U);

    kira_blk_desc_t desc;
    assert(kira_blk_cache_lookup_desc(&cache, 5U, &desc) == 0);
    assert((desc.flags & KIRA_BLK_FLAG_CORRUPT) != 0U);

    /* Corrupting a dirty block must abort writeback and quarantine without writing corrupt data */
    memset(buf, 0xAB, sizeof(buf));
    assert(kira_blk_cache_write(&cache, 6U, buf, KIRA_BLK_IO_NONE) == 0);
    void *dirty_frame = NULL;
    assert(kira_blk_cache_pin(&cache, 6U, &dirty_frame) == 0);
    assert(kira_blk_cache_unpin(&cache, 6U) == 0);
    ((uint8_t *)dirty_frame)[3] ^= 0x01U;

    uint32_t writes_before = dev.write_calls;
    assert(kira_blk_cache_sync(&cache, KIRA_SYNC_FULL) == -EBADMSG);
    assert(dev.write_calls == writes_before);
    assert(cache.read_only_quarantine == true);
    assert(cache.stats.crc_errors == 2U);

    printf("[PASS] test_crc32c_bitflip_detection (crc_errors=%llu, quarantine=true)\n",
           (unsigned long long)cache.stats.crc_errors);
}

int main(void)
{
    assert(sizeof(kira_blk_desc_t) == 48U);
    assert(kira_blk_cache_selftest() == 0);
    printf("[PASS] kira_blk_cache_selftest (sizeof(kira_blk_desc_t)=%zu)\n",
           sizeof(kira_blk_desc_t));

    test_slru_hit_promotion_eviction_and_rehash();
    test_scan_resistance_dropbehind_and_bypass();
    test_write_through_auto_downgrade();
    test_epoch_barrier_vs_full_flush();
    test_nvme_awupf_and_pin_cap();
    test_writeback_io_error_quarantine_no_silent_drop();
    test_crc32c_bitflip_detection();

    printf("ALL 8/8 KIRA_BLK_CACHE TESTS PASSED.\n");
    return 0;
}
