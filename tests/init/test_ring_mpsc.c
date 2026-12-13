#include "kira_ring_mpsc.h"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static kira_ring_msg_t make_msg(uint64_t tag, uint64_t payload, uint32_t flags, uint32_t tid) {
    kira_ring_msg_t m;
    m.tag     = tag;
    m.payload = payload;
    m.flags   = flags;
    m.src_tid = tid;
    return m;
}

static void test_alignment_and_validation(void) {
    /* Verify cache-line separation on SPSC and MPSC control structures. */
    assert(_Alignof(kira_ring_spsc_t) >= KIRA_RING_CACHE_LINE);
    assert(_Alignof(kira_ring_mpsc_t) >= KIRA_RING_CACHE_LINE);

    size_t spsc_head_off = offsetof(kira_ring_spsc_t, head);
    size_t spsc_tail_off = offsetof(kira_ring_spsc_t, tail);
    assert((spsc_head_off % KIRA_RING_CACHE_LINE) == 0U);
    assert((spsc_tail_off % KIRA_RING_CACHE_LINE) == 0U);
    assert((spsc_tail_off - spsc_head_off) >= KIRA_RING_CACHE_LINE);

    size_t mpsc_enq_off = offsetof(kira_ring_mpsc_t, enqueue_pos);
    size_t mpsc_deq_off = offsetof(kira_ring_mpsc_t, dequeue_pos);
    assert((mpsc_enq_off % KIRA_RING_CACHE_LINE) == 0U);
    assert((mpsc_deq_off % KIRA_RING_CACHE_LINE) == 0U);
    assert((mpsc_deq_off - mpsc_enq_off) >= KIRA_RING_CACHE_LINE);

    /* Reject invalid capacities and NULL pointers. */
    kira_ring_spsc_t spsc;
    kira_ring_mpsc_t mpsc;
    assert(kira_ring_spsc_init(NULL, 16U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_spsc_init(&spsc, 0U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_spsc_init(&spsc, 1U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_spsc_init(&spsc, 3U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_spsc_init(&spsc, 12U) == KIRA_RING_ERR_INVAL);

    assert(kira_ring_mpsc_init(NULL, 16U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_mpsc_init(&mpsc, 0U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_mpsc_init(&mpsc, 1U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_mpsc_init(&mpsc, 6U) == KIRA_RING_ERR_INVAL);
    assert(kira_ring_mpsc_init(&mpsc, 100U) == KIRA_RING_ERR_INVAL);
}

static void test_spsc_basic_and_wraparound(void) {
    kira_ring_spsc_t q;
    assert(kira_ring_spsc_init(&q, 8U) == KIRA_RING_OK);
    assert(kira_ring_spsc_capacity(&q) == 8U);
    assert(kira_ring_spsc_is_empty(&q));
    assert(!kira_ring_spsc_is_full(&q));

    kira_ring_msg_t out;
    assert(kira_ring_spsc_pop(&q, &out) == KIRA_RING_ERR_EMPTY);

    /* Fill to exact capacity and verify FULL rejection. */
    for (uint64_t i = 0U; i < 8U; ++i) {
        kira_ring_msg_t m = make_msg(i, i * 100U, 1U, 7U);
        assert(kira_ring_spsc_push(&q, &m) == KIRA_RING_OK);
    }
    assert(kira_ring_spsc_is_full(&q));
    assert(kira_ring_spsc_size(&q) == 8U);
    kira_ring_msg_t extra = make_msg(99U, 99U, 0U, 0U);
    assert(kira_ring_spsc_push(&q, &extra) == KIRA_RING_ERR_FULL);

    /* Drain 5, push 5 more to force wrap-around across index 0. */
    for (uint64_t i = 0U; i < 5U; ++i) {
        assert(kira_ring_spsc_pop(&q, &out) == KIRA_RING_OK);
        assert(out.tag == i && out.payload == i * 100U && out.src_tid == 7U);
    }
    assert(kira_ring_spsc_size(&q) == 3U);

    for (uint64_t i = 8U; i < 13U; ++i) {
        kira_ring_msg_t m = make_msg(i, i * 100U, 2U, 7U);
        assert(kira_ring_spsc_push(&q, &m) == KIRA_RING_OK);
    }
    assert(kira_ring_spsc_is_full(&q));

    /* Drain remaining 8 and verify strict FIFO ordering. */
    for (uint64_t i = 5U; i < 13U; ++i) {
        assert(kira_ring_spsc_pop(&q, &out) == KIRA_RING_OK);
        assert(out.tag == i && out.payload == i * 100U);
    }
    assert(kira_ring_spsc_is_empty(&q));
    assert(kira_ring_spsc_pop(&q, &out) == KIRA_RING_ERR_EMPTY);

    kira_ring_spsc_destroy(&q);
}

static void test_spsc_batch_and_static_storage(void) {
    kira_ring_msg_t storage[16];
    kira_ring_spsc_t q;
    assert(kira_ring_spsc_init_static(&q, storage, 16U) == KIRA_RING_OK);

    kira_ring_msg_t in_buf[20];
    kira_ring_msg_t out_buf[20];
    for (size_t i = 0U; i < 20U; ++i) {
        in_buf[i] = make_msg(1000U + i, i * 17U, 3U, 1U);
    }

    /* Push 10, pop 6 (advance head=10, tail=6), then push batch of 20 -> only 12 fit. */
    assert(kira_ring_spsc_push_batch(&q, in_buf, 10U) == 10U);
    assert(kira_ring_spsc_pop_batch(&q, out_buf, 6U) == 6U);
    for (size_t i = 0U; i < 6U; ++i) {
        assert(out_buf[i].tag == 1000U + i);
    }

    /* This batch wraps around the end of the 16-slot buffer. */
    size_t pushed = kira_ring_spsc_push_batch(&q, in_buf, 20U);
    assert(pushed == 12U);
    assert(kira_ring_spsc_is_full(&q));

    /* Pop all 16 across wrap boundary in one batch. */
    size_t popped = kira_ring_spsc_pop_batch(&q, out_buf, 20U);
    assert(popped == 16U);
    assert(kira_ring_spsc_is_empty(&q));

    for (size_t i = 0U; i < 4U; ++i) {
        assert(out_buf[i].tag == 1006U + i);
    }
    for (size_t i = 0U; i < 12U; ++i) {
        assert(out_buf[4U + i].tag == 1000U + i);
    }

    /* Stress 4096 messages across many wrap-arounds. */
    uint64_t next_send = 0U;
    uint64_t next_recv = 0U;
    while (next_recv < 4096U) {
        size_t chunk = (size_t)((next_send % 7U) + 1U);
        if (next_send + chunk > 4096U) {
            chunk = (size_t)(4096U - next_send);
        }
        for (size_t i = 0U; i < chunk; ++i) {
            in_buf[i] = make_msg(next_send + i, (next_send + i) ^ 0xA5A5U, 0U, 2U);
        }
        size_t w = kira_ring_spsc_push_batch(&q, in_buf, chunk);
        next_send += w;

        size_t r = kira_ring_spsc_pop_batch(&q, out_buf, 5U);
        for (size_t i = 0U; i < r; ++i) {
            assert(out_buf[i].tag == next_recv);
            assert(out_buf[i].payload == (next_recv ^ 0xA5A5U));
            ++next_recv;
        }
    }

    kira_ring_spsc_reset(&q);
    assert(kira_ring_spsc_is_empty(&q));
    kira_ring_spsc_destroy(&q);
}

static void test_mpsc_vyukov_interleaved_producers(void) {
    kira_ring_mpsc_t q;
    assert(kira_ring_mpsc_init(&q, 8U) == KIRA_RING_OK);
    assert(kira_ring_mpsc_capacity(&q) == 8U);
    assert(kira_ring_mpsc_is_empty(&q));

    /*
     * Simulate out-of-order concurrent producers using reserve/commit:
     * Producer 1 claims ticket 0, Producer 2 claims ticket 1, Producer 3 claims ticket 2.
     * Producer 2 & 3 commit BEFORE Producer 1 finishes writing.
     * Vyukov per-slot sequence counters MUST prevent consumer from reading ticket 1
     * until ticket 0 is committed, then deliver 0, 1, 2 in strict FIFO order.
     */
    size_t t0 = 0U, t1 = 0U, t2 = 0U;
    kira_ring_msg_t *s0 = NULL, *s1 = NULL, *s2 = NULL;

    assert(kira_ring_mpsc_reserve(&q, &t0, &s0) == KIRA_RING_OK);
    assert(kira_ring_mpsc_reserve(&q, &t1, &s1) == KIRA_RING_OK);
    assert(kira_ring_mpsc_reserve(&q, &t2, &s2) == KIRA_RING_OK);
    assert(t0 == 0U && t1 == 1U && t2 == 2U);

    *s1 = make_msg(101U, 0x1111U, 1U, 2U);
    kira_ring_mpsc_commit(&q, t1);
    *s2 = make_msg(102U, 0x2222U, 1U, 3U);
    kira_ring_mpsc_commit(&q, t2);

    /* Consumer must see EMPTY while ticket 0 is still uncommitted. */
    kira_ring_msg_t out;
    assert(kira_ring_mpsc_pop(&q, &out) == KIRA_RING_ERR_EMPTY);

    /* Now Producer 1 commits ticket 0; all 3 become readable in order. */
    *s0 = make_msg(100U, 0x0000U, 1U, 1U);
    kira_ring_mpsc_commit(&q, t0);

    kira_ring_msg_t batch_out[4];
    size_t n = kira_ring_mpsc_pop_batch(&q, batch_out, 4U);
    assert(n == 3U);
    assert(batch_out[0].tag == 100U && batch_out[0].src_tid == 1U);
    assert(batch_out[1].tag == 101U && batch_out[1].src_tid == 2U);
    assert(batch_out[2].tag == 102U && batch_out[2].src_tid == 3U);
    assert(kira_ring_mpsc_is_empty(&q));

    kira_ring_mpsc_destroy(&q);
}

static void test_mpsc_multi_producer_batch_and_wraparound(void) {
    kira_ring_mpsc_slot_t storage[32];
    kira_ring_mpsc_t q;
    assert(kira_ring_mpsc_init_static(&q, storage, 32U) == KIRA_RING_OK);

    /* Verify exact full boundary and recovery. */
    for (uint64_t i = 0U; i < 32U; ++i) {
        kira_ring_msg_t m = make_msg(i, i * 3U, 0U, (uint32_t)(i % 4U));
        assert(kira_ring_mpsc_push(&q, &m) == KIRA_RING_OK);
    }
    assert(kira_ring_mpsc_is_full(&q));
    kira_ring_msg_t overflow = make_msg(999U, 0U, 0U, 0U);
    assert(kira_ring_mpsc_push(&q, &overflow) == KIRA_RING_ERR_FULL);
    assert(kira_ring_mpsc_push_batch(&q, &overflow, 1U) == 0U);

    kira_ring_msg_t drained[32];
    assert(kira_ring_mpsc_pop_batch(&q, drained, 32U) == 32U);
    for (uint64_t i = 0U; i < 32U; ++i) {
        assert(drained[i].tag == i && drained[i].payload == i * 3U);
    }

    /*
     * Interleaved 4-producer simulation with mixed single pushes, batch pushes,
     * and consumer batch pops across 8192 total messages (256 full wrap-arounds).
     */
    const uint32_t num_producers    = 4U;
    const uint64_t msgs_per_prod    = 2048U;
    uint64_t       prod_sent[4]     = {0U, 0U, 0U, 0U};
    uint64_t       prod_expected[4] = {0U, 0U, 0U, 0U};
    uint64_t       total_received   = 0U;
    const uint64_t total_target     = (uint64_t)num_producers * msgs_per_prod;

    kira_ring_msg_t pbuf[10];
    kira_ring_msg_t cbuf[12];
    uint64_t        step = 0U;

    while (total_received < total_target) {
        for (uint32_t p = 0U; p < num_producers; ++p) {
            if (prod_sent[p] >= msgs_per_prod) {
                continue;
            }
            size_t want = (size_t)(((step + p) % 6U) + 1U);
            if (prod_sent[p] + want > msgs_per_prod) {
                want = (size_t)(msgs_per_prod - prod_sent[p]);
            }

            if (want == 1U) {
                kira_ring_msg_t m = make_msg(prod_sent[p],
                                             ((uint64_t)p << 32) | prod_sent[p],
                                             0x10U, p);
                if (kira_ring_mpsc_push(&q, &m) == KIRA_RING_OK) {
                    ++prod_sent[p];
                }
            } else {
                for (size_t i = 0U; i < want; ++i) {
                    pbuf[i] = make_msg(prod_sent[p] + i,
                                       ((uint64_t)p << 32) | (prod_sent[p] + i),
                                       0x20U, p);
                }
                size_t w = kira_ring_mpsc_push_batch(&q, pbuf, want);
                prod_sent[p] += w;
            }
        }

        size_t r = kira_ring_mpsc_pop_batch(&q, cbuf, 12U);
        for (size_t i = 0U; i < r; ++i) {
            uint32_t tid = cbuf[i].src_tid;
            assert(tid < num_producers);
            assert(cbuf[i].tag == prod_expected[tid]);
            assert(cbuf[i].payload == (((uint64_t)tid << 32) | prod_expected[tid]));
            ++prod_expected[tid];
            ++total_received;
        }
        ++step;
    }

    for (uint32_t p = 0U; p < num_producers; ++p) {
        assert(prod_sent[p] == msgs_per_prod);
        assert(prod_expected[p] == msgs_per_prod);
    }
    assert(kira_ring_mpsc_is_empty(&q));

    kira_ring_mpsc_reset(&q);
    kira_ring_mpsc_destroy(&q);
}

int main(void) {
    test_alignment_and_validation();
    test_spsc_basic_and_wraparound();
    test_spsc_batch_and_static_storage();
    test_mpsc_vyukov_interleaved_producers();
    test_mpsc_multi_producer_batch_and_wraparound();

    printf("PASS: test_ring_mpsc (C11 lock-free SPSC + Vyukov MPSC bounded ring queues, batch & wrap-around verified)\n");
    return 0;
}
