#include "kira_worksteal.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

static void test_init_validation(void) {
    kira_wsdq_t dq;

    assert(kira_wsdq_init(NULL, 8U) == KIRA_WSDQ_ERR_INVAL);
    assert(kira_wsdq_init(&dq, 0U) == KIRA_WSDQ_ERR_INVAL);
    assert(kira_wsdq_init(&dq, 1U) == KIRA_WSDQ_ERR_INVAL);
    assert(kira_wsdq_init(&dq, 3U) == KIRA_WSDQ_ERR_INVAL);
    assert(kira_wsdq_init(&dq, 6U) == KIRA_WSDQ_ERR_INVAL);
    assert(kira_wsdq_init(&dq, KIRA_WSDQ_MAX_CAPACITY * 2U) == KIRA_WSDQ_ERR_INVAL);

    assert(kira_wsdq_init(&dq, 8U) == KIRA_WSDQ_OK);
    assert(kira_wsdq_capacity(&dq) == 8U);
    assert(kira_wsdq_size(&dq) == 0U);
    assert(kira_wsdq_is_empty(&dq));
    kira_wsdq_destroy(&dq);

    /* Static buffer initialization check. */
    _Atomic kira_wsdq_task_t storage[4];
    assert(kira_wsdq_init_static(&dq, storage, 3U) == KIRA_WSDQ_ERR_INVAL);
    assert(kira_wsdq_init_static(&dq, NULL, 4U) == KIRA_WSDQ_ERR_INVAL);
    assert(kira_wsdq_init_static(&dq, storage, 4U) == KIRA_WSDQ_OK);
    assert(kira_wsdq_capacity(&dq) == 4U);
    kira_wsdq_destroy(&dq);
}

static void test_owner_lifo_semantics(void) {
    kira_wsdq_t dq;
    assert(kira_wsdq_init(&dq, 16U) == KIRA_WSDQ_OK);

    for (uintptr_t i = 1U; i <= 10U; ++i) {
        assert(kira_wsdq_push_bottom(&dq, i * 100U) == KIRA_WSDQ_OK);
        assert(kira_wsdq_size(&dq) == (size_t)i);
    }

    /* Owner pops in strict LIFO order. */
    for (uintptr_t i = 10U; i >= 1U; --i) {
        kira_wsdq_task_t out = 0U;
        assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_OK);
        assert(out == i * 100U);
    }

    assert(kira_wsdq_is_empty(&dq));
    assert(kira_wsdq_top_index(&dq) == kira_wsdq_bottom_index(&dq));

    kira_wsdq_destroy(&dq);
}

static void test_thief_fifo_stealing(void) {
    kira_wsdq_t dq;
    assert(kira_wsdq_init(&dq, 16U) == KIRA_WSDQ_OK);

    for (uintptr_t i = 1U; i <= 12U; ++i) {
        assert(kira_wsdq_push_bottom(&dq, 0xA000U + i) == KIRA_WSDQ_OK);
    }

    /* Thieves steal oldest tasks in strict FIFO order. */
    for (uintptr_t i = 1U; i <= 6U; ++i) {
        kira_wsdq_task_t stolen = 0U;
        assert(kira_wsdq_steal_top(&dq, &stolen) == KIRA_WSDQ_OK);
        assert(stolen == 0xA000U + i);
    }

    assert(kira_wsdq_size(&dq) == 6U);

    /* Interleaved owner LIFO pops take from the newest end (12 down to 7). */
    for (uintptr_t i = 12U; i >= 7U; --i) {
        kira_wsdq_task_t popped = 0U;
        assert(kira_wsdq_pop_bottom(&dq, &popped) == KIRA_WSDQ_OK);
        assert(popped == 0xA000U + i);
    }

    assert(kira_wsdq_is_empty(&dq));
    kira_wsdq_destroy(&dq);
}

static void test_single_element_race_resolution(void) {
    kira_wsdq_t dq;
    assert(kira_wsdq_init(&dq, 8U) == KIRA_WSDQ_OK);

    /*
     * Case 1: Owner pops the sole remaining element (diff == 0 path).
     * Verify that top advances via CAS (proving CAS arbitration ran) and a
     * subsequent thief steal observes KIRA_WSDQ_EMPTY.
     */
    uint64_t top_before = kira_wsdq_top_index(&dq);
    assert(kira_wsdq_push_bottom(&dq, 0x1111U) == KIRA_WSDQ_OK);
    kira_wsdq_task_t out = 0U;
    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_OK);
    assert(out == 0x1111U);
    assert(kira_wsdq_top_index(&dq) == top_before + 1U);
    assert(kira_wsdq_bottom_index(&dq) == top_before + 1U);
    assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_EMPTY);

    /*
     * Case 2: Thief steals the sole remaining element first.
     * Verify owner's pop_bottom returns KIRA_WSDQ_EMPTY and restores bottom.
     */
    top_before = kira_wsdq_top_index(&dq);
    assert(kira_wsdq_push_bottom(&dq, 0x2222U) == KIRA_WSDQ_OK);
    assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_OK);
    assert(out == 0x2222U);
    assert(kira_wsdq_top_index(&dq) == top_before + 1U);
    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_EMPTY);
    assert(kira_wsdq_bottom_index(&dq) == kira_wsdq_top_index(&dq));

    /*
     * Case 3: Owner pops from a 2-element deque (diff > 0 fast path does NOT
     * increment top), then pops the final element (diff == 0 CAS increments top).
     */
    top_before = kira_wsdq_top_index(&dq);
    assert(kira_wsdq_push_bottom(&dq, 0x3333U) == KIRA_WSDQ_OK);
    assert(kira_wsdq_push_bottom(&dq, 0x4444U) == KIRA_WSDQ_OK);
    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_OK);
    assert(out == 0x4444U);
    assert(kira_wsdq_top_index(&dq) == top_before); /* No CAS needed when diff > 0 */

    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_OK);
    assert(out == 0x3333U);
    assert(kira_wsdq_top_index(&dq) == top_before + 1U); /* CAS incremented top */
    assert(kira_wsdq_bottom_index(&dq) == top_before + 1U);

    /*
     * Case 4: Simulate exact single-element CAS race loss:
     * Place 1 element at index t, advance top via CAS to simulate a thief
     * winning after owner observes bottom, and confirm deque remains consistent.
     */
    assert(kira_wsdq_push_bottom(&dq, 0x5555U) == KIRA_WSDQ_OK);
    uint64_t t_race = atomic_load_explicit(&dq.top, memory_order_acquire);
    uint64_t expected = t_race;
    assert(atomic_compare_exchange_strong_explicit(
        &dq.top, &expected, t_race + 1U,
        memory_order_seq_cst, memory_order_relaxed));
    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_EMPTY);
    assert(kira_wsdq_top_index(&dq) == t_race + 1U);
    assert(kira_wsdq_bottom_index(&dq) == t_race + 1U);

    kira_wsdq_destroy(&dq);
}

static void test_full_and_empty_boundaries(void) {
    kira_wsdq_t dq;
    const size_t cap = 4U;
    assert(kira_wsdq_init(&dq, cap) == KIRA_WSDQ_OK);

    kira_wsdq_task_t out = 0U;
    /* Repeated empty pops/steals must keep bottom == top == 0. */
    for (int i = 0; i < 8; ++i) {
        assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_EMPTY);
        assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_EMPTY);
        assert(kira_wsdq_top_index(&dq) == kira_wsdq_bottom_index(&dq));
    }

    /* Fill to exact capacity, then verify KIRA_WSDQ_FULL. */
    for (size_t i = 0U; i < cap; ++i) {
        assert(kira_wsdq_push_bottom(&dq, (kira_wsdq_task_t)(i + 1U)) == KIRA_WSDQ_OK);
    }
    assert(kira_wsdq_size(&dq) == cap);
    assert(kira_wsdq_push_bottom(&dq, 999U) == KIRA_WSDQ_FULL);
    assert(kira_wsdq_size(&dq) == cap);

    /* Steal 1 from top, push 1 at bottom -> circular slot reuse. */
    assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_OK);
    assert(out == 1U);
    assert(kira_wsdq_push_bottom(&dq, 5U) == KIRA_WSDQ_OK);
    assert(kira_wsdq_push_bottom(&dq, 6U) == KIRA_WSDQ_FULL);

    /* Drain remaining 4 items via steal_top (2, 3, 4, 5). */
    for (uintptr_t expected = 2U; expected <= 5U; ++expected) {
        assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_OK);
        assert(out == expected);
    }
    assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_EMPTY);
    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_EMPTY);

    kira_wsdq_destroy(&dq);
}

static void test_index_wraparound(void) {
    kira_wsdq_t dq;
    const size_t cap = 8U;
    assert(kira_wsdq_init(&dq, cap) == KIRA_WSDQ_OK);

    /*
     * Position top and bottom 3 slots before UINT64_MAX so pushes, pops, and
     * steals cross the 64-bit unsigned wrap-around boundary (UINT64_MAX -> 0).
     */
    const uint64_t start = UINT64_MAX - 2U;
    assert(kira_wsdq_reset_at(&dq, start) == KIRA_WSDQ_OK);

    /* Empty pop/steal right before wrap-around must preserve start index. */
    kira_wsdq_task_t out = 0U;
    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_EMPTY);
    assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_EMPTY);
    assert(kira_wsdq_top_index(&dq) == start);
    assert(kira_wsdq_bottom_index(&dq) == start);

    /* Push 8 items spanning UINT64_MAX-2 .. UINT64_MAX .. 0 .. 4. */
    for (uintptr_t i = 0U; i < cap; ++i) {
        assert(kira_wsdq_push_bottom(&dq, 0xF000U + i) == KIRA_WSDQ_OK);
    }
    assert(kira_wsdq_size(&dq) == cap);
    assert(kira_wsdq_push_bottom(&dq, 0xFFFFU) == KIRA_WSDQ_FULL);
    assert(kira_wsdq_top_index(&dq) == start);
    assert(kira_wsdq_bottom_index(&dq) == (uint64_t)(start + cap));

    /* Steal 4 items across UINT64_MAX -> 0 boundary (FIFO: 0, 1, 2, 3). */
    for (uintptr_t i = 0U; i < 4U; ++i) {
        assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_OK);
        assert(out == 0xF000U + i);
    }
    assert(kira_wsdq_top_index(&dq) == 1U);
    assert(kira_wsdq_size(&dq) == 4U);

    /* Owner pops remaining 4 items (LIFO: 7, 6, 5, 4), including last-element CAS. */
    for (uintptr_t i = 7U; i >= 4U; --i) {
        assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_OK);
        assert(out == 0xF000U + i);
    }
    assert(kira_wsdq_is_empty(&dq));
    assert(kira_wsdq_top_index(&dq) == kira_wsdq_bottom_index(&dq));

    /* Also test single-element pop exactly at index == UINT64_MAX -> 0. */
    assert(kira_wsdq_reset_at(&dq, UINT64_MAX) == KIRA_WSDQ_OK);
    assert(kira_wsdq_push_bottom(&dq, 0xDEADU) == KIRA_WSDQ_OK);
    assert(kira_wsdq_bottom_index(&dq) == 0U);
    assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_OK);
    assert(out == 0xDEADU);
    assert(kira_wsdq_top_index(&dq) == 0U);
    assert(kira_wsdq_bottom_index(&dq) == 0U);

    /* Multi-cycle circular wrap-around stress (1024 cycles on capacity 8). */
    for (uint32_t round = 0U; round < 1024U; ++round) {
        uintptr_t base = (uintptr_t)(round * 8U + 1U);
        for (uintptr_t j = 0U; j < 6U; ++j) {
            assert(kira_wsdq_push_bottom(&dq, base + j) == KIRA_WSDQ_OK);
        }
        /* Steal 3 oldest (0, 1, 2), pop 3 newest (5, 4, 3). */
        for (uintptr_t j = 0U; j < 3U; ++j) {
            assert(kira_wsdq_steal_top(&dq, &out) == KIRA_WSDQ_OK);
            assert(out == base + j);
        }
        for (uintptr_t j = 5U; j >= 3U; --j) {
            assert(kira_wsdq_pop_bottom(&dq, &out) == KIRA_WSDQ_OK);
            assert(out == base + j);
        }
        assert(kira_wsdq_is_empty(&dq));
    }

    kira_wsdq_destroy(&dq);
}

int main(void) {
    test_init_validation();
    test_owner_lifo_semantics();
    test_thief_fifo_stealing();
    test_single_element_race_resolution();
    test_full_and_empty_boundaries();
    test_index_wraparound();

    printf("PASS: test_worksteal (6/6 Chase-Lev C11 work-stealing deque tests)\n");
    return 0;
}
