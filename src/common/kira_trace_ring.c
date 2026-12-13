#include "kira_trace_ring.h"

#include <string.h>

static bool kira_trace_is_pow2(size_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static size_t kira_trace_align_up(size_t n) {
    return (n + (KIRA_TRACE_RECORD_ALIGN - 1U)) & ~(size_t)(KIRA_TRACE_RECORD_ALIGN - 1U);
}

static bool kira_trace_valid_mode(kira_trace_mode_t mode) {
    return (mode == KIRA_TRACE_MODE_STOP_WHEN_FULL) ||
           (mode == KIRA_TRACE_MODE_OVERWRITE);
}

static bool kira_trace_valid_priv(kira_trace_priv_t priv_class) {
    return (priv_class == KIRA_TRACE_PRIV_PUBLIC) ||
           (priv_class == KIRA_TRACE_PRIV_METADATA) ||
           (priv_class == KIRA_TRACE_PRIV_REDACTED);
}

kira_trace_err_t kira_trace_cpu_ring_init(kira_trace_cpu_ring_t *ring,
                                          uint32_t cpu_id,
                                          uint8_t *storage,
                                          size_t capacity,
                                          kira_trace_mode_t mode,
                                          uint32_t flags) {
    if (ring == NULL || storage == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (cpu_id > UINT16_MAX) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (capacity < KIRA_TRACE_MIN_RING_CAPACITY || !kira_trace_is_pow2(capacity)) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (((uintptr_t)storage % alignof(kira_trace_record_hdr_t)) != 0U) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (!kira_trace_valid_mode(mode)) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if ((flags & ~(KIRA_TRACE_FLAG_ALLOW_REDACTED | KIRA_TRACE_FLAG_GLOBAL_SEQ)) != 0U) {
        return KIRA_TRACE_ERR_INVALID;
    }

    memset(storage, 0, capacity);

    atomic_init(&ring->write_pos, 0U);
    atomic_init(&ring->events_written, 0U);
    atomic_init(&ring->events_lost, 0U);
    atomic_init(&ring->bytes_lost, 0U);
    atomic_init(&ring->local_seq, 0U);
    atomic_init(&ring->redacted_clamps, 0U);

    atomic_init(&ring->read_pos, 0U);
    atomic_init(&ring->events_read, 0U);
    atomic_init(&ring->overwrites, 0U);
    atomic_init(&ring->torn_reads, 0U);

    ring->storage  = storage;
    ring->capacity = capacity;
    ring->mask     = capacity - 1U;
    ring->cpu_id   = cpu_id;
    ring->mode     = (uint32_t)mode;
    ring->flags    = flags;
    ring->reserved = 0U;

    return KIRA_TRACE_OK;
}

kira_trace_err_t kira_trace_recorder_init(kira_trace_recorder_t *rec,
                                          kira_trace_cpu_ring_t *rings,
                                          uint32_t cpu_count,
                                          uint8_t *backing_storage,
                                          size_t per_cpu_capacity,
                                          kira_trace_mode_t mode,
                                          uint32_t flags) {
    if (rec == NULL || rings == NULL || backing_storage == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (cpu_count == 0U || cpu_count > (uint32_t)UINT16_MAX + 1U) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (per_cpu_capacity < KIRA_TRACE_MIN_RING_CAPACITY ||
        !kira_trace_is_pow2(per_cpu_capacity)) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (!kira_trace_valid_mode(mode)) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if ((flags & ~(KIRA_TRACE_FLAG_ALLOW_REDACTED | KIRA_TRACE_FLAG_GLOBAL_SEQ)) != 0U) {
        return KIRA_TRACE_ERR_INVALID;
    }

    atomic_init(&rec->global_seq, 0U);
    rec->rings     = rings;
    rec->cpu_count = cpu_count;
    rec->mode      = (uint32_t)mode;
    rec->flags     = flags;
    rec->reserved  = 0U;

    for (uint32_t i = 0U; i < cpu_count; ++i) {
        uint8_t *slice = backing_storage + ((size_t)i * per_cpu_capacity);
        kira_trace_err_t err = kira_trace_cpu_ring_init(&rings[i], i, slice,
                                                        per_cpu_capacity,
                                                        mode, flags);
        if (err != KIRA_TRACE_OK) {
            return err;
        }
    }

    return KIRA_TRACE_OK;
}

static void kira_trace_advance_lapped_reader(kira_trace_cpu_ring_t *ring,
                                             uint64_t prev_wpos,
                                             uint64_t new_wpos) {
    uint64_t rpos = atomic_load_explicit(&ring->read_pos, memory_order_acquire);
    if ((new_wpos - rpos) <= (uint64_t)ring->capacity) {
        return;
    }

    uint64_t min_valid = new_wpos - (uint64_t)ring->capacity;
    size_t max_steps = (ring->capacity / KIRA_TRACE_RECORD_ALIGN) + 2U;

    for (size_t step = 0U; step < max_steps && rpos < min_valid; ++step) {
        size_t offset = (size_t)(rpos & ring->mask);
        size_t tail_avail = ring->capacity - offset;
        const kira_trace_record_hdr_t *old_hdr =
            (const kira_trace_record_hdr_t *)(const void *)(ring->storage + offset);

        uint32_t old_state = atomic_load_explicit(&old_hdr->state, memory_order_acquire);
        uint16_t old_len   = old_hdr->total_len;

        if (old_len >= sizeof(kira_trace_record_hdr_t) &&
            (old_len & (KIRA_TRACE_RECORD_ALIGN - 1U)) == 0U &&
            (size_t)old_len <= tail_avail) {
            uint64_t next_rpos = rpos + (uint64_t)old_len;
            if (atomic_compare_exchange_strong_explicit(
                    &ring->read_pos, &rpos, next_rpos,
                    memory_order_acq_rel, memory_order_acquire)) {
                if (old_state != KIRA_TRACE_STATE_WRAP_PAD) {
                    atomic_fetch_add_explicit(&ring->overwrites, 1U, memory_order_relaxed);
                }
                rpos = next_rpos;
            }
        } else {
            /* Fallback to a guaranteed valid record boundary. */
            uint64_t target = (prev_wpos >= min_valid) ? prev_wpos : new_wpos;
            if (atomic_compare_exchange_strong_explicit(
                    &ring->read_pos, &rpos, target,
                    memory_order_acq_rel, memory_order_acquire)) {
                atomic_fetch_add_explicit(&ring->overwrites, 1U, memory_order_relaxed);
            }
            break;
        }
    }
}

kira_trace_err_t kira_trace_reserve(kira_trace_recorder_t *rec,
                                    uint32_t cpu_id,
                                    uint32_t event_id,
                                    uint64_t timestamp_ns,
                                    kira_trace_priv_t priv_class,
                                    uint16_t payload_len,
                                    kira_trace_reservation_t *out_res) {
    if (rec == NULL || out_res == NULL || rec->rings == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (cpu_id >= rec->cpu_count || !kira_trace_valid_priv(priv_class)) {
        return KIRA_TRACE_ERR_INVALID;
    }

    memset(out_res, 0, sizeof(*out_res));

    kira_trace_cpu_ring_t *ring = &rec->rings[cpu_id];
    uint16_t effective_payload_len = payload_len;
    uint8_t redacted_clamped = 0U;
    uint8_t rec_flags = KIRA_TRACE_REC_FLAG_NONE;

    /* Privacy-at-reservation: clamp REDACTED payloads to 0 bytes by default. */
    if (priv_class == KIRA_TRACE_PRIV_REDACTED &&
        (ring->flags & KIRA_TRACE_FLAG_ALLOW_REDACTED) == 0U) {
        effective_payload_len = 0U;
        redacted_clamped = 1U;
        rec_flags |= KIRA_TRACE_REC_FLAG_REDACTED_CLAMPED;
        atomic_fetch_add_explicit(&ring->redacted_clamps, 1U, memory_order_relaxed);
    }

    if (effective_payload_len > KIRA_TRACE_MAX_PAYLOAD) {
        atomic_fetch_add_explicit(&ring->events_lost, 1U, memory_order_relaxed);
        atomic_fetch_add_explicit(&ring->bytes_lost,
                                  (uint64_t)sizeof(kira_trace_record_hdr_t) +
                                  (uint64_t)effective_payload_len,
                                  memory_order_relaxed);
        return KIRA_TRACE_ERR_TOO_LARGE;
    }

    size_t rec_total_len = kira_trace_align_up(sizeof(kira_trace_record_hdr_t) +
                                               (size_t)effective_payload_len);
    if (rec_total_len > ring->capacity) {
        atomic_fetch_add_explicit(&ring->events_lost, 1U, memory_order_relaxed);
        atomic_fetch_add_explicit(&ring->bytes_lost, (uint64_t)rec_total_len,
                                  memory_order_relaxed);
        return KIRA_TRACE_ERR_TOO_LARGE;
    }

    uint64_t wpos = atomic_load_explicit(&ring->write_pos, memory_order_relaxed);
    size_t pad_len = 0U;
    uint64_t new_wpos = 0U;

    for (;;) {
        size_t offset = (size_t)(wpos & ring->mask);
        size_t tail_avail = ring->capacity - offset;
        pad_len = (tail_avail < rec_total_len) ? tail_avail : 0U;
        new_wpos = wpos + (uint64_t)pad_len + (uint64_t)rec_total_len;

        if (ring->mode == KIRA_TRACE_MODE_STOP_WHEN_FULL) {
            uint64_t rpos = atomic_load_explicit(&ring->read_pos, memory_order_acquire);
            if ((new_wpos - rpos) > (uint64_t)ring->capacity) {
                atomic_fetch_add_explicit(&ring->events_lost, 1U, memory_order_relaxed);
                atomic_fetch_add_explicit(&ring->bytes_lost, (uint64_t)rec_total_len,
                                          memory_order_relaxed);
                return KIRA_TRACE_ERR_FULL;
            }
        }

        if (atomic_compare_exchange_weak_explicit(
                &ring->write_pos, &wpos, new_wpos,
                memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
    }

    /*
     * In OVERWRITE mode, advance read_pos past any records whose storage is
     * about to be overwritten before touching storage bytes.
     */
    if (ring->mode == KIRA_TRACE_MODE_OVERWRITE) {
        kira_trace_advance_lapped_reader(ring, wpos, new_wpos);
    }

    /* Emit explicit WRAP_PAD header if the record wrapped around the ring end. */
    if (pad_len > 0U) {
        size_t pad_offset = (size_t)(wpos & ring->mask);
        kira_trace_record_hdr_t *pad_hdr =
            (kira_trace_record_hdr_t *)(void *)(ring->storage + pad_offset);
        atomic_store_explicit(&pad_hdr->state, KIRA_TRACE_STATE_RESERVED,
                              memory_order_relaxed);
        pad_hdr->total_len    = (uint16_t)pad_len;
        pad_hdr->payload_len  = 0U;
        pad_hdr->event_id     = 0U;
        pad_hdr->cpu_id       = (uint16_t)ring->cpu_id;
        pad_hdr->priv_class   = (uint8_t)KIRA_TRACE_PRIV_METADATA;
        pad_hdr->rec_flags    = KIRA_TRACE_REC_FLAG_NONE;
        pad_hdr->timestamp_ns = 0U;
        pad_hdr->seq          = 0U;
        atomic_store_explicit(&pad_hdr->state, KIRA_TRACE_STATE_WRAP_PAD,
                              memory_order_release);
    }

    uint64_t record_pos = wpos + (uint64_t)pad_len;
    size_t rec_offset = (size_t)(record_pos & ring->mask);
    kira_trace_record_hdr_t *hdr =
        (kira_trace_record_hdr_t *)(void *)(ring->storage + rec_offset);

    uint64_t seq = 0U;
    if ((ring->flags & KIRA_TRACE_FLAG_GLOBAL_SEQ) != 0U) {
        seq = atomic_fetch_add_explicit(&rec->global_seq, 1U, memory_order_relaxed) + 1U;
        rec_flags |= KIRA_TRACE_REC_FLAG_GLOBAL_SEQ;
    } else {
        seq = atomic_fetch_add_explicit(&ring->local_seq, 1U, memory_order_relaxed) + 1U;
    }

    atomic_store_explicit(&hdr->state, KIRA_TRACE_STATE_RESERVED, memory_order_relaxed);
    hdr->total_len    = (uint16_t)rec_total_len;
    hdr->payload_len  = effective_payload_len;
    hdr->event_id     = event_id;
    hdr->cpu_id       = (uint16_t)ring->cpu_id;
    hdr->priv_class   = (uint8_t)priv_class;
    hdr->rec_flags    = rec_flags;
    hdr->timestamp_ns = timestamp_ns;
    hdr->seq          = seq;

    out_res->ring             = ring;
    out_res->hdr              = hdr;
    out_res->payload          = (effective_payload_len > 0U)
                                    ? (void *)(ring->storage + rec_offset +
                                               sizeof(kira_trace_record_hdr_t))
                                    : NULL;
    out_res->record_pos       = record_pos;
    out_res->payload_len      = effective_payload_len;
    out_res->total_len        = (uint16_t)rec_total_len;
    out_res->redacted_clamped = redacted_clamped;

    return KIRA_TRACE_OK;
}

kira_trace_err_t kira_trace_commit(kira_trace_reservation_t *res) {
    if (res == NULL || res->ring == NULL || res->hdr == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }

    atomic_store_explicit(&res->hdr->state, KIRA_TRACE_STATE_COMMITTED,
                          memory_order_release);
    atomic_fetch_add_explicit(&res->ring->events_written, 1U, memory_order_relaxed);

    res->hdr     = NULL;
    res->payload = NULL;
    res->ring    = NULL;
    return KIRA_TRACE_OK;
}

kira_trace_err_t kira_trace_discard(kira_trace_reservation_t *res) {
    if (res == NULL || res->ring == NULL || res->hdr == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }

    res->hdr->payload_len = 0U;
    atomic_store_explicit(&res->hdr->state, KIRA_TRACE_STATE_WRAP_PAD,
                          memory_order_release);

    res->hdr     = NULL;
    res->payload = NULL;
    res->ring    = NULL;
    return KIRA_TRACE_OK;
}

kira_trace_err_t kira_trace_write(kira_trace_recorder_t *rec,
                                  uint32_t cpu_id,
                                  uint32_t event_id,
                                  uint64_t timestamp_ns,
                                  kira_trace_priv_t priv_class,
                                  const void *payload,
                                  uint16_t payload_len) {
    if (payload_len > 0U && payload == NULL &&
        !(priv_class == KIRA_TRACE_PRIV_REDACTED &&
          rec != NULL && (rec->flags & KIRA_TRACE_FLAG_ALLOW_REDACTED) == 0U)) {
        return KIRA_TRACE_ERR_INVALID;
    }

    kira_trace_reservation_t res;
    kira_trace_err_t err = kira_trace_reserve(rec, cpu_id, event_id, timestamp_ns,
                                              priv_class, payload_len, &res);
    if (err != KIRA_TRACE_OK) {
        return err;
    }

    if (res.payload_len > 0U && payload != NULL) {
        memcpy(res.payload, payload, res.payload_len);
    }

    return kira_trace_commit(&res);
}

static kira_trace_err_t kira_trace_copy_verified(kira_trace_cpu_ring_t *ring,
                                                 uint64_t record_pos,
                                                 kira_trace_record_view_t *out_view,
                                                 void *payload_buf,
                                                 size_t payload_buf_size,
                                                 uint16_t *out_payload_len) {
    uint64_t wpos_before = atomic_load_explicit(&ring->write_pos, memory_order_acquire);
    if (record_pos >= wpos_before) {
        return KIRA_TRACE_ERR_EMPTY;
    }
    if ((wpos_before - record_pos) > (uint64_t)ring->capacity) {
        atomic_fetch_add_explicit(&ring->torn_reads, 1U, memory_order_relaxed);
        return KIRA_TRACE_ERR_OVERWRITTEN;
    }

    size_t offset = (size_t)(record_pos & ring->mask);
    size_t tail_avail = ring->capacity - offset;
    const kira_trace_record_hdr_t *hdr =
        (const kira_trace_record_hdr_t *)(const void *)(ring->storage + offset);

    uint32_t state = atomic_load_explicit(&hdr->state, memory_order_acquire);
    if (state == KIRA_TRACE_STATE_FREE || state == KIRA_TRACE_STATE_RESERVED) {
        uint64_t wpos_now = atomic_load_explicit(&ring->write_pos, memory_order_acquire);
        if ((wpos_now - record_pos) > (uint64_t)ring->capacity) {
            atomic_fetch_add_explicit(&ring->torn_reads, 1U, memory_order_relaxed);
            return KIRA_TRACE_ERR_OVERWRITTEN;
        }
        return KIRA_TRACE_ERR_UNCOMMITTED;
    }

    kira_trace_record_view_t view;
    view.state        = state;
    view.total_len    = hdr->total_len;
    view.payload_len  = hdr->payload_len;
    view.event_id     = hdr->event_id;
    view.cpu_id       = hdr->cpu_id;
    view.priv_class   = hdr->priv_class;
    view.rec_flags    = hdr->rec_flags;
    view.timestamp_ns = hdr->timestamp_ns;
    view.seq          = hdr->seq;
    view.record_pos   = record_pos;

    if (view.total_len < sizeof(kira_trace_record_hdr_t) ||
        (view.total_len & (KIRA_TRACE_RECORD_ALIGN - 1U)) != 0U ||
        (size_t)view.total_len > tail_avail ||
        view.payload_len > (uint16_t)(view.total_len - sizeof(kira_trace_record_hdr_t))) {
        atomic_fetch_add_explicit(&ring->torn_reads, 1U, memory_order_relaxed);
        return KIRA_TRACE_ERR_OVERWRITTEN;
    }

    if (state == KIRA_TRACE_STATE_COMMITTED && view.payload_len > 0U) {
        if (payload_buf == NULL || payload_buf_size < (size_t)view.payload_len) {
            if (out_payload_len != NULL) {
                *out_payload_len = view.payload_len;
            }
            return KIRA_TRACE_ERR_BUF_SMALL;
        }
        memcpy(payload_buf,
               ring->storage + offset + sizeof(kira_trace_record_hdr_t),
               view.payload_len);
    }

    /* Post-copy seqlock verification: reject lapped/torn reads. */
    atomic_thread_fence(memory_order_acquire);
    uint64_t wpos_after = atomic_load_explicit(&ring->write_pos, memory_order_acquire);
    if ((wpos_after - record_pos) > (uint64_t)ring->capacity) {
        if (state == KIRA_TRACE_STATE_COMMITTED && view.payload_len > 0U &&
            payload_buf != NULL) {
            memset(payload_buf, 0, view.payload_len);
        }
        atomic_fetch_add_explicit(&ring->torn_reads, 1U, memory_order_relaxed);
        return KIRA_TRACE_ERR_OVERWRITTEN;
    }

    *out_view = view;
    if (out_payload_len != NULL) {
        *out_payload_len = (state == KIRA_TRACE_STATE_COMMITTED) ? view.payload_len : 0U;
    }
    return KIRA_TRACE_OK;
}

kira_trace_err_t kira_trace_peek_at(kira_trace_recorder_t *rec,
                                    uint32_t cpu_id,
                                    uint64_t record_pos,
                                    kira_trace_record_view_t *out_view,
                                    void *payload_buf,
                                    size_t payload_buf_size,
                                    uint16_t *out_payload_len) {
    if (rec == NULL || rec->rings == NULL || out_view == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (cpu_id >= rec->cpu_count) {
        return KIRA_TRACE_ERR_INVALID;
    }

    return kira_trace_copy_verified(&rec->rings[cpu_id], record_pos,
                                    out_view, payload_buf, payload_buf_size,
                                    out_payload_len);
}

kira_trace_err_t kira_trace_read(kira_trace_recorder_t *rec,
                                 uint32_t cpu_id,
                                 kira_trace_record_view_t *out_view,
                                 void *payload_buf,
                                 size_t payload_buf_size,
                                 uint16_t *out_payload_len) {
    if (rec == NULL || rec->rings == NULL || out_view == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (cpu_id >= rec->cpu_count) {
        return KIRA_TRACE_ERR_INVALID;
    }

    kira_trace_cpu_ring_t *ring = &rec->rings[cpu_id];
    size_t max_attempts = (ring->capacity / KIRA_TRACE_RECORD_ALIGN) + 4U;

    for (size_t attempt = 0U; attempt < max_attempts; ++attempt) {
        uint64_t rpos = atomic_load_explicit(&ring->read_pos, memory_order_acquire);
        kira_trace_record_view_t view;
        uint16_t copied_len = 0U;

        kira_trace_err_t err = kira_trace_copy_verified(ring, rpos, &view,
                                                        payload_buf, payload_buf_size,
                                                        &copied_len);
        if (err != KIRA_TRACE_OK) {
            if (err == KIRA_TRACE_ERR_BUF_SMALL && out_payload_len != NULL) {
                *out_payload_len = copied_len;
            }
            return err;
        }

        uint64_t next_rpos = rpos + (uint64_t)view.total_len;
        if (!atomic_compare_exchange_strong_explicit(
                &ring->read_pos, &rpos, next_rpos,
                memory_order_acq_rel, memory_order_acquire)) {
            /* Producer or another consumer moved read_pos; retry. */
            continue;
        }

        if (view.state == KIRA_TRACE_STATE_WRAP_PAD) {
            continue;
        }

        atomic_fetch_add_explicit(&ring->events_read, 1U, memory_order_relaxed);
        *out_view = view;
        if (out_payload_len != NULL) {
            *out_payload_len = copied_len;
        }
        return KIRA_TRACE_OK;
    }

    return KIRA_TRACE_ERR_OVERWRITTEN;
}

kira_trace_err_t kira_trace_cpu_stats(const kira_trace_recorder_t *rec,
                                      uint32_t cpu_id,
                                      kira_trace_stats_t *out_stats) {
    if (rec == NULL || rec->rings == NULL || out_stats == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }
    if (cpu_id >= rec->cpu_count) {
        return KIRA_TRACE_ERR_INVALID;
    }

    const kira_trace_cpu_ring_t *ring = &rec->rings[cpu_id];
    uint64_t wpos = atomic_load_explicit(&ring->write_pos, memory_order_acquire);
    uint64_t rpos = atomic_load_explicit(&ring->read_pos, memory_order_acquire);

    out_stats->events_written  = atomic_load_explicit(&ring->events_written, memory_order_relaxed);
    out_stats->events_read     = atomic_load_explicit(&ring->events_read, memory_order_relaxed);
    out_stats->events_lost     = atomic_load_explicit(&ring->events_lost, memory_order_relaxed);
    out_stats->bytes_lost      = atomic_load_explicit(&ring->bytes_lost, memory_order_relaxed);
    out_stats->overwrites      = atomic_load_explicit(&ring->overwrites, memory_order_relaxed);
    out_stats->torn_reads      = atomic_load_explicit(&ring->torn_reads, memory_order_relaxed);
    out_stats->redacted_clamps = atomic_load_explicit(&ring->redacted_clamps, memory_order_relaxed);
    out_stats->write_pos       = wpos;
    out_stats->read_pos        = rpos;
    out_stats->used_bytes      = (wpos >= rpos) ? (wpos - rpos) : 0U;

    return KIRA_TRACE_OK;
}

kira_trace_err_t kira_trace_recorder_stats(const kira_trace_recorder_t *rec,
                                           kira_trace_stats_t *out_stats) {
    if (rec == NULL || rec->rings == NULL || out_stats == NULL) {
        return KIRA_TRACE_ERR_INVALID;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    for (uint32_t i = 0U; i < rec->cpu_count; ++i) {
        kira_trace_stats_t cpu;
        kira_trace_err_t err = kira_trace_cpu_stats(rec, i, &cpu);
        if (err != KIRA_TRACE_OK) {
            return err;
        }
        out_stats->events_written  += cpu.events_written;
        out_stats->events_read     += cpu.events_read;
        out_stats->events_lost     += cpu.events_lost;
        out_stats->bytes_lost      += cpu.bytes_lost;
        out_stats->overwrites      += cpu.overwrites;
        out_stats->torn_reads      += cpu.torn_reads;
        out_stats->redacted_clamps += cpu.redacted_clamps;
        out_stats->used_bytes      += cpu.used_bytes;
    }

    return KIRA_TRACE_OK;
}

int kira_trace_ring_selftest(void) {
    /* 100% stack-owned structs and buffers (0 B static .bss). */
    kira_trace_recorder_t rec;
    kira_trace_cpu_ring_t rings[2];
    _Alignas(64) uint8_t storage[2U * 256U];

    if (kira_trace_recorder_init(&rec, rings, 2U, storage, 256U,
                                 KIRA_TRACE_MODE_STOP_WHEN_FULL,
                                 KIRA_TRACE_FLAG_NONE) != KIRA_TRACE_OK) {
        return -1;
    }

    /* 1. Reserve / commit / read + privacy clamping */
    const char msg[] = "frame_ok";
    if (kira_trace_write(&rec, 0U, 101U, 1000U, KIRA_TRACE_PRIV_PUBLIC,
                         msg, (uint16_t)(sizeof(msg) - 1U)) != KIRA_TRACE_OK) {
        return -2;
    }

    const char secret[] = "user_secret_token";
    if (kira_trace_write(&rec, 0U, 102U, 2000U, KIRA_TRACE_PRIV_REDACTED,
                         secret, (uint16_t)(sizeof(secret) - 1U)) != KIRA_TRACE_OK) {
        return -3;
    }

    kira_trace_record_view_t view;
    char buf[64];
    uint16_t out_len = 0U;

    if (kira_trace_read(&rec, 0U, &view, buf, sizeof(buf), &out_len) != KIRA_TRACE_OK) {
        return -4;
    }
    if (view.event_id != 101U || out_len != (sizeof(msg) - 1U) ||
        memcmp(buf, msg, out_len) != 0) {
        return -5;
    }

    if (kira_trace_read(&rec, 0U, &view, buf, sizeof(buf), &out_len) != KIRA_TRACE_OK) {
        return -6;
    }
    if (view.event_id != 102U || out_len != 0U ||
        (view.rec_flags & KIRA_TRACE_REC_FLAG_REDACTED_CLAMPED) == 0U) {
        return -7;
    }

    /* 2. OVERWRITE mode lap + seqlock stale-pos rejection */
    if (kira_trace_recorder_init(&rec, rings, 1U, storage, 128U,
                                 KIRA_TRACE_MODE_OVERWRITE,
                                 KIRA_TRACE_FLAG_NONE) != KIRA_TRACE_OK) {
        return -8;
    }

    for (uint32_t i = 0U; i < 6U; ++i) {
        uint64_t val = 0x1000U + i;
        if (kira_trace_write(&rec, 0U, 200U + i, 5000U + i, KIRA_TRACE_PRIV_PUBLIC,
                             &val, (uint16_t)sizeof(val)) != KIRA_TRACE_OK) {
            return -9;
        }
    }

    /* Record at pos 0 must have been lapped and rejected by seqlock check. */
    if (kira_trace_peek_at(&rec, 0U, 0U, &view, buf, sizeof(buf), &out_len) !=
        KIRA_TRACE_ERR_OVERWRITTEN) {
        return -10;
    }

    kira_trace_stats_t st;
    if (kira_trace_cpu_stats(&rec, 0U, &st) != KIRA_TRACE_OK) {
        return -11;
    }
    if (st.overwrites == 0U || st.torn_reads == 0U) {
        return -12;
    }

    return 0;
}
