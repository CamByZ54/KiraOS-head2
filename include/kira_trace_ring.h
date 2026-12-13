#ifndef KIRA_TRACE_RING_H
#define KIRA_TRACE_RING_H

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Privacy-First Lock-Free Per-CPU Flight Recorder
 *
 * Pure ISO C11 (<stdatomic.h>), zero static BSS, zero heap allocations.
 * All recorder state and backing ring buffers are 100% caller-owned.
 *
 * Key guarantees:
 *   - Cacheline-separated (_Alignas(64)) producer, consumer, and immutable
 *     fields per CPU ring to prevent false sharing across cores.
 *   - Fixed 32-byte record header with two-phase reserve/commit state machine
 *     (FREE -> RESERVED -> COMMITTED | WRAP_PAD).
 *   - Contiguous records: records never split across the ring boundary;
 *     tail bytes are skipped via explicit WRAP_PAD headers.
 *   - Two ring policies:
 *       * STOP_WHEN_FULL: preserves oldest events, drops new ones with exact
 *         events_lost and bytes_lost accounting.
 *       * OVERWRITE: circular flight-recorder mode; producer advances read_pos
 *         on lap and consumers verify post-copy (write_pos - record_pos) <=
 *         capacity (seqlock-style) to reject torn/lapped reads.
 *   - Privacy-at-reservation: KIRA_TRACE_PRIV_REDACTED payloads are clamped
 *     to 0 bytes inside kira_trace_reserve() unless KIRA_TRACE_FLAG_ALLOW_REDACTED
 *     is explicitly enabled for a local developer session.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_TRACE_CACHELINE_SIZE    64U
#define KIRA_TRACE_RECORD_ALIGN      32U
#define KIRA_TRACE_MIN_RING_CAPACITY 128U
#define KIRA_TRACE_MAX_PAYLOAD       4064U

/* Record header state machine values. */
#define KIRA_TRACE_STATE_FREE        0U
#define KIRA_TRACE_STATE_RESERVED    1U
#define KIRA_TRACE_STATE_COMMITTED   2U
#define KIRA_TRACE_STATE_WRAP_PAD    3U

/* Ring overflow policies. */
typedef enum {
    KIRA_TRACE_MODE_STOP_WHEN_FULL = 0U,
    KIRA_TRACE_MODE_OVERWRITE      = 1U
} kira_trace_mode_t;

/* Recorder / ring configuration flags. */
#define KIRA_TRACE_FLAG_NONE           0U
#define KIRA_TRACE_FLAG_ALLOW_REDACTED (1U << 0)
#define KIRA_TRACE_FLAG_GLOBAL_SEQ     (1U << 1)

/* Privacy classification evaluated at reservation time. */
typedef enum {
    KIRA_TRACE_PRIV_PUBLIC   = 0U,
    KIRA_TRACE_PRIV_METADATA = 1U,
    KIRA_TRACE_PRIV_REDACTED = 2U
} kira_trace_priv_t;

/* Per-record flags stored in kira_trace_record_hdr_t.rec_flags. */
#define KIRA_TRACE_REC_FLAG_NONE             0U
#define KIRA_TRACE_REC_FLAG_REDACTED_CLAMPED (1U << 0)
#define KIRA_TRACE_REC_FLAG_GLOBAL_SEQ       (1U << 1)

typedef enum {
    KIRA_TRACE_OK              =  0,
    KIRA_TRACE_ERR_INVALID     = -1,
    KIRA_TRACE_ERR_FULL        = -2,
    KIRA_TRACE_ERR_EMPTY       = -3,
    KIRA_TRACE_ERR_UNCOMMITTED = -4,
    KIRA_TRACE_ERR_OVERWRITTEN = -5,
    KIRA_TRACE_ERR_TOO_LARGE   = -6,
    KIRA_TRACE_ERR_BUF_SMALL   = -7
} kira_trace_err_t;

/* Fixed 32-byte trace record header preceding every contiguous payload. */
typedef struct kira_trace_record_hdr {
    _Atomic uint32_t state;
    uint16_t         total_len;
    uint16_t         payload_len;
    uint32_t         event_id;
    uint16_t         cpu_id;
    uint8_t          priv_class;
    uint8_t          rec_flags;
    uint64_t         timestamp_ns;
    uint64_t         seq;
} kira_trace_record_hdr_t;

_Static_assert(sizeof(kira_trace_record_hdr_t) == 32,
               "kira_trace_record_hdr_t must be exactly 32 bytes");

/* Plain non-atomic snapshot of a record header returned to consumers. */
typedef struct kira_trace_record_view {
    uint32_t state;
    uint16_t total_len;
    uint16_t payload_len;
    uint32_t event_id;
    uint16_t cpu_id;
    uint8_t  priv_class;
    uint8_t  rec_flags;
    uint64_t timestamp_ns;
    uint64_t seq;
    uint64_t record_pos;
} kira_trace_record_view_t;

/*
 * Cacheline-separated per-CPU lock-free ring buffer.
 *   Line 0: producer-hot atomics
 *   Line 1: consumer-hot atomics
 *   Line 2: immutable ring geometry & policy
 */
typedef struct kira_trace_cpu_ring {
    /* Producer cacheline */
    _Alignas(KIRA_TRACE_CACHELINE_SIZE) _Atomic uint64_t write_pos;
    _Atomic uint64_t events_written;
    _Atomic uint64_t events_lost;
    _Atomic uint64_t bytes_lost;
    _Atomic uint64_t local_seq;
    _Atomic uint64_t redacted_clamps;

    /* Consumer cacheline */
    _Alignas(KIRA_TRACE_CACHELINE_SIZE) _Atomic uint64_t read_pos;
    _Atomic uint64_t events_read;
    _Atomic uint64_t overwrites;
    _Atomic uint64_t torn_reads;

    /* Immutable / read-mostly cacheline */
    _Alignas(KIRA_TRACE_CACHELINE_SIZE) uint8_t *storage;
    size_t   capacity;
    size_t   mask;
    uint32_t cpu_id;
    uint32_t mode;
    uint32_t flags;
    uint32_t reserved;
} kira_trace_cpu_ring_t;

_Static_assert(alignof(kira_trace_cpu_ring_t) == KIRA_TRACE_CACHELINE_SIZE,
               "kira_trace_cpu_ring_t must be 64-byte aligned");
_Static_assert(offsetof(kira_trace_cpu_ring_t, read_pos) >= KIRA_TRACE_CACHELINE_SIZE,
               "consumer cacheline must be separated from producer cacheline");
_Static_assert(offsetof(kira_trace_cpu_ring_t, storage) >= 2 * KIRA_TRACE_CACHELINE_SIZE,
               "immutable cacheline must be separated from consumer cacheline");

/* Multi-CPU flight recorder owning references to caller-provided per-CPU rings. */
typedef struct kira_trace_recorder {
    _Alignas(KIRA_TRACE_CACHELINE_SIZE) _Atomic uint64_t global_seq;
    kira_trace_cpu_ring_t *rings;
    uint32_t               cpu_count;
    uint32_t               mode;
    uint32_t               flags;
    uint32_t               reserved;
} kira_trace_recorder_t;

/* Reservation handle returned by kira_trace_reserve() for two-phase commit. */
typedef struct kira_trace_reservation {
    kira_trace_cpu_ring_t   *ring;
    kira_trace_record_hdr_t *hdr;
    void                    *payload;
    uint64_t                 record_pos;
    uint16_t                 payload_len;
    uint16_t                 total_len;
    uint8_t                  redacted_clamped;
    uint8_t                  reserved[3];
} kira_trace_reservation_t;

/* Snapshot of per-CPU or aggregate recorder counters. */
typedef struct kira_trace_stats {
    uint64_t events_written;
    uint64_t events_read;
    uint64_t events_lost;
    uint64_t bytes_lost;
    uint64_t overwrites;
    uint64_t torn_reads;
    uint64_t redacted_clamps;
    uint64_t write_pos;
    uint64_t read_pos;
    uint64_t used_bytes;
} kira_trace_stats_t;

/*
 * Initialize a single per-CPU ring over caller-provided storage.
 * `capacity` must be a power of two and >= KIRA_TRACE_MIN_RING_CAPACITY.
 */
kira_trace_err_t kira_trace_cpu_ring_init(kira_trace_cpu_ring_t *ring,
                                          uint32_t cpu_id,
                                          uint8_t *storage,
                                          size_t capacity,
                                          kira_trace_mode_t mode,
                                          uint32_t flags);

/*
 * Initialize a multi-CPU recorder over caller-provided `rings[cpu_count]` and
 * `backing_storage` of length `cpu_count * per_cpu_capacity`.
 */
kira_trace_err_t kira_trace_recorder_init(kira_trace_recorder_t *rec,
                                          kira_trace_cpu_ring_t *rings,
                                          uint32_t cpu_count,
                                          uint8_t *backing_storage,
                                          size_t per_cpu_capacity,
                                          kira_trace_mode_t mode,
                                          uint32_t flags);

/*
 * Phase 1: Reserve a contiguous slot in the target CPU ring.
 *
 * If `priv_class == KIRA_TRACE_PRIV_REDACTED` and KIRA_TRACE_FLAG_ALLOW_REDACTED
 * is not set, `out_res->payload_len` is clamped to 0, `out_res->payload` is set
 * to NULL, and `out_res->redacted_clamped` is set to 1 so sensitive payload
 * bytes are never written into ring RAM.
 */
kira_trace_err_t kira_trace_reserve(kira_trace_recorder_t *rec,
                                    uint32_t cpu_id,
                                    uint32_t event_id,
                                    uint64_t timestamp_ns,
                                    kira_trace_priv_t priv_class,
                                    uint16_t payload_len,
                                    kira_trace_reservation_t *out_res);

/*
 * Phase 2: Commit a reserved record, publishing it to consumers with release
 * semantics.
 */
kira_trace_err_t kira_trace_commit(kira_trace_reservation_t *res);

/*
 * Abort a reserved record without publishing user data by converting its header
 * to WRAP_PAD so consumers skip over it cleanly.
 */
kira_trace_err_t kira_trace_discard(kira_trace_reservation_t *res);

/*
 * Convenience one-shot reserve + copy + commit.
 * If `priv_class == KIRA_TRACE_PRIV_REDACTED` without ALLOW_REDACTED, `payload`
 * is ignored and 0 payload bytes are written.
 */
kira_trace_err_t kira_trace_write(kira_trace_recorder_t *rec,
                                  uint32_t cpu_id,
                                  uint32_t event_id,
                                  uint64_t timestamp_ns,
                                  kira_trace_priv_t priv_class,
                                  const void *payload,
                                  uint16_t payload_len);

/*
 * Consumer read: reads the next committed record from `cpu_id`'s ring,
 * transparently skipping WRAP_PAD headers and verifying post-copy
 * `(write_pos - record_pos) <= capacity` before returning data.
 */
kira_trace_err_t kira_trace_read(kira_trace_recorder_t *rec,
                                 uint32_t cpu_id,
                                 kira_trace_record_view_t *out_view,
                                 void *payload_buf,
                                 size_t payload_buf_size,
                                 uint16_t *out_payload_len);

/*
 * Seqlock-verified non-consuming read at an explicit monotonic `record_pos`.
 * Rejects lapped/torn reads with KIRA_TRACE_ERR_OVERWRITTEN and increments
 * `torn_reads`.
 */
kira_trace_err_t kira_trace_peek_at(kira_trace_recorder_t *rec,
                                    uint32_t cpu_id,
                                    uint64_t record_pos,
                                    kira_trace_record_view_t *out_view,
                                    void *payload_buf,
                                    size_t payload_buf_size,
                                    uint16_t *out_payload_len);

/* Snapshot counters for one CPU ring or aggregated across all CPU rings. */
kira_trace_err_t kira_trace_cpu_stats(const kira_trace_recorder_t *rec,
                                      uint32_t cpu_id,
                                      kira_trace_stats_t *out_stats);

kira_trace_err_t kira_trace_recorder_stats(const kira_trace_recorder_t *rec,
                                           kira_trace_stats_t *out_stats);

/* Built-in deterministic self-test (returns 0 on PASS, 0 B static BSS). */
int kira_trace_ring_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TRACE_RING_H */
