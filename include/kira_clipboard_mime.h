#ifndef KIRA_CLIPBOARD_MIME_H
#define KIRA_CLIPBOARD_MIME_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Wayland Multi-Offer Clipboard & Rich MIME Negotiation
 * Engine with Privacy Auto-Clear, Separate PRIMARY/CLIPBOARD Slots, and
 * Focus/Serial + Untrusted-Peer Barriers (RFC-W17-T2-B).
 *
 * Pure C11, 100% self-contained, zero external libraries.
 * All public symbols are prefixed with kira_cmime_ / KIRA_CMIME_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_CMIME_OK               0
#define KIRA_CMIME_ERR_ARGS        -1
#define KIRA_CMIME_ERR_FULL        -2
#define KIRA_CMIME_ERR_TOO_LARGE   -3
#define KIRA_CMIME_ERR_NOT_FOUND   -4
#define KIRA_CMIME_ERR_DUPLICATE   -5
#define KIRA_CMIME_ERR_NO_MATCH    -6
#define KIRA_CMIME_ERR_EXPIRED     -7
#define KIRA_CMIME_ERR_EMPTY       -8
#define KIRA_CMIME_ERR_DENIED      -9
#define KIRA_CMIME_ERR_UNFOCUSED  -10
#define KIRA_CMIME_ERR_STALE_SERIAL -11

/* Structural limits */
#define KIRA_CMIME_MAX_OFFER_MIMES       8U
#define KIRA_CMIME_MAX_MIME_LEN          64U
#define KIRA_CMIME_MAX_PAYLOAD_SIZE      4096U
#define KIRA_CMIME_MAX_HISTORY           16U
#define KIRA_CMIME_DEFAULT_TTL_MS        30000ULL

/* Standard Wayland / desktop privacy hint MIME types */
#define KIRA_CMIME_HINT_KDE_PASSWORD     "x-kde-passwordManagerHint"
#define KIRA_CMIME_HINT_KIRA_SENSITIVE   "application/x-kira-sensitive"

typedef enum {
    KIRA_CMIME_SEL_CLIPBOARD = 0,
    KIRA_CMIME_SEL_PRIMARY   = 1
} kira_cmime_selection_kind_t;

/* Peer trust classification for sensitive clipboard privacy barriers */
typedef enum {
    KIRA_CMIME_PEER_TRUSTED   = 0, /* Native compositor-trusted Wayland client */
    KIRA_CMIME_PEER_UNTRUSTED = 1  /* Wine/Proton/XWayland/sandboxed peer */
} kira_cmime_peer_class_t;

/* Single MIME representation within a Wayland clipboard offer */
typedef struct {
    char    mime_type[KIRA_CMIME_MAX_MIME_LEN];
    uint8_t data[KIRA_CMIME_MAX_PAYLOAD_SIZE];
    size_t  data_len;
} kira_cmime_rep_t;

/* Multi-MIME clipboard offer container (up to 8 representations per selection) */
typedef struct {
    uint64_t                    serial;
    uint64_t                    created_ms;
    uint32_t                    source_pid;
    kira_cmime_selection_kind_t selection;
    uint8_t                     sensitive;
    uint8_t                     rep_count;
    kira_cmime_rep_t            reps[KIRA_CMIME_MAX_OFFER_MIMES];
} kira_cmime_offer_t;

/* Bounded clipboard history ring & active selection engine with privacy auto-clear */
typedef struct {
    kira_cmime_offer_t active;
    uint8_t            has_active;
    uint64_t           active_expires_ms;
    uint64_t           sensitive_ttl_ms;
    uint64_t           next_serial;

    uint64_t           stats_offers_accepted;
    uint64_t           stats_sensitive_blocked;
    uint64_t           stats_sensitive_expired;

    uint32_t           ring_capacity;
    uint32_t           ring_write_idx;
    uint32_t           ring_count;
    kira_cmime_offer_t ring[KIRA_CMIME_MAX_HISTORY];

    /* Independent PRIMARY selection slot (middle-click never clobbers CLIPBOARD) */
    kira_cmime_offer_t primary_active;
    uint8_t            has_primary_active;
    uint64_t           primary_expires_ms;

    /* Compositor focus & input serial gating state */
    uint32_t           focused_pid;
    uint64_t           last_input_serial;
    uint64_t           stats_focus_denied;
} kira_cmime_history_t;

/* Secure memory wipe (resistant to dead-store elimination) */
void kira_cmime_secure_zero(void *ptr, size_t len);

/* Offer lifecycle & manipulation */
void kira_cmime_offer_init(kira_cmime_offer_t *offer,
                           uint32_t source_pid,
                           kira_cmime_selection_kind_t selection);

void kira_cmime_offer_clear(kira_cmime_offer_t *offer);

int kira_cmime_offer_add_mime(kira_cmime_offer_t *offer,
                              const char *mime_type,
                              const void *data,
                              size_t data_len);

void kira_cmime_offer_set_sensitive(kira_cmime_offer_t *offer, int sensitive);

int kira_cmime_offer_is_sensitive(const kira_cmime_offer_t *offer);

const kira_cmime_rep_t *kira_cmime_offer_find_mime(const kira_cmime_offer_t *offer,
                                                   const char *mime_type);

int kira_cmime_offer_has_mime(const kira_cmime_offer_t *offer,
                              const char *mime_type);

/*
 * Preference-ranked MIME negotiator.
 * Selects the highest-priority mutually supported MIME representation from `offer`
 * given an ordered preference list `preferred_mimes[0..count-1]`.
 * Supports exact (case-insensitive) matches, base-type fallback (e.g. "text/plain"
 * matching "text/plain;charset=utf-8"), and subtype/full wildcards while
 * never selecting privacy-hint pseudo-MIMEs via wildcards.
 */
const kira_cmime_rep_t *kira_cmime_negotiate(const kira_cmime_offer_t *offer,
                                             const char *const *preferred_mimes,
                                             size_t count);

int kira_cmime_negotiate_index(const kira_cmime_offer_t *offer,
                               const char *const *preferred_mimes,
                               size_t count,
                               size_t *out_offer_idx,
                               size_t *out_pref_idx);

/* Bounded history ring & privacy auto-clear engine */
int kira_cmime_history_init(kira_cmime_history_t *hist,
                            uint32_t capacity,
                            uint64_t sensitive_ttl_ms);

void kira_cmime_history_destroy(kira_cmime_history_t *hist);

int kira_cmime_set_offer(kira_cmime_history_t *hist,
                         const kira_cmime_offer_t *offer,
                         uint64_t now_ms);

/*
 * Updates compositor focus owner (`focused_pid`) and latest valid input serial
 * (`input_serial`) used by kira_cmime_set_offer_gated() and
 * kira_cmime_negotiate_active_for().
 */
int kira_cmime_set_focus(kira_cmime_history_t *hist,
                         uint32_t focused_pid,
                         uint64_t input_serial);

/*
 * Focus- and serial-gated version of kira_cmime_set_offer().
 * Rejects offers from unfocused clients with KIRA_CMIME_ERR_UNFOCUSED and
 * rejects zero or stale input serials with KIRA_CMIME_ERR_STALE_SERIAL.
 */
int kira_cmime_set_offer_gated(kira_cmime_history_t *hist,
                               const kira_cmime_offer_t *offer,
                               uint64_t now_ms,
                               uint64_t input_serial);

/*
 * Advances clipboard privacy clock to `now_ms`.
 * Expires and securely wipes any sensitive active CLIPBOARD or PRIMARY offer
 * whose TTL has elapsed (`now_ms >= expires_ms`).
 * Returns the number of expired active slots (0, 1, or 2), or negative error
 * code on invalid arguments.
 */
int kira_cmime_tick(kira_cmime_history_t *hist, uint64_t now_ms);

const kira_cmime_offer_t *kira_cmime_get_active(const kira_cmime_history_t *hist);

/* Retrieves the active offer for the specified selection slot (CLIPBOARD or PRIMARY). */
const kira_cmime_offer_t *kira_cmime_get_active_for(const kira_cmime_history_t *hist,
                                                    kira_cmime_selection_kind_t selection);

/*
 * Retrieves a historical offer by recency (`age_index == 0` is newest,
 * `age_index == ring_count - 1` is oldest).
 */
const kira_cmime_offer_t *kira_cmime_history_get(const kira_cmime_history_t *hist,
                                                 uint32_t age_index);

uint32_t kira_cmime_history_count(const kira_cmime_history_t *hist);

int kira_cmime_clear_active(kira_cmime_history_t *hist);

int kira_cmime_clear_active_for(kira_cmime_history_t *hist,
                                kira_cmime_selection_kind_t selection);

int kira_cmime_clear_all(kira_cmime_history_t *hist);

/*
 * Negotiates directly against the active CLIPBOARD offer with defense-in-depth
 * expiration checking (refuses to serve an expired sensitive offer even before
 * kira_cmime_tick() is called).
 */
int kira_cmime_negotiate_active(const kira_cmime_history_t *hist,
                                uint64_t now_ms,
                                const char *const *preferred_mimes,
                                size_t count,
                                const kira_cmime_rep_t **out_rep);

/*
 * Selection-, focus-, and peer-trust-gated active negotiation (RFC-W17-T2-B).
 * Enforces:
 *   - Focus gate: `requester_pid` must match `hist->focused_pid`
 *     (otherwise returns KIRA_CMIME_ERR_UNFOCUSED).
 *   - Defense-in-depth TTL expiration check (KIRA_CMIME_ERR_EXPIRED).
 *   - Sensitive privacy barrier: denies sensitive offers to
 *     KIRA_CMIME_PEER_UNTRUSTED peers (Wine/Proton/sandboxed) with
 *     KIRA_CMIME_ERR_DENIED.
 */
int kira_cmime_negotiate_active_for(const kira_cmime_history_t *hist,
                                    kira_cmime_selection_kind_t selection,
                                    uint32_t requester_pid,
                                    kira_cmime_peer_class_t peer_class,
                                    uint64_t now_ms,
                                    const char *const *preferred_mimes,
                                    size_t count,
                                    const kira_cmime_rep_t **out_rep);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CLIPBOARD_MIME_H */
