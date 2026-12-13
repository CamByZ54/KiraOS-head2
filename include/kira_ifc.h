#ifndef KIRA_IFC_H
#define KIRA_IFC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_ambient_drop.h"
#include "kira_arg_provenance.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Confidentiality lattice bitmask */
#define KIRA_IFC_CONF_PUBLIC      0ULL
#define KIRA_IFC_CONF_USER_SECRET (1ULL << 0)
#define KIRA_IFC_CONF_SSH_KEY     (1ULL << 1)
#define KIRA_IFC_CONF_ENV_TOKEN   (1ULL << 2)

/* Integrity taint lattice bitmask */
#define KIRA_IFC_INTEG_TRUSTED        0ULL
#define KIRA_IFC_INTEG_UNTRUSTED_WEB  (1ULL << 0)
#define KIRA_IFC_INTEG_UNTRUSTED_TOOL (1ULL << 1)

/* 24-byte KiraFlowLattice Information Flow Control label */
typedef struct {
    uint64_t conf;
    uint64_t integ;
    uint64_t declass_nonce;
} kira_flow_label_t;

_Static_assert(sizeof(kira_flow_label_t) == 24u, "kira_flow_label_t must be 24 bytes");

typedef enum {
    KIRA_IFC_SINK_LOCAL_UI = 1,
    KIRA_IFC_SINK_NET_EXFIL = 2,
    KIRA_IFC_SINK_SHELL_EXEC = 3
} kira_ifc_sink_t;

typedef struct {
    uint64_t pending_nonce;
    uint64_t clear_conf_mask;
    bool armed;
} kira_ifc_declass_gate_t;

/* Lattice join: bitwise OR of conf and integ, clears declass_nonce to 0. */
kira_flow_label_t kira_ifc_join(kira_flow_label_t a, kira_flow_label_t b);

/* Enforce IFC sink policy:
 * Blocks (lbl->conf != 0 && lbl->integ != 0) on KIRA_IFC_SINK_NET_EXFIL or
 * KIRA_IFC_SINK_SHELL_EXEC returning -EACCES.
 * Allows KIRA_IFC_SINK_LOCAL_UI or clean labels returning 0.
 * Returns -EINVAL on NULL label or invalid sink.
 */
int kira_ifc_check_sink(const kira_flow_label_t *lbl, kira_ifc_sink_t sink);

/* Mint a non-zero CSPRNG declassification nonce using getrandom(2) with
 * /dev/urandom fallback and arm the single-use declassification gate.
 */
int kira_ifc_mint_declass_nonce(kira_ifc_declass_gate_t *gate,
                                uint64_t clear_conf_mask,
                                uint64_t *out_nonce);

/* Constant-time single-use declassification:
 * Verifies gate is armed and presented_nonce matches gate->pending_nonce,
 * immediately disarms the gate (gate->armed = false), clears
 * lbl->conf &= ~gate->clear_conf_mask, and returns 0.
 * Returns -EACCES on replay or mismatch, -EINVAL on NULL arguments.
 */
int kira_ifc_declassify(kira_ifc_declass_gate_t *gate,
                        kira_flow_label_t *lbl,
                        uint64_t presented_nonce);

/* Cryptographically verify a compositor-signed KIRA_UDS_FRAME_INTENT_APPROVAL (7U)
 * token before executing high-impact tools on untrusted drop capsules.
 * Delegates to kira_intent_gate_verify().
 */
int kira_ifc_verify_intent_approval(const uint8_t k_comp_ai[32],
                                    const kira_intent_approval_t *req,
                                    uint64_t expected_epoch,
                                    uint64_t now_ns);

/* =========================================================================
 * I8 KiraTaintSlot (RFC-W29-T4): Zero-heap, non-recursive tainted handle table
 * ========================================================================= */
#define KIRA_TSLOT_MAX            16U
#define KIRA_TSLOT_CAP            512U
#define KIRA_TSLOT_FLAG_PORTAL_FD (1U << 0)

typedef struct {
    bool in_use;
    uint32_t flags;
    uint64_t nonce;
    char handle[32];
    kira_flow_label_t label;
    char payload[KIRA_TSLOT_CAP];
    size_t payload_len;
} kira_taint_slot_t;

typedef struct {
    kira_taint_slot_t slots[KIRA_TSLOT_MAX];
} kira_taint_table_t;

/* Zero-initialize a KiraTaintSlot table. */
void kira_taint_table_init(kira_taint_table_t *tbl);

/* Store data into a free taint slot and emit a handle "$KSLOT_<id>_<hex16>".
 * Uses getrandom(2) (with /dev/urandom and monotonic fallback) for the 64-bit nonce.
 * If len > KIRA_TSLOT_CAP - 1U, marks KIRA_TSLOT_FLAG_PORTAL_FD on the slot
 * without truncating payload and returns -EFBIG to delegate to a portal FD.
 * Returns 0 on success, -EINVAL on invalid arguments, -ENOSPC if table is full.
 */
int kira_taint_slot_store(kira_taint_table_t *tbl,
                          const char *data,
                          size_t len,
                          kira_flow_label_t label,
                          char out_handle[32]);

/* Single-pass, non-recursive expansion of "$KSLOT_<id>_<hex16>" handles.
 * Blocks with -EACCES if any referenced slot has confidential taint
 * (including label.conf != 0 && label.integ == 0) on KIRA_IFC_SINK_NET_EXFIL
 * or KIRA_IFC_SINK_SHELL_EXEC unless declassified_and_approved == true.
 * Returns -EFBIG if a referenced slot is flagged KIRA_TSLOT_FLAG_PORTAL_FD,
 * -ENOBUFS if out_cap is insufficient, -EINVAL on invalid arguments, 0 on success.
 */
int kira_taint_slot_expand_once(const kira_taint_table_t *tbl,
                                const char *input,
                                kira_ifc_sink_t sink,
                                bool declassified_and_approved,
                                char *out,
                                size_t out_cap);

/* Securely wipe all slot payloads, nonces, and metadata on steer/reset. */
void kira_taint_table_wipe_on_steer(kira_taint_table_t *tbl);

/* Self-test for I8 KiraTaintSlot (RFC-W29-T4). Returns 0 on success. */
int kira_taint_slot_w29_selftest(void);

/* Self-test for R4 KiraArgProvenanceLease (RFC-W31-T4). Returns 0 on success. */
int kira_ifc_w31_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IFC_H */
