#define _GNU_SOURCE

#include "kira_ifc.h"
#include "kira_arg_provenance.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

static uint64_t g_tslot_fallback_seq = 0u;

static bool ct_eq_u64(uint64_t a, uint64_t b) {
    volatile uint64_t diff = a ^ b;
    return diff == 0u;
}

static void secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static int read_urandom_bytes(void *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0u;
    while (total < len) {
        ssize_t n = read(fd, dst + total, len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) {
            close(fd);
            return -EIO;
        }
        total += (size_t)n;
    }

    close(fd);
    return 0;
}

static int csprng_bytes(void *buf, size_t len) {
    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0u;

    while (total < len) {
        ssize_t n = getrandom(dst + total, len - total, 0u);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            /* Fallback to /dev/urandom if getrandom(2) is unavailable or fails */
            return read_urandom_bytes(buf, len);
        }
        if (n == 0) {
            return read_urandom_bytes(buf, len);
        }
        total += (size_t)n;
    }

    return 0;
}

static uint64_t mint_tslot_nonce(void) {
    uint64_t nonce = 0u;
    for (int attempt = 0; attempt < 8 && nonce == 0u; ++attempt) {
        if (csprng_bytes(&nonce, sizeof(nonce)) != 0) {
            nonce = 0u;
            break;
        }
    }
    if (nonce == 0u) {
        /* Monotonic fallback if CSPRNG is unavailable */
        g_tslot_fallback_seq += 0x9e3779b97f4a7c15ULL;
        uint64_t z = g_tslot_fallback_seq;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        z = z ^ (z >> 31);
        nonce = (z != 0u) ? z : 1ULL;
    }
    return nonce;
}

kira_flow_label_t kira_ifc_join(kira_flow_label_t a, kira_flow_label_t b) {
    kira_flow_label_t joined;
    joined.conf = a.conf | b.conf;
    joined.integ = a.integ | b.integ;
    joined.declass_nonce = 0u;
    return joined;
}

int kira_ifc_check_sink(const kira_flow_label_t *lbl, kira_ifc_sink_t sink) {
    if (!lbl) {
        return -EINVAL;
    }

    switch (sink) {
    case KIRA_IFC_SINK_LOCAL_UI:
        return 0;
    case KIRA_IFC_SINK_NET_EXFIL:
    case KIRA_IFC_SINK_SHELL_EXEC:
        if (lbl->conf != 0u && lbl->integ != 0u) {
            return -EACCES;
        }
        return 0;
    default:
        return -EINVAL;
    }
}

int kira_ifc_mint_declass_nonce(kira_ifc_declass_gate_t *gate,
                                uint64_t clear_conf_mask,
                                uint64_t *out_nonce) {
    if (!gate || !out_nonce) {
        return -EINVAL;
    }

    uint64_t nonce = 0u;
    for (int attempt = 0; attempt < 16 && nonce == 0u; ++attempt) {
        int rc = csprng_bytes(&nonce, sizeof(nonce));
        if (rc != 0) {
            gate->pending_nonce = 0u;
            gate->clear_conf_mask = 0u;
            gate->armed = false;
            *out_nonce = 0u;
            return rc;
        }
    }

    if (nonce == 0u) {
        gate->pending_nonce = 0u;
        gate->clear_conf_mask = 0u;
        gate->armed = false;
        *out_nonce = 0u;
        return -EIO;
    }

    gate->pending_nonce = nonce;
    gate->clear_conf_mask = clear_conf_mask;
    gate->armed = true;
    *out_nonce = nonce;
    return 0;
}

int kira_ifc_declassify(kira_ifc_declass_gate_t *gate,
                        kira_flow_label_t *lbl,
                        uint64_t presented_nonce) {
    if (!gate || !lbl) {
        return -EINVAL;
    }

    uint64_t expected = gate->pending_nonce;
    bool match = ct_eq_u64(expected, presented_nonce);

    if (!gate->armed || expected == 0u || !match) {
        return -EACCES;
    }

    /* Single-use gate: disarm immediately on first valid use */
    uint64_t mask = gate->clear_conf_mask;
    gate->armed = false;
    gate->pending_nonce = 0u;
    gate->clear_conf_mask = 0u;

    lbl->conf &= ~mask;
    lbl->declass_nonce = presented_nonce;
    return 0;
}

int kira_ifc_verify_intent_approval(const uint8_t k_comp_ai[32],
                                    const kira_intent_approval_t *req,
                                    uint64_t expected_epoch,
                                    uint64_t now_ns) {
    return kira_intent_gate_verify(k_comp_ai, req, expected_epoch, now_ns);
}

/* =========================================================================
 * I8 KiraTaintSlot (RFC-W29-T4)
 * ========================================================================= */

void kira_taint_table_init(kira_taint_table_t *tbl) {
    if (!tbl) {
        return;
    }
    secure_zero(tbl, sizeof(*tbl));
}

int kira_taint_slot_store(kira_taint_table_t *tbl,
                          const char *data,
                          size_t len,
                          kira_flow_label_t label,
                          char out_handle[32]) {
    if (!tbl || !out_handle || (!data && len > 0u)) {
        return -EINVAL;
    }

    size_t idx = KIRA_TSLOT_MAX;
    for (size_t i = 0u; i < KIRA_TSLOT_MAX; ++i) {
        if (!tbl->slots[i].in_use) {
            idx = i;
            break;
        }
    }
    if (idx == KIRA_TSLOT_MAX) {
        return -ENOSPC;
    }

    kira_taint_slot_t *slot = &tbl->slots[idx];
    secure_zero(slot, sizeof(*slot));

    uint64_t nonce = mint_tslot_nonce();
    int n = snprintf(slot->handle, sizeof(slot->handle),
                     "$KSLOT_%u_%016" PRIx64, (unsigned)idx, nonce);
    if (n <= 0 || (size_t)n >= sizeof(slot->handle)) {
        secure_zero(slot, sizeof(*slot));
        return -EIO;
    }

    slot->in_use = true;
    slot->nonce = nonce;
    slot->label = label;
    memcpy(out_handle, slot->handle, sizeof(slot->handle));

    if (len > KIRA_TSLOT_CAP - 1U) {
        slot->flags |= KIRA_TSLOT_FLAG_PORTAL_FD;
        slot->payload_len = 0u;
        slot->payload[0] = '\0';
        return -EFBIG;
    }

    slot->flags = 0u;
    if (len > 0u) {
        memcpy(slot->payload, data, len);
    }
    slot->payload[len] = '\0';
    slot->payload_len = len;
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

/* Attempt to parse "$KSLOT_<id>_<hex16>" at s.
 * On match, writes out_id, out_nonce, and out_token_len and returns true.
 */
static bool parse_tslot_handle(const char *s,
                               unsigned *out_id,
                               uint64_t *out_nonce,
                               size_t *out_token_len) {
    static const char prefix[] = "$KSLOT_";
    const size_t prefix_len = sizeof(prefix) - 1u;

    if (strncmp(s, prefix, prefix_len) != 0) {
        return false;
    }

    size_t pos = prefix_len;
    if (s[pos] < '0' || s[pos] > '9') {
        return false;
    }

    unsigned id = 0u;
    size_t id_digits = 0u;
    while (s[pos] >= '0' && s[pos] <= '9') {
        if (id_digits >= 2u) {
            return false;
        }
        id = id * 10u + (unsigned)(s[pos] - '0');
        ++pos;
        ++id_digits;
    }

    if (s[pos] != '_') {
        return false;
    }
    ++pos;

    uint64_t nonce = 0u;
    for (size_t i = 0u; i < 16u; ++i) {
        int nib = hex_nibble(s[pos + i]);
        if (nib < 0) {
            return false;
        }
        nonce = (nonce << 4) | (uint64_t)nib;
    }
    pos += 16u;

    /* Reject overlong hex runs (>16 hex digits) so we don't partially match */
    if (hex_nibble(s[pos]) >= 0) {
        return false;
    }

    *out_id = id;
    *out_nonce = nonce;
    *out_token_len = pos;
    return true;
}

int kira_taint_slot_expand_once(const kira_taint_table_t *tbl,
                                const char *input,
                                kira_ifc_sink_t sink,
                                bool declassified_and_approved,
                                char *out,
                                size_t out_cap) {
    if (!tbl || !input || !out || out_cap == 0u) {
        return -EINVAL;
    }

    switch (sink) {
    case KIRA_IFC_SINK_LOCAL_UI:
    case KIRA_IFC_SINK_NET_EXFIL:
    case KIRA_IFC_SINK_SHELL_EXEC:
        break;
    default:
        return -EINVAL;
    }

    size_t out_len = 0u;
    const char *p = input;

    while (*p != '\0') {
        if (*p == '$') {
            unsigned id = 0u;
            uint64_t nonce = 0u;
            size_t tok_len = 0u;

            if (parse_tslot_handle(p, &id, &nonce, &tok_len) &&
                id < KIRA_TSLOT_MAX) {
                const kira_taint_slot_t *slot = &tbl->slots[id];
                if (slot->in_use && slot->nonce != 0u &&
                    ct_eq_u64(slot->nonce, nonce)) {
                    /* Enforce sink taint gate:
                     * Block confidential slots (both (conf != 0 && integ == 0)
                     * and (conf != 0 && integ != 0)) on NET_EXFIL / SHELL_EXEC
                     * unless explicitly declassified_and_approved.
                     */
                    if ((sink == KIRA_IFC_SINK_NET_EXFIL ||
                         sink == KIRA_IFC_SINK_SHELL_EXEC) &&
                        slot->label.conf != 0u &&
                        !declassified_and_approved) {
                        secure_zero(out, out_len);
                        out[0] = '\0';
                        return -EACCES;
                    }

                    if ((slot->flags & KIRA_TSLOT_FLAG_PORTAL_FD) != 0u) {
                        secure_zero(out, out_len);
                        out[0] = '\0';
                        return -EFBIG;
                    }

                    if (slot->payload_len >= out_cap - out_len) {
                        secure_zero(out, out_len);
                        out[0] = '\0';
                        return -ENOBUFS;
                    }

                    if (slot->payload_len > 0u) {
                        memcpy(out + out_len, slot->payload, slot->payload_len);
                        out_len += slot->payload_len;
                    }
                    /* Single-pass: advance past handle without rescanning payload */
                    p += tok_len;
                    continue;
                }
            }
        }

        if (out_len + 1u >= out_cap) {
            secure_zero(out, out_len);
            out[0] = '\0';
            return -ENOBUFS;
        }
        out[out_len++] = *p++;
    }

    out[out_len] = '\0';
    return 0;
}

void kira_taint_table_wipe_on_steer(kira_taint_table_t *tbl) {
    if (!tbl) {
        return;
    }
    secure_zero(tbl, sizeof(*tbl));
}

int kira_taint_slot_w29_selftest(void) {
    kira_taint_table_t tbl;
    kira_taint_table_init(&tbl);

    /* 1. Store confidential slot (conf != 0, integ == 0) */
    kira_flow_label_t secret_lbl = {
        .conf = KIRA_IFC_CONF_USER_SECRET,
        .integ = KIRA_IFC_INTEG_TRUSTED,
        .declass_nonce = 0u
    };
    char h_secret[32];
    const char *secret_val = "sk-live-secret-42";
    if (kira_taint_slot_store(&tbl, secret_val, strlen(secret_val),
                              secret_lbl, h_secret) != 0) {
        return -1;
    }
    if (strncmp(h_secret, "$KSLOT_0_", 9u) != 0 || strlen(h_secret) != 25u) {
        return -2;
    }

    /* 2. Store outer slot whose payload embeds h_secret (non-recursive test) */
    kira_flow_label_t public_lbl = {
        .conf = KIRA_IFC_CONF_PUBLIC,
        .integ = KIRA_IFC_INTEG_TRUSTED,
        .declass_nonce = 0u
    };
    char h_outer[32];
    if (kira_taint_slot_store(&tbl, h_secret, strlen(h_secret),
                              public_lbl, h_outer) != 0) {
        return -3;
    }

    /* 3. Oversized payload triggers KIRA_TSLOT_FLAG_PORTAL_FD and -EFBIG */
    char big[KIRA_TSLOT_CAP];
    memset(big, 'A', sizeof(big));
    char h_big[32];
    if (kira_taint_slot_store(&tbl, big, sizeof(big),
                              public_lbl, h_big) != -EFBIG) {
        return -4;
    }
    if ((tbl.slots[2].flags & KIRA_TSLOT_FLAG_PORTAL_FD) == 0u ||
        tbl.slots[2].payload_len != 0u) {
        return -5;
    }

    /* 4. Sink blocking without declassification/approval */
    char out[256];
    char prompt[128];
    snprintf(prompt, sizeof(prompt), "token=%s", h_secret);
    if (kira_taint_slot_expand_once(&tbl, prompt, KIRA_IFC_SINK_NET_EXFIL,
                                    false, out, sizeof(out)) != -EACCES) {
        return -6;
    }
    if (kira_taint_slot_expand_once(&tbl, prompt, KIRA_IFC_SINK_SHELL_EXEC,
                                    false, out, sizeof(out)) != -EACCES) {
        return -7;
    }

    /* 5. Allowed on LOCAL_UI and when declassified_and_approved == true */
    if (kira_taint_slot_expand_once(&tbl, prompt, KIRA_IFC_SINK_LOCAL_UI,
                                    false, out, sizeof(out)) != 0 ||
        strcmp(out, "token=sk-live-secret-42") != 0) {
        return -8;
    }
    if (kira_taint_slot_expand_once(&tbl, prompt, KIRA_IFC_SINK_NET_EXFIL,
                                    true, out, sizeof(out)) != 0 ||
        strcmp(out, "token=sk-live-secret-42") != 0) {
        return -9;
    }

    /* 6. Single-pass non-recursive expansion leaves embedded h_secret literal */
    if (kira_taint_slot_expand_once(&tbl, h_outer, KIRA_IFC_SINK_NET_EXFIL,
                                    false, out, sizeof(out)) != 0 ||
        strcmp(out, h_secret) != 0) {
        return -10;
    }

    /* 7. Wipe on steer securely zeroes payloads & nonces */
    kira_taint_table_wipe_on_steer(&tbl);
    if (tbl.slots[0].in_use || tbl.slots[0].nonce != 0u ||
        tbl.slots[0].payload[0] != '\0') {
        return -11;
    }
    if (kira_taint_slot_expand_once(&tbl, prompt, KIRA_IFC_SINK_LOCAL_UI,
                                    true, out, sizeof(out)) != 0 ||
        strcmp(out, prompt) != 0) {
        return -12;
    }

    return 0;
}

/* =========================================================================
 * R4 KiraArgProvenanceLease (RFC-W31-T4)
 * ========================================================================= */

int kira_ifc_w31_selftest(void) {
    const uint32_t tool_read = (1U << 0);
    const uint32_t tool_exec = (1U << 1);

    kira_arg_prov_lease_t lease = {
        .lease_id          = 1ULL,
        .issued_ms         = 1000ULL,
        .ttl_ms            = 5000ULL,
        .allowed_tool_mask = tool_read,
        .max_source        = KIRA_PROV_TOOL_OUTPUT,
        .active            = true
    };

    /* 1. Valid direct-user lease passes (0) */
    if (kira_arg_prov_check(&lease, tool_read, KIRA_PROV_USER_DIRECT,
                            2000ULL, "safe_arg") != 0) {
        return -1;
    }

    /* 2. Expired lease returns -ETIMEDOUT */
    if (kira_arg_prov_check(&lease, tool_read, KIRA_PROV_USER_DIRECT,
                            6001ULL, "safe_arg") != -ETIMEDOUT) {
        return -2;
    }

    /* 3. Disallowed tool bit returns -EACCES */
    if (kira_arg_prov_check(&lease, tool_exec, KIRA_PROV_USER_DIRECT,
                            2000ULL, "safe_arg") != -EACCES) {
        return -3;
    }

    /* 4. Untrusted web source exceeding max_source returns -EACCES */
    if (kira_arg_prov_check(&lease, tool_read, KIRA_PROV_UNTRUSTED_WEB,
                            2000ULL, "safe_arg") != -EACCES) {
        return -4;
    }

    /* 5. Tainted argument containing ";rm" returns -EPERM */
    if (kira_arg_prov_check(&lease, tool_read, KIRA_PROV_TOOL_OUTPUT,
                            2000ULL, "file;rm -rf /") != -EPERM) {
        return -5;
    }

    /* 6. Tainted argument containing "../" returns -EPERM */
    if (kira_arg_prov_check(&lease, tool_read, KIRA_PROV_TOOL_OUTPUT,
                            2000ULL, "../../etc/passwd") != -EPERM) {
        return -6;
    }

    return 0;
}
