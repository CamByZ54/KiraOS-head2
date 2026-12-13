#define _GNU_SOURCE

#include "kira_a2ui.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

static int kira_a2ui_kind_valid(kira_a2ui_kind_t kind) {
    return kind == KIRA_A2UI_CARD ||
           kind == KIRA_A2UI_DIFF_HUNK ||
           kind == KIRA_A2UI_ACTION_PILL ||
           kind == KIRA_A2UI_DECLASS_PILL;
}

static void kira_a2ui_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t n = strnlen(src, dst_cap - 1U);
    if (n > 0U) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static int kira_a2ui_urandom_fill(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -EIO;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t r = read(fd, buf + off, len - off);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -EIO;
        }
        if (r == 0) {
            close(fd);
            return -EIO;
        }
        off += (size_t)r;
    }
    close(fd);
    return 0;
}

static int kira_a2ui_csprng_fill(uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t r = getrandom(buf + off, len - off, 0U);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return kira_a2ui_urandom_fill(buf + off, len - off);
        }
        if (r == 0) {
            return kira_a2ui_urandom_fill(buf + off, len - off);
        }
        off += (size_t)r;
    }
    return 0;
}

static uint8_t kira_a2ui_ct_eq_bytes(const uint8_t *a,
                                     const uint8_t *b,
                                     size_t len) {
    volatile uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return (uint8_t)(diff == 0U);
}

void kira_a2ui_gate_init(kira_a2ui_gate_t *g) {
    if (g == NULL) {
        return;
    }
    memset(g, 0, sizeof(*g));
}

int kira_a2ui_mint(kira_a2ui_gate_t *g,
                   kira_a2ui_kind_t kind,
                   const char *title,
                   const char *body,
                   const char *action_id,
                   uint32_t ttl_ms,
                   uint64_t now_ns,
                   kira_a2ui_frame_t *out_frame) {
    if (g == NULL || out_frame == NULL) {
        return -EINVAL;
    }
    if (!kira_a2ui_kind_valid(kind)) {
        return -EINVAL;
    }
    if (title == NULL || title[0] == '\0') {
        return -EINVAL;
    }
    if (ttl_ms == 0U || ttl_ms > KIRA_A2UI_MAX_TTL_MS) {
        return -EINVAL;
    }

    uint8_t nonce[KIRA_A2UI_NONCE_LEN];
    int rc = kira_a2ui_csprng_fill(nonce, sizeof(nonce));
    if (rc != 0) {
        return rc;
    }

    uint64_t ttl_ns = (uint64_t)ttl_ms * 1000000ULL;
    uint64_t expires_ns = (UINT64_MAX - now_ns < ttl_ns)
                              ? UINT64_MAX
                              : (now_ns + ttl_ns);

    memset(out_frame, 0, sizeof(*out_frame));
    out_frame->kind = (uint32_t)kind;
    out_frame->ttl_ms = ttl_ms;
    out_frame->created_ns = now_ns;
    memcpy(out_frame->nonce, nonce, KIRA_A2UI_NONCE_LEN);
    kira_a2ui_copy_str(out_frame->title, sizeof(out_frame->title), title);
    kira_a2ui_copy_str(out_frame->body, sizeof(out_frame->body), body);
    kira_a2ui_copy_str(out_frame->action_id, sizeof(out_frame->action_id), action_id);

    uint32_t idx = g->next_slot % KIRA_A2UI_MAX_SLOTS;
    kira_a2ui_slot_t *slot = &g->slots[idx];
    memset(slot, 0, sizeof(*slot));
    memcpy(slot->nonce, nonce, KIRA_A2UI_NONCE_LEN);
    slot->created_ns = now_ns;
    slot->expires_ns = expires_ns;
    memcpy(slot->action_id, out_frame->action_id, sizeof(slot->action_id));
    slot->in_use = 1U;
    slot->consumed = 0U;

    g->next_slot = (idx + 1U) % KIRA_A2UI_MAX_SLOTS;
    return 0;
}

int kira_a2ui_consume_nonce(kira_a2ui_gate_t *g,
                            const uint8_t nonce[KIRA_A2UI_NONCE_LEN],
                            const char *expected_action_id,
                            uint64_t now_ns) {
    if (g == NULL || nonce == NULL) {
        return -EINVAL;
    }

    int matched_idx = -1;
    for (uint32_t i = 0U; i < KIRA_A2UI_MAX_SLOTS; ++i) {
        uint8_t eq = kira_a2ui_ct_eq_bytes(g->slots[i].nonce,
                                           nonce,
                                           KIRA_A2UI_NONCE_LEN);
        if (g->slots[i].in_use != 0U && eq != 0U) {
            matched_idx = (int)i;
        }
    }

    if (matched_idx < 0) {
        return -EACCES;
    }

    kira_a2ui_slot_t *slot = &g->slots[matched_idx];
    if (slot->consumed != 0U) {
        return -EACCES;
    }

    char expected_norm[sizeof(slot->action_id)];
    memset(expected_norm, 0, sizeof(expected_norm));
    if (expected_action_id != NULL) {
        if (strnlen(expected_action_id, sizeof(expected_norm)) >= sizeof(expected_norm)) {
            return -EACCES;
        }
        kira_a2ui_copy_str(expected_norm, sizeof(expected_norm), expected_action_id);
    }

    if (kira_a2ui_ct_eq_bytes((const uint8_t *)slot->action_id,
                              (const uint8_t *)expected_norm,
                              sizeof(expected_norm)) == 0U) {
        return -EACCES;
    }

    if (now_ns < slot->created_ns || now_ns >= slot->expires_ns) {
        return -ETIMEDOUT;
    }

    slot->consumed = 1U;
    return 0;
}

static int json_append_raw(char *buf, size_t cap, size_t *pos, const char *s, size_t len) {
    if (len >= cap - *pos) {
        return -ENOSPC;
    }
    memcpy(buf + *pos, s, len);
    *pos += len;
    return 0;
}

static int json_append_cstr(char *buf, size_t cap, size_t *pos, const char *s) {
    return json_append_raw(buf, cap, pos, s, strlen(s));
}

static int json_append_escaped(char *buf, size_t cap, size_t *pos, const char *s, size_t max_len) {
    static const char hex[] = "0123456789abcdef";
    int rc = json_append_raw(buf, cap, pos, "\"", 1U);
    if (rc != 0) {
        return rc;
    }

    size_t n = strnlen(s, max_len);
    for (size_t i = 0U; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':
                rc = json_append_raw(buf, cap, pos, "\\\"", 2U);
                break;
            case '\\':
                rc = json_append_raw(buf, cap, pos, "\\\\", 2U);
                break;
            case '\b':
                rc = json_append_raw(buf, cap, pos, "\\b", 2U);
                break;
            case '\f':
                rc = json_append_raw(buf, cap, pos, "\\f", 2U);
                break;
            case '\n':
                rc = json_append_raw(buf, cap, pos, "\\n", 2U);
                break;
            case '\r':
                rc = json_append_raw(buf, cap, pos, "\\r", 2U);
                break;
            case '\t':
                rc = json_append_raw(buf, cap, pos, "\\t", 2U);
                break;
            case '<':
                rc = json_append_raw(buf, cap, pos, "\\u003c", 6U);
                break;
            case '>':
                rc = json_append_raw(buf, cap, pos, "\\u003e", 6U);
                break;
            default:
                if (c < 0x20U || c == 0x7FU) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = hex[(c >> 4U) & 0x0FU];
                    esc[5] = hex[c & 0x0FU];
                    rc = json_append_raw(buf, cap, pos, esc, sizeof(esc));
                } else {
                    char ch = (char)c;
                    rc = json_append_raw(buf, cap, pos, &ch, 1U);
                }
                break;
        }
        if (rc != 0) {
            return rc;
        }
    }

    return json_append_raw(buf, cap, pos, "\"", 1U);
}

int kira_a2ui_frame_to_json(const kira_a2ui_frame_t *f,
                            char *buf,
                            size_t cap) {
    if (f == NULL || buf == NULL || cap == 0U) {
        return -EINVAL;
    }

    static const char hex[] = "0123456789abcdef";
    char nonce_hex[KIRA_A2UI_NONCE_LEN * 2U + 1U];
    for (size_t i = 0U; i < KIRA_A2UI_NONCE_LEN; ++i) {
        nonce_hex[i * 2U] = hex[(f->nonce[i] >> 4U) & 0x0FU];
        nonce_hex[i * 2U + 1U] = hex[f->nonce[i] & 0x0FU];
    }
    nonce_hex[KIRA_A2UI_NONCE_LEN * 2U] = '\0';

    char header[160];
    int hlen = snprintf(header,
                        sizeof(header),
                        "{\"frame_type\":%u,\"kind\":%" PRIu32
                        ",\"ttl_ms\":%" PRIu32
                        ",\"created_ns\":%" PRIu64
                        ",\"nonce\":\"%s\",\"title\":",
                        KIRA_UDS_FRAME_A2UI,
                        f->kind,
                        f->ttl_ms,
                        f->created_ns,
                        nonce_hex);
    if (hlen < 0 || (size_t)hlen >= sizeof(header)) {
        buf[0] = '\0';
        return -EINVAL;
    }

    size_t pos = 0U;
    if (json_append_raw(buf, cap, &pos, header, (size_t)hlen) != 0 ||
        json_append_escaped(buf, cap, &pos, f->title, sizeof(f->title)) != 0 ||
        json_append_cstr(buf, cap, &pos, ",\"body\":") != 0 ||
        json_append_escaped(buf, cap, &pos, f->body, sizeof(f->body)) != 0 ||
        json_append_cstr(buf, cap, &pos, ",\"action_id\":") != 0 ||
        json_append_escaped(buf, cap, &pos, f->action_id, sizeof(f->action_id)) != 0 ||
        json_append_raw(buf, cap, &pos, "}", 1U) != 0) {
        buf[0] = '\0';
        return -ENOSPC;
    }

    buf[pos] = '\0';
    if (pos > (size_t)INT_MAX) {
        return -EOVERFLOW;
    }
    return (int)pos;
}
