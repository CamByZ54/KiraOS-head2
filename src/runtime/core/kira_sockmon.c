#define _POSIX_C_SOURCE 200809L

#include "kira_sockmon.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_SOCKMON_MAX_LINE_LEN    1024U
#define KIRA_SOCKMON_MAX_TOKEN_LEN   64U
#define KIRA_SOCKMON_MAX_LINES       65536U
#define KIRA_SOCKMON_MAX_DRAIN_BYTES 65536U

/*
 * Contract: hex_val
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

/*
 * Contract: parse_hex_u32_exact
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static int parse_hex_u32_exact(const char *s, size_t len, uint32_t *out) {
    if (!s || !out || len == 0 || len > 8) {
        return -1;
    }
    uint32_t val = 0;
    for (size_t i = 0; i < len; i++) {
        int d = hex_val(s[i]);
        if (d < 0) {
            return -1;
        }
        val = (val << 4) | (uint32_t)d;
    }
    *out = val;
    return 0;
}

/*
 * Contract: parse_hex_u32_token
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static int parse_hex_u32_token(const char *s, uint32_t *out) {
    if (!s || !out || s[0] == '\0') {
        return -1;
    }
    size_t len = strlen(s);
    if (len > 8) {
        return -1;
    }
    return parse_hex_u32_exact(s, len, out);
}

static int parse_dec_u32(const char *s, uint32_t *out) {
    if (!s || !out || s[0] == '\0') {
        return -1;
    }
    uint64_t val = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        val = val * 10u + (uint64_t)(s[i] - '0');
        if (val > 0xFFFFFFFFu) {
            return -1;
        }
    }
    *out = (uint32_t)val;
    return 0;
}

/*
 * Contract: parse_dec_u64
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static int parse_dec_u64(const char *s, uint64_t *out) {
    if (!s || !out || s[0] == '\0') {
        return -1;
    }
    uint64_t val = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        uint64_t digit = (uint64_t)(s[i] - '0');
        if (val > (UINT64_MAX - digit) / 10u) {
            return -1;
        }
        val = val * 10u + digit;
    }
    *out = val;
    return 0;
}

/*
 * Contract: kira_sockmon_decode_ipv4
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_sockmon_decode_ipv4(uint32_t le_hex_ip, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < KIRA_SOCKMON_IP_LEN) {
        return -1;
    }
    unsigned int b0 = (unsigned int)(le_hex_ip & 0xFFu);
    unsigned int b1 = (unsigned int)((le_hex_ip >> 8) & 0xFFu);
    unsigned int b2 = (unsigned int)((le_hex_ip >> 16) & 0xFFu);
    unsigned int b3 = (unsigned int)((le_hex_ip >> 24) & 0xFFu);

    int n = snprintf(out_buf, out_cap, "%u.%u.%u.%u", b0, b1, b2, b3);
    if (n < 0 || (size_t)n >= out_cap) {
        return -1;
    }
    return 0;
}

/*
 * Contract: kira_sockmon_parse_endpoint
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_sockmon_parse_endpoint(const char *token,
                                uint32_t *out_ip_raw,
                                char *out_ip_str,
                                size_t out_ip_cap,
                                uint16_t *out_port) {
    if (!token || !out_ip_raw || !out_ip_str || !out_port) {
        return -1;
    }
    const char *colon = strchr(token, ':');
    if (!colon) {
        return -1;
    }
    size_t ip_len = (size_t)(colon - token);
    const char *port_str = colon + 1;
    size_t port_len = strlen(port_str);

    if (ip_len != 8 || port_len == 0 || port_len > 4) {
        return -1;
    }

    uint32_t ip_raw = 0;
    uint32_t port_raw = 0;
    if (parse_hex_u32_exact(token, ip_len, &ip_raw) != 0) {
        return -1;
    }
    if (parse_hex_u32_exact(port_str, port_len, &port_raw) != 0) {
        return -1;
    }
    if (port_raw > 0xFFFFu) {
        return -1;
    }
    if (kira_sockmon_decode_ipv4(ip_raw, out_ip_str, out_ip_cap) != 0) {
        return -1;
    }

    *out_ip_raw = ip_raw;
    *out_port = (uint16_t)port_raw;
    return 0;
}

/*
 * Contract: kira_sockmon_state_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_sockmon_state_name(uint8_t state) {
    switch (state) {
        case KIRA_SOCK_STATE_ESTABLISHED:  return "ESTABLISHED";
        case KIRA_SOCK_STATE_SYN_SENT:     return "SYN_SENT";
        case KIRA_SOCK_STATE_SYN_RECV:     return "SYN_RECV";
        case KIRA_SOCK_STATE_FIN_WAIT1:    return "FIN_WAIT1";
        case KIRA_SOCK_STATE_FIN_WAIT2:    return "FIN_WAIT2";
        case KIRA_SOCK_STATE_TIME_WAIT:    return "TIME_WAIT";
        case KIRA_SOCK_STATE_CLOSE:        return "CLOSE";
        case KIRA_SOCK_STATE_CLOSE_WAIT:   return "CLOSE_WAIT";
        case KIRA_SOCK_STATE_LAST_ACK:     return "LAST_ACK";
        case KIRA_SOCK_STATE_LISTEN:       return "LISTEN";
        case KIRA_SOCK_STATE_CLOSING:      return "CLOSING";
        case KIRA_SOCK_STATE_NEW_SYN_RECV: return "NEW_SYN_RECV";
        default:                           return "UNKNOWN";
    }
}

/*
 * Contract: kira_sockmon_proto_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_sockmon_proto_name(kira_sock_proto_t proto) {
    switch (proto) {
        case KIRA_SOCK_PROTO_TCP: return "TCP";
        case KIRA_SOCK_PROTO_UDP: return "UDP";
        default:                  return "UNKNOWN";
    }
}

bool kira_sockmon_is_listening(const kira_sock_entry_t *entry) {
    if (!entry) {
        return false;
    }
    if (entry->proto == KIRA_SOCK_PROTO_TCP) {
        return entry->state == KIRA_SOCK_STATE_LISTEN;
    }
    if (entry->proto == KIRA_SOCK_PROTO_UDP) {
        return entry->state == KIRA_SOCK_STATE_CLOSE && entry->local_port != 0;
    }
    return false;
}

/*
 * Contract: split_tokens
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int split_tokens(const char *line,
                        char tokens[][KIRA_SOCKMON_MAX_TOKEN_LEN],
                        size_t max_tokens,
                        size_t max_line_len) {
    size_t count = 0;
    size_t scanned = 0;
    const char *p = line;

    while (*p != '\0' && count < max_tokens) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            if (++scanned > max_line_len) {
                return -1;
            }
            p++;
        }
        if (*p == '\0') {
            break;
        }
        size_t len = 0;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            if (++scanned > max_line_len) {
                return -1;
            }
            if (len + 1U >= KIRA_SOCKMON_MAX_TOKEN_LEN) {
                /* Reject overlong tokens rather than silently truncating them. */
                return -1;
            }
            tokens[count][len++] = *p;
            p++;
        }
        tokens[count][len] = '\0';
        count++;
    }
    return (int)count;
}

/*
 * Contract: kira_sockmon_parse_line
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_sockmon_parse_line(const char *line,
                            kira_sock_proto_t proto,
                            kira_sock_entry_t *out) {
    if (!line || !out) {
        return -1;
    }
    if (proto != KIRA_SOCK_PROTO_TCP && proto != KIRA_SOCK_PROTO_UDP) {
        return -1;
    }

    /* Expected columns in /proc/net/tcp and /proc/net/udp:
     * [0] sl:          (e.g. "0:")
     * [1] local_addr   (e.g. "0100007F:1F90")
     * [2] rem_addr     (e.g. "00000000:0000")
     * [3] st           (e.g. "0A")
     * [4] tx_q:rx_q    (e.g. "00000000:00000000")
     * [5] tr:tm->when
     * [6] retrnsmt
     * [7] uid
     * [8] timeout
     * [9] inode
     */
    char tok[10][KIRA_SOCKMON_MAX_TOKEN_LEN];
    int ntok = split_tokens(line, tok, 10, KIRA_SOCKMON_MAX_LINE_LEN);
    if (ntok < 10) {
        return -1;
    }

    /* Validate slot token ends with ':' and starts with a digit (skips header). */
    size_t sl_len = strlen(tok[0]);
    if (sl_len < 2 || tok[0][sl_len - 1] != ':') {
        return -1;
    }
    tok[0][sl_len - 1] = '\0';

    kira_sock_entry_t e;
    memset(&e, 0, sizeof(e));
    e.proto = proto;

    if (parse_dec_u32(tok[0], &e.slot) != 0) {
        return -1;
    }
    if (kira_sockmon_parse_endpoint(tok[1],
                                    &e.local_ip_raw,
                                    e.local_ip,
                                    sizeof(e.local_ip),
                                    &e.local_port) != 0) {
        return -1;
    }
    if (kira_sockmon_parse_endpoint(tok[2],
                                    &e.remote_ip_raw,
                                    e.remote_ip,
                                    sizeof(e.remote_ip),
                                    &e.remote_port) != 0) {
        return -1;
    }

    uint32_t state_val = 0;
    if (parse_hex_u32_token(tok[3], &state_val) != 0 || state_val > 0xFFu) {
        return -1;
    }
    e.state = (uint8_t)state_val;

    /* Parse tx_queue:rx_queue */
    char *qcolon = strchr(tok[4], ':');
    if (!qcolon) {
        return -1;
    }
    *qcolon = '\0';
    if (parse_hex_u32_token(tok[4], &e.tx_queue) != 0 ||
        parse_hex_u32_token(qcolon + 1, &e.rx_queue) != 0) {
        return -1;
    }

    if (parse_dec_u32(tok[7], &e.uid) != 0) {
        return -1;
    }
    if (parse_dec_u64(tok[9], &e.inode) != 0) {
        return -1;
    }

    *out = e;
    return 0;
}

/* Reads one bounded line from fp. Returns:
 *  1 if a complete line (within cap-1 bytes and free of NULs) was read,
 *  0 on clean EOF,
 * -1 on overlong/malformed line (drained up to KIRA_SOCKMON_MAX_DRAIN_BYTES) or runaway line.
 * Sets *out_abort = true if the drain cap was exceeded. */
/*
 * Contract: read_bounded_line
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static int read_bounded_line(FILE *fp, char *buf, size_t cap, bool *out_abort) {
    size_t pos = 0U;
    bool overflowed = false;
    bool saw_nul = false;
    int ch = EOF;

    *out_abort = false;
    while ((ch = fgetc(fp)) != EOF) {
        if (ch == '\n') {
            break;
        }
        if (ch == '\0') {
            saw_nul = true;
            continue;
        }
        if (pos + 1U < cap) {
            buf[pos++] = (char)ch;
        } else {
            overflowed = true;
            size_t drained = 1U;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
                if (++drained > KIRA_SOCKMON_MAX_DRAIN_BYTES) {
                    *out_abort = true;
                    buf[0] = '\0';
                    return -1;
                }
            }
            break;
        }
    }

    if (ch == EOF && pos == 0U && !overflowed && !saw_nul) {
        buf[0] = '\0';
        return 0;
    }

    buf[pos] = '\0';
    if (overflowed || saw_nul) {
        return -1;
    }
    return 1;
}

/*
 * Contract: kira_sockmon_parse_file
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_sockmon_parse_file(const char *path,
                            kira_sock_proto_t proto,
                            kira_sockmon_snapshot_t *snap) {
    if (!path || path[0] == '\0' || !snap) {
        return -1;
    }
    if (proto != KIRA_SOCK_PROTO_TCP && proto != KIRA_SOCK_PROTO_UDP) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return -1;
    }

    char line[KIRA_SOCKMON_MAX_LINE_LEN];
    size_t lines_read = 0U;
    while (lines_read < KIRA_SOCKMON_MAX_LINES) {
        bool abort_read = false;
        int lr = read_bounded_line(fp, line, sizeof(line), &abort_read);
        if (lr == 0) {
            break;
        }
        lines_read++;
        if (abort_read) {
            fclose(fp);
            return -1;
        }
        if (lr < 0) {
            /* Skip overlong or NUL-corrupted lines instead of parsing truncated tokens. */
            continue;
        }

        kira_sock_entry_t entry;
        if (kira_sockmon_parse_line(line, proto, &entry) != 0) {
            continue;
        }

        snap->total_found++;
        if (proto == KIRA_SOCK_PROTO_TCP) {
            snap->tcp_count++;
            if (entry.state == KIRA_SOCK_STATE_LISTEN) {
                snap->tcp_listen_count++;
            } else if (entry.state == KIRA_SOCK_STATE_ESTABLISHED) {
                snap->tcp_established_count++;
            } else if (entry.state == KIRA_SOCK_STATE_TIME_WAIT) {
                snap->tcp_time_wait_count++;
            }
        } else {
            snap->udp_count++;
            if (kira_sockmon_is_listening(&entry)) {
                snap->udp_listen_count++;
            }
        }

        if (snap->count < KIRA_SOCKMON_MAX_SOCKETS) {
            snap->sockets[snap->count++] = entry;
        }
    }

    fclose(fp);
    return 0;
}

/*
 * Contract: kira_sockmon_collect_from
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_sockmon_collect_from(const char *tcp_path,
                              const char *udp_path,
                              kira_sockmon_snapshot_t *out) {
    if (!out || (!tcp_path && !udp_path)) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

    if (tcp_path) {
        if (kira_sockmon_parse_file(tcp_path, KIRA_SOCK_PROTO_TCP, out) != 0) {
            return -1;
        }
    }
    if (udp_path) {
        if (kira_sockmon_parse_file(udp_path, KIRA_SOCK_PROTO_UDP, out) != 0) {
            return -1;
        }
    }

    return 0;
}

/*
 * Contract: kira_sockmon_collect
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_sockmon_collect(kira_sockmon_snapshot_t *out) {
    return kira_sockmon_collect_from(KIRA_SOCKMON_DEFAULT_TCP,
                                     KIRA_SOCKMON_DEFAULT_UDP,
                                     out);
}

size_t kira_sockmon_count_listening(const kira_sockmon_snapshot_t *snap,
                                    kira_sock_proto_t proto_filter) {
    if (!snap) {
        return 0;
    }
    if (proto_filter == KIRA_SOCK_PROTO_TCP) {
        return snap->tcp_listen_count;
    }
    if (proto_filter == KIRA_SOCK_PROTO_UDP) {
        return snap->udp_listen_count;
    }
    if (proto_filter == KIRA_SOCK_PROTO_ALL) {
        return snap->tcp_listen_count + snap->udp_listen_count;
    }
    return 0;
}

/*
 * Contract: kira_sockmon_count_state
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
size_t kira_sockmon_count_state(const kira_sockmon_snapshot_t *snap,
                                kira_sock_proto_t proto_filter,
                                uint8_t state) {
    if (!snap) {
        return 0;
    }
    size_t n = 0;
    size_t lim = (snap->count < KIRA_SOCKMON_MAX_SOCKETS) ? snap->count : KIRA_SOCKMON_MAX_SOCKETS;
    for (size_t i = 0; i < lim; i++) {
        const kira_sock_entry_t *e = &snap->sockets[i];
        if (proto_filter != KIRA_SOCK_PROTO_ALL && e->proto != proto_filter) {
            continue;
        }
        if (e->state == state) {
            n++;
        }
    }
    return n;
}

/*
 * Contract: kira_sockmon_find_port
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const kira_sock_entry_t *kira_sockmon_find_port(
    const kira_sockmon_snapshot_t *snap,
    kira_sock_proto_t proto_filter,
    uint16_t local_port) {
    if (!snap) {
        return NULL;
    }
    size_t lim = (snap->count < KIRA_SOCKMON_MAX_SOCKETS) ? snap->count : KIRA_SOCKMON_MAX_SOCKETS;
    for (size_t i = 0; i < lim; i++) {
        const kira_sock_entry_t *e = &snap->sockets[i];
        if (proto_filter != KIRA_SOCK_PROTO_ALL && e->proto != proto_filter) {
            continue;
        }
        if (e->local_port == local_port) {
            return e;
        }
    }
    return NULL;
}

/*
 * Contract: compare_sock_entries
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int compare_sock_entries(const void *lhs, const void *rhs) {
    const kira_sock_entry_t *a = (const kira_sock_entry_t *)lhs;
    const kira_sock_entry_t *b = (const kira_sock_entry_t *)rhs;

    if (a->proto != b->proto) {
        return (a->proto < b->proto) ? -1 : 1;
    }

    bool a_listen = kira_sockmon_is_listening(a);
    bool b_listen = kira_sockmon_is_listening(b);
    if (a_listen != b_listen) {
        return a_listen ? -1 : 1;
    }

    if (a->state != b->state) {
        return (a->state < b->state) ? -1 : 1;
    }
    if (a->local_port != b->local_port) {
        return (a->local_port < b->local_port) ? -1 : 1;
    }
    if (a->slot != b->slot) {
        return (a->slot < b->slot) ? -1 : 1;
    }
    return 0;
}

/*
 * Contract: kira_sockmon_sort
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
void kira_sockmon_sort(kira_sockmon_snapshot_t *snap) {
    if (!snap || snap->count < 2) {
        return;
    }
    size_t lim = (snap->count < KIRA_SOCKMON_MAX_SOCKETS) ? snap->count : KIRA_SOCKMON_MAX_SOCKETS;
    qsort(snap->sockets, lim, sizeof(snap->sockets[0]), compare_sock_entries);
}

int kira_sockmon_format_summary(const kira_sockmon_snapshot_t *snap,
                                char *buf,
                                size_t buf_cap) {
    if (!snap || !buf || buf_cap == 0) {
        return -1;
    }
    int n = snprintf(buf,
                     buf_cap,
                     "Sockets: %zu total (TCP %zu, UDP %zu) | Listening: %zu (TCP %zu, UDP %zu) | Estab: %zu | TimeWait: %zu",
                     snap->total_found,
                     snap->tcp_count,
                     snap->udp_count,
                     snap->tcp_listen_count + snap->udp_listen_count,
                     snap->tcp_listen_count,
                     snap->udp_listen_count,
                     snap->tcp_established_count,
                     snap->tcp_time_wait_count);
    if (n < 0 || (size_t)n >= buf_cap) {
        return -1;
    }
    return n;
}

/*
 * Contract: append_fmt
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
static int append_fmt(char *buf, size_t buf_cap, size_t *pos, const char *str) {
    size_t len = strlen(str);
    if (len >= buf_cap || *pos >= buf_cap - len) {
        return -1;
    }
    memcpy(buf + *pos, str, len + 1);
    *pos += len;
    return 0;
}

int kira_sockmon_format_table_filtered(const kira_sockmon_snapshot_t *snap,
                                       kira_sock_proto_t proto_filter,
                                       bool listening_only,
                                       char *buf,
                                       size_t buf_cap) {
    if (!snap || !buf || buf_cap == 0) {
        return -1;
    }

    size_t pos = 0;
    buf[0] = '\0';

    char row[256];
    int n = snprintf(row,
                     sizeof(row),
                     "%-5s %-22s %-22s %-12s %8s %8s %6s %10s\n",
                     "PROTO",
                     "LOCAL ADDRESS",
                     "REMOTE ADDRESS",
                     "STATE",
                     "TX_Q",
                     "RX_Q",
                     "UID",
                     "INODE");
    if (n < 0 || (size_t)n >= sizeof(row)) {
        return -1;
    }
    if (append_fmt(buf, buf_cap, &pos, row) != 0) {
        return -1;
    }

    if (append_fmt(buf,
                   buf_cap,
                   &pos,
                   "----- ---------------------- ---------------------- ------------ -------- -------- ------ ----------\n") != 0) {
        return -1;
    }

    size_t shown = 0;
    size_t lim = (snap->count < KIRA_SOCKMON_MAX_SOCKETS) ? snap->count : KIRA_SOCKMON_MAX_SOCKETS;
    for (size_t i = 0; i < lim; i++) {
        const kira_sock_entry_t *e = &snap->sockets[i];
        if (proto_filter != KIRA_SOCK_PROTO_ALL && e->proto != proto_filter) {
            continue;
        }
        if (listening_only && !kira_sockmon_is_listening(e)) {
            continue;
        }

        char local_ep[KIRA_SOCKMON_ENDPOINT_LEN];
        char remote_ep[KIRA_SOCKMON_ENDPOINT_LEN];
        snprintf(local_ep, sizeof(local_ep), "%.15s:%u", e->local_ip, (unsigned)e->local_port);
        snprintf(remote_ep, sizeof(remote_ep), "%.15s:%u", e->remote_ip, (unsigned)e->remote_port);

        n = snprintf(row,
                     sizeof(row),
                     "%-5s %-22s %-22s %-12s %8" PRIu32 " %8" PRIu32 " %6" PRIu32 " %10" PRIu64 "\n",
                     kira_sockmon_proto_name(e->proto),
                     local_ep,
                     remote_ep,
                     kira_sockmon_state_name(e->state),
                     e->tx_queue,
                     e->rx_queue,
                     e->uid,
                     e->inode);
        if (n < 0 || (size_t)n >= sizeof(row)) {
            return -1;
        }
        if (append_fmt(buf, buf_cap, &pos, row) != 0) {
            return -1;
        }
        shown++;
    }

    if (shown == 0) {
        if (append_fmt(buf, buf_cap, &pos, "(no matching sockets)\n") != 0) {
            return -1;
        }
    }

    char summary[256];
    if (kira_sockmon_format_summary(snap, summary, sizeof(summary)) < 0) {
        return -1;
    }
    if (append_fmt(buf, buf_cap, &pos, summary) != 0) {
        return -1;
    }
    if (append_fmt(buf, buf_cap, &pos, "\n") != 0) {
        return -1;
    }

    if (pos > (size_t)INT_MAX) {
        return -1;
    }
    return (int)pos;
}

/*
 * Contract: kira_sockmon_format_table
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_sockmon_format_table(const kira_sockmon_snapshot_t *snap,
                              char *buf,
                              size_t buf_cap) {
    return kira_sockmon_format_table_filtered(snap,
                                              KIRA_SOCK_PROTO_ALL,
                                              false,
                                              buf,
                                              buf_cap);
}
