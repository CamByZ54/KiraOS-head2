#ifndef KIRA_SOCKMON_H
#define KIRA_SOCKMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_SOCKMON_MAX_SOCKETS    1024
#define KIRA_SOCKMON_IP_LEN         16
#define KIRA_SOCKMON_ENDPOINT_LEN   24
#define KIRA_SOCKMON_DEFAULT_TCP    "/proc/net/tcp"
#define KIRA_SOCKMON_DEFAULT_UDP    "/proc/net/udp"

typedef enum {
    KIRA_SOCK_PROTO_ALL = 0,
    KIRA_SOCK_PROTO_TCP = 1,
    KIRA_SOCK_PROTO_UDP = 2
} kira_sock_proto_t;

/* Linux kernel TCP/socket states (include/net/tcp_states.h). */
typedef enum {
    KIRA_SOCK_STATE_UNKNOWN      = 0x00,
    KIRA_SOCK_STATE_ESTABLISHED  = 0x01,
    KIRA_SOCK_STATE_SYN_SENT     = 0x02,
    KIRA_SOCK_STATE_SYN_RECV     = 0x03,
    KIRA_SOCK_STATE_FIN_WAIT1    = 0x04,
    KIRA_SOCK_STATE_FIN_WAIT2    = 0x05,
    KIRA_SOCK_STATE_TIME_WAIT    = 0x06,
    KIRA_SOCK_STATE_CLOSE        = 0x07,
    KIRA_SOCK_STATE_CLOSE_WAIT   = 0x08,
    KIRA_SOCK_STATE_LAST_ACK     = 0x09,
    KIRA_SOCK_STATE_LISTEN       = 0x0A,
    KIRA_SOCK_STATE_CLOSING      = 0x0B,
    KIRA_SOCK_STATE_NEW_SYN_RECV = 0x0C
} kira_sock_state_t;

typedef struct {
    kira_sock_proto_t proto;
    uint32_t          slot;
    uint32_t          local_ip_raw;
    char              local_ip[KIRA_SOCKMON_IP_LEN];
    uint16_t          local_port;
    uint32_t          remote_ip_raw;
    char              remote_ip[KIRA_SOCKMON_IP_LEN];
    uint16_t          remote_port;
    uint8_t           state;
    uint32_t          tx_queue;
    uint32_t          rx_queue;
    uint32_t          uid;
    uint64_t          inode;
} kira_sock_entry_t;

typedef struct {
    kira_sock_entry_t sockets[KIRA_SOCKMON_MAX_SOCKETS];
    size_t            count;
    size_t            total_found;
    size_t            tcp_count;
    size_t            udp_count;
    size_t            tcp_listen_count;
    size_t            udp_listen_count;
    size_t            tcp_established_count;
    size_t            tcp_time_wait_count;
} kira_sockmon_snapshot_t;

/* Decodes a 32-bit little-endian hex IPv4 value (as emitted by Linux
 * /proc/net/tcp and /proc/net/udp, e.g. 0x0100007F -> "127.0.0.1") into
 * dotted-quad form. Returns 0 on success, -1 on error. */
int kira_sockmon_decode_ipv4(uint32_t le_hex_ip, char *out_buf, size_t out_cap);

/* Parses a /proc/net/{tcp,udp} "XXXXXXXX:PPPP" endpoint token into raw
 * little-endian IPv4, dotted-quad string, and host-order port.
 * Returns 0 on success, -1 on malformed input. */
int kira_sockmon_parse_endpoint(const char *token,
                                uint32_t *out_ip_raw,
                                char *out_ip_str,
                                size_t out_ip_cap,
                                uint16_t *out_port);

/* Maps a Linux kernel socket state code (0x01..0x0C) to its canonical name
 * ("ESTABLISHED", "LISTEN", "TIME_WAIT", etc., or "UNKNOWN"). */
const char *kira_sockmon_state_name(uint8_t state);

/* Returns the protocol label ("TCP", "UDP", or "UNKNOWN"). */
const char *kira_sockmon_proto_name(kira_sock_proto_t proto);

/* Returns true if the socket entry represents a listening/bound port:
 * - TCP: state == KIRA_SOCK_STATE_LISTEN (0x0A)
 * - UDP: state == KIRA_SOCK_STATE_CLOSE (0x07) and local_port != 0 */
bool kira_sockmon_is_listening(const kira_sock_entry_t *entry);

/* Parses a single data line from /proc/net/tcp or /proc/net/udp.
 * Returns 0 on success, -1 if the line is a header, blank, or malformed. */
int kira_sockmon_parse_line(const char *line,
                            kira_sock_proto_t proto,
                            kira_sock_entry_t *out);

/* Appends parsed entries from a single proc file (tcp or udp) into snap.
 * Caller should zero-initialize snap before the first call.
 * Returns 0 on success, -1 on I/O or argument error. */
int kira_sockmon_parse_file(const char *path,
                            kira_sock_proto_t proto,
                            kira_sockmon_snapshot_t *snap);

/* Collects live TCP and UDP sockets from /proc/net/tcp and /proc/net/udp.
 * Returns 0 on success, -1 on error. */
int kira_sockmon_collect(kira_sockmon_snapshot_t *out);

/* Collects TCP and/or UDP sockets from custom file paths (for testing).
 * Either tcp_path or udp_path may be NULL (at least one must be non-NULL).
 * Returns 0 on success, -1 on error. */
int kira_sockmon_collect_from(const char *tcp_path,
                              const char *udp_path,
                              kira_sockmon_snapshot_t *out);

/* Counts listening ports in snap filtered by protocol:
 * - KIRA_SOCK_PROTO_TCP: TCP LISTEN sockets
 * - KIRA_SOCK_PROTO_UDP: UDP bound/listening sockets
 * - KIRA_SOCK_PROTO_ALL: TCP + UDP listening sockets */
size_t kira_sockmon_count_listening(const kira_sockmon_snapshot_t *snap,
                                    kira_sock_proto_t proto_filter);

/* Counts sockets in snap matching a specific Linux state code (optionally
 * filtered by protocol; pass KIRA_SOCK_PROTO_ALL for all protocols). */
size_t kira_sockmon_count_state(const kira_sockmon_snapshot_t *snap,
                                kira_sock_proto_t proto_filter,
                                uint8_t state);

/* Finds the first socket bound to local_port matching proto_filter
 * (or KIRA_SOCK_PROTO_ALL). Returns NULL if not found. */
const kira_sock_entry_t *kira_sockmon_find_port(
    const kira_sockmon_snapshot_t *snap,
    kira_sock_proto_t proto_filter,
    uint16_t local_port);

/* Sorts snap->sockets deterministically:
 * proto (TCP before UDP), listening first, state asc, local_port asc, slot asc. */
void kira_sockmon_sort(kira_sockmon_snapshot_t *snap);

/* Formats a single-line status summary (e.g. for KiraOS Control Center).
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_sockmon_format_summary(const kira_sockmon_snapshot_t *snap,
                                char *buf,
                                size_t buf_cap);

/* Formats all sockets in snap as an aligned human-readable ASCII table.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_sockmon_format_table(const kira_sockmon_snapshot_t *snap,
                              char *buf,
                              size_t buf_cap);

/* Formats a filtered subset of sockets as an aligned ASCII table.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_sockmon_format_table_filtered(const kira_sockmon_snapshot_t *snap,
                                       kira_sock_proto_t proto_filter,
                                       bool listening_only,
                                       char *buf,
                                       size_t buf_cap);

#endif
