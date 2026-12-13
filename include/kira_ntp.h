#ifndef KIRA_NTP_H
#define KIRA_NTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.4.0 Zero-Systemd SNTP (RFC 4330) Clock Sync Codec
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Capabilities:
 *   - 48-byte SNTP v4 client request builder & full packet encoder/decoder
 *   - RFC 4330 response validation (LI/VN/Mode, Stratum, Kiss-o'-Death, T1/T3)
 *   - Bidirectional NTP 1900 epoch <-> Unix 1970 epoch conversion (ms & ns)
 *   - Overflow-safe round-trip delay & signed clock offset calculation (ms/us)
 *   - Step vs. slew recommendation and reference ID / root metric formatters
 */

#define KIRA_NTP_PACKET_SIZE        48U
#define KIRA_NTP_DEFAULT_PORT       123U
#define KIRA_NTP_VERSION_3          3U
#define KIRA_NTP_VERSION_4          4U

/* Seconds between 1900-01-01T00:00:00Z (NTP) and 1970-01-01T00:00:00Z (Unix) */
#define KIRA_NTP_UNIX_EPOCH_DELTA   2208988800ULL

/* Standard RFC 5905 / NTP step threshold (128 ms): slew below, step at/above */
#define KIRA_NTP_STEP_THRESHOLD_MS  128LL

/* Leap Indicator (LI) values (RFC 4330 Section 4) */
#define KIRA_NTP_LI_NONE            0U /* No warning */
#define KIRA_NTP_LI_ADD_SEC         1U /* Last minute has 61 seconds */
#define KIRA_NTP_LI_DEL_SEC         2U /* Last minute has 59 seconds */
#define KIRA_NTP_LI_ALARM           3U /* Alarm condition (clock unsynced) */

/* Mode values (RFC 4330 Section 4) */
#define KIRA_NTP_MODE_RESERVED      0U
#define KIRA_NTP_MODE_SYM_ACTIVE    1U
#define KIRA_NTP_MODE_SYM_PASSIVE   2U
#define KIRA_NTP_MODE_CLIENT        3U
#define KIRA_NTP_MODE_SERVER        4U
#define KIRA_NTP_MODE_BROADCAST     5U
#define KIRA_NTP_MODE_CONTROL       6U
#define KIRA_NTP_MODE_PRIVATE       7U

/* Stratum bounds */
#define KIRA_NTP_STRATUM_KOD        0U
#define KIRA_NTP_STRATUM_PRIMARY    1U
#define KIRA_NTP_STRATUM_MAX_VALID  15U
#define KIRA_NTP_STRATUM_UNSYNC     16U

/* Status / error codes */
#define KIRA_NTP_OK                  0
#define KIRA_NTP_ERR_ARGS           -1
#define KIRA_NTP_ERR_BUF_TOO_SMALL  -2
#define KIRA_NTP_ERR_BAD_PACKET     -3
#define KIRA_NTP_ERR_BAD_VERSION    -4
#define KIRA_NTP_ERR_BAD_MODE       -5
#define KIRA_NTP_ERR_UNSYNC         -6
#define KIRA_NTP_ERR_KOD            -7
#define KIRA_NTP_ERR_ORIGIN_MISMATCH -8
#define KIRA_NTP_ERR_RANGE          -9

/* 64-bit NTP timestamp (RFC 4330 Section 3): seconds since 1900 + 2^-32 frac */
typedef struct {
    uint32_t seconds;
    uint32_t fraction;
} kira_ntp_timestamp_t;

/* Parsed 48-byte SNTP v4 packet */
typedef struct {
    uint8_t              leap_indicator;  /* 2 bits: KIRA_NTP_LI_* */
    uint8_t              version;         /* 3 bits: 1..4 (typically 4) */
    uint8_t              mode;            /* 3 bits: KIRA_NTP_MODE_* */
    uint8_t              stratum;         /* 0 = KoD, 1 = primary, 2..15 = sec */
    int8_t               poll;            /* Signed log2 max poll interval (s) */
    int8_t               precision;       /* Signed log2 clock precision (s) */
    int32_t              root_delay;      /* Signed 16.16 fixed-point seconds */
    uint32_t             root_dispersion; /* Unsigned 16.16 fixed-point seconds */
    uint8_t              ref_id[4];       /* ASCII (stratum 0/1) or IPv4/hash */
    kira_ntp_timestamp_t ref_ts;          /* Reference Timestamp */
    kira_ntp_timestamp_t originate_ts;    /* T1: Client Transmit Timestamp */
    kira_ntp_timestamp_t receive_ts;      /* T2: Server Receive Timestamp */
    kira_ntp_timestamp_t transmit_ts;     /* T3: Server Transmit Timestamp */
} kira_ntp_packet_t;

/* Clock synchronization calculation result (RFC 4330 Section 5) */
typedef struct {
    int64_t delay_ms;           /* Round-trip delay in milliseconds */
    int64_t offset_ms;          /* Signed clock offset in ms (add to local) */
    int64_t delay_us;           /* Round-trip delay in microseconds */
    int64_t offset_us;          /* Signed clock offset in microseconds */
    int64_t corrected_unix_ms;  /* Adjusted local Unix time (T4 + offset) */
    bool    should_step;        /* True if |offset_ms| >= 128 ms (step clock) */
} kira_ntp_sync_t;

/* ------------------------------------------------------------------------- */
/* Epoch Conversion (NTP 1900 <-> Unix 1970)                                 */
/* ------------------------------------------------------------------------- */

/* Convert Unix milliseconds since 1970-01-01 to NTP Era 0 timestamp. */
int kira_ntp_unix_ms_to_ts(int64_t unix_ms, kira_ntp_timestamp_t *out_ts);

/* Convert NTP Era 0 timestamp to signed Unix milliseconds since 1970-01-01. */
int kira_ntp_ts_to_unix_ms(kira_ntp_timestamp_t ts, int64_t *out_unix_ms);

/* Convert Unix seconds + nanoseconds [0..999999999] to NTP Era 0 timestamp. */
int kira_ntp_unix_sec_to_ts(int64_t unix_sec, uint32_t subsec_ns,
                            kira_ntp_timestamp_t *out_ts);

/* Convert NTP Era 0 timestamp to Unix seconds + nanoseconds [0..999999999]. */
int kira_ntp_ts_to_unix_sec(kira_ntp_timestamp_t ts, int64_t *out_unix_sec,
                            uint32_t *out_subsec_ns);

/* ------------------------------------------------------------------------- */
/* Packet Encoding, Decoding & RFC 4330 Validation                           */
/* ------------------------------------------------------------------------- */

/*
 * Build a 48-byte SNTP v4 client request packet (LI=0, VN=4, Mode=3) with
 * Transmit Timestamp set to tx_ts (T1). All other fields are zeroed.
 */
int kira_ntp_build_request(uint8_t *buf, size_t buf_len,
                           kira_ntp_timestamp_t tx_ts);

/*
 * Convenience builder: convert unix_ms to an NTP timestamp, write a 48-byte
 * SNTP v4 client request, and optionally return the encoded T1 in out_tx_ts.
 */
int kira_ntp_build_request_unix_ms(uint8_t *buf, size_t buf_len,
                                   int64_t unix_ms,
                                   kira_ntp_timestamp_t *out_tx_ts);

/* Serialize a full 48-byte SNTP packet into network byte order (big-endian). */
int kira_ntp_encode_packet(const kira_ntp_packet_t *pkt, uint8_t *buf,
                           size_t buf_len);

/* Parse a 48-byte SNTP packet from network byte order (big-endian). */
int kira_ntp_parse_packet(const uint8_t *buf, size_t buf_len,
                          kira_ntp_packet_t *out_pkt);

/*
 * Validate a parsed SNTP server response per RFC 4330 Section 5:
 *   - Version in [1..4], Mode == KIRA_NTP_MODE_SERVER (4)
 *   - Stratum == 0 returns KIRA_NTP_ERR_KOD (Kiss-o'-Death)
 *   - LI == 3 or Stratum >= 16 returns KIRA_NTP_ERR_UNSYNC
 *   - Transmit Timestamp (T3) must be non-zero
 *   - If expected_t1 != NULL, resp->originate_ts must equal *expected_t1
 */
int kira_ntp_validate_response(const kira_ntp_packet_t *resp,
                               const kira_ntp_timestamp_t *expected_t1);

/* ------------------------------------------------------------------------- */
/* Round-Trip Delay & Signed Clock Offset Calculation                        */
/* ------------------------------------------------------------------------- */

/*
 * Compute SNTP round-trip delay and signed clock offset (RFC 4330 Section 5):
 *   d = (T4 - T1) - (T3 - T2)
 *   t = ((T2 - T1) + (T3 - T4)) / 2
 */
int kira_ntp_calc_sync(kira_ntp_timestamp_t t1, kira_ntp_timestamp_t t2,
                       kira_ntp_timestamp_t t3, kira_ntp_timestamp_t t4,
                       kira_ntp_sync_t *out_sync);

/*
 * End-to-end client helper: parse 48-byte response buffer, validate against
 * expected_t1, and calculate delay/offset using client receive timestamp t4.
 * out_pkt is optional (may be NULL).
 */
int kira_ntp_process_response(const uint8_t *buf, size_t buf_len,
                              kira_ntp_timestamp_t expected_t1,
                              kira_ntp_timestamp_t t4,
                              kira_ntp_packet_t *out_pkt,
                              kira_ntp_sync_t *out_sync);

/* ------------------------------------------------------------------------- */
/* Diagnostics & Formatting Helpers                                          */
/* ------------------------------------------------------------------------- */

/* Convert NTP 16.16 signed fixed-point Root Delay to milliseconds. */
int64_t kira_ntp_root_delay_ms(int32_t root_delay);

/* Convert NTP 16.16 unsigned fixed-point Root Dispersion to milliseconds. */
uint64_t kira_ntp_root_dispersion_ms(uint32_t root_dispersion);

/*
 * Format Reference Identifier into out_buf:
 *   - Stratum 0/1: printable 4-char ASCII code (e.g. "GPS", "PPS", "RATE")
 *   - Stratum 2..15: dotted-quad IPv4 (e.g. "216.239.35.0")
 */
int kira_ntp_format_ref_id(const kira_ntp_packet_t *pkt, char *out_buf,
                           size_t out_len);

/* Extract 4-char NUL-terminated Kiss-o'-Death code (requires stratum == 0). */
int kira_ntp_kod_code(const kira_ntp_packet_t *pkt, char out_code[5]);

/* Human-readable error description for KIRA_NTP_* status codes. */
const char *kira_ntp_strerror(int err);

#endif /* KIRA_NTP_H */
