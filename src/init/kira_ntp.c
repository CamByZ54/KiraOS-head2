#include "kira_ntp.h"

#include <stdio.h>
#include <string.h>

/* Maximum Unix seconds representable in NTP Era 0 (2036-02-07T06:28:15Z) */
#define KIRA_NTP_MAX_UNIX_SEC  ((int64_t)UINT32_MAX - (int64_t)KIRA_NTP_UNIX_EPOCH_DELTA)
#define KIRA_NTP_MIN_UNIX_SEC  (-(int64_t)KIRA_NTP_UNIX_EPOCH_DELTA)
#define KIRA_NTP_NS_PER_SEC    1000000000ULL
#define KIRA_NTP_US_PER_SEC    1000000ULL
#define KIRA_NTP_MS_PER_SEC    1000LL

/* ------------------------------------------------------------------------- */
/* Big-Endian Wire Helpers                                                   */
/* ------------------------------------------------------------------------- */

static void write_be32(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)((val >> 24) & 0xFFU);
    dst[1] = (uint8_t)((val >> 16) & 0xFFU);
    dst[2] = (uint8_t)((val >> 8)  & 0xFFU);
    dst[3] = (uint8_t)(val & 0xFFU);
}

static uint32_t read_be32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8)  |
           ((uint32_t)src[3]);
}

static void write_ts(uint8_t *dst, kira_ntp_timestamp_t ts) {
    write_be32(dst, ts.seconds);
    write_be32(dst + 4, ts.fraction);
}

static kira_ntp_timestamp_t read_ts(const uint8_t *src) {
    kira_ntp_timestamp_t ts;
    ts.seconds  = read_be32(src);
    ts.fraction = read_be32(src + 4);
    return ts;
}

/* Round signed microseconds to nearest millisecond (half away from zero). */
static int64_t us_to_ms_rounded(int64_t us) {
    if (us >= 0) {
        return (us + 500LL) / 1000LL;
    }
    return (us - 500LL) / 1000LL;
}

/* Signed difference (a - b) in microseconds, overflow-safe across Era 0. */
static int64_t ts_diff_us(kira_ntp_timestamp_t a, kira_ntp_timestamp_t b) {
    int64_t d_sec  = (int64_t)a.seconds - (int64_t)b.seconds;
    int64_t d_frac = (int64_t)a.fraction - (int64_t)b.fraction;
    int64_t frac_us;

    if (d_frac >= 0) {
        uint64_t scaled = ((uint64_t)d_frac * KIRA_NTP_US_PER_SEC) + (1ULL << 31);
        frac_us = (int64_t)(scaled >> 32);
    } else {
        uint64_t mag = (uint64_t)(-d_frac);
        uint64_t scaled = (mag * KIRA_NTP_US_PER_SEC) + (1ULL << 31);
        frac_us = -(int64_t)(scaled >> 32);
    }

    return (d_sec * (int64_t)KIRA_NTP_US_PER_SEC) + frac_us;
}

/* ------------------------------------------------------------------------- */
/* Epoch Conversion (NTP 1900 <-> Unix 1970)                                 */
/* ------------------------------------------------------------------------- */

int kira_ntp_unix_sec_to_ts(int64_t unix_sec, uint32_t subsec_ns,
                            kira_ntp_timestamp_t *out_ts) {
    if (out_ts == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }
    if (subsec_ns >= KIRA_NTP_NS_PER_SEC) {
        return KIRA_NTP_ERR_RANGE;
    }
    if (unix_sec < KIRA_NTP_MIN_UNIX_SEC || unix_sec > KIRA_NTP_MAX_UNIX_SEC) {
        return KIRA_NTP_ERR_RANGE;
    }

    uint64_t ntp_sec = (uint64_t)(unix_sec + (int64_t)KIRA_NTP_UNIX_EPOCH_DELTA);
    /*
     * Compute round(subsec_ns * 2^32 / 10^9) without 64-bit overflow:
     * Split 2^32 into exact quotient + remainder when dividing by 10^9, or
     * compute using 32-bit high/low halves:
     *   (subsec_ns << 32) = ((subsec_ns << 32) / 10^9)
     * Wait: subsec_ns < 10^9 < 2^30, so (subsec_ns << 32) < 2^62 < UINT64_MAX!
     * Adding 500000000ULL stays well below 2^63. Zero overflow!
     */
    uint64_t frac64 = (((uint64_t)subsec_ns << 32) + (KIRA_NTP_NS_PER_SEC / 2ULL)) /
                      KIRA_NTP_NS_PER_SEC;
    if (frac64 >= (1ULL << 32)) {
        if (ntp_sec == (uint64_t)UINT32_MAX) {
            return KIRA_NTP_ERR_RANGE;
        }
        ntp_sec += 1ULL;
        frac64 = 0ULL;
    }

    out_ts->seconds  = (uint32_t)ntp_sec;
    out_ts->fraction = (uint32_t)frac64;
    return KIRA_NTP_OK;
}

int kira_ntp_ts_to_unix_sec(kira_ntp_timestamp_t ts, int64_t *out_unix_sec,
                            uint32_t *out_subsec_ns) {
    if (out_unix_sec == NULL || out_subsec_ns == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }

    int64_t unix_sec = (int64_t)ts.seconds - (int64_t)KIRA_NTP_UNIX_EPOCH_DELTA;
    /*
     * ts.fraction <= 0xFFFFFFFF < 2^32.
     * ts.fraction * 10^9 < 4.295e18 < 2^62 < UINT64_MAX. Zero overflow!
     */
    uint64_t ns64 = (((uint64_t)ts.fraction * KIRA_NTP_NS_PER_SEC) + (1ULL << 31)) >> 32;
    if (ns64 >= KIRA_NTP_NS_PER_SEC) {
        unix_sec += 1LL;
        ns64 -= KIRA_NTP_NS_PER_SEC;
    }

    *out_unix_sec  = unix_sec;
    *out_subsec_ns = (uint32_t)ns64;
    return KIRA_NTP_OK;
}

int kira_ntp_unix_ms_to_ts(int64_t unix_ms, kira_ntp_timestamp_t *out_ts) {
    if (out_ts == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }

    int64_t sec = unix_ms / KIRA_NTP_MS_PER_SEC;
    int64_t rem = unix_ms % KIRA_NTP_MS_PER_SEC;
    if (rem < 0) {
        rem += KIRA_NTP_MS_PER_SEC;
        sec -= 1LL;
    }

    return kira_ntp_unix_sec_to_ts(sec, (uint32_t)(rem * 1000000LL), out_ts);
}

int kira_ntp_ts_to_unix_ms(kira_ntp_timestamp_t ts, int64_t *out_unix_ms) {
    if (out_unix_ms == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }

    int64_t unix_sec = (int64_t)ts.seconds - (int64_t)KIRA_NTP_UNIX_EPOCH_DELTA;
    uint64_t ms_part = (((uint64_t)ts.fraction * 1000ULL) + (1ULL << 31)) >> 32;

    *out_unix_ms = (unix_sec * KIRA_NTP_MS_PER_SEC) + (int64_t)ms_part;
    return KIRA_NTP_OK;
}

/* ------------------------------------------------------------------------- */
/* Packet Encoding, Decoding & RFC 4330 Validation                           */
/* ------------------------------------------------------------------------- */

int kira_ntp_build_request(uint8_t *buf, size_t buf_len,
                           kira_ntp_timestamp_t tx_ts) {
    if (buf == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }
    if (buf_len < KIRA_NTP_PACKET_SIZE) {
        return KIRA_NTP_ERR_BUF_TOO_SMALL;
    }

    memset(buf, 0, KIRA_NTP_PACKET_SIZE);
    /* LI = 0 (00), VN = 4 (100), Mode = 3 Client (011) -> 0x23 */
    buf[0] = (uint8_t)((KIRA_NTP_LI_NONE << 6) |
                       (KIRA_NTP_VERSION_4 << 3) |
                       (KIRA_NTP_MODE_CLIENT));
    write_ts(buf + 40, tx_ts);
    return KIRA_NTP_OK;
}

int kira_ntp_build_request_unix_ms(uint8_t *buf, size_t buf_len,
                                   int64_t unix_ms,
                                   kira_ntp_timestamp_t *out_tx_ts) {
    kira_ntp_timestamp_t tx_ts;
    int rc = kira_ntp_unix_ms_to_ts(unix_ms, &tx_ts);
    if (rc != KIRA_NTP_OK) {
        return rc;
    }
    rc = kira_ntp_build_request(buf, buf_len, tx_ts);
    if (rc != KIRA_NTP_OK) {
        return rc;
    }
    if (out_tx_ts != NULL) {
        *out_tx_ts = tx_ts;
    }
    return KIRA_NTP_OK;
}

int kira_ntp_encode_packet(const kira_ntp_packet_t *pkt, uint8_t *buf,
                           size_t buf_len) {
    if (pkt == NULL || buf == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }
    if (buf_len < KIRA_NTP_PACKET_SIZE) {
        return KIRA_NTP_ERR_BUF_TOO_SMALL;
    }
    if (pkt->leap_indicator > 3U || pkt->version > 7U || pkt->mode > 7U) {
        return KIRA_NTP_ERR_ARGS;
    }

    buf[0] = (uint8_t)(((pkt->leap_indicator & 0x03U) << 6) |
                       ((pkt->version & 0x07U) << 3) |
                       (pkt->mode & 0x07U));
    buf[1] = pkt->stratum;
    buf[2] = (uint8_t)pkt->poll;
    buf[3] = (uint8_t)pkt->precision;

    write_be32(buf + 4, (uint32_t)pkt->root_delay);
    write_be32(buf + 8, pkt->root_dispersion);
    memcpy(buf + 12, pkt->ref_id, 4U);

    write_ts(buf + 16, pkt->ref_ts);
    write_ts(buf + 24, pkt->originate_ts);
    write_ts(buf + 32, pkt->receive_ts);
    write_ts(buf + 40, pkt->transmit_ts);

    return KIRA_NTP_OK;
}

int kira_ntp_parse_packet(const uint8_t *buf, size_t buf_len,
                          kira_ntp_packet_t *out_pkt) {
    if (buf == NULL || out_pkt == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }
    if (buf_len < KIRA_NTP_PACKET_SIZE) {
        return KIRA_NTP_ERR_BUF_TOO_SMALL;
    }

    memset(out_pkt, 0, sizeof(*out_pkt));

    out_pkt->leap_indicator  = (uint8_t)((buf[0] >> 6) & 0x03U);
    out_pkt->version         = (uint8_t)((buf[0] >> 3) & 0x07U);
    out_pkt->mode            = (uint8_t)(buf[0] & 0x07U);
    out_pkt->stratum         = buf[1];
    out_pkt->poll            = (int8_t)buf[2];
    out_pkt->precision       = (int8_t)buf[3];
    out_pkt->root_delay      = (int32_t)read_be32(buf + 4);
    out_pkt->root_dispersion = read_be32(buf + 8);
    memcpy(out_pkt->ref_id, buf + 12, 4U);

    out_pkt->ref_ts       = read_ts(buf + 16);
    out_pkt->originate_ts = read_ts(buf + 24);
    out_pkt->receive_ts   = read_ts(buf + 32);
    out_pkt->transmit_ts  = read_ts(buf + 40);

    return KIRA_NTP_OK;
}

int kira_ntp_validate_response(const kira_ntp_packet_t *resp,
                               const kira_ntp_timestamp_t *expected_t1) {
    if (resp == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }
    if (resp->version < 1U || resp->version > KIRA_NTP_VERSION_4) {
        return KIRA_NTP_ERR_BAD_VERSION;
    }
    if (resp->mode != KIRA_NTP_MODE_SERVER) {
        return KIRA_NTP_ERR_BAD_MODE;
    }
    if (resp->stratum == KIRA_NTP_STRATUM_KOD) {
        return KIRA_NTP_ERR_KOD;
    }
    if (resp->leap_indicator == KIRA_NTP_LI_ALARM ||
        resp->stratum > KIRA_NTP_STRATUM_MAX_VALID) {
        return KIRA_NTP_ERR_UNSYNC;
    }
    if (resp->receive_ts.seconds == 0U && resp->receive_ts.fraction == 0U) {
        return KIRA_NTP_ERR_BAD_PACKET;
    }
    if (resp->transmit_ts.seconds == 0U && resp->transmit_ts.fraction == 0U) {
        return KIRA_NTP_ERR_BAD_PACKET;
    }
    if (expected_t1 != NULL) {
        if (resp->originate_ts.seconds != expected_t1->seconds ||
            resp->originate_ts.fraction != expected_t1->fraction) {
            return KIRA_NTP_ERR_ORIGIN_MISMATCH;
        }
    }
    return KIRA_NTP_OK;
}

/* ------------------------------------------------------------------------- */
/* Round-Trip Delay & Signed Clock Offset Calculation                        */
/* ------------------------------------------------------------------------- */

int kira_ntp_calc_sync(kira_ntp_timestamp_t t1, kira_ntp_timestamp_t t2,
                       kira_ntp_timestamp_t t3, kira_ntp_timestamp_t t4,
                       kira_ntp_sync_t *out_sync) {
    if (out_sync == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }

    int64_t t4_minus_t1 = ts_diff_us(t4, t1);
    int64_t t3_minus_t2 = ts_diff_us(t3, t2);
    int64_t delay_us    = t4_minus_t1 - t3_minus_t2;
    if (delay_us < 0) {
        return KIRA_NTP_ERR_BAD_PACKET;
    }

    int64_t t2_minus_t1 = ts_diff_us(t2, t1);
    int64_t t3_minus_t4 = ts_diff_us(t3, t4);
    int64_t offset_sum  = t2_minus_t1 + t3_minus_t4;
    int64_t offset_us   = offset_sum / 2LL;

    int64_t delay_ms  = us_to_ms_rounded(delay_us);
    int64_t offset_ms = us_to_ms_rounded(offset_us);

    int64_t t4_unix_ms = 0;
    (void)kira_ntp_ts_to_unix_ms(t4, &t4_unix_ms);

    int64_t abs_offset_ms = (offset_ms < 0) ? -offset_ms : offset_ms;

    out_sync->delay_ms          = delay_ms;
    out_sync->offset_ms         = offset_ms;
    out_sync->delay_us          = delay_us;
    out_sync->offset_us         = offset_us;
    out_sync->corrected_unix_ms = t4_unix_ms + offset_ms;
    out_sync->should_step       = (abs_offset_ms >= KIRA_NTP_STEP_THRESHOLD_MS);

    return KIRA_NTP_OK;
}

int kira_ntp_process_response(const uint8_t *buf, size_t buf_len,
                              kira_ntp_timestamp_t expected_t1,
                              kira_ntp_timestamp_t t4,
                              kira_ntp_packet_t *out_pkt,
                              kira_ntp_sync_t *out_sync) {
    if (buf == NULL || out_sync == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }

    kira_ntp_packet_t pkt;
    int rc = kira_ntp_parse_packet(buf, buf_len, &pkt);
    if (rc != KIRA_NTP_OK) {
        return rc;
    }

    if (out_pkt != NULL) {
        *out_pkt = pkt;
    }

    rc = kira_ntp_validate_response(&pkt, &expected_t1);
    if (rc != KIRA_NTP_OK) {
        return rc;
    }

    return kira_ntp_calc_sync(pkt.originate_ts, pkt.receive_ts,
                              pkt.transmit_ts, t4, out_sync);
}

/* ------------------------------------------------------------------------- */
/* Diagnostics & Formatting Helpers                                          */
/* ------------------------------------------------------------------------- */

int64_t kira_ntp_root_delay_ms(int32_t root_delay) {
    /* Signed 16.16 fixed-point seconds -> rounded milliseconds */
    int64_t scaled = (int64_t)root_delay * 1000LL;
    if (scaled >= 0) {
        return (scaled + 32768LL) / 65536LL;
    }
    return (scaled - 32768LL) / 65536LL;
}

uint64_t kira_ntp_root_dispersion_ms(uint32_t root_dispersion) {
    /* Unsigned 16.16 fixed-point seconds -> rounded milliseconds */
    return (((uint64_t)root_dispersion * 1000ULL) + 32768ULL) >> 16;
}

int kira_ntp_format_ref_id(const kira_ntp_packet_t *pkt, char *out_buf,
                           size_t out_len) {
    if (pkt == NULL || out_buf == NULL || out_len == 0U) {
        return KIRA_NTP_ERR_ARGS;
    }

    if (pkt->stratum <= KIRA_NTP_STRATUM_PRIMARY) {
        /* 4-byte ASCII identifier (NUL-padded on the right) */
        size_t len = 0U;
        while (len < 4U && pkt->ref_id[len] != 0U) {
            len++;
        }
        if (out_len <= len) {
            return KIRA_NTP_ERR_BUF_TOO_SMALL;
        }
        for (size_t i = 0U; i < len; i++) {
            uint8_t c = pkt->ref_id[i];
            out_buf[i] = (c >= 0x20U && c <= 0x7EU) ? (char)c : '?';
        }
        out_buf[len] = '\0';
        return KIRA_NTP_OK;
    }

    int written = snprintf(out_buf, out_len, "%u.%u.%u.%u",
                           (unsigned)pkt->ref_id[0],
                           (unsigned)pkt->ref_id[1],
                           (unsigned)pkt->ref_id[2],
                           (unsigned)pkt->ref_id[3]);
    if (written < 0 || (size_t)written >= out_len) {
        return KIRA_NTP_ERR_BUF_TOO_SMALL;
    }
    return KIRA_NTP_OK;
}

int kira_ntp_kod_code(const kira_ntp_packet_t *pkt, char out_code[5]) {
    if (pkt == NULL || out_code == NULL) {
        return KIRA_NTP_ERR_ARGS;
    }
    if (pkt->stratum != KIRA_NTP_STRATUM_KOD) {
        return KIRA_NTP_ERR_BAD_PACKET;
    }
    return kira_ntp_format_ref_id(pkt, out_code, 5U);
}

const char *kira_ntp_strerror(int err) {
    switch (err) {
        case KIRA_NTP_OK:                  return "ok";
        case KIRA_NTP_ERR_ARGS:            return "invalid arguments";
        case KIRA_NTP_ERR_BUF_TOO_SMALL:   return "buffer too small";
        case KIRA_NTP_ERR_BAD_PACKET:      return "malformed SNTP packet";
        case KIRA_NTP_ERR_BAD_VERSION:     return "unsupported NTP version";
        case KIRA_NTP_ERR_BAD_MODE:        return "unexpected NTP mode";
        case KIRA_NTP_ERR_UNSYNC:          return "server clock unsynchronized";
        case KIRA_NTP_ERR_KOD:             return "kiss-o-death packet";
        case KIRA_NTP_ERR_ORIGIN_MISMATCH: return "originate timestamp mismatch";
        case KIRA_NTP_ERR_RANGE:           return "timestamp out of NTP Era 0 range";
        default:                           return "unknown error";
    }
}
