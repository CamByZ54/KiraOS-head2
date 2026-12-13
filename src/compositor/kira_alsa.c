#include "kira_alsa.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void kira_alsa_copy_trimmed(char *dst, size_t dst_size,
                                   const char *src, size_t len) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL || len == 0U) {
        dst[0] = '\0';
        return;
    }

    size_t start = 0U;
    while (start < len && isspace((unsigned char)src[start])) {
        start++;
    }
    size_t end = len;
    while (end > start && isspace((unsigned char)src[end - 1U])) {
        end--;
    }

    size_t copy_len = end - start;
    if (copy_len >= dst_size) {
        copy_len = dst_size - 1U;
    }
    if (copy_len > 0U) {
        memcpy(dst, src + start, copy_len);
    }
    dst[copy_len] = '\0';
}

static bool kira_alsa_is_power_of_two_u32(uint32_t v) {
    return v != 0U && (v & (v - 1U)) == 0U;
}

static uint32_t kira_alsa_nearest_pow2_clamped(uint64_t target,
                                               uint32_t min_pow2,
                                               uint32_t max_pow2) {
    if (target <= (uint64_t)min_pow2) {
        return min_pow2;
    }
    if (target >= (uint64_t)max_pow2) {
        return max_pow2;
    }

    uint32_t lo = min_pow2;
    while (lo < max_pow2 && ((uint64_t)lo << 1U) <= target) {
        lo <<= 1U;
    }
    uint32_t hi = (lo < max_pow2) ? (lo << 1U) : max_pow2;

    uint64_t dist_lo = target - (uint64_t)lo;
    uint64_t dist_hi = (uint64_t)hi - target;
    return (dist_hi <= dist_lo) ? hi : lo;
}

static bool kira_alsa_parse_header_line(const char *line, size_t len,
                                        kira_alsa_card_t *card) {
    size_t pos = 0U;
    while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) {
        pos++;
    }
    if (pos >= len || !isdigit((unsigned char)line[pos])) {
        return false;
    }

    /* Parse card index */
    unsigned long idx = 0UL;
    while (pos < len && isdigit((unsigned char)line[pos])) {
        idx = idx * 10UL + (unsigned long)(line[pos] - '0');
        if (idx > (unsigned long)INT_MAX) {
            return false;
        }
        pos++;
    }

    while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) {
        pos++;
    }
    if (pos >= len || line[pos] != '[') {
        return false;
    }
    pos++; /* skip '[' */

    size_t id_start = pos;
    while (pos < len && line[pos] != ']') {
        pos++;
    }
    if (pos >= len || line[pos] != ']') {
        return false;
    }
    size_t id_len = pos - id_start;
    pos++; /* skip ']' */

    if (pos >= len || line[pos] != ':') {
        return false;
    }
    pos++; /* skip ':' */

    while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) {
        pos++;
    }

    memset(card, 0, sizeof(*card));
    card->index = (int)idx;
    kira_alsa_copy_trimmed(card->id, sizeof(card->id), line + id_start, id_len);

    /* Split remaining text on " - " into driver and short name */
    const char *rest = line + pos;
    size_t rest_len = len - pos;
    const char *sep = NULL;
    if (rest_len >= 3U) {
        for (size_t i = 0U; i + 2U < rest_len; ++i) {
            if (rest[i] == ' ' && rest[i + 1U] == '-' && rest[i + 2U] == ' ') {
                sep = rest + i;
                break;
            }
        }
    }

    if (sep != NULL) {
        size_t drv_len = (size_t)(sep - rest);
        const char *name_ptr = sep + 3U;
        size_t name_len = (size_t)((rest + rest_len) - name_ptr);
        kira_alsa_copy_trimmed(card->driver, sizeof(card->driver), rest, drv_len);
        kira_alsa_copy_trimmed(card->name, sizeof(card->name), name_ptr, name_len);
    } else {
        kira_alsa_copy_trimmed(card->driver, sizeof(card->driver), rest, rest_len);
        card->name[0] = '\0';
    }

    /* Default long_name to short name until description line overrides it */
    kira_alsa_copy_trimmed(card->long_name, sizeof(card->long_name),
                           card->name, strlen(card->name));
    return true;
}

int kira_alsa_parse_cards(const char *cards_text, kira_alsa_card_t *out,
                          size_t max_cards) {
    if (cards_text == NULL) {
        return -1;
    }
    if (max_cards > 0U && out == NULL) {
        return -1;
    }

    size_t count = 0U;
    bool expecting_desc = false;
    const char *p = cards_text;

    while (*p != '\0') {
        const char *line_start = p;
        while (*p != '\0' && *p != '\n' && *p != '\r') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\r') {
            p++;
        }
        if (*p == '\n') {
            p++;
        }

        /* Skip empty or whitespace-only lines */
        size_t first_nonspace = 0U;
        while (first_nonspace < line_len &&
               isspace((unsigned char)line_start[first_nonspace])) {
            first_nonspace++;
        }
        if (first_nonspace == line_len) {
            expecting_desc = false;
            continue;
        }

        /* Try parsing as a card header line first */
        kira_alsa_card_t parsed;
        if (kira_alsa_parse_header_line(line_start, line_len, &parsed)) {
            if (count < max_cards) {
                out[count] = parsed;
                count++;
                expecting_desc = true;
            } else {
                expecting_desc = false;
            }
            continue;
        }

        /* Otherwise, if we just parsed a header line, this is the long description */
        if (expecting_desc && count > 0U) {
            kira_alsa_copy_trimmed(out[count - 1U].long_name,
                                   sizeof(out[count - 1U].long_name),
                                   line_start, line_len);
            expecting_desc = false;
        }
    }

    return (int)count;
}

int kira_alsa_scan_cards_file(const char *path, kira_alsa_card_t *out,
                              size_t max_cards) {
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    if (max_cards > 0U && out == NULL) {
        return -1;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return 0;
    }

    size_t cap = 4096U;
    size_t len = 0U;
    char *buf = (char *)malloc(cap);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }

    for (;;) {
        if (len + 1024U >= cap) {
            if (cap >= 1024U * 1024U) {
                break; /* Guard against unexpectedly huge proc files */
            }
            size_t new_cap = cap * 2U;
            char *next = (char *)realloc(buf, new_cap);
            if (next == NULL) {
                free(buf);
                fclose(fp);
                return -1;
            }
            buf = next;
            cap = new_cap;
        }
        size_t n = fread(buf + len, 1U, cap - len - 1U, fp);
        len += n;
        if (n == 0U) {
            break;
        }
    }
    fclose(fp);
    buf[len] = '\0';

    int res = kira_alsa_parse_cards(buf, out, max_cards);
    free(buf);
    return res;
}

int kira_alsa_scan_host_cards(kira_alsa_card_t *out, size_t max_cards) {
    return kira_alsa_scan_cards_file(KIRA_ALSA_PROC_CARDS_PATH, out, max_cards);
}

const kira_alsa_card_t *kira_alsa_find_card_by_id(const kira_alsa_card_t *cards,
                                                  size_t count, const char *id) {
    if (cards == NULL || id == NULL || id[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < count; ++i) {
        if (strcmp(cards[i].id, id) == 0) {
            return &cards[i];
        }
    }
    return NULL;
}

int kira_alsa_format_device_name(int card_index, int device_index, bool plughw,
                                 char *buf, size_t buf_size) {
    if (card_index < 0 || device_index < 0 || buf == NULL || buf_size == 0U) {
        return -1;
    }
    int n = snprintf(buf, buf_size, "%s:%d,%d",
                     plughw ? "plughw" : "hw", card_index, device_index);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

size_t kira_alsa_format_sample_bytes(kira_alsa_pcm_format_t fmt) {
    switch (fmt) {
    case KIRA_ALSA_FMT_S16_LE:
        return 2U;
    case KIRA_ALSA_FMT_S24_3LE:
        return 3U;
    case KIRA_ALSA_FMT_S32_LE:
    case KIRA_ALSA_FMT_FLOAT_LE:
        return 4U;
    default:
        return 0U;
    }
}

uint32_t kira_alsa_format_sample_bits(kira_alsa_pcm_format_t fmt) {
    switch (fmt) {
    case KIRA_ALSA_FMT_S16_LE:
        return 16U;
    case KIRA_ALSA_FMT_S24_3LE:
        return 24U;
    case KIRA_ALSA_FMT_S32_LE:
    case KIRA_ALSA_FMT_FLOAT_LE:
        return 32U;
    default:
        return 0U;
    }
}

const char *kira_alsa_format_name(kira_alsa_pcm_format_t fmt) {
    switch (fmt) {
    case KIRA_ALSA_FMT_S16_LE:
        return "S16_LE";
    case KIRA_ALSA_FMT_S24_3LE:
        return "S24_3LE";
    case KIRA_ALSA_FMT_S32_LE:
        return "S32_LE";
    case KIRA_ALSA_FMT_FLOAT_LE:
        return "FLOAT_LE";
    default:
        return "UNKNOWN";
    }
}

bool kira_alsa_rate_supported(uint32_t sample_rate) {
    return sample_rate == 44100U || sample_rate == 48000U ||
           sample_rate == 96000U || sample_rate == 192000U;
}

int kira_alsa_negotiate_hw(const kira_alsa_hw_request_t *req,
                           kira_alsa_hw_params_t *out) {
    if (req == NULL || out == NULL) {
        return -1;
    }
    if (!kira_alsa_rate_supported(req->sample_rate)) {
        return -1;
    }
    if (req->channels < KIRA_ALSA_MIN_CHANNELS ||
        req->channels > KIRA_ALSA_MAX_CHANNELS) {
        return -1;
    }

    size_t sample_bytes = kira_alsa_format_sample_bytes(req->format);
    uint32_t sample_bits = kira_alsa_format_sample_bits(req->format);
    if (sample_bytes == 0U || sample_bits == 0U) {
        return -1;
    }
    if (req->target_latency_us == 0U) {
        return -1;
    }

    uint32_t periods = req->periods_per_buffer;
    if (periods == 0U) {
        periods = KIRA_ALSA_DEFAULT_PERIODS;
    }
    if (periods < KIRA_ALSA_MIN_PERIODS || periods > KIRA_ALSA_MAX_PERIODS ||
        !kira_alsa_is_power_of_two_u32(periods)) {
        return -1;
    }

    /* Compute ideal total buffer frames and period frames from target_latency_us */
    uint64_t ideal_buffer_frames =
        ((uint64_t)req->sample_rate * (uint64_t)req->target_latency_us + 500000ULL) /
        1000000ULL;
    uint64_t ideal_period_frames =
        (ideal_buffer_frames + (uint64_t)(periods / 2U)) / (uint64_t)periods;

    uint32_t max_period_for_buf = KIRA_ALSA_MAX_BUFFER_FRAMES / periods;
    if (max_period_for_buf > KIRA_ALSA_MAX_PERIOD_FRAMES) {
        max_period_for_buf = KIRA_ALSA_MAX_PERIOD_FRAMES;
    }
    uint32_t min_period_for_buf = KIRA_ALSA_MIN_BUFFER_FRAMES / periods;
    if (min_period_for_buf < KIRA_ALSA_MIN_PERIOD_FRAMES) {
        min_period_for_buf = KIRA_ALSA_MIN_PERIOD_FRAMES;
    }

    uint32_t period_frames = kira_alsa_nearest_pow2_clamped(
        ideal_period_frames, min_period_for_buf, max_period_for_buf);
    uint32_t buffer_frames = period_frames * periods;

    uint32_t bytes_per_frame = req->channels * (uint32_t)sample_bytes;
    uint64_t bytes_per_sec = (uint64_t)req->sample_rate * (uint64_t)bytes_per_frame;
    uint32_t period_bytes = period_frames * bytes_per_frame;
    uint32_t buffer_bytes = buffer_frames * bytes_per_frame;

    uint32_t period_latency_us = (uint32_t)(
        ((uint64_t)period_frames * 1000000ULL + (uint64_t)(req->sample_rate / 2U)) /
        (uint64_t)req->sample_rate);
    uint32_t buffer_latency_us = (uint32_t)(
        ((uint64_t)buffer_frames * 1000000ULL + (uint64_t)(req->sample_rate / 2U)) /
        (uint64_t)req->sample_rate);

    memset(out, 0, sizeof(*out));
    out->sample_rate       = req->sample_rate;
    out->channels          = req->channels;
    out->format            = req->format;
    out->sample_bytes      = (uint32_t)sample_bytes;
    out->sample_bits       = sample_bits;
    out->bytes_per_frame   = bytes_per_frame;
    out->bytes_per_sec     = bytes_per_sec;
    out->period_frames     = period_frames;
    out->periods           = periods;
    out->buffer_frames     = buffer_frames;
    out->period_bytes      = period_bytes;
    out->buffer_bytes      = buffer_bytes;
    out->period_latency_us = period_latency_us;
    out->buffer_latency_us = buffer_latency_us;
    return 0;
}
