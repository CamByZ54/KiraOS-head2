#include "kira_alsa.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static bool is_pow2(uint32_t v) {
    return v != 0U && (v & (v - 1U)) == 0U;
}

static void test_parse_standard_proc_cards(void) {
    const char *sample =
        " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n"
        "                      HDA Intel PCH at 0xdf340000 irq 130\n"
        " 1 [NVidia         ]: HDA-Intel - HDA NVidia\n"
        "                      HDA NVidia at 0xde080000 irq 17\n"
        " 3 [Scarlett2i2    ]: USB-Audio - Scarlett 2i2 USB\n"
        "                      Focusrite Scarlett 2i2 USB at usb-0000:00:14.0-2, high speed\n";

    kira_alsa_card_t cards[8];
    int n = kira_alsa_parse_cards(sample, cards, 8U);
    assert(n == 3);

    assert(cards[0].index == 0);
    assert(strcmp(cards[0].id, "PCH") == 0);
    assert(strcmp(cards[0].driver, "HDA-Intel") == 0);
    assert(strcmp(cards[0].name, "HDA Intel PCH") == 0);
    assert(strcmp(cards[0].long_name, "HDA Intel PCH at 0xdf340000 irq 130") == 0);

    assert(cards[1].index == 1);
    assert(strcmp(cards[1].id, "NVidia") == 0);
    assert(strcmp(cards[1].driver, "HDA-Intel") == 0);
    assert(strcmp(cards[1].name, "HDA NVidia") == 0);
    assert(strcmp(cards[1].long_name, "HDA NVidia at 0xde080000 irq 17") == 0);

    assert(cards[2].index == 3);
    assert(strcmp(cards[2].id, "Scarlett2i2") == 0);
    assert(strcmp(cards[2].driver, "USB-Audio") == 0);
    assert(strcmp(cards[2].name, "Scarlett 2i2 USB") == 0);
    assert(strcmp(cards[2].long_name,
                  "Focusrite Scarlett 2i2 USB at usb-0000:00:14.0-2, high speed") == 0);

    /* Lookup by ID and ALSA device formatting */
    const kira_alsa_card_t *found = kira_alsa_find_card_by_id(cards, (size_t)n, "Scarlett2i2");
    assert(found != NULL && found->index == 3);
    assert(kira_alsa_find_card_by_id(cards, (size_t)n, "Missing") == NULL);

    char dev[32];
    assert(kira_alsa_format_device_name(found->index, 0, false, dev, sizeof(dev)) > 0);
    assert(strcmp(dev, "hw:3,0") == 0);
    assert(kira_alsa_format_device_name(found->index, 2, true, dev, sizeof(dev)) > 0);
    assert(strcmp(dev, "plughw:3,2") == 0);
    assert(kira_alsa_format_device_name(-1, 0, false, dev, sizeof(dev)) == -1);
}

static void test_parse_edge_cases_and_file_scan(void) {
    kira_alsa_card_t cards[4];

    /* Empty / no soundcards */
    assert(kira_alsa_parse_cards("--- no soundcards ---\n", cards, 4U) == 0);
    assert(kira_alsa_parse_cards("", cards, 4U) == 0);
    assert(kira_alsa_parse_cards(NULL, cards, 4U) == -1);
    assert(kira_alsa_parse_cards(" 0 [PCH]: HDA - Test\n", NULL, 1U) == -1);

    /* CRLF, max_cards cap, and missing description line fallback */
    const char *crlf_sample =
        " 0 [Loopback       ]: Loopback - Loopback\r\n"
        " 1 [Dummy          ]: Dummy - Dummy 1\r\n"
        "                      Dummy 1\r\n";
    int n = kira_alsa_parse_cards(crlf_sample, cards, 1U);
    assert(n == 1);
    assert(cards[0].index == 0);
    assert(strcmp(cards[0].id, "Loopback") == 0);
    assert(strcmp(cards[0].long_name, "Loopback") == 0);

    /* File-based scanner via temporary file */
    const char *tmp_path = "/tmp/kira_alsa_test_cards.txt";
    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != NULL);
    fputs(" 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n"
          "                      HDA Intel PCH at 0xdf340000 irq 130\n", fp);
    fclose(fp);

    int fn = kira_alsa_scan_cards_file(tmp_path, cards, 4U);
    assert(fn == 1);
    assert(strcmp(cards[0].id, "PCH") == 0);
    remove(tmp_path);

    /* Host scan must never crash even if /proc/asound/cards is absent */
    int host_n = kira_alsa_scan_host_cards(cards, 4U);
    assert(host_n >= 0);
}

static void test_negotiate_hw_matrix(void) {
    const uint32_t rates[] = {44100U, 48000U, 96000U, 192000U};
    const kira_alsa_pcm_format_t fmts[] = {
        KIRA_ALSA_FMT_S16_LE,
        KIRA_ALSA_FMT_S24_3LE,
        KIRA_ALSA_FMT_S32_LE,
        KIRA_ALSA_FMT_FLOAT_LE
    };
    const uint32_t expected_bytes[] = {2U, 3U, 4U, 4U};
    const uint32_t expected_bits[]  = {16U, 24U, 32U, 32U};
    const char *expected_names[]    = {"S16_LE", "S24_3LE", "S32_LE", "FLOAT_LE"};

    for (size_t f = 0U; f < 4U; ++f) {
        assert(kira_alsa_format_sample_bytes(fmts[f]) == expected_bytes[f]);
        assert(kira_alsa_format_sample_bits(fmts[f]) == expected_bits[f]);
        assert(strcmp(kira_alsa_format_name(fmts[f]), expected_names[f]) == 0);
    }

    /* Sweep all valid rates, formats, and channel counts 1..8 */
    for (size_t r = 0U; r < 4U; ++r) {
        assert(kira_alsa_rate_supported(rates[r]));
        for (size_t f = 0U; f < 4U; ++f) {
            for (uint32_t ch = 1U; ch <= 8U; ++ch) {
                kira_alsa_hw_request_t req = {
                    .sample_rate        = rates[r],
                    .channels           = ch,
                    .format             = fmts[f],
                    .target_latency_us  = 20000U, /* 20 ms */
                    .periods_per_buffer = 0U      /* default 4 */
                };
                kira_alsa_hw_params_t hw;
                assert(kira_alsa_negotiate_hw(&req, &hw) == 0);

                assert(hw.sample_rate == rates[r]);
                assert(hw.channels == ch);
                assert(hw.format == fmts[f]);
                assert(hw.sample_bytes == expected_bytes[f]);
                assert(hw.sample_bits == expected_bits[f]);
                assert(hw.bytes_per_frame == ch * expected_bytes[f]);
                assert(hw.bytes_per_sec == (uint64_t)rates[r] * (uint64_t)hw.bytes_per_frame);
                assert(is_pow2(hw.period_frames));
                assert(is_pow2(hw.periods));
                assert(is_pow2(hw.buffer_frames));
                assert(hw.periods == KIRA_ALSA_DEFAULT_PERIODS);
                assert(hw.buffer_frames == hw.period_frames * hw.periods);
                assert(hw.period_bytes == hw.period_frames * hw.bytes_per_frame);
                assert(hw.buffer_bytes == hw.buffer_frames * hw.bytes_per_frame);
                assert(hw.period_latency_us > 0U);
                assert(hw.buffer_latency_us >= hw.period_latency_us);
            }
        }
    }
}

static void test_negotiate_exact_calculations_and_bounds(void) {
    /* 48 kHz, stereo, S24_3LE (6 bytes/frame), 20ms target, 4 periods:
     * ideal buffer = 960 frames, ideal period = 240 -> nearest pow2 = 256, buffer = 1024
     */
    kira_alsa_hw_request_t req = {
        .sample_rate        = 48000U,
        .channels           = 2U,
        .format             = KIRA_ALSA_FMT_S24_3LE,
        .target_latency_us  = 20000U,
        .periods_per_buffer = 4U
    };
    kira_alsa_hw_params_t hw;
    assert(kira_alsa_negotiate_hw(&req, &hw) == 0);
    assert(hw.bytes_per_frame == 6U);
    assert(hw.bytes_per_sec == 288000ULL);
    assert(hw.period_frames == 256U);
    assert(hw.buffer_frames == 1024U);
    assert(hw.period_bytes == 1536U);
    assert(hw.buffer_bytes == 6144U);
    assert(hw.period_latency_us == 5333U);
    assert(hw.buffer_latency_us == 21333U);

    /* 192 kHz, 8-ch, FLOAT_LE (32 bytes/frame), 2 periods, ultra-low latency clamp */
    req.sample_rate        = 192000U;
    req.channels           = 8U;
    req.format             = KIRA_ALSA_FMT_FLOAT_LE;
    req.target_latency_us  = 100U;
    req.periods_per_buffer = 2U;
    assert(kira_alsa_negotiate_hw(&req, &hw) == 0);
    assert(hw.bytes_per_frame == 32U);
    assert(hw.bytes_per_sec == 6144000ULL);
    assert(hw.period_frames == KIRA_ALSA_MIN_PERIOD_FRAMES);
    assert(hw.buffer_frames == KIRA_ALSA_MIN_BUFFER_FRAMES);
    assert(hw.period_latency_us == 167U);
    assert(hw.buffer_latency_us == 333U);

    /* Huge latency clamp */
    req.sample_rate        = 44100U;
    req.channels           = 2U;
    req.format             = KIRA_ALSA_FMT_S16_LE;
    req.target_latency_us  = 5000000U;
    req.periods_per_buffer = 4U;
    assert(kira_alsa_negotiate_hw(&req, &hw) == 0);
    assert(hw.period_frames == KIRA_ALSA_MAX_PERIOD_FRAMES);
    assert(hw.buffer_frames == KIRA_ALSA_MAX_BUFFER_FRAMES);
    assert(hw.bytes_per_frame == 4U);
    assert(hw.bytes_per_sec == 176400ULL);

    /* Invalid requests must be rejected */
    assert(kira_alsa_negotiate_hw(NULL, &hw) == -1);
    assert(kira_alsa_negotiate_hw(&req, NULL) == -1);

    kira_alsa_hw_request_t bad = req;
    bad.sample_rate = 22050U;
    assert(kira_alsa_negotiate_hw(&bad, &hw) == -1);

    bad = req;
    bad.channels = 0U;
    assert(kira_alsa_negotiate_hw(&bad, &hw) == -1);
    bad.channels = 9U;
    assert(kira_alsa_negotiate_hw(&bad, &hw) == -1);

    bad = req;
    bad.format = (kira_alsa_pcm_format_t)99;
    assert(kira_alsa_negotiate_hw(&bad, &hw) == -1);

    bad = req;
    bad.target_latency_us = 0U;
    assert(kira_alsa_negotiate_hw(&bad, &hw) == -1);

    bad = req;
    bad.periods_per_buffer = 3U; /* not power of two */
    assert(kira_alsa_negotiate_hw(&bad, &hw) == -1);
}

int main(void) {
    test_parse_standard_proc_cards();
    test_parse_edge_cases_and_file_scan();
    test_negotiate_hw_matrix();
    test_negotiate_exact_calculations_and_bounds();

    printf("PASS: test_alsa (cards parser, host scanner, PCM hw negotiator, 128-case format/rate/ch matrix)\n");
    return 0;
}
