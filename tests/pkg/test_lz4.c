#include "kira_lz4.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v0.9.0 Clean-Room LZ4 Block Compressor & Decompressor Test Suite
 * Pure C11, standalone verification of round-trip lossless integrity,
 * overlapping matches, edge cases, incompressible data, corrupt streams,
 * and decompression-bomb hardening.
 */

static int g_checks_run = 0;
static int g_checks_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        ++g_checks_run;                                                       \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            ++g_checks_failed;                                                \
            return 0;                                                         \
        }                                                                     \
    } while (0)

/* Deterministic xorshift64* PRNG for reproducible incompressible/binary data */
static uint64_t prng_next(uint64_t *state)
{
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

static int verify_roundtrip(const uint8_t *src, size_t src_len,
                            int expect_shrink, const char *label)
{
    size_t bound = kira_lz4_compress_bound(src_len);
    size_t comp_cap = (bound > 0U) ? bound : 1U;
    size_t dec_cap = (src_len > 0U) ? src_len : 1U;

    /* Surround buffers with canary guards to catch any out-of-bounds write */
    const size_t guard = 16U;
    uint8_t *comp_raw = (uint8_t *)malloc(comp_cap + 2U * guard);
    uint8_t *dec_raw = (uint8_t *)malloc(dec_cap + 2U * guard);
    CHECK(comp_raw != NULL && dec_raw != NULL, "allocate round-trip buffers");

    memset(comp_raw, 0xCC, comp_cap + 2U * guard);
    memset(dec_raw, 0xDD, dec_cap + 2U * guard);

    uint8_t *comp = comp_raw + guard;
    uint8_t *dec = dec_raw + guard;

    size_t comp_len = 0U;
    int rc = kira_lz4_compress(src, src_len, comp, bound, &comp_len);
    if (rc != KIRA_LZ4_OK) {
        fprintf(stderr, "  compress failed (%d) on %s\n", rc, label);
    }
    CHECK(rc == KIRA_LZ4_OK, "kira_lz4_compress returned KIRA_LZ4_OK");
    CHECK(comp_len <= bound, "compressed size within compress_bound");

    if (expect_shrink) {
        CHECK(comp_len < src_len, "compressible input actually shrank");
    }

    size_t dec_len = 0U;
    rc = kira_lz4_decompress(comp, comp_len, dec, src_len, &dec_len);
    if (rc != KIRA_LZ4_OK) {
        fprintf(stderr, "  decompress failed (%d) on %s\n", rc, label);
    }
    CHECK(rc == KIRA_LZ4_OK, "kira_lz4_decompress returned KIRA_LZ4_OK");
    CHECK(dec_len == src_len, "decompressed length matches original");
    if (src_len > 0U) {
        CHECK(memcmp(src, dec, src_len) == 0, "round-trip bytes match 100%");
    }

    /* Verify canary guards untouched */
    for (size_t i = 0U; i < guard; ++i) {
        CHECK(comp_raw[i] == 0xCCU, "comp leading canary intact");
        CHECK(comp_raw[guard + comp_cap + i] == 0xCCU,
              "comp trailing canary intact");
        CHECK(dec_raw[i] == 0xDDU, "dec leading canary intact");
        CHECK(dec_raw[guard + dec_cap + i] == 0xDDU,
              "dec trailing canary intact");
    }

    free(comp_raw);
    free(dec_raw);
    return 1;
}

static int test_compress_bound_and_args(void)
{
    CHECK(kira_lz4_compress_bound(0U) == 0U, "bound(0) == 0");
    CHECK(kira_lz4_compress_bound(1U) == 17U, "bound(1) == 17");
    CHECK(kira_lz4_compress_bound(255U) == 272U, "bound(255) == 272");
    CHECK(kira_lz4_compress_bound(KIRA_LZ4_MAX_INPUT_SIZE) >
          KIRA_LZ4_MAX_INPUT_SIZE, "bound(MAX_INPUT_SIZE) > MAX");
    CHECK(kira_lz4_compress_bound((size_t)KIRA_LZ4_MAX_INPUT_SIZE + 1U) == 0U,
          "bound(>MAX) == 0");

    uint8_t buf[32] = { 0 };
    size_t out_len = 99U;

    /* NULL out_len */
    CHECK(kira_lz4_compress(buf, 10U, buf, 32U, NULL) == KIRA_LZ4_ERR_ARGS,
          "compress rejects NULL out_len");
    CHECK(kira_lz4_decompress(buf, 10U, buf, 32U, NULL) == KIRA_LZ4_ERR_ARGS,
          "decompress rejects NULL out_len");

    /* NULL src/dst with non-zero length */
    CHECK(kira_lz4_compress(NULL, 4U, buf, 32U, &out_len) == KIRA_LZ4_ERR_ARGS,
          "compress rejects NULL src with src_len > 0");
    CHECK(kira_lz4_compress(buf, 4U, NULL, 32U, &out_len) == KIRA_LZ4_ERR_ARGS,
          "compress rejects NULL dst with src_len > 0");
    CHECK(kira_lz4_decompress(NULL, 4U, buf, 32U, &out_len) == KIRA_LZ4_ERR_ARGS,
          "decompress rejects NULL src with src_len > 0");
    CHECK(kira_lz4_decompress(buf, 4U, NULL, 32U, &out_len) == KIRA_LZ4_ERR_ARGS,
          "decompress rejects NULL dst with src_len > 0");

    /* Empty input with NULL buffers is valid */
    out_len = 123U;
    CHECK(kira_lz4_compress(NULL, 0U, NULL, 0U, &out_len) == KIRA_LZ4_OK &&
          out_len == 0U, "compress handles 0-length NULL cleanly");
    out_len = 123U;
    CHECK(kira_lz4_decompress(NULL, 0U, NULL, 0U, &out_len) == KIRA_LZ4_OK &&
          out_len == 0U, "decompress handles 0-length NULL cleanly");

    /* Overflow input size */
    CHECK(kira_lz4_compress(buf, (size_t)KIRA_LZ4_MAX_INPUT_SIZE + 1U,
                            buf, 32U, &out_len) == KIRA_LZ4_ERR_OVERFLOW,
          "compress rejects src_len > KIRA_LZ4_MAX_INPUT_SIZE");

    return 1;
}

static int test_empty_and_short_inputs(void)
{
    CHECK(verify_roundtrip(NULL, 0U, 0, "empty"), "empty round-trip");

    uint8_t data[32];
    for (size_t i = 0U; i < sizeof(data); ++i) {
        data[i] = (uint8_t)('A' + (i % 26U));
    }

    for (size_t len = 1U; len <= sizeof(data); ++len) {
        CHECK(verify_roundtrip(data, len, 0, "short"),
              "short input round-trip");
    }

    /* Repeated byte at exact boundary lengths around MFLIMIT=12 and 15 */
    uint8_t same[32];
    memset(same, 'Z', sizeof(same));
    for (size_t len = 1U; len <= sizeof(same); ++len) {
        CHECK(verify_roundtrip(same, len, len >= 18U, "short-same"),
              "short repeated round-trip");
    }

    return 1;
}

static int test_repetitive_and_overlapping_matches(void)
{
    /* 64 KiB of zeros (RLE offset = 1) */
    const size_t n64 = 65536U;
    uint8_t *buf = (uint8_t *)malloc(n64);
    CHECK(buf != NULL, "alloc 64 KiB");

    memset(buf, 0x00, n64);
    CHECK(verify_roundtrip(buf, n64, 1, "64KiB zeros"), "64KiB zeros");

    /* Check high compression ratio on 64 KiB zeros */
    size_t bound = kira_lz4_compress_bound(n64);
    uint8_t *comp = (uint8_t *)malloc(bound);
    CHECK(comp != NULL, "alloc comp");
    size_t comp_len = 0U;
    CHECK(kira_lz4_compress(buf, n64, comp, bound, &comp_len) == KIRA_LZ4_OK,
          "compress 64KiB zeros");
    CHECK(comp_len < 512U, "64KiB zeros compresses to < 512 bytes");
    free(comp);

    /* Overlapping periods 1, 2, 3, 5, 7, 13, 17 */
    static const size_t periods[] = { 1U, 2U, 3U, 5U, 7U, 13U, 17U };
    for (size_t p = 0U; p < sizeof(periods) / sizeof(periods[0]); ++p) {
        size_t period = periods[p];
        for (size_t i = 0U; i < 4096U; ++i) {
            buf[i] = (uint8_t)(0x21U + (i % period));
        }
        CHECK(verify_roundtrip(buf, 4096U, 1, "periodic overlap"),
              "periodic overlap round-trip");
    }

    free(buf);

    /* Hand-crafted LZ4 blocks directly exercising decoder overlapping matches */
    {
        /* 1 literal 'X', match offset=1, match_len=4+15+255+26 = 300,
         * followed by final 5 literals "END!!" -> total 306 bytes. */
        const uint8_t stream[] = {
            0x1FU, 'X', 0x01U, 0x00U, 0xFFU, 26U,
            0x50U, 'E', 'N', 'D', '!', '!'
        };
        uint8_t out[306];
        size_t out_len = 0U;
        CHECK(kira_lz4_decompress(stream, sizeof(stream), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_OK,
              "hand-crafted RLE offset=1 decompresses");
        CHECK(out_len == 306U, "hand-crafted RLE length == 306");
        for (size_t i = 0U; i < 301U; ++i) {
            CHECK(out[i] == 'X', "hand-crafted RLE byte == 'X'");
        }
        CHECK(memcmp(out + 301U, "END!!", 5U) == 0, "hand-crafted trailing lits");
    }

    {
        /* 3 literals "ABC", match offset=3, match_len=4+11=15 ("ABCABCABCABCABC"),
         * final 0 literals (token 0x00) -> 18 bytes total. */
        const uint8_t stream[] = {
            0x3BU, 'A', 'B', 'C', 0x03U, 0x00U,
            0x00U
        };
        uint8_t out[18];
        size_t out_len = 0U;
        CHECK(kira_lz4_decompress(stream, sizeof(stream), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_OK,
              "hand-crafted period-3 overlap decompresses");
        CHECK(out_len == 18U, "hand-crafted period-3 length == 18");
        CHECK(memcmp(out, "ABCABCABCABCABCABC", 18U) == 0,
              "hand-crafted period-3 output matches");
    }

    return 1;
}

static int test_text_and_binary_and_incompressible(void)
{
    /* 1. Structured text / log payload (~32 KiB) */
    const char *sample_lines[] = {
        "[2026-12-06 18:00:01] kira-compositor: frame=1024 vsync=60Hz mode=1920x1080\n",
        "[2026-12-06 18:00:02] kira-vfs: mount /sys/kira/snap rw compress=lz4 ok\n",
        "[2026-12-06 18:00:03] kira-ipc: channel=wayland-0 peers=4 latency_us=42\n",
        "[2026-12-06 18:00:04] kira-vault: keyslot=0 status=sealed cipher=chacha20\n"
    };
    const size_t text_cap = 32768U;
    uint8_t *text_buf = (uint8_t *)malloc(text_cap);
    CHECK(text_buf != NULL, "alloc text_buf");

    size_t text_len = 0U;
    for (size_t i = 0U; text_len + 128U < text_cap; ++i) {
        const char *line = sample_lines[i % 4U];
        size_t l = strlen(line);
        memcpy(text_buf + text_len, line, l);
        text_len += l;
    }
    CHECK(verify_roundtrip(text_buf, text_len, 1, "structured text"),
          "structured text round-trip");
    free(text_buf);

    /* 2. Incompressible pseudo-random binary (64 KiB) */
    const size_t rand_len = 65536U;
    uint8_t *rand_buf = (uint8_t *)malloc(rand_len);
    CHECK(rand_buf != NULL, "alloc rand_buf");

    uint64_t seed = 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0U; i < rand_len; ++i) {
        rand_buf[i] = (uint8_t)(prng_next(&seed) >> 56);
    }
    CHECK(verify_roundtrip(rand_buf, rand_len, 0, "incompressible PRNG"),
          "incompressible PRNG round-trip");

    /* 3. Mixed binary: alternating incompressible, repetitive, and far-offset matches
     *    including exact 65535-byte back-reference distance */
    const size_t mixed_len = 131072U;
    uint8_t *mixed = (uint8_t *)malloc(mixed_len);
    CHECK(mixed != NULL, "alloc mixed");

    for (size_t i = 0U; i < mixed_len; ++i) {
        mixed[i] = (uint8_t)(prng_next(&seed) >> 56);
    }
    /* Inject a 64-byte marker at offset 100 and repeat at 100 + 65535 (max valid)
     * and 100 + 65536 (just beyond max valid offset) */
    uint8_t marker[64];
    for (size_t i = 0U; i < sizeof(marker); ++i) {
        marker[i] = (uint8_t)(0xA0U ^ (i * 7U));
    }
    memcpy(mixed + 100U, marker, sizeof(marker));
    memcpy(mixed + 100U + 65535U, marker, sizeof(marker));
    memcpy(mixed + 100U + 65536U + 200U, marker, sizeof(marker));
    /* Inject a long literal run (> 600 bytes) followed by a long match (> 1000 bytes) */
    memset(mixed + 80000U, 0x5AU, 1500U);

    CHECK(verify_roundtrip(mixed, mixed_len, 0, "mixed 128KiB binary"),
          "mixed 128KiB binary round-trip");

    free(rand_buf);
    free(mixed);
    return 1;
}

static int test_dst_too_small(void)
{
    uint8_t src[1024];
    for (size_t i = 0U; i < sizeof(src); ++i) {
        src[i] = (uint8_t)(i & 0xFFU);
    }

    size_t bound = kira_lz4_compress_bound(sizeof(src));
    uint8_t *comp = (uint8_t *)malloc(bound);
    CHECK(comp != NULL, "alloc comp");

    size_t comp_len = 0U;
    CHECK(kira_lz4_compress(src, sizeof(src), comp, bound, &comp_len) ==
          KIRA_LZ4_OK, "compress baseline");
    CHECK(comp_len > 1U, "comp_len > 1");

    /* Exact fit succeeds; 1 byte short fails */
    uint8_t *tight = (uint8_t *)malloc(comp_len);
    CHECK(tight != NULL, "alloc tight");
    size_t tmp_len = 0U;
    CHECK(kira_lz4_compress(src, sizeof(src), tight, comp_len - 1U,
                            &tmp_len) == KIRA_LZ4_ERR_DST_TOO_SMALL,
          "compress fails when dst_cap == comp_len - 1");
    CHECK(kira_lz4_compress(src, sizeof(src), tight, 0U, &tmp_len) ==
          KIRA_LZ4_ERR_DST_TOO_SMALL,
          "compress fails when dst_cap == 0");
    CHECK(kira_lz4_compress(src, sizeof(src), tight, comp_len, &tmp_len) ==
          KIRA_LZ4_OK && tmp_len == comp_len,
          "compress succeeds on exact dst_cap");

    /* Decompression dst_cap too small */
    uint8_t dec[1024];
    CHECK(kira_lz4_decompress(comp, comp_len, dec, sizeof(src) - 1U,
                              &tmp_len) == KIRA_LZ4_ERR_DST_TOO_SMALL,
          "decompress fails when dst_cap == src_len - 1");
    CHECK(kira_lz4_decompress(comp, comp_len, dec, 0U, &tmp_len) ==
          KIRA_LZ4_ERR_DST_TOO_SMALL,
          "decompress fails when dst_cap == 0");
    CHECK(kira_lz4_decompress(comp, comp_len, dec, sizeof(src), &tmp_len) ==
          KIRA_LZ4_OK && tmp_len == sizeof(src) &&
          memcmp(src, dec, sizeof(src)) == 0,
          "decompress succeeds on exact dst_cap");

    free(tight);
    free(comp);
    return 1;
}

static int test_corrupted_stream_rejection(void)
{
    uint8_t out[1024];
    size_t out_len = 0U;

    /* 1. Truncated literal length extension */
    {
        const uint8_t bad1[] = { 0xF0U };
        const uint8_t bad2[] = { 0xF0U, 0xFFU };
        CHECK(kira_lz4_decompress(bad1, sizeof(bad1), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject truncated lit_len ext (1 byte)");
        CHECK(kira_lz4_decompress(bad2, sizeof(bad2), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject truncated lit_len ext (0xFF)");
    }

    /* 2. Literal length exceeds remaining input */
    {
        const uint8_t bad[] = { 0x50U, 'a', 'b' };
        CHECK(kira_lz4_decompress(bad, sizeof(bad), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject lit_len > remaining input");
    }

    /* 3. Non-zero match nibble on final literal-only sequence */
    {
        const uint8_t bad[] = { 0x11U, 'a' };
        CHECK(kira_lz4_decompress(bad, sizeof(bad), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject non-zero match nibble at EOF");
    }

    /* 4. Truncated 1-byte offset */
    {
        const uint8_t bad[] = { 0x10U, 'a', 0x01U };
        CHECK(kira_lz4_decompress(bad, sizeof(bad), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject truncated 1-byte offset");
    }

    /* 5. Zero offset */
    {
        const uint8_t bad[] = { 0x10U, 'a', 0x00U, 0x00U, 0x00U };
        CHECK(kira_lz4_decompress(bad, sizeof(bad), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject zero offset");
    }

    /* 6. Offset pointing before start of output buffer */
    {
        const uint8_t bad[] = { 0x10U, 'a', 0x02U, 0x00U, 0x00U };
        CHECK(kira_lz4_decompress(bad, sizeof(bad), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject out-of-bounds offset");
    }

    /* 7. Truncated match length extension */
    {
        const uint8_t bad1[] = { 0x1FU, 'a', 0x01U, 0x00U };
        const uint8_t bad2[] = { 0x1FU, 'a', 0x01U, 0x00U, 0xFFU };
        CHECK(kira_lz4_decompress(bad1, sizeof(bad1), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject truncated match_len ext (EOF)");
        CHECK(kira_lz4_decompress(bad2, sizeof(bad2), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject truncated match_len ext (0xFF)");
    }

    /* 8. Stream ending immediately after a match (missing final literals) */
    {
        const uint8_t bad[] = { 0x10U, 'a', 0x01U, 0x00U };
        CHECK(kira_lz4_decompress(bad, sizeof(bad), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_CORRUPT,
              "reject stream ending after match without trailing literals");
    }

    /* 9. Match length claiming more bytes than dst_cap */
    {
        const uint8_t bad[] = {
            0x1FU, 'a', 0x01U, 0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U,
            0x00U
        };
        CHECK(kira_lz4_decompress(bad, sizeof(bad), out, sizeof(out),
                                  &out_len) == KIRA_LZ4_ERR_DST_TOO_SMALL,
              "reject match expanding beyond dst_cap");
    }

    /* 10. Systematic prefix truncation on a real multi-sequence compressed stream */
    {
        const char *msg =
            "KiraOS LZ4 integrity test! KiraOS LZ4 integrity test! "
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF "
            "KiraOS LZ4 integrity test! END_MARKER";
        size_t msg_len = strlen(msg);
        uint8_t comp[512];
        size_t comp_len = 0U;
        CHECK(kira_lz4_compress((const uint8_t *)msg, msg_len,
                                comp, sizeof(comp), &comp_len) == KIRA_LZ4_OK,
              "compress multi-sequence message");

        /* Truncated final 1..4 bytes must always fail as corrupt */
        for (size_t cut = 1U; cut <= 4U && cut < comp_len; ++cut) {
            int rc = kira_lz4_decompress(comp, comp_len - cut,
                                         out, sizeof(out), &out_len);
            CHECK(rc == KIRA_LZ4_ERR_CORRUPT,
                  "truncated trailing bytes rejected as corrupt");
        }

        /* Every prefix must execute safely without crashing or overrunning */
        for (size_t p = 1U; p < comp_len; ++p) {
            int rc = kira_lz4_decompress(comp, p, out, sizeof(out), &out_len);
            CHECK(rc == KIRA_LZ4_OK || rc == KIRA_LZ4_ERR_CORRUPT ||
                  rc == KIRA_LZ4_ERR_DST_TOO_SMALL,
                  "prefix truncation handled safely");
        }
    }

    return 1;
}

static int test_decompression_bomb_protection(void)
{
    /* 1. High-ratio 64 KiB zero-block bomb compressed to < 512 bytes */
    const size_t n64 = 65536U;
    uint8_t *zeros = (uint8_t *)calloc(n64, 1U);
    size_t bound = kira_lz4_compress_bound(n64);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(n64 * 2U);
    CHECK(zeros != NULL && comp != NULL && dec != NULL,
          "alloc bomb test buffers");

    size_t comp_len = 0U;
    CHECK(kira_lz4_compress(zeros, n64, comp, bound, &comp_len) == KIRA_LZ4_OK,
          "compress 64KiB zero bomb");
    CHECK(comp_len < 512U, "zero bomb comp_len < 512");

    size_t out_len = 99U;
    /* Ratio > 128:1 must be rejected by default max_ratio = 100 */
    CHECK(kira_lz4_decompress_bounded(comp, comp_len, dec, n64 * 2U,
                                      0U, KIRA_LZ4_DEFAULT_MAX_RATIO,
                                      &out_len) == KIRA_LZ4_ERR_BOMB,
          "reject 64KiB zero bomb via max_ratio=100");
    CHECK(out_len == 0U, "out_len reset to 0 on bomb error");

    /* Rejected by max_output_bytes even when dst_cap is larger */
    CHECK(kira_lz4_decompress_bounded(comp, comp_len, dec, n64 * 2U,
                                      n64 - 1U, 0U,
                                      &out_len) == KIRA_LZ4_ERR_BOMB,
          "reject 64KiB zero bomb via max_output_bytes = 65535");

    /* Bomb check takes precedence over smaller dst_cap when both exceeded */
    CHECK(kira_lz4_decompress_bounded(comp, comp_len, dec, 1024U,
                                      4096U, 0U,
                                      &out_len) == KIRA_LZ4_ERR_BOMB,
          "bomb limit reported before dst_too_small when both exceeded");

    /* Exact max_output_bytes and generous max_ratio succeeds */
    CHECK(kira_lz4_decompress_bounded(comp, comp_len, dec, n64,
                                      n64, 300U,
                                      &out_len) == KIRA_LZ4_OK,
          "accept 64KiB zeros within exact max_output_bytes & max_ratio=300");
    CHECK(out_len == n64 && memcmp(zeros, dec, n64) == 0,
          "bounded decompression output matches original");

    /* Overflow-safe large max_ratio does not wrap around */
    CHECK(kira_lz4_decompress_bounded(comp, comp_len, dec, n64,
                                      n64, UINT32_MAX,
                                      &out_len) == KIRA_LZ4_OK &&
          out_len == n64,
          "UINT32_MAX max_ratio handled without integer overflow");

    /* 2. Hand-crafted 12-byte stream expanding to 306 bytes (ratio 25.5:1) */
    {
        const uint8_t stream[] = {
            0x1FU, 'X', 0x01U, 0x00U, 0xFFU, 26U,
            0x50U, 'E', 'N', 'D', '!', '!'
        };
        uint8_t out[512];
        /* 12 * 25 = 300 < 306 -> rejected */
        CHECK(kira_lz4_decompress_bounded(stream, sizeof(stream), out, sizeof(out),
                                          0U, 25U, &out_len) == KIRA_LZ4_ERR_BOMB,
              "reject 12->306 stream at max_ratio=25");
        /* 12 * 26 = 312 >= 306 -> accepted */
        CHECK(kira_lz4_decompress_bounded(stream, sizeof(stream), out, sizeof(out),
                                          0U, 26U, &out_len) == KIRA_LZ4_OK &&
              out_len == 306U,
              "accept 12->306 stream at max_ratio=26");
    }

    /* 3. Literal-only stream exceeding max_output_bytes */
    {
        const uint8_t lits[] = {
            0xF0U, 0x01U,
            '0', '1', '2', '3', '4', '5', '6', '7',
            '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'
        };
        uint8_t out[32];
        CHECK(kira_lz4_decompress_bounded(lits, sizeof(lits), out, sizeof(out),
                                          10U, 0U, &out_len) == KIRA_LZ4_ERR_BOMB,
              "reject literal-only stream exceeding max_output_bytes");
        CHECK(kira_lz4_decompress_bounded(lits, sizeof(lits), out, sizeof(out),
                                          16U, 0U, &out_len) == KIRA_LZ4_OK &&
              out_len == 16U,
              "accept literal-only stream at exact max_output_bytes");
    }

    /* 4. Multi-sequence cumulative bomb (several small matches crossing limit) */
    {
        /* 1 literal 'A', then 4 matches of 19 bytes each (total 77), then 0 final lits */
        const uint8_t multi[] = {
            0x1FU, 'A', 0x01U, 0x00U, 0x00U,
            0x0FU,      0x01U, 0x00U, 0x00U,
            0x0FU,      0x01U, 0x00U, 0x00U,
            0x0FU,      0x01U, 0x00U, 0x00U,
            0x00U
        };
        uint8_t out[128];
        CHECK(kira_lz4_decompress_bounded(multi, sizeof(multi), out, sizeof(out),
                                          60U, 0U, &out_len) == KIRA_LZ4_ERR_BOMB,
              "reject cumulative multi-sequence bomb at max_output_bytes=60");
        CHECK(kira_lz4_decompress_bounded(multi, sizeof(multi), out, sizeof(out),
                                          77U, 0U, &out_len) == KIRA_LZ4_OK &&
              out_len == 77U,
              "accept cumulative multi-sequence stream at exact max_output_bytes=77");
    }

    /* 5. NULL / empty argument handling on bounded API */
    CHECK(kira_lz4_decompress_bounded(NULL, 0U, NULL, 0U, 1024U, 10U,
                                      &out_len) == KIRA_LZ4_OK && out_len == 0U,
          "bounded decompress handles empty NULL input");
    CHECK(kira_lz4_decompress_bounded(comp, comp_len, dec, n64, 1024U, 10U,
                                      NULL) == KIRA_LZ4_ERR_ARGS,
          "bounded decompress rejects NULL out_len");

    free(dec);
    free(comp);
    free(zeros);
    return 1;
}

int main(void)
{
    int ok = 1;
    ok &= test_compress_bound_and_args();
    ok &= test_empty_and_short_inputs();
    ok &= test_repetitive_and_overlapping_matches();
    ok &= test_text_and_binary_and_incompressible();
    ok &= test_dst_too_small();
    ok &= test_corrupted_stream_rejection();
    ok &= test_decompression_bomb_protection();

    if (ok && g_checks_failed == 0) {
        printf("PASS: kira_lz4 (%d/%d checks passed)\n",
               g_checks_run, g_checks_run);
        return 0;
    }

    fprintf(stderr, "FAIL: kira_lz4 (%d failed out of %d checks)\n",
            g_checks_failed, g_checks_run);
    return 1;
}
