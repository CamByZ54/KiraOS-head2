#include "kira_webp_hdr.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_checks_passed = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);\
            return 1;                                                        \
        }                                                                    \
        g_checks_passed++;                                                   \
    } while (0)

static int test_vp8_roundtrip(void) {
    uint8_t buf[64];
    size_t len = 0;
    kira_webp_info_t info;

    /* Standard HD lossy WebP */
    CHECK(kira_webp_build_vp8(1920, 1080, 2, true, 1, 2, 12345,
                              buf, sizeof(buf), &len) == KIRA_WEBP_OK);
    CHECK(len == 30U);
    CHECK(kira_webp_inspect(buf, len, &info) == KIRA_WEBP_OK);
    CHECK(info.format == KIRA_WEBP_FMT_VP8);
    CHECK(strcmp(kira_webp_format_name(info.format), "VP8 ") == 0);
    CHECK(info.width == 1920U);
    CHECK(info.height == 1080U);
    CHECK(info.vp8_version == 2U);
    CHECK(info.vp8_show_frame == true);
    CHECK(info.vp8_h_scale == 1U);
    CHECK(info.vp8_v_scale == 2U);
    CHECK(info.vp8_first_part_size == 12345U);
    CHECK(info.has_alpha == false);
    CHECK(info.riff_size == 22U);
    CHECK(info.first_chunk_size == 10U);
    CHECK(info.chunk_count == 1U);

    /* Max 14-bit dimensions and max 19-bit first partition size */
    CHECK(kira_webp_build_vp8(KIRA_WEBP_VP8_MAX_DIM, KIRA_WEBP_VP8_MAX_DIM,
                              3, false, 3, 3, KIRA_WEBP_VP8_MAX_PART0,
                              buf, sizeof(buf), &len) == KIRA_WEBP_OK);
    CHECK(kira_webp_inspect(buf, len, &info) == KIRA_WEBP_OK);
    CHECK(info.width == 16383U);
    CHECK(info.height == 16383U);
    CHECK(info.vp8_version == 3U);
    CHECK(info.vp8_show_frame == false);
    CHECK(info.vp8_first_part_size == 0x7FFFFU);

    /* Reject invalid builder params */
    CHECK(kira_webp_build_vp8(0, 100, 0, true, 0, 0, 0, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_INVALID_DIMS);
    CHECK(kira_webp_build_vp8(16384, 100, 0, true, 0, 0, 0, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_INVALID_DIMS);
    CHECK(kira_webp_build_vp8(100, 100, 8, true, 0, 0, 0, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_ARGS);
    CHECK(kira_webp_build_vp8(100, 100, 0, true, 0, 0, 0, buf, 10, &len)
          == KIRA_WEBP_ERR_BUFFER_TOO_SMALL);
    CHECK(len == 30U);

    return 0;
}

static int test_vp8l_roundtrip(void) {
    uint8_t buf[64];
    size_t len = 0;
    kira_webp_info_t info;

    /* Lossless with alpha */
    CHECK(kira_webp_build_vp8l(1280, 720, true, buf, sizeof(buf), &len)
          == KIRA_WEBP_OK);
    /* 12 RIFF + 8 chunk hdr + 5 payload + 1 RIFF pad byte = 26 */
    CHECK(len == 26U);
    CHECK(buf[25] == 0x00U);
    CHECK(kira_webp_inspect(buf, len, &info) == KIRA_WEBP_OK);
    CHECK(info.format == KIRA_WEBP_FMT_VP8L);
    CHECK(strcmp(kira_webp_format_name(info.format), "VP8L") == 0);
    CHECK(info.width == 1280U);
    CHECK(info.height == 720U);
    CHECK(info.has_alpha == true);
    CHECK(info.flags == KIRA_WEBP_FLAG_ALPHA);
    CHECK(info.vp8_version == 0U);
    CHECK(info.riff_size == 18U);
    CHECK(info.first_chunk_size == 5U);
    CHECK(info.chunk_count == 1U);

    /* Boundary 1x1 and 16384x16384 without alpha */
    CHECK(kira_webp_build_vp8l(1, 16384, false, buf, sizeof(buf), &len)
          == KIRA_WEBP_OK);
    CHECK(kira_webp_inspect(buf, len, &info) == KIRA_WEBP_OK);
    CHECK(info.width == 1U);
    CHECK(info.height == 16384U);
    CHECK(info.has_alpha == false);
    CHECK(info.flags == 0U);

    /* Reject out-of-range dimensions */
    CHECK(kira_webp_build_vp8l(0, 64, false, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_INVALID_DIMS);
    CHECK(kira_webp_build_vp8l(16385, 64, false, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_INVALID_DIMS);

    return 0;
}

static int test_vp8x_roundtrip(void) {
    uint8_t buf[64];
    size_t len = 0;
    kira_webp_info_t info;

    uint32_t all_flags = KIRA_WEBP_FLAG_ICC
                       | KIRA_WEBP_FLAG_ALPHA
                       | KIRA_WEBP_FLAG_EXIF
                       | KIRA_WEBP_FLAG_XMP
                       | KIRA_WEBP_FLAG_ANIM;

    CHECK(kira_webp_build_vp8x(4096, 2160, all_flags, buf, sizeof(buf), &len)
          == KIRA_WEBP_OK);
    CHECK(len == 30U);
    CHECK(kira_webp_inspect(buf, len, &info) == KIRA_WEBP_OK);
    CHECK(info.format == KIRA_WEBP_FMT_VP8X);
    CHECK(strcmp(kira_webp_format_name(info.format), "VP8X") == 0);
    CHECK(info.width == 4096U);
    CHECK(info.height == 2160U);
    CHECK(info.flags == all_flags);
    CHECK(info.has_icc == true);
    CHECK(info.has_alpha == true);
    CHECK(info.has_exif == true);
    CHECK(info.has_xmp == true);
    CHECK(info.has_anim == true);
    CHECK(info.chunk_count == 1U);

    /* Individual flag isolation + large 24-bit canvas dimension */
    CHECK(kira_webp_build_vp8x(65537, 1000, KIRA_WEBP_FLAG_EXIF | KIRA_WEBP_FLAG_ALPHA,
                               buf, sizeof(buf), &len) == KIRA_WEBP_OK);
    CHECK(kira_webp_inspect(buf, len, &info) == KIRA_WEBP_OK);
    CHECK(info.width == 65537U);
    CHECK(info.height == 1000U);
    CHECK(info.has_icc == false);
    CHECK(info.has_alpha == true);
    CHECK(info.has_exif == true);
    CHECK(info.has_xmp == false);
    CHECK(info.has_anim == false);

    /* Reject invalid flags & canvas pixel-product overflow (> 2^32 - 1) */
    CHECK(kira_webp_build_vp8x(100, 100, 0x80U, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_ARGS);
    CHECK(kira_webp_build_vp8x(100, 100, 0x01U, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_ARGS);
    CHECK(kira_webp_build_vp8x(100000, 100000, 0U, buf, sizeof(buf), &len)
          == KIRA_WEBP_ERR_INVALID_DIMS);

    return 0;
}

static int test_malformed_and_truncated(void) {
    uint8_t buf[64];
    size_t len = 0;
    kira_webp_info_t info;

    /* NULL args */
    CHECK(kira_webp_inspect(NULL, 30, &info) == KIRA_WEBP_ERR_ARGS);
    CHECK(kira_webp_inspect(buf, 30, NULL) == KIRA_WEBP_ERR_ARGS);

    /* Build valid VP8 and test every truncation length */
    CHECK(kira_webp_build_vp8(640, 480, 0, true, 0, 0, 100,
                              buf, sizeof(buf), &len) == KIRA_WEBP_OK);
    for (size_t cut = 0; cut < len; cut++) {
        CHECK(kira_webp_inspect(buf, cut, &info) == KIRA_WEBP_ERR_TRUNCATED);
    }

    /* Bad RIFF magic */
    uint8_t bad[64];
    memcpy(bad, buf, len);
    bad[0] = 'X';
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_RIFF);

    /* Bad WEBP FourCC */
    memcpy(bad, buf, len);
    bad[8] = 'A';
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_RIFF);

    /* Unknown chunk FourCC */
    memcpy(bad, buf, len);
    memcpy(bad + 12, "JUNK", 4);
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_CHUNK);

    /* VP8 interframe (bit 0 of frame tag set) */
    memcpy(bad, buf, len);
    bad[20] |= 0x01U;
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_VP8);

    /* VP8 corrupted start code */
    memcpy(bad, buf, len);
    bad[24] = 0xFFU;
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_VP8);

    /* VP8 zero width */
    memcpy(bad, buf, len);
    bad[26] = 0x00U;
    bad[27] = 0x00U;
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_INVALID_DIMS);

    /* VP8L bad signature and non-zero version */
    CHECK(kira_webp_build_vp8l(320, 240, true, buf, sizeof(buf), &len)
          == KIRA_WEBP_OK);
    memcpy(bad, buf, len);
    bad[20] = 0x2EU;
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_VP8L);

    memcpy(bad, buf, len);
    bad[24] |= 0x20U; /* Set version bit 29 */
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_VP8L);

    /* VP8X reserved flag bit set & reserved byte non-zero */
    CHECK(kira_webp_build_vp8x(800, 600, KIRA_WEBP_FLAG_ICC, buf, sizeof(buf), &len)
          == KIRA_WEBP_OK);
    memcpy(bad, buf, len);
    bad[20] |= 0x40U;
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_VP8X);

    memcpy(bad, buf, len);
    bad[22] = 0x01U;
    CHECK(kira_webp_inspect(bad, len, &info) == KIRA_WEBP_ERR_BAD_VP8X);

    /* Multi-chunk VP8X container (VP8X + EXIF) */
    uint8_t multi[64];
    memcpy(multi, buf, len);
    /* Append an 8-byte EXIF chunk with 3-byte payload + 1 pad byte = 12 bytes */
    memcpy(multi + 30, "EXIF", 4);
    multi[34] = 3; multi[35] = 0; multi[36] = 0; multi[37] = 0;
    multi[38] = 'E'; multi[39] = 'x'; multi[40] = 'i'; multi[41] = 0;
    /* Update RIFF size from 22 to 34 */
    multi[4] = 34; multi[5] = 0; multi[6] = 0; multi[7] = 0;
    CHECK(kira_webp_inspect(multi, 42, &info) == KIRA_WEBP_OK);
    CHECK(info.chunk_count == 2U);
    CHECK(strcmp(kira_webp_status_str(KIRA_WEBP_OK), "OK") == 0);

    return 0;
}

int main(void) {
    if (test_vp8_roundtrip() != 0) return 1;
    if (test_vp8l_roundtrip() != 0) return 1;
    if (test_vp8x_roundtrip() != 0) return 1;
    if (test_malformed_and_truncated() != 0) return 1;

    printf("PASS: test_webp_hdr (%d checks passed: RIFF/VP8/VP8L/VP8X round-trip & malformed rejection)\n",
           g_checks_passed);
    return 0;
}
