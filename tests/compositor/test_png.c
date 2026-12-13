#include "kira_png.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v0.8.0 Pure-C11 PNG Screenshot Encoder Verification Suite
 */

#define TEST_OUT_PATH       "/tmp/kira_test_out.png"
#define TEST_MULTI_OUT_PATH "/tmp/kira_test_multi_out.png"

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        ++g_tests_run;                                                        \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            ++g_tests_failed;                                                 \
            return 0;                                                         \
        }                                                                     \
    } while (0)

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint8_t *read_entire_file(const char *path, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    if (sz > 0 && fread(buf, 1U, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    *out_len = (size_t)sz;
    return buf;
}

static int verify_png_file(const char *path, const uint32_t *expected_argb,
                           uint32_t exp_w, uint32_t exp_h,
                           uint32_t min_stored_blocks)
{
    static const uint8_t png_sig[8] = {
        0x89U, 0x50U, 0x4EU, 0x47U, 0x0DU, 0x0AU, 0x1AU, 0x0AU
    };

    size_t file_len = 0U;
    uint8_t *file_buf = read_entire_file(path, &file_len);
    CHECK(file_buf != NULL, "read generated PNG file");
    CHECK(file_len > 33U, "PNG file length exceeds minimum chunk overhead");
    CHECK(memcmp(file_buf, png_sig, 8U) == 0, "PNG 8-byte signature matches");

    size_t pos = 8U;
    int seen_ihdr = 0;
    int seen_idat = 0;
    int seen_iend = 0;

    uint8_t *idat_payload = NULL;
    size_t idat_payload_len = 0U;

    while (pos + 12U <= file_len) {
        uint32_t chunk_len = read_be32(file_buf + pos);
        const uint8_t *chunk_type = file_buf + pos + 4U;
        const uint8_t *chunk_data = file_buf + pos + 8U;

        if ((size_t)chunk_len > file_len - pos - 12U) {
            free(idat_payload);
            free(file_buf);
            CHECK(0, "chunk length within file bounds");
        }

        uint32_t stored_crc = read_be32(chunk_data + chunk_len);
        uint32_t calc_crc = kira_png_crc32(chunk_type, (size_t)chunk_len + 4U);
        if (stored_crc != calc_crc) {
            free(idat_payload);
            free(file_buf);
            CHECK(0, "chunk CRC-32 matches computed CRC-32");
        }

        if (memcmp(chunk_type, "IHDR", 4U) == 0) {
            CHECK(!seen_ihdr, "only one IHDR chunk");
            CHECK(chunk_len == 13U, "IHDR length == 13");
            CHECK(read_be32(chunk_data + 0U) == exp_w, "IHDR width matches");
            CHECK(read_be32(chunk_data + 4U) == exp_h, "IHDR height matches");
            CHECK(chunk_data[8] == 8U, "IHDR bit depth == 8");
            CHECK(chunk_data[9] == 2U, "IHDR color type == 2 (RGB)");
            CHECK(chunk_data[10] == 0U, "IHDR compression == 0");
            CHECK(chunk_data[11] == 0U, "IHDR filter == 0");
            CHECK(chunk_data[12] == 0U, "IHDR interlace == 0");
            seen_ihdr = 1;
        } else if (memcmp(chunk_type, "IDAT", 4U) == 0) {
            CHECK(seen_ihdr, "IDAT appears after IHDR");
            uint8_t *grown = (uint8_t *)realloc(idat_payload,
                                                idat_payload_len + (size_t)chunk_len);
            if (grown == NULL) {
                free(idat_payload);
                free(file_buf);
                CHECK(0, "allocate IDAT reassembly buffer");
            }
            idat_payload = grown;
            memcpy(idat_payload + idat_payload_len, chunk_data, (size_t)chunk_len);
            idat_payload_len += (size_t)chunk_len;
            seen_idat = 1;
        } else if (memcmp(chunk_type, "IEND", 4U) == 0) {
            CHECK(seen_ihdr && seen_idat, "IEND appears after IHDR and IDAT");
            CHECK(chunk_len == 0U, "IEND length == 0");
            CHECK(stored_crc == 0xAE426082U, "IEND CRC-32 == 0xAE426082");
            seen_iend = 1;
            pos += 12U;
            break;
        }

        pos += 12U + (size_t)chunk_len;
    }

    CHECK(seen_ihdr && seen_idat && seen_iend, "IHDR, IDAT, and IEND all present");
    CHECK(pos == file_len, "no trailing bytes after IEND");

    /* Validate zlib stream header & deflate stored blocks */
    CHECK(idat_payload_len >= 6U, "IDAT contains zlib header + trailer");
    uint8_t cmf = idat_payload[0];
    uint8_t flg = idat_payload[1];
    CHECK((cmf & 0x0FU) == 8U, "zlib CM == 8 (deflate)");
    CHECK((((uint32_t)cmf * 256U + (uint32_t)flg) % 31U) == 0U, "zlib FCHECK valid");
    CHECK((flg & 0x20U) == 0U, "zlib FDICT == 0");

    size_t expected_raw_len = (size_t)exp_h * ((size_t)exp_w * 3U + 1U);
    uint8_t *raw = (uint8_t *)malloc(expected_raw_len);
    if (raw == NULL) {
        free(idat_payload);
        free(file_buf);
        CHECK(0, "allocate raw scanline buffer");
    }

    size_t zpos = 2U;
    size_t raw_pos = 0U;
    uint32_t block_count = 0U;
    int saw_final = 0;

    while (!saw_final) {
        if (zpos + 5U > idat_payload_len - 4U) {
            free(raw);
            free(idat_payload);
            free(file_buf);
            CHECK(0, "stored block header within zlib stream");
        }
        uint8_t hdr = idat_payload[zpos];
        uint16_t len16 = read_le16(idat_payload + zpos + 1U);
        uint16_t nlen16 = read_le16(idat_payload + zpos + 3U);
        zpos += 5U;

        CHECK((hdr & 0x06U) == 0U, "deflate BTYPE == 00 (stored block)");
        CHECK((uint16_t)(len16 ^ nlen16) == 0xFFFFU, "stored block LEN == ~NLEN");
        CHECK(zpos + (size_t)len16 <= idat_payload_len - 4U, "stored block payload in bounds");
        CHECK(raw_pos + (size_t)len16 <= expected_raw_len, "uncompressed size in bounds");

        memcpy(raw + raw_pos, idat_payload + zpos, (size_t)len16);
        raw_pos += (size_t)len16;
        zpos += (size_t)len16;
        ++block_count;

        if ((hdr & 0x01U) != 0U) {
            saw_final = 1;
        }
    }

    CHECK(block_count >= min_stored_blocks, "expected number of deflate stored blocks");
    CHECK(raw_pos == expected_raw_len, "decoded raw scanline byte count matches");
    CHECK(zpos + 4U == idat_payload_len, "Adler-32 trailer sits at end of IDAT");

    uint32_t stored_adler = read_be32(idat_payload + zpos);
    uint32_t calc_adler = kira_png_adler32(raw, raw_pos);
    CHECK(stored_adler == calc_adler, "zlib Adler-32 matches decoded scanlines");

    /* Verify every scanline filter byte and pixel RGB value */
    size_t row_stride = (size_t)exp_w * 3U + 1U;
    for (uint32_t y = 0; y < exp_h; ++y) {
        const uint8_t *scanline = raw + (size_t)y * row_stride;
        if (scanline[0] != 0U) {
            free(raw);
            free(idat_payload);
            free(file_buf);
            CHECK(0, "scanline filter byte == 0 (None)");
        }
        for (uint32_t x = 0; x < exp_w; ++x) {
            uint32_t px = expected_argb[(size_t)y * (size_t)exp_w + (size_t)x];
            uint8_t er = (uint8_t)((px >> 16) & 0xFFU);
            uint8_t eg = (uint8_t)((px >> 8) & 0xFFU);
            uint8_t eb = (uint8_t)(px & 0xFFU);
            const uint8_t *rgb = scanline + 1U + (size_t)x * 3U;
            if (rgb[0] != er || rgb[1] != eg || rgb[2] != eb) {
                free(raw);
                free(idat_payload);
                free(file_buf);
                CHECK(0, "decoded RGB pixel matches input ARGB32");
            }
        }
    }

    free(raw);
    free(idat_payload);
    free(file_buf);
    return 1;
}

static int test_checksums(void)
{
    const uint8_t crc_vec[] = "123456789";
    CHECK(kira_png_crc32(crc_vec, 9U) == 0xCBF43926U, "CRC-32 standard vector");

    const uint8_t adler_vec[] = "Wikipedia";
    CHECK(kira_png_adler32(adler_vec, 9U) == 0x11E60398U, "Adler-32 standard vector");

    return 1;
}

static int test_error_handling(void)
{
    uint32_t dummy = 0xFF112233U;
    CHECK(kira_png_write_argb32(NULL, &dummy, 1U, 1U) == KIRA_PNG_ERR_ARGS,
          "reject NULL path");
    CHECK(kira_png_write_argb32("", &dummy, 1U, 1U) == KIRA_PNG_ERR_ARGS,
          "reject empty path");
    CHECK(kira_png_write_argb32(TEST_OUT_PATH, NULL, 1U, 1U) == KIRA_PNG_ERR_ARGS,
          "reject NULL pixel buffer");
    CHECK(kira_png_write_argb32(TEST_OUT_PATH, &dummy, 0U, 1U) == KIRA_PNG_ERR_ARGS,
          "reject zero width");
    CHECK(kira_png_write_argb32(TEST_OUT_PATH, &dummy, 1U, 0U) == KIRA_PNG_ERR_ARGS,
          "reject zero height");
    return 1;
}

static int test_gradient_64x48(void)
{
    const uint32_t w = 64U;
    const uint32_t h = 48U;
    uint32_t pixels[64U * 48U];

    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            uint8_t r = (uint8_t)((x * 255U) / (w - 1U));
            uint8_t g = (uint8_t)((y * 255U) / (h - 1U));
            uint8_t b = (uint8_t)(((x + y) * 255U) / (w + h - 2U));
            pixels[y * w + x] = 0xFF000000U |
                                ((uint32_t)r << 16) |
                                ((uint32_t)g << 8)  |
                                (uint32_t)b;
        }
    }

    int rc = kira_png_write_argb32(TEST_OUT_PATH, pixels, w, h);
    CHECK(rc == KIRA_PNG_OK, "write 64x48 gradient PNG to /tmp/kira_test_out.png");

    int ok = verify_png_file(TEST_OUT_PATH, pixels, w, h, 1U);
    int rm_rc = remove(TEST_OUT_PATH);
    CHECK(ok, "verify 64x48 gradient PNG structure, CRC32, Adler32, and pixels");
    CHECK(rm_rc == 0, "clean up /tmp/kira_test_out.png");
    return 1;
}

static int test_multiblock_chunking(void)
{
    /* 200x150 RGB => 150 * (200*3 + 1) = 90,150 bytes (> 65535 => 2 stored blocks) */
    const uint32_t w = 200U;
    const uint32_t h = 150U;
    uint32_t *pixels = (uint32_t *)malloc((size_t)w * (size_t)h * sizeof(uint32_t));
    CHECK(pixels != NULL, "allocate 200x150 framebuffer");

    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            uint8_t r = (uint8_t)((x * 3U + y) & 0xFFU);
            uint8_t g = (uint8_t)((y * 5U + x) & 0xFFU);
            uint8_t b = (uint8_t)((x ^ y) & 0xFFU);
            pixels[(size_t)y * (size_t)w + (size_t)x] =
                0xFF000000U | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
        }
    }

    int rc = kira_png_write_argb32(TEST_MULTI_OUT_PATH, pixels, w, h);
    int ok = 0;
    if (rc == KIRA_PNG_OK) {
        ok = verify_png_file(TEST_MULTI_OUT_PATH, pixels, w, h, 2U);
    }
    int rm_rc = remove(TEST_MULTI_OUT_PATH);
    free(pixels);

    CHECK(rc == KIRA_PNG_OK, "write 200x150 multi-block PNG");
    CHECK(ok, "verify 200x150 multi-block (65535-byte chunked) PNG");
    CHECK(rm_rc == 0, "clean up /tmp/kira_test_multi_out.png");
    return 1;
}

int main(void)
{
    if (!test_checksums() ||
        !test_error_handling() ||
        !test_gradient_64x48() ||
        !test_multiblock_chunking()) {
        fprintf(stderr, "kira_png tests FAILED (%d/%d checks failed)\n",
                g_tests_failed, g_tests_run);
        return 1;
    }

    printf("kira_png: ALL %d checks PASSED\n", g_tests_run);
    return 0;
}
