#include "kira_png.h"

#include <stdio.h>
#include <string.h>

/*
 * KiraOS v0.8.0 Native Pure-C11 PNG Screenshot Encoder
 * 100% self-contained, zero external libraries.
 */

#define ADLER32_MOD 65521U
#define ADLER32_NMAX 5552U

static const uint8_t KIRA_PNG_SIGNATURE[KIRA_PNG_SIG_LEN] = {
    0x89U, 0x50U, 0x4EU, 0x47U, 0x0DU, 0x0AU, 0x1AU, 0x0AU
};

static uint32_t g_crc32_table[256];
static int g_crc32_ready = 0;

static void crc32_init_table(void)
{
    if (g_crc32_ready) {
        return;
    }
    for (uint32_t i = 0; i < 256U; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            if ((c & 1U) != 0U) {
                c = 0xEDB88320U ^ (c >> 1);
            } else {
                c >>= 1;
            }
        }
        g_crc32_table[i] = c;
    }
    g_crc32_ready = 1;
}

uint32_t kira_png_crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    crc32_init_table();
    for (size_t i = 0; i < len; ++i) {
        crc = g_crc32_table[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc;
}

uint32_t kira_png_crc32(const uint8_t *data, size_t len)
{
    if (data == NULL && len > 0U) {
        return 0U;
    }
    return kira_png_crc32_update(0xFFFFFFFFU, data, len) ^ 0xFFFFFFFFU;
}

uint32_t kira_png_adler32_update(uint32_t adler, const uint8_t *data, size_t len)
{
    uint32_t s1 = adler & 0xFFFFU;
    uint32_t s2 = (adler >> 16) & 0xFFFFU;

    size_t offset = 0U;
    while (offset < len) {
        size_t chunk = len - offset;
        if (chunk > ADLER32_NMAX) {
            chunk = ADLER32_NMAX;
        }
        for (size_t i = 0; i < chunk; ++i) {
            s1 += data[offset + i];
            s2 += s1;
        }
        s1 %= ADLER32_MOD;
        s2 %= ADLER32_MOD;
        offset += chunk;
    }

    return (s2 << 16) | s1;
}

uint32_t kira_png_adler32(const uint8_t *data, size_t len)
{
    if (data == NULL && len > 0U) {
        return 1U;
    }
    return kira_png_adler32_update(1U, data, len);
}

static void put_be32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)((v >> 24) & 0xFFU);
    out[1] = (uint8_t)((v >> 16) & 0xFFU);
    out[2] = (uint8_t)((v >> 8) & 0xFFU);
    out[3] = (uint8_t)(v & 0xFFU);
}

static void put_le16(uint8_t out[2], uint16_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static int write_all(FILE *fp, const uint8_t *buf, size_t len)
{
    if (len == 0U) {
        return KIRA_PNG_OK;
    }
    if (fwrite(buf, 1U, len, fp) != len) {
        return KIRA_PNG_ERR_IO;
    }
    return KIRA_PNG_OK;
}

static int write_chunk(FILE *fp, const char type[4],
                       const uint8_t *data, uint32_t len)
{
    uint8_t header[8];
    uint8_t crc_buf[4];

    put_be32(header, len);
    memcpy(header + 4, type, 4U);

    uint32_t crc = kira_png_crc32_update(0xFFFFFFFFU, header + 4, 4U);
    if (len > 0U && data != NULL) {
        crc = kira_png_crc32_update(crc, data, len);
    }
    crc ^= 0xFFFFFFFFU;
    put_be32(crc_buf, crc);

    if (write_all(fp, header, 8U) != KIRA_PNG_OK) {
        return KIRA_PNG_ERR_IO;
    }
    if (len > 0U && data != NULL) {
        if (write_all(fp, data, len) != KIRA_PNG_OK) {
            return KIRA_PNG_ERR_IO;
        }
    }
    if (write_all(fp, crc_buf, 4U) != KIRA_PNG_OK) {
        return KIRA_PNG_ERR_IO;
    }
    return KIRA_PNG_OK;
}

typedef struct {
    FILE    *fp;
    uint32_t idat_crc;
    uint32_t adler;
    uint64_t remaining;
    uint8_t  block[KIRA_PNG_STORED_MAX_BLK];
    uint32_t block_used;
} kira_idat_stream_t;

static int idat_flush_block(kira_idat_stream_t *st, int is_final)
{
    uint16_t len16 = (uint16_t)st->block_used;
    uint16_t nlen16 = (uint16_t)(~len16);
    uint8_t blk_hdr[5];

    blk_hdr[0] = is_final ? 0x01U : 0x00U;
    put_le16(blk_hdr + 1, len16);
    put_le16(blk_hdr + 3, nlen16);

    st->idat_crc = kira_png_crc32_update(st->idat_crc, blk_hdr, 5U);
    if (write_all(st->fp, blk_hdr, 5U) != KIRA_PNG_OK) {
        return KIRA_PNG_ERR_IO;
    }

    if (st->block_used > 0U) {
        st->idat_crc = kira_png_crc32_update(st->idat_crc, st->block, st->block_used);
        if (write_all(st->fp, st->block, st->block_used) != KIRA_PNG_OK) {
            return KIRA_PNG_ERR_IO;
        }
        st->block_used = 0U;
    }
    return KIRA_PNG_OK;
}

static int idat_feed_bytes(kira_idat_stream_t *st, const uint8_t *data, size_t len)
{
    size_t pos = 0U;
    while (pos < len) {
        size_t space = (size_t)KIRA_PNG_STORED_MAX_BLK - (size_t)st->block_used;
        size_t take = len - pos;
        if (take > space) {
            take = space;
        }

        memcpy(st->block + st->block_used, data + pos, take);
        st->adler = kira_png_adler32_update(st->adler, data + pos, take);
        st->block_used += (uint32_t)take;
        st->remaining -= (uint64_t)take;
        pos += take;

        if (st->block_used == KIRA_PNG_STORED_MAX_BLK || st->remaining == 0ULL) {
            int is_final = (st->remaining == 0ULL) ? 1 : 0;
            if (idat_flush_block(st, is_final) != KIRA_PNG_OK) {
                return KIRA_PNG_ERR_IO;
            }
        }
    }
    return KIRA_PNG_OK;
}

int kira_png_write_argb32(const char *path, const uint32_t *argb,
                          uint32_t w, uint32_t h)
{
    if (path == NULL || path[0] == '\0' || argb == NULL || w == 0U || h == 0U) {
        return KIRA_PNG_ERR_ARGS;
    }
    if (w > KIRA_PNG_MAX_DIM || h > KIRA_PNG_MAX_DIM) {
        return KIRA_PNG_ERR_OVERFLOW;
    }

    /* Compute raw scanline byte size: h * (1 filter byte + 3 * w RGB bytes) */
    uint64_t row_bytes = 1ULL + (uint64_t)w * 3ULL;
    if (row_bytes > UINT64_MAX / (uint64_t)h) {
        return KIRA_PNG_ERR_OVERFLOW;
    }
    uint64_t raw_len = row_bytes * (uint64_t)h;

    /* Exact zlib stored-block stream size: 2 (hdr) + 5*blocks + raw_len + 4 (Adler32) */
    uint64_t num_blocks = (raw_len + (uint64_t)(KIRA_PNG_STORED_MAX_BLK - 1U)) /
                          (uint64_t)KIRA_PNG_STORED_MAX_BLK;
    uint64_t idat_len = 2ULL + num_blocks * 5ULL + raw_len + 4ULL;
    if (idat_len > (uint64_t)KIRA_PNG_MAX_DIM) {
        return KIRA_PNG_ERR_OVERFLOW;
    }

    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return KIRA_PNG_ERR_IO;
    }

    int rc = KIRA_PNG_OK;

    /* 1. Write 8-byte PNG signature */
    rc = write_all(fp, KIRA_PNG_SIGNATURE, KIRA_PNG_SIG_LEN);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    /* 2. Write IHDR chunk (8-bit truecolour RGB, no interlace) */
    uint8_t ihdr[KIRA_PNG_IHDR_LEN];
    put_be32(ihdr + 0, w);
    put_be32(ihdr + 4, h);
    ihdr[8]  = 8U; /* bit depth: 8 */
    ihdr[9]  = 2U; /* color type: 2 (Truecolour RGB) */
    ihdr[10] = 0U; /* compression method: 0 (deflate) */
    ihdr[11] = 0U; /* filter method: 0 */
    ihdr[12] = 0U; /* interlace method: 0 (none) */

    rc = write_chunk(fp, "IHDR", ihdr, KIRA_PNG_IHDR_LEN);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    /* 3. Stream IDAT chunk with zlib stored blocks */
    uint8_t idat_hdr[8];
    put_be32(idat_hdr, (uint32_t)idat_len);
    memcpy(idat_hdr + 4, "IDAT", 4U);

    rc = write_all(fp, idat_hdr, 8U);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    kira_idat_stream_t st;
    st.fp = fp;
    st.idat_crc = kira_png_crc32_update(0xFFFFFFFFU, idat_hdr + 4, 4U);
    st.adler = 1U;
    st.remaining = raw_len;
    st.block_used = 0U;

    /* Zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (FCHECK valid) */
    const uint8_t zlib_hdr[2] = { 0x78U, 0x01U };
    st.idat_crc = kira_png_crc32_update(st.idat_crc, zlib_hdr, 2U);
    rc = write_all(fp, zlib_hdr, 2U);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    /* Encode scanlines in batches to minimize per-pixel call overhead */
    uint8_t rgb_batch[3U * 256U];
    const uint8_t filter_none = 0x00U;

    for (uint32_t y = 0; y < h; ++y) {
        rc = idat_feed_bytes(&st, &filter_none, 1U);
        if (rc != KIRA_PNG_OK) {
            goto cleanup;
        }

        const uint32_t *row = argb + (size_t)y * (size_t)w;
        uint32_t x = 0U;
        while (x < w) {
            uint32_t count = w - x;
            if (count > 256U) {
                count = 256U;
            }
            for (uint32_t i = 0; i < count; ++i) {
                uint32_t px = row[x + i];
                rgb_batch[i * 3U + 0U] = (uint8_t)((px >> 16) & 0xFFU);
                rgb_batch[i * 3U + 1U] = (uint8_t)((px >> 8) & 0xFFU);
                rgb_batch[i * 3U + 2U] = (uint8_t)(px & 0xFFU);
            }
            rc = idat_feed_bytes(&st, rgb_batch, (size_t)count * 3U);
            if (rc != KIRA_PNG_OK) {
                goto cleanup;
            }
            x += count;
        }
    }

    /* Write 4-byte big-endian Adler-32 trailer */
    uint8_t adler_buf[4];
    put_be32(adler_buf, st.adler);
    st.idat_crc = kira_png_crc32_update(st.idat_crc, adler_buf, 4U);
    rc = write_all(fp, adler_buf, 4U);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    /* Write 4-byte big-endian IDAT CRC-32 */
    uint8_t crc_buf[4];
    put_be32(crc_buf, st.idat_crc ^ 0xFFFFFFFFU);
    rc = write_all(fp, crc_buf, 4U);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    /* 4. Write IEND chunk */
    rc = write_chunk(fp, "IEND", NULL, 0U);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    if (fflush(fp) != 0) {
        rc = KIRA_PNG_ERR_IO;
    }

cleanup:
    if (fclose(fp) != 0 && rc == KIRA_PNG_OK) {
        rc = KIRA_PNG_ERR_IO;
    }
    return rc;
}
