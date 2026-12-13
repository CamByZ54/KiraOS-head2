#include "kira_png.h"

#include <stdio.h>
#include <stdlib.h>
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

static const uint32_t KIRA_CRC32_TABLE[256] = {
    0x00000000U, 0x77073096U, 0xEE0E612CU, 0x990951BAU, 0x076DC419U, 0x706AF48FU, 0xE963A535U, 0x9E6495A3U,
    0x0EDB8832U, 0x79DCB8A4U, 0xE0D5E91EU, 0x97D2D988U, 0x09B64C2BU, 0x7EB17CBDU, 0xE7B82D07U, 0x90BF1D91U,
    0x1DB71064U, 0x6AB020F2U, 0xF3B97148U, 0x84BE41DEU, 0x1ADAD47DU, 0x6DDDE4EBU, 0xF4D4B551U, 0x83D385C7U,
    0x136C9856U, 0x646BA8C0U, 0xFD62F97AU, 0x8A65C9ECU, 0x14015C4FU, 0x63066CD9U, 0xFA0F3D63U, 0x8D080DF5U,
    0x3B6E20C8U, 0x4C69105EU, 0xD56041E4U, 0xA2677172U, 0x3C03E4D1U, 0x4B04D447U, 0xD20D85FDU, 0xA50AB56BU,
    0x35B5A8FAU, 0x42B2986CU, 0xDBBBC9D6U, 0xACBCF940U, 0x32D86CE3U, 0x45DF5C75U, 0xDCD60DCFU, 0xABD13D59U,
    0x26D930ACU, 0x51DE003AU, 0xC8D75180U, 0xBFD06116U, 0x21B4F4B5U, 0x56B3C423U, 0xCFBA9599U, 0xB8BDA50FU,
    0x2802B89EU, 0x5F058808U, 0xC60CD9B2U, 0xB10BE924U, 0x2F6F7C87U, 0x58684C11U, 0xC1611DABU, 0xB6662D3DU,
    0x76DC4190U, 0x01DB7106U, 0x98D220BCU, 0xEFD5102AU, 0x71B18589U, 0x06B6B51FU, 0x9FBFE4A5U, 0xE8B8D433U,
    0x7807C9A2U, 0x0F00F934U, 0x9609A88EU, 0xE10E9818U, 0x7F6A0DBBU, 0x086D3D2DU, 0x91646C97U, 0xE6635C01U,
    0x6B6B51F4U, 0x1C6C6162U, 0x856530D8U, 0xF262004EU, 0x6C0695EDU, 0x1B01A57BU, 0x8208F4C1U, 0xF50FC457U,
    0x65B0D9C6U, 0x12B7E950U, 0x8BBEB8EAU, 0xFCB9887CU, 0x62DD1DDFU, 0x15DA2D49U, 0x8CD37CF3U, 0xFBD44C65U,
    0x4DB26158U, 0x3AB551CEU, 0xA3BC0074U, 0xD4BB30E2U, 0x4ADFA541U, 0x3DD895D7U, 0xA4D1C46DU, 0xD3D6F4FBU,
    0x4369E96AU, 0x346ED9FCU, 0xAD678846U, 0xDA60B8D0U, 0x44042D73U, 0x33031DE5U, 0xAA0A4C5FU, 0xDD0D7CC9U,
    0x5005713CU, 0x270241AAU, 0xBE0B1010U, 0xC90C2086U, 0x5768B525U, 0x206F85B3U, 0xB966D409U, 0xCE61E49FU,
    0x5EDEF90EU, 0x29D9C998U, 0xB0D09822U, 0xC7D7A8B4U, 0x59B33D17U, 0x2EB40D81U, 0xB7BD5C3BU, 0xC0BA6CADU,
    0xEDB88320U, 0x9ABFB3B6U, 0x03B6E20CU, 0x74B1D29AU, 0xEAD54739U, 0x9DD277AFU, 0x04DB2615U, 0x73DC1683U,
    0xE3630B12U, 0x94643B84U, 0x0D6D6A3EU, 0x7A6A5AA8U, 0xE40ECF0BU, 0x9309FF9DU, 0x0A00AE27U, 0x7D079EB1U,
    0xF00F9344U, 0x8708A3D2U, 0x1E01F268U, 0x6906C2FEU, 0xF762575DU, 0x806567CBU, 0x196C3671U, 0x6E6B06E7U,
    0xFED41B76U, 0x89D32BE0U, 0x10DA7A5AU, 0x67DD4ACCU, 0xF9B9DF6FU, 0x8EBEEFF9U, 0x17B7BE43U, 0x60B08ED5U,
    0xD6D6A3E8U, 0xA1D1937EU, 0x38D8C2C4U, 0x4FDFF252U, 0xD1BB67F1U, 0xA6BC5767U, 0x3FB506DDU, 0x48B2364BU,
    0xD80D2BDAU, 0xAF0A1B4CU, 0x36034AF6U, 0x41047A60U, 0xDF60EFC3U, 0xA867DF55U, 0x316E8EEFU, 0x4669BE79U,
    0xCB61B38CU, 0xBC66831AU, 0x256FD2A0U, 0x5268E236U, 0xCC0C7795U, 0xBB0B4703U, 0x220216B9U, 0x5505262FU,
    0xC5BA3BBEU, 0xB2BD0B28U, 0x2BB45A92U, 0x5CB36A04U, 0xC2D7FFA7U, 0xB5D0CF31U, 0x2CD99E8BU, 0x5BDEAE1DU,
    0x9B64C2B0U, 0xEC63F226U, 0x756AA39CU, 0x026D930AU, 0x9C0906A9U, 0xEB0E363FU, 0x72076785U, 0x05005713U,
    0x95BF4A82U, 0xE2B87A14U, 0x7BB12BAEU, 0x0CB61B38U, 0x92D28E9BU, 0xE5D5BE0DU, 0x7CDCEFB7U, 0x0BDBDF21U,
    0x86D3D2D4U, 0xF1D4E242U, 0x68DDB3F8U, 0x1FDA836EU, 0x81BE16CDU, 0xF6B9265BU, 0x6FB077E1U, 0x18B74777U,
    0x88085AE6U, 0xFF0F6A70U, 0x66063BCAU, 0x11010B5CU, 0x8F659EFFU, 0xF862AE69U, 0x616BFFD3U, 0x166CCF45U,
    0xA00AE278U, 0xD70DD2EEU, 0x4E048354U, 0x3903B3C2U, 0xA7672661U, 0xD06016F7U, 0x4969474DU, 0x3E6E77DBU,
    0xAED16A4AU, 0xD9D65ADCU, 0x40DF0B66U, 0x37D83BF0U, 0xA9BCAE53U, 0xDEBB9EC5U, 0x47B2CF7FU, 0x30B5FFE9U,
    0xBDBDF21CU, 0xCABAC28AU, 0x53B39330U, 0x24B4A3A6U, 0xBAD03605U, 0xCDD70693U, 0x54DE5729U, 0x23D967BFU,
    0xB3667A2EU, 0xC4614AB8U, 0x5D681B02U, 0x2A6F2B94U, 0xB40BBE37U, 0xC30C8EA1U, 0x5A05DF1BU, 0x2D02EF8DU
};

uint32_t kira_png_crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        crc = KIRA_CRC32_TABLE[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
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
    kira_idat_stream_t *st = NULL;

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

    st = (kira_idat_stream_t *)calloc(1U, sizeof(*st));
    if (st == NULL) {
        rc = KIRA_PNG_ERR_IO;
        goto cleanup;
    }
    st->fp = fp;
    st->idat_crc = kira_png_crc32_update(0xFFFFFFFFU, idat_hdr + 4, 4U);
    st->adler = 1U;
    st->remaining = raw_len;
    st->block_used = 0U;

    /* Zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (FCHECK valid) */
    const uint8_t zlib_hdr[2] = { 0x78U, 0x01U };
    st->idat_crc = kira_png_crc32_update(st->idat_crc, zlib_hdr, 2U);
    rc = write_all(fp, zlib_hdr, 2U);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    /* Encode scanlines in batches to minimize per-pixel call overhead */
    uint8_t rgb_batch[3U * 256U];
    const uint8_t filter_none = 0x00U;

    for (uint32_t y = 0; y < h; ++y) {
        rc = idat_feed_bytes(st, &filter_none, 1U);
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
            rc = idat_feed_bytes(st, rgb_batch, (size_t)count * 3U);
            if (rc != KIRA_PNG_OK) {
                goto cleanup;
            }
            x += count;
        }
    }

    /* Write 4-byte big-endian Adler-32 trailer */
    uint8_t adler_buf[4];
    put_be32(adler_buf, st->adler);
    st->idat_crc = kira_png_crc32_update(st->idat_crc, adler_buf, 4U);
    rc = write_all(fp, adler_buf, 4U);
    if (rc != KIRA_PNG_OK) {
        goto cleanup;
    }

    /* Write 4-byte big-endian IDAT CRC-32 */
    uint8_t crc_buf[4];
    put_be32(crc_buf, st->idat_crc ^ 0xFFFFFFFFU);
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
    free(st);
    if (fclose(fp) != 0 && rc == KIRA_PNG_OK) {
        rc = KIRA_PNG_ERR_IO;
    }
    return rc;
}
