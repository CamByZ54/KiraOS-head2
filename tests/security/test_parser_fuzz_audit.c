/*
 * KiraOS Security & Parser Fuzzing Audit Harness
 *
 * Exercises 16 untrusted-input parsers with deterministic structure-aware
 * and mutational fuzzing (128,000+ inputs) under ASan + UBSan and
 * _FORTIFY_SOURCE=3 + -fstack-protector-strong + -fstack-clash-protection.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kira_elf.h"
#include "kira_pe.h"
#include "kira_macho.h"
#include "kira_plist.h"
#include "kira_dyld4_fixups.h"
#include "kira_dex.h"
#include "kira_tar.h"
#include "kira_zip.h"
#include "kira_x509.h"
#include "kira_http.h"
#include "kira_dns.h"
#include "kira_toml.h"
#include "kira_jpeg.h"
#include "kira_svg.h"
#include "kira_gguf.h"
#include "kira_jsonrpc.h"

#define FUZZ_ITERS_PER_PARSER 8000U
#define FUZZ_MAX_LEN          2048U

static uint64_t g_rng_state = UINT64_C(0x4B49524146555A5A);

static uint64_t fuzz_next_u64(void) {
    uint64_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng_state = x;
    return x;
}

static uint32_t fuzz_u32(void) {
    return (uint32_t)(fuzz_next_u64() >> 32);
}

static size_t fuzz_mutate(uint8_t *buf, size_t max_len,
                          const uint8_t *seed, size_t seed_len,
                          uint32_t iter) {
    if (iter == 0U) {
        return 0U;
    }
    if (iter == 1U) {
        buf[0] = 0x00U;
        return 1U;
    }
    if (iter == 2U) {
        memset(buf, 0xFF, 64U);
        return 64U;
    }

    size_t len = 0U;
    uint32_t mode = iter & 7U;
    if (seed != NULL && seed_len > 0U && mode < 6U) {
        size_t copy_len = seed_len < max_len ? seed_len : max_len;
        memcpy(buf, seed, copy_len);
        len = copy_len;
        if (mode == 1U && len > 1U) {
            /* Truncate at random boundary */
            len = (size_t)(fuzz_u32() % (uint32_t)len);
        } else if (mode == 2U && len < max_len) {
            /* Extend with random / high-bit bytes */
            size_t extra = (size_t)(fuzz_u32() % (uint32_t)(max_len - len + 1U));
            for (size_t i = 0U; i < extra; ++i) {
                buf[len + i] = (uint8_t)fuzz_u32();
            }
            len += extra;
        }
        /* Apply 1..8 targeted mutations */
        uint32_t muts = 1U + (fuzz_u32() & 7U);
        for (uint32_t m = 0U; m < muts && len > 0U; ++m) {
            size_t pos = (size_t)(fuzz_u32() % (uint32_t)len);
            uint32_t op = fuzz_u32() & 3U;
            if (op == 0U) {
                buf[pos] ^= (uint8_t)(1U << (fuzz_u32() & 7U));
            } else if (op == 1U) {
                static const uint8_t interesting[8] = {
                    0x00U, 0x01U, 0x7FU, 0x80U, 0xFEU, 0xFFU, 0x2FU, 0x2EU
                };
                buf[pos] = interesting[fuzz_u32() & 7U];
            } else if (op == 2U && pos + 4U <= len) {
                uint32_t v = (fuzz_u32() & 1U) ? 0xFFFFFFFFU : 0x7FFFFFFFU;
                memcpy(buf + pos, &v, 4U);
            } else {
                buf[pos] = (uint8_t)fuzz_u32();
            }
        }
    } else {
        len = (size_t)(fuzz_u32() % (uint32_t)(max_len + 1U));
        for (size_t i = 0U; i < len; ++i) {
            buf[i] = (uint8_t)fuzz_u32();
        }
    }
    return len;
}

static void fuzz_elf(uint8_t *buf) {
    static const uint8_t seed[64] = {
        0x7FU, 'E', 'L', 'F', 2U, 1U, 1U, 0U,
        0,0,0,0,0,0,0,0, 3U,0, 0x3EU,0, 1U,0,0,0
    };
    kira_elf_info_t *info = (kira_elf_info_t *)calloc(1U, sizeof(*info));
    kira_elf_16k_report_t *rep = (kira_elf_16k_report_t *)calloc(1U, sizeof(*rep));
    if (!info || !rep) { free(info); free(rep); abort(); }
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_elf_parse(buf, n, info);
        (void)kira_elf_check_16k_compat_buf(buf, n, rep);
    }
    free(info);
    free(rep);
}

static void fuzz_pe(uint8_t *buf) {
    uint8_t seed[128];
    memset(seed, 0, sizeof(seed));
    seed[0] = 'M'; seed[1] = 'Z';
    seed[0x3C] = 0x40U;
    seed[0x40] = 'P'; seed[0x41] = 'E'; seed[0x42] = 0; seed[0x43] = 0;
    seed[0x44] = 0x64U; seed[0x45] = 0x86U;
    kira_pe_info_t *info = (kira_pe_info_t *)calloc(1U, sizeof(*info));
    if (!info) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_pe_parse(buf, n, info) == 0) {
            kira_pe_classify(info);
        }
    }
    free(info);
}

static void fuzz_macho(uint8_t *buf) {
    static const uint8_t seed[32] = {
        0xCFU, 0xFAU, 0xEDU, 0xFEU, 0x0CU, 0x00U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U
    };
    kira_macho_image_t *img = (kira_macho_image_t *)calloc(1U, sizeof(*img));
    if (!img) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_macho_detect_format(buf, n);
        (void)kira_macho_parse(buf, n, img);
    }
    free(img);
}

static void fuzz_plist(uint8_t *buf) {
    static const char seed[] =
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.app</string>"
        "<key>com.apple.security.app-sandbox</key><true/>"
        "</dict></plist>";
    kira_plist_info_t *info = (kira_plist_info_t *)calloc(1U, sizeof(*info));
    kira_plist_entitlements_t ent;
    if (!info) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        (void)kira_plist_parse_buf(buf, n, info);
        memset(&ent, 0, sizeof(ent));
        (void)kira_plist_parse_entitlements(buf, n, &ent);
    }
    free(info);
}

static void fuzz_dyld4(uint8_t *buf) {
    uint8_t seed[64];
    memset(seed, 0, sizeof(seed));
    seed[4] = 32U; /* starts_offset */
    seed[16] = 1U; /* imports_format = DYLD_CHAINED_IMPORT */
    kira_dyld4_fixups_hdr_t hdr;
    uint32_t seg_count = 0U;
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_dyld4_parse_fixups_header(buf, n, &hdr) == 0) {
            (void)kira_dyld4_parse_starts_in_image(buf, n, &hdr, &seg_count);
        }
        (void)kira_dyld4_check_fairplay_failclosed(buf, n, NULL);
    }
}

static void fuzz_dex(uint8_t *buf) {
    uint8_t seed[112];
    memset(seed, 0, sizeof(seed));
    memcpy(seed, "dex\n035\0", 8U);
    seed[32] = 112U; /* file_size */
    seed[36] = 112U; /* header_size */
    seed[40] = 0x78U; seed[41] = 0x56U; seed[42] = 0x34U; seed[43] = 0x12U;
    kira_dex_info_t *info = (kira_dex_info_t *)calloc(1U, sizeof(*info));
    if (!info) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_dex_parse(buf, n, info);
        uint32_t val = 0U;
        size_t used = 0U;
        (void)kira_dex_decode_uleb128(buf, n, 0U, &val, &used);
    }
    free(info);
}

static void fuzz_tar(uint8_t *buf) {
    uint8_t seed[512];
    memset(seed, 0, sizeof(seed));
    memcpy(seed, "hello.txt", 9U);
    memcpy(seed + 100, "0000644\0", 8U);
    memcpy(seed + 124, "00000000000\0", 12U);
    memcpy(seed + 257, "ustar", 5U);
    kira_tar_reader_t *r = (kira_tar_reader_t *)calloc(1U, sizeof(*r));
    kira_tar_entry_t *e = (kira_tar_entry_t *)calloc(1U, sizeof(*e));
    if (!r || !e) { free(r); free(e); abort(); }
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_tar_reader_open_mem(r, buf, n) == 0) {
            for (int step = 0; step < 8; ++step) {
                if (kira_tar_reader_next(r, e) <= 0) break;
            }
            kira_tar_reader_close(r);
        }
    }
    free(r);
    free(e);
}

static void fuzz_zip(uint8_t *buf) {
    uint8_t seed[64];
    memset(seed, 0, sizeof(seed));
    seed[0] = 'P'; seed[1] = 'K'; seed[2] = 3U; seed[3] = 4U;
    seed[32] = 'P'; seed[33] = 'K'; seed[34] = 5U; seed[35] = 6U;
    kira_zip_reader_t *r = (kira_zip_reader_t *)calloc(1U, sizeof(*r));
    if (!r) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_zip_reader_open_mem(r, buf, n) == 0) {
            kira_zip_reader_close(r);
        }
    }
    free(r);
}

static void fuzz_x509(uint8_t *buf) {
    static const uint8_t seed[32] = {
        0x30U, 0x1EU, 0x30U, 0x14U, 0xA0U, 0x03U, 0x02U, 0x01U,
        0x02U, 0x02U, 0x01U, 0x01U, 0x30U, 0x05U, 0x06U, 0x03U,
        0x2BU, 0x65U, 0x70U
    };
    kira_x509_cert_t *cert = (kira_x509_cert_t *)calloc(1U, sizeof(*cert));
    kira_asn1_tlv_t tlv;
    if (!cert) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        size_t consumed = 0U;
        (void)kira_asn1_read_tlv(buf, n, &consumed, &tlv);
        (void)kira_x509_parse_der(buf, n, cert);
    }
    free(cert);
}

static void fuzz_http(uint8_t *buf) {
    static const char seed[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    kira_http_response_t *resp = (kira_http_response_t *)calloc(1U, sizeof(*resp));
    kira_http_url_t *url = (kira_http_url_t *)calloc(1U, sizeof(*url));
    uint8_t *chunk_out = (uint8_t *)malloc(FUZZ_MAX_LEN);
    if (!resp || !url || !chunk_out) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN - 1U,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        buf[n] = '\0';
        (void)kira_http_parse_url((const char *)buf, url);
        (void)kira_http_parse_response((const char *)buf, n, resp);
        size_t out_len = 0U, consumed = 0U;
        (void)kira_http_decode_chunked(buf, n, chunk_out, FUZZ_MAX_LEN, &out_len, &consumed);
    }
    free(resp);
    free(url);
    free(chunk_out);
}

static void fuzz_dns(uint8_t *buf) {
    static const uint8_t seed[32] = {
        0x12U, 0x34U, 0x81U, 0x80U, 0x00U, 0x01U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x04U, 'k', 'i', 'r', 'a',
        0x02U, 'o', 's', 0x00U, 0x00U, 0x01U, 0x00U, 0x01U,
        0xC0U, 0x0CU, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U
    };
    kira_dns_message_t *msg = (kira_dns_message_t *)calloc(1U, sizeof(*msg));
    char name[256];
    if (!msg) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        size_t next_off = 0U;
        (void)kira_dns_decode_name(buf, n, 12U, name, sizeof(name), &next_off);
        (void)kira_dns_decode_message(buf, n, msg);
    }
    free(msg);
}

static void fuzz_toml(uint8_t *buf) {
    static const char seed[] =
        "[kira]\nname = \"KiraOS\"\nport = 8080\nenabled = true\n";
    kira_toml_table_t *tbl = (kira_toml_table_t *)calloc(1U, sizeof(*tbl));
    if (!tbl) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        kira_toml_init(tbl);
        (void)kira_toml_parse(tbl, (const char *)buf, n);
        kira_toml_free(tbl);
    }
    free(tbl);
}

static void fuzz_jpeg(uint8_t *buf) {
    static const uint8_t seed[24] = {
        0xFFU, 0xD8U, 0xFFU, 0xE0U, 0x00U, 0x10U, 'J', 'F', 'I', 'F', 0x00U,
        0x01U, 0x01U, 0x00U, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U, 0x00U,
        0xFFU, 0xD9U, 0x00U, 0x00U
    };
    kira_jpeg_info_t info;
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_jpeg_inspect(buf, n, &info);
        (void)kira_jpeg_inspect_strict(buf, n, &info);
    }
}

static void fuzz_svg(uint8_t *buf) {
    static const char seed[] =
        "<svg viewBox=\"0 0 100 100\"><rect x=\"1\" y=\"2\" width=\"10\" height=\"20\" fill=\"#ff00aa\"/></svg>";
    kira_svg_doc_t *doc = (kira_svg_doc_t *)calloc(1U, sizeof(*doc));
    if (!doc) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        kira_svg_doc_init(doc);
        (void)kira_svg_parse(doc, (const char *)buf, n);
        kira_svg_doc_free(doc);
    }
    free(doc);
}

static void fuzz_gguf(uint8_t *buf) {
    static const uint8_t seed[32] = {
        'G', 'G', 'U', 'F', 3U, 0U, 0U, 0U,
        1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U
    };
    kira_gguf_file_t *gguf = (kira_gguf_file_t *)calloc(1U, sizeof(*gguf));
    if (!gguf) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_gguf_parse(buf, n, gguf) == 0) {
            kira_gguf_free(gguf);
        }
    }
    free(gguf);
}

static void fuzz_jsonrpc(uint8_t *buf) {
    static const char seed[] =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"kira_status\",\"params\":{\"a\":[1,true,null,\"hi\\n\"]}}";
    char *unesc = (char *)malloc(FUZZ_MAX_LEN);
    if (!unesc) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN - 1U,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        buf[n] = '\0';
        (void)kira_json_validate_value((const char *)buf, n);
        size_t out_len = 0U;
        (void)kira_json_unescape_str((const char *)buf, n, unesc, FUZZ_MAX_LEN, &out_len);
    }
    free(unesc);
}

int main(void) {
    uint8_t *buf = (uint8_t *)malloc(FUZZ_MAX_LEN + 1U);
    if (!buf) {
        return 1;
    }

    fuzz_elf(buf);
    fuzz_pe(buf);
    fuzz_macho(buf);
    fuzz_plist(buf);
    fuzz_dyld4(buf);
    fuzz_dex(buf);
    fuzz_tar(buf);
    fuzz_zip(buf);
    fuzz_x509(buf);
    fuzz_http(buf);
    fuzz_dns(buf);
    fuzz_toml(buf);
    fuzz_jpeg(buf);
    fuzz_svg(buf);
    fuzz_gguf(buf);
    fuzz_jsonrpc(buf);

    free(buf);
    printf("[security-fuzz] PASS: 16 untrusted-input parsers x %u mutations (%u total inputs) cleanly survived with 0 crashes/ASan/UBSan findings\n",
           FUZZ_ITERS_PER_PARSER, 16U * FUZZ_ITERS_PER_PARSER);
    return 0;
}
