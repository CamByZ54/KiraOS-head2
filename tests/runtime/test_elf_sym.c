#include "kira_elf_sym.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
        g_checks++;                                                          \
    } while (0)

/* 1. Verify exact standard GNU hash and SysV hash test vectors */
static void test_hash_vectors(void) {
    /* GNU hash (djb2: h = 5381; h = h*33 + c) */
    CHECK(kira_elfsym_gnu_hash("") == 5381u);
    CHECK(kira_elfsym_gnu_hash("a") == 177670u);      /* 5381*33 + 97 */
    CHECK(kira_elfsym_gnu_hash("printf") == 0x156b2bb8u);
    CHECK(kira_elfsym_gnu_hash("exit") == 0x7c967e3fu);
    CHECK(kira_elfsym_gnu_hash("malloc") == 0x0d39ad3du);
    CHECK(kira_elfsym_gnu_hash(NULL) == 0u);

    /* System V ABI elf_hash known reference vectors */
    CHECK(kira_elfsym_sysv_hash("") == 0x00000000u);
    CHECK(kira_elfsym_sysv_hash("printf") == 0x077905a6u);
    CHECK(kira_elfsym_sysv_hash("exit") == 0x0006cf04u);
    CHECK(kira_elfsym_sysv_hash("syscall") == 0x0b09985cu);
    CHECK(kira_elfsym_sysv_hash(NULL) == 0u);
    /* SysV hash top 4 bits are always zero */
    CHECK((kira_elfsym_sysv_hash("kira_very_long_dynamic_symbol_name_v280") & 0xF0000000u) == 0u);
}

/* 2. Build a realistic .dynsym/.dynstr/DT_GNU_HASH/DT_HASH image and verify exact resolution */
static void test_build_and_exact_lookup(void) {
    kira_elfsym_builder_t b;
    kira_elfsym_builder_init(&b);

    /* Add unhashed symbols (SHN_UNDEF imports and STB_LOCAL) */
    kira_elfsym_input_t unhashed[] = {
        {"ext_malloc", KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,
         KIRA_ELFSYM_STV_DEFAULT, KIRA_ELFSYM_SHN_UNDEF, 0u, 0u},
        {"ext_free",   KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,
         KIRA_ELFSYM_STV_DEFAULT, KIRA_ELFSYM_SHN_UNDEF, 0u, 0u},
        {"local_helper", KIRA_ELFSYM_STB_LOCAL, KIRA_ELFSYM_STT_FUNC,
         KIRA_ELFSYM_STV_HIDDEN, 1u, 0x1000u, 64u},
    };
    for (size_t i = 0; i < sizeof(unhashed) / sizeof(unhashed[0]); ++i) {
        CHECK(kira_elfsym_builder_add(&b, &unhashed[i]) == KIRA_ELFSYM_OK);
    }

    /* Add exported defined symbols (hashed into DT_GNU_HASH) */
    kira_elfsym_input_t exported[] = {
        {"kira_sched_tick",    KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x401000u, 128u},
        {"kira_ipc_send",      KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x401080u, 256u},
        {"kira_ipc_recv",      KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x401180u, 192u},
        {"kira_mm_alloc_page", KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x401240u, 96u},
        {"kira_mm_free_page",  KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x4012a0u, 80u},
        {"kira_vfs_open",      KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x401300u, 320u},
        {"kira_vfs_read",      KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x401440u, 288u},
        {"kira_vfs_write",     KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_DEFAULT,   1u, 0x401560u, 272u},
        {"kira_net_tx",        KIRA_ELFSYM_STB_WEAK,   KIRA_ELFSYM_STT_FUNC,   KIRA_ELFSYM_STV_PROTECTED, 1u, 0x401680u, 144u},
        {"kira_version_str",   KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_OBJECT, KIRA_ELFSYM_STV_DEFAULT,   2u, 0x602000u, 16u},
        {"kira_boot_flags",    KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_OBJECT, KIRA_ELFSYM_STV_DEFAULT,   2u, 0x602010u, 8u},
        {"kira_tls_errno",     KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_TLS,    KIRA_ELFSYM_STV_DEFAULT,   3u, 0x000000u, 4u},
    };
    const size_t n_exp = sizeof(exported) / sizeof(exported[0]);
    for (size_t i = 0; i < n_exp; ++i) {
        CHECK(kira_elfsym_builder_add(&b, &exported[i]) == KIRA_ELFSYM_OK);
    }

    kira_elfsym_image_t img;
    CHECK(kira_elfsym_builder_build(&b, NULL, &img) == KIRA_ELFSYM_OK);
    CHECK(img.nsyms == (uint32_t)(1u + 3u + n_exp));
    CHECK(img.gnu_hdr.symoffset == 4u); /* index 0 (STN_UNDEF) + 3 unhashed symbols */
    CHECK(img.gnu_hdr.nbuckets >= 1u);
    CHECK(img.gnu_hdr.bloom_size >= 1u);
    CHECK(img.gnu_hdr.bloom_shift == 6u);
    CHECK(img.sysv_hdr.nchain == img.nsyms);

    kira_elfsym_view_t view = kira_elfsym_view_from_image(&img);

    /* Verify every exported symbol resolves identically in both DT_GNU_HASH and DT_HASH */
    for (size_t i = 0; i < n_exp; ++i) {
        uint32_t g_idx = 0u, s_idx = 0u;
        kira_elfsym_sym_t g_sym, s_sym;
        kira_elfsym_lookup_stats_t g_stats, s_stats;

        CHECK(kira_elfsym_lookup_gnu(&view, exported[i].name, &g_idx, &g_sym, &g_stats)
              == KIRA_ELFSYM_OK);
        CHECK(g_stats.used_gnu_hash == true);
        CHECK(g_stats.bloom_rejected == false);
        CHECK(g_stats.chain_probes >= 1u);
        CHECK(g_stats.strcmp_calls == 1u);
        CHECK(g_idx >= img.gnu_hdr.symoffset);
        CHECK(g_sym.st_value == exported[i].value);
        CHECK(g_sym.st_size == exported[i].size);
        CHECK(g_sym.st_shndx == exported[i].shndx);
        CHECK(kira_elfsym_st_bind(g_sym.st_info) == exported[i].bind);
        CHECK(kira_elfsym_st_type(g_sym.st_info) == exported[i].type);
        CHECK(kira_elfsym_st_visibility(g_sym.st_other) == exported[i].visibility);

        CHECK(kira_elfsym_lookup_sysv(&view, exported[i].name, &s_idx, &s_sym, &s_stats)
              == KIRA_ELFSYM_OK);
        CHECK(s_stats.used_gnu_hash == false);
        CHECK(s_idx == g_idx);
        CHECK(s_sym.st_value == g_sym.st_value);

        const char *resolved_name = NULL;
        CHECK(kira_elfsym_get_sym_name(&view, g_idx, &resolved_name) == KIRA_ELFSYM_OK);
        CHECK(strcmp(resolved_name, exported[i].name) == 0);
    }

    /* Unhashed symbols must NOT appear in DT_GNU_HASH, but DO appear in DT_HASH */
    uint32_t idx = 0u;
    CHECK(kira_elfsym_lookup_gnu(&view, "ext_malloc", &idx, NULL, NULL)
          == KIRA_ELFSYM_ERR_NOT_FOUND);
    CHECK(kira_elfsym_lookup_sysv(&view, "ext_malloc", &idx, NULL, NULL)
          == KIRA_ELFSYM_OK);
    CHECK(idx >= 1u && idx < img.gnu_hdr.symoffset);

    /* Unified lookup prefers DT_GNU_HASH, falls back to DT_HASH when gnu_hash is NULL */
    kira_elfsym_lookup_stats_t u_stats;
    CHECK(kira_elfsym_lookup(&view, "kira_ipc_send", &idx, NULL, &u_stats) == KIRA_ELFSYM_OK);
    CHECK(u_stats.used_gnu_hash == true);

    kira_elfsym_view_t sysv_only = view;
    sysv_only.gnu_hash     = NULL;
    sysv_only.gnu_hash_len = 0u;
    CHECK(kira_elfsym_lookup(&sysv_only, "kira_ipc_send", &idx, NULL, &u_stats) == KIRA_ELFSYM_OK);
    CHECK(u_stats.used_gnu_hash == false);

    kira_elfsym_image_free(&img);
    kira_elfsym_builder_free(&b);
}

/* 3. Verify O(1) 64-bit Bloom filter fast rejection for missing symbols */
static void test_bloom_fast_rejection(void) {
    kira_elfsym_builder_t b;
    kira_elfsym_builder_init(&b);

    char name_buf[64];
    for (int i = 0; i < 64; ++i) {
        snprintf(name_buf, sizeof(name_buf), "kira_present_sym_%03d", i);
        kira_elfsym_input_t in = {
            name_buf, KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,
            KIRA_ELFSYM_STV_DEFAULT, 1u, 0x800000u + (uint64_t)i * 16u, 16u
        };
        CHECK(kira_elfsym_builder_add(&b, &in) == KIRA_ELFSYM_OK);
    }

    /* Generous bloom filter (32 * 64 = 2048 bits for 64 symbols -> >99% rejection) */
    kira_elfsym_build_opts_t opts = {
        .gnu_nbuckets    = 32u,
        .gnu_bloom_size  = 32u,
        .gnu_bloom_shift = 6u,
        .sysv_nbucket    = 32u
    };
    kira_elfsym_image_t img;
    CHECK(kira_elfsym_builder_build(&b, &opts, &img) == KIRA_ELFSYM_OK);
    kira_elfsym_view_t view = kira_elfsym_view_from_image(&img);

    int bloom_rejected_count = 0;
    const int total_missing  = 200;
    for (int i = 0; i < total_missing; ++i) {
        snprintf(name_buf, sizeof(name_buf), "kira_missing_symbol_probe_%04d", i);
        kira_elfsym_lookup_stats_t stats;
        int rc = kira_elfsym_lookup_gnu(&view, name_buf, NULL, NULL, &stats);
        CHECK(rc == KIRA_ELFSYM_ERR_NOT_FOUND);
        if (stats.bloom_rejected) {
            CHECK(stats.chain_probes == 0u);
            CHECK(stats.strcmp_calls == 0u);
            bloom_rejected_count++;
        }
    }
    /* Vast majority must be rejected in O(1) by bloom filter with 0 chain probes */
    CHECK(bloom_rejected_count >= 180);

    kira_elfsym_image_free(&img);
    kira_elfsym_builder_free(&b);
}

/* 4. Force bucket collisions AND exact 32-bit hash-collision chain traversal */
static void test_collision_chain_traversal(void) {
    kira_elfsym_builder_t b;
    kira_elfsym_builder_init(&b);

    CHECK(kira_elfsym_gnu_hash("Ab") == kira_elfsym_gnu_hash("BA"));
    CHECK(kira_elfsym_gnu_hash("kira_Ab_sym") == kira_elfsym_gnu_hash("kira_BA_sym"));

    const char *names[] = {
        "chain_alpha",
        "kira_Ab_sym",
        "chain_beta",
        "kira_BA_sym",
        "chain_gamma",
        "chain_delta",
    };
    const size_t n = sizeof(names) / sizeof(names[0]);
    for (size_t i = 0; i < n; ++i) {
        kira_elfsym_input_t in = {
            names[i], KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,
            KIRA_ELFSYM_STV_DEFAULT, 1u, 0x900000u + (uint64_t)i * 0x100u, 32u
        };
        CHECK(kira_elfsym_builder_add(&b, &in) == KIRA_ELFSYM_OK);
    }

    kira_elfsym_build_opts_t opts = {
        .gnu_nbuckets    = 1u, /* Force ALL 6 symbols into bucket 0 */
        .gnu_bloom_size  = 1u,
        .gnu_bloom_shift = 6u,
        .sysv_nbucket    = 1u  /* Force ALL 6 symbols into SysV bucket 0 */
    };
    kira_elfsym_image_t img;
    CHECK(kira_elfsym_builder_build(&b, &opts, &img) == KIRA_ELFSYM_OK);
    kira_elfsym_view_t view = kira_elfsym_view_from_image(&img);

    /* Verify exact resolution of both colliding symbols in DT_GNU_HASH */
    uint32_t idx_ab = 0u, idx_ba = 0u;
    kira_elfsym_sym_t sym_ab, sym_ba;
    kira_elfsym_lookup_stats_t st_ab, st_ba;

    CHECK(kira_elfsym_lookup_gnu(&view, "kira_Ab_sym", &idx_ab, &sym_ab, &st_ab)
          == KIRA_ELFSYM_OK);
    CHECK(sym_ab.st_value == 0x900100u);
    CHECK(st_ab.chain_probes == 2u); /* 2nd in bucket 0 */
    CHECK(st_ab.strcmp_calls == 1u);

    CHECK(kira_elfsym_lookup_gnu(&view, "kira_BA_sym", &idx_ba, &sym_ba, &st_ba)
          == KIRA_ELFSYM_OK);
    CHECK(sym_ba.st_value == 0x900300u);
    CHECK(idx_ba != idx_ab);
    CHECK(st_ba.chain_probes == 4u); /* Walked past alpha, Ab, beta, matched BA */
    CHECK(st_ba.strcmp_calls == 2u); /* Compared against Ab (hash match!), then BA */

    /* Lookup last symbol in bucket 0 -> traverses entire chain, only 1 strcmp */
    kira_elfsym_sym_t sym_delta;
    kira_elfsym_lookup_stats_t st_delta;
    CHECK(kira_elfsym_lookup_gnu(&view, "chain_delta", NULL, &sym_delta, &st_delta)
          == KIRA_ELFSYM_OK);
    CHECK(sym_delta.st_value == 0x900500u);
    CHECK(st_delta.chain_probes == 6u);
    CHECK(st_delta.strcmp_calls == 1u);

    /* Missing symbol with SAME exact 32-bit GNU hash as "kira_Ab_sym" */
    CHECK(kira_elfsym_gnu_hash("kira_C _sym") == kira_elfsym_gnu_hash("kira_Ab_sym"));
    kira_elfsym_lookup_stats_t st_miss;
    CHECK(kira_elfsym_lookup_gnu(&view, "kira_C _sym", NULL, NULL, &st_miss)
          == KIRA_ELFSYM_ERR_NOT_FOUND);
    CHECK(st_miss.bloom_rejected == false);
    CHECK(st_miss.chain_probes == 6u); /* Reached bit-0 sentinel at entry 6 */
    CHECK(st_miss.strcmp_calls == 2u); /* Checked against Ab and BA, rejected both */

    /* Verify SysV single-bucket collision chain resolves all 6 symbols too */
    for (size_t i = 0; i < n; ++i) {
        kira_elfsym_sym_t s_sym;
        CHECK(kira_elfsym_lookup_sysv(&view, names[i], NULL, &s_sym, NULL)
              == KIRA_ELFSYM_OK);
        CHECK(s_sym.st_value == 0x900000u + (uint64_t)i * 0x100u);
    }
    CHECK(kira_elfsym_lookup_sysv(&view, "kira_C _sym", NULL, NULL, NULL)
          == KIRA_ELFSYM_ERR_NOT_FOUND);

    kira_elfsym_image_free(&img);
    kira_elfsym_builder_free(&b);
}

/* 5. Verify bounds & corruption resilience (truncated tables, SysV cycles, unterminated dynstr, overflow headers) */
static void test_corrupt_and_bounds(void) {
    uint8_t tiny[4] = {0};
    kira_elfsym_gnu_header_t gh;
    kira_elfsym_sysv_header_t sh;
    CHECK(kira_elfsym_parse_gnu_header(tiny, sizeof(tiny), &gh) == KIRA_ELFSYM_ERR_BOUNDS);
    CHECK(kira_elfsym_parse_sysv_header(tiny, sizeof(tiny), &sh) == KIRA_ELFSYM_ERR_BOUNDS);

    /* Build a valid image, then inject a cycle into DT_HASH chain to verify cycle guard */
    kira_elfsym_builder_t b;
    kira_elfsym_builder_init(&b);
    kira_elfsym_input_t s1 = {
        "sym_one", KIRA_ELFSYM_STB_GLOBAL, KIRA_ELFSYM_STT_FUNC,
        KIRA_ELFSYM_STV_DEFAULT, 1u, 0x1000u, 8u
    };
    CHECK(kira_elfsym_builder_add(&b, &s1) == KIRA_ELFSYM_OK);
    kira_elfsym_build_opts_t opts = {1u, 1u, 6u, 1u};
    kira_elfsym_image_t img;
    CHECK(kira_elfsym_builder_build(&b, &opts, &img) == KIRA_ELFSYM_OK);

    /* Regression: unterminated .dynstr must return KIRA_ELFSYM_ERR_CORRUPT without OOB read */
    uint8_t *bad_dynstr = (uint8_t *)malloc(img.dynstr_len);
    CHECK(bad_dynstr != NULL);
    memcpy(bad_dynstr, img.dynstr, img.dynstr_len);
    bad_dynstr[img.dynstr_len - 1u] = 'X'; /* overwrite trailing NUL */
    kira_elfsym_view_t unterminated_view = kira_elfsym_view_from_image(&img);
    unterminated_view.dynstr = bad_dynstr;
    CHECK(kira_elfsym_lookup_gnu(&unterminated_view, "sym_one", NULL, NULL, NULL)
          == KIRA_ELFSYM_ERR_CORRUPT);
    CHECK(kira_elfsym_lookup_sysv(&unterminated_view, "sym_one", NULL, NULL, NULL)
          == KIRA_ELFSYM_ERR_CORRUPT);
    const char *nm_ptr = NULL;
    CHECK(kira_elfsym_get_sym_name(&unterminated_view, 1u, &nm_ptr)
          == KIRA_ELFSYM_ERR_CORRUPT);
    free(bad_dynstr);

    /* Regression: overflowing GNU / SysV hash header extents must fail bounds check safely */
    uint8_t bad_gnu_hdr[16] = {
        0xFFu, 0xFFu, 0xFFu, 0x3Fu, /* nbuckets = 0x3FFFFFFF */
        0x01u, 0x00u, 0x00u, 0x00u, /* symoffset = 1 */
        0xFFu, 0xFFu, 0xFFu, 0x3Fu, /* bloom_size = 0x3FFFFFFF */
        0x06u, 0x00u, 0x00u, 0x00u  /* bloom_shift = 6 */
    };
    kira_elfsym_view_t ovf_view = kira_elfsym_view_from_image(&img);
    ovf_view.gnu_hash     = bad_gnu_hdr;
    ovf_view.gnu_hash_len = sizeof(bad_gnu_hdr);
    int g_rc = kira_elfsym_lookup_gnu(&ovf_view, "sym_one", NULL, NULL, NULL);
    CHECK(g_rc == KIRA_ELFSYM_ERR_BOUNDS || g_rc == KIRA_ELFSYM_ERR_OVERFLOW);

    uint8_t bad_sysv_hdr[8] = {
        0xFFu, 0xFFu, 0xFFu, 0x3Fu, /* nbucket = 0x3FFFFFFF */
        0xFFu, 0xFFu, 0xFFu, 0x3Fu  /* nchain  = 0x3FFFFFFF */
    };
    ovf_view.sysv_hash     = bad_sysv_hdr;
    ovf_view.sysv_hash_len = sizeof(bad_sysv_hdr);
    int s_rc = kira_elfsym_lookup_sysv(&ovf_view, "sym_one", NULL, NULL, NULL);
    CHECK(s_rc == KIRA_ELFSYM_ERR_BOUNDS || s_rc == KIRA_ELFSYM_ERR_OVERFLOW);

    /* Point chain[1] -> 1 (self-loop) */
    size_t chain1_off = KIRA_ELFSYM_SYSV_HEADER_SIZE + 4u + 4u;
    img.sysv_hash[chain1_off + 0] = 1u;
    img.sysv_hash[chain1_off + 1] = 0u;
    img.sysv_hash[chain1_off + 2] = 0u;
    img.sysv_hash[chain1_off + 3] = 0u;

    kira_elfsym_view_t view = kira_elfsym_view_from_image(&img);
    CHECK(kira_elfsym_lookup_sysv(&view, "nonexistent", NULL, NULL, NULL)
          == KIRA_ELFSYM_ERR_CORRUPT);

    CHECK(kira_elfsym_strerror(KIRA_ELFSYM_OK) != NULL);
    CHECK(kira_elfsym_strerror(KIRA_ELFSYM_ERR_NOT_FOUND) != NULL);

    kira_elfsym_image_free(&img);
    kira_elfsym_builder_free(&b);
}

int main(void) {
    test_hash_vectors();
    test_build_and_exact_lookup();
    test_bloom_fast_rejection();
    test_collision_chain_traversal();
    test_corrupt_and_bounds();

    printf("PASS: test_elf_sym (%d checks: GNU/SysV hashes, DT_GNU_HASH & DT_HASH builder, O(1) bloom rejection, collision chains, unterminated dynstr & overflow guards)\n",
           g_checks);
    return 0;
}
