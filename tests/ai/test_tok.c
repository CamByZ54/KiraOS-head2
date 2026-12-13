#include "kira_tok.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v1.0.0 Local AI Byte-Level BPE Tokenizer & Context Window Manager Tests
 * Pure C11 standalone verification suite.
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

static int verify_roundtrip(const kira_tok_t *tok,
                            const uint8_t *src,
                            size_t src_len,
                            uint32_t enc_flags,
                            int expect_compress)
{
    size_t enc_cap = src_len + 4U;
    kira_tok_id_t *ids = (kira_tok_id_t *)malloc(enc_cap * sizeof(kira_tok_id_t));
    uint8_t *dec = (uint8_t *)malloc(src_len > 0U ? src_len : 1U);
    CHECK(ids != NULL && dec != NULL, "allocate roundtrip buffers");

    size_t num_ids = 0U;
    int rc = kira_tok_encode(tok, src, src_len, enc_flags, ids, enc_cap, &num_ids);
    CHECK(rc == KIRA_TOK_OK, "kira_tok_encode succeeded");

    if (expect_compress) {
        size_t extra = ((enc_flags & KIRA_TOK_ENC_ADD_BOS) ? 1U : 0U) +
                       ((enc_flags & KIRA_TOK_ENC_ADD_EOS) ? 1U : 0U);
        CHECK(num_ids - extra < src_len, "BPE merges compressed token count");
    }

    size_t dec_len = 0U;
    rc = kira_tok_decode(tok, ids, num_ids, KIRA_TOK_DEC_NONE, dec, src_len, &dec_len);
    CHECK(rc == KIRA_TOK_OK, "kira_tok_decode succeeded");
    CHECK(dec_len == src_len, "decoded byte length matches original");
    if (src_len > 0U) {
        CHECK(memcmp(src, dec, src_len) == 0, "lossless byte-for-byte roundtrip");
    }

    free(ids);
    free(dec);
    return 1;
}

static int test_init_and_special_tokens(void)
{
    kira_tok_t tok;
    CHECK(kira_tok_init(NULL) == KIRA_TOK_ERR_ARGS, "init(NULL) rejects");
    CHECK(kira_tok_vocab_size(NULL) == 0U, "vocab_size(NULL) == 0");
    CHECK(kira_tok_init(&tok) == KIRA_TOK_OK, "init succeeds");
    CHECK(kira_tok_vocab_size(&tok) == KIRA_TOK_FIRST_MERGE,
          "initial vocab is 256 bytes + 3 special tokens");

    CHECK(kira_tok_is_special(KIRA_TOK_PAD), "PAD is special");
    CHECK(kira_tok_is_special(KIRA_TOK_BOS), "BOS is special");
    CHECK(kira_tok_is_special(KIRA_TOK_EOS), "EOS is special");
    CHECK(!kira_tok_is_special((kira_tok_id_t)'A'), "ASCII byte is not special");
    CHECK(!kira_tok_is_special(KIRA_TOK_FIRST_MERGE), "merge token is not special");

    /* Special tokens cannot be used inside merge rules */
    CHECK(kira_tok_add_merge(&tok, KIRA_TOK_BOS, (kira_tok_id_t)'a', NULL) ==
          KIRA_TOK_ERR_INVALID_TOKEN, "reject BOS in merge");
    CHECK(kira_tok_add_merge(&tok, (kira_tok_id_t)'a', KIRA_TOK_EOS, NULL) ==
          KIRA_TOK_ERR_INVALID_TOKEN, "reject EOS in merge");
    CHECK(kira_tok_add_merge(&tok, KIRA_TOK_PAD, KIRA_TOK_PAD, NULL) ==
          KIRA_TOK_ERR_INVALID_TOKEN, "reject PAD in merge");
    CHECK(kira_tok_add_merge(&tok, 9999U, (kira_tok_id_t)'a', NULL) ==
          KIRA_TOK_ERR_INVALID_TOKEN, "reject out-of-range token in merge");

    return 1;
}

static int test_byte_level_no_merges_roundtrip(void)
{
    kira_tok_t tok;
    CHECK(kira_tok_init(&tok) == KIRA_TOK_OK, "init");

    /* All 256 byte values 0x00..0xFF */
    uint8_t all_bytes[256];
    for (size_t i = 0U; i < 256U; ++i) {
        all_bytes[i] = (uint8_t)i;
    }
    CHECK(verify_roundtrip(&tok, all_bytes, sizeof(all_bytes),
                           KIRA_TOK_ENC_NONE, 0),
          "all 256 raw bytes roundtrip");
    CHECK(verify_roundtrip(&tok, all_bytes, sizeof(all_bytes),
                           KIRA_TOK_ENC_ADD_BOS | KIRA_TOK_ENC_ADD_EOS, 0),
          "all 256 raw bytes roundtrip with BOS/EOS");

    /* Empty input */
    kira_tok_id_t ids[4];
    size_t n = 99U;
    CHECK(kira_tok_encode(&tok, NULL, 0U, KIRA_TOK_ENC_NONE, ids, 4U, &n) == KIRA_TOK_OK,
          "empty encode without special tokens");
    CHECK(n == 0U, "empty encode yields 0 tokens");

    CHECK(kira_tok_encode(&tok, NULL, 0U,
                          KIRA_TOK_ENC_ADD_BOS | KIRA_TOK_ENC_ADD_EOS,
                          ids, 4U, &n) == KIRA_TOK_OK,
          "empty encode with BOS/EOS");
    CHECK(n == 2U && ids[0] == KIRA_TOK_BOS && ids[1] == KIRA_TOK_EOS,
          "empty encode emits [BOS, EOS]");

    uint8_t dec[4];
    size_t dec_len = 99U;
    CHECK(kira_tok_decode(&tok, ids, n, KIRA_TOK_DEC_NONE, dec, 4U, &dec_len) == KIRA_TOK_OK,
          "decode [BOS, EOS]");
    CHECK(dec_len == 0U, "decoded [BOS, EOS] has 0 bytes");

    return 1;
}

static int test_bpe_merges_and_priority(void)
{
    kira_tok_t tok;
    CHECK(kira_tok_init(&tok) == KIRA_TOK_OK, "init");

    /* Build hierarchical merges for "kira" and " the " */
    kira_tok_id_t id_ki = 0U, id_ra = 0U, id_kira = 0U;
    kira_tok_id_t id_th = 0U, id_the = 0U;

    CHECK(kira_tok_add_merge(&tok, 'k', 'i', &id_ki) == KIRA_TOK_OK, "add k+i");
    CHECK(id_ki == KIRA_TOK_FIRST_MERGE, "first merge ID");
    CHECK(kira_tok_add_merge(&tok, 'r', 'a', &id_ra) == KIRA_TOK_OK, "add r+a");
    CHECK(kira_tok_add_merge(&tok, id_ki, id_ra, &id_kira) == KIRA_TOK_OK, "add ki+ra -> kira");
    CHECK(kira_tok_add_merge(&tok, 't', 'h', &id_th) == KIRA_TOK_OK, "add t+h");
    CHECK(kira_tok_add_merge(&tok, id_th, 'e', &id_the) == KIRA_TOK_OK, "add th+e -> the");

    /* Duplicate rejection */
    CHECK(kira_tok_add_merge(&tok, 'k', 'i', NULL) == KIRA_TOK_ERR_DUPLICATE,
          "duplicate merge rejected");

    /* Lookup check */
    kira_tok_id_t found = 0U;
    CHECK(kira_tok_find_merge(&tok, id_ki, id_ra, &found) && found == id_kira,
          "find_merge locates kira");
    CHECK(!kira_tok_find_merge(&tok, 'x', 'y', &found), "find_merge misses unknown pair");

    /* Encode "kira the kira" -> 13 bytes should compress to 5 tokens: [kira, ' ', the, ' ', kira] */
    const char *text = "kira the kira";
    kira_tok_id_t ids[32];
    size_t n = 0U;
    CHECK(kira_tok_encode(&tok, (const uint8_t *)text, strlen(text),
                          KIRA_TOK_ENC_NONE, ids, 32U, &n) == KIRA_TOK_OK,
          "encode 'kira the kira'");
    CHECK(n == 5U, "13 bytes compressed to 5 tokens");
    CHECK(ids[0] == id_kira && ids[1] == (kira_tok_id_t)' ' &&
          ids[2] == id_the && ids[3] == (kira_tok_id_t)' ' &&
          ids[4] == id_kira,
          "exact expected merged token sequence");

    /* Verify roundtrip */
    CHECK(verify_roundtrip(&tok, (const uint8_t *)text, strlen(text),
                           KIRA_TOK_ENC_ADD_BOS | KIRA_TOK_ENC_ADD_EOS, 1),
          "compressed text lossless roundtrip");

    /* Verify rank priority: on "aba", if (b, a) has lower rank than (a, b),
     * (b, a) must merge first instead of (a, b). */
    kira_tok_t prio;
    CHECK(kira_tok_init(&prio) == KIRA_TOK_OK, "init prio");
    kira_tok_id_t id_ba = 0U, id_ab = 0U;
    CHECK(kira_tok_add_merge(&prio, 'b', 'a', &id_ba) == KIRA_TOK_OK, "rank 0: b+a");
    CHECK(kira_tok_add_merge(&prio, 'a', 'b', &id_ab) == KIRA_TOK_OK, "rank 1: a+b");

    const char *aba = "aba";
    CHECK(kira_tok_encode(&prio, (const uint8_t *)aba, 3U,
                          KIRA_TOK_ENC_NONE, ids, 32U, &n) == KIRA_TOK_OK,
          "encode aba");
    CHECK(n == 2U && ids[0] == (kira_tok_id_t)'a' && ids[1] == id_ba,
          "lower-rank merge (b,a) wins over (a,b)");

    /* Overlapping identical bytes "aaa" with (a,a)->aa must merge left-to-right: [aa, a] */
    kira_tok_t rep;
    CHECK(kira_tok_init(&rep) == KIRA_TOK_OK, "init rep");
    kira_tok_id_t id_aa = 0U;
    CHECK(kira_tok_add_merge(&rep, 'a', 'a', &id_aa) == KIRA_TOK_OK, "add a+a");
    const char *aaa = "aaa";
    CHECK(kira_tok_encode(&rep, (const uint8_t *)aaa, 3U,
                          KIRA_TOK_ENC_NONE, ids, 32U, &n) == KIRA_TOK_OK,
          "encode aaa");
    CHECK(n == 2U && ids[0] == id_aa && ids[1] == (kira_tok_id_t)'a',
          "aaa merges left-to-right into [aa, a]");

    return 1;
}

static int test_utf8_and_large_input(void)
{
    kira_tok_t tok;
    CHECK(kira_tok_init(&tok) == KIRA_TOK_OK, "init");

    /* Multi-byte UTF-8 (Latin, Devanagari, CJK, Emoji) + repeated ASCII */
    const uint8_t utf8_sample[] =
        "KiraOS v1.0.0 local AI: namaste \xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87 "
        "\xE4\xB8\x96\xE7\x95\x8C \xF0\x9F\x9A\x80 KiraOS KiraOS KiraOS";

    /* Add merges across both ASCII and multi-byte UTF-8 sequences */
    kira_tok_id_t id_Ki = 0U, id_ra = 0U, id_OS = 0U, id_Kira = 0U, id_KiraOS = 0U;
    kira_tok_id_t id_dev = 0U;
    CHECK(kira_tok_add_merge(&tok, 'K', 'i', &id_Ki) == KIRA_TOK_OK, "K+i");
    CHECK(kira_tok_add_merge(&tok, 'r', 'a', &id_ra) == KIRA_TOK_OK, "r+a");
    CHECK(kira_tok_add_merge(&tok, 'O', 'S', &id_OS) == KIRA_TOK_OK, "O+S");
    CHECK(kira_tok_add_merge(&tok, id_Ki, id_ra, &id_Kira) == KIRA_TOK_OK, "Ki+ra");
    CHECK(kira_tok_add_merge(&tok, id_Kira, id_OS, &id_KiraOS) == KIRA_TOK_OK, "Kira+OS");
    CHECK(kira_tok_add_merge(&tok, 0xE0U, 0xA4U, &id_dev) == KIRA_TOK_OK, "UTF-8 Devanagari prefix merge");

    CHECK(verify_roundtrip(&tok, utf8_sample, sizeof(utf8_sample) - 1U,
                           KIRA_TOK_ENC_ADD_BOS | KIRA_TOK_ENC_ADD_EOS, 1),
          "UTF-8 + ASCII roundtrip and compression");

    /* Large input > KIRA_TOK_STACK_SCRATCH (2500 bytes) to exercise heap path */
    size_t big_len = 2500U;
    uint8_t *big = (uint8_t *)malloc(big_len);
    CHECK(big != NULL, "alloc large buffer");
    for (size_t i = 0U; i < big_len; ++i) {
        big[i] = (uint8_t)("KiraOS "[i % 7U]);
    }
    CHECK(verify_roundtrip(&tok, big, big_len, KIRA_TOK_ENC_NONE, 1),
          "large heap-path input compresses and roundtrips losslessly");
    free(big);

    return 1;
}

static int test_decode_special_and_bounds(void)
{
    kira_tok_t tok;
    CHECK(kira_tok_init(&tok) == KIRA_TOK_OK, "init");

    kira_tok_id_t seq[] = {
        KIRA_TOK_BOS, 'O', 'K', KIRA_TOK_PAD, KIRA_TOK_EOS, 'X', 'Y'
    };
    uint8_t out[16];
    size_t out_len = 0U;

    /* Default decode skips BOS/PAD/EOS and decodes all payload tokens */
    CHECK(kira_tok_decode(&tok, seq, 7U, KIRA_TOK_DEC_NONE,
                          out, sizeof(out), &out_len) == KIRA_TOK_OK,
          "decode skipping specials");
    CHECK(out_len == 4U && memcmp(out, "OKXY", 4U) == 0,
          "decoded bytes match OKXY");

    /* STOP_AT_EOS halts at EOS */
    CHECK(kira_tok_decode(&tok, seq, 7U, KIRA_TOK_DEC_STOP_AT_EOS,
                          out, sizeof(out), &out_len) == KIRA_TOK_OK,
          "decode stop at EOS");
    CHECK(out_len == 2U && memcmp(out, "OK", 2U) == 0,
          "STOP_AT_EOS stopped before XY");

    /* Buffer too small reports exact required size */
    CHECK(kira_tok_decode(&tok, seq, 7U, KIRA_TOK_DEC_NONE,
                          out, 2U, &out_len) == KIRA_TOK_ERR_BUF_TOO_SMALL,
          "decode detects small buffer");
    CHECK(out_len == 4U, "decode reports required length");

    /* Invalid token ID rejected */
    kira_tok_id_t bad[] = { 'A', 99999U };
    CHECK(kira_tok_decode(&tok, bad, 2U, KIRA_TOK_DEC_NONE,
                          out, sizeof(out), &out_len) == KIRA_TOK_ERR_INVALID_TOKEN,
          "decode rejects invalid token ID");

    /* Encode buffer too small reports exact compressed required size */
    kira_tok_id_t id_ab = 0U;
    CHECK(kira_tok_add_merge(&tok, 'a', 'b', &id_ab) == KIRA_TOK_OK, "add a+b");
    const uint8_t abab[] = "abab";
    kira_tok_id_t small_ids[2];
    size_t req = 0U;
    CHECK(kira_tok_encode(&tok, abab, 4U, KIRA_TOK_ENC_NONE,
                          small_ids, 1U, &req) == KIRA_TOK_ERR_BUF_TOO_SMALL,
          "encode reports BUF_TOO_SMALL");
    CHECK(req == 2U, "encode reports post-merge required length (2)");
    CHECK(kira_tok_encode(&tok, abab, 4U, KIRA_TOK_ENC_NONE,
                          small_ids, 2U, &req) == KIRA_TOK_OK,
          "encode succeeds when out_cap == post-merge length (even if < input_len)");
    CHECK(req == 2U && small_ids[0] == id_ab && small_ids[1] == id_ab,
          "encoded [ab, ab]");

    return 1;
}

static int test_sliding_window_context_trimmer(void)
{
    /* Context: [BOS, S0, S1, M0, M1, M2, M3, M4, M5, EOS] (10 tokens) */
    kira_tok_id_t ctx[10] = {
        KIRA_TOK_BOS, 10U, 11U, 20U, 21U, 22U, 23U, 24U, 25U, KIRA_TOK_EOS
    };
    kira_tok_id_t out[10];
    size_t out_len = 0U;
    kira_tok_trim_stats_t stats;

    /* Case 1: Fits within budget (max=12, keep_prefix=3) -> no drop */
    CHECK(kira_tok_trim_context(ctx, 10U, 12U, 3U, out, 10U, &out_len, &stats) == KIRA_TOK_OK,
          "trim within budget");
    CHECK(out_len == 10U && stats.dropped_tokens == 0U &&
          stats.kept_prefix == 3U && stats.kept_suffix == 7U,
          "no tokens dropped when under budget");
    CHECK(memcmp(ctx, out, sizeof(ctx)) == 0, "untrimmed copy identical");

    /* Case 2: Exceeds budget (max=6, keep_prefix=3) -> keep [BOS, 10, 11] + [24, 25, EOS] */
    CHECK(kira_tok_trim_context(ctx, 10U, 6U, 3U, out, 10U, &out_len, &stats) == KIRA_TOK_OK,
          "trim to budget=6 with keep_prefix=3");
    CHECK(out_len == 6U && stats.input_tokens == 10U && stats.output_tokens == 6U &&
          stats.dropped_tokens == 4U && stats.kept_prefix == 3U && stats.kept_suffix == 3U,
          "trim stats accurate");
    kira_tok_id_t expected[6] = {
        KIRA_TOK_BOS, 10U, 11U, 24U, 25U, KIRA_TOK_EOS
    };
    CHECK(memcmp(out, expected, sizeof(expected)) == 0,
          "pinned prefix + recent sliding-window suffix preserved");

    /* Case 3: Pure sliding window (keep_prefix=0, max=4) -> last 4 tokens */
    CHECK(kira_tok_trim_context(ctx, 10U, 4U, 0U, out, 10U, &out_len, &stats) == KIRA_TOK_OK,
          "pure sliding window trim");
    CHECK(out_len == 4U && stats.dropped_tokens == 6U &&
          stats.kept_prefix == 0U && stats.kept_suffix == 4U,
          "pure sliding window stats");
    CHECK(out[0] == 23U && out[1] == 24U && out[2] == 25U && out[3] == KIRA_TOK_EOS,
          "pure sliding window retains newest 4 tokens");

    /* Case 4: In-place trimming (out_tokens == tokens) */
    kira_tok_id_t inplace[10];
    memcpy(inplace, ctx, sizeof(ctx));
    CHECK(kira_tok_trim_context(inplace, 10U, 6U, 3U, inplace, 10U, &out_len, &stats) == KIRA_TOK_OK,
          "in-place trim succeeds");
    CHECK(out_len == 6U && memcmp(inplace, expected, sizeof(expected)) == 0,
          "in-place trim matches out-of-place result");

    /* Case 5: Error handling (keep_prefix > max_tokens, small buffer, max_tokens == 0) */
    CHECK(kira_tok_trim_context(ctx, 10U, 4U, 5U, out, 10U, &out_len, NULL) == KIRA_TOK_ERR_ARGS,
          "reject keep_prefix > max_tokens");
    CHECK(kira_tok_trim_context(ctx, 10U, 6U, 3U, out, 5U, &out_len, NULL) == KIRA_TOK_ERR_BUF_TOO_SMALL,
          "detect small output buffer");
    CHECK(out_len == 6U, "reports required output length");
    CHECK(kira_tok_trim_context(ctx, 10U, 0U, 0U, NULL, 0U, &out_len, &stats) == KIRA_TOK_OK,
          "zero budget trims to 0");
    CHECK(out_len == 0U && stats.dropped_tokens == 10U, "zero budget drops all 10 tokens");

    /* Case 6: Padding with KIRA_TOK_PAD */
    kira_tok_id_t padded[8];
    CHECK(kira_tok_pad(expected, 6U, 8U, padded, 8U, &out_len) == KIRA_TOK_OK,
          "pad 6 tokens to 8");
    CHECK(out_len == 8U && padded[6] == KIRA_TOK_PAD && padded[7] == KIRA_TOK_PAD,
          "trailing PAD tokens added");

    return 1;
}

static int test_hardening_merge_cycles_and_buffers(void)
{
    kira_tok_t tok;
    CHECK(kira_tok_init(&tok) == KIRA_TOK_OK, "init hardening tok");

    /* Reject self-referential next token ID during add_merge */
    CHECK(kira_tok_add_merge(&tok, KIRA_TOK_FIRST_MERGE, 'a', NULL) ==
          KIRA_TOK_ERR_INVALID_TOKEN,
          "add_merge rejects self-referential ID == vocab_size");
    CHECK(kira_tok_add_merge(&tok, 'a', KIRA_TOK_FIRST_MERGE, NULL) ==
          KIRA_TOK_ERR_INVALID_TOKEN,
          "add_merge rejects right == vocab_size");

    kira_tok_id_t id0 = 0U, id1 = 0U;
    CHECK(kira_tok_add_merge(&tok, 'a', 'b', &id0) == KIRA_TOK_OK, "add a+b");
    CHECK(kira_tok_add_merge(&tok, 'c', 'd', &id1) == KIRA_TOK_OK, "add c+d");

    uint8_t out[32];
    size_t out_len = 0U;

    /* 1. Self-referential merge cycle in merges[0] must fail cleanly in decode */
    kira_tok_t bad_self = tok;
    bad_self.merges[0].left = id0;
    CHECK(kira_tok_decode(&bad_self, &id0, 1U, KIRA_TOK_DEC_NONE,
                          out, sizeof(out), &out_len) == KIRA_TOK_ERR_INVALID_TOKEN,
          "decode rejects self-referential merge entry");

    /* 2. Mutual 2-node merge cycle (id0 -> id1, id1 -> id0) must fail cleanly */
    kira_tok_t bad_cycle = tok;
    bad_cycle.merges[0].left = id1;
    bad_cycle.merges[1].left = id0;
    CHECK(kira_tok_decode(&bad_cycle, &id1, 1U, KIRA_TOK_DEC_NONE,
                          out, sizeof(out), &out_len) == KIRA_TOK_ERR_INVALID_TOKEN,
          "decode rejects mutual merge cycle");

    /* 3. Out-of-range child token in merge table must fail cleanly */
    kira_tok_t bad_oob = tok;
    bad_oob.merges[0].right = 99999U;
    CHECK(kira_tok_decode(&bad_oob, &id0, 1U, KIRA_TOK_DEC_NONE,
                          out, sizeof(out), &out_len) == KIRA_TOK_ERR_INVALID_TOKEN,
          "decode rejects out-of-range merge child");

    /* 4. Special token embedded inside merge table must fail cleanly (no underflow) */
    kira_tok_t bad_spec = tok;
    bad_spec.merges[0].left = KIRA_TOK_BOS;
    CHECK(kira_tok_decode(&bad_spec, &id0, 1U, KIRA_TOK_DEC_NONE,
                          out, sizeof(out), &out_len) == KIRA_TOK_ERR_INVALID_TOKEN,
          "decode rejects special token inside merge rule");

    /* 5. Corrupted vocab_size / num_merges mismatch rejected */
    kira_tok_t bad_meta = tok;
    bad_meta.vocab_size = KIRA_TOK_FIRST_MERGE + 100U;
    CHECK(kira_tok_add_merge(&bad_meta, 'e', 'f', NULL) == KIRA_TOK_ERR_ARGS,
          "add_merge rejects corrupted vocab_size");
    CHECK(kira_tok_decode(&bad_meta, &id0, 1U, KIRA_TOK_DEC_NONE,
                          out, sizeof(out), &out_len) == KIRA_TOK_ERR_ARGS,
          "decode rejects corrupted vocab_size");
    CHECK(kira_tok_encode(&bad_meta, (const uint8_t *)"ab", 2U, KIRA_TOK_ENC_NONE,
                          NULL, 0U, &out_len) == KIRA_TOK_ERR_ARGS,
          "encode rejects corrupted vocab_size");
    CHECK(!kira_tok_find_merge(&bad_meta, 'a', 'b', NULL),
          "find_merge returns false on corrupted vocab_size");

    /* 6. NULL and zero-cap output buffer guards across encode/decode/trim/pad */
    const uint8_t msg[] = "abcd";
    size_t n = 99U;
    CHECK(kira_tok_encode(&tok, msg, 4U, KIRA_TOK_ENC_NONE, NULL, 4U, &n) ==
          KIRA_TOK_ERR_ARGS,
          "encode rejects NULL out_tokens with out_cap > 0");
    CHECK(kira_tok_encode(&tok, msg, 4U, KIRA_TOK_ENC_NONE, NULL, 0U, &n) ==
          KIRA_TOK_ERR_BUF_TOO_SMALL && n == 2U,
          "encode NULL/0-cap reports required length 2");
    CHECK(kira_tok_encode(&tok, NULL, 0U, KIRA_TOK_ENC_NONE, NULL, 0U, &n) ==
          KIRA_TOK_OK && n == 0U,
          "encode empty input with NULL/0-cap succeeds with 0");

    kira_tok_id_t pair[2] = { id0, id1 };
    CHECK(kira_tok_decode(&tok, pair, 2U, KIRA_TOK_DEC_NONE, NULL, 4U, &n) ==
          KIRA_TOK_ERR_ARGS,
          "decode rejects NULL out_bytes with out_cap > 0");
    CHECK(kira_tok_decode(&tok, pair, 2U, KIRA_TOK_DEC_NONE, NULL, 0U, &n) ==
          KIRA_TOK_ERR_BUF_TOO_SMALL && n == 4U,
          "decode NULL/0-cap reports required byte length 4");
    kira_tok_id_t specials[2] = { KIRA_TOK_BOS, KIRA_TOK_EOS };
    CHECK(kira_tok_decode(&tok, specials, 2U, KIRA_TOK_DEC_NONE, NULL, 0U, &n) ==
          KIRA_TOK_OK && n == 0U,
          "decode special-only tokens with NULL/0-cap succeeds with 0");

    CHECK(kira_tok_trim_context(pair, 2U, 2U, 0U, NULL, 2U, &n, NULL) ==
          KIRA_TOK_ERR_ARGS,
          "trim_context rejects NULL out_tokens with out_cap > 0");
    CHECK(kira_tok_trim_context(pair, 2U, 2U, 0U, NULL, 0U, &n, NULL) ==
          KIRA_TOK_ERR_BUF_TOO_SMALL && n == 2U,
          "trim_context NULL/0-cap reports required length 2");

    CHECK(kira_tok_pad(pair, 2U, 4U, NULL, 4U, &n) == KIRA_TOK_ERR_ARGS,
          "pad rejects NULL out_tokens with out_cap > 0");
    CHECK(kira_tok_pad(pair, 2U, 4U, NULL, 0U, &n) ==
          KIRA_TOK_ERR_BUF_TOO_SMALL && n == 4U,
          "pad NULL/0-cap reports required target_len 4");
    CHECK(kira_tok_pad(pair, 2U, 0U, NULL, 0U, &n) == KIRA_TOK_OK && n == 0U,
          "pad target_len=0 with NULL/0-cap succeeds with 0");

    return 1;
}

int main(void)
{
    int ok = 1;
    ok &= test_init_and_special_tokens();
    ok &= test_byte_level_no_merges_roundtrip();
    ok &= test_bpe_merges_and_priority();
    ok &= test_utf8_and_large_input();
    ok &= test_decode_special_and_bounds();
    ok &= test_sliding_window_context_trimmer();
    ok &= test_hardening_merge_cycles_and_buffers();

    if (ok && g_checks_failed == 0) {
        printf("PASS: test_tok (%d/%d checks passed)\n",
               g_checks_run, g_checks_run);
        return 0;
    }

    fprintf(stderr, "FAIL: test_tok (%d/%d checks failed)\n",
            g_checks_failed, g_checks_run);
    return 1;
}
