#include "kira_bpe.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static void test_init_and_base_vocab(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);
    assert(kira_bpe_vocab_size(&ctx) == 256U);
    assert(kira_bpe_vocab_size(NULL) == 0U);
    assert(!kira_bpe_is_special(&ctx, 0U));
    assert(!kira_bpe_is_special(&ctx, 255U));
    assert(!kira_bpe_is_special(&ctx, 256U));

    /* All 256 raw byte values round-trip cleanly with no merges. */
    char all_bytes[256];
    for (int i = 0; i < 256; ++i) {
        all_bytes[i] = (char)(unsigned char)i;
    }
    kira_bpe_id_t ids[256];
    int n = kira_bpe_encode(&ctx, all_bytes, sizeof(all_bytes), ids, 256U);
    assert(n == 256);
    for (int i = 0; i < 256; ++i) {
        assert(ids[i] == (kira_bpe_id_t)i);
    }

    char decoded[257];
    int dec_len = kira_bpe_decode(&ctx, ids, (size_t)n, decoded, sizeof(decoded));
    assert(dec_len == 256);
    assert(memcmp(decoded, all_bytes, 256U) == 0);
    assert(decoded[256] == '\0');
}

static void test_merge_priority_ordering(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    /*
     * For input "abc":
     *   - Rule 1 (inserted FIRST, lower priority rank = 10): ('a', 'b') -> tok_ab
     *   - Rule 2 (inserted SECOND, higher priority rank = 2): ('b', 'c') -> tok_bc
     * Because rank 2 < rank 10, ('b', 'c') MUST merge first, yielding ['a', tok_bc]
     * rather than [tok_ab, 'c'].
     */
    kira_bpe_id_t tok_ab = 0U;
    kira_bpe_id_t tok_bc = 0U;
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'a', (kira_bpe_id_t)'b', 10U, &tok_ab) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'b', (kira_bpe_id_t)'c', 2U, &tok_bc) == KIRA_BPE_OK);

    /* Duplicate pair must be rejected. */
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'a', (kira_bpe_id_t)'b', 1U, NULL) == KIRA_BPE_ERR_DUPLICATE);

    kira_bpe_id_t ids[16];
    int n = kira_bpe_encode(&ctx, "abc", 3U, ids, 16U);
    assert(n == 2);
    assert(ids[0] == (kira_bpe_id_t)'a');
    assert(ids[1] == tok_bc);

    /* Add a hierarchical merge: ('a', tok_bc) -> tok_abc with rank 5. */
    kira_bpe_id_t tok_abc = 0U;
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'a', tok_bc, 5U, &tok_abc) == KIRA_BPE_OK);

    n = kira_bpe_encode(&ctx, "abc", 3U, ids, 16U);
    assert(n == 1);
    assert(ids[0] == tok_abc);

    char out[16];
    int dec_len = kira_bpe_decode(&ctx, ids, (size_t)n, out, sizeof(out));
    assert(dec_len == 3);
    assert(strcmp(out, "abc") == 0);
}

static void test_special_token_preservation(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    kira_bpe_id_t bos_id = 0U;
    kira_bpe_id_t eos_id = 0U;
    kira_bpe_id_t tool_id = 0U;
    kira_bpe_id_t tool_call_id = 0U;

    assert(kira_bpe_add_special(&ctx, "<|bos|>", &bos_id) == KIRA_BPE_OK);
    assert(kira_bpe_add_special(&ctx, "<|eos|>", &eos_id) == KIRA_BPE_OK);
    assert(kira_bpe_add_special(&ctx, "<|tool|>", &tool_id) == KIRA_BPE_OK);
    assert(kira_bpe_add_special(&ctx, "<|tool_call|>", &tool_call_id) == KIRA_BPE_OK);

    assert(kira_bpe_is_special(&ctx, bos_id));
    assert(kira_bpe_is_special(&ctx, eos_id));
    assert(kira_bpe_is_special(&ctx, tool_id));
    assert(kira_bpe_is_special(&ctx, tool_call_id));

    /* Duplicate special token rejected; merges involving specials rejected. */
    assert(kira_bpe_add_special(&ctx, "<|bos|>", NULL) == KIRA_BPE_ERR_DUPLICATE);
    assert(kira_bpe_add_merge(&ctx, bos_id, (kira_bpe_id_t)'K', 0U, NULL) == KIRA_BPE_ERR_INVALID_TOKEN);

    kira_bpe_id_t found_id = 0U;
    assert(kira_bpe_find_special(&ctx, "<|tool|>", &found_id) == KIRA_BPE_OK);
    assert(found_id == tool_id);
    assert(kira_bpe_find_special(&ctx, "<|missing|>", NULL) == KIRA_BPE_ERR_INVALID_TOKEN);

    /* Add merges for '<' + '|' and "Kira" to verify specials are never split or merged. */
    kira_bpe_id_t tok_lt_bar = 0U;
    kira_bpe_id_t tok_Ki = 0U;
    kira_bpe_id_t tok_ra = 0U;
    kira_bpe_id_t tok_Kira = 0U;
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'<', (kira_bpe_id_t)'|', 0U, &tok_lt_bar) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'K', (kira_bpe_id_t)'i', 1U, &tok_Ki) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'r', (kira_bpe_id_t)'a', 2U, &tok_ra) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, tok_Ki, tok_ra, 3U, &tok_Kira) == KIRA_BPE_OK);

    const char *prompt = "<|bos|>Kira<|tool|><|tool_call|>Kira<|eos|>";
    kira_bpe_id_t ids[64];
    int n = kira_bpe_encode(&ctx, prompt, strlen(prompt), ids, 64U);
    assert(n == 6);
    assert(ids[0] == bos_id);
    assert(ids[1] == tok_Kira);
    assert(ids[2] == tool_id);
    assert(ids[3] == tool_call_id);
    assert(ids[4] == tok_Kira);
    assert(ids[5] == eos_id);

    char decoded[128];
    int dec_len = kira_bpe_decode(&ctx, ids, (size_t)n, decoded, sizeof(decoded));
    assert(dec_len == (int)strlen(prompt));
    assert(strcmp(decoded, prompt) == 0);
}

static void test_utf8_hindi_and_ascii_roundtrip(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    kira_bpe_id_t bos_id = 0U;
    kira_bpe_id_t eos_id = 0U;
    kira_bpe_id_t tool_id = 0U;
    assert(kira_bpe_add_special(&ctx, "<|bos|>", &bos_id) == KIRA_BPE_OK);
    assert(kira_bpe_add_special(&ctx, "<|eos|>", &eos_id) == KIRA_BPE_OK);
    assert(kira_bpe_add_special(&ctx, "<|tool|>", &tool_id) == KIRA_BPE_OK);

    /*
     * Add both ASCII merges ("Kira", "OS") and multi-byte UTF-8 Devanagari prefix merges
     * (0xE0 0xA4 is the 2-byte UTF-8 lead prefix shared by Devanagari characters in "नमस्ते").
     */
    kira_bpe_id_t tok_deva_prefix = 0U;
    kira_bpe_id_t tok_na = 0U;
    kira_bpe_id_t tok_Ki = 0U;
    kira_bpe_id_t tok_ra = 0U;
    kira_bpe_id_t tok_Kira = 0U;
    kira_bpe_id_t tok_OS = 0U;
    kira_bpe_id_t tok_KiraOS = 0U;

    assert(kira_bpe_add_merge(&ctx, 0xE0U, 0xA4U, 0U, &tok_deva_prefix) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, tok_deva_prefix, 0xA8U, 1U, &tok_na) == KIRA_BPE_OK); /* 'न' */
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'K', (kira_bpe_id_t)'i', 2U, &tok_Ki) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'r', (kira_bpe_id_t)'a', 3U, &tok_ra) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, tok_Ki, tok_ra, 4U, &tok_Kira) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'O', (kira_bpe_id_t)'S', 5U, &tok_OS) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, tok_Kira, tok_OS, 6U, &tok_KiraOS) == KIRA_BPE_OK);

    const char *hindi_ascii = "\xe0\xa4\xa8\xe0\xa4\xae\xe0\xa4\xb8\xe0\xa5\x8d\xe0\xa4\xa4\xe0\xa5\x87 KiraOS!";
    size_t text_len = strlen(hindi_ascii);

    kira_bpe_id_t ids[64];
    int n = kira_bpe_encode(&ctx, hindi_ascii, text_len, ids, 64U);
    assert(n > 0);
    /* Verify merges actually compressed the sequence strictly below raw byte count. */
    assert((size_t)n < text_len);
    assert(ids[0] == tok_na);

    bool saw_kiraos = false;
    for (int i = 0; i < n; ++i) {
        if (ids[i] == tok_KiraOS) {
            saw_kiraos = true;
        }
    }
    assert(saw_kiraos);

    char decoded[128];
    int dec_len = kira_bpe_decode(&ctx, ids, (size_t)n, decoded, sizeof(decoded));
    assert(dec_len == (int)text_len);
    assert(memcmp(decoded, hindi_ascii, text_len) == 0);
    assert(decoded[text_len] == '\0');

    /* Wrapped with special tokens: "<|bos|>नमस्ते KiraOS!<|tool|><|eos|>" */
    const char *wrapped = "<|bos|>\xe0\xa4\xa8\xe0\xa4\xae\xe0\xa4\xb8\xe0\xa5\x8d\xe0\xa4\xa4\xe0\xa5\x87 KiraOS!<|tool|><|eos|>";
    size_t wlen = strlen(wrapped);
    int wn = kira_bpe_encode(&ctx, wrapped, wlen, ids, 64U);
    assert(wn == n + 3);
    assert(ids[0] == bos_id);
    assert(ids[wn - 2] == tool_id);
    assert(ids[wn - 1] == eos_id);

    int wdec = kira_bpe_decode(&ctx, ids, (size_t)wn, decoded, sizeof(decoded));
    assert(wdec == (int)wlen);
    assert(strcmp(decoded, wrapped) == 0);
}

static void test_buffer_limits_and_error_handling(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    kira_bpe_id_t bos_id = 0U;
    assert(kira_bpe_add_special(&ctx, "<|bos|>", &bos_id) == KIRA_BPE_OK);

    /* Null / invalid argument checks */
    assert(kira_bpe_init(NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_add_special(NULL, "<|x|>", NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_add_special(&ctx, "", NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_encode(NULL, "hi", 2U, NULL, 0U) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_encode(&ctx, NULL, 2U, NULL, 0U) == KIRA_BPE_ERR_ARGS);

    /* Empty input encode & decode */
    kira_bpe_id_t ids[8];
    assert(kira_bpe_encode(&ctx, "", 0U, ids, 8U) == 0);
    char out[8];
    assert(kira_bpe_decode(&ctx, ids, 0U, out, sizeof(out)) == 0);
    assert(out[0] == '\0');

    /* Encode buffer too small (plain text & special token) */
    assert(kira_bpe_encode(&ctx, "hello", 5U, ids, 4U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(kira_bpe_encode(&ctx, "<|bos|>", 7U, ids, 0U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(kira_bpe_encode(&ctx, "hello", 5U, ids, 5U) == 5);

    /* Decode buffer too small (must reserve room for NUL terminator) */
    assert(kira_bpe_decode(&ctx, ids, 5U, out, 0U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(kira_bpe_decode(&ctx, ids, 5U, out, 5U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(out[0] == '\0');
    assert(kira_bpe_decode(&ctx, ids, 5U, out, 6U) == 5);
    assert(strcmp(out, "hello") == 0);

    /* Special token decode buffer boundary */
    kira_bpe_id_t spec_seq[1] = { bos_id };
    assert(kira_bpe_decode(&ctx, spec_seq, 1U, out, 7U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(kira_bpe_decode(&ctx, spec_seq, 1U, out, 8U) == 7);
    assert(strcmp(out, "<|bos|>") == 0);

    /* Invalid token ID during decode */
    kira_bpe_id_t bad_seq[1] = { 9999U };
    assert(kira_bpe_decode(&ctx, bad_seq, 1U, out, sizeof(out)) == KIRA_BPE_ERR_INVALID_TOKEN);
    assert(out[0] == '\0');
}

static void test_empty_and_oversized_vocab_token_rejection(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    /* NULL and empty special tokens must be rejected by both add and find. */
    assert(kira_bpe_add_special(&ctx, NULL, NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_add_special(&ctx, "", NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_find_special(&ctx, NULL, NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_find_special(&ctx, "", NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_vocab_size(&ctx) == KIRA_BPE_BASE_BYTES);

    /* Exact maximum length (KIRA_BPE_MAX_SPECIAL_LEN) must succeed without truncation. */
    char max_tok[KIRA_BPE_MAX_SPECIAL_LEN + 1U];
    memset(max_tok, 'A', KIRA_BPE_MAX_SPECIAL_LEN);
    max_tok[KIRA_BPE_MAX_SPECIAL_LEN] = '\0';

    kira_bpe_id_t max_id = 0U;
    assert(kira_bpe_add_special(&ctx, max_tok, &max_id) == KIRA_BPE_OK);
    kira_bpe_id_t found_id = 0U;
    assert(kira_bpe_find_special(&ctx, max_tok, &found_id) == KIRA_BPE_OK);
    assert(found_id == max_id);

    /* Oversized special tokens (65 and 128 bytes) must be rejected, never silently truncated. */
    char over_tok_65[KIRA_BPE_MAX_SPECIAL_LEN + 2U];
    memset(over_tok_65, 'B', KIRA_BPE_MAX_SPECIAL_LEN + 1U);
    over_tok_65[KIRA_BPE_MAX_SPECIAL_LEN + 1U] = '\0';

    char over_tok_128[129];
    memset(over_tok_128, 'C', 128U);
    over_tok_128[128] = '\0';

    uint32_t vocab_before = kira_bpe_vocab_size(&ctx);
    assert(kira_bpe_add_special(&ctx, over_tok_65, NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_add_special(&ctx, over_tok_128, NULL) == KIRA_BPE_ERR_ARGS);
    assert(kira_bpe_vocab_size(&ctx) == vocab_before);
    assert(kira_bpe_find_special(&ctx, over_tok_65, NULL) == KIRA_BPE_ERR_INVALID_TOKEN);
    assert(kira_bpe_find_special(&ctx, over_tok_128, NULL) == KIRA_BPE_ERR_INVALID_TOKEN);
}

static void test_invalid_and_truncated_utf8_sequences(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    kira_bpe_id_t bos_id = 0U;
    kira_bpe_id_t tok_deva_prefix = 0U;
    assert(kira_bpe_add_special(&ctx, "<|bos|>", &bos_id) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, 0xE0U, 0xA4U, 0U, &tok_deva_prefix) == KIRA_BPE_OK);

    /*
     * Test malformed and truncated UTF-8 byte sequences at exact buffer boundaries:
     *   - lone continuation bytes (0x80, 0xBF)
     *   - invalid lead / reserved bytes (0xC0, 0xC1, 0xF5, 0xFE, 0xFF)
     *   - truncated 2-byte lead at EOF (0xC2)
     *   - truncated 3-byte Devanagari sequence at EOF (0xE0 0xA4)
     *   - truncated 4-byte emoji sequence at EOF (0xF0 0x9F 0x98)
     *   - overlong encoding (0xE0 0x80 0xAF) and UTF-16 surrogate (0xED 0xA0 0x80)
     *   - embedded NUL byte mixed with invalid UTF-8
     */
    const unsigned char seq_trunc2[1] = { 0xC2U };
    const unsigned char seq_trunc3[2] = { 0xE0U, 0xA4U };
    const unsigned char seq_trunc4[3] = { 0xF0U, 0x9FU, 0x98U };
    const unsigned char seq_invalid_mix[13] = {
        0x80U, 0xBFU, 0xC0U, 0xC1U, 0xF5U, 0xFEU, 0xFFU,
        0xE0U, 0x80U, 0xAFU, 0xEDU, 0xA0U, 0x80U
    };
    const unsigned char seq_nul_trunc[5] = { 0x00U, 0xE0U, 0xA4U, 0xF0U, 0x9FU };

    const struct {
        const unsigned char *bytes;
        size_t len;
    } cases[] = {
        { seq_trunc2, sizeof(seq_trunc2) },
        { seq_trunc3, sizeof(seq_trunc3) },
        { seq_trunc4, sizeof(seq_trunc4) },
        { seq_invalid_mix, sizeof(seq_invalid_mix) },
        { seq_nul_trunc, sizeof(seq_nul_trunc) }
    };

    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        kira_bpe_id_t ids[32];
        char decoded[32];
        int n = kira_bpe_encode(&ctx,
                                (const char *)cases[c].bytes,
                                cases[c].len,
                                ids,
                                32U);
        assert(n > 0);
        int dec_len = kira_bpe_decode(&ctx, ids, (size_t)n, decoded, sizeof(decoded));
        assert(dec_len == (int)cases[c].len);
        assert(memcmp(decoded, cases[c].bytes, cases[c].len) == 0);
        assert(decoded[cases[c].len] == '\0');
    }

    /* Truncated 3-byte UTF-8 (0xE0 0xA4) should merge cleanly without reading byte 3. */
    kira_bpe_id_t ids_trunc3[4];
    int n3 = kira_bpe_encode(&ctx, (const char *)seq_trunc3, sizeof(seq_trunc3), ids_trunc3, 4U);
    assert(n3 == 1);
    assert(ids_trunc3[0] == tok_deva_prefix);
}

static void test_tiny_buffer_truncation_and_overflow_safety(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    kira_bpe_id_t bos_id = 0U;
    kira_bpe_id_t tok_ab = 0U;
    assert(kira_bpe_add_special(&ctx, "<|bos|>", &bos_id) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'a', (kira_bpe_id_t)'b', 0U, &tok_ab) == KIRA_BPE_OK);

    /* Guarded tiny decode buffers (size 1 and size 2) with trailing canary bytes. */
    char guarded[8];
    memset(guarded, 'Z', sizeof(guarded));
    kira_bpe_id_t seq_ab[1] = { tok_ab };

    /* buf_sz == 1: room only for NUL terminator. */
    assert(kira_bpe_decode(&ctx, seq_ab, 1U, guarded, 1U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(guarded[0] == '\0');
    assert(guarded[1] == 'Z');

    /* buf_sz == 2: room for 1 byte + NUL; 2-byte merged token must fail safely & NUL-terminate. */
    memset(guarded, 'Z', sizeof(guarded));
    assert(kira_bpe_decode(&ctx, seq_ab, 1U, guarded, 2U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(guarded[0] == '\0');
    assert(guarded[2] == 'Z');

    /* buf_sz == 2 with special token must fail safely & NUL-terminate without canary overwrite. */
    memset(guarded, 'Z', sizeof(guarded));
    kira_bpe_id_t seq_bos[1] = { bos_id };
    assert(kira_bpe_decode(&ctx, seq_bos, 1U, guarded, 2U) == KIRA_BPE_ERR_BUF_TOO_SMALL);
    assert(guarded[0] == '\0');
    assert(guarded[2] == 'Z');

    /* Error paths (NULL ctx, NULL ids) must still NUL-terminate out_buf when buf_sz > 0. */
    memset(guarded, 'X', sizeof(guarded));
    assert(kira_bpe_decode(NULL, seq_ab, 1U, guarded, sizeof(guarded)) == KIRA_BPE_ERR_ARGS);
    assert(guarded[0] == '\0');

    memset(guarded, 'X', sizeof(guarded));
    assert(kira_bpe_decode(&ctx, NULL, 1U, guarded, sizeof(guarded)) == KIRA_BPE_ERR_ARGS);
    assert(guarded[0] == '\0');

    /* Oversized text_len (> INT_MAX) must return KIRA_BPE_ERR_OVERFLOW before touching out_ids. */
    kira_bpe_id_t ids[4];
    assert(kira_bpe_encode(&ctx, "a", (size_t)INT_MAX + 1U, ids, 4U) == KIRA_BPE_ERR_OVERFLOW);

    /* Corrupted context guards: cyclic merge & out-of-range aux_index must fail cleanly. */
    kira_bpe_ctx_t bad_ctx;
    assert(kira_bpe_init(&bad_ctx) == KIRA_BPE_OK);
    kira_bpe_id_t m_id = 0U;
    assert(kira_bpe_add_merge(&bad_ctx, (kira_bpe_id_t)'x', (kira_bpe_id_t)'y', 0U, &m_id) == KIRA_BPE_OK);
    bad_ctx.merges[0].left_id = m_id; /* Self-cycle */
    memset(guarded, 'X', sizeof(guarded));
    assert(kira_bpe_decode(&bad_ctx, &m_id, 1U, guarded, sizeof(guarded)) == KIRA_BPE_ERR_INVALID_TOKEN);
    assert(guarded[0] == '\0');

    bad_ctx.vocab[m_id].aux_index = (uint16_t)KIRA_BPE_MAX_MERGES; /* OOB aux_index */
    memset(guarded, 'X', sizeof(guarded));
    assert(kira_bpe_decode(&bad_ctx, &m_id, 1U, guarded, sizeof(guarded)) == KIRA_BPE_ERR_INVALID_TOKEN);
    assert(guarded[0] == '\0');
}

static void test_utf8_valid_strict(void) {
    /* Empty and NULL handling */
    assert(kira_bpe_utf8_valid_strict((const uint8_t *)"", 0U));
    assert(kira_bpe_utf8_valid_strict(NULL, 0U));
    assert(!kira_bpe_utf8_valid_strict(NULL, 1U));

    /* Valid 1-, 2-, 3-, and 4-byte boundary sequences */
    const uint8_t valid_ascii[] = { 0x00U, 'K', 'i', 'r', 'a', 0x7FU };
    const uint8_t valid_2b_min[] = { 0xC2U, 0x80U };                         /* U+0080 */
    const uint8_t valid_2b_max[] = { 0xDFU, 0xBFU };                         /* U+07FF */
    const uint8_t valid_3b_min[] = { 0xE0U, 0xA0U, 0x80U };                  /* U+0800 */
    const uint8_t valid_hindi[]  = { 0xE0U, 0xA4U, 0xA8U, 0xE0U, 0xA4U, 0xAEU }; /* नम */
    const uint8_t valid_pre_sur[] = { 0xEDU, 0x9FU, 0xBFU };                 /* U+D7FF */
    const uint8_t valid_post_sur[] = { 0xEEU, 0x80U, 0x80U };                /* U+E000 */
    const uint8_t valid_3b_max[] = { 0xEFU, 0xBFU, 0xBFU };                  /* U+FFFF */
    const uint8_t valid_4b_min[] = { 0xF0U, 0x90U, 0x80U, 0x80U };           /* U+10000 */
    const uint8_t valid_emoji[]  = { 0xF0U, 0x9FU, 0x98U, 0x80U };           /* U+1F600 */
    const uint8_t valid_4b_max[] = { 0xF4U, 0x8FU, 0xBFU, 0xBFU };           /* U+10FFFF */

    assert(kira_bpe_utf8_valid_strict(valid_ascii, sizeof(valid_ascii)));
    assert(kira_bpe_utf8_valid_strict(valid_2b_min, sizeof(valid_2b_min)));
    assert(kira_bpe_utf8_valid_strict(valid_2b_max, sizeof(valid_2b_max)));
    assert(kira_bpe_utf8_valid_strict(valid_3b_min, sizeof(valid_3b_min)));
    assert(kira_bpe_utf8_valid_strict(valid_hindi, sizeof(valid_hindi)));
    assert(kira_bpe_utf8_valid_strict(valid_pre_sur, sizeof(valid_pre_sur)));
    assert(kira_bpe_utf8_valid_strict(valid_post_sur, sizeof(valid_post_sur)));
    assert(kira_bpe_utf8_valid_strict(valid_3b_max, sizeof(valid_3b_max)));
    assert(kira_bpe_utf8_valid_strict(valid_4b_min, sizeof(valid_4b_min)));
    assert(kira_bpe_utf8_valid_strict(valid_emoji, sizeof(valid_emoji)));
    assert(kira_bpe_utf8_valid_strict(valid_4b_max, sizeof(valid_4b_max)));

    /* Overlong encodings (2-, 3-, and 4-byte) must be rejected */
    const uint8_t overlong_2b_nul[] = { 0xC0U, 0x80U };
    const uint8_t overlong_2b_slash[] = { 0xC0U, 0xAFU };
    const uint8_t overlong_2b_7f[] = { 0xC1U, 0xBFU };
    const uint8_t overlong_3b_nul[] = { 0xE0U, 0x80U, 0x80U };
    const uint8_t overlong_3b_slash[] = { 0xE0U, 0x80U, 0xAFU };
    const uint8_t overlong_3b_7ff[] = { 0xE0U, 0x9FU, 0xBFU };
    const uint8_t overlong_4b_nul[] = { 0xF0U, 0x80U, 0x80U, 0x80U };
    const uint8_t overlong_4b_ffff[] = { 0xF0U, 0x8FU, 0xBFU, 0xBFU };

    assert(!kira_bpe_utf8_valid_strict(overlong_2b_nul, sizeof(overlong_2b_nul)));
    assert(!kira_bpe_utf8_valid_strict(overlong_2b_slash, sizeof(overlong_2b_slash)));
    assert(!kira_bpe_utf8_valid_strict(overlong_2b_7f, sizeof(overlong_2b_7f)));
    assert(!kira_bpe_utf8_valid_strict(overlong_3b_nul, sizeof(overlong_3b_nul)));
    assert(!kira_bpe_utf8_valid_strict(overlong_3b_slash, sizeof(overlong_3b_slash)));
    assert(!kira_bpe_utf8_valid_strict(overlong_3b_7ff, sizeof(overlong_3b_7ff)));
    assert(!kira_bpe_utf8_valid_strict(overlong_4b_nul, sizeof(overlong_4b_nul)));
    assert(!kira_bpe_utf8_valid_strict(overlong_4b_ffff, sizeof(overlong_4b_ffff)));

    /* UTF-16 surrogates (U+D800..U+DFFF) must be rejected */
    const uint8_t sur_d800[] = { 0xEDU, 0xA0U, 0x80U };
    const uint8_t sur_dbff[] = { 0xEDU, 0xAFU, 0xBFU };
    const uint8_t sur_dc00[] = { 0xEDU, 0xB0U, 0x80U };
    const uint8_t sur_dfff[] = { 0xEDU, 0xBFU, 0xBFU };

    assert(!kira_bpe_utf8_valid_strict(sur_d800, sizeof(sur_d800)));
    assert(!kira_bpe_utf8_valid_strict(sur_dbff, sizeof(sur_dbff)));
    assert(!kira_bpe_utf8_valid_strict(sur_dc00, sizeof(sur_dc00)));
    assert(!kira_bpe_utf8_valid_strict(sur_dfff, sizeof(sur_dfff)));

    /* Code points > U+10FFFF and invalid lead/continuation bytes must be rejected */
    const uint8_t gt_10ffff_min[] = { 0xF4U, 0x90U, 0x80U, 0x80U }; /* U+110000 */
    const uint8_t gt_10ffff_f5[]  = { 0xF5U, 0x80U, 0x80U, 0x80U };
    const uint8_t invalid_fe[]    = { 0xFEU };
    const uint8_t invalid_ff[]    = { 0xFFU };
    const uint8_t lone_cont_80[]  = { 0x80U };
    const uint8_t lone_cont_bf[]  = { 0xBFU };
    const uint8_t bad_cont_2b[]   = { 0xC2U, 0x7FU };
    const uint8_t bad_cont_3b[]   = { 0xE1U, 0x80U, 0x41U };
    const uint8_t bad_cont_4b[]   = { 0xF1U, 0x80U, 0x80U, 0x20U };

    assert(!kira_bpe_utf8_valid_strict(gt_10ffff_min, sizeof(gt_10ffff_min)));
    assert(!kira_bpe_utf8_valid_strict(gt_10ffff_f5, sizeof(gt_10ffff_f5)));
    assert(!kira_bpe_utf8_valid_strict(invalid_fe, sizeof(invalid_fe)));
    assert(!kira_bpe_utf8_valid_strict(invalid_ff, sizeof(invalid_ff)));
    assert(!kira_bpe_utf8_valid_strict(lone_cont_80, sizeof(lone_cont_80)));
    assert(!kira_bpe_utf8_valid_strict(lone_cont_bf, sizeof(lone_cont_bf)));
    assert(!kira_bpe_utf8_valid_strict(bad_cont_2b, sizeof(bad_cont_2b)));
    assert(!kira_bpe_utf8_valid_strict(bad_cont_3b, sizeof(bad_cont_3b)));
    assert(!kira_bpe_utf8_valid_strict(bad_cont_4b, sizeof(bad_cont_4b)));

    /* Truncated trailing sequences at exact buffer end (no OOB reads) */
    const uint8_t trunc_2b[]    = { 0xC2U };
    const uint8_t trunc_3b_1[]  = { 0xE0U };
    const uint8_t trunc_3b_2[]  = { 0xE0U, 0xA4U };
    const uint8_t trunc_4b_1[]  = { 0xF0U };
    const uint8_t trunc_4b_2[]  = { 0xF0U, 0x9FU };
    const uint8_t trunc_4b_3[]  = { 0xF0U, 0x9FU, 0x98U };
    const uint8_t ascii_trunc[] = { 'o', 'k', 0xE0U, 0xA4U };

    assert(!kira_bpe_utf8_valid_strict(trunc_2b, sizeof(trunc_2b)));
    assert(!kira_bpe_utf8_valid_strict(trunc_3b_1, sizeof(trunc_3b_1)));
    assert(!kira_bpe_utf8_valid_strict(trunc_3b_2, sizeof(trunc_3b_2)));
    assert(!kira_bpe_utf8_valid_strict(trunc_4b_1, sizeof(trunc_4b_1)));
    assert(!kira_bpe_utf8_valid_strict(trunc_4b_2, sizeof(trunc_4b_2)));
    assert(!kira_bpe_utf8_valid_strict(trunc_4b_3, sizeof(trunc_4b_3)));
    assert(!kira_bpe_utf8_valid_strict(ascii_trunc, sizeof(ascii_trunc)));
}

static void test_adversarial_merge_budget_cap(void) {
    kira_bpe_ctx_t ctx;
    assert(kira_bpe_init(&ctx) == KIRA_BPE_OK);

    kira_bpe_id_t tok_aa = 0U;
    kira_bpe_id_t tok_aaaa = 0U;
    assert(kira_bpe_add_merge(&ctx, (kira_bpe_id_t)'a', (kira_bpe_id_t)'a', 0U, &tok_aa) == KIRA_BPE_OK);
    assert(kira_bpe_add_merge(&ctx, tok_aa, tok_aa, 1U, &tok_aaaa) == KIRA_BPE_OK);

    /* Normal-sized repeated input (64 bytes) still fully merges into 16 tok_aaaa tokens. */
    char small_rep[64];
    memset(small_rep, 'a', sizeof(small_rep));
    kira_bpe_id_t small_ids[64];
    int small_n = kira_bpe_encode(&ctx, small_rep, sizeof(small_rep), small_ids, 64U);
    assert(small_n == 16);
    for (int i = 0; i < small_n; ++i) {
        assert(small_ids[i] == tok_aaaa);
    }

    /*
     * Adversarial 32 KiB repeated input: bounded merge-iteration budget prevents
     * quadratic CPU DoS while preserving lossless encode/decode round-trip.
     */
    static char adv_rep[32768];
    static kira_bpe_id_t adv_ids[32768];
    static char adv_dec[32769];
    memset(adv_rep, 'a', sizeof(adv_rep));

    int adv_n = kira_bpe_encode(&ctx, adv_rep, sizeof(adv_rep), adv_ids, 32768U);
    assert(adv_n > 0);
    assert((size_t)adv_n < sizeof(adv_rep));          /* Bounded merges made progress */
    assert((size_t)adv_n > sizeof(adv_rep) / 4U);     /* Iteration cap halted before quadratic collapse */

    int adv_dec_len = kira_bpe_decode(&ctx, adv_ids, (size_t)adv_n, adv_dec, sizeof(adv_dec));
    assert(adv_dec_len == (int)sizeof(adv_rep));
    assert(memcmp(adv_dec, adv_rep, sizeof(adv_rep)) == 0);
    assert(adv_dec[sizeof(adv_rep)] == '\0');
}

int main(void) {
    test_init_and_base_vocab();
    test_merge_priority_ordering();
    test_special_token_preservation();
    test_utf8_hindi_and_ascii_roundtrip();
    test_buffer_limits_and_error_handling();
    test_empty_and_oversized_vocab_token_rejection();
    test_invalid_and_truncated_utf8_sequences();
    test_tiny_buffer_truncation_and_overflow_safety();
    test_utf8_valid_strict();
    test_adversarial_merge_budget_cap();

    printf("PASS: test_bpe (base-256, merge-priority, specials, hindi-utf8-roundtrip, bounds, strict-utf8, merge-budget)\n");
    return 0;
}
