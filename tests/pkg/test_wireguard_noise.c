#include "kira_wireguard_noise.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    for (size_t i = 0U; i < out_len; ++i) {
        unsigned int hi = 0U;
        unsigned int lo = 0U;
        char c0 = hex[i * 2U];
        char c1 = hex[i * 2U + 1U];

        if (c0 >= '0' && c0 <= '9')      hi = (unsigned int)(c0 - '0');
        else if (c0 >= 'a' && c0 <= 'f') hi = (unsigned int)(c0 - 'a' + 10);
        else if (c0 >= 'A' && c0 <= 'F') hi = (unsigned int)(c0 - 'A' + 10);
        else assert(0);

        if (c1 >= '0' && c1 <= '9')      lo = (unsigned int)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f') lo = (unsigned int)(c1 - 'a' + 10);
        else if (c1 >= 'A' && c1 <= 'F') lo = (unsigned int)(c1 - 'A' + 10);
        else assert(0);

        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void test_blake2s_rfc7693_vectors(void)
{
    /* RFC 7693 Appendix B: BLAKE2s-256("abc") */
    uint8_t expected_abc[32];
    hex_to_bytes("508c5e8c327c14e2e1a72ba34eeb452f"
                 "37458b209ed63a294d999b4c86675982",
                 expected_abc, sizeof(expected_abc));

    uint8_t digest[32];
    const uint8_t msg_abc[3] = { 'a', 'b', 'c' };
    assert(kira_wgn_blake2s(NULL, 0U, msg_abc, sizeof(msg_abc),
                            digest, sizeof(digest)) == KIRA_WGN_OK);
    assert(memcmp(digest, expected_abc, sizeof(expected_abc)) == 0);

    /* Official BLAKE2s-256("") vector */
    uint8_t expected_empty[32];
    hex_to_bytes("69217a3079908094e11121d042354a7c"
                 "1f55b6482ca1a51e1b250dfd1ed0eef9",
                 expected_empty, sizeof(expected_empty));
    assert(kira_wgn_blake2s(NULL, 0U, NULL, 0U,
                            digest, sizeof(digest)) == KIRA_WGN_OK);
    assert(memcmp(digest, expected_empty, sizeof(expected_empty)) == 0);

    /* Multi-block streaming equivalence vs one-shot across 200 bytes */
    uint8_t big_msg[200];
    for (size_t i = 0U; i < sizeof(big_msg); ++i) {
        big_msg[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }
    uint8_t oneshot[32];
    uint8_t streamed[32];
    assert(kira_wgn_blake2s(NULL, 0U, big_msg, sizeof(big_msg),
                            oneshot, sizeof(oneshot)) == KIRA_WGN_OK);

    kira_wgn_blake2s_ctx_t ctx;
    assert(kira_wgn_blake2s_init(&ctx, NULL, 0U, sizeof(streamed)) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_update(&ctx, big_msg, 17U) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_update(&ctx, big_msg + 17U, 64U) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_update(&ctx, big_msg + 81U, 63U) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_update(&ctx, big_msg + 144U, 56U) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_final(&ctx, streamed, sizeof(streamed)) == KIRA_WGN_OK);
    assert(kira_wgn_ct_equal(oneshot, streamed, sizeof(oneshot)));

    /* Keyed BLAKE2s-256 streaming vs one-shot (including exact 64-byte boundary) */
    uint8_t key[32];
    for (size_t i = 0U; i < sizeof(key); ++i) {
        key[i] = (uint8_t)i;
    }
    uint8_t mac_oneshot[32];
    uint8_t mac_stream[32];
    assert(kira_wgn_blake2s(key, sizeof(key), big_msg, 64U,
                            mac_oneshot, sizeof(mac_oneshot)) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_init(&ctx, key, sizeof(key), sizeof(mac_stream)) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_update(&ctx, big_msg, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_update(&ctx, big_msg + 32U, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_blake2s_final(&ctx, mac_stream, sizeof(mac_stream)) == KIRA_WGN_OK);
    assert(memcmp(mac_oneshot, mac_stream, sizeof(mac_oneshot)) == 0);
}

static void test_hmac_and_kdf123(void)
{
    uint8_t key[32];
    uint8_t input[40];
    for (size_t i = 0U; i < sizeof(key); ++i) {
        key[i] = (uint8_t)(0xA0U + i);
    }
    for (size_t i = 0U; i < sizeof(input); ++i) {
        input[i] = (uint8_t)(0x10U + i);
    }

    /* Verify HMAC-BLAKE2s directly against manual RFC 2104 ipad/opad formula */
    uint8_t hmac_got[32];
    assert(kira_wgn_hmac_blake2s(key, sizeof(key), input, sizeof(input),
                                 hmac_got) == KIRA_WGN_OK);

    uint8_t ipad_msg[64 + sizeof(input)];
    uint8_t opad_msg[64 + 32];
    memset(ipad_msg, 0x36, 64U);
    memset(opad_msg, 0x5C, 64U);
    for (size_t i = 0U; i < sizeof(key); ++i) {
        ipad_msg[i] ^= key[i];
        opad_msg[i] ^= key[i];
    }
    memcpy(ipad_msg + 64U, input, sizeof(input));
    assert(kira_wgn_blake2s(NULL, 0U, ipad_msg, sizeof(ipad_msg),
                            opad_msg + 64U, 32U) == KIRA_WGN_OK);
    uint8_t hmac_ref[32];
    assert(kira_wgn_blake2s(NULL, 0U, opad_msg, sizeof(opad_msg),
                            hmac_ref, sizeof(hmac_ref)) == KIRA_WGN_OK);
    assert(memcmp(hmac_got, hmac_ref, sizeof(hmac_ref)) == 0);

    /* Verify HMAC with key longer than 64-byte block size (hashes key first) */
    uint8_t long_key[80];
    for (size_t i = 0U; i < sizeof(long_key); ++i) {
        long_key[i] = (uint8_t)(i ^ 0x5AU);
    }
    uint8_t hashed_key[32];
    assert(kira_wgn_blake2s(NULL, 0U, long_key, sizeof(long_key),
                            hashed_key, sizeof(hashed_key)) == KIRA_WGN_OK);
    uint8_t hmac_long1[32], hmac_long2[32];
    assert(kira_wgn_hmac_blake2s(long_key, sizeof(long_key), input, sizeof(input),
                                 hmac_long1) == KIRA_WGN_OK);
    assert(kira_wgn_hmac_blake2s(hashed_key, sizeof(hashed_key), input, sizeof(input),
                                 hmac_long2) == KIRA_WGN_OK);
    assert(memcmp(hmac_long1, hmac_long2, 32U) == 0);

    /* Verify KDF1/KDF2/KDF3 consistency and WireGuard Section 5.4 equations */
    uint8_t k1[32];
    uint8_t k2_1[32], k2_2[32];
    uint8_t k3_1[32], k3_2[32], k3_3[32];
    assert(kira_wgn_kdf1(key, input, sizeof(input), k1) == KIRA_WGN_OK);
    assert(kira_wgn_kdf2(key, input, sizeof(input), k2_1, k2_2) == KIRA_WGN_OK);
    assert(kira_wgn_kdf3(key, input, sizeof(input), k3_1, k3_2, k3_3) == KIRA_WGN_OK);

    assert(memcmp(k1, k2_1, 32U) == 0);
    assert(memcmp(k1, k3_1, 32U) == 0);
    assert(memcmp(k2_2, k3_2, 32U) == 0);
    assert(memcmp(k3_1, k3_2, 32U) != 0);
    assert(memcmp(k3_2, k3_3, 32U) != 0);

    /* Cross-check tau0/tau1/tau2/tau3 explicitly */
    uint8_t tau0[32], ref1[32], ref2[32], ref3[32], step[33];
    assert(kira_wgn_hmac_blake2s(key, 32U, input, sizeof(input), tau0) == KIRA_WGN_OK);
    step[0] = 0x01U;
    assert(kira_wgn_hmac_blake2s(tau0, 32U, step, 1U, ref1) == KIRA_WGN_OK);
    memcpy(step, ref1, 32U);
    step[32] = 0x02U;
    assert(kira_wgn_hmac_blake2s(tau0, 32U, step, 33U, ref2) == KIRA_WGN_OK);
    memcpy(step, ref2, 32U);
    step[32] = 0x03U;
    assert(kira_wgn_hmac_blake2s(tau0, 32U, step, 33U, ref3) == KIRA_WGN_OK);

    assert(memcmp(k3_1, ref1, 32U) == 0);
    assert(memcmp(k3_2, ref2, 32U) == 0);
    assert(memcmp(k3_3, ref3, 32U) == 0);

    /* Pointer aliasing safety: out1 == key */
    uint8_t aliased[32];
    memcpy(aliased, key, 32U);
    assert(kira_wgn_kdf1(aliased, input, sizeof(input), aliased) == KIRA_WGN_OK);
    assert(memcmp(aliased, k1, 32U) == 0);
}

static void test_noise_ikpsk2_transcript_and_schedule(void)
{
    /*
     * WireGuard canonical initial chaining key C0 and hash H0
     * (Linux drivers/net/wireguard/noise.c handshake_init_chaining_key /
     *  handshake_init_hash):
     *   C0 = BLAKE2s-256("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
     *   H0 = BLAKE2s-256(C0 || "WireGuard v1 zx2c4 Jason@zx2c4.com")
     */
    uint8_t expected_c0[32];
    uint8_t expected_h0[32];
    hex_to_bytes("60e26daef327efc02ec335e2a025d2d0"
                 "16eb4206f87277f52d38d1988b78cd36",
                 expected_c0, sizeof(expected_c0));
    hex_to_bytes("2211b361081ac566691243db458ad532"
                 "2d9c6c662293e8b70ee19c65ba079ef3",
                 expected_h0, sizeof(expected_h0));

    kira_wgn_state_t init_state;
    kira_wgn_state_t resp_state;
    assert(kira_wgn_state_init(&init_state) == KIRA_WGN_OK);
    assert(kira_wgn_state_init(&resp_state) == KIRA_WGN_OK);
    assert(memcmp(init_state.chaining_key, expected_c0, 32U) == 0);
    assert(memcmp(init_state.hash, expected_h0, 32U) == 0);

    /* Simulate a full Noise_IKpsk2 handshake transcript & key schedule */
    uint8_t s_resp_pub[32], e_init_pub[32], dh_es[32], enc_static[48];
    uint8_t dh_ss[32], enc_ts[28], e_resp_pub[32], dh_ee[32], dh_se[32];
    uint8_t psk[32], enc_empty[16];
    for (size_t i = 0U; i < 32U; ++i) {
        s_resp_pub[i] = (uint8_t)(0x11U + i);
        e_init_pub[i] = (uint8_t)(0x22U + i);
        dh_es[i]      = (uint8_t)(0x33U + i);
        dh_ss[i]      = (uint8_t)(0x44U + i);
        e_resp_pub[i] = (uint8_t)(0x55U + i);
        dh_ee[i]      = (uint8_t)(0x66U + i);
        dh_se[i]      = (uint8_t)(0x77U + i);
        psk[i]        = (uint8_t)(0x88U + i);
    }
    memset(enc_static, 0xAB, sizeof(enc_static));
    memset(enc_ts, 0xCD, sizeof(enc_ts));
    memset(enc_empty, 0xEF, sizeof(enc_empty));

    uint8_t init_k1[32], init_k2[32], init_k3[32];
    uint8_t resp_k1[32], resp_k2[32], resp_k3[32];

    /* Initiator path */
    assert(kira_wgn_mix_hash(&init_state, s_resp_pub, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&init_state, e_init_pub, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&init_state, e_init_pub, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&init_state, dh_es, 32U, init_k1) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&init_state, enc_static, sizeof(enc_static)) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&init_state, dh_ss, 32U, init_k2) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&init_state, enc_ts, sizeof(enc_ts)) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&init_state, e_resp_pub, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&init_state, e_resp_pub, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&init_state, dh_ee, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&init_state, dh_se, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key_and_hash(&init_state, psk, 32U, init_k3) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&init_state, enc_empty, sizeof(enc_empty)) == KIRA_WGN_OK);

    /* Responder path (must converge to identical keys and transcript hash) */
    assert(kira_wgn_mix_hash(&resp_state, s_resp_pub, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&resp_state, e_init_pub, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&resp_state, e_init_pub, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&resp_state, dh_es, 32U, resp_k1) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&resp_state, enc_static, sizeof(enc_static)) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&resp_state, dh_ss, 32U, resp_k2) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&resp_state, enc_ts, sizeof(enc_ts)) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&resp_state, e_resp_pub, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&resp_state, e_resp_pub, 32U) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&resp_state, dh_ee, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key(&resp_state, dh_se, 32U, NULL) == KIRA_WGN_OK);
    assert(kira_wgn_mix_key_and_hash(&resp_state, psk, 32U, resp_k3) == KIRA_WGN_OK);
    assert(kira_wgn_mix_hash(&resp_state, enc_empty, sizeof(enc_empty)) == KIRA_WGN_OK);

    assert(memcmp(init_k1, resp_k1, 32U) == 0);
    assert(memcmp(init_k2, resp_k2, 32U) == 0);
    assert(memcmp(init_k3, resp_k3, 32U) == 0);
    assert(memcmp(init_state.chaining_key, resp_state.chaining_key, 32U) == 0);
    assert(memcmp(init_state.hash, resp_state.hash, 32U) == 0);

    /* Transport key split */
    uint8_t tx_i[32], rx_i[32], tx_r[32], rx_r[32];
    assert(kira_wgn_split(&init_state, tx_i, rx_i) == KIRA_WGN_OK);
    assert(kira_wgn_split(&resp_state, tx_r, rx_r) == KIRA_WGN_OK);
    assert(memcmp(tx_i, tx_r, 32U) == 0);
    assert(memcmp(rx_i, rx_r, 32U) == 0);
    assert(memcmp(tx_i, rx_i, 32U) != 0);

    /* Invalid parameter checks */
    assert(kira_wgn_blake2s(NULL, 0U, NULL, 0U, NULL, 32U) == KIRA_WGN_ERR_INVALID);
    assert(kira_wgn_blake2s(NULL, 0U, NULL, 0U, tx_i, 0U) == KIRA_WGN_ERR_INVALID);
    assert(kira_wgn_blake2s(NULL, 0U, NULL, 0U, tx_i, 33U) == KIRA_WGN_ERR_INVALID);
    assert(kira_wgn_blake2s(tx_i, 33U, NULL, 0U, tx_i, 32U) == KIRA_WGN_ERR_INVALID);
    assert(kira_wgn_state_init(NULL) == KIRA_WGN_ERR_INVALID);
    assert(kira_wgn_mix_hash(NULL, psk, 32U) == KIRA_WGN_ERR_INVALID);
    assert(kira_wgn_mix_key(NULL, psk, 32U, NULL) == KIRA_WGN_ERR_INVALID);
    assert(kira_wgn_mix_key_and_hash(&init_state, psk, 32U, NULL) == KIRA_WGN_ERR_INVALID);

    /* State wipe verification */
    kira_wgn_state_zero(&init_state);
    kira_wgn_state_zero(&resp_state);
    uint8_t zeros[32];
    memset(zeros, 0, sizeof(zeros));
    assert(memcmp(init_state.chaining_key, zeros, 32U) == 0);
    assert(memcmp(init_state.hash, zeros, 32U) == 0);
}

int main(void)
{
    test_blake2s_rfc7693_vectors();
    test_hmac_and_kdf123();
    test_noise_ikpsk2_transcript_and_schedule();

    printf("PASS: test_wireguard_noise (RFC 7693 BLAKE2s-256, HMAC/KDF1-3, WireGuard Noise_IKpsk2 C0/H0 & MixHash/MixKey/MixKeyAndHash)\n");
    return 0;
}
