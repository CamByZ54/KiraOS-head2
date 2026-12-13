#include "kira_ssh_wire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void test_binary_packet_framing_alignments(void)
{
    const size_t block_sizes[] = { 0U, 4U, 8U, 16U, 32U };
    uint8_t payload[64];
    uint8_t wire[256];

    for (size_t i = 0U; i < sizeof(payload); ++i) {
        payload[i] = (uint8_t)(0xA0U + i);
    }

    for (size_t bi = 0U; bi < sizeof(block_sizes) / sizeof(block_sizes[0]); ++bi) {
        size_t bs = block_sizes[bi];
        size_t eff = (bs < 8U) ? 8U : bs;

        for (size_t plen = 0U; plen <= sizeof(payload); ++plen) {
            size_t expected = kira_sshw_packet_wire_size(plen, bs);
            assert(expected >= 16U);
            assert((expected % eff) == 0U);

            size_t out_len = 0U;
            kira_sshw_err_t err = kira_sshw_pack_packet(
                payload, plen, bs, 0x12345678ULL + plen, wire, sizeof(wire), &out_len);
            assert(err == KIRA_SSHW_OK);
            assert(out_len == expected);

            /* Verify raw RFC 4253 Section 6 header fields */
            uint32_t pkt_len = read_be32(wire);
            uint8_t pad_len = wire[4];
            assert((size_t)pkt_len + 4U == out_len);
            assert(pad_len >= KIRA_SSHW_MIN_PADDING_LEN);
            assert((size_t)pkt_len == 1U + plen + (size_t)pad_len);

            /* Round-trip unpack */
            const uint8_t *up_payload = NULL;
            size_t up_len = 0U;
            uint8_t up_pad = 0U;
            size_t consumed = 0U;
            err = kira_sshw_unpack_packet(wire, out_len, bs,
                                          &up_payload, &up_len, &up_pad, &consumed);
            assert(err == KIRA_SSHW_OK);
            assert(up_len == plen);
            assert(up_pad == pad_len);
            assert(consumed == out_len);
            if (plen > 0U) {
                assert(memcmp(up_payload, payload, plen) == 0);
            }
        }
    }
}

static void test_binary_packet_error_cases(void)
{
    const uint8_t msg[] = { 0x05, 0x01, 0x02, 0x03 };
    uint8_t wire[64];
    size_t wire_len = 0U;

    /* Buffer too small */
    assert(kira_sshw_pack_packet(msg, sizeof(msg), 8U, 1ULL, wire, 8U, &wire_len) ==
           KIRA_SSHW_ERR_BUFFER_TOO_SMALL);

    /* Pack validly */
    assert(kira_sshw_pack_packet(msg, sizeof(msg), 16U, 42ULL, wire, sizeof(wire), &wire_len) ==
           KIRA_SSHW_OK);
    assert(wire_len == 16U);

    const uint8_t *out_p = NULL;
    size_t out_l = 0U;

    /* Incomplete stream reads */
    assert(kira_sshw_unpack_packet(wire, 3U, 16U, &out_p, &out_l, NULL, NULL) ==
           KIRA_SSHW_ERR_INCOMPLETE);
    assert(kira_sshw_unpack_packet(wire, wire_len - 1U, 16U, &out_p, &out_l, NULL, NULL) ==
           KIRA_SSHW_ERR_INCOMPLETE);

    /* Malformed padding_length < 4 */
    uint8_t bad[16];
    memcpy(bad, wire, 16U);
    bad[4] = 3U;
    assert(kira_sshw_unpack_packet(bad, sizeof(bad), 16U, &out_p, &out_l, NULL, NULL) ==
           KIRA_SSHW_ERR_MALFORMED);

    /* Malformed padding_length > packet_length - 1 */
    memcpy(bad, wire, 16U);
    bad[4] = 200U;
    assert(kira_sshw_unpack_packet(bad, sizeof(bad), 16U, &out_p, &out_l, NULL, NULL) ==
           KIRA_SSHW_ERR_MALFORMED);

    /* Unaligned packet_length (total not multiple of 16) */
    memcpy(bad, wire, 16U);
    bad[0] = 0U; bad[1] = 0U; bad[2] = 0U; bad[3] = 10U; /* total = 14 */
    assert(kira_sshw_unpack_packet(bad, sizeof(bad), 16U, &out_p, &out_l, NULL, NULL) ==
           KIRA_SSHW_ERR_MALFORMED);

    /* Oversized packet_length */
    memcpy(bad, wire, 16U);
    bad[0] = 0x7FU; bad[1] = 0xFFU; bad[2] = 0xFFU; bad[3] = 0xFFU;
    assert(kira_sshw_unpack_packet(bad, sizeof(bad), 8U, &out_p, &out_l, NULL, NULL) ==
           KIRA_SSHW_ERR_PACKET_TOO_LARGE);
}

static void test_kexinit_codec_and_framed_roundtrip(void)
{
    kira_sshw_kexinit_t orig;
    assert(kira_sshw_kexinit_init_defaults(&orig, 0xCAFEBABEULL) == KIRA_SSHW_OK);
    orig.first_kex_packet_follows = true;
    strcpy(orig.languages_c2s, "en-US,hi-IN");
    strcpy(orig.languages_s2c, "en-US");

    uint8_t payload[2048];
    size_t payload_len = 0U;
    assert(kira_sshw_encode_kexinit(&orig, payload, sizeof(payload), &payload_len) ==
           KIRA_SSHW_OK);
    assert(payload[0] == KIRA_SSHW_MSG_KEXINIT);
    assert(memcmp(payload + 1U, orig.cookie, KIRA_SSHW_COOKIE_LEN) == 0);

    /* Frame inside RFC 4253 binary packet (block_size = 16) */
    uint8_t wire[2560];
    size_t wire_len = 0U;
    assert(kira_sshw_pack_packet(payload, payload_len, 16U, 0x9999ULL,
                                 wire, sizeof(wire), &wire_len) == KIRA_SSHW_OK);
    assert((wire_len % 16U) == 0U);

    /* Unpack binary packet then decode KEXINIT */
    const uint8_t *rx_payload = NULL;
    size_t rx_payload_len = 0U;
    uint8_t rx_pad = 0U;
    size_t consumed = 0U;
    assert(kira_sshw_unpack_packet(wire, wire_len, 16U,
                                   &rx_payload, &rx_payload_len, &rx_pad, &consumed) ==
           KIRA_SSHW_OK);
    assert(rx_payload_len == payload_len);
    assert(rx_pad >= 4U);
    assert(consumed == wire_len);

    kira_sshw_kexinit_t decoded;
    assert(kira_sshw_decode_kexinit(rx_payload, rx_payload_len, &decoded) == KIRA_SSHW_OK);
    assert(memcmp(decoded.cookie, orig.cookie, KIRA_SSHW_COOKIE_LEN) == 0);
    assert(strcmp(decoded.kex_algorithms, orig.kex_algorithms) == 0);
    assert(strcmp(decoded.server_host_key_algorithms, orig.server_host_key_algorithms) == 0);
    assert(strcmp(decoded.encryption_c2s, orig.encryption_c2s) == 0);
    assert(strcmp(decoded.encryption_s2c, orig.encryption_s2c) == 0);
    assert(strcmp(decoded.mac_c2s, orig.mac_c2s) == 0);
    assert(strcmp(decoded.mac_s2c, orig.mac_s2c) == 0);
    assert(strcmp(decoded.compression_c2s, orig.compression_c2s) == 0);
    assert(strcmp(decoded.compression_s2c, orig.compression_s2c) == 0);
    assert(strcmp(decoded.languages_c2s, "en-US,hi-IN") == 0);
    assert(strcmp(decoded.languages_s2c, "en-US") == 0);
    assert(decoded.first_kex_packet_follows == true);
    assert(decoded.reserved == 0U);

    /* Wrong opcode rejected */
    payload[0] = 21U; /* SSH_MSG_NEWKEYS */
    assert(kira_sshw_decode_kexinit(payload, payload_len, &decoded) == KIRA_SSHW_ERR_BAD_OPCODE);
    payload[0] = KIRA_SSHW_MSG_KEXINIT;

    /* Truncated payload rejected */
    assert(kira_sshw_decode_kexinit(payload, payload_len - 1U, &decoded) == KIRA_SSHW_ERR_MALFORMED);
}

static void test_rfc4253_first_match_negotiator(void)
{
    char chosen[128];

    /* Client preference order wins over server preference order */
    assert(kira_sshw_negotiate_list(
               "curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group1-sha1",
               "diffie-hellman-group14-sha256,curve25519-sha256",
               chosen, sizeof(chosen)) == KIRA_SSHW_OK);
    assert(strcmp(chosen, "curve25519-sha256") == 0);

    /* Second client item matches first server item */
    assert(kira_sshw_negotiate_list(
               "sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256",
               "ecdh-sha2-nistp256,curve25519-sha256",
               chosen, sizeof(chosen)) == KIRA_SSHW_OK);
    assert(strcmp(chosen, "curve25519-sha256") == 0);

    /* Must NOT substring-match (aes128-ctr vs aes128-ctr-v2) */
    assert(kira_sshw_negotiate_list(
               "aes128-ctr,aes256-ctr",
               "aes128-ctr-v2,my-aes128-ctr,aes256-ctr",
               chosen, sizeof(chosen)) == KIRA_SSHW_OK);
    assert(strcmp(chosen, "aes256-ctr") == 0);

    /* No common algorithm */
    assert(kira_sshw_negotiate_list(
               "ssh-ed25519",
               "ssh-rsa,ecdsa-sha2-nistp256",
               chosen, sizeof(chosen)) == KIRA_SSHW_ERR_NO_MATCH);
    assert(chosen[0] == '\0');

    /* Empty list -> no match */
    assert(kira_sshw_negotiate_list("", "none", chosen, sizeof(chosen)) ==
           KIRA_SSHW_ERR_NO_MATCH);

    /* Output buffer too small */
    char tiny[4];
    assert(kira_sshw_negotiate_list("ssh-ed25519", "ssh-ed25519", tiny, sizeof(tiny)) ==
           KIRA_SSHW_ERR_BUFFER_TOO_SMALL);
}

static void test_full_kexinit_negotiation(void)
{
    kira_sshw_kexinit_t client, server;
    assert(kira_sshw_kexinit_init_defaults(&client, 100ULL) == KIRA_SSHW_OK);
    assert(kira_sshw_kexinit_init_defaults(&server, 200ULL) == KIRA_SSHW_OK);

    strcpy(client.kex_algorithms, "sntrup761x25519-sha512,curve25519-sha256");
    strcpy(server.kex_algorithms, "diffie-hellman-group14-sha256,curve25519-sha256");
    strcpy(client.server_host_key_algorithms, "ssh-ed25519,rsa-sha2-512");
    strcpy(server.server_host_key_algorithms, "rsa-sha2-512,ssh-ed25519");
    strcpy(client.encryption_c2s, "aes256-gcm@openssh.com,aes128-ctr");
    strcpy(server.encryption_c2s, "aes128-ctr,aes256-gcm@openssh.com");
    strcpy(client.mac_s2c, "hmac-sha2-512,hmac-sha2-256");
    strcpy(server.mac_s2c, "hmac-sha2-256,hmac-sha2-512");

    kira_sshw_negotiated_t neg;
    assert(kira_sshw_negotiate_kexinit(&client, &server, &neg) == KIRA_SSHW_OK);
    assert(strcmp(neg.kex, "curve25519-sha256") == 0);
    assert(strcmp(neg.host_key, "ssh-ed25519") == 0);
    assert(strcmp(neg.encryption_c2s, "aes256-gcm@openssh.com") == 0);
    assert(strcmp(neg.mac_s2c, "hmac-sha2-512") == 0);
    assert(strcmp(neg.compression_c2s, "none") == 0);
    assert(neg.kex_guess_correct == false);

    /* When both first kex and first host key match, kex_guess_correct is true */
    strcpy(client.kex_algorithms, "curve25519-sha256,diffie-hellman-group14-sha256");
    strcpy(server.kex_algorithms, "curve25519-sha256");
    strcpy(server.server_host_key_algorithms, "ssh-ed25519,rsa-sha2-512");
    assert(kira_sshw_negotiate_kexinit(&client, &server, &neg) == KIRA_SSHW_OK);
    assert(neg.kex_guess_correct == true);

    /* Mismatched compression fails negotiation */
    strcpy(server.compression_c2s, "zlib@openssh.com");
    assert(kira_sshw_negotiate_kexinit(&client, &server, &neg) == KIRA_SSHW_ERR_NO_MATCH);

    /* Error strings non-empty */
    assert(strcmp(kira_sshw_err_str(KIRA_SSHW_OK), "ok") == 0);
    assert(strcmp(kira_sshw_err_str(KIRA_SSHW_ERR_NO_MATCH), "no common algorithm") == 0);
}

int main(void)
{
    test_binary_packet_framing_alignments();
    test_binary_packet_error_cases();
    test_kexinit_codec_and_framed_roundtrip();
    test_rfc4253_first_match_negotiator();
    test_full_kexinit_negotiation();

    printf("PASS: test_ssh_wire (RFC 4253 packet framing, SSH_MSG_KEXINIT codec, first-match negotiator)\n");
    return 0;
}
