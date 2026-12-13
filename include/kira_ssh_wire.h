#ifndef KIRA_SSH_WIRE_H
#define KIRA_SSH_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.8.0 RFC 4253 SSH Transport Layer Binary Packet Framing &
 * SSH_MSG_KEXINIT Algorithm Negotiator.
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - RFC 4253 Section 6 Binary Packet Protocol:
 *       uint32    packet_length
 *       byte      padding_length (>= 4, <= 255; total length multiple of max(8, block_size))
 *       byte[n1]  payload
 *       byte[n2]  padding (deterministic PRNG when seeded)
 *   - RFC 4253 Section 7.1 SSH_MSG_KEXINIT (opcode 20) wire codec:
 *       byte      20
 *       byte[16]  cookie
 *       10x       SSH name-list strings (uint32 BE length + comma-separated ASCII)
 *       boolean   first_kex_packet_follows
 *       uint32    reserved (0)
 *   - RFC 4253 Section 7.1 first-match algorithm list negotiator:
 *       kira_sshw_negotiate_list(client_csv, server_csv, out, out_sz)
 *       kira_sshw_negotiate_kexinit(client, server, out)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Version & protocol constants */
#define KIRA_SSHW_VERSION_MAJOR        2U
#define KIRA_SSHW_VERSION_MINOR        8U
#define KIRA_SSHW_VERSION_PATCH        0U

#define KIRA_SSHW_MSG_KEXINIT          20U
#define KIRA_SSHW_COOKIE_LEN           16U
#define KIRA_SSHW_MIN_BLOCK_SIZE       8U
#define KIRA_SSHW_MAX_BLOCK_SIZE       128U
#define KIRA_SSHW_MIN_PADDING_LEN      4U
#define KIRA_SSHW_MAX_PADDING_LEN      255U
#define KIRA_SSHW_MIN_PACKET_SIZE      16U
#define KIRA_SSHW_MIN_MAX_PACKET_SIZE  35000U   /* RFC 4253 Section 6.1 mandatory floor */
#define KIRA_SSHW_MAX_PACKET_SIZE      262144U  /* 256 KiB safety ceiling */

#define KIRA_SSHW_NAMELIST_MAX         1024U
#define KIRA_SSHW_ALGO_NAME_MAX        128U

typedef enum kira_sshw_err {
    KIRA_SSHW_OK                   =  0,
    KIRA_SSHW_ERR_INVALID_ARG      = -1,
    KIRA_SSHW_ERR_BUFFER_TOO_SMALL = -2,
    KIRA_SSHW_ERR_INCOMPLETE       = -3,
    KIRA_SSHW_ERR_MALFORMED        = -4,
    KIRA_SSHW_ERR_PACKET_TOO_LARGE = -5,
    KIRA_SSHW_ERR_BAD_OPCODE       = -6,
    KIRA_SSHW_ERR_NO_MATCH         = -7
} kira_sshw_err_t;

/* RFC 4253 Section 7.1 SSH_MSG_KEXINIT payload structure */
typedef struct kira_sshw_kexinit {
    uint8_t  cookie[KIRA_SSHW_COOKIE_LEN];
    char     kex_algorithms[KIRA_SSHW_NAMELIST_MAX];
    char     server_host_key_algorithms[KIRA_SSHW_NAMELIST_MAX];
    char     encryption_c2s[KIRA_SSHW_NAMELIST_MAX];
    char     encryption_s2c[KIRA_SSHW_NAMELIST_MAX];
    char     mac_c2s[KIRA_SSHW_NAMELIST_MAX];
    char     mac_s2c[KIRA_SSHW_NAMELIST_MAX];
    char     compression_c2s[KIRA_SSHW_NAMELIST_MAX];
    char     compression_s2c[KIRA_SSHW_NAMELIST_MAX];
    char     languages_c2s[KIRA_SSHW_NAMELIST_MAX];
    char     languages_s2c[KIRA_SSHW_NAMELIST_MAX];
    bool     first_kex_packet_follows;
    uint32_t reserved;
} kira_sshw_kexinit_t;

/* Full negotiated transport algorithm suite */
typedef struct kira_sshw_negotiated {
    char kex[KIRA_SSHW_ALGO_NAME_MAX];
    char host_key[KIRA_SSHW_ALGO_NAME_MAX];
    char encryption_c2s[KIRA_SSHW_ALGO_NAME_MAX];
    char encryption_s2c[KIRA_SSHW_ALGO_NAME_MAX];
    char mac_c2s[KIRA_SSHW_ALGO_NAME_MAX];
    char mac_s2c[KIRA_SSHW_ALGO_NAME_MAX];
    char compression_c2s[KIRA_SSHW_ALGO_NAME_MAX];
    char compression_s2c[KIRA_SSHW_ALGO_NAME_MAX];
    char languages_c2s[KIRA_SSHW_ALGO_NAME_MAX];
    char languages_s2c[KIRA_SSHW_ALGO_NAME_MAX];
    bool kex_guess_correct;
} kira_sshw_negotiated_t;

/* Human-readable error description */
const char *kira_sshw_err_str(kira_sshw_err_t err);

/* Compute exact RFC 4253 Section 6 wire packet size (0 on invalid arguments). */
size_t kira_sshw_packet_wire_size(size_t payload_len, size_t block_size);

/*
 * Pack a payload into an RFC 4253 Section 6 binary packet.
 * - block_size: cipher block size in bytes (0 defaults to 8; minimum effective alignment is 8).
 * - pad_seed: PRNG seed for deterministic padding bytes (0 uses a fixed non-zero default seed).
 */
kira_sshw_err_t kira_sshw_pack_packet(
    const uint8_t *payload,
    size_t payload_len,
    size_t block_size,
    uint64_t pad_seed,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

/*
 * Unpack and validate an RFC 4253 Section 6 binary packet from wire bytes.
 * Returns KIRA_SSHW_ERR_INCOMPLETE if wire_len is shorter than the declared packet length.
 * On success, *out_payload points into wire (zero-copy).
 */
kira_sshw_err_t kira_sshw_unpack_packet(
    const uint8_t *wire,
    size_t wire_len,
    size_t block_size,
    const uint8_t **out_payload,
    size_t *out_payload_len,
    uint8_t *out_padding_len,
    size_t *out_consumed);

/* Populate a kira_sshw_kexinit_t with modern SSHv2 defaults and a seeded 16-byte cookie. */
kira_sshw_err_t kira_sshw_kexinit_init_defaults(
    kira_sshw_kexinit_t *msg,
    uint64_t cookie_seed);

/* Encode SSH_MSG_KEXINIT (opcode 20) into raw SSH payload bytes. */
kira_sshw_err_t kira_sshw_encode_kexinit(
    const kira_sshw_kexinit_t *msg,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

/* Decode SSH_MSG_KEXINIT (opcode 20) from raw SSH payload bytes. */
kira_sshw_err_t kira_sshw_decode_kexinit(
    const uint8_t *payload,
    size_t payload_len,
    kira_sshw_kexinit_t *out_msg);

/*
 * RFC 4253 Section 7.1 first-match negotiator:
 * Picks the first comma-separated algorithm name in client_csv that also appears
 * in server_csv, writing the NUL-terminated result into out[out_sz].
 */
kira_sshw_err_t kira_sshw_negotiate_list(
    const char *client_csv,
    const char *server_csv,
    char *out,
    size_t out_sz);

/* Negotiate all algorithm categories between client and server SSH_MSG_KEXINIT messages. */
kira_sshw_err_t kira_sshw_negotiate_kexinit(
    const kira_sshw_kexinit_t *client,
    const kira_sshw_kexinit_t *server,
    kira_sshw_negotiated_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SSH_WIRE_H */
