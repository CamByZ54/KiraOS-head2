#ifndef KIRA_TLS_H
#define KIRA_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* KiraOS v1.0.0 — RFC 8446 TLS 1.3 Record & ClientHello/ServerHello Framing Engine */
#define KIRA_TLS_VERSION_STR          "1.0.0"

/* Protocol Versions (RFC 8446 Section 4.1.2, 4.2.1, 5.1) */
#define KIRA_TLS_VERSION_1_0          0x0301U
#define KIRA_TLS_VERSION_1_1          0x0302U
#define KIRA_TLS_VERSION_1_2          0x0303U
#define KIRA_TLS_VERSION_1_3          0x0304U

/* Record Layer Constants (RFC 8446 Section 5.1, 5.2) */
#define KIRA_TLS_RECORD_HEADER_SIZE   5U
#define KIRA_TLS_HANDSHAKE_HDR_SIZE   4U
#define KIRA_TLS_MAX_PLAINTEXT_LEN    16384U  /* 2^14 bytes */
#define KIRA_TLS_MAX_CIPHERTEXT_LEN   16640U  /* 2^14 + 256 bytes */
#define KIRA_TLS_RANDOM_LEN           32U
#define KIRA_TLS_MAX_SESSION_ID_LEN   32U

/* Structural Limits (fixed-size, zero-allocation parsing) */
#define KIRA_TLS_MAX_CIPHER_SUITES    32U
#define KIRA_TLS_MAX_VERSIONS         16U
#define KIRA_TLS_MAX_ALPN_PROTOS      8U
#define KIRA_TLS_MAX_ALPN_PROTO_LEN   64U
#define KIRA_TLS_MAX_SNI_LEN          255U
#define KIRA_TLS_SNI_BUF_SIZE         256U
#define KIRA_TLS_MAX_EXTENSIONS       32U
#define KIRA_TLS_MAX_KEY_SHARE_LEN    133U    /* Covers X25519(32), P-256(65), P-384(97), P-521(133) */

/* TLS 1.3 Cipher Suites (RFC 8446 Appendix B.4) */
#define KIRA_TLS_AES_128_GCM_SHA256       0x1301U
#define KIRA_TLS_AES_256_GCM_SHA384       0x1302U
#define KIRA_TLS_CHACHA20_POLY1305_SHA256 0x1303U
#define KIRA_TLS_AES_128_CCM_SHA256       0x1304U
#define KIRA_TLS_AES_128_CCM_8_SHA256     0x1305U

/* TLS Extension Types (RFC 8446 Section 4.2, RFC 6066, RFC 7301) */
#define KIRA_TLS_EXT_SERVER_NAME          0x0000U
#define KIRA_TLS_EXT_SUPPORTED_GROUPS     0x000AU
#define KIRA_TLS_EXT_SIGNATURE_ALGORITHMS 0x000DU
#define KIRA_TLS_EXT_ALPN                 0x0010U
#define KIRA_TLS_EXT_SUPPORTED_VERSIONS   0x002BU
#define KIRA_TLS_EXT_PSK_KEY_EXCHANGE     0x002DU
#define KIRA_TLS_EXT_KEY_SHARE            0x0033U

/* Named Groups (RFC 8446 Section 4.2.7) */
#define KIRA_TLS_GROUP_SECP256R1          0x0017U
#define KIRA_TLS_GROUP_SECP384R1          0x0018U
#define KIRA_TLS_GROUP_SECP521R1          0x0019U
#define KIRA_TLS_GROUP_X25519             0x001DU
#define KIRA_TLS_GROUP_X448               0x001EU

/* SNI Name Type (RFC 6066 Section 3) */
#define KIRA_TLS_SNI_HOST_NAME            0x00U

typedef enum {
    KIRA_TLS_OK                      =  0,
    KIRA_TLS_ERR_INVAL               = -1,
    KIRA_TLS_ERR_BUFFER              = -2,
    KIRA_TLS_ERR_TRUNCATED           = -3,
    KIRA_TLS_ERR_FORMAT              = -4,
    KIRA_TLS_ERR_RECORD_OVERFLOW     = -5,
    KIRA_TLS_ERR_INVALID_TYPE        = -6,
    KIRA_TLS_ERR_UNSUPPORTED_VERSION = -7,
    KIRA_TLS_ERR_DUPLICATE_EXT       = -8,
    KIRA_TLS_ERR_BAD_EXTENSION       = -9,
    KIRA_TLS_ERR_OVERFLOW            = -10
} kira_tls_err_t;

typedef enum {
    KIRA_TLS_CONTENT_INVALID            = 0,
    KIRA_TLS_CONTENT_CHANGE_CIPHER_SPEC = 20,
    KIRA_TLS_CONTENT_ALERT              = 21,
    KIRA_TLS_CONTENT_HANDSHAKE          = 22,
    KIRA_TLS_CONTENT_APPLICATION_DATA   = 23
} kira_tls_content_type_t;

typedef enum {
    KIRA_TLS_HS_CLIENT_HELLO        = 1,
    KIRA_TLS_HS_SERVER_HELLO        = 2,
    KIRA_TLS_HS_NEW_SESSION_TICKET  = 4,
    KIRA_TLS_HS_END_OF_EARLY_DATA   = 5,
    KIRA_TLS_HS_ENCRYPTED_EXTENSIONS = 8,
    KIRA_TLS_HS_CERTIFICATE         = 11,
    KIRA_TLS_HS_CERTIFICATE_REQUEST = 13,
    KIRA_TLS_HS_CERTIFICATE_VERIFY  = 15,
    KIRA_TLS_HS_FINISHED            = 20,
    KIRA_TLS_HS_KEY_UPDATE          = 24,
    KIRA_TLS_HS_MESSAGE_HASH        = 254
} kira_tls_handshake_type_t;

typedef enum {
    KIRA_TLS_ALERT_LEVEL_WARNING = 1,
    KIRA_TLS_ALERT_LEVEL_FATAL   = 2
} kira_tls_alert_level_t;

typedef enum {
    KIRA_TLS_ALERT_CLOSE_NOTIFY            = 0,
    KIRA_TLS_ALERT_UNEXPECTED_MESSAGE      = 10,
    KIRA_TLS_ALERT_BAD_RECORD_MAC          = 20,
    KIRA_TLS_ALERT_RECORD_OVERFLOW         = 22,
    KIRA_TLS_ALERT_HANDSHAKE_FAILURE       = 40,
    KIRA_TLS_ALERT_BAD_CERTIFICATE         = 42,
    KIRA_TLS_ALERT_ILLEGAL_PARAMETER       = 47,
    KIRA_TLS_ALERT_DECODE_ERROR            = 50,
    KIRA_TLS_ALERT_DECRYPT_ERROR           = 51,
    KIRA_TLS_ALERT_PROTOCOL_VERSION        = 70,
    KIRA_TLS_ALERT_INTERNAL_ERROR          = 80,
    KIRA_TLS_ALERT_MISSING_EXTENSION       = 109,
    KIRA_TLS_ALERT_UNSUPPORTED_EXTENSION   = 110,
    KIRA_TLS_ALERT_UNRECOGNIZED_NAME       = 112,
    KIRA_TLS_ALERT_NO_APPLICATION_PROTOCOL = 120
} kira_tls_alert_desc_t;

/* Parsed TLS 1.3 Record View (zero-copy payload pointer into caller buffer) */
typedef struct {
    uint8_t        content_type;
    uint16_t       legacy_record_version;
    uint16_t       length;
    const uint8_t *payload;
    size_t         record_size; /* 5 + length */
} kira_tls_record_t;

/* Parsed TLS Alert Message */
typedef struct {
    uint8_t level;
    uint8_t description;
} kira_tls_alert_t;

/* Parsed TLS Handshake Header View */
typedef struct {
    uint8_t        msg_type;
    uint32_t       length;      /* 24-bit handshake body length */
    const uint8_t *body;
    size_t         total_size;  /* 4 + length */
} kira_tls_handshake_hdr_t;

/* Raw Extension Summary Entry */
typedef struct {
    uint16_t type;
    uint16_t length;
} kira_tls_ext_info_t;

/* ClientHello Builder Configuration */
typedef struct {
    uint8_t      random[KIRA_TLS_RANDOM_LEN];
    bool         has_random; /* If false, deterministic non-zero fallback pattern is used */

    uint8_t      legacy_session_id[KIRA_TLS_MAX_SESSION_ID_LEN];
    uint8_t      legacy_session_id_len;

    const uint16_t *cipher_suites;      /* NULL => defaults to {AES_256_GCM_SHA384, CHACHA20_POLY1305_SHA256} */
    size_t          cipher_suite_count;

    const char     *sni_hostname;       /* Optional SNI server_name (e.g. "kiraos.dev") */

    const char *const *alpn_protocols;  /* NULL => defaults to {"h2", "http/1.1"} when use_default_alpn is true */
    size_t             alpn_count;
    bool               use_default_alpn;

    const uint16_t *supported_versions; /* NULL => defaults to {0x0304} */
    size_t          supported_version_count;

    uint16_t        key_share_group;    /* Optional: 0 to omit key_share extension */
    const uint8_t  *key_share_data;
    uint16_t        key_share_len;
} kira_tls_client_hello_cfg_t;

/* Parsed ClientHello Structure */
typedef struct {
    uint16_t legacy_version;
    uint8_t  random[KIRA_TLS_RANDOM_LEN];
    uint8_t  legacy_session_id[KIRA_TLS_MAX_SESSION_ID_LEN];
    uint8_t  legacy_session_id_len;

    uint16_t cipher_suites[KIRA_TLS_MAX_CIPHER_SUITES];
    size_t   cipher_suite_count;

    bool     has_sni;
    char     sni_hostname[KIRA_TLS_SNI_BUF_SIZE];

    bool     has_alpn;
    char     alpn_protocols[KIRA_TLS_MAX_ALPN_PROTOS][KIRA_TLS_MAX_ALPN_PROTO_LEN];
    size_t   alpn_count;

    bool     has_supported_versions;
    uint16_t supported_versions[KIRA_TLS_MAX_VERSIONS];
    size_t   supported_version_count;
    bool     supports_tls13;

    bool     has_key_share;
    uint16_t key_share_group;
    uint8_t  key_share_data[KIRA_TLS_MAX_KEY_SHARE_LEN];
    uint16_t key_share_len;

    kira_tls_ext_info_t extensions[KIRA_TLS_MAX_EXTENSIONS];
    size_t              extension_count;
} kira_tls_client_hello_t;

/* ServerHello Builder Configuration */
typedef struct {
    uint8_t  random[KIRA_TLS_RANDOM_LEN];
    bool     has_random;
    bool     is_hello_retry_request; /* If true, writes RFC 8446 HRR magic random */

    uint8_t  legacy_session_id_echo[KIRA_TLS_MAX_SESSION_ID_LEN];
    uint8_t  legacy_session_id_len;

    uint16_t cipher_suite;           /* e.g. KIRA_TLS_AES_256_GCM_SHA384 */
    uint16_t selected_version;       /* 0 => defaults to KIRA_TLS_VERSION_1_3 (0x0304) */

    uint16_t       key_share_group;  /* Optional: 0 to omit */
    const uint8_t *key_share_data;   /* Ignored when is_hello_retry_request is true */
    uint16_t       key_share_len;
} kira_tls_server_hello_cfg_t;

/* Parsed ServerHello Structure */
typedef struct {
    uint16_t legacy_version;
    uint8_t  random[KIRA_TLS_RANDOM_LEN];
    bool     is_hello_retry_request;

    uint8_t  legacy_session_id_echo[KIRA_TLS_MAX_SESSION_ID_LEN];
    uint8_t  legacy_session_id_len;

    uint16_t cipher_suite;
    uint8_t  legacy_compression_method;

    bool     has_supported_versions;
    uint16_t selected_version;
    bool     is_tls13;

    bool     has_key_share;
    uint16_t key_share_group;
    uint8_t  key_share_data[KIRA_TLS_MAX_KEY_SHARE_LEN];
    uint16_t key_share_len;

    kira_tls_ext_info_t extensions[KIRA_TLS_MAX_EXTENSIONS];
    size_t              extension_count;
} kira_tls_server_hello_t;

/* Record Layer Framing (RFC 8446 Section 5) */
kira_tls_err_t kira_tls_record_encode(
    uint8_t content_type,
    uint16_t legacy_record_version,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

kira_tls_err_t kira_tls_record_decode(
    const uint8_t *buf,
    size_t buf_len,
    kira_tls_record_t *out_record);

/* Alert & ApplicationData Record Helpers (RFC 8446 Sections 5.2, 5.4, 6) */
kira_tls_err_t kira_tls_alert_encode_record(
    uint8_t level,
    uint8_t description,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

kira_tls_err_t kira_tls_alert_decode_record(
    const uint8_t *buf,
    size_t buf_len,
    kira_tls_alert_t *out_alert,
    size_t *out_consumed);

kira_tls_err_t kira_tls_appdata_encode_record(
    const uint8_t *data,
    size_t data_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

kira_tls_err_t kira_tls_appdata_decode_record(
    const uint8_t *buf,
    size_t buf_len,
    const uint8_t **out_data,
    size_t *out_data_len,
    size_t *out_consumed);

/* Handshake Framing (RFC 8446 Section 4) */
kira_tls_err_t kira_tls_handshake_decode_header(
    const uint8_t *buf,
    size_t buf_len,
    kira_tls_handshake_hdr_t *out_hdr);

/* ClientHello Builder & Parser (RFC 8446 Section 4.1.2) */
void kira_tls_client_hello_cfg_init(kira_tls_client_hello_cfg_t *cfg, const char *sni_hostname);

kira_tls_err_t kira_tls_client_hello_build(
    const kira_tls_client_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

kira_tls_err_t kira_tls_client_hello_build_record(
    const kira_tls_client_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

kira_tls_err_t kira_tls_client_hello_parse(
    const uint8_t *hs_buf,
    size_t hs_len,
    kira_tls_client_hello_t *out_ch);

kira_tls_err_t kira_tls_client_hello_parse_record(
    const uint8_t *record_buf,
    size_t record_len,
    kira_tls_client_hello_t *out_ch,
    size_t *out_consumed);

/* ServerHello Builder & Parser (RFC 8446 Section 4.1.3) */
void kira_tls_server_hello_cfg_init(kira_tls_server_hello_cfg_t *cfg, uint16_t cipher_suite);

kira_tls_err_t kira_tls_server_hello_build(
    const kira_tls_server_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

kira_tls_err_t kira_tls_server_hello_build_record(
    const kira_tls_server_hello_cfg_t *cfg,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

kira_tls_err_t kira_tls_server_hello_parse(
    const uint8_t *hs_buf,
    size_t hs_len,
    kira_tls_server_hello_t *out_sh);

kira_tls_err_t kira_tls_server_hello_parse_record(
    const uint8_t *record_buf,
    size_t record_len,
    kira_tls_server_hello_t *out_sh,
    size_t *out_consumed);

/* Diagnostic & String Helpers */
const char *kira_tls_strerror(kira_tls_err_t err);
const char *kira_tls_content_type_name(uint8_t content_type);
const char *kira_tls_cipher_suite_name(uint16_t cipher_suite);
const char *kira_tls_version_name(uint16_t version);
const char *kira_tls_alert_name(uint8_t description);

#endif /* KIRA_TLS_H */
