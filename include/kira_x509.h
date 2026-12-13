#ifndef KIRA_X509_H
#define KIRA_X509_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.9.0 PEM & ASN.1 DER X.509 Certificate Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements a strict Base64 PEM decoder ("-----BEGIN CERTIFICATE-----") and
 * bounds-checked ASN.1 DER TLV parser extracting X.509 version, canonical hex
 * serial number, issuer/subject CN & organization, ISO-8601 validity notBefore
 * and notAfter strings (UTCTime & GeneralizedTime), signature algorithm OID,
 * and SubjectPublicKeyInfo algorithm/parameter OIDs.
 */

#define KIRA_X509_MAX_DER_SIZE  16384U
#define KIRA_X509_SERIAL_MAX    128U
#define KIRA_X509_CN_MAX        256U
#define KIRA_X509_ORG_MAX       256U
#define KIRA_X509_TIME_MAX      32U
#define KIRA_X509_OID_MAX       64U

/* ASN.1 DER tag constants */
#define KIRA_ASN1_TAG_BOOLEAN          0x01U
#define KIRA_ASN1_TAG_INTEGER          0x02U
#define KIRA_ASN1_TAG_BIT_STRING       0x03U
#define KIRA_ASN1_TAG_OCTET_STRING     0x04U
#define KIRA_ASN1_TAG_NULL             0x05U
#define KIRA_ASN1_TAG_OID              0x06U
#define KIRA_ASN1_TAG_UTF8_STRING      0x0CU
#define KIRA_ASN1_TAG_PRINTABLE_STRING 0x13U
#define KIRA_ASN1_TAG_T61_STRING       0x14U
#define KIRA_ASN1_TAG_IA5_STRING       0x16U
#define KIRA_ASN1_TAG_UTC_TIME         0x17U
#define KIRA_ASN1_TAG_GENERALIZED_TIME 0x18U
#define KIRA_ASN1_TAG_SEQUENCE         0x30U
#define KIRA_ASN1_TAG_SET              0x31U
#define KIRA_ASN1_TAG_CTX_CONSTRUCTED_0 0xA0U

/* Status / error codes */
#define KIRA_X509_OK                 0
#define KIRA_X509_ERR_ARGS          -1
#define KIRA_X509_ERR_PEM_FORMAT    -2
#define KIRA_X509_ERR_BASE64        -3
#define KIRA_X509_ERR_BUF_TOO_SMALL -4
#define KIRA_X509_ERR_DER_TRUNCATED -5
#define KIRA_X509_ERR_DER_LENGTH    -6
#define KIRA_X509_ERR_DER_TAG       -7
#define KIRA_X509_ERR_DER_TRAILING  -8
#define KIRA_X509_ERR_OID           -9
#define KIRA_X509_ERR_TIME          -10
#define KIRA_X509_ERR_VERSION       -11
#define KIRA_X509_ERR_STRUCTURE     -12

typedef struct {
    uint8_t        tag;
    const uint8_t *value;
    size_t         len;
    size_t         total_len; /* Header + value bytes consumed */
} kira_asn1_tlv_t;

typedef struct {
    uint8_t version;                             /* 1, 2, or 3 */
    char    serial_hex[KIRA_X509_SERIAL_MAX];    /* Canonical uppercase hex serial */
    char    sig_alg_oid[KIRA_X509_OID_MAX];      /* Signature algorithm OID */
    char    issuer_cn[KIRA_X509_CN_MAX];         /* Issuer Common Name (2.5.4.3) */
    char    issuer_org[KIRA_X509_ORG_MAX];       /* Issuer Organization (2.5.4.10) */
    char    subject_cn[KIRA_X509_CN_MAX];        /* Subject Common Name (2.5.4.3) */
    char    subject_org[KIRA_X509_ORG_MAX];      /* Subject Organization (2.5.4.10) */
    char    not_before[KIRA_X509_TIME_MAX];      /* ISO-8601 UTC: YYYY-MM-DDTHH:MM:SSZ */
    char    not_after[KIRA_X509_TIME_MAX];       /* ISO-8601 UTC: YYYY-MM-DDTHH:MM:SSZ */
    char    pubkey_alg_oid[KIRA_X509_OID_MAX];   /* SubjectPublicKeyInfo algorithm OID */
    char    pubkey_param_oid[KIRA_X509_OID_MAX]; /* Optional parameter OID (e.g. EC curve) */
    size_t  pubkey_bit_len;                      /* Raw subjectPublicKey BIT STRING bit count */
    size_t  der_len;                             /* Total DER bytes parsed */
} kira_x509_cert_t;

/* Base64 & PEM decoding */
int kira_x509_base64_decode(const char *b64,
                            size_t b64_len,
                            uint8_t *out,
                            size_t out_cap,
                            size_t *out_len);

int kira_x509_pem_to_der(const char *pem,
                         size_t pem_len,
                         uint8_t *out_der,
                         size_t der_cap,
                         size_t *out_der_len);

/* Bounds-checked ASN.1 DER TLV helpers */
int kira_asn1_read_tlv(const uint8_t *buf,
                       size_t len,
                       size_t *offset,
                       kira_asn1_tlv_t *out);

int kira_asn1_decode_oid(const uint8_t *val,
                         size_t len,
                         char *out,
                         size_t out_cap);

/* X.509 certificate inspection */
int kira_x509_parse_der(const uint8_t *der,
                        size_t der_len,
                        kira_x509_cert_t *out);

int kira_x509_parse_pem(const char *pem,
                        size_t pem_len,
                        kira_x509_cert_t *out);

/* Human-readable helpers */
const char *kira_x509_oid_name(const char *oid);
const char *kira_x509_strerror(int err);

#endif /* KIRA_X509_H */
