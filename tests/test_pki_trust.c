#include "kira_pki_trust.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* --------------------------------------------------------------------------
 * Deterministic clean-room test crypto & DER certificate builder
 * -------------------------------------------------------------------------- */

static uint64_t test_fnv1a64(uint64_t seed, const uint8_t *data, size_t len) {
    uint64_t h = seed;
    for (size_t i = 0U; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void test_sign_primitive(kira_pki_alg_id_t alg,
                                const uint8_t *pubkey, size_t pubkey_len,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out_sig[64]) {
    uint64_t base = 14695981039346656037ULL ^
                    ((uint64_t)alg * 0x9E3779B97F4A7C15ULL);
    base = test_fnv1a64(base, pubkey, pubkey_len);
    base = test_fnv1a64(base, msg, msg_len);
    for (size_t blk = 0U; blk < 8U; ++blk) {
        uint8_t tag = (uint8_t)blk;
        uint64_t v = test_fnv1a64(base ^ ((uint64_t)blk << 56), &tag, 1U);
        for (size_t b = 0U; b < 8U; ++b) {
            out_sig[blk * 8U + b] = (uint8_t)((v >> (b * 8U)) & 0xFFU);
        }
    }
}

typedef struct test_verify_stats {
    int calls_classical;
    int calls_pqc;
} test_verify_stats_t;

static int test_verify_primitive(kira_pki_alg_id_t alg,
                                 const uint8_t *pubkey, size_t pubkey_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len,
                                 uint8_t *scratch_buf, size_t scratch_len,
                                 void *user_ctx) {
    test_verify_stats_t *st = (test_verify_stats_t *)user_ctx;
    if (st != NULL) {
        if (alg == KIRA_PKI_ALG_ED25519 || alg == KIRA_PKI_ALG_ECDSA_P256) {
            st->calls_classical++;
        } else {
            st->calls_pqc++;
        }
    }
    if (sig_len != 64U || scratch_buf == NULL || scratch_len < 64U) {
        return KIRA_PKI_ERR_SIG_INVALID;
    }
    test_sign_primitive(alg, pubkey, pubkey_len, msg, msg_len, scratch_buf);
    uint8_t diff = 0U;
    for (size_t i = 0U; i < 64U; ++i) {
        diff |= (uint8_t)(scratch_buf[i] ^ sig[i]);
    }
    return (diff == 0U) ? KIRA_PKI_OK : KIRA_PKI_ERR_SIG_INVALID;
}

static size_t emit_tlv(uint8_t *dst, size_t cap, uint8_t tag,
                       const uint8_t *val, size_t val_len) {
    size_t hdr = 2U;
    if (val_len >= 128U && val_len <= 255U) {
        hdr = 3U;
    } else if (val_len >= 256U && val_len <= 65535U) {
        hdr = 4U;
    } else if (val_len > 65535U) {
        return 0U;
    }
    if (hdr + val_len > cap) {
        return 0U;
    }
    dst[0] = tag;
    if (val_len < 128U) {
        dst[1] = (uint8_t)val_len;
    } else if (val_len <= 255U) {
        dst[1] = 0x81U;
        dst[2] = (uint8_t)val_len;
    } else {
        dst[1] = 0x82U;
        dst[2] = (uint8_t)((val_len >> 8) & 0xFFU);
        dst[3] = (uint8_t)(val_len & 0xFFU);
    }
    if (val_len > 0U) {
        memcpy(dst + hdr, val, val_len);
    }
    return hdr + val_len;
}

typedef struct cert_spec {
    uint8_t           serial_byte;
    kira_pki_alg_id_t alg;
    const char       *issuer_cn;
    const char       *subject_cn;
    const char       *not_before;
    const char       *not_after;
    uint8_t           pk_c[33];
    size_t            pk_c_len;
    uint8_t           pk_q[32];
    uint8_t           sign_pk_c[33];
    size_t            sign_pk_c_len;
    uint8_t           sign_pk_q[32];
    bool              is_ca;
    bool              has_path_len;
    uint8_t           path_len;
    bool              include_key_usage;
    uint8_t           key_usage_byte;
    bool              corrupt_classical_sig;
    bool              corrupt_pqc_sig;
} cert_spec_t;

static size_t build_cert(uint8_t *out, size_t cap, const cert_spec_t *s) {
    const kira_pki_alg_ops_t *ops = kira_pki_alg_lookup_id(s->alg);
    if (ops == NULL) {
        return 0U;
    }

    uint8_t tmp1[512], tmp2[512], tbs_body[1024], tbs[1088], cert_body[1536];
    size_t tpos = 0U;

    /* [0] EXPLICIT Version v3 */
    uint8_t v2 = 0x02U;
    size_t n = emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_INTEGER, &v2, 1U);
    tpos += emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                     KIRA_PKI_TAG_CTX_0, tmp1, n);

    /* serialNumber */
    tpos += emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                     KIRA_PKI_TAG_INTEGER, &s->serial_byte, 1U);

    /* signature AlgorithmIdentifier */
    uint8_t alg_seq[32];
    size_t oid_n = emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_OID,
                            ops->oid_der, ops->oid_der_len);
    size_t alg_n = emit_tlv(alg_seq, sizeof(alg_seq),
                            KIRA_PKI_TAG_SEQUENCE, tmp1, oid_n);
    memcpy(tbs_body + tpos, alg_seq, alg_n);
    tpos += alg_n;

    /* issuer Name */
    n = emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_UTF8_STRING,
                 (const uint8_t *)s->issuer_cn, strlen(s->issuer_cn));
    tpos += emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                     KIRA_PKI_TAG_SEQUENCE, tmp1, n);

    /* validity */
    size_t vlen = 0U;
    uint8_t nb_tag = (strlen(s->not_before) == 15U)
                         ? KIRA_PKI_TAG_GENERALIZED_TIME
                         : KIRA_PKI_TAG_UTC_TIME;
    uint8_t na_tag = (strlen(s->not_after) == 15U)
                         ? KIRA_PKI_TAG_GENERALIZED_TIME
                         : KIRA_PKI_TAG_UTC_TIME;
    vlen += emit_tlv(tmp1 + vlen, sizeof(tmp1) - vlen, nb_tag,
                     (const uint8_t *)s->not_before, strlen(s->not_before));
    vlen += emit_tlv(tmp1 + vlen, sizeof(tmp1) - vlen, na_tag,
                     (const uint8_t *)s->not_after, strlen(s->not_after));
    tpos += emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                     KIRA_PKI_TAG_SEQUENCE, tmp1, vlen);

    /* subject Name */
    n = emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_UTF8_STRING,
                 (const uint8_t *)s->subject_cn, strlen(s->subject_cn));
    tpos += emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                     KIRA_PKI_TAG_SEQUENCE, tmp1, n);

    /* SPKI */
    uint8_t bs_buf[256];
    bs_buf[0] = 0x00U;
    size_t pk_payload_len = 0U;
    if (ops->is_hybrid) {
        size_t in = 0U;
        in += emit_tlv(tmp1 + in, sizeof(tmp1) - in, KIRA_PKI_TAG_OCTET_STRING,
                       s->pk_c, s->pk_c_len);
        in += emit_tlv(tmp1 + in, sizeof(tmp1) - in, KIRA_PKI_TAG_OCTET_STRING,
                       s->pk_q, 32U);
        pk_payload_len = emit_tlv(bs_buf + 1U, sizeof(bs_buf) - 1U,
                                  KIRA_PKI_TAG_SEQUENCE, tmp1, in);
    } else if (ops->is_pqc) {
        memcpy(bs_buf + 1U, s->pk_q, 32U);
        pk_payload_len = 32U;
    } else {
        memcpy(bs_buf + 1U, s->pk_c, s->pk_c_len);
        pk_payload_len = s->pk_c_len;
    }

    size_t spki_in = 0U;
    memcpy(tmp2 + spki_in, alg_seq, alg_n);
    spki_in += alg_n;
    spki_in += emit_tlv(tmp2 + spki_in, sizeof(tmp2) - spki_in,
                        KIRA_PKI_TAG_BIT_STRING, bs_buf, pk_payload_len + 1U);
    tpos += emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                     KIRA_PKI_TAG_SEQUENCE, tmp2, spki_in);

    /* [3] EXPLICIT Extensions */
    if (s->is_ca || s->include_key_usage) {
        uint8_t ext_items[256];
        size_t ext_items_len = 0U;
        uint8_t bool_true = 0xFFU;

        if (s->is_ca) {
            static const uint8_t oid_bc[] = { 0x55U, 0x1DU, 0x13U };
            size_t bc_in = 0U;
            bc_in += emit_tlv(tmp1 + bc_in, sizeof(tmp1) - bc_in,
                              KIRA_PKI_TAG_BOOLEAN, &bool_true, 1U);
            if (s->has_path_len) {
                bc_in += emit_tlv(tmp1 + bc_in, sizeof(tmp1) - bc_in,
                                  KIRA_PKI_TAG_INTEGER, &s->path_len, 1U);
            }
            size_t bc_seq = emit_tlv(tmp2, sizeof(tmp2),
                                     KIRA_PKI_TAG_SEQUENCE, tmp1, bc_in);
            size_t e = 0U;
            e += emit_tlv(tmp1 + e, sizeof(tmp1) - e, KIRA_PKI_TAG_OID,
                          oid_bc, sizeof(oid_bc));
            e += emit_tlv(tmp1 + e, sizeof(tmp1) - e, KIRA_PKI_TAG_BOOLEAN,
                          &bool_true, 1U);
            e += emit_tlv(tmp1 + e, sizeof(tmp1) - e, KIRA_PKI_TAG_OCTET_STRING,
                          tmp2, bc_seq);
            ext_items_len += emit_tlv(ext_items + ext_items_len,
                                      sizeof(ext_items) - ext_items_len,
                                      KIRA_PKI_TAG_SEQUENCE, tmp1, e);
        }

        if (s->include_key_usage) {
            static const uint8_t oid_ku[] = { 0x55U, 0x1DU, 0x0FU };
            uint8_t ku_raw[2] = { 0x00U, s->key_usage_byte };
            size_t ku_bs = emit_tlv(tmp2, sizeof(tmp2),
                                    KIRA_PKI_TAG_BIT_STRING, ku_raw, 2U);
            size_t e = 0U;
            e += emit_tlv(tmp1 + e, sizeof(tmp1) - e, KIRA_PKI_TAG_OID,
                          oid_ku, sizeof(oid_ku));
            e += emit_tlv(tmp1 + e, sizeof(tmp1) - e, KIRA_PKI_TAG_BOOLEAN,
                          &bool_true, 1U);
            e += emit_tlv(tmp1 + e, sizeof(tmp1) - e, KIRA_PKI_TAG_OCTET_STRING,
                          tmp2, ku_bs);
            ext_items_len += emit_tlv(ext_items + ext_items_len,
                                      sizeof(ext_items) - ext_items_len,
                                      KIRA_PKI_TAG_SEQUENCE, tmp1, e);
        }

        size_t ext_seq = emit_tlv(tmp1, sizeof(tmp1), KIRA_PKI_TAG_SEQUENCE,
                                  ext_items, ext_items_len);
        tpos += emit_tlv(tbs_body + tpos, sizeof(tbs_body) - tpos,
                         KIRA_PKI_TAG_CTX_3, tmp1, ext_seq);
    }

    size_t tbs_n = emit_tlv(tbs, sizeof(tbs),
                            KIRA_PKI_TAG_SEQUENCE, tbs_body, tpos);

    /* Build signature */
    uint8_t sig_bs[256];
    sig_bs[0] = 0x00U;
    size_t sig_payload_len = 0U;
    if (ops->is_hybrid) {
        uint8_t sig_c[64], sig_q[64];
        test_sign_primitive(ops->classical_alg, s->sign_pk_c, s->sign_pk_c_len,
                            tbs, tbs_n, sig_c);
        test_sign_primitive(ops->pqc_alg, s->sign_pk_q, 32U, tbs, tbs_n, sig_q);
        if (s->corrupt_classical_sig) {
            sig_c[0] ^= 0xAAU;
        }
        if (s->corrupt_pqc_sig) {
            sig_q[0] ^= 0x55U;
        }
        size_t in = 0U;
        in += emit_tlv(tmp1 + in, sizeof(tmp1) - in, KIRA_PKI_TAG_OCTET_STRING,
                       sig_c, 64U);
        in += emit_tlv(tmp1 + in, sizeof(tmp1) - in, KIRA_PKI_TAG_OCTET_STRING,
                       sig_q, 64U);
        sig_payload_len = emit_tlv(sig_bs + 1U, sizeof(sig_bs) - 1U,
                                   KIRA_PKI_TAG_SEQUENCE, tmp1, in);
    } else {
        uint8_t sig_single[64];
        const uint8_t *pk = ops->is_pqc ? s->sign_pk_q : s->sign_pk_c;
        size_t pk_len = ops->is_pqc ? 32U : s->sign_pk_c_len;
        test_sign_primitive(s->alg, pk, pk_len, tbs, tbs_n, sig_single);
        if (s->corrupt_classical_sig || s->corrupt_pqc_sig) {
            sig_single[0] ^= 0xFFU;
        }
        memcpy(sig_bs + 1U, sig_single, 64U);
        sig_payload_len = 64U;
    }

    size_t cpos = 0U;
    memcpy(cert_body + cpos, tbs, tbs_n);
    cpos += tbs_n;
    memcpy(cert_body + cpos, alg_seq, alg_n);
    cpos += alg_n;
    cpos += emit_tlv(cert_body + cpos, sizeof(cert_body) - cpos,
                     KIRA_PKI_TAG_BIT_STRING, sig_bs, sig_payload_len + 1U);

    return emit_tlv(out, cap, KIRA_PKI_TAG_SEQUENCE, cert_body, cpos);
}

static void fill_key(uint8_t *dst, size_t len, uint8_t seed) {
    for (size_t i = 0U; i < len; ++i) {
        dst[i] = (uint8_t)(seed + i * 3U);
    }
}

/* --------------------------------------------------------------------------
 * Test suites
 * -------------------------------------------------------------------------- */

static void test_der_canonical_and_ber_rejection(void) {
    /* Valid canonical DER SEQUENCE { INTEGER 42, UTF8String "KiraOS" } */
    const uint8_t valid_der[] = {
        0x30U, 0x0BU,
        0x02U, 0x01U, 0x2AU,
        0x0CU, 0x06U, 'K', 'i', 'r', 'a', 'O', 'S'
    };
    CHECK(kira_pki_der_validate_tree(valid_der, sizeof(valid_der), 16U) == KIRA_PKI_OK,
          "valid canonical DER passes");

    /* Indefinite-length BER (0x80) rejected */
    const uint8_t indef_ber[] = {
        0x30U, 0x80U, 0x02U, 0x01U, 0x01U, 0x00U, 0x00U
    };
    CHECK(kira_pki_der_validate_tree(indef_ber, sizeof(indef_ber), 16U) ==
              KIRA_PKI_ERR_DER_INDEFINITE_LEN,
          "indefinite-length BER rejected");

    /* Non-minimal long-form length (0x81 0x05 instead of 0x05) */
    const uint8_t non_min_len[] = {
        0x04U, 0x81U, 0x05U, 1, 2, 3, 4, 5
    };
    CHECK(kira_pki_der_validate_tree(non_min_len, sizeof(non_min_len), 16U) ==
              KIRA_PKI_ERR_DER_NON_CANONICAL,
          "non-minimal long-form DER length rejected");

    /* Leading zero in multi-byte length (0x82 0x00 0x80) */
    uint8_t leading_zero[132];
    leading_zero[0] = 0x04U;
    leading_zero[1] = 0x82U;
    leading_zero[2] = 0x00U;
    leading_zero[3] = 0x80U;
    memset(leading_zero + 4U, 0x41, 128U);
    CHECK(kira_pki_der_validate_tree(leading_zero, sizeof(leading_zero), 16U) ==
              KIRA_PKI_ERR_DER_NON_CANONICAL,
          "leading-zero DER length rejected");

    /* Trailing garbage bytes rejected */
    const uint8_t trailing[] = {
        0x02U, 0x01U, 0x07U, 0xDEU
    };
    CHECK(kira_pki_der_validate_tree(trailing, sizeof(trailing), 16U) ==
              KIRA_PKI_ERR_DER_TRAILING,
          "trailing garbage rejected");

    /* Non-canonical BOOLEAN (0x01 instead of 0xFF) rejected */
    const uint8_t bad_bool[] = { 0x01U, 0x01U, 0x01U };
    CHECK(kira_pki_der_validate_tree(bad_bool, sizeof(bad_bool), 16U) ==
              KIRA_PKI_ERR_DER_NON_CANONICAL,
          "non-canonical BOOLEAN rejected");

    /* Non-canonical INTEGER (redundant leading 0x00) rejected */
    const uint8_t bad_int[] = { 0x02U, 0x02U, 0x00U, 0x7FU };
    CHECK(kira_pki_der_validate_tree(bad_int, sizeof(bad_int), 16U) ==
              KIRA_PKI_ERR_DER_NON_CANONICAL,
          "non-canonical INTEGER rejected");

    /* Invalid UTF-8 byte sequence rejected (no UTF-8 -> ANSI fallback) */
    const uint8_t bad_utf8[] = { 0x0CU, 0x03U, 0xC0U, 0xAFU, 0x41U };
    CHECK(kira_pki_der_validate_tree(bad_utf8, sizeof(bad_utf8), 16U) ==
              KIRA_PKI_ERR_DER_BAD_STRING,
          "invalid overlong UTF8String rejected without ANSI fallback");
}

static void test_der_depth_limit(void) {
    /* Depth 16 exact: 16 nested SEQUENCEs -> accepted */
    uint8_t d16[32];
    for (size_t i = 0U; i < 16U; ++i) {
        d16[i * 2U] = KIRA_PKI_TAG_SEQUENCE;
        d16[i * 2U + 1U] = (uint8_t)((15U - i) * 2U);
    }
    CHECK(kira_pki_der_validate_tree(d16, sizeof(d16), 16U) == KIRA_PKI_OK,
          "DER nesting depth 16 accepted");

    /* Depth 17: 17 nested SEQUENCEs -> rejected */
    uint8_t d17[34];
    for (size_t i = 0U; i < 17U; ++i) {
        d17[i * 2U] = KIRA_PKI_TAG_SEQUENCE;
        d17[i * 2U + 1U] = (uint8_t)((16U - i) * 2U);
    }
    CHECK(kira_pki_der_validate_tree(d17, sizeof(d17), 16U) ==
              KIRA_PKI_ERR_DER_DEPTH_EXCEEDED,
          "DER nesting depth 17 rejected");
}

static bool rev_cb_match_serial_0x55(const kira_pki_cert_view_t *cert,
                                     int64_t now_unix,
                                     void *user_ctx) {
    (void)now_unix;
    (void)user_ctx;
    return cert->serial_raw.len == 1U && cert->serial_raw.ptr[0] == 0x55U;
}

static void test_hybrid_chain_and_failures(void) {
    uint8_t root_der[1536], interm_der[1536], leaf_der[1536];
    uint8_t arena[8192];
    kira_pki_scratch_t scratch;
    CHECK(kira_pki_scratch_init(&scratch, arena, sizeof(arena)) == KIRA_PKI_OK,
          "scratch init");

    cert_spec_t root_spec, interm_spec, leaf_spec;
    memset(&root_spec, 0, sizeof(root_spec));
    memset(&interm_spec, 0, sizeof(interm_spec));
    memset(&leaf_spec, 0, sizeof(leaf_spec));

    /* Root CA: HYBRID_ED25519_ML65, pathLen=1 */
    root_spec.serial_byte = 0x10U;
    root_spec.alg = KIRA_PKI_ALG_HYBRID_ED25519_ML65;
    root_spec.issuer_cn = "KiraOS-Root-CA";
    root_spec.subject_cn = "KiraOS-Root-CA";
    root_spec.not_before = "260101000000Z";
    root_spec.not_after = "351231235959Z";
    root_spec.pk_c_len = 32U;
    root_spec.sign_pk_c_len = 32U;
    fill_key(root_spec.pk_c, 32U, 0x11U);
    fill_key(root_spec.pk_q, 32U, 0x22U);
    memcpy(root_spec.sign_pk_c, root_spec.pk_c, 32U);
    memcpy(root_spec.sign_pk_q, root_spec.pk_q, 32U);
    root_spec.is_ca = true;
    root_spec.has_path_len = true;
    root_spec.path_len = 1U;
    root_spec.include_key_usage = true;
    root_spec.key_usage_byte = 0x04U; /* keyCertSign (bit 5 -> 0x80>>5 = 0x04) */

    /* Intermediate CA: HYBRID_ED25519_ML65, pathLen=0 */
    interm_spec.serial_byte = 0x20U;
    interm_spec.alg = KIRA_PKI_ALG_HYBRID_ED25519_ML65;
    interm_spec.issuer_cn = "KiraOS-Root-CA";
    interm_spec.subject_cn = "KiraOS-Interm-CA";
    interm_spec.not_before = "260101000000Z";
    interm_spec.not_after = "301231235959Z";
    interm_spec.pk_c_len = 32U;
    interm_spec.sign_pk_c_len = 32U;
    fill_key(interm_spec.pk_c, 32U, 0x33U);
    fill_key(interm_spec.pk_q, 32U, 0x44U);
    memcpy(interm_spec.sign_pk_c, root_spec.pk_c, 32U);
    memcpy(interm_spec.sign_pk_q, root_spec.pk_q, 32U);
    interm_spec.is_ca = true;
    interm_spec.has_path_len = true;
    interm_spec.path_len = 0U;
    interm_spec.include_key_usage = true;
    interm_spec.key_usage_byte = 0x04U; /* keyCertSign */

    /* Leaf: HYBRID_ED25519_ML65 */
    leaf_spec.serial_byte = 0x30U;
    leaf_spec.alg = KIRA_PKI_ALG_HYBRID_ED25519_ML65;
    leaf_spec.issuer_cn = "KiraOS-Interm-CA";
    leaf_spec.subject_cn = "KiraOS-Kernel-Signer";
    leaf_spec.not_before = "260601000000Z";
    leaf_spec.not_after = "270601000000Z";
    leaf_spec.pk_c_len = 32U;
    leaf_spec.sign_pk_c_len = 32U;
    fill_key(leaf_spec.pk_c, 32U, 0x55U);
    fill_key(leaf_spec.pk_q, 32U, 0x66U);
    memcpy(leaf_spec.sign_pk_c, interm_spec.pk_c, 32U);
    memcpy(leaf_spec.sign_pk_q, interm_spec.pk_q, 32U);
    leaf_spec.is_ca = false;

    size_t root_len = build_cert(root_der, sizeof(root_der), &root_spec);
    size_t interm_len = build_cert(interm_der, sizeof(interm_der), &interm_spec);
    size_t leaf_len = build_cert(leaf_der, sizeof(leaf_der), &leaf_spec);
    CHECK(root_len > 0U && interm_len > 0U && leaf_len > 0U,
          "built 3-cert hybrid chain");

    test_verify_stats_t stats = { 0, 0 };
    const kira_pki_crypto_ops_t crypto = { test_verify_primitive, &stats };
    const kira_pki_trust_anchor_t anchors[1] = {
        { { root_der, root_len }, KIRA_PKI_DOMAIN_OS_IMAGE | KIRA_PKI_DOMAIN_KMOD }
    };
    const kira_pki_trust_store_t store = { anchors, 1U, NULL };
    const kira_pki_verify_opts_t opts = {
        1797120000LL, /* 2026-12-13T00:00:00Z */
        KIRA_PKI_DOMAIN_OS_IMAGE,
        true,
        true,
        KIRA_PKI_MAX_CHAIN_DEPTH,
        &crypto
    };

    const kira_pki_slice_t chain[2] = {
        { leaf_der, leaf_len },
        { interm_der, interm_len }
    };
    kira_pki_verify_result_t res;
    int rc = kira_pki_verify_chain(&store, chain, 2U, &opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_OK, "valid 3-level hybrid chain verifies");
    CHECK(res.verified_depth == 2U, "verified_depth == 2");
    CHECK(res.all_pqc_or_hybrid, "all_pqc_or_hybrid == true");
    CHECK(stats.calls_classical == 2 && stats.calls_pqc == 2,
          "both classical and PQC callbacks invoked for every link");
    CHECK(scratch.arena_used == 0U && res.arena_high_water <= 4096U,
          "arena reset per link (O(1) memory)");

    /* Hybrid partial failure: PQC corrupted, classical intact */
    cert_spec_t bad_pqc = leaf_spec;
    bad_pqc.corrupt_pqc_sig = true;
    uint8_t bad_leaf[1536];
    size_t bad_len = build_cert(bad_leaf, sizeof(bad_leaf), &bad_pqc);
    const kira_pki_slice_t bad_pqc_chain[2] = {
        { bad_leaf, bad_len }, { interm_der, interm_len }
    };
    rc = kira_pki_verify_chain(&store, bad_pqc_chain, 2U, &opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_HYBRID_PARTIAL_FAIL && res.failing_cert_index == 0U,
          "hybrid partial failure (PQC bad, classical ok) rejected");

    /* Hybrid partial failure: classical corrupted, PQC intact */
    cert_spec_t bad_cls = leaf_spec;
    bad_cls.corrupt_classical_sig = true;
    bad_len = build_cert(bad_leaf, sizeof(bad_leaf), &bad_cls);
    const kira_pki_slice_t bad_cls_chain[2] = {
        { bad_leaf, bad_len }, { interm_der, interm_len }
    };
    rc = kira_pki_verify_chain(&store, bad_cls_chain, 2U, &opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_HYBRID_PARTIAL_FAIL && res.failing_cert_index == 0U,
          "hybrid partial failure (classical bad, PQC ok) rejected");

    /* Hybrid total failure: both corrupted */
    cert_spec_t bad_both = leaf_spec;
    bad_both.corrupt_classical_sig = true;
    bad_both.corrupt_pqc_sig = true;
    bad_len = build_cert(bad_leaf, sizeof(bad_leaf), &bad_both);
    const kira_pki_slice_t bad_both_chain[2] = {
        { bad_leaf, bad_len }, { interm_der, interm_len }
    };
    rc = kira_pki_verify_chain(&store, bad_both_chain, 2U, &opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_SIG_INVALID,
          "hybrid total failure rejected with SIG_INVALID");

    /* Not-yet-valid rejection */
    kira_pki_verify_opts_t early_opts = opts;
    early_opts.now_unix = 1770000000LL; /* Feb 2026 < June 2026 */
    rc = kira_pki_verify_chain(&store, chain, 2U, &early_opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_CERT_NOT_YET_VALID,
          "not-yet-valid leaf rejected");

    /* Expired rejection */
    kira_pki_verify_opts_t late_opts = opts;
    late_opts.now_unix = 1820000000LL; /* Sep 2027 > June 2027 */
    rc = kira_pki_verify_chain(&store, chain, 2U, &late_opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_CERT_EXPIRED,
          "expired leaf rejected");

    /* Revoked via static serial list */
    const uint8_t rev_ser[1] = { 0x30U };
    const kira_pki_revocation_entry_t rev_list[1] = {
        { { NULL, 0U }, { rev_ser, 1U }, 1790000000LL }
    };
    const kira_pki_revocation_filter_t rev_filter = { rev_list, 1U, NULL, NULL };
    const kira_pki_trust_store_t rev_store = { anchors, 1U, &rev_filter };
    rc = kira_pki_verify_chain(&rev_store, chain, 2U, &opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_CERT_REVOKED,
          "revoked leaf rejected via static filter");

    /* Revoked via callback filter */
    cert_spec_t cb_leaf = leaf_spec;
    cb_leaf.serial_byte = 0x55U;
    size_t cb_len = build_cert(bad_leaf, sizeof(bad_leaf), &cb_leaf);
    const kira_pki_revocation_filter_t cb_rev = {
        NULL, 0U, rev_cb_match_serial_0x55, NULL
    };
    const kira_pki_trust_store_t cb_store = { anchors, 1U, &cb_rev };
    const kira_pki_slice_t cb_chain[2] = {
        { bad_leaf, cb_len }, { interm_der, interm_len }
    };
    rc = kira_pki_verify_chain(&cb_store, cb_chain, 2U, &opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_CERT_REVOKED,
          "revoked leaf rejected via callback filter");

    /* pathLenConstraint = 0 on root rejects 3-level chain */
    cert_spec_t root_pl0 = root_spec;
    root_pl0.path_len = 0U;
    uint8_t root_pl0_der[1536];
    size_t root_pl0_len = build_cert(root_pl0_der, sizeof(root_pl0_der), &root_pl0);
    const kira_pki_trust_anchor_t pl0_anc[1] = {
        { { root_pl0_der, root_pl0_len }, KIRA_PKI_DOMAIN_OS_IMAGE }
    };
    const kira_pki_trust_store_t pl0_store = { pl0_anc, 1U, NULL };
    rc = kira_pki_verify_chain(&pl0_store, chain, 2U, &opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_PATH_LEN_EXCEEDED,
          "root pathLenConstraint=0 rejects intermediate CA");

    /* Chain max_chain_depth limit */
    kira_pki_verify_opts_t shallow_opts = opts;
    shallow_opts.max_chain_depth = 1U;
    rc = kira_pki_verify_chain(&store, chain, 2U, &shallow_opts, &scratch, &res);
    CHECK(rc == KIRA_PKI_ERR_CHAIN_TOO_DEEP,
          "chain exceeding max_chain_depth rejected");
}

static void test_algorithms_and_policy(void) {
    /* Verify all required algorithms exist in closed .rodata table */
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_ED25519) != NULL, "ED25519 present");
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_ECDSA_P256) != NULL, "ECDSA_P256 present");
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_ML_DSA_65) != NULL, "ML_DSA_65 present");
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_ML_DSA_87) != NULL, "ML_DSA_87 present");
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_SLH_DSA_SHA2_128S) != NULL,
          "SLH_DSA_SHA2_128S present");
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_HYBRID_ED25519_ML65) != NULL,
          "HYBRID_ED25519_ML65 present");
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_HYBRID_P256_ML65) != NULL,
          "HYBRID_P256_ML65 present");
    CHECK(kira_pki_alg_lookup_id(KIRA_PKI_ALG_HYBRID_ED25519_ML87) != NULL,
          "HYBRID_ED25519_ML87 present");

    /* Pure classical ED25519 rejected when require_pqc_or_hybrid = true */
    uint8_t root_der[1024], leaf_der[1024], arena[8192];
    cert_spec_t rs, ls;
    memset(&rs, 0, sizeof(rs));
    memset(&ls, 0, sizeof(ls));
    rs.serial_byte = 0x01U;
    rs.alg = KIRA_PKI_ALG_ED25519;
    rs.issuer_cn = "Classic-Root";
    rs.subject_cn = "Classic-Root";
    rs.not_before = "260101000000Z";
    rs.not_after = "301231235959Z";
    rs.pk_c_len = 32U;
    rs.sign_pk_c_len = 32U;
    fill_key(rs.pk_c, 32U, 0x01U);
    memcpy(rs.sign_pk_c, rs.pk_c, 32U);
    rs.is_ca = true;

    ls = rs;
    ls.serial_byte = 0x02U;
    ls.subject_cn = "Classic-Leaf";
    fill_key(ls.pk_c, 32U, 0x02U);
    ls.is_ca = false;

    size_t rlen = build_cert(root_der, sizeof(root_der), &rs);
    size_t llen = build_cert(leaf_der, sizeof(leaf_der), &ls);
    const kira_pki_trust_anchor_t anc[1] = { { { root_der, rlen }, KIRA_PKI_DOMAIN_TLS } };
    const kira_pki_trust_store_t store = { anc, 1U, NULL };
    const kira_pki_crypto_ops_t crypto = { test_verify_primitive, NULL };
    kira_pki_scratch_t scratch;
    (void)kira_pki_scratch_init(&scratch, arena, sizeof(arena));
    const kira_pki_slice_t chain[1] = { { leaf_der, llen } };

    kira_pki_verify_opts_t pqc_opts = {
        1797120000LL, KIRA_PKI_DOMAIN_TLS, true, false, 8U, &crypto
    };
    CHECK(kira_pki_verify_chain(&store, chain, 1U, &pqc_opts, &scratch, NULL) ==
              KIRA_PKI_ERR_POLICY_PQC_REQUIRED,
          "require_pqc_or_hybrid rejects pure ED25519");

    pqc_opts.require_pqc_or_hybrid = false;
    CHECK(kira_pki_verify_chain(&store, chain, 1U, &pqc_opts, &scratch, NULL) ==
              KIRA_PKI_OK,
          "ED25519 accepted when PQC policy not required");

    /* Pure PQC SLH_DSA_SHA2_128S accepted under require_pqc_or_hybrid */
    rs.alg = KIRA_PKI_ALG_SLH_DSA_SHA2_128S;
    fill_key(rs.pk_q, 32U, 0x77U);
    memcpy(rs.sign_pk_q, rs.pk_q, 32U);
    ls.alg = KIRA_PKI_ALG_SLH_DSA_SHA2_128S;
    fill_key(ls.pk_q, 32U, 0x88U);
    memcpy(ls.sign_pk_q, rs.pk_q, 32U);
    rlen = build_cert(root_der, sizeof(root_der), &rs);
    llen = build_cert(leaf_der, sizeof(leaf_der), &ls);
    const kira_pki_trust_anchor_t slh_anc[1] = { { { root_der, rlen }, KIRA_PKI_DOMAIN_KMOD } };
    const kira_pki_trust_store_t slh_store = { slh_anc, 1U, NULL };
    const kira_pki_slice_t slh_chain[1] = { { leaf_der, llen } };
    kira_pki_verify_opts_t slh_opts = {
        1797120000LL, KIRA_PKI_DOMAIN_KMOD, true, false, 8U, &crypto
    };
    CHECK(kira_pki_verify_chain(&slh_store, slh_chain, 1U, &slh_opts, &scratch, NULL) ==
              KIRA_PKI_OK,
          "SLH_DSA_SHA2_128S chain passes under require_pqc_or_hybrid");
}

int main(void) {
    CHECK(kira_pki_trust_selftest() == KIRA_PKI_OK,
          "built-in kira_pki_trust_selftest passes");

    test_der_canonical_and_ber_rejection();
    test_der_depth_limit();
    test_hybrid_chain_and_failures();
    test_algorithms_and_policy();

    printf("test_pki_trust: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
