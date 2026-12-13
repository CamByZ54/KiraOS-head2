#include "kira_w45_t1_bridge.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int kira_seclave_vault_selftest(void);
extern int kira_firmware_recovery_selftest(void);
extern int kira_tcc_audit_selftest(void);
extern int kira_mach_voucher_selftest(void);

int kira_w45_t1_ctl_run_all(void)
{
    int failures = 0;

    if (kira_seclave_vault_selftest() != 0) {
        failures++;
    }
    if (kira_firmware_recovery_selftest() != 0) {
        failures++;
    }
    if (kira_tcc_audit_selftest() != 0) {
        failures++;
    }
    if (kira_mach_voucher_selftest() != 0) {
        failures++;
    }

    return failures;
}

int kira_w45_t1_ctl_status_json(char *buf, size_t cap)
{
    if (buf == NULL || cap < 128U) {
        return -1;
    }

    const int seclave_ok = (kira_seclave_vault_selftest() == 0);
    const int firmware_ok = (kira_firmware_recovery_selftest() == 0);
    const int tcc_ok = (kira_tcc_audit_selftest() == 0);
    const int mach_ok = (kira_mach_voucher_selftest() == 0);
    const int all_ok = (seclave_ok && firmware_ok && tcc_ok && mach_ok);

    const int written = snprintf(
        buf,
        cap,
        "{\"wave\":45,\"team\":1,\"modules\":4,"
        "\"seclave_vault\":%s,"
        "\"firmware_recovery\":%s,"
        "\"tcc_audit\":%s,"
        "\"mach_voucher\":%s,"
        "\"all_ok\":%s}",
        seclave_ok ? "true" : "false",
        firmware_ok ? "true" : "false",
        tcc_ok ? "true" : "false",
        mach_ok ? "true" : "false",
        all_ok ? "true" : "false");

    if (written < 0 || (size_t)written >= cap) {
        return -1;
    }

    return written;
}

/* ============================================================================
 * Wave 47 N207 Kira-Keychain-Passkey (In-Place Clean-Room Implementation)
 * ============================================================================
 */

static size_t kira_w47_bounded_strnlen(const char *s, size_t max_len)
{
    size_t n = 0U;

    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static int kira_w47_is_valid_secitem_token(const char *s, size_t len)
{
    if (len == 0U) {
        return 0;
    }

    for (size_t i = 0U; i < len; ++i) {
        const unsigned char c = (unsigned char)s[i];
        /* Reject control chars, whitespace, non-ASCII, path/delimiter chars. */
        if (c < 0x21U || c >= 0x7FU || c == ':' || c == '/' || c == '\\') {
            return 0;
        }
    }
    return 1;
}

static int kira_w47_is_valid_rpid_syntax(const char *rp_id)
{
    if (rp_id == NULL) {
        return 0;
    }

    const size_t len = kira_w47_bounded_strnlen(rp_id, KIRA_W47_RPID_MAX_LEN + 1U);
    if (len == 0U || len > KIRA_W47_RPID_MAX_LEN) {
        return 0;
    }

    size_t label_len = 0U;
    for (size_t i = 0U; i < len; ++i) {
        const unsigned char c = (unsigned char)rp_id[i];

        /* Reject control chars, whitespace, and non-ASCII bytes. */
        if (c < 0x21U || c >= 0x7FU) {
            return 0;
        }

        if (c == '.') {
            if (label_len == 0U || i == len - 1U || rp_id[i - 1U] == '-') {
                return 0;
            }
            label_len = 0U;
            continue;
        }

        const int is_alpha = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
        const int is_digit = (c >= '0' && c <= '9');
        const int is_hyphen = (c == '-');

        /* Strictly allow only DNS host label characters (rejects '/', '\\', ':', etc.). */
        if (!is_alpha && !is_digit && !is_hyphen) {
            return 0;
        }

        if (is_hyphen && (label_len == 0U || i == len - 1U)) {
            return 0;
        }

        label_len++;
        if (label_len > 63U) {
            return 0;
        }
    }

    return (label_len > 0U) ? 1 : 0;
}

int kira_w47_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    if (a == NULL || b == NULL) {
        return 0;
    }

    const volatile uint8_t *va = (const volatile uint8_t *)a;
    const volatile uint8_t *vb = (const volatile uint8_t *)b;
    volatile uint8_t diff = 0U;

    for (size_t i = 0U; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(va[i] ^ vb[i]));
    }

    const uint32_t acc = (uint32_t)diff;
    return (int)((acc - 1U) >> 31);
}

void kira_w47_secure_wipe(void *p, size_t len)
{
    if (p == NULL || len == 0U) {
        return;
    }

    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0U; i < len; ++i) {
        vp[i] = 0U;
    }
    atomic_signal_fence(memory_order_seq_cst);
}

int kira_w47_webauthn_verify_rpid(const char *rp_id,
                                  const uint8_t expected_sha256[32],
                                  const uint8_t presented_sha256[32])
{
    if (expected_sha256 == NULL || presented_sha256 == NULL) {
        return -1;
    }

    if (!kira_w47_is_valid_rpid_syntax(rp_id)) {
        return -1;
    }

    if (kira_w47_ct_memeq(expected_sha256, presented_sha256, 32U) != 1) {
        return -1;
    }

    return 0;
}

int kira_w47_keyring_desc_format(const kira_w47_secitem_t *item,
                                 char *out,
                                 size_t out_sz)
{
    if (item == NULL || out == NULL || out_sz == 0U) {
        return -1;
    }

    out[0] = '\0';

    if (item->scope == 0U || (item->scope & ~KIRA_W47_KEYRING_SCOPE_MASK) != 0U) {
        return -1;
    }

    if (item->tpm2_blob_tag == 0U) {
        return -1;
    }

    const size_t svc_len = kira_w47_bounded_strnlen(item->service, sizeof(item->service));
    const size_t acc_len = kira_w47_bounded_strnlen(item->account, sizeof(item->account));

    if (svc_len >= sizeof(item->service) || acc_len >= sizeof(item->account)) {
        return -1;
    }

    if (!kira_w47_is_valid_secitem_token(item->service, svc_len) ||
        !kira_w47_is_valid_secitem_token(item->account, acc_len)) {
        return -1;
    }

    const int written = snprintf(out,
                                 out_sz,
                                 "kira:tpm2:%.*s:%.*s",
                                 (int)svc_len,
                                 item->service,
                                 (int)acc_len,
                                 item->account);

    if (written < 0 || (size_t)written >= out_sz) {
        out[0] = '\0';
        return -1;
    }

    return written;
}

int kira_w47_keychain_selftest(void)
{
    /* 1. Constant-time match and mismatch tests. */
    uint8_t digest_a[32];
    uint8_t digest_b[32];

    for (size_t i = 0U; i < sizeof(digest_a); ++i) {
        digest_a[i] = (uint8_t)(0x3AU ^ (uint8_t)i);
        digest_b[i] = digest_a[i];
    }

    if (kira_w47_ct_memeq(digest_a, digest_b, sizeof(digest_a)) != 1) {
        return -1;
    }
    if (kira_w47_ct_memeq(NULL, digest_b, sizeof(digest_a)) != 0 ||
        kira_w47_ct_memeq(digest_a, NULL, sizeof(digest_a)) != 0) {
        return -2;
    }

    digest_b[0] ^= 0x01U;
    if (kira_w47_ct_memeq(digest_a, digest_b, sizeof(digest_a)) != 0) {
        return -3;
    }
    digest_b[0] = digest_a[0];

    digest_b[31] ^= 0x80U;
    if (kira_w47_ct_memeq(digest_a, digest_b, sizeof(digest_a)) != 0) {
        return -4;
    }
    digest_b[31] = digest_a[31];

    /* 2. WebAuthn RP-ID syntax and hash verification tests. */
    if (kira_w47_webauthn_verify_rpid("auth.kiraos.dev", digest_a, digest_b) != 0) {
        return -5;
    }

    digest_b[15] ^= 0x04U;
    if (kira_w47_webauthn_verify_rpid("auth.kiraos.dev", digest_a, digest_b) == 0) {
        return -6;
    }
    digest_b[15] = digest_a[15];

    static const char *const bad_rpids[] = {
        "",
        "auth kiraos.dev",
        "auth.kiraos.dev\n",
        "auth\x01.kiraos.dev",
        "auth.kiraos.dev/login",
        "../etc/passwd",
        "auth\\kiraos.dev",
        ".kiraos.dev",
        "kiraos..dev",
        "-bad.kiraos.dev",
        "bad-.kiraos.dev",
        "auth.kiraos.dev:443"
    };

    for (size_t i = 0U; i < sizeof(bad_rpids) / sizeof(bad_rpids[0]); ++i) {
        if (kira_w47_webauthn_verify_rpid(bad_rpids[i], digest_a, digest_b) == 0) {
            return -7;
        }
    }

    /* Over-length (>253 byte) RP-ID rejection. */
    char overlong_rpid[KIRA_W47_RPID_MAX_LEN + 4U];
    for (size_t i = 0U; i < KIRA_W47_RPID_MAX_LEN + 1U; ++i) {
        overlong_rpid[i] = ((i % 32U) == 31U) ? '.' : 'a';
    }
    overlong_rpid[KIRA_W47_RPID_MAX_LEN + 1U] = '\0';
    if (kira_w47_webauthn_verify_rpid(overlong_rpid, digest_a, digest_b) == 0) {
        return -8;
    }

    /* 3. Keyring descriptor formatting tests. */
    kira_w47_secitem_t item;
    memset(&item, 0, sizeof(item));
    memcpy(item.service, "passkey", 7U);
    memcpy(item.account, "alice@kiraos.dev", 16U);
    item.scope = KIRA_W47_KEYRING_SCOPE_MASK;
    item.tpm2_blob_tag = KIRA_W47_TPM2_TRUSTED_TAG;

    char desc[KIRA_W47_KEYRING_DESC_MAX];
    const int n = kira_w47_keyring_desc_format(&item, desc, sizeof(desc));
    const char expected_desc[] = "kira:tpm2:passkey:alice@kiraos.dev";
    if (n != (int)(sizeof(expected_desc) - 1U) ||
        strcmp(desc, expected_desc) != 0) {
        return -9;
    }

    /* Truncation rejection. */
    char tiny_desc[16];
    if (kira_w47_keyring_desc_format(&item, tiny_desc, sizeof(tiny_desc)) >= 0) {
        return -10;
    }

    /* Invalid keyring scope outside 0x3f000000U rejection. */
    item.scope = 0x00000001U;
    if (kira_w47_keyring_desc_format(&item, desc, sizeof(desc)) >= 0) {
        return -11;
    }
    item.scope = KIRA_W47_KEYRING_SCOPE_MASK;

    /* Delimiter injection rejection. */
    memcpy(item.service, "pass:key", 8U);
    if (kira_w47_keyring_desc_format(&item, desc, sizeof(desc)) >= 0) {
        return -12;
    }

    /* 4. Secret wipe verification. */
    uint8_t secret[64];
    for (size_t i = 0U; i < sizeof(secret); ++i) {
        secret[i] = (uint8_t)(0xA5U ^ (uint8_t)i);
    }
    kira_w47_secure_wipe(secret, sizeof(secret));

    const volatile uint8_t *vsecret = (const volatile uint8_t *)secret;
    uint8_t residual = 0U;
    for (size_t i = 0U; i < sizeof(secret); ++i) {
        residual |= vsecret[i];
    }
    if (residual != 0U) {
        return -13;
    }

    kira_w47_secure_wipe(digest_a, sizeof(digest_a));
    kira_w47_secure_wipe(digest_b, sizeof(digest_b));

    return 0;
}
