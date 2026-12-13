#define _GNU_SOURCE

#include "kira_empop.h"
#include "kira_crypto.h"
#include "kira_ed25519.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (cond) {                                                      \
            g_pass++;                                                    \
        } else {                                                         \
            g_fail++;                                                    \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__,    \
                    (msg));                                              \
        }                                                                \
    } while (0)

static void sign_bundle(const uint8_t seed[32], const uint8_t pk[32],
                        kira_empop_bundle_t *b)
{
    static const uint8_t domain[] = "KIRA-EMPOP-V1";
    uint8_t transcript[sizeof(domain) + 8U + 4U + 32U];
    size_t off = 0U;
    size_t blob_len = strnlen(b->rules_blob, sizeof(b->rules_blob));

    int rc = kira_empop_compute_merkle_root(b->rules_blob, blob_len,
                                            b->merkle_root);
    CHECK(rc == 0, "sign_bundle: compute_merkle_root succeeded");

    memcpy(transcript + off, domain, sizeof(domain));
    off += sizeof(domain);

    for (size_t i = 0; i < 8U; ++i) {
        transcript[off++] = (uint8_t)((b->epoch >> (8U * i)) & 0xFFU);
    }
    for (size_t i = 0; i < 4U; ++i) {
        transcript[off++] = (uint8_t)((b->rule_count >> (8U * i)) & 0xFFU);
    }
    memcpy(transcript + off, b->merkle_root, 32U);
    off += 32U;

    kira_ed25519_sign(seed, pk, transcript, off, b->sig);
}

static void test_merkle_root_domain_separation(void)
{
    const char *blob = "allow:fs:/etc/kira\n";
    uint8_t root1[32];
    uint8_t root2[32];
    uint8_t raw_sha[32];
    uint8_t expected[32];
    kira_sha256_ctx_t ctx;
    static const uint8_t domain[] = "KIRA-EMPOP-LEAF-V1";

    CHECK(kira_empop_compute_merkle_root(NULL, 5U, root1) == -EINVAL,
          "merkle_root rejects NULL rules_blob");
    CHECK(kira_empop_compute_merkle_root(blob, strlen(blob), NULL) == -EINVAL,
          "merkle_root rejects NULL out_root");

    CHECK(kira_empop_compute_merkle_root(blob, strlen(blob), root1) == 0,
          "merkle_root succeeds on valid blob");
    CHECK(kira_empop_compute_merkle_root(blob, strlen(blob), root2) == 0,
          "merkle_root is deterministic");
    CHECK(memcmp(root1, root2, 32U) == 0, "merkle_root matches across calls");

    kira_sha256((const uint8_t *)blob, strlen(blob), raw_sha);
    CHECK(memcmp(root1, raw_sha, 32U) != 0,
          "merkle_root is domain-separated from raw SHA-256");

    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, domain, sizeof(domain));
    kira_sha256_update(&ctx, (const uint8_t *)blob, strlen(blob));
    kira_sha256_final(&ctx, expected);
    CHECK(memcmp(root1, expected, 32U) == 0,
          "merkle_root matches exact domain-separated SHA-256");
}

static void test_verify_and_seal_valid(void)
{
    static const uint8_t seed[32] = {
        0x10U, 0x20U, 0x30U, 0x40U, 0x50U, 0x60U, 0x70U, 0x80U,
        0x90U, 0xA0U, 0xB0U, 0xC0U, 0xD0U, 0xE0U, 0xF0U, 0x01U,
        0x12U, 0x23U, 0x34U, 0x45U, 0x56U, 0x67U, 0x78U, 0x89U,
        0x9AU, 0xABU, 0xBCU, 0xCDU, 0xDEU, 0xEFU, 0x0FU, 0x1EU
    };
    const char *rules = "allow:cap:net_bind\ndeny:path:/proc/kcore\n";
    uint8_t pk[32];
    kira_empop_bundle_t b;
    int fd = -1;
    char buf[128];
    ssize_t n;
    int seals;

    kira_ed25519_derive_public(seed, pk);
    memset(&b, 0, sizeof(b));
    b.epoch = 100U;
    b.rule_count = 2U;
    strncpy(b.rules_blob, rules, sizeof(b.rules_blob) - 1U);
    sign_bundle(seed, pk, &b);

    int rc = kira_empop_verify_and_seal_memfd(&b, pk, 100U, &fd);
    CHECK(rc == 0, "valid bundle verifies and seals");
    CHECK(fd >= 0, "returned memfd is valid");

    if (fd >= 0) {
        memset(buf, 0, sizeof(buf));
        n = read(fd, buf, sizeof(buf) - 1U);
        CHECK(n == (ssize_t)strlen(rules), "memfd readable from offset 0");
        CHECK(strcmp(buf, rules) == 0, "memfd contents match rules_blob");

        seals = fcntl(fd, F_GET_SEALS);
        CHECK(seals >= 0, "F_GET_SEALS succeeds");
        CHECK((seals & (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) ==
                  (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL),
              "all required memfd seals are applied");

        errno = 0;
        CHECK(write(fd, "Z", 1U) == -1 && errno == EPERM,
              "write() to sealed memfd fails with EPERM");

        errno = 0;
        CHECK(ftruncate(fd, 0) == -1 && errno == EPERM,
              "ftruncate() on sealed memfd fails with EPERM");

        errno = 0;
        CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EPERM,
              "further F_ADD_SEALS fails with EPERM due to F_SEAL_SEAL");

        close(fd);
    }
}

static void test_validation_and_security_rejections(void)
{
    static const uint8_t seed[32] = {
        0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU, 0x00U, 0x11U,
        0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U, 0x99U,
        0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U,
        0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU, 0x10U
    };
    static const uint8_t other_seed[32] = {
        0x99U, 0x88U, 0x77U, 0x66U, 0x55U, 0x44U, 0x33U, 0x22U,
        0x11U, 0x00U, 0xFFU, 0xEEU, 0xDDU, 0xCCU, 0xBBU, 0xAAU,
        0x10U, 0x20U, 0x30U, 0x40U, 0x50U, 0x60U, 0x70U, 0x80U,
        0x90U, 0xA0U, 0xB0U, 0xC0U, 0xD0U, 0xE0U, 0xF0U, 0x0FU
    };
    uint8_t pk[32];
    uint8_t other_pk[32];
    kira_empop_bundle_t base;
    kira_empop_bundle_t b;
    int fd = -1;

    kira_ed25519_derive_public(seed, pk);
    kira_ed25519_derive_public(other_seed, other_pk);

    memset(&base, 0, sizeof(base));
    base.epoch = 10U;
    base.rule_count = 64U;
    strcpy(base.rules_blob, "allow:all:sandbox\n");
    sign_bundle(seed, pk, &base);

    /* NULL arguments */
    CHECK(kira_empop_verify_and_seal_memfd(NULL, pk, 1U, &fd) == -EINVAL,
          "rejects NULL bundle");
    CHECK(kira_empop_verify_and_seal_memfd(&base, NULL, 1U, &fd) == -EINVAL,
          "rejects NULL pubkey");
    CHECK(kira_empop_verify_and_seal_memfd(&base, pk, 1U, NULL) == -EINVAL,
          "rejects NULL out_memfd");

    /* Anti-rollback */
    CHECK(kira_empop_verify_and_seal_memfd(&base, pk, 11U, &fd) == -EACCES,
          "rejects epoch < min_epoch with -EACCES");
    CHECK(fd == -1, "out_memfd stays -1 on rollback");

    /* rule_count bounds */
    b = base;
    b.rule_count = 0U;
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 1U, &fd) == -EINVAL,
          "rejects rule_count == 0");

    b = base;
    b.rule_count = 65U;
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 1U, &fd) == -EINVAL,
          "rejects rule_count > 64");

    /* Non-NUL-terminated rules_blob */
    b = base;
    memset(b.rules_blob, 'A', sizeof(b.rules_blob));
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 1U, &fd) == -EINVAL,
          "rejects non-NUL-terminated rules_blob");

    /* Tampered rules_blob (merkle mismatch) */
    b = base;
    b.rules_blob[0] = 'd';
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 1U, &fd) == -EBADMSG,
          "rejects tampered rules_blob with -EBADMSG");

    /* Tampered merkle_root */
    b = base;
    b.merkle_root[0] ^= 0x01U;
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 1U, &fd) == -EBADMSG,
          "rejects tampered merkle_root with -EBADMSG");

    /* Tampered signature */
    b = base;
    b.sig[0] ^= 0x80U;
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 1U, &fd) == -EBADMSG,
          "rejects tampered signature with -EBADMSG");

    /* Tampered epoch (signed for 10, claimed 11) */
    b = base;
    b.epoch = 11U;
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 10U, &fd) == -EBADMSG,
          "rejects tampered epoch with -EBADMSG");

    /* Tampered rule_count (signed for 64, claimed 63) */
    b = base;
    b.rule_count = 63U;
    CHECK(kira_empop_verify_and_seal_memfd(&b, pk, 10U, &fd) == -EBADMSG,
          "rejects tampered rule_count with -EBADMSG");

    /* Wrong public key */
    CHECK(kira_empop_verify_and_seal_memfd(&base, other_pk, 10U, &fd) == -EBADMSG,
          "rejects wrong public key with -EBADMSG");

    /* Boundary rule_count == 64 succeeds */
    CHECK(kira_empop_verify_and_seal_memfd(&base, pk, 10U, &fd) == 0 && fd >= 0,
          "accepts boundary rule_count == 64 and epoch == min_epoch");
    if (fd >= 0) {
        close(fd);
    }
}

static void test_selftest(void)
{
    CHECK(kira_empop_selftest() == 0, "kira_empop_selftest passes");
}

int main(void)
{
    test_merkle_root_domain_separation();
    test_verify_and_seal_valid();
    test_validation_and_security_rejections();
    test_selftest();

    printf("test_empop: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
