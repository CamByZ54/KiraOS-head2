#define _GNU_SOURCE

#include "kira_empop.h"
#include "kira_crypto.h"
#include "kira_ed25519.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static const uint8_t KIRA_EMPOP_LEAF_DOMAIN[] = "KIRA-EMPOP-LEAF-V1";
static const uint8_t KIRA_EMPOP_SIG_DOMAIN[]  = "KIRA-EMPOP-V1";

/*
 * Canonical transcript layout (58 bytes):
 *   "KIRA-EMPOP-V1\0" (14 bytes)
 *   || epoch          (8 bytes, little-endian)
 *   || rule_count     (4 bytes, little-endian)
 *   || merkle_root    (32 bytes)
 */
#define KIRA_EMPOP_TRANSCRIPT_LEN (sizeof(KIRA_EMPOP_SIG_DOMAIN) + 8U + 4U + 32U)

static void empop_put_le64(uint8_t out[8], uint64_t v)
{
    for (size_t i = 0; i < 8U; ++i) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

static void empop_put_le32(uint8_t out[4], uint32_t v)
{
    for (size_t i = 0; i < 4U; ++i) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

static void empop_build_transcript(uint64_t epoch, uint32_t rule_count,
                                   const uint8_t merkle_root[32],
                                   uint8_t out[KIRA_EMPOP_TRANSCRIPT_LEN])
{
    size_t off = 0U;

    memcpy(out + off, KIRA_EMPOP_SIG_DOMAIN, sizeof(KIRA_EMPOP_SIG_DOMAIN));
    off += sizeof(KIRA_EMPOP_SIG_DOMAIN);

    empop_put_le64(out + off, epoch);
    off += 8U;

    empop_put_le32(out + off, rule_count);
    off += 4U;

    memcpy(out + off, merkle_root, 32U);
}

static int empop_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t written = 0U;

    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno ? -errno : -EIO;
        }
        if (n == 0) {
            return -EIO;
        }
        written += (size_t)n;
    }
    return 0;
}

int kira_empop_compute_merkle_root(const char *rules_blob, size_t len,
                                   uint8_t out_root[32])
{
    kira_sha256_ctx_t ctx;

    if (rules_blob == NULL || out_root == NULL) {
        return -EINVAL;
    }

    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, KIRA_EMPOP_LEAF_DOMAIN,
                       sizeof(KIRA_EMPOP_LEAF_DOMAIN));
    if (len > 0U) {
        kira_sha256_update(&ctx, (const uint8_t *)rules_blob, len);
    }
    kira_sha256_final(&ctx, out_root);
    kira_secure_zero(&ctx, sizeof(ctx));
    return 0;
}

int kira_empop_verify_and_seal_memfd(const kira_empop_bundle_t *bundle,
                                     const uint8_t pubkey[32],
                                     uint64_t min_epoch,
                                     int *out_memfd)
{
    const void *nul_pos;
    size_t blob_len;
    uint8_t computed_root[32];
    uint8_t transcript[KIRA_EMPOP_TRANSCRIPT_LEN];
    int fd;
    int rc;

    if (out_memfd != NULL) {
        *out_memfd = -1;
    }

    if (bundle == NULL || pubkey == NULL || out_memfd == NULL) {
        return -EINVAL;
    }

    if (bundle->epoch < min_epoch) {
        return -EACCES;
    }

    if (bundle->rule_count == 0U || bundle->rule_count > KIRA_EMPOP_MAX_RULES) {
        return -EINVAL;
    }

    nul_pos = memchr(bundle->rules_blob, '\0', sizeof(bundle->rules_blob));
    if (nul_pos == NULL) {
        return -EINVAL;
    }
    blob_len = (size_t)((const char *)nul_pos - bundle->rules_blob);

    rc = kira_empop_compute_merkle_root(bundle->rules_blob, blob_len,
                                        computed_root);
    if (rc != 0) {
        return rc;
    }

    if (kira_ct_memcmp(computed_root, bundle->merkle_root, 32U) != 0) {
        kira_secure_zero(computed_root, sizeof(computed_root));
        return -EBADMSG;
    }

    empop_build_transcript(bundle->epoch, bundle->rule_count,
                           bundle->merkle_root, transcript);

    if (kira_ed25519_verify(pubkey, transcript, sizeof(transcript),
                            bundle->sig) != 1) {
        kira_secure_zero(computed_root, sizeof(computed_root));
        kira_secure_zero(transcript, sizeof(transcript));
        return -EBADMSG;
    }

    kira_secure_zero(computed_root, sizeof(computed_root));
    kira_secure_zero(transcript, sizeof(transcript));

    fd = memfd_create("kira-empop", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        return errno ? -errno : -EIO;
    }

    if (blob_len > 0U) {
        rc = empop_write_all(fd, bundle->rules_blob, blob_len);
        if (rc != 0) {
            close(fd);
            return rc;
        }
    }

    if (lseek(fd, 0, SEEK_SET) != 0) {
        int err = errno ? -errno : -EIO;
        close(fd);
        return err;
    }

    if (fcntl(fd, F_ADD_SEALS,
              F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0) {
        int err = errno ? -errno : -EIO;
        close(fd);
        return err;
    }

    *out_memfd = fd;
    return 0;
}

int kira_empop_selftest(void)
{
    static const uint8_t test_seed[32] = {
        0x51U, 0xA2U, 0xB3U, 0xC4U, 0xD5U, 0xE6U, 0xF7U, 0x08U,
        0x19U, 0x2AU, 0x3BU, 0x4CU, 0x5DU, 0x6EU, 0x7FU, 0x80U,
        0x91U, 0xA2U, 0xB3U, 0xC4U, 0xD5U, 0xE6U, 0xF7U, 0x08U,
        0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U
    };
    static const char sample_rules[] =
        "allow:net:loopback\ndeny:exec:/tmp\nallow:ipc:kira-shell\n";

    uint8_t pubkey[32];
    uint8_t transcript[KIRA_EMPOP_TRANSCRIPT_LEN];
    kira_empop_bundle_t bundle;
    kira_empop_bundle_t tampered;
    int fd = -1;
    int rc;
    char readback[64];
    ssize_t nread;
    ssize_t nwrite;
    int seals;

    memset(&bundle, 0, sizeof(bundle));
    bundle.epoch = 42U;
    bundle.rule_count = 3U;
    memcpy(bundle.rules_blob, sample_rules, sizeof(sample_rules));

    kira_ed25519_derive_public(test_seed, pubkey);

    rc = kira_empop_compute_merkle_root(bundle.rules_blob,
                                        sizeof(sample_rules) - 1U,
                                        bundle.merkle_root);
    if (rc != 0) {
        return rc;
    }

    empop_build_transcript(bundle.epoch, bundle.rule_count,
                           bundle.merkle_root, transcript);
    kira_ed25519_sign(test_seed, pubkey, transcript, sizeof(transcript),
                      bundle.sig);

    /* 1. Valid bundle must verify and produce a sealed, read-only memfd. */
    rc = kira_empop_verify_and_seal_memfd(&bundle, pubkey, 42U, &fd);
    if (rc != 0 || fd < 0) {
        return rc != 0 ? rc : -EIO;
    }

    memset(readback, 0, sizeof(readback));
    nread = read(fd, readback, sizeof(readback) - 1U);
    if (nread != (ssize_t)(sizeof(sample_rules) - 1U) ||
        memcmp(readback, sample_rules, sizeof(sample_rules) - 1U) != 0) {
        close(fd);
        return -EIO;
    }

    seals = fcntl(fd, F_GET_SEALS);
    if (seals < 0 ||
        (seals & (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) !=
            (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) {
        close(fd);
        return -EIO;
    }

    errno = 0;
    nwrite = write(fd, "X", 1U);
    if (nwrite != -1 || errno != EPERM) {
        close(fd);
        return -EPERM;
    }

    close(fd);
    fd = -1;

    /* 2. Tampered rules_blob must fail with -EBADMSG. */
    tampered = bundle;
    tampered.rules_blob[0] = 'X';
    rc = kira_empop_verify_and_seal_memfd(&tampered, pubkey, 42U, &fd);
    if (rc != -EBADMSG || fd != -1) {
        if (fd >= 0) {
            close(fd);
        }
        return -EBADMSG;
    }

    /* 3. Epoch rollback (epoch < min_epoch) must fail with -EACCES. */
    rc = kira_empop_verify_and_seal_memfd(&bundle, pubkey, 43U, &fd);
    if (rc != -EACCES || fd != -1) {
        if (fd >= 0) {
            close(fd);
        }
        return -EACCES;
    }

    return 0;
}
