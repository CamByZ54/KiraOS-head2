#define _GNU_SOURCE

#include "kira_ambient_drop.h"
#include "kira_crypto.h"
#include "kira_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void kira_adrop_put_le32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void kira_adrop_put_le64(uint8_t *dst, uint64_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[4] = (uint8_t)((v >> 32U) & 0xFFU);
    dst[5] = (uint8_t)((v >> 40U) & 0xFFU);
    dst[6] = (uint8_t)((v >> 48U) & 0xFFU);
    dst[7] = (uint8_t)((v >> 56U) & 0xFFU);
}

#define KIRA_INTENT_CANON_DOMAIN "KIRA-INTENT-GATE-V1"
#define KIRA_INTENT_CANON_DOMAIN_LEN 19U
#define KIRA_INTENT_CANON_SIZE (KIRA_INTENT_CANON_DOMAIN_LEN + 32U + 4U + 8U * 5U + 32U)

static void kira_intent_serialize_canonical(const kira_intent_approval_t *req,
                                            uint8_t out[KIRA_INTENT_CANON_SIZE])
{
    size_t off = 0U;

    memcpy(out + off, KIRA_INTENT_CANON_DOMAIN, KIRA_INTENT_CANON_DOMAIN_LEN);
    off += KIRA_INTENT_CANON_DOMAIN_LEN;

    memcpy(out + off, req->capsule_sha256, 32U);
    off += 32U;

    kira_adrop_put_le32(out + off, req->tool_id);
    off += 4U;

    kira_adrop_put_le64(out + off, req->session_epoch);
    off += 8U;

    kira_adrop_put_le64(out + off, req->shown_mono_ns);
    off += 8U;

    kira_adrop_put_le64(out + off, req->approve_mono_ns);
    off += 8U;

    kira_adrop_put_le64(out + off, req->exp_mono_ns);
    off += 8U;

    kira_adrop_put_le64(out + off, req->input_serial);
    off += 8U;

    memcpy(out + off, req->args_sha256, 32U);
}

int kira_wldnd_validate_origin_mime(uint32_t origin_trust, const char *mime)
{
    if (!mime || mime[0] == '\0') {
        return -EINVAL;
    }

    if (origin_trust != (uint32_t)KIRA_PROV_TRUSTED_LOCAL &&
        origin_trust != (uint32_t)KIRA_PROV_UNTRUSTED_EXT) {
        return -EINVAL;
    }

    if (strcmp(mime, "text/uri-list") == 0) {
        if (origin_trust == (uint32_t)KIRA_PROV_TRUSTED_LOCAL) {
            return 0;
        }
        return -EACCES;
    }

    if (strcmp(mime, "text/plain") == 0 ||
        strcmp(mime, "text/plain;charset=utf-8") == 0 ||
        strcmp(mime, "text/markdown") == 0) {
        return 0;
    }

    return -EACCES;
}

int kira_ambient_drop_ingest_buf(const uint8_t *data, size_t len,
                                 uint32_t origin_trust, const char *mime,
                                 uint64_t session_epoch, uint64_t now_ns,
                                 int *out_memfd,
                                 kira_drop_capsule_hdr_t *out_hdr)
{
    if (!data || !mime || !out_memfd || !out_hdr) {
        return -EINVAL;
    }

    *out_memfd = -1;

    if (len == 0U) {
        return -EINVAL;
    }
    if (len > (size_t)KIRA_DROP_MAX_PAYLOAD) {
        return -EFBIG;
    }

    int rc = kira_wldnd_validate_origin_mime(origin_trust, mime);
    if (rc < 0) {
        return rc;
    }

    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256(data, len, digest);

    int fd = memfd_create("kira-drop", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        return (errno != 0) ? -errno : -EIO;
    }

    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = (errno != 0) ? -errno : -EIO;
            close(fd);
            return err;
        }
        if (n == 0) {
            close(fd);
            return -EIO;
        }
        written += (size_t)n;
    }

    if (lseek(fd, 0, SEEK_SET) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        close(fd);
        return err;
    }

    int seals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    if (fcntl(fd, F_ADD_SEALS, seals) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        close(fd);
        return err;
    }

    memset(out_hdr, 0, sizeof(*out_hdr));
    out_hdr->magic = KIRA_DROP_CAPSULE_MAGIC;
    out_hdr->version = KIRA_DROP_CAPSULE_VERSION;
    out_hdr->session_epoch = session_epoch;
    out_hdr->created_mono_ns = now_ns;
    out_hdr->origin_trust = origin_trust;
    out_hdr->payload_len = (uint32_t)len;
    (void)snprintf(out_hdr->mime, sizeof(out_hdr->mime), "%s", mime);
    memcpy(out_hdr->capsule_sha256, digest, sizeof(out_hdr->capsule_sha256));
    (void)snprintf(out_hdr->label, sizeof(out_hdr->label), "%s:%s",
                   (origin_trust == (uint32_t)KIRA_PROV_TRUSTED_LOCAL) ? "local" : "ext",
                   mime);

    *out_memfd = fd;
    return 0;
}

int kira_intent_gate_sign(const uint8_t k_comp_ai[32],
                          kira_intent_approval_t *req)
{
    if (!k_comp_ai || !req) {
        return -EINVAL;
    }

    if (req->shown_mono_ns > UINT64_MAX - KIRA_INTENT_ARMING_DELAY_NS) {
        return -EINVAL;
    }
    if (req->approve_mono_ns < req->shown_mono_ns + KIRA_INTENT_ARMING_DELAY_NS) {
        return -EAGAIN;
    }
    if (req->approve_mono_ns > req->exp_mono_ns) {
        return -ETIMEDOUT;
    }

    uint8_t canon[KIRA_INTENT_CANON_SIZE];
    kira_intent_serialize_canonical(req, canon);
    kira_hmac_sha256(k_comp_ai, 32U, canon, sizeof(canon), req->hmac_tag);
    kira_secure_zero(canon, sizeof(canon));
    return 0;
}

int kira_intent_gate_verify(const uint8_t k_comp_ai[32],
                            const kira_intent_approval_t *req,
                            uint64_t expected_epoch, uint64_t now_ns)
{
    if (!k_comp_ai || !req) {
        return -EINVAL;
    }

    if (req->session_epoch != expected_epoch) {
        return -EACCES;
    }
    if (req->shown_mono_ns > UINT64_MAX - KIRA_INTENT_ARMING_DELAY_NS) {
        return -EINVAL;
    }
    if (req->approve_mono_ns < req->shown_mono_ns + KIRA_INTENT_ARMING_DELAY_NS) {
        return -EAGAIN;
    }
    if (req->approve_mono_ns > req->exp_mono_ns || now_ns > req->exp_mono_ns) {
        return -ETIMEDOUT;
    }

    uint8_t canon[KIRA_INTENT_CANON_SIZE];
    kira_intent_serialize_canonical(req, canon);
    int rc = kira_hmac_sha256_verify(k_comp_ai, 32U, canon, sizeof(canon), req->hmac_tag);
    kira_secure_zero(canon, sizeof(canon));
    if (rc != 0) {
        return -EACCES;
    }

    return 0;
}

int kira_ambient_drop_selftest(void)
{
    /* 1. Validate origin/MIME rules */
    if (kira_wldnd_validate_origin_mime(KIRA_PROV_UNTRUSTED_EXT, "text/uri-list") != -EACCES) {
        return -1;
    }
    if (kira_wldnd_validate_origin_mime(KIRA_PROV_TRUSTED_LOCAL, "text/uri-list") != 0) {
        return -2;
    }
    if (kira_wldnd_validate_origin_mime(KIRA_PROV_UNTRUSTED_EXT, "text/plain;charset=utf-8") != 0) {
        return -3;
    }

    /* 2. Ingest buffer into sealed memfd and verify write rejection */
    const uint8_t payload[] = "KiraAmbientDrop selftest payload";
    const size_t payload_len = sizeof(payload) - 1U;
    int memfd = -1;
    kira_drop_capsule_hdr_t hdr;
    int rc = kira_ambient_drop_ingest_buf(payload, payload_len,
                                          KIRA_PROV_TRUSTED_LOCAL, "text/plain",
                                          42ULL, 1000000000ULL, &memfd, &hdr);
    if (rc != 0 || memfd < 0) {
        return -4;
    }

    /* Writing to sealed memfd must fail with EPERM */
    const uint8_t byte = 'X';
    errno = 0;
    ssize_t wr = write(memfd, &byte, 1U);
    if (wr != -1 || errno != EPERM) {
        close(memfd);
        return -5;
    }

    /* Reading from offset 0 must match payload */
    uint8_t readback[64];
    ssize_t rd = read(memfd, readback, sizeof(readback));
    close(memfd);
    if (rd != (ssize_t)payload_len || memcmp(readback, payload, payload_len) != 0) {
        return -6;
    }

    /* 3. IntentGate arming delay, signing, verification, and tamper rejection */
    uint8_t key[32];
    for (size_t i = 0U; i < sizeof(key); ++i) {
        key[i] = (uint8_t)(0xA0U + i);
    }

    kira_intent_approval_t req;
    memset(&req, 0, sizeof(req));
    memcpy(req.capsule_sha256, hdr.capsule_sha256, 32U);
    req.tool_id = 7U;
    req.session_epoch = 42ULL;
    req.shown_mono_ns = 1000000000ULL;
    req.approve_mono_ns = 1349999999ULL; /* 349.999999 ms -> too early */
    req.exp_mono_ns = 5000000000ULL;
    req.input_serial = 99ULL;
    kira_sha256((const uint8_t *)"args", 4U, req.args_sha256);

    if (kira_intent_gate_sign(key, &req) != -EAGAIN) {
        return -7;
    }

    req.approve_mono_ns = 1350000000ULL; /* exact 350 ms */
    if (kira_intent_gate_sign(key, &req) != 0) {
        return -8;
    }
    if (kira_intent_gate_verify(key, &req, 42ULL, 1500000000ULL) != 0) {
        return -9;
    }
    if (kira_intent_gate_verify(key, &req, 43ULL, 1500000000ULL) != -EACCES) {
        return -10;
    }

    req.args_sha256[0] ^= 0x01U;
    if (kira_intent_gate_verify(key, &req, 42ULL, 1500000000ULL) != -EACCES) {
        return -11;
    }

    return 0;
}
