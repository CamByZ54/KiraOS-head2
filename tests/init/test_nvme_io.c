#include "kira_nvme_io.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(p + 4, (uint32_t)(v >> 32));
}

static bool approx_eq(double a, double b, double eps) {
    double diff = a - b;
    if (diff < 0.0) {
        diff = -diff;
    }
    return diff < eps;
}

static void test_sqe_builders_and_codec(void) {
    kira_nvme_sqe_t sqe;
    kira_nvme_sqe_t roundtrip;
    uint8_t raw[KIRA_NVME_SQE_SIZE];

    assert(sizeof(kira_nvme_sqe_t) == 64U);
    assert(sizeof(kira_nvme_cqe_t) == 16U);

    /* 1. Admin IDENTIFY (0x06) for Namespace CNS=0x00 */
    assert(kira_nvme_sqe_build_identify(&sqe, 0x0042U, 1U, KIRA_NVME_CNS_NAMESPACE,
                                        0x0000000100004000ULL, 0ULL) == KIRA_NVME_OK);
    assert(sqe.opcode == 0x06U);
    assert(sqe.flags == 0U);
    assert(sqe.cid == 0x0042U);
    assert(sqe.nsid == 1U);
    assert(sqe.prp1 == 0x0000000100004000ULL);
    assert(sqe.prp2 == 0ULL);
    assert(sqe.cdw10 == 0x00U);

    assert(kira_nvme_sqe_encode(&sqe, raw) == KIRA_NVME_OK);
    assert(raw[0] == 0x06U);
    assert(raw[2] == 0x42U && raw[3] == 0x00U);
    assert(raw[4] == 0x01U && raw[5] == 0x00U);
    assert(kira_nvme_sqe_decode(raw, &roundtrip) == KIRA_NVME_OK);
    assert(memcmp(&sqe, &roundtrip, sizeof(sqe)) == 0);

    /* 2. NVM FLUSH (0x00) */
    assert(kira_nvme_sqe_build_flush(&sqe, 0x1234U, 2U) == KIRA_NVME_OK);
    assert(sqe.opcode == 0x00U);
    assert(sqe.cid == 0x1234U);
    assert(sqe.nsid == 2U);
    assert(sqe.prp1 == 0ULL && sqe.prp2 == 0ULL);
    assert(sqe.cdw10 == 0U && sqe.cdw11 == 0U && sqe.cdw12 == 0U);

    /* Reject nsid == 0 on NVM commands */
    assert(kira_nvme_sqe_build_flush(&sqe, 1U, 0U) == KIRA_NVME_ERR_ARGS);
    assert(kira_nvme_sqe_build_read(&sqe, 1U, 0U, 0x1000ULL, 0ULL, 0ULL, 0U) == KIRA_NVME_ERR_ARGS);

    /* 3. NVM WRITE (0x01) with 64-bit SLBA and NLB */
    const uint64_t write_slba = 0x0000000280001234ULL;
    const uint16_t write_nlb  = 7U; /* 8 logical blocks */
    assert(kira_nvme_sqe_build_write(&sqe, 0x00AAU, 1U,
                                     0x0000000200000000ULL, 0x0000000200001000ULL,
                                     write_slba, write_nlb) == KIRA_NVME_OK);
    assert(sqe.opcode == 0x01U);
    assert(sqe.cid == 0x00AAU);
    assert(sqe.nsid == 1U);
    assert(sqe.prp1 == 0x0000000200000000ULL);
    assert(sqe.prp2 == 0x0000000200001000ULL);
    assert(sqe.cdw10 == 0x80001234U);
    assert(sqe.cdw11 == 0x00000002U);
    assert(sqe.cdw12 == 7U);

    assert(kira_nvme_sqe_set_rw_flags(&sqe, true, true) == KIRA_NVME_OK);
    assert((sqe.cdw12 & 0xFFFFU) == 7U);
    assert((sqe.cdw12 & KIRA_NVME_RW_FUA) != 0U);
    assert((sqe.cdw12 & KIRA_NVME_RW_LR) != 0U);

    /* 4. NVM READ (0x02) */
    const uint64_t read_slba = 0x00000001DEADBEEFULL;
    const uint16_t read_nlb  = 63U; /* 64 logical blocks */
    assert(kira_nvme_sqe_build_read(&sqe, 0x00BBU, 3U,
                                    0x0000000300008000ULL, 0x0000000300009000ULL,
                                    read_slba, read_nlb) == KIRA_NVME_OK);
    assert(sqe.opcode == 0x02U);
    assert(sqe.cid == 0x00BBU);
    assert(sqe.nsid == 3U);
    assert(sqe.cdw10 == 0xDEADBEEFU);
    assert(sqe.cdw11 == 0x00000001U);
    assert(sqe.cdw12 == 63U);

    assert(kira_nvme_sqe_encode(&sqe, raw) == KIRA_NVME_OK);
    assert(kira_nvme_sqe_decode(raw, &roundtrip) == KIRA_NVME_OK);
    assert(memcmp(&sqe, &roundtrip, sizeof(sqe)) == 0);
}

static void test_cqe_decoder(void) {
    kira_nvme_cqe_t cqe;
    uint8_t raw[KIRA_NVME_CQE_SIZE];
    kira_nvme_cqe_decoded_t dec;

    /* 1. Successful completion with phase_tag = 1 */
    memset(&cqe, 0, sizeof(cqe));
    cqe.result  = 0xCAFEBABEU;
    cqe.sq_head = 17U;
    cqe.sq_id   = 1U;
    cqe.cid     = 0x0042U;
    cqe.status  = 0x0001U; /* P=1, SC=0x00, SCT=0x0 */

    assert(kira_nvme_cqe_encode(&cqe, raw) == KIRA_NVME_OK);
    assert(kira_nvme_cqe_decode(raw, &dec) == KIRA_NVME_OK);
    assert(dec.result == 0xCAFEBABEU);
    assert(dec.sq_head == 17U);
    assert(dec.sq_id == 1U);
    assert(dec.cid == 0x0042U);
    assert(dec.phase_tag == 1U);
    assert(dec.sct == KIRA_NVME_SCT_GENERIC);
    assert(dec.sc == KIRA_NVME_SC_SUCCESS);
    assert(dec.is_success == true);
    assert(dec.do_not_retry == false);
    assert(strcmp(dec.status_str, "Successful Completion") == 0);

    /* 2. Generic LBA Out of Range (SCT=0x0, SC=0x80, P=0, DNR=1) */
    cqe.sq_head = 18U;
    cqe.cid     = 0x00AAU;
    cqe.status  = (uint16_t)((1U << 15) | (KIRA_NVME_SCT_GENERIC << 9) |
                             (KIRA_NVME_SC_LBA_RANGE << 1) | 0U);
    assert(kira_nvme_cqe_encode(&cqe, raw) == KIRA_NVME_OK);
    assert(kira_nvme_cqe_decode(raw, &dec) == KIRA_NVME_OK);
    assert(dec.phase_tag == 0U);
    assert(dec.sct == KIRA_NVME_SCT_GENERIC);
    assert(dec.sc == KIRA_NVME_SC_LBA_RANGE);
    assert(dec.do_not_retry == true);
    assert(dec.is_success == false);
    assert(strcmp(dec.status_str, "LBA Out of Range") == 0);

    /* 3. Media Error: Unrecovered Read Error (SCT=0x2, SC=0x81, P=1, M=1, CRD=2) */
    cqe.sq_head = 19U;
    cqe.cid     = 0x00BBU;
    cqe.status  = (uint16_t)((1U << 14) | (2U << 12) |
                             (KIRA_NVME_SCT_MEDIA_ERROR << 9) |
                             (KIRA_NVME_SC_UNRECOVERED_READ << 1) | 1U);
    assert(kira_nvme_cqe_encode(&cqe, raw) == KIRA_NVME_OK);
    assert(kira_nvme_cqe_decode(raw, &dec) == KIRA_NVME_OK);
    assert(dec.phase_tag == 1U);
    assert(dec.sct == KIRA_NVME_SCT_MEDIA_ERROR);
    assert(dec.sc == KIRA_NVME_SC_UNRECOVERED_READ);
    assert(dec.crd == 2U);
    assert(dec.more == true);
    assert(dec.is_success == false);
    assert(strcmp(dec.sct_str, "Media and Data Integrity Errors") == 0);
    assert(strcmp(dec.status_str, "Unrecovered Read Error") == 0);
}

static void test_identify_namespace_decoder(void) {
    uint8_t id_buf[KIRA_NVME_IDENTIFY_SIZE];
    kira_nvme_id_ns_t ns;

    /* Case 1: 512B sector namespace (512 GiB total: 1,073,741,824 LBAs * 512B) */
    memset(id_buf, 0, sizeof(id_buf));
    put_le64(id_buf + 0,  1073741824ULL); /* NSZE = 2^30 blocks */
    put_le64(id_buf + 8,  1073741824ULL); /* NCAP */
    put_le64(id_buf + 16, 268435456ULL);  /* NUSE = 128 GiB used */
    id_buf[24] = 0x01U;                   /* Thin provisioning */
    id_buf[25] = 0x01U;                   /* NLBAF = 1 -> 2 formats (0 and 1) */
    id_buf[26] = 0x00U;                   /* FLBAS = format 0 (512B) */

    /* LBAF[0]: LBADS=9 (512B), MS=0, RP=2 */
    put_le32(id_buf + 128U + 0U, (2U << 24) | (9U << 16) | 0U);
    /* LBAF[1]: LBADS=12 (4096B), MS=0, RP=0 (Best) */
    put_le32(id_buf + 128U + 4U, (0U << 24) | (12U << 16) | 0U);

    assert(kira_nvme_decode_identify_ns(id_buf, sizeof(id_buf), &ns) == KIRA_NVME_OK);
    assert(ns.nsze == 1073741824ULL);
    assert(ns.ncap == 1073741824ULL);
    assert(ns.nuse == 268435456ULL);
    assert(ns.active_lbaf_index == 0U);
    assert(ns.lbads == 9U);
    assert(ns.sector_size == 512U);
    assert(ns.total_bytes == 549755813888ULL); /* 512 GiB */
    assert(approx_eq(ns.total_gib, 512.0, 1e-9));
    assert(approx_eq(ns.used_gib, 128.0, 1e-9));

    /* Case 2: Switch active format to LBAF[1] (4096B native sectors, 1024 GiB = 1 TiB) */
    put_le64(id_buf + 0,  268435456ULL);  /* NSZE = 2^28 blocks * 4096B = 1024 GiB */
    put_le64(id_buf + 8,  268435456ULL);  /* NCAP */
    put_le64(id_buf + 16, 67108864ULL);   /* NUSE = 256 GiB */
    id_buf[26] = 0x11U;                   /* FLBAS: active=1 (0x01), metadata in ext LBA (bit 4) */

    assert(kira_nvme_decode_identify_ns(id_buf, sizeof(id_buf), &ns) == KIRA_NVME_OK);
    assert(ns.active_lbaf_index == 1U);
    assert(ns.metadata_in_extended_lba == true);
    assert(ns.lbads == 12U);
    assert(ns.sector_size == 4096U);
    assert(ns.relative_performance == 0U);
    assert(ns.total_bytes == 1099511627776ULL); /* 1024 GiB */
    assert(approx_eq(ns.total_gib, 1024.0, 1e-9));
    assert(approx_eq(ns.used_gib, 256.0, 1e-9));

    /* Case 3: Error handling (short buffer, out-of-range FLBAS, invalid LBADS) */
    assert(kira_nvme_decode_identify_ns(id_buf, 512U, &ns) == KIRA_NVME_ERR_SIZE);
    id_buf[26] = 0x05U; /* active=5 > nlbaf(1) */
    assert(kira_nvme_decode_identify_ns(id_buf, sizeof(id_buf), &ns) == KIRA_NVME_ERR_FORMAT);
    id_buf[26] = 0x00U;
    put_le32(id_buf + 128U, (5U << 16)); /* LBADS=5 (<9 invalid per NVMe spec) */
    assert(kira_nvme_decode_identify_ns(id_buf, sizeof(id_buf), &ns) == KIRA_NVME_ERR_FORMAT);
}

int main(void) {
    test_sqe_builders_and_codec();
    test_cqe_decoder();
    test_identify_namespace_decoder();
    printf("PASS: test_nvme_io (SQE 64B codec, CQE 16B decoder, Identify-NS 512B/4096B)\n");
    return 0;
}
