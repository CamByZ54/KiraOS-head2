#ifndef KIRA_NVME_IO_H
#define KIRA_NVME_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v2.6.0 NVMe 64-byte SQE / 16-byte CQE Command Codec
 * & 4096-byte Identify Namespace (CNS=0x00) Decoder
 *
 * Pure C11, self-contained, zero external libraries.
 * All public symbols use the `kira_nvme_` / `KIRA_NVME_` prefix.
 */

/* Exact wire sizes defined by the NVM Express Base Specification */
#define KIRA_NVME_SQE_SIZE              64U
#define KIRA_NVME_CQE_SIZE              16U
#define KIRA_NVME_IDENTIFY_SIZE         4096U
#define KIRA_NVME_MAX_LBAF              16U
#define KIRA_NVME_MIN_LBADS             9U   /* 2^9  = 512 bytes */
#define KIRA_NVME_MAX_LBADS             30U  /* 2^30 = 1 GiB upper sanity bound */
#define KIRA_NVME_BYTES_PER_GIB         1073741824.0 /* 1024^3 */

/* Return / error codes */
#define KIRA_NVME_OK                     0
#define KIRA_NVME_ERR_ARGS              -1
#define KIRA_NVME_ERR_SIZE              -2
#define KIRA_NVME_ERR_FORMAT            -3
#define KIRA_NVME_ERR_OVERFLOW          -4

/* Admin Command Opcodes */
#define KIRA_NVME_ADMIN_OP_IDENTIFY     0x06U

/* NVM Command Set Opcodes */
#define KIRA_NVME_NVM_OP_FLUSH          0x00U
#define KIRA_NVME_NVM_OP_WRITE          0x01U
#define KIRA_NVME_NVM_OP_READ           0x02U

/* Identify CNS (Controller or Namespace Structure) values */
#define KIRA_NVME_CNS_NAMESPACE         0x00U
#define KIRA_NVME_CNS_CONTROLLER        0x01U
#define KIRA_NVME_CNS_ACTIVE_NS_LIST    0x02U

/* NVM Read/Write CDW12 control bits */
#define KIRA_NVME_RW_FUA                (1U << 30) /* Force Unit Access */
#define KIRA_NVME_RW_LR                 (1U << 31) /* Limited Retry */

/* CQE Status Code Types (SCT, bits 11:9 of status field) */
#define KIRA_NVME_SCT_GENERIC           0x0U
#define KIRA_NVME_SCT_CMD_SPECIFIC      0x1U
#define KIRA_NVME_SCT_MEDIA_ERROR       0x2U
#define KIRA_NVME_SCT_PATH_RELATED      0x3U
#define KIRA_NVME_SCT_VENDOR            0x7U

/* Generic Command Status Codes (SCT = 0x0) */
#define KIRA_NVME_SC_SUCCESS            0x00U
#define KIRA_NVME_SC_INVALID_OPCODE     0x01U
#define KIRA_NVME_SC_INVALID_FIELD      0x02U
#define KIRA_NVME_SC_CID_CONFLICT       0x03U
#define KIRA_NVME_SC_DATA_XFER_ERROR    0x04U
#define KIRA_NVME_SC_POWER_LOSS         0x05U
#define KIRA_NVME_SC_INTERNAL_ERROR     0x06U
#define KIRA_NVME_SC_ABORT_REQ          0x07U
#define KIRA_NVME_SC_ABORT_SQ_DEL       0x08U
#define KIRA_NVME_SC_FUSED_FAIL         0x09U
#define KIRA_NVME_SC_FUSED_MISSING      0x0AU
#define KIRA_NVME_SC_INVALID_NS         0x0BU
#define KIRA_NVME_SC_CMD_SEQ_ERROR      0x0CU
#define KIRA_NVME_SC_LBA_RANGE          0x80U
#define KIRA_NVME_SC_CAP_EXCEEDED       0x81U
#define KIRA_NVME_SC_NS_NOT_READY       0x82U
#define KIRA_NVME_SC_RESERVATION_CONF   0x83U
#define KIRA_NVME_SC_FORMAT_IN_PROG     0x84U

/* Media and Data Integrity Status Codes (SCT = 0x2) */
#define KIRA_NVME_SC_WRITE_FAULT        0x80U
#define KIRA_NVME_SC_UNRECOVERED_READ   0x81U
#define KIRA_NVME_SC_GUARD_CHECK        0x82U
#define KIRA_NVME_SC_APP_TAG_CHECK      0x83U
#define KIRA_NVME_SC_REF_TAG_CHECK      0x84U
#define KIRA_NVME_SC_COMPARE_FAILED     0x85U
#define KIRA_NVME_SC_ACCESS_DENIED      0x86U
#define KIRA_NVME_SC_DEALLOCATED_LBA    0x87U

/*
 * Exact 64-byte NVMe Submission Queue Entry (SQE).
 * All fields are naturally aligned on 32-bit and 64-bit targets.
 */
typedef struct {
    uint8_t  opcode; /* CDW0[7:0]:   Command Opcode */
    uint8_t  flags;  /* CDW0[15:8]:  FUSE (1:0), PSDT (7:6) */
    uint16_t cid;    /* CDW0[31:16]: Command Identifier */
    uint32_t nsid;   /* CDW1:        Namespace Identifier */
    uint32_t cdw2;   /* CDW2:        Reserved / Command-specific */
    uint32_t cdw3;   /* CDW3:        Reserved / Command-specific */
    uint64_t mptr;   /* DW4-5:       Metadata Pointer */
    uint64_t prp1;   /* DW6-7:       PRP Entry 1 */
    uint64_t prp2;   /* DW8-9:       PRP Entry 2 */
    uint32_t cdw10;  /* CDW10:       Command-specific (SLBA low / CNS) */
    uint32_t cdw11;  /* CDW11:       Command-specific (SLBA high / NVMSETID) */
    uint32_t cdw12;  /* CDW12:       Command-specific (NLB [15:0], FUA/LR) */
    uint32_t cdw13;  /* CDW13:       Command-specific */
    uint32_t cdw14;  /* CDW14:       Command-specific */
    uint32_t cdw15;  /* CDW15:       Command-specific */
} kira_nvme_sqe_t;

/*
 * Exact 16-byte NVMe Completion Queue Entry (CQE).
 */
typedef struct {
    uint32_t result;  /* DW0:         Command-specific result */
    uint32_t rsvd;    /* DW1:         Reserved */
    uint16_t sq_head; /* DW2[15:0]:   Submission Queue Head Pointer */
    uint16_t sq_id;   /* DW2[31:16]:  Submission Queue Identifier */
    uint16_t cid;     /* DW3[15:0]:   Command Identifier */
    uint16_t status;  /* DW3[31:16]:  P[0], SC[8:1], SCT[11:9], CRD[13:12], M[14], DNR[15] */
} kira_nvme_cqe_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_nvme_sqe_t) == KIRA_NVME_SQE_SIZE,
               "kira_nvme_sqe_t must be exactly 64 bytes");
_Static_assert(sizeof(kira_nvme_cqe_t) == KIRA_NVME_CQE_SIZE,
               "kira_nvme_cqe_t must be exactly 16 bytes");
#endif

/* Decoded fields extracted from a 16-byte NVMe CQE */
typedef struct {
    uint32_t    result;
    uint16_t    sq_head;
    uint16_t    sq_id;
    uint16_t    cid;
    uint16_t    raw_status;
    uint8_t     phase_tag;     /* Bit 0 of status (0 or 1) */
    uint8_t     sc;            /* Status Code (8 bits: status[8:1]) */
    uint8_t     sct;           /* Status Code Type (3 bits: status[11:9]) */
    uint8_t     crd;           /* Command Retry Delay (2 bits: status[13:12]) */
    bool        more;          /* Bit 14 of status */
    bool        do_not_retry;  /* Bit 15 of status */
    bool        is_success;    /* true iff sct == 0 && sc == 0 */
    const char *sct_str;       /* Human-readable SCT string */
    const char *status_str;    /* Human-readable status string */
} kira_nvme_cqe_decoded_t;

/* Single LBA Format descriptor from Identify Namespace bytes 128..191 */
typedef struct {
    uint16_t ms;               /* Metadata Size in bytes */
    uint8_t  lbads;            /* LBA Data Size exponent (sector_size = 1U << lbads) */
    uint8_t  rp;               /* Relative Performance (0=Best..3=Degraded) */
    uint32_t sector_size;      /* Decoded sector size in bytes (0 if unsupported) */
} kira_nvme_lbaf_t;

/* Decoded 4096-byte Identify Namespace (CNS=0x00) data structure */
typedef struct {
    uint64_t         nsze;                         /* Namespace Size (logical blocks) */
    uint64_t         ncap;                         /* Namespace Capacity (logical blocks) */
    uint64_t         nuse;                         /* Namespace Utilization (logical blocks) */
    uint8_t          nsfeat;                       /* Namespace Features */
    uint8_t          nlbaf;                        /* Number of LBA Formats (0-based) */
    uint8_t          flbas;                        /* Raw Formatted LBA Size byte */
    uint8_t          active_lbaf_index;            /* flbas & 0x0F */
    bool             metadata_in_extended_lba;     /* (flbas >> 4) & 0x01 */
    uint8_t          lbads;                        /* Active format LBADS exponent */
    uint16_t         metadata_size;                /* Active format MS (bytes) */
    uint8_t          relative_performance;         /* Active format RP (0..3) */
    uint32_t         sector_size;                  /* Active exact sector size (e.g. 512, 4096) */
    uint64_t         total_bytes;                  /* nsze * sector_size */
    double           total_gib;                    /* total_bytes / 1024^3 */
    uint64_t         capacity_bytes;               /* ncap * sector_size */
    double           capacity_gib;                 /* capacity_bytes / 1024^3 */
    uint64_t         used_bytes;                   /* nuse * sector_size */
    double           used_gib;                     /* used_bytes / 1024^3 */
    uint8_t          lbaf_count;                   /* Number of valid LBA formats (nlbaf + 1, <= 16) */
    kira_nvme_lbaf_t lbaf[KIRA_NVME_MAX_LBAF];     /* Decoded LBA Format table */
} kira_nvme_id_ns_t;

/* ---- SQE Builders ---- */

/* Builds an Admin IDENTIFY (0x06) SQE. */
int kira_nvme_sqe_build_identify(kira_nvme_sqe_t *sqe,
                                 uint16_t cid,
                                 uint32_t nsid,
                                 uint8_t cns,
                                 uint64_t prp1,
                                 uint64_t prp2);

/* Builds an NVM FLUSH (0x00) SQE. */
int kira_nvme_sqe_build_flush(kira_nvme_sqe_t *sqe,
                              uint16_t cid,
                              uint32_t nsid);

/* Builds an NVM WRITE (0x01) SQE. nlb is 0-based per NVMe spec (0 = 1 block). */
int kira_nvme_sqe_build_write(kira_nvme_sqe_t *sqe,
                              uint16_t cid,
                              uint32_t nsid,
                              uint64_t prp1,
                              uint64_t prp2,
                              uint64_t slba,
                              uint16_t nlb);

/* Builds an NVM READ (0x02) SQE. nlb is 0-based per NVMe spec (0 = 1 block). */
int kira_nvme_sqe_build_read(kira_nvme_sqe_t *sqe,
                             uint16_t cid,
                             uint32_t nsid,
                             uint64_t prp1,
                             uint64_t prp2,
                             uint64_t slba,
                             uint16_t nlb);

/* Optional helper to set FUA / Limited Retry flags on an NVM READ or WRITE SQE. */
int kira_nvme_sqe_set_rw_flags(kira_nvme_sqe_t *sqe, bool fua, bool limited_retry);

/* Little-endian wire encode/decode for 64-byte SQE buffers. */
int kira_nvme_sqe_encode(const kira_nvme_sqe_t *sqe, uint8_t out_raw[KIRA_NVME_SQE_SIZE]);
int kira_nvme_sqe_decode(const uint8_t raw[KIRA_NVME_SQE_SIZE], kira_nvme_sqe_t *out_sqe);

/* ---- CQE Codec ---- */

/* Packs CQE fields into an exact 16-byte little-endian buffer. */
int kira_nvme_cqe_encode(const kira_nvme_cqe_t *cqe, uint8_t out_raw[KIRA_NVME_CQE_SIZE]);

/* Decodes a 16-byte little-endian raw CQE buffer into structured fields + status strings. */
int kira_nvme_cqe_decode(const uint8_t raw[KIRA_NVME_CQE_SIZE], kira_nvme_cqe_decoded_t *out);

/* Decodes a host-order kira_nvme_cqe_t struct into structured fields + status strings. */
int kira_nvme_cqe_decode_struct(const kira_nvme_cqe_t *cqe, kira_nvme_cqe_decoded_t *out);

/* Human-readable Status Code Type (SCT) and Status Code (SC) strings. */
const char *kira_nvme_sct_str(uint8_t sct);
const char *kira_nvme_status_str(uint8_t sct, uint8_t sc);

/* ---- Identify Namespace (CNS=0x00) Decoder ---- */

/* Decodes a 4096-byte Identify Namespace (CNS=0x00) buffer. */
int kira_nvme_decode_identify_ns(const uint8_t *buf, size_t len, kira_nvme_id_ns_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_NVME_IO_H */
