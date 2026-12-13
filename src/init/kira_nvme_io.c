#include "kira_nvme_io.h"

#include <limits.h>
#include <string.h>

/* ---- Internal Little-Endian Helpers ---- */

static inline uint16_t kira_nvme_read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t kira_nvme_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t kira_nvme_read_le64(const uint8_t *p) {
    return (uint64_t)kira_nvme_read_le32(p) |
           ((uint64_t)kira_nvme_read_le32(p + 4) << 32);
}

static inline void kira_nvme_write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void kira_nvme_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void kira_nvme_write_le64(uint8_t *p, uint64_t v) {
    kira_nvme_write_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    kira_nvme_write_le32(p + 4, (uint32_t)(v >> 32));
}

static int kira_nvme_sqe_build_rw(kira_nvme_sqe_t *sqe,
                                  uint8_t opcode,
                                  uint16_t cid,
                                  uint32_t nsid,
                                  uint64_t prp1,
                                  uint64_t prp2,
                                  uint64_t slba,
                                  uint16_t nlb) {
    if (sqe == NULL || nsid == 0U) {
        return KIRA_NVME_ERR_ARGS;
    }
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = opcode;
    sqe->flags  = 0U; /* FUSE=0 (normal), PSDT=0 (PRP) */
    sqe->cid    = cid;
    sqe->nsid   = nsid;
    sqe->prp1   = prp1;
    sqe->prp2   = prp2;
    sqe->cdw10  = (uint32_t)(slba & 0xFFFFFFFFULL);
    sqe->cdw11  = (uint32_t)(slba >> 32);
    sqe->cdw12  = (uint32_t)nlb; /* 0-based Number of Logical Blocks */
    return KIRA_NVME_OK;
}

/* ---- SQE Builders ---- */

int kira_nvme_sqe_build_identify(kira_nvme_sqe_t *sqe,
                                 uint16_t cid,
                                 uint32_t nsid,
                                 uint8_t cns,
                                 uint64_t prp1,
                                 uint64_t prp2) {
    if (sqe == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = KIRA_NVME_ADMIN_OP_IDENTIFY;
    sqe->flags  = 0U;
    sqe->cid    = cid;
    sqe->nsid   = nsid;
    sqe->prp1   = prp1;
    sqe->prp2   = prp2;
    sqe->cdw10  = (uint32_t)cns; /* CNS in bits 7:0, CNTID=0 in bits 31:16 */
    return KIRA_NVME_OK;
}

int kira_nvme_sqe_build_flush(kira_nvme_sqe_t *sqe,
                              uint16_t cid,
                              uint32_t nsid) {
    if (sqe == NULL || nsid == 0U) {
        return KIRA_NVME_ERR_ARGS;
    }
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = KIRA_NVME_NVM_OP_FLUSH;
    sqe->flags  = 0U;
    sqe->cid    = cid;
    sqe->nsid   = nsid;
    return KIRA_NVME_OK;
}

int kira_nvme_sqe_build_write(kira_nvme_sqe_t *sqe,
                              uint16_t cid,
                              uint32_t nsid,
                              uint64_t prp1,
                              uint64_t prp2,
                              uint64_t slba,
                              uint16_t nlb) {
    return kira_nvme_sqe_build_rw(sqe, KIRA_NVME_NVM_OP_WRITE,
                                  cid, nsid, prp1, prp2, slba, nlb);
}

int kira_nvme_sqe_build_read(kira_nvme_sqe_t *sqe,
                             uint16_t cid,
                             uint32_t nsid,
                             uint64_t prp1,
                             uint64_t prp2,
                             uint64_t slba,
                             uint16_t nlb) {
    return kira_nvme_sqe_build_rw(sqe, KIRA_NVME_NVM_OP_READ,
                                  cid, nsid, prp1, prp2, slba, nlb);
}

int kira_nvme_sqe_set_rw_flags(kira_nvme_sqe_t *sqe, bool fua, bool limited_retry) {
    if (sqe == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    if (sqe->opcode != KIRA_NVME_NVM_OP_READ && sqe->opcode != KIRA_NVME_NVM_OP_WRITE) {
        return KIRA_NVME_ERR_FORMAT;
    }
    sqe->cdw12 &= ~(KIRA_NVME_RW_FUA | KIRA_NVME_RW_LR);
    if (fua) {
        sqe->cdw12 |= KIRA_NVME_RW_FUA;
    }
    if (limited_retry) {
        sqe->cdw12 |= KIRA_NVME_RW_LR;
    }
    return KIRA_NVME_OK;
}

int kira_nvme_sqe_encode(const kira_nvme_sqe_t *sqe, uint8_t out_raw[KIRA_NVME_SQE_SIZE]) {
    if (sqe == NULL || out_raw == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    out_raw[0] = sqe->opcode;
    out_raw[1] = sqe->flags;
    kira_nvme_write_le16(out_raw + 2,  sqe->cid);
    kira_nvme_write_le32(out_raw + 4,  sqe->nsid);
    kira_nvme_write_le32(out_raw + 8,  sqe->cdw2);
    kira_nvme_write_le32(out_raw + 12, sqe->cdw3);
    kira_nvme_write_le64(out_raw + 16, sqe->mptr);
    kira_nvme_write_le64(out_raw + 24, sqe->prp1);
    kira_nvme_write_le64(out_raw + 32, sqe->prp2);
    kira_nvme_write_le32(out_raw + 40, sqe->cdw10);
    kira_nvme_write_le32(out_raw + 44, sqe->cdw11);
    kira_nvme_write_le32(out_raw + 48, sqe->cdw12);
    kira_nvme_write_le32(out_raw + 52, sqe->cdw13);
    kira_nvme_write_le32(out_raw + 56, sqe->cdw14);
    kira_nvme_write_le32(out_raw + 60, sqe->cdw15);
    return KIRA_NVME_OK;
}

int kira_nvme_sqe_decode(const uint8_t raw[KIRA_NVME_SQE_SIZE], kira_nvme_sqe_t *out_sqe) {
    if (raw == NULL || out_sqe == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    out_sqe->opcode = raw[0];
    out_sqe->flags  = raw[1];
    out_sqe->cid    = kira_nvme_read_le16(raw + 2);
    out_sqe->nsid   = kira_nvme_read_le32(raw + 4);
    out_sqe->cdw2   = kira_nvme_read_le32(raw + 8);
    out_sqe->cdw3   = kira_nvme_read_le32(raw + 12);
    out_sqe->mptr   = kira_nvme_read_le64(raw + 16);
    out_sqe->prp1   = kira_nvme_read_le64(raw + 24);
    out_sqe->prp2   = kira_nvme_read_le64(raw + 32);
    out_sqe->cdw10  = kira_nvme_read_le32(raw + 40);
    out_sqe->cdw11  = kira_nvme_read_le32(raw + 44);
    out_sqe->cdw12  = kira_nvme_read_le32(raw + 48);
    out_sqe->cdw13  = kira_nvme_read_le32(raw + 52);
    out_sqe->cdw14  = kira_nvme_read_le32(raw + 56);
    out_sqe->cdw15  = kira_nvme_read_le32(raw + 60);
    return KIRA_NVME_OK;
}

/* ---- CQE Codec ---- */

const char *kira_nvme_sct_str(uint8_t sct) {
    switch (sct & 0x07U) {
        case KIRA_NVME_SCT_GENERIC:      return "Generic Command Status";
        case KIRA_NVME_SCT_CMD_SPECIFIC: return "Command Specific Status";
        case KIRA_NVME_SCT_MEDIA_ERROR:  return "Media and Data Integrity Errors";
        case KIRA_NVME_SCT_PATH_RELATED: return "Path Related Status";
        case KIRA_NVME_SCT_VENDOR:       return "Vendor Specific";
        default:                         return "Reserved Status Code Type";
    }
}

const char *kira_nvme_status_str(uint8_t sct, uint8_t sc) {
    switch (sct & 0x07U) {
        case KIRA_NVME_SCT_GENERIC:
            switch (sc) {
                case KIRA_NVME_SC_SUCCESS:          return "Successful Completion";
                case KIRA_NVME_SC_INVALID_OPCODE:   return "Invalid Command Opcode";
                case KIRA_NVME_SC_INVALID_FIELD:    return "Invalid Field in Command";
                case KIRA_NVME_SC_CID_CONFLICT:     return "Command ID Conflict";
                case KIRA_NVME_SC_DATA_XFER_ERROR:  return "Data Transfer Error";
                case KIRA_NVME_SC_POWER_LOSS:       return "Commands Aborted due to Power Loss Notification";
                case KIRA_NVME_SC_INTERNAL_ERROR:   return "Internal Error";
                case KIRA_NVME_SC_ABORT_REQ:        return "Command Abort Requested";
                case KIRA_NVME_SC_ABORT_SQ_DEL:     return "Command Aborted due to SQ Deletion";
                case KIRA_NVME_SC_FUSED_FAIL:       return "Command Aborted due to Failed Fused Command";
                case KIRA_NVME_SC_FUSED_MISSING:    return "Command Aborted due to Missing Fused Command";
                case KIRA_NVME_SC_INVALID_NS:       return "Invalid Namespace or Format";
                case KIRA_NVME_SC_CMD_SEQ_ERROR:    return "Command Sequence Error";
                case 0x0DU:                         return "Invalid SGL Segment Descriptor";
                case 0x0EU:                         return "Invalid Number of SGL Descriptors";
                case 0x0FU:                         return "Data SGL Length Invalid";
                case 0x10U:                         return "Metadata SGL Length Invalid";
                case 0x11U:                         return "SGL Descriptor Type Invalid";
                case 0x12U:                         return "Invalid Use of Controller Memory Buffer";
                case 0x13U:                         return "PRP Offset Invalid";
                case 0x14U:                         return "Atomic Write Unit Exceeded";
                case 0x15U:                         return "Operation Denied";
                case 0x16U:                         return "SGL Offset Invalid";
                case KIRA_NVME_SC_LBA_RANGE:        return "LBA Out of Range";
                case KIRA_NVME_SC_CAP_EXCEEDED:     return "Capacity Exceeded";
                case KIRA_NVME_SC_NS_NOT_READY:     return "Namespace Not Ready";
                case KIRA_NVME_SC_RESERVATION_CONF: return "Reservation Conflict";
                case KIRA_NVME_SC_FORMAT_IN_PROG:   return "Format In Progress";
                default:                            return "Unknown Generic Status";
            }

        case KIRA_NVME_SCT_CMD_SPECIFIC:
            switch (sc) {
                case 0x00U: return "Completion Queue Invalid";
                case 0x01U: return "Invalid Queue Identifier";
                case 0x02U: return "Invalid Queue Size";
                case 0x03U: return "Abort Command Limit Exceeded";
                case 0x05U: return "Asynchronous Event Request Limit Exceeded";
                case 0x06U: return "Invalid Firmware Slot";
                case 0x07U: return "Invalid Firmware Image";
                case 0x08U: return "Invalid Interrupt Vector";
                case 0x09U: return "Invalid Log Page";
                case 0x0AU: return "Invalid Format";
                case 0x0BU: return "Firmware Activation Requires Conventional Reset";
                case 0x0CU: return "Invalid Queue Deletion";
                case 0x80U: return "Conflicting Attributes";
                case 0x81U: return "Invalid Protection Information";
                case 0x82U: return "Attempted Write to Read Only Range";
                default:    return "Unknown Command Specific Status";
            }

        case KIRA_NVME_SCT_MEDIA_ERROR:
            switch (sc) {
                case KIRA_NVME_SC_WRITE_FAULT:      return "Write Fault";
                case KIRA_NVME_SC_UNRECOVERED_READ: return "Unrecovered Read Error";
                case KIRA_NVME_SC_GUARD_CHECK:      return "End-to-end Guard Check Error";
                case KIRA_NVME_SC_APP_TAG_CHECK:    return "End-to-end Application Tag Check Error";
                case KIRA_NVME_SC_REF_TAG_CHECK:    return "End-to-end Reference Tag Check Error";
                case KIRA_NVME_SC_COMPARE_FAILED:   return "Compare Failure";
                case KIRA_NVME_SC_ACCESS_DENIED:    return "Access Denied";
                case KIRA_NVME_SC_DEALLOCATED_LBA:  return "Deallocated or Unwritten Logical Block";
                default:                            return "Unknown Media/Data Integrity Error";
            }

        case KIRA_NVME_SCT_PATH_RELATED:
            switch (sc) {
                case 0x00U: return "Internal Path Error";
                case 0x01U: return "Asymmetric Access Persistent Loss";
                case 0x02U: return "Asymmetric Access Inaccessible";
                case 0x03U: return "Asymmetric Access Transition";
                case 0x60U: return "Controller Pathing Error";
                case 0x70U: return "Host Pathing Error";
                case 0x71U: return "Command Aborted by Host";
                default:    return "Unknown Path Related Status";
            }

        case KIRA_NVME_SCT_VENDOR:
            return "Vendor Specific Status";

        default:
            return "Unknown Status";
    }
}

int kira_nvme_cqe_encode(const kira_nvme_cqe_t *cqe, uint8_t out_raw[KIRA_NVME_CQE_SIZE]) {
    if (cqe == NULL || out_raw == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    kira_nvme_write_le32(out_raw + 0,  cqe->result);
    kira_nvme_write_le32(out_raw + 4,  cqe->rsvd);
    kira_nvme_write_le16(out_raw + 8,  cqe->sq_head);
    kira_nvme_write_le16(out_raw + 10, cqe->sq_id);
    kira_nvme_write_le16(out_raw + 12, cqe->cid);
    kira_nvme_write_le16(out_raw + 14, cqe->status);
    return KIRA_NVME_OK;
}

int kira_nvme_cqe_decode_struct(const kira_nvme_cqe_t *cqe, kira_nvme_cqe_decoded_t *out) {
    if (cqe == NULL || out == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    out->result       = cqe->result;
    out->sq_head      = cqe->sq_head;
    out->sq_id        = cqe->sq_id;
    out->cid          = cqe->cid;
    out->raw_status   = cqe->status;
    out->phase_tag    = (uint8_t)(cqe->status & 0x0001U);
    out->sc           = (uint8_t)((cqe->status >> 1) & 0x00FFU);
    out->sct          = (uint8_t)((cqe->status >> 9) & 0x0007U);
    out->crd          = (uint8_t)((cqe->status >> 12) & 0x0003U);
    out->more         = ((cqe->status >> 14) & 0x0001U) != 0U;
    out->do_not_retry = ((cqe->status >> 15) & 0x0001U) != 0U;
    out->is_success   = (out->sct == KIRA_NVME_SCT_GENERIC && out->sc == KIRA_NVME_SC_SUCCESS);
    out->sct_str      = kira_nvme_sct_str(out->sct);
    out->status_str   = kira_nvme_status_str(out->sct, out->sc);
    return KIRA_NVME_OK;
}

int kira_nvme_cqe_decode(const uint8_t raw[KIRA_NVME_CQE_SIZE], kira_nvme_cqe_decoded_t *out) {
    kira_nvme_cqe_t cqe;
    if (raw == NULL || out == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    cqe.result  = kira_nvme_read_le32(raw + 0);
    cqe.rsvd    = kira_nvme_read_le32(raw + 4);
    cqe.sq_head = kira_nvme_read_le16(raw + 8);
    cqe.sq_id   = kira_nvme_read_le16(raw + 10);
    cqe.cid     = kira_nvme_read_le16(raw + 12);
    cqe.status  = kira_nvme_read_le16(raw + 14);
    return kira_nvme_cqe_decode_struct(&cqe, out);
}

/* ---- Identify Namespace (CNS=0x00) Decoder ---- */

static bool kira_nvme_mul_u64_safe(uint64_t a, uint64_t b, uint64_t *out) {
    if (a == 0U || b == 0U) {
        *out = 0U;
        return true;
    }
    if (a > UINT64_MAX / b) {
        return false;
    }
    *out = a * b;
    return true;
}

int kira_nvme_decode_identify_ns(const uint8_t *buf, size_t len, kira_nvme_id_ns_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_NVME_ERR_ARGS;
    }
    if (len < KIRA_NVME_IDENTIFY_SIZE) {
        return KIRA_NVME_ERR_SIZE;
    }

    memset(out, 0, sizeof(*out));

    /* Bytes 0..26: Core namespace geometry and format selectors */
    out->nsze   = kira_nvme_read_le64(buf + 0);
    out->ncap   = kira_nvme_read_le64(buf + 8);
    out->nuse   = kira_nvme_read_le64(buf + 16);
    out->nsfeat = buf[24];
    out->nlbaf  = buf[25];
    out->flbas  = buf[26];

    out->active_lbaf_index        = (uint8_t)(out->flbas & 0x0FU);
    out->metadata_in_extended_lba = ((out->flbas >> 4) & 0x01U) != 0U;

    /* Clamp table count to the 16 LBAF entries at bytes 128..191 */
    uint8_t count = (out->nlbaf < KIRA_NVME_MAX_LBAF)
                        ? (uint8_t)(out->nlbaf + 1U)
                        : (uint8_t)KIRA_NVME_MAX_LBAF;
    out->lbaf_count = count;

    for (uint8_t i = 0U; i < KIRA_NVME_MAX_LBAF; ++i) {
        uint32_t entry = kira_nvme_read_le32(buf + 128U + (size_t)i * 4U);
        uint16_t ms    = (uint16_t)(entry & 0xFFFFU);
        uint8_t  lbads = (uint8_t)((entry >> 16) & 0xFFU);
        uint8_t  rp    = (uint8_t)((entry >> 24) & 0x03U);

        out->lbaf[i].ms    = ms;
        out->lbaf[i].lbads = lbads;
        out->lbaf[i].rp    = rp;
        if (lbads >= KIRA_NVME_MIN_LBADS && lbads <= KIRA_NVME_MAX_LBADS) {
            out->lbaf[i].sector_size = (uint32_t)1U << lbads;
        } else {
            out->lbaf[i].sector_size = 0U;
        }
    }

    if (out->active_lbaf_index >= out->lbaf_count) {
        return KIRA_NVME_ERR_FORMAT;
    }

    const kira_nvme_lbaf_t *active = &out->lbaf[out->active_lbaf_index];
    if (active->sector_size == 0U) {
        return KIRA_NVME_ERR_FORMAT;
    }

    out->lbads                = active->lbads;
    out->metadata_size        = active->ms;
    out->relative_performance = active->rp;
    out->sector_size          = active->sector_size;

    if (!kira_nvme_mul_u64_safe(out->nsze, (uint64_t)out->sector_size, &out->total_bytes) ||
        !kira_nvme_mul_u64_safe(out->ncap, (uint64_t)out->sector_size, &out->capacity_bytes) ||
        !kira_nvme_mul_u64_safe(out->nuse, (uint64_t)out->sector_size, &out->used_bytes)) {
        return KIRA_NVME_ERR_OVERFLOW;
    }

    out->total_gib    = (double)out->total_bytes / KIRA_NVME_BYTES_PER_GIB;
    out->capacity_gib = (double)out->capacity_bytes / KIRA_NVME_BYTES_PER_GIB;
    out->used_gib     = (double)out->used_bytes / KIRA_NVME_BYTES_PER_GIB;

    return KIRA_NVME_OK;
}
