#ifndef KIRA_MAC_BUNDLE_H
#define KIRA_MAC_BUNDLE_H

#include "kira_plist.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_DMG_KOLY_SIZE     512u
#define KIRA_DMG_KOLY_MAGIC    0x6B6F6C79u /* "koly" */
#define KIRA_DMG_KOLY_VERSION  4u

#define KIRA_CS_MAGIC_SUPERBLOB      0xFADE0CC0U
#define KIRA_CS_MAGIC_CODEDIRECTORY  0xFADE0C02U
#define KIRA_CS_SLOT_CODEDIRECTORY   0x00000000U
#define KIRA_CS_HASH_TYPE_SHA256     2U
#define KIRA_CS_MAX_SUPERBLOB_BLOBS  32U
#define KIRA_CS_MAX_CODE_SLOTS       4096U

/* SIP-grade read-only and cryptographic seal boundary flags */
#define KIRA_BUNDLE_SIP_RDONLY_MOUNT    (1U << 0)
#define KIRA_BUNDLE_SIP_NON_WRITABLE    (1U << 1)
#define KIRA_BUNDLE_SIP_FSVERITY_SEALED (1U << 2)
#define KIRA_BUNDLE_SIP_CDHASH_SEALED   (1U << 3)

typedef enum {
    KIRA_BUNDLE_OK             =  0,
    KIRA_BUNDLE_ERR_INVAL      = -1,
    KIRA_BUNDLE_ERR_TRAVERSAL  = -2,
    KIRA_BUNDLE_ERR_SYMLINK    = -3,
    KIRA_BUNDLE_ERR_MISSING    = -4,
    KIRA_BUNDLE_ERR_PLIST      = -5,
    KIRA_BUNDLE_ERR_FORMAT     = -6,
    KIRA_BUNDLE_ERR_OVERFLOW   = -7
} kira_bundle_err_t;

typedef enum {
    KIRA_GK_ALLOW      = 0,
    KIRA_GK_QUARANTINE = 1,
    KIRA_GK_DENY       = 2
} kira_gk_decision_t;

typedef struct {
    kira_plist_info_t  plist;
    bool               has_code_signature;
    bool               is_quarantined;
    uint64_t           exec_size;
    kira_gk_decision_t gk_decision;
    uint8_t            cdhash[32];
    bool               has_valid_cdhash;
    bool               code_resources_sealed;
    bool               fsverity_measured;
    uint8_t            fsverity_digest[32];
    uint32_t           sip_boundary_flags;
} kira_mac_bundle_info_t;

typedef struct {
    uint32_t signature;
    uint32_t version;
    uint32_t header_size;
    uint32_t flags;
    uint64_t running_data_fork_offset;
    uint64_t data_fork_offset;
    uint64_t data_fork_length;
    uint64_t rsrc_fork_offset;
    uint64_t rsrc_fork_length;
    uint32_t segment_number;
    uint32_t segment_count;
    uint64_t xml_offset;
    uint64_t xml_length;
    uint64_t sector_count;
} kira_dmg_koly_t;

int kira_mac_bundle_verify(const char *bundle_path, bool force_quarantine,
                           kira_mac_bundle_info_t *out);

/* Parse LC_CODE_SIGNATURE -> CS_SuperBlob -> CS_CodeDirectory on pinned exec_fd,
 * verify code page slots 0..nCodeSlots-1, special slots -1 (Info.plist) & -3 (CodeResources),
 * and output the 32-byte SHA-256 CDHash. */
int kira_mac_bundle_verify_cdhash_fd(int exec_fd, uint64_t exec_size,
                                     const uint8_t *plist_buf, size_t plist_len,
                                     const uint8_t *cr_buf, size_t cr_len,
                                     uint8_t out_cdhash[32],
                                     bool *out_cr_sealed);

/* Probe FS_IOC_MEASURE_VERITY on pinned fd; sets *out_measured=false on EOPNOTSUPP/ENOTTY/ENODATA. */
int kira_mac_bundle_measure_fsverity_fd(int fd, bool *out_measured, uint8_t out_digest[32]);

/* Per-file CoW clone via ioctl(FICLONE) with O_NOFOLLOW|O_CREAT|O_EXCL|O_CLOEXEC.
 * If require_cow is true, fails closed (-EOPNOTSUPP/-EXDEV); else bounded copy with *used_cow_out=false. */
int kira_mac_bundle_clone_file_cow(int src_fd, int dst_dirfd, const char *dst_name,
                                   bool require_cow, bool *used_cow_out);

int kira_dmg_parse_koly(const uint8_t trailer[KIRA_DMG_KOLY_SIZE],
                        uint64_t file_size, kira_dmg_koly_t *out);

kira_gk_decision_t kira_gk_evaluate(bool bundle_valid,
                                    bool has_code_signature,
                                    bool is_quarantined);

#define KIRA_MACHO_CPU_X86_64 0x01000007u
#define KIRA_MACHO_CPU_ARM64  0x0100000Cu
typedef struct {
    uint32_t cputype;
    uint64_t offset, size;
    bool     has_code_signature;
} kira_mac_macho_slice_t;
int kira_mac_bundle_validate_executable_name(const char *exec_name);
int kira_mac_bundle_select_macho_slice(const uint8_t *buf, size_t buf_len,
                                       uint32_t preferred_cputype, bool require_codesign,
                                       kira_mac_macho_slice_t *out);
int kira_mac_bundle_loader_selftest(void);

int kira_mac_bundle_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MAC_BUNDLE_H */
