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
#define KIRA_CS_MAX_CODE_SLOTS       65536U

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

/*
 * Contract: kira_mac_bundle_verify
 *   requires:   bundle_path != NULL, out != NULL.
 *   ensures:    validates .app bundle path (no traversal/symlink), parses Info.plist, verifies
 *               Mach-O executable & CDHash/CodeResources, and evaluates Gatekeeper policy.
 *   terminates: bounded by file sizes <= KIRA_PLIST_MAX_BYTES and KIRA_CS_MAX_CODE_SLOTS.
 *   effects:    opens/reads/closes pinned bundle FDs with O_NOFOLLOW; writes *out.
 */
int kira_mac_bundle_verify(const char *bundle_path, bool force_quarantine,
                           kira_mac_bundle_info_t *out);

/*
 * Contract: kira_mac_bundle_verify_cdhash_fd
 *   requires:   exec_fd >= 0, out_cdhash != NULL.
 *   ensures:    parses LC_CODE_SIGNATURE -> CS_SuperBlob -> CS_CodeDirectory, verifies code
 *               page slots and special slots (-1 Info.plist, -3 CodeResources), outputs CDHash.
 *   terminates: bounded by nCodeSlots <= KIRA_CS_MAX_CODE_SLOTS.
 *   effects:    preads exec_fd; writes out_cdhash[32] and *out_cr_sealed (if non-NULL).
 */
int kira_mac_bundle_verify_cdhash_fd(int exec_fd, uint64_t exec_size,
                                     const uint8_t *plist_buf, size_t plist_len,
                                     const uint8_t *cr_buf, size_t cr_len,
                                     uint8_t out_cdhash[32],
                                     bool *out_cr_sealed);

/*
 * Contract: kira_mac_bundle_measure_fsverity_fd
 *   requires:   fd >= 0, out_measured != NULL, out_digest != NULL.
 *   ensures:    probes FS_IOC_MEASURE_VERITY; sets *out_measured = false on unsupported FSs.
 *   terminates: O(1)
 *   effects:    issues ioctl on fd; writes *out_measured and out_digest[32].
 */
int kira_mac_bundle_measure_fsverity_fd(int fd, bool *out_measured, uint8_t out_digest[32]);

/*
 * Contract: kira_mac_bundle_clone_file_cow
 *   requires:   src_fd >= 0, dst_dirfd >= 0, dst_name != NULL (single safe component).
 *   ensures:    clones src_fd to dst_dirfd/dst_name via FICLONE (or bounded copy if !require_cow)
 *               using O_NOFOLLOW | O_CREAT | O_EXCL | O_CLOEXEC.
 *   terminates: O(1) for FICLONE, O(file_size) for fallback copy.
 *   effects:    creates/writes dst_name in dst_dirfd; writes *used_cow_out (if non-NULL).
 */
int kira_mac_bundle_clone_file_cow(int src_fd, int dst_dirfd, const char *dst_name,
                                   bool require_cow, bool *used_cow_out);

/*
 * Contract: kira_dmg_parse_koly
 *   requires:   trailer != NULL, out != NULL, file_size >= KIRA_DMG_KOLY_SIZE.
 *   ensures:    validates 512-byte UDIF koly trailer magic/version, fork bounds, non-overlap,
 *               and sector_count without 64-bit overflow.
 *   terminates: O(1)
 *   effects:    writes *out.
 */
int kira_dmg_parse_koly(const uint8_t trailer[KIRA_DMG_KOLY_SIZE],
                        uint64_t file_size, kira_dmg_koly_t *out);

/*
 * Contract: kira_gk_evaluate
 *   requires:   none.
 *   ensures:    returns KIRA_GK_DENY if invalid or unsigned; KIRA_GK_QUARANTINE if quarantined;
 *               KIRA_GK_ALLOW otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: kira_mac_bundle_validate_executable_name
 *   requires:   exec_name != NULL.
 *   ensures:    returns KIRA_BUNDLE_OK iff exec_name is a non-empty single path component
 *               without '/', '\', '..', '.', or control characters.
 *   terminates: O(min(strlen(exec_name), KIRA_BUNDLE_COMPONENT_MAX))
 *   effects:    none (pure)
 */
int kira_mac_bundle_validate_executable_name(const char *exec_name);

/*
 * Contract: kira_mac_bundle_select_macho_slice
 *   requires:   buf != NULL, out != NULL, buf_len >= 8.
 *   ensures:    selects preferred (or fallback) Mach-O slice from Thin/Fat binary with bounds
 *               and optional LC_CODE_SIGNATURE checks.
 *   terminates: bounded by nfat <= KIRA_MACHO_FAT_MAX_ARCHS and ncmds <= KIRA_MACHO_MAX_LOAD_CMDS.
 *   effects:    writes *out.
 */
int kira_mac_bundle_select_macho_slice(const uint8_t *buf, size_t buf_len,
                                       uint32_t preferred_cputype, bool require_codesign,
                                       kira_mac_macho_slice_t *out);

/*
 * Contract: kira_mac_bundle_loader_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff executable name validation and slice selection tests pass.
 *   terminates: O(1)
 *   effects:    none (stack-only)
 */
int kira_mac_bundle_loader_selftest(void);

/*
 * Contract: kira_mac_bundle_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all bundle, CDHash, koly, Gatekeeper, and CoW clone tests pass.
 *   terminates: O(1)
 *   effects:    creates/removes temporary test directory in /tmp.
 */
int kira_mac_bundle_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MAC_BUNDLE_H */
