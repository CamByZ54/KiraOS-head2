#ifndef KIRA_BINDERBOX_H
#define KIRA_BINDERBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-BinderBox — 16 KiB-Page-Aware Waydroid / binderfs Isolation Profile
 * Pure ISO C11, 0 B .bss, validates ELF PT_LOAD 16 KiB alignment, Binder IPC
 * 2 MiB HugePage parcels, zero-copy scatter-gather & parcel object bounds,
 * F_SEAL_* memfd sealing & view tracking, FD-passing limits, UID/PID peer
 * credential verification, and 0-float INT8 LSM/Binder anomaly scoring.
 */

#define KIRA_BBOX_PAGE_4K           4096U
#define KIRA_BBOX_PAGE_16K          16384U
#define KIRA_BBOX_ZC_THRESHOLD      4096U
#define KIRA_BBOX_MAX_PARCEL_BYTES  ((size_t)64U * 1024U * 1024U)
#define KIRA_BBOX_TF_ACCEPT_FDS     0x10U
#define KIRA_BBOX_TF_MEMFD_ZC       0x40U
#define KIRA_BBOX_TF_ALLOWED_MASK   0x7FU

#define KIRA_BBOX_MAX_SG_IOVS       256U
#define KIRA_BBOX_MAX_OBJECTS       1024U
#define KIRA_BBOX_MAX_PASS_FDS      16U
#define KIRA_BBOX_MAX_PATH_LEN      256U
#define KIRA_BBOX_FLAT_OBJ_SIZE     24U

/* Linux uapi/linux/android/binder.h flat_binder_object type tags */
#define KIRA_BBOX_OBJ_BINDER        0x73622A85U
#define KIRA_BBOX_OBJ_HANDLE        0x73682A85U
#define KIRA_BBOX_OBJ_FD            0x66642A85U
#define KIRA_BBOX_OBJ_FDA           0x66646185U
#define KIRA_BBOX_OBJ_PTR           0x70742A85U

/* Linux memfd F_SEAL_* bitmask constants */
#define KIRA_BBOX_SEAL_SEAL         0x0001U
#define KIRA_BBOX_SEAL_SHRINK       0x0002U
#define KIRA_BBOX_SEAL_GROW         0x0004U
#define KIRA_BBOX_SEAL_WRITE        0x0008U
#define KIRA_BBOX_SEAL_IMMUTABLE    (KIRA_BBOX_SEAL_SEAL | KIRA_BBOX_SEAL_SHRINK | \
                                     KIRA_BBOX_SEAL_GROW | KIRA_BBOX_SEAL_WRITE)

#define KIRA_BBOX_VIEW_MAX_ENTRIES  63U

/* BinderBox IPC capability handle table & rights bitmask */
#define KIRA_BBOX_CAP_MAX_ENTRIES   64U
#define KIRA_BBOX_CAP_CALL          (1U << 0)
#define KIRA_BBOX_CAP_ONEWAY        (1U << 1)
#define KIRA_BBOX_CAP_PASS_FD       (1U << 2)
#define KIRA_BBOX_CAP_TRANSFER      (1U << 3)
#define KIRA_BBOX_CAP_ADMIN         (1U << 4)
#define KIRA_BBOX_CAP_ALL_MASK      0x1FU

typedef enum {
    KIRA_BBOX_OK = 0,
    KIRA_BBOX_ERR_ARG = -1,
    KIRA_BBOX_ERR_BAD_ELF = -2,
    KIRA_BBOX_ERR_ALIGN_4K_ONLY = -3,
    KIRA_BBOX_ERR_PATH_UNSAFE = -4,
    KIRA_BBOX_ERR_PARCEL_LIMIT = -5,
    KIRA_BBOX_ERR_FULL = -6,
    KIRA_BBOX_ERR_NOT_FOUND = -7,
    KIRA_BBOX_ERR_SEAL = -8,
    KIRA_BBOX_ERR_NOMEM = -9,
    KIRA_BBOX_ERR_SG_BOUNDS = -10,
    KIRA_BBOX_ERR_ANOMALY = -11,
    KIRA_BBOX_ERR_OVERFLOW = -12,
    KIRA_BBOX_ERR_FD_LIMIT = -13,
    KIRA_BBOX_ERR_FD_POLICY = -14,
    KIRA_BBOX_ERR_PEER_CRED = -15,
    KIRA_BBOX_ERR_TX_BOUNDS = -16,
    KIRA_BBOX_ERR_CAP = -17
} kira_bbox_rc_t;

typedef struct {
    uint32_t host_page_size;
    uint32_t min_load_align;
    uint32_t load_segments;
    bool     page16k_ready;
    bool     use_memfd_zc;
    bool     binderfs_confined;
} kira_bbox_profile_t;

/* 2 MiB HugePage-backed parcel staging arena */
typedef struct {
    kira_huge_buf_t buf;
    size_t          requested_bytes;
    uint32_t        transport_flags;
    uint32_t        seal_flags;
} kira_bbox_parcel_arena_t;

/* Single tracked memfd parcel view (32 B) */
typedef struct {
    uint64_t view_id;
    uint64_t size_bytes;
    int32_t  memfd;
    uint32_t seal_flags;
    uint32_t transport_flags;
    uint8_t  sealed;
    uint8_t  reserved[3];
} kira_bbox_memfd_view_t;

/* Non-mutating sorted memfd view table (~2 KiB: 2024 B) */
typedef struct {
    uint32_t               count;
    uint32_t               reserved;
    kira_bbox_memfd_view_t entries[KIRA_BBOX_VIEW_MAX_ENTRIES];
} kira_bbox_view_table_t;

/* Generation-tagged Binder IPC capability handle entry (32 B) */
typedef struct {
    uint32_t binder_handle;
    uint32_t generation;
    uint32_t owner_uid;
    uint32_t lsm_sid;
    uint32_t rights;
    uint8_t  active;
    uint8_t  reserved[11];
} kira_bbox_cap_entry_t;

/* Caller-owned Binder IPC capability handle table (2056 B, < 64 KiB) */
typedef struct {
    uint32_t              count;
    uint32_t              next_gen;
    kira_bbox_cap_entry_t entries[KIRA_BBOX_CAP_MAX_ENTRIES];
} kira_bbox_cap_table_t;

/* Zero-copy scatter-gather segment descriptor */
typedef struct {
    uint64_t offset;
    uint64_t length;
    uint32_t align;
    uint32_t flags;
} kira_bbox_sg_seg_t;

/* Zero-copy scatter-gather transaction descriptor */
typedef struct {
    uint64_t                  arena_bytes;
    uint64_t                  data_bytes;
    uint64_t                  offsets_bytes;
    uint32_t                  seg_count;
    uint32_t                  fd_count;
    const kira_bbox_sg_seg_t *segs;
} kira_bbox_sg_tx_t;

/* Binder parcel object-offset transaction descriptor */
typedef struct {
    const uint8_t  *data;
    uint64_t        data_bytes;
    const uint64_t *offsets;
    uint32_t        offsets_count;
    uint32_t        tx_flags;
    uint32_t        fd_limit;
    uint32_t        reserved;
} kira_bbox_parcel_tx_t;

/* Peer UID/PID/GID and LSM security identifier credentials */
typedef struct {
    uint32_t pid;
    uint32_t uid;
    uint32_t gid;
    uint32_t euid;
    uint32_t egid;
    uint32_t lsm_sid;
    uint32_t flags;
} kira_bbox_peer_cred_t;

/* Policy constraints for peer credential verification */
typedef struct {
    uint32_t min_uid;
    uint32_t max_uid;
    uint32_t expected_gid;
    uint32_t expected_pid;
    uint32_t min_lsm_sid;
    uint8_t  allow_root;
    uint8_t  require_uid_match;
    uint8_t  require_lsm_sid;
    uint8_t  reserved;
} kira_bbox_peer_policy_t;

/* Policy constraints for Binder FD passing */
typedef struct {
    uint32_t max_fds_per_tx;
    uint32_t max_total_fds;
    uint32_t current_open_fds;
    uint32_t require_memfd_seals;
    uint8_t  verify_kernel_fd;
    uint8_t  reject_duplicates;
    uint8_t  reserved[2];
} kira_bbox_fd_policy_t;

/* Binder IPC anomaly threat flags */
typedef enum {
    KIRA_BBOX_THREAT_NONE          = 0U,
    KIRA_BBOX_THREAT_TX_FLOOD      = 1U << 0,
    KIRA_BBOX_THREAT_HANDLE_SPRAY  = 1U << 1,
    KIRA_BBOX_THREAT_FS_ESCAPE     = 1U << 2,
    KIRA_BBOX_THREAT_LSM_DENY      = 1U << 3,
    KIRA_BBOX_THREAT_PEER_MISMATCH = 1U << 4,
    KIRA_BBOX_THREAT_UNSEALED_FD   = 1U << 5,
    KIRA_BBOX_THREAT_CAP_FORGERY   = 1U << 6,
    KIRA_BBOX_THREAT_SYSCALL_DENY  = 1U << 7
} kira_bbox_threat_flags_t;

/* Caller-owned Binder IPC telemetry snapshot for 0-float INT8 anomaly scoring */
typedef struct {
    uint32_t tx_per_window;
    uint32_t tx_window_limit;
    uint32_t invalid_obj_count;
    uint32_t fd_handle_count;
    uint32_t fd_handle_limit;
    uint32_t binderfs_violations;
    uint32_t sg_bounds_failures;
    uint32_t lsm_denials;
    uint32_t peer_cred_mismatches;
    uint32_t unsealed_fd_attempts;
    uint32_t cap_violations;
    uint32_t blocked_syscalls;
} kira_bbox_ipc_telemetry_t;

/* 0-float INT8 Binder IPC anomaly score output */
typedef struct {
    int8_t   features[6];
    int32_t  raw_logit;
    uint8_t  risk_score;
    uint8_t  is_anomalous;
    uint16_t reserved;
    uint32_t threat_flags;
} kira_bbox_anomaly_score_t;

/* Composite BinderBox transaction sandbox request */
typedef struct {
    const char                      *binderfs_path;
    const kira_bbox_peer_cred_t     *peer;
    const kira_bbox_peer_policy_t   *peer_policy;
    const kira_bbox_parcel_tx_t     *parcel_tx;
    const kira_bbox_sg_tx_t         *sg_tx;
    const int32_t                   *pass_fds;
    uint32_t                         pass_fd_count;
    const kira_bbox_fd_policy_t     *fd_policy;
    const kira_bbox_ipc_telemetry_t *telemetry;
    const kira_bbox_cap_table_t     *cap_table;
    uint64_t                         target_cap_id;
    uint32_t                         required_cap_rights;
    uint32_t                         reserved_cap;
} kira_bbox_sandbox_req_t;

_Static_assert(sizeof(kira_bbox_memfd_view_t) == 32U,
               "kira_bbox_memfd_view_t must remain 32 B");
_Static_assert(sizeof(kira_bbox_view_table_t) <= 2048U,
               "kira_bbox_view_table_t must fit within 2 KiB");
_Static_assert(sizeof(kira_bbox_cap_entry_t) == 32U,
               "kira_bbox_cap_entry_t must remain 32 B");
_Static_assert(sizeof(kira_bbox_cap_table_t) < 65536U,
               "kira_bbox_cap_table_t must stay < 64 KiB for stack safety");
_Static_assert(sizeof(kira_bbox_parcel_arena_t) < 65536U,
               "kira_bbox_parcel_arena_t must stay < 64 KiB for stack safety");
_Static_assert(sizeof(kira_bbox_sandbox_req_t) < 65536U,
               "kira_bbox_sandbox_req_t must stay < 64 KiB for stack safety");
_Static_assert(KIRA_BBOX_MAX_PARCEL_BYTES > (4U * 1024U * 1024U),
               "BinderBox parcel limit must exceed 4 MiB");

/*
 * Audit an in-memory ELF64 shared library (Android JNI .so) for 16 KiB PT_LOAD alignment.
 * requires:   buf != NULL, out != NULL, host_page_size >= KIRA_BBOX_PAGE_4K.
 * ensures:    out is populated; returns KIRA_BBOX_OK if compliant, KIRA_BBOX_ERR_ALIGN_4K_ONLY
 *             if 4 KiB-only on >= 16 KiB host, or KIRA_BBOX_ERR_BAD_ELF/ARG on invalid input.
 * terminates: bounded by ELF phnum (<= KIRA_ART16_MAX_PHNUM).
 * effects:    writes *out only (0 B .bss).
 */
int kira_bbox_audit_elf64_align(const uint8_t *buf, size_t len,
                                uint32_t host_page_size,
                                kira_bbox_profile_t *out);

/*
 * Audit an APK-embedded .so ZIP data offset for 16 KiB direct mmap compliance.
 * requires:   page_size is a non-zero power of two.
 * ensures:    returns KIRA_BBOX_OK iff STORED (method 0) and offset % page_size == 0.
 * terminates: O(1).
 * effects:    none (pure).
 */
int kira_bbox_audit_apk_zip_so(uint64_t zip_data_offset,
                               uint32_t compression_method,
                               uint32_t page_size);

/*
 * Validate a binderfs device node path (must stay strictly under /dev/binderfs/,
 * /dev/anbox-binder, or /dev/binder).
 * requires:   dev_path != NULL and NUL-terminated within KIRA_BBOX_MAX_PATH_LEN.
 * ensures:    returns KIRA_BBOX_OK iff confined without traversal, control bytes, or slashes.
 * terminates: O(min(strlen(dev_path), KIRA_BBOX_MAX_PATH_LEN)).
 * effects:    none (pure).
 */
int kira_bbox_validate_binderfs_path(const char *dev_path);

/*
 * Decide Binder IPC transport mode (inline vs KIRA_BBOX_TF_MEMFD_ZC zero-copy memfd)
 * for parcel size.
 * requires:   out_flags != NULL.
 * ensures:    returns KIRA_BBOX_ERR_PARCEL_LIMIT if parcel_bytes > KIRA_BBOX_MAX_PARCEL_BYTES;
 *             otherwise sets *out_flags and returns KIRA_BBOX_OK.
 * terminates: O(1).
 * effects:    writes *out_flags only (0 B .bss).
 */
int kira_bbox_select_transport(size_t parcel_bytes, uint32_t *out_flags);

/*
 * Allocate a parcel buffer backed by 2 MiB HugePages (MADV_HUGEPAGE) when >= 2 MiB.
 * requires:   out != NULL, 0 < parcel_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES.
 * ensures:    on KIRA_BBOX_OK, out->buf satisfies kira_huge_truss_buf_valid(&out->buf, parcel_bytes)
 *             and 2 MiB alignment when >= KIRA_HUGEPAGE_SIZE.
 * terminates: O(1) syscall/allocator bound.
 * effects:    allocates caller-owned memory/mapping into *out (0 B .bss).
 */
int kira_bbox_parcel_alloc(size_t parcel_bytes, kira_bbox_parcel_arena_t *out);

/*
 * Verify invariants of an allocated parcel arena.
 * requires:   none (NULL returns false).
 * ensures:    returns true iff arena is non-NULL, requested_bytes in (0, KIRA_BBOX_MAX_PARCEL_BYTES],
 *             and backing buffer passes HugePage truss postconditions.
 * terminates: O(1).
 * effects:    none (pure).
 */
bool kira_bbox_parcel_arena_valid(const kira_bbox_parcel_arena_t *arena);

/*
 * Stage bytes into an allocated parcel arena with overflow-safe bounds checks.
 * requires:   arena != NULL (must pass kira_bbox_parcel_arena_valid), src != NULL when len > 0.
 * ensures:    returns KIRA_BBOX_OK and copies len bytes to arena->buf.ptr + offset iff
 *             offset + len <= arena->requested_bytes without wrap.
 * terminates: O(len).
 * effects:    writes arena->buf.ptr[offset .. offset + len - 1].
 */
int kira_bbox_parcel_arena_write(kira_bbox_parcel_arena_t *arena,
                                 size_t offset,
                                 const void *src,
                                 size_t len);

/*
 * Read bytes from an allocated parcel arena with overflow-safe bounds checks.
 * requires:   arena != NULL (must pass kira_bbox_parcel_arena_valid), dst != NULL when len > 0.
 * ensures:    returns KIRA_BBOX_OK and copies len bytes from arena->buf.ptr + offset iff
 *             offset + len <= arena->requested_bytes without wrap.
 * terminates: O(len).
 * effects:    writes dst[0 .. len - 1].
 */
int kira_bbox_parcel_arena_read(const kira_bbox_parcel_arena_t *arena,
                                size_t offset,
                                void *dst,
                                size_t len);

/*
 * Seal a parcel arena against further writes or page resets.
 * requires:   arena != NULL (must pass kira_bbox_parcel_arena_valid),
 *             seals != 0 and (seals & ~KIRA_BBOX_SEAL_IMMUTABLE) == 0.
 * ensures:    sets arena->seal_flags |= seals; rejects invalid flags or already-sealed-seal arenas.
 * terminates: O(1).
 * effects:    mutates arena->seal_flags only.
 */
int kira_bbox_parcel_arena_seal(kira_bbox_parcel_arena_t *arena, uint32_t seals);

/*
 * Release physical pages of a mapped parcel arena via MADV_DONTNEED without unmapping.
 * requires:   arena != NULL and passes kira_bbox_parcel_arena_valid.
 * ensures:    returns KIRA_BBOX_OK iff arena pages were released (or zeroed on heap fallback).
 * terminates: O(1) syscall or O(requested_bytes) fallback.
 * effects:    resets arena contents to zero.
 */
int kira_bbox_parcel_arena_reset_pages(kira_bbox_parcel_arena_t *arena);

/*
 * Free a parcel arena and zero its descriptor.
 * requires:   arena == NULL or points to a valid/zeroed kira_bbox_parcel_arena_t.
 * ensures:    releases backing memory/mapping and zeros *arena.
 * terminates: O(1).
 * effects:    frees memory in *arena and zeros *arena.
 */
void kira_bbox_parcel_free(kira_bbox_parcel_arena_t *arena);

/*
 * Validate zero-copy scatter-gather transaction bounds without overflow.
 * requires:   tx != NULL.
 * ensures:    returns KIRA_BBOX_OK iff data, offsets, FD count, and all scatter-gather
 *             segments lie within tx->arena_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES with valid
 *             alignment and no integer wrap; writes total bytes to *out_total_bytes if non-NULL.
 * terminates: O(min(tx->seg_count, KIRA_BBOX_MAX_SG_IOVS)).
 * effects:    writes *out_total_bytes if non-NULL (0 B .bss).
 */
int kira_bbox_validate_sg_tx(const kira_bbox_sg_tx_t *tx, uint64_t *out_total_bytes);

/*
 * Validate a Binder parcel's flat_binder_object offset table and FD object policy.
 * requires:   tx != NULL.
 * ensures:    returns KIRA_BBOX_OK iff data_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES,
 *             offsets are 8-byte aligned, strictly ascending/non-overlapping, within bounds,
 *             carry known Binder object types, and respect FD passing flags and limits.
 * terminates: O(min(tx->offsets_count, KIRA_BBOX_MAX_OBJECTS)).
 * effects:    writes *out_fd_count if non-NULL (0 B .bss).
 */
int kira_bbox_validate_parcel_tx(const kira_bbox_parcel_tx_t *tx, uint32_t *out_fd_count);

/*
 * Validate FD-passing batch limits, duplicate FDs, and optional kernel/seal state.
 * requires:   policy != NULL; fds != NULL when fd_count > 0.
 * ensures:    returns KIRA_BBOX_OK iff fd_count and cumulative open FDs fit within policy
 *             limits without integer overflow, all FDs >= 0, no duplicates (if enabled),
 *             and kernel/memfd seals pass (if enabled).
 * terminates: O(fd_count^2) bounded by policy->max_fds_per_tx (<= KIRA_BBOX_MAX_OBJECTS).
 * effects:    none when verify_kernel_fd == 0; read-only fcntl queries otherwise.
 */
int kira_bbox_validate_fd_pass(const int32_t *fds,
                               uint32_t fd_count,
                               const kira_bbox_fd_policy_t *policy);

/*
 * Verify peer UID/PID/GID and LSM security identifier against policy.
 * requires:   peer != NULL, policy != NULL.
 * ensures:    returns KIRA_BBOX_OK iff pid > 0, root/euid rules, UID/GID ranges,
 *             expected PID/GID, and LSM SID policy are satisfied.
 * terminates: O(1).
 * effects:    none (pure).
 */
int kira_bbox_verify_peer_cred(const kira_bbox_peer_cred_t *peer,
                               const kira_bbox_peer_policy_t *policy);

/*
 * Query peer credentials from an AF_UNIX socket via SO_PEERCRED.
 * requires:   sock_fd >= 0, out != NULL.
 * ensures:    populates *out with peer pid in (0, INT32_MAX] and valid uid/gid on
 *             KIRA_BBOX_OK; fails closed otherwise.
 * terminates: O(1) syscall.
 * effects:    writes *out only.
 */
int kira_bbox_query_sock_peer_cred(int sock_fd, kira_bbox_peer_cred_t *out);

/*
 * Score Binder IPC telemetry for anomalies using a 0-float INT8 linear model.
 * requires:   tel != NULL, out != NULL.
 * ensures:    populates *out with quantized INT8 features, raw_logit, risk_score in [0, 100],
 *             is_anomalous flag, and threat_flags bitmask; returns KIRA_BBOX_OK.
 * terminates: O(1) (fixed INT8 dot product).
 * effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_score_ipc_anomaly(const kira_bbox_ipc_telemetry_t *tel,
                                kira_bbox_anomaly_score_t *out);

/*
 * Evaluate 0-float INT8 LSM/Binder anomaly guard across telemetry and peer credentials.
 * requires:   tel != NULL, out != NULL (peer and policy may be NULL).
 * ensures:    computes INT8 risk score incorporating LSM denials, peer cred checks, and
 *             unsealed FD attempts; returns KIRA_BBOX_ERR_ANOMALY if anomalous, else KIRA_BBOX_OK.
 * terminates: O(1).
 * effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_lsm_guard_score(const kira_bbox_ipc_telemetry_t *tel,
                              const kira_bbox_peer_cred_t *peer,
                              const kira_bbox_peer_policy_t *policy,
                              kira_bbox_anomaly_score_t *out);

/*
 * Evaluate 0-float INT8 LSM syscall anomaly guard across syscall allow/deny state,
 * optional binderfs path confinement, peer credentials, and telemetry.
 * requires:   tel != NULL, out != NULL (binderfs_path, peer, policy may be NULL).
 * ensures:    scores syscall/LSM/path/peer violations using 0-float INT8 linear model;
 *             returns KIRA_BBOX_ERR_ANOMALY if flagged or syscall_allowed == false,
 *             else KIRA_BBOX_OK.
 * terminates: O(min(strlen(binderfs_path), KIRA_BBOX_MAX_PATH_LEN)) when path != NULL, else O(1).
 * effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_lsm_syscall_guard(int32_t syscall_nr,
                                bool syscall_allowed,
                                const char *binderfs_path,
                                const kira_bbox_ipc_telemetry_t *tel,
                                const kira_bbox_peer_cred_t *peer,
                                const kira_bbox_peer_policy_t *policy,
                                kira_bbox_anomaly_score_t *out);

/*
 * Initialize a generation-tagged Binder IPC capability handle table.
 * requires:   tbl == NULL or valid writable pointer.
 * ensures:    zeros *tbl and seeds next_gen = 1 when tbl != NULL.
 * terminates: O(1).
 * effects:    zeros and initializes *tbl (0 B .bss).
 */
void kira_bbox_cap_table_init(kira_bbox_cap_table_t *tbl);

/*
 * Grant a generation-tagged Binder IPC capability handle bound to UID and LSM SID.
 * requires:   tbl != NULL, out_cap_id != NULL, rights != 0 and (rights & ~KIRA_BBOX_CAP_ALL_MASK) == 0.
 * ensures:    allocates a slot in *tbl, records binder_handle/owner_uid/lsm_sid/rights,
 *             and encodes (generation << 32) | slot_index into *out_cap_id on KIRA_BBOX_OK.
 * terminates: O(KIRA_BBOX_CAP_MAX_ENTRIES).
 * effects:    mutates *tbl and writes *out_cap_id (0 B .bss).
 */
int kira_bbox_cap_grant(kira_bbox_cap_table_t *tbl,
                        uint32_t binder_handle,
                        uint32_t owner_uid,
                        uint32_t lsm_sid,
                        uint32_t rights,
                        uint64_t *out_cap_id);

/*
 * Verify a generation-tagged Binder IPC capability handle against caller UID, LSM SID, and rights.
 * requires:   tbl != NULL, required_rights != 0 and (required_rights & ~KIRA_BBOX_CAP_ALL_MASK) == 0.
 * ensures:    returns KIRA_BBOX_OK iff cap_id refers to an active slot with matching generation,
 *             owner_uid == caller_uid, lsm_sid == caller_lsm_sid (when lsm_sid != 0),
 *             and all required_rights granted; writes *out_binder_handle if non-NULL.
 * terminates: O(1).
 * effects:    writes *out_binder_handle if non-NULL (0 B .bss).
 */
int kira_bbox_cap_verify(const kira_bbox_cap_table_t *tbl,
                         uint64_t cap_id,
                         uint32_t caller_uid,
                         uint32_t caller_lsm_sid,
                         uint32_t required_rights,
                         uint32_t *out_binder_handle);

/*
 * Revoke a generation-tagged Binder IPC capability handle so stale IDs fail closed.
 * requires:   tbl != NULL.
 * ensures:    clears active flag, zeros rights, and increments slot generation on KIRA_BBOX_OK.
 * terminates: O(1).
 * effects:    mutates *tbl slot only (0 B .bss).
 */
int kira_bbox_cap_revoke(kira_bbox_cap_table_t *tbl, uint64_t cap_id);

/*
 * Run full BinderBox transaction sandbox validation (path, peer, cap, parcel, SG, FD, LSM guard).
 * requires:   req != NULL.
 * ensures:    returns KIRA_BBOX_OK iff every provided sandbox gate passes and anomaly guard
 *             does not flag the transaction; writes *out_score if non-NULL.
 * terminates: bounded by parcel offsets, SG segments, and FD count limits.
 * effects:    writes *out_score if non-NULL; read-only kernel FD queries if configured.
 */
int kira_bbox_sandbox_validate_tx(const kira_bbox_sandbox_req_t *req,
                                  kira_bbox_anomaly_score_t *out_score);

/*
 * Initialize a sorted non-mutating memfd view table.
 * requires:   tbl == NULL or valid writable pointer.
 * ensures:    tbl->count == 0 and all entries zeroed when tbl != NULL.
 * terminates: O(1).
 * effects:    zeros *tbl.
 */
void kira_bbox_view_table_init(kira_bbox_view_table_t *tbl);

/*
 * Insert a memfd view entry into the sorted table by view_id.
 * requires:   tbl != NULL, entry != NULL, tbl->count <= KIRA_BBOX_VIEW_MAX_ENTRIES.
 * ensures:    preserves strictly ascending view_id order; rejects duplicates and full tables.
 * terminates: O(log N + N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 * effects:    mutates *tbl only.
 */
int kira_bbox_view_table_insert(kira_bbox_view_table_t *tbl,
                                const kira_bbox_memfd_view_t *entry);

/*
 * Binary-search a memfd view entry by view_id.
 * requires:   tbl != NULL, tbl->count <= KIRA_BBOX_VIEW_MAX_ENTRIES.
 * ensures:    returns pointer to matching entry or NULL if absent/invalid.
 * terminates: O(log N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 * effects:    none (pure).
 */
const kira_bbox_memfd_view_t *kira_bbox_view_table_find(const kira_bbox_view_table_t *tbl,
                                                        uint64_t view_id);

/*
 * Create a cloexec sealing-enabled memfd, size it, and apply F_SEAL_* flags.
 * requires:   name != NULL && name[0] != '\0', 0 < size_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES,
 *             seals != 0, out_fd != NULL.
 * ensures:    on KIRA_BBOX_OK, *out_fd is an open memfd sized to size_bytes with verified seals.
 * terminates: O(1) syscalls.
 * effects:    creates and seals a kernel memfd; writes *out_fd.
 */
int kira_bbox_memfd_create_sealed(const char *name,
                                  size_t size_bytes,
                                  uint32_t seals,
                                  int *out_fd);

/*
 * Apply Linux F_SEAL_* seals to an open memfd descriptor.
 * requires:   fd >= 0, seals != 0.
 * ensures:    applies requested seals via fcntl(F_ADD_SEALS), verifies via F_GET_SEALS,
 *             and stores resulting seals in *out_seals if non-NULL.
 * terminates: O(1) syscalls.
 * effects:    modifies kernel memfd seal state for fd; writes *out_seals if non-NULL.
 */
int kira_bbox_memfd_apply_seals(int fd, uint32_t seals, uint32_t *out_seals);

/*
 * Verify kernel seals on fd and register a tracked memfd view in sorted order.
 * requires:   tbl != NULL, fd >= 0, 0 < size_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES.
 * ensures:    returns KIRA_BBOX_OK iff fd carries all required_seals and entry is inserted.
 * terminates: O(log N + N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 * effects:    mutates *tbl on success; queries kernel F_GET_SEALS on fd.
 */
int kira_bbox_memfd_view_register(kira_bbox_view_table_t *tbl,
                                  uint64_t view_id,
                                  int fd,
                                  uint64_t size_bytes,
                                  uint32_t required_seals,
                                  uint32_t transport_flags);

/*
 * Verify recorded F_SEAL_* flags for a tracked view_id.
 * requires:   tbl != NULL, required_seals != 0 and valid KIRA_BBOX_SEAL_* bits.
 * ensures:    returns KIRA_BBOX_OK iff view_id exists, is sealed, and has all required_seals.
 * terminates: O(log N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 * effects:    none (pure).
 */
int kira_bbox_memfd_verify_seals(const kira_bbox_view_table_t *tbl,
                                 uint64_t view_id,
                                 uint32_t required_seals);

/*
 * Run built-in BinderBox selftest suite.
 * requires:   none.
 * ensures:    returns 0 iff all BinderBox alignment, confinement, arena, scatter-gather,
 *             parcel, FD-passing, peer credential, view table, and INT8 anomaly checks pass.
 * terminates: O(1) bounded test vectors.
 * effects:    temporary stack/heap/mmap allocations freed before return (0 B .bss).
 */
int kira_binderbox_selftest(void);

/*
 * Run extended BinderBox selftest suite (HugePage arena, view table, seals, SG, INT8 guard).
 * requires:   none.
 * ensures:    returns 0 iff HugePage parcel arena, sorted view table, F_SEAL_* tracking,
 *             scatter-gather bounds, and INT8 anomaly scorer checks pass.
 * terminates: O(1) bounded test vectors.
 * effects:    temporary stack/heap/mmap allocations freed before return (0 B .bss).
 */
int kira_binderbox_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BINDERBOX_H */
