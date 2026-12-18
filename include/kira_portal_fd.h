#ifndef KIRA_PORTAL_FD_H
#define KIRA_PORTAL_FD_H

#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraPortalFD — KiraOS v0.1.0-alpha
 * Zero-FUSE AF_UNIX SOCK_SEQPACKET + openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
 * + SCM_RIGHTS + O_TMPFILE / linkat(AT_EMPTY_PATH) file-descriptor portal.
 */

#define KIRA_PORTAL_DEFAULT_TTL_SEC 300U

#define KIRA_PORTAL_SECCTX_MAGIC    0x53435458U /* "SCTX" */
#define KIRA_PORTAL_SECCTX_VERSION  1U

#define KIRA_PORTAL_BROKER_MAGIC    0x4B50424BU /* "KPBK" */

typedef struct {
    int      fd;
    uint32_t grant_ttl_sec;
    uint8_t  writable;
} kira_portal_grant_t;

_Static_assert(sizeof(kira_portal_grant_t) <= 64U,
               "kira_portal_grant_t stack budget <= 64B");

typedef struct {
    uint32_t magic;
    uint32_t version;
    char     app_id[64];
    char     sandbox_engine[32];
    char     instance_id[64];
    uint8_t  allow_screencopy;
    uint8_t  pad[3];
} kira_portal_secctx_req_t;

_Static_assert(sizeof(kira_portal_secctx_req_t) <= 512U,
               "kira_portal_secctx_req_t stack budget <= 512B");

/*
 * Open a regular file strictly beneath dirfd without following symlinks,
 * crossing mount boundaries (RESOLVE_NO_XDEV / st_dev invariance), or
 * allowing path traversal or DOS/NT lexical hazards. Rejects NULL, empty,
 * absolute paths, ".." components, directories (returns -EISDIR), and
 * other non-regular files (returns -EACCES).
 *
 * requires:   (dirfd >= 0 || dirfd == AT_FDCWD) and rel_path != NULL.
 * ensures:    returns non-negative FD (O_CLOEXEC, non-symlink regular file,
 *             same st_dev as dirfd) or negative errno.
 * terminates: always (bounded by path components <= PATH_MAX).
 * effects:    opens file descriptor on success; updates FS anomaly counters on rejection.
 */
int kira_portal_open_beneath(int dirfd, const char *rel_path, int write_mode);

/*
 * Validate a relative path against POSIX traversal and DOS/NT lexical hazards.
 * Rejects NULL, empty, leading '/', control characters, '.'/'..' segments,
 * ':' or '\\', trailing '.' or ' ' on any segment, and MS-DOS reserved device
 * names (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9, case-insensitive with
 * optional extension).
 *
 * requires:   rel_path may be NULL or a NUL-terminated string.
 * ensures:    returns 0 iff rel_path is safe and free of DOS/NT lexical hazards;
 *             otherwise returns -EINVAL or -ENAMETOOLONG.
 * terminates: always (bounded by PATH_MAX).
 * effects:    none (pure).
 */
int kira_portal_validate_dos_nt_rel_path(const char *rel_path);

/*
 * Grant an open file descriptor over an AF_UNIX SOCK_SEQPACKET socket using
 * SCM_RIGHTS ancillary data along with grant TTL metadata.
 *
 * requires:   sock_seqpacket >= 0, fd_to_send >= 0, ttl_sec > 0.
 * ensures:    returns 0 iff fd_to_send (non-dir, non-O_PATH) was sent via SCM_RIGHTS; else negative errno.
 * terminates: always (O(1) syscall).
 * effects:    transmits SCM_RIGHTS control message on sock_seqpacket.
 */
int kira_portal_grant_fd(int sock_seqpacket, int fd_to_send, uint32_t ttl_sec);

/*
 * Receive a granted file descriptor over an AF_UNIX SOCK_SEQPACKET socket
 * using MSG_CMSG_CLOEXEC and SO_PEERCRED verification.
 *
 * requires:   sock_seqpacket >= 0 && out != NULL.
 * ensures:    returns 0 and populates *out with valid FD_CLOEXEC non-dir/non-O_PATH FD,
 *             or closes any received FDs and returns negative errno.
 * terminates: always (bounded by ancillary cmsg count).
 * effects:    receives SCM_RIGHTS FD from sock_seqpacket and writes *out.
 */
int kira_portal_recv_fd(int sock_seqpacket, kira_portal_grant_t *out);

/*
 * Atomically create and commit a file in dirfd using O_TMPFILE, full write,
 * fsync, and linkat(AT_EMPTY_PATH) (with safe fallback if O_TMPFILE is not
 * supported by the underlying filesystem).
 *
 * requires:   (dirfd >= 0 || dirfd == AT_FDCWD), valid single-component dest_name, (len == 0 || data != NULL).
 * ensures:    returns 0 iff data[0..len) was durably committed at dest_name without overwriting; else negative errno.
 * terminates: always (bounded by len and <= 64 fallback attempts).
 * effects:    creates, writes, fsyncs, and links file beneath dirfd.
 */
int kira_portal_commit_tmpfile(int dirfd, const char *dest_name,
                               const void *data, size_t len);

/*
 * Register a sandbox security context by atomically sending the request payload
 * alongside two file descriptors (listen_fd and close_fd) over an AF_UNIX
 * socket via SCM_RIGHTS + MSG_NOSIGNAL.
 *
 * requires:   sockfd >= 0, listen_fd >= 0, close_fd >= 0, req != NULL with valid string fields.
 * ensures:    returns 0 iff validated payload and 2 FDs were sent via SCM_RIGHTS; else negative errno.
 * terminates: always (O(1) syscall).
 * effects:    transmits SCM_RIGHTS message on sockfd.
 */
int kira_portal_register_secctx(int sockfd, int listen_fd, int close_fd,
                                const kira_portal_secctx_req_t *req);

/*
 * Receive a sandbox security context registration payload and its two
 * associated file descriptors (listen_fd, close_fd) via recvmsg() with
 * MSG_CMSG_CLOEXEC. Validates magic, version, string fields, and that exactly
 * 2 FDs were received; closes any partial FDs and returns -EBADMSG on mismatch.
 *
 * requires:   sockfd >= 0, out_req != NULL, out_listen_fd != NULL, out_close_fd != NULL.
 * ensures:    returns 0 and populates outputs on valid 2-FD message; else closes FDs and returns negative errno.
 * terminates: always (bounded by ancillary cmsg count).
 * effects:    receives FDs from sockfd and writes *out_req, *out_listen_fd, *out_close_fd.
 */
int kira_portal_recv_secctx(int sockfd, kira_portal_secctx_req_t *out_req,
                            int *out_listen_fd, int *out_close_fd);

/*
 * End-to-end live selftest verifying symlink rejection, directory FD
 * rejection (S_ISDIR), path traversal rejection, secctx validation/roundtrip,
 * SCM_RIGHTS grant/recv roundtrip, and O_TMPFILE atomic commit + readback.
 *
 * requires:   true.
 * ensures:    returns 0 iff all portal FD confinement, SCM_RIGHTS, and journal checks pass.
 * terminates: always (fixed finite sequence).
 * effects:    creates and cleans up temporary directory, files, and socketpairs.
 */
int kira_portal_run_selftest(void);

/*
 * Android Scoped URI-FD Media Picker Broker
 */
#define KIRA_PICKER_MAX_LEASES 16U

typedef enum {
    KIRA_MEDIA_UNKNOWN = 0,
    KIRA_MEDIA_JPEG,
    KIRA_MEDIA_PNG,
    KIRA_MEDIA_WEBP,
    KIRA_MEDIA_ISOBMFF
} kira_media_kind_t;

typedef struct {
    uint8_t  token[16];
    uint64_t expires_ns;
    int      ro_fd;
    uint32_t peer_uid;
    uint8_t  media_kind;
    uint8_t  single_shot;
    uint8_t  in_use;
    uint8_t  pad[29];
} kira_picker_lease_t;

_Static_assert(sizeof(kira_picker_lease_t) == 64U, "kira_picker_lease_t == 64B");

typedef struct {
    kira_huge_buf_t arena;
    size_t          capacity;
    size_t          active_count;
    uint32_t        magic;
    uint32_t        reserved;
} kira_portal_broker_t;

_Static_assert(sizeof(kira_portal_broker_t) <= 128U,
               "kira_portal_broker_t stack budget <= 128B");

/*
 * requires:   true.
 * ensures:    closes all active default-picker lease FDs, frees arena, and resets FS anomaly counters.
 * terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 * effects:    closes FDs, unmaps/frees default picker arena and audit journal, resets global state.
 */
void kira_picker_reset_all(void);

/*
 * requires:   root_dirfd >= 0, rel_path != NULL, ttl_sec in [1, 120], uri_out != NULL.
 * ensures:    opens regular media file beneath root_dirfd, enforces 0-float INT8 FS anomaly gate,
 *             and stores lease bound to peer_uid; returns 0 or negative errno.
 * terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 * effects:    opens media FD, mutates default picker arena, writes uri_out and optional *kind_out.
 */
int  kira_picker_mint_uri(int root_dirfd, const char *rel_path, uint32_t peer_uid,
                          uint32_t ttl_sec, uint8_t single_shot, char uri_out[64],
                          kira_media_kind_t *kind_out);

/*
 * requires:   sock_seqpacket >= 0, uri != NULL.
 * ensures:    constant-time matches URI token, verifies SO_PEERCRED uid, grants O_RDONLY FD via SCM_RIGHTS.
 * terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 * effects:    grants FD on sock_seqpacket and may close/clear single-shot lease.
 */
int  kira_picker_redeem_fd(int sock_seqpacket, const char *uri);

/*
 * requires:   true.
 * ensures:    closes and clears all default-picker leases with now_ns >= expires_ns.
 * terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 * effects:    closes expired lease FDs and zeroes expired slots.
 */
void kira_picker_sweep_expired(uint64_t now_ns);

/*
 * requires:   true.
 * ensures:    returns 0 iff all scoped URI-FD broker and 2 MiB MADV_HUGEPAGE arena checks pass.
 * terminates: always (fixed finite sequence).
 * effects:    creates/cleans temporary files and socketpair; resets default picker state.
 */
int  kira_picker_w30_selftest(void);

/*
 * Hugepage-backed FD-broker lease table for large container sessions.
 * Allocates >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc (no 4 MiB cap).
 */

/*
 * requires:   broker != NULL.
 * ensures:    allocates >= 2 MiB MADV_HUGEPAGE lease arena (uncapped) and initializes *broker;
 *             returns 0 or negative errno.
 * terminates: always (O(1) mmap/madvise).
 * effects:    allocates hugepage arena and writes *broker; resets FS anomaly counters.
 */
int  kira_portal_broker_init(kira_portal_broker_t *broker, size_t min_leases);

/*
 * requires:   broker may be NULL or initialized kira_portal_broker_t.
 * ensures:    closes all active lease FDs, frees hugepage arena, and zeroes *broker.
 * terminates: always (O(broker->capacity)).
 * effects:    closes open FDs, unmaps/frees broker->arena, zeroes *broker.
 */
void kira_portal_broker_destroy(kira_portal_broker_t *broker);

/*
 * requires:   broker may be NULL or initialized kira_portal_broker_t.
 * ensures:    closes and clears all active leases in broker with now_ns >= expires_ns.
 * terminates: always (O(broker->capacity)).
 * effects:    closes expired lease FDs and updates broker->active_count.
 */
void kira_portal_broker_sweep(kira_portal_broker_t *broker, uint64_t now_ns);

/*
 * requires:   broker initialized, root_dirfd >= 0, rel_path != NULL, ttl_sec in [1, 120], uri_out != NULL.
 * ensures:    enforces 0-float INT8 FS anomaly gate (< 64), mints scoped URI in hugepage arena;
 *             returns 0 or negative errno.
 * terminates: always (O(broker->capacity)).
 * effects:    opens media FD, mutates broker lease table, writes uri_out and optional *kind_out.
 */
int  kira_portal_broker_mint_uri(kira_portal_broker_t *broker, int root_dirfd,
                                 const char *rel_path, uint32_t peer_uid,
                                 uint32_t ttl_sec, uint8_t single_shot,
                                 char uri_out[64], kira_media_kind_t *kind_out);

/*
 * requires:   broker initialized, sock_seqpacket >= 0, uri != NULL.
 * ensures:    validates URI and SO_PEERCRED uid, grants O_RDONLY FD via SCM_RIGHTS; returns 0 or negative errno.
 * terminates: always (O(broker->capacity)).
 * effects:    grants FD on sock_seqpacket and may revoke single-shot lease.
 */
int  kira_portal_broker_redeem_fd(kira_portal_broker_t *broker, int sock_seqpacket,
                                  const char *uri);

/*
 * Hugepage-backed FS journal with 64-byte CRC32C-chained USN proof events.
 */
typedef struct {
    kira_huge_buf_t node_arena;
    kira_huge_buf_t usn_arena;
    size_t          node_cap;
    size_t          node_used;
    size_t          usn_cap;
    size_t          usn_head;
    uint64_t        next_lsn;
    uint32_t        page_order_bytes;
    uint32_t        magic;
} kira_l3_fs_journal_t;

_Static_assert(sizeof(kira_l3_fs_journal_t) <= 128U,
               "kira_l3_fs_journal_t stack budget <= 128B");

/*
 * requires:   j != NULL.
 * ensures:    allocates >= 2 MiB MADV_HUGEPAGE node_arena and usn_arena (uncapped);
 *             returns 0 or -EINVAL/-EOVERFLOW/-ENOMEM.
 * terminates: always (O(1) mmap/madvise).
 * effects:    allocates HugePage arenas and writes *j.
 */
int  kira_l3_fs_journal_init(kira_l3_fs_journal_t *j, size_t min_nodes);

/*
 * requires:   j may be NULL or initialized kira_l3_fs_journal_t.
 * ensures:    frees HugePage node_arena and usn_arena and zeroes *j.
 * terminates: always (O(1)).
 * effects:    unmaps/frees arenas and clears *j.
 */
void kira_l3_fs_journal_destroy(kira_l3_fs_journal_t *j);

/*
 * requires:   j != NULL && j initialized && j->usn_arena.ptr != NULL.
 * ensures:    appends 64-byte CRC32C-chained USN proof event into usn_arena ring;
 *             returns 0 or -EINVAL/-EOVERFLOW.
 * terminates: always (O(1)).
 * effects:    mutates j->usn_arena, j->usn_head, and j->next_lsn.
 */
int  kira_l3_usn_append(kira_l3_fs_journal_t *j, uint64_t file_id,
                        uint32_t reason_flags, uint32_t uid,
                        uint64_t timestamp_ns);

/*
 * requires:   j != NULL.
 * ensures:    replays retained USN events in j->usn_arena, verifying monotonic LSNs,
 *             previous-event CRC32C chaining, and per-event CRC32C integrity; writes
 *             last verified LSN (0ULL when empty or on error) to *out_verified_lsn
 *             if non-NULL, returning 0 or -EINVAL/-EPROTO/-EBADMSG.
 * terminates: always (bounded by min(j->usn_head, j->usn_cap)).
 * effects:    reads j->usn_arena and writes *out_verified_lsn if non-NULL.
 */
int  kira_l3_fs_journal_replay_verify(const kira_l3_fs_journal_t *j,
                                      uint64_t *out_verified_lsn);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PORTAL_FD_H */
