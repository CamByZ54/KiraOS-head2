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

typedef struct {
    uint32_t magic;
    uint32_t version;
    char     app_id[64];
    char     sandbox_engine[32];
    char     instance_id[64];
    uint8_t  allow_screencopy;
    uint8_t  pad[3];
} kira_portal_secctx_req_t;

/*
 * Open a regular file strictly beneath dirfd without following symlinks or
 * allowing path traversal. Rejects NULL, empty, absolute paths, ".."
 * components, directories (returns -EISDIR), and non-regular files.
 * Returns a non-negative file descriptor on success, or negative errno on error.
 */
int kira_portal_open_beneath(int dirfd, const char *rel_path, int write_mode);

/*
 * Grant an open file descriptor over an AF_UNIX SOCK_SEQPACKET socket using
 * SCM_RIGHTS ancillary data along with grant TTL metadata.
 * Returns 0 on success, or negative errno on error.
 */
int kira_portal_grant_fd(int sock_seqpacket, int fd_to_send, uint32_t ttl_sec);

/*
 * Receive a granted file descriptor over an AF_UNIX SOCK_SEQPACKET socket
 * using MSG_CMSG_CLOEXEC and SO_PEERCRED verification.
 * Returns 0 on success, or negative errno on error.
 */
int kira_portal_recv_fd(int sock_seqpacket, kira_portal_grant_t *out);

/*
 * Atomically create and commit a file in dirfd using O_TMPFILE, full write,
 * fsync, and linkat(AT_EMPTY_PATH) (with safe fallback if O_TMPFILE is not
 * supported by the underlying filesystem).
 * Returns 0 on success, or negative errno on error.
 */
int kira_portal_commit_tmpfile(int dirfd, const char *dest_name,
                               const void *data, size_t len);

/*
 * Register a sandbox security context by atomically sending the request payload
 * alongside two file descriptors (listen_fd and close_fd) over an AF_UNIX
 * socket via SCM_RIGHTS + MSG_NOSIGNAL.
 * Returns 0 on success, or negative errno on error.
 */
int kira_portal_register_secctx(int sockfd, int listen_fd, int close_fd,
                                const kira_portal_secctx_req_t *req);

/*
 * Receive a sandbox security context registration payload and its two
 * associated file descriptors (listen_fd, close_fd) via recvmsg() with
 * MSG_CMSG_CLOEXEC. Validates magic, version, string fields, and that exactly
 * 2 FDs were received; closes any partial FDs and returns -EBADMSG on mismatch.
 * Returns 0 on success, or negative errno on error.
 */
int kira_portal_recv_secctx(int sockfd, kira_portal_secctx_req_t *out_req,
                            int *out_listen_fd, int *out_close_fd);

/*
 * End-to-end live selftest verifying symlink rejection, directory FD
 * rejection (S_ISDIR), path traversal rejection, secctx validation/roundtrip,
 * SCM_RIGHTS grant/recv roundtrip, and O_TMPFILE atomic commit + readback.
 * Returns 0 on success, or negative error code on failure.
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

void kira_picker_reset_all(void);
int  kira_picker_mint_uri(int root_dirfd, const char *rel_path, uint32_t peer_uid,
                          uint32_t ttl_sec, uint8_t single_shot, char uri_out[64],
                          kira_media_kind_t *kind_out);
int  kira_picker_redeem_fd(int sock_seqpacket, const char *uri);
void kira_picker_sweep_expired(uint64_t now_ns);
int  kira_picker_w30_selftest(void);

/*
 * Hugepage-backed FD-broker lease table for large container sessions.
 * Allocates >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc (no 4 MiB cap).
 */
int  kira_portal_broker_init(kira_portal_broker_t *broker, size_t min_leases);
void kira_portal_broker_destroy(kira_portal_broker_t *broker);
void kira_portal_broker_sweep(kira_portal_broker_t *broker, uint64_t now_ns);
int  kira_portal_broker_mint_uri(kira_portal_broker_t *broker, int root_dirfd,
                                 const char *rel_path, uint32_t peer_uid,
                                 uint32_t ttl_sec, uint8_t single_shot,
                                 char uri_out[64], kira_media_kind_t *kind_out);
int  kira_portal_broker_redeem_fd(kira_portal_broker_t *broker, int sock_seqpacket,
                                  const char *uri);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PORTAL_FD_H */
