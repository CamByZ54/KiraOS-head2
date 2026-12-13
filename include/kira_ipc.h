#ifndef KIRA_IPC_H
#define KIRA_IPC_H
#include <stddef.h>
#include <stdint.h>

/* Real Linux AF_UNIX stream socket IPC bus for KiraOS daemons */
int kira_ipc_listen(const char *sock_path);
int kira_ipc_request(const char *sock_path, const char *req, char *resp, size_t resp_cap);
int kira_ipc_request_timeout(const char *sock_path, const char *req, char *resp, size_t resp_cap, int timeout_ms);

/* Safe single-FD SCM_RIGHTS passing over connected AF_UNIX sockets */
int kira_ipc_send_fd(int sock_fd, int fd_to_send, const void *payload, size_t payload_len);
int kira_ipc_recv_fd(int sock_fd, int *out_fd, void *payload, size_t payload_cap, size_t *out_len);
int kira_ipc_recv_fd_exact(int sock_fd, void *buf, size_t len, int *out_fd, int timeout_ms);
int kira_ipc_request_fd(const char *sock_path, int fd_to_send, const char *req, char *resp, size_t resp_cap);

/* Quota-guarded sealed-memfd IPC (RFC-W21-T1-A) */
typedef struct {
    uint32_t uid;
    uint32_t pid;
    uint16_t max_fds;
    uint16_t cur_fds;
    size_t max_bytes;
    size_t cur_bytes;
} kira_ipc_peer_quota_t;

void kira_ipc_peer_quota_init(kira_ipc_peer_quota_t *q, uint32_t uid, uint32_t pid,
                              uint16_t max_fds, size_t max_bytes);
int kira_ipc_send_sealed_memfd(int sock_fd, const void *buf, size_t len,
                               kira_ipc_peer_quota_t *q);
int kira_ipc_recv_sealed_memfd(int sock_fd, void **out_ro_map, size_t *out_len,
                               kira_ipc_peer_quota_t *q);
void kira_ipc_unmap_sealed_memfd(void *map, size_t len, kira_ipc_peer_quota_t *q);

/* N31 KiraFastLPC — sealed memfd + eventfd shared ring IPC (RFC-W26-T1) */
#define KIRA_FASTLPC_MAGIC 0x43504C46u
#define KIRA_FASTLPC_MAX_MSG 4096u

typedef struct {
    int memfd;
    int evtfd;
    void *map;
    size_t cap;
    uint32_t head;
    uint32_t tail;
} kira_fastlpc_ring_t;

int kira_fastlpc_init(kira_fastlpc_ring_t *ring, size_t cap);
int kira_fastlpc_send(kira_fastlpc_ring_t *ring, const void *payload, size_t len);
int kira_fastlpc_recv(kira_fastlpc_ring_t *ring, void *out_buf, size_t out_cap, size_t *out_len);
void kira_fastlpc_close(kira_fastlpc_ring_t *ring);

/* Centralized KUDS frame type constants (RFC-W27-T2, K8 KiraAmbientDrop + KiraIntentGate) */
#ifndef KIRA_UDS_FRAME_DROP_CAPSULE
#define KIRA_UDS_FRAME_DROP_CAPSULE    6U
#endif
#ifndef KIRA_UDS_FRAME_INTENT_APPROVAL
#define KIRA_UDS_FRAME_INTENT_APPROVAL 7U
#endif


/* N213 AF_UNIX SOCK_SEQPACKET listener + N223 thin 8-slot send-once reply port */
#define KIRA_IPC_SENDONCE_SLOTS 8U
typedef struct { int reply_fd; uint32_t gen; uint32_t nonce; uint8_t active; } kira_ipc_sendonce_slot_t;
typedef struct { kira_ipc_sendonce_slot_t slots[KIRA_IPC_SENDONCE_SLOTS]; uint32_t next_gen; } kira_ipc_sendonce_table_t;
typedef struct { uint8_t slot; uint32_t gen; uint32_t nonce; } kira_ipc_sendonce_cap_t;

int kira_ipc_listen_seqpacket(const char *sock_path, int backlog);
int kira_ipc_sendonce_mint(kira_ipc_sendonce_table_t *tbl, int reply_fd, kira_ipc_sendonce_cap_t *out_cap);
int kira_ipc_sendonce_consume(kira_ipc_sendonce_table_t *tbl, const kira_ipc_sendonce_cap_t *cap, int *out_reply_fd);
int kira_ipc_sendonce_dead_name(kira_ipc_sendonce_table_t *tbl, const kira_ipc_sendonce_cap_t *cap);
int kira_ipc_w48_selftest(void);

#endif
