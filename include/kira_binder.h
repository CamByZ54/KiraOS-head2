#ifndef KIRA_BINDER_H
#define KIRA_BINDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.3.0 Android Binder IPC Parcel Binary Codec &
 * Service-Manager Transaction Router (Waydroid/.apk support)
 *
 * Pure C11, self-contained (standard C11 library only, no external deps).
 * All public symbols are prefixed with kira_binder_ / KIRA_BINDER_ to avoid
 * collisions with other KiraOS subsystems.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Wire alignment & capacity limits */
#define KIRA_BINDER_ALIGN4(n)              (((size_t)(n) + 3U) & ~(size_t)3U)
#define KIRA_BINDER_TXN_MAGIC              0x4B425458U /* "KBTX" */
#define KIRA_BINDER_TXN_HEADER_SIZE        28U
#define KIRA_BINDER_SM_HANDLE              0U
#define KIRA_BINDER_SM_MAX_SERVICES        64U
#define KIRA_BINDER_SERVICE_NAME_MAX       128U
#define KIRA_BINDER_MAX_STRING16_UNITS     (1U << 20) /* 1M UTF-16 code units */
#define KIRA_BINDER_MAX_BYTES_LEN          (16U << 20) /* 16 MiB */

/* Binder transaction flags (matching Android uapi/linux/android/binder.h) */
#define KIRA_BINDER_TF_ONE_WAY             0x00000001U
#define KIRA_BINDER_TF_ROOT_OBJECT         0x00000004U
#define KIRA_BINDER_TF_STATUS_CODE         0x00000008U
#define KIRA_BINDER_TF_ACCEPT_FDS          0x00000010U
#define KIRA_BINDER_TF_CLEAR_BUF           0x00000020U

/* Standard Binder & Service Manager transaction codes */
#define KIRA_BINDER_FIRST_CALL_TRANSACTION 0x00000001U
#define KIRA_BINDER_LAST_CALL_TRANSACTION  0x00FFFFFFU
#define KIRA_BINDER_PING_TRANSACTION       0x5F504E47U /* '_PNG' */
#define KIRA_BINDER_INTERFACE_TRANSACTION  0x5F4E5446U /* '_NTF' */

#define KIRA_BINDER_SM_GET_SERVICE_TXN     1U
#define KIRA_BINDER_SM_CHECK_SERVICE_TXN   2U
#define KIRA_BINDER_SM_ADD_SERVICE_TXN     3U
#define KIRA_BINDER_SM_LIST_SERVICES_TXN   4U

#define KIRA_BINDER_SM_INTERFACE_NAME      "android.os.IServiceManager"

typedef enum {
    KIRA_BINDER_OK            =  0,
    KIRA_BINDER_ERR_INVAL     = -1,
    KIRA_BINDER_ERR_BOUNDS    = -2,
    KIRA_BINDER_ERR_OVERFLOW  = -3,
    KIRA_BINDER_ERR_MALFORMED = -4,
    KIRA_BINDER_ERR_NOT_FOUND = -5,
    KIRA_BINDER_ERR_FULL      = -6,
    KIRA_BINDER_ERR_NULL      = -7,
    KIRA_BINDER_ERR_NO_HANDLER = -8,
    KIRA_BINDER_ERR_CONFLICT  = -9
} kira_binder_status_t;

/* --------------------------------------------------------------------------
 * 4-byte aligned little-endian Android Parcel
 * -------------------------------------------------------------------------- */
typedef struct {
    uint8_t *data;
    size_t   cap;
    size_t   size;
    size_t   pos;
    bool     read_only;
} kira_binder_parcel_t;

void   kira_binder_parcel_init(kira_binder_parcel_t *p, uint8_t *buf, size_t cap);
void   kira_binder_parcel_init_ro(kira_binder_parcel_t *p, const uint8_t *buf, size_t size);
void   kira_binder_parcel_reset(kira_binder_parcel_t *p);
void   kira_binder_parcel_rewind(kira_binder_parcel_t *p);
size_t kira_binder_parcel_size(const kira_binder_parcel_t *p);
size_t kira_binder_parcel_pos(const kira_binder_parcel_t *p);
size_t kira_binder_parcel_remaining(const kira_binder_parcel_t *p);

/* Parcel writers (all 4-byte aligned little-endian) */
kira_binder_status_t kira_binder_parcel_write_i32(kira_binder_parcel_t *p, int32_t value);
kira_binder_status_t kira_binder_parcel_write_i64(kira_binder_parcel_t *p, int64_t value);
kira_binder_status_t kira_binder_parcel_write_f32(kira_binder_parcel_t *p, float value);
kira_binder_status_t kira_binder_parcel_write_string16(kira_binder_parcel_t *p,
                                                       const char *utf8);
kira_binder_status_t kira_binder_parcel_write_bytes(kira_binder_parcel_t *p,
                                                    const void *data, size_t len);
kira_binder_status_t kira_binder_parcel_write_interface_token(kira_binder_parcel_t *p,
                                                              const char *descriptor);

/* Parcel readers (strict bounds checks; position unchanged on error) */
kira_binder_status_t kira_binder_parcel_read_i32(kira_binder_parcel_t *p, int32_t *out);
kira_binder_status_t kira_binder_parcel_read_i64(kira_binder_parcel_t *p, int64_t *out);
kira_binder_status_t kira_binder_parcel_read_f32(kira_binder_parcel_t *p, float *out);
kira_binder_status_t kira_binder_parcel_read_string16(kira_binder_parcel_t *p,
                                                      char *out_utf8, size_t out_cap,
                                                      size_t *out_utf8_len);
kira_binder_status_t kira_binder_parcel_read_bytes(kira_binder_parcel_t *p,
                                                   void *out_buf, size_t out_cap,
                                                   size_t *out_len);
kira_binder_status_t kira_binder_parcel_read_interface_token(kira_binder_parcel_t *p,
                                                             char *out_descriptor,
                                                             size_t out_cap,
                                                             size_t *out_len);

/* --------------------------------------------------------------------------
 * Binder Transaction Framing
 * -------------------------------------------------------------------------- */
typedef struct {
    uint32_t             target_handle;
    uint32_t             code;
    uint32_t             flags;      /* KIRA_BINDER_TF_* bitmask */
    uint32_t             sender_uid;
    int32_t              sender_pid;
    kira_binder_parcel_t payload;
} kira_binder_txn_t;

void kira_binder_txn_init(kira_binder_txn_t *txn, uint32_t target_handle,
                          uint32_t code, uint32_t flags,
                          uint32_t sender_uid, int32_t sender_pid,
                          uint8_t *payload_buf, size_t payload_cap);

kira_binder_status_t kira_binder_txn_encode(const kira_binder_txn_t *txn,
                                            uint8_t *out_frame, size_t out_cap,
                                            size_t *out_frame_len);

kira_binder_status_t kira_binder_txn_decode(const uint8_t *frame, size_t frame_len,
                                            kira_binder_txn_t *out_txn);

/* --------------------------------------------------------------------------
 * Lightweight In-Memory Service Manager & Transaction Router
 * -------------------------------------------------------------------------- */
typedef kira_binder_status_t (*kira_binder_txn_handler_fn)(
    const kira_binder_txn_t *txn,
    kira_binder_parcel_t *reply,
    void *user_ctx);

typedef struct {
    bool                       in_use;
    char                       name[KIRA_BINDER_SERVICE_NAME_MAX];
    uint32_t                   handle;
    kira_binder_txn_handler_fn handler;
    void                      *user_ctx;
} kira_binder_service_entry_t;

typedef struct {
    kira_binder_service_entry_t entries[KIRA_BINDER_SM_MAX_SERVICES];
    size_t                      count;
} kira_binder_sm_t;

void                 kira_binder_sm_init(kira_binder_sm_t *sm);
kira_binder_status_t kira_binder_sm_add(kira_binder_sm_t *sm,
                                        const char *name, uint32_t handle);
kira_binder_status_t kira_binder_sm_get(const kira_binder_sm_t *sm,
                                        const char *name, uint32_t *out_handle);
size_t               kira_binder_sm_list(const kira_binder_sm_t *sm,
                                         const char **out_names, size_t max_names);
kira_binder_status_t kira_binder_sm_remove(kira_binder_sm_t *sm, const char *name);
kira_binder_status_t kira_binder_sm_bind_handler(kira_binder_sm_t *sm,
                                                 uint32_t handle,
                                                 kira_binder_txn_handler_fn handler,
                                                 void *user_ctx);
kira_binder_status_t kira_binder_sm_route(kira_binder_sm_t *sm,
                                          const kira_binder_txn_t *txn,
                                          kira_binder_parcel_t *reply);

const char *kira_binder_status_str(kira_binder_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BINDER_H */
