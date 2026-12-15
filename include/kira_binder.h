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

/*
 * Initialize writable parcel over caller-owned buffer.
 * requires:   p != NULL (no-op if NULL); buf != NULL when cap > 0.
 * ensures:    sets p->size = 0, p->pos = 0, p->read_only = false.
 * terminates: O(1).
 * effects:    writes *p.
 */
void   kira_binder_parcel_init(kira_binder_parcel_t *p, uint8_t *buf, size_t cap);

/*
 * Initialize read-only parcel view over caller-owned buffer.
 * requires:   p != NULL (no-op if NULL); buf != NULL when size > 0.
 * ensures:    sets p->size = size, p->pos = 0, p->read_only = true.
 * terminates: O(1).
 * effects:    writes *p.
 */
void   kira_binder_parcel_init_ro(kira_binder_parcel_t *p, const uint8_t *buf, size_t size);

/*
 * Reset writable parcel size and cursor to 0.
 * requires:   p != NULL && !p->read_only (no-op otherwise).
 * ensures:    p->size == 0 and p->pos == 0.
 * terminates: O(1).
 * effects:    mutates *p.
 */
void   kira_binder_parcel_reset(kira_binder_parcel_t *p);

/*
 * Rewind parcel read/write cursor to 0.
 * requires:   p != NULL (no-op if NULL).
 * ensures:    p->pos == 0.
 * terminates: O(1).
 * effects:    mutates p->pos.
 */
void   kira_binder_parcel_rewind(kira_binder_parcel_t *p);

/*
 * Return current parcel payload size in bytes.
 * requires:   none (NULL returns 0).
 * ensures:    returns p->size or 0.
 * terminates: O(1).
 * effects:    none (pure).
 */
size_t kira_binder_parcel_size(const kira_binder_parcel_t *p);

/*
 * Return current parcel cursor offset in bytes.
 * requires:   none (NULL returns 0).
 * ensures:    returns p->pos or 0.
 * terminates: O(1).
 * effects:    none (pure).
 */
size_t kira_binder_parcel_pos(const kira_binder_parcel_t *p);

/*
 * Return remaining readable bytes in parcel.
 * requires:   none (NULL or pos > size returns 0).
 * ensures:    returns p->size - p->pos or 0.
 * terminates: O(1).
 * effects:    none (pure).
 */
size_t kira_binder_parcel_remaining(const kira_binder_parcel_t *p);

/* Parcel writers (all 4-byte aligned little-endian) */

/*
 * Write 32-bit signed integer in little-endian order.
 * requires:   p != NULL, p->data != NULL, !p->read_only, capacity for 4 bytes.
 * ensures:    writes 4 bytes and advances pos/size on KIRA_BINDER_OK.
 * terminates: O(1).
 * effects:    writes p->data and updates p->pos/p->size.
 */
kira_binder_status_t kira_binder_parcel_write_i32(kira_binder_parcel_t *p, int32_t value);

/*
 * Write 64-bit signed integer in little-endian order.
 * requires:   p != NULL, p->data != NULL, !p->read_only, capacity for 8 bytes.
 * ensures:    writes 8 bytes and advances pos/size on KIRA_BINDER_OK.
 * terminates: O(1).
 * effects:    writes p->data and updates p->pos/p->size.
 */
kira_binder_status_t kira_binder_parcel_write_i64(kira_binder_parcel_t *p, int64_t value);

/*
 * Write 32-bit IEEE 754 float in little-endian order.
 * requires:   p != NULL, p->data != NULL, !p->read_only, capacity for 4 bytes.
 * ensures:    writes 4 bytes and advances pos/size on KIRA_BINDER_OK.
 * terminates: O(1).
 * effects:    writes p->data and updates p->pos/p->size.
 */
kira_binder_status_t kira_binder_parcel_write_f32(kira_binder_parcel_t *p, float value);

/*
 * Write UTF-8 string as 4-byte aligned Android UTF-16LE string16.
 * requires:   p != NULL, p->data != NULL, !p->read_only; utf8 valid UTF-8 or NULL.
 * ensures:    validates UTF-8, enforces KIRA_BINDER_MAX_STRING16_UNITS, writes NUL + pad.
 * terminates: O(strlen(utf8)).
 * effects:    writes p->data and updates p->pos/p->size.
 */
kira_binder_status_t kira_binder_parcel_write_string16(kira_binder_parcel_t *p,
                                                       const char *utf8);

/*
 * Write 4-byte aligned length-prefixed byte array.
 * requires:   p != NULL, p->data != NULL, !p->read_only, (data != NULL || len == 0),
 *             len <= KIRA_BINDER_MAX_BYTES_LEN.
 * ensures:    writes length prefix, payload bytes, and zero padding on KIRA_BINDER_OK.
 * terminates: O(len).
 * effects:    writes p->data and updates p->pos/p->size.
 */
kira_binder_status_t kira_binder_parcel_write_bytes(kira_binder_parcel_t *p,
                                                    const void *data, size_t len);

/*
 * Write Android Binder interface token (strict-mode int32 + string16 descriptor).
 * requires:   p != NULL, descriptor != NULL.
 * ensures:    atomically writes strict policy + descriptor; rolls back pos/size on error.
 * terminates: O(strlen(descriptor)).
 * effects:    writes p->data and updates p->pos/p->size on KIRA_BINDER_OK.
 */
kira_binder_status_t kira_binder_parcel_write_interface_token(kira_binder_parcel_t *p,
                                                              const char *descriptor);

/* Parcel readers (strict bounds checks; position unchanged on error) */

/*
 * Read 32-bit little-endian signed integer.
 * requires:   p != NULL, p->data != NULL, out != NULL, remaining >= 4.
 * ensures:    writes *out and advances p->pos by 4 on KIRA_BINDER_OK; leaves pos unchanged on error.
 * terminates: O(1).
 * effects:    writes *out and updates p->pos.
 */
kira_binder_status_t kira_binder_parcel_read_i32(kira_binder_parcel_t *p, int32_t *out);

/*
 * Read 64-bit little-endian signed integer.
 * requires:   p != NULL, p->data != NULL, out != NULL, remaining >= 8.
 * ensures:    writes *out and advances p->pos by 8 on KIRA_BINDER_OK.
 * terminates: O(1).
 * effects:    writes *out and updates p->pos.
 */
kira_binder_status_t kira_binder_parcel_read_i64(kira_binder_parcel_t *p, int64_t *out);

/*
 * Read 32-bit little-endian IEEE 754 float.
 * requires:   p != NULL, p->data != NULL, out != NULL, remaining >= 4.
 * ensures:    writes *out and advances p->pos by 4 on KIRA_BINDER_OK.
 * terminates: O(1).
 * effects:    writes *out and updates p->pos.
 */
kira_binder_status_t kira_binder_parcel_read_f32(kira_binder_parcel_t *p, float *out);

/*
 * Read Android UTF-16LE string16 into NUL-terminated UTF-8 buffer.
 * requires:   p != NULL, p->data != NULL, out_utf8 != NULL, out_cap > 0.
 * ensures:    rejects embedded NULs, invalid surrogates, and out_cap overflow;
 *             returns KIRA_BINDER_ERR_NULL on -1 length; leaves pos unchanged on error.
 * terminates: O(u16_units).
 * effects:    writes out_utf8, *out_utf8_len (if non-NULL), and advances p->pos.
 */
kira_binder_status_t kira_binder_parcel_read_string16(kira_binder_parcel_t *p,
                                                      char *out_utf8, size_t out_cap,
                                                      size_t *out_utf8_len);

/*
 * Read 4-byte aligned length-prefixed byte array.
 * requires:   p != NULL, p->data != NULL, out_len != NULL, (out_buf != NULL || out_cap == 0).
 * ensures:    validates bounds and KIRA_BINDER_MAX_BYTES_LEN; leaves pos unchanged on error.
 * terminates: O(len).
 * effects:    writes out_buf, *out_len, and advances p->pos.
 */
kira_binder_status_t kira_binder_parcel_read_bytes(kira_binder_parcel_t *p,
                                                   void *out_buf, size_t out_cap,
                                                   size_t *out_len);

/*
 * Read Android Binder interface token (strict-mode int32 + string16 descriptor).
 * requires:   p != NULL, out_descriptor != NULL, out_cap > 0.
 * ensures:    reads policy + descriptor; rolls back p->pos on error.
 * terminates: O(u16_units).
 * effects:    writes out_descriptor, *out_len (if non-NULL), and updates p->pos.
 */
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

/*
 * Initialize a Binder transaction descriptor and its writable payload parcel.
 * requires:   txn != NULL (no-op if NULL); payload_buf != NULL when payload_cap > 0.
 * ensures:    populates transaction metadata and initializes txn->payload.
 * terminates: O(1).
 * effects:    writes *txn.
 */
void kira_binder_txn_init(kira_binder_txn_t *txn, uint32_t target_handle,
                          uint32_t code, uint32_t flags,
                          uint32_t sender_uid, int32_t sender_pid,
                          uint8_t *payload_buf, size_t payload_cap);

/*
 * Encode a Binder transaction into a 28-byte KBTX header + aligned payload frame.
 * requires:   txn != NULL, out_frame != NULL, out_frame_len != NULL,
 *             txn->payload.size <= txn->payload.cap <= KIRA_BINDER_MAX_BYTES_LEN.
 * ensures:    writes KBTX frame and sets *out_frame_len on KIRA_BINDER_OK.
 * terminates: O(txn->payload.size).
 * effects:    writes out_frame and *out_frame_len.
 */
kira_binder_status_t kira_binder_txn_encode(const kira_binder_txn_t *txn,
                                            uint8_t *out_frame, size_t out_cap,
                                            size_t *out_frame_len);

/*
 * Decode and validate a KBTX Binder transaction frame (zero-copy read-only payload).
 * requires:   frame != NULL, out_txn != NULL, frame_len >= KIRA_BINDER_TXN_HEADER_SIZE.
 * ensures:    verifies KBTX magic, 4-byte alignment, and payload bounds without wrap.
 * terminates: O(1).
 * effects:    writes *out_txn on KIRA_BINDER_OK.
 */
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

/*
 * Initialize an in-memory Binder Service Manager registry.
 * requires:   sm != NULL (no-op if NULL).
 * ensures:    zeros *sm.
 * terminates: O(1).
 * effects:    writes *sm.
 */
void                 kira_binder_sm_init(kira_binder_sm_t *sm);

/*
 * Register or update a service name -> handle mapping.
 * requires:   sm != NULL, name != NULL && name[0] != '\0', handle != 0,
 *             strlen(name) < KIRA_BINDER_SERVICE_NAME_MAX.
 * ensures:    rejects handle conflicts and full tables; preserves unique handles.
 * terminates: O(KIRA_BINDER_SM_MAX_SERVICES).
 * effects:    mutates *sm.
 */
kira_binder_status_t kira_binder_sm_add(kira_binder_sm_t *sm,
                                        const char *name, uint32_t handle);

/*
 * Lookup a registered service handle by name.
 * requires:   sm != NULL, name != NULL, out_handle != NULL.
 * ensures:    sets *out_handle and returns KIRA_BINDER_OK if found.
 * terminates: O(KIRA_BINDER_SM_MAX_SERVICES).
 * effects:    writes *out_handle on KIRA_BINDER_OK.
 */
kira_binder_status_t kira_binder_sm_get(const kira_binder_sm_t *sm,
                                        const char *name, uint32_t *out_handle);

/*
 * List registered service names (or return total count when out_names == NULL).
 * requires:   sm != NULL.
 * ensures:    writes up to max_names pointers into out_names and returns count written.
 * terminates: O(KIRA_BINDER_SM_MAX_SERVICES).
 * effects:    writes out_names[0..written).
 */
size_t               kira_binder_sm_list(const kira_binder_sm_t *sm,
                                         const char **out_names, size_t max_names);

/*
 * Remove a registered service by name.
 * requires:   sm != NULL, name != NULL.
 * ensures:    zeros matching entry and decrements sm->count if > 0.
 * terminates: O(KIRA_BINDER_SM_MAX_SERVICES).
 * effects:    mutates *sm.
 */
kira_binder_status_t kira_binder_sm_remove(kira_binder_sm_t *sm, const char *name);

/*
 * Bind (or unbind with NULL) a transaction handler for a registered handle.
 * requires:   sm != NULL, handle != KIRA_BINDER_SM_HANDLE.
 * ensures:    updates entry->handler and entry->user_ctx if handle exists.
 * terminates: O(KIRA_BINDER_SM_MAX_SERVICES).
 * effects:    mutates matching entry in *sm.
 */
kira_binder_status_t kira_binder_sm_bind_handler(kira_binder_sm_t *sm,
                                                 uint32_t handle,
                                                 kira_binder_txn_handler_fn handler,
                                                 void *user_ctx);

/*
 * Route a Binder transaction to Service Manager (handle 0) or bound service handler.
 * requires:   sm != NULL, txn != NULL.
 * ensures:    handles built-in SM transactions or dispatches to bound handler
 *             (passing NULL reply for KIRA_BINDER_TF_ONE_WAY).
 * terminates: O(KIRA_BINDER_SM_MAX_SERVICES) + handler execution.
 * effects:    may mutate *sm (ADD_SERVICE) and *reply.
 */
kira_binder_status_t kira_binder_sm_route(kira_binder_sm_t *sm,
                                          const kira_binder_txn_t *txn,
                                          kira_binder_parcel_t *reply);

/*
 * Return static human-readable string for kira_binder_status_t.
 * requires:   none.
 * ensures:    returns non-NULL static string literal.
 * terminates: O(1).
 * effects:    none (pure).
 */
const char *kira_binder_status_str(kira_binder_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BINDER_H */
