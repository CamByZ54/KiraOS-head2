#ifndef KIRA_CLIP_H
#define KIRA_CLIP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_CLIP_INVALID_ID       0U
#define KIRA_CLIP_MAX_HISTORY      16U
#define KIRA_CLIP_MAX_DATA         4096U
#define KIRA_CLIP_DEFAULT_TTL_SEC  60U

typedef enum {
    KIRA_CLIP_MIME_ANY          = 0, /* Wildcard for paste queries only */
    KIRA_CLIP_MIME_TEXT_PLAIN   = 1, /* "text/plain" */
    KIRA_CLIP_MIME_TEXT_URI_LIST = 2, /* "text/uri-list" */
    KIRA_CLIP_MIME_OCTET_STREAM = 3  /* "application/octet-stream" */
} kira_clip_mime_t;

typedef enum {
    KIRA_CLIP_OK                 = 0,
    KIRA_CLIP_ERR_INVALID_ARG    = -1,
    KIRA_CLIP_ERR_TOO_LARGE      = -2,
    KIRA_CLIP_ERR_EMPTY          = -3,
    KIRA_CLIP_ERR_NOT_FOUND      = -4,
    KIRA_CLIP_ERR_BUF_TOO_SMALL  = -5,
    KIRA_CLIP_ERR_MIME_MISMATCH  = -6,
    KIRA_CLIP_ERR_HISTORY_FULL   = -7
} kira_clip_status_t;

typedef struct {
    uint32_t         id;
    kira_clip_mime_t mime;
    size_t           size;
    uint8_t          data[KIRA_CLIP_MAX_DATA + 1U];
    uint64_t         timestamp_ms;
    uint32_t         copy_count;
    bool             pinned;
    bool             used;
} kira_clip_entry_t;

typedef struct {
    kira_clip_entry_t entries[KIRA_CLIP_MAX_HISTORY];
    size_t            order[KIRA_CLIP_MAX_HISTORY]; /* order[0] = newest */
    size_t            count;
    uint32_t          next_id;
    uint64_t          total_copies;
    uint64_t          dedup_hits;
    uint64_t          evictions;
} kira_clip_t;

/* Lifecycle */
void kira_clip_init(kira_clip_t *clip);

/* MIME helpers */
const char *kira_clip_mime_to_string(kira_clip_mime_t mime);
bool kira_clip_mime_from_string(const char *mime_str, kira_clip_mime_t *out_mime);

/* RAM Clipboard Hardening (RFC-W23-T2 Y8) */
int kira_clip_is_sensitive_mime(const char *mime);
void kira_clip_secure_wipe(void *buf, size_t len);
int kira_clip_ttl_expired(uint64_t stored_mono_ns,
                          uint64_t now_mono_ns,
                          uint32_t ttl_sec);

/* Copy operations (with consecutive-copy deduplication & pin-safe eviction) */
kira_clip_status_t kira_clip_copy(kira_clip_t *clip,
                                  kira_clip_mime_t mime,
                                  const void *data,
                                  size_t len,
                                  uint64_t timestamp_ms,
                                  uint32_t *out_id);

kira_clip_status_t kira_clip_copy_text(kira_clip_t *clip,
                                       const char *text,
                                       uint64_t timestamp_ms,
                                       uint32_t *out_id);

/* Safe binary & text paste operations */
kira_clip_status_t kira_clip_paste(const kira_clip_t *clip,
                                   kira_clip_mime_t expected_mime,
                                   uint8_t *out_buf,
                                   size_t buf_cap,
                                   size_t *out_len,
                                   kira_clip_mime_t *out_mime);

kira_clip_status_t kira_clip_paste_by_id(const kira_clip_t *clip,
                                         uint32_t id,
                                         kira_clip_mime_t expected_mime,
                                         uint8_t *out_buf,
                                         size_t buf_cap,
                                         size_t *out_len,
                                         kira_clip_mime_t *out_mime);

kira_clip_status_t kira_clip_paste_text(const kira_clip_t *clip,
                                        char *out_str,
                                        size_t buf_cap,
                                        size_t *out_len);

/* Pinning, promotion, deletion, and clearing */
kira_clip_status_t kira_clip_pin(kira_clip_t *clip, uint32_t id);
kira_clip_status_t kira_clip_unpin(kira_clip_t *clip, uint32_t id);
kira_clip_status_t kira_clip_is_pinned(const kira_clip_t *clip,
                                       uint32_t id,
                                       bool *out_pinned);
kira_clip_status_t kira_clip_promote(kira_clip_t *clip, uint32_t id);
kira_clip_status_t kira_clip_delete(kira_clip_t *clip, uint32_t id);
kira_clip_status_t kira_clip_clear(kira_clip_t *clip, bool keep_pinned);

/* History inspection */
size_t kira_clip_count(const kira_clip_t *clip);
size_t kira_clip_pinned_count(const kira_clip_t *clip);
const kira_clip_entry_t *kira_clip_get_current(const kira_clip_t *clip);
const kira_clip_entry_t *kira_clip_get_at(const kira_clip_t *clip, size_t index);
const kira_clip_entry_t *kira_clip_get_by_id(const kira_clip_t *clip, uint32_t id);

#endif
