#include "kira_clip.h"

#include <string.h>

static bool is_valid_concrete_mime(kira_clip_mime_t mime) {
    return mime == KIRA_CLIP_MIME_TEXT_PLAIN ||
           mime == KIRA_CLIP_MIME_TEXT_URI_LIST ||
           mime == KIRA_CLIP_MIME_OCTET_STREAM;
}

static bool is_valid_query_mime(kira_clip_mime_t mime) {
    return mime == KIRA_CLIP_MIME_ANY || is_valid_concrete_mime(mime);
}

int kira_clip_is_sensitive_mime(const char *mime) {
    if (mime == NULL || mime[0] == '\0') {
        return 1;
    }
    if (strcmp(mime, "x-kde-passwordManagerHint") == 0 ||
        strcmp(mime, "application/x-keepass") == 0 ||
        strcmp(mime, "application/x-bitwarden") == 0 ||
        strcmp(mime, "application/x-1password") == 0) {
        return 1;
    }
    return 0;
}

void kira_clip_secure_wipe(void *buf, size_t len) {
    if (buf == NULL || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)buf;
    for (size_t i = 0U; i < len; i++) {
        p[i] = 0U;
    }
}

int kira_clip_ttl_expired(uint64_t stored_mono_ns,
                          uint64_t now_mono_ns,
                          uint32_t ttl_sec) {
    if (now_mono_ns < stored_mono_ns) {
        return 1;
    }
    uint64_t elapsed_ns = now_mono_ns - stored_mono_ns;
    uint64_t ttl_ns = (uint64_t)ttl_sec * 1000000000ULL;
    return (elapsed_ns >= ttl_ns) ? 1 : 0;
}

static void wipe_entry(kira_clip_entry_t *entry) {
    if (entry == NULL) {
        return;
    }
    kira_clip_secure_wipe(entry->data, sizeof(entry->data));
    memset(entry, 0, sizeof(*entry));
}

static bool find_order_pos_by_id(const kira_clip_t *clip,
                                 uint32_t id,
                                 size_t *out_pos) {
    if (clip == NULL || id == KIRA_CLIP_INVALID_ID) {
        return false;
    }
    for (size_t pos = 0; pos < clip->count; pos++) {
        size_t slot = clip->order[pos];
        if (slot < KIRA_CLIP_MAX_HISTORY &&
            clip->entries[slot].used &&
            clip->entries[slot].id == id) {
            if (out_pos != NULL) {
                *out_pos = pos;
            }
            return true;
        }
    }
    return false;
}

static kira_clip_status_t paste_entry(const kira_clip_entry_t *entry,
                                      kira_clip_mime_t expected_mime,
                                      uint8_t *out_buf,
                                      size_t buf_cap,
                                      size_t *out_len,
                                      kira_clip_mime_t *out_mime) {
    if (!is_valid_query_mime(expected_mime)) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    if (out_mime != NULL) {
        *out_mime = entry->mime;
    }
    if (out_len != NULL) {
        *out_len = entry->size;
    }
    if (expected_mime != KIRA_CLIP_MIME_ANY && entry->mime != expected_mime) {
        return KIRA_CLIP_ERR_MIME_MISMATCH;
    }
    if (entry->size > buf_cap) {
        return KIRA_CLIP_ERR_BUF_TOO_SMALL;
    }
    if (entry->size > 0U) {
        if (out_buf == NULL) {
            return KIRA_CLIP_ERR_BUF_TOO_SMALL;
        }
        memcpy(out_buf, entry->data, entry->size);
    }
    return KIRA_CLIP_OK;
}

void kira_clip_init(kira_clip_t *clip) {
    if (clip == NULL) {
        return;
    }
    memset(clip, 0, sizeof(*clip));
    clip->next_id = 1U;
}

const char *kira_clip_mime_to_string(kira_clip_mime_t mime) {
    switch (mime) {
        case KIRA_CLIP_MIME_TEXT_PLAIN:
            return "text/plain";
        case KIRA_CLIP_MIME_TEXT_URI_LIST:
            return "text/uri-list";
        case KIRA_CLIP_MIME_OCTET_STREAM:
            return "application/octet-stream";
        case KIRA_CLIP_MIME_ANY:
        default:
            return NULL;
    }
}

bool kira_clip_mime_from_string(const char *mime_str, kira_clip_mime_t *out_mime) {
    if (mime_str == NULL || out_mime == NULL) {
        return false;
    }
    if (strcmp(mime_str, "text/plain") == 0) {
        *out_mime = KIRA_CLIP_MIME_TEXT_PLAIN;
        return true;
    }
    if (strcmp(mime_str, "text/uri-list") == 0) {
        *out_mime = KIRA_CLIP_MIME_TEXT_URI_LIST;
        return true;
    }
    if (strcmp(mime_str, "application/octet-stream") == 0) {
        *out_mime = KIRA_CLIP_MIME_OCTET_STREAM;
        return true;
    }
    return false;
}

kira_clip_status_t kira_clip_copy(kira_clip_t *clip,
                                  kira_clip_mime_t mime,
                                  const void *data,
                                  size_t len,
                                  uint64_t timestamp_ms,
                                  uint32_t *out_id) {
    if (clip == NULL || !is_valid_concrete_mime(mime)) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    if (len > KIRA_CLIP_MAX_DATA) {
        return KIRA_CLIP_ERR_TOO_LARGE;
    }
    if (len > 0U && data == NULL) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }

    /* Deduplicate consecutive identical copies against the current head */
    if (clip->count > 0U) {
        kira_clip_entry_t *head = &clip->entries[clip->order[0]];
        if (head->used &&
            head->mime == mime &&
            head->size == len &&
            (len == 0U || memcmp(head->data, data, len) == 0)) {
            head->timestamp_ms = timestamp_ms;
            head->copy_count++;
            clip->total_copies++;
            clip->dedup_hits++;
            if (out_id != NULL) {
                *out_id = head->id;
            }
            return KIRA_CLIP_OK;
        }
    }

    size_t target_slot = KIRA_CLIP_MAX_HISTORY;

    if (clip->count < KIRA_CLIP_MAX_HISTORY) {
        for (size_t i = 0; i < KIRA_CLIP_MAX_HISTORY; i++) {
            if (!clip->entries[i].used) {
                target_slot = i;
                break;
            }
        }
        if (target_slot == KIRA_CLIP_MAX_HISTORY) {
            return KIRA_CLIP_ERR_HISTORY_FULL;
        }
        for (size_t pos = clip->count; pos > 0U; pos--) {
            clip->order[pos] = clip->order[pos - 1U];
        }
        clip->order[0] = target_slot;
        clip->count++;
    } else {
        /* Evict the oldest unpinned entry */
        size_t evict_pos = KIRA_CLIP_MAX_HISTORY;
        for (size_t pos = clip->count; pos > 0U; pos--) {
            size_t idx = pos - 1U;
            size_t slot = clip->order[idx];
            if (!clip->entries[slot].pinned) {
                evict_pos = idx;
                break;
            }
        }
        if (evict_pos == KIRA_CLIP_MAX_HISTORY) {
            return KIRA_CLIP_ERR_HISTORY_FULL;
        }
        target_slot = clip->order[evict_pos];
        wipe_entry(&clip->entries[target_slot]);
        for (size_t pos = evict_pos; pos > 0U; pos--) {
            clip->order[pos] = clip->order[pos - 1U];
        }
        clip->order[0] = target_slot;
        clip->evictions++;
    }

    if (clip->next_id == KIRA_CLIP_INVALID_ID) {
        clip->next_id = 1U;
    }

    kira_clip_entry_t *entry = &clip->entries[target_slot];
    wipe_entry(entry);
    entry->id           = clip->next_id++;
    entry->mime         = mime;
    entry->size         = len;
    entry->timestamp_ms = timestamp_ms;
    entry->copy_count   = 1U;
    entry->pinned       = false;
    entry->used         = true;
    if (len > 0U) {
        memcpy(entry->data, data, len);
    }
    entry->data[len] = 0U;

    clip->total_copies++;
    if (out_id != NULL) {
        *out_id = entry->id;
    }
    return KIRA_CLIP_OK;
}

kira_clip_status_t kira_clip_copy_text(kira_clip_t *clip,
                                       const char *text,
                                       uint64_t timestamp_ms,
                                       uint32_t *out_id) {
    if (clip == NULL || text == NULL) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    return kira_clip_copy(clip,
                          KIRA_CLIP_MIME_TEXT_PLAIN,
                          text,
                          strlen(text),
                          timestamp_ms,
                          out_id);
}

kira_clip_status_t kira_clip_paste(const kira_clip_t *clip,
                                   kira_clip_mime_t expected_mime,
                                   uint8_t *out_buf,
                                   size_t buf_cap,
                                   size_t *out_len,
                                   kira_clip_mime_t *out_mime) {
    if (clip == NULL) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    if (clip->count == 0U) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_CLIP_ERR_EMPTY;
    }
    const kira_clip_entry_t *head = &clip->entries[clip->order[0]];
    return paste_entry(head, expected_mime, out_buf, buf_cap, out_len, out_mime);
}

kira_clip_status_t kira_clip_paste_by_id(const kira_clip_t *clip,
                                         uint32_t id,
                                         kira_clip_mime_t expected_mime,
                                         uint8_t *out_buf,
                                         size_t buf_cap,
                                         size_t *out_len,
                                         kira_clip_mime_t *out_mime) {
    if (clip == NULL || id == KIRA_CLIP_INVALID_ID) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    size_t pos = 0U;
    if (!find_order_pos_by_id(clip, id, &pos)) {
        return KIRA_CLIP_ERR_NOT_FOUND;
    }
    const kira_clip_entry_t *entry = &clip->entries[clip->order[pos]];
    return paste_entry(entry, expected_mime, out_buf, buf_cap, out_len, out_mime);
}

kira_clip_status_t kira_clip_paste_text(const kira_clip_t *clip,
                                        char *out_str,
                                        size_t buf_cap,
                                        size_t *out_len) {
    if (clip == NULL) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    if (clip->count == 0U) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_CLIP_ERR_EMPTY;
    }
    const kira_clip_entry_t *head = &clip->entries[clip->order[0]];
    if (out_len != NULL) {
        *out_len = head->size;
    }
    if (head->mime != KIRA_CLIP_MIME_TEXT_PLAIN &&
        head->mime != KIRA_CLIP_MIME_TEXT_URI_LIST) {
        return KIRA_CLIP_ERR_MIME_MISMATCH;
    }
    if (buf_cap < head->size + 1U || out_str == NULL) {
        return KIRA_CLIP_ERR_BUF_TOO_SMALL;
    }
    if (head->size > 0U) {
        memcpy(out_str, head->data, head->size);
    }
    out_str[head->size] = '\0';
    return KIRA_CLIP_OK;
}

kira_clip_status_t kira_clip_pin(kira_clip_t *clip, uint32_t id) {
    if (clip == NULL || id == KIRA_CLIP_INVALID_ID) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    size_t pos = 0U;
    if (!find_order_pos_by_id(clip, id, &pos)) {
        return KIRA_CLIP_ERR_NOT_FOUND;
    }
    clip->entries[clip->order[pos]].pinned = true;
    return KIRA_CLIP_OK;
}

kira_clip_status_t kira_clip_unpin(kira_clip_t *clip, uint32_t id) {
    if (clip == NULL || id == KIRA_CLIP_INVALID_ID) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    size_t pos = 0U;
    if (!find_order_pos_by_id(clip, id, &pos)) {
        return KIRA_CLIP_ERR_NOT_FOUND;
    }
    clip->entries[clip->order[pos]].pinned = false;
    return KIRA_CLIP_OK;
}

kira_clip_status_t kira_clip_is_pinned(const kira_clip_t *clip,
                                       uint32_t id,
                                       bool *out_pinned) {
    if (clip == NULL || id == KIRA_CLIP_INVALID_ID || out_pinned == NULL) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    size_t pos = 0U;
    if (!find_order_pos_by_id(clip, id, &pos)) {
        return KIRA_CLIP_ERR_NOT_FOUND;
    }
    *out_pinned = clip->entries[clip->order[pos]].pinned;
    return KIRA_CLIP_OK;
}

kira_clip_status_t kira_clip_promote(kira_clip_t *clip, uint32_t id) {
    if (clip == NULL || id == KIRA_CLIP_INVALID_ID) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    size_t pos = 0U;
    if (!find_order_pos_by_id(clip, id, &pos)) {
        return KIRA_CLIP_ERR_NOT_FOUND;
    }
    if (pos == 0U) {
        return KIRA_CLIP_OK;
    }
    size_t slot = clip->order[pos];
    for (size_t i = pos; i > 0U; i--) {
        clip->order[i] = clip->order[i - 1U];
    }
    clip->order[0] = slot;
    return KIRA_CLIP_OK;
}

kira_clip_status_t kira_clip_delete(kira_clip_t *clip, uint32_t id) {
    if (clip == NULL || id == KIRA_CLIP_INVALID_ID) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    size_t pos = 0U;
    if (!find_order_pos_by_id(clip, id, &pos)) {
        return KIRA_CLIP_ERR_NOT_FOUND;
    }
    size_t slot = clip->order[pos];
    wipe_entry(&clip->entries[slot]);
    for (size_t i = pos; i + 1U < clip->count; i++) {
        clip->order[i] = clip->order[i + 1U];
    }
    clip->count--;
    clip->order[clip->count] = 0U;
    return KIRA_CLIP_OK;
}

kira_clip_status_t kira_clip_clear(kira_clip_t *clip, bool keep_pinned) {
    if (clip == NULL) {
        return KIRA_CLIP_ERR_INVALID_ARG;
    }
    if (!keep_pinned) {
        for (size_t i = 0; i < KIRA_CLIP_MAX_HISTORY; i++) {
            wipe_entry(&clip->entries[i]);
            clip->order[i] = 0U;
        }
        clip->count = 0U;
        return KIRA_CLIP_OK;
    }

    size_t write_pos = 0U;
    for (size_t read_pos = 0; read_pos < clip->count; read_pos++) {
        size_t slot = clip->order[read_pos];
        if (clip->entries[slot].used && clip->entries[slot].pinned) {
            clip->order[write_pos++] = slot;
        } else {
            wipe_entry(&clip->entries[slot]);
        }
    }
    for (size_t i = write_pos; i < KIRA_CLIP_MAX_HISTORY; i++) {
        clip->order[i] = 0U;
    }
    clip->count = write_pos;
    return KIRA_CLIP_OK;
}

size_t kira_clip_count(const kira_clip_t *clip) {
    if (clip == NULL) {
        return 0U;
    }
    return clip->count;
}

size_t kira_clip_pinned_count(const kira_clip_t *clip) {
    if (clip == NULL) {
        return 0U;
    }
    size_t pinned = 0U;
    for (size_t i = 0; i < clip->count; i++) {
        size_t slot = clip->order[i];
        if (clip->entries[slot].used && clip->entries[slot].pinned) {
            pinned++;
        }
    }
    return pinned;
}

const kira_clip_entry_t *kira_clip_get_current(const kira_clip_t *clip) {
    return kira_clip_get_at(clip, 0U);
}

const kira_clip_entry_t *kira_clip_get_at(const kira_clip_t *clip, size_t index) {
    if (clip == NULL || index >= clip->count) {
        return NULL;
    }
    size_t slot = clip->order[index];
    if (slot >= KIRA_CLIP_MAX_HISTORY || !clip->entries[slot].used) {
        return NULL;
    }
    return &clip->entries[slot];
}

const kira_clip_entry_t *kira_clip_get_by_id(const kira_clip_t *clip, uint32_t id) {
    size_t pos = 0U;
    if (!find_order_pos_by_id(clip, id, &pos)) {
        return NULL;
    }
    return &clip->entries[clip->order[pos]];
}
