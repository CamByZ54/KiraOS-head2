/*
 * KiraOS v0.1.0-alpha — N135 Kira-HiveWAL Crash-Safe Per-App Config Store
 * Clean-room C11 + POSIX implementation (0 B static BSS, zero heap).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_hive_wal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_HIVE_TMP_RETRIES 32U

#if defined(__GNUC__) || defined(__clang__)
#define KIRA_HIVE_NOINLINE __attribute__((noinline))
#else
#define KIRA_HIVE_NOINLINE
#endif


/* =========================================================================
 * Self-contained Castagnoli CRC32C & Domain-Separated Hashing (0 B BSS)
 * ========================================================================= */

static uint32_t hive_crc32c_step(uint32_t crc, uint8_t byte)
{
    crc ^= (uint32_t)byte;
    for (int b = 0; b < 8; b++) {
        crc = (crc >> 1) ^ ((crc & 1U) ? 0x82F63B78U : 0U);
    }
    return crc;
}

uint32_t kira_hive_crc32c(const void *data, size_t len)
{
    if (data == NULL || len == 0U) {
        return 0U;
    }

    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; i++) {
        crc = hive_crc32c_step(crc, p[i]);
    }
    return ~crc;
}

/* Compute CRC32C over [0..len) treating 4-byte field at skip_off as zero */
KIRA_HIVE_NOINLINE static uint32_t hive_crc_skip4(const void *obj, size_t len, size_t skip_off)
{
    const uint8_t *p = (const uint8_t *)obj;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; i++) {
        uint8_t byte = (i >= skip_off && i < skip_off + 4U) ? 0U : p[i];
        crc = hive_crc32c_step(crc, byte);
    }
    return ~crc;
}

static uint32_t hive_hash_key32(const char *key)
{
    uint32_t h = 2166136261U;
    for (const unsigned char *p = (const unsigned char *)key; *p != '\0'; p++) {
        h = (h ^ (uint32_t)*p) * 16777619U;
    }
    return h;
}

uint64_t kira_hive_domain_hash(const char *app_id)
{
    if (app_id == NULL || app_id[0] == '\0') {
        return 0ULL;
    }

    static const char domain_sep[] = "kiraos.hivewal.domain.v1:";
    uint64_t h = 14695981039346656037ULL;

    for (const unsigned char *p = (const unsigned char *)domain_sep; *p != '\0'; p++) {
        h = (h ^ (uint64_t)*p) * 1099511628211ULL;
    }
    for (const unsigned char *p = (const unsigned char *)app_id; *p != '\0'; p++) {
        h = (h ^ (uint64_t)*p) * 1099511628211ULL;
    }

    /* SplitMix64 avalanche finalizer */
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 31;

    return (h == 0ULL) ? 1ULL : h;
}

static uint16_t hive_popcount64(uint64_t x)
{
    uint16_t c = 0U;
    while (x != 0ULL) {
        x &= (x - 1ULL);
        c++;
    }
    return c;
}

static int hive_check_domain(const kira_hive_t *hive, const char *caller_app_id)
{
    if (hive == NULL || caller_app_id == NULL || caller_app_id[0] == '\0') {
        return KIRA_HIVE_ERR_INVALID;
    }
    uint64_t caller_hash = kira_hive_domain_hash(caller_app_id);
    if (caller_hash == 0ULL || hive->hdr.app_domain_hash == 0ULL ||
        caller_hash != hive->hdr.app_domain_hash) {
        return KIRA_HIVE_ERR_DOMAIN_DENY;
    }
    return KIRA_HIVE_OK;
}

KIRA_HIVE_NOINLINE static int hive_find_slot(const kira_hive_entry_t table[KIRA_HIVE_MAX_ENTRIES],
                          const char *key,
                          uint32_t khash,
                          int *out_first_empty)
{
    int first_empty = -1;
    for (uint32_t i = 0U; i < KIRA_HIVE_MAX_ENTRIES; i++) {
        const kira_hive_entry_t *e = &table[i];
        if (e->state == KIRA_HIVE_SLOT_OCCUPIED) {
            if (e->key_hash == khash && strcmp(e->key, key) == 0) {
                if (out_first_empty != NULL) {
                    *out_first_empty = first_empty;
                }
                return (int)i;
            }
        } else if (first_empty < 0) {
            first_empty = (int)i;
        }
    }
    if (out_first_empty != NULL) {
        *out_first_empty = first_empty;
    }
    return -1;
}

KIRA_HIVE_NOINLINE static int hive_validate_entries(const kira_hive_entry_t entries[KIRA_HIVE_MAX_ENTRIES],
                                 uint32_t expected_count)
{
    uint32_t active = 0U;
    for (uint32_t i = 0U; i < KIRA_HIVE_MAX_ENTRIES; i++) {
        const kira_hive_entry_t *e = &entries[i];
        if (e->state == KIRA_HIVE_SLOT_EMPTY) {
            continue;
        }
        if (e->state != KIRA_HIVE_SLOT_OCCUPIED ||
            e->val_len > KIRA_HIVE_MAX_VAL_LEN ||
            e->val_type == KIRA_HIVE_VAL_NONE ||
            e->val_type > KIRA_HIVE_VAL_BYTES ||
            e->key[0] == '\0' ||
            e->key[KIRA_HIVE_MAX_KEY_LEN - 1U] != '\0' ||
            e->entry_crc32c != hive_crc_skip4(e, sizeof(*e),
                                              offsetof(kira_hive_entry_t, entry_crc32c))) {
            return KIRA_HIVE_ERR_CRC_MISMATCH;
        }
        active++;
    }
    return (active == expected_count) ? KIRA_HIVE_OK : KIRA_HIVE_ERR_CRC_MISMATCH;
}

/* =========================================================================
 * Core Transactional In-Memory API
 * ========================================================================= */

int kira_hive_init(kira_hive_t *hive, const char *app_id)
{
    if (hive == NULL || app_id == NULL || app_id[0] == '\0') {
        return KIRA_HIVE_ERR_INVALID;
    }

    uint64_t dom = kira_hive_domain_hash(app_id);
    if (dom == 0ULL) {
        return KIRA_HIVE_ERR_INVALID;
    }

    memset(hive, 0, sizeof(*hive));
    hive->hdr.magic           = KIRA_HIVE_MAGIC;
    hive->hdr.version         = KIRA_HIVE_VERSION;
    hive->hdr.seq1            = 1U;
    hive->hdr.seq2            = 1U;
    hive->hdr.app_domain_hash = dom;
    hive->hdr.max_entries     = KIRA_HIVE_MAX_ENTRIES;
    hive->hdr.payload_crc32c  = kira_hive_crc32c(hive->entries, sizeof(hive->entries));
    hive->hdr.header_crc32c   = hive_crc_skip4(&hive->hdr, sizeof(hive->hdr),
                                               offsetof(kira_hive_header_t, header_crc32c));
    return KIRA_HIVE_OK;
}

int kira_hive_begin_tx(kira_hive_t *hive)
{
    if (hive == NULL || hive->hdr.magic != KIRA_HIVE_MAGIC) {
        return KIRA_HIVE_ERR_INVALID;
    }
    if (hive->in_tx) {
        return KIRA_HIVE_ERR_TX_ACTIVE;
    }

    memcpy(hive->tx_entries, hive->entries, sizeof(hive->entries));
    hive->tx_base_seq     = hive->hdr.seq1;
    hive->tx_entry_count  = hive->hdr.entry_count;
    hive->tx_dirty_bitmap = 0ULL;
    hive->in_tx           = true;
    return KIRA_HIVE_OK;
}

int kira_hive_put_kv(kira_hive_t *hive,
                     const char *caller_app_id,
                     const char *key,
                     kira_hive_val_type_t type,
                     const void *val,
                     size_t val_len)
{
    int rc = hive_check_domain(hive, caller_app_id);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }
    if (!hive->in_tx) {
        return KIRA_HIVE_ERR_NO_TX;
    }
    if (key == NULL || key[0] == '\0' ||
        type == KIRA_HIVE_VAL_NONE || type > KIRA_HIVE_VAL_BYTES ||
        val_len > KIRA_HIVE_MAX_VAL_LEN || (val_len > 0U && val == NULL)) {
        return KIRA_HIVE_ERR_INVALID;
    }

    size_t key_len = strnlen(key, KIRA_HIVE_MAX_KEY_LEN);
    if (key_len >= KIRA_HIVE_MAX_KEY_LEN) {
        return KIRA_HIVE_ERR_INVALID;
    }

    uint32_t khash = hive_hash_key32(key);
    int first_empty = -1;
    int target = hive_find_slot(hive->tx_entries, key, khash, &first_empty);
    bool is_new = false;

    if (target < 0) {
        if (first_empty < 0) {
            return KIRA_HIVE_ERR_FULL;
        }
        target = first_empty;
        is_new = true;
    }

    kira_hive_entry_t *slot = &hive->tx_entries[target];
    memset(slot, 0, sizeof(*slot));
    slot->key_hash = khash;
    slot->val_len  = (uint16_t)val_len;
    slot->val_type = (uint8_t)type;
    slot->state    = KIRA_HIVE_SLOT_OCCUPIED;
    memcpy(slot->key, key, key_len);
    if (val_len > 0U) {
        memcpy(slot->val, val, val_len);
    }
    slot->entry_crc32c = hive_crc_skip4(slot, sizeof(*slot),
                                        offsetof(kira_hive_entry_t, entry_crc32c));

    if (is_new) {
        hive->tx_entry_count++;
    }
    hive->tx_dirty_bitmap |= (1ULL << (unsigned int)target);
    return KIRA_HIVE_OK;
}

int kira_hive_del_kv(kira_hive_t *hive,
                     const char *caller_app_id,
                     const char *key)
{
    int rc = hive_check_domain(hive, caller_app_id);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }
    if (!hive->in_tx) {
        return KIRA_HIVE_ERR_NO_TX;
    }
    if (key == NULL || key[0] == '\0') {
        return KIRA_HIVE_ERR_INVALID;
    }

    int slot = hive_find_slot(hive->tx_entries, key, hive_hash_key32(key), NULL);
    if (slot < 0) {
        return KIRA_HIVE_ERR_NOT_FOUND;
    }

    memset(&hive->tx_entries[slot], 0, sizeof(kira_hive_entry_t));
    if (hive->tx_entry_count > 0U) {
        hive->tx_entry_count--;
    }
    hive->tx_dirty_bitmap |= (1ULL << (unsigned int)slot);
    return KIRA_HIVE_OK;
}

int kira_hive_get_kv(const kira_hive_t *hive,
                     const char *caller_app_id,
                     const char *key,
                     kira_hive_val_type_t *out_type,
                     void *out_val,
                     size_t out_cap,
                     size_t *out_len)
{
    int rc = hive_check_domain(hive, caller_app_id);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }
    if (key == NULL || key[0] == '\0') {
        return KIRA_HIVE_ERR_INVALID;
    }

    const kira_hive_entry_t *table = hive->in_tx ? hive->tx_entries : hive->entries;
    int idx = hive_find_slot(table, key, hive_hash_key32(key), NULL);
    if (idx < 0) {
        return KIRA_HIVE_ERR_NOT_FOUND;
    }

    const kira_hive_entry_t *e = &table[idx];
    if (e->entry_crc32c != hive_crc_skip4(e, sizeof(*e),
                                          offsetof(kira_hive_entry_t, entry_crc32c))) {
        return KIRA_HIVE_ERR_CRC_MISMATCH;
    }
    if (out_type != NULL) {
        *out_type = (kira_hive_val_type_t)e->val_type;
    }
    if (out_len != NULL) {
        *out_len = (size_t)e->val_len;
    }
    if (out_val != NULL) {
        if (out_cap < (size_t)e->val_len) {
            return KIRA_HIVE_ERR_BUF_SMALL;
        }
        if (e->val_len > 0U) {
            memcpy(out_val, e->val, e->val_len);
        }
        if (e->val_type == KIRA_HIVE_VAL_STRING && out_cap > (size_t)e->val_len) {
            ((char *)out_val)[e->val_len] = '\0';
        }
    }
    return KIRA_HIVE_OK;
}

int kira_hive_commit_tx(kira_hive_t *hive)
{
    if (hive == NULL || hive->hdr.magic != KIRA_HIVE_MAGIC) {
        return KIRA_HIVE_ERR_INVALID;
    }
    if (!hive->in_tx) {
        return KIRA_HIVE_ERR_NO_TX;
    }

    /* Phase 1: open torn-write window (seq1 != seq2) */
    hive->hdr.seq1         = hive->tx_base_seq + 1U;
    hive->hdr.dirty_bitmap = hive->tx_dirty_bitmap;

    /* Phase 2: apply only dirty slots indicated by dirty_bitmap */
    for (uint32_t i = 0U; i < KIRA_HIVE_MAX_ENTRIES; i++) {
        if ((hive->tx_dirty_bitmap & (1ULL << i)) != 0ULL) {
            hive->entries[i] = hive->tx_entries[i];
        }
    }

    /* Phase 3: reconcile seq1 == seq2 and update CRCs */
    hive->hdr.entry_count    = hive->tx_entry_count;
    hive->hdr.payload_crc32c = kira_hive_crc32c(hive->entries, sizeof(hive->entries));
    hive->hdr.seq2           = hive->hdr.seq1;
    hive->hdr.dirty_bitmap   = 0ULL;
    hive->hdr.header_crc32c  = hive_crc_skip4(&hive->hdr, sizeof(hive->hdr),
                                              offsetof(kira_hive_header_t, header_crc32c));

    memset(hive->tx_entries, 0, sizeof(hive->tx_entries));
    hive->tx_dirty_bitmap = 0ULL;
    hive->in_tx           = false;
    return KIRA_HIVE_OK;
}

int kira_hive_rollback_tx(kira_hive_t *hive)
{
    if (hive == NULL || hive->hdr.magic != KIRA_HIVE_MAGIC) {
        return KIRA_HIVE_ERR_INVALID;
    }
    if (!hive->in_tx) {
        return KIRA_HIVE_ERR_NO_TX;
    }

    memset(hive->tx_entries, 0, sizeof(hive->tx_entries));
    hive->tx_dirty_bitmap = 0ULL;
    hive->tx_entry_count  = hive->hdr.entry_count;
    hive->in_tx           = false;
    return KIRA_HIVE_OK;
}

/* =========================================================================
 * Bounded Buffer Serialization, WAL Log Export & Torn-Write Recovery
 * ========================================================================= */

int kira_hive_serialize(const kira_hive_t *hive,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_len)
{
    if (hive == NULL || out_buf == NULL || hive->hdr.magic != KIRA_HIVE_MAGIC) {
        return KIRA_HIVE_ERR_INVALID;
    }
    if (out_len != NULL) {
        *out_len = KIRA_HIVE_IMAGE_SIZE;
    }
    if (out_cap < KIRA_HIVE_IMAGE_SIZE) {
        return KIRA_HIVE_ERR_BUF_SMALL;
    }

    memcpy(out_buf, &hive->hdr, sizeof(hive->hdr));
    memcpy(out_buf + sizeof(hive->hdr), hive->entries, sizeof(hive->entries));
    return KIRA_HIVE_OK;
}

int kira_hive_serialize_log(const kira_hive_t *hive,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len)
{
    if (hive == NULL || out_buf == NULL || hive->hdr.magic != KIRA_HIVE_MAGIC) {
        return KIRA_HIVE_ERR_INVALID;
    }
    if (!hive->in_tx) {
        return KIRA_HIVE_ERR_NO_TX;
    }

    uint16_t dirty_cnt = hive_popcount64(hive->tx_dirty_bitmap);
    size_t needed = sizeof(kira_hive_log_header_t) +
                    (size_t)dirty_cnt * sizeof(kira_hive_entry_t);
    if (out_len != NULL) {
        *out_len = needed;
    }
    if (out_cap < needed) {
        return KIRA_HIVE_ERR_BUF_SMALL;
    }

    uint8_t *payload = out_buf + sizeof(kira_hive_log_header_t);
    size_t off = 0U;
    for (uint32_t i = 0U; i < KIRA_HIVE_MAX_ENTRIES; i++) {
        if ((hive->tx_dirty_bitmap & (1ULL << i)) != 0ULL) {
            memcpy(payload + off, &hive->tx_entries[i], sizeof(kira_hive_entry_t));
            off += sizeof(kira_hive_entry_t);
        }
    }

    kira_hive_log_header_t lhdr;
    memset(&lhdr, 0, sizeof(lhdr));
    lhdr.magic           = KIRA_HIVE_LOG_MAGIC;
    lhdr.version         = KIRA_HIVE_VERSION;
    lhdr.dirty_count     = dirty_cnt;
    lhdr.base_seq        = hive->tx_base_seq;
    lhdr.target_seq      = hive->tx_base_seq + 1U;
    lhdr.app_domain_hash = hive->hdr.app_domain_hash;
    lhdr.dirty_bitmap    = hive->tx_dirty_bitmap;
    lhdr.new_entry_count = hive->tx_entry_count;
    lhdr.log_payload_crc = kira_hive_crc32c(payload, off);
    lhdr.log_header_crc  = hive_crc_skip4(&lhdr, sizeof(lhdr),
                                          offsetof(kira_hive_log_header_t, log_header_crc));

    memcpy(out_buf, &lhdr, sizeof(lhdr));
    return KIRA_HIVE_OK;
}

int kira_hive_recover_torn_write(kira_hive_t *hive,
                                 const char *expected_app_id,
                                 const uint8_t *primary_buf,
                                 size_t primary_len,
                                 const uint8_t *log_buf,
                                 size_t log_len)
{
    if (hive == NULL || expected_app_id == NULL || expected_app_id[0] == '\0' ||
        primary_buf == NULL) {
        return KIRA_HIVE_ERR_INVALID;
    }
    if (primary_len != KIRA_HIVE_IMAGE_SIZE) {
        return KIRA_HIVE_ERR_BAD_MAGIC;
    }

    uint64_t expected_dom = kira_hive_domain_hash(expected_app_id);
    if (expected_dom == 0ULL) {
        return KIRA_HIVE_ERR_INVALID;
    }

    kira_hive_header_t phdr;
    memcpy(&phdr, primary_buf, sizeof(phdr));

    if (phdr.magic != KIRA_HIVE_MAGIC ||
        phdr.version != KIRA_HIVE_VERSION ||
        phdr.max_entries != KIRA_HIVE_MAX_ENTRIES) {
        return KIRA_HIVE_ERR_BAD_MAGIC;
    }
    if (phdr.header_crc32c !=
        hive_crc_skip4(&phdr, sizeof(phdr),
                       offsetof(kira_hive_header_t, header_crc32c))) {
        return KIRA_HIVE_ERR_CRC_MISMATCH;
    }
    if (phdr.app_domain_hash != expected_dom) {
        return KIRA_HIVE_ERR_DOMAIN_DENY;
    }

    kira_hive_entry_t staged[KIRA_HIVE_MAX_ENTRIES];
    memcpy(staged, primary_buf + sizeof(phdr), sizeof(staged));

    int result_rc = KIRA_HIVE_OK;

    if (phdr.seq1 == phdr.seq2) {
        if (phdr.payload_crc32c != kira_hive_crc32c(staged, sizeof(staged))) {
            return KIRA_HIVE_ERR_CRC_MISMATCH;
        }
    } else {
        if (log_buf == NULL || log_len < sizeof(kira_hive_log_header_t)) {
            return KIRA_HIVE_ERR_TORN_WRITE;
        }

        kira_hive_log_header_t lhdr;
        memcpy(&lhdr, log_buf, sizeof(lhdr));

        if (lhdr.magic != KIRA_HIVE_LOG_MAGIC || lhdr.version != KIRA_HIVE_VERSION) {
            return KIRA_HIVE_ERR_BAD_MAGIC;
        }
        if (lhdr.log_header_crc !=
            hive_crc_skip4(&lhdr, sizeof(lhdr),
                           offsetof(kira_hive_log_header_t, log_header_crc))) {
            return KIRA_HIVE_ERR_CRC_MISMATCH;
        }
        if (lhdr.app_domain_hash != expected_dom) {
            return KIRA_HIVE_ERR_DOMAIN_DENY;
        }
        if (lhdr.target_seq != phdr.seq1 || lhdr.base_seq != phdr.seq2) {
            return KIRA_HIVE_ERR_TORN_WRITE;
        }

        uint16_t pop = hive_popcount64(lhdr.dirty_bitmap);
        size_t payload_bytes = (size_t)pop * sizeof(kira_hive_entry_t);
        if (pop != lhdr.dirty_count ||
            log_len != sizeof(kira_hive_log_header_t) + payload_bytes) {
            return KIRA_HIVE_ERR_CRC_MISMATCH;
        }

        const uint8_t *lpayload = log_buf + sizeof(kira_hive_log_header_t);
        if (lhdr.log_payload_crc != kira_hive_crc32c(lpayload, payload_bytes)) {
            return KIRA_HIVE_ERR_CRC_MISMATCH;
        }

        size_t off = 0U;
        for (uint32_t i = 0U; i < KIRA_HIVE_MAX_ENTRIES; i++) {
            if ((lhdr.dirty_bitmap & (1ULL << i)) != 0ULL) {
                memcpy(&staged[i], lpayload + off, sizeof(kira_hive_entry_t));
                off += sizeof(kira_hive_entry_t);
            }
        }

        phdr.seq1           = lhdr.target_seq;
        phdr.seq2           = lhdr.target_seq;
        phdr.dirty_bitmap   = 0ULL;
        phdr.entry_count    = lhdr.new_entry_count;
        phdr.payload_crc32c = kira_hive_crc32c(staged, sizeof(staged));
        phdr.header_crc32c  = hive_crc_skip4(&phdr, sizeof(phdr),
                                             offsetof(kira_hive_header_t, header_crc32c));
        result_rc = KIRA_HIVE_RECOVERED;
    }

    int vrc = hive_validate_entries(staged, phdr.entry_count);
    if (vrc != KIRA_HIVE_OK) {
        return vrc;
    }

    memset(hive, 0, sizeof(*hive));
    hive->hdr = phdr;
    memcpy(hive->entries, staged, sizeof(staged));
    return result_rc;
}

int kira_hive_deserialize(kira_hive_t *hive,
                          const char *expected_app_id,
                          const uint8_t *buf,
                          size_t len)
{
    return kira_hive_recover_torn_write(hive, expected_app_id, buf, len, NULL, 0U);
}

/* =========================================================================
 * O_NOFOLLOW Crash-Safe File Persistence (Aligned with kira_fs_atomic.c)
 * ========================================================================= */

static int hive_close_retry(int fd)
{
    int rc;
    do {
        rc = close(fd);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static int hive_sync_fd(int fd)
{
    while (fsync(fd) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static int hive_validate_path(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return KIRA_HIVE_ERR_INVALID;
    }
    size_t len = strlen(path);
    if (len >= PATH_MAX - 32U || path[len - 1U] == '/') {
        return KIRA_HIVE_ERR_INVALID;
    }

    for (const char *p = path; *p != '\0'; ) {
        while (*p == '/') {
            p++;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        if ((size_t)(p - start) == 2U && start[0] == '.' && start[1] == '.') {
            return KIRA_HIVE_ERR_INVALID;
        }
    }
    return KIRA_HIVE_OK;
}

static int hive_sync_parent_dir(const char *path)
{
    char parent[PATH_MAX];
    const char *slash = strrchr(path, '/');
    if (slash == NULL) {
        parent[0] = '.';
        parent[1] = '\0';
    } else if (slash == path) {
        parent[0] = '/';
        parent[1] = '\0';
    } else {
        size_t plen = (size_t)(slash - path);
        if (plen >= sizeof(parent)) {
            return -1;
        }
        memcpy(parent, path, plen);
        parent[plen] = '\0';
    }

    int dfd;
    do {
        dfd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (dfd < 0 && errno == EINTR);
    if (dfd < 0) {
        return -1;
    }

    int rc = 0;
    while (fsync(dfd) < 0) {
        if (errno == EINTR) {
            continue;
        }
        if (errno != EINVAL && errno != EOPNOTSUPP && errno != EROFS) {
            rc = -1;
        }
        break;
    }
    (void)hive_close_retry(dfd);
    return rc;
}

static int hive_write_atomic_nofollow(const char *dst_path,
                                      const uint8_t *data,
                                      size_t len)
{
    struct stat st;
    if (lstat(dst_path, &st) == 0 && S_ISLNK(st.st_mode)) {
        return KIRA_HIVE_ERR_SYMLINK;
    }

    char tmp_path[PATH_MAX];
    int fd = -1;
    long pid = (long)getpid();

    for (unsigned int attempt = 0U; attempt < KIRA_HIVE_TMP_RETRIES; attempt++) {
        int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u",
                         dst_path, pid, attempt);
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
            return KIRA_HIVE_ERR_INVALID;
        }
        do {
            fd = open(tmp_path,
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      (mode_t)0600);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return (errno == ELOOP) ? KIRA_HIVE_ERR_SYMLINK : KIRA_HIVE_ERR_IO;
        }
    }
    if (fd < 0) {
        return KIRA_HIVE_ERR_IO;
    }

    size_t written = 0U;
    int io_err = (fchmod(fd, (mode_t)0600) < 0);
    while (!io_err && written < len) {
        ssize_t w = write(fd, data + written, len - written);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_err = 1;
        } else if (w == 0) {
            io_err = 1;
        } else {
            written += (size_t)w;
        }
    }
    if (!io_err && hive_sync_fd(fd) < 0) {
        io_err = 1;
    }
    if (hive_close_retry(fd) < 0) {
        io_err = 1;
    }
    if (io_err || rename(tmp_path, dst_path) < 0) {
        (void)unlink(tmp_path);
        return KIRA_HIVE_ERR_IO;
    }
    return (hive_sync_parent_dir(dst_path) < 0) ? KIRA_HIVE_ERR_IO : KIRA_HIVE_OK;
}

static int hive_read_file_nofollow(const char *path,
                                   uint8_t *out_buf,
                                   size_t max_len,
                                   size_t *out_len)
{
    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        if (errno == ELOOP) {
            return KIRA_HIVE_ERR_SYMLINK;
        }
        return (errno == ENOENT) ? KIRA_HIVE_ERR_NOT_FOUND : KIRA_HIVE_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (size_t)st.st_size > max_len) {
        (void)hive_close_retry(fd);
        return KIRA_HIVE_ERR_IO;
    }

    size_t total = 0U;
    size_t target = (size_t)st.st_size;
    while (total < target) {
        ssize_t r = read(fd, out_buf + total, target - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)hive_close_retry(fd);
            return KIRA_HIVE_ERR_IO;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }

    (void)hive_close_retry(fd);
    if (total != target) {
        return KIRA_HIVE_ERR_IO;
    }
    *out_len = total;
    return KIRA_HIVE_OK;
}

int kira_hive_save_file(kira_hive_t *hive, const char *path)
{
    if (hive == NULL || hive->hdr.magic != KIRA_HIVE_MAGIC) {
        return KIRA_HIVE_ERR_INVALID;
    }
    int rc = hive_validate_path(path);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }

    char wal_path[PATH_MAX];
    int wn = snprintf(wal_path, sizeof(wal_path), "%s.wal", path);
    if (wn < 0 || (size_t)wn >= sizeof(wal_path)) {
        return KIRA_HIVE_ERR_INVALID;
    }

    bool wrote_wal = false;
    if (hive->in_tx) {
        uint8_t log_buf[KIRA_HIVE_MAX_LOG_SIZE];
        size_t log_len = 0U;
        rc = kira_hive_serialize_log(hive, log_buf, sizeof(log_buf), &log_len);
        if (rc != KIRA_HIVE_OK) {
            return rc;
        }
        rc = hive_write_atomic_nofollow(wal_path, log_buf, log_len);
        if (rc != KIRA_HIVE_OK) {
            return rc;
        }
        wrote_wal = true;

        rc = kira_hive_commit_tx(hive);
        if (rc != KIRA_HIVE_OK) {
            return rc;
        }
    }

    uint8_t img_buf[KIRA_HIVE_IMAGE_SIZE];
    size_t img_len = 0U;
    rc = kira_hive_serialize(hive, img_buf, sizeof(img_buf), &img_len);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }

    rc = hive_write_atomic_nofollow(path, img_buf, img_len);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }

    if (wrote_wal) {
        (void)unlink(wal_path);
        (void)hive_sync_parent_dir(path);
    }
    return KIRA_HIVE_OK;
}

int kira_hive_load_file(kira_hive_t *hive,
                        const char *expected_app_id,
                        const char *path)
{
    if (hive == NULL || expected_app_id == NULL || expected_app_id[0] == '\0') {
        return KIRA_HIVE_ERR_INVALID;
    }
    int rc = hive_validate_path(path);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }

    uint8_t primary_buf[KIRA_HIVE_IMAGE_SIZE];
    size_t primary_len = 0U;
    rc = hive_read_file_nofollow(path, primary_buf, sizeof(primary_buf), &primary_len);
    if (rc != KIRA_HIVE_OK) {
        return rc;
    }

    char wal_path[PATH_MAX];
    int wn = snprintf(wal_path, sizeof(wal_path), "%s.wal", path);
    if (wn < 0 || (size_t)wn >= sizeof(wal_path)) {
        return KIRA_HIVE_ERR_INVALID;
    }

    uint8_t wal_buf[KIRA_HIVE_MAX_LOG_SIZE];
    size_t wal_len = 0U;
    int wal_rc = hive_read_file_nofollow(wal_path, wal_buf, sizeof(wal_buf), &wal_len);
    if (wal_rc == KIRA_HIVE_ERR_SYMLINK) {
        return KIRA_HIVE_ERR_SYMLINK;
    }

    return kira_hive_recover_torn_write(hive, expected_app_id,
                                        primary_buf, primary_len,
                                        (wal_rc == KIRA_HIVE_OK) ? wal_buf : NULL,
                                        (wal_rc == KIRA_HIVE_OK) ? wal_len : 0U);
}

/* =========================================================================
 * Built-in Self-Test
 * ========================================================================= */

int kira_hive_wal_selftest(void)
{
    static const char app_a[] = "org.kiraos.notes";
    static const char app_b[] = "org.kiraos.other";
    kira_hive_t h;
    char out[16];
    size_t len = 0U;

    if (kira_hive_init(&h, app_a) != KIRA_HIVE_OK ||
        kira_hive_begin_tx(&h) != KIRA_HIVE_OK ||
        kira_hive_put_kv(&h, app_a, "theme", KIRA_HIVE_VAL_STRING, "dark", 4U) != KIRA_HIVE_OK ||
        h.tx_dirty_bitmap == 0ULL ||
        kira_hive_commit_tx(&h) != KIRA_HIVE_OK ||
        kira_hive_get_kv(&h, app_b, "theme", NULL, out, sizeof(out), &len) != KIRA_HIVE_ERR_DOMAIN_DENY ||
        kira_hive_get_kv(&h, app_a, "theme", NULL, out, sizeof(out), &len) != KIRA_HIVE_OK ||
        len != 4U || memcmp(out, "dark", 4U) != 0) {
        return -1;
    }
    return 0;
}
