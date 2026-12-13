#define _POSIX_C_SOURCE 200809L

#include "kira_kv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ------------------------------------------------------------------------- */
/* Internal constants & structures                                           */
/* ------------------------------------------------------------------------- */

#define KIRA_KV_OP_PUT 1U
#define KIRA_KV_OP_DEL 2U

#define KIRA_KV_DEFAULT_BUCKETS 64U
#define KIRA_KV_FNV1A_OFFSET    0xcbf29ce484222325ULL
#define KIRA_KV_FNV1A_PRIME     0x00000100000001b3ULL

typedef struct kira_kv_entry {
    uint8_t              *key;
    uint32_t              key_len;
    uint8_t              *val;
    uint32_t              val_len;
    uint64_t              hash;
    uint64_t              seq_no;
    struct kira_kv_entry *next;
} kira_kv_entry_t;

struct kira_kv {
    int               fd;
    char              path[KIRA_KV_PATH_MAX];
    bool              sync_on_write;
    kira_kv_entry_t **buckets;
    size_t            bucket_count;
    size_t            key_count;
    uint64_t          next_seq_no;
    uint64_t          wal_bytes;
    uint64_t          total_records;
    uint64_t          dead_records;
    uint64_t          compactions;
    uint64_t          recovered_truncated_bytes;
    bool              tail_recovered;
};

/* ------------------------------------------------------------------------- */
/* Little-endian serialization helpers                                       */
/* ------------------------------------------------------------------------- */

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get_le32(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static void put_le64(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v & 0xFFULL);
    dst[1] = (uint8_t)((v >> 8) & 0xFFULL);
    dst[2] = (uint8_t)((v >> 16) & 0xFFULL);
    dst[3] = (uint8_t)((v >> 24) & 0xFFULL);
    dst[4] = (uint8_t)((v >> 32) & 0xFFULL);
    dst[5] = (uint8_t)((v >> 40) & 0xFFULL);
    dst[6] = (uint8_t)((v >> 48) & 0xFFULL);
    dst[7] = (uint8_t)((v >> 56) & 0xFFULL);
}

static uint64_t get_le64(const uint8_t *src) {
    return ((uint64_t)src[0]) |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

/* ------------------------------------------------------------------------- */
/* IEEE 802.3 CRC32 (polynomial 0xEDB88320)                                  */
/* ------------------------------------------------------------------------- */

static uint32_t crc32_update(uint32_t crc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return crc;
}

uint32_t kira_kv_crc32(const void *data, size_t len) {
    if (!data && len > 0U) {
        return 0U;
    }
    return crc32_update(0xFFFFFFFFU, data, len) ^ 0xFFFFFFFFU;
}

/* ------------------------------------------------------------------------- */
/* FNV-1a 64-bit hash for in-memory index                                    */
/* ------------------------------------------------------------------------- */

static uint64_t fnv1a_hash(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = KIRA_KV_FNV1A_OFFSET;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= KIRA_KV_FNV1A_PRIME;
    }
    return h;
}

/* ------------------------------------------------------------------------- */
/* Key sanitization                                                          */
/* ------------------------------------------------------------------------- */

static bool key_is_valid(const void *key, size_t key_len) {
    if (!key || key_len == 0U) {
        return false;
    }
    const uint8_t *p = (const uint8_t *)key;
    for (size_t i = 0U; i < key_len; i++) {
        if (p[i] < 0x20U || p[i] == 0x7FU) {
            return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Low-level POSIX I/O helpers                                               */
/* ------------------------------------------------------------------------- */

static int write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_KV_ERR_IO;
        }
        if (n == 0) {
            return KIRA_KV_ERR_IO;
        }
        written += (size_t)n;
    }
    return KIRA_KV_OK;
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;
    while (got < len) {
        ssize_t n = read(fd, p + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_KV_ERR_IO;
        }
        if (n == 0) {
            return KIRA_KV_ERR_CORRUPT; /* Unexpected EOF */
        }
        got += (size_t)n;
    }
    return KIRA_KV_OK;
}

static int fsync_parent_dir(const char *file_path) {
    char dir_path[KIRA_KV_PATH_MAX];
    const char *slash = strrchr(file_path, '/');
    if (!slash) {
        snprintf(dir_path, sizeof(dir_path), ".");
    } else if (slash == file_path) {
        snprintf(dir_path, sizeof(dir_path), "/");
    } else {
        size_t dlen = (size_t)(slash - file_path);
        if (dlen >= sizeof(dir_path)) {
            return KIRA_KV_ERR_ARGS;
        }
        memcpy(dir_path, file_path, dlen);
        dir_path[dlen] = '\0';
    }

    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return KIRA_KV_ERR_IO;
    }
    int rc = (fsync(dfd) == 0) ? KIRA_KV_OK : KIRA_KV_ERR_IO;
    close(dfd);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* In-memory hash table                                                      */
/* ------------------------------------------------------------------------- */

static size_t next_power_of_two(size_t n) {
    size_t p = 16U;
    while (p < n && p < ((size_t)1U << 24)) {
        p <<= 1;
    }
    return p;
}

static void entry_free(kira_kv_entry_t *e) {
    if (!e) {
        return;
    }
    free(e->key);
    free(e->val);
    free(e);
}

static int table_resize(kira_kv_t *kv, size_t new_buckets) {
    kira_kv_entry_t **nb = calloc(new_buckets, sizeof(kira_kv_entry_t *));
    if (!nb) {
        return KIRA_KV_ERR_NOMEM;
    }

    size_t mask = new_buckets - 1U;
    for (size_t i = 0; i < kv->bucket_count; i++) {
        kira_kv_entry_t *cur = kv->buckets[i];
        while (cur) {
            kira_kv_entry_t *next = cur->next;
            size_t idx = (size_t)(cur->hash & (uint64_t)mask);
            cur->next = nb[idx];
            nb[idx] = cur;
            cur = next;
        }
    }

    free(kv->buckets);
    kv->buckets = nb;
    kv->bucket_count = new_buckets;
    return KIRA_KV_OK;
}

static kira_kv_entry_t *table_find(const kira_kv_t *kv,
                                   const void *key, size_t key_len,
                                   uint64_t hash) {
    size_t idx = (size_t)(hash & (uint64_t)(kv->bucket_count - 1U));
    kira_kv_entry_t *cur = kv->buckets[idx];
    while (cur) {
        if (cur->hash == hash && cur->key_len == key_len &&
            memcmp(cur->key, key, key_len) == 0) {
            return cur;
        }
        cur = cur->next;
    }
    return NULL;
}

static int table_put(kira_kv_t *kv,
                     const void *key, uint32_t key_len,
                     const void *val, uint32_t val_len,
                     uint64_t seq_no, bool *out_existed) {
    uint64_t hash = fnv1a_hash(key, key_len);
    kira_kv_entry_t *existing = table_find(kv, key, key_len, hash);

    uint8_t *new_val = NULL;
    if (val_len > 0U) {
        new_val = malloc(val_len);
        if (!new_val) {
            return KIRA_KV_ERR_NOMEM;
        }
        memcpy(new_val, val, val_len);
    }

    if (existing) {
        free(existing->val);
        existing->val = new_val;
        existing->val_len = val_len;
        existing->seq_no = seq_no;
        if (out_existed) {
            *out_existed = true;
        }
        return KIRA_KV_OK;
    }

    if ((kv->key_count + 1U) * 4U >= kv->bucket_count * 3U) {
        int rrc = table_resize(kv, kv->bucket_count * 2U);
        if (rrc != KIRA_KV_OK) {
            free(new_val);
            return rrc;
        }
    }

    kira_kv_entry_t *e = calloc(1U, sizeof(kira_kv_entry_t));
    if (!e) {
        free(new_val);
        return KIRA_KV_ERR_NOMEM;
    }

    e->key = malloc(key_len);
    if (!e->key) {
        free(new_val);
        free(e);
        return KIRA_KV_ERR_NOMEM;
    }
    memcpy(e->key, key, key_len);
    e->key_len = key_len;
    e->val = new_val;
    e->val_len = val_len;
    e->hash = hash;
    e->seq_no = seq_no;

    size_t idx = (size_t)(hash & (uint64_t)(kv->bucket_count - 1U));
    e->next = kv->buckets[idx];
    kv->buckets[idx] = e;
    kv->key_count++;

    if (out_existed) {
        *out_existed = false;
    }
    return KIRA_KV_OK;
}

static bool table_del(kira_kv_t *kv, const void *key, size_t key_len) {
    uint64_t hash = fnv1a_hash(key, key_len);
    size_t idx = (size_t)(hash & (uint64_t)(kv->bucket_count - 1U));
    kira_kv_entry_t **pp = &kv->buckets[idx];
    while (*pp) {
        kira_kv_entry_t *cur = *pp;
        if (cur->hash == hash && cur->key_len == key_len &&
            memcmp(cur->key, key, key_len) == 0) {
            *pp = cur->next;
            entry_free(cur);
            kv->key_count--;
            return true;
        }
        pp = &cur->next;
    }
    return false;
}

static void table_clear(kira_kv_t *kv) {
    if (!kv->buckets) {
        return;
    }
    for (size_t i = 0; i < kv->bucket_count; i++) {
        kira_kv_entry_t *cur = kv->buckets[i];
        while (cur) {
            kira_kv_entry_t *next = cur->next;
            entry_free(cur);
            cur = next;
        }
        kv->buckets[i] = NULL;
    }
    kv->key_count = 0U;
}

/* ------------------------------------------------------------------------- */
/* WAL record encoding & I/O                                                 */
/* ------------------------------------------------------------------------- */

static int write_wal_header(int fd) {
    uint8_t hdr[KIRA_KV_HEADER_SIZE];
    memcpy(hdr, KIRA_KV_MAGIC, KIRA_KV_MAGIC_LEN);
    put_le32(hdr + 8, KIRA_KV_FORMAT_VERSION);
    put_le32(hdr + 12, 0U);
    return write_all(fd, hdr, sizeof(hdr));
}

static int append_wal_record(int fd,
                             uint8_t op,
                             uint64_t seq_no,
                             const void *key, uint32_t key_len,
                             const void *val, uint32_t val_len,
                             size_t *out_bytes_written) {
    uint8_t hdr[KIRA_KV_REC_HEADER_SIZE];
    memset(hdr, 0, sizeof(hdr));

    put_le32(hdr + 0, KIRA_KV_RECORD_MAGIC);
    hdr[8] = op;
    hdr[9] = 0U;
    hdr[10] = 0U;
    hdr[11] = 0U;
    put_le32(hdr + 12, key_len);
    put_le32(hdr + 16, val_len);
    put_le64(hdr + 20, seq_no);

    /* CRC32 covers bytes [8..27] of header + key + val */
    uint32_t crc = 0xFFFFFFFFU;
    crc = crc32_update(crc, hdr + 8, KIRA_KV_REC_HEADER_SIZE - 8U);
    if (key_len > 0U) {
        crc = crc32_update(crc, key, key_len);
    }
    if (val_len > 0U) {
        crc = crc32_update(crc, val, val_len);
    }
    crc ^= 0xFFFFFFFFU;
    put_le32(hdr + 4, crc);

    size_t total = KIRA_KV_REC_HEADER_SIZE + (size_t)key_len + (size_t)val_len;

    /* Assemble into a single buffer when small for atomic write syscall */
    if (total <= 4096U) {
        uint8_t stack_buf[4096U];
        memcpy(stack_buf, hdr, KIRA_KV_REC_HEADER_SIZE);
        if (key_len > 0U) {
            memcpy(stack_buf + KIRA_KV_REC_HEADER_SIZE, key, key_len);
        }
        if (val_len > 0U) {
            memcpy(stack_buf + KIRA_KV_REC_HEADER_SIZE + key_len, val, val_len);
        }
        int rc = write_all(fd, stack_buf, total);
        if (rc != KIRA_KV_OK) {
            return rc;
        }
    } else {
        int rc = write_all(fd, hdr, KIRA_KV_REC_HEADER_SIZE);
        if (rc != KIRA_KV_OK) {
            return rc;
        }
        if (key_len > 0U) {
            rc = write_all(fd, key, key_len);
            if (rc != KIRA_KV_OK) {
                return rc;
            }
        }
        if (val_len > 0U) {
            rc = write_all(fd, val, val_len);
            if (rc != KIRA_KV_OK) {
                return rc;
            }
        }
    }

    if (out_bytes_written) {
        *out_bytes_written = total;
    }
    return KIRA_KV_OK;
}

/* ------------------------------------------------------------------------- */
/* WAL replay & crash recovery                                               */
/* ------------------------------------------------------------------------- */

static int replay_wal(kira_kv_t *kv, uint64_t file_size) {
    uint8_t fhdr[KIRA_KV_HEADER_SIZE];
    if (file_size < KIRA_KV_HEADER_SIZE) {
        return KIRA_KV_ERR_CORRUPT;
    }

    if (lseek(kv->fd, 0, SEEK_SET) != 0) {
        return KIRA_KV_ERR_IO;
    }
    int rc = read_exact(kv->fd, fhdr, sizeof(fhdr));
    if (rc != KIRA_KV_OK) {
        return rc;
    }

    if (memcmp(fhdr, KIRA_KV_MAGIC, KIRA_KV_MAGIC_LEN) != 0) {
        return KIRA_KV_ERR_CORRUPT;
    }
    uint32_t ver = get_le32(fhdr + 8);
    if (ver != KIRA_KV_FORMAT_VERSION) {
        return KIRA_KV_ERR_CORRUPT;
    }

    uint64_t offset = KIRA_KV_HEADER_SIZE;
    bool need_truncate = false;

    while (offset < file_size) {
        uint64_t remaining = file_size - offset;
        if (remaining < KIRA_KV_REC_HEADER_SIZE) {
            need_truncate = true;
            break;
        }

        uint8_t rhdr[KIRA_KV_REC_HEADER_SIZE];
        rc = read_exact(kv->fd, rhdr, sizeof(rhdr));
        if (rc != KIRA_KV_OK) {
            if (rc == KIRA_KV_ERR_CORRUPT) {
                need_truncate = true;
                break;
            }
            return rc;
        }

        uint32_t rec_magic = get_le32(rhdr + 0);
        uint32_t stored_crc = get_le32(rhdr + 4);
        uint8_t  op = rhdr[8];
        uint32_t key_len = get_le32(rhdr + 12);
        uint32_t val_len = get_le32(rhdr + 16);
        uint64_t seq_no = get_le64(rhdr + 20);

        /* Validate header invariants */
        if (rec_magic != KIRA_KV_RECORD_MAGIC ||
            (op != KIRA_KV_OP_PUT && op != KIRA_KV_OP_DEL) ||
            key_len == 0U || key_len > KIRA_KV_MAX_KEY_LEN ||
            val_len > KIRA_KV_MAX_VAL_LEN ||
            (op == KIRA_KV_OP_DEL && val_len != 0U)) {
            need_truncate = true;
            break;
        }

        uint64_t payload_len = (uint64_t)key_len + (uint64_t)val_len;
        if (payload_len > remaining - KIRA_KV_REC_HEADER_SIZE) {
            need_truncate = true;
            break;
        }

        uint8_t *key_buf = malloc(key_len);
        if (!key_buf) {
            return KIRA_KV_ERR_NOMEM;
        }
        uint8_t *val_buf = NULL;
        if (val_len > 0U) {
            val_buf = malloc(val_len);
            if (!val_buf) {
                free(key_buf);
                return KIRA_KV_ERR_NOMEM;
            }
        }

        rc = read_exact(kv->fd, key_buf, key_len);
        if (rc == KIRA_KV_OK && val_len > 0U) {
            rc = read_exact(kv->fd, val_buf, val_len);
        }
        if (rc != KIRA_KV_OK) {
            free(key_buf);
            free(val_buf);
            if (rc == KIRA_KV_ERR_CORRUPT) {
                need_truncate = true;
                break;
            }
            return rc;
        }

        /* Verify per-record CRC32 */
        uint32_t calc_crc = 0xFFFFFFFFU;
        calc_crc = crc32_update(calc_crc, rhdr + 8, KIRA_KV_REC_HEADER_SIZE - 8U);
        calc_crc = crc32_update(calc_crc, key_buf, key_len);
        if (val_len > 0U) {
            calc_crc = crc32_update(calc_crc, val_buf, val_len);
        }
        calc_crc ^= 0xFFFFFFFFU;

        if (calc_crc != stored_crc || !key_is_valid(key_buf, key_len)) {
            free(key_buf);
            free(val_buf);
            need_truncate = true;
            break;
        }

        /* Apply verified record to in-memory index */
        if (op == KIRA_KV_OP_PUT) {
            bool existed = false;
            rc = table_put(kv, key_buf, key_len, val_buf, val_len, seq_no, &existed);
            free(key_buf);
            free(val_buf);
            if (rc != KIRA_KV_OK) {
                return rc;
            }
            if (existed) {
                kv->dead_records++;
            }
        } else {
            bool removed = table_del(kv, key_buf, key_len);
            free(key_buf);
            free(val_buf);
            if (removed) {
                kv->dead_records += 2U; /* Superseded PUT + this tombstone */
            } else {
                kv->dead_records++;
            }
        }

        kv->total_records++;
        if (seq_no >= kv->next_seq_no) {
            kv->next_seq_no = seq_no + 1U;
        }
        offset += KIRA_KV_REC_HEADER_SIZE + payload_len;
    }

    if (need_truncate) {
        if (ftruncate(kv->fd, (off_t)offset) != 0) {
            return KIRA_KV_ERR_IO;
        }
        if (fsync(kv->fd) != 0) {
            return KIRA_KV_ERR_IO;
        }
        kv->recovered_truncated_bytes = file_size - offset;
        kv->tail_recovered = true;
    }

    if (lseek(kv->fd, (off_t)offset, SEEK_SET) != (off_t)offset) {
        return KIRA_KV_ERR_IO;
    }
    kv->wal_bytes = offset;
    return KIRA_KV_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API implementation                                                 */
/* ------------------------------------------------------------------------- */

kira_kv_opts_t kira_kv_default_opts(void) {
    kira_kv_opts_t opts;
    opts.sync_on_write = true;
    opts.initial_buckets = KIRA_KV_DEFAULT_BUCKETS;
    return opts;
}

int kira_kv_open(const char *path, const kira_kv_opts_t *opts, kira_kv_t **out_kv) {
    if (!path || path[0] == '\0' || !out_kv) {
        return KIRA_KV_ERR_ARGS;
    }
    size_t plen = strlen(path);
    if (plen >= KIRA_KV_PATH_MAX - 16U) {
        return KIRA_KV_ERR_ARGS;
    }

    kira_kv_opts_t eff = opts ? *opts : kira_kv_default_opts();
    size_t buckets = eff.initial_buckets > 0U
                         ? next_power_of_two(eff.initial_buckets)
                         : KIRA_KV_DEFAULT_BUCKETS;

    kira_kv_t *kv = calloc(1U, sizeof(kira_kv_t));
    if (!kv) {
        return KIRA_KV_ERR_NOMEM;
    }
    kv->fd = -1;
    memcpy(kv->path, path, plen + 1U);
    kv->sync_on_write = eff.sync_on_write;
    kv->next_seq_no = 1U;

    kv->buckets = calloc(buckets, sizeof(kira_kv_entry_t *));
    if (!kv->buckets) {
        free(kv);
        return KIRA_KV_ERR_NOMEM;
    }
    kv->bucket_count = buckets;

    kv->fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (kv->fd < 0) {
        free(kv->buckets);
        free(kv);
        return KIRA_KV_ERR_IO;
    }

    struct stat st;
    if (fstat(kv->fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(kv->fd);
        free(kv->buckets);
        free(kv);
        return KIRA_KV_ERR_IO;
    }

    int rc;
    if (st.st_size == 0) {
        rc = write_wal_header(kv->fd);
        if (rc == KIRA_KV_OK && fsync(kv->fd) != 0) {
            rc = KIRA_KV_ERR_IO;
        }
        if (rc == KIRA_KV_OK) {
            (void)fsync_parent_dir(kv->path);
            kv->wal_bytes = KIRA_KV_HEADER_SIZE;
        }
    } else {
        rc = replay_wal(kv, (uint64_t)st.st_size);
    }

    if (rc != KIRA_KV_OK) {
        table_clear(kv);
        close(kv->fd);
        free(kv->buckets);
        free(kv);
        return rc;
    }

    *out_kv = kv;
    return KIRA_KV_OK;
}

int kira_kv_close(kira_kv_t *kv) {
    if (!kv) {
        return KIRA_KV_OK;
    }
    int rc = KIRA_KV_OK;
    if (kv->fd >= 0) {
        if (fsync(kv->fd) != 0) {
            rc = KIRA_KV_ERR_IO;
        }
        if (close(kv->fd) != 0 && rc == KIRA_KV_OK) {
            rc = KIRA_KV_ERR_IO;
        }
        kv->fd = -1;
    }
    table_clear(kv);
    free(kv->buckets);
    free(kv);
    return rc;
}

int kira_kv_put(kira_kv_t *kv,
                const void *key, size_t key_len,
                const void *val, size_t val_len) {
    if (!kv || !key || key_len == 0U || (!val && val_len > 0U)) {
        return KIRA_KV_ERR_ARGS;
    }
    if (key_len > KIRA_KV_MAX_KEY_LEN || val_len > KIRA_KV_MAX_VAL_LEN) {
        return KIRA_KV_ERR_TOO_LARGE;
    }
    if (!key_is_valid(key, key_len)) {
        return KIRA_KV_ERR_ARGS;
    }

    uint64_t seq_no = kv->next_seq_no;
    uint64_t prev_offset = kv->wal_bytes;
    size_t written = 0U;

    int rc = append_wal_record(kv->fd, KIRA_KV_OP_PUT, seq_no,
                               key, (uint32_t)key_len,
                               val, (uint32_t)val_len,
                               &written);
    if (rc != KIRA_KV_OK) {
        if (ftruncate(kv->fd, (off_t)prev_offset) != 0) { /* rollback best-effort */ }
        (void)lseek(kv->fd, (off_t)prev_offset, SEEK_SET);
        return rc;
    }

    if (kv->sync_on_write && fsync(kv->fd) != 0) {
        if (ftruncate(kv->fd, (off_t)prev_offset) != 0) { /* rollback best-effort */ }
        (void)lseek(kv->fd, (off_t)prev_offset, SEEK_SET);
        return KIRA_KV_ERR_IO;
    }

    bool existed = false;
    rc = table_put(kv, key, (uint32_t)key_len, val, (uint32_t)val_len, seq_no, &existed);
    if (rc != KIRA_KV_OK) {
        if (ftruncate(kv->fd, (off_t)prev_offset) != 0) { /* rollback best-effort */ }
        (void)lseek(kv->fd, (off_t)prev_offset, SEEK_SET);
        if (kv->sync_on_write) {
            (void)fsync(kv->fd);
        }
        return rc;
    }

    kv->next_seq_no = seq_no + 1U;
    kv->wal_bytes += (uint64_t)written;
    kv->total_records++;
    if (existed) {
        kv->dead_records++;
    }
    return KIRA_KV_OK;
}

int kira_kv_get(const kira_kv_t *kv,
                const void *key, size_t key_len,
                void *val_buf, size_t val_buf_cap,
                size_t *out_val_len) {
    if (!kv || !key_is_valid(key, key_len)) {
        return KIRA_KV_ERR_ARGS;
    }
    if (!val_buf && val_buf_cap > 0U) {
        return KIRA_KV_ERR_ARGS;
    }

    uint64_t hash = fnv1a_hash(key, key_len);
    kira_kv_entry_t *e = table_find(kv, key, key_len, hash);
    if (!e) {
        return KIRA_KV_ERR_NOT_FOUND;
    }

    if (out_val_len) {
        *out_val_len = e->val_len;
    }
    if (!val_buf) {
        return out_val_len ? KIRA_KV_OK : KIRA_KV_ERR_ARGS;
    }
    if (val_buf_cap < e->val_len) {
        return KIRA_KV_ERR_BUF_SMALL;
    }
    if (e->val_len > 0U) {
        memcpy(val_buf, e->val, e->val_len);
    }
    return KIRA_KV_OK;
}

int kira_kv_get_alloc(const kira_kv_t *kv,
                      const void *key, size_t key_len,
                      uint8_t **out_val, size_t *out_val_len) {
    if (!kv || !key_is_valid(key, key_len) || !out_val) {
        return KIRA_KV_ERR_ARGS;
    }

    uint64_t hash = fnv1a_hash(key, key_len);
    kira_kv_entry_t *e = table_find(kv, key, key_len, hash);
    if (!e) {
        return KIRA_KV_ERR_NOT_FOUND;
    }

    uint8_t *buf = malloc((size_t)e->val_len + 1U);
    if (!buf) {
        return KIRA_KV_ERR_NOMEM;
    }
    if (e->val_len > 0U) {
        memcpy(buf, e->val, e->val_len);
    }
    buf[e->val_len] = '\0';

    *out_val = buf;
    if (out_val_len) {
        *out_val_len = e->val_len;
    }
    return KIRA_KV_OK;
}

int kira_kv_del(kira_kv_t *kv, const void *key, size_t key_len) {
    if (!kv || !key || key_len == 0U) {
        return KIRA_KV_ERR_ARGS;
    }
    if (key_len > KIRA_KV_MAX_KEY_LEN) {
        return KIRA_KV_ERR_TOO_LARGE;
    }
    if (!key_is_valid(key, key_len)) {
        return KIRA_KV_ERR_ARGS;
    }

    uint64_t hash = fnv1a_hash(key, key_len);
    if (!table_find(kv, key, key_len, hash)) {
        return KIRA_KV_ERR_NOT_FOUND;
    }

    uint64_t seq_no = kv->next_seq_no;
    uint64_t prev_offset = kv->wal_bytes;
    size_t written = 0U;

    int rc = append_wal_record(kv->fd, KIRA_KV_OP_DEL, seq_no,
                               key, (uint32_t)key_len,
                               NULL, 0U, &written);
    if (rc != KIRA_KV_OK) {
        if (ftruncate(kv->fd, (off_t)prev_offset) != 0) { /* rollback best-effort */ }
        (void)lseek(kv->fd, (off_t)prev_offset, SEEK_SET);
        return rc;
    }

    if (kv->sync_on_write && fsync(kv->fd) != 0) {
        if (ftruncate(kv->fd, (off_t)prev_offset) != 0) { /* rollback best-effort */ }
        (void)lseek(kv->fd, (off_t)prev_offset, SEEK_SET);
        return KIRA_KV_ERR_IO;
    }

    (void)table_del(kv, key, key_len);
    kv->next_seq_no = seq_no + 1U;
    kv->wal_bytes += (uint64_t)written;
    kv->total_records++;
    kv->dead_records += 2U;
    return KIRA_KV_OK;
}

bool kira_kv_exists(const kira_kv_t *kv, const void *key, size_t key_len) {
    if (!kv || !key_is_valid(key, key_len)) {
        return false;
    }
    uint64_t hash = fnv1a_hash(key, key_len);
    return table_find(kv, key, key_len, hash) != NULL;
}

/* ------------------------------------------------------------------------- */
/* C-string convenience wrappers                                             */
/* ------------------------------------------------------------------------- */

int kira_kv_put_str(kira_kv_t *kv, const char *key, const char *val) {
    if (!key || !val) {
        return KIRA_KV_ERR_ARGS;
    }
    return kira_kv_put(kv, key, strlen(key), val, strlen(val));
}

int kira_kv_get_str(const kira_kv_t *kv, const char *key, char *buf, size_t buf_cap) {
    if (!kv || !key || !buf || buf_cap == 0U) {
        return KIRA_KV_ERR_ARGS;
    }
    size_t vlen = 0U;
    int rc = kira_kv_get(kv, key, strlen(key), buf, buf_cap - 1U, &vlen);
    if (rc != KIRA_KV_OK) {
        return rc;
    }
    buf[vlen] = '\0';
    return KIRA_KV_OK;
}

int kira_kv_del_str(kira_kv_t *kv, const char *key) {
    if (!key) {
        return KIRA_KV_ERR_ARGS;
    }
    return kira_kv_del(kv, key, strlen(key));
}

/* ------------------------------------------------------------------------- */
/* Atomic WAL compaction                                                     */
/* ------------------------------------------------------------------------- */

static uint64_t g_compact_seq = 0U;

int kira_kv_compact(kira_kv_t *kv) {
    if (!kv) {
        return KIRA_KV_ERR_ARGS;
    }

    char tmp_path[KIRA_KV_PATH_MAX];
    int tmp_fd = -1;
    unsigned long pid = (unsigned long)getpid();
    for (unsigned int attempt = 0U; attempt < 16U; attempt++) {
        uint64_t seq = ++g_compact_seq;
        int n = snprintf(tmp_path, sizeof(tmp_path), "%s.compact.%lu.%llu",
                         kv->path, pid, (unsigned long long)seq);
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
            return KIRA_KV_ERR_ARGS;
        }
        tmp_fd = open(tmp_path,
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      0600);
        if (tmp_fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return KIRA_KV_ERR_IO;
        }
    }
    if (tmp_fd < 0) {
        return KIRA_KV_ERR_IO;
    }
    struct stat tmp_st;
    if (fstat(tmp_fd, &tmp_st) != 0 || !S_ISREG(tmp_st.st_mode)) {
        close(tmp_fd);
        (void)unlink(tmp_path);
        return KIRA_KV_ERR_IO;
    }

    int rc = write_wal_header(tmp_fd);
    uint64_t new_wal_bytes = KIRA_KV_HEADER_SIZE;
    uint64_t new_records = 0U;

    for (size_t i = 0; rc == KIRA_KV_OK && i < kv->bucket_count; i++) {
        for (kira_kv_entry_t *e = kv->buckets[i]; e != NULL; e = e->next) {
            size_t written = 0U;
            rc = append_wal_record(tmp_fd, KIRA_KV_OP_PUT, e->seq_no,
                                   e->key, e->key_len,
                                   e->val, e->val_len,
                                   &written);
            if (rc != KIRA_KV_OK) {
                break;
            }
            new_wal_bytes += (uint64_t)written;
            new_records++;
        }
    }

    if (rc == KIRA_KV_OK && fsync(tmp_fd) != 0) {
        rc = KIRA_KV_ERR_IO;
    }
    if (close(tmp_fd) != 0 && rc == KIRA_KV_OK) {
        rc = KIRA_KV_ERR_IO;
    }

    if (rc != KIRA_KV_OK) {
        (void)unlink(tmp_path);
        return rc;
    }

    /* Atomic swap in the same directory */
    if (rename(tmp_path, kv->path) != 0) {
        (void)unlink(tmp_path);
        return KIRA_KV_ERR_IO;
    }

    if (fsync_parent_dir(kv->path) != KIRA_KV_OK) {
        /* Rename already succeeded; continue to reopen new fd */
    }

    int new_fd = open(kv->path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (new_fd < 0) {
        return KIRA_KV_ERR_IO;
    }
    if (lseek(new_fd, (off_t)new_wal_bytes, SEEK_SET) != (off_t)new_wal_bytes) {
        close(new_fd);
        return KIRA_KV_ERR_IO;
    }

    close(kv->fd);
    kv->fd = new_fd;
    kv->wal_bytes = new_wal_bytes;
    kv->total_records = new_records;
    kv->dead_records = 0U;
    kv->compactions++;
    return KIRA_KV_OK;
}

bool kira_kv_needs_compaction(const kira_kv_t *kv, size_t max_wal_bytes) {
    if (!kv || max_wal_bytes == 0U) {
        return false;
    }
    return kv->wal_bytes > (uint64_t)max_wal_bytes;
}

int kira_kv_sync(kira_kv_t *kv) {
    if (!kv || kv->fd < 0) {
        return KIRA_KV_ERR_ARGS;
    }
    return (fsync(kv->fd) == 0) ? KIRA_KV_OK : KIRA_KV_ERR_IO;
}

int kira_kv_stats(const kira_kv_t *kv, kira_kv_stats_t *out_stats) {
    if (!kv || !out_stats) {
        return KIRA_KV_ERR_ARGS;
    }
    out_stats->key_count = kv->key_count;
    out_stats->wal_bytes = kv->wal_bytes;
    out_stats->total_records = kv->total_records;
    out_stats->live_records = (uint64_t)kv->key_count;
    out_stats->dead_records = kv->dead_records;
    out_stats->compactions = kv->compactions;
    out_stats->recovered_truncated_bytes = kv->recovered_truncated_bytes;
    out_stats->tail_recovered = kv->tail_recovered;
    return KIRA_KV_OK;
}

size_t kira_kv_count(const kira_kv_t *kv) {
    return kv ? kv->key_count : 0U;
}

int kira_kv_foreach(const kira_kv_t *kv, kira_kv_iter_fn fn, void *user_ctx) {
    if (!kv || !fn) {
        return KIRA_KV_ERR_ARGS;
    }
    for (size_t i = 0; i < kv->bucket_count; i++) {
        for (kira_kv_entry_t *e = kv->buckets[i]; e != NULL; e = e->next) {
            int cb_rc = fn(e->key, e->key_len, e->val, e->val_len, user_ctx);
            if (cb_rc != 0) {
                return cb_rc;
            }
        }
    }
    return KIRA_KV_OK;
}

const char *kira_kv_strerror(int err) {
    switch (err) {
        case KIRA_KV_OK:            return "OK";
        case KIRA_KV_ERR_ARGS:      return "Invalid arguments";
        case KIRA_KV_ERR_NOMEM:     return "Out of memory";
        case KIRA_KV_ERR_IO:        return "I/O error";
        case KIRA_KV_ERR_NOT_FOUND: return "Key not found";
        case KIRA_KV_ERR_CORRUPT:   return "Corrupt WAL header or file";
        case KIRA_KV_ERR_TOO_LARGE: return "Key or value exceeds maximum size";
        case KIRA_KV_ERR_BUF_SMALL: return "Output buffer too small";
        default:                    return "Unknown error";
    }
}
