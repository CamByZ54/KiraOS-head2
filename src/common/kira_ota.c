#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "kira_ota.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_OTA_SERIALIZE_BUF_MAX 4096U

static _Atomic uint64_t s_tmp_seq = 0U;

enum {
    OTA_FIELD_MAGIC = 0,
    OTA_FIELD_FORMAT_VERSION,
    OTA_FIELD_ACTIVE_SLOT,
    OTA_FIELD_PENDING_SLOT,
    OTA_FIELD_STATUS,
    OTA_FIELD_SEQUENCE,
    OTA_FIELD_ROLLBACK_COUNT,
    OTA_FIELD_SLOT_A_PRIORITY,
    OTA_FIELD_SLOT_A_TRIES,
    OTA_FIELD_SLOT_A_SUCCESS,
    OTA_FIELD_SLOT_A_VERSION,
    OTA_FIELD_SLOT_A_SHA256,
    OTA_FIELD_SLOT_A_BOOT_COUNT,
    OTA_FIELD_SLOT_A_STAGED_SEQ,
    OTA_FIELD_SLOT_B_PRIORITY,
    OTA_FIELD_SLOT_B_TRIES,
    OTA_FIELD_SLOT_B_SUCCESS,
    OTA_FIELD_SLOT_B_VERSION,
    OTA_FIELD_SLOT_B_SHA256,
    OTA_FIELD_SLOT_B_BOOT_COUNT,
    OTA_FIELD_SLOT_B_STAGED_SEQ,
    OTA_FIELD_REQUIRED_COUNT,
    /* v1-compatible extension fields (always emitted on save, optional on load) */
    OTA_FIELD_LAST_RECOVERY_CODE = OTA_FIELD_REQUIRED_COUNT,
    OTA_FIELD_MIN_SECURITY_EPOCH,
    OTA_FIELD_SLOT_A_SECURITY_EPOCH,
    OTA_FIELD_SLOT_B_SECURITY_EPOCH,
    OTA_FIELD_COUNT
};

#define KIRA_OTA_REQUIRED_FIELDS_MASK ((1U << OTA_FIELD_REQUIRED_COUNT) - 1U)

/* =========================================================================
 * Internal Utilities
 * ========================================================================= */

static bool is_valid_slot(kira_ota_slot_id_t slot) {
    return (slot == SLOT_A) || (slot == SLOT_B);
}

static bool is_valid_version(const char *version) {
    if (!version || version[0] == '\0') {
        return false;
    }
    size_t len = 0U;
    for (const unsigned char *p = (const unsigned char *)version; *p != '\0'; ++p) {
        if (*p < 0x20U || *p == 0x7FU || *p == '=') {
            return false;
        }
        len++;
        if (len >= KIRA_OTA_VERSION_MAX) {
            return false;
        }
    }
    return true;
}

static bool normalize_sha256_hex(const char *src, char out[KIRA_OTA_SHA256_HEX_LEN + 1U]) {
    if (!src || !out) {
        return false;
    }
    size_t len = strlen(src);
    if (len != KIRA_OTA_SHA256_HEX_LEN) {
        return false;
    }
    for (size_t i = 0U; i < KIRA_OTA_SHA256_HEX_LEN; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (!isxdigit(c)) {
            return false;
        }
        out[i] = (char)tolower(c);
    }
    out[KIRA_OTA_SHA256_HEX_LEN] = '\0';
    return true;
}

/* Standard IEEE 802.3 CRC32 (polynomial 0xEDB88320) */
static uint32_t compute_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static int persist_if_bound(const kira_ota_state_t *state) {
    if (state->state_path[0] == '\0') {
        return KIRA_OTA_OK;
    }
    return kira_ota_save(state, state->state_path);
}

static bool parse_u64(const char *s, uint64_t *out) {
    if (!s || *s == '\0' || !out) {
        return false;
    }
    if (*s == '-' || *s == '+' || isspace((unsigned char)*s)) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno == ERANGE || errno != 0 || !end || *end != '\0') {
        return false;
    }
    if (val > UINT64_MAX) {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static bool parse_u32_hex(const char *s, uint32_t *out) {
    if (!s || *s == '\0' || !out) {
        return false;
    }
    size_t len = strlen(s);
    if (len == 0U || len > 8U) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        if (!isxdigit((unsigned char)s[i])) {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(s, &end, 16);
    if (errno == ERANGE || errno != 0 || !end || *end != '\0') {
        return false;
    }
    *out = (uint32_t)val;
    return true;
}

static bool parse_slot_id(const char *s, kira_ota_slot_id_t *out) {
    if (!s || !out) {
        return false;
    }
    if (strcmp(s, "SLOT_A") == 0) {
        *out = SLOT_A;
        return true;
    }
    if (strcmp(s, "SLOT_B") == 0) {
        *out = SLOT_B;
        return true;
    }
    if (strcmp(s, "NONE") == 0) {
        *out = KIRA_OTA_SLOT_NONE;
        return true;
    }
    return false;
}

static void reset_slot(kira_ota_slot_t *slot, kira_ota_slot_id_t id) {
    memset(slot, 0, sizeof(*slot));
    slot->id = id;
    slot->priority = 0U;
    slot->tries_remaining = 0U;
    slot->successful_boot = false;
    slot->boot_count = 0U;
    slot->staged_seq = 0U;
    slot->security_epoch = 0U;
}

static int acquire_state_lock(const char *path, int *out_lock_fd) {
    if (!path || path[0] == '\0' || !out_lock_fd) {
        return KIRA_OTA_ERR_ARGS;
    }
    char lock_path[PATH_MAX];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (ln <= 0 || (size_t)ln >= sizeof(lock_path)) {
        return KIRA_OTA_ERR_IO;
    }

    int lock_fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock_fd < 0) {
        return KIRA_OTA_ERR_IO;
    }

    while (flock(lock_fd, LOCK_EX) != 0) {
        if (errno == EINTR) {
            continue;
        }
        (void)close(lock_fd);
        return KIRA_OTA_ERR_IO;
    }

    *out_lock_fd = lock_fd;
    return KIRA_OTA_OK;
}

static void release_state_lock(int lock_fd) {
    if (lock_fd >= 0) {
        while (flock(lock_fd, LOCK_UN) != 0 && errno == EINTR) {
            /* retry unlock on EINTR */
        }
        (void)close(lock_fd);
    }
}

static bool mark_field_seen(uint32_t *seen_mask, unsigned int field_idx) {
    uint32_t bit = 1U << field_idx;
    if ((*seen_mask & bit) != 0U) {
        return false;
    }
    *seen_mask |= bit;
    return true;
}

/* =========================================================================
 * Public Inspection Helpers
 * ========================================================================= */

bool kira_ota_slot_is_bootable(const kira_ota_slot_t *slot) {
    if (!slot || !is_valid_slot(slot->id)) {
        return false;
    }
    if (slot->priority == 0U) {
        return false;
    }
    return slot->successful_boot || (slot->tries_remaining > 0U);
}

kira_ota_slot_id_t kira_ota_inactive_slot(const kira_ota_state_t *state) {
    if (!state || !is_valid_slot(state->active_slot)) {
        return KIRA_OTA_SLOT_NONE;
    }
    return (state->active_slot == SLOT_A) ? SLOT_B : SLOT_A;
}

const kira_ota_slot_t *kira_ota_get_slot(const kira_ota_state_t *state,
                                         kira_ota_slot_id_t slot) {
    if (!state || !is_valid_slot(slot)) {
        return NULL;
    }
    return &state->slots[(size_t)slot];
}

const char *kira_ota_slot_name(kira_ota_slot_id_t slot) {
    switch (slot) {
        case SLOT_A: return "SLOT_A";
        case SLOT_B: return "SLOT_B";
        default:     return "NONE";
    }
}

const char *kira_ota_status_name(kira_ota_status_t status) {
    switch (status) {
        case KIRA_OTA_STATUS_IDLE:               return "IDLE";
        case KIRA_OTA_STATUS_STAGED:             return "STAGED";
        case KIRA_OTA_STATUS_BOOTING_UNVERIFIED: return "BOOTING_UNVERIFIED";
        case KIRA_OTA_STATUS_COMMITTED:          return "COMMITTED";
        case KIRA_OTA_STATUS_ROLLED_BACK:        return "ROLLED_BACK";
        default:                                 return "UNKNOWN";
    }
}

const char *kira_ota_recovery_str(uint16_t code) {
    switch (code) {
        case KIRA_REC_OK:                  return "OK";
        case KIRA_REC_USER_TRIGGER:        return "USER_TRIGGER";
        case KIRA_REC_FW_HASH_MISMATCH:    return "FW_HASH_MISMATCH";
        case KIRA_REC_ROLLBACK_DENIED:     return "ROLLBACK_DENIED";
        case KIRA_REC_BOOT_LIMIT_EXCEEDED: return "BOOT_LIMIT_EXCEEDED";
        default:                           return "UNKNOWN";
    }
}

/* =========================================================================
 * Initialization & Binding
 * ========================================================================= */

int kira_ota_init(kira_ota_state_t *state,
                  const char *initial_version,
                  const char *initial_sha256_hex) {
    if (!state || !is_valid_version(initial_version)) {
        return KIRA_OTA_ERR_ARGS;
    }

    char normalized_hash[KIRA_OTA_SHA256_HEX_LEN + 1U];
    if (!normalize_sha256_hex(initial_sha256_hex, normalized_hash)) {
        return KIRA_OTA_ERR_INVALID_HASH;
    }

    memset(state, 0, sizeof(*state));
    state->magic = KIRA_OTA_MAGIC;
    state->format_version = KIRA_OTA_FORMAT_VERSION;

    reset_slot(&state->slots[SLOT_A], SLOT_A);
    reset_slot(&state->slots[SLOT_B], SLOT_B);

    state->slots[SLOT_A].priority = KIRA_OTA_MAX_PRIORITY;
    state->slots[SLOT_A].tries_remaining = 0U;
    state->slots[SLOT_A].successful_boot = true;
    state->slots[SLOT_A].boot_count = 1U;
    state->slots[SLOT_A].staged_seq = 1U;
    state->slots[SLOT_A].security_epoch = 0U;
    memcpy(state->slots[SLOT_A].version, initial_version, strlen(initial_version) + 1U);
    memcpy(state->slots[SLOT_A].expected_sha256, normalized_hash, KIRA_OTA_SHA256_HEX_LEN + 1U);

    state->active_slot = SLOT_A;
    state->pending_slot = KIRA_OTA_SLOT_NONE;
    state->status = KIRA_OTA_STATUS_COMMITTED;
    state->sequence = 1U;
    state->rollback_count = 0U;
    state->state_path[0] = '\0';
    state->last_recovery_code = (uint16_t)KIRA_REC_OK;
    state->min_security_epoch = 0U;

    return KIRA_OTA_OK;
}

int kira_ota_bind_path(kira_ota_state_t *state, const char *path) {
    if (!state) {
        return KIRA_OTA_ERR_ARGS;
    }
    if (!path || path[0] == '\0') {
        state->state_path[0] = '\0';
        return KIRA_OTA_OK;
    }
    size_t len = strlen(path);
    /* Reserve room for ".tmp" suffix during atomic saves */
    if (len + 5U > KIRA_OTA_PATH_MAX) {
        return KIRA_OTA_ERR_ARGS;
    }
    memcpy(state->state_path, path, len + 1U);
    return KIRA_OTA_OK;
}

/* =========================================================================
 * Atomic State Persistence
 * ========================================================================= */

static int kira_ota_save_unlocked(const kira_ota_state_t *state, const char *path) {
    if (!state || !path || path[0] == '\0') {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC || state->format_version != KIRA_OTA_FORMAT_VERSION) {
        return KIRA_OTA_ERR_STATE;
    }

    size_t path_len = strlen(path);
    if (path_len + 5U > KIRA_OTA_PATH_MAX) {
        return KIRA_OTA_ERR_ARGS;
    }

    char payload[KIRA_OTA_SERIALIZE_BUF_MAX];
    int n = snprintf(
        payload, sizeof(payload),
        "magic=%08" PRIX32 "\n"
        "format_version=%" PRIu32 "\n"
        "active_slot=%s\n"
        "pending_slot=%s\n"
        "status=%u\n"
        "sequence=%" PRIu32 "\n"
        "rollback_count=%" PRIu32 "\n"
        "last_recovery_code=%u\n"
        "min_security_epoch=%" PRIu64 "\n"
        "slot_a.priority=%u\n"
        "slot_a.tries_remaining=%u\n"
        "slot_a.successful_boot=%u\n"
        "slot_a.version=%s\n"
        "slot_a.expected_sha256=%s\n"
        "slot_a.boot_count=%" PRIu64 "\n"
        "slot_a.staged_seq=%" PRIu64 "\n"
        "slot_a.security_epoch=%" PRIu64 "\n"
        "slot_b.priority=%u\n"
        "slot_b.tries_remaining=%u\n"
        "slot_b.successful_boot=%u\n"
        "slot_b.version=%s\n"
        "slot_b.expected_sha256=%s\n"
        "slot_b.boot_count=%" PRIu64 "\n"
        "slot_b.staged_seq=%" PRIu64 "\n"
        "slot_b.security_epoch=%" PRIu64 "\n",
        state->magic,
        state->format_version,
        kira_ota_slot_name(state->active_slot),
        kira_ota_slot_name(state->pending_slot),
        (unsigned int)state->status,
        state->sequence,
        state->rollback_count,
        (unsigned int)state->last_recovery_code,
        state->min_security_epoch,
        (unsigned int)state->slots[SLOT_A].priority,
        (unsigned int)state->slots[SLOT_A].tries_remaining,
        state->slots[SLOT_A].successful_boot ? 1U : 0U,
        state->slots[SLOT_A].version,
        state->slots[SLOT_A].expected_sha256,
        state->slots[SLOT_A].boot_count,
        state->slots[SLOT_A].staged_seq,
        state->slots[SLOT_A].security_epoch,
        (unsigned int)state->slots[SLOT_B].priority,
        (unsigned int)state->slots[SLOT_B].tries_remaining,
        state->slots[SLOT_B].successful_boot ? 1U : 0U,
        state->slots[SLOT_B].version,
        state->slots[SLOT_B].expected_sha256,
        state->slots[SLOT_B].boot_count,
        state->slots[SLOT_B].staged_seq,
        state->slots[SLOT_B].security_epoch
    );

    if (n <= 0 || (size_t)n >= sizeof(payload)) {
        return KIRA_OTA_ERR_IO;
    }

    uint32_t crc = compute_crc32((const uint8_t *)payload, (size_t)n);

    char footer[32];
    int fn = snprintf(footer, sizeof(footer), "crc32=%08" PRIx32 "\n", crc);
    if (fn <= 0 || (size_t)fn >= sizeof(footer)) {
        return KIRA_OTA_ERR_IO;
    }

    char tmp_path[PATH_MAX];
    int fd = -1;
    pid_t pid = getpid();

    for (unsigned int attempt = 0U; attempt < 64U; ++attempt) {
        uint64_t seq = atomic_fetch_add_explicit(&s_tmp_seq, 1U, memory_order_relaxed) + 1U;
        int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%" PRIu64,
                          path, (long)pid, seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
            return KIRA_OTA_ERR_IO;
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return KIRA_OTA_ERR_IO;
        }
    }
    if (fd < 0) {
        return KIRA_OTA_ERR_IO;
    }

    bool write_ok = true;
    const char *chunks[2] = { payload, footer };
    size_t chunk_lens[2] = { (size_t)n, (size_t)fn };
    for (size_t c = 0U; c < 2U && write_ok; ++c) {
        size_t off = 0U;
        while (off < chunk_lens[c]) {
            ssize_t w = write(fd, chunks[c] + off, chunk_lens[c] - off);
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                write_ok = false;
                break;
            }
            if (w == 0) {
                write_ok = false;
                break;
            }
            off += (size_t)w;
        }
    }

    if (write_ok) {
        while (fsync(fd) != 0) {
            if (errno != EINTR) {
                write_ok = false;
                break;
            }
        }
    }

    if (close(fd) != 0) {
        write_ok = false;
    }

    if (!write_ok) {
        (void)unlink(tmp_path);
        return KIRA_OTA_ERR_IO;
    }

    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        return KIRA_OTA_ERR_IO;
    }

    /* fsync parent directory for crash-consistent rename durability */
    char dir_path[PATH_MAX];
    const char *slash = strrchr(path, '/');
    if (!slash) {
        dir_path[0] = '.';
        dir_path[1] = '\0';
    } else if (slash == path) {
        dir_path[0] = '/';
        dir_path[1] = '\0';
    } else {
        size_t dir_len = (size_t)(slash - path);
        if (dir_len >= sizeof(dir_path)) {
            return KIRA_OTA_ERR_IO;
        }
        memcpy(dir_path, path, dir_len);
        dir_path[dir_len] = '\0';
    }

    int dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        return KIRA_OTA_ERR_IO;
    }
    int dir_sync_rc = 0;
    while (fsync(dir_fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        if (errno == EINVAL || errno == EOPNOTSUPP || errno == EROFS) {
            break;
        }
        dir_sync_rc = -1;
        break;
    }
    (void)close(dir_fd);
    if (dir_sync_rc != 0) {
        return KIRA_OTA_ERR_IO;
    }

    return KIRA_OTA_OK;
}

int kira_ota_save(const kira_ota_state_t *state, const char *path) {
    if (!state || !path || path[0] == '\0') {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC || state->format_version != KIRA_OTA_FORMAT_VERSION) {
        return KIRA_OTA_ERR_STATE;
    }
    if (strlen(path) + 5U > KIRA_OTA_PATH_MAX) {
        return KIRA_OTA_ERR_ARGS;
    }

    int lock_fd = -1;
    int lock_rc = acquire_state_lock(path, &lock_fd);
    if (lock_rc != KIRA_OTA_OK) {
        return lock_rc;
    }

    int rc = kira_ota_save_unlocked(state, path);
    release_state_lock(lock_fd);
    return rc;
}

static int apply_kv_field(kira_ota_state_t *st,
                          const char *key,
                          const char *val,
                          uint32_t *seen_mask) {
    uint64_t u64 = 0U;
    uint32_t u32 = 0U;

    if (strcmp(key, "magic") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_MAGIC)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u32_hex(val, &u32) || u32 != KIRA_OTA_MAGIC) {
            return KIRA_OTA_ERR_CORRUPT;
        }
        st->magic = u32;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "format_version") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_FORMAT_VERSION)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 != KIRA_OTA_FORMAT_VERSION) {
            return KIRA_OTA_ERR_CORRUPT;
        }
        st->format_version = (uint32_t)u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "active_slot") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_ACTIVE_SLOT)) {
            return KIRA_OTA_ERR_PARSE;
        }
        kira_ota_slot_id_t slot = KIRA_OTA_SLOT_NONE;
        if (!parse_slot_id(val, &slot) || !is_valid_slot(slot)) {
            return KIRA_OTA_ERR_PARSE;
        }
        st->active_slot = slot;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "pending_slot") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_PENDING_SLOT)) {
            return KIRA_OTA_ERR_PARSE;
        }
        kira_ota_slot_id_t slot = KIRA_OTA_SLOT_NONE;
        if (!parse_slot_id(val, &slot)) {
            return KIRA_OTA_ERR_PARSE;
        }
        st->pending_slot = slot;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "status") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_STATUS)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 > (uint64_t)KIRA_OTA_STATUS_ROLLED_BACK) {
            return KIRA_OTA_ERR_PARSE;
        }
        st->status = (kira_ota_status_t)u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "sequence") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_SEQUENCE)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 > UINT32_MAX) {
            return KIRA_OTA_ERR_PARSE;
        }
        st->sequence = (uint32_t)u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "rollback_count") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_ROLLBACK_COUNT)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 > UINT32_MAX) {
            return KIRA_OTA_ERR_PARSE;
        }
        st->rollback_count = (uint32_t)u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "last_recovery_code") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_LAST_RECOVERY_CODE)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 > UINT16_MAX) {
            return KIRA_OTA_ERR_PARSE;
        }
        st->last_recovery_code = (uint16_t)u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(key, "min_security_epoch") == 0) {
        if (!mark_field_seen(seen_mask, OTA_FIELD_MIN_SECURITY_EPOCH)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64)) {
            return KIRA_OTA_ERR_PARSE;
        }
        st->min_security_epoch = u64;
        return KIRA_OTA_OK;
    }

    kira_ota_slot_t *slot = NULL;
    const char *subkey = NULL;
    unsigned int slot_base = 0U;
    unsigned int epoch_field = 0U;
    if (strncmp(key, "slot_a.", 7U) == 0) {
        slot = &st->slots[SLOT_A];
        subkey = key + 7U;
        slot_base = OTA_FIELD_SLOT_A_PRIORITY;
        epoch_field = OTA_FIELD_SLOT_A_SECURITY_EPOCH;
    } else if (strncmp(key, "slot_b.", 7U) == 0) {
        slot = &st->slots[SLOT_B];
        subkey = key + 7U;
        slot_base = OTA_FIELD_SLOT_B_PRIORITY;
        epoch_field = OTA_FIELD_SLOT_B_SECURITY_EPOCH;
    } else {
        return KIRA_OTA_ERR_PARSE;
    }

    if (strcmp(subkey, "priority") == 0) {
        if (!mark_field_seen(seen_mask, slot_base + 0U)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 > KIRA_OTA_MAX_PRIORITY) {
            return KIRA_OTA_ERR_PARSE;
        }
        slot->priority = (uint8_t)u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(subkey, "tries_remaining") == 0) {
        if (!mark_field_seen(seen_mask, slot_base + 1U)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 > KIRA_OTA_MAX_TRIES) {
            return KIRA_OTA_ERR_PARSE;
        }
        slot->tries_remaining = (uint8_t)u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(subkey, "successful_boot") == 0) {
        if (!mark_field_seen(seen_mask, slot_base + 2U)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64) || u64 > 1U) {
            return KIRA_OTA_ERR_PARSE;
        }
        slot->successful_boot = (u64 == 1U);
        return KIRA_OTA_OK;
    }
    if (strcmp(subkey, "version") == 0) {
        if (!mark_field_seen(seen_mask, slot_base + 3U)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (val[0] == '\0') {
            slot->version[0] = '\0';
            return KIRA_OTA_OK;
        }
        if (!is_valid_version(val)) {
            return KIRA_OTA_ERR_PARSE;
        }
        memcpy(slot->version, val, strlen(val) + 1U);
        return KIRA_OTA_OK;
    }
    if (strcmp(subkey, "expected_sha256") == 0) {
        if (!mark_field_seen(seen_mask, slot_base + 4U)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (val[0] == '\0') {
            slot->expected_sha256[0] = '\0';
            return KIRA_OTA_OK;
        }
        if (!normalize_sha256_hex(val, slot->expected_sha256)) {
            return KIRA_OTA_ERR_INVALID_HASH;
        }
        return KIRA_OTA_OK;
    }
    if (strcmp(subkey, "boot_count") == 0) {
        if (!mark_field_seen(seen_mask, slot_base + 5U)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64)) {
            return KIRA_OTA_ERR_PARSE;
        }
        slot->boot_count = u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(subkey, "staged_seq") == 0) {
        if (!mark_field_seen(seen_mask, slot_base + 6U)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64)) {
            return KIRA_OTA_ERR_PARSE;
        }
        slot->staged_seq = u64;
        return KIRA_OTA_OK;
    }
    if (strcmp(subkey, "security_epoch") == 0) {
        if (!mark_field_seen(seen_mask, epoch_field)) {
            return KIRA_OTA_ERR_PARSE;
        }
        if (!parse_u64(val, &u64)) {
            return KIRA_OTA_ERR_PARSE;
        }
        slot->security_epoch = u64;
        return KIRA_OTA_OK;
    }

    return KIRA_OTA_ERR_PARSE;
}

static int kira_ota_load_internal(kira_ota_state_t *state,
                                  const char *path,
                                  bool *out_not_found) {
    if (out_not_found) {
        *out_not_found = false;
    }
    if (!state || !path || path[0] == '\0') {
        return KIRA_OTA_ERR_ARGS;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (out_not_found && errno == ENOENT) {
            *out_not_found = true;
        }
        return KIRA_OTA_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return KIRA_OTA_ERR_IO;
    }

    char buf[KIRA_OTA_SERIALIZE_BUF_MAX];
    size_t total = 0U;
    bool read_err = false;
    bool eof_reached = false;
    for (;;) {
        if (total >= sizeof(buf) - 1U) {
            char extra = 0;
            ssize_t r = read(fd, &extra, 1U);
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                read_err = true;
            } else if (r == 0) {
                eof_reached = true;
            }
            break;
        }
        ssize_t r = read(fd, buf + total, (sizeof(buf) - 1U) - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            read_err = true;
            break;
        }
        if (r == 0) {
            eof_reached = true;
            break;
        }
        total += (size_t)r;
    }
    (void)close(fd);

    if (read_err || !eof_reached || total == 0U) {
        return KIRA_OTA_ERR_IO;
    }
    if (memchr(buf, '\0', total) != NULL) {
        return KIRA_OTA_ERR_CORRUPT;
    }
    buf[total] = '\0';

    /* Locate CRC32 footer and reject any trailing garbage after it */
    const char *crc_tag = "\ncrc32=";
    char *crc_pos = strstr(buf, crc_tag);
    if (!crc_pos) {
        return KIRA_OTA_ERR_CORRUPT;
    }

    size_t payload_len = (size_t)(crc_pos - buf) + 1U; /* Include trailing '\n' of payload */
    char *crc_val = crc_pos + strlen(crc_tag);
    char *crc_end = strchr(crc_val, '\n');
    if (!crc_end || (size_t)(crc_end - buf) + 1U != total) {
        return KIRA_OTA_ERR_CORRUPT;
    }
    *crc_end = '\0';

    uint32_t expected_crc = 0U;
    if (!parse_u32_hex(crc_val, &expected_crc)) {
        return KIRA_OTA_ERR_CORRUPT;
    }

    uint32_t actual_crc = compute_crc32((const uint8_t *)buf, payload_len);
    if (actual_crc != expected_crc) {
        return KIRA_OTA_ERR_CORRUPT;
    }

    kira_ota_state_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    reset_slot(&tmp.slots[SLOT_A], SLOT_A);
    reset_slot(&tmp.slots[SLOT_B], SLOT_B);
    tmp.active_slot = KIRA_OTA_SLOT_NONE;
    tmp.pending_slot = KIRA_OTA_SLOT_NONE;
    tmp.last_recovery_code = (uint16_t)KIRA_REC_OK;
    tmp.min_security_epoch = 0U;

    /* Parse payload lines with duplicate-key detection */
    buf[payload_len] = '\0';
    char *cursor = buf;
    size_t fields_parsed = 0U;
    uint32_t seen_mask = 0U;

    while (*cursor != '\0') {
        char *nl = strchr(cursor, '\n');
        if (!nl) {
            return KIRA_OTA_ERR_PARSE;
        }
        *nl = '\0';

        char *eq = strchr(cursor, '=');
        if (!eq) {
            return KIRA_OTA_ERR_PARSE;
        }
        *eq = '\0';

        const char *key = cursor;
        const char *val = eq + 1;
        int rc = apply_kv_field(&tmp, key, val, &seen_mask);
        if (rc != KIRA_OTA_OK) {
            return rc;
        }
        fields_parsed++;
        cursor = nl + 1;
    }

    if (fields_parsed < OTA_FIELD_REQUIRED_COUNT ||
        fields_parsed > OTA_FIELD_COUNT ||
        (seen_mask & KIRA_OTA_REQUIRED_FIELDS_MASK) != KIRA_OTA_REQUIRED_FIELDS_MASK ||
        tmp.magic != KIRA_OTA_MAGIC ||
        tmp.format_version != KIRA_OTA_FORMAT_VERSION ||
        !is_valid_slot(tmp.active_slot)) {
        return KIRA_OTA_ERR_CORRUPT;
    }

    int bind_rc = kira_ota_bind_path(&tmp, path);
    if (bind_rc != KIRA_OTA_OK) {
        return bind_rc;
    }

    *state = tmp;
    return KIRA_OTA_OK;
}

int kira_ota_load(kira_ota_state_t *state, const char *path) {
    return kira_ota_load_internal(state, path, NULL);
}

/* =========================================================================
 * Anti-Rollback & C10 Recovery Helpers
 * ========================================================================= */

int kira_ota_set_min_security_epoch(kira_ota_state_t *state,
                                    uint64_t new_min_epoch) {
    if (!state) {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC ||
        state->format_version != KIRA_OTA_FORMAT_VERSION) {
        return KIRA_OTA_ERR_STATE;
    }

    if (new_min_epoch < state->min_security_epoch) {
        state->last_recovery_code = (uint16_t)KIRA_REC_ROLLBACK_DENIED;
        (void)persist_if_bound(state);
        return KIRA_OTA_ERR_ROLLBACK_DENIED;
    }

    if (new_min_epoch == state->min_security_epoch) {
        return KIRA_OTA_OK;
    }

    kira_ota_state_t next = *state;
    next.min_security_epoch = new_min_epoch;
    next.sequence++;

    int save_rc = persist_if_bound(&next);
    if (save_rc != KIRA_OTA_OK) {
        return save_rc;
    }

    *state = next;
    return KIRA_OTA_OK;
}

int kira_ota_check_nv_floor(uint64_t candidate_epoch, uint64_t nv_floor_epoch) {
    if (candidate_epoch > 0U && candidate_epoch >= nv_floor_epoch) {
        return 0;
    }
    return -1;
}

int kira_ota_anti_rollback_status(bool tpm_present,
                                  uint32_t nv_floor,
                                  uint32_t cur_epoch,
                                  char *out,
                                  size_t out_cap) {
    if (!out || out_cap == 0U) {
        return -1;
    }

    const char *status_str = NULL;
    int rc = 0;

    if (!tpm_present) {
        status_str = "degraded (no-tpm)";
        rc = 0;
    } else if (cur_epoch < nv_floor) {
        status_str = "rollback_denied";
        rc = -1;
    } else {
        status_str = "enforced";
        rc = 0;
    }

    size_t needed = strlen(status_str) + 1U;
    if (out_cap < needed) {
        out[0] = '\0';
        return -1;
    }

    memcpy(out, status_str, needed);
    return rc;
}

int kira_ota_record_recovery(kira_ota_state_t *state, uint16_t code) {
    if (!state) {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC ||
        state->format_version != KIRA_OTA_FORMAT_VERSION) {
        return KIRA_OTA_ERR_STATE;
    }

    kira_ota_state_t next = *state;
    next.last_recovery_code = code;

    int save_rc = persist_if_bound(&next);
    if (save_rc != KIRA_OTA_OK) {
        return save_rc;
    }

    *state = next;
    return KIRA_OTA_OK;
}

/* =========================================================================
 * Core A/B OTA State Machine
 * ========================================================================= */

int kira_ota_stage_update_with_epoch(kira_ota_state_t *state,
                                     const char *version,
                                     const char *expected_sha256_hex,
                                     uint8_t max_tries,
                                     uint64_t new_epoch,
                                     kira_ota_slot_id_t *out_target_slot) {
    if (!state || !is_valid_version(version)) {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC || !is_valid_slot(state->active_slot)) {
        return KIRA_OTA_ERR_STATE;
    }
    if (!state->slots[state->active_slot].successful_boot) {
        return KIRA_OTA_ERR_STATE;
    }

    uint8_t tries = (max_tries == 0U) ? KIRA_OTA_DEFAULT_TRIES : max_tries;
    if (tries > KIRA_OTA_MAX_TRIES) {
        return KIRA_OTA_ERR_ARGS;
    }

    char normalized_hash[KIRA_OTA_SHA256_HEX_LEN + 1U];
    if (!normalize_sha256_hex(expected_sha256_hex, normalized_hash)) {
        return KIRA_OTA_ERR_INVALID_HASH;
    }

    /* Enforce monotonic anti-rollback security epoch floor */
    if (new_epoch < state->min_security_epoch) {
        state->last_recovery_code = (uint16_t)KIRA_REC_ROLLBACK_DENIED;
        (void)persist_if_bound(state);
        return KIRA_OTA_ERR_ROLLBACK_DENIED;
    }

    kira_ota_slot_id_t target_id = kira_ota_inactive_slot(state);
    if (!is_valid_slot(target_id)) {
        return KIRA_OTA_ERR_INVALID_SLOT;
    }

    kira_ota_state_t next = *state;
    kira_ota_slot_t *active = &next.slots[next.active_slot];
    kira_ota_slot_t *target = &next.slots[target_id];

    /* Keep active slot intact as verified fallback, strictly below new target priority */
    if (active->priority >= KIRA_OTA_MAX_PRIORITY) {
        active->priority = KIRA_OTA_MAX_PRIORITY - 1U;
    }

    next.sequence++;

    target->id = target_id;
    target->priority = KIRA_OTA_MAX_PRIORITY;
    target->tries_remaining = tries;
    target->successful_boot = false;
    target->boot_count = 0U;
    target->staged_seq = next.sequence;
    target->security_epoch = new_epoch;
    memcpy(target->version, version, strlen(version) + 1U);
    memcpy(target->expected_sha256, normalized_hash, KIRA_OTA_SHA256_HEX_LEN + 1U);

    next.pending_slot = target_id;
    next.status = KIRA_OTA_STATUS_STAGED;

    int save_rc = persist_if_bound(&next);
    if (save_rc != KIRA_OTA_OK) {
        return save_rc;
    }

    *state = next;
    if (out_target_slot) {
        *out_target_slot = target_id;
    }
    return KIRA_OTA_OK;
}

int kira_ota_stage_update(kira_ota_state_t *state,
                          const char *version,
                          const char *expected_sha256_hex,
                          uint8_t max_tries,
                          kira_ota_slot_id_t *out_target_slot) {
    if (!state) {
        return KIRA_OTA_ERR_ARGS;
    }
    return kira_ota_stage_update_with_epoch(state, version, expected_sha256_hex,
                                            max_tries, state->min_security_epoch,
                                            out_target_slot);
}

int kira_ota_select_boot_slot(kira_ota_state_t *state,
                              kira_ota_slot_id_t *out_slot) {
    if (!state) {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC) {
        return KIRA_OTA_ERR_STATE;
    }

    kira_ota_state_t next = *state;
    bool boot_limit_exceeded = false;
    bool rollback_denied = false;

    /* Enforce anti-rollback epoch floor and demote exhausted unverified slots */
    for (size_t i = 0U; i < KIRA_OTA_SLOT_COUNT; ++i) {
        kira_ota_slot_t *s = &next.slots[i];
        if (s->priority > 0U && s->security_epoch < next.min_security_epoch) {
            s->priority = 0U;
            s->tries_remaining = 0U;
            s->successful_boot = false;
            rollback_denied = true;
            if (next.pending_slot == s->id) {
                next.pending_slot = KIRA_OTA_SLOT_NONE;
            }
        } else if (s->priority > 0U && !s->successful_boot && s->tries_remaining == 0U) {
            s->priority = 0U;
            boot_limit_exceeded = true;
            if (next.pending_slot == s->id) {
                next.pending_slot = KIRA_OTA_SLOT_NONE;
            }
        }
    }

    bool a_ok = kira_ota_slot_is_bootable(&next.slots[SLOT_A]);
    bool b_ok = kira_ota_slot_is_bootable(&next.slots[SLOT_B]);

    if (!a_ok && !b_ok) {
        if (rollback_denied) {
            state->last_recovery_code = (uint16_t)KIRA_REC_ROLLBACK_DENIED;
            (void)persist_if_bound(state);
            return KIRA_OTA_ERR_ROLLBACK_DENIED;
        }
        if (boot_limit_exceeded) {
            state->last_recovery_code = (uint16_t)KIRA_REC_BOOT_LIMIT_EXCEEDED;
            (void)persist_if_bound(state);
        }
        return KIRA_OTA_ERR_NO_BOOTABLE_SLOT;
    }

    kira_ota_slot_id_t chosen_id = SLOT_A;
    if (a_ok && !b_ok) {
        chosen_id = SLOT_A;
    } else if (!a_ok && b_ok) {
        chosen_id = SLOT_B;
    } else {
        const kira_ota_slot_t *sa = &next.slots[SLOT_A];
        const kira_ota_slot_t *sb = &next.slots[SLOT_B];
        if (sa->priority > sb->priority) {
            chosen_id = SLOT_A;
        } else if (sb->priority > sa->priority) {
            chosen_id = SLOT_B;
        } else if (sa->successful_boot != sb->successful_boot) {
            chosen_id = sa->successful_boot ? SLOT_A : SLOT_B;
        } else {
            chosen_id = is_valid_slot(next.active_slot) ? next.active_slot : SLOT_A;
        }
    }

    bool rolled_back = rollback_denied || boot_limit_exceeded;
    if (rollback_denied) {
        next.last_recovery_code = (uint16_t)KIRA_REC_ROLLBACK_DENIED;
    } else if (boot_limit_exceeded) {
        next.last_recovery_code = (uint16_t)KIRA_REC_BOOT_LIMIT_EXCEEDED;
    }

    kira_ota_slot_t *chosen = &next.slots[chosen_id];
    next.sequence++;
    next.active_slot = chosen_id;
    chosen->boot_count++;

    if (!chosen->successful_boot) {
        /* Consume one boot attempt; if this boot fails, next reboot rolls back */
        if (chosen->tries_remaining > 0U) {
            chosen->tries_remaining--;
        }
        next.status = KIRA_OTA_STATUS_BOOTING_UNVERIFIED;
    } else {
        if (rolled_back) {
            chosen->priority = KIRA_OTA_MAX_PRIORITY;
            next.rollback_count++;
            next.pending_slot = KIRA_OTA_SLOT_NONE;
            next.status = KIRA_OTA_STATUS_ROLLED_BACK;
        } else {
            next.status = KIRA_OTA_STATUS_COMMITTED;
        }
    }

    int save_rc = persist_if_bound(&next);
    if (save_rc != KIRA_OTA_OK) {
        return save_rc;
    }

    *state = next;
    if (out_slot) {
        *out_slot = chosen_id;
    }
    return KIRA_OTA_OK;
}

int kira_ota_mark_boot_successful(kira_ota_state_t *state) {
    if (!state) {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC ||
        state->format_version != KIRA_OTA_FORMAT_VERSION ||
        !is_valid_slot(state->active_slot)) {
        return KIRA_OTA_ERR_STATE;
    }

    const kira_ota_slot_t *cur = &state->slots[state->active_slot];
    if (state->status != KIRA_OTA_STATUS_BOOTING_UNVERIFIED ||
        cur->priority == 0U ||
        cur->expected_sha256[0] == '\0' ||
        strlen(cur->expected_sha256) != KIRA_OTA_SHA256_HEX_LEN) {
        return KIRA_OTA_ERR_STATE;
    }

    if (cur->security_epoch < state->min_security_epoch) {
        state->last_recovery_code = (uint16_t)KIRA_REC_ROLLBACK_DENIED;
        (void)persist_if_bound(state);
        return KIRA_OTA_ERR_ROLLBACK_DENIED;
    }

    kira_ota_state_t next = *state;
    kira_ota_slot_t *active = &next.slots[next.active_slot];

    active->successful_boot = true;
    active->tries_remaining = 0U;
    active->priority = KIRA_OTA_MAX_PRIORITY;

    /* Monotonically ratchet anti-rollback floor forward on verified boot commit */
    if (active->security_epoch > next.min_security_epoch) {
        next.min_security_epoch = active->security_epoch;
    }

    kira_ota_slot_t *other = &next.slots[(next.active_slot == SLOT_A) ? SLOT_B : SLOT_A];
    if (other->priority >= KIRA_OTA_MAX_PRIORITY) {
        other->priority = KIRA_OTA_MAX_PRIORITY - 1U;
    }

    next.pending_slot = KIRA_OTA_SLOT_NONE;
    next.status = KIRA_OTA_STATUS_COMMITTED;
    next.last_recovery_code = (uint16_t)KIRA_REC_OK;
    next.sequence++;

    int save_rc = persist_if_bound(&next);
    if (save_rc != KIRA_OTA_OK) {
        return save_rc;
    }

    *state = next;
    return KIRA_OTA_OK;
}

int kira_ota_commit_if_stable(const char *state_path,
                              uint64_t uptime_sec,
                              uint64_t min_stable_sec) {
    if (!state_path || state_path[0] == '\0') {
        return KIRA_OTA_ERR_ARGS;
    }
    if (uptime_sec < min_stable_sec) {
        return 0;
    }

    struct stat sb;
    if (lstat(state_path, &sb) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return KIRA_OTA_ERR_IO;
    }

    int lock_fd = -1;
    int lock_rc = acquire_state_lock(state_path, &lock_fd);
    if (lock_rc != KIRA_OTA_OK) {
        return lock_rc;
    }

    kira_ota_state_t st;
    bool not_found = false;
    int load_rc = kira_ota_load_internal(&st, state_path, &not_found);
    if (not_found) {
        release_state_lock(lock_fd);
        return 0;
    }
    if (load_rc != KIRA_OTA_OK) {
        release_state_lock(lock_fd);
        return load_rc;
    }

    if (!is_valid_slot(st.active_slot)) {
        release_state_lock(lock_fd);
        return KIRA_OTA_ERR_STATE;
    }

    if (st.slots[st.active_slot].successful_boot) {
        release_state_lock(lock_fd);
        return 0;
    }

    /* Unbind before calling mark_boot_successful so we persist under our held lock */
    st.state_path[0] = '\0';
    int mark_rc = kira_ota_mark_boot_successful(&st);
    if (mark_rc != KIRA_OTA_OK) {
        if (mark_rc == KIRA_OTA_ERR_ROLLBACK_DENIED) {
            (void)kira_ota_save_unlocked(&st, state_path);
        }
        release_state_lock(lock_fd);
        return mark_rc;
    }

    int save_rc = kira_ota_save_unlocked(&st, state_path);
    release_state_lock(lock_fd);
    if (save_rc != KIRA_OTA_OK) {
        return save_rc;
    }

    return 1;
}

int kira_ota_force_rollback(kira_ota_state_t *state,
                            kira_ota_slot_id_t *out_slot) {
    if (!state) {
        return KIRA_OTA_ERR_ARGS;
    }
    if (state->magic != KIRA_OTA_MAGIC || !is_valid_slot(state->active_slot)) {
        return KIRA_OTA_ERR_STATE;
    }

    kira_ota_slot_id_t fallback_id = kira_ota_inactive_slot(state);
    if (!kira_ota_slot_is_bootable(&state->slots[fallback_id])) {
        return KIRA_OTA_ERR_NO_BOOTABLE_SLOT;
    }

    /* Reject manual rollback to a slot below the anti-rollback security epoch floor */
    if (state->slots[fallback_id].security_epoch < state->min_security_epoch) {
        state->last_recovery_code = (uint16_t)KIRA_REC_ROLLBACK_DENIED;
        (void)persist_if_bound(state);
        return KIRA_OTA_ERR_ROLLBACK_DENIED;
    }

    kira_ota_state_t next = *state;
    kira_ota_slot_t *current = &next.slots[next.active_slot];
    kira_ota_slot_t *fallback = &next.slots[fallback_id];

    current->priority = 0U;
    current->tries_remaining = 0U;
    current->successful_boot = false;

    fallback->priority = KIRA_OTA_MAX_PRIORITY;
    next.active_slot = fallback_id;
    next.pending_slot = KIRA_OTA_SLOT_NONE;
    next.rollback_count++;
    next.sequence++;
    next.status = KIRA_OTA_STATUS_ROLLED_BACK;
    next.last_recovery_code = (uint16_t)KIRA_REC_USER_TRIGGER;

    int save_rc = persist_if_bound(&next);
    if (save_rc != KIRA_OTA_OK) {
        return save_rc;
    }

    *state = next;
    if (out_slot) {
        *out_slot = fallback_id;
    }
    return KIRA_OTA_OK;
}

int kira_ota_verify_slot_hash(const kira_ota_state_t *state,
                              kira_ota_slot_id_t slot,
                              const char *actual_sha256_hex) {
    if (!state || !is_valid_slot(slot)) {
        return KIRA_OTA_ERR_ARGS;
    }

    char normalized[KIRA_OTA_SHA256_HEX_LEN + 1U];
    if (!normalize_sha256_hex(actual_sha256_hex, normalized)) {
        return KIRA_OTA_ERR_INVALID_HASH;
    }

    const kira_ota_slot_t *s = &state->slots[slot];
    if (strlen(s->expected_sha256) != KIRA_OTA_SHA256_HEX_LEN) {
        return KIRA_OTA_ERR_STATE;
    }

    /* Constant-time comparison */
    unsigned char diff = 0U;
    for (size_t i = 0U; i < KIRA_OTA_SHA256_HEX_LEN; ++i) {
        diff |= (unsigned char)(s->expected_sha256[i] ^ normalized[i]);
    }
    return (diff == 0U) ? KIRA_OTA_OK : KIRA_OTA_ERR_HASH_MISMATCH;
}

int kira_ota_verify_slot_hash_and_record(kira_ota_state_t *state,
                                         kira_ota_slot_id_t slot,
                                         const char *actual_sha256_hex) {
    int rc = kira_ota_verify_slot_hash(state, slot, actual_sha256_hex);
    if (rc == KIRA_OTA_ERR_HASH_MISMATCH) {
        state->last_recovery_code = (uint16_t)KIRA_REC_FW_HASH_MISMATCH;
        (void)persist_if_bound(state);
    }
    return rc;
}
