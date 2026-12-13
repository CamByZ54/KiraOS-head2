/*
 * KiraOS v0.1.0-alpha — N135 Kira-HiveWAL Crash-Safe Per-App Config Store
 *
 * Clean-room transactional key-value config store inspired by NT hivesync.c
 * (dirty-sector bitmap + dual-sequence-header seq1/seq2 torn-write detection)
 * bridging Windows Registry Hives & macOS .plist preference domains without
 * cross-app preference leaks.
 *
 * Pure ISO C11 + POSIX (O_NOFOLLOW/fsync), self-contained CRC32C, 0 B static
 * BSS, zero heap allocations.
 */
#ifndef KIRA_HIVE_WAL_H
#define KIRA_HIVE_WAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_HIVE_MAGIC         0x4B485731U /* "KHW1" */
#define KIRA_HIVE_LOG_MAGIC     0x4B484C31U /* "KHL1" */
#define KIRA_HIVE_VERSION       1U

#define KIRA_HIVE_MAX_ENTRIES   64U
#define KIRA_HIVE_MAX_KEY_LEN   48U
#define KIRA_HIVE_MAX_VAL_LEN   64U

#define KIRA_HIVE_SLOT_EMPTY    0U
#define KIRA_HIVE_SLOT_OCCUPIED 1U

typedef enum {
    KIRA_HIVE_RECOVERED        =  1, /* Torn write detected & repaired via WAL */
    KIRA_HIVE_OK               =  0,
    KIRA_HIVE_ERR_INVALID      = -1,
    KIRA_HIVE_ERR_BAD_MAGIC    = -2,
    KIRA_HIVE_ERR_CRC_MISMATCH = -3,
    KIRA_HIVE_ERR_DOMAIN_DENY  = -4,
    KIRA_HIVE_ERR_TORN_WRITE   = -5,
    KIRA_HIVE_ERR_NO_TX        = -6,
    KIRA_HIVE_ERR_TX_ACTIVE    = -7,
    KIRA_HIVE_ERR_FULL         = -8,
    KIRA_HIVE_ERR_NOT_FOUND    = -9,
    KIRA_HIVE_ERR_BUF_SMALL    = -10,
    KIRA_HIVE_ERR_IO           = -11,
    KIRA_HIVE_ERR_SYMLINK      = -12
} kira_hive_err_t;

typedef enum {
    KIRA_HIVE_VAL_NONE   = 0,
    KIRA_HIVE_VAL_STRING = 1,
    KIRA_HIVE_VAL_INT64  = 2,
    KIRA_HIVE_VAL_BOOL   = 3,
    KIRA_HIVE_VAL_BYTES  = 4
} kira_hive_val_type_t;

/* 64-byte dual-sequence primary hive header */
typedef struct {
    uint32_t magic;            /* KIRA_HIVE_MAGIC */
    uint16_t version;          /* KIRA_HIVE_VERSION */
    uint16_t flags;            /* Reserved flags (0) */
    uint32_t seq1;             /* Primary sequence (incremented before flush) */
    uint32_t seq2;             /* Secondary sequence (matched after flush) */
    uint64_t app_domain_hash;  /* Domain-separated 64-bit hash of app_id */
    uint64_t dirty_bitmap;     /* Bitmask of dirty slots (0 when clean) */
    uint32_t entry_count;      /* Count of occupied slots */
    uint32_t max_entries;      /* KIRA_HIVE_MAX_ENTRIES (64) */
    uint32_t payload_crc32c;   /* CRC32C over entries[0..63] */
    uint32_t header_crc32c;    /* CRC32C over header with this field zeroed */
    uint8_t  rsvd[16];
} kira_hive_header_t;

/* 128-byte fixed-size config cell (key + typed value + per-entry CRC32C) */
typedef struct {
    uint32_t key_hash;
    uint32_t entry_crc32c;
    uint16_t val_len;
    uint8_t  val_type;
    uint8_t  state;            /* KIRA_HIVE_SLOT_EMPTY or OCCUPIED */
    uint32_t rsvd;
    char     key[KIRA_HIVE_MAX_KEY_LEN];
    uint8_t  val[KIRA_HIVE_MAX_VAL_LEN];
} kira_hive_entry_t;

/* 48-byte dirty-sector WAL recovery log header */
typedef struct {
    uint32_t magic;            /* KIRA_HIVE_LOG_MAGIC */
    uint16_t version;          /* KIRA_HIVE_VERSION */
    uint16_t dirty_count;      /* Popcount of dirty_bitmap */
    uint32_t base_seq;         /* Sequence number prior to transaction */
    uint32_t target_seq;       /* Sequence number committed by this log */
    uint64_t app_domain_hash;  /* Must match primary hive app_domain_hash */
    uint64_t dirty_bitmap;     /* Bitmask of dirty slot indices in payload */
    uint32_t new_entry_count;  /* Occupied entry count after replay */
    uint32_t log_payload_crc;  /* CRC32C over dirty slot payloads */
    uint32_t log_header_crc;   /* CRC32C over log header with this field zeroed */
    uint32_t rsvd;
} kira_hive_log_header_t;

#ifndef __cplusplus
_Static_assert(sizeof(kira_hive_header_t) == 64U,
               "kira_hive_header_t must be 64 bytes");
_Static_assert(sizeof(kira_hive_entry_t) == 128U,
               "kira_hive_entry_t must be 128 bytes");
_Static_assert(sizeof(kira_hive_log_header_t) == 48U,
               "kira_hive_log_header_t must be 48 bytes");
#else
static_assert(sizeof(kira_hive_header_t) == 64U,
              "kira_hive_header_t must be 64 bytes");
static_assert(sizeof(kira_hive_entry_t) == 128U,
              "kira_hive_entry_t must be 128 bytes");
static_assert(sizeof(kira_hive_log_header_t) == 48U,
              "kira_hive_log_header_t must be 48 bytes");
#endif

#define KIRA_HIVE_IMAGE_SIZE \
    (sizeof(kira_hive_header_t) + KIRA_HIVE_MAX_ENTRIES * sizeof(kira_hive_entry_t))

#define KIRA_HIVE_MAX_LOG_SIZE \
    (sizeof(kira_hive_log_header_t) + KIRA_HIVE_MAX_ENTRIES * sizeof(kira_hive_entry_t))

/* In-memory transactional per-app config hive */
typedef struct {
    kira_hive_header_t hdr;
    kira_hive_entry_t  entries[KIRA_HIVE_MAX_ENTRIES];

    /* Active transaction shadow state */
    bool               in_tx;
    uint32_t           tx_base_seq;
    uint32_t           tx_entry_count;
    uint64_t           tx_dirty_bitmap;
    kira_hive_entry_t  tx_entries[KIRA_HIVE_MAX_ENTRIES];
} kira_hive_t;

/* Self-contained Castagnoli CRC32C (0 B static table) */
uint32_t kira_hive_crc32c(const void *data, size_t len);

/* Domain-separated 64-bit hash of app_id (0 on NULL/empty) */
uint64_t kira_hive_domain_hash(const char *app_id);

/* Initialize an empty per-app config hive */
int kira_hive_init(kira_hive_t *hive, const char *app_id);

/* Transaction lifecycle */
int kira_hive_begin_tx(kira_hive_t *hive);
int kira_hive_commit_tx(kira_hive_t *hive);
int kira_hive_rollback_tx(kira_hive_t *hive);

/* Domain-isolated KV operations (put/del require active tx) */
int kira_hive_put_kv(kira_hive_t *hive,
                     const char *caller_app_id,
                     const char *key,
                     kira_hive_val_type_t type,
                     const void *val,
                     size_t val_len);

int kira_hive_del_kv(kira_hive_t *hive,
                     const char *caller_app_id,
                     const char *key);

int kira_hive_get_kv(const kira_hive_t *hive,
                     const char *caller_app_id,
                     const char *key,
                     kira_hive_val_type_t *out_type,
                     void *out_val,
                     size_t out_cap,
                     size_t *out_len);

/* Bounded buffer serialization / deserialization / WAL recovery */
int kira_hive_serialize(const kira_hive_t *hive,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_len);

int kira_hive_serialize_log(const kira_hive_t *hive,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len);

int kira_hive_deserialize(kira_hive_t *hive,
                          const char *expected_app_id,
                          const uint8_t *buf,
                          size_t len);

int kira_hive_recover_torn_write(kira_hive_t *hive,
                                 const char *expected_app_id,
                                 const uint8_t *primary_buf,
                                 size_t primary_len,
                                 const uint8_t *log_buf,
                                 size_t log_len);

/* O_NOFOLLOW crash-safe file persistence (writes WAL + atomic primary swap) */
int kira_hive_save_file(kira_hive_t *hive, const char *path);

int kira_hive_load_file(kira_hive_t *hive,
                        const char *expected_app_id,
                        const char *path);

/* Built-in selftest (0 on pass, negative on failure) */
int kira_hive_wal_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HIVE_WAL_H */
