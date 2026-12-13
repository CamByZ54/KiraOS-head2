#ifndef KIRA_TXPKG_H
#define KIRA_TXPKG_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_TXPKG_HASH_HEX_LEN 64U

#define KIRA_TRAIN_STATE_MAGIC 0x4B54524EU

typedef enum {
    KIRA_TRAIN_IDLE = 0,
    KIRA_TRAIN_PENDING_HEALTH = 1,
    KIRA_TRAIN_COMMITTED = 2,
    KIRA_TRAIN_ROLLED_BACK = 3,
    KIRA_TRAIN_SWAPPING = 4
} kira_train_phase_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t active_gen;
    uint64_t prev_gen;
    uint64_t security_epoch_floor;
    uint32_t phase;
    uint32_t boot_attempts;
    uint32_t denylist_count;
    uint32_t reserved;
    uint64_t denylist[16];
    uint8_t  pad[76];
    uint32_t crc32c;
} kira_train_state_t;

_Static_assert(sizeof(kira_train_state_t) == 256U, "kira_train_state_t must be 256B");

typedef struct {
    char     root_dir[256];
    uint64_t current_gen;
    uint64_t previous_gen;
    uint32_t cas_objects;
    uint32_t gc_reclaimed;
    bool     fsverity_supported;
} kira_txpkg_store_t;

/* Binary Sealed Bundle Transaction Manifest */
#define KIRA_BTM_MAGIC      0x4D54424BU /* "KBTM" */
#define KIRA_BTM_VERSION    1U
#define KIRA_BTM_MAX_FILES  256U
#define KIRA_BTM_REL_MAX    192U

#define KIRA_BTM_FLAG_REQUIRE_FSVERITY (1U << 0)
#define KIRA_BTM_FLAG_EXECUTABLE       (1U << 1)

typedef struct {
    char     rel_path[KIRA_BTM_REL_MAX]; /* Strictly ascending ASCII, no leading '/', no '..' */
    uint8_t  sha256[32];                 /* Mandatory raw 256-bit digest (fail-closed) */
    uint64_t byte_size;
    uint32_t mode_bits;                  /* Allowed: 0444 or 0555 */
    uint32_t flags;
} kira_btm_entry_t;

typedef struct {
    uint32_t magic;                      /* KIRA_BTM_MAGIC */
    uint32_t version;                    /* KIRA_BTM_VERSION */
    uint64_t gen_id;
    uint64_t security_epoch;
    char     bundle_id[64];
    uint8_t  publisher_key_fp[32];       /* SHA-256(ed25519_pk) */
    uint8_t  manifest_root[32];          /* Domain-separated SHA-256 */
    uint8_t  signature[64];              /* Ed25519 signature over manifest_root */
    uint32_t entry_count;                /* 1..KIRA_BTM_MAX_FILES */
    uint32_t header_crc32c;              /* CRC32C over header excluding header_crc32c */
} kira_btm_header_t;

_Static_assert(sizeof(kira_btm_entry_t)  == 240U, "kira_btm_entry_t must be 240B");
_Static_assert(sizeof(kira_btm_header_t) == 224U, "kira_btm_header_t must be 224B");

int kira_txpkg_init(kira_txpkg_store_t *s, const char *root_dir);
int kira_txpkg_cas_put(kira_txpkg_store_t *s, const void *data, size_t len, char out_sha256_hex[65]);
int kira_txpkg_stage_gen(kira_txpkg_store_t *s, uint64_t gen_id, const char *rel_name, const char *sha256_hex);
int kira_txpkg_commit_swap(kira_txpkg_store_t *s, uint64_t gen_id); /* fsync files->dir->renameat2(RENAME_EXCHANGE)->parent fsync */
int kira_txpkg_rollback(kira_txpkg_store_t *s); /* atomic swap current <-> previous */
int kira_txpkg_gc_sweep(kira_txpkg_store_t *s, uint32_t *out_removed); /* mark-and-sweep reachable from current+previous */
int kira_txpkg_probe_fsverity(const char *file_path, bool *out_enabled);
int kira_txpkg_selftest(void);

/* Sealed Bundle Transaction Manifest & WAL Crash Recovery */
int kira_txpkg_manifest_compute_root(const kira_btm_header_t *hdr,
                                     const kira_btm_entry_t *entries,
                                     uint8_t out_root[32]);
int kira_txpkg_commit_manifest_swap(kira_txpkg_store_t *s,
                                    kira_train_state_t *train,
                                    const kira_btm_header_t *hdr,
                                    const kira_btm_entry_t *entries,
                                    const uint8_t publisher_ed25519_pk[32]);
int kira_txpkg_recover(kira_txpkg_store_t *s, kira_train_state_t *train);

/* KiraTrainGuard Journal & Denylist */
uint32_t kira_txpkg_crc32c(const void *data, size_t len);
int kira_txpkg_train_save(const char *path, kira_train_state_t *st);
int kira_txpkg_train_load(const char *path, kira_train_state_t *out);
int kira_txpkg_denylist_add(kira_train_state_t *st, uint64_t gen_id);
bool kira_txpkg_denylist_contains(const kira_train_state_t *st, uint64_t gen_id);
int kira_txpkg_check_epoch_floor(const kira_train_state_t *st, uint64_t candidate_epoch, uint64_t candidate_gen);
#endif
