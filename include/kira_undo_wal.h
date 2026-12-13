#ifndef KIRA_UNDO_WAL_H
#define KIRA_UNDO_WAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_ambient_drop.h"
#include "kira_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS Wave 21 L8:
 *   1. 48 KiB Action Undo Journal (WAL) with parent-dirfd pinning,
 *      world-writable rejection, (st_dev, st_ino) + SHA-256 drift detection,
 *      and atomic RENAME_NOREPLACE rollback.
 *   2. Default-OFF Zero-Screenshot inotify Recall Policy with hardlink,
 *      FUSE, and credential-path exclusions.
 *
 * KiraOS Wave 29 T4 M8:
 *   3. kira-ai Side Diff-WAL & Zero-LLM Secret Redactor with ANSI/BiDi
 *      sanitization, IntentGate verification, TOCTOU SHA-256 check,
 *      durable .kira_m8.wal backup, and atomic commit.
 */

#define KIRA_UNDO_MAX_ENTRIES   64U
#define KIRA_RECALL_MAX_DIRS    8U
#define KIRA_RECALL_MAX_WATCHES 64U

#define KIRA_M8_DIFF_CAP        4096U

typedef enum {
    KIRA_UNDO_NONE      = 0,
    KIRA_UNDO_FILE_MOVE = 1,
    KIRA_UNDO_CTL_SET   = 2,
    KIRA_UNDO_PKG_TX    = 3
} kira_undo_op_t;

typedef struct {
    uint64_t seq;
    uint32_t op;
    uint64_t txpkg_gen_id;
    uint64_t st_dev;
    uint64_t st_ino;
    uint8_t  content_sha256[32];
    char     src_path[256];
    char     dst_path[256];
    bool     rolled_back;
} kira_undo_entry_t;

typedef struct {
    kira_undo_entry_t entries[KIRA_UNDO_MAX_ENTRIES];
    uint32_t          count;
    uint64_t          next_seq;
} kira_undo_journal_t;

typedef struct {
    bool     enabled;
    uint32_t dir_count;
    uint32_t watch_count;
    bool     taint_quarantined;
    char     dirs[KIRA_RECALL_MAX_DIRS][256];
} kira_recall_policy_t;

typedef struct {
    int     parent_dirfd;
    char    rel_name[128];
    uint8_t base_sha256[32];
    char    clean_diff[KIRA_M8_DIFF_CAP];
    size_t  diff_len;
} kira_m8_diff_stage_t;

/* Undo journal lifecycle and operations */
void kira_undo_journal_init(kira_undo_journal_t *j);

int kira_undo_record_file_move(kira_undo_journal_t *j,
                               const char *orig_src,
                               const char *new_dst,
                               uint64_t *out_seq);

int kira_undo_record_pkg_tx(kira_undo_journal_t *j,
                            uint64_t txpkg_gen_id,
                            uint64_t *out_seq);

int kira_undo_rollback_file_move(kira_undo_journal_t *j, uint64_t seq);

/* Opt-in zero-screenshot recall policy */
void kira_recall_policy_init(kira_recall_policy_t *p);

int kira_recall_allow_path(const kira_recall_policy_t *p,
                           const char *path,
                           uint32_t st_nlink,
                           bool is_fuse);

/* Self-test returning 0 on pass, negative errno on failure */
int kira_undo_wal_selftest(void);

/* Wave 29 T4 M8: kira-ai Side Diff-WAL & Secret Redactor */
int kira_m8_redact_secrets(const char *in, size_t in_len,
                           char *out, size_t out_cap,
                           uint32_t *out_redacted_count);

int kira_m8_stage_diff_preview(int parent_dirfd, const char *rel_name,
                               const char *raw_diff,
                               kira_m8_diff_stage_t *out);

int kira_m8_apply_diff_with_wal(const uint8_t k_comp_ai[32],
                                const kira_m8_diff_stage_t *stage,
                                const kira_intent_approval_t *approval,
                                uint64_t expected_epoch,
                                uint64_t now_ns);

int kira_m8_ai_w29_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_UNDO_WAL_H */
