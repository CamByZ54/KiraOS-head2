#ifndef KIRA_PROC_MAPS_H
#define KIRA_PROC_MAPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_PMAPS_PATH_MAX           256
#define KIRA_PMAPS_MAX_WX_VIOLATIONS  64

/* Region protection and sharing bitflags */
#define KIRA_PMAPS_PERM_READ          (1u << 0)
#define KIRA_PMAPS_PERM_WRITE         (1u << 1)
#define KIRA_PMAPS_PERM_EXEC          (1u << 2)
#define KIRA_PMAPS_PERM_SHARED        (1u << 3)
#define KIRA_PMAPS_PERM_PRIVATE       (1u << 4)

typedef enum {
    KIRA_PMAPS_KIND_ANONYMOUS = 0,
    KIRA_PMAPS_KIND_FILE      = 1,
    KIRA_PMAPS_KIND_HEAP      = 2,
    KIRA_PMAPS_KIND_STACK     = 3,
    KIRA_PMAPS_KIND_VDSO      = 4,
    KIRA_PMAPS_KIND_VVAR      = 5,
    KIRA_PMAPS_KIND_VSYSCALL  = 6,
    KIRA_PMAPS_KIND_SPECIAL   = 7
} kira_pmaps_kind_t;

typedef enum {
    KIRA_PMAPS_TIER_STRICT     = 0,
    KIRA_PMAPS_TIER_JIT_COMPAT = 1
} kira_pmaps_policy_tier_t;

typedef struct {
    uint64_t          start;
    uint64_t          end;
    uint64_t          size;
    uint64_t          offset;
    uint32_t          dev_major;
    uint32_t          dev_minor;
    uint64_t          inode;
    uint32_t          perms;
    char              perms_str[5];
    kira_pmaps_kind_t kind;
    bool              is_anonymous;
    bool              is_wx_violation;
    bool              is_deleted;
    char              pathname[KIRA_PMAPS_PATH_MAX];
} kira_pmaps_region_t;

typedef struct {
    size_t   region_count;
    uint64_t total_virtual_bytes;
    uint64_t executable_bytes;
    uint64_t writable_bytes;
    uint64_t anonymous_bytes;
    size_t   mapped_file_count;
    size_t   distinct_file_count;
    size_t   anonymous_region_count;
    size_t   wx_violation_count;
    size_t   wx_violation_indices[KIRA_PMAPS_MAX_WX_VIOLATIONS];
    bool     wx_clean;
    bool     has_heap;
    bool     has_stack;
    bool     has_vdso;
    size_t   deleted_region_count;
    size_t   deleted_wx_count;
    bool     policy_clean;
} kira_pmaps_audit_summary_t;

/* Parses Linux /proc/<pid>/maps text into caller-supplied region array.
 * Handles file-backed mappings, unnamed anonymous regions, and kernel
 * pseudo-mappings ([heap], [stack], [vdso], [vvar], [vsyscall], etc.).
 * Returns the number of valid regions parsed and written to out. */
size_t kira_pmaps_parse(const char *maps_text,
                        kira_pmaps_region_t *out,
                        size_t max_regions);

/* Reads and parses a maps file at the given path (e.g. /proc/<pid>/maps).
 * Returns 0 on success, -1 on I/O or parameter error. */
int kira_pmaps_read_file(const char *path,
                         kira_pmaps_region_t *out,
                         size_t max_regions,
                         size_t *out_count);

/* Reads and parses live /proc/self/maps into out[0..max_regions-1].
 * Returns the number of regions parsed (0 if unreadable or empty). */
size_t kira_pmaps_read_self(kira_pmaps_region_t *out, size_t max_regions);

/* Audits parsed virtual memory regions for size totals, mapped file counts,
 * and W^X (Write+Execute) security violations.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_pmaps_audit(const kira_pmaps_region_t *regions,
                     size_t count,
                     kira_pmaps_audit_summary_t *summary);

/* Audits parsed virtual memory regions under a specific W^X policy tier
 * (RFC-W11 Tiered W^X Auditing).
 * - KIRA_PMAPS_TIER_STRICT: policy_clean requires zero W^X and zero deleted+W^X regions.
 * - KIRA_PMAPS_TIER_JIT_COMPAT: allows plain rwxp JIT pages while failing on
 *   (deleted) + rwxp fileless memory execution.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_pmaps_audit_tiered(const kira_pmaps_region_t *regions,
                            size_t count,
                            kira_pmaps_policy_tier_t tier,
                            kira_pmaps_audit_summary_t *summary);

/* Finds the region containing virtual address addr, or NULL if not found. */
const kira_pmaps_region_t *kira_pmaps_find_by_addr(
    const kira_pmaps_region_t *regions,
    size_t count,
    uint64_t addr);

/* Finds the first region matching kind, or NULL if not found. */
const kira_pmaps_region_t *kira_pmaps_find_by_kind(
    const kira_pmaps_region_t *regions,
    size_t count,
    kira_pmaps_kind_t kind);

/* Returns a human-readable string label for a region kind. */
const char *kira_pmaps_kind_name(kira_pmaps_kind_t kind);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROC_MAPS_H */
