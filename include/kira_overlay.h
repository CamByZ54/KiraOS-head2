#ifndef KIRA_OVERLAY_H
#define KIRA_OVERLAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_OVERLAY_OK             0
#define KIRA_OVERLAY_ERR_INVALID   -1
#define KIRA_OVERLAY_ERR_TRAVERSAL -2
#define KIRA_OVERLAY_ERR_NOT_FOUND -3
#define KIRA_OVERLAY_ERR_EXISTS    -4
#define KIRA_OVERLAY_ERR_NOT_DIR   -5
#define KIRA_OVERLAY_ERR_IS_DIR    -6
#define KIRA_OVERLAY_ERR_IO        -7
#define KIRA_OVERLAY_ERR_OVERFLOW  -8

#define KIRA_OVERLAY_PATH_MAX      1024
#define KIRA_OVERLAY_NAME_MAX      256
#define KIRA_OVERLAY_MAX_ENTRIES   512

#define KIRA_OVERLAY_WH_PREFIX     ".wh."
#define KIRA_OVERLAY_WH_PREFIX_LEN 4U
#define KIRA_OVERLAY_WH_OPAQUE     ".wh..wh..opq"

typedef enum {
    KIRA_OVERLAY_LAYER_NONE   = 0,
    KIRA_OVERLAY_LAYER_LOWER  = 1,
    KIRA_OVERLAY_LAYER_UPPER  = 2,
    KIRA_OVERLAY_LAYER_MERGED = 3
} kira_overlay_layer_t;

typedef enum {
    KIRA_OVERLAY_ENTRY_UNKNOWN = 0,
    KIRA_OVERLAY_ENTRY_FILE    = 1,
    KIRA_OVERLAY_ENTRY_DIR     = 2,
    KIRA_OVERLAY_ENTRY_SYMLINK = 3
} kira_overlay_entry_type_t;

typedef struct {
    char lower_root[KIRA_OVERLAY_PATH_MAX];
    char upper_root[KIRA_OVERLAY_PATH_MAX];
    int  lower_fd;
    int  upper_fd;
    bool initialized;
} kira_overlay_t;

typedef struct {
    char                      resolved_path[KIRA_OVERLAY_PATH_MAX];
    char                      normalized_vpath[KIRA_OVERLAY_PATH_MAX];
    kira_overlay_layer_t      layer;
    kira_overlay_entry_type_t type;
    bool                      exists;
    bool                      masked_by_whiteout;
    bool                      copied_up;
    uint64_t                  size_bytes;
} kira_overlay_resolution_t;

typedef struct {
    char                      name[KIRA_OVERLAY_NAME_MAX];
    kira_overlay_entry_type_t type;
    kira_overlay_layer_t      layer;
    uint64_t                  size_bytes;
    bool                      overrides_lower;
} kira_overlay_dirent_t;

typedef struct {
    kira_overlay_dirent_t entries[KIRA_OVERLAY_MAX_ENTRIES];
    size_t                count;
    size_t                lower_only_count;
    size_t                upper_only_count;
    size_t                overridden_count;
    size_t                whiteout_hidden_count;
} kira_overlay_dirlist_t;

/* Initializes an overlay resolver backed by an immutable lower directory and
 * a writable upper directory. Both directories must exist on disk, must not be
 * symlinks, and must not be identical or nested inside one another. Pins
 * lower_fd and upper_fd with O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC. */
int kira_overlay_init(kira_overlay_t *ov,
                      const char *lower_root,
                      const char *upper_root);

/* Closes pinned directory file descriptors and marks the overlay context
 * uninitialized. Safe to call on NULL or already-closed contexts. */
void kira_overlay_close(kira_overlay_t *ov);

/* Normalizes a virtual overlay path into canonical form starting with '/'.
 * Collapses redundant '/' and '.' segments. Rejects path traversal ('..'
 * segments or backslashes) with KIRA_OVERLAY_ERR_TRAVERSAL and direct access
 * to '.wh.*' whiteout metadata names with KIRA_OVERLAY_ERR_INVALID. */
int kira_overlay_normalize_path(const char *vpath,
                                char *out,
                                size_t out_cap);

/* Returns true if a filename is an overlay whiteout marker (starts with ".wh."). */
bool kira_overlay_is_whiteout_name(const char *name);

/* Returns true if vpath (or any of its ancestors) is masked in the lower layer
 * by a '.wh.<name>' whiteout or '.wh..wh..opq' opaque directory marker in upper. */
bool kira_overlay_is_masked(const kira_overlay_t *ov, const char *vpath);

/* Resolves vpath for read-only access. Prefers the upper layer; falls back to
 * the immutable lower layer unless masked by a whiteout. Never mutates disk. */
int kira_overlay_resolve_read(const kira_overlay_t *ov,
                              const char *vpath,
                              kira_overlay_resolution_t *out);

/* Resolves vpath for write access in the upper layer.
 * - If vpath exists in upper, returns its upper path (copied_up = false).
 * - If vpath exists only in lower (and is not masked), copies it up into upper
 *   preserving contents and permissions (adding owner-write permission) while
 *   leaving lower untouched (copied_up = true).
 * - If vpath does not exist in either layer (or is masked) and create_if_missing
 *   is true, creates parent dirs in upper, clears any stale whiteout for vpath,
 *   and returns the target upper path (exists = false, copied_up = false). */
int kira_overlay_resolve_write(const kira_overlay_t *ov,
                               const char *vpath,
                               bool create_if_missing,
                               kira_overlay_resolution_t *out);

/* Creates a directory at vpath in the upper layer. If vpath previously had a
 * whiteout marker in upper, stages the opaque directory ('.wh..wh..opq') and
 * atomically renames it into place before unlinking the whiteout so prior
 * lower contents remain hidden even across a crash. */
int kira_overlay_mkdir(const kira_overlay_t *ov, const char *vpath);

/* Deletes a file, symlink, or empty directory at vpath without mutating lower.
 * Removes the upper entry if present and emits a '.wh.<name>' whiteout in upper
 * whenever a corresponding lower entry exists (and is not already opaque-masked). */
int kira_overlay_unlink(const kira_overlay_t *ov, const char *vpath);

/* Lists the merged directory view at vpath, combining upper and lower entries,
 * deduplicating overrides, hiding whiteout-masked entries and '.wh.*' markers,
 * and sorting results lexicographically by name. Returns
 * KIRA_OVERLAY_ERR_OVERFLOW if either entries or whiteouts exceed
 * KIRA_OVERLAY_MAX_ENTRIES. */
int kira_overlay_list_dir(const kira_overlay_t *ov,
                          const char *vpath,
                          kira_overlay_dirlist_t *out);

/* Returns a human-readable label for a layer enum value. */
const char *kira_overlay_layer_name(kira_overlay_layer_t layer);

/* Returns a human-readable description for a KIRA_OVERLAY_* status code. */
const char *kira_overlay_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_OVERLAY_H */
