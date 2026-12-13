#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_telemetry.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* --------------------------------------------------------------------------
 * Internal Helpers
 * -------------------------------------------------------------------------- */

static bool kt_is_finite(double v) {
    /* Pure C11 IEEE-754 finite check without requiring -lm. */
    return (v == v) && ((v - v) == 0.0);
}

static bool kt_validate_frame(const kira_telem_frame_t *frame) {
    if (frame == NULL) {
        return false;
    }
    if (!kt_is_finite(frame->cpu_pct) || frame->cpu_pct < 0.0) {
        return false;
    }
    if (!kt_is_finite(frame->gpu_temp_c) || frame->gpu_temp_c < -273.15) {
        return false;
    }
    if (!kt_is_finite(frame->fps) || frame->fps < 0.0) {
        return false;
    }
    return true;
}

static bool kt_validate_ring(const kira_telem_ring_t *ring) {
    if (ring == NULL || ring->frames == NULL || ring->capacity == 0) {
        return false;
    }
    if (ring->count > ring->capacity || ring->head >= ring->capacity) {
        return false;
    }
    return true;
}

static bool kt_validate_range(uint64_t start_ts_ms, uint64_t end_ts_ms) {
    if (start_ts_ms != 0 && end_ts_ms != 0 && start_ts_ms > end_ts_ms) {
        return false;
    }
    return true;
}

static bool kt_in_range(uint64_t ts_ms, uint64_t start_ts_ms, uint64_t end_ts_ms) {
    if (start_ts_ms != 0 && ts_ms < start_ts_ms) {
        return false;
    }
    if (end_ts_ms != 0 && ts_ms > end_ts_ms) {
        return false;
    }
    return true;
}

/* Bounded string writer that always tracks full required length. */
typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
    bool   overflow;
} kt_writer_t;

static void kt_writer_init(kt_writer_t *w, char *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->overflow = (buf == NULL || cap == 0);
    if (buf != NULL && cap > 0) {
        buf[0] = '\0';
    }
}

static void kt_writer_putc(kt_writer_t *w, char c) {
    if (w->buf != NULL && w->cap > 0 && w->len + 1 < w->cap) {
        w->buf[w->len] = c;
        w->buf[w->len + 1] = '\0';
    } else {
        w->overflow = true;
    }
    w->len++;
}

static void kt_writer_puts(kt_writer_t *w, const char *s) {
    if (s == NULL) {
        return;
    }
    while (*s != '\0') {
        kt_writer_putc(w, *s++);
    }
}

static void kt_writer_write_csv_field(kt_writer_t *w, const char *src) {
    if (src == NULL) {
        src = "";
    }

    bool needs_quotes = false;
    for (const char *p = src; *p != '\0'; p++) {
        if (*p == ',' || *p == '"' || *p == '\r' || *p == '\n') {
            needs_quotes = true;
            break;
        }
    }

    if (!needs_quotes) {
        kt_writer_puts(w, src);
        return;
    }

    kt_writer_putc(w, '"');
    for (const char *p = src; *p != '\0'; p++) {
        if (*p == '"') {
            kt_writer_putc(w, '"');
            kt_writer_putc(w, '"');
        } else {
            kt_writer_putc(w, *p);
        }
    }
    kt_writer_putc(w, '"');
}

static void kt_writer_write_json_escaped(kt_writer_t *w, const char *src) {
    static const char hex_digits[] = "0123456789abcdef";
    if (src == NULL) {
        return;
    }

    for (const unsigned char *p = (const unsigned char *)src; *p != '\0'; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':  kt_writer_puts(w, "\\\""); break;
            case '\\': kt_writer_puts(w, "\\\\"); break;
            case '\b': kt_writer_puts(w, "\\b");  break;
            case '\f': kt_writer_puts(w, "\\f");  break;
            case '\n': kt_writer_puts(w, "\\n");  break;
            case '\r': kt_writer_puts(w, "\\r");  break;
            case '\t': kt_writer_puts(w, "\\t");  break;
            default:
                if (c < 0x20) {
                    kt_writer_puts(w, "\\u00");
                    kt_writer_putc(w, hex_digits[(c >> 4) & 0x0F]);
                    kt_writer_putc(w, hex_digits[c & 0x0F]);
                } else {
                    kt_writer_putc(w, (char)c);
                }
                break;
        }
    }
}

static void kt_copy_bounded_tag(char dst[KIRA_TELEM_TAG_MAX + 1],
                                const char src[KIRA_TELEM_TAG_MAX]) {
    size_t tag_len = strnlen(src, KIRA_TELEM_TAG_MAX);
    memcpy(dst, src, tag_len);
    dst[tag_len] = '\0';
}

static void kt_writer_write_csv_row(kt_writer_t *w,
                                    const kira_telem_frame_t *frame,
                                    bool use_crlf,
                                    bool include_tag) {
    char num_buf[192];
    int n = snprintf(num_buf, sizeof(num_buf),
                     "%" PRIu64 ",%.2f,%" PRIu64 ",%.2f,%.2f,%" PRIu32,
                     frame->timestamp_ms,
                     frame->cpu_pct,
                     frame->ram_used_mb,
                     frame->gpu_temp_c,
                     frame->fps,
                     frame->power_mw);
    if (n > 0) {
        kt_writer_puts(w, num_buf);
    }

    if (include_tag) {
        char safe_tag[KIRA_TELEM_TAG_MAX + 1];
        kt_copy_bounded_tag(safe_tag, frame->tag);
        kt_writer_putc(w, ',');
        kt_writer_write_csv_field(w, safe_tag);
    }

    if (use_crlf) {
        kt_writer_putc(w, '\r');
    }
    kt_writer_putc(w, '\n');
}

static void kt_writer_write_jsonl_row(kt_writer_t *w,
                                      const kira_telem_frame_t *frame,
                                      bool include_tag,
                                      bool omit_empty_tag) {
    char num_buf[256];
    int n = snprintf(num_buf, sizeof(num_buf),
                     "{\"timestamp_ms\":%" PRIu64
                     ",\"cpu_pct\":%.2f"
                     ",\"ram_used_mb\":%" PRIu64
                     ",\"gpu_temp_c\":%.2f"
                     ",\"fps\":%.2f"
                     ",\"power_mw\":%" PRIu32,
                     frame->timestamp_ms,
                     frame->cpu_pct,
                     frame->ram_used_mb,
                     frame->gpu_temp_c,
                     frame->fps,
                     frame->power_mw);
    if (n > 0) {
        kt_writer_puts(w, num_buf);
    }

    if (include_tag) {
        char safe_tag[KIRA_TELEM_TAG_MAX + 1];
        kt_copy_bounded_tag(safe_tag, frame->tag);
        if (!(omit_empty_tag && safe_tag[0] == '\0')) {
            kt_writer_puts(w, ",\"tag\":\"");
            kt_writer_write_json_escaped(w, safe_tag);
            kt_writer_putc(w, '"');
        }
    }

    kt_writer_puts(w, "}\n");
}

static bool kt_write_fd_all(int fd, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool kt_fsync_fd(int fd) {
    while (fsync(fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

static void kt_fsync_parent_dir(const char *filepath) {
    char dir_buf[PATH_MAX];
    const char *dir_path = ".";
    const char *slash = strrchr(filepath, '/');
    if (slash != NULL) {
        if (slash == filepath) {
            dir_path = "/";
        } else {
            size_t dlen = (size_t)(slash - filepath);
            if (dlen >= sizeof(dir_buf)) {
                return;
            }
            memcpy(dir_buf, filepath, dlen);
            dir_buf[dlen] = '\0';
            dir_path = dir_buf;
        }
    }

    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
    int dfd = open(dir_path, flags);
    if (dfd >= 0) {
        (void)fsync(dfd);
        (void)close(dfd);
    }
}

static kira_telem_err_t kt_write_all_to_file(const char *filepath,
                                             const char *data,
                                             size_t len) {
    static unsigned int kt_tmp_seq = 0;

    if (filepath == NULL || filepath[0] == '\0') {
        return KIRA_TELEM_ERR_INVALID;
    }
    if (len > 0 && data == NULL) {
        return KIRA_TELEM_ERR_INVALID;
    }

    /* Reject pre-existing symlinks or non-regular targets. */
    struct stat st;
    if (lstat(filepath, &st) == 0) {
        if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
            return KIRA_TELEM_ERR_IO;
        }
    } else if (errno != ENOENT) {
        return KIRA_TELEM_ERR_IO;
    }

    /* Create unique sibling temp file with strict 0600 permissions. */
    char tmp_path[PATH_MAX];
    int fd = -1;
    long pid = (long)getpid();
    for (unsigned int attempt = 0; attempt < 32; attempt++) {
        unsigned int seq = ++kt_tmp_seq;
        int n = snprintf(tmp_path, sizeof(tmp_path), "%s.ktmp.%ld.%u",
                         filepath, pid, seq);
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
            return KIRA_TELEM_ERR_IO;
        }
        fd = open(tmp_path,
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  (mode_t)0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return KIRA_TELEM_ERR_IO;
        }
    }
    if (fd < 0) {
        return KIRA_TELEM_ERR_IO;
    }

    if (len > 0 && !kt_write_fd_all(fd, data, len)) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return KIRA_TELEM_ERR_IO;
    }

    if (!kt_fsync_fd(fd)) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return KIRA_TELEM_ERR_IO;
    }

    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return KIRA_TELEM_ERR_IO;
    }

    /* Re-verify destination is not a symlink/non-regular file before rename. */
    if (lstat(filepath, &st) == 0) {
        if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
            (void)unlink(tmp_path);
            return KIRA_TELEM_ERR_IO;
        }
    } else if (errno != ENOENT) {
        (void)unlink(tmp_path);
        return KIRA_TELEM_ERR_IO;
    }

    if (rename(tmp_path, filepath) != 0) {
        (void)unlink(tmp_path);
        return KIRA_TELEM_ERR_IO;
    }

    kt_fsync_parent_dir(filepath);
    return KIRA_TELEM_OK;
}

/* --------------------------------------------------------------------------
 * Diagnostics & Defaults
 * -------------------------------------------------------------------------- */

const char *kira_telem_err_str(kira_telem_err_t err) {
    switch (err) {
        case KIRA_TELEM_OK:                   return "OK";
        case KIRA_TELEM_ERR_INVALID:          return "invalid argument";
        case KIRA_TELEM_ERR_NOMEM:            return "out of memory";
        case KIRA_TELEM_ERR_EMPTY:            return "ring buffer is empty";
        case KIRA_TELEM_ERR_OUT_OF_RANGE:     return "index out of range";
        case KIRA_TELEM_ERR_BUFFER_TOO_SMALL: return "output buffer too small";
        case KIRA_TELEM_ERR_IO:               return "file I/O error";
        default:                              return "unknown error";
    }
}

void kira_telem_csv_opts_default(kira_telem_csv_opts_t *opts) {
    if (opts == NULL) {
        return;
    }
    opts->include_header = true;
    opts->use_crlf = true;
    opts->include_tag = true;
    opts->start_ts_ms = 0;
    opts->end_ts_ms = 0;
}

void kira_telem_jsonl_opts_default(kira_telem_jsonl_opts_t *opts) {
    if (opts == NULL) {
        return;
    }
    opts->include_tag = true;
    opts->omit_empty_tag = false;
    opts->start_ts_ms = 0;
    opts->end_ts_ms = 0;
}

/* --------------------------------------------------------------------------
 * Ring Buffer Lifecycle & Recording
 * -------------------------------------------------------------------------- */

kira_telem_err_t kira_telem_ring_init(kira_telem_ring_t *ring,
                                      kira_telem_frame_t *storage,
                                      size_t capacity) {
    if (ring == NULL || storage == NULL || capacity == 0) {
        return KIRA_TELEM_ERR_INVALID;
    }

    memset(ring, 0, sizeof(*ring));
    memset(storage, 0, capacity * sizeof(*storage));

    ring->frames = storage;
    ring->capacity = capacity;
    ring->head = 0;
    ring->count = 0;
    ring->total_recorded = 0;
    ring->dropped_count = 0;
    ring->owns_buffer = false;
    return KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_ring_create(kira_telem_ring_t *ring,
                                        size_t capacity) {
    if (ring == NULL || capacity == 0) {
        return KIRA_TELEM_ERR_INVALID;
    }
    if (capacity > SIZE_MAX / sizeof(kira_telem_frame_t)) {
        return KIRA_TELEM_ERR_NOMEM;
    }

    kira_telem_frame_t *storage =
        (kira_telem_frame_t *)calloc(capacity, sizeof(kira_telem_frame_t));
    if (storage == NULL) {
        return KIRA_TELEM_ERR_NOMEM;
    }

    kira_telem_err_t err = kira_telem_ring_init(ring, storage, capacity);
    if (err != KIRA_TELEM_OK) {
        free(storage);
        return err;
    }

    ring->owns_buffer = true;
    return KIRA_TELEM_OK;
}

void kira_telem_ring_destroy(kira_telem_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    if (ring->owns_buffer && ring->frames != NULL) {
        free(ring->frames);
    }
    memset(ring, 0, sizeof(*ring));
}

kira_telem_err_t kira_telem_ring_clear(kira_telem_ring_t *ring) {
    if (!kt_validate_ring(ring)) {
        return KIRA_TELEM_ERR_INVALID;
    }
    ring->head = 0;
    ring->count = 0;
    ring->total_recorded = 0;
    ring->dropped_count = 0;
    return KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_ring_push(kira_telem_ring_t *ring,
                                      const kira_telem_frame_t *frame) {
    if (!kt_validate_ring(ring) || !kt_validate_frame(frame)) {
        return KIRA_TELEM_ERR_INVALID;
    }

    size_t write_idx;
    if (ring->count < ring->capacity) {
        write_idx = (ring->head + ring->count) % ring->capacity;
        ring->count++;
    } else {
        write_idx = ring->head;
        ring->head = (ring->head + 1) % ring->capacity;
        ring->dropped_count++;
    }

    kira_telem_frame_t copy = *frame;
    copy.tag[KIRA_TELEM_TAG_MAX - 1] = '\0';
    ring->frames[write_idx] = copy;
    ring->total_recorded++;
    return KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_ring_record(kira_telem_ring_t *ring,
                                        uint64_t timestamp_ms,
                                        double cpu_pct,
                                        uint64_t ram_used_mb,
                                        double gpu_temp_c,
                                        double fps,
                                        uint32_t power_mw,
                                        const char *tag) {
    kira_telem_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.timestamp_ms = timestamp_ms;
    frame.cpu_pct = cpu_pct;
    frame.ram_used_mb = ram_used_mb;
    frame.gpu_temp_c = gpu_temp_c;
    frame.fps = fps;
    frame.power_mw = power_mw;

    if (tag != NULL) {
        (void)snprintf(frame.tag, sizeof(frame.tag), "%s", tag);
    }

    return kira_telem_ring_push(ring, &frame);
}

size_t kira_telem_ring_count(const kira_telem_ring_t *ring) {
    return kt_validate_ring(ring) ? ring->count : 0;
}

size_t kira_telem_ring_capacity(const kira_telem_ring_t *ring) {
    return kt_validate_ring(ring) ? ring->capacity : 0;
}

uint64_t kira_telem_ring_total(const kira_telem_ring_t *ring) {
    return kt_validate_ring(ring) ? ring->total_recorded : 0;
}

uint64_t kira_telem_ring_dropped(const kira_telem_ring_t *ring) {
    return kt_validate_ring(ring) ? ring->dropped_count : 0;
}

kira_telem_err_t kira_telem_ring_get(const kira_telem_ring_t *ring,
                                     size_t index,
                                     kira_telem_frame_t *out_frame) {
    if (!kt_validate_ring(ring) || out_frame == NULL) {
        return KIRA_TELEM_ERR_INVALID;
    }
    if (index >= ring->count) {
        return KIRA_TELEM_ERR_OUT_OF_RANGE;
    }

    size_t phys_idx = (ring->head + index) % ring->capacity;
    *out_frame = ring->frames[phys_idx];
    return KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_ring_latest(const kira_telem_ring_t *ring,
                                        kira_telem_frame_t *out_frame) {
    if (!kt_validate_ring(ring) || out_frame == NULL) {
        return KIRA_TELEM_ERR_INVALID;
    }
    if (ring->count == 0) {
        return KIRA_TELEM_ERR_EMPTY;
    }
    return kira_telem_ring_get(ring, ring->count - 1, out_frame);
}

kira_telem_err_t kira_telem_ring_stats(const kira_telem_ring_t *ring,
                                       kira_telem_stats_t *out_stats) {
    if (!kt_validate_ring(ring) || out_stats == NULL) {
        return KIRA_TELEM_ERR_INVALID;
    }
    if (ring->count == 0) {
        memset(out_stats, 0, sizeof(*out_stats));
        return KIRA_TELEM_ERR_EMPTY;
    }

    const kira_telem_frame_t *first = &ring->frames[ring->head];
    kira_telem_stats_t s;
    memset(&s, 0, sizeof(s));

    s.sample_count = ring->count;
    s.first_ts_ms = first->timestamp_ms;
    s.last_ts_ms = first->timestamp_ms;

    s.cpu_min = s.cpu_max = first->cpu_pct;
    s.ram_min_mb = s.ram_max_mb = first->ram_used_mb;
    s.gpu_temp_min_c = s.gpu_temp_max_c = first->gpu_temp_c;
    s.fps_min = s.fps_max = first->fps;
    s.power_min_mw = s.power_max_mw = first->power_mw;

    double cpu_sum = 0.0;
    double ram_sum = 0.0;
    double gpu_sum = 0.0;
    double fps_sum = 0.0;
    double power_sum = 0.0;

    for (size_t i = 0; i < ring->count; i++) {
        const kira_telem_frame_t *f =
            &ring->frames[(ring->head + i) % ring->capacity];

        if (i == ring->count - 1) {
            s.last_ts_ms = f->timestamp_ms;
        }

        if (f->cpu_pct < s.cpu_min) s.cpu_min = f->cpu_pct;
        if (f->cpu_pct > s.cpu_max) s.cpu_max = f->cpu_pct;
        cpu_sum += f->cpu_pct;

        if (f->ram_used_mb < s.ram_min_mb) s.ram_min_mb = f->ram_used_mb;
        if (f->ram_used_mb > s.ram_max_mb) s.ram_max_mb = f->ram_used_mb;
        ram_sum += (double)f->ram_used_mb;

        if (f->gpu_temp_c < s.gpu_temp_min_c) s.gpu_temp_min_c = f->gpu_temp_c;
        if (f->gpu_temp_c > s.gpu_temp_max_c) s.gpu_temp_max_c = f->gpu_temp_c;
        gpu_sum += f->gpu_temp_c;

        if (f->fps < s.fps_min) s.fps_min = f->fps;
        if (f->fps > s.fps_max) s.fps_max = f->fps;
        fps_sum += f->fps;

        if (f->power_mw < s.power_min_mw) s.power_min_mw = f->power_mw;
        if (f->power_mw > s.power_max_mw) s.power_max_mw = f->power_mw;
        power_sum += (double)f->power_mw;
    }

    double denom = (double)ring->count;
    s.cpu_avg = cpu_sum / denom;
    s.ram_avg_mb = ram_sum / denom;
    s.gpu_temp_avg_c = gpu_sum / denom;
    s.fps_avg = fps_sum / denom;
    s.power_avg_mw = power_sum / denom;

    *out_stats = s;
    return KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_ring_query_range(const kira_telem_ring_t *ring,
                                             uint64_t start_ts_ms,
                                             uint64_t end_ts_ms,
                                             kira_telem_frame_t *out_frames,
                                             size_t max_frames,
                                             size_t *out_count) {
    if (!kt_validate_ring(ring) || !kt_validate_range(start_ts_ms, end_ts_ms)) {
        return KIRA_TELEM_ERR_INVALID;
    }
    if (max_frames > 0 && out_frames == NULL) {
        return KIRA_TELEM_ERR_INVALID;
    }

    size_t matched = 0;
    for (size_t i = 0; i < ring->count; i++) {
        const kira_telem_frame_t *f =
            &ring->frames[(ring->head + i) % ring->capacity];
        if (kt_in_range(f->timestamp_ms, start_ts_ms, end_ts_ms)) {
            if (matched < max_frames) {
                out_frames[matched] = *f;
            }
            matched++;
        }
    }

    if (out_count != NULL) {
        *out_count = matched;
    }

    if (matched > max_frames) {
        return KIRA_TELEM_ERR_BUFFER_TOO_SMALL;
    }

    return KIRA_TELEM_OK;
}

/* --------------------------------------------------------------------------
 * Escaping & Single-Frame Formatting
 * -------------------------------------------------------------------------- */

kira_telem_err_t kira_telem_csv_escape_field(const char *src,
                                             char *dst,
                                             size_t dst_size,
                                             size_t *out_len) {
    if (src == NULL) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kt_writer_t w;
    kt_writer_init(&w, dst, dst_size);
    kt_writer_write_csv_field(&w, src);

    if (out_len != NULL) {
        *out_len = w.len;
    }
    return w.overflow ? KIRA_TELEM_ERR_BUFFER_TOO_SMALL : KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_json_escape_string(const char *src,
                                               char *dst,
                                               size_t dst_size,
                                               size_t *out_len) {
    if (src == NULL) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kt_writer_t w;
    kt_writer_init(&w, dst, dst_size);
    kt_writer_write_json_escaped(&w, src);

    if (out_len != NULL) {
        *out_len = w.len;
    }
    return w.overflow ? KIRA_TELEM_ERR_BUFFER_TOO_SMALL : KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_format_frame_csv(const kira_telem_frame_t *frame,
                                             bool use_crlf,
                                             bool include_tag,
                                             char *buf,
                                             size_t buf_size,
                                             size_t *out_len) {
    if (!kt_validate_frame(frame)) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kt_writer_t w;
    kt_writer_init(&w, buf, buf_size);
    kt_writer_write_csv_row(&w, frame, use_crlf, include_tag);

    if (out_len != NULL) {
        *out_len = w.len;
    }
    return w.overflow ? KIRA_TELEM_ERR_BUFFER_TOO_SMALL : KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_format_frame_jsonl(const kira_telem_frame_t *frame,
                                               bool include_tag,
                                               bool omit_empty_tag,
                                               char *buf,
                                               size_t buf_size,
                                               size_t *out_len) {
    if (!kt_validate_frame(frame)) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kt_writer_t w;
    kt_writer_init(&w, buf, buf_size);
    kt_writer_write_jsonl_row(&w, frame, include_tag, omit_empty_tag);

    if (out_len != NULL) {
        *out_len = w.len;
    }
    return w.overflow ? KIRA_TELEM_ERR_BUFFER_TOO_SMALL : KIRA_TELEM_OK;
}

/* --------------------------------------------------------------------------
 * Ring Export: CSV
 * -------------------------------------------------------------------------- */

kira_telem_err_t kira_telem_export_csv_string(const kira_telem_ring_t *ring,
                                              const kira_telem_csv_opts_t *opts,
                                              char *buf,
                                              size_t buf_size,
                                              size_t *out_len) {
    if (!kt_validate_ring(ring)) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kira_telem_csv_opts_t cfg;
    if (opts != NULL) {
        cfg = *opts;
    } else {
        kira_telem_csv_opts_default(&cfg);
    }

    if (!kt_validate_range(cfg.start_ts_ms, cfg.end_ts_ms)) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kt_writer_t w;
    kt_writer_init(&w, buf, buf_size);

    if (cfg.include_header) {
        kt_writer_puts(&w, "timestamp_ms,cpu_pct,ram_used_mb,gpu_temp_c,fps,power_mw");
        if (cfg.include_tag) {
            kt_writer_puts(&w, ",tag");
        }
        if (cfg.use_crlf) {
            kt_writer_putc(&w, '\r');
        }
        kt_writer_putc(&w, '\n');
    }

    for (size_t i = 0; i < ring->count; i++) {
        const kira_telem_frame_t *f =
            &ring->frames[(ring->head + i) % ring->capacity];
        if (!kt_in_range(f->timestamp_ms, cfg.start_ts_ms, cfg.end_ts_ms)) {
            continue;
        }
        kt_writer_write_csv_row(&w, f, cfg.use_crlf, cfg.include_tag);
    }

    if (out_len != NULL) {
        *out_len = w.len;
    }

    return w.overflow ? KIRA_TELEM_ERR_BUFFER_TOO_SMALL : KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_export_csv_file(const kira_telem_ring_t *ring,
                                            const kira_telem_csv_opts_t *opts,
                                            const char *filepath) {
    if (!kt_validate_ring(ring) || filepath == NULL || filepath[0] == '\0') {
        return KIRA_TELEM_ERR_INVALID;
    }

    size_t needed = 0;
    kira_telem_err_t err = kira_telem_export_csv_string(ring, opts, NULL, 0, &needed);
    if (err != KIRA_TELEM_ERR_BUFFER_TOO_SMALL && err != KIRA_TELEM_OK) {
        return err;
    }
    if (needed == SIZE_MAX) {
        return KIRA_TELEM_ERR_NOMEM;
    }

    char *tmp = (char *)malloc(needed + 1);
    if (tmp == NULL) {
        return KIRA_TELEM_ERR_NOMEM;
    }

    size_t written = 0;
    err = kira_telem_export_csv_string(ring, opts, tmp, needed + 1, &written);
    if (err != KIRA_TELEM_OK) {
        free(tmp);
        return err;
    }

    err = kt_write_all_to_file(filepath, tmp, written);
    free(tmp);
    return err;
}

/* --------------------------------------------------------------------------
 * Ring Export: JSONL
 * -------------------------------------------------------------------------- */

kira_telem_err_t kira_telem_export_jsonl_string(const kira_telem_ring_t *ring,
                                                const kira_telem_jsonl_opts_t *opts,
                                                char *buf,
                                                size_t buf_size,
                                                size_t *out_len) {
    if (!kt_validate_ring(ring)) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kira_telem_jsonl_opts_t cfg;
    if (opts != NULL) {
        cfg = *opts;
    } else {
        kira_telem_jsonl_opts_default(&cfg);
    }

    if (!kt_validate_range(cfg.start_ts_ms, cfg.end_ts_ms)) {
        return KIRA_TELEM_ERR_INVALID;
    }

    kt_writer_t w;
    kt_writer_init(&w, buf, buf_size);

    for (size_t i = 0; i < ring->count; i++) {
        const kira_telem_frame_t *f =
            &ring->frames[(ring->head + i) % ring->capacity];
        if (!kt_in_range(f->timestamp_ms, cfg.start_ts_ms, cfg.end_ts_ms)) {
            continue;
        }
        kt_writer_write_jsonl_row(&w, f, cfg.include_tag, cfg.omit_empty_tag);
    }

    if (out_len != NULL) {
        *out_len = w.len;
    }

    return w.overflow ? KIRA_TELEM_ERR_BUFFER_TOO_SMALL : KIRA_TELEM_OK;
}

kira_telem_err_t kira_telem_export_jsonl_file(const kira_telem_ring_t *ring,
                                              const kira_telem_jsonl_opts_t *opts,
                                              const char *filepath) {
    if (!kt_validate_ring(ring) || filepath == NULL || filepath[0] == '\0') {
        return KIRA_TELEM_ERR_INVALID;
    }

    size_t needed = 0;
    kira_telem_err_t err = kira_telem_export_jsonl_string(ring, opts, NULL, 0, &needed);
    if (err != KIRA_TELEM_ERR_BUFFER_TOO_SMALL && err != KIRA_TELEM_OK) {
        return err;
    }
    if (needed == SIZE_MAX) {
        return KIRA_TELEM_ERR_NOMEM;
    }

    char *tmp = (char *)malloc(needed + 1);
    if (tmp == NULL) {
        return KIRA_TELEM_ERR_NOMEM;
    }

    size_t written = 0;
    err = kira_telem_export_jsonl_string(ring, opts, tmp, needed + 1, &written);
    if (err != KIRA_TELEM_OK) {
        free(tmp);
        return err;
    }

    err = kt_write_all_to_file(filepath, tmp, written);
    free(tmp);
    return err;
}

/* --------------------------------------------------------------------------
 * Rotating 0600 JSONL Audit Ring
 * -------------------------------------------------------------------------- */

int kira_telem_audit_append_jsonl(const char *path,
                                  size_t max_bytes,
                                  const char *json_line) {
    if (path == NULL || path[0] == '\0' ||
        max_bytes == 0 ||
        json_line == NULL || json_line[0] == '\0') {
        return KIRA_TELEM_ERR_INVALID;
    }

    size_t line_len = strlen(json_line);
    bool need_nl = (json_line[line_len - 1] != '\n');
    if (need_nl && line_len == SIZE_MAX) {
        return KIRA_TELEM_ERR_NOMEM;
    }
    size_t write_len = line_len + (need_nl ? 1 : 0);

    char stack_buf[4096];
    char *heap_buf = NULL;
    const char *out_buf = NULL;
    if (!need_nl) {
        out_buf = json_line;
    } else if (write_len <= sizeof(stack_buf)) {
        memcpy(stack_buf, json_line, line_len);
        stack_buf[line_len] = '\n';
        out_buf = stack_buf;
    } else {
        heap_buf = (char *)malloc(write_len);
        if (heap_buf == NULL) {
            return KIRA_TELEM_ERR_NOMEM;
        }
        memcpy(heap_buf, json_line, line_len);
        heap_buf[line_len] = '\n';
        out_buf = heap_buf;
    }

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
            free(heap_buf);
            return KIRA_TELEM_ERR_IO;
        }
    } else if (errno != ENOENT) {
        free(heap_buf);
        return KIRA_TELEM_ERR_IO;
    }

    int fd = open(path,
                  O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
                  (mode_t)0600);
    if (fd < 0) {
        free(heap_buf);
        return KIRA_TELEM_ERR_IO;
    }

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        free(heap_buf);
        return KIRA_TELEM_ERR_IO;
    }

    bool need_rotate = false;
    if (st.st_size > 0) {
        uint64_t cur_sz = (uint64_t)st.st_size;
        if (cur_sz >= (uint64_t)max_bytes ||
            (uint64_t)write_len > (uint64_t)max_bytes ||
            cur_sz > (uint64_t)max_bytes - (uint64_t)write_len) {
            need_rotate = true;
        }
    }

    if (need_rotate) {
        (void)close(fd);

        char rot_path[PATH_MAX];
        int n = snprintf(rot_path, sizeof(rot_path), "%s.1", path);
        if (n < 0 || (size_t)n >= sizeof(rot_path)) {
            free(heap_buf);
            return KIRA_TELEM_ERR_IO;
        }

        struct stat rot_st;
        if (lstat(rot_path, &rot_st) == 0) {
            if (S_ISLNK(rot_st.st_mode) || !S_ISREG(rot_st.st_mode)) {
                free(heap_buf);
                return KIRA_TELEM_ERR_IO;
            }
        } else if (errno != ENOENT) {
            free(heap_buf);
            return KIRA_TELEM_ERR_IO;
        }

        if (rename(path, rot_path) != 0) {
            free(heap_buf);
            return KIRA_TELEM_ERR_IO;
        }
        kt_fsync_parent_dir(path);

        fd = open(path,
                  O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
                  (mode_t)0600);
        if (fd < 0) {
            free(heap_buf);
            return KIRA_TELEM_ERR_IO;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            (void)close(fd);
            free(heap_buf);
            return KIRA_TELEM_ERR_IO;
        }
    }

    if (!kt_write_fd_all(fd, out_buf, write_len)) {
        (void)close(fd);
        free(heap_buf);
        return KIRA_TELEM_ERR_IO;
    }

    if (!kt_fsync_fd(fd)) {
        (void)close(fd);
        free(heap_buf);
        return KIRA_TELEM_ERR_IO;
    }

    if (close(fd) != 0) {
        free(heap_buf);
        return KIRA_TELEM_ERR_IO;
    }

    free(heap_buf);
    return KIRA_TELEM_OK;
}
