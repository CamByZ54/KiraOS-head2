#include "kira_print.h"

#include <string.h>

/* ---- Internal helpers ---- */

static void copy_str(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static kira_printer_t *find_printer_mut(kira_print_spooler_t *spooler,
                                        uint32_t printer_id) {
    if (!spooler || printer_id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PRINT_MAX_PRINTERS; ++i) {
        if (spooler->printers[i].in_use &&
            spooler->printers[i].id == printer_id) {
            return &spooler->printers[i];
        }
    }
    return NULL;
}

static const kira_printer_t *find_printer_const(const kira_print_spooler_t *spooler,
                                                uint32_t printer_id) {
    if (!spooler || printer_id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PRINT_MAX_PRINTERS; ++i) {
        if (spooler->printers[i].in_use &&
            spooler->printers[i].id == printer_id) {
            return &spooler->printers[i];
        }
    }
    return NULL;
}

static kira_print_job_t *find_job_mut(kira_print_spooler_t *spooler,
                                      uint32_t job_id) {
    if (!spooler || job_id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        if (spooler->jobs[i].in_use && spooler->jobs[i].id == job_id) {
            return &spooler->jobs[i];
        }
    }
    return NULL;
}

static const kira_print_job_t *find_job_const(const kira_print_spooler_t *spooler,
                                              uint32_t job_id) {
    if (!spooler || job_id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        if (spooler->jobs[i].in_use && spooler->jobs[i].id == job_id) {
            return &spooler->jobs[i];
        }
    }
    return NULL;
}

static void emit_transition(kira_print_spooler_t *spooler,
                            const kira_print_job_t *job,
                            kira_job_state_t old_state,
                            kira_job_state_t new_state) {
    if (spooler && spooler->event_cb && job && old_state != new_state) {
        spooler->event_cb(job, old_state, new_state, spooler->event_user_data);
    }
}

static bool job_is_higher_priority(const kira_print_job_t *a,
                                   const kira_print_job_t *b) {
    if (a->priority != b->priority) {
        return a->priority > b->priority;
    }
    return a->submit_seq < b->submit_seq;
}

static uint64_t job_required_pages(const kira_print_job_t *job) {
    return (uint64_t)job->total_pages * (uint64_t)job->copies;
}

static bool duplex_mode_valid(kira_duplex_mode_t mode) {
    return mode == KIRA_DUPLEX_NONE ||
           mode == KIRA_DUPLEX_LONG_EDGE ||
           mode == KIRA_DUPLEX_SHORT_EDGE;
}

/* ---- Lifecycle & helpers ---- */

int kira_print_init(kira_print_spooler_t *spooler) {
    if (!spooler) {
        return KIRA_PRINT_ERR_ARGS;
    }
    memset(spooler, 0, sizeof(*spooler));
    spooler->next_printer_id = 1U;
    spooler->next_job_id     = 1U;
    spooler->next_submit_seq = 1U;
    return KIRA_PRINT_OK;
}

void kira_print_set_event_callback(kira_print_spooler_t *spooler,
                                   kira_print_event_cb_t cb,
                                   void *user_data) {
    if (!spooler) {
        return;
    }
    spooler->event_cb        = cb;
    spooler->event_user_data = user_data;
}

bool kira_print_uri_valid(const char *uri) {
    if (!uri) {
        return false;
    }
    const char *rest = NULL;
    if (strncmp(uri, "ipp://", 6U) == 0) {
        rest = uri + 6U;
    } else if (strncmp(uri, "ipps://", 7U) == 0) {
        rest = uri + 7U;
    } else {
        return false;
    }

    size_t rest_len = strlen(rest);
    if (rest_len == 0U || strlen(uri) >= KIRA_PRINT_URI_MAX) {
        return false;
    }
    /* Host portion must not start with '/' or ':' */
    if (rest[0] == '/' || rest[0] == ':') {
        return false;
    }
    /* Reject whitespace and ASCII control characters */
    for (size_t i = 0; i < rest_len; ++i) {
        unsigned char c = (unsigned char)rest[i];
        if (c <= 0x20U || c >= 0x7FU) {
            return false;
        }
    }
    return true;
}

const char *kira_printer_state_str(kira_printer_state_t state) {
    switch (state) {
        case KIRA_PRINTER_ONLINE:  return "ONLINE";
        case KIRA_PRINTER_PAUSED:  return "PAUSED";
        case KIRA_PRINTER_OFFLINE: return "OFFLINE";
        default:                   return "UNKNOWN";
    }
}

const char *kira_job_state_str(kira_job_state_t state) {
    switch (state) {
        case KIRA_JOB_PENDING:   return "PENDING";
        case KIRA_JOB_PRINTING:  return "PRINTING";
        case KIRA_JOB_COMPLETED: return "COMPLETED";
        case KIRA_JOB_CANCELED:  return "CANCELED";
        case KIRA_JOB_ERROR:     return "ERROR";
        default:                 return "UNKNOWN";
    }
}

const char *kira_duplex_mode_str(kira_duplex_mode_t mode) {
    switch (mode) {
        case KIRA_DUPLEX_NONE:       return "one-sided";
        case KIRA_DUPLEX_LONG_EDGE:  return "two-sided-long-edge";
        case KIRA_DUPLEX_SHORT_EDGE: return "two-sided-short-edge";
        default:                     return "unknown";
    }
}

/* ---- Printer registry ---- */

int kira_print_register_printer(kira_print_spooler_t *spooler,
                                const kira_printer_spec_t *spec,
                                uint32_t *out_printer_id) {
    if (!spooler || !spec || !spec->name || spec->name[0] == '\0') {
        return KIRA_PRINT_ERR_ARGS;
    }
    if (spec->dpi < KIRA_PRINT_DPI_MIN || spec->dpi > KIRA_PRINT_DPI_MAX) {
        return KIRA_PRINT_ERR_ARGS;
    }
    if (!kira_print_uri_valid(spec->uri)) {
        return KIRA_PRINT_ERR_URI;
    }

    size_t free_idx = KIRA_PRINT_MAX_PRINTERS;
    for (size_t i = 0; i < KIRA_PRINT_MAX_PRINTERS; ++i) {
        if (spooler->printers[i].in_use) {
            if (strcmp(spooler->printers[i].name, spec->name) == 0) {
                return KIRA_PRINT_ERR_DUPLICATE;
            }
        } else if (free_idx == KIRA_PRINT_MAX_PRINTERS) {
            free_idx = i;
        }
    }

    if (free_idx == KIRA_PRINT_MAX_PRINTERS) {
        return KIRA_PRINT_ERR_FULL;
    }

    kira_printer_t *p = &spooler->printers[free_idx];
    memset(p, 0, sizeof(*p));
    p->id               = spooler->next_printer_id++;
    p->in_use           = true;
    copy_str(p->name, sizeof(p->name), spec->name);
    copy_str(p->uri, sizeof(p->uri), spec->uri);
    p->dpi              = spec->dpi;
    p->duplex_supported = spec->duplex_supported;
    p->color_supported  = spec->color_supported;

    if (!spec->online) {
        p->state = KIRA_PRINTER_OFFLINE;
    } else if (spec->paused) {
        p->state = KIRA_PRINTER_PAUSED;
    } else {
        p->state = KIRA_PRINTER_ONLINE;
    }

    if (spooler->default_printer_id == 0U) {
        spooler->default_printer_id = p->id;
    }
    if (out_printer_id) {
        *out_printer_id = p->id;
    }
    return KIRA_PRINT_OK;
}

int kira_print_unregister_printer(kira_print_spooler_t *spooler,
                                  uint32_t printer_id) {
    kira_printer_t *p = find_printer_mut(spooler, printer_id);
    if (!p) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }

    /* Refuse unregister while printer has active or pending jobs */
    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        const kira_print_job_t *j = &spooler->jobs[i];
        if (j->in_use && j->printer_id == printer_id &&
            (j->state == KIRA_JOB_PENDING || j->state == KIRA_JOB_PRINTING)) {
            return KIRA_PRINT_ERR_STATE;
        }
    }

    p->in_use = false;

    if (spooler->default_printer_id == printer_id) {
        spooler->default_printer_id = 0U;
        for (size_t i = 0; i < KIRA_PRINT_MAX_PRINTERS; ++i) {
            if (spooler->printers[i].in_use) {
                spooler->default_printer_id = spooler->printers[i].id;
                break;
            }
        }
    }
    return KIRA_PRINT_OK;
}

const kira_printer_t *kira_print_get_printer(const kira_print_spooler_t *spooler,
                                             uint32_t printer_id) {
    return find_printer_const(spooler, printer_id);
}

const kira_printer_t *kira_print_find_printer_by_name(const kira_print_spooler_t *spooler,
                                                      const char *name) {
    if (!spooler || !name || name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PRINT_MAX_PRINTERS; ++i) {
        if (spooler->printers[i].in_use &&
            strcmp(spooler->printers[i].name, name) == 0) {
            return &spooler->printers[i];
        }
    }
    return NULL;
}

int kira_print_set_default_printer(kira_print_spooler_t *spooler,
                                   uint32_t printer_id) {
    if (!find_printer_mut(spooler, printer_id)) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    spooler->default_printer_id = printer_id;
    return KIRA_PRINT_OK;
}

uint32_t kira_print_get_default_printer(const kira_print_spooler_t *spooler) {
    return spooler ? spooler->default_printer_id : 0U;
}

int kira_print_pause_printer(kira_print_spooler_t *spooler,
                             uint32_t printer_id) {
    kira_printer_t *p = find_printer_mut(spooler, printer_id);
    if (!p) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (p->state == KIRA_PRINTER_OFFLINE) {
        return KIRA_PRINT_ERR_STATE;
    }
    p->state = KIRA_PRINTER_PAUSED;
    return KIRA_PRINT_OK;
}

int kira_print_resume_printer(kira_print_spooler_t *spooler,
                              uint32_t printer_id) {
    kira_printer_t *p = find_printer_mut(spooler, printer_id);
    if (!p) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (p->state == KIRA_PRINTER_OFFLINE) {
        return KIRA_PRINT_ERR_STATE;
    }
    p->state = KIRA_PRINTER_ONLINE;
    return KIRA_PRINT_OK;
}

int kira_print_set_printer_online(kira_print_spooler_t *spooler,
                                  uint32_t printer_id,
                                  bool online) {
    kira_printer_t *p = find_printer_mut(spooler, printer_id);
    if (!p) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (!online) {
        p->state = KIRA_PRINTER_OFFLINE;
    } else if (p->state == KIRA_PRINTER_OFFLINE) {
        p->state = KIRA_PRINTER_ONLINE;
    }
    return KIRA_PRINT_OK;
}

size_t kira_print_list_printers(const kira_print_spooler_t *spooler,
                                uint32_t *out_ids,
                                size_t max_ids) {
    if (!spooler) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0; i < KIRA_PRINT_MAX_PRINTERS; ++i) {
        if (spooler->printers[i].in_use) {
            if (out_ids && count < max_ids) {
                out_ids[count] = spooler->printers[i].id;
            }
            count++;
        }
    }
    return count;
}

/* ---- Job submission & lifecycle ---- */

int kira_print_submit_job(kira_print_spooler_t *spooler,
                          const kira_job_submit_t *req,
                          time_t now,
                          uint32_t *out_job_id) {
    if (!spooler || !req || !req->title || req->title[0] == '\0') {
        return KIRA_PRINT_ERR_ARGS;
    }
    if (req->copies == 0U || req->total_pages == 0U) {
        return KIRA_PRINT_ERR_ARGS;
    }
    if (!duplex_mode_valid(req->duplex)) {
        return KIRA_PRINT_ERR_ARGS;
    }

    uint8_t priority = req->priority;
    if (priority == 0U) {
        priority = KIRA_PRINT_PRIO_DEFAULT;
    } else if (priority < KIRA_PRINT_PRIO_MIN || priority > KIRA_PRINT_PRIO_MAX) {
        return KIRA_PRINT_ERR_ARGS;
    }

    uint32_t target_printer_id = req->printer_id != 0U
                                     ? req->printer_id
                                     : spooler->default_printer_id;
    const kira_printer_t *printer = find_printer_const(spooler, target_printer_id);
    if (!printer) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }

    /* Capability checks against target printer */
    if (req->use_color && !printer->color_supported) {
        return KIRA_PRINT_ERR_CAPABILITY;
    }
    if (req->duplex != KIRA_DUPLEX_NONE && !printer->duplex_supported) {
        return KIRA_PRINT_ERR_CAPABILITY;
    }
    uint32_t effective_dpi = req->dpi != 0U ? req->dpi : printer->dpi;
    if (effective_dpi < KIRA_PRINT_DPI_MIN || effective_dpi > printer->dpi) {
        return KIRA_PRINT_ERR_CAPABILITY;
    }

    size_t free_idx = KIRA_PRINT_MAX_JOBS;
    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        if (!spooler->jobs[i].in_use) {
            free_idx = i;
            break;
        }
    }
    if (free_idx == KIRA_PRINT_MAX_JOBS) {
        return KIRA_PRINT_ERR_FULL;
    }

    kira_print_job_t *job = &spooler->jobs[free_idx];
    memset(job, 0, sizeof(*job));
    job->id            = spooler->next_job_id++;
    job->printer_id    = printer->id;
    job->in_use        = true;
    job->state         = KIRA_JOB_PENDING;
    job->priority      = priority;
    job->copies        = req->copies;
    job->total_pages   = req->total_pages;
    job->pages_printed = 0U;
    job->use_color     = req->use_color;
    job->duplex        = req->duplex;
    job->dpi           = effective_dpi;
    job->payload_bytes = req->payload_bytes;
    job->submit_seq    = spooler->next_submit_seq++;
    job->created_at    = now;

    copy_str(job->title, sizeof(job->title), req->title);
    copy_str(job->owner, sizeof(job->owner),
             (req->owner && req->owner[0] != '\0') ? req->owner : "anonymous");
    copy_str(job->mime_type, sizeof(job->mime_type),
             (req->mime_type && req->mime_type[0] != '\0') ? req->mime_type
                                                           : "application/pdf");

    if (out_job_id) {
        *out_job_id = job->id;
    }
    return KIRA_PRINT_OK;
}

const kira_print_job_t *kira_print_get_job(const kira_print_spooler_t *spooler,
                                           uint32_t job_id) {
    return find_job_const(spooler, job_id);
}

int kira_print_set_job_priority(kira_print_spooler_t *spooler,
                                uint32_t job_id,
                                uint8_t priority) {
    if (priority < KIRA_PRINT_PRIO_MIN || priority > KIRA_PRINT_PRIO_MAX) {
        return KIRA_PRINT_ERR_ARGS;
    }
    kira_print_job_t *job = find_job_mut(spooler, job_id);
    if (!job) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (job->state != KIRA_JOB_PENDING) {
        return KIRA_PRINT_ERR_STATE;
    }
    job->priority = priority;
    return KIRA_PRINT_OK;
}

int kira_print_dispatch_next(kira_print_spooler_t *spooler,
                             uint32_t printer_id,
                             time_t now,
                             uint32_t *out_job_id) {
    kira_printer_t *printer = find_printer_mut(spooler, printer_id);
    if (!printer) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (printer->state != KIRA_PRINTER_ONLINE || printer->active_job_id != 0U) {
        return KIRA_PRINT_ERR_STATE;
    }

    kira_print_job_t *best = NULL;
    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        kira_print_job_t *j = &spooler->jobs[i];
        if (!j->in_use || j->printer_id != printer_id ||
            j->state != KIRA_JOB_PENDING) {
            continue;
        }
        if (!best || job_is_higher_priority(j, best)) {
            best = j;
        }
    }

    if (!best) {
        return KIRA_PRINT_ERR_EMPTY;
    }

    kira_job_state_t old_state = best->state;
    best->state                = KIRA_JOB_PRINTING;
    best->started_at           = now;
    printer->active_job_id     = best->id;

    emit_transition(spooler, best, old_state, best->state);

    if (out_job_id) {
        *out_job_id = best->id;
    }
    return KIRA_PRINT_OK;
}

int kira_print_advance_job(kira_print_spooler_t *spooler,
                           uint32_t job_id,
                           uint32_t pages_delta,
                           time_t now) {
    if (pages_delta == 0U) {
        return KIRA_PRINT_ERR_ARGS;
    }
    kira_print_job_t *job = find_job_mut(spooler, job_id);
    if (!job) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (job->state != KIRA_JOB_PRINTING) {
        return KIRA_PRINT_ERR_STATE;
    }

    kira_printer_t *printer = find_printer_mut(spooler, job->printer_id);
    if (!printer || printer->state != KIRA_PRINTER_ONLINE) {
        return KIRA_PRINT_ERR_STATE;
    }

    uint64_t required  = job_required_pages(job);
    uint64_t remaining = (job->pages_printed < required)
                             ? (required - job->pages_printed)
                             : 0U;
    uint64_t applied   = ((uint64_t)pages_delta > remaining)
                             ? remaining
                             : (uint64_t)pages_delta;

    job->pages_printed          += applied;
    printer->total_pages_printed += applied;

    if (job->pages_printed >= required) {
        kira_job_state_t old_state = job->state;
        job->state                 = KIRA_JOB_COMPLETED;
        job->finished_at           = now;
        printer->completed_jobs++;
        if (printer->active_job_id == job->id) {
            printer->active_job_id = 0U;
        }
        emit_transition(spooler, job, old_state, job->state);
    }
    return KIRA_PRINT_OK;
}

int kira_print_complete_job(kira_print_spooler_t *spooler,
                            uint32_t job_id,
                            time_t now) {
    kira_print_job_t *job = find_job_mut(spooler, job_id);
    if (!job) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (job->state != KIRA_JOB_PRINTING) {
        return KIRA_PRINT_ERR_STATE;
    }

    kira_printer_t *printer = find_printer_mut(spooler, job->printer_id);
    if (!printer || printer->state != KIRA_PRINTER_ONLINE) {
        return KIRA_PRINT_ERR_STATE;
    }

    uint64_t required = job_required_pages(job);
    if (job->pages_printed < required) {
        uint64_t remaining = required - job->pages_printed;
        job->pages_printed           = required;
        printer->total_pages_printed += remaining;
    }

    kira_job_state_t old_state = job->state;
    job->state                 = KIRA_JOB_COMPLETED;
    job->finished_at           = now;
    printer->completed_jobs++;
    if (printer->active_job_id == job->id) {
        printer->active_job_id = 0U;
    }
    emit_transition(spooler, job, old_state, job->state);
    return KIRA_PRINT_OK;
}

int kira_print_fail_job(kira_print_spooler_t *spooler,
                        uint32_t job_id,
                        const char *reason,
                        time_t now) {
    kira_print_job_t *job = find_job_mut(spooler, job_id);
    if (!job) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (job->state != KIRA_JOB_PRINTING) {
        return KIRA_PRINT_ERR_STATE;
    }

    kira_printer_t *printer = find_printer_mut(spooler, job->printer_id);
    if (printer) {
        printer->failed_jobs++;
        if (printer->active_job_id == job->id) {
            printer->active_job_id = 0U;
        }
    }

    kira_job_state_t old_state = job->state;
    job->state                 = KIRA_JOB_ERROR;
    job->finished_at           = now;
    copy_str(job->error_message, sizeof(job->error_message),
             (reason && reason[0] != '\0') ? reason : "printer error");

    emit_transition(spooler, job, old_state, job->state);
    return KIRA_PRINT_OK;
}

int kira_print_cancel_job(kira_print_spooler_t *spooler,
                          uint32_t job_id,
                          time_t now) {
    kira_print_job_t *job = find_job_mut(spooler, job_id);
    if (!job) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (job->state != KIRA_JOB_PENDING && job->state != KIRA_JOB_PRINTING) {
        return KIRA_PRINT_ERR_STATE;
    }

    kira_printer_t *printer = find_printer_mut(spooler, job->printer_id);
    if (printer) {
        printer->canceled_jobs++;
        if (printer->active_job_id == job->id) {
            printer->active_job_id = 0U;
        }
    }

    kira_job_state_t old_state = job->state;
    job->state                 = KIRA_JOB_CANCELED;
    job->finished_at           = now;

    emit_transition(spooler, job, old_state, job->state);
    return KIRA_PRINT_OK;
}

int kira_print_retry_job(kira_print_spooler_t *spooler, uint32_t job_id) {
    kira_print_job_t *job = find_job_mut(spooler, job_id);
    if (!job) {
        return KIRA_PRINT_ERR_NOT_FOUND;
    }
    if (job->state != KIRA_JOB_ERROR) {
        return KIRA_PRINT_ERR_STATE;
    }

    kira_job_state_t old_state = job->state;
    job->state                 = KIRA_JOB_PENDING;
    job->pages_printed         = 0U;
    job->started_at            = 0;
    job->finished_at           = 0;
    job->error_message[0]      = '\0';
    job->submit_seq            = spooler->next_submit_seq++;

    emit_transition(spooler, job, old_state, job->state);
    return KIRA_PRINT_OK;
}

size_t kira_print_purge_finished(kira_print_spooler_t *spooler,
                                 uint32_t printer_id) {
    if (!spooler) {
        return 0U;
    }
    size_t purged = 0U;
    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        kira_print_job_t *j = &spooler->jobs[i];
        if (!j->in_use) {
            continue;
        }
        if (printer_id != 0U && j->printer_id != printer_id) {
            continue;
        }
        if (j->state == KIRA_JOB_COMPLETED ||
            j->state == KIRA_JOB_CANCELED ||
            j->state == KIRA_JOB_ERROR) {
            j->in_use = false;
            purged++;
        }
    }
    return purged;
}

size_t kira_print_list_jobs(const kira_print_spooler_t *spooler,
                            uint32_t printer_id,
                            int state_filter,
                            uint32_t *out_ids,
                            size_t max_ids) {
    if (!spooler) {
        return 0U;
    }

    const kira_print_job_t *matched[KIRA_PRINT_MAX_JOBS];
    size_t count = 0U;

    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        const kira_print_job_t *j = &spooler->jobs[i];
        if (!j->in_use) {
            continue;
        }
        if (printer_id != 0U && j->printer_id != printer_id) {
            continue;
        }
        if (state_filter >= 0 && (int)j->state != state_filter) {
            continue;
        }
        matched[count++] = j;
    }

    /* Insertion sort: highest priority first, FIFO tie-break */
    for (size_t i = 1U; i < count; ++i) {
        const kira_print_job_t *key = matched[i];
        size_t pos = i;
        while (pos > 0U && job_is_higher_priority(key, matched[pos - 1U])) {
            matched[pos] = matched[pos - 1U];
            pos--;
        }
        matched[pos] = key;
    }

    if (out_ids) {
        size_t limit = count < max_ids ? count : max_ids;
        for (size_t i = 0; i < limit; ++i) {
            out_ids[i] = matched[i]->id;
        }
    }
    return count;
}

int kira_print_get_stats(const kira_print_spooler_t *spooler,
                         kira_print_stats_t *out_stats) {
    if (!spooler || !out_stats) {
        return KIRA_PRINT_ERR_ARGS;
    }
    memset(out_stats, 0, sizeof(*out_stats));

    for (size_t i = 0; i < KIRA_PRINT_MAX_PRINTERS; ++i) {
        const kira_printer_t *p = &spooler->printers[i];
        if (!p->in_use) {
            continue;
        }
        out_stats->printer_count++;
        out_stats->total_pages_printed += p->total_pages_printed;
        switch (p->state) {
            case KIRA_PRINTER_ONLINE:  out_stats->online_printers++;  break;
            case KIRA_PRINTER_PAUSED:  out_stats->paused_printers++;  break;
            case KIRA_PRINTER_OFFLINE: out_stats->offline_printers++; break;
            default: break;
        }
    }

    for (size_t i = 0; i < KIRA_PRINT_MAX_JOBS; ++i) {
        const kira_print_job_t *j = &spooler->jobs[i];
        if (!j->in_use) {
            continue;
        }
        out_stats->total_jobs++;
        switch (j->state) {
            case KIRA_JOB_PENDING:   out_stats->pending_jobs++;   break;
            case KIRA_JOB_PRINTING:  out_stats->printing_jobs++;  break;
            case KIRA_JOB_COMPLETED: out_stats->completed_jobs++; break;
            case KIRA_JOB_CANCELED:  out_stats->canceled_jobs++;  break;
            case KIRA_JOB_ERROR:     out_stats->error_jobs++;     break;
            default: break;
        }
    }

    return KIRA_PRINT_OK;
}

/* ---- RFC 8010 big-endian IPP binary header framing ---- */

int kira_print_encode_ipp_header(uint8_t major_ver,
                                 uint8_t minor_ver,
                                 uint16_t op_or_status,
                                 uint32_t request_id,
                                 uint8_t *out_buf,
                                 size_t buf_len) {
    if (!out_buf || buf_len < KIRA_PRINT_IPP_HEADER_SIZE || request_id == 0U) {
        return KIRA_PRINT_ERR_ARGS;
    }
    out_buf[0] = major_ver;
    out_buf[1] = minor_ver;
    out_buf[2] = (uint8_t)((op_or_status >> 8) & 0xFFU);
    out_buf[3] = (uint8_t)(op_or_status & 0xFFU);
    out_buf[4] = (uint8_t)((request_id >> 24) & 0xFFU);
    out_buf[5] = (uint8_t)((request_id >> 16) & 0xFFU);
    out_buf[6] = (uint8_t)((request_id >> 8) & 0xFFU);
    out_buf[7] = (uint8_t)(request_id & 0xFFU);
    return KIRA_PRINT_OK;
}

int kira_print_decode_ipp_header(const uint8_t *buf,
                                 size_t buf_len,
                                 uint8_t *major_ver,
                                 uint8_t *minor_ver,
                                 uint16_t *op_or_status,
                                 uint32_t *request_id) {
    if (!buf || buf_len < KIRA_PRINT_IPP_HEADER_SIZE) {
        return KIRA_PRINT_ERR_ARGS;
    }
    uint32_t req_id = ((uint32_t)buf[4] << 24) |
                      ((uint32_t)buf[5] << 16) |
                      ((uint32_t)buf[6] << 8)  |
                      (uint32_t)buf[7];
    if (req_id == 0U) {
        return KIRA_PRINT_ERR_ARGS;
    }
    if (major_ver) {
        *major_ver = buf[0];
    }
    if (minor_ver) {
        *minor_ver = buf[1];
    }
    if (op_or_status) {
        *op_or_status = (uint16_t)(((uint16_t)buf[2] << 8) | (uint16_t)buf[3]);
    }
    if (request_id) {
        *request_id = req_id;
    }
    return KIRA_PRINT_OK;
}
