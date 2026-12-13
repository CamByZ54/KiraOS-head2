#ifndef KIRA_CSRDV_H
#define KIRA_CSRDV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N48 CS-RDV: Capability-Scoped Redacted Diagnostic Views
 * Pure C11, zero external dependencies.
 */

#define KIRA_RDV_CAP_PROC_META   (1U << 0)
#define KIRA_RDV_CAP_MEM_SUMMARY (1U << 1)
#define KIRA_RDV_CAP_CRASH_RING  (1U << 2)
#define KIRA_RDV_CAP_ALL \
    (KIRA_RDV_CAP_PROC_META | KIRA_RDV_CAP_MEM_SUMMARY | KIRA_RDV_CAP_CRASH_RING)

/*
 * Redact secrets following sensitive markers (Bearer , sk-, ghp_, -----BEGIN,
 * password=, token=, KIRA_VAULT_) up to whitespace/quote/newline with
 * "[REDACTED]", strip control characters (< 0x20 except '\n' and '\t'),
 * and safely NUL-terminate out.
 *
 * Returns 0 on success, -EINVAL on invalid arguments, or -ENOSPC if out_cap
 * is insufficient.
 */
int kira_csrdv_redact_text(const char *in, char *out, size_t out_cap,
                           size_t *out_redacted_count);

/*
 * Render a compact, capability-scoped JSON diagnostic view containing only
 * sections authorized by cap_mask (proc_meta, mem_summary, crash_ring),
 * a redacted and JSON-escaped note, and "redacted_secrets": N.
 *
 * Rejects cap_mask == 0 (or no valid capability bits) with -EACCES.
 * Returns 0 on success, -EINVAL on invalid arguments, or -ENOSPC if out_cap
 * is insufficient.
 */
int kira_csrdv_render_json(uint32_t cap_mask, const char *raw_note,
                           char *out, size_t out_cap);

/*
 * Run built-in self-tests for redaction, capability scoping, and JSON output.
 * Returns 0 on success, negative errno on failure.
 */
int kira_csrdv_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CSRDV_H */
