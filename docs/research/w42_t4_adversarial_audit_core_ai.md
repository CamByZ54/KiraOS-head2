# Wave 41/42 Core Init, Compositor Bridges & `kira-ai` CLI — Adversarial Audit

**Audit Date:** 2026-12-12  
**Scope:**
- `src/init/kira_w41_t1_init_bridge.c` (+ `include/kira_w41_t1_bridge.h`, `src/init/kira_t1_init_wiring.c`, `src/init/kira_init.c`)
- `src/compositor/kira_w42_t2_bridge.c` (+ `include/kira_w42_t2_bridge.h`, `src/compositor/kira_signpost_ring.c`, `src/compositor/kira_folio_pin.c`, `src/compositor/kira_compositor.c`)
- `src/ai/kira_t4_ai_wiring.c` (+ `include/kira_t4_ai_wiring.h`)
- `src/ai/kira_ai.c` CLI entry (`main()`, lines 5901–6046)

**Audit Checklist:** Buffer truncation/overflow, dead wiring, unchecked return codes, static `.bss` leaks, and hardcoded workspace paths.

---

## Executive Summary

| Severity | Count | Summary |
|---|---:|---|
| **P0 (Critical)** | 0 | No memory corruption, stack/heap buffer overflow, static `.bss` leak in the 3 audited bridge/wiring units, or hardcoded `/working_dir` workspace paths found. |
| **P1 (High)** | 3 | FolioPin initialized to full framebuffer instead of `layout.work_area` (`kira_w42_t2_bridge.c`); silent truncation & uninitialized buffer risk in `kira-ai --query` (`kira_ai.c`); CLI flag misparsing (`--inspect-gguf --json` with 3 args) and unsanitized terminal output on rejected paths (`kira_ai.c`). |
| **P2 (Medium)** | 6 | Unchecked return codes & partial state mutation on error in `kira_w42_t2_bridge.c`; synthetic one-shot/discarded W42 bridge call in `kira_compositor.c` + missing `--selftest-t2` hook; selftest-only wiring in `kira_w41_t1_init_bridge.c` & `kira_t4_ai_wiring.c`; unchecked `extern` prototypes; partial dequantization validation (`dst[0]` only); predictable `/tmp` PID path in `kira-ai --selftest`. |

---

## Detailed Findings

### P1 — High Severity

#### [P1-1] `kira_w42_t2_bridge.c:29–36` — FolioPin Initialized to Full Framebuffer Instead of `layout.work_area` (Broken Geometry Wiring)
- **Evidence:**
  - `kira_w42_comp_init()` computes `st->layout` (including `st->layout.work_area` excluding topbar, Dynamic Island, stage strip, and dock) via `kira_aluminium_shell_compute_layout()`, then calls:
    ```c
    if (kira_folio_init(&st->folio, 0, 0, (int32_t)fb_w, (int32_t)fb_h) != 0)
    ```
- **Impact:** `st->layout.work_area` is never passed to FolioPin. Registered windows are clamped to `(0, 0, fb_w, fb_h)` rather than the safe work area, allowing surfaces to overlap the top menu bar, Dynamic Island, Stage Manager strip, and floating dock—defeating the core safety invariant documented in `include/kira_folio_pin.h`. Furthermore, `kira_w42_t2_selftest()` (lines 118–144) never asserts clamping against `st.layout.work_area` or that occluded window `2u` was marked `visible == 0`.
- **Remediation:** Pass `st->layout.work_area.x, st->layout.work_area.y, st->layout.work_area.w, st->layout.work_area.h` to `kira_folio_init()`, and assert work-area clamping plus occlusion culling results in `kira_w42_t2_selftest()`.

#### [P1-2] `src/ai/kira_ai.c:6037–6042` — Unchecked Truncation & Uninitialized Output Buffer in `kira-ai --query`
- **Evidence:**
  ```c
  if (argc >= 3 && strcmp(argv[1], "--query") == 0) {
      char out[1536];
      kira_mcp_route(argv[2], out, sizeof(out));
      printf("%s\n", out);
      return 0;
  }
  ```
- **Impact:** `out` is not initialized before `kira_mcp_route()`, and `kira_mcp_route()` returns no length/error status. If a `JSON:...` response exceeds 1535 bytes, it is silently truncated mid-JSON while `kira-ai` exits `0`. Extra arguments (`argc > 3`) are also silently ignored, unlike `--health` and `--list-tools`.
- **Remediation:** Zero-initialize `out[0] = '\0'`, reject `argc != 3`, and return a length/truncation status from `kira_mcp_route()` so truncated JSON responses fail closed with non-zero exit status.

#### [P1-3] `src/ai/kira_ai.c:5949–5983` — `--inspect-gguf` Argument Parsing Edge Case & Unsanitized `stderr` Path Echo
- **Evidence:**
  - `if (argc >= 4)` accepts `argc > 4` silently.
  - With `argc == 3` (`kira-ai --inspect-gguf --json`), `gguf_path` is assigned `"--json"` and treated as a filename rather than reporting missing `<path>`.
  - On `kira_ai_is_safe_path(gguf_path)` failure (line 5971), raw `gguf_path`—which was just rejected for containing control characters (`< 0x20` or `0x7f`)—is echoed verbatim to `stderr` (`fprintf(stderr, "... '%s'\n", gguf_path)`), enabling terminal escape injection in non-JSON mode.
- **Remediation:** Enforce `argc == 3 || argc == 4`, reject `strcmp(gguf_path, "--json") == 0`, and omit or sanitize raw control bytes before printing rejected paths to `stderr`.

---

### P2 — Medium Severity

#### [P2-1] `src/compositor/kira_w42_t2_bridge.c:38, 76–91` — Unchecked Return Codes, Narrowing Cast, and Partial State Mutation on Format Error
- **Evidence:**
  - `kira_signpost_init(&st->ring, 16667u);` (line 38), `kira_signpost_record(...)` (line 77), and `kira_signpost_compute_stats(...)` (line 81) all return `int` (`-1` on error) but their return values are discarded.
  - Line 77 casts `uint32_t visible_count` to `(uint16_t)` without clamping (safe only while `KIRA_FOLIO_MAX_SURFACES == 16`).
  - Line 83 increments `st->frame_seq++` before `kira_signpost_format_status()` (line 86) validates buffer capacity; on truncation (`fmt_rc < 0`), the function returns `-3` after already mutating `st->ring` and `st->frame_seq`, leaving a truncated string in `topbar_buf`.
- **Remediation:** Check all three return codes, clamp `visible_count` to `UINT16_MAX`, and either validate `topbar_buf_sz` before mutating state or NUL-terminate `topbar_buf[0] = '\0'` on `-3`.

#### [P2-2] `src/compositor/kira_compositor.c:1425–1439, 1502` — Discarded Live W42 Bridge Telemetry & Headless-Only Selftest Hook
- **Evidence:**
  - `kira_compositor.c` creates a one-shot local `kira_w42_comp_state_t w42_st` after `kcomp_render_frame()`, passes hardcoded `(4096u, 2u)` RAM/cores and dummy windows, discards all return codes with `(void)`, never renders or logs `w42_status[64]`, and never updates `w42_st` inside the live evdev loop (lines 1474–1497).
  - `kira_w42_t2_selftest()` (via `kira_compositor_w39_selftest()`) runs only in the headless `else` branch (line 1502) and is not invoked by `--selftest-t2` (lines 991–1237).
- **Remediation:** Wire `w42_st` into `kcomp_render_frame()` / the live loop with real system RAM/CPU counts and render `w42_status` in the top bar; also call `kira_w42_t2_selftest()` in `--selftest-t2`.

#### [P2-3] `src/init/kira_w41_t1_init_bridge.c:15–99` & `src/ai/kira_t4_ai_wiring.c:29–30, 330–377` — Selftest-Only Wiring & Unchecked `extern` Prototypes
- **Evidence:**
  - Both bridges are reachable only through `--selftest` (`kira_init.c:3825` -> `kira_t1_init_wiring.c:104`, and `kira_ai.c:5893`), not from live PID-1/supervisor or `--daemon`/`--query` paths.
  - Both files declare sibling selftests via manual `extern int ...(void);` declarations (`kira_w41_t1_init_bridge.c:15–22`, `kira_t4_ai_wiring.c:29–30`), bypassing header-level prototype checking.
- **Remediation:** Include canonical headers where feasible (or verify prototypes in a dedicated header check) and progressively wire live runtime paths beyond `--selftest`.

#### [P2-4] `src/ai/kira_t4_ai_wiring.c:109` — Incomplete Dequantization Validation
- **Evidence:** `kira_w36_smoke_turbo_kv()` checks `if (!isfinite(dst[0]))` on a 64-element dequantized array, leaving `dst[1..63]` unchecked for `NaN`/`Inf`.
- **Remediation:** Loop over all 64 elements to verify `isfinite(dst[i])`.

#### [P2-5] `src/ai/kira_ai.c:5334` — Predictable `/tmp` Filename in `--selftest`
- **Evidence:** `snprintf(mmap_path, sizeof(mmap_path), "/tmp/kira_ai_gguf_mmap_%ld.gguf", (long)getpid());` uses a predictable path in world-writable `/tmp`.
- **Remediation:** Use `mkdtemp()` / `mkstemp()` inside a `0700` temporary directory.

#### [P2-6] `src/ai/kira_t4_ai_wiring.c:330–371` — Fail-Fast Masks Multiple Wiring Regressions
- **Evidence:** Unlike `kira_w41_t1_init_bridge.c` (which aggregates all 8 selftest failures and logs each), `kira_t4_ai_w39_selftest()` returns immediately on the first failed module.
- **Remediation:** Aggregate failures across all 7 AI checks so CI surfaces all regressions in a single run.

---

## Clean Verification Matrix

| Check | `kira_w41_t1_init_bridge.c` | `kira_w42_t2_bridge.c` | `kira_t4_ai_wiring.c` | `kira_ai.c` CLI Entry |
|---|---|---|---|---|
| Static `.bss` leaks | **PASS (0 B)** | **PASS (0 B)** | **PASS (0 B)** | **PASS** (`g_stop` `sig_atomic_t` only) |
| Hardcoded workspace paths | **PASS (None)** | **PASS (None)** | **PASS (None)** (synthetic `.env` test strings only) | **PASS (None)** |
| Heap leaks | **PASS (Zero allocs)** | **PASS (Zero allocs)** | **PASS** (`calloc`/`free` paired on `out:`) | **PASS** |
| Buffer truncation / overflow | **PASS** | **P2-1** (format error after state mutation) | **PASS** | **P1-2** (`--query` silent truncation) |
| Unchecked return codes | **PASS** (all 8 checked) | **P2-1** (3 signpost calls unchecked) | **PASS** (all non-void calls checked) | **P1-2** (`kira_mcp_route` void) |
| Live wiring reachability | **P2-3** (selftest-only) | **P1-1**, **P2-2** (work_area ignored; status discarded) | **P2-3** (selftest-only) | **PASS** (wired in `main()`) |
