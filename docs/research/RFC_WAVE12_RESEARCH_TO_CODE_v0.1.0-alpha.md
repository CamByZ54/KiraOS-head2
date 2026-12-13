# RFC-W12: Wave 12 Delta Engineering Blueprint (`v0.1.0-alpha`)

- **Status:** Proposed for Team 1–4 Wave 12 (`v0.1.0-alpha`, zero version jump)
- **Delta Since RFC-W11:** Team 3 Wave 8 and Team 4 Wave 11 closed **10+ major items** from `RFC_WAVE11_RESEARCH_TO_CODE_v0.1.0-alpha.md` (profile-aware `RLIMIT_NOFILE=524288`, gaming `RLIMIT_AS` bypass + `PR_SET_TIMERSLACK=1`, `kira_drop_all_caps()`, universal `fexecve()` on `--exec`, `vm.max_map_count`, `landlock_enforced`/`degraded` in `kira-run`, live `kira_gm_detect_topo()`/`apply_plan_self()`, tiered W^X `(deleted)+rwxp`, `kira-ctl` honesty + posture fields, GGUF `mmap`/`madvise` v2/v3, ZRAM PSI & compression-collapse, enriched `JSON:mem`/`caps`/`sched`/`limits`, 1024 B daemon + `ECONNRESET` drain, `IOU-W11-1`, `INIT-W11-1`, `INIT-W11-2`, `IPC-W11-1`).
- **Scope:** This Wave 12 RFC covers **strictly the remaining 4 high-impact architectural frontiers** verified against exact post-Wave-11 line numbers, including critical build/compatibility traps uncovered by our 4-agent delta audit.
- **Clean-Room Guarantee:** 100% Linux-native C11/Node.js engineering; zero proprietary code or Windows/DOS kernel clones.

---

## 1. Critical Integration Traps Caught Before Coding

| Trap | Exact Location | Mitigation Required in Wave 12 |
| :--- | :--- | :--- |
| **Standalone unit-test linkage** | `scripts/kira-qa-suite.sh:57–68` | `unit:tests/test_ota.c` and `unit:tests/test_overlay.c` compile single `.c` modules; linking `kira_fs_atomic.c` into `kira_ota.c`/`kira_overlay.c` requires also passing `src/kira_fs_atomic.c` in `kira-qa-suite.sh` (plus `Makefile:10, 18`). |
| **`payload.bin` `0444` breaks tamper tests** | `src/kira_pkg.c:3340`, `tests/test_team1_wave9_audit_info_store.c:819` | Keep `0644` on `payload.bin` (existing tamper tests open `payload.bin` `r+be`); protect `objects/<sha256>` blobs and detect mutations via `audit_store_deep()` against `payload.sha256`. |
| **Hardlink breaks `kira_overlay` CoW** | `src/kira_overlay.c:376–444` | Never use `linkat()` in `copy_up_entry()`; use `FICLONE` with atomic buffered copy fallback so mutating `upper_root` never mutates `lower_root`. |
| **`kira_seccomp_rule_t` typedef collision** | `src/kira_run.c:86–89` vs `include/kira_seccomp.h:93` | Rename local struct in `src/kira_run.c` to `kira_run_syscall_rule_t` before `#include "kira_seccomp.h"`. |
| **24-byte GGUF v3 stub tests** | `tests/test_team4_ai_mcp.c:380–398`, `tests/test_team4_wave4_ai_hardening.c:781–803` | `kira_ai_inspect_gguf_file()` must try `kira_gguf_open_mmap()` first and fall back to `arch="header-only", mmap=false` **only** on `KIRA_GGUF_ERR_TRUNCATED` + `st_size == 24` + `kira_ai_verify_gguf()`. |
| **`kira_evloop.c` Makefile linkage** | `Makefile:10, 22, 30` | `src/kira_evloop.c` is currently linked only into `build/kira-init`; add it to `build/kira-ai` (`L22`) and `build/kira-ctl` (`L30`). |

---

## 2. Adversarial Self-Q&A (Wave 12 Pushback)

1. **Q: Why not wait on `kira_fs_atomic` and just sprinkle `fsync()` calls directly in `kira_pkg.c`?**
   **A:** `kira_pkg.c`, `kira_ota.c`, and `kira_overlay.c` all share the exact same crash-consistency pattern (sibling `.tmp.<pid>.<seq>` with `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` -> `fchmod` -> `fsync(fd)` -> `rename` -> `fsync(dir_fd)` handling `EINVAL`/`EOPNOTSUPP`/`EROFS` on virtual mounts). Centralizing in `kira_fs_atomic.c` prevents 3x duplicated subtle bugs and enables isolated unit testing in `tests/test_fs_atomic.c`.
2. **Q: Will `kira_evloop` multiplexing break `kira_init_selftest()` or `max_reqs` daemon tests?**
   **A:** **No**, if we preserve `kira_sup_handle_client()`'s signature (called 13 times by `kira_init_selftest()` at `L1431–1888`) and keep `handled++` semantics identical on completed/timed-out requests in `kira_ctl_main.c` and `kira_ai.c`.
3. **Q: Why keep `KIRA_PROFILE_STRICT` failing closed on `landlock_abi < 0` when this sandbox VM itself has `landlock_abi == -1`?**
   **A:** Failing closed by default unless `--allow-degraded-landlock` is explicitly passed guarantees production hosts never silently run unsandboxed, while CI/container selftests explicitly pass `--allow-degraded-landlock` and test **both** fail-closed refusal and explicit degraded override.

---

## 3. Team-by-Team Wave 12 Implementation Blueprint

### Team 1A — Crash-Consistent Storage Durability & CAS (`kira_fs_atomic`, `kira_pkg.c`, `kira_ota.c`, `kira_overlay.c`)
- **Target files:** `include/kira_fs_atomic.h` (new), `src/kira_fs_atomic.c` (new), `tests/test_fs_atomic.c` (new), `src/kira_pkg.c` (`L231–271, 715–985, 1048–1085, 2858–3098`), `src/kira_ota.c` (`L1–8, 252–361, 491–586`, add `#define _POSIX_C_SOURCE 200809L`), `src/kira_overlay.c` (`L365–444`), `Makefile` (`L10, 18`), `scripts/kira-qa-suite.sh` (`L57–68`).
- **Exact C11 API (`include/kira_fs_atomic.h`):**
  ```c
  #define KIRA_FS_SYNC_NOFOLLOW    (1U << 0)
  #define KIRA_FS_WRITE_EXCL       (1U << 1)
  #define KIRA_FS_CLONE_ALLOW_LINK (1U << 2)

  int kira_fs_sync_fd(int fd);
  int kira_fs_sync_dir(const char *dir_path, unsigned int flags);
  int kira_fs_sync_parent_dir(const char *path, unsigned int flags);
  int kira_fs_write_atomic(const char *dst_path, const void *data, size_t len,
                           mode_t mode, unsigned int flags);
  int kira_fs_symlink_swap_atomic(const char *dir_path, const char *name,
                                  const char *target, unsigned int flags);
  int kira_fs_clone_or_copy_atomic(const char *src_path, const char *dst_path,
                                   mode_t mode, unsigned int flags, int *out_method);
  ```
- **Scope:** Wire `kira_fs_write_atomic` / `kira_fs_symlink_swap_atomic` into `kira_pkg.c`, `kira_ota.c` (plus `O_NOFOLLOW` + `S_ISREG` in `kira_ota_load`), and `kira_overlay.c` (`copy_up_entry` via `FICLONE` -> buffered copy, never `linkat()`); add `<store_root>/objects/<sha256>` CAS deduplication (`FICLONE` -> `linkat()` -> copy, keeping `0644` on `payload.bin`); audit both `active/` and `prev/` in `audit_store_deep()` (do not early-return on `active/` `ENOENT`).
- **Verification:** `make clean && make all && make qa` (0 warnings, `unit:tests/test_fs_atomic.c`, `test_ota.c`, `test_overlay.c` PASS); duplicate install shares `st_ino` on `ext4`/`tmpfs`; `audit-store --json` catches tampered `prev/` slot.

### Team 1B — Non-Blocking `kira_evloop` Daemons, Slowloris Defense & FD Hygiene
- **Target files:** `src/kira_ctl_main.c` (`L2102–2631`), `src/kira_init.c` (`L152–184, 585–950, 1172–1196, 1965–2012`), `src/kira_ai.c` (`L1490–1594`), `Makefile` (`L22, 30`).
- **Exact C11 Signatures:**
  ```c
  static uint64_t kira_monotonic_now_ms(void);
  static ssize_t  kira_recv_deadline(int fd, void *buf, size_t cap,
                                     uint64_t deadline_ms, bool *timed_out);
  static void     kira_close_inherited_fds_from(unsigned int first_fd); /* close_range(3, ~0U, CLOSE_RANGE_CLOEXEC) */
  static bool     kira_sup_peer_auth_cred(int cfd, struct ucred *out_cred);
  ```
- **Scope:**
  1. Link `src/kira_evloop.c` into `build/kira-ctl` and `build/kira-ai`; multiplex up to 16 `SOCK_NONBLOCK | SOCK_CLOEXEC` clients with `2000 ms` `kira_evloop_timer_add_oneshot()` deadlines (HTTP returns `408 Request Timeout` on expiry).
  2. Call `kira_close_inherited_fds_from(3)` in `kira_spawn_service()` before `execv()`; replace blocking `sleep(rem)` in PID-1 `main()` (`L1997–2000`) with non-blocking `next_spawn` deadline checks.
  3. Emit `stderr`-only `[kira-init] AUDIT cmd=%s svc=%s uid=%u pid=%d` and `[kira-init|kira-ai] AUDIT deny uid=%u pid=%d` logs.
- **Verification:** Slowloris trickle client (1 B / 400 ms) aborted in `<= 2.3 s` (`408` on HTTP) while concurrent healthy client finishes in `< 100 ms`; leaked non-`CLOEXEC` FD `>= 3` absent in spawned child `/proc/self/fd`; `stderr` contains `AUDIT` line on `restart`/`stop-service`.

### Team 3 + Team 2 — Complete `kira-run` Wiring & Honest `kira-shell` Security UI
- **Target files:** `src/kira_run.c` (`L33–35, 71–89, 214–343, 968–1015, 1107–1384, 2541–2965`), `shell/server/kira_bridge.mjs` (`L80–84, 829, 1118–1364, 1515–1587, 1818`), `shell/public/js/app_settings.js` (`L2133–2218, 2697–2850`), `shell/public/js/app_sysmon.js` (`L96–106, 1296–1443, 1654–1723`).
- **Scope:**
  1. In `src/kira_run.c`: wire `kira_gm_detect_topo()`/`kira_gm_apply_plan_self()` on `KIRA_PROFILE_GAMING` (`L1294–1298`); rename local `kira_seccomp_rule_t` -> `kira_run_syscall_rule_t` and wire `kira_seccomp_compile_fprog()` + `SECCOMP_SET_MODE_FILTER` (`TSYNC | LOG` with fallback); add `KIRA_PROFILE_PWA` (`NOFILE=8192`, TCP `80/443/53`); make `kira_landlock_enforce(rs, allow_degraded)` fail-closed by default unless `--allow-degraded-landlock` is passed.
  2. In `shell/server/kira_bridge.mjs`: pass through `landlock_enforced`/`degraded` on `GET /api/sandbox-check` (allowing `pwa`), add `GET /api/security/caps` (`/proc/self/status` + sandbox + audit ring), and record bounded 256-entry `0600` JSONL security audit events on `POST /api/exec` and `/api/services/*`.
  3. In `app_settings.js` & `app_sysmon.js`: render amber **`DEGRADED (No Landlock)`** badge when `landlock_abi < 0` instead of green `READY`.
- **Verification:** `kira-run --exec` fails closed on `landlock_abi < 0` without `--allow-degraded-landlock` and succeeds with it; `GET /api/security/caps` returns `200` JSON; `1920x1080` Chromium visual QA confirms amber `DEGRADED` badge, 0 console errors, 0 clipping.

### Team 4 — GGUF `mmap` Live Wiring, ZRAM `kira_mem` & `SCM_RIGHTS` FD Passing
- **Target files:** `include/kira_gguf.h`, `src/kira_gguf.c` (`L1376–1431`), `include/kira_ipc.h`, `src/kira_ipc.c` (`L86–180`), `src/kira_ai.c` (`L31–100, 838–876, 1110–1141, 1490–1594, 2342–2382`), `Makefile` (`L22`).
- **Exact C11 Signatures:**
  ```c
  /* include/kira_ipc.h */
  #define KIRA_IPC_MAX_FDS 4U
  int kira_ipc_send_fds(int sock_fd, const void *payload, size_t payload_len,
                        const int *fds, size_t fd_count);
  int kira_ipc_recv_fds(int sock_fd, void *buf, size_t buf_cap, size_t *out_len,
                        int *out_fds, size_t max_fds, size_t *out_fd_count);
  int kira_ipc_request_with_fds(const char *sock_path, const char *req,
                                const int *fds, size_t fd_count,
                                char *resp, size_t resp_cap);

  /* include/kira_gguf.h */
  int kira_gguf_open_mmap_fd(int fd, kira_gguf_mmap_t *out);
  ```
- **Scope:** Wire `kira_gguf_open_mmap()` / `kira_gguf_open_mmap_fd()` into `kira-ai --inspect-gguf` and MCP `inspect` (exposing `arch`, `quant`, `alignment`, `data_offset`, `mmap`, with 24-byte stub fallback); optionally link `src/kira_zram.c` into `build/kira-ai` for `zram_collapse`; implement `SCM_RIGHTS` (`MSG_CMSG_CLOEXEC` + `MSG_CTRUNC` cleanup) in `src/kira_ipc.c` and `JSON:inspect-fd` in `kira_ai_run_daemon()`.
- **Verification:** Full serialized GGUF v3 reports `mmap=true`, `arch="gemma2"`, `quant="Q4_K"`; 24-byte stub remains green; `JSON:inspect-fd` over `SCM_RIGHTS` verifies `FD_CLOEXEC` on received FDs and **0 FD leak** in `/proc/<daemon_pid>/fd`.
