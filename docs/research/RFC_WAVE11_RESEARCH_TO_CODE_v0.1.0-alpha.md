# RFC-W11: Clean-Room Research-to-Code Engineering Blueprint (`v0.1.0-alpha`)

- **Status:** Proposed for Team 1–4 Wave 11 (`v0.1.0-alpha`, zero version jump)
- **Source Studies Audited:** `docs/research/01`–`06` (`QNA_INDEX.md`, Research Waves 1 & 2)
- **Live Codebase Audited:** `src/kira_ipc.c`, `src/kira_init.c`, `src/kira_ctl_main.c`, `src/kira_pkg.c`, `src/kira_store.c`, `src/kira_ota.c`, `src/kira_dmverity.c`, `src/kira_overlay.c`, `src/kira_run.c`, `src/kira_seccomp.c`, `src/kira_landlock.c`, `src/kira_gamemode.c`, `src/kira_cgroupv2.c`, `src/kira_iouring.c`, `src/kira_evloop.c`, `src/kira_proc_maps.c`, `src/kira_zram.c`, `src/kira_mem_arena.c`, `src/kira_gguf.c`, `src/kira_ai.c`, and `shell/server/kira_bridge.mjs`
- **Clean-Room Guarantee:** 100% Linux-native C11/Node.js engineering. Zero proprietary code, struct definitions, or Windows/DOS kernel clones.

---

## 1. Executive Summary & Research-Doc Drift Corrections

A 6-subsystem adversarial cross-check of `docs/research/01`–`06` against the live KiraOS `v0.1.0-alpha` codebase revealed two equally important truths:

1. **KiraOS is already ahead of several assumptions in the research notes** (stale claims in `01`, `03`, `05`, `06` corrected below):
   - `01` (`L67, L136, L218`) assumed `kira_ipc_listen()` lacked `0600`/`lstat`/`umask` and `kira-ai` exposed 20 tools — live `src/kira_ipc.c:27-79` already enforces `SOCK_CLOEXEC` + `lstat()`/`S_ISSOCK` + `umask(0077)` + `chmod(0600)` + Wave 10 `MSG_DONTWAIT` `-5`/`EMSGSIZE` truncation detection, and `src/kira_ai.c:548-571` exposes **22** live KiraMCP v2 tools.
   - `03` (Q4 / §3.1) assumed RW Landlock rules lacked `O_NOFOLLOW` — live `src/kira_run.c:1090-1118` already enforces `O_PATH | O_CLOEXEC | O_NOFOLLOW` + owner/world-write checks on RW rules.
   - `05` (§1.2 `L29`) claimed `kira_zram_evaluate()` triggers `MODERATE`/`CRITICAL` on 70%/90% host RAM — live `src/kira_zram.c:686-738` actually checks `total_swap_utilization_pct` (50%/80%) and per-device `mem_limit_utilization_pct` (only when `mem_limit > 0`).
   - `06` (`L87, L134`) claimed `write_file_atomic_or_unlink()` handles live installs and slots are hash-named — live `src/kira_pkg.c` uses `write_file_with_mode()` (`O_NOFOLLOW | O_EXCL | O_CLOEXEC`, `:231-271`) and names slots `slot_<epoch>_<seq>` (`:805`).

2. **Real, high-impact bugs and architectural gaps exist in the live `v0.1.0-alpha` code** that directly impact DoS resilience, crash durability, Proton/AAA gaming compatibility, and sandbox honesty:
   - **Slowloris >2-hour stall** on `kira-ctl serve-http` (`src/kira_ctl_main.c:1990-2159`) + Head-of-Line blocking & silent 255 B request truncation in `kira-init` (`:581-607`) and `kira-ai` (`:1348-1393`).
   - **Supervisor recovery & containment bugs** in `src/kira_init.c`: `reset-restarts` (`:915-916`) fails to clear `halted`/`backoff_sec`; `kira_sup_stop_and_reap()` (`:488-531`) signals only `pid` instead of `-pid`/`cgroup.kill`; `kira_spawn_service()` (`:161-176`) omits `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)`; PID-1 `main()` (`:1946-1949`) calls blocking `sleep(rem)`.
   - **Zero `fsync()` durability barriers** across `src/kira_pkg.c`, `src/kira_ota.c` (fixed `.tmp` + no `flock`), and `src/kira_overlay.c` (direct `O_TRUNC` copy-up), plus no on-disk `objects/sha256/` CAS deduplication.
   - **Hidden Proton/WINEESYNC conflict & sandbox fail-open** in `src/kira_run.c`: hardcoded `RLIMIT_NOFILE = 1024` (`:42, 982-993`) breaks `WINEESYNC=1` on `--profile gaming`; `RLIMIT_AS` (`:996-1016`) breaks sparse `VirtualAlloc(MEM_RESERVE)`; `kira_seccomp.c` and `kira_gamemode.c` are unwired; no `PR_CAPBSET_DROP`/`PR_CAP_AMBIENT_CLEAR_ALL`; `--check-sandbox` reports `"ready": true` even when `landlock_abi == -1`; `kira-ctl run-plan` (`src/kira_ctl_main.c:634-725`) claims unimplemented `"user/mount/pid namespaces"`.
   - **Live `IO_LINK` state-loss bug** in `src/kira_iouring.c:287` (`bool cancel_linked` is stack-local and lost on CQ overflow).
   - **Unused `kira_gguf.c` & missing memory/PSI telemetry** in `src/kira_ai.c`: `kira_gguf.c` lacks `mmap`/`madvise`, `kira_ai.c` parses only 24-byte GGUF v3 headers, and `kira_mem`/`kira_caps`/`kira_sched`/`kira_cgroup` omit PSI, `Committed_AS`, ZRAM `huge_pages_pct`, `CapInh`/`CapAmb`, and `timerslack_ns`.

---

## 2. Cross-Check Matrix (`01`–`06` vs. Live `v0.1.0-alpha`)

| Subsystem | Already Strong in KiraOS | Verified Live Gaps (Exact Files) | Over-Engineering to Avoid |
| :--- | :--- | :--- | :--- |
| **01. Object Mgr & IPC** | `SOCK_CLOEXEC`, `SO_PEERCRED`, `0600` sockets, `MSG_DONTWAIT` `-5`/`EMSGSIZE` probe (`kira_ipc.c:27-175`) | Serial blocking `accept4`/`recv` HoL DoS; silent 255 B prompt truncation (`kira_ai.c:1378` vs `kira_ctl_main.c:765`); zero peer-PID/UID audit logs; `lstat() != ENOENT` fallthrough (`kira_ipc.c:42-54`); no `close_range()` pre-`execv` | No userspace NT Object Manager, handle table, or peer-token impersonation (`seteuid`) |
| **02. Process & Scheduler** | 100 ms `poll()` backoff + cooldown (`kira_init.c`); zero-alloc PSI/cgroupv2 & gamemode planners (`kira_cgroupv2.c`, `kira_gamemode.c`) | `reset-restarts` leaves `halted=true` (`kira_init.c:915`); single-PID `kill()` leaks grandchildren (`:493`); blocking `sleep(rem)` in PID-1 (`:1946`); `kira_gamemode` & `kira_cgroup` unwired from `kira_run.c` | No userspace thread scheduler or `sched_ext` BPF over Linux EEVDF; no per-Alt-Tab PID cgroup migration |
| **03. Security & Sandbox** | Landlock v1–v5 + RW `O_NOFOLLOW`, `fexecve()` `--exec-pkg`, RFC 9112 §5.1 HTTP + anti-CSRF (`kira_run.c`, `kira_ctl_main.c`, `kira_bridge.mjs`) | No cap bounding/ambient drop (`kira_run.c:1231`); `kira_seccomp.c` unwired & no `TSYNC|LOG`; Landlock fails open on `strict` with `ready: true`; `cmd_pwa()` uses `strict`; `--exec` path TOCTOU; `run-plan` claims unimplemented namespaces | No Windows SID/DACL/LSA reimplementation; no brittle global syscall allowlist for Proton/Chromium |
| **04. Async I/O & `io_uring`** | Generation-tagged `epoll` ABA guard + safe timer reentrancy (`kira_evloop.c`); pow2 ring + `IO_LINK` (`kira_iouring.c`) | Slowloris 2-hour stall on `kira-ctl serve-http` (`kira_ctl_main.c:2002-2159`); `kira_evloop` unused by all 3 daemons; 10 Hz idle poll + 500 ms `nanosleep` (`kira_init.c:502, 1155`); stack-local `cancel_linked` bug (`kira_iouring.c:287`) | No userspace IRP filter stack; no IOCP multi-thread pool for tiny local control daemons; no `SQPOLL` default or `io_uring` in `strict` sandbox |
| **05. Virtual Memory & W^X** | Bounded `/proc/<pid>/maps` W^X auditor (`kira_proc_maps.c`), 3-layout `mm_stat` ZRAM (`kira_zram.c`), salted slab pool (`kira_mem_arena.c`) | `is_deleted` ignored in `kira_pmaps_audit()` (`:354-404`); `RLIMIT_NOFILE=1024` & `RLIMIT_AS` break Proton (`kira_run.c:42, 996`); no `vm.max_map_count` probe; no GGUF `mmap`/`madvise`; `kira_mem` lacks PSI/ZRAM/Commit | No userspace working-set trimmer over MGLRU; no host-wide `overcommit_memory=2`; no blanket `mlockall()` for GGUF |
| **06. Filesystems & Store** | Ed25519 + `kira_ct_memcmp`, `O_NOFOLLOW\|O_EXCL` on `payload.bin`, `flock` on writes, `audit-store`, `list-keys`, CRC32 OTA (`kira_pkg.c`, `kira_ota.c`) | Zero `fsync()`/`fdatasync()` across `kira_pkg.c`, `kira_ota.c`, `kira_overlay.c`; fixed `.tmp` & no `flock` in `kira_ota.c:326`; direct `O_TRUNC` copy-up in `kira_overlay.c:398`; no `objects/sha256/` CAS (`FICLONE`/`linkat`); no `LOCK_SH` on `list-keys`/`list` | No custom userspace FUSE/block filesystem or page cache; no XP-style kernel prefetcher; no custom embedded DB in `kira_store.c` |

---

## 3. Adversarial Self-Q&A (Architecture Pushback)

1. **Q: Should we migrate `kira-init`, `kira-ai`, and `kira-ctl` to `io_uring` for IPC/HTTP?**
   **A:** **No.** For `< 4 KB` local control RPCs, `kira_evloop` (`epoll` + `SOCK_NONBLOCK` + monotonic deadline timers + `signalfd`/`pidfd_open`) is simpler, safer under seccomp, and already battle-tested with ABA generation guards (`src/kira_evloop.c:105-107`). Reserve `kira_iouring` for high-throughput file/asset I/O (and fix its `link_cancel_active` bug).
2. **Q: Why does `kira-run --profile gaming` fail on real Proton games despite passing all 330 QA tests?**
   **A:** Because our current QA tests run small synthetic ELF binaries, not Wine/Proton `esync` + DXVK. Live `src/kira_run.c:42` caps `RLIMIT_NOFILE` at `1024` for *all* profiles while `cmd_plan` emits `WINEESYNC=1`, and `--mem-mb` applies `RLIMIT_AS` which breaks sparse `PROT_NONE` Win64 virtual reservations.
3. **Q: Is `kira-pkg` truly crash-consistent and content-addressed today?**
   **A:** **No.** `kira-pkg` is cryptographically verified (Ed25519 + SHA-256) and symlink-hardened, but has zero `fsync(fd)` / `fsync(dir_fd)` barriers, names slots by `slot_<epoch>_<seq>` (duplicating identical payloads 100%), and leaves `prev/` unverified in `audit-store`.
4. **Q: Why not make Landlock hard-fail everywhere immediately?**
   **A:** Container/CI kernels (including our own sandbox VM) often report `landlock_abi == -1`. The honest design is: fail closed on `KIRA_PROFILE_STRICT` unless `--allow-degraded-landlock` is explicitly passed, AND report `landlock_enforced: false, degraded: true` honestly in `--check-sandbox --json` and `kira-shell` instead of claiming `"ready": true`.
5. **Q: Should `kira-ctl run-plan` keep advertising `"user/mount/pid namespaces"` until we build them?**
   **A:** **No.** Under our strict honesty rule, `run-plan` must advertise only the layers actually enforced in `v0.1.0-alpha` (Landlock, Seccomp-BPF, capability drop, RLIMITs, W^X) and add namespace labels only when `CLONE_NEW*` is genuinely wired and tested.
6. **Q: Should `kira_ai.c` fork-exec helpers after mapping multi-GB GGUF models?**
   **A:** **No.** Mark GGUF `mmap` regions `MADV_DONTFORK` and prefer `posix_spawn()` for any future child process so multi-GB tensor mappings never trigger CoW page-table duplication storms.

---

## 4. Concrete Clean-Room Wave 11 Blueprint (Teams 1–4)

### Team 1 Wave 11 — Core IPC, Supervisor, Storage Durability & `io_uring`

#### T1-A: Crash-Consistent Atomic I/O (`fsync` Barriers) & CAS Blob Pool
- **Target files:** `include/kira_fs_atomic.h` (new), `src/kira_fs_atomic.c` (new), `src/kira_pkg.c`, `src/kira_ota.c`, `src/kira_overlay.c`
- **C11 Data Structures & APIs:**
  ```c
  int kira_fs_sync_dir_fd(int dir_fd);
  int kira_fs_sync_dir_path(const char *dir_path); /* O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC + fsync */

  typedef struct {
      mode_t mode;
      bool   sync_file;
      bool   sync_parent_dir;
      bool   exclusive_final;
  } kira_fs_write_opts_t;

  int kira_fs_write_atomic_at(int dir_fd, const char *final_name,
                              const void *data, size_t len,
                              const kira_fs_write_opts_t *opts);
  int kira_fs_copy_atomic_at(int src_fd, int dst_dir_fd, const char *dst_name, mode_t dst_mode);

  /* src/kira_pkg.c: content-addressed blob pool + reader locking */
  typedef struct {
      char     sha256_hex[65];
      uint64_t bytes;
      bool     reused_existing;
      bool     used_reflink; /* FICLONE on btrfs/XFS, linkat() hardlink fallback on ext4 */
  } kira_cas_blob_t;

  int lock_store_ex(const char *store_root, int flock_op); /* LOCK_SH readers / LOCK_EX writers */
  ```
- **Scope:** Wire `fsync(fd)` + `fsync(dir_fd)` into `kira_pkg.c` (`write_file_with_mode`, `atomic_symlink_swap`, `install_bundle`, `remove_package`), `kira_ota.c` (`kira_ota_save` with unique `.tmp.<pid>.<seq>` + `flock`), and `kira_overlay.c` (`copy_up_entry` atomic temp-then-rename + `fchmod`). Restore `prev` on `active` swap failure in `install_bundle()`, check `prev` swap return in `rollback_package()`, audit `prev/` + `.tmp_*` orphans in `audit_store_deep()`, add `objects/sha256/<hex>` `0444` CAS blobs (`0555` slot dirs) with GC sweep, and lock `list_packages`/`list_keys_store_ex` with `LOCK_SH`.
- **Verification Criteria:** `strace -e trace=fsync,renameat,flock` confirms `fsync` on temp + parent dir FDs; duplicate bundle install shares `st_ino` (or zero extra `st_blocks`) with `0444`/`0555` modes; `audit-store --json` fails on planted `.tmp_*` orphan; `kira-pkg --selftest` + Security Gate PASS.

#### T1-B: Non-Blocking `kira_evloop` Daemons, Slowloris Deadlines, Supervisor Fixes & `IO_LINK` State Fix
- **Target files:** `include/kira_ipc.h`, `src/kira_ipc.c`, `src/kira_init.c`, `src/kira_ctl_main.c`, `include/kira_iouring.h`, `src/kira_iouring.c`
- **C11 Data Structures & APIs:**
  ```c
  /* include/kira_ipc.h */
  #define KIRA_IPC_MAX_REQ_BYTES    1024U
  #define KIRA_IPC_MAX_CLIENTS      32U
  #define KIRA_IPC_READ_DEADLINE_MS 2000ULL

  typedef struct { pid_t pid; uid_t uid; gid_t gid; } kira_ipc_peer_t;
  int kira_ipc_listen_ex(const char *sock_path, unsigned int flags); /* fixes lstat!=ENOENT + optional 0700 parent check */
  int kira_ipc_auth_peer(int client_fd, kira_ipc_peer_t *peer_out);

  /* src/kira_init.c & src/kira_ctl_main.c */
  typedef struct {
      int                    fd;
      bool                   in_use;
      uint64_t               deadline_ms;     /* absolute CLOCK_MONOTONIC Slowloris cutoff */
      kira_evloop_timer_id_t deadline_timer;
      size_t                 rx_len, tx_len, tx_off;
      char                   rx_buf[4097];
      char                   tx_buf[8192];
  } kira_nb_conn_t;

  /* include/kira_iouring.h: persist link_cancel_active on kira_iouring_t */
  ```
- **Scope:**
  1. Migrate `kira-ctl serve-http` and `kira-init --supervise` to `kira_evloop` with absolute 2s Slowloris deadlines and explicit `"payload_too_large"` above `1024 B`; emit `[audit] peer_pid=... peer_uid=...` on mutating `kira-init` verbs and auth denials.
  2. Fix `kira-init`: `reset-restarts` clears `halted = false` & `backoff_sec = 0`; add 300s healthy-uptime decay; kill process subtree via `cgroup.kill` -> `kill(-pid, SIGKILL)`; add `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` pre-`execv()`; replace PID-1 blocking `sleep(rem)` with non-blocking deadline tracking.
  3. Fix `src/kira_iouring.c:287`: move `cancel_linked` into `ring->link_cancel_active` so CQ overflow cannot resume a broken `IO_LINK` chain.
- **Verification Criteria:**
  - Slowloris test: trickle client (1 B / 500 ms) dropped in `<= 2.2 s` while concurrent `GET /api/health` returns `200 OK` in `< 20 ms`.
  - `kira-init --selftest`: background grandchild killed on `stop-service`; `reset-restarts` un-halts halted service; deliberate leaked FD `>= 3` absent in child `/proc/self/fd`.
  - `test_iouring.c`: CQ-overflow `IO_LINK` chain returns `-ECANCELED` on all remaining linked SQEs.

---

### Team 3 Wave 11 — Gaming-Safe `kira-run`, Fail-Closed Sandbox & Tiered W^X

- **Target files:** `src/kira_run.c`, `include/kira_seccomp.h`, `src/kira_seccomp.c`, `include/kira_gamemode.h`, `src/kira_gamemode.c`, `include/kira_proc_maps.h`, `src/kira_proc_maps.c`, `src/kira_ctl_main.c` (`cmd_run_plan`)
- **C11 Data Structures & APIs:**
  ```c
  /* src/kira_run.c */
  #define KIRA_RLIMIT_NOFILE_STRICT   1024U
  #define KIRA_RLIMIT_NOFILE_NETWORK  4096U
  #define KIRA_RLIMIT_NOFILE_GAMING   524288U
  #define KIRA_GAMING_MIN_MAP_COUNT   1048576L

  int kira_drop_all_caps(void); /* PR_CAP_AMBIENT_CLEAR_ALL + PR_CAPBSET_DROP + PR_SET_NO_NEW_PRIVS */
  int kira_gm_detect_topo(kira_gm_cpu_topo_t *out);
  int kira_gm_apply_plan_self(const kira_gm_plan_t *plan, kira_gm_apply_report_t *out);

  /* include/kira_proc_maps.h */
  typedef enum { KIRA_PMAPS_TIER_STRICT = 0, KIRA_PMAPS_TIER_JIT_COMPAT = 1 } kira_pmaps_policy_tier_t;
  int kira_pmaps_audit_tiered(const kira_pmaps_region_t *regions, size_t count,
                              kira_pmaps_policy_tier_t tier, kira_pmaps_audit_summary_t *summary);
  ```
- **Scope:**
  1. Profile-aware `RLIMIT_NOFILE` (`1024` strict / `4096` network / `524288` gaming clamped to `rlim_max`), avoid `RLIMIT_AS` on `gaming` (prefer cgroup v2 `memory.max` when writable), wire live `kira_gm_detect_topo()` + `kira_gm_apply_plan_self()` (`sched_setaffinity`, `PR_SET_TIMERSLACK=1`, best-effort nice/ioprio), and probe `/proc/sys/vm/max_map_count` in `--gaming-env` / `--audit-sandbox`.
  2. Wire `kira_seccomp.c` (`SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG` with `TSYNC` fallback), drop all bounding/ambient caps (`kira_drop_all_caps()`), unify `--exec` onto `O_NOFOLLOW | O_CLOEXEC` + `fexecve()`, add `KIRA_PROFILE_PWA`, fail-closed on `strict` when `landlock_abi < 0` unless `--allow-degraded-landlock` is set, surface `landlock_enforced` + `degraded` in `--check-sandbox --json`, and fix `kira-ctl run-plan` to stop claiming unimplemented namespaces.
  3. Add `kira_pmaps_audit_tiered()` flagging `(deleted) + rwxp` as critical in **both** `STRICT` and `JIT_COMPAT` tiers.
- **Verification Criteria:** `kira-run --selftest` verifies `NOFILE` per profile, `CapEff=CapPrm=CapAmb=0` + `NoNewPrivs=1` + `Seccomp=2` in child, symlink `--exec` rejection, `strict` degraded Landlock fail-closed behavior, `vm_max_map_count` JSON field, and `test_proc_maps.c` passes `(deleted)+rwxp` checks.

---

### Team 4 Wave 11 — Non-Blocking `kira-ai`, GGUF `mmap`/`madvise` & Rich Memory/Cap Telemetry

- **Target files:** `include/kira_gguf.h`, `src/kira_gguf.c`, `include/kira_zram.h`, `src/kira_zram.c`, `src/kira_ai.c`
- **C11 Data Structures & APIs:**
  ```c
  /* include/kira_gguf.h */
  typedef enum { KIRA_GGUF_ADVISE_SEQUENTIAL = 0, KIRA_GGUF_ADVISE_WILLNEED = 1, KIRA_GGUF_ADVISE_DONTNEED = 2 } kira_gguf_advise_mode_t;
  typedef struct { int fd; const uint8_t *map_base; size_t map_size; kira_gguf_file_t meta; } kira_gguf_mmap_t;
  int  kira_gguf_open_mmap(const char *path, kira_gguf_mmap_t *out); /* O_NOFOLLOW|O_CLOEXEC + MADV_DONTFORK */
  int  kira_gguf_advise_range(const kira_gguf_mmap_t *m, uint64_t off, uint64_t len, kira_gguf_advise_mode_t mode);
  void kira_gguf_close_mmap(kira_gguf_mmap_t *m);

  /* include/kira_zram.h */
  typedef struct {
      bool     psi_available;
      double   psi_some_avg10, psi_full_avg10;
      uint64_t committed_as_kb, commit_limit_kb, pgmajfault;
      double   huge_pages_pct;
      bool     compression_collapse;
  } kira_mem_pressure_ext_t;
  ```
- **Scope:**
  1. Migrate `kira_ai_run_daemon()` to `kira_evloop` (`KIRA_IPC_MAX_REQ_BYTES=1024`, eliminating HoL stalls and 255 B prompt truncation) and add optional `SCM_RIGHTS` FD-passing (`MSG_CMSG_CLOEXEC`) for `kira_gguf_inspect`.
  2. Add `kira_gguf_open_mmap()` + `madvise` windowing (v2 & v3 support, `MADV_DONTFORK`) and wire it into `kira-ai --inspect-gguf`.
  3. Enrich `JSON:mem` (PSI `some`/`full` `avg10`, `Committed_AS`/`CommitLimit`, `pgmajfault`, ZRAM `huge_pages_pct`), `JSON:caps` (`CapInh`, `CapAmb`), `JSON:sched` (`policy`, `nice`, `timerslack_ns`), and `JSON:limits` (`vm_max_map_count`) — all fail-soft to `n/a` in containers.
- **Verification Criteria:** Synthetic GGUF v2/v3 `mmap`/`madvise` tests pass under ASan/UBSan; `kira_zram_collect_ext()` triggers `compression_collapse` on high-`huge_pages` fixtures; `kira-ai --selftest` verifies enriched `JSON:mem`/`caps`/`sched`/`limits` and `< 20 ms` concurrent query latency under an idle peer.

---

### Team 2 Wave 11 — Honest Sandbox Readiness, Capability Surface & Bridge Audit Sink

- **Target files:** `shell/server/kira_bridge.mjs`, `shell/public/js/app_settings.js`, `shell/public/js/app_sysmon.js`, `src/kira_ctl_main.c` (`cmd_security_audit`)
- **JS / C11 APIs:**
  ```js
  // shell/server/kira_bridge.mjs
  function logSecurityEvent({ route, method, action, target, decision, reason }) { /* bounded JSONL ring */ }
  async function handleApiSecurityCaps(res) { /* GET /api/security/caps -> kira-ai JSON:caps */ }
  ```
- **Scope:** Pass through `landlock_enforced` and `degraded` verbatim on `GET /api/sandbox-check` (displaying `"DEGRADED (Seccomp Only)"` instead of `"READY"` when `landlock_abi < 0`), add `GET /api/security/caps`, extend `kira-ctl security-audit --json` with `landlock_abi`/`seccomp_mode`/`no_new_privs`/`cap_eff_zero`, and log structured audit entries for allowed & `403`-denied `POST /api/exec` and `/api/services/*` calls.
- **Verification Criteria:** `node --check shell/server/kira_bridge.mjs`, bridge smoke test for `/api/security/caps` + degraded `/api/sandbox-check`, and `1920x1080` Chromium visual QA with 0 console errors and 0 clipping.

---

## 5. Global Wave 11 Release Gate

Every Wave 11 PR across Teams 1–4 must preserve `v0.1.0-alpha` honesty and pass:
1. `make clean && make all` — **0 warnings** (`-std=c11 -O2 -Wall -Wextra -Werror`) across all 6 binaries.
2. `make qa` — **0 FAIL, 0 SKIP** (including new Wave 11 Slowloris, `fsync`/CAS, `RLIMIT_NOFILE`/cap-drop, GGUF `mmap`, and `IO_LINK` tests).
3. `make bench` — **6/6 PASS** with zero regression.
4. `scripts/kira-security-gate.sh` — **0 FAIL** (extended with Wave 11 checks).
5. `scripts/kira-core-daemon-demo.sh` & `scripts/kira-live-demo.sh` — **PASS** end-to-end.
