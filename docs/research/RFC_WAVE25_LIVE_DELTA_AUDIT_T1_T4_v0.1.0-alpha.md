# RFC-W25: Live-Codebase Research-to-Code Delta Audit & Wave 25 Execution Blueprint (`v0.1.0-alpha`)

- **Date:** 2026-12-09
- **Baseline:** KiraOS **`v0.1.0-alpha`** (strictly 6-binary pure C11: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; zero 7th daemon; `0 warnings`, `374/374 QA PASS`, `147/147 Security Gate PASS` Check 61, `6/6 bench 616 ms`, **49/49 Research Studies Complete**).
- **Method:** 4 parallel live-codebase auditors cross-checked `Studies 45–49` (`N25`–`N32`, `Z1`–`Z8`, `E1`–`E14`) directly against the live C11/JS source trees (`src/`, `include/`, `shell/`) via adversarial Self-Q&A to isolate **real code-level bugs and gaps** while stripping out redundant or over-engineered work.

---

## 1. Where KiraOS `v0.1.0-alpha` Is Already Ahead (Do Not Re-Implement)
- **Team 1:** `N32` `-Wl,-z,now` + `mlockall` + 3-key `[F]/[R]/[P]` + TPM2 PCR-11 command builder (`src/kira_rescue16k.c`, `src/kira_tpm2.c`), `N29` pure-C11 SHA-256 CAS + `RENAME_EXCHANGE` (`src/kira_txpkg.c`), `Z7` fail-closed `[net]` parser + `NETLINK_NETFILTER` batch builder (`src/kira_net_iso.c`), `Z1` `mseal(2)`/`PIDFD_GET_INFO` runtime probes (`src/kira_kabi612.c`).
- **Team 2:** `C13` privacy dot + `Y2` `/api/privacy-timeline`, `N21` `KiraFontDoor` (`src/kira_font_ttf.c`), `Y8` `KiraSpotlightActions` + opt-in context (`shell/public/js/dock_topbar.js`), `kira_blur_solve_wcag_tint` & `kira_wayland_frac` core math.
- **Team 3:** `Y4` `KiraPortalFD` zero-FUSE `openat2` + `SCM_RIGHTS` + `O_TMPFILE` (`src/kira_portal_fd.c`), `N23` `KiraQuotaCap` (`src/kira_cgroup.c`), `Y1` GameMode EEVDF `SYS_sched_setattr` (`src/kira_gamemode.c`), native DXVK/VKD3D/Waydroid/PWA + BlastDoor `kira_worker_confine()` (`src/kira_run.c`, `src/kira_seccomp.c`).
- **Team 4:** `D8` `KiraOutputGuard`, `D7` `KiraQuarantineSlot` (`KIRA_SEQ_QUAR` vs `PRIV`), `D3` `kira_sam_ctx_copy`, `D6` SipHash-128 Radix Trie, `D12` NaN-safe entropy gate, `D14` 64B seqlock thermal router.

---

## 2. Live-Codebase Adversarial Gap Matrix & Execution Specs (~2,090 LOC Total)

### `RFC-W25-T1` — Team 1 Core, Security Bugfixes, `N31` `KiraFastLPC` & `Z5` Signed `erofs` DLC (~480 LOC)
- **Live Bugs Caught in Wave 24 Code (Fix First!):**
  1. **`src/kira_net_iso.c:514–517` (DNS Leak Rule Order):** `kira_net_iso_render_rules()` emits `@cg_vpn_lan` `counter accept` *before* `@cg_dns_strict ... dport { 53, 853 } counter drop` — allowing `vpn-lan` + `encrypted-only` apps to leak plaintext DNS to LAN IPs. **Fix:** Hoist `@cg_dns_strict` drop strictly above `@cg_vpn_lan` accept.
  2. **`src/kira_kabi612.c:95` & `src/kira_pkg.c:275` (Unwired Seccomp + Missing Arch Check):** `kira_kabi_build_uring_cve_filter()` omits `seccomp_data.arch` (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`) validation and is never attached inside `install_kira_seccomp_sandbox()`. **Fix:** Add arch guard and attach live filter; verify `io_uring_register(-1)` returns `EPERM` in forked selftest.
  3. **`src/kira_rescue16k.c` (Missing `.kira_rescue` Section Isolation):** No `__attribute__((section(".kira_rescue")))` isolation yet and `dispatch_key('F')` only toggles RAM `active_slot`. **Fix:** Isolate raw-syscall core in `.kira_rescue` (`<16384 B`) + add CI `nm` zero-PLT gate in Security Gate Check 62.
  4. **`src/kira_txpkg.c:736,790,1036,1105` (CAS/GC Edge Cases):** `cas_objects++` double-counts on size-mismatch overwrite; `kira_txpkg_gc_sweep()` ignores `staging/`; `tx_save_state()` error cast to `(void)`.
- **New Features:**
  - **`N31` `KiraFastLPC` (`include/kira_ipc.h`, `src/kira_ipc.c`, ~180 LOC):** `kira_fastlpc_ring_t { int memfd, evtfd; void *map; size_t cap; uint32_t head, tail; }` with `F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_FUTURE_WRITE|F_SEAL_SEAL`, copy-before-validate, and CRC32C (zero shared-memory SipHash theater).
  - **`Z5` Signed `erofs` DLC (`include/kira_dlc.h`, `src/kira_dlc.c`, `src/kira_pkg.c`, ~140 LOC):** `kira_dlc_desc_t` + Ed25519 signature & EROFS magic (`0xE0F5E1E2`) verification (`kira_dlc_verify_erofs`, `kira_dlc_mount_ro`).
- **Verification:** `make all` 0 warnings; Security Gate Check 62 (`.kira_rescue < 16384B`, `nm` 0 PLT, `@cg_dns_strict` precedes `@cg_vpn_lan`, live fork `io_uring_register(-1)`→`EPERM`, `fastlpc` & `dlc` selftests PASS).

### `RFC-W25-T2` — Team 2 `Z3` `KiraWatchdogUX`, `Z6` `KiraSpatialGlass` & `E14` Shell Cards (~540 LOC)
- **Live Gaps Found:** `kira_window_t` lacks `peer_pidfd`/`ping_serial`/`last_pong_ms`/`hang_state`; `src/kira_wayland_frac.c` never emits a `GL_NEAREST` zero-blur blit hint; `src/kira_blur.c` ignores `KIRA_GLASS_OPAQUE` and lacks Dual-Kawase plan; `src/kira_compositor.c` hardcodes glass alpha (`0x7A`/`0x8A`) without calling `kira_blur_solve_wcag_tint`; `kira_bridge.mjs` & `dock_topbar.js` are single-shot JSON with no SSE progress or mid-flight cancel.
- **File Targets & C11/JS Delta:**
  - `include/kira_wm.h`, `src/kira_wm.c` (~130 LOC): `kira_wm_hang_state_t` (`ALIVE`, `STALLED_1500MS`, `UNRESPONSIVE_5000MS`), `peer_pidfd`, `kira_wm_watchdog_tick()`, `kira_wm_sensor_allowed(wm, peer_pidfd)`.
  - `include/kira_wayland_frac.h`, `src/kira_wayland_frac.c` (~50 LOC): `kira_frac_filter_t` (`KIRA_FRAC_FILTER_NEAREST` when `scale_120 % 120 == 0 && !is_scaled`, else `LINEAR`).
  - `include/kira_blur.h`, `src/kira_blur.c`, `src/kira_compositor.c` (~120 LOC): `bool opaque_mode` (`KIRA_GLASS_OPAQUE`), `kira_blur_kawase_plan_t`, wire `kira_blur_solve_wcag_tint` into `kcomp_render_frame`.
  - `shell/server/kira_bridge.mjs`, `shell/public/js/wm.js`, `shell/public/js/dock_topbar.js` (~240 LOC): `GET /api/ai/stream` (SSE `tool_start`/`tool_progress`/`tool_done`) + `POST /api/ai/cancel` (`AbortController`), progressive cancellable tool cards, and `KiraWM.setWindowHangState()` 1.5s dim / 5s Wait-or-Force-Quit sheet (never silent `SIGKILL`).
- **Verification:** Unit tests for 1.5s/5s watchdog, background `SO_PEERPIDFD` sensor deny, `GL_NEAREST` selection, `KIRA_GLASS_OPAQUE` bypass + WCAG `contrast_x10 >= 45`; `node --check` + live `1920x1080` screenshot QA.

### `RFC-W25-T3` — Team 3 `N28` `KiraJobRing`, `Z4` `KiraAppFreeze` & `Z7` `clone3` Hook (~420 LOC)
- **Live Gaps Found:** `exec_sandboxed_elf_profile_ex()` (`src/kira_run.c:2166,2224`) uses blocking `fork()`+`waitpid()` (zero `epoll`+`pidfd`+pipe-lease lossless reap ring); `src/kira_cgroup.c` lacks `cgroup.kill`, `cgroup.freeze=1/0`+`poll(POLLPRI)`+`/proc/locks` check+`memory.reclaim`; `kira_cgroup_attach_pid()` (`src/kira_cgroup.c:692`) writes `cgroup.procs` *post-fork* leaving a pre-exec packet-leak window; `Makefile` has no opt-in PGO targets.
- **File Targets & C11 Delta:**
  - `include/kira_cgroup.h`, `src/kira_cgroup.c` (~190 LOC): `kira_cgroup_kill(dirfd)`, `kira_cgroup_has_proc_locks(cg_dirfd)`, `kira_cgroup_freeze(dirfd, freeze, timeout_ms)`, `kira_cgroup_reclaim(dirfd, bytes)`.
  - `include/kira_ns.h`, `src/kira_ns.c` (~80 LOC): `kira_ns_clone_into_cgroup(int cg_fd, uint64_t flags, int *out_pidfd)` (`SYS_clone3` `CLONE_INTO_CGROUP | CLONE_PIDFD` with `ENOSYS`/`EPERM` fallback).
  - `src/kira_run.c` (~130 LOC): fixed 64-slot `kira_job_ring_t` (`pidfd`, `lease_rfd`, `cg_fd`, `wstatus`, `epoll_fd`) + `kira_jobring_{init,spawn_cg,poll_reap,kill_all}()`.
  - `Makefile` (~20 LOC): opt-in `pgo-gen` / `pgo-use` targets (zero runtime JIT/BOLT daemon).
- **Verification:** `kira-run --selftest` verifies lossless `epoll`+`pidfd`+pipe-lease reap, `cgroup.kill`, `/proc/locks` freeze abort + mock `cgroup.events` freeze/reclaim, and `clone3(CLONE_INTO_CGROUP)` placement (zero `CAP_NET_ADMIN` in `kira-run`, zero Borealis/VM gaming).

### `RFC-W25-T4` — Team 4 `kira-ai` AI Cycle 5 Top-6 `ACCEPT` + `E12` Side-Constraints (~610 LOC)
- **Live Gaps Found:** `kira_ai_run_daemon` (`src/kira_ai.c`) uses `\n`-delimited text and rejects NUL bytes (no `E14` binary UDS frames); `kira_mcp_route_plain_tainted` lacks `E8` `KiraTxReceiptGate`; `kira_spec_decode.c` lacks `E4` `kira_sd_ctrl` & `E3` `kira_tr_ctx` token recycling bound to `D6 seq_tag`; `kira_paged_kv_quant.c` lacks 32-elem `Q8_0` (skipping FWHT, `E5`); `kira_schema.c` lacks decode-time flat DFA logit bitmasking (`E7`); `kira_prompt.c` lacks 16-slot pinned Side-Constraint register (`E12`).
- **File Targets & C11 Delta:**
  - `src/kira_ai.c` (~160 LOC): explicit LE `kira_uds_frame_hdr_t` (`<=64 KiB`, `SO_PEERCRED`) + `kira_tx_receipt_gate_t` (`getrandom(2)` UUIDv4 idempotency decoupled from 64-slot RAM undo ring).
  - `src/kira_spec_decode.c` (~150 LOC): `kira_sd_ctrl_t` (`isfinite()` NaN guard + hysteresis) + `kira_tr_ctx_t` (32K direct-mapped table, `max_nodes <= 4` CPU, `D6 seq_tag` + `explicit_bzero` on session switch).
  - `src/kira_paged_kv_quant.c` (~80 LOC): `KIRA_KVQ_FMT_Q8_0` (34B/32 elems, skip FWHT in `Q8_0`).
  - `src/kira_schema.c` (~110 LOC): `kira_grammar_mask_cache_t` pure-C11 flat DFA triggered only on reserved special token IDs (`<=2–4 MiB`).
  - `src/kira_prompt.c` (~50 LOC): `kira_side_constraint_reg_t` (16 slots, `<=512` tok, locked to user/system provenance only).
- **Verification:** `kira-ai --selftest` verifies binary UDS + NUL payloads, tampered receipt denial, `SEQ_QUAR`/`PRIV` token-recycling wipe, `Q8_0` cosine `>=0.999`, DFA 0-invalid-token masking, and 16-slot constraint retention across compaction.

---

## 3. Explicit Over-Engineering Ban List (Enforced Across Teams 1–4)
- **Zero 7th daemon** (`dlcservice`, `apexd`, `watchdogd`, TUN loop, or `at-spi2-registryd`).
- **Zero Borealis/`crosvm`/Mesa Venus/`sommelier`** VM gaming; **zero `libsqlite3`** (`E10`), **zero `libxgrammar` C++** (`E7`), **zero 200 ms keystroke pre-warming** (`E13`), **zero `MXFP4`** (`E2`), **zero `crc32c`-only disk KV slots** (`E6`), **zero RaBitQ** below 500K vectors (`E9`), **zero silent desktop `SIGKILL`** (`Z3`), and **zero CPU `glReadPixels`** (`Z6`).
